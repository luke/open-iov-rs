// SPDX-License-Identifier: MIT
/*
 * mdev_bar.c - Virtual PCI config space, BAR0/BAR1 trapped read/write handlers, and doorbell dispatch.
 */

#include "vgpu_rs_mdev_internal.h"

static unsigned int wait_ce_ramfc;
module_param(wait_ce_ramfc, uint, 0644);
MODULE_PARM_DESC(wait_ce_ramfc, "Copy waits on direct channels, where USERD GP_GET can lag by seconds: 0=USERD only (default), 1=also accept the position saved in RAMFC, 2=accept the batch's semaphore if seen to change, or the live PBDMA/RAMFC position once the channel is idle");

/* Has the GPU fetched the ring up to put, and is the channel idle? Reads only.
 * While a channel is loaded, its PBDMA (0x40000 + n * 0x800, same layout as RAMFC)
 * has the current position; RAMFC is only written when the channel is switched out.
 * The PBDMA is identified by the channel's ring address. */
static bool mdev_chan_ran_past(struct vgpu_rs_mdev *m, u32 tok, u64 iaddr, bool isys,
			       u32 put, u32 entries, int *pb)
{
	struct vgpu_rs_dev *d = m->parent;
	u32 base[2], get = ~0u, rl, cfg, st, i;

	if (((tok >> 16) & 0x7fu) != 0u || !iaddr || !entries ||
	    mdev_guest_mem_rw(m, iaddr + 0x48u, isys, base, 8, false) || !base[0])
		return false;
	for (i = 0; i < 18u; i++) {
		u32 o = 0x40000u + (*pb >= 0 ? (u32)*pb : i) * 0x800u;

		if (vgpu_rs_phys_read32(d, o + 0x48u) == base[0] &&
		    vgpu_rs_phys_read32(d, o + 0x4cu) == base[1] &&
		    (vgpu_rs_phys_read32(d, o + 0x120u) & 0x2fffu) == (0x2000u | (tok & 0xfffu))) {
			get = vgpu_rs_phys_read32(d, o + 0x14u);
			/* still this channel after the read? */
			if (vgpu_rs_phys_read32(d, o + 0x48u) != base[0])
				get = ~0u;
			*pb = (int)((o - 0x40000u) / 0x800u);
			break;
		}
		if (*pb >= 0) {
			*pb = -1;
			break;
		}
	}
	if (get >= entries && mdev_guest_mem_rw(m, iaddr + 0x14u, isys, &get, 4, false))
		return false;
	if (get >= entries || (get + entries - put) % entries >= entries / 2u)
		return false;
	/* Fetched is not finished: wait for BUSY, PENDING, PBDMA_BUSY and ENG_BUSY to clear. */
	rl = mdev_gr_rl_base(d);
	if (!rl)
		return false;
	cfg = vgpu_rs_phys_read32(d, rl + 0x4u);
	if (!(cfg & ~0xfu) || (cfg & ~0xfu) >= 0x01000000u || (tok & 0xffffu) >= (1u << (cfg & 0xfu)))
		return false;
	st = vgpu_rs_phys_read32(d, (cfg & ~0xfu) + (tok & 0xffffu) * 4u);
	return (st >> 16) != 0xbadfu && (st & 0x2u) && !(st & 0xd08u);
}

static bool force_pt_resync;
module_param(force_pt_resync, bool, 0644);
MODULE_PARM_DESC(force_pt_resync, "Force a full guest page-table resync before every doorbell (debug; slow; default off)");

/* Narrow, bounded MMIO trace for diagnosing guest GR runlist accesses. */
#define GUEST_RUNLIST_MMIO_BASE  0x00c00000u
#define GUEST_RUNLIST_MMIO_END   0x00c00300u
#define GUEST_RUNLIST_TRACE_MAX  512
static bool trace_guest_runlist_mmio;
module_param(trace_guest_runlist_mmio, bool, 0644);
MODULE_PARM_DESC(trace_guest_runlist_mmio, "Trace first 512 guest BAR0 accesses to GR runlist registers (debug; default off)");

/* A GSP message that arrives while Windows is still handling the previous one sets an
 * interrupt bit that Windows then clears with the old one. Hardware covers this twice:
 * the falcon retrigger register, and a new MSI-X when a subtree with something pending
 * is enabled again. Without them the message waits for the next unrelated interrupt. */
static bool irq_rearm = true;
module_param(irq_rearm, bool, 0644);
MODULE_PARM_DESC(irq_rearm, "Raise a still-pending interrupt again when the guest re-arms it, as hardware does (default on; counters in irq_rearm_stats)");
static atomic64_t ir_retrig = ATOMIC64_INIT(0), ir_retrig_pend = ATOMIC64_INIT(0), ir_top_pend = ATOMIC64_INIT(0);
static int ir_stats_get(char *buf, const struct kernel_param *kp)
{
	return scnprintf(buf, PAGE_SIZE, "retrigger_writes %lld\nretrigger_pending %lld\ntop_pending %lld\n",
			 (long long)atomic64_read(&ir_retrig), (long long)atomic64_read(&ir_retrig_pend),
			 (long long)atomic64_read(&ir_top_pend));
}
static const struct kernel_param_ops ir_stats_ops = { .get = ir_stats_get };
module_param_cb(irq_rearm_stats, &ir_stats_ops, NULL, 0444);
static atomic_t guest_runlist_trace_count = ATOMIC_INIT(0);

static void mdev_trace_guest_runlist_mmio(struct vgpu_rs_mdev *m, bool write,
                                           u32 off, u32 value, size_t count,
                                           int model_handled, bool physical_read)
{
	if (!READ_ONCE(trace_guest_runlist_mmio) ||
	    off < GUEST_RUNLIST_MMIO_BASE || off >= GUEST_RUNLIST_MMIO_END ||
	    atomic_inc_return(&guest_runlist_trace_count) > GUEST_RUNLIST_TRACE_MAX)
		return;

	pr_info("vgpu_rs[vm%u]: BAR0_GR_RL_%s off=0x%06x size=%zu val=0x%08x model=%d phys=%d\n",
		m->vm_id, write ? "WRITE" : "READ", off, count, value,
		model_handled, physical_read);
}

/* -------------------------------------------------------------------------
 * PCI config space init & access (GA102 RTX 3090 10de:2204)
 * ------------------------------------------------------------------------- */

void mdev_init_pci_cfg(struct vgpu_rs_mdev *m)
{
	struct vgpu_rs_dev *d = m->parent;
	u8 *cfg = m->pci_cfg;
	u16 ven = d && d->chip_detected ? d->chip.guest_pci_vendor : 0x10deu;
	u16 dev = d && d->chip_detected ? d->chip.guest_pci_device : 0x2204u;
	u16 sven = d && d->chip_detected ? d->chip.guest_pci_subsys_vendor : 0x1458u;
	u16 sdev = d && d->chip_detected ? d->chip.guest_pci_subsys_device : 0x4044u;
	u8 rev = d && d->chip_detected ? d->chip.guest_pci_rev : 0xa1u;

	/* For sibling GA10x/GB20x SKUs beyond the three pinned baseline profiles,
	 * reflect the host board's real PCI subsystem IDs and revision so AIB/laptop
	 * guest drivers match their real INF/VBIOS cleanly. */
	if (d && d->chip_detected && d->pdev &&
	    dev != 0x2204u && dev != 0x2b85u && dev != 0x2e12u) {
		if (d->pdev->subsystem_vendor)
			sven = d->pdev->subsystem_vendor;
		if (d->pdev->subsystem_device)
			sdev = d->pdev->subsystem_device;
		rev = d->pdev->revision;
	}

	memset(cfg, 0, sizeof(m->pci_cfg));

	/* Guest PCI Vendor / Device ID from validated profile guest identity */
	cfg[0x00] = (u8)(ven & 0xffu);
	cfg[0x01] = (u8)(ven >> 8);
	cfg[0x02] = (u8)(dev & 0xffu);
	cfg[0x03] = (u8)(dev >> 8);

	/* Command: IO + Mem + BusMaster; Status: Capabilities list */
	cfg[0x04] = 0x07;
	cfg[0x06] = 0x10;

	/* Revision, Class 03:00:00 (VGA compatible controller) */
	cfg[0x08] = rev;
	cfg[0x0b] = 0x03;
	cfg[0x0c] = 0x10; /* Cache line size */

	/* BAR0 / BAR1 / BAR3 setup:
	 * - GB10B 0FB SoC: BAR0 = 64 MiB 64-bit prefetchable (0x0c); BAR1..5 absent.
	 * - GA102 / GB202 discrete: BAR0 = 16/64 MiB 32-bit; BAR1 = 256 MiB 64-bit pref; BAR3 = 32 MiB 64-bit pref. */
	if (mdev_is_zero_fb(m)) {
		cfg[0x10] = 0x0c;
		cfg[0x14] = 0x00;
		cfg[0x20] = 0x00;
	} else {
		cfg[0x10] = 0x00;
		cfg[0x14] = 0x0c;
		cfg[0x20] = 0x0c;
	}

	/* Subsystem Vendor / Device from validated profile guest identity */
	cfg[0x2c] = (u8)(sven & 0xffu);
	cfg[0x2d] = (u8)(sven >> 8);
	cfg[0x2e] = (u8)(sdev & 0xffu);
	cfg[0x2f] = (u8)(sdev >> 8);

	/* Capabilities Pointer -> 0x40 (PM) */
	cfg[0x34] = 0x40;
	cfg[0x3d] = 0x01; /* INTA */

	/* 0x40: Power Management Cap -> next 0x48 */
	cfg[0x40] = 0x01;
	cfg[0x41] = 0x48;
	cfg[0x42] = 0x03;

	if (mdev_is_zero_fb(m)) {
		/* GB20B (DGX Spark 000f:01:00.0) PCFG capability chain matching real silicon:
		 * 0x40 PM v3 -> 0x48 MSI (64-bit) -> 0x60 PCIe v2 -> 0xb0 MSI-X (9 vecs, BAR0+0xb90000/0xba0000) */
		cfg[0x44] = 0x08;

		cfg[0x48] = 0x05;
		cfg[0x49] = 0x60;
		cfg[0x4a] = 0x80;

		cfg[0x60] = 0x10;
		cfg[0x61] = 0xb0;
		cfg[0x62] = 0x02;
		cfg[0x64] = 0x21;
		cfg[0x65] = 0x80;
		cfg[0x67] = 0x10;
		cfg[0x68] = 0x3f;
		cfg[0x69] = 0x29;
		cfg[0x6c] = 0x03; /* LinkCap: Gen3 x16 */
		cfg[0x6d] = 0x01;
		cfg[0x72] = 0x03; /* LinkSta: Gen3 x16 */
		cfg[0x73] = 0x11;

		cfg[0xb0] = 0x11;
		cfg[0xb1] = 0x00;
		cfg[0xb2] = (u8)(VGPU_MDEV_MAX_IRQS_GB20B - 1u); /* 9 vectors */
		cfg[0xb6] = 0xb9; /* Table BIR=0, off=0x00b90000 */
		cfg[0xba] = 0xba; /* PBA BIR=0, off=0x00ba0000 */
	} else if (mdev_is_v3(m)) {
		/* GB202 hardware PCFG layout (gh100/dev_xtl_ep_pcfg_gpu.h):
		 * 0x48: MSI Cap -> next 0x60
		 * 0x60: PCIe Endpoint Cap v2 (LinkCap at 0x6c, LinkCtrl/Sta at 0x70/0x72) -> next 0xa0
		 * 0xa0: MSI-X Cap (32 vectors, table BAR0+0x2000, PBA BAR0+0x3000) -> next 0x00 */
		cfg[0x48] = 0x05;
		cfg[0x49] = 0x60;
		cfg[0x4a] = 0x80;

		cfg[0x60] = 0x10;
		cfg[0x61] = 0xa0;
		cfg[0x62] = 0x02;
		cfg[0x6a] = 0x10;
		cfg[0x6c] = 0x04; /* Gen4 (5GT/8GT/16GT) x16 */
		cfg[0x6d] = 0x01;
		cfg[0x72] = 0x04; /* Negotiated Link Speed Gen4 x16 */
		cfg[0x73] = 0x01;

		cfg[0xa0] = 0x11;
		cfg[0xa1] = 0x00;
		cfg[0xa2] = (u8)(VGPU_MDEV_MAX_IRQS - 1);
		cfg[0xa5] = 0x20; /* Table BIR=0, off=0x2000 */
		cfg[0xa9] = 0x30; /* PBA BIR=0, off=0x3000 */
	} else {
		/* GA102 hardware PCFG layout:
		 * 0x48: MSI Cap (64-bit, 1 vector) -> next 0x68 */
		cfg[0x48] = 0x05;
		cfg[0x49] = 0x68;
		cfg[0x4a] = 0x80;

		/* 0x68: MSI-X Cap (32 vectors, table BAR0+0x2000, PBA BAR0+0x3000) -> next 0x78 */
		cfg[0x68] = 0x11;
		cfg[0x69] = 0x78;
		cfg[0x6a] = (u8)(VGPU_MDEV_MAX_IRQS - 1);
		cfg[0x6d] = 0x20; /* Table BIR=0, off=0x2000 */
		cfg[0x71] = 0x30; /* PBA BIR=0, off=0x3000 */

		/* 0x78: PCIe Endpoint Cap v2 (Gen4 x16 at 0x84 / 0x8a) */
		cfg[0x78] = 0x10;
		cfg[0x79] = 0x00;
		cfg[0x7a] = 0x02;
		cfg[0x82] = 0x10;
		cfg[0x84] = 0x04;
		cfg[0x85] = 0x01;
		cfg[0x8a] = 0x04;
		cfg[0x8b] = 0x01;
	}
}

static u8 mdev_cfg_byte_wmask(bool is_v3, bool is_zero_fb, loff_t pos)
{
	/* Standard PCI Type 0 header writable fields:
	 * 0x04..0x05 Command, 0x0c..0x0d CacheLine/Latency, 0x3c IntLine.
	 * Never overwrite RO Status (0x06..0x07), HeaderType (0x0e), IntPin (0x3d). */
	if (pos == 0x04 || pos == 0x05 || pos == 0x0c || pos == 0x0d || pos == 0x3c)
		return 0xffu;
	/* 0x40 PM Cap: 0x44..0x45 PMCSR writable; 0x40..0x43 and 0x46..0x47 RO. */
	if (pos == 0x44 || pos == 0x45)
		return 0xffu;
	/* 0x48 MSI Cap (64-bit): 0x4a..0x5b MsgCtl/Addr/Data/Mask writable; 0x48..0x49 RO. */
	if (pos >= 0x4a && pos <= 0x5b)
		return 0xffu;
	if (is_v3) {
		/* GB202 / GB20B: 0x60 PCIe Cap v2 (DevCtl 0x68..0x69, LinkCtl 0x70..0x71,
		 * DevCtl2 0x88..0x89, LinkCtl2 0x90..0x91); 0x6a..0x6f & 0x72..0x73 RO! */
		if (pos == 0x68 || pos == 0x69 ||
		    pos == 0x70 || pos == 0x71 ||
		    pos == 0x88 || pos == 0x89 ||
		    pos == 0x90 || pos == 0x91)
			return 0xffu;
		/* MSI-X Cap: GB202 @ 0xa0 (MsgCtl high byte 0xa3), GB20B @ 0xb0 (0xb3). */
		if (pos == (is_zero_fb ? 0xb3 : 0xa3))
			return 0xc0u;
	} else {
		/* GA102: 0x68 MSI-X Cap: 0x6a..0x6b MsgCtl; bits [15:14] RW, TableSize RO. */
		if (pos == 0x6b)
			return 0xc0u;
		/* 0x78 PCIe Cap v2: DevCtl 0x80..0x81, LinkCtl 0x88..0x89,
		 * DevCtl2 0xa0..0xa1, LinkCtl2 0xa8..0xa9; DevSta/LinkCap/LinkSta RO! */
		if (pos == 0x80 || pos == 0x81 ||
		    pos == 0x88 || pos == 0x89 ||
		    pos == 0xa0 || pos == 0xa1 ||
		    pos == 0xa8 || pos == 0xa9)
			return 0xffu;
	}
	return 0x00u;
}

void mdev_cfg_write_bytes(struct vgpu_rs_mdev *m, loff_t off,
				 const u8 *src, size_t len)
{
	u32 val32;
	size_t i;
	bool is_v3 = mdev_is_v3(m);
	bool is_zero_fb = mdev_is_zero_fb(m);

	/* a write that can move or disable BAR0 ends the in-kernel interrupt-register device */
	if (off >= 0 && off < 0x18 && off + (loff_t)len > 0x04)
		mdev_intr_fast_drop(m, "config write");

	if (off < 0 || off + len > VGPU_MDEV_CFG_SIZE)
		return;

	/* BAR0 / BAR1 / BAR3 sizing probes */
	if (off == 0x10 && len == 4) {
		u64 bar0_sz = mdev_bar0_size(m);
		val32 = get_unaligned_le32(src);
		if (val32 == 0xffffffffu)
			val32 = (u32)(~(bar0_sz - 1ULL)) | (is_zero_fb ? 0x0cu : 0u);
		else
			val32 = (val32 & (u32)(~(bar0_sz - 1ULL))) | (is_zero_fb ? 0x0cu : 0u);
		put_unaligned_le32(val32, m->pci_cfg + 0x10);
		return;
	}
	if (is_zero_fb) {
		/* 64-bit BAR0 upper 32 bits live at 0x14; BAR1..5 (0x18..0x27) are absent (RO 0). */
		if (off == 0x14 && len == 4) {
			val32 = get_unaligned_le32(src);
			if (val32 == 0xffffffffu)
				val32 = 0xffffffffu;
			put_unaligned_le32(val32, m->pci_cfg + 0x14);
			return;
		}
		if (off >= 0x18 && off < 0x28)
			return;
	} else {
		if (off == 0x14 && len == 4) {
			val32 = get_unaligned_le32(src);
			if (val32 == 0xffffffffu)
				val32 = (u32)(~(VGPU_MDEV_BAR1_SIZE - 1)) | 0x0cu;
			else
				val32 = (val32 & (u32)(~(VGPU_MDEV_BAR1_SIZE - 1))) | 0x0cu;
			put_unaligned_le32(val32, m->pci_cfg + 0x14);
			return;
		}
		if (off == 0x18 && len == 4) {
			val32 = get_unaligned_le32(src);
			if (val32 == 0xffffffffu)
				val32 = 0xffffffffu;
			put_unaligned_le32(val32, m->pci_cfg + 0x18);
			return;
		}
		if (off == 0x20 && len == 4) {
			val32 = get_unaligned_le32(src);
			if (val32 == 0xffffffffu)
				val32 = (u32)(~(VGPU_MDEV_BAR3_SIZE - 1)) | 0x0cu;
			else
				val32 = (val32 & (u32)(~(VGPU_MDEV_BAR3_SIZE - 1))) | 0x0cu;
			put_unaligned_le32(val32, m->pci_cfg + 0x20);
			return;
		}
		if (off == 0x24 && len == 4) {
			val32 = get_unaligned_le32(src);
			if (val32 == 0xffffffffu)
				val32 = 0xffffffffu;
			put_unaligned_le32(val32, m->pci_cfg + 0x24);
			return;
		}
	}
	/* Apply per-byte writable mask across every affected byte so multi-byte
	 * writes (e.g. 4-byte write at 0x04 or 0x70) never overwrite RO fields. */
	for (i = 0; i < len; i++) {
		u8 wmask = mdev_cfg_byte_wmask(is_v3, is_zero_fb, off + (loff_t)i);
		if (wmask)
			m->pci_cfg[off + i] = (u8)((m->pci_cfg[off + i] & ~wmask) |
						   (src[i] & wmask));
	}
	{
		u32 msix_ctl_off = mdev_msix_cap_off(m) + 2u;
		if (off < msix_ctl_off + 2u && off + (loff_t)len > msix_ctl_off)
			mdev_msix_flush_pending(m);
	}
}

/* -------------------------------------------------------------------------
 * BAR0 & BAR1 trapped access handlers
 * ------------------------------------------------------------------------- */

static bool phys_bar0_ro_safe(bool is_v3, u32 off)
{
	/* Explicit allowlist of documented, side-effect-free identity, fuse,
	 * strap, and capability registers (Astra #17). Never exposes physical MMU
	 * fault registers (0x100c80..0x100cff), GSP falcons, WPR2, or other VMs. */
	if (off <= 0x00000100u) /* NV_PMC_BOOT_0 / BOOT_42 / PMC identity */
		return true;
	if (off >= 0x00009400u && off < 0x00009500u) /* NV_PTIMER */
		return true;
	if (off == 0x00bb0080u || off == 0x00bb0084u) /* NV_VIRTUAL_FUNCTION_TIME_0/1 (read-only PTIMER) */
		return true;
	if (off >= 0x00021000u && off < 0x00022000u) /* NV_FUSE / opt_* straps */
		return true;
	if (off >= 0x00022400u && off < (is_v3 ? 0x00023000u : 0x00022800u)) /* NV_PTOP device/chip config (GB202 DEVICE_INFO2 at 0x22800..0x22d84) */
		return true;
	if (is_v3 && off == 0x00820434u) /* GB202 read-only NV_FUSE strap probed by WDDM */
		return true;
	if (off >= 0x00101000u && off < 0x00101200u) /* NV_PEXTDEV_BOOT_0 straps */
		return true;
	if (off >= 0x00120000u && off < 0x00124000u) /* NV_PGRAPH_PRI_GPCS_CONFIG / fuse topology */
		return true;
	if (off >= 0x00100c00u && off < 0x00100c80u) /* NV_PFB_FBHUB non-fault config only */
		return true;
	if (off >= 0x00001000u && off < 0x00001800u) /* NV_PBUS identity/config */
		return true;
	if (off == 0x0008c300u) /* NV_XP_PL_CYA_1 PCIe link config (read-only) */
		return true;
	if (off == 0x001040d8u) /* NV_CE_GRCE_MASK constant hardware strap (GB202 C--4R) */
		return true;
	if (off != 0x00110094u)
		pr_info_ratelimited("vgpu_rs: BAR0 read blocked by allowlist off=0x%08x\n", off);
	return false;
}

static void mdev_pramin_rw(struct vgpu_rs_mdev *m, u32 pramin_off,
			   void *buf, size_t count, bool write)
{
	unsigned long flags;
	u32 win, target;
	u64 pa;
	u64 t0 = ktime_get_ns();

	spin_lock_irqsave(&m->bar0_lock, flags);
	win = vgpu_guest_bar0_window(m->bar0_model);
	spin_unlock_irqrestore(&m->bar0_lock, flags);

	target = (win >> 24) & 3u;
	pa = ((u64)(win & 0x00ffffffu) << 16) + (u64)pramin_off;
	if (target == 0u && !mdev_is_zero_fb(m))
		mdev_guest_mem_rw(m, pa, false, buf, count, write);
	else if (target >= 2u)
		mdev_guest_mem_rw(m, pa, true, buf, count, write);
	atomic64_inc(&m->prof_pramin_ops);
	atomic64_add(ktime_get_ns() - t0, &m->prof_pramin_ns);
}

void mdev_bar0_read(struct vgpu_rs_mdev *m, u32 off, void *dst, size_t count)
{
	struct vgpu_rs_dev *d = m->parent;

	memset(dst, 0, count);

	/* 1. MSI-X table & PBA */
	{
		u32 msix_tbl_off = mdev_is_zero_fb(m) ? VGPU_MDEV_MSIX_TBL_OFF_GB20B : VGPU_MDEV_MSIX_TBL_OFF;
		u32 msix_pba_off = mdev_is_zero_fb(m) ? VGPU_MDEV_MSIX_PBA_OFF_GB20B : VGPU_MDEV_MSIX_PBA_OFF;
		u32 msix_tbl_sz = mdev_max_irqs(m) * 16u;

		if (off >= msix_tbl_off && off + count <= msix_tbl_off + msix_tbl_sz) {
			memcpy(dst, (u8 *)m->msix_table + (off - msix_tbl_off), count);
			return;
		}
		if (off >= msix_pba_off && off + count <= msix_pba_off + VGPU_MDEV_MSIX_PBA_SIZE) {
			memcpy(dst, (u8 *)&m->msix_pba + (off - msix_pba_off), count);
			return;
		}
	}

	/* 2. NV_PCFG mirror (BAR0+0x88000 on GA102, BAR0+0x92000 on GB202/GB20B -> PCI config space) */
	{
		u32 pcfg_off = mdev_pcfg_off(m);
		if (off >= pcfg_off &&
		    off + count <= pcfg_off + VGPU_MDEV_PCFG_SIZE) {
			memcpy(dst, m->pci_cfg + (off - pcfg_off), count);
			return;
		}
	}

	/* 3. VBIOS PROM (BAR0+0x300000..0x400000 -> real discrete VBIOS; absent on 0FB SoC) */
	if (!mdev_is_zero_fb(m) && off >= VGPU_MDEV_PROM_OFF &&
	    off + count <= VGPU_MDEV_PROM_OFF + VGPU_MDEV_PROM_SIZE) {
		u32 rom_off = off - VGPU_MDEV_PROM_OFF;
		if (d->vbios_rom && rom_off + count <= d->vbios_len)
			memcpy(dst, d->vbios_rom + rom_off, count);
		return;
	}

	/* 4. PRAMIN window (BAR0+0x700000..0x800000 -> real RTX 3090 VRAM slice or guest sysmem!) */
	if (off >= VGPU_MDEV_PRAMIN_OFF &&
	    off + count <= VGPU_MDEV_PRAMIN_OFF + VGPU_MDEV_PRAMIN_SIZE) {
		mdev_pramin_rw(m, off - VGPU_MDEV_PRAMIN_OFF, dst, count, false);
		return;
	}

	/* 5. Pure-Rust GA102 GuestBar0Model (32-bit aligned registers) */
	if (count == 4 && (off & 3u) == 0) {
		unsigned long flags;
		u32 val = 0;
		int handled;

		/* NV_FUSE_STATUS_OPT_DISPLAY (GA102 0x820c04 / legacy 0x21c04):
		 * bit 0 = 1 (DISABLE) advertises a clean displayless multi-VM GPU. */
		if (off == 0x00820c04u || off == 0x00021c04u) {
			put_unaligned_le32(0x00000001u, dst);
			return;
		}
		if (off == 0x0008c300u) {
			if (!m->xp_cya1_init) {
				m->xp_cya1 = vgpu_rs_phys_read32(d, 0x0008c300u);
				m->xp_cya1_init = true;
			}
			put_unaligned_le32(m->xp_cya1, dst);
			return;
		}

		spin_lock_irqsave(&m->bar0_lock, flags);
		handled = vgpu_guest_bar0_read32(m->bar0_model, off, ktime_get_ns(), &val);
		spin_unlock_irqrestore(&m->bar0_lock, flags);
		if (handled == 1) {
			if (mdev_irq_ring_reg(off))
				mdev_irq_ring_note(m, 'R', off, val);
			put_unaligned_le32(val, dst);
			mdev_trace_guest_runlist_mmio(m, false, off, val, count, handled, false);
			return;
		}
		if (phys_bar0_ro_safe(mdev_is_v3(m), off)) {
			val = vgpu_rs_phys_read32(d, off);
			put_unaligned_le32(val, dst);
			mdev_trace_guest_runlist_mmio(m, false, off, val, count, handled, true);
		} else {
			mdev_trace_guest_runlist_mmio(m, false, off, val, count, handled, false);
		}
		return;
	}
}

static bool mdev_doorbell_enter(struct vgpu_rs_mdev *m)
{
	bool admitted;

	mutex_lock(&m->chan_lock);
	admitted = mdev_hw_admitted_locked(m);
	if (admitted)
		m->active_doorbells++;
	mutex_unlock(&m->chan_lock);
	return admitted;
}

static void mdev_doorbell_exit(struct vgpu_rs_mdev *m)
{
	mutex_lock(&m->chan_lock);
	if (m->active_doorbells > 0u)
		m->active_doorbells--;
	if (m->active_doorbells == 0u)
		wake_up_all(&m->doorbell_wq);
	mutex_unlock(&m->chan_lock);
}

static int mdev_bind_doorbell_token(struct vgpu_rs_mdev *m, u32 guest_tok, u32 *out_host_tok)
{
	/* Try GSP-RM token query first; for OpenRM channels where GSP-RM
	 * returns NV_ERR_NOT_SUPPORTED (0x40), bind strictly within this VM's
	 * disjoint 128-channel bank (req_chid < 128, matching owned gchid) and
	 * valid hardware runlist IDs only (Astra T3 #12).
	 *
	 * Token bitfield layout:
	 * - GA102: [31:16] = runlistId, [15:0] = chId
	 * - GB202 (dev_vm.h NV_VIRTUAL_FUNCTION_DOORBELL):
	 *   bit 30 = RUNLIST_DOORBELL_ENABLE (0x40000000, REQUIRED),
	 *   [22:16] = RUNLIST_ID, [11:0] = VECTOR (chId),
	 *   reserved bits 0xbf80f000 MUST be zero (fail-closed). */
	bool is_v3 = mdev_is_v3(m);
	bool tok_shape_ok = is_v3 ? ((guest_tok & 0xff80f000u) == 0x40000000u) : true;
	u32 req_runlist = is_v3 ? ((guest_tok >> 16) & 0x7fu) : (guest_tok >> 16);
	u32 req_chid = is_v3 ? (guest_tok & 0xfffu) : (guest_tok & 0xffffu);
	u32 vm_chid_off = (m->vm_id > 1u) ? ((m->vm_id - 1u) * 128u) : 0u;
	int tlk_rc;

	mutex_lock(&m->chan_lock);
	mdev_query_all_unbound_tokens(m);
	if (tok_shape_ok) {
		u32 ci;

		for (ci = 0; ci < m->chan_hi_water; ci++) {
			struct vgpu_guest_chan *ch = &m->chans[ci];
			bool matched_gchid = false;
			bool matched_cid = false;
			u32 gchid;
			u32 cur_rl = is_v3 ? ((ch->work_token >> 16) & 0x7fu)
					   : (ch->work_token >> 16);
			bool rl_ok = false;

			if (!ch->active || !ch->mirror_installed || ch->runlist_locked)
				continue;
			if (ch->token_bound && cur_rl != 0u)
				continue;
			/* On GB202 (per-runlist ChRAM), distinct runlists reuse the same
			 * per-runlist ChID. Restrict the fallback STRICTLY to:
			 * 1. Guest-banked channels (`flags & 0x200000`, disjoint per-VM
			 *    128-ChID bank on every runlist; NEVER firmware-assigned
			 *    `!(flags & 0x200000)` channels, which require authoritative
			 *    GSP-RM `GET_WORK_SUBMIT_TOKEN`), AND
			 * 2. Silicon-verified 1-to-1 `NV_PTOP_DEVICE_INFO2` engine->runlist
			 *    mappings (matching `spec_profile_engine_runlist_allowed`;
			 *    SEC2/runlist 4, runlist 5, and >16 unconditionally denied). */
			if (is_v3) {
				u32 eng_rl = 0u;
				if (!(ch->flags & 0x200000u))
					continue;
				if (!mdev_gb202_eng_to_runlist(ch->eng_type, ch->has_gr_obj, &eng_rl) ||
				    req_runlist != eng_rl)
					continue;
			}
			/* Strict Verus-proved profile-gated per-engine hardware runlist allowlist (Astra C4). */
			rl_ok = (vgpu_profile_engine_runlist_v1(
					m->parent->chip.profile_id,
					req_runlist,
					ch->token_bound ? 1u : 0u,
					(ch->is_ce_chan || ch->is_phys_ce) ? 1u : 0u,
					ch->has_gr_obj ? 1u : 0u,
					ch->is_nvdec_chan ? 1u : 0u,
					ch->is_nvenc_chan ? 1u : 0u) != 0u);
			if (!rl_ok)
				continue;
			gchid = (((ch->flags >> 12) & 0x1ffu) * 8u) + ((ch->flags >> 8) & 7u);
			if ((ch->flags & 0x200000u) && req_chid < 128u && gchid == req_chid)
				matched_gchid = true;
			else if (!is_v3 && !(ch->flags & 0x200000u) && ch->cid == req_chid)
				matched_cid = true;
			if (matched_gchid || matched_cid) {
				u32 host_chid = matched_gchid ? (req_chid + vm_chid_off) : ch->cid;
				u32 bound_host_tok;
				u32 old_gtok = ch->guest_token;
				u32 old_htok = ch->work_token;
				bool had_old = false;
				int irc;

				if (is_v3 && host_chid >= 4096u)
					continue;
				bound_host_tok = is_v3
					? (0x40000000u | (req_runlist << 16) | (host_chid & 0xfffu))
					: ((req_runlist << 16) | (host_chid & 0xffffu));
				mutex_lock(&m->map_lock);
				if (ch->token_bound && old_gtok != guest_tok) {
					u32 live_old = 0u;
					if (vgpu_tokenmap_lookup(m->tmap, m->vm_id,
								 m->generation,
								 old_gtok, &live_old) == VGPU_OK &&
					    live_old == old_htok) {
						had_old = true;
						(void)vgpu_tokenmap_remove(m->tmap, m->vm_id,
									   m->generation,
									   old_gtok);
					}
				}
				irc = vgpu_tokenmap_insert(m->tmap, m->vm_id, m->generation,
							   guest_tok, bound_host_tok);
				if (irc != VGPU_OK && had_old) {
					if (vgpu_tokenmap_insert(m->tmap, m->vm_id, m->generation,
								 old_gtok, old_htok) != VGPU_OK) {
						ch->guest_token = 0u;
						ch->work_token = 0u;
						ch->token_bound = false;
					}
				}
				mutex_unlock(&m->map_lock);
				if (irc == VGPU_OK) {
					ch->guest_token = guest_tok;
					ch->work_token = bound_host_tok;
					ch->token_bound = true;
					ch->runlist_locked = true;
				}
				break;
			}
		}
	}
	mutex_unlock(&m->chan_lock);

	mutex_lock(&m->map_lock);
	tlk_rc = vgpu_tokenmap_lookup(m->tmap, m->vm_id, m->generation,
				      guest_tok, out_host_tok);
	mutex_unlock(&m->map_lock);
	return tlk_rc;
}

void mdev_diag_hw_runlists(struct vgpu_rs_mdev *m);
void mdev_dump_active_chans(struct vgpu_rs_mdev *m);
void mdev_dump_active_chans(struct vgpu_rs_mdev *m)
{
	u32 ci;

	mutex_lock(&m->chan_lock);
	for (ci = 0; ci < m->chan_hi_water; ci++) {
		const struct vgpu_guest_chan *c = &m->chans[ci];
		if (!c->active)
			continue;
		pr_info("vgpu_rs[vm%u]: CHAN[%u] ho=0x%x cid=%u eng=0x%x flags=0x%x gtok=0x%x htok=0x%x mir=%d ce=%u pce=%u gr=%u dec=%u enc=%u sh=%u\n",
			m->vm_id, ci, c->ho, c->cid, c->eng_type, c->flags,
			c->guest_token, c->work_token, c->mirror_installed,
			c->is_ce_chan, c->is_phys_ce, c->has_gr_obj,
			c->is_nvdec_chan, c->is_nvenc_chan, c->is_shadowed);
	}
	mutex_unlock(&m->chan_lock);
}

/* Where doorbell time goes: per wait kind, count / total / max / waits over 100 ms.
 * Read from /sys/module/vgpu_rs/parameters/db_wait_stats, reset by writing to it. */
enum { DBW_RESCAN, DBW_ACQ_SEM, DBW_RECONCILE, DBW_VAS_SYNC, DBW_WAIT_CE, DBW_CUT_POLL,
       DBW_SHADOW_CE, DBW_TOTAL, DBW_N };
static const char *const dbw_name[DBW_N] = { "rescan", "acq_sem", "reconcile", "vas_sync",
	"wait_ce", "cut_poll", "shadow_ce", "total" };
static atomic64_t dbw_cnt[DBW_N], dbw_ns[DBW_N], dbw_max[DBW_N], dbw_slow[DBW_N];

static void dbw_add(int k, u64 t0)
{
	u64 dt = ktime_get_ns() - t0;
	s64 old = atomic64_read(&dbw_max[k]);

	atomic64_inc(&dbw_cnt[k]);
	atomic64_add(dt, &dbw_ns[k]);
	if (dt > 100ULL * NSEC_PER_MSEC)
		atomic64_inc(&dbw_slow[k]);
	while ((s64)dt > old && !atomic64_try_cmpxchg(&dbw_max[k], &old, (s64)dt))
		;
}

static int dbw_get(char *buf, const struct kernel_param *kp)
{
	int k, n = 0;

	for (k = 0; k < DBW_N; k++)
		n += sysfs_emit_at(buf, n, "%s n=%lld total_ms=%lld max_ms=%lld over100ms=%lld\n",
				   dbw_name[k], (long long)atomic64_read(&dbw_cnt[k]),
				   (long long)atomic64_read(&dbw_ns[k]) / 1000000,
				   (long long)atomic64_read(&dbw_max[k]) / 1000000,
				   (long long)atomic64_read(&dbw_slow[k]));
	return n;
}

static int dbw_set(const char *val, const struct kernel_param *kp)
{
	int k;

	for (k = 0; k < DBW_N; k++) {
		atomic64_set(&dbw_cnt[k], 0);
		atomic64_set(&dbw_ns[k], 0);
		atomic64_set(&dbw_max[k], 0);
		atomic64_set(&dbw_slow[k], 0);
	}
	return 0;
}
static const struct kernel_param_ops dbw_ops = { .get = dbw_get, .set = dbw_set };
module_param_cb(db_wait_stats, &dbw_ops, NULL, 0644);

static void mdev_handle_legacy_doorbell_once(struct vgpu_rs_mdev *m, u32 host_tok)
{
	struct vgpu_rs_dev *d = m->parent;
	/* Fail-closed: safe starts false and becomes true ONLY when a live,
	 * owned, mirrored channel matches host_tok AND GPFIFO guard passes (Astra #3, #5, T3 #2). */
	u32 ci;
	bool wait_ce = false;
	bool wait_ce_touched_pt = false;
	bool wait_ce_unapplied_pt = false;
	u32 wait_ci = 0;
	u64 wait_incarnation = 0;
	u64 wait_seq = 0;
	u64 wait_uaddr = 0;
	bool wait_userd_sys = false;
	u32 wait_entries = 1024u;
	u32 wait_put = 0;
	u64 wait_iaddr = 0;
	bool wait_inst_sys = false;
	bool wait_sem_required = false;
	bool wait_sem_valid = false;
	u64 wait_sem_pa = 0;
	bool wait_sem_sys = false;
	u32 wait_sem_val = 0;
	bool need_pre_sync = false;
	bool ring_db = false;
	u32 pre_sync_ci = 0;
	u64 pre_dma_gen = 0;
	struct vgpu_doorbell_ticket pre_ticket;
	bool have_ce_rollback = false;
	u32 ce_orig_gp_put = 0;
	u64 ce_orig_pb_ext_base = 0;
	struct vgpu_ce_chan_regs ce_orig_regs;
	LIST_HEAD(staged_pbs);
	LIST_HEAD(staged_pres);
	u64 overlay_seq = 0ULL;
	int db_try;
	u32 rescans = 0u;
	bool cut_dbg = false;	/* CUTDBG: this pass commits a SYNC_WAIT cut */

	memset(&pre_ticket, 0, sizeof(pre_ticket));
	memset(&ce_orig_regs, 0, sizeof(ce_orig_regs));
	for (db_try = 0; db_try < 3; db_try++) {
		struct vgpu_ce_retry_sem rsem;
		u32 leg_rec_claims = 0u;
		bool ce_stale = false;
		bool ce_resync = false;	/* ce_stale came from a resync, not from unwritten data */

		memset(&rsem, 0, sizeof(rsem));
		mutex_lock(&m->chan_lock);
		/* Check release-state & admission BEFORE scanning CE or applying
		 * any VRAM pre-copy side effect (Astra Round-3 #4). */
		if (m->teardown_quarantined ||
		    (m->rel_fsm && vgpu_release_state(m->rel_fsm) != VGPU_REL_STATE_ACTIVE)) {
			mutex_unlock(&m->chan_lock);
			pr_warn_ratelimited("vgpu_rs[vm%u]: BLOCKED DOORBELL tok=0x%x (admission closed / quarantined)\n",
					    m->vm_id, host_tok);
			break;
		}
		for (ci = 0; ci < m->chan_hi_water; ci++) {
			struct vgpu_guest_chan *ch = &m->chans[ci];
			if (ch->active && ch->token_bound && ch->work_token == host_tok) {
				bool safe = false;
				bool ce_touched_pt = false;
				bool ce_did_phys = false;
				bool ce_pre_copied = false;
				bool ce_unapplied_pt = false;
				if (!ch->mirror_installed ||
				    ch->submit.lifecycle != VGPU_CHAN_LC_ACTIVE ||
				    ch->pending_submit_seq != 0ULL) {
					pr_warn_ratelimited("vgpu_rs[vm%u]: BLOCKED DOORBELL tok=0x%x (unmirrored/lc=%u/pending=%llu)\n",
							    m->vm_id, host_tok, ch->submit.lifecycle,
							    ch->pending_submit_seq);
				} else if (ch->gp_offset) {
					u64 ce_t0 = ktime_get_ns();
					bool ce_ok;
					if (ch->ce_dirty_state) {
						(void)mdev_drain_inflight_ce_pt(m, &leg_rec_claims);
						(void)mdev_retire_completed_fences_locked(m);
						if (leg_rec_claims > 0u)
							break;
					}
					/* Refuse to overwrite retained ce_dirty_put when prior unretired
					 * work could not drain or fence queue has no free slot (Astra R2 #9). */
					if (ch->ce_dirty_state != 0u ||
					    (m->fence_q && !vgpu_fence_queue_has_free_slot(m->fence_q))) {
						(void)mdev_retire_completed_fences_locked(m);
						if (ch->ce_dirty_state != 0u ||
						    (m->fence_q && !vgpu_fence_queue_has_free_slot(m->fence_q))) {
							pr_warn_ratelimited("vgpu_rs[vm%u]: BLOCKED DOORBELL tok=0x%x (prior CE fence unretired / queue full)\n",
									    m->vm_id, host_tok);
							break;
						}
					}
					/* Snapshot cursor & persistent CE regs so a rejected ticket
					 * never leaves prematurely advanced state (Astra #10). */
					ce_orig_gp_put = ch->last_gp_put;
					ce_orig_pb_ext_base = ch->gp_pb_ext_base;
					mdev_ce_load_init_regs(ch, &ce_orig_regs, true);
					ce_orig_regs.line_cnt = ch->ce_line_cnt;
					ce_ok = mdev_translate_ce_gpfifo(m, ch, &ce_touched_pt,
									 &ce_did_phys, &ce_pre_copied,
									 &ce_unapplied_pt,
									 db_try == 0 ? &rsem : NULL,
									 &staged_pbs,
									 &staged_pres,
									 rescans, &ce_stale);
					atomic64_inc(&m->prof_ce_ops);
					atomic64_add(ktime_get_ns() - ce_t0, &m->prof_ce_ns);
					ce_resync = ch->ce_resynced;
					cut_dbg = ch->ce_cut_more;
					if (cut_dbg)
						pr_warn("vgpu_rs[vm%u]: CUTDBG tok=0x%x scan ok=%d stale=%d rsem=%d put %u->%u touched_pt=%d phys=%d pre_copied=%d unapplied=%d\n",
							m->vm_id, host_tok, ce_ok, ce_stale, rsem.needed, ce_orig_gp_put,
							ch->last_gp_put, ce_touched_pt, ce_did_phys, ce_pre_copied, ce_unapplied_pt);
					if (rsem.needed || ce_stale) {
						mdev_free_staged_pbs(&staged_pbs);
						mdev_free_staged_pres(&staged_pres);
						break;
					}
					if (!ce_ok) {
						mdev_free_staged_pbs(&staged_pbs);
						mdev_free_staged_pres(&staged_pres);
						pr_warn_ratelimited("vgpu_rs[vm%u]: BLOCKED DOORBELL tok=0x%x (CE guard rejected)\n",
								    m->vm_id, host_tok);
					} else {
						have_ce_rollback = true;
						safe = true;
					}
				} else {
					safe = true;
				}
				if (safe) {
					/* Final synchronized release-state & admission gate under chan_lock (Astra R2 & R3 #4). */
					bool vm_blocked = m->teardown_quarantined ||
							  (m->rel_fsm && vgpu_release_state(m->rel_fsm) != VGPU_REL_STATE_ACTIVE);
					bool committed = false;
					u64 this_seq = ++m->submit_seq;

					if (cut_dbg)
						pr_warn("vgpu_rs[vm%u]: CUTDBG tok=0x%x safe: blocked=%d pre_copied=%d flush=%d reconcile=%u epoch=%llu/%llu lc=%u seq=%llu last=%llu -> %s\n",
							m->vm_id, host_tok, vm_blocked, ce_pre_copied, m->mmu_flush_pending,
							m->ce_reconcile_pending, ch->submit.mirror_epoch, m->mirror_epoch,
							ch->submit.lifecycle, this_seq, ch->submit.last_committed_seq,
							(ce_pre_copied || m->mmu_flush_pending || m->ce_reconcile_pending != 0u ||
							 ch->submit.mirror_epoch < m->mirror_epoch) ? "pre-sync path" : "direct path");
					if (ce_pre_copied ||
					    m->mmu_flush_pending ||
					    m->ce_reconcile_pending != 0u ||
					    ch->submit.mirror_epoch < m->mirror_epoch) {
						/* Reserve unique pending transaction owner + pin unmap generation
						 * before dropping chan_lock (Astra R2/R3 #10 & R9 #8). */
						pre_ticket.incarnation = ch->submit.incarnation;
						pre_ticket.seq = this_seq;
						pre_ticket.required_mirror_epoch = m->mirror_epoch;
						pre_ticket.pre_sync_ok = 0u;
						pre_ticket.vm_quarantined = vm_blocked ? 1u : 0u;
						pre_dma_gen = m->dma_unmap_gen;
						ch->pending_submit_seq = this_seq;
						ch->pending_submit_canceled = false;
						pre_sync_ci = ci;
						need_pre_sync = true;
						ring_db = true;
						committed = true;
					} else {
						struct vgpu_doorbell_ticket tk;
						bool pb_ok = false;

						tk.incarnation = ch->submit.incarnation;
						tk.seq = this_seq;
						tk.required_mirror_epoch = m->mirror_epoch;
						tk.pre_sync_ok = 1u;
						tk.vm_quarantined = vm_blocked ? 1u : 0u;
						/* Commit pushbuffer writebacks (with atomic orig_pb rollback)
						 * BEFORE advancing Rust commit_doorbell (Astra R3 #10 & R8 #8). */
						if (!vm_blocked &&
						    m->ce_reconcile_pending == 0u &&
						    ch->submit.lifecycle == VGPU_CHAN_LC_ACTIVE &&
						    ch->submit.incarnation == tk.incarnation &&
						    tk.seq > ch->submit.last_committed_seq &&
						    ch->submit.mirror_epoch >= tk.required_mirror_epoch)
							pb_ok = mdev_commit_staged_pbs(m, ch, &staged_pbs);
						else
							mdev_free_staged_pbs(&staged_pbs);
						if (cut_dbg)
							pr_warn("vgpu_rs[vm%u]: CUTDBG tok=0x%x direct: pb_ok=%d\n", m->vm_id, host_tok, pb_ok);
						if (pb_ok &&
						    vgpu_chan_submit_commit_doorbell(&ch->submit, &tk) == 1u) {
							if (cut_dbg)
								pr_warn("vgpu_rs[vm%u]: CUTDBG tok=0x%x direct: RING (put=%u)\n", m->vm_id, host_tok, ch->last_gp_put);
							if (ch->is_ce_chan || ch->is_phys_ce || ce_did_phys)
								ch->ce_ever_rung = true;
							atomic_set(&m->doorbell_seen, 1);
							vgpu_rs_phys_write32(d, d->chip.reg_vf_doorbell, host_tok);
							pr_info_ratelimited("vgpu_rs[vm%u]: DIAG direct RING htok=0x%x cid=%u gr=%u\n",
									    m->vm_id, host_tok, ch->cid, ch->has_gr_obj);
							if (ch->has_gr_obj) {
								static atomic_t gr_ring_dumps = ATOMIC_INIT(0);

								if (atomic_inc_return(&gr_ring_dumps) <= 2) {
									udelay(200);
									mdev_diag_hw_runlists(m);
								}
							}
							committed = true;
						} else {
							if (have_ce_rollback) {
								ch->last_gp_put = ce_orig_gp_put;
								ch->gp_pb_ext_base = ce_orig_pb_ext_base;
								mdev_ce_restore_regs(ch, &ce_orig_regs);
							}
							pr_warn_ratelimited("vgpu_rs[vm%u]: BLOCKED DOORBELL tok=0x%x (Verus submit_commit rejected)\n",
									    m->vm_id, host_tok);
							if (cut_dbg)
								pr_warn("vgpu_rs[vm%u]: CUTDBG tok=0x%x direct: commit REJECTED pb_ok=%d\n", m->vm_id, host_tok, pb_ok);
						}
					}
					if (committed && (ce_touched_pt || ce_did_phys)) {
						bool unapp = ce_unapplied_pt || (ce_touched_pt && !ce_pre_copied);
						ch->ce_dirty_put = ch->last_gp_put;
						ch->ce_dirty_seq = this_seq;
						/* Leave ce_dirty_state=0 until doorbell is actually rung (Astra T3 #8). */
						if (!need_pre_sync) {
							ch->ce_dirty_overlay_seq = 0ULL;
							ch->ce_dirty_unapplied_pt = unapp;
							ch->ce_dirty_state = 1u;
						}
						if (ce_touched_pt)
							atomic_set(&m->pt_vram_dirty, 1);
						wait_ce = true;
						wait_ce_touched_pt = ce_touched_pt;
						wait_ce_unapplied_pt = unapp;
						wait_ci = ci;
						wait_incarnation = ch->submit.incarnation;
						wait_seq = this_seq;
						wait_uaddr = ch->userd_active ? ch->userd_active : ch->userd_base;
						wait_userd_sys = ch->userd_is_sys;
						wait_entries = ch->gp_entries ? ch->gp_entries : 1024u;
						wait_put = ch->last_gp_put;
						wait_iaddr = ch->inst_base;
						wait_inst_sys = ch->inst_is_sys;
						wait_sem_required = (ch->ce_sem_valid && ch->ce_sem_va != 0ULL);
						if (wait_sem_required &&
						    !mdev_chan_gmmu_walk(m, ch, ch->ce_sem_va,
									 &wait_sem_pa, &wait_sem_sys)) {
							wait_sem_valid = true;
							wait_sem_val = ch->ce_sem_val;
						}
					}
				}
				break;
			}
		}
		mutex_unlock(&m->chan_lock);

		if (leg_rec_claims > 0u) {
			u64 tw = ktime_get_ns();

			mdev_finish_ce_reconcile(m, leg_rec_claims);
			dbw_add(DBW_RECONCILE, tw);
			continue;
		}
		if (ce_stale) {
			u64 tw = ktime_get_ns();

			rescans++;
			db_try--; /* not one of the three real attempts */
			/* After a resync the next pass starts at a new position: there is
			 * no unwritten data to wait for. */
			if (ce_resync && READ_ONCE(vgpu_resync_nowait))
				cond_resched();
			else
				usleep_range(200, 400);
			dbw_add(DBW_RESCAN, tw);
			continue;
		}
		if (rsem.needed) {
			u32 rtry, rmax = rsem.is_va_miss ? 1500u : 30u;
			u32 mi;
			u64 tw = ktime_get_ns();
			for (rtry = 0; rtry < rmax && !fatal_signal_pending(current); rtry++) {
				u32 sv = 0;
				if (!mdev_guest_mem_rw(m, rsem.pa, rsem.is_sys, &sv, 4, false) &&
				    (s32)(sv - rsem.val) >= 0)
					break;
				usleep_range(300, 600);
			}
			dbw_add(DBW_ACQ_SEM, tw);
			if (rsem.miss_va_cnt > 0u) {
				mutex_lock(&m->chan_lock);
				for (ci = 0; ci < m->chan_hi_water; ci++) {
					struct vgpu_guest_chan *ch = &m->chans[ci];
					if (ch->active && ch->token_bound && ch->work_token == host_tok) {
						for (mi = 0; mi < rsem.miss_va_cnt; mi++)
							mdev_mark_va_path_dirty(m, ch, rsem.miss_vas[mi]);
						break;
					}
				}
				mutex_unlock(&m->chan_lock);
				(void)mdev_sync_all_vas(m);
			}
			continue;
		}
		break;
	}

	if (need_pre_sync) {
		int pre_rc;
		bool pre_committed = false;
		bool hold_pending_for_evict = false;

		if (!list_empty(&staged_pres)) {
			struct vgpu_ce_staged_pre *sp, *sp_tmp;
			overlay_seq = pre_ticket.seq;
			mutex_lock(&m->pt_lock);
			list_for_each_entry_safe(sp, sp_tmp, &staged_pres, lnode) {
				u64 g_lo = (sp->h_pa >= m->slice.base) ? (sp->h_pa - m->slice.base) : 0ULL;

				sp->owner_seq = overlay_seq;
				sp->chan_idx = pre_sync_ci;
				sp->chan_incarnation = pre_ticket.incarnation;
				list_move_tail(&sp->lnode, &m->ce_pre_overlays);
				mdev_mark_pt_bytes_dirty(m, g_lo, sp->len);
			}
			mutex_unlock(&m->pt_lock);
		}
		{
			u64 tw = ktime_get_ns();

			if (READ_ONCE(m->ce_reconcile_pending) != 0u)
				wait_event_timeout(m->reconcile_wq,
						   READ_ONCE(m->ce_reconcile_pending) == 0u,
						   msecs_to_jiffies(2000));
			dbw_add(DBW_RECONCILE, tw);
			tw = ktime_get_ns();
			pre_rc = mdev_sync_all_vas(m);
			dbw_add(DBW_VAS_SYNC, tw);
		}

		mutex_lock(&m->chan_lock);
		if (pre_rc == 0 && m->mmu_flush_pending) {
			mutex_unlock(&m->chan_lock);
			pre_rc = mdev_sync_all_vas(m);
			mutex_lock(&m->chan_lock);
		}
		if (ring_db && pre_sync_ci < ARRAY_SIZE(m->chans)) {
			struct vgpu_guest_chan *pch = &m->chans[pre_sync_ci];
			bool vm_blocked = m->teardown_quarantined ||
					  (m->rel_fsm && vgpu_release_state(m->rel_fsm) != VGPU_REL_STATE_ACTIVE);
			bool owns_pending = (pch->active &&
					     pch->submit.incarnation == pre_ticket.incarnation &&
					     pch->pending_submit_seq == pre_ticket.seq);
			bool canceled = pch->pending_submit_canceled ||
					(m->dma_unmap_gen != pre_dma_gen);
			bool pb_ok = false;

			pre_ticket.required_mirror_epoch = m->mirror_epoch;
			pre_ticket.pre_sync_ok = (pre_rc == 0 && !m->mmu_flush_pending) ? 1u : 0u;
			pre_ticket.vm_quarantined = vm_blocked ? 1u : 0u;
			if (owns_pending && !canceled && !vm_blocked && pre_rc == 0 &&
			    !m->mmu_flush_pending &&
			    m->ce_reconcile_pending == 0u &&
			    pch->token_bound &&
			    pch->work_token == host_tok &&
			    pch->submit.lifecycle == VGPU_CHAN_LC_ACTIVE &&
			    pch->submit.incarnation == pre_ticket.incarnation &&
			    pre_ticket.seq > pch->submit.last_committed_seq &&
			    pch->submit.mirror_epoch >= pre_ticket.required_mirror_epoch)
				pb_ok = mdev_commit_staged_pbs(m, pch, &staged_pbs);
			else
				mdev_free_staged_pbs(&staged_pbs);
			if (cut_dbg)
				pr_warn("vgpu_rs[vm%u]: CUTDBG tok=0x%x pre-sync: pre_rc=%d own=%d can=%d blocked=%d flush=%d reconcile=%u pb_ok=%d\n",
					m->vm_id, host_tok, pre_rc, owns_pending, canceled, vm_blocked,
					m->mmu_flush_pending, m->ce_reconcile_pending, pb_ok);
			if (pb_ok &&
			    vgpu_chan_submit_commit_doorbell(&pch->submit, &pre_ticket) == 1u) {
				if (cut_dbg)
					pr_warn("vgpu_rs[vm%u]: CUTDBG tok=0x%x pre-sync: RING (put=%u)\n", m->vm_id, host_tok, pch->last_gp_put);
				pch->pending_submit_seq = 0ULL;
				pch->pending_submit_canceled = false;
				if (pch->is_ce_chan || pch->is_phys_ce || wait_ce)
					pch->ce_ever_rung = true;
				if (wait_ce && wait_ci == pre_sync_ci &&
				    pch->ce_dirty_put == wait_put &&
				    pch->ce_dirty_seq == wait_seq) {
					/* Publish overlay ownership, dirty state, and submission identity
					 * atomically under chan_lock BEFORE ringing, transferring sole
					 * ownership out of local `overlay_seq` so drain and waiter can
					 * never race on detachment (Astra R7 #8). */
					pch->ce_dirty_overlay_seq = overlay_seq;
					pch->ce_dirty_unapplied_pt = wait_ce_unapplied_pt;
					pch->ce_dirty_state = 1u;
					overlay_seq = 0ULL;
				}
				atomic_set(&m->doorbell_seen, 1);
				vgpu_rs_phys_write32(d, d->chip.reg_vf_doorbell, host_tok);
				pr_info_ratelimited("vgpu_rs[vm%u]: DIAG legacy RING htok=0x%x ci=%u cid=%u gr=%u\n",
						    m->vm_id, host_tok, pre_sync_ci, pch->cid, pch->has_gr_obj);
				pre_committed = true;
			} else {
				/* Sole-owner rollback: dma_unmap sets pending_submit_canceled
				 * WITHOUT releasing pending_submit_seq so no newer doorbell
				 * can start past unwritten work or get overwritten (Astra R4 #10). */
				if (owns_pending) {
					if (have_ce_rollback) {
						pch->last_gp_put = ce_orig_gp_put;
						pch->gp_pb_ext_base = ce_orig_pb_ext_base;
						mdev_ce_restore_regs(pch, &ce_orig_regs);
					}
					/* If speculative pre-sync overlays were published, keep
					 * pending_submit_seq held across eviction & reconciliation
					 * so admission stays blocked on this channel until the
					 * overlay is evicted or the VM is quarantined (Astra R6 #8). */
					if (overlay_seq) {
						hold_pending_for_evict = true;
					} else {
						pch->pending_submit_seq = 0ULL;
						pch->pending_submit_canceled = false;
					}
				}
				pr_warn_ratelimited("vgpu_rs[vm%u]: BLOCKED deferred DOORBELL tok=0x%x (pre_rc=%d inc=%llu/%llu lc=%u rec=%u ep=%llu/%llu own=%d can=%d pb=%d)\n",
						    m->vm_id, host_tok, pre_rc,
						    pre_ticket.incarnation, pch->submit.incarnation,
						    pch->submit.lifecycle, m->ce_reconcile_pending,
						    pch->submit.mirror_epoch, pre_ticket.required_mirror_epoch,
						    owns_pending ? 1 : 0, canceled ? 1 : 0, pb_ok ? 1 : 0);
				wait_ce = false;
			}
		} else {
			mdev_free_staged_pbs(&staged_pbs);
			wait_ce = false;
		}
		mutex_unlock(&m->chan_lock);
		if (!pre_committed && overlay_seq) {
			int ev_rc;
			mdev_detach_ce_pre_overlays(m, overlay_seq);
			overlay_seq = 0ULL;
			/* Re-sync from real guest VRAM to evict speculative overlay entries;
			 * quarantine if eviction or MMU flush fails (Astra R5/R6 #8). */
			ev_rc = mdev_sync_all_vas(m);
			mutex_lock(&m->chan_lock);
			if (ev_rc != 0) {
				if (m->rel_fsm)
					(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
				m->teardown_quarantined = true;
				pr_err("vgpu_rs[vm%u]: failed to evict aborted CE PT overlay rc=%d — quarantining\n",
				       m->vm_id, ev_rc);
			}
			if (hold_pending_for_evict && pre_sync_ci < ARRAY_SIZE(m->chans)) {
				struct vgpu_guest_chan *pch = &m->chans[pre_sync_ci];
				if (pch->active &&
				    pch->submit.incarnation == pre_ticket.incarnation &&
				    pch->pending_submit_seq == pre_ticket.seq) {
					pch->pending_submit_seq = 0ULL;
					pch->pending_submit_canceled = false;
				}
			}
			mutex_unlock(&m->chan_lock);
		}
	} else {
		mdev_free_staged_pbs(&staged_pbs);
		mdev_free_staged_pres(&staged_pres);
	}

	if (wait_ce) {
		bool gp_done = (wait_uaddr == 0ULL);
		/* Never treat an unresolved required semaphore as already done (Astra R2 #9). */
		bool sem_done = !wait_sem_required;
		u32 tries;
		u32 max_tries = wait_ce_unapplied_pt ? 2500u : 500u;
		u64 tw_ce = ktime_get_ns();
		u64 rf_ns = 0, gp_ns = 0, sem_ns = 0;
		u32 how = READ_ONCE(wait_ce_ramfc);
		bool sem_pending = false;
		const char *via = "userd";
		int pb = -1;

		for (tries = 0; tries < max_tries && (!gp_done || !sem_done); tries++) {
			if (!gp_done) {
				u32 gp_get = 0;
				if (!mdev_guest_mem_rw(m, wait_uaddr + 0x88u, wait_userd_sys, &gp_get, 4, false)) {
					u32 ahead = (gp_get + wait_entries - wait_put) % wait_entries;
					if (ahead < wait_entries / 2u) {
						gp_done = true;
						gp_ns = ktime_get_ns() - tw_ce;
					}
				}
			}
			/* USERD GP_GET can lag; note when the GPU's saved position got there */
			if (!gp_done && !rf_ns && wait_iaddr) {
				u32 rf = ~0u;

				if (!mdev_guest_mem_rw(m, wait_iaddr + 0x14u, wait_inst_sys, &rf, 4, false) &&
				    rf < wait_entries &&
				    (rf + wait_entries - wait_put) % wait_entries < wait_entries / 2u) {
					rf_ns = max_t(u64, ktime_get_ns() - tw_ce, 1ULL);
					if (how == 1u) {
						gp_done = true;
						via = "ramfc";
					}
				}
			}
			if (!gp_done && how == 2u &&
			    mdev_chan_ran_past(m, host_tok, wait_iaddr, wait_inst_sys, wait_put, wait_entries, &pb)) {
				gp_done = true;
				gp_ns = ktime_get_ns() - tw_ce;
				via = "pbdma";
			}
			if (!sem_done && wait_sem_valid) {
				u32 sv = 0;
				if (!mdev_guest_mem_rw(m, wait_sem_pa, wait_sem_sys, &sv, 4, false)) {
					if ((s32)(sv - wait_sem_val) >= 0) {
						sem_done = true;
						sem_ns = ktime_get_ns() - tw_ce;
						/* It is the last thing in the batch after its PT writes
						 * (a later one clears batch_sem_valid). Seen to change
						 * after the ring, so those writes are done. */
						if (!gp_done && how == 2u && sem_pending) {
							gp_done = true;
							via = "sem";
						}
					} else {
						sem_pending = true;
					}
				}
			}
			if (gp_done && sem_done)
				break;
			if (gp_done && !wait_ce_unapplied_pt && !wait_sem_required && tries >= 400u)
				break;
			if (tries < 250u)
				udelay(2);
			else
				usleep_range(50, 100);
		}
		dbw_add(DBW_WAIT_CE, tw_ce);
		if (ktime_get_ns() - tw_ce > 20ULL * NSEC_PER_MSEC)
			pr_info_ratelimited("vgpu_rs[vm%u]: WAITCE tok=0x%x %llu ms put=%u/%u gp=%d@%lluus ramfc@%lluus sem req=%d valid=%d done=%d@%lluus unapplied=%d via=%s\n",
					    m->vm_id, host_tok, (ktime_get_ns() - tw_ce) / 1000000ULL,
					    wait_put, wait_entries, gp_done, gp_ns / 1000ULL, rf_ns / 1000ULL,
					    wait_sem_required, wait_sem_valid, sem_done, sem_ns / 1000ULL,
					    wait_ce_unapplied_pt, via);
		{
			bool fully_done = (gp_done && sem_done);
			bool need_reconcile = false;
			/* Wait for async CE DMA writes to flush to VRAM when no WFI semaphore
			 * verified completion (prevents premature PRAMIN readback of stale zero PTEs). */
			if (fully_done && (!wait_sem_valid || tries <= 2u))
				usleep_range(800, 1200);
			mutex_lock(&m->chan_lock);
			/* Single-owner handoff shared with mdev_drain_inflight_ce_pt:
			 * only act if ce_dirty_state is still armed for this exact
			 * (incarnation, seq, put) (Astra R2 #9 & R7/R8 #8). */
			if (m->chans[wait_ci].active &&
			    m->chans[wait_ci].ce_dirty_state != 0u &&
			    m->chans[wait_ci].submit.incarnation == wait_incarnation &&
			    m->chans[wait_ci].ce_dirty_seq == wait_seq &&
			    m->chans[wait_ci].token_bound &&
			    m->chans[wait_ci].work_token == host_tok &&
			    m->chans[wait_ci].ce_dirty_put == wait_put) {
				struct vgpu_guest_chan *ch = &m->chans[wait_ci];
				bool keep_dirty = false;
				bool unapp = ch->ce_dirty_unapplied_pt || wait_ce_unapplied_pt;
				u64 owned_ov = ch->ce_dirty_overlay_seq;
				if (!fully_done) {
					mdev_chan_mark_dirty_set(m, ch);
					if (wait_sem_required && !wait_sem_valid) {
						/* Unresolved semaphore VA: retain channel dirty armed rather
						 * than weakening to a GP_GET-only queue entry (Astra R2 #9). */
						ch->ce_dirty_full = true;
						ch->ce_dirty_why |= BIT(VGPU_PT_FULL_CE_HELD);
						ch->ce_dirty_unapplied_pt = unapp;
						keep_dirty = true;
					} else if (!mdev_push_pending_fence(m, wait_ci,
									    wait_incarnation,
									    wait_uaddr, wait_userd_sys,
									    wait_entries, wait_put,
									    wait_sem_valid, wait_sem_pa,
									    wait_sem_sys, wait_sem_val,
									    ch->ce_dirty_full,
									    ch->ce_dirty_pages, ch->ce_dirty_cnt,
									    owned_ov, unapp,
									    ch->ce_dirty_exact ? mdev_chan_ex_live(m, ch) : NULL)) {
						ch->ce_dirty_full = true;
						ch->ce_dirty_why |= BIT(VGPU_PT_FULL_CE_HELD);
						ch->ce_dirty_unapplied_pt = unapp;
						keep_dirty = true;
					}
					if (ch->ce_dirty_bar) {
						atomic_inc(&m->bar_tlb_gen);
						mdev_bar1_mark_dirty(m);
					}
				}
				if (!keep_dirty) {
					/* Route completion overlay & unapplied-PT retirement through the
					 * single unified helper shared with drain and shadow paths
					 * (Astra PR #4 Round-3 #3 & Round-4 M1). */
					if (fully_done) {
						need_reconcile = mdev_consume_completed_dirty_owner_locked(
								m, ch, wait_ce_unapplied_pt);
					} else {
						ch->ce_dirty_overlay_seq = 0ULL;
						ch->ce_dirty_unapplied_pt = false;
						ch->ce_dirty_state = 0u;
						ch->ce_sem_valid = false;
						ch->ce_dirty_bar = false;
						ch->ce_dirty_full = false;
						ch->ce_dirty_exact = false;
						ch->ce_dirty_why = 0u;
						ch->ce_dirty_cnt = 0u;
					}
				}
			}
			mutex_unlock(&m->chan_lock);
			if (need_reconcile)
				mdev_finish_ce_reconcile(m, 1u);
		}
	}
	if (overlay_seq) {
		mdev_detach_ce_pre_overlays(m, overlay_seq);
		overlay_seq = 0ULL;
	}
	(void)wait_ce_touched_pt;
}

/* A batch cut at a SYNC_WAIT entry (see mdev_translate_ce_gpfifo) leaves entries
 * the guest has published but we have not committed, and the guest will not ring
 * again for them. Wait until the GPU has fetched what was committed, as the
 * SYNC_WAIT asks, then handle the rest. */
static unsigned int gpget_watch_ms;
module_param(gpget_watch_ms, uint, 0644);
MODULE_PARM_DESC(gpget_watch_ms, "DIAG: after a cut wait gives up, sample USERD/RAMFC GP_GET for this many ms (0=off)");

/* GPWATCH: dump USERD GP_GET/GP_PUT and the first 8 RAMFC words of the channel
 * instance block (the GPU's saved channel state), unconditionally (rare path). */
static void gpw_dump(struct vgpu_rs_mdev *m, u32 tok, const char *what,
		     u64 uaddr, bool sys, u64 iaddr, bool isys)
{
	u32 ug = ~0u, up = ~0u, rf[8];
	int i;

	memset(rf, 0xff, sizeof(rf));
	if (uaddr) {
		(void)mdev_guest_mem_rw(m, uaddr + 0x88u, sys, &ug, 4, false);
		(void)mdev_guest_mem_rw(m, uaddr + 0x8cu, sys, &up, 4, false);
	}
	if (iaddr)
		for (i = 0; i < 8; i++)
			(void)mdev_guest_mem_rw(m, iaddr + 4u * i, isys, &rf[i], 4, false);
	pr_warn("vgpu_rs[vm%u]: GPWATCH tok=0x%x %s USERD get=%u put=%u inst=0x%llx sys=%d RAMFC %08x %08x %08x %08x %08x %08x %08x %08x\n",
		m->vm_id, tok, what, ug, up, iaddr, isys, rf[0], rf[1], rf[2], rf[3], rf[4], rf[5], rf[6], rf[7]);
}

static void mdev_handle_legacy_doorbell(struct vgpu_rs_mdev *m, u32 host_tok)
{
	u32 rounds;

	for (rounds = 0; rounds < 64u; rounds++) {
		u64 uaddr = 0ULL, tw, iaddr = 0ULL;
		bool rf_done = false;
		u32 put = 0u, entries = 0u, ci, tries;
		bool sys = false, more = false, isys = false;

		mdev_handle_legacy_doorbell_once(m, host_tok);

		mutex_lock(&m->chan_lock);
		for (ci = 0; ci < m->chan_hi_water; ci++) {
			struct vgpu_guest_chan *ch = &m->chans[ci];

			if (ch->active && ch->token_bound && ch->work_token == host_tok) {
				more = ch->ce_cut_more;
				ch->ce_cut_more = false;
				uaddr = ch->userd_active ? ch->userd_active : ch->userd_base;
				sys = ch->userd_is_sys;
				iaddr = ch->inst_base;
				isys = ch->inst_is_sys;
				put = ch->last_gp_put;
				entries = ch->gp_entries ? ch->gp_entries : 1024u;
				break;
			}
		}
		mutex_unlock(&m->chan_lock);
		if (!more)
			return;
		/* Wait for the GPU to reach the committed end. Under load the prefix can
		 * take far longer than 200 ms (the first try gave up there), so keep
		 * waiting while GP_GET moves; give up after 500 ms without progress or
		 * 10 s in all. */
		tw = ktime_get_ns();
		gpw_dump(m, host_tok, "start", uaddr, sys, iaddr, isys);
		{
			u32 last_get = ~0u, last_seen_put = put;
			u64 t_prog = tw;

			if (uaddr)
				(void)mdev_guest_mem_rw(m, uaddr + 0x8cu, sys, &last_seen_put, 4, false);

			for (tries = 0; uaddr && !fatal_signal_pending(current); tries++) {
				u32 gp_get = 0u;
				u64 now = ktime_get_ns();

				if (!mdev_guest_mem_rw(m, uaddr + 0x88u, sys, &gp_get, 4, false)) {
					u32 rf_get = ~0u;

					if (gp_get == put)
						break;
					/* USERD GP_GET lags the GPU by up to seconds (GPWATCH,
					 * 2026-12-22); the RAMFC copy in the instance block is the
					 * GPU's own saved position. The GPU may run past the cut
					 * (it reads the guest's GP_PUT), so accept anything in
					 * [put, guest GP_PUT]. */
					if (iaddr &&
					    !mdev_guest_mem_rw(m, iaddr + 0x14u, isys, &rf_get, 4, false) &&
					    rf_get < entries &&
					    ((rf_get + entries - gp_get) % entries) >= ((put + entries - gp_get) % entries) &&
					    ((rf_get + entries - gp_get) % entries) <= ((last_seen_put + entries - gp_get) % entries)) {
						rf_done = true;
						break;
					}
					if (gp_get != last_get) {
						last_get = gp_get;
						t_prog = now;
					}
				}
				if (now - t_prog > 500ULL * NSEC_PER_MSEC ||
				    now - tw > 10ULL * NSEC_PER_SEC)
					break;
				usleep_range(200, 300);
			}
		}
		pr_warn("vgpu_rs[vm%u]: tok=0x%x prefix up to %u: waited %llu ms (%u polls), %s, scanning the rest\n",
			m->vm_id, host_tok, put, (ktime_get_ns() - tw) / 1000000ULL, tries,
			rf_done ? "GPU reached it (RAMFC)" : "gave up");
		gpw_dump(m, host_tok, "giveup", uaddr, sys, iaddr, isys);
		if (gpget_watch_ms) {
			/* GPWATCH: keep sampling after giving up, log every change */
			u32 g0 = 0u, f0 = 0u, g, f;
			u64 t0 = ktime_get_ns();

			(void)mdev_guest_mem_rw(m, uaddr + 0x88u, sys, &g0, 4, false);
			if (iaddr)
				(void)mdev_guest_mem_rw(m, iaddr + 0x14u, isys, &f0, 4, false);
			while (ktime_get_ns() - t0 < (u64)gpget_watch_ms * NSEC_PER_MSEC) {
				g = g0; f = f0;
				(void)mdev_guest_mem_rw(m, uaddr + 0x88u, sys, &g, 4, false);
				if (iaddr)
					(void)mdev_guest_mem_rw(m, iaddr + 0x14u, isys, &f, 4, false);
				if (g != g0 || f != f0) {
					pr_warn("vgpu_rs[vm%u]: GPWATCH tok=0x%x +%llu ms USERD GP_GET %u->%u RAMFC[0x14] %u->%u (cut %u)\n",
						m->vm_id, host_tok, (ktime_get_ns() - tw) / 1000000ULL, g0, g, f0, f, put);
					g0 = g; f0 = f;
				}
				usleep_range(500, 1000);
			}
			gpw_dump(m, host_tok, "watch-end", uaddr, sys, iaddr, isys);
		}
		dbw_add(DBW_CUT_POLL, tw);
	}
}

static void mdev_handle_doorbell(struct vgpu_rs_mdev *m, u32 off, u32 guest_tok);

/* Posted doorbells. A doorbell on real hardware is a posted write; handling it
 * inline keeps the ringing guest vCPU stuck for as long as we scan or wait (PROF
 * max 0.1-0.6 s, once 30.85 s). With db_async the write hands the doorbell to a
 * per-token work item and returns. Tokens run in parallel, as doorbells from
 * different vCPUs did; one token's doorbells run in order. A single shared
 * queue deadlocked (2026-12-21): a doorbell waiting on our shadow CE job blocked
 * the other channel's doorbell that the job needed. */
static bool db_async;
module_param(db_async, bool, 0644);
MODULE_PARM_DESC(db_async, "Handle guest doorbells in a work item instead of inside the trapped BAR write (experimental, default off)");

static atomic64_t db_async_posted = ATOMIC64_INIT(0);
static atomic64_t db_async_merged = ATOMIC64_INIT(0);
static atomic64_t db_async_full = ATOMIC64_INIT(0);
static atomic64_t db_async_max_q_ns = ATOMIC64_INIT(0);

static int db_async_stats_get(char *buf, const struct kernel_param *kp)
{
	return sysfs_emit(buf, "posted=%lld merged=%lld full=%lld max_handle_us=%lld\n",
			  (long long)atomic64_read(&db_async_posted),
			  (long long)atomic64_read(&db_async_merged),
			  (long long)atomic64_read(&db_async_full),
			  (long long)atomic64_read(&db_async_max_q_ns) / 1000);
}
static const struct kernel_param_ops db_async_stats_ops = { .get = db_async_stats_get };
module_param_cb(db_async_stats, &db_async_stats_ops, NULL, 0444);

static bool mdev_post_doorbell(struct vgpu_rs_mdev *m, u32 off, u32 guest_tok)
{
	struct vgpu_db_slot *sl = NULL, *fr = NULL;
	unsigned long flags;
	bool queue = false, posted = true;
	u32 i;

	if (!READ_ONCE(db_async) || READ_ONCE(m->rescan_work_stop))
		return false;
	spin_lock_irqsave(&m->db_q_lock, flags);
	for (i = 0; i < ARRAY_SIZE(m->db_slot); i++) {
		struct vgpu_db_slot *x = &m->db_slot[i];

		if (x->used && x->tok == guest_tok && x->off == off) {
			sl = x;
			break;
		}
		if (!fr && (!x->used || !x->busy))
			fr = x;
	}
	if (sl && sl->busy) {
		/* The running handler reads GP_PUT again when it loops. */
		sl->again = true;
		atomic64_inc(&db_async_merged);
	} else {
		if (!sl)
			sl = fr;
		if (sl) {
			sl->used = true;
			sl->tok = guest_tok;
			sl->off = off;
			sl->busy = true;
			sl->again = false;
			queue = true;
			atomic64_inc(&db_async_posted);
		} else {
			posted = false;
			atomic64_inc(&db_async_full);
		}
	}
	spin_unlock_irqrestore(&m->db_q_lock, flags);
	if (queue)
		queue_work(system_unbound_wq, &sl->w);
	return posted;
}

void mdev_db_work_fn(struct work_struct *work)
{
	struct vgpu_db_slot *sl = container_of(work, struct vgpu_db_slot, w);
	struct vgpu_rs_mdev *m = sl->m;

	for (;;) {
		unsigned long flags;
		u64 t0 = ktime_get_ns(), dt;
		s64 old;
		bool again;

		if (!READ_ONCE(m->rescan_work_stop))
			mdev_handle_doorbell(m, sl->off, sl->tok);
		dt = ktime_get_ns() - t0;
		old = atomic64_read(&db_async_max_q_ns);
		while ((s64)dt > old && !atomic64_try_cmpxchg(&db_async_max_q_ns, &old, (s64)dt))
			;
		spin_lock_irqsave(&m->db_q_lock, flags);
		again = sl->again && !READ_ONCE(m->rescan_work_stop);
		sl->again = false;
		if (!again)
			sl->busy = false;
		spin_unlock_irqrestore(&m->db_q_lock, flags);
		if (!again)
			return;
	}
}

void mdev_db_cancel_all(struct vgpu_rs_mdev *m)
{
	u32 i;

	for (i = 0; i < ARRAY_SIZE(m->db_slot); i++)
		cancel_work_sync(&m->db_slot[i].w);
	for (i = 0; i < ARRAY_SIZE(m->db_slot); i++) {
		m->db_slot[i].busy = false;
		m->db_slot[i].again = false;
		m->db_slot[i].used = false;
	}
}

static void mdev_handle_doorbell_inner(struct vgpu_rs_mdev *m, u32 off, u32 guest_tok);
static bool db_trace;
module_param(db_trace, bool, 0644);
MODULE_PARM_DESC(db_trace, "Log every guest doorbell with its handling time (debug)");

static void mdev_handle_doorbell(struct vgpu_rs_mdev *m, u32 off, u32 guest_tok)
{
	u64 t0 = ktime_get_ns();

	mdev_handle_doorbell_inner(m, off, guest_tok);
	if (READ_ONCE(db_trace)) {
		u32 htok = 0;

		mutex_lock(&m->map_lock);
		vgpu_tokenmap_lookup(m->tmap, m->vm_id, m->generation, guest_tok, &htok);
		mutex_unlock(&m->map_lock);
		pr_info("vgpu_rs[vm%u]: TRACE db gtok=0x%x htok=0x%x took_us=%llu\n",
			m->vm_id, guest_tok, htok, (ktime_get_ns() - t0) / 1000ULL);
	}
}

static void mdev_handle_doorbell_inner(struct vgpu_rs_mdev *m, u32 off, u32 guest_tok)
{
	u32 host_tok = 0;
	int tlk_rc;
	u64 db_t0 = ktime_get_ns();

	/* Gate admission AND account this doorbell in active_doorbells BEFORE
	 * preliminary BAR1/VAS sync so teardown cannot race hardware programming
	 * after dropping chan_lock for root FREE (Astra R4 #4, R11 #10). */
	mdev_lat_note(m, 'D', 0);
	if (!mdev_doorbell_enter(m)) {
		pr_warn_ratelimited("vgpu_rs[vm%u]: BLOCKED DOORBELL tok=0x%x (admission closed / quarantined)\n",
				    m->vm_id, guest_tok);
		return;
	}

	if (mdev_bar1_needs_sync(m) && mdev_sync_bar1_hw(m) != 0) {
		pr_err_ratelimited("vgpu_rs[vm%u]: BLOCKED DOORBELL tok=0x%x (BAR1 sync/flush failed)\n",
				   m->vm_id, guest_tok);
		goto doorbell_out;
	}
	/* Wait for any in-flight post-CE overlay-detach reconciliation before
	 * preliminary VAS sync so siblings sharing a VAS never see stale overlays (Astra R8 #8). */
	if (READ_ONCE(m->ce_reconcile_pending) != 0u)
		wait_event_timeout(m->reconcile_wq,
				   READ_ONCE(m->ce_reconcile_pending) == 0u,
				   msecs_to_jiffies(2000));
	mdev_mark_bar1_mapped_pts_dirty(m);
	/* DEBUG (force_pt_resync=1): re-read every mirrored guest PT page before each
	 * doorbell, to test whether a stale mirror comes from missed change detection. */
	if (READ_ONCE(force_pt_resync))
		mdev_mark_pt_full_resync(m, BIT(VGPU_PT_FULL_DEBUG));

	mutex_lock(&m->map_lock);
	tlk_rc = vgpu_tokenmap_lookup(m->tmap, m->vm_id, m->generation,
				      guest_tok, &host_tok);
	mutex_unlock(&m->map_lock);

	{
		int vas_rc = (tlk_rc == VGPU_OK)
			? mdev_sync_vas_for_doorbell(m, host_tok)
			: mdev_sync_all_vas(m);
		if (vas_rc != 0) {
			pr_err_ratelimited("vgpu_rs[vm%u]: BLOCKED DOORBELL tok=0x%x (VAS sync/MMU flush failed rc=%d)\n",
					   m->vm_id, guest_tok, vas_rc);
			goto doorbell_out;
		}
	}

	if (tlk_rc != VGPU_OK)
		tlk_rc = mdev_bind_doorbell_token(m, guest_tok, &host_tok);

	{
		static atomic_t db_diag_n = ATOMIC_INIT(0);

		if (atomic_inc_return(&db_diag_n) <= 400)
			pr_info("vgpu_rs[vm%u]: DIAG doorbell off=0x%x gtok=0x%x tlk_rc=%d htok=0x%x shadow=%d\n",
				m->vm_id, off, guest_tok, tlk_rc, host_tok,
				(tlk_rc == VGPU_OK && mdev_is_shadow_token(m, host_tok)) ? 1 : 0);
	}

	if (tlk_rc == VGPU_OK && mdev_is_shadow_token(m, host_tok)) {
		u64 tw = ktime_get_ns();

		mdev_handle_shadow_ce_doorbell(m, host_tok, false, 0u, 0ULL, 0ULL);
		dbw_add(DBW_SHADOW_CE, tw);
	} else if (tlk_rc == VGPU_OK) {
		u32 sib_toks[8];
		bool sib_need_sync[8];
		u32 sib_cnt = 0u;

		mdev_handle_legacy_doorbell(m, host_tok);
		/* Multi-subcontext TSGs on Blackwell (e.g., Vulkan 3D + Compute sibling
		 * channels sharing a TSG) may ring a single sibling's work submit token;
		 * forward any active, mirrored, non-shadow sibling in the same TSG
		 * whose guest GP_PUT advanced through the same Verus-gated legacy path. */
		if (mdev_is_v3(m)) {
			u32 ci, hp_match = 0u, hc_match = 0u;
			u8 rung_pdb[8] = { 0 };
			bool rung_pdb_valid = false;

			mutex_lock(&m->chan_lock);
			for (ci = 0; ci < m->chan_hi_water; ci++) {
				struct vgpu_guest_chan *c = &m->chans[ci];
				if (c->active && c->token_bound && c->work_token == host_tok &&
				    c->hp != c->h_dev) {
					unsigned long pflags;

					hp_match = c->hp;
					hc_match = c->hc;
					spin_lock_irqsave(&m->pdb_lock, pflags);
					rung_pdb_valid = c->guest_pdb_valid;
					if (rung_pdb_valid)
						memcpy(rung_pdb, c->guest_pdb, sizeof(rung_pdb));
					spin_unlock_irqrestore(&m->pdb_lock, pflags);
					break;
				}
			}
			if (hp_match != 0u) {
				for (ci = 0; ci < m->chan_hi_water && sib_cnt < ARRAY_SIZE(sib_toks); ci++) {
					struct vgpu_guest_chan *s = &m->chans[ci];
					u64 uaddr;
					u32 cur_put = 0u;

					if (!s->active || !s->token_bound || s->shadow ||
					    s->is_phys_ce || !s->mirror_installed ||
					    s->hp != hp_match || s->hc != hc_match ||
					    s->work_token == host_tok)
						continue;
					uaddr = s->userd_active ? s->userd_active : s->userd_base;
					if (!uaddr)
						continue;
					if (mdev_guest_mem_rw(m, uaddr + 0x8cu,
							      s->userd_is_sys, &cur_put, 4, false) == 0 &&
					    cur_put != s->last_gp_put) {
						unsigned long pflags;
						bool same_pdb;

						spin_lock_irqsave(&m->pdb_lock, pflags);
						same_pdb = rung_pdb_valid && s->guest_pdb_valid &&
							(memcmp(s->guest_pdb, rung_pdb, sizeof(rung_pdb)) == 0);
						spin_unlock_irqrestore(&m->pdb_lock, pflags);
						sib_toks[sib_cnt] = s->work_token;
						sib_need_sync[sib_cnt] = !same_pdb;
						sib_cnt++;
					}
				}
			}
			mutex_unlock(&m->chan_lock);
			for (ci = 0; ci < sib_cnt; ci++) {
				if (sib_need_sync[ci]) {
					int sib_vas_rc = mdev_sync_vas_for_doorbell(m, sib_toks[ci]);
					if (sib_vas_rc != 0) {
						pr_err_ratelimited("vgpu_rs[vm%u]: BLOCKED SIBLING DOORBELL tok=0x%x (VAS sync/MMU flush failed rc=%d)\n",
								   m->vm_id, sib_toks[ci], sib_vas_rc);
						continue;
					}
				}
				mdev_handle_legacy_doorbell(m, sib_toks[ci]);
			}
		}
	} else {
		static u32 unmap_dump = 0;
		pr_info_ratelimited("vgpu_rs[vm%u]: DOORBELL off=0x%x tok=0x%x (unmapped — blocked)\n",
				    m->vm_id, off, guest_tok);
		if (unmap_dump++ == 0u)
			mdev_dump_active_chans(m);
	}
	{
		u64 db_dt_ns = ktime_get_ns() - db_t0;

		dbw_add(DBW_TOTAL, db_t0);
		if (!atomic_read(&vgpu_rs_boost_work_seen))
			atomic_set(&vgpu_rs_boost_work_seen, 1);
		atomic64_inc(&m->prof_db_ops);
		atomic64_add(db_dt_ns, &m->prof_db_ns);
		vgpu_db_lat_record(&m->prof_db_lat, db_dt_ns);
	}
doorbell_out:
	mdev_doorbell_exit(m);
}


/*
 * frts_follow: a 62x guest driver moves its FRTS/WPR2 layout down after a failed boot (registry
 * counter RmGspBootInitialShift) and then checks WPR2_ADDR_LO against the offset it asked FWSEC
 * for. The guest loads FWSEC into the GSP falcon by DMA from its own RAM; the data image carries
 * the FRTS command { READ_VBIOS_DESC {1, 24, 0, 0, 2}, FRTS_REGION_DESC {1, 20, offset4K, 0x100,
 * 2} }. Read it when the guest starts the falcon and hand offset4K to the BAR0 model, which
 * reports WPR2 there. Nothing found or frts_follow=0: the model keeps "VRAM - 2 MiB" as before.
 */
static bool frts_follow = true;
module_param(frts_follow, bool, 0644);
MODULE_PARM_DESC(frts_follow, "report guest WPR2 at the FRTS offset the guest requested (default 1)");

static void mdev_fwsec_note(struct vgpu_rs_mdev *m, u32 off, u32 val)
{
	static const u32 pat[] = { 1, 24, 0, 0, 0, 2, 1, 20 };
	u32 *buf, len, i, k, off4k = 0;

	switch (off) {
	case 0x00110110u: /* DMATRFBASE: source address >> 8 */
		m->fwsec_trfbase = val;
		return;
	case 0x0011011cu: /* DMATRFFBOFFS */
		m->fwsec_trffboffs = val;
		return;
	case 0x00110118u: /* DMATRFCMD: bit 4 = code (IMEM); clear = data (DMEM) */
		if (val & 0x10u)
			return;
		if (m->fwsec_dmem_gpa != ((u64)m->fwsec_trfbase << 8)) {
			m->fwsec_dmem_gpa = (u64)m->fwsec_trfbase << 8;
			m->fwsec_dmem_len = 0;
		}
		if (m->fwsec_trffboffs < 0x10000u && m->fwsec_trffboffs + 0x100u > m->fwsec_dmem_len)
			m->fwsec_dmem_len = m->fwsec_trffboffs + 0x100u;
		return;
	case 0x00110100u: /* CPUCTL */
		break;
	default:
		return;
	}
	if (!(val & 0x2u)) /* STARTCPU */
		return;
	len = m->fwsec_dmem_len;
	if (READ_ONCE(frts_follow) && m->fwsec_dmem_gpa && len >= 0x100u && len <= 0x10000u) {
		buf = kvmalloc(len, GFP_KERNEL);
		if (buf && !vfio_dma_rw(&m->vdev, m->fwsec_dmem_gpa, buf, len, false)) {
			for (i = 0; i + 11 <= len / 4 && !off4k; i++) {
				for (k = 0; k < ARRAY_SIZE(pat); k++)
					if (le32_to_cpu(buf[i + k]) != pat[k])
						break;
				if (k == ARRAY_SIZE(pat) && le32_to_cpu(buf[i + 9]) == 0x100u &&
				    le32_to_cpu(buf[i + 10]) == 2u)
					off4k = le32_to_cpu(buf[i + 8]);
			}
		}
		kvfree(buf);
	}
	if (off4k) {
		unsigned long flags;

		pr_info("vgpu_rs[vm%u]: guest FWSEC-FRTS asks for region at 0x%llx (dmem gpa=0x%llx len=0x%x)\n",
			m->vm_id, (u64)off4k << 12, m->fwsec_dmem_gpa, len);
		spin_lock_irqsave(&m->bar0_lock, flags);
		vgpu_guest_bar0_set_frts_request(m->bar0_model, off4k);
		spin_unlock_irqrestore(&m->bar0_lock, flags);
	}
	m->fwsec_dmem_gpa = 0;
	m->fwsec_dmem_len = 0;
}
void mdev_bar0_write(struct vgpu_rs_mdev *m, u32 off, const void *src, size_t count)
{
	if (src && count) {
		u32 value = 0;
		memcpy(&value, src, min_t(size_t, count, sizeof(value)));
		mdev_trace_guest_runlist_mmio(m, true, off, value, count, 0, false);
	}

	/* 1. MSI-X table */
	{
		u32 msix_tbl_off = mdev_is_zero_fb(m) ? VGPU_MDEV_MSIX_TBL_OFF_GB20B : VGPU_MDEV_MSIX_TBL_OFF;
		u32 msix_tbl_sz = mdev_max_irqs(m) * 16u;

		if (off >= msix_tbl_off && off + count <= msix_tbl_off + msix_tbl_sz) {
			unsigned long irq_flags;
			spin_lock_irqsave(&m->irq_lock, irq_flags);
			memcpy((u8 *)m->msix_table + (off - msix_tbl_off), src, count);
			spin_unlock_irqrestore(&m->irq_lock, irq_flags);
			mdev_msix_flush_pending(m);
			return;
		}
	}

	/* 2. NV_PCFG mirror writes */
	{
		u32 pcfg_off = mdev_pcfg_off(m);
		if (off >= pcfg_off &&
		    off + count <= pcfg_off + VGPU_MDEV_PCFG_SIZE) {
			mdev_cfg_write_bytes(m, off - pcfg_off, src, count);
			return;
		}
	}

	/* 3. PRAMIN window writes -> real RTX 3090 VRAM slice or guest sysmem! */
	if (off >= VGPU_MDEV_PRAMIN_OFF &&
	    off + count <= VGPU_MDEV_PRAMIN_OFF + VGPU_MDEV_PRAMIN_SIZE) {
		mdev_pramin_rw(m, off - VGPU_MDEV_PRAMIN_OFF, (void *)src, count, true);
		return;
	}

	if (count == 4 && off == 0x0008c300u) {
		m->xp_cya1 = get_unaligned_le32(src);
		m->xp_cya1_init = true;
		return;
	}
	if (count == 4 && off == 0x00001704u) {
		u32 bval = get_unaligned_le32(src);
		if ((bval & 0x80000000u) && mdev_doorbell_enter(m)) {
			mdev_bar1_mark_dirty(m);
			(void)mdev_sync_bar1_hw(m);
			mdev_doorbell_exit(m);
		}
	}
	if (count == 4 && off == 0x00100cb8u) {
		if (mdev_doorbell_enter(m)) {
			(void)mdev_sync_bar1_hw(m);
			mdev_doorbell_exit(m);
		}
	}
	/* 3b. FWSEC-FRTS: follow the region the guest asked for (see mdev_fwsec_note) */
	if (count == 4 && (off & ~0x3fu) == 0x00110100u)
		mdev_fwsec_note(m, off, get_unaligned_le32(src));
	/* 4. Pure-Rust GA102/GB202 GuestBar0Model */
	if (count == 4 && (off & 3u) == 0) {
		struct vgpu_guest_trap_action act;
		unsigned long flags;
		u32 val = get_unaligned_le32(src);
		u64 reset_gen = 0ULL;

		memset(&act, 0, sizeof(act));
		spin_lock_irqsave(&m->bar0_lock, flags);
		if (mdev_irq_ring_reg(off))
			mdev_irq_ring_note(m, 'W', off, val);
		vgpu_guest_bar0_write32(m->bar0_model, off, val, &act);
		if (act.kind == VGPU_TRAP_BOOTER_LOADED) {
			m->pending_gb202_cot = false;
			WRITE_ONCE(m->pending_rmargs_gpa, act.arg_u64);
		} else if (act.kind == VGPU_TRAP_GB202_COT_BOOT) {
			m->pending_gb202_cot = true;
			WRITE_ONCE(m->pending_rmargs_gpa, act.arg_u64);
		} else if (act.kind == VGPU_TRAP_BOOTER_UNLOADED) {
			m->pending_gb202_cot = false;
			WRITE_ONCE(m->pending_rmargs_gpa, 0ULL);
			reset_gen = m->reset_req_gen + 1ULL;
			WRITE_ONCE(m->reset_req_gen, reset_gen);
		}
		spin_unlock_irqrestore(&m->bar0_lock, flags);

		switch (act.kind) {
		case VGPU_TRAP_RAISE_MSIX0:
			mdev_inject_irq(m, 0);
			break;
		case VGPU_TRAP_GSP_IRQ_RETRIGGER:
			atomic64_inc(&ir_retrig);
			if (!act.arg_u32)
				break;
			atomic64_inc(&ir_retrig_pend);
			if (!READ_ONCE(irq_rearm))
				break;
			spin_lock_irqsave(&m->bar0_lock, flags);
			vgpu_guest_bar0_raise_gsp_irq(m->bar0_model);
			spin_unlock_irqrestore(&m->bar0_lock, flags);
			mdev_inject_irq(m, 0);
			break;
		case VGPU_TRAP_TOP_IRQ_REARM:
			atomic64_inc(&ir_top_pend);
			if (READ_ONCE(irq_rearm))
				mdev_inject_irq(m, 0);
			break;
		case VGPU_TRAP_BOOTER_LOADED:
			pr_info("vgpu_rs[vm%u]: guest Booter Load -> rmargs_gpa=0x%llx\n",
				m->vm_id, act.arg_u64);
			atomic_set(&m->gsp_kick, 1);
			wake_up_interruptible(&m->gsp_wq);
			break;
		case VGPU_TRAP_GB202_COT_BOOT:
			pr_info("vgpu_rs[vm%u]: guest GB202 FSP-COT boot -> boot_params_gpa=0x%llx\n",
				m->vm_id, act.arg_u64);
			atomic_set(&m->gsp_kick, 1);
			wake_up_interruptible(&m->gsp_wq);
			break;
		case VGPU_TRAP_BOOTER_UNLOADED:
			pr_info("vgpu_rs[vm%u]: guest Booter Unload -> cold reset\n", m->vm_id);
			wake_up_interruptible(&m->gsp_wq);
			if (m->gsp_thread)
				(void)wait_event_timeout(m->reset_wq,
							 READ_ONCE(m->reset_done_gen) >= reset_gen,
							 msecs_to_jiffies(5000));
			break;
		case VGPU_TRAP_GSP_QUEUE_KICK:
			atomic_set(&m->gsp_kick, 1);
			wake_up_interruptible(&m->gsp_wq);
			break;
		case VGPU_TRAP_MMU_INVALIDATE:
			/* Join the same admission/drain barrier as doorbells so teardown
			 * cannot race BAR1/VAS hardware sync (Astra R5 #4, R11 #10). */
			if (mdev_doorbell_enter(m)) {
				(void)mdev_sync_bar1_hw(m);
				mdev_mark_bar1_mapped_pts_dirty(m);
				(void)mdev_sync_all_vas(m);
				mdev_doorbell_exit(m);
			}
			break;
		case VGPU_TRAP_DOORBELL:
			if (!mdev_post_doorbell(m, off, act.arg_u32))
				mdev_handle_doorbell(m, off, act.arg_u32);
			break;
		default:
			break;
		}
	}
}

/* Translate a BAR1 or BAR3 (BAR2) guest MMIO read/write through its GMMU v2
 * page table, selecting flat mode vs page-table walk from one atomic bar_root_lock
 * state snapshot (Astra #21 & R8/R9 #3). */
/* bar_xlate_cache: guest byte-wise memsets into BAR3 (~53k single-byte
 * writes per program start, 2026-12-21) each paid a full guest GMMU walk. Cache the last
 * page translation per BAR, valid while bar_tlb_gen / bar_root_epoch / root are unchanged
 * (the same rule the hardware TLB follows). Default off for A/B. */
static bool bar_xlate_cache;
module_param(bar_xlate_cache, bool, 0644);
MODULE_PARM_DESC(bar_xlate_cache, "Cache the last BAR1/BAR3 page translation (default off)");
static atomic64_t bar_xc_hit = ATOMIC64_INIT(0), bar_xc_miss = ATOMIC64_INIT(0);
static int bar_xc_stats_get(char *buf, const struct kernel_param *kp)
{
	return sysfs_emit(buf, "hit %lld miss %lld\n", (long long)atomic64_read(&bar_xc_hit),
			  (long long)atomic64_read(&bar_xc_miss));
}
static int bar_xc_stats_set(const char *val, const struct kernel_param *kp)
{
	atomic64_set(&bar_xc_hit, 0);
	atomic64_set(&bar_xc_miss, 0);
	return 0;
}
static const struct kernel_param_ops bar_xc_stats_ops = { .get = bar_xc_stats_get, .set = bar_xc_stats_set };
module_param_cb(bar_xlate_stats, &bar_xc_stats_ops, NULL, 0644);

static atomic64_t g_ap_ops[2], g_ap_ns[2];
static int ap_stats_get(char *buf, const struct kernel_param *kp)
{
	int i, n = 0;

	for (i = 0; i < 2; i++) {
		long long o = atomic64_read(&g_ap_ops[i]), t = atomic64_read(&g_ap_ns[i]);

		n += sysfs_emit_at(buf, n, "%s ops %lld total_ms %lld avg_ns %lld\n", i ? "bar1" : "bar3",
				   o, t / 1000000LL, o ? t / o : 0LL);
	}
	return n;
}
static int ap_stats_set(const char *val, const struct kernel_param *kp)
{
	int i;

	for (i = 0; i < 2; i++) {
		atomic64_set(&g_ap_ops[i], 0);
		atomic64_set(&g_ap_ns[i], 0);
	}
	return 0;
}
static const struct kernel_param_ops ap_stats_ops = { .get = ap_stats_get, .set = ap_stats_set };
module_param_cb(bar_ap_stats, &ap_stats_ops, NULL, 0644);

void mdev_bar_aperture_rw(struct vgpu_rs_mdev *m, bool is_bar1, u64 off,
				 void *buf, size_t count, bool write,
				 atomic64_t *ops_cnt, atomic64_t *ns_cnt)
{
	size_t done = 0;
	u64 t0 = ktime_get_ns();

	if (is_bar1)
		(void)mdev_ensure_bar1_pd3e(m);

	while (done < count) {
		u64 cur = off + done;
		size_t chunk = min_t(size_t, count - done, 0x1000u - (size_t)(cur & 0xfffu));
		u32 attempt;

		for (attempt = 0; attempt < 4u; attempt++) {
			unsigned long rflags;
			u64 root_pd3e;
			u32 gen, snap_epoch;
			bool revoked, gen_changed = false, epoch_same;
			u64 pa = 0;
			bool is_sys = false, is_msg_kind = false;
			int wrc;

			spin_lock_irqsave(&m->bar_root_lock, rflags);
			gen = (u32)atomic_read(&m->bar_tlb_gen);
			snap_epoch = m->bar_root_epoch;
			root_pd3e = is_bar1 ? m->bar1_pd3e : m->bar2_pd3e;
			revoked = m->bar1_revoked;
			spin_unlock_irqrestore(&m->bar_root_lock, rflags);

			if (!root_pd3e) {
				if (is_bar1 && !revoked) {
					if (attempt + 1u < 4u && mdev_ensure_bar1_pd3e(m) != 0ULL)
						continue;
					mdev_guest_mem_rw(m, cur, false, (u8 *)buf + done, chunk, write);
				}
				break;
			}
			{
				bool use_xc = READ_ONCE(bar_xlate_cache), hit = false;
				int bi = is_bar1 ? 1 : 0;

				if (use_xc) {
					spin_lock_irqsave(&m->bar_root_lock, rflags);
					if (m->bar_xc[bi].valid && m->bar_xc[bi].page == (cur >> 12) &&
					    m->bar_xc[bi].gen == gen && m->bar_xc[bi].epoch == snap_epoch &&
					    m->bar_xc[bi].root == root_pd3e &&
					    m->bar_root_epoch == snap_epoch &&
					    (u32)atomic_read(&m->bar_tlb_gen) == gen) {
						pa = m->bar_xc[bi].pa_page + (cur & 0xfffu);
						is_sys = m->bar_xc[bi].is_sys;
						is_msg_kind = m->bar_xc[bi].is_msg;
						hit = true;
					}
					spin_unlock_irqrestore(&m->bar_root_lock, rflags);
				}
				if (hit) {
					wrc = 0;
					atomic64_inc(&bar_xc_hit);
				} else {
					wrc = mdev_gmmu_v2_walk_once_ex(m, root_pd3e, cur, true, gen,
									&pa, &is_sys, &gen_changed, &is_msg_kind);
					if (gen_changed)
						continue;
					spin_lock_irqsave(&m->bar_root_lock, rflags);
					epoch_same = (m->bar_root_epoch == snap_epoch);
					if (epoch_same && use_xc && wrc == 0 &&
					    (u32)atomic_read(&m->bar_tlb_gen) == gen) {
						m->bar_xc[bi].valid = true;
						m->bar_xc[bi].page = cur >> 12;
						m->bar_xc[bi].pa_page = pa & ~0xfffULL;
						m->bar_xc[bi].is_sys = is_sys;
						m->bar_xc[bi].is_msg = is_msg_kind;
						m->bar_xc[bi].gen = gen;
						m->bar_xc[bi].epoch = snap_epoch;
						m->bar_xc[bi].root = root_pd3e;
					}
					spin_unlock_irqrestore(&m->bar_root_lock, rflags);
					if (use_xc)
						atomic64_inc(&bar_xc_miss);
					if (!epoch_same)
						continue;
				}
			}
			if (wrc == 0) {
				if (is_bar1 && mdev_is_v3(m) && is_sys && is_msg_kind) {
					/* Hopper/Blackwell BLACKWELL_USERMODE_A (pBar1VF) maps
					 * NV_VIRTUAL_FUNCTION (0x30000..0x3ffff) via BAR1 SYS PTE
					 * with KIND=0xF (SMSKED_MESSAGE). Route doorbell writes
					 * (0x30090) and PTIMER reads (0x30080/84) through our
					 * Verus-verified BAR0 trap handler; fail-closed otherwise. */
					if (write &&
					    (pa == 0x00030090ULL || pa == 0x00bb0090ULL) &&
					    chunk == 4u) {
						mdev_bar0_write(m, 0x00bb0090u, (u8 *)buf + done, 4u);
					} else if (!write && chunk == 4u &&
						   (pa == 0x00030080ULL || pa == 0x00030084ULL ||
						    pa == 0x00bb0080ULL || pa == 0x00bb0084ULL)) {
						u32 b0_off = (pa < 0x00b80000ULL)
							? (0x00b80000u + (u32)pa)
							: (u32)pa;
						mdev_bar0_read(m, b0_off, (u8 *)buf + done, 4u);
					} else if (!write) {
						memset((u8 *)buf + done, 0, chunk);
					}
				} else {
					mdev_guest_mem_rw(m, pa, is_sys, (u8 *)buf + done, chunk, write);
				}
			}
			break;
		}
		done += chunk;
	}
	atomic64_inc(ops_cnt);
	atomic64_add(ktime_get_ns() - t0, ns_cnt);
	atomic64_inc(&g_ap_ops[is_bar1 ? 1 : 0]);
	atomic64_add(ktime_get_ns() - t0, &g_ap_ns[is_bar1 ? 1 : 0]);
}

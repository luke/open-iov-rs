// SPDX-License-Identifier: Dual MIT/GPL
/*
 * vgpu_rs_hv_optin.c - Opt-in Host Video Output (Option D) Phases 1-3.
 *
 * Compiled ONLY when `VGPU_HOST_VIDEO=1` (`vgpu_rs_host_video.ko`).
 * Even when compiled in, host video stays completely inert unless the operator
 * explicitly loads the module with `host_video=1` (runtime opt-in).
 *
 * Architecture (Option D, strictly dual-gated; Option A headless remains default):
 *   - Phase 1: Early preflight + Verus-validated `host_vram_mb` sizing +
 *     disjoint Verus `FbHeap` host display slice reservation (`VGPU_HV_VM_ID`).
 *   - Phase 2:
 *     * Verus-classified Hybrid BAR0 (`vmap` + surgical x86_64 4 KiB PTE remap
 *       of strictly `[0x610000, 0x700000)` to uncached `NV_PDISP`/`NV_UDISP`
 *       MMIO while all non-display and PRAMIN pages remain isolated shadow RAM
 *       with verified `PG_LEVEL_4K` PTEs across the `[0x600000, 0x800000)` 2 MiB
 *       guard window — zero x86 PAT conflicts, zero `mmiotrace` uniprocessor
 *       dependency).
 *     * x86_64 `kretprobe(__ioremap_caller)` / `kprobe(iounmap)` redirecting
 *       only the virtual PCI BAR0 aperture to `hybrid_bar0` without leaking
 *       `vm_struct`s, plus SMP-safe shadow isolation of Verus `TrappedKmmio`
 *       trigger pages.
 *     * Software hardirq MSI parent IRQ domain (`msi_create_parent_irq_domain` +
 *       `irq_work_queue` -> `generic_handle_irq`) attached to the virtual bridge.
 *     * Virtual PCI root bridge (`8000:00:00.0`, or next free domain `>= 0x8000`)
 *       with non-RAM `iomem_resource` BAR0/BAR1 apertures and safe `driver_override`
 *       hold by default (`host_video_autoprobe=0`).
 *   - Phase 3:
 *     * Dedicated `vgpu-disp` kthread and bounds-checked host display RPC queue
 *       gating every display alloc class / control via Verus-verified
 *       `vgpu_host_video_allow_disp_rpc_v1` and every display surface FB offset
 *       via Verus-verified `vgpu_host_video_relocate_fb_v1`.
 */

#include <linux/atomic.h>
#include <linux/bitmap.h>
#include <linux/completion.h>
#include <linux/device.h>
#include <linux/io.h>
#include <linux/ioport.h>
#include <linux/irq.h>
#include <linux/irq_work.h>
#include <linux/irqdesc.h>
#include <linux/irqdomain.h>
#include <linux/kernel.h>
#include <linux/kthread.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/pci.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/smp.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/vmalloc.h>
#include <linux/workqueue.h>
#include <linux/wait.h>
#include <linux/workqueue.h>

#ifdef CONFIG_X86_64
#include <asm/pgtable.h>
#include <asm/tlbflush.h>
#endif

#if defined(CONFIG_PCI_MSI) && defined(CONFIG_IRQ_DOMAIN_HIERARCHY)
#include <linux/irqchip/irq-msi-lib.h>
#include <linux/msi.h>
#endif

#if defined(CONFIG_X86_64) && defined(CONFIG_KPROBES)
#include <linux/kprobes.h>
#include <linux/ptrace.h>
#endif

#include "vgpu_rs_kmod.h"
#include "vgpu_rs_host_video.h"

static bool host_video;
module_param(host_video, bool, 0444);
MODULE_PARM_DESC(host_video, "Opt-in Host Video Output (Option D, experimental; default 0 = headless Option A)");

bool vgpu_hv_optin_enabled(void)
{
	return host_video;
}

static unsigned int host_vram_mb = 256;
module_param(host_vram_mb, uint, 0444);
MODULE_PARM_DESC(host_vram_mb, "Host display VRAM slice size in MiB when host_video=1 (2 MiB aligned, >= 64, default 256)");

static bool host_video_autoprobe;
module_param(host_video_autoprobe, bool, 0444);
MODULE_PARM_DESC(host_video_autoprobe, "Allow automatic PCI driver probing on the virtual display device 8000:00:00.0 (default 0 = hold driver_override)");

#define VGPU_HV_BAR0_SIZE        (16u * 1024u * 1024u)
#define VGPU_HV_BAR0_PAGES       (VGPU_HV_BAR0_SIZE >> PAGE_SHIFT)
#define VGPU_HV_EXPECTED_DIRECT  240u /* [0x610000, 0x700000) / 4 KiB */
#define VGPU_HV_EXPECTED_GUARD   512u /* [0x600000, 0x800000) / 4 KiB */
#define VGPU_HV_MAX_MSI_VECS     32u
#define VGPU_HV_VPCI_DOMAIN_MIN  0x8000
#define VGPU_HV_VPCI_DOMAIN_MAX  0x80ff
#define VGPU_HV_ORPHAN_Q_LEN     32u
#define VGPU_HV_DISP_Q_LEN       16u
#define VGPU_HV_DISP_MAX_PAYLOAD 256u
#define VGPU_HV_CFG_SIZE         256u

struct vgpu_hv_disp_req {
	u32 rpc_fn;
	u32 is_ctrl;
	u32 disp_id;
	bool has_fb_surface;
	u64 fb_rel_off;
	u64 fb_len;
	u64 fb_phys_relocated;
	u32 payload_len;
	u8 payload[VGPU_HV_DISP_MAX_PAYLOAD];
	int status;
	u32 rpc_result;
	struct completion *done;
};

#if defined(CONFIG_X86_64) && defined(CONFIG_KPROBES)
struct vgpu_hv_ioremap_ctx {
	bool match;
	u64 hv_gen;
	u64 off;
};
#endif

struct vgpu_hv_state {
	struct vgpu_rs_dev *dev;
	u64 hv_gen;

	/* Phase 1: Disjoint Verus FbHeap host display slice */
	bool slice_live;
	struct vgpu_slice_handle slice;
	u64 vram_bytes;

	/* Phase 2A: Verus-classified Hybrid BAR0 */
	struct page **shadow_pages;
	void __iomem *hybrid_bar0;
#ifdef CONFIG_X86_64
	pte_t orig_disp_ptes[VGPU_HV_EXPECTED_DIRECT];
	u32 remapped_disp_pages;
#endif
	u32 direct_disp_pages;
	u32 guard_4k_pages;
	u32 trapped_pages;
	u32 shadow_ram_pages;

	/* Phase 2B: x86_64 ioremap/iounmap redirection (paired orig_va swap, zero WARN) */
#if defined(CONFIG_X86_64) && defined(CONFIG_KPROBES)
	struct kretprobe ioremap_krp;
	bool ioremap_krp_active;
	struct kprobe iounmap_kp;
	bool iounmap_kp_active;
	bool ioremap_shutting_down;
	atomic64_t ioremap_redirects;
	atomic64_t iounmap_intercepts;
	spinlock_t map_lock;
	void __iomem *paired_orig_va[VGPU_HV_ORPHAN_Q_LEN];
	unsigned long paired_redir_va[VGPU_HV_ORPHAN_Q_LEN];
	bool paired_used[VGPU_HV_ORPHAN_Q_LEN];
#endif

	/* Phase 2C: Software hardirq MSI parent IRQ domain */
#if defined(CONFIG_PCI_MSI) && defined(CONFIG_IRQ_DOMAIN_HIERARCHY)
	struct fwnode_handle *msi_fwnode;
	struct irq_domain *msi_domain;
	spinlock_t msi_lock;
	unsigned int msi_virqs[VGPU_HV_MAX_MSI_VECS];
	unsigned long msi_alloc_bitmap;
	unsigned long msi_pending_mask;
	struct irq_work msi_irq_work;
	bool msi_quiescing;
	atomic64_t msi_injected;
#endif

	/* Phase 2D: Virtual PCI root bridge (8000:00:00.0) */
	int vpci_domain;
	struct resource vbus_res;
	struct resource vbar0_res;
	bool vbar0_res_active;
	bool vbar0_is_64bit;
	struct resource vbar1_res;
	bool vbar1_res_active;
	u64 vbar1_size;
	struct pci_host_bridge *bridge;
	bool bridge_scanned;
#ifdef CONFIG_X86
	struct pci_sysdata pci_sd;
#endif
	spinlock_t cfg_lock;
	u8 vpci_cfg[VGPU_HV_CFG_SIZE];
	u32 bar0_latch;
	u32 bar1_lo_latch;
	u32 bar1_hi_latch;
	bool bar0_sizing;
	bool bar1_lo_sizing;
	bool bar1_hi_sizing;

	/* Phase 3: Dedicated vgpu-disp kthread & bounds-checked display RPC queue */
	struct task_struct *disp_thread;
	struct completion disp_ready;
	struct completion self_check_done;
	spinlock_t disp_lock;
	wait_queue_head_t disp_wq;
	struct vgpu_hv_disp_req disp_q[VGPU_HV_DISP_Q_LEN];
	u32 disp_head;
	u32 disp_tail;
	bool disp_stopping;
	atomic64_t disp_rpc_ok;
	atomic64_t disp_rpc_denied;
	/* Serializes disp/kprobe/PTE quiesce; NEVER held across pci_lock_rescan_remove(). */
	struct mutex quiesce_lock;
	/* Serializes virtual PCI root bridge creation/removal outside physical .probe()/.remove(). */
	struct mutex vpci_lock;
	struct work_struct vpci_remove_work;
	bool hw_quiesced;
};

static DEFINE_MUTEX(g_hv_global_lock);
static struct vgpu_hv_state __rcu *g_hv_active;
static atomic64_t g_hv_gen_seq = ATOMIC64_INIT(0);

static bool vgpu_hv_is_v3_profile(const struct vgpu_rs_dev *d)
{
	return d && d->chip_detected &&
	       (d->chip.profile_id == VGPU_PROFILE_GB202_RTX5090 ||
		d->chip.profile_id == VGPU_PROFILE_GB10_DGX_SPARK);
}

/* -------------------------------------------------------------------------
 * Phase 2C: Software hardirq MSI parent IRQ domain (irq_work -> hardirq)
 * ------------------------------------------------------------------------- */
#if defined(CONFIG_PCI_MSI) && defined(CONFIG_IRQ_DOMAIN_HIERARCHY)

static void vgpu_hv_msi_irq_mask(struct irq_data *data)
{
	(void)data;
}

static void vgpu_hv_msi_irq_unmask(struct irq_data *data)
{
	(void)data;
}

static void vgpu_hv_msi_irq_ack(struct irq_data *data)
{
	(void)data;
}

static int vgpu_hv_msi_set_affinity(struct irq_data *data,
				    const struct cpumask *dest, bool force)
{
	(void)data;
	(void)dest;
	(void)force;
	return IRQ_SET_MASK_OK_DONE;
}

static void vgpu_hv_msi_compose_msg(struct irq_data *data, struct msi_msg *msg)
{
	/* Synthetic non-routed MSI message payload for software injection. */
	msg->address_hi = 0;
	msg->address_lo = 0xfee00000u;
	msg->data = (u32)(data->hwirq & 0xffu);
}

static struct irq_chip vgpu_hv_msi_chip = {
	.name = "vgpu-hv-msi",
	.irq_mask = vgpu_hv_msi_irq_mask,
	.irq_unmask = vgpu_hv_msi_irq_unmask,
	.irq_ack = vgpu_hv_msi_irq_ack,
	.irq_set_affinity = vgpu_hv_msi_set_affinity,
	.irq_compose_msi_msg = vgpu_hv_msi_compose_msg,
};

static int vgpu_hv_msi_domain_alloc(struct irq_domain *domain,
				    unsigned int virq, unsigned int nr_irqs,
				    void *arg)
{
	struct vgpu_hv_state *hv = domain->host_data;
	unsigned long flags;
	unsigned int i, order;
	int hwirq_base;

	(void)arg;
	if (!hv || nr_irqs == 0 || nr_irqs > VGPU_HV_MAX_MSI_VECS)
		return -EINVAL;

	order = order_base_2(nr_irqs);
	spin_lock_irqsave(&hv->msi_lock, flags);
	hwirq_base = bitmap_find_free_region(&hv->msi_alloc_bitmap,
					     VGPU_HV_MAX_MSI_VECS, order);
	if (hwirq_base < 0) {
		spin_unlock_irqrestore(&hv->msi_lock, flags);
		return -ENOSPC;
	}
	for (i = 0; i < nr_irqs; i++)
		clear_bit((unsigned int)hwirq_base + i, &hv->msi_pending_mask);
	spin_unlock_irqrestore(&hv->msi_lock, flags);

	for (i = 0; i < nr_irqs; i++) {
		unsigned int hw = (unsigned int)hwirq_base + i;

		irq_domain_set_info(domain, virq + i, hw,
				    &vgpu_hv_msi_chip, hv,
				    handle_edge_irq, NULL, NULL);
	}

	/* Publish msi_virqs[] only AFTER irq_domain_set_info() has initialized
	 * every irq_desc so concurrent injection cannot fire uninitialized IRQs. */
	spin_lock_irqsave(&hv->msi_lock, flags);
	for (i = 0; i < nr_irqs; i++)
		WRITE_ONCE(hv->msi_virqs[(unsigned int)hwirq_base + i], virq + i);
	spin_unlock_irqrestore(&hv->msi_lock, flags);
	return 0;
}

static void vgpu_hv_msi_domain_free(struct irq_domain *domain,
				    unsigned int virq, unsigned int nr_irqs)
{
	struct vgpu_hv_state *hv = domain->host_data;
	struct irq_data *d0 = irq_domain_get_irq_data(domain, virq);
	unsigned int i;
	bool have_hw = false;
	unsigned int base = 0;
	unsigned long flags;

	if (hv && d0 && d0->hwirq < VGPU_HV_MAX_MSI_VECS &&
	    nr_irqs > 0 && nr_irqs <= VGPU_HV_MAX_MSI_VECS) {
		base = (unsigned int)d0->hwirq;
		have_hw = true;

		/* Clear virq slots and pending bits first so no new irq_work can
		 * inject these vectors, then synchronize any in-flight hardirq
		 * handler BEFORE freeing irq_desc or recycling the hwirq bits. */
		spin_lock_irqsave(&hv->msi_lock, flags);
		for (i = 0; i < nr_irqs && base + i < VGPU_HV_MAX_MSI_VECS; i++) {
			WRITE_ONCE(hv->msi_virqs[base + i], 0);
			clear_bit(base + i, &hv->msi_pending_mask);
		}
		spin_unlock_irqrestore(&hv->msi_lock, flags);

		irq_work_sync(&hv->msi_irq_work);
	}

	irq_domain_free_irqs_common(domain, virq, nr_irqs);

	if (have_hw) {
		spin_lock_irqsave(&hv->msi_lock, flags);
		bitmap_release_region(&hv->msi_alloc_bitmap, base,
				      order_base_2(nr_irqs));
		spin_unlock_irqrestore(&hv->msi_lock, flags);
	}
}

static const struct irq_domain_ops vgpu_hv_msi_domain_ops = {
	.alloc = vgpu_hv_msi_domain_alloc,
	.free = vgpu_hv_msi_domain_free,
};

static const struct msi_parent_ops vgpu_hv_msi_parent_ops = {
	.supported_flags = MSI_GENERIC_FLAGS_MASK |
			   MSI_FLAG_MULTI_PCI_MSI |
			   MSI_FLAG_PCI_MSIX,
	.required_flags = MSI_FLAG_USE_DEF_DOM_OPS |
			  MSI_FLAG_USE_DEF_CHIP_OPS,
	.bus_select_token = DOMAIN_BUS_PCI_MSI,
	.bus_select_mask = MATCH_PCI_MSI,
	.prefix = "vgpu-hv-",
	.init_dev_msi_info = msi_lib_init_dev_msi_info,
};

static void vgpu_hv_msi_irq_work_fn(struct irq_work *work)
{
	struct vgpu_hv_state *hv = container_of(work, struct vgpu_hv_state,
						msi_irq_work);
	unsigned long pending;
	unsigned int vec;

	if (READ_ONCE(hv->msi_quiescing))
		return;

	pending = xchg(&hv->msi_pending_mask, 0UL);
	for_each_set_bit(vec, &pending, VGPU_HV_MAX_MSI_VECS) {
		unsigned int virq = READ_ONCE(hv->msi_virqs[vec]);

		if (virq > 0) {
			generic_handle_irq(virq);
			atomic64_inc(&hv->msi_injected);
		}
	}
}

static void vgpu_hv_inject_msi(struct vgpu_hv_state *hv, unsigned int vec)
{
	if (!hv || vec >= VGPU_HV_MAX_MSI_VECS || READ_ONCE(hv->msi_quiescing))
		return;
	if (!READ_ONCE(hv->msi_virqs[vec]))
		return;
	set_bit(vec, &hv->msi_pending_mask);
	irq_work_queue(&hv->msi_irq_work);
}

static int vgpu_hv_msi_init(struct vgpu_hv_state *hv)
{
	struct irq_domain_info info = {};

	hv->msi_fwnode = irq_domain_alloc_named_id_fwnode("vgpu-hv-msi",
							  hv->vpci_domain);
	if (!hv->msi_fwnode)
		return -ENOMEM;

	info.fwnode = hv->msi_fwnode;
	info.size = VGPU_HV_MAX_MSI_VECS;
	info.hwirq_max = VGPU_HV_MAX_MSI_VECS;
	info.ops = &vgpu_hv_msi_domain_ops;
	info.host_data = hv;
	info.bus_token = DOMAIN_BUS_ANY;

	hv->msi_domain = msi_create_parent_irq_domain(&info,
						      &vgpu_hv_msi_parent_ops);
	if (!hv->msi_domain) {
		irq_domain_free_fwnode(hv->msi_fwnode);
		hv->msi_fwnode = NULL;
		return -ENOMEM;
	}
	return 0;
}

static void vgpu_hv_msi_exit(struct vgpu_hv_state *hv)
{
	WRITE_ONCE(hv->msi_quiescing, true);
	irq_work_sync(&hv->msi_irq_work);
	if (hv->msi_domain) {
		irq_domain_remove(hv->msi_domain);
		hv->msi_domain = NULL;
	}
	if (hv->msi_fwnode) {
		irq_domain_free_fwnode(hv->msi_fwnode);
		hv->msi_fwnode = NULL;
	}
}

#else /* !(CONFIG_PCI_MSI && CONFIG_IRQ_DOMAIN_HIERARCHY) */

static void vgpu_hv_inject_msi(struct vgpu_hv_state *hv, unsigned int vec)
{
	(void)hv;
	(void)vec;
}

static int vgpu_hv_msi_init(struct vgpu_hv_state *hv)
{
	(void)hv;
	return 0;
}

static void vgpu_hv_msi_exit(struct vgpu_hv_state *hv)
{
	(void)hv;
}

#endif /* CONFIG_PCI_MSI && CONFIG_IRQ_DOMAIN_HIERARCHY */

/* -------------------------------------------------------------------------
 * Phase 2A: Verus-classified Hybrid BAR0 (vmap + 4 KiB PTE display remap)
 * ------------------------------------------------------------------------- */

#ifdef CONFIG_X86_64
static void vgpu_hv_flush_disp_tlb_cb(void *info)
{
	unsigned long base = (unsigned long)info;
	u32 i;

	for (i = 0; i < VGPU_HV_EXPECTED_DIRECT; i++) {
		unsigned long addr = base + ((unsigned long)i << PAGE_SHIFT);

		asm volatile("invlpg (%0)" : : "r"(addr) : "memory");
	}
}
#endif

static void vgpu_hv_restore_disp_ptes(struct vgpu_hv_state *hv)
{
#ifdef CONFIG_X86_64
	u32 i;

	if (hv->hybrid_bar0 && hv->remapped_disp_pages > 0) {
		u32 restored = 0;

		for (i = 0; i < VGPU_HV_BAR0_PAGES && restored < hv->remapped_disp_pages; i++) {
			u32 off = i << PAGE_SHIFT;
			unsigned int level = 0;
			pte_t *ptep;

			if (off < 0x00610000u || off >= 0x00700000u)
				continue;
			ptep = lookup_address((unsigned long)hv->hybrid_bar0 + off, &level);
			if (ptep && level == PG_LEVEL_4K)
				set_pte(ptep, hv->orig_disp_ptes[restored]);
			restored++;
		}
		hv->remapped_disp_pages = 0;
		on_each_cpu(vgpu_hv_flush_disp_tlb_cb,
			    (void *)((unsigned long)hv->hybrid_bar0 + 0x00610000UL), 1);
	}
#else
	(void)hv;
#endif
}

static void vgpu_hv_hybrid_bar0_exit(struct vgpu_hv_state *hv)
{
	u32 i;

	vgpu_hv_restore_disp_ptes(hv);

	if (hv->hybrid_bar0) {
		vunmap(hv->hybrid_bar0);
		hv->hybrid_bar0 = NULL;
	}
	if (hv->shadow_pages) {
		for (i = 0; i < VGPU_HV_BAR0_PAGES; i++) {
			if (hv->shadow_pages[i]) {
				__free_page(hv->shadow_pages[i]);
				hv->shadow_pages[i] = NULL;
			}
		}
		kvfree(hv->shadow_pages);
		hv->shadow_pages = NULL;
	}
}

static int vgpu_hv_hybrid_bar0_init(struct vgpu_hv_state *hv)
{
	struct vgpu_rs_dev *d = hv->dev;
	phys_addr_t pf_bar0_phys;
	resource_size_t pf_bar0_len;
	u32 is_v3 = vgpu_hv_is_v3_profile(d) ? 1u : 0u;
	u32 i;

	if (!d || !d->pdev)
		return -EINVAL;

	pf_bar0_phys = pci_resource_start(d->pdev, 0);
	pf_bar0_len = pci_resource_len(d->pdev, 0);
	if (!pf_bar0_phys || (pf_bar0_phys & ~PAGE_MASK) != 0 ||
	    pf_bar0_len < VGPU_HV_BAR0_SIZE) {
		pr_err("vgpu_rs: HOST_VIDEO invalid PF BAR0 phys=0x%llx len=0x%llx\n",
		       (u64)pf_bar0_phys, (u64)pf_bar0_len);
		return -EINVAL;
	}

	hv->shadow_pages = kvcalloc(VGPU_HV_BAR0_PAGES, sizeof(struct page *),
				    GFP_KERNEL);
	if (!hv->shadow_pages)
		return -ENOMEM;

	/* Allocate private zeroed 4 KiB shadow RAM pages for the full 16 MiB
	 * virtual BAR0 aperture first, verifying Verus page classification and
	 * the 2 MiB [0x600000, 0x800000) 4 KiB-PTE guard window. */
	for (i = 0; i < VGPU_HV_BAR0_PAGES; i++) {
		u32 off = i << PAGE_SHIFT;
		u32 kind = vgpu_host_video_classify_bar0_page_v1(off, VGPU_HV_BAR0_SIZE, is_v3);
		u32 needs_guard = vgpu_host_video_needs_4k_guard_v1(off);
		struct page *pg;

		if (needs_guard)
			hv->guard_4k_pages++;

		if (kind == VGPU_HV_BAR0_DIRECT_DISPLAY) {
			/* Verus proves DirectPhysDisplay is strictly [0x610000, 0x700000)
			 * and always inside the 2 MiB 4 KiB-PTE guard span. */
			if (!needs_guard) {
				pr_err("vgpu_rs: HOST_VIDEO invariant violation at off=0x%x\n", off);
				vgpu_hv_hybrid_bar0_exit(hv);
				return -EFAULT;
			}
			hv->direct_disp_pages++;
		} else if (kind == VGPU_HV_BAR0_TRAPPED_KMMIO) {
			hv->trapped_pages++;
		} else if (kind == VGPU_HV_BAR0_SHADOW_RAM) {
			hv->shadow_ram_pages++;
		} else {
			pr_err("vgpu_rs: HOST_VIDEO unexpected BAR0 kind=%u at off=0x%x\n",
			       kind, off);
			vgpu_hv_hybrid_bar0_exit(hv);
			return -EINVAL;
		}

		pg = alloc_page(GFP_KERNEL | __GFP_ZERO);
		if (!pg) {
			vgpu_hv_hybrid_bar0_exit(hv);
			return -ENOMEM;
		}
		hv->shadow_pages[i] = pg;
	}

	if (hv->direct_disp_pages != VGPU_HV_EXPECTED_DIRECT ||
	    hv->guard_4k_pages != VGPU_HV_EXPECTED_GUARD) {
		pr_err("vgpu_rs: HOST_VIDEO BAR0 partition mismatch direct=%u guard=%u\n",
		       hv->direct_disp_pages, hv->guard_4k_pages);
		vgpu_hv_hybrid_bar0_exit(hv);
		return -EINVAL;
	}

	/* Seed read-only GPU identity dwords in shadow page 0 (PMC_BOOT_0/42) so
	 * host driver probes identify the chip from isolated RAM, never physical PMC. */
	if (hv->shadow_pages[0] && d->bar0_lo) {
		u32 *p0 = page_address(hv->shadow_pages[0]);

		p0[0x000u >> 2] = vgpu_rs_phys_read32(d, 0x000000u);
		p0[0xa00u >> 2] = vgpu_rs_phys_read32(d, 0x000a00u);
	}

	/* Map shadow RAM as normal PAGE_KERNEL (WB) via vmap (zero x86 PAT aliasing
	 * conflict with the direct map, zero vmap_pfn pfn_valid warnings). */
	hv->hybrid_bar0 = (void __iomem *)vmap(hv->shadow_pages,
					       VGPU_HV_BAR0_PAGES,
					       VM_MAP, PAGE_KERNEL);
	if (!hv->hybrid_bar0) {
		pr_err("vgpu_rs: HOST_VIDEO vmap(16 MiB hybrid BAR0) failed\n");
		vgpu_hv_hybrid_bar0_exit(hv);
		return -ENOMEM;
	}

#ifdef CONFIG_X86_64
	/* Remap ONLY the 240 Verus-classified DirectPhysDisplay 4 KiB pages
	 * [0x610000, 0x700000) to uncached physical GPU display MMIO, verifying
	 * each page retains a 4 KiB PTE (PG_LEVEL_4K — never promoted to a 2 MiB
	 * huge PMD across neighboring PRAMIN/non-display pages). */
	for (i = 0; i < VGPU_HV_BAR0_PAGES; i++) {
		u32 off = i << PAGE_SHIFT;
		u32 kind = vgpu_host_video_classify_bar0_page_v1(off, VGPU_HV_BAR0_SIZE, is_v3);
		unsigned int level = 0;
		pte_t *ptep;

		if (kind != VGPU_HV_BAR0_DIRECT_DISPLAY)
			continue;

		ptep = lookup_address((unsigned long)hv->hybrid_bar0 + off, &level);
		if (!ptep || level != PG_LEVEL_4K ||
		    hv->remapped_disp_pages >= VGPU_HV_EXPECTED_DIRECT) {
			pr_err("vgpu_rs: HOST_VIDEO 4 KiB PTE guard failed at off=0x%x (level=%u)\n",
			       off, level);
			on_each_cpu(vgpu_hv_flush_disp_tlb_cb,
			    (void *)((unsigned long)hv->hybrid_bar0 + 0x00610000UL), 1);
			vgpu_hv_hybrid_bar0_exit(hv);
			return -EFAULT;
		}
		hv->orig_disp_ptes[hv->remapped_disp_pages++] = *ptep;
		set_pte(ptep, pfn_pte((pf_bar0_phys + off) >> PAGE_SHIFT,
				      pgprot_noncached(PAGE_KERNEL)));
	}
	on_each_cpu(vgpu_hv_flush_disp_tlb_cb,
		    (void *)((unsigned long)hv->hybrid_bar0 + 0x00610000UL), 1);
#endif

	return 0;
}

/* -------------------------------------------------------------------------
 * Phase 2B: x86_64 ioremap/iounmap redirection (SMP-safe, paired orig_va)
 * ------------------------------------------------------------------------- */
#if defined(CONFIG_X86_64) && defined(CONFIG_KPROBES)

static int vgpu_hv_ioremap_entry(struct kretprobe_instance *ri,
				 struct pt_regs *regs)
{
	struct vgpu_hv_ioremap_ctx *ctx = (struct vgpu_hv_ioremap_ctx *)ri->data;
	struct vgpu_hv_state *hv;
	resource_size_t phys_addr;
	unsigned long size;

	ctx->match = false;
	ctx->hv_gen = 0;
	ctx->off = 0;

	phys_addr = (resource_size_t)regs_get_kernel_argument(regs, 0);
	size = regs_get_kernel_argument(regs, 1);
	if (!size)
		return 0;

	rcu_read_lock();
	hv = rcu_dereference(g_hv_active);
	if (hv && !READ_ONCE(hv->ioremap_shutting_down) &&
	    hv->vbar0_res_active && hv->hybrid_bar0) {
		resource_size_t start = hv->vbar0_res.start;

		if (phys_addr >= start) {
			u64 off = (u64)(phys_addr - start);

			if (off < VGPU_HV_BAR0_SIZE &&
			    size <= VGPU_HV_BAR0_SIZE - off) {
				ctx->match = true;
				ctx->hv_gen = hv->hv_gen;
				ctx->off = off;
			}
		}
	}
	rcu_read_unlock();
	return 0;
}

static int vgpu_hv_ioremap_ret(struct kretprobe_instance *ri,
			       struct pt_regs *regs)
{
	struct vgpu_hv_ioremap_ctx *ctx = (struct vgpu_hv_ioremap_ctx *)ri->data;
	struct vgpu_hv_state *hv;
	unsigned long orig_va;

	if (!ctx->match)
		return 0;

	orig_va = regs_return_value(regs);
	if (!orig_va)
		return 0;

	rcu_read_lock();
	hv = rcu_dereference(g_hv_active);
	if (hv && !READ_ONCE(hv->ioremap_shutting_down) &&
	    hv->hv_gen == ctx->hv_gen && hv->hybrid_bar0) {
		unsigned long redir_va = (unsigned long)hv->hybrid_bar0 +
					 (unsigned long)ctx->off;
		unsigned long flags;
		u32 i;
		bool stored = false;

		spin_lock_irqsave(&hv->map_lock, flags);
		for (i = 0; i < VGPU_HV_ORPHAN_Q_LEN; i++) {
			if (!hv->paired_used[i]) {
				hv->paired_used[i] = true;
				hv->paired_orig_va[i] = (void __iomem *)orig_va;
				hv->paired_redir_va[i] = redir_va;
				stored = true;
				break;
			}
		}
		spin_unlock_irqrestore(&hv->map_lock, flags);

		if (stored) {
			regs_set_return_value(regs, redir_va);
			atomic64_inc(&hv->ioremap_redirects);
		}
	}
	rcu_read_unlock();
	return 0;
}

static int vgpu_hv_iounmap_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct vgpu_hv_state *hv;
	unsigned long addr;

	(void)p;
	addr = regs_get_kernel_argument(regs, 0);
	if (!addr)
		return 0;

	rcu_read_lock();
	hv = rcu_dereference(g_hv_active);
	if (hv && hv->hybrid_bar0) {
		unsigned long base = (unsigned long)hv->hybrid_bar0;

		if (addr >= base && addr < base + VGPU_HV_BAR0_SIZE) {
			void __iomem *orig = NULL;
			unsigned long flags;
			u32 i;

			spin_lock_irqsave(&hv->map_lock, flags);
			for (i = 0; i < VGPU_HV_ORPHAN_Q_LEN; i++) {
				if (hv->paired_used[i] && hv->paired_redir_va[i] == addr) {
					orig = hv->paired_orig_va[i];
					hv->paired_used[i] = false;
					hv->paired_orig_va[i] = NULL;
					hv->paired_redir_va[i] = 0;
					break;
				}
			}
			spin_unlock_irqrestore(&hv->map_lock, flags);

			/* Swap the caller's hybrid_bar0 pointer back to its paired
			 * real __ioremap_caller VA so Linux iounmap() frees the
			 * original vm_struct cleanly with zero warnings while keeping
			 * hybrid_bar0 pinned until vgpu_hv_optin_exit(). If a buggy
			 * caller passes an unpaired/double-unmapped address inside
			 * hybrid_bar0, never allow real iounmap() to free our shared
			 * vmap — redirect to NULL to fail safely instead of double-freeing. */
			if (orig) {
				regs->di = (unsigned long)orig;
				atomic64_inc(&hv->iounmap_intercepts);
			} else {
				regs->di = 0;
				pr_warn_ratelimited("vgpu_rs: HOST_VIDEO suppressed unpaired iounmap inside hybrid_bar0\n");
			}
		}
	}
	rcu_read_unlock();
	return 0;
}

static int vgpu_hv_kprobes_init(struct vgpu_hv_state *hv)
{
	int rc;

	hv->iounmap_kp.symbol_name = "iounmap";
	hv->iounmap_kp.pre_handler = vgpu_hv_iounmap_pre;
	rc = register_kprobe(&hv->iounmap_kp);
	if (rc) {
		pr_err("vgpu_rs: HOST_VIDEO register_kprobe(iounmap) failed rc=%d\n", rc);
		return rc;
	}
	hv->iounmap_kp_active = true;

	hv->ioremap_krp.kp.symbol_name = "__ioremap_caller";
	hv->ioremap_krp.entry_handler = vgpu_hv_ioremap_entry;
	hv->ioremap_krp.handler = vgpu_hv_ioremap_ret;
	hv->ioremap_krp.data_size = sizeof(struct vgpu_hv_ioremap_ctx);
	hv->ioremap_krp.maxactive = 32;
	rc = register_kretprobe(&hv->ioremap_krp);
	if (rc) {
		pr_err("vgpu_rs: HOST_VIDEO register_kretprobe(__ioremap_caller) failed rc=%d\n", rc);
		unregister_kprobe(&hv->iounmap_kp);
		hv->iounmap_kp_active = false;
		return rc;
	}
	hv->ioremap_krp_active = true;
	return 0;
}

static void vgpu_hv_kprobes_stop_ioremap(struct vgpu_hv_state *hv)
{
	WRITE_ONCE(hv->ioremap_shutting_down, true);
	if (hv->ioremap_krp_active) {
		unregister_kretprobe(&hv->ioremap_krp);
		hv->ioremap_krp_active = false;
	}
}

static void vgpu_hv_kprobes_exit(struct vgpu_hv_state *hv)
{
	u32 i;

	vgpu_hv_kprobes_stop_ioremap(hv);
	if (hv->iounmap_kp_active) {
		unregister_kprobe(&hv->iounmap_kp);
		hv->iounmap_kp_active = false;
	}
	/* Free any unpaired original __ioremap_caller VAs safely in process context. */
	for (i = 0; i < VGPU_HV_ORPHAN_Q_LEN; i++) {
		if (hv->paired_used[i] && hv->paired_orig_va[i]) {
			iounmap(hv->paired_orig_va[i]);
			hv->paired_orig_va[i] = NULL;
			hv->paired_redir_va[i] = 0;
			hv->paired_used[i] = false;
		}
	}
}

#else /* !(CONFIG_X86_64 && CONFIG_KPROBES) */

static int vgpu_hv_kprobes_init(struct vgpu_hv_state *hv)
{
	(void)hv;
	return 0;
}

static void vgpu_hv_kprobes_stop_ioremap(struct vgpu_hv_state *hv)
{
	(void)hv;
}

static void vgpu_hv_kprobes_exit(struct vgpu_hv_state *hv)
{
	(void)hv;
}

#endif /* CONFIG_X86_64 && CONFIG_KPROBES */

/* -------------------------------------------------------------------------
 * Phase 2D: Virtual PCI Root Bridge (8000:00:00.0) & Config Space Emulation
 * ------------------------------------------------------------------------- */

static void vgpu_hv_init_vpci_cfg(struct vgpu_hv_state *hv)
{
	struct vgpu_rs_dev *d = hv->dev;
	u8 *cfg = hv->vpci_cfg;
	u16 ven = d && d->chip_detected ? d->chip.guest_pci_vendor : 0x10deu;
	u16 dev = d && d->chip_detected ? d->chip.guest_pci_device : 0x2204u;
	u16 sven = d && d->chip_detected ? d->chip.guest_pci_subsys_vendor : 0x10deu;
	u16 sdev = d && d->chip_detected ? d->chip.guest_pci_subsys_device : 0x0000u;
	u8 rev = d && d->chip_detected ? d->chip.guest_pci_rev : 0xa1u;

	if (d && d->pdev) {
		if (d->pdev->subsystem_vendor)
			sven = d->pdev->subsystem_vendor;
		if (d->pdev->subsystem_device)
			sdev = d->pdev->subsystem_device;
		rev = d->pdev->revision;
	}

	memset(cfg, 0, sizeof(hv->vpci_cfg));

	/* Vendor / Device */
	cfg[0x00] = (u8)(ven & 0xffu);
	cfg[0x01] = (u8)(ven >> 8);
	cfg[0x02] = (u8)(dev & 0xffu);
	cfg[0x03] = (u8)(dev >> 8);

	/* Command: Mem + BusMaster; Status: Capabilities List */
	cfg[0x04] = PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER;
	cfg[0x06] = PCI_STATUS_CAP_LIST;

	/* Revision, Class 03:00:00 (VGA compatible controller) */
	cfg[0x08] = rev;
	cfg[0x0b] = 0x03;
	cfg[0x0c] = 0x10;

	/* BAR0 (32-bit or 64-bit non-prefetchable) */
	if (hv->vbar0_is_64bit) {
		u64 b0 = (u64)hv->vbar0_res.start;

		cfg[0x10] = (u8)((b0 & 0xf0u) | PCI_BASE_ADDRESS_MEM_TYPE_64);
		cfg[0x11] = (u8)((b0 >> 8) & 0xffu);
		cfg[0x12] = (u8)((b0 >> 16) & 0xffu);
		cfg[0x13] = (u8)((b0 >> 24) & 0xffu);
		cfg[0x14] = (u8)((b0 >> 32) & 0xffu);
		cfg[0x15] = (u8)((b0 >> 40) & 0xffu);
		cfg[0x16] = (u8)((b0 >> 48) & 0xffu);
		cfg[0x17] = (u8)((b0 >> 56) & 0xffu);
	} else {
		u32 b0 = (u32)hv->vbar0_res.start;
		u64 b1 = (u64)hv->vbar1_res.start;

		cfg[0x10] = (u8)(b0 & 0xf0u);
		cfg[0x11] = (u8)((b0 >> 8) & 0xffu);
		cfg[0x12] = (u8)((b0 >> 16) & 0xffu);
		cfg[0x13] = (u8)((b0 >> 24) & 0xffu);

		/* BAR1: 64-bit prefetchable host display aperture */
		cfg[0x14] = (u8)((b1 & 0xf0u) | PCI_BASE_ADDRESS_MEM_TYPE_64 |
				 PCI_BASE_ADDRESS_MEM_PREFETCH);
		cfg[0x15] = (u8)((b1 >> 8) & 0xffu);
		cfg[0x16] = (u8)((b1 >> 16) & 0xffu);
		cfg[0x17] = (u8)((b1 >> 24) & 0xffu);
		cfg[0x18] = (u8)((b1 >> 32) & 0xffu);
		cfg[0x19] = (u8)((b1 >> 40) & 0xffu);
		cfg[0x1a] = (u8)((b1 >> 48) & 0xffu);
		cfg[0x1b] = (u8)((b1 >> 56) & 0xffu);
	}

	/* Subsystem Vendor / Device */
	cfg[0x2c] = (u8)(sven & 0xffu);
	cfg[0x2d] = (u8)(sven >> 8);
	cfg[0x2e] = (u8)(sdev & 0xffu);
	cfg[0x2f] = (u8)(sdev >> 8);

	/* Capabilities Pointer -> 0x40 (PM) */
	cfg[0x34] = 0x40;
	cfg[0x3d] = 0x01; /* INTA */

	/* 0x40: Power Management Cap -> 0x48 */
	cfg[0x40] = PCI_CAP_ID_PM;
	cfg[0x41] = 0x48;
	cfg[0x42] = 0x03;

	/* 0x48: 64-bit MSI Cap -> 0x60 */
	cfg[0x48] = PCI_CAP_ID_MSI;
	cfg[0x49] = 0x60;
	cfg[0x4a] = PCI_MSI_FLAGS_64BIT;

	/* 0x60: PCIe Endpoint Cap v2 -> end */
	cfg[0x60] = PCI_CAP_ID_EXP;
	cfg[0x61] = 0x00;
	cfg[0x62] = 0x02;
	cfg[0x6c] = 0x04; /* Gen4 x16 */
	cfg[0x6d] = 0x01;
	cfg[0x72] = 0x04;
	cfg[0x73] = 0x11;

	hv->bar0_latch = (u32)hv->vbar0_res.start;
	hv->bar1_lo_latch = (u32)(hv->vbar1_res.start & 0xffffffffULL);
	hv->bar1_hi_latch = (u32)(hv->vbar1_res.start >> 32);
}

static struct vgpu_hv_state *vgpu_hv_from_bus(struct pci_bus *bus)
{
	struct pci_host_bridge *bridge;

	if (!bus)
		return NULL;
	bridge = pci_find_host_bridge(bus);
	if (!bridge)
		return NULL;
	return *(struct vgpu_hv_state **)pci_host_bridge_priv(bridge);
}

static int vgpu_hv_pci_read(struct pci_bus *bus, unsigned int devfn,
			    int where, int size, u32 *val)
{
	struct vgpu_hv_state *hv = vgpu_hv_from_bus(bus);
	unsigned long flags;
	u32 v = 0;

	if (!hv || bus->number != 0 || devfn != 0 || where < 0 ||
	    size <= 0 || size > 4 || (where & (size - 1)) != 0) {
		*val = 0xffffffffu;
		return PCIBIOS_SUCCESSFUL;
	}
	if ((unsigned int)where + (unsigned int)size > VGPU_HV_CFG_SIZE) {
		*val = 0u;
		return PCIBIOS_SUCCESSFUL;
	}

	spin_lock_irqsave(&hv->cfg_lock, flags);
	if (size == 4 && where == PCI_BASE_ADDRESS_0 && hv->bar0_sizing) {
		u32 flags_bits = hv->vbar0_is_64bit ? PCI_BASE_ADDRESS_MEM_TYPE_64 : 0u;

		v = (~(VGPU_HV_BAR0_SIZE - 1u)) | flags_bits;
	} else if (size == 4 && where == PCI_BASE_ADDRESS_1 && hv->vbar0_is_64bit &&
		   hv->bar0_sizing) {
		v = 0xffffffffu;
	} else if (size == 4 && !hv->vbar0_is_64bit &&
		   where == PCI_BASE_ADDRESS_1 && hv->bar1_lo_sizing) {
		v = ((u32)(~(hv->vbar1_size - 1ULL))) |
		    PCI_BASE_ADDRESS_MEM_TYPE_64 | PCI_BASE_ADDRESS_MEM_PREFETCH;
	} else if (size == 4 && !hv->vbar0_is_64bit &&
		   where == PCI_BASE_ADDRESS_2 && hv->bar1_hi_sizing) {
		v = (u32)((~(hv->vbar1_size - 1ULL)) >> 32);
	} else {
		int i;

		for (i = 0; i < size; i++)
			v |= (u32)hv->vpci_cfg[where + i] << (8 * i);
	}
	spin_unlock_irqrestore(&hv->cfg_lock, flags);

	*val = v;
	return PCIBIOS_SUCCESSFUL;
}

static int vgpu_hv_pci_write(struct pci_bus *bus, unsigned int devfn,
			     int where, int size, u32 val)
{
	struct vgpu_hv_state *hv = vgpu_hv_from_bus(bus);
	unsigned long flags;
	int i;

	if (!hv || bus->number != 0 || devfn != 0 || where < 0 ||
	    size <= 0 || size > 4 || (where & (size - 1)) != 0 ||
	    (unsigned int)where + (unsigned int)size > VGPU_HV_CFG_SIZE)
		return PCIBIOS_SUCCESSFUL;

	spin_lock_irqsave(&hv->cfg_lock, flags);
	if (size == 4 && where == PCI_BASE_ADDRESS_0) {
		if (val == 0xffffffffu) {
			hv->bar0_sizing = true;
		} else {
			u32 flags_bits = hv->vbar0_is_64bit ? PCI_BASE_ADDRESS_MEM_TYPE_64 : 0u;
			u32 masked = (val & ~(VGPU_HV_BAR0_SIZE - 1u)) | flags_bits;

			hv->bar0_sizing = false;
			hv->bar0_latch = masked;
			for (i = 0; i < 4; i++)
				hv->vpci_cfg[where + i] = (u8)((masked >> (8 * i)) & 0xffu);
		}
		spin_unlock_irqrestore(&hv->cfg_lock, flags);
		return PCIBIOS_SUCCESSFUL;
	}
	if (size == 4 && hv->vbar0_is_64bit && where == PCI_BASE_ADDRESS_1) {
		if (val == 0xffffffffu) {
			hv->bar0_sizing = true;
		} else {
			hv->bar0_sizing = false;
			for (i = 0; i < 4; i++)
				hv->vpci_cfg[where + i] = (u8)((val >> (8 * i)) & 0xffu);
		}
		spin_unlock_irqrestore(&hv->cfg_lock, flags);
		return PCIBIOS_SUCCESSFUL;
	}
	if (size == 4 && !hv->vbar0_is_64bit && where == PCI_BASE_ADDRESS_1) {
		if (val == 0xffffffffu) {
			hv->bar1_lo_sizing = true;
		} else {
			u32 masked = (val & (u32)(~(hv->vbar1_size - 1ULL))) |
				     PCI_BASE_ADDRESS_MEM_TYPE_64 |
				     PCI_BASE_ADDRESS_MEM_PREFETCH;

			hv->bar1_lo_sizing = false;
			hv->bar1_lo_latch = masked;
			for (i = 0; i < 4; i++)
				hv->vpci_cfg[where + i] = (u8)((masked >> (8 * i)) & 0xffu);
		}
		spin_unlock_irqrestore(&hv->cfg_lock, flags);
		return PCIBIOS_SUCCESSFUL;
	}
	if (size == 4 && !hv->vbar0_is_64bit && where == PCI_BASE_ADDRESS_2) {
		if (val == 0xffffffffu) {
			hv->bar1_hi_sizing = true;
		} else {
			hv->bar1_hi_sizing = false;
			hv->bar1_hi_latch = val;
			for (i = 0; i < 4; i++)
				hv->vpci_cfg[where + i] = (u8)((val >> (8 * i)) & 0xffu);
		}
		spin_unlock_irqrestore(&hv->cfg_lock, flags);
		return PCIBIOS_SUCCESSFUL;
	}

	/* Allow writes to PCI_COMMAND, cache/latency, IRQ line, PM CSR, MSI cap, PCIe CSR. */
	if (where == PCI_COMMAND || where == PCI_CACHE_LINE_SIZE ||
	    where == PCI_INTERRUPT_LINE ||
	    (where >= 0x44 && where + size <= 0x48) ||
	    (where >= 0x4a && where + size <= 0x58) ||
	    (where >= 0x68 && where + size <= 0x80)) {
		for (i = 0; i < size; i++)
			hv->vpci_cfg[where + i] = (u8)((val >> (8 * i)) & 0xffu);
	}
	spin_unlock_irqrestore(&hv->cfg_lock, flags);
	return PCIBIOS_SUCCESSFUL;
}

static struct pci_ops vgpu_hv_pci_ops = {
	.read = vgpu_hv_pci_read,
	.write = vgpu_hv_pci_write,
};

static int vgpu_hv_alloc_resources(struct vgpu_hv_state *hv)
{
	int rc;
	u64 b1_sz = hv->vram_bytes;

	/* Round virtual BAR1 aperture to a power of 2 <= 256 MiB (min 64 MiB). */
	if (b1_sz > (256ULL << 20))
		b1_sz = 256ULL << 20;
	b1_sz = rounddown_pow_of_two(b1_sz);
	if (b1_sz < (64ULL << 20))
		b1_sz = 64ULL << 20;
	hv->vbar1_size = b1_sz;

	hv->vbar0_res.name = "vgpu_rs_hv_bar0";
	hv->vbar0_res.flags = IORESOURCE_MEM;
	/* Prefer 32-bit MMIO range so BAR0 matches real NVIDIA 32-bit BAR0 layout;
	 * fall back to 64-bit MMIO space if <4 GiB is exhausted. */
	rc = allocate_resource(&iomem_resource, &hv->vbar0_res,
			       VGPU_HV_BAR0_SIZE,
			       0x40000000ULL, 0xffffffffULL,
			       VGPU_HV_BAR0_SIZE, NULL, NULL);
	if (rc) {
		hv->vbar0_res.flags = IORESOURCE_MEM | IORESOURCE_MEM_64;
		rc = allocate_resource(&iomem_resource, &hv->vbar0_res,
				       VGPU_HV_BAR0_SIZE,
				       0x100000000ULL, ~0ULL,
				       VGPU_HV_BAR0_SIZE, NULL, NULL);
		if (rc) {
			pr_err("vgpu_rs: HOST_VIDEO allocate_resource(BAR0) failed rc=%d\n", rc);
			return rc;
		}
		hv->vbar0_is_64bit = true;
	}
	hv->vbar0_res_active = true;

	if (!hv->vbar0_is_64bit) {
		hv->vbar1_res.name = "vgpu_rs_hv_bar1";
		hv->vbar1_res.flags = IORESOURCE_MEM | IORESOURCE_PREFETCH |
				      IORESOURCE_MEM_64;
		rc = allocate_resource(&iomem_resource, &hv->vbar1_res,
				       hv->vbar1_size,
				       0x100000000ULL, ~0ULL,
				       hv->vbar1_size, NULL, NULL);
		if (rc) {
			pr_err("vgpu_rs: HOST_VIDEO allocate_resource(BAR1) failed rc=%d\n", rc);
			release_resource(&hv->vbar0_res);
			hv->vbar0_res_active = false;
			return rc;
		}
		hv->vbar1_res_active = true;
	}
	return 0;
}

static void vgpu_hv_free_resources(struct vgpu_hv_state *hv)
{
	if (hv->vbar1_res_active) {
		release_resource(&hv->vbar1_res);
		hv->vbar1_res_active = false;
	}
	if (hv->vbar0_res_active) {
		release_resource(&hv->vbar0_res);
		hv->vbar0_res_active = false;
	}
}

static int vgpu_hv_vpci_init(struct vgpu_hv_state *hv)
{
	struct pci_host_bridge *bridge;
	struct pci_dev *vdev;
	int dom, rc;

	/* Find first unused PCI domain >= 0x8000. */
	pci_lock_rescan_remove();
	dom = -1;
	for (rc = VGPU_HV_VPCI_DOMAIN_MIN; rc <= VGPU_HV_VPCI_DOMAIN_MAX; rc++) {
		if (!pci_find_bus(rc, 0)) {
			dom = rc;
			break;
		}
	}
	pci_unlock_rescan_remove();

	if (dom < 0) {
		pr_err("vgpu_rs: HOST_VIDEO no free virtual PCI domain in 0x%x..0x%x\n",
		       VGPU_HV_VPCI_DOMAIN_MIN, VGPU_HV_VPCI_DOMAIN_MAX);
		return -ENOSPC;
	}
	hv->vpci_domain = dom;

	rc = vgpu_hv_msi_init(hv);
	if (rc) {
		pr_err("vgpu_rs: HOST_VIDEO MSI parent domain init failed rc=%d\n", rc);
		return rc;
	}

	vgpu_hv_init_vpci_cfg(hv);

	bridge = pci_alloc_host_bridge(sizeof(struct vgpu_hv_state *));
	if (!bridge) {
		vgpu_hv_msi_exit(hv);
		return -ENOMEM;
	}
	*(struct vgpu_hv_state **)pci_host_bridge_priv(bridge) = hv;

	hv->vbus_res.name = "vgpu_rs_hv_bus";
	hv->vbus_res.start = 0;
	hv->vbus_res.end = 0;
	hv->vbus_res.flags = IORESOURCE_BUS;

	pci_add_resource(&bridge->windows, &hv->vbus_res);
	pci_add_resource(&bridge->windows, &hv->vbar0_res);
	if (hv->vbar1_res_active)
		pci_add_resource(&bridge->windows, &hv->vbar1_res);

	bridge->ops = &vgpu_hv_pci_ops;
	bridge->busnr = 0;
#ifdef CONFIG_X86
	/* On x86, pci_register_host_bridge() reads the domain from pci_sysdata.
	 * Keep bridge->domain_nr at PCI_DOMAIN_NR_NOT_SET so pci_free_host_bridge()
	 * does not call ida_free() on an unallocated emulated domain ID. */
	hv->pci_sd.domain = dom;
	hv->pci_sd.node = hv->dev && hv->dev->pdev ?
			  dev_to_node(&hv->dev->pdev->dev) : NUMA_NO_NODE;
#ifdef CONFIG_PCI_MSI
	hv->pci_sd.fwnode = hv->msi_fwnode;
#endif
	bridge->sysdata = &hv->pci_sd;
#else
	/* Keep bridge->domain_nr at PCI_DOMAIN_NR_NOT_SET so pci_free_host_bridge()
	 * never calls ida_free() on an unallocated emulated domain ID. */
	bridge->sysdata = hv;
#endif
#if defined(CONFIG_PCI_MSI) && defined(CONFIG_IRQ_DOMAIN_HIERARCHY)
	if (hv->msi_domain) {
		dev_set_msi_domain(&bridge->dev, hv->msi_domain);
		bridge->msi_domain = 1;
	}
#endif

	pci_lock_rescan_remove();
	rc = READ_ONCE(hv->hw_quiesced) ? -ENODEV :
	     pci_scan_root_bus_bridge(bridge);
	if (rc) {
		pci_unlock_rescan_remove();
		pr_err("vgpu_rs: HOST_VIDEO pci_scan_root_bus_bridge(%04x:00) failed rc=%d\n",
		       dom, rc);
		pci_free_resource_list(&bridge->windows);
		pci_free_host_bridge(bridge);
		vgpu_hv_msi_exit(hv);
		return rc;
	}

	vdev = pci_get_slot(bridge->bus, 0);
	if (vdev) {
#if defined(CONFIG_PCI_MSI) && defined(CONFIG_IRQ_DOMAIN_HIERARCHY)
		if (hv->msi_domain)
			dev_set_msi_domain(&vdev->dev, hv->msi_domain);
#endif
		if (!host_video_autoprobe) {
			rc = vgpu_rs_set_pci_driver_override(vdev, "vgpu_rs_hv_hold");
			if (rc) {
				pr_err("vgpu_rs: HOST_VIDEO failed to lock driver_override rc=%d\n",
				       rc);
				pci_dev_put(vdev);
				pci_stop_root_bus(bridge->bus);
				pci_remove_root_bus(bridge->bus);
				pci_unlock_rescan_remove();
				pci_free_host_bridge(bridge);
				vgpu_hv_msi_exit(hv);
				return rc;
			}
		}
		pci_dev_put(vdev);
	}

	pci_bus_claim_resources(bridge->bus);
	pci_bus_add_devices(bridge->bus);
	pci_unlock_rescan_remove();

	hv->bridge = bridge;
	hv->bridge_scanned = true;
	return 0;
}

static void vgpu_hv_vpci_exit(struct vgpu_hv_state *hv)
{
	if (hv->bridge) {
		if (hv->bridge_scanned && hv->bridge->bus) {
			pci_lock_rescan_remove();
			pci_stop_root_bus(hv->bridge->bus);
			pci_remove_root_bus(hv->bridge->bus);
			pci_unlock_rescan_remove();
		}
		pci_free_host_bridge(hv->bridge);
		hv->bridge = NULL;
		hv->bridge_scanned = false;
	}
}

/* -------------------------------------------------------------------------
 * Phase 3: Dedicated vgpu-disp kthread & Verus-gated Host Display RPC Queue
 * ------------------------------------------------------------------------- */

static int vgpu_hv_validate_disp_req(struct vgpu_hv_state *hv,
				     struct vgpu_hv_disp_req *req)
{
	if (!hv || !hv->slice_live || !req)
		return -EINVAL;
	if (!vgpu_host_video_allow_disp_rpc_v1(req->is_ctrl, req->disp_id)) {
		atomic64_inc(&hv->disp_rpc_denied);
		return -EPERM;
	}
	if (req->has_fb_surface) {
		u64 phys_fb = 0;
		int rc = vgpu_host_video_relocate_fb_v1(hv->slice.base,
							hv->slice.size,
							req->fb_rel_off,
							req->fb_len,
							&phys_fb);
		if (rc != VGPU_OK) {
			atomic64_inc(&hv->disp_rpc_denied);
			return -ERANGE;
		}
		req->fb_phys_relocated = phys_fb;
	}
	return 0;
}

static int vgpu_hv_disp_thread_fn(void *arg)
{
	struct vgpu_hv_state *hv = arg;

	complete(&hv->disp_ready);

	while (!kthread_should_stop()) {
		struct vgpu_hv_disp_req req;
		bool have_req = false;
		unsigned long flags;

		wait_event(hv->disp_wq,
			   kthread_should_stop() ||
			   READ_ONCE(hv->disp_stopping) ||
			   READ_ONCE(hv->disp_head) != READ_ONCE(hv->disp_tail));

		if (kthread_should_stop() || READ_ONCE(hv->disp_stopping))
			break;

		spin_lock_irqsave(&hv->disp_lock, flags);
		if (hv->disp_head != hv->disp_tail) {
			req = hv->disp_q[hv->disp_head];
			hv->disp_head = (hv->disp_head + 1u) % VGPU_HV_DISP_Q_LEN;
			have_req = true;
		}
		spin_unlock_irqrestore(&hv->disp_lock, flags);

		if (!have_req)
			continue;

		req.status = vgpu_hv_validate_disp_req(hv, &req);
		if (req.status == 0) {
			struct vgpu_rs_dev *d = hv->dev;
			bool pf_ok = d && d->gsp_booted &&
				     !READ_ONCE(d->pf_fatal_reset) &&
				     READ_ONCE(d->pf_stop_state) == VGPU_PF_STOP_RUNNING;

			if (!pf_ok) {
				req.status = -ENODEV;
			} else if (req.rpc_fn != 0 && req.payload_len > 0) {
				size_t rlen = 0;

				req.status = vgpu_rs_host_raw_rpc(d, req.rpc_fn,
								  req.payload,
								  req.payload_len,
								  &req.rpc_result,
								  NULL, 0, &rlen);
				if (req.status == 0) {
					atomic64_inc(&hv->disp_rpc_ok);
					vgpu_hv_inject_msi(hv, 0);
				}
			} else {
				/* Dry-run / self-test validation item */
				atomic64_inc(&hv->disp_rpc_ok);
			}
		}

		if (req.done)
			complete(req.done);
	}
	return 0;
}

static int vgpu_hv_disp_init(struct vgpu_hv_state *hv)
{
	hv->disp_stopping = false;

	hv->disp_thread = kthread_run(vgpu_hv_disp_thread_fn, hv,
				      "vgpu-disp-%04x", hv->vpci_domain);
	if (IS_ERR(hv->disp_thread)) {
		int rc = PTR_ERR(hv->disp_thread);

		hv->disp_thread = NULL;
		return rc;
	}
	wait_for_completion(&hv->disp_ready);
	return 0;
}

static void vgpu_hv_disp_exit(struct vgpu_hv_state *hv)
{
	unsigned long flags;

	if (!hv->disp_thread)
		return;

	WRITE_ONCE(hv->disp_stopping, true);
	wake_up_all(&hv->disp_wq);
	kthread_stop(hv->disp_thread);
	hv->disp_thread = NULL;

	/* Drain any remaining queued waiters safely. */
	spin_lock_irqsave(&hv->disp_lock, flags);
	while (hv->disp_head != hv->disp_tail) {
		struct completion *c = hv->disp_q[hv->disp_head].done;

		hv->disp_head = (hv->disp_head + 1u) % VGPU_HV_DISP_Q_LEN;
		if (c)
			complete(c);
	}
	spin_unlock_irqrestore(&hv->disp_lock, flags);
}

/* -------------------------------------------------------------------------
 * Init Self-Check: Proves Verus + Hybrid BAR0 + kretprobe + kmmio Live
 * ------------------------------------------------------------------------- */
static int vgpu_hv_run_self_check(struct vgpu_hv_state *hv)
{
	u64 phys_fb = 0;
	int rc;

	/* 1. Verus FB relocation: accept in-slice, reject out-of-slice. */
	rc = vgpu_host_video_relocate_fb_v1(hv->slice.base, hv->slice.size,
					    0ULL, PAGE_SIZE, &phys_fb);
	if (rc != VGPU_OK || phys_fb != hv->slice.base) {
		pr_err("vgpu_rs: HOST_VIDEO self-check failed (in-slice relocate rc=%d)\n", rc);
		return -EFAULT;
	}
	rc = vgpu_host_video_relocate_fb_v1(hv->slice.base, hv->slice.size,
					    hv->slice.size, PAGE_SIZE, &phys_fb);
	if (rc == VGPU_OK) {
		pr_err("vgpu_rs: HOST_VIDEO self-check failed (OOB relocate accepted!)\n");
		return -EFAULT;
	}

	/* 2. Verus display RPC gate: allow host display, reject non-display/NV2080. */
	if (!vgpu_host_video_allow_disp_rpc_v1(0u, 0x0073u) ||
	    !vgpu_host_video_allow_disp_rpc_v1(1u, 0x00730101u) ||
	    vgpu_host_video_allow_disp_rpc_v1(0u, 0xc574u) ||
	    vgpu_host_video_allow_disp_rpc_v1(1u, 0x20800101u)) {
		pr_err("vgpu_rs: HOST_VIDEO self-check failed (Verus disp RPC gate)\n");
		return -EFAULT;
	}

	/* 3. Verify Hybrid BAR0 4 KiB PTE boundary isolation (x86_64):
	 *    0x60f000 (below NV_PDISP) and 0x700000 (PRAMIN) MUST map to shadow RAM
	 *    at PG_LEVEL_4K, while 0x610000 (NV_PDISP base) maps to physical BAR0. */
#ifdef CONFIG_X86_64
	if (hv->hybrid_bar0 && hv->dev && hv->dev->pdev) {
		phys_addr_t pf_bar0 = pci_resource_start(hv->dev->pdev, 0);
		unsigned int lvl_lo = 0, lvl_disp = 0, lvl_pramin = 0;
		pte_t *p_lo = lookup_address((unsigned long)hv->hybrid_bar0 + 0x0060f000UL, &lvl_lo);
		pte_t *p_disp = lookup_address((unsigned long)hv->hybrid_bar0 + 0x00610000UL, &lvl_disp);
		pte_t *p_pramin = lookup_address((unsigned long)hv->hybrid_bar0 + 0x00700000UL, &lvl_pramin);

		if (!p_lo || lvl_lo != PG_LEVEL_4K ||
		    pte_pfn(*p_lo) != page_to_pfn(hv->shadow_pages[0x60fu]) ||
		    !p_disp || lvl_disp != PG_LEVEL_4K ||
		    pte_pfn(*p_disp) != (unsigned long)((pf_bar0 + 0x00610000ULL) >> PAGE_SHIFT) ||
		    !p_pramin || lvl_pramin != PG_LEVEL_4K ||
		    pte_pfn(*p_pramin) != page_to_pfn(hv->shadow_pages[0x700u])) {
			pr_err("vgpu_rs: HOST_VIDEO self-check failed (4K PTE boundary check)\n");
			return -EFAULT;
		}
	}
#endif

#if defined(CONFIG_X86_64) && defined(CONFIG_KPROBES)
	/* 4. Verify kretprobe(__ioremap_caller) + kprobe(iounmap) on virtual BAR0. */
	if (hv->ioremap_krp_active && hv->iounmap_kp_active && hv->vbar0_res_active) {
		void __iomem *mapped = ioremap(hv->vbar0_res.start, PAGE_SIZE);
		u32 shadow_boot0 = 0;
		u32 phys_boot0 = vgpu_rs_phys_read32(hv->dev, 0x000000u);

		if (mapped != hv->hybrid_bar0) {
			pr_err("vgpu_rs: HOST_VIDEO self-check failed (ioremap redirect miss)\n");
			if (mapped)
				iounmap(mapped);
			return -EFAULT;
		}
		shadow_boot0 = readl(mapped);
		iounmap(mapped);

		if (shadow_boot0 != phys_boot0 ||
		    atomic64_read(&hv->ioremap_redirects) < 1 ||
		    atomic64_read(&hv->iounmap_intercepts) < 1) {
			pr_err("vgpu_rs: HOST_VIDEO self-check failed (boot0=0x%08x/0x%08x redir=%lld unmap=%lld)\n",
			       shadow_boot0, phys_boot0,
			       (long long)atomic64_read(&hv->ioremap_redirects),
			       (long long)atomic64_read(&hv->iounmap_intercepts));
			return -EFAULT;
		}
	}
#endif

	/* 5. Verify vgpu-disp kthread end-to-end Verus validation round-trip.
	 *    Uses hv->self_check_done (heap-owned in hv, outliving vgpu-disp
	 *    teardown) so a timeout can never leave a dangling stack pointer. */
	{
		unsigned long flags;
		u32 next_tail;
		bool queued = false;

		reinit_completion(&hv->self_check_done);
		spin_lock_irqsave(&hv->disp_lock, flags);
		next_tail = (hv->disp_tail + 1u) % VGPU_HV_DISP_Q_LEN;
		if (next_tail != hv->disp_head) {
			struct vgpu_hv_disp_req *slot = &hv->disp_q[hv->disp_tail];

			memset(slot, 0, sizeof(*slot));
			slot->rpc_fn = 0; /* dry-run validation */
			slot->is_ctrl = 0;
			slot->disp_id = 0x0073u; /* NV04_DISPLAY_COMMON */
			slot->has_fb_surface = true;
			slot->fb_rel_off = 0ULL;
			slot->fb_len = PAGE_SIZE;
			slot->done = &hv->self_check_done;
			hv->disp_tail = next_tail;
			queued = true;
		}
		spin_unlock_irqrestore(&hv->disp_lock, flags);
		if (!queued) {
			pr_err("vgpu_rs: HOST_VIDEO self-check failed (disp queue full)\n");
			return -ENOSPC;
		}
		wake_up(&hv->disp_wq);

		if (!wait_for_completion_timeout(&hv->self_check_done, 2 * HZ) ||
		    atomic64_read(&hv->disp_rpc_ok) < 1) {
			pr_err("vgpu_rs: HOST_VIDEO self-check failed (vgpu-disp round-trip)\n");
			return -EFAULT;
		}
	}

	return 0;
}

/* -------------------------------------------------------------------------
 * Public Entry Points (called from vgpu_rs_kmod.c / mdev_vfio.c)
 * ------------------------------------------------------------------------- */

int vgpu_hv_optin_preflight(const struct vgpu_rs_dev *d, bool boot_gsp)
{
	u64 req_bytes;

	if (!host_video)
		return 0;
#ifndef CONFIG_X86_64
	pr_err("vgpu_rs: host_video=1 Option-D hybrid BAR0 is currently supported on x86_64 only\n");
	return -EOPNOTSUPP;
#endif
	if (!boot_gsp) {
		pr_err("vgpu_rs: host_video=1 requires boot_gsp=1\n");
		return -EINVAL;
	}
	if (!d || d->chip.memory_model == VGPU_MEM_MODEL_UNIFIED_0FB) {
		pr_err("vgpu_rs: host_video=1 is not supported on 0FB unified-memory profiles\n");
		return -EOPNOTSUPP;
	}
	req_bytes = (u64)host_vram_mb << 20;
	if (!vgpu_host_video_validate_vram_v1(req_bytes, 1ULL << 37)) {
		pr_err("vgpu_rs: invalid host_vram_mb=%u (must be 2 MiB-aligned, >= 64 MiB)\n",
		       host_vram_mb);
		return -EINVAL;
	}
	return 0;
}

static void vgpu_hv_vpci_remove_work_fn(struct work_struct *work)
{
	struct vgpu_hv_state *hv = container_of(work, struct vgpu_hv_state, vpci_remove_work);

	mutex_lock(&hv->vpci_lock);
	vgpu_hv_vpci_exit(hv);
	mutex_unlock(&hv->vpci_lock);
}

int vgpu_hv_optin_init(struct vgpu_rs_dev *d)
{
	struct vgpu_hv_state *hv;
	u64 req_bytes, valid_bytes;
	int rc;

	if (!host_video)
		return 0;
#ifndef CONFIG_X86_64
	pr_err("vgpu_rs: host_video=1 Option-D hybrid BAR0 is currently supported on x86_64 only\n");
	return -EOPNOTSUPP;
#endif

	if (!d || !d->gsp_booted || !d->fbheap) {
		pr_err("vgpu_rs: host_video=1 requires boot_gsp=1 and an initialized discrete FbHeap\n");
		return -EOPNOTSUPP;
	}
	if (d->chip.memory_model == VGPU_MEM_MODEL_UNIFIED_0FB) {
		pr_err("vgpu_rs: host_video=1 is not supported on 0FB unified-memory profiles\n");
		return -EOPNOTSUPP;
	}

	req_bytes = (u64)host_vram_mb << 20;
	valid_bytes = vgpu_host_video_validate_vram_v1(req_bytes, d->usable_size);
	if (!valid_bytes) {
		pr_err("vgpu_rs: invalid host_vram_mb=%u (must be 2 MiB-aligned, >= 64 MiB, <= %llu MiB usable)\n",
		       host_vram_mb, d->usable_size >> 20);
		return -EINVAL;
	}

	hv = kzalloc(sizeof(*hv), GFP_KERNEL);
	if (!hv)
		return -ENOMEM;

	hv->dev = d;
	hv->hv_gen = (u64)atomic64_inc_return(&g_hv_gen_seq);
	mutex_init(&hv->quiesce_lock);
	mutex_init(&hv->vpci_lock);
	INIT_WORK(&hv->vpci_remove_work, vgpu_hv_vpci_remove_work_fn);
	spin_lock_init(&hv->cfg_lock);
	spin_lock_init(&hv->disp_lock);
	init_waitqueue_head(&hv->disp_wq);
	init_completion(&hv->disp_ready);
	init_completion(&hv->self_check_done);
#if defined(CONFIG_X86_64) && defined(CONFIG_KPROBES)
	spin_lock_init(&hv->map_lock);
#endif
#if defined(CONFIG_PCI_MSI) && defined(CONFIG_IRQ_DOMAIN_HIERARCHY)
	spin_lock_init(&hv->msi_lock);
	init_irq_work(&hv->msi_irq_work, vgpu_hv_msi_irq_work_fn);
#endif

	/* Phase 1: Reserve dedicated disjoint Verus FbHeap host display slice. */
	mutex_lock(&d->heap_lock);
	rc = vgpu_fbheap_alloc_slice(d->fbheap, VGPU_HV_VM_ID, 1ULL, valid_bytes, &hv->slice);
	mutex_unlock(&d->heap_lock);
	if (rc != VGPU_OK) {
		pr_err("vgpu_rs: failed to reserve %llu MiB Verus FbHeap host-video slice rc=%d\n",
		       valid_bytes >> 20, rc);
		kfree(hv);
		return -ENOSPC;
	}
	hv->slice_live = true;
	hv->vram_bytes = valid_bytes;

	/* Reserve single-instance global active slot before registering hooks. */
	mutex_lock(&g_hv_global_lock);
	if (rcu_dereference_protected(g_hv_active, lockdep_is_held(&g_hv_global_lock))) {
		mutex_unlock(&g_hv_global_lock);
		pr_err("vgpu_rs: HOST_VIDEO only supports one active host-video GPU instance\n");
		rc = -EBUSY;
		goto err_cleanup;
	}

	/* Phase 2A: Build Verus-classified 16 MiB Hybrid BAR0 (vmap_pfn + 4 KiB guard). */
	rc = vgpu_hv_hybrid_bar0_init(hv);
	if (rc) {
		mutex_unlock(&g_hv_global_lock);
		goto err_cleanup;
	}

	/* Allocate non-RAM iomem_resource windows for virtual BAR0 + BAR1. */
	rc = vgpu_hv_alloc_resources(hv);
	if (rc) {
		mutex_unlock(&g_hv_global_lock);
		goto err_cleanup;
	}

	/* Publish active host-video instance before arming ioremap/iounmap kprobes. */
	rcu_assign_pointer(g_hv_active, hv);
	mutex_unlock(&g_hv_global_lock);

	rc = vgpu_hv_kprobes_init(hv);
	if (rc)
		goto err_cleanup;

	/* Phase 3: Launch dedicated vgpu-disp kthread and run live self-check
	 * while physical device_lock protects BAR0 from hot-remove (#105 Astra R2 #2).
	 * Virtual PCI root bridge creation (vgpu_hv_optin_publish_vpci) is deferred
	 * until after physical pci_driver probe releases device_lock to avoid
	 * pci_rescan_remove_lock inversion (#105 Astra #3). */
	rc = vgpu_hv_disp_init(hv);
	if (rc)
		goto err_cleanup;

	d->hv = hv;

	rc = vgpu_hv_run_self_check(hv);
	if (rc) {
		vgpu_hv_optin_exit(d);
		return rc;
	}
	return 0;

err_cleanup:
	d->hv = hv;
	vgpu_hv_optin_exit(d);
	return rc;
}

int vgpu_hv_optin_publish_vpci(struct vgpu_rs_dev *d)
{
	struct vgpu_hv_state *hv;
	int rc;

	if (!d || !d->hv)
		return 0;
	hv = d->hv;

	/* Phase 2C + 2D: Create MSI parent IRQ domain + virtual PCI root bridge 8000:00:00.0
	 * outside physical PCI device_lock. Serialize with deferred hot-remove teardown. */
	mutex_lock(&hv->vpci_lock);
	if (READ_ONCE(hv->hw_quiesced)) {
		mutex_unlock(&hv->vpci_lock);
		return -ENODEV;
	}
	rc = vgpu_hv_vpci_init(hv);
	mutex_unlock(&hv->vpci_lock);
	if (rc)
		return rc;

	pr_info("vgpu_rs: HOST_VIDEO Phase-2/3 ACTIVE: vpci=%04x:00:00.0 bar0=[0x%llx..0x%llx) bar1=[0x%llx..0x%llx) direct_disp=%u guard_4k=%u trapped_shadow=%u redir=%lld disp_ok=%lld autoprobe=%u host_slice=[0x%llx..0x%llx) (%llu MiB, owner=0x%x)\n",
		hv->vpci_domain,
		(u64)hv->vbar0_res.start, (u64)hv->vbar0_res.end + 1ULL,
		hv->vbar1_res_active ? (u64)hv->vbar1_res.start : 0ULL,
		hv->vbar1_res_active ? (u64)hv->vbar1_res.end + 1ULL : 0ULL,
		hv->direct_disp_pages, hv->guard_4k_pages, hv->trapped_pages,
#if defined(CONFIG_X86_64) && defined(CONFIG_KPROBES)
		(long long)atomic64_read(&hv->ioremap_redirects),
#else
		0LL,
#endif
		(long long)atomic64_read(&hv->disp_rpc_ok),
		host_video_autoprobe ? 1u : 0u,
		hv->slice.base, hv->slice.base + hv->slice.size,
		hv->vram_bytes >> 20, VGPU_HV_VM_ID);
	return 0;
}

void vgpu_hv_optin_unpublish_vpci(struct vgpu_rs_dev *d)
{
	struct vgpu_hv_state *hv;

	if (!d || !d->hv)
		return;
	hv = d->hv;

	/* Stop vgpu-disp and new ioremap redirects before tearing down virtual
	 * PCI root bridge (quiesce_lock is released BEFORE vpci_lock / pci_lock_rescan_remove). */
	mutex_lock(&hv->quiesce_lock);
	vgpu_hv_disp_exit(hv);
	vgpu_hv_kprobes_stop_ioremap(hv);
	mutex_unlock(&hv->quiesce_lock);

	mutex_lock(&hv->vpci_lock);
	vgpu_hv_vpci_exit(hv);
	mutex_unlock(&hv->vpci_lock);
}

void vgpu_hv_optin_quiesce(struct vgpu_rs_dev *d)
{
	struct vgpu_hv_state *hv;
	bool scrub_ok = false;

	if (!d || !d->hv)
		return;
	hv = d->hv;

	/* Safe to invoke inside physical pci_driver.remove() (which holds
	 * device_lock and on hot-remove pci_rescan_remove_lock): never acquires
	 * pci_lock_rescan_remove(), stops disp/ioremap, restores physical BAR0
	 * display PTEs back to shadow RAM, queues deferred virtual-bridge
	 * removal for unexpected hot-remove, and releases/scrubs the FbHeap
	 * slice while GSP-RM is still live. */
	WRITE_ONCE(hv->hw_quiesced, true);
	mutex_lock(&hv->quiesce_lock);
	vgpu_hv_disp_exit(hv);
	vgpu_hv_kprobes_stop_ioremap(hv);
	vgpu_hv_restore_disp_ptes(hv);
	mutex_unlock(&hv->quiesce_lock);

	schedule_work(&hv->vpci_remove_work);

	if (hv->slice_live && d->fbheap) {
		bool can_scrub = !d->boot_leaked && d->gsp_booted &&
				 READ_ONCE(d->pf_stop_state) == VGPU_PF_STOP_RUNNING;
		struct vgpu_scrub_ticket tick;
		u64 fence = 0;
		u32 first = (u32)(hv->slice.base >> 21);
		u32 count = (u32)(hv->slice.size >> 21);
		bool scrub_started = false;

		hv->slice_live = false;
		mutex_lock(&d->scrub_tx_lock);
		can_scrub = can_scrub &&
			    !READ_ONCE(d->pf_fatal_reset) &&
			    READ_ONCE(d->pf_stop_state) == VGPU_PF_STOP_RUNNING;
		mutex_lock(&d->heap_lock);
		(void)vgpu_fbheap_release_slice(d->fbheap, &hv->slice, can_scrub ? 1u : 0u);
		if (can_scrub &&
		    vgpu_fbheap_scrub_begin(d->fbheap, first, count, &tick) == VGPU_OK &&
		    vgpu_fbheap_scrub_submit(d->fbheap, &tick, &fence) == VGPU_OK)
			scrub_started = true;
		mutex_unlock(&d->heap_lock);

		if (scrub_started) {
			int zrc = vgpu_rs_phys_vram_zero(d, hv->slice.base, hv->slice.size);
			bool pf_ok = !READ_ONCE(d->pf_fatal_reset) &&
				     READ_ONCE(d->pf_stop_state) == VGPU_PF_STOP_RUNNING;

			scrub_ok = (zrc == 0 && pf_ok);
			mutex_lock(&d->heap_lock);
			(void)vgpu_fbheap_scrub_done(d->fbheap, &tick, fence,
						     scrub_ok ? 1u : 0u,
						     scrub_ok ? 1u : 0u);
			mutex_unlock(&d->heap_lock);
		}
		mutex_unlock(&d->scrub_tx_lock);
		pr_info("vgpu_rs: HOST_VIDEO opt-in quiesced cleanly (vpci=%04x:00:00.0, slice=[0x%llx..0x%llx), clean=%u)\n",
			hv->vpci_domain, hv->slice.base,
			hv->slice.base + hv->slice.size, scrub_ok ? 1u : 0u);
	}
}

u64 vgpu_hv_optin_reserved_bytes(const struct vgpu_rs_dev *d)
{
	if (!d || !d->hv || !d->hv->slice_live)
		return 0ULL;
	return d->hv->vram_bytes;
}

void vgpu_hv_optin_exit(struct vgpu_rs_dev *d)
{
	struct vgpu_hv_state *hv;

	if (!d || !d->hv)
		return;

	/* Idempotently tear down virtual PCI root bridge (outside device_lock /
	 * pci_rescan_remove_lock), quiesce slice, and drain any deferred
	 * hot-remove virtual-bridge cleanup work before freeing hv. */
	vgpu_hv_optin_unpublish_vpci(d);
	vgpu_hv_optin_quiesce(d);

	hv = d->hv;
	flush_work(&hv->vpci_remove_work);
	d->hv = NULL;

	mutex_lock(&g_hv_global_lock);
	if (rcu_dereference_protected(g_hv_active, lockdep_is_held(&g_hv_global_lock)) == hv)
		rcu_assign_pointer(g_hv_active, NULL);
	mutex_unlock(&g_hv_global_lock);
	synchronize_rcu();

	vgpu_hv_kprobes_exit(hv);
	vgpu_hv_msi_exit(hv);
	vgpu_hv_hybrid_bar0_exit(hv);
	vgpu_hv_free_resources(hv);
	kfree(hv);
}

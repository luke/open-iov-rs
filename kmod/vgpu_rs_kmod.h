/* SPDX-License-Identifier: MIT */
/*
 * vgpu_rs_kmod.h - Shared internal declarations between vgpu_rs_kmod.c
 * (physical GA102 GSP-RM host bring-up) and vgpu_rs_mdev.c (VFIO-mdev
 * guest virtualization & real-VRAM slice proxy).
 */
#ifndef VGPU_RS_KMOD_H
#define VGPU_RS_KMOD_H

#include <linux/list.h>
#include <linux/mdev.h>
#include <linux/mutex.h>
#include <linux/pci.h>
#include <linux/scatterlist.h>
#include <linux/spinlock.h>
#include <linux/types.h>

#include "vgpu_rs.h"
#include "vgpu_rs_ce_shadow.h"

struct clk;
struct icc_path;

#define VGPU_GB10_MAX_CLKS 6u
#define VGPU_MAX_PFS       8u
#define VGPU_MDEV_TYPE_COUNT 5u

#define VGPU_PAGE_SIZE          0x1000u
#define VGPU_QUEUE_PTE_COUNT    129u
#define VGPU_QUEUE_CMD_PAGE     1u
#define VGPU_QUEUE_STAT_PAGE    65u
#define VGPU_QUEUE_CMD_SIZE     0x40000u
#define VGPU_QUEUE_STAT_SIZE    0x40000u
#define VGPU_LOG_PAGES          16u
#define VGPU_RADIX3_CHUNK_PAGES 256u
#define VGPU_RADIX3_MAX_CHUNKS  128u
#define VGPU_PROM_MAX_BYTES     0x100000u
#define VGPU_RX_BUF_SIZE        (16u * VGPU_PAGE_SIZE)

struct dma_chunk {
	void *va;
	dma_addr_t dma;
	void **page_va;
	dma_addr_t *page_dma;
	u32 pages;
};

struct radix3_buf {
	struct dma_chunk table;
	struct dma_chunk chunks[VGPU_RADIX3_MAX_CHUNKS];
	u32 nr_chunks;
	u32 data_pages;
	u32 l2_pages;
};

struct msgq_tx_hdr {
	__le32 version;
	__le32 size;
	__le32 msg_size;
	__le32 msg_count;
	__le32 write_ptr;
	__le32 flags;
	__le32 rx_hdr_off;
	__le32 entry_off;
};

enum vgpu_pf_stop_state {
	VGPU_PF_STOP_RUNNING = 0,
	VGPU_PF_STOP_IN_PROGRESS = 1,
	VGPU_PF_STOP_CONFIRMED = 2,
	VGPU_PF_STOP_FAILED = 3,
};

struct vgpu_host_ce_scrub;
struct vgpu_rs_dev;
struct vgpu_rs_mdev;

struct vgpu_mdev_type_desc {
	struct mdev_type mtype;
	struct vgpu_rs_dev *parent;
	u64 vram_bytes;
	u32 max_instances;
};

enum vgpu_singleton_state {
	VGPU_SGL_UNCLAIMED = 0,
	VGPU_SGL_PENDING = 1,
	VGPU_SGL_ACTIVE = 2,
	VGPU_SGL_QUARANTINED = 3,
};

struct vgpu_singleton_slot {
	enum vgpu_singleton_state state;
	u32 owner_vm_id;
	u64 owner_gen;
};

struct vgpu_golden_buf {
	u16 bid;
	bool is_sys;
	u64 gpa;
	u64 host_dma;
	u64 sz;
	void *pf_cpu;      /* PF-owned coherent buffer for SYS golden capture (never mapped to VM) */
	dma_addr_t pf_dma;
	u64 pf_vram_pa;    /* PF-owned VRAM capture address outside FbHeap (never mapped to VM) */
	size_t pf_sz;
	bool fw_visible;   /* true once sent to GSP-RM; never freed until confirmed FW stop (Astra R4 #11) */
	u32 nz_dw;         /* non-zero dword count; 0 means leave guest buffer intact */
	size_t snap_len;   /* immutable allocated byte length of data (Astra #7) */
	void *data;
};

#define VGPU_GOLDEN_RETIRED_MAX 8

struct vgpu_rs_dev {
	struct pci_dev *pdev;
	struct pci_dev *bridge;
	struct pci_dev *sibling;
	void *devres_grp;
	void __iomem *bar0_lo;   /* BAR0 [0x000000 .. 0x700000) UC */
	void __iomem *pramin_wc; /* BAR0 [0x700000 .. 0x800000) WC for fast VRAM scrub/copy */
	void __iomem *bar0_hi;   /* BAR0 [0x800000 .. 0x1000000) UC */
	struct vgpu_chip_info_v1 chip;
	bool chip_detected;
	struct vgpu_host_boot boot;
	bool region_req;
	bool dev_enabled;
	bool pm_locked;
	bool bridge_rpm_was_auto;
	bool sibling_rpm_was_auto;
	bool pdev_rpm_was_auto;
	bool gsp_booted;
	bool boot_in_progress;
	bool boot_leaked;
	char *saved_driver_override;
	bool driver_override_changed;
	bool pci_drv_bound;
	bool hw_torn_down;
	int probe_rc;

	/* Cached physical GPU VBIOS PROM image (for guest PROM reads) */
	u8 *vbios_rom;
	u32 vbios_len;

	/* M3.1 DMA staging buffers */
	struct dma_chunk wpr_meta;
	struct dma_chunk libos_args;
	struct dma_chunk gsp_args;
	struct dma_chunk fmc;
	struct dma_chunk fmc_image;
	struct dma_chunk fmc_boot_params;
	struct dma_chunk frts_sysmem;
	struct dma_chunk signature;
	struct dma_chunk login;
	struct dma_chunk logintr;
	struct dma_chunk logrm;
	struct dma_chunk logmnoc;
	struct dma_chunk logdbg;
	struct dma_chunk logroot;
	struct dma_chunk logkrnl;
	struct dma_chunk notify_op_surf;
	struct dma_chunk queue;
	struct radix3_buf radix3;

	/* GB20B (0FB) 512 MiB SMMUv3 IOVA-contiguous sysmem heap + SoC clocks */
	struct page **gb10_sysheap_blocks;
	u8 *gb10_sysheap_orders;
	u32 gb10_sysheap_nblocks;
	struct sg_table gb10_sysheap_sgt;
	bool gb10_sysheap_mapped;
	dma_addr_t gb10_sysheap_dma;
	u64 gb10_sysheap_size;
	struct clk *gb10_clks[VGPU_GB10_MAX_CLKS];
	unsigned long gb10_clk_orig[VGPU_GB10_MAX_CLKS];
	struct icc_path *gb10_icc_gpu;
	struct icc_path *gb10_icc_nvd;

	/* Staged HS ucode buffers (kept for clean teardown) */
	void *fwsec_frts_va;
	dma_addr_t fwsec_frts_dma;
	u32 fwsec_frts_size;
	struct vgpu_brom_params fwsec_frts_brom;

	void *fwsec_sb_va;
	dma_addr_t fwsec_sb_dma;
	u32 fwsec_sb_size;
	struct vgpu_brom_params fwsec_sb_brom;

	void *booter_load_va;
	dma_addr_t booter_load_dma;
	u32 booter_load_size;
	struct vgpu_brom_params booter_load_brom;

	void *booter_unload_va;
	dma_addr_t booter_unload_dma;
	u32 booter_unload_size;
	struct vgpu_brom_params booter_unload_brom;

	/* Turing direct Falcon PIO staged ucode buffers (kept for clean teardown) */
	u8 *tu102_fwsec_frts_buf;
	u32 tu102_fwsec_frts_size;
	struct vgpu_tu102_direct_params tu102_fwsec_frts_params;

	u8 *tu102_fwsec_sb_buf;
	u32 tu102_fwsec_sb_size;
	struct vgpu_tu102_direct_params tu102_fwsec_sb_params;

	u8 *tu102_booter_load_buf;
	u32 tu102_booter_load_size;
	struct vgpu_tu102_direct_params tu102_booter_load_params;

	u8 *tu102_booter_unload_buf;
	u32 tu102_booter_unload_size;
	struct vgpu_tu102_direct_params tu102_booter_unload_params;

	/* Status queue cursor */
	bool stat_linked;
	bool last_rpc_wp_published;
	u32 stat_msg_count;
	u32 stat_entry_off;
	u32 stat_rp;

	/* M4/M6 host RM client, Verus-verified FbHeap/HandleMap/TokenMap & locks */
	struct mutex rpc_lock;
	struct mutex heap_lock;
	struct mutex mmu_inv_lock;
	spinlock_t pramin_lock;
	u32 pramin_win_cur;
	bool pramin_win_valid;
	u8 *rpc_tx_buf;
	u8 *rpc_rx_buf;
	struct vgpu_gsp_static_info static_info;
	u8 *static_info_raw;
	size_t static_info_raw_len;
	struct vgpu_fb_region_info fb_regions;
	struct vgpu_fbheap *fbheap;
	struct vgpu_handlemap *hmap;
	struct vgpu_tokenmap *tmap;
	u32 host_client;
	u32 host_device;
	u32 host_subdevice;
	u64 fb_bytes;
	u64 usable_base;
	u64 usable_size;

	/* M6 VFIO-mdev parent state (per-PF types so Multi-PF scales cleanly) */
	struct mdev_parent mdev_parent;
	bool mdev_parent_registered;
	struct vgpu_mdev_type_desc mdev_types[VGPU_MDEV_TYPE_COUNT];
	struct mdev_type *mdev_type_ptrs[VGPU_MDEV_TYPE_COUNT];
	struct mutex mdev_lock;
	struct list_head mdev_list;
	u32 mdev_total_count; /* atomic reservation cap <= VGPU_MDEV_MAX_PARKED_MDEVS (#101 M1) */
	u32 next_vm_id;
	unsigned long vm_id_bitmap;     /* recycled active VM IDs 1..32 (bits 0..31) */
	unsigned long bar1_slot_bitmap; /* Phase C EPT BAR1 slots (up to 24 bits) */
	u64 next_generation;
	/* Pre-allocated PF-stop drain snapshot (avoids GFP_KERNEL OOM during emergency
	 * reset so all <= 128 siblings have BAR1 VMAs revoked cleanly, #101 H3). */
	struct vgpu_rs_mdev *pf_stop_snap[128];

	/* Per-PF CE shadow channel quota & persistent DMA quarantine state */
	atomic_t pf_shadow_chans;
	struct vgpu_ce_shadow_quarantine shadow_quarantine;
	spinlock_t dma_quarantine_lock;
	struct list_head dma_quarantined_pins;
	struct list_head dma_quarantined_runs;
	struct list_head dma_quarantined_pts;
	struct list_head dma_quarantined_contigs;
	struct pci_dev *dma_quarantine_pdev;
	bool dma_quarantine_mod_pinned;

	/* Phase C: Partitioned physical BAR1 hardware aperture:
	 * - Native PF ReBAR mode (bar1_phys_len >= 4 GiB): up to 24 x 256 MiB full-BAR1 EPT
	 *   slots across host-owned PD1[1..12] ([512 MiB..6.5 GiB)), leaving GSP-RM PD1[0]
	 *   ([0..512 MiB)) 100% untouched.
	 * - Legacy 256 MiB fallback: 3 x 64 MiB EPT slots inside GSP-RM PD0[32..127]. */
	phys_addr_t bar1_phys_base;
	resource_size_t bar1_phys_len;
	u64 bar1_vram_pd1_pa;      /* GSP-RM's live VRAM BAR1 PD1 (for wiring/clearing PD1[1..N]) */
	u64 bar1_vram_pd0_pa;      /* Legacy: GSP-RM PD0; ReBAR: host-only VRAM PD0[0..N-1] array */
	u64 bar1_vram_pt_pool;     /* Host-only VRAM pool for BAR1 PD0/PT_SMALL/PT_BIG (Verus RM-reserved) */
	u64 bar1_vram_pt_pool_size;/* 16 MiB in ReBAR mode, 2 MiB in legacy fallback */
	u64 golden_vram_pa;        /* Host-only 6 MiB VRAM pool (3 x 2 MiB) for PF-owned golden capture (Astra R2 #11) */
	u64 golden_vram_size;
	u64 bar1_mmap_size;        /* 256 MiB (ReBAR) or 64 MiB (legacy) */
	u32 bar1_pd0_slots;        /* 128 (ReBAR) or 32 (legacy) 2 MiB slots per VM */
	u32 bar1_max_slots;        /* up to 24 (8 GiB ReBAR), 14 (4 GiB ReBAR), or 3 (legacy) */
	u32 bar1_pd1_count;        /* number of host-wired PD1 entries (1..12 in ReBAR mode, 0 legacy) */
	struct vgpu_bar1_layout bar1_layout; /* Verus-verified single source of truth */
	bool bar1_rebar_mode;
	bool bar1_hw_ready;
	bool bar1_wc_reserved; /* arch_io_reserve_memtype_wc active for demand-fault BAR1 (#101) */
	bool pf_fatal_reset; /* set when PF stop begins; blocks all new host/guest HW ops (Astra R9/R10 #10) */
	spinlock_t pf_stop_lock;
	enum vgpu_pf_stop_state pf_stop_state;
	struct completion pf_stop_done;
	wait_queue_head_t drain_readers_wq; /* PF-owned wait queue for mdev drain_readers (Astra R12 #10) */
	void *rusd_va;
	dma_addr_t rusd_dma;

	/* GA10x sysmem flush buffer (NV_PFB_NISO_FLUSH_SYSMEM_ADDR 0x100c10 / _HI 0x100c40) */
	void *flush_sysmem_va;
	dma_addr_t flush_sysmem_dma;

	/* Host-only physical Copy Engine MEMSET VRAM scrubber (#34) & PF-level
	 * FbHeap release+scrub transaction serializer (#99 Astra R2 #4/#5). */
	struct mutex scrub_tx_lock;
	struct mutex ce_scrub_lock;
	struct vgpu_host_ce_scrub *ce_scrub;

	/* Discrete GPU automatic GPC clock floor state (released back to P8 on unload) */
	bool gpc_floor_applied;
	bool gpc_boost_applied;
	u32 gpc_floor_client;
	u32 gpc_floor_subdev;
	u32 gpc_boost_client;
	u32 gpc_boost_subdev;
	bool mem_clk_offset_applied;
	s32 mem_clk_offset_saved_khz;

	/* Per-boot cryptographic 128-bit SipHash-2-4 key for VAS & BAR1 PT caches */
	u64 pt_hash_key[2];

	/* Per-device transactional singleton & golden-context capture state */
	struct mutex singleton_lock;
	struct vgpu_singleton_slot sgl_0afe;
	struct vgpu_singleton_slot sgl_0a9f;
	struct mutex golden_lock;
	bool golden_ctx_done;
	bool golden_quarantined;
	u32 golden_owner_vm_id;
	u64 golden_owner_gen;
	struct vgpu_golden_buf golden_bufs[3];
	struct vgpu_golden_buf golden_retired[VGPU_GOLDEN_RETIRED_MAX];
	u32 golden_retired_cnt;

	/* Per-device non-stall IRQ fanout registry (0-based by vm_id - 1 for active vm_id 1..=32) */
	spinlock_t nonstall_lock;
	struct vgpu_rs_mdev *active_mdevs[32];

#ifdef VGPU_HOST_VIDEO
	/* Opt-in Host Video Output (Option D) state (compiled out by default) */
	struct vgpu_hv_state *hv;
#endif
};

/* Host GPU helpers implemented in vgpu_rs_kmod.c */
u32 vgpu_rs_phys_read32(struct vgpu_rs_dev *d, u32 off);
void vgpu_rs_phys_write32(struct vgpu_rs_dev *d, u32 off, u32 val);
int vgpu_rs_phys_vram_rw(struct vgpu_rs_dev *d, u64 phys_fb_off,
			 void *buf, size_t len, bool write);
int vgpu_rs_phys_vram_zero(struct vgpu_rs_dev *d, u64 phys_fb_off, u64 len);
int vgpu_rs_ce_scrub_init(struct vgpu_rs_dev *d);
void vgpu_rs_ce_scrub_exit(struct vgpu_rs_dev *d);
int vgpu_rs_ce_scrub_quiesce_and_disable(struct vgpu_rs_dev *d);
int vgpu_rs_ce_scrub_zero(struct vgpu_rs_dev *d, u64 phys_fb_off, u64 len);
void vgpu_rs_ce_scrub_mark_stopped(struct vgpu_rs_dev *d);
int vgpu_rs_host_raw_rpc_ex(struct vgpu_rs_dev *d, u32 function,
			    const void *req, size_t req_len,
			    u32 *out_rpc_result,
			    void *out_reply, size_t out_cap,
			    size_t *out_reply_len,
			    bool *out_wp_published);
int vgpu_rs_host_raw_rpc(struct vgpu_rs_dev *d, u32 function,
			 const void *req, size_t req_len,
			 u32 *out_rpc_result,
			 void *out_reply, size_t out_cap,
			 size_t *out_reply_len);
int vgpu_rs_host_alloc_client(struct vgpu_rs_dev *d, u32 h_client,
			      u32 h_dev, u32 h_subdev);
int vgpu_rs_host_free_object(struct vgpu_rs_dev *d, u32 h_root,
			     u32 h_parent, u32 h_object);
bool vgpu_rs_pf_emergency_stop_and_reset(struct vgpu_rs_dev *d, bool all_siblings_drained);

/* VFIO-mdev lifecycle implemented in mdev_vfio.c */
int vgpu_rs_mdev_driver_init(void);
void vgpu_rs_mdev_driver_exit(void);
int vgpu_rs_mdev_init(struct vgpu_rs_dev *d);
void vgpu_rs_mdev_exit(struct vgpu_rs_dev *d);
bool vgpu_rs_init_ready(void);
int vgpu_rs_set_pci_driver_override(struct pci_dev *pdev, const char *val);
void vgpu_rs_mdev_release_golden(struct vgpu_rs_dev *d, bool hw_stopped_clean);

#endif /* VGPU_RS_KMOD_H */

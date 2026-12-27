// SPDX-License-Identifier: MIT
/*
 * mdev_mmu.c - RO metadata pins, 5-level GMMU VAS mirror, guest memory RW & GMMU walker, and BAR1 HW/EPT mirror.
 */

#include "vgpu_rs_mdev_internal.h"

/* -------------------------------------------------------------------------
 * Verus-verified GA102 GMMU v2 5-level VAS mirror (guest PDB -> host DMA PDB)
 * ------------------------------------------------------------------------- */

/* Page-table sync statistics, summed over all VMs.
 * Read /sys/module/vgpu_rs/parameters/pt_sync_stats; write anything to clear. */
enum {
	PT_ST_SYNC_FULL, PT_ST_SYNC_INCR,
	PT_ST_SYNC_FULL_NS, PT_ST_SYNC_INCR_NS,
	PT_ST_SYNC_MAX_NS,
	PT_ST_CE_WAIT_NS, PT_ST_MARK_NS,
	PT_ST_WALKS, PT_ST_WALK_NS,
	PT_ST_VRAM_PAGES, PT_ST_VRAM_FULL_PAGES, PT_ST_VRAM_NS,
	PT_ST_CACHED_PAGES, PT_ST_SYS_PAGES,
	PT_ST_PINS, PT_ST_PIN_NS,
	PT_ST_FLUSHES, PT_ST_FLUSH_NS,
	PT_ST_PT_LOCK_NS, PT_ST_MARK_HASH, PT_ST_MARK_LIST,
	PT_ST_MARK_VERIFY, PT_ST_MARK_MISMATCH,
	PT_ST_NR
};
static const char * const pt_stat_name[PT_ST_NR] = {
	"sync_full", "sync_incr",
	"sync_full_ns", "sync_incr_ns",
	"sync_max_ns",
	"ce_wait_ns", "mark_ns",
	"walks", "walk_ns",
	"vram_pages", "vram_pages_in_full", "vram_read_ns",
	"cached_pages", "sys_pages",
	"pins", "pin_ns",
	"flushes", "flush_ns",
	"pt_lock_wait_ns", "mark_by_hash", "mark_by_list",
	"mark_verified", "mark_mismatch",
};
static const char * const pt_full_reason_name[VGPU_PT_FULL_NR] = {
	"full_reset", "full_ce_virt", "full_ce_list", "full_ce_held",
	"full_fence", "full_page_list", "full_error", "full_debug", "full_check",
};
static atomic64_t pt_stat[PT_ST_NR];
/* Debug: after a hash lookup, count the page's nodes with the list scan too. */
static bool pt_mark_verify;
module_param(pt_mark_verify, bool, 0644);
MODULE_PARM_DESC(pt_mark_verify, "Cross-check the hash lookup of changed page-table pages against a list scan (debug)");
static atomic64_t pt_full_reason_cnt[VGPU_PT_FULL_NR];

static inline void pt_stat_add(u32 idx, u64 v)
{
	atomic64_add((s64)v, &pt_stat[idx]);
}

static void pt_stat_max(u32 idx, u64 v)
{
	s64 cur = atomic64_read(&pt_stat[idx]);

	while ((s64)v > cur && !atomic64_try_cmpxchg(&pt_stat[idx], &cur, (s64)v))
		;
}

static int pt_sync_stats_get(char *buf, const struct kernel_param *kp)
{
	int n = 0;
	u32 i;

	for (i = 0; i < PT_ST_NR; i++)
		n += scnprintf(buf + n, PAGE_SIZE - n, "%s %lld\n", pt_stat_name[i],
			       (long long)atomic64_read(&pt_stat[i]));
	for (i = 0; i < VGPU_PT_FULL_NR; i++)
		n += scnprintf(buf + n, PAGE_SIZE - n, "%s %lld\n", pt_full_reason_name[i],
			       (long long)atomic64_read(&pt_full_reason_cnt[i]));
	return n;
}

static int pt_sync_stats_set(const char *val, const struct kernel_param *kp)
{
	u32 i;

	for (i = 0; i < PT_ST_NR; i++)
		atomic64_set(&pt_stat[i], 0);
	for (i = 0; i < VGPU_PT_FULL_NR; i++)
		atomic64_set(&pt_full_reason_cnt[i], 0);
	return 0;
}

static const struct kernel_param_ops pt_sync_stats_ops = {
	.set = pt_sync_stats_set,
	.get = pt_sync_stats_get,
};
module_param_cb(pt_sync_stats, &pt_sync_stats_ops, NULL, 0644);
MODULE_PARM_DESC(pt_sync_stats, "Guest page-table sync counters, all VMs (write to clear)");

/* Exact destination tracking for virtual copies. */
unsigned int pt_exact = 1;
module_param(pt_exact, uint, 0644);
MODULE_PARM_DESC(pt_exact, "After a virtual copy re-read: 0=every page table, 1=only tables the copy could write (default), 2=every table, checking that mode 1 would have been right");

enum { VGPU_EXACT_CHK_NONE = 0, VGPU_EXACT_CHK_IN, VGPU_EXACT_CHK_OUT };
enum {
	EX_ST_BATCHES, EX_ST_USABLE, EX_ST_SCAN_MISSED, EX_ST_SCAN_UNRESOLVED,
	EX_ST_LATE_REMAP, EX_ST_RANGES, EX_ST_EXTENTS, EX_ST_RESOLVE_NS, EX_ST_TABLES,
	EX_ST_OK, EX_ST_MISSED, EX_ST_MISSED_CPU, EX_ST_MISSED_RACED,
	EX_ST_CHK_SYNCS, EX_ST_CHK_READ, EX_ST_CHK_READ_IN, EX_ST_CHK_CHANGED, EX_ST_CHK_UNSEEN,
	EX_ST_HIT_NS, EX_ST_HIT_SCANS, EX_ST_MAP_OK, EX_ST_MAP_WRONG,
	EX_ST_NR
};
static const char * const exact_stat_name[EX_ST_NR] = {
	"batches_wanting_full", "batches_exact", "batches_scan_missed", "batches_scan_unresolved",
	"batches_late_remap", "ranges", "extents", "resolve_ns", "tables_marked",
	"exact_ok", "exact_missed", "exact_missed_bar1", "exact_missed_raced",
	"check_syncs", "tables_reread", "tables_reread_in_set", "tables_changed", "tables_first_read",
	"hit_ns", "hit_scans", "hit_map_ok", "hit_map_wrong",
};
static const char * const pt_exact_fb_name[VGPU_EXACT_FB_NR] = {
	"fb_ranges", "fb_size", "fb_pages", "fb_v3", "fb_root", "fb_tlb", "fb_absent",
	"fb_foreign", "fb_too_big", "fb_extents", "fb_remapped", "fb_busy", "fb_pending",
	"fb_legacy",
};
static atomic64_t exact_stat[EX_ST_NR];
static atomic64_t exact_fb_cnt[VGPU_EXACT_FB_NR];
static atomic_t exact_miss_logged;
/* Most recent batch with virtual destinations, for the exact_missed log. */
static DEFINE_SPINLOCK(exact_last_lock);
static struct {
	u32 vm_id, ho, nr_ranges, nr_ext, flags, fallback;
	bool want;
	u64 seq, lo[4], hi[4];
} exact_last;

static inline void exact_add(u32 idx, u64 v)
{
	atomic64_add((s64)v, &exact_stat[idx]);
}

void mdev_exact_count_fallback(enum vgpu_pt_exact_fb why)
{
	atomic64_inc(&exact_fb_cnt[why]);
}

static int pt_exact_stats_get(char *buf, const struct kernel_param *kp)
{
	int n = 0;
	u32 i;

	for (i = 0; i < EX_ST_NR; i++)
		n += scnprintf(buf + n, PAGE_SIZE - n, "%s %lld\n", exact_stat_name[i],
			       (long long)atomic64_read(&exact_stat[i]));
	for (i = 0; i < VGPU_EXACT_FB_NR; i++)
		n += scnprintf(buf + n, PAGE_SIZE - n, "%s %lld\n", pt_exact_fb_name[i],
			       (long long)atomic64_read(&exact_fb_cnt[i]));
	return n;
}

static int pt_exact_stats_set(const char *val, const struct kernel_param *kp)
{
	u32 i;

	for (i = 0; i < EX_ST_NR; i++)
		atomic64_set(&exact_stat[i], 0);
	for (i = 0; i < VGPU_EXACT_FB_NR; i++)
		atomic64_set(&exact_fb_cnt[i], 0);
	atomic_set(&exact_miss_logged, 0);
	return 0;
}

static const struct kernel_param_ops pt_exact_stats_ops = {
	.set = pt_exact_stats_set,
	.get = pt_exact_stats_get,
};
module_param_cb(pt_exact_stats, &pt_exact_stats_ops, NULL, 0644);
MODULE_PARM_DESC(pt_exact_stats, "pt_exact counters, all VMs (write to clear)");

/* Skipping of unchanged address spaces and subtrees in the incremental sync. */
static unsigned int vas_skip;
module_param(vas_skip, uint, 0644);
MODULE_PARM_DESC(vas_skip, "Page-table sync visits: 0=every directory when a shared table is dirty (default), 1=only directories above a dirty table, 2=as 0, counting what mode 1 would have missed");

enum {
	VS_ST_FAST,
	VS_ST_WHY_FENCE, VS_ST_WHY_FLUSH, VS_ST_WHY_WRITE, VS_ST_WHY_ALIAS, VS_ST_WHY_BAR1,
	VS_ST_WHY_SYS, VS_ST_WHY_CHAN, VS_ST_ONLY_BAR1, VS_ST_ONLY_ALIAS,
	VS_ST_BAR1_SCANS, VS_ST_BAR1_HITS, VS_ST_BAR1_ALIASES, VS_ST_BAR1_NO_MAP,
	VS_ST_GLOBAL_MARKS, VS_ST_PARENT_OVF,
	VS_ST_WALK_CLEAN, VS_ST_WALK_SYS, VS_ST_WALK_DIRTY,
	VS_ST_OK, VS_ST_MISSED_WALK, VS_ST_MISSED_ALIAS, VS_ST_MISSED_FAST, VS_ST_UNCLEAR,
	VS_ST_NR
};
static const char * const vas_skip_stat_name[VS_ST_NR] = {
	"sync_skipped",
	"why_fence", "why_flush", "why_write", "why_alias", "why_bar1",
	"why_sys_pt", "why_chan", "only_bar1", "only_alias",
	"bar1_scans", "bar1_tables", "bar1_alias_tables", "bar1_no_exact_map",
	"all_dirs_marked", "parent_overflow",
	"walk_clean", "walk_sys_pt", "walk_dirty",
	"check_ok", "missed_walk", "missed_alias", "missed_fast", "check_unclear",
};
static atomic64_t vas_skip_stat[VS_ST_NR];
static atomic_t vas_skip_miss_logged;

static inline void vs_add(u32 idx, u64 v)
{
	atomic64_add((s64)v, &vas_skip_stat[idx]);
}

static int vas_skip_stats_get(char *buf, const struct kernel_param *kp)
{
	int n = 0;
	u32 i;

	for (i = 0; i < VS_ST_NR; i++)
		n += scnprintf(buf + n, PAGE_SIZE - n, "%s %lld\n", vas_skip_stat_name[i],
			       (long long)atomic64_read(&vas_skip_stat[i]));
	return n;
}

static int vas_skip_stats_set(const char *val, const struct kernel_param *kp)
{
	u32 i;

	for (i = 0; i < VS_ST_NR; i++)
		atomic64_set(&vas_skip_stat[i], 0);
	atomic_set(&vas_skip_miss_logged, 0);
	return 0;
}

static const struct kernel_param_ops vas_skip_stats_ops = {
	.set = vas_skip_stats_set,
	.get = vas_skip_stats_get,
};
module_param_cb(vas_skip_stats, &vas_skip_stats_ops, NULL, 0644);
MODULE_PARM_DESC(vas_skip_stats, "vas_skip counters, all VMs (write to clear)");

/* vas_skip=2 found a change that mode 1 would not have picked up in this sync.
 * A write recorded while the sync runs makes the verdict unclear. */
static void mdev_vas_skip_miss(struct vgpu_rs_mdev *m, u32 stat,
			       const struct vgpu_pt_node *node, size_t idx)
{
	if (atomic_read(&m->pt_vram_dirty) == VGPU_PT_DIRTY_WRITE) {
		vs_add(VS_ST_UNCLEAR, 1);
		return;
	}
	vs_add(stat, 1);
	if (atomic_inc_return(&vas_skip_miss_logged) <= 20)
		pr_warn("vgpu_rs[vm%u]: VAS SKIP %s table=0x%llx L%u [%zu] parents=%u\n",
			m->vm_id, vas_skip_stat_name[stat], node ? node->guest_pa : 0ULL,
			node ? node->level & 0x7fu : 0u, idx, node ? node->nr_parents : 0u);
}

static u32 mdev_pt_hash(u64 guest_pa, bool guest_sys, u8 level)
{
	return (u32)(((guest_pa >> 12) ^ (guest_pa >> 24) ^ ((u64)level << 4) ^ (u64)guest_sys) & 4095u);
}

static u32 mdev_pt_dma_hash(u64 dma_pa, u8 level)
{
	return (u32)(((dma_pa >> 12) ^ (dma_pa >> 22) ^ ((u64)level << 4)) & 1023u);
}

static struct vgpu_pt_node *mdev_pt_find_locked(struct vgpu_rs_mdev *m,
						u64 guest_pa, bool guest_sys, u8 level)
{
	u32 bkt = mdev_pt_hash(guest_pa, guest_sys, level);
	struct vgpu_pt_node *node;

	lockdep_assert_held(&m->pt_lock);
	hlist_for_each_entry(node, &m->pt_ht[bkt], hnode) {
		if (node->guest_pa == guest_pa &&
		    node->guest_sys == guest_sys &&
		    node->level == level)
			return node;
	}
	return NULL;
}

static u32 mdev_meta_pin_hash(u64 iova)
{
	return (u32)(((iova >> 12) ^ (iova >> 22)) & 1023u);
}

/* Acquire a shared, read-only 4 KiB external VFIO pin for a guest SYS page-table
 * metadata page (NO device DMA mapping, NO 2 MiB coalescing, NO IOMMU_WRITE).
 * Safe under canonical pt_lock -> pin_lock order (Astra PR #4 Round-5 #2/#3). */
static int mdev_meta_pin_acquire(struct vgpu_rs_mdev *m, u64 gpa,
				 struct vgpu_meta_pin_entry **out_me)
{
	u64 iova = gpa & ~0xfffULL;
	u32 bkt = mdev_meta_pin_hash(iova);
	struct vgpu_meta_pin_entry *me;
	struct page *pg = NULL;
	int rc;

	mutex_lock(&m->pin_lock);
	if (m->unmap_inval_active &&
	    mdev_interval_overlaps(iova, iova + PAGE_SIZE,
				   m->unmap_inval_lo, m->unmap_inval_hi)) {
		mutex_unlock(&m->pin_lock);
		return -EAGAIN;
	}
	hlist_for_each_entry(me, &m->meta_pin_ht[bkt], hnode) {
		if (me->iova == iova) {
			me->refcnt++;
			if (out_me)
				*out_me = me;
			mutex_unlock(&m->pin_lock);
			return 0;
		}
	}
	me = kzalloc(sizeof(*me), GFP_KERNEL);
	if (!me) {
		mutex_unlock(&m->pin_lock);
		return -ENOMEM;
	}
	rc = vfio_pin_pages(&m->vdev, iova, 1, IOMMU_READ, &pg);
	if (rc != 1 || !pg) {
		kfree(me);
		mutex_unlock(&m->pin_lock);
		return rc < 0 ? rc : -EFAULT;
	}
	if (PageReserved(pg) || is_zone_device_page(pg)) {
		vfio_unpin_pages(&m->vdev, iova, 1);
		kfree(me);
		mutex_unlock(&m->pin_lock);
		return -EOPNOTSUPP;
	}
	me->iova = iova;
	me->page = pg;
	me->refcnt = 1u;
	hlist_add_head(&me->hnode, &m->meta_pin_ht[bkt]);
	list_add_tail(&me->lnode, &m->meta_pin_list);
	mdev_meta_pin_rb_insert_locked(m, me);
	m->meta_pin_count++;
	if (out_me)
		*out_me = me;
	mutex_unlock(&m->pin_lock);
	return 0;
}

static void mdev_meta_pin_release(struct vgpu_rs_mdev *m, u64 gpa)
{
	u64 iova = gpa & ~0xfffULL;
	u32 bkt = mdev_meta_pin_hash(iova);
	struct vgpu_meta_pin_entry *me;

	mutex_lock(&m->pin_lock);
	hlist_for_each_entry(me, &m->meta_pin_ht[bkt], hnode) {
		if (me->iova == iova) {
			if (me->refcnt > 1u) {
				me->refcnt--;
			} else {
				mdev_meta_pin_rb_erase_locked(m, me);
				hlist_del(&me->hnode);
				list_del(&me->lnode);
				vfio_unpin_pages(&m->vdev, me->iova, 1);
				kfree(me);
				if (m->meta_pin_count > 0u)
					m->meta_pin_count--;
			}
			break;
		}
	}
	mutex_unlock(&m->pin_lock);
}

static bool mdev_pa_in_bar1_mapped_locked(const struct vgpu_rs_mdev *m, u64 pa);
static bool mdev_pa_in_bar1_exact_locked(const struct vgpu_rs_mdev *m, u64 pa);

struct vgpu_pt_node *mdev_pt_get_or_alloc(struct vgpu_rs_mdev *m,
						 u64 guest_pa, bool guest_sys, u8 level)
{
	struct vgpu_rs_dev *d = m->parent;
	u32 bkt = mdev_pt_hash(guest_pa, guest_sys, level);
	struct vgpu_pt_node *node;
	struct vgpu_meta_pin_entry *meta_pin = NULL;
	void *cpu;
	dma_addr_t dma = 0;

	/* mdev_drain_dirty_pt_pages() finds a page's nodes through the hash buckets of
	 * levels 0..7, each with and without the shadow-hole bit (0x80); any other
	 * level would be missed there. */
	if (WARN_ON_ONCE((level & 0x7fu) > 7u))
		return NULL;

	hlist_for_each_entry(node, &m->pt_ht[bkt], hnode) {
		if (node->guest_pa == guest_pa &&
		    node->guest_sys == guest_sys &&
		    node->level == level) {
			if (guest_sys && !node->meta_pin) {
				int prc = mdev_meta_pin_acquire(m, guest_pa, &meta_pin);

				if (prc != 0) {
					m->pt_acq_unusable = prc != -ENOMEM;
					return NULL;
				}
				node->meta_pin = meta_pin;
			}
			return node;
		}
	}
	/* Check node capacity and allocate host mirror resources BEFORE acquiring
	 * any read-only VFIO metadata pin so rejected nodes leave the VFIO pin
	 * count completely unchanged (Astra PR #4 Round-5 #3). */
	if (m->pt_node_count >= VGPU_PT_MAX_NODES)
		return NULL;
	node = kzalloc(sizeof(*node), GFP_KERNEL);
	if (!node)
		return NULL;
	cpu = dma_alloc_coherent(&d->pdev->dev, 4096, &dma, GFP_KERNEL);
	if (!cpu) {
		kfree(node);
		return NULL;
	}
	if (guest_sys) {
		int prc = mdev_meta_pin_acquire(m, guest_pa, &meta_pin);

		if (prc != 0) {
			m->pt_acq_unusable = prc != -ENOMEM;
			dma_free_coherent(&d->pdev->dev, 4096, cpu, dma);
			kfree(node);
			return NULL;
		}
	}
	memset(cpu, 0, 4096);
	node->guest_pa = guest_pa;
	node->guest_sys = guest_sys;
	node->level = level;
	node->meta_pin = meta_pin;
	node->cpu = cpu;
	node->dma = dma;
	node->gcopy = !guest_sys ? kmalloc(level == 5 ? 256u : 4096u, GFP_KERNEL) : NULL;
	node->gcopy_valid = false;
	node->dirty = true; node->dr_part = false;
	node->child_dirty = true;
	node->cd_exact = true;
	node->reserved_slot = -1;
	node->hdma_min = U64_MAX;
	node->hdma_max = 0ULL;
	hlist_add_head(&node->hnode, &m->pt_ht[bkt]);
	hlist_add_head(&node->dma_hnode, &m->pt_dma_ht[mdev_pt_dma_hash((u64)dma, level & 0x7fu)]);
	list_add_tail(&node->lnode, &m->pt_list);
	m->pt_node_count++;
	if (guest_sys) {
		m->has_sys_pt = true;
	} else {
		set_bit((unsigned long)((guest_pa >> 12) & 0xffffULL), m->pt_page_bloom);
		if (m->pt_page_map) {
			if ((guest_pa >> 12) < m->pt_page_map_bits) {
				__set_bit((unsigned long)(guest_pa >> 12), m->pt_page_map);
			} else { /* other slice size: rebuild when next needed */
				kvfree(m->pt_page_map);
				m->pt_page_map = NULL;
			}
		}
		if (m->bar1_has_mapped_vram &&
		    mdev_pa_in_bar1_mapped_locked(m, guest_pa & ~0xfffULL))
			smp_store_release(&m->bar1_has_pt_overlap, true);
	}
	return node;
}

static unsigned long pt_mark_ranged_whole, pt_mark_no_range;
static bool pt_range_carry;
module_param(pt_range_carry, bool, 0644);
MODULE_PARM_DESC(pt_range_carry, "Keep the written byte range with every recorded page-table page, so pt_partial can use it (default 0: whole page)");

/* lohi: written bytes lo | hi << 16, as in ce_batch_dirty_lohi */
u64 mdev_pg_with_range(u64 pg, u32 lohi)
{
	u32 lo = lohi & 0xffffu, hi = lohi >> 16;

	if (!READ_ONCE(pt_range_carry) || (pg & ~(VGPU_PG_ADDR_MASK & ~0xfffULL)) ||
	    lo >= hi || hi > 0x1000u)
		return pg;
	return pg | VGPU_PG_HAS_RANGE | ((u64)(lo >> 3) << 44) | ((u64)((hi - 1u) >> 3) << 53);
}

void mdev_mark_pt_page_dirty(struct vgpu_rs_mdev *m, u64 pg)
{
	u32 lo = 0u, hi = 0x1000u;

	if (pg & VGPU_PG_HAS_RANGE) {
		lo = (u32)((pg >> 44) & 0x1ffu) << 3;
		hi = ((u32)((pg >> 53) & 0x1ffu) + 1u) << 3;
		pg &= VGPU_PG_ADDR_MASK;
		if (lo == 0u && hi == 0x1000u)
			pt_mark_ranged_whole++;
	} else {
		pt_mark_no_range++;
	}
	mdev_mark_pt_page_range_dirty(m, pg, lo, hi);
}

/* Mark every page of [gpa, gpa + len), with the bytes covered in each. */
void mdev_mark_pt_bytes_dirty(struct vgpu_rs_mdev *m, u64 gpa, u64 len)
{
	u64 end = gpa + (len ? len : 1ULL), pg;

	for (pg = gpa & ~0xfffULL; pg < end; pg += 0x1000ULL) {
		u32 lo = (u32)(max(gpa, pg) - pg), hi = (u32)(min(end, pg + 0x1000ULL) - pg);

		mdev_mark_pt_page_dirty(m, mdev_pg_with_range(pg, lo | (hi << 16)));
	}
}

/* Mark page pg dirty, written in bytes [lo, hi) of the page (pt_partial). */
void mdev_mark_pt_page_range_dirty(struct vgpu_rs_mdev *m, u64 pg, u32 lo, u32 hi)
{
	unsigned long flags;
	u32 i;

	if (lo >= hi || hi > 0x1000u) {
		lo = 0u;
		hi = 0x1000u;
	}
	spin_lock_irqsave(&m->dirty_pt_lock, flags);
	if (!m->pt_full_resync) {
		bool found = false;
		for (i = 0; i < m->dirty_pt_cnt; i++) {
			if (m->dirty_pt_pages[i] == pg) {
				u32 o = m->dirty_pt_lohi[i];

				m->dirty_pt_lohi[i] = min(o & 0xffffu, lo) | (max(o >> 16, hi) << 16);
				found = true;
				break;
			}
		}
		if (!found) {
			if (m->dirty_pt_cnt < ARRAY_SIZE(m->dirty_pt_pages)) {
				m->dirty_pt_lohi[m->dirty_pt_cnt] = lo | (hi << 16);
				m->dirty_pt_pages[m->dirty_pt_cnt++] = pg;
			} else {
				m->pt_full_resync = true;
				m->pt_full_why |= BIT(VGPU_PT_FULL_PAGE_LIST);
			}
		}
	}
	spin_unlock_irqrestore(&m->dirty_pt_lock, flags);
	atomic_inc(&m->va_tlb_gen);
	atomic_set(&m->pt_vram_dirty, 1);
}

/* `why` is a mask of BIT(VGPU_PT_FULL_*); it only feeds pt_sync_stats. */
void mdev_mark_pt_full_resync(struct vgpu_rs_mdev *m, u32 why)
{
	unsigned long flags;

	spin_lock_irqsave(&m->dirty_pt_lock, flags);
	m->pt_full_resync = true;
	m->pt_full_why |= why;
	m->dirty_pt_cnt = 0;
	spin_unlock_irqrestore(&m->dirty_pt_lock, flags);
	atomic_inc(&m->va_tlb_gen);
	atomic_inc(&m->bar_tlb_gen);
	atomic_set(&m->pt_vram_dirty, 1);
}

/* Does any extent overlap the 4 KiB page at pg? (Extents may be byte ranges.) */
static bool mdev_extents_have(const u64 *lo, const u64 *hi, u32 cnt, u64 pg)
{
	u32 i;

	for (i = 0; i < cnt; i++) {
		if (lo[i] < pg + 0x1000ULL && hi[i] > pg)
			return true;
	}
	return false;
}

/* Queue the tables a batch can have written for the next drain. In check mode
 * the next drain re-reads every table and compares against this set. */
void mdev_mark_pt_exact(struct vgpu_rs_mdev *m, const struct vgpu_ce_exact *ex)
{
	unsigned long flags;
	bool lost = false;
	u32 i, j;

	spin_lock_irqsave(&m->dirty_pt_lock, flags);
	if (!m->pt_full_resync) {
		for (i = 0; i < ex->nr_ext; i++) {
			for (j = 0; j < m->pt_exact_cnt; j++) {
				if (ex->ext_lo[i] >= m->pt_exact_lo[j] &&
				    ex->ext_hi[i] <= m->pt_exact_hi[j])
					break;
			}
			if (j < m->pt_exact_cnt)
				continue;
			if (m->pt_exact_cnt >= ARRAY_SIZE(m->pt_exact_lo)) {
				lost = true;
				break;
			}
			m->pt_exact_lo[m->pt_exact_cnt] = ex->ext_lo[i];
			m->pt_exact_hi[m->pt_exact_cnt++] = ex->ext_hi[i];
		}
		if (ex->mode == 2u && ex->want)
			m->pt_check_resync = true;
	}
	spin_unlock_irqrestore(&m->dirty_pt_lock, flags);
	if (lost) {
		mdev_exact_count_fallback(VGPU_EXACT_FB_PENDING);
		mdev_mark_pt_full_resync(m, BIT(VGPU_PT_FULL_CE_VIRT));
		return;
	}
	atomic_inc(&m->va_tlb_gen);
	atomic_inc(&m->bar_tlb_gen);
	atomic_set(&m->pt_vram_dirty, 1);
}

/* Mark everything a channel's tracked copy batch may have written. The caller
 * looked for the batch's completion first, so an unchanged generation here means
 * the GPU used one set of translations for the whole run. */
void mdev_chan_mark_dirty_set(struct vgpu_rs_mdev *m, struct vgpu_guest_chan *ch)
{
	u32 j;

	lockdep_assert_held(&m->chan_lock);
	if (ch->ce_dirty_exact && !ch->ce_dirty_full) {
		bool same = false;

		if (mdev_chan_ex_live(m, ch)) {
			mutex_lock(&m->pt_lock); /* an entry and its generation change together */
			same = mdev_pt_hw_gen(m) == mdev_chan_ex_live(m, ch)->hw_gen;
			mutex_unlock(&m->pt_lock);
		}
		if (!same) {
			mdev_exact_count_fallback(VGPU_EXACT_FB_REMAPPED);
			ch->ce_dirty_full = true;
			ch->ce_dirty_why |= BIT(VGPU_PT_FULL_CE_VIRT);
		}
	}
	if (ch->ce_dirty_full) {
		mdev_mark_pt_full_resync(m, ch->ce_dirty_why);
		return;
	}
	if (ch->ce_dirty_exact)
		mdev_mark_pt_exact(m, mdev_chan_ex_live(m, ch));
	for (j = 0; j < ch->ce_dirty_cnt; j++)
		mdev_mark_pt_page_dirty(m, ch->ce_dirty_pages[j]);
}

static bool mdev_mark_parent_chain(struct vgpu_pt_node *node)
{
	struct vgpu_pt_node *p = node->parent;
	bool saw_multi = node->multi_parent;
	u32 depth = 0;

	while (p && depth < 8u) {
		if (p->multi_parent)
			saw_multi = true;
		p->child_dirty = true;
		p = p->parent;
		depth++;
	}
	return saw_multi;
}

void mdev_pt_free_parents(struct vgpu_pt_node *pt)
{
	kfree(pt->parents);
	pt->parents = NULL;
	pt->nr_parents = 0u;
	pt->cap_parents = 0u;
	pt->parents_ovf = true;
}

/* Remember that `parent` links `node`. */
static void mdev_pt_add_parent_locked(struct vgpu_pt_node *node, struct vgpu_pt_node *parent)
{
	u32 i;

	if (node->parents_ovf)
		return;
	for (i = 0; i < node->nr_parents; i++) {
		if (node->parents[i] == parent)
			return;
	}
	if (node->nr_parents == node->cap_parents) {
		u32 cap = node->cap_parents ? node->cap_parents * 2u : 2u;
		struct vgpu_pt_node **arr = NULL;

		if (cap <= VGPU_PT_MAX_PARENTS)
			arr = kmalloc_array(cap, sizeof(*arr), GFP_KERNEL);
		if (!arr) {
			node->parents_ovf = true;
			return;
		}
		if (node->nr_parents)
			memcpy(arr, node->parents, node->nr_parents * sizeof(*arr));
		kfree(node->parents);
		node->parents = arr;
		node->cap_parents = cap;
	}
	node->parents[node->nr_parents++] = parent;
}

/* Mark every directory above `node`, through all recorded parents. Only a walk
 * clears the flags or adds parents, and each walk bumps m->cd_seq, so a node
 * stamped with the current value has had its ancestors marked already. Every link
 * goes one level down (6, 3, 2, 1, 0, then 4 or 5), so there are no cycles. */
static void mdev_mark_parents_locked(struct vgpu_rs_mdev *m, struct vgpu_pt_node *node, u32 depth)
{
	u32 i;

	if (node->parents_ovf || depth >= 8u) {
		m->cd_global = true;
		return;
	}
	for (i = 0; i < node->nr_parents; i++) {
		struct vgpu_pt_node *p = node->parents[i];

		if (p->cd_seq == m->cd_seq)
			continue;
		p->cd_seq = m->cd_seq;
		p->child_dirty = true;
		p->cd_exact = true;
		mdev_mark_parents_locked(m, p, depth + 1u);
	}
}

/* Returns true if the caller must also mark every directory of the VM: node->parent
 * names only the latest parent, so without the parent lists a shared table's other
 * address spaces are unknown. With them, m->cd_global covers the incomplete ones. */
bool mdev_propagate_child_dirty(struct vgpu_rs_mdev *m, struct vgpu_pt_node *node)
{
	bool saw_multi;

	lockdep_assert_held(&m->pt_lock);
	saw_multi = mdev_mark_parent_chain(node);
	mdev_mark_parents_locked(m, node, 0u);
	return saw_multi && READ_ONCE(vas_skip) != 1u;
}

static void mdev_mark_all_dirs_locked(struct vgpu_rs_mdev *m, bool exact)
{
	u8 max_dir_lvl = mdev_is_v3(m) ? 3u : 2u;
	struct vgpu_pt_node *node;

	lockdep_assert_held(&m->pt_lock);
	vs_add(VS_ST_GLOBAL_MARKS, 1);
	list_for_each_entry(node, &m->pt_list, lnode) {
		u8 lvl = node->level & 0x7fu;

		if (lvl <= max_dir_lvl || (mdev_is_v3(m) && lvl == 6u))
			node->child_dirty = true;
		if (exact && (lvl <= 3u || lvl == 6u))
			node->cd_exact = true;
	}
}

/* Mark all cached PT/PD nodes dirty while preserving FNV-1a hashes so full
 * resyncs re-read every guest PT page and skip unchanged host rewrites/pins. */
static void mdev_mark_all_pt_nodes_dirty_locked(struct vgpu_rs_mdev *m)
{
	struct vgpu_pt_node *node;

	lockdep_assert_held(&m->pt_lock);
	m->vas_fast_epoch++;
	list_for_each_entry(node, &m->pt_list, lnode) {
		node->dirty = true; node->dr_part = false;
		node->alias_chk = false;
		node->child_dirty = true;
		node->cd_exact = true;
		node->vas_clean = false;
	}
}

/* Immediately invalidate all cached PT/PD nodes and hashes under pt_lock (error path). */
static void mdev_invalidate_all_pt_nodes_locked(struct vgpu_rs_mdev *m)
{
	struct vgpu_pt_node *node;

	lockdep_assert_held(&m->pt_lock);
	m->vas_fast_epoch++;
	list_for_each_entry(node, &m->pt_list, lnode) {
		node->dirty = true; node->dr_part = false;
		node->alias_chk = false;
		node->child_dirty = true;
		node->cd_exact = true;
		node->hash_valid = false;
		node->vas_clean = false;
	}
}

/* pt_exact=2: note for every table whether the recorded writes cover it, then
 * have all of them read again. mdev_exact_check_read() compares the contents. */
static void mdev_exact_begin_check_locked(struct vgpu_rs_mdev *m, u32 pages, u32 extents)
{
	struct vgpu_pt_node *node;
	u32 i;

	exact_add(EX_ST_CHK_SYNCS, 1);
	list_for_each_entry(node, &m->pt_list, lnode) {
		u64 pg = node->guest_pa & ~0xfffULL;
		bool in;

		if (node->guest_sys || !node->gcopy)
			continue;
		if (node->dirty && node->exact_chk == VGPU_EXACT_CHK_NONE)
			continue; /* already due to be read for another reason */
		in = mdev_extents_have(m->drain_exact_lo, m->drain_exact_hi, extents, pg);
		for (i = 0; i < pages && !in; i++)
			in = m->drain_pt_pages[i] == pg;
		if (in)
			node->exact_chk = VGPU_EXACT_CHK_IN;
		else if (node->exact_chk == VGPU_EXACT_CHK_NONE)
			node->exact_chk = VGPU_EXACT_CHK_OUT;
	}
}

/* Compare a table just read into `now` with the copy from before. */
static void mdev_exact_check_read(struct vgpu_rs_mdev *m, struct vgpu_pt_node *node,
				  const u64 *now, size_t cnt)
{
	const u64 *old = node->gcopy;
	u64 pg = node->guest_pa & ~0xfffULL;
	unsigned long flags;
	bool raced;
	size_t i;
	u32 k;

	lockdep_assert_held(&m->pt_lock);
	exact_add(EX_ST_CHK_READ, 1);
	if (node->exact_chk == VGPU_EXACT_CHK_IN)
		exact_add(EX_ST_CHK_READ_IN, 1);
	if (!node->gcopy_seen) {
		exact_add(EX_ST_CHK_UNSEEN, 1);
		return;
	}
	for (i = 0; i < cnt && old[i] == now[i]; i++)
		;
	if (i == cnt)
		return;
	exact_add(EX_ST_CHK_CHANGED, 1);
	if (node->exact_chk == VGPU_EXACT_CHK_IN) {
		exact_add(EX_ST_OK, 1);
		return;
	}
	/* Tables the guest CPU can write through BAR1 are re-read at each doorbell. */
	if (mdev_pa_in_bar1_mapped_locked(m, pg)) {
		exact_add(EX_ST_MISSED_CPU, 1);
		return;
	}
	/* A write recorded after this drain: the table is read again next time. */
	spin_lock_irqsave(&m->dirty_pt_lock, flags);
	raced = m->pt_full_resync ||
		mdev_extents_have(m->pt_exact_lo, m->pt_exact_hi, m->pt_exact_cnt, pg);
	for (k = 0; k < m->dirty_pt_cnt && !raced; k++)
		raced = m->dirty_pt_pages[k] == pg;
	spin_unlock_irqrestore(&m->dirty_pt_lock, flags);
	if (raced) {
		exact_add(EX_ST_MISSED_RACED, 1);
		return;
	}
	exact_add(EX_ST_MISSED, 1);
	if (atomic_inc_return(&exact_miss_logged) <= 20) {
		spin_lock_irqsave(&exact_last_lock, flags);
		pr_warn("vgpu_rs[vm%u]: EXACT MISSED table=0x%llx L%u [%zu] %016llx -> %016llx; last batch vm%u ho=0x%x seq=%llu want=%d flags=0x%x reason=%s ranges=%u extents=%u va=%llx-%llx %llx-%llx %llx-%llx %llx-%llx\n",
			m->vm_id, node->guest_pa, node->level & 0x7fu, i, old[i], now[i],
			exact_last.vm_id, exact_last.ho, exact_last.seq, exact_last.want,
			exact_last.flags,
			exact_last.fallback ? pt_exact_fb_name[exact_last.fallback - 1u] : "none",
			exact_last.nr_ranges, exact_last.nr_ext,
			exact_last.lo[0], exact_last.hi[0], exact_last.lo[1], exact_last.hi[1],
			exact_last.lo[2], exact_last.hi[2], exact_last.lo[3], exact_last.hi[3]);
		spin_unlock_irqrestore(&exact_last_lock, flags);
	}
}

/* pt_partial (2026-12-22): re-read only the bytes the scanned copy-engine writes
 * touched instead of the whole 4 KiB table (~110 us per page over PRAMIN).
 * 1 = on, 2 = on + verify each partial read against a full read. */
uint pt_partial = 1;
module_param(pt_partial, uint, 0644);
MODULE_PARM_DESC(pt_partial, "Re-read only the written bytes of dirty VRAM page tables (0 off, 1 on, 2 on + verify)");
static unsigned long pt_partial_reads, pt_partial_bytes, pt_partial_mismatch;
module_param(pt_partial_reads, ulong, 0444);
module_param(pt_partial_bytes, ulong, 0444);
module_param(pt_partial_mismatch, ulong, 0444);
/* Full table reads by cause: first read, saved copy dropped, whole table marked. */
static unsigned long pt_full_new, pt_full_invalid, pt_full_dirty, pt_ov_part, pt_ov_full;
module_param(pt_full_new, ulong, 0444);
module_param(pt_full_invalid, ulong, 0444);
module_param(pt_full_dirty, ulong, 0444);
module_param(pt_ov_part, ulong, 0444);
module_param(pt_ov_full, ulong, 0444);
/* What the whole-table reads of already known tables found (pt_full_dirty). */
static unsigned long pt_fd_level[8], pt_fd_ns[8];
module_param_array(pt_fd_level, ulong, NULL, 0444);
module_param_array(pt_fd_ns, ulong, NULL, 0444);
static unsigned long pt_fd_same, pt_fd_uniform, pt_fd_zero;
module_param(pt_fd_same, ulong, 0444);
module_param(pt_fd_uniform, ulong, 0444);
module_param(pt_fd_zero, ulong, 0444);
module_param(pt_mark_ranged_whole, ulong, 0444);
module_param(pt_mark_no_range, ulong, 0444);

/* old: contents before the read (may be NULL) */
static void mdev_pt_note_full_read(struct vgpu_pt_node *node, const u64 *old, size_t n, u64 ns)
{
	const u64 *t = node->gcopy;
	size_t i;

	pt_fd_level[node->level & 7u]++;
	pt_fd_ns[node->level & 7u] += ns;
	if (old && !memcmp(old, t, n * sizeof(u64)))
		pt_fd_same++;
	for (i = 2; i < n; i++)
		if (t[i] != t[i & 1u])
			return;
	pt_fd_uniform++;
	if (!t[0] && !t[1])
		pt_fd_zero++;
}

static bool pt_overlay_part;
module_param(pt_overlay_part, bool, 0644);
MODULE_PARM_DESC(pt_overlay_part, "After applying a copy's entries early, re-read only the bytes it writes instead of the whole table (default 0)");

/* Mark node dirty for the guest bytes [lo, hi). Returns false when they miss the
 * table (another table in the same 4 KiB page). Whole-table or pt_partial=0: full. */
static bool mdev_pt_node_mark_bytes(struct vgpu_pt_node *node, u64 lo, u64 hi)
{
	u64 nlo = node->guest_pa;
	u64 nhi = nlo + ((node->level == 5u) ? 256ULL : 0x1000ULL);
	u64 a = max(lo, nlo), b = min(hi, nhi);

	if (a >= b)
		return false;
	/* A recorded write covers it, even if no walk has read the table since the
	 * last check (unlinked tables keep their verdict until they are read). */
	if (node->exact_chk == VGPU_EXACT_CHK_OUT)
		node->exact_chk = VGPU_EXACT_CHK_IN;
	if (!READ_ONCE(pt_partial) || (a == nlo && b == nhi)) {
		node->dirty = true;
		node->dr_part = false;
		return true;
	}
	if (!node->dirty) {
		node->dr_part = true;
		node->dr_lo = (u16)(a - nlo);
		node->dr_hi = (u16)(b - nlo);
	} else if (node->dr_part) {
		node->dr_lo = min_t(u16, node->dr_lo, (u16)(a - nlo));
		node->dr_hi = max_t(u16, node->dr_hi, (u16)(b - nlo));
	}
	node->dirty = true;
	return true;
}

static uint pt_mark_map = 1;
module_param(pt_mark_map, uint, 0644);
MODULE_PARM_DESC(pt_mark_map, "Marking the tables a copy wrote: 0=compare every table, 1=find them with the page map (default), 2=as 0, checking the map");
static unsigned long pt_mark_map_ok, pt_mark_map_missed;
module_param(pt_mark_map_ok, ulong, 0444);
module_param(pt_mark_map_missed, ulong, 0444);

/* Mark one table that shares a page with a recorded extent. False if the extents do not
 * touch the table itself. Holds pt_lock. */
static bool mdev_mark_exact_node_locked(struct vgpu_rs_mdev *m, struct vgpu_pt_node *node,
					u32 ecnt, bool *any_multi)
{
	if (READ_ONCE(pt_partial)) {
		u64 nlo = node->guest_pa;
		u64 nhi = nlo + ((node->level == 5u) ? 256ULL : 0x1000ULL);
		u64 olo = U64_MAX, ohi = 0;
		u32 k;

		for (k = 0; k < ecnt; k++) {
			u64 a = max(m->drain_exact_lo[k], nlo);
			u64 b = min(m->drain_exact_hi[k], nhi);

			if (a < b) {
				olo = min(olo, a);
				ohi = max(ohi, b);
			}
		}
		if (olo >= ohi)
			return false; /* same page, but this table was not written */
		if (!node->dirty) {
			node->dr_part = true;
			node->dr_lo = (u16)(olo - nlo);
			node->dr_hi = (u16)(ohi - nlo);
		} else if (node->dr_part) {
			node->dr_lo = min_t(u16, node->dr_lo, (u16)(olo - nlo));
			node->dr_hi = max_t(u16, node->dr_hi, (u16)(ohi - nlo));
		}
		node->dirty = true;
	} else {
		node->dirty = true; node->dr_part = false;
	}
	node->alias_chk = false;
	if (node->exact_chk == VGPU_EXACT_CHK_OUT)
		node->exact_chk = VGPU_EXACT_CHK_IN;
	if (mdev_propagate_child_dirty(m, node))
		*any_multi = true;
	return true;
}

/* The same for every table in the extents, found through the page map and the hash.
 * Returns the number marked, or -1 if the map cannot answer (then nothing was changed).
 * @only_find: just leave m->mark_seq on the tables found. Holds pt_lock. */
static s32 mdev_mark_exact_by_map_locked(struct vgpu_rs_mdev *m, u32 ecnt, bool only_find,
					 bool *any_multi)
{
	s32 marked = 0;
	u32 k;

	if (!m->pt_page_map)
		return -1;
	for (k = 0; k < ecnt; k++)
		if (m->drain_exact_hi[k] > m->drain_exact_lo[k] &&
		    ((m->drain_exact_hi[k] - 1ULL) >> 12) >= m->pt_page_map_bits)
			return -1;
	m->mark_seq++;
	for (k = 0; k < ecnt; k++) {
		unsigned long bit, end;

		if (m->drain_exact_hi[k] <= m->drain_exact_lo[k])
			continue;
		bit = (unsigned long)(m->drain_exact_lo[k] >> 12);
		end = (unsigned long)((m->drain_exact_hi[k] - 1ULL) >> 12) + 1UL;
		for_each_set_bit_from(bit, m->pt_page_map, end) {
			u64 pg = (u64)bit << 12;
			u32 lvl;

			for (lvl = 0; lvl < 16u; lvl++) {
				u32 bkt = mdev_pt_hash(pg, false, (u8)((lvl & 7u) | ((lvl & 8u) ? 0x80u : 0u)));
				struct vgpu_pt_node *node;

				hlist_for_each_entry(node, &m->pt_ht[bkt], hnode) {
					if (node->guest_sys || (node->guest_pa & ~0xfffULL) != pg ||
					    node->mark_seq == m->mark_seq)
						continue;
					node->mark_seq = m->mark_seq;
					if (!only_find &&
					    mdev_mark_exact_node_locked(m, node, ecnt, any_multi))
						marked++;
				}
			}
		}
	}
	return marked;
}

/* Drain recorded dirty VRAM PT pages into per-node dirty flags (caller holds pt_lock). */
static void mdev_drain_dirty_pt_pages(struct vgpu_rs_mdev *m)
{
	unsigned long flags;
	u32 cnt = 0, ecnt = 0, i, why;
	bool full = false, check;
	struct vgpu_pt_node *node;

	spin_lock_irqsave(&m->dirty_pt_lock, flags);
	full = m->pt_full_resync;
	why = m->pt_full_why;
	check = m->pt_check_resync && !full;
	m->pt_full_resync = false;
	m->pt_check_resync = false;
	m->pt_full_why = 0u;
	if (!full && m->dirty_pt_cnt > 0) {
		cnt = m->dirty_pt_cnt;
		memcpy(m->drain_pt_pages, m->dirty_pt_pages, cnt * sizeof(u64));
		memcpy(m->drain_pt_lohi, m->dirty_pt_lohi, cnt * sizeof(u32));
	}
	if (!full && m->pt_exact_cnt > 0) {
		ecnt = m->pt_exact_cnt;
		memcpy(m->drain_exact_lo, m->pt_exact_lo, ecnt * sizeof(u64));
		memcpy(m->drain_exact_hi, m->pt_exact_hi, ecnt * sizeof(u64));
	}
	m->dirty_pt_cnt = 0;
	m->pt_exact_cnt = 0;
	spin_unlock_irqrestore(&m->dirty_pt_lock, flags);

	m->pt_walk_full = full || check;
	if (check) {
		mdev_exact_begin_check_locked(m, cnt, ecnt);
		why = BIT(VGPU_PT_FULL_CHECK);
	} else if (full) {
		/* The recorded writes are incomplete: nothing to verify. */
		list_for_each_entry(node, &m->pt_list, lnode)
			node->exact_chk = VGPU_EXACT_CHK_NONE;
	}
	if (full || check) {
		for (i = 0; i < VGPU_PT_FULL_NR; i++) {
			if (why & BIT(i))
				atomic64_inc(&pt_full_reason_cnt[i]);
		}
		atomic64_inc(&m->prof_full_resync);
		m->cd_global = false;
		mdev_mark_all_pt_nodes_dirty_locked(m);
		return;
	}
	{
		bool any_multi = false;
		/* The hash keeps every node of one 4 KiB page in the buckets of
		 * mdev_pt_hash(page, false, level), so a page costs 16 short bucket
		 * walks (levels 0..7, with and without the shadow-hole bit 0x80)
		 * instead of a walk over every node. Few nodes: walk the list. */
		bool by_hash = (u64)cnt * 16u < (u64)m->pt_node_count;

		pt_stat_add(by_hash ? PT_ST_MARK_HASH : PT_ST_MARK_LIST, 1);
		for (i = 0; i < cnt; i++) {
			u64 pg = m->drain_pt_pages[i];
			u64 mlo = pg + (m->drain_pt_lohi[i] & 0xffffu);
			u64 mhi = pg + (m->drain_pt_lohi[i] >> 16);
			/* A 4 KiB VRAM page may hold a 4 KiB PT/PD or up to sixteen 256 B PT_BIG tables. */
			if (by_hash) {
				u32 seen = 0u, lvl, by_hash_cnt = 0u;

				for (lvl = 0; lvl < 16u; lvl++) {
					u8 lv = (u8)((lvl & 7u) | ((lvl & 8u) ? 0x80u : 0u));
					u32 bkt = mdev_pt_hash(pg, false, lv);
					u32 b;
					bool dup = false;

					/* Different levels can share a bucket: walk it once. */
					for (b = 0; b < lvl; b++)
						if (seen & BIT(b) &&
						    mdev_pt_hash(pg, false,
								 (u8)((b & 7u) | ((b & 8u) ? 0x80u : 0u))) == bkt)
							dup = true;
					if (dup)
						continue;
					seen |= BIT(lvl);
					hlist_for_each_entry(node, &m->pt_ht[bkt], hnode) {
						if (!node->guest_sys && (node->guest_pa & ~0xfffULL) == pg) {
							by_hash_cnt++;
							if (!mdev_pt_node_mark_bytes(node, mlo, mhi))
								continue;
							node->alias_chk = false;
							if (mdev_propagate_child_dirty(m, node))
								any_multi = true;
						}
					}
				}
				if (READ_ONCE(pt_mark_verify)) {
					u32 by_list_cnt = 0u;

					list_for_each_entry(node, &m->pt_list, lnode)
						if (!node->guest_sys && (node->guest_pa & ~0xfffULL) == pg)
							by_list_cnt++;
					pt_stat_add(PT_ST_MARK_VERIFY, 1);
					if (by_list_cnt != by_hash_cnt) {
						pt_stat_add(PT_ST_MARK_MISMATCH, 1);
						pr_warn_ratelimited("vgpu_rs[vm%u]: PT mark mismatch pg=0x%llx hash=%u list=%u\n",
								    m->vm_id, pg, by_hash_cnt, by_list_cnt);
					}
				}
				continue;
			}
			list_for_each_entry(node, &m->pt_list, lnode) {
				if (!node->guest_sys && (node->guest_pa & ~0xfffULL) == pg) {
					if (!mdev_pt_node_mark_bytes(node, mlo, mhi))
						continue;
					node->alias_chk = false;
					if (mdev_propagate_child_dirty(m, node))
						any_multi = true;
				}
			}
		}
		if (ecnt > 0) {
			u64 marked = 0;

			u32 mode = READ_ONCE(pt_mark_map);
			s32 by_map = -1;

			if (mode)
				by_map = mdev_mark_exact_by_map_locked(m, ecnt, mode == 2u, &any_multi);
			if (by_map >= 0 && mode == 1u) {
				marked = (u32)by_map;
			} else {
				list_for_each_entry(node, &m->pt_list, lnode) {
					if (node->guest_sys ||
					    !mdev_extents_have(m->drain_exact_lo, m->drain_exact_hi,
							       ecnt, node->guest_pa & ~0xfffULL))
						continue;
					/* mode 2: the map pass left its number on every table it found */
					if (by_map >= 0) {
						pt_mark_map_ok++;
						if (node->mark_seq != m->mark_seq) {
							pt_mark_map_missed++;
							pr_warn_ratelimited("vgpu_rs[vm%u]: PT MARK MAP missed table 0x%llx\n",
									    m->vm_id, node->guest_pa);
						}
					}
					if (mdev_mark_exact_node_locked(m, node, ecnt, &any_multi))
						marked++;
				}
			}
			exact_add(EX_ST_TABLES, marked);
		}
		if (any_multi)
			mdev_mark_all_dirs_locked(m, false);
		if (m->cd_global) {
			m->cd_global = false;
			vs_add(VS_ST_PARENT_OVF, 1);
			mdev_mark_all_dirs_locked(m, true);
		}
	}
}

/* Deleted: mdev_read_pt_cached replaced by zero-kmalloc mdev_vas_read_guest_cb. */

static bool mdev_pt_reverse_dma(struct vgpu_rs_mdev *m, u64 dma_pa, u8 level,
				u64 *out_guest_pa, bool *out_guest_sys)
{
	u8 glvl = level & 0x7fu;
	u32 bkt = mdev_pt_dma_hash(dma_pa, glvl);
	struct vgpu_pt_node *node;

	mutex_lock(&m->pt_lock);
	hlist_for_each_entry(node, &m->pt_dma_ht[bkt], dma_hnode) {
		if ((u64)node->dma == dma_pa && (node->level & 0x7fu) == glvl) {
			*out_guest_pa = node->guest_pa;
			*out_guest_sys = node->guest_sys;
			mutex_unlock(&m->pt_lock);
			return true;
		}
	}
	mutex_unlock(&m->pt_lock);
	return false;
}

struct vgpu_pt_node *mdev_pt_find_node_by_dma_locked(struct vgpu_rs_mdev *m, u64 dma_pa, u8 level)
{
	u8 glvl = level & 0x7fu;
	u32 bkt = mdev_pt_dma_hash(dma_pa, glvl);
	struct vgpu_pt_node *node;

	lockdep_assert_held(&m->pt_lock);
	hlist_for_each_entry(node, &m->pt_dma_ht[bkt], dma_hnode) {
		if ((u64)node->dma == dma_pa && (node->level & 0x7fu) == glvl)
			return node;
	}
	return NULL;
}

const u64 *mdev_pt_find_cpu_by_dma_locked(struct vgpu_rs_mdev *m, u64 dma_pa, u8 level)
{
	struct vgpu_pt_node *node = mdev_pt_find_node_by_dma_locked(m, dma_pa, level);

	return node ? (const u64 *)node->cpu : NULL;
}

void mdev_pt_free_shadow_root(struct vgpu_rs_dev *d, struct vgpu_pt_node *pt)
{
	if (!pt)
		return;
	if (pt->vas_nodes) {
		kvfree(pt->vas_nodes);
		pt->vas_nodes = NULL;
	}
	pt->vas_node_cnt = 0;
	pt->vas_node_cap = 0;
	pt->vas_clean = false;
	if (!d || !d->pdev)
		return;
	if (pt->priv_pd4_cpu) {
		dma_free_coherent(&d->pdev->dev, PAGE_SIZE, pt->priv_pd4_cpu, pt->priv_pd4_dma);
		pt->priv_pd4_cpu = NULL;
	}
	if (pt->priv_pd3_cpu) {
		dma_free_coherent(&d->pdev->dev, PAGE_SIZE, pt->priv_pd3_cpu, pt->priv_pd3_dma);
		pt->priv_pd3_cpu = NULL;
	}
	if (pt->priv_pd2_cpu) {
		dma_free_coherent(&d->pdev->dev, PAGE_SIZE, pt->priv_pd2_cpu, pt->priv_pd2_dma);
		pt->priv_pd2_cpu = NULL;
	}
	if (pt->priv_pd1_cpu) {
		dma_free_coherent(&d->pdev->dev, PAGE_SIZE, pt->priv_pd1_cpu, pt->priv_pd1_dma);
		pt->priv_pd1_cpu = NULL;
	}
	pt->priv_vas_installed = false;
}

/* pt_hit_map (2026-12-22): "is a mirrored table inside these extents?" compared every
 * table with every extent, for each copy. The map answers "no" from a few words. */
static uint pt_hit_map = 1;
module_param(pt_hit_map, uint, 0644);
MODULE_PARM_DESC(pt_hit_map, "Finding page tables inside a copy's destination: 0=compare every table, 1=page map first (default), 2=as 0, checking the map");

/* False if no mirrored table is in the extents; true if one may be. Holds pt_lock. */
static bool mdev_pt_map_may_hit(struct vgpu_rs_mdev *m, const u64 *lo, const u64 *hi, u32 cnt)
{
	const struct vgpu_pt_node *node;
	u32 i;

	if (!m->pt_page_map) {
		u64 bits = m->slice.size >> 12;
		unsigned long *map = bits ? kvcalloc(BITS_TO_LONGS(bits), sizeof(long), GFP_KERNEL) : NULL;

		if (!map)
			return true;
		list_for_each_entry(node, &m->pt_list, lnode) {
			if (node->guest_sys)
				continue;
			if ((node->guest_pa >> 12) >= bits) {
				kvfree(map);
				return true;
			}
			__set_bit((unsigned long)(node->guest_pa >> 12), map);
		}
		m->pt_page_map = map;
		m->pt_page_map_bits = bits;
	}
	for (i = 0; i < cnt; i++) {
		u64 first = lo[i] >> 12, end;

		if (hi[i] <= lo[i])
			continue;
		end = ((hi[i] - 1ULL) >> 12) + 1ULL;
		if (end > m->pt_page_map_bits)
			return true;
		if (find_next_bit(m->pt_page_map, end, first) < end)
			return true;
	}
	return false;
}

struct mdev_exact_walk {
	struct vgpu_rs_mdev *m;
	const struct vgpu_pt_node *root;
	u64 dma[6];		/* last table used at each level */
	const u64 *cpu[6];
};

/* Read one entry of the tables the channel's hardware root leads to: the private
 * copies of the top directories first, shared mirror tables below them. */
static int32_t mdev_exact_entry_cb(void *ctx, uint32_t level, uint64_t dma,
				   uint32_t idx, uint64_t *out)
{
	struct mdev_exact_walk *w = ctx;
	const struct vgpu_pt_node *root = w->root;

	if (level > 5u || idx >= 512u)
		return -EINVAL;
	if (!w->cpu[level] || w->dma[level] != dma) {
		const u64 *cpu = NULL;

		if (level == 3u && dma == (u64)root->priv_pd3_dma)
			cpu = root->priv_pd3_cpu;
		else if (level == 2u && dma == (u64)root->priv_pd2_dma)
			cpu = root->priv_pd2_cpu;
		else if (level == 1u && dma == (u64)root->priv_pd1_dma)
			cpu = root->priv_pd1_cpu;
		else if (level != 3u || dma == (u64)root->dma) /* root->dma: direct channels */
			cpu = mdev_pt_find_cpu_by_dma_locked(w->m, dma, (u8)level);
		if (!cpu)
			return -ENOENT;
		w->cpu[level] = cpu;
		w->dma[level] = dma;
	}
	*out = READ_ONCE(w->cpu[level][idx]);
	return 0;
}

/* Turn the batch's virtual destinations into guest VRAM extents, using the tables
 * the GPU is about to use. Sets ex->fallback if the result may be incomplete, and
 * ex->hit if a mirrored table lies inside it. Caller holds chan_lock and rings
 * the batch before dropping it. */
void mdev_exact_resolve(struct vgpu_rs_mdev *m, struct vgpu_guest_chan *ch,
			struct vgpu_ce_exact *ex)
{
	static const u8 why[] = {
		[VGPU_CE_RESOLVE_ABSENT] = VGPU_EXACT_FB_ABSENT,
		[VGPU_CE_RESOLVE_FOREIGN] = VGPU_EXACT_FB_FOREIGN,
		[VGPU_CE_RESOLVE_TOO_BIG] = VGPU_EXACT_FB_TOO_BIG,
		[VGPU_CE_RESOLVE_OVERFLOW] = VGPU_EXACT_FB_EXTENTS,
	};
	struct vgpu_ce_shadow_chan *sc = ch->shadow;
	struct mdev_exact_walk w = { .m = m };
	const struct vgpu_pt_node *node;
	u64 t0, pdb, root_dma;
	bool root_ok;
	int rc;

	lockdep_assert_held(&m->chan_lock);
	if (ex->fallback || (!ex->want && ex->nr_ranges == 0u))
		return;
	t0 = ktime_get_ns();
	mutex_lock(&m->pt_lock);
	ex->hw_gen = mdev_pt_hw_gen(m);
	if (ex->nr_ranges > 0u) {
		if (sc) {
			pdb = sc->hw_inst_cpu ?
				(((u64)get_unaligned_le32((const u8 *)sc->hw_inst_cpu + 0x204u) << 32) |
				 (get_unaligned_le32((const u8 *)sc->hw_inst_cpu + 0x200u) & ~0xfffu)) : 0ULL;
			root_dma = sc->installed_root_dma;
			w.root = mdev_pt_find_node_by_dma_locked(m, sc->last_h_pd3_dma, 3);
			root_ok = w.root && w.root->priv_vas_installed && w.root->priv_pd3_cpu &&
				  (u64)w.root->priv_pd3_dma == root_dma && pdb == root_dma;
		} else {
			/* No private top directories: the GPU walks the mirror itself. */
			root_dma = ch->mirror_pd3_dma;
			w.root = mdev_pt_find_node_by_dma_locked(m, root_dma, 3);
			root_ok = w.root && ch->mirror_installed && !ch->pdb_unset;
		}
		if (!root_ok) {
			ex->fallback = 1u + VGPU_EXACT_FB_ROOT;
		} else if (ex->hw_gen != m->pt_flushed_gen) {
			ex->fallback = 1u + VGPU_EXACT_FB_TLB;
		} else {
			u32 cnt = 0u;

			rc = vgpu_ce_exact_resolve_v1(ex->range_lo, ex->range_hi, ex->nr_ranges,
						      root_dma,
						      m->slice.base, m->slice.size,
						      mdev_exact_entry_cb, &w,
						      ex->ext_lo + ex->nr_listed,
						      ex->ext_hi + ex->nr_listed,
						      VGPU_CE_EXACT_EXTENTS - ex->nr_listed, &cnt);
			ex->nr_ext = ex->nr_listed + cnt;
			if (rc != VGPU_CE_RESOLVE_OK)
				ex->fallback = 1u + ((rc > 0 && rc < (int)ARRAY_SIZE(why)) ?
						     why[rc] : VGPU_EXACT_FB_FOREIGN);
		}
	}
	if (!ex->fallback) {
		u32 mode = READ_ONCE(pt_hit_map);
		u64 h0 = ktime_get_ns();
		bool may = !mode || mdev_pt_map_may_hit(m, ex->ext_lo + ex->nr_listed,
							ex->ext_hi + ex->nr_listed,
							ex->nr_ext - ex->nr_listed);

		if (mode == 1u && !may)
			goto hit_done;
		exact_add(EX_ST_HIT_SCANS, 1);
		list_for_each_entry(node, &m->pt_list, lnode) {
			u64 pg = node->guest_pa & ~0xfffULL;

			if (!node->guest_sys &&
			    mdev_extents_have(ex->ext_lo + ex->nr_listed,
					      ex->ext_hi + ex->nr_listed,
					      ex->nr_ext - ex->nr_listed, pg) &&
			    !mdev_extents_have(ex->ext_lo, ex->ext_hi, ex->nr_listed, pg)) {
				ex->hit = true;
				break;
			}
		}
		if (mode && ex->hit && !may) {
			exact_add(EX_ST_MAP_WRONG, 1);
			pr_warn_ratelimited("vgpu_rs[vm%u]: PT HIT MAP missed a table\n", m->vm_id);
		} else if (mode) {
			exact_add(EX_ST_MAP_OK, 1);
		}
hit_done:
		exact_add(EX_ST_HIT_NS, ktime_get_ns() - h0);
	}
	mutex_unlock(&m->pt_lock);
	exact_add(EX_ST_RESOLVE_NS, ktime_get_ns() - t0);
}

/* Is this top directory the address space of a channel that is in use now?
 * Caller holds chan_lock and pt_lock. */
atomic64_t vgpu_dlx[DLX_N];

void mdev_bar_exact_reset(struct vgpu_rs_mdev *m)
{
	if (m->bar_pt_exact)
		bitmap_zero(m->bar_pt_exact, VGPU_BAR_EXACT_BITS);
	else
		m->bar_pt_exact = kvzalloc(BITS_TO_LONGS(VGPU_BAR_EXACT_BITS) * sizeof(long), GFP_KERNEL);
}

/* direct_lazy check: does a destination extent cover a VRAM page that was ever read as a
 * BAR1/BAR2 page table? 0 no, 1 yes, 2 cannot tell (no map, or a page beyond it). */
int mdev_bar_pt_extents_hit(struct vgpu_rs_mdev *m, const u64 *lo, const u64 *hi, u32 cnt)
{
	const unsigned long *map = READ_ONCE(m->bar_pt_exact);
	u32 i;

	if (!map)
		return 2;
	for (i = 0; i < cnt; i++) {
		u64 a = lo[i] >> 12, b = (hi[i] + 0xfffULL) >> 12;

		if (b > VGPU_BAR_EXACT_BITS)
			return 2;
		if (a < b && find_next_bit(map, b, a) < b)
			return 1;
	}
	return 0;
}

static bool mdev_dl_dir_points_to(const u64 *d, u64 pa);
static int mdev_pt_node_linked_locked(struct vgpu_rs_mdev *m, struct vgpu_pt_node *node,
				      u32 depth, u32 *reads);

/* direct_lazy check: mark every table that currently points down to n (up to the roots). */
static void mdev_dl_mark_up_locked(struct vgpu_rs_mdev *m, struct vgpu_pt_node *n, u32 depth)
{
	u32 i;

	if (n->dl_seq == m->dl_seq || depth > 6u)
		return;
	n->dl_seq = m->dl_seq;
	for (i = 0; i < n->nr_parents; i++) {
		struct vgpu_pt_node *p = n->parents[i];

		if (!p || (p->level & 0x7fu) == 5u)
			continue;
		/* parents[] only grows: follow a parent only while it still points here, in the
		 * host copy or in what VRAM is known to hold; follow it too when that is unknown */
		if ((p->cpu && mdev_dl_dir_points_to(p->cpu, (u64)n->dma)) ||
		    p->guest_sys || !p->gcopy || !p->gcopy_valid || p->dirty ||
		    (p->guest_pa & 0xfffULL) || mdev_dl_dir_points_to(p->gcopy, n->guest_pa))
			mdev_dl_mark_up_locked(m, p, depth + 1u);
	}
}

/* direct_lazy check: a channel that is not allowed physical copies can still write a page
 * table if the table's page is mapped in its own address space. Find every mirrored leaf
 * entry that maps a VRAM page holding a table that is in use (or may be: "cannot tell"
 * counts as in use), mark the address spaces above it, and count the channels bound to
 * those: all of them (ptmap_chans) and the ones that direct_lazy=1 would stop scanning
 * (ptmap_elig, which must stay 0). ptmap_ever counts the same against every page that was
 * ever a table, for comparison. */
void mdev_dl_ptmap_report(struct vgpu_rs_mdev *m)
{
	struct vgpu_pt_node *node;
	unsigned long *live;
	u64 hits = 0, ever = 0, chans = 0, elig = 0, unk = 0, bits;
	u32 ci, reads = 0;

	mutex_lock(&m->pt_lock);
	bits = m->pt_page_map_bits;
	if (!m->pt_page_map || !bits)
		goto out;
	live = kvzalloc(BITS_TO_LONGS(bits) * sizeof(long), GFP_KERNEL);
	if (!live)
		goto out;
	m->dl_seq++;
	list_for_each_entry(node, &m->pt_list, lnode) {
		int l;

		if (node->guest_sys || (node->guest_pa >> 12) >= bits)
			continue;
		l = mdev_pt_node_linked_locked(m, node, 0u, &reads);
		if (l == 2)
			unk++;
		if (l != 0)
			__set_bit((unsigned long)(node->guest_pa >> 12), live);
	}
	m->dl_seq++;
	list_for_each_entry(node, &m->pt_list, lnode) {
		u8 lvl = node->level & 0x7fu;
		const u64 *h = node->cpu;
		u64 span = lvl == 4u ? 1ULL : lvl == 5u ? 16ULL : 512ULL;
		u32 w, step = lvl == 0u ? 2u : 1u;
		bool hit = false;

		if (!h || (lvl != 4u && lvl != 5u && lvl != 0u))
			continue;
		for (w = 0; w < 512u; w += step) {
			u64 v = READ_ONCE(h[w]), hpa, first, end;

			if (!(v & 1ULL) || ((v >> 1) & 3ULL) != 0ULL)
				continue;	/* not a valid leaf into video memory */
			hpa = ((v >> 8) & 0x0fffffffffffULL) << 12;
			if (hpa < m->slice.base || hpa >= m->slice.base + m->slice.size)
				continue;
			first = (hpa - m->slice.base) >> 12;
			end = min_t(u64, first + span, bits);
			if (first >= end)
				continue;
			if (find_next_bit(m->pt_page_map, end, first) < end)
				ever++;
			/* tables in use, and every page ever read as a BAR table */
			if (find_next_bit(live, end, first) < end ||
			    (m->bar_pt_exact && end <= VGPU_BAR_EXACT_BITS &&
			     find_next_bit(m->bar_pt_exact, end, first) < end)) {
				hits++;
				hit = true;
			}
		}
		if (hit)
			mdev_dl_mark_up_locked(m, node, 0u);
	}
	kvfree(live);
	for (ci = 0; ci < m->chan_hi_water; ci++) {
		const struct vgpu_guest_chan *c = &m->chans[ci];
		const struct vgpu_pt_node *r1, *r2;
		bool on;

		if (!c->active)
			continue;
		r1 = c->mirror_pd3_dma ? mdev_pt_find_node_by_dma_locked(m, c->mirror_pd3_dma, 3) : NULL;
		r2 = (c->shadow && c->shadow->last_h_pd3_dma)
			? mdev_pt_find_node_by_dma_locked(m, c->shadow->last_h_pd3_dma, 3) : NULL;
		on = (r1 && r1->dl_seq == m->dl_seq) || (r2 && r2->dl_seq == m->dl_seq);
		if (!on)
			continue;
		chans++;
		if (mdev_direct_lazy_eligible(c)) {
			elig++;
			pr_info_ratelimited("vgpu_rs[vm%u]: DIRECT LAZY ptmap: a channel that would skip the scan has a page table in use mapped: tok=0x%x gr=%d ce=%d root=0x%llx\n",
					    m->vm_id, c->work_token, c->has_gr_obj, c->is_ce_chan,
					    r1 ? r1->guest_pa : 0ULL);
		}
	}
	atomic64_inc(&vgpu_dlx[DLX_PTMAP_RUNS]);
	atomic64_set(&vgpu_dlx[DLX_PTMAP_EVER], (s64)ever);
	atomic64_set(&vgpu_dlx[DLX_PTMAP_HITS], (s64)hits);
	atomic64_set(&vgpu_dlx[DLX_PTMAP_CHANS], (s64)chans);
	if ((s64)unk > atomic64_read(&vgpu_dlx[DLX_PTMAP_LIVE_UNK]))
		atomic64_set(&vgpu_dlx[DLX_PTMAP_LIVE_UNK], (s64)unk);
	if ((s64)elig > atomic64_read(&vgpu_dlx[DLX_PTMAP_ELIG]))
		atomic64_set(&vgpu_dlx[DLX_PTMAP_ELIG], (s64)elig);
out:
	mutex_unlock(&m->pt_lock);
}

static bool mdev_pt_root_in_use_locked(struct vgpu_rs_mdev *m, const struct vgpu_pt_node *node)
{
	u32 ci;

	/* Only channel address spaces (level 3) are known this way; anything else
	 * without a parent (BAR tables) counts as in use. */
	if ((node->level & 0x7fu) != 3u)
		return true;
	for (ci = 0; ci < m->chan_hi_water; ci++) {
		const struct vgpu_guest_chan *c = &m->chans[ci];

		if (!c->active)
			continue;
		if (c->mirror_pd3_dma &&
		    mdev_pt_find_node_by_dma_locked(m, c->mirror_pd3_dma, 3) == node)
			return true;
		if (c->shadow && c->shadow->last_h_pd3_dma &&
		    mdev_pt_find_node_by_dma_locked(m, c->shadow->last_h_pd3_dma, 3) == node)
			return true;
	}
	return false;
}

/* Is this table still part of an address space in use? The module keeps a node for
 * every table it ever mirrored, also after Windows freed the page (or the whole
 * address space when a program exits) and reused it for something else. Reads each
 * directory that ever linked the node from guest VRAM as it is now, looks for a
 * pointer to the node, and follows that directory up to a channel's top directory.
 * 0 = not in use, 1 = in use, 2 = cannot tell. Check mode only: it reads VRAM.
 * Caller holds chan_lock and pt_lock. */
/* Does a directory (512 words as VRAM holds them) point at the table at pa?
 * Pointer fields: 4 KiB tables at bit 8, 256-byte tables at bit 4. */
static bool mdev_dl_dir_points_to(const u64 *d, u64 pa)
{
	u64 pfn = pa >> 12, pa256 = pa >> 8;
	u32 w;

	for (w = 0; w < 512u; w++) {
		if (d[w] && ((((d[w] >> 8) & 0xffffffffffULL) == pfn && !(pa & 0xfffULL)) ||
			     ((d[w] >> 4) & 0xfffffffffffULL) == pa256))
			return true;
	}
	return false;
}

static int mdev_pt_node_linked_locked(struct vgpu_rs_mdev *m, struct vgpu_pt_node *node,
				      u32 depth, u32 *reads)
{
	int res = 0;
	u64 *t = NULL;
	u32 i;

	if (node->dl_seq == m->dl_seq)
		return node->dl_res;
	if (node->parents_ovf || depth > 6u) {
		atomic64_inc(&vgpu_dlx[node->parents_ovf ? DLX_UNK_OVF : DLX_UNK_DEPTH]);
		res = 2;
		goto out;
	}
	if (node->nr_parents == 0u) {
		res = mdev_pt_root_in_use_locked(m, node) ? 1 : 0;
		goto out;
	}
	for (i = 0; i < node->nr_parents && res != 1; i++) {
		struct vgpu_pt_node *p = node->parents[i];
		const u64 *d;
		bool link;

		if (!p || (p->level & 0x7fu) == 5u)
			continue;	/* a leaf table cannot point at a table */
		/* the GPU walks the host copy: a pointer there is a link, whatever VRAM says
		 * (a directory write may be staged and not in VRAM yet) */
		link = p->cpu && mdev_dl_dir_points_to(p->cpu, (u64)node->dma);
		if (!link) {
			if (p->guest_sys) {
				atomic64_inc(&vgpu_dlx[DLX_UNK_SYS]);
				res = 2;
				continue;
			}
			if (p->gcopy && p->gcopy_valid && !p->dirty && !(p->guest_pa & 0xfffULL)) {
				d = p->gcopy; /* the cached copy is what VRAM holds */
			} else {
				if (*reads >= 4096u) {
					atomic64_inc(&vgpu_dlx[DLX_UNK_CAP]);
					res = 2;
					continue;
				}
				if (!t)
					t = kmalloc(4096, GFP_KERNEL);
				if (!t || mdev_guest_mem_rw(m, p->guest_pa & ~0xfffULL, false, t, 4096, false)) {
					atomic64_inc(&vgpu_dlx[DLX_UNK_READ]);
					res = 2;
					continue;
				}
				(*reads)++;
				atomic64_inc(&vgpu_dlx[DLX_READS]);
				d = t;
			}
			link = mdev_dl_dir_points_to(d, node->guest_pa);
		}
		if (link) {
			int up = mdev_pt_node_linked_locked(m, p, depth + 1u, reads);

			if (up == 1)
				res = 1;
			else if (up == 2 && res == 0)
				res = 2;
		}
	}
	kfree(t);
out:
	node->dl_seq = m->dl_seq;
	node->dl_res = (u8)res;
	return res;
}

/* direct_lazy check: is a mirrored page table inside the destination extents of a copy?
 * 0 none, 1 only tables no address space uses any more, 2 a table in use, 3 undecided. */
int mdev_pt_extents_hit_table(struct vgpu_rs_mdev *m, const u64 *lo, const u64 *hi, u32 cnt)
{
	struct vgpu_pt_node *node;
	u32 reads = 0;
	int hit = 0;

	if (!cnt)
		return 0;
	mutex_lock(&m->pt_lock);
	m->dl_seq++;
	list_for_each_entry(node, &m->pt_list, lnode) {
		int l;

		if (node->guest_sys ||
		    !mdev_extents_have(lo, hi, cnt, node->guest_pa & ~0xfffULL))
			continue;
		l = mdev_pt_node_linked_locked(m, node, 0u, &reads);
		if (l == 1) {
			hit = 2;
			pr_info_ratelimited("vgpu_rs[vm%u]: DIRECT LAZY table in use inside a copy destination: guest_pa=0x%llx level=%u parents=%u\n",
					    m->vm_id, node->guest_pa, node->level, node->nr_parents);
			break;
		}
		if (l == 2)
			hit = 3;
		else if (hit == 0)
			hit = 1;
	}
	mutex_unlock(&m->pt_lock);
	return hit;
}

/* Count a batch that is about to be rung and remember it for the miss log. */
void mdev_exact_note_batch(struct vgpu_rs_mdev *m, const struct vgpu_ce_exact *ex)
{
	unsigned long flags;
	u32 i;

	if (!ex->want && ex->nr_ranges == 0u)
		return;
	if (ex->want)
		exact_add(EX_ST_BATCHES, 1);
	else if (ex->fallback && !ex->hit)
		exact_add(EX_ST_SCAN_UNRESOLVED, 1);
	else if (ex->hit)
		exact_add(EX_ST_SCAN_MISSED, 1);
	if (!ex->fallback && (ex->want || ex->hit)) {
		exact_add(EX_ST_USABLE, 1);
		exact_add(EX_ST_RANGES, ex->nr_ranges);
		exact_add(EX_ST_EXTENTS, ex->nr_ext);
	}
	if (ex->flags & VGPU_CE_EXACT_LATE_REMAP)
		exact_add(EX_ST_LATE_REMAP, 1);
	spin_lock_irqsave(&exact_last_lock, flags);
	exact_last.vm_id = m->vm_id;
	exact_last.ho = ex->ho;
	exact_last.seq = ex->seq;
	exact_last.want = ex->want;
	exact_last.flags = ex->flags;
	exact_last.fallback = ex->fallback;
	exact_last.nr_ranges = ex->nr_ranges;
	exact_last.nr_ext = ex->nr_ext;
	for (i = 0; i < ARRAY_SIZE(exact_last.lo); i++) {
		exact_last.lo[i] = i < ex->nr_ranges ? ex->range_lo[i] : 0ULL;
		exact_last.hi[i] = i < ex->nr_ranges ? ex->range_hi[i] : 0ULL;
	}
	spin_unlock_irqrestore(&exact_last_lock, flags);
}

int mdev_pt_sync_shared_shadow_root_locked(struct vgpu_rs_mdev *m,
					   struct vgpu_pt_node *root,
					   bool is_v3,
					   bool force_refresh)
{
	struct vgpu_rs_dev *d = m->parent;
	const u64 *h_pd4 = NULL, *h_pd3 = NULL, *h_pd2 = NULL, *h_pd1 = NULL;
	u64 h_pd3_e = 0ULL, h_pd2_e = 0ULL, h_pd1_e = 0ULL;
	bool init_hole = false;

	lockdep_assert_held(&m->pt_lock);
	if (!root || !root->cpu || !m->shadow_pd0_cpu)
		return -EINVAL;

	if (!root->priv_pd3_cpu) {
		struct device *dev = &d->pdev->dev;
		if (is_v3) {
			root->priv_pd4_cpu = dma_alloc_coherent(dev, PAGE_SIZE, &root->priv_pd4_dma, GFP_KERNEL);
			if (!root->priv_pd4_cpu)
				goto err_alloc;
			memset(root->priv_pd4_cpu, 0, PAGE_SIZE);
		}
		root->priv_pd3_cpu = dma_alloc_coherent(dev, PAGE_SIZE, &root->priv_pd3_dma, GFP_KERNEL);
		root->priv_pd2_cpu = dma_alloc_coherent(dev, PAGE_SIZE, &root->priv_pd2_dma, GFP_KERNEL);
		root->priv_pd1_cpu = dma_alloc_coherent(dev, PAGE_SIZE, &root->priv_pd1_dma, GFP_KERNEL);
		if (!root->priv_pd3_cpu || !root->priv_pd2_cpu || !root->priv_pd1_cpu)
			goto err_alloc;
		memset(root->priv_pd3_cpu, 0, PAGE_SIZE);
		memset(root->priv_pd2_cpu, 0, PAGE_SIZE);
		memset(root->priv_pd1_cpu, 0, PAGE_SIZE);
		root->priv_is_v3 = is_v3;
		init_hole = true;
	}

	if (is_v3) {
		h_pd4 = (const u64 *)root->cpu;
		h_pd3_e = h_pd4[0];
		if ((h_pd3_e & 1ULL) == 0ULL && ((h_pd3_e >> 1) & 3ULL) >= 2ULL) {
			u64 pd3_dma = h_pd3_e & 0x000ffffffffff000ULL;
			h_pd3 = mdev_pt_find_cpu_by_dma_locked(m, pd3_dma, 3);
		}
		if (h_pd3) {
			h_pd2_e = h_pd3[0];
			if ((h_pd2_e & 1ULL) == 0ULL && ((h_pd2_e >> 1) & 3ULL) >= 2ULL) {
				u64 pd2_dma = h_pd2_e & 0x000ffffffffff000ULL;
				h_pd2 = mdev_pt_find_cpu_by_dma_locked(m, pd2_dma, 2);
			}
		}
		if (h_pd2) {
			h_pd1_e = h_pd2[3];
			if ((h_pd1_e & 1ULL) == 0ULL && ((h_pd1_e >> 1) & 3ULL) >= 2ULL) {
				u64 pd1_dma = h_pd1_e & 0x000ffffffffff000ULL;
				h_pd1 = mdev_pt_find_cpu_by_dma_locked(m, pd1_dma, 1);
			}
		}
	} else {
		h_pd3 = (const u64 *)root->cpu;
		h_pd2_e = h_pd3[0];
		if ((h_pd2_e & 1ULL) == 0ULL && ((h_pd2_e >> 1) & 3ULL) >= 2ULL) {
			u64 pd2_dma = ((h_pd2_e >> 8) & 0x0fffffffffffULL) << 12;
			h_pd2 = mdev_pt_find_cpu_by_dma_locked(m, pd2_dma, 2);
		}
		if (h_pd2) {
			h_pd1_e = h_pd2[3];
			if ((h_pd1_e & 1ULL) == 0ULL && ((h_pd1_e >> 1) & 3ULL) >= 2ULL) {
				u64 pd1_dma = ((h_pd1_e >> 8) & 0x0fffffffffffULL) << 12;
				h_pd1 = mdev_pt_find_cpu_by_dma_locked(m, pd1_dma, 1);
			}
		}
	}

	if (!init_hole && !force_refresh && root->priv_vas_installed &&
	    root->priv_last_gen == m->pt_mirror_gen &&
	    root->priv_last_pd3_e == h_pd3_e &&
	    root->priv_last_pd2_e == h_pd2_e &&
	    root->priv_last_pd1_e == h_pd1_e)
		return 0;

	vgpu_ce_shadow_sync_shared_vas(is_v3,
				       root->priv_pd4_cpu, root->priv_pd3_dma,
				       root->priv_pd3_cpu, root->priv_pd2_dma,
				       root->priv_pd2_cpu, root->priv_pd1_dma,
				       root->priv_pd1_cpu, m->shadow_pd0_dma,
				       h_pd4, h_pd3, h_pd2, h_pd1,
				       init_hole || !root->priv_vas_installed);
	root->priv_last_pd3_e = h_pd3_e;
	root->priv_last_pd2_e = h_pd2_e;
	root->priv_last_pd1_e = h_pd1_e;
	root->priv_last_gen = m->pt_mirror_gen;
	root->priv_vas_installed = true;
	WRITE_ONCE(m->pt_priv_gen, m->pt_priv_gen + 1ULL);
	/* Ensure callers flush GPU MMU TLB/PDE caches after rewriting priv_pd4/3/2/1
	 * (e.g., when a non-shadow sibling previously synced root_node without updating priv_*). */
	m->pt_any_changed = true;
	return 0;

err_alloc:
	mdev_pt_free_shadow_root(d, root);
	return -ENOMEM;
}

/* Downgrade any already-mirrored writable VID leaf PTE overlapping a newly
 * allocated channel's inst_base to READ_ONLY in-place + flush MMU (Astra #6). */
int mdev_protect_inst_base_ptes(struct vgpu_rs_mdev *m, u64 inst_base)
{
	struct vgpu_pt_node *node;
	u64 target_lo = m->slice.base + inst_base;
	u64 target_hi = target_lo + 0x1000ULL;
	bool changed = false;
	int rc = 0;

	if (!inst_base)
		return 0;
	mutex_lock(&m->pt_lock);
	{
		bool is_v3 = mdev_is_v3(m);
		u64 ro_bit = is_v3 ? (1ULL << 5) : (1ULL << 6);

		list_for_each_entry(node, &m->pt_list, lnode) {
			u64 *tbl = (u64 *)node->cpu;
			u32 j;
			if (!tbl)
				continue;
			if (node->level == 4u) { /* 4 KiB PT_SMALL */
				for (j = 0; j < 512u; j++) {
					u64 e = tbl[j];
					if ((e & 1ULL) && (((e >> 1) & 3ULL) == 0u) && !(e & ro_bit)) {
						u64 pa = is_v3 ? (e & 0x000000fffffff000ULL)
							       : (((e >> 8) & 0x01ffffffULL) << 12);
						if (pa < target_hi && pa + 0x1000ULL > target_lo) {
							WRITE_ONCE(tbl[j], e | ro_bit);
							changed = true;
						}
					}
				}
			} else if (node->level == 5u) { /* 64 KiB PT_BIG */
				for (j = 0; j < 32u; j++) {
					u64 e = tbl[j];
					if ((e & 1ULL) && (((e >> 1) & 3ULL) == 0u) && !(e & ro_bit)) {
						u64 pa = (is_v3 ? (e & 0x000000fffffff000ULL)
								: (((e >> 8) & 0x01ffffffULL) << 12)) & ~0xffffULL;
						if (pa < target_hi && pa + 0x10000ULL > target_lo) {
							WRITE_ONCE(tbl[j], e | ro_bit);
							changed = true;
						}
					}
				}
			} else if (node->level == 0u) { /* 2 MiB leaf in PD0 big half */
				for (j = 0; j < 256u; j++) {
					u64 e = tbl[j * 2u];
					if ((e & 1ULL) && (((e >> 1) & 3ULL) == 0u) && !(e & ro_bit)) {
						u64 pa = (is_v3 ? (e & 0x000000fffffff000ULL)
								: (((e >> 8) & 0x01ffffffULL) << 12)) & ~0x1fffffULL;
						if (pa < target_hi && pa + 0x200000ULL > target_lo) {
							WRITE_ONCE(tbl[j * 2u], e | ro_bit);
							changed = true;
						}
					}
				}
			}
		}
	}
	if (changed) {
		m->vas_fast_epoch++;
		wmb();
	}
	/* Also invalidate Phase C BAR1 HW PT cache so any pre-existing EPT BAR1 mapping
	 * overlapping this channel's inst_base is immediately revoked (Astra C1). */
	memset(m->bar1_pt_hash, 0, sizeof(m->bar1_pt_hash));
	mdev_bar1_mark_dirty(m);
	mutex_unlock(&m->pt_lock);
	if (mdev_bar1_is_synced(m)) {
		int brc = mdev_sync_bar1_hw(m);
		if (brc != 0)
			rc = brc;
	}
	if (changed) {
		int frc = mdev_flush_phys_mmu(m->parent);
		if (frc != 0) {
			m->teardown_quarantined = true;
			rc = frc;
		}
	}
	return rc;
}

/* Invalidate cached leaf hashes for any mirrored VID leaf currently marked
 * READ_ONLY overlapping a freed channel's inst_base so subsequent VRAM reuse
 * restores writable permissions cleanly (Astra PR12 R1 #3). */
void mdev_invalidate_inst_base_ptes(struct vgpu_rs_mdev *m, u64 inst_base)
{
	struct vgpu_pt_node *node;
	u64 target_lo = m->slice.base + inst_base;
	u64 target_hi = target_lo + 0x1000ULL;
	bool is_v3 = mdev_is_v3(m);
	u64 ro_bit = is_v3 ? (1ULL << 5) : (1ULL << 6);
	bool any = false, any_multi = false;

	if (!inst_base)
		return;
	mutex_lock(&m->pt_lock);
	list_for_each_entry(node, &m->pt_list, lnode) {
		const u64 *tbl = (const u64 *)node->cpu;
		u32 j;
		bool hit = false;
		if (!tbl)
			continue;
		if (node->level == 4u) {
			for (j = 0; j < 512u; j++) {
				u64 e = tbl[j];
				if ((e & 1ULL) && (((e >> 1) & 3ULL) == 0u) && (e & ro_bit)) {
					u64 pa = is_v3 ? (e & 0x000000fffffff000ULL)
						       : (((e >> 8) & 0x01ffffffULL) << 12);
					if (pa < target_hi && pa + 0x1000ULL > target_lo) {
						hit = true;
						break;
					}
				}
			}
		} else if (node->level == 5u) {
			for (j = 0; j < 32u; j++) {
				u64 e = tbl[j];
				if ((e & 1ULL) && (((e >> 1) & 3ULL) == 0u) && (e & ro_bit)) {
					u64 pa = (is_v3 ? (e & 0x000000fffffff000ULL)
							: (((e >> 8) & 0x01ffffffULL) << 12)) & ~0xffffULL;
					if (pa < target_hi && pa + 0x10000ULL > target_lo) {
						hit = true;
						break;
					}
				}
			}
		} else if (node->level == 0u) {
			for (j = 0; j < 256u; j++) {
				u64 e = tbl[j * 2u];
				if ((e & 1ULL) && (((e >> 1) & 3ULL) == 0u) && (e & ro_bit)) {
					u64 pa = (is_v3 ? (e & 0x000000fffffff000ULL)
							: (((e >> 8) & 0x01ffffffULL) << 12)) & ~0x1fffffULL;
					if (pa < target_hi && pa + 0x200000ULL > target_lo) {
						hit = true;
						break;
					}
				}
			}
		}
		if (hit) {
			node->hash_valid = false;
			node->dirty = true; node->dr_part = false;
			node->alias_chk = false;
			any = true;
			if (mdev_propagate_child_dirty(m, node))
				any_multi = true;
		}
	}
	if (any_multi)
		mdev_mark_all_dirs_locked(m, false);
	if (any) {
		m->vas_fast_epoch++;
		atomic_set(&m->pt_vram_dirty, 1);
	}
	mutex_unlock(&m->pt_lock);
}

/* Snapshot active VID channel inst_base addresses under pdb_lock for Astra C1 checks. */
u32 mdev_snapshot_inst_bases(struct vgpu_rs_mdev *m, u64 *dst, u32 cap)
{
	unsigned long flags;
	u32 ci, cnt = 0;

	spin_lock_irqsave(&m->pdb_lock, flags);
	for (ci = 0; ci < m->chan_hi_water && cnt < cap; ci++) {
		const struct vgpu_guest_chan *ch = &m->chans[ci];
		if (!ch->active || ch->inst_is_sys || !ch->inst_base)
			continue;
		dst[cnt++] = ch->inst_base;
	}
	spin_unlock_irqrestore(&m->pdb_lock, flags);
	return cnt;
}

u64 mdev_encode_sys_pde4k(u64 guest_pde, dma_addr_t child_dma)
{
	return (guest_pde & 0xfff00000000000f8ULL) | (1ULL << 3) | (2ULL << 1) |
	       (((u64)child_dma >> 4) & 0x000fffffffffff00ULL);
}

/* DEBUG: trace every VAS-sync touch of up to two guest PT pages (0 = off). */
static unsigned long watch_pt_gpa, watch_pt_gpa2, watch_pt_gpa3, watch_pt_gpa4;
module_param(watch_pt_gpa, ulong, 0644);
module_param(watch_pt_gpa2, ulong, 0644);
module_param(watch_pt_gpa3, ulong, 0644);
module_param(watch_pt_gpa4, ulong, 0644);
static bool mdev_pt_watched(const struct vgpu_pt_node *n)
{
	u64 pg;

	if (!n || (!watch_pt_gpa && !watch_pt_gpa2 && !watch_pt_gpa3 && !watch_pt_gpa4))
		return false;
	pg = n->guest_pa & ~0xfffULL;
	return pg == (u64)READ_ONCE(watch_pt_gpa) || pg == (u64)READ_ONCE(watch_pt_gpa2) ||
	       pg == (u64)READ_ONCE(watch_pt_gpa3) || pg == (u64)READ_ONCE(watch_pt_gpa4);
}
#define WPT_FL(n) (((n)->dirty ? 1 : 0) | ((n)->gcopy_valid ? 2 : 0) | ((n)->hash_valid ? 4 : 0) | \
		   ((n)->multi_parent ? 8 : 0) | ((n)->has_sys_desc ? 16 : 0) | ((n)->child_dirty ? 32 : 0))

/* direct_lazy=1: nothing notices a graphics-channel copy onto a page that is not a linked
 * table. So a cached copy is trusted only while the table stays linked: when a directory
 * starts to point at a table (its host entry does not point there yet), or when the
 * directory itself was just linked again, read the table again from VRAM. */
/* Measured 2026-12-23: 217,604 such re-reads in one test run, the cached copy differed
 * in 4, small tests at half speed. Off unless asked for. */
static bool direct_lazy_wr;
module_param(direct_lazy_wr, bool, 0644);
MODULE_PARM_DESC(direct_lazy_wr, "With direct_lazy=1, also read a table again when the directory slot it hangs in was written since the last walk (default 0: costs about half the speed of small tests and found 4 differing copies in 217,604)");

static void mdev_lazy_relink_locked(struct vgpu_rs_mdev *m, struct vgpu_pt_node *node,
				    struct vgpu_pt_node *parent)
{
	const u64 *h = parent->cpu;
	u64 pfn = (u64)node->dma >> 12, pa256 = (u64)node->dma >> 8;
	bool linked = false;
	/* The directory was written since the last walk. A table can have been taken
	 * out of it, its page used for something else by an unscanned channel, and put
	 * back in the same slot in between, so "the host copy still points at it" says
	 * nothing: every table reached through a written directory is read again. */
	bool wr = false;
	u32 w, at = 0;

	node->dl_relink = false;
	if (node->guest_sys || !node->gcopy || !node->gcopy_valid)
		return;	/* read from VRAM anyway */
	if (!parent->dl_relink && h) {
		for (w = 0; w < 512u && !linked; w++) {
			linked = h[w] && (((h[w] >> 8) & 0xffffffffffULL) == pfn ||
					  ((h[w] >> 4) & 0xfffffffffffULL) == pa256);
			at = w;
		}
	}
	/* only the slot this table hangs in counts: one written entry must not make
	 * the other 511 tables of the directory be read again */
	if (linked && parent->dl_wr && READ_ONCE(direct_lazy_wr))
		wr = at * 8u < parent->dl_wr_hi && at * 8u + 8u > parent->dl_wr_lo;
	if (linked && !wr)
		return;
	atomic64_inc(&vgpu_dlx[linked ? DLX_RELINK_WR : DLX_RELINK]);
	if (!node->dirty && !(node->guest_pa & 0xfffULL)) {
		u64 *t = kmalloc(4096, GFP_KERNEL);

		/* count how often the cached copy was in fact out of date */
		if (t && !mdev_guest_mem_rw(m, node->guest_pa, false, t, 4096, false) &&
		    memcmp(t, node->gcopy, 4096))
			atomic64_inc(&vgpu_dlx[linked ? DLX_RELINK_WR_DIFF : DLX_RELINK_DIFF]);
		kfree(t);
	}
	node->gcopy_valid = false;
	node->dirty = true;
	node->dr_part = false;
	node->hash_valid = false;
	/* A table that was only read again because its directory was written does not
	 * pass that on: had its own page been reused, the scanned write that filled it
	 * again made it dirty, and dl_wr below covers its children. */
	node->dl_relink = !linked;
}

static uint pt_bad_child = 1;
module_param(pt_bad_child, uint, 0644);
MODULE_PARM_DESC(pt_bad_child, "Page directory entry that points at memory that is not there: 1 = leave it unmapped and try again on the next walk (default), 0 = fail the whole walk");
static uint pt_inject_fail;
module_param(pt_inject_fail, uint, 0644);
MODULE_PARM_DESC(pt_inject_fail, "Test: fail this many page-table walks (counts down)");
static unsigned long pt_unusable_vid, pt_unusable_sys, pt_sync_retries, pt_sync_retry_ok;
module_param(pt_unusable_vid, ulong, 0444);
module_param(pt_unusable_sys, ulong, 0444);
module_param(pt_sync_retries, ulong, 0444);
module_param(pt_sync_retry_ok, ulong, 0444);

static int32_t mdev_vas_acquire_cb(void *ctx, uint64_t guest_pa, uint32_t is_sys,
				   uint8_t level, uint64_t parent_hdl,
				   struct vgpu_vas_pt_info *out_info)
{
	struct vgpu_rs_mdev *m = (struct vgpu_rs_mdev *)ctx;
	struct vgpu_pt_node *parent_node = (struct vgpu_pt_node *)(uintptr_t)parent_hdl;
	struct vgpu_pt_node *node;

	m->pt_acq_unusable = false;
	node = NULL;
	/* A table outside the VM's video memory could be created but never read. */
	if (is_sys == 0u && parent_node && !mdev_is_zero_fb(m) && READ_ONCE(pt_bad_child) &&
	    !vgpu_range_ok(guest_pa & ~0xfffULL, 4096ULL, m->slice.size))
		m->pt_acq_unusable = true;
	else
		node = mdev_pt_get_or_alloc(m, guest_pa, is_sys != 0u, level);
	if (!node) {
		if (!m->pt_acq_unusable || !parent_node || !READ_ONCE(pt_bad_child)) {
			pr_warn_ratelimited("vgpu_rs[vm%u]: VAS table failed gpa=0x%llx sys=%u L%u nodes=%u unusable=%u\n",
					    m->vm_id, guest_pa, is_sys, level, m->pt_node_count,
					    m->pt_acq_unusable);
			return -ENOMEM;
		}
		if (is_sys)
			pt_unusable_sys++;
		else
			pt_unusable_vid++;
		pr_warn_ratelimited("vgpu_rs[vm%u]: VAS table not there, left unmapped: gpa=0x%llx sys=%u L%u, named by 0x%llx L%u\n",
				    m->vm_id, guest_pa, is_sys, level, parent_node->guest_pa,
				    parent_node->level);
		/* Same as a system-memory leaf that cannot be pinned: look again next time. */
		if (m->vas_rec_root)
			m->vas_rec_ok = false;
		atomic_set(&m->pt_vram_dirty, 1);
		return VGPU_VAS_ACQUIRE_UNUSABLE;
	}
	/* before the re-link test below can set dirty itself */
	node->dl_wr = node->dirty || !node->gcopy_valid;
	node->dl_wr_lo = node->dirty && node->gcopy_valid && node->dr_part ? node->dr_lo : 0u;
	node->dl_wr_hi = node->dirty && node->gcopy_valid && node->dr_part ? node->dr_hi : 4096u;
	if (parent_node && READ_ONCE(vgpu_direct_lazy) == 1u)
		mdev_lazy_relink_locked(m, node, parent_node);
	else if (parent_node && READ_ONCE(vgpu_direct_lazy) == 2u && !node->guest_sys &&
		 !parent_node->guest_sys && (parent_node->level & 0x7fu) != 5u &&
		 parent_node->gcopy && parent_node->gcopy_valid && !parent_node->dirty &&
		 !(parent_node->guest_pa & 0xfffULL) && (m->dl_self++ & 15u) == 0u)
		/* check of the check: the walk came here through this directory, so the
		 * "is it linked" test must find the pointer in it */
		atomic64_inc(&vgpu_dlx[mdev_dl_dir_points_to(parent_node->gcopy, node->guest_pa)
				       ? DLX_SELF_OK
				       /* a copy that has not landed yet is laid over what the walk reads */
				       : m->walk_overlay ? DLX_SELF_MISS_OV : DLX_SELF_MISS]);
	if (parent_node) {
		if (node->parent && node->parent != parent_node)
			node->multi_parent = true;
		if (node->parent != parent_node)
			mdev_pt_add_parent_locked(node, parent_node);
		node->parent = parent_node;
	}
	if (READ_ONCE(vas_skip) == 2u) {
		/* Would mode 1 have come here, and gone further down? The root is always read. */
		node->vs_unreached = parent_node &&
				     (parent_node->vs_unreached || parent_node->vs_skip);
		node->vs_skip = parent_node && (node->level & 0x7fu) <= 3u &&
				!node->guest_sys && node->gcopy_valid &&
				(!node->dirty || node->alias_chk) &&
				!node->cd_exact && !node->has_sys_desc;
	} else {
		node->vs_unreached = false;
		node->vs_skip = false;
	}
	if (mdev_pt_watched(node))
		pr_info("vgpu_rs[vm%u]: WPT acquire gpa=0x%llx L%u dma=0x%llx f%02x parent=%s0x%llx L%u\n",
			m->vm_id, node->guest_pa, node->level, (u64)node->dma, WPT_FL(node),
			parent_node ? "" : "none:", parent_node ? parent_node->guest_pa : 0ULL,
			parent_node ? parent_node->level : 0u);
	out_info->hdl = (uint64_t)(uintptr_t)node;
	out_info->host_dma = (uint64_t)node->dma;
	out_info->dirty = node->dirty ? 1u : 0u;
	out_info->child_dirty = node->child_dirty ? 1u : 0u;
	out_info->has_sys_desc = node->has_sys_desc ? 1u : 0u;
	out_info->gcopy_valid = node->gcopy_valid ? 1u : 0u;
	out_info->hash_valid = node->hash_valid ? 1u : 0u;
	out_info->reserved_slot = node->reserved_slot;
	out_info->last_hash = node->last_hash;
	return 0;
}

/* Apply host-exclusive monotonic (live==0 -> valid) CE PT overlays ONLY in host
 * RAM before Verus VAS translation — NEVER writes guest VRAM, and covers ALL
 * 5 GMMU levels including PD3 root snapshots (Astra R4 #8 & R5 #8). */
static bool mdev_apply_ce_pre_overlays_locked(struct vgpu_rs_mdev *m, u64 guest_pa,
					      u64 *dst_u64, size_t count_u64,
					      u64 *cov_lo, u64 *cov_hi)
{
	struct vgpu_ce_staged_pre *spre;
	u64 node_lo = guest_pa;
	u64 node_hi = node_lo + (u64)(count_u64 * sizeof(u64));
	bool any_overlaid = false;

	if (list_empty(&m->ce_pre_overlays))
		return false;
	list_for_each_entry(spre, &m->ce_pre_overlays, lnode) {
		u64 g_lo, g_hi, ov_lo, ov_hi, cur;
		if (spre->h_pa < m->slice.base)
			continue;
		g_lo = spre->h_pa - m->slice.base;
		if (g_lo >= m->slice.size || spre->len > m->slice.size - g_lo)
			continue;
		g_hi = g_lo + (u64)spre->len;
		if (g_lo >= node_hi || g_hi <= node_lo)
			continue;
		ov_lo = max(g_lo, node_lo);
		ov_hi = min(g_hi, node_hi);
		/* all the copy will write here, not only the entries applied early */
		if (cov_lo && cov_hi) {
			*cov_lo = min(*cov_lo, ov_lo);
			*cov_hi = max(*cov_hi, ov_hi);
		}
		for (cur = ov_lo; cur + 8ULL <= ov_hi; cur += 8ULL) {
			size_t s_off = (size_t)(cur - g_lo);
			size_t slot = (size_t)((cur - node_lo) >> 3);
			u64 old_w = get_unaligned_le64(spre->old_data + s_off);
			u64 new_w = get_unaligned_le64(spre->data + s_off);
			if (slot < count_u64 && dst_u64[slot] == 0ULL &&
			    old_w == 0ULL && (new_w & 7ULL) != 0ULL) {
				dst_u64[slot] = new_w;
				any_overlaid = true;
			}
		}
	}
	return any_overlaid;
}

/* Fast 4-way parallel 64-bit table fingerprint — bit-for-bit identical to
 * Rust `vas_table_hash_u64s()` in `hw/src/mdev_mmu.rs`. */
static u64 mdev_vas_table_hash_u64s(const u64 *entries, size_t count)
{
	u64 h0 = 0xcbf29ce484222325ULL;
	u64 h1 = 0x84222325cbf29ce4ULL;
	u64 h2 = 0x517cc1b727220a95ULL;
	u64 h3 = 0x9e3779b97f4a7c15ULL;
	size_t i = 0;
	size_t n4 = count & ~(size_t)3u;
	u64 h;

	for (; i < n4; i += 4) {
		h0 = (h0 ^ entries[i + 0]) * 0xbf58476d1ce4e5b9ULL;
		h0 ^= h0 >> 31;
		h1 = (h1 ^ entries[i + 1]) * 0x94d049bb133111ebULL;
		h1 ^= h1 >> 31;
		h2 = (h2 ^ entries[i + 2]) * 0xbf58476d1ce4e5b9ULL;
		h2 ^= h2 >> 31;
		h3 = (h3 ^ entries[i + 3]) * 0x94d049bb133111ebULL;
		h3 ^= h3 >> 31;
	}
	h = h0
	  ^ rol64(h1 * 0x9e3779b97f4a7c15ULL, 17)
	  ^ rol64(h2 * 0xbf58476d1ce4e5b9ULL, 31)
	  ^ rol64(h3 * 0x94d049bb133111ebULL, 47);
	for (; i < count; i++) {
		h = (h ^ entries[i]) * 0xbf58476d1ce4e5b9ULL;
		h ^= h >> 31;
	}
	h *= 0x94d049bb133111ebULL;
	return h ^ (h >> 31);
}

/* Append a visited guest-SYSMEM PT node to the active root's flat fast-verify
 * table list under pt_lock (deduplicated per mirror pass via vas_seen_seq). */
static void mdev_vas_rec_append_locked(struct vgpu_rs_mdev *m, struct vgpu_pt_node *node)
{
	struct vgpu_pt_node *root = m->vas_rec_root;

	if (!root || !m->vas_rec_ok)
		return;
	if (!node->guest_sys || !node->meta_pin || !node->meta_pin->page ||
	    (node->guest_pa & 1ULL) != 0ULL) {
		m->vas_rec_ok = false;
		return;
	}
	if (node->vas_seen_seq == m->vas_rec_seq)
		return;
	node->vas_seen_seq = m->vas_rec_seq;

	if (root->vas_node_cnt >= root->vas_node_cap) {
		u32 new_cap = root->vas_node_cap ? (root->vas_node_cap * 2u) : 64u;
		struct vgpu_vas_fast_entry *arr;

		if (new_cap > VGPU_PT_MAX_NODES)
			new_cap = VGPU_PT_MAX_NODES;
		if (root->vas_node_cnt >= new_cap) {
			m->vas_rec_ok = false;
			return;
		}
		arr = kvmalloc_array(new_cap, sizeof(*arr), GFP_KERNEL);
		if (!arr) {
			m->vas_rec_ok = false;
			return;
		}
		if (root->vas_nodes && root->vas_node_cnt > 0u)
			memcpy(arr, root->vas_nodes,
			       (size_t)root->vas_node_cnt * sizeof(*arr));
		kvfree(root->vas_nodes);
		root->vas_nodes = arr;
		root->vas_node_cap = new_cap;
	}
	root->vas_nodes[root->vas_node_cnt].node = node;
	root->vas_nodes[root->vas_node_cnt].expected_hash = 0ULL;
	root->vas_node_cnt++;
}

/* On 0FB unified-sysmem GPUs (GB10 / GB20B), batch-pin contiguous ascending
 * guest-mapped SYS IOVA runs inside a newly modified GMMU v3 leaf table
 * (PT_SMALL 4 KiB, PT_BIG 64 KiB, or PD0 2 MiB leaves) via mdev_pin_span_iommu().
 * Strictly bounded to the exact IOVAs present in the guest's own PTEs (zero
 * speculative pinning outside guest mappings), avoiding per-4K SMMUv3 map/unmap
 * overhead and enabling native 64 KiB / 2 MiB GMMU v3 leaves without 4K splits. */
static void mdev_vas_prepin_v3_leaf_locked(struct vgpu_rs_mdev *m,
					   const struct vgpu_pt_node *node,
					   const u64 *entries, size_t count)
{
	u8 lvl = node->level & 0x7fu;
	u64 h;

	if (!mdev_is_zero_fb(m) || !mdev_is_v3(m))
		return;
	if (lvl != 4u && lvl != 5u && lvl != 0u)
		return;

	if (node->hash_valid) {
		h = mdev_vas_table_hash_u64s(entries, count);
		if (lvl == 5u) {
			if ((h & ~1ULL) == (node->last_hash & ~1ULL))
				return;
		} else if (h == node->last_hash) {
			return;
		}
	}

	if (lvl == 4u && count == 512u) {
		/* PT_SMALL: 512 x 4 KiB leaves */
		u64 run_lo = 0ULL;
		u32 run_pgs = 0u;
		size_t i;

		for (i = 0; i < 512u; i++) {
			u64 e = entries[i];
			bool is_sys_leaf = ((e & 1ULL) != 0ULL) && (((e >> 1) & 3ULL) >= 2ULL) &&
					   (((e >> 8) & 0x0fULL) != 0x0fULL);
			u64 pa = e & 0x000ffffffffff000ULL;

			if (is_sys_leaf && pa != 0ULL) {
				if (run_pgs > 0u && pa == run_lo + ((u64)run_pgs << 12) &&
				    run_pgs < 512u) {
					run_pgs++;
				} else {
					if (run_pgs >= 2u)
						(void)mdev_pin_span_iommu(m, run_lo, run_pgs, false, NULL);
					run_lo = pa;
					run_pgs = 1u;
				}
			} else if (run_pgs > 0u) {
				if (run_pgs >= 2u)
					(void)mdev_pin_span_iommu(m, run_lo, run_pgs, false, NULL);
				run_pgs = 0u;
			}
		}
		if (run_pgs >= 2u)
			(void)mdev_pin_span_iommu(m, run_lo, run_pgs, false, NULL);
	} else if (lvl == 5u && count == 32u) {
		/* PT_BIG: 32 x 64 KiB leaves (16 x 4 KiB pages each) */
		u64 run_lo = 0ULL;
		u32 run_pgs = 0u;
		size_t i;

		for (i = 0; i < 32u; i++) {
			u64 e = entries[i];
			bool is_sys_leaf = ((e & 1ULL) != 0ULL) && (((e >> 1) & 3ULL) >= 2ULL) &&
					   (((e >> 8) & 0x0fULL) != 0x0fULL);
			u64 pa = e & 0x000ffffffffff000ULL;

			if (is_sys_leaf && pa != 0ULL && (pa & 0xffffULL) == 0ULL) {
				if (run_pgs > 0u && pa == run_lo + ((u64)run_pgs << 12) &&
				    run_pgs + 16u <= 512u) {
					run_pgs += 16u;
				} else {
					if (run_pgs >= 16u)
						(void)mdev_pin_span_iommu(m, run_lo, run_pgs, false, NULL);
					run_lo = pa;
					run_pgs = 16u;
				}
			} else if (run_pgs > 0u) {
				if (run_pgs >= 16u)
					(void)mdev_pin_span_iommu(m, run_lo, run_pgs, false, NULL);
				run_pgs = 0u;
			}
		}
		if (run_pgs >= 16u)
			(void)mdev_pin_span_iommu(m, run_lo, run_pgs, false, NULL);
	} else if (lvl == 0u && count == 512u) {
		/* PD0: 256 dual-entries; even slot 2*i with bit 0 == 1 is a 2 MiB leaf */
		size_t i;

		for (i = 0; i < 256u; i++) {
			u64 e = entries[i * 2u];
			if (((e & 1ULL) != 0ULL) && (((e >> 1) & 3ULL) >= 2ULL)) {
				u64 pa = e & 0x000ffffffffff000ULL;
				if (pa != 0ULL && (pa & 0x1fffffULL) == 0ULL)
					(void)mdev_pin_span_iommu(m, pa, 512u, false, NULL);
			}
		}
	}
}

/* ------------------------------------------------------------------------
 * pt_bar1_read: read guest page-table pages from VRAM through a BAR1 window
 * with streaming loads instead of PRAMIN (measured 2026-12-21: ~40 us vs
 * ~133-330 us per 4 KiB page, 0 mismatching pages).
 * Window: legacy BAR1 PD0 entries 96..127 (the third VM's 64 MiB, unused while
 * at most two VMs run), each pointing at a 2 MiB VRAM region, least recently
 * used repointed on a miss. Anything else falls back to the normal reader.
 * ------------------------------------------------------------------------ */
#include <asm/cpufeature.h>
#include <asm/fpu/api.h>

static bool pt_bar1_read;
module_param(pt_bar1_read, bool, 0644);
MODULE_PARM_DESC(pt_bar1_read, "Read VRAM page-table pages through a BAR1 window (experimental, default off; only with at most two VMs)");

#define B1W_FIRST 96u
#define B1W_N     32u
static struct {
	struct mutex lock;
	struct vgpu_rs_dev *d;
	void __iomem *map;
	u64 region[B1W_N];	/* VRAM fb offset of each 2 MiB slot, ~0 = empty */
	u32 age[B1W_N], tick;
	bool init_done, broken;
	atomic64_t hit, miss, fallback, ns;
} b1w = { .lock = __MUTEX_INITIALIZER(b1w.lock) };

static int b1w_stats_get(char *buf, const struct kernel_param *kp)
{
	return sysfs_emit(buf, "ready=%d broken=%d hit=%lld miss=%lld fallback=%lld read_ms=%lld\n",
			  b1w.map != NULL, b1w.broken,
			  (long long)atomic64_read(&b1w.hit), (long long)atomic64_read(&b1w.miss),
			  (long long)atomic64_read(&b1w.fallback),
			  (long long)atomic64_read(&b1w.ns) / 1000000);
}
static const struct kernel_param_ops b1w_stats_ops = { .get = b1w_stats_get };
module_param_cb(pt_bar1_read_stats, &b1w_stats_ops, NULL, 0444);

static void b1w_copy_nt(void *dst, const void __iomem *src, size_t len)
{
	const u8 *s = (const u8 __force *)src;
	u8 *dp = dst;

	while (len >= 64) {
		asm volatile("movntdqa   (%0), %%xmm0\n"
			     "movntdqa 16(%0), %%xmm1\n"
			     "movntdqa 32(%0), %%xmm2\n"
			     "movntdqa 48(%0), %%xmm3\n"
			     "movups %%xmm0,   (%1)\n"
			     "movups %%xmm1, 16(%1)\n"
			     "movups %%xmm2, 32(%1)\n"
			     "movups %%xmm3, 48(%1)\n"
			     :: "r" (s), "r" (dp) : "memory");
		s += 64;
		dp += 64;
		len -= 64;
	}
}

/* Caller holds b1w.lock. */
static bool b1w_init_locked(struct vgpu_rs_dev *d)
{
	u64 ent[2];
	u32 i;

	if (b1w.init_done)
		return b1w.map != NULL && b1w.d == d;
	b1w.init_done = true;
	if (!d->bar1_hw_ready || d->bar1_rebar_mode || !d->bar1_vram_pd0_pa ||
	    !boot_cpu_has(X86_FEATURE_XMM4_1) || d->bar1_phys_len < (256ULL << 20))
		goto broken;
	for (i = 0; i < B1W_N; i++) {
		if (vgpu_rs_phys_vram_rw(d, d->bar1_vram_pd0_pa + (u64)(B1W_FIRST + i) * 16ULL,
					 ent, sizeof(ent), false) || ent[0] || ent[1]) {
			pr_warn("vgpu_rs: pt_bar1_read: BAR1 PD0[%u] in use, window off\n", B1W_FIRST + i);
			goto broken;
		}
		b1w.region[i] = ~0ULL;
		b1w.age[i] = 0;
	}
	b1w.map = ioremap_wc(d->bar1_phys_base + (u64)B1W_FIRST * 0x200000ULL,
			     (size_t)B1W_N * 0x200000u);
	if (!b1w.map)
		goto broken;
	b1w.d = d;
	pr_info("vgpu_rs: pt_bar1_read window ready: BAR1 [%u..%u) MiB\n",
		B1W_FIRST * 2u, (B1W_FIRST + B1W_N) * 2u);
	return true;
broken:
	b1w.broken = true;
	return false;
}

/* The VM's own BAR1 slot, if nothing is mapped in it. */
static int mdev_comptag_window(struct vgpu_rs_mdev *m, struct vgpu_bar1_slot *s)
{
	struct vgpu_rs_dev *d = m->parent;
	u64 ent[32];
	u64 off;
	u32 i;

	if (!mdev_bar1_slot_info(d, m->bar1_slot, s) || !s->pd0_slots ||
	    s->pd0_bytes != (u64)s->pd0_slots * 16ULL)
		return -ENOSPC;
	for (off = 0; off < s->pd0_bytes; off += sizeof(ent)) {
		if (vgpu_rs_phys_vram_rw(d, s->pd0_pa + off, ent, sizeof(ent), false))
			return -EIO;
		for (i = 0; i < ARRAY_SIZE(ent); i++)
			if (ent[i])
				return -EBUSY;
	}
	return 0;
}

int mdev_comptag_window_check(struct vgpu_rs_mdev *m)
{
	struct vgpu_bar1_slot s;

	return mdev_comptag_window(m, &s);
}

/* Zero the VM's slice through a compressible mapping, before the VM can reach it.
 * vgpu_rs_phys_vram_zero() writes through PRAMIN, which clears the data but leaves the
 * card's compression tags as the last user left them; a compressible read then decodes
 * the zeros with old tags and returns something else. Kind 0x09 (compressible, no
 * post-L2 compression) makes the write update the tags and keeps the zeros readable
 * through every other kind. Runs in the VM's own BAR1 slot, which is still unused.
 * -EUCLEAN: the window could not be unmapped, the slot must not be reused. */
int mdev_clear_comptags(struct vgpu_rs_mdev *m)
{
	struct vgpu_rs_dev *d = m->parent;
	struct vgpu_bar1_slot s;
	void __iomem *map;
	ktime_t t0 = ktime_get();
	u64 *pd0, done = 0;
	int rc;

	if ((m->slice.base | m->slice.size) & 0x1fffffULL)
		return -EINVAL;
	rc = mdev_comptag_window(m, &s);
	if (rc)
		return rc;
	pd0 = kzalloc((size_t)s.pd0_bytes, GFP_KERNEL);
	if (!pd0)
		return -ENOMEM;
	map = ioremap_wc(d->bar1_phys_base + s.hw_bar1_off, (size_t)s.pd0_slots << 21);
	if (!map) {
		kfree(pd0);
		return -ENOMEM;
	}
	while (done < m->slice.size && !rc) {
		u32 n = (u32)min_t(u64, s.pd0_slots, (m->slice.size - done) >> 21), i;
		size_t off, len = (size_t)n << 21;

		memset(pd0, 0, (size_t)s.pd0_bytes);
		for (i = 0; i < n; i++)
			pd0[i * 2u] = (((m->slice.base + done + ((u64)i << 21)) >> 4) &
				       0x0000000fffffff00ULL) | 0x09ULL |
				      (1ULL << 36) | (0x09ULL << 56);
		if (vgpu_rs_phys_vram_rw(d, s.pd0_pa, pd0, (size_t)s.pd0_bytes, true) ||
		    mdev_flush_phys_mmu(d)) {
			rc = -EIO;
			break;
		}
		for (off = 0; off < len; off += SZ_1M) {
			u32 last, raw = ~0u;

			memset_io(map + off, 0, SZ_1M);
			mb();
			last = readl(map + off + SZ_1M - 4u);
			rmb();
			if (last || vgpu_rs_phys_vram_rw(d, m->slice.base + done + off + SZ_1M - 4u,
							 &raw, 4, false) || raw) {
				pr_err("vgpu_rs[vm%u]: compression tag wipe failed at +0x%llx (0x%08x/0x%08x)\n",
				       m->vm_id, done + off, last, raw);
				rc = -EIO;
				break;
			}
			cond_resched();
		}
		done += len;
	}
	iounmap(map);
	memset(pd0, 0, (size_t)s.pd0_bytes);
	if (vgpu_rs_phys_vram_rw(d, s.pd0_pa, pd0, (size_t)s.pd0_bytes, true) ||
	    mdev_flush_phys_mmu(d))
		rc = -EUCLEAN;
	kfree(pd0);
	if (!rc)
		pr_info("vgpu_rs[vm%u]: compression tags of %llu MiB reset in %lld ms\n",
			m->vm_id, m->slice.size >> 20, ktime_ms_delta(ktime_get(), t0));
	return rc;
}

void vgpu_b1w_fini(struct vgpu_rs_dev *d);
void vgpu_b1w_fini(struct vgpu_rs_dev *d)
{
	mutex_lock(&b1w.lock);
	if (b1w.map && b1w.d == d) {
		u64 zero[2] = { 0, 0 };
		u32 i;

		for (i = 0; i < B1W_N; i++)
			if (b1w.region[i] != ~0ULL)
				(void)vgpu_rs_phys_vram_rw(d, d->bar1_vram_pd0_pa +
							   (u64)(B1W_FIRST + i) * 16ULL,
							   zero, sizeof(zero), true);
		(void)mdev_flush_phys_mmu(d);
		iounmap(b1w.map);
		b1w.map = NULL;
	}
	b1w.d = NULL;
	b1w.init_done = false;
	b1w.broken = false;
	mutex_unlock(&b1w.lock);
}

/* Window slot that maps this 2 MiB of VRAM, repointing the oldest one if needed;
 * B1W_N on failure. Caller holds b1w.lock, window initialised. */
static u32 b1w_slot_locked(struct vgpu_rs_dev *d, u64 region)
{
	u32 i, slot = B1W_N, old = 0;
	u64 ent[2] = { 0, 0 };

	for (i = 0; i < B1W_N; i++)
		if (b1w.region[i] == region) {
			atomic64_inc(&b1w.hit);
			b1w.age[i] = ++b1w.tick;
			return i;
		}
	for (i = 0; i < B1W_N; i++)
		if (slot == B1W_N || b1w.age[i] < old) {
			slot = i;
			old = b1w.age[i];
		}
	ent[0] = dev_is_v3(d) ? (0x09ULL | (region & 0x000000fffffff000ULL))
			      : (((region >> 4) & 0x000fffffffffff00ULL) | 0x09ULL);
	if (vgpu_rs_phys_vram_rw(d, d->bar1_vram_pd0_pa + (u64)(B1W_FIRST + slot) * 16ULL,
				 ent, sizeof(ent), true) ||
	    mdev_flush_phys_mmu(d)) {
		b1w.region[slot] = ~0ULL;
		return B1W_N;
	}
	b1w.region[slot] = region;
	b1w.age[slot] = ++b1w.tick;
	atomic64_inc(&b1w.miss);
	return slot;
}

/* pb_fast: read command segments of direct channels that live in VRAM through the
 * same window (64 bytes per PCIe read instead of 8). Always reads VRAM, so nothing
 * can be stale. 0 = off, 1 = on, 2 = check: read both ways and compare. */
static uint pb_fast;
module_param(pb_fast, uint, 0644);
MODULE_PARM_DESC(pb_fast, "Read VRAM command segments through the BAR1 window: 0=no (default), 1=yes, 2=read both ways and compare (only with at most two VMs)");
static atomic64_t pbf_used, pbf_slow, pbf_ok, pbf_raced, pbf_wrong;

static int pbf_get(char *buf, const struct kernel_param *kp)
{
	return scnprintf(buf, PAGE_SIZE, "used %lld\nslow %lld\ncheck_ok %lld\ncheck_raced %lld\ncheck_wrong %lld\n",
			 (long long)atomic64_read(&pbf_used), (long long)atomic64_read(&pbf_slow),
			 (long long)atomic64_read(&pbf_ok), (long long)atomic64_read(&pbf_raced),
			 (long long)atomic64_read(&pbf_wrong));
}
static const struct kernel_param_ops pbf_ops = { .get = pbf_get };
module_param_cb(pb_fast_stats, &pbf_ops, NULL, 0444);

/* One piece inside one 4 KiB page, any alignment. False: use the normal reader. */
static bool b1w_read_piece(struct vgpu_rs_mdev *m, u64 pa, void *buf, size_t len)
{
	static u8 bounce[4096] __aligned(64);	/* under b1w.lock */
	struct vgpu_rs_dev *d = m->parent;
	u64 fb = m->slice.base + pa, region = fb & ~0x1fffffULL;
	u64 lo = fb & ~63ULL, hi = (fb + len + 63ULL) & ~63ULL;
	u32 slot;

	if (READ_ONCE(b1w.broken) || !len || mdev_is_zero_fb(m) ||
	    ((fb ^ (fb + len - 1ULL)) & ~0xfffULL) || (m->slice.base & 0xfffULL) ||
	    test_bit((unsigned long)((pa >> 12) & 0xfffULL), m->inst_pdb_bloom) ||
	    !vgpu_range_ok(pa, (u64)len, m->slice.size) ||
	    !mdev_fbheap_in_slice(d, &m->slice, fb, len) || !irq_fpu_usable())
		return false;
	mutex_lock(&b1w.lock);
	if (!b1w_init_locked(d) || (slot = b1w_slot_locked(d, region)) == B1W_N) {
		mutex_unlock(&b1w.lock);
		return false;
	}
	mb();	/* drop anything an earlier streaming load left in a fill buffer */
	kernel_fpu_begin();
	b1w_copy_nt(bounce, b1w.map + (size_t)slot * 0x200000u + (size_t)(lo - region),
		    (size_t)(hi - lo));
	kernel_fpu_end();
	memcpy(buf, bounce + (fb - lo), len);
	mutex_unlock(&b1w.lock);
	return true;
}

/* Same result as mdev_guest_mem_rw(m, pa, false, buf, len, false). */
int mdev_pb_vram_read(struct vgpu_rs_mdev *m, u64 pa, void *buf, size_t len)
{
	u32 mode = READ_ONCE(pb_fast);
	int rc, tries;
	void *chk;

	/* Up to 8 bytes is one PCIe read either way, and the normal reader has less
	 * around it (950 against 1239 ns measured). */
	if (mode == 1u && len > 8u) {
		if (b1w_read_piece(m, pa, buf, len)) {
			atomic64_inc(&pbf_used);
			return 0;
		}
		atomic64_inc(&pbf_slow);
	}
	rc = mdev_guest_mem_rw(m, pa, false, buf, len, false);
	if (mode != 2u || rc)
		return rc;
	chk = kmalloc(len, GFP_KERNEL);
	if (!chk)
		return 0;
	/* The GPU or the guest may write in between: only a difference that stays
	 * after re-reading both ways is wrong. */
	for (tries = 0; tries < 4; tries++) {
		if (!b1w_read_piece(m, pa, chk, len)) {
			atomic64_inc(&pbf_slow);
			break;
		}
		if (!memcmp(chk, buf, len)) {
			atomic64_inc(tries ? &pbf_raced : &pbf_ok);
			break;
		}
		rc = mdev_guest_mem_rw(m, pa, false, buf, len, false);
		if (rc)
			break;
	}
	if (tries == 4) {
		atomic64_inc(&pbf_wrong);
		pr_warn_ratelimited("vgpu_rs[vm%u]: PB FAST differs pa=0x%llx len=%zu\n", m->vm_id, pa, len);
	}
	kfree(chk);
	return rc;
}

/* Read a guest VRAM page-table page. Same result as mdev_guest_mem_rw(read). */
static int mdev_pt_vram_read(struct vgpu_rs_mdev *m, u64 pa, void *buf, size_t len)
{
	struct vgpu_rs_dev *d = m->parent;
	u64 fb = m->slice.base + pa, region = fb & ~0x1fffffULL;
	u64 t0 = ktime_get_ns();
	u32 slot;

	if (!READ_ONCE(pt_bar1_read) || READ_ONCE(b1w.broken) || len == 0 || len > 4096u ||
	    (fb & 63ULL) || (len & 63u) ||
	    ((fb ^ (fb + len - 1ULL)) & ~0xfffULL) ||
	    test_bit((unsigned long)((pa >> 12) & 0xfffULL), m->inst_pdb_bloom) ||
	    !irq_fpu_usable())
		goto fallback;

	mutex_lock(&b1w.lock);
	if (!b1w_init_locked(d)) {
		mutex_unlock(&b1w.lock);
		goto fallback;
	}
	slot = b1w_slot_locked(d, region);
	if (slot == B1W_N) {
		mutex_unlock(&b1w.lock);
		goto fallback;
	}
	kernel_fpu_begin();
	b1w_copy_nt(buf, b1w.map + (size_t)slot * 0x200000u + (size_t)(fb - region), len);
	kernel_fpu_end();
	mutex_unlock(&b1w.lock);
	atomic64_add(ktime_get_ns() - t0, &b1w.ns);
	return 0;
fallback:
	atomic64_inc(&b1w.fallback);
	return mdev_guest_mem_rw(m, pa, false, buf, len, false);
}

static int32_t mdev_vas_read_guest_cb(void *ctx, uint64_t hdl, uint64_t *dst_u64,
				      size_t count_u64)
{
	struct vgpu_rs_mdev *m = (struct vgpu_rs_mdev *)ctx;
	struct vgpu_pt_node *node = (struct vgpu_pt_node *)(uintptr_t)hdl;
	size_t sz = count_u64 * sizeof(u64);
	u64 cov_lo = ~0ULL, cov_hi = 0ULL;
	int rc;

	if (!node)
		return -EINVAL;
	if (node->guest_sys) {
		size_t pg_off = (size_t)(node->guest_pa & 0xfffULL);
		if (!node->meta_pin || !node->meta_pin->page ||
		    sz > PAGE_SIZE || pg_off > PAGE_SIZE - sz)
			return -EIO;
		memcpy_from_page((char *)dst_u64, node->meta_pin->page, pg_off, sz);
		pt_stat_add(PT_ST_SYS_PAGES, 1);
		rc = 0;
		mdev_vas_rec_append_locked(m, node);
		mdev_vas_prepin_v3_leaf_locked(m, node, dst_u64, count_u64);
	} else if (node->gcopy) {
		if (m->vas_rec_root)
			m->vas_rec_ok = false;
		if (!node->gcopy_valid || node->dirty) {
			u64 rd_t0 = ktime_get_ns();

			if (node->exact_chk != VGPU_EXACT_CHK_NONE || node->alias_chk) {
				if (mdev_pt_vram_read(m, node->guest_pa, dst_u64, sz))
					return -EIO;
				if (node->exact_chk != VGPU_EXACT_CHK_NONE)
					mdev_exact_check_read(m, node, dst_u64, count_u64);
				node->exact_chk = VGPU_EXACT_CHK_NONE;
				if (node->alias_chk && node->gcopy_valid && node->gcopy_seen &&
				    memcmp(node->gcopy, dst_u64, sz) != 0)
					mdev_vas_skip_miss(m, VS_ST_MISSED_ALIAS, node, 0);
				node->alias_chk = false;
				memcpy(node->gcopy, dst_u64, sz);
			} else if (READ_ONCE(pt_partial) && node->gcopy_valid && node->dirty &&
				   node->dr_part && !m->pt_walk_full &&
				   (size_t)(node->dr_lo & ~7u) < min_t(size_t, ALIGN((size_t)node->dr_hi, 8), sz)) {
				/* Only the bytes the scanned copies wrote changed since gcopy. */
				size_t plo = node->dr_lo & ~7u;
				size_t phi = min_t(size_t, ALIGN((size_t)node->dr_hi, 8), sz);

				if (mdev_guest_mem_rw(m, node->guest_pa + plo, false,
						      (u8 *)node->gcopy + plo, phi - plo, false)) {
					node->gcopy_seen = false;
					return -EIO;
				}
				pt_partial_reads++;
				pt_partial_bytes += phi - plo;
				if (READ_ONCE(pt_partial) == 2u &&
				    !mdev_pt_vram_read(m, node->guest_pa, dst_u64, sz) &&
				    memcmp(dst_u64, node->gcopy, sz) != 0) {
					size_t d = 0;

					while (d < sz && ((u8 *)dst_u64)[d] == ((u8 *)node->gcopy)[d])
						d++;
					pt_partial_mismatch++;
					pr_warn_ratelimited("vgpu_rs[vm%u]: PT PARTIAL MISMATCH gpa=0x%llx L%u range [%zu,%zu) sz %zu first diff at %zu\n",
							    m->vm_id, node->guest_pa, node->level, plo, phi, sz, d);
					memcpy(node->gcopy, dst_u64, sz);
				}
			} else {
				if (!node->gcopy_seen)
					pt_full_new++;
				else if (!node->gcopy_valid)
					pt_full_invalid++;
				else
					pt_full_dirty++;
				/* dst_u64 is overwritten below: use it to keep the old contents */
				memcpy(dst_u64, node->gcopy, sz);
				if (mdev_pt_vram_read(m, node->guest_pa, node->gcopy, sz)) {
					node->gcopy_seen = false;
					return -EIO;
				}
				if (node->gcopy_seen && node->gcopy_valid)
					mdev_pt_note_full_read(node, dst_u64, count_u64,
							       ktime_get_ns() - rd_t0);
			}
			node->gcopy_seen = true;
			pt_stat_add(PT_ST_VRAM_NS, ktime_get_ns() - rd_t0);
			pt_stat_add(PT_ST_VRAM_PAGES, 1);
			if (m->pt_walk_full)
				pt_stat_add(PT_ST_VRAM_FULL_PAGES, 1);
			node->gcopy_valid = true;
			node->dirty = false;
			node->dr_part = false;
		} else {
			pt_stat_add(PT_ST_CACHED_PAGES, 1);
		}
		memcpy(dst_u64, node->gcopy, sz);
		rc = 0;
	} else {
		if (m->vas_rec_root)
			m->vas_rec_ok = false;
		rc = mdev_guest_mem_rw(m, node->guest_pa, false, dst_u64, sz, false);
	}
	if (mdev_pt_watched(node))
		pr_info("vgpu_rs[vm%u]: WPT read gpa=0x%llx L%u rc=%d n=%zu\n",
			m->vm_id, node->guest_pa, node->level, rc, count_u64);
	if (rc == 0 && !node->guest_sys &&
	    mdev_apply_ce_pre_overlays_locked(m, node->guest_pa, dst_u64, count_u64, &cov_lo, &cov_hi)) {
		if (READ_ONCE(pt_overlay_part) && READ_ONCE(pt_partial) && node->gcopy &&
		    node->gcopy_valid && !node->dirty && cov_lo < cov_hi) {
			/* gcopy still holds what VRAM held; only the copy's bytes will differ. */
			node->dirty = true;
			node->dr_part = true;
			node->dr_lo = (u16)(cov_lo - node->guest_pa);
			node->dr_hi = (u16)(cov_hi - node->guest_pa);
			pt_ov_part++;
		} else {
			node->dirty = true; node->dr_part = false;
			node->gcopy_valid = false;
			pt_ov_full++;
		}
		node->hash_valid = false;
		m->walk_overlay = true;
	}
	return rc;
}

static uint64_t mdev_vas_read_host_cb(void *ctx, uint64_t hdl, size_t idx)
{
	struct vgpu_pt_node *node = (struct vgpu_pt_node *)(uintptr_t)hdl;
	(void)ctx;
	if (!node || !node->cpu || idx >= 512u)
		return 0ULL;
	return ((const u64 *)node->cpu)[idx];
}

static void mdev_vas_write_host_cb(void *ctx, uint64_t hdl, size_t idx, uint64_t val)
{
	struct vgpu_rs_mdev *m = (struct vgpu_rs_mdev *)ctx;
	struct vgpu_pt_node *node = (struct vgpu_pt_node *)(uintptr_t)hdl;
	u64 *htbl;

	if (!node || !node->cpu || idx >= 512u)
		return;
	htbl = (u64 *)node->cpu;
	if (htbl[idx] != val && mdev_pt_watched(node))
		pr_info_ratelimited("vgpu_rs[vm%u]: WPT write gpa=0x%llx L%u [%zu] %016llx -> %016llx\n",
				    m->vm_id, node->guest_pa, node->level, idx, htbl[idx], val);
	if (htbl[idx] != val) {
		if (READ_ONCE(vas_skip) == 2u) {
			if (node->vs_skip || node->vs_unreached)
				mdev_vas_skip_miss(m, VS_ST_MISSED_WALK, node, idx);
			else
				vs_add(VS_ST_OK, 1);
		}
		WRITE_ONCE(htbl[idx], val);
		m->pt_any_changed = true;
		if (READ_ONCE(vgpu_direct_lazy) == 2u && (val & 1ULL) && ((val >> 1) & 3ULL) == 0ULL &&
		    m->pt_page_map) {
			/* direct_lazy check: a new leaf into video memory; onto a table page? */
			u8 gl = node->level & 0x7fu;
			u64 sp = gl == 4u ? 1ULL : gl == 5u ? 16ULL : (gl == 0u && !(idx & 1u)) ? 512ULL : 0ULL;
			u64 hp = ((val >> 8) & 0x0fffffffffffULL) << 12;

			if (sp && hp >= m->slice.base && hp < m->slice.base + m->slice.size) {
				u64 first = (hp - m->slice.base) >> 12;
				u64 end = min_t(u64, first + sp, m->pt_page_map_bits);

				if (first < end && find_next_bit(m->pt_page_map, end, first) < end) {
					atomic64_inc(&vgpu_dlx[DLX_PTMAP_WR]);
					WRITE_ONCE(m->dl_ptmap_force, true);
				}
			}
		}
		WRITE_ONCE(m->pt_mirror_gen, m->pt_mirror_gen + 1ULL);
		if ((val & 1ULL) != 0ULL && ((val >> 1) & 3ULL) >= 2ULL) {
			u8 glvl = node->level & 0x7fu;
			u64 leaf_sz = 0ULL;

			if (glvl == 4u)
				leaf_sz = 0x1000ULL;
			else if (glvl == 5u)
				leaf_sz = 0x10000ULL;
			else if (glvl == 0u && (idx & 1u) == 0u)
				leaf_sz = 2ULL << 20;
			if (leaf_sz) {
				u64 hdma = mdev_is_v3(m)
					? (val & 0x000ffffffffff000ULL)
					: (((val >> 8) & 0x0fffffffffffULL) << 12);
				if (hdma < node->hdma_min)
					node->hdma_min = hdma;
				if (hdma + leaf_sz > node->hdma_max)
					node->hdma_max = hdma + leaf_sz;
			}
		}
	}
}

static void mdev_vas_finish_cb(void *ctx, uint64_t hdl, uint64_t parent_hdl,
			       uint32_t is_sys_node, uint32_t has_sys_desc,
			       uint32_t set_hash, uint64_t new_hash,
			       uint32_t hash_valid, uint32_t clear_child_dirty,
			       uint32_t barrier)
{
	struct vgpu_rs_mdev *m = (struct vgpu_rs_mdev *)ctx;
	struct vgpu_pt_node *node = (struct vgpu_pt_node *)(uintptr_t)hdl;
	struct vgpu_pt_node *parent_node = (struct vgpu_pt_node *)(uintptr_t)parent_hdl;

	if (barrier)
		wmb();
	if (!node)
		return;
	if (mdev_pt_watched(node))
		pr_info("vgpu_rs[vm%u]: WPT finish gpa=0x%llx L%u set_hash=%u hash_valid=%u clear_cd=%u has_sys=%u\n",
			m->vm_id, node->guest_pa, node->level, set_hash, hash_valid, clear_child_dirty, has_sys_desc);
	if (set_hash) {
		node->last_hash = new_hash;
		node->hash_valid = (hash_valid != 0u);
		if (!hash_valid && m && m->vas_rec_root)
			m->vas_rec_ok = false;
	}
	if (clear_child_dirty) {
		node->has_sys_desc = (has_sys_desc != 0u);
		node->child_dirty = false;
		node->cd_exact = false;
	}
	if (parent_node && (is_sys_node != 0u || has_sys_desc != 0u))
		parent_node->has_sys_desc = true;
}

static int32_t mdev_vas_pin_gpa_cb(void *ctx, uint64_t gpa, uint64_t *out_dma,
				   uint32_t *out_in_2m)
{
	struct vgpu_rs_mdev *m = (struct vgpu_rs_mdev *)ctx;
	u64 dma = 0;
	bool in_2m = false;
	u64 pin_t0 = ktime_get_ns();
	int rc = mdev_pin_gpa_ex(m, gpa, &dma, &in_2m, false);

	pt_stat_add(PT_ST_PINS, 1);
	pt_stat_add(PT_ST_PIN_NS, ktime_get_ns() - pin_t0);
	if (rc != 0) {
		pr_warn_ratelimited("vgpu_rs[vm%u]: VAS sys leaf pin FAILED gpa=0x%llx rc=%d\n",
				    m->vm_id, gpa, rc);
		/* Re-arm outer VAS walk so VRAM-only PT trees retry temporary SYS leaf
		 * pin failures on subsequent doorbells once backing appears (Astra PR12 R2 #3). */
		atomic_set(&m->pt_vram_dirty, 1);
		return rc;
	}
	*out_dma = dma;
	*out_in_2m = in_2m ? 1u : 0u;
	return 0;
}

static void mdev_vas_cond_resched_cb(void *ctx)
{
	(void)ctx;
	cond_resched();
}

static int mdev_run_vas_mirror_locked(struct vgpu_rs_mdev *m, u64 pdb_pa, bool pdb_sys,
				      const u64 g_pd3[4], struct vgpu_vas_mirror_result *out_res)
{
	struct vgpu_vas_mirror_ops ops = {
		.ctx = m,
		.pt_acquire = mdev_vas_acquire_cb,
		.pt_read_guest = mdev_vas_read_guest_cb,
		.pt_read_host = mdev_vas_read_host_cb,
		.pt_write_host = mdev_vas_write_host_cb,
		.pt_finish = mdev_vas_finish_cb,
		.pin_gpa = mdev_vas_pin_gpa_cb,
		.cond_resched = mdev_vas_cond_resched_cb,
	};
	u32 inst_cnt;
	u64 walk_t0;
	int rc;

	if (!m->vas_scratch)
		return -ENOMEM;
	if (!mdev_slice_lease_valid(m))
		return -ESTALE;
	if (unlikely(READ_ONCE(pt_inject_fail))) {
		pt_inject_fail--;
		return -ENOMEM;
	}
	walk_t0 = ktime_get_ns();
	m->cd_seq++;
	{
		const struct vgpu_pt_node *root =
			mdev_pt_find_locked(m, pdb_pa, pdb_sys, mdev_is_v3(m) ? 6u : 3u);

		if (!root || root->cd_exact)
			vs_add(VS_ST_WALK_DIRTY, 1);
		else
			vs_add((pdb_sys || root->has_sys_desc) ? VS_ST_WALK_SYS : VS_ST_WALK_CLEAN, 1);
	}
	inst_cnt = mdev_snapshot_inst_bases(m, m->inst_snap, ARRAY_SIZE(m->inst_snap));
	if (mdev_is_v3(m))
		rc = vgpu_vas_mirror_pd4_v3(&ops, m->slice.base, m->slice.size,
					    pdb_pa, pdb_sys ? 1u : 0u, g_pd3,
					    m->inst_snap, inst_cnt, m->vas_scratch, out_res);
	else
		rc = vgpu_vas_mirror_pd3_v1(&ops, m->slice.base, m->slice.size,
					    pdb_pa, pdb_sys ? 1u : 0u, g_pd3,
					    m->inst_snap, inst_cnt, m->vas_scratch, out_res);
	pt_stat_add(PT_ST_WALKS, 1);
	pt_stat_add(PT_ST_WALK_NS, ktime_get_ns() - walk_t0);
	return rc;
}

int mdev_flush_phys_mmu(struct vgpu_rs_dev *d)
{
	static u32 mmu_inv_log = 0;
	u32 v_ga = 0, tries;
	bool ok = false;

	if (!d)
		return -ENODEV;

	/* Serialize PF MMU invalidations across VMs and require completion (Astra #12).
	 * Register offsets & trigger word come from the validated PF chip descriptor. */
	mutex_lock(&d->mmu_inv_lock);
	vgpu_rs_phys_write32(d, d->chip.reg_mmu_inv_lo, 0u);
	vgpu_rs_phys_write32(d, d->chip.reg_mmu_inv_hi, 0u);
	vgpu_rs_phys_write32(d, d->chip.reg_mmu_inv_trigger, d->chip.mmu_inv_trigger_val);
	for (tries = 0; tries < 1000u; tries++) {
		v_ga = vgpu_rs_phys_read32(d, d->chip.reg_mmu_inv_trigger);
		if (!(v_ga & 0x80000000u)) {
			ok = true;
			break;
		}
		udelay(1);
	}
	mutex_unlock(&d->mmu_inv_lock);

	if (!ok) {
		pr_err_ratelimited("vgpu_rs: MMU_FLUSH TIMEOUT ga102(0xb830b0)=0x%08x\n", v_ga);
		return -ETIMEDOUT;
	}
	if (mmu_inv_log < 1u) {
		pr_info("vgpu_rs: MMU_FLUSH OK ga102(0xb830b0)=0x%08x (tries=%u)\n",
			v_ga, tries);
		mmu_inv_log++;
	}
	return 0;
}

/* In-place zero-copy verification of all reachable guest-SYSMEM page tables
 * under a previously clean 0FB GMMU v3 root node (PD4). Hashes the 16-byte
 * root and every visited PD3/PD2/PD1/PD0/PT_BIG/PT_SMALL directly via
 * kmap_local_page() against the exact 4-way hash stored by the last complete
 * Verus-verified Rust mirror. Any 1-bit change in ANY reachable table (or any
 * PT invalidation/dma_unmap bumping vas_fast_epoch) immediately falls through
 * to the full Rust mirror. */
static bool mdev_vas_root_fast_verify_locked(struct vgpu_rs_mdev *m,
					     struct vgpu_pt_node *root,
					     size_t root_bytes)
{
	size_t root_off;
	void *rva;
	bool root_same;
	u32 k;

	lockdep_assert_held(&m->pt_lock);
	if (!root || !root->vas_clean || root->vas_fast_epoch != m->vas_fast_epoch ||
	    !root->guest_sys || !root->meta_pin || !root->meta_pin->page)
		return false;
	root_off = (size_t)(root->guest_pa & 0xfffULL);
	if (root_off > PAGE_SIZE - root_bytes)
		return false;

	rva = kmap_local_page(root->meta_pin->page);
	root_same = (memcmp((const u8 *)rva + root_off, root->vas_root_raw, root_bytes) == 0);
	kunmap_local(rva);
	if (!root_same)
		return false;

	for (k = 0; k < root->vas_node_cnt; k++) {
		struct vgpu_pt_node *n = root->vas_nodes[k].node;
		u64 exp_h = root->vas_nodes[k].expected_hash;
		u8 glvl;
		size_t cnt_u64, pg_off;
		void *va;
		u64 h;

		if (!n || !n->guest_sys || !n->hash_valid ||
		    !n->meta_pin || !n->meta_pin->page)
			return false;
		glvl = n->level & 0x7fu;
		cnt_u64 = (glvl == 5u) ? 32u : 512u;
		pg_off = (size_t)(n->guest_pa & 0xfffULL);
		if ((pg_off & 7u) != 0u || pg_off > PAGE_SIZE - cnt_u64 * sizeof(u64))
			return false;

		va = kmap_local_page(n->meta_pin->page);
		h = mdev_vas_table_hash_u64s((const u64 *)((const u8 *)va + pg_off), cnt_u64);
		kunmap_local(va);

		/* Verify against BOTH this root's snapshot expected_hash (catches
		 * shared non-root PT swaps or snode_synth staleness caused by another
		 * PD4 root) AND n->last_hash (catches live host table divergence). */
		if (glvl == 5u) {
			if ((h & ~1ULL) != (exp_h & ~1ULL) ||
			    (h & ~1ULL) != (n->last_hash & ~1ULL))
				return false;
		} else {
			if (h != exp_h || h != n->last_hash)
				return false;
		}
	}
	return true;
}

/* Most syncs change one address space, yet every root was walked again (97% of
 * the walks in Superposition found nothing). A VRAM root with no recorded write to
 * itself or below is up to date, by the same rule the walk uses for PD2 and down. */
static unsigned int vas_root_skip;
module_param(vas_root_skip, uint, 0644);
MODULE_PARM_DESC(vas_root_skip, "Skip the walk of address spaces without recorded writes (needs vas_skip=1): 0=off (default), 1=on, 2=walk anyway and count what mode 1 would have missed");
static unsigned long vas_root_skipped, vas_root_check_ok, vas_root_missed;
module_param(vas_root_skipped, ulong, 0444);
module_param(vas_root_check_ok, ulong, 0444);
module_param(vas_root_missed, ulong, 0444);

/* An early-applied copy (ce_pre_overlays) marks the tables it covers, and their
 * parents, when it is attached and again when it is removed; a root whose walk used
 * one stays dirty. So a clean root cannot be affected by the ones still listed. */
static bool vas_root_skip_ov;
module_param(vas_root_skip_ov, bool, 0644);
MODULE_PARM_DESC(vas_root_skip_ov, "vas_root_skip also while early-applied copies are pending (default 0)");

static bool mdev_vas_root_clean_locked(struct vgpu_rs_mdev *m, const struct vgpu_pt_node *root)
{
	return root && root->root_ok && !root->dirty && !root->child_dirty && !root->cd_exact &&
	       !root->has_sys_desc && !m->pt_walk_full && READ_ONCE(vas_skip) == 1u &&
	       (READ_ONCE(vas_root_skip_ov) || list_empty(&m->ce_pre_overlays));
}

/* Unified PD3 root snapshot & mirror helper called under m->pt_lock by BOTH
 * mdev_sync_chan_vas() and mdev_mirror_pd3_root(). For guest SYS roots, this
 * acquires the read-only 4 KiB external VFIO metadata pin FIRST, reads the
 * 32-byte PD3 directly from that pinned struct page, and mirrors/publishes
 * under the SAME pt_lock so type1 can never swap the backing between read and
 * pin (Astra PR #4 Round-5 #2). */
static int mdev_snapshot_and_mirror_pd3_locked(struct vgpu_rs_mdev *m,
					       u64 pdb_pa, bool pdb_sys,
					       struct vgpu_vas_mirror_result *out_mres,
					       bool *out_fast_hit)
{
	u64 g_pd3[4] = { 0, 0, 0, 0 };
	size_t root_bytes = mdev_is_v3(m) ? 16u : sizeof(g_pd3);
	size_t root_u64s = mdev_is_v3(m) ? 2u : 4u;
	u32 root_skip = READ_ONCE(vas_root_skip);
	struct vgpu_pt_node *vroot;
	bool would_skip = false;
	u64 gen0;
	int mrc;

	lockdep_assert_held(&m->pt_lock);
	memset(out_mres, 0, sizeof(*out_mres));
	if (out_fast_hit)
		*out_fast_hit = false;

	if (pdb_sys) {
		struct vgpu_meta_pin_entry *root_me = NULL;
		struct vgpu_pt_node *root = NULL;
		size_t pg_off = (size_t)(pdb_pa & 0xfffULL);
		bool can_fast = mdev_is_zero_fb(m) && mdev_is_v3(m);
		int prc;

		if (pg_off > PAGE_SIZE - root_bytes)
			return -EINVAL;
		if (can_fast) {
			root = mdev_pt_find_locked(m, pdb_pa, true, 6u);
			if (mdev_vas_root_fast_verify_locked(m, root, root_bytes)) {
				out_mres->ok = 1u;
				out_mres->pd3_dma = (u64)root->dma;
				if (out_fast_hit)
					*out_fast_hit = true;
				return 0;
			}
		}
		prc = mdev_meta_pin_acquire(m, pdb_pa, &root_me);
		if (prc != 0)
			return prc;
		memcpy_from_page((char *)g_pd3, root_me->page, pg_off, root_bytes);
		if (can_fast) {
			root = mdev_pt_get_or_alloc(m, pdb_pa, true, 6u);
			m->vas_rec_seq++;
			m->vas_rec_root = root;
			m->vas_rec_ok = (root != NULL);
			if (root) {
				root->vas_clean = false;
				root->vas_node_cnt = 0;
			}
		}
		mrc = mdev_run_vas_mirror_locked(m, pdb_pa, true, g_pd3, out_mres);
		if (can_fast) {
			bool rec_ok = m->vas_rec_ok;
			m->vas_rec_root = NULL;
			m->vas_rec_ok = false;
			if (mrc == VGPU_OK && out_mres->ok && rec_ok && root &&
			    root->guest_sys && root->meta_pin && root->meta_pin->page) {
				u32 k;
				for (k = 0; k < root->vas_node_cnt; k++) {
					struct vgpu_pt_node *n = root->vas_nodes[k].node;
					if (!n || !n->hash_valid) {
						rec_ok = false;
						break;
					}
					root->vas_nodes[k].expected_hash = n->last_hash;
				}
				if (rec_ok) {
					memcpy(root->vas_root_raw, g_pd3, root_bytes);
					root->vas_fast_epoch = m->vas_fast_epoch;
					root->vas_clean = true;
				}
			}
		}
		/* Release temporary snapshot ref: on success root node holds refcnt>=1
		 * continuously; on failure before node creation refcnt drops to 0. */
		mdev_meta_pin_release(m, pdb_pa);
		if (mrc != VGPU_OK || !out_mres->ok) {
			mdev_invalidate_all_pt_nodes_locked(m);
			mdev_mark_pt_full_resync(m, BIT(VGPU_PT_FULL_ERROR));
			return -ENOMEM;
		}
		return 0;
	}

	vroot = mdev_pt_find_locked(m, pdb_pa, false, mdev_is_v3(m) ? 6u : 3u);
	if (root_skip && mdev_vas_root_clean_locked(m, vroot)) {
		if (root_skip == 1u && mdev_slice_lease_valid(m)) {
			vas_root_skipped++;
			out_mres->ok = 1u;
			out_mres->pd3_dma = (u64)vroot->dma;
			return 0;
		}
		would_skip = true;
	}
	gen0 = READ_ONCE(m->pt_mirror_gen);
	if (vroot) {
		vroot->root_ok = false;
		vroot->dirty = false; /* before the read; writes are recorded again after it */
	}
	m->walk_overlay = false;
	if (mdev_guest_mem_rw(m, pdb_pa, false, g_pd3, root_bytes, false)) {
		if (vroot)
			vroot->dirty = true;
		return -EIO;
	}
	/* Cover PD3/PD4 root entries with the host-RAM monotonic overlay (Astra R5 #8). */
	if (mdev_apply_ce_pre_overlays_locked(m, pdb_pa, g_pd3, root_u64s, NULL, NULL)) {
		m->walk_overlay = true;
		atomic_set(&m->pt_vram_dirty, 1);
	}
	mrc = mdev_run_vas_mirror_locked(m, pdb_pa, false, g_pd3, out_mres);
	if (mrc != VGPU_OK || !out_mres->ok) {
		mdev_invalidate_all_pt_nodes_locked(m);
		mdev_mark_pt_full_resync(m, BIT(VGPU_PT_FULL_ERROR));
		return -ENOMEM;
	}
	/* A root seen for the first time still has dirty set, so it is walked once more. */
	if (vroot) {
		vroot->root_ok = true;
		if (m->walk_overlay)
			vroot->dirty = true;
	}
	if (would_skip) {
		if (READ_ONCE(m->pt_mirror_gen) == gen0) {
			vas_root_check_ok++;
		} else {
			vas_root_missed++;
			pr_warn_ratelimited("vgpu_rs[vm%u]: VAS ROOT SKIP would have missed a change under root 0x%llx\n",
					    m->vm_id, pdb_pa);
		}
	}
	return 0;
}

/* Synchronize (invalidate == false) or clear/invalidate (invalidate == true)
 * NV_RAMIN_PAGE_DIR_BASE (+0x200) and NV_RAMIN_SC_PAGE_DIR_BASE(0..63) (+0x2a0..+0x69f)
 * in a discrete-FB channel's VRAM instance block. */
int mdev_ramin_vram_update_pdbs(struct vgpu_rs_mdev *m, u64 inst_base,
				const u32 new_pdb[2], bool invalidate)
{
	struct vgpu_rs_dev *d;
	u32 primary[2];

	if (!m || !m->parent || !inst_base)
		return -EINVAL;
	d = m->parent;
	if (invalidate) {
		primary[0] = 0u;
		primary[1] = 0u;
	} else {
		primary[0] = new_pdb[0];
		primary[1] = new_pdb[1];
	}

	if (mdev_fbheap_in_slice(d, &m->slice,
				 m->slice.base + inst_base + VGPU_RAMIN_PDB_OFF,
				 VGPU_RAMIN_PDB_SIZE)) {
		if (vgpu_rs_phys_vram_rw(d, m->slice.base + inst_base + VGPU_RAMIN_PDB_OFF,
					 primary, sizeof(primary), true) != 0)
			return -EIO;
	} else if (!invalidate) {
		return -EFAULT;
	}

	if (mdev_fbheap_in_slice(d, &m->slice,
				 m->slice.base + inst_base + VGPU_RAMIN_SC_PDB_OFF,
				 VGPU_RAMIN_SC_PDB_SIZE)) {
		u32 blk;

		for (blk = 0; blk < 16u; blk++) {
			u32 sc_chunk[16];
			u64 off = inst_base + VGPU_RAMIN_SC_PDB_OFF + (u64)blk * 64ULL;
			bool dirty = false;
			u32 j;

			if (vgpu_rs_phys_vram_rw(d, m->slice.base + off,
						 sc_chunk, sizeof(sc_chunk), false) != 0)
				return -EIO;
			for (j = 0; j < 4u; j++) {
				u32 idx = j * 4u;

				if (invalidate) {
					sc_chunk[idx] = VGPU_RAMIN_SC_PDB_INVALID;
					sc_chunk[idx + 1u] = 0u;
					dirty = true;
				} else if ((sc_chunk[idx] & 3u) != VGPU_RAMIN_SC_PDB_INVALID &&
					   (sc_chunk[idx] != new_pdb[0] ||
					    sc_chunk[idx + 1u] != new_pdb[1])) {
					sc_chunk[idx] = new_pdb[0];
					sc_chunk[idx + 1u] = new_pdb[1];
					dirty = true;
				}
			}
			if (dirty &&
			    vgpu_rs_phys_vram_rw(d, m->slice.base + off,
						 sc_chunk, sizeof(sc_chunk), true) != 0)
				return -EIO;
		}
	}
	return 0;
}

static int mdev_sync_chan_vas(struct vgpu_rs_mdev *m, struct vgpu_guest_chan *ch,
			      u64 pre_mirrored_pa, bool pre_mirrored_sys,
			      u64 pre_mirrored_pd3_dma, u64 pre_mirror_gen,
			      u64 *out_mirror_gen, bool *out_fast_hit,
			      bool *out_inst_updated)
{
	struct vgpu_rs_dev *d = m->parent;
	struct vgpu_vas_mirror_result mres;
	u32 pdb_lo, pdb_hi, target;
	u64 pdb_pa;
	bool pdb_sys;
	u32 new_pdb[2];
	u8 snap_pdb[8];
	unsigned long pflags;
	bool pdb_valid, pdb_unset;
	int snap_rc;

	if (out_inst_updated)
		*out_inst_updated = false;
	if (!ch || !ch->active || !ch->inst_base)
		return 0;

	spin_lock_irqsave(&m->pdb_lock, pflags);
	pdb_unset = ch->pdb_unset;
	pdb_valid = ch->guest_pdb_valid;
	memcpy(snap_pdb, ch->guest_pdb, sizeof(snap_pdb));
	spin_unlock_irqrestore(&m->pdb_lock, pflags);

	if (pdb_unset)
		return 0;

	if (!pdb_valid) {
		if (mdev_guest_mem_rw(m, ch->inst_base + 0x200u, ch->inst_is_sys,
				      snap_pdb, 8, false))
			return -EIO;
		pdb_lo = get_unaligned_le32(snap_pdb + 0);
		pdb_hi = get_unaligned_le32(snap_pdb + 4);
		if (!pdb_lo && !pdb_hi && ch->shadow && ch->shadow->hw_inst_cpu) {
			/* If GSP-RM itself wrote PDB into host-owned hw_inst during ALLOC,
			 * recover guest PDB by checking hw_inst+0x200 against priv_pd3_dma. */
			u32 hlo = get_unaligned_le32((const u8 *)ch->shadow->hw_inst_cpu + 0x200u);
			u32 hhi = get_unaligned_le32((const u8 *)ch->shadow->hw_inst_cpu + 0x204u);
			u64 hpa = ((u64)hhi << 32) | (u64)(hlo & ~0xfffu);
			u64 shadow_root = ch->shadow->is_v3 ? (u64)ch->shadow->priv_pd4_dma
							    : (u64)ch->shadow->priv_pd3_dma;
			if (hpa && hpa != shadow_root && hpa != ch->shadow->installed_root_dma) {
				u32 htgt = hlo & 3u;
				if (htgt == 0u && hpa >= m->slice.base &&
				    hpa < m->slice.base + m->slice.size) {
					u64 gpa = hpa - m->slice.base;
					pdb_lo = (u32)(gpa & ~0xfffULL) | (hlo & 0xfffu);
					pdb_hi = (u32)(gpa >> 32);
					put_unaligned_le32(pdb_lo, snap_pdb + 0);
					put_unaligned_le32(pdb_hi, snap_pdb + 4);
				} else if (htgt >= 2u) {
					u64 orig_pa = 0;
					bool orig_sys = false;
					u8 root_lvl = mdev_is_v3(m) ? 6u : 3u;
					if (mdev_pt_reverse_dma(m, hpa, root_lvl, &orig_pa, &orig_sys)) {
						pdb_lo = (u32)(orig_pa & ~0xfffULL) |
							 (orig_sys ? htgt : 0u) | (hlo & 0xffcu);
						pdb_hi = (u32)(orig_pa >> 32);
					} else {
						pdb_lo = hlo;
						pdb_hi = hhi;
					}
					put_unaligned_le32(pdb_lo, snap_pdb + 0);
					put_unaligned_le32(pdb_hi, snap_pdb + 4);
				}
			}
		}
		if (!pdb_lo && !pdb_hi && ch->hw_inst_cpu && ch->hw_inst_sz >= 0x208u) {
			/* On 0FB channels, GSP-RM writes the mirrored host DMA PDB into our
			 * host-owned hw_inst_cpu+0x200 during ALLOC/SET_PAGE_DIRECTORY.
			 * Reverse-map to the guest GPA before caching in ch->guest_pdb so
			 * VFIO dma_unmap and VAS deduplication always see the guest GPA! */
			u32 hlo = get_unaligned_le32((const u8 *)ch->hw_inst_cpu + 0x200u);
			u32 hhi = get_unaligned_le32((const u8 *)ch->hw_inst_cpu + 0x204u);
			u64 hpa = ((u64)hhi << 32) | (u64)(hlo & ~0xfffu);
			if (hpa && (hlo & 3u) >= 2u) {
				u64 orig_pa = 0;
				bool orig_sys = false;
				u8 root_lvl = mdev_is_v3(m) ? 6u : 3u;
				if (mdev_pt_reverse_dma(m, hpa, root_lvl, &orig_pa, &orig_sys)) {
					pdb_lo = (u32)(orig_pa & ~0xfffULL) |
						 (orig_sys ? (hlo & 3u) : 0u) | (hlo & 0xffcu);
					pdb_hi = (u32)(orig_pa >> 32);
				} else {
					pdb_lo = hlo;
					pdb_hi = hhi;
				}
				put_unaligned_le32(pdb_lo, snap_pdb + 0);
				put_unaligned_le32(pdb_hi, snap_pdb + 4);
			}
		}
		if (!pdb_lo && !pdb_hi)
			return 0;
		spin_lock_irqsave(&m->pdb_lock, pflags);
		if (!ch->guest_pdb_valid) {
			memcpy(ch->guest_pdb, snap_pdb, sizeof(snap_pdb));
			ch->guest_pdb_valid = true;
		} else {
			memcpy(snap_pdb, ch->guest_pdb, sizeof(snap_pdb));
		}
		spin_unlock_irqrestore(&m->pdb_lock, pflags);
	}
	pdb_lo = get_unaligned_le32(snap_pdb + 0);
	pdb_hi = get_unaligned_le32(snap_pdb + 4);
	target = pdb_lo & 3u;
	if (target == 1u)
		return -EINVAL;
	pdb_sys = (target >= 2u);
	pdb_pa = ((u64)pdb_hi << 32) | (u64)(pdb_lo & ~0xfffu);
	if (!pdb_pa)
		return 0;
	if (pdb_sys) {
		u64 orig_pa = 0;
		bool orig_sys = false;
		u8 root_lvl = mdev_is_v3(m) ? 6u : 3u;
		if (mdev_pt_reverse_dma(m, pdb_pa, root_lvl, &orig_pa, &orig_sys)) {
			pdb_pa = orig_pa;
			pdb_sys = orig_sys;
		}
	}

	mutex_lock(&m->pt_lock);
	{
		bool reused_mirror = false;
		if (pre_mirrored_pd3_dma != 0ULL &&
		    m->pt_mirror_gen == pre_mirror_gen &&
		    pdb_pa == pre_mirrored_pa &&
		    pdb_sys == pre_mirrored_sys) {
			u8 rlvl = mdev_is_v3(m) ? 6u : 3u;
			struct vgpu_pt_node *rn =
				mdev_pt_find_node_by_dma_locked(m, pre_mirrored_pd3_dma, rlvl);
			if (rn && rn->guest_pa == pdb_pa && rn->guest_sys == pdb_sys) {
				memset(&mres, 0, sizeof(mres));
				mres.ok = 1u;
				mres.pd3_dma = pre_mirrored_pd3_dma;
				reused_mirror = true;
			}
		}
		if (!reused_mirror) {
			snap_rc = mdev_snapshot_and_mirror_pd3_locked(m, pdb_pa, pdb_sys,
								      &mres, out_fast_hit);
			if (snap_rc != 0) {
				mutex_unlock(&m->pt_lock);
				return snap_rc;
			}
		} else if (out_fast_hit) {
			*out_fast_hit = true;
		}
		if (out_mirror_gen)
			*out_mirror_gen = m->pt_mirror_gen;
	}
	{
		u64 install_pd3_dma = mres.pd3_dma;
		bool need_install = !ch->mirror_installed ||
				    ch->mirror_pd3_dma != mres.pd3_dma;

		/* For shadowed physical-CE channels, splice the per-VAS shared host-only
		 * [PD4[0]->]PD3[0]->PD2[3]->PD1[511] -> m->shadow_pd0[slot] shadow hole
		 * so sibling channels in the same TSG share one identical hardware PDB
		 * while keeping disjoint 2 MiB shadow GPFIFO/PB/COMP VA slots! */
		if (ch->shadow) {
			u8 root_lvl = ch->shadow->is_v3 ? 6u : 3u;
			struct vgpu_pt_node *root_node =
				mdev_pt_find_node_by_dma_locked(m, mres.pd3_dma, root_lvl);
			if (root_node && m->shadow_pd0_cpu) {
				int s_rc = mdev_pt_sync_shared_shadow_root_locked(
						m, root_node, ch->shadow->is_v3, need_install);
				if (s_rc != 0) {
					mutex_unlock(&m->pt_lock);
					return s_rc;
				}
				install_pd3_dma = ch->shadow->is_v3
					? (u64)root_node->priv_pd4_dma
					: (u64)root_node->priv_pd3_dma;
				ch->shadow->installed_root_dma = install_pd3_dma;
				ch->shadow->last_h_pd4_dma = ch->shadow->is_v3 ? mres.pd3_dma : 0ULL;
				ch->shadow->last_h_pd3_dma = ch->shadow->is_v3 ? 0ULL : mres.pd3_dma;
				ch->shadow->last_pt_mirror_gen = m->pt_mirror_gen;
				ch->shadow->priv_vas_installed = true;
			} else {
				mutex_unlock(&m->pt_lock);
				return -EIO;
			}
			if (!ch->mirror_installed)
				need_install = true;
		}

		/* Compute new_pdb from local install_pd3_dma and publish ch->mirror_pd3_dma
		 * ONLY AFTER physical inst+0x200 write succeeds (Astra R4 #6). */
		new_pdb[0] = (u32)(install_pd3_dma & ~0xfffULL) | (pdb_lo & 0xff8u) | 0x6u; /* VOL=1 | SYS_COH */
		new_pdb[1] = (u32)(install_pd3_dma >> 32);
		if (ch->shadow && ch->shadow->hw_inst_cpu) {
			u32 cur_pdb[2];

			memcpy(cur_pdb, (const u8 *)ch->shadow->hw_inst_cpu + VGPU_RAMIN_PDB_OFF,
			       VGPU_RAMIN_PDB_SIZE);
			if (!need_install && (cur_pdb[0] != new_pdb[0] || cur_pdb[1] != new_pdb[1])) {
				pr_warn("vgpu_rs[vm%u]: SHADOW hw_inst+0x200 drifted ho=0x%x cur=%08x:%08x want=%08x:%08x -> restoring\n",
					m->vm_id, ch->ho, cur_pdb[1], cur_pdb[0], new_pdb[1], new_pdb[0]);
				need_install = true;
			}
			/* GSP-RM also populates NV_RAMIN_SC_PAGE_DIR_BASE(0..63) at hw_inst+0x2a0
			 * with the non-shadowed h_pd3 during channel alloc / SET_PAGE_DIRECTORY.
			 * Keep every valid subcontext PDB synchronized with priv_pd3 (new_pdb) so
			 * HOST PBDMA on Turing/Volta+ never walks h_pd3 (missing 0xff_e000_0000). */
			if (mdev_ramin_mem_sc_pdbs_dirty(ch->shadow->hw_inst_cpu, PAGE_SIZE, new_pdb))
				need_install = true;
			if (need_install) {
				mdev_ramin_mem_sync_pdbs(ch->shadow->hw_inst_cpu, PAGE_SIZE, new_pdb);
				ch->mirror_pd3_dma = mres.pd3_dma;
				spin_lock_irqsave(&m->pdb_lock, pflags);
				if (memcmp(ch->guest_pdb, snap_pdb, sizeof(snap_pdb)) == 0)
					ch->mirror_installed = true;
				else
					atomic_set(&m->pt_vram_dirty, 1);
				spin_unlock_irqrestore(&m->pdb_lock, pflags);
				m->pt_any_changed = true;
				if (out_inst_updated)
					*out_inst_updated = true;
			}
			mutex_unlock(&m->pt_lock);
			if (need_install)
				pr_info("vgpu_rs[vm%u]: mirrored SHADOW VAS ho=0x%x hw_inst=0x%llx g_pdb=0x%llx(%s) -> priv_pd3=0x%llx (vid=%u sys=%u)\n",
					m->vm_id, ch->ho, (u64)ch->shadow->hw_inst_dma, pdb_pa,
					pdb_sys ? "SYS" : "VID", install_pd3_dma,
					mres.vid_cnt, mres.sys_cnt);
			return 0;
		}
		if (ch->hw_inst_cpu && ch->hw_inst_sz >= VGPU_RAMIN_PDB_OFF + VGPU_RAMIN_PDB_SIZE) {
			u32 cur_pdb[2];

			memcpy(cur_pdb, (const u8 *)ch->hw_inst_cpu + VGPU_RAMIN_PDB_OFF,
			       VGPU_RAMIN_PDB_SIZE);
			if (!need_install && (cur_pdb[0] != new_pdb[0] || cur_pdb[1] != new_pdb[1])) {
				pr_warn("vgpu_rs[vm%u]: 0FB hw_inst+0x200 drifted ho=0x%x cur=%08x:%08x want=%08x:%08x -> restoring\n",
					m->vm_id, ch->ho, cur_pdb[1], cur_pdb[0], new_pdb[1], new_pdb[0]);
				need_install = true;
			}
			if (mdev_ramin_mem_sc_pdbs_dirty(ch->hw_inst_cpu, ch->hw_inst_sz, new_pdb))
				need_install = true;
			if (need_install) {
				mdev_ramin_mem_sync_pdbs(ch->hw_inst_cpu, ch->hw_inst_sz, new_pdb);
				ch->mirror_pd3_dma = mres.pd3_dma;
				spin_lock_irqsave(&m->pdb_lock, pflags);
				if (memcmp(ch->guest_pdb, snap_pdb, sizeof(snap_pdb)) == 0)
					ch->mirror_installed = true;
				else
					atomic_set(&m->pt_vram_dirty, 1);
				spin_unlock_irqrestore(&m->pdb_lock, pflags);
				m->pt_any_changed = true;
			}
			mutex_unlock(&m->pt_lock);
			if (need_install) {
				u32 sc_val0 = get_unaligned_le32((const u8 *)ch->hw_inst_cpu + 0x210u);
				pr_info("vgpu_rs[vm%u]: mirrored 0FB VAS ho=0x%x hw_inst=0x%llx cur=%08x:%08x new=%08x:%08x sc_val=0x%x g_pdb=0x%llx(%s) -> h_pd4=0x%llx (sys=%u)\n",
					m->vm_id, ch->ho, (u64)ch->hw_inst_dma,
					cur_pdb[1], cur_pdb[0], new_pdb[1], new_pdb[0], sc_val0,
					pdb_pa, pdb_sys ? "SYS" : "VID", install_pd3_dma,
					mres.sys_cnt);
			}
			return 0;
		}
		if (!ch->inst_is_sys &&
		    mdev_fbheap_in_slice(d, &m->slice,
					 m->slice.base + ch->inst_base + VGPU_RAMIN_PDB_OFF,
					 VGPU_RAMIN_PDB_SIZE)) {
			if (need_install) {
				int rrc = mdev_ramin_vram_update_pdbs(m, ch->inst_base,
								      new_pdb, false);
				if (rrc != 0) {
					mutex_unlock(&m->pt_lock);
					return rrc;
				}
				ch->mirror_pd3_dma = mres.pd3_dma;
				spin_lock_irqsave(&m->pdb_lock, pflags);
				if (memcmp(ch->guest_pdb, snap_pdb, sizeof(snap_pdb)) == 0)
					ch->mirror_installed = true;
				else
					atomic_set(&m->pt_vram_dirty, 1);
				spin_unlock_irqrestore(&m->pdb_lock, pflags);
				m->pt_any_changed = true;
				if (out_inst_updated)
					*out_inst_updated = true;
			}
			mutex_unlock(&m->pt_lock);
			if (need_install)
				pr_info("vgpu_rs[vm%u]: mirrored VAS ho=0x%x inst=0x%llx g_pdb=0x%llx(%s) -> h_pd3=0x%llx (vid=%u sys=%u)\n",
					m->vm_id, ch->ho, ch->inst_base, pdb_pa, pdb_sys ? "SYS" : "VID",
					install_pd3_dma, mres.vid_cnt, mres.sys_cnt);
			return 0;
		}
		mutex_unlock(&m->pt_lock);
	}
	return 0;
}

int mdev_mirror_pd3_root(struct vgpu_rs_mdev *m, u64 gpa, bool pdb_sys,
				u64 *out_dma, u32 *vid_cnt, u32 *sys_cnt)
{
	struct vgpu_vas_mirror_result mres;
	int snap_rc;

	mutex_lock(&m->pt_lock);
	mdev_drain_dirty_pt_pages(m);
	snap_rc = mdev_snapshot_and_mirror_pd3_locked(m, gpa, pdb_sys, &mres, NULL);
	if (snap_rc != 0) {
		mutex_unlock(&m->pt_lock);
		return snap_rc;
	}
	if (out_dma)
		*out_dma = mres.pd3_dma;
	if (vid_cnt)
		*vid_cnt += mres.vid_cnt;
	if (sys_cnt)
		*sys_cnt += mres.sys_cnt;
	mutex_unlock(&m->pt_lock);
	return 0;
}

/* On Turing (TU10x), when a channel is allocated into an already-scheduled TSG
 * without DELAY_CHANNEL_SCHEDULING, GSP-RM immediately binds its instance block
 * and schedules it on HOST/CE while hw_inst still holds the non-shadowed h_pd3.
 * Updating hw_inst+0x200 / +0x2a0 in RAM + flushing MMU does not make HOST/CE
 * drop the cached instance-block bind; a synchronous TSG preempt (NVA06C_CTRL_CMD_PREEMPT)
 * forces HOST/CE to reload hw_inst (with priv_pd3) on the next doorbell while
 * leaving the TSG enabled and scheduled. */
static void mdev_tu102_preempt_tsg_locked(struct vgpu_rs_mdev *m, u32 hc, u32 hp)
{
	struct vgpu_rs_dev *d = m->parent;
	bool is_tsg = false;
	u32 ti, host_hc = 0u, host_cls = 0u;
	u8 req[32];
	u8 rsp[64];
	u32 rpc_res = 0u;
	size_t rsp_len = 0;
	int prc;

	lockdep_assert_held(&m->chan_lock);
	if (!d || d->chip.profile_id != VGPU_PROFILE_TU102_RTX2080TI || !hp)
		return;
	for (ti = 0; ti < ARRAY_SIZE(m->tsgs); ti++) {
		if (m->tsgs[ti].active && m->tsgs[ti].hc == hc &&
		    m->tsgs[ti].ho == hp) {
			is_tsg = true;
			break;
		}
	}
	if (!is_tsg)
		return;
	mutex_lock(&m->map_lock);
	if (m->hmap &&
	    vgpu_handlemap_lookup(m->hmap, m->vm_id, m->generation,
				  hc, &host_hc, &host_cls) != VGPU_OK)
		host_hc = 0u;
	mutex_unlock(&m->map_lock);
	if (!host_hc)
		return;

	memset(req, 0, sizeof(req));
	put_unaligned_le32(host_hc, req + 0);
	put_unaligned_le32(hp, req + 4);
	put_unaligned_le32(0xa06c0105u, req + 8); /* NVA06C_CTRL_CMD_PREEMPT */
	put_unaligned_le32(0u, req + 12);
	put_unaligned_le32(8u, req + 16);       /* sizeof(NVA06C_CTRL_PREEMPT_PARAMS) */
	put_unaligned_le32(0u, req + 20);
	req[24] = 1u;                           /* bWait = NV_TRUE */
	req[25] = 1u;                           /* bManualTimeout = NV_TRUE */
	put_unaligned_le32(500000u, req + 28);  /* timeoutUs = 500 ms */
	prc = vgpu_rs_host_raw_rpc(d, RPC_FN_GSP_RM_CONTROL, req, sizeof(req),
				   &rpc_res, rsp, sizeof(rsp), &rsp_len);
	if (prc != VGPU_OK || rpc_res != 0u ||
	    (rsp_len >= 16u && get_unaligned_le32(rsp + 12) != 0u)) {
		pr_warn("vgpu_rs[vm%u]: TU10x TSG preempt hp=0x%x failed prc=%d rpc_res=0x%x status=0x%x\n",
			m->vm_id, hp, prc, rpc_res,
			rsp_len >= 16u ? get_unaligned_le32(rsp + 12) : 0u);
	}
}

/* One pass. *held: finished copy batches claimed by earlier passes that failed; they keep
 * ce_reconcile_pending raised, so nothing is submitted in between. */
static int mdev_sync_all_vas_pass(struct vgpu_rs_mdev *m, u32 *held, bool last)
{
	u32 done_cnt = 0;
	u32 drain_claims = 0u;
	u32 i, j;
	u32 preempt_cnt = 0u;
	bool fence_pending = false, chan_busy = false, only_alias;
	int dirty;
	bool any_changed = false;
	int ret = 0;

	mutex_lock(&m->chan_lock);
	if (m->fence_q && vgpu_fence_queue_has_pending(m->fence_q)) {
		if (vgpu_fence_queue_take_overflow(m->fence_q, 1u))
			mdev_mark_pt_full_resync(m, BIT(VGPU_PT_FULL_FENCE));
		(void)mdev_retire_completed_fences_locked(m);
		fence_pending = true;
	}
	/* Fast path: when all page tables live in VID_MEM (!has_sys_pt), every active
	 * non-phys-CE channel with a valid PDB is already mirrored, and no VRAM PT write,
	 * CE DMA, or RM RPC occurred since the last sync, skip redundant PRAMIN reads
	 * and MMU flushes (<100 ns).
	 * vas_skip=2 also looks at the channels when only bloom aliases stand in the
	 * way, as mode 1 would have skipped this sync. */
	dirty = atomic_read(&m->pt_vram_dirty);
	only_alias = dirty == VGPU_PT_DIRTY_ALIAS && !fence_pending &&
		     !m->mmu_flush_pending && !m->has_sys_pt;
	if (!fence_pending && !m->mmu_flush_pending && !m->has_sys_pt &&
	    (dirty == 0 || only_alias)) {
		for (i = 0; i < m->chan_hi_water; i++) {
			const struct vgpu_guest_chan *ch = &m->chans[i];
			if (ch->active && (ch->ce_dirty_state != 0u ||
			    (ch->submit.lifecycle == VGPU_CHAN_LC_PREPARING &&
			     ch->inst_protected && ch->mirror_installed) ||
			    (ch->submit.lifecycle == VGPU_CHAN_LC_ACTIVE &&
			     m->ce_reconcile_pending == 0u &&
			     ch->submit.mirror_epoch < m->mirror_epoch) ||
			    (ch->inst_base && !ch->mirror_installed &&
			     (ch->guest_pdb_valid || ch->is_phys_ce || ch->hw_inst_cpu != NULL)))) {
				chan_busy = true;
				break;
			}
		}
		if (!chan_busy && dirty == 0 && *held == 0u) {
			atomic64_inc(&m->prof_vas_fast);
			vs_add(VS_ST_FAST, 1);
			mutex_unlock(&m->chan_lock);
			return 0;
		}
		if (chan_busy)
			only_alias = false;
	}
	vs_add(VS_ST_WHY_FENCE, fence_pending);
	vs_add(VS_ST_WHY_FLUSH, m->mmu_flush_pending);
	vs_add(VS_ST_WHY_WRITE, dirty == VGPU_PT_DIRTY_WRITE);
	vs_add(VS_ST_WHY_ALIAS, dirty == VGPU_PT_DIRTY_ALIAS);
	vs_add(VS_ST_WHY_BAR1, dirty == VGPU_PT_DIRTY_BAR1);
	vs_add(VS_ST_WHY_SYS, m->has_sys_pt);
	vs_add(VS_ST_WHY_CHAN, chan_busy);
	vs_add(VS_ST_ONLY_ALIAS, only_alias);
	vs_add(VS_ST_ONLY_BAR1, dirty == VGPU_PT_DIRTY_BAR1 && !fence_pending &&
				!m->mmu_flush_pending && !m->has_sys_pt);
	/* Clear dirty bit BEFORE walking so any concurrent VRAM write re-arms it. */
	{
	u64 vas_t0 = ktime_get_ns();
	bool ce_still_pending, was_full;
	u64 phase_t;
	atomic_xchg(&m->pt_vram_dirty, 0);
	ce_still_pending = mdev_drain_inflight_ce_pt(m, &drain_claims);
	phase_t = ktime_get_ns();
	pt_stat_add(PT_ST_CE_WAIT_NS, phase_t - vas_t0);
	if (ce_still_pending)
		atomic_set(&m->pt_vram_dirty, 1);
	m->pt_any_changed = false;
	mutex_lock(&m->pt_lock);
	pt_stat_add(PT_ST_PT_LOCK_NS, ktime_get_ns() - phase_t);
	mdev_drain_dirty_pt_pages(m);
	was_full = m->pt_walk_full;
	mutex_unlock(&m->pt_lock);
	pt_stat_add(PT_ST_MARK_NS, ktime_get_ns() - phase_t);

	for (i = 0; i < m->chan_hi_water; i++) {
		struct vgpu_guest_chan *ch = &m->chans[i];
		int seen_idx = -1;
		u64 pre_pa = 0ULL, pre_dma = 0ULL, pre_mirror_gen = 0ULL, done_mirror_gen = 0ULL;
		bool pre_sys = false;
		int rc;

		if (!ch->active)
			continue;
		if (ch->guest_pdb_valid && ch->mirror_installed) {
			unsigned long pflags;
			u8 snap_pdb[8];
			bool snap_ok;
			u32 lo, hi;
			u64 pa;
			bool is_sys;

			spin_lock_irqsave(&m->pdb_lock, pflags);
			snap_ok = ch->guest_pdb_valid && ch->mirror_installed;
			if (snap_ok)
				memcpy(snap_pdb, ch->guest_pdb, sizeof(snap_pdb));
			spin_unlock_irqrestore(&m->pdb_lock, pflags);
			if (snap_ok) {
				lo = get_unaligned_le32(snap_pdb + 0);
				hi = get_unaligned_le32(snap_pdb + 4);
				pa = ((u64)hi << 32) | (u64)(lo & ~0xfffu);
				is_sys = ((lo & 3u) >= 2u);
				for (j = 0; j < done_cnt; j++) {
					if (m->vas_sync_done.pa[j] == pa &&
					    m->vas_sync_done.is_sys[j] == is_sys) {
						seen_idx = (int)j;
						break;
					}
				}
				if (seen_idx >= 0) {
					if (!ch->shadow)
						continue;
					/* Sibling shadowed CE channels sharing the same VAS only need
					 * one full mirror + shared shadow root sync per mdev_sync_all_vas()
					 * pass; verify pt_mirror_gen, root DMA, and hw_inst+0x200 before skipping. */
					if (m->vas_sync_done.shadow_synced[seen_idx] &&
					    ch->shadow->priv_vas_installed &&
					    ch->shadow->hw_inst_cpu &&
					    m->vas_sync_done.mirror_gen[seen_idx] == READ_ONCE(m->pt_mirror_gen) &&
					    ch->mirror_pd3_dma == m->vas_sync_done.dma[seen_idx] &&
					    ch->shadow->installed_root_dma == m->vas_sync_done.priv_dma[seen_idx]) {
						u32 want0 = (u32)(ch->shadow->installed_root_dma & ~0xfffULL) |
							    (lo & 0xff8u) | 0x6u;
						u32 want1 = (u32)(ch->shadow->installed_root_dma >> 32);
						u32 cur0 = get_unaligned_le32((const u8 *)ch->shadow->hw_inst_cpu + 0x200u);
						u32 cur1 = get_unaligned_le32((const u8 *)ch->shadow->hw_inst_cpu + 0x204u);
						if (cur0 == want0 && cur1 == want1)
							continue;
					}
					if (m->vas_sync_done.dma[seen_idx] != 0ULL) {
						pre_pa = pa;
						pre_sys = is_sys;
						pre_dma = m->vas_sync_done.dma[seen_idx];
						pre_mirror_gen = m->vas_sync_done.mirror_gen[seen_idx];
					}
				}
			}
		}
		{
			bool inst_updated = false;
			rc = mdev_sync_chan_vas(m, ch, pre_pa, pre_sys, pre_dma,
						pre_mirror_gen, &done_mirror_gen, NULL,
						&inst_updated);
			if (rc == 0 && inst_updated && ch->hp &&
			    m->parent && m->parent->chip.profile_id == VGPU_PROFILE_TU102_RTX2080TI) {
				bool dup = false;
				u32 pk;
				for (pk = 0; pk < preempt_cnt; pk++) {
					if (m->tu102_preempt_hc[pk] == ch->hc &&
					    m->tu102_preempt_hp[pk] == ch->hp) {
						dup = true;
						break;
					}
				}
				if (!dup && preempt_cnt < ARRAY_SIZE(m->tu102_preempt_hp)) {
					m->tu102_preempt_hc[preempt_cnt] = ch->hc;
					m->tu102_preempt_hp[preempt_cnt] = ch->hp;
					preempt_cnt++;
				}
			}
		}
		if (rc != 0) {
			ret = rc;
		} else {
			unsigned long pflags;
			u8 snap_pdb[8];
			bool snap_ok;

			spin_lock_irqsave(&m->pdb_lock, pflags);
			snap_ok = ch->guest_pdb_valid && ch->mirror_installed;
			if (snap_ok)
				memcpy(snap_pdb, ch->guest_pdb, sizeof(snap_pdb));
			spin_unlock_irqrestore(&m->pdb_lock, pflags);
			if (snap_ok) {
				u32 lo = get_unaligned_le32(snap_pdb + 0);
				u32 hi = get_unaligned_le32(snap_pdb + 4);
				u64 pa = ((u64)hi << 32) | (u64)(lo & ~0xfffu);
				bool is_sys = ((lo & 3u) >= 2u);
				if (seen_idx < 0) {
					for (j = 0; j < done_cnt; j++) {
						if (m->vas_sync_done.pa[j] == pa &&
						    m->vas_sync_done.is_sys[j] == is_sys) {
							seen_idx = (int)j;
							break;
						}
					}
				}
				if (seen_idx >= 0) {
					m->vas_sync_done.dma[seen_idx] = ch->mirror_pd3_dma;
					if (ch->shadow) {
						m->vas_sync_done.shadow_synced[seen_idx] = true;
						m->vas_sync_done.priv_dma[seen_idx] = ch->shadow->installed_root_dma;
						m->vas_sync_done.mirror_gen[seen_idx] = ch->shadow->last_pt_mirror_gen;
					} else if (m->vas_sync_done.mirror_gen[seen_idx] != done_mirror_gen) {
						m->vas_sync_done.shadow_synced[seen_idx] = false;
						m->vas_sync_done.mirror_gen[seen_idx] = done_mirror_gen;
					}
				} else if (done_cnt < ARRAY_SIZE(m->vas_sync_done.pa)) {
					m->vas_sync_done.pa[done_cnt] = pa;
					m->vas_sync_done.dma[done_cnt] = ch->mirror_pd3_dma;
					m->vas_sync_done.priv_dma[done_cnt] = ch->shadow ? ch->shadow->installed_root_dma : 0ULL;
					m->vas_sync_done.mirror_gen[done_cnt] = ch->shadow
						? ch->shadow->last_pt_mirror_gen
						: done_mirror_gen;
					m->vas_sync_done.is_sys[done_cnt] = is_sys;
					m->vas_sync_done.shadow_synced[done_cnt] = (ch->shadow != NULL);
					done_cnt++;
				}
			}
		}
	}
	for (i = 0; i < ARRAY_SIZE(m->set_pd3); i++) {
		if (m->set_pd3[i].active) {
			u32 vc = 0, sc = 0;
			bool seen = false;
			int mrc;
			for (j = 0; j < done_cnt; j++) {
				if (m->vas_sync_done.pa[j] == m->set_pd3[i].gpa &&
				    m->vas_sync_done.is_sys[j] == m->set_pd3[i].is_sys) {
					seen = true;
					break;
				}
			}
			if (seen)
				continue;
			if (done_cnt < ARRAY_SIZE(m->vas_sync_done.pa)) {
				m->vas_sync_done.pa[done_cnt] = m->set_pd3[i].gpa;
				m->vas_sync_done.is_sys[done_cnt] = m->set_pd3[i].is_sys;
				m->vas_sync_done.shadow_synced[done_cnt] = false;
				done_cnt++;
			}
			mrc = mdev_mirror_pd3_root(m, m->set_pd3[i].gpa, m->set_pd3[i].is_sys,
						   &m->set_pd3[i].mirror_dma, &vc, &sc);
			if (mrc != 0)
				ret = mrc;
		}
	}
	any_changed = m->pt_any_changed;
	if (any_changed && only_alias && READ_ONCE(vas_skip) == 2u)
		mdev_vas_skip_miss(m, VS_ST_MISSED_FAST, NULL, 0);
	if (any_changed)
		m->mmu_flush_pending = true;
	/* pt_exact relies on the TLB matching the mirror, so flush changes made by
	 * paths that do not record their own flush. */
	if (READ_ONCE(pt_exact) && mdev_pt_hw_gen(m) != m->pt_flushed_gen)
		m->mmu_flush_pending = true;
	/* If any VAS mirror failed (e.g. synthetic PT allocation failure after
	 * clearing a node's dirty flag), force a full resync and re-arm
	 * pt_vram_dirty so a subsequent doorbell cannot take the clean fast path. */
	if (ret != 0)
		mdev_mark_pt_full_resync(m, BIT(VGPU_PT_FULL_ERROR));
	atomic64_inc(&m->prof_vas_slow);
	{
		u64 sync_ns = ktime_get_ns() - vas_t0;

		atomic64_add(sync_ns, &m->prof_vas_slow_ns);
		pt_stat_add(was_full ? PT_ST_SYNC_FULL : PT_ST_SYNC_INCR, 1);
		pt_stat_add(was_full ? PT_ST_SYNC_FULL_NS : PT_ST_SYNC_INCR_NS, sync_ns);
		pt_stat_max(PT_ST_SYNC_MAX_NS, sync_ns);
	}
	}
	/* Flush physical GA102 MMU TLB BEFORE releasing chan_lock so no concurrent
	 * vCPU/doorbell can take the fast-path skip and ring a GPU channel before
	 * the TLB invalidation for these mirrored PDE/PTE writes has completed.
	 * Preserve `mmu_flush_pending` across failed flushes so a byte-identical
	 * retry cannot skip invalidation (Astra Review Finding #6). */
	if (m->mmu_flush_pending) {
		u64 hw_gen = mdev_pt_hw_gen(m);
		u64 mf_t0 = ktime_get_ns();
		int rc = mdev_flush_phys_mmu(m->parent);
		u64 mf_ns = ktime_get_ns() - mf_t0;

		atomic64_inc(&m->prof_mmu_ops);
		atomic64_add(mf_ns, &m->prof_mmu_ns);
		pt_stat_add(PT_ST_FLUSHES, 1);
		pt_stat_add(PT_ST_FLUSH_NS, mf_ns);
		if (rc) {
			atomic_set(&m->pt_vram_dirty, 1);
			ret = rc;
		} else {
			m->mmu_flush_pending = false;
			m->mirror_epoch++;
			m->pt_flushed_gen = hw_gen;
		}
	}
	if (ret == 0 && preempt_cnt > 0u) {
		u32 pk;
		for (pk = 0; pk < preempt_cnt; pk++)
			mdev_tu102_preempt_tsg_locked(m, m->tu102_preempt_hc[pk],
						      m->tu102_preempt_hp[pk]);
	}
	drain_claims += *held;
	*held = 0u;
	if (drain_claims > 0u && ret != 0 && !last && !m->teardown_quarantined) {
		*held = drain_claims;
	} else if (drain_claims > 0u) {
		if (ret == 0 &&
		    vgpu_fault_consume(m->vm_id, m->generation, VGPU_FAULT_RECONCILE_FAIL))
			ret = -EIO;
		if (ret != 0) {
			if (m->rel_fsm)
				(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
			m->teardown_quarantined = true;
			m->mmu_flush_pending = true;
			vgpu_fault_note_reconcile_quarantined();
		}
		if (m->ce_reconcile_pending >= drain_claims)
			m->ce_reconcile_pending -= drain_claims;
		else
			m->ce_reconcile_pending = 0u;
		if (m->ce_reconcile_pending == 0u)
			wake_up_all(&m->reconcile_wq);
	}
	/* Publish Preparing channels to Active only after inst_base protection,
	 * mirror install, MMU flush, and any pending post-CE overlay-detach
	 * reconciliation have all succeeded (Verus submission contract & Astra R8 #8). */
	if (ret == 0 && !m->mmu_flush_pending && m->ce_reconcile_pending == 0u) {
		for (i = 0; i < ARRAY_SIZE(m->chans); i++) {
			struct vgpu_guest_chan *ch = &m->chans[i];
			if (!ch->active)
				continue;
			if (ch->submit.lifecycle == VGPU_CHAN_LC_PREPARING &&
			    ch->inst_protected && ch->mirror_installed)
				(void)vgpu_chan_submit_publish_active(&ch->submit, 1u, 1u, 1u);
			if (ch->submit.lifecycle == VGPU_CHAN_LC_ACTIVE)
				(void)vgpu_chan_submit_note_flushed(&ch->submit, m->mirror_epoch);
		}
	}
	mutex_unlock(&m->chan_lock);
	return ret;
}

#define VGPU_SYNC_TRIES 3u
int mdev_sync_all_vas(struct vgpu_rs_mdev *m)
{
	u32 held = 0u, i;
	int rc;

	/* A failed pass marks everything to be read again. Tables change under us, so look
	 * afresh before the caller drops a doorbell or cuts the VM off for good. */
	for (i = 1u;; i++) {
		rc = mdev_sync_all_vas_pass(m, &held, i == VGPU_SYNC_TRIES);
		if (rc == 0 || i == VGPU_SYNC_TRIES ||
		    (held == 0u && READ_ONCE(m->teardown_quarantined))) {
			if (rc == 0 && i > 1u)
				pt_sync_retry_ok++;
			return rc;
		}
		pt_sync_retries++;
		pr_warn_ratelimited("vgpu_rs[vm%u]: VAS sync failed rc=%d, try %u of %u\n",
				    m->vm_id, rc, i, VGPU_SYNC_TRIES);
		usleep_range(500, 1000);
	}
}

/* Targeted per-doorbell VAS sync for 0FB GMMU v3 (GB10 / GB20B): when the VM
 * is in steady state (no pending VRAM PT dirty, full resync, MMU flush, CE
 * reconcile, or pending fence retirement) and the rung channel is ACTIVE with
 * an up-to-date mirror_epoch, verify/sync ONLY the rung channel's own VAS
 * instead of walking every unrelated RM/UVM/process VAS in the VM. Falls back
 * unconditionally to full mdev_sync_all_vas() on any non-steady condition. */
int mdev_sync_vas_for_doorbell(struct vgpu_rs_mdev *m, u32 host_tok)
{
	struct vgpu_guest_chan *ch = NULL;
	u64 vas_t0, done_gen = 0ULL;
	u8 snap_pdb[8];
	bool fast_hit = false;
	u32 i;
	int ret;

	if (!mdev_is_zero_fb(m) || !mdev_is_v3(m))
		return mdev_sync_all_vas(m);

	mutex_lock(&m->chan_lock);
	if ((m->fence_q && vgpu_fence_queue_has_pending(m->fence_q)) ||
	    m->mmu_flush_pending ||
	    atomic_read(&m->pt_vram_dirty) != 0 ||
	    m->ce_reconcile_pending != 0u ||
	    READ_ONCE(m->pt_full_resync)) {
		mutex_unlock(&m->chan_lock);
		return mdev_sync_all_vas(m);
	}

	for (i = 0; i < m->chan_hi_water; i++) {
		struct vgpu_guest_chan *c = &m->chans[i];
		if (c->active && c->token_bound && c->work_token == host_tok) {
			ch = c;
			break;
		}
	}
	if (!ch || !ch->inst_base || !ch->guest_pdb_valid || !ch->mirror_installed ||
	    ch->ce_dirty_state != 0u ||
	    ch->submit.lifecycle != VGPU_CHAN_LC_ACTIVE ||
	    ch->submit.mirror_epoch != m->mirror_epoch) {
		mutex_unlock(&m->chan_lock);
		return mdev_sync_all_vas(m);
	}

	{
		unsigned long pflags;
		spin_lock_irqsave(&m->pdb_lock, pflags);
		memcpy(snap_pdb, ch->guest_pdb, sizeof(snap_pdb));
		spin_unlock_irqrestore(&m->pdb_lock, pflags);
	}

	vas_t0 = ktime_get_ns();
	m->pt_any_changed = false;
	ret = mdev_sync_chan_vas(m, ch, 0ULL, false, 0ULL, 0ULL, &done_gen, &fast_hit, NULL);
	if (m->pt_any_changed)
		m->mmu_flush_pending = true;
	if (ret != 0)
		mdev_mark_pt_full_resync(m, BIT(VGPU_PT_FULL_ERROR));

	if (fast_hit && !m->mmu_flush_pending && ret == 0) {
		atomic64_inc(&m->prof_vas_fast);
	} else {
		atomic64_inc(&m->prof_vas_slow);
		atomic64_add(ktime_get_ns() - vas_t0, &m->prof_vas_slow_ns);
	}

	if (m->mmu_flush_pending) {
		u64 mf_t0 = ktime_get_ns();
		int rc = mdev_flush_phys_mmu(m->parent);
		atomic64_inc(&m->prof_mmu_ops);
		atomic64_add(ktime_get_ns() - mf_t0, &m->prof_mmu_ns);
		if (rc) {
			atomic_set(&m->pt_vram_dirty, 1);
			ret = rc;
		} else {
			m->mmu_flush_pending = false;
			m->mirror_epoch++;
			/* Advance mirror_epoch for all ACTIVE channels sharing this VAS. */
			for (i = 0; i < m->chan_hi_water; i++) {
				struct vgpu_guest_chan *c = &m->chans[i];
				unsigned long pflags;
				bool same_vas = false;

				if (!c->active || c->submit.lifecycle != VGPU_CHAN_LC_ACTIVE)
					continue;
				spin_lock_irqsave(&m->pdb_lock, pflags);
				same_vas = c->guest_pdb_valid && c->mirror_installed &&
					   memcmp(c->guest_pdb, snap_pdb, sizeof(snap_pdb)) == 0;
				spin_unlock_irqrestore(&m->pdb_lock, pflags);
				if (same_vas)
					(void)vgpu_chan_submit_note_flushed(&c->submit,
									    m->mirror_epoch);
			}
		}
	}

	mutex_unlock(&m->chan_lock);
	return ret;
}

/* Walk a channel's own GMMU v2 VAS (from NV_RAMIN_PAGE_DIR_BASE at inst+0x200).
 * Snapshots guest_pdb + pdb_epoch under pdb_lock, publishes pd3_cache ONLY under
 * pdb_lock when (pdb_epoch, va_tlb_gen) still match, and validates ONE common
 * va_tlb_gen across the entire root-to-leaf walk (Astra R7/R8 #3). */
int mdev_chan_gmmu_walk(struct vgpu_rs_mdev *m, struct vgpu_guest_chan *ch,
			       u64 va, u64 *out_pa, bool *out_sys)
{
	u64 va_limit = mdev_is_v3(m) ? (1ULL << 57) : (1ULL << 49);
	u32 attempt;

	if (!ch || !ch->inst_base)
		return -ENOENT;
	if (va >= va_limit)
		return -EINVAL;

	for (attempt = 0; attempt < 4u; attempt++) {
		u32 pdb[2] = { 0, 0 };
		u64 inst_base, pdb_pa, pd3e = 0;
		bool inst_is_sys, guest_pdb_valid, pdb_sys, pdb_unset;
		bool pd3_cached = false;
		u32 target, idx, gen, snap_pdb_epoch;
		unsigned long pflags;
		bool gen_changed = false;
		int wrc;

		/* Sample one common generation BEFORE reading PDB/PD3/lower levels (Astra R7/R8 #3). */
		gen = (u32)atomic_read(&m->va_tlb_gen);
		idx = mdev_is_v3(m) ? (u32)((va >> 56) & 1ULL) : (u32)((va >> 47) & 3ULL);
		spin_lock_irqsave(&m->pdb_lock, pflags);
		inst_base = ch->inst_base;
		inst_is_sys = ch->inst_is_sys;
		guest_pdb_valid = ch->guest_pdb_valid;
		pdb_unset = ch->pdb_unset;
		snap_pdb_epoch = ch->pdb_epoch;
		if (guest_pdb_valid) {
			pdb[0] = get_unaligned_le32(ch->guest_pdb + 0);
			pdb[1] = get_unaligned_le32(ch->guest_pdb + 4);
		}
		if (ch->pd3_cache_gen == gen && ch->pd3_cache_pdb_epoch == snap_pdb_epoch &&
		    ch->pd3_cache[idx]) {
			pd3e = ch->pd3_cache[idx];
			pd3_cached = true;
		}
		spin_unlock_irqrestore(&m->pdb_lock, pflags);

		if (!inst_base || pdb_unset)
			return -ENOENT;
		if (!guest_pdb_valid) {
			int rrc = mdev_guest_mem_rw(m, inst_base + 0x200u, inst_is_sys, pdb, 8, false);
			if (rrc)
				return (rrc < 0 && rrc != -ENOENT) ? rrc : -EIO;
		}
		target = pdb[0] & 3u;
		if (target == 1u) {
			if ((u32)atomic_read(&m->va_tlb_gen) != gen)
				continue;
			return -ENOENT;
		}
		pdb_sys = (target >= 2u);
		pdb_pa = ((u64)pdb[1] << 32) | (u64)(pdb[0] & ~0xfffu);
		if (!pdb_pa) {
			if ((u32)atomic_read(&m->va_tlb_gen) != gen)
				continue;
			return -ENOENT;
		}
		if (pdb_sys) {
			u64 orig_pa = 0;
			bool orig_sys = false;
			u8 root_lvl = mdev_is_v3(m) ? 6u : 3u;
			if (mdev_pt_reverse_dma(m, pdb_pa, root_lvl, &orig_pa, &orig_sys)) {
				pdb_pa = orig_pa;
				pdb_sys = orig_sys;
			}
		}

		if (pdb_sys || !pd3_cached) {
			u64 g_pd3[4] = { 0, 0, 0, 0 };
			size_t root_bytes = mdev_is_v3(m) ? 16u : sizeof(g_pd3);
			u32 root_idx = mdev_is_v3(m) ? (u32)((va >> 56) & 1ULL) : idx;
			int rrc;
			if (!pdb_sys) {
				set_bit((unsigned long)((pdb_pa >> 12) & 0xffffULL), m->pt_page_bloom);
				smp_mb();
			}
			rrc = mdev_guest_mem_rw(m, pdb_pa, pdb_sys, g_pd3, root_bytes, false);
			if (rrc)
				return (rrc < 0 && rrc != -ENOENT) ? rrc : -EIO;
			if (!pdb_sys) {
				bool root_same;
				spin_lock_irqsave(&m->pdb_lock, pflags);
				root_same = (ch->pdb_epoch == snap_pdb_epoch &&
					     (u32)atomic_read(&m->va_tlb_gen) == gen);
				if (root_same) {
					memcpy(ch->pd3_cache, g_pd3, sizeof(g_pd3));
					ch->pd3_cache_gen = gen;
					ch->pd3_cache_pdb_epoch = snap_pdb_epoch;
				}
				spin_unlock_irqrestore(&m->pdb_lock, pflags);
				if (!root_same)
					continue;
			}
			pd3e = g_pd3[root_idx];
		}

		if (!pd3e) {
			if ((u32)atomic_read(&m->va_tlb_gen) != gen)
				continue;
			pr_info_ratelimited("vgpu_rs[vm%u]:   chan_gmmu inst=0x%llx pdb_lo=0x%08x pdb_hi=0x%08x pd3e=0 va=0x%llx\n",
					    m->vm_id, inst_base, pdb[0], pdb[1], va);
			return -ENOENT;
		}

		wrc = mdev_gmmu_v2_walk_once(m, pd3e,
					     mdev_is_v3(m) ? (va & ((1ULL << 56) - 1ULL))
							   : (va & ((1ULL << 47) - 1ULL)),
					     false, gen, out_pa, out_sys, &gen_changed);
		if (gen_changed)
			continue;
		/* Verify authoritative PDB epoch did not change during the lower walk (Astra R8 #3). */
		{
			bool epoch_same;
			spin_lock_irqsave(&m->pdb_lock, pflags);
			epoch_same = (ch->pdb_epoch == snap_pdb_epoch);
			spin_unlock_irqrestore(&m->pdb_lock, pflags);
			if (!epoch_same)
				continue;
		}
		return wrc;
	}
	return -EAGAIN;
}

static bool pt_path_entry;
module_param(pt_path_entry, bool, 0644);
MODULE_PARM_DESC(pt_path_entry, "For an address that did not resolve, re-read only its own entry in each directory (needs pt_range_carry, default 0: whole directories)");

/* The VRAM entries a walk read, so the path can be marked entry by entry. */
struct vgpu_walk_reads {
	struct vgpu_rs_mdev *m;
	u32 cnt;
	struct { u64 pa; u32 len; } rd[VGPU_MAX_WALK_VID_PTS];
};

static int32_t mdev_read_guest_note_cb(void *ctx, uint64_t pa, uint32_t is_sys,
				       uint8_t *dst, size_t len)
{
	struct vgpu_walk_reads *w = ctx;

	if (!is_sys && w->cnt < ARRAY_SIZE(w->rd)) {
		w->rd[w->cnt].pa = pa;
		w->rd[w->cnt++].len = (u32)len;
	}
	return mdev_guest_mem_rw(w->m, pa, is_sys != 0u, dst, len, false);
}

/* Mark the exact 5-level guest GMMU page-table path (PD3->PD2->PD1->PD0->PT) for `va`
 * in `ch`'s VAS dirty via Verus-verified Rust vgpu_gmmu_walk_v1 (8-bit PD0 index). */
void mdev_mark_va_path_dirty(struct vgpu_rs_mdev *m, struct vgpu_guest_chan *ch, u64 va)
{
	u64 va_limit = mdev_is_v3(m) ? (1ULL << 57) : (1ULL << 49);
	u32 pdb[2] = { 0, 0 };
	u64 inst_base, pdb_pa;
	bool inst_is_sys, guest_pdb_valid, pdb_unset, pdb_sys;
	unsigned long pflags;
	u32 target, i, k;
	struct vgpu_walk_result wres;
	struct vgpu_walk_reads w = { .m = m };

	if (!ch || va >= va_limit)
		return;
	spin_lock_irqsave(&m->pdb_lock, pflags);
	inst_base = ch->inst_base;
	inst_is_sys = ch->inst_is_sys;
	guest_pdb_valid = ch->guest_pdb_valid;
	pdb_unset = ch->pdb_unset;
	if (guest_pdb_valid) {
		pdb[0] = get_unaligned_le32(ch->guest_pdb + 0);
		pdb[1] = get_unaligned_le32(ch->guest_pdb + 4);
	}
	spin_unlock_irqrestore(&m->pdb_lock, pflags);

	if (!inst_base || pdb_unset)
		return;
	if (!guest_pdb_valid) {
		if (mdev_guest_mem_rw(m, inst_base + 0x200u, inst_is_sys, pdb, 8, false))
			return;
	}
	target = pdb[0] & 3u;
	if (target == 1u)
		return;
	pdb_sys = (target >= 2u);
	pdb_pa = ((u64)pdb[1] << 32) | (u64)(pdb[0] & ~0xfffu);
	if (!pdb_pa)
		return;
	if (pdb_sys) {
		u64 orig_pa = 0;
		bool orig_sys = false;
		u8 root_lvl = mdev_is_v3(m) ? 6u : 3u;
		if (mdev_pt_reverse_dma(m, pdb_pa, root_lvl, &orig_pa, &orig_sys)) {
			pdb_pa = orig_pa;
			pdb_sys = orig_sys;
		}
	}
	memset(&wres, 0, sizeof(wres));
	if ((mdev_is_v3(m)
		? vgpu_gmmu_walk_v3(VGPU_WALK_ROOT_CHAN_PDB, pdb_pa, pdb_sys ? 1u : 0u,
				    va, 1u, &w, mdev_read_guest_note_cb, &wres)
		: vgpu_gmmu_walk_v1(VGPU_WALK_ROOT_CHAN_PDB, pdb_pa, pdb_sys ? 1u : 0u,
				    va, 1u, &w, mdev_read_guest_note_cb, &wres)) != VGPU_OK)
		return;
	for (i = 0; i < wres.vid_pt_cnt && i < VGPU_MAX_WALK_VID_PTS; i++) {
		u64 pg = wres.vid_pt_pages[i];
		u32 lo = 0x1000u, hi = 0u;

		/* The walk reads one entry per directory and never the last-level
		 * table, so that one has no range and is marked whole: `va` stands
		 * for all addresses of its 2 MiB. Writes to other entries of a
		 * directory are recorded by themselves. */
		for (k = 0; READ_ONCE(pt_path_entry) && k < w.cnt; k++) {
			u32 off = (u32)(w.rd[k].pa & 0xfffu);

			if ((w.rd[k].pa & ~0xfffULL) != pg)
				continue;
			lo = min(lo, off);
			hi = max(hi, off + w.rd[k].len);
		}
		mdev_mark_pt_page_dirty(m, lo < hi ? mdev_pg_with_range(pg, lo | (hi << 16)) : pg);
	}
}

/* -------------------------------------------------------------------------
 * Guest VRAM / Sysmem + GA102 GMMU v2 walker (for PRAMIN, BAR1, BAR2/BAR3)
 * ------------------------------------------------------------------------- */

/* bar1_mark (2026-12-22): a write to any page table of the VM used to ask for a BAR1
 * sync. The sync only reads tables that are in bar1_pt_bloom (set before each read),
 * and those writes are marked by themselves. */
static uint bar1_mark;
module_param(bar1_mark, uint, 0644);
MODULE_PARM_DESC(bar1_mark, "BAR1 sync after a write to: 0=any page table (default), 1=a table the BAR1 mirror reads, 2=as 0, counting what 1 would have missed");
static unsigned long bar1_mark_dropped, bar1_mark_ok, bar1_mark_missed, bar1_syncs;
module_param(bar1_mark_dropped, ulong, 0444);
module_param(bar1_mark_ok, ulong, 0444);
module_param(bar1_mark_missed, ulong, 0444);
module_param(bar1_syncs, ulong, 0444);

int mdev_guest_mem_rw(struct vgpu_rs_mdev *m, u64 pa, bool is_sys,
			     void *buf, size_t len, bool write)
{
	struct vgpu_rs_dev *d = m->parent;

	if (is_sys) {
		size_t done = 0;

		if (atomic_read(&m->open_count) <= 0)
			return -ENODEV;
		/* Fast path: already-pinned guest SYSMEM access via kmap_local_page
		 * (covers 2 MiB runs, 0FB var_run RB-tree spans, 4 KiB pins, and
		 * read-only meta_pin PT pages) — avoids ~20 us vfio_dma_rw overhead. */
		while (done < len) {
			u64 cur = pa + done;
			u64 iova = cur & ~0xfffULL;
			size_t pg_off = (size_t)(cur & 0xfffULL);
			size_t chunk = min_t(size_t, len - done, PAGE_SIZE - pg_off);
			u64 base2m = iova & ~0x1fffffULL;
			u32 rbkt = (u32)(((base2m >> 21) ^ (base2m >> 29)) & 255ULL);
			u32 bkt = (u32)((iova >> 12) & 1023u);
			struct vgpu_run_entry *re;
			struct vgpu_pin_entry *pe;
			struct page *hit_pg = NULL;

			mutex_lock(&m->pin_lock);
			hlist_for_each_entry(re, &m->run_ht[rbkt], hnode) {
				if (re->iova == base2m && re->npages == 512u) {
					hit_pg = re->pages[(iova - base2m) >> 12];
					break;
				}
			}
			if (!hit_pg && m->var_run_count > 0u) {
				re = mdev_run_rb_find_locked(m, iova);
				if (re && re->pages)
					hit_pg = re->pages[(iova - re->iova) >> 12];
			}
			if (!hit_pg) {
				hlist_for_each_entry(pe, &m->pin_ht[bkt], hnode) {
					if (pe->iova == iova) {
						hit_pg = pe->page;
						break;
					}
				}
			}
			if (!hit_pg && !write && m->meta_pin_count > 0u) {
				u32 mbkt = mdev_meta_pin_hash(iova);
				struct vgpu_meta_pin_entry *me;
				hlist_for_each_entry(me, &m->meta_pin_ht[mbkt], hnode) {
					if (me->iova == iova) {
						hit_pg = me->page;
						break;
					}
				}
			}
			if (hit_pg) {
				void *va = kmap_local_page(hit_pg);
				if (write)
					memcpy((u8 *)va + pg_off, (const u8 *)buf + done, chunk);
				else
					memcpy((u8 *)buf + done, (const u8 *)va + pg_off, chunk);
				kunmap_local(va);
				mutex_unlock(&m->pin_lock);
				done += chunk;
				continue;
			}
			mutex_unlock(&m->pin_lock);
			return vfio_dma_rw(&m->vdev, cur, (u8 *)buf + done, len - done, write);
		}
		return 0;
	}
	if (mdev_is_zero_fb(m))
		return -EINVAL;
	if (!vgpu_range_ok(pa, (u64)len, m->slice.size) ||
	    !mdev_fbheap_in_slice(d, &m->slice, m->slice.base + pa, len))
		return -ERANGE;
	/* Protect EVERY active channel's inst+0x200..0x207 PDB across arbitrary overlaps (Astra #6). */
	{
		unsigned long pflags;
		u32 ci;
		bool any_protected = false;

		if (write) {
			bool single_pg = (len <= 4096u &&
					  (((pa ^ (pa + len - 1ULL)) & ~0xfffULL) == 0ULL));
			spin_lock_irqsave(&m->pdb_lock, pflags);
			if (!single_pg ||
			    test_bit((unsigned long)((pa >> 12) & 0xfffULL), m->inst_pdb_bloom)) {
				for (ci = 0; ci < m->chan_hi_water; ci++) {
					struct vgpu_guest_chan *ch = &m->chans[ci];
					u64 pdb_start;
					if (!ch->active || ch->inst_is_sys || !ch->inst_base)
						continue;
					pdb_start = ch->inst_base + 0x200u;
					if (pa < pdb_start + 8ULL && pa + len > pdb_start) {
						u64 ov_lo = max(pa, pdb_start);
						u64 ov_hi = min(pa + len, pdb_start + 8ULL);
						u8 old_pdb[8];
						memcpy(old_pdb, ch->guest_pdb, sizeof(old_pdb));
						memcpy(ch->guest_pdb + (ov_lo - pdb_start),
						       (const u8 *)buf + (ov_lo - pa),
						       (size_t)(ov_hi - ov_lo));
						/* Never allow raw guest bytes into physical inst+0x200 for any active channel (Astra T3 #6). */
						any_protected = true;
						if (memcmp(old_pdb, ch->guest_pdb, sizeof(old_pdb)) != 0) {
							ch->mirror_installed = false;
							ch->pdb_epoch++;
							ch->pd3_cache_gen = 0;
							atomic_inc(&m->va_tlb_gen);
						}
						ch->guest_pdb_valid = true;
						ch->pdb_unset = false;
						atomic_set(&m->pt_vram_dirty, 1);
					}
					/* Never allow raw guest bytes into NV_RAMIN_SC_PAGE_DIR_BASE(0..63)
					 * at inst_base + 0x2a0..+0x69f via PRAMIN/BAR1 (Astra PR28 P0). */
					if (pa < ch->inst_base + VGPU_RAMIN_SC_PDB_END &&
					    pa + len > ch->inst_base + VGPU_RAMIN_SC_PDB_OFF) {
						any_protected = true;
					}
				}
			}
			spin_unlock_irqrestore(&m->pdb_lock, pflags);
			{
				int wr_err = 0;

				if (any_protected) {
					size_t off = 0;
					while (off < len) {
						u64 cur = pa + off;
						bool blocked = false;
						spin_lock_irqsave(&m->pdb_lock, pflags);
						for (ci = 0; ci < m->chan_hi_water; ci++) {
							const struct vgpu_guest_chan *ch = &m->chans[ci];
							u64 ps;
							if (!ch->active || ch->inst_is_sys || !ch->inst_base)
								continue;
							ps = ch->inst_base + VGPU_RAMIN_PDB_OFF;
							if ((cur >= ps && cur < ps + VGPU_RAMIN_PDB_SIZE) ||
							    (cur >= ch->inst_base + VGPU_RAMIN_SC_PDB_OFF &&
							     cur < ch->inst_base + VGPU_RAMIN_SC_PDB_END)) {
								blocked = true;
								break;
							}
						}
						spin_unlock_irqrestore(&m->pdb_lock, pflags);
						if (!blocked) {
							int vrc = vgpu_rs_phys_vram_rw(d, m->slice.base + cur,
										       (u8 *)buf + off, 1, true);
							if (vrc != 0) {
								wr_err = vrc;
								break;
							}
						}
						off++;
					}
				} else {
					wr_err = vgpu_rs_phys_vram_rw(d, m->slice.base + pa, buf, len, true);
				}
				/* Always conservatively mark dirty across the attempted write range
				 * EVEN on partial write error so any written prefix cannot escape
				 * mirror invalidation (Astra R4 #6). */
				wmb();
				{
					u64 pg = pa & ~0xfffULL;
					u64 last_pg = (pa + (len ? len - 1ULL : 0ULL)) & ~0xfffULL;
					while (pg <= last_pg) {
						unsigned long bit = (unsigned long)((pg >> 12) & 0xffffULL);
						if (test_bit(bit, m->pt_page_bloom)) {
							mdev_mark_pt_page_range_dirty(m, pg,
								(u32)(max(pa, pg) - pg),
								(u32)(min(pa + len, pg + 0x1000ULL) - pg));
							if (READ_ONCE(bar1_mark) == 1u)
								bar1_mark_dropped++;
							else
								__mdev_bar1_mark_page_dirty(m, pg, false);
						}
						if (test_bit(bit, m->bar_pt_bloom)) {
							atomic_inc(&m->bar_tlb_gen);
							mdev_bar1_mark_page_dirty(m, pg);
						}
						if (m->slice.size > 0x200000ULL && pg == m->slice.size - 0x200000ULL &&
						    pa < (m->slice.size - 0x200000ULL) + 8ULL) {
							/* Legacy guest write to bar1PdeBase[0..7] clears cached BAR1 root
							 * ONLY when bar1_pd3e was actually latched from bar1PdeBase (or
							 * not yet latched). On Turing, guest RM places kernel-CE USERD at
							 * slice.size - 2 MiB while BAR1 root lives elsewhere; never wipe
							 * an unrelated BAR1 root during concurrent BAR1 accesses. */
							unsigned long rflags;
							bool cleared = false;
							spin_lock_irqsave(&m->bar_root_lock, rflags);
							if (m->bar1_pd3e_from_base || m->bar1_pd3e == 0ULL) {
								m->bar1_pd3e = 0;
								m->bar1_pd3e_from_base = false;
								m->bar1_revoked = false;
								m->bar_root_epoch++;
								atomic_inc(&m->bar_tlb_gen);
								cleared = true;
							}
							spin_unlock_irqrestore(&m->bar_root_lock, rflags);
							if (cleared)
								mdev_bar1_mark_dirty(m);
						} else if (test_bit(bit, m->bar1_pt_bloom)) {
							mdev_bar1_mark_page_dirty(m, pg);
						}
						if (pg > last_pg - 0x1000ULL)
							break;
						pg += 0x1000ULL;
					}
				}
				if (wr_err)
					return wr_err;
			}
			return 0;
		} else {
			bool single_pg = (len <= 4096u &&
					  (((pa ^ (pa + len - 1ULL)) & ~0xfffULL) == 0ULL));
			int vrc = vgpu_rs_phys_vram_rw(d, m->slice.base + pa, buf, len, false);
			if (vrc != 0)
				return vrc;
			spin_lock_irqsave(&m->pdb_lock, pflags);
			if (!single_pg ||
			    test_bit((unsigned long)((pa >> 12) & 0xfffULL), m->inst_pdb_bloom)) {
				for (ci = 0; ci < m->chan_hi_water; ci++) {
					const struct vgpu_guest_chan *ch = &m->chans[ci];
					u64 pdb_start, sc_start;
					if (!ch->active || ch->inst_is_sys || !ch->inst_base)
						continue;
					pdb_start = ch->inst_base + 0x200u;
					if (ch->guest_pdb_valid &&
					    pa < pdb_start + 8ULL && pa + len > pdb_start) {
						u64 ov_lo = max(pa, pdb_start);
						u64 ov_hi = min(pa + len, pdb_start + 8ULL);
						memcpy((u8 *)buf + (ov_lo - pa),
						       ch->guest_pdb + (ov_lo - pdb_start),
						       (size_t)(ov_hi - ov_lo));
					}
					sc_start = ch->inst_base + VGPU_RAMIN_SC_PDB_OFF;
					if (pa < sc_start + VGPU_RAMIN_SC_PDB_SIZE && pa + len > sc_start) {
						u64 ov_lo = max(pa, sc_start);
						u64 ov_hi = min(pa + len, sc_start + VGPU_RAMIN_SC_PDB_SIZE);
						memset((u8 *)buf + (ov_lo - pa), 0,
						       (size_t)(ov_hi - ov_lo));
					}
				}
			}
			spin_unlock_irqrestore(&m->pdb_lock, pflags);
			return 0;
		}
	}
	return vgpu_rs_phys_vram_rw(d, m->slice.base + pa, buf, len, write);
}

struct vgpu_gmmu_walk_cb_ctx {
	struct vgpu_rs_mdev *m;
	unsigned long *bloom;
	int read_err; /* non-zero if any PT read failed with I/O error (Astra R4 #3) */
	bool use_gcopy; /* serve VRAM entries from the mirror's saved tables */
	bool used_gcopy;
	u8 rd; /* VRAM/SYS reads so far: PD2, PD1, PD0, then last-level tables */
};

/* walk_gcopy (2026-12-22): each PTE read costs ~1 us over PRAMIN and a doorbell
 * needs ~38. The mirror keeps a copy of every table it follows, and the GPU runs
 * on that mirror. Use the copy only while no table write is waiting to be synced
 * and the table is clean; a walk that finds nothing is repeated from VRAM. */
static uint walk_gcopy;
module_param(walk_gcopy, uint, 0644);
MODULE_PARM_DESC(walk_gcopy, "Channel address lookups read page-table entries from the saved tables: 0=off (default), 1=on, 2=read VRAM too and count differences");
static unsigned long walk_gcopy_hit, walk_gcopy_miss, walk_gcopy_diff, walk_gcopy_redo;
module_param(walk_gcopy_hit, ulong, 0444);
module_param(walk_gcopy_miss, ulong, 0444);
module_param(walk_gcopy_diff, ulong, 0444);
module_param(walk_gcopy_redo, ulong, 0444);
/* misses by read (PD2, PD1, PD0, last level, second last-level) and by reason
 * (pending write, pt_lock busy, table unknown, no copy, dirty, other) */
static unsigned long walk_gcopy_miss_rd[5], walk_gcopy_miss_why[6];
module_param_array(walk_gcopy_miss_rd, ulong, NULL, 0444);
module_param_array(walk_gcopy_miss_why, ulong, NULL, 0444);

static bool mdev_walk_read_gcopy(struct vgpu_rs_mdev *m, u8 rd, u64 pa, u8 *dst, size_t len)
{
	struct vgpu_pt_node *node;
	bool ok = false;

	if (atomic_read(&m->pt_vram_dirty) != 0) {
		walk_gcopy_miss_why[0]++;
		return false;
	}
	/* Some callers may hold pt_lock already; they just read VRAM. */
	if (!mutex_trylock(&m->pt_lock)) {
		walk_gcopy_miss_why[1]++;
		return false;
	}
	if (rd < 3u) {
		node = mdev_pt_find_locked(m, pa & ~0xfffULL, false, (u8)(2u - rd));
		/* directories on the path of the reserved range have their own key;
		 * gcopy holds the guest's bytes in both */
		if (!node)
			node = mdev_pt_find_locked(m, pa & ~0xfffULL, false, (u8)((2u - rd) | 0x80u));
	} else {
		node = mdev_pt_find_locked(m, pa & ~0xfffULL, false, 4u);
		if (!node)
			node = mdev_pt_find_locked(m, pa & ~0xffULL, false, 5u);
	}
	if (node && node->gcopy && node->gcopy_valid && !node->dirty && !node->alias_chk &&
	    node->exact_chk == VGPU_EXACT_CHK_NONE && list_empty(&m->ce_pre_overlays) &&
	    !m->pt_walk_full && atomic_read(&m->pt_vram_dirty) == 0) {
		size_t off = (size_t)(pa - node->guest_pa);
		size_t sz = node->level == 5u ? 256u : 0x1000u;

		if (off + len <= sz) {
			memcpy(dst, (const u8 *)node->gcopy + off, len);
			ok = true;
		}
	}
	if (!ok)
		walk_gcopy_miss_why[!node ? 2 : (!node->gcopy || !node->gcopy_valid) ? 3 : node->dirty ? 4 : 5]++;
	mutex_unlock(&m->pt_lock);
	return ok;
}

/* Register each VID PT page in the write-tracking bloom bitmap BEFORE reading
 * its bytes (with smp_mb) so a concurrent writer cannot miss the bit and leave
 * bar_tlb_gen/va_tlb_gen unchanged (Astra Review Finding #3). */
static int32_t mdev_gmmu_walk_read_cb(void *ctx, uint64_t pa, uint32_t is_sys,
				      uint8_t *dst, size_t len)
{
	struct vgpu_gmmu_walk_cb_ctx *wc = (struct vgpu_gmmu_walk_cb_ctx *)ctx;
	int rc;

	if (is_sys == 0u) {
		set_bit((unsigned long)((pa >> 12) & 0xffffULL), wc->bloom);
		if (wc->bloom == wc->m->bar_pt_bloom)
			mdev_bar_exact_set(wc->m, pa);
		smp_mb();
	}
	if (wc->use_gcopy) {
		u8 rd = wc->rd++;

		if (is_sys == 0u && len <= 16u) {
			u8 cp[16];

			if (mdev_walk_read_gcopy(wc->m, rd, pa, cp, len)) {
				walk_gcopy_hit++;
				if (READ_ONCE(walk_gcopy) != 2u) {
					memcpy(dst, cp, len);
					wc->used_gcopy = true;
					return 0;
				}
				rc = mdev_guest_mem_rw(wc->m, pa, false, dst, len, false);
				if (rc == 0 && memcmp(cp, dst, len) != 0) {
					walk_gcopy_diff++;
					pr_warn_ratelimited("vgpu_rs[vm%u]: WALK GCOPY DIFF read %u pa=0x%llx saved=0x%llx vram=0x%llx\n",
							    wc->m->vm_id, rd, pa,
							    get_unaligned_le64(cp), get_unaligned_le64(dst));
				}
				goto out;
			}
			walk_gcopy_miss++;
			walk_gcopy_miss_rd[min_t(u32, rd, 4u)]++;
		}
	}
	rc = mdev_guest_mem_rw(wc->m, pa, is_sys != 0u, dst, len, false);
out:
	if (rc != 0 && wc->read_err == 0)
		wc->read_err = (rc < 0 && rc != -ENOENT) ? rc : -EIO;
	return rc;
}

int mdev_gmmu_v2_walk_once_ex(struct vgpu_rs_mdev *m, u64 pd3e, u64 va,
			      bool is_bar, u32 gen, u64 *out_pa, bool *out_sys,
			      bool *out_gen_changed, bool *out_msg_kind)
{
	u64 va_pg = va & ~0xfffULL;
	atomic_t *gen_ptr = is_bar ? &m->bar_tlb_gen : &m->va_tlb_gen;
	unsigned long *bloom = is_bar ? m->bar_pt_bloom : m->pt_page_bloom;
	u32 tlb_idx = (u32)(((va_pg >> 12) ^ (va_pg >> 20) ^ (pd3e >> 12)) & 255ULL);
	unsigned long tflags;
	struct vgpu_walk_result wres;
	struct vgpu_gmmu_walk_cb_ctx wctx = { .m = m, .bloom = bloom, .read_err = 0 };

	*out_gen_changed = false;
	if (out_msg_kind)
		*out_msg_kind = false;
	/* Validate caller's common generation BEFORE returning any mapping-dependent
	 * hit or miss, including invalid/stale PD3E (Astra R8 #3). */
	spin_lock_irqsave(&m->va_tlb_lock, tflags);
	if ((u32)atomic_read(gen_ptr) != gen) {
		spin_unlock_irqrestore(&m->va_tlb_lock, tflags);
		*out_gen_changed = true;
		return -EAGAIN;
	}
	if (!pd3e || (pd3e & 1ULL) || (mdev_is_v3(m) ? (va >> 56) : (va >> 47))) {
		spin_unlock_irqrestore(&m->va_tlb_lock, tflags);
		return -ENOENT;
	}
	if (m->va_tlb[tlb_idx].is_bar == is_bar &&
	    m->va_tlb[tlb_idx].gen == gen &&
	    m->va_tlb[tlb_idx].pd3e == pd3e &&
	    m->va_tlb[tlb_idx].va_pg == va_pg) {
		*out_pa = m->va_tlb[tlb_idx].pa_pg + (va & 0xfffULL);
		*out_sys = m->va_tlb[tlb_idx].is_sys;
		if (out_msg_kind)
			*out_msg_kind = m->va_tlb[tlb_idx].is_msg_kind;
		spin_unlock_irqrestore(&m->va_tlb_lock, tflags);
		return 0;
	}
	spin_unlock_irqrestore(&m->va_tlb_lock, tflags);

	/* Slow walk delegated to Verus-verified Rust GMMU walker (5-level V2 or 6-level V3).
	 * Preserve table-read I/O errors so callers NEVER fall back to BAR2/direct
	 * addressing on an I/O failure (Astra R4 #3). */
	wctx.use_gcopy = READ_ONCE(walk_gcopy) != 0u && !is_bar && !mdev_is_v3(m);
again:
	memset(&wres, 0, sizeof(wres));
	wctx.read_err = 0;
	wctx.rd = 0u;
	wctx.used_gcopy = false;
	if ((mdev_is_v3(m)
		? vgpu_gmmu_walk_v3(VGPU_WALK_ROOT_SINGLE_PD4E, pd3e, 0u, va, 0u,
				    &wctx, mdev_gmmu_walk_read_cb, &wres)
		: vgpu_gmmu_walk_v1(VGPU_WALK_ROOT_SINGLE_PD3E, pd3e, 0u, va, 0u,
				    &wctx, mdev_gmmu_walk_read_cb, &wres)) != VGPU_OK)
		return wctx.read_err ? wctx.read_err : -EIO;
	if (wctx.read_err != 0)
		return wctx.read_err;
	if (!wres.found && wctx.used_gcopy) {
		walk_gcopy_redo++;
		wctx.use_gcopy = false;
		goto again;
	}
	if (!wres.found) {
		/* Unconditionally recheck caller's common generation BEFORE accepting -ENOENT
		 * (`WalkResult::empty()` leaves `all_pt_vid == false`, Astra R6/R7 #3). */
		bool gen_same;
		spin_lock_irqsave(&m->va_tlb_lock, tflags);
		gen_same = ((u32)atomic_read(gen_ptr) == gen);
		spin_unlock_irqrestore(&m->va_tlb_lock, tflags);
		if (!gen_same) {
			*out_gen_changed = true;
			return -EAGAIN;
		}
		return -ENOENT;
	}

	/* Unconditionally validate caller's common generation on EVERY successful walk
	 * (including mixed VID/SYS walks); keep `all_pt_vid` solely for TLB cache insertion
	 * (Astra R8 #3). */
	spin_lock_irqsave(&m->va_tlb_lock, tflags);
	if ((u32)atomic_read(gen_ptr) != gen) {
		spin_unlock_irqrestore(&m->va_tlb_lock, tflags);
		*out_gen_changed = true;
		return -EAGAIN;
	}
	if (wres.all_pt_vid) {
		m->va_tlb[tlb_idx].pd3e = pd3e;
		m->va_tlb[tlb_idx].va_pg = va_pg;
		m->va_tlb[tlb_idx].pa_pg = wres.pa_pg;
		m->va_tlb[tlb_idx].is_sys = (wres.is_sys != 0u);
		m->va_tlb[tlb_idx].is_msg_kind = (wres.is_msg_kind != 0u);
		m->va_tlb[tlb_idx].is_bar = is_bar;
		m->va_tlb[tlb_idx].gen = gen;
	}
	spin_unlock_irqrestore(&m->va_tlb_lock, tflags);
	*out_sys = (wres.is_sys != 0u);
	if (out_msg_kind)
		*out_msg_kind = (wres.is_msg_kind != 0u);
	*out_pa = wres.pa_pg + (va & 0xfffULL);
	return 0;
}

int mdev_gmmu_v2_walk_once(struct vgpu_rs_mdev *m, u64 pd3e, u64 va,
			   bool is_bar, u32 gen, u64 *out_pa, bool *out_sys,
			   bool *out_gen_changed)
{
	return mdev_gmmu_v2_walk_once_ex(m, pd3e, va, is_bar, gen, out_pa,
					 out_sys, out_gen_changed, NULL);
}

/* BAR1/BAR2 GMMU walk: atomically snapshots (bar_tlb_gen, BAR root PD3E,
 * bar_root_epoch) under bar_root_lock on every retry attempt (Astra R8/R9 #3). */
int mdev_bar_gmmu_walk(struct vgpu_rs_mdev *m, bool is_bar2, u64 va,
			      u64 *out_pa, bool *out_sys)
{
	u32 attempt;

	for (attempt = 0; attempt < 4u; attempt++) {
		unsigned long rflags;
		u32 gen, snap_epoch;
		u64 pd3e;
		bool gen_changed = false;
		bool epoch_same;
		int rc;

		spin_lock_irqsave(&m->bar_root_lock, rflags);
		gen = (u32)atomic_read(&m->bar_tlb_gen);
		snap_epoch = m->bar_root_epoch;
		pd3e = is_bar2 ? m->bar2_pd3e : m->bar1_pd3e;
		spin_unlock_irqrestore(&m->bar_root_lock, rflags);

		rc = mdev_gmmu_v2_walk_once(m, pd3e, va, true, gen,
					    out_pa, out_sys, &gen_changed);
		if (gen_changed)
			continue;
		spin_lock_irqsave(&m->bar_root_lock, rflags);
		epoch_same = (m->bar_root_epoch == snap_epoch);
		spin_unlock_irqrestore(&m->bar_root_lock, rflags);
		if (!epoch_same)
			continue;
		return rc;
	}
	return -EAGAIN;
}

/* Discover guest BAR1 PD3E (PD2 -> PD1 -> PD0 with 256 MiB BAR1 signature:
 * PD0[0].big = valid PT_BIG, PD0[127].small = valid PT_SMALL) when GSP-client
 * OpenRM sets up BAR1 without sending RPC_FN_UPDATE_BAR_PDE(type=0).
 * Slow reads run unlocked; candidate is installed under bar_root_lock ONLY IF
 * bar_root_epoch is unchanged and BAR1 is neither populated nor revoked (Astra R9 #3). */
u64 mdev_ensure_bar1_pd3e(struct vgpu_rs_mdev *m)
{
	unsigned long rflags;
	u64 pd3e, b2, cand = 0;
	u32 snap_epoch;
	bool revoked, from_base = false;
	u64 b2_pd2 = 0, b2_pd1 = 0, b2_pd0 = 0, b2_pt = 0;
	u64 e = 0, dual[2] = { 0, 0 }, pa = 0;
	u32 j;

	spin_lock_irqsave(&m->bar_root_lock, rflags);
	pd3e = m->bar1_pd3e;
	b2 = m->bar2_pd3e;
	revoked = m->bar1_revoked;
	snap_epoch = m->bar_root_epoch;
	spin_unlock_irqrestore(&m->bar_root_lock, rflags);

	if (pd3e || revoked)
		return pd3e;
	/* 1. Direct read from guest bar1PdeBase (slice.size - 2 MiB) reported in GET_GSP_STATIC_INFO! */
	if (m->slice.size > 0x200000ULL) {
		u64 b1_base = m->slice.size - 0x200000ULL;
		u64 tmp_cand = 0;
		u32 dtag = 0u;
		if (!mdev_guest_mem_rw(m, b1_base, false, &tmp_cand, 8, false)) {
			dtag = mdev_is_v3(m) ? vgpu_gmmu_decode_pde_v3(tmp_cand, 0u, &pa)
					     : vgpu_gmmu_decode_pde_v1(tmp_cand, 0u, &pa);
			if (dtag >= 2u) {
				cand = tmp_cand;
				from_base = true;
			}
		}
	}
	if (!cand && !mdev_is_v3(m) && b2 && vgpu_gmmu_decode_pde_v1(b2, 0u, &b2_pd2) == 2u &&
	    !mdev_guest_mem_rw(m, b2_pd2, false, &e, 8, false) &&
	    vgpu_gmmu_decode_pde_v1(e, 0u, &b2_pd1) == 2u &&
	    !mdev_guest_mem_rw(m, b2_pd1, false, &e, 8, false) &&
	    vgpu_gmmu_decode_pde_v1(e, 0u, &b2_pd0) == 2u &&
	    !mdev_guest_mem_rw(m, b2_pd0, false, dual, 16, false) &&
	    vgpu_gmmu_decode_pde_v1(dual[1], 0u, &b2_pt) == 2u) {
		for (j = 0; j < 256u; j++) {
			u64 pte = 0, cand_pd2, e1 = 0, pd1 = 0, e0 = 0, pd0 = 0, tmp = 0;
			u64 pd0_0[2] = { 0, 0 }, pd0_last[2] = { 0, 0 };
			u64 last_idx = 127ULL;
			if (mdev_guest_mem_rw(m, b2_pt + (u64)j * 8ULL, false, &pte, 8, false))
				continue;
			if (!(pte & 1ULL) || ((pte >> 1) & 3ULL) != 0ULL)
				continue;
			cand_pd2 = ((pte >> 8) & 0x01ffffffULL) << 12;
			if (cand_pd2 == b2_pd2)
				continue;
			if (mdev_guest_mem_rw(m, cand_pd2, false, &e1, 8, false) ||
			    vgpu_gmmu_decode_pde_v1(e1, 0u, &pd1) != 2u || pd1 == b2_pd1)
				continue;
			if (mdev_guest_mem_rw(m, pd1, false, &e0, 8, false) ||
			    vgpu_gmmu_decode_pde_v1(e0, 0u, &pd0) != 2u || !pd0 || pd0 == b2_pd0)
				continue;
			if (mdev_guest_mem_rw(m, pd0, false, pd0_0, 16, false))
				continue;
			if (mdev_guest_mem_rw(m, pd0 + last_idx * 16ULL, false, pd0_last, 16, false))
				continue;
			if (vgpu_gmmu_decode_pde_v1(pd0_0[0], 1u, &tmp) == 2u &&
			    vgpu_gmmu_decode_pde_v1(pd0_last[1], 0u, &tmp) == 2u) {
				cand = ((cand_pd2 >> 4) & 0x0000000fffffff00ULL) | 0x2ULL;
				break;
			}
		}
	}
	if (!cand)
		return 0;

	spin_lock_irqsave(&m->bar_root_lock, rflags);
	if (m->bar_root_epoch == snap_epoch && !m->bar1_revoked && m->bar1_pd3e == 0ULL) {
		m->bar1_pd3e = cand;
		m->bar1_pd3e_from_base = from_base;
		m->bar_root_epoch++;
		atomic_inc(&m->bar_tlb_gen);
		pd3e = cand;
		spin_unlock_irqrestore(&m->bar_root_lock, rflags);
		pr_info("vgpu_rs[vm%u]: latched BAR1 pd3e=0x%llx (epoch=%u)\n",
			m->vm_id, cand, snap_epoch + 1u);
		return pd3e;
	}
	pd3e = m->bar1_pd3e;
	spin_unlock_irqrestore(&m->bar_root_lock, rflags);
	return pd3e;
}

/* Phase C: Partitioned physical BAR1 hardware aperture (single Verus-proved layout source):
 * - Native PF ReBAR mode (4 GiB / 8 GiB): Multi-PD0 layout via PD1[1..12],
 *   providing up to 24 x 256 MiB full-BAR1 EPT slots in [512 MiB..6.5 GiB)
 *   while leaving GSP-RM's PD1[0] ([0..512 MiB)) 100% untouched.
 * - Legacy 256 MiB fallback: 3 x 64 MiB EPT slots inside GSP-RM PD0[32..127]. */
void vgpu_hw_bar1_fini(struct vgpu_rs_dev *d)
{
	if (!d)
		return;
	vgpu_b1w_fini(d);
	if (d->bar1_hw_ready) {
		if (d->bar1_rebar_mode && d->bar1_vram_pd1_pa && d->bar1_pd1_count) {
			u64 zeros[VGPU_MDEV_BAR1_REBAR_MAX_PD1];
			u32 cnt = min_t(u32, d->bar1_pd1_count, VGPU_MDEV_BAR1_REBAR_MAX_PD1);
			memset(zeros, 0, sizeof(zeros));
			(void)vgpu_rs_phys_vram_rw(d,
						   d->bar1_vram_pd1_pa +
						   (u64)VGPU_MDEV_BAR1_REBAR_PD1_BASE * 8ULL,
						   zeros, (size_t)cnt * 8u, true);
			(void)mdev_flush_phys_mmu(d);
			pr_info("vgpu_rs: cleared BAR1 PD1[1..%u] cleanly on unload\n", cnt);
		} else if (d->bar1_vram_pd0_pa) {
			u8 zeros[32u * 16u];
			u32 s;
			memset(zeros, 0, sizeof(zeros));
			for (s = VGPU_MDEV_BAR1_LEGACY_BASE_SLOT; s < 128u; s += 32u) {
				u32 n = min_t(u32, 32u, 128u - s);
				(void)vgpu_rs_phys_vram_rw(d, d->bar1_vram_pd0_pa + (u64)s * 16ULL,
							   zeros, (size_t)n * 16u, true);
			}
			(void)mdev_flush_phys_mmu(d);
		}
	}
	d->bar1_hw_ready = false;
	d->bar1_rebar_mode = false;
	d->bar1_vram_pd1_pa = 0;
	d->bar1_vram_pd0_pa = 0;
	d->bar1_pd1_count = 0;
	d->bar1_max_slots = 0;
	d->bar1_pd0_slots = 0;
	d->bar1_mmap_size = 0;
}

static bool vgpu_hw_bar1_selftest_slot(struct vgpu_rs_dev *d, u64 pd0_entry_pa,
				       u64 bar1_va_off, u64 test_vram_pa,
				       u64 test_vram_pt_pa, bool full_3level)
{
	void __iomem *test_map = NULL;
	bool is_v3 = dev_is_v3(d);
	u64 leaf2m = is_v3 ? (0x09ULL | (test_vram_pa & 0x000000fffffff000ULL))
			   : (((test_vram_pa >> 4) & 0x000fffffffffff00ULL) | 0x09ULL);
	u64 zero64 = 0ULL;
	u32 test_init = 0xc0ffee42u, got2m = 0, back2m = 0, got4k = 0, back4k = 0, zero32 = 0;

	/* 1. 2 MiB VID_MEM leaf */
	(void)vgpu_rs_phys_vram_rw(d, test_vram_pa, &test_init, 4, true);
	(void)vgpu_rs_phys_vram_rw(d, pd0_entry_pa, &leaf2m, 8, true);
	(void)vgpu_rs_phys_vram_rw(d, pd0_entry_pa + 8ULL, &zero64, 8, true);
	(void)mdev_flush_phys_mmu(d);

	test_map = ioremap_wc(d->bar1_phys_base + bar1_va_off, 4096);
	if (test_map) {
		got2m = readl(test_map);
		if (got2m == 0xc0ffee42u) {
			writel(0x12345678u, test_map);
			mb();
			(void)readl(test_map);
			rmb();
			(void)vgpu_rs_phys_vram_rw(d, test_vram_pa, &back2m, 4, false);
		}
		iounmap(test_map);
		test_map = NULL;
	}
	(void)vgpu_rs_phys_vram_rw(d, pd0_entry_pa, &zero64, 8, true);
	(void)mdev_flush_phys_mmu(d);

	if (got2m != 0xc0ffee42u || back2m != 0x12345678u) {
		(void)vgpu_rs_phys_vram_rw(d, test_vram_pa, &zero32, 4, true);
		return false;
	}
	if (!full_3level) {
		(void)vgpu_rs_phys_vram_rw(d, test_vram_pa, &zero32, 4, true);
		return true;
	}

	/* 2. 4 KiB VID_MEM PT_SMALL + 3. 64 KiB VID_MEM PT_BIG */
	{
		u64 pde_sml = is_v3 ? vgpu_gmmu_encode_vram_pde4k_v3(test_vram_pt_pa)
				    : (((test_vram_pt_pa >> 4) & 0x000fffffffffff00ULL) | 0x02ULL);
		u64 pde_big = is_v3 ? vgpu_gmmu_encode_vram_pde_big_v3(test_vram_pt_pa)
				    : (((test_vram_pt_pa >> 4) & 0x000ffffffffffff0ULL) | 0x02ULL);
		u64 pte0 = is_v3 ? (0x09ULL | (test_vram_pa & 0x000000fffffff000ULL))
				 : (((test_vram_pa >> 4) & 0x000fffffffffff00ULL) | 0x09ULL);
		u32 got64k = 0, back64k = 0;

		test_init = 0xfeedfaceu;
		(void)vgpu_rs_phys_vram_rw(d, test_vram_pa, &test_init, 4, true);
		(void)vgpu_rs_phys_vram_rw(d, test_vram_pt_pa, &pte0, 8, true);
		(void)vgpu_rs_phys_vram_rw(d, pd0_entry_pa, &zero64, 8, true);
		(void)vgpu_rs_phys_vram_rw(d, pd0_entry_pa + 8ULL, &pde_sml, 8, true);
		(void)mdev_flush_phys_mmu(d);

		test_map = ioremap_wc(d->bar1_phys_base + bar1_va_off, 4096);
		if (test_map) {
			got4k = readl(test_map);
			if (got4k == 0xfeedfaceu) {
				writel(0x87654321u, test_map);
				mb();
				(void)readl(test_map);
				rmb();
				(void)vgpu_rs_phys_vram_rw(d, test_vram_pa, &back4k, 4, false);
			}
			iounmap(test_map);
			test_map = NULL;
		}
		(void)vgpu_rs_phys_vram_rw(d, pd0_entry_pa + 8ULL, &zero64, 8, true);
		(void)mdev_flush_phys_mmu(d);

		test_init = 0xcafebabeu;
		(void)vgpu_rs_phys_vram_rw(d, test_vram_pa, &test_init, 4, true);
		(void)vgpu_rs_phys_vram_rw(d, pd0_entry_pa, &pde_big, 8, true);
		(void)mdev_flush_phys_mmu(d);
		test_map = ioremap_wc(d->bar1_phys_base + bar1_va_off, 4096);
		if (test_map) {
			got64k = readl(test_map);
			if (got64k == 0xcafebabeu) {
				writel(0x13572468u, test_map);
				mb();
				(void)readl(test_map);
				rmb();
				(void)vgpu_rs_phys_vram_rw(d, test_vram_pa, &back64k, 4, false);
			}
			iounmap(test_map);
		}
		(void)vgpu_rs_phys_vram_rw(d, pd0_entry_pa, &zero64, 8, true);
		(void)vgpu_rs_phys_vram_rw(d, test_vram_pt_pa, &zero64, 8, true);
		(void)mdev_flush_phys_mmu(d);
		(void)vgpu_rs_phys_vram_rw(d, test_vram_pa, &zero32, 4, true);

		if (got64k != 0xcafebabeu || back64k != 0x13572468u) {
			pr_warn("vgpu_rs: BAR1 64K PT_BIG self-test FAILED @ 0x%llx (got=0x%08x back=0x%08x)\n",
				bar1_va_off, got64k, back64k);
			return false;
		}
	}
	return got4k == 0xfeedfaceu && back4k == 0x87654321u;
}

void vgpu_hw_bar1_init(struct vgpu_rs_dev *d)
{
	u64 bar1_pde_pa = d->static_info.bar1_pde_base;
	u64 orig_pd3e = 0, orig_pd2e0 = 0, orig_pd1_pa = 0, orig_pd1e0 = 0, orig_pd0_pa = 0;
	struct vgpu_bar1_layout lay;

	d->bar1_hw_ready = false;
	d->bar1_rebar_mode = false;
	d->bar1_vram_pd1_pa = 0;
	d->bar1_vram_pd0_pa = 0;
	d->bar1_pd1_count = 0;
	d->bar1_max_slots = 0;
	d->bar1_pd0_slots = 0;
	d->bar1_mmap_size = 0;
	memset(&d->bar1_layout, 0, sizeof(d->bar1_layout));
	d->bar1_phys_base = pci_resource_start(d->pdev, 1);
	d->bar1_phys_len = pci_resource_len(d->pdev, 1);
	if (!d->bar1_phys_base || d->bar1_phys_len < (256ULL << 20) ||
	    !bar1_pde_pa || !d->bar1_vram_pt_pool ||
	    (d->bar1_vram_pt_pool & 0x1fffffULL) != 0ULL) {
		pr_info("vgpu_rs: physical BAR1 unavailable (%pa len=0x%llx pde=0x%llx pool=0x%llx) — using trapped BAR1\n",
			&d->bar1_phys_base, (u64)d->bar1_phys_len, bar1_pde_pa, d->bar1_vram_pt_pool);
		return;
	}

	/* Walk GSP-RM's live bar1_pde ([PD4 ->] PD3 -> PD2 -> PD1 -> PD0[0]). */
	if (dev_is_v3(d)) {
		u64 orig_pd4e = 0, p3 = 0, p2 = 0;
		(void)vgpu_rs_phys_vram_rw(d, bar1_pde_pa, &orig_pd4e, 8, false);
		if (vgpu_gmmu_decode_pde_v3(orig_pd4e, 0u, &p3) == 2u) {
			(void)vgpu_rs_phys_vram_rw(d, p3, &orig_pd3e, 8, false);
			if (vgpu_gmmu_decode_pde_v3(orig_pd3e, 0u, &p2) == 2u) {
				(void)vgpu_rs_phys_vram_rw(d, p2, &orig_pd2e0, 8, false);
				if (vgpu_gmmu_decode_pde_v3(orig_pd2e0, 0u, &orig_pd1_pa) == 2u) {
					(void)vgpu_rs_phys_vram_rw(d, orig_pd1_pa, &orig_pd1e0, 8, false);
					if (vgpu_gmmu_decode_pde_v3(orig_pd1e0, 0u, &orig_pd0_pa) != 2u)
						orig_pd0_pa = 0;
				}
			}
		}
	} else {
		(void)vgpu_rs_phys_vram_rw(d, bar1_pde_pa, &orig_pd3e, 8, false);
		if ((orig_pd3e & 7ULL) == 2ULL) {
			u64 p2 = ((orig_pd3e >> 8) & 0x01ffffffULL) << 12;
			(void)vgpu_rs_phys_vram_rw(d, p2, &orig_pd2e0, 8, false);
			if ((orig_pd2e0 & 7ULL) == 2ULL) {
				orig_pd1_pa = ((orig_pd2e0 >> 8) & 0x01ffffffULL) << 12;
				(void)vgpu_rs_phys_vram_rw(d, orig_pd1_pa, &orig_pd1e0, 8, false);
				if ((orig_pd1e0 & 7ULL) == 2ULL)
					orig_pd0_pa = ((orig_pd1e0 >> 8) & 0x01ffffffULL) << 12;
			}
		}
	}
	if (!orig_pd1_pa || !orig_pd0_pa) {
		pr_warn("vgpu_rs: BAR1 VRAM PD1/PD0 not found (orig_pd3=0x%llx) — using trapped BAR1\n",
			orig_pd3e);
		return;
	}

	/* Path A: Native PF ReBAR Multi-PD0 mode via Verus-proved vgpu_bar1_layout_v1. */
	if (vgpu_bar1_layout_v1(d->bar1_phys_len, d->bar1_vram_pt_pool_size,
				VGPU_BAR1_MODE_CAP_FULL, &lay) == VGPU_OK &&
	    lay.rebar_mode != 0u && lay.pd1_count > 0u && lay.max_slots > 0u) {
		u32 avail_pd1 = (u32)((d->bar1_phys_len - lay.gsp_reserved_bytes) >> 29);
		u32 check_pd1 = min_t(u32, avail_pd1, 15u);
		u32 pd1_cnt = min_t(u32, lay.pd1_count, VGPU_MDEV_BAR1_REBAR_MAX_PD1);
		u64 chk_pd1[15];
		u64 new_pd1[VGPU_MDEV_BAR1_REBAR_MAX_PD1];
		u64 pd0_pool_pa = d->bar1_vram_pt_pool + lay.pd0_pool_off;
		u64 test_vram_pa = d->bar1_vram_pt_pool + lay.scratch_off;
		u64 test_vram_pt_pa = test_vram_pa + 0x100000ULL;
		struct vgpu_bar1_slot first_slot, last_slot;
		bool pd1_clean = true;
		u32 k;

		memset(chk_pd1, 0, sizeof(chk_pd1));
		(void)vgpu_rs_phys_vram_rw(d, orig_pd1_pa + (u64)VGPU_MDEV_BAR1_REBAR_PD1_BASE * 8ULL,
					   chk_pd1, (size_t)check_pd1 * 8u, false);
		for (k = 0; k < check_pd1; k++) {
			if (chk_pd1[k] != 0ULL) {
				pr_warn("vgpu_rs: BAR1 PD1[%u] non-zero (0x%llx) — falling back from ReBAR Multi-PD0\n",
					VGPU_MDEV_BAR1_REBAR_PD1_BASE + k, chk_pd1[k]);
				pd1_clean = false;
				break;
			}
		}

		if (pd1_clean &&
		    vgpu_bar1_slot_v1(&lay, 0u, pd0_pool_pa, d->bar1_vram_pt_pool, &first_slot) == VGPU_OK &&
		    vgpu_bar1_slot_v1(&lay, lay.max_slots - 1u, pd0_pool_pa, d->bar1_vram_pt_pool, &last_slot) == VGPU_OK) {
			bool ok_first, ok_last;

			for (k = 0; k < pd1_cnt; k++) {
				u64 pd0_k_pa = pd0_pool_pa + (u64)k * 4096ULL;
				new_pd1[k] = dev_is_v3(d)
					? vgpu_gmmu_encode_vram_pde4k_v3(pd0_k_pa)
					: (((pd0_k_pa >> 4) & 0x000fffffffffff00ULL) | 0x02ULL);
			}
			(void)vgpu_rs_phys_vram_rw(d, orig_pd1_pa + (u64)VGPU_MDEV_BAR1_REBAR_PD1_BASE * 8ULL,
						   new_pd1, (size_t)pd1_cnt * 8u, true);
			(void)mdev_flush_phys_mmu(d);

			ok_first = vgpu_hw_bar1_selftest_slot(d, first_slot.pd0_pa, first_slot.hw_bar1_off,
							      test_vram_pa, test_vram_pt_pa, true);
			ok_last = ok_first &&
				  vgpu_hw_bar1_selftest_slot(d, last_slot.pd0_pa, last_slot.hw_bar1_off,
							     test_vram_pa, test_vram_pt_pa, false);
			if (ok_first && ok_last) {
				d->bar1_layout = lay;
				d->bar1_rebar_mode = true;
				d->bar1_vram_pd1_pa = orig_pd1_pa;
				d->bar1_vram_pd0_pa = pd0_pool_pa;
				d->bar1_pd1_count = pd1_cnt;
				d->bar1_mmap_size = lay.mmap_size_per_vm;
				d->bar1_pd0_slots = lay.pd0_slots_per_vm;
				d->bar1_max_slots = lay.max_slots;
				d->bar1_hw_ready = true;
				pr_info("vgpu_rs: Phase C physical BAR1 EPT mmap SELF-TEST PASS at %llu GiB BAR1 (%u x 256 MiB slots in [512M..%lluM), PD1[1..%u] wired, PD1[0] untouched, BAR1=%pa pool=0x%llx/16M)\n",
					(u64)d->bar1_phys_len >> 30,
					d->bar1_max_slots,
					(lay.gsp_reserved_bytes >> 20) + (u64)d->bar1_max_slots * (lay.mmap_size_per_vm >> 20),
					pd1_cnt, &d->bar1_phys_base, d->bar1_vram_pt_pool);
				return;
			}

			/* Fail closed: clear PD1[1..pd1_cnt] and flush MMU before fallback. */
			memset(new_pd1, 0, sizeof(new_pd1));
			(void)vgpu_rs_phys_vram_rw(d, orig_pd1_pa + (u64)VGPU_MDEV_BAR1_REBAR_PD1_BASE * 8ULL,
						   new_pd1, (size_t)pd1_cnt * 8u, true);
			(void)mdev_flush_phys_mmu(d);
			pr_warn("vgpu_rs: ReBAR Multi-PD0 BAR1 self-test FAILED (first=%u last=%u) — trying legacy 3x64M fallback\n",
				ok_first ? 1u : 0u, ok_last ? 1u : 0u);
		}
	}

	/* Path B: Legacy 256 MiB fallback (3 x 64 MiB inside GSP-RM's PD0[32..127]) via vgpu_bar1_layout_v1. */
	if (vgpu_bar1_layout_v1(d->bar1_phys_len, d->bar1_vram_pt_pool_size,
				VGPU_BAR1_MODE_CAP_LEGACY, &lay) == VGPU_OK &&
	    lay.max_slots > 0u) {
		struct vgpu_bar1_slot s0;
		size_t total_pd0_bytes = (size_t)lay.max_slots * (size_t)lay.pd0_slots_per_vm * 16u;
		u64 *chk_pd0;
		u32 si;

		if (vgpu_bar1_slot_v1(&lay, 0u, orig_pd0_pa, d->bar1_vram_pt_pool, &s0) != VGPU_OK)
			return;
		chk_pd0 = kmalloc(total_pd0_bytes, GFP_KERNEL);
		if (!chk_pd0)
			return;
		(void)vgpu_rs_phys_vram_rw(d, s0.pd0_pa, chk_pd0, total_pd0_bytes, false);
		for (si = 0; si < (u32)(total_pd0_bytes / 8u); si++) {
			if (chk_pd0[si] != 0ULL) {
				pr_warn("vgpu_rs: BAR1 PD0 slot %u non-zero (0x%llx) — disabling hw BAR1\n",
					VGPU_MDEV_BAR1_LEGACY_BASE_SLOT + si / 2u, chk_pd0[si]);
				kfree(chk_pd0);
				return;
			}
		}
		kfree(chk_pd0);

		if (vgpu_hw_bar1_selftest_slot(d, s0.pd0_pa, s0.hw_bar1_off,
					       d->bar1_vram_pt_pool + lay.scratch_off,
					       d->bar1_vram_pt_pool + lay.scratch_off + 0x100000ULL, true)) {
			d->bar1_layout = lay;
			d->bar1_rebar_mode = false;
			d->bar1_vram_pd1_pa = orig_pd1_pa;
			d->bar1_vram_pd0_pa = orig_pd0_pa;
			d->bar1_mmap_size = lay.mmap_size_per_vm;
			d->bar1_pd0_slots = lay.pd0_slots_per_vm;
			d->bar1_max_slots = lay.max_slots;
			d->bar1_hw_ready = true;
			pr_info("vgpu_rs: Phase C physical BAR1 EPT mmap SELF-TEST PASS (2M+64K+4K VRAM-PT OK, BAR1=%pa 3x64M in [64M..256M), PD0=0x%llx pool=0x%llx)\n",
				&d->bar1_phys_base, orig_pd0_pa, d->bar1_vram_pt_pool);
		} else {
			pr_warn("vgpu_rs: Phase C physical BAR1 legacy self-test FAILED — using trapped BAR1\n");
		}
	}
}

static bool mdev_revoke_bar1_hw_locked(struct vgpu_rs_mdev *m,
				       const struct vgpu_bar1_slot *bslot)
{
	struct vgpu_rs_dev *d = m->parent;
	unsigned long bflags;
	bool wr_ok, flush_ok;

	memset(m->bar1_pd0_cache, 0, (size_t)bslot->pd0_bytes);
	memset(m->bar1_pt_hash, 0, (size_t)bslot->pd0_bytes);
	wr_ok = (vgpu_rs_phys_vram_rw(d, bslot->pd0_pa, m->bar1_pd0_cache,
				      (size_t)bslot->pd0_bytes, true) == 0);
	bitmap_zero(m->bar1_4k_bloom, 65536);
	m->bar1_2m_cnt = 0;
	m->bar1_has_mapped_vram = false;
	smp_store_release(&m->bar1_has_pt_overlap, false);
	flush_ok = (wr_ok && mdev_flush_phys_mmu(d) == 0);
	spin_lock_irqsave(&m->bar1_sync_lock, bflags);
	(void)vgpu_bar1_sync_mark_revoked(&m->bar1_sync, flush_ok ? 1u : 0u);
	spin_unlock_irqrestore(&m->bar1_sync_lock, bflags);
	if (!flush_ok)
		m->teardown_quarantined = true;
	return flush_ok;
}

bool mdev_revoke_bar1_hw(struct vgpu_rs_mdev *m)
{
	struct vgpu_rs_dev *d = m->parent;
	struct vgpu_bar1_slot bslot;
	bool ok;

	if (!mdev_bar1_slot_info(d, m->bar1_slot, &bslot))
		return true;
	mutex_lock(&m->pt_lock);
	ok = mdev_revoke_bar1_hw_locked(m, &bslot);
	mutex_unlock(&m->pt_lock);
	return ok;
}

static bool mdev_pa_in_bar1_mapped_locked(const struct vgpu_rs_mdev *m, u64 pa)
{
	u32 i;

	if (test_bit((unsigned long)((pa >> 12) & 0xffffULL), m->bar1_4k_bloom))
		return true;
	for (i = 0u; i < m->bar1_2m_cnt; i++) {
		u64 base = m->bar1_2m_pa[i];
		if (pa >= base && pa < base + 0x200000ULL)
			return true;
	}
	return false;
}

/* As above without the bloom's aliases: page X + 256 MiB shares X's bloom bit. */
static bool mdev_pa_in_bar1_exact_locked(const struct vgpu_rs_mdev *m, u64 pa)
{
	u64 pg = pa >> 12;
	u32 i;

	if (test_bit((unsigned long)(pg & 0xffffULL), m->bar1_4k_bloom) &&
	    (!m->bar1_4k_exact || pg >= m->bar1_4k_exact_bits ||
	     test_bit((unsigned long)pg, m->bar1_4k_exact)))
		return true;
	for (i = 0u; i < m->bar1_2m_cnt; i++) {
		u64 base = m->bar1_2m_pa[i];
		if (pa >= base && pa < base + 0x200000ULL)
			return true;
	}
	return false;
}

/* Is the table page pg possibly being written by a copy that is still running, or written
 * by one whose write has not been taken into account yet? Holds chan_lock. */
static bool mdev_pt_page_write_pending(struct vgpu_rs_mdev *m, u64 pg)
{
	unsigned long flags;
	bool hit = false;
	u32 ci, i;

	lockdep_assert_held(&m->chan_lock);
	for (ci = 0; ci < m->chan_hi_water; ci++) {
		const struct vgpu_guest_chan *ch = &m->chans[ci];

		if (ch->ce_dirty_full || ch->ce_dirty_exact || ch->ce_dirty_unapplied_pt)
			return true;
		for (i = 0; i < ch->ce_dirty_cnt; i++)
			if (((ch->ce_dirty_pages[i] & VGPU_PG_ADDR_MASK) & ~0xfffULL) == pg)
				return true;
	}
	spin_lock_irqsave(&m->dirty_pt_lock, flags);
	if (m->pt_full_resync || m->pt_check_resync)
		hit = true;
	for (i = 0; i < m->dirty_pt_cnt && !hit; i++)
		hit = m->dirty_pt_pages[i] == pg;
	for (i = 0; i < m->pt_exact_cnt && !hit; i++)
		hit = m->pt_exact_lo[i] < pg + 0x1000ULL && m->pt_exact_hi[i] > pg;
	spin_unlock_irqrestore(&m->dirty_pt_lock, flags);
	return hit;
}

/* Copy [guest_pa, +len) of a VRAM page table from the host RAM copy of it, if that is
 * known to equal video memory. False: the caller has to read video memory. */
bool mdev_pt_read_clean_copy(struct vgpu_rs_mdev *m, u64 guest_pa, u8 *dst, size_t len)
{
	u64 pg = guest_pa & ~0xfffULL;
	struct vgpu_pt_node *node;
	bool ok = false;
	u32 lvl;

	if (guest_pa + len > pg + 0x1000ULL || mdev_pt_page_write_pending(m, pg))
		return false;
	mutex_lock(&m->pt_lock);
	if (mdev_pa_in_bar1_mapped_locked(m, pg))
		goto out;
	for (lvl = 0; lvl < 8u && !ok; lvl++) {
		hlist_for_each_entry(node, &m->pt_ht[mdev_pt_hash(pg, false, (u8)lvl)], hnode) {
			u64 sz = node->level == 5u ? 256ULL : 0x1000ULL;

			if (node->guest_sys || node->level != lvl || guest_pa < node->guest_pa ||
			    guest_pa + len > node->guest_pa + sz)
				continue;
			if (!node->gcopy || !node->gcopy_valid || node->dirty)
				continue;
			memcpy(dst, (u8 *)node->gcopy + (guest_pa - node->guest_pa), len);
			ok = true;
			break;
		}
	}
out:
	mutex_unlock(&m->pt_lock);
	return ok;
}

static void mdev_mark_bar1_mapped_pts_dirty_locked(struct vgpu_rs_mdev *m,
						   bool update_overlap_cache)
{
	struct vgpu_pt_node *node;
	u32 hits = 0, aliases = 0;
	u32 mode = READ_ONCE(vas_skip);
	bool any_multi = false;

	if (!m->bar1_has_mapped_vram) {
		if (update_overlap_cache)
			smp_store_release(&m->bar1_has_pt_overlap, false);
		return;
	}
	list_for_each_entry(node, &m->pt_list, lnode) {
		u64 pa;
		if (node->guest_sys)
			continue;
		pa = node->guest_pa & ~0xfffULL;
		if (mdev_pa_in_bar1_exact_locked(m, pa)) {
			node->dirty = true; node->dr_part = false;
			node->alias_chk = false;
			hits++;
			if (mdev_propagate_child_dirty(m, node))
				any_multi = true;
		} else if (mode != 1u && mdev_pa_in_bar1_mapped_locked(m, pa)) {
			/* The guest CPU cannot reach this table through BAR1. */
			aliases++;
			if (mode == 2u && !node->dirty)
				node->alias_chk = true;
			node->dirty = true; node->dr_part = false;
			/* Leaves cd_exact alone: mode 1 would not have marked these. */
			if (mdev_mark_parent_chain(node))
				any_multi = true;
		}
	}
	vs_add(VS_ST_BAR1_SCANS, 1);
	vs_add(VS_ST_BAR1_HITS, hits);
	vs_add(VS_ST_BAR1_ALIASES, aliases);
	vs_add(VS_ST_BAR1_NO_MAP, !m->bar1_4k_exact);
	if (mode != 1u)
		hits += aliases;
	if (any_multi)
		mdev_mark_all_dirs_locked(m, false);
	if (update_overlap_cache)
		smp_store_release(&m->bar1_has_pt_overlap, hits > 0u);
	if (hits > 0u) {
		static u32 b1_hit_log = 0;
		if (b1_hit_log++ < 8u)
			pr_info("vgpu_rs[vm%u]: bar1_mapped_pt dirty hits=%u (pt_nodes=%u 2m=%u)\n",
				m->vm_id, hits, m->pt_node_count, m->bar1_2m_cnt);
		atomic_inc(&m->va_tlb_gen);
		/* Never replace a stronger reason. */
		if (hits > aliases || mode == 1u) {
			if (atomic_cmpxchg(&m->pt_vram_dirty, 0, VGPU_PT_DIRTY_BAR1) == VGPU_PT_DIRTY_ALIAS)
				atomic_cmpxchg(&m->pt_vram_dirty, VGPU_PT_DIRTY_ALIAS, VGPU_PT_DIRTY_BAR1);
		} else {
			atomic_cmpxchg(&m->pt_vram_dirty, 0, VGPU_PT_DIRTY_ALIAS);
		}
	}
}

void mdev_mark_bar1_mapped_pts_dirty(struct vgpu_rs_mdev *m)
{
	if (!smp_load_acquire(&m->bar1_has_pt_overlap))
		return;
	mutex_lock(&m->pt_lock);
	mdev_mark_bar1_mapped_pts_dirty_locked(m, true);
	mutex_unlock(&m->pt_lock);
}

struct mdev_bar1_cb_ctx {
	struct vgpu_rs_mdev *m;
	unsigned long *new_4k_bloom;
	unsigned long *new_4k_exact; /* may be NULL */
	u64 exact_bits;
	u32 new_2m_cnt;
};

/* Re-reading every BAR1 table from VRAM (~170 us each) for one changed entry. */
static unsigned int bar1_cache;
module_param(bar1_cache, uint, 0644);
MODULE_PARM_DESC(bar1_cache, "BAR1 sync reads: 0=every table (default), 1=only tables written since the last sync, 2=every table, counting what mode 1 would have missed");

enum { B1_ST_HIT, B1_ST_READ, B1_ST_DIRECT, B1_ST_DROP_ALL, B1_ST_OK, B1_ST_MISSED, B1_ST_UNCLEAR, B1_ST_NR };
static const char * const bar1_cache_stat_name[B1_ST_NR] = {
	"reads_saved", "reads", "reads_direct", "dropped_all", "check_ok", "missed", "check_unclear",
};
static atomic64_t bar1_cache_stat[B1_ST_NR];

static inline void b1_add(u32 idx, u64 v)
{
	atomic64_add((s64)v, &bar1_cache_stat[idx]);
}

static int bar1_cache_stats_get(char *buf, const struct kernel_param *kp)
{
	int n = 0;
	u32 i;

	for (i = 0; i < B1_ST_NR; i++)
		n += scnprintf(buf + n, PAGE_SIZE - n, "%s %lld\n", bar1_cache_stat_name[i],
			       (long long)atomic64_read(&bar1_cache_stat[i]));
	return n;
}

static int bar1_cache_stats_set(const char *val, const struct kernel_param *kp)
{
	u32 i;

	for (i = 0; i < B1_ST_NR; i++)
		atomic64_set(&bar1_cache_stat[i], 0);
	return 0;
}

static const struct kernel_param_ops bar1_cache_stats_ops = {
	.set = bar1_cache_stats_set,
	.get = bar1_cache_stats_get,
};
module_param_cb(bar1_cache_stats, &bar1_cache_stats_ops, NULL, 0644);
MODULE_PARM_DESC(bar1_cache_stats, "bar1_cache counters, all VMs (write to clear)");

/* Drop the copies of pages written since the last sync; all of them if the page is
 * unknown or BAR1 starts over. Holds pt_lock and bar1_sync_lock. */
static void mdev_bar1_drop_written_locked(struct vgpu_rs_mdev *m, bool was_synced)
{
	bool all = m->bar1_written_any || !was_synced;
	u32 i, j;

	for (i = 0; i < VGPU_BAR1_COPIES; i++) {
		u64 pg = m->bar1_copy_key[i].pa & ~0xfffULL;

		for (j = 0; j < m->bar1_written_cnt && !all; j++) {
			if (m->bar1_written[j] == pg)
				break;
		}
		if (all || j < m->bar1_written_cnt)
			m->bar1_copy_key[i].len = 0u;
	}
	if (all)
		b1_add(B1_ST_DROP_ALL, 1);
	m->bar1_written_cnt = 0u;
	m->bar1_written_any = false;
}

static bool mdev_bar1_needs_resync_locked(struct vgpu_rs_mdev *m)
{
	unsigned long flags;
	bool again;

	spin_lock_irqsave(&m->bar1_sync_lock, flags);
	again = m->bar1_written_any || m->bar1_written_cnt != 0u;
	spin_unlock_irqrestore(&m->bar1_sync_lock, flags);
	return again;
}

static int32_t mdev_bar1_read_guest_cb(void *ctx, uint64_t pa, uint32_t is_sys,
				       uint8_t *dst, size_t len)
{
	struct vgpu_rs_mdev *m = ((struct mdev_bar1_cb_ctx *)ctx)->m;
	u32 mode = READ_ONCE(bar1_cache);
	u32 i = (u32)(pa >> 12) % VGPU_BAR1_COPIES;
	u8 *copy;
	bool hit;
	int rc;

	if (is_sys || !m->bar1_copy || !len || (pa & 0xfffULL) + len > 0x1000ULL)
		return mdev_guest_mem_rw(m, pa, is_sys != 0u, dst, len, false);
	copy = m->bar1_copy + (size_t)i * 0x1000u;
	hit = m->bar1_copy_key[i].len == len && m->bar1_copy_key[i].pa == pa;
	/* The guest CPU can write a table that BAR1 maps without us seeing it. */
	if (!mode || mdev_pa_in_bar1_mapped_locked(m, pa)) {
		if (hit)
			m->bar1_copy_key[i].len = 0u;
		b1_add(B1_ST_DIRECT, 1);
		return mdev_guest_mem_rw(m, pa, false, dst, len, false);
	}
	if (hit && mode != 2u) {
		memcpy(dst, copy, len);
		b1_add(B1_ST_HIT, 1);
		return 0;
	}
	/* Watch the page before reading it, so that no later write is missed. */
	set_bit((unsigned long)((pa >> 12) & 0xffffULL), m->bar1_pt_bloom);
	mdev_bar_exact_set(m, pa);
	smp_mb__after_atomic();
	rc = mdev_guest_mem_rw(m, pa, false, dst, len, false);
	if (rc) {
		m->bar1_copy_key[i].len = 0u;
		return rc;
	}
	if (!hit) {
		b1_add(B1_ST_READ, 1);
	} else if (!memcmp(copy, dst, len)) {
		b1_add(B1_ST_OK, 1);
	} else if (mdev_bar1_needs_resync_locked(m)) {
		b1_add(B1_ST_UNCLEAR, 1); /* written while this sync runs */
	} else {
		b1_add(B1_ST_MISSED, 1);
		pr_warn_ratelimited("vgpu_rs[vm%u]: BAR1 CACHE missed a write to table 0x%llx\n",
				    m->vm_id, pa);
	}
	memcpy(copy, dst, len);
	m->bar1_copy_key[i].pa = pa;
	m->bar1_copy_key[i].len = (u32)len;
	return 0;
}

static int32_t mdev_bar1_write_vram_cb(void *ctx, uint64_t vram_pa,
				       const uint8_t *src, size_t len)
{
	struct mdev_bar1_cb_ctx *c = (struct mdev_bar1_cb_ctx *)ctx;
	return vgpu_rs_phys_vram_rw(c->m->parent, vram_pa, (void *)src, len, true);
}

static void mdev_bar1_note_pt_bloom_cb(void *ctx, uint64_t pa)
{
	struct mdev_bar1_cb_ctx *c = (struct mdev_bar1_cb_ctx *)ctx;
	set_bit((unsigned long)((pa >> 12) & 0xffffULL), c->m->pt_page_bloom);
	set_bit((unsigned long)((pa >> 12) & 0xffffULL), c->m->bar1_pt_bloom);
	mdev_bar_exact_set(c->m, pa);
}

static void mdev_bar1_note_4k_cb(void *ctx, uint64_t gpa)
{
	struct mdev_bar1_cb_ctx *c = (struct mdev_bar1_cb_ctx *)ctx;
	set_bit((unsigned long)((gpa >> 12) & 0xffffULL), c->new_4k_bloom);
	if (c->new_4k_exact && (gpa >> 12) < c->exact_bits)
		__set_bit((unsigned long)(gpa >> 12), c->new_4k_exact);
}

static void mdev_bar1_note_2m_cb(void *ctx, uint64_t gpa)
{
	struct mdev_bar1_cb_ctx *c = (struct mdev_bar1_cb_ctx *)ctx;
	if (c->new_2m_cnt < ARRAY_SIZE(c->m->bar1_new_2m_pa))
		c->m->bar1_new_2m_pa[c->new_2m_cnt++] = gpa;
}

static int mdev_sync_bar1_hw_locked(struct vgpu_rs_mdev *m,
				    const struct vgpu_bar1_slot *bslot,
				    u64 *g_pd0, unsigned long *new_4k_bloom)
{
	struct vgpu_rs_dev *d = m->parent;
	struct vgpu_bar1_mirror_stats mstats;
	struct mdev_bar1_cb_ctx cb_ctx;
	struct vgpu_bar1_mirror_ops mops;
	u64 pd3e, pd2_pa = 0, e1 = 0, pd1_pa = 0, e0 = 0, pd0_pa = 0;
	u32 tag2, tag1, tag0, inst_cnt;
	bool pd0_sys;
	uint64_t target_gen = 0;
	unsigned long bflags, rflags;
	bool was_synced, revoked, exact_mark;

	spin_lock_irqsave(&m->bar_root_lock, rflags);
	revoked = m->bar1_revoked;
	spin_unlock_irqrestore(&m->bar_root_lock, rflags);
	if (revoked || atomic_read(&m->open_count) <= 0)
		return 0;
	if (!mdev_slice_lease_valid(m)) {
		(void)mdev_revoke_bar1_hw_locked(m, bslot);
		return -ESTALE;
	}

	/* Snapshot dirty_gen BEFORE walking guest BAR1 PTs so concurrent
	 * writes advance dirty_gen past target_gen. */
	spin_lock_irqsave(&m->bar1_sync_lock, bflags);
	(void)vgpu_bar1_sync_begin(&m->bar1_sync, &target_gen);
	was_synced = (m->bar1_sync.synced != 0u);
	exact_mark = m->bar1_exact_mark || !was_synced;
	m->bar1_exact_mark = false;
	mdev_bar1_drop_written_locked(m, was_synced);
	spin_unlock_irqrestore(&m->bar1_sync_lock, bflags);

	pd3e = mdev_ensure_bar1_pd3e(m);
	if (mdev_is_v3(m)) {
		u64 pd3_pa = 0, e3 = 0;
		u32 tag3 = pd3e ? vgpu_gmmu_decode_pde_v3(pd3e, 0u, &pd3_pa) : 0u;
		if (tag3 < 2u)
			return (was_synced && !mdev_revoke_bar1_hw_locked(m, bslot)) ? -EIO : 0;
		if (tag3 == 2u) {
			set_bit((unsigned long)((pd3_pa >> 12) & 0xffffULL), m->bar1_pt_bloom);
			mdev_bar_exact_set(m, pd3_pa);
		}
		if (mdev_guest_mem_rw(m, pd3_pa, tag3 == 3u, &e3, 8, false)) {
			if (was_synced)
				(void)mdev_revoke_bar1_hw_locked(m, bslot);
			return -EIO;
		}
		tag2 = vgpu_gmmu_decode_pde_v3(e3, 0u, &pd2_pa);
	} else {
		tag2 = pd3e ? vgpu_gmmu_decode_pde_v1(pd3e, 0u, &pd2_pa) : 0u;
	}
	if (tag2 < 2u)
		return (was_synced && !mdev_revoke_bar1_hw_locked(m, bslot)) ? -EIO : 0;
	if (tag2 == 2u) {
		set_bit((unsigned long)((pd2_pa >> 12) & 0xffffULL), m->bar1_pt_bloom);
		mdev_bar_exact_set(m, pd2_pa);
	}
	if (mdev_guest_mem_rw(m, pd2_pa, tag2 == 3u, &e1, 8, false)) {
		if (was_synced)
			(void)mdev_revoke_bar1_hw_locked(m, bslot);
		return -EIO;
	}
	tag1 = mdev_is_v3(m) ? vgpu_gmmu_decode_pde_v3(e1, 0u, &pd1_pa)
			     : vgpu_gmmu_decode_pde_v1(e1, 0u, &pd1_pa);
	if (tag1 < 2u)
		return (was_synced && !mdev_revoke_bar1_hw_locked(m, bslot)) ? -EIO : 0;
	if (tag1 == 2u) {
		set_bit((unsigned long)((pd1_pa >> 12) & 0xffffULL), m->bar1_pt_bloom);
		mdev_bar_exact_set(m, pd1_pa);
	}
	if (mdev_guest_mem_rw(m, pd1_pa, tag1 == 3u, &e0, 8, false)) {
		if (was_synced)
			(void)mdev_revoke_bar1_hw_locked(m, bslot);
		return -EIO;
	}
	tag0 = mdev_is_v3(m) ? vgpu_gmmu_decode_pde_v3(e0, 0u, &pd0_pa)
			     : vgpu_gmmu_decode_pde_v1(e0, 0u, &pd0_pa);
	if (tag0 < 2u)
		return (was_synced && !mdev_revoke_bar1_hw_locked(m, bslot)) ? -EIO : 0;
	pd0_sys = (tag0 == 3u);
	if (!pd0_sys) {
		/* Watch the page before reading it, so that no later write is missed. */
		set_bit((unsigned long)((pd0_pa >> 12) & 0xffffULL), m->bar1_pt_bloom);
		mdev_bar_exact_set(m, pd0_pa);
		smp_mb__after_atomic();
	}

	if (mdev_guest_mem_rw(m, pd0_pa, pd0_sys, g_pd0, (size_t)bslot->pd0_bytes, false)) {
		(void)mdev_revoke_bar1_hw_locked(m, bslot);
		return -EIO;
	}

	if (tag2 == 2u) {
		set_bit((unsigned long)((pd2_pa >> 12) & 0xffffULL), m->bar1_pt_bloom);
		mdev_bar_exact_set(m, pd2_pa);
	}
	if (tag1 == 2u) {
		set_bit((unsigned long)((pd1_pa >> 12) & 0xffffULL), m->bar1_pt_bloom);
		mdev_bar_exact_set(m, pd1_pa);
	}
	if (!pd0_sys) {
		set_bit((unsigned long)((pd0_pa >> 12) & 0xffffULL), m->pt_page_bloom);
		set_bit((unsigned long)((pd0_pa >> 12) & 0xffffULL), m->bar1_pt_bloom);
		mdev_bar_exact_set(m, pd0_pa);
	}

	cb_ctx.m = m;
	cb_ctx.new_4k_bloom = new_4k_bloom;
	/* Optional: without it bloom aliases count as mapped, as before. */
	cb_ctx.exact_bits = m->slice.size >> 12;
	cb_ctx.new_4k_exact = cb_ctx.exact_bits
		? kvcalloc(BITS_TO_LONGS(cb_ctx.exact_bits), sizeof(long), GFP_KERNEL) : NULL;
	cb_ctx.new_2m_cnt = 0u;
	mops.ctx = &cb_ctx;
	mops.read_guest = mdev_bar1_read_guest_cb;
	mops.write_vram = mdev_bar1_write_vram_cb;
	mops.note_pt_bloom = mdev_bar1_note_pt_bloom_cb;
	mops.note_mapped_4k = mdev_bar1_note_4k_cb;
	mops.note_mapped_2m = mdev_bar1_note_2m_cb;
	memset(&mstats, 0, sizeof(mstats));
	inst_cnt = mdev_snapshot_inst_bases(m, m->inst_snap, ARRAY_SIZE(m->inst_snap));
	/* Publish conservative true BEFORE in-place hardware BAR1 leaf updates so any
	 * concurrent doorbell blocks on pt_lock and scans updated BAR1 mappings (Astra PR12 R1 #5). */
	smp_store_release(&m->bar1_has_pt_overlap, true);
	{
		int32_t m_rc;
		if (mdev_is_v3(m)) {
			u32 s_lo = (u32)(mdev_bar1_mmap_start(m) >> 21);
			u32 s_hi = (u32)(mdev_bar1_mmap_end(m, d) >> 21);
			if (s_hi > bslot->pd0_slots)
				s_hi = bslot->pd0_slots;
			if (s_lo > s_hi)
				s_lo = s_hi;
			m_rc = vgpu_bar1_mirror_pd0_v3_ept(&mops, m->slice.base, m->slice.size,
							   g_pd0, bslot->pd0_slots,
							   s_lo, s_hi,
							   bslot->pt_small_pa, bslot->pt_big_pa,
							   bslot->pt_big_stride,
							   m->inst_snap, inst_cnt,
							   m->bar1_pd0_cache, m->bar1_pt_hash,
							   m->bar1_scratch, &mstats);
		} else {
			m_rc = vgpu_bar1_mirror_pd0_v1(&mops, m->slice.base, m->slice.size,
						       g_pd0, bslot->pd0_slots,
						       bslot->pt_small_pa, bslot->pt_big_pa,
						       bslot->pt_big_stride,
						       m->inst_snap, inst_cnt,
						       m->bar1_pd0_cache, m->bar1_pt_hash,
						       m->bar1_scratch, &mstats);
		}
		if (m_rc != VGPU_OK) {
			kvfree(cb_ctx.new_4k_exact);
			if (m_rc == VGPU_ERR_UNSUPPORTED)
				pr_err_ratelimited("vgpu_rs[vm%u]: GB202 BAR1 SYS_MEM/SMSKED_MESSAGE leaf in EPT-mapped range — refused hw BAR1 mirror before VRAM writes (reload with gb202_bar1_ept=0 for trapped fallback)\n",
						   m->vm_id);
			(void)mdev_revoke_bar1_hw_locked(m, bslot);
			return (m_rc == VGPU_ERR_UNSUPPORTED) ? -EOPNOTSUPP : -EIO;
		}
	}

	bar1_syncs++;
	if (!exact_mark) {
		if (!mstats.changed) {
			bar1_mark_ok++;
		} else if (!READ_ONCE(m->bar1_exact_mark)) {
			bar1_mark_missed++;
			pr_warn_ratelimited("vgpu_rs[vm%u]: BAR1 MARK would have missed a change\n", m->vm_id);
		}
	}
	if (mstats.changed) {
		mdev_mark_bar1_mapped_pts_dirty_locked(m, false);
		bitmap_copy(m->bar1_4k_bloom, new_4k_bloom, 65536);
		swap(m->bar1_4k_exact, cb_ctx.new_4k_exact);
		m->bar1_4k_exact_bits = cb_ctx.exact_bits;
		memcpy(m->bar1_2m_pa, m->bar1_new_2m_pa, cb_ctx.new_2m_cnt * sizeof(u64));
		m->bar1_2m_cnt = cb_ctx.new_2m_cnt;
		m->bar1_has_mapped_vram = (mstats.has_mapped_vram != 0u);
		smp_store_release(&m->bar1_has_pt_overlap, m->bar1_has_mapped_vram);
	} else if (!m->bar1_has_mapped_vram) {
		smp_store_release(&m->bar1_has_pt_overlap, false);
	}
	kvfree(cb_ctx.new_4k_exact); /* the old map after a swap, else the unused new one */

	{
		bool now_synced = mdev_bar1_is_synced(m);

		if (mstats.changed || !now_synced) {
			if (vgpu_rs_phys_vram_rw(d, bslot->pd0_pa, m->bar1_pd0_cache,
						 (size_t)bslot->pd0_bytes, true) != 0 ||
			    mdev_flush_phys_mmu(d) != 0) {
				(void)mdev_revoke_bar1_hw_locked(m, bslot);
				m->teardown_quarantined = true;
				return -EIO;
			}
			if (!now_synced || mstats.vid_cnt > 0 || mstats.sys_cnt > 0) {
				static u32 b1_dbg = 0;
				if (!now_synced || b1_dbg++ < 15u)
					pr_info("vgpu_rs[vm%u]: synced hw BAR1 slot=%u [0x%llx..+%lluM) VRAM-PT (vid=%u sys_skip=%u pd0[0]=%llx/%llx pd0[1]=%llx/%llx)\n",
						m->vm_id, m->bar1_slot, m->bar1_hw_off,
						bslot->mmap_size >> 20, mstats.vid_cnt, mstats.sys_cnt,
						m->bar1_pd0_cache[0], m->bar1_pd0_cache[1],
						m->bar1_pd0_cache[2], m->bar1_pd0_cache[3]);
			}
		}
		spin_lock_irqsave(&m->bar1_sync_lock, bflags);
		(void)vgpu_bar1_sync_finish(&m->bar1_sync, target_gen, 1u, 1u, 1u);
		spin_unlock_irqrestore(&m->bar1_sync_lock, bflags);
		return 0;
	}
}

int mdev_sync_bar1_hw(struct vgpu_rs_mdev *m)
{
	struct vgpu_rs_dev *d = m->parent;
	struct vgpu_bar1_slot bslot;
	u64 *g_pd0;
	unsigned long *new_4k_bloom;
	int rc;

	if (!mdev_bar1_slot_info(d, m->bar1_slot, &bslot) || !m->bar1_scratch ||
	    mdev_bar1_mmap_end(m, d) <= mdev_bar1_mmap_start(m) ||
	    READ_ONCE(m->bar1_revoked) || atomic_read(&m->open_count) <= 0)
		return 0;

	g_pd0 = kmalloc((size_t)bslot.pd0_bytes, GFP_KERNEL);
	new_4k_bloom = bitmap_zalloc(65536, GFP_KERNEL);
	if (!g_pd0 || !new_4k_bloom) {
		kfree(g_pd0);
		bitmap_free(new_4k_bloom);
		return -ENOMEM;
	}

	mutex_lock(&m->pt_lock);
	rc = mdev_sync_bar1_hw_locked(m, &bslot, g_pd0, new_4k_bloom);
	mutex_unlock(&m->pt_lock);
	kfree(g_pd0);
	bitmap_free(new_4k_bloom);
	return rc;
}

int mdev_update_bar1_root_and_sync(struct vgpu_rs_mdev *m, u64 entry)
{
	struct vgpu_rs_dev *d = m->parent;
	struct vgpu_bar1_slot bslot;
	bool has_hw = mdev_bar1_slot_info(d, m->bar1_slot, &bslot) && (m->bar1_scratch != NULL);
	u64 *g_pd0 = NULL;
	unsigned long *new_4k_bloom = NULL;
	unsigned long rflags;
	int rc = 0;

	if (entry != 0ULL && has_hw) {
		g_pd0 = kmalloc((size_t)bslot.pd0_bytes, GFP_KERNEL);
		new_4k_bloom = bitmap_zalloc(65536, GFP_KERNEL);
		if (!g_pd0 || !new_4k_bloom) {
			kfree(g_pd0);
			bitmap_free(new_4k_bloom);
			return -ENOMEM;
		}
	}

	mutex_lock(&m->pt_lock);
	spin_lock_irqsave(&m->bar_root_lock, rflags);
	m->bar1_pd3e = entry;
	m->bar1_pd3e_from_base = false;
	m->bar1_revoked = (entry == 0ULL);
	m->bar_root_epoch++;
	atomic_inc(&m->bar_tlb_gen);
	atomic_inc(&m->va_tlb_gen);
	spin_unlock_irqrestore(&m->bar_root_lock, rflags);
	mdev_bar1_mark_dirty(m);

	if (has_hw) {
		if (entry == 0ULL) {
			rc = mdev_revoke_bar1_hw_locked(m, &bslot) ? 0 : -EIO;
		} else {
			rc = mdev_sync_bar1_hw_locked(m, &bslot, g_pd0, new_4k_bloom);
			if (rc != 0) {
				spin_lock_irqsave(&m->bar_root_lock, rflags);
				m->bar1_pd3e = 0ULL;
				m->bar1_revoked = true;
				m->bar_root_epoch++;
				atomic_inc(&m->bar_tlb_gen);
				atomic_inc(&m->va_tlb_gen);
				spin_unlock_irqrestore(&m->bar_root_lock, rflags);
			}
		}
	}
	mutex_unlock(&m->pt_lock);
	kfree(g_pd0);
	bitmap_free(new_4k_bloom);
	return rc;
}


/* -------------------------------------------------------------------------
 * DIAG (read-only): walk one VA in every active channel's guest page tables
 * and in the host mirror the hardware actually uses. Triggered by the
 * walk_va module param or automatically on a GSP MMU-fault event.
 * ------------------------------------------------------------------------- */
struct mdev_mirror_walk_ctx {
	struct vgpu_rs_mdev *m;
	u64 miss_pa;
	bool miss;
	u32 n;
	u64 path[8];   /* (pa | is_sys) of each table read, in walk order */
	u64 val[8];    /* first 8 bytes read (the entry) */
	u64 val2[8];   /* bytes 8..15 when 16 were read (dual PD0 entry) */
	u64 gpa[8];    /* mirror only: guest table this mirror page copies (|1 = sys), ~0 = none */
	u8 lvl[8];
	u8 fl[8];      /* node flags: 1 dirty, 2 gcopy_valid, 4 hash_valid, 8 multi_parent, 16 has_sys_desc */
	u64 pend_gpa;  /* set by the read cb just before mdev_walk_note */
	u8 pend_lvl, pend_fl;
};

static void mdev_walk_note(struct mdev_mirror_walk_ctx *c, u64 pa, u32 is_sys, const u8 *dst, size_t len, int rc)
{
	if (c->n >= 8u)
		return;
	c->path[c->n] = (pa & ~1ULL) | (is_sys ? 1ULL : 0ULL);
	c->val[c->n] = (rc == 0 && len >= 8u) ? get_unaligned_le64(dst) : 0xdeadULL;
	c->val2[c->n] = (rc == 0 && len >= 16u) ? get_unaligned_le64(dst + 8) : 0ULL;
	c->gpa[c->n] = c->pend_gpa;
	c->lvl[c->n] = c->pend_lvl;
	c->fl[c->n] = c->pend_fl;
	c->pend_gpa = ~0ULL;
	c->n++;
}

static int32_t mdev_guest_path_read_cb(void *ctx, uint64_t pa, uint32_t is_sys,
				       uint8_t *dst, size_t len)
{
	struct mdev_mirror_walk_ctx *c = ctx;
	int rc = mdev_guest_mem_rw(c->m, pa, is_sys != 0u, dst, len, false);

	mdev_walk_note(c, pa, is_sys, dst, len, rc);
	return rc;
}

static void mdev_walk_print_path(struct vgpu_rs_mdev *m, const char *what, u32 ci,
				 const struct mdev_mirror_walk_ctx *c)
{
	char buf[900];
	int n = 0;
	u32 k;

	for (k = 0; k < c->n; k++)
	{
		n += scnprintf(buf + n, sizeof(buf) - n, " %s:0x%llx=%016llx",
			       (c->path[k] & 1ULL) ? "S" : "V", c->path[k] & ~1ULL, c->val[k]);
		if (c->val2[k])
			n += scnprintf(buf + n, sizeof(buf) - n, "/%016llx", c->val2[k]);
		if (c->gpa[k] != ~0ULL)
			n += scnprintf(buf + n, sizeof(buf) - n, "[L%u<-%s:0x%llx f%02x]", c->lvl[k],
				       (c->gpa[k] & 1ULL) ? "S" : "V", c->gpa[k] & ~1ULL, c->fl[k]);
	}
	pr_info("vgpu_rs[vm%u]:   WALKPATH CHAN[%u] %s%s\n", m->vm_id, ci, what, buf);
}

static int32_t mdev_mirror_walk_read_cb(void *ctx, uint64_t pa, uint32_t is_sys,
					uint8_t *dst, size_t len)
{
	struct mdev_mirror_walk_ctx *c = ctx;
	u64 pg = pa & ~0xfffULL;
	u32 off = (u32)(pa & 0xfffULL);
	const u64 *cpu = NULL;
	u8 lvl;

	if ((size_t)off + len > 4096u)
		return -EINVAL;
	if (!is_sys) {  /* mirror entry pointing at a host VRAM page: read it directly */
		int vrc = vgpu_rs_phys_vram_rw(c->m->parent, pa, dst, len, false) ? -EIO : 0;

		mdev_walk_note(c, pa, is_sys, dst, len, vrc);
		return vrc;
	}
	{
		struct vgpu_pt_node *nd = NULL;

		for (lvl = 0; lvl < 8u && !nd; lvl++)
			nd = mdev_pt_find_node_by_dma_locked(c->m, pg, lvl);
		if (nd) {
			cpu = nd->cpu;
			c->pend_gpa = (nd->guest_pa & ~1ULL) | (nd->guest_sys ? 1ULL : 0ULL);
			c->pend_lvl = nd->level;
			c->pend_fl = (nd->dirty ? 1 : 0) | (nd->gcopy_valid ? 2 : 0) | (nd->hash_valid ? 4 : 0) |
				     (nd->multi_parent ? 8 : 0) | (nd->has_sys_desc ? 16 : 0);
		}
	}
	if (!cpu) {
		if (!c->miss) {
			c->miss = true;
			c->miss_pa = pa;
		}
		mdev_walk_note(c, pa, is_sys, dst, len, -ENOENT);
		return -ENOENT;
	}
	memcpy(dst, (const u8 *)cpu + off, len);
	mdev_walk_note(c, pa, is_sys, dst, len, 0);
	return 0;
}

void mdev_dump_active_chans(struct vgpu_rs_mdev *m);
void mdev_diag_walk_va_dev(struct vgpu_rs_dev *d, u64 va);
static void mdev_diag_walk_va_one(struct vgpu_rs_mdev *m, u64 va, const char *tag)
{
	{
		u32 ci;

		mutex_lock(&m->chan_lock);
		for (ci = 0; ci < m->chan_hi_water; ci++) {
			struct vgpu_guest_chan *ch = &m->chans[ci];
			struct mdev_mirror_walk_ctx mc = { .m = m, .pend_gpa = ~0ULL };
			struct vgpu_walk_result wres = { 0 };
			u64 gpa = 0, mroot;
			bool gsys = false;
			int grc, mrc = -ENODATA;

			if (!ch->active)
				continue;
			grc = mdev_chan_gmmu_walk(m, ch, va, &gpa, &gsys);
			mroot = ch->mirror_pd3_dma;
			if (mroot && !mdev_is_v3(m)) {
				memset(&wres, 0, sizeof(wres));
				mutex_lock(&m->pt_lock);
				mrc = vgpu_gmmu_walk_v1(VGPU_WALK_ROOT_CHAN_PDB, mroot & ~0xfffULL, 1u, va,
							0u, &mc, mdev_mirror_walk_read_cb, &wres) != VGPU_OK
					? -EIO : (wres.found ? 0 : -ENOENT);
				mutex_unlock(&m->pt_lock);
			}
			pr_info("vgpu_rs[vm%u]: WALK%s va=0x%llx CHAN[%u] ho=0x%x htok=0x%x gr=%u sh=%u | guest rc=%d %s 0x%llx | mirror root=0x%llx rc=%d %s 0x%llx%s0x%llx\n",
				m->vm_id, tag, va, ci, ch->ho, ch->work_token, ch->has_gr_obj, ch->is_shadowed,
				grc, gsys ? "SYS" : "VID", gpa,
				mroot, mrc, wres.is_sys ? "SYS" : "VID", mrc == 0 ? wres.pa_pg + (va & 0xfffULL) : 0ULL,
				mc.miss ? " missing-mirror-page@" : " -",
				mc.miss ? mc.miss_pa : 0ULL);
			if (grc == 0 && mrc != 0 && ch->guest_pdb_valid) {
				/* Guest maps it, mirror doesn't: record both walk paths. */
				struct mdev_mirror_walk_ctx gc = { .m = m, .pend_gpa = ~0ULL };
				struct vgpu_walk_result gres = { 0 };
				unsigned long pflags;
				u32 lo, hi;
				u64 gpdb;
				bool gpdb_sys;

				spin_lock_irqsave(&m->pdb_lock, pflags);
				lo = get_unaligned_le32(ch->guest_pdb + 0);
				hi = get_unaligned_le32(ch->guest_pdb + 4);
				spin_unlock_irqrestore(&m->pdb_lock, pflags);
				gpdb = ((u64)hi << 32) | (u64)(lo & ~0xfffu);
				gpdb_sys = (lo & 3u) >= 2u;
				(void)vgpu_gmmu_walk_v1(VGPU_WALK_ROOT_CHAN_PDB, gpdb, gpdb_sys ? 1u : 0u, va,
							0u, &gc, mdev_guest_path_read_cb, &gres);
				mdev_walk_print_path(m, "guest ", ci, &gc);
				mdev_walk_print_path(m, "mirror", ci, &mc);
			}
		}
		mutex_unlock(&m->chan_lock);
	}
}

void mdev_diag_walk_va_dev(struct vgpu_rs_dev *d, u64 va)
{
	struct vgpu_rs_mdev *m;

	if (!d)
		return;
	mutex_lock(&d->mdev_lock);
	list_for_each_entry(m, &d->mdev_list, list) {
		int rc;

		mdev_dump_active_chans(m);
		mdev_diag_walk_va_one(m, va, "");
		/* Then force a full resync and walk again: mirror fixed => the write was
		 * simply never followed by a sync; still missing => sync logic misses it. */
		mdev_mark_pt_full_resync(m, BIT(VGPU_PT_FULL_DEBUG));
		rc = mdev_sync_all_vas(m);
		pr_info("vgpu_rs[vm%u]: WALK forced full resync rc=%d\n", m->vm_id, rc);
		mdev_diag_walk_va_one(m, va, "-after-resync");
	}
	mutex_unlock(&d->mdev_lock);
}

/* ------------------------------------------------------------------------
 * b1rd_test (debug, one shot): how fast can the host read VRAM through BAR1?
 * Points the last 2 MiB PD0 entry of the legacy BAR1 layout (index 127, in the
 * third VM's 64 MiB, unused while fewer than three VMs run) at the 2 MiB of
 * VRAM given (0 = the host BAR1 page-table pool), reads 64 pages four ways and
 * compares each with PRAMIN, then clears the entry again.
 * Write a VRAM physical address to /sys/module/vgpu_rs/parameters/b1rd_test.
 * ------------------------------------------------------------------------ */
struct vgpu_rs_dev *mdev_diag_parent_dev(void);

static void b1rd_ntdqa(void *dst, const void __iomem *src, size_t len)
{
	const u8 *s = (const u8 __force *)src;
	u8 *dp = dst;

	while (len >= 64) {
		asm volatile("movntdqa   (%0), %%xmm0\n"
			     "movntdqa 16(%0), %%xmm1\n"
			     "movntdqa 32(%0), %%xmm2\n"
			     "movntdqa 48(%0), %%xmm3\n"
			     "movups %%xmm0,   (%1)\n"
			     "movups %%xmm1, 16(%1)\n"
			     "movups %%xmm2, 32(%1)\n"
			     "movups %%xmm3, 48(%1)\n"
			     :: "r" (s), "r" (dp) : "memory");
		s += 64;
		dp += 64;
		len -= 64;
	}
}

static int b1rd_set(const char *val, const struct kernel_param *kp)
{
	enum { NP = 64, IDX = 127 };
	struct vgpu_rs_dev *d = mdev_diag_parent_dev();
	u64 pa = 0, old[2] = { 0, 0 }, ent[2] = { 0, 0 }, pd0e, t;
	u64 ns_pramin, ns_readq, ns_fromio, ns_nt;
	u32 bad_q = 0, bad_io = 0, bad_nt = 0, i, j;
	void __iomem *map;
	u8 *ref, *got;
	int rc = 0;

	if (kstrtoull(val, 0, &pa))
		return -EINVAL;
	if (!d || !d->bar1_hw_ready || d->bar1_rebar_mode || !d->bar1_vram_pd0_pa)
		return -ENODEV;
	if (!boot_cpu_has(X86_FEATURE_XMM4_1))
		return -EOPNOTSUPP;
	if (!pa)
		pa = d->bar1_vram_pt_pool;
	pa &= ~0x1fffffULL;
	pd0e = d->bar1_vram_pd0_pa + (u64)IDX * 16ULL;
	if (vgpu_rs_phys_vram_rw(d, pd0e, old, sizeof(old), false))
		return -EIO;
	if (old[0] || old[1]) {
		pr_warn("vgpu_rs: b1rd_test: PD0[%u] in use (0x%llx/0x%llx), not touching it\n",
			IDX, old[0], old[1]);
		return -EBUSY;
	}
	ref = vmalloc(NP * 4096);
	got = vmalloc(NP * 4096);
	if (!ref || !got) {
		rc = -ENOMEM;
		goto out_free;
	}
	ent[0] = dev_is_v3(d) ? (0x09ULL | (pa & 0x000000fffffff000ULL))
			      : (((pa >> 4) & 0x000fffffffffff00ULL) | 0x09ULL);
	(void)vgpu_rs_phys_vram_rw(d, pd0e, ent, sizeof(ent), true);
	(void)mdev_flush_phys_mmu(d);
	map = ioremap_wc(d->bar1_phys_base + (u64)IDX * 0x200000ULL, NP * 4096);
	if (!map) {
		rc = -ENOMEM;
		goto out_clear;
	}

	t = ktime_get_ns();
	for (i = 0; i < NP; i++)
		(void)vgpu_rs_phys_vram_rw(d, pa + (u64)i * 4096ULL, ref + i * 4096, 4096, false);
	ns_pramin = ktime_get_ns() - t;

	t = ktime_get_ns();
	for (i = 0; i < NP * 512; i++)
		((u64 *)got)[i] = readq(map + (size_t)i * 8);
	ns_readq = ktime_get_ns() - t;
	for (i = 0; i < NP; i++)
		bad_q += memcmp(ref + i * 4096, got + i * 4096, 4096) != 0;

	memset(got, 0, NP * 4096);
	t = ktime_get_ns();
	memcpy_fromio(got, map, NP * 4096);
	ns_fromio = ktime_get_ns() - t;
	for (i = 0; i < NP; i++)
		bad_io += memcmp(ref + i * 4096, got + i * 4096, 4096) != 0;

	memset(got, 0, NP * 4096);
	t = ktime_get_ns();
	for (j = 0; j < NP; j++) {
		kernel_fpu_begin();
		b1rd_ntdqa(got + j * 4096, map + (size_t)j * 4096, 4096);
		kernel_fpu_end();
	}
	ns_nt = ktime_get_ns() - t;
	for (i = 0; i < NP; i++)
		bad_nt += memcmp(ref + i * 4096, got + i * 4096, 4096) != 0;

	pr_info("vgpu_rs: b1rd_test vram=0x%llx %u pages, us/page: pramin=%llu bar1_readq=%llu bar1_fromio=%llu bar1_ntdqa=%llu; mismatching pages readq=%u fromio=%u ntdqa=%u\n",
		pa, NP, ns_pramin / NP / 1000, ns_readq / NP / 1000, ns_fromio / NP / 1000,
		ns_nt / NP / 1000, bad_q, bad_io, bad_nt);
	iounmap(map);
out_clear:
	(void)vgpu_rs_phys_vram_rw(d, pd0e, old, sizeof(old), true);
	(void)mdev_flush_phys_mmu(d);
out_free:
	vfree(ref);
	vfree(got);
	return rc;
}
static const struct kernel_param_ops b1rd_ops = { .set = b1rd_set };
module_param_cb(b1rd_test, &b1rd_ops, NULL, 0200);

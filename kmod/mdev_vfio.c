// SPDX-License-Identifier: MIT
/*
 * mdev_vfio.c - VFIO device ops, GPA pinning, DMA quarantine, local isolation, PF-stop, and mdev sysfs/probe/remove.
 */

#include <linux/sort.h>
#include "vgpu_rs_mdev_internal.h"
#include "vgpu_rs_host_video.h"

static bool mdev_wait_or_run_pf_stop(struct vgpu_rs_dev *d);
static int mdev_release_and_scrub_slice(struct vgpu_rs_dev *d, u32 vm_id, u64 gen,
					struct vgpu_slice_handle *sl,
					bool allow_scrub, ktime_t *out_t0);

bool vgpu_gb202_bar1_ept = true;
module_param_named(gb202_bar1_ept, vgpu_gb202_bar1_ept, bool, 0444);
MODULE_PARM_DESC(gb202_bar1_ept, "Expose sparse [8M..248M) native ReBAR EPT BAR1 on GB202 (set 0 for fully trapped BAR1 fallback; default 1)");

static bool vgpu_bar0_ioeventfd = true;
module_param_named(bar0_ioeventfd, vgpu_bar0_ioeventfd, bool, 0644);
MODULE_PARM_DESC(bar0_ioeventfd, "Handle 32-bit BAR0 VFIO_DEVICE_IOEVENTFD writes in-kernel (default 1; 0 disables)");

static bool g_mdev_driver_registered;

/* -------------------------------------------------------------------------
 * mdev type definitions (512 MiB / 1 / 2 / 4 / 8 GiB real VRAM slices, #101)
 * ------------------------------------------------------------------------- */

#define VGPU_MDEV_MAX_VMS VGPU_FBHEAP_MAX_SLICES

static const char *const g_mdev_sysfs_names[VGPU_MDEV_TYPE_COUNT] = {
	"512m", "1g", "2g", "4g", "8g",
};

/* -------------------------------------------------------------------------
 * IRQ injection helpers
 * ------------------------------------------------------------------------- */

static bool mdev_msix_vec_masked_locked(const struct vgpu_rs_mdev *m, u32 vec)
{
	u32 cap = mdev_msix_cap_off(m);
	u16 msg_ctl = get_unaligned_le16(m->pci_cfg + cap + 2u);

	if (msg_ctl & BIT(14)) /* Function Mask */
		return true;
	if (vec < VGPU_MDEV_MAX_IRQS && (m->msix_table[vec * 4u + 3u] & 1u))
		return true;
	return false;
}

void mdev_msix_flush_pending(struct vgpu_rs_mdev *m)
{
	unsigned long flags;
	u32 max_irqs = mdev_max_irqs(m);
	u32 v;

	spin_lock_irqsave(&m->irq_lock, flags);
	if (m->msix_enabled && m->msix_pba) {
		for (v = 0; v < max_irqs; v++) {
			struct eventfd_ctx *efd;
			if (!(m->msix_pba & BIT_ULL(v)))
				continue;
			if (mdev_msix_vec_masked_locked(m, v))
				continue;
			efd = m->msix_efds[v] ? m->msix_efds[v] : m->msix_efds[0];
			if (!efd)
				continue;
			m->msix_pba &= ~BIT_ULL(v);
			eventfd_signal(efd);
		}
	}
	spin_unlock_irqrestore(&m->irq_lock, flags);
}

void mdev_inject_irq(struct vgpu_rs_mdev *m, u32 vector)
{
	unsigned long flags;
	struct eventfd_ctx *efd = NULL;
	u32 max_irqs = mdev_max_irqs(m);

	spin_lock_irqsave(&m->irq_lock, flags);
	if (m->msix_enabled) {
		u32 target = (vector < max_irqs && m->msix_efds[vector]) ? vector : 0u;
		if (mdev_msix_vec_masked_locked(m, target)) {
			if (target < max_irqs)
				m->msix_pba |= BIT_ULL(target);
			spin_unlock_irqrestore(&m->irq_lock, flags);
			return;
		}
		if (target < max_irqs && m->msix_efds[target])
			efd = m->msix_efds[target];
	} else if (m->msi_enabled && m->msi_efd) {
		efd = m->msi_efd;
	} else if (m->intx_efd) {
		efd = m->intx_efd;
	}
	if (efd)
		eventfd_signal(efd);
	spin_unlock_irqrestore(&m->irq_lock, flags);
}

static void mdev_clear_irqs(struct vgpu_rs_mdev *m)
{
	unsigned long flags;
	struct eventfd_ctx *old_intx, *old_msi;
	struct eventfd_ctx *old_msix[VGPU_MDEV_MAX_IRQS];
	u32 i;

	spin_lock_irqsave(&m->irq_lock, flags);
	old_intx = m->intx_efd;
	m->intx_efd = NULL;
	old_msi = m->msi_efd;
	m->msi_efd = NULL;
	for (i = 0; i < VGPU_MDEV_MAX_IRQS; i++) {
		old_msix[i] = m->msix_efds[i];
		m->msix_efds[i] = NULL;
	}
	m->msix_enabled = false;
	m->msi_enabled = false;
	spin_unlock_irqrestore(&m->irq_lock, flags);

	if (old_intx)
		eventfd_ctx_put(old_intx);
	if (old_msi)
		eventfd_ctx_put(old_msi);
	for (i = 0; i < VGPU_MDEV_MAX_IRQS; i++) {
		if (old_msix[i])
			eventfd_ctx_put(old_msix[i]);
	}
}

/* Acquire and verify the per-PF persistent module + pci_dev reference BEFORE
 * publishing any entry to that PF's quarantine lists (called from VFIO close
 * or dma_unmap while VFIO holds a live module reference, Astra R12 #10). */
static bool mdev_quarantine_ensure_owner(struct vgpu_rs_dev *d)
{
	unsigned long flags;
	bool have_pin;

	if (!d)
		return false;

	spin_lock_irqsave(&d->dma_quarantine_lock, flags);
	have_pin = d->dma_quarantine_mod_pinned;
	if (!d->dma_quarantine_pdev && d->pdev)
		d->dma_quarantine_pdev = pci_dev_get(d->pdev);
	spin_unlock_irqrestore(&d->dma_quarantine_lock, flags);
	if (have_pin)
		return true;

	if (!try_module_get(THIS_MODULE)) {
		pr_err("vgpu_rs: failed to acquire module reference for DMA quarantine\n");
		return false;
	}
	spin_lock_irqsave(&d->dma_quarantine_lock, flags);
	if (d->dma_quarantine_mod_pinned) {
		spin_unlock_irqrestore(&d->dma_quarantine_lock, flags);
		module_put(THIS_MODULE);
		return true;
	}
	d->dma_quarantine_mod_pinned = true;
	spin_unlock_irqrestore(&d->dma_quarantine_lock, flags);
	return true;
}

bool mdev_hw_admitted_locked(struct vgpu_rs_mdev *m)
{
	struct vgpu_rs_dev *d = m ? m->parent : NULL;

	if (!m || !d)
		return false;
	if (m->teardown_quarantined)
		return false;
	if (READ_ONCE(d->pf_fatal_reset) ||
	    READ_ONCE(d->pf_stop_state) != VGPU_PF_STOP_RUNNING)
		return false;
	if (m->rel_fsm && vgpu_release_state(m->rel_fsm) != VGPU_REL_STATE_ACTIVE)
		return false;
	return true;
}

/* Acquire a real driver-owned FOLL_PIN via Linux >= 6.13 folio_add_pins() BEFORE
 * installing any DMA mapping, rejecting reserved/zone-device/zero/unpinned
 * pages upfront so catastrophic PF-stop failure can discharge VFIO's external
 * pin without losing Linux DMA-pin semantics (Astra R11/R12 #10).
 * Kernels < 6.13 lack an exported FOLL_PIN acquisition API for an arbitrary
 * struct page; fail closed instead of downgrading to an ordinary refcount. */
static int mdev_acquire_drv_dma_pin(struct page *page)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
	struct folio *folio;

	if (!page || PageReserved(page) || is_zone_device_page(page))
		return -EOPNOTSUPP;
	folio = page_folio(page);
	if (is_zero_folio(folio) || !folio_maybe_dma_pinned(folio))
		return -EOPNOTSUPP;
	return folio_add_pins(folio, 1);
#else
	(void)page;
	return -EOPNOTSUPP;
#endif
}

static void mdev_release_drv_dma_pin(struct page *page)
{
	if (!page)
		return;
	unpin_user_page(page);
}

static void mdev_release_drv_dma_pins(struct page **pages, unsigned long npages)
{
	if (!pages || !npages)
		return;
	unpin_user_pages(pages, npages);
}

static void mdev_quarantine_pin_entry(struct vgpu_rs_dev *d, struct vgpu_pin_entry *pe)
{
	unsigned long flags;

	spin_lock_irqsave(&d->dma_quarantine_lock, flags);
	list_add_tail(&pe->lnode, &d->dma_quarantined_pins);
	spin_unlock_irqrestore(&d->dma_quarantine_lock, flags);
}

static void mdev_quarantine_run_entry(struct vgpu_rs_dev *d, struct vgpu_run_entry *re)
{
	unsigned long flags;

	spin_lock_irqsave(&d->dma_quarantine_lock, flags);
	list_add_tail(&re->lnode, &d->dma_quarantined_runs);
	spin_unlock_irqrestore(&d->dma_quarantine_lock, flags);
}

static void mdev_quarantine_pt_entry(struct vgpu_rs_dev *d, struct vgpu_pt_node *pt)
{
	unsigned long flags;

	spin_lock_irqsave(&d->dma_quarantine_lock, flags);
	list_add_tail(&pt->lnode, &d->dma_quarantined_pts);
	spin_unlock_irqrestore(&d->dma_quarantine_lock, flags);
}

static void mdev_quarantine_contig_entry(struct vgpu_rs_dev *d, struct vgpu_contig_entry *ce)
{
	unsigned long flags;

	spin_lock_irqsave(&d->dma_quarantine_lock, flags);
	list_add_tail(&ce->lnode, &d->dma_quarantined_contigs);
	spin_unlock_irqrestore(&d->dma_quarantine_lock, flags);
}

static void mdev_alloc_mem_clear_all_locked(struct vgpu_rs_mdev *m);

/* Expects m->chan_lock held (strict lock order: chan_lock -> pt_lock -> pin_lock,
 * Astra Round-2 #4). Drives ReleaseMachine from PreemptConfirmed through SysUnpinned,
 * checking every return code and never repeating already-completed transitions. */
static void mdev_unpin_all_locked(struct vgpu_rs_mdev *m)
{
	struct vgpu_rs_dev *d = m->parent;
	struct vgpu_pin_entry *pe, *pe_tmp;
	struct vgpu_meta_pin_entry *me, *me_tmp;
	struct vgpu_run_entry *re, *re_tmp;
	struct vgpu_pt_node *pt, *pt_tmp;
	struct vgpu_contig_entry *ce, *ce_tmp;

	lockdep_assert_held(&m->chan_lock);

	{
		unsigned long pflags;
		u32 ci;
		bool shadow_fw_confirmed = !m->teardown_quarantined &&
					   !READ_ONCE(d->pf_fatal_reset) &&
					   READ_ONCE(d->pf_stop_state) == VGPU_PF_STOP_RUNNING;

		mutex_lock(&m->pt_lock);
		for (ci = 0; ci < ARRAY_SIZE(m->chans); ci++) {
			if (m->chans[ci].shadow)
				mdev_detach_chan_shadow_locked(m, &m->chans[ci],
							       shadow_fw_confirmed);
		}
		mutex_unlock(&m->pt_lock);
		down_write(&m->inst_wr_sem);
		spin_lock_irqsave(&m->pdb_lock, pflags);
		memset(m->chans, 0, sizeof(m->chans));
		m->chan_hi_water = 0;
		(void)vgpu_pending_inst_reset(&m->pending_inst);
		bitmap_zero(m->inst_pdb_bloom, 4096);
		spin_unlock_irqrestore(&m->pdb_lock, pflags);
		up_write(&m->inst_wr_sem);
		memset(m->tsgs, 0, sizeof(m->tsgs));
		/* Keep set_pd_tbl quarantined across teardown/unpin and NEVER reset
		 * rpc_adm here: failed root teardown must retain unresolved untracked
		 * ALLOC ownership evidence and quarantine rpc_adm explicitly (preserving
		 * untracked identity per Verus spec), while never clearing
		 * unmap_inval_active prematurely (Astra R2-01, R2-02). */
		if (m->set_pd_tbl)
			(void)vgpu_set_pd_quarantine(m->set_pd_tbl);
		if (m->teardown_quarantined && m->rpc_adm) {
			mutex_lock(&m->pin_lock);
			(void)vgpu_rpc_adm_quarantine(m->rpc_adm);
			mdev_rpc_adm_sync_mask_locked(m);
			mutex_unlock(&m->pin_lock);
		}
		mdev_alloc_mem_clear_all_locked(m);
		if (m->fence_q)
			(void)vgpu_fence_queue_reset(m->fence_q);
		memset(m->fence_overlay_seq, 0, sizeof(m->fence_overlay_seq));
		memset(m->fence_unapplied_pt, 0, sizeof(m->fence_unapplied_pt));
		m->mmu_flush_pending = false;
	}

	/* Revoke all host mirror PTEs (including BAR1 sub-aperture and shadow fetch
	 * tables) and flush physical GPU TLB before freeing DMA pages (Astra #9, PR #4). */
	mutex_lock(&m->pt_lock);
	mdev_revoke_shadows_locked(m, true);
	{
		struct vgpu_bar1_slot bslot;
		bool bar1_wr_ok = true;
		if (mdev_bar1_slot_info(d, m->bar1_slot, &bslot)) {
			memset(m->bar1_pd0_cache, 0, (size_t)bslot.pd0_bytes);
			memset(m->bar1_pt_hash, 0, (size_t)bslot.pd0_bytes);
			if (!mdev_zero_bar1_slot_pts_locked(d, &bslot, m->bar1_pd0_cache))
				bar1_wr_ok = false;
		}
		if (!bar1_wr_ok)
			m->teardown_quarantined = true;
	}
	bitmap_zero(m->bar1_4k_bloom, 65536);
	m->bar1_2m_cnt = 0;
	m->bar1_has_mapped_vram = false;
	WRITE_ONCE(m->bar1_has_sys_pt, false);
	smp_store_release(&m->bar1_has_pt_overlap, false);
	list_for_each_entry(pt, &m->pt_list, lnode) {
		if (pt->cpu)
			memset(pt->cpu, 0, 4096);
	}
	wmb();
	if (m->rel_fsm) {
		u32 st = vgpu_release_state(m->rel_fsm);
		if (st == VGPU_REL_STATE_PREEMPT_CONFIRMED) {
			if (vgpu_release_step(m->rel_fsm, VGPU_REL_OP_MARK_LEAVES_CLEARED, 1) != VGPU_OK) {
				(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
				m->teardown_quarantined = true;
			}
		} else if (st < VGPU_REL_STATE_LEAVES_CLEARED || st == VGPU_REL_STATE_QUARANTINED) {
			(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
			m->teardown_quarantined = true;
		}
	}
	{
		bool inv_ok = (!m->teardown_quarantined &&
			       !READ_ONCE(d->pf_fatal_reset) &&
			       READ_ONCE(d->pf_stop_state) == VGPU_PF_STOP_RUNNING &&
			       mdev_flush_phys_mmu(d) == 0);
		unsigned long bflags;

		spin_lock_irqsave(&m->bar1_sync_lock, bflags);
		(void)vgpu_bar1_sync_mark_revoked(&m->bar1_sync, inv_ok ? 1u : 0u);
		spin_unlock_irqrestore(&m->bar1_sync_lock, bflags);
		if (!inv_ok)
			m->teardown_quarantined = true;
		if (m->rel_fsm) {
			if (vgpu_release_state(m->rel_fsm) == VGPU_REL_STATE_LEAVES_CLEARED) {
				if (vgpu_release_step(m->rel_fsm, VGPU_REL_OP_CONFIRM_INVALIDATE,
						      inv_ok ? 1u : 0u) != VGPU_OK)
					m->teardown_quarantined = true;
			}
			if (vgpu_release_state(m->rel_fsm) == VGPU_REL_STATE_TLB_INVALIDATED) {
				if (vgpu_release_step(m->rel_fsm, VGPU_REL_OP_CONFIRM_VAS_FREED,
						      (!m->teardown_quarantined && inv_ok) ? 1u : 0u) != VGPU_OK)
					m->teardown_quarantined = true;
			}
		}
	}

	if (m->teardown_quarantined ||
	    READ_ONCE(d->pf_fatal_reset) ||
	    READ_ONCE(d->pf_stop_state) != VGPU_PF_STOP_RUNNING ||
	    (m->rel_fsm && vgpu_release_is_quarantined(m->rel_fsm))) {
		pr_err("vgpu_rs[vm%u]: teardown quarantined (unconfirmed GPU drain/TLB flush or PF stop) — retaining DMA mappings to prevent UAF\n",
		       m->vm_id);
		mutex_unlock(&m->pt_lock);
		return;
	}

	list_for_each_entry_safe(pt, pt_tmp, &m->pt_list, lnode) {
		hlist_del(&pt->hnode);
		hlist_del(&pt->dma_hnode);
		if (!hlist_unhashed(&pt->page_hnode))
			hlist_del_init(&pt->page_hnode);
		list_del(&pt->lnode);
		mdev_pt_free_shadow_root(d, pt);
		if (pt->cpu)
			dma_free_coherent(&d->pdev->dev, 4096, pt->cpu, pt->dma);
		kfree(pt->gcopy);
		kfree(pt);
	}
	m->vas_fast_epoch++;
	/* Dispose all active/confirmed/unresolved shadow channels BEFORE freeing
	 * the shared shadow_pd0 page so no shadow detach ever touches freed memory. */
	mdev_dispose_all_shadows_locked(m, true, true);
	if (m->shadow_pd0_cpu) {
		dma_free_coherent(&d->pdev->dev, PAGE_SIZE, m->shadow_pd0_cpu, m->shadow_pd0_dma);
		m->shadow_pd0_cpu = NULL;
		m->shadow_pd0_dma = 0;
		kfree(m->shadow_pd0_qnode);
		m->shadow_pd0_qnode = NULL;
		bitmap_zero(m->shadow_slot_bm, VGPU_CE_SHADOW_SLOT_COUNT);
	}
	{
		struct vgpu_ce_staged_pre *spre, *spre_tmp;
		list_for_each_entry_safe(spre, spre_tmp, &m->ce_pre_overlays, lnode) {
			list_del(&spre->lnode);
			kfree(spre->old_data);
			kfree(spre->data);
			kfree(spre);
		}
	}
	m->pt_node_count = 0;
	m->has_sys_pt = false;
	smp_store_release(&m->bar1_has_pt_overlap, false);
	bitmap_zero(m->pt_page_bloom, 65536);
	bitmap_zero(m->bar_pt_bloom, 65536);
	bitmap_zero(m->bar1_pt_bloom, 65536);
	mdev_reset_bar_pt_pages(m);
	{
		unsigned long dflags;
		spin_lock_irqsave(&m->dirty_pt_lock, dflags);
		m->dirty_pt_cnt = 0;
		m->pt_full_resync = true;
		spin_unlock_irqrestore(&m->dirty_pt_lock, dflags);
	}
	atomic_inc(&m->va_tlb_gen);
	atomic_inc(&m->bar_tlb_gen);
	atomic_set(&m->pt_vram_dirty, 1);
	mutex_unlock(&m->pt_lock);

	mutex_lock(&m->pin_lock);
	list_for_each_entry_safe(pe, pe_tmp, &m->pin_list, lnode) {
		rb_erase(&pe->rb, &m->pin_rb);
		hlist_del(&pe->hnode);
		list_del(&pe->lnode);
		dma_unmap_page(&d->pdev->dev, pe->dma, PAGE_SIZE, DMA_BIDIRECTIONAL);
		mdev_release_drv_dma_pin(pe->page);
		vfio_unpin_pages(&m->vdev, pe->iova, 1);
		kfree(pe);
	}
	m->pin_rb = RB_ROOT;
	m->pin_count = 0;
	list_for_each_entry_safe(re, re_tmp, &m->run_list, lnode) {
		u32 off = 0;
		rb_erase(&re->rb, &m->run_rb);
		if (re->is_var_run)
			list_del(&re->vnode);
		else
			hlist_del(&re->hnode);
		list_del(&re->lnode);
		dma_unmap_sgtable(&d->pdev->dev, &re->sgt, DMA_BIDIRECTIONAL, 0);
		sg_free_table(&re->sgt);
		if (re->pages && re->npages > 0u)
			mdev_release_drv_dma_pins(re->pages, re->npages);
		while (off < re->npages) {
			u32 step = min_t(u32, re->npages - off, 512u);
			vfio_unpin_pages(&m->vdev, re->iova + ((u64)off << 12), step);
			off += step;
		}
		kvfree(re->pages);
		kfree(re);
	}
	m->run_rb = RB_ROOT;
	m->run_count = 0;
	m->var_run_count = 0;
	list_for_each_entry_safe(re, re_tmp, &m->alias_run_list, lnode) {
		u32 off = 0;
		list_del(&re->lnode);
		dma_unmap_sgtable(&d->pdev->dev, &re->sgt, DMA_BIDIRECTIONAL, 0);
		sg_free_table(&re->sgt);
		if (re->pages && re->npages > 0u)
			mdev_release_drv_dma_pins(re->pages, re->npages);
		while (off < re->npages) {
			u32 step = min_t(u32, re->npages - off, 512u);
			vfio_unpin_pages(&m->vdev, re->iova + ((u64)off << 12), step);
			off += step;
		}
		kvfree(re->pages);
		kfree(re);
	}
	m->alias_run_count = 0;
	memset(m->run_fail, 0, sizeof(m->run_fail));
	list_for_each_entry_safe(ce, ce_tmp, &m->contig_list, lnode) {
		list_del(&ce->lnode);
		if (ce->cpu)
			dma_free_coherent(&d->pdev->dev, ce->size, ce->cpu, ce->dma);
		kfree(ce);
	}
	m->contig_buf_count = 0;
	list_for_each_entry_safe(me, me_tmp, &m->meta_pin_list, lnode) {
		rb_erase(&me->rb, &m->meta_pin_rb);
		hlist_del(&me->hnode);
		list_del(&me->lnode);
		vfio_unpin_pages(&m->vdev, me->iova, 1);
		kfree(me);
	}
	m->meta_pin_rb = RB_ROOT;
	m->meta_pin_count = 0;
	mutex_unlock(&m->pin_lock);
	if (m->rel_fsm && vgpu_release_state(m->rel_fsm) == VGPU_REL_STATE_VAS_FREED) {
		if (vgpu_release_step(m->rel_fsm, VGPU_REL_OP_MARK_SYS_UNPINNED, 1) != VGPU_OK) {
			(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
			m->teardown_quarantined = true;
		}
	}
}

static u32 mdev_alloc_mem_ho_hash(u32 hc, u32 ho)
{
	return ((hc ^ (ho * 0x9e3779b1u)) >> 4) & 4095u;
}

static u32 mdev_alloc_mem_hp_hash(u32 hc, u32 hp)
{
	return ((hc ^ (hp * 0x9e3779b1u)) >> 4) & 255u;
}

static inline u64 vgpu_am_node_hi(struct vgpu_alloc_mem_entry *ae)
{
	return ae->hi;
}

RB_DECLARE_CALLBACKS_MAX(static, vgpu_am_rb_cb, struct vgpu_alloc_mem_entry, rb,
			 u64, subtree_max_hi, vgpu_am_node_hi);

void mdev_alloc_mem_insert_locked(struct vgpu_rs_mdev *m, struct vgpu_alloc_mem_entry *ae)
{
	struct rb_node **link = &m->alloc_mem_rb.rb_node;
	struct rb_node *parent = NULL;

	lockdep_assert_held(&m->chan_lock);
	ae->subtree_max_hi = ae->hi;
	while (*link) {
		struct vgpu_alloc_mem_entry *cur =
			rb_entry(*link, struct vgpu_alloc_mem_entry, rb);
		parent = *link;
		if (ae->hi > cur->subtree_max_hi)
			cur->subtree_max_hi = ae->hi;
		if (ae->lo < cur->lo)
			link = &(*link)->rb_left;
		else
			link = &(*link)->rb_right;
	}
	rb_link_node(&ae->rb, parent, link);
	rb_insert_augmented(&ae->rb, &m->alloc_mem_rb, &vgpu_am_rb_cb);
	hlist_add_head(&ae->ho_hnode, &m->alloc_mem_ht[mdev_alloc_mem_ho_hash(ae->hc, ae->ho)]);
	hlist_add_head(&ae->hp_hnode, &m->alloc_mem_hp_ht[mdev_alloc_mem_hp_hash(ae->hc, ae->hp)]);
	list_add_tail(&ae->lnode, &m->alloc_mem_list);
	m->alloc_mem_count++;
}

void mdev_alloc_mem_remove_locked(struct vgpu_rs_mdev *m, struct vgpu_alloc_mem_entry *ae)
{
	lockdep_assert_held(&m->chan_lock);
	rb_erase_augmented(&ae->rb, &m->alloc_mem_rb, &vgpu_am_rb_cb);
	hlist_del(&ae->ho_hnode);
	hlist_del(&ae->hp_hnode);
	list_del(&ae->lnode);
	if (m->alloc_mem_count > 0u)
		m->alloc_mem_count--;
}

struct vgpu_alloc_mem_entry *mdev_alloc_mem_find_locked(struct vgpu_rs_mdev *m, u32 hc, u32 ho)
{
	u32 bkt = mdev_alloc_mem_ho_hash(hc, ho);
	struct vgpu_alloc_mem_entry *ae;

	lockdep_assert_held(&m->chan_lock);
	hlist_for_each_entry(ae, &m->alloc_mem_ht[bkt], ho_hnode) {
		if (ae->hc == hc && ae->ho == ho)
			return ae;
	}
	return NULL;
}

static void mdev_alloc_mem_clear_all_locked(struct vgpu_rs_mdev *m)
{
	struct vgpu_alloc_mem_entry *ae, *ae_tmp;
	u32 hi;

	lockdep_assert_held(&m->chan_lock);
	list_for_each_entry_safe(ae, ae_tmp, &m->alloc_mem_list, lnode) {
		list_del(&ae->lnode);
		kfree(ae);
	}
	for (hi = 0; hi < ARRAY_SIZE(m->alloc_mem_ht); hi++)
		INIT_HLIST_HEAD(&m->alloc_mem_ht[hi]);
	for (hi = 0; hi < ARRAY_SIZE(m->alloc_mem_hp_ht); hi++)
		INIT_HLIST_HEAD(&m->alloc_mem_hp_ht[hi]);
	m->alloc_mem_rb = RB_ROOT;
	m->alloc_mem_count = 0u;
}

/* O(log N + K) augmented interval-tree search collecting ALLOC_MEMORY entries
 * whose exact pinned GPA ranges overlap [rel_lo .. rel_hi). */
static u32 mdev_alloc_mem_collect_overlaps_locked(struct vgpu_rs_mdev *m,
						  u64 rel_lo, u64 rel_hi,
						  struct vgpu_alloc_mem_entry **out,
						  u32 cap)
{
	struct rb_node *stk[64];
	u32 top = 0, cnt = 0;

	lockdep_assert_held(&m->chan_lock);
	if (!m->alloc_mem_rb.rb_node)
		return 0;
	stk[top++] = m->alloc_mem_rb.rb_node;
	while (top > 0 && cnt < cap) {
		struct rb_node *n = stk[--top];
		struct vgpu_alloc_mem_entry *ae =
			rb_entry(n, struct vgpu_alloc_mem_entry, rb);

		if (ae->subtree_max_hi <= rel_lo)
			continue;
		if (n->rb_right && ae->lo < rel_hi && top < ARRAY_SIZE(stk)) {
			struct vgpu_alloc_mem_entry *rc =
				rb_entry(n->rb_right, struct vgpu_alloc_mem_entry, rb);
			if (rc->subtree_max_hi > rel_lo)
				stk[top++] = n->rb_right;
		}
		if (n->rb_left && top < ARRAY_SIZE(stk)) {
			struct vgpu_alloc_mem_entry *lc =
				rb_entry(n->rb_left, struct vgpu_alloc_mem_entry, rb);
			if (lc->subtree_max_hi > rel_lo)
				stk[top++] = n->rb_left;
		}
		if (mdev_interval_overlaps(ae->lo, ae->hi, rel_lo, rel_hi)) {
			bool ov = false;
			if (ae->pin_ovf || ae->pin_cnt == 0u) {
				ov = true;
			} else {
				u32 pk;
				for (pk = 0; pk < ae->pin_cnt && pk < ARRAY_SIZE(ae->pin_lo); pk++) {
					if (mdev_interval_overlaps(ae->pin_lo[pk], ae->pin_hi[pk],
								   rel_lo, rel_hi)) {
						ov = true;
						break;
					}
				}
			}
			if (ov)
				out[cnt++] = ae;
		}
	}
	return cnt;
}

/* O(log N) disjoint interval RB-tree helpers under pin_lock */
struct vgpu_run_entry *mdev_run_rb_find_locked(struct vgpu_rs_mdev *m, u64 iova)
{
	struct rb_node *n = m->run_rb.rb_node;

	lockdep_assert_held(&m->pin_lock);
	while (n) {
		struct vgpu_run_entry *re = rb_entry(n, struct vgpu_run_entry, rb);
		u64 r_end = re->iova + ((u64)re->npages << 12);

		if (iova < re->iova)
			n = n->rb_left;
		else if (iova >= r_end)
			n = n->rb_right;
		else
			return re;
	}
	return NULL;
}

static struct vgpu_run_entry *mdev_run_rb_first_overlap_locked(struct vgpu_rs_mdev *m,
							       u64 lo, u64 hi)
{
	struct rb_node *n = m->run_rb.rb_node;
	struct vgpu_run_entry *best = NULL;

	lockdep_assert_held(&m->pin_lock);
	while (n) {
		struct vgpu_run_entry *re = rb_entry(n, struct vgpu_run_entry, rb);
		u64 r_end = re->iova + ((u64)re->npages << 12);

		if (r_end > lo) {
			if (re->iova < hi)
				best = re;
			n = n->rb_left;
		} else {
			n = n->rb_right;
		}
	}
	return best;
}

static bool mdev_run_rb_overlaps_locked(struct vgpu_rs_mdev *m, u64 lo, u64 hi)
{
	return mdev_run_rb_first_overlap_locked(m, lo, hi) != NULL;
}

static void mdev_run_rb_insert_locked(struct vgpu_rs_mdev *m, struct vgpu_run_entry *re)
{
	struct rb_node **link = &m->run_rb.rb_node;
	struct rb_node *parent = NULL;

	lockdep_assert_held(&m->pin_lock);
	while (*link) {
		struct vgpu_run_entry *cur = rb_entry(*link, struct vgpu_run_entry, rb);
		parent = *link;
		if (re->iova < cur->iova)
			link = &(*link)->rb_left;
		else
			link = &(*link)->rb_right;
	}
	rb_link_node(&re->rb, parent, link);
	rb_insert_color(&re->rb, &m->run_rb);
}

static struct vgpu_pin_entry *mdev_pin_rb_first_overlap_locked(struct vgpu_rs_mdev *m,
							       u64 lo, u64 hi)
{
	struct rb_node *n = m->pin_rb.rb_node;
	struct vgpu_pin_entry *best = NULL;

	lockdep_assert_held(&m->pin_lock);
	while (n) {
		struct vgpu_pin_entry *pe = rb_entry(n, struct vgpu_pin_entry, rb);

		if (pe->iova + PAGE_SIZE > lo) {
			if (pe->iova < hi)
				best = pe;
			n = n->rb_left;
		} else {
			n = n->rb_right;
		}
	}
	return best;
}

static bool mdev_pin_rb_overlaps_locked(struct vgpu_rs_mdev *m, u64 lo, u64 hi)
{
	return mdev_pin_rb_first_overlap_locked(m, lo, hi) != NULL;
}

static void mdev_pin_rb_insert_locked(struct vgpu_rs_mdev *m, struct vgpu_pin_entry *pe)
{
	struct rb_node **link = &m->pin_rb.rb_node;
	struct rb_node *parent = NULL;

	lockdep_assert_held(&m->pin_lock);
	while (*link) {
		struct vgpu_pin_entry *cur = rb_entry(*link, struct vgpu_pin_entry, rb);
		parent = *link;
		if (pe->iova < cur->iova)
			link = &(*link)->rb_left;
		else
			link = &(*link)->rb_right;
	}
	rb_link_node(&pe->rb, parent, link);
	rb_insert_color(&pe->rb, &m->pin_rb);
}

static struct vgpu_meta_pin_entry *mdev_meta_pin_rb_first_overlap_locked(struct vgpu_rs_mdev *m,
									 u64 lo, u64 hi)
{
	struct rb_node *n = m->meta_pin_rb.rb_node;
	struct vgpu_meta_pin_entry *best = NULL;

	lockdep_assert_held(&m->pin_lock);
	while (n) {
		struct vgpu_meta_pin_entry *me = rb_entry(n, struct vgpu_meta_pin_entry, rb);

		if (me->iova + PAGE_SIZE > lo) {
			if (me->iova < hi)
				best = me;
			n = n->rb_left;
		} else {
			n = n->rb_right;
		}
	}
	return best;
}

void mdev_meta_pin_rb_insert_locked(struct vgpu_rs_mdev *m, struct vgpu_meta_pin_entry *me)
{
	struct rb_node **link = &m->meta_pin_rb.rb_node;
	struct rb_node *parent = NULL;

	lockdep_assert_held(&m->pin_lock);
	while (*link) {
		struct vgpu_meta_pin_entry *cur = rb_entry(*link, struct vgpu_meta_pin_entry, rb);
		parent = *link;
		if (me->iova < cur->iova)
			link = &(*link)->rb_left;
		else
			link = &(*link)->rb_right;
	}
	rb_link_node(&me->rb, parent, link);
	rb_insert_color(&me->rb, &m->meta_pin_rb);
}

void mdev_meta_pin_rb_erase_locked(struct vgpu_rs_mdev *m, struct vgpu_meta_pin_entry *me)
{
	lockdep_assert_held(&m->pin_lock);
	rb_erase(&me->rb, &m->meta_pin_rb);
}

int mdev_pin_gpa_ex(struct vgpu_rs_mdev *m, u64 gpa, u64 *out_dma,
			   bool *out_in_2m_run, bool record_alloc)
{
	struct vgpu_rs_dev *d = m->parent;
	u64 iova = gpa & ~0xfffULL;
	u64 pg_off = gpa & 0xfffULL;
	u64 base2m = iova & ~0x1fffffULL;
	u32 rbkt = (u32)(((base2m >> 21) ^ (base2m >> 29)) & 255ULL);
	u32 bkt = (u32)((iova >> 12) & 1023u);
	struct vgpu_run_entry *re;
	struct vgpu_pin_entry *pe;
	struct page *pg = NULL;
	dma_addr_t dma;
	int rc;

	if (atomic_read(&m->open_count) <= 0 ||
	    READ_ONCE(m->teardown_quarantined) ||
	    READ_ONCE(d->pf_fatal_reset) ||
	    READ_ONCE(d->pf_stop_state) != VGPU_PF_STOP_RUNNING)
		return -ENODEV;

	mutex_lock(&m->pin_lock);
	/* Reject new pins overlapping an active VFIO unmap invalidation window (Astra R8 #10). */
	if (mdev_rpc_unmap_inval_active(m) &&
	    mdev_interval_overlaps(iova, iova + PAGE_SIZE,
				   m->unmap_inval_lo, m->unmap_inval_hi)) {
		mutex_unlock(&m->pin_lock);
		return -EBUSY;
	}
	/* Fast path 1: O(1) hit in aligned 2 MiB coalesced IOMMU run cache */
	hlist_for_each_entry(re, &m->run_ht[rbkt], hnode) {
		if (re->iova == base2m && re->npages == 512u) {
			if (record_alloc && mdev_rpc_alloc_inflight(m))
				mdev_rpc_note_alloc_sys_range_locked(m, iova, PAGE_SIZE);
			else if (record_alloc && mdev_rpc_ctrl_inflight(m))
				mdev_rpc_note_ctrl_sys_range_locked(m, iova, PAGE_SIZE);
			*out_dma = (u64)re->dma + (gpa - base2m);
			if (out_in_2m_run)
				*out_in_2m_run = true;
			mutex_unlock(&m->pin_lock);
			return 0;
		}
	}
	/* Fast path 1b: O(log N) hit in IOMMU-coalesced span RB-tree (0FB / virtio-iommu) */
	if (m->var_run_count > 0u) {
		re = mdev_run_rb_find_locked(m, iova);
		if (re) {
			u64 r_end = re->iova + ((u64)re->npages << 12);
			if (record_alloc && mdev_rpc_alloc_inflight(m))
				mdev_rpc_note_alloc_sys_range_locked(m, iova, PAGE_SIZE);
			else if (record_alloc && mdev_rpc_ctrl_inflight(m))
				mdev_rpc_note_ctrl_sys_range_locked(m, iova, PAGE_SIZE);
			*out_dma = (u64)re->dma + (gpa - re->iova);
			if (out_in_2m_run)
				*out_in_2m_run = (re->iova <= base2m &&
						  r_end >= base2m + (2ULL << 20));
			mutex_unlock(&m->pin_lock);
			return 0;
		}
	}
	/* Fast path 2: O(1) hit in 4 KiB fallback page cache */
	hlist_for_each_entry(pe, &m->pin_ht[bkt], hnode) {
		if (pe->iova == iova) {
			if (record_alloc && mdev_rpc_alloc_inflight(m))
				mdev_rpc_note_alloc_sys_range_locked(m, iova, PAGE_SIZE);
			else if (record_alloc && mdev_rpc_ctrl_inflight(m))
				mdev_rpc_note_ctrl_sys_range_locked(m, iova, PAGE_SIZE);
			*out_dma = (u64)pe->dma + pg_off;
			if (out_in_2m_run)
				*out_in_2m_run = false;
			mutex_unlock(&m->pin_lock);
			return 0;
		}
	}

	/* Slow path A: lazily pin and IOMMU-coalesce the enclosing aligned 2 MiB
	 * guest RAM block via dma_map_sgtable so AMD-Vi/VT-d installs a single
	 * contiguous ascending 2 MiB IOVA (and 2 MiB IOMMU hugepage on THP RAM).
	 * Skip on 0FB guests (which use virtio-iommu dynamic 4 KiB IOVA packing so
	 * speculative 2 MiB pinning would entangle ephemeral DMA unmaps with
	 * unrelated channel buffers), when overlapping an existing run_rb span, or
	 * when overlapping an active VFIO unmap invalidation window (Astra R8 #10). */
	if (!mdev_is_zero_fb(m) &&
	    m->run_fail[(base2m >> 21) & (ARRAY_SIZE(m->run_fail) - 1u)] != (base2m | 1ULL) &&
	    !mdev_run_rb_overlaps_locked(m, base2m, base2m + (2ULL << 20)) &&
	    !(mdev_rpc_unmap_inval_active(m) &&
	      mdev_interval_overlaps(base2m, base2m + (2ULL << 20),
				     m->unmap_inval_lo, m->unmap_inval_hi))) {
		struct page **pages = kmalloc_array(512u, sizeof(struct page *), GFP_KERNEL);
		u32 pinned = 0;

		if (pages) {
			while (pinned < 512u) {
				rc = vfio_pin_pages(&m->vdev, base2m + ((u64)pinned << 12),
						    512u - pinned,
						    IOMMU_READ | IOMMU_WRITE,
						    pages + pinned);
				if (rc <= 0)
					break;
				pinned += (u32)rc;
			}
			if (pinned == 512u) {
				u32 drv_pinned = 0;

				while (drv_pinned < 512u) {
					if (mdev_acquire_drv_dma_pin(pages[drv_pinned]) != 0)
						break;
					drv_pinned++;
				}
				if (drv_pinned == 512u) {
					re = kzalloc(sizeof(*re), GFP_KERNEL);
					if (re) {
						rc = sg_alloc_table_from_pages(&re->sgt, pages, 512u, 0,
									       2UL << 20, GFP_KERNEL);
						if (!rc) {
							rc = dma_map_sgtable(&d->pdev->dev, &re->sgt,
									     DMA_BIDIRECTIONAL, 0);
							if (!rc) {
								dma = sg_dma_address(re->sgt.sgl);
								if (re->sgt.nents == 1 &&
								    sg_dma_len(re->sgt.sgl) == (2u << 20) &&
								    ((u64)dma & 0xfffULL) == 0ULL &&
								    ((u64)dma >> 56) == 0ULL) {
									re->iova = base2m;
									re->npages = 512u;
									re->pages = pages;
									re->dma = dma;
									hlist_add_head(&re->hnode, &m->run_ht[rbkt]);
									list_add_tail(&re->lnode, &m->run_list);
									mdev_run_rb_insert_locked(m, re);
									m->run_count++;
									if (record_alloc && mdev_rpc_alloc_inflight(m))
										mdev_rpc_note_alloc_sys_range_locked(m, iova, PAGE_SIZE);
									else if (record_alloc && mdev_rpc_ctrl_inflight(m))
										mdev_rpc_note_ctrl_sys_range_locked(m, iova, PAGE_SIZE);
									*out_dma = (u64)dma + (gpa - base2m);
									if (out_in_2m_run)
										*out_in_2m_run = true;
									mutex_unlock(&m->pin_lock);
									atomic64_inc(&m->prof_large_sys_ok);
									return 0;
								}
								/* Without IOMMU translation scattered 4 KiB pages do not coalesce;
								 * remember this 2 MiB block so subsequent 4 KiB pins skip the probe. */
								m->run_fail[(base2m >> 21) & (ARRAY_SIZE(m->run_fail) - 1u)] = base2m | 1ULL;
								dma_unmap_sgtable(&d->pdev->dev, &re->sgt,
										  DMA_BIDIRECTIONAL, 0);
							}
							sg_free_table(&re->sgt);
						}
						kfree(re);
					}
				}
				if (drv_pinned > 0u)
					mdev_release_drv_dma_pins(pages, drv_pinned);
			}
			if (pinned > 0)
				vfio_unpin_pages(&m->vdev, base2m, pinned);
			kfree(pages);
			atomic64_inc(&m->prof_large_sys_fallback);
		}
	}

	/* Slow path B: 4 KiB single-page fallback (e.g. near guest MMIO holes) */
	rc = vfio_pin_pages(&m->vdev, iova, 1, IOMMU_READ | IOMMU_WRITE, &pg);
	if (rc != 1 || !pg) {
		mutex_unlock(&m->pin_lock);
		return rc < 0 ? rc : -EFAULT;
	}
	rc = mdev_acquire_drv_dma_pin(pg);
	if (rc) {
		vfio_unpin_pages(&m->vdev, iova, 1);
		mutex_unlock(&m->pin_lock);
		return rc;
	}
	dma = dma_map_page(&d->pdev->dev, pg, 0, PAGE_SIZE, DMA_BIDIRECTIONAL);
	if (dma_mapping_error(&d->pdev->dev, dma)) {
		mdev_release_drv_dma_pin(pg);
		vfio_unpin_pages(&m->vdev, iova, 1);
		mutex_unlock(&m->pin_lock);
		return -EIO;
	}
	pe = kzalloc(sizeof(*pe), GFP_KERNEL);
	if (!pe) {
		dma_unmap_page(&d->pdev->dev, dma, PAGE_SIZE, DMA_BIDIRECTIONAL);
		mdev_release_drv_dma_pin(pg);
		vfio_unpin_pages(&m->vdev, iova, 1);
		mutex_unlock(&m->pin_lock);
		return -ENOMEM;
	}
	pe->iova = iova;
	pe->page = pg;
	pe->dma = dma;
	hlist_add_head(&pe->hnode, &m->pin_ht[bkt]);
	list_add_tail(&pe->lnode, &m->pin_list);
	mdev_pin_rb_insert_locked(m, pe);
	m->pin_count++;
	if (record_alloc && mdev_rpc_alloc_inflight(m))
		mdev_rpc_note_alloc_sys_range_locked(m, iova, PAGE_SIZE);
	else if (record_alloc && mdev_rpc_ctrl_inflight(m))
		mdev_rpc_note_ctrl_sys_range_locked(m, iova, PAGE_SIZE);
	*out_dma = (u64)dma + pg_off;
	if (out_in_2m_run)
		*out_in_2m_run = false;
	mutex_unlock(&m->pin_lock);
	return 0;
}

int mdev_pin_gpa(struct vgpu_rs_mdev *m, u64 gpa, u64 *out_dma)
{
	return mdev_pin_gpa_ex(m, gpa, out_dma, NULL, false);
}

int mdev_pin_gpa_alloc(struct vgpu_rs_mdev *m, u64 gpa, u64 *out_dma)
{
	return mdev_pin_gpa_ex(m, gpa, out_dma, NULL, true);
}

int mdev_alloc_host_inst(struct vgpu_rs_mdev *m, u64 gpa, u64 size, u64 *out_dma)
{
	struct vgpu_rs_dev *d = m ? m->parent : NULL;
	struct vgpu_contig_entry *ce;
	size_t alloc_sz;
	void *cpu;
	dma_addr_t dma = 0;

	(void)gpa;
	if (!m || !d || !d->pdev || !out_dma || !gpa || !size || size > (1ULL << 20))
		return -EINVAL;
	mutex_lock(&m->pin_lock);
	if (m->contig_buf_count >= VGPU_MDEV_MAX_CONTIG_BUFS ||
	    m->rpc_alloc_host_inst_cnt >= ARRAY_SIZE(m->rpc_alloc_host_inst_dma)) {
		mutex_unlock(&m->pin_lock);
		return -ENOSPC;
	}
	mutex_unlock(&m->pin_lock);

	alloc_sz = PAGE_ALIGN((size_t)size);
	cpu = dma_alloc_coherent(&d->pdev->dev, alloc_sz, &dma, GFP_KERNEL);
	if (!cpu)
		return -ENOMEM;
	/* Build hardware RAMIN/RAMFC strictly from zero (never copy untrusted guest
	 * bytes that could smuggle subcontext PDBs or SC_PDB_VALID). Mark all 64
	 * subcontext PDB entries INVALID (0x1 at 0x2a0 + i*16) when size covers RAMIN. */
	memset(cpu, 0, alloc_sz);
	mdev_ramin_mem_invalidate_pdbs(cpu, alloc_sz, false);
	ce = kzalloc(sizeof(*ce), GFP_KERNEL);
	if (!ce) {
		dma_free_coherent(&d->pdev->dev, alloc_sz, cpu, dma);
		return -ENOMEM;
	}
	ce->cpu = cpu;
	ce->dma = dma;
	ce->size = alloc_sz;
	mutex_lock(&m->pin_lock);
	if (m->contig_buf_count >= VGPU_MDEV_MAX_CONTIG_BUFS ||
	    m->rpc_alloc_host_inst_cnt >= ARRAY_SIZE(m->rpc_alloc_host_inst_dma)) {
		mutex_unlock(&m->pin_lock);
		kfree(ce);
		dma_free_coherent(&d->pdev->dev, alloc_sz, cpu, dma);
		return -ENOSPC;
	}
	list_add_tail(&ce->lnode, &m->contig_list);
	m->contig_buf_count++;
	m->rpc_alloc_host_inst_dma[m->rpc_alloc_host_inst_cnt++] = (u64)dma;
	mutex_unlock(&m->pin_lock);
	*out_dma = (u64)dma;
	return 0;
}

void mdev_free_contig_by_dma(struct vgpu_rs_mdev *m, u64 dma)
{
	struct vgpu_rs_dev *d = m ? m->parent : NULL;
	struct vgpu_contig_entry *ce, *tmp, *found = NULL;

	if (!m || !d || !d->pdev || !dma)
		return;
	mutex_lock(&m->pin_lock);
	list_for_each_entry_safe(ce, tmp, &m->contig_list, lnode) {
		if ((u64)ce->dma == dma) {
			list_del(&ce->lnode);
			if (m->contig_buf_count > 0u)
				m->contig_buf_count--;
			found = ce;
			break;
		}
	}
	mutex_unlock(&m->pin_lock);
	if (found) {
		dma_free_coherent(&d->pdev->dev, found->size, found->cpu, found->dma);
		kfree(found);
	}
}

void *mdev_find_contig_cpu_by_dma(struct vgpu_rs_mdev *m, u64 dma, size_t *out_sz)
{
	struct vgpu_contig_entry *ce;
	void *cpu = NULL;

	if (!m || !dma)
		return NULL;
	mutex_lock(&m->pin_lock);
	list_for_each_entry(ce, &m->contig_list, lnode) {
		if ((u64)ce->dma == dma) {
			cpu = ce->cpu;
			if (out_sz)
				*out_sz = ce->size;
			break;
		}
	}
	mutex_unlock(&m->pin_lock);
	return cpu;
}

void mdev_free_contig_list(struct vgpu_rs_mdev *m, struct list_head *list)
{
	struct vgpu_rs_dev *d = m ? m->parent : NULL;
	struct vgpu_contig_entry *ce, *tmp;

	if (!m || !d || !d->pdev || !list)
		return;
	list_for_each_entry_safe(ce, tmp, list, lnode) {
		list_del(&ce->lnode);
		dma_free_coherent(&d->pdev->dev, ce->size, ce->cpu, ce->dma);
		kfree(ce);
	}
}

void mdev_restore_contig_list(struct vgpu_rs_mdev *m, struct list_head *list)
{
	struct vgpu_contig_entry *ce, *tmp;

	if (!m || !list || list_empty(list))
		return;
	mutex_lock(&m->pin_lock);
	list_for_each_entry_safe(ce, tmp, list, lnode) {
		list_move_tail(&ce->lnode, &m->contig_list);
		m->contig_buf_count++;
	}
	mutex_unlock(&m->pin_lock);
}

void mdev_free_alias_run_list(struct vgpu_rs_mdev *m, struct list_head *list)
{
	struct vgpu_rs_dev *d = m ? m->parent : NULL;
	struct vgpu_run_entry *re, *tmp;

	if (!d || !list)
		return;
	list_for_each_entry_safe(re, tmp, list, lnode) {
		u32 off = 0;

		list_del(&re->lnode);
		dma_unmap_sgtable(&d->pdev->dev, &re->sgt, DMA_BIDIRECTIONAL, 0);
		sg_free_table(&re->sgt);
		if (re->pages && re->npages > 0u)
			mdev_release_drv_dma_pins(re->pages, re->npages);
		while (off < re->npages) {
			u32 step = min_t(u32, re->npages - off, 512u);
			vfio_unpin_pages(&m->vdev, re->iova + ((u64)off << 12), step);
			off += step;
		}
		kvfree(re->pages);
		kfree(re);
	}
}

void mdev_restore_alias_run_list(struct vgpu_rs_mdev *m, struct list_head *list)
{
	struct vgpu_run_entry *re, *tmp;

	if (!m || !list || list_empty(list))
		return;
	mutex_lock(&m->pin_lock);
	list_for_each_entry_safe(re, tmp, list, lnode) {
		list_move_tail(&re->lnode, &m->alias_run_list);
		m->alias_run_count++;
	}
	mutex_unlock(&m->pin_lock);
}

void mdev_mark_contig_dup_shared(struct vgpu_rs_mdev *m, u32 hc, u32 ho)
{
	struct vgpu_contig_entry *ce;
	struct vgpu_run_entry *re;

	if (!m || !hc || !ho)
		return;
	mutex_lock(&m->pin_lock);
	list_for_each_entry(ce, &m->contig_list, lnode) {
		if (ce->owned_by_obj && ce->owner_hc == hc &&
		    (ce->owner_ho == ho || (ce->owner_hp != 0u && ce->owner_hp == ho)))
			ce->pinned_until_teardown = true;
	}
	list_for_each_entry(re, &m->alias_run_list, lnode) {
		if (re->owned_by_obj && re->owner_hc == hc &&
		    (re->owner_ho == ho || (re->owner_hp != 0u && re->owner_hp == ho))) {
			re->pinned_until_teardown = true;
			re->owned_by_obj = false;
			re->owner_is_chan = false;
		}
	}
	mutex_unlock(&m->pin_lock);
}

void mdev_commit_rpc_bounces_locked(struct vgpu_rs_mdev *m, u64 tx_id)
{
	struct vgpu_contig_entry *ce;
	struct vgpu_run_entry *re;

	lockdep_assert_held(&m->pin_lock);
	if (!m || !tx_id)
		return;
	list_for_each_entry(ce, &m->contig_list, lnode) {
		if (!ce->committed && ce->owner_tx_id == tx_id)
			ce->committed = true;
	}
	list_for_each_entry(re, &m->alias_run_list, lnode) {
		if (!re->committed && re->owner_tx_id == tx_id)
			re->committed = true;
	}
}

void mdev_finalize_rpc_bounces(struct vgpu_rs_mdev *m, u64 tx_id,
			       bool rollback, bool ambiguous)
{
	struct vgpu_contig_entry *ce, *tmp;
	struct vgpu_run_entry *re, *re_tmp;
	LIST_HEAD(rb_list);
	LIST_HEAD(rb_aliases);

	if (!m || !tx_id)
		return;
	mutex_lock(&m->pin_lock);
	list_for_each_entry_safe(ce, tmp, &m->contig_list, lnode) {
		if (ce->committed || ce->owner_tx_id != tx_id)
			continue;
		if (rollback) {
			list_move_tail(&ce->lnode, &rb_list);
			if (m->contig_buf_count > 0u)
				m->contig_buf_count--;
		} else {
			ce->committed = true;
			if (ambiguous)
				ce->pinned_until_teardown = true;
		}
	}
	list_for_each_entry_safe(re, re_tmp, &m->alias_run_list, lnode) {
		if (re->committed || re->owner_tx_id != tx_id)
			continue;
		if (rollback) {
			list_move_tail(&re->lnode, &rb_aliases);
			if (m->alias_run_count > 0u)
				m->alias_run_count--;
		} else {
			re->committed = true;
			if (ambiguous) {
				re->pinned_until_teardown = true;
				re->owned_by_obj = false;
				re->owner_is_chan = false;
			}
		}
	}
	mutex_unlock(&m->pin_lock);
	if (!list_empty(&rb_list))
		mdev_free_contig_list(m, &rb_list);
	if (!list_empty(&rb_aliases))
		mdev_free_alias_run_list(m, &rb_aliases);
}

void mdev_collect_free_alias_runs_locked(struct vgpu_rs_mdev *m, u32 hr, u32 ho,
					 bool is_root_free,
					 const u32 *cascade_hos, u32 cascade_cnt,
					 struct list_head *out_list)
{
	struct vgpu_run_entry *re, *tmp;

	lockdep_assert_held(&m->chan_lock);
	if (!m || !hr || !out_list)
		return;
	mutex_lock(&m->pin_lock);
	list_for_each_entry_safe(re, tmp, &m->alias_run_list, lnode) {
		bool match = false;

		if (!re->owned_by_obj || !re->committed || re->pinned_until_teardown)
			continue;
		if (re->owner_hc != hr)
			continue;
		if (is_root_free) {
			match = true;
		} else if (ho != 0u) {
			if (re->owner_ho == ho ||
			    (re->owner_hp != 0u && re->owner_hp == ho)) {
				match = true;
			} else if (cascade_hos && cascade_cnt > 0u) {
				u32 i;
				for (i = 0; i < cascade_cnt; i++) {
					u32 cho = cascade_hos[i];
					if (cho != 0u &&
					    (re->owner_ho == cho ||
					     (re->owner_hp != 0u && re->owner_hp == cho))) {
						match = true;
						break;
					}
				}
			}
		}
		if (match) {
			list_move_tail(&re->lnode, out_list);
			if (m->alias_run_count > 0u)
				m->alias_run_count--;
		}
	}
	mutex_unlock(&m->pin_lock);
}

void mdev_collect_free_bounces_locked(struct vgpu_rs_mdev *m, u32 hr, u32 ho,
				      bool is_root_free,
				      const u32 *cascade_hos, u32 cascade_cnt,
				      struct list_head *out_list)
{
	struct vgpu_contig_entry *ce, *tmp;

	lockdep_assert_held(&m->chan_lock);
	if (!m || !hr || !out_list)
		return;
	mutex_lock(&m->pin_lock);
	list_for_each_entry_safe(ce, tmp, &m->contig_list, lnode) {
		bool match = false;

		if (!ce->owned_by_obj || !ce->committed || ce->pinned_until_teardown)
			continue;
		if (ce->owner_hc != hr)
			continue;
		if (is_root_free) {
			match = true;
		} else if (ho != 0u) {
			if (ce->owner_ho == ho ||
			    (ce->owner_hp != 0u && ce->owner_hp == ho)) {
				match = true;
			} else if (cascade_hos && cascade_cnt > 0u) {
				u32 i;
				for (i = 0; i < cascade_cnt; i++) {
					u32 cho = cascade_hos[i];
					if (cho != 0u &&
					    (ce->owner_ho == cho ||
					     (ce->owner_hp != 0u && ce->owner_hp == cho))) {
						match = true;
						break;
					}
				}
			}
		}
		if (match) {
			list_move_tail(&ce->lnode, out_list);
			if (m->contig_buf_count > 0u)
				m->contig_buf_count--;
		}
	}
	mutex_unlock(&m->pin_lock);
}

static struct vgpu_contig_entry *mdev_alloc_contig_dma_entry(struct vgpu_rs_mdev *m,
							     size_t size,
							     bool record_alloc)
{
	struct vgpu_rs_dev *d = m->parent;
	struct vgpu_contig_entry *ce;
	size_t alen;
	dma_addr_t dma = 0;
	void *cpu;

	if (size == 0 || size > (64u << 20))
		return NULL;
	alen = PAGE_ALIGN(size);
	if (alen < size)
		return NULL;

	ce = kzalloc(sizeof(*ce), GFP_KERNEL);
	if (!ce)
		return NULL;
	cpu = dma_alloc_coherent(&d->pdev->dev, alen, &dma, GFP_KERNEL);
	if (!cpu) {
		kfree(ce);
		return NULL;
	}
	memset(cpu, 0, alen);
	ce->cpu = cpu;
	ce->dma = dma;
	ce->size = alen;
	mutex_lock(&m->pin_lock);
	if (m->contig_buf_count >= VGPU_MDEV_MAX_CONTIG_BUFS) {
		mutex_unlock(&m->pin_lock);
		dma_free_coherent(&d->pdev->dev, alen, cpu, dma);
		kfree(ce);
		return NULL;
	}
	if (record_alloc) {
		if (mdev_rpc_alloc_inflight(m)) {
			ce->owner_tx_id = m->rpc_alloc_tx_id;
			if (m->rpc_alloc_guest_hc != 0u && m->rpc_alloc_guest_ho != 0u) {
				ce->owned_by_obj = true;
				ce->pinned_until_teardown = m->rpc_alloc_parent_dup_shared;
				ce->owner_hc = m->rpc_alloc_guest_hc;
				ce->owner_hp = m->rpc_alloc_guest_hp;
				ce->owner_ho = m->rpc_alloc_guest_ho;
			}
		} else if (mdev_rpc_ctrl_inflight(m)) {
			ce->owner_tx_id = m->rpc_ctrl_bounce_tx_id;
			if (m->rpc_ctrl_bounce_hc != 0u && m->rpc_ctrl_bounce_ho != 0u) {
				ce->owned_by_obj = true;
				ce->pinned_until_teardown = m->rpc_ctrl_bounce_dup_shared;
				ce->owner_hc = m->rpc_ctrl_bounce_hc;
				ce->owner_hp = 0u;
				ce->owner_ho = m->rpc_ctrl_bounce_ho;
			}
		}
	}
	list_add_tail(&ce->lnode, &m->contig_list);
	m->contig_buf_count++;
	mutex_unlock(&m->pin_lock);
	return ce;
}

static bool mdev_sgt_dma_is_contig(const struct sg_table *sgt, u64 span_bytes,
				   dma_addr_t *out_dma)
{
	struct scatterlist *sg;
	int i;
	u64 base = 0ULL, total = 0ULL;

	if (!sgt || sgt->nents == 0u || span_bytes == 0ULL)
		return false;
	for_each_sgtable_dma_sg(sgt, sg, i) {
		u64 seg_dma = (u64)sg_dma_address(sg);
		u64 seg_len = (u64)sg_dma_len(sg);

		if (seg_len == 0ULL || (seg_dma & 0xfffULL) != 0ULL ||
		    (seg_dma >> 56) != 0ULL || seg_len > span_bytes - total)
			return false;
		if (i == 0) {
			base = seg_dma;
		} else if (seg_dma != base + total) {
			return false;
		}
		total += seg_len;
	}
	if (total != span_bytes || base > U64_MAX - (span_bytes - 1ULL) ||
	    ((base + span_bytes - 1ULL) >> 56) != 0ULL)
		return false;
	*out_dma = (dma_addr_t)base;
	return true;
}

/* Coalesce an arbitrary multi-page guest span [first_pg .. first_pg + npages*4K)
 * directly through the host IOMMU (SMMUv3 / AMD-Vi / VT-d) into ONE contiguous
 * host DMA address pointing at the exact guest RAM pages (zero bounce copy!).
 * When allow_alias is true (for physical descriptors like PROMOTE_CTX / ALLOC_MEMORY),
 * spans overlapping an existing pin_rb/run_rb entry still coalesce via a dedicated
 * IOMMU alias mapping on alias_run_list pointing at the exact same host RAM pages
 * instead of falling back to a disconnected coherent bounce buffer.
 * Returns 0 on contiguous IOMMU mapping, -EBUSY/-ENODEV on unmap/closed state,
 * or -EAGAIN when the host IOMMU does not coalesce scatter-gather segments. */
static int mdev_pin_span_iommu_ex(struct vgpu_rs_mdev *m, u64 first_pg, u32 npages,
				  bool record_alloc, bool allow_alias, u64 *out_dma)
{
	struct vgpu_rs_dev *d = m->parent;
	struct vgpu_run_entry *re;
	struct page **pages = NULL;
	u64 span_bytes = (u64)npages << 12;
	u64 span_end = first_pg + span_bytes;
	u32 pinned = 0u, drv_pinned = 0u, off;
	dma_addr_t dma = 0;
	bool use_alias = false;
	int rc;

	if (npages <= 1u || npages > 16384u || span_end <= first_pg)
		return -EAGAIN;
	if (atomic_read(&m->open_count) <= 0 ||
	    READ_ONCE(m->teardown_quarantined) ||
	    READ_ONCE(d->pf_fatal_reset) ||
	    READ_ONCE(d->pf_stop_state) != VGPU_PF_STOP_RUNNING)
		return -ENODEV;

	mutex_lock(&m->pin_lock);
	if (mdev_rpc_unmap_inval_active(m) &&
	    mdev_interval_overlaps(first_pg, span_end, m->unmap_inval_lo, m->unmap_inval_hi)) {
		mutex_unlock(&m->pin_lock);
		return -EBUSY;
	}
	re = mdev_run_rb_find_locked(m, first_pg);
	if (re) {
		u64 r_end = re->iova + ((u64)re->npages << 12);
		if (span_end <= r_end) {
			if (record_alloc && mdev_rpc_alloc_inflight(m))
				mdev_rpc_note_alloc_sys_range_locked(m, first_pg, span_bytes);
			else if (record_alloc && mdev_rpc_ctrl_inflight(m))
				mdev_rpc_note_ctrl_sys_range_locked(m, first_pg, span_bytes);
			if (out_dma)
				*out_dma = (u64)re->dma + (first_pg - re->iova);
			mutex_unlock(&m->pin_lock);
			return 0;
		}
		if (!allow_alias) {
			mutex_unlock(&m->pin_lock);
			return -EAGAIN;
		}
		use_alias = true;
	}
	if (!use_alias &&
	    (mdev_run_rb_overlaps_locked(m, first_pg, span_end) ||
	     mdev_pin_rb_overlaps_locked(m, first_pg, span_end))) {
		if (!allow_alias) {
			mutex_unlock(&m->pin_lock);
			return -EAGAIN;
		}
		use_alias = true;
	}
	if (use_alias) {
		/* Only reuse an existing alias belonging to the exact same object so a
		 * second transaction never mutates a committed alias's ownership before
		 * commit; distinct owners get their own independent alias entry. */
		list_for_each_entry(re, &m->alias_run_list, lnode) {
			u64 r_end = re->iova + ((u64)re->npages << 12);
			if (re->iova <= first_pg && span_end <= r_end) {
				bool same_owner = false;

				if (record_alloc && mdev_rpc_alloc_inflight(m)) {
					same_owner = (re->owned_by_obj &&
						      re->owner_is_chan == m->rpc_alloc_is_chan &&
						      !re->pinned_until_teardown &&
						      !m->rpc_alloc_parent_dup_shared &&
						      m->rpc_alloc_guest_hc != 0u &&
						      m->rpc_alloc_guest_ho != 0u &&
						      re->owner_hc == m->rpc_alloc_guest_hc &&
						      re->owner_ho == m->rpc_alloc_guest_ho);
				} else if (record_alloc && mdev_rpc_ctrl_inflight(m)) {
					same_owner = (re->owned_by_obj &&
						      re->owner_is_chan == m->rpc_ctrl_bounce_owner_is_chan &&
						      !re->pinned_until_teardown &&
						      !m->rpc_ctrl_bounce_dup_shared &&
						      m->rpc_ctrl_bounce_hc != 0u &&
						      m->rpc_ctrl_bounce_ho != 0u &&
						      re->owner_hc == m->rpc_ctrl_bounce_hc &&
						      re->owner_ho == m->rpc_ctrl_bounce_ho);
				}
				if (same_owner) {
					if (record_alloc && mdev_rpc_alloc_inflight(m))
						mdev_rpc_note_alloc_sys_range_locked(m, first_pg, span_bytes);
					else if (record_alloc && mdev_rpc_ctrl_inflight(m))
						re->active_ctrl_tx_id = m->rpc_ctrl_bounce_tx_id;
					if (out_dma)
						*out_dma = (u64)re->dma + (first_pg - re->iova);
					mutex_unlock(&m->pin_lock);
					return 0;
				}
			}
		}
		if (m->alias_run_count >= VGPU_MDEV_MAX_ALIAS_RUNS) {
			mutex_unlock(&m->pin_lock);
			return -EAGAIN;
		}
	} else if (m->var_run_count >= 65536u) {
		mutex_unlock(&m->pin_lock);
		return -EAGAIN;
	}
	pages = kvmalloc_array(npages, sizeof(struct page *), GFP_KERNEL);
	if (!pages) {
		mutex_unlock(&m->pin_lock);
		return -EAGAIN;
	}
	while (pinned < npages) {
		u32 step = min_t(u32, npages - pinned, 512u);
		rc = vfio_pin_pages(&m->vdev, first_pg + ((u64)pinned << 12),
				    step, IOMMU_READ | IOMMU_WRITE, pages + pinned);
		if (rc <= 0)
			break;
		pinned += (u32)rc;
	}
	if (pinned != npages)
		goto err_unpin;
	while (drv_pinned < npages) {
		if (mdev_acquire_drv_dma_pin(pages[drv_pinned]) != 0)
			break;
		drv_pinned++;
	}
	if (drv_pinned != npages)
		goto err_unpin;
	re = kzalloc(sizeof(*re), GFP_KERNEL);
	if (!re)
		goto err_unpin;
	rc = sg_alloc_table_from_pages(&re->sgt, pages, npages, 0,
				       (unsigned long)span_bytes, GFP_KERNEL);
	if (rc) {
		kfree(re);
		goto err_unpin;
	}
	rc = dma_map_sgtable(&d->pdev->dev, &re->sgt, DMA_BIDIRECTIONAL, 0);
	if (rc) {
		sg_free_table(&re->sgt);
		kfree(re);
		goto err_unpin;
	}
	if (!mdev_sgt_dma_is_contig(&re->sgt, span_bytes, &dma)) {
		dma_unmap_sgtable(&d->pdev->dev, &re->sgt, DMA_BIDIRECTIONAL, 0);
		sg_free_table(&re->sgt);
		kfree(re);
		goto err_unpin;
	}
	INIT_HLIST_NODE(&re->hnode);
	re->is_var_run = true;
	re->iova = first_pg;
	re->npages = npages;
	re->pages = pages;
	re->dma = dma;
	if (use_alias) {
		re->is_alias_run = true;
		if (record_alloc && mdev_rpc_alloc_inflight(m)) {
			re->owner_tx_id = m->rpc_alloc_tx_id;
			if (m->rpc_alloc_guest_hc != 0u && m->rpc_alloc_guest_ho != 0u) {
				re->owned_by_obj = !m->rpc_alloc_parent_dup_shared;
				re->owner_is_chan = m->rpc_alloc_is_chan &&
						    !m->rpc_alloc_parent_dup_shared;
				re->pinned_until_teardown = m->rpc_alloc_parent_dup_shared;
				re->owner_hc = m->rpc_alloc_guest_hc;
				re->owner_hp = m->rpc_alloc_guest_hp;
				re->owner_ho = m->rpc_alloc_guest_ho;
			}
		} else if (record_alloc && mdev_rpc_ctrl_inflight(m)) {
			re->owner_tx_id = m->rpc_ctrl_bounce_tx_id;
			if (m->rpc_ctrl_bounce_hc != 0u && m->rpc_ctrl_bounce_ho != 0u) {
				re->owned_by_obj = !m->rpc_ctrl_bounce_dup_shared;
				re->owner_is_chan = m->rpc_ctrl_bounce_owner_is_chan &&
						    !m->rpc_ctrl_bounce_dup_shared;
				re->pinned_until_teardown = m->rpc_ctrl_bounce_dup_shared;
				re->owner_hc = m->rpc_ctrl_bounce_hc;
				re->owner_hp = 0u;
				re->owner_ho = m->rpc_ctrl_bounce_ho;
			}
		} else {
			re->committed = true;
			re->pinned_until_teardown = true;
		}
		list_add_tail(&re->lnode, &m->alias_run_list);
		m->alias_run_count++;
	} else {
		list_add_tail(&re->lnode, &m->run_list);
		list_add_tail(&re->vnode, &m->var_run_list);
		mdev_run_rb_insert_locked(m, re);
		m->run_count++;
		m->var_run_count++;
	}
	if (npages >= 16u)
		atomic64_inc(&m->prof_large_sys_ok);
	if (record_alloc && mdev_rpc_alloc_inflight(m))
		mdev_rpc_note_alloc_sys_range_locked(m, first_pg, span_bytes);
	else if (!use_alias && record_alloc && mdev_rpc_ctrl_inflight(m))
		mdev_rpc_note_ctrl_sys_range_locked(m, first_pg, span_bytes);
	if (out_dma)
		*out_dma = (u64)dma;
	mutex_unlock(&m->pin_lock);
	return 0;

err_unpin:
	if (drv_pinned > 0u)
		mdev_release_drv_dma_pins(pages, drv_pinned);
	off = 0u;
	while (off < pinned) {
		u32 step = min_t(u32, pinned - off, 512u);
		vfio_unpin_pages(&m->vdev, first_pg + ((u64)off << 12), step);
		off += step;
	}
	kvfree(pages);
	mutex_unlock(&m->pin_lock);
	return -EAGAIN;
}

int mdev_pin_span_iommu(struct vgpu_rs_mdev *m, u64 first_pg, u32 npages,
			bool record_alloc, u64 *out_dma)
{
	return mdev_pin_span_iommu_ex(m, first_pg, npages, record_alloc, false, out_dma);
}

int mdev_pin_contig_or_dma(struct vgpu_rs_mdev *m, u64 gpa, u64 size,
				  const char *tag, bool record_alloc, u64 *out_dma)
{
	uint64_t first_pg = 0, npages = 0;
	u64 p;
	u64 pg_off = gpa & 0xfffULL;
	u64 hpa0 = 0;
	bool contig = true;
	int rc;

	/* Verified Rust/Kani page-span calculation (covers unaligned final page & overflow, Astra #10). */
	if (vgpu_page_span_count(gpa, size, &first_pg, &npages) != VGPU_OK ||
	    npages == 0 || npages > 65536ULL)
		return -EINVAL;

	/* Prefer direct IOMMU scatter-gather coalescing for multi-page spans so both
	 * physical descriptors (PROMOTE_CTX / ALLOC_MEMORY) and VAS PTEs hit the exact
	 * same guest RAM pages with zero disconnected bounce buffer! */
	if (npages > 1ULL && npages <= 16384ULL) {
		rc = mdev_pin_span_iommu_ex(m, first_pg, (u32)npages, record_alloc, true, &hpa0);
		if (rc == 0) {
			*out_dma = hpa0 + pg_off;
			return 0;
		}
		if (rc == -EBUSY || rc == -ENODEV)
			return rc;
	}

	/* Pin every page in the exact [first_pg .. last_pg] interval (Astra #10). */
	rc = mdev_pin_gpa_ex(m, first_pg, &hpa0, NULL, record_alloc);
	if (rc)
		return rc;
	for (p = 1ULL; p < npages; p++) {
		u64 hpa = 0;
		rc = mdev_pin_gpa_ex(m, first_pg + (p << 12), &hpa, NULL, record_alloc);
		if (rc)
			return rc;
		if (hpa != hpa0 + (p << 12))
			contig = false;
	}
	if (!contig) {
		struct vgpu_contig_entry *ce;
		if (size > (64ULL << 20) || !tag ||
		    strcmp(tag, "userd") == 0 || strcmp(tag, "errn") == 0 ||
		    READ_ONCE(m->rpc_alloc_is_mem))
			return -ENOMEM;
		if (atomic_read(&m->open_count) <= 0)
			return -EIO;
		ce = mdev_alloc_contig_dma_entry(m, (size_t)size, record_alloc);
		if (!ce) {
			/* Never fall back to non-contiguous hpa0 on allocation failure (Astra #10). */
			pr_warn("vgpu_rs[vm%u]: %s non-contig SYSMEM sz=0x%llx coherent alloc FAILED\n",
				m->vm_id, tag, size);
			return -ENOMEM;
		}
		/* Copy existing guest bytes into coherent bounce buffer */
		if (vfio_dma_rw(&m->vdev, gpa, ce->cpu, (size_t)size, false) != 0) {
			u64 ce_dma = (u64)ce->dma;
			mdev_free_contig_by_dma(m, ce_dma);
			return -EIO;
		}
		*out_dma = (u64)ce->dma;
		return 0;
	}
	*out_dma = hpa0 + pg_off;
	return 0;
}

/* Cleanly reset both verified control-plane FSMs only when the session is
 * non-quarantined, all RPCs are drained, and no VFIO DMA unmap invalidation
 * window is active (Astra R2-01, R2-02, R2-04). Caller holds chan_lock. */
static bool mdev_reset_ctrl_fsms_locked(struct vgpu_rs_mdev *m)
{
	int rc = VGPU_OK;

	if (m->teardown_quarantined) {
		if (m->set_pd_tbl)
			(void)vgpu_set_pd_quarantine(m->set_pd_tbl);
		mutex_lock(&m->pin_lock);
		if (m->rpc_adm) {
			(void)vgpu_rpc_adm_quarantine(m->rpc_adm);
			mdev_rpc_adm_sync_mask_locked(m);
		}
		mutex_unlock(&m->pin_lock);
		return false;
	}
	mutex_lock(&m->pin_lock);
	if (m->rpc_adm) {
		rc = vgpu_rpc_adm_reset(m->rpc_adm);
		mdev_rpc_adm_sync_mask_locked(m);
	}
	mutex_unlock(&m->pin_lock);
	if (rc != VGPU_OK ||
	    (m->set_pd_tbl && vgpu_set_pd_reset(m->set_pd_tbl) != VGPU_OK)) {
		m->teardown_quarantined = true;
		if (m->set_pd_tbl)
			(void)vgpu_set_pd_quarantine(m->set_pd_tbl);
		mutex_lock(&m->pin_lock);
		if (m->rpc_adm) {
			(void)vgpu_rpc_adm_quarantine(m->rpc_adm);
			mdev_rpc_adm_sync_mask_locked(m);
		}
		mutex_unlock(&m->pin_lock);
		return false;
	}
	return true;
}

/* Unified checked drain & teardown sequence shared by reset, implicit driver
 * reload, VFIO close, and final mdev remove (Astra Round-2 #4 & R6 #4):
 * Returns true iff admission closed, active hw ops drained, root clients freed,
 * and unpin completed cleanly without quarantine; returns false on drain timeout
 * or quarantine so callers (reset/reload) do NOT perform destructive cleanup. */
bool mdev_quiesce_and_unpin(struct vgpu_rs_mdev *m, bool restart_session)
{
	bool freed_ok = true;
	bool clean_ok = false;
	u32 st;

	mutex_lock(&m->chan_lock);
	if (m->rel_fsm) {
		st = vgpu_release_state(m->rel_fsm);
		if (st == VGPU_REL_STATE_QUARANTINED || m->teardown_quarantined) {
			(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
			m->teardown_quarantined = true;
			mutex_unlock(&m->chan_lock);
			return false;
		}
		if (st == VGPU_REL_STATE_SCRUBBED && m->slice_evicted) {
			/* Already fully quiesced, unpinned, and physically scrubbed
			 * during VRAM eviction (#99); never re-quarantine Scrubbed. */
			mutex_unlock(&m->chan_lock);
			return true;
		}
		if (st == VGPU_REL_STATE_SYS_UNPINNED) {
			if (restart_session && !m->slice_evicted &&
			    vgpu_release_can_restart_same_owner(m->rel_fsm) == 1u) {
				(void)mdev_release_init_vm(m);
			}
			mutex_unlock(&m->chan_lock);
			return true;
		}
		if (st == VGPU_REL_STATE_ACTIVE) {
			WRITE_ONCE(m->session_gen, m->session_gen + 1ULL);
			if (vgpu_release_step(m->rel_fsm, VGPU_REL_OP_CLOSE_ADMISSION, 1u) != VGPU_OK) {
				(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
				m->teardown_quarantined = true;
			}
		} else if (st != VGPU_REL_STATE_ADMISSION_CLOSED) {
			(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
			m->teardown_quarantined = true;
		}
	}
	mutex_unlock(&m->chan_lock);

	/* Drain any doorbell or MMU-invalidate/BAR1 op that entered before admission closed;
	 * on timeout, quarantine and RETURN false IMMEDIATELY with NO destructive root FREE,
	 * channel clearing, BAR1 revocation, or pin release (Astra R5 #4 & R6 #4). */
	if (wait_event_timeout(m->doorbell_wq, READ_ONCE(m->active_doorbells) == 0u,
			       msecs_to_jiffies(5000)) == 0) {
		bool still_active = false;
		mutex_lock(&m->chan_lock);
		if (m->active_doorbells != 0u) {
			still_active = true;
			pr_err("vgpu_rs[vm%u]: teardown timed out waiting for %u active hw ops — quarantining without destructive cleanup\n",
			       m->vm_id, m->active_doorbells);
			if (m->rel_fsm)
				(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
			m->teardown_quarantined = true;
		}
		mutex_unlock(&m->chan_lock);
		if (still_active)
			return false;
	}

	/* Drop chan_lock while GSP-RM frees host root clients (admission is already
	 * closed and all in-flight doorbells drained). */
	freed_ok = guest_free_all_root_clients(m);

	mutex_lock(&m->chan_lock);
	if (m->rel_fsm) {
		st = vgpu_release_state(m->rel_fsm);
		if (st == VGPU_REL_STATE_ADMISSION_CLOSED) {
			if (vgpu_release_step(m->rel_fsm, VGPU_REL_OP_CONFIRM_PREEMPT,
					      freed_ok ? 1u : 0u) != VGPU_OK || !freed_ok) {
				(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
				m->teardown_quarantined = true;
			}
		} else if (st < VGPU_REL_STATE_PREEMPT_CONFIRMED ||
			   st == VGPU_REL_STATE_QUARANTINED) {
			(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
			m->teardown_quarantined = true;
		}
		if (vgpu_release_is_quarantined(m->rel_fsm) != 0u)
			m->teardown_quarantined = true;
	}
	mdev_unpin_all_locked(m);
	if (restart_session && !m->teardown_quarantined && !m->slice_evicted && m->rel_fsm &&
	    vgpu_release_can_restart_same_owner(m->rel_fsm) == 1u) {
		if (mdev_reset_ctrl_fsms_locked(m))
			(void)mdev_release_init_vm(m);
	}
	clean_ok = !m->teardown_quarantined &&
		   (!m->rel_fsm || vgpu_release_is_quarantined(m->rel_fsm) == 0u);
	mutex_unlock(&m->chan_lock);
	return clean_ok;
}

/* Reopen admission ONLY AFTER caller finishes BAR1/TSG/queue cleanup, and report
 * whether admission actually reopened cleanly (Astra R7/R9 #4, R2-01/R2-04). */
bool mdev_restart_admission_after_reset(struct vgpu_rs_mdev *m)
{
	bool reopened;

	mutex_lock(&m->unmap_lock);
	mutex_lock(&m->chan_lock);
	m->gb10b_carveout_seen = false;
	if (!m->teardown_quarantined && !m->slice_evicted &&
	    !READ_ONCE(m->parent->pf_fatal_reset) &&
	    m->rel_fsm && vgpu_release_can_restart_same_owner(m->rel_fsm) == 1u) {
		if (mdev_reset_ctrl_fsms_locked(m))
			(void)mdev_release_init_vm(m);
	}
	reopened = !m->teardown_quarantined && !m->slice_evicted &&
		   !READ_ONCE(m->parent->pf_fatal_reset) &&
		   (!m->rel_fsm || vgpu_release_state(m->rel_fsm) == VGPU_REL_STATE_ACTIVE);
	mutex_unlock(&m->chan_lock);
	mutex_unlock(&m->unmap_lock);
	return reopened;
}

/* -------------------------------------------------------------------------
 * VFIO device operations (Linux 7.0 emulated IOMMU mdev)
 * ------------------------------------------------------------------------- */

static int vgpu_vfio_init(struct vfio_device *vdev)
{
	struct vgpu_rs_mdev *m = container_of(vdev, struct vgpu_rs_mdev, vdev);

	INIT_WORK(&m->shadow_rescan_work, mdev_shadow_rescan_work_fn);
	return 0;
}

static void vgpu_vfio_release(struct vfio_device *vdev)
{
	struct vgpu_rs_mdev *m = container_of(vdev, struct vgpu_rs_mdev, vdev);

	kvfree(m->bar0_model);
	m->bar0_model = NULL;
	kvfree(m->hmap);
	m->hmap = NULL;
	kvfree(m->tmap);
	m->tmap = NULL;
	kvfree(m->rel_fsm);
	m->rel_fsm = NULL;
	kvfree(m->fence_q);
	m->fence_q = NULL;
	kvfree(m->set_pd_tbl);
	m->set_pd_tbl = NULL;
	kvfree(m->rpc_adm);
	m->rpc_adm = NULL;
	kvfree(m->bar1_scratch);
	m->bar1_scratch = NULL;
	kvfree(m->vas_scratch);
	m->vas_scratch = NULL;
	kvfree(m->ce_batch_state);
	m->ce_batch_state = NULL;
	kvfree(m->ce_orig_scratch);
	m->ce_orig_scratch = NULL;
	m->ce_orig_scratch_dw = 0;
	kvfree(m->rpc_req_buf);
	kvfree(m->rpc_tx_host_buf);
	kvfree(m->rpc_rsp_buf);
	kvfree(m->rpc_frame_buf);
	kfree(m->q_ptes);
}

static int vgpu_vfio_open(struct vfio_device *vdev)
{
	struct vgpu_rs_mdev *m = container_of(vdev, struct vgpu_rs_mdev, vdev);
	struct vgpu_rs_dev *d = m->parent;
	bool evicted_open = false;

	mutex_lock(&m->evict_lock);
	mutex_lock(&m->chan_lock);
	if (m->teardown_quarantined || m->removing ||
	    !d || READ_ONCE(d->pf_fatal_reset) ||
	    READ_ONCE(d->pf_stop_state) != VGPU_PF_STOP_RUNNING ||
	    (m->rel_fsm && vgpu_release_is_quarantined(m->rel_fsm) != 0u)) {
		mutex_unlock(&m->chan_lock);
		mutex_unlock(&m->evict_lock);
		return -EIO;
	}
	if (m->rel_fsm) {
		u32 st = vgpu_release_state(m->rel_fsm);
		if (st == VGPU_REL_STATE_SCRUBBED && m->slice_evicted) {
			evicted_open = true;
		} else if (st == VGPU_REL_STATE_SYS_UNPINNED && !m->slice_evicted &&
			   vgpu_release_can_restart_same_owner(m->rel_fsm) == 1u) {
			(void)mdev_release_init_vm(m);
		} else if (st != VGPU_REL_STATE_ACTIVE) {
			mutex_unlock(&m->chan_lock);
			mutex_unlock(&m->evict_lock);
			return -EBUSY;
		}
	}
	WRITE_ONCE(m->rescan_work_stop, evicted_open);
	mutex_unlock(&m->chan_lock);

	if (atomic_inc_return(&m->open_count) == 1) {
		unsigned long flags;

		mutex_lock(&m->unmap_lock);
		mutex_lock(&m->chan_lock);
		if (m->fence_q)
			(void)vgpu_fence_queue_reset(m->fence_q);
		if (!mdev_reset_ctrl_fsms_locked(m)) {
			mutex_unlock(&m->chan_lock);
			mutex_unlock(&m->unmap_lock);
			atomic_dec(&m->open_count);
			mutex_unlock(&m->evict_lock);
			return -EIO;
		}
		memset(m->fence_overlay_seq, 0, sizeof(m->fence_overlay_seq));
		memset(m->fence_unapplied_pt, 0, sizeof(m->fence_unapplied_pt));
		m->mmu_flush_pending = false;
		mutex_unlock(&m->chan_lock);
		mutex_unlock(&m->unmap_lock);
		spin_lock_irqsave(&m->bar0_lock, flags);
		vgpu_guest_bar0_reset(m->bar0_model);
		m->pending_gb202_cot = false;
		WRITE_ONCE(m->pending_rmargs_gpa, 0ULL);
		WRITE_ONCE(m->reset_done_gen, m->reset_req_gen);
		WRITE_ONCE(m->reset_ok_gen, m->reset_req_gen);
		m->reset_quarantined = false;
		spin_unlock_irqrestore(&m->bar0_lock, flags);
		WRITE_ONCE(m->queue_linked, false);
		m->emul_golden_hc = 0;
		m->emul_golden_ho = 0;
		m->split_rem = 0;
		m->xp_cya1_init = false;
		atomic_set(&m->doorbell_seen, 0);
		spin_lock_irqsave(&m->bar_root_lock, flags);
		m->bar1_revoked = evicted_open;
		m->bar1_pd3e = 0;
		m->bar1_pd3e_from_base = false;
		m->bar2_pd3e = 0;
		m->bar_root_epoch++;
		atomic_inc(&m->bar_tlb_gen);
		spin_unlock_irqrestore(&m->bar_root_lock, flags);
		spin_lock_irqsave(&m->bar1_sync_lock, flags);
		(void)vgpu_bar1_sync_init(&m->bar1_sync);
		if (evicted_open)
			(void)vgpu_bar1_sync_mark_revoked(&m->bar1_sync, 1u);
		else
			(void)vgpu_bar1_sync_mark_dirty(&m->bar1_sync);
		spin_unlock_irqrestore(&m->bar1_sync_lock, flags);
		m->rpc_count = 0;
		{
			unsigned long pflags;
			spin_lock_irqsave(&m->evict_wq.lock, pflags);
			m->gsp_pause_req = evicted_open;
			if (evicted_open)
				m->gsp_pause_req_seq++;
			m->gsp_paused = false;
			spin_unlock_irqrestore(&m->evict_wq.lock, pflags);
		}
		m->gsp_thread = kthread_run(vgpu_rs_gsp_thread, m,
					    "vgpu_rs_vm%u", m->vm_id);
		if (IS_ERR(m->gsp_thread)) {
			int rc = PTR_ERR(m->gsp_thread);
			m->gsp_thread = NULL;
			atomic_dec(&m->open_count);
			mutex_unlock(&m->evict_lock);
			return rc;
		}
		if (!evicted_open)
			mdev_active_reg_update(d, m, m->vm_id);
		if (evicted_open)
			pr_info("vgpu_rs[vm%u]: VFIO open (EVICTED, %llu MiB slice released)\n",
				m->vm_id, m->evicted_vram_bytes >> 20);
		else
			pr_info("vgpu_rs[vm%u]: VFIO open (slice=[0x%llx..0x%llx) %llu MiB)\n",
				m->vm_id, m->slice.base, m->slice.base + m->slice.size,
				m->slice.size >> 20);
	}
	mutex_unlock(&m->evict_lock);
	return 0;
}

enum vgpu_vm_iso_result {
	VGPU_VM_ISO_ISOLATED = 0,
	VGPU_VM_ISO_NEED_PF_STOP = 1,
	VGPU_VM_ISO_PF_STOP_ACTIVE = 2,
};

/* Revoke a single VM's BAR1 PD0 slot and all mirrored VAS page tables, then
 * issue a physical MMU flush and recheck the PF-stop latch.
 * Caller MUST hold chan_lock -> pt_lock -> pin_lock (PR #4 M2). */
static bool mdev_revoke_vm_hw_mappings_locked(struct vgpu_rs_mdev *m,
					      bool revoke_active_shadows)
{
	struct vgpu_rs_dev *d = m->parent;
	struct vgpu_pt_node *pt;
	struct vgpu_bar1_slot bslot;
	bool bar1_wr_ok = true;
	bool flush_ok;
	unsigned long bflags;

	lockdep_assert_held(&m->chan_lock);
	lockdep_assert_held(&m->pt_lock);
	lockdep_assert_held(&m->pin_lock);

	if (mdev_bar1_slot_info(d, m->bar1_slot, &bslot)) {
		memset(m->bar1_pd0_cache, 0, (size_t)bslot.pd0_bytes);
		memset(m->bar1_pt_hash, 0, (size_t)bslot.pd0_bytes);
		if (!mdev_zero_bar1_slot_pts_locked(d, &bslot, m->bar1_pd0_cache))
			bar1_wr_ok = false;
	}
	if (!bar1_wr_ok)
		m->teardown_quarantined = true;

	bitmap_zero(m->bar1_4k_bloom, 65536);
	m->bar1_2m_cnt = 0;
	m->bar1_has_mapped_vram = false;
	WRITE_ONCE(m->bar1_has_sys_pt, false);
	smp_store_release(&m->bar1_has_pt_overlap, false);
	list_for_each_entry(pt, &m->pt_list, lnode) {
		if (pt->cpu)
			memset(pt->cpu, 0, 4096);
		pt->dirty = true;
		pt->child_dirty = true;
		pt->hash_valid = false;
	}
	WRITE_ONCE(m->pt_mirror_gen, m->pt_mirror_gen + 1ULL);
	mdev_revoke_shadows_locked(m, revoke_active_shadows);
	wmb();

	flush_ok = (!READ_ONCE(d->pf_fatal_reset) &&
		    READ_ONCE(d->pf_stop_state) == VGPU_PF_STOP_RUNNING &&
		    mdev_flush_phys_mmu(d) == 0);
	if (flush_ok && vgpu_fault_consume(m->vm_id, m->generation, VGPU_FAULT_MMU_FLUSH_FAIL))
		flush_ok = false;
	spin_lock_irqsave(&m->bar1_sync_lock, bflags);
	(void)vgpu_bar1_sync_mark_revoked(&m->bar1_sync, flush_ok ? 1u : 0u);
	spin_unlock_irqrestore(&m->bar1_sync_lock, bflags);
	if (!flush_ok) {
		if (m->rel_fsm)
			(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
		m->teardown_quarantined = true;
	}
	mdev_mark_pt_full_resync(m);

	return bar1_wr_ok && flush_ok &&
	       !READ_ONCE(d->pf_fatal_reset) &&
	       READ_ONCE(d->pf_stop_state) == VGPU_PF_STOP_RUNNING;
}

struct vgpu_unmap_dma_span {
	u64 lo;
	u64 hi;
};

static int vgpu_unmap_dma_span_cmp(const void *a, const void *b)
{
	const struct vgpu_unmap_dma_span *sa = a;
	const struct vgpu_unmap_dma_span *sb = b;

	if (sa->lo < sb->lo)
		return -1;
	if (sa->lo > sb->lo)
		return 1;
	if (sa->hi < sb->hi)
		return -1;
	if (sa->hi > sb->hi)
		return 1;
	return 0;
}

static bool mdev_hdma_hits_unmap_spans(u64 hdma, u64 len,
				       u64 bbox_lo, u64 bbox_hi,
				       const struct vgpu_unmap_dma_span *spans,
				       size_t cnt, bool sorted, bool ovf_fallback)
{
	u64 h_hi;
	size_t l, r, i;

	if (!len || hdma > U64_MAX - len)
		return true;
	if (cnt == 0 && !ovf_fallback)
		return false;
	h_hi = hdma + len;
	if (h_hi <= bbox_lo || hdma >= bbox_hi)
		return false;
	if (ovf_fallback)
		return true;
	if (!sorted) {
		for (i = 0; i < cnt; i++) {
			if (hdma < spans[i].hi && spans[i].lo < h_hi)
				return true;
		}
		return false;
	}
	l = 0;
	r = cnt;
	while (l < r) {
		size_t mid = l + ((r - l) >> 1);
		if (spans[mid].hi <= hdma)
			l = mid + 1;
		else
			r = mid;
	}
	return l < cnt && spans[l].lo < h_hi;
}

/* Selective partial-unmap revocation (Astra PR #4 Round-2 #5):
 * Clears ONLY host mirror PTEs whose host DMA falls inside the unmapped
 * [rel_lo .. rel_hi) pin/run envelope (plus any guest_sys PT page living inside
 * [rel_lo .. rel_hi)), while preserving ALL VRAM translations, ALL unrelated
 * SYSMEM translations, and ALL surviving channels' private shadow fetch subtrees
 * so unrelated in-flight virtual transfers complete uninterrupted! */
static bool mdev_revoke_unmapped_ptes_locked(struct vgpu_rs_mdev *m,
					     u64 rel_lo, u64 rel_hi)
{
	struct vgpu_rs_dev *d = m->parent;
	struct vgpu_pt_node *pt;
	struct vgpu_pin_entry *pe;
	struct vgpu_run_entry *re;
	struct vgpu_ce_shadow_chan *sc;
	struct vgpu_unmap_dma_span fixed[32];
	struct vgpu_unmap_dma_span *dyn = NULL;
	const struct vgpu_unmap_dma_span *spans = fixed;
	u64 bbox_lo = U64_MAX, bbox_hi = 0ULL;
	size_t total = 0, span_cnt = 0;
	bool spans_sorted = false, ovf_fallback = false;
	u64 cleared_ptes = 0ULL;
	u32 surviving_sh = 0u, ci, pt_iter = 0u;
	bool cleared_upper_dir = false;
	bool flush_ok;

	lockdep_assert_held(&m->chan_lock);
	lockdep_assert_held(&m->pt_lock);
	lockdep_assert_held(&m->pin_lock);

	/* Pre-collect the host DMA spans covered by [rel_lo .. rel_hi) in O(log N + K)
	 * via pin_rb / run_rb so partial VFIO unmaps never linearly scan tens of
	 * thousands of unrelated pins or 0FB var_runs. */
	for (pe = mdev_pin_rb_first_overlap_locked(m, rel_lo, rel_hi); pe != NULL; ) {
		struct rb_node *next = rb_next(&pe->rb);
		u64 lo, hi;

		if (pe->iova >= rel_hi)
			break;
		lo = (u64)pe->dma;
		hi = lo + PAGE_SIZE;
		if (lo < bbox_lo)
			bbox_lo = lo;
		if (hi > bbox_hi)
			bbox_hi = hi;
		if (total < ARRAY_SIZE(fixed)) {
			fixed[total].lo = lo;
			fixed[total].hi = hi;
		}
		total++;
		pe = next ? rb_entry(next, struct vgpu_pin_entry, rb) : NULL;
	}
	for (re = mdev_run_rb_first_overlap_locked(m, rel_lo, rel_hi); re != NULL; ) {
		struct rb_node *next = rb_next(&re->rb);
		u64 lo, hi;

		if (re->iova >= rel_hi)
			break;
		lo = (u64)re->dma;
		hi = lo + ((u64)re->npages << 12);
		if (lo < bbox_lo)
			bbox_lo = lo;
		if (hi > bbox_hi)
			bbox_hi = hi;
		if (total < ARRAY_SIZE(fixed)) {
			fixed[total].lo = lo;
			fixed[total].hi = hi;
		}
		total++;
		re = next ? rb_entry(next, struct vgpu_run_entry, rb) : NULL;
	}
	if (total <= ARRAY_SIZE(fixed)) {
		span_cnt = total;
	} else {
		dyn = kvmalloc_array(total, sizeof(*dyn), GFP_KERNEL);
		if (dyn) {
			size_t idx = 0, merged = 0, i;
			for (pe = mdev_pin_rb_first_overlap_locked(m, rel_lo, rel_hi); pe != NULL && idx < total; ) {
				struct rb_node *next = rb_next(&pe->rb);
				if (pe->iova >= rel_hi)
					break;
				dyn[idx].lo = (u64)pe->dma;
				dyn[idx].hi = (u64)pe->dma + PAGE_SIZE;
				idx++;
				pe = next ? rb_entry(next, struct vgpu_pin_entry, rb) : NULL;
			}
			for (re = mdev_run_rb_first_overlap_locked(m, rel_lo, rel_hi); re != NULL && idx < total; ) {
				struct rb_node *next = rb_next(&re->rb);
				if (re->iova >= rel_hi)
					break;
				dyn[idx].lo = (u64)re->dma;
				dyn[idx].hi = (u64)re->dma + ((u64)re->npages << 12);
				idx++;
				re = next ? rb_entry(next, struct vgpu_run_entry, rb) : NULL;
			}
			sort(dyn, idx, sizeof(*dyn), vgpu_unmap_dma_span_cmp, NULL);
			for (i = 0; i < idx; i++) {
				if (merged > 0 && dyn[i].lo <= dyn[merged - 1].hi) {
					if (dyn[i].hi > dyn[merged - 1].hi)
						dyn[merged - 1].hi = dyn[i].hi;
				} else {
					dyn[merged++] = dyn[i];
				}
			}
			spans = dyn;
			span_cnt = merged;
			spans_sorted = true;
		} else {
			/* OOM fallback: conservatively clear all PTEs within [bbox_lo..bbox_hi). */
			ovf_fallback = true;
		}
	}

	{
	bool has_meta_overlap = (mdev_meta_pin_rb_first_overlap_locked(m, rel_lo, rel_hi) != NULL);

	if (has_meta_overlap || span_cnt > 0 || ovf_fallback)
	{
		bool any_multi = false;
	list_for_each_entry(pt, &m->pt_list, lnode) {
		u8 glvl = pt->level & 0x7fu;
		u64 *ents = (u64 *)pt->cpu;

		if ((++pt_iter & 0xffu) == 0u)
			cond_resched();
		if (!ents)
			continue;
		if (has_meta_overlap && pt->guest_sys && (pt->guest_pa & ~0xfffULL) >= rel_lo &&
		    (pt->guest_pa & ~0xfffULL) < rel_hi) {
			memset(ents, 0, 4096);
			pt->hdma_min = U64_MAX;
			pt->hdma_max = 0ULL;
			pt->gcopy_valid = false;
			pt->dirty = true;
			pt->child_dirty = true;
			pt->hash_valid = false;
			if (mdev_propagate_child_dirty(pt))
				any_multi = true;
			if ((glvl >= 1u && glvl <= 3u) || glvl == 6u)
				cleared_upper_dir = true;
			cleared_ptes++;
			continue;
		}
		if (span_cnt == 0 && !ovf_fallback)
			continue;
		if (pt->hdma_max <= bbox_lo || pt->hdma_min >= bbox_hi)
			continue;
		if (glvl == 4u || glvl == 5u) {
			u32 cnt = (glvl == 4u) ? 512u : 32u;
			u64 leaf_sz = (glvl == 4u) ? 0x1000ULL : 0x10000ULL;
			u32 idx;
			bool touched = false;
			bool is_v3 = mdev_is_v3(m);

			for (idx = 0; idx < cnt; idx++) {
				u64 e = ents[idx];
				if ((e & 1ULL) != 0ULL && ((e >> 1) & 3ULL) >= 2ULL) {
					u64 hdma = is_v3
						? (e & 0x000ffffffffff000ULL)
						: (((e >> 8) & 0x0fffffffffffULL) << 12);
					if (mdev_hdma_hits_unmap_spans(hdma, leaf_sz,
								       bbox_lo, bbox_hi,
								       spans, span_cnt,
								       spans_sorted, ovf_fallback)) {
						ents[idx] = 0ULL;
						touched = true;
						cleared_ptes++;
					}
				}
			}
			if (touched) {
				pt->dirty = true;
				pt->hash_valid = false;
				if (mdev_propagate_child_dirty(pt))
					any_multi = true;
			}
		} else if (glvl == 0u) {
			u32 idx;
			bool touched = false;
			bool is_v3 = mdev_is_v3(m);

			for (idx = 0; idx < 512u; idx += 2u) {
				u64 e = ents[idx];
				if ((e & 1ULL) != 0ULL && ((e >> 1) & 3ULL) >= 2ULL) {
					u64 hdma = is_v3
						? (e & 0x000ffffffffff000ULL)
						: (((e >> 8) & 0x0fffffffffffULL) << 12);
					if (mdev_hdma_hits_unmap_spans(hdma, 2ULL << 20,
								       bbox_lo, bbox_hi,
								       spans, span_cnt,
								       spans_sorted, ovf_fallback)) {
						ents[idx] = 0ULL;
						touched = true;
						cleared_ptes++;
					}
				}
			}
			if (touched) {
				pt->dirty = true;
				pt->hash_valid = false;
				if (mdev_propagate_child_dirty(pt))
					any_multi = true;
			}
		}
	}
	if (any_multi)
		mdev_broadcast_dir_dirty_locked(m);
	}
	}
	kvfree(dyn);
	/* Refresh active shadowed channels' private PD1/PD2/PD3(/PD4) copies from the
	 * freshly-cleared shared directories under chan_lock -> pt_lock BEFORE
	 * the hardware MMU flush & backing release so removing a SYS-backed upper
	 * directory can never leave stale private directory entries reachable,
	 * while preserving adjacent unrelated translations and the immutable host
	 * shadow subtree (Astra PR #4 Round-3 #2). */
	if (cleared_upper_dir || cleared_ptes > 0ULL) {
		m->vas_fast_epoch++;
		WRITE_ONCE(m->pt_mirror_gen, m->pt_mirror_gen + 1ULL);
		list_for_each_entry(pt, &m->pt_list, lnode) {
			if (!pt->priv_vas_installed)
				continue;
			if (mdev_pt_sync_shared_shadow_root_locked(m, pt, pt->priv_is_v3, true) != 0)
				vgpu_ce_shadow_clear_shared_guest_vas(pt->priv_is_v3,
								      pt->priv_pd4_cpu,
								      pt->priv_pd3_cpu,
								      pt->priv_pd2_cpu,
								      pt->priv_pd1_cpu);
		}
		for (ci = 0; ci < ARRAY_SIZE(m->chans); ci++) {
			struct vgpu_guest_chan *ch = &m->chans[ci];
			if (!ch->active || !ch->shadow || !ch->shadow->priv_vas_installed)
				continue;
			if (!m->shadow_pd0_cpu)
				vgpu_ce_shadow_clear_guest_vas(ch->shadow);
		}
	}
	list_for_each_entry(sc, &m->shadow_confirmed_free, lnode)
		mdev_shadow_clear_hw_maps(sc);
	list_for_each_entry(sc, &m->shadow_unresolved_free, lnode)
		mdev_shadow_clear_hw_maps(sc);
	atomic_inc(&m->va_tlb_gen);
	dma_wmb();
	wmb();

	flush_ok = (!READ_ONCE(d->pf_fatal_reset) &&
		    READ_ONCE(d->pf_stop_state) == VGPU_PF_STOP_RUNNING &&
		    mdev_flush_phys_mmu(d) == 0);
	if (flush_ok && vgpu_fault_consume(m->vm_id, m->generation, VGPU_FAULT_MMU_FLUSH_FAIL))
		flush_ok = false;
	if (!flush_ok) {
		if (m->rel_fsm)
			(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
		m->teardown_quarantined = true;
	} else {
		for (ci = 0; ci < ARRAY_SIZE(m->chans); ci++) {
			if (m->chans[ci].active && m->chans[ci].shadow)
				surviving_sh++;
		}
		vgpu_fault_note_partial_unmap_survived(surviving_sh, cleared_ptes);
	}
	return flush_ok &&
	       !READ_ONCE(d->pf_fatal_reset) &&
	       READ_ONCE(d->pf_stop_state) == VGPU_PF_STOP_RUNNING;
}

/* Shared VM-local isolation sequence (PR #4 M2):
 * Attempts to isolate ONLY this VM (close admission, drain doorbells/ALLOCs,
 * synchronously FREE all VM root clients in GSP-RM, revoke BAR1/VAS mirrors,
 * flush physical MMU) so a locally quarantined VM does not halt healthy
 * sibling VMs. Escalates cleanly to PF-wide stop on any unconfirmed step or
 * concurrent PF stop. Caller MUST hold NO per-mdev locks. */
static enum vgpu_vm_iso_result mdev_isolate_vm_local(struct vgpu_rs_mdev *m)
{
	struct vgpu_rs_dev *d = m->parent;
	bool roots_freed;
	bool revoked_ok;
	u32 ci;

	if (!d)
		return VGPU_VM_ISO_NEED_PF_STOP;

	mutex_lock(&m->chan_lock);
	if (READ_ONCE(d->pf_fatal_reset) ||
	    READ_ONCE(d->pf_stop_state) != VGPU_PF_STOP_RUNNING) {
		mutex_unlock(&m->chan_lock);
		return VGPU_VM_ISO_PF_STOP_ACTIVE;
	}
	if (m->rel_fsm)
		(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
	m->teardown_quarantined = true;
	if (m->set_pd_tbl)
		(void)vgpu_set_pd_quarantine(m->set_pd_tbl);
	mutex_lock(&m->pin_lock);
	if (m->rpc_adm) {
		(void)vgpu_rpc_adm_quarantine(m->rpc_adm);
		mdev_rpc_adm_sync_mask_locked(m);
	}
	mutex_unlock(&m->pin_lock);
	for (ci = 0; ci < ARRAY_SIZE(m->chans); ci++) {
		if (m->chans[ci].pending_submit_seq != 0ULL)
			m->chans[ci].pending_submit_canceled = true;
	}
	mutex_unlock(&m->chan_lock);

	if (wait_event_timeout(m->doorbell_wq,
			       READ_ONCE(m->active_doorbells) == 0u,
			       msecs_to_jiffies(5000)) == 0 &&
	    READ_ONCE(m->active_doorbells) != 0u)
		return VGPU_VM_ISO_NEED_PF_STOP;

	if (wait_event_timeout(m->alloc_wq,
			       mdev_rpc_all_drained(m),
			       msecs_to_jiffies(5000)) == 0 &&
	    !mdev_rpc_all_drained(m))
		return VGPU_VM_ISO_NEED_PF_STOP;

	if (READ_ONCE(d->pf_fatal_reset) ||
	    READ_ONCE(d->pf_stop_state) != VGPU_PF_STOP_RUNNING)
		return VGPU_VM_ISO_PF_STOP_ACTIVE;

	roots_freed = guest_free_all_root_clients(m);
	if (!roots_freed)
		return VGPU_VM_ISO_NEED_PF_STOP;

	mutex_lock(&m->chan_lock);
	for (ci = 0; ci < ARRAY_SIZE(m->chans); ci++) {
		struct vgpu_guest_chan *ch = &m->chans[ci];
		unsigned long pflags;

		if (!ch->active)
			continue;
		mdev_detach_ce_pre_overlays_chan(m, ci, ch->submit.incarnation);
		(void)vgpu_chan_submit_deactivate(&ch->submit);
		down_write(&m->inst_wr_sem);
		spin_lock_irqsave(&m->pdb_lock, pflags);
		ch->active = false;
		ch->inst_base = 0;
		spin_unlock_irqrestore(&m->pdb_lock, pflags);
		up_write(&m->inst_wr_sem);
	}
	{
		unsigned long pflags;
		down_write(&m->inst_wr_sem);
		spin_lock_irqsave(&m->pdb_lock, pflags);
		m->chan_hi_water = 0;
		(void)vgpu_pending_inst_reset(&m->pending_inst);
		bitmap_zero(m->inst_pdb_bloom, 4096);
		spin_unlock_irqrestore(&m->pdb_lock, pflags);
		up_write(&m->inst_wr_sem);
	}
	mutex_lock(&m->pt_lock);
	mutex_lock(&m->pin_lock);
	revoked_ok = mdev_revoke_vm_hw_mappings_locked(m, true);
	mutex_unlock(&m->pin_lock);
	mutex_unlock(&m->pt_lock);
	mutex_unlock(&m->chan_lock);

	if (READ_ONCE(d->pf_fatal_reset) ||
	    READ_ONCE(d->pf_stop_state) != VGPU_PF_STOP_RUNNING)
		return VGPU_VM_ISO_PF_STOP_ACTIVE;
	if (!revoked_ok)
		return VGPU_VM_ISO_NEED_PF_STOP;
	if (vgpu_fault_peek(m->vm_id, m->generation, VGPU_FAULT_PF_STOP_SUPPRESS))
		return VGPU_VM_ISO_NEED_PF_STOP;

	pr_info("vgpu_rs[vm%u]: isolated quarantined VM locally (siblings unaffected) before DMA release\n",
		m->vm_id);
	return VGPU_VM_ISO_ISOLATED;
}

/* Finalize any DMA mappings or pins left behind after a quarantined
 * mdev_quiesce_and_unpin() INSIDE vgpu_vfio_close() while VFIO is still
 * attached (allowing vfio_unpin_pages()) and holds a live THIS_MODULE ref.
 * Attempts VM-local isolation first so healthy siblings survive local VM
 * quarantine, escalating to PF-wide stop only when local isolation is
 * unconfirmed or PF stop is already active (Astra R12 #10 & PR #4 M2). */
static void mdev_finalize_quarantined_close(struct vgpu_rs_mdev *m)
{
	struct vgpu_rs_dev *d = m->parent;
	struct vgpu_pt_node *pt, *pt_tmp;
	struct vgpu_pin_entry *pe, *pe_tmp;
	struct vgpu_meta_pin_entry *me, *me_tmp;
	struct vgpu_run_entry *re, *re_tmp;
	struct vgpu_contig_entry *ce, *ce_tmp;
	struct vgpu_ce_staged_pre *spre, *spre_tmp;
	enum vgpu_vm_iso_result iso_res;
	bool has_residual;
	bool allow_dma_release;
	bool owner_ok = true;
	u64 discharged_pins = 0ULL;

	if (!d)
		return;

	mutex_lock(&m->chan_lock);
	mutex_lock(&m->pt_lock);
	mutex_lock(&m->pin_lock);
	has_residual = !list_empty(&m->pt_list) ||
		       !list_empty(&m->pin_list) ||
		       !list_empty(&m->run_list) ||
		       !list_empty(&m->alias_run_list) ||
		       !list_empty(&m->meta_pin_list) ||
		       !list_empty(&m->contig_list) ||
		       !list_empty(&m->alloc_mem_list) ||
		       m->shadow_pd0_cpu != NULL ||
		       m->shadow_pd0_qnode != NULL ||
		       mdev_has_any_shadow_locked(m);
	mutex_unlock(&m->pin_lock);
	mutex_unlock(&m->pt_lock);
	mutex_unlock(&m->chan_lock);
	if (!has_residual)
		return;

	iso_res = mdev_isolate_vm_local(m);
	if (iso_res == VGPU_VM_ISO_ISOLATED) {
		allow_dma_release = true;
		vgpu_fault_note_iso_outcome(m->vm_id, true, false, false);
	} else {
		bool suppressed = false;
		allow_dma_release = mdev_wait_or_run_pf_stop(d);
		if (allow_dma_release &&
		    vgpu_fault_consume(m->vm_id, m->generation, VGPU_FAULT_PF_STOP_SUPPRESS)) {
			/* Real PF emergency stop ALREADY executed on hardware; suppress its
			 * confirmation to test persistent quarantine retention + VFIO pin discharge. */
			allow_dma_release = false;
			suppressed = true;
		}
		vgpu_fault_note_iso_outcome(m->vm_id, false, true, suppressed);
		if (!allow_dma_release) {
			owner_ok = mdev_quarantine_ensure_owner(d);
			WARN_ON_ONCE(!owner_ok);
		}
	}

	mutex_lock(&m->chan_lock);
	mutex_lock(&m->pt_lock);
	mutex_lock(&m->pin_lock);

	/* Final PF-stop recheck: if another sibling initiated PF stop between
	 * VM-local isolation and lock acquisition, synchronize with PF stop! */
	if (allow_dma_release && iso_res == VGPU_VM_ISO_ISOLATED &&
	    (READ_ONCE(d->pf_fatal_reset) ||
	     READ_ONCE(d->pf_stop_state) != VGPU_PF_STOP_RUNNING)) {
		mutex_unlock(&m->pin_lock);
		mutex_unlock(&m->pt_lock);
		mutex_unlock(&m->chan_lock);
		allow_dma_release = mdev_wait_or_run_pf_stop(d);
		if (!allow_dma_release) {
			owner_ok = mdev_quarantine_ensure_owner(d);
			WARN_ON_ONCE(!owner_ok);
		}
		mutex_lock(&m->chan_lock);
		mutex_lock(&m->pt_lock);
		mutex_lock(&m->pin_lock);
	}

	list_for_each_entry_safe(pt, pt_tmp, &m->pt_list, lnode) {
		hlist_del(&pt->hnode);
		hlist_del(&pt->dma_hnode);
		if (!hlist_unhashed(&pt->page_hnode))
			hlist_del_init(&pt->page_hnode);
		list_del(&pt->lnode);
		pt->meta_pin = NULL;
		if (allow_dma_release) {
			mdev_pt_free_shadow_root(d, pt);
			if (pt->cpu)
				dma_free_coherent(&d->pdev->dev, 4096, pt->cpu, pt->dma);
			kfree(pt->gcopy);
			kfree(pt);
		} else if (owner_ok) {
			if (pt->vas_nodes) {
				kvfree(pt->vas_nodes);
				pt->vas_nodes = NULL;
				pt->vas_node_cnt = 0;
				pt->vas_node_cap = 0;
				pt->vas_clean = false;
			}
			mdev_quarantine_pt_entry(d, pt);
		}
	}
	m->vas_fast_epoch++;
	/* Detach and dispose/quarantine all channel shadow references BEFORE freeing
	 * or quarantining m->shadow_pd0_cpu so detach never writes freed memory. */
	mdev_dispose_all_shadows_locked(m, allow_dma_release, owner_ok);
	if (m->shadow_pd0_cpu) {
		if (allow_dma_release) {
			dma_free_coherent(&d->pdev->dev, PAGE_SIZE, m->shadow_pd0_cpu, m->shadow_pd0_dma);
			m->shadow_pd0_cpu = NULL;
			m->shadow_pd0_dma = 0;
			kfree(m->shadow_pd0_qnode);
			m->shadow_pd0_qnode = NULL;
			bitmap_zero(m->shadow_slot_bm, VGPU_CE_SHADOW_SLOT_COUNT);
		} else {
			/* Quarantine: hand off to reclaimable global quarantine list so any
			 * unquiesced GPU fetch never hits freed host memory and confirmed PF
			 * stop can reclaim the coherent allocation without leaking it. */
			struct vgpu_contig_entry *qce = m->shadow_pd0_qnode;
			m->shadow_pd0_qnode = NULL;
			if (owner_ok && qce) {
				qce->cpu = m->shadow_pd0_cpu;
				qce->dma = m->shadow_pd0_dma;
				qce->size = PAGE_SIZE;
				mdev_quarantine_contig_entry(d, qce);
			} else {
				kfree(qce);
			}
			m->shadow_pd0_cpu = NULL;
			m->shadow_pd0_dma = 0;
		}
	} else if (m->shadow_pd0_qnode) {
		kfree(m->shadow_pd0_qnode);
		m->shadow_pd0_qnode = NULL;
	}
	list_for_each_entry_safe(spre, spre_tmp, &m->ce_pre_overlays, lnode) {
		list_del(&spre->lnode);
		kfree(spre->old_data);
		kfree(spre->data);
		kfree(spre);
	}
	m->pt_node_count = 0;
	m->has_sys_pt = false;
	smp_store_release(&m->bar1_has_pt_overlap, false);
	bitmap_zero(m->pt_page_bloom, 65536);
	bitmap_zero(m->bar_pt_bloom, 65536);
	bitmap_zero(m->bar1_pt_bloom, 65536);
	mdev_reset_bar_pt_pages(m);
	{
		unsigned long dflags;
		spin_lock_irqsave(&m->dirty_pt_lock, dflags);
		m->dirty_pt_cnt = 0;
		m->pt_full_resync = true;
		spin_unlock_irqrestore(&m->dirty_pt_lock, dflags);
	}
	atomic_inc(&m->va_tlb_gen);
	atomic_inc(&m->bar_tlb_gen);
	atomic_set(&m->pt_vram_dirty, 1);

	list_for_each_entry_safe(pe, pe_tmp, &m->pin_list, lnode) {
		rb_erase(&pe->rb, &m->pin_rb);
		hlist_del(&pe->hnode);
		list_del(&pe->lnode);
		if (allow_dma_release) {
			dma_unmap_page(&d->pdev->dev, pe->dma, PAGE_SIZE, DMA_BIDIRECTIONAL);
			mdev_release_drv_dma_pin(pe->page);
			vfio_unpin_pages(&m->vdev, pe->iova, 1);
			kfree(pe);
		} else {
			vfio_unpin_pages(&m->vdev, pe->iova, 1);
			discharged_pins++;
			if (owner_ok)
				mdev_quarantine_pin_entry(d, pe);
		}
		if (m->pin_count > 0)
			m->pin_count--;
	}
	m->pin_rb = RB_ROOT;
	m->pin_count = 0;

	list_for_each_entry_safe(re, re_tmp, &m->run_list, lnode) {
		u32 off = 0;
		rb_erase(&re->rb, &m->run_rb);
		if (re->is_var_run)
			list_del(&re->vnode);
		else
			hlist_del(&re->hnode);
		list_del(&re->lnode);
		if (allow_dma_release) {
			dma_unmap_sgtable(&d->pdev->dev, &re->sgt, DMA_BIDIRECTIONAL, 0);
			sg_free_table(&re->sgt);
			if (re->pages && re->npages > 0u)
				mdev_release_drv_dma_pins(re->pages, re->npages);
			while (off < re->npages) {
				u32 step = min_t(u32, re->npages - off, 512u);
				vfio_unpin_pages(&m->vdev, re->iova + ((u64)off << 12), step);
				discharged_pins += step;
				off += step;
			}
			kvfree(re->pages);
			kfree(re);
		} else {
			while (off < re->npages) {
				u32 step = min_t(u32, re->npages - off, 512u);
				vfio_unpin_pages(&m->vdev, re->iova + ((u64)off << 12), step);
				discharged_pins += step;
				off += step;
			}
			if (owner_ok)
				mdev_quarantine_run_entry(d, re);
		}
		if (m->run_count > 0)
			m->run_count--;
	}
	m->run_rb = RB_ROOT;
	m->run_count = 0;
	m->var_run_count = 0;
	list_for_each_entry_safe(re, re_tmp, &m->alias_run_list, lnode) {
		u32 off = 0;
		list_del(&re->lnode);
		if (allow_dma_release) {
			dma_unmap_sgtable(&d->pdev->dev, &re->sgt, DMA_BIDIRECTIONAL, 0);
			sg_free_table(&re->sgt);
			if (re->pages && re->npages > 0u)
				mdev_release_drv_dma_pins(re->pages, re->npages);
			while (off < re->npages) {
				u32 step = min_t(u32, re->npages - off, 512u);
				vfio_unpin_pages(&m->vdev, re->iova + ((u64)off << 12), step);
				discharged_pins += step;
				off += step;
			}
			kvfree(re->pages);
			kfree(re);
		} else {
			while (off < re->npages) {
				u32 step = min_t(u32, re->npages - off, 512u);
				vfio_unpin_pages(&m->vdev, re->iova + ((u64)off << 12), step);
				discharged_pins += step;
				off += step;
			}
			if (owner_ok)
				mdev_quarantine_run_entry(d, re);
		}
		if (m->alias_run_count > 0u)
			m->alias_run_count--;
	}
	m->alias_run_count = 0;
	memset(m->run_fail, 0, sizeof(m->run_fail));

	list_for_each_entry_safe(ce, ce_tmp, &m->contig_list, lnode) {
		list_del(&ce->lnode);
		if (allow_dma_release) {
			if (ce->cpu)
				dma_free_coherent(&d->pdev->dev, ce->size, ce->cpu, ce->dma);
			kfree(ce);
		} else if (owner_ok) {
			mdev_quarantine_contig_entry(d, ce);
		}
	}
	m->contig_buf_count = 0;
	/* Metadata pins are pure CPU read-only VFIO pins (zero GPU DMA mapping),
	 * so always discharge them cleanly on close (Astra PR #4 Round-5 #3). */
	list_for_each_entry_safe(me, me_tmp, &m->meta_pin_list, lnode) {
		rb_erase(&me->rb, &m->meta_pin_rb);
		hlist_del(&me->hnode);
		list_del(&me->lnode);
		vfio_unpin_pages(&m->vdev, me->iova, 1);
		discharged_pins++;
		kfree(me);
		if (m->meta_pin_count > 0u)
			m->meta_pin_count--;
	}
	m->meta_pin_rb = RB_ROOT;
	m->meta_pin_count = 0;
	mdev_alloc_mem_clear_all_locked(m);
	if (!allow_dma_release)
		vgpu_fault_note_quarantine_stats(vgpu_ce_shadow_quarantined_bytes(&d->shadow_quarantine),
						 discharged_pins);

	mutex_unlock(&m->pin_lock);
	mutex_unlock(&m->pt_lock);
	mutex_unlock(&m->chan_lock);
}

#if IS_ENABLED(CONFIG_VFIO_VIRQFD)
static bool vgpu_ioeventfd_bar0_off_allowed(const struct vgpu_rs_mdev *m, u32 bar0_off)
{
	u32 pcfg_off = mdev_pcfg_off(m);

	/* Allow ONLY idempotent/stateless fast-path BAR0 registers so virqfd
	 * workqueue deferral can never reorder/clobber stateful PCI config writes
	 * (0x00..0xff) or touch PRAMIN/reset:
	 * 1. Extended read-only NV_PCFG quirk window (pcfg_off + 0x100 .. +0x1000,
	 *    e.g. QEMU's NVIDIA quirk at 0x88704 where mdev_cfg_byte_wmask == 0).
	 * 2. GSP command-queue head kick (0x110c00, handled inline atomically).
	 * 3. Real BAR0 work-submit doorbells (0xbb0090 / 0x810090; 0x30090 is a
	 *    BAR1-only alias and is intentionally rejected on BAR0). */
	if (bar0_off >= pcfg_off + 0x100u &&
	    bar0_off + 4u <= pcfg_off + VGPU_MDEV_PCFG_SIZE)
		return true;
	if (bar0_off == 0x00110c00u)
		return true;
	if (bar0_off == 0x00bb0090u || bar0_off == 0x00810090u)
		return true;
	return false;
}

static int vgpu_ioeventfd_handler(void *opaque, void *unused)
{
	struct vgpu_ioeventfd_entry *e = opaque;
	struct vgpu_rs_mdev *m = e->m;

	(void)unused;
	if (atomic_read(&m->open_count) <= 0)
		return 0;
	atomic64_inc(&m->prof_ioeventfd_ops);
	/* Extended NV_PCFG offsets (>= 0x100, e.g. 0x88704) have wmask == 0 in
	 * mdev_cfg_byte_wmask(): complete inline with zero workqueue hop. */
	{
		u32 pcfg_off = mdev_pcfg_off(m);
		if (e->bar0_off >= pcfg_off + 0x100u &&
		    e->bar0_off + 4u <= pcfg_off + VGPU_MDEV_PCFG_SIZE)
			return 0;
	}
	/* Fast atomic wakeup for GSP command-queue head kick (0x110c00): avoids
	 * workqueue scheduling hop while keeping bar0_model shadow consistent. */
	if (e->bar0_off == 0x00110c00u && m->bar0_model) {
		struct vgpu_guest_trap_action act;
		unsigned long flags;
		bool blocked;

		memset(&act, 0, sizeof(act));
		spin_lock_irqsave(&m->bar0_lock, flags);
		blocked = READ_ONCE(m->slice_evicted) || READ_ONCE(m->evict_in_progress);
		if (!blocked)
			vgpu_guest_bar0_write32(m->bar0_model, e->bar0_off, e->data, &act);
		spin_unlock_irqrestore(&m->bar0_lock, flags);
		if (blocked)
			return 0;
		if (act.kind == VGPU_TRAP_GSP_QUEUE_KICK) {
			atomic64_set(&m->last_activity_ns, ktime_get_ns());
			atomic_set(&m->gsp_kick, 1);
			wake_up_interruptible(&m->gsp_wq);
			return 0;
		}
	}
	atomic64_set(&e->armed_session_gen, (s64)READ_ONCE(m->session_gen));
	return 1;
}

static void vgpu_ioeventfd_thread(void *opaque, void *unused)
{
	struct vgpu_ioeventfd_entry *e = opaque;
	struct vgpu_rs_mdev *m = e->m;
	u64 armed_gen = (u64)atomic64_read(&e->armed_session_gen);

	(void)unused;
	if (atomic_read(&m->open_count) <= 0)
		return;
	/* Only real BAR0 doorbells (0xbb0090 / 0x810090) defer to the worker;
	 * validate armed_gen atomically with hardware admission under chan_lock. */
	if (e->bar0_off == 0x00bb0090u || e->bar0_off == 0x00810090u)
		mdev_bar0_doorbell_deferred(m, e->bar0_off, e->data, armed_gen);
}

static void mdev_ioeventfd_cleanup(struct vgpu_rs_mdev *m)
{
	struct vgpu_ioeventfd_entry *e, *tmp;
	LIST_HEAD(dead);

	mutex_lock(&m->ioeventfd_lock);
	list_splice_init(&m->ioeventfd_list, &dead);
	m->ioeventfd_count = 0u;
	mutex_unlock(&m->ioeventfd_lock);

	list_for_each_entry_safe(e, tmp, &dead, lnode) {
		list_del(&e->lnode);
		vfio_virqfd_disable(&e->virqfd);
		kfree(e);
	}
}

static long vgpu_vfio_ioeventfd(struct vgpu_rs_mdev *m, unsigned long arg)
{
	struct vfio_device_ioeventfd ioeventfd;
	unsigned long minsz = offsetofend(struct vfio_device_ioeventfd, fd);
	u32 region, bar0_off, msix_off, msix_sz, data32;
	u64 off;
	struct vgpu_ioeventfd_entry *e, *found = NULL;
	int rc;

	if (copy_from_user(&ioeventfd, (void __user *)arg, minsz))
		return -EFAULT;
	if (ioeventfd.argsz < minsz)
		return -EINVAL;
	if (ioeventfd.argsz >= sizeof(ioeventfd)) {
		if (copy_from_user(&ioeventfd, (void __user *)arg, sizeof(ioeventfd)))
			return -EFAULT;
		if (ioeventfd.reserved != 0u)
			return -EINVAL;
	}
	if ((ioeventfd.flags & ~VFIO_DEVICE_IOEVENTFD_SIZE_MASK) != 0u ||
	    (ioeventfd.flags & VFIO_DEVICE_IOEVENTFD_SIZE_MASK) != VFIO_DEVICE_IOEVENTFD_32)
		return -EINVAL;
	if (ioeventfd.data > U32_MAX)
		return -EINVAL;

	region = (u32)(ioeventfd.offset >> 40);
	off = ioeventfd.offset & ((1ULL << 40) - 1ULL);
	if (region != VFIO_PCI_BAR0_REGION_INDEX || (off & 3ULL) != 0ULL ||
	    off + 4ULL > mdev_bar0_size(m))
		return -EINVAL;

	bar0_off = (u32)off;
	data32 = (u32)ioeventfd.data;
	msix_off = mdev_is_zero_fb(m) ? VGPU_MDEV_MSIX_TBL_OFF_GB20B : VGPU_MDEV_MSIX_TBL_OFF;
	msix_sz = mdev_max_irqs(m) * 16u;
	if (bar0_off + 4u > msix_off && bar0_off < msix_off + msix_sz)
		return -EINVAL;

	/* Always allow de-assignment (fd == -1) even if bar0_ioeventfd was toggled
	 * off at runtime so userspace can cleanly remove existing registrations. */
	if (ioeventfd.fd == -1) {
		mutex_lock(&m->ioeventfd_lock);
		list_for_each_entry(e, &m->ioeventfd_list, lnode) {
			if (e->bar0_off == bar0_off && e->data == data32) {
				list_del(&e->lnode);
				if (m->ioeventfd_count > 0u)
					m->ioeventfd_count--;
				found = e;
				break;
			}
		}
		mutex_unlock(&m->ioeventfd_lock);
		if (!found)
			return -ENOENT;
		vfio_virqfd_disable(&found->virqfd);
		kfree(found);
		return 0;
	}
	if (!READ_ONCE(vgpu_bar0_ioeventfd))
		return -ENOTTY;
	if (ioeventfd.fd < 0)
		return -EINVAL;
	if (!vgpu_ioeventfd_bar0_off_allowed(m, bar0_off))
		return -EINVAL;

	mutex_lock(&m->ioeventfd_lock);
	list_for_each_entry(e, &m->ioeventfd_list, lnode) {
		if (e->bar0_off == bar0_off && e->data == data32) {
			mutex_unlock(&m->ioeventfd_lock);
			return -EEXIST;
		}
	}
	if (m->ioeventfd_count >= VGPU_MDEV_MAX_IOEVENTFDS) {
		mutex_unlock(&m->ioeventfd_lock);
		return -ENOSPC;
	}
	e = kzalloc(sizeof(*e), GFP_KERNEL);
	if (!e) {
		mutex_unlock(&m->ioeventfd_lock);
		return -ENOMEM;
	}
	e->m = m;
	e->bar0_off = bar0_off;
	e->data = data32;
	rc = vfio_virqfd_enable(e, vgpu_ioeventfd_handler, vgpu_ioeventfd_thread,
				NULL, &e->virqfd, ioeventfd.fd);
	if (rc) {
		mutex_unlock(&m->ioeventfd_lock);
		kfree(e);
		return rc;
	}
	list_add_tail(&e->lnode, &m->ioeventfd_list);
	m->ioeventfd_count++;
	mutex_unlock(&m->ioeventfd_lock);
	pr_info("vgpu_rs[vm%u]: VFIO_DEVICE_IOEVENTFD registered bar0+0x%x data=0x%x (total=%u)\n",
		m->vm_id, bar0_off, data32, m->ioeventfd_count);
	return 0;
}
#else
static void mdev_ioeventfd_cleanup(struct vgpu_rs_mdev *m)
{
	(void)m;
}
#endif

static void vgpu_vfio_close(struct vfio_device *vdev)
{
	struct vgpu_rs_mdev *m = container_of(vdev, struct vgpu_rs_mdev, vdev);
	bool closed = false;

	mutex_lock(&m->evict_lock);
	if (atomic_dec_and_test(&m->open_count)) {
		closed = true;
		mdev_ioeventfd_cleanup(m);
		mutex_lock(&m->chan_lock);
		WRITE_ONCE(m->rescan_work_stop, true);
		mutex_unlock(&m->chan_lock);
		cancel_work_sync(&m->shadow_rescan_work);
		if (m->gsp_thread) {
			/* kthread_stop() sets KTHREAD_SHOULD_STOP and wakes the worker
			 * safely even while parked on m->gsp_wq (#99 Astra R2 #1). */
			kthread_stop(m->gsp_thread);
			m->gsp_thread = NULL;
			WRITE_ONCE(m->gsp_paused, false);
		}
		if (vgpu_fault_consume(m->vm_id, m->generation, VGPU_FAULT_FORCE_QUARANTINE_CLOSE) ||
		    vgpu_fault_peek(m->vm_id, m->generation, VGPU_FAULT_ROOT_FREE_FAIL) ||
		    vgpu_fault_peek(m->vm_id, m->generation, VGPU_FAULT_MMU_FLUSH_FAIL) ||
		    vgpu_fault_peek(m->vm_id, m->generation, VGPU_FAULT_PF_STOP_SUPPRESS)) {
			mutex_lock(&m->chan_lock);
			if (m->rel_fsm)
				(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
			m->teardown_quarantined = true;
			mutex_unlock(&m->chan_lock);
		}
		mdev_quiesce_and_unpin(m, false);
		mdev_clear_irqs(m);
		WRITE_ONCE(m->queue_linked, false);
		atomic_set(&m->doorbell_seen, 0);
		m->pending_rmargs_gpa = 0;
		kfree(m->q_ptes);
		m->q_ptes = NULL;
		m->q_pte_count = 0;
	}
	/* Release evict_lock BEFORE mdev_finalize_quarantined_close() because PF
	 * emergency reset takes device_lock(&d->pdev->dev) while vgpu_rs_remove()
	 * holds device_lock -> vgpu_mdev_remove() -> evict_lock (#99 Auditor #2). */
	mutex_unlock(&m->evict_lock);

	if (closed) {
		mdev_finalize_quarantined_close(m);
		{
			u64 db_p50_us = 0, db_p99_us = 0, db_max_us = 0;
			vgpu_db_lat_percentiles_us(&m->prof_db_lat, &db_p50_us, &db_p99_us, &db_max_us);
			pr_info("vgpu_rs[vm%u]: PROF bar1=%lld(%lldms) bar3=%lld(%lldms) pramin=%lld(%lldms) db=%lld(%lldms p50=%lluus p99=%lluus max=%lluus) ioefd=%lld vas_fast=%lld vas_slow=%lld(%lldms full=%lld) ce=%lld(%lldms) shadow=(bytes=%llu peak_pb_dw=%u peak_gpe=%u stalls=%llu max_ret=%zu) mmu=%lld(%lldms) lg_sys=%lld/%lld\n",
				m->vm_id,
				atomic64_read(&m->prof_bar1_ops), atomic64_read(&m->prof_bar1_ns) / 1000000LL,
				atomic64_read(&m->prof_bar3_ops), atomic64_read(&m->prof_bar3_ns) / 1000000LL,
				atomic64_read(&m->prof_pramin_ops), atomic64_read(&m->prof_pramin_ns) / 1000000LL,
				atomic64_read(&m->prof_db_ops), atomic64_read(&m->prof_db_ns) / 1000000LL,
				db_p50_us, db_p99_us, db_max_us,
				atomic64_read(&m->prof_ioeventfd_ops),
				atomic64_read(&m->prof_vas_fast),
				atomic64_read(&m->prof_vas_slow), atomic64_read(&m->prof_vas_slow_ns) / 1000000LL,
				atomic64_read(&m->prof_full_resync),
				atomic64_read(&m->prof_ce_ops), atomic64_read(&m->prof_ce_ns) / 1000000LL,
				m->prof_shadow_copied_bytes, m->prof_shadow_peak_pb_dw,
				m->prof_shadow_peak_gpe, m->prof_shadow_stalls,
				m->prof_shadow_max_retained_bytes,
				atomic64_read(&m->prof_mmu_ops), atomic64_read(&m->prof_mmu_ns) / 1000000LL,
				atomic64_read(&m->prof_large_sys_ok), atomic64_read(&m->prof_large_sys_fallback));
		}
		pr_info("vgpu_rs[vm%u]: VFIO close cleanly completed\n", m->vm_id);
	}
}

static ssize_t vgpu_vfio_read(struct vfio_device *vdev, char __user *buf,
			      size_t count, loff_t *ppos)
{
	struct vgpu_rs_mdev *m = container_of(vdev, struct vgpu_rs_mdev, vdev);
	u64 pos = (u64)*ppos;
	u32 region = (u32)(pos >> 40);
	u64 off = pos & ((1ULL << 40) - 1ULL);
	u8 tmp[8];

	if (region == VFIO_PCI_CONFIG_REGION_INDEX) {
		size_t n;
		if (off >= VGPU_MDEV_CFG_SIZE)
			return -EINVAL;
		n = min_t(size_t, count, VGPU_MDEV_CFG_SIZE - off);
		if (copy_to_user(buf, m->pci_cfg + off, n))
			return -EFAULT;
		*ppos += n;
		return n;
	}
	if (region == VFIO_PCI_BAR0_REGION_INDEX) {
		u64 bar0_sz = mdev_bar0_size(m);
		if (off + count > bar0_sz || count > sizeof(tmp))
			return -EINVAL;
		mdev_bar0_read(m, (u32)off, tmp, count);
		if (copy_to_user(buf, tmp, count))
			return -EFAULT;
		*ppos += count;
		return count;
	}
	if (region == VFIO_PCI_BAR1_REGION_INDEX || region == VFIO_PCI_BAR3_REGION_INDEX) {
		bool is_bar1 = (region == VFIO_PCI_BAR1_REGION_INDEX);
		u64 max_sz = is_bar1 ? VGPU_MDEV_BAR1_SIZE : VGPU_MDEV_BAR3_SIZE;
		if (mdev_is_zero_fb(m) || off + count > max_sz || count > sizeof(tmp))
			return -EINVAL;
		memset(tmp, 0, count);
		mdev_bar_aperture_rw(m, is_bar1, off, tmp, count, false,
				     is_bar1 ? &m->prof_bar1_ops : &m->prof_bar3_ops,
				     is_bar1 ? &m->prof_bar1_ns : &m->prof_bar3_ns);
		if (copy_to_user(buf, tmp, count))
			return -EFAULT;
		*ppos += count;
		return count;
	}
	return -EINVAL;
}

static ssize_t vgpu_vfio_write(struct vfio_device *vdev, const char __user *buf,
			       size_t count, loff_t *ppos)
{
	struct vgpu_rs_mdev *m = container_of(vdev, struct vgpu_rs_mdev, vdev);
	u64 pos = (u64)*ppos;
	u32 region = (u32)(pos >> 40);
	u64 off = pos & ((1ULL << 40) - 1ULL);
	u8 tmp[8];

	if (region == VFIO_PCI_CONFIG_REGION_INDEX) {
		size_t n;
		u8 kbuf[64];
		if (off >= VGPU_MDEV_CFG_SIZE)
			return -EINVAL;
		n = min_t(size_t, count, min_t(size_t, sizeof(kbuf), VGPU_MDEV_CFG_SIZE - off));
		if (copy_from_user(kbuf, buf, n))
			return -EFAULT;
		mdev_cfg_write_bytes(m, (loff_t)off, kbuf, n);
		*ppos += n;
		return n;
	}
	if (region == VFIO_PCI_BAR0_REGION_INDEX) {
		u64 bar0_sz = mdev_bar0_size(m);
		if (off + count > bar0_sz || count > sizeof(tmp))
			return -EINVAL;
		if (copy_from_user(tmp, buf, count))
			return -EFAULT;
		mdev_bar0_write(m, (u32)off, tmp, count);
		*ppos += count;
		return count;
	}
	if (region == VFIO_PCI_BAR1_REGION_INDEX || region == VFIO_PCI_BAR3_REGION_INDEX) {
		bool is_bar1 = (region == VFIO_PCI_BAR1_REGION_INDEX);
		u64 max_sz = is_bar1 ? VGPU_MDEV_BAR1_SIZE : VGPU_MDEV_BAR3_SIZE;
		if (mdev_is_zero_fb(m) || off + count > max_sz || count > sizeof(tmp))
			return -EINVAL;
		if (copy_from_user(tmp, buf, count))
			return -EFAULT;
		mdev_bar_aperture_rw(m, is_bar1, off, tmp, count, true,
				     is_bar1 ? &m->prof_bar1_ops : &m->prof_bar3_ops,
				     is_bar1 ? &m->prof_bar1_ns : &m->prof_bar3_ns);
		*ppos += count;
		return count;
	}
	return -EINVAL;
}

static int vgpu_fill_region_info(struct vgpu_rs_mdev *m, struct vfio_region_info *info)
{
	struct vgpu_rs_dev *d = m->parent;

	info->cap_offset = 0;
	info->offset = (u64)info->index << 40;
	switch (info->index) {
	case VFIO_PCI_BAR0_REGION_INDEX:
		info->size = mdev_bar0_size(m);
		info->flags = VFIO_REGION_INFO_FLAG_READ | VFIO_REGION_INFO_FLAG_WRITE;
		return 0;
	case VFIO_PCI_BAR1_REGION_INDEX:
		if (mdev_is_zero_fb(m)) {
			info->size = 0;
			info->flags = 0;
			return 0;
		}
		info->size = VGPU_MDEV_BAR1_SIZE;
		info->flags = VFIO_REGION_INFO_FLAG_READ | VFIO_REGION_INFO_FLAG_WRITE;
		down_read(&m->bar1_mmap_sem);
		if (d && d->bar1_hw_ready && m->bar1_mmap_active &&
		    m->bar1_slot < d->bar1_max_slots && m->bar1_hw_off != 0ULL &&
		    mdev_bar1_mmap_end(m, d) > mdev_bar1_mmap_start(m))
			info->flags |= VFIO_REGION_INFO_FLAG_MMAP | VFIO_REGION_INFO_FLAG_CAPS;
		up_read(&m->bar1_mmap_sem);
		return 0;
	case VFIO_PCI_BAR3_REGION_INDEX:
		if (mdev_is_zero_fb(m)) {
			info->size = 0;
			info->flags = 0;
			return 0;
		}
		info->size = VGPU_MDEV_BAR3_SIZE;
		info->flags = VFIO_REGION_INFO_FLAG_READ | VFIO_REGION_INFO_FLAG_WRITE;
		return 0;
	case VFIO_PCI_BAR2_REGION_INDEX:
	case VFIO_PCI_BAR4_REGION_INDEX:
	case VFIO_PCI_BAR5_REGION_INDEX:
	case VFIO_PCI_ROM_REGION_INDEX:
	case VFIO_PCI_VGA_REGION_INDEX:
		info->size = 0;
		info->flags = 0;
		return 0;
	case VFIO_PCI_CONFIG_REGION_INDEX:
		info->size = VGPU_MDEV_CFG_SIZE;
		info->flags = VFIO_REGION_INFO_FLAG_READ | VFIO_REGION_INFO_FLAG_WRITE;
		return 0;
	default:
		return -EINVAL;
	}
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)
static int vgpu_vfio_get_region_info_caps(struct vfio_device *vdev,
					  struct vfio_region_info *info,
					  struct vfio_info_cap *caps)
{
	struct vgpu_rs_mdev *m = container_of(vdev, struct vgpu_rs_mdev, vdev);
	struct vgpu_rs_dev *d = m->parent;
	int rc = vgpu_fill_region_info(m, info);

	if (rc)
		return rc;
	/* Use the exact flag snapshot already taken atomically by vgpu_fill_region_info()
	 * under bar1_mmap_sem so FLAG_CAPS and the sparse mmap cap never disagree (#101). */
	if (info->index == VFIO_PCI_BAR1_REGION_INDEX &&
	    (info->flags & VFIO_REGION_INFO_FLAG_CAPS) && d) {
		u64 mmap_start = mdev_bar1_mmap_start(m);
		u64 mmap_end = mdev_bar1_mmap_end(m, d);
		struct {
			struct vfio_region_info_cap_sparse_mmap hdr;
			struct vfio_region_sparse_mmap_area area;
		} sparse = {
			.hdr = {
				.header = {
					.id = VFIO_REGION_INFO_CAP_SPARSE_MMAP,
					.version = 1,
				},
				.nr_areas = 1,
			},
			.area = {
				.offset = mmap_start,
				.size = mmap_end - mmap_start,
			},
		};
		rc = vfio_info_add_capability(caps, &sparse.hdr.header, sizeof(sparse));
		if (rc)
			return rc;
	}
	return 0;
}
#endif

static int vgpu_vfio_set_irqs(struct vgpu_rs_mdev *m, unsigned long arg)
{
	struct vfio_irq_set hdr;
	unsigned long minsz = offsetof(struct vfio_irq_set, data);
	s32 *fds = NULL;
	unsigned long flags;
	u32 i;

	if (copy_from_user(&hdr, (void __user *)arg, minsz))
		return -EFAULT;
	if (hdr.argsz < minsz || hdr.index >= VFIO_PCI_NUM_IRQS)
		return -EINVAL;
	if (hdr.flags & VFIO_IRQ_SET_DATA_NONE) {
		if (hdr.count == 0) {
			spin_lock_irqsave(&m->irq_lock, flags);
			if (hdr.index == VFIO_PCI_MSIX_IRQ_INDEX)
				m->msix_enabled = false;
			else if (hdr.index == VFIO_PCI_MSI_IRQ_INDEX)
				m->msi_enabled = false;
			spin_unlock_irqrestore(&m->irq_lock, flags);
		}
		return 0;
	}
	if (!(hdr.flags & VFIO_IRQ_SET_DATA_EVENTFD))
		return 0;
	{
		u32 max_irqs = (hdr.index == VFIO_PCI_MSIX_IRQ_INDEX) ? mdev_max_irqs(m) : 1u;
		if (hdr.index != VFIO_PCI_INTX_IRQ_INDEX &&
		    hdr.index != VFIO_PCI_MSI_IRQ_INDEX &&
		    hdr.index != VFIO_PCI_MSIX_IRQ_INDEX)
			return -EINVAL;
		if (hdr.count == 0 || hdr.start >= max_irqs ||
		    hdr.count > max_irqs - hdr.start)
			return -EINVAL;
	}
	if (hdr.argsz < minsz + hdr.count * sizeof(s32))
		return -EINVAL;

	fds = kmalloc_array(hdr.count, sizeof(s32), GFP_KERNEL);
	if (!fds)
		return -ENOMEM;
	if (copy_from_user(fds, (void __user *)(arg + minsz), hdr.count * sizeof(s32))) {
		kfree(fds);
		return -EFAULT;
	}

	for (i = 0; i < hdr.count; i++) {
		struct eventfd_ctx *efd = NULL, *old = NULL;
		u32 vec = hdr.start + i;

		if (fds[i] >= 0) {
			efd = eventfd_ctx_fdget(fds[i]);
			if (IS_ERR(efd)) {
				kfree(fds);
				return PTR_ERR(efd);
			}
		}
		spin_lock_irqsave(&m->irq_lock, flags);
		if (hdr.index == VFIO_PCI_INTX_IRQ_INDEX && vec == 0) {
			old = m->intx_efd;
			m->intx_efd = efd;
		} else if (hdr.index == VFIO_PCI_MSI_IRQ_INDEX && vec == 0) {
			old = m->msi_efd;
			m->msi_efd = efd;
			m->msi_enabled = (efd != NULL);
		} else if (hdr.index == VFIO_PCI_MSIX_IRQ_INDEX) {
			old = m->msix_efds[vec];
			m->msix_efds[vec] = efd;
			if (efd)
				m->msix_enabled = true;
		} else {
			old = efd;
		}
		spin_unlock_irqrestore(&m->irq_lock, flags);
		if (old)
			eventfd_ctx_put(old);
	}
	kfree(fds);
	if (hdr.index == VFIO_PCI_MSIX_IRQ_INDEX)
		mdev_msix_flush_pending(m);
	return 0;
}

static long vgpu_vfio_ioctl(struct vfio_device *vdev, unsigned int cmd, unsigned long arg)
{
	struct vgpu_rs_mdev *m = container_of(vdev, struct vgpu_rs_mdev, vdev);
	unsigned long minsz;

	if (cmd == VFIO_DEVICE_GET_INFO) {
		struct vfio_device_info info;
		minsz = offsetofend(struct vfio_device_info, num_irqs);
		if (copy_from_user(&info, (void __user *)arg, minsz))
			return -EFAULT;
		if (info.argsz < minsz)
			return -EINVAL;
		info.flags = VFIO_DEVICE_FLAGS_PCI | VFIO_DEVICE_FLAGS_RESET;
		info.num_regions = VFIO_PCI_NUM_REGIONS;
		info.num_irqs = VFIO_PCI_NUM_IRQS;
		return copy_to_user((void __user *)arg, &info, minsz) ? -EFAULT : 0;
	}
	if (cmd == VFIO_DEVICE_RESET) {
		unsigned long flags;
		u64 reset_gen;
		long ret = 0;

		mutex_lock(&m->evict_lock);
		if (READ_ONCE(m->slice_evicted)) {
			bool quarantined;

			spin_lock_irqsave(&m->bar0_lock, flags);
			vgpu_guest_bar0_reset(m->bar0_model);
			m->pending_gb202_cot = false;
			WRITE_ONCE(m->pending_rmargs_gpa, 0ULL);
			spin_unlock_irqrestore(&m->bar0_lock, flags);
			mutex_lock(&m->chan_lock);
			quarantined = m->teardown_quarantined ||
				      (m->rel_fsm &&
				       vgpu_release_state(m->rel_fsm) == VGPU_REL_STATE_QUARANTINED);
			mutex_unlock(&m->chan_lock);
			mutex_unlock(&m->evict_lock);
			return quarantined ? -EIO : 0;
		}
		spin_lock_irqsave(&m->bar0_lock, flags);
		vgpu_guest_bar0_reset(m->bar0_model);
		m->pending_gb202_cot = false;
		WRITE_ONCE(m->pending_rmargs_gpa, 0ULL);
		reset_gen = m->reset_req_gen + 1ULL;
		WRITE_ONCE(m->reset_req_gen, reset_gen);
		spin_unlock_irqrestore(&m->bar0_lock, flags);
		wake_up_interruptible(&m->gsp_wq);
		/* Complete reset synchronously waiting strictly for THIS request's
		 * generation (never satisfied by an earlier in-flight reset), with
		 * timeout exceeding the 5 s quiesce drain window, and always prioritize
		 * quarantined -EIO over -ETIMEDOUT (Astra #13, R3 #4, R6 #4). */
		{
			bool timed_out = false;
			u64 done_gen, ok_gen;
			bool quarantined;

			if (m->gsp_thread) {
				if (!wait_event_timeout(m->reset_wq,
							READ_ONCE(m->reset_done_gen) >= reset_gen,
							msecs_to_jiffies(7000)))
					timed_out = true;
			}
			spin_lock_irqsave(&m->bar0_lock, flags);
			done_gen = m->reset_done_gen;
			ok_gen = m->reset_ok_gen;
			quarantined = m->reset_quarantined;
			spin_unlock_irqrestore(&m->bar0_lock, flags);
			if (done_gen >= reset_gen) {
				ret = (ok_gen >= reset_gen) ? 0 : -EIO;
			} else if (quarantined) {
				ret = -EIO;
			} else {
				mutex_lock(&m->chan_lock);
				quarantined = m->teardown_quarantined ||
					      (m->rel_fsm &&
					       vgpu_release_state(m->rel_fsm) == VGPU_REL_STATE_QUARANTINED);
				mutex_unlock(&m->chan_lock);
				if (quarantined)
					ret = -EIO;
				else
					ret = timed_out ? -ETIMEDOUT : 0;
			}
		}
		mutex_unlock(&m->evict_lock);
		return ret;
	}
	if (cmd == VFIO_DEVICE_GET_REGION_INFO) {
		struct vfio_region_info info;
		int rc;
		minsz = offsetofend(struct vfio_region_info, offset);
		if (copy_from_user(&info, (void __user *)arg, minsz))
			return -EFAULT;
		if (info.argsz < minsz)
			return -EINVAL;
		rc = vgpu_fill_region_info(m, &info);
		if (rc)
			return rc;
		return copy_to_user((void __user *)arg, &info, minsz) ? -EFAULT : 0;
	}
	if (cmd == VFIO_DEVICE_GET_IRQ_INFO) {
		struct vfio_irq_info info;
		minsz = offsetofend(struct vfio_irq_info, count);
		if (copy_from_user(&info, (void __user *)arg, minsz))
			return -EFAULT;
		if (info.argsz < minsz)
			return -EINVAL;
		switch (info.index) {
		case VFIO_PCI_INTX_IRQ_INDEX:
		case VFIO_PCI_MSI_IRQ_INDEX:
			info.flags = VFIO_IRQ_INFO_EVENTFD;
			info.count = 1;
			break;
		case VFIO_PCI_MSIX_IRQ_INDEX:
			info.flags = VFIO_IRQ_INFO_EVENTFD | VFIO_IRQ_INFO_AUTOMASKED;
			info.count = mdev_max_irqs(m);
			break;
		default:
			info.flags = 0;
			info.count = 0;
			break;
		}
		return copy_to_user((void __user *)arg, &info, minsz) ? -EFAULT : 0;
	}
	if (cmd == VFIO_DEVICE_SET_IRQS)
		return vgpu_vfio_set_irqs(m, arg);
#if IS_ENABLED(CONFIG_VFIO_VIRQFD)
	if (cmd == VFIO_DEVICE_IOEVENTFD)
		return vgpu_vfio_ioeventfd(m, arg);
#endif

	return -ENOTTY;
}

/* Coordinated single-leader PF-wide stop & hardware PCIe reset protocol (Astra R10 #10 & #11):
 * - Under d->pf_stop_lock, exactly ONE caller transitions RUNNING -> IN_PROGRESS
 *   and performs sibling quarantine, referenced-sibling drain (with d->mdev_lock
 *   released BEFORE waiting, including the caller's own active_doorbells), and
 *   vgpu_rs_pf_emergency_stop_and_reset(d, all_drained).
 * - Every concurrent sibling caller waits outside per-mdev locks on d->pf_stop_done
 *   and observes the exact same VGPU_PF_STOP_CONFIRMED vs VGPU_PF_STOP_FAILED result.
 * - Must be called with NO per-mdev spinlocks or chan_lock/pt_lock/pin_lock held.
 *   (`vgpu_vfio_dma_unmap()` intentionally retains `m->unmap_lock` across this call
 *   to serialize concurrent VFIO unmaps on the same mdev; this helper never takes
 *   any mdev's `unmap_lock`.) */
static bool mdev_wait_or_run_pf_stop(struct vgpu_rs_dev *d)
{
	unsigned long flags;
	bool is_leader = false;

	if (!d)
		return false;

	spin_lock_irqsave(&d->pf_stop_lock, flags);
	if (d->pf_stop_state == VGPU_PF_STOP_CONFIRMED) {
		spin_unlock_irqrestore(&d->pf_stop_lock, flags);
		return true;
	}
	if (d->pf_stop_state == VGPU_PF_STOP_FAILED) {
		spin_unlock_irqrestore(&d->pf_stop_lock, flags);
		return false;
	}
	if (d->pf_stop_state == VGPU_PF_STOP_RUNNING) {
		d->pf_stop_state = VGPU_PF_STOP_IN_PROGRESS;
		WRITE_ONCE(d->pf_fatal_reset, true);
		is_leader = true;
	}
	spin_unlock_irqrestore(&d->pf_stop_lock, flags);

	if (!is_leader) {
		wait_for_completion(&d->pf_stop_done);
		return READ_ONCE(d->pf_stop_state) == VGPU_PF_STOP_CONFIRMED;
	}

	{
		struct vgpu_rs_mdev **snap = d->pf_stop_snap;
		u32 snap_cap = ARRAY_SIZE(d->pf_stop_snap);
		struct vgpu_rs_mdev *sib;
		u32 cnt = 0, i;
		bool all_drained = true;

		BUILD_BUG_ON(ARRAY_SIZE(d->pf_stop_snap) < VGPU_MDEV_MAX_PARKED_MDEVS);

		/* Snapshot driver-owned drain-reader refs into pre-allocated
		 * d->pf_stop_snap[128] under d->mdev_lock (zero fallible OOM
		 * allocation during emergency PF stop, #101 Astra R2 H3). */
		mutex_lock(&d->mdev_lock);
		list_for_each_entry(sib, &d->mdev_list, list) {
			mutex_lock(&sib->chan_lock);
			if (sib->rel_fsm)
				(void)vgpu_release_step(sib->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
			sib->teardown_quarantined = true;
			down_write(&sib->bar1_mmap_sem);
			sib->bar1_mmap_active = false;
			up_write(&sib->bar1_mmap_sem);
			mutex_unlock(&sib->chan_lock);
			if (cnt < snap_cap) {
				atomic_inc(&sib->drain_readers);
				snap[cnt++] = sib;
			} else {
				all_drained = false;
			}
		}
		mutex_unlock(&d->mdev_lock);

		for (i = 0; i < cnt; i++) {
			/* Revoke every existing BAR1 CPU & KVM EPT mapping BEFORE PF reset (#101 H3). */
			if (snap[i]->vdev.inode)
				unmap_mapping_range(snap[i]->vdev.inode->i_mapping,
						    (loff_t)VFIO_PCI_BAR1_REGION_INDEX << 40,
						    VGPU_MDEV_BAR1_SIZE, 1);
			if (wait_event_timeout(snap[i]->doorbell_wq,
					       READ_ONCE(snap[i]->active_doorbells) == 0u,
					       msecs_to_jiffies(5000)) == 0) {
				if (READ_ONCE(snap[i]->active_doorbells) != 0u)
					all_drained = false;
			}
			/* Decrement is the reader's LAST access to snap[i]; wake the
			 * PF-owned d->drain_readers_wq so remove cannot free snap[i]
			 * underneath wake_up_all() (Astra R12 #10). */
			if (atomic_dec_and_test(&snap[i]->drain_readers))
				wake_up_all(&d->drain_readers_wq);
			snap[i] = NULL;
		}
		/* Drain any in-flight physical CE or PRAMIN VRAM scrub (evict, remove,
		 * or resume rollback) BEFORE PF PCIe reset (#99 Astra R2 #4). */
		mutex_lock(&d->scrub_tx_lock);
		vgpu_rs_ce_scrub_mark_stopped(d);
		mutex_unlock(&d->scrub_tx_lock);
		return vgpu_rs_pf_emergency_stop_and_reset(d, all_drained);
	}
}

static void vgpu_vfio_dma_unmap(struct vfio_device *vdev, u64 iova, u64 length)
{
	struct vgpu_rs_mdev *m = container_of(vdev, struct vgpu_rs_mdev, vdev);
	struct vgpu_rs_dev *d = m->parent;
	struct vgpu_pin_entry *pe;
	struct vgpu_meta_pin_entry *me;
	struct vgpu_run_entry *re;
	u64 end, rel_lo, rel_hi;
	u64 alloc_wait_tx = 0ULL;
	u64 ctrl_wait_tx = 0ULL;
	u32 alias_ch_cnt = 0u;
	bool has_overlap = false;
	bool need_vm_escalate = false;
	bool vm_escalated = false;
	bool doorbell_drain_ok = true;
	bool rpc_drain_ok = true;
	bool roots_freed_ok = true;
	bool hw_revoke_ok = true;
	bool free_drain_timed_out = false;
	bool need_pf_halt = false;
	u32 unmap_host_cnt = 0u;
	bool free_unmap_dmas = false;
	LIST_HEAD(unmap_reclaim_bounces);
	LIST_HEAD(unmap_reclaim_aliases);

	if (!length || iova + length < iova)
		return;
	end = iova + length;
	rel_lo = iova;
	rel_hi = end;

	/* Hold chan_lock -> pt_lock -> pin_lock across overlap check, physical-CE
	 * drain, revocation, physical MMU flush, and DMA unmap/unpin so neither
	 * mdev_sync_all_vas nor an in-flight physical CE DMA can access unpinned
	 * pages (Astra T3 #9, #10).
	 *
	 * VFIO type1 + Linux DMA API dual contract (Astra R8/R9 #10):
	 *   1. Mark [rel_lo .. rel_hi) invalidating under pin_lock BEFORE admitting
	 *      new pins and cancel any overlapping unsubmitted ALLOC.
	 *   2. Wait ONLY for an OVERLAPPING submitted ALLOC tx_id (> 30 s transport
	 *      window) after dropping driver locks (zero VFIO deadlock).
	 *   3. Stop overlapping channels via PREEMPT+FREE; if per-channel stop or
	 *      untracked ALLOC cleanup fails, escalate to quarantined VM root teardown.
	 *   4. If VM root teardown OR BAR1 write OR GPU MMU flush fails, escalate to
	 *      coordinated PF-wide sibling quarantine + PCIe Bus Master Disable +
	 *      PCI_EXP_DEVSTA_TRPND drain + PCIe function reset so physical DMA is
	 *      positively stopped BEFORE dma_unmap_* and vfio_unpin_pages! */
	mutex_lock(&m->unmap_lock);
	mutex_lock(&m->chan_lock);
	mutex_lock(&m->pt_lock);
	mutex_lock(&m->pin_lock);
	for (pe = mdev_pin_rb_first_overlap_locked(m, iova, end); pe != NULL; ) {
		struct rb_node *next = rb_next(&pe->rb);
		u64 p_end;

		if (pe->iova >= end)
			break;
		p_end = pe->iova + PAGE_SIZE;
		has_overlap = true;
		if (pe->iova < rel_lo)
			rel_lo = pe->iova;
		if (p_end > rel_hi)
			rel_hi = p_end;
		pe = next ? rb_entry(next, struct vgpu_pin_entry, rb) : NULL;
	}
	for (re = mdev_run_rb_first_overlap_locked(m, iova, end); re != NULL; ) {
		struct rb_node *next = rb_next(&re->rb);
		u64 r_end;

		if (re->iova >= end)
			break;
		r_end = re->iova + ((u64)re->npages << 12);
		has_overlap = true;
		if (re->iova < rel_lo)
			rel_lo = re->iova;
		if (r_end > rel_hi)
			rel_hi = r_end;
		re = next ? rb_entry(next, struct vgpu_run_entry, rb) : NULL;
	}
	/* Do NOT widen [rel_lo .. rel_hi) for alias_run_list entries: VAS PTEs
	 * never reference alias DMA addresses, so widening would needlessly tear
	 * down unrelated channels/allocations backed by valid neighbor pages.
	 * Instead, each overlapping alias's explicit owner is stopped below. */
	list_for_each_entry(re, &m->alias_run_list, lnode) {
		u64 r_end = re->iova + ((u64)re->npages << 12);

		if (!mdev_interval_overlaps(re->iova, r_end, iova, end))
			continue;
		has_overlap = true;
	}
	/* Also check dedicated read-only SYS PT metadata pins and any guest_sys PT
	 * nodes so removing a SYS-backed upper directory or PT page NEVER takes the
	 * early return (Astra PR #4 Round-3 #2 & Round-5 #2/#3). */
	for (me = mdev_meta_pin_rb_first_overlap_locked(m, iova, end); me != NULL; ) {
		struct rb_node *next = rb_next(&me->rb);
		u64 m_end;

		if (me->iova >= end)
			break;
		m_end = me->iova + PAGE_SIZE;
		has_overlap = true;
		if (me->iova < rel_lo)
			rel_lo = me->iova;
		if (m_end > rel_hi)
			rel_hi = m_end;
		me = next ? rb_entry(next, struct vgpu_meta_pin_entry, rb) : NULL;
	}
	{
		struct vgpu_pt_node *pt;
		list_for_each_entry(pt, &m->pt_list, lnode) {
			u64 pt_pg = pt->guest_pa & ~0xfffULL;
			if (pt->guest_sys && pt_pg >= iova && pt_pg < end) {
				u64 pt_end = pt_pg + PAGE_SIZE;
				has_overlap = true;
				if (pt_pg < rel_lo)
					rel_lo = pt_pg;
				if (pt_end > rel_hi)
					rel_hi = pt_end;
			}
		}
	}
	/* Invalidate negative 2 MiB coalescing cache for any unmapped 2 MiB blocks
	 * so future hugepage remappings in [iova, end) can still coalesce. */
	{
		u64 b_lo = iova & ~((2ULL << 20) - 1ULL);
		u64 b_hi = (end - 1ULL) & ~((2ULL << 20) - 1ULL);
		u64 nblk = ((b_hi - b_lo) >> 21) + 1ULL;

		if (nblk >= ARRAY_SIZE(m->run_fail)) {
			memset(m->run_fail, 0, sizeof(m->run_fail));
		} else {
			u64 bi;

			for (bi = 0; bi < nblk; bi++) {
				u64 b = b_lo + (bi << 21);
				u32 idx = (u32)((b >> 21) & (ARRAY_SIZE(m->run_fail) - 1u));

				if (m->run_fail[idx] == (b | 1ULL))
					m->run_fail[idx] = 0ULL;
			}
		}
	}
	if (!has_overlap) {
		mutex_unlock(&m->pin_lock);
		mutex_unlock(&m->pt_lock);
		mutex_unlock(&m->chan_lock);
		mutex_unlock(&m->unmap_lock);
		return;
	}
	m->unmap_inval_lo = rel_lo;
	m->unmap_inval_hi = rel_hi;
	m->unmap_raw_lo = iova;
	m->unmap_raw_hi = end;
	if (m->rpc_adm) {
		(void)vgpu_rpc_adm_set_unmap_inval(m->rpc_adm, 1u);
		mdev_rpc_adm_sync_mask_locked(m);
	}
	/* Cancel overlapping unsubmitted ALLOC and wait until rollback/commit
	 * finishes so no uncommitted alias lingers when alias_run_list is inspected.
	 * Likewise cancel/wait ONLY for an overlapping RM_CONTROL transaction. */
	if (mdev_rpc_alloc_inflight(m) && mdev_rpc_alloc_overlaps_locked(m, rel_lo, rel_hi)) {
		if (!m->rpc_alloc_submitted)
			m->rpc_alloc_canceled = true;
		alloc_wait_tx = m->rpc_alloc_tx_id;
	}
	if (mdev_rpc_ctrl_inflight(m) &&
	    mdev_rpc_ctrl_overlaps_locked(m, rel_lo, rel_hi, iova, end)) {
		if (!m->rpc_ctrl_bounce_submitted)
			m->rpc_ctrl_bounce_canceled = true;
		ctrl_wait_tx = m->rpc_ctrl_bounce_tx_id;
	}
	{
		bool free_wait = mdev_rpc_free_inflight(m);
		mutex_unlock(&m->pin_lock);
		mutex_unlock(&m->pt_lock);

		if (alloc_wait_tx != 0ULL) {
			mutex_unlock(&m->chan_lock);
			if (wait_event_timeout(m->alloc_wq,
					       !mdev_rpc_alloc_inflight(m) ||
					       READ_ONCE(m->rpc_alloc_tx_id) != alloc_wait_tx,
					       msecs_to_jiffies(32000)) == 0)
				need_vm_escalate = true;
			mutex_lock(&m->chan_lock);
		}
		if (ctrl_wait_tx != 0ULL) {
			mutex_unlock(&m->chan_lock);
			if (wait_event_timeout(m->alloc_wq,
					       !mdev_rpc_ctrl_inflight(m) ||
					       READ_ONCE(m->rpc_ctrl_bounce_tx_id) != ctrl_wait_tx,
					       msecs_to_jiffies(32000)) == 0)
				need_vm_escalate = true;
			mutex_lock(&m->chan_lock);
		}
		if (free_wait) {
			mutex_unlock(&m->chan_lock);
			if (wait_event_timeout(m->alloc_wq,
					       !mdev_rpc_free_inflight(m),
					       msecs_to_jiffies(32000)) == 0) {
				free_drain_timed_out = true;
				need_vm_escalate = true;
			}
			mutex_lock(&m->chan_lock);
		}
	}

	/* Collect explicit owners of overlapping alias_run_list entries after any
	 * in-flight ALLOC/CONTROL/FREE settled so ONLY those owners (never unrelated
	 * objects sharing neighbor pages) are preempted/freed before DMA unmap;
	 * unowned/multi-owner/ambiguous aliases fail closed to VM escalation. */
	memset(m->unmap_alias_ch_matched, 0, sizeof(m->unmap_alias_ch_matched));
	mutex_lock(&m->pin_lock);
	list_for_each_entry(re, &m->alias_run_list, lnode) {
		u64 r_end = re->iova + ((u64)re->npages << 12);

		if (!mdev_interval_overlaps(re->iova, r_end, iova, end))
			continue;
		if (!re->committed || !re->owned_by_obj || re->pinned_until_teardown) {
			need_vm_escalate = true;
			break;
		}
		if (re->owner_is_chan) {
			u32 ak;
			bool dup = false;
			for (ak = 0; ak < alias_ch_cnt; ak++) {
				if (m->unmap_alias_ch_hc[ak] == re->owner_hc &&
				    m->unmap_alias_ch_ho[ak] == re->owner_ho) {
					dup = true;
					break;
				}
			}
			if (!dup) {
				if (alias_ch_cnt < ARRAY_SIZE(m->unmap_alias_ch_hc)) {
					m->unmap_alias_ch_hc[alias_ch_cnt] = re->owner_hc;
					m->unmap_alias_ch_ho[alias_ch_cnt] = re->owner_ho;
					alias_ch_cnt++;
				} else {
					need_vm_escalate = true;
					break;
				}
			}
		} else {
			struct vgpu_alloc_mem_entry *ae =
				mdev_alloc_mem_find_locked(m, re->owner_hc, re->owner_ho);
			if (!ae || !mdev_interval_overlaps(ae->lo, ae->hi, rel_lo, rel_hi)) {
				need_vm_escalate = true;
				break;
			}
		}
	}
	mutex_unlock(&m->pin_lock);

	/* Resolve any ambiguously completed ALLOC (transport err / malformed short reply)
	 * whose pins overlap [rel_lo .. rel_hi) via explicit host FREE or VM escalation. */
	{
		bool untracked_ov = false;
		u32 u_hc = 0, u_hp = 0, u_ho = 0;
		u64 u_tx_id = 0ULL;

		mutex_lock(&m->pin_lock);
		{
			struct vgpu_rpc_untracked ut;
			if (m->rpc_adm && vgpu_rpc_adm_get_untracked(m->rpc_adm, &ut) == 1u) {
				if (m->rpc_alloc_pin_ovf) {
					untracked_ov = true;
				} else {
					u32 uk;
					for (uk = 0; uk < m->rpc_alloc_pin_cnt; uk++) {
						if (mdev_interval_overlaps(m->rpc_alloc_pin_lo[uk],
									   m->rpc_alloc_pin_hi[uk],
									   rel_lo, rel_hi)) {
							untracked_ov = true;
							break;
						}
					}
				}
				u_hc = ut.host_hc;
				u_hp = ut.hp;
				u_ho = ut.ho;
				u_tx_id = ut.tx_id;
			}
		}
		mutex_unlock(&m->pin_lock);
		if (untracked_ov) {
			if (u_hc && u_ho &&
			    vgpu_rs_host_free_object(d, u_hc, u_hp, u_ho) == 0) {
				mdev_reconcile_untracked_alloc(m, 0u, 0u, false, true, u_tx_id);
			} else {
				need_vm_escalate = true;
			}
		}
	}
	{
		u32 ci;
		bool pending_overlap_ce = false;

		/* Bump dma_unmap_gen and mark in-flight deferred CE tickets canceled
		 * WITHOUT clearing pending_submit_seq so the canceled submitter retains
		 * exclusive channel ownership until its rollback finishes under chan_lock
		 * (Astra R3 #10 & R4 #10). */
		WRITE_ONCE(m->dma_unmap_gen, m->dma_unmap_gen + 1ULL);
		for (ci = 0; ci < ARRAY_SIZE(m->chans); ci++) {
			if (m->chans[ci].pending_submit_seq != 0ULL)
				m->chans[ci].pending_submit_canceled = true;
		}

		{
			u32 unmap_rec_claims = 0u;
			(void)mdev_drain_inflight_ce_pt(m, &unmap_rec_claims, false);
			if (m->fence_q)
				(void)mdev_retire_completed_fences_locked(m);
			mdev_drain_idle_shadow_phys_sys(m);
			if (unmap_rec_claims > 0u) {
				mutex_unlock(&m->chan_lock);
				mdev_finish_ce_reconcile(m, unmap_rec_claims);
				mutex_lock(&m->chan_lock);
			}
		}

		/* Scope unretired-CE escalation strictly to channels whose tracked
		 * physical-SYS DMA pins or sysmem control buffers overlap [rel_lo..rel_hi). */
		for (ci = 0; ci < ARRAY_SIZE(m->chans); ci++) {
			if (m->chans[ci].active && m->chans[ci].ce_dirty_state != 0u &&
			    mdev_chan_overlaps_unmap(&m->chans[ci], rel_lo, rel_hi)) {
				pending_overlap_ce = true;
				break;
			}
		}
		if (!pending_overlap_ce && m->fence_q && vgpu_fence_queue_has_pending(m->fence_q)) {
			u32 fi, cap = vgpu_fence_queue_capacity();
			for (fi = 0; fi < cap; fi++) {
				struct vgpu_pending_fence pf;
				if (vgpu_fence_queue_get(m->fence_q, fi, &pf) == 1 &&
				    pf.chan_idx < ARRAY_SIZE(m->chans) &&
				    mdev_chan_overlaps_unmap(&m->chans[pf.chan_idx], rel_lo, rel_hi)) {
					pending_overlap_ce = true;
					break;
				}
			}
		}
		if (pending_overlap_ce) {
			pr_warn_ratelimited("vgpu_rs[vm%u]: dma_unmap [0x%llx..0x%llx) has unretired overlapping CE fences — escalating to VM root teardown\n",
					    m->vm_id, rel_lo, rel_hi);
			need_vm_escalate = true;
		}
		/* Never accept guest-memory GP_GET as proof physical DMA finished:
		 * require host-owned GSP-RM synchronous TSG preemption + permanent free
		 * for EVERY active channel (CE or non-CE) referencing [rel_lo..rel_hi),
		 * else escalate to VM-wide root teardown + quarantine (Astra R2/R4/R6/R8 #10). */
		for (ci = 0; ci < ARRAY_SIZE(m->chans) && !need_vm_escalate && !m->teardown_quarantined; ci++) {
			struct vgpu_guest_chan *ch = &m->chans[ci];
			u32 host_hc = 0, host_cls = 0, ti;
			bool is_tsg = false;
			bool preempt_ok = false;

			if (!ch->active)
				continue;
			{
				bool match_alias = false;
				u32 ak;
				for (ak = 0; ak < alias_ch_cnt; ak++) {
					if (m->unmap_alias_ch_hc[ak] == ch->hc &&
					    m->unmap_alias_ch_ho[ak] == ch->ho) {
						match_alias = true;
						break;
					}
				}
				if (!match_alias && !mdev_chan_overlaps_unmap(ch, rel_lo, rel_hi))
					continue;
			}
			mutex_lock(&m->map_lock);
			if (m->hmap &&
			    vgpu_handlemap_lookup(m->hmap, m->vm_id, m->generation,
						  ch->hc, &host_hc, &host_cls) != VGPU_OK)
				host_hc = 0u;
			mutex_unlock(&m->map_lock);
			for (ti = 0; ti < ARRAY_SIZE(m->tsgs); ti++) {
				if (m->tsgs[ti].active && m->tsgs[ti].hc == ch->hc &&
				    m->tsgs[ti].ho == ch->hp) {
					is_tsg = true;
					break;
				}
			}
			if (host_hc) {
				bool can_free_chan = false;

				if (is_tsg) {
					size_t ctrl_hdr = mdev_is_zero_fb(m) ? 40u : 24u;
					size_t req_len = ctrl_hdr + 8u;
					u8 req[48];
					u8 rsp[64];
					u32 rpc_res = 0;
					size_t rsp_len = 0;
					int prc;

					memset(req, 0, sizeof(req));
					put_unaligned_le32(host_hc, req + 0);
					put_unaligned_le32(ch->hp, req + 4);
					put_unaligned_le32(0xa06c0105u, req + 8); /* NVA06C_CTRL_CMD_PREEMPT */
					put_unaligned_le32(0u, req + 12);
					put_unaligned_le32(8u, req + 16);       /* sizeof(NVA06C_CTRL_PREEMPT_PARAMS) = 8 */
					put_unaligned_le32(0u, req + 20);
					req[ctrl_hdr + 0] = 1u;                 /* bWait = NV_TRUE */
					req[ctrl_hdr + 1] = 1u;                 /* bManualTimeout = NV_TRUE */
					put_unaligned_le32(500000u, req + ctrl_hdr + 4); /* timeoutUs = 500 ms */
					prc = vgpu_rs_host_raw_rpc(d, RPC_FN_GSP_RM_CONTROL,
								   req, req_len,
								   &rpc_res, rsp, sizeof(rsp), &rsp_len);
					if (prc == VGPU_OK && rpc_res == 0u && rsp_len >= 16u &&
					    get_unaligned_le32(rsp + 12) == 0u)
						can_free_chan = true;
				} else if (ch->hp == ch->h_dev) {
					/* Standalone channel directly under hDevice (no shared TSG):
					 * GSP-RM RPC_FN_FREE synchronously preempts its private implicit
					 * TSG and removes it from hardware before returning NV_OK. */
					can_free_chan = true;
				}
				if (can_free_chan) {
					int frc = vgpu_rs_host_free_object(d, host_hc, ch->hp, ch->ho);
					if (frc == 0) {
						unsigned long pflags;
						u64 errn_base = ch->errn_base;
						bool errn_sys = ch->errn_is_sys;
						u32 lost_ho = ch->ho;
						u32 lost_hc = ch->hc;
						bool rc_notified = false;
						LIST_HEAD(unmap_chan_bounces);

						mdev_collect_free_bounces_locked(m, lost_hc, lost_ho, false,
										 NULL, 0u, &unmap_chan_bounces);
						if (!list_empty(&unmap_chan_bounces))
							list_splice_tail(&unmap_chan_bounces, &unmap_reclaim_bounces);
						/* Reclaim non-overlapping aliases of this freed channel so stale
						 * ownership never lingers; directly overlapping aliases stay on
						 * m->alias_run_list so the unmap loop below always discharges
						 * their VFIO pins even on quarantine. */
						{
							struct vgpu_run_entry *are, *are_tmp;
							mutex_lock(&m->pin_lock);
							list_for_each_entry_safe(are, are_tmp, &m->alias_run_list, lnode) {
								u64 a_end = are->iova + ((u64)are->npages << 12);
								if (!are->owned_by_obj || !are->committed ||
								    are->pinned_until_teardown)
									continue;
								if (are->owner_hc != lost_hc || are->owner_ho != lost_ho)
									continue;
								if (mdev_interval_overlaps(are->iova, a_end, iova, end))
									continue;
								list_move_tail(&are->lnode, &unmap_reclaim_aliases);
								if (m->alias_run_count > 0u)
									m->alias_run_count--;
							}
							mutex_unlock(&m->pin_lock);
						}

						mdev_detach_ce_pre_overlays_chan(m, ci, ch->submit.incarnation);
						mutex_lock(&m->pt_lock);
						mdev_detach_chan_shadow_locked(m, ch, true);
						mutex_unlock(&m->pt_lock);
						mutex_lock(&m->map_lock);
						if (ch->token_bound) {
							vgpu_tokenmap_remove(m->tmap, m->vm_id, m->generation,
									     ch->guest_token);
							vgpu_tokenmap_remove_by_host(m->tmap, ch->work_token);
							ch->token_bound = false;
						}
						mutex_unlock(&m->map_lock);
						(void)vgpu_chan_submit_deactivate(&ch->submit);
						ch->pending_submit_seq = 0ULL;
						ch->pending_submit_canceled = false;
						down_write(&m->inst_wr_sem);
						spin_lock_irqsave(&m->pdb_lock, pflags);
						{
							u64 freed_inst = (!ch->inst_is_sys) ? ch->inst_base : 0ULL;
							if (ch->hw_inst_dma && unmap_host_cnt < ARRAY_SIZE(m->rpc_free_host_dmas))
								m->rpc_free_host_dmas[unmap_host_cnt++] = (u64)ch->hw_inst_dma;
							if (ch->hw_ramfc_dma && unmap_host_cnt < ARRAY_SIZE(m->rpc_free_host_dmas))
								m->rpc_free_host_dmas[unmap_host_cnt++] = (u64)ch->hw_ramfc_dma;
							ch->hw_inst_cpu = NULL;
							ch->hw_inst_dma = 0;
							ch->hw_inst_sz = 0;
							ch->hw_ramfc_dma = 0;
							ch->active = false;
							ch->inst_base = 0;
							spin_unlock_irqrestore(&m->pdb_lock, pflags);
							up_write(&m->inst_wr_sem);
							if (freed_inst)
								mdev_invalidate_inst_base_ptes(m, freed_inst);
						}
						if (errn_base &&
						    (!errn_sys || !mdev_page_range_overlaps(errn_base, 0x1000ULL, rel_lo, rel_hi))) {
							u8 rc_hdr[14];
							__le16 rc_status = cpu_to_le16(0xffffu);
							int w1, w2;

							memset(rc_hdr, 0, sizeof(rc_hdr));
							put_unaligned_le32(31u, rc_hdr + 8);
							w1 = mdev_guest_mem_rw(m, errn_base, errn_sys,
									       rc_hdr, sizeof(rc_hdr), true);
							wmb();
							w2 = (w1 == 0) ? mdev_guest_mem_rw(m, errn_base + 14ULL, errn_sys,
											   &rc_status, sizeof(rc_status), true) : w1;
							rc_notified = (w1 == 0 && w2 == 0);
							if (!rc_notified)
								pr_warn_ratelimited("vgpu_rs[vm%u]: RC error notifier write failed for ho=0x%x (w1=%d w2=%d)\n",
										    m->vm_id, lost_ho, w1, w2);
						}
						if (m->bar0_model) {
							unsigned long bflags;
							int inj;
							spin_lock_irqsave(&m->bar0_lock, bflags);
							inj = vgpu_guest_bar0_raise_nonstall(m->bar0_model, 0u, 0x1u);
							spin_unlock_irqrestore(&m->bar0_lock, bflags);
							if (inj == 1)
								mdev_inject_irq(m, 0);
						}
						pr_warn("vgpu_rs[vm%u]: dma_unmap [0x%llx..0x%llx) overlapped chan ho=0x%x — preempted and freed (rc_notified=%d)\n",
							m->vm_id, rel_lo, rel_hi, lost_ho, rc_notified ? 1 : 0);
						preempt_ok = true;
						{
							u32 ak;
							for (ak = 0; ak < alias_ch_cnt; ak++) {
								if (m->unmap_alias_ch_hc[ak] == lost_hc &&
								    m->unmap_alias_ch_ho[ak] == lost_ho)
									m->unmap_alias_ch_matched[ak] = true;
							}
						}
					} else {
						pr_warn_ratelimited("vgpu_rs[vm%u]: dma_unmap chan ho=0x%x host free FAILED rc=%d — escalating\n",
								    m->vm_id, ch->ho, frc);
					}
				}
			}
			if (!preempt_ok) {
				pr_warn_ratelimited("vgpu_rs[vm%u]: dma_unmap active chan ho=0x%x unpreempted (tsg=%d) — escalating\n",
						    m->vm_id, ch->ho, is_tsg);
				need_vm_escalate = true;
			}
		}
		if (!need_vm_escalate && !m->teardown_quarantined) {
			u32 ak, ti;
			for (ak = 0; ak < alias_ch_cnt; ak++) {
				if (!m->unmap_alias_ch_matched[ak]) {
					need_vm_escalate = true;
					break;
				}
			}
			/* Also check surviving active TSGs holding promoted direct SYS ranges
			 * (even when zero child channels are currently active). */
			for (ti = 0; !need_vm_escalate && ti < ARRAY_SIZE(m->tsgs); ti++) {
				u32 ri;
				if (!m->tsgs[ti].active)
					continue;
				if (m->tsgs[ti].ctrl_sys_overflow) {
					need_vm_escalate = true;
					break;
				}
				for (ri = 0; ri < m->tsgs[ti].ctrl_sys_cnt; ri++) {
					if (mdev_interval_overlaps(m->tsgs[ti].ctrl_sys_lo[ri],
								   m->tsgs[ti].ctrl_sys_hi[ri],
								   rel_lo, rel_hi)) {
						need_vm_escalate = true;
						break;
					}
				}
			}
		}

		/* Deactivate any tracked SYS set_pd3 root and clear any channel's cached
		 * SYS guest_pdb whose guest page is being unmapped (its host mirror root
		 * page is zeroed and flushed below) so subsequent VAS syncs on surviving
		 * channels do not fail with -ENOENT during process teardown. */
		if (m->set_pd_tbl)
			(void)vgpu_set_pd_note_dma_unmap(m->set_pd_tbl, rel_lo, rel_hi);
		for (ci = 0; ci < ARRAY_SIZE(m->chans); ci++) {
			struct vgpu_guest_chan *ch = &m->chans[ci];
			unsigned long pflags;

			if (!ch->active)
				continue;
			spin_lock_irqsave(&m->pdb_lock, pflags);
			if (ch->guest_pdb_valid) {
				u32 plo = get_unaligned_le32(ch->guest_pdb + 0);
				u32 phi = get_unaligned_le32(ch->guest_pdb + 4);
				u64 ppa = ((u64)phi << 32) | (u64)(plo & ~0xfffu);
				if (((plo & 3u) >= 2u) &&
				    mdev_page_range_overlaps(ppa, 0x1000ULL, rel_lo, rel_hi)) {
					ch->guest_pdb_valid = false;
					ch->mirror_installed = false;
					ch->inst_verify_gen++;
					ch->pdb_unset = true;
					memset(ch->guest_pdb, 0, sizeof(ch->guest_pdb));
				}
			}
			spin_unlock_irqrestore(&m->pdb_lock, pflags);
		}

		/* Retire tracked RPC_FN_ALLOC_MEMORY (0x81 SYSMEM) objects whose pinned
		 * GPA span overlaps [rel_lo .. rel_hi) in O(log N + K) via alloc_mem_rb
		 * before revoking IOMMU mappings. */
		while (!need_vm_escalate && !m->teardown_quarantined) {
			struct vgpu_alloc_mem_entry *hits[64];
			u32 hcnt, hk;

			hcnt = mdev_alloc_mem_collect_overlaps_locked(m, rel_lo, rel_hi,
								      hits, ARRAY_SIZE(hits));
			if (hcnt == 0u)
				break;
			for (hk = 0; hk < hcnt; hk++) {
				struct vgpu_alloc_mem_entry *ae = hits[hk];

				if (ae->host_hc && ae->ho &&
				    vgpu_rs_host_free_object(d, ae->host_hc, ae->hp, ae->ho) == 0) {
					struct vgpu_run_entry *are, *are_tmp;

					mutex_lock(&m->pin_lock);
					list_for_each_entry_safe(are, are_tmp, &m->alias_run_list, lnode) {
						u64 a_end = are->iova + ((u64)are->npages << 12);
						if (!are->owned_by_obj || !are->committed ||
						    are->pinned_until_teardown)
							continue;
						if (are->owner_hc != ae->hc || are->owner_ho != ae->ho)
							continue;
						if (mdev_interval_overlaps(are->iova, a_end, iova, end))
							continue;
						list_move_tail(&are->lnode, &unmap_reclaim_aliases);
						if (m->alias_run_count > 0u)
							m->alias_run_count--;
					}
					mutex_unlock(&m->pin_lock);
					mdev_alloc_mem_remove_locked(m, ae);
					kfree(ae);
				} else {
					pr_warn_ratelimited("vgpu_rs[vm%u]: dma_unmap ALLOC_MEMORY ho=0x%x host free FAILED — escalating\n",
							    m->vm_id, ae->ho);
					need_vm_escalate = true;
					break;
				}
			}
			if (hcnt < ARRAY_SIZE(hits))
				break;
		}

		/* Hardware-backed VM-level escalation: permanently quarantine the VM
		 * and synchronously FREE all VM root clients in GSP-RM (destroying
		 * every channel/TSG/VAS/ambiguous ALLOC object in hardware) BEFORE
		 * revoking IOMMU DMA mappings and returning VFIO pins (Astra R8 #10). */
		if (need_vm_escalate || m->teardown_quarantined) {
			bool roots_freed = false;
			bool drained_ok = !free_drain_timed_out;
			long drain_rc;
			unsigned long rflags;

			vm_escalated = true;
			doorbell_drain_ok = !free_drain_timed_out;
			rpc_drain_ok = !free_drain_timed_out;
			roots_freed_ok = false;

			/* chan_lock will be dropped; leave coherent host_inst buffers on
			 * contig_list for teardown/quarantine rather than freeing inline. */
			unmap_host_cnt = 0u;
			if (m->rel_fsm)
				(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
			m->teardown_quarantined = true;
			/* Revoke BAR1 root and quarantine set_pd_tbl + rpc_adm before dropping chan_lock (C-1). */
			if (m->set_pd_tbl)
				(void)vgpu_set_pd_quarantine(m->set_pd_tbl);
			mutex_lock(&m->pin_lock);
			if (m->rpc_adm) {
				(void)vgpu_rpc_adm_quarantine(m->rpc_adm);
				mdev_rpc_adm_sync_mask_locked(m);
			}
			mutex_unlock(&m->pin_lock);
			spin_lock_irqsave(&m->bar_root_lock, rflags);
			m->bar1_revoked = true;
			m->bar1_pd3e = 0ULL;
			m->bar1_pd3e_from_base = false;
			m->bar2_pd3e = 0ULL;
			m->bar_root_epoch++;
			atomic_inc(&m->bar_tlb_gen);
			spin_unlock_irqrestore(&m->bar_root_lock, rflags);
			down_write(&m->bar1_mmap_sem);
			m->bar1_mmap_active = false;
			up_write(&m->bar1_mmap_sem);
			mutex_unlock(&m->chan_lock);
			if (m->vdev.inode)
				unmap_mapping_range(m->vdev.inode->i_mapping,
						    (loff_t)VFIO_PCI_BAR1_REGION_INDEX << 40,
						    VGPU_MDEV_BAR1_SIZE, 1);
			/* Drain active doorbells (5 s) and in-flight ALLOC / bounce-CONTROL / FREE
			 * RPCs (32 s) before freeing all VM root clients (C-1, P1-5a). On timeout,
			 * skip ordinary root/channel teardown and escalate directly to PF stop. */
			if (drained_ok) {
				drain_rc = wait_event_timeout(m->doorbell_wq,
							      READ_ONCE(m->active_doorbells) == 0u,
							      msecs_to_jiffies(5000));
				if (drain_rc == 0) {
					pr_err("vgpu_rs[vm%u]: dma_unmap escalation timed out waiting for active_doorbells=0 (cnt=%u)\n",
					       m->vm_id, READ_ONCE(m->active_doorbells));
					drained_ok = false;
					doorbell_drain_ok = false;
					rpc_drain_ok = false;
				}
			}
			if (drained_ok) {
				drain_rc = wait_event_timeout(m->alloc_wq,
							      mdev_rpc_all_drained(m),
							      msecs_to_jiffies(32000));
				if (drain_rc == 0) {
					pr_err("vgpu_rs[vm%u]: dma_unmap escalation timed out waiting for RPC drain (alloc=%d ctrl=%d free=%d pd=%d)\n",
					       m->vm_id,
					       mdev_rpc_alloc_inflight(m) ? 1 : 0,
					       mdev_rpc_ctrl_inflight(m) ? 1 : 0,
					       mdev_rpc_free_inflight(m) ? 1 : 0,
					       mdev_rpc_pd_inflight(m) ? 1 : 0);
					drained_ok = false;
					rpc_drain_ok = false;
				}
			}
			if (drained_ok)
				roots_freed = guest_free_all_root_clients(m);
			roots_freed_ok = roots_freed;
			mutex_lock(&m->chan_lock);
			if (roots_freed) {
				unsigned long pflags;

				mdev_alloc_mem_clear_all_locked(m);
				for (ci = 0; ci < ARRAY_SIZE(m->chans); ci++) {
					struct vgpu_guest_chan *ch = &m->chans[ci];
					if (!ch->active)
						continue;
					mdev_detach_ce_pre_overlays_chan(m, ci, ch->submit.incarnation);
					(void)vgpu_chan_submit_deactivate(&ch->submit);
					down_write(&m->inst_wr_sem);
					spin_lock_irqsave(&m->pdb_lock, pflags);
					ch->active = false;
					ch->inst_base = 0;
					spin_unlock_irqrestore(&m->pdb_lock, pflags);
					up_write(&m->inst_wr_sem);
				}
				down_write(&m->inst_wr_sem);
				spin_lock_irqsave(&m->pdb_lock, pflags);
				m->chan_hi_water = 0;
				(void)vgpu_pending_inst_reset(&m->pending_inst);
				bitmap_zero(m->inst_pdb_bloom, 4096);
				spin_unlock_irqrestore(&m->pdb_lock, pflags);
				up_write(&m->inst_wr_sem);
				mutex_lock(&m->pin_lock);
				if (m->rpc_adm) {
					(void)vgpu_rpc_adm_clear_untracked(m->rpc_adm);
					mdev_rpc_adm_sync_mask_locked(m);
				}
				mutex_unlock(&m->pin_lock);
			}
			pr_warn("vgpu_rs[vm%u]: dma_unmap escalated to quarantined VM root teardown (drained=%d roots_freed=%d) before IOMMU revocation & unpin\n",
				m->vm_id, drained_ok ? 1 : 0, roots_freed ? 1 : 0);
		}
	}
	mutex_lock(&m->pt_lock);
	mutex_lock(&m->pin_lock);

	/* On ordinary partial VFIO unmap, selectively revoke ONLY translations backed
	 * by the unmapped [rel_lo .. rel_hi) release envelope so surviving channels'
	 * in-flight VRAM and unrelated SYSMEM transfers complete uninterrupted
	 * (Astra PR #4 Round-2 #5). On whole-VM escalation/quarantine, wipe everything. */
	if (need_vm_escalate || m->teardown_quarantined)
		hw_revoke_ok = mdev_revoke_vm_hw_mappings_locked(m, true);
	else
		hw_revoke_ok = mdev_revoke_unmapped_ptes_locked(m, rel_lo, rel_hi);

	/* Catastrophic hardware escalation + concurrent sibling synchronization via
	 * Verus-verified vgpu_dma_unmap_eval_escalation() (C-1 / #116):
	 * If this unmap requires PF halt OR any sibling has already entered PF stop
	 * (d->pf_fatal_reset), drop per-mdev locks and wait for the single shared PF
	 * stop leader's confirmed vs failed result (Astra R10 #10 & #11). */
	{
		struct vgpu_dma_unmap_esc esc = { 0 };
		bool pf_fatal_now = READ_ONCE(d->pf_fatal_reset);
		bool allow_dma_unmap = false;
		bool owner_ok = true;
		int32_t esc_rc;

		esc_rc = vgpu_dma_unmap_eval_escalation(vm_escalated ? 1u : 0u,
							doorbell_drain_ok ? 1u : 0u,
							rpc_drain_ok ? 1u : 0u,
							roots_freed_ok ? 1u : 0u,
							hw_revoke_ok ? 1u : 0u,
							need_pf_halt ? 1u : 0u,
							pf_fatal_now ? 1u : 0u,
							0u, &esc);
		if (esc_rc != VGPU_OK) {
			/* Fail-closed fallback on unexpected ABI error. */
			esc.need_pf_halt = 1u;
			esc.pf_involved = 1u;
			esc.allow_dma_unmap = 0u;
			esc.free_unmap_dmas = 0u;
			esc.clear_vm_channels_on_pf_stop = 0u;
		}
		if (esc.pf_involved != 0u) {
			bool pf_stop_confirmed;

			mutex_unlock(&m->pin_lock);
			mutex_unlock(&m->pt_lock);
			mutex_unlock(&m->chan_lock);
			pf_stop_confirmed = mdev_wait_or_run_pf_stop(d);
			if (!pf_stop_confirmed) {
				owner_ok = mdev_quarantine_ensure_owner(d);
				WARN_ON_ONCE(!owner_ok);
			}
			esc_rc = vgpu_dma_unmap_eval_escalation(vm_escalated ? 1u : 0u,
								doorbell_drain_ok ? 1u : 0u,
								rpc_drain_ok ? 1u : 0u,
								roots_freed_ok ? 1u : 0u,
								hw_revoke_ok ? 1u : 0u,
								need_pf_halt ? 1u : 0u,
								pf_fatal_now ? 1u : 0u,
								pf_stop_confirmed ? 1u : 0u,
								&esc);
			if (esc_rc != VGPU_OK) {
				esc.allow_dma_unmap = 0u;
				esc.free_unmap_dmas = 0u;
				esc.clear_vm_channels_on_pf_stop = 0u;
			}
			mutex_lock(&m->chan_lock);
			if (esc.clear_vm_channels_on_pf_stop != 0u) {
				unsigned long pflags;
				u32 pci;

				for (pci = 0; pci < ARRAY_SIZE(m->chans); pci++) {
					struct vgpu_guest_chan *ch = &m->chans[pci];
					if (!ch->active)
						continue;
					mdev_detach_ce_pre_overlays_chan(m, pci, ch->submit.incarnation);
					(void)vgpu_chan_submit_deactivate(&ch->submit);
					down_write(&m->inst_wr_sem);
					spin_lock_irqsave(&m->pdb_lock, pflags);
					ch->active = false;
					ch->inst_base = 0;
					spin_unlock_irqrestore(&m->pdb_lock, pflags);
					up_write(&m->inst_wr_sem);
				}
				down_write(&m->inst_wr_sem);
				spin_lock_irqsave(&m->pdb_lock, pflags);
				m->chan_hi_water = 0;
				(void)vgpu_pending_inst_reset(&m->pending_inst);
				bitmap_zero(m->inst_pdb_bloom, 4096);
				spin_unlock_irqrestore(&m->pdb_lock, pflags);
				up_write(&m->inst_wr_sem);
			}
			mutex_lock(&m->pt_lock);
			mutex_lock(&m->pin_lock);
			unmap_host_cnt = 0u;
		}
		allow_dma_unmap = (esc.allow_dma_unmap != 0u);
		free_unmap_dmas = (esc.free_unmap_dmas != 0u);

		/* Release VFIO external pins for [iova..end) cleanly in BOTH branches:
		 * - When hardware stop / isolation is CONFIRMED (`allow_dma_unmap == true`):
		 *   revoke IOMMU mappings via dma_unmap_*, release our driver-owned
		 *   FOLL_PIN (`folio_add_pins` acquired at admission), then discharge VFIO.
		 * - When PF PCIe stop/reset FAILED (`allow_dma_unmap == false`):
		 *   SKIP dma_unmap_* and KEEP our driver-owned FOLL_PIN intact (zero fallible
		 *   pin acquisition in the catastrophic callback!), transfer pe/re to the
		 *   module-lifetime quarantine owner (already pinned via
		 *   mdev_quarantine_ensure_owner while VFIO holds THIS_MODULE), and call
		 *   vfio_unpin_pages() to discharge VFIO type1 external-pin accounting
		 *   cleanly while Linux continues treating every folio as DMA-pinned
		 *   (Astra R11/R12 #10). */
		for (pe = mdev_pin_rb_first_overlap_locked(m, iova, end); pe != NULL; ) {
			struct rb_node *next = rb_next(&pe->rb);
			if (pe->iova >= end)
				break;
			rb_erase(&pe->rb, &m->pin_rb);
			hlist_del(&pe->hnode);
			list_del(&pe->lnode);
			if (allow_dma_unmap) {
				dma_unmap_page(&d->pdev->dev, pe->dma, PAGE_SIZE, DMA_BIDIRECTIONAL);
				mdev_release_drv_dma_pin(pe->page);
				vfio_unpin_pages(&m->vdev, pe->iova, 1);
				kfree(pe);
			} else {
				vfio_unpin_pages(&m->vdev, pe->iova, 1);
				if (owner_ok)
					mdev_quarantine_pin_entry(d, pe);
			}
			if (m->pin_count > 0)
				m->pin_count--;
			pe = next ? rb_entry(next, struct vgpu_pin_entry, rb) : NULL;
		}
		for (re = mdev_run_rb_first_overlap_locked(m, iova, end); re != NULL; ) {
			struct rb_node *next = rb_next(&re->rb);
			u32 off = 0;
			if (re->iova >= end)
				break;
			rb_erase(&re->rb, &m->run_rb);
			if (re->is_var_run) {
				list_del(&re->vnode);
				if (m->var_run_count > 0u)
					m->var_run_count--;
			} else {
				hlist_del(&re->hnode);
			}
			list_del(&re->lnode);
			if (allow_dma_unmap) {
				dma_unmap_sgtable(&d->pdev->dev, &re->sgt, DMA_BIDIRECTIONAL, 0);
				sg_free_table(&re->sgt);
				if (re->pages && re->npages > 0u)
					mdev_release_drv_dma_pins(re->pages, re->npages);
				while (off < re->npages) {
					u32 step = min_t(u32, re->npages - off, 512u);
					vfio_unpin_pages(&m->vdev, re->iova + ((u64)off << 12), step);
					off += step;
				}
				kvfree(re->pages);
				kfree(re);
			} else {
				while (off < re->npages) {
					u32 step = min_t(u32, re->npages - off, 512u);
					vfio_unpin_pages(&m->vdev, re->iova + ((u64)off << 12), step);
					off += step;
				}
				if (owner_ok)
					mdev_quarantine_run_entry(d, re);
			}
			if (m->run_count > 0)
				m->run_count--;
			re = next ? rb_entry(next, struct vgpu_run_entry, rb) : NULL;
		}
		{
			struct vgpu_run_entry *re_tmp;
			list_for_each_entry_safe(re, re_tmp, &m->alias_run_list, lnode) {
				u64 r_end = re->iova + ((u64)re->npages << 12);
				u32 off = 0;

				if (!mdev_interval_overlaps(re->iova, r_end, iova, end))
					continue;
				list_del(&re->lnode);
				if (allow_dma_unmap) {
					dma_unmap_sgtable(&d->pdev->dev, &re->sgt, DMA_BIDIRECTIONAL, 0);
					sg_free_table(&re->sgt);
					if (re->pages && re->npages > 0u)
						mdev_release_drv_dma_pins(re->pages, re->npages);
					while (off < re->npages) {
						u32 step = min_t(u32, re->npages - off, 512u);
						vfio_unpin_pages(&m->vdev, re->iova + ((u64)off << 12), step);
						off += step;
					}
					kvfree(re->pages);
					kfree(re);
				} else {
					while (off < re->npages) {
						u32 step = min_t(u32, re->npages - off, 512u);
						vfio_unpin_pages(&m->vdev, re->iova + ((u64)off << 12), step);
						off += step;
					}
					if (owner_ok)
						mdev_quarantine_run_entry(d, re);
				}
				if (m->alias_run_count > 0u)
					m->alias_run_count--;
			}
		}
		/* Detach & discharge read-only 4 KiB SYS PT metadata pins overlapping
		 * [iova..end) cleanly under chan_lock -> pt_lock -> pin_lock (zero GPU
		 * DMA mapping exists on metadata pins, Astra PR #4 Round-5 #2/#3).
		 * Skip the pt_list scan entirely when meta_pin_rb has no overlap. */
		me = mdev_meta_pin_rb_first_overlap_locked(m, iova, end);
		if (me) {
			struct vgpu_pt_node *pt;
			bool detached_meta = false;
			list_for_each_entry(pt, &m->pt_list, lnode) {
				if (pt->meta_pin &&
				    pt->meta_pin->iova >= iova &&
				    pt->meta_pin->iova < end) {
					pt->meta_pin = NULL;
					pt->hash_valid = false;
					pt->vas_clean = false;
					detached_meta = true;
				}
			}
			if (detached_meta)
				m->vas_fast_epoch++;
			for (; me != NULL; ) {
				struct rb_node *next = rb_next(&me->rb);
				if (me->iova >= end)
					break;
				rb_erase(&me->rb, &m->meta_pin_rb);
				hlist_del(&me->hnode);
				list_del(&me->lnode);
				vfio_unpin_pages(&m->vdev, me->iova, 1);
				kfree(me);
				if (m->meta_pin_count > 0u)
					m->meta_pin_count--;
				me = next ? rb_entry(next, struct vgpu_meta_pin_entry, rb) : NULL;
			}
		}
	}
	if (m->rpc_adm) {
		(void)vgpu_rpc_adm_set_unmap_inval(m->rpc_adm, 0u);
		mdev_rpc_adm_sync_mask_locked(m);
	}
	mutex_unlock(&m->pin_lock);
	mutex_unlock(&m->pt_lock);
	if (free_unmap_dmas) {
		u32 dk;
		for (dk = 0; dk < unmap_host_cnt; dk++)
			mdev_free_contig_by_dma(m, m->rpc_free_host_dmas[dk]);
		mdev_free_contig_list(m, &unmap_reclaim_bounces);
		mdev_free_alias_run_list(m, &unmap_reclaim_aliases);
	} else {
		mdev_restore_contig_list(m, &unmap_reclaim_bounces);
		mdev_restore_alias_run_list(m, &unmap_reclaim_aliases);
	}
	mutex_unlock(&m->chan_lock);
	mutex_unlock(&m->unmap_lock);
	wake_up_all(&m->alloc_wq);
}

/* Demand-fault handler for sparse BAR1 EPT mmaps using dedicated leaf
 * bar1_mmap_sem (NEVER inst_wr_sem, preventing mmap_lock <-> inst_wr_sem
 * deadlock with vfio_dma_rw, #101 Astra H2 / Auditor H2). Tracks live VMA
 * refcount via open/close so unmapped VMAs release bar1_slot pressure (#101 M9). */
static void vgpu_bar1_vm_open(struct vm_area_struct *vma)
{
	struct vgpu_rs_mdev *m = vma->vm_private_data;

	if (m)
		atomic_inc(&m->bar1_mmap_cnt);
}

static void vgpu_bar1_vm_close(struct vm_area_struct *vma)
{
	struct vgpu_rs_mdev *m = vma->vm_private_data;

	if (m)
		atomic_dec(&m->bar1_mmap_cnt);
}

static vm_fault_t vgpu_bar1_vm_fault(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = vmf->vma;
	struct vgpu_rs_mdev *m = vma->vm_private_data;
	struct vgpu_rs_dev *d = m ? m->parent : NULL;
	u64 base_off = (vma->vm_pgoff & ((1ULL << (40 - PAGE_SHIFT)) - 1ULL)) << PAGE_SHIFT;
	u64 page_off = (u64)(vmf->address - vma->vm_start);
	u64 off = base_off + page_off;
	phys_addr_t phys_base;
	vm_fault_t ret = VM_FAULT_SIGBUS;

	if (!m || !d)
		return VM_FAULT_SIGBUS;

	down_read(&m->bar1_mmap_sem);
	if (m->bar1_mmap_active &&
	    !READ_ONCE(m->slice_evicted) &&
	    !READ_ONCE(m->evict_in_progress) &&
	    !READ_ONCE(m->teardown_quarantined) &&
	    !READ_ONCE(d->pf_fatal_reset) &&
	    READ_ONCE(d->pf_stop_state) == VGPU_PF_STOP_RUNNING &&
	    d->bar1_hw_ready &&
	    m->bar1_slot < d->bar1_max_slots &&
	    m->bar1_hw_off != 0ULL &&
	    off >= mdev_bar1_mmap_start(m) &&
	    off < mdev_bar1_mmap_end(m, d)) {
		phys_base = d->bar1_phys_base + m->bar1_hw_off + off;
		ret = vmf_insert_pfn(vma, vmf->address, phys_base >> PAGE_SHIFT);
	}
	up_read(&m->bar1_mmap_sem);
	return ret;
}

static const struct vm_operations_struct vgpu_bar1_vm_ops = {
	.open = vgpu_bar1_vm_open,
	.close = vgpu_bar1_vm_close,
	.fault = vgpu_bar1_vm_fault,
};

static int vgpu_vfio_mmap(struct vfio_device *vdev, struct vm_area_struct *vma)
{
	struct vgpu_rs_mdev *m = container_of(vdev, struct vgpu_rs_mdev, vdev);
	struct vgpu_rs_dev *d = m->parent;
	u64 pgoff = vma->vm_pgoff;
	u64 region = pgoff >> (40 - PAGE_SHIFT);
	u64 off = (pgoff & ((1ULL << (40 - PAGE_SHIFT)) - 1ULL)) << PAGE_SHIFT;
	u64 len = vma->vm_end - vma->vm_start;
	u64 mmap_start = mdev_bar1_mmap_start(m);
	u64 mmap_end = mdev_bar1_mmap_end(m, d);

	if (region != VFIO_PCI_BAR1_REGION_INDEX || !d || !m->vdev.inode)
		return -EINVAL;
	if ((vma->vm_flags & VM_SHARED) == 0)
		return -EINVAL;

	down_read(&m->bar1_mmap_sem);
	if (!m->bar1_mmap_active ||
	    READ_ONCE(m->slice_evicted) ||
	    READ_ONCE(m->evict_in_progress) ||
	    READ_ONCE(m->teardown_quarantined) ||
	    READ_ONCE(d->pf_fatal_reset) ||
	    READ_ONCE(d->pf_stop_state) != VGPU_PF_STOP_RUNNING ||
	    !d->bar1_hw_ready ||
	    m->bar1_slot >= d->bar1_max_slots ||
	    m->bar1_hw_off == 0ULL ||
	    mmap_end <= mmap_start || off < mmap_start || off >= mmap_end ||
	    len == 0 || len > mmap_end - off) {
		up_read(&m->bar1_mmap_sem);
		return -EINVAL;
	}
	vma->vm_page_prot = pgprot_writecombine(vma->vm_page_prot);
	vm_flags_set(vma, VM_IO | VM_PFNMAP | VM_DONTEXPAND | VM_DONTDUMP | VM_DONTCOPY);
	vma->vm_private_data = m;
	vma->vm_ops = &vgpu_bar1_vm_ops;
	atomic_inc(&m->bar1_mmap_cnt);
	pr_info("vgpu_rs[vm%u]: VFIO sparse demand-fault mmap BAR1 guest[0x%llx..+0x%llx) slot=%u\n",
		READ_ONCE(m->vm_id), off, len, m->bar1_slot);
	up_read(&m->bar1_mmap_sem);
	return 0;
}

static const struct vfio_device_ops vgpu_rs_vfio_ops = {
	.name = "vgpu_rs_vfio",
	.init = vgpu_vfio_init,
	.release = vgpu_vfio_release,
	.open_device = vgpu_vfio_open,
	.close_device = vgpu_vfio_close,
	.read = vgpu_vfio_read,
	.write = vgpu_vfio_write,
	.mmap = vgpu_vfio_mmap,
	.ioctl = vgpu_vfio_ioctl,
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)
	.get_region_info_caps = vgpu_vfio_get_region_info_caps,
#endif
	.dma_unmap = vgpu_vfio_dma_unmap,
	.bind_iommufd = vfio_iommufd_emulated_bind,
	.unbind_iommufd = vfio_iommufd_emulated_unbind,
	.attach_ioas = vfio_iommufd_emulated_attach_ioas,
	.detach_ioas = vfio_iommufd_emulated_detach_ioas,
};

/* -------------------------------------------------------------------------
 * mdev_driver probe / remove / sysfs callbacks
 * ------------------------------------------------------------------------- */

static struct vgpu_mdev_type_desc *find_type_desc(struct mdev_type *mt)
{
	return container_of(mt, struct vgpu_mdev_type_desc, mtype);
}

static unsigned int vgpu_mdev_get_available(struct mdev_type *mtype)
{
	struct vgpu_mdev_type_desc *td = find_type_desc(mtype);
	struct vgpu_rs_dev *d = td ? td->parent : NULL;
	u32 total_mdevs = 0, used_vm_ids, parked_rem, slot_rem_vm, heap_avail = 0u;

	if (!vgpu_rs_init_ready() || !d || (!dev_is_zero_fb(d) && !td->vram_bytes))
		return 0;
	mutex_lock(&d->mdev_lock);
	total_mdevs = d->mdev_total_count;
	used_vm_ids = (u32)bitmap_weight(&d->vm_id_bitmap, VGPU_MDEV_MAX_VMS);
	mutex_unlock(&d->mdev_lock);

	if (dev_is_zero_fb(d)) {
		heap_avail = VGPU_MDEV_MAX_VMS;
	} else {
		mutex_lock(&d->heap_lock);
		if (d->fbheap)
			heap_avail = vgpu_fbheap_avail_slices_v1(d->fbheap, td->vram_bytes);
		mutex_unlock(&d->heap_lock);
	}

	parked_rem = total_mdevs >= VGPU_MDEV_MAX_PARKED_MDEVS
		? 0u : VGPU_MDEV_MAX_PARKED_MDEVS - total_mdevs;
	slot_rem_vm = used_vm_ids >= VGPU_MDEV_MAX_VMS ? 0u : VGPU_MDEV_MAX_VMS - used_vm_ids;
	return min3(parked_rem, slot_rem_vm, heap_avail);
}

static const char *vgpu_chip_die_name(u32 chip_id)
{
	switch (chip_id) {
	case 0x162u: return "TU102";
	case 0x164u: return "TU104";
	case 0x166u: return "TU106";
	case 0x167u: return "TU117";
	case 0x168u: return "TU116";
	case 0x172u: return "GA102";
	case 0x173u: return "GA103";
	case 0x174u: return "GA104";
	case 0x176u: return "GA106";
	case 0x177u: return "GA107";
	case 0x192u: return "AD102";
	case 0x193u: return "AD103";
	case 0x194u: return "AD104";
	case 0x196u: return "AD106";
	case 0x197u: return "AD107";
	case 0x1b2u: return "GB202";
	case 0x1b3u: return "GB203";
	case 0x1b5u: return "GB205";
	case 0x1bbu: return "GB20B";
	default: return "NVIDIA";
	}
}

static ssize_t vgpu_mdev_show_description(struct mdev_type *mtype, char *buf)
{
	struct vgpu_mdev_type_desc *td = find_type_desc(mtype);
	struct vgpu_rs_dev *d = td ? td->parent : NULL;
	const char *chip = (d && d->chip_detected) ? vgpu_chip_die_name(d->chip.chip_id) : "GA102";

	return sysfs_emit(buf, "framebuffer=%lluM, max_instance=%u, chip=%s\n",
			  td->vram_bytes >> 20, td->max_instances, chip);
}

static int vgpu_mdev_probe(struct mdev_device *mdev)
{
	struct vgpu_mdev_type_desc *td = find_type_desc(mdev->type);
	struct vgpu_rs_dev *d = td ? td->parent : NULL;
	struct vgpu_rs_mdev *m;
	u32 ad10x_gsp_fuses[16];
	u32 ad10x_sec2_fuses[16];
	bool has_ad10x_fuses = false;
	int rc;

	if (!vgpu_rs_init_ready())
		return -EAGAIN;
	if (!d || !d->gsp_booted || (!dev_is_zero_fb(d) && !d->fbheap) ||
	    READ_ONCE(d->pf_fatal_reset) ||
	    READ_ONCE(d->pf_stop_state) != VGPU_PF_STOP_RUNNING)
		return -ENODEV;

	/* Read and validate AD10x host ucode version fuses BEFORE allocating a
	 * VRAM slice so unreadable fuses never strand an unscrubbed FreeDirty slice. */
	if (d->chip.profile_id == VGPU_PROFILE_AD102_RTX4090) {
		u32 fi;

		if (!d->chip.reg_gsp_ucode_fuse0 || !d->chip.reg_sec2_ucode_fuse0) {
			pr_err("vgpu_rs: AD10x ucode fuse base register missing\n");
			return -EIO;
		}
		for (fi = 0; fi < ARRAY_SIZE(ad10x_gsp_fuses); fi++) {
			u32 gv = vgpu_rs_phys_read32(d, d->chip.reg_gsp_ucode_fuse0 + 4u * fi);
			u32 sv = vgpu_rs_phys_read32(d, d->chip.reg_sec2_ucode_fuse0 + 4u * fi);

			if ((gv & 0xffff0000u) == 0xbadf0000u || gv == 0xffffffffu ||
			    (sv & 0xffff0000u) == 0xbadf0000u || sv == 0xffffffffu) {
				pr_err("vgpu_rs: AD10x host ucode fuse[%u] unreadable (gsp=0x%08x sec2=0x%08x)\n",
				       fi, gv, sv);
				return -EIO;
			}
			ad10x_gsp_fuses[fi] = gv;
			ad10x_sec2_fuses[fi] = sv;
		}
		has_ad10x_fuses = true;
	}

	m = vfio_alloc_device(vgpu_rs_mdev, vdev, &mdev->dev, &vgpu_rs_vfio_ops);
	if (IS_ERR(m))
		return PTR_ERR(m);

	m->mdev = mdev;
	m->parent = d;
	m->type_desc = td;
	spin_lock_init(&m->bar0_lock);
	spin_lock_init(&m->irq_lock);
	spin_lock_init(&m->pdb_lock);
	spin_lock_init(&m->bar1_sync_lock);
	spin_lock_init(&m->bar_root_lock);
	mutex_init(&m->unmap_lock);
	mutex_init(&m->chan_lock);
	init_rwsem(&m->inst_wr_sem);
	mutex_init(&m->evict_lock);
	init_waitqueue_head(&m->evict_wq);
	m->slice_evicted = false;
	m->evict_in_progress = false;
	m->removing = false;
	m->gsp_pause_req = false;
	m->gsp_paused = false;
	m->gsp_pause_req_seq = 0ULL;
	m->gsp_pause_ack_seq = 0ULL;
	m->evicted_vram_bytes = 0ULL;
	m->has_ad10x_fuses = false;
	mutex_init(&m->pin_lock);
	mutex_init(&m->pt_lock);
	mutex_init(&m->map_lock);
	mutex_init(&m->ioeventfd_lock);
	INIT_LIST_HEAD(&m->ioeventfd_list);
	m->ioeventfd_count = 0u;
	atomic64_set(&m->last_activity_ns, 0);
	atomic64_set(&m->prof_ioeventfd_ops, 0);
	init_waitqueue_head(&m->reset_wq);
	m->reset_req_gen = 0ULL;
	m->reset_done_gen = 0ULL;
	m->reset_ok_gen = 0ULL;
	m->reset_quarantined = false;
	INIT_LIST_HEAD(&m->pin_list);
	m->pin_rb = RB_ROOT;
	INIT_LIST_HEAD(&m->run_list);
	INIT_LIST_HEAD(&m->var_run_list);
	INIT_LIST_HEAD(&m->alias_run_list);
	m->run_rb = RB_ROOT;
	INIT_LIST_HEAD(&m->contig_list);
	INIT_LIST_HEAD(&m->shadow_confirmed_free);
	INIT_LIST_HEAD(&m->shadow_unresolved_free);
	atomic_set(&m->shadow_chan_cnt, 0);
	INIT_LIST_HEAD(&m->pt_list);
	INIT_LIST_HEAD(&m->meta_pin_list);
	m->meta_pin_rb = RB_ROOT;
	INIT_LIST_HEAD(&m->ce_pre_overlays);
	INIT_LIST_HEAD(&m->alloc_mem_list);
	m->alloc_mem_rb = RB_ROOT;
	m->alloc_mem_count = 0u;
	bitmap_zero(m->pt_page_bloom, 65536);
	bitmap_zero(m->bar_pt_bloom, 65536);
	bitmap_zero(m->bar1_pt_bloom, 65536);
	m->bar_pt_cnt = 0u;
	m->bar_pt_overflow = false;
	m->va_walk_pt_gen = 0u;
	m->va_walk_pt_cnt = 0u;
	m->va_walk_pt_overflow = false;
	bitmap_zero(m->inst_pdb_bloom, 4096);
	m->chan_hi_water = 0;
	m->bar1_has_pt_overlap = false;
	spin_lock_init(&m->dirty_pt_lock);
	spin_lock_init(&m->va_tlb_lock);
	atomic_set(&m->va_tlb_gen, 1);
	atomic_set(&m->bar_tlb_gen, 1);
	m->pt_full_resync = true;
	atomic_set(&m->pt_vram_dirty, 1);
	m->has_sys_pt = false;
	{
		u32 hi;
		for (hi = 0; hi < ARRAY_SIZE(m->pin_ht); hi++)
			INIT_HLIST_HEAD(&m->pin_ht[hi]);
		for (hi = 0; hi < ARRAY_SIZE(m->run_ht); hi++)
			INIT_HLIST_HEAD(&m->run_ht[hi]);
		for (hi = 0; hi < ARRAY_SIZE(m->meta_pin_ht); hi++)
			INIT_HLIST_HEAD(&m->meta_pin_ht[hi]);
		for (hi = 0; hi < ARRAY_SIZE(m->pt_ht); hi++)
			INIT_HLIST_HEAD(&m->pt_ht[hi]);
		for (hi = 0; hi < ARRAY_SIZE(m->pt_dma_ht); hi++)
			INIT_HLIST_HEAD(&m->pt_dma_ht[hi]);
		for (hi = 0; hi < ARRAY_SIZE(m->pt_page_ht); hi++)
			INIT_HLIST_HEAD(&m->pt_page_ht[hi]);
		for (hi = 0; hi < ARRAY_SIZE(m->alloc_mem_ht); hi++)
			INIT_HLIST_HEAD(&m->alloc_mem_ht[hi]);
		for (hi = 0; hi < ARRAY_SIZE(m->alloc_mem_hp_ht); hi++)
			INIT_HLIST_HEAD(&m->alloc_mem_hp_ht[hi]);
	}
	init_rwsem(&m->bar1_mmap_sem);
	atomic_set(&m->bar1_mmap_cnt, 0);
	init_waitqueue_head(&m->gsp_wq);
	init_waitqueue_head(&m->doorbell_wq);
	init_waitqueue_head(&m->alloc_wq);
	init_waitqueue_head(&m->reconcile_wq);
	atomic_set(&m->drain_readers, 0);
	atomic_set(&m->open_count, 0);
	atomic_set(&m->gsp_kick, 0);

	m->bar0_model = kvzalloc(vgpu_guest_bar0_storage_size(), GFP_KERNEL);
	m->hmap = kvzalloc(vgpu_handlemap_storage_size(), GFP_KERNEL);
	m->tmap = kvzalloc(vgpu_tokenmap_storage_size(), GFP_KERNEL);
	m->rel_fsm = kvzalloc(vgpu_release_storage_size(), GFP_KERNEL);
	m->fence_q = kvzalloc(vgpu_fence_queue_storage_size(), GFP_KERNEL);
	m->set_pd_tbl = kvzalloc(vgpu_set_pd_storage_size(), GFP_KERNEL);
	m->rpc_adm = kvzalloc(vgpu_rpc_adm_storage_size(), GFP_KERNEL);
	atomic_set(&m->rpc_adm_mask, 0);
	m->bar1_scratch = kvzalloc(vgpu_bar1_scratch_size(), GFP_KERNEL);
	m->vas_scratch = kvzalloc(vgpu_vas_scratch_size(), GFP_KERNEL);
	m->ce_batch_state = kvzalloc(vgpu_ce_batch_size_v1(), GFP_KERNEL);
	m->rpc_req_buf = kvzalloc(VGPU_RX_BUF_SIZE, GFP_KERNEL);
	m->rpc_tx_host_buf = kvzalloc(VGPU_RX_BUF_SIZE, GFP_KERNEL);
	m->rpc_rsp_buf = kvzalloc(VGPU_RX_BUF_SIZE, GFP_KERNEL);
	m->rpc_frame_buf = kvzalloc(VGPU_RX_BUF_SIZE, GFP_KERNEL);
	m->bar1_slot = VGPU_MDEV_BAR1_MAX_SLOTS_CAP;
	if (!m->bar0_model || !m->hmap || !m->tmap || !m->rel_fsm || !m->fence_q ||
	    !m->set_pd_tbl || !m->rpc_adm ||
	    !m->bar1_scratch || !m->vas_scratch || !m->ce_batch_state ||
	    !m->rpc_req_buf || !m->rpc_tx_host_buf || !m->rpc_rsp_buf || !m->rpc_frame_buf) {
		rc = -ENOMEM;
		goto err_put;
	}
	if (vgpu_handlemap_init(m->hmap) != VGPU_OK ||
	    vgpu_tokenmap_init(m->tmap) != VGPU_OK ||
	    vgpu_fence_queue_init(m->fence_q) != VGPU_OK ||
	    vgpu_set_pd_init(m->set_pd_tbl) != VGPU_OK ||
	    vgpu_rpc_adm_init(m->rpc_adm) != VGPU_OK ||
	    vgpu_pending_inst_init(&m->pending_inst) != VGPU_OK ||
	    vgpu_bar1_scratch_set_hash_key_v1(m->bar1_scratch, d->pt_hash_key[0],
					      d->pt_hash_key[1]) != VGPU_OK ||
	    vgpu_vas_scratch_set_hash_key_v1(m->vas_scratch, d->pt_hash_key[0],
					     d->pt_hash_key[1]) != VGPU_OK) {
		rc = -EINVAL;
		goto err_put;
	}

	mutex_lock(&d->mdev_lock);
	if (READ_ONCE(d->pf_fatal_reset) ||
	    READ_ONCE(d->pf_stop_state) != VGPU_PF_STOP_RUNNING) {
		mutex_unlock(&d->mdev_lock);
		rc = -EIO;
		goto err_put;
	}
	{
		unsigned long bit;
		unsigned long bslot;

		/* Atomically reserve a parked-mdev slot BEFORE FbHeap allocation so
		 * concurrent probes never race past 128 or leak FreeDirty slices (#101 M1). */
		if (d->mdev_total_count >= VGPU_MDEV_MAX_PARKED_MDEVS) {
			mutex_unlock(&d->mdev_lock);
			rc = -ENOSPC;
			goto err_put;
		}
		bit = find_first_zero_bit(&d->vm_id_bitmap, VGPU_MDEV_MAX_VMS);
		if (bit >= VGPU_MDEV_MAX_VMS) {
			mutex_unlock(&d->mdev_lock);
			rc = -ENOSPC;
			goto err_put;
		}
		d->mdev_total_count++;
		set_bit(bit, &d->vm_id_bitmap);
		m->vm_id = (u32)(bit + 1);
		d->next_vm_id = m->vm_id;
		bslot = (d->bar1_hw_ready && d->bar1_max_slots > 0u)
			? find_first_zero_bit(&d->bar1_slot_bitmap, d->bar1_max_slots)
			: VGPU_MDEV_BAR1_MAX_SLOTS_CAP;
		m->bar1_slot = VGPU_MDEV_BAR1_MAX_SLOTS_CAP;
		m->bar1_hw_off = 0ULL;
		if (bslot < d->bar1_max_slots) {
			struct vgpu_bar1_slot binfo;
			if (mdev_bar1_slot_info(d, (u32)bslot, &binfo) &&
			    binfo.hw_bar1_off != 0ULL) {
				set_bit(bslot, &d->bar1_slot_bitmap);
				m->bar1_slot = (u32)bslot;
				m->bar1_hw_off = binfo.hw_bar1_off;
			}
		}
	}
	m->generation = ++d->next_generation;
	m->handle_prefix = 0xc1a00000u + (m->vm_id << 16);
	m->bar1_mmap_active = (m->bar1_slot < d->bar1_max_slots && m->bar1_hw_off != 0ULL);
	memset(m->bar1_pd0_cache, 0, sizeof(m->bar1_pd0_cache));
	memset(m->bar1_pt_hash, 0, sizeof(m->bar1_pt_hash));
	(void)vgpu_bar1_sync_init(&m->bar1_sync);
	(void)vgpu_bar1_sync_mark_dirty(&m->bar1_sync);
	mutex_unlock(&d->mdev_lock);

	if (dev_is_zero_fb(d)) {
		memset(&m->slice, 0, sizeof(m->slice));
		m->slice_valid = false;
	} else {
		/* Allocate disjoint real VRAM slice via Verus-verified FbHeap! */
		mutex_lock(&d->heap_lock);
		rc = vgpu_fbheap_alloc_slice(d->fbheap, m->vm_id, m->generation,
					     td->vram_bytes, &m->slice);
		mutex_unlock(&d->heap_lock);
		if (rc != VGPU_OK) {
			pr_err("vgpu_rs[vm%u]: Verus FbHeap alloc_slice(%llu MiB) FAILED rc=%d\n",
			       m->vm_id, td->vram_bytes >> 20, rc);
			goto err_put;
		}
		m->slice_valid = true;
	}
	(void)mdev_release_init_vm(m);

	rc = vgpu_guest_bar0_init_chip_v1(m->bar0_model, m->slice.size, &d->chip);
	if (rc != VGPU_OK)
		goto err_slice;
	if (has_ad10x_fuses) {
		rc = vgpu_guest_bar0_set_ucode_fuses(m->bar0_model,
						     ad10x_gsp_fuses, ad10x_sec2_fuses);
		if (rc != VGPU_OK) {
			pr_err("vgpu_rs[vm%u]: failed to mirror AD10x host ucode version fuses (rc=%d)\n",
			       m->vm_id, rc);
			rc = -EIO;
			goto err_slice;
		}
		m->has_ad10x_fuses = true;
		memcpy(m->ad10x_gsp_fuses, ad10x_gsp_fuses, sizeof(m->ad10x_gsp_fuses));
		memcpy(m->ad10x_sec2_fuses, ad10x_sec2_fuses, sizeof(m->ad10x_sec2_fuses));
	}

	mdev_init_pci_cfg(m);
	dev_set_drvdata(&mdev->dev, m);

	/* Publish the fully initialized sibling into d->mdev_list BEFORE VFIO
	 * registration, rejecting publication once pf_fatal_reset is latched. */
	mutex_lock(&d->mdev_lock);
	if (READ_ONCE(d->pf_fatal_reset) ||
	    READ_ONCE(d->pf_stop_state) != VGPU_PF_STOP_RUNNING) {
		mutex_unlock(&d->mdev_lock);
		rc = -EIO;
		goto err_slice;
	}
	list_add_tail(&m->list, &d->mdev_list);
	m->in_mdev_list = true;
	mutex_unlock(&d->mdev_lock);

	rc = vfio_register_emulated_iommu_dev(&m->vdev);
	if (rc) {
		pr_err("vgpu_rs[vm%u]: vfio_register_emulated_iommu_dev FAILED rc=%d\n",
		       m->vm_id, rc);
		mutex_lock(&d->mdev_lock);
		if (m->in_mdev_list) {
			list_del(&m->list);
			m->in_mdev_list = false;
		}
		mutex_unlock(&d->mdev_lock);
		wait_event(d->drain_readers_wq, atomic_read(&m->drain_readers) == 0);
		goto err_slice;
	}
	m->vfio_registered = true;

	pr_info("vgpu_rs[vm%u]: created mdev %s type=%s real VRAM slice=[0x%llx..0x%llx) (%llu MiB)\n",
		m->vm_id, dev_name(&mdev->dev), td->mtype.sysfs_name,
		m->slice.base, m->slice.base + m->slice.size, m->slice.size >> 20);
	return 0;

err_slice:
	{
		int scrub_rc = 0;

		if (m->slice_valid) {
			/* Return slice through serialized CE scrub -> FreeClean (never leak FreeDirty, #101 M1). */
			scrub_rc = mdev_release_and_scrub_slice(d, m->vm_id, m->generation,
								&m->slice, true, NULL);
			m->slice_valid = false;
		}
		if (scrub_rc != 0) {
			pr_err("vgpu_rs[vm%u]: probe rollback scrub failed (rc=%d) — retaining vm_id/bar1_slot/count\n",
			       m->vm_id, scrub_rc);
			vfio_put_device(&m->vdev);
			return rc;
		}
	}
err_put:
	if (m->vm_id >= 1u && m->vm_id <= VGPU_MDEV_MAX_VMS) {
		mutex_lock(&d->mdev_lock);
		if (d->mdev_total_count > 0u)
			d->mdev_total_count--;
		clear_bit(m->vm_id - 1u, &d->vm_id_bitmap);
		if (m->bar1_slot < d->bar1_max_slots)
			clear_bit(m->bar1_slot, &d->bar1_slot_bitmap);
		mutex_unlock(&d->mdev_lock);
	}
	vfio_put_device(&m->vdev);
	return rc;
}

/* -------------------------------------------------------------------------
 * Per-mdev VRAM slice eviction & relocatable resume (#99)
 * ------------------------------------------------------------------------- */

static const char *mdev_vram_state_str_locked(struct vgpu_rs_mdev *m)
{
	lockdep_assert_held(&m->chan_lock);

	if (!m || !m->parent)
		return "unknown";
	if (m->teardown_quarantined ||
	    (m->rel_fsm && vgpu_release_is_quarantined(m->rel_fsm) != 0u))
		return "quarantined";
	if (dev_is_zero_fb(m->parent))
		return "zero_fb";
	if (READ_ONCE(m->slice_evicted))
		return "evicted";
	return "active";
}

/* Helper: serialize FbHeap release + physical CE/PRAMIN scrub + scrub_done
 * under PF-level d->scrub_tx_lock so concurrent evict/remove/rollback callers
 * never exhaust MAX_SCRUB_OPS (8) and never race PF reset (#99 Astra R2 #4/#5).
 * Returns 0 iff release_slice, scrub_begin, scrub_submit, physical scrub, AND
 * scrub_done ALL succeeded with PF still running. */
static int mdev_release_and_scrub_slice(struct vgpu_rs_dev *d,
					u32 vm_id, u64 gen,
					struct vgpu_slice_handle *sl,
					bool allow_scrub,
					ktime_t *out_t0)
{
	struct vgpu_scrub_ticket t;
	uint64_t fence = 0;
	int32_t rel_rc, done_rc = VGPU_ERR_PRI;
	bool scrub_started = false;
	bool pf_ok;
	u32 first_blk = (u32)(sl->base >> 21);
	u32 blk_cnt = (u32)(sl->size >> 21);
	int zrc = -EIO;

	mutex_lock(&d->scrub_tx_lock);
	if (out_t0)
		*out_t0 = ktime_get();

	pf_ok = !READ_ONCE(d->pf_fatal_reset) &&
		READ_ONCE(d->pf_stop_state) == VGPU_PF_STOP_RUNNING;

	mutex_lock(&d->heap_lock);
	rel_rc = vgpu_fbheap_release_slice(d->fbheap, sl, (allow_scrub && pf_ok) ? 1 : 0);
	if (rel_rc == VGPU_OK && allow_scrub && pf_ok &&
	    vgpu_fbheap_scrub_begin(d->fbheap, first_blk, blk_cnt, &t) == VGPU_OK &&
	    vgpu_fbheap_scrub_submit(d->fbheap, &t, &fence) == VGPU_OK)
		scrub_started = true;
	mutex_unlock(&d->heap_lock);

	if (scrub_started) {
		zrc = vgpu_rs_phys_vram_zero(d, sl->base, sl->size);
		if (zrc == 0 &&
		    vgpu_fault_consume(vm_id, gen, VGPU_FAULT_SCRUB_READBACK_FAIL))
			zrc = -EIO;
		pf_ok = !READ_ONCE(d->pf_fatal_reset) &&
			READ_ONCE(d->pf_stop_state) == VGPU_PF_STOP_RUNNING;
		if (!pf_ok && zrc == 0)
			zrc = -ESHUTDOWN;
		mutex_lock(&d->heap_lock);
		done_rc = vgpu_fbheap_scrub_done(d->fbheap, &t, fence,
						 zrc == 0 ? 1 : 0,
						 zrc == 0 ? 1 : 0);
		mutex_unlock(&d->heap_lock);
	}
	mutex_unlock(&d->scrub_tx_lock);

	if (rel_rc != VGPU_OK || !scrub_started || zrc != 0 || done_rc != VGPU_OK)
		return (zrc != 0) ? zrc : -EIO;
	return 0;
}

static void mdev_gsp_unpark(struct vgpu_rs_mdev *m)
{
	unsigned long pflags;

	spin_lock_irqsave(&m->evict_wq.lock, pflags);
	m->gsp_pause_req = false;
	spin_unlock_irqrestore(&m->evict_wq.lock, pflags);
	wake_up_all(&m->gsp_wq);
}

/* Quiesce, unpin, zap BAR1 EPT mappings, physically scrub, release VRAM slice
 * back into Verus FbHeap (FreeClean), and release leased active vm_id +
 * bar1_slot so 64+ parked mdevs can share 32 active hardware slots (#99, #101). */
static int mdev_evict_vram_slice(struct vgpu_rs_mdev *m)
{
	struct vgpu_rs_dev *d = m ? m->parent : NULL;
	struct vgpu_slice_handle old_slice;
	bool clean_ok;
	u64 old_gen;
	u32 old_vm_id;
	u32 old_bar1_slot;
	unsigned long flags;
	ktime_t t0 = 0;
	int zrc = -EIO;
	int ret = 0;

	if (!m || !d)
		return -ENODEV;
	if (dev_is_zero_fb(d))
		return -EOPNOTSUPP;

	mutex_lock(&m->evict_lock);
	if (m->removing) {
		ret = -ENODEV;
		goto out_unlock;
	}
	if (READ_ONCE(d->pf_fatal_reset) ||
	    READ_ONCE(d->pf_stop_state) != VGPU_PF_STOP_RUNNING) {
		ret = -ESHUTDOWN;
		goto out_unlock;
	}

	mutex_lock(&m->chan_lock);
	if (m->teardown_quarantined ||
	    (m->rel_fsm && vgpu_release_is_quarantined(m->rel_fsm) != 0u)) {
		mutex_unlock(&m->chan_lock);
		ret = -EIO;
		goto out_unlock;
	}
	if (m->slice_evicted && !m->slice_valid) {
		mutex_unlock(&m->chan_lock);
		ret = 0;
		goto out_unlock;
	}
	if (!m->slice_valid || !m->slice.size || !d->fbheap) {
		mutex_unlock(&m->chan_lock);
		ret = -EINVAL;
		goto out_unlock;
	}
	old_slice = m->slice;
	old_gen = m->generation;
	old_vm_id = m->vm_id;
	old_bar1_slot = m->bar1_slot;
	mutex_unlock(&m->chan_lock);

	/* 1. Cooperatively park gsp_thread (if VFIO open) BEFORE activating the
	 *    destructive MMIO gate so a park timeout (-EBUSY) drops zero guest
	 *    writes (#99 Astra R3 #5), using a sequence-checked handshake under
	 *    evict_wq.lock to prevent Dekker/stale gsp_paused races (#99 Auditor #1). */
	if (m->gsp_thread) {
		u64 target_seq;
		unsigned long pflags;

		spin_lock_irqsave(&m->evict_wq.lock, pflags);
		m->gsp_pause_req = true;
		target_seq = ++m->gsp_pause_req_seq;
		spin_unlock_irqrestore(&m->evict_wq.lock, pflags);
		wake_up_all(&m->gsp_wq);
		if (!wait_event_timeout(m->evict_wq,
					READ_ONCE(m->gsp_paused) &&
					READ_ONCE(m->gsp_pause_ack_seq) == target_seq,
					msecs_to_jiffies(5000))) {
			mdev_gsp_unpark(m);
			pr_warn("vgpu_rs[vm%u]: evict timed out parking GSP thread\n", old_vm_id);
			ret = -EBUSY;
			goto out_unlock;
		}
	}

	/* Now that gsp_thread is confirmed parked, block new BAR0 boot/reset/PRAMIN
	 * writes under bar0_lock during eviction (#99 Astra R2 #6/#7, R3 #5). */
	spin_lock_irqsave(&m->bar0_lock, flags);
	WRITE_ONCE(m->evict_in_progress, true);
	spin_unlock_irqrestore(&m->bar0_lock, flags);

	/* 2. Stop shadow rescan work, then serialize against concurrent VFIO DMA
	 *    unmap (evict_lock -> unmap_lock -> chan_lock) across root teardown,
	 *    unpin, BAR1 revoke, and slice detachment (#99 Astra R2 #2). */
	mutex_lock(&m->chan_lock);
	WRITE_ONCE(m->rescan_work_stop, true);
	mutex_unlock(&m->chan_lock);
	cancel_work_sync(&m->shadow_rescan_work);

	mutex_lock(&m->unmap_lock);
	clean_ok = mdev_quiesce_and_unpin(m, false);
	if (!clean_ok) {
		mutex_unlock(&m->unmap_lock);
		spin_lock_irqsave(&m->bar0_lock, flags);
		WRITE_ONCE(m->evict_in_progress, false);
		m->reset_quarantined = true;
		WRITE_ONCE(m->reset_done_gen, m->reset_req_gen);
		spin_unlock_irqrestore(&m->bar0_lock, flags);
		wake_up_all(&m->reset_wq);
		mdev_gsp_unpark(m);
		ret = -EIO;
		goto out_unlock;
	}

	/* Defensively purge any stale handles/tokens for old_gen even if no root clients existed. */
	mutex_lock(&m->map_lock);
	if (m->hmap)
		vgpu_handlemap_purge_owner(m->hmap, old_vm_id, old_gen);
	if (m->tmap)
		vgpu_tokenmap_purge_owner(m->tmap, old_vm_id, old_gen);
	mutex_unlock(&m->map_lock);

	/* 3. Drain every in-flight mdev_guest_mem_rw_gen PRAMIN/BAR1/BAR3 access
	 *    (down_write inst_wr_sem) and every in-flight vgpu_bar1_vm_fault
	 *    (down_write bar1_mmap_sem) BEFORE zapping BAR1 EPT VMAs and
	 *    releasing/scrubbing old_slice (#99, #101 H2). */
	mutex_lock(&m->chan_lock);
	down_write(&m->inst_wr_sem);
	WRITE_ONCE(m->session_gen, m->session_gen + 1ULL);
	WRITE_ONCE(m->slice_valid, false);
	memset(&m->slice, 0, sizeof(m->slice));
	up_write(&m->inst_wr_sem);

	down_write(&m->bar1_mmap_sem);
	m->bar1_mmap_active = false;
	up_write(&m->bar1_mmap_sem);

	/* Unregister from non-stall IRQ fanout BEFORE vm_id is cleared (#101 H1). */
	mdev_active_reg_update(d, m, 0u);

	memset(m->tsgs, 0, sizeof(m->tsgs));
	m->gb10b_carveout_seen = false;
	m->emul_golden_hc = 0;
	m->emul_golden_ho = 0;
	m->split_rem = 0;
	atomic_set(&m->doorbell_seen, 0);

	spin_lock_irqsave(&m->bar_root_lock, flags);
	m->bar1_revoked = true;
	m->bar1_pd3e = 0;
	m->bar1_pd3e_from_base = false;
	m->bar2_pd3e = 0;
	m->bar_root_epoch++;
	atomic_inc(&m->bar_tlb_gen);
	spin_unlock_irqrestore(&m->bar_root_lock, flags);

	spin_lock_irqsave(&m->bar1_sync_lock, flags);
	(void)vgpu_bar1_sync_mark_revoked(&m->bar1_sync, 1u);
	spin_unlock_irqrestore(&m->bar1_sync_lock, flags);
	mutex_unlock(&m->chan_lock);

	WRITE_ONCE(m->queue_linked, false);
	kfree(m->q_ptes);
	m->q_ptes = NULL;
	m->q_pte_count = 0;
	mutex_unlock(&m->unmap_lock);

	/* 3b. Zap every CPU & KVM EPT PTE pointing into old_bar1_slot BEFORE
	 *     scrubbing VRAM or returning bar1_slot to the pool (#101). Because
	 *     m->slice_valid is already false and drained via inst_wr_sem, no
	 *     concurrent vgpu_bar1_vm_fault can repopulate the VMA. */
	if (m->vdev.inode)
		unmap_mapping_range(m->vdev.inode->i_mapping,
				    (loff_t)VFIO_PCI_BAR1_REGION_INDEX << 40,
				    VGPU_MDEV_BAR1_SIZE, 1);

	/* Reconcile any pending guest reset (Booter Unload) captured before parking
	 * so it neither times out nor fires against the resumed slice (#99 Astra R2 #6). */
	spin_lock_irqsave(&m->bar0_lock, flags);
	m->xp_cya1_init = false;
	vgpu_guest_bar0_reset(m->bar0_model);
	m->pending_gb202_cot = false;
	WRITE_ONCE(m->pending_rmargs_gpa, 0ULL);
	if (m->reset_req_gen > m->reset_done_gen) {
		WRITE_ONCE(m->reset_ok_gen, m->reset_req_gen);
		WRITE_ONCE(m->reset_done_gen, m->reset_req_gen);
	}
	spin_unlock_irqrestore(&m->bar0_lock, flags);
	wake_up_all(&m->reset_wq);

	/* 4. Release old_slice from FbHeap, physically CE-scrub + readback-verify,
	 *    and mark FreeClean under PF-level d->scrub_tx_lock (#99 Astra R2 #4/#5). */
	zrc = mdev_release_and_scrub_slice(d, old_vm_id, old_gen, &old_slice, true, &t0);

	/* 5. Advance ReleaseMachine SysUnpinned -> Scrubbed (or Quarantined on scrub failure). */
	mutex_lock(&m->chan_lock);
	if (m->rel_fsm) {
		if (vgpu_release_step(m->rel_fsm, VGPU_REL_OP_CONFIRM_SCRUB,
				      (zrc == 0) ? 1u : 0u) != VGPU_OK)
			m->teardown_quarantined = true;
		if (vgpu_release_is_quarantined(m->rel_fsm) != 0u)
			m->teardown_quarantined = true;
	}
	if (!m->teardown_quarantined && zrc == 0 &&
	    (!m->rel_fsm || vgpu_release_is_reusable(m->rel_fsm) == 1u)) {
		m->evicted_vram_bytes = old_slice.size;
		down_write(&m->inst_wr_sem);
		WRITE_ONCE(m->vm_id, 0u);
		m->handle_prefix = 0u;
		up_write(&m->inst_wr_sem);
		down_write(&m->bar1_mmap_sem);
		m->bar1_slot = VGPU_MDEV_BAR1_MAX_SLOTS_CAP;
		m->bar1_hw_off = 0ULL;
		m->bar1_mmap_active = false;
		up_write(&m->bar1_mmap_sem);
		spin_lock_irqsave(&m->bar0_lock, flags);
		WRITE_ONCE(m->slice_evicted, true);
		WRITE_ONCE(m->evict_in_progress, false);
		spin_unlock_irqrestore(&m->bar0_lock, flags);
		mutex_unlock(&m->chan_lock);

		/* Release leased active vm_id & bar1_slot ONLY after Scrubbed (#101). */
		mutex_lock(&d->mdev_lock);
		if (old_vm_id >= 1u && old_vm_id <= VGPU_MDEV_MAX_VMS)
			clear_bit(old_vm_id - 1u, &d->vm_id_bitmap);
		if (old_bar1_slot < d->bar1_max_slots)
			clear_bit(old_bar1_slot, &d->bar1_slot_bitmap);
		mutex_unlock(&d->mdev_lock);

		pr_info("vgpu_rs[vm%u]: evicted & scrubbed %llu MiB VRAM slice [0x%llx..0x%llx) in %lld ms (released vm_id/bar1_slot)\n",
			old_vm_id, old_slice.size >> 20,
			old_slice.base, old_slice.base + old_slice.size,
			ktime_ms_delta(ktime_get(), t0));
		ret = 0;
	} else {
		m->teardown_quarantined = true;
		spin_lock_irqsave(&m->bar0_lock, flags);
		WRITE_ONCE(m->evict_in_progress, false);
		spin_unlock_irqrestore(&m->bar0_lock, flags);
		mutex_unlock(&m->chan_lock);
		mdev_gsp_unpark(m);
		pr_err("vgpu_rs[vm%u]: VRAM eviction scrub FAILED rc=%d — mdev quarantined (withholding vm_id/bar1_slot)!\n",
		       old_vm_id, zrc);
		ret = -EIO;
	}

out_unlock:
	mutex_unlock(&m->evict_lock);
	return ret;
}

/* Exact representability check matching hw/src/guest_boot.rs
 * encode_local_memory_range() (LOWER_MAG[5:0] << LOWER_SCALE[3:0]) so
 * NV_PFB_PRI_MMU_LOCAL_MEMORY_RANGE and REG_USABLE_FB_SIZE_MB never disagree
 * and WPR2/FRTS always lies inside LOCAL_MEMORY_RANGE (#101 M4). */
static bool mdev_fb_mb_exact(u64 mb)
{
	u64 mag = mb;
	u32 scale = 0u;

	if (mb < 64ULL || (mb & 1ULL) != 0ULL)
		return false;
	while (mag > 0x3fULL && scale < 15u) {
		mag >>= 1;
		scale++;
	}
	return mag <= 0x3fULL && ((mag << scale) == mb);
}

/* Re-acquire a fresh (possibly relocated and/or resized) VRAM slice from Verus
 * FbHeap plus a leased active vm_id + bar1_slot and strictly newer OwnerKey
 * generation, then reopen admission (#99, #101).
 * target_bytes == 0 resumes at the mdev's previously evicted size. */
static int mdev_resume_vram_slice(struct vgpu_rs_mdev *m, u64 target_bytes)
{
	struct vgpu_rs_dev *d = m ? m->parent : NULL;
	struct vgpu_slice_handle new_slice;
	u64 new_gen = 0ULL;
	u64 req_bytes = 0ULL;
	u64 prev_vram_bytes = 0ULL;
	u32 new_vm_id = 0u;
	u32 new_bar1_slot = VGPU_MDEV_BAR1_MAX_SLOTS_CAP;
	u64 new_bar1_hw_off = 0ULL;
	bool need_bar1_slot = false;
	bool want_bar1_slot = false;
	unsigned long flags;
	int32_t rc;
	int ret = 0;

	if (!m || !d)
		return -ENODEV;
	if (dev_is_zero_fb(d))
		return -EOPNOTSUPP;

	mutex_lock(&m->evict_lock);
	if (m->removing) {
		ret = -ENODEV;
		goto out_unlock;
	}
	if (READ_ONCE(d->pf_fatal_reset) ||
	    READ_ONCE(d->pf_stop_state) != VGPU_PF_STOP_RUNNING) {
		ret = -ESHUTDOWN;
		goto out_unlock;
	}

	mutex_lock(&m->chan_lock);
	if (m->teardown_quarantined ||
	    (m->rel_fsm && vgpu_release_is_quarantined(m->rel_fsm) != 0u)) {
		mutex_unlock(&m->chan_lock);
		ret = -EIO;
		goto out_unlock;
	}
	if (!m->slice_evicted && m->slice_valid) {
		u64 cur_sz = m->slice.size;
		mutex_unlock(&m->chan_lock);
		ret = (target_bytes == 0ULL || target_bytes == cur_sz) ? 0 : -EBUSY;
		goto out_unlock;
	}
	if (!m->slice_evicted || !m->evicted_vram_bytes || !d->fbheap ||
	    !m->rel_fsm || vgpu_release_is_reusable(m->rel_fsm) != 1u) {
		mutex_unlock(&m->chan_lock);
		ret = -EINVAL;
		goto out_unlock;
	}
	prev_vram_bytes = m->evicted_vram_bytes;
	req_bytes = target_bytes ? target_bytes : prev_vram_bytes;
	mutex_unlock(&m->chan_lock);

	/* Validate requested size: >= 64 MiB, 2 MiB-aligned, <= usable VRAM,
	 * and exactly representable in NV_PFB_PRI_MMU_LOCAL_MEMORY_RANGE (#101 M4). */
	if (req_bytes < (64ULL << 20) ||
	    (req_bytes & ((2ULL << 20) - 1ULL)) != 0ULL ||
	    req_bytes > d->usable_size ||
	    !mdev_fb_mb_exact(req_bytes >> 20)) {
		ret = -EINVAL;
		goto out_unlock;
	}

	/* Only demand a BAR1 EPT slot when live BAR1 VMAs exist, and avoid
	 * squatting on a hardware slot for an already-open trapped-BAR1 VM (#101 M2/M9). */
	need_bar1_slot = atomic_read(&m->bar1_mmap_cnt) > 0;
	want_bar1_slot = need_bar1_slot || atomic_read(&m->open_count) == 0;

	/* Lease a free active vm_id (1..32), optional bar1_slot (required if QEMU
	 * holds live BAR1 EPT VMAs), and a fresh clean VRAM slice at ANY free
	 * 2 MiB-aligned fb_base' (#99, #101). */
	mutex_lock(&d->mdev_lock);
	if (READ_ONCE(d->pf_fatal_reset) ||
	    READ_ONCE(d->pf_stop_state) != VGPU_PF_STOP_RUNNING) {
		mutex_unlock(&d->mdev_lock);
		ret = -ESHUTDOWN;
		goto out_unlock;
	}
	if (d->next_generation == U64_MAX) {
		mutex_unlock(&d->mdev_lock);
		ret = -EOVERFLOW;
		goto out_unlock;
	}
	{
		unsigned long vbit = find_first_zero_bit(&d->vm_id_bitmap, VGPU_MDEV_MAX_VMS);
		unsigned long bslot = VGPU_MDEV_BAR1_MAX_SLOTS_CAP;
		struct vgpu_bar1_slot binfo;
		bool binfo_ok = false;

		if (vbit >= VGPU_MDEV_MAX_VMS) {
			mutex_unlock(&d->mdev_lock);
			ret = -ENOSPC;
			goto out_unlock;
		}
		if (want_bar1_slot && d->bar1_hw_ready && d->bar1_max_slots > 0u) {
			bslot = find_first_zero_bit(&d->bar1_slot_bitmap, d->bar1_max_slots);
			if (bslot < d->bar1_max_slots &&
			    mdev_bar1_slot_info(d, (u32)bslot, &binfo) &&
			    binfo.hw_bar1_off != 0ULL) {
				binfo_ok = true;
			} else {
				bslot = VGPU_MDEV_BAR1_MAX_SLOTS_CAP;
			}
		}
		if (need_bar1_slot && !binfo_ok) {
			mutex_unlock(&d->mdev_lock);
			ret = -ENOSPC;
			goto out_unlock;
		}
		new_vm_id = (u32)(vbit + 1u);
		new_gen = d->next_generation + 1ULL;
		mutex_lock(&d->heap_lock);
		rc = vgpu_fbheap_alloc_slice(d->fbheap, new_vm_id, new_gen, req_bytes, &new_slice);
		mutex_unlock(&d->heap_lock);
		if (rc == VGPU_OK) {
			set_bit(vbit, &d->vm_id_bitmap);
			d->next_vm_id = new_vm_id;
			d->next_generation = new_gen;
			if (binfo_ok) {
				set_bit(bslot, &d->bar1_slot_bitmap);
				new_bar1_slot = (u32)bslot;
				new_bar1_hw_off = binfo.hw_bar1_off;
			}
		}
	}
	mutex_unlock(&d->mdev_lock);

	if (rc == VGPU_ERR_BUF_TOO_SMALL) {
		ret = -ENOSPC;
		goto out_unlock;
	}
	if (rc != VGPU_OK) {
		ret = -EIO;
		goto out_unlock;
	}

	/* Keep admission CLOSED (slice_evicted == true, bar1_mmap_active == false,
	 * bar1_revoked == true) while validating vgpu_release_reacquire_slice()
	 * FIRST, and update bar0_model ONLY after VGPU_OK (C-4). */
	mutex_lock(&m->chan_lock);
	if (m->teardown_quarantined ||
	    READ_ONCE(d->pf_fatal_reset) ||
	    READ_ONCE(d->pf_stop_state) != VGPU_PF_STOP_RUNNING) {
		rc = VGPU_ERR_QUARANTINE;
	} else {
		rc = vgpu_release_reacquire_slice(m->rel_fsm, new_vm_id, new_gen,
						  new_slice.base, new_slice.size);
		if (rc == VGPU_OK) {
			int b0_rc;

			spin_lock_irqsave(&m->bar0_lock, flags);
			m->xp_cya1_init = false;
			b0_rc = vgpu_guest_bar0_init_chip_v1(m->bar0_model, new_slice.size, &d->chip);
			if (b0_rc == VGPU_OK && m->has_ad10x_fuses)
				b0_rc = vgpu_guest_bar0_set_ucode_fuses(m->bar0_model,
									m->ad10x_gsp_fuses,
									m->ad10x_sec2_fuses);
			if (b0_rc == VGPU_OK) {
				m->pending_gb202_cot = false;
				WRITE_ONCE(m->pending_rmargs_gpa, 0ULL);
			} else {
				/* Restore previous evicted VRAM size and quarantine on BAR0 update failure. */
				(void)vgpu_guest_bar0_init_chip_v1(m->bar0_model, prev_vram_bytes, &d->chip);
				if (m->has_ad10x_fuses)
					(void)vgpu_guest_bar0_set_ucode_fuses(m->bar0_model,
									      m->ad10x_gsp_fuses,
									      m->ad10x_sec2_fuses);
			}
			spin_unlock_irqrestore(&m->bar0_lock, flags);
			if (b0_rc != VGPU_OK) {
				(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
				m->teardown_quarantined = true;
				rc = b0_rc;
			}
		}
	}
	if (rc != VGPU_OK) {
		int scrub_rc;
		mutex_unlock(&m->chan_lock);
		/* Return newly allocated slice through serialized hardware scrub;
		 * release leased vm_id/bar1_slot ONLY if scrub confirmed clean. */
		scrub_rc = mdev_release_and_scrub_slice(d, new_vm_id, new_gen, &new_slice, true, NULL);
		if (scrub_rc == 0) {
			mutex_lock(&d->mdev_lock);
			if (new_vm_id >= 1u && new_vm_id <= VGPU_MDEV_MAX_VMS)
				clear_bit(new_vm_id - 1u, &d->vm_id_bitmap);
			if (new_bar1_slot < d->bar1_max_slots)
				clear_bit(new_bar1_slot, &d->bar1_slot_bitmap);
			mutex_unlock(&d->mdev_lock);
		}
		ret = -EIO;
		goto out_unlock;
	}

	if (m->fence_q)
		(void)vgpu_fence_queue_reset(m->fence_q);
	if (!mdev_reset_ctrl_fsms_locked(m)) {
		int scrub_rc;
		mutex_unlock(&m->chan_lock);
		scrub_rc = mdev_release_and_scrub_slice(d, new_vm_id, new_gen, &new_slice, true, NULL);
		if (scrub_rc == 0) {
			mutex_lock(&d->mdev_lock);
			if (new_vm_id >= 1u && new_vm_id <= VGPU_MDEV_MAX_VMS)
				clear_bit(new_vm_id - 1u, &d->vm_id_bitmap);
			if (new_bar1_slot < d->bar1_max_slots)
				clear_bit(new_bar1_slot, &d->bar1_slot_bitmap);
			mutex_unlock(&d->mdev_lock);
		}
		ret = -EIO;
		goto out_unlock;
	}
	memset(m->fence_overlay_seq, 0, sizeof(m->fence_overlay_seq));
	memset(m->fence_unapplied_pt, 0, sizeof(m->fence_unapplied_pt));
	memset(m->bar1_pd0_cache, 0, sizeof(m->bar1_pd0_cache));
	memset(m->bar1_pt_hash, 0, sizeof(m->bar1_pt_hash));
	m->mmu_flush_pending = false;
	m->gb10b_carveout_seen = false;
	WRITE_ONCE(m->rescan_work_stop, false);

	down_write(&m->inst_wr_sem);
	WRITE_ONCE(m->vm_id, new_vm_id);
	m->handle_prefix = 0xc1a00000u + (new_vm_id << 16);
	m->generation = new_gen;
	m->slice = new_slice;
	m->evicted_vram_bytes = new_slice.size;
	WRITE_ONCE(m->session_gen, m->session_gen + 1ULL);
	WRITE_ONCE(m->slice_valid, true);
	spin_lock_irqsave(&m->bar_root_lock, flags);
	m->bar1_revoked = false;
	m->bar1_pd3e = 0;
	m->bar1_pd3e_from_base = false;
	m->bar2_pd3e = 0;
	m->bar_root_epoch++;
	atomic_inc(&m->bar_tlb_gen);
	spin_unlock_irqrestore(&m->bar_root_lock, flags);
	spin_lock_irqsave(&m->bar1_sync_lock, flags);
	(void)vgpu_bar1_sync_init(&m->bar1_sync);
	(void)vgpu_bar1_sync_mark_dirty(&m->bar1_sync);
	spin_unlock_irqrestore(&m->bar1_sync_lock, flags);
	spin_lock_irqsave(&m->bar0_lock, flags);
	WRITE_ONCE(m->slice_evicted, false);
	spin_unlock_irqrestore(&m->bar0_lock, flags);
	up_write(&m->inst_wr_sem);

	down_write(&m->bar1_mmap_sem);
	m->bar1_slot = new_bar1_slot;
	m->bar1_hw_off = new_bar1_hw_off;
	m->bar1_mmap_active = (new_bar1_slot < d->bar1_max_slots && new_bar1_hw_off != 0ULL);
	up_write(&m->bar1_mmap_sem);

	if (m->gsp_thread)
		mdev_active_reg_update(d, m, new_vm_id);
	mutex_unlock(&m->chan_lock);

	mdev_gsp_unpark(m);

	pr_info("vgpu_rs[vm%u]: resumed mdev with VRAM slice=[0x%llx..0x%llx) (%llu MiB, gen=%llu, bar1_slot=%u)\n",
		new_vm_id, new_slice.base, new_slice.base + new_slice.size,
		new_slice.size >> 20, new_gen, new_bar1_slot);

out_unlock:
	mutex_unlock(&m->evict_lock);
	return ret;
}

static ssize_t vram_state_show(struct device *dev,
			       struct device_attribute *attr, char *buf)
{
	struct vgpu_rs_mdev *m = dev_get_drvdata(dev);
	const char *st;

	if (!m)
		return -ENODEV;
	mutex_lock(&m->evict_lock);
	mutex_lock(&m->chan_lock);
	st = mdev_vram_state_str_locked(m);
	mutex_unlock(&m->chan_lock);
	mutex_unlock(&m->evict_lock);
	return sysfs_emit(buf, "%s\n", st);
}
static DEVICE_ATTR_RO(vram_state);

static ssize_t vram_slice_show(struct device *dev,
			       struct device_attribute *attr, char *buf)
{
	struct vgpu_rs_mdev *m = dev_get_drvdata(dev);
	struct vgpu_rs_dev *d = m ? m->parent : NULL;
	u64 base, size, gen;
	u32 vm_id, bar1_slot;
	const char *st;
	char slot_buf[16];

	if (!m || !d)
		return -ENODEV;
	mutex_lock(&m->evict_lock);
	mutex_lock(&m->chan_lock);
	base = m->slice_valid ? m->slice.base : 0ULL;
	size = m->slice_valid ? m->slice.size : m->evicted_vram_bytes;
	gen = m->generation;
	vm_id = m->vm_id;
	bar1_slot = m->bar1_slot;
	st = mdev_vram_state_str_locked(m);
	mutex_unlock(&m->chan_lock);
	mutex_unlock(&m->evict_lock);
	if (bar1_slot < d->bar1_max_slots)
		scnprintf(slot_buf, sizeof(slot_buf), "%u", bar1_slot);
	else
		strscpy(slot_buf, "trapped", sizeof(slot_buf));
	return sysfs_emit(buf, "base=0x%llx size=0x%llx gen=%llu vm_id=%u bar1_slot=%s state=%s\n",
			  base, size, gen, vm_id, slot_buf, st);
}
static DEVICE_ATTR_RO(vram_slice);

static ssize_t vram_evict_show(struct device *dev,
			       struct device_attribute *attr, char *buf)
{
	struct vgpu_rs_mdev *m = dev_get_drvdata(dev);
	int ev;

	if (!m)
		return -ENODEV;
	mutex_lock(&m->evict_lock);
	ev = m->slice_evicted ? 1 : 0;
	mutex_unlock(&m->evict_lock);
	return sysfs_emit(buf, "%d\n", ev);
}

static ssize_t vram_evict_store(struct device *dev,
				struct device_attribute *attr,
				const char *buf, size_t count)
{
	struct vgpu_rs_mdev *m = dev_get_drvdata(dev);
	bool val;
	int rc;

	if (!m)
		return -ENODEV;
	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	rc = kstrtobool(buf, &val);
	if (rc)
		return rc;
	rc = val ? mdev_evict_vram_slice(m) : mdev_resume_vram_slice(m, 0ULL);
	return rc ? rc : (ssize_t)count;
}
static DEVICE_ATTR_RW(vram_evict);

static ssize_t vram_resume_mb_store(struct device *dev,
				    struct device_attribute *attr,
				    const char *buf, size_t count)
{
	struct vgpu_rs_mdev *m = dev_get_drvdata(dev);
	u64 mb = 0ULL;
	int rc;

	if (!m)
		return -ENODEV;
	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	rc = kstrtou64(buf, 0, &mb);
	if (rc)
		return rc;
	if (!mdev_fb_mb_exact(mb) || mb > (U64_MAX >> 20))
		return -EINVAL;
	rc = mdev_resume_vram_slice(m, mb << 20);
	return rc ? rc : (ssize_t)count;
}
static DEVICE_ATTR_WO(vram_resume_mb);

static struct attribute *vgpu_mdev_attrs[] = {
	&dev_attr_vram_state.attr,
	&dev_attr_vram_slice.attr,
	&dev_attr_vram_evict.attr,
	&dev_attr_vram_resume_mb.attr,
	NULL,
};

static const struct attribute_group vgpu_mdev_attr_group = {
	.attrs = vgpu_mdev_attrs,
};

static const struct attribute_group *vgpu_mdev_groups[] = {
	&vgpu_mdev_attr_group,
	NULL,
};

static void vgpu_mdev_remove(struct mdev_device *mdev)
{
	struct vgpu_rs_mdev *m = dev_get_drvdata(&mdev->dev);
	struct vgpu_rs_dev *d;

	if (!m)
		return;
	d = m->parent;

	mutex_lock(&m->evict_lock);
	WRITE_ONCE(m->removing, true);
	mutex_unlock(&m->evict_lock);

	if (m->vfio_registered) {
		vfio_unregister_group_dev(&m->vdev);
		m->vfio_registered = false;
	}

	mutex_lock(&d->mdev_lock);
	if (m->in_mdev_list) {
		list_del(&m->list);
		m->in_mdev_list = false;
		if (d->mdev_total_count > 0u)
			d->mdev_total_count--;
	}
	mutex_unlock(&d->mdev_lock);
	/* Wait OUTSIDE d->mdev_lock on PF-owned d->drain_readers_wq for any
	 * PF-stop drain leader holding a snapshot reference on m before tearing
	 * down or freeing m (Astra R11/R12 #10). */
	wait_event(d->drain_readers_wq, atomic_read(&m->drain_readers) == 0);

	mutex_lock(&m->chan_lock);
	WRITE_ONCE(m->rescan_work_stop, true);
	mutex_unlock(&m->chan_lock);
	cancel_work_sync(&m->shadow_rescan_work);

	/* Resume cleanly from SysUnpinned (if already closed) or drive Active -> SysUnpinned
	 * if never opened, using the unified checked teardown helper (Astra Round-2 #4). */
	mdev_quiesce_and_unpin(m, false);
	mdev_clear_irqs(m);

	if (dev_is_zero_fb(d)) {
		/* 0FB unified-sysmem GPU: all guest RAM pins were already unpinned by
		 * mdev_quiesce_and_unpin() (SysUnpinned); no discrete VRAM slice to scrub. */
		mutex_lock(&m->chan_lock);
		if (m->rel_fsm) {
			bool quar = m->teardown_quarantined ||
				    (vgpu_release_is_quarantined(m->rel_fsm) != 0u);
			if (!quar &&
			    vgpu_release_step(m->rel_fsm, VGPU_REL_OP_CONFIRM_SCRUB, 1u) != VGPU_OK)
				m->teardown_quarantined = true;
			if (vgpu_release_is_quarantined(m->rel_fsm) != 0u)
				m->teardown_quarantined = true;
		}
		mutex_unlock(&m->chan_lock);
	} else if (m->slice_evicted && !m->slice_valid) {
		/* VRAM slice was already physically scrubbed and returned to FbHeap
		 * during eviction (#99); ReleaseMachine is already Scrubbed (reusable)
		 * unless quarantined. Skip duplicate release/scrub. */
	} else if (m->slice_valid && d->fbheap) {
		ktime_t t0 = 0;
		bool quar;
		int zrc;

		mutex_lock(&m->chan_lock);
		quar = m->teardown_quarantined ||
		       (m->rel_fsm && vgpu_release_is_quarantined(m->rel_fsm) != 0u);
		mutex_unlock(&m->chan_lock);

		zrc = mdev_release_and_scrub_slice(d, m->vm_id, m->generation,
						   &m->slice, !quar, &t0);
		if (!quar) {
			if (zrc == 0)
				pr_info("vgpu_rs[vm%u]: physically scrubbed %llu MiB VRAM slice in %lld ms\n",
					m->vm_id, m->slice.size >> 20,
					ktime_ms_delta(ktime_get(), t0));
			else
				pr_err("vgpu_rs[vm%u]: physical VRAM scrub FAILED rc=%d — slice quarantined!\n",
				       m->vm_id, zrc);
		}
		mutex_lock(&m->chan_lock);
		if (m->rel_fsm) {
			if (vgpu_release_step(m->rel_fsm, VGPU_REL_OP_CONFIRM_SCRUB,
					      (!quar && zrc == 0) ? 1u : 0u) != VGPU_OK)
				m->teardown_quarantined = true;
			if (vgpu_release_is_quarantined(m->rel_fsm) != 0u)
				m->teardown_quarantined = true;
		}
		mutex_unlock(&m->chan_lock);
		WRITE_ONCE(m->slice_valid, false);
	}

	/* Only release vm_id and bar1_slot AFTER ReleaseMachine reaches Reusable (Astra Finding #5). */
	mutex_lock(&m->chan_lock);
	{
		bool reusable = !m->teardown_quarantined &&
				(!m->rel_fsm || vgpu_release_is_reusable(m->rel_fsm) == 1u);
		mutex_unlock(&m->chan_lock);
		vgpu_fault_note_vm_reusable(m->vm_id, reusable);
		if (reusable) {
			mutex_lock(&d->mdev_lock);
			if (m->vm_id >= 1u && m->vm_id <= VGPU_MDEV_MAX_VMS)
				clear_bit(m->vm_id - 1u, &d->vm_id_bitmap);
			if (m->bar1_slot < d->bar1_max_slots)
				clear_bit(m->bar1_slot, &d->bar1_slot_bitmap);
			mutex_unlock(&d->mdev_lock);
		} else {
			pr_err("vgpu_rs[vm%u]: teardown quarantined — withholding vm_id and bar1_slot %u\n",
			       m->vm_id, m->bar1_slot);
		}
	}

	/* Quarantine handoff and VFIO external-pin discharge MUST already have
	 * completed inside vgpu_vfio_close() / vgpu_vfio_dma_unmap() while VFIO
	 * was still open and held THIS_MODULE (Astra R12 #10). */
	mutex_lock(&m->pt_lock);
	WARN_ON_ONCE(!list_empty(&m->pt_list));
	mutex_unlock(&m->pt_lock);
	mutex_lock(&m->pin_lock);
	WARN_ON_ONCE(!list_empty(&m->pin_list) ||
		     !list_empty(&m->run_list) ||
		     !list_empty(&m->alias_run_list) ||
		     !list_empty(&m->meta_pin_list) ||
		     !list_empty(&m->contig_list));
	mutex_unlock(&m->pin_lock);

	/* Defensively scrub any stale non-stall IRQ registration before freeing m (#101 H1). */
	mdev_active_reg_update(d, m, 0u);
	pr_info("vgpu_rs[vm%u]: removed mdev %s cleanly\n", m->vm_id, dev_name(&mdev->dev));
	vfio_put_device(&m->vdev);
}

static struct mdev_driver vgpu_rs_mdev_driver = {
	.device_api = VFIO_DEVICE_API_PCI_STRING,
	.max_instances = VGPU_MDEV_MAX_PARKED_MDEVS,
	.probe = vgpu_mdev_probe,
	.remove = vgpu_mdev_remove,
	.get_available = vgpu_mdev_get_available,
	.show_description = vgpu_mdev_show_description,
	.driver = {
		.name = "vgpu_rs_mdev",
		.owner = THIS_MODULE,
		.dev_groups = vgpu_mdev_groups,
#ifdef VGPU_HAVE_DRIVER_SUPPORT_OVERRIDE
		.support_driver_override = true,
#endif
	},
};

#ifdef VGPU_FAULT_TEST
static int mdev_test_reclaim_suppressed_quarantine(void *ctx)
{
	struct vgpu_rs_dev *d = ctx;
	LIST_HEAD(pins);
	LIST_HEAD(runs);
	LIST_HEAD(pts);
	LIST_HEAD(contigs);
	struct vgpu_pin_entry *pe, *pe_tmp;
	struct vgpu_run_entry *re, *re_tmp;
	struct vgpu_pt_node *pt, *pt_tmp;
	struct vgpu_contig_entry *ce, *ce_tmp;
	struct pci_dev *qpdev = NULL;
	bool put_mod = false;
	unsigned long flags;

	if (!d || READ_ONCE(d->pf_stop_state) != VGPU_PF_STOP_CONFIRMED)
		return -EBUSY;

	spin_lock_irqsave(&d->dma_quarantine_lock, flags);
	list_splice_init(&d->dma_quarantined_pins, &pins);
	list_splice_init(&d->dma_quarantined_runs, &runs);
	list_splice_init(&d->dma_quarantined_pts, &pts);
	list_splice_init(&d->dma_quarantined_contigs, &contigs);
	qpdev = d->dma_quarantine_pdev;
	d->dma_quarantine_pdev = NULL;
	put_mod = d->dma_quarantine_mod_pinned;
	d->dma_quarantine_mod_pinned = false;
	spin_unlock_irqrestore(&d->dma_quarantine_lock, flags);

	vgpu_ce_shadow_test_reclaim_quarantined(&d->shadow_quarantine, d->pdev);

	list_for_each_entry_safe(pt, pt_tmp, &pts, lnode) {
		list_del(&pt->lnode);
		mdev_pt_free_shadow_root(d, pt);
		if (pt->cpu)
			dma_free_coherent(&d->pdev->dev, 4096, pt->cpu, pt->dma);
		kfree(pt->gcopy);
		kfree(pt);
	}
	list_for_each_entry_safe(pe, pe_tmp, &pins, lnode) {
		list_del(&pe->lnode);
		dma_unmap_page(&d->pdev->dev, pe->dma, PAGE_SIZE, DMA_BIDIRECTIONAL);
		mdev_release_drv_dma_pin(pe->page);
		kfree(pe);
	}
	list_for_each_entry_safe(re, re_tmp, &runs, lnode) {
		list_del(&re->lnode);
		dma_unmap_sgtable(&d->pdev->dev, &re->sgt, DMA_BIDIRECTIONAL, 0);
		sg_free_table(&re->sgt);
		if (re->pages && re->npages > 0u)
			mdev_release_drv_dma_pins(re->pages, re->npages);
		kvfree(re->pages);
		kfree(re);
	}
	list_for_each_entry_safe(ce, ce_tmp, &contigs, lnode) {
		list_del(&ce->lnode);
		if (ce->cpu)
			dma_free_coherent(&d->pdev->dev, ce->size, ce->cpu, ce->dma);
		kfree(ce);
	}
	if (qpdev)
		pci_dev_put(qpdev);
	if (put_mod)
		module_put(THIS_MODULE);
	pr_info("vgpu_rs_fault_test: reclaimed confirmed-stopped suppressed quarantine for clean test unload\n");
	return 0;
}
#endif

int vgpu_rs_mdev_driver_init(void)
{
	int rc;

	if (g_mdev_driver_registered)
		return 0;
	rc = mdev_register_driver(&vgpu_rs_mdev_driver);
	if (rc) {
		pr_err("vgpu_rs: mdev_register_driver FAILED rc=%d\n", rc);
		return rc;
	}
	g_mdev_driver_registered = true;
	return 0;
}

void vgpu_rs_mdev_driver_exit(void)
{
	if (!g_mdev_driver_registered)
		return;
	mdev_unregister_driver(&vgpu_rs_mdev_driver);
	g_mdev_driver_registered = false;
}

int vgpu_rs_mdev_init(struct vgpu_rs_dev *d)
{
	int rc;
	int i;

	/* Fail closed unless a PF with a validated profile is active and driver is registered. */
	if (!d || !d->chip_detected ||
	    (d->chip.profile_id != VGPU_PROFILE_TU102_RTX2080TI &&
	     d->chip.profile_id != VGPU_PROFILE_GA102_RTX3090 &&
	     d->chip.profile_id != VGPU_PROFILE_AD102_RTX4090 &&
	     d->chip.profile_id != VGPU_PROFILE_GB202_RTX5090 &&
	     d->chip.profile_id != VGPU_PROFILE_GB10_DGX_SPARK))
		return -EOPNOTSUPP;
	if (!g_mdev_driver_registered)
		return -ENODEV;
	if (d->mdev_parent_registered)
		return -EBUSY;

	BUILD_BUG_ON(VGPU_MDEV_MAX_VMS > BITS_PER_LONG);
	memset(d->mdev_types, 0, sizeof(d->mdev_types));
	for (i = 0; i < (int)VGPU_MDEV_TYPE_COUNT; i++) {
		d->mdev_types[i].mtype.sysfs_name = g_mdev_sysfs_names[i];
		d->mdev_types[i].parent = d;
		d->mdev_type_ptrs[i] = &d->mdev_types[i].mtype;
	}
	if (d->chip.profile_id == VGPU_PROFILE_GB10_DGX_SPARK) {
		for (i = 0; i < (int)VGPU_MDEV_TYPE_COUNT; i++) {
			d->mdev_types[i].mtype.pretty_name =
				"DGX Spark GB10 Unified vGPU 0FB (Verus-verified)";
			d->mdev_types[i].vram_bytes = 0ULL;
			d->mdev_types[i].max_instances = VGPU_MDEV_MAX_VMS;
		}
	} else {
		static const u64 slice_sizes[VGPU_MDEV_TYPE_COUNT] = {
			512ULL << 20, 1ULL << 30, 2ULL << 30, 4ULL << 30, 8ULL << 30
		};
		static const char *const names_rtx5090[VGPU_MDEV_TYPE_COUNT] = {
			"RTX 5090 512MiB VRAM Slice (Verus-verified)",
			"RTX 5090 1GiB VRAM Slice (Verus-verified)",
			"RTX 5090 2GiB VRAM Slice (Verus-verified)",
			"RTX 5090 4GiB VRAM Slice (Verus-verified)",
			"RTX 5090 8GiB VRAM Slice (Verus-verified)",
		};
		static const char *const names_gb20x[VGPU_MDEV_TYPE_COUNT] = {
			"NVIDIA GB20x 512MiB VRAM Slice (Verus-verified)",
			"NVIDIA GB20x 1GiB VRAM Slice (Verus-verified)",
			"NVIDIA GB20x 2GiB VRAM Slice (Verus-verified)",
			"NVIDIA GB20x 4GiB VRAM Slice (Verus-verified)",
			"NVIDIA GB20x 8GiB VRAM Slice (Verus-verified)",
		};
		static const char *const names_rtx3090[VGPU_MDEV_TYPE_COUNT] = {
			"RTX 3090 512MiB VRAM Slice (Verus-verified)",
			"RTX 3090 1GiB VRAM Slice (Verus-verified)",
			"RTX 3090 2GiB VRAM Slice (Verus-verified)",
			"RTX 3090 4GiB VRAM Slice (Verus-verified)",
			"RTX 3090 8GiB VRAM Slice (Verus-verified)",
		};
		static const char *const names_ga10x[VGPU_MDEV_TYPE_COUNT] = {
			"NVIDIA GA10x 512MiB VRAM Slice (Verus-verified)",
			"NVIDIA GA10x 1GiB VRAM Slice (Verus-verified)",
			"NVIDIA GA10x 2GiB VRAM Slice (Verus-verified)",
			"NVIDIA GA10x 4GiB VRAM Slice (Verus-verified)",
			"NVIDIA GA10x 8GiB VRAM Slice (Verus-verified)",
		};
		static const char *const names_rtx4090[VGPU_MDEV_TYPE_COUNT] = {
			"RTX 4090 512MiB VRAM Slice (Verus-verified)",
			"RTX 4090 1GiB VRAM Slice (Verus-verified)",
			"RTX 4090 2GiB VRAM Slice (Verus-verified)",
			"RTX 4090 4GiB VRAM Slice (Verus-verified)",
			"RTX 4090 8GiB VRAM Slice (Verus-verified)",
		};
		static const char *const names_ad10x[VGPU_MDEV_TYPE_COUNT] = {
			"NVIDIA AD10x 512MiB VRAM Slice (Verus-verified)",
			"NVIDIA AD10x 1GiB VRAM Slice (Verus-verified)",
			"NVIDIA AD10x 2GiB VRAM Slice (Verus-verified)",
			"NVIDIA AD10x 4GiB VRAM Slice (Verus-verified)",
			"NVIDIA AD10x 8GiB VRAM Slice (Verus-verified)",
		};
		static const char *const names_rtx2080ti[VGPU_MDEV_TYPE_COUNT] = {
			"RTX 2080 Ti 512MiB VRAM Slice (Verus-verified)",
			"RTX 2080 Ti 1GiB VRAM Slice (Verus-verified)",
			"RTX 2080 Ti 2GiB VRAM Slice (Verus-verified)",
			"RTX 2080 Ti 4GiB VRAM Slice (Verus-verified)",
			"RTX 2080 Ti 8GiB VRAM Slice (Verus-verified)",
		};
		static const char *const names_tu10x[VGPU_MDEV_TYPE_COUNT] = {
			"NVIDIA TU10x 512MiB VRAM Slice (Verus-verified)",
			"NVIDIA TU10x 1GiB VRAM Slice (Verus-verified)",
			"NVIDIA TU10x 2GiB VRAM Slice (Verus-verified)",
			"NVIDIA TU10x 4GiB VRAM Slice (Verus-verified)",
			"NVIDIA TU10x 8GiB VRAM Slice (Verus-verified)",
		};
		static const char *const names_tu11x[VGPU_MDEV_TYPE_COUNT] = {
			"NVIDIA TU11x 512MiB VRAM Slice (Verus-verified)",
			"NVIDIA TU11x 1GiB VRAM Slice (Verus-verified)",
			"NVIDIA TU11x 2GiB VRAM Slice (Verus-verified)",
			"NVIDIA TU11x 4GiB VRAM Slice (Verus-verified)",
			"NVIDIA TU11x 8GiB VRAM Slice (Verus-verified)",
		};
		const char *const *names;
		u64 hv_reserved = vgpu_hv_optin_reserved_bytes(d);
		u64 usable = (d->usable_size > hv_reserved) ? (d->usable_size - hv_reserved) : 0ULL;
		u32 max_slots = hv_reserved ? (VGPU_FBHEAP_MAX_SLICES - 1u) : VGPU_FBHEAP_MAX_SLICES;

		if (d->chip.profile_id == VGPU_PROFILE_GB202_RTX5090)
			names = (d->chip.guest_pci_device == 0x2b85u) ? names_rtx5090 : names_gb20x;
		else if (d->chip.profile_id == VGPU_PROFILE_AD102_RTX4090)
			names = (d->chip.guest_pci_device == 0x2684u) ? names_rtx4090 : names_ad10x;
		else if (d->chip.profile_id == VGPU_PROFILE_TU102_RTX2080TI)
			names = (d->chip.guest_pci_device == 0x1e04u) ? names_rtx2080ti
				: (d->chip.chip_id == 0x167u || d->chip.chip_id == 0x168u)
					? names_tu11x : names_tu10x;
		else
			names = (d->chip.guest_pci_device == 0x2204u) ? names_rtx3090 : names_ga10x;

		for (i = 0; i < (int)VGPU_MDEV_TYPE_COUNT; i++) {
			u64 cnt = usable / slice_sizes[i];

			d->mdev_types[i].mtype.pretty_name = names[i];
			d->mdev_types[i].vram_bytes = slice_sizes[i];
			d->mdev_types[i].max_instances =
				(u32)min_t(u64, max_slots, cnt);
		}
	}
	mutex_lock(&d->singleton_lock);
	memset(&d->sgl_0afe, 0, sizeof(d->sgl_0afe));
	memset(&d->sgl_0a9f, 0, sizeof(d->sgl_0a9f));
	mutex_unlock(&d->singleton_lock);
	mutex_lock(&d->golden_lock);
	d->golden_ctx_done = false;
	d->golden_quarantined = false;
	d->golden_owner_vm_id = 0;
	d->golden_owner_gen = 0ULL;
	memset(d->golden_bufs, 0, sizeof(d->golden_bufs));
	memset(d->golden_retired, 0, sizeof(d->golden_retired));
	d->golden_retired_cnt = 0;
	mutex_unlock(&d->golden_lock);
	INIT_LIST_HEAD(&d->mdev_list);
	mutex_init(&d->mdev_lock);

	/* Initialize & self-test physical BAR1 BEFORE exposing mdev creation in sysfs (Astra H4). */
	if (!dev_is_zero_fb(d))
		vgpu_hw_bar1_init(d);

	rc = mdev_register_parent(&d->mdev_parent, &d->pdev->dev,
				  &vgpu_rs_mdev_driver,
				  d->mdev_type_ptrs, ARRAY_SIZE(d->mdev_type_ptrs));
	if (rc) {
		pr_err("vgpu_rs: mdev_register_parent FAILED on %s rc=%d\n",
		       pci_name(d->pdev), rc);
		vgpu_hw_bar1_fini(d);
		return rc;
	}
	d->mdev_parent_registered = true;
#ifdef VGPU_FAULT_TEST
	vgpu_fault_test_set_reclaim_cb(mdev_test_reclaim_suppressed_quarantine, d);
#endif
	pr_info("vgpu_rs: M6 VFIO-mdev parent registered on %s (chip=%s types: 512m x%u, 1g x%u, 2g x%u, 4g x%u, 8g x%u; max %u active / %u parked VMs)\n",
		pci_name(d->pdev), vgpu_chip_die_name(d->chip.chip_id),
		d->mdev_types[0].max_instances, d->mdev_types[1].max_instances,
		d->mdev_types[2].max_instances, d->mdev_types[3].max_instances,
		d->mdev_types[4].max_instances,
		VGPU_MDEV_MAX_VMS, VGPU_MDEV_MAX_PARKED_MDEVS);
	return 0;
}

void vgpu_rs_mdev_exit(struct vgpu_rs_dev *d)
{
	if (!d)
		return;
	vgpu_fault_test_set_reclaim_cb(NULL, NULL);
	/* Unregister this PF's mdev parent FIRST so all mdev users on this PF drain.
	 * Module-wide vgpu_rs_mdev_driver is unregistered once in vgpu_rs_exit() after
	 * all PFs are torn down. Golden DMA disposal is deferred to
	 * vgpu_rs_mdev_release_golden() AFTER run_teardown_if_needed() confirms
	 * WPR2_HI==0 & GSP halt (Astra R4 #11). */
	if (d->mdev_parent_registered) {
		mdev_unregister_parent(&d->mdev_parent);
		d->mdev_parent_registered = false;
	}
	vgpu_hw_bar1_fini(d);
}

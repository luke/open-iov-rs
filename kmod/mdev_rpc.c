// SPDX-License-Identifier: MIT
/*
 * mdev_rpc.c - Guest queue parser, GSP proxy kthread, RPC forwarding callbacks, and golden context capture.
 */

#include "vgpu_rs_mdev_internal.h"

static void mdev_golden_reset_unlocked(struct vgpu_rs_dev *d, bool force_hw_stopped);
static u32 mdev_remap_handle_in(struct vgpu_rs_mdev *m, u32 gh);
static u32 mdev_remap_root_client_in(struct vgpu_rs_mdev *m, u32 gh);
_Static_assert(sizeof(struct vgpu_rpc_med_ops) == 41 * sizeof(void *),
	       "vgpu_rpc_med_ops ABI size mismatch");

/* -------------------------------------------------------------------------
 * Guest RAM queue buffer helpers (via vfio_dma_rw + non-contiguous PTEs)
 * ------------------------------------------------------------------------- */

static int guest_q_rw(struct vgpu_rs_mdev *m, u64 q_off, void *buf,
		      size_t len, bool write)
{
	u8 *p = buf;
	size_t done = 0;

	if (!m->q_ptes || !m->q_pte_count || atomic_read(&m->open_count) <= 0)
		return -ENODEV;

	while (done < len) {
		u64 cur = q_off + done;
		u32 pte_idx = (u32)(cur >> 12);
		u32 pg_off = (u32)(cur & 0xfffu);
		size_t chunk = min_t(size_t, len - done, 0x1000u - pg_off);
		u64 gpa;
		int rc;

		if (pte_idx >= m->q_pte_count)
			return -ERANGE;
		gpa = (m->q_ptes[pte_idx] & ~0xfffULL) + pg_off;
		rc = vfio_dma_rw(&m->vdev, gpa, p + done, chunk, write);
		if (rc)
			return rc;
		done += chunk;
	}
	return 0;
}

static int guest_post_status_record(struct vgpu_rs_mdev *m, u32 function,
				    u32 rpc_result, u32 rpc_seq,
				    const void *payload, size_t payload_len)
{
	size_t total_len = 0;
	u32 elem_count, i;
	int rc;

	if (!READ_ONCE(m->queue_linked) || !m->rpc_frame_buf)
		return -ENODEV;

	/* Keep status delivery independent of BAR1 programming on error/quarantine paths;
	 * on normal success replies, put optional BAR1 sync behind hardware admission (Astra R8 #4, R11 #10). */
	if (rpc_result == 0u && mdev_bar1_needs_sync(m) &&
	    READ_ONCE(m->bar2_pd3e) && !READ_ONCE(m->bar1_revoked)) {
		bool admitted;

		mutex_lock(&m->chan_lock);
		admitted = mdev_hw_admitted_locked(m);
		if (admitted)
			m->active_doorbells++;
		mutex_unlock(&m->chan_lock);
		if (admitted) {
			(void)mdev_sync_bar1_hw(m);
			mutex_lock(&m->chan_lock);
			if (m->active_doorbells > 0u)
				m->active_doorbells--;
			if (m->active_doorbells == 0u)
				wake_up_all(&m->doorbell_wq);
			mutex_unlock(&m->chan_lock);
		}
	}

	rc = vgpu_rpc_encode_reply(m->q_stat_seq, function, rpc_result, rpc_seq,
				   payload, payload_len,
				   m->rpc_frame_buf, VGPU_RX_BUF_SIZE,
				   &total_len);
	if (rc != VGPU_OK) {
		pr_err("vgpu_rs[vm%u]: encode reply fn=%u len=%zu failed rc=%d\n",
		       m->vm_id, function, payload_len, rc);
		return rc;
	}
	elem_count = (u32)(total_len / GSPRM_ELEM_SIZE);
	if (!elem_count || elem_count >= m->q_stat_mc)
		return -EMSGSIZE;

	/* Verify consumer space in status ring before writing (SWAP_RX: guest status rp is at q_cmd_off + 0x20, Astra #18).
	 * Backpressure up to ~2 s while queue is linked so status replies are not dropped under burst load. */
	{
		u32 tries;
		bool has_space = false;

		for (tries = 0; tries < 2000u && !kthread_should_stop() &&
				READ_ONCE(m->queue_linked) &&
				READ_ONCE(m->reset_req_gen) <= READ_ONCE(m->reset_done_gen);
		     tries++) {
			__le32 srp_le = 0;
			u32 srp, used, free_slots;

			if (guest_q_rw(m, m->q_cmd_off + 0x20u, &srp_le, 4, false))
				return -EIO;
			srp = le32_to_cpu(srp_le);
			if (srp >= m->q_stat_mc)
				return -EINVAL;
			used = (m->q_stat_wp >= srp) ? (m->q_stat_wp - srp)
						     : (m->q_stat_mc - srp + m->q_stat_wp);
			free_slots = (m->q_stat_mc - 1u) - used;
			if (free_slots >= elem_count) {
				has_space = true;
				break;
			}
			usleep_range(500, 1000);
		}
		if (!has_space) {
			pr_warn_ratelimited("vgpu_rs[vm%u]: status queue full (need=%u mc=%u)\n",
					    m->vm_id, elem_count, m->q_stat_mc);
			return -ENOSPC;
		}
	}

	for (i = 0; i < elem_count; i++) {
		u32 slot = (m->q_stat_wp + i) % m->q_stat_mc;
		u64 off = m->q_stat_off + m->q_entry_off +
			  (u64)slot * GSPRM_ELEM_SIZE;
		rc = guest_q_rw(m, off, m->rpc_frame_buf + (size_t)i * GSPRM_ELEM_SIZE,
				GSPRM_ELEM_SIZE, true);
		if (rc)
			return rc;
	}

	/* Publish writePtr into status queue TX header (+0x10) BEFORE advancing local
	 * q_stat_wp / q_stat_seq so a failed publish never desynchronizes the ring. */
	{
		u32 next_wp = (m->q_stat_wp + elem_count) % m->q_stat_mc;
		__le32 wp_le = cpu_to_le32(next_wp);

		rc = guest_q_rw(m, m->q_stat_off + 0x10u, &wp_le, 4, true);
		if (rc)
			return rc;
		m->q_stat_wp = next_wp;
		m->q_stat_seq++;
	}

	/* Raise GSP event IRQ (vector 155) + signal MSI-X */
	{
		unsigned long flags;
		spin_lock_irqsave(&m->bar0_lock, flags);
		vgpu_guest_bar0_raise_gsp_irq(m->bar0_model);
		spin_unlock_irqrestore(&m->bar0_lock, flags);
	}
	mdev_inject_irq(m, 0);
	return 0;
}

bool guest_free_all_root_clients(struct vgpu_rs_mdev *m)
{
	struct vgpu_rs_dev *d = m->parent;
	u32 *snap;
	bool all_ok = true;
	bool freed_any_root = false;
	bool had_untracked = false;
	bool root_ambig = false;
	u32 i;

	snap = kcalloc(ARRAY_SIZE(m->root_clients), sizeof(u32), GFP_KERNEL);
	if (!snap)
		return false;

	/* Snapshot root_clients and unresolved-ownership flags under chan_lock -> pin_lock
	 * so an empty root list NEVER masquerades as confirmed cleanup when an ambiguous
	 * root/object allocation may still exist in firmware (PR #4 M2). */
	mutex_lock(&m->chan_lock);
	memcpy(snap, m->root_clients, sizeof(m->root_clients));
	mutex_lock(&m->pin_lock);
	root_ambig = m->root_alloc_ambiguous;
	{
		struct vgpu_rpc_untracked ut;
		had_untracked = (m->rpc_adm && vgpu_rpc_adm_get_untracked(m->rpc_adm, &ut) == 1u);
	}
	mutex_unlock(&m->pin_lock);
	mutex_unlock(&m->chan_lock);

	for (i = 0; i < ARRAY_SIZE(m->root_clients); i++) {
		u32 hc = snap[i];
		if (hc) {
			int rc = vgpu_rs_host_free_object(d, hc, hc, hc);
			pr_info("vgpu_rs[vm%u]: freed guest root client 0x%08x rc=%d\n",
				m->vm_id, hc, rc);
			if (rc != 0) {
				all_ok = false;
				mutex_lock(&m->chan_lock);
				m->teardown_quarantined = true;
				mutex_unlock(&m->chan_lock);
				if (rc == -ETIMEDOUT)
					break;
				continue;
			}
			freed_any_root = true;
			mutex_lock(&m->chan_lock);
			if (m->root_clients[i] == hc)
				m->root_clients[i] = 0;
			/* Confirmed host Root FREE of `hc` destroys every child channel under
			 * `hc` on firmware: promote ONLY unresolved shadows owned by `hc`! */
			{
				struct vgpu_ce_shadow_chan *usc, *usc_tmp;
				list_for_each_entry_safe(usc, usc_tmp, &m->shadow_unresolved_free, lnode) {
					if (usc->owner_vm_gen == m->generation &&
					    usc->owner_host_root == hc) {
						usc->fw_unresolved = false;
						list_move_tail(&usc->lnode, &m->shadow_confirmed_free);
					}
				}
				mdev_note_unresolved_shadow_stats_locked(m);
			}
			mutex_unlock(&m->chan_lock);
		}
	}
	kfree(snap);
	{
		bool still_unresolved = false;
		mutex_lock(&m->chan_lock);
		still_unresolved = !list_empty(&m->shadow_unresolved_free);
		mutex_unlock(&m->chan_lock);
		if (root_ambig || still_unresolved || (had_untracked && !freed_any_root))
			all_ok = false;
	}
	if (all_ok && vgpu_fault_consume(m->vm_id, m->generation, VGPU_FAULT_ROOT_FREE_FAIL)) {
		/* Real roots were already freed on firmware; withhold confirmation to
		 * exercise VM-local isolation -> PF-stop escalation cleanly. */
		all_ok = false;
	}
	if (all_ok) {
		mutex_lock(&m->chan_lock);
		m->root_client_count = 0;
		mutex_unlock(&m->chan_lock);
		/* Confirmed ordinary root teardown released every firmware object of this VM,
		 * so clear any stale ambiguous ALLOC recovery record for session restart (Astra R10). */
		mutex_lock(&m->pin_lock);
		if (m->rpc_adm) {
			(void)vgpu_rpc_adm_clear_untracked(m->rpc_adm);
			mdev_rpc_adm_sync_mask_locked(m);
		}
		mutex_unlock(&m->pin_lock);
	}

	mutex_lock(&m->map_lock);
	if (m->hmap)
		vgpu_handlemap_purge_owner(m->hmap, m->vm_id, m->generation);
	if (m->tmap)
		vgpu_tokenmap_purge_owner(m->tmap, m->vm_id, m->generation);
	mutex_unlock(&m->map_lock);

	/* Ordinary guest root cleanup NEVER forces release of firmware-visible
	 * PF golden capture DMA (`force_hw_stopped=false` retains any `fw_visible`
	 * slot until `vgpu_rs_mdev_release_golden` confirms PF stop, Astra R5 #11). */
	mutex_lock(&d->golden_lock);
	if (!d->golden_ctx_done && m->vm_id != 0u &&
	    d->golden_owner_vm_id == m->vm_id && d->golden_owner_gen == m->generation) {
		if (all_ok && !d->golden_quarantined) {
			mdev_golden_reset_unlocked(d, false);
		} else {
			u32 gk;
			for (gk = 0; gk < 3u; gk++) {
				if (d->golden_bufs[gk].pf_cpu || d->golden_bufs[gk].pf_vram_pa)
					d->golden_bufs[gk].fw_visible = true;
			}
			d->golden_quarantined = true;
			pr_warn("vgpu_rs[vm%u]: root cleanup failed or golden quarantined — retaining PF buffers until confirmed FW stop\n",
				m->vm_id);
		}
	}
	mutex_unlock(&d->golden_lock);
	return all_ok;
}

/* Helper: release PF-owned golden capture buffers under d->golden_lock.
 * When `force_hw_stopped` is false, any buffer previously made visible to GSP
 * firmware (`fw_visible == true`) is NEVER freed (Astra R4 #11); if retired,
 * stash into bounded d->golden_retired[] so confirmed PF stop frees it cleanly. */
static void mdev_golden_reset_unlocked(struct vgpu_rs_dev *d, bool force_hw_stopped)
{
	u32 gk;
	bool any_retained = false;

	if (!d)
		return;
	for (gk = 0; gk < 3u; gk++) {
		kvfree(d->golden_bufs[gk].data);
		d->golden_bufs[gk].data = NULL;
		d->golden_bufs[gk].snap_len = 0;
		d->golden_bufs[gk].nz_dw = 0;

		if (!force_hw_stopped && d->golden_bufs[gk].fw_visible &&
		    (d->golden_bufs[gk].pf_cpu || d->golden_bufs[gk].pf_vram_pa)) {
			d->golden_quarantined = true;
			if (d->golden_retired_cnt < VGPU_GOLDEN_RETIRED_MAX) {
				d->golden_retired[d->golden_retired_cnt++] = d->golden_bufs[gk];
				memset(&d->golden_bufs[gk], 0, sizeof(d->golden_bufs[gk]));
			}
			any_retained = true;
			continue;
		}
		if (d->golden_bufs[gk].pf_cpu && d->pdev)
			dma_free_coherent(&d->pdev->dev, d->golden_bufs[gk].pf_sz,
					  d->golden_bufs[gk].pf_cpu,
					  d->golden_bufs[gk].pf_dma);
		if (d->golden_bufs[gk].pf_vram_pa && d->golden_bufs[gk].pf_sz)
			(void)vgpu_rs_phys_vram_zero(d, d->golden_bufs[gk].pf_vram_pa,
						     d->golden_bufs[gk].pf_sz);
		memset(&d->golden_bufs[gk], 0, sizeof(d->golden_bufs[gk]));
	}
	if (force_hw_stopped) {
		for (gk = 0; gk < d->golden_retired_cnt && gk < VGPU_GOLDEN_RETIRED_MAX; gk++) {
			kvfree(d->golden_retired[gk].data);
			if (d->golden_retired[gk].pf_cpu && d->pdev)
				dma_free_coherent(&d->pdev->dev, d->golden_retired[gk].pf_sz,
						  d->golden_retired[gk].pf_cpu,
						  d->golden_retired[gk].pf_dma);
			if (d->golden_retired[gk].pf_vram_pa && d->golden_retired[gk].pf_sz)
				(void)vgpu_rs_phys_vram_zero(d, d->golden_retired[gk].pf_vram_pa,
							     d->golden_retired[gk].pf_sz);
			memset(&d->golden_retired[gk], 0, sizeof(d->golden_retired[gk]));
		}
		d->golden_retired_cnt = 0u;
	}
	if (!any_retained) {
		d->golden_owner_vm_id = 0u;
		d->golden_owner_gen = 0ULL;
	}
}

static bool mdev_rpc_dispatch_allowed(struct vgpu_rs_mdev *m)
{
	bool ok;

	if (READ_ONCE(m->parent->pf_fatal_reset))
		return false;
	mutex_lock(&m->chan_lock);
	ok = !m->teardown_quarantined &&
	     (!m->rel_fsm || vgpu_release_state(m->rel_fsm) == VGPU_REL_STATE_ACTIVE);
	mutex_unlock(&m->chan_lock);
	return ok;
}

static bool guest_has_root_slot(struct vgpu_rs_mdev *m)
{
	bool has = false;
	u32 i;

	mutex_lock(&m->chan_lock);
	for (i = 0; i < ARRAY_SIZE(m->root_clients); i++) {
		if (m->root_clients[i] == 0) {
			has = true;
			break;
		}
	}
	mutex_unlock(&m->chan_lock);
	return has;
}

static bool guest_track_root_client(struct vgpu_rs_mdev *m, u32 host_client)
{
	u32 i;
	s32 empty_slot = -1;
	bool ok = false;

	/* Serialize root publication under chan_lock and reject if quarantined or
	 * admission-closed so teardown/escalation never misses a concurrent root (Astra R9 #10). */
	mutex_lock(&m->chan_lock);
	if (m->teardown_quarantined || READ_ONCE(m->parent->pf_fatal_reset) ||
	    (m->rel_fsm && vgpu_release_state(m->rel_fsm) != VGPU_REL_STATE_ACTIVE)) {
		mutex_unlock(&m->chan_lock);
		return false;
	}
	for (i = 0; i < ARRAY_SIZE(m->root_clients); i++) {
		if (m->root_clients[i] == host_client) {
			ok = true;
			break;
		}
		if (m->root_clients[i] == 0 && empty_slot < 0)
			empty_slot = (s32)i;
	}
	if (!ok && empty_slot >= 0) {
		m->root_clients[empty_slot] = host_client;
		if ((u32)(empty_slot + 1) > m->root_client_count)
			m->root_client_count = (u32)(empty_slot + 1);
		ok = true;
	}
	mutex_unlock(&m->chan_lock);
	return ok;
}

/* -------------------------------------------------------------------------
 * Guest queue chain parser (LibOS -> RMARGS -> MESSAGE_QUEUE_INIT_ARGUMENTS)
 * ------------------------------------------------------------------------- */

static unsigned int vgpu_rpc_warm_poll_us = 250u;
module_param_named(rpc_warm_poll_us, vgpu_rpc_warm_poll_us, uint, 0644);
MODULE_PARM_DESC(rpc_warm_poll_us, "Warm active-poll window in microseconds after RPC/doorbell/IRQ activity (default 250; 0 disables, max 5000)");

static int guest_parse_and_link_queues(struct vgpu_rs_mdev *m, u64 rmargs_gpa, bool is_gb202_cot)
{
	struct gsprm_libos_region *regions;
	struct gsprm_mq_init_args mq;
	struct gsprm_tx_hdr tx;
	u64 gsp_args_gpa = 0;
	u32 i, zero = 0;
	int rc;

	if (!rmargs_gpa || atomic_read(&m->open_count) <= 0)
		return -EINVAL;

	if (is_gb202_cot) {
		u8 fmc_boot_params[80];
		u64 libos_gpa = 0;
		rc = vfio_dma_rw(&m->vdev, rmargs_gpa, fmc_boot_params,
				 sizeof(fmc_boot_params), false);
		if (rc) {
			pr_err("vgpu_rs[vm%u]: GB202 GSP_FMC_BOOT_PARAMS read failed gpa=0x%llx rc=%d\n",
			       m->vm_id, rmargs_gpa, rc);
			return rc;
		}
		/* gspRmParams.bootArgsOffset sits at +0x30 in GSP_FMC_BOOT_PARAMS (gspifpub.h). */
		libos_gpa = get_unaligned_le64(fmc_boot_params + 0x30u);
		if (!libos_gpa) {
			pr_err("vgpu_rs[vm%u]: GB202 GSP_FMC_BOOT_PARAMS has null bootArgsOffset at gpa=0x%llx\n",
			       m->vm_id, rmargs_gpa);
			return -EINVAL;
		}
		pr_info("vgpu_rs[vm%u]: GB202 COT boot_params=0x%llx -> libos_args=0x%llx\n",
			m->vm_id, rmargs_gpa, libos_gpa);
		rmargs_gpa = libos_gpa;
	}

	regions = kcalloc(GSPRM_MAX_LIBOS_REGIONS, sizeof(*regions), GFP_KERNEL);
	if (!regions)
		return -ENOMEM;

	rc = vfio_dma_rw(&m->vdev, rmargs_gpa, regions,
			 GSPRM_MAX_LIBOS_REGIONS * sizeof(*regions), false);
	if (rc) {
		pr_err("vgpu_rs[vm%u]: libos regions read failed gpa=0x%llx rc=%d\n",
		       m->vm_id, rmargs_gpa, rc);
		kfree(regions);
		return rc;
	}

	for (i = 0; i < GSPRM_MAX_LIBOS_REGIONS; i++) {
		if (regions[i].id8 == 0)
			break;
		if (regions[i].id8 == GSPRM_LIBOS_ID_RMARGS) {
			gsp_args_gpa = regions[i].pa;
			break;
		}
	}
	kfree(regions);

	if (!gsp_args_gpa) {
		pr_err("vgpu_rs[vm%u]: RMARGS region not found at 0x%llx\n",
		       m->vm_id, rmargs_gpa);
		return -ENOENT;
	}

	rc = vfio_dma_rw(&m->vdev, gsp_args_gpa, &mq, sizeof(mq), false);
	if (rc)
		return rc;

	if (!mq.shared_mem_pa || !mq.pte_count || mq.pte_count > 1024u) {
		pr_err("vgpu_rs[vm%u]: invalid MQ args pa=0x%llx ptes=%u\n",
		       m->vm_id, mq.shared_mem_pa, mq.pte_count);
		return -EINVAL;
	}

	kfree(m->q_ptes);
	m->q_ptes = kmalloc_array(mq.pte_count, sizeof(u64), GFP_KERNEL);
	if (!m->q_ptes)
		return -ENOMEM;

	rc = vfio_dma_rw(&m->vdev, mq.shared_mem_pa, m->q_ptes,
			 mq.pte_count * sizeof(u64), false);
	if (rc) {
		kfree(m->q_ptes);
		m->q_ptes = NULL;
		return rc;
	}

	/* Validate both queue intervals in full 64-bit width before narrowing (Astra #18). */
	{
		u64 total64 = (u64)mq.pte_count << 12;
		u64 cmd_sz64, stat_sz64;
		if (mq.cmd_queue_off >= mq.stat_queue_off || mq.stat_queue_off >= total64) {
			kfree(m->q_ptes);
			m->q_ptes = NULL;
			return -EINVAL;
		}
		cmd_sz64 = mq.stat_queue_off - mq.cmd_queue_off;
		stat_sz64 = total64 - mq.stat_queue_off;
		if (cmd_sz64 < 0x1000ULL + GSPRM_ELEM_SIZE ||
		    stat_sz64 < 0x1000ULL + GSPRM_ELEM_SIZE ||
		    cmd_sz64 > U32_MAX || stat_sz64 > U32_MAX) {
			kfree(m->q_ptes);
			m->q_ptes = NULL;
			return -EINVAL;
		}
		m->q_pte_count = mq.pte_count;
		m->q_cmd_off = mq.cmd_queue_off;
		m->q_stat_off = mq.stat_queue_off;
		m->q_cmd_size = (u32)cmd_sz64;
		m->q_stat_size = (u32)stat_sz64;
		m->q_entry_off = 0x1000u;
		m->q_cmd_mc = (m->q_cmd_size - m->q_entry_off) / GSPRM_ELEM_SIZE;
		m->q_stat_mc = (m->q_stat_size - m->q_entry_off) / GSPRM_ELEM_SIZE;
		m->q_cmd_rp = 0;
		m->q_stat_wp = 0;
		m->q_stat_seq = 0;
	}

	if (!m->q_cmd_mc || !m->q_stat_mc)
		return -EINVAL;

	/* Write status TX header + RX header (SWAP_RX) */
	memset(&tx, 0, sizeof(tx));
	tx.version = GSPRM_MSGQ_VERSION;
	tx.size = m->q_stat_size;
	tx.msg_size = GSPRM_ELEM_SIZE;
	tx.msg_count = m->q_stat_mc;
	tx.write_ptr = 0;
	tx.flags = GSPRM_MSGQ_FLAGS_SWAP_RX;
	tx.rx_hdr_off = 0x20u;
	tx.entry_off = m->q_entry_off;

	rc = guest_q_rw(m, m->q_stat_off, &tx, sizeof(tx), true);
	if (rc)
		return rc;
	rc = guest_q_rw(m, m->q_stat_off + tx.rx_hdr_off, &zero, sizeof(zero), true);
	if (rc)
		return rc;

	m->queue_linked = true;
	m->gb10b_carveout_seen = false;

	/* Re-enable BAR1 discovery/trapped writes for a fresh guest driver session
	 * after an earlier fn=47 (UNLOADING_GUEST_DRIVER) revoked BAR1, provided
	 * teardown is not quarantined (required for clean reload / consecutive
	 * nvidia-smi on GB202 where early BAR1 writes precede UPDATE_BAR_PDE). */
	if (!m->teardown_quarantined && !READ_ONCE(m->parent->pf_fatal_reset)) {
		unsigned long rflags, sflags;
		spin_lock_irqsave(&m->bar_root_lock, rflags);
		m->bar1_revoked = false;
		m->bar_root_epoch++;
		atomic_inc(&m->bar_tlb_gen);
		spin_unlock_irqrestore(&m->bar_root_lock, rflags);
		spin_lock_irqsave(&m->bar1_sync_lock, sflags);
		(void)vgpu_bar1_sync_init(&m->bar1_sync);
		(void)vgpu_bar1_sync_mark_dirty(&m->bar1_sync);
		spin_unlock_irqrestore(&m->bar1_sync_lock, sflags);
	}

	{
		unsigned long flags;
		spin_lock_irqsave(&m->bar0_lock, flags);
		vgpu_guest_bar0_mark_queue_ready(m->bar0_model);
		spin_unlock_irqrestore(&m->bar0_lock, flags);
	}

	pr_info("vgpu_rs[vm%u]: guest queues linked (cmd_mc=%u stat_mc=%u slice=[0x%llx..0x%llx))\n",
		m->vm_id, m->q_cmd_mc, m->q_stat_mc,
		m->slice.base, m->slice.base + m->slice.size);

	/* Post GSP_INIT_DONE (0x1001, 4-byte bIsD3Hot=0) event immediately */
	{
		u32 b_is_d3hot = 0;
		rc = guest_post_status_record(m, RPC_EVT_GSP_INIT_DONE, 0, 0,
					      &b_is_d3hot, sizeof(b_is_d3hot));
	}
	if (rc)
		pr_err("vgpu_rs[vm%u]: failed to post GSP_INIT_DONE rc=%d\n", m->vm_id, rc);
	else
		pr_info("vgpu_rs[vm%u]: posted GSP_INIT_DONE (0x1001) to guest\n", m->vm_id);
	return rc;
}

/* -------------------------------------------------------------------------
 * Guest RPC dispatcher (forwards to real RTX 3090 GSP-RM with slice & handle isolation)
 * ------------------------------------------------------------------------- */

static void mdev_patch_work_tok_notif_slot_locked(struct vgpu_rs_mdev *m,
						  struct vgpu_guest_chan *ch,
						  u32 idx)
{
	u32 cur;
	__le32 cur_le = 0, gtok_le;
	u64 addr;

	if (idx >= 256u)
		return;
	addr = ch->errn_base + (u64)idx * 16ULL + 8ULL;
	if (mdev_guest_mem_rw(m, addr, ch->errn_is_sys, &cur_le, 4, false) != 0)
		return;
	cur = le32_to_cpu(cur_le);
	if (cur == ch->work_token || cur == (ch->work_token & 0xfffu)) {
		gtok_le = cpu_to_le32(ch->guest_token);
		(void)mdev_guest_mem_rw(m, addr, ch->errn_is_sys, &gtok_le, 4, true);
	}
}

/* Rewrite host workSubmitToken written by GSP-RM into the guest errorNotifier
 * slot (NV_CHANNELGPFIFO_NOTIFICATION_TYPE_WORK_SUBMIT_TOKEN = 1, or custom
 * index set via 0xc36f0109) back to the guest-visible work token so
 * OpenGL/Vulkan clients on vm_id >= 2 never see or ring the raw host ChID. */
static void mdev_patch_work_tok_notif_locked(struct vgpu_rs_mdev *m,
					     struct vgpu_guest_chan *ch)
{
	lockdep_assert_held(&m->chan_lock);
	if (!ch || !ch->active || !ch->token_bound || !ch->errn_base ||
	    ch->guest_token == ch->work_token)
		return;
	mdev_patch_work_tok_notif_slot_locked(m, ch, 1u);
	if (ch->has_work_tok_notif_idx && ch->work_tok_notif_idx != 1u)
		mdev_patch_work_tok_notif_slot_locked(m, ch, ch->work_tok_notif_idx);
}

static bool mdev_query_and_bind_token_force(struct vgpu_rs_mdev *m,
					    struct vgpu_guest_chan *ch,
					    u32 host_hc, bool force_requery)
{
	struct vgpu_rs_dev *d = m->parent;
	size_t ctrl_hdr = mdev_is_zero_fb(m) ? 40u : 24u;
	size_t req_len = ctrl_hdr + 4u;
	u8 req[44];
	u8 rsp[64];
	u32 rpc_res = 0;
	size_t rsp_len = 0;
	int rc;

	if (!ch || !ch->active || (ch->token_bound && !force_requery) ||
	    (!force_requery && ch->token_query_failed))
		return false;

	memset(req, 0, sizeof(req));
	put_unaligned_le32(host_hc, req + 0);
	put_unaligned_le32(ch->ho, req + 4);
	/* Prefer read-only INTERNAL_GPFIFO_GET_WORK_SUBMIT_TOKEN (0xc36f0301) first
	 * so host-side queries do not overwrite the guest's errorNotifier slot with
	 * the host ChID; fall back to 0xc36f0108 (and patch notifier) if unsupported. */
	put_unaligned_le32(0xc36f0301u, req + 8);
	put_unaligned_le32(0u, req + 12);
	put_unaligned_le32(4u, req + 16); /* paramsSize = 4 */
	put_unaligned_le32(0u, req + 20);

	rc = vgpu_rs_host_raw_rpc(d, RPC_FN_GSP_RM_CONTROL, req, req_len,
				  &rpc_res, rsp, sizeof(rsp), &rsp_len);
	if (!(rc == VGPU_OK && rpc_res == 0 && rsp_len >= req_len &&
	      get_unaligned_le32(rsp + 12) == 0)) {
		put_unaligned_le32(0xc36f0108u, req + 8); /* NVC36F_CTRL_CMD_GPFIFO_GET_WORK_SUBMIT_TOKEN */
		rsp_len = 0;
		rc = vgpu_rs_host_raw_rpc(d, RPC_FN_GSP_RM_CONTROL, req, req_len,
					  &rpc_res, rsp, sizeof(rsp), &rsp_len);
	}
	if (rc == VGPU_OK && rpc_res == 0 && rsp_len >= req_len &&
	    get_unaligned_le32(rsp + 12) == 0) {
		u32 host_tok = get_unaligned_le32(rsp + ctrl_hdr);
		u32 guest_tok;
		u32 raw_rl = 0u;
		bool need_rl_policy = false;
		u32 old_gtok, old_htok;
		bool had_old = false;
		int irc;

		/* On GB202 (per-runlist ChRAM), GSP-RM 0xc36f0108/0x301 returns the raw
		 * internal ChID without RUNLIST_DOORBELL_ENABLE (bit 30) or RUNLIST_ID.
		 * Upgrade to a valid GB202 doorbell token first, check whether this exact
		 * binding is already live in TokenMap, and only enforce first-bind runlist
		 * policy when installing or replacing a binding (Astra R2 #2/#6). */
		if (mdev_is_v3(m) && (host_tok & 0xff80f000u) != 0x40000000u) {
			if (host_tok >= 4096u ||
			    !mdev_gb202_eng_to_runlist(ch->eng_type, ch->has_gr_obj, &raw_rl))
				return false;
			host_tok = 0x40000000u | (raw_rl << 16) | (host_tok & 0xfffu);
			need_rl_policy = true;
		}

		guest_tok = vgpu_rpc_guest_work_token_v1(ch->flags, host_tok);
		if (ch->token_bound && ch->work_token == host_tok && ch->guest_token == guest_tok) {
			u32 live_host = 0u;
			int lrc;

			mutex_lock(&m->map_lock);
			lrc = vgpu_tokenmap_lookup(m->tmap, m->vm_id, m->generation,
						   guest_tok, &live_host);
			mutex_unlock(&m->map_lock);
			if (lrc == VGPU_OK && live_host == host_tok) {
				mdev_patch_work_tok_notif_locked(m, ch);
				return true;
			}
		}
		if (need_rl_policy &&
		    vgpu_profile_engine_runlist_v1(
			    m->parent->chip.profile_id, raw_rl,
			    ch->token_bound ? 1u : 0u,
			    (ch->is_ce_chan || ch->is_phys_ce) ? 1u : 0u,
			    ch->has_gr_obj ? 1u : 0u,
			    ch->is_nvdec_chan ? 1u : 0u,
			    ch->is_nvenc_chan ? 1u : 0u) == 0u)
			return false;

		old_gtok = ch->guest_token;
		old_htok = ch->work_token;
		mutex_lock(&m->map_lock);
		if (ch->token_bound) {
			u32 live_old = 0u;
			if (vgpu_tokenmap_lookup(m->tmap, m->vm_id, m->generation,
						 old_gtok, &live_old) == VGPU_OK &&
			    live_old == old_htok) {
				had_old = true;
				(void)vgpu_tokenmap_remove(m->tmap, m->vm_id, m->generation, old_gtok);
			}
		}
		irc = vgpu_tokenmap_insert(m->tmap, m->vm_id, m->generation, guest_tok, host_tok);
		if (irc != VGPU_OK && had_old) {
			if (vgpu_tokenmap_insert(m->tmap, m->vm_id, m->generation,
						 old_gtok, old_htok) != VGPU_OK) {
				ch->guest_token = 0u;
				ch->work_token = 0u;
				ch->token_bound = false;
				ch->token_engine_bound = false;
			}
		}
		mutex_unlock(&m->map_lock);
		if (irc == VGPU_OK) {
			ch->guest_token = guest_tok;
			ch->work_token = host_tok;
			ch->token_bound = true;
			ch->token_query_failed = false;
			mdev_patch_work_tok_notif_locked(m, ch);
			return true;
		} else {
			pr_warn("vgpu_rs[vm%u]: TokenMap insert FAILED ho=0x%x guest=0x%x host=0x%x rc=%d\n",
				m->vm_id, ch->ho, guest_tok, host_tok, irc);
			return false;
		}
	} else if (!mdev_is_v3(m) &&
		   m->parent->chip.profile_id != VGPU_PROFILE_TU102_RTX2080TI &&
		   !ch->token_bound && ch->is_phys_ce &&
		   ch->ho == 0x2u && (ch->flags & 0x200000u)) {
		/* GA102/AD102 kernel RM boot physical-CE channel (ho=0x2) fallback: CE runlist 0x10000 + VM bank.
		 * Evaluate BEFORE the 0x40 negative-cache branch because GSP-RM returns 0x40 on early boot channels.
		 * On TU102 (async LCE runlists 8..10) and GB202, leave unbound until the first doorbell so the
		 * hardware-selected runlist is bound & locked via vgpu_profile_engine_runlist_v1. */
		u32 guest_chid = (((ch->flags >> 12) & 0x1ffu) * 8u) + ((ch->flags >> 8) & 7u);
		u32 vm_chid_off = (m->vm_id > 1u) ? ((m->vm_id - 1u) * VGPU_VM_CHID_STRIDE) : 0u;
		u32 host_chid = guest_chid + vm_chid_off;
		u32 guest_tok = 0x00010000u | (guest_chid & 0xffffu);
		u32 host_tok = 0x00010000u | (host_chid & 0xffffu);
		int irc;

		if (guest_chid >= VGPU_VM_CHID_STRIDE ||
		    (host_chid >= 2040u && host_chid <= 2047u))
			return false;

		mutex_lock(&m->map_lock);
		irc = vgpu_tokenmap_insert(m->tmap, m->vm_id, m->generation, guest_tok, host_tok);
		mutex_unlock(&m->map_lock);
		if (irc == VGPU_OK) {
			ch->guest_token = guest_tok;
			ch->work_token = host_tok;
			ch->token_bound = true;
			ch->token_query_failed = false;
			mdev_patch_work_tok_notif_locked(m, ch);
		}
		return false;
	} else if (rc == VGPU_OK && rpc_res == 0u && rsp_len >= 16u &&
		   get_unaligned_le32(rsp + 12) == 0x40u) {
		/* NV_ERR_INVALID_OBJECT_HANDLE (0x40): channel handle is not queryable
		 * yet; suppress repeated polling on doorbell misses until channel/TSG
		 * schedule or engine-object allocation triggers an explicit force retry. */
		ch->token_query_failed = true;
	}
	return false;
}

static void mdev_query_and_bind_token(struct vgpu_rs_mdev *m, struct vgpu_guest_chan *ch,
				      u32 host_hc)
{
	(void)mdev_query_and_bind_token_force(m, ch, host_hc, false);
}

void mdev_query_all_unbound_tokens(struct vgpu_rs_mdev *m, bool force_retry)
{
	bool is_v3 = mdev_is_v3(m);
	u32 k;
	for (k = 0; k < m->chan_hi_water; k++) {
		u32 rl = is_v3 ? ((m->chans[k].work_token >> 16) & 0x7fu)
			       : (m->chans[k].work_token >> 16);
		if (!m->chans[k].active)
			continue;
		if (force_retry)
			m->chans[k].token_query_failed = false;
		if ((!m->chans[k].token_bound && (force_retry || !m->chans[k].token_query_failed)) ||
		    (force_retry && m->chans[k].token_bound && rl == 0u && !m->chans[k].token_engine_bound)) {
			u32 hhc = mdev_remap_root_client_in(m, m->chans[k].hc);
			bool was_bound;
			bool ok;

			if (!hhc)
				continue;
			was_bound = m->chans[k].token_bound;
			ok = mdev_query_and_bind_token_force(m, &m->chans[k], hhc,
							     force_retry || was_bound);
			if (force_retry && was_bound && ok)
				m->chans[k].token_engine_bound = true;
		}
	}
}

static bool mdev_is_internal_handle(struct vgpu_rs_dev *d, u32 gh)
{
	return gh && (gh == d->static_info.h_internal_client ||
		      gh == d->static_info.h_internal_device ||
		      gh == d->static_info.h_internal_subdevice);
}

/* Reject any guest handle targeting another VM's or host's 0xc1dX/0xc200xxxx root prefix (Verus policy). */
static bool mdev_is_foreign_root_handle(struct vgpu_rs_mdev *m, u32 gh)
{
	struct vgpu_rs_dev *d = m->parent;
	bool is_int = mdev_is_internal_handle(d, gh);
	bool owned = false;

	if (!gh || is_int)
		return false;
	if (((gh & 0xffff0000u) == 0xc1d00000u) || gh == d->host_client) {
		u32 hh = 0;
		mutex_lock(&m->map_lock);
		owned = (vgpu_handlemap_lookup(m->hmap, m->vm_id, m->generation, gh, &hh, NULL) == VGPU_OK);
		mutex_unlock(&m->map_lock);
	}
	return vgpu_policy_foreign_root_v1(gh, is_int ? 1u : 0u, d->host_client, owned ? 1u : 0u) != 0u;
}

/* Fail-closed root-client handle remap: requires an exact HandleMap hit (no pass-through). */
static u32 mdev_remap_root_client_in(struct vgpu_rs_mdev *m, u32 gh)
{
	struct vgpu_rs_dev *d = m->parent;
	u32 hh = 0;
	int rc;

	if (!gh || mdev_is_internal_handle(d, gh))
		return 0u;
	mutex_lock(&m->map_lock);
	rc = vgpu_handlemap_lookup(m->hmap, m->vm_id, m->generation, gh, &hh, NULL);
	mutex_unlock(&m->map_lock);
	return (rc == VGPU_OK) ? hh : 0u;
}

static u32 mdev_remap_handle_in(struct vgpu_rs_mdev *m, u32 gh)
{
	struct vgpu_rs_dev *d = m->parent;
	u32 hh = 0;
	int rc;

	if (!gh)
		return 0;
	if (mdev_is_internal_handle(d, gh))
		return gh;
	mutex_lock(&m->map_lock);
	rc = vgpu_handlemap_lookup(m->hmap, m->vm_id, m->generation, gh, &hh, NULL);
	mutex_unlock(&m->map_lock);
	if (rc == VGPU_OK)
		return hh;
	/* Never let a miss pass through a foreign 0xc1dXxxxx root handle (Astra #4). */
	if (mdev_is_foreign_root_handle(m, gh))
		return 0u;
	return gh;
}

static void mdev_rpc_post_reply_cb(void *vctx, uint32_t fn_num, uint32_t rpc_res,
				   uint32_t rpc_seq, const uint8_t *payload, size_t len)
{
	struct vgpu_rs_mdev *m = vctx;

	if (rpc_res == 0x56u ||
	    (fn_num == RPC_FN_GSP_RM_CONTROL && len >= 16u &&
	     get_unaligned_le32(payload + 12u) == 0x56u) ||
	    (fn_num == RPC_FN_GSP_RM_ALLOC && len >= 20u &&
	     get_unaligned_le32(payload + 16u) == 0x56u)) {
		u32 w2 = (len >= 12u) ? get_unaligned_le32(payload + 8u) : 0u;
		u32 w3 = (len >= 16u) ? get_unaligned_le32(payload + 12u) : 0u;
		pr_info_ratelimited("vgpu_rs[vm%u]: RPC NOT_SUPPORTED fn=%u rpc_res=0x%x w2=0x%x w3=0x%x len=%zu\n",
				    m->vm_id, fn_num, rpc_res, w2, w3, len);
	}
	if (fn_num == RPC_FN_GSP_RM_CONTROL && rpc_res == 0u) {
		size_t ctrl_hdr = mdev_is_zero_fb(m) ? 40u : 24u;
		if (len >= ctrl_hdr + 4u &&
		    get_unaligned_le32(payload + 8u) == 0xc36f010au &&
		    get_unaligned_le32(payload + 12u) == 0u) {
			u32 nhc = get_unaligned_le32(payload + 0u);
			u32 nho = get_unaligned_le32(payload + 4u);
			u32 nidx = get_unaligned_le32(payload + ctrl_hdr);
			u32 ck;

			mutex_lock(&m->chan_lock);
			for (ck = 0; ck < m->chan_hi_water; ck++) {
				struct vgpu_guest_chan *ch = &m->chans[ck];
				if (ch->active && ch->hc == nhc && ch->ho == nho) {
					ch->work_tok_notif_idx = nidx;
					ch->has_work_tok_notif_idx = true;
					mdev_patch_work_tok_notif_locked(m, ch);
					break;
				}
			}
			mutex_unlock(&m->chan_lock);
		}
	}
	if (guest_post_status_record(m, fn_num, rpc_res, rpc_seq, payload, len) == 0)
		m->last_post_reply_ok = true;
}

static int32_t mdev_rpc_host_raw_cb(void *vctx, uint32_t fn_num, const uint8_t *tx, size_t tx_len,
				    uint8_t *rsp, size_t rsp_cap, uint32_t *out_rpc_res,
				    size_t *out_rsp_len)
{
	struct vgpu_rs_mdev *m = vctx;
	u32 res = 0;
	size_t rlen = 0;
	bool wp_published = false;
	int rc;

	if (fn_num == RPC_FN_GSP_RM_CONTROL) {
		size_t ctrl_hdr = mdev_is_zero_fb(m) ? 40u : 24u;
		if (tx_len >= ctrl_hdr + 88u && get_unaligned_le32(tx + 8u) == 0x20800a56u) {
			pr_warn("vgpu_rs[vm%u]: OOB_XID xid=%u msg='%.80s'\n",
				m->vm_id, get_unaligned_le32(tx + ctrl_hdr),
				(const char *)(tx + ctrl_hdr + 4u));
		}
	}
	if (fn_num == RPC_FN_GSP_RM_ALLOC || fn_num == RPC_FN_ALLOC_MEMORY ||
	    fn_num == RPC_FN_DUP_OBJECT) {
		bool inject_cancel = (fn_num == RPC_FN_GSP_RM_ALLOC &&
				      tx_len >= 32u + 132u &&
				      get_unaligned_le32(tx + 12u) == 0xc56fu &&
				      get_unaligned_le32(tx + 32u + 128u) == 0x0bu &&
				      vgpu_fault_consume(m->vm_id, m->generation,
							 VGPU_FAULT_PRE_SUBMIT_CANCEL));
		mutex_lock(&m->pin_lock);
		if (mdev_rpc_alloc_inflight(m)) {
			/* Cancel overlapping unsubmitted ALLOC / ALLOC_MEMORY / DUP_OBJECT BEFORE firmware sees its pins. */
			if (inject_cancel || m->rpc_alloc_canceled ||
			    (mdev_rpc_unmap_inval_active(m) &&
			     mdev_rpc_alloc_overlaps_locked(m, m->unmap_inval_lo, m->unmap_inval_hi))) {
				mutex_unlock(&m->pin_lock);
				return VGPU_ERR_PRE_SUBMIT_CANCELED;
			}
			if (tx_len >= 12u) {
				m->rpc_alloc_host_hc = get_unaligned_le32(tx + 0u);
				m->rpc_alloc_hp = get_unaligned_le32(tx + 4u);
				m->rpc_alloc_ho = get_unaligned_le32(tx + 8u);
			}
			m->rpc_alloc_submitted = true;
			m->rpc_alloc_committed = false;
			m->rpc_alloc_definitely_rejected = false;
			m->rpc_alloc_ambiguous_reply = false;
		}
		mutex_unlock(&m->pin_lock);
	} else if (fn_num == RPC_FN_GSP_RM_CONTROL) {
		/* Check pre-submit cancellation BEFORE marking PF golden capture buffers
		 * firmware-visible so an unsubmitted cancel never quarantines golden capture. */
		mutex_lock(&m->pin_lock);
		if (mdev_rpc_ctrl_inflight(m)) {
			if (m->rpc_ctrl_bounce_canceled ||
			    (mdev_rpc_unmap_inval_active(m) &&
			     mdev_rpc_ctrl_overlaps_locked(m, m->unmap_inval_lo, m->unmap_inval_hi,
							   m->unmap_raw_lo, m->unmap_raw_hi))) {
				m->rpc_ctrl_bounce_pre_submit_canceled = true;
				mutex_unlock(&m->pin_lock);
				return VGPU_ERR_PRE_SUBMIT_CANCELED;
			}
			m->rpc_ctrl_bounce_pre_submit_canceled = false;
			m->rpc_ctrl_bounce_submitted = true;
			m->rpc_ctrl_bounce_rejected = false;
			m->rpc_ctrl_bounce_ambiguous = false;
		}
		mutex_unlock(&m->pin_lock);
		mutex_lock(&m->parent->golden_lock);
		if (!m->parent->golden_ctx_done && m->vm_id != 0u &&
		    m->parent->golden_owner_vm_id == m->vm_id &&
		    m->parent->golden_owner_gen == m->generation) {
			u32 gk;
			for (gk = 0; gk < 3u; gk++) {
				if (m->parent->golden_bufs[gk].pf_cpu || m->parent->golden_bufs[gk].pf_vram_pa)
					m->parent->golden_bufs[gk].fw_visible = true;
			}
		}
		mutex_unlock(&m->parent->golden_lock);
	}
	rc = vgpu_rs_host_raw_rpc_ex(m->parent, fn_num, tx, tx_len, &res, rsp, rsp_cap, &rlen,
				     &wp_published);
	{
		bool may_mutate_ramin = false;

		if (fn_num == RPC_FN_GSP_RM_ALLOC || fn_num == RPC_FN_FREE ||
		    fn_num == RPC_FN_DUP_OBJECT ||
		    fn_num == RPC_FN_SET_PAGE_DIR ||
		    fn_num == RPC_FN_UNSET_PAGE_DIR) {
			may_mutate_ramin = true;
		} else if (fn_num == RPC_FN_GSP_RM_CONTROL && tx_len >= 12u) {
			u32 cmd = get_unaligned_le32(tx + 8u);
			u32 cls = cmd >> 16;
			u32 cat = (cmd >> 8) & 0xffu;

			if (cls == 0xa06cu || cls == 0xa06fu || cls == 0xc56fu ||
			    cls == 0xc76fu || cls == 0xc86fu || cls == 0xc96fu ||
			    cls == 0x90f1u || cls == 0x208fu || cls == 0x0080u ||
			    (cls == 0x2080u && (cat == 0x11u || cat == 0x12u)))
				may_mutate_ramin = true;
		}
		if (may_mutate_ramin) {
			unsigned long pflags;
			u32 ck;

			/* Forwarded channel/TSG/VAS/FIFO/GR RPCs may rewrite VRAM RAMIN
			 * +0x200 or SC_PDB(0..63); shadow/hw_inst channels are always
			 * verified directly in host RAM on every sync. */
			spin_lock_irqsave(&m->pdb_lock, pflags);
			for (ck = 0; ck < m->chan_hi_water; ck++) {
				if (m->chans[ck].active)
					m->chans[ck].inst_verify_gen++;
			}
			spin_unlock_irqrestore(&m->pdb_lock, pflags);
			atomic_set(&m->pt_vram_dirty, 1);
		}
	}
	if (rc != VGPU_OK) {
		/* Pre-enqueue rejections (including any transport error before command
		 * write_ptr publication) never touch the GSP command ring; normalize to
		 * VGPU_ERR_PRE_SUBMIT_CANCELED so Rust rolls back cleanly (P1-3). */
		bool never_sent = (!wp_published || rc == VGPU_ERR_PRE_SUBMIT_CANCELED ||
				   rc == VGPU_ERR_QUARANTINE || rc == -ENODEV ||
				   rc == VGPU_ERR_INVAL);

		if (fn_num == RPC_FN_GSP_RM_ALLOC || fn_num == RPC_FN_ALLOC_MEMORY ||
		    fn_num == RPC_FN_DUP_OBJECT) {
			mutex_lock(&m->pin_lock);
			if (mdev_rpc_alloc_inflight(m)) {
				if (never_sent)
					m->rpc_alloc_submitted = false;
				else
					m->rpc_alloc_ambiguous_reply = true;
			}
			mutex_unlock(&m->pin_lock);
		} else if (fn_num == RPC_FN_GSP_RM_CONTROL) {
			mutex_lock(&m->pin_lock);
			if (mdev_rpc_ctrl_inflight(m)) {
				if (never_sent)
					m->rpc_ctrl_bounce_submitted = false;
				else
					m->rpc_ctrl_bounce_ambiguous = true;
			}
			mutex_unlock(&m->pin_lock);
		}
		pr_warn("vgpu_rs[vm%u]: RPC fn=%u host_rpc rc=%d\n", m->vm_id, fn_num, rc);
		/* Normalize conclusively pre-enqueue failures so Rust classifies them as
		 * NeverSubmitted rather than SubmittedUnknown (P1-3). */
		return never_sent ? VGPU_ERR_PRE_SUBMIT_CANCELED : rc;
	}
	if (fn_num == RPC_FN_GSP_RM_ALLOC && tx_len >= 32u + 132u &&
	    get_unaligned_le32(tx + 12u) == 0xc56fu &&
	    get_unaligned_le32(tx + 32u + 128u) == 0x0bu &&
	    res == 0u && (rlen < 20u || get_unaligned_le32(rsp + 16u) == 0u) &&
	    vgpu_fault_consume(m->vm_id, m->generation, VGPU_FAULT_AMBIG_CHAN_ALLOC)) {
		/* Test-only fault: firmware accepted the shadowed channel ALLOC,
		 * now simulate an ambiguous transport timeout before reply commit. */
		mutex_lock(&m->pin_lock);
		if (mdev_rpc_alloc_inflight(m))
			m->rpc_alloc_ambiguous_reply = true;
		mutex_unlock(&m->pin_lock);
		return -ETIMEDOUT;
	}
	if (fn_num == RPC_FN_GSP_RM_ALLOC) {
		if (res != 0u || (rlen >= 20u && get_unaligned_le32(rsp + 16u) != 0u)) {
			mutex_lock(&m->pin_lock);
			if (mdev_rpc_alloc_inflight(m))
				m->rpc_alloc_definitely_rejected = true;
			mutex_unlock(&m->pin_lock);
		} else if (rlen < 20u) {
			mutex_lock(&m->pin_lock);
			if (mdev_rpc_alloc_inflight(m))
				m->rpc_alloc_ambiguous_reply = true;
			mutex_unlock(&m->pin_lock);
		}
	} else if (fn_num == RPC_FN_ALLOC_MEMORY) {
		if (res != 0u) {
			mutex_lock(&m->pin_lock);
			if (mdev_rpc_alloc_inflight(m))
				m->rpc_alloc_definitely_rejected = true;
			mutex_unlock(&m->pin_lock);
		}
	} else if (fn_num == RPC_FN_DUP_OBJECT) {
		if (res != 0u || (rlen >= 28u && get_unaligned_le32(rsp + 24u) != 0u)) {
			mutex_lock(&m->pin_lock);
			if (mdev_rpc_alloc_inflight(m))
				m->rpc_alloc_definitely_rejected = true;
			mutex_unlock(&m->pin_lock);
		} else if (rlen < 20u) {
			mutex_lock(&m->pin_lock);
			if (mdev_rpc_alloc_inflight(m))
				m->rpc_alloc_ambiguous_reply = true;
			mutex_unlock(&m->pin_lock);
		}
	} else if (fn_num == RPC_FN_GSP_RM_CONTROL) {
		mutex_lock(&m->pin_lock);
		if (mdev_rpc_ctrl_inflight(m)) {
			if (res != 0u || (rlen >= 16u && get_unaligned_le32(rsp + 12u) != 0u))
				m->rpc_ctrl_bounce_rejected = true;
			else if (rlen < 16u)
				m->rpc_ctrl_bounce_ambiguous = true;
		}
		mutex_unlock(&m->pin_lock);
	}
	*out_rpc_res = res;
	*out_rsp_len = rlen;
	return 0;
}

static int32_t mdev_rpc_static_snap_cb(void *vctx, uint8_t *rsp, size_t rsp_cap, size_t *out_len)
{
	struct vgpu_rs_mdev *m = vctx;
	struct vgpu_rs_dev *d = m->parent;
	size_t min_len = mdev_is_zero_fb(m) ? 1792u : 1656u;

	if (!d->static_info_raw || d->static_info_raw_len < min_len ||
	    d->static_info_raw_len > rsp_cap)
		return -ENOENT;
	memcpy(rsp, d->static_info_raw, d->static_info_raw_len);
	*out_len = d->static_info_raw_len;
	return 0;
}

static uint32_t mdev_rpc_remap_handle_cb(void *vctx, uint32_t gh)
{
	return mdev_remap_handle_in((struct vgpu_rs_mdev *)vctx, gh);
}

static uint32_t mdev_rpc_remap_root_client_cb(void *vctx, uint32_t gh)
{
	return mdev_remap_root_client_in((struct vgpu_rs_mdev *)vctx, gh);
}

static uint32_t mdev_rpc_alloc_chan_pre_protect_inst_cb(void *vctx, uint64_t inst_base)
{
	struct vgpu_rs_mdev *m = vctx;
	unsigned long pflags;
	u64 tx_id = 0ULL;
	u32 p_root = 0u, p_ho = 0u;
	int prot_rc;

	if (!m || !inst_base || (inst_base & 0xfffULL) != 0ULL)
		return 0u;
	mutex_lock(&m->pin_lock);
	tx_id = m->rpc_alloc_tx_id;
	p_root = m->rpc_alloc_guest_hc;
	p_ho = m->rpc_alloc_guest_ho;
	mutex_unlock(&m->pin_lock);
	down_write(&m->inst_wr_sem);
	spin_lock_irqsave(&m->pdb_lock, pflags);
	/* Never overwrite an unresolved pending instance reservation (P1-4). */
	if (m->pending_inst_base != 0ULL) {
		spin_unlock_irqrestore(&m->pdb_lock, pflags);
		up_write(&m->inst_wr_sem);
		return 0u;
	}
	m->pending_inst_base = inst_base;
	m->pending_inst_tx_id = tx_id;
	m->pending_inst_root = p_root;
	m->pending_inst_ho = p_ho;
	m->pending_inst_protected = false;
	set_bit((unsigned long)((inst_base >> 12) & 0xfffULL), m->inst_pdb_bloom);
	set_bit((unsigned long)(((inst_base + 0xfffULL) >> 12) & 0xfffULL), m->inst_pdb_bloom);
	spin_unlock_irqrestore(&m->pdb_lock, pflags);
	up_write(&m->inst_wr_sem);

	prot_rc = mdev_protect_inst_base_ptes(m, inst_base);
	if (prot_rc != 0) {
		bool cleared = false;

		down_write(&m->inst_wr_sem);
		spin_lock_irqsave(&m->pdb_lock, pflags);
		if (m->pending_inst_base == inst_base) {
			m->pending_inst_base = 0ULL;
			m->pending_inst_tx_id = 0ULL;
			m->pending_inst_root = 0u;
			m->pending_inst_ho = 0u;
			m->pending_inst_protected = false;
			cleared = true;
		}
		spin_unlock_irqrestore(&m->pdb_lock, pflags);
		up_write(&m->inst_wr_sem);
		if (cleared)
			mdev_invalidate_inst_base_ptes(m, inst_base);
		return 0u;
	}
	spin_lock_irqsave(&m->pdb_lock, pflags);
	if (m->pending_inst_base == inst_base)
		m->pending_inst_protected = true;
	spin_unlock_irqrestore(&m->pdb_lock, pflags);
	return 1u;
}

static void mdev_rpc_alloc_chan_rollback_inst_cb(void *vctx, uint64_t inst_base,
						 uint32_t definitely_rejected)
{
	struct vgpu_rs_mdev *m = vctx;
	unsigned long pflags;
	bool cleared = false;

	if (!m || !inst_base || definitely_rejected == 0u)
		return;
	down_write(&m->inst_wr_sem);
	spin_lock_irqsave(&m->pdb_lock, pflags);
	if (m->pending_inst_base == inst_base) {
		m->pending_inst_base = 0ULL;
		m->pending_inst_tx_id = 0ULL;
		m->pending_inst_root = 0u;
		m->pending_inst_ho = 0u;
		m->pending_inst_protected = false;
		cleared = true;
	}
	spin_unlock_irqrestore(&m->pdb_lock, pflags);
	up_write(&m->inst_wr_sem);
	/* Restore leaf permissions only after definitive rejection (P1-3). */
	if (cleared)
		mdev_invalidate_inst_base_ptes(m, inst_base);
}

static uint32_t mdev_rpc_is_internal_cb(void *vctx, uint32_t gh)
{
	struct vgpu_rs_mdev *m = vctx;

	return mdev_is_internal_handle(m->parent, gh) ? 1u : 0u;
}

static int32_t mdev_rpc_pin_gpa_cb(void *vctx, uint64_t gpa, uint64_t *out_hdma)
{
	struct vgpu_rs_mdev *m = vctx;
	u64 hdma = 0;

	if (mdev_pin_gpa_alloc(m, gpa, &hdma))
		return -EIO;
	*out_hdma = hdma;
	return 0;
}

static int32_t mdev_rpc_pin_contig_cb(void *vctx, uint64_t gpa, uint64_t sz, uint64_t *out_hdma)
{
	struct vgpu_rs_mdev *m = vctx;
	u64 hdma = 0;

	if (mdev_pin_contig_or_dma(m, gpa, sz, "rpc", true, &hdma))
		return -EIO;
	*out_hdma = hdma;
	return 0;
}

static int32_t mdev_rpc_alloc_host_inst_cb(void *vctx, uint64_t gpa, uint64_t sz, uint64_t *out_hdma)
{
	struct vgpu_rs_mdev *m = vctx;
	u64 hdma = 0;

	if (mdev_alloc_host_inst(m, gpa, sz, &hdma))
		return -EIO;
	*out_hdma = hdma;
	return 0;
}

static uint32_t mdev_rpc_snap_insts_cb(void *vctx, uint64_t *out_insts, uint32_t cap)
{
	return mdev_snapshot_inst_bases((struct vgpu_rs_mdev *)vctx, out_insts, cap);
}

static uint32_t mdev_rpc_update_bar_pde_checked_cb(void *vctx, uint32_t bar_type, uint64_t entry,
						   uint64_t shift)
{
	struct vgpu_rs_mdev *m = vctx;
	unsigned long rflags;

	pr_info("vgpu_rs[vm%u]: RPC #%llu UPDATE_BAR_PDE type=%u entry=0x%llx shift=%llu\n",
		m->vm_id, m->rpc_count, bar_type, entry, shift);
	if (bar_type == 1u) {
		spin_lock_irqsave(&m->bar_root_lock, rflags);
		m->bar2_pd3e = entry;
		m->bar_root_epoch++;
		atomic_inc(&m->bar_tlb_gen);
		atomic_inc(&m->va_tlb_gen);
		spin_unlock_irqrestore(&m->bar_root_lock, rflags);
		/* Opportunistic BAR1 sync must not fail an already-applied BAR2 update. */
		(void)mdev_sync_bar1_hw(m);
		return 1u;
	}
	if (bar_type == 0u || bar_type == 2u)
		return (mdev_update_bar1_root_and_sync(m, entry) == 0) ? 1u : 0u;
	return 0u;
}

static void mdev_rpc_update_bar_pde_cb(void *vctx, uint32_t bar_type, uint64_t entry,
				       uint64_t shift)
{
	(void)mdev_rpc_update_bar_pde_checked_cb(vctx, bar_type, entry, shift);
}

static uint32_t mdev_rpc_unload_guest_cb(void *vctx)
{
	struct vgpu_rs_mdev *m = vctx;
	unsigned long rflags;
	bool rev_ok;

	pr_info("vgpu_rs[vm%u]: RPC #%llu fn=47 (UNLOADING_GUEST_DRIVER) -> checked quiesce & teardown\n",
		m->vm_id, m->rpc_count);
	/* Route RPC 47 through the full checked admission-close/drain/free/unpin
	 * barrier, propagate late BAR1 revoke failure, and derive final status from
	 * whether admission actually reopened cleanly under chan_lock (Astra R7/R8/R9 #4). */
	if (!mdev_quiesce_and_unpin(m, false))
		return 0u;
	spin_lock_irqsave(&m->bar_root_lock, rflags);
	m->bar1_revoked = true;
	m->bar1_pd3e = 0;
	m->bar1_pd3e_from_base = false;
	m->bar2_pd3e = 0;
	m->bar_root_epoch++;
	atomic_inc(&m->bar_tlb_gen);
	spin_unlock_irqrestore(&m->bar_root_lock, rflags);
	rev_ok = mdev_revoke_bar1_hw(m);
	mutex_lock(&m->chan_lock);
	memset(m->tsgs, 0, sizeof(m->tsgs));
	if (m->fence_q)
		(void)vgpu_fence_queue_reset(m->fence_q);
	memset(m->fence_overlay_seq, 0, sizeof(m->fence_overlay_seq));
	memset(m->fence_unapplied_pt, 0, sizeof(m->fence_unapplied_pt));
	if (!rev_ok) {
		if (m->rel_fsm)
			(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
		m->teardown_quarantined = true;
	}
	mutex_unlock(&m->chan_lock);
	if (!rev_ok)
		return 0u;
	if (mdev_is_v3(m)) {
		unsigned long bflags;
		spin_lock_irqsave(&m->bar0_lock, bflags);
		(void)vgpu_guest_bar0_mark_gb202_halted(m->bar0_model);
		spin_unlock_irqrestore(&m->bar0_lock, bflags);
	} else {
		unsigned long bflags;
		struct vgpu_guest_trap_action act;
		spin_lock_irqsave(&m->bar0_lock, bflags);
		/* Signal LIBOS_INTERRUPT_PROCESSOR_SUSPENDED in GSP_MAILBOX0 so
		 * guest kgspWaitForProcessorSuspend_TU102 returns immediately. */
		(void)vgpu_guest_bar0_write32(m->bar0_model, 0x00110040u, 0x80000000u, &act);
		spin_unlock_irqrestore(&m->bar0_lock, bflags);
	}
	m->gb10b_carveout_seen = false;
	return mdev_restart_admission_after_reset(m) ? 1u : 0u;
}

static uint32_t mdev_rpc_alloc_root_has_slot_cb(void *vctx)
{
	return guest_has_root_slot((struct vgpu_rs_mdev *)vctx) ? 1u : 0u;
}

static uint32_t mdev_rpc_alloc_root_commit_cb(void *vctx, uint32_t guest_hc, uint32_t host_hc,
					      uint32_t hcls)
{
	struct vgpu_rs_mdev *m = vctx;
	int hrc;

	mutex_lock(&m->map_lock);
	hrc = vgpu_handlemap_insert(m->hmap, m->vm_id, m->generation, guest_hc, host_hc, hcls);
	mutex_unlock(&m->map_lock);
	if (hrc != VGPU_OK || !guest_track_root_client(m, host_hc)) {
		int frc;

		pr_err("vgpu_rs[vm%u]: HandleMap/root tracking full for 0x%x — freeing\n",
		       m->vm_id, host_hc);
		frc = vgpu_rs_host_free_object(m->parent, host_hc, host_hc, host_hc);
		if (frc == 0) {
			mutex_lock(&m->pin_lock);
			m->rpc_alloc_definitely_rejected = true;
			mutex_unlock(&m->pin_lock);
		}
		if (hrc == VGPU_OK) {
			mutex_lock(&m->map_lock);
			vgpu_handlemap_remove(m->hmap, m->vm_id, m->generation, guest_hc, NULL);
			mutex_unlock(&m->map_lock);
		}
		return 0u;
	}
	mutex_lock(&m->pin_lock);
	m->rpc_alloc_committed = true;
	mutex_unlock(&m->pin_lock);
	return 1u;
}

static uint32_t mdev_rpc_alloc_chan_has_slot_cb(void *vctx)
{
	struct vgpu_rs_mdev *m = vctx;
	bool has = false;
	u32 k;

	mutex_lock(&m->chan_lock);
	for (k = 0; k < ARRAY_SIZE(m->chans); k++) {
		if (!m->chans[k].active &&
		    m->chans[k].submit.lifecycle != VGPU_CHAN_LC_QUARANTINED) {
			has = true;
			break;
		}
	}
	mutex_unlock(&m->chan_lock);
	return has ? 1u : 0u;
}

static int32_t mdev_rpc_alloc_chan_prep_shadow_cb(void *vctx,
						  uint32_t guest_gp_entries,
						  uint64_t guest_inst_base,
						  uint32_t guest_inst_is_sys,
						  uint64_t guest_mthdbuf_sz,
						  struct vgpu_chan_shadow_prep *out_prep)
{
	struct vgpu_rs_mdev *m = vctx;
	struct vgpu_rs_dev *d = m ? m->parent : NULL;
	struct vgpu_ce_shadow_chan *sc;
	void *init_inst = NULL;

	if (!m || !d || !d->pdev || !out_prep)
		return VGPU_ERR_INVAL;
	if (vgpu_fault_consume(m->vm_id, m->generation, VGPU_FAULT_SHADOW_EXHAUST))
		return VGPU_ERR_BUF_TOO_SMALL;

	(void)guest_inst_base;
	(void)guest_inst_is_sys;
	/* Never copy untrusted guest RAMIN bytes into host-owned shadow hw_inst_cpu;
	 * vgpu_ce_shadow_alloc_slot initializes hw_inst_cpu from zero with all 64
	 * subcontext PDBs marked INVALID. */

	{
		unsigned long slot_ul;
		u64 *pd0_cpu;
		dma_addr_t pd0_dma;

		mutex_lock(&m->pt_lock);
		if (!m->shadow_pd0_cpu) {
			struct vgpu_contig_entry *qnode = kzalloc(sizeof(*qnode), GFP_KERNEL);
			if (!qnode) {
				mutex_unlock(&m->pt_lock);
				kfree(init_inst);
				return VGPU_ERR_BUF_TOO_SMALL;
			}
			m->shadow_pd0_cpu = dma_alloc_coherent(&d->pdev->dev, PAGE_SIZE,
							       &m->shadow_pd0_dma, GFP_KERNEL);
			if (!m->shadow_pd0_cpu) {
				mutex_unlock(&m->pt_lock);
				kfree(qnode);
				kfree(init_inst);
				return VGPU_ERR_BUF_TOO_SMALL;
			}
			memset(m->shadow_pd0_cpu, 0, PAGE_SIZE);
			m->shadow_pd0_qnode = qnode;
		}
		slot_ul = find_first_zero_bit(m->shadow_slot_bm, VGPU_CE_SHADOW_SLOT_COUNT);
		if (slot_ul >= VGPU_CE_SHADOW_SLOT_COUNT) {
			mutex_unlock(&m->pt_lock);
			kfree(init_inst);
			return VGPU_ERR_BUF_TOO_SMALL;
		}
		set_bit(slot_ul, m->shadow_slot_bm);
		pd0_cpu = m->shadow_pd0_cpu;
		pd0_dma = m->shadow_pd0_dma;
		mutex_unlock(&m->pt_lock);

		sc = vgpu_ce_shadow_alloc_slot(d->pdev, &m->shadow_chan_cnt,
					       &d->pf_shadow_chans,
					       guest_gp_entries, (size_t)guest_mthdbuf_sz,
					       true, init_inst, mdev_is_v3(m),
					       (u32)slot_ul, pd0_cpu, pd0_dma);
		kfree(init_inst);
		if (!sc) {
			clear_bit(slot_ul, m->shadow_slot_bm);
			pr_warn_ratelimited("vgpu_rs[vm%u]: failed to allocate physical-CE shadow channel (vm_cnt=%d pf_cnt=%d)\n",
					    m->vm_id, atomic_read(&m->shadow_chan_cnt),
					    atomic_read(&d->pf_shadow_chans));
			return VGPU_ERR_BUF_TOO_SMALL;
		}
	}

	mutex_lock(&m->pin_lock);
	sc->owner_vm_gen = m->generation;
	sc->owner_root = m->rpc_alloc_guest_hc;
	sc->owner_h_obj = m->rpc_alloc_ho;
	sc->owner_tx_id = m->rpc_alloc_tx_id;
	sc->fw_unresolved = false;
	mutex_unlock(&m->pin_lock);
	sc->owner_host_root = sc->owner_root ? mdev_remap_root_client_in(m, sc->owner_root) : 0u;

	out_prep->shadow_hdl = (uint64_t)(uintptr_t)sc;
	out_prep->gp_offset = VGPU_CE_SHADOW_GPFIFO_VA + (u64)sc->slot * VGPU_CE_SHADOW_SLOT_STRIDE;
	out_prep->gp_entries = VGPU_CE_SHADOW_GPE_CAP;
	out_prep->pad = 0;
	out_prep->userd_dma = (uint64_t)sc->hw_userd_dma;
	out_prep->userd_size = PAGE_SIZE;
	out_prep->mthdbuf_dma = (uint64_t)sc->hw_mthdbuf_dma;
	out_prep->mthdbuf_size = (uint64_t)sc->hw_mthdbuf_sz;
	out_prep->inst_dma = (uint64_t)sc->hw_inst_dma;
	out_prep->inst_size = sc->hw_inst_cpu ? PAGE_SIZE : 0ULL;
	out_prep->gpfifo_bytes = (uint64_t)VGPU_CE_SHADOW_GPFIFO_PAGES * PAGE_SIZE;
	return VGPU_OK;
}

static void mdev_rpc_alloc_chan_abort_shadow_cb(void *vctx, uint64_t shadow_hdl,
						uint32_t definitely_rejected)
{
	struct vgpu_rs_mdev *m = vctx;
	struct vgpu_ce_shadow_chan *sc = (struct vgpu_ce_shadow_chan *)(uintptr_t)shadow_hdl;

	if (!m || !sc)
		return;
	if (definitely_rejected != 0u) {
		u32 slot = sc->slot;
		mdev_shadow_clear_hw_maps(sc);
		vgpu_ce_shadow_free_isolated(sc);
		if (slot < VGPU_CE_SHADOW_SLOT_COUNT)
			clear_bit(slot, m->shadow_slot_bm);
	} else {
		/* Ambiguous ALLOC outcome: mark firmware ownership unresolved and keep
		 * shadow DMA completely isolated from ordinary unrelated FREE RPCs until
		 * matching confirmed destruction or VM-local/PF-stop isolation (Astra R1).
		 * Keep child uncertainty separate from unknown-root uncertainty: only latch
		 * root_alloc_ambiguous if owner_host_root is NOT a tracked VM root client! */
		u32 k;
		bool root_tracked = false;

		mutex_lock(&m->chan_lock);
		mutex_lock(&m->pin_lock);
		sc->owner_vm_gen = m->generation;
		sc->owner_root = m->rpc_alloc_guest_hc;
		if (!sc->owner_host_root && m->rpc_alloc_host_hc)
			sc->owner_host_root = m->rpc_alloc_host_hc;
		sc->owner_h_obj = m->rpc_alloc_ho;
		sc->owner_tx_id = m->rpc_alloc_tx_id;
		sc->fw_unresolved = true;
		for (k = 0; k < ARRAY_SIZE(m->root_clients); k++) {
			if (sc->owner_host_root && m->root_clients[k] == sc->owner_host_root) {
				root_tracked = true;
				break;
			}
		}
		if (!root_tracked)
			m->root_alloc_ambiguous = true;
		mutex_unlock(&m->pin_lock);
		mdev_shadow_clear_hw_maps(sc);
		dma_wmb();
		list_add_tail(&sc->lnode, &m->shadow_unresolved_free);
		mdev_note_unresolved_shadow_stats_locked(m);
		mutex_unlock(&m->chan_lock);
		pr_warn("vgpu_rs[vm%u]: retained unresolved shadow storage across ambiguous channel ALLOC (root=0x%x/0x%x tracked=%d ho=0x%x tx=%llu)\n",
			m->vm_id, sc->owner_root, sc->owner_host_root, root_tracked ? 1 : 0,
			sc->owner_h_obj, sc->owner_tx_id);
	}
}

static uint32_t mdev_rpc_alloc_tsg_has_slot_cb(void *vctx)
{
	struct vgpu_rs_mdev *m = vctx;
	u32 tk;
	bool has_free = false;

	mutex_lock(&m->chan_lock);
	for (tk = 0; tk < ARRAY_SIZE(m->tsgs); tk++) {
		if (!m->tsgs[tk].active) {
			has_free = true;
			break;
		}
	}
	mutex_unlock(&m->chan_lock);
	return has_free ? 1u : 0u;
}

static uint32_t mdev_rpc_lookup_tsg_eng_type_cb(void *vctx, uint32_t hc, uint32_t hp)
{
	struct vgpu_rs_mdev *m = vctx;
	u32 tk;
	u32 eng_type = 0u;

	mutex_lock(&m->chan_lock);
	for (tk = 0; tk < ARRAY_SIZE(m->tsgs); tk++) {
		if (m->tsgs[tk].active &&
		    m->tsgs[tk].hc == hc &&
		    m->tsgs[tk].ho == hp) {
			eng_type = m->tsgs[tk].eng_type;
			break;
		}
	}
	mutex_unlock(&m->chan_lock);
	return eng_type;
}

static uint32_t mdev_rpc_is_shadowed_chan_cb(void *vctx, uint32_t hc, uint32_t chan_ho)
{
	struct vgpu_rs_mdev *m = vctx;
	u32 k;
	bool found = false;

	mutex_lock(&m->chan_lock);
	for (k = 0; k < ARRAY_SIZE(m->chans); k++) {
		if (m->chans[k].active && m->chans[k].hc == hc &&
		    m->chans[k].ho == chan_ho && m->chans[k].is_shadowed) {
			found = true;
			break;
		}
	}
	mutex_unlock(&m->chan_lock);
	return found ? 1u : 0u;
}

static void mdev_rpc_alloc_chan_commit_cb(void *vctx, const struct vgpu_chan_alloc_commit *info)
{
	struct vgpu_rs_mdev *m = vctx;
	struct vgpu_guest_chan *bound_ch = NULL;
	bool pre_prot_ok = false;
	u32 k;

	mutex_lock(&m->chan_lock);
	for (k = 0; k < ARRAY_SIZE(m->chans); k++) {
		if (!m->chans[k].active &&
		    m->chans[k].submit.lifecycle != VGPU_CHAN_LC_QUARANTINED) {
			struct vgpu_guest_chan *ch = &m->chans[k];
			struct vgpu_chan_submit_state prev_submit;
			unsigned long pflags;
			u32 uidx = (info->flags >> 8) & 7u;
			u32 upg = (info->flags >> 12) & 0x1ffu;
			u32 ch_h_dev = info->hp;
			u32 tk, ri;
			u64 alloc_lo[16], alloc_hi[16];
			u32 alloc_cnt = 0u;
			bool alloc_ovf = false;

			u32 tsg_eng_type = 0u;
			for (tk = 0; tk < ARRAY_SIZE(m->tsgs); tk++) {
				if (m->tsgs[tk].active &&
				    m->tsgs[tk].hc == info->hc &&
				    m->tsgs[tk].ho == info->hp) {
					ch_h_dev = m->tsgs[tk].hp;
					tsg_eng_type = m->tsgs[tk].eng_type;
					break;
				}
			}
			/* Snapshot pinned sysmem descriptor ranges under pin_lock (lock order
			 * chan_lock -> pin_lock) BEFORE publishing ch->active=true, and keep
			 * rpc_alloc_inflight=true until AFTER ch->active=true is visible so
			 * there is zero unguarded handoff gap (Astra R7 #10). */
			u64 tx_host_dmas[2] = { 0, 0 };
			u32 tx_host_cnt = 0;

			mutex_lock(&m->pin_lock);
			alloc_cnt = min_t(u32, m->rpc_alloc_pin_cnt,
					  ARRAY_SIZE(ch->ctrl_sys_ranges));
			for (ri = 0; ri < alloc_cnt; ri++) {
				alloc_lo[ri] = m->rpc_alloc_pin_lo[ri];
				alloc_hi[ri] = m->rpc_alloc_pin_hi[ri];
			}
			alloc_ovf = m->rpc_alloc_pin_ovf;
			tx_host_cnt = min_t(u32, m->rpc_alloc_host_inst_cnt,
					    ARRAY_SIZE(tx_host_dmas));
			for (ri = 0; ri < tx_host_cnt; ri++)
				tx_host_dmas[ri] = m->rpc_alloc_host_inst_dma[ri];
			m->rpc_alloc_host_inst_cnt = 0u;
			mutex_unlock(&m->pin_lock);

			void *host_inst_cpu = NULL;
			size_t host_inst_sz = 0;
			u64 host_ramfc_dma = 0;

			if (info->host_inst_dma)
				host_inst_cpu = mdev_find_contig_cpu_by_dma(m, info->host_inst_dma,
									    &host_inst_sz);
			for (ri = 0; ri < tx_host_cnt; ri++) {
				if (tx_host_dmas[ri] && tx_host_dmas[ri] != info->host_inst_dma) {
					host_ramfc_dma = tx_host_dmas[ri];
					break;
				}
			}

			down_write(&m->inst_wr_sem);
			spin_lock_irqsave(&m->pdb_lock, pflags);
			prev_submit = ch->submit;
			memset(ch, 0, sizeof(*ch));
			ch->submit = prev_submit;
			(void)vgpu_chan_submit_begin_prepare(&ch->submit, ++m->chan_inc_gen);
			ch->is_phys_ce = (info->is_shadowed != 0u);
			ch->is_shadowed = (info->is_shadowed != 0u);
			ch->shadow = (struct vgpu_ce_shadow_chan *)(uintptr_t)info->shadow_hdl;
			ch->hw_inst_cpu = host_inst_cpu;
			ch->hw_inst_dma = (dma_addr_t)info->host_inst_dma;
			ch->hw_inst_sz = host_inst_sz;
			ch->hw_ramfc_dma = (dma_addr_t)host_ramfc_dma;
			if (ch->shadow) {
				ch->shadow->owner_vm_gen = m->generation;
				ch->shadow->owner_root = info->hc;
				ch->shadow->owner_host_root = info->host_hc;
				ch->shadow->owner_h_obj = info->ho;
				ch->shadow->fw_unresolved = false;
			}
			ch->hc = info->hc;
			ch->hp = info->hp;
			ch->h_dev = ch_h_dev;
			ch->ho = info->ho;
			ch->flags = info->flags;
			ch->h_vaspace = info->h_vaspace;
			ch->cid = info->cid;
			ch->eng_type = info->eng_type ? info->eng_type : tsg_eng_type;
			ch->gp_offset = info->gp_offset;
			ch->gp_entries = info->gp_entries;
			ch->inst_base = info->inst_base;
			ch->inst_is_sys = (info->inst_is_sys != 0u);
			ch->errn_base = info->errn_base;
			ch->errn_is_sys = (info->errn_is_sys != 0u);
			ch->userd_base = info->userd_base;
			/* On sysmem/0FB channels (virtio-iommu), userd_base is the exact
			 * channel USERD IOVA; adding (upg << 12) would alias an unrelated
			 * adjacent IOVA page and cause spurious dma_unmap preemptions. */
			ch->userd_alt = info->userd_is_sys ? 0ULL
				: ((info->userd_base & ~0xfffULL) +
				   ((u64)upg << 12) + ((u64)uidx * 0x200ULL));
			ch->userd_is_sys = (info->userd_is_sys != 0u);
			ch->ctrl_sys_cnt = alloc_cnt;
			for (ri = 0; ri < alloc_cnt; ri++) {
				ch->ctrl_sys_ranges[ri].lo = alloc_lo[ri];
				ch->ctrl_sys_ranges[ri].hi = alloc_hi[ri];
			}
			ch->ctrl_sys_overflow = alloc_ovf;
			/* Inherit any direct SYS ranges already promoted onto the parent TSG. */
			if (ch->hp != 0u) {
				u32 tk;
				for (tk = 0; tk < ARRAY_SIZE(m->tsgs); tk++) {
					if (m->tsgs[tk].active && m->tsgs[tk].hc == ch->hc &&
					    m->tsgs[tk].ho == ch->hp) {
						if (m->tsgs[tk].ctrl_sys_cnt > 0u ||
						    m->tsgs[tk].ctrl_sys_overflow)
							mdev_chan_append_ctrl_sys_ranges_locked(
								ch,
								m->tsgs[tk].ctrl_sys_lo,
								m->tsgs[tk].ctrl_sys_hi,
								m->tsgs[tk].ctrl_sys_cnt,
								m->tsgs[tk].ctrl_sys_overflow);
						break;
					}
				}
			}
			ch->ce_addr_domain_flags = 0u;
			if (ch->is_phys_ce ||
			    (ch->eng_type >= 0x09u && ch->eng_type <= 0x12u) ||
			    (ch->eng_type >= 0x34u && ch->eng_type <= 0x3du)) {
				ch->is_ce_chan = true;
				ch->ce_subch_mask = BIT(4) | BIT(0);
			} else if (ch->eng_type >= 0x13u && ch->eng_type <= 0x1au) {
				ch->is_nvdec_chan = true;
			} else if ((ch->eng_type >= 0x1bu && ch->eng_type <= 0x1du) ||
				   (mdev_is_v3(m) && ch->eng_type == 0x3fu)) {
				ch->is_nvenc_chan = true;
			}
			ch->ce_guard_rejected = false;
			ch->inst_verify_gen = 1u;
			ch->inst_verified_gen = 0u;
			ch->active = true;
			if (k + 1u > m->chan_hi_water)
				m->chan_hi_water = k + 1u;
			if (!ch->inst_is_sys && ch->inst_base) {
				if (m->pending_inst_base == ch->inst_base) {
					pre_prot_ok = m->pending_inst_protected;
					m->pending_inst_base = 0ULL;
					m->pending_inst_tx_id = 0ULL;
					m->pending_inst_root = 0u;
					m->pending_inst_ho = 0u;
					m->pending_inst_protected = false;
				}
				ch->inst_protected = pre_prot_ok;
				set_bit((unsigned long)((ch->inst_base >> 12) & 0xfffULL),
					m->inst_pdb_bloom);
				set_bit((unsigned long)(((ch->inst_base + 0xfffULL) >> 12) & 0xfffULL),
					m->inst_pdb_bloom);
			}
			/* If this channel joins a TSG, GSP-RM may update sibling channels'
			 * NV_RAMIN_SC_PAGE_DIR_BASE(0..63); re-sync their mirrored PDBs once. */
			if (ch->hp && ch->hp != ch->h_dev) {
				u32 si;
				for (si = 0; si < m->chan_hi_water; si++) {
					struct vgpu_guest_chan *s = &m->chans[si];
					if (s != ch && s->active &&
					    s->hc == ch->hc && s->hp == ch->hp)
						s->inst_verify_gen++;
				}
			}
			spin_unlock_irqrestore(&m->pdb_lock, pflags);
			up_write(&m->inst_wr_sem);
			/* Handoff complete: ch->active=true with ctrl_sys_ranges is now visible
			 * under chan_lock, so commit channel bounce ownership, mark committed,
			 * and clear rpc_alloc_inflight atomically under chan_lock -> pin_lock. */
			mutex_lock(&m->pin_lock);
			mdev_commit_rpc_bounces_locked(m, m->rpc_alloc_tx_id);
			m->rpc_alloc_committed = true;
			if (m->rpc_adm) {
				(void)vgpu_rpc_adm_end_alloc(m->rpc_adm, m->rpc_alloc_tx_id);
				mdev_rpc_adm_sync_mask_locked(m);
			}
			mutex_unlock(&m->pin_lock);
			bound_ch = ch;
			break;
		}
	}
	mutex_unlock(&m->chan_lock);

	if (bound_ch) {
		int prot_rc = pre_prot_ok ? 0 : -1;

		if (!info->inst_is_sys && info->inst_base && !pre_prot_ok)
			prot_rc = mdev_protect_inst_base_ptes(m, info->inst_base);
		mutex_lock(&m->chan_lock);
		if (bound_ch->active) {
			if (prot_rc == 0)
				bound_ch->inst_protected = true;
			mdev_query_and_bind_token(m, bound_ch, info->host_hc);
		}
		mutex_unlock(&m->chan_lock);
		atomic_set(&m->pt_vram_dirty, 1);
	}
}

static void mdev_rpc_alloc_tsg_commit_cb(void *vctx, uint32_t hc, uint32_t hp,
					 uint32_t ho, uint32_t eng_type)
{
	struct vgpu_rs_mdev *m = vctx;
	u32 tk;

	mutex_lock(&m->chan_lock);
	for (tk = 0; tk < ARRAY_SIZE(m->tsgs); tk++) {
		if (!m->tsgs[tk].active) {
			m->tsgs[tk].hc = hc;
			m->tsgs[tk].hp = hp;
			m->tsgs[tk].ho = ho;
			m->tsgs[tk].eng_type = eng_type;
			m->tsgs[tk].dup_shared = false;
			m->tsgs[tk].ctrl_sys_cnt = 0u;
			m->tsgs[tk].ctrl_sys_overflow = false;
			m->tsgs[tk].active = true;
			break;
		}
	}
	mutex_unlock(&m->chan_lock);
}

static uint32_t mdev_rpc_alloc_engine_pre_cb(void *vctx, uint32_t hc, uint32_t hp,
					     uint32_t ho, uint32_t hcls)
{
	struct vgpu_rs_mdev *m = vctx;
	bool is_gemul = false;
	u32 ck;

	mutex_lock(&m->chan_lock);
	for (ck = 0; ck < ARRAY_SIZE(m->chans); ck++) {
		if (m->chans[ck].active && m->chans[ck].is_golden_emul &&
		    m->chans[ck].hc == hc && m->chans[ck].ho == hp) {
			is_gemul = true;
			break;
		}
	}
	mutex_unlock(&m->chan_lock);
	if (is_gemul) {
		m->emul_golden_hc = hc;
		m->emul_golden_ho = ho;
		return VGPU_RPC_ENGINE_EMULATED_GOLDEN;
	}
	/* Sync VAS before forwarding engine ALLOC, but do NOT mutate channel
	 * engine capability flags or ce_subch_mask until firmware confirms
	 * ALLOC succeeded in mdev_rpc_alloc_engine_post_cb (Astra #12). */
	mdev_sync_all_vas(m);
	return VGPU_RPC_ENGINE_FORWARD;
}

static void mdev_rpc_alloc_engine_post_cb(void *vctx, uint32_t hc, uint32_t hp,
					  uint32_t host_hc, uint32_t hcls)
{
	struct vgpu_rs_mdev *m = vctx;
	u32 ck;

	/* Commit channel engine binding ONLY after firmware confirmed ALLOC
	 * succeeded (Astra Review Finding #12), using Verus-proved profile class kinds. */
	mutex_lock(&m->chan_lock);
	for (ck = 0; ck < ARRAY_SIZE(m->chans); ck++) {
		u32 akind;
		if (!m->chans[ck].active || m->chans[ck].hc != hc || m->chans[ck].ho != hp)
			continue;
		akind = vgpu_profile_alloc_kind_v1(m->parent->chip.profile_id, hcls);
		if (akind == VGPU_ALLOC_KIND_ENGINE_CE) {
			m->chans[ck].is_ce_chan = true;
			m->chans[ck].ce_subch_mask |= BIT(4);
			if (!m->chans[ck].has_gr_obj)
				m->chans[ck].ce_subch_mask |= BIT(0);
		} else if (akind == VGPU_ALLOC_KIND_ENGINE_GR) {
			m->chans[ck].has_gr_obj = true;
			m->chans[ck].ce_subch_mask &= ~BIT(0);
		} else if (akind == VGPU_ALLOC_KIND_ENGINE_NVDEC) {
			m->chans[ck].is_nvdec_chan = true;
		} else if (akind == VGPU_ALLOC_KIND_ENGINE_NVENC) {
			m->chans[ck].is_nvenc_chan = true;
		}
		if (akind == VGPU_ALLOC_KIND_ENGINE_CE ||
		    akind == VGPU_ALLOC_KIND_ENGINE_GR ||
		    akind == VGPU_ALLOC_KIND_ENGINE_NVDEC ||
		    akind == VGPU_ALLOC_KIND_ENGINE_NVENC) {
			unsigned long pflags;

			spin_lock_irqsave(&m->pdb_lock, pflags);
			m->chans[ck].inst_verify_gen++;
			spin_unlock_irqrestore(&m->pdb_lock, pflags);
			atomic_set(&m->pt_vram_dirty, 1);
			m->chans[ck].token_engine_bound = false;
			if (mdev_query_and_bind_token_force(m, &m->chans[ck], host_hc, true))
				m->chans[ck].token_engine_bound = true;
		}
		break;
	}
	mutex_unlock(&m->chan_lock);

	if (((mdev_is_v3(m) && (hcls == 0xcd97u || hcls == 0xce97u)) ||
	     (m->parent->chip.profile_id == VGPU_PROFILE_AD102_RTX4090 && hcls == 0xc997u) ||
	     (m->parent->chip.profile_id == VGPU_PROFILE_GA102_RTX3090 && hcls == 0xc797u) ||
	     (m->parent->chip.profile_id == VGPU_PROFILE_TU102_RTX2080TI && hcls == 0xc597u)) &&
	    hp == 0xbaba0045u) {
		struct vgpu_rs_dev *d = m->parent;
		u32 gk, expected_cnt = 0u, ok_cnt = 0u;
		bool all_ok = true;

		mutex_lock(&d->golden_lock);
		if (!d->golden_ctx_done && !d->golden_quarantined &&
		    m->vm_id != 0u && d->golden_owner_vm_id == m->vm_id &&
		    d->golden_owner_gen == m->generation) {
			/* Only capture bid 10 (GLOBAL_BUNDLE_CB) and bid 11 (GLOBAL_PAGEPOOL);
			 * bid 9 (PRIV_ACCESS_MAP) is zero on GA102 570.144 and never replayed. */
			for (gk = 1u; gk < 3u; gk++) {
				u64 sz = d->golden_bufs[gk].sz;
				u32 nz = 0, w;
				u32 *dw;
				bool read_ok = false;

				if (!sz || sz > (2ULL << 20) || !d->golden_bufs[gk].gpa) {
					all_ok = false;
					continue;
				}
				expected_cnt++;
				kvfree(d->golden_bufs[gk].data);
				d->golden_bufs[gk].data = NULL;
				d->golden_bufs[gk].snap_len = 0;
				d->golden_bufs[gk].nz_dw = 0;
				d->golden_bufs[gk].data = kvzalloc(sz, GFP_KERNEL);
				if (!d->golden_bufs[gk].data) {
					all_ok = false;
					continue;
				}
				dw = (u32 *)d->golden_bufs[gk].data;
				/* Snapshot EXCLUSIVELY from PF-owned capture buffers unmapped from
				 * VM 1 (zero guest provenance, Astra Round-2 #11), then mirror the
				 * firmware-written template back to VM 1's guest buffer. */
				if (d->golden_bufs[gk].is_sys && d->golden_bufs[gk].pf_cpu &&
				    d->golden_bufs[gk].pf_sz == (size_t)sz) {
					memcpy(d->golden_bufs[gk].data, d->golden_bufs[gk].pf_cpu, sz);
					read_ok = true;
				} else if (!d->golden_bufs[gk].is_sys && d->golden_bufs[gk].pf_vram_pa &&
					   d->golden_bufs[gk].pf_sz == (size_t)sz) {
					if (vgpu_rs_phys_vram_rw(d,
								 d->golden_bufs[gk].pf_vram_pa,
								 d->golden_bufs[gk].data,
								 sz, false) == 0)
						read_ok = true;
				}
				if (read_ok) {
					for (w = 0; w < sz / 4u; w++)
						if (dw[w])
							nz++;
				}
				if (read_ok && nz > 0u) {
					if (mdev_guest_mem_rw(m, d->golden_bufs[gk].gpa,
							      d->golden_bufs[gk].is_sys,
							      d->golden_bufs[gk].data,
							      sz, true) != 0) {
						all_ok = false;
						kvfree(d->golden_bufs[gk].data);
						d->golden_bufs[gk].data = NULL;
						continue;
					}
					d->golden_bufs[gk].snap_len = (size_t)sz;
					d->golden_bufs[gk].nz_dw = nz;
					ok_cnt++;
					pr_info("vgpu_rs[vm%u]: snapshotted PF-owned golden bid=%u sz=0x%llx nz_dw=%u\n",
						m->vm_id, d->golden_bufs[gk].bid, sz, nz);
				} else {
					kvfree(d->golden_bufs[gk].data);
					d->golden_bufs[gk].data = NULL;
					d->golden_bufs[gk].snap_len = 0;
					d->golden_bufs[gk].nz_dw = 0;
					all_ok = false;
				}
			}
			/* Publish golden cache ONLY when BOTH bid 10 & 11 succeeded (Astra #11).
			 * On failure after PROMOTE_CTX ran on firmware, quarantine PF buffers
			 * until unload rather than freeing firmware-visible DMA (Astra R3 #11). */
			if (all_ok && expected_cnt == 2u && ok_cnt == 2u &&
			    d->golden_bufs[1].snap_len > 0 && d->golden_bufs[2].snap_len > 0) {
				d->golden_ctx_done = true;
			} else {
				pr_warn("vgpu_rs[vm%u]: incomplete PF golden snapshot (ok=%u/%u) — quarantining PF buffers until unload\n",
					m->vm_id, ok_cnt, expected_cnt);
				d->golden_quarantined = true;
			}
		}
		mutex_unlock(&d->golden_lock);
	}
}

static uint32_t mdev_rpc_sgl_acquire_cb(void *vctx, uint32_t cmd)
{
	struct vgpu_rs_mdev *m = vctx;
	struct vgpu_rs_dev *d = m->parent;
	struct vgpu_singleton_slot *slot = (cmd == 0x20800afeu) ? &d->sgl_0afe : &d->sgl_0a9f;
	u32 waits;

	for (waits = 0; waits < 1000u; waits++) {
		mutex_lock(&d->singleton_lock);
		if (slot->state == VGPU_SGL_ACTIVE) {
			mutex_unlock(&d->singleton_lock);
			return VGPU_RPC_SGL_EMULATE_OK;
		}
		if (slot->state == VGPU_SGL_UNCLAIMED) {
			slot->state = VGPU_SGL_PENDING;
			slot->owner_vm_id = m->vm_id;
			slot->owner_gen = m->generation;
			mutex_unlock(&d->singleton_lock);
			return VGPU_RPC_SGL_CLAIMED;
		}
		if (slot->state == VGPU_SGL_QUARANTINED) {
			mutex_unlock(&d->singleton_lock);
			return VGPU_RPC_SGL_FAIL_BUSY;
		}
		mutex_unlock(&d->singleton_lock);
		usleep_range(2000, 5000);
	}
	return VGPU_RPC_SGL_FAIL_BUSY;
}

static void mdev_rpc_sgl_finish_cb(void *vctx, uint32_t cmd, uint32_t transport_ok,
				   uint32_t ctrl_status)
{
	struct vgpu_rs_mdev *m = vctx;
	struct vgpu_rs_dev *d = m->parent;
	struct vgpu_singleton_slot *slot = (cmd == 0x20800afeu) ? &d->sgl_0afe : &d->sgl_0a9f;

	mutex_lock(&d->singleton_lock);
	if (m->vm_id != 0u && slot->owner_vm_id == m->vm_id &&
	    slot->owner_gen == m->generation && slot->state == VGPU_SGL_PENDING) {
		if (!transport_ok) {
			slot->state = VGPU_SGL_QUARANTINED;
		} else if (ctrl_status == 0u) {
			slot->state = VGPU_SGL_ACTIVE;
		} else {
			slot->state = VGPU_SGL_UNCLAIMED;
			slot->owner_vm_id = 0;
			slot->owner_gen = 0;
		}
	}
	mutex_unlock(&d->singleton_lock);
}

static uint32_t mdev_rpc_vas_copy_cb(void *vctx, uint64_t va_lo,
				     struct vgpu_vas_reserve_level *levels, uint32_t cnt)
{
	struct vgpu_rs_mdev *m = vctx;
	struct vgpu_pt_node *nodes[5] = { NULL };
	bool is_v3 = mdev_is_v3(m);
	u32 max_cnt = is_v3 ? 5u : 4u;
	bool ok = true;
	u32 k, prev;

	if (cnt == 0u || cnt > max_cnt)
		return 0u;
	/* Pre-validate ALL level descriptors before acquiring or mutating any
	 * mirror page-table node: strictly adjacent page_shifts (47->38->29->21
	 * on GA102 V2, 56->47->38->29->21 on GB202 V3), full-width apertures,
	 * and properly aligned guest PAs (Astra PR #4 Round-3/4/5). */
	for (k = 0; k < cnt; k++) {
		u8 ps = levels[k].page_shift;
		u32 ap = levels[k].ap;
		u64 pa = levels[k].pa;
		u64 align_mask = is_v3 ? ((ps == 56u) ? 0xfULL : 0xfffULL)
				       : ((ps == 47u) ? 0x1fULL : 0xfffULL);

		if (is_v3) {
			if (ps != 56u && ps != 47u && ps != 38u && ps != 29u && ps != 21u)
				return 0u;
		} else {
			if (ps != 47u && ps != 38u && ps != 29u && ps != 21u)
				return 0u;
		}
		if (k > 0u) {
			u8 prev_ps = levels[k - 1u].page_shift;
			bool adj = (prev_ps == 47u && ps == 38u) ||
				   (prev_ps == 38u && ps == 29u) ||
				   (prev_ps == 29u && ps == 21u) ||
				   (is_v3 && prev_ps == 56u && ps == 47u);
			if (!adj)
				return 0u;
		}
		if (ap != 1u && ap != 4u && ap != 5u)
			return 0u;
		if (ap == 1u) {
			if (pa >= m->slice.size || (pa & align_mask) != 0ULL)
				return 0u;
		} else {
			if (pa == 0ULL || (pa & align_mask) != 0ULL)
				return 0u;
		}
	}
	mutex_lock(&m->pt_lock);
	for (k = 0; k < cnt; k++) {
		u8 ps = levels[k].page_shift;
		u8 lvl = (ps == 56u) ? 6u : (ps == 47u) ? 3u : (ps == 38u) ? 2u : (ps == 29u) ? 1u : 0u;
		u8 node_lvl = is_v3 ? vgpu_vas_mirror_node_level_v3(va_lo, lvl)
				    : vgpu_vas_mirror_node_level_v1(va_lo, lvl);
		bool is_sys = (levels[k].ap == 4u || levels[k].ap == 5u);
		struct vgpu_pt_node *nd = mdev_pt_get_or_alloc(m, levels[k].pa, is_sys, node_lvl);

		if (!nd) {
			ok = false;
			break;
		}
		for (prev = 0; prev < k; prev++) {
			if (nodes[prev] == nd) {
				ok = false;
				break;
			}
		}
		if (!ok)
			break;
		nodes[k] = nd;
	}
	if (ok) {
		bool any_multi = false;
		for (k = 0; k < cnt; k++) {
			struct vgpu_pt_node *nd = nodes[k];

			memset(nd->cpu, 0, 4096);
			nd->gcopy_valid = false;
			nd->dirty = true;
			nd->child_dirty = true;
			nd->hash_valid = false;
			nd->reserved_slot = -1;
			nd->reserved_slot_host_owned = false;
			if (mdev_propagate_child_dirty(nd))
				any_multi = true;
			levels[k].pa = (u64)nd->dma;
			levels[k].ap = 4u; /* GMMU_APERTURE_SYS_COH */
		}
		if (any_multi)
			mdev_broadcast_dir_dirty_locked(m);
		m->vas_fast_epoch++;
		WRITE_ONCE(m->pt_mirror_gen, m->pt_mirror_gen + 1ULL);
		for (k = 0; k + 1u < cnt; k++) {
			u8 ps = levels[k].page_shift;
			u32 mask = (ps == 21u) ? 0xffu : (is_v3 ? ((ps == 56u) ? 1u : 0x1ffu) : ((ps == 47u) ? 3u : 0x1ffu));
			u32 idx = (u32)((va_lo >> ps) & mask);
			((u64 *)nodes[k]->cpu)[idx] = is_v3
				? (0x1cULL | ((u64)nodes[k + 1u]->dma & 0x000ffffffffff000ULL))
				: mdev_encode_sys_pde4k(0ULL, nodes[k + 1u]->dma);
		}
		if (cnt > 0 && nodes[cnt - 1u]) {
			u8 ls = levels[cnt - 1u].page_shift;
			u32 lmask = (ls == 21u) ? 0xffu : (is_v3 ? ((ls == 56u) ? 1u : 0x1ffu) : ((ls == 47u) ? 3u : 0x1ffu));
			nodes[cnt - 1u]->reserved_slot = (s32)((va_lo >> ls) & lmask);
			nodes[cnt - 1u]->reserved_slot_host_owned = true;
		}
		wmb();
	}
	mutex_unlock(&m->pt_lock);
	return ok ? 1u : 0u;
}

static uint32_t mdev_rpc_golden_try_cb(void *vctx, uint32_t ch_ho,
				       const struct vgpu_promote_entry_meta *entries, uint32_t cnt)
{
	struct vgpu_rs_mdev *m = vctx;
	u32 waits, k, copied = 0, expected = 0;
	bool golden_emul = false, claimed = false, replay_ok = true;
	bool seen_b10 = false, seen_b11 = false, replay_restore_failed = false;

	struct vgpu_rs_dev *d = m->parent;

	for (waits = 0; waits < 1000u; waits++) {
		mutex_lock(&d->golden_lock);
		if (d->golden_quarantined) {
			mutex_unlock(&d->golden_lock);
			return VGPU_RPC_GOLDEN_TIMEOUT;
		}
		if (d->golden_ctx_done) {
			void *orig_save[2] = { NULL, NULL };
			u64 orig_gpa[2] = { 0, 0 };
			bool orig_sys[2] = { false, false };
			size_t orig_len[2] = { 0, 0 };
			u32 saved_cnt = 0;

			golden_emul = true;
			/* Pass 1 (Astra R2 & R3 #11): validate BOTH distinct required IDs
			 * (bid 10 & 11, no duplicates) and read/snapshot EVERY 4 KiB page of
			 * every destination BEFORE the first store so failure restores 100%. */
			for (k = 0; k < cnt; k++) {
				u16 bid = entries[k].bid;
				if (bid == 10u || bid == 11u) {
					u32 idx = bid - 9u;
					bool is_sys = ((entries[k].pattr & 0x3u) != 0u);
					void *sb;

					if (bid == 10u) {
						if (seen_b10)
							replay_ok = false;
						seen_b10 = true;
					} else {
						if (seen_b11)
							replay_ok = false;
						seen_b11 = true;
					}
					expected++;
					if (!entries[k].gpa || !entries[k].esz ||
					    entries[k].gpa + entries[k].esz < entries[k].gpa ||
					    !d->golden_bufs[idx].data ||
					    d->golden_bufs[idx].nz_dw == 0u ||
					    d->golden_bufs[idx].snap_len != (size_t)entries[k].esz ||
					    saved_cnt >= 2u) {
						replay_ok = false;
						break;
					}
					if (!is_sys &&
					    (entries[k].gpa + entries[k].esz > m->slice.size ||
					     !mdev_slice_lease_valid(m))) {
						replay_ok = false;
						break;
					}
					sb = kvmalloc((size_t)entries[k].esz, GFP_KERNEL);
					if (!sb ||
					    mdev_guest_mem_rw(m, entries[k].gpa, is_sys,
							      sb, (size_t)entries[k].esz, false) != 0) {
						kvfree(sb);
						replay_ok = false;
						break;
					}
					orig_save[saved_cnt] = sb;
					orig_gpa[saved_cnt] = entries[k].gpa;
					orig_sys[saved_cnt] = is_sys;
					orig_len[saved_cnt] = (size_t)entries[k].esz;
					saved_cnt++;
				}
			}
			if (!seen_b10 || !seen_b11 || expected != 2u)
				replay_ok = false;
			/* Pass 2: perform stores ONLY when Pass 1 read/validated all pages;
			 * roll back BOTH the failing destination (may have partially written)
			 * and every prior written destination on failure, quarantining if any
			 * restore fails (Astra R3 #11 & R4 #11). */
			if (replay_ok) {
				u32 widx = 0;
				for (k = 0; k < cnt; k++) {
					u16 bid = entries[k].bid;
					if (bid == 10u || bid == 11u) {
						u32 idx = bid - 9u;
						if (mdev_guest_mem_rw(m, entries[k].gpa,
								      (entries[k].pattr & 0x3u) != 0u,
								      d->golden_bufs[idx].data,
								      d->golden_bufs[idx].snap_len, true) == 0) {
							copied++;
							widx++;
						} else {
							u32 rj;
							for (rj = min_t(u32, widx + 1u, saved_cnt); rj-- > 0u; ) {
								if (!orig_save[rj] ||
								    mdev_guest_mem_rw(m, orig_gpa[rj], orig_sys[rj],
										      orig_save[rj], orig_len[rj], true) != 0)
									replay_restore_failed = true;
							}
							replay_ok = false;
							break;
						}
					}
				}
			}
			kvfree(orig_save[0]);
			kvfree(orig_save[1]);
			mutex_unlock(&d->golden_lock);
			break;
		}
		if (d->golden_owner_vm_id == 0u ||
		    (d->golden_owner_vm_id == m->vm_id && d->golden_owner_gen == m->generation)) {
			bool any_fw_vis = false;
			u32 gk;

			if (d->golden_owner_vm_id == 0u) {
				mdev_golden_reset_unlocked(d, false);
			} else {
				for (gk = 0; gk < 3u; gk++) {
					if (d->golden_bufs[gk].fw_visible &&
					    (d->golden_bufs[gk].pf_cpu || d->golden_bufs[gk].pf_vram_pa)) {
						any_fw_vis = true;
						break;
					}
				}
			}
			if (any_fw_vis) {
				/* Same VM already submitted firmware-visible capture buffers that
				 * have not completed yet: refuse overlapping capture (Astra R4 #11). */
				mutex_unlock(&d->golden_lock);
				return VGPU_RPC_GOLDEN_TIMEOUT;
			}
			d->golden_owner_vm_id = m->vm_id;
			d->golden_owner_gen = m->generation;
			claimed = true;
			mutex_unlock(&d->golden_lock);
			break;
		}
		mutex_unlock(&d->golden_lock);
		usleep_range(3000, 5000);
	}
	if (replay_restore_failed) {
		pr_err("vgpu_rs[vm%u]: golden PROMOTE_CTX replay rollback FAILED — quarantining VM\n",
		       m->vm_id);
		mutex_lock(&m->chan_lock);
		m->teardown_quarantined = true;
		mutex_unlock(&m->chan_lock);
	}
	if (!golden_emul && !claimed)
		return VGPU_RPC_GOLDEN_TIMEOUT;
	if (golden_emul) {
		/* Never report emulated golden success after missing or failed copy (Astra #11). */
		if (!replay_ok || !seen_b10 || !seen_b11 || copied != 2u) {
			pr_warn("vgpu_rs[vm%u]: golden PROMOTE_CTX replay failed (copied=%u/%u b10=%d b11=%d)\n",
				m->vm_id, copied, expected, seen_b10, seen_b11);
			return VGPU_RPC_GOLDEN_TIMEOUT;
		}
		mutex_lock(&m->chan_lock);
		for (k = 0; k < ARRAY_SIZE(m->chans); k++) {
			if (m->chans[k].active && m->chans[k].ho == ch_ho)
				m->chans[k].is_golden_emul = true;
		}
		mutex_unlock(&m->chan_lock);
		pr_info("vgpu_rs[vm%u]: emulated golden PROMOTE_CTX ho=0x%x (copied %u PF-owned global bufs)\n",
			m->vm_id, ch_ho, copied);
		return VGPU_RPC_GOLDEN_EMULATED_OK;
	}
	return VGPU_RPC_GOLDEN_PROCEED;
}

/* Allocate a PF-owned capture buffer (unmapped from VM 1!) for golden bid 10/11
 * and return its physical address in *out_pf_pa so GSP-RM writes directly to
 * PF-owned memory with zero guest provenance (Astra R2 #11 & R3 #11).
 * Rejects duplicate allocations for the same bid rather than freeing live DMA. */
static int32_t mdev_rpc_golden_rec_cb(void *vctx, uint16_t bid, uint32_t is_sys,
				      uint64_t gpa, uint64_t hdma, uint64_t sz,
				      uint64_t *out_pf_pa)
{
	struct vgpu_rs_mdev *m = vctx;
	struct vgpu_rs_dev *d = m->parent;
	u32 idx;
	int32_t rc = 0;

	if (out_pf_pa)
		*out_pf_pa = 0ULL;
	if (bid != 10u && bid != 11u)
		return 0;
	idx = bid - 9u;
	mutex_lock(&d->golden_lock);
	if (d->golden_quarantined) {
		rc = -EIO;
		goto out_unlock;
	}
	if (!d->golden_ctx_done && m->vm_id != 0u &&
	    d->golden_owner_vm_id == m->vm_id && d->golden_owner_gen == m->generation) {
		if (!sz || sz > (2ULL << 20)) {
			rc = -EINVAL;
			goto out_unlock;
		}
		/* Never free a previously recorded PF capture buffer for the same bid
		 * (prevents DMA UAF if a duplicate descriptor ever reached capture, Astra R3 #11). */
		if (d->golden_bufs[idx].pf_cpu != NULL || d->golden_bufs[idx].pf_vram_pa != 0ULL) {
			rc = -EEXIST;
			goto out_unlock;
		}

		if (is_sys != 0u) {
			dma_addr_t pfdma = 0;
			void *pfcpu = dma_alloc_coherent(&d->pdev->dev, (size_t)sz,
							 &pfdma, GFP_KERNEL);
			if (!pfcpu) {
				rc = -ENOMEM;
				goto out_unlock;
			}
			memset(pfcpu, 0, (size_t)sz);
			d->golden_bufs[idx].pf_cpu = pfcpu;
			d->golden_bufs[idx].pf_dma = pfdma;
			d->golden_bufs[idx].pf_sz = (size_t)sz;
			if (out_pf_pa)
				*out_pf_pa = (u64)pfdma;
		} else {
			u64 pf_vram;
			if (!d->golden_vram_pa || d->golden_vram_size < (6ULL << 20)) {
				rc = -ENOMEM;
				goto out_unlock;
			}
			pf_vram = d->golden_vram_pa + ((u64)idx * (2ULL << 20));
			if (vgpu_rs_phys_vram_zero(d, pf_vram, sz) != 0) {
				rc = -EIO;
				goto out_unlock;
			}
			d->golden_bufs[idx].pf_vram_pa = pf_vram;
			d->golden_bufs[idx].pf_sz = (size_t)sz;
			if (out_pf_pa)
				*out_pf_pa = pf_vram;
		}
		d->golden_bufs[idx].bid = bid;
		d->golden_bufs[idx].is_sys = (is_sys != 0u);
		d->golden_bufs[idx].gpa = gpa;
		d->golden_bufs[idx].host_dma = hdma;
		d->golden_bufs[idx].sz = sz;
	}
out_unlock:
	mutex_unlock(&d->golden_lock);
	return rc;
}

static void mdev_rpc_golden_abort_cb(void *vctx, uint32_t firmware_visible)
{
	struct vgpu_rs_mdev *m = vctx;
	struct vgpu_rs_dev *d = m->parent;

	if (firmware_visible != 0u) {
		mutex_lock(&m->pin_lock);
		if (m->rpc_ctrl_bounce_pre_submit_canceled) {
			firmware_visible = 0u;
			m->rpc_ctrl_bounce_pre_submit_canceled = false;
		}
		mutex_unlock(&m->pin_lock);
	}
	mutex_lock(&d->golden_lock);
	if (!d->golden_ctx_done && m->vm_id != 0u &&
	    d->golden_owner_vm_id == m->vm_id && d->golden_owner_gen == m->generation) {
		if (firmware_visible != 0u) {
			u32 gk;
			/* Request was already sent to GSP-RM: mark all allocated capture slots
			 * firmware-visible and quarantine until confirmed FW stop (Astra R4 #11). */
			for (gk = 0; gk < 3u; gk++) {
				if (d->golden_bufs[gk].pf_cpu || d->golden_bufs[gk].pf_vram_pa)
					d->golden_bufs[gk].fw_visible = true;
			}
			d->golden_quarantined = true;
			pr_warn("vgpu_rs[vm%u]: PROMOTE_CTX failed/ambiguous after firmware submit — quarantining PF golden buffers until confirmed FW stop\n",
				m->vm_id);
		} else {
			/* Never free any slot previously marked firmware-visible by an earlier
			 * request (Astra R4 #11). */
			mdev_golden_reset_unlocked(d, false);
		}
	}
	mutex_unlock(&d->golden_lock);
}

static void mdev_rpc_sync_vas_cb(void *vctx, uint32_t mark_bar1_pts_dirty)
{
	struct vgpu_rs_mdev *m = vctx;

	if (mark_bar1_pts_dirty)
		mdev_mark_bar1_mapped_pts_dirty(m);
	mdev_sync_all_vas(m);
}

static void mdev_rpc_query_unbound_cb(void *vctx)
{
	struct vgpu_rs_mdev *m = vctx;

	mutex_lock(&m->chan_lock);
	mdev_query_all_unbound_tokens(m, true);
	mutex_unlock(&m->chan_lock);
}

static uint32_t mdev_rpc_bind_work_tok_cb(void *vctx, uint32_t hc, uint32_t ho,
					  uint32_t host_tok, uint32_t *out_guest_tok)
{
	struct vgpu_rs_mdev *m = vctx;
	u32 k, guest_tok = host_tok;
	bool found = false;
	bool bound = false;

	mutex_lock(&m->chan_lock);
	for (k = 0; k < ARRAY_SIZE(m->chans); k++) {
		if (m->chans[k].active && m->chans[k].hc == hc && m->chans[k].ho == ho) {
			struct vgpu_guest_chan *ch = &m->chans[k];
			u32 raw_rl = 0u;
			bool need_rl_policy = false;
			u32 old_gtok, old_htok;
			bool had_old = false;
			int irc;
			found = true;
			if (mdev_is_v3(m) && (host_tok & 0xff80f000u) != 0x40000000u) {
				if (host_tok >= 4096u ||
				    !mdev_gb202_eng_to_runlist(ch->eng_type, ch->has_gr_obj, &raw_rl))
					break;
				host_tok = 0x40000000u | (raw_rl << 16) | (host_tok & 0xfffu);
				need_rl_policy = true;
			}
			guest_tok = vgpu_rpc_guest_work_token_v1(ch->flags, host_tok);
			if (ch->token_bound && ch->work_token == host_tok && ch->guest_token == guest_tok) {
				u32 live_host = 0u;
				int lrc;

				mutex_lock(&m->map_lock);
				lrc = vgpu_tokenmap_lookup(m->tmap, m->vm_id, m->generation,
							   guest_tok, &live_host);
				mutex_unlock(&m->map_lock);
				if (lrc == VGPU_OK && live_host == host_tok) {
					ch->token_engine_bound = true;
					mdev_patch_work_tok_notif_locked(m, ch);
					bound = true;
					break;
				}
			}
			if (need_rl_policy &&
			    vgpu_profile_engine_runlist_v1(
				    m->parent->chip.profile_id, raw_rl,
				    ch->token_bound ? 1u : 0u,
				    (ch->is_ce_chan || ch->is_phys_ce) ? 1u : 0u,
				    ch->has_gr_obj ? 1u : 0u,
				    ch->is_nvdec_chan ? 1u : 0u,
				    ch->is_nvenc_chan ? 1u : 0u) == 0u)
				break;
			old_gtok = ch->guest_token;
			old_htok = ch->work_token;
			mutex_lock(&m->map_lock);
			if (ch->token_bound) {
				u32 live_old = 0u;
				if (vgpu_tokenmap_lookup(m->tmap, m->vm_id, m->generation,
							 old_gtok, &live_old) == VGPU_OK &&
				    live_old == old_htok) {
					had_old = true;
					(void)vgpu_tokenmap_remove(m->tmap, m->vm_id, m->generation,
								   old_gtok);
				}
			}
			irc = vgpu_tokenmap_insert(m->tmap, m->vm_id, m->generation,
						   guest_tok, host_tok);
			if (irc != VGPU_OK && had_old) {
				if (vgpu_tokenmap_insert(m->tmap, m->vm_id, m->generation,
							 old_gtok, old_htok) != VGPU_OK) {
					ch->guest_token = 0u;
					ch->work_token = 0u;
					ch->token_bound = false;
					ch->token_engine_bound = false;
				}
			}
			mutex_unlock(&m->map_lock);
			if (irc == VGPU_OK) {
				ch->guest_token = guest_tok;
				ch->work_token = host_tok;
				ch->token_bound = true;
				ch->token_engine_bound = true;
				ch->token_query_failed = false;
				mdev_patch_work_tok_notif_locked(m, ch);
				bound = true;
			}
			break;
		}
	}
	mutex_unlock(&m->chan_lock);
	if (!found) {
		pr_warn("vgpu_rs[vm%u]: work_submit_token for untracked ho=0x%x ignored\n",
			m->vm_id, ho);
		return 0u;
	}
	if (!bound) {
		pr_warn("vgpu_rs[vm%u]: work_submit_token bind failed ho=0x%x host_tok=0x%x\n",
			m->vm_id, ho, host_tok);
		return 0u;
	}
	*out_guest_tok = guest_tok;
	return 1u;
}

static uint32_t mdev_rpc_free_emul_golden_cb(void *vctx, uint32_t hr, uint32_t ho)
{
	struct vgpu_rs_mdev *m = vctx;

	if (m->emul_golden_ho && hr == m->emul_golden_hc && ho == m->emul_golden_ho) {
		m->emul_golden_hc = 0;
		m->emul_golden_ho = 0;
		return 1u;
	}
	return 0u;
}

static void mdev_finalize_free_reclaim_locked(struct vgpu_rs_mdev *m,
					      u32 freed_host_cnt,
					      struct list_head *reclaim_bounces,
					      struct list_head *reclaim_aliases)
{
	u32 k;

	lockdep_assert_held(&m->chan_lock);
	if (list_empty(&m->shadow_confirmed_free) && freed_host_cnt == 0u &&
	    list_empty(reclaim_bounces) && list_empty(reclaim_aliases))
		return;
	dma_wmb();
	if (!m->teardown_quarantined &&
	    !READ_ONCE(m->parent->pf_fatal_reset) &&
	    READ_ONCE(m->parent->pf_stop_state) == VGPU_PF_STOP_RUNNING &&
	    mdev_flush_phys_mmu(m->parent) == 0) {
		if (!list_empty(&m->shadow_confirmed_free))
			mdev_dispose_confirmed_shadows_locked(m, true, true);
		for (k = 0; k < freed_host_cnt; k++)
			mdev_free_contig_by_dma(m, m->rpc_free_host_dmas[k]);
		mdev_free_contig_list(m, reclaim_bounces);
		mdev_free_alias_run_list(m, reclaim_aliases);
	} else {
		/* Retain on m->contig_list / m->alias_run_list so mdev_finalize_quarantined_close()
		 * handles isolation / quarantine ownership uniformly. */
		mdev_restore_contig_list(m, reclaim_bounces);
		mdev_restore_alias_run_list(m, reclaim_aliases);
		m->teardown_quarantined = true;
	}
}

static bool mdev_parse_ctrl_bounce_owner(const struct vgpu_rs_mdev *m,
					 const u8 *payload, size_t payload_len,
					 u32 *out_hc, u32 *out_ho)
{
	size_t ctrl_hdr = mdev_is_zero_fb(m) ? 40u : 24u;
	u32 hc, ho, cmd;

	if (payload_len < 12u)
		return false;
	hc = get_unaligned_le32(payload + 0u);
	ho = get_unaligned_le32(payload + 4u);
	cmd = get_unaligned_le32(payload + 8u);

	if (cmd == 0xa06c010au) {
		*out_hc = hc;
		*out_ho = ho;
		return true;
	}
	if (cmd == 0x2080012bu || cmd == 0x2080012du) {
		u32 p_hc = 0u, p_chc = 0u, ch_ho = 0u;
		if (payload_len >= ctrl_hdr + 20u) {
			p_hc = get_unaligned_le32(payload + ctrl_hdr + 4u);
			p_chc = get_unaligned_le32(payload + ctrl_hdr + 12u);
			ch_ho = get_unaligned_le32(payload + ctrl_hdr + 16u);
		}
		*out_hc = p_chc ? p_chc : (p_hc ? p_hc : hc);
		*out_ho = ch_ho ? ch_ho : ho;
		return true;
	}
	if ((cmd == 0x50800101u || cmd == 0x50800102u) &&
	    payload_len >= ctrl_hdr + 44u) {
		u32 icmd = get_unaligned_le32(payload + ctrl_hdr + 4u);
		if (icmd == 0x2080012bu || icmd == 0x2080012du) {
			size_t def_body = ctrl_hdr + 24u;
			u32 bhc = get_unaligned_le32(payload + def_body + 4u);
			u32 bchc = get_unaligned_le32(payload + def_body + 12u);
			u32 ch_ho = get_unaligned_le32(payload + def_body + 16u);
			*out_hc = bchc ? bchc : (bhc ? bhc : hc);
			*out_ho = ch_ho ? ch_ho : ho;
			return true;
		}
	}
	return false;
}

/* Reconcile pending channel instance reservations and untracked ambiguous ALLOC
 * state under chan_lock (never holding pin_lock/inst_wr_sem/pdb_lock on entry). */
void mdev_reconcile_untracked_alloc(struct vgpu_rs_mdev *m, u32 hr, u32 ho,
				    bool is_root_free, bool match_tx, u64 tx_id)
{
	u64 cleared_inst = 0ULL;
	u64 matched_tx = 0ULL;
	bool cleared_untracked = false;
	unsigned long pflags;

	mutex_lock(&m->pin_lock);
	if (m->rpc_adm) {
		struct vgpu_rpc_untracked ut;
		if (vgpu_rpc_adm_get_untracked(m->rpc_adm, &ut) == 1u &&
		    vgpu_rpc_adm_reconcile_untracked(m->rpc_adm, hr, ho,
						     is_root_free ? 1u : 0u,
						     match_tx ? 1u : 0u,
						     tx_id) == 1u) {
			matched_tx = ut.tx_id;
			cleared_untracked = true;
			mdev_rpc_adm_sync_mask_locked(m);
		}
	}
	mutex_unlock(&m->pin_lock);

	down_write(&m->inst_wr_sem);
	spin_lock_irqsave(&m->pdb_lock, pflags);
	if (m->pending_inst_base != 0ULL) {
		bool pmatch = match_tx
			? (m->pending_inst_tx_id == tx_id)
			: ((cleared_untracked && m->pending_inst_tx_id == matched_tx) ||
			   (is_root_free
				? (hr != 0u && m->pending_inst_root == hr)
				: (hr != 0u && ho != 0u &&
				   m->pending_inst_root == hr &&
				   m->pending_inst_ho == ho)));
		if (pmatch) {
			cleared_inst = m->pending_inst_base;
			m->pending_inst_base = 0ULL;
			m->pending_inst_tx_id = 0ULL;
			m->pending_inst_root = 0u;
			m->pending_inst_ho = 0u;
			m->pending_inst_protected = false;
		}
	}
	spin_unlock_irqrestore(&m->pdb_lock, pflags);
	up_write(&m->inst_wr_sem);
	if (cleared_inst)
		mdev_invalidate_inst_base_ptes(m, cleared_inst);
}

static void mdev_rpc_free_commit_cb(void *vctx, uint32_t hr, uint32_t hp,
				    uint32_t ho, uint32_t host_hr)
{
	struct vgpu_rs_mdev *m = vctx;
	u32 k;

	(void)hp;
	if (hr == ho) {
		u32 freed_host_cnt = 0;

		mutex_lock(&m->map_lock);
		vgpu_handlemap_remove(m->hmap, m->vm_id, m->generation, hr, NULL);
		mutex_unlock(&m->map_lock);
		mutex_lock(&m->chan_lock);
		for (k = 0; k < ARRAY_SIZE(m->root_clients); k++) {
			if (m->root_clients[k] == host_hr)
				m->root_clients[k] = 0;
		}
		for (k = 0; k < ARRAY_SIZE(m->chans); k++) {
			if (m->chans[k].active && m->chans[k].hc == hr) {
				unsigned long pflags;
				u64 freed_inst = (!m->chans[k].inst_is_sys) ? m->chans[k].inst_base : 0ULL;
				mutex_lock(&m->map_lock);
				if (m->chans[k].token_bound) {
					vgpu_tokenmap_remove(m->tmap, m->vm_id, m->generation,
							     m->chans[k].guest_token);
					vgpu_tokenmap_remove_by_host(m->tmap, m->chans[k].work_token);
					m->chans[k].token_bound = false;
				}
				mutex_unlock(&m->map_lock);
				mdev_detach_ce_pre_overlays_chan(m, k, m->chans[k].submit.incarnation);
				mutex_lock(&m->pt_lock);
				mdev_detach_chan_shadow_locked(m, &m->chans[k], true);
				mutex_unlock(&m->pt_lock);
				(void)vgpu_chan_submit_deactivate(&m->chans[k].submit);
				m->chans[k].pending_submit_seq = 0ULL;
				m->chans[k].pending_submit_canceled = false;
				down_write(&m->inst_wr_sem);
				spin_lock_irqsave(&m->pdb_lock, pflags);
				if (m->chans[k].hw_inst_dma && freed_host_cnt < ARRAY_SIZE(m->rpc_free_host_dmas))
					m->rpc_free_host_dmas[freed_host_cnt++] = (u64)m->chans[k].hw_inst_dma;
				if (m->chans[k].hw_ramfc_dma && freed_host_cnt < ARRAY_SIZE(m->rpc_free_host_dmas))
					m->rpc_free_host_dmas[freed_host_cnt++] = (u64)m->chans[k].hw_ramfc_dma;
				m->chans[k].hw_inst_cpu = NULL;
				m->chans[k].hw_inst_dma = 0;
				m->chans[k].hw_inst_sz = 0;
				m->chans[k].hw_ramfc_dma = 0;
				m->chans[k].active = false;
				m->chans[k].inst_base = 0;
				spin_unlock_irqrestore(&m->pdb_lock, pflags);
				up_write(&m->inst_wr_sem);
				if (freed_inst)
					mdev_invalidate_inst_base_ptes(m, freed_inst);
			}
		}
		for (k = 0; k < ARRAY_SIZE(m->tsgs); k++) {
			if (m->tsgs[k].active && m->tsgs[k].hc == hr) {
				m->tsgs[k].active = false;
				m->tsgs[k].dup_shared = false;
			}
		}
		if (m->set_pd_tbl)
			(void)vgpu_set_pd_purge_root(m->set_pd_tbl, hr);
		{
			struct vgpu_alloc_mem_entry *ae, *ae_tmp;
			list_for_each_entry_safe(ae, ae_tmp, &m->alloc_mem_list, lnode) {
				if (ae->hc == hr) {
					mdev_alloc_mem_remove_locked(m, ae);
					kfree(ae);
				}
			}
		}
		/* Confirmed Root FREE of `hr`: promote ONLY unresolved shadows whose
		 * owner_root matches `hr` (leaving shadows of any other root intact!). */
		{
			bool had_unres = !list_empty(&m->shadow_unresolved_free);
			bool matched_unres = false;
			if (hr != 0u) {
				struct vgpu_ce_shadow_chan *usc, *usc_tmp;
				list_for_each_entry_safe(usc, usc_tmp, &m->shadow_unresolved_free, lnode) {
					if (usc->owner_vm_gen == m->generation &&
					    (usc->owner_root == hr || usc->owner_host_root == host_hr)) {
						usc->fw_unresolved = false;
						list_move_tail(&usc->lnode, &m->shadow_confirmed_free);
						matched_unres = true;
					}
				}
			}
			if (had_unres && !matched_unres)
				vgpu_fault_note_unrelated_free(true);
		}
		{
			LIST_HEAD(reclaim_bounces);
			LIST_HEAD(reclaim_aliases);
			mdev_collect_free_bounces_locked(m, hr, ho, true, NULL, 0u, &reclaim_bounces);
			mdev_collect_free_alias_runs_locked(m, hr, ho, true, NULL, 0u, &reclaim_aliases);
			mdev_finalize_free_reclaim_locked(m, freed_host_cnt, &reclaim_bounces, &reclaim_aliases);
		}
		mdev_note_unresolved_shadow_stats_locked(m);
		/* P1-4: Clear matching untracked ALLOC and pending instance reservation on confirmed root FREE. */
		mdev_reconcile_untracked_alloc(m, hr, ho, true, false, 0ULL);
		mutex_unlock(&m->chan_lock);
	} else {
		u32 freed_host_cnt = 0;
		u32 cascade_cnt = 0;
		LIST_HEAD(reclaim_bounces);

		mutex_lock(&m->chan_lock);
		for (k = 0; k < ARRAY_SIZE(m->tsgs); k++) {
			if (m->tsgs[k].active && m->tsgs[k].hc == hr &&
			    (m->tsgs[k].ho == ho || m->tsgs[k].hp == ho)) {
				if (m->tsgs[k].ho != 0u &&
				    cascade_cnt < ARRAY_SIZE(m->rpc_free_cascade_hos))
					m->rpc_free_cascade_hos[cascade_cnt++] = m->tsgs[k].ho;
				m->tsgs[k].active = false;
				m->tsgs[k].dup_shared = false;
			}
		}
		if (m->set_pd_tbl)
			(void)vgpu_set_pd_purge_object(m->set_pd_tbl, hr, ho);
		{
			struct vgpu_alloc_mem_entry *ae;
			struct hlist_node *htmp;
			u32 hp_bkt = ((hr ^ (ho * 0x9e3779b1u)) >> 4) & 255u;

			ae = mdev_alloc_mem_find_locked(m, hr, ho);
			if (ae) {
				mdev_alloc_mem_remove_locked(m, ae);
				kfree(ae);
			}
			hlist_for_each_entry_safe(ae, htmp, &m->alloc_mem_hp_ht[hp_bkt], hp_hnode) {
				if (ae->hc == hr && ae->hp == ho) {
					mdev_alloc_mem_remove_locked(m, ae);
					kfree(ae);
				}
			}
		}
		for (k = 0; k < ARRAY_SIZE(m->chans); k++) {
			struct vgpu_guest_chan *ch = &m->chans[k];
			if (ch->active && ch->hc == hr &&
			    (ch->ho == ho || ch->hp == ho || (ch->h_dev && ch->h_dev == ho))) {
				unsigned long pflags;
				u64 freed_inst = (!ch->inst_is_sys) ? ch->inst_base : 0ULL;
				if (ch->ho != 0u &&
				    cascade_cnt < ARRAY_SIZE(m->rpc_free_cascade_hos))
					m->rpc_free_cascade_hos[cascade_cnt++] = ch->ho;
				mutex_lock(&m->map_lock);
				if (ch->token_bound) {
					vgpu_tokenmap_remove(m->tmap, m->vm_id, m->generation,
							     ch->guest_token);
					vgpu_tokenmap_remove_by_host(m->tmap, ch->work_token);
					ch->token_bound = false;
				}
				mutex_unlock(&m->map_lock);
				mdev_detach_ce_pre_overlays_chan(m, k, ch->submit.incarnation);
				mutex_lock(&m->pt_lock);
				mdev_detach_chan_shadow_locked(m, ch, true);
				mutex_unlock(&m->pt_lock);
				(void)vgpu_chan_submit_deactivate(&ch->submit);
				ch->pending_submit_seq = 0ULL;
				ch->pending_submit_canceled = false;
				down_write(&m->inst_wr_sem);
				spin_lock_irqsave(&m->pdb_lock, pflags);
				if (ch->hw_inst_dma && freed_host_cnt < ARRAY_SIZE(m->rpc_free_host_dmas))
					m->rpc_free_host_dmas[freed_host_cnt++] = (u64)ch->hw_inst_dma;
				if (ch->hw_ramfc_dma && freed_host_cnt < ARRAY_SIZE(m->rpc_free_host_dmas))
					m->rpc_free_host_dmas[freed_host_cnt++] = (u64)ch->hw_ramfc_dma;
				ch->hw_inst_cpu = NULL;
				ch->hw_inst_dma = 0;
				ch->hw_inst_sz = 0;
				ch->hw_ramfc_dma = 0;
				ch->ce_guard_rejected = false;
				ch->active = false;
				ch->inst_base = 0;
				spin_unlock_irqrestore(&m->pdb_lock, pflags);
				up_write(&m->inst_wr_sem);
				if (freed_inst)
					mdev_invalidate_inst_base_ptes(m, freed_inst);
			}
		}
		/* Confirmed Object FREE of `(hr, ho)`: promote ONLY an unresolved shadow
		 * matching that EXACT `(hr, ho)`; NEVER touch unrelated unresolved shadows! */
		{
			bool had_unres = !list_empty(&m->shadow_unresolved_free);
			bool matched_unres = false;
			if (hr != 0u && ho != 0u) {
				struct vgpu_ce_shadow_chan *usc, *usc_tmp;
				list_for_each_entry_safe(usc, usc_tmp, &m->shadow_unresolved_free, lnode) {
					if (usc->owner_vm_gen == m->generation &&
					    usc->owner_root == hr && usc->owner_h_obj == ho) {
						usc->fw_unresolved = false;
						list_move_tail(&usc->lnode, &m->shadow_confirmed_free);
						matched_unres = true;
					}
				}
			}
			if (had_unres && !matched_unres)
				vgpu_fault_note_unrelated_free(false);
		}
		{
			LIST_HEAD(reclaim_aliases);
			mdev_collect_free_bounces_locked(m, hr, ho, false,
							 m->rpc_free_cascade_hos, cascade_cnt,
							 &reclaim_bounces);
			mdev_collect_free_alias_runs_locked(m, hr, ho, false,
							    m->rpc_free_cascade_hos, cascade_cnt,
							    &reclaim_aliases);
			mdev_finalize_free_reclaim_locked(m, freed_host_cnt, &reclaim_bounces, &reclaim_aliases);
		}
		mdev_note_unresolved_shadow_stats_locked(m);
		/* P1-4: Clear matching untracked ALLOC and pending instance reservation on confirmed object FREE. */
		mdev_reconcile_untracked_alloc(m, hr, ho, false, false, 0ULL);
		mutex_unlock(&m->chan_lock);
	}
}

static int32_t mdev_rpc_set_pd_prep_cb(void *vctx, uint32_t hc, uint32_t hvas,
				       uint64_t gpa, uint32_t pdb_sys,
				       int32_t *out_slot, uint64_t *out_mirror_dma)
{
	struct vgpu_rs_mdev *m = vctx;
	u64 mirror_dma = 0;
	u32 vid_cnt = 0, sys_cnt = 0;
	s32 slot_idx = -1;
	int32_t prc;

	mutex_lock(&m->chan_lock);
	if (!m->set_pd_tbl) {
		mutex_unlock(&m->chan_lock);
		return -EIO;
	}
	prc = vgpu_set_pd_begin_prep(m->set_pd_tbl,
				     mdev_admission_open_locked(m) ? 1u : 0u,
				     hc, hvas, gpa, pdb_sys, &slot_idx);
	if (prc != VGPU_OK) {
		mutex_unlock(&m->chan_lock);
		if (prc == VGPU_ERR_BUF_TOO_SMALL)
			pr_warn("vgpu_rs[vm%u]: set_pd3 table full — rejecting SET_PAGE_DIR\n",
				m->vm_id);
		return (prc == VGPU_ERR_BUF_TOO_SMALL) ? -ENOSPC : -EIO;
	}
	m->pt_any_changed = false;
	if (mdev_mirror_pd3_root(m, gpa, pdb_sys != 0u, &mirror_dma, &vid_cnt, &sys_cnt)) {
		if (m->pt_any_changed)
			m->mmu_flush_pending = true;
		(void)vgpu_set_pd_abort_prep(m->set_pd_tbl);
		mutex_unlock(&m->chan_lock);
		pr_warn("vgpu_rs[vm%u]: SET_PAGE_DIR mirror failed gpa=0x%llx sys=%u\n",
			m->vm_id, gpa, pdb_sys);
		return -EIO;
	}
	if (m->pt_any_changed || m->mmu_flush_pending) {
		if (mdev_flush_phys_mmu(m->parent) != 0) {
			m->mmu_flush_pending = true;
			m->teardown_quarantined = true;
			(void)vgpu_set_pd_quarantine(m->set_pd_tbl);
			mutex_lock(&m->pin_lock);
			if (m->rpc_adm) {
				(void)vgpu_rpc_adm_quarantine(m->rpc_adm);
				mdev_rpc_adm_sync_mask_locked(m);
			}
			mutex_unlock(&m->pin_lock);
			mutex_unlock(&m->chan_lock);
			pr_err("vgpu_rs[vm%u]: SET_PAGE_DIR MMU flush failed — rejecting publication\n",
			       m->vm_id);
			return -EIO;
		}
		m->mmu_flush_pending = false;
	}
	mutex_unlock(&m->chan_lock);
	*out_slot = slot_idx;
	*out_mirror_dma = mirror_dma;
	return 0;
}

static int32_t mdev_rpc_set_pd_commit_cb(void *vctx, int32_t slot_idx, uint32_t hc, uint32_t hd,
					 uint32_t hvas, uint64_t gpa, uint32_t pdb_sys,
					 uint64_t mirror_dma)
{
	struct vgpu_rs_mdev *m = vctx;
	u32 ci;
	u32 out;

	if (slot_idx < 0 || !m->set_pd_tbl)
		return -EINVAL;
	mutex_lock(&m->chan_lock);
	out = vgpu_set_pd_commit(m->set_pd_tbl,
				 mdev_admission_open_locked(m) ? 1u : 0u,
				 slot_idx, hc, hd, hvas, gpa, pdb_sys, mirror_dma);
	if (out == VGPU_SET_PD_REJECTED_CLOSED) {
		mutex_unlock(&m->chan_lock);
		return -EIO;
	}
	/* If a concurrent VFIO dma_unmap overlapped the prepared SYS PD root page itself
	 * while SET_PAGE_DIR was in flight, its host mirror root page was already zeroed
	 * and MMU-flushed. Clear matching channel PDBs, revert firmware with synchronous
	 * host UNSET_PAGE_DIR (quarantining if UNSET or RAMIN invalidation fails), and
	 * return error so the guest never sees NV_OK. Unrelated dma_unmaps already scrubbed
	 * overlapping child PTEs + flushed the physical MMU and commit cleanly. */
	if (out == VGPU_SET_PD_REJECTED_ROOT_UNMAPPED) {
		u32 host_hc, host_hd;
		bool unset_ok = false;
		bool ramin_ok = true;

		for (ci = 0; ci < m->chan_hi_water; ci++) {
			struct vgpu_guest_chan *ch = &m->chans[ci];
			unsigned long pflags;

			if (!ch->active || ch->hc != hc || ch->h_vaspace != hvas)
				continue;
			spin_lock_irqsave(&m->pdb_lock, pflags);
			ch->guest_pdb_valid = false;
			ch->mirror_installed = false;
			ch->inst_verify_gen++;
			ch->pdb_unset = true;
			memset(ch->guest_pdb, 0, sizeof(ch->guest_pdb));
			ch->mirror_pd3_dma = 0;
			ch->pdb_epoch++;
			ch->pd3_cache_gen = 0;
			spin_unlock_irqrestore(&m->pdb_lock, pflags);
			if (ch->shadow && ch->shadow->hw_inst_cpu) {
				mdev_ramin_mem_invalidate_pdbs(ch->shadow->hw_inst_cpu,
							       PAGE_SIZE, true);
			} else if (ch->hw_inst_cpu &&
				   ch->hw_inst_sz >= VGPU_RAMIN_PDB_OFF + VGPU_RAMIN_PDB_SIZE) {
				mdev_ramin_mem_invalidate_pdbs(ch->hw_inst_cpu,
							       ch->hw_inst_sz, true);
			} else if (!ch->inst_is_sys && ch->inst_base && m->parent) {
				if (mdev_ramin_vram_update_pdbs(m, ch->inst_base, NULL, true) != 0)
					ramin_ok = false;
			}
		}
		atomic_inc(&m->va_tlb_gen);
		mutex_unlock(&m->chan_lock);

		host_hc = mdev_remap_root_client_in(m, hc);
		host_hd = mdev_remap_handle_in(m, hd);
		if (host_hc && host_hd && m->parent) {
			u8 unset_req[16];
			u8 unset_rsp[32];
			u32 unset_res = 0x1fu;
			size_t unset_rlen = sizeof(unset_rsp);

			put_unaligned_le32(host_hc, unset_req + 0u);
			put_unaligned_le32(host_hd, unset_req + 4u);
			put_unaligned_le32(hvas, unset_req + 8u);
			put_unaligned_le32(0u, unset_req + 12u);
			if (vgpu_rs_host_raw_rpc(m->parent, RPC_FN_UNSET_PAGE_DIR,
						 unset_req, sizeof(unset_req),
						 &unset_res, unset_rsp, sizeof(unset_rsp),
						 &unset_rlen) == 0 &&
			    unset_res == 0u)
				unset_ok = true;
		}
		if (!unset_ok || !ramin_ok) {
			mutex_lock(&m->chan_lock);
			if (m->rel_fsm)
				(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
			m->teardown_quarantined = true;
			(void)vgpu_set_pd_quarantine(m->set_pd_tbl);
			mutex_lock(&m->pin_lock);
			if (m->rpc_adm) {
				(void)vgpu_rpc_adm_quarantine(m->rpc_adm);
				mdev_rpc_adm_sync_mask_locked(m);
			}
			mutex_unlock(&m->pin_lock);
			mutex_unlock(&m->chan_lock);
		}
		pr_warn_ratelimited("vgpu_rs[vm%u]: stale SYS SET_PAGE_DIR commit rejected (root unmapped, unset_ok=%d ramin_ok=%d)\n",
				    m->vm_id, unset_ok ? 1 : 0, ramin_ok ? 1 : 0);
		return -EIO;
	}
	if (out != VGPU_SET_PD_COMMITTED) {
		mutex_unlock(&m->chan_lock);
		return -EIO;
	}
	/* Record the newly bound page directory directly in affected channels so
	 * subsequent VAS syncs adopt the accepted (gpa, pdb_sys) instead of falling
	 * back to stale guest RAMIN bytes. Match exact h_vaspace so hvas == 0 only
	 * targets implicit-VAS channels. */
	for (ci = 0; ci < m->chan_hi_water; ci++) {
		struct vgpu_guest_chan *ch = &m->chans[ci];
		unsigned long pflags;
		u32 attr = 0u;
		u32 new_lo, new_hi;

		if (!ch->active || ch->hc != hc)
			continue;
		if (ch->h_vaspace != hvas)
			continue;
		if (ch->shadow && ch->shadow->hw_inst_cpu)
			attr = get_unaligned_le32((const u8 *)ch->shadow->hw_inst_cpu + 0x200u) & 0xff8u;
		else if (ch->hw_inst_cpu && ch->hw_inst_sz >= 0x208u)
			attr = get_unaligned_le32((const u8 *)ch->hw_inst_cpu + 0x200u) & 0xff8u;
		spin_lock_irqsave(&m->pdb_lock, pflags);
		if (!attr && ch->guest_pdb_valid)
			attr = get_unaligned_le32(ch->guest_pdb + 0) & 0xff8u;
		if (!attr)
			attr = BIT(10) | BIT(11);
		new_lo = (u32)(gpa & ~0xfffULL) | (pdb_sys ? 2u : 0u) | attr;
		new_hi = (u32)(gpa >> 32);
		put_unaligned_le32(new_lo, ch->guest_pdb + 0);
		put_unaligned_le32(new_hi, ch->guest_pdb + 4);
		ch->guest_pdb_valid = true;
		ch->mirror_installed = false;
		ch->inst_verify_gen++;
		ch->pdb_unset = false;
		ch->mirror_pd3_dma = 0;
		ch->pdb_epoch++;
		ch->pd3_cache_gen = 0;
		spin_unlock_irqrestore(&m->pdb_lock, pflags);
	}
	atomic_inc(&m->va_tlb_gen);
	atomic_set(&m->pt_vram_dirty, 1);
	mutex_unlock(&m->chan_lock);
	return 0;
}

static void mdev_rpc_unset_pd_commit_cb(void *vctx, uint32_t hc, uint32_t hvas)
{
	struct vgpu_rs_mdev *m = vctx;
	u32 i;

	mutex_lock(&m->chan_lock);
	if (m->set_pd_tbl)
		(void)vgpu_set_pd_unset(m->set_pd_tbl, hc, hvas);
	/* Clear cached PDB and mark affected channels unset so VAS sync cannot
	 * treat the cleared hardware PDB as drift and reinstall an unset root.
	 * Match exact h_vaspace so hvas == 0 never clears explicit VAS channels. */
	for (i = 0; i < m->chan_hi_water; i++) {
		struct vgpu_guest_chan *ch = &m->chans[i];
		unsigned long pflags;
		if (!ch->active || ch->hc != hc)
			continue;
		if (ch->h_vaspace != hvas)
			continue;
		spin_lock_irqsave(&m->pdb_lock, pflags);
		ch->guest_pdb_valid = false;
		ch->mirror_installed = false;
		ch->inst_verify_gen++;
		ch->pdb_unset = true;
		memset(ch->guest_pdb, 0, sizeof(ch->guest_pdb));
		ch->mirror_pd3_dma = 0;
		ch->pdb_epoch++;
		ch->pd3_cache_gen = 0;
		spin_unlock_irqrestore(&m->pdb_lock, pflags);
		if (ch->shadow && ch->shadow->hw_inst_cpu) {
			mdev_ramin_mem_invalidate_pdbs(ch->shadow->hw_inst_cpu, PAGE_SIZE, true);
		} else if (ch->hw_inst_cpu &&
			   ch->hw_inst_sz >= VGPU_RAMIN_PDB_OFF + VGPU_RAMIN_PDB_SIZE) {
			mdev_ramin_mem_invalidate_pdbs(ch->hw_inst_cpu, ch->hw_inst_sz, true);
		} else if (!ch->inst_is_sys && ch->inst_base && m->parent) {
			(void)mdev_ramin_vram_update_pdbs(m, ch->inst_base, NULL, true);
		}
	}
	atomic_inc(&m->va_tlb_gen);
	mutex_unlock(&m->chan_lock);
}

static void guest_handle_one_rpc(struct vgpu_rs_mdev *m, u32 fn, u32 rpc_seq,
				 u8 *payload, size_t payload_len)
{
	struct vgpu_rs_dev *d = m->parent;
	struct vgpu_rpc_vm_cfg cfg = {
		.vm_id = m->vm_id,
		.handle_prefix = m->handle_prefix,
		.slice_base = m->slice.base,
		.slice_size = m->slice.size,
		.guest_bar1_bytes = VGPU_MDEV_BAR1_SIZE,
		.rusd_dma = (u64)d->rusd_dma,
		.has_rusd = d->rusd_va ? 1u : 0u,
		.profile_id = d && d->chip_detected ? d->chip.profile_id : VGPU_PROFILE_NONE,
		.gb10b_carveout_seen = m->gb10b_carveout_seen ? 1u : 0u,
	};
	struct vgpu_rpc_med_ops ops = {
		.ctx = m,
		.post_reply = mdev_rpc_post_reply_cb,
		.host_raw_rpc = mdev_rpc_host_raw_cb,
		.copy_static_info_snapshot = mdev_rpc_static_snap_cb,
		.remap_handle_in = mdev_rpc_remap_handle_cb,
		.is_internal_handle = mdev_rpc_is_internal_cb,
		.pin_gpa = mdev_rpc_pin_gpa_cb,
		.pin_contig_or_dma = mdev_rpc_pin_contig_cb,
		.snapshot_insts = mdev_rpc_snap_insts_cb,
		.on_update_bar_pde = mdev_rpc_update_bar_pde_cb,
		.on_unload_guest = mdev_rpc_unload_guest_cb,
		.alloc_root_has_slot = mdev_rpc_alloc_root_has_slot_cb,
		.alloc_root_commit = mdev_rpc_alloc_root_commit_cb,
		.alloc_chan_has_slot = mdev_rpc_alloc_chan_has_slot_cb,
		.alloc_chan_commit = mdev_rpc_alloc_chan_commit_cb,
		.alloc_tsg_commit = mdev_rpc_alloc_tsg_commit_cb,
		.alloc_engine_pre = mdev_rpc_alloc_engine_pre_cb,
		.alloc_engine_post = mdev_rpc_alloc_engine_post_cb,
		.ctrl_singleton_acquire = mdev_rpc_sgl_acquire_cb,
		.ctrl_singleton_finish = mdev_rpc_sgl_finish_cb,
		.ctrl_vas_copy_reserved_pdes = mdev_rpc_vas_copy_cb,
		.ctrl_golden_promote_try = mdev_rpc_golden_try_cb,
		.ctrl_golden_promote_record = mdev_rpc_golden_rec_cb,
		.ctrl_golden_promote_abort = mdev_rpc_golden_abort_cb,
		.ctrl_sync_vas = mdev_rpc_sync_vas_cb,
		.ctrl_query_unbound_tokens = mdev_rpc_query_unbound_cb,
		.ctrl_bind_work_token = mdev_rpc_bind_work_tok_cb,
		.free_check_emul_golden = mdev_rpc_free_emul_golden_cb,
		.free_commit = mdev_rpc_free_commit_cb,
		.set_pd_prepare_and_mirror = mdev_rpc_set_pd_prep_cb,
		.set_pd_commit = mdev_rpc_set_pd_commit_cb,
		.unset_pd_commit = mdev_rpc_unset_pd_commit_cb,
		.alloc_chan_prep_shadow = mdev_rpc_alloc_chan_prep_shadow_cb,
		.alloc_chan_abort_shadow = mdev_rpc_alloc_chan_abort_shadow_cb,
		.is_shadowed_chan = mdev_rpc_is_shadowed_chan_cb,
		.lookup_tsg_eng_type = mdev_rpc_lookup_tsg_eng_type_cb,
		.alloc_tsg_has_slot = mdev_rpc_alloc_tsg_has_slot_cb,
		.alloc_host_inst = mdev_rpc_alloc_host_inst_cb,
		.remap_root_client_in = mdev_rpc_remap_root_client_cb,
		.alloc_chan_pre_protect_inst = mdev_rpc_alloc_chan_pre_protect_inst_cb,
		.alloc_chan_rollback_inst = mdev_rpc_alloc_chan_rollback_inst_cb,
	};

	struct vgpu_alloc_mem_entry *pending_am = NULL;
	bool track_alloc_mem = (fn == RPC_FN_ALLOC_MEMORY && payload_len >= 16u &&
				get_unaligned_le32(payload + 12u) == 0x81u);
	bool track_dup_mem = false;
	bool track_dup_tsg = false;
	bool track_dup_other = false;
	bool ctrl_owner_is_chan = false;
	u32 ctrl_owner_hc = 0u, ctrl_owner_ho = 0u;
	u32 dup_tsg_eng_type = 0u;
	u32 dup_hc = 0, dup_hp = 0, dup_ho = 0, dup_hcs = 0, dup_hos = 0;
	bool track_free = (fn == RPC_FN_FREE);
	bool track_pd = (fn == RPC_FN_SET_PAGE_DIR || fn == RPC_FN_UNSET_PAGE_DIR);

	atomic_set(&m->pt_vram_dirty, 1);
	m->rpc_count++;
	if (!m->rpc_tx_host_buf || !m->rpc_rsp_buf || payload_len > VGPU_RX_BUF_SIZE ||
	    !mdev_slice_lease_valid(m) || !mdev_rpc_dispatch_allowed(m)) {
		guest_post_status_record(m, fn, 0x1fu, rpc_seq, payload, payload_len);
		return;
	}
	if (fn == RPC_FN_DUP_OBJECT && payload_len >= 20u) {
		bool dup_blocked;
		u32 k;

		dup_hc = get_unaligned_le32(payload + 0u);
		dup_hp = get_unaligned_le32(payload + 4u);
		dup_ho = get_unaligned_le32(payload + 8u);
		dup_hcs = get_unaligned_le32(payload + 12u);
		dup_hos = get_unaligned_le32(payload + 16u);
		dup_blocked = (dup_hos == 0u || dup_hos == dup_hcs);

		mutex_lock(&m->chan_lock);
		mutex_lock(&m->pin_lock);
		{
			struct vgpu_rpc_untracked ut;
			if (!m->rpc_adm || vgpu_rpc_adm_get_untracked(m->rpc_adm, &ut) == 1u)
				dup_blocked = true;
		}
		mutex_unlock(&m->pin_lock);
		if (!dup_blocked) {
			u32 host_hos = mdev_remap_root_client_in(m, dup_hos);
			for (k = 0; k < ARRAY_SIZE(m->root_clients); k++) {
				if (m->root_clients[k] != 0u &&
				    (m->root_clients[k] == dup_hos ||
				     (host_hos != 0u && m->root_clients[k] == host_hos))) {
					dup_blocked = true;
					break;
				}
			}
		}
		if (!dup_blocked) {
			/* Check whether source is a tracked TSG (KEPLER_CHANNEL_GROUP_A):
			 * Linux nvidia-uvm legitimately duplicates TSG handles across clients
			 * during cuCtxCreate(). Track the duplicated TSG in m->tsgs[] so its
			 * engine_type (and CE shadowing enforcement) is preserved. */
			for (k = 0; k < ARRAY_SIZE(m->tsgs); k++) {
				if (m->tsgs[k].active && m->tsgs[k].hc == dup_hcs &&
				    m->tsgs[k].ho == dup_hos) {
					u32 tk;
					bool has_slot = false;
					bool clash = false;

					if (dup_ho == 0u || dup_ho == dup_hc) {
						dup_blocked = true;
						break;
					}
					for (tk = 0; tk < ARRAY_SIZE(m->tsgs); tk++) {
						if (!m->tsgs[tk].active)
							has_slot = true;
						else if (m->tsgs[tk].hc == dup_hc &&
							 m->tsgs[tk].ho == dup_ho)
							clash = true;
					}
					if (!has_slot || clash) {
						dup_blocked = true;
					} else {
						track_dup_tsg = true;
						dup_tsg_eng_type = m->tsgs[k].eng_type;
					}
					break;
				}
			}
		}
		if (!dup_blocked) {
			/* Always block DUP_OBJECT of GPFIFO channels (ch->ho) or untracked
			 * non-TSG channel parents so shadow/inst/token ownership cannot alias. */
			for (k = 0; k < m->chan_hi_water; k++) {
				const struct vgpu_guest_chan *ch = &m->chans[k];
				if (ch->active && ch->hc == dup_hcs &&
				    (ch->ho == dup_hos ||
				     (!track_dup_tsg && ch->hp != 0u &&
				      ch->hp != ch->h_dev && ch->hp == dup_hos))) {
					dup_blocked = true;
					break;
				}
			}
		}
		if (!dup_blocked && mdev_alloc_mem_find_locked(m, dup_hcs, dup_hos) != NULL) {
			/* Linux nvidia-uvm duplicates pinned SYSMEM ALLOC_MEMORY handles
			 * across clients during cuCtxCreate(). Require an explicit target
			 * handle and track the duplicate atomically with inherited pins. */
			if (dup_ho == 0u || dup_ho == dup_hc ||
			    m->alloc_mem_count >= VGPU_MDEV_MAX_ALLOC_MEMS ||
			    mdev_alloc_mem_find_locked(m, dup_hc, dup_ho) != NULL)
				dup_blocked = true;
			else
				track_dup_mem = true;
		}
		mutex_unlock(&m->chan_lock);
		if (dup_blocked) {
			guest_post_status_record(m, fn, 0x1fu, rpc_seq, payload, payload_len);
			return;
		}
	}
	if (track_free) {
		for (;;) {
			bool rejected = false;
			bool admitted = false;

			/* P1-5c: Revalidate admission under chan_lock -> pin_lock via Verus rpc_adm. */
			mutex_lock(&m->chan_lock);
			if (!mdev_admission_open_locked(m) || !m->rpc_adm) {
				rejected = true;
				mutex_unlock(&m->chan_lock);
			} else {
				mutex_lock(&m->pin_lock);
				if (vgpu_rpc_adm_begin_free(m->rpc_adm, 1u) == VGPU_OK) {
					mdev_rpc_adm_sync_mask_locked(m);
					admitted = true;
				} else if (!mdev_rpc_unmap_inval_active(m)) {
					rejected = true;
				}
				mutex_unlock(&m->pin_lock);
				mutex_unlock(&m->chan_lock);
			}
			if (admitted)
				break;
			if (rejected || kthread_should_stop() ||
			    wait_event_timeout(m->alloc_wq,
					       !mdev_rpc_unmap_inval_active(m) ||
					       kthread_should_stop(),
					       msecs_to_jiffies(32000)) == 0) {
				guest_post_status_record(m, fn, 0x1fu, rpc_seq, payload, payload_len);
				return;
			}
		}
	}
	if (track_pd) {
		bool admitted = false;

		/* P1-5c: Serialize standalone SET/UNSET_PAGE_DIR admission via Verus rpc_adm. */
		mutex_lock(&m->chan_lock);
		if (mdev_admission_open_locked(m) && m->rpc_adm && m->set_pd_tbl) {
			(void)vgpu_set_pd_abort_prep(m->set_pd_tbl);
			mutex_lock(&m->pin_lock);
			if (vgpu_rpc_adm_begin_pd(m->rpc_adm, 1u) == VGPU_OK) {
				mdev_rpc_adm_sync_mask_locked(m);
				admitted = true;
			}
			mutex_unlock(&m->pin_lock);
		}
		mutex_unlock(&m->chan_lock);
		if (!admitted) {
			guest_post_status_record(m, fn, 0x1fu, rpc_seq, payload, payload_len);
			return;
		}
	}
	if (track_alloc_mem || track_dup_mem) {
		bool full = false;
		mutex_lock(&m->chan_lock);
		if (m->alloc_mem_count >= VGPU_MDEV_MAX_ALLOC_MEMS)
			full = true;
		mutex_unlock(&m->chan_lock);
		if (full) {
			guest_post_status_record(m, fn, 0x1fu, rpc_seq, payload, payload_len);
			return;
		}
		pending_am = kzalloc(sizeof(*pending_am), GFP_KERNEL);
		if (!pending_am) {
			guest_post_status_record(m, fn, 0x1fu, rpc_seq, payload, payload_len);
			return;
		}
	}
	track_dup_other = (fn == RPC_FN_DUP_OBJECT && !track_dup_tsg && !track_dup_mem &&
			   payload_len >= 20u && dup_hcs != 0u && dup_hos != 0u);
	if (fn == RPC_FN_GSP_RM_ALLOC || track_alloc_mem || track_dup_mem ||
	    track_dup_tsg || track_dup_other) {
		bool reject_ambig = false;

		/* Always serialize admission check with Verus rpc_adm publication (P1-5c). */
		mutex_lock(&m->chan_lock);
		if (!mdev_admission_open_locked(m) || !m->rpc_adm) {
			mutex_unlock(&m->chan_lock);
			kfree(pending_am);
			guest_post_status_record(m, fn, 0x1fu, rpc_seq, payload, payload_len);
			return;
		}
		mutex_lock(&m->pin_lock);
		/* Reject further ALLOCs while one ambiguous transaction exists so its
		 * object identity (host_hc, hp, ho), tx_id, and pin ranges stay immutable
		 * until resolved (Astra R9 #10, Verus RpcAdmissionState::begin_alloc). */
		{
			struct vgpu_rpc_untracked ut;
			if (vgpu_rpc_adm_get_untracked(m->rpc_adm, &ut) == 1u)
				reject_ambig = true;
		}
		if (!reject_ambig && track_dup_mem) {
			/* Re-verify src_am under chan_lock + pin_lock so concurrent dma_unmap
			 * cannot revoke src_am between the precheck and inflight arming. */
			struct vgpu_alloc_mem_entry *src_am =
				mdev_alloc_mem_find_locked(m, dup_hcs, dup_hos);
			if (!src_am || m->alloc_mem_count >= VGPU_MDEV_MAX_ALLOC_MEMS ||
			    mdev_alloc_mem_find_locked(m, dup_hc, dup_ho) != NULL) {
				reject_ambig = true;
			} else {
				m->rpc_alloc_pin_cnt = min_t(u32, src_am->pin_cnt,
							     ARRAY_SIZE(m->rpc_alloc_pin_lo));
				m->rpc_alloc_pin_ovf = src_am->pin_ovf;
				m->rpc_alloc_min_gpa = src_am->lo;
				m->rpc_alloc_max_gpa = src_am->hi;
				memcpy(m->rpc_alloc_pin_lo, src_am->pin_lo,
				       sizeof(m->rpc_alloc_pin_lo));
				memcpy(m->rpc_alloc_pin_hi, src_am->pin_hi,
				       sizeof(m->rpc_alloc_pin_hi));
			}
		} else if (!reject_ambig) {
			m->rpc_alloc_pin_cnt = 0u;
			m->rpc_alloc_pin_ovf = false;
			m->rpc_alloc_min_gpa = U64_MAX;
			m->rpc_alloc_max_gpa = 0ULL;
		}
		if (!reject_ambig) {
			u64 next_tx = 0ULL;
			if (vgpu_rpc_adm_begin_alloc(m->rpc_adm, 1u, &next_tx) != VGPU_OK) {
				reject_ambig = true;
			} else {
				bool parent_dup_shared = false;

				m->rpc_alloc_is_mem = (track_alloc_mem || track_dup_mem);
				m->rpc_alloc_is_chan = (fn == RPC_FN_GSP_RM_ALLOC && payload_len >= 16u &&
							vgpu_profile_alloc_kind_v1(m->parent->chip.profile_id,
										   get_unaligned_le32(payload + 12u)) ==
							VGPU_ALLOC_KIND_CHANNEL);
				m->rpc_alloc_host_inst_cnt = 0u;
				m->rpc_alloc_tx_id = next_tx;
				m->rpc_alloc_guest_hc = (payload_len >= 4u) ? get_unaligned_le32(payload + 0u) : 0u;
				m->rpc_alloc_guest_hp = (payload_len >= 8u) ? get_unaligned_le32(payload + 4u) : 0u;
				m->rpc_alloc_guest_ho = (payload_len >= 12u) ? get_unaligned_le32(payload + 8u) : 0u;
				if (fn == RPC_FN_GSP_RM_ALLOC &&
				    m->rpc_alloc_guest_hc != 0u && m->rpc_alloc_guest_hp != 0u) {
					u32 tk;
					for (tk = 0; tk < ARRAY_SIZE(m->tsgs); tk++) {
						if (m->tsgs[tk].active && m->tsgs[tk].dup_shared &&
						    m->tsgs[tk].hc == m->rpc_alloc_guest_hc &&
						    m->tsgs[tk].ho == m->rpc_alloc_guest_hp) {
							parent_dup_shared = true;
							break;
						}
					}
				}
				m->rpc_alloc_parent_dup_shared = parent_dup_shared;
				m->rpc_alloc_hp = m->rpc_alloc_guest_hp;
				m->rpc_alloc_ho = m->rpc_alloc_guest_ho;
				m->rpc_alloc_canceled = false;
				m->rpc_alloc_submitted = false;
				m->rpc_alloc_committed = false;
				m->rpc_alloc_definitely_rejected = false;
				m->rpc_alloc_ambiguous_reply = false;
				mdev_rpc_adm_sync_mask_locked(m);
			}
		}
		mutex_unlock(&m->pin_lock);
		mutex_unlock(&m->chan_lock);
		if (reject_ambig) {
			kfree(pending_am);
			guest_post_status_record(m, fn, 0x1fu, rpc_seq, payload, payload_len);
			return;
		}
	} else if (fn == RPC_FN_GSP_RM_CONTROL) {
		u32 ctrl_hc = 0u, ctrl_ho = 0u;
		bool has_owner = mdev_parse_ctrl_bounce_owner(m, payload, payload_len,
							      &ctrl_hc, &ctrl_ho);
		bool ctrl_dup_shared = false;

		bool ctrl_admitted = false;

		mutex_lock(&m->chan_lock);
		if (!mdev_admission_open_locked(m) || !m->rpc_adm) {
			mutex_unlock(&m->chan_lock);
			guest_post_status_record(m, fn, 0x1fu, rpc_seq, payload, payload_len);
			return;
		}
		if (has_owner) {
			u32 tk;
			ctrl_owner_hc = ctrl_hc;
			ctrl_owner_ho = ctrl_ho;
			for (tk = 0; tk < ARRAY_SIZE(m->tsgs); tk++) {
				if (m->tsgs[tk].active && m->tsgs[tk].dup_shared &&
				    m->tsgs[tk].hc == ctrl_hc && m->tsgs[tk].ho == ctrl_ho) {
					ctrl_dup_shared = true;
					break;
				}
			}
			for (tk = 0; tk < m->chan_hi_water; tk++) {
				const struct vgpu_guest_chan *ch = &m->chans[tk];
				if (ch->active && ch->hc == ctrl_hc && ch->ho == ctrl_ho) {
					ctrl_owner_is_chan = true;
					break;
				}
			}
		}
		if (m->set_pd_tbl)
			(void)vgpu_set_pd_abort_prep(m->set_pd_tbl);
		mutex_lock(&m->pin_lock);
		{
			u64 next_ctrl_tx = 0ULL;
			if (vgpu_rpc_adm_begin_ctrl(m->rpc_adm, 1u, &next_ctrl_tx) == VGPU_OK) {
				m->rpc_ctrl_bounce_tx_id = next_ctrl_tx;
				m->rpc_ctrl_bounce_hc = has_owner ? ctrl_hc : 0u;
				m->rpc_ctrl_bounce_ho = has_owner ? ctrl_ho : 0u;
				m->rpc_ctrl_bounce_dup_shared = ctrl_dup_shared;
				m->rpc_ctrl_bounce_owner_is_chan = ctrl_owner_is_chan;
				m->rpc_ctrl_bounce_canceled = false;
				m->rpc_ctrl_bounce_pre_submit_canceled = false;
				m->rpc_ctrl_bounce_submitted = false;
				m->rpc_ctrl_bounce_rejected = false;
				m->rpc_ctrl_bounce_ambiguous = false;
				m->rpc_ctrl_pin_cnt = 0u;
				m->rpc_ctrl_pin_ovf = false;
				mdev_rpc_adm_sync_mask_locked(m);
				ctrl_admitted = true;
			}
		}
		mutex_unlock(&m->pin_lock);
		mutex_unlock(&m->chan_lock);
		if (!ctrl_admitted) {
			guest_post_status_record(m, fn, 0x1fu, rpc_seq, payload, payload_len);
			return;
		}
	}
	m->last_post_reply_ok = false;
	if (vgpu_mdev_handle_rpc_v2(&cfg, &ops, mdev_rpc_update_bar_pde_checked_cb,
				    m->rpc_inst_snap, ARRAY_SIZE(m->rpc_inst_snap),
				    fn, rpc_seq, payload, payload_len,
				    m->rpc_tx_host_buf, VGPU_RX_BUF_SIZE,
				    m->rpc_rsp_buf, VGPU_RX_BUF_SIZE - 0x100u) == VGPU_OK &&
	    m->last_post_reply_ok &&
	    mdev_is_zero_fb(m) && fn == RPC_FN_GSP_RM_CONTROL && payload_len >= 40u &&
	    get_unaligned_le32(payload + 8u) == 0x20801360u)
		m->gb10b_carveout_seen = true;
	if (track_pd) {
		mutex_lock(&m->chan_lock);
		if (m->set_pd_tbl)
			(void)vgpu_set_pd_abort_prep(m->set_pd_tbl);
		mutex_lock(&m->pin_lock);
		if (m->rpc_adm) {
			(void)vgpu_rpc_adm_end_pd(m->rpc_adm);
			mdev_rpc_adm_sync_mask_locked(m);
		}
		mutex_unlock(&m->pin_lock);
		mutex_unlock(&m->chan_lock);
		wake_up_all(&m->alloc_wq);
	}
	if (track_free) {
		mutex_lock(&m->pin_lock);
		if (m->rpc_adm) {
			(void)vgpu_rpc_adm_end_free(m->rpc_adm);
			mdev_rpc_adm_sync_mask_locked(m);
		}
		mutex_unlock(&m->pin_lock);
		wake_up_all(&m->alloc_wq);
	}
	if (track_dup_other) {
		bool mark_dup_shared = false;

		mutex_lock(&m->pin_lock);
		if (m->rpc_alloc_submitted && !m->rpc_alloc_definitely_rejected)
			mark_dup_shared = true;
		m->rpc_alloc_is_mem = false;
		m->rpc_alloc_submitted = false;
		m->rpc_alloc_ambiguous_reply = false;
		if (m->rpc_adm) {
			(void)vgpu_rpc_adm_end_alloc(m->rpc_adm, m->rpc_alloc_tx_id);
			mdev_rpc_adm_sync_mask_locked(m);
		}
		mutex_unlock(&m->pin_lock);
		if (mark_dup_shared)
			mdev_mark_contig_dup_shared(m, dup_hcs, dup_hos);
		wake_up_all(&m->alloc_wq);
	}
	if (track_dup_tsg) {
		bool commit_tsg = false;
		bool mark_dup_shared = false;

		mutex_lock(&m->chan_lock);
		mutex_lock(&m->pin_lock);
		if (m->rpc_alloc_submitted && !m->rpc_alloc_definitely_rejected &&
		    !m->rpc_alloc_ambiguous_reply) {
			commit_tsg = true;
			mark_dup_shared = true;
			m->rpc_alloc_committed = true;
		} else if (m->rpc_alloc_submitted && !m->rpc_alloc_definitely_rejected &&
			   m->rpc_alloc_ambiguous_reply) {
			mark_dup_shared = true;
			if (m->rpc_adm)
				(void)vgpu_rpc_adm_note_ambiguous(m->rpc_adm, m->rpc_alloc_tx_id,
								  m->rpc_alloc_guest_hc,
								  m->rpc_alloc_host_hc,
								  m->rpc_alloc_hp,
								  m->rpc_alloc_ho);
		}
		if (!track_dup_mem) {
			m->rpc_alloc_is_mem = false;
			m->rpc_alloc_submitted = false;
			m->rpc_alloc_ambiguous_reply = false;
			if (m->rpc_adm) {
				(void)vgpu_rpc_adm_end_alloc(m->rpc_adm, m->rpc_alloc_tx_id);
				mdev_rpc_adm_sync_mask_locked(m);
			}
		}
		mutex_unlock(&m->pin_lock);
		if (mark_dup_shared) {
			u32 tk;
			for (tk = 0; tk < ARRAY_SIZE(m->tsgs); tk++) {
				if (m->tsgs[tk].active && m->tsgs[tk].hc == dup_hcs &&
				    m->tsgs[tk].ho == dup_hos) {
					m->tsgs[tk].dup_shared = true;
					break;
				}
			}
		}
		if (commit_tsg) {
			u32 tk, src_tk = ARRAY_SIZE(m->tsgs);
			for (tk = 0; tk < ARRAY_SIZE(m->tsgs); tk++) {
				if (m->tsgs[tk].active && m->tsgs[tk].hc == dup_hcs &&
				    m->tsgs[tk].ho == dup_hos) {
					src_tk = tk;
					break;
				}
			}
			for (tk = 0; tk < ARRAY_SIZE(m->tsgs); tk++) {
				if (!m->tsgs[tk].active) {
					m->tsgs[tk].hc = dup_hc;
					m->tsgs[tk].hp = dup_hp;
					m->tsgs[tk].ho = dup_ho;
					m->tsgs[tk].eng_type = dup_tsg_eng_type;
					m->tsgs[tk].ctrl_sys_cnt = 0u;
					m->tsgs[tk].ctrl_sys_overflow = false;
					if (src_tk < ARRAY_SIZE(m->tsgs))
						mdev_tsg_append_ctrl_sys_ranges_locked(
							m, tk,
							m->tsgs[src_tk].ctrl_sys_lo,
							m->tsgs[src_tk].ctrl_sys_hi,
							m->tsgs[src_tk].ctrl_sys_cnt,
							m->tsgs[src_tk].ctrl_sys_overflow);
					m->tsgs[tk].active = true;
					m->tsgs[tk].dup_shared = true;
					break;
				}
			}
		}
		mutex_unlock(&m->chan_lock);
		if (mark_dup_shared)
			mdev_mark_contig_dup_shared(m, dup_hcs, dup_hos);
		if (!track_dup_mem)
			wake_up_all(&m->alloc_wq);
	}
	if (track_alloc_mem || track_dup_mem) {
		bool commit_am = false;
		bool mark_dup_mem_shared = false;
		u64 am_tx_id = 0ULL;
		bool am_rb = false, am_ambig = false;
		u32 am_hc = 0, am_hp = 0, am_ho = 0, am_host_hc = 0;
		u64 am_lo = 0, am_hi = 0;

		mutex_lock(&m->chan_lock);
		mutex_lock(&m->pin_lock);
		am_tx_id = m->rpc_alloc_tx_id;
		am_rb = (!m->rpc_alloc_submitted || m->rpc_alloc_definitely_rejected);
		am_ambig = m->rpc_alloc_ambiguous_reply;
		if (track_dup_mem && m->rpc_alloc_submitted && !m->rpc_alloc_definitely_rejected)
			mark_dup_mem_shared = true;
		if (m->rpc_alloc_submitted && !m->rpc_alloc_definitely_rejected &&
		    !m->rpc_alloc_ambiguous_reply &&
		    m->rpc_alloc_max_gpa > m->rpc_alloc_min_gpa && pending_am) {
			am_hc = m->rpc_alloc_guest_hc;
			am_hp = m->rpc_alloc_hp;
			am_ho = m->rpc_alloc_ho;
			am_host_hc = m->rpc_alloc_host_hc;
			am_lo = m->rpc_alloc_min_gpa;
			am_hi = m->rpc_alloc_max_gpa;
			commit_am = true;
			m->rpc_alloc_committed = true;
		} else if (m->rpc_alloc_submitted && !m->rpc_alloc_definitely_rejected &&
			   m->rpc_alloc_ambiguous_reply) {
			if (m->rpc_adm)
				(void)vgpu_rpc_adm_note_ambiguous(m->rpc_adm, m->rpc_alloc_tx_id,
								  m->rpc_alloc_guest_hc,
								  m->rpc_alloc_host_hc,
								  m->rpc_alloc_hp,
								  m->rpc_alloc_ho);
		}
		if (commit_am) {
			pending_am->hc = am_hc;
			pending_am->hp = am_hp;
			pending_am->ho = am_ho;
			pending_am->host_hc = am_host_hc;
			pending_am->lo = am_lo;
			pending_am->hi = am_hi;
			pending_am->pin_cnt = min_t(u32, m->rpc_alloc_pin_cnt,
						    ARRAY_SIZE(pending_am->pin_lo));
			pending_am->pin_ovf = m->rpc_alloc_pin_ovf;
			memcpy(pending_am->pin_lo, m->rpc_alloc_pin_lo, sizeof(pending_am->pin_lo));
			memcpy(pending_am->pin_hi, m->rpc_alloc_pin_hi, sizeof(pending_am->pin_hi));
			mdev_alloc_mem_insert_locked(m, pending_am);
			mdev_commit_rpc_bounces_locked(m, am_tx_id);
			pending_am = NULL;
		} else if (!am_rb && !am_ambig) {
			/* Submitted & accepted ALLOC_MEMORY with no tracked GPA range:
			 * keep any alias/bounce conservative until teardown. */
			am_ambig = true;
		}
		m->rpc_alloc_is_mem = false;
		m->rpc_alloc_is_chan = false;
		m->rpc_alloc_submitted = false;
		m->rpc_alloc_ambiguous_reply = false;
		if ((commit_am || !am_tx_id) && m->rpc_adm) {
			(void)vgpu_rpc_adm_end_alloc(m->rpc_adm, am_tx_id);
			mdev_rpc_adm_sync_mask_locked(m);
		}
		mutex_unlock(&m->pin_lock);
		mutex_unlock(&m->chan_lock);
		if (!commit_am && am_tx_id) {
			mdev_finalize_rpc_bounces(m, am_tx_id, am_rb, am_ambig);
			mutex_lock(&m->pin_lock);
			if (m->rpc_adm) {
				(void)vgpu_rpc_adm_end_alloc(m->rpc_adm, am_tx_id);
				mdev_rpc_adm_sync_mask_locked(m);
			}
			mutex_unlock(&m->pin_lock);
		}
		if (mark_dup_mem_shared)
			mdev_mark_contig_dup_shared(m, dup_hcs, dup_hos);
		kfree(pending_am);
		wake_up_all(&m->alloc_wq);
	} else if (fn == RPC_FN_GSP_RM_ALLOC) {
		u32 alloc_hcls = (payload_len >= 16u) ? get_unaligned_le32(payload + 12u) : 0xffffffffu;
		bool is_tracked_alloc = (vgpu_profile_is_tracked_alloc_v1(m->parent->chip.profile_id,
									 alloc_hcls) != 0u);
		bool parent_root_tracked = false;

		if (alloc_hcls != 0u) {
			u32 rk;
			mutex_lock(&m->chan_lock);
			mutex_lock(&m->pin_lock);
			for (rk = 0; rk < ARRAY_SIZE(m->root_clients); rk++) {
				if (m->rpc_alloc_host_hc &&
				    m->root_clients[rk] == m->rpc_alloc_host_hc) {
					parent_root_tracked = true;
					break;
				}
			}
			mutex_unlock(&m->pin_lock);
			mutex_unlock(&m->chan_lock);
		}

		u64 rb_host_dmas[2] = { 0, 0 };
		u32 rb_host_cnt = 0, rbi;
		u64 bounce_tx_id = 0ULL;
		bool bounce_rb = false, bounce_ambig = false;

		mutex_lock(&m->pin_lock);
		/* Keep root-allocation uncertainty separate from child-object uncertainty
		 * under an already-tracked root (Astra PR #4 Round-2 #1). Only an ambiguous
		 * ALLOC_ROOT or an ambiguous child ALLOC whose root is untracked latches
		 * root_alloc_ambiguous; pre-submit cancellations leave rpc_alloc_submitted=false
		 * and never trigger ambiguity or PF escalation. */
		if (m->rpc_alloc_submitted && !m->rpc_alloc_committed &&
		    !m->rpc_alloc_definitely_rejected &&
		    (m->rpc_alloc_ambiguous_reply || is_tracked_alloc)) {
			if (alloc_hcls == 0u || !parent_root_tracked)
				m->root_alloc_ambiguous = true;
			if (m->rpc_alloc_pin_cnt > 0u || m->rpc_alloc_pin_ovf || !parent_root_tracked) {
				if (m->rpc_adm)
					(void)vgpu_rpc_adm_note_ambiguous(m->rpc_adm, m->rpc_alloc_tx_id,
									  m->rpc_alloc_guest_hc,
									  m->rpc_alloc_host_hc,
									  m->rpc_alloc_hp,
									  m->rpc_alloc_ho);
			}
		}
		/* Roll back uncommitted 0FB host-owned inst/ramfc coherent buffers when
		 * the ALLOC was never submitted or definitively rejected by firmware. */
		if (m->rpc_alloc_host_inst_cnt > 0u &&
		    (!m->rpc_alloc_submitted || m->rpc_alloc_definitely_rejected)) {
			rb_host_cnt = min_t(u32, m->rpc_alloc_host_inst_cnt,
					    ARRAY_SIZE(rb_host_dmas));
			for (rbi = 0; rbi < rb_host_cnt; rbi++)
				rb_host_dmas[rbi] = m->rpc_alloc_host_inst_dma[rbi];
		}
		bounce_tx_id = m->rpc_alloc_tx_id;
		bounce_rb = (!m->rpc_alloc_submitted || m->rpc_alloc_definitely_rejected);
		bounce_ambig = m->rpc_alloc_ambiguous_reply;
		m->rpc_alloc_host_inst_cnt = 0u;
		m->rpc_alloc_is_chan = false;
		m->rpc_alloc_submitted = false;
		m->rpc_alloc_ambiguous_reply = false;
		if (!bounce_tx_id && m->rpc_adm) {
			(void)vgpu_rpc_adm_end_alloc(m->rpc_adm, bounce_tx_id);
			mdev_rpc_adm_sync_mask_locked(m);
		}
		mutex_unlock(&m->pin_lock);
		for (rbi = 0; rbi < rb_host_cnt; rbi++)
			mdev_free_contig_by_dma(m, rb_host_dmas[rbi]);
		mdev_finalize_rpc_bounces(m, bounce_tx_id, bounce_rb, bounce_ambig);
		if (bounce_tx_id) {
			mutex_lock(&m->pin_lock);
			if (m->rpc_adm) {
				(void)vgpu_rpc_adm_end_alloc(m->rpc_adm, bounce_tx_id);
				mdev_rpc_adm_sync_mask_locked(m);
			}
			mutex_unlock(&m->pin_lock);
		}
		wake_up_all(&m->alloc_wq);
	} else if (fn == RPC_FN_GSP_RM_CONTROL) {
		u64 bounce_tx_id = 0ULL;
		bool bounce_rb = false, bounce_ambig = false;

		mutex_lock(&m->chan_lock);
		mutex_lock(&m->pin_lock);
		if (mdev_rpc_ctrl_inflight(m)) {
			bounce_tx_id = m->rpc_ctrl_bounce_tx_id;
			bounce_rb = (!m->rpc_ctrl_bounce_submitted || m->rpc_ctrl_bounce_rejected);
			bounce_ambig = m->rpc_ctrl_bounce_ambiguous;
			m->rpc_ctrl_bounce_submitted = false;
			m->rpc_ctrl_bounce_canceled = false;
			m->rpc_ctrl_bounce_pre_submit_canceled = false;
			m->rpc_ctrl_bounce_rejected = false;
			m->rpc_ctrl_bounce_ambiguous = false;
			m->rpc_ctrl_bounce_owner_is_chan = false;
			if (!bounce_rb) {
				bool chan_still_active = !ctrl_owner_is_chan;
				if (ctrl_owner_is_chan) {
					u32 ck;
					for (ck = 0; ck < m->chan_hi_water; ck++) {
						struct vgpu_guest_chan *ch = &m->chans[ck];
						if (ch->active && ch->hc == ctrl_owner_hc &&
						    ch->ho == ctrl_owner_ho) {
							chan_still_active = true;
							if (m->rpc_ctrl_pin_cnt > 0u || m->rpc_ctrl_pin_ovf)
								mdev_chan_append_ctrl_sys_ranges_locked(
									ch, m->rpc_ctrl_pin_lo,
									m->rpc_ctrl_pin_hi,
									m->rpc_ctrl_pin_cnt,
									m->rpc_ctrl_pin_ovf);
							break;
						}
					}
				} else if (ctrl_owner_hc != 0u && ctrl_owner_ho != 0u &&
					   (m->rpc_ctrl_pin_cnt > 0u || m->rpc_ctrl_pin_ovf)) {
					u32 ck, tk;
					bool target_dup_shared = false;
					for (tk = 0; tk < ARRAY_SIZE(m->tsgs); tk++) {
						if (m->tsgs[tk].active &&
						    m->tsgs[tk].hc == ctrl_owner_hc &&
						    m->tsgs[tk].ho == ctrl_owner_ho) {
							target_dup_shared = m->tsgs[tk].dup_shared;
							mdev_tsg_append_ctrl_sys_ranges_locked(
								m, tk,
								m->rpc_ctrl_pin_lo,
								m->rpc_ctrl_pin_hi,
								m->rpc_ctrl_pin_cnt,
								m->rpc_ctrl_pin_ovf);
							break;
						}
					}
					if (target_dup_shared) {
						for (tk = 0; tk < ARRAY_SIZE(m->tsgs); tk++) {
							if (m->tsgs[tk].active && m->tsgs[tk].dup_shared)
								mdev_tsg_append_ctrl_sys_ranges_locked(
									m, tk,
									m->rpc_ctrl_pin_lo,
									m->rpc_ctrl_pin_hi,
									m->rpc_ctrl_pin_cnt,
									m->rpc_ctrl_pin_ovf);
						}
					}
					for (ck = 0; ck < m->chan_hi_water; ck++) {
						struct vgpu_guest_chan *ch = &m->chans[ck];
						if (ch->active &&
						    ((ch->hc == ctrl_owner_hc && ch->hp == ctrl_owner_ho) ||
						     (target_dup_shared && ch->hp != 0u)))
							mdev_chan_append_ctrl_sys_ranges_locked(
								ch, m->rpc_ctrl_pin_lo,
								m->rpc_ctrl_pin_hi,
								m->rpc_ctrl_pin_cnt,
								m->rpc_ctrl_pin_ovf);
					}
				}
				if (!bounce_ambig) {
					if (!chan_still_active)
						/* Concurrent dma_unmap already preempted, freed, and
						 * MMU-flushed this channel after firmware handled CONTROL. */
						bounce_rb = true;
					else
						mdev_commit_rpc_bounces_locked(m, bounce_tx_id);
				}
			}
			m->rpc_ctrl_pin_cnt = 0u;
			m->rpc_ctrl_pin_ovf = false;
			if (!bounce_rb && !bounce_ambig && m->rpc_adm) {
				(void)vgpu_rpc_adm_end_ctrl(m->rpc_adm, bounce_tx_id);
				mdev_rpc_adm_sync_mask_locked(m);
			}
		}
		if (m->set_pd_tbl)
			(void)vgpu_set_pd_abort_prep(m->set_pd_tbl);
		mutex_unlock(&m->pin_lock);
		mutex_unlock(&m->chan_lock);
		if (bounce_tx_id && (bounce_rb || bounce_ambig)) {
			mdev_finalize_rpc_bounces(m, bounce_tx_id, bounce_rb, bounce_ambig);
			mutex_lock(&m->pin_lock);
			if (m->rpc_adm) {
				(void)vgpu_rpc_adm_end_ctrl(m->rpc_adm, bounce_tx_id);
				mdev_rpc_adm_sync_mask_locked(m);
			}
			mutex_unlock(&m->pin_lock);
		}
		wake_up_all(&m->alloc_wq);
	}
	if (fn == RPC_FN_UNLOAD_GUEST && mdev_is_v3(m)) {
		/* GB202 has no Booter Unload; unlink guest queues immediately after
		 * posting the fn=47 reply so the kthread never polls freed queue pages. */
		WRITE_ONCE(m->queue_linked, false);
		kfree(m->q_ptes);
		m->q_ptes = NULL;
		m->q_pte_count = 0;
	}
}

static bool guest_poll_cmd_queue(struct vgpu_rs_mdev *m)
{
	__le32 wp_le = 0;
	u32 wp;
	bool handled = false;

	if (!m->queue_linked || atomic_read(&m->open_count) <= 0)
		return false;

	/* Command queue TX header writePtr is at cmd_off + 0x10 */
	if (guest_q_rw(m, m->q_cmd_off + 0x10u, &wp_le, 4, false))
		return false;
	wp = le32_to_cpu(wp_le);
	if (wp >= m->q_cmd_mc)
		return false;

	while (m->q_cmd_rp != wp && !kthread_should_stop()) {
		u32 slot = m->q_cmd_rp;
		u64 off0 = m->q_cmd_off + m->q_entry_off + (u64)slot * GSPRM_ELEM_SIZE;
		u32 elem_count, fn = 0, res = 0, rpc_seq = 0, i;
		size_t payload_len = 0, total_bytes;
		int rc;

		/* Stop consuming queued commands immediately if an earlier command
		 * quarantined/closed the VM, a VFIO reset is pending, or VRAM
		 * eviction requested cooperative parking (#99 Astra R2 #9). */
		if (!READ_ONCE(m->queue_linked) || !mdev_rpc_dispatch_allowed(m) ||
		    READ_ONCE(m->gsp_pause_req) ||
		    READ_ONCE(m->reset_req_gen) > READ_ONCE(m->reset_done_gen))
			return handled;

		if (guest_q_rw(m, off0, m->rpc_req_buf, GSPRM_ELEM_SIZE, false))
			return handled;

		elem_count = get_unaligned_le32(m->rpc_req_buf + 0x28u);
		{
			u32 pending = (wp >= slot) ? (wp - slot) : (m->q_cmd_mc - slot + wp);
			if (!elem_count || elem_count > 16u || elem_count > pending) {
				pr_err_ratelimited("vgpu_rs[vm%u]: bad guest cmd elem_count=%u pending=%u at slot=%u\n",
						   m->vm_id, elem_count, pending, slot);
				return handled;
			}
		}
		for (i = 1; i < elem_count; i++) {
			u32 s = (slot + i) % m->q_cmd_mc;
			u64 offi = m->q_cmd_off + m->q_entry_off + (u64)s * GSPRM_ELEM_SIZE;
			if (guest_q_rw(m, offi, m->rpc_req_buf + (size_t)i * GSPRM_ELEM_SIZE,
				       GSPRM_ELEM_SIZE, false))
				return handled;
		}
		total_bytes = (size_t)elem_count * GSPRM_ELEM_SIZE;
		m->q_cmd_rp = (m->q_cmd_rp + elem_count) % m->q_cmd_mc;

		/* Publish our updated cmd readPtr into status RX header (stat_off + 0x20) */
		{
			__le32 rp_le = cpu_to_le32(m->q_cmd_rp);
			guest_q_rw(m, m->q_stat_off + 0x20u, &rp_le, 4, true);
		}

		rc = vgpu_rpc_decode_record(m->rpc_req_buf, total_bytes,
					    &fn, &res, &payload_len);
		if (rc != VGPU_OK) {
			pr_err("vgpu_rs[vm%u]: guest cmd decode failed rc=%d slot=%u elems=%u\n",
			       m->vm_id, rc, slot, elem_count);
			continue;
		}
		/* OpenRM's rpcRmApiAlloc_GSP writes rpc_hdr.length = 64 (header only) and
		 * appends paramsSize bytes right after the 32-byte alloc header! */
		if (fn == RPC_FN_GSP_RM_ALLOC && payload_len >= 24) {
			u32 psize = get_unaligned_le32(m->rpc_req_buf + GSPRM_RECORD_PAYLOAD_OFF + 20);
			size_t full_len = 32u + (size_t)psize;
			if (full_len > payload_len &&
			    GSPRM_RECORD_PAYLOAD_OFF + full_len <= total_bytes)
				payload_len = full_len;
		}
		rpc_seq = get_unaligned_le32(m->rpc_req_buf + 0x30u + 0x18u);
		{
			size_t expected_pl = payload_len;
			/* R580 (580.178.04) rpc_gsp_rm_control_v03_00 header is 40 bytes vs 24 bytes on R570. */
			size_t ctrl_hdr = mdev_is_zero_fb(m) ? 40u : 24u;
			if (fn == RPC_FN_GSP_RM_CONTROL && payload_len >= 20 &&
			    elem_count == 16u) {
				u32 ps = get_unaligned_le32(m->rpc_req_buf + GSPRM_RECORD_PAYLOAD_OFF + 16);
				if (ps <= (4u << 20) && ctrl_hdr + (size_t)ps > expected_pl)
					expected_pl = ctrl_hdr + (size_t)ps;
			} else if (fn == RPC_FN_GSP_RM_ALLOC && payload_len >= 24 &&
				   elem_count == 16u) {
				u32 ps = get_unaligned_le32(m->rpc_req_buf + GSPRM_RECORD_PAYLOAD_OFF + 20);
				if (ps <= (4u << 20) && 32u + (size_t)ps > expected_pl)
					expected_pl = 32u + (size_t)ps;
			}
			if (fn == RPC_FN_CONTINUATION) {
				if (m->split_rem > 0) {
					if (payload_len >= m->split_rem || elem_count < 16u) {
						size_t first_len = min_t(size_t, m->split_first_len,
									 VGPU_RX_BUF_SIZE - GSPRM_RECORD_PAYLOAD_OFF);
						size_t total_exp = (m->split_exp_rem <= SIZE_MAX - m->split_first_len)
							? (m->split_first_len + m->split_exp_rem) : first_len;
						size_t rem = (total_exp > first_len) ? (total_exp - first_len) : 0u;
						size_t hdr_len = (m->split_fn == RPC_FN_GSP_RM_CONTROL) ? ctrl_hdr : 32u;
						bool bidir = (m->split_fn == RPC_FN_GSP_RM_CONTROL);
						u32 seq = m->split_seq;
						const u32 max_cont_chunks = 256u;
						u32 cont_chunks = 0u;
						m->split_rem = 0;
						/* Bidirectional >64K RPCs (GSP_RM_CONTROL) require lead + CONTINUATION_RECORDs;
						 * non-bidirectional >64K RPCs (GSP_RM_ALLOC) take a single lead record. */
						if (first_len > 0) {
							memset(m->rpc_rsp_buf, 0, first_len);
							memcpy(m->rpc_rsp_buf, m->split_hdr,
							       min_t(size_t, hdr_len, first_len));
							if (guest_post_status_record(m, m->split_fn,
										     bidir ? 0u : 0x56u, seq,
										     m->rpc_rsp_buf,
										     bidir ? first_len : min_t(size_t, hdr_len, first_len)) == 0 &&
							    bidir) {
								while (rem > 0 && cont_chunks < max_cont_chunks &&
								       !kthread_should_stop() &&
								       !READ_ONCE(m->gsp_pause_req) &&
								       READ_ONCE(m->reset_req_gen) <= READ_ONCE(m->reset_done_gen) &&
								       READ_ONCE(m->queue_linked)) {
									size_t chunk = min_t(size_t, rem, first_len);
									if (chunk == 0u)
										break;
									seq++;
									cont_chunks++;
									memset(m->rpc_rsp_buf, 0, chunk);
									if (guest_post_status_record(m, RPC_FN_CONTINUATION, 0u,
												     seq, m->rpc_rsp_buf, chunk) != 0)
										break;
									rem -= chunk;
								}
							}
						}
					} else {
						m->split_rem -= payload_len;
					}
				}
				continue;
			}
			if (expected_pl > payload_len) {
				u32 cmd = payload_len >= 12 ?
					  get_unaligned_le32(m->rpc_req_buf + GSPRM_RECORD_PAYLOAD_OFF + 8) : 0;
				size_t hdr_len = (fn == RPC_FN_GSP_RM_CONTROL) ? ctrl_hdr : 32u;
				m->split_fn = fn;
				m->split_seq = rpc_seq;
				m->split_rem = expected_pl - payload_len;
				m->split_first_len = payload_len;
				m->split_exp_rem = expected_pl - payload_len;
				memset(m->split_hdr, 0, sizeof(m->split_hdr));
				memcpy(m->split_hdr, m->rpc_req_buf + GSPRM_RECORD_PAYLOAD_OFF,
				       min_t(size_t, payload_len, hdr_len));
				if (fn == RPC_FN_GSP_RM_CONTROL) {
					put_unaligned_le32(0x56u, m->split_hdr + 12); /* NV_ERR_NOT_SUPPORTED */
				} else if (fn == RPC_FN_GSP_RM_ALLOC) {
					put_unaligned_le32(0x56u, m->split_hdr + 16); /* NV_ERR_NOT_SUPPORTED */
				}
				pr_info("vgpu_rs[vm%u]: draining split >64K RPC fn=%u cmd=0x%08x pl=%zu exp=%zu rem=%zu\n",
					m->vm_id, fn, cmd, payload_len, expected_pl, m->split_rem);
				continue;
			}
		}
		guest_handle_one_rpc(m, fn, rpc_seq,
				     m->rpc_req_buf + GSPRM_RECORD_PAYLOAD_OFF,
				     payload_len);
		handled = true;
		if (!READ_ONCE(m->queue_linked))
			break;

		/* Re-read guest writePtr in case more commands arrived */
		if (guest_q_rw(m, m->q_cmd_off + 0x10u, &wp_le, 4, false))
			break;
		wp = le32_to_cpu(wp_le);
		if (wp >= m->q_cmd_mc)
			break;
	}
	if (handled)
		atomic64_set(&m->last_activity_ns, ktime_get_ns());
	return handled;
}

static void mdev_poll_phys_nonstall_irqs(struct vgpu_rs_dev *d)
{
	unsigned long flags;
	u32 l0, l1, i;

	if (!d || !d->bar0_lo)
		return;

	spin_lock_irqsave(&d->nonstall_lock, flags);
	l0 = vgpu_rs_phys_read32(d, 0x00b81000u);
	l1 = vgpu_rs_phys_read32(d, 0x00b81004u);
	if (l0)
		vgpu_rs_phys_write32(d, 0x00b81000u, l0);
	if (l1)
		vgpu_rs_phys_write32(d, 0x00b81004u, l1);
	if (l0 || l1) {
		for (i = 0; i < ARRAY_SIZE(d->active_mdevs); i++) {
			struct vgpu_rs_mdev *vm = d->active_mdevs[i];
			unsigned long bflags;
			int inj;

			if (!vm || vm->parent != d || !READ_ONCE(vm->queue_linked) ||
			    !vm->bar0_model || atomic_read(&vm->doorbell_seen) == 0)
				continue;
			spin_lock_irqsave(&vm->bar0_lock, bflags);
			inj = vgpu_guest_bar0_raise_nonstall(vm->bar0_model, l0, l1);
			spin_unlock_irqrestore(&vm->bar0_lock, bflags);
			if (inj == 1) {
				atomic64_set(&vm->last_activity_ns, ktime_get_ns());
				mdev_inject_irq(vm, 0);
			}
		}
	}
	spin_unlock_irqrestore(&d->nonstall_lock, flags);
}

/* Atomically maintain the 0-based active_mdevs[0..31] nonstall IRQ fanout
 * registry across dynamic vm_id lease transitions (evict -> 0, resume -> new_vm_id,
 * close/remove -> 0). Never registers vm_id == 0 and always scrubs any stale slot
 * pointing to m (#101 Astra H1, Auditor H1). */
void mdev_active_reg_update(struct vgpu_rs_dev *d, struct vgpu_rs_mdev *m, u32 new_vm_id)
{
	unsigned long ns_flags;
	u32 i;

	if (!d || !m)
		return;
	spin_lock_irqsave(&d->nonstall_lock, ns_flags);
	for (i = 0; i < ARRAY_SIZE(d->active_mdevs); i++) {
		if (d->active_mdevs[i] == m)
			d->active_mdevs[i] = NULL;
	}
	if (new_vm_id >= 1u && new_vm_id <= ARRAY_SIZE(d->active_mdevs))
		d->active_mdevs[new_vm_id - 1u] = m;
	spin_unlock_irqrestore(&d->nonstall_lock, ns_flags);
}

int vgpu_rs_gsp_thread(void *data)
{
	struct vgpu_rs_mdev *m = data;
	struct vgpu_rs_dev *d = m->parent;

	/* active_mdevs registration is strictly serialized under m->evict_lock
	 * in vgpu_vfio_open() and mdev_resume_vram_slice() so thread startup
	 * can never clobber a concurrent resume (#101 Astra R2 H1). */
	pr_info("vgpu_rs[vm%u]: GSP proxy kthread started\n", READ_ONCE(m->vm_id));
	while (!kthread_should_stop()) {
		unsigned long bflags;
		bool do_reset = false;
		u64 reset_target = 0ULL;
		u64 boot_gpa = 0ULL;
		bool boot_is_cot = false;

		/* Cooperatively park at top-of-loop during VRAM slice eviction (#99)
		 * using a spinlock-serialized sequence counter under evict_wq.lock to
		 * prevent Dekker/stale gsp_paused races across rapid evict/resume
		 * (#99 Auditor #1). Exit uses kthread_should_stop() ONLY (#99 Astra R2 #1). */
		if (READ_ONCE(m->gsp_pause_req)) {
			unsigned long pflags;
			bool should_park;
			u64 parked_seq = 0ULL;

			spin_lock_irqsave(&m->evict_wq.lock, pflags);
			should_park = m->gsp_pause_req;
			if (should_park) {
				parked_seq = m->gsp_pause_req_seq;
				m->gsp_pause_ack_seq = parked_seq;
				WRITE_ONCE(m->gsp_paused, true);
			}
			spin_unlock_irqrestore(&m->evict_wq.lock, pflags);
			if (should_park) {
				wake_up_all(&m->evict_wq);
				wait_event(m->gsp_wq,
					   kthread_should_stop() ||
					   !READ_ONCE(m->gsp_pause_req) ||
					   READ_ONCE(m->gsp_pause_req_seq) != parked_seq);
				spin_lock_irqsave(&m->evict_wq.lock, pflags);
				WRITE_ONCE(m->gsp_paused, false);
				spin_unlock_irqrestore(&m->evict_wq.lock, pflags);
				wake_up_all(&m->evict_wq);
			}
			continue;
		}

		/* Claim reset or boot under ONE bar0_lock critical section with strict
		 * reset priority so a post-reset boot is never linked before its reset. */
		spin_lock_irqsave(&m->bar0_lock, bflags);
		if (m->reset_req_gen > m->reset_done_gen) {
			do_reset = true;
			reset_target = m->reset_req_gen;
		} else if (m->pending_rmargs_gpa && atomic_read(&m->open_count) > 0) {
			boot_gpa = m->pending_rmargs_gpa;
			boot_is_cot = m->pending_gb202_cot;
			WRITE_ONCE(m->pending_rmargs_gpa, 0ULL);
			m->pending_gb202_cot = false;
		}
		spin_unlock_irqrestore(&m->bar0_lock, bflags);

		if (do_reset) {
			/* Propagate drain failure: if quiesce/drain timed out or quarantined,
			 * do NOT revoke BAR1 or clear TSG/queue state while an admitted op
			 * may still be active. Keep admission CLOSED until all BAR1/TSG/queue
			 * cleanup finishes, then reopen (Astra R6/R7 #4). */
			if (!mdev_quiesce_and_unpin(m, false)) {
				spin_lock_irqsave(&m->bar0_lock, bflags);
				m->reset_quarantined = true;
				WRITE_ONCE(m->reset_done_gen, reset_target);
				spin_unlock_irqrestore(&m->bar0_lock, bflags);
				wake_up_all(&m->reset_wq);
				continue;
			}
			m->emul_golden_hc = 0;
			m->emul_golden_ho = 0;
			m->split_rem = 0;
			m->xp_cya1_init = false;
			atomic_set(&m->doorbell_seen, 0);
			{
				unsigned long rflags;
				bool rev_ok;
				bool reset_ok = false;

				spin_lock_irqsave(&m->bar_root_lock, rflags);
				m->bar1_revoked = true;
				m->bar1_pd3e = 0;
				m->bar1_pd3e_from_base = false;
				m->bar2_pd3e = 0;
				m->bar_root_epoch++;
				atomic_inc(&m->bar_tlb_gen);
				spin_unlock_irqrestore(&m->bar_root_lock, rflags);
				rev_ok = mdev_revoke_bar1_hw(m);
				mutex_lock(&m->chan_lock);
				memset(m->tsgs, 0, sizeof(m->tsgs));
				if (!rev_ok) {
					if (m->rel_fsm)
						(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
					m->teardown_quarantined = true;
				}
				mutex_unlock(&m->chan_lock);

				WRITE_ONCE(m->queue_linked, false);
				kfree(m->q_ptes);
				m->q_ptes = NULL;
				m->q_pte_count = 0;
				if (rev_ok)
					reset_ok = mdev_restart_admission_after_reset(m);
				spin_lock_irqsave(&m->bar0_lock, bflags);
				if (reset_ok && !m->reset_quarantined)
					WRITE_ONCE(m->reset_ok_gen, reset_target);
				else
					m->reset_quarantined = true;
				WRITE_ONCE(m->reset_done_gen, reset_target);
				spin_unlock_irqrestore(&m->bar0_lock, bflags);
				wake_up_all(&m->reset_wq);
			}
			continue;
		}

		if (boot_gpa) {
			if (READ_ONCE(m->queue_linked)) {
				/* Guest reloaded driver without an explicit Booter Unload;
				 * run full checked quiesce/drain/unpin, keep admission closed
				 * across queue teardown, clear TSGs, and abort on failure (Astra R7 #4). */
				if (!mdev_quiesce_and_unpin(m, false))
					continue;
				mutex_lock(&m->chan_lock);
				memset(m->tsgs, 0, sizeof(m->tsgs));
				mutex_unlock(&m->chan_lock);
				WRITE_ONCE(m->queue_linked, false);
				kfree(m->q_ptes);
				m->q_ptes = NULL;
				m->q_pte_count = 0;
				mdev_restart_admission_after_reset(m);
			}
			if (mdev_rpc_dispatch_allowed(m))
				guest_parse_and_link_queues(m, boot_gpa, boot_is_cot);
		}

		if (READ_ONCE(m->queue_linked) && mdev_rpc_dispatch_allowed(m)) {
			(void)guest_poll_cmd_queue(m);
			mdev_poll_phys_nonstall_irqs(m->parent);
			mdev_reap_all_shadows(m);

			if (!kthread_should_stop() &&
			    READ_ONCE(m->reset_req_gen) <= READ_ONCE(m->reset_done_gen) &&
			    READ_ONCE(m->pending_rmargs_gpa) == 0ULL) {
				u32 warm_us = min_t(u32, READ_ONCE(vgpu_rpc_warm_poll_us), 5000u);
				if (warm_us > 0u) {
					u64 now_ns = ktime_get_ns();
					u64 last_ns = (u64)atomic64_read(&m->last_activity_ns);
					if (last_ns != 0ULL && now_ns >= last_ns &&
					    (now_ns - last_ns) < (u64)warm_us * 1000ULL) {
						if (atomic_xchg(&m->gsp_kick, 0) == 0)
							usleep_range(10, 25);
						continue;
					}
				}
			}
		}

		wait_event_interruptible_timeout(
			m->gsp_wq,
			kthread_should_stop() ||
			READ_ONCE(m->gsp_pause_req) ||
			atomic_xchg(&m->gsp_kick, 0) ||
			READ_ONCE(m->reset_req_gen) > READ_ONCE(m->reset_done_gen) ||
			READ_ONCE(m->pending_rmargs_gpa) != 0,
			msecs_to_jiffies(1));
	}
	mdev_active_reg_update(d, m, 0u);
	pr_info("vgpu_rs[vm%u]: GSP proxy kthread stopped\n", READ_ONCE(m->vm_id));
	return 0;
}


void vgpu_rs_mdev_release_golden(struct vgpu_rs_dev *d, bool hw_stopped_clean)
{
	if (!d)
		return;
	mutex_lock(&d->golden_lock);
	if (hw_stopped_clean) {
		mdev_golden_reset_unlocked(d, true);
		d->golden_ctx_done = false;
		d->golden_quarantined = false;
	} else {
		mdev_golden_reset_unlocked(d, false);
		if (d->golden_quarantined)
			pr_err("vgpu_rs: GSP teardown failed/incomplete — retaining firmware-visible PF golden DMA to prevent UAF\n");
	}
	mutex_unlock(&d->golden_lock);
}

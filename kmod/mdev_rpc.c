// SPDX-License-Identifier: MIT
/*
 * mdev_rpc.c - Guest queue parser, GSP proxy kthread, RPC forwarding callbacks, and golden context capture.
 */

#include "vgpu_rs_mdev_internal.h"

static int gl_timed_raw_rpc(struct vgpu_rs_dev *d, u32 function, const void *req, size_t req_len,
			    u32 *res, void *rsp, size_t cap, size_t *rlen);
static void gl_time_cb(int which, u64 t0);

static void mdev_golden_reset_unlocked(struct vgpu_rs_dev *d, bool force_hw_stopped);
static u32 mdev_remap_handle_in(struct vgpu_rs_mdev *m, u32 gh);

DEFINE_MUTEX(g_singleton_lock);
struct vgpu_singleton_slot g_sgl_0afe;
struct vgpu_singleton_slot g_sgl_0a9f;
bool g_golden_ctx_done;
bool g_golden_quarantined; /* firmware-visible buffers kept allocated until unload (Astra R3 #11) */
u32 g_golden_owner_vm_id;
DEFINE_MUTEX(g_golden_lock);
/* Golden context capture buffer IDs: 9 = ctx header, 10 = zcull/pm, 11 = main ctx */
struct vgpu_golden_buf g_golden_bufs[3];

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

/* Only the VM's own GSP proxy thread may call this: it owns rpc_frame_buf and
 * q_stat_*. It can take chan_lock and sleep, so never call it under d->rpc_lock.
 * @max_tries: how often to check for queue space, with 0.5-1 ms in between. */
static bool rpc_post_trace;
module_param(rpc_post_trace, bool, 0644);
MODULE_PARM_DESC(rpc_post_trace, "Log every message posted to the guest (replies and events; debug)");

static int guest_post_status_record_tries(struct vgpu_rs_mdev *m, u32 function,
					  u32 rpc_result, u32 rpc_seq,
					  const void *payload, size_t payload_len,
					  u32 max_tries)
{
	size_t total_len = 0;
	u32 elem_count, i;
	int rc;

	if (!READ_ONCE(m->queue_linked) || !m->rpc_frame_buf)
		return -ENODEV;
	if (READ_ONCE(rpc_post_trace)) {
		u32 w[3] = { 0, 0, 0 };

		memcpy(w, payload, min_t(size_t, payload_len, sizeof(w)));
		pr_info("vgpu_rs[vm%u]: TRACE post fn=0x%x res=0x%x seq=%u len=%zu w=%08x %08x %08x\n",
			m->vm_id, function, rpc_result, rpc_seq, payload_len, w[0], w[1], w[2]);
	}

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

		for (tries = 0; tries < max_tries && !kthread_should_stop() &&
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
			if (tries + 1u < max_tries)
				usleep_range(500, 1000);
		}
		if (!has_space) {
			if (max_tries > 1u)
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

static int guest_post_status_record(struct vgpu_rs_mdev *m, u32 function,
				    u32 rpc_result, u32 rpc_seq,
				    const void *payload, size_t payload_len)
{
	return guest_post_status_record_tries(m, function, rpc_result, rpc_seq,
					      payload, payload_len, 2000u);
}

/* Post queued events to the guest. Only for the VM's own thread. An event that
 * does not fit in the guest's queue stays here for the next pass. */
static void mdev_events_drain(struct vgpu_rs_mdev *m)
{
	unsigned long flags;
	u32 n, head;
	bool have;
	int rc;

	for (n = 0; n < VGPU_EVQ_LEN; n++) {
		spin_lock_irqsave(&m->ev_lock, flags);
		have = m->evq_cnt != 0u;
		head = m->evq_head;
		spin_unlock_irqrestore(&m->ev_lock, flags);
		if (!have)
			return;
		/* Producers only write free slots, so this one is stable unlocked. */
		rc = guest_post_status_record_tries(m, RPC_EVT_POST_EVENT, 0, 0,
						    m->evq[head].data, m->evq[head].len, 1u);
		if (rc == -ENOSPC)
			return;
		if (rc)
			pr_warn_ratelimited("vgpu_rs[vm%u]: event post failed rc=%d, event lost\n",
					    m->vm_id, rc);
		spin_lock_irqsave(&m->ev_lock, flags);
		m->evq_head = (head + 1u) % VGPU_EVQ_LEN;
		m->evq_cnt--;
		spin_unlock_irqrestore(&m->ev_lock, flags);
	}
}

/* Forget everything queued for the guest driver that is going away. Call from the
 * VM's own thread, or after that thread has stopped. */
void mdev_events_clear(struct vgpu_rs_mdev *m)
{
	unsigned long flags;

	spin_lock_irqsave(&m->ev_lock, flags);
	m->evq_head = 0;
	m->evq_cnt = 0;
	memset(m->preempt_ev, 0, sizeof(m->preempt_ev));
	spin_unlock_irqrestore(&m->ev_lock, flags);
}

/* Preempt-completion pointers (notifiers 138/139).
 *
 * GSP sends a completion to every registered client of every VM, so one request can
 * give this guest several events with the same pointer, and other VMs' pointers too.
 * A pointer therefore stays valid after a delivery. It is forgotten only when
 *  - the request that introduced it failed (before the guest sees the failure), or
 *  - the guest driver goes away: unload, reload, reset, close (mdev_events_clear()), or
 *  - all slots are used: then the oldest one that already completed is replaced.
 * The guest never gets a pointer that its current driver did not register.
 *
 * Returns true if @ptr was not in the set yet. */
static bool mdev_preempt_ev_add(struct vgpu_rs_mdev *m, u64 ptr)
{
	u32 i, free = U32_MAX, done = U32_MAX, oldest = 0, slot = U32_MAX;
	bool added = false, lost = false;
	unsigned long flags;

	if (!ptr)
		return false;
	spin_lock_irqsave(&m->ev_lock, flags);
	for (i = 0; i < ARRAY_SIZE(m->preempt_ev); i++) {
		if (m->preempt_ev[i].ptr == ptr) {
			slot = i;
			break;
		}
		if (!m->preempt_ev[i].ptr) {
			free = i;
			continue;
		}
		if (!m->preempt_ev[i].waiting &&
		    (done == U32_MAX || m->preempt_ev[i].stamp < m->preempt_ev[done].stamp))
			done = i;
		if (m->preempt_ev[i].stamp < m->preempt_ev[oldest].stamp)
			oldest = i;
	}
	if (slot == U32_MAX) {
		added = true;
		slot = free != U32_MAX ? free : done;
		if (slot == U32_MAX) {
			slot = oldest;
			lost = true;
		}
	}
	m->preempt_ev[slot].ptr = ptr;
	m->preempt_ev[slot].stamp = ++m->preempt_ev_stamp;
	m->preempt_ev[slot].waiting = true;
	spin_unlock_irqrestore(&m->ev_lock, flags);
	if (lost)
		pr_warn_ratelimited("vgpu_rs[vm%u]: too many outstanding preempt events, oldest forgotten\n",
				    m->vm_id);
	return added;
}

static void mdev_preempt_ev_forget(struct vgpu_rs_mdev *m, u64 ptr)
{
	unsigned long flags;
	u32 i;

	spin_lock_irqsave(&m->ev_lock, flags);
	for (i = 0; i < ARRAY_SIZE(m->preempt_ev); i++) {
		if (m->preempt_ev[i].ptr == ptr) {
			memset(&m->preempt_ev[i], 0, sizeof(m->preempt_ev[i]));
			break;
		}
	}
	spin_unlock_irqrestore(&m->ev_lock, flags);
}

/* True if this guest registered @ptr. Caller holds ev_lock. */
static bool mdev_preempt_ev_match_locked(struct vgpu_rs_mdev *m, u64 ptr)
{
	u32 i;

	for (i = 0; i < ARRAY_SIZE(m->preempt_ev); i++) {
		if (m->preempt_ev[i].ptr == ptr) {
			m->preempt_ev[i].waiting = false;
			return true;
		}
	}
	return false;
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
	had_untracked = m->rpc_alloc_untracked;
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
		m->rpc_alloc_untracked = false;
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
	mutex_lock(&g_golden_lock);
	if (!g_golden_ctx_done && g_golden_owner_vm_id == m->vm_id) {
		if (all_ok && !g_golden_quarantined) {
			mdev_golden_reset_unlocked(m->parent, false);
		} else {
			u32 gk;
			for (gk = 0; gk < 3u; gk++) {
				if (g_golden_bufs[gk].pf_cpu || g_golden_bufs[gk].pf_vram_pa)
					g_golden_bufs[gk].fw_visible = true;
			}
			g_golden_quarantined = true;
			pr_warn("vgpu_rs[vm%u]: root cleanup failed or golden quarantined — retaining PF buffers until confirmed FW stop\n",
				m->vm_id);
		}
	}
	mutex_unlock(&g_golden_lock);
	return all_ok;
}

/* Helper: release PF-owned golden capture buffers under g_golden_lock.
 * When `force_hw_stopped` is false, any buffer previously made visible to GSP
 * firmware (`fw_visible == true`) is NEVER freed (Astra R4 #11). */
static void mdev_golden_reset_unlocked(struct vgpu_rs_dev *d, bool force_hw_stopped)
{
	u32 gk;
	bool any_retained = false;

	for (gk = 0; gk < 3u; gk++) {
		kvfree(g_golden_bufs[gk].data);
		g_golden_bufs[gk].data = NULL;
		g_golden_bufs[gk].snap_len = 0;
		g_golden_bufs[gk].nz_dw = 0;

		if (!force_hw_stopped && g_golden_bufs[gk].fw_visible &&
		    (g_golden_bufs[gk].pf_cpu || g_golden_bufs[gk].pf_vram_pa)) {
			g_golden_quarantined = true;
			any_retained = true;
			continue;
		}
		if (g_golden_bufs[gk].pf_cpu && d && d->pdev)
			dma_free_coherent(&d->pdev->dev, g_golden_bufs[gk].pf_sz,
					  g_golden_bufs[gk].pf_cpu,
					  g_golden_bufs[gk].pf_dma);
		if (g_golden_bufs[gk].pf_vram_pa && g_golden_bufs[gk].pf_sz && d)
			(void)vgpu_rs_phys_vram_zero(d, g_golden_bufs[gk].pf_vram_pa,
						     g_golden_bufs[gk].pf_sz);
		memset(&g_golden_bufs[gk], 0, sizeof(g_golden_bufs[gk]));
	}
	if (!any_retained)
		g_golden_owner_vm_id = 0u;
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

static bool guest_track_root_client(struct vgpu_rs_mdev *m, u32 host_client, u32 guest_client)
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
			m->root_guest[i] = guest_client;
			ok = true;
			break;
		}
		if (m->root_clients[i] == 0 && empty_slot < 0)
			empty_slot = (s32)i;
	}
	if (!ok && empty_slot >= 0) {
		m->root_clients[empty_slot] = host_client;
		m->root_guest[empty_slot] = guest_client;
		if ((u32)(empty_slot + 1) > m->root_client_count)
			m->root_client_count = (u32)(empty_slot + 1);
		ok = true;
	}
	mutex_unlock(&m->chan_lock);
	return ok;
}

/* Reverse of the root-client map: host client handle -> guest client handle.
 * Returns 0 if this mdev does not own that host client. Used to redirect GSP
 * POST_EVENT notifications (addressed with the host client) back to the guest. */
static u32 mdev_host_root_to_guest(struct vgpu_rs_mdev *m, u32 host_client)
{
	u32 i, cnt, g = 0;

	/* Lockless: this runs from the non-stall poll under g_nonstall_lock (atomic),
	 * so it must not take chan_lock. root_clients[]/root_guest[] are aligned u32s;
	 * a racy read at worst misses a just-added entry (retried on the next event). */
	if (!host_client)
		return 0;
	cnt = min_t(u32, READ_ONCE(m->root_client_count), (u32)ARRAY_SIZE(m->root_clients));
	for (i = 0; i < cnt; i++) {
		if (READ_ONCE(m->root_clients[i]) == host_client) {
			g = READ_ONCE(m->root_guest[i]);
			break;
		}
	}
	return g;
}

/* -------------------------------------------------------------------------
 * Guest queue chain parser (LibOS -> RMARGS -> MESSAGE_QUEUE_INIT_ARGUMENTS)
 * ------------------------------------------------------------------------- */

static bool rmargs_dump;
module_param(rmargs_dump, bool, 0644);
MODULE_PARM_DESC(rmargs_dump, "Log 256 bytes of the guest's GSP_ARGUMENTS_CACHED and the queue arguments read from it when a guest driver boots (default 0)");

static bool guest_62x = true;
module_param(guest_62x, bool, 0644);
MODULE_PARM_DESC(guest_62x, "Recognise a 62x guest driver by the \"GSP \" magic in its start-up block and parse it in the 62x layout (default 1). 0 = ignore the magic and treat every guest as the 570 layout, as before");

/* 62x guest (620.85.02 / 621.47): the block starts with a 16-byte "GSP " header and the
 * queue arguments moved to +16. Step 1 only: decode, validate, record the generation and
 * log. The 62x queue transport (v2 status header, pointers in BAR0 registers
 * 0x110c00/04/80/84, 0x18 element header, no checksum) is not implemented, so the queues
 * are deliberately left unlinked and no q_* field is touched. */
static int guest_parse_args_62x(struct vgpu_rs_mdev *m, u64 gsp_args_gpa)
{
	struct vgpu_gsp_args_62x a;
	u8 raw[GSPRM_ARGS_62X_PREFIX];
	int rc;

	rc = vfio_dma_rw(&m->vdev, gsp_args_gpa, raw, sizeof(raw), false);
	if (rc) {
		pr_err("vgpu_rs[vm%u]: 62x GSP args read failed gpa=0x%llx rc=%d\n",
		       m->vm_id, gsp_args_gpa, rc);
		return rc;
	}

	memset(&a, 0, sizeof(a));
	rc = vgpu_gsp_args_parse_v1(raw, sizeof(raw), &a);
	if (rc != VGPU_GSP_ARGS_LAYOUT_62X) {
		pr_err("vgpu_rs[vm%u]: 62x GSP args refused rc=%d reason=%u (1 short, 2 size, 3 encrypted, 4 mq flags, 5 address, 6 ptes, 7 element, 8 geometry)\n",
		       m->vm_id, rc, a.reject_reason);
		return rc < 0 ? rc : -EINVAL;
	}

	WRITE_ONCE(m->guest_abi, VGPU_GUEST_ABI_62X);
	pr_info("vgpu_rs[vm%u]: 62x guest detected: args size=0x%x flags=0x%llx mq_flags=0x%llx pa=0x%llx ptes=%u\n",
		m->vm_id, a.args_size, (u64)a.args_flags, (u64)a.mq_flags,
		(u64)a.shared_mem_pa, a.pte_count);
	pr_info("vgpu_rs[vm%u]: 62x queues: cmd off=0x%llx size=0x%x slots=%u, stat off=0x%llx size=0x%x slots=%u, entry_off=0x%x elem hdr=0x%x min=0x%x max=0x%x align hdr=%u elem=%u\n",
		m->vm_id, (u64)a.cmd_queue_off, a.cmd_queue_size, a.cmd_msg_count,
		(u64)a.stat_queue_off, a.stat_queue_size, a.stat_msg_count,
		a.entry_off, a.elem_hdr_size, a.elem_size_min, a.elem_size_max,
		a.hdr_align, a.elem_align);
	pr_warn("vgpu_rs[vm%u]: 62x queue transport is not implemented yet; guest queues NOT linked\n",
		m->vm_id);
	return -EOPNOTSUPP;
}

static int guest_parse_and_link_queues(struct vgpu_rs_mdev *m, u64 rmargs_gpa, bool is_gb202_cot)
{
	struct gsprm_libos_region *regions;
	struct gsprm_mq_init_args mq;
	struct gsprm_tx_hdr tx;
	u64 gsp_args_gpa = 0;
	u32 total_size, i, zero = 0;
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

	if (READ_ONCE(rmargs_dump)) {
		u8 *raw = kzalloc(256, GFP_KERNEL);

		/* What a guest driver of another generation hands over (62x: "GSP " magic,
		 * queue arguments at +16/+24). Log only; nothing below changes. */
		if (raw && !vfio_dma_rw(&m->vdev, gsp_args_gpa, raw, 256, false)) {
			pr_info("vgpu_rs[vm%u]: RMARGS dump gpa=0x%llx (libos args at 0x%llx)\n",
				m->vm_id, gsp_args_gpa, rmargs_gpa);
			print_hex_dump(KERN_INFO, "vgpu_rs rmargs: ", DUMP_PREFIX_OFFSET, 16, 4,
				       raw, 256, false);
		} else {
			pr_info("vgpu_rs[vm%u]: RMARGS dump read failed gpa=0x%llx\n",
				m->vm_id, gsp_args_gpa);
		}
		kfree(raw);
	}
	rc = vfio_dma_rw(&m->vdev, gsp_args_gpa, &mq, sizeof(mq), false);
	if (rc) {
		if (READ_ONCE(rmargs_dump))
			pr_info("vgpu_rs[vm%u]: MQ args read failed rc=%d\n", m->vm_id, rc);
		return rc;
	}
	if (READ_ONCE(rmargs_dump))
		pr_info("vgpu_rs[vm%u]: MQ args as 570 layout: pa=0x%llx ptes=%u cmd_off=0x%llx stat_off=0x%llx\n",
			m->vm_id, (u64)mq.shared_mem_pa, (u32)mq.pte_count,
			(u64)mq.cmd_queue_off, (u64)mq.stat_queue_off);

	/* Generation switch: the first word of a 62x block is the "GSP " magic. A 570 block
	 * starts with a page-aligned address, whose low 12 bits are zero, so it never matches.
	 * With guest_62x=0 the magic is ignored and everything below runs as before. */
	WRITE_ONCE(m->guest_abi, VGPU_GUEST_ABI_570);
	if (READ_ONCE(guest_62x) && lower_32_bits(mq.shared_mem_pa) == VGPU_GSP_ARGS_MAGIC)
		return guest_parse_args_62x(m, gsp_args_gpa);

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
		total_size = (u32)total64;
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

static void mdev_query_and_bind_token_force(struct vgpu_rs_mdev *m,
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

	if (!ch || !ch->active || (ch->token_bound && !force_requery))
		return;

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
				return;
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
				return;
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
			return;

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
			}
		}
		mutex_unlock(&m->map_lock);
		if (irc == VGPU_OK) {
			ch->guest_token = guest_tok;
			ch->work_token = host_tok;
			ch->token_bound = true;
			mdev_patch_work_tok_notif_locked(m, ch);
		} else {
			pr_warn("vgpu_rs[vm%u]: TokenMap insert FAILED ho=0x%x guest=0x%x host=0x%x rc=%d\n",
				m->vm_id, ch->ho, guest_tok, host_tok, irc);
		}
	} else if (!mdev_is_v3(m) &&
		   m->parent->chip.profile_id != VGPU_PROFILE_TU102_RTX2080TI &&
		   !ch->token_bound && ch->is_phys_ce &&
		   ch->ho == 0x2u && (ch->flags & 0x200000u)) {
		/* GA102/AD102 kernel RM boot physical-CE channel (ho=0x2) fallback: CE runlist 0x10000 + VM bank.
		 * On TU102 (async LCE runlists 8..10) and GB202, leave unbound until the first doorbell so the
		 * hardware-selected runlist is bound & locked via vgpu_profile_engine_runlist_v1. */
		u32 guest_chid = (((ch->flags >> 12) & 0x1ffu) * 8u) + ((ch->flags >> 8) & 7u);
		u32 vm_chid_off = (m->vm_id > 1u) ? ((m->vm_id - 1u) * 128u) : 0u;
		u32 guest_tok = 0x00010000u | (guest_chid & 0xffffu);
		u32 host_tok = 0x00010000u | ((guest_chid + vm_chid_off) & 0xffffu);
		int irc;

		mutex_lock(&m->map_lock);
		irc = vgpu_tokenmap_insert(m->tmap, m->vm_id, m->generation, guest_tok, host_tok);
		mutex_unlock(&m->map_lock);
		if (irc == VGPU_OK) {
			ch->guest_token = guest_tok;
			ch->work_token = host_tok;
			ch->token_bound = true;
			mdev_patch_work_tok_notif_locked(m, ch);
		}
	}
}

static void mdev_query_and_bind_token(struct vgpu_rs_mdev *m, struct vgpu_guest_chan *ch,
				      u32 host_hc)
{
	mdev_query_and_bind_token_force(m, ch, host_hc, false);
}

/* A bound token on runlist 0 was re-queried after every TSG/channel schedule of
 * any program. On AD107 the GR runlist is 0, so every GR channel cost one GSP RPC
 * per schedule, under chan_lock: ~23 ms per schedule and ~0.7 s of blocked
 * doorbells when a program starts (2026-12-21). A real token never changes, so
 * with tokq_rl0_stable a bound runlist-0 token is re-queried until one query
 * returns it unchanged, then left alone. Unbound channels are always queried. */
static bool tokq_rl0_stable;
module_param(tokq_rl0_stable, bool, 0644);
MODULE_PARM_DESC(tokq_rl0_stable, "Stop re-querying a bound runlist-0 work token once a query returned it unchanged (default off)");

void mdev_query_all_unbound_tokens(struct vgpu_rs_mdev *m)
{
	bool is_v3 = mdev_is_v3(m);
	u32 k;
	for (k = 0; k < ARRAY_SIZE(m->chans); k++) {
		struct vgpu_guest_chan *ch = &m->chans[k];
		u32 rl = is_v3 ? ((ch->work_token >> 16) & 0x7fu)
			       : (ch->work_token >> 16);

		if (!ch->active || (ch->token_bound && rl != 0u))
			continue;
		if (ch->token_bound && ch->tok_rl0_stable && READ_ONCE(tokq_rl0_stable))
			continue;
		{
			u32 hhc = mdev_remap_handle_in(m, ch->hc);
			bool was_bound = ch->token_bound;
			u32 old_tok = ch->work_token;

			mdev_query_and_bind_token_force(m, ch, hhc, true);
			ch->tok_rl0_stable = was_bound && ch->token_bound && ch->work_token == old_tok;
		}
	}
}

static bool mdev_is_internal_handle(struct vgpu_rs_dev *d, u32 gh)
{
	return gh && (gh == d->static_info.h_internal_client ||
		      gh == d->static_info.h_internal_device ||
		      gh == d->static_info.h_internal_subdevice);
}

/* Reject any guest handle targeting another VM's or host's 0xc1dXxxxx root prefix (Verus policy). */
static bool mdev_is_foreign_root_handle(struct vgpu_rs_mdev *m, u32 gh)
{
	struct vgpu_rs_dev *d = m->parent;
	bool is_int = mdev_is_internal_handle(d, gh);
	bool owned = false;

	if (!gh || is_int)
		return false;
	if (gh == d->host_client) {
		u32 hh = 0;
		mutex_lock(&m->map_lock);
		owned = (vgpu_handlemap_lookup(m->hmap, m->vm_id, m->generation, gh, &hh, NULL) == VGPU_OK);
		mutex_unlock(&m->map_lock);
	}
	return vgpu_policy_foreign_root_v1(gh, is_int ? 1u : 0u, d->host_client, owned ? 1u : 0u) != 0u;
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

static bool rpc_trace;
module_param(rpc_trace, bool, 0644);
/* Bytes emitted from payload+20 for fn=76 control requests. The 24-byte
 * R570 control header means a value of 192 captures the full 184-byte
 * 0x90f10106 parameter structure, including all page-level descriptors.
 * Keep the default bounded to avoid unexpectedly large trace logs.
 */
static unsigned int rpc_trace_ctrl_bytes = 48;
module_param(rpc_trace_ctrl_bytes, uint, 0644);
MODULE_PARM_DESC(rpc_trace, "Log every guest GSP RPC request and reply (debug; default off)");

static bool rl_watch;
module_param(rl_watch, bool, 0644);
MODULE_PARM_DESC(rl_watch, "After each guest RPC, log GR runlist/CHRAM state when it changes (debug, read-only; default off)");
void mdev_rl_watch(struct vgpu_rs_mdev *m, u32 fn, u32 what);

static bool force_tsg_submit;
module_param(force_tsg_submit, bool, 0644);
MODULE_PARM_DESC(force_tsg_submit, "Clear bSkipSubmit on guest NVA06C GPFIFO_SCHEDULE so GSP submits the runlist (debug; default off)");

static inline u32 rpc_trace_w(const uint8_t *p, size_t len, size_t off)
{
	return (p && len >= off + 4u) ? get_unaligned_le32(p + off) : 0u;
}

static void mdev_rpc_post_reply_cb(void *vctx, uint32_t fn_num, uint32_t rpc_res,
				   uint32_t rpc_seq, const uint8_t *payload, size_t len)
{
	struct vgpu_rs_mdev *m = vctx;

	if (READ_ONCE(rpc_trace))
		pr_info("vgpu_rs[vm%u]: TRACE rsp fn=%u seq=%u res=0x%x len=%zu w=%08x %08x %08x %08x %08x\n",
			m->vm_id, fn_num, rpc_seq, rpc_res, len,
			rpc_trace_w(payload, len, 0), rpc_trace_w(payload, len, 4),
			rpc_trace_w(payload, len, 8), rpc_trace_w(payload, len, 12),
			rpc_trace_w(payload, len, 16));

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
	/* Events GSP sent before this reply go first, as on real hardware. */
	mdev_events_drain(m);
	/* The guest may free the KEVENT once it sees the failure, so forget it first. */
	if (m->preempt_ev_new && (rpc_res != 0u || len < 16u ||
				  get_unaligned_le32(payload + 12u) != 0u))
		mdev_preempt_ev_forget(m, m->preempt_ev_new);
	guest_post_status_record(m, fn_num, rpc_res, rpc_seq, payload, len);
}

static int32_t mdev_rpc_host_raw_cb(void *vctx, uint32_t fn_num, const uint8_t *tx, size_t tx_len,
				    uint8_t *rsp, size_t rsp_cap, uint32_t *out_rpc_res,
				    size_t *out_rsp_len)
{
	struct vgpu_rs_mdev *m = vctx;
	u32 res = 0;
	size_t rlen = 0;
	int rc;

	if (fn_num == RPC_FN_GSP_RM_CONTROL) {
		size_t ctrl_hdr = mdev_is_zero_fb(m) ? 40u : 24u;
		if (tx_len >= ctrl_hdr + 88u && get_unaligned_le32(tx + 8u) == 0x20800a56u) {
			pr_warn("vgpu_rs[vm%u]: OOB_XID xid=%u msg='%.80s'\n",
				m->vm_id, get_unaligned_le32(tx + ctrl_hdr),
				(const char *)(tx + ctrl_hdr + 4u));
		}
	}
	/* Mark every allocated PF golden capture buffer of this VM as firmware-visible
	 * BEFORE submitting RPC_FN_GSP_RM_CONTROL to GSP-RM so a later cross-request
	 * abort(false) can NEVER free DMA that firmware already received (Astra R4 #11). */
	if (fn_num == RPC_FN_GSP_RM_CONTROL) {
		mutex_lock(&g_golden_lock);
		if (!g_golden_ctx_done && g_golden_owner_vm_id == m->vm_id) {
			u32 gk;
			for (gk = 0; gk < 3u; gk++) {
				if (g_golden_bufs[gk].pf_cpu || g_golden_bufs[gk].pf_vram_pa)
					g_golden_bufs[gk].fw_visible = true;
			}
		}
		mutex_unlock(&g_golden_lock);
	}
	if (fn_num == RPC_FN_GSP_RM_ALLOC || fn_num == RPC_FN_ALLOC_MEMORY) {
		bool inject_cancel = (fn_num == RPC_FN_GSP_RM_ALLOC &&
				      tx_len >= 32u + 132u &&
				      get_unaligned_le32(tx + 12u) == 0xc56fu &&
				      get_unaligned_le32(tx + 32u + 128u) == 0x0bu &&
				      vgpu_fault_consume(m->vm_id, m->generation,
							 VGPU_FAULT_PRE_SUBMIT_CANCEL));
		mutex_lock(&m->pin_lock);
		if (m->rpc_alloc_inflight) {
			/* Cancel overlapping unsubmitted ALLOC / ALLOC_MEMORY BEFORE firmware sees its pins. */
			if (inject_cancel || m->rpc_alloc_canceled ||
			    (m->unmap_inval_active &&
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
	}
	rc = gl_timed_raw_rpc(m->parent, fn_num, tx, tx_len, &res, rsp, rsp_cap, &rlen);
	if (rc != VGPU_OK) {
		if (fn_num == RPC_FN_GSP_RM_ALLOC || fn_num == RPC_FN_ALLOC_MEMORY) {
			mutex_lock(&m->pin_lock);
			if (m->rpc_alloc_inflight)
				m->rpc_alloc_ambiguous_reply = true;
			mutex_unlock(&m->pin_lock);
		}
		pr_warn("vgpu_rs[vm%u]: RPC fn=%u host_rpc rc=%d\n", m->vm_id, fn_num, rc);
		return rc;
	}
	if (fn_num == RPC_FN_GSP_RM_ALLOC && tx_len >= 32u + 132u &&
	    get_unaligned_le32(tx + 12u) == 0xc56fu &&
	    get_unaligned_le32(tx + 32u + 128u) == 0x0bu &&
	    res == 0u && (rlen < 20u || get_unaligned_le32(rsp + 16u) == 0u) &&
	    vgpu_fault_consume(m->vm_id, m->generation, VGPU_FAULT_AMBIG_CHAN_ALLOC)) {
		/* Test-only fault: firmware accepted the shadowed channel ALLOC,
		 * now simulate an ambiguous transport timeout before reply commit. */
		mutex_lock(&m->pin_lock);
		if (m->rpc_alloc_inflight)
			m->rpc_alloc_ambiguous_reply = true;
		mutex_unlock(&m->pin_lock);
		return -ETIMEDOUT;
	}
	if (fn_num == RPC_FN_GSP_RM_ALLOC) {
		if (res != 0u || (rlen >= 20u && get_unaligned_le32(rsp + 16u) != 0u)) {
			mutex_lock(&m->pin_lock);
			if (m->rpc_alloc_inflight)
				m->rpc_alloc_definitely_rejected = true;
			mutex_unlock(&m->pin_lock);
		} else if (rlen < 20u) {
			mutex_lock(&m->pin_lock);
			if (m->rpc_alloc_inflight)
				m->rpc_alloc_ambiguous_reply = true;
			mutex_unlock(&m->pin_lock);
		}
	} else if (fn_num == RPC_FN_ALLOC_MEMORY) {
		if (res != 0u) {
			mutex_lock(&m->pin_lock);
			if (m->rpc_alloc_inflight)
				m->rpc_alloc_definitely_rejected = true;
			mutex_unlock(&m->pin_lock);
		}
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
	if (READ_ONCE(rpc_trace))
		pr_info("vgpu_rs[vm%u]: TRACE root client guest=0x%08x -> host=0x%08x class=0x%x rc=%d\n",
			m->vm_id, guest_hc, host_hc, hcls, hrc);
	if (hrc != VGPU_OK || !guest_track_root_client(m, host_hc, guest_hc)) {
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
					       guest_gp_entries, (size_t)guest_mthdbuf_sz,
					       true, init_inst, mdev_is_v3(m),
					       (u32)slot_ul, pd0_cpu, pd0_dma);
		kfree(init_inst);
		if (!sc) {
			clear_bit(slot_ul, m->shadow_slot_bm);
			pr_warn_ratelimited("vgpu_rs[vm%u]: failed to allocate physical-CE shadow channel (vm_cnt=%d pf_cnt=%u)\n",
					    m->vm_id, atomic_read(&m->shadow_chan_cnt),
					    vgpu_ce_shadow_pf_active_count());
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
	sc->owner_host_root = sc->owner_root ? mdev_remap_handle_in(m, sc->owner_root) : 0u;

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
			u64 tx_bounce[2] = { 0, 0 };
			u32 tx_bounce_cnt = 0;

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
			tx_bounce_cnt = min_t(u32, m->rpc_alloc_bounce_cnt, ARRAY_SIZE(tx_bounce));
			for (ri = 0; ri < tx_bounce_cnt; ri++)
				tx_bounce[ri] = m->rpc_alloc_bounce_dma[ri];
			m->rpc_alloc_bounce_cnt = 0u;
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
			for (ri = 0; ri < tx_bounce_cnt; ri++)
				ch->bounce_dma[ri] = (dma_addr_t)tx_bounce[ri];
			mdev_note_bounce_owned(tx_bounce_cnt);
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
			ch->active = true;
			if (k + 1u > m->chan_hi_water)
				m->chan_hi_water = k + 1u;
			if (!ch->inst_is_sys && ch->inst_base) {
				set_bit((unsigned long)(((ch->inst_base + 0x200u) >> 12) & 0xfffULL),
					m->inst_pdb_bloom);
				set_bit((unsigned long)(((ch->inst_base + 0x69fu) >> 12) & 0xfffULL),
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
						s->mirror_installed = false;
				}
			}
			spin_unlock_irqrestore(&m->pdb_lock, pflags);
			/* Handoff complete: ch->active=true with ctrl_sys_ranges is now visible
			 * under chan_lock, so mark committed and clear rpc_alloc_inflight under pin_lock. */
			mutex_lock(&m->pin_lock);
			m->rpc_alloc_committed = true;
			m->rpc_alloc_inflight = false;
			mutex_unlock(&m->pin_lock);
			bound_ch = ch;
			break;
		}
	}
	mutex_unlock(&m->chan_lock);

	if (bound_ch) {
		int prot_rc = 0;

		if (!info->inst_is_sys && info->inst_base)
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
			mdev_query_and_bind_token_force(m, &m->chans[ck], host_hc, true);
		}
		break;
	}
	mutex_unlock(&m->chan_lock);

	if (((mdev_is_v3(m) && (hcls == 0xcd97u || hcls == 0xce97u)) ||
	     (m->parent->chip.profile_id == VGPU_PROFILE_AD102_RTX4090 && hcls == 0xc997u) ||
	     (m->parent->chip.profile_id == VGPU_PROFILE_GA102_RTX3090 && hcls == 0xc797u) ||
	     (m->parent->chip.profile_id == VGPU_PROFILE_TU102_RTX2080TI && hcls == 0xc597u)) &&
	    hp == 0xbaba0045u) {
		u32 gk, expected_cnt = 0u, ok_cnt = 0u;
		bool all_ok = true;

		mutex_lock(&g_golden_lock);
		if (!g_golden_ctx_done && !g_golden_quarantined &&
		    g_golden_owner_vm_id == m->vm_id) {
			/* Only capture bid 10 (GLOBAL_BUNDLE_CB) and bid 11 (GLOBAL_PAGEPOOL);
			 * bid 9 (PRIV_ACCESS_MAP) is zero on GA102 570.144 and never replayed. */
			for (gk = 1u; gk < 3u; gk++) {
				u64 sz = g_golden_bufs[gk].sz;
				u32 nz = 0, w;
				u32 *dw;
				bool read_ok = false;

				if (!sz || sz > (2ULL << 20) || !g_golden_bufs[gk].gpa) {
					all_ok = false;
					continue;
				}
				expected_cnt++;
				kvfree(g_golden_bufs[gk].data);
				g_golden_bufs[gk].data = NULL;
				g_golden_bufs[gk].snap_len = 0;
				g_golden_bufs[gk].nz_dw = 0;
				g_golden_bufs[gk].data = kvzalloc(sz, GFP_KERNEL);
				if (!g_golden_bufs[gk].data) {
					all_ok = false;
					continue;
				}
				dw = (u32 *)g_golden_bufs[gk].data;
				/* Snapshot EXCLUSIVELY from PF-owned capture buffers unmapped from
				 * VM 1 (zero guest provenance, Astra Round-2 #11), then mirror the
				 * firmware-written template back to VM 1's guest buffer. */
				if (g_golden_bufs[gk].is_sys && g_golden_bufs[gk].pf_cpu &&
				    g_golden_bufs[gk].pf_sz == (size_t)sz) {
					memcpy(g_golden_bufs[gk].data, g_golden_bufs[gk].pf_cpu, sz);
					read_ok = true;
				} else if (!g_golden_bufs[gk].is_sys && g_golden_bufs[gk].pf_vram_pa &&
					   g_golden_bufs[gk].pf_sz == (size_t)sz) {
					if (vgpu_rs_phys_vram_rw(m->parent,
								 g_golden_bufs[gk].pf_vram_pa,
								 g_golden_bufs[gk].data,
								 sz, false) == 0)
						read_ok = true;
				}
				if (read_ok) {
					for (w = 0; w < sz / 4u; w++)
						if (dw[w])
							nz++;
				}
				if (read_ok && nz > 0u) {
					if (mdev_guest_mem_rw(m, g_golden_bufs[gk].gpa,
							      g_golden_bufs[gk].is_sys,
							      g_golden_bufs[gk].data,
							      sz, true) != 0) {
						all_ok = false;
						kvfree(g_golden_bufs[gk].data);
						g_golden_bufs[gk].data = NULL;
						continue;
					}
					g_golden_bufs[gk].snap_len = (size_t)sz;
					g_golden_bufs[gk].nz_dw = nz;
					ok_cnt++;
					pr_info("vgpu_rs[vm%u]: snapshotted PF-owned golden bid=%u sz=0x%llx nz_dw=%u\n",
						m->vm_id, g_golden_bufs[gk].bid, sz, nz);
				} else {
					kvfree(g_golden_bufs[gk].data);
					g_golden_bufs[gk].data = NULL;
					g_golden_bufs[gk].snap_len = 0;
					g_golden_bufs[gk].nz_dw = 0;
					all_ok = false;
				}
			}
			/* Publish golden cache ONLY when BOTH bid 10 & 11 succeeded (Astra #11).
			 * On failure after PROMOTE_CTX ran on firmware, quarantine PF buffers
			 * until unload rather than freeing firmware-visible DMA (Astra R3 #11). */
			if (all_ok && expected_cnt == 2u && ok_cnt == 2u &&
			    g_golden_bufs[1].snap_len > 0 && g_golden_bufs[2].snap_len > 0) {
				g_golden_ctx_done = true;
			} else {
				pr_warn("vgpu_rs[vm%u]: incomplete PF golden snapshot (ok=%u/%u) — quarantining PF buffers until unload\n",
					m->vm_id, ok_cnt, expected_cnt);
				g_golden_quarantined = true;
			}
		}
		mutex_unlock(&g_golden_lock);
	}
}

static uint32_t mdev_rpc_sgl_acquire_cb(void *vctx, uint32_t cmd)
{
	struct vgpu_rs_mdev *m = vctx;
	struct vgpu_singleton_slot *slot = (cmd == 0x20800afeu) ? &g_sgl_0afe : &g_sgl_0a9f;
	u32 waits;

	for (waits = 0; waits < 1000u; waits++) {
		mutex_lock(&g_singleton_lock);
		if (slot->state == VGPU_SGL_ACTIVE) {
			mutex_unlock(&g_singleton_lock);
			return VGPU_RPC_SGL_EMULATE_OK;
		}
		if (slot->state == VGPU_SGL_UNCLAIMED) {
			slot->state = VGPU_SGL_PENDING;
			slot->owner_vm_id = m->vm_id;
			slot->owner_gen = m->generation;
			mutex_unlock(&g_singleton_lock);
			return VGPU_RPC_SGL_CLAIMED;
		}
		if (slot->state == VGPU_SGL_QUARANTINED) {
			mutex_unlock(&g_singleton_lock);
			return VGPU_RPC_SGL_FAIL_BUSY;
		}
		mutex_unlock(&g_singleton_lock);
		usleep_range(2000, 5000);
	}
	return VGPU_RPC_SGL_FAIL_BUSY;
}

static void mdev_rpc_sgl_finish_cb(void *vctx, uint32_t cmd, uint32_t transport_ok,
				   uint32_t ctrl_status)
{
	struct vgpu_rs_mdev *m = vctx;
	struct vgpu_singleton_slot *slot = (cmd == 0x20800afeu) ? &g_sgl_0afe : &g_sgl_0a9f;

	mutex_lock(&g_singleton_lock);
	if (slot->owner_vm_id == m->vm_id && slot->state == VGPU_SGL_PENDING) {
		if (!transport_ok) {
			slot->state = VGPU_SGL_QUARANTINED;
		} else if (ctrl_status == 0u) {
			slot->state = VGPU_SGL_ACTIVE;
		} else {
			slot->state = VGPU_SGL_UNCLAIMED;
			slot->owner_vm_id = 0;
		}
	}
	mutex_unlock(&g_singleton_lock);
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
		for (k = 0; k < cnt; k++) {
			struct vgpu_pt_node *nd = nodes[k];

			memset(nd->cpu, 0, 4096);
			nd->gcopy_valid = false;
			nd->dirty = true; nd->dr_part = false;
			nd->child_dirty = true;
			nd->cd_exact = true;
			nd->alias_chk = false;
			nd->hash_valid = false;
			nd->reserved_slot = -1;
			mdev_propagate_child_dirty(m, nd);
			levels[k].pa = (u64)nd->dma;
			levels[k].ap = 4u; /* GMMU_APERTURE_SYS_COH */
		}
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

	for (waits = 0; waits < 1000u; waits++) {
		mutex_lock(&g_golden_lock);
		if (g_golden_quarantined) {
			mutex_unlock(&g_golden_lock);
			return VGPU_RPC_GOLDEN_TIMEOUT;
		}
		if (g_golden_ctx_done) {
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
					    !g_golden_bufs[idx].data ||
					    g_golden_bufs[idx].nz_dw == 0u ||
					    g_golden_bufs[idx].snap_len != (size_t)entries[k].esz ||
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
								      g_golden_bufs[idx].data,
								      g_golden_bufs[idx].snap_len, true) == 0) {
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
			mutex_unlock(&g_golden_lock);
			break;
		}
		if (g_golden_owner_vm_id == 0u || g_golden_owner_vm_id == m->vm_id) {
			bool any_fw_vis = false;
			u32 gk;

			if (g_golden_owner_vm_id == 0u) {
				mdev_golden_reset_unlocked(m->parent, false);
			} else {
				for (gk = 0; gk < 3u; gk++) {
					if (g_golden_bufs[gk].fw_visible &&
					    (g_golden_bufs[gk].pf_cpu || g_golden_bufs[gk].pf_vram_pa)) {
						any_fw_vis = true;
						break;
					}
				}
			}
			if (any_fw_vis) {
				/* Same VM already submitted firmware-visible capture buffers that
				 * have not completed yet: refuse overlapping capture (Astra R4 #11). */
				mutex_unlock(&g_golden_lock);
				return VGPU_RPC_GOLDEN_TIMEOUT;
			}
			g_golden_owner_vm_id = m->vm_id;
			claimed = true;
			mutex_unlock(&g_golden_lock);
			break;
		}
		mutex_unlock(&g_golden_lock);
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
	mutex_lock(&g_golden_lock);
	if (g_golden_quarantined) {
		rc = -EIO;
		goto out_unlock;
	}
	if (!g_golden_ctx_done && g_golden_owner_vm_id == m->vm_id) {
		if (!sz || sz > (2ULL << 20)) {
			rc = -EINVAL;
			goto out_unlock;
		}
		/* Never free a previously recorded PF capture buffer for the same bid
		 * (prevents DMA UAF if a duplicate descriptor ever reached capture, Astra R3 #11). */
		if (g_golden_bufs[idx].pf_cpu != NULL || g_golden_bufs[idx].pf_vram_pa != 0ULL) {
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
			g_golden_bufs[idx].pf_cpu = pfcpu;
			g_golden_bufs[idx].pf_dma = pfdma;
			g_golden_bufs[idx].pf_sz = (size_t)sz;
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
			g_golden_bufs[idx].pf_vram_pa = pf_vram;
			g_golden_bufs[idx].pf_sz = (size_t)sz;
			if (out_pf_pa)
				*out_pf_pa = pf_vram;
		}
		g_golden_bufs[idx].bid = bid;
		g_golden_bufs[idx].is_sys = (is_sys != 0u);
		g_golden_bufs[idx].gpa = gpa;
		g_golden_bufs[idx].host_dma = hdma;
		g_golden_bufs[idx].sz = sz;
	}
out_unlock:
	mutex_unlock(&g_golden_lock);
	return rc;
}

static void mdev_rpc_golden_abort_cb(void *vctx, uint32_t firmware_visible)
{
	struct vgpu_rs_mdev *m = vctx;

	mutex_lock(&g_golden_lock);
	if (!g_golden_ctx_done && g_golden_owner_vm_id == m->vm_id) {
		if (firmware_visible != 0u) {
			u32 gk;
			/* Request was already sent to GSP-RM: mark all allocated capture slots
			 * firmware-visible and quarantine until confirmed FW stop (Astra R4 #11). */
			for (gk = 0; gk < 3u; gk++) {
				if (g_golden_bufs[gk].pf_cpu || g_golden_bufs[gk].pf_vram_pa)
					g_golden_bufs[gk].fw_visible = true;
			}
			g_golden_quarantined = true;
			pr_warn("vgpu_rs[vm%u]: PROMOTE_CTX failed/ambiguous after firmware submit — quarantining PF golden buffers until confirmed FW stop\n",
				m->vm_id);
		} else {
			/* Never free any slot previously marked firmware-visible by an earlier
			 * request (Astra R4 #11). */
			mdev_golden_reset_unlocked(m->parent, false);
		}
	}
	mutex_unlock(&g_golden_lock);
}

static void mdev_rpc_sync_vas_cb(void *vctx, uint32_t mark_bar1_pts_dirty)
{
	struct vgpu_rs_mdev *m = vctx;

	u64 t0 = ktime_get_ns();

	if (mark_bar1_pts_dirty)
		mdev_mark_bar1_mapped_pts_dirty(m);
	mdev_sync_all_vas(m);
	gl_time_cb(0, t0);
}

static void mdev_rpc_query_unbound_cb(void *vctx)
{
	struct vgpu_rs_mdev *m = vctx;

	u64 t0 = ktime_get_ns();

	mutex_lock(&m->chan_lock);
	mdev_query_all_unbound_tokens(m);
	mutex_unlock(&m->chan_lock);
	gl_time_cb(1, t0);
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
				}
			}
			mutex_unlock(&m->map_lock);
			if (irc == VGPU_OK) {
				ch->guest_token = guest_tok;
				ch->work_token = host_tok;
				ch->token_bound = true;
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
				mdev_detach_chan_shadow_locked(m, &m->chans[k], true);
				(void)vgpu_chan_submit_deactivate(&m->chans[k].submit);
				m->chans[k].pending_submit_seq = 0ULL;
				m->chans[k].pending_submit_canceled = false;
				spin_lock_irqsave(&m->pdb_lock, pflags);
				if (m->chans[k].hw_inst_dma && freed_host_cnt < ARRAY_SIZE(m->rpc_free_host_dmas))
					m->rpc_free_host_dmas[freed_host_cnt++] = (u64)m->chans[k].hw_inst_dma;
				if (m->chans[k].hw_ramfc_dma && freed_host_cnt < ARRAY_SIZE(m->rpc_free_host_dmas))
					m->rpc_free_host_dmas[freed_host_cnt++] = (u64)m->chans[k].hw_ramfc_dma;
				freed_host_cnt = mdev_chan_take_bounce(&m->chans[k], m->rpc_free_host_dmas, freed_host_cnt, ARRAY_SIZE(m->rpc_free_host_dmas));
				m->chans[k].hw_inst_cpu = NULL;
				m->chans[k].hw_inst_dma = 0;
				m->chans[k].hw_inst_sz = 0;
				m->chans[k].hw_ramfc_dma = 0;
				m->chans[k].active = false;
				m->chans[k].inst_base = 0;
				spin_unlock_irqrestore(&m->pdb_lock, pflags);
				if (freed_inst)
					mdev_invalidate_inst_base_ptes(m, freed_inst);
			}
		}
		for (k = 0; k < ARRAY_SIZE(m->tsgs); k++) {
			if (m->tsgs[k].active && m->tsgs[k].hc == hr)
				m->tsgs[k].active = false;
		}
		freed_host_cnt = mdev_take_tsg_bounce(m, hr, 0u, m->rpc_free_host_dmas, freed_host_cnt, ARRAY_SIZE(m->rpc_free_host_dmas));
		for (k = 0; k < ARRAY_SIZE(m->set_pd3); k++) {
			if (m->set_pd3[k].active && m->set_pd3[k].hc == hr)
				m->set_pd3[k].active = false;
		}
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
		if (!list_empty(&m->shadow_confirmed_free) || freed_host_cnt > 0u) {
			dma_wmb();
			if (!m->teardown_quarantined &&
			    !READ_ONCE(m->parent->pf_fatal_reset) &&
			    READ_ONCE(m->parent->pf_stop_state) == VGPU_PF_STOP_RUNNING &&
			    mdev_flush_phys_mmu(m->parent) == 0) {
				if (!list_empty(&m->shadow_confirmed_free))
					mdev_dispose_confirmed_shadows_locked(m, true, true);
				for (k = 0; k < freed_host_cnt; k++)
					mdev_free_contig_by_dma(m, m->rpc_free_host_dmas[k]);
			} else {
				m->teardown_quarantined = true;
			}
		}
		mdev_note_unresolved_shadow_stats_locked(m);
		mutex_unlock(&m->chan_lock);
	} else {
		u32 freed_host_cnt = 0;

		mutex_lock(&m->chan_lock);
		for (k = 0; k < ARRAY_SIZE(m->tsgs); k++) {
			if (m->tsgs[k].active && m->tsgs[k].hc == hr &&
			    (m->tsgs[k].ho == ho || m->tsgs[k].hp == ho)) {
				m->tsgs[k].active = false;
				freed_host_cnt = mdev_take_tsg_bounce(m, hr, m->tsgs[k].ho, m->rpc_free_host_dmas, freed_host_cnt, ARRAY_SIZE(m->rpc_free_host_dmas));
			}
		}
		for (k = 0; k < ARRAY_SIZE(m->set_pd3); k++) {
			if (m->set_pd3[k].active && m->set_pd3[k].hc == hr &&
			    (m->set_pd3[k].hvas == ho || m->set_pd3[k].hd == ho))
				m->set_pd3[k].active = false;
		}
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
				mutex_lock(&m->map_lock);
				if (ch->token_bound) {
					vgpu_tokenmap_remove(m->tmap, m->vm_id, m->generation,
							     ch->guest_token);
					vgpu_tokenmap_remove_by_host(m->tmap, ch->work_token);
					ch->token_bound = false;
				}
				mutex_unlock(&m->map_lock);
				mdev_detach_ce_pre_overlays_chan(m, k, ch->submit.incarnation);
				mdev_detach_chan_shadow_locked(m, ch, true);
				(void)vgpu_chan_submit_deactivate(&ch->submit);
				ch->pending_submit_seq = 0ULL;
				ch->pending_submit_canceled = false;
				spin_lock_irqsave(&m->pdb_lock, pflags);
				if (ch->hw_inst_dma && freed_host_cnt < ARRAY_SIZE(m->rpc_free_host_dmas))
					m->rpc_free_host_dmas[freed_host_cnt++] = (u64)ch->hw_inst_dma;
				if (ch->hw_ramfc_dma && freed_host_cnt < ARRAY_SIZE(m->rpc_free_host_dmas))
					m->rpc_free_host_dmas[freed_host_cnt++] = (u64)ch->hw_ramfc_dma;
				freed_host_cnt = mdev_chan_take_bounce(ch, m->rpc_free_host_dmas, freed_host_cnt, ARRAY_SIZE(m->rpc_free_host_dmas));
				ch->hw_inst_cpu = NULL;
				ch->hw_inst_dma = 0;
				ch->hw_inst_sz = 0;
				ch->hw_ramfc_dma = 0;
				ch->ce_guard_rejected = false;
				ch->active = false;
				ch->inst_base = 0;
				spin_unlock_irqrestore(&m->pdb_lock, pflags);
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
		if (!list_empty(&m->shadow_confirmed_free) || freed_host_cnt > 0u) {
			dma_wmb();
			if (!m->teardown_quarantined &&
			    !READ_ONCE(m->parent->pf_fatal_reset) &&
			    READ_ONCE(m->parent->pf_stop_state) == VGPU_PF_STOP_RUNNING &&
			    mdev_flush_phys_mmu(m->parent) == 0) {
				if (!list_empty(&m->shadow_confirmed_free))
					mdev_dispose_confirmed_shadows_locked(m, true, true);
				for (k = 0; k < freed_host_cnt; k++)
					mdev_free_contig_by_dma(m, m->rpc_free_host_dmas[k]);
			} else {
				m->teardown_quarantined = true;
			}
		}
		mdev_note_unresolved_shadow_stats_locked(m);
		mutex_unlock(&m->chan_lock);
	}
}

static int32_t mdev_rpc_set_pd_prep_cb(void *vctx, uint32_t hc, uint32_t hvas,
				       uint64_t gpa, uint32_t pdb_sys,
				       int32_t *out_slot, uint64_t *out_mirror_dma)
{
	struct vgpu_rs_mdev *m = vctx;
	u64 mirror_dma = 0;
	u32 vid_cnt = 0, sys_cnt = 0, i;
	s32 slot_idx = -1;

	mutex_lock(&m->chan_lock);
	for (i = 0; i < ARRAY_SIZE(m->set_pd3); i++) {
		if (m->set_pd3[i].active && m->set_pd3[i].hc == hc &&
		    m->set_pd3[i].hvas == hvas) {
			slot_idx = (s32)i;
			break;
		}
		if (!m->set_pd3[i].active && slot_idx < 0)
			slot_idx = (s32)i;
	}
	if (slot_idx < 0) {
		mutex_unlock(&m->chan_lock);
		pr_warn("vgpu_rs[vm%u]: set_pd3 table full — rejecting SET_PAGE_DIR\n", m->vm_id);
		return -ENOSPC;
	}
	m->pt_any_changed = false;
	if (mdev_mirror_pd3_root(m, gpa, pdb_sys != 0u, &mirror_dma, &vid_cnt, &sys_cnt)) {
		if (m->pt_any_changed)
			m->mmu_flush_pending = true;
		mutex_unlock(&m->chan_lock);
		pr_warn("vgpu_rs[vm%u]: SET_PAGE_DIR mirror failed gpa=0x%llx sys=%u\n",
			m->vm_id, gpa, pdb_sys);
		return -EIO;
	}
	if (m->pt_any_changed || m->mmu_flush_pending) {
		u64 hw_gen = mdev_pt_hw_gen(m);

		if (mdev_flush_phys_mmu(m->parent) != 0) {
			m->mmu_flush_pending = true;
			m->teardown_quarantined = true;
			mutex_unlock(&m->chan_lock);
			pr_err("vgpu_rs[vm%u]: SET_PAGE_DIR MMU flush failed — rejecting publication\n",
			       m->vm_id);
			return -EIO;
		}
		m->mmu_flush_pending = false;
		m->pt_flushed_gen = hw_gen;
	}
	mutex_unlock(&m->chan_lock);
	*out_slot = slot_idx;
	*out_mirror_dma = mirror_dma;
	return 0;
}

static void mdev_rpc_set_pd_commit_cb(void *vctx, int32_t slot_idx, uint32_t hc, uint32_t hd,
				      uint32_t hvas, uint64_t gpa, uint32_t pdb_sys,
				      uint64_t mirror_dma)
{
	struct vgpu_rs_mdev *m = vctx;
	u32 ci;

	if (slot_idx < 0 || (u32)slot_idx >= ARRAY_SIZE(m->set_pd3))
		return;
	mutex_lock(&m->chan_lock);
	m->set_pd3[slot_idx].hc = hc;
	m->set_pd3[slot_idx].hd = hd;
	m->set_pd3[slot_idx].hvas = hvas;
	m->set_pd3[slot_idx].gpa = gpa;
	m->set_pd3[slot_idx].is_sys = (pdb_sys != 0u);
	m->set_pd3[slot_idx].mirror_dma = mirror_dma;
	m->set_pd3[slot_idx].active = true;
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
		ch->pdb_unset = false;
		ch->mirror_pd3_dma = 0;
		ch->pdb_epoch++;
		ch->pd3_cache_gen = 0;
		spin_unlock_irqrestore(&m->pdb_lock, pflags);
	}
	atomic_inc(&m->va_tlb_gen);
	atomic_set(&m->pt_vram_dirty, 1);
	mutex_unlock(&m->chan_lock);
}

static void mdev_rpc_unset_pd_commit_cb(void *vctx, uint32_t hc, uint32_t hvas)
{
	struct vgpu_rs_mdev *m = vctx;
	u32 i;

	mutex_lock(&m->chan_lock);
	for (i = 0; i < ARRAY_SIZE(m->set_pd3); i++) {
		if (m->set_pd3[i].active && m->set_pd3[i].hc == hc &&
		    m->set_pd3[i].hvas == hvas)
			m->set_pd3[i].active = false;
	}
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
	};

	struct vgpu_alloc_mem_entry *pending_am = NULL;
	bool track_alloc_mem = (fn == RPC_FN_ALLOC_MEMORY && payload_len >= 16u &&
				get_unaligned_le32(payload + 12u) == 0x81u);
	bool track_free = (fn == RPC_FN_FREE);

	atomic_set(&m->pt_vram_dirty, 1);
	m->rpc_count++;
	if (!m->rpc_tx_host_buf || !m->rpc_rsp_buf || payload_len > VGPU_RX_BUF_SIZE ||
	    !mdev_slice_lease_valid(m) || !mdev_rpc_dispatch_allowed(m)) {
		guest_post_status_record(m, fn, 0x1fu, rpc_seq, payload, payload_len);
		return;
	}
	if (fn == RPC_FN_DUP_OBJECT && payload_len >= 20u) {
		u32 dup_hcs = get_unaligned_le32(payload + 12u);
		u32 dup_hos = get_unaligned_le32(payload + 16u);
		bool dup_tracked = false;

		mutex_lock(&m->chan_lock);
		mutex_lock(&m->pin_lock);
		if (m->rpc_alloc_untracked)
			dup_tracked = true;
		mutex_unlock(&m->pin_lock);
		if (!dup_tracked && mdev_alloc_mem_find_locked(m, dup_hcs, dup_hos) != NULL)
			dup_tracked = true;
		mutex_unlock(&m->chan_lock);
		if (dup_tracked) {
			guest_post_status_record(m, fn, 0x1fu, rpc_seq, payload, payload_len);
			return;
		}
	}
	if (track_free) {
		for (;;) {
			mutex_lock(&m->pin_lock);
			if (!m->unmap_inval_active) {
				m->rpc_free_inflight = true;
				mutex_unlock(&m->pin_lock);
				break;
			}
			mutex_unlock(&m->pin_lock);
			if (kthread_should_stop() ||
			    wait_event_timeout(m->alloc_wq,
					       !READ_ONCE(m->unmap_inval_active) ||
					       kthread_should_stop(),
					       msecs_to_jiffies(32000)) == 0) {
				guest_post_status_record(m, fn, 0x1fu, rpc_seq, payload, payload_len);
				return;
			}
		}
	}
	if (track_alloc_mem) {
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
	if (fn == RPC_FN_GSP_RM_ALLOC || track_alloc_mem) {
		bool reject_ambig = false;

		mutex_lock(&m->pin_lock);
		/* Reject further ALLOCs while one ambiguous transaction exists so its
		 * object identity (host_hc, hp, ho), tx_id, and pin ranges stay immutable
		 * until resolved (Astra R9 #10). */
		if (m->rpc_alloc_untracked) {
			reject_ambig = true;
		} else {
			m->rpc_alloc_pin_cnt = 0u;
			m->rpc_alloc_pin_ovf = false;
			m->rpc_alloc_min_gpa = U64_MAX;
			m->rpc_alloc_max_gpa = 0ULL;
			m->rpc_alloc_is_mem = track_alloc_mem;
			m->rpc_alloc_host_inst_cnt = 0u;
			m->rpc_alloc_bounce_cnt = 0u;
			m->rpc_alloc_tx_id++;
			m->rpc_alloc_guest_hc = (payload_len >= 4u) ? get_unaligned_le32(payload + 0u) : 0u;
			m->rpc_alloc_hp = (payload_len >= 8u) ? get_unaligned_le32(payload + 4u) : 0u;
			m->rpc_alloc_ho = (payload_len >= 12u) ? get_unaligned_le32(payload + 8u) : 0u;
			m->rpc_alloc_canceled = false;
			m->rpc_alloc_submitted = false;
			m->rpc_alloc_committed = false;
			m->rpc_alloc_definitely_rejected = false;
			m->rpc_alloc_ambiguous_reply = false;
			m->rpc_alloc_inflight = true;
		}
		mutex_unlock(&m->pin_lock);
		if (reject_ambig) {
			kfree(pending_am);
			guest_post_status_record(m, fn, 0x1fu, rpc_seq, payload, payload_len);
			return;
		}
	}
	if (READ_ONCE(force_tsg_submit) && fn == RPC_FN_GSP_RM_CONTROL && payload_len >= 26u &&
	    !mdev_is_zero_fb(m) && get_unaligned_le32(payload + 8u) == 0xa06c0101u &&
	    payload[24] && payload[25]) {
		payload[25] = 0;
		pr_info("vgpu_rs[vm%u]: TSG schedule ho=0x%x: cleared bSkipSubmit\n",
			m->vm_id, get_unaligned_le32(payload + 4u));
	}
	/* Remember the KEVENT pointer before the RPC is sent, so that the completion
	 * (notifier 138/139) is only delivered to the guest that asked for it. */
	m->preempt_ev_new = 0;
	if (fn == RPC_FN_GSP_RM_CONTROL && payload_len >= 24u + 24u &&
	    get_unaligned_le32(payload + 8u) == 0x2080110bu) {
		u64 ptr = get_unaligned_le64(payload + 24u + 16u);

		if (mdev_preempt_ev_add(m, ptr))
			m->preempt_ev_new = ptr;
	}
	/* DIAG: which guest channels Windows disables/rewinds to preempt (guest handles). */
	if (READ_ONCE(rpc_trace) && fn == RPC_FN_GSP_RM_CONTROL &&
	    payload_len >= 24u + 536u && get_unaligned_le32(payload + 8u) == 0x2080110bu) {
		const u8 *dp = (const u8 *)payload + 24u;
		u32 dn = min_t(u32, get_unaligned_le32(dp + 4u), 64u), di;

		for (di = 0; di < dn; di++)
			pr_info("vgpu_rs[vm%u]: TRACE DISABLE_CHANNELS %u/%u hc=0x%x ho=0x%x dis=%u only_sched=%u rewind=%u\n",
				m->vm_id, di + 1u, dn, get_unaligned_le32(dp + 24u + di * 4u),
				get_unaligned_le32(dp + 280u + di * 4u), dp[0], dp[8], dp[9]);
	}
	if (READ_ONCE(rpc_trace))
		pr_info("vgpu_rs[vm%u]: TRACE req fn=%u seq=%u len=%u w=%08x %08x %08x %08x %08x\n",
			m->vm_id, fn, rpc_seq, (unsigned int)payload_len,
			rpc_trace_w(payload, payload_len, 0), rpc_trace_w(payload, payload_len, 4),
			rpc_trace_w(payload, payload_len, 8), rpc_trace_w(payload, payload_len, 12),
			rpc_trace_w(payload, payload_len, 16));
	if (READ_ONCE(rpc_trace) && fn == 76u && payload_len >= 24u &&
	    READ_ONCE(rpc_trace_ctrl_bytes) != 0u)
		print_hex_dump(KERN_INFO, "vgpu_rs TRACE ctrlparams: ", DUMP_PREFIX_OFFSET, 16, 1,
			       payload + 20,
			       min_t(size_t, payload_len - 20u,
				     min_t(unsigned int, READ_ONCE(rpc_trace_ctrl_bytes), 256u)),
			       false);
	if (READ_ONCE(rpc_trace) && fn == 4u)
		print_hex_dump(KERN_INFO, "vgpu_rs TRACE allocmem: ", DUMP_PREFIX_OFFSET, 16, 4,
			       payload, min_t(size_t, payload_len, 128u), false);
	/* Targeted capture for the RE agent: NV2080_CTRL_CMD_EVENT_SET_NOTIFICATION
	 * (0x20800301). payload = [hClient, hObject, cmd, ...hdr..., params]. Dump the
	 * cmd target + the raw params tail so event index (139) and action are visible. */
	if (READ_ONCE(rpc_trace) && fn == RPC_FN_GSP_RM_CONTROL && payload_len >= 24u &&
	    get_unaligned_le32(payload + 8u) == 0x20800301u) {
		pr_info("vgpu_rs[vm%u]: TRACE SET_NOTIFICATION hClient=0x%08x hObject=0x%08x cmd=0x20800301\n",
			m->vm_id, get_unaligned_le32(payload + 0u), get_unaligned_le32(payload + 4u));
		print_hex_dump(KERN_INFO, "vgpu_rs TRACE setnotif params: ", DUMP_PREFIX_OFFSET, 16, 4,
			       payload + 16u, min_t(size_t, payload_len - 16u, 48u), false);
	}
	/* Event allocations carry NV0005_ALLOC_PARAMETERS after the 32-byte
	 * rpc_gsp_rm_alloc header. The normal five-word TRACE line stops before
	 * paramsSize/notifyIndex, which is needed to distinguish a regular event
	 * from a per-engine nonstall registration. Keep this dump behind rpc_trace
	 * and limit it to the kernel-callback class to avoid noisy alloc traces. */
	if (READ_ONCE(rpc_trace) && fn == RPC_FN_GSP_RM_ALLOC && payload_len >= 32u &&
	    get_unaligned_le32(payload + 12u) == 0x78u) {
		u32 params_size = get_unaligned_le32(payload + 20u);
		size_t params_avail = payload_len - 32u;

		pr_info("vgpu_rs[vm%u]: TRACE eventalloc obj=0x%08x paramsSize=%u available=%zu\n",
			m->vm_id, get_unaligned_le32(payload + 8u), params_size,
			params_avail);
		if (params_size <= params_avail && params_size != 0u)
			print_hex_dump(KERN_INFO, "vgpu_rs TRACE eventalloc params: ",
				       DUMP_PREFIX_OFFSET, 16, 4, payload + 32u,
				       params_size, false);
	}
	/* Capture NV01_EVENT_KERNEL_CALLBACK (class 0x78) event objects (guest handles)
	 * so we can synthesize a preempt-complete POST_EVENT 139 to them if GSP never does. */
	if (fn == RPC_FN_GSP_RM_ALLOC && payload_len >= 16u &&
	    get_unaligned_le32(payload + 12u) == 0x78u) {
		u32 gcl = get_unaligned_le32(payload + 0u);
		u32 gob = get_unaligned_le32(payload + 8u);
		u32 k;
		bool have = false;

		mutex_lock(&m->chan_lock);
		for (k = 0; k < m->ev_cb_n && k < ARRAY_SIZE(m->ev_cb_obj); k++)
			if (m->ev_cb_obj[k] == gob && m->ev_cb_client[k] == gcl)
				have = true;
		if (!have && m->ev_cb_n < ARRAY_SIZE(m->ev_cb_obj)) {
			m->ev_cb_client[m->ev_cb_n] = gcl;
			m->ev_cb_obj[m->ev_cb_n] = gob;
			m->ev_cb_n++;
		}
		mutex_unlock(&m->chan_lock);
		if (READ_ONCE(rpc_trace))
			pr_info("vgpu_rs[vm%u]: EVENT_CB captured client=0x%08x obj=0x%08x (n=%u)\n",
				m->vm_id, gcl, gob, m->ev_cb_n);
	}
	(void)vgpu_mdev_handle_rpc_v2(&cfg, &ops, mdev_rpc_update_bar_pde_checked_cb,
				      m->rpc_inst_snap, ARRAY_SIZE(m->rpc_inst_snap),
				      fn, rpc_seq, payload, payload_len,
				      m->rpc_tx_host_buf, VGPU_RX_BUF_SIZE,
				      m->rpc_rsp_buf, VGPU_RX_BUF_SIZE - 0x100u);
	if (READ_ONCE(rl_watch))
		mdev_rl_watch(m, fn, fn == RPC_FN_GSP_RM_CONTROL && payload_len >= 12u ?
				     get_unaligned_le32(payload + 8u) :
				     (fn == RPC_FN_GSP_RM_ALLOC && payload_len >= 16u ?
				      get_unaligned_le32(payload + 12u) : 0u));
	if (track_free) {
		mutex_lock(&m->pin_lock);
		m->rpc_free_inflight = false;
		mutex_unlock(&m->pin_lock);
		wake_up_all(&m->alloc_wq);
	}
	if (track_alloc_mem) {
		bool commit_am = false;
		u32 am_hc = 0, am_hp = 0, am_ho = 0, am_host_hc = 0;
		u64 am_lo = 0, am_hi = 0;

		mutex_lock(&m->chan_lock);
		mutex_lock(&m->pin_lock);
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
			m->rpc_alloc_untracked = true;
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
			pending_am = NULL;
		}
		m->rpc_alloc_is_mem = false;
		m->rpc_alloc_inflight = false;
		m->rpc_alloc_submitted = false;
		m->rpc_alloc_ambiguous_reply = false;
		mutex_unlock(&m->pin_lock);
		mutex_unlock(&m->chan_lock);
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
		u64 rb_bounce[2] = { 0, 0 };
		u32 rb_bounce_cnt = 0;
		u32 rb_host_cnt = 0, rbi;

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
			if (m->rpc_alloc_pin_cnt > 0u || m->rpc_alloc_pin_ovf || !parent_root_tracked)
				m->rpc_alloc_untracked = true;
		}
		/* Roll back uncommitted 0FB host-owned inst/ramfc coherent buffers when
		 * the ALLOC was never submitted or definitively rejected by firmware. */
		if (!m->rpc_alloc_submitted || m->rpc_alloc_definitely_rejected)
			for (rbi = 0; rbi < m->rpc_alloc_bounce_cnt; rbi++)
				rb_bounce[rb_bounce_cnt++] = m->rpc_alloc_bounce_dma[rbi];
		m->rpc_alloc_bounce_cnt = 0u;
		if (m->rpc_alloc_host_inst_cnt > 0u &&
		    (!m->rpc_alloc_submitted || m->rpc_alloc_definitely_rejected)) {
			rb_host_cnt = min_t(u32, m->rpc_alloc_host_inst_cnt,
					    ARRAY_SIZE(rb_host_dmas));
			for (rbi = 0; rbi < rb_host_cnt; rbi++)
				rb_host_dmas[rbi] = m->rpc_alloc_host_inst_dma[rbi];
		}
		m->rpc_alloc_host_inst_cnt = 0u;
		m->rpc_alloc_inflight = false;
		m->rpc_alloc_submitted = false;
		m->rpc_alloc_ambiguous_reply = false;
		mutex_unlock(&m->pin_lock);
		for (rbi = 0; rbi < rb_host_cnt; rbi++)
			mdev_free_contig_by_dma(m, rb_host_dmas[rbi]);
		for (rbi = 0; rbi < rb_bounce_cnt; rbi++)
			mdev_free_contig_by_dma(m, rb_bounce[rbi]);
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

/* Where GSP proxy time goes (RPCs from the guest, and each step of the proxy
 * loop): count / total / max / over 100 ms. Slow RPCs are also logged with fn
 * and control cmd. /sys/module/vgpu_rs/parameters/gsp_loop_stats, write resets. */
enum { GL_RPC, GL_GSP, GL_SYNC_CB, GL_TOKQ_CB, GL_CMDQ, GL_NONSTALL, GL_HOSTEV, GL_EVDRAIN, GL_REAP, GL_N };
static const char *const gl_name[GL_N] = { "rpc", "gsp_roundtrip", "ctrl_sync_vas", "token_query", "cmd_queue", "nonstall_poll",
	"host_events", "event_drain", "reap_shadows" };
static atomic64_t gl_cnt[GL_N], gl_ns[GL_N], gl_max[GL_N], gl_slow[GL_N];
static atomic64_t gl_slow_rpc_fn_cmd = ATOMIC64_INIT(0);

static u64 gl_add(int k, u64 t0)
{
	u64 dt = ktime_get_ns() - t0;
	s64 old = atomic64_read(&gl_max[k]);

	atomic64_inc(&gl_cnt[k]);
	atomic64_add(dt, &gl_ns[k]);
	if (dt > 100ULL * NSEC_PER_MSEC)
		atomic64_inc(&gl_slow[k]);
	while ((s64)dt > old && !atomic64_try_cmpxchg(&gl_max[k], &old, (s64)dt))
		;
	return dt;
}

static int gl_get(char *buf, const struct kernel_param *kp)
{
	int k, n = 0;
	u64 fc = (u64)atomic64_read(&gl_slow_rpc_fn_cmd);

	for (k = 0; k < GL_N; k++)
		n += sysfs_emit_at(buf, n, "%s n=%lld total_ms=%lld max_ms=%lld over100ms=%lld\n",
				   gl_name[k], (long long)atomic64_read(&gl_cnt[k]),
				   (long long)atomic64_read(&gl_ns[k]) / 1000000,
				   (long long)atomic64_read(&gl_max[k]) / 1000000,
				   (long long)atomic64_read(&gl_slow[k]));
	n += sysfs_emit_at(buf, n, "slowest_rpc fn=%u cmd=0x%08x\n", (u32)(fc >> 32), (u32)fc);
	return n;
}

static int gl_set(const char *val, const struct kernel_param *kp)
{
	int k;

	for (k = 0; k < GL_N; k++) {
		atomic64_set(&gl_cnt[k], 0);
		atomic64_set(&gl_ns[k], 0);
		atomic64_set(&gl_max[k], 0);
		atomic64_set(&gl_slow[k], 0);
	}
	atomic64_set(&gl_slow_rpc_fn_cmd, 0);
	return 0;
}
static const struct kernel_param_ops gl_ops = { .get = gl_get, .set = gl_set };
module_param_cb(gsp_loop_stats, &gl_ops, NULL, 0644);

/* Per (fn, cmd) totals, open addressing, 256 slots; for finding the costly calls. */
static DEFINE_SPINLOCK(gl_tab_lock);
static struct { u32 fn, cmd; u64 n, ns, max; } gl_tab[256];

static void gl_tab_add(u32 fn, u32 cmd, u64 dt)
{
	unsigned long flags;
	u32 h = (fn * 2654435761u ^ cmd * 40503u) & 255u, i;

	spin_lock_irqsave(&gl_tab_lock, flags);
	for (i = 0; i < 256u; i++) {
		u32 k = (h + i) & 255u;

		if (gl_tab[k].n == 0 || (gl_tab[k].fn == fn && gl_tab[k].cmd == cmd)) {
			gl_tab[k].fn = fn;
			gl_tab[k].cmd = cmd;
			gl_tab[k].n++;
			gl_tab[k].ns += dt;
			if (dt > gl_tab[k].max)
				gl_tab[k].max = dt;
			break;
		}
	}
	spin_unlock_irqrestore(&gl_tab_lock, flags);
}

static int gl_top_get(char *buf, const struct kernel_param *kp)
{
	u8 used[256] = { 0 };
	int n = 0, r;

	for (r = 0; r < 25; r++) {
		u32 i, best = 256;

		for (i = 0; i < 256u; i++)
			if (!used[i] && gl_tab[i].n && (best == 256 || gl_tab[i].ns > gl_tab[best].ns))
				best = i;
		if (best == 256)
			break;
		used[best] = 1;
		n += sysfs_emit_at(buf, n, "fn=%u cmd=0x%08x n=%llu total_ms=%llu avg_us=%llu max_ms=%llu\n",
				   gl_tab[best].fn, gl_tab[best].cmd, gl_tab[best].n,
				   gl_tab[best].ns / 1000000ULL, gl_tab[best].ns / gl_tab[best].n / 1000ULL,
				   gl_tab[best].max / 1000000ULL);
	}
	return n;
}

static int gl_top_set(const char *val, const struct kernel_param *kp)
{
	unsigned long flags;

	spin_lock_irqsave(&gl_tab_lock, flags);
	memset(gl_tab, 0, sizeof(gl_tab));
	spin_unlock_irqrestore(&gl_tab_lock, flags);
	return 0;
}
static const struct kernel_param_ops gl_top_ops = { .get = gl_top_get, .set = gl_top_set };
module_param_cb(rpc_top, &gl_top_ops, NULL, 0644);

static void gl_time_cb(int which, u64 t0)
{
	gl_add(which ? GL_TOKQ_CB : GL_SYNC_CB, t0);
}

static int gl_timed_raw_rpc(struct vgpu_rs_dev *d, u32 function, const void *req, size_t req_len,
			    u32 *res, void *rsp, size_t cap, size_t *rlen)
{
	u64 t0 = ktime_get_ns();
	int rc = vgpu_rs_host_raw_rpc(d, function, req, req_len, res, rsp, cap, rlen);

	gl_add(GL_GSP, t0);
	return rc;
}

static void gl_rpc_done(struct vgpu_rs_mdev *m, u64 t0, u32 fn, u32 cmd)
{
	s64 before = atomic64_read(&gl_max[GL_RPC]);
	u64 dt = gl_add(GL_RPC, t0);

	gl_tab_add(fn, cmd, dt);
	if ((s64)dt > before)
		atomic64_set(&gl_slow_rpc_fn_cmd, ((s64)fn << 32) | cmd);
	if (dt > 100ULL * NSEC_PER_MSEC)
		pr_info_ratelimited("vgpu_rs[vm%u]: SLOW RPC fn=%u cmd=0x%08x took %llu ms\n",
				    m->vm_id, fn, cmd, dt / 1000000ULL);
}

static void guest_poll_cmd_queue(struct vgpu_rs_mdev *m)
{
	u64 rt0 = 0;
	u32 rfn = 0, rcmd = 0;
	__le32 wp_le = 0;
	u32 wp;

	if (!m->queue_linked || atomic_read(&m->open_count) <= 0)
		return;

	/* Command queue TX header writePtr is at cmd_off + 0x10 */
	if (guest_q_rw(m, m->q_cmd_off + 0x10u, &wp_le, 4, false))
		return;
	wp = le32_to_cpu(wp_le);
	if (wp >= m->q_cmd_mc)
		return;

	while (m->q_cmd_rp != wp && !kthread_should_stop()) {
		u32 slot = m->q_cmd_rp;
		u64 off0 = m->q_cmd_off + m->q_entry_off + (u64)slot * GSPRM_ELEM_SIZE;
		u32 elem_count, fn = 0, res = 0, rpc_seq = 0, i;
		size_t payload_len = 0, total_bytes;
		int rc;

		if (rt0)
			gl_rpc_done(m, rt0, rfn, rcmd);
		rt0 = ktime_get_ns();
		rfn = 0;
		rcmd = 0;

		/* Stop consuming queued commands immediately if an earlier command
		 * quarantined/closed the VM or a VFIO reset is pending (Astra R8 #4). */
		if (!READ_ONCE(m->queue_linked) || !mdev_rpc_dispatch_allowed(m) ||
		    READ_ONCE(m->reset_req_gen) > READ_ONCE(m->reset_done_gen))
			return;

		if (guest_q_rw(m, off0, m->rpc_req_buf, GSPRM_ELEM_SIZE, false))
			return;

		elem_count = get_unaligned_le32(m->rpc_req_buf + 0x28u);
		{
			u32 pending = (wp >= slot) ? (wp - slot) : (m->q_cmd_mc - slot + wp);
			if (!elem_count || elem_count > 16u || elem_count > pending) {
				pr_err_ratelimited("vgpu_rs[vm%u]: bad guest cmd elem_count=%u pending=%u at slot=%u\n",
						   m->vm_id, elem_count, pending, slot);
				return;
			}
		}
		for (i = 1; i < elem_count; i++) {
			u32 s = (slot + i) % m->q_cmd_mc;
			u64 offi = m->q_cmd_off + m->q_entry_off + (u64)s * GSPRM_ELEM_SIZE;
			if (guest_q_rw(m, offi, m->rpc_req_buf + (size_t)i * GSPRM_ELEM_SIZE,
				       GSPRM_ELEM_SIZE, false))
				return;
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
		rfn = fn;
		if (payload_len >= 12u)
			rcmd = get_unaligned_le32(m->rpc_req_buf + GSPRM_RECORD_PAYLOAD_OFF + 8u);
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
						size_t rem = (m->split_first_len + m->split_exp_rem) - first_len;
						size_t hdr_len = (m->split_fn == RPC_FN_GSP_RM_CONTROL) ? ctrl_hdr : 32u;
						bool bidir = (m->split_fn == RPC_FN_GSP_RM_CONTROL);
						u32 seq = m->split_seq;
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
								while (rem > 0 && !kthread_should_stop()) {
									size_t chunk = min_t(size_t, rem, first_len);
									seq++;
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
		{
			const u8 *pl = (const u8 *)(m->rpc_req_buf + GSPRM_RECORD_PAYLOAD_OFF);

			/* The buffers handed over here live as long as the channel group. */
			if (fn == RPC_FN_GSP_RM_CONTROL && (payload_len) >= 12u &&
			    get_unaligned_le32(pl + 8u) == 0xa06c010au) {
				m->rpc_tsg_hc = get_unaligned_le32(pl);
				m->rpc_tsg_ho = get_unaligned_le32(pl + 4u);
			}
		}
		guest_handle_one_rpc(m, fn, rpc_seq,
				     m->rpc_req_buf + GSPRM_RECORD_PAYLOAD_OFF,
				     payload_len);
		m->rpc_tsg_hc = 0u;
		m->rpc_tsg_ho = 0u;
		if (!READ_ONCE(m->queue_linked))
			break;

		/* Re-read guest writePtr in case more commands arrived */
		if (guest_q_rw(m, m->q_cmd_off + 0x10u, &wp_le, 4, false))
			break;
		wp = le32_to_cpu(wp_le);
		if (wp >= m->q_cmd_mc)
			break;
	}
	if (rt0)
		gl_rpc_done(m, rt0, rfn, rcmd);
}

/* Poll period of the per-VM GSP thread while the guest driver is up. */
static unsigned int gsp_poll_us = 100;
module_param(gsp_poll_us, uint, 0644);
MODULE_PARM_DESC(gsp_poll_us, "GSP thread poll period in us while a guest driver is up (default 100; 0 = 1 jiffy. 100 raised Superposition 2549 -> 2639 and min fps 7.9 -> 14.2 on 2026-12-22)");

static DEFINE_SPINLOCK(g_nonstall_lock);
static struct vgpu_rs_mdev *g_active_mdevs[32];

static bool forward_post_event = true;
module_param(forward_post_event, bool, 0644);
MODULE_PARM_DESC(forward_post_event, "Forward GSP POST_EVENT (0x1003) async notifications addressed to a guest client back into that guest (default on)");

/* GSP posts async NV_VGPU_MSG_EVENT_POST_EVENT (0x1003) notifications to the
 * HOST client handle. The Windows guest's WDDM scheduler blocks on these (e.g.
 * preemption-complete); Linux never registers them. The host event reap only
 * logged them, so the guest never woke. Here we translate the host client back
 * to the owning guest client and queue the event for that guest's own thread,
 * which posts it into the guest's status queue so its nvlddmkm event handler fires.
 *
 * This runs under d->rpc_lock, often on another VM's thread. It must not sleep,
 * take chan_lock or write guest memory. g_nonstall_lock is held until the event is
 * queued: a VM's thread removes the VM from g_active_mdevs under that lock before
 * close or remove frees anything, so the owner cannot go away here.
 *
 * Wire layout (rpc_post_event_v17_00, natural packing, starts at record+0x50):
 *   +0x00 hClient u32   (host; patched to guest)
 *   +0x04 hEvent  u32   (guest handle, pass-through — not remapped)
 *   +0x08 notifyIndex u32
 *   +0x0c data    u32
 *   +0x10 info16  u16   (+2 pad)
 *   +0x14 status  u32
 *   +0x18 eventDataSize u32
 *   +0x1c bNotifyList u8
 *   +0x1d eventData[eventDataSize]
 */
#define POST_EVENT_REC_OFF  0x50u
#define POST_EVENT_FIXED    0x1du   /* 29 bytes through bNotifyList */
#define POST_EVENT_MAX_DATA 256u

bool mdev_forward_post_event(struct vgpu_rs_dev *d, const u8 *rec, size_t rec_len);
bool mdev_forward_post_event(struct vgpu_rs_dev *d, const u8 *rec, size_t rec_len)
{
	struct vgpu_rs_mdev *owner = NULL;
	u32 host_client, guest_client = 0, ev_data_size, idx, vm_id, i;
	const u8 *payload;
	bool other_vm = false, queued = false;
	unsigned long flags;
	size_t plen;
	u64 ev = 0;

	BUILD_BUG_ON(POST_EVENT_FIXED + POST_EVENT_MAX_DATA != VGPU_EVQ_REC_MAX);
	if (!READ_ONCE(forward_post_event) || !d || !rec ||
	    rec_len < POST_EVENT_REC_OFF + POST_EVENT_FIXED)
		return false;

	payload = rec + POST_EVENT_REC_OFF;
	host_client = get_unaligned_le32(payload + 0x00u);
	if (!host_client)
		return false;

	ev_data_size = get_unaligned_le32(payload + 0x18u);
	if (ev_data_size > POST_EVENT_MAX_DATA)
		ev_data_size = POST_EVENT_MAX_DATA;
	plen = POST_EVENT_FIXED + ev_data_size;
	if (rec_len < POST_EVENT_REC_OFF + plen)
		plen = rec_len - POST_EVENT_REC_OFF;
	idx = get_unaligned_le32(payload + 0x08u);
	if ((idx == 138u || idx == 139u) && plen >= POST_EVENT_FIXED + 8u)
		ev = get_unaligned_le64(payload + POST_EVENT_FIXED);

	spin_lock_irqsave(&g_nonstall_lock, flags);
	for (i = 0; i < ARRAY_SIZE(g_active_mdevs); i++) {
		struct vgpu_rs_mdev *vm = g_active_mdevs[i];
		u32 g;

		if (!vm || vm->parent != d || !READ_ONCE(vm->queue_linked))
			continue;
		g = mdev_host_root_to_guest(vm, host_client);
		if (g) {
			owner = vm;
			guest_client = g;
			break;
		}
	}
	if (!owner) {
		spin_unlock_irqrestore(&g_nonstall_lock, flags);
		return false;
	}
	vm_id = owner->vm_id;

	/* GSP sends preempt completions (138/139) to every client registered on the
	 * physical GPU, so each VM also sees the other VMs' completions. The event data
	 * is a guest kernel pointer that nvlddmkm dereferences: another VM's pointer
	 * bugchecks Windows (0x50). Deliver only pointers this guest registered. The
	 * check and the queueing share ev_lock, so mdev_events_clear() sees both or none. */
	spin_lock(&owner->ev_lock);
	if (ev && !mdev_preempt_ev_match_locked(owner, ev)) {
		other_vm = true;
	} else if (owner->evq_cnt < VGPU_EVQ_LEN) {
		u32 slot = (owner->evq_head + owner->evq_cnt) % VGPU_EVQ_LEN;

		memcpy(owner->evq[slot].data, payload, plen);
		/* host client -> guest client */
		put_unaligned_le32(guest_client, owner->evq[slot].data);
		owner->evq[slot].len = (u16)plen;
		owner->evq_cnt++;
		queued = true;
	}
	spin_unlock(&owner->ev_lock);
	if (queued) {
		atomic_set(&owner->gsp_kick, 1);
		wake_up_interruptible(&owner->gsp_wq);
	}
	spin_unlock_irqrestore(&g_nonstall_lock, flags);

	if (other_vm)
		pr_info_ratelimited("vgpu_rs[vm%u]: dropped preempt event %u, pointer not registered by this VM\n",
				    vm_id, idx);
	else if (!queued)
		pr_warn_ratelimited("vgpu_rs[vm%u]: event queue full, event %u lost\n",
				    vm_id, idx);
	else if (READ_ONCE(rpc_trace))
		pr_info("vgpu_rs[vm%u]: POST_EVENT forward host_client=0x%08x->guest=0x%08x hEvent=0x%08x idx=%u data=0x%x\n",
			vm_id, host_client, guest_client,
			get_unaligned_le32(payload + 0x04u), idx,
			get_unaligned_le32(payload + 0x0cu));
	return queued;
}

static bool synth_preempt_evt;
module_param(synth_preempt_evt, bool, 0644);
MODULE_PARM_DESC(synth_preempt_evt, "Synthesize a preempt-complete POST_EVENT (notifier 139) to the guest when NV_RUNLIST_INTR_0 bit9 latches but GSP never emits it (Windows WDDM; default off)");

/* Runtime-settable notifier-139 synth payload (RE candidate: 0x216c43426682f184).
 * synth_pl_lo/hi = the 8-byte eventData; synth_data = the record's "data" field. */
static u32 synth_pl_lo = 0x6682f184u;	/* low  dword of 0x216c43426682f184 */
static u32 synth_pl_hi = 0x216c4342u;	/* high dword */
static u32 synth_data;
module_param(synth_pl_lo, uint, 0644);
module_param(synth_pl_hi, uint, 0644);
module_param(synth_data, uint, 0644);

/* Build and deliver a POST_EVENT notifier-139 (RUNLIST_PREEMPT_COMPLETE) record to
 * each captured guest event-callback object. Mirrors rpc_post_event_v17_00 layout. */
static void mdev_synth_preempt_complete(struct vgpu_rs_mdev *m, u32 data)
{
	u32 objs[16], clis[16], n, k;
	u32 pl_lo = READ_ONCE(synth_pl_lo), pl_hi = READ_ONCE(synth_pl_hi);

	(void)data;
	if (!m || !READ_ONCE(m->queue_linked))
		return;
	mutex_lock(&m->chan_lock);
	n = min_t(u32, m->ev_cb_n, (u32)ARRAY_SIZE(objs));
	for (k = 0; k < n; k++) {
		objs[k] = m->ev_cb_obj[k];
		clis[k] = m->ev_cb_client[k];
	}
	mutex_unlock(&m->chan_lock);

	for (k = 0; k < n; k++) {
		u8 p[POST_EVENT_FIXED + 8];

		memset(p, 0, sizeof(p));
		put_unaligned_le32(clis[k], p + 0x00u);		/* hClient (guest) */
		put_unaligned_le32(objs[k], p + 0x04u);		/* hEvent (guest) */
		put_unaligned_le32(139u, p + 0x08u);		/* notifyIndex */
		put_unaligned_le32(READ_ONCE(synth_data), p + 0x0cu);	/* data */
		/* +0x10 info16, +0x14 status = 0 */
		put_unaligned_le32(8u, p + 0x18u);		/* eventDataSize */
		/* +0x1d: 8-byte eventData payload (RE candidate / runtime-settable) */
		put_unaligned_le32(pl_lo, p + 0x1du);
		put_unaligned_le32(pl_hi, p + 0x21u);
		(void)guest_post_status_record(m, RPC_EVT_POST_EVENT, 0, 0, p, sizeof(p));
	}
	if (n && READ_ONCE(rpc_trace))
		pr_info("vgpu_rs[vm%u]: SYNTH 139 to %u obj(s) data=0x%x payload=%08x%08x\n",
			m->vm_id, n, READ_ONCE(synth_data), pl_hi, pl_lo);
}

/* Fire-on-demand trigger: `echo 1 > /sys/module/vgpu_rs/parameters/synth_fire`
 * requests an event-139 inject. Only a VM's own GSP kthread may post to its queue, so
 * this sets a flag, mdev_poll_phys_nonstall_irqs() passes it on to each VM (synth_req)
 * and each VM's thread posts its own event. */
static atomic_t synth_fire_req = ATOMIC_INIT(0);
static int synth_fire_set(const char *val, const struct kernel_param *kp)
{
	(void)val; (void)kp;
	atomic_set(&synth_fire_req, 1);
	return 0;
}
static const struct kernel_param_ops synth_fire_ops = { .set = synth_fire_set };
module_param_cb(synth_fire, &synth_fire_ops, NULL, 0200);

/* Discover and cache the GR runlist register base once (PTOP scan). */
u32 mdev_gr_rl_base(struct vgpu_rs_dev *d)
{
	u32 rows[3] = { 0, 0, 0 }, nrow = 0, i, rl = READ_ONCE(d->gr_rl);

	if (rl)
		return rl;
	for (i = 0; i < 353u; i++) {
		u32 v = vgpu_rs_phys_read32(d, 0x22800u + i * 4u);

		if (v == 0u && nrow == 0u)
			continue;
		if (nrow < 3u)
			rows[nrow] = v;
		nrow++;
		if (v >> 31)
			continue;
		if (((rows[0] >> 24) & 0x7fu) == 0u && ((rows[1] >> 30) & 1u)) {
			rl = ((rows[2] >> 10) & 0xffffu) << 10;
			WRITE_ONCE(d->gr_rl, rl);
			return rl;
		}
		nrow = 0u;
		rows[0] = rows[1] = rows[2] = 0u;
	}
	return 0;
}

static void mdev_synth_request_all(struct vgpu_rs_dev *d)
{
	unsigned long flags;
	u32 i;

	spin_lock_irqsave(&g_nonstall_lock, flags);
	for (i = 0; i < ARRAY_SIZE(g_active_mdevs); i++) {
		struct vgpu_rs_mdev *vm = g_active_mdevs[i];

		if (vm && vm->parent == d && READ_ONCE(vm->queue_linked))
			atomic_set(&vm->synth_req, 1);
	}
	spin_unlock_irqrestore(&g_nonstall_lock, flags);
}

static void mdev_poll_phys_nonstall_irqs(struct vgpu_rs_dev *d)
{
	unsigned long flags;
	u32 l0, l1, i;

	if (!d || !d->bar0_lo)
		return;

	/* Preempt-complete watcher: if NV_RUNLIST_INTR_0 (gr_rl+0x100) bit9
	 * (RUNLIST_PREEMPT_COMPLETE) is latched and GSP isn't servicing it, ack it and
	 * synthesize notifier-139 to the guest (Windows WDDM scheduler dependency). */
	if (READ_ONCE(synth_preempt_evt)) {
		u32 gr_rl = mdev_gr_rl_base(d);

		if (gr_rl) {
			u32 s = vgpu_rs_phys_read32(d, gr_rl + 0x100u);

			if (s & 0x200u) {
				vgpu_rs_phys_write32(d, gr_rl + 0x100u, s & 0x300u); /* ack bit8/9 */
				mdev_synth_request_all(d);
			}
		}
	}

	/* Pass on a fire-on-demand synth request. */
	if (atomic_xchg(&synth_fire_req, 0))
		mdev_synth_request_all(d);

	spin_lock_irqsave(&g_nonstall_lock, flags);
	l0 = vgpu_rs_phys_read32(d, 0x00b81000u);
	l1 = vgpu_rs_phys_read32(d, 0x00b81004u);
	if (l0)
		vgpu_rs_phys_write32(d, 0x00b81000u, l0);
	if (l1)
		vgpu_rs_phys_write32(d, 0x00b81004u, l1);
	if (l0 || l1) {
		for (i = 0; i < ARRAY_SIZE(g_active_mdevs); i++) {
			struct vgpu_rs_mdev *vm = g_active_mdevs[i];
			unsigned long bflags;
			int inj;

			if (!vm || vm->parent != d || !READ_ONCE(vm->queue_linked) ||
			    !vm->bar0_model || atomic_read(&vm->doorbell_seen) == 0)
				continue;
			spin_lock_irqsave(&vm->bar0_lock, bflags);
			inj = vgpu_guest_bar0_raise_nonstall(vm->bar0_model, l0, l1);
			spin_unlock_irqrestore(&vm->bar0_lock, bflags);
			if (inj == 1)
				mdev_inject_irq(vm, 0);
		}
	}
	spin_unlock_irqrestore(&g_nonstall_lock, flags);
}

/* DIAG: `echo 1 > irq_state_dump` logs, from the VM's own thread, what this VM still has
 * outstanding towards its guest driver: latched and enabled interrupts, MSI-X masking,
 * unread messages and queued events. Read-only. */
static atomic_t irq_state_req = ATOMIC_INIT(0);
static int irq_state_set(const char *val, const struct kernel_param *kp)
{
	(void)val; (void)kp;
	atomic_set(&irq_state_req, 1);
	return 0;
}
static const struct kernel_param_ops irq_state_ops = { .set = irq_state_set };
module_param_cb(irq_state_dump, &irq_state_ops, NULL, 0200);

static void mdev_irq_state_dump(struct vgpu_rs_mdev *m)
{
	static const u32 regs[] = {
		0xb81000u, 0xb81004u, 0xb81010u, 0xb81014u,	/* LEAF 0,1,4,5 */
		0xb81200u, 0xb81204u, 0xb81210u, 0xb81214u,	/* LEAF_EN 0,1,4,5 */
		0xb81600u, 0xb81608u,				/* TOP, TOP_EN */
		0x110008u, 0x111528u, 0x11152cu,		/* falcon IRQSTAT, MASK, DEST */
	};
	u32 v[ARRAY_SIZE(regs)] = { 0 }, i;
	__le32 srp = 0, crp = 0, cwp = 0;
	unsigned long flags;
	bool masked;
	u64 pba;

	spin_lock_irqsave(&m->bar0_lock, flags);
	for (i = 0; i < ARRAY_SIZE(regs); i++)
		(void)vgpu_guest_bar0_read32(m->bar0_model, regs[i], 0ULL, &v[i]);
	spin_unlock_irqrestore(&m->bar0_lock, flags);
	spin_lock_irqsave(&m->irq_lock, flags);
	pba = m->msix_pba;
	masked = (m->msix_table[3] & 1u) != 0u;
	spin_unlock_irqrestore(&m->irq_lock, flags);
	(void)guest_q_rw(m, m->q_cmd_off + 0x20u, &srp, 4, false);
	(void)guest_q_rw(m, m->q_cmd_off + 0x10u, &cwp, 4, false);
	(void)guest_q_rw(m, m->q_stat_off + 0x20u, &crp, 4, false);
	pr_info("vgpu_rs[vm%u]: DIAG GUESTIRQ leaf %08x %08x %08x %08x en %08x %08x %08x %08x top %08x en %08x falcon %08x mask %08x dest %08x msix masked=%d pba=%llx | messages posted %u read %u | commands sent %u handled %u | events queued %u | page tables %u\n",
		m->vm_id, v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[8], v[9], v[10], v[11],
		v[12], masked, pba, m->q_stat_wp, le32_to_cpu(srp), le32_to_cpu(cwp),
		le32_to_cpu(crp), READ_ONCE(m->evq_cnt), READ_ONCE(m->pt_node_count));
	mdev_irq_ring_dump(m);
}

int vgpu_rs_gsp_thread(void *data)
{
	struct vgpu_rs_mdev *m = data;
	unsigned long ns_flags;

	spin_lock_irqsave(&g_nonstall_lock, ns_flags);
	if (m->vm_id < ARRAY_SIZE(g_active_mdevs))
		g_active_mdevs[m->vm_id] = m;
	spin_unlock_irqrestore(&g_nonstall_lock, ns_flags);

	pr_info("vgpu_rs[vm%u]: GSP proxy kthread started\n", m->vm_id);
	while (!kthread_should_stop()) {
		unsigned long bflags;
		bool do_reset = false;
		u64 reset_target = 0ULL;
		u64 boot_gpa = 0ULL;
		bool boot_is_cot = false;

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
			u64 gt = ktime_get_ns();

			guest_poll_cmd_queue(m);
			gl_add(GL_CMDQ, gt);
			gt = ktime_get_ns();
			mdev_poll_phys_nonstall_irqs(m->parent);
			gl_add(GL_NONSTALL, gt);
			gt = ktime_get_ns();
			vgpu_rs_host_poll_events(m->parent);
			gl_add(GL_HOSTEV, gt);
			/* The commands above may have unloaded the guest driver. */
			if (READ_ONCE(m->queue_linked) && mdev_rpc_dispatch_allowed(m)) {
				gt = ktime_get_ns();
				mdev_events_drain(m);
				gl_add(GL_EVDRAIN, gt);
				if (atomic_xchg(&m->synth_req, 0))
					mdev_synth_preempt_complete(m, 0u);
			}
			gt = ktime_get_ns();
			mdev_reap_all_shadows(m);
			gl_add(GL_REAP, gt);
			if (atomic_xchg(&irq_state_req, 0))
				mdev_irq_state_dump(m);
		}

		/* This loop also passes GPU completion interrupts on to the guest, so its
		 * sleep adds straight to every wait for finished work. */
		if (READ_ONCE(gsp_poll_us) > 0u && READ_ONCE(m->queue_linked))
			(void)wait_event_interruptible_hrtimeout(
				m->gsp_wq,
				kthread_should_stop() ||
				atomic_xchg(&m->gsp_kick, 0) ||
				READ_ONCE(m->reset_req_gen) > READ_ONCE(m->reset_done_gen) ||
				READ_ONCE(m->pending_rmargs_gpa) != 0,
				ns_to_ktime((u64)READ_ONCE(gsp_poll_us) * NSEC_PER_USEC));
		else
			wait_event_interruptible_timeout(
				m->gsp_wq,
				kthread_should_stop() ||
				atomic_xchg(&m->gsp_kick, 0) ||
				READ_ONCE(m->reset_req_gen) > READ_ONCE(m->reset_done_gen) ||
				READ_ONCE(m->pending_rmargs_gpa) != 0,
				msecs_to_jiffies(1));
	}
	spin_lock_irqsave(&g_nonstall_lock, ns_flags);
	if (m->vm_id < ARRAY_SIZE(g_active_mdevs) && g_active_mdevs[m->vm_id] == m)
		g_active_mdevs[m->vm_id] = NULL;
	spin_unlock_irqrestore(&g_nonstall_lock, ns_flags);
	pr_info("vgpu_rs[vm%u]: GSP proxy kthread stopped\n", m->vm_id);
	return 0;
}


void vgpu_rs_mdev_release_golden(struct vgpu_rs_dev *d, bool hw_stopped_clean)
{
	if (!d)
		return;
	mutex_lock(&g_golden_lock);
	if (hw_stopped_clean) {
		mdev_golden_reset_unlocked(d, true);
		g_golden_ctx_done = false;
		g_golden_quarantined = false;
	} else {
		mdev_golden_reset_unlocked(d, false);
		if (g_golden_quarantined)
			pr_err("vgpu_rs: GSP teardown failed/incomplete — retaining firmware-visible PF golden DMA to prevent UAF\n");
	}
	mutex_unlock(&g_golden_lock);
}

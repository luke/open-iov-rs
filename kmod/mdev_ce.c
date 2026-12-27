// SPDX-License-Identifier: MIT
/*
 * mdev_ce.c - Host-owned immutable physical-CE shadow path, legacy CE GPFIFO/pre-copy/drain, and fence retirement.
 */

#include <linux/crc32.h>
#include <linux/hash.h>
#include "vgpu_rs_mdev_internal.h"

static int mdev_ce_rw_va(struct vgpu_rs_mdev *m, struct vgpu_guest_chan *ch,
			 u64 va, void *buf, size_t len, bool write);
static u32 mdev_reap_shadow_chan_locked(struct vgpu_rs_mdev *m,
					struct vgpu_guest_chan *ch);

static bool pt_exact_direct = true;
module_param(pt_exact_direct, bool, 0644);
MODULE_PARM_DESC(pt_exact_direct, "Use pt_exact on channels that ring the guest's own ring too (default on; off = re-read every page table after a large copy there)");
static atomic64_t exd_want = ATOMIC64_INIT(0), exd_ok = ATOMIC64_INIT(0);
static atomic64_t exd_fb[VGPU_EXACT_FB_NR];

/* want, ok, then the fallbacks in enum vgpu_pt_exact_fb order. */
static int pt_exact_direct_stats_get(char *buf, const struct kernel_param *kp)
{
	int n = scnprintf(buf, PAGE_SIZE, "want=%lld ok=%lld fb=", (long long)atomic64_read(&exd_want),
			  (long long)atomic64_read(&exd_ok));
	u32 i;

	for (i = 0; i < VGPU_EXACT_FB_NR; i++)
		n += scnprintf(buf + n, PAGE_SIZE - n, "%lld%c", (long long)atomic64_read(&exd_fb[i]),
			       i + 1u < VGPU_EXACT_FB_NR ? ',' : '\n');
	return n;
}
static const struct kernel_param_ops pt_exact_direct_stats_ops = { .get = pt_exact_direct_stats_get };
module_param_cb(pt_exact_direct_stats, &pt_exact_direct_stats_ops, NULL, 0444);

/* Room for a tracked copy's pages in every fence slot; the queue picks the slot. */
static bool mdev_fence_exact_ready(struct vgpu_rs_mdev *m)
{
	u32 i;

	lockdep_assert_held(&m->chan_lock);
	if (vgpu_fence_queue_capacity() > ARRAY_SIZE(m->fence_exact))
		return false;
	for (i = 0; i < ARRAY_SIZE(m->fence_exact); i++) {
		if (!m->fence_exact[i])
			m->fence_exact[i] = kvzalloc(sizeof(*m->fence_exact[i]), GFP_KERNEL);
		if (!m->fence_exact[i])
			return false;
	}
	return true;
}

/* Called for every push, so a reused slot never keeps an older copy's pages. */
static void mdev_fence_set_exact(struct vgpu_rs_mdev *m, u32 slot, const struct vgpu_ce_exact *ex)
{
	if (slot >= ARRAY_SIZE(m->fence_exact))
		return;
	m->fence_exact_valid[slot] = ex != NULL;
	if (ex)
		*m->fence_exact[slot] = *ex;
}

const struct vgpu_ce_exact *mdev_chan_ex_live(struct vgpu_rs_mdev *m, const struct vgpu_guest_chan *ch)
{
	return ch->shadow ? &ch->shadow->ex_live : m->ex_direct[ch - m->chans];
}

void mdev_exact_free_all(struct vgpu_rs_mdev *m)
{
	u32 i;

	for (i = 0; i < ARRAY_SIZE(m->fence_exact); i++) {
		kvfree(m->fence_exact[i]);
		m->fence_exact[i] = NULL;
		m->fence_exact_valid[i] = false;
	}
	for (i = 0; i < ARRAY_SIZE(m->ex_direct); i++) {
		kvfree(m->ex_direct[i]);
		m->ex_direct[i] = NULL;
	}
}

bool mdev_push_pending_fence(struct vgpu_rs_mdev *m, u32 chan_idx,
				    u64 chan_incarnation, u64 uaddr,
				    bool userd_sys, u32 entries, u32 put_target,
				    bool sem_valid, u64 sem_pa, bool sem_sys,
				    u32 sem_val, bool dirty_full,
				    const u64 *pages, u32 page_cnt,
				    u64 overlay_seq, bool unapplied_pt,
				    const struct vgpu_ce_exact *ex)
{
	struct vgpu_pending_fence pf;
	uint32_t slot = 0u;
	u32 k;

	lockdep_assert_held(&m->chan_lock);
	if (!m->fence_q)
		return false;
	memset(&pf, 0, sizeof(pf));
	pf.active = 1u;
	pf.chan_idx = chan_idx;
	pf.chan_incarnation = chan_incarnation;
	pf.uaddr = uaddr;
	pf.userd_is_sys = userd_sys ? 1u : 0u;
	pf.gp_entries = entries ? entries : 1024u;
	pf.put_target = put_target;
	pf.sem_valid = sem_valid ? 1u : 0u;
	pf.sem_pa = sem_pa;
	pf.sem_is_sys = sem_sys ? 1u : 0u;
	pf.sem_val = sem_val;
	/* The fence queue holds a few pages; a tracked copy's set goes beside it. */
	if (ex && !dirty_full && !mdev_fence_exact_ready(m))
		dirty_full = true;
	if (dirty_full || page_cnt > VGPU_FENCE_MAX_DIRTY_PAGES) {
		ex = NULL;
		pf.dirty_full = 1u;
		pf.dirty_cnt = 0u;
	} else {
		pf.dirty_full = 0u;
		pf.dirty_cnt = page_cnt;
		for (k = 0; k < page_cnt; k++)
			pf.dirty_pages[k] = pages[k];
	}
	if (vgpu_fence_queue_push(m->fence_q, &pf, &slot) == VGPU_OK) {
		if (slot < ARRAY_SIZE(m->fence_overlay_seq)) {
			m->fence_overlay_seq[slot] = overlay_seq;
			m->fence_unapplied_pt[slot] = unapplied_pt;
		}
		mdev_fence_set_exact(m, slot, ex);
		return true;
	}
	/* Queue full: try retiring completed entries first, then retry once (Astra #9). */
	if (mdev_retire_completed_fences_locked(m) &&
	    vgpu_fence_queue_push(m->fence_q, &pf, &slot) == VGPU_OK) {
		if (slot < ARRAY_SIZE(m->fence_overlay_seq)) {
			m->fence_overlay_seq[slot] = overlay_seq;
			m->fence_unapplied_pt[slot] = unapplied_pt;
		}
		mdev_fence_set_exact(m, slot, ex);
		return true;
	}
	return false;
}


/* DIAG: dump the shadow GPFIFO entries around a stuck GP_GET and the shadow
 * pushbuffer dwords they point at (shadow-owned memory only). */
void mdev_dump_active_chans(struct vgpu_rs_mdev *m);

/* DIAG: decode host SEM acquires (method 0x5c..0x6c) in a shadow PB chunk and
 * read the current semaphore value through the guest channel's VAS. */
static void mdev_diag_sem_values(struct vgpu_rs_mdev *m, struct vgpu_guest_chan *ch,
				 u32 gp, const u32 *w, u32 n)
{
	u32 i = 0;

	while (i < n) {
		u32 hdr = w[i];
		u32 op = hdr >> 29, cnt = (hdr >> 16) & 0x1fffu, mth = (hdr & 0xfffu) << 2;

		if (op == 4u) { /* IMMD */
			i++;
			continue;
		}
		if (op != 1u && op != 3u && op != 5u)
			break;
		if (op == 1u && mth == 0x5cu && cnt == 5u && i + 5u < n) {
			u64 va = ((u64)(w[i + 2] & 0xffu) << 32) | w[i + 1];
			u32 exec = w[i + 5], val = 0xdeadbeefu;
			int rc = ch ? mdev_ce_rw_va(m, ch, va, &val, 4, false) : -1;

			pr_info("vgpu_rs[vm%u]: DIAG gpe[%u] host-sem %s va=0x%llx want=0x%x exec=0x%x cur=0x%x rc=%d\n",
				m->vm_id, gp, (exec & 7u) == 1u ? "RELEASE" : "ACQUIRE", va,
				w[i + 3], exec, val, rc);
		}
		i += 1u + cnt;
	}
}


/* DIAG: for every active guest channel, print USERD GP_GET/GP_PUT and decode the
 * semaphore ops in the GPFIFO entries just before/at GP_GET (read via the
 * channel's own guest VAS). Caller holds chan_lock. */
static void mdev_diag_all_chan_progress(struct vgpu_rs_mdev *m)
{
	u32 ci;

	for (ci = 0; ci < m->chan_hi_water; ci++) {
		struct vgpu_guest_chan *c = &m->chans[ci];
		u64 uaddr = c->userd_active ? c->userd_active : c->userd_base;
		u32 gget = 0xffffffffu, gput = 0xffffffffu, ents, k;

		if (!c->active)
			continue;
		if (uaddr) {
			(void)mdev_guest_mem_rw(m, uaddr + 0x88u, c->userd_is_sys, &gget, 4, false);
			(void)mdev_guest_mem_rw(m, uaddr + 0x8cu, c->userd_is_sys, &gput, 4, false);
		}
		pr_info("vgpu_rs[vm%u]: DIAG chan[%u] cid=%u eng=0x%x gr=%u sh=%u userd=0x%llx sys=%u GP_GET=%u GP_PUT=%u last_put=%u gp_off=0x%llx\n",
			m->vm_id, ci, c->cid, c->eng_type, c->has_gr_obj, c->is_shadowed,
			uaddr, c->userd_is_sys, gget, gput, c->last_gp_put, c->gp_offset);
		pr_info("vgpu_rs[vm%u]: DIAG chan[%u] ho=0x%x lc=%u pending=%llu dirty=%u rejected=%u\n",
			m->vm_id, ci, c->ho, c->submit.lifecycle, c->pending_submit_seq,
			c->ce_dirty_state, c->ce_guard_rejected);
		if (c->shadow && c->shadow->hw_userd_cpu && c->shadow->ring) {
			const u32 *hu = (const u32 *)c->shadow->hw_userd_cpu;
			struct vgpu_ce_shadow_stats st;

			memset(&st, 0, sizeof(st));
			(void)vgpu_ce_shadow_stats_v1(c->shadow->ring, &st);
			pr_info("vgpu_rs[vm%u]: DIAG chan[%u] host GP_GET=%u GP_PUT=%u leases=%u done_seq=%llu\n",
				m->vm_id, ci, READ_ONCE(hu[0x88 / 4]), READ_ONCE(hu[0x8c / 4]),
				st.lease_count, vgpu_ce_shadow_read_completed_seq(c->shadow));
		}
		ents = c->gp_entries ? c->gp_entries : 1024u;
		if (!c->gp_offset || gget >= ents || gget == gput || c->is_shadowed)
			continue;
		/* The entry being executed is at or just before GP_GET. */
		for (k = 0; k < 2u; k++) {
			u32 idx = (gget + ents - 1u + k) % ents;
			u32 gpe[2] = { 0, 0 };
			u32 w[64];
			u64 va;
			u32 ndw;

			if (mdev_ce_rw_va(m, c, c->gp_offset + (u64)idx * 8ULL, gpe, 8, false))
				break;
			va = ((u64)(gpe[1] & 0xffu) << 32) | (gpe[0] & ~3u);
			ndw = min_t(u32, (gpe[1] >> 10) & 0x1fffffu, 64u);
			pr_info("vgpu_rs[vm%u]: DIAG chan[%u] gpe[%u] va=0x%llx ndw=%u\n",
				m->vm_id, ci, idx, va, (gpe[1] >> 10) & 0x1fffffu);
			if (!ndw || mdev_ce_rw_va(m, c, va, w, (size_t)ndw * 4u, false))
				continue;
			mdev_diag_sem_values(m, c, idx, w, ndw);
		}
	}
}


/* DIAG (read-only): per-channel progress for every VM; called from diag_hw. */
void mdev_diag_chan_progress_dev(struct vgpu_rs_dev *d);
void mdev_diag_chan_progress_dev(struct vgpu_rs_dev *d)
{
	struct vgpu_rs_mdev *m;

	if (!d)
		return;
	mutex_lock(&d->mdev_lock);
	list_for_each_entry(m, &d->mdev_list, list) {
		mutex_lock(&m->chan_lock);
		mdev_diag_all_chan_progress(m);
		mutex_unlock(&m->chan_lock);
	}
	mutex_unlock(&d->mdev_lock);
}

/* DIAG (read-only): walk NV_PTOP_DEVICE_INFO2, and for each engine dump its
 * runlist registers; also dump non-zero NV_CHRAM_CHANNEL entries. */
void mdev_diag_hw_runlists_dev(struct vgpu_rs_dev *d);
void mdev_diag_hw_runlists(struct vgpu_rs_mdev *m);
void mdev_diag_hw_runlists(struct vgpu_rs_mdev *m)
{
	mdev_diag_hw_runlists_dev(m->parent);
}

void mdev_diag_hw_runlists_dev(struct vgpu_rs_dev *d)
{
	u32 rows[3] = { 0, 0, 0 };
	u32 nrow = 0, i;

	for (i = 0; i < 353u; i++) {
		u32 v = vgpu_rs_phys_read32(d, 0x22800u + i * 4u);

		if (v == 0u && nrow == 0u)
			continue;
		if (nrow < 3u)
			rows[nrow] = v;
		nrow++;
		if (v >> 31)
			continue;
		{
			u32 typ = (rows[0] >> 24) & 0x7fu, inst = (rows[0] >> 16) & 0xffu;
			u32 is_eng = (rows[1] >> 30) & 1u, rleng = rows[2] & 3u;
			u32 rl = ((rows[2] >> 10) & 0xffffu) << 10;

			pr_info("vgpu_rs: DIAG ptop type=0x%x inst=%u eng=%u rleng=%u rl=0x%x rows=%08x/%08x/%08x\n",
				typ, inst, is_eng, rleng, rl, rows[0], rows[1], rows[2]);
			if (is_eng && rl && nrow <= 3u) {
				u32 cfg = vgpu_rs_phys_read32(d, rl + 0x4u);

				pr_info("vgpu_rs: DIAG   rl+0=%08x +4=%08x +80=%08x +84=%08x +88=%08x +8c=%08x +98=%08x +100=%08x +200=%08x +204=%08x +208=%08x\n",
					vgpu_rs_phys_read32(d, rl), cfg,
					vgpu_rs_phys_read32(d, rl + 0x80u), vgpu_rs_phys_read32(d, rl + 0x84u),
					vgpu_rs_phys_read32(d, rl + 0x88u), vgpu_rs_phys_read32(d, rl + 0x8cu),
					vgpu_rs_phys_read32(d, rl + 0x98u), vgpu_rs_phys_read32(d, rl + 0x100u),
					vgpu_rs_phys_read32(d, rl + 0x200u), vgpu_rs_phys_read32(d, rl + 0x204u),
					vgpu_rs_phys_read32(d, rl + 0x208u));
				/* Wide read-only scan of the full per-runlist register window
				 * (rl+0x000..rl+0x2fc) to locate the preempt-complete INTR
				 * status/enable registers (RE: TSG=bit8, RUNLIST=bit9) whose
				 * offset is not in the open Ada headers. GR engine only. */
				if (typ == 0u) {
					u32 off;

					for (off = 0u; off < 0x300u; off += 4u) {
						u32 v = vgpu_rs_phys_read32(d, rl + off);

						if (v)
							pr_info("vgpu_rs: DIAG   rl+0x%03x=%08x%s\n",
								off, v,
								(v & 0x300u) ? "  <-- bit8/9 (preempt-complete?)" : "");
					}
				}
				if ((cfg & ~0xfu) && (cfg & ~0xfu) < 0x01000000u) {
					u32 cb = cfg & ~0xfu, k;
					u32 nch = min_t(u32, 1u << (cfg & 0xfu), 2048u);

					/* Bits: 1 ENABLE, 2 NEXT, 4/5 PBDMA/ENG_FAULTED, 8 PENDING, 12 ACQUIRE_FAIL */
					for (k = 0; k < nch; k++) {
						u32 e = vgpu_rs_phys_read32(d, cb + k * 4u);

						if (e)
							pr_info("vgpu_rs: DIAG   %sCHRAM[%u]=0x%x en=%u pend=%u acqfail=%u flt=%u (type 0x%x inst %u)\n",
								typ == 0u ? "GR " : "", k, e, (e >> 1) & 1u,
								(e >> 8) & 1u, (e >> 12) & 1u, (e >> 4) & 3u, typ, inst);
					}
				}
			}
		}
		nrow = 0u;
		rows[0] = rows[1] = rows[2] = 0u;
	}
}

/* TEST (writes HW): enable bit 9 (RUNLIST_PREEMPT_COMPLETE) in NV_RUNLIST_INTR_0
 * enable-set (rl+0x110) for every engine runlist, and ack any latched bit 8/9 in
 * rl+0x100. Reversible experiment to see whether unmasking + acking the stuck
 * preempt-complete lets GSP emit event 139 and unhangs the Windows guest.
 * Trigger: echo 1 > /sys/module/vgpu_rs/parameters/poke_rl9 */
void mdev_poke_rl9_dev(struct vgpu_rs_dev *d);
void mdev_poke_rl9_dev(struct vgpu_rs_dev *d)
{
	u32 rows[3] = { 0, 0, 0 };
	u32 nrow = 0, i;

	if (!d)
		return;
	for (i = 0; i < 353u; i++) {
		u32 v = vgpu_rs_phys_read32(d, 0x22800u + i * 4u);

		if (v == 0u && nrow == 0u)
			continue;
		if (nrow < 3u)
			rows[nrow] = v;
		nrow++;
		if (v >> 31)
			continue;
		{
			u32 is_eng = (rows[1] >> 30) & 1u;
			u32 rl = ((rows[2] >> 10) & 0xffffu) << 10;

			if (is_eng && rl && nrow <= 3u) {
				u32 s0 = vgpu_rs_phys_read32(d, rl + 0x100u);
				u32 t120 = vgpu_rs_phys_read32(d, rl + 0x120u);
				u32 t140 = vgpu_rs_phys_read32(d, rl + 0x140u);

				/* 0x120/0x140 are EN_CLEAR (writing a bit clears its enable);
				 * EN_SET is 0x128/0x148. Enable bit9 (RUNLIST_PREEMPT_COMPLETE)
				 * via the SET registers. */
				vgpu_rs_phys_write32(d, rl + 0x128u, 0x200u);
				vgpu_rs_phys_write32(d, rl + 0x148u, 0x200u);
				/* Ack any latched complete bits 8/9 so a fresh completion re-raises. */
				if (s0 & 0x300u)
					vgpu_rs_phys_write32(d, rl + 0x100u, s0 & 0x300u);
				{
					u32 n120 = vgpu_rs_phys_read32(d, rl + 0x120u);
					u32 n140 = vgpu_rs_phys_read32(d, rl + 0x140u);
					u32 s1 = vgpu_rs_phys_read32(d, rl + 0x100u);

					pr_info("vgpu_rs: POKE rl=0x%x INTR_0 %08x->%08x EN120 %08x->%08x EN140 %08x->%08x\n",
						rl, s0, s1, t120, n120, t140, n140);
				}
			}
		}
		nrow = 0u;
		rows[0] = rows[1] = rows[2] = 0u;
	}
}

/* DIAG (read-only): dump the physical CPU interrupt tree so we can see engine
 * completion interrupts that are pending in hardware but never forwarded to the
 * guest. 16 LEAF status regs (0xb81000), 16 LEAF enable regs (0xb81200), 2 TOP
 * (0xb81600). The non-stall poll only reads LEAF 0/1, so anything in LEAF 2..15
 * is a candidate lost interrupt. */
void mdev_diag_hw_intr_dev(struct vgpu_rs_dev *d);
void mdev_diag_hw_intr_dev(struct vgpu_rs_dev *d)
{
	u32 i, leaf, en, top0, top1;

	if (!d)
		return;
	top0 = vgpu_rs_phys_read32(d, 0x00b81600u);
	top1 = vgpu_rs_phys_read32(d, 0x00b81604u);
	pr_info("vgpu_rs: DIAG INTR TOP[0]=%08x TOP[1]=%08x (poll reads LEAF 0,1 only)\n", top0, top1);
	for (i = 0; i < 16u; i++) {
		leaf = vgpu_rs_phys_read32(d, 0x00b81000u + i * 4u);
		en = vgpu_rs_phys_read32(d, 0x00b81200u + i * 4u);
		if (leaf || en)
			pr_info("vgpu_rs: DIAG INTR LEAF[%u]=%08x EN[%u]=%08x%s\n",
				i, leaf, i, en,
				(i > 1u && (leaf & en)) ? "  <-- PENDING+ENABLED, NOT POLLED" : "");
	}
}

/* DIAG (read-only) runlist watcher: called after every guest RPC when the
 * rl_watch module param is set. Logs one decoded line whenever the GR runlist
 * submit/preempt/engine state or the non-zero GR CHRAM entries change, so the
 * RPC that changed them is the TRACE line just before it. */
void mdev_rl_watch(struct vgpu_rs_mdev *m, u32 fn, u32 what);
void mdev_rl_watch(struct vgpu_rs_mdev *m, u32 fn, u32 what)
{
	static DEFINE_MUTEX(rlw_lock);
	static u32 gr_rl, last[4], last_ch[64];
	static bool have_last;
	struct vgpu_rs_dev *d = m->parent;
	u32 cur[4], ch[64], cb, k;
	char buf[400];
	int n = 0;
	bool changed = false;

	if (!d)
		return;
	mutex_lock(&rlw_lock);
	if (!gr_rl) {
		u32 rows[3] = { 0, 0, 0 }, nrow = 0, i;

		for (i = 0; i < 353u && !gr_rl; i++) {
			u32 v = vgpu_rs_phys_read32(d, 0x22800u + i * 4u);

			if (v == 0u && nrow == 0u)
				continue;
			if (nrow < 3u)
				rows[nrow] = v;
			nrow++;
			if (v >> 31)
				continue;
			if (((rows[0] >> 24) & 0x7fu) == 0u && ((rows[1] >> 30) & 1u))
				gr_rl = ((rows[2] >> 10) & 0xffffu) << 10;
			nrow = 0u;
			rows[0] = rows[1] = rows[2] = 0u;
		}
		if (!gr_rl) {
			mutex_unlock(&rlw_lock);
			return;
		}
	}
	cur[0] = vgpu_rs_phys_read32(d, gr_rl + 0x88u);  /* SUBMIT: len[15:0] off[31:16] */
	cur[1] = vgpu_rs_phys_read32(d, gr_rl + 0x98u);  /* PREEMPT */
	cur[2] = vgpu_rs_phys_read32(d, gr_rl + 0x200u); /* ENGINE_STATUS0 */
	cur[3] = vgpu_rs_phys_read32(d, gr_rl + 0x80u);  /* SUBMIT_BASE_LO */
	cb = vgpu_rs_phys_read32(d, gr_rl + 0x4u) & ~0xfu;
	for (k = 0; k < 64u; k++)
		ch[k] = (cb && cb < 0x01000000u) ? vgpu_rs_phys_read32(d, cb + k * 4u) : 0u;
	if (!have_last || memcmp(cur, last, sizeof(cur)) || memcmp(ch, last_ch, sizeof(ch)))
		changed = true;
	if (changed) {
		n += scnprintf(buf + n, sizeof(buf) - n,
			       "len=%u off=%u base=%08x pre=%s%u%s%s eng=tsg%u/ctx%u chram:",
			       cur[0] & 0xffffu, cur[0] >> 16, cur[3],
			       ((cur[1] >> 24) & 3u) ? "tsg" : "rl", cur[1] & 0xfffu,
			       (cur[1] >> 20) & 1u ? ",TSGPEND" : "", (cur[1] >> 21) & 1u ? ",RLPEND" : "",
			       cur[2] & 0xfffu, (cur[2] >> 13) & 7u);
		for (k = 0; k < 64u; k++) {
			u32 e = ch[k];

			if (!e)
				continue;
			n += scnprintf(buf + n, sizeof(buf) - n, " %u=%s%s%s%s%s%s", k,
				       (e & 2u) ? "E" : "-", (e & 8u) ? "B" : "",
				       (e & 0x100u) ? "P" : "", (e & 0x30u) ? "F" : "",
				       (e & 0xc0u) ? "O" : "", (e & 0x1000u) ? "A" : "");
		}
		pr_info("vgpu_rs[vm%u]: RLW after fn=%u what=0x%08x %s\n", m->vm_id, fn, what, buf);
		memcpy(last, cur, sizeof(cur));
		memcpy(last_ch, ch, sizeof(ch));
		have_last = true;
	}
	mutex_unlock(&rlw_lock);
}

static void mdev_diag_dump_stuck_shadow(struct vgpu_rs_mdev *m,
					struct vgpu_ce_shadow_chan *sc,
					u32 gget, u32 gput, struct vgpu_guest_chan *gch)
{
	u64 base = (u64)sc->slot * VGPU_CE_SHADOW_SLOT_STRIDE;
	u64 pb_lo = VGPU_CE_SHADOW_PB_VA + base;
	u64 pb_hi = pb_lo + ((u64)VGPU_CE_SHADOW_PB_PAGES << 12);
	u32 first = (gget >= 3u) ? gget - 3u : 0u;
	u32 last = min_t(u32, gput, gget + 3u);
	u32 gp;

	if (sc->comp_cpu)
		pr_info("vgpu_rs[vm%u]: DIAG stuck slot=%u gp=%u/%u comp=%08x %08x %08x %08x\n",
			m->vm_id, sc->slot, gget, gput,
			((u32 *)sc->comp_cpu)[0], ((u32 *)sc->comp_cpu)[1],
			((u32 *)sc->comp_cpu)[2], ((u32 *)sc->comp_cpu)[3]);
	for (gp = first; gp < last && gp < VGPU_CE_SHADOW_GPE_CAP; gp++) {
		const u32 *e;
		u32 lo, hi, ndw, i;
		u64 va;

		if (!sc->gpfifo_cpu[gp / 512u])
			continue;
		e = (const u32 *)sc->gpfifo_cpu[gp / 512u] + (gp % 512u) * 2u;
		lo = e[0];
		hi = e[1];
		va = ((u64)(hi & 0xffu) << 32) | (lo & ~3u);
		ndw = (hi >> 10) & 0x1fffffu;
		pr_info("vgpu_rs[vm%u]: DIAG gpe[%u] lo=%08x hi=%08x va=0x%llx ndw=%u %s\n",
			m->vm_id, gp, lo, hi, va, ndw,
			(va >= pb_lo && va < pb_hi) ? "shadow-pb" : "other");
		if (va < pb_lo || va >= pb_hi)
			continue;
		{
			u32 all[64];
			u32 nn = min_t(u32, ndw, 64u);

			for (i = 0; i < nn; i++) {
				u64 off = (va - pb_lo) + ((u64)i << 2);

				all[i] = ((off >> 12) < VGPU_CE_SHADOW_PB_PAGES && sc->pb_cpu[off >> 12])
					 ? ((const u32 *)sc->pb_cpu[off >> 12])[(off & 0xfffu) >> 2] : 0u;
			}
			for (i = 0; i < nn; i += 4u)
				pr_info("vgpu_rs[vm%u]: DIAG   pb+%03u: %08x %08x %08x %08x\n",
					m->vm_id, i, all[i], i + 1 < nn ? all[i + 1] : 0,
					i + 2 < nn ? all[i + 2] : 0, i + 3 < nn ? all[i + 3] : 0);
			mdev_diag_sem_values(m, gch, gp, all, nn);
		}
	}
}

static void mdev_shadow_record_stats_locked(struct vgpu_rs_mdev *m,
					    const struct vgpu_ce_shadow_chan *sc)
{
	struct vgpu_ce_shadow_stats st;

	if (!m || !sc || !sc->ring)
		return;
	if (vgpu_ce_shadow_stats_v1(sc->ring, &st) != VGPU_OK)
		return;
	m->prof_shadow_copied_bytes += st.total_copied_bytes;
	m->prof_shadow_stalls += st.total_stalls;
	if (st.peak_pb_used_dw > m->prof_shadow_peak_pb_dw)
		m->prof_shadow_peak_pb_dw = st.peak_pb_used_dw;
	if (st.peak_gpe_used > m->prof_shadow_peak_gpe)
		m->prof_shadow_peak_gpe = st.peak_gpe_used;
}

void mdev_shadow_clear_hw_maps(struct vgpu_ce_shadow_chan *sc)
{
	if (!sc)
		return;
	if (sc->shared_pd0_cpu && sc->slot < VGPU_CE_SHADOW_SLOT_COUNT) {
		WRITE_ONCE(sc->shared_pd0_cpu[sc->slot * 2u], 0ULL);
		WRITE_ONCE(sc->shared_pd0_cpu[sc->slot * 2u + 1u], 0ULL);
	}
	sc->shared_pd0_cpu = NULL;
	if (sc->priv_pd4_cpu)
		memset(sc->priv_pd4_cpu, 0, PAGE_SIZE);
	if (sc->priv_pd3_cpu)
		memset(sc->priv_pd3_cpu, 0, PAGE_SIZE);
	if (sc->priv_pt_cpu)
		memset(sc->priv_pt_cpu, 0, PAGE_SIZE);
	if (sc->hw_inst_cpu)
		memset((u8 *)sc->hw_inst_cpu + 0x200u, 0, 8u);
	sc->installed_root_dma = 0ULL;
	sc->priv_vas_installed = false;
}

void mdev_note_unresolved_shadow_stats_locked(struct vgpu_rs_mdev *m)
{
	struct vgpu_ce_shadow_chan *sc;
	u32 cnt = 0;
	size_t bytes = 0;

	lockdep_assert_held(&m->chan_lock);
	list_for_each_entry(sc, &m->shadow_unresolved_free, lnode) {
		cnt++;
		bytes += sc->total_dma_bytes;
	}
	vgpu_fault_note_unresolved_shadow(cnt, bytes);
}

void mdev_detach_chan_shadow_locked(struct vgpu_rs_mdev *m,
					   struct vgpu_guest_chan *ch,
					   bool fw_confirmed)
{
	struct vgpu_ce_shadow_chan *sc;

	lockdep_assert_held(&m->chan_lock);
	if (!ch || !ch->shadow)
		return;
	sc = ch->shadow;
	ch->shadow = NULL;
	ch->is_shadowed = false;
	mdev_shadow_record_stats_locked(m, sc);
	mdev_shadow_clear_hw_maps(sc);
	sc->fw_unresolved = !fw_confirmed;
	if (fw_confirmed)
		list_add_tail(&sc->lnode, &m->shadow_confirmed_free);
	else
		list_add_tail(&sc->lnode, &m->shadow_unresolved_free);
	mdev_note_unresolved_shadow_stats_locked(m);
}

void mdev_revoke_shadows_locked(struct vgpu_rs_mdev *m, bool revoke_active_shadows)
{
	struct vgpu_ce_shadow_chan *sc;
	struct vgpu_pt_node *pt;
	u32 ci;

	lockdep_assert_held(&m->chan_lock);
	lockdep_assert_held(&m->pt_lock);
	list_for_each_entry(pt, &m->pt_list, lnode) {
		if (!pt->priv_vas_installed)
			continue;
		if (revoke_active_shadows) {
			if (pt->priv_pd4_cpu)
				memset(pt->priv_pd4_cpu, 0, PAGE_SIZE);
			if (pt->priv_pd3_cpu)
				memset(pt->priv_pd3_cpu, 0, PAGE_SIZE);
			if (pt->priv_pd2_cpu)
				memset(pt->priv_pd2_cpu, 0, PAGE_SIZE);
			if (pt->priv_pd1_cpu)
				memset(pt->priv_pd1_cpu, 0, PAGE_SIZE);
			pt->priv_vas_installed = false;
		} else {
			vgpu_ce_shadow_clear_shared_guest_vas(pt->priv_is_v3,
							      pt->priv_pd4_cpu,
							      pt->priv_pd3_cpu,
							      pt->priv_pd2_cpu,
							      pt->priv_pd1_cpu);
			pt->priv_last_gen = 0ULL;
		}
	}
	if (revoke_active_shadows && m->shadow_pd0_cpu)
		memset(m->shadow_pd0_cpu, 0, PAGE_SIZE);
	for (ci = 0; ci < ARRAY_SIZE(m->chans); ci++) {
		if (!m->chans[ci].shadow)
			continue;
		if (revoke_active_shadows)
			mdev_shadow_clear_hw_maps(m->chans[ci].shadow);
		else
			vgpu_ce_shadow_clear_guest_vas(m->chans[ci].shadow);
	}
	list_for_each_entry(sc, &m->shadow_confirmed_free, lnode)
		mdev_shadow_clear_hw_maps(sc);
	list_for_each_entry(sc, &m->shadow_unresolved_free, lnode)
		mdev_shadow_clear_hw_maps(sc);
	dma_wmb();
}

static void mdev_dispose_shadow_list_locked(struct vgpu_rs_mdev *m,
					    struct list_head *head,
					    bool allow_dma_release,
					    bool owner_ok)
{
	struct vgpu_ce_shadow_chan *sc, *sc_tmp;
	size_t retained = 0;

	lockdep_assert_held(&m->chan_lock);
	list_for_each_entry_safe(sc, sc_tmp, head, lnode) {
		list_del_init(&sc->lnode);
		if (allow_dma_release) {
			u32 slot = sc->slot;
			vgpu_ce_shadow_free_isolated(sc);
			if (slot < VGPU_CE_SHADOW_SLOT_COUNT)
				clear_bit(slot, m->shadow_slot_bm);
		} else {
			retained += sc->total_dma_bytes;
			if (owner_ok)
				vgpu_ce_shadow_quarantine_handoff(sc);
		}
	}
	if (retained > m->prof_shadow_max_retained_bytes)
		m->prof_shadow_max_retained_bytes = retained;
}

void mdev_dispose_confirmed_shadows_locked(struct vgpu_rs_mdev *m,
						  bool allow_dma_release,
						  bool owner_ok)
{
	mdev_dispose_shadow_list_locked(m, &m->shadow_confirmed_free,
					allow_dma_release, owner_ok);
	mdev_note_unresolved_shadow_stats_locked(m);
}

void mdev_dispose_all_shadows_locked(struct vgpu_rs_mdev *m,
					    bool allow_dma_release,
					    bool owner_ok)
{
	u32 ci;

	lockdep_assert_held(&m->chan_lock);
	for (ci = 0; ci < ARRAY_SIZE(m->chans); ci++) {
		if (m->chans[ci].shadow)
			mdev_detach_chan_shadow_locked(m, &m->chans[ci], allow_dma_release);
	}
	mdev_dispose_shadow_list_locked(m, &m->shadow_confirmed_free,
					allow_dma_release, owner_ok);
	mdev_dispose_shadow_list_locked(m, &m->shadow_unresolved_free,
					allow_dma_release, owner_ok);
	mdev_note_unresolved_shadow_stats_locked(m);
}

bool mdev_has_any_shadow_locked(struct vgpu_rs_mdev *m)
{
	u32 ci;

	lockdep_assert_held(&m->chan_lock);
	if (!list_empty(&m->shadow_confirmed_free) ||
	    !list_empty(&m->shadow_unresolved_free))
		return true;
	for (ci = 0; ci < ARRAY_SIZE(m->chans); ci++) {
		if (m->chans[ci].shadow)
			return true;
	}
	return false;
}

/* Translate a batch's "why full" bits into BIT(VGPU_PT_FULL_*). */
static u32 mdev_ce_batch_full_why(const struct vgpu_ce_batch_summary *sum)
{
	u32 why = 0u;

	if (sum->dirty_full_why & VGPU_CE_DIRTY_FULL_VIRT)
		why |= BIT(VGPU_PT_FULL_CE_VIRT);
	if (sum->dirty_full_why & VGPU_CE_DIRTY_FULL_LIST)
		why |= BIT(VGPU_PT_FULL_CE_LIST);
	return why;
}

static void mdev_chan_note_ce_dirty_page(struct vgpu_guest_chan *ch, u64 pg)
{
	u32 i;

	if (ch->ce_dirty_full)
		return;
	for (i = 0; i < ch->ce_dirty_cnt; i++) {
		u64 old = ch->ce_dirty_pages[i];

		if (old == pg)
			return;
		if (((old ^ pg) & VGPU_PG_ADDR_MASK) == 0ULL) {
			/* same page: one entry covering both ranges */
			if ((old & pg) & VGPU_PG_HAS_RANGE) {
				u64 lo = min((old >> 44) & 0x1ffULL, (pg >> 44) & 0x1ffULL);
				u64 hi = max((old >> 53) & 0x1ffULL, (pg >> 53) & 0x1ffULL);

				ch->ce_dirty_pages[i] = (pg & VGPU_PG_ADDR_MASK) | VGPU_PG_HAS_RANGE |
							(lo << 44) | (hi << 53);
			} else {
				ch->ce_dirty_pages[i] = pg & VGPU_PG_ADDR_MASK;
			}
			return;
		}
	}
	if (ch->ce_dirty_cnt < ARRAY_SIZE(ch->ce_dirty_pages))
		ch->ce_dirty_pages[ch->ce_dirty_cnt++] = pg;
	else {
		ch->ce_dirty_full = true;
		ch->ce_dirty_why |= BIT(VGPU_PT_FULL_CE_LIST);
	}
}

/* Wait for any in-flight CE VRAM PT write (from kernel RM is_phys_ce or UVM
 * 0xcaf0xxxx CE channels) to finish on the GPU Copy Engine and re-mark its
 * exact target pages dirty before mirroring. Prefers polling the batch's actual
 * hardware SEMAPHORE_RELEASE word (written after CE DMA + MEMBAR commits to VRAM),
 * falling back to USERD.gp_get when no semaphore is present. */
/* Unified chan_lock-held live-overlay retirement helper (Astra R9 #8):
 * Detaches `owner_seq` under chan_lock -> pt_lock, advances mirror_epoch, marks
 * mmu_flush_pending + pt_vram_dirty, and optionally increments ce_reconcile_pending
 * (when called outside mdev_sync_all_vas) so NO doorbell can pass commit against
 * a pre-detachment mirror across waiter, drain, or fence retirement paths. */
static void mdev_retire_overlay_locked(struct vgpu_rs_mdev *m, u64 owner_seq,
				       bool bump_reconcile)
{
	lockdep_assert_held(&m->chan_lock);
	if (owner_seq)
		mdev_detach_ce_pre_overlays(m, owner_seq);
	m->mirror_epoch++;
	m->mmu_flush_pending = true;
	atomic_set(&m->pt_vram_dirty, 1);
	if (bump_reconcile)
		m->ce_reconcile_pending++;
}


/* Single chan_lock-held dirty-owner retirement rule shared by drain, waiter,
 * and doorbell re-entry (Astra PR #4 Round-3 #3):
 * Consumes an active dirty owner EXACTLY ONCE, takes BOTH the overlay AND
 * unapplied-PT reconciliation obligations, marks dirty pages/BAR1, and bumps
 * ce_reconcile_pending BEFORE clearing ce_dirty_state.
 * Returns true iff the caller now owns 1 ce_reconcile_pending claim and MUST
 * complete VAS reconciliation (either via mdev_finish_ce_reconcile after
 * dropping chan_lock, or inline inside mdev_sync_all_vas). */
bool mdev_consume_completed_dirty_owner_locked(struct vgpu_rs_mdev *m,
						      struct vgpu_guest_chan *ch,
						      bool extra_unapplied_pt)
{
	bool unapplied;
	bool need_rec;
	u64 owned_ov;

	lockdep_assert_held(&m->chan_lock);
	if (!ch || !ch->active || ch->ce_dirty_state == 0u)
		return false;

	unapplied = ch->ce_dirty_unapplied_pt || extra_unapplied_pt;
	owned_ov = ch->ce_dirty_overlay_seq;
	if (unapplied)
		mdev_chan_mark_dirty_set(m, ch);
	if (ch->ce_dirty_bar) {
		atomic_inc(&m->bar_tlb_gen);
		mdev_bar1_mark_dirty(m);
	}
	need_rec = (owned_ov != 0ULL) || unapplied;
	if (need_rec)
		mdev_retire_overlay_locked(m, owned_ov, true);

	ch->ce_dirty_overlay_seq = 0ULL;
	ch->ce_dirty_unapplied_pt = false;
	ch->ce_dirty_state = 0u;
	ch->ce_sem_valid = false;
	ch->ce_dirty_bar = false;
	ch->ce_dirty_full = false;
	ch->ce_dirty_exact = false;
	ch->ce_dirty_why = 0u;
	ch->ce_dirty_cnt = 0u;
	return need_rec;
}

bool mdev_drain_inflight_ce_pt(struct vgpu_rs_mdev *m, u32 *out_reconcile_claims)
{
	static u32 wait_to_log = 0;
	bool any_pending = false;
	u32 i, claims = 0u;

	for (i = 0; i < ARRAY_SIZE(m->chans); i++) {
		struct vgpu_guest_chan *ch = &m->chans[i];
		bool done = false;

		if (!ch->active || !ch->ce_dirty_state)
			continue;

		if (ch->shadow) {
			u32 tries;
			u64 cseq = 0;
			for (tries = 0; tries < 2500u; tries++) {
				cseq = vgpu_ce_shadow_read_completed_seq(ch->shadow);
				if (cseq >= ch->ce_dirty_seq) {
					(void)mdev_reap_shadow_chan_locked(m, ch);
					done = true;
					break;
				}
				if (tries < 250u)
					udelay(2);
				else
					usleep_range(50, 100);
			}
			if (!done && wait_to_log < 4u) {
				pr_info("vgpu_rs[vm%u]: ce_pt shadow wait timeout ho=0x%x cseq=%llu want=%llu\n",
					m->vm_id, ch->ho, cseq, ch->ce_dirty_seq);
				wait_to_log++;
			}
		} else if (ch->ce_sem_valid && ch->ce_sem_va) {
			static u32 sem_ok_log = 0;
			u64 uaddr = ch->userd_active ? ch->userd_active : ch->userd_base;
			u32 entries = ch->gp_entries ? ch->gp_entries : 1024u;
			bool gp_done = (uaddr == 0ULL);
			bool sem_done = false;
			u32 sv = 0, gp_get = 0, tries;
			u64 sem_pa = 0;
			bool sem_sys = false;
			/* Poll required semaphore strictly through its validated channel GMMU
			 * translation — never through fallback-capable mdev_ce_rw_va (Astra R3 #9). */
			bool sem_tr_ok = (mdev_chan_gmmu_walk(m, ch, ch->ce_sem_va, &sem_pa, &sem_sys) == 0);

			for (tries = 0; tries < 2500u && (!gp_done || !sem_done); tries++) {
				if (!gp_done) {
					if (mdev_guest_mem_rw(m, uaddr + 0x88u, ch->userd_is_sys, &gp_get, 4, false))
						break;
					if (((gp_get + entries - ch->ce_dirty_put) % entries) < entries / 2u)
						gp_done = true;
				}
				if (!sem_done) {
					if (!sem_tr_ok ||
					    mdev_guest_mem_rw(m, sem_pa, sem_sys, &sv, 4, false))
						break;
					if ((s32)(sv - ch->ce_sem_val) >= 0)
						sem_done = true;
				}
				if (gp_done && sem_done) {
					done = true;
					break;
				}
				if (tries < 250u)
					udelay(2);
				else
					usleep_range(50, 100);
			}
			if (done && tries <= 2u)
				usleep_range(600, 900);
			if (done && sem_ok_log < 3u) {
				pr_info("vgpu_rs[vm%u]: ce_pt sem OK ho=0x%x tries=%u pages=%u\n",
					m->vm_id, ch->ho, tries, ch->ce_dirty_cnt);
				sem_ok_log++;
			}
			if (!done && wait_to_log < 4u) {
				pr_info("vgpu_rs[vm%u]: ce_pt sem wait timeout ho=0x%x va=0x%llx got=0x%x want=0x%x gp=%u/%u\n",
					m->vm_id, ch->ho, ch->ce_sem_va, sv, ch->ce_sem_val, gp_get, ch->ce_dirty_put);
				wait_to_log++;
			}
		} else {
			u64 uaddr = ch->userd_active ? ch->userd_active : ch->userd_base;
			if (uaddr) {
				u32 entries = ch->gp_entries ? ch->gp_entries : 1024u;
				u32 gp_get = 0, tries;
				for (tries = 0; tries < 2500u; tries++) {
					u32 ahead;
					if (mdev_guest_mem_rw(m, uaddr + 0x88u, ch->userd_is_sys, &gp_get, 4, false))
						break;
					ahead = (gp_get + entries - ch->ce_dirty_put) % entries;
					if (ahead < entries / 2u) {
						done = true;
						break;
					}
					if (tries < 250u)
						udelay(2);
					else
						usleep_range(50, 100);
				}
				if (done)
					usleep_range(600, 900);
				else if (wait_to_log < 4u) {
					pr_info("vgpu_rs[vm%u]: ce_pt gp_get wait timeout ho=0x%x gp_get=%u want=%u\n",
						m->vm_id, ch->ho, gp_get, ch->ce_dirty_put);
					wait_to_log++;
				}
			}
		}

		bool keep_dirty = false;
		mdev_chan_mark_dirty_set(m, ch);
		/* Retain completion evidence on timeout independently of whether the PT
		 * dirty list is non-empty (e.g. non-PT physical CE DMA, Astra R3 #9). */
		if (!done && ch->shadow) {
			/* Shadowed physical-CE channel: retain dirty state until trusted
			 * host comp_cpu reaches ce_dirty_seq (never poll guest memory). */
			keep_dirty = true;
		} else if (!done) {
			u64 uaddr = ch->userd_active ? ch->userd_active : ch->userd_base;
			u64 sem_pa = 0;
			bool sem_sys = false;
			bool sem_ok = false;

			if (ch->ce_sem_valid && ch->ce_sem_va &&
			    !mdev_chan_gmmu_walk(m, ch, ch->ce_sem_va, &sem_pa, &sem_sys))
				sem_ok = true;
			/* Never weaken a semaphore-required submission into a GP_GET-only
			 * queue entry when the semaphore VA fails translation (Astra R2 #9). */
			if (ch->ce_sem_valid && !sem_ok) {
				ch->ce_dirty_full = true;
				ch->ce_dirty_why |= BIT(VGPU_PT_FULL_CE_HELD);
				keep_dirty = true;
			} else {
				bool pushed = mdev_push_pending_fence(m, i, ch->submit.incarnation,
								      uaddr, ch->userd_is_sys, ch->gp_entries,
								      ch->ce_dirty_put, sem_ok, sem_pa, sem_sys,
								      ch->ce_sem_val,
								      ch->ce_dirty_full,
								      ch->ce_dirty_pages, ch->ce_dirty_cnt,
								      ch->ce_dirty_overlay_seq,
								      ch->ce_dirty_unapplied_pt,
								      ch->ce_dirty_exact ? mdev_chan_ex_live(m, ch) : NULL);
				if (!pushed) {
					/* Fence queue full even after retiring completed slots: keep channel
					 * dirty armed so the live submission is never forgotten (Astra #9). */
					ch->ce_dirty_full = true;
					ch->ce_dirty_why |= BIT(VGPU_PT_FULL_CE_HELD);
					keep_dirty = true;
				} else {
					/* Overlay & unapplied-PT ownership transferred to pending fence slot. */
					ch->ce_dirty_overlay_seq = 0ULL;
					ch->ce_dirty_unapplied_pt = false;
				}
			}
		}
		if (ch->ce_dirty_bar) {
			atomic_inc(&m->bar_tlb_gen);
			mdev_bar1_mark_dirty(m);
		}

		if (!keep_dirty) {
			if (done) {
				if (mdev_consume_completed_dirty_owner_locked(m, ch, false))
					claims++;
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
		if (!done || keep_dirty)
			any_pending = true;
	}
	if (out_reconcile_claims)
		*out_reconcile_claims = claims;
	return any_pending;
}

bool mdev_retire_completed_fences_locked(struct vgpu_rs_mdev *m)
{
	u32 cap, fi, j;
	bool retired_any = false;

	lockdep_assert_held(&m->chan_lock);
	if (!m->fence_q || !vgpu_fence_queue_has_pending(m->fence_q))
		return false;
	cap = vgpu_fence_queue_capacity();
	for (fi = 0; fi < cap; fi++) {
		struct vgpu_pending_fence pf;
		u32 gp_get = 0, sv = 0, prog;
		bool gp_ok = false, sem_ok = false;

		if (vgpu_fence_queue_get(m->fence_q, fi, &pf) != 1)
			continue;
		/* Verify live channel incarnation before polling saved addresses (Astra #9). */
		if (pf.chan_idx >= ARRAY_SIZE(m->chans) ||
		    !m->chans[pf.chan_idx].active ||
		    m->chans[pf.chan_idx].submit.incarnation != pf.chan_incarnation) {
			mdev_detach_ce_pre_overlays_chan(m, pf.chan_idx, pf.chan_incarnation);
			if (fi < ARRAY_SIZE(m->fence_overlay_seq)) {
				m->fence_overlay_seq[fi] = 0ULL;
				m->fence_unapplied_pt[fi] = false;
			}
			mdev_mark_pt_full_resync(m, BIT(VGPU_PT_FULL_FENCE));
			(void)vgpu_fence_queue_retire(m->fence_q, fi);
			retired_any = true;
			continue;
		}
		if (pf.uaddr != 0ULL)
			gp_ok = (mdev_guest_mem_rw(m, pf.uaddr + 0x88u,
						   pf.userd_is_sys != 0u,
						   &gp_get, 4, false) == 0);
		if (pf.sem_valid != 0u)
			sem_ok = (mdev_guest_mem_rw(m, pf.sem_pa,
						    pf.sem_is_sys != 0u,
						    &sv, 4, false) == 0);
		prog = vgpu_fence_eval_progress(pf.uaddr != 0ULL ? 1u : 0u,
						gp_ok ? 1u : 0u, gp_get,
						pf.put_target, pf.gp_entries,
						pf.sem_valid, sem_ok ? 1u : 0u,
						sv, pf.sem_val);
		if (pf.dirty_full != 0u) {
			if (prog == VGPU_FENCE_COMPLETED)
				mdev_mark_pt_full_resync(m, BIT(VGPU_PT_FULL_FENCE));
		} else {
			for (j = 0; j < pf.dirty_cnt && j < VGPU_FENCE_MAX_DIRTY_PAGES; j++)
				mdev_mark_pt_page_dirty(m, pf.dirty_pages[j]);
			if (prog == VGPU_FENCE_COMPLETED && fi < ARRAY_SIZE(m->fence_exact) &&
			    m->fence_exact_valid[fi]) {
				bool same;

				/* As in mdev_chan_mark_dirty_set(): only trust the pages if
				 * the GPU used one set of translations throughout. */
				mutex_lock(&m->pt_lock);
				same = mdev_pt_hw_gen(m) == m->fence_exact[fi]->hw_gen;
				mutex_unlock(&m->pt_lock);
				if (same) {
					mdev_mark_pt_exact(m, m->fence_exact[fi]);
				} else {
					mdev_exact_count_fallback(VGPU_EXACT_FB_REMAPPED);
					mdev_mark_pt_full_resync(m, BIT(VGPU_PT_FULL_FENCE));
				}
				m->fence_exact_valid[fi] = false;
			}
		}
		if (prog == VGPU_FENCE_COMPLETED) {
			/* Route live-overlay & unapplied-PT retirement through unified helper so
			 * mirror_epoch advances and post-preliminary-sync doorbells must reconcile. */
			if (fi < ARRAY_SIZE(m->fence_overlay_seq) &&
			    (m->fence_overlay_seq[fi] || m->fence_unapplied_pt[fi])) {
				mdev_retire_overlay_locked(m, m->fence_overlay_seq[fi], false);
				m->fence_overlay_seq[fi] = 0ULL;
				m->fence_unapplied_pt[fi] = false;
			}
			(void)vgpu_fence_queue_retire(m->fence_q, fi);
			retired_any = true;
		}
	}
	return retired_any;
}

static int mdev_ce_rw_va(struct vgpu_rs_mdev *m, struct vgpu_guest_chan *ch,
			 u64 va, void *buf, size_t len, bool write)
{
	u64 va_limit = mdev_is_v3(m) ? (1ULL << 57) : (1ULL << 49);
	u8 *p = buf;
	size_t done = 0;

	if (len > 0 && (va >= va_limit || (u64)len > va_limit - va))
		return -EINVAL;

	while (done < len) {
		u64 cur = va + done;
		u64 pa = 0;
		bool is_sys = false;
		size_t chunk = min_t(size_t, len - done, 0x1000u - (size_t)(cur & 0xfffu));
		int rc;

		/* Permit fallback ONLY on confirmed absent mapping (-ENOENT); propagate
		 * -EAGAIN, -EIO, or any table-read failure immediately (Astra R4/R8 #3). */
		int wrc = ch ? mdev_chan_gmmu_walk(m, ch, cur, &pa, &is_sys) : -ENOENT;
		if (wrc != 0 && wrc != -ENOENT)
			return wrc;
		if (wrc == 0) {
			rc = mdev_guest_mem_rw(m, pa, is_sys, p + done, chunk, write);
		} else {
			int brc = mdev_bar_gmmu_walk(m, true, cur, &pa, &is_sys);
			if (brc != 0 && brc != -ENOENT)
				return brc;
			if (brc == 0) {
				rc = mdev_guest_mem_rw(m, pa, is_sys, p + done, chunk, write);
			} else {
				rc = mdev_guest_mem_rw(m, cur, true, p + done, chunk, write);
				if (rc)
					rc = mdev_guest_mem_rw(m, cur, false, p + done, chunk, write);
			}
		}
		if (rc)
			return rc;
		done += chunk;
	}
	return 0;
}

/* Read a command segment; pieces in VRAM go through mdev_pb_vram_read(). */
static int mdev_ce_read_pb(struct vgpu_rs_mdev *m, struct vgpu_guest_chan *ch,
			   u64 va, void *buf, size_t len)
{
	u64 va_limit = mdev_is_v3(m) ? (1ULL << 57) : (1ULL << 49);
	size_t done = 0;

	if (len > 0 && (va >= va_limit || (u64)len > va_limit - va))
		return -EINVAL;
	while (done < len) {
		u64 cur = va + done, pa = 0;
		bool sys = false;
		size_t n = min_t(size_t, len - done, 0x1000u - (size_t)(cur & 0xfffu));
		int rc;

		if (ch && !mdev_chan_gmmu_walk(m, ch, cur, &pa, &sys))
			rc = sys ? mdev_guest_mem_rw(m, pa, true, (u8 *)buf + done, n, false)
				 : mdev_pb_vram_read(m, pa, (u8 *)buf + done, n);
		else
			rc = mdev_ce_rw_va(m, ch, cur, (u8 *)buf + done, n, false);
		if (rc)
			return rc;
		done += n;
	}
	return 0;
}

struct vgpu_ce_staged_pb {
	struct list_head lnode;
	u64 pb_va;
	u32 dw;
	u32 *pb;
	u32 *orig_pb; /* original pushbuffer words for atomic rollback on partial writeback (Astra R3 #10) */
};

void mdev_free_staged_pres(struct list_head *pres)
{
	struct vgpu_ce_staged_pre *spre, *spre_tmp;

	list_for_each_entry_safe(spre, spre_tmp, pres, lnode) {
		list_del(&spre->lnode);
		kfree(spre->old_data);
		kfree(spre->data);
		kfree(spre);
	}
}

void mdev_detach_ce_pre_overlays(struct vgpu_rs_mdev *m, u64 owner_seq)
{
	struct vgpu_ce_staged_pre *spre, *spre_tmp;

	if (!owner_seq)
		return;
	mutex_lock(&m->pt_lock);
	list_for_each_entry_safe(spre, spre_tmp, &m->ce_pre_overlays, lnode) {
		if (spre->owner_seq == owner_seq) {
			u64 g_lo = (spre->h_pa >= m->slice.base) ? (spre->h_pa - m->slice.base) : 0ULL;
			u64 len = spre->len;

			list_del(&spre->lnode);
			kfree(spre->old_data);
			kfree(spre->data);
			kfree(spre);
			mdev_mark_pt_bytes_dirty(m, g_lo, len);
		}
	}
	mutex_unlock(&m->pt_lock);
}

void mdev_detach_ce_pre_overlays_chan(struct vgpu_rs_mdev *m, u32 chan_idx,
					     u64 chan_incarnation)
{
	struct vgpu_ce_staged_pre *spre, *spre_tmp;

	mutex_lock(&m->pt_lock);
	list_for_each_entry_safe(spre, spre_tmp, &m->ce_pre_overlays, lnode) {
		if (spre->chan_idx == chan_idx && spre->chan_incarnation == chan_incarnation) {
			u64 g_lo = (spre->h_pa >= m->slice.base) ? (spre->h_pa - m->slice.base) : 0ULL;
			u64 len = spre->len;

			list_del(&spre->lnode);
			kfree(spre->old_data);
			kfree(spre->data);
			kfree(spre);
			mdev_mark_pt_bytes_dirty(m, g_lo, len);
		}
	}
	mutex_unlock(&m->pt_lock);
}

static void mdev_chan_note_phys_sys_iova(struct vgpu_guest_chan *ch, u64 gpa)
{
	u64 pg_lo = gpa & ~0xfffULL;
	u64 pg_hi = pg_lo + 0x1000ULL;
	u32 k, j;

	if (!ch || pg_hi <= pg_lo || ch->phys_sys_overflow)
		return;
	/* Coalesce contiguous/overlapping pages and bridge adjacent intervals so
	 * large or out-of-order DMA buffers collapse cleanly (Astra R6/R7 #10). */
	for (k = 0; k < ch->phys_sys_cnt; k++) {
		if (pg_lo <= ch->phys_sys_ranges[k].hi && pg_hi >= ch->phys_sys_ranges[k].lo) {
			if (pg_lo < ch->phys_sys_ranges[k].lo)
				ch->phys_sys_ranges[k].lo = pg_lo;
			if (pg_hi > ch->phys_sys_ranges[k].hi)
				ch->phys_sys_ranges[k].hi = pg_hi;
			for (j = 0; j < ch->phys_sys_cnt; j++) {
				if (j == k)
					continue;
				if (ch->phys_sys_ranges[k].lo <= ch->phys_sys_ranges[j].hi &&
				    ch->phys_sys_ranges[k].hi >= ch->phys_sys_ranges[j].lo) {
					if (ch->phys_sys_ranges[j].lo < ch->phys_sys_ranges[k].lo)
						ch->phys_sys_ranges[k].lo = ch->phys_sys_ranges[j].lo;
					if (ch->phys_sys_ranges[j].hi > ch->phys_sys_ranges[k].hi)
						ch->phys_sys_ranges[k].hi = ch->phys_sys_ranges[j].hi;
					ch->phys_sys_ranges[j] = ch->phys_sys_ranges[ch->phys_sys_cnt - 1u];
					ch->phys_sys_cnt--;
					if (k == ch->phys_sys_cnt)
						k = j;
					break;
				}
			}
			return;
		}
	}
	if (ch->phys_sys_cnt < ARRAY_SIZE(ch->phys_sys_ranges)) {
		ch->phys_sys_ranges[ch->phys_sys_cnt].lo = pg_lo;
		ch->phys_sys_ranges[ch->phys_sys_cnt].hi = pg_hi;
		ch->phys_sys_cnt++;
	} else {
		ch->phys_sys_overflow = true;
	}
}

/* Record an in-flight RPC_FN_GSP_RM_ALLOC pinned range atomically under pin_lock
 * so vgpu_vfio_dma_unmap can never release its backing before channel publication
 * (Astra R7 #10). */
void mdev_rpc_note_alloc_sys_range_locked(struct vgpu_rs_mdev *m, u64 gpa, u64 len)
{
	u64 lo = gpa & ~0xfffULL;
	u64 hi;
	u32 k;

	lockdep_assert_held(&m->pin_lock);
	if (!m || !m->rpc_alloc_inflight || !len)
		return;
	if (gpa + len < gpa) {
		m->rpc_alloc_pin_ovf = true;
		m->rpc_alloc_min_gpa = 0ULL;
		m->rpc_alloc_max_gpa = U64_MAX;
		return;
	}
	hi = PAGE_ALIGN(gpa + len);
	if (hi <= lo) {
		m->rpc_alloc_pin_ovf = true;
		m->rpc_alloc_min_gpa = 0ULL;
		m->rpc_alloc_max_gpa = U64_MAX;
		return;
	}
	if (lo < m->rpc_alloc_min_gpa)
		m->rpc_alloc_min_gpa = lo;
	if (hi > m->rpc_alloc_max_gpa)
		m->rpc_alloc_max_gpa = hi;
	if (m->rpc_alloc_pin_ovf)
		return;
	for (k = 0; k < m->rpc_alloc_pin_cnt; k++) {
		if (lo <= m->rpc_alloc_pin_hi[k] && hi >= m->rpc_alloc_pin_lo[k]) {
			if (lo < m->rpc_alloc_pin_lo[k])
				m->rpc_alloc_pin_lo[k] = lo;
			if (hi > m->rpc_alloc_pin_hi[k])
				m->rpc_alloc_pin_hi[k] = hi;
			return;
		}
	}
	if (m->rpc_alloc_pin_cnt < ARRAY_SIZE(m->rpc_alloc_pin_lo)) {
		m->rpc_alloc_pin_lo[m->rpc_alloc_pin_cnt] = lo;
		m->rpc_alloc_pin_hi[m->rpc_alloc_pin_cnt] = hi;
		m->rpc_alloc_pin_cnt++;
	} else {
		m->rpc_alloc_pin_ovf = true;
	}
}

/* Interval overlap helper that properly supports page base 0 (Astra R6 #10). */
bool mdev_interval_overlaps(u64 lo, u64 hi, u64 u_lo, u64 u_hi)
{
	if (hi <= lo || u_hi <= u_lo)
		return false;
	return (lo < u_hi && hi > u_lo);
}

bool mdev_rpc_alloc_overlaps_locked(const struct vgpu_rs_mdev *m, u64 u_lo, u64 u_hi)
{
	u32 k;

	if (!m || !m->rpc_alloc_inflight)
		return false;
	if (m->rpc_alloc_pin_ovf)
		return true;
	for (k = 0; k < m->rpc_alloc_pin_cnt; k++) {
		if (mdev_interval_overlaps(m->rpc_alloc_pin_lo[k],
					   m->rpc_alloc_pin_hi[k], u_lo, u_hi))
			return true;
	}
	return false;
}

bool mdev_page_range_overlaps(u64 base, u64 len, u64 u_lo, u64 u_hi)
{
	u64 p_lo = base & ~0xfffULL;
	u64 p_hi;

	if (!len || base + len < base)
		return false;
	p_hi = PAGE_ALIGN(base + len);
	return mdev_interval_overlaps(p_lo, p_hi, u_lo, u_hi);
}

/* Return true iff `ch` has any tracked physical-SYS DMA pin or multi-page sysmem
 * channel descriptor overlapping `[u_lo .. u_hi)` (which already expands across
 * every coalesced 2 MiB run being released, Astra R6 #10). */
bool mdev_chan_overlaps_unmap(const struct vgpu_guest_chan *ch, u64 u_lo, u64 u_hi)
{
	u32 k;

	if (!ch || !ch->active)
		return false;
	if (ch->phys_sys_overflow || ch->ctrl_sys_overflow)
		return true;
	for (k = 0; k < ch->phys_sys_cnt; k++) {
		if (mdev_interval_overlaps(ch->phys_sys_ranges[k].lo,
					   ch->phys_sys_ranges[k].hi, u_lo, u_hi))
			return true;
	}
	for (k = 0; k < ch->ctrl_sys_cnt; k++) {
		if (mdev_interval_overlaps(ch->ctrl_sys_ranges[k].lo,
					   ch->ctrl_sys_ranges[k].hi, u_lo, u_hi))
			return true;
	}
	if (ch->inst_is_sys && !ch->is_shadowed && !ch->hw_inst_dma &&
	    mdev_page_range_overlaps(ch->inst_base, 0x1000ULL, u_lo, u_hi))
		return true;
	if (ch->userd_is_sys && !ch->is_shadowed) {
		if (mdev_page_range_overlaps(ch->userd_base, 0x1000ULL, u_lo, u_hi))
			return true;
		if (ch->userd_alt && mdev_page_range_overlaps(ch->userd_alt, 0x1000ULL, u_lo, u_hi))
			return true;
	}
	if (ch->errn_is_sys && mdev_page_range_overlaps(ch->errn_base, 0x1000ULL, u_lo, u_hi))
		return true;
	return false;
}

struct vgpu_ce_scan_cb_ctx {
	struct vgpu_rs_mdev *m;
	struct vgpu_guest_chan *ch;
	struct list_head *staged_pres;
};

static int32_t mdev_ce_pin_gpa_cb(void *vctx, uint64_t gpa, uint64_t *out_hdma)
{
	struct vgpu_ce_scan_cb_ctx *c = vctx;
	u64 hdma = 0;

	if (mdev_pin_gpa(c->m, gpa, &hdma))
		return -EIO;
	mdev_chan_note_phys_sys_iova(c->ch, gpa);
	*out_hdma = hdma;
	return 0;
}

static uint32_t mdev_ce_wait_acq_cb(void *vctx, uint64_t sva, uint32_t want)
{
	struct vgpu_ce_scan_cb_ctx *c = vctx;
	u32 cur_sv = 0;
	int aw;

	if (!sva)
		return 0u;
	if (!mdev_ce_rw_va(c->m, c->ch, sva, &cur_sv, 4, false) &&
	    (s32)(cur_sv - want) >= 0)
		return 1u;
	for (aw = 0; aw < 20; aw++) {
		usleep_range(40, 80);
		if (!mdev_ce_rw_va(c->m, c->ch, sva, &cur_sv, 4, false) &&
		    (s32)(cur_sv - want) >= 0)
			return 1u;
	}
	return 0u;
}

static int32_t mdev_ce_walk_va_cb(void *vctx, uint64_t va, uint64_t *out_pa, uint32_t *out_is_sys)
{
	struct vgpu_ce_scan_cb_ctx *c = vctx;
	u64 pa = 0;
	bool is_sys = false;
	int wrc;

	/* Preserve exact walk status (-ENOENT absent vs -EAGAIN/-EIO error, Astra R5 #3). */
	wrc = mdev_chan_gmmu_walk(c->m, c->ch, va, &pa, &is_sys);
	if (wrc != 0)
		return wrc;
	*out_pa = pa;
	*out_is_sys = is_sys ? 1u : 0u;
	return 0;
}

static uint32_t mdev_ce_test_bloom_cb(void *vctx, uint64_t gpa)
{
	struct vgpu_ce_scan_cb_ctx *c = vctx;
	unsigned long bit = (unsigned long)((gpa >> 12) & 0xffffULL);
	u32 flags = 0u;

	if (test_bit(bit, c->m->pt_page_bloom))
		flags |= VGPU_CE_BLOOM_PT;
	if (test_bit(bit, c->m->bar_pt_bloom) || test_bit(bit, c->m->bar1_pt_bloom))
		flags |= VGPU_CE_BLOOM_BAR;
	return flags;
}

static uint32_t mdev_ce_vram_zero_cb(void *vctx, uint64_t h_pa, size_t len)
{
	struct vgpu_ce_scan_cb_ctx *c = vctx;
	u8 *cur_v;
	bool zero;

	if (!len || len > 4096u)
		return 0u;
	cur_v = kmalloc(len, GFP_KERNEL);
	if (!cur_v)
		return 0u;
	vgpu_rs_phys_vram_rw(c->m->parent, h_pa, cur_v, len, false);
	zero = !memchr_inv(cur_v, 0, len);
	kfree(cur_v);
	return zero ? 1u : 0u;
}

static uint pre_cached;
module_param(pre_cached, uint, 0644);
MODULE_PARM_DESC(pre_cached, "Old table contents for the early-apply check: 0=read video memory (default), 1=use our RAM copy when it is known to be current, 2=as 0, checking the copy");
static unsigned long pre_cached_used, pre_cached_read, pre_cached_ok, pre_cached_wrong;
module_param(pre_cached_used, ulong, 0444);
module_param(pre_cached_read, ulong, 0444);
module_param(pre_cached_ok, ulong, 0444);
module_param(pre_cached_wrong, ulong, 0444);

/* Snapshot current VRAM and check strictly monotonic pre-copy safety (Astra R2 #8):
 * rejects ALL 0x8 sparse entries, ALL non-zero unmaps, AND ALL valid-over-different-valid
 * replacements. Returns the allocated old VRAM snapshot in *out_old_buf so commit writes
 * ONLY newly installed valid 8-byte words (skipping 0x0 halves & unchanged words). */
static bool mdev_ce_precopy_buf_valid(struct vgpu_rs_mdev *m, u64 h_pa,
				      const u8 *data, size_t len, u8 **out_old_buf)
{
	u8 *old_buf;
	bool ok, have;
	uint mode;

	*out_old_buf = NULL;
	if ((h_pa & 7ULL) != 0ULL || len < 8u || (len & 7u) != 0u || len > 16384u)
		return false;
	old_buf = kmalloc(len, GFP_KERNEL);
	if (!old_buf)
		return false;
	mode = READ_ONCE(pre_cached);
	have = mode && h_pa >= m->slice.base && h_pa - m->slice.base < m->slice.size &&
	       mdev_pt_read_clean_copy(m, h_pa - m->slice.base, old_buf, len);
	if (have && mode == 2u) {
		u8 *vram = kmalloc(len, GFP_KERNEL);

		if (vram && !vgpu_rs_phys_vram_rw(m->parent, h_pa, vram, len, false)) {
			if (memcmp(vram, old_buf, len)) {
				pre_cached_wrong++;
				pr_warn_ratelimited("vgpu_rs[vm%u]: PRE CACHED copy of table 0x%llx is stale\n",
						    m->vm_id, h_pa - m->slice.base);
			} else {
				pre_cached_ok++;
			}
		}
		kfree(vram);
		have = false;
	}
	if (have) {
		pre_cached_used++;
	} else {
		pre_cached_read++;
		if (vgpu_rs_phys_vram_rw(m->parent, h_pa, old_buf, len, false) != 0) {
			kfree(old_buf);
			return false;
		}
	}
	ok = vgpu_ce_precopy_monotonic_valid_v1(old_buf, data, len) != 0u;
	if (!ok) {
		kfree(old_buf);
		return false;
	}
	*out_old_buf = old_buf;
	return true;
}

static uint32_t mdev_ce_stage_sys_cb(void *vctx, uint64_t g_src_pa, uint64_t h_pa, size_t len)
{
	struct vgpu_ce_scan_cb_ctx *c = vctx;
	struct vgpu_ce_staged_pre *spre = kmalloc(sizeof(*spre), GFP_KERNEL);

	if (!spre)
		return 0u;
	spre->data = kmalloc(len, GFP_KERNEL);
	spre->old_data = NULL;
	if (spre->data &&
	    !vfio_dma_rw(&c->m->vdev, g_src_pa, spre->data, len, false) &&
	    mdev_ce_precopy_buf_valid(c->m, h_pa, spre->data, len, &spre->old_data)) {
		spre->h_pa = h_pa;
		spre->len = len;
		list_add_tail(&spre->lnode, c->staged_pres);
		return 1u;
	}
	kfree(spre->old_data);
	kfree(spre->data);
	kfree(spre);
	return 0u;
}

static uint32_t mdev_ce_stage_va_cb(void *vctx, uint64_t src_va, uint64_t h_pa, size_t len)
{
	struct vgpu_ce_scan_cb_ctx *c = vctx;
	struct vgpu_ce_staged_pre *spre = kmalloc(sizeof(*spre), GFP_KERNEL);

	if (!spre)
		return 0u;
	spre->data = kmalloc(len, GFP_KERNEL);
	spre->old_data = NULL;
	if (spre->data &&
	    !mdev_ce_rw_va(c->m, c->ch, src_va, spre->data, len, false) &&
	    mdev_ce_precopy_buf_valid(c->m, h_pa, spre->data, len, &spre->old_data)) {
		spre->h_pa = h_pa;
		spre->len = len;
		list_add_tail(&spre->lnode, c->staged_pres);
		return 1u;
	}
	kfree(spre->old_data);
	kfree(spre->data);
	kfree(spre);
	return 0u;
}

static uint32_t mdev_ce_stage_fill_cb(void *vctx, uint8_t kind, uint32_t ca, uint32_t cb,
				      uint64_t h_pa, size_t len)
{
	struct vgpu_ce_scan_cb_ctx *c = vctx;
	struct vgpu_ce_staged_pre *spre = kmalloc(sizeof(*spre), GFP_KERNEL);
	size_t off;

	if (!spre)
		return 0u;
	spre->data = kmalloc(len, GFP_KERNEL);
	spre->old_data = NULL;
	if (!spre->data) {
		kfree(spre);
		return 0u;
	}
	if (kind == 1u) {
		for (off = 0; off + 4u <= len; off += 4u)
			put_unaligned_le32(ca, spre->data + off);
	} else {
		for (off = 0; off + 8u <= len; off += 8u) {
			put_unaligned_le32(ca, spre->data + off);
			put_unaligned_le32(cb, spre->data + off + 4u);
		}
	}
	if (!mdev_ce_precopy_buf_valid(c->m, h_pa, spre->data, len, &spre->old_data)) {
		kfree(spre->data);
		kfree(spre);
		return 0u;
	}
	spre->h_pa = h_pa;
	spre->len = len;
	list_add_tail(&spre->lnode, c->staged_pres);
	return 1u;
}

static void mdev_ce_guard_fail_chan(struct vgpu_rs_mdev *m,
				    struct vgpu_guest_chan *ch)
{
	u8 rc_hdr[14];
	__le16 rc_status = cpu_to_le16(0xffffu);

	if (ch->ce_guard_rejected)
		return;
	ch->ce_guard_rejected = true;
	if (ch->errn_base) {
		memset(rc_hdr, 0, sizeof(rc_hdr));
		put_unaligned_le32(0x1fu, rc_hdr + 8);
		if (mdev_guest_mem_rw(m, ch->errn_base, ch->errn_is_sys,
				      rc_hdr, sizeof(rc_hdr), true) == 0) {
			wmb();
			(void)mdev_guest_mem_rw(m, ch->errn_base + 14ULL,
						ch->errn_is_sys, &rc_status,
						sizeof(rc_status), true);
		}
	}
	/* Deactivate (not permanently quarantine) the channel submit state so future
	 * doorbells on this failed channel are blocked while the slot stays reusable
	 * once the guest frees it. */
	(void)vgpu_chan_submit_deactivate(&ch->submit);
	if (m->bar0_model) {
		unsigned long bflags;
		u32 l0 = 0u, l1 = 0u;
		int inj;
		spin_lock_irqsave(&m->bar0_lock, bflags);
		/* Route through the guest's enabled non-stall engine vectors (LEAF[0] on
		 * Ampere, LEAF[0..1] on Blackwell) so MSI-X wakeup reaches the guest ISR. */
		(void)vgpu_guest_bar0_read32(m->bar0_model, 0x00b81200u, 0ULL, &l0);
		(void)vgpu_guest_bar0_read32(m->bar0_model, 0x00b81204u, 0ULL, &l1);
		if (l0 == 0u && l1 == 0u) {
			l0 = 0x000000ffu;
			l1 = 0x1u;
		}
		inj = vgpu_guest_bar0_raise_nonstall(m->bar0_model, l0, l1);
		spin_unlock_irqrestore(&m->bar0_lock, bflags);
		if (inj == 1)
			mdev_inject_irq(m, 0);
	}
}

void mdev_free_staged_pbs(struct list_head *pbs)
{
	struct vgpu_ce_staged_pb *spb, *spb_tmp;
	list_for_each_entry_safe(spb, spb_tmp, pbs, lnode) {
		list_del(&spb->lnode);
		kvfree(spb->orig_pb);
		kvfree(spb->pb);
		kfree(spb);
	}
}

/* Commit staged pushbuffer writebacks atomically; if any pushbuffer write
 * fails (including mid-page-loop partial writeback), roll back BOTH the failing
 * pushbuffer and every earlier pushbuffer from orig_pb. If any restore fails,
 * quarantine the channel and VM so a torn relocated prefix can never be scanned
 * or executed (Astra R3 #10 & R4 #10). */
bool mdev_commit_staged_pbs(struct vgpu_rs_mdev *m, struct vgpu_guest_chan *ch,
				   struct list_head *pbs)
{
	struct vgpu_ce_staged_pb *spb, *rb;
	bool ok = true;

	list_for_each_entry(spb, pbs, lnode) {
		if (mdev_ce_rw_va(m, ch, spb->pb_va, spb->pb, (size_t)spb->dw * 4u, true)) {
			bool restore_ok = true;

			pr_warn_ratelimited("vgpu_rs[vm%u]: CE guard fail: pb writeback va=0x%llx dw=%u\n",
					    m->vm_id, spb->pb_va, spb->dw);
			ok = false;
			/* Restore failing pushbuffer itself (may have written earlier pages)
			 * and every earlier pushbuffer in reverse order. */
			rb = spb;
			list_for_each_entry_from_reverse(rb, pbs, lnode) {
				if (!rb->orig_pb ||
				    mdev_ce_rw_va(m, ch, rb->pb_va, rb->orig_pb,
						  (size_t)rb->dw * 4u, true) != 0)
					restore_ok = false;
			}
			wmb();
			if (!restore_ok) {
				pr_err("vgpu_rs[vm%u]: CE pb writeback rollback FAILED on ho=0x%x — quarantining channel & VM\n",
				       m->vm_id, ch->ho);
				(void)vgpu_chan_submit_quarantine(&ch->submit);
				m->teardown_quarantined = true;
			}
			break;
		}
	}
	if (ok && !list_empty(pbs))
		wmb();
	mdev_free_staged_pbs(pbs);
	return ok;
}

/* Translate and validate physical-addressing Copy Engine methods (and NVC56F
 * TLB_INVALIDATE) inside a channel's new GPFIFO pushbuffers before ringing the
 * real GPU doorbell via Verus-verified Rust (`vgpu_ce_scan_pb_v1`). Fail-closed
 * & atomic: stages all PB writebacks and pre-apply VRAM copies until the ENTIRE
 * GPFIFO batch passes. */
/* Shared sticky CE register loader used by BOTH legacy and shadowed CE
 * submission paths so `addr_domain_flags` and all sticky state are always
 * restored identically across doorbell boundaries (Astra PR #4 Round-4 #2). */
void mdev_ce_load_init_regs(const struct vgpu_guest_chan *ch,
			    struct vgpu_ce_chan_regs *init_regs,
			    bool carry_skip)
{
	memset(init_regs, 0, sizeof(*init_regs));
	init_regs->carry_non_ce_skip = carry_skip ? ch->carry_non_ce_skip : 0u;
	init_regs->subch_mask = ch->ce_subch_mask;
	init_regs->addr_domain_flags = ch->ce_addr_domain_flags;
	init_regs->src_pm = ch->ce_src_pm;
	init_regs->dst_pm = ch->ce_dst_pm;
	init_regs->in_hi = ch->ce_in_hi;
	init_regs->in_lo = ch->ce_in_lo;
	init_regs->out_hi = ch->ce_out_hi;
	init_regs->out_lo = ch->ce_out_lo;
	init_regs->pitch_in = ch->ce_pitch_in;
	init_regs->pitch_out = ch->ce_pitch_out;
	init_regs->line_len = ch->ce_line_len;
	init_regs->line_cnt = ch->ce_line_cnt ? ch->ce_line_cnt : 1u;
	init_regs->remap_ca = ch->ce_remap_ca;
	init_regs->remap_cb = ch->ce_remap_cb;
	init_regs->remap_comp = ch->ce_remap_comp;
	init_regs->ce_sem_hi = ch->ce_sem_hi;
	init_regs->ce_sem_lo = ch->ce_sem_lo;
	init_regs->ce_sem_pay = ch->ce_sem_pay;
	init_regs->host_sem_hi = ch->host_sem_hi;
	init_regs->host_sem_lo = ch->host_sem_lo;
	init_regs->host_sem_pay = ch->host_sem_pay;
	init_regs->host_sem_pay_hi = ch->host_sem_pay_hi;
	init_regs->host_sem_hi2 = ch->host_sem_hi2;
	init_regs->host_sem_lo2 = ch->host_sem_lo2;
	init_regs->host_sem_pay2 = ch->host_sem_pay2;
	init_regs->dst_blk_size = ch->ce_dst_blk_size;
	init_regs->dst_width = ch->ce_dst_width;
	init_regs->dst_height = ch->ce_dst_height;
	init_regs->dst_depth = ch->ce_dst_depth;
	init_regs->dst_layer = ch->ce_dst_layer;
	init_regs->dst_origin = ch->ce_dst_origin;
	init_regs->src_blk_size = ch->ce_src_blk_size;
	init_regs->src_width = ch->ce_src_width;
	init_regs->src_height = ch->ce_src_height;
	init_regs->src_depth = ch->ce_src_depth;
	init_regs->src_layer = ch->ce_src_layer;
	init_regs->src_origin = ch->ce_src_origin;
	init_regs->dst_origin_x = ch->ce_dst_origin_x;
	init_regs->dst_origin_y = ch->ce_dst_origin_y;
	init_regs->src_origin_x = ch->ce_src_origin_x;
	init_regs->src_origin_y = ch->ce_src_origin_y;
}

void mdev_ce_restore_regs(struct vgpu_guest_chan *ch,
			  const struct vgpu_ce_chan_regs *regs)
{
	ch->carry_non_ce_skip = regs->carry_non_ce_skip;
	ch->ce_subch_mask = regs->subch_mask;
	ch->ce_addr_domain_flags = regs->addr_domain_flags;
	ch->ce_src_pm = regs->src_pm;
	ch->ce_dst_pm = regs->dst_pm;
	ch->ce_in_hi = regs->in_hi;
	ch->ce_in_lo = regs->in_lo;
	ch->ce_out_hi = regs->out_hi;
	ch->ce_out_lo = regs->out_lo;
	ch->ce_pitch_in = regs->pitch_in;
	ch->ce_pitch_out = regs->pitch_out;
	ch->ce_line_len = regs->line_len;
	ch->ce_line_cnt = regs->line_cnt;
	ch->ce_remap_ca = regs->remap_ca;
	ch->ce_remap_cb = regs->remap_cb;
	ch->ce_remap_comp = regs->remap_comp;
	ch->ce_sem_hi = regs->ce_sem_hi;
	ch->ce_sem_lo = regs->ce_sem_lo;
	ch->ce_sem_pay = regs->ce_sem_pay;
	ch->host_sem_hi = regs->host_sem_hi;
	ch->host_sem_lo = regs->host_sem_lo;
	ch->host_sem_pay = regs->host_sem_pay;
	ch->host_sem_pay_hi = regs->host_sem_pay_hi;
	ch->host_sem_hi2 = regs->host_sem_hi2;
	ch->host_sem_lo2 = regs->host_sem_lo2;
	ch->host_sem_pay2 = regs->host_sem_pay2;
	ch->ce_dst_blk_size = regs->dst_blk_size;
	ch->ce_dst_width = regs->dst_width;
	ch->ce_dst_height = regs->dst_height;
	ch->ce_dst_depth = regs->dst_depth;
	ch->ce_dst_layer = regs->dst_layer;
	ch->ce_dst_origin = regs->dst_origin;
	ch->ce_src_blk_size = regs->src_blk_size;
	ch->ce_src_width = regs->src_width;
	ch->ce_src_height = regs->src_height;
	ch->ce_src_depth = regs->src_depth;
	ch->ce_src_layer = regs->src_layer;
	ch->ce_src_origin = regs->src_origin;
	ch->ce_dst_origin_x = regs->dst_origin_x;
	ch->ce_dst_origin_y = regs->dst_origin_y;
	ch->ce_src_origin_x = regs->src_origin_x;
	ch->ce_src_origin_y = regs->src_origin_y;
}

static void mdev_ce_trace_segment(struct vgpu_rs_mdev *m, const struct vgpu_guest_chan *ch,
				  u32 ring, u64 va, u32 dw, u32 gpe1,
				  u32 skip_in, u32 skip_out, const u32 *words)
{
	u32 ci = (u32)(ch - m->chans), *cnt = &m->ce_seg_trace_cnt[ci];
	struct vgpu_ce_seg_trace *row, *t;

	if (!m->ce_seg_trace)
		return;
	row = m->ce_seg_trace + (size_t)ci * VGPU_CE_SEG_TRACE;
	if (*cnt) {
		t = &row[(*cnt - 1u) % VGPU_CE_SEG_TRACE];
		/* Padding: the same entry hundreds of times. */
		if (t->batch == m->ce_seg_batch && t->va == va && t->dw == dw && t->gpe1 == gpe1 &&
		    !skip_in && !skip_out && !t->skip_out) {
			t->reps++;
			return;
		}
	}
	t = &row[(*cnt)++ % VGPU_CE_SEG_TRACE];
	*t = (struct vgpu_ce_seg_trace){
		.va = va, .batch = m->ce_seg_batch, .ring = ring, .dw = dw, .gpe1 = gpe1, .reps = 1u,
		.skip_in = skip_in, .skip_out = skip_out, .read = words != NULL,
		.first = words ? words[0] : 0u, .last = words ? words[dw - 1u] : 0u,
	};
}

/* Fill ex with a scanned batch's destinations. */
static void mdev_exact_fill_locked(struct vgpu_rs_mdev *m, const struct vgpu_guest_chan *ch,
				   const struct vgpu_ce_batch_summary *sum, u32 mode,
				   struct vgpu_ce_exact *ex)
{
	u32 i;

	lockdep_assert_held(&m->chan_lock);
	ex->mode = mode;
	ex->want = false;
	ex->hit = false;
	ex->fallback = 0u;
	ex->flags = 0u;
	ex->nr_ranges = 0u;
	ex->nr_ext = 0u;
	ex->nr_listed = 0u;
	ex->ho = ch->ho;
	if (!mode)
		return;
	ex->want = sum->batch_dirty_full || sum->miss_va_cnt > 0u ||
		   sum->dirty_cnt > VGPU_CE_OLD_DIRTY_PAGES;
	if (vgpu_ce_batch_virt_dst_v1(m->ce_batch_state, ex->range_lo, ex->range_hi,
				      VGPU_CE_EXACT_MAX_RANGES, &ex->nr_ranges,
				      &ex->flags) != VGPU_OK)
		ex->flags = VGPU_CE_EXACT_SIZE_UNKNOWN;
	if (ex->flags & VGPU_CE_EXACT_RANGES_LOST)
		ex->fallback = 1u + VGPU_EXACT_FB_RANGES;
	else if (ex->flags & VGPU_CE_EXACT_SIZE_UNKNOWN)
		ex->fallback = 1u + VGPU_EXACT_FB_SIZE;
	else if ((ex->flags & VGPU_CE_EXACT_PAGES_LOST) ||
		 sum->dirty_cnt > ARRAY_SIZE(ex->ext_lo))
		ex->fallback = 1u + VGPU_EXACT_FB_PAGES;
	else if (mdev_is_v3(m))
		ex->fallback = 1u + VGPU_EXACT_FB_V3;
	if (!ex->fallback) {
		for (i = 0; i < sum->dirty_cnt; i++) {
			u64 pg = m->ce_batch_dirty_pages[i];
			u32 lohi = i < ARRAY_SIZE(m->ce_batch_dirty_lohi) ? m->ce_batch_dirty_lohi[i] : 0u;
			u64 lo = pg, hi = pg + PAGE_SIZE;

			/* pt_partial: the written bytes only (a superset from the scan). */
			if (READ_ONCE(pt_partial) && (lohi & 0xffffu) < (lohi >> 16) &&
			    (lohi >> 16) <= PAGE_SIZE) {
				lo = pg + (lohi & 0xffffu);
				hi = pg + (lohi >> 16);
			}
			if (ex->nr_ext > 0u && ex->ext_hi[ex->nr_ext - 1u] == lo) {
				ex->ext_hi[ex->nr_ext - 1u] = hi;
				continue;
			}
			ex->ext_lo[ex->nr_ext] = lo;
			ex->ext_hi[ex->nr_ext++] = hi;
		}
		ex->nr_listed = ex->nr_ext;
	}
}

/* A direct channel's batch that would resync everything: mark only the tables it
 * can write, and keep the set for when the copy is done. False = not usable, the
 * caller resyncs everything. The mirror may still change before the ring (pre-sync)
 * or while the copy runs; hw_gen catches that at completion. */
static bool mdev_exact_direct_locked(struct vgpu_rs_mdev *m, struct vgpu_guest_chan *ch,
				     struct vgpu_ce_batch_summary *sum, u32 mode)
{
	u32 ci = (u32)(ch - m->chans), i;
	struct vgpu_ce_exact *ex;

	lockdep_assert_held(&m->chan_lock);
	if (ch->shadow || (!sum->batch_dirty_full && sum->dirty_cnt <= VGPU_CE_OLD_DIRTY_PAGES &&
			   sum->miss_va_cnt <= VGPU_CE_OLD_MISS_VAS))
		return false;
	atomic64_inc(&exd_want);
	if (!m->ex_direct[ci])
		m->ex_direct[ci] = kvzalloc(sizeof(*ex), GFP_KERNEL);
	ex = m->ex_direct[ci];
	/* The slot still belongs to an earlier batch. */
	if (!ex || ch->ce_dirty_state != 0u || ch->ce_dirty_exact || ch->ce_dirty_full) {
		atomic64_inc(&exd_fb[VGPU_EXACT_FB_BUSY]);
		goto full;
	}
	mdev_exact_fill_locked(m, ch, sum, mode, ex);
	ex->want = true;
	ex->seq = 0ULL;
	mdev_exact_resolve(m, ch, ex);
	mdev_exact_note_batch(m, ex);
	if (ex->fallback) {
		atomic64_inc(&exd_fb[ex->fallback - 1u]);
		goto full;
	}
	atomic64_inc(&exd_ok);
	sum->batch_touched_pt = 1u;
	sum->batch_unapplied_pt = 1u;
	for (i = 0; i < sum->miss_va_cnt; i++)
		mdev_mark_va_path_dirty(m, ch, m->ce_batch_miss_vas[i]);
	ch->ce_dirty_exact = true;
	mdev_mark_pt_exact(m, ex);
	return true;
full:
	/* The longer lists only exist for tracking; without it they mean "full". */
	if (!sum->batch_dirty_full) {
		sum->batch_dirty_full = 1u;
		sum->dirty_full_why |= VGPU_CE_DIRTY_FULL_LIST;
	}
	return false;
}

static void mdev_ce_log_trace(struct vgpu_rs_mdev *m, const struct vgpu_guest_chan *ch)
{
	u32 ci = (u32)(ch - m->chans), cnt = m->ce_seg_trace_cnt[ci], i;

	if (!m->ce_seg_trace)
		return;
	/* Batch numbers count all channels; a batch read twice shows up twice. */
	for (i = cnt - min(cnt, VGPU_CE_SEG_TRACE); i != cnt; i++) {
		const struct vgpu_ce_seg_trace *t =
			&m->ce_seg_trace[(size_t)ci * VGPU_CE_SEG_TRACE + i % VGPU_CE_SEG_TRACE];

		pr_warn("vgpu_rs: REFUSED history batch=%u ring=%u x%u va=0x%llx dw=%u gpe1=0x%x skip %u->%u %s first=0x%x last=0x%x\n",
			t->batch, t->ring, t->reps, t->va, t->dw, t->gpe1, t->skip_in, t->skip_out,
			t->read ? "read" : "skipped", t->first, t->last);
	}
}

/* A refused segment kills the channel, so keep enough to tell an encoding we do not
 * know from contents the guest had not finished writing (`changed`). */
static void mdev_ce_log_refused_segment(struct vgpu_rs_mdev *m, struct vgpu_guest_chan *ch,
					const char *path, u32 idx, u32 gpe0, u32 gpe1,
					bool synced, u64 pb_va, u32 dw, const u32 *seen)
{
	static DEFINE_RATELIMIT_STATE(rs, 10 * HZ, 4);
	u32 n = min(dw, 512u), *again;
	int changed = -1;

	if (!__ratelimit(&rs))
		return;
	again = kvmalloc_array(dw, sizeof(u32), GFP_KERNEL);
	usleep_range(2000, 3000);
	if (again && !mdev_ce_rw_va(m, ch, pb_va, again, (size_t)dw * 4u, false))
		changed = memcmp(again, seen, (size_t)dw * 4u) != 0;
	pr_warn("vgpu_rs[vm%u]: REFUSED SEGMENT %s tok=0x%x seg=%u gpe=[0x%x,0x%x] barrier=%d va=0x%llx dw=%u changed=%d\n",
		m->vm_id, path, ch->work_token, idx, gpe0, gpe1, synced, pb_va, dw, changed);
	{
		/* Where the guest's GPU fetch stands: if GP_GET is already past the
		 * refused entry, the buffer was scanned after the guest reused it. */
		u64 uaddr = ch->userd_active ? ch->userd_active : ch->userd_base;
		u32 gget = 0xffffffffu, gput = 0xffffffffu;

		if (uaddr) {
			(void)mdev_guest_mem_rw(m, uaddr + 0x88u, ch->userd_is_sys, &gget, 4, false);
			(void)mdev_guest_mem_rw(m, uaddr + 0x8cu, ch->userd_is_sys, &gput, 4, false);
		}
		pr_warn("vgpu_rs[vm%u]: REFUSED position cid=%u GP_GET=%u GP_PUT=%u last_put=%u entries=%u\n",
			m->vm_id, ch->cid, gget, gput, ch->last_gp_put, ch->gp_entries);
	}
	print_hex_dump(KERN_WARNING, "vgpu_rs: REFUSED seen  ", DUMP_PREFIX_OFFSET, 32, 4, seen, (size_t)n * 4u, false);
	{
		u32 q;

		pr_warn("vgpu_rs[vm%u]: CARRYDBG origin gpe1=0x%x level=%u, next %u segments:\n",
			m->vm_id, ch->co_gpe1, (ch->co_gpe1 >> 9) & 1u, ch->co_next_n);
		for (q = 0; q < ch->co_next_n && q < 8u; q++)
			pr_warn("vgpu_rs[vm%u]: CARRYDBG  next[%u] gpe1=0x%x level=%u dw=%u skip_in=%u\n",
				m->vm_id, q, ch->co_next_gpe1[q], (ch->co_next_gpe1[q] >> 9) & 1u,
				ch->co_next_dw[q], ch->co_next_first[q]);
	}
	pr_warn("vgpu_rs[vm%u]: CARRYDBG origin batch=%u ring=%u va=0x%llx dw=%u carry=%u last16: %08x %08x %08x %08x %08x %08x %08x %08x %08x %08x %08x %08x %08x %08x %08x %08x\n",
		m->vm_id, ch->co_batch, ch->co_ring, ch->co_va, ch->co_dw, ch->co_skip,
		ch->co_words[0], ch->co_words[1], ch->co_words[2], ch->co_words[3],
		ch->co_words[4], ch->co_words[5], ch->co_words[6], ch->co_words[7],
		ch->co_words[8], ch->co_words[9], ch->co_words[10], ch->co_words[11],
		ch->co_words[12], ch->co_words[13], ch->co_words[14], ch->co_words[15]);
	if (changed == 1)
		print_hex_dump(KERN_WARNING, "vgpu_rs: REFUSED later ", DUMP_PREFIX_OFFSET, 32, 4, again, (size_t)n * 4u, false);
	kvfree(again);
	mdev_ce_log_trace(m, ch);
}

static bool ran_resync = true;
module_param(ran_resync, bool, 0644);
MODULE_PARM_DESC(ran_resync, "Resync instead of refusing when the GPU already ran past a segment that fails to parse (direct channels)");
static unsigned long ran_resync_count;
module_param(ran_resync_count, ulong, 0444);
static bool gr_parse_resync = true;
module_param(gr_parse_resync, bool, 0644);
MODULE_PARM_DESC(gr_parse_resync, "Direct graphics channels: on a pushbuffer parse failure, resync to the guest GP_PUT instead of killing the channel (the GPU runs published work anyway)");
static unsigned long gr_parse_resync_count;

/* direct_lazy: stop scanning the command segments of direct graphics channels.
 *
 * On a direct channel the GPU reads the guest's own GP_PUT, so the scan cannot hold
 * anything back (see ALREADY RUN / FIX A below and RE-GUARD-SHADOW-GR.md): hardware
 * denies physical-mode copies and privileged methods there, and everything else is
 * confined by the page-table mirror. What the scan still does for such a channel is
 * notice a copy whose destination is one of the guest's own page tables, so the
 * mirror gets re-read. Page tables are not expected to be mapped in a channel's
 * address space at all (Windows writes them through BAR2 or the shadowed
 * physical-mode copy channel); check mode measures whether that holds.
 *
 *   0  off (default): scan as before.
 *   2  check: scan as before, change nothing, and count per batch what a skipped
 *      scan would have lost (direct_lazy_stats). pt_real = a destination holds a
 *      page table a directory still links; pt_stale = only pages that were tables
 *      once (the module keeps those nodes until the VM closes).
 *   1  on: eligible channels are not scanned; the doorbell only moves our cursor to
 *      the guest's GP_PUT. A copy into a mirrored page table on such a channel is
 *      then NOT noticed (the guest's own mirror goes stale; other VMs are not
 *      affected). Use only after check mode showed pt_real=0 pt_unknown=0 phys=0
 *      patched=0 bar=0 for the workload.
 *
 * Set it before the guest's programs start. Going from 1 back to 0 or 2 leaves the
 * scanner without the copy state (SET_OBJECT, addresses) of channels it skipped. */
unsigned int vgpu_direct_lazy;
module_param_named(direct_lazy, vgpu_direct_lazy, uint, 0644);
#define direct_lazy vgpu_direct_lazy /* after the parameter: its name must stay direct_lazy */
MODULE_PARM_DESC(direct_lazy, "Direct graphics channels: 0=scan command segments (default), 1=do not scan, 2=scan and count what not scanning would lose (direct_lazy_stats)");
enum { DL_SKIPPED, DL_CHECKED, DL_INELIGIBLE, DL_PT, DL_PT_NONE, DL_PT_STALE, DL_PT_REAL, DL_PT_UNKNOWN,
       DL_PHYS, DL_PATCHED, DL_BAR, DL_BAR_NONE, DL_BAR_HIT, DL_BAR_UNKNOWN, DL_PRECOPIED, DL_SEM_RETRY,
       DL_PARSE_FAIL, DL_N };
static const char *const dl_name[DL_N] = { "skipped", "checked", "ineligible", "pt", "pt_none",
	"pt_stale", "pt_real", "pt_unknown", "phys", "patched", "bar", "bar_none", "bar_hit", "bar_unknown",
	"precopied", "sem_retry", "parse_fail" };
static const char *const dlx_name[DLX_N] = { "unk_ovf", "unk_depth", "unk_sys", "unk_read", "unk_cap",
	"check_reads", "relink", "relink_diff", "self_ok", "self_miss", "self_miss_ov",
	"ptmap_wr", "ptmap_runs", "ptmap_ever", "ptmap_live_unk", "ptmap_hits", "ptmap_chans", "ptmap_elig",
	"relink_wr", "relink_wr_diff" };
static atomic64_t dl_cnt[DL_N], dl_logged;

static int dl_get(char *buf, const struct kernel_param *kp)
{
	int k, n = 0;

	for (k = 0; k < DL_N; k++)
		n += sysfs_emit_at(buf, n, "%s=%lld ", dl_name[k], (long long)atomic64_read(&dl_cnt[k]));
	for (k = 0; k < DLX_N; k++)
		n += sysfs_emit_at(buf, n, "%s=%lld%c", dlx_name[k],
				   (long long)atomic64_read(&vgpu_dlx[k]), k + 1 < DLX_N ? ' ' : '\n');
	return n;
}

static int dl_set(const char *val, const struct kernel_param *kp)
{
	int k;

	for (k = 0; k < DL_N; k++)
		atomic64_set(&dl_cnt[k], 0);
	for (k = 0; k < DLX_N; k++)
		atomic64_set(&vgpu_dlx[k], 0);
	atomic64_set(&dl_logged, 0);
	return 0;
}
static const struct kernel_param_ops dl_ops = { .get = dl_get, .set = dl_set };
module_param_cb(direct_lazy_stats, &dl_ops, NULL, 0644);

/* The channels on which a parse failure already cannot stop anything
 * (gr_parse_resync), with no copy of theirs still being tracked. */
bool mdev_direct_lazy_eligible(const struct vgpu_guest_chan *ch)
{
	return (ch->has_gr_obj || !ch->is_ce_chan) && !ch->is_phys_ce &&
	       !ch->is_shadowed && !ch->shadow &&
	       ch->ce_dirty_state == 0u && !ch->ce_dirty_full && !ch->ce_dirty_exact &&
	       !ch->ce_cut_valid && !ch->ce_cut_more;
}

/* Check mode: this eligible batch was scanned and accepted; record what the scan
 * found that mode 1 would not have acted on. exact_ok: m->ex_direct[] holds this
 * batch's resolved destination extents. Caller holds chan_lock. */
static void mdev_direct_lazy_note(struct vgpu_rs_mdev *m, const struct vgpu_guest_chan *ch,
				  const struct vgpu_ce_batch_summary *sum, bool exact_ok,
				  bool patched)
{
	const struct vgpu_ce_exact *ex = m->ex_direct[ch - m->chans];
	bool pt = sum->batch_touched_pt || sum->batch_unapplied_pt || sum->batch_dirty_full ||
		  sum->dirty_cnt > 0u || sum->miss_va_cnt > 0u;
	int kind = 0;

	if ((atomic64_inc_return(&dl_cnt[DL_CHECKED]) & 4095) == 1 ||
	    (READ_ONCE(m->dl_ptmap_force) && time_after(jiffies, m->dl_ptmap_last + HZ / 4))) {
		m->dl_ptmap_last = jiffies;
		WRITE_ONCE(m->dl_ptmap_force, false);
		mdev_dl_ptmap_report(m);
	}
	if (patched)
		atomic64_inc(&dl_cnt[DL_PATCHED]);
	if (sum->batch_did_phys)
		atomic64_inc(&dl_cnt[DL_PHYS]);
	if (sum->batch_dirty_bar) {
		/* the scan's BAR filter is one bit per 64 Ki pages: test the real pages */
		int b = (exact_ok && ex && !ex->fallback)
			? mdev_bar_pt_extents_hit(m, ex->ext_lo, ex->ext_hi, ex->nr_ext) : 2;

		atomic64_inc(&dl_cnt[DL_BAR]);
		atomic64_inc(&dl_cnt[DL_BAR_NONE + b]);
		if (b != 0 && atomic64_inc_return(&dl_logged) <= 40)
			pr_info("vgpu_rs[vm%u]: DIRECT LAZY check bar=%d tok=0x%x exact_ok=%d fb=%u ext=%u ext0=0x%llx+0x%llx\n",
				m->vm_id, b, ch->work_token, exact_ok, ex ? ex->fallback : 0u,
				ex ? ex->nr_ext : 0u,
				(exact_ok && ex && ex->nr_ext) ? ex->ext_lo[0] : 0ULL,
				(exact_ok && ex && ex->nr_ext) ? ex->ext_hi[0] - ex->ext_lo[0] : 0ULL);
	}
	if (sum->batch_pre_copied)
		atomic64_inc(&dl_cnt[DL_PRECOPIED]);
	if (!pt)
		return;
	atomic64_inc(&dl_cnt[DL_PT]);
	if (exact_ok && ex && !ex->fallback) {
		/* every destination extent is known: is a mirrored table inside? */
		kind = mdev_pt_extents_hit_table(m, ex->ext_lo, ex->ext_hi, ex->nr_ext);
		atomic64_inc(&dl_cnt[DL_PT_NONE + kind]);
	} else if (!exact_ok && !sum->batch_dirty_full && sum->miss_va_cnt == 0u &&
		   sum->dirty_cnt <= VGPU_CE_OLD_DIRTY_PAGES) {
		/* a short list of pages the scan's (inexact) filter flagged */
		u64 lo[VGPU_CE_OLD_DIRTY_PAGES], hi[VGPU_CE_OLD_DIRTY_PAGES];
		u32 i;

		for (i = 0; i < sum->dirty_cnt; i++) {
			lo[i] = m->ce_batch_dirty_pages[i] & ~0xfffULL;
			hi[i] = lo[i] + 0x1000ULL;
		}
		kind = mdev_pt_extents_hit_table(m, lo, hi, sum->dirty_cnt);
		atomic64_inc(&dl_cnt[DL_PT_NONE + kind]);
	} else {
		kind = 3;
		atomic64_inc(&dl_cnt[DL_PT_UNKNOWN]);
	}
	/* 1 = only unlinked tables, 2 = a linked table, 3 = not resolved */
	if (kind != 0 && atomic64_inc_return(&dl_logged) <= 40)
		pr_info("vgpu_rs[vm%u]: DIRECT LAZY check kind=%d tok=0x%x gr=%d ce=%d: full=%u why=0x%x dirty=%u miss_va=%u exact_ok=%d fb=%u hit=%d ext=%u ext0=0x%llx+0x%llx bar=%u phys=%u\n",
			m->vm_id, kind, ch->work_token, ch->has_gr_obj, ch->is_ce_chan,
			sum->batch_dirty_full, sum->dirty_full_why, sum->dirty_cnt, sum->miss_va_cnt,
			exact_ok, ex ? ex->fallback : 0u, ex ? ex->hit : 0, ex ? ex->nr_ext : 0u,
			(exact_ok && ex && ex->nr_ext) ? ex->ext_lo[0] : 0ULL,
			(exact_ok && ex && ex->nr_ext) ? ex->ext_hi[0] - ex->ext_lo[0] : 0ULL,
			sum->batch_dirty_bar, sum->batch_did_phys);
}

/* resync_nowait: after a resync (ALREADY RUN / GR PARSE RESYNC) the next pass
 * starts at a new position with a fresh parse state; the 200-400 us sleep meant
 * for "the data is not written yet" has nothing to wait for. Read by mdev_bar.c. */
bool vgpu_resync_nowait;
module_param_named(resync_nowait, vgpu_resync_nowait, bool, 0644);
MODULE_PARM_DESC(resync_nowait, "Do not sleep before the next scan pass after a resync on a direct channel (default off)");
module_param(gr_parse_resync_count, ulong, 0444);

/* Experimental, off by default: commit the work before a SYNC_WAIT first when a
 * segment behind it fails. On 2026-12-21 it fired once, the GPU did not fetch the
 * committed prefix within 200 ms, and the run hung afterwards. */
static bool ce_sync_cut;
module_param(ce_sync_cut, bool, 0644);
MODULE_PARM_DESC(ce_sync_cut, "Commit the work before a SYNC_WAIT first when a segment behind it fails (experimental, default off)");

/* pad_fast (2026-12-22): Windows fills each submission with hundreds of identical
 * entries that point at one NOP word. Parsing it changes no state (core
 * decode_pb_header: op 0, tert 0, count 0), so parse it once and skip the repeats. */
static uint pad_fast;
module_param(pad_fast, uint, 0644);
MODULE_PARM_DESC(pad_fast, "Skip repeated NOP filler entries of a direct channel: 0=off (default), 1=on, 2=parse them and compare the parser state");
static bool scan_skip;
module_param(scan_skip, bool, 0644);
MODULE_PARM_DESC(scan_skip, "Direct channels: pass over runs of non-copy methods that cannot have an effect (default 0)");
static uint gpe_run = 32;
module_param(gpe_run, uint, 0644);
MODULE_PARM_DESC(gpe_run, "Most ring entries of a direct channel to read at once, 1-512 (default 32)");
static unsigned long seg_total, seg_pad, seg_pad_diff, seg_rep_other, seg_rep_word;
module_param(seg_total, ulong, 0444);
module_param(seg_pad, ulong, 0444);
module_param(seg_pad_diff, ulong, 0444);
module_param(seg_rep_other, ulong, 0444);	/* repeated one-word entries that are not NOP */
module_param(seg_rep_word, ulong, 0444);	/* the last such word */
static unsigned long gpf_pb_dw, gpf_pb_read_ns, gpf_scan_ns, gpf_ring_ns;
module_param(gpf_pb_dw, ulong, 0444);
module_param(gpf_pb_read_ns, ulong, 0444);
module_param(gpf_scan_ns, ulong, 0444);
module_param(gpf_ring_ns, ulong, 0444);
static unsigned long gpf_calls, gpf_init_ns, gpf_loop_ns, gpf_tail_ns;
module_param(gpf_calls, ulong, 0444);
module_param(gpf_init_ns, ulong, 0444);
module_param(gpf_loop_ns, ulong, 0444);
module_param(gpf_tail_ns, ulong, 0444);

static bool mdev_pb_word_is_nop(u32 w)
{
	return (w >> 29) == 0u && ((w >> 16) & 0x1fffu) == 0u;
}

/* pb_prof (debug, off by default): where command segments of direct channels live,
 * what reading them costs, and whether a VRAM segment still holds what it held
 * when last read. Runs under chan_lock of one VM; counters are only indicative. */
static bool pb_prof;
module_param(pb_prof, bool, 0644);
enum { PBP_SYS, PBP_VRAM, PBP_UNKNOWN, PBP_N };
static u64 pbp_ns[PBP_N], pbp_dw[PBP_N], pbp_seg[PBP_N];
static u64 pbp_same_dw, pbp_same_seg, pbp_diff_dw, pbp_diff_seg, pbp_new_dw, pbp_new_seg;
static u64 pbp_size_seg[4], pbp_size_dw[4], pbp_size_ns[4];
static struct { u64 va; u32 dw; u32 crc; } pbp_tab[8192];

static void mdev_pb_prof_note(struct vgpu_rs_mdev *m, struct vgpu_guest_chan *ch,
			      u64 va, const u32 *pb, u32 dw, u64 ns)
{
	u64 pa = 0;
	bool sys = false;
	u32 k = PBP_UNKNOWN, crc, h, b;

	if (!mdev_chan_gmmu_walk(m, ch, va, &pa, &sys))
		k = sys ? PBP_SYS : PBP_VRAM;
	pbp_ns[k] += ns;
	pbp_dw[k] += dw;
	pbp_seg[k]++;
	if (k != PBP_VRAM)
		return;
	b = dw <= 1u ? 0u : dw <= 64u ? 1u : dw <= 1024u ? 2u : 3u;
	pbp_size_seg[b]++;
	pbp_size_dw[b] += dw;
	pbp_size_ns[b] += ns;
	crc = crc32_le(~0u, (const u8 *)pb, (size_t)dw * 4u);
	h = hash_64(va, 13);
	if (pbp_tab[h].va != va || pbp_tab[h].dw != dw) {
		pbp_new_seg++;
		pbp_new_dw += dw;
	} else if (pbp_tab[h].crc == crc) {
		pbp_same_seg++;
		pbp_same_dw += dw;
	} else {
		pbp_diff_seg++;
		pbp_diff_dw += dw;
	}
	pbp_tab[h].va = va;
	pbp_tab[h].dw = dw;
	pbp_tab[h].crc = crc;
}

static int pbp_get(char *buf, const struct kernel_param *kp)
{
	static const char *const nm[PBP_N] = { "sys", "vram", "unknown" };
	static const char *const sz[4] = { "1", "2-64", "65-1024", "over1024" };
	int n = 0, i;

	for (i = 0; i < PBP_N; i++)
		n += scnprintf(buf + n, PAGE_SIZE - n, "%s segs=%llu dw=%llu us=%llu\n", nm[i],
			       pbp_seg[i], pbp_dw[i], pbp_ns[i] / 1000ULL);
	for (i = 0; i < 4; i++)
		n += scnprintf(buf + n, PAGE_SIZE - n, "vram_dw_%s segs=%llu dw=%llu us=%llu\n", sz[i],
			       pbp_size_seg[i], pbp_size_dw[i], pbp_size_ns[i] / 1000ULL);
	n += scnprintf(buf + n, PAGE_SIZE - n,
		       "vram_same segs=%llu dw=%llu\nvram_changed segs=%llu dw=%llu\nvram_new segs=%llu dw=%llu\n",
		       pbp_same_seg, pbp_same_dw, pbp_diff_seg, pbp_diff_dw, pbp_new_seg, pbp_new_dw);
	return n;
}
static const struct kernel_param_ops pbp_ops = { .get = pbp_get };
module_param_cb(pb_prof_stats, &pbp_ops, NULL, 0444);

bool mdev_translate_ce_gpfifo(struct vgpu_rs_mdev *m, struct vgpu_guest_chan *ch,
				     bool *out_touched_pt, bool *out_did_phys,
				     bool *out_pre_copied, bool *out_unapplied_pt,
				     struct vgpu_ce_retry_sem *retry_sem,
				     struct list_head *out_staged_pbs,
				     struct list_head *out_staged_pres,
				     u32 rescans, bool *out_stale)
{
	/* The GPU itself writes some segments (Windows uploads command blocks into
	 * VRAM inline) and SYNC_WAIT keeps the host from fetching them too early. We
	 * can read them before that: old contents then look like garbage. */
	bool behind_wait = false;
	u32 fail_idx = ~0u;	/* ring index of the segment that failed to parse */
	u32 gp_put = 0, entries, cur, steps = 0, inst_cnt;
	struct vgpu_ce_chan_regs init_regs;
	struct vgpu_ce_batch_summary sum;
	struct vgpu_ce_scan_cb_ctx cb_ctx;
	struct vgpu_ce_scan_ops scan_ops;
	LIST_HEAD(staged_pbs);
	LIST_HEAD(staged_pres);
	struct vgpu_ce_staged_pb *spb;
	bool ok_all = true;
	bool gpu_behind = false;
	u32 exact;	/* pt_exact mode for this batch */
	u32 lazy = 0u;	/* direct_lazy mode for this batch */
	bool lazy_ok = false, exact_ok = false, patched = false;
	u64 t_in = ktime_get_ns(), t_loop, t_tail, t_part;

	if (out_touched_pt)
		*out_touched_pt = false;
	if (out_did_phys)
		*out_did_phys = false;
	if (out_pre_copied)
		*out_pre_copied = false;
	if (out_unapplied_pt)
		*out_unapplied_pt = false;
	*out_stale = false;
	if (!ch || !ch->active || !ch->gp_offset)
		return true;
	ch->ce_resynced = false;
	if (!m->ce_batch_state || !mdev_slice_lease_valid(m))
		return false;
	lazy = READ_ONCE(direct_lazy);
	lazy_ok = lazy != 0u && mdev_direct_lazy_eligible(ch);
	if (lazy != 0u && !lazy_ok)
		atomic64_inc(&dl_cnt[DL_INELIGIBLE]);

	{
		u64 uaddr = ch->userd_active ? ch->userd_active : ch->userd_base;
		if (mdev_guest_mem_rw(m, uaddr + 0x8cu, ch->userd_is_sys, &gp_put, 4, false)) {
			pr_warn_ratelimited("vgpu_rs[vm%u]: CE guard fail: userd read uaddr=0x%llx\n", m->vm_id, uaddr);
			return false;
		}
		if (ch->is_phys_ce && gp_put == ch->last_gp_put &&
		    ch->userd_alt && !ch->userd_active) {
			u32 alt_put = 0;
			if (!mdev_guest_mem_rw(m, ch->userd_alt + 0x8cu, ch->userd_is_sys, &alt_put, 4, false) &&
			    alt_put != ch->last_gp_put) {
				gp_put = alt_put;
				ch->userd_active = ch->userd_alt;
			}
		}
	}
	entries = ch->gp_entries ? ch->gp_entries : 1024u;
	if (gp_put >= entries) {
		pr_warn_ratelimited("vgpu_rs[vm%u]: CE guard fail: gp_put=%u >= entries=%u\n", m->vm_id, gp_put, entries);
		return false;
	}
	if (lazy == 1u && lazy_ok) {
		/* Not scanned. Nothing is patched, staged or tracked; the caller rings
		 * as for any clean batch. Drop the parse state a later scan could not
		 * continue from (the same reset a resync does). */
		ch->last_gp_put = gp_put;
		ch->carry_non_ce_skip = 0u;
		atomic64_inc(&dl_cnt[DL_SKIPPED]);
		return true;
	}
	if (ch->ce_cut_valid) {
		/* End this batch at the SYNC_WAIT entry found last time, if it still
		 * lies inside the published range. */
		u32 to_cut = (ch->ce_cut_put + entries - ch->last_gp_put) % entries;
		u32 to_put = (gp_put + entries - ch->last_gp_put) % entries;

		ch->ce_cut_valid = false;
		if (ch->ce_cut_put < entries && to_cut != 0u && to_cut < to_put) {
			gp_put = ch->ce_cut_put;
			ch->ce_cut_more = true;
		}
	}

	mdev_ce_load_init_regs(ch, &init_regs, true);

	inst_cnt = mdev_snapshot_inst_bases(m, m->ce_inst_snap, ARRAY_SIZE(m->ce_inst_snap));
	if (vgpu_ce_batch_init_v1(m->ce_batch_state, &init_regs,
				  ch->is_ce_chan ? 1u : 0u,
				  (m->fence_q && vgpu_fence_queue_has_pending(m->fence_q)) ? 1u : 0u,
				  m->slice.base, m->slice.size,
				  m->ce_inst_snap, inst_cnt) != VGPU_OK)
		return false;
	if (m->parent && m->parent->chip_detected &&
	    vgpu_ce_batch_set_profile_v1(m->ce_batch_state, m->parent->chip.profile_id) != VGPU_OK)
		return false;

	if (!ch->shadow && READ_ONCE(scan_skip))
		(void)vgpu_ce_batch_set_skip_inert_v1(m->ce_batch_state, 1u);

	cb_ctx.m = m;
	cb_ctx.ch = ch;
	cb_ctx.staged_pres = &staged_pres;
	scan_ops.ctx = &cb_ctx;
	scan_ops.pin_gpa = mdev_ce_pin_gpa_cb;
	scan_ops.wait_acquire_sem = mdev_ce_wait_acq_cb;
	scan_ops.walk_chan_va = mdev_ce_walk_va_cb;
	scan_ops.test_bloom = mdev_ce_test_bloom_cb;
	scan_ops.is_host_vram_zero = mdev_ce_vram_zero_cb;
	scan_ops.stage_precopy_sys = mdev_ce_stage_sys_cb;
	scan_ops.stage_precopy_va = mdev_ce_stage_va_cb;
	scan_ops.stage_precopy_fill = mdev_ce_stage_fill_cb;

	cur = ch->last_gp_put;
	t_loop = ktime_get_ns();
	{
		u64 batch_pb_ext_base = ch->gp_pb_ext_base;
		/* Windows pads each submission with hundreds of one-dword segments that
		 * all point at the same word. Fetch ring entries in runs, and read a
		 * repeated one-dword segment from (uncached, ~2 us) VRAM only once. */
		u32 (*gpe_buf)[2] = m->ce_gpe_buf;
		u32 run_max = clamp_t(u32, READ_ONCE(gpe_run), 1u, (u32)ARRAY_SIZE(m->ce_gpe_buf));
		u32 gpe_first = 0u, gpe_cnt = 0u;
		u64 rep_va = 0ULL;
		u32 rep_val = 0u;
		bool rep_valid = false;
		u32 pad_gpe[2] = { 0, 0 };	/* the last entry, if it was a parsed NOP */
		bool pad_ok = false;
		u32 pad_mode = READ_ONCE(pad_fast);
		u32 pads = 0u, segs = 0u;
		bool barrier = false;
		u32 skip_in = 0u;
		bool cut_seen = false;
		u32 cut_at = 0u;

		m->ce_seg_batch++;

	while (cur != gp_put && steps < entries && ok_all) {
		u32 gpe[2] = { 0, 0 };
		u64 pb_va;
		u32 dw;

		if (cur < gpe_first || cur - gpe_first >= gpe_cnt) {
			u64 gva = ch->gp_offset + (u64)cur * 8ULL;
			u32 run = (cur < gp_put ? gp_put : entries) - cur;

			/* Only published entries, and never across a page. */
			run = min3(run, run_max,
				   (u32)((0x1000u - (gva & 0xfffu)) / 8u));
			gpe_first = cur;
			gpe_cnt = 0u;
			t_part = ktime_get_ns();
			if (run > 1u &&
			    !mdev_ce_rw_va(m, ch, gva, gpe_buf, (size_t)run * 8u, false))
				gpe_cnt = run;
			gpf_ring_ns += ktime_get_ns() - t_part;
		}
		if (cur - gpe_first < gpe_cnt) {
			gpe[0] = gpe_buf[cur - gpe_first][0];
			gpe[1] = gpe_buf[cur - gpe_first][1];
		} else if (mdev_ce_rw_va(m, ch, ch->gp_offset + (u64)cur * 8ULL, gpe, 8, false)) {
			pr_warn_ratelimited("vgpu_rs[vm%u]: CE guard fail: gpe read va=0x%llx cur=%u\n",
					    m->vm_id, ch->gp_offset + (u64)cur * 8ULL, cur);
			ok_all = false;
			break;
		}
		segs++;
		if (pad_ok && gpe[0] == pad_gpe[0] && gpe[1] == pad_gpe[1]) {
			pads++;
			if (pad_mode == 1u) {
				cur = (cur + 1u) % entries;
				steps++;
				continue;
			}
		} else {
			pad_ok = false;
		}
		/* SYNC_WAIT, on a segment or on an empty entry before it (Windows does
		 * both): the segment may not be written yet until the work before it is
		 * done. Let the ACQUIREs seen so far pass before reading on. */
		if (gpe[1] & (1u << 31)) {
			barrier = behind_wait = true;
			/* The latest SYNC_WAIT so far: when a segment fails, the work
			 * that writes it lies before the barrier nearest to it. */
			cut_seen = true;
			cut_at = cur;
		}
		if (vgpu_ce_batch_carry_skip_v1(m->ce_batch_state) > 0u && (gpe[0] & 3u) != 0u) {
			pr_warn_ratelimited("vgpu_rs[vm%u]: CE guard fail: conditional GPE with carry_skip\n", m->vm_id);
			ok_all = false;
			break;
		}
		dw = (gpe[1] >> 10) & 0x1fffffu;
		if (dw == 0u && mdev_is_v3(m) &&
		    (gpe[1] & 0x7fffffffu) == 0x04u &&
		    (gpe[0] & ~0x01ffff00u) == 0u) {
			/* Hopper/Blackwell NVC86F/NVC96F SET_PB_SEGMENT_EXTENDED_BASE:
			 * GP_ENTRY0[24:8] carries 57-bit pushbuffer VA bits [56:40]. */
			batch_pb_ext_base = ((u64)((gpe[0] >> 8) & 0x1ffffu)) << 40;
			cur = (cur + 1u) % entries;
			steps++;
			continue;
		}
		pb_va = (mdev_is_v3(m) ? batch_pb_ext_base : 0ULL) |
			((u64)(gpe[1] & 0xffu) << 32) | (u64)(gpe[0] & ~3u);
		/* GP_ENTRY1 LENGTH is 21 bits; the scan buffers below are heap-sized to
		 * `dw`, so accept any hardware-representable segment. CUDA/llama.cpp
		 * compute channels legitimately submit >64Ki-dword segments (seen:
		 * 76830 dw), which the old 65536 cap rejected, hanging the guest. */
		if (dw > 0x1fffffu) {
			pr_warn_ratelimited("vgpu_rs[vm%u]: CE guard fail: dw=%u gpe=[0x%x,0x%x]\n",
					    m->vm_id, dw, gpe[0], gpe[1]);
			ok_all = false;
			break;
		}
		skip_in = vgpu_ce_batch_carry_skip_v1(m->ce_batch_state);
		if (dw == 0u)
			mdev_ce_trace_segment(m, ch, cur, pb_va, 0u, gpe[1], skip_in, skip_in, NULL);
		if (ch->co_skip && ch->co_next_n < 8u && cur != ch->co_ring &&
		    ch->co_batch != 0u) {
			ch->co_next_gpe1[ch->co_next_n] = gpe[1];
			ch->co_next_dw[ch->co_next_n] = dw;
			ch->co_next_first[ch->co_next_n] = skip_in;
			ch->co_next_n++;
		}
		if (dw > 0u && vgpu_ce_batch_try_skip_dw_v1(m->ce_batch_state, dw)) {
			mdev_ce_trace_segment(m, ch, cur, pb_va, dw, gpe[1], skip_in,
					      vgpu_ce_batch_carry_skip_v1(m->ce_batch_state), NULL);
		} else if (dw > 0u) {
			u32 stack_pb[64];
			u32 *pb;
			bool pb_heap = false;
			uint32_t dirty_u32 = 0u;
			int32_t s_rc;

			if (dw <= ARRAY_SIZE(stack_pb)) {
				pb = stack_pb;
			} else {
				pb = kvmalloc_array(dw, sizeof(u32), GFP_KERNEL);
				if (!pb) {
					ok_all = false;
					break;
				}
				pb_heap = true;
			}
			if (barrier) {
				vgpu_ce_batch_settle_v1(m->ce_batch_state, &scan_ops);
				rep_valid = false;
			}
			t_part = ktime_get_ns();
			if (dw == 1u && rep_valid && pb_va == rep_va) {
				pb[0] = rep_val;
			} else if (mdev_ce_read_pb(m, ch, pb_va, pb, (size_t)dw * 4u)) {
				pr_warn_ratelimited("vgpu_rs[vm%u]: CE guard fail: pb read va=0x%llx dw=%u\n",
						    m->vm_id, pb_va, dw);
				if (pb_heap)
					kvfree(pb);
				ok_all = false;
				break;
			}
			{
				/* Reuse per-mdev scratch under chan_lock so clean pushbuffers avoid
				 * per-PB original-copy heap allocations on the doorbell hot path. */
				if (m->ce_orig_scratch_dw < dw) {
					size_t new_dw = max_t(size_t, dw, 256u);
					u32 *nb = kvmalloc_array(new_dw, sizeof(u32), GFP_KERNEL);
					if (!nb) {
						if (pb_heap)
							kvfree(pb);
						ok_all = false;
						break;
					}
					kvfree(m->ce_orig_scratch);
					m->ce_orig_scratch = nb;
					m->ce_orig_scratch_dw = new_dw;
				}
				memcpy(m->ce_orig_scratch, pb, (size_t)dw * 4u);
				/* Remember the guest's word before the scan may patch it; any
				 * other segment in between drops it. */
				rep_valid = (dw == 1u);
				rep_va = pb_va;
				rep_val = pb[0];
				t_part = ktime_get_ns() - t_part;
				gpf_pb_read_ns += t_part;
				gpf_pb_dw += dw;
				if (READ_ONCE(pb_prof))
					mdev_pb_prof_note(m, ch, pb_va, m->ce_orig_scratch, dw, t_part);
				t_part = ktime_get_ns();
				if (pad_ok && pad_mode == 2u) {
					size_t ssz = vgpu_ce_batch_size_v1();
					void *was = kvmalloc(ssz, GFP_KERNEL);

					if (was)
						memcpy(was, m->ce_batch_state, ssz);
					s_rc = vgpu_ce_scan_pb_v1(m->ce_batch_state, &scan_ops, pb, dw, &dirty_u32);
					if (was && (s_rc != VGPU_OK || dirty_u32 || !mdev_pb_word_is_nop(rep_val) ||
						    memcmp(was, m->ce_batch_state, ssz) != 0)) {
						seg_pad_diff++;
						pr_warn_ratelimited("vgpu_rs[vm%u]: PAD DIFF tok=0x%x entry %u word=0x%x rc=%d\n",
								    m->vm_id, ch->work_token, cur, rep_val, s_rc);
					}
					kvfree(was);
				} else {
					s_rc = vgpu_ce_scan_pb_v1(m->ce_batch_state, &scan_ops, pb, dw, &dirty_u32);
				}
				gpf_scan_ns += ktime_get_ns() - t_part;
				if (dw == 1u && s_rc == VGPU_OK && !dirty_u32 && skip_in == 0u &&
				    vgpu_ce_batch_carry_skip_v1(m->ce_batch_state) == 0u &&
				    !(gpe[1] & (1u << 31))) {
					if (mdev_pb_word_is_nop(rep_val)) {
						pad_ok = pad_mode != 0u;
						pad_gpe[0] = gpe[0];
						pad_gpe[1] = gpe[1];
					} else if (pad_gpe[0] == gpe[0] && pad_gpe[1] == gpe[1]) {
						seg_rep_other++;
						seg_rep_word = rep_val;
					} else {
						pad_gpe[0] = gpe[0];
						pad_gpe[1] = gpe[1];
					}
				}
				mdev_ce_trace_segment(m, ch, cur, pb_va, dw, gpe[1], skip_in,
						      vgpu_ce_batch_carry_skip_v1(m->ce_batch_state),
						      m->ce_orig_scratch);
				{
					/* CARRYDBG: this segment started a run that spills past its end */
					u32 so = vgpu_ce_batch_carry_skip_v1(m->ce_batch_state);

					if (s_rc == VGPU_OK && so > 0u && skip_in < dw) {
						u32 nw = min(dw, 16u), w;

						ch->co_va = pb_va;
						ch->co_gpe1 = gpe[1];
						ch->co_next_n = 0u;
						ch->co_batch = m->ce_seg_batch;
						ch->co_ring = cur;
						ch->co_dw = dw;
						ch->co_skip = so;
						memset(ch->co_words, 0, sizeof(ch->co_words));
						for (w = 0; w < nw; w++)
							ch->co_words[w] = m->ce_orig_scratch[dw - nw + w];
					}
				}
				if (s_rc != VGPU_OK) {
					fail_idx = cur;
					if (!behind_wait || rescans == VGPU_CE_RESCANS_REFUSED ||
					    rescans + 1u >= VGPU_CE_RESCANS_BEHIND_GPU)
						mdev_ce_log_refused_segment(m, ch, "direct", steps, gpe[0], gpe[1],
								    barrier, pb_va, dw, m->ce_orig_scratch);
					if (pb_heap)
						kvfree(pb);
					ok_all = false;
					break;
				}
				if (dirty_u32) {
					u32 *orig_copy = kvmalloc_array(dw, sizeof(u32), GFP_KERNEL);
					if (!orig_copy) {
						if (pb_heap)
							kvfree(pb);
						ok_all = false;
						break;
					}
					memcpy(orig_copy, m->ce_orig_scratch, (size_t)dw * 4u);
					spb = kmalloc(sizeof(*spb), GFP_KERNEL);
					if (!spb) {
						kvfree(orig_copy);
						if (pb_heap)
							kvfree(pb);
						ok_all = false;
						break;
					}
					spb->pb_va = pb_va;
					spb->dw = dw;
					spb->orig_pb = orig_copy;
					if (pb_heap) {
						spb->pb = pb;
						pb_heap = false;
					} else {
						spb->pb = kvmalloc_array(dw, sizeof(u32), GFP_KERNEL);
						if (!spb->pb) {
							kvfree(orig_copy);
							kfree(spb);
							ok_all = false;
							break;
						}
						memcpy(spb->pb, pb, (size_t)dw * 4u);
					}
					list_add_tail(&spb->lnode, &staged_pbs);
				}
			}
			if (pb_heap)
				kvfree(pb);
			barrier = false;
		}
		cur = (cur + 1u) % entries;
		steps++;
	}
	seg_total += segs;
	seg_pad += pads;
	t_tail = ktime_get_ns();

	exact = READ_ONCE(pt_exact_direct) ? READ_ONCE(pt_exact) : 0u;
	memset(&sum, 0, sizeof(sum));
	vgpu_ce_batch_settle_tail_v1(m->ce_batch_state, &scan_ops);
	(void)vgpu_ce_batch_finish_v1(m->ce_batch_state, &sum,
				      m->ce_batch_dirty_pages,
				      exact ? ARRAY_SIZE(m->ce_batch_dirty_pages) : VGPU_CE_OLD_DIRTY_PAGES,
				      m->ce_batch_miss_vas,
				      exact ? ARRAY_SIZE(m->ce_batch_miss_vas) : VGPU_CE_OLD_MISS_VAS);
	(void)vgpu_ce_batch_dirty_lohi_v1(m->ce_batch_state, m->ce_batch_dirty_lohi,
					  ARRAY_SIZE(m->ce_batch_dirty_lohi));
	gpf_calls++;
	gpf_init_ns += t_loop - t_in;
	gpf_loop_ns += t_tail - t_loop;
	gpf_tail_ns += ktime_get_ns() - t_tail;
	/* ALREADY RUN (2026-12-22). On a direct channel the GPU reads the guest's own
	 * GP_PUT, so it can fetch and run entries before we scan them. The OpenGL
	 * driver then reuses those buffers (one 1-word slot for hundreds of entries;
	 * nvoglv64 0x180bfb793 hands the app's vertex buffer to the GPU as its own
	 * GPFIFO entry after a LOAD_INLINE_DATA header). Scanning them afterwards
	 * reads leftovers, loses header/data alignment and refuses work that has
	 * already run correctly; refusing then only kills the channel. If the GPU's
	 * own position (RAMFC GP_GET, else USERD GP_GET) is past the failing entry,
	 * resync at that position with a fresh parse state instead. */
	if (!ok_all && sum.fail_reason != 0u && fail_idx < entries && !ch->is_shadowed &&
	    READ_ONCE(ran_resync)) {
		u64 uaddr = ch->userd_active ? ch->userd_active : ch->userd_base;
		u32 ug = ~0u, rf = ~0u, gp_guest = ~0u, best = ~0u, d_fail, d_put;

		if (uaddr) {
			(void)mdev_guest_mem_rw(m, uaddr + 0x88u, ch->userd_is_sys, &ug, 4, false);
			(void)mdev_guest_mem_rw(m, uaddr + 0x8cu, ch->userd_is_sys, &gp_guest, 4, false);
		}
		if (ch->inst_base)
			(void)mdev_guest_mem_rw(m, ch->inst_base + 0x14u, ch->inst_is_sys, &rf, 4, false);
		d_fail = (fail_idx + entries - ch->last_gp_put) % entries;
		d_put = gp_guest < entries ? (gp_guest + entries - ch->last_gp_put) % entries : 0u;
		/* the furthest valid GPU position within [last_gp_put, guest GP_PUT] */
		if (ug < entries && (ug + entries - ch->last_gp_put) % entries <= d_put)
			best = ug;
		if (rf < entries && (rf + entries - ch->last_gp_put) % entries <= d_put &&
		    (best == ~0u ||
		     (rf + entries - ch->last_gp_put) % entries > (best + entries - ch->last_gp_put) % entries))
			best = rf;
		if (best != ~0u && (best + entries - ch->last_gp_put) % entries > d_fail) {
			pr_warn_ratelimited("vgpu_rs[vm%u]: ALREADY RUN tok=0x%x entry %u failed to parse but the GPU is at %u (USERD %u, RAMFC %u, guest put %u): resync there, carry %u->0\n",
					    m->vm_id, ch->work_token, fail_idx, best, ug, rf, gp_guest,
					    ch->carry_non_ce_skip);
			WRITE_ONCE(ran_resync_count, ran_resync_count + 1u);
			mdev_free_staged_pbs(&staged_pbs);
			mdev_free_staged_pres(&staged_pres);
			ch->last_gp_put = best;
			ch->carry_non_ce_skip = 0u;
			ch->ce_cut_valid = false;
			ch->ce_resynced = true;
			if (lazy_ok)
				atomic64_inc(&dl_cnt[DL_PARSE_FAIL]);
			*out_stale = true;
			return true;
		}
		/* FIX A (2026-12-22): on a direct graphics channel every doorbell ring
		 * lets the GPU run up to the guest's own GP_PUT (it reads USERD), so a
		 * refusal cannot hold any published work back; it only kills the
		 * channel (stutter). Log, drop the parse state and move on to the
		 * guest's GP_PUT instead. Graphics channels count even with a CE
		 * object bound (is_ce_chan); hardware still denies physical-mode CE
		 * and privileged methods there (rpc_med.rs enforce_chan_alloc_flags).
		 * Pure CE, physical-CE and shadowed channels keep refusing. */
		if (READ_ONCE(gr_parse_resync) && (ch->has_gr_obj || !ch->is_ce_chan) &&
		    !ch->is_phys_ce && gp_guest < entries &&
		    gp_guest != ch->last_gp_put) {
			pr_warn_ratelimited("vgpu_rs[vm%u]: GR PARSE RESYNC tok=0x%x entry %u failed (reason=%u w0=0x%llx): direct graphics channel, GPU at USERD %u RAMFC %u; resync to guest put %u, carry %u->0\n",
					    m->vm_id, ch->work_token, fail_idx, sum.fail_reason,
					    sum.fail_word0, ug, rf, gp_guest, ch->carry_non_ce_skip);
			WRITE_ONCE(gr_parse_resync_count, gr_parse_resync_count + 1u);
			mdev_free_staged_pbs(&staged_pbs);
			mdev_free_staged_pres(&staged_pres);
			ch->last_gp_put = gp_guest;
			ch->carry_non_ce_skip = 0u;
			ch->ce_cut_valid = false;
			ch->ce_resynced = true;
			if (lazy_ok)
				atomic64_inc(&dl_cnt[DL_PARSE_FAIL]);
			*out_stale = true;
			return true;
		}
	}
	/* Behind a SYNC_WAIT (the nearest one before it) that is not the batch's first entry, the failing segment
	 * may be written by work earlier in this very batch, which the GPU cannot run
	 * while we hold the batch back. Commit the work before the barrier first:
	 * the next pass ends the batch there and the doorbell comes back for the rest
	 * once the GPU has fetched it (mdev_handle_legacy_doorbell). */
	if (!ok_all && sum.fail_reason != 0u && behind_wait && cut_seen &&
	    READ_ONCE(ce_sync_cut) && cut_at != ch->last_gp_put) {
		mdev_free_staged_pbs(&staged_pbs);
		mdev_free_staged_pres(&staged_pres);
		ch->ce_cut_put = cut_at;
		ch->ce_cut_valid = true;
		pr_info_ratelimited("vgpu_rs[vm%u]: REFUSED tok=0x%x behind SYNC_WAIT at %u: committing %u..%u first\n",
				    m->vm_id, ch->work_token, cut_at, ch->last_gp_put, cut_at);
		*out_stale = true;
		return true;
	}
	/* A segment read through page tables that a copy earlier in this batch will
	 * rewrite (not applied early: its ACQUIRE was not yet signalled) can show
	 * the old memory, e.g. vertex data, and fail to parse. Read it again too. */
	/* Behind a SYNC_WAIT the GPU itself waits until the committed work before it
	 * is done; under load that can take far longer than the rescan budget. Keep
	 * reading while the GPU has not yet fetched up to our committed end. */
	/* 2026-12-21: a fixed 1.5 s budget gave up while the GPU was still 1,159
	 * entries behind and moving. Keep going while GP_GET has moved in the last
	 * 500 ms, up to 10 s in all. */
	if (!ok_all && sum.fail_reason != 0u && behind_wait &&
	    rescans >= VGPU_CE_RESCANS_REFUSED) {
		u64 uaddr = ch->userd_active ? ch->userd_active : ch->userd_base;
		u64 now = ktime_get_ns();
		u32 gget = 0u;

		if (rescans == VGPU_CE_RESCANS_REFUSED) {
			ch->stale_t0_ns = now;
			ch->stale_prog_ns = now;
			ch->stale_last_get = ~0u;
		}
		if (uaddr && !mdev_guest_mem_rw(m, uaddr + 0x88u, ch->userd_is_sys, &gget, 4, false) &&
		    gget != ch->last_gp_put) {
			if (gget != ch->stale_last_get) {
				ch->stale_last_get = gget;
				ch->stale_prog_ns = now;
			}
			gpu_behind = now - ch->stale_prog_ns < 500ULL * NSEC_PER_MSEC &&
				     now - ch->stale_t0_ns < 10ULL * NSEC_PER_SEC;
		}
	}
	if (!ok_all && sum.fail_reason != 0u &&
	    (rescans < VGPU_CE_RESCANS_REFUSED || gpu_behind) &&
	    (behind_wait || sum.batch_unsat_acq || sum.batch_unapplied_pt ||
	     sum.miss_va_cnt > 0u)) {
		/* Nothing is committed yet: read the batch again a little later. */
		if (!behind_wait && rescans == 0u)
			pr_info_ratelimited("vgpu_rs[vm%u]: REFUSED tok=0x%x may be stale (unsat_acq=%u unapplied_pt=%u miss_va=%u): reading again\n",
					    m->vm_id, ch->work_token, sum.batch_unsat_acq,
					    (u32)sum.batch_unapplied_pt, (u32)sum.miss_va_cnt);
		mdev_free_staged_pbs(&staged_pbs);
		mdev_free_staged_pres(&staged_pres);
		*out_stale = true;
		return true;
	}
	if (ok_all && rescans > 0u)
		pr_info_ratelimited("vgpu_rs[vm%u]: STALE SEGMENT tok=0x%x: clean after %u re-reads\n",
				    m->vm_id, ch->work_token, rescans);
	if (!ok_all && sum.fail_reason != 0u) {
		pr_warn_ratelimited("vgpu_rs[vm%u]: CE Rust guard fail reason=%u w0=0x%llx w1=0x%llx unsat_acq=%u unapplied_pt=%u miss_va=%u unsat_sva=0x%llx rescans=%u behind=%d\n",
				    m->vm_id, sum.fail_reason, sum.fail_word0, sum.fail_word1,
				    sum.batch_unsat_acq, (u32)sum.batch_unapplied_pt, (u32)sum.miss_va_cnt,
				    sum.unsat_sva, rescans, behind_wait);
		mdev_ce_guard_fail_chan(m, ch);
	}

	/* If an unsatisfied leading ACQUIRE blocked PT pre-copy OR guards a currently-unmapped
	 * DST_VIRT (cross-channel paging fence), abort cleanly without committing so the caller
	 * can wait for the semaphore with chan_lock unlocked (deadlock-free), mirror the newly
	 * landed PTE path, and re-translate once satisfied. */
	if (ok_all && retry_sem && sum.batch_unsat_acq &&
	    (sum.batch_unapplied_pt || sum.miss_va_cnt > 0u) && sum.unsat_sva) {
		u64 rpa = 0;
		bool rsys = false;
		if (!mdev_chan_gmmu_walk(m, ch, sum.unsat_sva, &rpa, &rsys)) {
			u32 mi;
			retry_sem->needed = true;
			retry_sem->is_va_miss = (sum.miss_va_cnt > 0u);
			retry_sem->pa = rpa;
			retry_sem->is_sys = rsys;
			retry_sem->val = sum.unsat_want;
			retry_sem->miss_va_cnt = min_t(u32, sum.miss_va_cnt, ARRAY_SIZE(retry_sem->miss_vas));
			for (mi = 0; mi < retry_sem->miss_va_cnt; mi++)
				retry_sem->miss_vas[mi] = m->ce_batch_miss_vas[mi];
			if (lazy_ok)
				atomic64_inc(&dl_cnt[DL_SEM_RETRY]);
			mdev_free_staged_pbs(&staged_pbs);
			mdev_free_staged_pres(&staged_pres);
			return true;
		}
	}

	/* Never write pre-copied PTEs into guest VRAM over PRAMIN (eliminates
	 * host-vs-BAR1/GPU write races, Astra R4 #8): hand staged_pres to the
	 * doorbell pre-sync path as host-exclusive RAM overlays applied during
	 * Verus VAS mirroring, AND keep batch_unapplied_pt=1 so post-CE sync
	 * reconciles with real hardware-CE-written guest VRAM. */
	if (!ok_all) {
		mdev_free_staged_pbs(&staged_pbs);
		mdev_free_staged_pres(&staged_pres);
		return false;
	}
	if (!list_empty(&staged_pres)) {
		if (out_staged_pres) {
			list_splice_tail_init(&staged_pres, out_staged_pres);
			sum.batch_pre_copied = 1u;
			sum.batch_unapplied_pt = 1u;
		} else {
			mdev_free_staged_pres(&staged_pres);
			sum.batch_pre_copied = 0u;
			sum.batch_unapplied_pt = 1u;
		}
	}
	patched = !list_empty(&staged_pbs);
	if (out_staged_pbs) {
		list_splice_tail_init(&staged_pbs, out_staged_pbs);
	} else if (!mdev_commit_staged_pbs(m, ch, &staged_pbs)) {
		return false;
	}

	/* Commit persistent channel CE register state + dirty page tracking. */
	ch->ce_subch_mask = sum.regs.subch_mask;
	ch->ce_addr_domain_flags = sum.regs.addr_domain_flags;
	ch->ce_src_pm = sum.regs.src_pm;
	ch->ce_dst_pm = sum.regs.dst_pm;
	ch->ce_in_hi = sum.regs.in_hi;
	ch->ce_in_lo = sum.regs.in_lo;
	ch->ce_out_hi = sum.regs.out_hi;
	ch->ce_out_lo = sum.regs.out_lo;
	ch->ce_pitch_in = sum.regs.pitch_in;
	ch->ce_pitch_out = sum.regs.pitch_out;
	ch->ce_line_len = sum.regs.line_len;
	ch->ce_line_cnt = sum.regs.line_cnt;
	ch->ce_remap_ca = sum.regs.remap_ca;
	ch->ce_remap_cb = sum.regs.remap_cb;
	ch->ce_remap_comp = sum.regs.remap_comp;
	ch->ce_sem_hi = sum.regs.ce_sem_hi;
	ch->ce_sem_lo = sum.regs.ce_sem_lo;
	ch->ce_sem_pay = sum.regs.ce_sem_pay;
	ch->host_sem_hi = sum.regs.host_sem_hi;
	ch->host_sem_lo = sum.regs.host_sem_lo;
	ch->host_sem_pay = sum.regs.host_sem_pay;
	ch->host_sem_pay_hi = sum.regs.host_sem_pay_hi;
	ch->host_sem_hi2 = sum.regs.host_sem_hi2;
	ch->host_sem_lo2 = sum.regs.host_sem_lo2;
	ch->host_sem_pay2 = sum.regs.host_sem_pay2;
	ch->ce_dst_blk_size = sum.regs.dst_blk_size;
	ch->ce_dst_width = sum.regs.dst_width;
	ch->ce_dst_height = sum.regs.dst_height;
	ch->ce_dst_depth = sum.regs.dst_depth;
	ch->ce_dst_layer = sum.regs.dst_layer;
	ch->ce_dst_origin = sum.regs.dst_origin;
	ch->ce_src_blk_size = sum.regs.src_blk_size;
	ch->ce_src_width = sum.regs.src_width;
	ch->ce_src_height = sum.regs.src_height;
	ch->ce_src_depth = sum.regs.src_depth;
	ch->ce_src_layer = sum.regs.src_layer;
	ch->ce_src_origin = sum.regs.src_origin;
	ch->ce_dst_origin_x = sum.regs.dst_origin_x;
	ch->ce_dst_origin_y = sum.regs.dst_origin_y;
	ch->ce_src_origin_x = sum.regs.src_origin_x;
	ch->ce_src_origin_y = sum.regs.src_origin_y;
	if (sum.regs.carry_non_ce_skip != 0u || ch->carry_non_ce_skip != 0u)
		pr_warn_ratelimited("vgpu_rs[vm%u]: CARRYDBG commit tok=0x%x put %u->%u (orig_put %u, cut=%d) carry %u->%u origin ring=%u dw=%u carry=%u\n",
				    m->vm_id, ch->work_token, ch->last_gp_put, cur, gp_put, ch->ce_cut_more,
				    ch->carry_non_ce_skip, sum.regs.carry_non_ce_skip,
				    ch->co_ring, ch->co_dw, ch->co_skip);
	ch->last_gp_put = cur;
	ch->gp_pb_ext_base = batch_pb_ext_base;
	ch->carry_non_ce_skip = sum.regs.carry_non_ce_skip;
	}

	exact_ok = exact && mdev_exact_direct_locked(m, ch, &sum, exact);
	if (lazy_ok)
		mdev_direct_lazy_note(m, ch, &sum, exact_ok, patched);
	if (exact_ok) {
		/* tracked: the pages are marked now and again once the copy is done */
	} else if (sum.batch_dirty_full) {
		if (READ_ONCE(pt_exact) && (sum.dirty_full_why & VGPU_CE_DIRTY_FULL_VIRT))
			mdev_exact_count_fallback(VGPU_EXACT_FB_LEGACY);
		mdev_mark_pt_full_resync(m, mdev_ce_batch_full_why(&sum));
		ch->ce_dirty_full = true;
		ch->ce_dirty_why |= mdev_ce_batch_full_why(&sum);
	} else {
		u32 di;
		for (di = 0; di < sum.dirty_cnt; di++) {
			u64 pg = mdev_pg_with_range(m->ce_batch_dirty_pages[di],
						    m->ce_batch_dirty_lohi[di]);

			mdev_mark_pt_page_dirty(m, pg);
			mdev_chan_note_ce_dirty_page(ch, pg);
		}
		for (di = 0; di < sum.miss_va_cnt; di++)
			mdev_mark_va_path_dirty(m, ch, m->ce_batch_miss_vas[di]);
	}
	if (sum.batch_dirty_bar) {
		ch->ce_dirty_bar = true;
		atomic_inc(&m->bar_tlb_gen);
	}
	if (sum.batch_touched_pt || sum.batch_did_phys) {
		ch->ce_sem_valid = sum.batch_sem_valid != 0u;
		ch->ce_sem_va = sum.batch_sem_va;
		ch->ce_sem_val = sum.batch_sem_val;
	}
	if (out_touched_pt)
		*out_touched_pt = sum.batch_touched_pt != 0u;
	if (out_did_phys)
		*out_did_phys = sum.batch_did_phys != 0u;
	if (out_pre_copied)
		*out_pre_copied = sum.batch_pre_copied != 0u;
	if (out_unapplied_pt)
		*out_unapplied_pt = sum.batch_unapplied_pt != 0u;
	return true;
}

/* -------------------------------------------------------------------------
 * PR #4: Host-Owned Immutable Physical-CE Shadow Submission Path
 *   - One-copy from guest PB -> host RO shadow_pb
 *   - One publication point (`mdev_shadow_commit_and_ring_locked`) shared by
 *     immediate and deferred pre-sync paths
 *   - Trusted retirement exclusively via host-owned completion_page
 * ------------------------------------------------------------------------- */

static bool mdev_chan_has_pending_fence_locked(struct vgpu_rs_mdev *m, u32 chan_idx)
{
	u32 fi, cap;

	if (!m || !m->fence_q || !vgpu_fence_queue_has_pending(m->fence_q))
		return false;
	cap = vgpu_fence_queue_capacity();
	for (fi = 0; fi < cap; fi++) {
		struct vgpu_pending_fence pf;
		if (vgpu_fence_queue_get(m->fence_q, fi, &pf) == 1 &&
		    pf.chan_idx == chan_idx)
			return true;
	}
	return false;
}

static void mdev_maybe_clear_idle_shadow_phys_sys_locked(struct vgpu_rs_mdev *m,
							 struct vgpu_guest_chan *ch)
{
	struct vgpu_ce_shadow_stats st;
	u32 ci;

	lockdep_assert_held(&m->chan_lock);
	if (!ch || !ch->active || !ch->shadow || !ch->shadow->ring)
		return;
	if (ch->phys_sys_cnt == 0u && !ch->phys_sys_overflow)
		return;
	if (ch->pending_submit_seq != 0ULL || ch->ce_dirty_state != 0u)
		return;
	ci = (u32)(ch - m->chans);
	if (ci >= ARRAY_SIZE(m->chans) || mdev_chan_has_pending_fence_locked(m, ci))
		return;
	if (vgpu_ce_shadow_stats_v1(ch->shadow->ring, &st) == VGPU_OK &&
	    st.lease_count == 0u) {
		ch->phys_sys_cnt = 0u;
		ch->phys_sys_overflow = false;
	}
}

static u32 mdev_reap_shadow_chan_locked(struct vgpu_rs_mdev *m,
					struct vgpu_guest_chan *ch)
{
	struct vgpu_ce_shadow_retire ret;
	u64 uaddr;

	lockdep_assert_held(&m->chan_lock);
	if (!ch || !ch->active || !ch->shadow)
		return 0u;
	memset(&ret, 0, sizeof(ret));
	if (vgpu_ce_shadow_reap(ch->shadow, m->generation, ch->submit.incarnation, &ret) != VGPU_OK)
		return 0u;
	if (ret.retired_count > 0u) {
		vgpu_fault_note_toctou_completed(m->vm_id, vgpu_ce_shadow_read_completed_seq(ch->shadow));
		uaddr = ch->userd_active ? ch->userd_active : ch->userd_base;
		if (uaddr)
			(void)mdev_guest_mem_rw(m, uaddr + 0x88u, ch->userd_is_sys,
						&ret.new_guest_gp_get, 4, true);
	}
	mdev_maybe_clear_idle_shadow_phys_sys_locked(m, ch);
	return ret.retired_count;
}

void mdev_drain_idle_shadow_phys_sys(struct vgpu_rs_mdev *m)
{
	u32 ci;

	lockdep_assert_held(&m->chan_lock);
	if (!m)
		return;
	for (ci = 0; ci < ARRAY_SIZE(m->chans); ci++) {
		struct vgpu_guest_chan *ch = &m->chans[ci];
		struct vgpu_ce_shadow_stats st;
		u32 tries;

		if (!ch->active || !ch->shadow || !ch->shadow->ring)
			continue;
		if (ch->phys_sys_cnt == 0u && !ch->phys_sys_overflow)
			continue;
		(void)mdev_reap_shadow_chan_locked(m, ch);
		if (ch->phys_sys_cnt == 0u && !ch->phys_sys_overflow)
			continue;
		for (tries = 0; tries < 1000u; tries++) {
			(void)mdev_reap_shadow_chan_locked(m, ch);
			if (ch->phys_sys_cnt == 0u && !ch->phys_sys_overflow)
				break;
			if (vgpu_ce_shadow_stats_v1(ch->shadow->ring, &st) != VGPU_OK ||
			    st.lease_count == 0u)
				break;
			if (tries < 200u)
				udelay(2);
			else
				usleep_range(50, 100);
		}
		mdev_maybe_clear_idle_shadow_phys_sys_locked(m, ch);
	}
}

void mdev_reap_all_shadows(struct vgpu_rs_mdev *m)
{
	u32 ci;

	if (!m || atomic_read(&m->shadow_chan_cnt) == 0)
		return;
	if (!mutex_trylock(&m->chan_lock))
		return;
	for (ci = 0; ci < ARRAY_SIZE(m->chans); ci++) {
		if (m->chans[ci].active && m->chans[ci].shadow)
			(void)mdev_reap_shadow_chan_locked(m, &m->chans[ci]);
	}
	mutex_unlock(&m->chan_lock);
}

/* Collect a scanned batch's destinations into sc->ex_next. If the old code would
 * resync everything for this batch, also make the batch a tracked owner, so that
 * its tables are marked again once the copy has really finished. */
static void mdev_exact_stage_locked(struct vgpu_rs_mdev *m, struct vgpu_guest_chan *ch,
				    struct vgpu_ce_batch_summary *sum, u32 mode)
{
	u32 i;

	mdev_exact_fill_locked(m, ch, sum, mode, &ch->shadow->ex_next);
	if (!ch->shadow->ex_next.want)
		return;
	sum->batch_touched_pt = 1u;
	sum->batch_unapplied_pt = 1u;
	/* The full resync also refreshed the tables that map a missed address. */
	for (i = 0; i < sum->miss_va_cnt; i++)
		mdev_mark_va_path_dirty(m, ch, m->ce_batch_miss_vas[i]);
}

static void mdev_shadow_apply_regs_locked(struct vgpu_rs_mdev *m,
					  struct vgpu_guest_chan *ch,
					  const struct vgpu_ce_batch_summary *sum,
					  u32 guest_gp_put,
					  u64 next_pb_ext_base,
					  const u64 *owned_dirty_pages,
					  u32 owned_dirty_cnt,
					  bool owned_dirty_full,
					  u32 owned_dirty_why)
{
	const struct vgpu_ce_exact *ex = &ch->shadow->ex_next;

	ch->ce_subch_mask = sum->regs.subch_mask;
	ch->ce_addr_domain_flags = sum->regs.addr_domain_flags;
	ch->ce_src_pm = sum->regs.src_pm;
	ch->ce_dst_pm = sum->regs.dst_pm;
	ch->ce_in_hi = sum->regs.in_hi;
	ch->ce_in_lo = sum->regs.in_lo;
	ch->ce_out_hi = sum->regs.out_hi;
	ch->ce_out_lo = sum->regs.out_lo;
	ch->ce_pitch_in = sum->regs.pitch_in;
	ch->ce_pitch_out = sum->regs.pitch_out;
	ch->ce_line_len = sum->regs.line_len;
	ch->ce_line_cnt = sum->regs.line_cnt;
	ch->ce_remap_ca = sum->regs.remap_ca;
	ch->ce_remap_cb = sum->regs.remap_cb;
	ch->ce_remap_comp = sum->regs.remap_comp;
	ch->ce_sem_hi = sum->regs.ce_sem_hi;
	ch->ce_sem_lo = sum->regs.ce_sem_lo;
	ch->ce_sem_pay = sum->regs.ce_sem_pay;
	ch->host_sem_hi = sum->regs.host_sem_hi;
	ch->host_sem_lo = sum->regs.host_sem_lo;
	ch->host_sem_pay = sum->regs.host_sem_pay;
	ch->host_sem_pay_hi = sum->regs.host_sem_pay_hi;
	ch->host_sem_hi2 = sum->regs.host_sem_hi2;
	ch->host_sem_lo2 = sum->regs.host_sem_lo2;
	ch->host_sem_pay2 = sum->regs.host_sem_pay2;
	ch->ce_dst_blk_size = sum->regs.dst_blk_size;
	ch->ce_dst_width = sum->regs.dst_width;
	ch->ce_dst_height = sum->regs.dst_height;
	ch->ce_dst_depth = sum->regs.dst_depth;
	ch->ce_dst_layer = sum->regs.dst_layer;
	ch->ce_dst_origin = sum->regs.dst_origin;
	ch->ce_src_blk_size = sum->regs.src_blk_size;
	ch->ce_src_width = sum->regs.src_width;
	ch->ce_src_height = sum->regs.src_height;
	ch->ce_src_depth = sum->regs.src_depth;
	ch->ce_src_layer = sum->regs.src_layer;
	ch->ce_src_origin = sum->regs.src_origin;
	ch->ce_dst_origin_x = sum->regs.dst_origin_x;
	ch->ce_dst_origin_y = sum->regs.dst_origin_y;
	ch->ce_src_origin_x = sum->regs.src_origin_x;
	ch->ce_src_origin_y = sum->regs.src_origin_y;
	ch->last_gp_put = guest_gp_put;
	ch->gp_pb_ext_base = next_pb_ext_base;
	ch->carry_non_ce_skip = 0u;

	if (ex->mode && (ex->want || ex->hit)) {
		if (!ex->fallback) {
			ch->shadow->ex_live = *ex;
			ch->ce_dirty_exact = true;
			mdev_mark_pt_exact(m, ex);
			goto marked;
		}
		mdev_exact_count_fallback((enum vgpu_pt_exact_fb)(ex->fallback - 1u));
		owned_dirty_full = true;
		owned_dirty_why |= BIT(VGPU_PT_FULL_CE_VIRT);
	}
	if (owned_dirty_full || sum->batch_dirty_full) {
		mdev_mark_pt_full_resync(m, owned_dirty_why | mdev_ce_batch_full_why(sum));
		ch->ce_dirty_full = true;
		ch->ce_dirty_why |= owned_dirty_why | mdev_ce_batch_full_why(sum);
	} else if (owned_dirty_pages) {
		u32 di;
		for (di = 0; di < owned_dirty_cnt; di++) {
			mdev_mark_pt_page_dirty(m, owned_dirty_pages[di]);
			mdev_chan_note_ce_dirty_page(ch, owned_dirty_pages[di]);
		}
	} else {
		u32 di;
		for (di = 0; di < sum->dirty_cnt; di++) {
			u64 pg = mdev_pg_with_range(m->ce_batch_dirty_pages[di],
						    m->ce_batch_dirty_lohi[di]);

			mdev_mark_pt_page_dirty(m, pg);
			mdev_chan_note_ce_dirty_page(ch, pg);
		}
		for (di = 0; di < sum->miss_va_cnt; di++)
			mdev_mark_va_path_dirty(m, ch, m->ce_batch_miss_vas[di]);
	}
marked:
	if (sum->batch_dirty_bar) {
		ch->ce_dirty_bar = true;
		atomic_inc(&m->bar_tlb_gen);
	}
}

/* Single irrevocable publication point for shadowed physical-CE channels
 * (shared by BOTH immediate and deferred pre-sync paths). Caller holds chan_lock. */
static bool mdev_shadow_commit_and_ring_locked(struct vgpu_rs_mdev *m,
					       struct vgpu_guest_chan *ch,
					       const struct vgpu_doorbell_ticket *tk,
					       const struct vgpu_ce_batch_summary *sum,
					       u32 guest_gp_put,
					       u64 next_pb_ext_base,
					       u32 host_tok,
					       u64 *io_overlay_seq,
					       bool use_staged_dirty)
{
	struct vgpu_rs_dev *d = m->parent;
	struct vgpu_ce_shadow_chan *sc = ch ? ch->shadow : NULL;
	u32 hw_put = 0;

	lockdep_assert_held(&m->chan_lock);
	if (!sc || !sc->ring || !sc->hw_userd_cpu)
		return false;
	if (m->teardown_quarantined ||
	    (m->rel_fsm && vgpu_release_state(m->rel_fsm) != VGPU_REL_STATE_ACTIVE) ||
	    m->mmu_flush_pending ||
	    m->ce_reconcile_pending != 0u ||
	    ((sum->batch_touched_pt || sum->batch_did_phys) && ch->ce_dirty_state != 0u) ||
	    ch->submit.lifecycle != VGPU_CHAN_LC_ACTIVE ||
	    ch->submit.incarnation != tk->incarnation ||
	    tk->seq <= ch->submit.last_committed_seq ||
	    ch->submit.mirror_epoch < tk->required_mirror_epoch)
		return false;

	if (vgpu_chan_submit_commit_doorbell(&ch->submit, tk) != 1u)
		return false;
	if (vgpu_ce_shadow_publish_v1(sc->ring, m->generation, ch->submit.incarnation,
				      tk->seq, &hw_put) != VGPU_OK)
		return false;

	/* The mirror now holds every mapping the batch can use: any pre-sync has run,
	 * and nothing else may change it without moving mdev_pt_hw_gen(). */
	if (sc->ex_next.mode) {
		sc->ex_next.seq = tk->seq;
		mdev_exact_resolve(m, ch, &sc->ex_next);
		/* Only a batch whose copies all looked harmless can get here while an
		 * earlier one is tracked; its slot in ex_live is taken. */
		if (sc->ex_next.hit && ch->ce_dirty_state != 0u)
			sc->ex_next.fallback = 1u + VGPU_EXACT_FB_BUSY;
		mdev_exact_note_batch(m, &sc->ex_next);
	}

	/* Irrevocable publication: commit channel state, order PB/GPE -> hw_userd -> doorbell. */
	if (use_staged_dirty)
		mdev_shadow_apply_regs_locked(m, ch, sum, guest_gp_put,
					      next_pb_ext_base,
					      sc->staged_dirty_pages, sc->staged_dirty_cnt,
					      sc->staged_dirty_full,
					      sc->staged_dirty_why);
	else
		mdev_shadow_apply_regs_locked(m, ch, sum, guest_gp_put,
					      next_pb_ext_base, NULL, 0u, false, 0u);
	ch->ce_ever_rung = true;
	/* Next shadow batch MUST emit the 5-dword prefix restoring sticky guest
	 * host_sem_* registers before its first guest method (Astra PR4 R5 #1). */
	ch->shadow_sem_restore_pending = true;
	sc->staged_valid = false;
	if (sum->batch_touched_pt || sum->batch_did_phys || sc->ex_next.hit) {
		bool busy = ch->ce_dirty_state != 0u; /* only with ex_next.hit */

		ch->ce_dirty_put = guest_gp_put;
		ch->ce_dirty_seq = tk->seq;
		if (!busy)
			ch->ce_dirty_overlay_seq = io_overlay_seq ? *io_overlay_seq : 0ULL;
		if (io_overlay_seq)
			*io_overlay_seq = 0ULL;
		ch->ce_dirty_unapplied_pt = (sc->ex_next.hit || busy ||
					     sum->batch_unapplied_pt != 0u ||
					     (sum->batch_touched_pt != 0u && !sum->batch_pre_copied));
		ch->ce_dirty_state = 1u;
		if (sum->batch_touched_pt || sc->ex_next.hit)
			atomic_set(&m->pt_vram_dirty, 1);
	}
	dma_wmb();
	WRITE_ONCE(((u32 *)sc->hw_userd_cpu)[0x8c / 4], hw_put);
	wmb();
	atomic_set(&m->doorbell_seen, 1);
	vgpu_rs_phys_write32(d, d->chip.reg_vf_doorbell, host_tok);
	return true;
}

/* Unified checked post-completion VAS reconciliation finisher (Astra PR #4 R3 #3).
 * Caller MUST already hold `pending_claims` increments on `m->ce_reconcile_pending`
 * obtained from `mdev_consume_completed_dirty_owner_locked` under `chan_lock`,
 * and MUST NOT hold `chan_lock` on entry. */
void mdev_finish_ce_reconcile(struct vgpu_rs_mdev *m, u32 pending_claims)
{
	int rec_rc;

	if (pending_claims == 0u)
		return;
	rec_rc = mdev_sync_all_vas(m);

	if (rec_rc == 0 &&
	    vgpu_fault_consume(m->vm_id, m->generation, VGPU_FAULT_RECONCILE_FAIL))
		rec_rc = -EIO;

	mutex_lock(&m->chan_lock);
	if (rec_rc != 0) {
		/* Close admission & quarantine BEFORE decrementing reconcile_pending
		 * and waking waiters so no waiter can submit against stale PTs! */
		if (m->rel_fsm)
			(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
		m->teardown_quarantined = true;
		m->mmu_flush_pending = true;
		vgpu_fault_note_reconcile_quarantined();
		pr_err("vgpu_rs[vm%u]: post-CE VAS reconciliation failed rc=%d — closing admission & quarantining\n",
		       m->vm_id, rec_rc);
	}
	if (m->ce_reconcile_pending >= pending_claims)
		m->ce_reconcile_pending -= pending_claims;
	else
		m->ce_reconcile_pending = 0u;
	if (m->ce_reconcile_pending == 0u) {
		if (rec_rc == 0 && !m->mmu_flush_pending &&
		    !m->teardown_quarantined) {
			u32 ri;
			for (ri = 0; ri < ARRAY_SIZE(m->chans); ri++) {
				struct vgpu_guest_chan *rch = &m->chans[ri];
				if (rch->active &&
				    rch->submit.lifecycle == VGPU_CHAN_LC_ACTIVE)
					(void)vgpu_chan_submit_note_flushed(&rch->submit,
									    m->mirror_epoch);
			}
		}
		wake_up_all(&m->reconcile_wq);
	}
	mutex_unlock(&m->chan_lock);
}

/* Unified checked post-completion overlay retirement & VAS reconciliation helper
 * shared by BOTH shadowed waiter and doorbell re-entry paths (Astra PR #4 R1/R3 #3).
 * Uses `mdev_consume_completed_dirty_owner_locked` so `(incarnation, seq)` is
 * claimed AT MOST ONCE across drain, waiter, and re-entry. */
static void mdev_complete_ce_reconcile(struct vgpu_rs_mdev *m,
				       u32 wait_ci,
				       u64 wait_incarnation,
				       u64 wait_seq,
				       bool wait_unapplied_pt)
{
	bool need_reconcile = false;

	mutex_lock(&m->chan_lock);
	if (wait_ci < ARRAY_SIZE(m->chans) &&
	    m->chans[wait_ci].active &&
	    m->chans[wait_ci].ce_dirty_state != 0u &&
	    m->chans[wait_ci].submit.incarnation == wait_incarnation &&
	    m->chans[wait_ci].ce_dirty_seq == wait_seq) {
		need_reconcile = mdev_consume_completed_dirty_owner_locked(
			m, &m->chans[wait_ci], wait_unapplied_pt);
	}
	mutex_unlock(&m->chan_lock);

	if (need_reconcile)
		mdev_finish_ce_reconcile(m, 1u);
}

bool mdev_is_shadow_token(struct vgpu_rs_mdev *m, u32 host_tok)
{
	u32 ci;
	bool is_sh = false;

	mutex_lock(&m->chan_lock);
	for (ci = 0; ci < m->chan_hi_water; ci++) {
		if (m->chans[ci].active && m->chans[ci].token_bound &&
		    m->chans[ci].work_token == host_tok) {
			is_sh = (m->chans[ci].shadow != NULL);
			break;
		}
	}
	mutex_unlock(&m->chan_lock);
	return is_sh;
}

/* ce_split (2026-12-22): Windows remaps a small window several times in one batch, with
 * a copy through it each time. A mapping that replaces a live one cannot be applied
 * early, so the copy ran through the old mapping: MMU fault, or data in the wrong place.
 * Submit the part before such a copy, let it finish, read the tables, then the rest. */
static uint ce_split = 1;
module_param(ce_split, uint, 0644);
MODULE_PARM_DESC(ce_split, "Batch with a copy through a mapping written earlier in it that could not be applied early: 0=submit whole, 1=split before the copy (default)");
static unsigned long ce_split_late, ce_split_cuts, ce_split_same_seg, ce_split_stale, ce_split_us;
module_param(ce_split_late, ulong, 0444);
module_param(ce_split_cuts, ulong, 0444);
module_param(ce_split_same_seg, ulong, 0444);
module_param(ce_split_stale, ulong, 0444);
module_param(ce_split_us, ulong, 0444);

void mdev_handle_shadow_ce_doorbell(struct vgpu_rs_mdev *m, u32 host_tok,
					   bool pinned_target, u32 target_ci,
					   u64 target_incarnation, u64 target_gen)
{
	struct vgpu_ce_batch_summary sum;
	struct vgpu_ce_retry_sem rsem;
	struct vgpu_doorbell_ticket tk;
	LIST_HEAD(staged_pres);
	u32 retry;
	u32 ring_pressure_waits = 0;
	u32 rescan_rounds = 0;
	/* Submit only up to `cut_put` while the ring still starts at `cut_from`. */
	bool cut_set = false;
	u32 cut_put = 0, cut_from = 0;
	u64 cut_inc = 0, cut_seq = 0; /* cut_seq: the part that has to finish first */
	bool rsem_waited = false;

	for (retry = 0; retry < 4000u && !fatal_signal_pending(current); retry++) {
		struct vgpu_guest_chan *ch = NULL;
		struct vgpu_ce_shadow_chan *sc = NULL;
		u32 ci = 0, guest_gp_put = 0, entries = 0, cur = 0;
		u32 snap_cnt = 0, nonempty_cnt = 0, total_dw = 0, need_gpes = 0;
		u32 pb_cursor = 0, gpe_out_idx = 0, inst_cnt = 0, j;
		u64 this_seq = 0, overlay_seq = 0, pre_dma_gen = 0;
		u64 batch_pb_ext_base = 0;
		u64 wait_incarnation = 0;
		u32 wait_ci = 0;
		bool need_pre_sync = false;
		bool wait_backpressure = false;
		u32 late_j = U32_MAX;
		bool is_cut = false;
		u64 cut_t0 = ktime_get_ns();
		bool committed = false;
		bool wait_trusted = false;
		bool wait_unapplied_pt = false;
		bool need_restore = false;
		bool ok_all = true;
		struct vgpu_ce_chan_regs init_regs;
		struct vgpu_ce_shadow_reservation res;
		struct vgpu_ce_scan_cb_ctx cb_ctx;
		struct vgpu_ce_scan_ops scan_ops;
		u32 restore_pb[VGPU_CE_SHADOW_RESTORE_PB_DW];
		u32 restore_dw = 0;
		u32 comp_pb[VGPU_CE_SHADOW_COMP_PB_DW];
		u32 comp_dw = 0;
		u32 overhead_dw = 0;
		u32 nop_sync = 0;
		u64 ce_t0;
		int32_t rrc;
		u32 exact = READ_ONCE(pt_exact); /* one mode for the whole batch */

		if (exact > 2u)
			exact = 0u;
		memset(&sum, 0, sizeof(sum));
		memset(&rsem, 0, sizeof(rsem));
		memset(&tk, 0, sizeof(tk));
		memset(&init_regs, 0, sizeof(init_regs));
		memset(&res, 0, sizeof(res));

		mutex_lock(&m->chan_lock);
		if (!mdev_hw_admitted_locked(m)) {
			mutex_unlock(&m->chan_lock);
			return;
		}
		if (pinned_target) {
			if (m->generation == target_gen &&
			    target_ci < ARRAY_SIZE(m->chans) &&
			    m->chans[target_ci].active &&
			    m->chans[target_ci].token_bound &&
			    m->chans[target_ci].work_token == host_tok &&
			    m->chans[target_ci].submit.incarnation == target_incarnation) {
				ci = target_ci;
				ch = &m->chans[ci];
				sc = ch->shadow;
			}
		} else {
			for (ci = 0; ci < m->chan_hi_water; ci++) {
				if (m->chans[ci].active && m->chans[ci].token_bound &&
				    m->chans[ci].work_token == host_tok) {
					ch = &m->chans[ci];
					sc = ch->shadow;
					break;
				}
			}
		}
		if (!ch || !sc || !sc->ring || !m->ce_batch_state || !mdev_slice_lease_valid(m)) {
			mutex_unlock(&m->chan_lock);
			return;
		}
		if (!ch->mirror_installed ||
		    ch->submit.lifecycle != VGPU_CHAN_LC_ACTIVE) {
			mutex_unlock(&m->chan_lock);
			pr_warn_ratelimited("vgpu_rs[vm%u]: BLOCKED SHADOW DOORBELL tok=0x%x (unmirrored/lc=%u)\n",
					    m->vm_id, host_tok, ch->submit.lifecycle);
			return;
		}
		if (ch->pending_submit_seq != 0ULL) {
			/* Latch demand for the active incarnation so the current pre-sync
			 * owner rescans guest GP_PUT right after committing or aborting
			 * without requiring a third doorbell (Astra PR #4 Round-2 #9). */
			ch->rescan_requested = true;
			mutex_unlock(&m->chan_lock);
			return;
		}
		if (cut_seq != 0ULL) {
			if (ch->submit.incarnation == cut_inc &&
			    vgpu_ce_shadow_read_completed_seq(sc) < cut_seq) {
				mutex_unlock(&m->chan_lock);
				if (retry == 3999u)
					pr_err("vgpu_rs[vm%u]: first part of a split batch (seq=%llu) did not finish, rest not submitted\n",
					       m->vm_id, cut_seq);
				usleep_range(200, 500);
				continue;
			}
			cut_seq = 0ULL;
		}
		ch->rescan_requested = false;

		/* Reap any completed leases first so ring space and guest GP_GET are fresh. */
		(void)mdev_reap_shadow_chan_locked(m, ch);
		if (ch->ce_dirty_state != 0u &&
		    vgpu_ce_shadow_read_completed_seq(sc) >= ch->ce_dirty_seq) {
			/* Reconcile an earlier dirty owner that finished after its waiter timed out
			 * BEFORE evaluating or publishing any new submission (Astra PR #4 Round-2 #6). */
			u32 r_ci = ci;
			u64 r_inc = ch->submit.incarnation;
			u64 r_seq = ch->ce_dirty_seq;
			bool r_unapp = ch->ce_dirty_unapplied_pt;
			mutex_unlock(&m->chan_lock);
			mdev_complete_ce_reconcile(m, r_ci, r_inc, r_seq, r_unapp);
			continue;
		}

		/* Snapshot guest USERD.GP_PUT once. */
		{
			u64 uaddr = ch->userd_active ? ch->userd_active : ch->userd_base;
			if (mdev_guest_mem_rw(m, uaddr + 0x8cu, ch->userd_is_sys, &guest_gp_put, 4, false)) {
				mutex_unlock(&m->chan_lock);
				pr_warn_ratelimited("vgpu_rs[vm%u]: shadow CE fail: userd read uaddr=0x%llx\n",
						    m->vm_id, uaddr);
				return;
			}
			if (guest_gp_put != ch->last_gp_put && !ch->userd_active) {
				ch->userd_active = uaddr;
			} else if (guest_gp_put == ch->last_gp_put && ch->userd_alt && !ch->userd_active) {
				u32 alt_put = 0;
				if (!mdev_guest_mem_rw(m, ch->userd_alt + 0x8cu, ch->userd_is_sys,
						       &alt_put, 4, false) &&
				    alt_put != ch->last_gp_put) {
					guest_gp_put = alt_put;
					ch->userd_active = ch->userd_alt;
				}
			}
		}

		entries = sc->guest_gpe_cap;
		if (guest_gp_put >= entries) {
			mutex_unlock(&m->chan_lock);
			pr_warn_ratelimited("vgpu_rs[vm%u]: shadow CE fail: guest_gp_put=%u >= %u\n",
					    m->vm_id, guest_gp_put, entries);
			return;
		}
		if (guest_gp_put == ch->last_gp_put) {
			mutex_unlock(&m->chan_lock);
			return;
		}

		if (cut_set) {
			cut_set = false;
			/* Another doorbell may have taken the ring over since: then scan afresh. */
			if (ch->last_gp_put == cut_from && ch->submit.incarnation == cut_inc &&
			    cut_put != cut_from &&
			    (cut_put + entries - cut_from) % entries <
				    (guest_gp_put + entries - cut_from) % entries) {
				guest_gp_put = cut_put;
				is_cut = true;
			} else {
				ce_split_stale++;
			}
		}

		ce_t0 = ktime_get_ns();
		need_restore = ch->shadow_sem_restore_pending;
		overhead_dw = VGPU_CE_SHADOW_COMP_PB_DW +
			      (need_restore ? VGPU_CE_SHADOW_RESTORE_PB_DW : 0u);

		/* Snapshot all guest GPEs ONCE before reserving or copying pushbuffers,
		 * batching contiguous GPEs in up-to-64-entry chunks to cut VA-walk/PRAMIN churn. */
		cur = ch->last_gp_put;
		batch_pb_ext_base = ch->gp_pb_ext_base;
		nop_sync = 0u;
		while (cur != guest_gp_put && ok_all) {
			u32 *gpe_buf = sc->snap_gpe_raw;
			u32 avail = (guest_gp_put > cur) ? (guest_gp_put - cur) : (entries - cur);
			u32 chunk_cnt = min_t(u32, avail, 64u);
			u32 gi;

			if (mdev_ce_rw_va(m, ch, ch->gp_offset + (u64)cur * 8ULL,
					  gpe_buf, (size_t)chunk_cnt * 8u, false)) {
				ok_all = false;
				break;
			}
			for (gi = 0; gi < chunk_cnt; gi++) {
				u32 gpe0 = gpe_buf[gi * 2u];
				u32 gpe1 = gpe_buf[gi * 2u + 1u];
				u64 pb_va;
				u32 dw;

				if (snap_cnt >= VGPU_CE_SHADOW_MAX_BATCH_GPES) {
					ok_all = false;
					break;
				}
				if ((gpe0 & 3u) != 0u || (gpe1 & (1u << 8)) != 0u) {
					pr_warn_ratelimited("vgpu_rs[vm%u]: shadow CE reject conditional/reserved GPE=[0x%x,0x%x]\n",
							    m->vm_id, gpe0, gpe1);
					ok_all = false;
					break;
				}
				dw = (gpe1 >> 10) & 0x1fffffu;
				if (dw > 65536u) {
					ok_all = false;
					break;
				}
				if (dw == 0u) {
					/* Allow pure OPCODE_NOP (0) and, on GB202/V3,
					 * NVC86F/NVC96F OPCODE_SET_PB_SEGMENT_EXTENDED_BASE (4)
					 * which supplies 57-bit pushbuffer VA bits [56:40] in
					 * GP_ENTRY0[24:8]. Reject ILLEGAL / CRC control GPEs. */
					if (mdev_is_v3(m) &&
					    (gpe1 & 0x7fffffffu) == 0x04u &&
					    (gpe0 & ~0x01ffff00u) == 0u) {
						batch_pb_ext_base = ((u64)((gpe0 >> 8) & 0x1ffffu)) << 40;
					} else if (gpe0 != 0u ||
						   (gpe1 & ~((1u << 31) | (1u << 9))) != 0u) {
						pr_warn_ratelimited("vgpu_rs[vm%u]: shadow CE reject control GPE=[0x%x,0x%x]\n",
								    m->vm_id, gpe0, gpe1);
						ok_all = false;
						break;
					}
					/* Zero-length NOP: LEVEL (bit 9) has no meaning without a
					 * segment, and Windows D3D12 queues emit 0x80000200 as a
					 * fetch barrier. Carry SYNC_WAIT (bit 31) to the next
					 * segment, since the NOP itself is not resubmitted. */
					nop_sync |= gpe1 & (1u << 31);
				} else {
					pb_va = (mdev_is_v3(m) ? batch_pb_ext_base : 0ULL) |
						((u64)(gpe1 & 0xffu) << 32) | (u64)(gpe0 & ~3u);
					if (total_dw > VGPU_CE_SHADOW_PB_CAP_DW - overhead_dw ||
					    dw > VGPU_CE_SHADOW_PB_CAP_DW - overhead_dw - total_dw) {
						ok_all = false;
						break;
					}
					sc->snap_gpes[snap_cnt].gpe0 = gpe0;
					sc->snap_gpes[snap_cnt].gpe1 = gpe1 | nop_sync;
					nop_sync = 0u;
					sc->snap_gpes[snap_cnt].pb_va = pb_va;
					sc->snap_gpes[snap_cnt].dw = dw;
					sc->snap_gpes[snap_cnt].rel_off_dw = 0;
					sc->snap_gpes[snap_cnt].ring_idx = (cur + gi) % entries;
					total_dw += dw;
					nonempty_cnt++;
					snap_cnt++;
				}
			}
			cur = (cur + chunk_cnt) % entries;
		}
		if (!ok_all) {
			pr_warn_ratelimited("vgpu_rs[vm%u]: DIAG shadow DROP snapshot ho=0x%x last=%u put=%u gpes=%u dw=%u\n",
					    m->vm_id, ch->ho, ch->last_gp_put, guest_gp_put, snap_cnt, total_dw);
			mutex_unlock(&m->chan_lock);
			atomic64_inc(&m->prof_ce_ops);
			atomic64_add(ktime_get_ns() - ce_t0, &m->prof_ce_ns);
			return;
		}

		total_dw += overhead_dw;
		need_gpes = nonempty_cnt + 1u + (need_restore ? 1u : 0u);

		/* Reserve contiguous unpublished span in Verus-verified CeShadowRing. */
		if (ring_pressure_waits == 0u &&
		    vgpu_fault_consume(m->vm_id, m->generation, VGPU_FAULT_RING_PRESSURE)) {
			rrc = VGPU_ERR_AGAIN;
			ring_pressure_waits = 1u;
		} else {
			rrc = vgpu_ce_shadow_reserve_v1(sc->ring, total_dw, need_gpes, guest_gp_put, &res);
		}
		if (rrc == VGPU_ERR_AGAIN) {
			if (retry >= 3999u) {
				/* Bounded backpressure timeout exceeded: fail closed with terminal
				 * channel/VM quarantine instead of silently dropping guest PUT. */
				(void)vgpu_chan_submit_quarantine(&ch->submit);
				if (m->rel_fsm)
					(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
				m->teardown_quarantined = true;
				mutex_unlock(&m->chan_lock);
				pr_err("vgpu_rs[vm%u]: shadow CE ring full timeout on ho=0x%x — quarantining\n",
				       m->vm_id, ch->ho);
				return;
			}
			wait_backpressure = true;
			mutex_unlock(&m->chan_lock);
		} else if (rrc != VGPU_OK) {
			mutex_unlock(&m->chan_lock);
			pr_warn_ratelimited("vgpu_rs[vm%u]: shadow CE deterministic reject rrc=%d dw=%u gpes=%u\n",
					    m->vm_id, rrc, total_dw, need_gpes);
			return;
		}

		if (wait_backpressure) {
			usleep_range(200, 500);
			continue;
		}
		if (ring_pressure_waits != 0u) {
			vgpu_fault_note_ring_pressure_recovered();
			ring_pressure_waits = 0u;
		}

		/* Initialize Verus-backed CE batch scanner from channel sticky regs
		 * via the shared loader so addr_domain_flags always persists across
		 * shadow doorbell boundaries (Astra PR #4 Round-4 #2). */
		mdev_ce_load_init_regs(ch, &init_regs, false);

		inst_cnt = mdev_snapshot_inst_bases(m, m->ce_inst_snap, ARRAY_SIZE(m->ce_inst_snap));
		if (vgpu_ce_batch_init_v1(m->ce_batch_state, &init_regs, 3u,
					  (m->fence_q && vgpu_fence_queue_has_pending(m->fence_q)) ? 1u : 0u,
					  m->slice.base, m->slice.size,
					  m->ce_inst_snap, inst_cnt) != VGPU_OK ||
		    (m->parent && m->parent->chip_detected &&
		     vgpu_ce_batch_set_profile_v1(m->ce_batch_state, m->parent->chip.profile_id) != VGPU_OK)) {
			(void)vgpu_ce_shadow_abort_unpublished_v1(sc->ring);
			mutex_unlock(&m->chan_lock);
			return;
		}

		cb_ctx.m = m;
		cb_ctx.ch = ch;
		cb_ctx.staged_pres = &staged_pres;
		scan_ops.ctx = &cb_ctx;
		scan_ops.pin_gpa = mdev_ce_pin_gpa_cb;
		scan_ops.wait_acquire_sem = mdev_ce_wait_acq_cb;
		scan_ops.walk_chan_va = mdev_ce_walk_va_cb;
		scan_ops.test_bloom = mdev_ce_test_bloom_cb;
		scan_ops.is_host_vram_zero = mdev_ce_vram_zero_cb;
		scan_ops.stage_precopy_sys = mdev_ce_stage_sys_cb;
		scan_ops.stage_precopy_va = mdev_ce_stage_va_cb;
		scan_ops.stage_precopy_fill = mdev_ce_stage_fill_cb;

		/* ONE-COPY: emit optional 5-dword sticky host_sem restore prefix first
		 * (charged to this reservation), then read each guest PB ONCE, validate &
		 * relocate in place, and write into unpublished host shadow_pb span! */
		pb_cursor = res.pb_start_dw;
		if (need_restore) {
			if (vgpu_ce_shadow_build_restore_pb_v1(restore_pb, VGPU_CE_SHADOW_RESTORE_PB_DW,
							       ch->host_sem_lo, ch->host_sem_hi,
							       ch->host_sem_pay, ch->host_sem_pay_hi,
							       &restore_dw) != VGPU_OK ||
			    restore_dw != VGPU_CE_SHADOW_RESTORE_PB_DW ||
			    vgpu_ce_shadow_pb_copy_in(sc, pb_cursor, restore_pb, restore_dw) != 0) {
				ok_all = false;
			} else {
				pb_cursor += restore_dw;
			}
		}
		for (j = 0; j < snap_cnt && ok_all; j++) {
			struct vgpu_ce_shadow_snap_gpe *g = &sc->snap_gpes[j];
			uint32_t dirty_u32 = 0u, late0;
			int32_t s_rc;

			if (m->ce_orig_scratch_dw < g->dw) {
				size_t new_dw = max_t(size_t, g->dw, 256u);
				u32 *nb = kvmalloc_array(new_dw, sizeof(u32), GFP_KERNEL);
				if (!nb) {
					ok_all = false;
					break;
				}
				kvfree(m->ce_orig_scratch);
				m->ce_orig_scratch = nb;
				m->ce_orig_scratch_dw = new_dw;
			}
			if (g->gpe1 & (1u << 31)) /* SYNC_WAIT, see mdev_translate_ce_gpfifo() */
				vgpu_ce_batch_settle_v1(m->ce_batch_state, &scan_ops);
			if (mdev_ce_rw_va(m, ch, g->pb_va, m->ce_orig_scratch,
					  (size_t)g->dw * sizeof(u32), false)) {
				ok_all = false;
				break;
			}
			late0 = vgpu_ce_batch_late_v1(m->ce_batch_state);
			s_rc = vgpu_ce_scan_pb_v1(m->ce_batch_state, &scan_ops,
						  m->ce_orig_scratch, g->dw, &dirty_u32);
			if (!(late0 & 2u) && (vgpu_ce_batch_late_v1(m->ce_batch_state) & 2u)) {
				ce_split_late++;
				/* The write must be in an earlier segment to cut between them. */
				if ((late0 & 1u) && j > 0u)
					late_j = j;
				else
					ce_split_same_seg++;
			}
			if (s_rc != VGPU_OK) {
				ok_all = false;
				break;
			}
			if (vgpu_ce_shadow_pb_copy_in(sc, pb_cursor, m->ce_orig_scratch, g->dw) != 0) {
				ok_all = false;
				break;
			}
			g->rel_off_dw = pb_cursor - res.pb_start_dw;
			pb_cursor += g->dw;
		}

		vgpu_ce_batch_settle_tail_v1(m->ce_batch_state, &scan_ops);
		(void)vgpu_ce_batch_finish_v1(m->ce_batch_state, &sum,
					      m->ce_batch_dirty_pages,
					      exact ? ARRAY_SIZE(m->ce_batch_dirty_pages) : VGPU_CE_OLD_DIRTY_PAGES,
					      m->ce_batch_miss_vas,
					      exact ? ARRAY_SIZE(m->ce_batch_miss_vas) : VGPU_CE_OLD_MISS_VAS);
		(void)vgpu_ce_batch_dirty_lohi_v1(m->ce_batch_state, m->ce_batch_dirty_lohi,
						  ARRAY_SIZE(m->ce_batch_dirty_lohi));
		atomic64_inc(&m->prof_ce_ops);
		atomic64_add(ktime_get_ns() - ce_t0, &m->prof_ce_ns);

		/* Check unsatisfied leading ACQUIRE retry BEFORE sealing. */
		if (ok_all && (READ_ONCE(ce_split) ? !rsem_waited : retry == 0u) && sum.batch_unsat_acq &&
		    (sum.batch_unapplied_pt || sum.miss_va_cnt > 0u) && sum.unsat_sva) {
			u64 rpa = 0;
			bool rsys = false;
			if (!mdev_chan_gmmu_walk(m, ch, sum.unsat_sva, &rpa, &rsys)) {
				u32 mi;
				rsem.needed = true;
				rsem_waited = true;
				rsem.is_va_miss = (sum.miss_va_cnt > 0u);
				rsem.pa = rpa;
				rsem.is_sys = rsys;
				rsem.val = sum.unsat_want;
				rsem.miss_va_cnt = min_t(u32, sum.miss_va_cnt, ARRAY_SIZE(rsem.miss_vas));
				for (mi = 0; mi < rsem.miss_va_cnt; mi++)
					rsem.miss_vas[mi] = m->ce_batch_miss_vas[mi];
			}
		}

		if (ok_all && !rsem.needed && late_j != U32_MAX && READ_ONCE(ce_split)) {
			cut_set = true;
			cut_put = sc->snap_gpes[late_j].ring_idx;
			cut_from = ch->last_gp_put;
			cut_inc = ch->submit.incarnation;
			(void)vgpu_ce_shadow_abort_unpublished_v1(sc->ring);
			mdev_free_staged_pres(&staged_pres);
			mutex_unlock(&m->chan_lock);
			continue;
		}

		if (!ok_all || rsem.needed) {
			(void)vgpu_ce_shadow_abort_unpublished_v1(sc->ring);
			mdev_free_staged_pres(&staged_pres);
			if (!ok_all && sum.fail_reason != 0u) {
				pr_warn_ratelimited("vgpu_rs[vm%u]: SHADOW CE guard reject reason=%u w0=0x%llx w1=0x%llx\n",
						    m->vm_id, sum.fail_reason, sum.fail_word0, sum.fail_word1);
				mdev_ce_guard_fail_chan(m, ch);
			} else if (!ok_all) {
				pr_warn_ratelimited("vgpu_rs[vm%u]: DIAG shadow DROP scan ho=0x%x last=%u put=%u gpes=%u dw=%u\n",
						    m->vm_id, ch->ho, ch->last_gp_put, guest_gp_put, snap_cnt, total_dw);
			}
			mutex_unlock(&m->chan_lock);
			if (rsem.needed) {
				u32 rtry, rmax = rsem.is_va_miss ? 1500u : 30u;
				u32 mi;
				for (rtry = 0; rtry < rmax && !fatal_signal_pending(current); rtry++) {
					u32 sv = 0;
					if (!mdev_guest_mem_rw(m, rsem.pa, rsem.is_sys, &sv, 4, false) &&
					    (s32)(sv - rsem.val) >= 0)
						break;
					usleep_range(300, 600);
				}
				if (rsem.miss_va_cnt > 0u) {
					mutex_lock(&m->chan_lock);
					for (ci = 0; ci < ARRAY_SIZE(m->chans); ci++) {
						if (m->chans[ci].active && m->chans[ci].token_bound &&
						    m->chans[ci].work_token == host_tok) {
							for (mi = 0; mi < rsem.miss_va_cnt; mi++)
								mdev_mark_va_path_dirty(m, &m->chans[ci], rsem.miss_vas[mi]);
							break;
						}
					}
					mutex_unlock(&m->chan_lock);
					(void)mdev_sync_all_vas(m);
				}
				continue;
			}
			return;
		}

		wait_trusted = wait_trusted || (sum.batch_touched_pt != 0u || sum.batch_did_phys != 0u);
		mdev_exact_stage_locked(m, ch, &sum, exact);

		/* Serialize dirty submissions: never overwrite an active dirty owner's
		 * ce_dirty_seq / ce_dirty_overlay_seq (Astra PR #4 Round-2 #6). */
		if ((sum.batch_touched_pt || sum.batch_did_phys) && ch->ce_dirty_state != 0u) {
			(void)vgpu_ce_shadow_abort_unpublished_v1(sc->ring);
			mdev_free_staged_pres(&staged_pres);
			if (retry >= 3999u) {
				(void)vgpu_chan_submit_quarantine(&ch->submit);
				if (m->rel_fsm)
					(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
				m->teardown_quarantined = true;
				mutex_unlock(&m->chan_lock);
				pr_err("vgpu_rs[vm%u]: shadow CE dirty owner seq=%llu did not retire — quarantining\n",
				       m->vm_id, ch->ce_dirty_seq);
				return;
			}
			mutex_unlock(&m->chan_lock);
			usleep_range(200, 500);
			continue;
		}

		/* Allocate strictly monotonic sequence & build 9-dword host completion PB
		 * terminating strictly on SEM_EXECUTE (zero trailing commands, Astra PR4 R5 #1). */
		this_seq = ++m->submit_seq;
		if (vgpu_ce_shadow_build_comp_pb_slot_v1(comp_pb, VGPU_CE_SHADOW_COMP_PB_DW,
							 this_seq, sc->slot, &comp_dw) != VGPU_OK ||
		    comp_dw != VGPU_CE_SHADOW_COMP_PB_DW ||
		    vgpu_ce_shadow_pb_copy_in(sc, pb_cursor, comp_pb, comp_dw) != 0) {
			(void)vgpu_ce_shadow_abort_unpublished_v1(sc->ring);
			mdev_free_staged_pres(&staged_pres);
			mutex_unlock(&m->chan_lock);
			return;
		}

		gpe_out_idx = res.gpe_start;
		if (need_restore) {
			u32 rg0 = 0, rg1 = 0;
			if (vgpu_ce_shadow_rebuild_gpe_slot_v1(sc->ring, res.res_id, sc->slot,
							       0u, 0u, 0u,
							       restore_dw, &rg0, &rg1) != VGPU_OK ||
			    vgpu_ce_shadow_gpe_write(sc, gpe_out_idx, rg0, rg1) != 0) {
				ok_all = false;
			} else {
				gpe_out_idx = (gpe_out_idx + 1u) % VGPU_CE_SHADOW_GPE_CAP;
			}
		}
		for (j = 0; j < snap_cnt && ok_all; j++) {
			struct vgpu_ce_shadow_snap_gpe *g = &sc->snap_gpes[j];
			u32 hg0 = 0, hg1 = 0;

			if (vgpu_ce_shadow_rebuild_gpe_slot_v1(sc->ring, res.res_id, sc->slot,
							       g->gpe0, g->gpe1,
							       g->rel_off_dw,
							       g->dw, &hg0, &hg1) != VGPU_OK ||
			    vgpu_ce_shadow_gpe_write(sc, gpe_out_idx, hg0, hg1) != 0) {
				ok_all = false;
				break;
			}
			gpe_out_idx = (gpe_out_idx + 1u) % VGPU_CE_SHADOW_GPE_CAP;
		}
		if (ok_all) {
			u32 cg0 = 0, cg1 = 0;
			u32 comp_rel_off_dw = pb_cursor - res.pb_start_dw;
			if (vgpu_ce_shadow_rebuild_gpe_slot_v1(sc->ring, res.res_id, sc->slot,
							       0u, 0u, comp_rel_off_dw,
							       comp_dw, &cg0, &cg1) != VGPU_OK ||
			    vgpu_ce_shadow_gpe_write(sc, gpe_out_idx, cg0, cg1) != 0 ||
			    vgpu_ce_shadow_seal_v1(sc->ring) != VGPU_OK)
				ok_all = false;
		}
		if (!ok_all) {
			pr_warn_ratelimited("vgpu_rs[vm%u]: shadow CE rebuild/seal rejected snap_cnt=%u res_id=%llu\n",
					    m->vm_id, snap_cnt, res.res_id);
			(void)vgpu_ce_shadow_abort_unpublished_v1(sc->ring);
			mdev_free_staged_pres(&staged_pres);
			mutex_unlock(&m->chan_lock);
			return;
		}

		/* Test-only post-seal TOCTOU probe: poison the GUEST's original PB with
		 * NVC56F_ILLEGAL (method 0x0004) AFTER host shadow_pb is sealed and BEFORE
		 * ringing hardware. If hardware ever re-fetched guest memory, GA102 would
		 * immediately fault with ILLEGAL_METHOD; instead it runs only shadow_pb! */
		if (snap_cnt > 0u && sc->snap_gpes[0].dw >= 2u &&
		    vgpu_fault_consume(m->vm_id, m->generation, VGPU_FAULT_POST_SEAL_TOCTOU)) {
			u32 poison[2] = { 0x20010001u, 0xdeadbeefu }; /* NVC56F_ILLEGAL */
			if (mdev_ce_rw_va(m, ch, sc->snap_gpes[0].pb_va, poison, sizeof(poison), true) == 0) {
				dma_wmb();
				vgpu_fault_note_toctou_mutated(m->vm_id, this_seq);
				wait_trusted = true;
			}
		}

		if (!list_empty(&staged_pres)) {
			sum.batch_pre_copied = 1u;
			sum.batch_unapplied_pt = 1u;
		}

		tk.incarnation = ch->submit.incarnation;
		tk.seq = this_seq;
		tk.required_mirror_epoch = m->mirror_epoch;
		tk.pre_sync_ok = 1u;
		tk.vm_quarantined = 0u;
		wait_ci = ci;
		wait_incarnation = ch->submit.incarnation;
		wait_unapplied_pt = (sum.batch_unapplied_pt != 0u ||
				     (sum.batch_touched_pt != 0u && !sum.batch_pre_copied));

		if (sum.batch_pre_copied ||
		    m->mmu_flush_pending ||
		    m->ce_reconcile_pending != 0u ||
		    ch->submit.mirror_epoch < m->mirror_epoch ||
		    vgpu_fault_peek(m->vm_id, m->generation, VGPU_FAULT_UNMAP_DURING_PREP)) {
			u32 di;
			need_pre_sync = true;
			pre_dma_gen = m->dma_unmap_gen;
			ch->pending_submit_seq = this_seq;
			ch->pending_submit_canceled = false;
			sc->staged_res = res;
			sc->staged_guest_put = guest_gp_put;
			sc->staged_seq = this_seq;
			sc->staged_valid = true;
			/* Copy bounded dirty-page summary into ticket-owned storage BEFORE
			 * unlocking chan_lock so another channel's scan can NEVER clobber
			 * our dirty set; fall back conservatively to full resync on overflow. */
			if (sum.batch_dirty_full || sum.miss_va_cnt > 0u ||
			    sum.dirty_cnt > ARRAY_SIZE(sc->staged_dirty_pages)) {
				sc->staged_dirty_full = true;
				sc->staged_dirty_cnt = 0u;
				sc->staged_dirty_why = mdev_ce_batch_full_why(&sum);
				if (sum.miss_va_cnt > 0u)
					sc->staged_dirty_why |= BIT(VGPU_PT_FULL_CE_VIRT);
				if (sum.dirty_cnt > ARRAY_SIZE(sc->staged_dirty_pages))
					sc->staged_dirty_why |= BIT(VGPU_PT_FULL_CE_LIST);
			} else {
				sc->staged_dirty_full = false;
				sc->staged_dirty_why = 0u;
				sc->staged_dirty_cnt = sum.dirty_cnt;
				for (di = 0; di < sum.dirty_cnt; di++)
					sc->staged_dirty_pages[di] =
						mdev_pg_with_range(m->ce_batch_dirty_pages[di],
								   m->ce_batch_dirty_lohi[di]);
			}
			mutex_unlock(&m->chan_lock);
		} else {
			committed = mdev_shadow_commit_and_ring_locked(m, ch, &tk, &sum,
								       guest_gp_put, batch_pb_ext_base,
								       host_tok, NULL, false);
			if (committed && sc->ex_next.hit)
				wait_trusted = true;
			if (!committed) {
				(void)vgpu_ce_shadow_abort_unpublished_v1(sc->ring);
				pr_warn_ratelimited("vgpu_rs[vm%u]: DIAG shadow DROP commit ho=0x%x last=%u put=%u gpes=%u dw=%u\n",
						    m->vm_id, ch->ho, ch->last_gp_put, guest_gp_put, snap_cnt, total_dw);
			}
			mutex_unlock(&m->chan_lock);
		}

		if (need_pre_sync) {
			int pre_rc;
			bool hold_pending = false;
			bool injected_unmap = false;
			u32 pre_hw_put = 0, pre_leases = 0;

			if (!list_empty(&staged_pres)) {
				struct vgpu_ce_staged_pre *sp, *sp_tmp;
				overlay_seq = this_seq;
				mutex_lock(&m->pt_lock);
				list_for_each_entry_safe(sp, sp_tmp, &staged_pres, lnode) {
					u64 g_lo = (sp->h_pa >= m->slice.base) ? (sp->h_pa - m->slice.base) : 0ULL;

					sp->owner_seq = overlay_seq;
					sp->chan_idx = wait_ci;
					sp->chan_incarnation = wait_incarnation;
					list_move_tail(&sp->lnode, &m->ce_pre_overlays);
					mdev_mark_pt_bytes_dirty(m, g_lo, sp->len);
				}
				mutex_unlock(&m->pt_lock);
			}
			if (READ_ONCE(m->ce_reconcile_pending) != 0u)
				wait_event_timeout(m->reconcile_wq,
						   READ_ONCE(m->ce_reconcile_pending) == 0u,
						   msecs_to_jiffies(2000));
			pre_rc = mdev_sync_all_vas(m);

			mutex_lock(&m->chan_lock);
			if (pre_rc == 0 && m->mmu_flush_pending) {
				mutex_unlock(&m->chan_lock);
				pre_rc = mdev_sync_all_vas(m);
				mutex_lock(&m->chan_lock);
			}
			if (vgpu_fault_consume(m->vm_id, m->generation, VGPU_FAULT_UNMAP_DURING_PREP)) {
				m->dma_unmap_gen++;
				injected_unmap = true;
				if (wait_ci < ARRAY_SIZE(m->chans) && m->chans[wait_ci].shadow) {
					struct vgpu_ce_shadow_chan *psc = m->chans[wait_ci].shadow;
					struct vgpu_ce_shadow_stats st_pre;
					if (psc->hw_userd_cpu)
						pre_hw_put = READ_ONCE(((const u32 *)psc->hw_userd_cpu)[0x8c / 4]);
					if (psc->ring && vgpu_ce_shadow_stats_v1(psc->ring, &st_pre) == VGPU_OK)
						pre_leases = st_pre.lease_count;
				}
			}
			if (wait_ci < ARRAY_SIZE(m->chans)) {
				struct vgpu_guest_chan *pch = &m->chans[wait_ci];
				bool owns = (pch->active && pch->shadow &&
					     pch->submit.incarnation == wait_incarnation &&
					     pch->pending_submit_seq == this_seq);
				bool canceled = pch->pending_submit_canceled ||
						(m->dma_unmap_gen != pre_dma_gen);

				tk.required_mirror_epoch = m->mirror_epoch;
				tk.pre_sync_ok = (pre_rc == 0 && !m->mmu_flush_pending) ? 1u : 0u;
				if (owns && !canceled && pre_rc == 0 && !m->mmu_flush_pending &&
				    pch->token_bound && pch->work_token == host_tok)
					committed = mdev_shadow_commit_and_ring_locked(m, pch, &tk, &sum,
										       guest_gp_put, batch_pb_ext_base,
										       host_tok, &overlay_seq, true);
				if (committed && pch->shadow->ex_next.hit)
					wait_trusted = true;
				if (committed) {
					pch->pending_submit_seq = 0ULL;
					pch->pending_submit_canceled = false;
				} else if (owns) {
					pr_warn_ratelimited("vgpu_rs[vm%u]: DIAG shadow DROP presync ho=0x%x last=%u put=%u rc=%d canceled=%d\n",
							    m->vm_id, pch->ho, pch->last_gp_put,
							    guest_gp_put, pre_rc, canceled);
					(void)vgpu_ce_shadow_abort_unpublished_v1(pch->shadow->ring);
					pch->shadow->staged_valid = false;
					if (injected_unmap) {
						u32 post_hw_put = 0, post_leases = 0, post_pb_used = 0;
						struct vgpu_ce_shadow_stats st_post;
						if (pch->shadow->hw_userd_cpu)
							post_hw_put = READ_ONCE(((const u32 *)pch->shadow->hw_userd_cpu)[0x8c / 4]);
						if (pch->shadow->ring &&
						    vgpu_ce_shadow_stats_v1(pch->shadow->ring, &st_post) == VGPU_OK) {
							post_leases = st_post.lease_count;
							post_pb_used = st_post.pb_used_dw;
						}
						vgpu_fault_note_unmap_prep_abort(post_hw_put - pre_hw_put,
										 post_leases - pre_leases,
										 post_pb_used);
					}
					if (overlay_seq) {
						hold_pending = true;
					} else {
						pch->pending_submit_seq = 0ULL;
						pch->pending_submit_canceled = false;
					}
				}
			}
			mutex_unlock(&m->chan_lock);

			if (!committed && overlay_seq) {
				int ev_rc;
				mdev_detach_ce_pre_overlays(m, overlay_seq);
				overlay_seq = 0ULL;
				ev_rc = mdev_sync_all_vas(m);
				if (ev_rc != 0) {
					mutex_lock(&m->chan_lock);
					if (m->rel_fsm)
						(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
					m->teardown_quarantined = true;
					mutex_unlock(&m->chan_lock);
				}
				if (hold_pending) {
					mutex_lock(&m->chan_lock);
					if (wait_ci < ARRAY_SIZE(m->chans) &&
					    m->chans[wait_ci].pending_submit_seq == this_seq) {
						m->chans[wait_ci].pending_submit_seq = 0ULL;
						m->chans[wait_ci].pending_submit_canceled = false;
					}
					mutex_unlock(&m->chan_lock);
				}
			}
		}

		if (is_cut)
			wait_trusted = true; /* the rest needs what this part writes */
		/* Trusted completion wait for PT / physical CE batches (reads ONLY host comp_cpu). */
		if (committed && wait_trusted) {
			bool done = false;
			u32 polls;

			for (polls = 0; polls < 4000u && !fatal_signal_pending(current); polls++) {
				u64 cseq = 0;
				mutex_lock(&m->chan_lock);
				if (wait_ci < ARRAY_SIZE(m->chans) &&
				    m->chans[wait_ci].active &&
				    m->chans[wait_ci].shadow &&
				    m->chans[wait_ci].submit.incarnation == wait_incarnation) {
					cseq = vgpu_ce_shadow_read_completed_seq(m->chans[wait_ci].shadow);
					if (cseq >= this_seq) {
						(void)mdev_reap_shadow_chan_locked(m, &m->chans[wait_ci]);
						done = true;
					}
				} else {
					done = true;
				}
				mutex_unlock(&m->chan_lock);
				if (done)
					break;
				if (polls < 40u)
					udelay(10);
				else
					usleep_range(50, 150);
			}

			if (done) {
				mdev_complete_ce_reconcile(m, wait_ci, wait_incarnation,
							   this_seq, wait_unapplied_pt);
			} else {
				/* Timeout after publication: NEVER abort or reclaim lease!
				 * Retain lease until trusted completion or confirmed isolation. */
				u32 ip0 = 0, ip1 = 0, hgg = 0, hgp = 0;
				u64 d3 = 0, d2 = 0, d1 = 0, d0 = 0, pt0 = 0;
				mutex_lock(&m->chan_lock);
				if (wait_ci < ARRAY_SIZE(m->chans) && m->chans[wait_ci].shadow) {
					struct vgpu_ce_shadow_chan *dsc = m->chans[wait_ci].shadow;
					if (dsc->hw_inst_cpu) {
						ip0 = get_unaligned_le32((const u8 *)dsc->hw_inst_cpu + 0x200u);
						ip1 = get_unaligned_le32((const u8 *)dsc->hw_inst_cpu + 0x204u);
					}
					if (dsc->hw_userd_cpu) {
						hgg = READ_ONCE(((const u32 *)dsc->hw_userd_cpu)[0x88 / 4]);
						hgp = READ_ONCE(((const u32 *)dsc->hw_userd_cpu)[0x8c / 4]);
					}
					if (dsc->priv_pd3_cpu) d3 = dsc->priv_pd3_cpu[0];
					if (dsc->priv_pd2_cpu) d2 = dsc->priv_pd2_cpu[3];
					if (dsc->priv_pd1_cpu) d1 = dsc->priv_pd1_cpu[511];
					if (dsc->priv_pd0_cpu && dsc->slot < VGPU_CE_SHADOW_SLOT_COUNT)
						d0 = dsc->priv_pd0_cpu[dsc->slot * 2u + 1u];
					if (dsc->priv_pt_cpu)  pt0 = dsc->priv_pt_cpu[0];
					mdev_diag_dump_stuck_shadow(m, dsc, hgg, hgp, &m->chans[wait_ci]);
				}
				mdev_diag_all_chan_progress(m);
				mutex_unlock(&m->chan_lock);
				{
					static bool chans_dumped;

					if (!chans_dumped) {
						chans_dumped = true;
						mdev_dump_active_chans(m);
						mdev_diag_hw_runlists(m);
					}
				}
				pr_warn_ratelimited("vgpu_rs[vm%u]: shadow CE seq=%llu completion timeout — retaining lease (ipdb=%08x:%08x gp=%u/%u pd=%llx/%llx/%llx/%llx/%llx)\n",
						    m->vm_id, this_seq, ip1, ip0, hgg, hgp, d3, d2, d1, d0, pt0);
			}
		}

		/* Service any latched second doorbell that arrived while pending_submit_seq
		 * was held so no producer advance is ever lost (Astra PR #4 Round-2/3 #9).
		 * If the bounded inline rescan budget (64) is reached with demand still
		 * latched, serialize schedule_work() with rescan_work_stop under chan_lock
		 * so close/remove cancel_work_sync() can never race a late requeue
		 * (Astra PR #4 Round-4 #3). */
		{
			bool do_rescan = false;

			mutex_lock(&m->chan_lock);
			if (mdev_hw_admitted_locked(m) &&
			    !READ_ONCE(m->rescan_work_stop) &&
			    wait_ci < ARRAY_SIZE(m->chans) &&
			    m->chans[wait_ci].active &&
			    m->chans[wait_ci].submit.incarnation == wait_incarnation &&
			    m->chans[wait_ci].pending_submit_seq == 0ULL &&
			    m->chans[wait_ci].rescan_requested) {
				if (rescan_rounds < 64u) {
					m->chans[wait_ci].rescan_requested = false;
					do_rescan = true;
					rescan_rounds++;
				} else {
					schedule_work(&m->shadow_rescan_work);
				}
			}
			mutex_unlock(&m->chan_lock);
			if (is_cut && committed) {
				/* The rest of the ring is still ours to submit. */
				ce_split_cuts++;
				ce_split_us += (ktime_get_ns() - cut_t0) / 1000u;
				cut_inc = wait_incarnation;
				cut_seq = this_seq;
				do_rescan = true;
			}
			if (do_rescan)
				continue;
		}
		return;
	}
}

void mdev_shadow_rescan_work_fn(struct work_struct *work)
{
	struct vgpu_rs_mdev *m = container_of(work, struct vgpu_rs_mdev, shadow_rescan_work);
	u32 ci;

	for (ci = 0; ci < ARRAY_SIZE(m->chans); ci++) {
		u32 tok = 0u;
		bool do_rescan = false;
		u64 inc = 0ULL;
		u64 gen = 0ULL;

		mutex_lock(&m->chan_lock);
		if (READ_ONCE(m->rescan_work_stop) || !mdev_hw_admitted_locked(m)) {
			mutex_unlock(&m->chan_lock);
			return;
		}
		if (m->chans[ci].active &&
		    m->chans[ci].shadow &&
		    m->chans[ci].submit.lifecycle == VGPU_CHAN_LC_ACTIVE &&
		    m->chans[ci].pending_submit_seq == 0ULL &&
		    m->chans[ci].rescan_requested) {
			m->chans[ci].rescan_requested = false;
			if (m->chans[ci].token_bound) {
				tok = m->chans[ci].work_token;
				inc = m->chans[ci].submit.incarnation;
				gen = m->generation;
				do_rescan = true;
				/* Account background rescan in active_doorbells BEFORE dropping
				 * chan_lock so teardown and PF-stop drains always wait for it
				 * (Astra PR #4 Round-4 #3). */
				m->active_doorbells++;
			}
		}
		mutex_unlock(&m->chan_lock);

		if (do_rescan) {
			bool sync_ok = true;

			if (mdev_bar1_needs_sync(m) && mdev_sync_bar1_hw(m) != 0)
				sync_ok = false;
			if (sync_ok && READ_ONCE(m->ce_reconcile_pending) != 0u)
				wait_event_timeout(m->reconcile_wq,
						   READ_ONCE(m->ce_reconcile_pending) == 0u,
						   msecs_to_jiffies(2000));
			if (sync_ok) {
				mdev_mark_bar1_mapped_pts_dirty(m);
				if (mdev_sync_all_vas(m) != 0)
					sync_ok = false;
			}
			if (sync_ok)
				mdev_handle_shadow_ce_doorbell(m, tok, true, ci, inc, gen);

			mutex_lock(&m->chan_lock);
			if (m->active_doorbells > 0u)
				m->active_doorbells--;
			if (m->active_doorbells == 0u)
				wake_up_all(&m->doorbell_wq);
			mutex_unlock(&m->chan_lock);
		}
	}
}

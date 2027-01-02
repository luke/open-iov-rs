//! Deterministic, zero-dependency property and fuzz-style verification suites
//! for `vgpu_mdev_handle_rpc_v2`, `VgpuSetPdTable`, and `VgpuRpcAdmission`.
//!
//! Adds 0 bytes to shipping `libvgpu_staticlib.a` / `vgpu_rs.ko` (compiled only
//! under `cargo test`). Every run uses fixed SplitMix64 seeds so CI failures are
//! 100% deterministic and reproducible.

#![allow(
    unsafe_code,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::doc_markdown,
    clippy::indexing_slicing,
    clippy::items_after_statements,
    clippy::multiple_unsafe_ops_per_block,
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::undocumented_unsafe_blocks,
    clippy::unwrap_used
)]

use core::ffi::c_void;
use core::mem::MaybeUninit;
use core::ptr;

use vgpu_ffi::{
    VGPU_CHIP_PROFILE_AD102_RTX4090, VGPU_CHIP_PROFILE_GA102_RTX3090,
    VGPU_CHIP_PROFILE_GB10_DGX_SPARK, VGPU_CHIP_PROFILE_GB202_RTX5090, VGPU_ERR_BUF_TOO_SMALL,
    VGPU_ERR_DENIED, VGPU_ERR_INVAL, VGPU_OK, VGPU_SET_PD_COMMITTED, VGPU_SET_PD_REJECTED_CLOSED,
    VGPU_SET_PD_REJECTED_ROOT_UNMAPPED, VgpuChanAllocCommitC, VgpuPromoteEntryMetaC,
    VgpuRpcAdmStatusC, VgpuRpcAdmission, VgpuRpcMedOpsC, VgpuRpcUntrackedC, VgpuRpcVmCfgC,
    VgpuSetPdSlotC, VgpuSetPdTable, VgpuVasReserveLevelC, vgpu_mdev_handle_rpc_v2,
    vgpu_rpc_adm_begin_alloc, vgpu_rpc_adm_begin_ctrl, vgpu_rpc_adm_begin_free,
    vgpu_rpc_adm_begin_pd, vgpu_rpc_adm_clear_untracked, vgpu_rpc_adm_end_alloc,
    vgpu_rpc_adm_end_ctrl, vgpu_rpc_adm_end_free, vgpu_rpc_adm_end_pd, vgpu_rpc_adm_get_untracked,
    vgpu_rpc_adm_init, vgpu_rpc_adm_note_ambiguous, vgpu_rpc_adm_quarantine,
    vgpu_rpc_adm_reconcile_untracked, vgpu_rpc_adm_reset, vgpu_rpc_adm_set_unmap_inval,
    vgpu_rpc_adm_status, vgpu_set_pd_abort_prep, vgpu_set_pd_begin_prep, vgpu_set_pd_capacity,
    vgpu_set_pd_commit, vgpu_set_pd_find_by_root, vgpu_set_pd_get, vgpu_set_pd_init,
    vgpu_set_pd_note_dma_unmap, vgpu_set_pd_purge_object, vgpu_set_pd_purge_root,
    vgpu_set_pd_quarantine, vgpu_set_pd_reset, vgpu_set_pd_unset, vgpu_set_pd_update_mirror_dma,
};

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }

    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) != 0
    }
}

#[derive(Default)]
struct FuzzRpcMock {
    owned_root: u32,
    raw_calls: u32,
    last_raw_fn: u32,
    last_reply_res: u32,
    last_reply_inner: u32,
    pre_protect_ok: u32,
    pd_commit_rc: i32,
    raw_rc: i32,
    raw_res: u32,
    raw_rlen_override: Option<usize>,
    commit_chan_calls: u32,
    rollback_inst_calls: u32,
}

unsafe extern "C" fn fuzz_post(
    ctx: *mut c_void,
    _fn_num: u32,
    res: u32,
    _seq: u32,
    payload: *const u8,
    len: usize,
) {
    let m = unsafe { &mut *ctx.cast::<FuzzRpcMock>() };
    m.last_reply_res = res;
    m.last_reply_inner = if !payload.is_null() && len >= 16 {
        let s = unsafe { core::slice::from_raw_parts(payload, len) };
        u32::from_le_bytes([s[12], s[13], s[14], s[15]])
    } else {
        0xdead
    };
}

unsafe extern "C" fn fuzz_raw(
    ctx: *mut c_void,
    fn_num: u32,
    req: *const u8,
    rlen: usize,
    rsp: *mut u8,
    cap: usize,
    out_res: *mut u32,
    out_rlen: *mut usize,
) -> i32 {
    let m = unsafe { &mut *ctx.cast::<FuzzRpcMock>() };
    m.raw_calls = m.raw_calls.saturating_add(1);
    m.last_raw_fn = fn_num;
    if m.raw_rc != 0 {
        return m.raw_rc;
    }
    let n = m.raw_rlen_override.unwrap_or(rlen).min(cap);
    unsafe {
        if n <= rlen {
            ptr::copy_nonoverlapping(req, rsp, n);
        } else {
            ptr::write_bytes(rsp, 0, n);
            ptr::copy_nonoverlapping(req, rsp, rlen.min(n));
        }
        *out_res = m.raw_res;
        *out_rlen = n;
    }
    0
}

extern "C" fn fuzz_snap(_: *mut c_void, _: *mut u8, _: usize, _: *mut usize) -> i32 {
    -5
}

unsafe extern "C" fn fuzz_remap_root(ctx: *mut c_void, h: u32) -> u32 {
    let m = unsafe { &*ctx.cast::<FuzzRpcMock>() };
    if h != 0 && h == m.owned_root {
        0xc1a1_0001
    } else {
        0
    }
}

extern "C" fn fuzz_remap_obj(_: *mut c_void, h: u32) -> u32 {
    h
}

extern "C" fn fuzz_zero(_: *mut c_void, _: u32) -> u32 {
    0
}

extern "C" fn fuzz_pin(_: *mut c_void, gpa: u64, out: *mut u64) -> i32 {
    if gpa == 0 || (gpa & 0xfff) != 0 || gpa > 0x4000_0000 {
        return -14;
    }
    unsafe {
        *out = 0x2_0000_0000u64.wrapping_add(gpa);
    }
    0
}

extern "C" fn fuzz_pin_c(_: *mut c_void, gpa: u64, sz: u64, out: *mut u64) -> i32 {
    if gpa == 0 || sz == 0 || (gpa & 0xfff) != 0 || gpa > 0x4000_0000 {
        return -14;
    }
    unsafe {
        *out = 0x3_0000_0000u64.wrapping_add(gpa);
    }
    0
}

extern "C" fn fuzz_insts(_: *mut c_void, _: *mut u64, _: u32) -> u32 {
    0
}

extern "C" fn fuzz_bar(_: *mut c_void, _: u32, _: u64, _: u64) {}
extern "C" fn fuzz_bool1(_: *mut c_void) -> u32 {
    1
}
extern "C" fn fuzz_void0(_: *mut c_void) {}
extern "C" fn fuzz_root_c(_: *mut c_void, _: u32, _: u32, _: u32) -> u32 {
    1
}
unsafe extern "C" fn fuzz_chan_c(ctx: *mut c_void, _: *const VgpuChanAllocCommitC) {
    let m = unsafe { &mut *ctx.cast::<FuzzRpcMock>() };
    m.commit_chan_calls = m.commit_chan_calls.saturating_add(1);
}
extern "C" fn fuzz_quad(_: *mut c_void, _: u32, _: u32, _: u32, _: u32) {}
extern "C" fn fuzz_eng_pre(_: *mut c_void, _: u32, _: u32, _: u32, _: u32) -> u32 {
    0
}
extern "C" fn fuzz_sgl_fin(_: *mut c_void, _: u32, _: u32, _: u32) {}
extern "C" fn fuzz_vas(
    _: *mut c_void,
    _: u64,
    _: *mut VgpuVasReserveLevelC,
    _: u32,
) -> u32 {
    0
}
extern "C" fn fuzz_gtry(_: *mut c_void, _: u32, _: *const VgpuPromoteEntryMetaC, _: u32) -> u32 {
    0
}
extern "C" fn fuzz_grec(
    _: *mut c_void,
    _: u16,
    _: u32,
    _: u64,
    _: u64,
    _: u64,
    _: *mut u64,
) -> i32 {
    -5
}
extern "C" fn fuzz_void1(_: *mut c_void, _: u32) {}
extern "C" fn fuzz_bind(_: *mut c_void, _: u32, _: u32, _: u32, _: *mut u32) -> u32 {
    0
}
extern "C" fn fuzz_pair_b(_: *mut c_void, _: u32, _: u32) -> u32 {
    0
}
extern "C" fn fuzz_pair_v(_: *mut c_void, _: u32, _: u32) {}
unsafe extern "C" fn fuzz_pd_p(
    _: *mut c_void,
    _: u32,
    _: u32,
    gpa: u64,
    _: u32,
    out_slot: *mut i32,
    out_dma: *mut u64,
) -> i32 {
    if gpa == 0 || (gpa & 0xfff) != 0 {
        return -22;
    }
    unsafe {
        *out_slot = 0;
        *out_dma = 0x5_0000_0000;
    }
    0
}
unsafe extern "C" fn fuzz_pd_c(
    ctx: *mut c_void,
    _: i32,
    _: u32,
    _: u32,
    _: u32,
    _: u64,
    _: u32,
    _: u64,
) -> i32 {
    let m = unsafe { &*ctx.cast::<FuzzRpcMock>() };
    m.pd_commit_rc
}
unsafe extern "C" fn fuzz_pre_prot(ctx: *mut c_void, _: u64) -> u32 {
    let m = unsafe { &*ctx.cast::<FuzzRpcMock>() };
    m.pre_protect_ok
}
unsafe extern "C" fn fuzz_rollback(ctx: *mut c_void, _: u64, _: u32) {
    let m = unsafe { &mut *ctx.cast::<FuzzRpcMock>() };
    m.rollback_inst_calls = m.rollback_inst_calls.saturating_add(1);
}

#[test]
fn fuzz_mdev_handle_rpc_v2_adversarial_corpus() {
    let mut rng = SplitMix64::new(0x0110_f00d_cafe_babe);
    let profiles = [
        VGPU_CHIP_PROFILE_GA102_RTX3090,
        VGPU_CHIP_PROFILE_AD102_RTX4090,
        VGPU_CHIP_PROFILE_GB202_RTX5090,
        VGPU_CHIP_PROFILE_GB10_DGX_SPARK,
    ];
    let fns = [1u32, 4, 10, 21, 47, 54, 65, 66, 70, 72, 73, 76, 79, 82, 103, 228, 255];

    let mut mock = FuzzRpcMock {
        owned_root: 0xc1d0_0001,
        pre_protect_ok: 1,
        ..FuzzRpcMock::default()
    };
    let ops = VgpuRpcMedOpsC {
        ctx: (&raw mut mock).cast::<c_void>(),
        post_reply: Some(fuzz_post),
        host_raw_rpc: Some(fuzz_raw),
        copy_static_info_snapshot: Some(fuzz_snap),
        remap_handle_in: Some(fuzz_remap_obj),
        is_internal_handle: Some(fuzz_zero),
        pin_gpa: Some(fuzz_pin),
        pin_contig_or_dma: Some(fuzz_pin_c),
        snapshot_insts: Some(fuzz_insts),
        on_update_bar_pde: Some(fuzz_bar),
        on_unload_guest: Some(fuzz_bool1),
        alloc_root_has_slot: Some(fuzz_bool1),
        alloc_root_commit: Some(fuzz_root_c),
        alloc_chan_has_slot: Some(fuzz_bool1),
        alloc_chan_commit: Some(fuzz_chan_c),
        alloc_tsg_commit: Some(fuzz_quad),
        alloc_engine_pre: Some(fuzz_eng_pre),
        alloc_engine_post: Some(fuzz_quad),
        ctrl_singleton_acquire: Some(fuzz_zero),
        ctrl_singleton_finish: Some(fuzz_sgl_fin),
        ctrl_vas_copy_reserved_pdes: Some(fuzz_vas),
        ctrl_golden_promote_try: Some(fuzz_gtry),
        ctrl_golden_promote_record: Some(fuzz_grec),
        ctrl_golden_promote_abort: Some(fuzz_void1),
        ctrl_sync_vas: Some(fuzz_void1),
        ctrl_query_unbound_tokens: Some(fuzz_void0),
        ctrl_bind_work_token: Some(fuzz_bind),
        free_check_emul_golden: Some(fuzz_pair_b),
        free_commit: Some(fuzz_quad),
        set_pd_prepare_and_mirror: Some(fuzz_pd_p),
        set_pd_commit: Some(fuzz_pd_c),
        unset_pd_commit: Some(fuzz_pair_v),
        alloc_chan_prep_shadow: None,
        alloc_chan_abort_shadow: None,
        is_shadowed_chan: None,
        lookup_tsg_eng_type: None,
        alloc_tsg_has_slot: None,
        alloc_host_inst: None,
        remap_root_client_in: Some(fuzz_remap_root),
        alloc_chan_pre_protect_inst: Some(fuzz_pre_prot),
        alloc_chan_rollback_inst: Some(fuzz_rollback),
    };

    let mut req = [0u8; 512];
    let mut tx = [0u8; 512];
    let mut rsp = [0u8; 512];
    let mut insts = [0u64; 256];

    // 1. 4,000 arbitrary mutated frames across all profiles & RPC functions:
    //    must never panic, crash, or leak through denied raw functions.
    for iter in 0u32..4000 {
        let profile_id = profiles[rng.next_usize(profiles.len())];
        let fn_num = if rng.next_usize(5) == 0 {
            rng.next_u32() % 300
        } else {
            fns[rng.next_usize(fns.len())]
        };
        let rlen = rng.next_usize(req.len());
        for b in &mut req[..rlen] {
            *b = rng.next_u32() as u8;
        }
        // Half the time use a valid owned root handle so deeper validation logic is hit.
        if rlen >= 4 && rng.next_bool() {
            req[0..4].copy_from_slice(&mock.owned_root.to_le_bytes());
        }
        mock.raw_calls = 0;
        mock.pre_protect_ok = u32::from(rng.next_bool());
        mock.pd_commit_rc = if rng.next_bool() { 0 } else { -5 };
        mock.raw_rc = if rng.next_usize(4) == 0 { -5 } else { 0 };
        mock.raw_res = if rng.next_usize(4) == 0 { 0x1f } else { 0 };
        mock.raw_rlen_override = if rng.next_usize(5) == 0 {
            Some(rng.next_usize(64))
        } else {
            None
        };

        let cfg = VgpuRpcVmCfgC {
            vm_id: 1,
            handle_prefix: 0xc1a1_0000,
            slice_base: 0x1000_0000,
            slice_size: 0x0800_0000,
            guest_bar1_bytes: 0x1000_0000,
            rusd_dma: 0x4_0000_0000,
            has_rusd: 1,
            profile_id,
            gb10b_carveout_seen: 1,
            reserved: 0,
        };
        let rc = unsafe {
            vgpu_mdev_handle_rpc_v2(
                &raw const cfg,
                &raw const ops,
                None,
                insts.as_mut_ptr(),
                256,
                fn_num,
                iter,
                req.as_ptr(),
                rlen,
                tx.as_mut_ptr(),
                tx.len(),
                rsp.as_mut_ptr(),
                rsp.len(),
            )
        };
        assert_eq!(rc, VGPU_OK);

        // Hard security invariant: raw fn=66 and fn=82 must NEVER reach host firmware.
        if fn_num == 66 || fn_num == 82 {
            assert_eq!(mock.raw_calls, 0, "denied raw fn={fn_num} reached firmware");
            assert_eq!(mock.last_reply_res, 0x56);
        }
    }

    // 2. Targeted property: 500 forged/unowned root handles NEVER reach firmware on
    //    GSP_RM_CONTROL, FREE, DUP_OBJECT, SET_PAGE_DIR, or UNSET_PAGE_DIR.
    mock.raw_rc = 0;
    mock.raw_res = 0;
    mock.raw_rlen_override = None;
    let cfg = VgpuRpcVmCfgC {
        vm_id: 1,
        handle_prefix: 0xc1a1_0000,
        slice_base: 0x1000_0000,
        slice_size: 0x0800_0000,
        guest_bar1_bytes: 0x1000_0000,
        rusd_dma: 0,
        has_rusd: 0,
        profile_id: VGPU_CHIP_PROFILE_GB202_RTX5090,
        gb10b_carveout_seen: 0,
        reserved: 0,
    };
    for iter in 0u32..500 {
        let forged_root = match iter % 4 {
            0 => 0xc1d0_0002u32.wrapping_add(iter),
            1 => 0xc200_0000u32 | (iter & 0xffff),
            2 => 0xc1a2_0001u32, // sibling VM2's host prefix
            _ => rng.next_u32() | 1,
        };
        if forged_root == mock.owned_root {
            continue;
        }
        for &fn_num in &[10u32, 21, 54, 76, 79] {
            req[..64].fill(0);
            req[0..4].copy_from_slice(&forged_root.to_le_bytes());
            req[4..8].copy_from_slice(&0x0080_0001u32.to_le_bytes());
            req[8..12].copy_from_slice(&0x2080_0101u32.to_le_bytes());
            req[12..16].copy_from_slice(&forged_root.to_le_bytes());
            req[16..20].copy_from_slice(&0x2000_0000u32.to_le_bytes());
            req[28..32].copy_from_slice(&0x09u32.to_le_bytes());
            mock.raw_calls = 0;
            let rc = unsafe {
                vgpu_mdev_handle_rpc_v2(
                    &raw const cfg,
                    &raw const ops,
                    None,
                    insts.as_mut_ptr(),
                    256,
                    fn_num,
                    iter,
                    req.as_ptr(),
                    64,
                    tx.as_mut_ptr(),
                    tx.len(),
                    rsp.as_mut_ptr(),
                    rsp.len(),
                )
            };
            assert_eq!(rc, VGPU_OK);
            assert_eq!(
                mock.raw_calls, 0,
                "forged root 0x{forged_root:08x} leaked to firmware on fn={fn_num}"
            );
            assert_ne!(mock.last_reply_res, 0);
        }
    }
}

#[test]
fn fuzz_set_pd_table_and_rpc_admission_model_check() {
    let mut rng = SplitMix64::new(0x5e7d_ad01_2027_0001);
    let cap = vgpu_set_pd_capacity() as usize;
    assert_eq!(cap, 64);

    // Independent reference model for SetPdTable.
    #[derive(Clone, Copy, Default)]
    struct RefSlot {
        active: bool,
        is_sys: bool,
        hc: u32,
        hd: u32,
        hvas: u32,
        gpa: u64,
        mirror_dma: u64,
    }
    #[derive(Clone, Copy, Default)]
    struct RefPrep {
        valid: bool,
        is_sys: bool,
        unmapped: bool,
        slot_idx: usize,
        gpa: u64,
    }
    let mut ref_slots = [RefSlot::default(); 64];
    let mut ref_prep = RefPrep::default();
    let mut ref_pd_quar = false;

    let mut pd_raw = MaybeUninit::<VgpuSetPdTable>::zeroed();
    let pd = pd_raw.as_mut_ptr();
    unsafe {
        assert_eq!(vgpu_set_pd_init(pd), VGPU_OK);
    }

    let page_overlaps = |gpa: u64, lo: u64, hi: u64| -> bool {
        lo < hi && gpa < hi && u128::from(gpa) + 0x1000u128 > u128::from(lo)
    };

    for _ in 0..5000 {
        let op = rng.next_usize(10);
        let hc = (rng.next_u32() % 4) + 1;
        let hd = (rng.next_u32() % 4) + 10;
        let hvas = (rng.next_u32() % 6) + 100;
        let gpa = ((rng.next_u64() % 16) + 1) * 0x1000;
        let is_sys = rng.next_bool();
        let adm_open = rng.next_usize(5) != 0;

        unsafe {
            match op {
                0 | 1 => {
                    // begin_prep
                    let mut got_slot = -1i32;
                    let rc = vgpu_set_pd_begin_prep(
                        pd,
                        u32::from(adm_open),
                        hc,
                        hvas,
                        gpa,
                        u32::from(is_sys),
                        &raw mut got_slot,
                    );
                    ref_prep = RefPrep::default();
                    let expected = if ref_pd_quar || !adm_open {
                        None
                    } else if let Some(i) = ref_slots
                        .iter()
                        .position(|s| s.active && s.hc == hc && s.hvas == hvas)
                    {
                        Some(i)
                    } else {
                        ref_slots.iter().position(|s| !s.active)
                    };
                    match expected {
                        Some(idx) => {
                            assert_eq!(rc, VGPU_OK);
                            assert_eq!(got_slot, i32::try_from(idx).unwrap());
                            ref_prep = RefPrep {
                                valid: true,
                                is_sys,
                                unmapped: false,
                                slot_idx: idx,
                                gpa,
                            };
                        }
                        None => {
                            assert_ne!(rc, VGPU_OK);
                        }
                    }
                }
                2 => {
                    // note_dma_unmap
                    let lo = ((rng.next_u64() % 16) + 1) * 0x1000;
                    let hi = lo + ((rng.next_u64() % 4) + 1) * 0x1000;
                    let got = vgpu_set_pd_note_dma_unmap(pd, lo, hi);
                    let mut exp = 0u32;
                    for s in &mut ref_slots {
                        if s.active && s.is_sys && page_overlaps(s.gpa, lo, hi) {
                            s.active = false;
                            exp += 1;
                        }
                    }
                    if ref_prep.valid && ref_prep.is_sys && page_overlaps(ref_prep.gpa, lo, hi) {
                        ref_prep.unmapped = true;
                    }
                    assert_eq!(got, exp);
                }
                3 | 4 => {
                    // commit (mostly using ref_prep parameters, occasionally mismatched)
                    let use_staged = ref_prep.valid && rng.next_usize(4) != 0;
                    let c_slot = if use_staged {
                        i32::try_from(ref_prep.slot_idx).unwrap()
                    } else {
                        (rng.next_u32() % 68) as i32 - 2
                    };
                    let c_gpa = if use_staged { ref_prep.gpa } else { gpa };
                    let c_sys = if use_staged { ref_prep.is_sys } else { is_sys };
                    let mdma = 0x4_0000_0000 + c_gpa;
                    let got = vgpu_set_pd_commit(
                        pd,
                        u32::from(adm_open),
                        c_slot,
                        hc,
                        hd,
                        hvas,
                        c_gpa,
                        u32::from(c_sys),
                        mdma,
                    );
                    let exp = if ref_pd_quar
                        || !adm_open
                        || !ref_prep.valid
                        || c_slot < 0
                        || (c_slot as usize) >= cap
                        || ref_prep.slot_idx != (c_slot as usize)
                        || ref_prep.gpa != c_gpa
                        || ref_prep.is_sys != c_sys
                    {
                        ref_prep = RefPrep::default();
                        VGPU_SET_PD_REJECTED_CLOSED
                    } else if c_sys && ref_prep.unmapped {
                        ref_slots[c_slot as usize].active = false;
                        ref_prep = RefPrep::default();
                        VGPU_SET_PD_REJECTED_ROOT_UNMAPPED
                    } else {
                        let idx = c_slot as usize;
                        ref_prep = RefPrep::default();
                        for (i, s) in ref_slots.iter_mut().enumerate() {
                            if i != idx && s.active && s.hc == hc && s.hvas == hvas {
                                s.active = false;
                            }
                        }
                        ref_slots[idx] = RefSlot {
                            active: true,
                            is_sys: c_sys,
                            hc,
                            hd,
                            hvas,
                            gpa: c_gpa,
                            mirror_dma: mdma,
                        };
                        VGPU_SET_PD_COMMITTED
                    };
                    assert_eq!(got, exp);
                }
                5 => {
                    assert_eq!(vgpu_set_pd_unset(pd, hc, hvas), VGPU_OK);
                    for s in &mut ref_slots {
                        if s.active && s.hc == hc && s.hvas == hvas {
                            s.active = false;
                        }
                    }
                }
                6 => {
                    assert_eq!(vgpu_set_pd_purge_root(pd, hc), VGPU_OK);
                    for s in &mut ref_slots {
                        if s.active && s.hc == hc {
                            s.active = false;
                        }
                    }
                }
                7 => {
                    let ho = if rng.next_bool() { hvas } else { hd };
                    assert_eq!(vgpu_set_pd_purge_object(pd, hc, ho), VGPU_OK);
                    for s in &mut ref_slots {
                        if s.active && s.hc == hc && (s.hvas == ho || s.hd == ho) {
                            s.active = false;
                        }
                    }
                }
                8 => {
                    assert_eq!(vgpu_set_pd_abort_prep(pd), VGPU_OK);
                    ref_prep = RefPrep::default();
                }
                _ => {
                    if rng.next_bool() {
                        assert_eq!(vgpu_set_pd_quarantine(pd), VGPU_OK);
                        ref_pd_quar = true;
                        ref_prep = RefPrep::default();
                        ref_slots = [RefSlot::default(); 64];
                    } else {
                        assert_eq!(vgpu_set_pd_reset(pd), VGPU_OK);
                        ref_pd_quar = false;
                        ref_prep = RefPrep::default();
                        ref_slots = [RefSlot::default(); 64];
                    }
                }
            }
        }
    }

    // Spot-check final SetPdTable parity against reference model across all 64 slots.
    for (i, rs) in ref_slots.iter().enumerate() {
        let mut got = VgpuSetPdSlotC::default();
        let active = unsafe { vgpu_set_pd_get(pd, i as u32, &raw mut got) };
        if rs.active {
            assert_eq!(active, 1);
            assert_eq!(got.hc, rs.hc);
            assert_eq!(got.hd, rs.hd);
            assert_eq!(got.hvas, rs.hvas);
            assert_eq!(got.gpa, rs.gpa);
            assert_eq!(got.is_sys, u32::from(rs.is_sys));
            assert_eq!(got.mirror_dma, rs.mirror_dma);
            assert!(unsafe { vgpu_set_pd_find_by_root(pd, rs.gpa, u32::from(rs.is_sys)) } >= 0);
            assert_eq!(
                unsafe { vgpu_set_pd_update_mirror_dma(pd, i as u32, rs.mirror_dma + 0x1000) },
                VGPU_OK
            );
        } else {
            assert_eq!(active, 0);
        }
    }

    // Explicit full-64-slot capacity boundary, duplicate-key reuse, and selective unmap (T-02).
    unsafe {
        assert_eq!(vgpu_set_pd_reset(pd), VGPU_OK);
        let mut s = -1i32;
        for i in 0..64u32 {
            let hc = 0x1000 + i;
            let hvas = 0x2000 + i;
            let gpa = 0x10_0000 + u64::from(i) * 0x2000;
            let is_sys = u32::from(i % 2 == 0);
            assert_eq!(vgpu_set_pd_begin_prep(pd, 1, hc, hvas, gpa, is_sys, &raw mut s), VGPU_OK);
            assert_eq!(s, i as i32);
            assert_eq!(
                vgpu_set_pd_commit(pd, 1, s, hc, 0x3000 + i, hvas, gpa, is_sys, 0x50_0000 + gpa),
                VGPU_SET_PD_COMMITTED
            );
        }
        // Table is full (64/64 active): new distinct key must be denied with -ENOSPC.
        assert_eq!(
            vgpu_set_pd_begin_prep(pd, 1, 0x9999, 0x8888, 0x90_0000, 1, &raw mut s),
            VGPU_ERR_BUF_TOO_SMALL
        );
        // Existing key (slot 10) must still reuse slot 10 cleanly.
        assert_eq!(
            vgpu_set_pd_begin_prep(pd, 1, 0x100a, 0x200a, 0x99_0000, 1, &raw mut s),
            VGPU_OK
        );
        assert_eq!(s, 10);
        assert_eq!(
            vgpu_set_pd_commit(pd, 1, s, 0x100a, 0x300a, 0x200a, 0x99_0000, 1, 0xaa_0000),
            VGPU_SET_PD_COMMITTED
        );
        // Selective unmap of [0x10_0000, 0x12_0000) covers indices 0..16 -> 8 even slots minus slot 10 (moved to 0x99_0000) = 7 SYS slots.
        assert_eq!(vgpu_set_pd_note_dma_unmap(pd, 0x10_0000, 0x12_0000), 7);
        let mut active_cnt = 0u32;
        for i in 0..64u32 {
            let mut got = VgpuSetPdSlotC::default();
            if vgpu_set_pd_get(pd, i, &raw mut got) == 1 {
                active_cnt += 1;
            }
        }
        assert_eq!(active_cnt, 57);
        assert_eq!(vgpu_set_pd_reset(pd), VGPU_OK);
    }

    // 5,000-step model check on VgpuRpcAdmission.
    let mut adm_raw = MaybeUninit::<VgpuRpcAdmission>::zeroed();
    let adm = adm_raw.as_mut_ptr();
    unsafe {
        assert_eq!(vgpu_rpc_adm_init(adm), VGPU_OK);
    }
    let mut cur_alloc_tx = 0u64;
    let mut cur_ctrl_tx = 0u64;
    let mut alloc_in = false;
    let mut ctrl_in = false;
    let mut free_in = false;
    let mut pd_in = false;
    let mut unmap_in = false;
    let mut quar = false;
    let mut ut_active = false;
    let mut ut_tx = 0u64;
    let mut ut_hc = 0u32;
    let mut ut_ho = 0u32;
    let mut seq = 0u64;

    for _ in 0..5000 {
        let adm_open = rng.next_usize(5) != 0;
        let op = rng.next_usize(14);
        unsafe {
            match op {
                0 => {
                    let mut tx = 0u64;
                    let rc = vgpu_rpc_adm_begin_alloc(adm, u32::from(adm_open), &raw mut tx);
                    if !quar && adm_open && !ut_active && !alloc_in {
                        assert_eq!(rc, VGPU_OK);
                        seq += 1;
                        assert_eq!(tx, seq);
                        alloc_in = true;
                        cur_alloc_tx = tx;
                    } else {
                        assert_eq!(rc, VGPU_ERR_DENIED);
                    }
                }
                1 => {
                    let try_tx = if rng.next_bool() {
                        cur_alloc_tx
                    } else {
                        cur_alloc_tx.wrapping_add(1)
                    };
                    let rc = vgpu_rpc_adm_end_alloc(adm, try_tx);
                    if alloc_in && try_tx == cur_alloc_tx {
                        assert_eq!(rc, VGPU_OK);
                        alloc_in = false;
                        cur_alloc_tx = 0;
                    } else {
                        assert_eq!(rc, VGPU_ERR_INVAL);
                    }
                }
                2 => {
                    let hc = (rng.next_u32() % 3) + 1;
                    let ho = (rng.next_u32() % 4) + 10;
                    let tx = if alloc_in { cur_alloc_tx } else { seq };
                    let rc = vgpu_rpc_adm_note_ambiguous(adm, tx, hc, 0xc1a1_0001, 5, ho);
                    if !ut_active && tx != 0 && tx <= seq {
                        assert_eq!(rc, VGPU_OK);
                        ut_active = true;
                        ut_tx = tx;
                        ut_hc = hc;
                        ut_ho = ho;
                    } else {
                        assert_eq!(rc, VGPU_ERR_DENIED);
                    }
                }
                3 => {
                    let by_tx = rng.next_bool();
                    let is_root = rng.next_bool();
                    let hc = (rng.next_u32() % 3) + 1;
                    let ho = (rng.next_u32() % 4) + 10;
                    let tx = if rng.next_bool() { ut_tx } else { seq + 1 };
                    let cleared = vgpu_rpc_adm_reconcile_untracked(
                        adm,
                        hc,
                        ho,
                        u32::from(is_root),
                        u32::from(by_tx),
                        tx,
                    );
                    let matched = ut_active
                        && if by_tx {
                            tx != 0 && tx == ut_tx
                        } else if is_root {
                            hc != 0 && hc == ut_hc
                        } else {
                            hc != 0 && ho != 0 && hc == ut_hc && ho == ut_ho
                        };
                    assert_eq!(cleared, u32::from(matched));
                    if matched {
                        ut_active = false;
                        ut_tx = 0;
                        ut_hc = 0;
                        ut_ho = 0;
                    }
                }
                4 => {
                    let mut tx = 0u64;
                    let rc = vgpu_rpc_adm_begin_ctrl(adm, u32::from(adm_open), &raw mut tx);
                    if !quar && adm_open && !ctrl_in {
                        assert_eq!(rc, VGPU_OK);
                        seq += 1;
                        assert_eq!(tx, seq);
                        ctrl_in = true;
                        cur_ctrl_tx = tx;
                    } else {
                        assert_eq!(rc, VGPU_ERR_DENIED);
                    }
                }
                5 => {
                    let rc = vgpu_rpc_adm_end_ctrl(adm, cur_ctrl_tx);
                    if ctrl_in {
                        assert_eq!(rc, VGPU_OK);
                        ctrl_in = false;
                        cur_ctrl_tx = 0;
                    } else {
                        assert_eq!(rc, VGPU_ERR_INVAL);
                    }
                }
                6 => {
                    let rc = vgpu_rpc_adm_begin_free(adm, u32::from(adm_open));
                    if !quar && adm_open && !unmap_in && !free_in {
                        assert_eq!(rc, VGPU_OK);
                        free_in = true;
                    } else {
                        assert_eq!(rc, VGPU_ERR_DENIED);
                    }
                }
                7 => {
                    assert_eq!(vgpu_rpc_adm_end_free(adm), VGPU_OK);
                    free_in = false;
                }
                8 => {
                    let rc = vgpu_rpc_adm_begin_pd(adm, u32::from(adm_open));
                    if !quar && adm_open && !pd_in {
                        assert_eq!(rc, VGPU_OK);
                        pd_in = true;
                    } else {
                        assert_eq!(rc, VGPU_ERR_DENIED);
                    }
                }
                9 => {
                    assert_eq!(vgpu_rpc_adm_end_pd(adm), VGPU_OK);
                    pd_in = false;
                }
                10 => {
                    let v = rng.next_bool();
                    assert_eq!(vgpu_rpc_adm_set_unmap_inval(adm, u32::from(v)), VGPU_OK);
                    unmap_in = v;
                }
                11 => {
                    assert_eq!(vgpu_rpc_adm_quarantine(adm), VGPU_OK);
                    quar = true;
                }
                12 => {
                    assert_eq!(vgpu_rpc_adm_clear_untracked(adm), VGPU_OK);
                    ut_active = false;
                    ut_tx = 0;
                    ut_hc = 0;
                    ut_ho = 0;
                }
                _ => {
                    let rc = vgpu_rpc_adm_reset(adm);
                    let drained = !alloc_in && !ctrl_in && !free_in && !pd_in && !unmap_in;
                    if drained {
                        assert_eq!(rc, VGPU_OK);
                        quar = false;
                        unmap_in = false;
                        ut_active = false;
                        ut_tx = 0;
                        ut_hc = 0;
                        ut_ho = 0;
                    } else {
                        assert_eq!(rc, VGPU_ERR_DENIED);
                    }
                }
            }
            let mut st = VgpuRpcAdmStatusC::default();
            assert_eq!(vgpu_rpc_adm_status(adm, &raw mut st), VGPU_OK);
            let drained = !alloc_in && !ctrl_in && !free_in && !pd_in;
            assert_eq!(st.all_drained, u32::from(drained));
            assert_eq!(st.alloc_inflight, u32::from(alloc_in));
            assert_eq!(st.ctrl_inflight, u32::from(ctrl_in));
            assert_eq!(st.free_inflight, u32::from(free_in));
            assert_eq!(st.pd_inflight, u32::from(pd_in));
            assert_eq!(st.untracked_active, u32::from(ut_active));
            assert_eq!(st.quarantined, u32::from(quar));
            assert_eq!(st.unmap_inval_active, u32::from(unmap_in));
            let mut ut = VgpuRpcUntrackedC::default();
            assert_eq!(vgpu_rpc_adm_get_untracked(adm, &raw mut ut), u32::from(ut_active));
            if ut_active {
                assert_eq!(ut.tx_id, ut_tx);
                assert_eq!(ut.guest_hc, ut_hc);
                assert_eq!(ut.ho, ut_ho);
            }
        }
    }
}

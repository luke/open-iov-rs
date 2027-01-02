//! Hostile-guest red-team regression harness exercising every hardened surface
//! across the real `vgpu-ffi` C ABI boundary while verifying zero regressions
//! for a concurrent healthy sibling VM (`VM2`).
//!
//! Adds 0 bytes to shipping `libvgpu_staticlib.a` / `vgpu_rs.ko` (compiled only
//! under `cargo test`).

#![allow(
    unsafe_code,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing,
    clippy::multiple_unsafe_ops_per_block,
    clippy::too_many_lines,
    clippy::undocumented_unsafe_blocks,
    clippy::unwrap_used
)]

use core::ffi::c_void;
use core::mem::MaybeUninit;
use core::ptr;

use vgpu_ffi::{
    VGPU_CHIP_PROFILE_GB202_RTX5090, VGPU_ERR_DENIED, VGPU_ERR_PRE_SUBMIT_CANCELED, VGPU_OK,
    VGPU_SET_PD_COMMITTED, VGPU_SET_PD_REJECTED_CLOSED, VGPU_SET_PD_REJECTED_ROOT_UNMAPPED,
    VgpuChanAllocCommitC, VgpuDoorbellTicket, VgpuPromoteEntryMetaC, VgpuRpcAdmission,
    VgpuRpcMedOpsC, VgpuRpcVmCfgC,
    VgpuSetPdTable, VgpuVasReserveLevelC, vgpu_chan_submit_begin_prepare,
    vgpu_chan_submit_commit_doorbell, vgpu_chan_submit_publish_active, vgpu_mdev_handle_rpc_v2,
    vgpu_rpc_adm_begin_alloc, vgpu_rpc_adm_begin_free, vgpu_rpc_adm_begin_pd,
    vgpu_rpc_adm_end_alloc, vgpu_rpc_adm_end_free, vgpu_rpc_adm_end_pd, vgpu_rpc_adm_init,
    vgpu_rpc_adm_note_ambiguous, vgpu_rpc_adm_quarantine, vgpu_rpc_adm_reconcile_untracked,
    vgpu_rpc_adm_set_unmap_inval, vgpu_set_pd_begin_prep, vgpu_set_pd_commit, vgpu_set_pd_init,
    vgpu_set_pd_note_dma_unmap,
};

#[derive(Default)]
struct RedTeamMock {
    owned_root: u32,
    raw_calls: u32,
    raw_rc: i32,
    last_reply_res: u32,
    last_reply_inner: u32,
    pre_protect_calls: u32,
    rollback_calls: u32,
    rollback_def_rej: Option<u32>,
    commit_chan_calls: u32,
    pd_commit_rc: i32,
}

unsafe extern "C" fn rt_post(
    ctx: *mut c_void,
    _: u32,
    res: u32,
    _: u32,
    payload: *const u8,
    len: usize,
) {
    let m = unsafe { &mut *ctx.cast::<RedTeamMock>() };
    m.last_reply_res = res;
    m.last_reply_inner = if !payload.is_null() && len >= 16 {
        let s = unsafe { core::slice::from_raw_parts(payload, len) };
        u32::from_le_bytes([s[12], s[13], s[14], s[15]])
    } else {
        0xdead
    };
}

unsafe extern "C" fn rt_raw(
    ctx: *mut c_void,
    _: u32,
    req: *const u8,
    rlen: usize,
    rsp: *mut u8,
    cap: usize,
    out_res: *mut u32,
    out_rlen: *mut usize,
) -> i32 {
    let m = unsafe { &mut *ctx.cast::<RedTeamMock>() };
    m.raw_calls += 1;
    if m.raw_rc != 0 {
        return m.raw_rc;
    }
    let n = rlen.min(cap);
    unsafe {
        ptr::copy_nonoverlapping(req, rsp, n);
        *out_res = 0;
        *out_rlen = n;
    }
    0
}

extern "C" fn rt_snap(_: *mut c_void, _: *mut u8, _: usize, _: *mut usize) -> i32 {
    -5
}
unsafe extern "C" fn rt_remap_root(ctx: *mut c_void, h: u32) -> u32 {
    let m = unsafe { &*ctx.cast::<RedTeamMock>() };
    if h != 0 && h == m.owned_root {
        0xc1a1_0001
    } else {
        0
    }
}
extern "C" fn rt_remap_obj(_: *mut c_void, h: u32) -> u32 {
    h
}
extern "C" fn rt_zero(_: *mut c_void, _: u32) -> u32 {
    0
}
extern "C" fn rt_pin(_: *mut c_void, gpa: u64, out: *mut u64) -> i32 {
    unsafe { *out = 0x2_0000_0000 + gpa };
    0
}
extern "C" fn rt_pin_c(_: *mut c_void, gpa: u64, _: u64, out: *mut u64) -> i32 {
    unsafe { *out = 0x3_0000_0000 + gpa };
    0
}
extern "C" fn rt_insts(_: *mut c_void, _: *mut u64, _: u32) -> u32 {
    0
}
extern "C" fn rt_bar(_: *mut c_void, _: u32, _: u64, _: u64) {}
extern "C" fn rt_bool1(_: *mut c_void) -> u32 {
    1
}
extern "C" fn rt_void0(_: *mut c_void) {}
extern "C" fn rt_root_c(_: *mut c_void, _: u32, _: u32, _: u32) -> u32 {
    1
}
unsafe extern "C" fn rt_chan_c(ctx: *mut c_void, _: *const VgpuChanAllocCommitC) {
    let m = unsafe { &mut *ctx.cast::<RedTeamMock>() };
    m.commit_chan_calls += 1;
}
extern "C" fn rt_quad(_: *mut c_void, _: u32, _: u32, _: u32, _: u32) {}
extern "C" fn rt_eng_pre(_: *mut c_void, _: u32, _: u32, _: u32, _: u32) -> u32 {
    0
}
extern "C" fn rt_sgl_fin(_: *mut c_void, _: u32, _: u32, _: u32) {}
extern "C" fn rt_vas(_: *mut c_void, _: u64, _: *mut VgpuVasReserveLevelC, _: u32) -> u32 {
    0
}
extern "C" fn rt_gtry(_: *mut c_void, _: u32, _: *const VgpuPromoteEntryMetaC, _: u32) -> u32 {
    0
}
extern "C" fn rt_grec(_: *mut c_void, _: u16, _: u32, _: u64, _: u64, _: u64, _: *mut u64) -> i32 {
    -5
}
extern "C" fn rt_void1(_: *mut c_void, _: u32) {}
extern "C" fn rt_bind(_: *mut c_void, _: u32, _: u32, _: u32, _: *mut u32) -> u32 {
    0
}
extern "C" fn rt_pair_b(_: *mut c_void, _: u32, _: u32) -> u32 {
    0
}
extern "C" fn rt_pair_v(_: *mut c_void, _: u32, _: u32) {}
unsafe extern "C" fn rt_pd_p(
    _: *mut c_void,
    _: u32,
    _: u32,
    _: u64,
    _: u32,
    out_slot: *mut i32,
    out_dma: *mut u64,
) -> i32 {
    unsafe {
        *out_slot = 0;
        *out_dma = 0x5_0000_0000;
    }
    0
}
unsafe extern "C" fn rt_pd_c(
    ctx: *mut c_void,
    _: i32,
    _: u32,
    _: u32,
    _: u32,
    _: u64,
    _: u32,
    _: u64,
) -> i32 {
    let m = unsafe { &*ctx.cast::<RedTeamMock>() };
    m.pd_commit_rc
}
unsafe extern "C" fn rt_pre_prot(ctx: *mut c_void, _: u64) -> u32 {
    let m = unsafe { &mut *ctx.cast::<RedTeamMock>() };
    m.pre_protect_calls += 1;
    1
}
unsafe extern "C" fn rt_rollback(ctx: *mut c_void, _: u64, def_rej: u32) {
    let m = unsafe { &mut *ctx.cast::<RedTeamMock>() };
    m.rollback_calls += 1;
    m.rollback_def_rej = Some(def_rej);
}

fn make_ops(mock: &mut RedTeamMock) -> VgpuRpcMedOpsC {
    VgpuRpcMedOpsC {
        ctx: (&raw mut *mock).cast::<c_void>(),
        post_reply: Some(rt_post),
        host_raw_rpc: Some(rt_raw),
        copy_static_info_snapshot: Some(rt_snap),
        remap_handle_in: Some(rt_remap_obj),
        is_internal_handle: Some(rt_zero),
        pin_gpa: Some(rt_pin),
        pin_contig_or_dma: Some(rt_pin_c),
        snapshot_insts: Some(rt_insts),
        on_update_bar_pde: Some(rt_bar),
        on_unload_guest: Some(rt_bool1),
        alloc_root_has_slot: Some(rt_bool1),
        alloc_root_commit: Some(rt_root_c),
        alloc_chan_has_slot: Some(rt_bool1),
        alloc_chan_commit: Some(rt_chan_c),
        alloc_tsg_commit: Some(rt_quad),
        alloc_engine_pre: Some(rt_eng_pre),
        alloc_engine_post: Some(rt_quad),
        ctrl_singleton_acquire: Some(rt_zero),
        ctrl_singleton_finish: Some(rt_sgl_fin),
        ctrl_vas_copy_reserved_pdes: Some(rt_vas),
        ctrl_golden_promote_try: Some(rt_gtry),
        ctrl_golden_promote_record: Some(rt_grec),
        ctrl_golden_promote_abort: Some(rt_void1),
        ctrl_sync_vas: Some(rt_void1),
        ctrl_query_unbound_tokens: Some(rt_void0),
        ctrl_bind_work_token: Some(rt_bind),
        free_check_emul_golden: Some(rt_pair_b),
        free_commit: Some(rt_quad),
        set_pd_prepare_and_mirror: Some(rt_pd_p),
        set_pd_commit: Some(rt_pd_c),
        unset_pd_commit: Some(rt_pair_v),
        alloc_chan_prep_shadow: None,
        alloc_chan_abort_shadow: None,
        is_shadowed_chan: None,
        lookup_tsg_eng_type: None,
        alloc_tsg_has_slot: None,
        alloc_host_inst: None,
        remap_root_client_in: Some(rt_remap_root),
        alloc_chan_pre_protect_inst: Some(rt_pre_prot),
        alloc_chan_rollback_inst: Some(rt_rollback),
    }
}

#[test]
fn redteam_forged_roots_disallowed_classes_and_privileged_controls() {
    let mut mock = RedTeamMock {
        owned_root: 0xc1d0_0001,
        ..RedTeamMock::default()
    };
    let ops = make_ops(&mut mock);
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
    let mut insts = [0u64; 256];
    let mut tx = [0u8; 512];
    let mut rsp = [0u8; 512];

    // B-3: ALLOC_ROOT(hc=0), 0xc200_xxxx, and sibling 0xc1a2_xxxx are rejected before firmware.
    for &bad_hc in &[0u32, 0xc200_0001, 0xc1a2_0001] {
        let mut req = [0u8; 64];
        req[0..4].copy_from_slice(&bad_hc.to_le_bytes());
        req[8..12].copy_from_slice(&bad_hc.to_le_bytes());
        req[12..16].copy_from_slice(&0x0000_0000u32.to_le_bytes()); // NV01_ROOT
        mock.raw_calls = 0;
        let rc = unsafe {
            vgpu_mdev_handle_rpc_v2(
                &raw const cfg,
                &raw const ops,
                None,
                insts.as_mut_ptr(),
                256,
                103,
                1,
                req.as_ptr(),
                req.len(),
                tx.as_mut_ptr(),
                tx.len(),
                rsp.as_mut_ptr(),
                rsp.len(),
            )
        };
        assert_eq!(rc, VGPU_OK);
        assert_eq!(mock.raw_calls, 0, "bad ALLOC_ROOT hc=0x{bad_hc:08x} reached firmware");
        assert_ne!(mock.last_reply_res, 0);
    }

    // B-1: Disallowed GSP_RM_ALLOC classes (e.g. display/admin/unknown) denied with 0x56.
    for &bad_cls in &[0x0000_0046u32, 0x0000_c970, 0xdead_beef, 0x0000_208f] {
        let mut req = [0u8; 64];
        req[0..4].copy_from_slice(&0xc1d0_0001u32.to_le_bytes());
        req[4..8].copy_from_slice(&0x0080_0001u32.to_le_bytes());
        req[8..12].copy_from_slice(&0x3333_0001u32.to_le_bytes());
        req[12..16].copy_from_slice(&bad_cls.to_le_bytes());
        mock.raw_calls = 0;
        let rc = unsafe {
            vgpu_mdev_handle_rpc_v2(
                &raw const cfg,
                &raw const ops,
                None,
                insts.as_mut_ptr(),
                256,
                103,
                2,
                req.as_ptr(),
                req.len(),
                tx.as_mut_ptr(),
                tx.len(),
                rsp.as_mut_ptr(),
                rsp.len(),
            )
        };
        assert_eq!(rc, VGPU_OK);
        assert_eq!(mock.raw_calls, 0, "disallowed class 0x{bad_cls:x} reached firmware");
        assert_eq!(mock.last_reply_res, 0x56);
    }

    // B-2: Privileged board-wide controls & 0x2081/0x208f controls denied before firmware.
    let priv_ctrls = [
        0x2080_d031u32, // NV2080_CTRL_CLK_LEGACY_PRIVILEGED
        0x2080_200a,    // NV2080_CTRL_CMD_PERF_BOOST
        0x2080_e61e,    // NV2080_CTRL_PMGR_LEGACY_PRIVILEGED
        0x2080_c531,    // NV2080_CTRL_THERMAL_LEGACY_PRIVILEGED
        0x2080_110b,    // NV2080_CTRL_CMD_FIFO_DISABLE_CHANNELS
        0x2080_0a4a,    // NV2080_CTRL_CMD_INTERNAL_RECOVER_ALL_COMPUTE_CONTEXTS
        0x2080_0134,    // NV2080_CTRL_CMD_GPU_SET_ECC_CONFIGURATION
        0x2080_0ac2,    // NV2080_CTRL_CMD_INTERNAL_FBSR_INIT
        0x2080_0122,    // NV2080_CTRL_CMD_GPU_EXEC_REG_OPS
        0x0080_180f,    // NV0080_CTRL_CMD_DMA_UPDATE_PDE_2
        0x2081_0101,    // NV2081_CTRL_CMD_BINAPI (all 0x2081 controls denied)
        0x208f_0101,    // NV208F_CTRL_CMD_* (all 0x208f diagnostic controls denied)
    ];
    for &cmd in &priv_ctrls {
        let mut req = [0u8; 64];
        req[0..4].copy_from_slice(&0xc1d0_0001u32.to_le_bytes());
        req[4..8].copy_from_slice(&0x2080_0001u32.to_le_bytes());
        req[8..12].copy_from_slice(&cmd.to_le_bytes());
        mock.raw_calls = 0;
        let rc = unsafe {
            vgpu_mdev_handle_rpc_v2(
                &raw const cfg,
                &raw const ops,
                None,
                insts.as_mut_ptr(),
                256,
                76,
                3,
                req.as_ptr(),
                req.len(),
                tx.as_mut_ptr(),
                tx.len(),
                rsp.as_mut_ptr(),
                rsp.len(),
            )
        };
        assert_eq!(rc, VGPU_OK);
        assert_eq!(mock.raw_calls, 0, "privileged ctrl 0x{cmd:08x} reached firmware");
        assert_eq!(mock.last_reply_res, 0);
        assert_eq!(mock.last_reply_inner, 0x56);
    }
}

#[test]
fn redteam_unaligned_and_self_overlapping_channel_descriptors() {
    let mut mock = RedTeamMock {
        owned_root: 0xc1d0_0001,
        ..RedTeamMock::default()
    };
    let ops = make_ops(&mut mock);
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
    let mut insts = [0u64; 256];
    let mut tx = [0u8; 32 + 296];
    let mut rsp = [0u8; 32 + 296];

    // A-1: Unaligned instanceMem (0x2080) must be rejected before pre-protect or firmware.
    let mut req = [0u8; 32 + 296];
    req[0..4].copy_from_slice(&0xc1d0_0001u32.to_le_bytes());
    req[4..8].copy_from_slice(&0x0080_0001u32.to_le_bytes());
    req[8..12].copy_from_slice(&0x4444_0001u32.to_le_bytes());
    req[12..16].copy_from_slice(&0xc96fu32.to_le_bytes()); // GB202 channel
    req[32 + 144..32 + 152].copy_from_slice(&0x2080u64.to_le_bytes()); // unaligned!
    req[32 + 152..32 + 160].copy_from_slice(&0x1000u64.to_le_bytes());
    req[32 + 160..32 + 164].copy_from_slice(&2u32.to_le_bytes()); // ADDR_FBMEM
    let rc = unsafe {
        vgpu_mdev_handle_rpc_v2(
            &raw const cfg,
            &raw const ops,
            None,
            insts.as_mut_ptr(),
            256,
            103,
            1,
            req.as_ptr(),
            req.len(),
            tx.as_mut_ptr(),
            tx.len(),
            rsp.as_mut_ptr(),
            rsp.len(),
        )
    };
    assert_eq!(rc, VGPU_OK);
    assert_eq!(mock.pre_protect_calls, 0);
    assert_eq!(mock.raw_calls, 0);
    assert_ne!(mock.last_reply_res, 0);

    // B-4: Self-overlapping userdMem (descriptor k=1 at 32+168) pointing at instanceMem (0x2000).
    req[32 + 144..32 + 152].copy_from_slice(&0x2000u64.to_le_bytes()); // aligned instanceMem
    req[32 + 168..32 + 176].copy_from_slice(&0x2000u64.to_le_bytes()); // userdMem overlaps inst!
    req[32 + 176..32 + 184].copy_from_slice(&0x1000u64.to_le_bytes());
    req[32 + 184..32 + 188].copy_from_slice(&2u32.to_le_bytes()); // ADDR_FBMEM
    let rc2 = unsafe {
        vgpu_mdev_handle_rpc_v2(
            &raw const cfg,
            &raw const ops,
            None,
            insts.as_mut_ptr(),
            256,
            103,
            2,
            req.as_ptr(),
            req.len(),
            tx.as_mut_ptr(),
            tx.len(),
            rsp.as_mut_ptr(),
            rsp.len(),
        )
    };
    assert_eq!(rc2, VGPU_OK);
    assert_eq!(mock.pre_protect_calls, 0);
    assert_eq!(mock.raw_calls, 0);
    assert_ne!(mock.last_reply_res, 0);

    // B-4: FBMEM ramfcMem (k=2 at 32+192) mismatched base (0x3000 != 0x2000) rejected.
    req[32 + 168..32 + 188].fill(0);
    req[32 + 192..32 + 200].copy_from_slice(&0x3000u64.to_le_bytes());
    req[32 + 200..32 + 208].copy_from_slice(&0x1000u64.to_le_bytes());
    req[32 + 208..32 + 212].copy_from_slice(&2u32.to_le_bytes());
    let rc3 = unsafe {
        vgpu_mdev_handle_rpc_v2(
            &raw const cfg,
            &raw const ops,
            None,
            insts.as_mut_ptr(),
            256,
            103,
            3,
            req.as_ptr(),
            req.len(),
            tx.as_mut_ptr(),
            tx.len(),
            rsp.as_mut_ptr(),
            rsp.len(),
        )
    };
    assert_eq!(rc3, VGPU_OK);
    assert_eq!(mock.raw_calls, 0);
    assert_ne!(mock.last_reply_res, 0);
}

#[test]
fn redteam_dma_unmap_races_set_pd_alloc_free_and_doorbells() {
    let mut pd_raw = MaybeUninit::<VgpuSetPdTable>::zeroed();
    let pd = pd_raw.as_mut_ptr();
    let mut adm_raw = MaybeUninit::<VgpuRpcAdmission>::zeroed();
    let adm = adm_raw.as_mut_ptr();

    unsafe {
        assert_eq!(vgpu_set_pd_init(pd), VGPU_OK);
        assert_eq!(vgpu_rpc_adm_init(adm), VGPU_OK);

        // Race 1 (P1-5c): SET_PAGE_DIR prepared for SYS root 0x4000; concurrent dma_unmap
        // unmaps [0x4000..0x5000) -> commit MUST return REJECTED_ROOT_UNMAPPED.
        let mut slot = -1i32;
        assert_eq!(vgpu_set_pd_begin_prep(pd, 1, 0x1, 0x2, 0x4000, 1, &raw mut slot), VGPU_OK);
        assert_eq!(vgpu_set_pd_note_dma_unmap(pd, 0x4000, 0x5000), 0);
        assert_eq!(
            vgpu_set_pd_commit(pd, 1, slot, 0x1, 0x3, 0x2, 0x4000, 1, 0x9_0000),
            VGPU_SET_PD_REJECTED_ROOT_UNMAPPED
        );

        // Race 2 (P1-5c): Unrelated dma_unmap [0x9000..0xa000) does NOT break commit of 0x4000.
        assert_eq!(vgpu_set_pd_begin_prep(pd, 1, 0x1, 0x2, 0x4000, 1, &raw mut slot), VGPU_OK);
        assert_eq!(vgpu_set_pd_note_dma_unmap(pd, 0x9000, 0xa000), 0);
        assert_eq!(
            vgpu_set_pd_commit(pd, 1, slot, 0x1, 0x3, 0x2, 0x4000, 1, 0x9_0000),
            VGPU_SET_PD_COMMITTED
        );

        // Race 3 (C-1 / P1-4): Unmap invalidation blocks FREE; ambiguous ALLOC blocks new ALLOC
        // until exact tx/handle reconciliation; quarantine blocks all new admissions.
        let mut tx = 0u64;
        assert_eq!(vgpu_rpc_adm_begin_alloc(adm, 1, &raw mut tx), VGPU_OK);
        assert_eq!(vgpu_rpc_adm_note_ambiguous(adm, tx, 0x10, 0xc1a1_0001, 0x20, 0x30), VGPU_OK);
        assert_eq!(vgpu_rpc_adm_end_alloc(adm, tx), VGPU_OK);
        assert_eq!(vgpu_rpc_adm_begin_alloc(adm, 1, &raw mut tx), VGPU_ERR_DENIED);
        assert_eq!(vgpu_rpc_adm_set_unmap_inval(adm, 1), VGPU_OK);
        assert_eq!(vgpu_rpc_adm_begin_free(adm, 1), VGPU_ERR_DENIED);
        assert_eq!(vgpu_rpc_adm_set_unmap_inval(adm, 0), VGPU_OK);
        assert_eq!(vgpu_rpc_adm_begin_free(adm, 1), VGPU_OK);
        assert_eq!(vgpu_rpc_adm_reconcile_untracked(adm, 0x10, 0x30, 0, 0, 0), 1);
        assert_eq!(vgpu_rpc_adm_end_free(adm), VGPU_OK);

        // Race 4 (C-1): Active doorbell ticket rejected immediately once VM is quarantined.
        let mut ch = vgpu_ffi::VgpuChanSubmitState {
            lifecycle: 0,
            reserved: 0,
            incarnation: 0,
            mirror_epoch: 0,
            last_committed_seq: 0,
        };
        assert_eq!(vgpu_chan_submit_begin_prepare(&raw mut ch, 1), VGPU_OK);
        assert_eq!(vgpu_chan_submit_publish_active(&raw mut ch, 1, 1, 1), VGPU_OK);
        let t_quar = VgpuDoorbellTicket {
            incarnation: 1,
            seq: 1,
            required_mirror_epoch: 0,
            pre_sync_ok: 1,
            vm_quarantined: 1,
        };
        let t_ok = VgpuDoorbellTicket {
            incarnation: 1,
            seq: 1,
            required_mirror_epoch: 0,
            pre_sync_ok: 1,
            vm_quarantined: 0,
        };
        assert_eq!(vgpu_chan_submit_commit_doorbell(&raw mut ch, &raw const t_quar), 0); // quarantined=1 -> denied
        assert_eq!(vgpu_chan_submit_commit_doorbell(&raw mut ch, &raw const t_ok), 1); // healthy -> allowed
        assert_eq!(vgpu_chan_submit_commit_doorbell(&raw mut ch, &raw const t_ok), 0); // replay -> denied

        // Race 5 (A-2): Pre-submit cancel during channel ALLOC triggers definitive rollback (1).
        let mut mock = RedTeamMock {
            owned_root: 0xc1d0_0001,
            raw_rc: VGPU_ERR_PRE_SUBMIT_CANCELED,
            ..RedTeamMock::default()
        };
        let ops = make_ops(&mut mock);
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
        let mut req = [0u8; 32 + 296];
        req[0..4].copy_from_slice(&0xc1d0_0001u32.to_le_bytes());
        req[4..8].copy_from_slice(&0x0080_0001u32.to_le_bytes());
        req[8..12].copy_from_slice(&0x4444_0002u32.to_le_bytes());
        req[12..16].copy_from_slice(&0xc96fu32.to_le_bytes());
        req[32 + 144..32 + 152].copy_from_slice(&0x2000u64.to_le_bytes());
        req[32 + 152..32 + 160].copy_from_slice(&0x1000u64.to_le_bytes());
        req[32 + 160..32 + 164].copy_from_slice(&2u32.to_le_bytes());
        let mut insts = [0u64; 256];
        let mut tx_b = [0u8; 32 + 296];
        let mut rsp_b = [0u8; 32 + 296];
        assert_eq!(
            vgpu_mdev_handle_rpc_v2(
                &raw const cfg,
                &raw const ops,
                None,
                insts.as_mut_ptr(),
                256,
                103,
                5,
                req.as_ptr(),
                req.len(),
                tx_b.as_mut_ptr(),
                tx_b.len(),
                rsp_b.as_mut_ptr(),
                rsp_b.len(),
            ),
            VGPU_OK
        );
        assert_eq!(mock.pre_protect_calls, 1);
        assert_eq!(mock.rollback_calls, 1);
        assert_eq!(mock.rollback_def_rej, Some(1));
        assert_eq!(mock.commit_chan_calls, 0);

        // Quarantine admission blocks new PD & ALLOC permanently until drained reset.
        assert_eq!(vgpu_rpc_adm_begin_pd(adm, 1), VGPU_OK);
        assert_eq!(vgpu_rpc_adm_quarantine(adm), VGPU_OK);
        assert_eq!(vgpu_rpc_adm_begin_pd(adm, 1), VGPU_ERR_DENIED);
        assert_eq!(vgpu_rpc_adm_end_pd(adm), VGPU_OK);
        assert_eq!(
            vgpu_set_pd_commit(pd, 0, 0, 1, 2, 3, 0x4000, 1, 0x9_0000),
            VGPU_SET_PD_REJECTED_CLOSED
        );
    }
}

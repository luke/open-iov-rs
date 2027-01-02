#![no_main]

use core::ffi::c_void;
use core::ptr;
use libfuzzer_sys::fuzz_target;
use vgpu_core::allowlist::is_foreign_root_handle;
use vgpu_core::rpc_med::{CtrlLocalAction, classify_ctrl_local};
use vgpu_ffi::{
    VGPU_CHIP_PROFILE_AD102_RTX4090, VGPU_CHIP_PROFILE_GA102_RTX3090,
    VGPU_CHIP_PROFILE_GB10_DGX_SPARK, VGPU_CHIP_PROFILE_GB202_RTX5090,
    VGPU_CHIP_PROFILE_TU102_RTX2080TI, VGPU_ERR_DENIED, VGPU_OK, VgpuChanAllocCommitC,
    VgpuPromoteEntryMetaC, VgpuRpcMedOpsC, VgpuRpcVmCfgC, VgpuVasReserveLevelC,
    vgpu_mdev_handle_rpc_v2,
};

#[derive(Default)]
struct FuzzCtx {
    owned_root: u32,
    raw_calls: u32,
    last_reply_res: u32,
    pre_protect_ok: u32,
    pd_commit_rc: i32,
    raw_rc: i32,
    raw_res: u32,
    raw_rlen_override: Option<usize>,
    commit_calls: u32,
    rollback_calls: u32,
}

unsafe extern "C" fn cb_post(
    ctx: *mut c_void,
    _fn_num: u32,
    res: u32,
    _seq: u32,
    _payload: *const u8,
    _len: usize,
) {
    let m = unsafe { &mut *ctx.cast::<FuzzCtx>() };
    m.last_reply_res = res;
}

unsafe extern "C" fn cb_raw(
    ctx: *mut c_void,
    _fn_num: u32,
    req: *const u8,
    rlen: usize,
    rsp: *mut u8,
    cap: usize,
    out_res: *mut u32,
    out_rlen: *mut usize,
) -> i32 {
    let m = unsafe { &mut *ctx.cast::<FuzzCtx>() };
    m.raw_calls = m.raw_calls.saturating_add(1);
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

extern "C" fn cb_snap(_: *mut c_void, _: *mut u8, _: usize, _: *mut usize) -> i32 {
    -5
}

unsafe extern "C" fn cb_remap_root(ctx: *mut c_void, h: u32) -> u32 {
    let m = unsafe { &*ctx.cast::<FuzzCtx>() };
    if h != 0 && h == m.owned_root {
        0xc1a1_0001
    } else {
        0
    }
}

extern "C" fn cb_remap_obj(_: *mut c_void, h: u32) -> u32 {
    h
}

extern "C" fn cb_zero(_: *mut c_void, _: u32) -> u32 {
    0
}

extern "C" fn cb_pin(_: *mut c_void, gpa: u64, out: *mut u64) -> i32 {
    if gpa == 0 || (gpa & 0xfff) != 0 || gpa > 0x4000_0000 {
        return -14;
    }
    unsafe {
        *out = 0x2_0000_0000u64.wrapping_add(gpa);
    }
    0
}

extern "C" fn cb_pin_c(_: *mut c_void, gpa: u64, sz: u64, out: *mut u64) -> i32 {
    if gpa == 0 || sz == 0 || (gpa & 0xfff) != 0 || gpa > 0x4000_0000 {
        return -14;
    }
    unsafe {
        *out = 0x3_0000_0000u64.wrapping_add(gpa);
    }
    0
}

extern "C" fn cb_insts(_: *mut c_void, _: *mut u64, _: u32) -> u32 {
    0
}
extern "C" fn cb_bar(_: *mut c_void, _: u32, _: u64, _: u64) {}
extern "C" fn cb_bool1(_: *mut c_void) -> u32 {
    1
}
extern "C" fn cb_void0(_: *mut c_void) {}
extern "C" fn cb_root_c(_: *mut c_void, _: u32, _: u32, _: u32) -> u32 {
    1
}
unsafe extern "C" fn cb_chan_c(ctx: *mut c_void, _: *const VgpuChanAllocCommitC) {
    let m = unsafe { &mut *ctx.cast::<FuzzCtx>() };
    m.commit_calls = m.commit_calls.saturating_add(1);
}
extern "C" fn cb_quad(_: *mut c_void, _: u32, _: u32, _: u32, _: u32) {}
extern "C" fn cb_eng_pre(_: *mut c_void, _: u32, _: u32, _: u32, _: u32) -> u32 {
    0
}
extern "C" fn cb_sgl_fin(_: *mut c_void, _: u32, _: u32, _: u32) {}
extern "C" fn cb_vas(_: *mut c_void, _: u64, _: *mut VgpuVasReserveLevelC, _: u32) -> u32 {
    0
}
extern "C" fn cb_gtry(_: *mut c_void, _: u32, _: *const VgpuPromoteEntryMetaC, _: u32) -> u32 {
    0
}
extern "C" fn cb_grec(_: *mut c_void, _: u16, _: u32, _: u64, _: u64, _: u64, _: *mut u64) -> i32 {
    -5
}
extern "C" fn cb_void1(_: *mut c_void, _: u32) {}
extern "C" fn cb_bind(_: *mut c_void, _: u32, _: u32, _: u32, _: *mut u32) -> u32 {
    0
}
extern "C" fn cb_pair_b(_: *mut c_void, _: u32, _: u32) -> u32 {
    0
}
extern "C" fn cb_pair_v(_: *mut c_void, _: u32, _: u32) {}
unsafe extern "C" fn cb_pd_p(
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
unsafe extern "C" fn cb_pd_c(
    ctx: *mut c_void,
    _: i32,
    _: u32,
    _: u32,
    _: u32,
    _: u64,
    _: u32,
    _: u64,
) -> i32 {
    let m = unsafe { &*ctx.cast::<FuzzCtx>() };
    m.pd_commit_rc
}
unsafe extern "C" fn cb_pre_prot(ctx: *mut c_void, _: u64) -> u32 {
    let m = unsafe { &*ctx.cast::<FuzzCtx>() };
    m.pre_protect_ok
}
unsafe extern "C" fn cb_rollback(ctx: *mut c_void, _: u64, _: u32) {
    let m = unsafe { &mut *ctx.cast::<FuzzCtx>() };
    m.rollback_calls = m.rollback_calls.saturating_add(1);
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 12 {
        return;
    }
    let profiles = [
        VGPU_CHIP_PROFILE_GA102_RTX3090,
        VGPU_CHIP_PROFILE_GB202_RTX5090,
        VGPU_CHIP_PROFILE_GB10_DGX_SPARK,
        VGPU_CHIP_PROFILE_AD102_RTX4090,
        VGPU_CHIP_PROFILE_TU102_RTX2080TI,
        0, // unsupported profile
    ];
    let profile_id = profiles[(data[0] as usize) % profiles.len()];
    let fns = [
        1u32, 4, 10, 21, 47, 54, 65, 66, 70, 72, 73, 76, 79, 82, 103, 228,
    ];
    let fn_num = if (data[1] & 1) == 0 {
        fns[((data[1] >> 1) as usize) % fns.len()]
    } else {
        u32::from(data[2])
    };
    let flags = data[3];
    let seq = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    let payload = &data[8..data.len().min(8 + 512)];

    let mut ctx = FuzzCtx {
        owned_root: 0xc1d0_0001,
        pre_protect_ok: u32::from((flags & 1) == 0),
        pd_commit_rc: if (flags & 2) == 0 { 0 } else { -5 },
        raw_rc: if (flags & 4) == 0 { 0 } else { -110 },
        raw_res: if (flags & 8) == 0 { 0 } else { 0x56 },
        raw_rlen_override: if (flags & 16) != 0 {
            Some(usize::from(data[0]))
        } else {
            None
        },
        ..FuzzCtx::default()
    };

    let ops = VgpuRpcMedOpsC {
        ctx: (&raw mut ctx).cast::<c_void>(),
        post_reply: Some(cb_post),
        host_raw_rpc: Some(cb_raw),
        copy_static_info_snapshot: Some(cb_snap),
        remap_handle_in: Some(cb_remap_obj),
        is_internal_handle: Some(cb_zero),
        pin_gpa: Some(cb_pin),
        pin_contig_or_dma: Some(cb_pin_c),
        snapshot_insts: Some(cb_insts),
        on_update_bar_pde: Some(cb_bar),
        on_unload_guest: Some(cb_bool1),
        alloc_root_has_slot: Some(cb_bool1),
        alloc_root_commit: Some(cb_root_c),
        alloc_chan_has_slot: Some(cb_bool1),
        alloc_chan_commit: Some(cb_chan_c),
        alloc_tsg_commit: Some(cb_quad),
        alloc_engine_pre: Some(cb_eng_pre),
        alloc_engine_post: Some(cb_quad),
        ctrl_singleton_acquire: Some(cb_zero),
        ctrl_singleton_finish: Some(cb_sgl_fin),
        ctrl_vas_copy_reserved_pdes: Some(cb_vas),
        ctrl_golden_promote_try: Some(cb_gtry),
        ctrl_golden_promote_record: Some(cb_grec),
        ctrl_golden_promote_abort: Some(cb_void1),
        ctrl_sync_vas: Some(cb_void1),
        ctrl_query_unbound_tokens: Some(cb_void0),
        ctrl_bind_work_token: Some(cb_bind),
        free_check_emul_golden: Some(cb_pair_b),
        free_commit: Some(cb_quad),
        set_pd_prepare_and_mirror: Some(cb_pd_p),
        set_pd_commit: Some(cb_pd_c),
        unset_pd_commit: Some(cb_pair_v),
        alloc_chan_prep_shadow: None,
        alloc_chan_abort_shadow: None,
        is_shadowed_chan: None,
        lookup_tsg_eng_type: None,
        alloc_tsg_has_slot: None,
        alloc_host_inst: None,
        remap_root_client_in: Some(cb_remap_root),
        alloc_chan_pre_protect_inst: Some(cb_pre_prot),
        alloc_chan_rollback_inst: Some(cb_rollback),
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

    let mut tx = [0u8; 512];
    let mut rsp = [0u8; 512];
    let mut insts = [0u64; 256];
    let rc = unsafe {
        vgpu_mdev_handle_rpc_v2(
            &raw const cfg,
            &raw const ops,
            None,
            insts.as_mut_ptr(),
            insts.len() as u32,
            fn_num,
            seq,
            payload.as_ptr(),
            payload.len(),
            tx.as_mut_ptr(),
            tx.len(),
            rsp.as_mut_ptr(),
            rsp.len(),
        )
    };
    if profile_id == 0 {
        assert_eq!(rc, VGPU_ERR_DENIED, "unsupported profile must fail closed");
        assert_eq!(ctx.raw_calls, 0, "unsupported profile forwarded to firmware");
        return;
    }
    assert_eq!(rc, VGPU_OK);

    if fn_num == 66 || fn_num == 82 {
        assert_eq!(ctx.raw_calls, 0, "denied fn={fn_num} forwarded to firmware");
    }
    if (fn_num == 76 || fn_num == 10) && payload.len() >= 12 {
        let hc = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
        if is_foreign_root_handle(hc, false, ctx.owned_root, hc == ctx.owned_root) {
            assert_eq!(ctx.raw_calls, 0, "foreign root 0x{hc:08x} forwarded on fn={fn_num}");
        }
        if fn_num == 76 {
            let cmd = u32::from_le_bytes([payload[8], payload[9], payload[10], payload[11]]);
            if classify_ctrl_local(cmd) == CtrlLocalAction::PrivilegedDenied {
                assert_eq!(ctx.raw_calls, 0, "privileged ctrl 0x{cmd:08x} forwarded");
            }
        }
    }
});

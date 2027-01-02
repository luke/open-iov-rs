//! Integration tests for `vgpu-ffi` C ABI exports (pure isolation guards +
//! callback-driven GA102 `HostBootFsm` full bring-up and teardown).

#![allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::undocumented_unsafe_blocks,
    clippy::multiple_unsafe_ops_per_block,
    clippy::too_many_lines
)]

use core::ffi::c_void;
use core::ptr;
use std::collections::{HashMap, VecDeque};

use vgpu_core::types::{HOST_VA_HOLE_END, HOST_VA_HOLE_START, WIN_2M};
use vgpu_ffi::{
    VGPU_ACTION_DENY, VGPU_ACTION_EMULATE, VGPU_ACTION_FORWARD, VGPU_ALLOW_KIND_ALLOC_CLASS,
    VGPU_ALLOW_KIND_RPC_FN, VGPU_BOOT_STATE_BOARD_CLEAN, VGPU_BOOT_STATE_BOOTER_LOADED,
    VGPU_BOOT_STATE_FWSEC_FRTS_DONE, VGPU_BOOT_STATE_INVALID, VGPU_BOOT_STATE_PREBOOT_RPCS_QUEUED,
    VGPU_BOOT_STATE_RM_INIT_DONE, VGPU_BOOT_STATE_TORN_DOWN, VGPU_BOOT_STATE_UNCHECKED,
    VGPU_CHIP_PROFILE_AD102_RTX4090, VGPU_CHIP_PROFILE_GA102_RTX3090,
    VGPU_CHIP_PROFILE_GB202_RTX5090, VGPU_CHIP_PROFILE_NONE, VGPU_CHIP_PROFILE_TU102_RTX2080TI,
    VGPU_ERR_DENIED, VGPU_ERR_DIRTY_BOARD, VGPU_ERR_INVAL, VGPU_ERR_PRI, VGPU_ERR_UNSUPPORTED,
    VGPU_FW_MANIFEST_AD102_570_144, VGPU_FW_MANIFEST_GA102_570_144,
    VGPU_FW_MANIFEST_TU102_570_144, VGPU_FW_MANIFEST_TU116_570_144, VGPU_OK, VGPU_POLICY_ENFORCED,
    VGPU_POLICY_PASSTHROUGH_RECORD, VGPU_POLICY_SHADOW_VERIFY, VGPU_REG_STATE_FAILED,
    VGPU_REG_STATE_UNREAD, VGPU_REG_STATE_VALID, VGPU_VOL_FORCE1, VgpuAllowlistDecision,
    VgpuGuestBar0, VgpuRpcMedOpsC, VgpuRpcVmCfgC, VgpuFbHeap, VgpuScrubTicket, VgpuSliceHandle,
    VgpuBar1MirrorOpsC, VgpuBar1MirrorStatsC, VgpuBar1Scratch,
    VgpuCeBatchSummaryC, VgpuCeChanRegsC, VgpuCeScanOpsC,
    VgpuCeShadowReservationC, VgpuCeShadowRetireC, VgpuChipFwPathsV1, VgpuChipInfoV1,
    VgpuChipProbeV1, VgpuClockOps, VgpuHostBoot, VgpuMmioOps, VgpuQueueOps,
    VgpuWprLayout, vgpu_allowlist_decide, vgpu_bar1_mirror_pd0_v1, vgpu_bar1_mirror_pd0_v3_ept,
    vgpu_bar1_scratch_set_hash_key_v1, vgpu_bar1_scratch_size, vgpu_boot_booter_load,
    vgpu_boot_check_clean,
    vgpu_boot_fwsec_frts, vgpu_boot_init, vgpu_boot_preboot_rpcs, vgpu_boot_state,
    vgpu_boot_teardown, vgpu_boot_wait_init_done, vgpu_boot_wpr_layout,
    vgpu_ce_batch_dirty_masks_v1, vgpu_ce_batch_finish_v1, vgpu_ce_batch_init_v1,
    vgpu_ce_batch_size_v1,
    vgpu_ce_scan_pb_v1, vgpu_fbheap_alloc_slice, vgpu_fbheap_avail_slices_v1,
    vgpu_fbheap_build, vgpu_fbheap_init, vgpu_fbheap_release_slice, vgpu_fbheap_scrub_begin,
    vgpu_fbheap_scrub_done, vgpu_fbheap_scrub_submit, vgpu_fbheap_storage_size,
    vgpu_guest_bar0_init_chip_v1, vgpu_guest_bar0_init_profile, vgpu_guest_bar0_mark_gb202_halted,
    vgpu_guest_bar0_read32, vgpu_guest_bar0_reset, vgpu_guest_bar0_set_ucode_fuses,
    vgpu_guest_bar0_storage_size,
    vgpu_mdev_handle_rpc_v2,
    vgpu_ce_shadow_build_comp_pb_slot_v1, vgpu_ce_shadow_build_restore_pb_v1, vgpu_ce_shadow_init_v1,
    vgpu_ce_shadow_publish_v1, vgpu_ce_shadow_rebuild_gpe_slot_v1, vgpu_ce_shadow_reserve_v1,
    vgpu_ce_shadow_retire_v1, vgpu_ce_shadow_seal_v1, vgpu_chip_detect_v1, vgpu_chip_fw_paths_v1,
    vgpu_pci_candidate_v1, vgpu_range_ok, vgpu_sanitize_kind, vgpu_siphash24_u64s_v1,
    vgpu_slice_ok, vgpu_vas_scratch_set_hash_key_v1, vgpu_vas_scratch_size,
    vgpu_vid_leaf_build, vgpu_vid_leaf_in_slice, vgpu_window_in_host_va_hole,
};
use vgpu_hw::ga102::{
    FALCON_CPUCTL_HALTED, FALCON_CPUCTL_STARTCPU, FALCON_HWCFG2_RISCV_PRESENT,
    FUSE_DEBUG_DIS_PROD_BIT, GA102_PMC_BOOT_0, GFW_BOOT_PROGRESS_OK, GSP_MAILBOX0_SUSPENDED,
    PTIMER_PLM_WRITE_BIT, REG_FUSE_GSP_DEBUG_DIS, REG_GFW_BOOT_PLM, REG_GFW_BOOT_PROGRESS,
    REG_GSP_CPUCTL, REG_GSP_HWCFG2, REG_GSP_MAILBOX0, REG_GSP_RISCV_CPUCTL, REG_PMC_BOOT_0,
    REG_PTIMER_PLM, REG_SEC2_CPUCTL, REG_SEC2_HWCFG2, REG_SEC2_MAILBOX0, REG_VBIOS_SCRATCH_0E,
    REG_WPR2_ADDR_HI, REG_WPR2_ADDR_LO, RISCV_CPUCTL_ACTIVE_STAT, WPR2_ADDR_VAL_SHIFT,
    gsp_ucode_fuse_reg, sec2_ucode_fuse_reg,
};
use vgpu_hw::rpc_codec::{EV_INIT_DONE, FN_UNLOADING_GUEST_DRIVER, QUEUE_ELEM_SIZE, RpcHeader, decode_record, encode_record};

#[test]
fn pure_ffi_exports_and_null_checks() {
    assert!(vgpu_range_ok(0x1000, 0x1000, 0x2000));
    assert!(!vgpu_range_ok(u64::MAX - 0x10, 0x20, u64::MAX));
    assert!(vgpu_slice_ok(2 * WIN_2M, 4 * WIN_2M));
    assert!(!vgpu_slice_ok(0, WIN_2M));
    assert!(vgpu_window_in_host_va_hole(HOST_VA_HOLE_START));
    assert!(!vgpu_window_in_host_va_hole(HOST_VA_HOLE_END));

    // VID leaf build + in_slice
    let base = 4 * WIN_2M;
    let size = 2 * WIN_2M;
    let gpte = 1u64 | (0x2000u64 >> 12 << 8) | (0x08u64 << 56);
    let mut hpte = 0u64;
    unsafe {
        assert_eq!(
            vgpu_vid_leaf_build(base, size, gpte, VGPU_VOL_FORCE1, ptr::null_mut()),
            VGPU_ERR_INVAL
        );
        assert_eq!(
            vgpu_vid_leaf_build(base, size, gpte, VGPU_VOL_FORCE1, &raw mut hpte),
            VGPU_OK
        );
    }
    assert!(vgpu_vid_leaf_in_slice(base, size, hpte));

    // Out-of-slice VID leaf refused
    let oob_gpte = 1u64 | (size >> 12 << 8);
    unsafe {
        assert_eq!(
            vgpu_vid_leaf_build(base, size, oob_gpte, VGPU_VOL_FORCE1, &raw mut hpte),
            VGPU_ERR_DENIED
        );
    }

    // Sanitize kind (null & non-null out ptrs)
    let mut changed = 0u8;
    let mut unknown = 0u8;
    unsafe {
        assert_eq!(vgpu_sanitize_kind(0x08, ptr::null_mut(), ptr::null_mut()), 0x06);
        assert_eq!(vgpu_sanitize_kind(0x08, &raw mut changed, &raw mut unknown), 0x06);
        assert_eq!(changed, 1);
        assert_eq!(unknown, 0);
    }

    // Allow-list all 3 modes
    let mut dec = VgpuAllowlistDecision {
        action: 0,
        strict_action: 0,
        log: 0,
        would_deny: 0,
    };
    unsafe {
        assert_eq!(
            vgpu_allowlist_decide(VGPU_POLICY_ENFORCED, VGPU_ALLOW_KIND_RPC_FN, 45, &raw mut dec),
            VGPU_OK
        );
        assert_eq!(dec.action, VGPU_ACTION_DENY);
        assert_eq!(dec.would_deny, 1);

        assert_eq!(
            vgpu_allowlist_decide(
                VGPU_POLICY_SHADOW_VERIFY,
                VGPU_ALLOW_KIND_ALLOC_CLASS,
                0xc797,
                &raw mut dec
            ),
            VGPU_OK
        );
        assert_eq!(dec.action, VGPU_ACTION_FORWARD);
        assert_eq!(dec.would_deny, 1);

        assert_eq!(
            vgpu_allowlist_decide(
                VGPU_POLICY_PASSTHROUGH_RECORD,
                VGPU_ALLOW_KIND_ALLOC_CLASS,
                0x0000,
                &raw mut dec
            ),
            VGPU_OK
        );
        assert_eq!(dec.action, VGPU_ACTION_FORWARD);
        assert_eq!(dec.strict_action, VGPU_ACTION_EMULATE);
        assert_eq!(dec.log, 1);
    }
}

struct MockHw {
    regs: HashMap<u32, u32>,
    wall_ns: u64,
    mono_us: u64,
    frts_offset: u64,
    unloading: bool,
    tx: Vec<Vec<u8>>,
    rx: VecDeque<Vec<u8>>,
}

impl MockHw {
    fn new(frts_offset: u64) -> Self {
        let mut regs = HashMap::new();
        regs.insert(REG_PMC_BOOT_0, GA102_PMC_BOOT_0);
        regs.insert(REG_WPR2_ADDR_HI, 0);
        regs.insert(REG_WPR2_ADDR_LO, 0);
        regs.insert(REG_GSP_RISCV_CPUCTL, 0);
        regs.insert(REG_GFW_BOOT_PLM, 1);
        regs.insert(REG_GFW_BOOT_PROGRESS, GFW_BOOT_PROGRESS_OK);
        regs.insert(REG_GSP_HWCFG2, FALCON_HWCFG2_RISCV_PRESENT);
        regs.insert(REG_SEC2_HWCFG2, FALCON_HWCFG2_RISCV_PRESENT);
        regs.insert(REG_FUSE_GSP_DEBUG_DIS, FUSE_DEBUG_DIS_PROD_BIT);
        regs.insert(gsp_ucode_fuse_reg(1).unwrap(), 1 << 1);
        regs.insert(sec2_ucode_fuse_reg(1).unwrap(), 1 << 0);
        regs.insert(REG_PTIMER_PLM, PTIMER_PLM_WRITE_BIT);
        regs.insert(REG_GSP_CPUCTL, FALCON_CPUCTL_HALTED);
        regs.insert(REG_SEC2_CPUCTL, FALCON_CPUCTL_HALTED);
        Self {
            regs,
            wall_ns: 0x0001_0000_0000_0000,
            mono_us: 0,
            frts_offset,
            unloading: false,
            tx: Vec::new(),
            rx: VecDeque::new(),
        }
    }
}

unsafe extern "C" fn mock_read32(ctx: *mut c_void, off: u32) -> u32 {
    let hw = unsafe { &*(ctx.cast::<MockHw>()) };
    hw.regs.get(&off).copied().unwrap_or(0)
}

unsafe extern "C" fn mock_write32(ctx: *mut c_void, off: u32, val: u32) {
    let hw = unsafe { &mut *(ctx.cast::<MockHw>()) };
    hw.regs.insert(off, val);
    if (off == vgpu_hw::ga102::REG_GSP_RISCV_BCR_CTRL
        || off == vgpu_hw::ga102::REG_SEC2_RISCV_BCR_CTRL)
        && val == 0
    {
        hw.regs.insert(off, vgpu_hw::ga102::RISCV_BCR_CTRL_VALID);
    }
    if off == REG_GSP_CPUCTL && (val & FALCON_CPUCTL_STARTCPU) != 0 {
        hw.regs.insert(REG_GSP_CPUCTL, FALCON_CPUCTL_HALTED);
        if !hw.unloading {
            hw.regs.insert(REG_VBIOS_SCRATCH_0E, 0);
            let lo = ((hw.frts_offset >> 12) as u32) << WPR2_ADDR_VAL_SHIFT;
            hw.regs.insert(REG_WPR2_ADDR_LO, lo);
            hw.regs.insert(REG_WPR2_ADDR_HI, lo + (0x100 << WPR2_ADDR_VAL_SHIFT));
        }
    } else if off == REG_SEC2_CPUCTL && (val & FALCON_CPUCTL_STARTCPU) != 0 {
        hw.regs.insert(REG_SEC2_CPUCTL, FALCON_CPUCTL_HALTED);
        hw.regs.insert(REG_SEC2_MAILBOX0, 0);
        if hw.unloading {
            hw.regs.insert(REG_WPR2_ADDR_HI, 0);
            hw.regs.insert(REG_WPR2_ADDR_LO, 0);
            hw.regs.insert(REG_GSP_RISCV_CPUCTL, 0);
        } else {
            hw.regs.insert(REG_GSP_RISCV_CPUCTL, RISCV_CPUCTL_ACTIVE_STAT);
        }
    }
}

unsafe extern "C" fn mock_wall_ns(ctx: *mut c_void) -> u64 {
    let hw = unsafe { &*(ctx.cast::<MockHw>()) };
    hw.wall_ns
}

unsafe extern "C" fn mock_mono_us(ctx: *mut c_void) -> u64 {
    let hw = unsafe { &*(ctx.cast::<MockHw>()) };
    hw.mono_us
}

unsafe extern "C" fn mock_delay_us(ctx: *mut c_void, us: u64) {
    let hw = unsafe { &mut *(ctx.cast::<MockHw>()) };
    hw.mono_us += us;
    hw.wall_ns += us * 1000;
}

unsafe extern "C" fn mock_submit(ctx: *mut c_void, data: *const u8, len: usize) -> i32 {
    let hw = unsafe { &mut *(ctx.cast::<MockHw>()) };
    let slice = unsafe { core::slice::from_raw_parts(data, len) };
    if let Ok((_, rpc, _)) = decode_record(slice)
        && rpc.function == FN_UNLOADING_GUEST_DRIVER
    {
        hw.unloading = true;
        hw.regs.insert(REG_GSP_MAILBOX0, GSP_MAILBOX0_SUSPENDED);
    }
    hw.tx.push(slice.to_vec());
    VGPU_OK
}

unsafe extern "C" fn mock_poll_status(ctx: *mut c_void, out: *mut u8, cap: usize) -> isize {
    let hw = unsafe { &mut *(ctx.cast::<MockHw>()) };
    let Some(msg) = hw.rx.pop_front() else {
        return 0;
    };
    if msg.len() > cap {
        return -28;
    }
    let dst = unsafe { core::slice::from_raw_parts_mut(out, msg.len()) };
    dst.copy_from_slice(&msg);
    msg.len() as isize
}

#[test]
fn host_boot_ffi_full_lifecycle_via_c_callbacks() {
    let mut boot = VgpuHostBoot {
        magic: 0,
        storage: [0; 32],
    };
    unsafe {
        assert_eq!(vgpu_boot_state(&raw const boot), VGPU_BOOT_STATE_INVALID);
        assert_eq!(vgpu_boot_init(&raw mut boot), VGPU_OK);
        assert_eq!(vgpu_boot_state(&raw const boot), VGPU_BOOT_STATE_UNCHECKED);
    }

    let mut layout = VgpuWprLayout {
        fb_bytes: 0,
        non_wpr_heap_offset: 0,
        non_wpr_heap_size: 0,
        wpr_start: 0,
        wpr_end: 0,
        wpr_heap_offset: 0,
        wpr_heap_size: 0,
        fwimage_offset: 0,
        fwimage_size: 0,
        bootloader_offset: 0,
        bootloader_size: 0,
        frts_offset: 0,
        frts_size: 0,
        vga_workspace_offset: 0,
        vga_workspace_size: 0,
    };
    unsafe {
        assert_eq!(
            vgpu_boot_wpr_layout(
                &raw mut boot,
                24u64 << 30,
                0x20_0000,
                0x300_0000,
                &raw mut layout,
            ),
            VGPU_OK
        );
    }

    let mut hw = MockHw::new(layout.frts_offset);
    // Queue an INIT_DONE (res=0) status record for Stage 3e.
    let mut init_done_buf = [0u8; QUEUE_ELEM_SIZE];
    let hdr = RpcHeader::new(EV_INIT_DONE, 0, 0).unwrap();
    let n = encode_record(0, &hdr, &[], &mut init_done_buf).unwrap();
    hw.rx.push_back(init_done_buf[..n].to_vec());

    let ctx_ptr = (&raw mut hw).cast::<c_void>();
    let mmio = VgpuMmioOps {
        ctx: ctx_ptr,
        read32: Some(mock_read32),
        write32: Some(mock_write32),
    };
    let clock = VgpuClockOps {
        ctx: ctx_ptr,
        wall_time_ns: Some(mock_wall_ns),
        mono_us: Some(mock_mono_us),
        delay_us: Some(mock_delay_us),
    };
    let queue = VgpuQueueOps {
        ctx: ctx_ptr,
        submit: Some(mock_submit),
        poll_status: Some(mock_poll_status),
    };

    let mut boot0 = 0u32;
    let mut gsp_sig = 0xffu8;
    let mut sec2_sig = 0xffu8;
    let sys_info = [0u8; 32];
    let registry = [0u8; 16];
    let mut rx_buf = vec![0u8; QUEUE_ELEM_SIZE * 2];

    unsafe {
        assert_eq!(
            vgpu_boot_check_clean(&raw mut boot, &raw const mmio, &raw mut boot0),
            VGPU_OK
        );
        assert_eq!(boot0, GA102_PMC_BOOT_0);
        assert_eq!(vgpu_boot_state(&raw const boot), VGPU_BOOT_STATE_BOARD_CLEAN);

        assert_eq!(
            vgpu_boot_fwsec_frts(
                &raw mut boot,
                &raw const mmio,
                &raw const clock,
                1,
                &raw mut gsp_sig
            ),
            VGPU_OK
        );
        assert_eq!(gsp_sig, 1);
        assert_eq!(
            vgpu_boot_state(&raw const boot),
            VGPU_BOOT_STATE_FWSEC_FRTS_DONE
        );

        assert_eq!(
            vgpu_boot_preboot_rpcs(
                &raw mut boot,
                &raw const mmio,
                &raw const clock,
                &raw const queue,
                sys_info.as_ptr(),
                sys_info.len(),
                registry.as_ptr(),
                registry.len(),
            ),
            VGPU_OK
        );
        assert_eq!(
            vgpu_boot_state(&raw const boot),
            VGPU_BOOT_STATE_PREBOOT_RPCS_QUEUED
        );

        assert_eq!(
            vgpu_boot_booter_load(
                &raw mut boot,
                &raw const mmio,
                &raw const clock,
                0x5700_0144,
                0x1_0000_0000,
                1,
                &raw mut sec2_sig,
            ),
            VGPU_OK
        );
        assert_eq!(sec2_sig, 0);
        assert_eq!(
            vgpu_boot_state(&raw const boot),
            VGPU_BOOT_STATE_BOOTER_LOADED
        );

        assert_eq!(
            vgpu_boot_wait_init_done(
                &raw mut boot,
                &raw const mmio,
                &raw const clock,
                &raw const queue,
                0x5700_0144,
                0x1_0000_0000,
                rx_buf.as_mut_ptr(),
                rx_buf.len(),
            ),
            VGPU_OK
        );
        assert_eq!(vgpu_boot_state(&raw const boot), VGPU_BOOT_STATE_RM_INIT_DONE);

        assert_eq!(
            vgpu_boot_teardown(
                &raw mut boot,
                &raw const mmio,
                &raw const clock,
                &raw const queue
            ),
            VGPU_OK
        );
        assert_eq!(vgpu_boot_state(&raw const boot), VGPU_BOOT_STATE_TORN_DOWN);
    }

    // Dirty board refused cleanly with VGPU_ERR_DIRTY_BOARD
    let mut dirty_boot = VgpuHostBoot {
        magic: 0,
        storage: [0; 32],
    };
    hw.regs.insert(REG_WPR2_ADDR_HI, 0x1000);
    unsafe {
        assert_eq!(vgpu_boot_init(&raw mut dirty_boot), VGPU_OK);
        assert_eq!(
            vgpu_boot_check_clean(&raw mut dirty_boot, &raw const mmio, ptr::null_mut()),
            VGPU_ERR_DIRTY_BOARD
        );
    }
}

#[test]
fn ce_shadow_addr_domain_flags_persist_across_ffi_batches() {
    unsafe extern "C" fn pin_cb(_ctx: *mut c_void, gpa: u64, out: *mut u64) -> i32 {
        unsafe { *out = 0x2_0000_0000u64 + gpa };
        VGPU_OK
    }
    unsafe extern "C" fn acq_cb(_ctx: *mut c_void, _sva: u64, _want: u32) -> u32 {
        1
    }
    unsafe extern "C" fn walk_cb(
        _ctx: *mut c_void,
        _va: u64,
        _out_pa: *mut u64,
        _out_sys: *mut u32,
    ) -> i32 {
        -2 // -ENOENT
    }
    unsafe extern "C" fn bloom_cb(_ctx: *mut c_void, _gpa: u64) -> u32 {
        0
    }
    unsafe extern "C" fn zero_cb(_ctx: *mut c_void, _hpa: u64, _len: usize) -> u32 {
        0
    }
    unsafe extern "C" fn stage_sys_cb(_ctx: *mut c_void, _g: u64, _h: u64, _l: usize) -> u32 {
        0
    }
    unsafe extern "C" fn stage_va_cb(_ctx: *mut c_void, _v: u64, _h: u64, _l: usize) -> u32 {
        0
    }
    unsafe extern "C" fn stage_fill_cb(
        _ctx: *mut c_void,
        _k: u8,
        _ca: u32,
        _cb: u32,
        _h: u64,
        _l: usize,
    ) -> u32 {
        0
    }

    let inc_hdr = |subch: u32, meth: u32, cnt: u32| -> u32 {
        (1u32 << 29) | (cnt << 16) | (subch << 13) | ((meth >> 2) & 0xfff)
    };
    let ops = VgpuCeScanOpsC {
        ctx: ptr::null_mut(),
        pin_gpa: Some(pin_cb),
        wait_acquire_sem: Some(acq_cb),
        walk_chan_va: Some(walk_cb),
        test_bloom: Some(bloom_cb),
        is_host_vram_zero: Some(zero_cb),
        stage_precopy_sys: Some(stage_sys_cb),
        stage_precopy_va: Some(stage_va_cb),
        stage_precopy_fill: Some(stage_fill_cb),
        scan_phys_range: None,
    };

    let mut storage = [0u64; 1024];
    assert!(vgpu_ce_batch_size_v1() <= core::mem::size_of_val(&storage));
    let mut init_regs = VgpuCeChanRegsC {
        carry_non_ce_skip: 0,
        subch_mask: 1 << 4,
        addr_domain_flags: 0,
        pad: [0; 2],
        src_pm: 1,
        dst_pm: 0,
        in_hi: 0,
        in_lo: 0,
        out_hi: 0,
        out_lo: 0,
        pitch_in: 0,
        pitch_out: 0,
        line_len: 0,
        line_cnt: 1,
        remap_ca: 0,
        remap_cb: 0,
        remap_comp: 0,
        ce_sem_hi: 0,
        ce_sem_lo: 0,
        ce_sem_pay: 0,
        host_sem_hi: 0,
        host_sem_lo: 0,
        host_sem_pay: 0,
        host_sem_pay_hi: 0,
        host_sem_hi2: 0,
        host_sem_lo2: 0,
        host_sem_pay2: 0,
        dst_blk_size: 0,
        dst_width: 0,
        dst_height: 0,
        dst_depth: 0,
        dst_layer: 0,
        dst_origin: 0,
        src_blk_size: 0,
        src_width: 0,
        src_height: 0,
        src_depth: 0,
        src_layer: 0,
        src_origin: 0,
    };
    let slice_base = 0x0620_0000u64;
    let slice_size = 0x8000_0000u64;
    let mut dirty = 0u32;
    let mut sum1: VgpuCeBatchSummaryC = unsafe { core::mem::zeroed() };
    let mut pb1 = [
        inc_hdr(4, 0x0264, 1),
        0, // DST_PHYS_MODE = VID
        inc_hdr(4, 0x0400, 8),
        0x0000_0001,
        0x0000_0000,
        0x0000_0000,
        0x0010_0000,
        64,
        64,
        64,
        1,
        inc_hdr(4, 0x0300, 1),
        (1u32 << 13) | (1u32 << 7) | (1u32 << 8) | 2u32,
    ];
    unsafe {
        assert_eq!(
            vgpu_ce_batch_init_v1(
                storage.as_mut_ptr().cast(),
                &raw const init_regs,
                3, // is_ce_chan | is_shadowed
                0,
                slice_base,
                slice_size,
                ptr::null(),
                0,
            ),
            VGPU_OK
        );
        assert_eq!(
            vgpu_ce_scan_pb_v1(
                storage.as_mut_ptr().cast(),
                &raw const ops,
                pb1.as_mut_ptr(),
                pb1.len() as u32,
                &raw mut dirty,
            ),
            VGPU_OK
        );
        let mut dirty_pages = [0u64; 4];
        let mut dirty_masks = [0u64; 4];
        assert_eq!(
            vgpu_ce_batch_finish_v1(
                storage.as_mut_ptr().cast(),
                &raw mut sum1,
                dirty_pages.as_mut_ptr(),
                dirty_pages.len() as u32,
                ptr::null_mut(),
                0,
            ),
            VGPU_OK
        );
        assert_eq!(
            vgpu_ce_batch_dirty_masks_v1(
                storage.as_mut_ptr().cast(),
                dirty_masks.as_mut_ptr(),
                dirty_masks.len() as u32,
            ),
            VGPU_OK
        );
        assert_eq!(sum1.dirty_cnt, 1);
        assert_eq!(dirty_pages[0], 0x0010_0000);
        assert_eq!(dirty_masks[0], 1u64);
    }
    // Batch 1 relocated OFFSET_OUT -> domain flags MUST be persisted in sum1.regs!
    assert_ne!(sum1.regs.addr_domain_flags & 0x0cu8, 0);
    init_regs = sum1.regs;

    // Batch 2a (separately initialized via FFI with persisted regs): virtual DST launch
    // refreshing ONLY OUT_LO MUST REJECT!
    let mut pb2_bad = [
        inc_hdr(4, 0x040c, 1),
        0x0000_2000,
        inc_hdr(4, 0x0300, 1),
        (1u32 << 7) | (1u32 << 8) | 2u32,
    ];
    unsafe {
        assert_eq!(
            vgpu_ce_batch_init_v1(
                storage.as_mut_ptr().cast(),
                &raw const init_regs,
                3,
                0,
                slice_base,
                slice_size,
                ptr::null(),
                0,
            ),
            VGPU_OK
        );
        assert_eq!(
            vgpu_ce_scan_pb_v1(
                storage.as_mut_ptr().cast(),
                &raw const ops,
                pb2_bad.as_mut_ptr(),
                pb2_bad.len() as u32,
                &raw mut dirty,
            ),
            VGPU_ERR_DENIED
        );
    }

    // Batch 2b: refreshing BOTH OUT_HI and OUT_LO clears domain flags and SUCCEEDS!
    let mut pb2_ok = [
        inc_hdr(4, 0x0408, 2),
        0x0000_0002,
        0x0000_2000,
        inc_hdr(4, 0x0300, 1),
        (1u32 << 7) | (1u32 << 8) | 2u32,
    ];
    let mut sum2: VgpuCeBatchSummaryC = unsafe { core::mem::zeroed() };
    unsafe {
        assert_eq!(
            vgpu_ce_batch_init_v1(
                storage.as_mut_ptr().cast(),
                &raw const init_regs,
                3,
                0,
                slice_base,
                slice_size,
                ptr::null(),
                0,
            ),
            VGPU_OK
        );
        assert_eq!(
            vgpu_ce_scan_pb_v1(
                storage.as_mut_ptr().cast(),
                &raw const ops,
                pb2_ok.as_mut_ptr(),
                pb2_ok.len() as u32,
                &raw mut dirty,
            ),
            VGPU_OK
        );
        assert_eq!(
            vgpu_ce_batch_finish_v1(
                storage.as_mut_ptr().cast(),
                &raw mut sum2,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                0,
            ),
            VGPU_OK
        );
    }
    assert_eq!(sum2.regs.addr_domain_flags, 0);
}

#[test]
fn ce_shadow_completion_ends_on_sem_execute_and_next_batch_restores_sticky_regs() {
    let mut ring_buf = [0u64; 1024];
    let ring = ring_buf.as_mut_ptr().cast::<c_void>();
    unsafe {
        assert_eq!(vgpu_ce_shadow_init_v1(ring, 64, 16, 16), VGPU_OK);
    }

    // Batch 1: guest writes 4 sticky semaphore regs, host appends 9-dword trailer
    // terminating STRICTLY on SEM_EXECUTE (zero words follow the retirement signal).
    let mut res1: VgpuCeShadowReservationC = unsafe { core::mem::zeroed() };
    let mut comp_pb = [0u32; 9];
    let mut comp_dw = 0u32;
    let mut g0 = 0u32;
    let mut g1 = 0u32;
    let mut hw_put = 0u32;
    let mut ret: VgpuCeShadowRetireC = unsafe { core::mem::zeroed() };
    unsafe {
        assert_eq!(vgpu_ce_shadow_reserve_v1(ring, 16 + 9, 2, 1, &raw mut res1), VGPU_OK);
        assert_eq!(
            vgpu_ce_shadow_build_comp_pb_slot_v1(comp_pb.as_mut_ptr(), 9, 1, 0, &raw mut comp_dw),
            VGPU_OK
        );
        assert_eq!(comp_dw, 9);
        assert_eq!(comp_pb[3], 0x2005_0017);
        assert_eq!(comp_pb[8], 0x0110_0001); // SEM_EXECUTE is the final word!
        assert_eq!(
            vgpu_ce_shadow_rebuild_gpe_slot_v1(ring, res1.res_id, 0, 0, 0, 16, comp_dw, &raw mut g0, &raw mut g1),
            VGPU_OK
        );
        assert_eq!((g1 >> 10) & 0x001f_ffff, 9); // Final GPE length == 9 dwords -> ends on SEM_EXECUTE!
        assert_eq!(vgpu_ce_shadow_seal_v1(ring), VGPU_OK);
        assert_eq!(vgpu_ce_shadow_publish_v1(ring, 1, 1, 1, &raw mut hw_put), VGPU_OK);
        assert_eq!(vgpu_ce_shadow_retire_v1(ring, 1, 1, 1, &raw mut ret), VGPU_OK);
        assert_eq!(ret.retired_count, 1);
    }

    // Batch 2 (immediate ring reuse): next reservation charges the 5-dword host prefix
    // restoring all 4 sticky guest semaphore registers before the batch's first guest method.
    let mut res2: VgpuCeShadowReservationC = unsafe { core::mem::zeroed() };
    let mut restore_pb = [0u32; 5];
    let mut restore_dw = 0u32;
    unsafe {
        assert_eq!(vgpu_ce_shadow_reserve_v1(ring, 5 + 8 + 9, 3, 2, &raw mut res2), VGPU_OK);
        assert_eq!(
            vgpu_ce_shadow_build_restore_pb_v1(
                restore_pb.as_mut_ptr(),
                5,
                0x1111_2220,
                0x0000_00aa,
                0xdead_beef,
                0xcafe_babe,
                &raw mut restore_dw,
            ),
            VGPU_OK
        );
        assert_eq!(restore_dw, 5);
        assert_eq!(restore_pb, [0x2004_0017, 0x1111_2220, 0x0000_00aa, 0xdead_beef, 0xcafe_babe]);
        assert_eq!(
            vgpu_ce_shadow_rebuild_gpe_slot_v1(ring, res2.res_id, 0, 0, 0, 0, restore_dw, &raw mut g0, &raw mut g1),
            VGPU_OK
        );
        assert_eq!((g1 >> 10) & 0x001f_ffff, 5);
        assert_eq!(vgpu_ce_shadow_seal_v1(ring), VGPU_OK);
        assert_eq!(vgpu_ce_shadow_publish_v1(ring, 1, 1, 2, &raw mut hw_put), VGPU_OK);
    }
}

#[test]
fn chip_detect_and_fw_paths_ffi_fail_closed_and_match_ga102() {
    assert_eq!(vgpu_pci_candidate_v1(0x10de, 0x2204), VGPU_OK); // RTX 3090 (GA102)
    assert_eq!(vgpu_pci_candidate_v1(0x10de, 0x2206), VGPU_OK); // RTX 3080 (GA102)
    assert_eq!(vgpu_pci_candidate_v1(0x10de, 0x2504), VGPU_OK); // RTX 3060 LHR (GA106)
    assert_eq!(vgpu_pci_candidate_v1(0x10de, 0x25a0), VGPU_OK); // RTX 3050 Ti Mobile (GA107)
    assert_eq!(vgpu_pci_candidate_v1(0x10de, 0x2b85), VGPU_OK); // RTX 5090 (GB202)
    assert_eq!(vgpu_pci_candidate_v1(0x10de, 0x2c02), VGPU_OK); // RTX 5080 (GB203)
    assert_eq!(vgpu_pci_candidate_v1(0x10de, 0x2f04), VGPU_OK); // RTX 5070 (GB205)
    assert_eq!(vgpu_pci_candidate_v1(0x10de, 0x2684), VGPU_OK); // RTX 4090 (AD102)
    assert_eq!(vgpu_pci_candidate_v1(0x10de, 0x2704), VGPU_OK); // RTX 4080 (AD103)
    assert_eq!(vgpu_pci_candidate_v1(0x10de, 0x2786), VGPU_OK); // RTX 4070 (AD104)
    assert_eq!(vgpu_pci_candidate_v1(0x10de, 0x2803), VGPU_OK); // RTX 4060 Ti (AD106)
    assert_eq!(vgpu_pci_candidate_v1(0x10de, 0x2882), VGPU_OK); // RTX 4060 (AD107)
    assert_eq!(vgpu_pci_candidate_v1(0x10de, 0x28a3), VGPU_OK); // RTX 3050 A (AD107M)
    assert_eq!(vgpu_pci_candidate_v1(0x10de, 0x1e04), VGPU_OK); // RTX 2080 Ti (TU102)
    assert_eq!(vgpu_pci_candidate_v1(0x10de, 0x1ed3), VGPU_OK); // RTX 2080 SUPER Max-Q (TU104)
    assert_eq!(vgpu_pci_candidate_v1(0x10de, 0x1eb8), VGPU_OK); // Tesla T4 (TU104GL)
    assert_eq!(vgpu_pci_candidate_v1(0x10de, 0x1f06), VGPU_OK); // RTX 2060 SUPER (TU106)
    assert_eq!(vgpu_pci_candidate_v1(0x10de, 0x2182), VGPU_OK); // GTX 1660 Ti (TU116)
    assert_eq!(vgpu_pci_candidate_v1(0x10de, 0x1f82), VGPU_OK); // GTX 1650 (TU117)
    assert_eq!(vgpu_pci_candidate_v1(0x10de, 0x1b06), VGPU_ERR_UNSUPPORTED); // GTX 1080 Ti (GP102)
    assert_eq!(vgpu_pci_candidate_v1(0x10de, 0x20b0), VGPU_ERR_UNSUPPORTED); // A100 (GA100)

    let mut info = VgpuChipInfoV1::default();
    let good = VgpuChipProbeV1 {
        pci_vendor: 0x10de,
        pci_device: 0x2204,
        boot0_state: VGPU_REG_STATE_VALID,
        boot0_raw: GA102_PMC_BOOT_0,
        boot42_state: VGPU_REG_STATE_VALID,
        boot42_raw: 0x172a_1000,
    };
    unsafe {
        assert_eq!(vgpu_chip_detect_v1(&raw const good, &raw mut info), VGPU_OK);
    }
    assert_eq!(info.profile_id, VGPU_CHIP_PROFILE_GA102_RTX3090);
    assert_eq!(info.fw_manifest_id, VGPU_FW_MANIFEST_GA102_570_144);
    assert_eq!(info.reg_vf_doorbell, 0x00bb_0090);
    assert_eq!(info.reg_mmu_inv_lo, 0x00b8_30a0);
    assert_eq!(info.reg_mmu_inv_hi, 0x00b8_30a4);
    assert_eq!(info.reg_mmu_inv_trigger, 0x00b8_30b0);
    assert_eq!(info.mmu_inv_trigger_val, 0x8000_0023);
    assert_eq!(info.gpu_va_bits, 49);
    assert_eq!(info.gpfifo_va_bits, 40);
    assert_eq!(info.dma_mask_bits, 40);
    assert_eq!(info.guest_pci_vendor, 0x10de);
    assert_eq!(info.guest_pci_device, 0x2204);
    assert_eq!(info.guest_pci_subsys_vendor, 0x1458);
    assert_eq!(info.guest_pci_subsys_device, 0x4044);
    assert_eq!(info.guest_pci_rev, 0xa1);

    // Bit-8 difference in BOOT_0, bit-29 difference in BOOT_42, unread, failed/PRI,
    // and GB202 mismatch MUST fail closed with profile_id == 0!
    for &(probe, expect_rc) in &[
        (
            VgpuChipProbeV1 {
                boot0_raw: GA102_PMC_BOOT_0 | (1u32 << 8),
                ..good
            },
            VGPU_ERR_UNSUPPORTED,
        ),
        (
            VgpuChipProbeV1 {
                boot42_raw: 0x172a_1000 | (1u32 << 29),
                ..good
            },
            VGPU_ERR_UNSUPPORTED,
        ),
        (
            VgpuChipProbeV1 {
                boot42_state: VGPU_REG_STATE_UNREAD,
                ..good
            },
            VGPU_ERR_UNSUPPORTED,
        ),
        (
            VgpuChipProbeV1 {
                boot0_state: VGPU_REG_STATE_FAILED,
                ..good
            },
            VGPU_ERR_PRI,
        ),
        (
            VgpuChipProbeV1 {
                boot0_raw: 0xbadf_0000,
                ..good
            },
            VGPU_ERR_PRI,
        ),
        (
            VgpuChipProbeV1 {
                boot0_raw: 0xbb20_00a1,
                boot42_raw: 0x1b2a_1000,
                ..good
            },
            VGPU_ERR_UNSUPPORTED,
        ),
    ] {
        unsafe {
            assert_eq!(vgpu_chip_detect_v1(&raw const probe, &raw mut info), expect_rc);
        }
        assert_eq!(info.profile_id, VGPU_CHIP_PROFILE_NONE);
    }

    let mut fw = VgpuChipFwPathsV1::default();
    unsafe {
        assert_eq!(vgpu_chip_fw_paths_v1(0, &raw mut fw), VGPU_ERR_UNSUPPORTED);
        assert_eq!(fw.has_booter_load, 0);
        assert_eq!(
            vgpu_chip_fw_paths_v1(VGPU_FW_MANIFEST_GA102_570_144, &raw mut fw),
            VGPU_OK
        );
    }
    assert_eq!(fw.has_booter_load, 1);
    assert_eq!(fw.has_booter_unload, 1);
    assert!(fw.gsp.starts_with(b"nvidia/ga102/gsp/gsp-570.144.bin\0"));
    assert!(fw.bootloader.starts_with(b"nvidia/ga102/gsp/bootloader-570.144.bin\0"));
    assert!(fw.booter_load.starts_with(b"nvidia/ga102/gsp/booter_load-570.144.bin\0"));
    assert!(fw.booter_unload.starts_with(b"nvidia/ga102/gsp/booter_unload-570.144.bin\0"));

    // Ada Lovelace AD102 manifest paths & chip detection end-to-end.
    unsafe {
        assert_eq!(
            vgpu_chip_fw_paths_v1(VGPU_FW_MANIFEST_AD102_570_144, &raw mut fw),
            VGPU_OK
        );
    }
    assert_eq!(fw.has_booter_load, 1);
    assert_eq!(fw.has_booter_unload, 1);
    assert_eq!(fw.has_fmc, 0);
    assert!(fw.gsp.starts_with(b"nvidia/ad102/gsp/gsp-570.144.bin\0"));
    assert!(fw.bootloader.starts_with(b"nvidia/ad102/gsp/bootloader-570.144.bin\0"));
    assert!(fw.booter_load.starts_with(b"nvidia/ad102/gsp/booter_load-570.144.bin\0"));
    assert!(fw.booter_unload.starts_with(b"nvidia/ad102/gsp/booter_unload-570.144.bin\0"));

    let probe_4090 = VgpuChipProbeV1 {
        pci_vendor: 0x10de,
        pci_device: 0x2684,
        boot0_state: VGPU_REG_STATE_VALID,
        boot0_raw: 0x1920_00a1,
        boot42_state: VGPU_REG_STATE_VALID,
        boot42_raw: 0x192a_1000,
    };
    let mut info_4090 = VgpuChipInfoV1::default();
    unsafe {
        assert_eq!(
            vgpu_chip_detect_v1(&raw const probe_4090, &raw mut info_4090),
            VGPU_OK
        );
    }
    assert_eq!(info_4090.profile_id, VGPU_CHIP_PROFILE_AD102_RTX4090);
    assert_eq!(info_4090.fw_manifest_id, VGPU_FW_MANIFEST_AD102_570_144);
    assert_eq!(info_4090.chip_id, 0x192);
    assert_eq!(info_4090.guest_pci_device, 0x2684);
    assert_eq!(info_4090.guest_bar0_pmc_boot_0, 0x1920_00a1);
    assert_eq!(info_4090.guest_bar0_pmc_boot_42, 0x192a_1000);

    // Turing TU10x & TU11x manifest paths & chip detection end-to-end.
    unsafe {
        assert_eq!(
            vgpu_chip_fw_paths_v1(VGPU_FW_MANIFEST_TU102_570_144, &raw mut fw),
            VGPU_OK
        );
    }
    assert_eq!(fw.has_booter_load, 1);
    assert_eq!(fw.has_booter_unload, 1);
    assert_eq!(fw.has_fmc, 0);
    assert!(fw.gsp.starts_with(b"nvidia/tu102/gsp/gsp-570.144.bin\0"));
    assert!(fw.bootloader.starts_with(b"nvidia/tu102/gsp/bootloader-570.144.bin\0"));
    assert!(fw.booter_load.starts_with(b"nvidia/tu102/gsp/booter_load-570.144.bin\0"));
    assert!(fw.booter_unload.starts_with(b"nvidia/tu102/gsp/booter_unload-570.144.bin\0"));
    unsafe {
        assert_eq!(
            vgpu_chip_fw_paths_v1(VGPU_FW_MANIFEST_TU116_570_144, &raw mut fw),
            VGPU_OK
        );
    }
    assert!(fw.booter_load.starts_with(b"nvidia/tu116/gsp/booter_load-570.144.bin\0"));
    assert!(fw.booter_unload.starts_with(b"nvidia/tu116/gsp/booter_unload-570.144.bin\0"));

    let probe_2080s = VgpuChipProbeV1 {
        pci_vendor: 0x10de,
        pci_device: 0x1ed3,
        boot0_state: VGPU_REG_STATE_VALID,
        boot0_raw: 0x1640_00a1,
        boot42_state: VGPU_REG_STATE_VALID,
        boot42_raw: 0x164a_1000,
    };
    let mut info_2080s = VgpuChipInfoV1::default();
    unsafe {
        assert_eq!(
            vgpu_chip_detect_v1(&raw const probe_2080s, &raw mut info_2080s),
            VGPU_OK
        );
    }
    assert_eq!(info_2080s.profile_id, VGPU_CHIP_PROFILE_TU102_RTX2080TI);
    assert_eq!(info_2080s.fw_manifest_id, VGPU_FW_MANIFEST_TU102_570_144);
    assert_eq!(info_2080s.chip_id, 0x164);
    assert_eq!(info_2080s.reg_fuse_gsp_debug_dis, 0x0002_174c);
    assert_eq!(info_2080s.reg_gsp_riscv_cpuctl, 0x0011_1240);
    assert_eq!(info_2080s.reg_usable_fb_size_mb, 0);
    assert_eq!(info_2080s.supports_rebar_bar1, 0);
    assert_eq!(info_2080s.guest_pci_device, 0x1ed3);
    assert_eq!(info_2080s.guest_bar0_pmc_boot_0, 0x1640_00a1);
    assert_eq!(info_2080s.guest_bar0_pmc_boot_42, 0x164a_1000);

    // Sibling SKU (RTX 5080 GB203) chip detection + vgpu_guest_bar0_init_chip_v1 end-to-end.
    let probe_5080 = VgpuChipProbeV1 {
        pci_vendor: 0x10de,
        pci_device: 0x2c02,
        boot0_state: VGPU_REG_STATE_VALID,
        boot0_raw: 0x1b30_00a1,
        boot42_state: VGPU_REG_STATE_VALID,
        boot42_raw: 0x1b3a_1000,
    };
    let mut info_5080 = VgpuChipInfoV1::default();
    let mut bar0_buf = vec![0u64; vgpu_guest_bar0_storage_size().div_ceil(8)];
    let bar0_ptr = bar0_buf.as_mut_ptr().cast::<VgpuGuestBar0>();
    let mut reg_val = 0u32;
    unsafe {
        assert_eq!(
            vgpu_chip_detect_v1(&raw const probe_5080, &raw mut info_5080),
            VGPU_OK
        );
        assert_eq!(info_5080.profile_id, VGPU_CHIP_PROFILE_GB202_RTX5090);
        assert_eq!(info_5080.chip_id, 0x1b3);
        assert_eq!(info_5080.guest_pci_device, 0x2c02);
        assert_eq!(info_5080.guest_bar0_pmc_boot_0, 0x1b30_00a1);
        assert_eq!(info_5080.guest_bar0_pmc_boot_42, 0x1b3a_1000);
        assert_eq!(
            vgpu_guest_bar0_init_chip_v1(bar0_ptr, 4u64 << 30, &raw const info_5080),
            VGPU_OK
        );
        assert_eq!(vgpu_guest_bar0_read32(bar0_ptr, 0x0000, 0, &raw mut reg_val), 1);
        assert_eq!(reg_val, 0x1b30_00a1);
        assert_eq!(vgpu_guest_bar0_read32(bar0_ptr, 0x0a00, 0, &raw mut reg_val), 1);
        assert_eq!(reg_val, 0x1b3a_1000);
        // Blackwell REG_GSP_RESET_PLM (0x0011_03c4) must report all-enabled on GB203 too!
        assert_eq!(
            vgpu_guest_bar0_read32(bar0_ptr, 0x0011_03c4, 0, &raw mut reg_val),
            1
        );
        assert_ne!(reg_val, 0);
        // Zeroed/invalid VgpuChipInfoV1 must fail closed.
        let bad_info = VgpuChipInfoV1::default();
        assert_eq!(
            vgpu_guest_bar0_init_chip_v1(bar0_ptr, 4u64 << 30, &raw const bad_info),
            VGPU_ERR_INVAL
        );
    }

    // 96 GiB workstation card (e.g. RTX PRO 6000 Blackwell) must build cleanly in VgpuFbHeap.
    let mut big_buf = vec![0u64; vgpu_fbheap_storage_size().div_ceil(8)];
    let big_h = big_buf.as_mut_ptr().cast::<VgpuFbHeap>();
    let fb_96g = 96u64 << 30;
    let usable_94g = 94u64 << 30;
    let usable_base_1g = 1u64 << 30;
    unsafe {
        assert_eq!(vgpu_fbheap_init(big_h), VGPU_OK);
        assert_eq!(vgpu_fbheap_build(big_h, fb_96g, usable_base_1g, usable_94g), VGPU_OK);
    }
}

#[test]
fn ffi_inst_cnt_cap_256_and_bar1_v3_ept_abi() {
    extern "C" fn dummy_read(_ctx: *mut c_void, _pa: u64, _is_sys: u32, dst: *mut u8, len: usize) -> i32 {
        unsafe { ptr::write_bytes(dst, 0, len) };
        0
    }
    extern "C" fn dummy_write(_ctx: *mut c_void, _pa: u64, _src: *const u8, _len: usize) -> i32 {
        0
    }
    extern "C" fn dummy_note(_ctx: *mut c_void, _addr: u64) {}

    // VgpuBar1MirrorStatsC MUST remain ABI-stable at 16 bytes.
    assert_eq!(core::mem::size_of::<VgpuBar1MirrorStatsC>(), 16);

    let insts: Vec<u64> = (0u64..257u64).map(|i| 0x0010_0000u64 + i * 0x1000u64).collect();

    // 1. CE batch init: accept 129 and 256, fail closed on 257 (no silent clipping).
    let ce_sz = vgpu_ce_batch_size_v1();
    let mut ce_buf = vec![0u128; ce_sz.div_ceil(16)];
    let regs = VgpuCeChanRegsC {
        carry_non_ce_skip: 0,
        subch_mask: 0,
        addr_domain_flags: 0,
        pad: [0; 2],
        src_pm: 0,
        dst_pm: 0,
        in_hi: 0,
        in_lo: 0,
        out_hi: 0,
        out_lo: 0,
        pitch_in: 0,
        pitch_out: 0,
        line_len: 0,
        line_cnt: 1,
        remap_ca: 0,
        remap_cb: 0,
        remap_comp: 0,
        ce_sem_hi: 0,
        ce_sem_lo: 0,
        ce_sem_pay: 0,
        host_sem_hi: 0,
        host_sem_lo: 0,
        host_sem_pay: 0,
        host_sem_pay_hi: 0,
        host_sem_hi2: 0,
        host_sem_lo2: 0,
        host_sem_pay2: 0,
        dst_blk_size: 0,
        dst_width: 0,
        dst_height: 0,
        dst_depth: 0,
        dst_layer: 0,
        dst_origin: 0,
        src_blk_size: 0,
        src_width: 0,
        src_height: 0,
        src_depth: 0,
        src_layer: 0,
        src_origin: 0,
    };
    unsafe {
        assert_eq!(
            vgpu_ce_batch_init_v1(
                ce_buf.as_mut_ptr().cast::<c_void>(),
                &raw const regs,
                1,
                0,
                0x1_0000_0000,
                0x4000_0000,
                insts.as_ptr(),
                129,
            ),
            VGPU_OK
        );
        assert_eq!(
            vgpu_ce_batch_init_v1(
                ce_buf.as_mut_ptr().cast::<c_void>(),
                &raw const regs,
                1,
                0,
                0x1_0000_0000,
                0x4000_0000,
                insts.as_ptr(),
                256,
            ),
            VGPU_OK
        );
        assert_eq!(
            vgpu_ce_batch_init_v1(
                ce_buf.as_mut_ptr().cast::<c_void>(),
                &raw const regs,
                1,
                0,
                0x1_0000_0000,
                0x4000_0000,
                insts.as_ptr(),
                257,
            ),
            VGPU_ERR_INVAL
        );
    }

    // 2. BAR1 v1 and v3_ept: accept 129 and 256, reject 257; reject inverted ept_slot_lo > ept_slot_hi.
    let ops = VgpuBar1MirrorOpsC {
        ctx: ptr::null_mut(),
        read_guest: Some(dummy_read),
        write_vram: Some(dummy_write),
        note_pt_bloom: Some(dummy_note),
        note_mapped_4k: Some(dummy_note),
        note_mapped_2m: Some(dummy_note),
    };
    let g_pd0 = [0u64; 4];
    let mut pd0_cache = [0u64; 4];
    let mut pt_hash = [0u64; 4];
    let mut scratch_buf = vec![0u64; vgpu_bar1_scratch_size().div_ceil(8)];
    let mut stats = VgpuBar1MirrorStatsC {
        changed: 0,
        has_mapped_vram: 0,
        vid_cnt: 0,
        sys_cnt: 0,
    };
    unsafe {
        for &(cnt, want) in &[(129u32, VGPU_OK), (256u32, VGPU_OK), (257u32, VGPU_ERR_INVAL)] {
            assert_eq!(
                vgpu_bar1_mirror_pd0_v1(
                    &raw const ops,
                    0x1_0000_0000,
                    0x4000_0000,
                    g_pd0.as_ptr(),
                    2,
                    0x2_0000_0000,
                    0x2_0100_0000,
                    0x100,
                    insts.as_ptr(),
                    cnt,
                    pd0_cache.as_mut_ptr(),
                    pt_hash.as_mut_ptr(),
                    scratch_buf.as_mut_ptr().cast::<VgpuBar1Scratch>(),
                    &raw mut stats,
                ),
                want
            );
            assert_eq!(
                vgpu_bar1_mirror_pd0_v3_ept(
                    &raw const ops,
                    0x1_0000_0000,
                    0x4000_0000,
                    g_pd0.as_ptr(),
                    2,
                    0,
                    2,
                    0x2_0000_0000,
                    0x2_0100_0000,
                    0x100,
                    insts.as_ptr(),
                    cnt,
                    pd0_cache.as_mut_ptr(),
                    pt_hash.as_mut_ptr(),
                    scratch_buf.as_mut_ptr().cast::<VgpuBar1Scratch>(),
                    &raw mut stats,
                ),
                want
            );
        }
        // Inverted EPT slot bounds MUST fail closed with VGPU_ERR_INVAL.
        assert_eq!(
            vgpu_bar1_mirror_pd0_v3_ept(
                &raw const ops,
                0x1_0000_0000,
                0x4000_0000,
                g_pd0.as_ptr(),
                2,
                2,
                1,
                0x2_0000_0000,
                0x2_0100_0000,
                0x100,
                insts.as_ptr(),
                1,
                pd0_cache.as_mut_ptr(),
                pt_hash.as_mut_ptr(),
                scratch_buf.as_mut_ptr().cast::<VgpuBar1Scratch>(),
                &raw mut stats,
            ),
            VGPU_ERR_INVAL
        );
        // BAR1 v1 preserves 129..=256 slot support; staged v3_ept rejects >128 slots.
        let g_pd0_129 = vec![0u64; 129 * 2];
        let mut pd0_cache_129 = vec![0u64; 129 * 2];
        let mut pt_hash_129 = vec![0u64; 129 * 2];
        assert_eq!(
            vgpu_bar1_mirror_pd0_v1(
                &raw const ops,
                0x1_0000_0000,
                0x4000_0000,
                g_pd0_129.as_ptr(),
                129,
                0x2_0000_0000,
                0x2_0100_0000,
                0x100,
                insts.as_ptr(),
                1,
                pd0_cache_129.as_mut_ptr(),
                pt_hash_129.as_mut_ptr(),
                scratch_buf.as_mut_ptr().cast::<VgpuBar1Scratch>(),
                &raw mut stats,
            ),
            VGPU_OK
        );
        assert_eq!(
            vgpu_bar1_mirror_pd0_v3_ept(
                &raw const ops,
                0x1_0000_0000,
                0x4000_0000,
                g_pd0_129.as_ptr(),
                129,
                0,
                128,
                0x2_0000_0000,
                0x2_0100_0000,
                0x100,
                insts.as_ptr(),
                1,
                pd0_cache_129.as_mut_ptr(),
                pt_hash_129.as_mut_ptr(),
                scratch_buf.as_mut_ptr().cast::<VgpuBar1Scratch>(),
                &raw mut stats,
            ),
            VGPU_ERR_INVAL
        );
    }

    // 3. vgpu_mdev_handle_rpc_v2 requires exact inst_cap == 256 with valid non-null cfg/ops.
    {
        extern "C" fn rpc_post(_: *mut c_void, _: u32, _: u32, _: u32, _: *const u8, _: usize) {}
        extern "C" fn rpc_raw(
            _: *mut c_void, _: u32, _: *const u8, _: usize, _: *mut u8, _: usize, _: *mut u32, _: *mut usize,
        ) -> i32 { -5 }
        extern "C" fn rpc_snap(_: *mut c_void, _: *mut u8, _: usize, _: *mut usize) -> i32 { -5 }
        extern "C" fn rpc_u32_id(_: *mut c_void, v: u32) -> u32 { v }
        extern "C" fn rpc_pre_prot_ok(_: *mut c_void, _: u64) -> u32 { 1 }
        extern "C" fn rpc_rollback_inst(_: *mut c_void, _: u64, _: u32) {}
        extern "C" fn rpc_u32_zero(_: *mut c_void, _: u32) -> u32 { 0 }
        extern "C" fn rpc_pin(_: *mut c_void, _: u64, _: *mut u64) -> i32 { -5 }
        extern "C" fn rpc_pin_c(_: *mut c_void, _: u64, _: u64, _: *mut u64) -> i32 { -5 }
        extern "C" fn rpc_insts(_: *mut c_void, _: *mut u64, _: u32) -> u32 { 0 }
        extern "C" fn rpc_bar(_: *mut c_void, _: u32, _: u64, _: u64) {}
        extern "C" fn rpc_bool0(_: *mut c_void) -> u32 { 0 }
        extern "C" fn rpc_void0(_: *mut c_void) {}
        extern "C" fn rpc_root_c(_: *mut c_void, _: u32, _: u32, _: u32) -> u32 { 0 }
        extern "C" fn rpc_chan_c(_: *mut c_void, _: *const vgpu_ffi::VgpuChanAllocCommitC) {}
        extern "C" fn rpc_quad(_: *mut c_void, _: u32, _: u32, _: u32, _: u32) {}
        extern "C" fn rpc_eng_pre(_: *mut c_void, _: u32, _: u32, _: u32, _: u32) -> u32 { 0 }
        extern "C" fn rpc_sgl_fin(_: *mut c_void, _: u32, _: u32, _: u32) {}
        extern "C" fn rpc_vas(_: *mut c_void, _: u64, _: *mut vgpu_ffi::VgpuVasReserveLevelC, _: u32) -> u32 { 0 }
        extern "C" fn rpc_gtry(_: *mut c_void, _: u32, _: *const vgpu_ffi::VgpuPromoteEntryMetaC, _: u32) -> u32 { 0 }
        extern "C" fn rpc_grec(_: *mut c_void, _: u16, _: u32, _: u64, _: u64, _: u64, _: *mut u64) -> i32 { -5 }
        extern "C" fn rpc_void1(_: *mut c_void, _: u32) {}
        extern "C" fn rpc_bind(_: *mut c_void, _: u32, _: u32, _: u32, _: *mut u32) -> u32 { 0 }
        extern "C" fn rpc_pair_b(_: *mut c_void, _: u32, _: u32) -> u32 { 0 }
        extern "C" fn rpc_pair_v(_: *mut c_void, _: u32, _: u32) {}
        extern "C" fn rpc_pd_p(_: *mut c_void, _: u32, _: u32, _: u64, _: u32, _: *mut i32, _: *mut u64) -> i32 { -5 }
        extern "C" fn rpc_pd_c(_: *mut c_void, _: i32, _: u32, _: u32, _: u32, _: u64, _: u32, _: u64) -> i32 { 0 }

        let rpc_cfg = VgpuRpcVmCfgC {
            vm_id: 1,
            handle_prefix: 0xc1a1_0000,
            slice_base: 0x1_0000_0000,
            slice_size: 0x4000_0000,
            guest_bar1_bytes: 0x1000_0000,
            rusd_dma: 0,
            has_rusd: 0,
            profile_id: VGPU_CHIP_PROFILE_NONE, // returns VGPU_ERR_DENIED once inst_cap & ops pass!
            gb10b_carveout_seen: 0,
            reserved: 0,
        };
        let rpc_ops = VgpuRpcMedOpsC {
            ctx: ptr::null_mut(),
            post_reply: Some(rpc_post),
            host_raw_rpc: Some(rpc_raw),
            copy_static_info_snapshot: Some(rpc_snap),
            remap_handle_in: Some(rpc_u32_id),
            is_internal_handle: Some(rpc_u32_zero),
            pin_gpa: Some(rpc_pin),
            pin_contig_or_dma: Some(rpc_pin_c),
            snapshot_insts: Some(rpc_insts),
            on_update_bar_pde: Some(rpc_bar),
            on_unload_guest: Some(rpc_bool0),
            alloc_root_has_slot: Some(rpc_bool0),
            alloc_root_commit: Some(rpc_root_c),
            alloc_chan_has_slot: Some(rpc_bool0),
            alloc_chan_commit: Some(rpc_chan_c),
            alloc_tsg_commit: Some(rpc_quad),
            alloc_engine_pre: Some(rpc_eng_pre),
            alloc_engine_post: Some(rpc_quad),
            ctrl_singleton_acquire: Some(rpc_u32_zero),
            ctrl_singleton_finish: Some(rpc_sgl_fin),
            ctrl_vas_copy_reserved_pdes: Some(rpc_vas),
            ctrl_golden_promote_try: Some(rpc_gtry),
            ctrl_golden_promote_record: Some(rpc_grec),
            ctrl_golden_promote_abort: Some(rpc_void1),
            ctrl_sync_vas: Some(rpc_void1),
            ctrl_query_unbound_tokens: Some(rpc_void0),
            ctrl_bind_work_token: Some(rpc_bind),
            free_check_emul_golden: Some(rpc_pair_b),
            free_commit: Some(rpc_quad),
            set_pd_prepare_and_mirror: Some(rpc_pd_p),
            set_pd_commit: Some(rpc_pd_c),
            unset_pd_commit: Some(rpc_pair_v),
            alloc_chan_prep_shadow: None,
            alloc_chan_abort_shadow: None,
            is_shadowed_chan: None,
            lookup_tsg_eng_type: None,
            alloc_tsg_has_slot: None,
            alloc_host_inst: None,
            remap_root_client_in: Some(rpc_u32_id),
            alloc_chan_pre_protect_inst: None,
            alloc_chan_rollback_inst: None,
        };
        let mut rpc_insts_buf = [0u64; 256];
        let mut tx = [0u8; 64];
        let mut rsp = [0u8; 64];
        unsafe {
            for bad_cap in [0u32, 128u32, 255u32, 257u32] {
                assert_eq!(
                    vgpu_mdev_handle_rpc_v2(
                        &raw const rpc_cfg,
                        &raw const rpc_ops,
                        None,
                        rpc_insts_buf.as_mut_ptr(),
                        bad_cap,
                        0,
                        0,
                        ptr::null(),
                        0,
                        tx.as_mut_ptr(),
                        tx.len(),
                        rsp.as_mut_ptr(),
                        rsp.len(),
                    ),
                    VGPU_ERR_INVAL,
                    "v2 MUST reject inst_cap={bad_cap}"
                );
            }
            // inst_cap == 256 passes capacity & pointer checks and reaches profile check -> VGPU_ERR_DENIED.
            assert_eq!(
                vgpu_mdev_handle_rpc_v2(
                    &raw const rpc_cfg,
                    &raw const rpc_ops,
                    None,
                    rpc_insts_buf.as_mut_ptr(),
                    256,
                    0,
                    0,
                    ptr::null(),
                    0,
                    tx.as_mut_ptr(),
                    tx.len(),
                    rsp.as_mut_ptr(),
                    rsp.len(),
                ),
                VGPU_ERR_DENIED
            );
            // P2-3b: mismatched pre_protect/rollback callback pair MUST be rejected with VGPU_ERR_INVAL
            // in both directions, while a matched (Some, Some) pair proceeds to profile check.
            let mut mismatched_ops = rpc_ops;
            mismatched_ops.alloc_chan_pre_protect_inst = Some(rpc_pre_prot_ok);
            mismatched_ops.alloc_chan_rollback_inst = None;
            assert_eq!(
                vgpu_mdev_handle_rpc_v2(
                    &raw const rpc_cfg,
                    &raw const mismatched_ops,
                    None,
                    rpc_insts_buf.as_mut_ptr(),
                    256,
                    0,
                    0,
                    ptr::null(),
                    0,
                    tx.as_mut_ptr(),
                    tx.len(),
                    rsp.as_mut_ptr(),
                    rsp.len(),
                ),
                VGPU_ERR_INVAL
            );
            mismatched_ops.alloc_chan_pre_protect_inst = None;
            mismatched_ops.alloc_chan_rollback_inst = Some(rpc_rollback_inst);
            assert_eq!(
                vgpu_mdev_handle_rpc_v2(
                    &raw const rpc_cfg,
                    &raw const mismatched_ops,
                    None,
                    rpc_insts_buf.as_mut_ptr(),
                    256,
                    0,
                    0,
                    ptr::null(),
                    0,
                    tx.as_mut_ptr(),
                    tx.len(),
                    rsp.as_mut_ptr(),
                    rsp.len(),
                ),
                VGPU_ERR_INVAL
            );
            mismatched_ops.alloc_chan_pre_protect_inst = Some(rpc_pre_prot_ok);
            assert_eq!(
                vgpu_mdev_handle_rpc_v2(
                    &raw const rpc_cfg,
                    &raw const mismatched_ops,
                    None,
                    rpc_insts_buf.as_mut_ptr(),
                    256,
                    0,
                    0,
                    ptr::null(),
                    0,
                    tx.as_mut_ptr(),
                    tx.len(),
                    rsp.as_mut_ptr(),
                    rsp.len(),
                ),
                VGPU_ERR_DENIED
            );
        }
    }
}

#[test]
fn ffi_fbheap_avail_slices_respects_fragmentation_and_quarantine() {
    let sz = vgpu_fbheap_storage_size();
    let mut buf = vec![0u64; sz.div_ceil(8)];
    let h = buf.as_mut_ptr().cast::<VgpuFbHeap>();
    let one_gib = 1u64 << 30;
    let four_gib = 4u64 << 30;
    let eight_gib = 8u64 << 30;
    // Build a 10 GiB usable heap: [2 MiB .. 10 GiB + 2 MiB) inside 12 GiB FB.
    unsafe {
        assert_eq!(vgpu_fbheap_init(h), VGPU_OK);
        assert_eq!(vgpu_fbheap_build(h, 12u64 << 30, WIN_2M, 10u64 << 30), VGPU_OK);
        // Scrub all 5120 blocks cleanly.
        let mut tick = VgpuScrubTicket {
            slot: 0,
            first_block: 0,
            block_count: 0,
            reserved: 0,
            ticket: 0,
            epoch: 0,
        };
        let mut fence = 0u64;
        assert_eq!(vgpu_fbheap_scrub_begin(h, 1, 5120, &raw mut tick), VGPU_OK);
        assert_eq!(vgpu_fbheap_scrub_submit(h, &raw const tick, &raw mut fence), VGPU_OK);
        assert_eq!(vgpu_fbheap_scrub_done(h, &raw const tick, fence, 1, 1), VGPU_OK);
        assert_eq!(vgpu_fbheap_avail_slices_v1(h, eight_gib), 1);
        assert_eq!(vgpu_fbheap_avail_slices_v1(h, four_gib), 2);

        // Allocate 4G, 2G (middle), 4G -> then release first 4G cleanly + scrub, and last 4G cleanly + scrub.
        let mut s1 = VgpuSliceHandle { slot: 0, vm_id: 0, generation: 0, epoch: 0, base: 0, size: 0 };
        let mut s2 = s1;
        let mut s3 = s1;
        assert_eq!(vgpu_fbheap_alloc_slice(h, 1, 1, four_gib, &raw mut s1), VGPU_OK);
        assert_eq!(vgpu_fbheap_alloc_slice(h, 2, 1, 2 * one_gib, &raw mut s2), VGPU_OK);
        assert_eq!(vgpu_fbheap_alloc_slice(h, 3, 1, four_gib, &raw mut s3), VGPU_OK);
        assert_eq!(vgpu_fbheap_avail_slices_v1(h, one_gib), 0);

        // Release s1 & s3 cleanly and re-scrub -> two separated 4 GiB FreeClean holes!
        assert_eq!(vgpu_fbheap_release_slice(h, &raw const s1, 1), VGPU_OK);
        assert_eq!(vgpu_fbheap_release_slice(h, &raw const s3, 1), VGPU_OK);
        for s in [s1, s3] {
            assert_eq!(
                vgpu_fbheap_scrub_begin(h, (s.base >> 21) as u32, (s.size >> 21) as u32, &raw mut tick),
                VGPU_OK
            );
            assert_eq!(vgpu_fbheap_scrub_submit(h, &raw const tick, &raw mut fence), VGPU_OK);
            assert_eq!(vgpu_fbheap_scrub_done(h, &raw const tick, fence, 1, 1), VGPU_OK);
        }
        // Total free = 8 GiB, but fragmented into two 4 GiB runs -> MUST report 0 for 8 GiB, 2 for 4 GiB!
        assert_eq!(vgpu_fbheap_avail_slices_v1(h, eight_gib), 0);
        assert_eq!(vgpu_fbheap_avail_slices_v1(h, four_gib), 2);

        // Quarantine s2 (clean=0) -> stays unavailable permanently!
        assert_eq!(vgpu_fbheap_release_slice(h, &raw const s2, 0), VGPU_OK);
        assert_eq!(vgpu_fbheap_avail_slices_v1(h, eight_gib), 0);
        assert_eq!(vgpu_fbheap_avail_slices_v1(h, four_gib), 2);
    }
}

#[test]
fn ffi_host_video_optin_isolation_exports() {
    use vgpu_ffi::{
        VGPU_HV_BAR0_DIRECT_DISPLAY, VGPU_HV_BAR0_OUT_OF_BOUNDS, VGPU_HV_BAR0_SHADOW_RAM,
        VGPU_HV_BAR0_TRAPPED_KMMIO, vgpu_host_video_allow_disp_rpc_v1,
        vgpu_host_video_classify_bar0_page_v1, vgpu_host_video_needs_4k_guard_v1,
        vgpu_host_video_relocate_fb_v1, vgpu_host_video_validate_vram_v1,
    };

    assert_eq!(
        vgpu_host_video_classify_bar0_page_v1(0x0061_0000, 0x0100_0000, 0),
        VGPU_HV_BAR0_DIRECT_DISPLAY
    );
    assert_eq!(vgpu_host_video_needs_4k_guard_v1(0x0061_0000), 1);
    assert_eq!(
        vgpu_host_video_classify_bar0_page_v1(0x0070_0000, 0x0100_0000, 0),
        VGPU_HV_BAR0_SHADOW_RAM
    );
    assert_eq!(
        vgpu_host_video_classify_bar0_page_v1(0x0011_0100, 0x0100_0000, 0),
        VGPU_HV_BAR0_TRAPPED_KMMIO
    );
    assert_eq!(
        vgpu_host_video_classify_bar0_page_v1(0x0100_0000, 0x0100_0000, 0),
        VGPU_HV_BAR0_OUT_OF_BOUNDS
    );

    assert_eq!(vgpu_host_video_validate_vram_v1(32 << 20, 512 << 20), 0);
    assert_eq!(vgpu_host_video_validate_vram_v1(256 << 20, 512 << 20), 256 << 20);

    let mut phys = 0u64;
    unsafe {
        assert_eq!(
            vgpu_host_video_relocate_fb_v1(0x0600_0000, 256 << 20, 0x1000, 0x2000, ptr::null_mut()),
            VGPU_ERR_INVAL
        );
        assert_eq!(
            vgpu_host_video_relocate_fb_v1(0x0600_0000, 256 << 20, 0x1000, 0x2000, &raw mut phys),
            VGPU_OK
        );
        assert_eq!(phys, 0x0600_1000);
        assert_eq!(
            vgpu_host_video_relocate_fb_v1(0x0600_0000, 256 << 20, 256 << 20, 0x1000, &raw mut phys),
            VGPU_ERR_INVAL
        );
    }

    assert_eq!(vgpu_host_video_allow_disp_rpc_v1(0, 0x0073), 1);
    assert_eq!(vgpu_host_video_allow_disp_rpc_v1(0, 0xc770), 1);
    assert_eq!(vgpu_host_video_allow_disp_rpc_v1(0, 0x2080), 0);
    assert_eq!(vgpu_host_video_allow_disp_rpc_v1(1, 0x0073_0101), 1);
    assert_eq!(vgpu_host_video_allow_disp_rpc_v1(1, 0x2080_1001), 0);
}

#[test]
fn ffi_guest_bar0_maps_rpc_release_submit_fence_and_bar1_smoke() {
    use vgpu_ffi::{
        VGPU_ERR_NOT_FOUND, VGPU_ERR_QUARANTINE, VGPU_FENCE_COMPLETED, VgpuBar1SyncState,
        VgpuChanSubmitState, VgpuDoorbellTicket, VgpuGuestTrapAction, VgpuPendingFenceC,
        vgpu_bar1_sync_begin, vgpu_bar1_sync_finish, vgpu_bar1_sync_init,
        vgpu_bar1_sync_mark_dirty, vgpu_bar1_sync_mark_revoked, vgpu_bar1_sync_needs,
        vgpu_chan_submit_begin_prepare, vgpu_chan_submit_commit_doorbell,
        vgpu_chan_submit_deactivate, vgpu_chan_submit_note_flushed,
        vgpu_chan_submit_publish_active, vgpu_chan_submit_quarantine,
        vgpu_decode_local_memory_range, vgpu_fence_eval_progress, vgpu_fence_queue_capacity,
        vgpu_fence_queue_get, vgpu_fence_queue_has_free_slot, vgpu_fence_queue_has_pending,
        vgpu_fence_queue_init, vgpu_fence_queue_push, vgpu_fence_queue_reset,
        vgpu_fence_queue_retire, vgpu_fence_queue_storage_size, vgpu_fence_queue_take_overflow,
        vgpu_guest_bar0_init_profile, vgpu_guest_bar0_mark_queue_ready,
        vgpu_guest_bar0_raise_gsp_irq, vgpu_guest_bar0_raise_nonstall, vgpu_guest_bar0_read32,
        vgpu_guest_bar0_reset, vgpu_guest_bar0_storage_size, vgpu_guest_bar0_window,
        vgpu_guest_bar0_write32, vgpu_handlemap_init, vgpu_handlemap_insert,
        vgpu_handlemap_lookup, vgpu_handlemap_purge_owner, vgpu_handlemap_remove,
        vgpu_handlemap_storage_size, vgpu_release_can_restart_same_owner, vgpu_release_init,
        vgpu_release_init_zero_fb, vgpu_release_is_quarantined, vgpu_release_is_reusable,
        vgpu_release_state, vgpu_release_step, vgpu_release_storage_size, vgpu_rpc_decode_record,
        vgpu_rpc_encode_reply, vgpu_tokenmap_init, vgpu_tokenmap_insert, vgpu_tokenmap_lookup,
        vgpu_tokenmap_purge_owner, vgpu_tokenmap_remove, vgpu_tokenmap_remove_by_host,
        vgpu_tokenmap_storage_size,
    };

    // 1. Local memory range decoder (lower_mag=0x18 bits 10:4, scale=10 bits 3:0 -> 24 GiB)
    assert_eq!(vgpu_decode_local_memory_range((0x18u32 << 4) | 0x0au32), 24u64 << 30);
    assert_eq!(vgpu_decode_local_memory_range(0), 0);

    // 2. Guest BAR0 lifecycle
    let gsz = vgpu_guest_bar0_storage_size();
    assert!(gsz > 0 && gsz <= 4096);
    let mut gbuf = vec![0u64; gsz.div_ceil(8)];
    let gp = gbuf.as_mut_ptr().cast();
    unsafe {
        assert_eq!(vgpu_guest_bar0_init_profile(gp, 4u64 << 30, 1), VGPU_OK);
        let mut val = 0u32;
        assert_eq!(vgpu_guest_bar0_read32(gp, 0x0000_0000, 1000, &raw mut val), 1);
        assert_ne!(val, 0);
        let mut act = VgpuGuestTrapAction { kind: 0, arg_u32: 0, arg_u64: 0 };
        assert_eq!(vgpu_guest_bar0_write32(gp, 0x0000_1700, 0x0012_3456, &raw mut act), VGPU_OK);
        assert_eq!(vgpu_guest_bar0_window(gp), 0x0012_3456);
        assert_eq!(vgpu_guest_bar0_write32(gp, 0x00b8_30a0, 0x1234_5672, &raw mut act), VGPU_OK);
        assert_eq!(vgpu_guest_bar0_write32(gp, 0x00b8_30a4, 0x000a_bcde, &raw mut act), VGPU_OK);
        assert_eq!(vgpu_guest_bar0_write32(gp, 0x00b8_30b0, 0x8000_0001, &raw mut act), VGPU_OK);
        assert_eq!(act.kind, 2); // VGPU_TRAP_MMU_INVALIDATE
        assert_eq!(act.arg_u64, 0x000a_bcde_1234_5672);
        assert_eq!(act.arg_u32, 0x8000_0001);
        assert_eq!(vgpu_guest_bar0_mark_queue_ready(gp), VGPU_OK);
        assert_eq!(vgpu_guest_bar0_raise_gsp_irq(gp), VGPU_OK);
        assert_eq!(vgpu_guest_bar0_raise_nonstall(gp, 1, 0), VGPU_OK);
        assert_eq!(vgpu_guest_bar0_reset(gp), VGPU_OK);
    }

    // 3. HandleMap & TokenMap cross-VM isolation
    let hsz = vgpu_handlemap_storage_size();
    let mut hbuf = vec![0u64; hsz.div_ceil(8)];
    let hp = hbuf.as_mut_ptr().cast();
    unsafe {
        assert_eq!(vgpu_handlemap_init(hp), VGPU_OK);
        assert_eq!(vgpu_handlemap_insert(hp, 1, 1, 0x100, 0xc1a1_0100, 0x0080), VGPU_OK);
        let mut hh = 0u32;
        let mut hc = 0u32;
        assert_eq!(vgpu_handlemap_lookup(hp, 1, 1, 0x100, &raw mut hh, &raw mut hc), VGPU_OK);
        assert_eq!((hh, hc), (0xc1a1_0100, 0x0080));
        assert_eq!(vgpu_handlemap_lookup(hp, 2, 1, 0x100, &raw mut hh, &raw mut hc), VGPU_ERR_NOT_FOUND);
        assert_eq!(vgpu_handlemap_remove(hp, 1, 1, 0x100, &raw mut hh), VGPU_OK);
        assert_eq!(hh, 0xc1a1_0100);
        assert_eq!(vgpu_handlemap_insert(hp, 1, 2, 0x101, 0xc1a1_0101, 0x0080), VGPU_OK);
        assert_eq!(vgpu_handlemap_purge_owner(hp, 1, 2), 1);
    }

    let tsz = vgpu_tokenmap_storage_size();
    let mut tbuf = vec![0u64; tsz.div_ceil(8)];
    let tp = tbuf.as_mut_ptr().cast();
    unsafe {
        assert_eq!(vgpu_tokenmap_init(tp), VGPU_OK);
        assert_eq!(vgpu_tokenmap_insert(tp, 1, 1, 0x10, 0x80), VGPU_OK);
        let mut ht = 0u32;
        assert_eq!(vgpu_tokenmap_lookup(tp, 1, 1, 0x10, &raw mut ht), VGPU_OK);
        assert_eq!(ht, 0x80);
        assert_eq!(vgpu_tokenmap_remove_by_host(tp, 0x80), 1);
        assert_eq!(vgpu_tokenmap_insert(tp, 1, 1, 0x11, 0x81), VGPU_OK);
        assert_eq!(vgpu_tokenmap_remove(tp, 1, 1, 0x11), VGPU_OK);
        assert_eq!(vgpu_tokenmap_insert(tp, 1, 1, 0x12, 0x82), VGPU_OK);
        assert_eq!(vgpu_tokenmap_purge_owner(tp, 1, 1), 1);
    }

    // 4. RPC encode/decode roundtrip (buffer >= 4096 B)
    let payload = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let mut rec = vec![0u8; 4096];
    let mut out_len = 0usize;
    let mut dec_fn = 0u32;
    let mut dec_res = 99u32;
    let mut dec_plen = 0usize;
    unsafe {
        assert_eq!(
            vgpu_rpc_encode_reply(
                1,
                76,
                0,
                9,
                payload.as_ptr(),
                payload.len(),
                rec.as_mut_ptr(),
                rec.len(),
                &raw mut out_len,
            ),
            VGPU_OK
        );
        assert_eq!(
            vgpu_rpc_decode_record(
                rec.as_ptr(),
                out_len,
                &raw mut dec_fn,
                &raw mut dec_res,
                &raw mut dec_plen,
            ),
            VGPU_OK
        );
        assert_eq!((dec_fn, dec_res, dec_plen), (76, 0, 8));
    }

    // 5. Release FSM (normal + 0FB + quarantine)
    let rsz = vgpu_release_storage_size();
    let mut rbuf = vec![0u64; rsz.div_ceil(8)];
    let rp = rbuf.as_mut_ptr().cast();
    unsafe {
        assert_eq!(vgpu_release_init(rp, 1, 1, 0x0620_0000, 1u64 << 30), VGPU_OK);
        assert_eq!(vgpu_release_is_reusable(rp), 0);
        assert_eq!(vgpu_release_is_quarantined(rp), 0);
        for op in 0u32..=5 {
            assert_eq!(vgpu_release_step(rp, op, 1), VGPU_OK);
        }
        assert_eq!(vgpu_release_can_restart_same_owner(rp), 1);
        assert_eq!(vgpu_release_step(rp, 6, 1), VGPU_OK);
        assert_eq!(vgpu_release_is_reusable(rp), 1);
        assert_ne!(vgpu_release_state(rp), 0);

        assert_eq!(vgpu_release_init_zero_fb(rp, 2, 1), VGPU_OK);
        assert_eq!(vgpu_release_step(rp, 0, 1), VGPU_OK); // close_admission
        assert_eq!(vgpu_release_step(rp, 1, 0), VGPU_ERR_QUARANTINE); // confirm_preempt(ok=false) -> quarantine
        assert_eq!(vgpu_release_is_quarantined(rp), 1);
        assert_eq!(vgpu_release_is_reusable(rp), 0);
    }

    // 6. Channel submit + FenceQueue + Bar1SyncState
    let mut cst = VgpuChanSubmitState {
        lifecycle: 0,
        reserved: 0,
        incarnation: 0,
        mirror_epoch: 0,
        last_committed_seq: 0,
    };
    let ticket = VgpuDoorbellTicket {
        incarnation: 1,
        seq: 1,
        required_mirror_epoch: 1,
        pre_sync_ok: 1,
        vm_quarantined: 0,
    };
    unsafe {
        assert_eq!(vgpu_chan_submit_begin_prepare(&raw mut cst, 1), VGPU_OK);
        assert_eq!(vgpu_chan_submit_publish_active(&raw mut cst, 1, 1, 1), VGPU_OK);
        assert_eq!(vgpu_chan_submit_note_flushed(&raw mut cst, 1), VGPU_OK);
        assert_eq!(vgpu_chan_submit_commit_doorbell(&raw mut cst, &raw const ticket), 1);
        assert_eq!(vgpu_chan_submit_deactivate(&raw mut cst), VGPU_OK);
        assert_eq!(vgpu_chan_submit_quarantine(&raw mut cst), VGPU_OK);
        assert_eq!(vgpu_chan_submit_begin_prepare(&raw mut cst, 2), VGPU_ERR_INVAL);
    }

    let fsz = vgpu_fence_queue_storage_size();
    let mut fbuf = vec![0u64; fsz.div_ceil(8)];
    let fp = fbuf.as_mut_ptr().cast();
    assert!(vgpu_fence_queue_capacity() >= 16);
    let pf_in = VgpuPendingFenceC {
        active: 1,
        chan_idx: 1,
        chan_incarnation: 1,
        uaddr: 0x1000,
        userd_is_sys: 1,
        gp_entries: 64,
        put_target: 10,
        sem_valid: 1,
        sem_pa: 0x2000,
        sem_is_sys: 1,
        sem_val: 7,
        dirty_full: 0,
        dirty_cnt: 0,
        dirty_pages: [0u64; 8],
        age: 0,
        reserved: 0,
    };
    let mut pf_out: VgpuPendingFenceC = unsafe { core::mem::zeroed() };
    let mut slot = 99u32;
    unsafe {
        assert_eq!(vgpu_fence_queue_init(fp), VGPU_OK);
        assert_eq!(vgpu_fence_queue_has_pending(fp), 0);
        assert_eq!(vgpu_fence_queue_has_free_slot(fp), 1);
        assert_eq!(vgpu_fence_queue_push(fp, &raw const pf_in, &raw mut slot), VGPU_OK);
        assert_eq!(slot, 0);
        assert_eq!(vgpu_fence_queue_has_pending(fp), 1);
        assert_eq!(vgpu_fence_queue_get(fp, 0, &raw mut pf_out), 1);
        assert_eq!((pf_out.chan_idx, pf_out.put_target, pf_out.sem_val), (1, 10, 7));
        assert_eq!(vgpu_fence_eval_progress(1, 1, 10, 10, 64, 1, 1, 7, 7), VGPU_FENCE_COMPLETED);
        assert_eq!(vgpu_fence_queue_retire(fp, 0), VGPU_OK);
        assert_eq!(vgpu_fence_queue_take_overflow(fp, 1), 0);
        assert_eq!(vgpu_fence_queue_reset(fp), VGPU_OK);
    }

    let mut bs = VgpuBar1SyncState { dirty_gen: 0, synced_gen: 0, synced: 0, quarantined: 0 };
    unsafe {
        assert_eq!(vgpu_bar1_sync_init(&raw mut bs), VGPU_OK);
        assert_eq!(vgpu_bar1_sync_needs(&raw const bs), 1);
        assert_eq!(vgpu_bar1_sync_mark_dirty(&raw mut bs), VGPU_OK);
        let mut snap = 0u64;
        assert_eq!(vgpu_bar1_sync_begin(&raw const bs, &raw mut snap), VGPU_OK);
        assert_eq!(vgpu_bar1_sync_finish(&raw mut bs, snap, 1, 1, 1), VGPU_OK);
        assert_eq!(vgpu_bar1_sync_needs(&raw const bs), 0);
        assert_eq!(vgpu_bar1_sync_mark_revoked(&raw mut bs, 1), VGPU_OK);
        assert_eq!(vgpu_bar1_sync_needs(&raw const bs), 1);
    }
}

#[test]
fn guest_bar0_set_ucode_fuses_validates_pri_errors_and_persists_reset() {
    let mut storage = vec![0u64; vgpu_guest_bar0_storage_size().div_ceil(8)];
    let g = storage.as_mut_ptr().cast::<VgpuGuestBar0>();
    let mut gsp = [0u32; 16];
    let sec2 = [1u32; 16];
    gsp[9] = 1;
    let mut out = 0u32;

    unsafe {
        assert_eq!(
            vgpu_guest_bar0_init_profile(g, 4u64 << 30, VGPU_CHIP_PROFILE_AD102_RTX4090),
            VGPU_OK
        );
        assert_eq!(vgpu_guest_bar0_set_ucode_fuses(ptr::null_mut(), gsp.as_ptr(), sec2.as_ptr()), VGPU_ERR_INVAL);
        assert_eq!(vgpu_guest_bar0_set_ucode_fuses(g, ptr::null(), sec2.as_ptr()), VGPU_ERR_INVAL);
        assert_eq!(vgpu_guest_bar0_set_ucode_fuses(g, gsp.as_ptr(), ptr::null()), VGPU_ERR_INVAL);

        let mut bad_pri = gsp;
        bad_pri[3] = 0xbadf_6003;
        assert_eq!(vgpu_guest_bar0_set_ucode_fuses(g, bad_pri.as_ptr(), sec2.as_ptr()), VGPU_ERR_INVAL);
        let mut bad_ones = sec2;
        bad_ones[15] = 0xffff_ffff;
        assert_eq!(vgpu_guest_bar0_set_ucode_fuses(g, gsp.as_ptr(), bad_ones.as_ptr()), VGPU_ERR_INVAL);

        // Rejected calls must not have mutated existing defaults.
        assert_eq!(vgpu_guest_bar0_read32(g, gsp_ucode_fuse_reg(1).unwrap(), 0, &raw mut out), 1);
        assert_eq!(out, 2);

        assert_eq!(vgpu_guest_bar0_set_ucode_fuses(g, gsp.as_ptr(), sec2.as_ptr()), VGPU_OK);
        assert_eq!(vgpu_guest_bar0_reset(g), VGPU_OK);
        assert_eq!(vgpu_guest_bar0_read32(g, gsp_ucode_fuse_reg(10).unwrap(), 0, &raw mut out), 1);
        assert_eq!(out, 1);
        assert_eq!(vgpu_guest_bar0_read32(g, gsp_ucode_fuse_reg(1).unwrap(), 0, &raw mut out), 1);
        assert_eq!(out, 0);
        assert_eq!(vgpu_guest_bar0_read32(g, sec2_ucode_fuse_reg(1).unwrap(), 0, &raw mut out), 1);
        assert_eq!(out, 1);

        // Cover remaining non-Kani TCB_SYMS in ffi_smoke: GB202 halted + SipHash/scratch key helpers.
        assert_eq!(vgpu_guest_bar0_mark_gb202_halted(g), VGPU_OK);
        let words = [0x1122_3344_5566_7788u64, 0x99aa_bbcc_ddee_ff00u64];
        let h1 = vgpu_siphash24_u64s_v1(1, 2, 3, words.as_ptr(), words.len());
        let h2 = vgpu_siphash24_u64s_v1(1, 2, 4, words.as_ptr(), words.len());
        assert_ne!(h1, 0);
        assert_ne!(h1, h2);
        let mut b1_scr = vec![0u64; vgpu_bar1_scratch_size().div_ceil(8)];
        assert_eq!(
            vgpu_bar1_scratch_set_hash_key_v1(b1_scr.as_mut_ptr().cast::<VgpuBar1Scratch>(), 11, 22),
            VGPU_OK
        );
        let mut vas_scr = vec![0u64; vgpu_vas_scratch_size().div_ceil(8)];
        assert_eq!(
            vgpu_vas_scratch_set_hash_key_v1(vas_scr.as_mut_ptr().cast(), 33, 44),
            VGPU_OK
        );
    }
}

#[test]
fn ffi_chan_alloc_pre_protect_rollback_lifecycle() {
    #[derive(Default)]
    struct LifecycleMock {
        pre_protect_ok: u32,
        pre_protect_calls: u32,
        pre_protect_base: u64,
        raw_rc: i32,
        raw_res: u32,
        raw_inner_status: u32,
        raw_rlen: usize,
        raw_calls: u32,
        rollback_calls: u32,
        rollback_base: u64,
        rollback_def_rej: Option<u32>,
        commit_calls: u32,
        commit_inst_base: u64,
        reply_calls: u32,
        last_reply_res: u32,
    }

    impl LifecycleMock {
        fn reset(&mut self) {
            self.pre_protect_calls = 0;
            self.pre_protect_base = 0;
            self.raw_calls = 0;
            self.rollback_calls = 0;
            self.rollback_base = 0;
            self.rollback_def_rej = None;
            self.commit_calls = 0;
            self.commit_inst_base = 0;
            self.reply_calls = 0;
            self.last_reply_res = 0;
        }
    }

    unsafe extern "C" fn cb_post(
        ctx: *mut c_void,
        _: u32,
        res: u32,
        _: u32,
        _: *const u8,
        _: usize,
    ) {
        let m = unsafe { &mut *ctx.cast::<LifecycleMock>() };
        m.reply_calls = m.reply_calls.saturating_add(1);
        m.last_reply_res = res;
    }
    unsafe extern "C" fn cb_raw(
        ctx: *mut c_void,
        _: u32,
        _: *const u8,
        _: usize,
        rsp: *mut u8,
        rsp_cap: usize,
        out_res: *mut u32,
        out_rlen: *mut usize,
    ) -> i32 {
        let m = unsafe { &mut *ctx.cast::<LifecycleMock>() };
        m.raw_calls = m.raw_calls.saturating_add(1);
        if m.raw_rc != 0 {
            return m.raw_rc;
        }
        let n = m.raw_rlen.min(rsp_cap);
        unsafe {
            ptr::write_bytes(rsp, 0, n);
            if n >= 20 {
                let s = core::slice::from_raw_parts_mut(rsp, n);
                s[16..20].copy_from_slice(&m.raw_inner_status.to_le_bytes());
            }
            *out_res = m.raw_res;
            *out_rlen = n;
        }
        0
    }
    extern "C" fn cb_snap(_: *mut c_void, _: *mut u8, _: usize, _: *mut usize) -> i32 { -5 }
    extern "C" fn cb_remap(_: *mut c_void, h: u32) -> u32 { h }
    extern "C" fn cb_zero(_: *mut c_void, _: u32) -> u32 { 0 }
    extern "C" fn cb_pin(_: *mut c_void, _: u64, _: *mut u64) -> i32 { -5 }
    extern "C" fn cb_pin_c(_: *mut c_void, _: u64, _: u64, _: *mut u64) -> i32 { -5 }
    extern "C" fn cb_insts(_: *mut c_void, _: *mut u64, _: u32) -> u32 { 0 }
    extern "C" fn cb_bar(_: *mut c_void, _: u32, _: u64, _: u64) {}
    extern "C" fn cb_bool1(_: *mut c_void) -> u32 { 1 }
    extern "C" fn cb_void0(_: *mut c_void) {}
    extern "C" fn cb_root_c(_: *mut c_void, _: u32, _: u32, _: u32) -> u32 { 1 }
    unsafe extern "C" fn cb_chan_c(ctx: *mut c_void, info: *const vgpu_ffi::VgpuChanAllocCommitC) {
        let m = unsafe { &mut *ctx.cast::<LifecycleMock>() };
        m.commit_calls = m.commit_calls.saturating_add(1);
        m.commit_inst_base = unsafe { (*info).inst_base };
    }
    extern "C" fn cb_quad(_: *mut c_void, _: u32, _: u32, _: u32, _: u32) {}
    extern "C" fn cb_eng_pre(_: *mut c_void, _: u32, _: u32, _: u32, _: u32) -> u32 { 0 }
    extern "C" fn cb_sgl_fin(_: *mut c_void, _: u32, _: u32, _: u32) {}
    extern "C" fn cb_vas(_: *mut c_void, _: u64, _: *mut vgpu_ffi::VgpuVasReserveLevelC, _: u32) -> u32 { 0 }
    extern "C" fn cb_gtry(_: *mut c_void, _: u32, _: *const vgpu_ffi::VgpuPromoteEntryMetaC, _: u32) -> u32 { 0 }
    extern "C" fn cb_grec(_: *mut c_void, _: u16, _: u32, _: u64, _: u64, _: u64, _: *mut u64) -> i32 { -5 }
    extern "C" fn cb_void1(_: *mut c_void, _: u32) {}
    extern "C" fn cb_bind(_: *mut c_void, _: u32, _: u32, _: u32, _: *mut u32) -> u32 { 0 }
    extern "C" fn cb_pair_b(_: *mut c_void, _: u32, _: u32) -> u32 { 0 }
    extern "C" fn cb_pair_v(_: *mut c_void, _: u32, _: u32) {}
    extern "C" fn cb_pd_p(_: *mut c_void, _: u32, _: u32, _: u64, _: u32, _: *mut i32, _: *mut u64) -> i32 { -5 }
    extern "C" fn cb_pd_c(_: *mut c_void, _: i32, _: u32, _: u32, _: u32, _: u64, _: u32, _: u64) -> i32 { 0 }
    unsafe extern "C" fn cb_pre_prot(ctx: *mut c_void, inst_base: u64) -> u32 {
        let m = unsafe { &mut *ctx.cast::<LifecycleMock>() };
        m.pre_protect_calls = m.pre_protect_calls.saturating_add(1);
        m.pre_protect_base = inst_base;
        m.pre_protect_ok
    }
    unsafe extern "C" fn cb_rollback(ctx: *mut c_void, inst_base: u64, definitely_rejected: u32) {
        let m = unsafe { &mut *ctx.cast::<LifecycleMock>() };
        m.rollback_calls = m.rollback_calls.saturating_add(1);
        m.rollback_base = inst_base;
        m.rollback_def_rej = Some(definitely_rejected);
    }

    let mut mock = LifecycleMock {
        pre_protect_ok: 1,
        ..LifecycleMock::default()
    };
    let cfg = VgpuRpcVmCfgC {
        vm_id: 1,
        handle_prefix: 0xc1a1_0000,
        slice_base: 0x1000_0000,
        slice_size: 0x0800_0000,
        guest_bar1_bytes: 0x1000_0000,
        rusd_dma: 0,
        has_rusd: 0,
        profile_id: VGPU_CHIP_PROFILE_GA102_RTX3090,
        gb10b_carveout_seen: 0,
        reserved: 0,
    };
    let ops = VgpuRpcMedOpsC {
        ctx: (&raw mut mock).cast::<c_void>(),
        post_reply: Some(cb_post),
        host_raw_rpc: Some(cb_raw),
        copy_static_info_snapshot: Some(cb_snap),
        remap_handle_in: Some(cb_remap),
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
        remap_root_client_in: Some(cb_remap),
        alloc_chan_pre_protect_inst: Some(cb_pre_prot),
        alloc_chan_rollback_inst: Some(cb_rollback),
    };

    // Build a valid GA102 channel GSP_RM_ALLOC (0xc56f) with 4 KiB-aligned FBMEM instanceMem at 0x2000.
    let mut req = [0u8; 32 + 296];
    req[0..4].copy_from_slice(&0xc1d0_0001u32.to_le_bytes());
    req[4..8].copy_from_slice(&0x0080_0001u32.to_le_bytes());
    req[8..12].copy_from_slice(&0x2222_0002u32.to_le_bytes());
    req[12..16].copy_from_slice(&0xc56fu32.to_le_bytes());
    req[32 + 144..32 + 152].copy_from_slice(&0x2000u64.to_le_bytes());
    req[32 + 152..32 + 160].copy_from_slice(&0x1000u64.to_le_bytes());
    req[32 + 160..32 + 164].copy_from_slice(&2u32.to_le_bytes()); // ADDR_FBMEM

    let mut insts = [0u64; 256];
    let mut tx = [0u8; 32 + 296];
    let mut rsp = [0u8; 32 + 296];

    let invoke = |ops_ref: &VgpuRpcMedOpsC,
                  insts_buf: &mut [u64; 256],
                  tx_buf: &mut [u8; 32 + 296],
                  rsp_buf: &mut [u8; 32 + 296],
                  seq: u32| unsafe {
        vgpu_mdev_handle_rpc_v2(
            &raw const cfg,
            ops_ref,
            None,
            insts_buf.as_mut_ptr(),
            256,
            103, // RPC_FN_GSP_RM_ALLOC
            seq,
            req.as_ptr(),
            req.len(),
            tx_buf.as_mut_ptr(),
            tx_buf.len(),
            rsp_buf.as_mut_ptr(),
            rsp_buf.len(),
        )
    };

    // 1. Pre-protect failure aborts strictly before firmware RPC.
    mock.reset();
    mock.pre_protect_ok = 0;
    assert_eq!(invoke(&ops, &mut insts, &mut tx, &mut rsp, 1), VGPU_OK);
    assert_eq!(mock.pre_protect_calls, 1);
    assert_eq!(mock.pre_protect_base, 0x2000);
    assert_eq!(mock.raw_calls, 0);
    assert_eq!(mock.rollback_calls, 0);
    assert_eq!(mock.commit_calls, 0);
    assert_eq!(mock.reply_calls, 1);
    assert_ne!(mock.last_reply_res, 0);

    // 2. Pre-submit cancellation (VGPU_ERR_PRE_SUBMIT_CANCELED) triggers definitive rollback (1).
    mock.reset();
    mock.pre_protect_ok = 1;
    mock.raw_rc = vgpu_ffi::VGPU_ERR_PRE_SUBMIT_CANCELED;
    assert_eq!(invoke(&ops, &mut insts, &mut tx, &mut rsp, 2), VGPU_OK);
    assert_eq!(mock.pre_protect_calls, 1);
    assert_eq!(mock.raw_calls, 1);
    assert_eq!(mock.rollback_calls, 1);
    assert_eq!(mock.rollback_base, 0x2000);
    assert_eq!(mock.rollback_def_rej, Some(1));
    assert_eq!(mock.commit_calls, 0);

    // 3. Definitive firmware rejection (outer rpc_res != 0) triggers definitive rollback (1).
    mock.reset();
    mock.raw_rc = 0;
    mock.raw_res = 0x1f;
    mock.raw_inner_status = 0x1f;
    mock.raw_rlen = 32 + 296;
    assert_eq!(invoke(&ops, &mut insts, &mut tx, &mut rsp, 3), VGPU_OK);
    assert_eq!(mock.rollback_calls, 1);
    assert_eq!(mock.rollback_def_rej, Some(1));
    assert_eq!(mock.commit_calls, 0);

    // 4. Definitive firmware rejection (outer 0, inner status != 0) triggers definitive rollback (1).
    mock.reset();
    mock.raw_rc = 0;
    mock.raw_res = 0;
    mock.raw_inner_status = 0x56;
    mock.raw_rlen = 32 + 296;
    assert_eq!(invoke(&ops, &mut insts, &mut tx, &mut rsp, 4), VGPU_OK);
    assert_eq!(mock.rollback_calls, 1);
    assert_eq!(mock.rollback_def_rej, Some(1));
    assert_eq!(mock.commit_calls, 0);

    // 5a. Ambiguous transport error (-5) passes definitely_rejected=0 to retain protection.
    mock.reset();
    mock.raw_rc = -5;
    assert_eq!(invoke(&ops, &mut insts, &mut tx, &mut rsp, 5), VGPU_OK);
    assert_eq!(mock.rollback_calls, 1);
    assert_eq!(mock.rollback_base, 0x2000);
    assert_eq!(mock.rollback_def_rej, Some(0));
    assert_eq!(mock.commit_calls, 0);

    // 5b. Ambiguous truncated success reply (< 32 + 296) passes definitely_rejected=0.
    mock.reset();
    mock.raw_rc = 0;
    mock.raw_res = 0;
    mock.raw_inner_status = 0;
    mock.raw_rlen = 24;
    assert_eq!(invoke(&ops, &mut insts, &mut tx, &mut rsp, 6), VGPU_OK);
    assert_eq!(mock.rollback_calls, 1);
    assert_eq!(mock.rollback_def_rej, Some(0));
    assert_eq!(mock.commit_calls, 0);

    // 6. Confirmed success commits channel ownership without invoking rollback.
    mock.reset();
    mock.raw_rc = 0;
    mock.raw_res = 0;
    mock.raw_inner_status = 0;
    mock.raw_rlen = 32 + 296;
    assert_eq!(invoke(&ops, &mut insts, &mut tx, &mut rsp, 7), VGPU_OK);
    assert_eq!(mock.pre_protect_calls, 1);
    assert_eq!(mock.raw_calls, 1);
    assert_eq!(mock.rollback_calls, 0);
    assert_eq!(mock.commit_calls, 1);
    assert_eq!(mock.commit_inst_base, 0x2000);
    assert_eq!(mock.last_reply_res, 0);
}

#[test]
fn ffi_set_pd_commit_suppression_fails_closed() {
    #[derive(Default)]
    struct PdMock {
        pd_commit_rc: i32,
        pd_commit_calls: u32,
        last_reply_res: u32,
        last_reply_inner_status: u32,
    }
    unsafe extern "C" fn cb_post(
        ctx: *mut c_void,
        _fn_num: u32,
        res: u32,
        _seq: u32,
        payload: *const u8,
        len: usize,
    ) {
        let m = unsafe { &mut *ctx.cast::<PdMock>() };
        m.last_reply_res = res;
        m.last_reply_inner_status = if !payload.is_null() && len >= 16 {
            let s = unsafe { core::slice::from_raw_parts(payload, len) };
            u32::from_le_bytes([s[12], s[13], s[14], s[15]])
        } else {
            0xdead
        };
    }
    unsafe extern "C" fn cb_raw(
        _ctx: *mut c_void,
        _fn_num: u32,
        req: *const u8,
        rlen: usize,
        rsp: *mut u8,
        cap: usize,
        out_res: *mut u32,
        out_rlen: *mut usize,
    ) -> i32 {
        let n = rlen.min(cap);
        unsafe {
            ptr::copy_nonoverlapping(req, rsp, n);
            *out_res = 0;
            *out_rlen = n;
        }
        0
    }
    extern "C" fn cb_snap(_: *mut c_void, _: *mut u8, _: usize, _: *mut usize) -> i32 { -5 }
    extern "C" fn cb_remap(_: *mut c_void, h: u32) -> u32 { h }
    extern "C" fn cb_zero(_: *mut c_void, _: u32) -> u32 { 0 }
    extern "C" fn cb_pin(_: *mut c_void, _: u64, _: *mut u64) -> i32 { -5 }
    extern "C" fn cb_pin_c(_: *mut c_void, _: u64, _: u64, _: *mut u64) -> i32 { -5 }
    extern "C" fn cb_insts(_: *mut c_void, _: *mut u64, _: u32) -> u32 { 0 }
    extern "C" fn cb_bar(_: *mut c_void, _: u32, _: u64, _: u64) {}
    extern "C" fn cb_bool1(_: *mut c_void) -> u32 { 1 }
    extern "C" fn cb_void0(_: *mut c_void) {}
    extern "C" fn cb_root_c(_: *mut c_void, _: u32, _: u32, _: u32) -> u32 { 1 }
    extern "C" fn cb_chan_c(_: *mut c_void, _: *const vgpu_ffi::VgpuChanAllocCommitC) {}
    extern "C" fn cb_quad(_: *mut c_void, _: u32, _: u32, _: u32, _: u32) {}
    extern "C" fn cb_eng_pre(_: *mut c_void, _: u32, _: u32, _: u32, _: u32) -> u32 { 0 }
    extern "C" fn cb_sgl_fin(_: *mut c_void, _: u32, _: u32, _: u32) {}
    extern "C" fn cb_vas(_: *mut c_void, _: u64, _: *mut vgpu_ffi::VgpuVasReserveLevelC, _: u32) -> u32 { 0 }
    extern "C" fn cb_gtry(_: *mut c_void, _: u32, _: *const vgpu_ffi::VgpuPromoteEntryMetaC, _: u32) -> u32 { 0 }
    extern "C" fn cb_grec(_: *mut c_void, _: u16, _: u32, _: u64, _: u64, _: u64, _: *mut u64) -> i32 { -5 }
    extern "C" fn cb_void1(_: *mut c_void, _: u32) {}
    extern "C" fn cb_bind(_: *mut c_void, _: u32, _: u32, _: u32, _: *mut u32) -> u32 { 0 }
    extern "C" fn cb_pair_b(_: *mut c_void, _: u32, _: u32) -> u32 { 0 }
    extern "C" fn cb_pair_v(_: *mut c_void, _: u32, _: u32) {}
    unsafe extern "C" fn cb_pd_p(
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
            *out_dma = 0x4_0000_0000;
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
        let m = unsafe { &mut *ctx.cast::<PdMock>() };
        m.pd_commit_calls = m.pd_commit_calls.saturating_add(1);
        m.pd_commit_rc
    }

    let mut mock = PdMock {
        pd_commit_rc: -5,
        ..PdMock::default()
    };
    let cfg = VgpuRpcVmCfgC {
        vm_id: 1,
        handle_prefix: 0xc1a1_0000,
        slice_base: 0x1000_0000,
        slice_size: 0x0800_0000,
        guest_bar1_bytes: 0x1000_0000,
        rusd_dma: 0,
        has_rusd: 0,
        profile_id: VGPU_CHIP_PROFILE_GA102_RTX3090,
        gb10b_carveout_seen: 0,
        reserved: 0,
    };
    let ops = VgpuRpcMedOpsC {
        ctx: (&raw mut mock).cast::<c_void>(),
        post_reply: Some(cb_post),
        host_raw_rpc: Some(cb_raw),
        copy_static_info_snapshot: Some(cb_snap),
        remap_handle_in: Some(cb_remap),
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
        remap_root_client_in: Some(cb_remap),
        alloc_chan_pre_protect_inst: None,
        alloc_chan_rollback_inst: None,
    };

    let mut insts = [0u64; 256];
    let mut tx = [0u8; 128];
    let mut rsp = [0u8; 128];

    // 1. Standalone RPC_FN_SET_PAGE_DIR (fn=54): suppressed commit fails closed with 0x1f.
    let mut req_spd = [0u8; 40];
    req_spd[0..4].copy_from_slice(&0xc1d0_0001u32.to_le_bytes());
    req_spd[4..8].copy_from_slice(&0x0080_0001u32.to_le_bytes());
    req_spd[16..24].copy_from_slice(&0x2000_0000u64.to_le_bytes()); // gpa
    req_spd[28..32].copy_from_slice(&0x09u32.to_le_bytes()); // SYS_COH | ALL_CHANNELS
    req_spd[32..36].copy_from_slice(&0x5000_0001u32.to_le_bytes()); // hVASpace
    let rc = unsafe {
        vgpu_mdev_handle_rpc_v2(
            &raw const cfg,
            &raw const ops,
            None,
            insts.as_mut_ptr(),
            256,
            54,
            1,
            req_spd.as_ptr(),
            req_spd.len(),
            tx.as_mut_ptr(),
            tx.len(),
            rsp.as_mut_ptr(),
            rsp.len(),
        )
    };
    assert_eq!(rc, VGPU_OK);
    assert_eq!(mock.pd_commit_calls, 1);
    assert_eq!(mock.last_reply_res, 0x1f);

    // 2. GSP_RM_CONTROL (fn=76) 0x0080_1813: suppressed commit fails closed on both outer & inner status.
    let mut req_ctrl = [0u8; 24 + 32];
    req_ctrl[0..4].copy_from_slice(&0xc1d0_0001u32.to_le_bytes()); // hc
    req_ctrl[4..8].copy_from_slice(&0x0080_0001u32.to_le_bytes()); // ho (hDevice)
    req_ctrl[8..12].copy_from_slice(&0x0080_1813u32.to_le_bytes()); // cmd
    req_ctrl[16..20].copy_from_slice(&32u32.to_le_bytes()); // paramsSize
    req_ctrl[24..32].copy_from_slice(&0x2000_0000u64.to_le_bytes()); // physAddress
    req_ctrl[24 + 12..24 + 16].copy_from_slice(&0x09u32.to_le_bytes()); // flags (SYS | ALL_CHANS)
    req_ctrl[24 + 16..24 + 20].copy_from_slice(&0x5000_0001u32.to_le_bytes()); // hVASpace
    let rc2 = unsafe {
        vgpu_mdev_handle_rpc_v2(
            &raw const cfg,
            &raw const ops,
            None,
            insts.as_mut_ptr(),
            256,
            76,
            2,
            req_ctrl.as_ptr(),
            req_ctrl.len(),
            tx.as_mut_ptr(),
            tx.len(),
            rsp.as_mut_ptr(),
            rsp.len(),
        )
    };
    assert_eq!(rc2, VGPU_OK);
    assert_eq!(mock.pd_commit_calls, 2);
    assert_eq!(mock.last_reply_res, 0x1f);
    assert_eq!(mock.last_reply_inner_status, 0x1f);

    // 3. When set_pd_commit returns 0, both standalone and CONTROL succeed with NV_OK.
    mock.pd_commit_rc = 0;
    let rc3 = unsafe {
        vgpu_mdev_handle_rpc_v2(
            &raw const cfg,
            &raw const ops,
            None,
            insts.as_mut_ptr(),
            256,
            54,
            3,
            req_spd.as_ptr(),
            req_spd.len(),
            tx.as_mut_ptr(),
            tx.len(),
            rsp.as_mut_ptr(),
            rsp.len(),
        )
    };
    assert_eq!(rc3, VGPU_OK);
    assert_eq!(mock.last_reply_res, 0);
    let rc4 = unsafe {
        vgpu_mdev_handle_rpc_v2(
            &raw const cfg,
            &raw const ops,
            None,
            insts.as_mut_ptr(),
            256,
            76,
            4,
            req_ctrl.as_ptr(),
            req_ctrl.len(),
            tx.as_mut_ptr(),
            tx.len(),
            rsp.as_mut_ptr(),
            rsp.len(),
        )
    };
    assert_eq!(rc4, VGPU_OK);
    assert_eq!(mock.last_reply_res, 0);
    assert_eq!(mock.last_reply_inner_status, 0);
}

#[test]
fn ffi_set_pd_table_and_rpc_admission_lifecycle() {
    use core::mem::MaybeUninit;
    use vgpu_ffi::{
        VGPU_ERR_DENIED, VGPU_SET_PD_COMMITTED, VGPU_SET_PD_REJECTED_CLOSED,
        VGPU_SET_PD_REJECTED_ROOT_UNMAPPED, VgpuRpcAdmStatusC, VgpuRpcAdmission,
        VgpuRpcUntrackedC, VgpuSetPdSlotC, VgpuSetPdTable, vgpu_rpc_adm_begin_alloc,
        vgpu_rpc_adm_begin_ctrl, vgpu_rpc_adm_begin_free, vgpu_rpc_adm_begin_pd,
        vgpu_rpc_adm_end_alloc, vgpu_rpc_adm_end_ctrl, vgpu_rpc_adm_end_free, vgpu_rpc_adm_end_pd,
        vgpu_rpc_adm_get_untracked, vgpu_rpc_adm_init, vgpu_rpc_adm_note_ambiguous,
        vgpu_rpc_adm_quarantine, vgpu_rpc_adm_reconcile_untracked, vgpu_rpc_adm_reset,
        vgpu_rpc_adm_set_unmap_inval, vgpu_rpc_adm_status, vgpu_set_pd_begin_prep,
        vgpu_set_pd_commit, vgpu_set_pd_find_by_root, vgpu_set_pd_get, vgpu_set_pd_init,
        vgpu_set_pd_note_dma_unmap, vgpu_set_pd_purge_root, vgpu_set_pd_quarantine,
        vgpu_set_pd_reset, vgpu_set_pd_update_mirror_dma,
    };

    let mut pd_raw = MaybeUninit::<VgpuSetPdTable>::zeroed();
    let pd = pd_raw.as_mut_ptr();
    let mut adm_raw = MaybeUninit::<VgpuRpcAdmission>::zeroed();
    let adm = adm_raw.as_mut_ptr();
    unsafe {
        assert_eq!(vgpu_set_pd_init(pd), VGPU_OK);
        assert_eq!(vgpu_rpc_adm_init(adm), VGPU_OK);

        // 1. Overlapping SYS root unmap rejects commit with REJECTED_ROOT_UNMAPPED.
        let mut s0 = -1i32;
        assert_eq!(vgpu_set_pd_begin_prep(pd, 1, 0x10, 0x20, 0x8000, 1, &raw mut s0), VGPU_OK);
        assert_eq!(vgpu_set_pd_note_dma_unmap(pd, 0x8000, 0x9000), 0);
        assert_eq!(
            vgpu_set_pd_commit(pd, 1, s0, 0x10, 0x11, 0x20, 0x8000, 1, 0x4_0000),
            VGPU_SET_PD_REJECTED_ROOT_UNMAPPED
        );
        let mut info = VgpuSetPdSlotC::default();
        assert_eq!(vgpu_set_pd_get(pd, s0.cast_unsigned(), &raw mut info), 0);

        // 2. Unrelated unmap preserves commit; find_by_root + mirror_dma update work.
        assert_eq!(vgpu_set_pd_begin_prep(pd, 1, 0x10, 0x20, 0xa000, 1, &raw mut s0), VGPU_OK);
        assert_eq!(vgpu_set_pd_note_dma_unmap(pd, 0x20000, 0x21000), 0);
        assert_eq!(
            vgpu_set_pd_commit(pd, 1, s0, 0x10, 0x11, 0x20, 0xa000, 1, 0x5_0000),
            VGPU_SET_PD_COMMITTED
        );
        assert_eq!(vgpu_set_pd_find_by_root(pd, 0xa000, 1), s0);
        assert_eq!(vgpu_set_pd_update_mirror_dma(pd, s0.cast_unsigned(), 0x6_0000), VGPU_OK);
        assert_eq!(vgpu_set_pd_get(pd, s0.cast_unsigned(), &raw mut info), 1);
        assert_eq!(info.mirror_dma, 0x6_0000);

        // 3. Subsequent unmap of 0xa000 deactivates active SYS slot; quarantine blocks all.
        assert_eq!(vgpu_set_pd_note_dma_unmap(pd, 0xa000, 0xb000), 1);
        assert_eq!(vgpu_set_pd_get(pd, s0.cast_unsigned(), &raw mut info), 0);
        assert_eq!(vgpu_set_pd_purge_root(pd, 0x10), VGPU_OK);
        assert_eq!(vgpu_set_pd_quarantine(pd), VGPU_OK);
        assert_eq!(
            vgpu_set_pd_begin_prep(pd, 1, 0x10, 0x20, 0xc000, 0, &raw mut s0),
            VGPU_ERR_DENIED
        );
        assert_eq!(
            vgpu_set_pd_commit(pd, 1, 0, 0x10, 0x11, 0x20, 0xc000, 0, 0x7_0000),
            VGPU_SET_PD_REJECTED_CLOSED
        );
        assert_eq!(vgpu_set_pd_reset(pd), VGPU_OK);

        // 4. RpcAdmissionState: untracked ALLOC blocks new ALLOCs until reconciled,
        //    and quarantine preserves inflight drain flags until all exit.
        let mut tx = 0u64;
        assert_eq!(vgpu_rpc_adm_begin_alloc(adm, 1, &raw mut tx), VGPU_OK);
        assert_eq!(vgpu_rpc_adm_note_ambiguous(adm, tx, 0x100, 0xc1a1_0001, 0x101, 0x102), VGPU_OK);
        assert_eq!(vgpu_rpc_adm_end_alloc(adm, tx), VGPU_OK);
        let mut ut = VgpuRpcUntrackedC::default();
        assert_eq!(vgpu_rpc_adm_get_untracked(adm, &raw mut ut), 1);
        assert_eq!(ut.tx_id, tx);
        assert_eq!(vgpu_rpc_adm_begin_alloc(adm, 1, &raw mut tx), VGPU_ERR_DENIED);
        assert_eq!(vgpu_rpc_adm_reconcile_untracked(adm, 0x100, 0x999, 0, 0, 0), 0);
        assert_eq!(vgpu_rpc_adm_reconcile_untracked(adm, 0x100, 0x102, 0, 0, 0), 1);

        assert_eq!(vgpu_rpc_adm_set_unmap_inval(adm, 1), VGPU_OK);
        assert_eq!(vgpu_rpc_adm_begin_free(adm, 1), VGPU_ERR_DENIED);
        assert_eq!(vgpu_rpc_adm_set_unmap_inval(adm, 0), VGPU_OK);
        assert_eq!(vgpu_rpc_adm_begin_free(adm, 1), VGPU_OK);
        let mut ctx_tx = 0u64;
        assert_eq!(vgpu_rpc_adm_begin_ctrl(adm, 1, &raw mut ctx_tx), VGPU_OK);
        assert_eq!(vgpu_rpc_adm_begin_pd(adm, 1), VGPU_OK);
        assert_eq!(vgpu_rpc_adm_quarantine(adm), VGPU_OK);
        let mut st = VgpuRpcAdmStatusC::default();
        assert_eq!(vgpu_rpc_adm_status(adm, &raw mut st), VGPU_OK);
        assert_eq!(st.all_drained, 0);
        assert_eq!(vgpu_rpc_adm_reset(adm), VGPU_ERR_DENIED);
        assert_eq!(vgpu_rpc_adm_end_free(adm), VGPU_OK);
        assert_eq!(vgpu_rpc_adm_end_ctrl(adm, ctx_tx), VGPU_OK);
        assert_eq!(vgpu_rpc_adm_end_pd(adm), VGPU_OK);
        assert_eq!(vgpu_rpc_adm_status(adm, &raw mut st), VGPU_OK);
        assert_eq!(st.all_drained, 1);
        assert_eq!(vgpu_rpc_adm_reset(adm), VGPU_OK);
    }
}

#[test]
fn pending_inst_and_dma_unmap_escalation_ffi() {
    use core::mem::MaybeUninit;
    use vgpu_ffi::{
        VGPU_ERR_INVAL, VGPU_OK, VgpuDmaUnmapEscC, VgpuPendingInstC,
        vgpu_dma_unmap_eval_escalation, vgpu_pending_inst_get_base, vgpu_pending_inst_init,
        vgpu_pending_inst_mark_protected, vgpu_pending_inst_overlaps,
        vgpu_pending_inst_reconcile, vgpu_pending_inst_reserve, vgpu_pending_inst_reset,
        vgpu_pending_inst_rollback, vgpu_pending_inst_take_commit,
    };

    let mut st = MaybeUninit::<VgpuPendingInstC>::zeroed();
    let sp = st.as_mut_ptr();
    let mut was_prot = 0u32;
    unsafe {
        assert_eq!(vgpu_pending_inst_init(core::ptr::null_mut()), VGPU_ERR_INVAL);
        assert_eq!(vgpu_pending_inst_reserve(sp, 0x4000, 1, 0x10, 0x20), 0);
        assert_eq!(vgpu_pending_inst_init(sp), VGPU_OK);
        assert_eq!(vgpu_pending_inst_reserve(sp, 0x4001, 1, 0x10, 0x20), 0);
        assert_eq!(vgpu_pending_inst_reserve(sp, 0x4000, 7, 0x10, 0x20), 1);
        assert_eq!(vgpu_pending_inst_get_base(sp), 0x4000);
        assert_eq!(vgpu_pending_inst_overlaps(sp, 0x4200, 8), 1);
        assert_eq!(vgpu_pending_inst_overlaps(sp, 0x5000, 8), 0);
        assert_eq!(vgpu_pending_inst_reserve(sp, 0x8000, 8, 0x10, 0x21), 0);
        assert_eq!(vgpu_pending_inst_rollback(sp, 0x4000, 0), 0);
        assert_eq!(vgpu_pending_inst_mark_protected(sp, 0x4000), 1);
        assert_eq!(vgpu_pending_inst_take_commit(sp, 0x4000, &raw mut was_prot), 1);
        assert_eq!(was_prot, 1);
        assert_eq!(vgpu_pending_inst_get_base(sp), 0);

        assert_eq!(vgpu_pending_inst_reserve(sp, 0x9000, 11, 0x10, 0x33), 1);
        assert_eq!(vgpu_pending_inst_reconcile(sp, 0, 0, 0, 0, 0, 0x10, 0x99), 0);
        assert_eq!(vgpu_pending_inst_reconcile(sp, 0, 0, 0, 0, 1, 0x10, 0), 0x9000);
        assert_eq!(vgpu_pending_inst_get_base(sp), 0);

        assert_eq!(vgpu_pending_inst_reserve(sp, 0xa000, 12, 0x10, 0x34), 1);
        assert_eq!(vgpu_pending_inst_reset(sp), VGPU_OK);
        assert_eq!(vgpu_pending_inst_get_base(sp), 0);

        let mut dec = VgpuDmaUnmapEscC {
            need_pf_halt: 0,
            pf_involved: 0,
            allow_dma_unmap: 0,
            free_unmap_dmas: 0,
            clear_vm_channels_on_pf_stop: 0,
        };
        assert_eq!(
            vgpu_dma_unmap_eval_escalation(0, 1, 1, 1, 1, 0, 0, 0, core::ptr::null_mut()),
            VGPU_ERR_INVAL
        );
        // Clean partial unmap: allow_dma_unmap=1, free_unmap_dmas=1, pf_involved=0.
        assert_eq!(
            vgpu_dma_unmap_eval_escalation(0, 1, 1, 1, 1, 0, 0, 0, &raw mut dec),
            VGPU_OK
        );
        assert_eq!(dec.pf_involved, 0);
        assert_eq!(dec.allow_dma_unmap, 1);
        assert_eq!(dec.free_unmap_dmas, 1);
        // RPC drain timeout during VM escalation without confirmed PF stop -> fail closed!
        assert_eq!(
            vgpu_dma_unmap_eval_escalation(1, 1, 0, 0, 1, 0, 0, 0, &raw mut dec),
            VGPU_OK
        );
        assert_eq!(dec.need_pf_halt, 1);
        assert_eq!(dec.pf_involved, 1);
        assert_eq!(dec.allow_dma_unmap, 0);
        assert_eq!(dec.free_unmap_dmas, 0);
        // Once PF stop is confirmed -> allow_dma_unmap=1, clear_vm_channels_on_pf_stop=1.
        assert_eq!(
            vgpu_dma_unmap_eval_escalation(1, 1, 0, 0, 1, 0, 0, 1, &raw mut dec),
            VGPU_OK
        );
        assert_eq!(dec.allow_dma_unmap, 1);
        assert_eq!(dec.free_unmap_dmas, 0);
        assert_eq!(dec.clear_vm_channels_on_pf_stop, 1);
    }
}

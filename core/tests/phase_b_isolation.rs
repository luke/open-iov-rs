//! Integration tests for Phase B Verus-verified isolation modules in `vgpu-core`:
//! `leaf`, `fbheap`, `handles`, `allowlist`, `release`, `bar1_rebar`, and `ce_shadow`.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::panic,
    clippy::cast_possible_truncation,
    clippy::similar_names,
    clippy::too_many_lines
)]

use vgpu_core::allowlist::{
    Action, PolicyMode, RPC_FN_FREE, RPC_FN_GET_GSP_STATIC_INFO, RPC_FN_GSP_RM_ALLOC,
    RPC_FN_GSP_RM_CONTROL, classify_alloc_class, classify_internal_ctrl, classify_rm_control,
    classify_rpc_fn, decide_alloc_class, decide_rm_control, decide_rpc_fn, engine_runlist_allowed,
    is_foreign_root_handle,
};
use vgpu_core::ce_precopy::{PbHeader, decode_pb_header, decode_pb_header_shadow};
use vgpu_core::gmmu_ga102::{
    encode_sys_pde_big, encode_sys_pde4k, encode_vram_pde_big, encode_vram_pde4k,
};
use vgpu_core::rpc_med::{
    CtrlLocalAction, classify_ctrl_local, validate_chan_inst_desc,
    validate_guest_root_alloc_handle,
};
use vgpu_core::fbheap::{BLOCK_SIZE, BlockState, FbHeap, FbHeapError};
use vgpu_core::gmmu::{Ap, addr4k, pte_ap, pte_kind};
use vgpu_core::handles::{HandleMap, MapError, TokenMap};
use vgpu_core::kind::{KIND_GENERIC, KIND_PITCH};
use vgpu_core::leaf::{
    PTE_AP_SYS_COH, PTE_AP_VIDEO, PTE_GUEST_BITS, PTE_VALID, PTE_VOL, PinnedSysPage, VolPolicy,
    build_sys_leaf, build_vid_leaf, build_vid_leaf_64k, keep_inflight, vid_leaf_64k_in_slice,
    vid_leaf_in_slice, win_revoke,
};
use vgpu_core::release::{ReleaseError, ReleaseMachine, ReleaseState};
use vgpu_core::types::{
    Generation, OwnerKey, PAGE_4K, PAGE_64K, VmId, VramSlice, WIN_2M,
};

fn owner(vm: u32, generation: u64) -> OwnerKey {
    OwnerKey {
        vm: VmId(vm),
        generation: Generation(generation),
    }
}

fn mk_gpte_vid(off: u64, kind: u8, flags: u64) -> u64 {
    PTE_VALID | PTE_AP_VIDEO | ((off >> 12) << 8) | (u64::from(kind) << 56) | flags
}

fn mk_gpte_sys(gpa: u64, kind: u8, flags: u64) -> u64 {
    PTE_VALID | PTE_AP_SYS_COH | ((gpa >> 12) << 8) | (u64::from(kind) << 56) | flags
}

fn mk_gpte_peer(off: u64) -> u64 {
    // APERTURE = 1 (PEER)
    PTE_VALID | (1 << 1) | ((off >> 12) << 8)
}

#[test]
fn leaf_vid_and_sys_isolation() {
    let sl = VramSlice {
        base: 4 * WIN_2M,
        size: 2 * WIN_2M,
    };

    // Valid VID 4K leaf with compressed kind 0x08 -> sanitized to 0x06, forbidden bits stripped
    let gpte = mk_gpte_vid(0x2000, 0x08, PTE_GUEST_BITS | (1u64 << 40));
    let hpte_force1 = build_vid_leaf(sl, gpte, VolPolicy::Force1).unwrap();
    assert!(vid_leaf_in_slice(sl, hpte_force1));
    assert_eq!(addr4k(hpte_force1, true), sl.base + 0x2000);
    assert_eq!(pte_kind(hpte_force1), KIND_GENERIC);
    assert_ne!(hpte_force1 & PTE_VOL, 0);
    assert_eq!(hpte_force1 & (1u64 << 40), 0);

    let hpte_force0 = build_vid_leaf(sl, gpte | PTE_VOL, VolPolicy::Force0).unwrap();
    assert_eq!(hpte_force0 & PTE_VOL, 0);

    let hpte_guest = build_vid_leaf(sl, gpte | PTE_VOL, VolPolicy::Guest).unwrap();
    assert_ne!(hpte_guest & PTE_VOL, 0);

    // Out-of-slice VID leaf refused
    assert!(build_vid_leaf(sl, mk_gpte_vid(sl.size, KIND_PITCH, 0), VolPolicy::Force1).is_none());
    // PEER leaf refused
    assert!(build_vid_leaf(sl, mk_gpte_peer(0x1000), VolPolicy::Force1).is_none());
    // Invalid slice refused
    assert!(
        build_vid_leaf(
            VramSlice {
                base: 0,
                size: WIN_2M
            },
            gpte,
            VolPolicy::Force1
        )
        .is_none()
    );

    // 64K VID leaf alignment & bounds
    let g64_ok = mk_gpte_vid(PAGE_64K, 0x0d, 0);
    let h64 = build_vid_leaf_64k(sl, g64_ok, VolPolicy::Force1).unwrap();
    assert!(vid_leaf_64k_in_slice(sl, h64));
    assert_eq!(addr4k(h64, true), sl.base + PAGE_64K);
    assert_eq!(pte_kind(h64), 0x04);
    assert!(
        build_vid_leaf_64k(sl, mk_gpte_vid(PAGE_4K, KIND_PITCH, 0), VolPolicy::Force1).is_none()
    );
    assert!(
        build_vid_leaf_64k(
            sl,
            mk_gpte_vid(sl.size - PAGE_4K, KIND_PITCH, 0),
            VolPolicy::Force1
        )
        .is_none()
    );

    // SYS leaf construction: owner match required, VOL=1 & SYS_COH forced
    let vm1 = owner(1, 1);
    let vm2 = owner(2, 1);
    let page = PinnedSysPage {
        hpa: 0x0001_2345_0000,
        owner: vm1,
    };
    let sys_gpte = mk_gpte_sys(0x8000, 0x08, 0x20);
    let hsys = build_sys_leaf(page, vm1, sys_gpte).unwrap();
    assert_eq!(pte_ap(hsys), Some(Ap::Sys));
    assert_eq!((hsys >> 1) & 3, 2);
    assert_ne!(hsys & PTE_VOL, 0);
    assert_eq!(addr4k(hsys, false), page.hpa);
    assert_eq!(pte_kind(hsys), KIND_GENERIC);

    // Owner mismatch, misaligned HPA, PEER, and VID guest PTE all refused
    assert!(build_sys_leaf(page, vm2, sys_gpte).is_none());
    assert!(
        build_sys_leaf(
            PinnedSysPage {
                hpa: 0x1001,
                owner: vm1
            },
            vm1,
            sys_gpte
        )
        .is_none()
    );
    assert!(build_sys_leaf(page, vm1, mk_gpte_peer(0x1000)).is_none());
    assert!(build_sys_leaf(page, vm1, gpte).is_none());

    // Council S4 helpers
    assert!(keep_inflight(true, true, false));
    assert!(!keep_inflight(true, true, true));
    assert!(win_revoke(true, true, 0));
    assert!(win_revoke(false, false, 1));
    assert!(!win_revoke(false, false, 0));
}

#[test]
fn fbheap_lifecycle_scrub_disjoint_and_quarantine() {
    let mut heap = FbHeap::init();
    let nblocks = 16usize;
    let mut bstate = [BlockState::Reserved; 16];
    let mut bowner = [0u8; 16];

    // Pre-record an RM allocation covering block 2 before build
    heap.note_rm_alloc(&mut bstate, &mut bowner, 2 * BLOCK_SIZE, BLOCK_SIZE)
        .unwrap();
    heap.build_from_usable_range(
        &mut bstate,
        &mut bowner,
        (nblocks as u64) * BLOCK_SIZE,
        0,
        (nblocks as u64) * BLOCK_SIZE,
    )
    .unwrap();

    // Block 0 is always Reserved; block 2 is pre-quarantined; others FreeDirty
    assert_eq!(bstate[0], BlockState::Reserved);
    assert_eq!(bstate[1], BlockState::FreeDirty);
    assert_eq!(bstate[2], BlockState::Quarantined);
    assert_eq!(bstate[3], BlockState::FreeDirty);

    // Allocation fails before scrubbing
    let vm1 = owner(1, 1);
    let vm2 = owner(2, 1);
    assert_eq!(
        heap.alloc_slice(&mut bstate, &mut bowner, vm1, 2),
        Err(FbHeapError::NoSpace)
    );

    // Scrub abort works before submit, refused after submit
    let t_abort = heap.scrub_begin(&mut bstate, &mut bowner, 3, 2).unwrap();
    assert_eq!(bstate[3], BlockState::Scrubbing);
    heap.scrub_abort(&mut bstate, &mut bowner, t_abort).unwrap();
    assert_eq!(bstate[3], BlockState::FreeDirty);

    // Scrub blocks [3..9) and complete with trusted ok -> FreeClean
    let t1 = heap.scrub_begin(&mut bstate, &mut bowner, 3, 6).unwrap();
    let fence1 = heap.scrub_submit(t1).unwrap();
    assert_eq!(
        heap.scrub_abort(&mut bstate, &mut bowner, t1),
        Err(FbHeapError::Busy)
    );
    // Wrong fence rejected
    assert_eq!(
        heap.scrub_done(&mut bstate, &mut bowner, t1, fence1 + 1, 6, true, true),
        Err(FbHeapError::Inval)
    );
    heap.scrub_done(&mut bstate, &mut bowner, t1, fence1, 6, true, true)
        .unwrap();
    for state in &bstate[3..9] {
        assert_eq!(*state, BlockState::FreeClean);
    }

    // Allocate two disjoint slices for vm1 and vm2
    let h1 = heap.alloc_slice(&mut bstate, &mut bowner, vm1, 3).unwrap();
    let h2 = heap.alloc_slice(&mut bstate, &mut bowner, vm2, 3).unwrap();
    assert_eq!(h1.slice.base, 3 * BLOCK_SIZE);
    assert_eq!(h1.slice.size, 3 * BLOCK_SIZE);
    assert_eq!(h2.slice.base, 6 * BLOCK_SIZE);
    assert_eq!(h2.slice.size, 3 * BLOCK_SIZE);
    assert!(heap.in_slice(h1, h1.slice.base, h1.slice.size));
    assert!(!heap.in_slice(h1, h2.slice.base, PAGE_4K));

    // Clean release returns blocks to FreeDirty (NOT immediately reallocatable)
    heap.begin_release(&mut bstate, &mut bowner, h1).unwrap();
    assert!(!heap.in_slice(h1, h1.slice.base, PAGE_4K));
    heap.finish_release(&mut bstate, &mut bowner, h1, true)
        .unwrap();
    for state in &bstate[3..6] {
        assert_eq!(*state, BlockState::FreeDirty);
    }
    assert_eq!(
        heap.alloc_slice(&mut bstate, &mut bowner, vm1, 1),
        Err(FbHeapError::NoSpace)
    );

    // Dirty release quarantines blocks permanently
    heap.begin_release(&mut bstate, &mut bowner, h2).unwrap();
    heap.finish_release(&mut bstate, &mut bowner, h2, false)
        .unwrap();
    for state in &bstate[6..9] {
        assert_eq!(*state, BlockState::Quarantined);
    }

    // Untrusted scrub completion quarantines blocks
    let t_bad = heap.scrub_begin(&mut bstate, &mut bowner, 10, 2).unwrap();
    let f_bad = heap.scrub_submit(t_bad).unwrap();
    heap.scrub_done(&mut bstate, &mut bowner, t_bad, f_bad, 2, true, false)
        .unwrap();
    assert_eq!(bstate[10], BlockState::Quarantined);
    assert_eq!(bstate[11], BlockState::Quarantined);

    // Post-build RM alloc hitting usable block quarantines and poisons heap
    heap.note_rm_alloc(&mut bstate, &mut bowner, 12 * BLOCK_SIZE, BLOCK_SIZE)
        .unwrap();
    assert_eq!(bstate[12], BlockState::Quarantined);
    assert!(heap.poisoned);
    assert_eq!(
        heap.scrub_begin(&mut bstate, &mut bowner, 13, 1),
        Err(FbHeapError::Io)
    );
}

#[test]
fn handles_and_tokens_cross_vm_and_aba_isolation() {
    let vm1_g1 = owner(1, 1);
    let vm1_g2 = owner(1, 2);
    let vm2_g1 = owner(2, 1);
    let zero = owner(0, 1);

    let mut hmap = HandleMap::new();
    assert_eq!(
        hmap.insert(zero, 0x100, 0x200, 0xc7c0),
        Err(MapError::InvalidOwner)
    );
    hmap.insert(vm1_g1, 0x100, 0xaaa1, 0xc7c0).unwrap();
    assert_eq!(
        hmap.insert(vm1_g1, 0x100, 0xbbb2, 0xc7c0),
        Err(MapError::Duplicate)
    );
    // Same guest handle under different VM or new generation is distinct and isolated
    hmap.insert(vm2_g1, 0x100, 0xccc3, 0xc7b5).unwrap();
    hmap.insert(vm1_g2, 0x100, 0xddd4, 0xc7c0).unwrap();

    assert_eq!(hmap.lookup(vm1_g1, 0x100), Some((0xaaa1, 0xc7c0)));
    assert_eq!(hmap.lookup(vm2_g1, 0x100), Some((0xccc3, 0xc7b5)));
    assert_eq!(hmap.lookup(vm1_g2, 0x100), Some((0xddd4, 0xc7c0)));
    assert_eq!(hmap.lookup(owner(1, 3), 0x100), None);

    // Purge vm1_g1 leaves vm2_g1 and vm1_g2 untouched
    assert_eq!(hmap.purge_owner(vm1_g1), 1);
    assert_eq!(hmap.lookup(vm1_g1, 0x100), None);
    assert_eq!(hmap.lookup(vm2_g1, 0x100), Some((0xccc3, 0xc7b5)));
    assert_eq!(hmap.lookup(vm1_g2, 0x100), Some((0xddd4, 0xc7c0)));

    let mut tmap = TokenMap::new();
    assert_eq!(tmap.insert(zero, 1, 2), Err(MapError::InvalidOwner));
    tmap.insert(vm1_g1, 7, 0x701).unwrap();
    tmap.insert(vm2_g1, 7, 0x702).unwrap();
    assert_eq!(tmap.lookup(vm1_g1, 7), Some(0x701));
    assert_eq!(tmap.lookup(vm2_g1, 7), Some(0x702));
    assert_eq!(tmap.lookup(vm1_g2, 7), None);
    assert_eq!(tmap.remove(vm1_g1, 7), Some(0x701));
    assert_eq!(tmap.lookup(vm1_g1, 7), None);
    assert_eq!(tmap.lookup(vm2_g1, 7), Some(0x702));
}

#[test]
fn allowlist_all_three_policy_modes() {
    // Strict classifications
    assert_eq!(classify_rpc_fn(RPC_FN_GSP_RM_ALLOC), Action::Forward);
    assert_eq!(classify_rpc_fn(RPC_FN_GSP_RM_CONTROL), Action::Forward);
    assert_eq!(classify_rpc_fn(RPC_FN_FREE), Action::Forward);
    assert_eq!(classify_rpc_fn(RPC_FN_GET_GSP_STATIC_INFO), Action::Emulate);
    assert_eq!(classify_rpc_fn(45), Action::Deny);

    assert_eq!(classify_alloc_class(0xc7c0), Action::Forward);
    assert_eq!(classify_alloc_class(0x0000), Action::Emulate);
    assert_eq!(classify_alloc_class(0xc797), Action::Deny); // 3D denied

    assert_eq!(classify_rm_control(0x2080_0a6c), Action::Forward);
    assert_eq!(classify_rm_control(0x2080_1303), Action::Emulate);
    assert_eq!(classify_rm_control(0x2081_0001), Action::Deny); // BINAPI denied

    // Mode 1: PassthroughRecord always forwards and logs, preserving would_deny
    let pt_deny = decide_rpc_fn(PolicyMode::PassthroughRecord, 999);
    assert_eq!(pt_deny.action, Action::Forward);
    assert_eq!(pt_deny.strict_action, Action::Deny);
    assert!(pt_deny.log);
    assert!(pt_deny.would_deny);

    let pt_emul = decide_alloc_class(PolicyMode::PassthroughRecord, 0x0000);
    assert_eq!(pt_emul.action, Action::Forward);
    assert!(pt_emul.log);
    assert!(!pt_emul.would_deny);

    // Mode 2: ShadowVerify forwards strict Deny with would_deny+log=true, emulates Emulate
    let sh_deny = decide_rm_control(PolicyMode::ShadowVerify, 0x0073_0101);
    assert_eq!(sh_deny.action, Action::Forward);
    assert_eq!(sh_deny.strict_action, Action::Deny);
    assert!(sh_deny.would_deny);
    assert!(sh_deny.log);

    let sh_emul = decide_rm_control(PolicyMode::ShadowVerify, 0x2080_1303);
    assert_eq!(sh_emul.action, Action::Emulate);
    assert!(!sh_emul.would_deny);
    assert!(!sh_emul.log);

    // Mode 3: Enforced strictly denies unknown/forbidden calls
    let en_deny = decide_alloc_class(PolicyMode::Enforced, 0x902d);
    assert_eq!(en_deny.action, Action::Deny);
    assert!(en_deny.would_deny);
    assert!(en_deny.log);

    let en_fwd = decide_alloc_class(PolicyMode::Enforced, 0xc7b5);
    assert_eq!(en_fwd.action, Action::Forward);
    assert!(!en_fwd.would_deny);
    assert!(!en_fwd.log);
}

#[test]
fn release_happy_path_and_quarantine_terminal() {
    let sl = VramSlice {
        base: 2 * WIN_2M,
        size: 4 * WIN_2M,
    };
    assert!(ReleaseMachine::new(owner(0, 1), sl).is_none());
    assert!(
        ReleaseMachine::new(
            owner(1, 1),
            VramSlice {
                base: 0,
                size: WIN_2M
            }
        )
        .is_none()
    );

    // Happy path in exact SPEC I7 order
    let mut m = ReleaseMachine::new(owner(1, 1), sl).unwrap();
    assert!(!m.can_reuse_slice());
    // Out-of-order steps refused
    assert_eq!(m.mark_sys_unpinned(), Err(ReleaseError::WrongState));
    assert_eq!(m.confirm_scrub(true), Err(ReleaseError::WrongState));

    m.close_admission().unwrap();
    m.confirm_preempt(true).unwrap();
    m.mark_leaves_cleared().unwrap();
    m.confirm_invalidate(true).unwrap();
    // Unpin still refused before VAS is freed
    assert_eq!(m.mark_sys_unpinned(), Err(ReleaseError::WrongState));
    m.confirm_vas_freed(true).unwrap();
    m.mark_sys_unpinned().unwrap();
    assert!(!m.can_reuse_slice());
    m.confirm_scrub(true).unwrap();

    assert_eq!(m.state, ReleaseState::Scrubbed);
    assert!(m.can_reuse_slice());
    assert!(
        m.closed
            && m.preempted
            && m.leaves_cleared
            && m.invalidated
            && m.vas_freed
            && m.unpinned
            && m.scrubbed
    );

    // Unconfirmed step permanently quarantines
    let mut q = ReleaseMachine::new(owner(2, 1), sl).unwrap();
    q.close_admission().unwrap();
    assert_eq!(q.confirm_preempt(false), Err(ReleaseError::StepUnconfirmed));
    assert_eq!(q.state, ReleaseState::Quarantined);
    assert!(!q.can_reuse_slice());
    assert_eq!(q.close_admission(), Err(ReleaseError::Quarantined));
    assert_eq!(q.confirm_preempt(true), Err(ReleaseError::Quarantined));
    assert_eq!(q.mark_leaves_cleared(), Err(ReleaseError::Quarantined));
    assert_eq!(q.confirm_invalidate(true), Err(ReleaseError::Quarantined));
    assert_eq!(q.confirm_vas_freed(true), Err(ReleaseError::Quarantined));
    assert_eq!(q.mark_sys_unpinned(), Err(ReleaseError::Quarantined));
    assert_eq!(q.confirm_scrub(true), Err(ReleaseError::Quarantined));
    assert!(!q.can_reuse_slice());

    // Explicit quarantine from Scrubbed is also terminal
    m.quarantine();
    assert_eq!(m.state, ReleaseState::Quarantined);
    assert!(!m.can_reuse_slice());
}

#[test]
fn rebar_bar1_multi_pd0_partition_and_fallback() {
    use vgpu_core::bar1_rebar::{
        bar1_slot_hw_offset, compute_bar1_layout, rebar_slot_pd0_location,
        rebar_slot_pt_pool_offsets, BAR1_FULL_PD0_HALF_BYTES, BAR1_FULL_SLOT_BYTES,
        BAR1_LEGACY_POOL_BYTES, BAR1_LEGACY_SLOT_BYTES, BAR1_PD0_SPAN_BYTES,
        BAR1_REBAR_PD0_POOL_OFF, BAR1_REBAR_POOL_BYTES, BAR1_REBAR_SCRATCH_OFF,
        BAR1_REBAR_SLOT_PT_STRIDE,
    };

    // 8 GiB Native PF ReBAR -> 24 x 256 MiB slots across PD1[1..=12]
    let l8 = compute_bar1_layout(8 << 30, BAR1_REBAR_POOL_BYTES);
    assert!(l8.rebar_mode);
    assert_eq!(l8.pd1_count, 12);
    assert_eq!(l8.max_slots, 24);
    assert_eq!(l8.mmap_size, BAR1_FULL_SLOT_BYTES);
    assert_eq!(bar1_slot_hw_offset(l8, 0), Some(BAR1_PD0_SPAN_BYTES));
    assert_eq!(bar1_slot_hw_offset(l8, 23), Some((512 << 20) + 23 * (256 << 20)));
    assert_eq!(bar1_slot_hw_offset(l8, 24), None);

    // Every pair of slots is strictly disjoint in BAR1 VA, PD0 half, and PT pool
    for s in 0..24u32 {
        let (pd1, pd0_off) = rebar_slot_pd0_location(l8, s).unwrap();
        assert!((1..=12).contains(&pd1));
        assert!(pd0_off >= BAR1_REBAR_PD0_POOL_OFF);
        assert!(pd0_off + BAR1_FULL_PD0_HALF_BYTES <= BAR1_REBAR_SCRATCH_OFF);
        let (pts, ptb) = rebar_slot_pt_pool_offsets(l8, s).unwrap();
        assert_eq!(pts % 4096, 0);
        assert_eq!(ptb % 256, 0);
        assert!(pts + BAR1_REBAR_SLOT_PT_STRIDE <= BAR1_REBAR_PD0_POOL_OFF);
    }

    // 4 GiB fallback -> 14 x 256 MiB slots across PD1[1..=7]
    let l4 = compute_bar1_layout(4 << 30, BAR1_REBAR_POOL_BYTES);
    assert!(l4.rebar_mode);
    assert_eq!(l4.pd1_count, 7);
    assert_eq!(l4.max_slots, 14);
    assert_eq!(bar1_slot_hw_offset(l4, 13), Some((512 << 20) + 13 * (256 << 20)));
    assert_eq!(bar1_slot_hw_offset(l4, 14), None);

    // 256 MiB legacy fallback -> 3 x 64 MiB slots inside PD1[0]
    let l256 = compute_bar1_layout(256 << 20, BAR1_LEGACY_POOL_BYTES);
    assert!(!l256.rebar_mode);
    assert_eq!(l256.pd1_count, 0);
    assert_eq!(l256.max_slots, 3);
    assert_eq!(l256.mmap_size, BAR1_LEGACY_SLOT_BYTES);
    assert_eq!(bar1_slot_hw_offset(l256, 0), Some(64 << 20));
    assert_eq!(bar1_slot_hw_offset(l256, 2), Some(192 << 20));
    assert_eq!(bar1_slot_hw_offset(l256, 3), None);
    assert_eq!(rebar_slot_pd0_location(l256, 0), None);
    assert_eq!(rebar_slot_pt_pool_offsets(l256, 0), None);
}

#[test]
fn ce_shadow_ring_and_channel_priv_policy() {
    use vgpu_core::ce_shadow::{CeShadowRing, ReserveStatus, ShadowPhase};
    use vgpu_core::rpc_med::{
        NVOS04_FLAGS_DENY_AUTH_LEVEL_PRIV, NVOS04_FLAGS_DENY_PHYSICAL_MODE_CE,
        NVOS04_FLAGS_SKIP_SCRUBBER, NVOS04_FLAGS_USERD_INDEX_MASK, chan_requests_phys_ce,
        enforce_chan_alloc_flags,
    };

    // Unshadowed channels ALWAYS force DENY_PHYSICAL_MODE_CE + DENY_AUTH_LEVEL_PRIV
    // regardless of bit 23 (SKIP_SCRUBBER) or guest-cleared bit 7.
    let d_unsh = enforce_chan_alloc_flags(NVOS04_FLAGS_SKIP_SCRUBBER, false);
    assert!(!d_unsh.phys_ce_allowed);
    assert_ne!(d_unsh.host_flags & NVOS04_FLAGS_DENY_PHYSICAL_MODE_CE, 0);
    assert_ne!(d_unsh.host_flags & NVOS04_FLAGS_DENY_AUTH_LEVEL_PRIV, 0);

    // Shadowed channel preserves VM-remapped USERD/ChID bank bits and allows phys CE iff bit 7 == 0.
    let d_sh = enforce_chan_alloc_flags(NVOS04_FLAGS_USERD_INDEX_MASK, true);
    assert!(d_sh.phys_ce_allowed);
    assert_eq!(d_sh.host_flags, NVOS04_FLAGS_USERD_INDEX_MASK);

    assert!(chan_requests_phys_ce(0, 0x0b));
    assert!(!chan_requests_phys_ce(NVOS04_FLAGS_DENY_PHYSICAL_MODE_CE, 0x0b));
    assert!(!chan_requests_phys_ce(0, 0x0c)); // COPY1 is unshadowed / denied phys CE
    assert!(!chan_requests_phys_ce(0, 0x01)); // GR0 is not CE
    assert!(!chan_requests_phys_ce(0, 0x00)); // untyped compute is denied phys CE

    // CeShadowRing wrap, backpressure, stale/duplicate rejection, and isolation reset.
    let mut ring = CeShadowRing::init(128, 16, 16).unwrap();
    assert_eq!(ring.reserve(0, 1, 1).0, ReserveStatus::TooLarge);
    assert_eq!(ring.reserve(129, 1, 1).0, ReserveStatus::TooLarge);

    // Batch 1: 80 dw at [0..80), 3 gpes -> publish seq=1.
    let (st1, r1) = ring.reserve(80, 3, 2);
    assert_eq!(st1, ReserveStatus::Ok);
    assert_eq!(r1.pb_start_dw, 0);
    assert_eq!(ring.phase, ShadowPhase::Reserved);
    assert!(ring.seal());
    let hw1 = ring.publish(1, 2, 1).unwrap();
    assert_eq!(hw1, 3);
    assert!(!ring.abort_unpublished()); // no post-publication abort!

    // Batch 2: 60 dw needs wrap (tail_rem=48 < 60; total 48+60=108 > 48 avail) -> RetryFull.
    assert_eq!(ring.reserve(60, 2, 4).0, ReserveStatus::RetryFull);
    assert_eq!(ring.total_stalls, 1);

    // Wrong vm_gen/chan_inc/stale seq retire nothing.
    assert_eq!(ring.retire_up_to(9, 2, 1).retired_count, 0);
    assert_eq!(ring.retire_up_to(1, 9, 1).retired_count, 0);
    assert_eq!(ring.retire_up_to(1, 2, 0).retired_count, 0);
    assert!(!ring.reset_after_confirmed_isolation(false));

    // Retire seq=1 -> ring becomes empty so PB cursor normalizes to 0 (no wasted tail padding!).
    let ret1 = ring.retire_up_to(1, 2, 1);
    assert_eq!(ret1.retired_count, 1);
    assert_eq!(ret1.new_guest_gp_get, 2);
    assert_eq!(ret1.remaining_leases, 0);
    // Full-capacity reservation fits immediately on empty ring even after nonzero previous tail!
    let (st_full, r_full) = ring.reserve(128, 2, 3);
    assert_eq!(st_full, ReserveStatus::Ok);
    assert_eq!(r_full.pb_start_dw, 0);
    assert_eq!(r_full.pb_consumed_dw, 128);
    assert!(ring.abort_unpublished());

    // Non-empty wrap accounting: publish 80 dw (tail=80), publish 20 dw (tail=100), retire first 80 dw
    // (head=80, tail=100, used=20, tail_rem=28), then reserve 40 dw -> wraps to 0 (consumed = 28 + 40 = 68)!
    let (st2a, _) = ring.reserve(80, 2, 4);
    assert_eq!(st2a, ReserveStatus::Ok);
    assert!(ring.seal());
    assert_eq!(ring.publish(1, 2, 2), Some(5));
    let (st2b, _) = ring.reserve(20, 2, 6);
    assert_eq!(st2b, ReserveStatus::Ok);
    assert!(ring.seal());
    assert_eq!(ring.publish(1, 2, 3), Some(7));
    assert_eq!(ring.retire_up_to(1, 2, 2).retired_count, 1);
    let (st2c, r2c) = ring.reserve(40, 2, 8);
    assert_eq!(st2c, ReserveStatus::Ok);
    assert_eq!(r2c.pb_start_dw, 0);
    assert_eq!(r2c.pb_consumed_dw, 68);
    assert!(ring.seal());
    assert!(ring.publish(1, 2, u64::MAX).is_none()); // sequence exhaustion fail-closed
    assert_eq!(ring.publish(1, 2, 4), Some(9));
    assert!(ring.reset_after_confirmed_isolation(true));
    assert_eq!(ring.in_flight_count(), 0);
}

#[test]
fn release_zero_fb_happy_path_and_quarantine() {
    assert!(ReleaseMachine::new_zero_fb(owner(0, 1)).is_none());
    let mut m = ReleaseMachine::new_zero_fb(owner(3, 1)).unwrap();
    assert_eq!(m.slice.base, 0);
    assert_eq!(m.slice.size, 0);
    assert_ne!(m.state, ReleaseState::Scrubbed);
    m.close_admission().unwrap();
    m.confirm_preempt(true).unwrap();
    m.mark_leaves_cleared().unwrap();
    m.confirm_invalidate(true).unwrap();
    m.confirm_vas_freed(true).unwrap();
    m.mark_sys_unpinned().unwrap();
    assert!(m.can_restart_same_owner());
    m.confirm_scrub(true).unwrap();
    assert_eq!(m.state, ReleaseState::Scrubbed);

    // Failure during preempt permanently quarantines 0FB release too.
    let mut bad = ReleaseMachine::new_zero_fb(owner(4, 1)).unwrap();
    bad.close_admission().unwrap();
    assert_eq!(bad.confirm_preempt(false), Err(ReleaseError::StepUnconfirmed));
    assert_eq!(bad.state, ReleaseState::Quarantined);
    assert_ne!(bad.state, ReleaseState::Scrubbed);
}

#[test]
fn rpc_local_denies_guest_board_wide_clock_fan_and_power_controls() {
    use vgpu_core::rpc_med::{CtrlLocalAction, classify_ctrl_local};

    for cmd in [0x2080_d031u32, 0x2080_a801, 0x2080_c531, 0x2080_e61e] {
        assert_eq!(
            classify_ctrl_local(cmd),
            CtrlLocalAction::BoardSettingNotSupported,
            "board-wide mutation control 0x{cmd:08x} must be refused locally"
        );
    }
    // Read-only clock offset query stays forwarded.
    assert_eq!(classify_ctrl_local(0x2080_9030), CtrlLocalAction::Forward);
}

#[test]
fn host_ce_scrubber_upg_255_and_chids_2040_2047_are_disjoint_from_all_32_vms() {
    use vgpu_core::rpc_med::{
        HOST_SCRUB_CHID_HI, HOST_SCRUB_CHID_LO, HOST_SCRUB_UPG, VM_CHID_STRIDE, VM_UPG_STRIDE,
        remap_chan_chid, remap_chan_upg,
    };

    for vm_id in 1u32..=32u32 {
        for upg in 0u32..VM_UPG_STRIDE {
            let cflags = 0x0020_0000u32 | (upg << 12) | (7u32 << 8);
            let res = remap_chan_upg(cflags, vm_id);
            if vm_id == 32 && upg == 7 {
                assert_eq!(res, None, "VM 32 upg=7 must be rejected (reserved for host scrubber)");
            } else {
                assert!(matches!(res, Some((hc, _)) if ((hc >> 12) & 0x1ffu32) != HOST_SCRUB_UPG));
            }
        }
        for chid in 0u32..VM_CHID_STRIDE {
            let res = remap_chan_chid(chid, vm_id);
            if vm_id == 32 && chid >= 56 {
                assert_eq!(res, None, "VM 32 chid={chid} must be rejected (reserved 2040..=2047)");
            } else {
                assert!(matches!(res, Some((h, _)) if !(HOST_SCRUB_CHID_LO..=HOST_SCRUB_CHID_HI).contains(&h)));
            }
        }
    }
    // Out-of-stride guest UPG/ChID must fail closed.
    assert_eq!(remap_chan_upg(0x0020_0000u32 | (8u32 << 12), 1), None);
    assert_eq!(remap_chan_chid(64u32, 1), None);
}

#[test]
fn rpc_privileged_controls_and_alloc_classes_denied_without_false_positives() {
    use vgpu_core::allowlist::{Action, classify_internal_ctrl};
    use vgpu_core::rpc_med::{
        AllocClassKind, CtrlLocalAction, classify_alloc_class, classify_ctrl_local,
    };

    // Verified OpenRM privileged controls MUST be denied both locally and on hInternalClient.
    for cmd in [
        0x208f_0101u32,
        0x402c_0101,
        0x2081_0101,
        0x2082_0101,
        0x2080_0122, // EXEC_REG_OPS
        0x2080_0178, // EXEC_REG_OPS_VGPU
        0x2080_019d, // EXEC_REG_OPS_NOPTRS
        0x2080_0a74, // INTERNAL_DEFERRED_API_V2
        0x2080_0a42, // INTERNAL_GPU_EXEC_REG_OPS
        0x0080_1802, // DMA_FILL_PTE_MEM
        0x0080_180a, // DMA_SET_PTE_INFO
        0x0080_180f, // DMA_UPDATE_PDE_2
        0x0080_1810, // DMA_ENABLE_PRIVILEGED_RANGE
        0x2080_110a, // FIFO_CHANNEL_PREEMPTIVE_REMOVAL
        0x2080_110b, // FIFO_DISABLE_CHANNELS
        0x2080_1117, // FIFO_DISABLE_USERMODE_CHANNELS
        0x2080_1118, // FIFO_SETUP_VF_ZOMBIE_SUBCTX_PDB
        0x2080_111a, // FIFO_DISABLE_CHANNELS_FOR_KEY_ROTATION
        0x2080_111b, // FIFO_DISABLE_CHANNELS_FOR_KEY_ROTATION_V2
        0x2080_2204, // RC_READ_VIRTUAL_MEM
    ] {
        assert_eq!(classify_ctrl_local(cmd), CtrlLocalAction::PrivilegedDenied, "cmd=0x{cmd:08x}");
        assert_eq!(classify_internal_ctrl(cmd), Action::Deny, "internal cmd=0x{cmd:08x}");
    }

    // Legitimate Linux CUDA / Win11 queries MUST NOT be falsely denied!
    assert_eq!(classify_ctrl_local(0x0080_1809), CtrlLocalAction::Forward);

    // Verified privileged allocation classes MUST be DeniedPrivileged (never Other).
    for cls in [0x00c2u32, 0x0071, 0x208f, 0x402c, 0x2082] {
        assert_eq!(classify_alloc_class(cls), AllocClassKind::DeniedPrivileged, "cls=0x{cls:04x}");
    }
    // Host-display rejection & ReturnClient (0xc574) invariants preserved.
    assert_eq!(classify_alloc_class(0x0073), AllocClassKind::DisplaylessReject);
    assert_eq!(classify_alloc_class(0xc574), AllocClassKind::ReturnClient);
}

#[test]
fn release_reacquire_relocatable_slice_requires_scrub_and_strict_gen() {
    let sl1 = VramSlice { base: 0x0040_0000, size: 0x0080_0000 };
    let sl2 = VramSlice { base: 0x0100_0000, size: 0x0200_0000 }; // relocated & resized (8M -> 32M)
    let owner = OwnerKey { vm: VmId(2), generation: Generation(5) };
    let mut rm = ReleaseMachine::new(owner, sl1).unwrap();

    // Active / partial teardown must refuse reacquire.
    assert_eq!(rm.reacquire_slice(2, 6, sl2), Err(ReleaseError::WrongState));
    assert!(rm.close_admission().is_ok());
    assert!(rm.confirm_preempt(true).is_ok());
    assert!(rm.mark_leaves_cleared().is_ok());
    assert!(rm.confirm_invalidate(true).is_ok());
    assert!(rm.confirm_vas_freed(true).is_ok());
    assert!(rm.mark_sys_unpinned().is_ok());
    assert_eq!(rm.reacquire_slice(2, 6, sl2), Err(ReleaseError::WrongState));

    // Complete physical scrub -> Scrubbed.
    assert!(rm.confirm_scrub(true).is_ok());
    assert!(rm.can_reuse_slice());

    // Zero vm_id, non-monotonic generation, zero/misaligned slice must fail closed without mutating state.
    assert_eq!(rm.reacquire_slice(0, 6, sl2), Err(ReleaseError::WrongState));
    assert_eq!(rm.reacquire_slice(2, 5, sl2), Err(ReleaseError::WrongState));
    assert_eq!(rm.reacquire_slice(2, 4, sl2), Err(ReleaseError::WrongState));
    assert_eq!(
        rm.reacquire_slice(2, 6, VramSlice { base: 0x0100_0000, size: 0 }),
        Err(ReleaseError::WrongState)
    );
    assert_eq!(
        rm.reacquire_slice(2, 6, VramSlice { base: 0x0100_1000, size: 0x0080_0000 }),
        Err(ReleaseError::WrongState)
    );
    assert_eq!(rm.state, ReleaseState::Scrubbed);

    // Valid relocated + resized slice with leased new_vm_id=19 and strictly newer generation succeeds.
    assert_eq!(rm.reacquire_slice(19, 6, sl2), Ok(()));
    assert_eq!(rm.state, ReleaseState::Active);
    assert_eq!(rm.owner, OwnerKey { vm: VmId(19), generation: Generation(6) });
    assert_eq!(rm.slice, sl2);
    assert!(!rm.closed && !rm.scrubbed);

    // 0FB machine must refuse discrete slice reacquire.
    let mut zrm = ReleaseMachine::new_zero_fb(owner).unwrap();
    assert!(zrm.close_admission().is_ok());
    assert!(zrm.confirm_preempt(true).is_ok());
    assert!(zrm.mark_leaves_cleared().is_ok());
    assert!(zrm.confirm_invalidate(true).is_ok());
    assert!(zrm.confirm_vas_freed(true).is_ok());
    assert!(zrm.mark_sys_unpinned().is_ok());
    assert!(zrm.confirm_scrub(true).is_ok());
    assert_eq!(zrm.reacquire_slice(2, 6, sl2), Err(ReleaseError::WrongState));

    // Quarantined remains strictly terminal.
    rm.quarantine();
    assert_eq!(rm.reacquire_slice(19, 7, sl1), Err(ReleaseError::Quarantined));
    assert_eq!(rm.state, ReleaseState::Quarantined);
}

#[test]
fn hardening_audit_core_regressions() {
    // B-2: raw fn=66 / fn=82 denied; board-wide mutating controls denied on both local & internal paths.
    assert_eq!(classify_rpc_fn(66), Action::Deny);
    assert_eq!(classify_rpc_fn(82), Action::Deny);
    for cmd in [
        0x2080_0130u32,
        0x2080_0134,
        0x2080_0136,
        0x2080_01a9,
        0x2080_01aa,
        0x2080_01ac,
        0x2080_01ad,
        0x2080_0a4a,
        0x2080_0a9a,
        0x2080_0aa0,
        0x2080_0aa1,
        0x2080_0ac2,
        0x2080_110b,
        0x2080_1115,
        0x2080_1804,
        0x2080_1805,
        0x2080_182e,
        0x2080_182f,
        0x2080_200a,
        0x2080_205b,
        0x2080_206f,
        0x2080_2092,
        0x2080_2093,
        0x2080_2a04,
        0x2080_c501,
        0x2080_d031,
        0x2080_e001,
        0x2080_e61e,
    ] {
        assert_ne!(classify_ctrl_local(cmd), CtrlLocalAction::Forward, "cmd=0x{cmd:08x}");
        assert_eq!(classify_internal_ctrl(cmd), Action::Deny, "internal cmd=0x{cmd:08x}");
    }

    // B-3: ALLOC_ROOT(hc==0) and 0xc200xxxx denied; foreign root check covers 0xc1d0xxxx (unowned) & 0xc200xxxx.
    assert_eq!(validate_guest_root_alloc_handle(0, 0xc1a1_0000, false), None);
    assert_eq!(validate_guest_root_alloc_handle(0xc200_0001, 0xc1a1_0000, false), None);
    assert_eq!(validate_guest_root_alloc_handle(0xc1d0_0001, 0xc1a1_0000, false), Some(0xc1a1_0001));
    assert!(is_foreign_root_handle(0xc1d0_0002, false, 0xc1d0_0001, false));
    assert!(!is_foreign_root_handle(0xc1d0_0001, false, 0xc1d0_0099, true));
    assert!(is_foreign_root_handle(0xc200_0001, false, 0xc1d0_0099, true));

    // B-5: runlist 0 allows GR0 and GR0+GRCE channels, and forbids pure async CE, NVDEC, and NVENC.
    assert!(engine_runlist_allowed(0, false, false, true, false, false));
    assert!(engine_runlist_allowed(0, false, true, true, false, false));
    assert!(!engine_runlist_allowed(0, true, true, true, false, false));
    assert!(!engine_runlist_allowed(0, false, true, false, false, false));
    assert!(!engine_runlist_allowed(0, false, false, false, true, false));
    assert!(!engine_runlist_allowed(0, false, false, false, false, true));

    // A-1: channel instance/ramfc alignment and bounds checks.
    assert!(validate_chan_inst_desc(0, 0, false));
    assert!(validate_chan_inst_desc(0x2000, 0x1000, false));
    assert!(!validate_chan_inst_desc(0x2100, 0x1000, false));
    assert!(!validate_chan_inst_desc(0x2000, 0x0800, false));
    assert!(!validate_chan_inst_desc(0x2000, 0x11_0000, true));
    assert!(!validate_chan_inst_desc(u64::MAX - 0x0fff, 0x2000, false));

    // A-3: GMMU v2 PDE encoders strip reserved guest bits [63:52] and [7:4].
    let dirty_guest = 0xfff0_0000_0000_00f8u64;
    let pde4 = encode_sys_pde4k(dirty_guest, 0x0012_3400_0000);
    assert_eq!(pde4 >> 52, 0);
    assert_eq!((pde4 >> 4) & 0xf, 0);
    let pdeb = encode_sys_pde_big(dirty_guest, 0x0012_3400_0500);
    assert_eq!(pdeb >> 52, 0);
    assert_eq!((pdeb >> 4) & 0xf, 0x5);
    let vpde4 = encode_vram_pde4k(dirty_guest, true, 0x0012_3400_0000);
    assert_eq!(vpde4 >> 52, 0);
    assert_eq!((vpde4 >> 4) & 0xf, 0);
    let vpdeb = encode_vram_pde_big(dirty_guest, 0x0012_3400_0700);
    assert_eq!(vpdeb >> 52, 0);
    assert_eq!((vpdeb >> 4) & 0xf, 0x7);

    // B-9: EndSegment rejects non-zero bits [28:0].
    assert_eq!(decode_pb_header(0xe000_0000), PbHeader::EndSegment);
    assert_eq!(decode_pb_header(0xe000_0001), PbHeader::Invalid);
    assert_eq!(decode_pb_header_shadow(0xe000_0000), PbHeader::EndSegment);
    assert_eq!(decode_pb_header_shadow(0xe000_0001), PbHeader::Invalid);
}

//! Audited `#![no_std]` C ABI exports for Phase 1–2 C-TCB shrink:
//! - Strict teardown FSM (`core::release::ReleaseMachine`)
//! - Channel publication & ticketed doorbell commit (`core::submission::ChannelSubmitState`)
//! - Per-submission pending CE fence queue (`core::submission::FenceQueue`)
//! - BAR1 EPT publication epoch (`core::submission::Bar1SyncState`)
//! - Single-source-of-truth ReBAR / Legacy BAR1 geometry (`core::bar1_rebar`)

#![allow(unsafe_code, missing_docs)]

use core::mem::size_of;
use core::ptr;

use vgpu_core::allowlist::is_foreign_root_handle;
use vgpu_core::arch::{profile_engine_runlist_allowed, profile_from_id};
use vgpu_core::host_video::{
    HybridBar0PageKind, classify_hybrid_bar0_page, hybrid_bar0_needs_4k_guard,
    is_host_display_alloc_class, is_host_display_ctrl, relocate_host_display_fb_offset,
    validate_host_vram_size,
};
use vgpu_core::bar1_rebar::{
    BAR1_LEGACY_BASE_SLOT, BAR1_LEGACY_PD0_SLOTS, BAR1_LEGACY_SLOT_BYTES, BAR1_PD0_SPAN_BYTES,
    BAR1_REBAR_PD0_POOL_OFF, BAR1_REBAR_PT_BIG_BYTES, BAR1_REBAR_PT_SMALL_BYTES,
    BAR1_REBAR_SCRATCH_OFF, Bar1Layout, bar1_slot_hw_offset, compute_bar1_layout,
    rebar_slot_pd0_location, rebar_slot_pt_pool_offsets,
};
use vgpu_core::release::{ReleaseError, ReleaseMachine, ReleaseState};
use vgpu_core::rpc_ctrl::{
    DmaUnmapEscDecision, MAX_SET_PD3, PendingInstState, RpcAdmissionState, SetPdCommitOutcome,
    SetPdSlot, SetPdTable, eval_dma_unmap_escalation,
};
use vgpu_core::submission::{
    Bar1SyncState, ChannelLifecycle, ChannelSubmitState, DoorbellTicket, FenceProgress, FenceQueue,
    MAX_FENCE_DIRTY_PAGES, MAX_PENDING_FENCES, PendingFence, evaluate_fence_progress,
};
use vgpu_core::types::{Generation, OwnerKey, VmId, VramSlice};

use crate::{
    VGPU_ERR_BUF_TOO_SMALL, VGPU_ERR_DENIED, VGPU_ERR_INVAL, VGPU_ERR_QUARANTINE, VGPU_OK,
};

const VGPU_RELEASE_MAGIC: u32 = 0x5647_524c; // "VGRL"
const VGPU_FENCEQ_MAGIC: u32 = 0x5647_4651; // "VGFQ"
const VGPU_SETPD_MAGIC: u32 = 0x5647_5044; // "VGPD"
const VGPU_RPCADM_MAGIC: u32 = 0x5647_5241; // "VGRA"
const VGPU_PINST_MAGIC: u32 = 0x5647_5049; // "VGPI"

// ---------------------------------------------------------------------------
// 1. Verus-verified ReleaseMachine FFI
// ---------------------------------------------------------------------------

pub const VGPU_REL_OP_CLOSE_ADMISSION: u32 = 0;
pub const VGPU_REL_OP_CONFIRM_PREEMPT: u32 = 1;
pub const VGPU_REL_OP_MARK_LEAVES_CLEARED: u32 = 2;
pub const VGPU_REL_OP_CONFIRM_INVALIDATE: u32 = 3;
pub const VGPU_REL_OP_CONFIRM_VAS_FREED: u32 = 4;
pub const VGPU_REL_OP_MARK_SYS_UNPINNED: u32 = 5;
pub const VGPU_REL_OP_CONFIRM_SCRUB: u32 = 6;
pub const VGPU_REL_OP_QUARANTINE: u32 = 7;

/// Opaque caller-allocated storage for Verus [`ReleaseMachine`].
#[repr(C)]
pub struct VgpuReleaseFsm {
    magic: u32,
    fsm: ReleaseMachine,
}

unsafe fn rel_mut<'a>(p: *mut VgpuReleaseFsm) -> Result<&'a mut VgpuReleaseFsm, i32> {
    if p.is_null() || !p.is_aligned() {
        return Err(VGPU_ERR_INVAL);
    }
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees initialized `VgpuReleaseFsm`; checked non-null and aligned.
    let s = unsafe { &mut *p };
    if s.magic != VGPU_RELEASE_MAGIC {
        return Err(VGPU_ERR_INVAL);
    }
    Ok(s)
}

unsafe fn rel_ref<'a>(p: *const VgpuReleaseFsm) -> Result<&'a VgpuReleaseFsm, i32> {
    if p.is_null() || !p.is_aligned() {
        return Err(VGPU_ERR_INVAL);
    }
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees initialized `VgpuReleaseFsm`; checked non-null and aligned.
    let s = unsafe { &*p };
    if s.magic != VGPU_RELEASE_MAGIC {
        return Err(VGPU_ERR_INVAL);
    }
    Ok(s)
}

#[unsafe(no_mangle)]
pub extern "C" fn vgpu_release_storage_size() -> usize {
    size_of::<VgpuReleaseFsm>()
}

/// Initializes a caller-allocated [`VgpuReleaseFsm`] in `Active` state.
///
/// # Safety
/// `storage` must point to at least [`vgpu_release_storage_size`] aligned writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_release_init(
    storage: *mut VgpuReleaseFsm,
    vm_id: u32,
    generation: u64,
    slice_base: u64,
    slice_size: u64,
) -> i32 {
    if storage.is_null() || !storage.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    let owner = OwnerKey {
        vm: VmId(vm_id),
        generation: Generation(generation),
    };
    let slice = VramSlice {
        base: slice_base,
        size: slice_size,
    };
    let Some(fsm) = ReleaseMachine::new(owner, slice) else {
        return VGPU_ERR_INVAL;
    };
    #[allow(unsafe_code)]
    // SAFETY: `storage` checked non-null and aligned.
    unsafe {
        ptr::write(
            storage,
            VgpuReleaseFsm {
                magic: VGPU_RELEASE_MAGIC,
                fsm,
            },
        );
    }
    VGPU_OK
}

/// Initializes a caller-allocated [`VgpuReleaseFsm`] in `Active` state for a
/// `0FB` unified-sysmem GPU (sentinel empty slice `(0, 0)`, preserving the
/// exact Verus 7-step release state machine).
///
/// # Safety
/// `storage` must point to at least [`vgpu_release_storage_size`] aligned writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_release_init_zero_fb(
    storage: *mut VgpuReleaseFsm,
    vm_id: u32,
    generation: u64,
) -> i32 {
    if storage.is_null() || !storage.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    let owner = OwnerKey {
        vm: VmId(vm_id),
        generation: Generation(generation),
    };
    let Some(fsm) = ReleaseMachine::new_zero_fb(owner) else {
        return VGPU_ERR_INVAL;
    };
    #[allow(unsafe_code)]
    // SAFETY: `storage` checked non-null and aligned.
    unsafe {
        ptr::write(
            storage,
            VgpuReleaseFsm {
                magic: VGPU_RELEASE_MAGIC,
                fsm,
            },
        );
    }
    VGPU_OK
}

/// Advances the verified teardown FSM by one step (`VGPU_REL_OP_*`).
///
/// # Safety
/// `rel` must be initialized by [`vgpu_release_init`] or [`vgpu_release_init_zero_fb`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_release_step(rel: *mut VgpuReleaseFsm, op: u32, ok: u32) -> i32 {
    #[allow(unsafe_code)]
    // SAFETY: `rel_mut` validates null, alignment, and magic.
    let s = match unsafe { rel_mut(rel) } {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    let b = ok != 0;
    let res = match op {
        VGPU_REL_OP_CLOSE_ADMISSION => s.fsm.close_admission(),
        VGPU_REL_OP_CONFIRM_PREEMPT => s.fsm.confirm_preempt(b),
        VGPU_REL_OP_MARK_LEAVES_CLEARED => s.fsm.mark_leaves_cleared(),
        VGPU_REL_OP_CONFIRM_INVALIDATE => s.fsm.confirm_invalidate(b),
        VGPU_REL_OP_CONFIRM_VAS_FREED => s.fsm.confirm_vas_freed(b),
        VGPU_REL_OP_MARK_SYS_UNPINNED => s.fsm.mark_sys_unpinned(),
        VGPU_REL_OP_CONFIRM_SCRUB => s.fsm.confirm_scrub(b),
        VGPU_REL_OP_QUARANTINE => {
            s.fsm.quarantine();
            return VGPU_ERR_QUARANTINE;
        }
        _ => return VGPU_ERR_INVAL,
    };
    match res {
        Ok(()) => VGPU_OK,
        Err(ReleaseError::WrongState) => VGPU_ERR_INVAL,
        Err(ReleaseError::Quarantined | ReleaseError::StepUnconfirmed) => VGPU_ERR_QUARANTINE,
    }
}

/// Returns `1` iff the VM reached `ReleaseState::Scrubbed` (only reusable state).
///
/// # Safety
/// `rel` must be initialized by [`vgpu_release_init`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_release_is_reusable(rel: *const VgpuReleaseFsm) -> u32 {
    #[allow(unsafe_code)]
    // SAFETY: `rel_ref` validates null, alignment, and magic.
    let Ok(s) = (unsafe { rel_ref(rel) }) else {
        return 0;
    };
    u32::from(matches!(s.fsm.state, ReleaseState::Scrubbed))
}

/// Returns `1` iff the VM is permanently quarantined (or `rel` is invalid — fail-closed!).
///
/// # Safety
/// `rel` must be initialized by [`vgpu_release_init`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_release_is_quarantined(rel: *const VgpuReleaseFsm) -> u32 {
    #[allow(unsafe_code)]
    // SAFETY: `rel_ref` validates null, alignment, and magic.
    let Ok(s) = (unsafe { rel_ref(rel) }) else {
        return 1;
    };
    u32::from(matches!(s.fsm.state, ReleaseState::Quarantined))
}

/// Returns `1` iff the VM reached `ReleaseState::SysUnpinned` and may restart
/// for the **same** owner (reset / implicit driver reload / VFIO re-open).
/// Never returns `1` when quarantined or partially torn down (Astra Round-2 #4).
///
/// # Safety
/// `rel` must be initialized by [`vgpu_release_init`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_release_can_restart_same_owner(rel: *const VgpuReleaseFsm) -> u32 {
    #[allow(unsafe_code)]
    // SAFETY: `rel_ref` validates null, alignment, and magic.
    let Ok(s) = (unsafe { rel_ref(rel) }) else {
        return 0;
    };
    u32::from(s.fsm.can_restart_same_owner())
}

/// Transitions a cleanly `Scrubbed` discrete-VRAM [`VgpuReleaseFsm`] back to
/// `Active` on a newly allocated (possibly relocated) VRAM slice with a strictly
/// Transition a cleanly `Scrubbed` discrete-VRAM [`VgpuReleaseFsm`] back to
/// `Active` on a newly allocated (relocatable and/or resizable) VRAM slice with
/// leased active `new_vm_id` (`>= 1`) and strictly greater `new_generation`
/// (`#99`, `#101`). Returns `VGPU_OK` on success, `VGPU_ERR_QUARANTINE` if
/// permanently quarantined, or `VGPU_ERR_INVAL` if null/uninitialized, not
/// `Scrubbed`, `0FB`, `new_vm_id == 0`, non-monotonic generation, or invalid slice.
///
/// # Safety
/// `rel` must be initialized by [`vgpu_release_init`] or [`vgpu_release_init_zero_fb`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_release_reacquire_slice(
    rel: *mut VgpuReleaseFsm,
    new_vm_id: u32,
    new_generation: u64,
    new_base: u64,
    new_size: u64,
) -> i32 {
    #[allow(unsafe_code)]
    // SAFETY: `rel_mut` validates null, alignment, and magic.
    let s = match unsafe { rel_mut(rel) } {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    match s.fsm.reacquire_slice(
        new_vm_id,
        new_generation,
        VramSlice { base: new_base, size: new_size },
    ) {
        Ok(()) => VGPU_OK,
        Err(ReleaseError::Quarantined | ReleaseError::StepUnconfirmed) => VGPU_ERR_QUARANTINE,
        Err(ReleaseError::WrongState) => VGPU_ERR_INVAL,
    }
}

/// Returns the numeric [`ReleaseState`] code (`0=Active .. 6=SysUnpinned, 7=Scrubbed, 8=Quarantined`).
/// Returns `8` (`Quarantined`) if `rel` is null/invalid (fail-closed!).
///
/// # Safety
/// `rel` must be initialized by [`vgpu_release_init`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_release_state(rel: *const VgpuReleaseFsm) -> u32 {
    #[allow(unsafe_code)]
    // SAFETY: `rel_ref` validates null, alignment, and magic.
    let Ok(s) = (unsafe { rel_ref(rel) }) else {
        return 8;
    };
    s.fsm.state_code()
}

// ---------------------------------------------------------------------------
// 2. Verus-verified Channel Publication & Ticketed Doorbell Commit FFI
// ---------------------------------------------------------------------------

pub const VGPU_CHAN_LC_INACTIVE: u32 = 0;
pub const VGPU_CHAN_LC_PREPARING: u32 = 1;
pub const VGPU_CHAN_LC_ACTIVE: u32 = 2;
pub const VGPU_CHAN_LC_QUARANTINED: u32 = 3;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VgpuChanSubmitState {
    pub lifecycle: u32,
    pub reserved: u32,
    pub incarnation: u64,
    pub mirror_epoch: u64,
    pub last_committed_seq: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VgpuDoorbellTicket {
    pub incarnation: u64,
    pub seq: u64,
    pub required_mirror_epoch: u64,
    pub pre_sync_ok: u32,
    pub vm_quarantined: u32,
}

fn lc_from_u32(v: u32) -> Option<ChannelLifecycle> {
    match v {
        VGPU_CHAN_LC_INACTIVE => Some(ChannelLifecycle::Inactive),
        VGPU_CHAN_LC_PREPARING => Some(ChannelLifecycle::Preparing),
        VGPU_CHAN_LC_ACTIVE => Some(ChannelLifecycle::Active),
        VGPU_CHAN_LC_QUARANTINED => Some(ChannelLifecycle::Quarantined),
        _ => None,
    }
}

fn lc_to_u32(lc: ChannelLifecycle) -> u32 {
    match lc {
        ChannelLifecycle::Inactive => VGPU_CHAN_LC_INACTIVE,
        ChannelLifecycle::Preparing => VGPU_CHAN_LC_PREPARING,
        ChannelLifecycle::Active => VGPU_CHAN_LC_ACTIVE,
        ChannelLifecycle::Quarantined => VGPU_CHAN_LC_QUARANTINED,
    }
}

fn load_chan_state(raw: &VgpuChanSubmitState) -> Option<ChannelSubmitState> {
    Some(ChannelSubmitState {
        lifecycle: lc_from_u32(raw.lifecycle)?,
        incarnation: raw.incarnation,
        mirror_epoch: raw.mirror_epoch,
        last_committed_seq: raw.last_committed_seq,
    })
}

fn store_chan_state(dst: &mut VgpuChanSubmitState, st: ChannelSubmitState) {
    dst.lifecycle = lc_to_u32(st.lifecycle);
    dst.reserved = 0;
    dst.incarnation = st.incarnation;
    dst.mirror_epoch = st.mirror_epoch;
    dst.last_committed_seq = st.last_committed_seq;
}

/// Transitions a channel slot to `Preparing` with strictly monotonic `next_incarnation`.
///
/// # Safety
/// `st` must be non-null, aligned, and initialized.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_chan_submit_begin_prepare(
    st: *mut VgpuChanSubmitState,
    next_incarnation: u64,
) -> i32 {
    if st.is_null() || !st.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: `st` checked non-null and aligned.
    let raw = unsafe { &mut *st };
    let Some(mut inner) = load_chan_state(raw) else {
        return VGPU_ERR_INVAL;
    };
    if !inner.begin_prepare(next_incarnation) {
        return VGPU_ERR_INVAL;
    }
    store_chan_state(raw, inner);
    VGPU_OK
}

/// Publishes a `Preparing` channel to `Active` only after protection + mirror + flush succeed.
///
/// # Safety
/// `st` must be non-null, aligned, and initialized.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_chan_submit_publish_active(
    st: *mut VgpuChanSubmitState,
    inst_protected: u32,
    mirror_installed: u32,
    flush_ok: u32,
) -> i32 {
    if st.is_null() || !st.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: `st` checked non-null and aligned.
    let raw = unsafe { &mut *st };
    let Some(mut inner) = load_chan_state(raw) else {
        return VGPU_ERR_INVAL;
    };
    let ok = inner.publish_active(inst_protected != 0, mirror_installed != 0, flush_ok != 0);
    store_chan_state(raw, inner);
    if ok {
        VGPU_OK
    } else if matches!(inner.lifecycle, ChannelLifecycle::Quarantined) {
        VGPU_ERR_QUARANTINE
    } else {
        VGPU_ERR_INVAL
    }
}

/// Advances the channel's installed mirror epoch after a confirmed VAS sync + flush.
///
/// # Safety
/// `st` must be non-null, aligned, and initialized.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_chan_submit_note_flushed(
    st: *mut VgpuChanSubmitState,
    new_epoch: u64,
) -> i32 {
    if st.is_null() || !st.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: `st` checked non-null and aligned.
    let raw = unsafe { &mut *st };
    let Some(mut inner) = load_chan_state(raw) else {
        return VGPU_ERR_INVAL;
    };
    inner.note_mirror_flushed(new_epoch);
    store_chan_state(raw, inner);
    VGPU_OK
}

/// Deactivates a channel slot (unless permanently quarantined).
///
/// # Safety
/// `st` must be non-null, aligned, and initialized.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_chan_submit_deactivate(st: *mut VgpuChanSubmitState) -> i32 {
    if st.is_null() || !st.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: `st` checked non-null and aligned.
    let raw = unsafe { &mut *st };
    let Some(mut inner) = load_chan_state(raw) else {
        return VGPU_ERR_INVAL;
    };
    inner.deactivate();
    store_chan_state(raw, inner);
    VGPU_OK
}

/// Permanently quarantines a channel slot.
///
/// # Safety
/// `st` must be non-null, aligned, and initialized.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_chan_submit_quarantine(st: *mut VgpuChanSubmitState) -> i32 {
    if st.is_null() || !st.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: `st` checked non-null and aligned.
    let raw = unsafe { &mut *st };
    let Some(mut inner) = load_chan_state(raw) else {
        return VGPU_ERR_INVAL;
    };
    inner.quarantine();
    store_chan_state(raw, inner);
    VGPU_OK
}

/// Atomic doorbell commit check (`1` = authorized and committed, `0` = denied).
///
/// # Safety
/// `st` and `ticket` must be non-null, aligned, and valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_chan_submit_commit_doorbell(
    st: *mut VgpuChanSubmitState,
    ticket: *const VgpuDoorbellTicket,
) -> u32 {
    if st.is_null() || !st.is_aligned() || ticket.is_null() || !ticket.is_aligned() {
        return 0;
    }
    #[allow(unsafe_code)]
    // SAFETY: `st` and `ticket` validated non-null and aligned.
    let raw = unsafe { &mut *st };
    #[allow(unsafe_code)]
    // SAFETY: `ticket` validated non-null and aligned.
    let t = unsafe { *ticket };
    let Some(mut inner) = load_chan_state(raw) else {
        return 0;
    };
    let ok = inner.commit_doorbell(DoorbellTicket {
        incarnation: t.incarnation,
        seq: t.seq,
        required_mirror_epoch: t.required_mirror_epoch,
        pre_sync_ok: t.pre_sync_ok != 0,
        vm_quarantined: t.vm_quarantined != 0,
    });
    store_chan_state(raw, inner);
    u32::from(ok)
}

// ---------------------------------------------------------------------------
// 3. Verus-verified Per-Submission Pending CE Fence Queue FFI
// ---------------------------------------------------------------------------

pub const VGPU_FENCE_PENDING: u32 = 0;
pub const VGPU_FENCE_COMPLETED: u32 = 1;
pub const VGPU_FENCE_UNKNOWN: u32 = 2;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VgpuPendingFenceC {
    pub active: u32,
    pub chan_idx: u32,
    pub chan_incarnation: u64,
    pub uaddr: u64,
    pub userd_is_sys: u32,
    pub gp_entries: u32,
    pub put_target: u32,
    pub sem_valid: u32,
    pub sem_pa: u64,
    pub sem_is_sys: u32,
    pub sem_val: u32,
    pub dirty_full: u32,
    pub dirty_cnt: u32,
    pub dirty_pages: [u64; MAX_FENCE_DIRTY_PAGES],
    pub age: u32,
    pub reserved: u32,
}

/// Opaque storage for Verus [`FenceQueue`].
#[repr(C)]
pub struct VgpuFenceQueue {
    magic: u32,
    q: FenceQueue,
}

unsafe fn fq_mut<'a>(p: *mut VgpuFenceQueue) -> Result<&'a mut VgpuFenceQueue, i32> {
    if p.is_null() || !p.is_aligned() {
        return Err(VGPU_ERR_INVAL);
    }
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees initialized `VgpuFenceQueue`.
    let s = unsafe { &mut *p };
    if s.magic != VGPU_FENCEQ_MAGIC {
        return Err(VGPU_ERR_INVAL);
    }
    Ok(s)
}

unsafe fn fq_ref<'a>(p: *const VgpuFenceQueue) -> Result<&'a VgpuFenceQueue, i32> {
    if p.is_null() || !p.is_aligned() {
        return Err(VGPU_ERR_INVAL);
    }
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees initialized `VgpuFenceQueue`.
    let s = unsafe { &*p };
    if s.magic != VGPU_FENCEQ_MAGIC {
        return Err(VGPU_ERR_INVAL);
    }
    Ok(s)
}

#[unsafe(no_mangle)]
pub extern "C" fn vgpu_fence_queue_storage_size() -> usize {
    size_of::<VgpuFenceQueue>()
}

#[unsafe(no_mangle)]
pub extern "C" fn vgpu_fence_queue_capacity() -> u32 {
    u32::try_from(MAX_PENDING_FENCES).unwrap_or(0)
}

/// Initializes a caller-allocated [`VgpuFenceQueue`].
///
/// # Safety
/// `storage` must point to at least [`vgpu_fence_queue_storage_size`] aligned writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_fence_queue_init(storage: *mut VgpuFenceQueue) -> i32 {
    if storage.is_null() || !storage.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees writable aligned storage for `VgpuFenceQueue`.
    let magic_ptr = unsafe { &raw mut (*storage).magic };
    #[allow(unsafe_code)]
    // SAFETY: Writing magic sentinel in place.
    unsafe {
        magic_ptr.write(VGPU_FENCEQ_MAGIC);
    }
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees writable aligned storage for `VgpuFenceQueue`.
    let q_ptr = unsafe { &raw mut (*storage).q };
    let empty = FenceQueue::new();
    #[allow(unsafe_code)]
    // SAFETY: Writing initialized `FenceQueue` in place.
    unsafe {
        q_ptr.write(empty);
    }
    VGPU_OK
}

/// Resets all slots in [`VgpuFenceQueue`].
///
/// # Safety
/// `q` must be initialized by [`vgpu_fence_queue_init`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_fence_queue_reset(q: *mut VgpuFenceQueue) -> i32 {
    #[allow(unsafe_code)]
    // SAFETY: `fq_mut` validates null, alignment, and magic.
    let s = match unsafe { fq_mut(q) } {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    s.q.reset();
    VGPU_OK
}

/// Pushes a per-submission fence into a free slot (`*out_slot` optional).
/// Never overwrites any active fence; sets `overflow_full` if all 16 slots are full.
///
/// # Safety
/// `q` must be initialized; `fence` must be non-null and aligned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_fence_queue_push(
    q: *mut VgpuFenceQueue,
    fence: *const VgpuPendingFenceC,
    out_slot: *mut u32,
) -> i32 {
    if fence.is_null() || !fence.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    if !out_slot.is_null() && !out_slot.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: `fq_mut` validates null, alignment, and magic.
    let s = match unsafe { fq_mut(q) } {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `fence` validated non-null and aligned.
    let f = unsafe { *fence };
    let (dirty_full, dirty_cnt) = match usize::try_from(f.dirty_cnt) {
        Ok(n) if n <= MAX_FENCE_DIRTY_PAGES => (f.dirty_full != 0, f.dirty_cnt),
        _ => (true, 0u32),
    };
    let pf = PendingFence {
        active: true,
        chan_idx: f.chan_idx,
        chan_incarnation: f.chan_incarnation,
        uaddr: f.uaddr,
        userd_is_sys: f.userd_is_sys != 0,
        gp_entries: f.gp_entries,
        put_target: f.put_target,
        sem_valid: f.sem_valid != 0,
        sem_pa: f.sem_pa,
        sem_is_sys: f.sem_is_sys != 0,
        sem_val: f.sem_val,
        dirty_full,
        dirty_cnt,
        dirty_pages: f.dirty_pages,
        age: 0,
    };
    match s.q.push(pf) {
        Some(idx) => {
            if !out_slot.is_null() {
                let idx_u32 = u32::try_from(idx).unwrap_or(0);
                #[allow(unsafe_code)]
                // SAFETY: `out_slot` checked non-null and aligned.
                unsafe {
                    ptr::write(out_slot, idx_u32);
                }
            }
            VGPU_OK
        }
        None => VGPU_ERR_BUF_TOO_SMALL,
    }
}

/// Reads slot `idx` into `*out_fence`. Returns `1` if active, `0` if inactive, `< 0` on error.
///
/// # Safety
/// `q` must be initialized; `out_fence` must be non-null and aligned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_fence_queue_get(
    q: *const VgpuFenceQueue,
    idx: u32,
    out_fence: *mut VgpuPendingFenceC,
) -> i32 {
    if out_fence.is_null() || !out_fence.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    let Ok(slot_idx) = usize::try_from(idx) else {
        return VGPU_ERR_INVAL;
    };
    #[allow(unsafe_code)]
    // SAFETY: `fq_ref` validates null, alignment, and magic.
    let s = match unsafe { fq_ref(q) } {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    let Some(&slot) = s.q.slots.get(slot_idx) else {
        return VGPU_ERR_INVAL;
    };
    let c = VgpuPendingFenceC {
        active: u32::from(slot.active),
        chan_idx: slot.chan_idx,
        chan_incarnation: slot.chan_incarnation,
        uaddr: slot.uaddr,
        userd_is_sys: u32::from(slot.userd_is_sys),
        gp_entries: slot.gp_entries,
        put_target: slot.put_target,
        sem_valid: u32::from(slot.sem_valid),
        sem_pa: slot.sem_pa,
        sem_is_sys: u32::from(slot.sem_is_sys),
        sem_val: slot.sem_val,
        dirty_full: u32::from(slot.dirty_full),
        dirty_cnt: slot.dirty_cnt,
        dirty_pages: slot.dirty_pages,
        age: slot.age,
        reserved: 0,
    };
    #[allow(unsafe_code)]
    // SAFETY: `out_fence` validated non-null and aligned.
    unsafe {
        ptr::write(out_fence, c);
    }
    i32::from(slot.active)
}

/// Retires slot `idx` after confirmed completion.
///
/// # Safety
/// `q` must be initialized by [`vgpu_fence_queue_init`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_fence_queue_retire(q: *mut VgpuFenceQueue, idx: u32) -> i32 {
    #[allow(unsafe_code)]
    // SAFETY: `fq_mut` validates null, alignment, and magic.
    let s = match unsafe { fq_mut(q) } {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    let Ok(slot_idx) = usize::try_from(idx) else {
        return VGPU_ERR_INVAL;
    };
    if s.q.retire_slot(slot_idx) {
        VGPU_OK
    } else {
        VGPU_ERR_INVAL
    }
}

/// Returns `1` if any fence slot is active or overflowed (fail-closed `1` on bad ptr).
///
/// # Safety
/// `q` must be initialized by [`vgpu_fence_queue_init`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_fence_queue_has_pending(q: *const VgpuFenceQueue) -> u32 {
    #[allow(unsafe_code)]
    // SAFETY: `fq_ref` validates null, alignment, and magic.
    let Ok(s) = (unsafe { fq_ref(q) }) else {
        return 1;
    };
    u32::from(s.q.has_pending())
}

/// Returns `1` if at least one pending fence slot is free, `0` if full or invalid.
///
/// # Safety
/// `q` must be initialized by [`vgpu_fence_queue_init`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_fence_queue_has_free_slot(q: *const VgpuFenceQueue) -> u32 {
    #[allow(unsafe_code)]
    // SAFETY: `fq_ref` validates null, alignment, and magic.
    let Ok(s) = (unsafe { fq_ref(q) }) else {
        return 0;
    };
    u32::from(s.q.has_free_slot())
}

/// Returns `1` if `overflow_full` was triggered; clears `overflow_full` if `clear != 0`.
///
/// # Safety
/// `q` must be initialized by [`vgpu_fence_queue_init`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_fence_queue_take_overflow(
    q: *mut VgpuFenceQueue,
    clear: u32,
) -> u32 {
    #[allow(unsafe_code)]
    // SAFETY: `fq_mut` validates null, alignment, and magic.
    let Ok(s) = (unsafe { fq_mut(q) }) else {
        return 1;
    };
    let was = s.q.overflow_full;
    if clear != 0 {
        s.q.overflow_full = false;
    }
    u32::from(was)
}

/// Fail-closed hardware progress evaluator (`0=Pending, 1=Completed, 2=Unknown`).
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn vgpu_fence_eval_progress(
    has_uaddr: u32,
    gp_read_ok: u32,
    gp_get: u32,
    put_target: u32,
    gp_entries: u32,
    sem_valid: u32,
    sem_read_ok: u32,
    sem_cur: u32,
    sem_target: u32,
) -> u32 {
    match evaluate_fence_progress(
        has_uaddr != 0,
        gp_read_ok != 0,
        gp_get,
        put_target,
        gp_entries,
        sem_valid != 0,
        sem_read_ok != 0,
        sem_cur,
        sem_target,
    ) {
        FenceProgress::Pending => VGPU_FENCE_PENDING,
        FenceProgress::Completed => VGPU_FENCE_COMPLETED,
        FenceProgress::Unknown => VGPU_FENCE_UNKNOWN,
    }
}

// ---------------------------------------------------------------------------
// 4. Verus-verified BAR1 Sync Publication Epoch FFI
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VgpuBar1SyncState {
    pub dirty_gen: u64,
    pub synced_gen: u64,
    pub synced: u32,
    pub quarantined: u32,
}

fn load_bar1_sync(raw: &VgpuBar1SyncState) -> Option<Bar1SyncState> {
    if raw.synced_gen > raw.dirty_gen {
        return None;
    }
    Some(Bar1SyncState {
        dirty_gen: raw.dirty_gen,
        synced_gen: raw.synced_gen,
        synced: raw.synced != 0,
        quarantined: raw.quarantined != 0,
    })
}

fn store_bar1_sync(dst: &mut VgpuBar1SyncState, st: Bar1SyncState) {
    dst.dirty_gen = st.dirty_gen;
    dst.synced_gen = st.synced_gen;
    dst.synced = u32::from(st.synced);
    dst.quarantined = u32::from(st.quarantined);
}

/// Initializes a [`VgpuBar1SyncState`].
///
/// # Safety
/// `st` must be non-null, aligned, and writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_bar1_sync_init(st: *mut VgpuBar1SyncState) -> i32 {
    if st.is_null() || !st.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    let mut out = VgpuBar1SyncState {
        dirty_gen: 1,
        synced_gen: 0,
        synced: 0,
        quarantined: 0,
    };
    store_bar1_sync(&mut out, Bar1SyncState::new());
    #[allow(unsafe_code)]
    // SAFETY: `st` validated non-null and aligned.
    unsafe {
        ptr::write(st, out);
    }
    VGPU_OK
}

/// Advances BAR1 `dirty_gen` monotonically.
///
/// # Safety
/// `st` must be non-null, aligned, and initialized.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_bar1_sync_mark_dirty(st: *mut VgpuBar1SyncState) -> i32 {
    if st.is_null() || !st.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: `st` validated non-null and aligned.
    let raw = unsafe { &mut *st };
    let Some(mut inner) = load_bar1_sync(raw) else {
        return VGPU_ERR_INVAL;
    };
    inner.mark_dirty();
    store_bar1_sync(raw, inner);
    VGPU_OK
}

/// Returns `1` iff BAR1 needs sync (`!quarantined && (!synced || synced_gen < dirty_gen)`).
///
/// # Safety
/// `st` must be non-null, aligned, and initialized.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_bar1_sync_needs(st: *const VgpuBar1SyncState) -> u32 {
    if st.is_null() || !st.is_aligned() {
        return 0;
    }
    #[allow(unsafe_code)]
    // SAFETY: `st` validated non-null and aligned.
    let raw = unsafe { &*st };
    let Some(inner) = load_bar1_sync(raw) else {
        return 0;
    };
    u32::from(inner.needs_sync())
}

/// Snapshots `target_gen = dirty_gen` without clearing pending dirty work.
///
/// # Safety
/// `st` and `out_target_gen` must be non-null and aligned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_bar1_sync_begin(
    st: *const VgpuBar1SyncState,
    out_target_gen: *mut u64,
) -> i32 {
    if st.is_null()
        || !st.is_aligned()
        || out_target_gen.is_null()
        || !out_target_gen.is_aligned()
    {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: `st` validated non-null and aligned.
    let raw = unsafe { &*st };
    let Some(inner) = load_bar1_sync(raw) else {
        return VGPU_ERR_INVAL;
    };
    let g = inner.begin_sync();
    #[allow(unsafe_code)]
    // SAFETY: `out_target_gen` validated non-null and aligned.
    unsafe {
        ptr::write(out_target_gen, g);
    }
    VGPU_OK
}

/// Completes a BAR1 sync attempt (`VGPU_OK` if published, `VGPU_ERR_QUARANTINE` if flush failed).
///
/// # Safety
/// `st` must be non-null, aligned, and initialized.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_bar1_sync_finish(
    st: *mut VgpuBar1SyncState,
    target_gen: u64,
    alloc_ok: u32,
    pd0_read_ok: u32,
    flush_ok: u32,
) -> i32 {
    if st.is_null() || !st.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: `st` validated non-null and aligned.
    let raw = unsafe { &mut *st };
    let Some(mut inner) = load_bar1_sync(raw) else {
        return VGPU_ERR_INVAL;
    };
    if target_gen > inner.dirty_gen {
        return VGPU_ERR_INVAL;
    }
    let ok = inner.finish_sync(target_gen, alloc_ok != 0, pd0_read_ok != 0, flush_ok != 0);
    store_bar1_sync(raw, inner);
    if ok {
        VGPU_OK
    } else if inner.quarantined {
        VGPU_ERR_QUARANTINE
    } else {
        VGPU_ERR_INVAL
    }
}

/// Marks BAR1 revoked (`synced = false`, quarantines if `!flush_ok`).
///
/// # Safety
/// `st` must be non-null, aligned, and initialized.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_bar1_sync_mark_revoked(
    st: *mut VgpuBar1SyncState,
    flush_ok: u32,
) -> i32 {
    if st.is_null() || !st.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: `st` validated non-null and aligned.
    let raw = unsafe { &mut *st };
    let Some(mut inner) = load_bar1_sync(raw) else {
        return VGPU_ERR_INVAL;
    };
    inner.mark_revoked(flush_ok != 0);
    store_bar1_sync(raw, inner);
    if inner.quarantined {
        VGPU_ERR_QUARANTINE
    } else {
        VGPU_OK
    }
}

// ---------------------------------------------------------------------------
// 5. Verus-verified ReBAR / Legacy BAR1 Geometry FFI (single source of truth)
// ---------------------------------------------------------------------------

pub const VGPU_BAR1_MODE_CAP_TRAPPED: u32 = 0;
pub const VGPU_BAR1_MODE_CAP_LEGACY: u32 = 1;
pub const VGPU_BAR1_MODE_CAP_FULL: u32 = 2;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VgpuBar1LayoutC {
    pub bar1_phys_len: u64,
    pub pool_bytes: u64,
    pub rebar_mode: u32,
    pub pd1_count: u32,
    pub max_slots: u32,
    pub pd0_slots_per_vm: u32,
    pub mmap_size_per_vm: u64,
    pub gsp_reserved_bytes: u64,
    pub pd0_pool_off: u64,
    pub scratch_off: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VgpuBar1SlotC {
    pub hw_bar1_off: u64,
    pub mmap_size: u64,
    pub pd0_pa: u64,
    pub pd0_bytes: u64,
    pub pt_small_pa: u64,
    pub pt_big_pa: u64,
    pub pt_big_stride: u64,
    pub pd1_index: u32,
    pub pd0_slots: u32,
}

fn layout_from_c(c: &VgpuBar1LayoutC) -> Option<Bar1Layout> {
    let cap = if c.rebar_mode != 0 {
        VGPU_BAR1_MODE_CAP_FULL
    } else if c.max_slots > 0 {
        VGPU_BAR1_MODE_CAP_LEGACY
    } else {
        VGPU_BAR1_MODE_CAP_TRAPPED
    };
    let eff_bar = if cap == VGPU_BAR1_MODE_CAP_TRAPPED {
        0
    } else if cap == VGPU_BAR1_MODE_CAP_LEGACY && c.bar1_phys_len >= BAR1_LEGACY_SLOT_BYTES * 4 {
        BAR1_LEGACY_SLOT_BYTES * 4
    } else {
        c.bar1_phys_len
    };
    let recomputed = compute_bar1_layout(eff_bar, c.pool_bytes);
    let gsp_res = if recomputed.max_slots == 0 {
        0
    } else if recomputed.rebar_mode {
        BAR1_PD0_SPAN_BYTES
    } else {
        BAR1_LEGACY_SLOT_BYTES
    };
    if recomputed.rebar_mode != (c.rebar_mode != 0)
        || recomputed.pd1_count != c.pd1_count
        || recomputed.max_slots != c.max_slots
        || recomputed.pd0_slots != c.pd0_slots_per_vm
        || recomputed.mmap_size != c.mmap_size_per_vm
        || gsp_res != c.gsp_reserved_bytes
    {
        return None;
    }
    Some(recomputed)
}

/// Computes Verus-verified BAR1 layout for `(bar1_phys_len, pool_bytes, mode_cap)`.
///
/// # Safety
/// `out` must be non-null, aligned, and writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_bar1_layout_v1(
    bar1_phys_len: u64,
    pool_bytes: u64,
    mode_cap: u32,
    out: *mut VgpuBar1LayoutC,
) -> i32 {
    if out.is_null() || !out.is_aligned() || mode_cap > VGPU_BAR1_MODE_CAP_FULL {
        return VGPU_ERR_INVAL;
    }
    let eff_bar = match mode_cap {
        VGPU_BAR1_MODE_CAP_TRAPPED => 0,
        VGPU_BAR1_MODE_CAP_LEGACY => {
            if bar1_phys_len >= BAR1_LEGACY_SLOT_BYTES * 4 {
                BAR1_LEGACY_SLOT_BYTES * 4
            } else {
                bar1_phys_len
            }
        }
        _ => bar1_phys_len,
    };
    let l = compute_bar1_layout(eff_bar, pool_bytes);
    let gsp_reserved_bytes = if l.max_slots == 0 {
        0
    } else if l.rebar_mode {
        BAR1_PD0_SPAN_BYTES
    } else {
        BAR1_LEGACY_SLOT_BYTES
    };
    let c = VgpuBar1LayoutC {
        bar1_phys_len: l.bar1_phys_len,
        pool_bytes: l.pool_bytes,
        rebar_mode: u32::from(l.rebar_mode),
        pd1_count: l.pd1_count,
        max_slots: l.max_slots,
        pd0_slots_per_vm: l.pd0_slots,
        mmap_size_per_vm: l.mmap_size,
        gsp_reserved_bytes,
        pd0_pool_off: if l.rebar_mode {
            BAR1_REBAR_PD0_POOL_OFF
        } else {
            0
        },
        // Legacy 256 MiB mode reserves a 2 MiB-aligned 2 MiB PT pool. Start the
        // boot-time self-test scratch at offset 0 (2 MiB aligned for the 2 MiB leaf
        // check, with PT scratch at +1 MiB strictly inside the 2 MiB pool) instead of
        // +1 MiB (which failed 2 MiB alignment and placed +1 MiB PT scratch OOB).
        scratch_off: if l.rebar_mode {
            BAR1_REBAR_SCRATCH_OFF
        } else {
            0
        },
    };
    #[allow(unsafe_code)]
    // SAFETY: `out` validated non-null and aligned.
    unsafe {
        ptr::write(out, c);
    }
    VGPU_OK
}

/// Resolves exact checked physical addresses for BAR1 EPT `slot`.
///
/// `pd0_base_pa` is either `d->bar1_vram_pt_pool + layout.pd0_pool_off` (ReBAR)
/// or GSP-RM's live `PD0` base (legacy). All base+offset additions are overflow-checked.
///
/// # Safety
/// `layout` and `out` must be non-null and aligned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_bar1_slot_v1(
    layout: *const VgpuBar1LayoutC,
    slot: u32,
    pd0_base_pa: u64,
    pool_base_pa: u64,
    out: *mut VgpuBar1SlotC,
) -> i32 {
    if layout.is_null() || !layout.is_aligned() || out.is_null() || !out.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: `layout` validated non-null and aligned.
    let lc = unsafe { &*layout };
    let Some(l) = layout_from_c(lc) else {
        return VGPU_ERR_INVAL;
    };
    let Some(hw_bar1_off) = bar1_slot_hw_offset(l, slot) else {
        return VGPU_ERR_INVAL;
    };
    let Some(pd0_bytes) = u64::from(l.pd0_slots).checked_mul(16) else {
        return VGPU_ERR_INVAL;
    };

    let (pd1_index, pd0_pa, pt_small_pa, pt_big_pa, pt_big_stride) = if l.rebar_mode {
        let Some((pd1_idx, pd0_off)) = rebar_slot_pd0_location(l, slot) else {
            return VGPU_ERR_INVAL;
        };
        let Some((pt_sml_off, pt_big_off)) = rebar_slot_pt_pool_offsets(l, slot) else {
            return VGPU_ERR_INVAL;
        };
        // `rebar_slot_pd0_location` returns pool-relative offset from `BAR1_REBAR_PD0_POOL_OFF`.
        let Some(rel_pd0) = pd0_off.checked_sub(BAR1_REBAR_PD0_POOL_OFF) else {
            return VGPU_ERR_INVAL;
        };
        let Some(pd0_pa) = pd0_base_pa.checked_add(rel_pd0) else {
            return VGPU_ERR_INVAL;
        };
        let Some(pt_sml_pa) = pool_base_pa.checked_add(pt_sml_off) else {
            return VGPU_ERR_INVAL;
        };
        let Some(pt_big_pa) = pool_base_pa.checked_add(pt_big_off) else {
            return VGPU_ERR_INVAL;
        };
        if pd0_pa.checked_add(pd0_bytes).is_none()
            || pt_sml_pa.checked_add(BAR1_REBAR_PT_SMALL_BYTES).is_none()
            || pt_big_pa.checked_add(BAR1_REBAR_PT_BIG_BYTES).is_none()
        {
            return VGPU_ERR_INVAL;
        }
        (pd1_idx, pd0_pa, pt_sml_pa, pt_big_pa, 256u64)
    } else {
        let Some(slot_pd0_idx) = slot
            .checked_mul(BAR1_LEGACY_PD0_SLOTS)
            .and_then(|v| v.checked_add(BAR1_LEGACY_BASE_SLOT))
        else {
            return VGPU_ERR_INVAL;
        };
        let Some(pd0_off) = u64::from(slot_pd0_idx).checked_mul(16) else {
            return VGPU_ERR_INVAL;
        };
        let Some(slot_pool_off) = u64::from(slot).checked_mul(256u64 << 10) else {
            return VGPU_ERR_INVAL;
        };
        let Some(pt_big_off) = u64::from(BAR1_LEGACY_PD0_SLOTS)
            .checked_mul(4096)
            .and_then(|v| slot_pool_off.checked_add(v))
        else {
            return VGPU_ERR_INVAL;
        };
        let Some(pd0_pa) = pd0_base_pa.checked_add(pd0_off) else {
            return VGPU_ERR_INVAL;
        };
        let Some(pt_sml_pa) = pool_base_pa.checked_add(slot_pool_off) else {
            return VGPU_ERR_INVAL;
        };
        let Some(pt_big_pa) = pool_base_pa.checked_add(pt_big_off) else {
            return VGPU_ERR_INVAL;
        };
        if pd0_pa.checked_add(pd0_bytes).is_none()
            || pt_sml_pa.checked_add(128u64 << 10).is_none()
            || pt_big_pa.checked_add(128u64 << 10).is_none()
        {
            return VGPU_ERR_INVAL;
        }
        (0u32, pd0_pa, pt_sml_pa, pt_big_pa, 4096u64)
    };

    let res = VgpuBar1SlotC {
        hw_bar1_off,
        mmap_size: l.mmap_size,
        pd0_pa,
        pd0_bytes,
        pt_small_pa,
        pt_big_pa,
        pt_big_stride,
        pd1_index,
        pd0_slots: l.pd0_slots,
    };
    #[allow(unsafe_code)]
    // SAFETY: `out` validated non-null and aligned.
    unsafe {
        ptr::write(out, res);
    }
    VGPU_OK
}

// ---------------------------------------------------------------------------
// 6. Phase 2 Policy, Handle Prefix & Runlist FFI
// ---------------------------------------------------------------------------

/// Check whether a guest-supplied handle is a forged foreign root prefix or
/// unowned `host_client`. Returns `1` if foreign (reject), `0` if acceptable.
#[unsafe(no_mangle)]
pub extern "C" fn vgpu_policy_foreign_root_v1(
    gh: u32,
    is_internal: u32,
    host_client: u32,
    owned_in_map: u32,
) -> u32 {
    u32::from(is_foreign_root_handle(
        gh,
        is_internal != 0,
        host_client,
        owned_in_map != 0,
    ))
}

/// Profile-gated Verus-proved hardware runlist allowlist (`GA102` / `GB202`;
/// fail-closed `0` for unknown profiles and unconditionally denies GB202 SEC2 runlist 4).
#[unsafe(no_mangle)]
pub extern "C" fn vgpu_profile_engine_runlist_v1(
    profile_id: u32,
    req_runlist: u32,
    has_work_token: u32,
    is_ce: u32,
    has_gr: u32,
    is_nvdec: u32,
    is_nvenc: u32,
) -> u32 {
    u32::from(profile_engine_runlist_allowed(
        profile_from_id(profile_id),
        req_runlist,
        has_work_token != 0,
        is_ce != 0,
        has_gr != 0,
        is_nvdec != 0,
        is_nvenc != 0,
    ))
}

// ---------------------------------------------------------------------------
// 7. Opt-in Host Video Output (Option D) Verus-backed FFI
// ---------------------------------------------------------------------------

pub const VGPU_HV_BAR0_SHADOW_RAM: u32 = 0;
pub const VGPU_HV_BAR0_DIRECT_DISPLAY: u32 = 1;
pub const VGPU_HV_BAR0_TRAPPED_KMMIO: u32 = 2;
pub const VGPU_HV_BAR0_OUT_OF_BOUNDS: u32 = 3;

/// Classify a 4 KiB page in the Option-D hybrid BAR0 map.
#[unsafe(no_mangle)]
pub extern "C" fn vgpu_host_video_classify_bar0_page_v1(
    offset: u32,
    bar0_size: u32,
    is_v3: u32,
) -> u32 {
    match classify_hybrid_bar0_page(offset, bar0_size, is_v3 != 0) {
        HybridBar0PageKind::ShadowRam => VGPU_HV_BAR0_SHADOW_RAM,
        HybridBar0PageKind::DirectPhysDisplay => VGPU_HV_BAR0_DIRECT_DISPLAY,
        HybridBar0PageKind::TrappedKmmio => VGPU_HV_BAR0_TRAPPED_KMMIO,
        HybridBar0PageKind::OutOfBounds => VGPU_HV_BAR0_OUT_OF_BOUNDS,
    }
}

/// Returns `1` iff `offset` lies inside the 2 MiB `[0x600000, 0x800000)` guard
/// window that must retain 4 KiB PTEs in `vmap_pfn` (Linux 7.5+ huge-PMD guard).
#[unsafe(no_mangle)]
pub extern "C" fn vgpu_host_video_needs_4k_guard_v1(offset: u32) -> u32 {
    u32::from(hybrid_bar0_needs_4k_guard(offset))
}

/// Validate a requested host display VRAM slice byte size against `usable_bytes`.
/// Returns the validated byte size (non-zero, 2 MiB-aligned) or `0` on rejection.
#[unsafe(no_mangle)]
pub extern "C" fn vgpu_host_video_validate_vram_v1(req_bytes: u64, usable_bytes: u64) -> u64 {
    validate_host_vram_size(req_bytes, usable_bytes).unwrap_or(0)
}

/// Validate and relocate a host display surface / ISO DMA offset `rel_off`
/// of byte length `len` inside the host display `VramSlice`.
///
/// # Safety
/// `out_phys` must be null or point to a valid aligned `u64`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_host_video_relocate_fb_v1(
    slice_base: u64,
    slice_size: u64,
    rel_off: u64,
    len: u64,
    out_phys: *mut u64,
) -> i32 {
    if out_phys.is_null() || !out_phys.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    let slice = VramSlice {
        base: slice_base,
        size: slice_size,
    };
    let Some(phys) = relocate_host_display_fb_offset(slice, rel_off, len) else {
        return VGPU_ERR_INVAL;
    };
    #[allow(unsafe_code)]
    // SAFETY: `out_phys` validated non-null and aligned.
    unsafe {
        ptr::write(out_phys, phys);
    }
    VGPU_OK
}

/// Host-only display RM class (`is_ctrl == 0`) / control (`is_ctrl != 0`) allowlist.
/// Returns `1` if permitted on the host-video client, `0` otherwise.
#[unsafe(no_mangle)]
pub extern "C" fn vgpu_host_video_allow_disp_rpc_v1(is_ctrl: u32, id: u32) -> u32 {
    if is_ctrl == 0 {
        u32::from(is_host_display_alloc_class(id))
    } else {
        u32::from(is_host_display_ctrl(id))
    }
}

// ---------------------------------------------------------------------------
// 7. Verus-verified SetPdTable & RpcAdmissionState FFI (Phase 2 control-plane)
// ---------------------------------------------------------------------------

pub const VGPU_SET_PD_COMMITTED: u32 = 0;
pub const VGPU_SET_PD_REJECTED_CLOSED: u32 = 1;
pub const VGPU_SET_PD_REJECTED_ROOT_UNMAPPED: u32 = 2;

/// Opaque caller-allocated storage for Verus [`SetPdTable`].
#[repr(C)]
pub struct VgpuSetPdTable {
    magic: u32,
    tbl: SetPdTable,
}

/// C-ABI snapshot of a single active `set_pd3` entry.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VgpuSetPdSlotC {
    pub hc: u32,
    pub hd: u32,
    pub hvas: u32,
    pub is_sys: u32,
    pub gpa: u64,
    pub mirror_dma: u64,
}

/// Opaque caller-allocated storage for Verus [`RpcAdmissionState`].
#[repr(C)]
pub struct VgpuRpcAdmission {
    magic: u32,
    state: RpcAdmissionState,
}

/// C-ABI snapshot of an active ambiguous/untracked ALLOC record.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VgpuRpcUntrackedC {
    pub tx_id: u64,
    pub guest_hc: u32,
    pub host_hc: u32,
    pub hp: u32,
    pub ho: u32,
}

/// C-ABI snapshot of [`RpcAdmissionState`] inflight/drain/quarantine flags.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VgpuRpcAdmStatusC {
    pub tx_seq: u64,
    pub active_alloc_tx_id: u64,
    pub active_ctrl_tx_id: u64,
    pub all_drained: u32,
    pub alloc_inflight: u32,
    pub ctrl_inflight: u32,
    pub free_inflight: u32,
    pub pd_inflight: u32,
    pub untracked_active: u32,
    pub quarantined: u32,
    pub unmap_inval_active: u32,
}

const _: () = assert!(
    size_of::<VgpuSetPdSlotC>() == 32 && core::mem::align_of::<VgpuSetPdSlotC>() == 8
);
const _: () = assert!(
    size_of::<VgpuRpcUntrackedC>() == 24 && core::mem::align_of::<VgpuRpcUntrackedC>() == 8
);
const _: () = assert!(
    size_of::<VgpuRpcAdmStatusC>() == 56 && core::mem::align_of::<VgpuRpcAdmStatusC>() == 8
);
const _: () = assert!(core::mem::align_of::<VgpuSetPdTable>() <= 8);
const _: () = assert!(core::mem::align_of::<VgpuRpcAdmission>() <= 8);

unsafe fn set_pd_mut<'a>(p: *mut VgpuSetPdTable) -> Result<&'a mut VgpuSetPdTable, i32> {
    if p.is_null() || !p.is_aligned() {
        return Err(VGPU_ERR_INVAL);
    }
    // SAFETY: Caller guarantees initialized `VgpuSetPdTable`; checked non-null and aligned.
    let s = unsafe { &mut *p };
    if s.magic != VGPU_SETPD_MAGIC {
        return Err(VGPU_ERR_INVAL);
    }
    Ok(s)
}

unsafe fn set_pd_ref<'a>(p: *const VgpuSetPdTable) -> Result<&'a VgpuSetPdTable, i32> {
    if p.is_null() || !p.is_aligned() {
        return Err(VGPU_ERR_INVAL);
    }
    // SAFETY: Caller guarantees initialized `VgpuSetPdTable`; checked non-null and aligned.
    let s = unsafe { &*p };
    if s.magic != VGPU_SETPD_MAGIC {
        return Err(VGPU_ERR_INVAL);
    }
    Ok(s)
}

unsafe fn rpc_adm_mut<'a>(p: *mut VgpuRpcAdmission) -> Result<&'a mut VgpuRpcAdmission, i32> {
    if p.is_null() || !p.is_aligned() {
        return Err(VGPU_ERR_INVAL);
    }
    // SAFETY: Caller guarantees initialized `VgpuRpcAdmission`; checked non-null and aligned.
    let s = unsafe { &mut *p };
    if s.magic != VGPU_RPCADM_MAGIC {
        return Err(VGPU_ERR_INVAL);
    }
    Ok(s)
}

unsafe fn rpc_adm_ref<'a>(p: *const VgpuRpcAdmission) -> Result<&'a VgpuRpcAdmission, i32> {
    if p.is_null() || !p.is_aligned() {
        return Err(VGPU_ERR_INVAL);
    }
    // SAFETY: Caller guarantees initialized `VgpuRpcAdmission`; checked non-null and aligned.
    let s = unsafe { &*p };
    if s.magic != VGPU_RPCADM_MAGIC {
        return Err(VGPU_ERR_INVAL);
    }
    Ok(s)
}

#[unsafe(no_mangle)]
pub extern "C" fn vgpu_set_pd_storage_size() -> usize {
    size_of::<VgpuSetPdTable>()
}

#[unsafe(no_mangle)]
pub extern "C" fn vgpu_set_pd_capacity() -> u32 {
    u32::try_from(MAX_SET_PD3).unwrap_or(0)
}

/// Initializes a caller-allocated [`VgpuSetPdTable`].
///
/// # Safety
/// `storage` must point to at least [`vgpu_set_pd_storage_size`] aligned writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_set_pd_init(storage: *mut VgpuSetPdTable) -> i32 {
    if storage.is_null() || !storage.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    // SAFETY: `storage` validated non-null and aligned.
    unsafe {
        ptr::write(
            storage,
            VgpuSetPdTable {
                magic: VGPU_SETPD_MAGIC,
                tbl: SetPdTable::new(),
            },
        );
    }
    VGPU_OK
}

/// Begins `SET_PAGE_DIR` staging and returns the chosen slot in `out_slot`.
///
/// # Safety
/// `tbl` must be an initialized `VgpuSetPdTable` and `out_slot` must be non-null and aligned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_set_pd_begin_prep(
    tbl: *mut VgpuSetPdTable,
    admission_open: u32,
    hc: u32,
    hvas: u32,
    gpa: u64,
    is_sys: u32,
    out_slot: *mut i32,
) -> i32 {
    if out_slot.is_null() || !out_slot.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    // SAFETY: `set_pd_mut` validates nullity, alignment, and magic.
    let Ok(s) = (unsafe { set_pd_mut(tbl) }) else {
        return VGPU_ERR_INVAL;
    };
    let Some(idx) = s
        .tbl
        .begin_prep(admission_open != 0, hc, hvas, gpa, is_sys != 0)
    else {
        return if s.tbl.quarantined || admission_open == 0 {
            VGPU_ERR_DENIED
        } else {
            VGPU_ERR_BUF_TOO_SMALL
        };
    };
    let Ok(slot_i32) = i32::try_from(idx) else {
        s.tbl.abort_prep();
        return VGPU_ERR_INVAL;
    };
    // SAFETY: `out_slot` validated non-null and aligned.
    unsafe {
        ptr::write(out_slot, slot_i32);
    }
    VGPU_OK
}

/// Aborts any staged `SET_PAGE_DIR` preparation without modifying active slots.
///
/// # Safety
/// `tbl` must be an initialized `VgpuSetPdTable`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_set_pd_abort_prep(tbl: *mut VgpuSetPdTable) -> i32 {
    // SAFETY: `set_pd_mut` validates nullity, alignment, and magic.
    let Ok(s) = (unsafe { set_pd_mut(tbl) }) else {
        return VGPU_ERR_INVAL;
    };
    s.tbl.abort_prep();
    VGPU_OK
}

/// Notes a `VFIO_DMA_UNMAP` over `[rel_lo, rel_hi)`, deactivating overlapping active SYS slots
/// and marking any overlapping prepared SYS root as unmapped.
///
/// # Safety
/// `tbl` must be an initialized `VgpuSetPdTable`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_set_pd_note_dma_unmap(
    tbl: *mut VgpuSetPdTable,
    rel_lo: u64,
    rel_hi: u64,
) -> u32 {
    // SAFETY: `set_pd_mut` validates nullity, alignment, and magic.
    let Ok(s) = (unsafe { set_pd_mut(tbl) }) else {
        return 0;
    };
    s.tbl.note_dma_unmap(rel_lo, rel_hi)
}

/// Commits a prepared `SET_PAGE_DIR` slot after firmware acceptance.
///
/// # Safety
/// `tbl` must be an initialized `VgpuSetPdTable`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_set_pd_commit(
    tbl: *mut VgpuSetPdTable,
    admission_open: u32,
    slot_idx: i32,
    hc: u32,
    hd: u32,
    hvas: u32,
    gpa: u64,
    is_sys: u32,
    mirror_dma: u64,
) -> u32 {
    // SAFETY: `set_pd_mut` validates nullity, alignment, and magic.
    let Ok(s) = (unsafe { set_pd_mut(tbl) }) else {
        return VGPU_SET_PD_REJECTED_CLOSED;
    };
    let Ok(idx) = u32::try_from(slot_idx) else {
        s.tbl.abort_prep();
        return VGPU_SET_PD_REJECTED_CLOSED;
    };
    match s.tbl.commit(
        admission_open != 0,
        idx,
        hc,
        hd,
        hvas,
        gpa,
        is_sys != 0,
        mirror_dma,
    ) {
        SetPdCommitOutcome::Committed => VGPU_SET_PD_COMMITTED,
        SetPdCommitOutcome::RejectedClosed => VGPU_SET_PD_REJECTED_CLOSED,
        SetPdCommitOutcome::RejectedRootUnmapped => VGPU_SET_PD_REJECTED_ROOT_UNMAPPED,
    }
}

/// Deactivates slots matching `(hc, hvas)`.
///
/// # Safety
/// `tbl` must be an initialized `VgpuSetPdTable`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_set_pd_unset(tbl: *mut VgpuSetPdTable, hc: u32, hvas: u32) -> i32 {
    // SAFETY: `set_pd_mut` validates nullity, alignment, and magic.
    let Ok(s) = (unsafe { set_pd_mut(tbl) }) else {
        return VGPU_ERR_INVAL;
    };
    s.tbl.unset(hc, hvas);
    VGPU_OK
}

/// Deactivates all slots owned by root client `hc`.
///
/// # Safety
/// `tbl` must be an initialized `VgpuSetPdTable`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_set_pd_purge_root(tbl: *mut VgpuSetPdTable, hc: u32) -> i32 {
    // SAFETY: `set_pd_mut` validates nullity, alignment, and magic.
    let Ok(s) = (unsafe { set_pd_mut(tbl) }) else {
        return VGPU_ERR_INVAL;
    };
    s.tbl.purge_root(hc);
    VGPU_OK
}

/// Deactivates slots owned by `hc` matching `hvas == ho || hd == ho`.
///
/// # Safety
/// `tbl` must be an initialized `VgpuSetPdTable`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_set_pd_purge_object(
    tbl: *mut VgpuSetPdTable,
    hc: u32,
    ho: u32,
) -> i32 {
    // SAFETY: `set_pd_mut` validates nullity, alignment, and magic.
    let Ok(s) = (unsafe { set_pd_mut(tbl) }) else {
        return VGPU_ERR_INVAL;
    };
    s.tbl.purge_object(hc, ho);
    VGPU_OK
}

/// Quarantines the `SetPdTable` and clears all active slots and staging.
///
/// # Safety
/// `tbl` must be an initialized `VgpuSetPdTable`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_set_pd_quarantine(tbl: *mut VgpuSetPdTable) -> i32 {
    // SAFETY: `set_pd_mut` validates nullity, alignment, and magic.
    let Ok(s) = (unsafe { set_pd_mut(tbl) }) else {
        return VGPU_ERR_INVAL;
    };
    s.tbl.quarantine_and_clear();
    VGPU_OK
}

/// Resets the `SetPdTable` for a clean VM session restart.
///
/// # Safety
/// `tbl` must be an initialized `VgpuSetPdTable`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_set_pd_reset(tbl: *mut VgpuSetPdTable) -> i32 {
    // SAFETY: `set_pd_mut` validates nullity, alignment, and magic.
    let Ok(s) = (unsafe { set_pd_mut(tbl) }) else {
        return VGPU_ERR_INVAL;
    };
    s.tbl.reset_for_reacquire();
    VGPU_OK
}

/// Copies an active slot snapshot into `out_slot`, returning `1` if active, `0` if inactive.
///
/// # Safety
/// `tbl` must be an initialized `VgpuSetPdTable` and `out_slot` must be non-null and aligned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_set_pd_get(
    tbl: *const VgpuSetPdTable,
    idx: u32,
    out_slot: *mut VgpuSetPdSlotC,
) -> i32 {
    if out_slot.is_null() || !out_slot.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    // SAFETY: `set_pd_ref` validates nullity, alignment, and magic.
    let Ok(s) = (unsafe { set_pd_ref(tbl) }) else {
        return VGPU_ERR_INVAL;
    };
    let Ok(i) = usize::try_from(idx) else {
        return 0;
    };
    let Some(SetPdSlot {
        hc,
        hd,
        hvas,
        is_sys,
        gpa,
        mirror_dma,
        ..
    }) = s.tbl.get_slot(i)
    else {
        return 0;
    };
    // SAFETY: `out_slot` validated non-null and aligned.
    unsafe {
        ptr::write(
            out_slot,
            VgpuSetPdSlotC {
                hc,
                hd,
                hvas,
                is_sys: u32::from(is_sys),
                gpa,
                mirror_dma,
            },
        );
    }
    1
}

/// Finds the first active slot matching `(gpa, is_sys)`, returning its index or `-1`.
///
/// # Safety
/// `tbl` must be an initialized `VgpuSetPdTable`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_set_pd_find_by_root(
    tbl: *const VgpuSetPdTable,
    gpa: u64,
    is_sys: u32,
) -> i32 {
    // SAFETY: `set_pd_ref` validates nullity, alignment, and magic.
    let Ok(s) = (unsafe { set_pd_ref(tbl) }) else {
        return -1;
    };
    match s.tbl.find_by_root(gpa, is_sys != 0) {
        Some(idx) => i32::try_from(idx).unwrap_or(-1),
        None => -1,
    }
}

/// Updates the host `mirror_dma` recorded on active slot `idx`.
///
/// # Safety
/// `tbl` must be an initialized `VgpuSetPdTable`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_set_pd_update_mirror_dma(
    tbl: *mut VgpuSetPdTable,
    idx: u32,
    mirror_dma: u64,
) -> i32 {
    // SAFETY: `set_pd_mut` validates nullity, alignment, and magic.
    let Ok(s) = (unsafe { set_pd_mut(tbl) }) else {
        return VGPU_ERR_INVAL;
    };
    let Ok(i) = usize::try_from(idx) else {
        return VGPU_ERR_INVAL;
    };
    if s.tbl.update_mirror_dma(i, mirror_dma) {
        VGPU_OK
    } else {
        VGPU_ERR_INVAL
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn vgpu_rpc_adm_storage_size() -> usize {
    size_of::<VgpuRpcAdmission>()
}

/// Initializes a caller-allocated [`VgpuRpcAdmission`].
///
/// # Safety
/// `storage` must point to at least [`vgpu_rpc_adm_storage_size`] aligned writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_rpc_adm_init(storage: *mut VgpuRpcAdmission) -> i32 {
    if storage.is_null() || !storage.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    // SAFETY: `storage` validated non-null and aligned.
    unsafe {
        ptr::write(
            storage,
            VgpuRpcAdmission {
                magic: VGPU_RPCADM_MAGIC,
                state: RpcAdmissionState::new(),
            },
        );
    }
    VGPU_OK
}

/// Admits an ALLOC/DUP transaction, writing its monotonic `tx_id` to `out_tx_id`.
///
/// # Safety
/// `adm` must be an initialized `VgpuRpcAdmission` and `out_tx_id` must be non-null and aligned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_rpc_adm_begin_alloc(
    adm: *mut VgpuRpcAdmission,
    admission_open: u32,
    out_tx_id: *mut u64,
) -> i32 {
    if out_tx_id.is_null() || !out_tx_id.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    // SAFETY: `rpc_adm_mut` validates nullity, alignment, and magic.
    let Ok(s) = (unsafe { rpc_adm_mut(adm) }) else {
        return VGPU_ERR_INVAL;
    };
    let Some(tx_id) = s.state.begin_alloc(admission_open != 0) else {
        return VGPU_ERR_DENIED;
    };
    // SAFETY: `out_tx_id` validated non-null and aligned.
    unsafe {
        ptr::write(out_tx_id, tx_id);
    }
    VGPU_OK
}

/// Ends an in-flight ALLOC transaction matching `tx_id`.
///
/// # Safety
/// `adm` must be an initialized `VgpuRpcAdmission`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_rpc_adm_end_alloc(adm: *mut VgpuRpcAdmission, tx_id: u64) -> i32 {
    // SAFETY: `rpc_adm_mut` validates nullity, alignment, and magic.
    let Ok(s) = (unsafe { rpc_adm_mut(adm) }) else {
        return VGPU_ERR_INVAL;
    };
    if s.state.end_alloc(tx_id) {
        VGPU_OK
    } else {
        VGPU_ERR_INVAL
    }
}

/// Records an immutable ambiguous ALLOC transaction identity until reconciled.
///
/// # Safety
/// `adm` must be an initialized `VgpuRpcAdmission`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_rpc_adm_note_ambiguous(
    adm: *mut VgpuRpcAdmission,
    tx_id: u64,
    guest_hc: u32,
    host_hc: u32,
    hp: u32,
    ho: u32,
) -> i32 {
    // SAFETY: `rpc_adm_mut` validates nullity, alignment, and magic.
    let Ok(s) = (unsafe { rpc_adm_mut(adm) }) else {
        return VGPU_ERR_INVAL;
    };
    if s.state.note_alloc_ambiguous(tx_id, guest_hc, host_hc, hp, ho) {
        VGPU_OK
    } else {
        VGPU_ERR_DENIED
    }
}

/// Reconciles an active ambiguous ALLOC record on confirmed FREE or tx_id match.
///
/// # Safety
/// `adm` must be an initialized `VgpuRpcAdmission`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_rpc_adm_reconcile_untracked(
    adm: *mut VgpuRpcAdmission,
    client_h: u32,
    obj_h: u32,
    is_root: u32,
    by_tx: u32,
    tx_id: u64,
) -> u32 {
    // SAFETY: `rpc_adm_mut` validates nullity, alignment, and magic.
    let Ok(s) = (unsafe { rpc_adm_mut(adm) }) else {
        return 0;
    };
    u32::from(
        s.state
            .reconcile_untracked(client_h, obj_h, is_root != 0, by_tx != 0, tx_id),
    )
}

/// Clears any unresolved ambiguous ALLOC record after confirmed full root teardown.
///
/// # Safety
/// `adm` must be an initialized `VgpuRpcAdmission`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_rpc_adm_clear_untracked(adm: *mut VgpuRpcAdmission) -> i32 {
    // SAFETY: `rpc_adm_mut` validates nullity, alignment, and magic.
    let Ok(s) = (unsafe { rpc_adm_mut(adm) }) else {
        return VGPU_ERR_INVAL;
    };
    s.state.clear_untracked_on_root_teardown();
    VGPU_OK
}

/// Reads the active ambiguous ALLOC record into `out_info`, returning `1` if active.
///
/// # Safety
/// `adm` must be an initialized `VgpuRpcAdmission` and `out_info` must be non-null and aligned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_rpc_adm_get_untracked(
    adm: *const VgpuRpcAdmission,
    out_info: *mut VgpuRpcUntrackedC,
) -> u32 {
    if out_info.is_null() || !out_info.is_aligned() {
        return 0;
    }
    // SAFETY: `rpc_adm_ref` validates nullity, alignment, and magic.
    let Ok(s) = (unsafe { rpc_adm_ref(adm) }) else {
        return 0;
    };
    if !s.state.untracked_active {
        return 0;
    }
    // SAFETY: `out_info` validated non-null and aligned.
    unsafe {
        ptr::write(
            out_info,
            VgpuRpcUntrackedC {
                tx_id: s.state.untracked_tx_id,
                guest_hc: s.state.untracked_guest_hc,
                host_hc: s.state.untracked_host_hc,
                hp: s.state.untracked_hp,
                ho: s.state.untracked_ho,
            },
        );
    }
    1
}

/// Admits a `GSP_RM_CONTROL` bounce transaction, writing its monotonic `tx_id` to `out_tx_id`.
///
/// # Safety
/// `adm` must be an initialized `VgpuRpcAdmission` and `out_tx_id` must be non-null and aligned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_rpc_adm_begin_ctrl(
    adm: *mut VgpuRpcAdmission,
    admission_open: u32,
    out_tx_id: *mut u64,
) -> i32 {
    if out_tx_id.is_null() || !out_tx_id.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    // SAFETY: `rpc_adm_mut` validates nullity, alignment, and magic.
    let Ok(s) = (unsafe { rpc_adm_mut(adm) }) else {
        return VGPU_ERR_INVAL;
    };
    let Some(tx_id) = s.state.begin_ctrl(admission_open != 0) else {
        return VGPU_ERR_DENIED;
    };
    // SAFETY: `out_tx_id` validated non-null and aligned.
    unsafe {
        ptr::write(out_tx_id, tx_id);
    }
    VGPU_OK
}

/// Ends an in-flight `GSP_RM_CONTROL` bounce transaction matching `tx_id`.
///
/// # Safety
/// `adm` must be an initialized `VgpuRpcAdmission`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_rpc_adm_end_ctrl(adm: *mut VgpuRpcAdmission, tx_id: u64) -> i32 {
    // SAFETY: `rpc_adm_mut` validates nullity, alignment, and magic.
    let Ok(s) = (unsafe { rpc_adm_mut(adm) }) else {
        return VGPU_ERR_INVAL;
    };
    if s.state.end_ctrl(tx_id) {
        VGPU_OK
    } else {
        VGPU_ERR_INVAL
    }
}

/// Admits an `RPC_FN_FREE` transaction when admission is open and no unmap window is active.
///
/// # Safety
/// `adm` must be an initialized `VgpuRpcAdmission`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_rpc_adm_begin_free(
    adm: *mut VgpuRpcAdmission,
    admission_open: u32,
) -> i32 {
    // SAFETY: `rpc_adm_mut` validates nullity, alignment, and magic.
    let Ok(s) = (unsafe { rpc_adm_mut(adm) }) else {
        return VGPU_ERR_INVAL;
    };
    if s.state.begin_free(admission_open != 0) {
        VGPU_OK
    } else {
        VGPU_ERR_DENIED
    }
}

/// Ends an in-flight `RPC_FN_FREE` transaction.
///
/// # Safety
/// `adm` must be an initialized `VgpuRpcAdmission`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_rpc_adm_end_free(adm: *mut VgpuRpcAdmission) -> i32 {
    // SAFETY: `rpc_adm_mut` validates nullity, alignment, and magic.
    let Ok(s) = (unsafe { rpc_adm_mut(adm) }) else {
        return VGPU_ERR_INVAL;
    };
    s.state.end_free();
    VGPU_OK
}

/// Admits a standalone `SET/UNSET_PAGE_DIR` transaction.
///
/// # Safety
/// `adm` must be an initialized `VgpuRpcAdmission`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_rpc_adm_begin_pd(
    adm: *mut VgpuRpcAdmission,
    admission_open: u32,
) -> i32 {
    // SAFETY: `rpc_adm_mut` validates nullity, alignment, and magic.
    let Ok(s) = (unsafe { rpc_adm_mut(adm) }) else {
        return VGPU_ERR_INVAL;
    };
    if s.state.begin_pd(admission_open != 0) {
        VGPU_OK
    } else {
        VGPU_ERR_DENIED
    }
}

/// Ends an in-flight standalone `SET/UNSET_PAGE_DIR` transaction.
///
/// # Safety
/// `adm` must be an initialized `VgpuRpcAdmission`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_rpc_adm_end_pd(adm: *mut VgpuRpcAdmission) -> i32 {
    // SAFETY: `rpc_adm_mut` validates nullity, alignment, and magic.
    let Ok(s) = (unsafe { rpc_adm_mut(adm) }) else {
        return VGPU_ERR_INVAL;
    };
    s.state.end_pd();
    VGPU_OK
}

/// Sets whether a `VFIO_DMA_UNMAP` invalidation window is currently active.
///
/// # Safety
/// `adm` must be an initialized `VgpuRpcAdmission`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_rpc_adm_set_unmap_inval(
    adm: *mut VgpuRpcAdmission,
    active: u32,
) -> i32 {
    // SAFETY: `rpc_adm_mut` validates nullity, alignment, and magic.
    let Ok(s) = (unsafe { rpc_adm_mut(adm) }) else {
        return VGPU_ERR_INVAL;
    };
    s.state.set_unmap_inval(active != 0);
    VGPU_OK
}

/// Quarantines admission permanently for the current VM session without clearing inflight flags.
///
/// # Safety
/// `adm` must be an initialized `VgpuRpcAdmission`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_rpc_adm_quarantine(adm: *mut VgpuRpcAdmission) -> i32 {
    // SAFETY: `rpc_adm_mut` validates nullity, alignment, and magic.
    let Ok(s) = (unsafe { rpc_adm_mut(adm) }) else {
        return VGPU_ERR_INVAL;
    };
    s.state.quarantine();
    VGPU_OK
}

/// Resets admission state for a clean VM session restart iff all RPCs are drained.
///
/// # Safety
/// `adm` must be an initialized `VgpuRpcAdmission`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_rpc_adm_reset(adm: *mut VgpuRpcAdmission) -> i32 {
    // SAFETY: `rpc_adm_mut` validates nullity, alignment, and magic.
    let Ok(s) = (unsafe { rpc_adm_mut(adm) }) else {
        return VGPU_ERR_INVAL;
    };
    if s.state.reset_for_reacquire() {
        VGPU_OK
    } else {
        VGPU_ERR_DENIED
    }
}

/// Snapshots inflight/drain/quarantine flags into `out_status`.
///
/// # Safety
/// `adm` must be an initialized `VgpuRpcAdmission` and `out_status` must be non-null and aligned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_rpc_adm_status(
    adm: *const VgpuRpcAdmission,
    out_status: *mut VgpuRpcAdmStatusC,
) -> i32 {
    if out_status.is_null() || !out_status.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    // SAFETY: `rpc_adm_ref` validates nullity, alignment, and magic.
    let Ok(s) = (unsafe { rpc_adm_ref(adm) }) else {
        return VGPU_ERR_INVAL;
    };
    // SAFETY: `out_status` validated non-null and aligned.
    unsafe {
        ptr::write(
            out_status,
            VgpuRpcAdmStatusC {
                tx_seq: s.state.tx_seq,
                active_alloc_tx_id: s.state.active_alloc_tx_id,
                active_ctrl_tx_id: s.state.active_ctrl_tx_id,
                all_drained: u32::from(s.state.all_rpcs_drained()),
                alloc_inflight: u32::from(s.state.alloc_inflight),
                ctrl_inflight: u32::from(s.state.ctrl_inflight),
                free_inflight: u32::from(s.state.free_inflight),
                pd_inflight: u32::from(s.state.pd_inflight),
                untracked_active: u32::from(s.state.untracked_active),
                quarantined: u32::from(s.state.quarantined),
                unmap_inval_active: u32::from(s.state.unmap_inval_active),
            },
        );
    }
    VGPU_OK
}

// ---------------------------------------------------------------------------
// 8. Verus-verified PendingInstState & DmaUnmapEscDecision FFI (#116)
// ---------------------------------------------------------------------------

/// Caller-allocated C ABI storage for Verus [`PendingInstState`] (32 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VgpuPendingInstC {
    pub magic: u32,
    pub active: u8,
    pub is_protected: u8,
    pub pad: [u8; 2],
    pub inst_base: u64,
    pub tx_id: u64,
    pub root: u32,
    pub ho: u32,
}

const _: [(); 32] = [(); size_of::<VgpuPendingInstC>()];

/// C ABI decision struct for [`eval_dma_unmap_escalation`] (20 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VgpuDmaUnmapEscC {
    pub need_pf_halt: u32,
    pub pf_involved: u32,
    pub allow_dma_unmap: u32,
    pub free_unmap_dmas: u32,
    pub clear_vm_channels_on_pf_stop: u32,
}

const _: [(); 20] = [(); size_of::<VgpuDmaUnmapEscC>()];

#[inline]
fn pending_inst_from_c(c: &VgpuPendingInstC) -> Result<PendingInstState, i32> {
    if c.magic != VGPU_PINST_MAGIC || c.active > 1 || c.is_protected > 1 {
        return Err(VGPU_ERR_INVAL);
    }
    let active = c.active != 0;
    let protected = c.is_protected != 0;
    if !active {
        if c.inst_base != 0 || c.tx_id != 0 || c.root != 0 || c.ho != 0 || protected {
            return Err(VGPU_ERR_INVAL);
        }
    } else if c.inst_base == 0
        || (c.inst_base & 0xfffu64) != 0
        || c.inst_base > u64::MAX - 0x1000u64
    {
        return Err(VGPU_ERR_INVAL);
    }
    Ok(PendingInstState {
        active,
        protected,
        inst_base: c.inst_base,
        tx_id: c.tx_id,
        root: c.root,
        ho: c.ho,
    })
}

#[inline]
fn pending_inst_to_c(s: PendingInstState) -> VgpuPendingInstC {
    VgpuPendingInstC {
        magic: VGPU_PINST_MAGIC,
        active: u8::from(s.active),
        is_protected: u8::from(s.protected),
        pad: [0; 2],
        inst_base: s.inst_base,
        tx_id: s.tx_id,
        root: s.root,
        ho: s.ho,
    }
}

/// Initializes a caller-allocated [`VgpuPendingInstC`] to the empty state.
///
/// # Safety
/// `st` must be non-null, aligned, and writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_pending_inst_init(st: *mut VgpuPendingInstC) -> i32 {
    if st.is_null() || !st.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    // SAFETY: `st` validated non-null and aligned.
    unsafe {
        ptr::write(st, pending_inst_to_c(PendingInstState::new()));
    }
    VGPU_OK
}

/// Reserves `inst_base` before submitting channel `GSP_RM_ALLOC` (`A-2` / `P1-4`).
/// Returns `1` on reservation, `0` on rejection (busy, invalid/unaligned, or overflow).
///
/// # Safety
/// `st` must point to an initialized [`VgpuPendingInstC`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_pending_inst_reserve(
    st: *mut VgpuPendingInstC,
    inst_base: u64,
    tx_id: u64,
    root: u32,
    ho: u32,
) -> u32 {
    if st.is_null() || !st.is_aligned() {
        return 0;
    }
    // SAFETY: `st` validated non-null and aligned.
    let raw = unsafe { ptr::read(st) };
    let Ok(mut state) = pending_inst_from_c(&raw) else {
        return 0;
    };
    let ok = state.reserve(inst_base, tx_id, root, ho);
    if ok {
        // SAFETY: `st` validated non-null and aligned.
        unsafe {
            ptr::write(st, pending_inst_to_c(state));
        }
    }
    u32::from(ok)
}

/// Marks the active reservation for `inst_base` as PTE-protected (`1` on match, `0` otherwise).
///
/// # Safety
/// `st` must point to an initialized [`VgpuPendingInstC`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_pending_inst_mark_protected(
    st: *mut VgpuPendingInstC,
    inst_base: u64,
) -> u32 {
    if st.is_null() || !st.is_aligned() {
        return 0;
    }
    // SAFETY: `st` validated non-null and aligned.
    let raw = unsafe { ptr::read(st) };
    let Ok(mut state) = pending_inst_from_c(&raw) else {
        return 0;
    };
    let ok = state.mark_protected(inst_base);
    if ok {
        // SAFETY: `st` validated non-null and aligned.
        unsafe {
            ptr::write(st, pending_inst_to_c(state));
        }
    }
    u32::from(ok)
}

/// Rolls back `inst_base` ONLY if `definitely_rejected != 0` (`P1-3`).
/// Returns the cleared `inst_base` (or `0` if retained/unmatched).
///
/// # Safety
/// `st` must point to an initialized [`VgpuPendingInstC`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_pending_inst_rollback(
    st: *mut VgpuPendingInstC,
    inst_base: u64,
    definitely_rejected: u32,
) -> u64 {
    if st.is_null() || !st.is_aligned() {
        return 0;
    }
    // SAFETY: `st` validated non-null and aligned.
    let raw = unsafe { ptr::read(st) };
    let Ok(mut state) = pending_inst_from_c(&raw) else {
        return 0;
    };
    let cleared = state.rollback(inst_base, definitely_rejected != 0);
    if cleared != 0 {
        // SAFETY: `st` validated non-null and aligned.
        unsafe {
            ptr::write(st, pending_inst_to_c(state));
        }
    }
    cleared
}

/// Consumes a matching pending reservation on channel commit.
/// Returns `1` on match (and writes `was_protected` into `out_was_protected` if non-null), `0` otherwise.
///
/// # Safety
/// `st` must point to an initialized [`VgpuPendingInstC`]; `out_was_protected` may be null or aligned/writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_pending_inst_take_commit(
    st: *mut VgpuPendingInstC,
    inst_base: u64,
    out_was_protected: *mut u32,
) -> u32 {
    if !out_was_protected.is_null() {
        if !out_was_protected.is_aligned() {
            return 0;
        }
        // SAFETY: `out_was_protected` validated non-null and aligned.
        unsafe {
            ptr::write(out_was_protected, 0);
        }
    }
    if st.is_null() || !st.is_aligned() {
        return 0;
    }
    // SAFETY: `st` validated non-null and aligned.
    let raw = unsafe { ptr::read(st) };
    let Ok(mut state) = pending_inst_from_c(&raw) else {
        return 0;
    };
    let (matched, was_protected) = state.take_on_commit(inst_base);
    if matched {
        // SAFETY: `st` validated non-null and aligned.
        unsafe {
            ptr::write(st, pending_inst_to_c(state));
        }
        if !out_was_protected.is_null() {
            // SAFETY: `out_was_protected` validated non-null and aligned.
            unsafe {
                ptr::write(out_was_protected, u32::from(was_protected));
            }
        }
    }
    u32::from(matched)
}

/// Reconciles an unresolved pending reservation on FREE or DMA-unmap tx_id cleanup (`P1-4`).
/// Returns the cleared `inst_base` (or `0` if unmatched).
///
/// # Safety
/// `st` must point to an initialized [`VgpuPendingInstC`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_pending_inst_reconcile(
    st: *mut VgpuPendingInstC,
    by_tx_id: u32,
    tx_id: u64,
    cleared_untracked: u32,
    matched_tx: u64,
    is_root_free: u32,
    hr: u32,
    ho: u32,
) -> u64 {
    if st.is_null() || !st.is_aligned() {
        return 0;
    }
    // SAFETY: `st` validated non-null and aligned.
    let raw = unsafe { ptr::read(st) };
    let Ok(mut state) = pending_inst_from_c(&raw) else {
        return 0;
    };
    let cleared = state.reconcile(
        by_tx_id != 0,
        tx_id,
        cleared_untracked != 0,
        matched_tx,
        is_root_free != 0,
        hr,
        ho,
    );
    if cleared != 0 {
        // SAFETY: `st` validated non-null and aligned.
        unsafe {
            ptr::write(st, pending_inst_to_c(state));
        }
    }
    cleared
}

/// Returns the active pending `inst_base` (or `0` if inactive or invalid).
///
/// # Safety
/// `st` must point to an initialized [`VgpuPendingInstC`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_pending_inst_get_base(st: *const VgpuPendingInstC) -> u64 {
    if st.is_null() || !st.is_aligned() {
        return 0;
    }
    // SAFETY: `st` validated non-null and aligned.
    let raw = unsafe { ptr::read(st) };
    let Ok(state) = pending_inst_from_c(&raw) else {
        return 0;
    };
    if state.active { state.inst_base } else { 0 }
}

/// Returns `1` iff the active 4 KiB pending instance block overlaps `[pa, pa + len)`.
///
/// # Safety
/// `st` must point to an initialized [`VgpuPendingInstC`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_pending_inst_overlaps(
    st: *const VgpuPendingInstC,
    pa: u64,
    len: u64,
) -> u32 {
    if st.is_null() || !st.is_aligned() {
        return 0;
    }
    // SAFETY: `st` validated non-null and aligned.
    let raw = unsafe { ptr::read(st) };
    let Ok(state) = pending_inst_from_c(&raw) else {
        return 0;
    };
    u32::from(state.overlaps_range(pa, len))
}

/// Unconditionally clears a pending reservation during full teardown/reset.
/// Always reinitializes the storage to the clean empty state (fail-safe even if
/// prior bytes were uninitialized or corrupted).
///
/// # Safety
/// `st` must be non-null, aligned, and writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_pending_inst_reset(st: *mut VgpuPendingInstC) -> i32 {
    if st.is_null() || !st.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    let mut state = PendingInstState::new();
    state.reset();
    // SAFETY: `st` validated non-null and aligned.
    unsafe {
        ptr::write(st, pending_inst_to_c(state));
    }
    VGPU_OK
}

/// Evaluates the Verus-verified `VFIO_DMA_UNMAP` escalation & IOMMU unmap safety
/// decision (`C-1` / `#116`), writing the fail-closed outcome into `out_dec`.
///
/// # Safety
/// `out_dec` must be non-null, aligned, and writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_dma_unmap_eval_escalation(
    need_vm_escalate: u32,
    doorbell_drain_ok: u32,
    rpc_drain_ok: u32,
    roots_freed_ok: u32,
    hw_revoke_ok: u32,
    need_pf_halt_in: u32,
    pf_fatal_already: u32,
    pf_stop_confirmed: u32,
    out_dec: *mut VgpuDmaUnmapEscC,
) -> i32 {
    if out_dec.is_null() || !out_dec.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    let d: DmaUnmapEscDecision = eval_dma_unmap_escalation(
        need_vm_escalate != 0,
        doorbell_drain_ok != 0,
        rpc_drain_ok != 0,
        roots_freed_ok != 0,
        hw_revoke_ok != 0,
        need_pf_halt_in != 0,
        pf_fatal_already != 0,
        pf_stop_confirmed != 0,
    );
    // SAFETY: `out_dec` validated non-null and aligned.
    unsafe {
        ptr::write(
            out_dec,
            VgpuDmaUnmapEscC {
                need_pf_halt: u32::from(d.need_pf_halt),
                pf_involved: u32::from(d.pf_involved),
                allow_dma_unmap: u32::from(d.allow_dma_unmap),
                free_unmap_dmas: u32::from(d.free_unmap_dmas),
                clear_vm_channels_on_pf_stop: u32::from(d.clear_vm_channels_on_pf_stop),
            },
        );
    }
    VGPU_OK
}

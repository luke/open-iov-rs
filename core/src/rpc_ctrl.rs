//! Verus-verified control-plane state machines for guest RPC admission,
//! ambiguous/untracked ALLOC reconciliation, and `SET_PAGE_DIR` (`set_pd3`)
//! lifecycle tracking.
//!
//! Migrates the stateful C control-plane bookkeeping from `kmod/mdev_rpc.c` and
//! `kmod/mdev_vfio.c` into `#![no_std]` `#![forbid(unsafe_code)]` Rust with
//! machine-checked invariants:
//!
//! 1. **Quarantine & admission monotonicity (`RpcAdmissionState`, `SetPdTable`):**
//!    Once quarantined, no new `ALLOC`, `CONTROL`, `FREE`, or `SET_PAGE_DIR`
//!    transaction is admitted and no `set_pd3` slot can be repopulated until a
//!    confirmed session reset.
//! 2. **Immutable ambiguous-ALLOC tracking (`P1-4`):** While an ambiguous
//!    allocation (`untracked_active`) is unresolved, further `ALLOC` admission is
//!    blocked and its `(tx_id, guest_hc, host_hc, hp, ho)` identity remains
//!    immutable until matched by a confirmed object FREE, root FREE, or tx_id
//!    DMA-unmap reconciliation.
//! 3. **Fail-closed `SET_PAGE_DIR` root-unmap gating (`P1-5c`):** If a
//!    concurrent `VFIO_DMA_UNMAP` overlaps the prepared SYS PD root page while
//!    `SET_PAGE_DIR` is in flight, `commit` returns `RejectedRootUnmapped`
//!    without activating the slot; unrelated unmaps leave the prepared root
//!    committable while deactivating only overlapping active SYS roots.
//! 4. **Drain accounting (`C-1`):** `all_rpcs_drained()` holds iff all four
//!    in-flight RPC classes (`alloc`, `ctrl`, `free`, `pd`) are idle.
#![allow(missing_docs)]
#![allow(
    clippy::assign_op_pattern,
    clippy::fn_params_excessive_bools,
    clippy::new_without_default,
    clippy::struct_excessive_bools,
    clippy::too_many_arguments
)]

use vstd::prelude::*;

verus! {

/// Production capacity of the per-mdev `set_pd3` table (matches legacy C `set_pd3[64]`).
#[cfg(not(kani))]
pub const MAX_SET_PD3: usize = 64;

/// Bounded capacity under Kani symbolic model checking to keep CBMC array queries fast
/// (all multi-slot, duplicate-key, full-table, and overlap properties hold at 4 slots;
/// Verus proves the full 64-slot production table).
#[cfg(kani)]
pub const MAX_SET_PD3: usize = 4;

/// Size of a single 4 KiB page directory root.
pub const PAGE_DIR_BYTES: u64 = 0x1000;

/// Pure spec: half-open 4 KiB page `[gpa, gpa + 0x1000)` overlaps `[lo, hi)`.
pub open spec fn spec_page_overlaps(gpa: u64, lo: u64, hi: u64) -> bool {
    lo < hi && gpa < hi && (gpa as int) + (PAGE_DIR_BYTES as int) > (lo as int)
}

/// Overflow-safe runtime check matching [`spec_page_overlaps`].
pub fn page_overlaps(gpa: u64, lo: u64, hi: u64) -> (r: bool)
    ensures
        r == spec_page_overlaps(gpa, lo, hi),
{
    if lo >= hi || gpa >= hi {
        return false;
    }
    if let Some(end) = gpa.checked_add(PAGE_DIR_BYTES) {
        end > lo
    } else {
        true
    }
}

/// Pure spec: whether `slot` is an active SYS root overlapping `[rel_lo, rel_hi)`.
pub open spec fn spec_slot_unmapped(slot: SetPdSlot, rel_lo: u64, rel_hi: u64) -> bool {
    slot.active && slot.is_sys && spec_page_overlaps(slot.gpa, rel_lo, rel_hi)
}

/// Pure spec: number of slots in `slots[0..n]` satisfying `spec_slot_unmapped`.
pub open spec fn spec_unmapped_prefix_count(
    slots: Seq<SetPdSlot>,
    n: int,
    rel_lo: u64,
    rel_hi: u64,
) -> int
    decreases n,
{
    if n <= 0 {
        0
    } else {
        spec_unmapped_prefix_count(slots, n - 1, rel_lo, rel_hi)
            + if spec_slot_unmapped(slots[n - 1], rel_lo, rel_hi) { 1int } else { 0int }
    }
}

/// One tracked `SET_PAGE_DIR` root binding for `(hc, hvas)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetPdSlot {
    pub active: bool,
    pub is_sys: bool,
    pub hc: u32,
    pub hd: u32,
    pub hvas: u32,
    pub gpa: u64,
    pub mirror_dma: u64,
}

impl SetPdSlot {
    pub const fn empty() -> (r: Self)
        ensures
            !r.active,
            !r.is_sys,
            r.hc == 0,
            r.hd == 0,
            r.hvas == 0,
            r.gpa == 0,
            r.mirror_dma == 0,
    {
        Self {
            active: false,
            is_sys: false,
            hc: 0,
            hd: 0,
            hvas: 0,
            gpa: 0,
            mirror_dma: 0,
        }
    }
}

/// Prepared `SET_PAGE_DIR` staging record held across firmware RPC execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetPdPrep {
    pub valid: bool,
    pub is_sys: bool,
    pub unmapped: bool,
    pub slot_idx: u32,
    pub gpa: u64,
}

impl SetPdPrep {
    pub const fn empty() -> (r: Self)
        ensures
            !r.valid,
            !r.is_sys,
            !r.unmapped,
            r.slot_idx == 0,
            r.gpa == 0,
    {
        Self {
            valid: false,
            is_sys: false,
            unmapped: false,
            slot_idx: 0,
            gpa: 0,
        }
    }
}

/// Outcome of [`SetPdTable::commit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetPdCommitOutcome {
    /// Slot activated and consistent with firmware.
    Committed = 0,
    /// Suppressed because admission is closed, quarantined, or staging mismatches.
    RejectedClosed = 1,
    /// Suppressed because a concurrent `dma_unmap` overlapped the prepared SYS PD root;
    /// caller must invalidate matching channel PDBs/RAMIN and revert firmware via
    /// host `RPC_FN_UNSET_PAGE_DIR` (quarantining if either fails).
    RejectedRootUnmapped = 2,
}

/// Verified per-mdev `set_pd3` table and `SET_PAGE_DIR` prep/commit/unmap FSM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetPdTable {
    pub slots: [SetPdSlot; MAX_SET_PD3],
    pub prep: SetPdPrep,
    pub quarantined: bool,
}

impl SetPdTable {
    /// Structural well-formedness invariant preserved by every transition.
    pub open spec fn wf(&self) -> bool {
        (self.prep.valid ==> (self.prep.slot_idx as usize) < MAX_SET_PD3)
        && (self.quarantined ==> (
            !self.prep.valid
            && (forall|i: int| 0 <= i < MAX_SET_PD3 ==> !self.slots@[i].active)
        ))
        && (forall|i: int, j: int|
            0 <= i < MAX_SET_PD3 && 0 <= j < MAX_SET_PD3 && i != j
            && self.slots@[i].active && self.slots@[j].active
            ==> !(self.slots@[i].hc == self.slots@[j].hc
                && self.slots@[i].hvas == self.slots@[j].hvas))
    }

    /// Creates a clean, unquarantined `SetPdTable`.
    pub const fn new() -> (r: Self)
        ensures
            r.wf(),
            !r.quarantined,
            !r.prep.valid,
            forall|i: int| 0 <= i < MAX_SET_PD3 ==> !r.slots@[i].active,
    {
        Self {
            slots: [SetPdSlot::empty(); MAX_SET_PD3],
            prep: SetPdPrep::empty(),
            quarantined: false,
        }
    }

    /// Clears any staged `SET_PAGE_DIR` preparation without altering active slots.
    pub fn abort_prep(&mut self)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            !final(self).prep.valid,
            !final(self).prep.unmapped,
            final(self).quarantined == old(self).quarantined,
            final(self).slots@ == old(self).slots@,
    {
        self.prep = SetPdPrep::empty();
    }

    /// Begins `SET_PAGE_DIR` preparation, selecting an existing `(hc, hvas)` slot
    /// or a free slot and recording `(gpa, is_sys)` for concurrent unmap tracking.
    pub fn begin_prep(
        &mut self,
        admission_open: bool,
        hc: u32,
        hvas: u32,
        gpa: u64,
        is_sys: bool,
    ) -> (res: Option<u32>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).quarantined == old(self).quarantined,
            final(self).slots@ == old(self).slots@,
            (old(self).quarantined || !admission_open) ==> res.is_none(),
            match res {
                Some(idx) => {
                    (idx as usize) < MAX_SET_PD3
                    && !old(self).quarantined
                    && admission_open
                    && final(self).prep.valid
                    && !final(self).prep.unmapped
                    && final(self).prep.slot_idx == idx
                    && final(self).prep.gpa == gpa
                    && final(self).prep.is_sys == is_sys
                    && (forall|k: int| 0 <= k < MAX_SET_PD3 && k != (idx as int)
                        && final(self).slots@[k].active
                        ==> !(final(self).slots@[k].hc == hc
                            && final(self).slots@[k].hvas == hvas))
                }
                None => !final(self).prep.valid,
            },
    {
        self.prep = SetPdPrep::empty();
        if self.quarantined || !admission_open {
            return None;
        }
        let mut free_idx: usize = MAX_SET_PD3;
        let mut i: usize = 0;
        while i < MAX_SET_PD3
            invariant
                admission_open,
                0 <= i <= MAX_SET_PD3,
                free_idx <= MAX_SET_PD3,
                free_idx < MAX_SET_PD3 ==> !self.slots@[free_idx as int].active,
                forall|k: int| 0 <= k < (i as int) && self.slots@[k].active
                    ==> !(self.slots@[k].hc == hc && self.slots@[k].hvas == hvas),
                self.wf(),
                !self.quarantined,
                !self.prep.valid,
                self.slots@ == old(self).slots@,
            decreases MAX_SET_PD3 - i,
        {
            if self.slots[i].active && self.slots[i].hc == hc && self.slots[i].hvas == hvas {
                self.prep = SetPdPrep {
                    valid: true,
                    is_sys,
                    unmapped: false,
                    slot_idx: i as u32,
                    gpa,
                };
                return Some(i as u32);
            }
            if !self.slots[i].active && free_idx == MAX_SET_PD3 {
                free_idx = i;
            }
            i = i + 1;
        }
        if free_idx == MAX_SET_PD3 {
            return None;
        }
        self.prep = SetPdPrep {
            valid: true,
            is_sys,
            unmapped: false,
            slot_idx: free_idx as u32,
            gpa,
        };
        Some(free_idx as u32)
    }

    /// Handles a VFIO DMA unmap of `[rel_lo, rel_hi)`:
    /// - Deactivates every active SYS slot whose 4 KiB root page overlaps `[rel_lo, rel_hi)`.
    /// - Preserves every unaffected slot pointwise.
    /// - Marks any in-flight prepared SYS root as `unmapped = true` if it overlaps `[rel_lo, rel_hi)`.
    /// Returns the exact number of deactivated active slots.
    pub fn note_dma_unmap(&mut self, rel_lo: u64, rel_hi: u64) -> (deactivated: u32)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).quarantined == old(self).quarantined,
            (deactivated as usize) <= MAX_SET_PD3,
            (deactivated as int)
                == spec_unmapped_prefix_count(old(self).slots@, MAX_SET_PD3 as int, rel_lo, rel_hi),
            forall|k: int| 0 <= k < MAX_SET_PD3 ==> (
                !(final(self).slots@[k].active && final(self).slots@[k].is_sys
                    && spec_page_overlaps(final(self).slots@[k].gpa, rel_lo, rel_hi))
            ),
            forall|k: int| 0 <= k < MAX_SET_PD3
                && !spec_slot_unmapped(old(self).slots@[k], rel_lo, rel_hi)
                ==> final(self).slots@[k] == old(self).slots@[k],
            forall|k: int| 0 <= k < MAX_SET_PD3 ==> (
                final(self).slots@[k].active ==> (
                    old(self).slots@[k].active
                    && final(self).slots@[k] == old(self).slots@[k]
                )
            ),
            final(self).prep.valid == old(self).prep.valid,
            final(self).prep.is_sys == old(self).prep.is_sys,
            final(self).prep.slot_idx == old(self).prep.slot_idx,
            final(self).prep.gpa == old(self).prep.gpa,
            (old(self).prep.valid && old(self).prep.is_sys
                && spec_page_overlaps(old(self).prep.gpa, rel_lo, rel_hi))
                ==> final(self).prep.unmapped,
            (!old(self).prep.valid || !old(self).prep.is_sys
                || !spec_page_overlaps(old(self).prep.gpa, rel_lo, rel_hi))
                ==> final(self).prep.unmapped == old(self).prep.unmapped,
    {
        let mut count: u32 = 0;
        let mut i: usize = 0;
        while i < MAX_SET_PD3
            invariant
                0 <= i <= MAX_SET_PD3,
                (count as usize) <= i,
                (count as int)
                    == spec_unmapped_prefix_count(old(self).slots@, i as int, rel_lo, rel_hi),
                self.wf(),
                self.quarantined == old(self).quarantined,
                self.prep == old(self).prep,
                forall|k: int| 0 <= k < (i as int) ==> !(
                    self.slots@[k].active && self.slots@[k].is_sys
                    && spec_page_overlaps(self.slots@[k].gpa, rel_lo, rel_hi)
                ),
                forall|k: int| 0 <= k < (i as int)
                    && !spec_slot_unmapped(old(self).slots@[k], rel_lo, rel_hi)
                    ==> self.slots@[k] == old(self).slots@[k],
                forall|k: int| 0 <= k < (i as int) ==> (
                    self.slots@[k].active ==> (
                        old(self).slots@[k].active
                        && self.slots@[k] == old(self).slots@[k]
                    )
                ),
                forall|k: int| (i as int) <= k < MAX_SET_PD3 ==> self.slots@[k] == old(self).slots@[k],
            decreases MAX_SET_PD3 - i,
        {
            if self.slots[i].active && self.slots[i].is_sys
                && page_overlaps(self.slots[i].gpa, rel_lo, rel_hi)
            {
                let mut sl = self.slots[i];
                sl.active = false;
                self.slots[i] = sl;
                if (count as usize) < MAX_SET_PD3 {
                    count = count + 1;
                }
            }
            i = i + 1;
        }
        if self.prep.valid && self.prep.is_sys && page_overlaps(self.prep.gpa, rel_lo, rel_hi) {
            self.prep.unmapped = true;
        }
        count
    }

    /// Commits a previously prepared `SET_PAGE_DIR` slot after firmware accepts it.
    pub fn commit(
        &mut self,
        admission_open: bool,
        slot_idx: u32,
        hc: u32,
        hd: u32,
        hvas: u32,
        gpa: u64,
        is_sys: bool,
        mirror_dma: u64,
    ) -> (out: SetPdCommitOutcome)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            !final(self).prep.valid,
            final(self).quarantined == old(self).quarantined,
            (old(self).quarantined || !admission_open || !old(self).prep.valid
                || old(self).prep.slot_idx != slot_idx
                || (slot_idx as usize) >= MAX_SET_PD3
                || old(self).prep.gpa != gpa
                || old(self).prep.is_sys != is_sys)
                ==> (out == SetPdCommitOutcome::RejectedClosed
                    && final(self).slots@ == old(self).slots@),
            (!(old(self).quarantined || !admission_open || !old(self).prep.valid
                || old(self).prep.slot_idx != slot_idx
                || (slot_idx as usize) >= MAX_SET_PD3
                || old(self).prep.gpa != gpa
                || old(self).prep.is_sys != is_sys)
                && is_sys && old(self).prep.unmapped)
                ==> (out == SetPdCommitOutcome::RejectedRootUnmapped
                    && !final(self).slots@[slot_idx as int].active),
            (out == SetPdCommitOutcome::Committed) ==> (
                !old(self).quarantined
                && admission_open
                && (slot_idx as usize) < MAX_SET_PD3
                && !(is_sys && old(self).prep.unmapped)
                && final(self).slots@[slot_idx as int].active
                && final(self).slots@[slot_idx as int].hc == hc
                && final(self).slots@[slot_idx as int].hd == hd
                && final(self).slots@[slot_idx as int].hvas == hvas
                && final(self).slots@[slot_idx as int].gpa == gpa
                && final(self).slots@[slot_idx as int].is_sys == is_sys
                && final(self).slots@[slot_idx as int].mirror_dma == mirror_dma
            ),
    {
        if self.quarantined
            || !admission_open
            || !self.prep.valid
            || self.prep.slot_idx != slot_idx
            || (slot_idx as usize) >= MAX_SET_PD3
            || self.prep.gpa != gpa
            || self.prep.is_sys != is_sys
        {
            self.prep = SetPdPrep::empty();
            return SetPdCommitOutcome::RejectedClosed;
        }
        let idx: usize = slot_idx as usize;
        if is_sys && self.prep.unmapped {
            let mut sl = self.slots[idx];
            sl.active = false;
            self.slots[idx] = sl;
            self.prep = SetPdPrep::empty();
            return SetPdCommitOutcome::RejectedRootUnmapped;
        }
        self.prep = SetPdPrep::empty();
        // Deactivate any other slot with the same (hc, hvas) to enforce slot uniqueness
        // unconditionally even if a caller prepared with a different (hc, hvas).
        let mut i: usize = 0;
        while i < MAX_SET_PD3
            invariant
                0 <= i <= MAX_SET_PD3,
                idx < MAX_SET_PD3,
                self.wf(),
                !self.quarantined,
                !self.prep.valid,
                forall|k: int| 0 <= k < (i as int) && k != (idx as int) && self.slots@[k].active
                    ==> !(self.slots@[k].hc == hc && self.slots@[k].hvas == hvas),
            decreases MAX_SET_PD3 - i,
        {
            if i != idx && self.slots[i].active && self.slots[i].hc == hc
                && self.slots[i].hvas == hvas
            {
                let mut sl = self.slots[i];
                sl.active = false;
                self.slots[i] = sl;
            }
            i = i + 1;
        }
        self.slots[idx] = SetPdSlot {
            active: true,
            is_sys,
            hc,
            hd,
            hvas,
            gpa,
            mirror_dma,
        };
        SetPdCommitOutcome::Committed
    }

    /// Deactivates all slots matching `(hc, hvas)` (used on `UNSET_PAGE_DIR`).
    pub fn unset(&mut self, hc: u32, hvas: u32)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).quarantined == old(self).quarantined,
            final(self).prep == old(self).prep,
            forall|k: int| 0 <= k < MAX_SET_PD3 ==> !(
                final(self).slots@[k].active
                && final(self).slots@[k].hc == hc
                && final(self).slots@[k].hvas == hvas
            ),
    {
        let mut i: usize = 0;
        while i < MAX_SET_PD3
            invariant
                0 <= i <= MAX_SET_PD3,
                self.wf(),
                self.quarantined == old(self).quarantined,
                self.prep == old(self).prep,
                forall|k: int| 0 <= k < (i as int) ==> !(
                    self.slots@[k].active && self.slots@[k].hc == hc && self.slots@[k].hvas == hvas
                ),
            decreases MAX_SET_PD3 - i,
        {
            if self.slots[i].active && self.slots[i].hc == hc && self.slots[i].hvas == hvas {
                let mut sl = self.slots[i];
                sl.active = false;
                self.slots[i] = sl;
            }
            i = i + 1;
        }
    }

    /// Deactivates all slots owned by root client `hc` (used on root `FREE`).
    pub fn purge_root(&mut self, hc: u32)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).quarantined == old(self).quarantined,
            final(self).prep == old(self).prep,
            forall|k: int| 0 <= k < MAX_SET_PD3 ==> !(
                final(self).slots@[k].active && final(self).slots@[k].hc == hc
            ),
    {
        let mut i: usize = 0;
        while i < MAX_SET_PD3
            invariant
                0 <= i <= MAX_SET_PD3,
                self.wf(),
                self.quarantined == old(self).quarantined,
                self.prep == old(self).prep,
                forall|k: int| 0 <= k < (i as int) ==> !(
                    self.slots@[k].active && self.slots@[k].hc == hc
                ),
            decreases MAX_SET_PD3 - i,
        {
            if self.slots[i].active && self.slots[i].hc == hc {
                let mut sl = self.slots[i];
                sl.active = false;
                self.slots[i] = sl;
            }
            i = i + 1;
        }
    }

    /// Deactivates all slots matching `hc` and `hvas == ho || hd == ho` (object `FREE`).
    pub fn purge_object(&mut self, hc: u32, ho: u32)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).quarantined == old(self).quarantined,
            final(self).prep == old(self).prep,
            forall|k: int| 0 <= k < MAX_SET_PD3 ==> !(
                final(self).slots@[k].active && final(self).slots@[k].hc == hc
                && (final(self).slots@[k].hvas == ho || final(self).slots@[k].hd == ho)
            ),
    {
        let mut i: usize = 0;
        while i < MAX_SET_PD3
            invariant
                0 <= i <= MAX_SET_PD3,
                self.wf(),
                self.quarantined == old(self).quarantined,
                self.prep == old(self).prep,
                forall|k: int| 0 <= k < (i as int) ==> !(
                    self.slots@[k].active && self.slots@[k].hc == hc
                    && (self.slots@[k].hvas == ho || self.slots@[k].hd == ho)
                ),
            decreases MAX_SET_PD3 - i,
        {
            if self.slots[i].active && self.slots[i].hc == hc
                && (self.slots[i].hvas == ho || self.slots[i].hd == ho)
            {
                let mut sl = self.slots[i];
                sl.active = false;
                self.slots[i] = sl;
            }
            i = i + 1;
        }
    }

    /// Permanently quarantines the table for the current session, clearing all slots & prep.
    pub fn quarantine_and_clear(&mut self)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).quarantined,
            !final(self).prep.valid,
            forall|k: int| 0 <= k < MAX_SET_PD3 ==> !final(self).slots@[k].active,
    {
        self.prep = SetPdPrep::empty();
        let mut i: usize = 0;
        while i < MAX_SET_PD3
            invariant
                0 <= i <= MAX_SET_PD3,
                !self.prep.valid,
                forall|k: int| 0 <= k < (i as int) ==> !self.slots@[k].active,
            decreases MAX_SET_PD3 - i,
        {
            self.slots[i] = SetPdSlot::empty();
            i = i + 1;
        }
        self.quarantined = true;
    }

    /// Clears all slots and staging for a fresh VM session after confirmed teardown/scrub.
    pub fn reset_for_reacquire(&mut self)
        ensures
            final(self).wf(),
            !final(self).quarantined,
            !final(self).prep.valid,
            forall|k: int| 0 <= k < MAX_SET_PD3 ==> !final(self).slots@[k].active,
    {
        *self = Self::new();
    }

    /// Returns a copy of slot `idx` if active.
    pub fn get_slot(&self, idx: usize) -> (r: Option<SetPdSlot>)
        requires
            self.wf(),
        ensures
            idx >= MAX_SET_PD3 ==> r.is_none(),
            idx < MAX_SET_PD3 && self.slots@[idx as int].active
                ==> r == Some(self.slots@[idx as int]),
            idx < MAX_SET_PD3 && !self.slots@[idx as int].active ==> r.is_none(),
    {
        if idx >= MAX_SET_PD3 || !self.slots[idx].active {
            return None;
        }
        Some(self.slots[idx])
    }

    /// Finds the first active slot matching `(gpa, is_sys)` (used by TLB invalidation).
    pub fn find_by_root(&self, gpa: u64, is_sys: bool) -> (r: Option<u32>)
        requires
            self.wf(),
        ensures
            match r {
                Some(idx) => {
                    (idx as usize) < MAX_SET_PD3
                    && self.slots@[idx as int].active
                    && self.slots@[idx as int].gpa == gpa
                    && self.slots@[idx as int].is_sys == is_sys
                }
                None => forall|k: int| 0 <= k < MAX_SET_PD3 ==> !(
                    self.slots@[k].active
                    && self.slots@[k].gpa == gpa
                    && self.slots@[k].is_sys == is_sys
                ),
            },
    {
        let mut i: usize = 0;
        while i < MAX_SET_PD3
            invariant
                0 <= i <= MAX_SET_PD3,
                forall|k: int| 0 <= k < (i as int) ==> !(
                    self.slots@[k].active
                    && self.slots@[k].gpa == gpa
                    && self.slots@[k].is_sys == is_sys
                ),
            decreases MAX_SET_PD3 - i,
        {
            if self.slots[i].active && self.slots[i].gpa == gpa && self.slots[i].is_sys == is_sys {
                return Some(i as u32);
            }
            i = i + 1;
        }
        None
    }

    /// Updates the host `mirror_dma` recorded for an active slot during VAS sync.
    pub fn update_mirror_dma(&mut self, idx: usize, mirror_dma: u64) -> (ok: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            ok <==> (idx < MAX_SET_PD3 && old(self).slots@[idx as int].active),
            ok ==> final(self).slots@[idx as int].mirror_dma == mirror_dma,
            !ok ==> (*final(self) == *old(self)),
    {
        if idx >= MAX_SET_PD3 || !self.slots[idx].active {
            return false;
        }
        let mut sl = self.slots[idx];
        sl.mirror_dma = mirror_dma;
        self.slots[idx] = sl;
        true
    }
}

/// Verified per-mdev RPC admission, drain accounting, and untracked-ALLOC
/// reconciliation state machine (`pin_lock`-protected domain).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RpcAdmissionState {
    pub quarantined: bool,
    pub unmap_inval_active: bool,
    pub alloc_inflight: bool,
    pub ctrl_inflight: bool,
    pub free_inflight: bool,
    pub pd_inflight: bool,
    pub tx_seq: u64,
    pub active_alloc_tx_id: u64,
    pub active_ctrl_tx_id: u64,
    pub untracked_active: bool,
    pub untracked_tx_id: u64,
    pub untracked_guest_hc: u32,
    pub untracked_host_hc: u32,
    pub untracked_hp: u32,
    pub untracked_ho: u32,
}

/// Pure spec: exact drain predicate checked before VM-escalation root teardown (`C-1`).
pub open spec fn spec_all_rpcs_drained(s: RpcAdmissionState) -> bool {
    !s.alloc_inflight && !s.ctrl_inflight && !s.free_inflight && !s.pd_inflight
}

/// Pure spec: whether a reconciliation event matches the active untracked ALLOC record (`P1-4`).
pub open spec fn spec_untracked_matches(
    s: RpcAdmissionState,
    client_h: u32,
    obj_h: u32,
    is_root: bool,
    by_tx: bool,
    tx_id: u64,
) -> bool {
    s.untracked_active
        && if by_tx {
            tx_id != 0 && s.untracked_tx_id == tx_id
        } else if is_root {
            client_h != 0 && s.untracked_guest_hc == client_h
        } else {
            client_h != 0 && obj_h != 0
                && s.untracked_guest_hc == client_h
                && s.untracked_ho == obj_h
        }
}

/// Pure spec: two admission snapshots carry the exact same untracked-ALLOC identity.
pub open spec fn spec_same_untracked(a: RpcAdmissionState, b: RpcAdmissionState) -> bool {
    a.untracked_active == b.untracked_active
        && a.untracked_tx_id == b.untracked_tx_id
        && a.untracked_guest_hc == b.untracked_guest_hc
        && a.untracked_host_hc == b.untracked_host_hc
        && a.untracked_hp == b.untracked_hp
        && a.untracked_ho == b.untracked_ho
}

impl RpcAdmissionState {
    /// Structural well-formedness invariant preserved by every transition.
    pub open spec fn wf(&self) -> bool {
        (self.untracked_active
            ==> (self.untracked_tx_id != 0 && self.untracked_tx_id <= self.tx_seq))
        && (self.alloc_inflight
            ==> (self.active_alloc_tx_id != 0 && self.active_alloc_tx_id <= self.tx_seq))
        && (self.ctrl_inflight
            ==> (self.active_ctrl_tx_id != 0 && self.active_ctrl_tx_id <= self.tx_seq))
    }

    /// Creates a clean initial admission state.
    pub const fn new() -> (r: Self)
        ensures
            r.wf(),
            !r.quarantined,
            !r.unmap_inval_active,
            spec_all_rpcs_drained(r),
            !r.untracked_active,
            r.tx_seq == 0,
    {
        Self {
            quarantined: false,
            unmap_inval_active: false,
            alloc_inflight: false,
            ctrl_inflight: false,
            free_inflight: false,
            pd_inflight: false,
            tx_seq: 0,
            active_alloc_tx_id: 0,
            active_ctrl_tx_id: 0,
            untracked_active: false,
            untracked_tx_id: 0,
            untracked_guest_hc: 0,
            untracked_host_hc: 0,
            untracked_hp: 0,
            untracked_ho: 0,
        }
    }

    /// Returns `true` iff every tracked RPC class is drained.
    pub fn all_rpcs_drained(&self) -> (r: bool)
        ensures
            r == spec_all_rpcs_drained(*self),
    {
        !self.alloc_inflight && !self.ctrl_inflight && !self.free_inflight && !self.pd_inflight
    }

    /// Admits an ALLOC / ALLOC_MEMORY / DUP transaction, returning its monotonic `tx_id`.
    /// Fails closed when quarantined, admission is closed, an untracked ALLOC is unresolved,
    /// another ALLOC is already in flight, or `tx_seq` is saturated.
    pub fn begin_alloc(&mut self, admission_open: bool) -> (tx: Option<u64>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            tx.is_some() <==> (
                !old(self).quarantined
                && admission_open
                && !old(self).untracked_active
                && !old(self).alloc_inflight
                && old(self).tx_seq < u64::MAX
            ),
            match tx {
                Some(id) => {
                    id == old(self).tx_seq + 1
                    && id != 0
                    && final(self).tx_seq == id
                    && final(self).alloc_inflight
                    && final(self).active_alloc_tx_id == id
                    && final(self).untracked_active == old(self).untracked_active
                    && final(self).untracked_tx_id == old(self).untracked_tx_id
                }
                None => *final(self) == *old(self),
            },
    {
        if self.quarantined
            || !admission_open
            || self.untracked_active
            || self.alloc_inflight
            || self.tx_seq == u64::MAX
        {
            return None;
        }
        let next = self.tx_seq + 1;
        self.tx_seq = next;
        self.alloc_inflight = true;
        self.active_alloc_tx_id = next;
        Some(next)
    }

    /// Ends an in-flight ALLOC transaction matching `tx_id`.
    pub fn end_alloc(&mut self, tx_id: u64) -> (ok: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            ok <==> (old(self).alloc_inflight && old(self).active_alloc_tx_id == tx_id),
            ok ==> (
                !final(self).alloc_inflight
                && final(self).active_alloc_tx_id == 0
                && spec_same_untracked(*final(self), *old(self))
                && final(self).quarantined == old(self).quarantined
            ),
            !ok ==> (*final(self) == *old(self)),
    {
        if !self.alloc_inflight || self.active_alloc_tx_id != tx_id {
            return false;
        }
        self.alloc_inflight = false;
        self.active_alloc_tx_id = 0;
        true
    }

    /// Records an ambiguous ALLOC completion so subsequent ALLOC admission stays
    /// blocked and identity remains immutable until reconciliation (`P1-4`).
    pub fn note_alloc_ambiguous(
        &mut self,
        tx_id: u64,
        guest_hc: u32,
        host_hc: u32,
        hp: u32,
        ho: u32,
    ) -> (recorded: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            recorded <==> (!old(self).untracked_active && tx_id != 0 && tx_id <= old(self).tx_seq),
            old(self).untracked_active ==> (
                final(self).untracked_active
                && final(self).untracked_tx_id == old(self).untracked_tx_id
                && final(self).untracked_guest_hc == old(self).untracked_guest_hc
                && final(self).untracked_host_hc == old(self).untracked_host_hc
                && final(self).untracked_hp == old(self).untracked_hp
                && final(self).untracked_ho == old(self).untracked_ho
            ),
            recorded ==> (
                final(self).untracked_active
                && final(self).untracked_tx_id == tx_id
                && final(self).untracked_guest_hc == guest_hc
                && final(self).untracked_host_hc == host_hc
                && final(self).untracked_hp == hp
                && final(self).untracked_ho == ho
            ),
    {
        if self.untracked_active || tx_id == 0 || tx_id > self.tx_seq {
            return false;
        }
        self.untracked_active = true;
        self.untracked_tx_id = tx_id;
        self.untracked_guest_hc = guest_hc;
        self.untracked_host_hc = host_hc;
        self.untracked_hp = hp;
        self.untracked_ho = ho;
        true
    }

    /// Reconciles an active ambiguous ALLOC record upon confirmed object FREE,
    /// root FREE, or tx_id DMA-unmap host FREE (`P1-4`).
    pub fn reconcile_untracked(
        &mut self,
        client_h: u32,
        obj_h: u32,
        is_root: bool,
        by_tx: bool,
        tx_id: u64,
    ) -> (cleared: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            cleared == spec_untracked_matches(*old(self), client_h, obj_h, is_root, by_tx, tx_id),
            cleared ==> (!final(self).untracked_active && final(self).untracked_tx_id == 0),
            !cleared ==> (*final(self) == *old(self)),
    {
        if !self.untracked_active {
            return false;
        }
        let matched = if by_tx {
            tx_id != 0 && self.untracked_tx_id == tx_id
        } else if is_root {
            client_h != 0 && self.untracked_guest_hc == client_h
        } else {
            client_h != 0
                && obj_h != 0
                && self.untracked_guest_hc == client_h
                && self.untracked_ho == obj_h
        };
        if !matched {
            return false;
        }
        self.untracked_active = false;
        self.untracked_tx_id = 0;
        self.untracked_guest_hc = 0;
        self.untracked_host_hc = 0;
        self.untracked_hp = 0;
        self.untracked_ho = 0;
        true
    }

    /// Clears any unresolved ambiguous ALLOC record after confirmed full VM root teardown.
    pub fn clear_untracked_on_root_teardown(&mut self)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            !final(self).untracked_active,
            final(self).untracked_tx_id == 0,
    {
        self.untracked_active = false;
        self.untracked_tx_id = 0;
        self.untracked_guest_hc = 0;
        self.untracked_host_hc = 0;
        self.untracked_hp = 0;
        self.untracked_ho = 0;
    }

    /// Admits a `GSP_RM_CONTROL` bounce transaction, returning its monotonic `tx_id`.
    pub fn begin_ctrl(&mut self, admission_open: bool) -> (tx: Option<u64>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            tx.is_some() <==> (
                !old(self).quarantined
                && admission_open
                && !old(self).ctrl_inflight
                && old(self).tx_seq < u64::MAX
            ),
            match tx {
                Some(id) => {
                    id == old(self).tx_seq + 1
                    && id != 0
                    && final(self).tx_seq == id
                    && final(self).ctrl_inflight
                    && final(self).active_ctrl_tx_id == id
                    && spec_same_untracked(*final(self), *old(self))
                }
                None => *final(self) == *old(self),
            },
    {
        if self.quarantined || !admission_open || self.ctrl_inflight || self.tx_seq == u64::MAX {
            return None;
        }
        let next = self.tx_seq + 1;
        self.tx_seq = next;
        self.ctrl_inflight = true;
        self.active_ctrl_tx_id = next;
        Some(next)
    }

    /// Ends an in-flight `GSP_RM_CONTROL` bounce transaction matching `tx_id`.
    pub fn end_ctrl(&mut self, tx_id: u64) -> (ok: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            ok <==> (old(self).ctrl_inflight && old(self).active_ctrl_tx_id == tx_id),
            ok ==> (
                !final(self).ctrl_inflight
                && final(self).active_ctrl_tx_id == 0
                && spec_same_untracked(*final(self), *old(self))
                && final(self).quarantined == old(self).quarantined
            ),
            !ok ==> (*final(self) == *old(self)),
    {
        if !self.ctrl_inflight || self.active_ctrl_tx_id != tx_id {
            return false;
        }
        self.ctrl_inflight = false;
        self.active_ctrl_tx_id = 0;
        true
    }

    /// Admits `RPC_FN_FREE` when not quarantined, admission is open, and no
    /// `dma_unmap` invalidation window is active (`P1-5c`).
    pub fn begin_free(&mut self, admission_open: bool) -> (ok: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            ok <==> (
                !old(self).quarantined
                && admission_open
                && !old(self).unmap_inval_active
                && !old(self).free_inflight
            ),
            ok ==> (
                final(self).free_inflight
                && spec_same_untracked(*final(self), *old(self))
                && final(self).quarantined == old(self).quarantined
            ),
            !ok ==> (*final(self) == *old(self)),
    {
        if self.quarantined || !admission_open || self.unmap_inval_active || self.free_inflight {
            return false;
        }
        self.free_inflight = true;
        true
    }

    /// Ends an in-flight `RPC_FN_FREE` transaction.
    pub fn end_free(&mut self)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            !final(self).free_inflight,
            spec_same_untracked(*final(self), *old(self)),
            final(self).quarantined == old(self).quarantined,
    {
        self.free_inflight = false;
    }

    /// Admits standalone `RPC_FN_SET_PAGE_DIR` / `RPC_FN_UNSET_PAGE_DIR` (`P1-5c`).
    pub fn begin_pd(&mut self, admission_open: bool) -> (ok: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            ok <==> (!old(self).quarantined && admission_open && !old(self).pd_inflight),
            ok ==> (
                final(self).pd_inflight
                && spec_same_untracked(*final(self), *old(self))
                && final(self).quarantined == old(self).quarantined
            ),
            !ok ==> (*final(self) == *old(self)),
    {
        if self.quarantined || !admission_open || self.pd_inflight {
            return false;
        }
        self.pd_inflight = true;
        true
    }

    /// Ends an in-flight standalone `SET/UNSET_PAGE_DIR` transaction.
    pub fn end_pd(&mut self)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            !final(self).pd_inflight,
            spec_same_untracked(*final(self), *old(self)),
            final(self).quarantined == old(self).quarantined,
    {
        self.pd_inflight = false;
    }

    /// Marks whether a `VFIO_DMA_UNMAP` invalidation window is active.
    pub fn set_unmap_inval(&mut self, active: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).unmap_inval_active == active,
            final(self).quarantined == old(self).quarantined,
            spec_same_untracked(*final(self), *old(self)),
    {
        self.unmap_inval_active = active;
    }

    /// Quarantines admission permanently for the current session without clearing
    /// active inflight bits (so drain waiters continue waiting until every RPC exits).
    pub fn quarantine(&mut self)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).quarantined,
            final(self).unmap_inval_active == old(self).unmap_inval_active,
            final(self).alloc_inflight == old(self).alloc_inflight,
            final(self).ctrl_inflight == old(self).ctrl_inflight,
            final(self).free_inflight == old(self).free_inflight,
            final(self).pd_inflight == old(self).pd_inflight,
            spec_same_untracked(*final(self), *old(self)),
    {
        self.quarantined = true;
    }

    /// Resets admission state for a clean VM restart iff all locally tracked RPC
    /// classes are drained AND no VFIO DMA-unmap invalidation window is active
    /// (`R2-01`). Caller is still responsible for confirming external teardown
    /// prerequisites such as doorbell drain and root-client free.
    pub fn reset_for_reacquire(&mut self) -> (ok: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            ok <==> (spec_all_rpcs_drained(*old(self)) && !old(self).unmap_inval_active),
            ok ==> (
                !final(self).quarantined
                && !final(self).unmap_inval_active
                && spec_all_rpcs_drained(*final(self))
                && !final(self).untracked_active
                && final(self).tx_seq == old(self).tx_seq
            ),
            !ok ==> (*final(self) == *old(self)),
    {
        if !self.all_rpcs_drained() || self.unmap_inval_active {
            return false;
        }
        let saved_seq = self.tx_seq;
        *self = Self::new();
        self.tx_seq = saved_seq;
        true
    }
}

/// Proof lemma: any well-formed quarantined `SetPdTable` has no valid preparation
/// and no active slots.
proof fn lemma_set_pd_quarantined_is_empty(s: SetPdTable)
    requires
        s.wf(),
        s.quarantined,
    ensures
        !s.prep.valid,
        forall|i: int| 0 <= i < MAX_SET_PD3 ==> !s.slots@[i].active,
{
}

/// Proof lemma: while `untracked_active` holds on a well-formed `RpcAdmissionState`,
/// its transaction identity is strictly positive and bounded by `tx_seq`.
proof fn lemma_untracked_tx_id_positive_and_bounded(s: RpcAdmissionState)
    requires
        s.wf(),
        s.untracked_active,
    ensures
        s.untracked_tx_id != 0,
        s.untracked_tx_id <= s.tx_seq,
{
}

// ---------------------------------------------------------------------------
// Verus-verified pending channel instance-block reservation FSM (#116 / A-2 / P1-4)
// ---------------------------------------------------------------------------

/// Pre-protected channel `inst_base` reservation held between
/// `alloc_chan_pre_protect_inst` and either `alloc_chan_commit`,
/// `alloc_chan_rollback_inst` (definite rejection), or FREE/DMA-unmap
/// reconciliation (`P1-4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingInstState {
    pub active: bool,
    pub protected: bool,
    pub inst_base: u64,
    pub tx_id: u64,
    pub root: u32,
    pub ho: u32,
}

impl PendingInstState {
    /// Structural well-formedness invariant:
    /// - Inactive reservations have all fields zeroed.
    /// - Active reservations hold a non-zero, 4 KiB-aligned `inst_base` whose
    ///   full 4 KiB `[inst_base .. inst_base + 0x1000)` window cannot overflow `u64`.
    pub open spec fn wf(&self) -> bool {
        (!self.active
            ==> (self.inst_base == 0
                && self.tx_id == 0
                && self.root == 0
                && self.ho == 0
                && !self.protected))
            && (self.active
                ==> (self.inst_base != 0
                    && (self.inst_base & 0xfffu64) == 0
                    && self.inst_base <= u64::MAX - PAGE_DIR_BYTES))
    }

    /// Creates an empty (inactive) pending instance reservation.
    pub const fn new() -> (r: Self)
        ensures
            r.wf(),
            !r.active,
            !r.protected,
            r.inst_base == 0,
    {
        Self {
            active: false,
            protected: false,
            inst_base: 0,
            tx_id: 0,
            root: 0,
            ho: 0,
        }
    }

    /// Reserves `inst_base` before submitting `GSP_RM_ALLOC` to firmware (`A-2`).
    /// Fails closed if another reservation is already active (`P1-4`), or if
    /// `inst_base` is zero, misaligned, or overflows a 4 KiB window.
    pub fn reserve(
        &mut self,
        inst_base: u64,
        tx_id: u64,
        root: u32,
        ho: u32,
    ) -> (ok: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            ok <==> (!old(self).active
                && inst_base != 0
                && (inst_base & 0xfffu64) == 0
                && inst_base <= u64::MAX - PAGE_DIR_BYTES),
            ok ==> (final(self).active
                && !final(self).protected
                && final(self).inst_base == inst_base
                && final(self).tx_id == tx_id
                && final(self).root == root
                && final(self).ho == ho),
            !ok ==> (*final(self) == *old(self)),
    {
        if self.active
            || inst_base == 0
            || (inst_base & 0xfffu64) != 0
            || inst_base > u64::MAX - PAGE_DIR_BYTES
        {
            return false;
        }
        self.active = true;
        self.protected = false;
        self.inst_base = inst_base;
        self.tx_id = tx_id;
        self.root = root;
        self.ho = ho;
        true
    }

    /// Marks the currently reserved `inst_base` as PTE-protected after
    /// `mdev_protect_inst_base_ptes` succeeds.
    pub fn mark_protected(&mut self, inst_base: u64) -> (ok: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            ok <==> (old(self).active && old(self).inst_base == inst_base),
            ok ==> (final(self).active
                && final(self).protected
                && final(self).inst_base == old(self).inst_base
                && final(self).tx_id == old(self).tx_id
                && final(self).root == old(self).root
                && final(self).ho == old(self).ho),
            !ok ==> (*final(self) == *old(self)),
    {
        if !self.active || self.inst_base != inst_base {
            return false;
        }
        self.protected = true;
        true
    }

    /// Rolls back a pending reservation ONLY on definite pre-submit or firmware
    /// rejection (`P1-3`). On ambiguous failures (`!definitely_rejected`), retains
    /// the reservation and returns `0`.
    pub fn rollback(&mut self, inst_base: u64, definitely_rejected: bool) -> (cleared_base: u64)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            (!definitely_rejected || !old(self).active || old(self).inst_base != inst_base)
                ==> (cleared_base == 0 && *final(self) == *old(self)),
            (definitely_rejected && old(self).active && old(self).inst_base == inst_base)
                ==> (cleared_base == inst_base && !final(self).active),
    {
        if !definitely_rejected || !self.active || self.inst_base != inst_base {
            return 0;
        }
        let base = self.inst_base;
        *self = Self::new();
        base
    }

    /// Consumes a matching pending reservation during `alloc_chan_commit`, returning
    /// `(matched, was_protected)`.
    pub fn take_on_commit(&mut self, inst_base: u64) -> (res: (bool, bool))
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            res.0 <==> (old(self).active && old(self).inst_base == inst_base),
            res.0 ==> (res.1 == old(self).protected && !final(self).active),
            !res.0 ==> (!res.1 && *final(self) == *old(self)),
    {
        if !self.active || self.inst_base != inst_base {
            return (false, false);
        }
        let prot = self.protected;
        *self = Self::new();
        (true, prot)
    }

    /// Pure spec: whether `reconcile(...)` matches and clears an active pending reservation.
    pub open spec fn spec_reconcile_matches(
        self,
        by_tx_id: bool,
        tx_id: u64,
        cleared_untracked: bool,
        matched_tx: u64,
        is_root_free: bool,
        hr: u32,
        ho: u32,
    ) -> bool {
        self.active
            && if by_tx_id {
                self.tx_id == tx_id
            } else {
                (cleared_untracked && self.tx_id == matched_tx)
                    || if is_root_free {
                        hr != 0 && self.root == hr
                    } else {
                        hr != 0 && ho != 0 && self.root == hr && self.ho == ho
                    }
            }
    }

    /// Reconciles an unresolved pending reservation on confirmed FREE or tx_id
    /// DMA-unmap cleanup (`P1-4`). Returns the cleared `inst_base` iff matched (or `0`).
    pub fn reconcile(
        &mut self,
        by_tx_id: bool,
        tx_id: u64,
        cleared_untracked: bool,
        matched_tx: u64,
        is_root_free: bool,
        hr: u32,
        ho: u32,
    ) -> (cleared_base: u64)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            (cleared_base != 0)
                <==> old(self).spec_reconcile_matches(
                    by_tx_id,
                    tx_id,
                    cleared_untracked,
                    matched_tx,
                    is_root_free,
                    hr,
                    ho,
                ),
            cleared_base != 0 ==> (cleared_base == old(self).inst_base && !final(self).active),
            cleared_base == 0 ==> (*final(self) == *old(self)),
    {
        if !self.active {
            return 0;
        }
        let matched = if by_tx_id {
            self.tx_id == tx_id
        } else {
            (cleared_untracked && self.tx_id == matched_tx)
                || if is_root_free {
                    hr != 0 && self.root == hr
                } else {
                    hr != 0 && ho != 0 && self.root == hr && self.ho == ho
                }
        };
        if !matched {
            return 0;
        }
        let base = self.inst_base;
        *self = Self::new();
        base
    }

    /// Returns whether the active 4 KiB pending instance block overlaps `[pa, pa + len)`.
    pub fn overlaps_range(&self, pa: u64, len: u64) -> (r: bool)
        requires
            self.wf(),
        ensures
            !self.active ==> !r,
            len == 0 ==> !r,
            (self.active && len > 0 && pa <= u64::MAX - len)
                ==> (r == spec_page_overlaps(self.inst_base, pa, (pa + len) as u64)),
    {
        if !self.active || len == 0 {
            return false;
        }
        let hi = match pa.checked_add(len) {
            Some(v) => v,
            None => u64::MAX,
        };
        page_overlaps(self.inst_base, pa, hi)
    }

    /// Unconditionally clears the pending reservation on full teardown/reset.
    pub fn reset(&mut self)
        ensures
            final(self).wf(),
            !final(self).active,
            final(self).inst_base == 0,
    {
        *self = Self::new();
    }
}

// ---------------------------------------------------------------------------
// Verus-verified VFIO_DMA_UNMAP escalation & DMA-unmap safety contract (#116 / C-1)
// ---------------------------------------------------------------------------

/// Verified escalation & IOMMU unmap decision for `vgpu_vfio_dma_unmap()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmaUnmapEscDecision {
    /// Whether this unmap requires PF-wide Bus Master Disable / PCIe stop.
    pub need_pf_halt: bool,
    /// Whether this unmap participates in PF-wide stop (locally triggered or sibling-active).
    pub pf_involved: bool,
    /// Whether Linux `dma_unmap_*` + `folio_put` is safe to execute (NEVER true on unconfirmed PF stop).
    pub allow_dma_unmap: bool,
    /// Whether per-entry host DMA allocations can be freed inline without PF-stop synchronization.
    pub free_unmap_dmas: bool,
    /// Whether active VM channels / pending inst reservations should be cleared after confirmed PF stop.
    pub clear_vm_channels_on_pf_stop: bool,
}

/// Pure spec for `eval_dma_unmap_escalation`.
pub open spec fn spec_eval_dma_unmap_escalation(
    need_vm_escalate: bool,
    doorbell_drain_ok: bool,
    rpc_drain_ok: bool,
    roots_freed_ok: bool,
    hw_revoke_ok: bool,
    need_pf_halt_in: bool,
    pf_fatal_already: bool,
    pf_stop_confirmed: bool,
) -> DmaUnmapEscDecision {
    let esc_failed = need_vm_escalate && !(doorbell_drain_ok && rpc_drain_ok && roots_freed_ok);
    let need_pf_halt = need_pf_halt_in || esc_failed || !hw_revoke_ok;
    let pf_involved = need_pf_halt || pf_fatal_already;
    let allow_dma_unmap = !pf_involved || pf_stop_confirmed;
    let free_unmap_dmas = allow_dma_unmap && !pf_involved;
    let clear_vm_channels_on_pf_stop = pf_involved && pf_stop_confirmed;
    DmaUnmapEscDecision {
        need_pf_halt,
        pf_involved,
        allow_dma_unmap,
        free_unmap_dmas,
        clear_vm_channels_on_pf_stop,
    }
}

/// Evaluates the fail-closed `VFIO_DMA_UNMAP` escalation & IOMMU unmap contract (`C-1` / `#116`).
pub fn eval_dma_unmap_escalation(
    need_vm_escalate: bool,
    doorbell_drain_ok: bool,
    rpc_drain_ok: bool,
    roots_freed_ok: bool,
    hw_revoke_ok: bool,
    need_pf_halt_in: bool,
    pf_fatal_already: bool,
    pf_stop_confirmed: bool,
) -> (d: DmaUnmapEscDecision)
    ensures
        d == spec_eval_dma_unmap_escalation(
            need_vm_escalate,
            doorbell_drain_ok,
            rpc_drain_ok,
            roots_freed_ok,
            hw_revoke_ok,
            need_pf_halt_in,
            pf_fatal_already,
            pf_stop_confirmed,
        ),
        (need_vm_escalate && (!doorbell_drain_ok || !rpc_drain_ok || !roots_freed_ok))
            ==> d.need_pf_halt,
        !hw_revoke_ok ==> d.need_pf_halt,
        (d.pf_involved && !pf_stop_confirmed)
            ==> (!d.allow_dma_unmap && !d.free_unmap_dmas && !d.clear_vm_channels_on_pf_stop),
{
    let esc_failed = need_vm_escalate && !(doorbell_drain_ok && rpc_drain_ok && roots_freed_ok);
    let need_pf_halt = need_pf_halt_in || esc_failed || !hw_revoke_ok;
    let pf_involved = need_pf_halt || pf_fatal_already;
    let allow_dma_unmap = !pf_involved || pf_stop_confirmed;
    let free_unmap_dmas = allow_dma_unmap && !pf_involved;
    let clear_vm_channels_on_pf_stop = pf_involved && pf_stop_confirmed;
    DmaUnmapEscDecision {
        need_pf_halt,
        pf_involved,
        allow_dma_unmap,
        free_unmap_dmas,
        clear_vm_channels_on_pf_stop,
    }
}

/// Proof lemma: if PF halt is required or already active and PCIe stop is NOT confirmed,
/// `dma_unmap_*` is strictly forbidden (pages must transfer to module-lifetime quarantine).
proof fn lemma_dma_unmap_never_unmaps_without_stop(
    need_vm_escalate: bool,
    doorbell_drain_ok: bool,
    rpc_drain_ok: bool,
    roots_freed_ok: bool,
    hw_revoke_ok: bool,
    need_pf_halt_in: bool,
    pf_fatal_already: bool,
)
    ensures
        ({
            let d = spec_eval_dma_unmap_escalation(
                need_vm_escalate,
                doorbell_drain_ok,
                rpc_drain_ok,
                roots_freed_ok,
                hw_revoke_ok,
                need_pf_halt_in,
                pf_fatal_already,
                false,
            );
            d.pf_involved ==> (!d.allow_dma_unmap && !d.free_unmap_dmas)
        }),
{
}

} // verus!

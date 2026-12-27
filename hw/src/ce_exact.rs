//! Exact destination tracking for virtual copy-engine writes.
//!
//! The copy engine translates a virtual destination through the *host mirror*
//! page tables, never through the guest's own. So the set of VRAM pages a batch
//! can write is found by collecting its destination ranges ([`VirtDstRanges`])
//! and walking the mirror for them at submission ([`resolve_ranges`]).
//!
//! Everything here over-approximates or reports failure; a caller that gets
//! anything but [`ResolveStatus::Ok`] must treat every page as written.

use vgpu_core::gmmu_ga102::{Ga102PdeTarget, decode_ga102_pde};
use vgpu_core::types::VramSlice;

/// Distinct destination ranges remembered per batch.
pub const CE_EXACT_MAX_RANGES: usize = 64;
/// Mirror entries examined per batch before giving up (256 MiB of 4 KiB pages).
pub const CE_EXACT_MAX_STEPS: u32 = 65_536;

/// More than [`CE_EXACT_MAX_RANGES`] separate ranges.
pub const CE_EXACT_RANGES_LOST: u32 = 1 << 0;
/// A launch whose destination footprint could not be computed.
pub const CE_EXACT_SIZE_UNKNOWN: u32 = 1 << 1;
/// The list of physically addressed destination pages overflowed.
pub const CE_EXACT_PAGES_LOST: u32 = 1 << 2;
/// A virtual copy followed a page-table write the mirror cannot have seen before
/// submission. Statistics only: the engine still uses the mirror's mapping.
pub const CE_EXACT_LATE_REMAP: u32 = 1 << 3;

const PAGE: u64 = 0x1000;
const PAGE_MASK: u64 = 0xfff;

/// Page-aligned `[lo, hi)` virtual destination ranges of one batch.
#[derive(Debug, Clone, Copy)]
pub struct VirtDstRanges {
    /// Ranges in use.
    pub cnt: usize,
    /// First byte of each range.
    pub lo: [u64; CE_EXACT_MAX_RANGES],
    /// End of each range (exclusive).
    pub hi: [u64; CE_EXACT_MAX_RANGES],
    /// `CE_EXACT_*` bits.
    pub flags: u32,
}

impl VirtDstRanges {
    /// No destinations yet.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            cnt: 0,
            lo: [0; CE_EXACT_MAX_RANGES],
            hi: [0; CE_EXACT_MAX_RANGES],
            flags: 0,
        }
    }

    /// Record a write of `span` bytes at `va`, rounded out to whole pages.
    /// Touching or overlapping ranges are merged.
    pub fn record(&mut self, va: u64, span: u64) {
        if span == 0 {
            return;
        }
        let Some(hi) = va
            .checked_add(span)
            .and_then(|e| e.checked_add(PAGE_MASK))
            .map(|e| e & !PAGE_MASK)
        else {
            self.flags |= CE_EXACT_SIZE_UNKNOWN;
            return;
        };
        let lo = va & !PAGE_MASK;
        for (l, h) in self.lo.iter_mut().zip(self.hi.iter_mut()).take(self.cnt) {
            if lo <= *h && hi >= *l {
                *l = (*l).min(lo);
                *h = (*h).max(hi);
                return;
            }
        }
        if let (Some(l), Some(h)) = (self.lo.get_mut(self.cnt), self.hi.get_mut(self.cnt)) {
            *l = lo;
            *h = hi;
            self.cnt = self.cnt.saturating_add(1);
        } else {
            self.flags |= CE_EXACT_RANGES_LOST;
        }
    }
}

impl Default for VirtDstRanges {
    fn default() -> Self {
        Self::new()
    }
}

/// Reads entries of the host mirror tables the GPU walks.
pub trait MirrorReader {
    /// Entry `idx` of the table at host DMA address `dma`. `level` is 3, 2, 1 or
    /// 0 for directories, 4 for 4 KiB and 5 for 64 KiB page tables. `None` if the
    /// address is not a mirror table we own.
    fn entry(&mut self, level: u8, dma: u64, idx: usize) -> Option<u64>;
}

/// Outcome of [`resolve_ranges`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum ResolveStatus {
    /// The extents cover everything the ranges can write.
    Ok = 0,
    /// Part of a range has no valid mapping in the mirror.
    Absent = 1,
    /// The walk met a table or aperture the mirror does not own.
    Foreign = 2,
    /// The ranges cover too many pages.
    TooBig = 3,
    /// The output list is full.
    Overflow = 4,
}

/// Caller-provided list of guest VRAM `[lo, hi)` extents.
pub struct ExtentList<'a> {
    /// First byte of each extent.
    pub lo: &'a mut [u64],
    /// End of each extent (exclusive).
    pub hi: &'a mut [u64],
    /// Extents in use.
    pub cnt: usize,
}

impl ExtentList<'_> {
    /// Append `[lo, hi)`, merging with the previous extent when they touch.
    pub fn push(&mut self, lo: u64, hi: u64) -> bool {
        if let Some(last) = self.cnt.checked_sub(1)
            && let (Some(l), Some(h)) = (self.lo.get_mut(last), self.hi.get_mut(last))
            && lo <= *h
            && hi >= *l
        {
            *l = (*l).min(lo);
            *h = (*h).max(hi);
            return true;
        }
        if let (Some(l), Some(h)) = (self.lo.get_mut(self.cnt), self.hi.get_mut(self.cnt)) {
            *l = lo;
            *h = hi;
            self.cnt = self.cnt.saturating_add(1);
            true
        } else {
            false
        }
    }
}

fn index(va: u64, shift: u32, mask: u64) -> usize {
    usize::try_from((va >> shift) & mask).unwrap_or(usize::MAX)
}

fn next_boundary(va: u64, size: u64, hi: u64) -> u64 {
    (va & !size.wrapping_sub(1)).saturating_add(size).min(hi)
}

/// Follow a directory entry to a host table.
fn step(entry: u64, big: bool) -> Result<u64, ResolveStatus> {
    if (entry & 1) != 0 {
        return Err(ResolveStatus::Foreign); // a leaf where none is expected
    }
    match decode_ga102_pde(entry, big) {
        Ga102PdeTarget::Sys(dma) => Ok(dma),
        Ga102PdeTarget::Vid(_) => Err(ResolveStatus::Foreign),
        _ => Err(ResolveStatus::Absent),
    }
}

/// Add the part of a valid leaf that backs `[va, end)`.
fn push_leaf(
    leaf: u64,
    leaf_size: u64,
    va: u64,
    end: u64,
    slice: VramSlice,
    out: &mut ExtentList<'_>,
) -> Result<(), ResolveStatus> {
    match (leaf >> 1) & 3 {
        0 => {},
        2 | 3 => return Ok(()), // system memory holds no cached table
        _ => return Err(ResolveStatus::Foreign),
    }
    let in_leaf = leaf_size.wrapping_sub(1);
    let base = (((leaf >> 8) & 0x01ff_ffff) << 12) & !in_leaf;
    let lo = base.saturating_add(va & in_leaf);
    let hi = lo.saturating_add(end.saturating_sub(va));
    // Clip to this VM's slice; memory outside it cannot hold its page tables.
    let lo = lo.max(slice.base);
    let hi = hi.min(slice.base.saturating_add(slice.size));
    if lo >= hi {
        return Ok(());
    }
    if out.push(lo.wrapping_sub(slice.base), hi.wrapping_sub(slice.base)) {
        Ok(())
    } else {
        Err(ResolveStatus::Overflow)
    }
}

fn resolve_one<R: MirrorReader>(
    rdr: &mut R,
    root_dma: u64,
    lo: u64,
    hi: u64,
    slice: VramSlice,
    steps: &mut u32,
    out: &mut ExtentList<'_>,
) -> Result<(), ResolveStatus> {
    const F: ResolveStatus = ResolveStatus::Foreign;
    let mut va = lo;
    if hi > (1u64 << 49) {
        return Err(ResolveStatus::Absent);
    }
    while va < hi {
        let region_end = next_boundary(va, 0x20_0000, hi);
        let pd2 = step(rdr.entry(3, root_dma, index(va, 47, 3)).ok_or(F)?, false)?;
        let pd1 = step(rdr.entry(2, pd2, index(va, 38, 511)).ok_or(F)?, false)?;
        let pd0 = step(rdr.entry(1, pd1, index(va, 29, 511)).ok_or(F)?, false)?;
        let slot = index(va, 21, 255).saturating_mul(2);
        let big_e = rdr.entry(0, pd0, slot).ok_or(F)?;
        let sml_e = rdr.entry(0, pd0, slot.saturating_add(1)).ok_or(F)?;
        *steps = steps.saturating_add(1);
        if *steps > CE_EXACT_MAX_STEPS {
            return Err(ResolveStatus::TooBig);
        }
        if (big_e & 1) != 0 {
            push_leaf(big_e, 0x20_0000, va, region_end, slice, out)?;
            va = region_end;
            continue;
        }
        let big = match step(big_e, true) {
            Ok(dma) => Some(dma),
            Err(ResolveStatus::Absent) => None,
            Err(e) => return Err(e),
        };
        let sml = match step(sml_e, false) {
            Ok(dma) => Some(dma),
            Err(ResolveStatus::Absent) => None,
            Err(e) => return Err(e),
        };
        while va < region_end {
            let page_end = next_boundary(va, PAGE, region_end);
            let mut found = false;
            *steps = steps.saturating_add(1);
            if *steps > CE_EXACT_MAX_STEPS {
                return Err(ResolveStatus::TooBig);
            }
            // With both sizes mapped, keep both targets rather than rely on priority.
            if let Some(dma) = big {
                let e = rdr.entry(5, dma, index(va, 16, 31)).ok_or(F)?;
                if (e & 1) != 0 {
                    push_leaf(e, 0x1_0000, va, page_end, slice, out)?;
                    found = true;
                }
            }
            if let Some(dma) = sml {
                let e = rdr.entry(4, dma, index(va, 12, 511)).ok_or(F)?;
                if (e & 1) != 0 {
                    push_leaf(e, PAGE, va, page_end, slice, out)?;
                    found = true;
                }
            }
            if !found {
                return Err(ResolveStatus::Absent);
            }
            va = page_end;
        }
    }
    Ok(())
}

/// Append to `out` every VRAM page of the slice that `ranges` can write through
/// the mirror rooted at `root_dma` (GMMU v2 PD3).
pub fn resolve_ranges<R: MirrorReader>(
    rdr: &mut R,
    root_dma: u64,
    ranges: impl Iterator<Item = (u64, u64)>,
    slice: VramSlice,
    out: &mut ExtentList<'_>,
) -> ResolveStatus {
    let mut steps = 0u32;
    for (lo, hi) in ranges {
        if let Err(e) = resolve_one(rdr, root_dma, lo, hi, slice, &mut steps, out) {
            return e;
        }
    }
    ResolveStatus::Ok
}

#[cfg(test)]
#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_lossless,
    clippy::cast_possible_truncation,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::items_after_statements,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::unwrap_used,
    clippy::bool_to_int_with_if
)]
mod tests {
    extern crate std;
    use super::*;
    use std::collections::BTreeMap;
    use std::vec::Vec;
    use vgpu_core::gmmu_ga102::{encode_sys_pde_big, encode_sys_pde4k};

    const SLICE: VramSlice = VramSlice { base: 0x1_0000_0000, size: 0x4000_0000 };
    const ROOT: u64 = 0x9_0000_0000;

    /// Mirror with one table per level, covering the 2 MiB slots it is given.
    #[derive(Default)]
    struct Mirror(BTreeMap<(u8, u64), BTreeMap<usize, u64>>);

    impl MirrorReader for Mirror {
        fn entry(&mut self, level: u8, dma: u64, idx: usize) -> Option<u64> {
            assert!(idx < 512);
            self.0.get(&(level, dma)).map(|t| t.get(&idx).copied().unwrap_or(0))
        }
    }

    impl Mirror {
        fn set(&mut self, level: u8, dma: u64, idx: usize, e: u64) {
            self.0.entry((level, dma)).or_default().insert(idx, e);
        }
        fn pd0(&mut self, va: u64) -> (u64, usize) {
            let (a, b, c) = (ROOT + 0x1000, ROOT + 0x2000 + ((va >> 38) << 24), ROOT + 0x3000 + ((va >> 29) << 16));
            self.set(3, ROOT, index(va, 47, 3), encode_sys_pde4k(0, a));
            self.set(2, a, index(va, 38, 511), encode_sys_pde4k(0, b));
            self.set(1, b, index(va, 29, 511), encode_sys_pde4k(0, c));
            self.0.entry((0, c)).or_default();
            (c, index(va, 21, 255) * 2)
        }
        fn map4k(&mut self, va: u64, guest: u64) {
            let (pd0, slot) = self.pd0(va);
            let pt = 0xa_0000_0000 + ((va >> 21) << 12);
            self.set(0, pd0, slot + 1, encode_sys_pde4k(0, pt));
            self.set(4, pt, index(va, 12, 511), vid(guest));
        }
        fn map64k(&mut self, va: u64, guest: u64) {
            let (pd0, slot) = self.pd0(va);
            let pt = 0xb_0000_0000 + ((va >> 21) << 12);
            self.set(0, pd0, slot, encode_sys_pde_big(0, pt));
            self.set(5, pt, index(va, 16, 31), vid(guest));
        }
        fn map2m(&mut self, va: u64, guest: u64) {
            let (pd0, slot) = self.pd0(va);
            self.set(0, pd0, slot, vid(guest));
        }
    }

    fn vid(guest: u64) -> u64 {
        (((SLICE.base + guest) >> 12) << 8) | 1
    }

    fn run(m: &mut Mirror, ranges: &[(u64, u64)], cap: usize) -> (ResolveStatus, Vec<(u64, u64)>) {
        let (mut lo, mut hi) = (std::vec![0; cap], std::vec![0; cap]);
        let mut out = ExtentList { lo: &mut lo, hi: &mut hi, cnt: 0 };
        let st = resolve_ranges(m, ROOT, ranges.iter().copied(), SLICE, &mut out);
        let n = out.cnt;
        (st, lo.into_iter().zip(hi).take(n).collect())
    }

    #[test]
    fn ranges_round_out_merge_and_report_loss() {
        let mut r = VirtDstRanges::new();
        r.record(0x6040_0ff8, 16); // crosses a page
        assert_eq!((r.cnt, r.lo[0], r.hi[0]), (1, 0x6040_0000, 0x6040_2000));
        r.record(0x6040_2000, 8); // touches
        r.record(0x6040_0100, 8); // inside
        assert_eq!((r.cnt, r.hi[0]), (1, 0x6040_3000));
        r.record(0x6040_0000, 0);
        assert_eq!((r.cnt, r.flags), (1, 0));
        for i in 1..64u64 {
            r.record(0x7000_0000 + i * 0x2000, 1);
        }
        assert_eq!((r.cnt, r.flags), (64, 0));
        r.record(0x7000_2000, 1); // known page still fits
        assert_eq!(r.flags, 0);
        r.record(0x9000_0000, 1);
        assert_eq!(r.flags, CE_EXACT_RANGES_LOST);
        let mut r = VirtDstRanges::new();
        r.record(u64::MAX - 4, 16);
        assert_eq!((r.cnt, r.flags), (0, CE_EXACT_SIZE_UNKNOWN));
    }

    #[test]
    fn resolves_every_page_size_at_sub_leaf_offsets() {
        let mut m = Mirror::default();
        m.map4k(0x6040_0000, 0x10_0000);
        m.map4k(0x6040_1000, 0x10_1000);
        m.map4k(0x6040_2000, 0x50_0000);
        assert_eq!(
            run(&mut m, &[(0x6040_0000, 0x6040_3000)], 8),
            (ResolveStatus::Ok, std::vec![(0x10_0000, 0x10_2000), (0x50_0000, 0x50_1000)])
        );
        m.map64k(0x8001_0000, 0x73_0000);
        assert_eq!(
            run(&mut m, &[(0x8001_3000, 0x8001_5000)], 8),
            (ResolveStatus::Ok, std::vec![(0x73_3000, 0x73_5000)])
        );
        m.map2m(0x1_0000_0000, 0x80_0000);
        m.map2m(0x1_0020_0000, 0xc0_0000);
        assert_eq!(
            run(&mut m, &[(0x1_001f_f000, 0x1_0020_1000)], 8),
            (ResolveStatus::Ok, std::vec![(0x9f_f000, 0xa0_0000), (0xc0_0000, 0xc0_1000)])
        );
    }

    #[test]
    fn keeps_both_targets_when_two_page_sizes_are_mapped() {
        let mut m = Mirror::default();
        m.map4k(0x8000_0000, 0x1000);
        m.map64k(0x8000_0000, 0x73_0000);
        let (st, ext) = run(&mut m, &[(0x8000_0000, 0x8000_1000)], 8);
        assert_eq!(st, ResolveStatus::Ok);
        assert!(ext.contains(&(0x1000, 0x2000)) && ext.contains(&(0x73_0000, 0x73_1000)));
    }

    #[test]
    fn any_gap_foreign_table_or_excess_is_reported() {
        let mut m = Mirror::default();
        assert_eq!(run(&mut m, &[(0x1000, 0x2000)], 8).0, ResolveStatus::Foreign); // unknown root
        m.map4k(0x6040_0000, 0x10_0000);
        // Second page unmapped, unmapped 2 MiB slot, address beyond 49 bits.
        for r in [(0x6040_0000, 0x6040_2000), (0x6060_0000, 0x6060_1000), (1 << 49, (1 << 49) + 0x1000)] {
            assert_eq!(run(&mut m, &[r], 8).0, ResolveStatus::Absent);
        }
        // Directory slot written by someone else (GSP firmware).
        let (pd0, slot) = m.pd0(0x7000_0000);
        m.set(0, pd0, slot + 1, encode_sys_pde4k(0, 0xdead_0000));
        assert_eq!(run(&mut m, &[(0x7000_0000, 0x7000_1000)], 8).0, ResolveStatus::Foreign);
        // Peer aperture.
        m.map4k(0x6040_1000, 0);
        m.set(4, 0xa_0000_0000 + ((0x6040_0000u64 >> 21) << 12), 1, 0b011);
        assert_eq!(run(&mut m, &[(0x6040_1000, 0x6040_2000)], 8).0, ResolveStatus::Foreign);
        // Scattered pages beyond the output list.
        for i in 0..3u64 {
            m.map4k(0x9000_0000 + i * 0x1000, i * 0x10_0000);
        }
        assert_eq!(run(&mut m, &[(0x9000_0000, 0x9000_3000)], 2).0, ResolveStatus::Overflow);
        // Work limit: one 4 KiB page mapped at every slot of 256 MiB and more.
        for i in 0..=(CE_EXACT_MAX_STEPS as u64) {
            m.map4k(0x2_0000_0000 + i * 0x1000, 0x1000);
        }
        let end = 0x2_0000_0000 + (CE_EXACT_MAX_STEPS as u64 + 1) * 0x1000;
        assert_eq!(run(&mut m, &[(0x2_0000_0000, end)], 8).0, ResolveStatus::TooBig);
    }

    #[test]
    fn system_memory_and_other_slices_add_nothing() {
        let mut m = Mirror::default();
        m.map4k(0x6040_0000, 0);
        let pt = 0xa_0000_0000 + ((0x6040_0000u64 >> 21) << 12);
        m.set(4, pt, 0, (0x1234 << 8) | 0b101); // SYS_COH
        m.set(4, pt, 1, (0x5 << 8) | 1); // VRAM below the slice
        m.set(4, pt, 2, (((SLICE.base + SLICE.size) >> 12) << 8) | 1); // just above it
        assert_eq!(run(&mut m, &[(0x6040_0000, 0x6040_3000)], 8), (ResolveStatus::Ok, Vec::new()));
    }
}

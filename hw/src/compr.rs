//! Optional pass-through of the guest's video-memory compression (GA102/AD10x page tables).
//!
//! With raw-mode compression tags (`bUseRawModeComptaglineAllocation`) the card keeps the tags
//! itself, by physical address (`kgmmuFieldSetKindCompTags`: "In raw mode or when SR-IOV is
//! enabled, HW handles compression tags"). So a compressible kind stays correct when the frame is
//! moved into the VM's slice, as long as every mapping of the page uses the guest's kind.
//! The address, aperture and permission bits always come from the checked translation, and the
//! tag field is always 1, the value NVIDIA's driver writes in this mode. The guest's own tag
//! value is never used. The kernel module only turns this on if GSP-RM reports raw mode.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

static ON: AtomicBool = AtomicBool::new(false);
/// Leaves that kept a compressible kind: \[4 KiB, 64 KiB, 2 MiB\].
static KEPT: [AtomicU64; 3] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];

const KIND_SHIFT: u32 = 56;
const COMPTAG_SHIFT: u32 = 36; // NV_MMU_VER2_PTE_COMPTAGLINE 55:36
const COMPTAG_MASK: u64 = 0x000f_ffffu64 << COMPTAG_SHIFT;

/// Turn pass-through on or off. Takes effect for page tables mirrored from now on.
pub fn set_enabled(on: bool) {
    ON.store(on, Ordering::Relaxed);
}

/// Is pass-through on?
#[must_use]
pub fn enabled() -> bool {
    ON.load(Ordering::Relaxed)
}

/// Number of leaves that kept a compressible kind, by page size (0: 4 KiB, 1: 64 KiB, 2: 2 MiB).
#[must_use]
pub fn kept(size_idx: usize) -> u64 {
    KEPT.get(size_idx).map_or(0, |c| c.load(Ordering::Relaxed))
}

/// Put the guest's compressible kind (0x08..=0x0e) back on a translated leaf, with tag line 1.
#[must_use]
pub fn restore_kind(on: bool, gpte: u64, hpte: u64) -> u64 {
    let kind = gpte >> KIND_SHIFT;
    if !on || hpte & 1 == 0 || (hpte >> 1) & 3 != 0 || !(0x08..=0x0e).contains(&kind) {
        return hpte;
    }
    (hpte & !((0xffu64 << KIND_SHIFT) | COMPTAG_MASK)) | (kind << KIND_SHIFT) | (1u64 << COMPTAG_SHIFT)
}

/// `restore_kind` with the live switch and the counters.
#[must_use]
pub fn vid_leaf(gpte: u64, hpte: u64, leaf_bytes: u64) -> u64 {
    let out = restore_kind(enabled(), gpte, hpte);
    if out != hpte {
        let i = match leaf_bytes {
            0x1000 => 0usize,
            0x1_0000 => 1,
            _ => 2,
        };
        if let Some(c) = KEPT.get(i) {
            c.fetch_add(1, Ordering::Relaxed);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_only_compressible_video_leaves() {
        let host = |k: u64| 1u64 | (0x12_3450 << 8) | 0x40 | (k << 56);
        let guest = |k: u64| 1u64 | (0x3450 << 8) | (0xa_bcdeu64 << 36) | (k << 56);
        for k in 0..=0xffu64 {
            let h = host(if k <= 6 { k } else { 6 });
            let r = restore_kind(true, guest(k), h);
            if (8..=0xe).contains(&k) {
                assert_eq!(r >> 56, k);
                assert_eq!((r >> 36) & 0xf_ffff, 1);
                assert_eq!(r & 0xf_ffff_ffff, h & 0xf_ffff_ffff); // address, aperture, read-only untouched
            } else {
                assert_eq!(r, h);
            }
            assert_eq!(restore_kind(false, guest(k), h), h);
        }
        assert_eq!(restore_kind(true, guest(8), 0), 0); // refused leaf stays refused
        let sys = 1u64 | (2 << 1) | (0x55 << 8) | (6 << 56);
        assert_eq!(restore_kind(true, guest(8), sys), sys); // system memory is never compressed
    }
}

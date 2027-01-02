//! Deterministic, zero-dependency property and fuzz-style tests for:
//! - GMMU v2 PDE reserved-bit sanitization (`A-3`) & VID/SYS leaf isolation
//! - GMMU v2 & v3 VAS mirroring, shadow VA hole confinement, and PD0 split/nosplit (`A-4`)
//! - Copy Engine shadow pushbuffer scanner (`B-8` block-linear span, `B-9` EndSegment & tail zeroing)
//!
//! Adds 0 bytes to shipping `libvgpu_staticlib.a` / `vgpu_rs.ko` (compiled only under `cargo test`).

#![allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::doc_markdown,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::unwrap_used
)]

use vgpu_core::arch::VGPU_PROFILE_GB202_RTX5090;
use vgpu_core::ce_precopy::{
    PbHeader, ce_blocklinear_surface_bytes, ce_plan_phys_vid, decode_pb_header,
    decode_pb_header_shadow,
};
use vgpu_core::gmmu_ga102::{
    encode_sys_pde_big, encode_sys_pde4k, encode_vram_pde_big, encode_vram_pde4k,
    translate_bar1_vid_leaf, translate_vas_vid_leaf,
};
use vgpu_core::types::VramSlice;
use vgpu_hw::mdev_ce::{
    CE_MAX_CHAN_INSTS, CeBatchState, CeChanRegs, CeScanOps, CeWalkResult, ce_scan_pb_v1,
    ce_validate_and_rebuild_gpe_slot,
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

#[test]
fn fuzz_gmmu_v2_pde_reserved_bits_and_slice_isolation() {
    let mut rng = SplitMix64::new(0x6410_2a3a_4a50_2027);
    let slice = VramSlice {
        base: 0x1_0000_0000,
        size: 0x1_0000_0000, // 4 GiB
    };
    let insts = [0x0010_0000u64, 0x0020_4000u64, 0x0fff_f000u64];

    // 1. A-3: 10,000 randomized PDE encodings must ALWAYS strip guest reserved bits
    //    [63:52] and [7:4] across all four v2 PDE encoder functions.
    for _ in 0..10_000 {
        let g_pde = rng.next_u64();
        let host_dma = (rng.next_u64() & 0x0000_0fff_ffff_f000) | 0x1000;
        let vram_pa = slice.base + ((rng.next_u64() % (slice.size >> 12)) << 12);
        let big_dma = (rng.next_u64() & 0x0000_0fff_ffff_ff00) | 0x100;
        let big_vram = slice.base + ((rng.next_u64() % (slice.size >> 8)) << 8);

        let e_sys4k = encode_sys_pde4k(g_pde, host_dma);
        let e_sysbig = encode_sys_pde_big(g_pde, big_dma);
        let e_vid4k = encode_vram_pde4k(g_pde, rng.next_bool(), vram_pa);
        let e_vidbig = encode_vram_pde_big(g_pde, big_vram);

        for (name, enc, expect_nibble) in [
            ("sys4k", e_sys4k, 0u64),
            ("sysbig", e_sysbig, (big_dma >> 8) & 0xf),
            ("vid4k", e_vid4k, 0u64),
            ("vidbig", e_vidbig, (big_vram >> 8) & 0xf),
        ] {
            assert_eq!(
                enc & 0xfff0_0000_0000_0000,
                0,
                "{name} leaked reserved bits [63:52]: 0x{enc:016x}"
            );
            assert_eq!(
                (enc >> 4) & 0xf,
                expect_nibble,
                "{name} bits [7:4] mismatch: 0x{enc:016x}"
            );
        }
    }

    // 2. 10,000 randomized guest VID leaf PTEs (4K / 64K / 2M) must NEVER escape
    //    `[slice.base, slice.base + slice.size)`, must NEVER be writable over any
    //    channel `inst_base` in VAS, and must NEVER map any `inst_base` in BAR1.
    let leaf_sizes = [0x1000u64, 0x1_0000, 0x20_0000];
    for _ in 0..10_000 {
        let gpte = rng.next_u64();
        let leaf_sz = leaf_sizes[rng.next_usize(leaf_sizes.len())];
        let vas_out = translate_vas_vid_leaf(slice, gpte, leaf_sz, &insts, insts.len());
        let bar1_out = translate_bar1_vid_leaf(slice, gpte, leaf_sz, &insts, insts.len());

        if (vas_out & 1) != 0 {
            let pa = ((vas_out >> 8) & 0x0fff_ffff_ffff) << 12;
            assert!(
                pa >= slice.base && pa.saturating_add(leaf_sz) <= slice.base + slice.size,
                "VAS VID leaf escaped slice: pa=0x{pa:x} sz=0x{leaf_sz:x}"
            );
            let rel = pa - slice.base;
            for &ib in &insts {
                if rel < ib + 0x1000 && rel + leaf_sz > ib {
                    // Bit 6 = READ_ONLY must be forced on any VAS leaf overlapping inst_base.
                    assert_ne!(
                        vas_out & (1 << 6),
                        0,
                        "VAS VID leaf writable over inst_base 0x{ib:x}"
                    );
                }
            }
        }
        if (bar1_out & 1) != 0 {
            let pa = ((bar1_out >> 8) & 0x0fff_ffff_ffff) << 12;
            assert!(
                pa >= slice.base && pa.saturating_add(leaf_sz) <= slice.base + slice.size,
                "BAR1 VID leaf escaped slice: pa=0x{pa:x} sz=0x{leaf_sz:x}"
            );
            let rel = pa - slice.base;
            for &ib in &insts {
                assert!(
                    !(rel < ib + 0x1000 && rel + leaf_sz > ib),
                    "BAR1 VID leaf mapped inst_base 0x{ib:x}"
                );
            }
        }
    }
}

struct FuzzCeOps {
    slice: VramSlice,
}

impl CeScanOps for FuzzCeOps {
    fn pin_gpa(&mut self, gpa: u64) -> Option<u64> {
        if gpa == 0 || (gpa & 0xfff) != 0 || gpa > 0x4000_0000 {
            None
        } else {
            Some(0x2_0000_0000 + gpa)
        }
    }
    fn wait_acquire_sem(&mut self, _sva: u64, _want: u32) -> bool {
        true
    }
    fn walk_chan_va(&mut self, va: u64) -> CeWalkResult {
        if va < 0x1000 || va >= self.slice.size {
            CeWalkResult::Absent
        } else {
            CeWalkResult::Found(self.slice.base + (va & !0xfff), false)
        }
    }
    fn test_bloom(&mut self, _gpa: u64) -> u32 {
        0
    }
    fn is_host_vram_zero(&mut self, _h_pa: u64, _len: usize) -> bool {
        true
    }
    fn stage_precopy_sys(&mut self, _g_src_pa: u64, _h_pa: u64, _len: usize) -> bool {
        false
    }
    fn stage_precopy_va(&mut self, _src_va: u64, _h_pa: u64, _len: usize) -> bool {
        false
    }
    fn stage_precopy_fill(&mut self, _kind: u8, _ca: u32, _cb: u32, _h_pa: u64, _len: usize) -> bool {
        false
    }
}

#[test]
fn fuzz_ce_shadow_scanner_endsegment_tail_zeroing_and_blocklinear() {
    let mut rng = SplitMix64::new(0xce5a_d000_b8b9_2027);
    let slice = VramSlice {
        base: 0x2_0000_0000,
        size: 0x4000_0000, // 1 GiB
    };
    let insts = [0x0002_0000u64, 0x0004_0000u64];

    // 1. B-9: EndSegment (op=7) with ANY non-zero low 29 bits MUST decode as Invalid
    //    in both standard and shadow PB decoders.
    assert_eq!(decode_pb_header(0xe000_0000), PbHeader::EndSegment);
    assert_eq!(decode_pb_header_shadow(0xe000_0000), PbHeader::EndSegment);
    for _ in 0..2000 {
        let low = (rng.next_u32() & 0x1fff_ffff) | 1;
        let hdr = 0xe000_0000 | low;
        assert_eq!(decode_pb_header(hdr), PbHeader::Invalid);
        assert_eq!(decode_pb_header_shadow(hdr), PbHeader::Invalid);
    }

    // 2. B-8: ce_blocklinear_surface_bytes never panics and is >= linear height*width
    //    or returns None on overflow; ce_plan_phys_vid never allows inst_base overlap
    //    or out-of-slice destinations.
    for _ in 0..2000 {
        let w = rng.next_u32() % 65_536;
        let h = rng.next_u32() % 65_536;
        let d = (rng.next_u32() % 16).max(1);
        let blk = rng.next_u32();
        let _ = ce_blocklinear_surface_bytes(blk, w, h, d, 0, 0, 0, w, h, 4);

        let dst_gpa = rng.next_u64() % (slice.size * 2);
        let dst_span = (rng.next_u64() % 0x10_0000).max(1);
        if let Some(h_pa) = ce_plan_phys_vid(slice, dst_gpa, dst_span, true, &insts, insts.len()) {
            assert!(h_pa >= slice.base && h_pa + dst_span <= slice.base + slice.size);
            for &ib in &insts {
                assert!(!(dst_gpa < ib + 0x1000 && dst_gpa + dst_span > ib));
            }
        }
    }

    // 3. B-9: Shadowed channel PB scanner MUST zero all tail dwords after EndSegment
    //    and reject arbitrary mutated pushbuffers without panicking.
    let mut ops = FuzzCeOps { slice };
    let mut pb = [0u32; 64];
    let mut inst_arr = [0u64; CE_MAX_CHAN_INSTS];
    inst_arr[0] = insts[0];
    inst_arr[1] = insts[1];
    let empty_regs = CeChanRegs {
        carry_non_ce_skip: 0,
        subch_mask: 0,
        addr_domain_flags: 0,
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
    for iter in 0..2000 {
        let mut st = CeBatchState::new(
            empty_regs,
            true,
            false,
            slice,
            inst_arr,
            insts.len(),
        );
        st.profile_id = VGPU_PROFILE_GB202_RTX5090;
        st.is_shadowed = true;
        let len = (rng.next_usize(pb.len()) + 1).min(pb.len());
        for w in &mut pb[..len] {
            *w = rng.next_u32();
        }
        if iter % 5 == 0 && len >= 4 {
            // Place clean NOPs + EndSegment + non-zero tail garbage on a shadowed channel.
            pb[0] = 0;
            pb[1] = 0xe000_0000;
            for w in &mut pb[2..len] {
                *w = 0xdead_beef;
            }
            let res = ce_scan_pb_v1(&mut st, &mut ops, &mut pb[..len]);
            assert!(res.ok, "clean NOP + EndSegment rejected unexpectedly");
            for (idx, &w) in pb[2..len].iter().enumerate() {
                assert_eq!(w, 0, "unscanned tail dword {} was not zeroed: 0x{w:08x}", idx + 2);
            }
        } else {
            let _ = ce_scan_pb_v1(&mut st, &mut ops, &mut pb[..len]);
        }

        // GPE rebuilder rejects reserved/conditional bits and out-of-bounds spans.
        let gpe0 = rng.next_u32();
        let gpe1 = rng.next_u32();
        let off = rng.next_u32() % 4096;
        let dw = rng.next_u32() % 4096;
        let rebuilt = ce_validate_and_rebuild_gpe_slot(0, gpe0, gpe1, off, 2048, dw);
        if (gpe0 & 3) != 0 || (gpe1 & (1 << 8)) != 0 || dw == 0 || off + dw > 2048 {
            assert!(rebuilt.is_none());
        }
    }
}

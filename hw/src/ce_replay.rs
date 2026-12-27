//! Test-only offline replay of refused CE pushbuffer segments.
//!
//! Paste the kernel log hex dump of a refused segment (lines like
//! `vgpu_rs: REFUSED seen  00000040: 02000001 2005e017 ...`) and run it through
//! the real [`ce_scan_pb_v1`] with permissive host ops. The header trace walks
//! the segment with the scanner's own decoders (`decode_pb_header_shadow` /
//! `decode_pb_header`) and the same consumption rules, so it matches the scan.
//!
//! Replay any dump (no GPU, VM or network needed):
//!
//! ```text
//! CE_REPLAY_FILE=/path/to/dump.txt nice cargo test -p vgpu-hw --lib --offline \
//!     ce_replay::tests::replay_file -- --nocapture
//! ```
//!
//! Without `CE_REPLAY_FILE`, `hw/tests/fixtures/ce_replay_input.txt` is used if
//! it exists (untracked paste file). The dump is replayed twice: as a
//! non-shadowed channel (graphics/compute, legacy-tolerant decoder) and as a
//! shadowed physical-CE channel (strict decoder). Set `CE_REPLAY_SHADOWED=0`
//! or `=1` to print only one of them.

extern crate std;

use std::format;
use std::string::String;
use std::vec::Vec;

use vgpu_core::ce_precopy::{PbHeader, decode_pb_header, decode_pb_header_shadow};
use vgpu_core::types::VramSlice;

use crate::mdev_ce::{
    CE_MAX_CHAN_INSTS, CeBatchState, CeChanRegs, CeFailReason, CeScanOps,
    CeWalkResult, ce_scan_pb_v1,
};

/// Parse kernel-log hex dump text into dwords.
///
/// Each useful line holds a byte offset token `XXXXXXXX:` followed by up to 8
/// eight-digit hex words; anything before the offset (log prefix, timestamp,
/// truncated `u_rs: REFUSED seen`) is ignored. Lines are ordered by offset,
/// duplicates dropped, and parsing stops at the first gap.
pub fn parse_dump(text: &str) -> Vec<u32> {
    let mut lines: Vec<(u64, Vec<u32>)> = Vec::new();
    for line in text.lines() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        let Some(pos) = toks.iter().position(|t| {
            t.len() >= 5
                && t.ends_with(':')
                && t.trim_end_matches(':').chars().all(|c| c.is_ascii_hexdigit())
        }) else {
            continue;
        };
        let Some(off_tok) = toks.get(pos) else { continue };
        let Ok(off) = u64::from_str_radix(off_tok.trim_end_matches(':'), 16) else {
            continue;
        };
        let mut words = Vec::new();
        for t in toks.iter().skip(pos.saturating_add(1)) {
            if t.len() != 8 || !t.chars().all(|c| c.is_ascii_hexdigit()) {
                break;
            }
            match u32::from_str_radix(t, 16) {
                Ok(w) => words.push(w),
                Err(_) => break,
            }
        }
        if !words.is_empty() {
            lines.push((off, words));
        }
    }
    lines.sort_by_key(|(off, _)| *off);
    let mut out = Vec::new();
    let mut expect: Option<u64> = None;
    for (off, words) in lines {
        match expect {
            Some(e) if off < e => continue,
            Some(e) if off > e => break,
            _ => {}
        }
        let n = u64::try_from(words.len()).unwrap_or(0);
        expect = Some(off.saturating_add(n.saturating_mul(4)));
        out.extend(words);
    }
    out
}

/// One decoded header in the walk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceEntry {
    pub idx: usize,
    pub raw: u32,
    pub kind: &'static str,
    pub subch: u8,
    pub meth: u32,
    pub count: u32,
    /// Data words consumed after the header (may exceed what is left).
    pub consumed: usize,
}

impl TraceEntry {
    pub fn line(&self) -> String {
        format!(
            "[{:5}] {:08x} {:<12} subch={} meth=0x{:04x} count={:<4} consumed={}",
            self.idx, self.raw, self.kind, self.subch, self.meth, self.count, self.consumed
        )
    }
}

#[derive(Debug, Clone)]
pub struct ReplayResult {
    pub ok: bool,
    pub dirty: bool,
    pub fail_reason: CeFailReason,
    pub fail_word0: u64,
    pub fail_word1: u64,
    pub dwords: usize,
    pub trace: Vec<TraceEntry>,
    /// Header index that failed to decode (`Invalid`), END index, or `None`.
    pub walk_stop: Option<usize>,
    /// Walk ran past the end (last run's count exceeds the remaining words).
    pub walk_truncated: bool,
}

/// Header walk mirroring `ce_scan_pb_v1`'s control flow (decoder choice, the
/// shadowed `SUB_DEV_MASK` rewrite, run consumption). It does not evaluate
/// method semantics, so it keeps going where the scanner may stop on a method.
pub fn header_trace(pb: &[u32], shadowed: bool) -> (Vec<TraceEntry>, Option<usize>, bool) {
    let mut out = Vec::new();
    let mut i = 0usize;
    while let Some(&hdr) = pb.get(i) {
        let idx = i;
        i = i.saturating_add(1);
        let mut e = TraceEntry { idx, raw: hdr, kind: "", subch: 0, meth: 0, count: 0, consumed: 0 };
        if shadowed && matches!(hdr, 0x0001_fff0u32 | 0x0002_fff0u32 | 0x0003_0000u32) {
            e.kind = "SUBDEV->NOP";
            out.push(e);
            continue;
        }
        let d = if shadowed { decode_pb_header_shadow(hdr) } else { decode_pb_header(hdr) };
        match d {
            PbHeader::EndSegment => {
                e.kind = "END";
                out.push(e);
                return (out, Some(idx), false);
            }
            PbHeader::Nop => e.kind = "NOP",
            PbHeader::SubdevMask => {
                e.kind = "GRP0_SUBDEV";
                if shadowed {
                    out.push(e);
                    return (out, Some(idx), false);
                }
            }
            PbHeader::Invalid => {
                e.kind = "INVALID";
                out.push(e);
                return (out, Some(idx), false);
            }
            PbHeader::Immd { subch, meth, val } => {
                e.kind = "IMMD";
                e.subch = subch;
                e.meth = meth;
                e.count = val;
            }
            PbHeader::Run { op, subch, meth, count } => {
                e.kind = match op {
                    0 => "INC_OLD",
                    1 => "INC",
                    2 => "NON_INC_OLD",
                    3 => "NON_INC",
                    5 => "ONE_INC",
                    _ => "RUN?",
                };
                e.subch = subch;
                e.meth = meth;
                e.count = count;
                e.consumed = usize::try_from(count).unwrap_or(usize::MAX);
                let end = i.saturating_add(e.consumed);
                out.push(e);
                if end > pb.len() {
                    return (out, None, true);
                }
                i = end;
                continue;
            }
        }
        out.push(e);
    }
    (out, None, false)
}

/// Host ops that never get in the way: identity pin, every ACQUIRE satisfied,
/// every VA walk absent, no bloom hits, staging always succeeds.
pub struct PermissiveOps;

impl CeScanOps for PermissiveOps {
    fn pin_gpa(&mut self, gpa: u64) -> Option<u64> {
        Some(gpa)
    }
    fn wait_acquire_sem(&mut self, _sva: u64, _want: u32) -> bool {
        true
    }
    fn walk_chan_va(&mut self, _va: u64) -> CeWalkResult {
        CeWalkResult::Absent
    }
    fn test_bloom(&mut self, _gpa: u64) -> u32 {
        0
    }
    fn is_host_vram_zero(&mut self, _h_pa: u64, _len: usize) -> bool {
        true
    }
    fn stage_precopy_sys(&mut self, _g: u64, _h: u64, _len: usize) -> bool {
        true
    }
    fn stage_precopy_va(&mut self, _v: u64, _h: u64, _len: usize) -> bool {
        true
    }
    fn stage_precopy_fill(&mut self, _k: u8, _ca: u32, _cb: u32, _h: u64, _len: usize) -> bool {
        true
    }
}


/// Channel registers as the existing `mdev_ce` unit tests set them up (CE on subch 4).
pub fn replay_regs() -> CeChanRegs {
    CeChanRegs {
        carry_non_ce_skip: 0,
        subch_mask: 1 << 4,
        addr_domain_flags: 0,
        src_pm: 1,
        dst_pm: 0,
        in_hi: 0,
        in_lo: 0,
        out_hi: 0,
        out_lo: 0,
        pitch_in: 0,
        pitch_out: 0,
        line_len: 16,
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
        dst_origin_x: 0,
        dst_origin_y: 0,
        src_origin_x: 0,
        src_origin_y: 0,
    }
}

/// Scan `words` with the real scanner (GA102 RTX 3090 profile) and trace headers.
pub fn replay_words(words: &[u32], shadowed: bool) -> ReplayResult {
    let mut st = CeBatchState::new(
        replay_regs(),
        true,
        false,
        VramSlice { base: 0x1000_0000, size: 0x1000_0000 },
        [0; CE_MAX_CHAN_INSTS],
        0,
    );
    st.is_shadowed = shadowed;
    st.profile_id = vgpu_core::arch::VGPU_PROFILE_GA102_RTX3090;
    let mut pb = words.to_vec();
    let r = ce_scan_pb_v1(&mut st, &mut PermissiveOps, &mut pb);
    let (trace, walk_stop, walk_truncated) = header_trace(words, shadowed);
    ReplayResult {
        ok: r.ok,
        dirty: r.dirty,
        fail_reason: st.fail_reason,
        fail_word0: st.fail_word0,
        fail_word1: st.fail_word1,
        dwords: words.len(),
        trace,
        walk_stop,
        walk_truncated,
    }
}

pub fn replay_text(text: &str, shadowed: bool) -> ReplayResult {
    replay_words(&parse_dump(text), shadowed)
}

pub fn print_report(r: &ReplayResult) {
    std::println!(
        "dwords={} ok={} dirty={} fail={:?} w0=0x{:x} w1=0x{:x} ({}) walk_stop={:?} walk_truncated={}",
        r.dwords,
        r.ok,
        r.dirty,
        r.fail_reason,
        r.fail_word0,
        r.fail_word1,
        r.fail_word1,
        r.walk_stop,
        r.walk_truncated
    );
    for e in &r.trace {
        std::println!("{}", e.line());
    }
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
    use super::*;

    const FIXTURE_A: &str = include_str!("../tests/fixtures/ce_refused_a.txt");
    const FIXTURE_B: &str = include_str!("../tests/fixtures/ce_refused_b_vertex.txt");

    #[test]
    fn parse_tolerates_prefixes_order_and_gaps() {
        let t = "junk line\n\
                 [  12.5] kernel: vgpu_rs: REFUSED seen  00000020: 00000003 00000004\n\
                 u_rs: REFUSED seen  00000000: 00000001 00000002 00000005 00000006 00000007 00000008 00000009 0000000a\n\
                 00000000: 00000001 00000002 00000005 00000006 00000007 00000008 00000009 0000000a\n\
                 00000060: deadbeef\n";
        let w = parse_dump(t);
        assert_eq!(w, [1, 2, 5, 6, 7, 8, 9, 10, 3, 4]);
    }

    #[test]
    fn decode_one_inc_a0090e70() {
        assert_eq!(
            decode_pb_header_shadow(0xa009_0e70),
            PbHeader::Run { op: 5, subch: 0, meth: 0x39c0, count: 9 }
        );
        assert_eq!(decode_pb_header(0xa009_0e70), decode_pb_header_shadow(0xa009_0e70));
    }

    /// Non-shadowed (graphics channel, 3D on subch 0) reproduces the kernel's
    /// refusal exactly: InvalidHeader on 0x4b3b2b1b at index 41 (w1 = idx + 1).
    /// The ONE_INC at 29 eats 9 words, so 39 (0x048a0000) is read as a header
    /// (legacy GRP0 SUB_DEV_MASK, skipped when not shadowed), 40 is NOP and 41
    /// (op 2, tert 3) is invalid.
    #[test]
    fn fixture_a_refused_segment() {
        let r = replay_text(FIXTURE_A, false);
        print_report(&r);
        assert_eq!(r.dwords, 96);
        assert!(!r.ok);
        assert_eq!(r.fail_reason, CeFailReason::InvalidHeader);
        assert_eq!((r.fail_word0, r.fail_word1), (0x4b3b_2b1b, 42));
        assert_eq!(r.walk_stop, Some(41));
        let one_inc = r.trace.iter().find(|e| e.idx == 29).expect("header at 29");
        assert_eq!(
            (one_inc.raw, one_inc.kind, one_inc.subch, one_inc.meth, one_inc.consumed),
            (0xa009_0e70, "ONE_INC", 0, 0x39c0, 9)
        );
        let hdr_idx: Vec<usize> = r.trace.iter().map(|e| e.idx).collect();
        assert_eq!(hdr_idx, [0, 1, 3, 5, 8, 11, 17, 23, 29, 39, 40, 41]);

        // Shadowed (physical-CE) rules stop much earlier: 3D method 0x1330 on
        // subch 0 is not a modeled CE/host method.
        let s = replay_text(FIXTURE_A, true);
        print_report(&s);
        assert!(!s.ok);
        assert_eq!(s.fail_reason, CeFailReason::IllegalMethod);
        assert_eq!((s.fail_word0, s.fail_word1), (0x1330, 0));
    }

    /// Vertex floats: 0xbf800000 decodes as ONE_INC subch 0 meth 0 count 0x1f80,
    /// which overruns the 16-word segment.
    #[test]
    fn fixture_b_vertex_data() {
        for shadowed in [false, true] {
            let r = replay_text(FIXTURE_B, shadowed);
            print_report(&r);
            assert_eq!(r.dwords, 16);
            assert!(!r.ok);
            assert_eq!(r.fail_reason, CeFailReason::TruncatedPb);
            assert_eq!((r.fail_word0, r.fail_word1), (0xbf80_0000, 16));
            assert!(r.walk_truncated);
            let e = r.trace.first().expect("one header");
            assert_eq!((e.kind, e.count), ("ONE_INC", 0x1f80));
        }
    }

    /// Replay a pasted dump: `CE_REPLAY_FILE=<path>` or `hw/tests/fixtures/ce_replay_input.txt`.
    /// Prints the result and trace; never fails on the scan outcome.
    #[test]
    fn replay_file() {
        let path = std::env::var("CE_REPLAY_FILE").unwrap_or_else(|_| {
            format!("{}/tests/fixtures/ce_replay_input.txt", env!("CARGO_MANIFEST_DIR"))
        });
        let Ok(text) = std::fs::read_to_string(&path) else {
            std::println!("ce_replay: no input at {path}; set CE_REPLAY_FILE");
            return;
        };
        let modes: &[bool] = match std::env::var("CE_REPLAY_SHADOWED").as_deref() {
            Ok("0") => &[false],
            Ok("1") => &[true],
            _ => &[false, true],
        };
        for &shadowed in modes {
            std::println!("ce_replay: {path} shadowed={shadowed}");
            print_report(&replay_text(&text, shadowed));
        }
    }
}

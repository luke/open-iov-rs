#![no_main]

use libfuzzer_sys::fuzz_target;
use vgpu_core::arch::{
    VGPU_PROFILE_GA102_RTX3090, VGPU_PROFILE_GB10_DGX_SPARK, VGPU_PROFILE_GB202_RTX5090,
};
use vgpu_core::ce_precopy::{
    PbHeader, ce_blocklinear_surface_bytes, ce_plan_phys_vid, decode_pb_header,
    decode_pb_header_shadow,
};
use vgpu_core::types::VramSlice;
use vgpu_hw::mdev_ce::{
    CE_MAX_CHAN_INSTS, CeBatchState, CeChanRegs, CeScanOps, CeWalkResult, ce_scan_pb_v1,
    ce_validate_and_rebuild_gpe_slot,
};

struct FuzzCeOps {
    slice: VramSlice,
    walk_ok: bool,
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
        if !self.walk_ok
            || va < 0x1000
            || va >= self.slice.size
            || (va >= 0x00ff_e000_0000 && va < 0x0100_0000_0000)
        {
            CeWalkResult::Absent
        } else {
            // Return guest-relative VRAM address (hw/src/mdev_ce.rs adds slice.base).
            CeWalkResult::Found(va & !0xfff, false)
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
    fn stage_precopy_fill(
        &mut self,
        _kind: u8,
        _ca: u32,
        _cb: u32,
        _h_pa: u64,
        _len: usize,
    ) -> bool {
        false
    }
}

fn empty_regs() -> CeChanRegs {
    CeChanRegs {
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
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 20 {
        return;
    }
    let profiles = [
        VGPU_PROFILE_GA102_RTX3090,
        VGPU_PROFILE_GB202_RTX5090,
        VGPU_PROFILE_GB10_DGX_SPARK,
    ];
    let profile_id = profiles[(data[0] as usize) % profiles.len()];
    let walk_ok = (data[1] & 1) == 0;
    let is_shadowed = (data[1] & 2) == 0;

    let slice = VramSlice {
        base: 0x02_0000_0000,
        size: 0x4000_0000, // 1 GiB
    };
    let insts = [0x0002_0000u64, 0x0004_0000u64];

    // 1. B-9 EndSegment hygiene check on arbitrary header words.
    let hdr_word = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    if (hdr_word >> 29) == 7 && (hdr_word & 0x1fff_ffff) != 0 {
        assert_eq!(decode_pb_header(hdr_word), PbHeader::Invalid);
        assert_eq!(decode_pb_header_shadow(hdr_word), PbHeader::Invalid);
    }

    // 2. B-8 Block-linear surface span & phys-vid planning.
    let blk_sz = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
    let w = u32::from(data[12]) * 16;
    let h = u32::from(data[13]) * 16;
    let d = u32::from(data[14]).max(1);
    let _ = ce_blocklinear_surface_bytes(blk_sz, w, h, d, 0, 0, 0, w, h, 4);

    let dst_gpa = u64::from(u32::from_le_bytes([data[12], data[13], data[14], data[15]]));
    let dst_span = u64::from(u16::from_le_bytes([data[16], data[17]])).max(1);
    if let Some(h_pa) = ce_plan_phys_vid(slice, dst_gpa, dst_span, true, &insts, insts.len()) {
        assert!(h_pa >= slice.base && h_pa + dst_span <= slice.base + slice.size);
        for &ib in &insts {
            assert!(!(dst_gpa < ib + 0x1000 && dst_gpa + dst_span > ib));
        }
    }

    // 3. GPE rebuilder rejects reserved/conditional bits and out-of-bounds spans.
    let gpe0 = hdr_word;
    let gpe1 = blk_sz;
    let off = u32::from(data[18]) * 16;
    let dw = u32::from(data[19]) * 16;
    let rebuilt = ce_validate_and_rebuild_gpe_slot(0, gpe0, gpe1, off, 2048, dw);
    if (gpe0 & 3) != 0 || (gpe1 & (1 << 8)) != 0 || dw == 0 || off + dw > 2048 {
        assert!(rebuilt.is_none());
    }

    // 4. Scan arbitrary pushbuffer dword stream through ce_scan_pb_v1.
    let dw_bytes = &data[20..data.len().min(20 + 128 * 4)];
    let ndw = dw_bytes.len() / 4;
    if ndw == 0 {
        return;
    }
    let mut pb = vec![0u32; ndw];
    for i in 0..ndw {
        pb[i] = u32::from_le_bytes([
            dw_bytes[i * 4],
            dw_bytes[i * 4 + 1],
            dw_bytes[i * 4 + 2],
            dw_bytes[i * 4 + 3],
        ]);
    }
    let mut inst_arr = [0u64; CE_MAX_CHAN_INSTS];
    inst_arr[0] = insts[0];
    inst_arr[1] = insts[1];
    let mut st = CeBatchState::new(empty_regs(), true, false, slice, inst_arr, insts.len());
    st.profile_id = profile_id;
    st.is_shadowed = is_shadowed;
    let mut ops = FuzzCeOps { slice, walk_ok };
    let _ = ce_scan_pb_v1(&mut st, &mut ops, &mut pb);
});

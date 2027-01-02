#![no_main]

use libfuzzer_sys::fuzz_target;
use vgpu_core::gmmu_ga102::{
    encode_sys_pde_big, encode_sys_pde4k, encode_vram_pde_big, encode_vram_pde4k,
    translate_bar1_vid_leaf, translate_vas_vid_leaf,
};
use vgpu_core::gmmu_v3::{
    V3_PTE_PCF_RO_BIT, V3_VID_ADDR_MASK, decode_v3_leaf, decode_v3_pde, v3_encode_sys_pde_big,
    v3_encode_sys_pde4k, v3_encode_vram_pde_big, v3_encode_vram_pde4k,
    v3_translate_bar1_vid_leaf, v3_translate_vas_vid_leaf,
};
use vgpu_core::types::VramSlice;

fuzz_target!(|data: &[u8]| {
    if data.len() < 32 {
        return;
    }
    let slice = VramSlice {
        base: 0x0100_0000,
        size: 0x1_0000_0000, // 4 GiB
    };
    let insts = [0x0010_0000u64, 0x0020_4000u64, 0x0fff_f000u64];

    let g_pde = u64::from_le_bytes(data[0..8].try_into().unwrap());
    let g_pte = u64::from_le_bytes(data[8..16].try_into().unwrap());
    let raw_addr = u64::from_le_bytes(data[16..24].try_into().unwrap());
    let selector = data[24];
    let leaf_sizes = [0x1000u64, 0x1_0000, 0x20_0000];
    let leaf_sz = leaf_sizes[(selector as usize) % leaf_sizes.len()];

    // 1. GMMU v2 PDE encoders must NEVER leak guest reserved bits [63:52] or [7:4] (A-3).
    let host_dma = (raw_addr & 0x0000_0fff_ffff_f000) | 0x1000;
    let vram_pa = slice.base + ((raw_addr % (slice.size >> 12)) << 12);
    let big_dma = (raw_addr & 0x0000_0fff_ffff_ff00) | 0x100;
    let big_vram = slice.base + ((raw_addr % (slice.size >> 8)) << 8);

    let e_sys4k = encode_sys_pde4k(g_pde, host_dma);
    let e_sysbig = encode_sys_pde_big(g_pde, big_dma);
    let e_vid4k = encode_vram_pde4k(g_pde, (selector & 1) != 0, vram_pa);
    let e_vidbig = encode_vram_pde_big(g_pde, big_vram);

    assert_eq!(e_sys4k & 0xfff0_0000_0000_00f0, 0);
    assert_eq!(e_vid4k & 0xfff0_0000_0000_00f0, 0);
    assert_eq!(e_sysbig & 0xfff0_0000_0000_0000, 0);
    assert_eq!((e_sysbig >> 4) & 0xf, (big_dma >> 8) & 0xf);
    assert_eq!(e_vidbig & 0xfff0_0000_0000_0000, 0);
    assert_eq!((e_vidbig >> 4) & 0xf, (big_vram >> 8) & 0xf);

    // 2. GMMU v2 VAS & BAR1 leaf translation must confine VID leaves strictly to slice
    //    and protect full 4 KiB channel instance blocks (A-1).
    let vas2 = translate_vas_vid_leaf(slice, g_pte, leaf_sz, &insts, insts.len());
    let bar1_2 = translate_bar1_vid_leaf(slice, g_pte, leaf_sz, &insts, insts.len());
    if (vas2 & 1) != 0 {
        let pa = ((vas2 >> 8) & 0x0fff_ffff_ffff) << 12;
        assert!(pa >= slice.base && pa.saturating_add(leaf_sz) <= slice.base + slice.size);
        let rel = pa - slice.base;
        for &ib in &insts {
            if rel < ib + 0x1000 && rel + leaf_sz > ib {
                assert_ne!(vas2 & (1 << 6), 0, "VAS v2 leaf writable over inst_base");
            }
        }
    }
    if (bar1_2 & 1) != 0 {
        let pa = ((bar1_2 >> 8) & 0x0fff_ffff_ffff) << 12;
        assert!(pa >= slice.base && pa.saturating_add(leaf_sz) <= slice.base + slice.size);
        let rel = pa - slice.base;
        for &ib in &insts {
            assert!(
                !(rel < ib + 0x1000 && rel + leaf_sz > ib),
                "BAR1 v2 mapped inst_base"
            );
        }
    }

    // 3. GMMU v3 PDE decode/encode & leaf translation invariants.
    let _ = decode_v3_pde(g_pde, (selector & 2) != 0);
    let _ = decode_v3_leaf(g_pte);
    let _ = v3_encode_sys_pde4k(host_dma);
    let _ = v3_encode_sys_pde_big(big_dma);
    let _ = v3_encode_vram_pde4k(vram_pa);
    let _ = v3_encode_vram_pde_big(big_vram);

    let vas3 = v3_translate_vas_vid_leaf(slice, g_pte, leaf_sz, &insts, insts.len());
    let bar1_3 = v3_translate_bar1_vid_leaf(slice, g_pte, leaf_sz, &insts, insts.len());
    if (vas3 & 1) != 0 {
        let pa = vas3 & V3_VID_ADDR_MASK;
        assert!(pa >= slice.base && pa.saturating_add(leaf_sz) <= slice.base + slice.size);
        let rel = pa - slice.base;
        for &ib in &insts {
            if rel < ib + 0x1000 && rel + leaf_sz > ib {
                assert_ne!(
                    vas3 & V3_PTE_PCF_RO_BIT,
                    0,
                    "VAS v3 leaf writable over inst_base"
                );
            }
        }
    }
    if (bar1_3 & 1) != 0 {
        let pa = bar1_3 & V3_VID_ADDR_MASK;
        assert!(pa >= slice.base && pa.saturating_add(leaf_sz) <= slice.base + slice.size);
        let rel = pa - slice.base;
        for &ib in &insts {
            assert!(
                !(rel < ib + 0x1000 && rel + leaf_sz > ib),
                "BAR1 v3 mapped inst_base"
            );
        }
    }
});

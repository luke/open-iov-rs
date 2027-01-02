# Phase 3 Security Verification: KASAN/Lockdep Live Soak, Coverage-Guided Fuzzing & C-TCB Migration

This report records the Phase 3 defensive security and verification campaign executed on `open-iov-rs` (closing issues **#115**, **#116**, and **#117**):

1. **#115 — Live 2-VM RTX 5090 (`GB202`) KASAN + Lockdep Sanitizer Soak** (real `CONFIG_KASAN=y` + `CONFIG_KASAN_VMALLOC=y` + `CONFIG_PROVE_LOCKING=y` + `CONFIG_DEBUG_LOCKDEP=y` + `CONFIG_DEBUG_ATOMIC_SLEEP=y` Linux `7.0.14` kernel).
2. **#116 — Control-Plane C-TCB Shrink (`PendingInstState` & `DmaUnmapEscDecision`)** migrated into Verus-verified Rust (`core/src/rpc_ctrl.rs`), Kani-proved FFI (`ffi/src/tcb_ffi.rs`), and `panic-never` `TCB_SYMS`.
3. **#117 — Isolated Coverage-Guided `cargo-fuzz` + AddressSanitizer Suite** (`fuzz/`, excluded from workspace, **0 bytes** in shipping `vgpu_rs.ko` / `vgpu-rs-coord`).

---

## 1. Live 2-VM RTX 5090 (`GB202`) KASAN + Lockdep Verification (#115)

To validate `kmod/` C memory safety, slab/vmalloc bounds, and canonical lock ordering (`evict_lock → unmap_lock → chan_lock → inst_wr_sem / pt_lock → pin_lock → pdb_lock`) under real hardware stress without disrupting bare-metal Proxmox hosts, we built a sanitizer-instrumented Linux `7.0.14` kernel and KASAN-instrumented `vgpu_rs.ko` (`KCFLAGS="-Werror" W=1`, `make elf-audit` PASS) and ran a disposable nested-KVM L1 hypervisor on `intel5090` with the physical RTX 5090 (`0000:02:00.0`, `GB202`, `32 GiB`, GSP-RM `570.144`) passed through, hosting two L2 Ubuntu guests running unmodified NVIDIA `570.144` drivers.

### Kernel Sanitizer Configuration
- `CONFIG_KASAN=y`, `CONFIG_KASAN_GENERIC=y`, `CONFIG_KASAN_INLINE=y`, `CONFIG_KASAN_VMALLOC=y` (`kasan_kallsyms=181`)
- `CONFIG_PROVE_LOCKING=y`, `CONFIG_DEBUG_LOCKDEP=y`, `CONFIG_DEBUG_ATOMIC_SLEEP=y` (`lockdep_kallsyms=165`)
- `CONFIG_DEBUG_MUTEXES=y`, `CONFIG_DEBUG_SPINLOCK=y`, `CONFIG_SLUB_DEBUG=y`, `CONFIG_DEBUG_LIST=y`, `CONFIG_DEBUG_SG=y`

### Execution Results (RTX 5090 `GB202`, 2× L2 VMs, `570.144`)

| Stage | Workload / Adversarial Scenario | Result |
| :--- | :--- | :---: |
| **Driver Init & Self-Test** | `insmod mdev.ko` + KASAN `vgpu_rs.ko`: `GSP-RM INIT_DONE`, Verus `FbHeap` (`32,270 MiB`, `16,135` zeroed 2 MiB blocks in `1,752 ms`), Phase C BAR1 EPT self-test (`2M+64K+4K`), VFIO-mdev registration | **PASS** |
| **A. Hostile-Guest Red-Team (`live_redteam_suite.sh`)** | 44 hostile RM / `GSP_RM_CONTROL` / `GSP_RM_ALLOC` / `VFIO_DMA_UNMAP` / forged-root probes from VM1 + `vgpu-rs-coord` slowloris flood while sibling VM2 ran continuous CUDA integrity checks | **PASS** (`tested=44, leaked=0`, VM2 `137,447` rounds, `errs=0`) |
| **B. 40 s 2-VM Soak + Mid-Soak `SIGKILL`** | Both L2 VMs running concurrent CUDA integrity loops; abrupt `kill -9` on VM1 QEMU at `t = 15 s` triggering forced VFIO release, DMA unmap, root teardown, and VRAM scrub while VM2 continued uninterrupted | **PASS** (VM2 `387,573` rounds, `errs=0`) |
| **C. Live Evict / Scrub / Resize (`4 GiB → 8 GiB`) / Resume** | `vgpu-rs-coord release` + `request 8192` on VM1: physical scrub of `4,096 MiB` in `236 ms`, relocated to `base=0x200200000` (`gen=3`), rebooted VM1 seeing `8,192 MiB`, both VMs verified with CUDA | **PASS** (VM1 `53,263` rounds, VM2 `42,339` rounds, `errs=0`) |
| **D. Clean Teardown & `rmmod vgpu_rs`** | Clean L2 shutdown, mdev removal (physical scrub `8,192 MiB` in `464 ms`, `4,096 MiB` in `228 ms`), `rmmod vgpu_rs` (`M3.1 GB202 teardown CLEAN`, `WPR2_HI=0x0`, `state=6`) | **PASS** |
| **E. Full Kernel Sanitizer `dmesg` Audit** | `KASAN_HITS`, `LOCKDEP_HITS`, `KERNEL_BUG_WARNS`, `MMU_FAULTS` across the entire lifecycle | **`KASAN_HITS=0`, `LOCKDEP_HITS=0`, `KERNEL_BUG_WARNS=0`, `MMU_FAULTS=0`** |

---

## 2. Control-Plane C-TCB Migration (#116)

Two remaining stateful C control-plane components in `kmod/mdev_rpc.c`, `kmod/mdev_mmu.c`, and `kmod/mdev_vfio.c` were migrated into Verus-verified `#![no_std]` `#![forbid(unsafe_code)]` Rust (`core/src/rpc_ctrl.rs`) with audited C ABI wrappers (`ffi/src/tcb_ffi.rs`, `include/vgpu_rs.h`):

1. **`PendingInstState` (`A-2` / `P1-3` / `P1-4`):**
   - Replaces the 5 hand-maintained `pending_inst_*` fields in `struct vgpu_rs_mdev` with a verified 32-byte `struct vgpu_pending_inst` (`vgpu_pending_inst_{init,reserve,mark_protected,rollback,take_commit,reconcile,get_base,overlaps,reset}`).
   - Proves 4 KiB alignment and overflow-free `[inst_base .. inst_base + 0x1000)` bounds, exclusive reservation (never overwrites an unresolved reservation), retention on ambiguous failure (`definitely_rejected == 0`), exact `spec_reconcile_matches` iff reconciliation on FREE / DMA-unmap `tx_id`, unconditional fail-safe reset, and panic-free `checked_add` overlap checks.
2. **`DmaUnmapEscDecision` / `eval_dma_unmap_escalation` (`C-1`):**
   - Replaces the ad-hoc escalation boolean chain in `vgpu_vfio_dma_unmap()` with `vgpu_dma_unmap_eval_escalation()`.
   - Proves via Verus (`lemma_dma_unmap_never_unmaps_without_stop`) and exhaustive Kani symbolic proof over all `2^8` boolean combinations (`prove_dma_unmap_escalation_safety`) that whenever PF halt is required or active and PCIe stop is unconfirmed, `allow_dma_unmap == 0`, `free_unmap_dmas == 0`, and `clear_vm_channels_on_pf_stop == 0` (forcing module-lifetime page quarantine rather than premature `dma_unmap_*`).

### Formal Verification & Build Gate Summary

| Gate | Result |
| :--- | :--- |
| **Verus (`core/src/lib.rs`)** | **`894` verified, `0` errors**, `0` `assume`/`admit`/`external_body`/`#[verifier::external]` (`19/19` live-wired modules) |
| **Kani (`ffi/src/kani_proofs.rs`)** | **`54/54` harnesses PASS** covering **`175/175` (`100%`) `TCB_SYMS`** and **`184/230` (`80.0%`)** total `extern "C"` exports |
| **`panic-never` `rust-obj-check`** | **`175/175` `TCB_SYMS`** defined, **`0` panics reachable** (caught and fixed `panic_const_add_overflow` in `overlaps_range` via `checked_add`) |
| **Kernel Module Builds + `elf-audit`** | All 3 kmod variants (`vgpu_rs.ko`, `vgpu_rs_fault_test.ko`, `vgpu_rs_host_video.ko`) built cleanly with `KCFLAGS="-Werror" W=1`; `make elf-audit` **PASS**; `include/vgpu_rs.h` verified C++17 clean |
| **Astra 6.3 Defensive Review** | 3 rounds (`Round 1`: 0 P0 / 0 P1 / 7 P2; `Round 2`: 0 P0 / 1 P1 Verus cast / 3 P2; **`Round 3`: 0 P0 · 0 P1 · 0 P2 PASS**) |

---

## 3. Isolated Coverage-Guided `cargo-fuzz` + ASan Campaign (#117)

Added an isolated `fuzz/` Cargo package (`exclude = ["fuzz"]` in root `Cargo.toml`, separate `fuzz/Cargo.lock` and `fuzz/target/`, **0 bytes** in shipping `vgpu_rs.ko` and `vgpu-rs-coord`), `scripts/run-fuzz.sh` (with strict bounded duration validation), and weekly/manual `.github/workflows/fuzz.yml` (`timeout-minutes: 30`):

| Fuzz Target | Surface Covered | ASan + libFuzzer Executions | Crashes / ASan / Leaks |
| :--- | :--- | ---: | :---: |
| `fuzz_rpc_med` | `vgpu_mdev_handle_rpc_v2` across all 5 GPU profiles + unsupported `0`, denied raw RPCs (`66`/`82`), foreign root handles, privileged `GSP_RM_CONTROL` (`fn=76`), channel/alloc/free mediation | `>3,900,000` | **0** |
| `fuzz_gmmu_mirror` | GMMU v2/v3 PDE decoding, reserved-bit sanitization (`[63:52]`, `[7:4]`), VID/SYS leaf encoding, `VramSlice` + `inst_base` + VA-hole rejection | `11,907,450` | **0** |
| `fuzz_ce_shadow_scan` | `scan_ce_shadow_pb` across GA102/GB202, `EndSegment` hygiene, unscanned tail zeroing, blocklinear & virtual footprint bounds, monotonic precopy | `>4,800,000` | **0** |
| `fuzz_coord_wire` | `coord::json::parse_flat_object`, `handle_rpc_for_cid` (unregistered CID fail-closed, cross-tenant UUID & host `bar1_slot`/`vm_id`/`base` redaction), admin dispatch | `>1,590,000` | **0** |
| **Total** | **All 4 adversarial parser/mediation surfaces** | **`>22,200,000`** | **0** |

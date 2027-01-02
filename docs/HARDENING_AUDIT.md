# Defensive Hardening Audit (`v0.10.0` — `security/redteam-audit`)

This document summarizes the defensive hardening batch implemented on `security/redteam-audit` (branched from `origin/main` `d93a0c1`), the iterative adversarial static reviews (`codex exec -m gpt-6.3-astra`, ending in a clean **PASS**), formal verification status (Verus + Kani + `panic-never`), kernel build / ELF audit checks, and live 2-VM RTX 5090 (GB202) functional, performance, isolation, and soak regression results.

---

## 1. Summary of Implemented Fixes (19 Items)

### Priority 0 — Memory Safety, Teardown, & Strict Mediation

| ID | Area | Files | Hardening Change |
| :--- | :--- | :--- | :--- |
| **A-1** | Full 4 KiB channel instance-block protection & alignment | `kmod/mdev_mmu.c`, `hw/src/mdev_rpc.rs`, `core/src/rpc_med.rs` | Enforced 4 KiB alignment (`(orig_base & 0xfff) == 0`) on `instanceMem`/`ramfcMem` descriptors. Blocked all raw guest VRAM writes across the full 4 KiB `[inst_base .. inst_base + 0x1000)` range (active and pending) in `mdev_guest_mem_rw_gen` while preserving shadowed `+0x200..+0x208` `guest_pdb` read/write overlay; redacted raw guest reads outside `+0x200..+0x208`. Added dedicated internal `mdev_read_chan_raw_pdb()` for initial host-side VID PDB discovery without weakening guest read redaction. |
| **A-2** | Pre-protect channel `inst_base` before `GSP_RM_ALLOC` | `hw/src/mdev_rpc.rs`, `kmod/mdev_rpc.c`, `ffi/src/rpc_ffi.rs`, `include/vgpu_rs.h` | Added paired `alloc_chan_pre_protect_inst` / `alloc_chan_rollback_inst` FFI callbacks (enforcing paired presence at FFI boundary) to protect `inst_base` PTEs *before* `host_raw_rpc_ex(RPC_FN_GSP_RM_ALLOC)` and roll back via targeted `mdev_invalidate_inst_base_ptes` on definite pre-submit or firmware rejection. Normalized pre-write-pointer transport failures via `wp_published` witness in `vgpu_rs_host_raw_rpc_ex`; added shared `mdev_reconcile_untracked_alloc()` for confirmed object/root FREE and DMA-unmap recovery. |
| **B-1** | Deny-by-default `GSP_RM_ALLOC` class allowlist | `core/src/arch.rs`, `core/src/rpc_med.rs`, `hw/src/mdev_rpc.rs` | Replaced the default-allow `AllocClassKind::Other` fallback with explicit profile-aware `profile_allowlist_alloc_class()` (covering verified runtime classes for unmodified Linux `570.144`, GB10 `580.178.04`, and Windows `572.83`, including inert `0x2081` handle alloc required by `nvidia-uvm`/`libcuda.so` while all `0x2081_xxxx` RM controls stay denied). Unlisted classes return `NV_ERR_NOT_SUPPORTED`. |
| **B-2** | Hardened `GSP_RM_CONTROL` & raw RPC allowlists | `core/src/allowlist.rs`, `core/src/rpc_med.rs`, `hw/src/mdev_rpc.rs` | Denied raw RPC `fn=66` (`RMFS_INIT`) and `fn=82` (`GMMU_UNREGISTER_FAULT_BUFFER`) in `spec_classify_rpc_fn`. Expanded `spec_is_privileged_ctrl` / `spec_classify_ctrl_local` to block mutating board-wide controls (`CLK_SET`, `PERF_BOOST_SET`, `PMGR_PWR_POLICIES_SET`, `FAN_COOLER_SET`, `THERMAL_POLICY_SET`, `FIFO_DISABLE_CHANNELS`, `RECOVER_ALL_COMPUTE_CONTEXTS`, `ECC_INJECT_ERROR`, `FBSR_SEND_REGION_INFO` — 53 verified OpenRM `570.144` IDs + legacy board-setting ranges) and tightened `classify_internal_ctrl`. |
| **B-3** | Fail-closed root handle remapping & `ALLOC_ROOT(hc == 0)` validation | `kmod/mdev_rpc.c`, `core/src/allowlist.rs`, `core/src/rpc_med.rs`, `hw/src/mdev_rpc.rs`, `ffi/src/rpc_ffi.rs` | Split root-client remapping into a fail-closed `remap_root_client_in` callback requiring a `HandleMap` hit (no pass-through on miss), rejected `ALLOC_ROOT(hc == 0)` and `0xc200_xxxx` ranges, and extended `is_foreign_root_handle` to cover `0xc1d0_0000..=0xc1df_ffff` and `0xc200_0000..=0xc200_ffff`. |
| **B-4** | Prevent self-overlapping channel descriptors | `hw/src/mdev_rpc.rs` | Appended `saved_inst_base` to `inst_snap` before validating descriptors `k = 1..6` so `userdMem`/`errorNotifierMem` cannot overlap `instanceMem`, and required FBMEM `ramfcMem` (`k = 2`) to be empty or match `(base == saved_inst_base && size <= saved_inst_sz)`. |
| **C-1** | Complete drain & revocation in `vgpu_vfio_dma_unmap()` VM escalation | `kmod/mdev_vfio.c`, `kmod/mdev_mmu.c`, `kmod/mdev_rpc.c`, `hw/src/mdev_rpc.rs`, `ffi/src/rpc_ffi.rs`, `include/vgpu_rs.h` | Revoked BAR1 (`bar1_revoked = true`, `bar1_mmap_active = false`, `unmap_mapping_range()`, cleared `set_pd3`), drained `active_doorbells == 0` (5 s) and `!rpc_alloc_inflight && !rpc_ctrl_bounce_inflight && !rpc_free_inflight && !rpc_pd_inflight` (32 s, escalating to PF stop on timeout) before `guest_free_all_root_clients()`. Serialized ALLOC/CONTROL/FREE/SET_PAGE_DIR admission under `chan_lock -> pin_lock`. Made `set_pd_commit` return `int32_t`/`bool` so suppressed commits fail closed (`NV_ERR_GENERIC` on both standalone `RPC_FN_SET_PAGE_DIR` and `GSP_RM_CONTROL` `0x0080_1813`); tracked root-overlap (`rpc_pd_prep_unmapped`) to clear `set_pd3` + matching channel PDBs/RAMIN and revert firmware via synchronous `vgpu_rs_host_raw_rpc(RPC_FN_UNSET_PAGE_DIR)` (quarantining if either UNSET or VRAM RAMIN invalidation fails), while unrelated DMA unmaps commit consistently. Added fail-closed `teardown_quarantined` guards in BAR1/VAS sync and `mdev_pin_gpa_ex()`. |

### Priority 1 — Encoding, Scheduling, & Coordinator Resilience

| ID | Area | Files | Hardening Change |
| :--- | :--- | :--- | :--- |
| **A-3** | GMMU v2 PDE reserved-bit sanitization | `core/src/gmmu_ga102.rs`, `kmod/mdev_mmu.c` | Stripped guest bits `[63:52]` and `[7:4]` in `encode_sys_pde4k`, `encode_sys_pde_big`, `encode_vram_pde4k`, `encode_vram_pde_big`, and `mdev_encode_sys_pde4k`, with strengthened Verus `ensures`. |
| **A-4** | Remove `slot_dirty` skip on `PD0` split/nosplit transitions | `hw/src/mdev_mmu.rs`, `kmod/mdev_mmu.c`, `ffi/src/mmu_ffi.rs`, `include/vgpu_rs.h` | Removed `if slot_dirty` gate in `mirror_pd0_fmt`, zeroed `bnode` entries on `any_split`, replaced bit-0 hash tagging (`& ~1ULL`) with untagged 64-bit `last_hash` plus dedicated `split_state: u8` (`0`/`1`/`2`). Confirmed zero extra MMU flushes via existing `htbl[idx] != val` guard in `mdev_vas_write_host_cb`. |
| **B-5** | Strict per-runlist doorbell fallback | `kmod/mdev_bar.c`, `core/src/allowlist.rs` | Disallowed unbanked doorbell fallback unconditionally in `mdev_bind_doorbell_token`; tightened `spec_engine_runlist_allowed` on `req_runlist == 0`. |
| **B-6 / C-2** | Avoid permanent PF-wide singleton/golden quarantine | `hw/src/mdev_rpc.rs`, `kmod/mdev_rpc.c`, `kmod/vgpu_rs_kmod.h`, `kmod/mdev_vfio.c` | Tracked `owner_gen` in `sgl_finish_cb` and `d->golden_owner_gen`, validated minimum payload length before singleton acquire, and distinguished transport failures from normal firmware rejections. |
| **B-7** | Bound continuation-RPC reply loop | `kmod/mdev_rpc.c` | Capped continuation reply chunks (`max_cont_chunks = 256`), guarded total length overflow, and checked `gsp_pause_req`, `reset_req_gen`, and `queue_linked` inside the loop. |
| **B-8** | Virtual block-linear CE surface span | `hw/src/mdev_ce.rs` | Computed effective virtual block-linear destination span via `ce_blocklinear_surface_bytes()` instead of pitch span. |
| **F-1 / F-2 / F-3** | Hardened `vgpu-rs-coord` `AF_VSOCK` transport & locking | `coord/src/transport.rs`, `coord/src/lib.rs` | Rejected unregistered CIDs before spawning, enforced per-CID cap (`MAX_CONNS_PER_CID = 4`), 5 s per-line wall-clock deadline, bounded 4-worker admission pool, and consecutive error limit. Resolved `peer.cid` fresh per request inside `StateTxn` (`expected_cid` TOCTOU check). Decoupled slow external hooks from global state locks via per-UUID in-process mutex + interprocess `<state>.<uuid>.lock` `flock`, atomic pre-pause durable recovery state (`HookOutcome::{Ok, NotStarted, Unknown}`), rollback of uncommitted write txns, and full error propagation. |

### Priority 2 — Defense-in-Depth & Info-Leak Hygiene

| ID | Area | Files | Hardening Change |
| :--- | :--- | :--- | :--- |
| **A-5** | BAR0 register hygiene | `kmod/mdev_bar.c`, `hw/src/guest_boot.rs` | Excluded `0x1704` / `0x1714` from `phys_bar0_ro_safe` and shadowed both as `0` in `GuestBar0Model`. |
| **B-9** | CE shadow `EndSegment` hygiene | `core/src/ce_precopy.rs`, `hw/src/mdev_ce.rs` | Rejected non-zero bits `[28:0]` on `PbHeader::EndSegment` and zeroed non-zero unscanned tail dwords on shadowed channels. |
| **C-4 / C-5** | Evict/probe error ordering | `kmod/mdev_vfio.c` | Updated `bar0_model` VRAM size strictly *after* `vgpu_release_reacquire_slice()` succeeds (restoring & quarantining on failure), and verified `mdev_release_and_scrub_slice() == 0` in `vgpu_mdev_probe()` rollback before clearing bitmaps/`mdev_total_count`. |
| **F-4..F-7** | Coordinator redaction, file permissions, UUID normalization, UTF-8 parser | `coord/src/lib.rs`, `coord/src/sysfs.rs`, `coord/src/json.rs` | Redacted cross-tenant UUIDs and host `base`/`vm_id`/`bar1_slot` from `!is_admin` responses (`SliceInfo::to_guest_json()`). Created state dir (`0700`) and state/lock/tmp files (`0600` + `O_NOFOLLOW` + `create_new(true)` + durable ancestor `sync_all()` with `dir_synced` fast-path). Enforced `normalize_uuid()` in `SysfsBackend::mdev_dir()`. Fixed O(N^2) UTF-8 scanning in `coord/src/json.rs`. |
| **MPF-1** | Multi-PF isolation | `kmod/vgpu_rs_ce_shadow.{h,c}`, `kmod/vgpu_rs_kmod.{h,c}`, `kmod/mdev_ce.c`, `kmod/mdev_vfio.c`, `scripts/vgpu-rs-ctl.sh` | Moved CE shadow quarantine state per-PF into `struct vgpu_rs_dev`, and verified `/sys/bus/mdev/drivers/vgpu_rs_mdev/${uuid}` binding in `cmd_evict`/`cmd_resume`. |

---

## 2. Adversarial Code Review (`codex exec -m gpt-6.3-astra`)

Iterative defensive review rounds were executed on the full patch diff (`origin/main..HEAD`), ending in a clean **PASS**:
- **Round 1**: Identified `mdev_mmu.c` quarantine return-code bugs, targeted `mdev_invalidate_inst_base_ptes` rollback, drain timeout gating before root teardown, interprocess UUID `flock`, Verus `bit_vector` purity, and `PT_BIG` hash bit-0 tag collision (`P2-2`) — all resolved.
- **Round 2**: Confirmed x86-64/arm64 C/Rust ABI parity across all 41 `vgpu_rpc_med_ops` pointers (`328` bytes) and `vgpu_vas_pt_info` (`56` bytes); identified pre-enqueue error normalization, `CONTROL` tx_id isolation, `rpc_free_inflight` drain accounting, requester pre-pause durability, `StateTxn::drop` rollback, and FFI callback pairing — all resolved.
- **Round 3**: Caught critical `P1-9` (RAMIN raw read redaction breaking initial VID PDB discovery -> fixed via narrow internal `mdev_read_chan_raw_pdb`), `kmod_queue_submit` pre-wp normalization (`wp_published` witness), immutable `rpc_alloc_untracked_tx_id`, FREE admission recheck, and atomic `guest_resumed=false` before pause — all resolved.
- **Round 4**: Caught `P0-1` (2 callers of `vgpu_rs_host_raw_rpc_flags` in `vgpu_rs_kmod.c` missing `NULL` — fixed), `P1-4` (confirmed object/root FREE clearing matching `rpc_alloc_untracked` via shared `mdev_reconcile_untracked_alloc`), `P1-5c` (`rpc_pd_inflight` drain accounting), `P1-8a/b` & `P1-10` (`HookOutcome::{Ok, NotStarted, Unknown}` + durable pre-pause transaction in `release_vram` and `sweep_idle`), `P2-3b`/`P2-7`/`P2-9`/`P2-10` — all resolved.
- **Rounds 5–7 (Final Confirmation — PASS)**: Closed `P2-3b` with FFI-level channel `GSP_RM_ALLOC` lifecycle tests (`ffi_chan_alloc_pre_protect_rollback_lifecycle`) and non-`None` Kani pre-protect/rollback callbacks; closed `P1-5c` completely by making `set_pd_commit` return `int32_t`/`bool`, propagating `NV_ERR_GENERIC` on both standalone `RPC_FN_SET_PAGE_DIR` and `GSP_RM_CONTROL` `0x0080_1813` (`ffi_set_pd_commit_suppression_fails_closed`), tracking root overlap (`rpc_pd_prep_unmapped`), issuing public `vgpu_rs_host_raw_rpc(RPC_FN_UNSET_PAGE_DIR)` + checking `mdev_ramin_vram_update_pdbs()` return value with quarantine fallback; closed `P2-7` (combined compensation + waiter-resume error message) and `P2-9` (full ancestor directory sync excluding `/`). Confirmed **PASS** with 0 remaining P0/P1 findings.

---

## 3. Verification & Build Gates

| Gate | Result |
| :--- | :--- |
| `cargo test --locked` | **PASS** — all workspace crates (`vgpu-coord`: 7, `vgpu-core`: 25, `vgpu-ffi`: 12, `vgpu-hw`: 66) |
| `cargo clippy --locked --all-targets -- -D warnings` (macOS + Linux `musl`) | **PASS** — 0 warnings |
| `bash -n scripts/*.sh` + `test-probe.sh` + `test-live-compute-bench.sh` + `test-dkms-packaging.sh` | **PASS** |
| Verus (`./scripts/run-verus.sh --crate-type=lib core/src/lib.rs`, 0 proof escapes) | **PASS** — 825 verified, 0 errors |
| `cargo kani -p vgpu-ffi` (with `#[cfg(kani)]` container bounds; `-j 2` on CI) | **PASS** — 49/49 harnesses (`1m36s` local / `~3m` CI) |
| `make -C kmod rust-obj-check` (`panic-never` staticlib) | **PASS** — `132/132` `TCB_SYMS` defined, 0 unexpected reloc undefs, 3/3 negative controls PASS |
| 3 kmod builds (`vgpu_rs.ko`, `vgpu_rs_fault_test.ko`, `vgpu_rs_host_video.ko`) with `KCFLAGS=-Werror W=1` + `make elf-audit` (Linux `7.0.14-30-pve`) | **PASS** — 0 compiler warnings/errors, production + positive-control ELF audits PASS |

---

## 4. Live 2-VM RTX 5090 (GB202) Functional, Performance, Isolation, & Soak Results

Tested on `intel5090` (`7.0.14-30-pve`, NVIDIA GeForce RTX 5090 GB202 `0000:02:00.0`, 2x `vgpu_rs-4g` mdevs) running unmodified Ubuntu Linux `6.8.0-147-generic` guests with unmodified NVIDIA Open Kernel Module `570.144` / CUDA `12.8`.

- **Live hardware catch resolved**: Initial GB202 live testing caught `GSP_RM_ALLOC(0x2081)` (`NV2081_BINAPI`) being required by unmodified `nvidia-uvm`/`libcuda.so` during CUDA initialization. Added `0x2081` to `spec_common_guest_extra_alloc_class` in `core/src/arch.rs` while keeping all `0x2081_xxxx` RM controls unconditionally denied in `spec_is_privileged_ctrl`.
- **Stock NVIDIA CUDA Samples (both VM1 and VM2)**:
  - `deviceQuery`: `CUDA Driver 12.8, NumDevs = 1, Result = PASS`
  - `vectorAdd`: `Test PASSED`
  - `matrixMul`: `3,522.5–3,523.4 GFlop/s, Result = PASS`
  - `bandwidthTest`: `H2D 56.2–56.3 GB/s`, `D2H 40.0–40.1 GB/s`, `D2D 1,027.5–1,038.0 GB/s, Result = PASS`
  - `nbody` (`262,144` bodies): `47,986–48,181 GFLOP/s` (`48.0–48.2 TFLOP/s`)
- **Stock NVDEC Hardware Video Decode (VM1)**:
  - `h264-2160p60`: `413 fps` (`6.88x`), `hevc-2160p30`: `231 fps` (`7.69x`), `vp9-1080p60`: `673 fps` (`11.2x`), `av1-2160p60`: `253 fps` (`4.21x`)
- **Performance Benchmarks (1-VM Standalone vs. 2-VM Concurrent)**:
  - **1-VM Standalone**: `D2D = 1,522.7 GB/s`, `H2D = 55.47 GB/s`, `D2H = 39.39 GB/s`, `SYNC_LAT = 30.1 µs/launch`, `ASYNC = 34.9k launches/s`, `cuBLAS FP32 (4096^3) = 77.71 TFLOP/s`, `cuBLAS FP16 TC (4096^3) = 335.15 TFLOP/s`
  - **2-VM Concurrent**: VM1 `D2D = 1,516.2 GB/s`, `FP32 = 65.14 TFLOP/s`, `FP16_TC = 285.20 TFLOP/s`; VM2 `D2D = 1,350.4 GB/s`, `FP32 = 77.50 TFLOP/s`, `FP16_TC = 334.10 TFLOP/s`
  - **Hot-path audit**: Confirmed `A-4` emits zero extra physical MMU flushes (`htbl[idx] != val` guard in `mdev_vas_write_host_cb`), `A-1` bloom-gates non-inst VRAM accesses, `A-2` skips duplicate PTE protection on commit, and `coord` caches durable directory sync (`dir_synced`) achieving `0.33 ms/req` across 100 consecutive Unix `status` RPCs (`33.4 ms` total).
- **Concurrent 2-VM 60 s Mixed CUDA + PT-Churn + CE Soak**:
  - VM1: `36,409 rounds`, `errs = 0`
  - VM2: `36,418 rounds`, `errs = 0`
- **Live Crash Containment & VRAM Scrub Verification**:
  - VM1 wrote `0xDEADBEEF` across `1,024 MiB` VRAM and was killed (`kill -9`) mid-flight during a concurrent 20 s soak on VM2: VM2 completed `13,315 rounds, errs = 0`.
  - After removing `U1` (physical scrub `4,096 MiB` in `200 ms`) and reassigning `U3` to VM3, scanning `2,048 MiB` of uninitialized CUDA VRAM returned `deadbeef_hits = 0`, followed by `10,005` clean soak rounds (`errs = 0`).
- **Coordinator & Evict/Resize Soak**:
  - State dir/file/lock permissions verified `700`/`600`/`600`.
  - 5-cycle evict/resize soak (`8g -> 2g -> 4g -> 1g -> 4g`) passed with physical scrub times `51–397 ms`.
- **Host & Guest `dmesg`**:
  - Zero kernel `WARNING`/`BUG`/`Oops`/`Call Trace`, zero quarantines, zero timeouts, zero guest `Xid`s.
  - Clean module unload: `M3.1 GB202 teardown CLEAN on 0000:02:00.0 (WPR2_HI=0x00000000 RISCV_CPUCTL=0x00000410 state=6)`.
- **Guest Coverage Note**: Unmodified Linux `570.144` / CUDA `12.8` on RTX 5090 (`GB202`) was live-verified end-to-end above. Windows `572.83` (WDDM) and DGX Spark `GB10` (`580.178.04`) profiles are covered by unit/allowlist regression tests (`B-1`/`B-4`/`B-5`), with no Windows guest image staged on `intel5090`.

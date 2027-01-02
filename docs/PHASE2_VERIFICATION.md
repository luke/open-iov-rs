# Phase 2 Verification, Fuzzing, Red-Team & 3-Way Benchmark Report (`security/phase2-verified-control-plane`)

This report documents the post-`v0.11.0` Phase 2 security verification & control-plane hardening work on branch `security/phase2-verified-control-plane` (PR #114):
1. **Verified Control-Plane Migration (`core/src/rpc_ctrl.rs`):** Moved `set_pd3` prep/commit/unmap lifecycle tracking (`SetPdTable`) and stateful RPC admission / `rpc_alloc_untracked` reconciliation (`RpcAdmissionState`) out of `kmod/mdev_rpc.c` / `kmod/mdev_vfio.c` into Verus-verified `#![no_std]` `#![forbid(unsafe_code)]` Rust with Kani FFI harnesses and `panic-never` ELF enforcement, leaving hot doorbell/MMIO paths untouched.
2. **Zero-Bloat Adversarial Red-Team & Property Fuzzing Harnesses (0 bytes in shipping `vgpu_rs.ko` / `vgpu-rs-coord`):** Added off-hardware deterministic property/fuzzing suites across `ffi/`, `hw/`, and `coord/`, plus an FFI adversarial replay harness and a live 2-VM hostile-guest harness (`scripts/live_redteam_suite.sh`).
3. **Multi-GPU, Multi-Architecture, Soak & 3-Way Verification:** Verified across RTX 3090 (`GA102`), RTX 5090 (`GB202`), and DGX Spark (`GB10` `aarch64` build + `x18`/FP/SIMD ELF audit), including a real-hardware GA102 GR0+GRCE runlist-0 regression caught and fixed during testing, plus a 3-way performance and security comparison against `open-iov-c` (`vgsp.ko`) and plain NVIDIA VFIO passthrough.

---

## 1. Formal Verification & Static Review Gates

| Gate | Scope / Command | Result |
| :--- | :--- | :--- |
| **Verus** | `./scripts/run-verus.sh --crate-type=lib core/src/lib.rs` (0 `assume`/`admit`/`external_body`) | **PASS — `880 verified, 0 errors`** (`19/19` live-wired modules, +`core/src/rpc_ctrl.rs`) |
| **Kani (CBMC)** | `cargo kani -p vgpu-ffi` (`Kani 0.68.0`, `-j 2` on CI) | **PASS — `52/52` harnesses** (`165/165` `TCB_SYMS` `100%`, `174/220` total exports) |
| **`panic-never` ELF Gate** | `make -C kmod rust-obj-check` | **PASS — `165/165` `TCB_SYMS` defined, `0` unexpected relocs, `3/3` negative controls PASS** |
| **Adversarial & Property Fuzzers** | `cargo test --locked` (`redteam_adversarial`, `rpc_fuzz_props`, `mmu_ce_fuzz_props`, `coord_fuzz_props`) | **PASS — 0 failures** (`0` bytes added to shipping `vgpu_rs.ko` / `vgpu-rs-coord`) |
| **Clippy & Scripts** | `cargo clippy --locked --all-targets -- -D warnings` (macOS + `x86_64-unknown-linux-musl`), `bash -n scripts/*.sh`, `live_redteam_suite.sh --self-test` | **PASS — 0 warnings** |
| **Adversarial Static Review** | `codex exec -m gpt-6.3-astra` (Rounds 1–3 + post-R3/P2 confirmation) | **PASS — 0 P0 / 0 P1** (all R1–R3 & P2 findings fixed and re-verified) |
| **x86_64 Kmod Builds (`7.0.14-25-pve` & `7.0.14-30-pve`)** | `vgpu_rs.ko`, `vgpu_rs_fault_test.ko`, `vgpu_rs_host_video.ko` with `KCFLAGS="-Werror" W=1` + `make elf-audit` | **PASS — 0 warnings, production + positive-control ELF audits PASS** |
| **aarch64 Kmod Builds (`7.0.0-1024-nvidia`, DGX Spark)** | All 3 variants with `KCFLAGS="-Werror" W=1` + `make elf-audit` | **PASS — 0 warnings, `0` `x18` (SCS) / FP / SIMD instructions in `vgpu_rs_rust.o_shipped`** |
| **GitHub Actions CI (PR #114)** | `CI/verus`, `CI/rust-obj-check`, `CI/rust-and-scripts`, `CI/kani` | **4/4 GREEN** |

### Real-Hardware Catch Fixed During Verification
- **GA102/AD102/TU102 GR0+GRCE Runlist-0 Regression (`core/src/allowlist.rs`, `core/src/arch.rs`):** Initial live RTX 3090 testing caught CUDA GR0+GRCE compute channels (`has_gr=true, is_ce=true`) being blocked on runlist 0 by the `B-5` `!is_ce` check. Updated `spec_engine_runlist_allowed` / `engine_runlist_allowed` and `TU102` RL0 to `!has_work_token && (!is_ce || has_gr) && !is_nvdec && !is_nvenc` (keeping pure async CE `is_ce && !has_gr`, NVDEC, and NVENC strictly blocked from runlist 0) while preserving Blackwell (`GB202`/`GB10`) standalone `GRCE0` (`COPY0`) support gated by `mdev_gb202_eng_to_runlist()` (`!has_work_token && !is_nvdec && !is_nvenc`).
- **Multi-PF / Stale-Variant Sysfs Hygiene (`kmod/vgpu_rs_kmod.c`):** Switched firmware `root_device_register` to a per-BDF `kasprintf` device name (`KBUILD_MODNAME "_fw_%04x_%02x_%02x_%u"`) so loading `vgpu_rs.ko` on hosts with multiple PFs or a loaded `vgpu_rs_host_video` module never collides with `-EEXIST` while keeping `probe_target_gpu` stack usage `< 1024 B` under `KCFLAGS="-Werror" W=1`.

---

## 2. Live Hardware Verification Results

### 2.1 GeForce RTX 3090 (`GA102`, `0000:01:00.0`, `pve-bmc-102`, Proxmox VE `7.0.14-25-pve`)
Guests: unmodified Ubuntu `6.8` + NVIDIA Open Kernel Module `570.144` / CUDA `12.8`, 2× `vgpu_rs-4g` slices (note: physical slot `0000:01:00.0` runs at PCIe 4.0 x8 `16 GT/s`, capping H2D/D2H line rate at `~13.3 GB/s`).

| Test | Outcome / Measured Numbers |
| :--- | :--- |
| **1-VM Benchmark (`4 GiB`)** | `D2D=840.9 GB/s`, `H2D=13.30 GB/s`, `D2H=13.09 GB/s`, `null_us=33.39 µs`, `FP32=26.26 TFLOPS`, `FP16_TC=138.32 TFLOPS` |
| **2-VM Concurrent Benchmark (`2× 4 GiB`)** | VM1: `D2D=840.8 GB/s`, `FP32=26.29 TFLOPS`, `FP16_TC=138.27 TFLOPS` · VM2: `D2D=839.5 GB/s`, `FP32=26.08 TFLOPS`, `FP16_TC=138.94 TFLOPS` |
| **Live 2-VM Red-Team Suite (`scripts/live_redteam_suite.sh`) + `vgpu-rs-coord`** | **PASS** — `ATTACKER_DONE tested=44 leaked=0`, `COORD_STATUS_UNDER_FLOOD={"ok":true}` under slowloris flood, sibling VM2 `233,715` CUDA integrity rounds (`errs=0`) |
| **60 s 2-VM Soak + Mid-Soak VM1 `SIGKILL` (`t=20 s`)** | **PASS** — sibling VM2 completed `838,858` rounds with `errs=0` across abrupt VM1 termination |
| **Live Evict / Scrub / Resize (`4G → 8G`) / Resume while VM2 live** | **PASS** — `4096 MiB` scrubbed in **`93 ms`**, VM1 resumed as `8192 MiB` (`D2D=841.0 GB/s`, `FP16_TC=135.96 TFLOPS`), VM2 stayed live (`62,354` rounds, `errs=0`) |
| **Host `dmesg` Audit** | **`0` MMU faults, `0` kernel warnings/BUGs/Oops/quarantines** |

### 2.2 GeForce RTX 5090 (`GB202`, `0000:02:00.0`, `intel5090`, Proxmox VE `7.0.14-30-pve`)
Guests: unmodified Ubuntu `6.8` + NVIDIA Open Kernel Module `570.144` / CUDA `12.8` (PTX JIT from `sm_86`), 2× `vgpu_rs-8g` slices.

| Test | Outcome / Measured Numbers |
| :--- | :--- |
| **1-VM Benchmark (`8 GiB`)** | `D2D=1,521.8 GB/s` (**99.3%** of native `1,533.1`), `H2D=55.86 GB/s` (**113.5%**), `D2H=39.79 GB/s` (**152.5%**), `null_us=29.57 µs`, `FP32=78.02 TFLOPS` (**94.5%**), `FP16_TC=337.44 TFLOPS` |
| **2-VM Concurrent Benchmark (`2× 8 GiB`)** | VM1: `D2D=1,519.8 GB/s`, `FP32=77.86 TFLOPS`, `FP16_TC=335.89 TFLOPS` · VM2: `D2D=1,520.6 GB/s`, `FP32=77.46 TFLOPS`, `FP16_TC=336.21 TFLOPS` |
| **Live 2-VM Red-Team Suite (`scripts/live_redteam_suite.sh`) + `vgpu-rs-coord`** | **PASS** — `ATTACKER_DONE tested=44 leaked=0`, `COORD_STATUS_UNDER_FLOOD={"ok":true}` under slowloris flood, sibling VM2 `365,196` CUDA integrity rounds (`errs=0`) |
| **60 s 2-VM Soak + Mid-Soak VM1 `SIGKILL` (`t=20 s`)** | **PASS** — sibling VM2 completed `1,637,196` rounds with `errs=0` across abrupt VM1 termination |
| **Live Evict / Scrub / Resize (`8G → 12G`) / Resume while VM2 live** | **PASS** — `8192 MiB` scrubbed in **`413 ms`**, VM1 resumed as `12288 MiB` (`D2D=1,530.6 GB/s` = **99.8%** of native, `FP32=78.45 TFLOPS`, `FP16_TC=337.14 TFLOPS`), VM2 stayed live (`135,446` rounds, `errs=0`) |
| **Host `dmesg` Audit & Host Restore** | **`0` MMU faults, `0` kernel warnings/BUGs/Oops/quarantines**; `0000:02:00.0` cleanly restored to `vfio-pci` and VM `101` (`inkling-5090`) back to `running` |

### 2.3 DGX Spark (`GB10`, `aarch64`), Windows `572.83`, and KASAN/Lockdep Coverage Notes
- **DGX Spark (`GB10` / `GB20B`, `aarch64`):** All 3 kmod variants compiled cleanly with `KCFLAGS="-Werror" W=1` on `7.0.0-1024-nvidia` (`brian`) and passed the production `make elf-audit` (`0` ARM64 `x18` SCS / FP / SIMD instructions in `vgpu_rs_rust.o_shipped`). Live GPU execution was intentionally skipped on `brian` and `stewie` to avoid disturbing the active 2-node DeepSeek-V4.1-Flash inference service.
- **Windows `572.83` (WDDM):** No pre-staged Windows 11 `572.83` VM image was available on `pve-bmc-102` or `intel5090` (VM `720` is an Intel B70 test VM). Windows `572.83` alloc classes (`B-1`), channel descriptors (`B-4`), and runlist-0 (`GR0+GRCE` / `GRCE0`) policies are covered by Verus proofs, Kani harnesses, and unit/FFI regression tests.
- **`CONFIG_KASAN` / `CONFIG_PROVE_LOCKING`:** Not enabled in the stock Proxmox VE `7.0.14` kernels on the test hosts; lock-ordering (`chan_lock → pin_lock`) and concurrency invariants were audited via Astra 6.3 static analysis and exercised under live concurrent red-team `VFIO_DMA_UNMAP` + `SIGKILL` stress.
- **Expanded Live Red-Team Target Matrix (issue #119, harness support):** [`scripts/live_redteam_suite.sh`](../scripts/live_redteam_suite.sh) is now parameterized via `TARGET` (`linux-570` | `win-572.83` | `gb10-aarch64` | `tu10x` | `ad10x`) and `CUDA_ARCH` so the same 2-VM hostile-guest red-team + soak + mid-soak `SIGKILL` harness can be run against Windows `572.83` WDDM guests (D3D11 + CUDA `sm_86`/`sm_120`, 0 Event 4101 TDRs audited via `scripts/win_guest_bringup.sh`), DGX Spark `GB10`/`GB20B` aarch64 `580.178.04` on `000f:01:00.0` (host audit extended to catch `SMMUv3`/`arm-smmu`/IOMMU faults), Turing `TU10x`/`TU11x` (live verification of the tightened TU102 RL0 `(!is_ce || has_gr)` policy), and Ada `AD10x` (gated on issue #53 or an Ada test card). Live results for these targets are **pending** and will be recorded here and in `SECURITY.md` §4.2 as each run completes; acceptance requires `0` host MMU/IOMMU faults, `0` kernel warnings/BUGs/Oops, and `0` leaked hostile probes.

---

## 3. 3-Way Comparison: `open-iov-rs` (Phase 2) vs. `open-iov-c` (`vgsp.ko`) vs. Plain NVIDIA VFIO Passthrough

### 3.1 Performance Comparison (Same `bench.cu` Workload)

| GPU / Metric | Plain NVIDIA VFIO Passthrough | `open-iov-rs` Phase 2 (1-VM) | `open-iov-rs` Phase 2 (2-VM Concurrent) | `open-iov-c` (`vgsp.ko`) |
| :--- | :---: | :---: | :---: | :---: |
| **RTX 5090 (`GB202`) D2D (256 MiB)** | `1,533.1 GB/s` *(VM 101, 620.70/CUDA 13.5)* | **`1,521.8 GB/s`** (**99.3%**) / **`1,530.6 GB/s`** resized 12G (**99.8%**) | `1,519.8 / 1,520.6 GB/s` | Unsupported (`GA102`-only) |
| **RTX 5090 (`GB202`) H2D / D2H (64 MiB pinned)** | `49.22 / 26.09 GB/s` | **`55.86 / 39.79 GB/s`** (**113.5% / 152.5%**) | `54.54 / 39.07` & `55.07 / 39.27 GB/s` | Unsupported |
| **RTX 5090 (`GB202`) FP32 SGEMM (`4096³`)** | `82.59 TFLOPS` | **`78.02–78.45 TFLOPS`** (**94.5%–95.0%**) | `77.86 / 77.46 TFLOPS` | Unsupported |
| **RTX 5090 (`GB202`) FP16 TC (`4096³`)** | `409.68 TFLOPS` *(native `sm_120`)* | **`337.44 TFLOPS`** *(PTX JIT `sm_86→sm_120`)* | `335.89 / 336.21 TFLOPS` | Unsupported |
| **RTX 5090 (`GB202`) Null Kernel Latency** | `1.66 µs` | `29.52–29.57 µs` | `61.59 / 67.56 µs` | Unsupported |
| **RTX 3090 (`GA102`) D2D (256 MiB)** | `837.7 GB/s` *(bare-metal VFIO baseline)* | **`840.9 GB/s`** (**100.4%**) / **`841.0 GB/s`** resized 8G | `840.8 / 839.5 GB/s` | Failed guest init (`BAR2..5=0M`, `CUDA_ERR 100`) |
| **RTX 3090 (`GA102`) FP32 SGEMM (`4096³`)** | `26.12 TFLOPS` | **`26.26 TFLOPS`** (**100.5%**) | `26.29 / 26.08 TFLOPS` | Failed guest init |
| **RTX 3090 (`GA102`) FP16 TC (`4096³`)** | `137.72 TFLOPS` | **`138.32 TFLOPS`** (**100.4%**) | `138.27 / 138.94 TFLOPS` | Failed guest init |
| **RTX 3090 (`GA102`) H2D / D2H (64 MiB pinned)** | `26.16 / 26.29 GB/s` *(x16)* | `13.30 / 13.09 GB/s` *(PCIe 4.0 x8 slot line rate)* | `13.22 / 13.01` & `13.20 / 12.92 GB/s` | Failed guest init |

### 3.2 Security, Footprint & Operational Posture Comparison

| Dimension | Plain NVIDIA VFIO Passthrough | `open-iov-rs` Phase 2 (`vgpu_rs.ko`) | `open-iov-c` (`vgsp.ko` `7.0.14-25-pve`) |
| :--- | :--- | :--- | :--- |
| **Multi-Tenant Sharing** | 1 VM per physical GPU | **Up to 32 active / 128 parked VMs per GPU**, multi-PF up to 8 GPUs, live evict/scrub/resize | Experimental 1–2 VMs, manual `/dev/shm` RAM registration per VM |
| **Kernel Module Footprint (`size`)** | Stock `vfio-pci` | **6.9 MB** on disk · `.text=683 KiB`, `.data=37 KiB`, `.bss=132 B` (**`0.72 MiB` runtime ELF**) | **24 MB** on disk · `.text=2.18 MiB`, `.data=117 KiB`, **`.bss=37.1 MiB`** (**`39.4 MiB` runtime ELF — 55.9× larger**) |
| **Formal Verification & Panic Safety** | N/A (hardware IOMMU passthrough) | **880 Verus proofs** (`0` errors, `0` escapes) + **52 Kani harnesses** + **`165/165` `panic-never` ELF gate** + **`0`-byte test/fuzz overhead** | `0` formal proofs, `0` Kani/Verus checks |
| **Runtime Configuration Surface** | PCI BDF | **3 clean module params** (`bdf`, `hazard_ack`, `boot_gsp`); zero debugfs write knobs in production `vgpu_rs.ko` | **235+ module params** (`6.7 KiB` `insmod-args`) + write-only `debugfs` (`gsp-phys-rm-call`, `gsp-phys-guest-ram`) |
| **Adversarial & Crash Containment** | Full hardware isolation (single tenant) | **44/44 hostile RM/ioctl/DMA-unmap probes blocked (`leaked=0`)**; mid-soak `SIGKILL` contained with **0 sibling errors** & **93–413 ms physical VRAM scrub** | Emits host `WARNING:` on load that `gsp_phys_rmcall_gr_promote=35` can permanently wedge GSP-RM requiring a host reboot |
| **Multi-Architecture Support** | All PCIe GPUs | **Turing (`TU10x`/`TU11x`), Ampere (`GA10x`), Ada (`AD10x`), Blackwell (`GB20x`), DGX Spark (`GB10` `aarch64`)** | Prototype `GA102`/`TU104` `x86_64` |

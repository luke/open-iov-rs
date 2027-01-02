# Security Posture, Architecture & Honest Risk Assessment

This document is a plain, unvarnished account of how `open-iov-rs` is designed, what has been formally verified or tested (and under what exact bounds), what remains **unverified or structurally limited**, and where `open-iov-rs` should—and should **not**—be used today.

> [!WARNING]
> **Bottom Line:** `open-iov-rs` is **experimental, pre-1.0 out-of-tree Linux kernel software** mediating consumer and workstation NVIDIA GPUs that have **no hardware SR-IOV** and **no Confidential Computing (TEE)**. Roughly **82% of the codebase is unverified C and Rust**, `GSP_RM_CONTROL` (`fn=76`) is currently **denylist-filtered rather than allowlist-only**, all guests share one **closed-source NVIDIA GSP-RM firmware** instance, and there has been **no independent human security audit**.
>
> - **Reasonable fit today:** Single-owner homelabs, private AI workstations, and trusted internal dev/CI/research clusters where VRAM partitioning and crash containment are useful.
> - **Use only with explicit risk acceptance:** Semi-trusted internal multi-tenant setups (e.g., sandboxed internal agents) where the residual risks in Section 4 are acceptable.
> - **Do not use:** Untrusted public multi-tenant cloud workloads or any deployment requiring hardware-enforced isolation, side-channel resistance, or audited kernel boundaries.

---

## 1. Threat Model & Trust Boundary

### Security Goals (Design Objectives)
These are the attacker goals our mediation layer is designed to block—**subject to the unverified boundaries and open gaps listed in Section 4**. We consider a **malicious or compromised guest** (unprivileged userspace or root inside a KVM guest) with access to its virtualized VFIO-mdev GPU device and optional `AF_VSOCK` coordinator socket attempting to:
- Read or write another VM's VRAM slice or host-reserved GPU memory (via forged GMMU PTEs/PDEs, BAR1 mappings, `PEER` apertures, physical-mode Copy Engine pushbuffers, or stale scrubbed VRAM).
- Access host RAM or bypass IOMMU boundaries (via forged sysmem PTEs, `VFIO_DMA_UNMAP` races against active GPU page tables/doorbells, or unaligned/overlapping channel descriptors).
- Hijack another VM's GSP-RM objects, channels, runlists, or doorbells (via forged client/root handles, `ALLOC_ROOT(hc=0)`, unbanked doorbell tokens, or out-of-range `ChID`/`UPG` indices).
- Mutate board-wide GPU state or leak host secrets (via known-privileged `GSP_RM_CONTROL` commands, disallowed `GSP_RM_ALLOC` classes, raw BAR0 registers, or raw channel instance-block reads/writes).
- Crash, wedge, or corrupt sibling VMs (via abrupt VM termination, malformed CE pushbuffers, continuation-RPC flooding, or concurrent `VFIO_DMA_UNMAP` storms).
- Starve or probe other tenants via `vgpu-rs-coord` (via `AF_VSOCK` slowloris/connection floods, unregistered CIDs, or cross-tenant status scraping).

### Trusted Computing Base (Out of Scope)
- **Host Linux kernel, KVM, VFIO, and IOMMU (VT-d / AMD-Vi / SMMUv3)** enforcing DMA isolation for pinned guest pages.
- **Physical NVIDIA GPU silicon** (`TU10x`, `GA10x`, `AD10x`, `GB20x`, `GB10`) enforcing GMMU page tables, runlist isolation, and privilege bits as programmed.
- **Proprietary NVIDIA GSP-RM firmware** (`570.144` / `580.178.04`) running on the GPU's RISC-V GSP core.
- **Host `root` operator** and hypervisor configuration (QEMU/Proxmox).

---

## 2. Architecture & Implemented Defenses

`open-iov-rs` places core allocation, translation, and lifecycle invariants inside a `#![no_std]` `#![forbid(unsafe_code)]` Rust crate (`core/`) proved with Verus, wrapped by Kani-checked C ABI shims (`ffi/`) called from unverified Rust hardware/protocol logic (`hw/`) and an unverified Linux kernel C driver (`kmod/`):

1. **Fail-Closed Hardware & Profile Admission (`core/src/arch.rs`, `hw/src/chip.rs`):**
   - Devices are admitted only when both PCI Vendor/Device ID and live silicon registers (`NV_PMC_BOOT_0` / `NV_PMC_BOOT_42`) match a supported family. Unknown or unsupported GPUs fail closed before unbinding drivers, resizing BARs, or touching firmware.
2. **Disjoint 2 MiB VRAM Slicing, Physical Scrub-Before-Reuse & Terminal Quarantine (`core/src/fbheap.rs`, `core/src/release.rs`, `kmod/vgpu_rs_ce_scrub.c`):**
   - Every discrete VM receives a contiguous, 2 MiB-aligned VRAM slice proven pairwise-disjoint from all other VMs and RM-reserved regions.
   - Slices cannot be reused until the 9-state `ReleaseMachine` records preempt, leaf clearing, MMU invalidation, VAS teardown, sysmem unpinning, and a **physical VRAM zero-fill with readback verification** (GPU CE MEMSET or WC PRAMIN fallback). Any readback mismatch or unrecoverable teardown failure transitions blocks/sessions into a **terminal `Quarantined` state**.
3. **Shadow GMMU v2/v3 Translation & Channel Instance-Block Protection (`core/src/{gmmu,leaf,gmmu_ga102,gmmu_v3}.rs`, `hw/src/mdev_mmu.rs`, `kmod/mdev_mmu.c`):**
   - Guest VAS and BAR1 leaf PTEs are translated and bounds-checked into the VM's `VramSlice` or owner-verified pinned guest sysmem. `PEER` apertures, out-of-slice addresses, and overlaps with the host shadow VA hole `[0x00FF_E000_0000, 0x0100_0000_0000)` are rejected.
   - Compressed PTE kinds are sanitized to `0x00..=0x06`; reserved GMMU v2 PDE bits `[63:52]` and `[7:4]` are stripped.
   - Full 4 KiB channel instance blocks (`[inst_base .. inst_base + 0x1000)`) are 4 KiB-alignment checked, pre-protected *before* `GSP_RM_ALLOC` reaches firmware (with rollback on definite rejection and retention on ambiguous failure), write-blocked from raw guest VRAM/BAR1 access, and read-redacted outside the shadowed `+0x200..+0x208` `guest_pdb` overlay. Self-overlapping channel descriptors (`userdMem`/`errorNotifierMem`/`ramfcMem`) are rejected.
4. **RPC, Class, Control & Runlist Mediation (`core/src/{allowlist,rpc_med,arch}.rs`, `hw/src/mdev_rpc.rs`, `kmod/mdev_bar.c`):**
   - **Deny-by-default:** `GSP_RM_ALLOC` uses an explicit profile-aware class allowlist (unlisted classes return `NV_ERR_NOT_SUPPORTED`); raw RPC functions use an explicit dispatch table (`fn=66` `RMFS_INIT` and `fn=82` `GMMU_UNREGISTER_FAULT_BUFFER` denied); root-client handle remapping fails closed on `HandleMap` miss; `ALLOC_ROOT(hc == 0)` and foreign root prefixes (`0xc1a1..0xc1c0`, unowned `0xc1d0..0xc1df`, `0xc200`) are rejected; unbanked doorbell fallback is disabled; per-engine runlist allowlists block SEC2 and cross-engine runlist abuse.
   - **Denylist-filtered (not yet allowlist-only):** `GSP_RM_CONTROL` (`fn=76`) blocks 53+ known mutating/board-wide commands (clocks, boost, power policies, fans, thermals, cross-channel disable/recovery, ECC injection, FBSR) on both guest and internal paths, but **forwards unknown control IDs on guest-owned handles to GSP-RM** (see Section 4.1).
   - Hardware `ChID` and `UPG` banks are disjoint across up to 32 active VMs and disjoint from the host CE scrubber (`UPG 255`, `ChID 2040..=2047`).
5. **Host-Owned Copy Engine Shadowing (`core/src/{ce_shadow,ce_precopy}.rs`, `hw/src/mdev_ce.rs`, `kmod/vgpu_rs_ce_shadow.c`):**
   - Physical-mode CE requests are shadowed onto host-owned CE channels with verified circular pushbuffer/GPE leases, strict `LAUNCH_DMA` bitfield masks, `EndSegment` hygiene, unscanned tail zeroing, virtual block-linear surface span checks, and monotonic PTE precopy validation.
   - Non-shadow guest channels force `DENY_PHYSICAL_MODE_CE` and `DENY_AUTH_LEVEL_PRIV`.
6. **Verified Control-Plane Lifecycle & DMA-Unmap Containment (`core/src/rpc_ctrl.rs`, `kmod/mdev_vfio.c`, `kmod/mdev_rpc.c`, `kmod/mdev_mmu.c`):**
   - `set_pd3` prep/commit/unmap lifecycle tracking (`SetPdTable`), stateful RPC admission + untracked-alloc reconciliation (`RpcAdmissionState`), pending channel instance-block reservation (`PendingInstState`), and `VFIO_DMA_UNMAP` escalation/IOMMU-unmap safety (`eval_dma_unmap_escalation`) live in Verus-verified Rust (`core/src/rpc_ctrl.rs`).
   - On `VFIO_DMA_UNMAP` escalation, BAR1 is revoked (`bar1_revoked`, `unmap_mapping_range`), active doorbells (5 s) and inflight ALLOC/CONTROL/FREE/SET_PAGE_DIR RPCs (32 s) are drained under canonical lock order (`unmap_lock → chan_lock → pt_lock → pin_lock`) before freeing root clients, escalating to session quarantine or PF stop on timeout (and forbidding `dma_unmap_*` unless PF stop is confirmed, transferring pinned pages to module-lifetime quarantine otherwise).
7. **Reduced Production Kernel Surface (`kmod/Makefile`):**
   - Shipping `vgpu_rs.ko` exposes only **3 module parameters** (`bdf`, `hazard_ack`, `boot_gsp`) and **zero** fault-injection symbols, `kprobe`/`kmmio` imports, or debugfs write knobs (enforced on every build by `make elf-audit` + positive-control builds).
8. **Hardened Elastic VRAM Coordinator (`coord/`, `vgpu-rs-coord`):**
   - Zero external crate dependencies; CID-authenticated `AF_VSOCK` transport that rejects unregistered CIDs before spawning, enforces per-CID connection caps (`4`), 5 s per-line deadlines, fresh per-request CID resolution inside `StateTxn`, non-blocking external hooks with durable pre-pause recovery, cross-tenant UUID & host-offset redaction (`to_guest_json`), and `0700`/`0600` + `O_NOFOLLOW` state/lock files.

---

## 3. Verification, Fuzzing & Testing Evidence (With Exact Bounds)

See [`docs/VERIFICATION_SCOPE.md`](docs/VERIFICATION_SCOPE.md), [`docs/HARDENING_AUDIT.md`](docs/HARDENING_AUDIT.md), [`docs/PHASE2_VERIFICATION.md`](docs/PHASE2_VERIFICATION.md), and [`docs/PHASE3_VERIFICATION.md`](docs/PHASE3_VERIFICATION.md) for raw logs and exact proof boundaries:

| Activity | What Was Checked & Observed | What It Does **Not** Prove |
| :--- | :--- | :--- |
| **Verus Proofs** *(CI-enforced)* | **`894` verified, `0` errors**, `0` `assume`/`admit`/`external_body`/`#[verifier::external]` across **`19/19` live-wired modules** in `core/src/` (~18% of repo LoC) | Proves sequential Rust model invariants only—**not** concurrency, C memory safety, hardware/firmware semantics, or truthful witness passing from C/`hw/` |
| **Kani Bounded Model Checking** *(CI-enforced)* | **`54/54` harnesses PASS** covering **`175/175` (`100%`) `TCB_SYMS`** and **`184/230` (`80.0%`)** total C ABI exports in `ffi/src/` | Uses bounded container sizes under `#[cfg(kani)]` and mock callbacks for C-callback FFI entrypoints; `46` non-TCB boot/RM exports are not Kani-checked |
| **`panic-never` Link Gate** *(CI-enforced)* | **`175/175` `TCB_SYMS`** verified panic-free (`0` unexpected strong/weak relocations + `3/3` negative controls on `x86_64` and `aarch64`) | Covers the `175` runtime TCB symbols; boot/staging exports compiled with `panic-handler` rely on bounds checks instead |
| **Build & ELF Audits** | `KCFLAGS="-Werror" W=1` across all 3 kmod variants + `make elf-audit` (`0` fault/host-video/kprobe leakage; `0` ARM64 `x18`/FP/SIMD instructions in `vgpu_rs_rust.o_shipped`) | Static binary hygiene only; does not detect logic or runtime memory bugs in C |
| **Off-Hardware Fuzzing** *(0 bytes in kmod/coord)* | Isolated `cargo-fuzz` + ASan (`fuzz/`, weekly 60 s/target CI): **`>22.2M` executions, `0` crashes/ASan errors** across `fuzz_rpc_med`, `fuzz_gmmu_mirror`, `fuzz_ce_shadow_scan`, `fuzz_coord_wire`, plus deterministic CI property tests | Local campaigns so far were short (**~20–30 s per target**) against **mocked host/GPU callbacks**; no multi-day continuous fuzzing corpus and no kernel-side `syzkaller` over VFIO ioctls yet |
| **AI-Assisted Static Reviews** | Iterative adversarial reviews via `codex exec -m gpt-6.3-astra` across Phase 1 (7 rounds), Phase 2 (4 passes), and Phase 3 (3 rounds); all P0/P1/P2 findings fixed | Useful for catching concrete bugs, **not** a substitute for an independent human kernel/GPU security audit |
| **Live KASAN + Lockdep Sanitizer Run** | Executed on real **RTX 5090 (`GB202`)** under `CONFIG_KASAN=y` + `CONFIG_KASAN_VMALLOC=y` + `CONFIG_PROVE_LOCKING=y` + `CONFIG_DEBUG_LOCKDEP=y` + `CONFIG_DEBUG_ATOMIC_SLEEP=y` Linux `7.0.14`: red-team (`44/44`), 40 s soak + VM1 `SIGKILL`, `4G → 8G` evict/scrub/resize, clean `rmmod` — **`KASAN_HITS=0`, `LOCKDEP_HITS=0`, `KERNEL_BUG_WARNS=0`, `MMU_FAULTS=0`** | **Short (~5 min) run inside a nested-KVM L1 VM** (flat PCI passthrough, no L1 vIOMMU) on **GB202 only**, using WC PRAMIN scrub fallback (host CE scrub `0x90f1` returned `st=0x3b` in L1); no `KCSAN`, no multi-hour soak, and no bare-metal VT-d KASAN run yet |
| **Live 2-VM Adversarial & Crash-Containment Tests** | Bare-metal **RTX 3090 (`GA102`)** and **RTX 5090 (`GB202`)** via [`scripts/live_redteam_suite.sh`](scripts/live_redteam_suite.sh): `44/44` RM/ioctl/`VFIO_DMA_UNMAP` probes blocked (`leaked=0`), coordinator flood check, 60 s soak surviving mid-soak VM1 `SIGKILL` (`errs=0`), `0xDEADBEEF` VRAM scrub (`deadbeef_hits=0`), `0` host MMU faults / warnings | **Author-written userspace tests** running from guest root through stock `nvidia.ko` (`/dev/nvidiactl`) and `VFIO_DMA_UNMAP`—**not** a custom hostile guest kernel driver firing raw arbitrary BAR0/PRAMIN/GMMU/CE bitstreams directly at the mdev |

---

## 4. Honest Assessment: Open Issues, Limitations & Residual Risks

These are the concrete security gaps and structural risks in `open-iov-rs` today:

### 4.1 Structural & Architectural Risks
1. **~82% of the Codebase Is Outside Formal Verification:**
   - Formal verification covers `core/src/` (~18% of LoC, sequential invariants) and `ffi/src/` TCB wrappers. Roughly **82% of the codebase**—`kmod/` (`31.8k` LoC concurrent Linux C), `hw/src/` (`27.0k` LoC safe Rust), `coord/src/` (`3.9k` LoC userspace Rust), and `46` non-TCB FFI wrappers—is **not** formally verified.
   - Historically, almost every serious P0/P1 bug caught in our reviews lived in unverified `kmod/` C or `hw/` Rust (locking, DMA-unmap races, PRAMIN writes, fast-verify/TLB ordering), *not* inside `core/`. Formal proofs only hold if the unverified C/Rust layer passes truthful witnesses and upholds canonical lock order.
2. **Shared Proprietary GSP-RM Firmware (Single Privilege & Failure Domain):**
   - All guests on a physical GPU share one closed-source NVIDIA RISC-V GSP-RM firmware instance with full physical GPU privilege.
   - Any memory-corruption, logic, or assertion bug inside GSP-RM reachable via an allowed RPC or `GSP_RM_CONTROL` payload can wedge the GPU across all tenants—or compromise GPU-level isolation. `open-iov-rs` narrows the interface reaching GSP-RM, but cannot inspect, verify, or patch NVIDIA's firmware.
3. **`GSP_RM_CONTROL` (`fn=76`) Is Denylist-Filtered, Not Allowlist-Only:**
   - While `GSP_RM_ALLOC` classes, raw RPC functions, and runlists are deny-by-default, `GSP_RM_CONTROL` currently blocks 53+ known mutating/board-wide controls and **forwards unknown control IDs on guest-owned handles to GSP-RM**. An undocumented or overlooked privileged/state-mutating RM control ID not on the denylist would still reach GSP-RM.
4. **Hardware Vulnerabilities, GDDR Rowhammer, Side Channels & Shared-Silicon DoS (No SR-IOV / No Confidential Computing):**
   - **GDDR Rowhammer (integrity & confidentiality):** Co-resident VMs share physical GDDR memory chips in adjacent 2 MiB VRAM slices (without full ECC on consumer GeForce GPUs, and published attacks such as `GPUHammer` / `GPUBreach` / `GPUThor` demonstrate DRAM disturbance bit-flips even on ECC-equipped GPUs). Software drivers and hypervisors cannot prevent physical cross-slice bit-flips in shared GDDR.
   - **Microarchitectural & scheduling side channels:** Consumer/workstation GeForce GPUs share L2 caches, memory controllers, SMs, copy engines, PCIe links, power/thermal budgets, and time-sliced hardware runlist schedulers across contexts. Timing, cache (`Invalidate+Compare`), time-slice scheduling (`TimeSlice-Sandwich`), compression (`GPU.zip`), memory-bandwidth, and power/thermal side channels are **not** mitigated (stripping compressed PTE kinds `0x00..=0x06` narrows one compression surface but does not eliminate shared-silicon leakage).
   - **Shared-silicon contention:** A noisy or malicious guest can degrade sibling compute/memory performance or, by triggering an unrecoverable firmware fault, force a quarantine/PF reset (availability DoS).
5. **Confidentiality Over Availability (Quarantine-on-Failure):**
   - When critical teardown or scrub invariants fail (e.g., scrub readback mismatch, `UNSET_PAGE_DIR` failure, drain timeout), `open-iov-rs` fails closed by quarantining the slice, VM session, or PF (and leaking pinned pages to module-lifetime quarantine if PF stop fails) rather than risking cross-tenant memory leakage. An attacker able to wedge GSP-RM can therefore cause an availability DoS until an operator resets/reloads the GPU.

### 4.2 Open Verification & Testing Gaps
6. **No Independent Human Security Audit:**
   - All static reviews, red-team harnesses, and hardware runs to date have been author-led and AI-assisted (`gpt-6.3-astra`). There has been **no independent human kernel/GPU security audit** and no third-party red-team reproduction.
7. **No Hostile Guest Kernel Driver Red-Team Yet:**
   - Our live adversarial suite (`scripts/live_redteam_suite.sh`) drives attacks through stock `nvidia.ko` userspace ioctls and `VFIO_DMA_UNMAP`. A real guest-root attacker can unload `nvidia.ko` and bind a custom guest kernel module to blast arbitrary BAR0, PRAMIN, BAR1, GMMU, GSP message-queue, and CE ring writes directly at `vgpu_rs.ko`. Today those raw-input paths are fuzzed off-hardware (with mocked callbacks), not live against `vgpu_rs.ko` on silicon.
8. **Limited Kernel Sanitizer Scope (`KCSAN`, Bare-Metal VT-d, Multi-Hour Soak):**
   - The Phase 3 KASAN + lockdep run was a ~5-minute nested-KVM L1 run on RTX 5090 (`GB202`) with flat PCI passthrough (no L1 vIOMMU) and WC PRAMIN scrub fallback. Bare-metal VT-d KASAN runs, `CONFIG_KCSAN` (data-race sanitizer), and multi-hour multi-GPU sanitizer soaks (`GA102`, `GB10`) have not been run yet.
9. **Live Red-Team Coverage Gaps Across OSes & Architectures:**
   - Live adversarial + soak tests ran on Linux `570.144` guests on RTX 3090 (`GA102`) and RTX 5090 (`GB202`).
   - **Windows `572.83` (WDDM)** and **DGX Spark `GB10` (`580.178.04`, `aarch64`)** have not yet been run through the live adversarial harness. Experimental GPU families (`AD10x` and unverified `TU10x`/`GA10x`/`GB20x` SKUs) rely on family-level policies without per-SKU live testing.
10. **Spec-Mirroring Policy Tables, Bounded Kani Models & Fuzzing Depth:**
    - Allowlists in `core/src/{allowlist,arch}.rs` prove consistency against our written tables and fail-closed defaults, not completeness against undocumented NVIDIA firmware semantics (as seen when live testing surfaced `0x2081` alloc on GB202 and `GR0+GRCE` runlist-0 on GA102).
    - Kani harnesses bound container capacities under `#[cfg(kani)]` for CBMC tractability. `cargo-fuzz` targets currently run short campaigns with mocked callbacks; `kmod/` VFIO ioctls are not yet fuzzed with `syzkaller`.

---

## 5. Priority Security Roadmap

1. **Convert `GSP_RM_CONTROL` (`fn=76`) from Denylist to Allowlist:** Profile all legitimate control IDs across Linux `570.144`, GB10 `580.178.04`, and Windows `572.83` and switch `GSP_RM_CONTROL` to deny-by-default.
2. **Hostile Guest Kernel-Driver Fuzzer & Expanded Live Matrix (#119):** Build a custom adversarial guest kernel module (no `nvidia.ko`) to fuzz raw BAR0/PRAMIN/BAR1/GSP-queue/CE-ring paths live against a KASAN+lockdep+KCSAN host, and expand live red-teaming to Windows `572.83` (WDDM), DGX Spark `GB10` (`aarch64`), Turing (`TU10x`), and Ada (`AD10x`).
3. **Continue Shrinking Unverified C in `kmod/`:** Follow the `ReleaseMachine` / `ChanSubmitFsm` / `RpcAdmissionState` / `SetPdTable` / `PendingInstState` / `DmaUnmapEscDecision` pattern to migrate remaining channel-lifecycle and BAR1/VAS sync decision logic into Verus-verified Rust.
4. **Community Reviewer Map & Donated Audit Readiness (#118):** Maintain a concise code walkthrough of the highest-risk unverified C/Rust boundary (`kmod/mdev_{mmu,rpc,vfio,ce}.c`, `hw/src/mdev_{mmu,rpc,ce}.rs`) so volunteer researchers—or a future community-funded/donated third-party audit—can jump straight to the trust boundaries (we are a volunteer open-source project with no current budget to commission a paid audit).

---

## 6. Deployment Guidance by Environment

| Environment | Recommendation | Notes |
| :--- | :---: | :--- |
| **Personal homelab / single-user multi-VM workstation** | **Suitable** | VRAM partitioning and crash containment with near-native performance (`99–100%` D2D on tested GPUs). |
| **Internal team / trusted AI dev & CI cluster** | **Suitable with awareness** | Run pinned drivers (`570.144`/`572.83`/`580.178.04`), ship only audited `vgpu_rs.ko` (never `vgpu_rs_fault_test.ko`), keep `vgpu-rs-coord` admin socket `0600`, and monitor host `dmesg` for quarantines/faults. |
| **Semi-trusted internal multi-tenant (sandboxed agents)** | **Use only with explicit risk acceptance** | Accept residual risks from ~82% unverified C/Rust, denylist-filtered `GSP_RM_CONTROL`, shared GSP-RM firmware, GDDR Rowhammer, GPU side channels, and availability DoS via quarantine. |
| **Untrusted public multi-tenant cloud** | **Do not use** | Use hardware SR-IOV / MIG / Confidential Computing GPUs instead. |

---

## 7. Reporting a Security Vulnerability

If you discover a security bug, isolation bypass, privilege escalation, or kernel crash:
- **Preferred:** Open a private report via **[GitHub Security Advisories](https://github.com/luke/open-iov-rs/security/advisories/new)**.
- **Public non-sensitive hardening ideas or reproduction harnesses:** Open a standard GitHub Issue with your kernel version, GPU PCI ID, guest driver version, and minimal reproducer.
- Please do not test against hosts you do not own. Confirmed fixes will be credited (unless you prefer anonymity) and accompanied by regression tests and updated proofs where applicable.

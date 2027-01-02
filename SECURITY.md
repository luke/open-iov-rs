# Security Posture, Architecture & Honest Risk Assessment

This document gives a plain, unvarnished account of how `open-iov-rs` is designed for security, what we have formally verified and red-teamed, what remains **unverified or structurally limited**, and where `open-iov-rs` should—and should **not**—be deployed today.

> [!WARNING]
> **Bottom Line:** `open-iov-rs` is an **actively hardened, pre-1.0 out-of-tree Linux kernel driver** mediating consumer and workstation NVIDIA GPUs that have **no hardware SR-IOV** and **no Confidential Computing (TEE)**. We have invested heavily in defense-in-depth, formal verification (`core/` + `ffi/`), link-time panic-freedom, fuzzing, and live hostile-guest red-teaming—but roughly **82% of the codebase is unverified C/Rust**, all guests share one **closed-source NVIDIA GSP-RM firmware** instance, and there has been **no independent human security audit** yet.
>
> - **Reasonable fit today:** Homelabs, private AI workstations, internal dev/CI/research clusters, and trusted or semi-trusted multi-tenant environments where defense-in-depth, VRAM isolation, and crash containment are valuable.
> - **Not a fit today:** Hostile, untrusted public multi-tenant cloud workloads requiring hardware-enforced isolation or side-channel resistance.

---

## 1. Threat Model & Trust Boundary

### What We Actively Defend Against
A **malicious or compromised guest** (unprivileged userspace or root inside a KVM guest) with full access to its virtualized VFIO-mdev GPU device and optional `AF_VSOCK` coordinator channel attempting to:
- Read or write another VM's VRAM slice or host-reserved GPU memory (via forged GMMU PTEs/PDEs, BAR1 mappings, `PEER` apertures, physical-mode Copy Engine pushbuffers, or stale scrubbed VRAM).
- Access host RAM or bypass IOMMU boundaries (via forged sysmem PTEs, DMA-unmap races against active GPU page tables/doorbells, or unaligned/overlapping channel descriptors).
- Hijack another VM's GSP-RM objects, channels, runlists, or doorbells (via forged client/root handles, `ALLOC_ROOT(hc=0)`, unbanked doorbell tokens, or out-of-range `ChID`/`UPG` indices).
- Mutate board-wide GPU state or leak host secrets (via privileged `GSP_RM_CONTROL` commands, disallowed `GSP_RM_ALLOC` classes, raw BAR0 registers, or raw channel instance-block reads/writes).
- Crash, wedge, or corrupt sibling VMs (via abrupt VM termination, malformed CE pushbuffers, continuation-RPC flooding, or concurrent `VFIO_DMA_UNMAP` storms).
- Starve or probe other tenants via `vgpu-rs-coord` (via `AF_VSOCK` slowloris/connection floods, unregistered CIDs, or cross-tenant status scraping).

### What We Explicitly Trust (Out of Scope)
- **Host Linux kernel, KVM, VFIO, and IOMMU (VT-d / AMD-Vi / SMMUv3)** enforcing DMA isolation for pinned guest pages.
- **Physical NVIDIA GPU silicon** (`TU10x`, `GA10x`, `AD10x`, `GB20x`, `GB10`) enforcing GMMU page tables, runlist isolation, and privilege bits as configured.
- **Proprietary NVIDIA GSP-RM firmware** (`570.144` / `580.178.04`) running on the GPU's RISC-V GSP core.
- **Host `root` operator** and hypervisor configuration (QEMU/Proxmox).

---

## 2. What We Have Done by Design

Rather than bolting filters onto a permissive passthrough layer, `open-iov-rs` is structured around a small, formally verified Rust isolation core (`core/`, `#![no_std]`, `#![forbid(unsafe_code)]`) with fail-closed defaults:

1. **Fail-Closed Hardware & Profile Admission (`core/src/arch.rs`, `hw/src/chip.rs`):**
   - Devices are admitted only when both PCI Vendor/Device ID and live silicon registers (`NV_PMC_BOOT_0` / `NV_PMC_BOOT_42`) match a supported family. Unknown or unsupported GPUs fail closed before unbinding drivers, resizing BARs, or touching firmware.
2. **Disjoint 2 MiB VRAM Slicing, Physical Scrub-Before-Reuse & Terminal Quarantine (`core/src/fbheap.rs`, `core/src/release.rs`, `kmod/vgpu_rs_ce_scrub.c`):**
   - Every discrete VM receives a contiguous, 2 MiB-aligned VRAM slice proven pairwise-disjoint from all other VMs and RM-reserved regions.
   - Slices cannot be reused until the 9-state `ReleaseMachine` confirms preempt, leaf clearing, MMU invalidation, VAS teardown, sysmem unpinning, and a **physical VRAM zero-fill with readback verification** (GPU CE MEMSET or WC PRAMIN; `93 ms` for 4 GiB on RTX 3090, `413 ms` for 8 GiB on RTX 5090). Any readback mismatch or unrecoverable teardown failure transitions blocks/sessions into a **terminal `Quarantined` state**.
3. **Shadow GMMU v2/v3 Translation & Channel Instance-Block Protection (`core/src/{gmmu,leaf,gmmu_ga102,gmmu_v3}.rs`, `hw/src/mdev_mmu.rs`, `kmod/mdev_mmu.c`):**
   - Every guest VAS and BAR1 leaf PTE is translated and bounds-checked into the VM's `VramSlice` or owner-verified pinned guest sysmem. `PEER` apertures, out-of-slice addresses, and overlaps with the host shadow VA hole `[0x00FF_E000_0000, 0x0100_0000_0000)` are rejected.
   - Compressed PTE kinds are sanitized to `0x00..=0x06`; reserved GMMU v2 PDE bits `[63:52]` and `[7:4]` are stripped.
   - Full 4 KiB channel instance blocks (`[inst_base .. inst_base + 0x1000)`) are 4 KiB-alignment checked, pre-protected *before* `GSP_RM_ALLOC` reaches firmware (with targeted rollback on error), write-blocked from raw guest VRAM/BAR1 access, and read-redacted outside the shadowed `+0x200..+0x208` `guest_pdb` overlay. Self-overlapping channel descriptors (`userdMem`/`errorNotifierMem`/`ramfcMem`) are rejected.
4. **Deny-by-Default RPC, Class, Control & Runlist Mediation (`core/src/{allowlist,rpc_med,arch}.rs`, `hw/src/mdev_rpc.rs`, `kmod/mdev_bar.c`):**
   - `GSP_RM_ALLOC` uses an explicit profile-aware class allowlist (unlisted classes return `NV_ERR_NOT_SUPPORTED`).
   - Raw RPC `fn=66` (`RMFS_INIT`) and `fn=82` (`GMMU_UNREGISTER_FAULT_BUFFER`) are denied; 53+ mutating board-wide `GSP_RM_CONTROL` commands (clocks, boost, power policies, fans, thermals, cross-channel disable/recovery, ECC injection, FBSR) are blocked on both guest and internal control paths.
   - Per-VM `(VmId, Generation)` `HandleMap` and `TokenMap` isolate handles across VM reuse; root-client remapping fails closed on miss; `ALLOC_ROOT(hc == 0)` and foreign root prefixes (`0xc1a1..0xc1c0`, unowned `0xc1d0..0xc1df`, `0xc200`) are rejected.
   - Hardware `ChID` and `UPG` banks are disjoint across up to 32 active VMs and disjoint from the host CE scrubber (`UPG 255`, `ChID 2040..=2047`). Unbanked doorbell fallback is disabled; per-engine runlist allowlists block SEC2 and cross-engine runlist abuse.
5. **Host-Owned Copy Engine Shadowing (`core/src/{ce_shadow,ce_precopy}.rs`, `hw/src/mdev_ce.rs`, `kmod/vgpu_rs_ce_shadow.c`):**
   - Physical-mode CE requests are shadowed onto host-owned CE channels with verified circular pushbuffer/GPE leases, strict `LAUNCH_DMA` bitfield masks, `EndSegment` hygiene, unscanned tail zeroing, virtual block-linear surface span checks, and monotonic PTE precopy validation.
   - Non-shadow guest channels force `DENY_PHYSICAL_MODE_CE` and `DENY_AUTH_LEVEL_PRIV`.
6. **Verified Control-Plane Lifecycle & DMA-Unmap Containment (`core/src/rpc_ctrl.rs`, `kmod/mdev_vfio.c`, `kmod/mdev_rpc.c`, `kmod/mdev_mmu.c`):**
   - `set_pd3` prep/commit/unmap lifecycle tracking (`SetPdTable`), stateful RPC admission + untracked-alloc reconciliation (`RpcAdmissionState`), pending channel instance-block reservation (`PendingInstState`), and `VFIO_DMA_UNMAP` escalation/IOMMU-unmap safety (`eval_dma_unmap_escalation`) live in Verus-verified Rust (`core/src/rpc_ctrl.rs`).
   - On `VFIO_DMA_UNMAP` escalation, BAR1 is revoked immediately (`bar1_revoked`, `unmap_mapping_range`), active doorbells (5 s) and inflight ALLOC/CONTROL/FREE/SET_PAGE_DIR RPCs (32 s) are drained under canonical lock order (`unmap_lock → chan_lock → pt_lock → pin_lock`) before tearing down root clients, escalating to session quarantine or PF stop on timeout (and strictly forbidding `dma_unmap_*` unless PF stop is confirmed).
7. **Minimal Production Kernel Surface (`kmod/Makefile`):**
   - Shipping `vgpu_rs.ko` (`6.9 MB` on disk, **`0.72 MiB` runtime ELF** vs `39.4 MiB` in `open-iov-c`) exposes only **3 module parameters** (`bdf`, `hazard_ack`, `boot_gsp`) and **zero** fault-injection symbols, `kprobe`/`kmmio` imports, or debugfs write knobs (enforced on every build by `make elf-audit` + positive-control builds).
8. **Hardened Elastic VRAM Coordinator (`coord/`, `vgpu-rs-coord`):**
   - Zero external crate dependencies; CID-authenticated `AF_VSOCK` transport that rejects unregistered CIDs before spawning, enforces per-CID connection caps (`4`), 5 s per-line deadlines, fresh per-request CID resolution inside `StateTxn`, non-blocking external hooks with durable pre-pause recovery, cross-tenant UUID & host-offset redaction (`to_guest_json`), and `0700`/`0600` + `O_NOFOLLOW` state/lock files.

---

## 3. Verification, Fuzzing & Red-Team Evidence

Every code change is gated by continuous formal verification and testing (see [`docs/VERIFICATION_SCOPE.md`](docs/VERIFICATION_SCOPE.md), [`docs/HARDENING_AUDIT.md`](docs/HARDENING_AUDIT.md), [`docs/PHASE2_VERIFICATION.md`](docs/PHASE2_VERIFICATION.md), and [`docs/PHASE3_VERIFICATION.md`](docs/PHASE3_VERIFICATION.md)):

| Layer / Activity | Scope & Current Result |
| :--- | :--- |
| **Verus Deductive Proofs** *(CI-enforced)* | **`894` verified, `0` errors**, `0` `assume`/`admit`/`external_body`/`#[verifier::external]` across **`19/19` live-wired modules** in `core/src/` |
| **Kani Bounded Model Checking** *(CI-enforced)* | **`54/54` harnesses PASS** covering **`175/175` (`100%`) `TCB_SYMS`** and **`184/230` (`80.0%`)** total C ABI exports in `ffi/src/` |
| **`panic-never` Link Gate** *(CI-enforced)* | **`175/175` `TCB_SYMS`** verified panic-free with `0` unexpected strong/weak relocations + `3/3` negative controls on `x86_64` and `aarch64` |
| **ELF & Architecture Audits** | `KCFLAGS="-Werror" W=1` across all 3 kmod variants + `make elf-audit` (`0` fault/host-video/kprobe leakage; `0` ARM64 `x18` SCS / FP / SIMD instructions in `vgpu_rs_rust.o_shipped`) |
| **Coverage-Guided & Property Fuzzing** *(0 bytes in kmod/coord)* | Isolated `cargo-fuzz` + ASan suite (`fuzz/`, `scripts/run-fuzz.sh`, weekly `.github/workflows/fuzz.yml`): **`>22.2M` executions, `0` crashes / `0` ASan errors / `0` leaks** across `fuzz_rpc_med`, `fuzz_gmmu_mirror`, `fuzz_ce_shadow_scan`, and `fuzz_coord_wire`, plus deterministic CI property suites (`redteam_adversarial`, `rpc_fuzz_props`, `mmu_ce_fuzz_props`, `coord_fuzz_props`) |
| **AI-Assisted Defensive Code Reviews** | Iterative adversarial reviews via `codex exec -m gpt-6.3-astra` across Phase 1 (7 rounds), Phase 2 (4 passes), and Phase 3 (3 rounds); every P0/P1/P2 finding fixed and re-verified |
| **Live KASAN + Lockdep Sanitizer Soak** | Verified on real **RTX 5090 (`GB202`)** inside a `CONFIG_KASAN=y` + `CONFIG_KASAN_VMALLOC=y` + `CONFIG_PROVE_LOCKING=y` + `CONFIG_DEBUG_LOCKDEP=y` + `CONFIG_DEBUG_ATOMIC_SLEEP=y` Linux `7.0.14` kernel: 2-VM hostile-guest red-team (`44/44` blocked, `leaked=0`), 40 s soak + mid-soak VM1 `SIGKILL` (`387,573` VM2 rounds, `errs=0`), live `4G → 8G` evict/scrub/relocate/resume, and clean `rmmod` with **`KASAN_HITS=0`, `LOCKDEP_HITS=0`, `KERNEL_BUG_WARNS=0`, `MMU_FAULTS=0`** |
| **Live 2-VM Hostile-Guest Red-Team & Soak** | Verified on bare-metal **RTX 3090 (`GA102`)** and **RTX 5090 (`GB202`)** via [`scripts/live_redteam_suite.sh`](scripts/live_redteam_suite.sh): **`44/44` hostile RM/ioctl/DMA-unmap probes blocked (`leaked=0`)**, coordinator responsive under slowloris flood, 60 s concurrent soak surviving abrupt mid-soak VM1 `SIGKILL` (`838,858` sibling rounds on 3090; `1,637,196` on 5090, `errs=0`), physical `0xDEADBEEF` VRAM scrub (`deadbeef_hits=0`), live evict/resize/resume, **`0` host MMU faults, `0` kernel warnings** |

---

## 4. Honest Assessment: Open Issues, Limitations & Residual Risks

We want users and reviewers to see the gaps as clearly as the defenses. These are the real, open risks in `open-iov-rs` today:

### 4.1 Structural & Architectural Risks
1. **~82% of the Codebase Is Outside Formal Verification:**
   - Formal verification covers `core/src/` (~18% of LoC, sequential properties) and `ffi/src/` TCB ABI wrappers. Roughly **82% of the codebase**—`kmod/` (`31.8k` LoC concurrent Linux C), `hw/src/` (`27.0k` LoC safe Rust hardware/protocol logic), `coord/src/` (`3.9k` LoC userspace Rust), and `46` non-TCB host-boot/RM FFI wrappers—is **not** formally verified.
   - Historically, almost every serious P0/P1 bug caught in our reviews lived in unverified `kmod/` C or `hw/` Rust (locking, DMA-unmap races, PRAMIN writes, fast-verify/TLB ordering), *not* inside `core/`. Formal proofs only hold if the unverified C/Rust wrapper faithfully passes truthful witnesses and upholds canonical lock order.
2. **Shared Proprietary GSP-RM Firmware (Single Privilege & Failure Domain):**
   - All guests on a physical GPU share a single closed-source NVIDIA RISC-V GSP-RM firmware instance with full physical GPU access.
   - A memory-corruption, logic, or assertion bug inside GSP-RM reachable via any *allowed* RPC or `GSP_RM_CONTROL` payload can wedge the GPU across all tenants—or, in the worst case, compromise GPU-level isolation. `open-iov-rs` shrinks and sanitizes the surface reaching GSP-RM, but cannot inspect, verify, or patch NVIDIA's firmware.
3. **Hardware Side Channels & Shared-Silicon DoS (No SR-IOV / No Confidential Computing):**
   - Consumer/workstation GeForce GPUs share L2 caches, memory controllers, SMs, copy engines, PCIe links, power/thermal envelopes, and hardware runlist schedulers across contexts.
   - Timing, cache, memory-bandwidth, and power/thermal side channels are **not** mitigated. A noisy or malicious guest can also degrade sibling performance (shared compute/bandwidth contention) or, if it triggers an unrecoverable firmware fault, force a quarantine/PF reset (availability DoS).
4. **Confidentiality Over Availability (Quarantine-on-Failure):**
   - When critical teardown or scrub invariants fail (e.g., scrub readback mismatch, `UNSET_PAGE_DIR` failure, drain timeout), `open-iov-rs` fails closed by quarantining the slice, VM session, or PF rather than risking cross-tenant memory leakage. This protects confidentiality/integrity, but means an attacker able to wedge GSP-RM can still cause an availability DoS until an operator resets/reloads the GPU.

### 4.2 Open Verification & Testing Gaps
5. **No Independent Human Security Audit Yet:**
   - Every static review, red-team test, and hardware benchmark to date has been author-led and AI-assisted (`gpt-6.3-astra`). There has been **no independent human kernel/GPU security audit** and no third-party reproduction of the full adversarial test suite.
6. **No `KCSAN` Data-Race Soak Yet (KASAN + Lockdep Completed on RTX 5090):**
   - Phase 3 completed live 2-VM hostile-guest red-team, `SIGKILL` crash-containment soak, and evict/scrub/resize testing under `CONFIG_KASAN` + `CONFIG_KASAN_VMALLOC` + `CONFIG_PROVE_LOCKING` + `CONFIG_DEBUG_LOCKDEP` + `CONFIG_DEBUG_ATOMIC_SLEEP` on RTX 5090 (`GB202`) with `0` hits. However, `CONFIG_KCSAN` (kernel data-race sanitizer) and multi-hour multi-GPU sanitizer runs (e.g., RTX 3090 `GA102`, `GB10`) have not yet been executed.
7. **Live Red-Team Coverage Gaps Across OSes & Architectures:**
   - Phase 2 live hostile-guest red-team + soak tests verified Linux `570.144` guests on RTX 3090 (`GA102`) and RTX 5090 (`GB202`).
   - **Windows `572.83` (WDDM)** and **DGX Spark `GB10` (`580.178.04`, `aarch64`)** have not yet been run through the Phase 2 live red-team harness (DGX Spark was compile + ELF-audited on `aarch64` while keeping its live inference cluster undisturbed; no Windows `572.83` image was staged during Phase 2).
   - Experimental GPU families (`AD10x` and unverified `TU10x`/`GA10x`/`GB20x` SKUs) rely on family-level policies without per-SKU live hardware red-teaming.
8. **Spec-Mirroring Policy Tables & Bounded Kani Models:**
   - Allowlists in `core/src/{allowlist,arch}.rs` prove consistency against our written tables and fail-closed defaults, not completeness against undocumented NVIDIA firmware semantics (as shown when live testing caught `0x2081` alloc on GB202 and `GR0+GRCE` runlist-0 on GA102).
   - Several Kani harnesses bound container capacities under `#[cfg(kani)]` for CBMC tractability (while Verus verifies full production capacities).
9. **Fuzzing Corpus Depth & Kernel-Side Fuzzing:**
   - Phase 3 added coverage-guided `cargo-fuzz` + ASan targets (`fuzz/`, `>22.2M` executions, `0` crashes, scheduled weekly in CI) covering `vgpu_mdev_handle_rpc_v2`, GMMU mirroring, CE shadow scanning, and `vgpu-rs-coord` framing, but the C `kmod/` VFIO/MMIO/PRAMIN layer itself is not yet fuzzed with `syzkaller`.

---

## 5. Priority Security Roadmap

The highest-leverage next steps to meaningfully raise `open-iov-rs`'s security posture are:

1. **Independent Human Security Audit (#119):** External review focused on the highest-risk unverified C/Rust boundary (`kmod/mdev_mmu.c`, `kmod/mdev_rpc.c`, `kmod/mdev_vfio.c`, `kmod/mdev_ce.c`, `hw/src/{mdev_mmu,mdev_rpc,mdev_ce}.rs`).
2. **Expand Live Red-Team Matrix (#118):** Run live adversarial + soak suites on Windows `572.83` WDDM, DGX Spark `GB10` (`580.178.04`), Turing (`TU10x`), and Ada (`AD10x`).
3. **Continue Shrinking Unverified C in `kmod/`:** Follow the `ReleaseMachine` / `ChanSubmitFsm` / `RpcAdmissionState` / `SetPdTable` / `PendingInstState` / `DmaUnmapEscDecision` pattern to migrate remaining channel-lifecycle and BAR1/VAS sync decision logic into Verus-verified Rust.
4. **Extend Sanitizer & Fuzz Coverage:** Run `CONFIG_KCSAN` data-race soaks, multi-hour KASAN/lockdep runs across `GA102`/`GB10`, and `syzkaller` coverage over VFIO-mdev ioctls.

---

## 6. Deployment Guidance by Environment

| Environment | Recommendation | Notes |
| :--- | :---: | :--- |
| **Personal homelab / single-user multi-VM workstation** | **Suitable** | Strong crash containment and VRAM partitioning with near-native performance (`99–100%` D2D). |
| **Internal team / trusted AI dev & CI cluster** | **Suitable with awareness** | Run pinned drivers (`570.144`/`572.83`/`580.178.04`), ship only audited `vgpu_rs.ko` (never `vgpu_rs_fault_test.ko`), keep `vgpu-rs-coord` admin socket `0600`, and monitor host `dmesg` for quarantines/faults. |
| **Semi-trusted multi-tenant (internal departments / sandboxed agents)** | **Use cautiously** | Defense-in-depth blocks direct VRAM/host/RM attacks tested so far, but accept residual risks from unverified `kmod/` C, shared GSP-RM firmware, and GPU side channels/DoS. |
| **Untrusted public multi-tenant cloud** | **Do not use** | Use hardware SR-IOV / MIG / Confidential Computing GPUs instead. |

---

## 7. Reporting a Security Vulnerability

If you discover a security bug, isolation bypass, privilege escalation, or kernel crash:
- **Preferred:** Open a private report via **[GitHub Security Advisories](https://github.com/luke/open-iov-rs/security/advisories/new)**.
- **Public non-sensitive hardening ideas or reproduction harnesses:** Open a standard GitHub Issue with your kernel version, GPU PCI ID, guest driver version, and minimal reproducer.
- Please do not exploit vulnerabilities against hosts you do not own. Confirmed fixes will be credited (unless you prefer anonymity) and accompanied by regression tests and updated proofs where applicable.

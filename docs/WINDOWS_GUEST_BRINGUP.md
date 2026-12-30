# Windows Guest vGPU Bringup — Verified Live Results (`feat/windows-guest`)

Full production bringup of **Windows Server 2022 Evaluation (Desktop Experience)** running the **unmodified NVIDIA Game Ready / WDDM `572.83` (`nvlddmkm.sys`)** driver concurrently alongside **Ubuntu 24.04 Linux (`nvidia-open 570.144`)** on a single **NVIDIA GeForce RTX 3090 (GA102, firmware `570.144`)** via `open-iov-rs` (`vgpu_rs.ko`).

---

## 1. Verified Live Hardware Matrix (Single RTX 3090, Concurrent Windows + Linux)

| Workload / Subsystem | Guest OS & Driver | Verified Live Output |
|---|---|---|
| **PnP / WDDM Init** | Windows Server 2022 + `572.83` | `Status: OK`, `CM_PROB_NONE`, zero Code 43, `AdapterRAM: 4096 MiB` (`pci-4g`), boots in ~32–47 s |
| **NVML / `nvidia-smi.exe`** | Windows Server 2022 + `572.83` | `NVIDIA GeForce RTX 3090, 572.83, 23 MiB, 4096 MiB` |
| **CUDA `sm_86` Compute Kernel** | Windows Server 2022 + `572.83` | `CUDA_KERNEL_4M_SM86: launch=0 sync=0 kerrs=0 kernel+dma=58ms sample0=3 sample1000=10003` |
| **CUDA 64 MiB HtoD/DtoH DMA** | Windows Server 2022 + `572.83` | `64 MiB` round-trip verified bit-exact (`errs=0`) |
| **Direct3D 11.1 Hardware** | Windows Server 2022 + `572.83` | `D3D11_HW: hr=0x0 featureLevel=0xb100 dev=True` |
| **Google Chrome WebGL 2.0 (ANGLE D3D11)** | Windows Server 2022 + `572.83` | `ANGLE (NVIDIA, NVIDIA GeForce RTX 3090 (0x00002204) Direct3D11 vs_5_0 ps_5_0, D3D11)` |
| **Concurrent Linux `570.144`** | Ubuntu 24.04 (`6.8.0`) + `570.144` | Simultaneous `16 MiB` CUDA DMA + graphics running concurrently in **either boot order** (Linux-first → Windows-second & Windows-first → Linux-second) |
| **Host Faults / XIDs** | `kpg-epyc-01` (`7.0.14-28-pve`) | **0 `FAULT_PTE`**, **0 XIDs**, **0 quarantined slices**, **0 Verus/Kani regressions** |

---

## 2. Key Architectural Changes

1. **Windows GSP-RM Enablement (`EnableGpuFirmware=1`):**
   - Official NVIDIA `572.83` DCH ships `gsp_ga10x.bin` (`63.5 MB`) and full GA102 GSP-RM client support inside `nvlddmkm.sys`.
   - Setting `EnableGpuFirmware=1` (DWORD) on the adapter's exact Display Class registry key (`DEVPKEY_Device_Driver`, e.g. `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\0010`) and `Services\nvlddmkm` BEFORE running `pnputil /add-driver nv_dispi.inf /install` boots `nvlddmkm.sys` straight into GSP-RM mode with zero BSODs.

2. **Phase C Physical BAR1 EPT `mmap` (`3 × 64 MiB` in `[64 MiB..256 MiB)`):**
   - Eliminates the `2.1M` trapped BAR1 MMIO VM-exits during Windows `DxgkDdiStartDevice` (reducing init from `30.5 s` WDDM watchdog timeout to `< 5 ms`) while preserving full Verus `FbHeap` VRAM slice isolation.
   - Uses a `2 MiB` Verus RM-reserved host-only VRAM PT pool (`bar1_vram_pt_pool`) for GA102 HUBMMU `4K` / `64K` / `2M` VID_MEM leaf mirroring, initialized and self-tested BEFORE `mdev_register_parent()` (verifying GSP-RM PD0 slots `32..127` are all zero).
   - Never maps any channel `inst_base` page into EPT BAR1, and invalidates/revokes BAR1 HW state whenever a channel's `inst_base` is registered or a VM unloads.

3. **Displayless Multi-VM Mediation (`0xc670`/`0xc67d`/`0xc372` + `NV_FUSE_STATUS_OPT_DISPLAY`):**
   - Emulates `NV_FUSE_STATUS_OPT_DISPLAY = 1` and cleanly returns `NV_ERR_NOT_SUPPORTED (0x56)` on displayless control/alloc calls so both Linux `570.144` and Windows `572.83` operate cleanly as multi-VM render/compute GPUs without contending on the physical Display Engine.

4. **Windows WDDM RPC & Interrupt Support:**
   - **Subtree 0 non-stall engine IRQ forwarding (`0x00b81000`/`0x00b81004`):** Routes GR0/CE completion interrupts cleanly through the Verus-verified `GuestBar0Model` to MSI-X vector 0 for active VMs.
   - **WDDM `DEFERRED_API` (`0x50800101`/`0x50800102`), `INITIALIZE_CTX` (`0x2080012d`), and `PROMOTE_FAULT_METHOD_BUFFERS` (`0xa06c010a`):** Enforces strict `icmd` allowlisting, internal/foreign handle validation, per-VM `ChID` bank bounds, fail-closed `FbHeap`/IOMMU translation, and guest-address restoration on replies.
   - **Cross-OS Golden Context Boot-Order Independence:** Replays only GSP-RM-populated golden buffers (`bid=10`, `bid=11`), leaving guest-owned `bid=9` (`PRIV_ACCESS_MAP`) untouched so Linux-first → Windows-second and Windows-first → Linux-second both work seamlessly.
   - **`DMA_BIT_MASK(40)`:** Keeps all host IOMMU IOVAs within GA102's 40-bit `RAMIN`/`GP_BASE` and 47-bit GMMU V2 `SYS_MEM` fields on AMD-Vi hosts.
   - **CE `RELEASE_WFI` Race Fix:** Only treats host `SEMAPHORE_D`/`SEM_EXECUTE` releases as post-CE completion fences when hardware `RELEASE_WFI` is enabled (`bit 20 == 0` / `bit 16 == 0`), preventing premature PRAMIN readback of in-flight WDDM paging CE page-table writes.

---

## 3. Astra T3 Security Review Resolution

All findings from the independent **Astra Pro T3** audit on `feat/windows-guest` were fixed and verified on live hardware + formal verification (`./scripts/verify.sh`: 27/27 tests, 0 clippy warnings, 461 Verus verified, 15/15 Kani harnesses):
- **C1**: Refused BAR1 EPT mapping of any leaf overlapping `ch->inst_base`; `mdev_protect_inst_base_ptes()` invalidates BAR1 hashes and re-syncs + MMU-flushes immediately.
- **C2**: Made `0xa06c010a` (`PROMOTE_FAULT_METHOD_BUFFERS`) strictly fail-closed on OOB FBMEM, `inst_base` overlap, invalid `asp`, or pin failure, with guest PA restoration on reply.
- **C3**: Added explicit `icmd` allowlist to `DEFERRED_API`, fail-closed internal/foreign handle checks, payload length checks, and consistent `ChID < 128` bank enforcement across direct and deferred paths.
- **C4**: Rejected `upg >= 16` wrap in `RPC_FN_GSP_RM_ALLOC` (`is_chan`), re-queried GSP-RM on engine object allocation, and replaced open doorbell runlist fallback with a strict per-engine hardware runlist allowlist (`GR=0`, `CE=1..2`, `NVDEC=3`, `NVENC=4`) locked after first bind.
- **H1–H6, M1–M6, L2–L5**: Fixed BAR1 sync/revoke races, active-set zero-overflow BAR1 PT tracking, multi-GPU/`queue_linked` non-stall IRQ scoping, `vgpu_hw_bar1_init()` probe ordering + RM-reserved pool scratch + PD0 slot `32..127` zero verification, split `>64K` RPC DoS cap (`<= 4 MiB`), `phys_vram_zero` timing inside `pramin_lock`, `rusd_va` fail-closed + reply restore, displayless reject status offset (`tx + 16`), `TokenMap` re-query leak, golden metadata cleanup, quarantine `vm_id_bitmap` retention, and `< 6.19` VFIO region flag gating.

---

## 4. Upgrade Notes & Windows 11 26H2 Status

- **v0.8 Subsystem ID Reflection (`#57`) on Pre-Existing RTX 3090 Windows VMs:**
  - `open-iov-rs` v0.8 reflects the physical RTX 3090 board's real PCI Subsystem Vendor/Device ID into the mediated device (instead of pinning Gigabyte `1458:4044`).
  - Fresh Windows installations match the host board's real `SUBSYS_*` entry in `nv_dispi.inf` automatically (verified on ASUS Turbo RTX 3090 `1043:87d5`).
  - **Existing pre-v0.8 Windows VMs** on non-Gigabyte RTX 3090 boards will enumerate a new PnP device instance (`PCI\VEN_10DE&DEV_2204&SUBSYS_<REAL_BOARD>`) on first boot after upgrading. Set `EnableGpuFirmware=1` (DWORD) on the new Display Class key before re-enabling the NVIDIA `572.83` driver so `nvlddmkm.sys` does not fall back to legacy non-GSP mode (`0x00820434`).
- **Windows 11 26H2 (`Build 26300`, WDDM 3.2, `#55`) — VERIFIED LIVE PASS (`v0.8.0-alpha.2`):**
  - Both Windows Server 2022 (`20348`, WDDM 3.0) and **Windows 11 26H2 (`26300`, WDDM 3.2)** are verified live with WHQL `572.83` on RTX 3090 (`pci-4g`).
  - **Root causes resolved in `v0.8.0-alpha.2`:**
    1. **WDDM 3.2 async paging CE pipelining (`#70`):** Eliminated the 22.67s QEMU BQL AB-BA deadlock (`22,673 ms -> 25.4 ms`) and shadow-CE mid-batch unsatisfied-`SEMAPHORE_ACQUIRE` circular deadlock (`ho=0xff04000a`), plus stripped HAGS `NV_SCHEDULER` (`0xcbcb`) from `0x0080_0292` and allocs.
    2. **Disable HAGS (`HwSchMode=1`) before driver start:** Windows 11 24H2/26H2 `DxgKrnl` enables HAGS by default, which causes `CM_PROB_FAILED_POST_START` (Code 43) during `DxgkDdiStartDevice`. Setting `HwSchMode=1` (DWORD) + `EnableGpuFirmware=1` (DWORD) and rebooting once before installing/starting `572.83` brings up the GPU cleanly:
       ```powershell
       # Run as Administrator in Windows 11 guest, then reboot BEFORE installing 572.83:
       New-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers" -Name HwSchMode -Value 1 -PropertyType DWord -Force
       if (-not (Test-Path "HKLM:\SYSTEM\CurrentControlSet\Services\nvlddmkm")) {
           New-Item -Path "HKLM:\SYSTEM\CurrentControlSet\Services\nvlddmkm" | Out-Null
       }
       New-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\nvlddmkm" -Name EnableGpuFirmware -Value 1 -PropertyType DWord -Force
       ```
       *(Do not pass `-Force` to `New-Item` on an existing `Services\nvlddmkm` key — PowerShell recreates the key and wipes existing subkeys such as `Parameters`, `NVAPI`, and `NGXCore`, causing Code 43. Also set `EnableGpuFirmware=1` on the adapter's Display Class key under `HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\00xx` if upgrading an existing VM; keep Memory Integrity / HVCI disabled.)*
  - **Verified Live Windows 11 26H2 Output (`pve-bmc-102`, RTX 3090 `0000:01:00.0`, `pci-4g`, `ich9-intel-hda` + `hda-duplex`):**
    - `nvidia-smi`: `NVIDIA GeForce RTX 3090, 572.83, 4096 MiB, 0x87D51043` (`Status: OK`, `CM_PROB_NONE`)
    - Media devices: `NVIDIA Virtual Audio Device (Wave Extensible) (WDM)` + `High Definition Audio Device` (`Status: OK`, `CM_PROB_NONE`)
    - CUDA + Pinned Host + 64 MiB DMA + D3D11: `cuMemAllocHost128M=15ms`, `dma64M=OK` (bit-exact `0xCAFEBABE`), `d3d11_hr=0x0 fl=0xB000` (`D3D_FEATURE_LEVEL_11_0`)
    - Stability & isolation: `Event4101=0` (zero TDRs), `TOTAL_MMU_FAULTS=0`, `shadow stalls=0`, `db p50=512us`, `289 ms` physical teardown VRAM scrub.

---

## 5. Reproduction Script

See [`scripts/win_guest_bringup.sh`](../scripts/win_guest_bringup.sh) for the unattended UEFI OVMF Windows Server 2022 Evaluation + OpenSSH provisioning harness used on `kpg-epyc-01`.

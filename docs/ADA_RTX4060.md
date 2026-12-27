# RTX 4060 (AD107): Windows and Linux guests near native speed

Community report for the desktop RTX 4060 (`10de:2882`), host firmware 570.144. The speed switches below are **off (or
at their slower value) by default**.

## Settings used

Load with `boot_gsp=1 rebar_bar1=0`, then set these in `/sys/module/vgpu_rs/parameters/` before starting a VM:

| Parameter | Value | What it does |
| :--- | :---: | :--- |
| `guest_compr` | 1 | Lets the guest use compressed video memory. The largest single gain. Read the note below. |
| `gsp_poll_us` | 20 | Notices finished work sooner (default 100) |
| `direct_lazy` | 1 | Does not scan the command segments of direct graphics channels |
| `intr_fast` | 1 | Serves the guest's interrupt registers inside KVM. Looks up a KVM function by name: experimental |
| `perf_boost_auto` | 1 | Keeps the highest P-state while a VM submits work |
| `vas_skip`, `vas_root_skip`, `vas_root_skip_ov` | 1 | Page-table sync visits only what was written |
| `pt_overlay_part`, `pt_range_carry`, `pt_path_entry` | 1 | Re-reads only the written part of a page table |
| `walk_gcopy`, `bar1_cache`, `bar1_mark`, `tokq_rl0_stable` | 1 | Avoids repeated reads and queries |
| `pad_fast`, `scan_skip`, `pb_fast` | 1 | Faster command scanning |
| `gpe_run` | 512 | Reads more ring entries at once |
| `wait_ce_ramfc` | 2 | Accepts finished copies sooner on direct channels |

`modinfo vgpu_rs` describes each one. Several accept `2`, which does the full work and counts what the fast path would
have missed.

## Windows guest settings used for the measurements

- **Memory Integrity (Core isolation / HVCI) off.** With it on, Windows runs its own hypervisor inside the VM. On an
  earlier build that made Superposition about 18% slower (2835 against 3444 points) and caused rare 0.4 s freezes.
  Turning it off removes a Windows security feature: a trade-off, not a general recommendation. The current code has not
  been tested with it on.
- **`TdrLevel=0`** (GPU timeout recovery off), left over from debugging. Windows does not reset the driver after a hang.
- **`EnablePreemption=0`** (under `GraphicsDrivers\Scheduler`). About 27% faster on an earlier build (66.8 and 66.5 against
  83.9 and 85.4 fps). One heavy program can then hold up the desktop. Not measured again on the current code.
- `HwSchMode=1` (hardware-accelerated GPU scheduling off) and `EnableGpuFirmware=1`.
- Host: 8 vCPUs pinned to 4 cores, another busy VM kept off those cores, CPU governor `performance`.

## Compressed video memory (`guest_compr`)

The guest used to be told that memory compression is not supported, and compressible page kinds were replaced. The
RTX 4060 has a narrow memory bus and lost about 20% of its speed that way.

With `guest_compr=1` the kind the guest asked for is kept. This is limited on purpose:

- At start the module asks GSP-RM how the card manages compression tags. Only if it reports raw mode, where the hardware
  keys the tags by physical address, can the switch take effect (`guest_compr_hw_ok`).
- The tag field is always written as `1`, the value NVIDIA's open driver uses in this mode. The guest's value is ignored.
- The address, aperture and permission bits still come from the verified translation. A Kani harness checks this.
- GA102/AD10x page tables only. It can only change while no VM exists.

`guest_compr_kept` counts the page-table entries that kept a compressible kind.

**Old tags are reset before a VM gets its memory.** The normal wipe writes zeros through PRAMIN, which does not touch the
compression tags. Without a second step, a VM that got an area another VM had used saw small patches of `0xffffffff` in
2 of 704 fresh 2 MiB blocks. With `guest_compr=1` the module therefore zeroes the whole area once more when the VM is
created, through a compressible mapping (kind `0x09`) in that VM's own, still unused BAR1 slot. That makes the card
rewrite the tags. If this fails, or no BAR1 slot is free, the VM is refused. On a card with a 256 MiB BAR1 there are
three slots, so at most three VMs can run with `guest_compr=1`, and only two if `pt_bar1_read` or `pb_fast` is also on.

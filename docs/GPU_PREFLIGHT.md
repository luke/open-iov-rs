# GPU preflight

Run from the repository root on the Linux host that would load the module:

```sh
bash scripts/probe-gpu.sh
```

Pass a lowercase PCI address such as `0000:01:00.0` to limit the report to one GPU. Find
your card's address locally with `lspci -Dnn`.

The script reads PCI sysfs attributes as your current user, with the GPU's
normal driver still attached. It reports the kernel version, NVIDIA display
device and subsystem IDs, PCI revision, driver, visible IOMMU group member
count, and assigned BAR0/BAR1 sizes from the kernel’s [PCI resource table](https://docs.kernel.org/PCI/sysfs-pci.html). It reads neither PCI register contents nor GPU memory, and
omits PCI addresses, BAR addresses, and IOMMU group paths from stdout. An
unknown BAR size means its assigned range could not be read or decoded.

The inventory approach follows [CUDA Compatibility](https://github.com/zachshallbetter/cuda-compatibility/blob/main/src/cuda_legacy_compat/inventory.py): collect host facts first and leave unavailable facts unknown. CUDA Compatibility queries `nvidia-smi`; this preflight uses Linux PCI sysfs so it can report PCI information without that utility.

Compare the device ID with the [supported GPU matrix](SUPPORTED_GPUS.md).
Meeting the Linux 6.13 version floor does not verify firmware availability,
IOMMU isolation, or guest compatibility. An unknown group count means the
probe could not enumerate that group. The GTX TITAN X (`10de:17c2`) has an
explicit diagnostic because it was the negative-control device used to test
the script.

For a hardware report, attach the preflight output to the relevant
[GitHub issue](https://github.com/luke/open-iov-rs/issues). Include the
open-iov-rs revision and guest OS, guest driver, and workload results if you
also ran a guest. Review any logs you attach for local identifiers.

The probe fixtures can run without a physical GPU:

```sh
bash scripts/test-probe.sh
```

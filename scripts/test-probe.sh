#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -r "$tmp"' EXIT
export PCI_SYSFS_ROOT=$tmp/pci KERNEL_RELEASE=6.13.0
path=$PCI_SYSFS_ROOT/0000:01:00.0
mkdir -p "$path" "$tmp/private-host/nvidia" "$path/iommu_group/devices"
printf '0x10de\n' > "$path/vendor"
printf '0x030000\n' > "$path/class"
printf '0x2204\n' > "$path/device"
printf '0x10de\n' > "$path/subsystem_vendor"
printf '0x1234\n' > "$path/subsystem_device"
printf '0xa1\n' > "$path/revision"
ln -s "$tmp/private-host/nvidia" "$path/driver"
touch "$path/iommu_group/devices/0000:01:00.0"
cat > "$path/resource" <<'RESOURCES'
0x00000000f0000000 0x00000000f0ffffff 0x0000000000040200
0x0000000000000000 0x0000000000000000 0x0000000000000000
RESOURCES
bash probe-gpu.sh > "$tmp/report"
grep -Fq 'Kernel prerequisite: meets 6.13 version floor' "$tmp/report"
grep -Fq 'device: 0x2204' "$tmp/report"
grep -Fq 'driver: nvidia' "$tmp/report"
grep -Fq 'IOMMU group members: 1' "$tmp/report"
grep -Fq 'BAR0 size (bytes): 16777216' "$tmp/report"
grep -Fq 'BAR1 size (bytes): unknown' "$tmp/report"
if grep -Eq 'private-host|0000:01:00.0|f0ffffff' "$tmp/report"; then exit 1; fi
printf '0x17c2\n' > "$path/device"
KERNEL_RELEASE=5.15.0 bash probe-gpu.sh 0000:01:00.0 > "$tmp/report"
grep -Fq 'Kernel prerequisite: below 6.13' "$tmp/report"
grep -Fq 'GTX TITAN X (Maxwell)' "$tmp/report"
printf '0x040300\n' > "$path/class"
if bash probe-gpu.sh > "$tmp/report"; then exit 1; fi
grep -Fq 'No matching NVIDIA display controller' "$tmp/report"
if bash probe-gpu.sh '../../devices' > "$tmp/report" 2>&1; then exit 1; fi
grep -Fq 'Pass a PCI address' "$tmp/report"
printf 'PASS: supported-ID inventory, Maxwell, kernel floor, BAR size and redaction, privacy, audio exclusion, invalid PCI address\n'

#!/usr/bin/env bash
# A paste-safe Linux PCI inventory for the community GPU preflight.
set -eu
root=${PCI_SYSFS_ROOT:-/sys/bus/pci/devices}
release=${KERNEL_RELEASE:-$(uname -r)}
if [[ ! $release =~ ^[0-9]+\.[0-9]+[[:alnum:].+_-]*$ ]]; then
  printf 'Invalid kernel release\n' >&2
  exit 2
fi
if [[ ! -d "$root" ]]; then
  printf 'PCI sysfs is unavailable\n' >&2
  exit 2
fi
if [[ ${1:-} && ! $1 =~ ^[0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]$ ]]; then
  printf 'Pass a PCI address in domain:bus:device.function form\n' >&2
  exit 2
fi
printf 'Kernel: %s\n' "$release"
if [[ $release =~ ^([0-9]+)\.([0-9]+) ]] &&
  (( 10#${BASH_REMATCH[1]} < 6 || (10#${BASH_REMATCH[1]} == 6 && 10#${BASH_REMATCH[2]} < 13) )); then
  printf 'Kernel prerequisite: below 6.13\n'
else
  printf 'Kernel prerequisite: meets 6.13 version floor\n'
fi

# The resource table lists assigned ranges. Reading resource0/resource1
# instead would access device memory, so use only the metadata table.
print_bar_sizes() {
  local table=$1 bar=0 start end flags size
  [[ -r "$table" ]] || return 0
  while read -r start end flags; do
    size=unknown
    if [[ $start =~ ^0x[0-7][[:xdigit:]]{15}$ && $end =~ ^0x[0-7][[:xdigit:]]{15}$ ]] &&
      (( start != 0 && end >= start && end - start < 9223372036854775807 )); then
      size=$((end - start + 1))
    fi
    printf '  BAR%s size (bytes): %s\n' "$bar" "$size"
    bar=$((bar + 1))
    [[ $bar -lt 2 ]] || break
  done < "$table"
  return 0
}

found=0
for dev in "$root"/*; do
  [[ -d "$dev" && ( ! ${1:-} || ${dev##*/} == "$1" ) ]] || continue
  [[ -r "$dev/vendor" && -r "$dev/class" ]] || continue
  read -r vendor < "$dev/vendor"
  read -r class < "$dev/class"
  [[ $vendor == 0x10de && $class == 0x03* ]] || continue
  printf '\nNVIDIA display controller\n'
  seen=0
  for field in device subsystem_vendor subsystem_device revision; do
    if [[ -r "$dev/$field" ]]; then
      read -r value < "$dev/$field"
      [[ $value =~ ^0x[[:xdigit:]]{2,4}$ ]] || value=unknown
    else
      value=unknown
    fi
    if [[ $field == device && $value == 0x17c2 ]]; then
      seen=1
    fi
    printf '  %s: %s\n' "$field" "$value"
  done
  [[ $seen == 0 ]] || printf '  GPU prerequisite: GTX TITAN X (Maxwell), outside supported generations\n'
  driver=$(readlink "$dev/driver" || :)
  driver=${driver##*/}
  case "$driver" in
    nvidia|nouveau|vfio-pci) ;;
    '') driver='unbound or unknown' ;;
    *) driver='other' ;;
  esac
  printf '  driver: %s\n' "$driver"
  if [[ -d "$dev/iommu_group/devices" ]]; then
    members=0
    for member in "$dev/iommu_group/devices/"*; do
      [[ -e "$member" || -L "$member" ]] || continue
      members=$((members + 1))
    done
    printf '  IOMMU group members: %s\n' "$members"
  else
    printf '  IOMMU group members: unknown\n'
  fi
  print_bar_sizes "$dev/resource"
  found=$((found + 1))
done
if [[ $found == 0 ]]; then
  printf '\nNo matching NVIDIA display controller\n'
  exit 1
fi

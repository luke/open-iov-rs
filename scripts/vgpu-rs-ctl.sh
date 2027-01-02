#!/usr/bin/env bash
# Operator CLI for open-iov-lab-rs (GA102 RTX 3090 & GB202 RTX 5090 VFIO-mdev vGPU).
#
# Subcommands:
#   build [--rust-only|--kmod-only]             Build vgpu_rs_rust.o_shipped and vgpu_rs.ko
#   load <bdf> [--unbind]                       Reset PCI GPU, load vgpu_rs.ko, verify mdev types
#   create <bdf> <512m|1g|2g|4g|8g> [uuid]      Create an mdev instance and show Verus FbHeap slice
#   create-parked <bdf> <512m|1g|2g|4g|8g> [uuid] Create an mdev and immediately evict it to 0-VRAM parked state (#101)
#   evict <uuid>                                Scrub & release an mdev's VRAM slice back to FbHeap (#99)
#   resume <uuid> [--size <512m|1g|...|MB>]     Re-acquire a (possibly relocated/resized) VRAM slice (#99, #101)
#   remove <uuid>                               Remove an mdev cleanly (triggers physical VRAM scrub)
#   status [bdf]                                Show module state, mdev inventory, and dmesg warnings
#   unload <bdf> [--force]                      Unload vgpu_rs and verify clean WPR2_HI=0x00000000 teardown

set -euo pipefail

SCRIPT_SOURCE="${BASH_SOURCE[0]}"
if command -v readlink >/dev/null 2>&1; then
    SCRIPT_SOURCE="$(readlink -f "${SCRIPT_SOURCE}" 2>/dev/null || printf '%s' "${SCRIPT_SOURCE}")"
fi
SCRIPT_DIR="$(cd "$(dirname "${SCRIPT_SOURCE}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
KMOD_DIR="${ROOT_DIR}/kmod"
RUST_OBJ="${KMOD_DIR}/vgpu_rs_rust.o_shipped"
KO_FILE="${KMOD_DIR}/vgpu_rs.ko"
MOD_NAME="vgpu_rs"

REQUIRED_FW_GA102=(
    "nvidia/ga102/gsp/gsp-570.144.bin"
    "nvidia/ga102/gsp/bootloader-570.144.bin"
    "nvidia/ga102/gsp/booter_load-570.144.bin"
    "nvidia/ga102/gsp/booter_unload-570.144.bin"
)

REQUIRED_FW_AD102=(
    "nvidia/ad102/gsp/gsp-570.144.bin"
    "nvidia/ad102/gsp/bootloader-570.144.bin"
    "nvidia/ad102/gsp/booter_load-570.144.bin"
    "nvidia/ad102/gsp/booter_unload-570.144.bin"
)

REQUIRED_FW_TU102=(
    "nvidia/tu102/gsp/gsp-570.144.bin"
    "nvidia/tu102/gsp/bootloader-570.144.bin"
    "nvidia/tu102/gsp/booter_load-570.144.bin"
    "nvidia/tu102/gsp/booter_unload-570.144.bin"
)

REQUIRED_FW_TU116=(
    "nvidia/tu116/gsp/gsp-570.144.bin"
    "nvidia/tu116/gsp/bootloader-570.144.bin"
    "nvidia/tu116/gsp/booter_load-570.144.bin"
    "nvidia/tu116/gsp/booter_unload-570.144.bin"
)

REQUIRED_FW_GB202=(
    "nvidia/gb202/gsp/gsp-570.144.bin"
    "nvidia/gb202/gsp/bootloader-570.144.bin"
    "nvidia/gb202/gsp/fmc-570.144.bin"
)

REQUIRED_FW_GB20B=(
    "nvidia/580.178.04/gsp_ga10x.bin"
    "nvidia/580.178.04/gb20b_boot_bundle.bin"
)

info() {
    printf '[vgpu-rs-ctl] %s\n' "$*"
}

warn() {
    printf '[vgpu-rs-ctl] WARNING: %s\n' "$*" >&2
}

die() {
    printf '[vgpu-rs-ctl] ERROR: %s\n' "$*" >&2
    exit 1
}

usage() {
    cat <<'EOF'
Usage: vgpu-rs-ctl.sh <command> [args...]

Commands:
  build [--rust-only|--kmod-only]
      Build vgpu_rs_rust.o_shipped and/or vgpu_rs.ko.
      Respects KDIR if set in the environment.

  load <bdf[,bdf2,...]> [--unbind]
      Verify GPU driver binding (vfio-pci or unbound; pass --unbind to release
      another driver), perform PCI function reset, load vgpu_rs.ko with
      hazard_ack=1 boot_gsp=1, and verify mdev_supported_types appear on each PF.

  create <bdf> <512m|1g|2g|4g|8g> [uuid] [--json]
      Create a pci-512m, pci-1g, pci-2g, pci-4g, or pci-8g mdev instance. Generates
      a UUID via uuidgen if omitted. Prints the created sysfsdev path and Verus FbHeap slice.

  create-parked <bdf> <512m|1g|2g|4g|8g> [uuid] [--json]
      Create an mdev and immediately evict it into 0-VRAM parked state (releasing
      its active vm_id, bar1_slot, and VRAM slice for 64+ parked VM density, #101).

  evict <uuid> [--json]
      Quiesce, physically scrub, and release an mdev's VRAM slice, vm_id, and
      bar1_slot back to Verus FbHeap so another VM can use them (#99, #101).

  resume <uuid> [--size <512m|1g|2g|4g|8g|MB>] [--json]
      Re-acquire a clean VRAM slice (at any free 2 MiB-aligned base, optionally
      resized to --size) with a new OwnerKey generation for an evicted mdev (#99, #101).

  remove <uuid>
      Remove an active mdev instance cleanly, triggering real physical WC
      PRAMIN VRAM scrubbing and readback verification.

  status [bdf[,bdf2,...]] [--json]
      Show vgpu_rs module status, active mdev UUIDs/types, available instances
      (pci-512m..pci-8g), and recent vgpu_rs dmesg warnings/errors (pass --json
      for machine-readable output consumed by companion orchestrators).

  unload [bdf[,bdf2,...]] [--force]
      Refuse if active mdevs remain unless --force is passed (which removes
      them cleanly first), unload vgpu_rs, and verify
      "M3.1 [...] teardown CLEAN on <bdf> (WPR2_HI=0x00000000" for every PF in dmesg.

Examples:
  ./scripts/vgpu-rs-ctl.sh build
  sudo ./scripts/vgpu-rs-ctl.sh load 0000:81:00.0
  sudo ./scripts/vgpu-rs-ctl.sh create 0000:81:00.0 8g
  ./scripts/vgpu-rs-ctl.sh status 0000:81:00.0
  sudo ./scripts/vgpu-rs-ctl.sh remove <uuid>
  sudo ./scripts/vgpu-rs-ctl.sh unload 0000:81:00.0
EOF
}

require_root() {
    if [[ "${EUID}" -ne 0 ]]; then
        die "This command must be run as root (try sudo)."
    fi
}

to_lower() {
    printf '%s' "$1" | tr '[:upper:]' '[:lower:]'
}

normalize_bdf() {
    local raw
    raw="$(to_lower "$1")"
    if [[ "${raw}" =~ ^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$ ]]; then
        printf '%s\n' "${raw}"
    elif [[ "${raw}" =~ ^[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$ ]]; then
        printf '0000:%s\n' "${raw}"
    else
        die "Invalid PCI BDF '${1}' (expected e.g. 0000:81:00.0 or 81:00.0)."
    fi
}

normalize_bdf_list() {
    local raw="$1"
    [[ -n "${raw}" ]] || die "Empty BDF list."
    [[ "${raw}" != *$'\n'* && "${raw}" != *$'\r'* ]] || die "Invalid BDF list (contains newline)."
    [[ "${raw}" != *, && "${raw}" != ,* && "${raw}" != *,,* ]] || die "Invalid BDF list '${raw}' (empty entry)."
    local parts=()
    IFS=',' read -r -a parts <<< "${raw}"
    [[ "${#parts[@]}" -ge 1 && "${#parts[@]}" -le 8 ]] || die "Invalid BDF list '${raw}' (expected 1..8 BDFs)."
    local part norm seen=""
    local out=()
    for part in "${parts[@]}"; do
        part="${part#"${part%%[![:space:]]*}"}"
        part="${part%"${part##*[![:space:]]}"}"
        [[ -n "${part}" ]] || die "Invalid BDF list '${raw}' (empty entry)."
        norm="$(normalize_bdf "${part}")" || exit 1
        if [[ ",${seen}," == *",${norm},"* ]]; then
            die "Duplicate PCI BDF '${norm}' in list '${raw}'."
        fi
        seen="${seen:+${seen},}${norm}"
        out+=("${norm}")
    done
    local joined
    joined="$(IFS=,; printf '%s' "${out[*]}")"
    printf '%s\n' "${joined}"
}

validate_uuid() {
    local u="$1"
    if [[ ! "${u}" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]]; then
        die "Invalid UUID '${u}'."
    fi
}

is_module_loaded() {
    [[ -d "/sys/module/${MOD_NAME}" ]]
}

detect_loaded_bdf() {
    local param_file="/sys/module/${MOD_NAME}/parameters/bdf"
    if [[ -r "${param_file}" ]]; then
        local val
        val="$(tr -d '\n\r ' < "${param_file}")"
        if [[ -n "${val}" ]]; then
            normalize_bdf_list "${val}"
            return 0
        fi
    fi
    return 1
}

dmesg_line_count() {
    if dmesg >/dev/null 2>&1; then
        dmesg | tail -n 1 || true
    fi
}

dmesg_since_line() {
    local mark="$1"
    if dmesg >/dev/null 2>&1; then
        if [[ -z "${mark}" ]]; then
            dmesg
        else
            dmesg | awk -v m="${mark}" '{lines[NR]=$0; if ($0==m) last=NR} END {start=(last ? last+1 : (NR>80 ? NR-79 : 1)); for (i=start; i<=NR; i++) print lines[i]}'
        fi
    fi
}

check_firmware_files() {
    local bdf="$1"
    local pci_dev="/sys/bus/pci/devices/${bdf}"
    local vendor="" device="" chip="GA10x" fw_ver="570.144"
    local fw_list=("${REQUIRED_FW_GA102[@]}")
    if [[ -r "${pci_dev}/vendor" && -r "${pci_dev}/device" ]]; then
        vendor="$(to_lower "$(tr -d '\n\r ' < "${pci_dev}/vendor")")"
        device="$(to_lower "$(tr -d '\n\r ' < "${pci_dev}/device")")"
    fi
    if [[ -n "${vendor}" && "${vendor}" != "0x10de" ]]; then
        die "Unsupported non-NVIDIA PCI device ${bdf} (${vendor}:${device})."
    fi
    case "${device}" in
        0x2e12)
            chip="GB20B"
            fw_ver="580.178.04"
            fw_list=("${REQUIRED_FW_GB20B[@]}")
            ;;
        0x2b*|0x2c*|0x2f*)
            chip="GB20x"
            fw_ver="570.144"
            fw_list=("${REQUIRED_FW_GB202[@]}")
            ;;
        0x26*|0x27*|0x28*)
            chip="AD10x"
            fw_ver="570.144"
            fw_list=("${REQUIRED_FW_AD102[@]}")
            ;;
        0x1e*|0x1f0*|0x1f1*|0x1f3*|0x1f4*|0x1f5*|0x1f7*)
            chip="TU10x"
            fw_ver="570.144"
            fw_list=("${REQUIRED_FW_TU102[@]}")
            ;;
        0x1f8*|0x1f9*|0x1fa*|0x1fb*|0x1fd*|0x1ff*|0x21*)
            chip="TU11x"
            fw_ver="570.144"
            fw_list=("${REQUIRED_FW_TU116[@]}")
            ;;
        0x22*|0x24*|0x25*|"")
            chip="GA10x"
            fw_ver="570.144"
            fw_list=("${REQUIRED_FW_GA102[@]}")
            ;;
        *)
            # Let the kernel's verified vgpu_chip_detect_v1 be the authoritative
            # fail-closed gate for any other NVIDIA device ID.
            return 0
            ;;
    esac

    local missing=()
    local fw
    for fw in "${fw_list[@]}"; do
        if [[ ! -f "/lib/firmware/${fw}" && ! -f "/lib/firmware/${fw}.zst" && ! -f "/lib/firmware/${fw}.xz" ]]; then
            missing+=("/lib/firmware/${fw}")
        fi
    done
    if [[ "${#missing[@]}" -gt 0 ]]; then
        die "Missing ${chip} ${fw_ver} GSP firmware file(s): ${missing[*]}"
    fi
}

list_mdevs_for_bdf() {
    local bdf="$1"
    local types_dir="/sys/bus/pci/devices/${bdf}/mdev_supported_types"
    local found=()
    if [[ -d "${types_dir}" ]]; then
        local dev
        shopt -s nullglob
        for dev in "${types_dir}"/*/devices/*; do
            if [[ -e "${dev}" ]]; then
                found+=("$(basename "${dev}")")
            fi
        done
        shopt -u nullglob
    fi
    if [[ "${#found[@]}" -gt 0 ]]; then
        printf '%s\n' "${found[@]}" | sort -u
    fi
}

list_vgpu_rs_mdevs() {
    local drv_dir="/sys/bus/mdev/drivers/vgpu_rs_mdev"
    local found=()
    if [[ -d "${drv_dir}" ]]; then
        local entry base
        shopt -s nullglob
        for entry in "${drv_dir}"/*; do
            base="$(basename "${entry}")"
            if [[ "${base}" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]]; then
                found+=("${base}")
            fi
        done
        shopt -u nullglob
    fi
    if [[ "${#found[@]}" -gt 0 ]]; then
        printf '%s\n' "${found[@]}" | sort -u
    fi
}

cmd_build() {
    local mode="all"
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --rust-only)
                [[ "${mode}" == "all" ]] || die "Cannot combine --rust-only and --kmod-only."
                mode="rust"
                ;;
            --kmod-only)
                [[ "${mode}" == "all" ]] || die "Cannot combine --rust-only and --kmod-only."
                mode="kmod"
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                die "Unknown build option '$1'."
                ;;
        esac
        shift
    done

    if [[ ! -f "${KMOD_DIR}/Makefile" && -f "${ROOT_DIR}/dkms.conf" ]]; then
        if [[ "${mode}" == "rust" ]]; then
            die "DKMS package installs prebuilt vgpu_rs_rust.o_shipped; '--rust-only' requires a full git checkout."
        fi
        require_root
        command -v dkms >/dev/null 2>&1 || die "dkms not found in PATH; install dkms to build from ${ROOT_DIR}."
        local pkg_name pkg_ver kver
        pkg_name="$(sed -nE 's/^PACKAGE_NAME="([^"]+)"/\1/p' "${ROOT_DIR}/dkms.conf" | head -n 1)"
        pkg_ver="$(sed -nE 's/^PACKAGE_VERSION="([^"]+)"/\1/p' "${ROOT_DIR}/dkms.conf" | head -n 1)"
        [[ -n "${pkg_name}" && -n "${pkg_ver}" ]] || die "Could not parse PACKAGE_NAME/PACKAGE_VERSION from ${ROOT_DIR}/dkms.conf."
        kver="$(uname -r)"
        if [[ -n "${KDIR:-}" ]]; then
            local krel_file="${KDIR}/include/config/kernel.release"
            [[ -r "${krel_file}" ]] || die "KDIR='${KDIR}' does not contain readable include/config/kernel.release."
            kver="$(tr -d '\n\r ' < "${krel_file}")"
        fi
        info "Detected DKMS source tree (${ROOT_DIR}); rebuilding ${pkg_name}/${pkg_ver} for kernel ${kver} via dkms..."
        local status_out
        status_out="$(dkms status -m "${pkg_name}" -v "${pkg_ver}" 2>/dev/null || true)"
        if [[ "${status_out}" != *"${pkg_ver}"* ]]; then
            dkms add -m "${pkg_name}" -v "${pkg_ver}"
        fi
        dkms build -m "${pkg_name}" -v "${pkg_ver}" -k "${kver}"
        dkms install -m "${pkg_name}" -v "${pkg_ver}" -k "${kver}" --force
        info "Installed ${pkg_name}/${pkg_ver} for kernel ${kver} via dkms."
        return 0
    fi

    local make_args=(-C "${KMOD_DIR}")
    if [[ -n "${KDIR:-}" ]]; then
        make_args+=("KDIR=${KDIR}")
    fi

    if [[ "${mode}" == "all" || "${mode}" == "rust" ]]; then
        info "Building verified Rust kernel static object (${RUST_OBJ})..."
        make "${make_args[@]}" rust-obj
        [[ -f "${RUST_OBJ}" ]] || die "Build succeeded but ${RUST_OBJ} is missing."
        info "Built ${RUST_OBJ}"
    fi

    if [[ "${mode}" == "all" || "${mode}" == "kmod" ]]; then
        [[ -f "${RUST_OBJ}" ]] || die "${RUST_OBJ} not found; run 'build' or 'build --rust-only' first."
        info "Building Linux kernel module (${KO_FILE})..."
        make "${make_args[@]}" modules
        [[ -f "${KO_FILE}" ]] || die "Build succeeded but ${KO_FILE} is missing."
        info "Built ${KO_FILE}"
    fi
}

mdev_type_prefix() {
    local bdf="$1"
    local pci_dev="/sys/bus/pci/devices/${bdf}"
    if [[ -L "${pci_dev}/driver" ]]; then
        basename "$(readlink -f "${pci_dev}/driver")"
        return 0
    fi
    printf 'pci'
}

resolve_mdev_type() {
    local bdf="$1"
    local raw="$2"
    local size=""
    case "${raw}" in
        512m|pci-512m|*-512m) size="512m" ;;
        1g|pci-1g|*-1g)       size="1g" ;;
        2g|pci-2g|*-2g)       size="2g" ;;
        4g|pci-4g|*-4g)       size="4g" ;;
        8g|pci-8g|*-8g)       size="8g" ;;
        *) return 1 ;;
    esac
    local types_dir="/sys/bus/pci/devices/${bdf}/mdev_supported_types"
    local pfx
    pfx="$(mdev_type_prefix "${bdf}")"
    if [[ -d "${types_dir}/${pfx}-${size}" ]]; then
        printf '%s-%s' "${pfx}" "${size}"
        return 0
    fi
    if [[ -d "${types_dir}/pci-${size}" ]]; then
        printf 'pci-%s' "${size}"
        return 0
    fi
    printf '%s-%s' "${pfx}" "${size}"
}

cmd_load() {
    require_root
    local raw_bdf=""
    local do_unbind=0

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --unbind)
                do_unbind=1
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            -*)
                die "Unknown load option '$1'."
                ;;
            *)
                if [[ -z "${raw_bdf}" ]]; then
                    raw_bdf="$1"
                else
                    die "Unexpected extra argument '$1' to load."
                fi
                ;;
        esac
        shift
    done

    [[ -n "${raw_bdf}" ]] || die "Usage: vgpu-rs-ctl.sh load <bdf[,bdf2,...]> [--unbind]"
    local bdf_list
    bdf_list="$(normalize_bdf_list "${raw_bdf}")"
    local bdfs=()
    local b
    IFS=',' read -r -a bdfs <<< "${bdf_list}"

    if is_module_loaded; then
        die "Module ${MOD_NAME} is already loaded. Run 'unload' first."
    fi

    # Validate every PCI device, firmware, and driver binding BEFORE modifying any GPU.
    for b in "${bdfs[@]}"; do
        local pci_dev="/sys/bus/pci/devices/${b}"
        [[ -d "${pci_dev}" ]] || die "PCI device ${pci_dev} does not exist."
        check_firmware_files "${b}"
    done

    for b in "${bdfs[@]}"; do
        local pci_dev="/sys/bus/pci/devices/${b}"
        if [[ -L "${pci_dev}/driver" ]]; then
            local drv
            drv="$(basename "$(readlink -f "${pci_dev}/driver")")"
            if [[ "${drv}" == "vfio-pci" ]]; then
                info "PCI device ${b} is bound to vfio-pci (safe for vgpu_rs takeover)."
            elif [[ "${do_unbind}" -eq 1 ]]; then
                warn "Unbinding ${b} from driver '${drv}' as requested by --unbind..."
                echo "${b}" > "${pci_dev}/driver/unbind"
            else
                die "PCI device ${b} is bound to '${drv}' (expected vfio-pci or unbound). Unbind it first or pass --unbind."
            fi
        else
            info "PCI device ${b} is unbound (ready for vgpu_rs)."
        fi
    done

    # Ensure VFIO / mdev core modules are available if built as modules.
    modprobe mdev 2>/dev/null || true
    modprobe vfio_iommu_type1 2>/dev/null || true

    # Perform PCI function reset on every requested GPU so each enters a clean pre-WPR2 state.
    local max_wait=0
    for b in "${bdfs[@]}"; do
        local pci_dev="/sys/bus/pci/devices/${b}"
        if [[ -w "${pci_dev}/reset" ]]; then
            local reset_wait=2
            if [[ -r "${pci_dev}/device" ]]; then
                case "$(to_lower "$(tr -d '\n\r ' < "${pci_dev}/device")")" in
                    0x2b*|0x2c*|0x2f*) reset_wait=4 ;;
                esac
            fi
            info "Performing PCI function reset on ${b}..."
            echo 1 > "${pci_dev}/reset"
            (( reset_wait > max_wait )) && max_wait="${reset_wait}"
        else
            warn "${pci_dev}/reset is not writable; proceeding without explicit sysfs PCI reset."
        fi
    done
    if (( max_wait > 0 )); then
        sleep "${max_wait}"
    fi

    local mark
    mark="$(dmesg_line_count)"

    if [[ -f "${KO_FILE}" ]]; then
        info "Loading ${KO_FILE} (bdf=${bdf_list} hazard_ack=1 boot_gsp=1)..."
        insmod "${KO_FILE}" "bdf=${bdf_list}" hazard_ack=1 boot_gsp=1
    else
        info "Loading installed module ${MOD_NAME} via modprobe (bdf=${bdf_list} hazard_ack=1 boot_gsp=1)..."
        modprobe "${MOD_NAME}" "bdf=${bdf_list}" hazard_ack=1 boot_gsp=1
    fi

    # Verify mdev_supported_types appear on every claimed PF.
    for b in "${bdfs[@]}"; do
        local types_dir="/sys/bus/pci/devices/${b}/mdev_supported_types"
        local waited=0
        while [[ ! -d "${types_dir}" && "${waited}" -lt 20 ]]; do
            sleep 0.25
            waited=$((waited + 1))
        done

        if [[ ! -d "${types_dir}" ]]; then
            dmesg_since_line "${mark}" | grep -E 'vgpu_rs' | tail -n 20 >&2 || true
            die "Module loaded, but ${types_dir} did not appear."
        fi

        local pfx missing_types=() t
        pfx="$(mdev_type_prefix "${b}")"
        for t in "${pfx}-1g" "${pfx}-2g" "${pfx}-4g" "${pfx}-8g"; do
            if [[ ! -d "${types_dir}/${t}" ]]; then
                missing_types+=("${t}")
            fi
        done
        if [[ "${#missing_types[@]}" -gt 0 ]]; then
            die "Missing expected mdev type(s) under ${types_dir}: ${missing_types[*]}"
        fi

        info "Loaded ${MOD_NAME} on ${b}; available mdev types:"
        for t in "${pfx}-512m" "${pfx}-1g" "${pfx}-2g" "${pfx}-4g" "${pfx}-8g"; do
            if [[ -d "${types_dir}/${t}" ]]; then
                local avail desc
                avail="$(cat "${types_dir}/${t}/available_instances" 2>/dev/null || printf '?')"
                desc="$(tr '\n' ' ' < "${types_dir}/${t}/description" 2>/dev/null || true)"
                printf '  %-14s available=%s  %s\n' "${t}" "${avail}" "${desc}"
            fi
        done
    done
}

emit_mdev_json() {
    local uuid="$1"
    local mpath="/sys/bus/mdev/devices/${uuid}"
    local mtype="unknown" parent="unknown" raw_slice=""
    if [[ -L "${mpath}/mdev_type" ]]; then
        mtype="$(basename "$(readlink -f "${mpath}/mdev_type")")"
    fi
    if [[ -e "${mpath}" ]]; then
        parent="$(basename "$(dirname "$(readlink -f "${mpath}")")")"
    fi
    raw_slice="$(cat "${mpath}/vram_slice" 2>/dev/null || true)"
    local s_base="0x0" s_size="0x0" s_gen="0" s_vmid="0" s_bslot="trapped" s_state="unknown" tok
    for tok in ${raw_slice}; do
        case "${tok}" in
            base=*)      s_base="${tok#base=}" ;;
            size=*)      s_size="${tok#size=}" ;;
            gen=*)       s_gen="${tok#gen=}" ;;
            vm_id=*)     s_vmid="${tok#vm_id=}" ;;
            bar1_slot=*) s_bslot="${tok#bar1_slot=}" ;;
            state=*)     s_state="${tok#state=}" ;;
        esac
    done
    local size_bytes=$(( s_size ))
    local size_mb=$(( size_bytes >> 20 ))
    printf '{"uuid":"%s","type":"%s","parent":"%s","sysfsdev":"%s","base":"%s","size_hex":"%s","size_bytes":%d,"size_mb":%d,"gen":%d,"vm_id":%d,"bar1_slot":"%s","state":"%s"}' \
        "${uuid}" "${mtype}" "${parent}" "${mpath}" "${s_base}" "${s_size}" \
        "${size_bytes}" "${size_mb}" "$((10#${s_gen}))" "$((10#${s_vmid}))" "${s_bslot}" "${s_state}"
}

cmd_create() {
    require_root
    local json_out=0
    local pos=()
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --json) json_out=1 ;;
            *) pos+=("$1") ;;
        esac
        shift
    done
    [[ "${#pos[@]}" -ge 2 && "${#pos[@]}" -le 3 ]] || die "Usage: vgpu-rs-ctl.sh create <bdf> <512m|1g|2g|4g|8g> [uuid] [--json]"

    local bdf profile mtype uuid
    bdf="$(normalize_bdf "${pos[0]}")"
    profile="${pos[1]}"
    mtype="$(resolve_mdev_type "${bdf}" "${profile}")" \
        || die "Invalid profile '${profile}' (expected 512m, 1g, 2g, 4g, or 8g)."

    if [[ "${#pos[@]}" -eq 3 ]]; then
        uuid="${pos[2]}"
    else
        if command -v uuidgen >/dev/null 2>&1; then
            uuid="$(uuidgen)"
        elif [[ -r /proc/sys/kernel/random/uuid ]]; then
            uuid="$(cat /proc/sys/kernel/random/uuid)"
        else
            die "uuidgen not found and /proc/sys/kernel/random/uuid unreadable; supply [uuid] explicitly."
        fi
    fi
    uuid="$(to_lower "${uuid}")"
    validate_uuid "${uuid}"

    local type_dir="/sys/bus/pci/devices/${bdf}/mdev_supported_types/${mtype}"
    [[ -w "${type_dir}/create" ]] || die "mdev type ${type_dir} is not available (is vgpu_rs loaded on ${bdf}?)."

    local avail
    avail="$(cat "${type_dir}/available_instances")"
    if [[ "${avail}" -le 0 ]]; then
        die "No available instances left for ${mtype} on ${bdf} (available_instances=${avail})."
    fi

    local mdev_path="/sys/bus/mdev/devices/${uuid}"
    [[ ! -e "${mdev_path}" ]] || die "mdev ${uuid} already exists at ${mdev_path}."

    local mark
    mark="$(dmesg_line_count)"

    [[ "${json_out}" -eq 0 ]] && info "Creating ${mtype} mdev ${uuid} on ${bdf}..."
    echo "${uuid}" > "${type_dir}/create"

    [[ -e "${mdev_path}" ]] || die "mdev creation did not produce ${mdev_path}."

    if [[ "${json_out}" -eq 1 ]]; then
        emit_mdev_json "${uuid}"
        printf '\n'
        return 0
    fi

    printf 'sysfsdev=%s\n' "${mdev_path}"
    printf 'uuid=%s\n' "${uuid}"
    printf 'type=%s\n' "${mtype}"

    local slice_line
    slice_line="$(dmesg_since_line "${mark}" | grep -E "created mdev ${uuid}|real VRAM slice=" | tail -n 1 || true)"
    if [[ -n "${slice_line}" ]]; then
        printf 'fbheap=%s\n' "${slice_line}"
    else
        warn "Created ${mdev_path}, but could not read Verus FbHeap slice line from dmesg."
    fi
}

cmd_remove() {
    require_root
    [[ $# -eq 1 ]] || die "Usage: vgpu-rs-ctl.sh remove <uuid>"

    local uuid
    uuid="$(to_lower "$1")"
    validate_uuid "${uuid}"

    local mdev_path="/sys/bus/mdev/drivers/vgpu_rs_mdev/${uuid}"
    [[ -w "${mdev_path}/remove" ]] || die "vgpu_rs mdev ${uuid} not found at ${mdev_path}."

    local mark
    mark="$(dmesg_line_count)"

    info "Removing mdev ${uuid} (triggers physical WC VRAM scrub + readback verify)..."
    echo 1 > "${mdev_path}/remove"

    if [[ -e "/sys/bus/mdev/devices/${uuid}" ]]; then
        die "mdev ${uuid} still exists after remove."
    fi

    local scrub_lines
    scrub_lines="$(dmesg_since_line "${mark}" | grep -E "physically scrubbed|physical VRAM scrub|removed mdev ${uuid}" || true)"
    if [[ -n "${scrub_lines}" ]]; then
        printf '%s\n' "${scrub_lines}"
    fi
    info "Removed mdev ${uuid}."
}

cmd_status() {
    local bdf="" json_out=0
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --json) json_out=1 ;;
            *) bdf="$(normalize_bdf_list "$1")" ;;
        esac
        shift
    done
    if [[ -z "${bdf}" ]] && is_module_loaded; then
        bdf="$(detect_loaded_bdf || true)"
    fi
    local bdfs=()
    if [[ -n "${bdf}" ]]; then
        IFS=',' read -r -a bdfs <<< "${bdf}"
    fi

    if [[ "${json_out}" -eq 1 ]]; then
        local mod_state="not_loaded" refcnt="0" p_bdf="" p_gsp="" p_ack=""
        if is_module_loaded; then
            mod_state="loaded"
            refcnt="$(cat "/sys/module/${MOD_NAME}/refcnt" 2>/dev/null || printf '0')"
            p_bdf="$(cat "/sys/module/${MOD_NAME}/parameters/bdf" 2>/dev/null || true)"
            p_gsp="$(cat "/sys/module/${MOD_NAME}/parameters/boot_gsp" 2>/dev/null || true)"
            p_ack="$(cat "/sys/module/${MOD_NAME}/parameters/hazard_ack" 2>/dev/null || true)"
        fi
        printf '{"module":{"state":"%s","refcnt":%d,"bdf":"%s","boot_gsp":"%s","hazard_ack":"%s"},"types":[' \
            "${mod_state}" "$((10#${refcnt}))" "${p_bdf}" "${p_gsp}" "${p_ack}"
        local first_t=1 t b
        for b in "${bdfs[@]}"; do
            if [[ -d "/sys/bus/pci/devices/${b}/mdev_supported_types" ]]; then
                local types_dir="/sys/bus/pci/devices/${b}/mdev_supported_types"
                local pfx
                pfx="$(mdev_type_prefix "${b}")"
                for t in "${pfx}-512m" "${pfx}-1g" "${pfx}-2g" "${pfx}-4g" "${pfx}-8g"; do
                    if [[ -d "${types_dir}/${t}" ]]; then
                        local avail
                        avail="$(cat "${types_dir}/${t}/available_instances" 2>/dev/null || printf '0')"
                        [[ "${first_t}" -eq 0 ]] && printf ','
                        first_t=0
                        printf '{"type":"%s","parent":"%s","available":%d}' "${t}" "${b}" "$((10#${avail}))"
                    fi
                done
            fi
        done
        printf '],"mdevs":['
        local mdevs=() u
        if [[ "${#bdfs[@]}" -gt 0 ]]; then
            while IFS= read -r u; do [[ -n "${u}" ]] && mdevs+=("${u}"); done < <(for b in "${bdfs[@]}"; do list_mdevs_for_bdf "${b}"; done | sort -u)
        else
            while IFS= read -r u; do [[ -n "${u}" ]] && mdevs+=("${u}"); done < <(list_vgpu_rs_mdevs)
        fi
        local first_m=1
        if [[ "${#mdevs[@]}" -gt 0 ]]; then
            for u in "${mdevs[@]}"; do
                [[ "${first_m}" -eq 0 ]] && printf ','
                first_m=0
                emit_mdev_json "${u}"
            done
        fi
        printf ']}\n'
        return 0
    fi

    printf '=== vgpu_rs Module ===\n'
    if is_module_loaded; then
        local refcnt p_bdf p_gsp p_ack
        refcnt="$(cat "/sys/module/${MOD_NAME}/refcnt" 2>/dev/null || printf '?')"
        p_bdf="$(cat "/sys/module/${MOD_NAME}/parameters/bdf" 2>/dev/null || printf '?')"
        p_gsp="$(cat "/sys/module/${MOD_NAME}/parameters/boot_gsp" 2>/dev/null || printf '?')"
        p_ack="$(cat "/sys/module/${MOD_NAME}/parameters/hazard_ack" 2>/dev/null || printf '?')"
        printf 'state=loaded refcnt=%s bdf=%s boot_gsp=%s hazard_ack=%s\n' \
            "${refcnt}" "${p_bdf}" "${p_gsp}" "${p_ack}"
    else
        printf 'state=not_loaded\n'
    fi

    printf '\n=== Supported mdev Types ===\n'
    local printed_types=0 b
    for b in "${bdfs[@]}"; do
        if [[ -d "/sys/bus/pci/devices/${b}/mdev_supported_types" ]]; then
            local types_dir="/sys/bus/pci/devices/${b}/mdev_supported_types"
            local pfx t
            pfx="$(mdev_type_prefix "${b}")"
            for t in "${pfx}-512m" "${pfx}-1g" "${pfx}-2g" "${pfx}-4g" "${pfx}-8g"; do
                if [[ -d "${types_dir}/${t}" ]]; then
                    local avail desc
                    avail="$(cat "${types_dir}/${t}/available_instances" 2>/dev/null || printf '?')"
                    desc="$(tr '\n' ' ' < "${types_dir}/${t}/description" 2>/dev/null || true)"
                    printf '%-14s parent=%s available=%s  %s\n' "${t}" "${b}" "${avail}" "${desc}"
                    printed_types=1
                fi
            done
        fi
    done
    if [[ "${printed_types}" -eq 0 ]]; then
        printf '(none — vgpu_rs not loaded or BDF not specified)\n'
    fi

    printf '\n=== Active mdevs ===\n'
    local mdevs=()
    local u
    if [[ "${#bdfs[@]}" -gt 0 ]]; then
        while IFS= read -r u; do
            [[ -n "${u}" ]] && mdevs+=("${u}")
        done < <(for b in "${bdfs[@]}"; do list_mdevs_for_bdf "${b}"; done | sort -u)
    else
        while IFS= read -r u; do
            [[ -n "${u}" ]] && mdevs+=("${u}")
        done < <(list_vgpu_rs_mdevs)
    fi

    if [[ "${#mdevs[@]}" -eq 0 ]]; then
        printf '(none)\n'
    else
        for u in "${mdevs[@]}"; do
            local mpath="/sys/bus/mdev/devices/${u}"
            local mtype="unknown"
            local parent="unknown"
            if [[ -L "${mpath}/mdev_type" ]]; then
                mtype="$(basename "$(readlink -f "${mpath}/mdev_type")")"
            fi
            if [[ -e "${mpath}" ]]; then
                parent="$(basename "$(dirname "$(readlink -f "${mpath}")")")"
            fi
            local vslice=""
            local raw_slice=""
            if raw_slice="$(cat "${mpath}/vram_slice" 2>/dev/null)"; then
                vslice="  ${raw_slice//$'\n'/}"
            fi
            printf '%s  type=%-8s  parent=%s  sysfsdev=%s%s\n' "${u}" "${mtype}" "${parent}" "${mpath}" "${vslice}"
        done
    fi

    printf '\n=== Recent vgpu_rs dmesg Warnings / Errors ===\n'
    if dmesg >/dev/null 2>&1; then
        local errs
        errs="$(dmesg | grep -iE 'vgpu_rs.*(fail|err|warn|quarantine|fault|xid|reject|denied|leaking)' | tail -n 20 || true)"
        if [[ -n "${errs}" ]]; then
            printf '%s\n' "${errs}"
        else
            printf '(none)\n'
        fi
    else
        printf '(dmesg unreadable without root privileges)\n'
    fi
}

cmd_unload() {
    require_root
    local raw_bdf=""
    local force=0

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --force)
                force=1
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            -*)
                die "Unknown unload option '$1'."
                ;;
            *)
                if [[ -z "${raw_bdf}" ]]; then
                    raw_bdf="$1"
                else
                    die "Unexpected extra argument '$1' to unload."
                fi
                ;;
        esac
        shift
    done

    if ! is_module_loaded; then
        die "Module ${MOD_NAME} is not loaded."
    fi

    local bdf="" loaded_bdf=""
    loaded_bdf="$(detect_loaded_bdf)" || die "Could not determine loaded ${MOD_NAME} BDF(s) from /sys/module/${MOD_NAME}/parameters/bdf."
    if [[ -n "${raw_bdf}" ]]; then
        bdf="$(normalize_bdf_list "${raw_bdf}")"
        local req_sorted loaded_sorted
        req_sorted="$(printf '%s\n' "${bdf//,/$'\n'}" | sort -u | paste -sd, -)"
        loaded_sorted="$(printf '%s\n' "${loaded_bdf//,/$'\n'}" | sort -u | paste -sd, -)"
        if [[ "${req_sorted}" != "${loaded_sorted}" ]]; then
            die "Requested unload BDF(s) '${bdf}' do not match loaded module BDF(s) '${loaded_bdf}'. Unloading ${MOD_NAME} affects all loaded GPUs; pass '${loaded_bdf}' or omit BDF."
        fi
    else
        bdf="${loaded_bdf}"
    fi

    local bdfs=()
    local b
    IFS=',' read -r -a bdfs <<< "${bdf}"

    # Collect active mdevs exclusively from vgpu_rs_mdev so hot-remove + BDF reuse
    # can never cause --force unload to remove another driver's mdev (PR #109 Astra #3).
    local active=()
    local u
    while IFS= read -r u; do
        [[ -n "${u}" ]] && active+=("${u}")
    done < <(list_vgpu_rs_mdevs | sort -u)

    if [[ "${#active[@]}" -gt 0 ]]; then
        if [[ "${force}" -ne 1 ]]; then
            printf '[vgpu-rs-ctl] Active mdev(s) still present:\n' >&2
            printf '  %s\n' "${active[@]}" >&2
            die "Refusing to unload ${MOD_NAME} while mdevs are active. Remove them first or pass --force."
        fi
        warn "--force specified: removing ${#active[@]} active mdev(s) before unload..."
        for u in "${active[@]}"; do
            cmd_remove "${u}"
        done
    fi

    local mark
    mark="$(dmesg_line_count)"

    info "Unloading ${MOD_NAME}..."
    rmmod "${MOD_NAME}"

    local teardown_ok teardown_fail ok_cnt=0 missing_clean=()
    teardown_fail="$(dmesg_since_line "${mark}" | grep -E 'M3\.1 ((GB202|TU10x|GB20B) )?teardown FAILED' || true)"
    teardown_ok="$(dmesg_since_line "${mark}" | grep -E 'M3\.1 ((GB202|TU10x) )?teardown CLEAN (on [^ ]+ )?\(WPR2_HI=0x00000000|M3\.1 GB20B teardown CLEAN (on [^ ]+ )?\(RISCV_CPUCTL=' || true)"

    if [[ -n "${teardown_fail}" ]]; then
        printf '%s\n' "${teardown_fail}" >&2
        die "GSP-RM teardown FAILED on one or more GPUs; check dmesg and reset/reboot host before reloading."
    fi
    for b in "${bdfs[@]}"; do
        if printf '%s\n' "${teardown_ok}" | grep -Fq "on ${b} "; then
            ok_cnt=$((ok_cnt + 1))
        elif (( ${#bdfs[@]} == 1 )) && printf '%s\n' "${teardown_ok}" | grep -Eq 'teardown CLEAN \('; then
            ok_cnt=$((ok_cnt + 1))
        else
            missing_clean+=("${b}")
        fi
    done
    if (( "${#missing_clean[@]}" == 0 )); then
        info "Verified clean GSP-RM teardown (${ok_cnt}/${#bdfs[@]} PF(s)):"
        printf '%s\n' "${teardown_ok}" | sed 's/^/  /'
    else
        [[ -n "${teardown_ok}" ]] && printf '%s\n' "${teardown_ok}" >&2
        die "Module unloaded, but missing expected 'M3.1 [...] teardown CLEAN' line(s) for PF(s): ${missing_clean[*]}"
    fi
}

parse_size_mb() {
    local raw
    raw="$(to_lower "$1")"
    if [[ "${raw}" =~ ^([0-9]+)g$ ]]; then
        printf '%s' "$(( 10#${BASH_REMATCH[1]} * 1024 ))"
    elif [[ "${raw}" =~ ^([0-9]+)m$ ]]; then
        printf '%s' "$(( 10#${BASH_REMATCH[1]} ))"
    elif [[ "${raw}" =~ ^[0-9]+$ ]]; then
        printf '%s' "$(( 10#${raw} ))"
    else
        die "Invalid --size '${1}' (expected e.g. 512m, 1g, 2g, 4g, 8g, or integer MiB)."
    fi
}

cmd_create_parked() {
    require_root
    local json_out=0
    local pos=()
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --json) json_out=1 ;;
            *) pos+=("$1") ;;
        esac
        shift
    done
    [[ "${#pos[@]}" -ge 2 && "${#pos[@]}" -le 3 ]] || die "Usage: vgpu-rs-ctl.sh create-parked <bdf> <512m|1g|2g|4g|8g> [uuid] [--json]"
    local out uuid
    out="$(cmd_create "${pos[@]}")"
    [[ "${json_out}" -eq 0 ]] && printf '%s\n' "${out}"
    uuid="$(printf '%s\n' "${out}" | awk -F= '/^uuid=/{print $2; exit}')"
    [[ -n "${uuid}" ]] || die "Failed to parse created UUID."
    if [[ "${json_out}" -eq 1 ]]; then
        cmd_evict "${uuid}" --json
    else
        cmd_evict "${uuid}"
    fi
}

cmd_evict() {
    require_root
    local json_out=0 uuid=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --json) json_out=1 ;;
            *)
                [[ -z "${uuid}" ]] || die "Usage: vgpu-rs-ctl.sh evict <uuid> [--json]"
                uuid="$1"
                ;;
        esac
        shift
    done
    [[ -n "${uuid}" ]] || die "Usage: vgpu-rs-ctl.sh evict <uuid> [--json]"
    uuid="$(to_lower "${uuid}")"
    validate_uuid "${uuid}"
    [[ -e "/sys/bus/mdev/drivers/vgpu_rs_mdev/${uuid}" ]] || die "mdev ${uuid} is not bound to vgpu_rs_mdev."
    local mpath="/sys/bus/mdev/devices/${uuid}"
    [[ -w "${mpath}/vram_evict" ]] || die "mdev ${uuid} does not expose writable vram_evict (is vgpu_rs >= 0.8.3 loaded?)."
    [[ "${json_out}" -eq 0 ]] && info "Evicting and physically scrubbing VRAM slice for mdev ${uuid}..."
    printf '1' > "${mpath}/vram_evict"
    if [[ "${json_out}" -eq 1 ]]; then
        emit_mdev_json "${uuid}"
        printf '\n'
    elif [[ -r "${mpath}/vram_slice" ]]; then
        info "State: $(cat "${mpath}/vram_slice")"
    fi
}

cmd_resume() {
    require_root
    local uuid="" size_arg="" json_out=0
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --size)
                [[ $# -ge 2 ]] || die "--size requires a value (e.g. 512m, 1g, 8g, or MiB)."
                size_arg="$2"
                shift 2
                ;;
            --size=*)
                size_arg="${1#--size=}"
                shift
                ;;
            --json)
                json_out=1
                shift
                ;;
            *)
                [[ -z "${uuid}" ]] || die "Usage: vgpu-rs-ctl.sh resume <uuid> [--size <512m|1g|2g|4g|8g|MB>] [--json]"
                uuid="$1"
                shift
                ;;
        esac
    done
    [[ -n "${uuid}" ]] || die "Usage: vgpu-rs-ctl.sh resume <uuid> [--size <512m|1g|2g|4g|8g|MB>] [--json]"
    uuid="$(to_lower "${uuid}")"
    validate_uuid "${uuid}"
    [[ -e "/sys/bus/mdev/drivers/vgpu_rs_mdev/${uuid}" ]] || die "mdev ${uuid} is not bound to vgpu_rs_mdev."
    local mpath="/sys/bus/mdev/devices/${uuid}"
    if [[ -n "${size_arg}" ]]; then
        local size_mb
        size_mb="$(parse_size_mb "${size_arg}")"
        if (( size_mb < 64 || (size_mb % 2) != 0 )); then
            die "Invalid resume size ${size_mb} MiB (must be >= 64 MiB and 2 MiB-aligned)."
        fi
        [[ -w "${mpath}/vram_resume_mb" ]] || die "mdev ${uuid} does not expose writable vram_resume_mb (is Phase 2 vgpu_rs loaded?)."
        [[ "${json_out}" -eq 0 ]] && info "Re-acquiring ${size_mb} MiB VRAM slice for evicted mdev ${uuid}..."
        printf '%s' "${size_mb}" > "${mpath}/vram_resume_mb"
    else
        [[ -w "${mpath}/vram_evict" ]] || die "mdev ${uuid} does not expose writable vram_evict (is vgpu_rs >= 0.8.3 loaded?)."
        [[ "${json_out}" -eq 0 ]] && info "Re-acquiring VRAM slice for evicted mdev ${uuid}..."
        printf '0' > "${mpath}/vram_evict"
    fi
    if [[ "${json_out}" -eq 1 ]]; then
        emit_mdev_json "${uuid}"
        printf '\n'
    elif [[ -r "${mpath}/vram_slice" ]]; then
        info "State: $(cat "${mpath}/vram_slice")"
    fi
}

main() {
    if [[ $# -lt 1 ]]; then
        usage
        exit 1
    fi

    local cmd="$1"
    shift

    case "${cmd}" in
        build)         cmd_build "$@" ;;
        load)          cmd_load "$@" ;;
        create)        cmd_create "$@" ;;
        create-parked) cmd_create_parked "$@" ;;
        evict)         cmd_evict "$@" ;;
        resume)        cmd_resume "$@" ;;
        remove)        cmd_remove "$@" ;;
        status)        cmd_status "$@" ;;
        unload)        cmd_unload "$@" ;;
        -h|--help|help) usage ;;
        *) die "Unknown command '${cmd}'. Run '$0 --help' for usage." ;;
    esac
}

main "$@"

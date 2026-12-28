#!/usr/bin/env python3
"""Extract the GB20B (DGX Spark, 580.178.04) SEC2/GSP-FMC boot bundle ("FGB1").

Reads the production-signed GB20B GSP-FMC and GSP-RM bootloader bindata symbols
directly from an installed NVIDIA 580 open kernel module (e.g.
`/lib/modules/$(uname -r)/kernel/nvidia-580-open/nvidia.ko`) and writes a compact
firmware bundle (`/lib/firmware/nvidia/580.178.04/gb20b_boot_bundle.bin`) that
`vgpu_rs.ko` parses via Rust `vgpu_gb20b_parse_bundle()`.

Bundle layout ("FGB1", little-endian):
  0x00..0x04  magic            = 0x31424746 ("FGB1")
  0x04..0x08  version          = 2
  0x08..0x0c  fmc_img_size     (bytes)
  0x0c..0x10  boot_img_size    (bytes)
  0x10..0x14  boot_code_off    (RM_RISCV_UCODE_DESC.monitorCodeOffset)
  0x14..0x18  boot_data_off    (RM_RISCV_UCODE_DESC.monitorDataOffset)
  0x18..0x1c  boot_manifest_off(RM_RISCV_UCODE_DESC.manifestOffset)
  0x1c..0x20  boot_app_ver     (RM_RISCV_UCODE_DESC.appVersion)
  0x20..0x50  cot_hash384      (48 bytes, verified against SHA-384(fmc_img))
  0x50..0x1d0 cot_sig          (384 bytes, RSA-3072 signature)
  0x1d0..0x350 cot_pkey        (384 bytes, RSA-3072 public key)
  0x350..     fmc_img || boot_img
"""

import argparse
import glob
import gzip
import hashlib
import lzma
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib

MAGIC = 0x31424746  # "FGB1"
VERSION = 2

REQ_SYMS = {
    "hash": "kgspBinArchiveGspRmFmcGfwProdSigned_GB20B_BINDATA_LABEL_UCODE_HASH_data",
    "sig": "kgspBinArchiveGspRmFmcGfwProdSigned_GB20B_BINDATA_LABEL_UCODE_SIG_data",
    "pkey": "kgspBinArchiveGspRmFmcGfwProdSigned_GB20B_BINDATA_LABEL_UCODE_PKEY_data",
    "fmc_img": "kgspBinArchiveGspRmFmcGfwProdSigned_GB20B_BINDATA_LABEL_UCODE_IMAGE_data",
    "boot_desc": "kgspBinArchiveGspRmBoot_GB20B_BINDATA_LABEL_UCODE_DESC_PROD_data",
    "boot_img": "kgspBinArchiveGspRmBoot_GB20B_BINDATA_LABEL_UCODE_IMAGE_PROD_data",
}


def find_default_nvidia_ko() -> str:
    uname_r = os.uname().release
    exts = ("nvidia.ko", "nvidia.ko.zst", "nvidia.ko.xz", "nvidia.ko.gz")
    candidates: list[str] = []
    for name in exts:
        candidates.append(f"/lib/modules/{uname_r}/kernel/nvidia-580-open/{name}")
        candidates.append(f"/lib/modules/{uname_r}/updates/dkms/{name}")
    for name in exts:
        candidates.extend(sorted(glob.glob(f"/lib/modules/{uname_r}/**/{name}", recursive=True)))
    for name in exts:
        candidates.extend(sorted(glob.glob(f"/lib/modules/*/kernel/nvidia-*-open/{name}")))
    for path in candidates:
        if os.path.isfile(path):
            return path
    raise FileNotFoundError("Could not locate installed nvidia.ko{,.zst,.xz,.gz}; pass --input <path>")


def materialize_elf_ko(ko_path: str, tmpdir: str) -> str:
    """Decompress .zst/.xz/.gz kernel modules into tmpdir before running readelf."""
    if ko_path.endswith(".zst"):
        out_path = os.path.join(tmpdir, "nvidia.ko")
        zstd_bin = shutil.which("zstd") or shutil.which("unzstd")
        if not zstd_bin:
            raise RuntimeError(f"Cannot decompress {ko_path}: 'zstd' command not found in PATH")
        with open(out_path, "wb") as out_f:
            subprocess.check_call([zstd_bin, "-dc", ko_path], stdout=out_f)
        return out_path
    if ko_path.endswith(".xz"):
        out_path = os.path.join(tmpdir, "nvidia.ko")
        with lzma.open(ko_path, "rb") as src_f, open(out_path, "wb") as dst_f:
            shutil.copyfileobj(src_f, dst_f)
        return out_path
    if ko_path.endswith(".gz"):
        out_path = os.path.join(tmpdir, "nvidia.ko")
        with gzip.open(ko_path, "rb") as src_f, open(out_path, "wb") as dst_f:
            shutil.copyfileobj(src_f, dst_f)
        return out_path
    return ko_path


def read_elf_symbols(ko_path: str) -> dict[str, bytes]:
    secs: dict[int, int] = {}
    sec_out = subprocess.check_output(["readelf", "-SW", ko_path], text=True)
    for line in sec_out.splitlines():
        line = line.strip()
        if not line.startswith("["):
            continue
        rb = line.find("]")
        if rb < 0:
            continue
        idx_str = line[1:rb].strip()
        if not idx_str.isdigit():
            continue
        idx = int(idx_str)
        if idx == 0:
            continue
        fields = line[rb + 1 :].split()
        # Standard readelf -SW columns after "[Nr]": Name Type Addr Off Size ...
        if len(fields) >= 4:
            try:
                secs[idx] = int(fields[3], 16)
            except ValueError:
                continue

    want_names = set(REQ_SYMS.values())
    found: dict[str, tuple[int, int]] = {}
    sym_out = subprocess.check_output(["readelf", "-sW", ko_path], text=True)
    for line in sym_out.splitlines():
        parts = line.split()
        if len(parts) < 8:
            continue
        name = parts[7]
        if name not in want_names:
            continue
        ndx_str = parts[6]
        if not ndx_str.isdigit():
            continue
        val = int(parts[1], 16)
        size = int(parts[2], 0)
        ndx = int(ndx_str)
        if ndx not in secs:
            raise ValueError(f"Section index {ndx} for {name} not found")
        found[name] = (secs[ndx] + val, size)

    missing = [k for k, v in REQ_SYMS.items() if v not in found]
    if missing:
        raise RuntimeError(f"Missing GB20B bindata symbols in {ko_path}: {missing}")

    with open(ko_path, "rb") as f:
        ko = f.read()

    blobs: dict[str, bytes] = {}
    for key, sym in REQ_SYMS.items():
        off, size = found[sym]
        if off + size > len(ko):
            raise ValueError(f"Symbol {sym} out of bounds in {ko_path}")
        blobs[key] = ko[off : off + size]
    return blobs


def decompress_bindata(blob: bytes) -> bytes:
    """Decompress an NVIDIA bindata blob, checking standard compression headers first."""
    if blob.startswith(b"\x1f\x8b"):
        return gzip.decompress(blob)
    if blob.startswith(b"\xfd7zXZ\x00"):
        return lzma.decompress(blob)
    if blob.startswith(b"\x28\xb5\x2f\xfd"):
        zstd_bin = shutil.which("zstd") or shutil.which("unzstd")
        if not zstd_bin:
            raise RuntimeError("Bindata blob is zstd-compressed but 'zstd' is not in PATH")
        return subprocess.check_output([zstd_bin, "-dc"], input=blob)
    try:
        return zlib.decompress(blob, -15)
    except zlib.error:
        return zlib.decompress(blob)


def maybe_inflate(blob: bytes, min_expected_len: int) -> bytes:
    if len(blob) >= min_expected_len and not blob.startswith((b"\x1f\x8b", b"\xfd7zXZ\x00", b"\x28\xb5\x2f\xfd")):
        return blob
    return decompress_bindata(blob)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--input", "-i", help="Path to nvidia.ko{,.zst,.xz,.gz} (auto-detected if omitted)")
    ap.add_argument(
        "--output",
        "-o",
        default="/lib/firmware/nvidia/580.178.04/gb20b_boot_bundle.bin",
        help="Output bundle path",
    )
    args = ap.parse_args()

    ko_path = args.input or find_default_nvidia_ko()
    with tempfile.TemporaryDirectory(prefix="gb20b-ko-") as tmpdir:
        elf_path = materialize_elf_ko(ko_path, tmpdir)
        blobs = read_elf_symbols(elf_path)

    cot_hash = blobs["hash"]
    cot_sig = blobs["sig"]
    cot_pkey = blobs["pkey"]
    fmc_img = blobs["fmc_img"]
    boot_img = blobs["boot_img"]
    boot_desc = maybe_inflate(blobs["boot_desc"], 84)

    if len(cot_hash) != 48 or len(cot_sig) != 384 or len(cot_pkey) != 384:
        raise ValueError(
            f"Unexpected COT sizes: hash={len(cot_hash)} sig={len(cot_sig)} pkey={len(cot_pkey)}"
        )
    if len(boot_desc) < 60:
        raise ValueError(f"RM_RISCV_UCODE_DESC too short ({len(boot_desc)} bytes)")

    # Verify SHA-384(fmc_img) matches embedded COT hash (inflate if compressed)
    if hashlib.sha384(fmc_img).digest() != cot_hash:
        fmc_img = decompress_bindata(fmc_img)
        if hashlib.sha384(fmc_img).digest() != cot_hash:
            raise ValueError("SHA-384 of GB20B FMC image does not match COT hash")

    desc_words = struct.unpack_from("<15I", boot_desc, 0)
    desc_ver = desc_words[0]
    if desc_ver < 1 or desc_ver > 4:
        raise ValueError(f"Unexpected RM_RISCV_UCODE_DESC version: {desc_ver}")
    app_ver = desc_words[7]
    manifest_off = desc_words[8]
    data_off = desc_words[10]
    code_off = desc_words[12]

    if (
        boot_img.startswith((b"\x1f\x8b", b"\xfd7zXZ\x00", b"\x28\xb5\x2f\xfd"))
        or code_off >= len(boot_img)
        or data_off >= len(boot_img)
        or manifest_off >= len(boot_img)
    ):
        boot_img = decompress_bindata(boot_img)
        if code_off >= len(boot_img) or data_off >= len(boot_img) or manifest_off >= len(boot_img):
            raise ValueError("Bootloader descriptor offsets exceed bootloader image size")

    hdr = struct.pack(
        "<8I",
        MAGIC,
        VERSION,
        len(fmc_img),
        len(boot_img),
        code_off,
        data_off,
        manifest_off,
        app_ver,
    )
    bundle = hdr + cot_hash + cot_sig + cot_pkey + fmc_img + boot_img

    out_dir = os.path.dirname(os.path.abspath(args.output))
    os.makedirs(out_dir, exist_ok=True)
    tmp_path = ""
    try:
        with tempfile.NamedTemporaryFile(dir=out_dir, prefix=".gb20b_bundle.", delete=False) as f:
            tmp_path = f.name
            f.write(bundle)
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, args.output)
    except Exception:
        if tmp_path and os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise

    print(
        f"Wrote {args.output} ({len(bundle)} B) from {ko_path}: "
        f"fmc=0x{len(fmc_img):x} (SHA-384 OK) boot=0x{len(boot_img):x} "
        f"(desc v{desc_ver} code=0x{code_off:x} data=0x{data_off:x} "
        f"man=0x{manifest_off:x} appVer={app_ver})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

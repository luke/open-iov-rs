#!/usr/bin/env bash
# Run coverage-guided cargo-fuzz (libFuzzer + ASan) targets for open-iov-rs.
# Isolated in fuzz/ (excluded from workspace; 0 bytes in vgpu_rs.ko / vgpu-rs-coord).
#
# Usage:
#   bash scripts/run-fuzz.sh [SECONDS_PER_TARGET] [TARGET...]
set -euo pipefail

SECS="${1:-20}"
shift || true

if ! [[ "$SECS" =~ ^[1-9][0-9]{0,4}$ ]] || (( SECS > 86400 )); then
    echo "error: SECONDS_PER_TARGET must be an integer in 1..=86400 (got '${SECS}')" >&2
    exit 1
fi

if [[ $# -gt 0 ]]; then
    TARGETS=("$@")
else
    TARGETS=(fuzz_rpc_med fuzz_gmmu_mirror fuzz_ce_shadow_scan fuzz_coord_wire)
fi

if ! command -v cargo-fuzz >/dev/null 2>&1; then
    echo "error: cargo-fuzz not found on PATH; install with: cargo install cargo-fuzz" >&2
    exit 1
fi

echo "=== Building fuzz targets (${TARGETS[*]}) with nightly + ASan ==="
cargo +nightly fuzz build --fuzz-dir fuzz

for t in "${TARGETS[@]}"; do
    echo "=== Fuzzing ${t} for ${SECS}s (ASan + libFuzzer) ==="
    cargo +nightly fuzz run --fuzz-dir fuzz "${t}" -- \
        "-max_total_time=${SECS}" -print_final_stats=1
done

echo "PASS: all fuzz targets (${TARGETS[*]}) completed with 0 crashes"

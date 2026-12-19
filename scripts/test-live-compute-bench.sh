#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

cat > "$scratch/ssh" <<'STUB'
#!/usr/bin/env bash
set -eu
port=
while [[ $# -gt 0 ]]; do
  if [[ $1 == -p ]]; then port=$2; shift; fi
  shift
done
cat >/dev/null
printf '%s\n' "$port" >> "$BENCH_TEST_LOG"
if [[ $port == "$BENCH_FAIL_PORT" ]]; then
  exit 2
fi
STUB
chmod +x "$scratch/ssh"

# Stop at the first tier boundary, before any benchmark or output writes.
cat > "$scratch/bash-env" <<'HOOK'
trap 'case "$BASH_COMMAND" in run_tier\ *) printf "reached benchmark tier\n"; exit 0;; esac' DEBUG
HOOK

run_bench() {
  PATH="$scratch:$PATH" BASH_ENV="$scratch/bash-env" BENCH_TEST_LOG="$scratch/ssh.log" \
    BENCH_FAIL_PORT="$1" bash live_compute_bench.sh
}

if run_bench 2292 > "$scratch/failure.out" 2>&1; then
  printf 'Expected a failed guest build to stop the benchmark\n' >&2
  cat "$scratch/failure.out" >&2
  exit 1
fi
grep -Fq 'Compile failed in vm2 (exit 2)' "$scratch/failure.out"
if grep -Fq 'reached benchmark tier' "$scratch/failure.out"; then
  printf 'The benchmark ran after a failed guest build\n' >&2
  exit 1
fi
[[ $(sort "$scratch/ssh.log") == $'2291\n2292\n2293\n2294' ]]

: > "$scratch/ssh.log"
run_bench '' > "$scratch/success.out" 2>&1
grep -Fq 'reached benchmark tier' "$scratch/success.out"
[[ $(sort "$scratch/ssh.log") == $'2291\n2292\n2293\n2294' ]]
printf 'PASS: failed guest build stops before the benchmark, all-success builds proceed\n'

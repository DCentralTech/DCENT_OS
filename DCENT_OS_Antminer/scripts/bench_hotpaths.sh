#!/usr/bin/env bash
# bench_hotpaths.sh — run the dcentrald hot-path desk microbenchmark suite.
#
# Lane prod-ready/bench-harness-20261013. THREE parts, all desk measurements
# of OUR code paths only (no hardware-efficiency claims; the J/TH axis stays
# operator-benched):
#
#   1. criterion suite       — DCENT_OS_Antminer/dcentrald/hotpath-benches/
#                              (separate workspace: never in the firmware
#                              build, never in the blocking battery)
#   2. daemon in-crate timed tests — #[ignore]d tests over binary-crate
#                              private paths (Am2SerialAttribution record/
#                              drain/snapshot, normalize_tracker_chip_index)
#   3. toolbox city_hash64_bitmain — scripts/bench_city_hash64_bitmain.py
#                              (32/33/64/65-byte boundaries, identity path)
#
# Deliberately NOT wired into `make verify`/blocking gates: benchmark runs
# are too slow and too host-noise-sensitive for a commit battery. Manual /
# nightly-tier invocation only.
#
# Usage:
#   bash DCENT_OS_Antminer/scripts/bench_hotpaths.sh [--json-out DIR]
#
# Environment:
#   BENCH_RUST_ARGS  extra args for `cargo bench` (e.g. -- --quick)
#   BENCH_SKIP_RUST=1 / BENCH_SKIP_DAEMON=1 / BENCH_SKIP_PY=1  scoping

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
REPO_ROOT="$(cd "$PROJECT_DIR/../.." && pwd)"
TOOLBOX="$REPO_ROOT/projects/dcent-toolbox"

JSON_OUT=""
if [ "${1:-}" = "--json-out" ] && [ $# -ge 2 ]; then
    JSON_OUT="$2"
    mkdir -p "$JSON_OUT"
fi

# Tee to $JSON_OUT/<name> when --json-out was given; pass through otherwise.
bench_log() {
    if [ -n "$JSON_OUT" ]; then
        tee "$JSON_OUT/$1"
    else
        cat
    fi
}

echo "[bench-hotpaths] host: $(uname -sr) on $(nproc) vCPU"
echo "[bench-hotpaths] part 1/3: criterion suite (hotpath-benches)"

if [ -z "${BENCH_SKIP_RUST:-}" ]; then
    (
        cd "$PROJECT_DIR/dcentrald/hotpath-benches"
        # shellcheck disable=SC2086  # BENCH_RUST_ARGS is intentionally split
        rustup run 1.90.0 cargo bench ${BENCH_RUST_ARGS:-}
    ) 2>&1 | bench_log criterion.log
else
    echo "[bench-hotpaths] skipped (BENCH_SKIP_RUST=1)"
fi

echo "[bench-hotpaths] part 2/3: daemon in-crate timed benches (release, --ignored)"

if [ -z "${BENCH_SKIP_DAEMON:-}" ]; then
    (
        cd "$PROJECT_DIR/dcentrald"
        rustup run 1.90.0 cargo test --release --locked -p dcentrald --bin dcentrald \
            hotpath_bench -- --ignored --nocapture --test-threads=1
    ) 2>&1 | bench_log daemon-bench.log
else
    echo "[bench-hotpaths] skipped (BENCH_SKIP_DAEMON=1)"
fi

echo "[bench-hotpaths] part 3/3: toolbox city_hash64_bitmain"

if [ -z "${BENCH_SKIP_PY:-}" ]; then
    PY_BIN="$(command -v python3 || command -v python)"
    PY_ARGS=()
    [ -n "$JSON_OUT" ] && PY_ARGS+=(--json)
    "$PY_BIN" "$TOOLBOX/scripts/bench_city_hash64_bitmain.py" "${PY_ARGS[@]}" \
        | bench_log cityhash.log
else
    echo "[bench-hotpaths] skipped (BENCH_SKIP_PY=1)"
fi

if [ -n "$JSON_OUT" ]; then
    echo "[bench-hotpaths] logs in $JSON_OUT"
fi
echo "[bench-hotpaths] done. These are desk code-path microbenchmarks —"
echo "[bench-hotpaths] no hardware-efficiency claims; record baselines in"
echo "[bench-hotpaths] DCENT_OS_Antminer/docs/dev/2026-10-13-hotpath-bench-baseline/."

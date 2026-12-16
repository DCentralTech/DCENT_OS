#!/usr/bin/env bash
# PowerTarget V-actuation fault-injection scenarios on the REAL sim-hal
# daemon binary (wave6d F3, T1.5 rung; W4-D4 + E2/C6-F3 contracts).
#
# WHAT THIS RUNG PROVES (tier honesty, load-bearing):
#   The sim-hal daemon binary parses the W4-D4 readback fault knobs
#   (DCENT_SIM_V_READBACK_{LAG_SETS,LIE_MV,STUCK}, dcentrald-hal
#   psu_dspic.rs) at platform construction:
#     - a REFUSED env value fails LOUD (tracing warn in the daemon log)
#       and keeps injection OFF — a typo can never silently produce a
#       "clean plant" scenario;
#     - VALID knobs are admission-neutral (the loopback runtime proof
#       stays green with faults parsed: diagnostics, never safety
#       semantics);
#     - DCENT_POWER_TARGET_VOLTAGE_ACTUATION=1 in the environment is
#       INERT in this build (no `lab` feature: dcentrald-common
#       lab_env::var compiles to NotPresent), so env-only V-actuation
#       opt-in cannot occur outside an explicit lab build.
#   The coordinator decision ladder AGAINST those faults is proven at
#   T0 (dcentrald-autotuner host suite) and T1 (emu-twin
#   harness/vf_fault_scenarios.py contract mirror on the S9/PIC16
#   plant); the full-daemon coordinator loop needs the QEMU twin lane
#   (the sim runtime is a fixed loopback proof that never constructs
#   the tuner).  Evidence JSON carries the sim tier label.
#
# Usage (inside WSL Ubuntu-22.04 as root):
#   scripts/sim/power_target_vf_fault_scenarios.sh --model s9 \
#       [--no-build --expected-binary-sha256 SHA256]

set -euo pipefail
SCRIPT_DIR=$(CDPATH='' cd "$(dirname "$0")" && pwd)
PROJECT_DIR=$(CDPATH='' cd "$SCRIPT_DIR/../.." && pwd)
MODEL=
NO_BUILD=0
EXPECTED_BINARY_SHA256=
HEAVY_LOCK=/root/.cache/dcent-beta/heavy.lock

usage() {
    echo "usage: $0 --model s9 [--no-build --expected-binary-sha256 SHA256]" >&2
    exit 2
}
die() { echo "ERROR: $*" >&2; exit 1; }

while [ "$#" -gt 0 ]; do
    case "$1" in
        --model) MODEL=${2:-}; shift 2 ;;
        --no-build) NO_BUILD=1; shift ;;
        --expected-binary-sha256) EXPECTED_BINARY_SHA256=${2:-}; shift 2 ;;
        *) usage ;;
    esac
done
[ "$MODEL" = s9 ] || die "the V-actuation capability rung is S9/PIC16 only (got '$MODEL')"
grep -qi microsoft /proc/version || die "this scenario runner is deliberately WSL-only"
[ "$(id -u)" = 0 ] || die "root is required for isolated device and network namespaces"
for command in awk cargo mktemp python3 rustc sed sha256sum timeout unshare; do
    command -v "$command" >/dev/null 2>&1 || die "$command is required"
done
# Prefer the rustup toolchain when present: the distro cargo (Ubuntu 22.04
# ships 1.75) cannot parse lock file version 4, which the campaign
# workspace uses (cargo 1.97.1 generated it).
if [ -x "$HOME/.cargo/bin/cargo" ]; then
    PATH="$HOME/.cargo/bin:$PATH"
    export PATH
fi

if [ "$NO_BUILD" = 1 ]; then
    [ -n "$EXPECTED_BINARY_SHA256" ] || die "--no-build requires --expected-binary-sha256"
fi
HOST_TRIPLE=$(rustc -vV | sed -n 's/^host: //p')
[ -n "$HOST_TRIPLE" ] || die "could not determine the Rust host target"
TARGET_DIR="$PROJECT_DIR/dcentrald/target/sim-hal-runner"
if [ "$NO_BUILD" != 1 ]; then
    # Heavy builds serialize on the shared campaign lock (workspace rule:
    # flock --close, explicit WSL, lock outside disposable /tmp).
    flock --close "$HEAVY_LOCK" \
        bash -c "cd '$PROJECT_DIR/dcentrald' && CARGO_TARGET_DIR='$TARGET_DIR' \
cargo build --locked --offline --target '$HOST_TRIPLE' -p dcentrald --features sim-hal"
fi
BINARY="$TARGET_DIR/$HOST_TRIPLE/debug/dcentrald"
[ -x "$BINARY" ] || die "sim-hal dcentrald binary missing: $BINARY"
actual_sha256=$(sha256sum "$BINARY" | awk '{print $1}')
if [ -n "$EXPECTED_BINARY_SHA256" ]; then
    [ "$actual_sha256" = "$EXPECTED_BINARY_SHA256" ] \
        || die "sim-hal binary SHA-256 mismatch: expected $EXPECTED_BINARY_SHA256, got $actual_sha256"
fi

# Record whether the `lab` feature is compiled into this build (the
# env-only V-actuation opt-in is inert unless it is).
lab_features=$(cd "$PROJECT_DIR/dcentrald" && cargo tree --offline -p dcentrald \
    --features sim-hal --depth 0 -f '{f}')
case "$lab_features" in
    *lab*) die "refusing to run env-inertness scenario: build carries the lab feature" ;;
    *) lab_compiled=false ;;
esac

evidence_root="$PROJECT_DIR/output/sim-evidence"
mkdir -p "$evidence_root"
EVIDENCE_DIR=$(mktemp -d "$evidence_root/power-target-vf-$MODEL-XXXXXX")
TRANSCRIPT="$EVIDENCE_DIR/scenarios.log"
MATRIX_JSON="$EVIDENCE_DIR/vf-fault-full-daemon-matrix.json"
pass=0
fail=0
CURRENT_LOG=

echo "POWER_TARGET_VF_FAULT_SCENARIOS model=$MODEL binary_sha256=$actual_sha256 lab=$lab_compiled" \
    | tee "$TRANSCRIPT"

sentinel="OFFLINE_SIM_HAL_RUNTIME_OK mode=wsl-private model=$MODEL binary_sha256=$actual_sha256"
refusal_marker="sim PIC16 readback fault env refused"

note() { echo "$*" | tee -a "$TRANSCRIPT"; }

# run_scenario NAME [ENV=VALUE ...] — boots the daemon runtime proof in
# private namespaces with the scenario environment; the per-scenario
# daemon log path lands in CURRENT_LOG.
run_scenario() {
    name=$1
    shift
    CURRENT_LOG="$EVIDENCE_DIR/$name.log"
    set +e
    timeout --signal=TERM --kill-after=10s 120s \
        env "$@" \
        unshare --mount --net --propagation private -- \
        bash "$SCRIPT_DIR/sim_hal_runtime_check.sh" \
        --model "$MODEL" \
        --mode wsl-private \
        --binary-path "$BINARY" \
        --expected-binary-sha256 "$actual_sha256" \
        >"$CURRENT_LOG" 2>&1
    status=$?
    set -e
    cat "$CURRENT_LOG" >>"$TRANSCRIPT"
    note "[$name] runtime_status=$status"
    [ "$status" = 0 ] || die "scenario $name: daemon runtime proof failed (see $CURRENT_LOG)"
    grep -q "$sentinel" "$CURRENT_LOG" \
        || die "scenario $name: runtime success sentinel missing (see $CURRENT_LOG)"
    if grep -E 'readback (TIMEOUT|MISMATCH)' "$CURRENT_LOG" >/dev/null; then
        die "scenario $name: simulator PLL readback failure present (see $CURRENT_LOG)"
    fi
}

# check NAME DESCRIPTION CONDITION — CONDITION is eval'd (use $CURRENT_LOG).
check() {
    name=$1
    description=$2
    condition=$3
    if eval "$condition"; then
        note "[$name] $description: PASS"
        pass=$((pass + 1))
    else
        note "[$name] $description: FAIL"
        fail=$((fail + 1))
    fi
}

# --- scenario 1: baseline clean (no fault env) --------------------------
run_scenario baseline-clean DCENT_SIM_HAL=1
check baseline-clean "clean runtime proof, no fault-env refusal warn" \
    "! grep -q '$refusal_marker' \"\$CURRENT_LOG\""

# --- scenario 2: refused fault env fails loud ----------------------------
run_scenario knobs-refused-loud DCENT_SIM_HAL=1 DCENT_SIM_V_READBACK_LAG_SETS=banana
check knobs-refused-loud \
    "invalid DCENT_SIM_V_READBACK_LAG_SETS warns and keeps the proof green" \
    "grep -q '$refusal_marker' \"\$CURRENT_LOG\""

# --- scenario 3: valid knobs are admission-neutral ------------------------
run_scenario knobs-valid-neutral DCENT_SIM_HAL=1 \
    DCENT_SIM_V_READBACK_LAG_SETS=2 DCENT_SIM_V_READBACK_LIE_MV=600 \
    DCENT_SIM_V_READBACK_STUCK=1
check knobs-valid-neutral \
    "valid lag/lie/stuck knobs parse without warning and stay neutral" \
    "! grep -q '$refusal_marker' \"\$CURRENT_LOG\""

# --- scenario 4: env-only V-actuation opt-in is inert without lab ---------
run_scenario vact-env-inert DCENT_SIM_HAL=1 DCENT_POWER_TARGET_VOLTAGE_ACTUATION=1
check vact-env-inert \
    "DCENT_POWER_TARGET_VOLTAGE_ACTUATION=1 admits no V actuation (no lab feature)" \
    "! grep -q 'power-target V actuation enabled' \"\$CURRENT_LOG\""

python3 - "$MATRIX_JSON" "$actual_sha256" "$lab_compiled" "$pass" "$fail" "$TRANSCRIPT" <<'PY'
import json
import re
import sys
from datetime import datetime, timezone

path, sha, lab, passed, failed, transcript = sys.argv[1:7]
rows = []
pattern = re.compile(r"^\[([a-z0-9-]+)\] (.*): (PASS|FAIL)$")
for line in open(transcript, encoding="utf-8"):
    match = pattern.match(line.strip())
    if match:
        rows.append(
            {
                "scenario": match.group(1),
                "description": match.group(2),
                "outcome": match.group(3),
            }
        )
matrix = {
    "schema": "emu-twin/vf-fault-evidence/1",
    "model_tier": {
        "matrix_schema": "dcent-sim-tier-matrix-v1",
        "model": "s9",
        "model_tier": 3,
        "model_strictness": "exact",
        "scenario_tier_label": "t1.5-sim-fault-full-daemon",
        "binary_sha256": sha,
        "lab_feature_compiled": lab == "true",
        "honesty": (
            "real sim-hal daemon binary (W4-D4 fault-knob surface: strict "
            "parse, fail-loud refusal, admission neutrality, env-inert "
            "V-actuation opt-in without lab); the coordinator ladder vs "
            "faults is proven at T0 (dcentrald-autotuner host suite) and "
            "T1 (emu-twin harness/vf_fault_scenarios.py); the full-daemon "
            "coordinator loop requires the QEMU twin lane"
        ),
    },
    "generated_at": datetime.now(timezone.utc).isoformat(),
    "total": len(rows),
    "passed": int(passed),
    "failed": int(failed),
    "matrix": rows,
}
with open(path, "w", encoding="utf-8") as handle:
    json.dump(matrix, handle, indent=2)
print(f"matrix {passed}/{int(passed) + int(failed)} green; evidence={path}")
PY

if [ "$fail" != 0 ]; then
    die "POWER_TARGET_VF_FAULT_SCENARIOS failed ($fail failing assertions); evidence=$EVIDENCE_DIR"
fi
note "POWER_TARGET_VF_FAULT_SCENARIOS_OK model=$MODEL evidence=$EVIDENCE_DIR"

#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
#
# wp34_supply_chain_renew.sh — WP-34 / RG-08 7-day supply-chain renewal & readiness check.
#
# Responsibilities:
#   1. On Linux release host (renew mode): refreshes RustSec advisory DB and runs
#      `daemon_supply_chain.py --report <REPORT>` + `npm audit --omit=dev`.
#   2. Enforces RG-08 7-day freshness on `<REPORT>` (`checked_at` <= 7 days before
#      tag date and not in the future, zero blocked advisories, matching Cargo.lock sha256).
#   3. Enforces policy `expires_at > tag_date + 30 days` on BOTH
#      `mqtt_dormant_advisories.json` and `daemon_toolchain_gated_advisories.json`.
#   4. Reports `ed25519-dalek` 3.0 / `crypto_box` readiness from `dcentrald/Cargo.lock`
#      (documenting whether bumping `ed25519-dalek` alone would ship dual
#      `curve25519-dalek` without closing RUSTSEC-2026-0620).
#
# Usage:
#   wp34_supply_chain_renew.sh [--renew | --check-report FILE | --dry-run | --self-test]
#       [--report FILE] [--tag-date ISO_UTC] [--max-age-days 7] [--min-expiry-days 30]

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/../../.." && pwd -P)"

ML_DIR="${ML:-${TMPDIR:-/tmp}/dcent-supply-chain}"
REPORT_PATH="$ML_DIR/WP-34/daemon-audit.json"
MQTT_POLICY="$SCRIPT_DIR/mqtt_dormant_advisories.json"
TOOLCHAIN_POLICY="$SCRIPT_DIR/daemon_toolchain_gated_advisories.json"
CARGO_LOCK="$SCRIPT_DIR/../dcentrald/Cargo.lock"
DASHBOARD_DIR="$SCRIPT_DIR/../dashboard"
TAG_DATE=""
MAX_AGE_DAYS=7
MIN_EXPIRY_DAYS=30
SKIP_NPM=0
MODE="renew"

usage() {
    cat <<'EOF'
Usage: wp34_supply_chain_renew.sh [MODE] [OPTIONS]

Modes:
  --renew               Refresh RustSec DB, run daemon_supply_chain.py, check npm audit, validate RG-08 (default)
  --check-report FILE   Validate an existing daemon-audit.json against RG-08 (7d freshness + >30d policy expiry)
  --dry-run             Check policy expiry windows and ed25519-dalek/crypto_box readiness offline
  --self-test           Run isolated self-test verifying freshness, staleness, expiry, and readiness checks

Options:
  --report FILE         Output/input daemon-audit.json path (default: $ML/WP-34/daemon-audit.json)
  --mqtt-policy FILE    Override mqtt_dormant_advisories.json path
  --toolchain-policy F  Override daemon_toolchain_gated_advisories.json path
  --cargo-lock FILE     Override dcentrald/Cargo.lock path
  --tag-date ISO_UTC    Reference UTC timestamp (default: current UTC time)
  --max-age-days N      RG-08 maximum report age in days (default: 7)
  --min-expiry-days N   Minimum policy validity past tag date in days (default: 30)
  --skip-npm            Skip dashboard npm audit check
  -h, --help            Show this help
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --renew)            MODE="renew"; shift ;;
        --check-report)     MODE="check-report"; REPORT_PATH="${2:?--check-report requires FILE}"; shift 2 ;;
        --dry-run)          MODE="dry-run"; shift ;;
        --self-test)        MODE="self-test"; shift ;;
        --report)           REPORT_PATH="${2:?--report requires FILE}"; shift 2 ;;
        --mqtt-policy)      MQTT_POLICY="${2:?--mqtt-policy requires FILE}"; shift 2 ;;
        --toolchain-policy) TOOLCHAIN_POLICY="${2:?--toolchain-policy requires FILE}"; shift 2 ;;
        --cargo-lock)       CARGO_LOCK="${2:?--cargo-lock requires FILE}"; shift 2 ;;
        --tag-date)         TAG_DATE="${2:?--tag-date requires ISO_UTC}"; shift 2 ;;
        --max-age-days)     MAX_AGE_DAYS="${2:?--max-age-days requires N}"; shift 2 ;;
        --min-expiry-days)  MIN_EXPIRY_DAYS="${2:?--min-expiry-days requires N}"; shift 2 ;;
        --skip-npm)         SKIP_NPM=1; shift ;;
        -h|--help)          usage; exit 0 ;;
        *)                  echo "ERROR: unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

validate_policies_and_report() {
    local require_report="$1"
    python3 -I - "$require_report" "$REPORT_PATH" "$MQTT_POLICY" "$TOOLCHAIN_POLICY" \
        "$CARGO_LOCK" "$TAG_DATE" "$MAX_AGE_DAYS" "$MIN_EXPIRY_DAYS" <<'PY'
import datetime as dt
import hashlib
import json
from pathlib import Path
import sys
import tomllib

require_report = sys.argv[1] == "1"
report_path = Path(sys.argv[2])
mqtt_policy_path = Path(sys.argv[3])
tc_policy_path = Path(sys.argv[4])
lock_path = Path(sys.argv[5])
tag_date_raw = sys.argv[6].strip()
max_age_days = int(sys.argv[7])
min_expiry_days = int(sys.argv[8])

def parse_utc(val: str, label: str) -> dt.datetime:
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"{label} must be a non-empty ISO-8601 UTC timestamp")
    parsed = dt.datetime.fromisoformat(val.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError(f"{label} must include timezone offset")
    return parsed.astimezone(dt.timezone.utc)

now = parse_utc(tag_date_raw, "tag-date") if tag_date_raw else dt.datetime.now(dt.timezone.utc)
min_expiry = now + dt.timedelta(days=min_expiry_days)
max_age = dt.timedelta(days=max_age_days)

# 1. Policy expiry checks (> tag + 30 days)
for label, ppath in (("mqtt_dormant_advisories", mqtt_policy_path), ("daemon_toolchain_gated_advisories", tc_policy_path)):
    if not ppath.is_file():
        raise ValueError(f"missing policy file: {ppath}")
    doc = json.loads(ppath.read_text(encoding="utf-8"))
    exp = parse_utc(doc.get("expires_at", ""), f"{label}.expires_at")
    if exp <= min_expiry:
        raise ValueError(
            f"RG-08 FAIL: {label} expires_at={exp.isoformat()} is not strictly after "
            f"tag+{min_expiry_days}d ({min_expiry.isoformat()})"
        )
    print(f"OK: {label} expires_at={exp.isoformat()} (> tag+{min_expiry_days}d)")

# 2. Cargo.lock ed25519-dalek 3.0 / crypto_box readiness report
lock_sha = None
if lock_path.is_file():
    lock_bytes = lock_path.read_bytes()
    lock_sha = hashlib.sha256(lock_bytes).hexdigest()
    lock = tomllib.loads(lock_bytes.decode("utf-8"))
    pkgs = lock.get("package") or []
    ed_vers = sorted({p["version"] for p in pkgs if p.get("name") == "ed25519-dalek"})
    cb_vers = sorted({p["version"] for p in pkgs if p.get("name") == "crypto_box"})
    cd_vers = sorted({p["version"] for p in pkgs if p.get("name") == "curve25519-dalek"})
    cb_pulls_cd4 = any(
        p.get("name") == "crypto_box"
        and any(str(dep).startswith("curve25519-dalek 4.") or str(dep) == "curve25519-dalek" for dep in (p.get("dependencies") or []))
        for p in pkgs
    )
    if cb_pulls_cd4 and any(v.startswith("4.") for v in cd_vers):
        readiness = "HOLD_ED25519_2_2_0 (crypto_box still pulls curve25519-dalek 4.x; bumping ed25519-dalek to 3.0 alone would ship dual curve25519-dalek without closing RUSTSEC-2026-0620)"
    else:
        readiness = "READY_FOR_ED25519_3_0_EVALUATION"
    print(
        f"INFO: ed25519-dalek={ed_vers} crypto_box={cb_vers} curve25519-dalek={cd_vers} -> {readiness}"
    )

# 3. RG-08 7-day freshness validation on daemon-audit.json
if require_report:
    if not report_path.is_file():
        raise ValueError(f"RG-08 FAIL: missing audit report {report_path}")
    rep = json.loads(report_path.read_text(encoding="utf-8"))
    checked_at = parse_utc(rep.get("checked_at", ""), "report.checked_at")
    if checked_at > now + dt.timedelta(minutes=5):
        raise ValueError(f"RG-08 FAIL: report checked_at={checked_at.isoformat()} is in the future relative to {now.isoformat()}")
    age = now - checked_at
    if age > max_age:
        raise ValueError(
            f"RG-08 FAIL: report age {age.total_seconds()/86400:.2f}d exceeds {max_age_days}d freshness limit "
            f"(checked_at={checked_at.isoformat()}, tag_date={now.isoformat()})"
        )
    blocked = rep.get("blocked")
    if not isinstance(blocked, list) or len(blocked) > 0:
        raise ValueError(f"RG-08 FAIL: report has {len(blocked) if isinstance(blocked, list) else 'invalid'} blocked findings")
    if lock_sha and rep.get("lock_sha256") != lock_sha:
        raise ValueError(f"RG-08 FAIL: report lock_sha256 {rep.get('lock_sha256')} != current Cargo.lock {lock_sha}")
    print(
        f"OK: RG-08 report fresh (age={age.total_seconds()/86400:.2f}d <= {max_age_days}d, "
        f"blocked=0, lock_sha256 matched)"
    )
PY
}

run_self_test() {
    _WP34_ST_TMP="$(mktemp -d)"
    trap 'rm -rf "${_WP34_ST_TMP:-}"' EXIT
    local tmp="$_WP34_ST_TMP"
    local lock_sha
    lock_sha="$(sha256sum "$CARGO_LOCK" | awk '{print $1}')"

    # 1. Dry-run against real policies and Cargo.lock.
    bash "$0" --dry-run --tag-date "2026-12-15T00:00:00Z" >/dev/null

    # 2. Fresh report (2 days old) passes.
    cat > "$tmp/fresh.json" <<EOF
{"checked_at": "2026-12-13T00:00:00Z", "blocked": [], "reviewed_dormant": [], "lock_sha256": "$lock_sha"}
EOF
    bash "$0" --check-report "$tmp/fresh.json" --tag-date "2026-12-15T00:00:00Z" >/dev/null

    # 3. Stale report (8 days old) MUST FAIL.
    cat > "$tmp/stale.json" <<EOF
{"checked_at": "2026-12-06T23:59:59Z", "blocked": [], "reviewed_dormant": [], "lock_sha256": "$lock_sha"}
EOF
    if bash "$0" --check-report "$tmp/stale.json" --tag-date "2026-12-15T00:00:00Z" >/dev/null 2>&1; then
        echo "FAIL: self-test expected 8-day-old report to be refused" >&2
        exit 1
    fi

    # 4. Near-expiry policy (< tag+30d) MUST FAIL.
    cat > "$tmp/expiring-policy.json" <<'EOF'
{"schema_version": 1, "expires_at": "2027-01-10T00:00:00Z", "findings": []}
EOF
    if bash "$0" --check-report "$tmp/fresh.json" --mqtt-policy "$tmp/expiring-policy.json" \
        --tag-date "2026-12-15T00:00:00Z" >/dev/null 2>&1; then
        echo "FAIL: self-test expected policy expiring within 30 days to be refused" >&2
        exit 1
    fi

    # 5. Stale lock_sha256 MUST FAIL.
    cat > "$tmp/wrong-lock.json" <<'EOF'
{"checked_at": "2026-12-14T00:00:00Z", "blocked": [], "reviewed_dormant": [], "lock_sha256": "0000000000000000000000000000000000000000000000000000000000000000"}
EOF
    if bash "$0" --check-report "$tmp/wrong-lock.json" --tag-date "2026-12-15T00:00:00Z" >/dev/null 2>&1; then
        echo "FAIL: self-test expected mismatched lock_sha256 to be refused" >&2
        exit 1
    fi

    echo "PASS: wp34_supply_chain_renew.sh --self-test"
}

case "$MODE" in
    self-test)
        run_self_test
        exit 0
        ;;
    dry-run)
        validate_policies_and_report 0
        echo "PASS: wp34_supply_chain_renew.sh --dry-run"
        exit 0
        ;;
    check-report)
        validate_policies_and_report 1
        echo "PASS: wp34_supply_chain_renew.sh --check-report"
        exit 0
        ;;
    renew)
        command -v cargo >/dev/null 2>&1 || { echo "FATAL: cargo required for --renew (use --check-report or --dry-run offline)" >&2; exit 1; }
        mkdir -p "$(dirname "$REPORT_PATH")"
        echo "== WP-34: refreshing RustSec DB and running daemon_supply_chain.py =="
        # daemon_supply_chain.py runs `cargo +1.90.0 audit --json` without --no-fetch,
        # which refreshes ~/.cargo/advisory-db automatically under cargo-audit 0.22.2.
        python3 "$SCRIPT_DIR/daemon_supply_chain.py" --report "$REPORT_PATH"
        if [ "$SKIP_NPM" -eq 0 ] && [ -f "$DASHBOARD_DIR/package-lock.json" ]; then
            if command -v npm >/dev/null 2>&1; then
                echo "== WP-34: running dashboard npm audit --omit=dev =="
                (cd "$DASHBOARD_DIR" && npm audit --omit=dev)
            else
                echo "WARN: npm not available on PATH; skipping dashboard npm audit --omit=dev" >&2
            fi
        fi
        validate_policies_and_report 1
        echo "PASS: WP-34 supply-chain renewal verified (< ${MAX_AGE_DAYS}d, policies > tag+${MIN_EXPIRY_DAYS}d)"
        ;;
esac

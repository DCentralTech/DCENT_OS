#!/bin/sh
# Host-side transaction tests for the Zynq S99upgrade environment commit.
# The real init script runs against isolated command shims; no hardware or host
# firmware paths are read or mutated.
set -eu

DIR=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
S99="$DIR/br2_external_dcentos/board/zynq/rootfs-overlay/etc/init.d/S99upgrade"

if [ ! -f "$S99" ]; then
    case "${1:-}" in
        --term-only|--term-only-ash) echo "FIXTURE: required S99upgrade is missing at $S99" >&2; exit 1 ;;
    esac
    echo "SKIP: zynq S99upgrade not found at $S99" >&2
    exit 0
fi

ROOT=$(mktemp -d "${TMPDIR:-/tmp}/dcent-s99-commit.XXXXXX")
ALIVE_PID=
S99_SHELL=/bin/sh
cleanup() {
    if [ -n "$ALIVE_PID" ]; then
        kill "$ALIVE_PID" 2>/dev/null || true
        wait "$ALIVE_PID" 2>/dev/null || true
    fi
    rm -rf "$ROOT"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'if [ -n "${out:-}" ] && [ -f "$out" ]; then cat "$out" >&2; fi; exit 143' TERM

make_common_shims() {
    shim=$1

    cat >"$shim/ip" <<'EOF'
#!/bin/sh
if [ "${1:-}" = addr ]; then
    echo "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500"
    echo "    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0"
    exit 0
fi
exit 1
EOF

    cat >"$shim/netstat" <<'EOF'
#!/bin/sh
echo "tcp 0 0 0.0.0.0:22 0.0.0.0:* LISTEN"
EOF

    cat >"$shim/pidof" <<'EOF'
#!/bin/sh
if [ "${1:-}" = dcentrald ] && [ -n "${S99_TEST_PID:-}" ]; then
    echo "$S99_TEST_PID"
    exit 0
fi
exit 1
EOF

    cat >"$shim/wget" <<'EOF'
#!/bin/sh
case "$*" in
    *"/api/system/health"*)
        [ "${S99_TEST_MODE:-}" != legacy_unknown_health ] || exit 1
        if [ "${S99_TEST_MODE:-}" = lost_daemon_health ] && [ -e "$S99_TEST_WORK/late" ]; then
            exit 1
        fi
        printf '%s' '{"daemon":{"uptime_s":42}}'
        ;;
    *"/api/dashboard/health"*)
        if [ "${S99_TEST_MODE:-}" = lost_dashboard ] && [ -e "$S99_TEST_WORK/late" ]; then
            exit 1
        fi
        ;;
    *"/api/status"*)
        case "$*" in
            *"-O -"*)
                case "${S99_TEST_MODE:-}" in
                    mgmt_fallback_mining|mgmt_fallback_idle)
                        printf '%s' '{"startup_config":"safe_defaults","config_path":"<management-only-default:invalid-primary>"}'
                        ;;
                esac
                ;;
        esac
        ;;
esac
exit 0
EOF

    cat >"$shim/sleep" <<'EOF'
#!/bin/sh
case "$S99_TEST_MODE:${1:-}" in
    term_before:9)
        echo settle > "$S99_TEST_WORK/term-cut"
        kill -TERM "$S99_TEST_START_PID" || exit 1
        ;;
    settle_drift:9|retry_drift:2)
        printf '%s\n' changed_trial > "$S99_TEST_WORK/state"
        ;;
    lost_daemon_health:1|lost_dashboard:9)
        : > "$S99_TEST_WORK/late"
        ;;
esac
exit 0
EOF

    cat >"$shim/sync" <<'EOF'
#!/bin/sh
exit 0
EOF

    chmod 0755 "$shim"/*
    for cmd in awk cat cmp grep head rm sed seq tr wc; do
        src=$(command -v "$cmd" || true)
        if [ -z "$src" ]; then
            case "$mode" in term_*) echo "FIXTURE: required command missing: $cmd" >&2; exit 1 ;; esac
            echo "SKIP: required host test command not found: $cmd" >&2
            exit 0
        fi
        ln -s "$src" "$shim/$cmd"
    done
}

make_fw_printenv() {
    shim=$1

    cat >"$shim/fw_printenv" <<'EOF'
#!/bin/sh
echo "$*" >> "$S99_TEST_WORK/fw_printenv.log"
[ "${1:-}" = -c ] || exit 96
[ "${2:-}" = "$S99_TEST_WORK/fw_env.config" ] || exit 97
[ "$#" -eq 2 ] || exit 98

reads=$(cat "$S99_TEST_WORK/read-count" 2>/dev/null || printf '%s\n' 0)
reads=$((reads + 1))
printf '%s\n' "$reads" > "$S99_TEST_WORK/read-count"

if [ "$reads" -eq 1 ]; then
    case "$S99_TEST_MODE" in
        read_failure) exit 9 ;;
        bad_crc)
            echo "Warning: Bad CRC, using default environment"
            exit 0
            ;;
        duplicate_stage)
            printf '%s\n' firmware=1 upgrade_stage=1 upgrade_stage=0 first_boot=yes bootdelay=3 custom=value
            exit 0
            ;;
    esac
fi

if [ "$reads" -eq 2 ]; then
    case "$S99_TEST_MODE" in
        invalid_firmware)
            printf '%s\n' firmware=3 upgrade_stage=1 first_boot=yes bootdelay=3 custom=value
            exit 0
            ;;
        empty_stage)
            printf '%s\n' firmware=1 upgrade_stage= first_boot=yes bootdelay=3 custom=value
            exit 0
            ;;
        wrong_first_boot)
            printf '%s\n' firmware=1 upgrade_stage=1 first_boot=no bootdelay=3 custom=value
            exit 0
            ;;
        duplicate_unrelated)
            printf '%s\n' firmware=1 upgrade_stage=1 first_boot=yes bootdelay=3 custom=value custom=other
            exit 0
            ;;
        health_drift)
            printf '%s\n' changed_trial > "$S99_TEST_WORK/state"
            ;;
    esac
fi

state=$(cat "$S99_TEST_WORK/state")
case "$state" in
    old)
        printf '%s\n' "firmware=$S99_TEST_FIRMWARE" upgrade_stage=1 first_boot=yes bootdelay=3 custom=value
        ;;
    desired)
        printf '%s\n' "firmware=$S99_TEST_FIRMWARE" bootdelay=3 custom=value
        ;;
    desired_changed)
        printf '%s\n' "firmware=$S99_TEST_FIRMWARE" bootdelay=3 custom=other
        ;;
    changed_trial)
        printf '%s\n' "firmware=$S99_TEST_FIRMWARE" upgrade_stage=1 first_boot=yes bootdelay=3 custom=other
        ;;
    first_boot_only)
        printf '%s\n' firmware=1 first_boot=yes bootdelay=3 custom=value
        ;;
    firmware_drift)
        printf '%s\n' firmware=2 bootdelay=3 custom=value
        ;;
    unrelated_drift)
        printf '%s\n' firmware=1 bootdelay=3 custom=changed
        ;;
    order_drift)
        printf '%s\n' firmware=1 custom=value bootdelay=3
        ;;
    duplicate_verify)
        printf '%s\n' firmware=1 bootdelay=3 custom=value custom=other
        ;;
    unreadable)
        exit 8
        ;;
    *)
        exit 99
        ;;
esac
EOF
    chmod 0755 "$shim/fw_printenv"
}

make_fw_setenv() {
    shim=$1

    cat >"$shim/fw_setenv" <<'EOF'
#!/bin/sh
echo "$*" >> "$S99_TEST_WORK/fw_setenv.log"
[ "${1:-}" = -c ] || exit 96
[ "${2:-}" = "$S99_TEST_WORK/fw_env.config" ] || exit 97
[ "${3:-}" = --script ] || exit 98
[ "${4:-}" = - ] || exit 99
[ "$#" -eq 4 ] || exit 95

attempt=$(cat "$S99_TEST_WORK/store-count" 2>/dev/null || printf '%s\n' 0)
attempt=$((attempt + 1))
printf '%s\n' "$attempt" > "$S99_TEST_WORK/store-count"
cat > "$S99_TEST_WORK/stdin.$attempt"
cmp -s "$S99_TEST_WORK/expected-stdin" "$S99_TEST_WORK/stdin.$attempt" || exit 94

# Synchronize at the admitted writer. The desired-state case signals only
# S99. The other two also deliver the later sweep signal to the writer.
case "$S99_TEST_MODE" in
    term_desired|term_old|term_manual)
        echo writer > "$S99_TEST_WORK/term-cut"
        kill -TERM "$S99_TEST_START_PID" || exit 91
        if [ "$S99_TEST_MODE" != term_desired ]; then kill -TERM "$$" || exit 91; fi
        ;;
esac

case "$S99_TEST_MODE" in
    term_desired|success|mgmt_fallback_idle|legacy_unknown_health|late_error_desired|slot2|legacy_named|wrong_slot|missing_cmdline|duplicate_mtd|foreign_root|wrong_ubi|missing_ubi|health_drift|settle_drift|retry_drift)
        if [ "$S99_TEST_MODE" = retry_drift ] && [ "$attempt" -eq 1 ]; then
            exit 0
        fi
        if [ "$(cat "$S99_TEST_WORK/state")" = changed_trial ]; then
            printf '%s\n' desired_changed > "$S99_TEST_WORK/state"
        else
            printf '%s\n' desired > "$S99_TEST_WORK/state"
        fi
        ;;
    retry_then_desired)
        if [ "$attempt" -ge 2 ]; then
            printf '%s\n' desired > "$S99_TEST_WORK/state"
        fi
        ;;
    term_manual|mixed_state)
        printf '%s\n' first_boot_only > "$S99_TEST_WORK/state"
        ;;
    firmware_drift)
        printf '%s\n' firmware_drift > "$S99_TEST_WORK/state"
        ;;
    unrelated_drift)
        printf '%s\n' unrelated_drift > "$S99_TEST_WORK/state"
        ;;
    order_drift)
        printf '%s\n' order_drift > "$S99_TEST_WORK/state"
        ;;
    duplicate_verify)
        printf '%s\n' duplicate_verify > "$S99_TEST_WORK/state"
        ;;
    unreadable_verify)
        printf '%s\n' unreadable > "$S99_TEST_WORK/state"
        ;;
    term_old|old_state)
        ;;
esac

[ "$S99_TEST_MODE" != late_error_desired ] || exit 17
exit 0
EOF
    chmod 0755 "$shim/fw_setenv"
}

run_case() {
    label=$1
    mode=$2
    expected_marker=$3
    expected_stores=$4
    expected_text=$5
    retries=${6:-3}
    expected_rc=${7:-0}

    work="$ROOT/$label"
    shim="$work/shims"
    firmware=1
    settle=0
    mkdir -p "$shim" "$work/etc/dcentos" "$work/etc/default" \
        "$work/root/.ssh" "$work/data/keys/dropbear"
    : > "$work/mtd4"
    : > "$work/fw_env.config"
    : > "$work/dcentrald"
    : > "$work/fw_printenv.log"
    : > "$work/fw_setenv.log"
    printf '%s\n' old > "$work/state"
    cmdline='console=ttyPS0,115200 root=/dev/ubiblock0_1 ubi.mtd=7 rootfstype=squashfs'
    ubi_mtd=7
    case "$mode" in
        slot2)
            firmware=2
            cmdline='ubi.mtd=8 ubi.block=0,1 root=/dev/ubiblock0_1 ro rootfstype=squashfs'
            ubi_mtd=8
            ;;
        legacy_named)
            cmdline='root=ubi0:rootfs rootfstype=squashfs ubi.mtd=firmware1 panic=5'
            ;;
        wrong_slot)
            cmdline='ubi.mtd=8 ubi.block=0,1 root=/dev/ubiblock0_1 ro rootfstype=squashfs'
            ubi_mtd=8
            ;;
        missing_cmdline) cmdline= ;;
        duplicate_mtd) cmdline="$cmdline ubi.mtd=" ;;
        foreign_root) cmdline='root=/dev/mmcblk0p2 ubi.mtd=7' ;;
        wrong_ubi) ubi_mtd=8 ;;
        missing_ubi) ubi_mtd= ;;
        term_before|settle_drift|lost_dashboard) settle=9 ;;
    esac
    printf '%s\n' "$cmdline" > "$work/cmdline"
    if [ -n "$ubi_mtd" ]; then
        printf '%s\n' "$ubi_mtd" > "$work/ubi0-mtd-num"
    fi
    printf '%s\n' 'first_boot=' 'upgrade_stage=' > "$work/expected-stdin"
    printf '%s\n' dcent-s99upgrade-offline-test-v1 > "$work/offline.marker"
    case "$mode" in
        term_*) printf '%s\n' schema=dcentos-sysupgrade-env-flip-v1 phase=env-commit-armed boot_id=test > "$work/mirror" ;;
    esac
    cat >"$work/uboot-env-admission.sh" <<'EOF'
dcent_zynq_uboot_env_admit() { [ "$#" -eq 4 ] && [ -f "$1" ]; }
EOF
    chmod 0755 "$work/dcentrald"

    make_common_shims "$shim"
    case "$mode" in
        missing_fw_printenv) make_fw_setenv "$shim" ;;
        missing_fw_setenv) make_fw_printenv "$shim" ;;
        *)
            make_fw_printenv "$shim"
            make_fw_setenv "$shim"
            ;;
    esac
    if [ "$mode" = missing_fw_env_config ]; then
        rm -f "$work/fw_env.config"
    fi

    case "$S99_SHELL" in
        /bin/sh) set -- /bin/sh "$S99" start ;;
        *)
            # Standalone ash can prefer BusyBox applets over PATH. Pin the
            # fixture commands to their files, including all network probes.
            for cmd in ip netstat pidof wget sleep sync fw_printenv fw_setenv; do
                [ -x "$shim/$cmd" ] || continue
                printf '%s() { "$S99_TEST_SHIMS/%s" "$@"; }\n' "$cmd" "$cmd"
            done > "$shim/fixture-functions"
            set -- "$S99_SHELL" ash -c '. "$S99_TEST_SHIMS/fixture-functions"; . "$0"' "$S99" start
            ;;
    esac
    set -- /bin/sh -c 'export S99_TEST_START_PID=$$; exec "$@"' s99 "$@"
    # Bound the child tree independently of the harness so that a stalled
    # command's last health/commit line is still available in the fixture.
    case "$mode" in
        term_*) set -- "$(command -v timeout)" --kill-after=2 12 "$@" ;;
    esac
    /bin/sleep 300 &
    ALIVE_PID=$!
    out="$work/s99.out"
    set +e
    PATH="$shim" \
    S99_TEST_SHIMS="$shim" \
    S99_TEST_WORK="$work" \
    S99_TEST_MODE="$mode" \
    S99_TEST_FIRMWARE="$firmware" \
    S99_TEST_PID="$ALIVE_PID" \
    DCENTOS_MTD4_NODE="$work/mtd4" \
    DCENTOS_FW_ENV_CONFIG="$work/fw_env.config" \
    DCENTOS_S99_OFFLINE_TEST=1 \
    DCENTOS_S99_OFFLINE_MARKER="$work/offline.marker" \
    DCENTOS_S99_PROC_CMDLINE="$work/cmdline" \
    DCENTOS_S99_UBI0_MTD_NUM="$work/ubi0-mtd-num" \
    DCENTOS_UBOOT_ENV_ADMISSION_HELPER="$work/uboot-env-admission.sh" \
    DCENTOS_UBOOT_ENV_PROC_MTD="$work/proc-mtd" \
    DCENTOS_UBOOT_ENV_SYSFS_MTD_ROOT="$work/sys-class-mtd" \
    DCENTOS_DCENTRALD_BIN="$work/dcentrald" \
    DCENTOS_ENV_FLIP_MIRROR="$work/mirror" \
    DCENTOS_UPGRADE_COMMIT_MARKER="$work/commit-marker" \
    DCENTOS_BOOT_SUCCESS_WINDOW_S=1 \
    DCENTOS_FW_COMMIT_RETRIES="$retries" \
    DCENTOS_FW_COMMIT_SETTLE_S="$settle" \
    DCENTOS_CONFIG_DIR="$work/etc/dcentos" \
    DCENTOS_PRIMARY_CONFIG_PATH="$work/data/dcentrald.toml" \
    DCENTOS_DCENTRALD_LOG_PATH="$work/var/log/dcentrald.log" \
    DCENTOS_DROPBEAR_DEFAULTS="$work/etc/default/dropbear" \
    DCENTOS_ROOT_AUTHORIZED_KEYS="$work/root/.ssh/authorized_keys" \
    DCENTOS_DATA_AUTHORIZED_KEYS="$work/data/keys/dropbear/authorized_keys" \
        "$@" >"$out" 2>&1
    rc=$?
    set -e

    kill "$ALIVE_PID" 2>/dev/null || true
    wait "$ALIVE_PID" 2>/dev/null || true
    ALIVE_PID=

    case "$mode" in
        term_*)
            [ -s "$work/term-cut" ] || { cat "$out" >&2; echo "FIXTURE: $label never reached the TERM cut point" >&2; exit 1; }
            echo "$label reached $(cat "$work/term-cut")"
            ;;
    esac
    if [ "$rc" -ne "$expected_rc" ]; then
        cat "$out" >&2
        echo "FAIL: $label: exited $rc" >&2
        exit 1
    fi
    grep -F "$expected_text" "$out" >/dev/null || {
        cat "$out" >&2
        echo "FAIL: $label: missing expected text: $expected_text" >&2
        exit 1
    }
    if [ "$expected_marker" = absent ]; then
        [ ! -e "$work/commit-marker" ] || { echo "FAIL: $label: classified an unstarted store" >&2; exit 1; }
    else
        grep -Fx "$expected_marker" "$work/commit-marker" >/dev/null 2>&1 || {
            cat "$out" >&2
            echo "FAIL: $label: expected marker $expected_marker" >&2
            exit 1
        }
    fi

    case "$mode" in
        term_*)
            if [ "$expected_marker" = committed ]; then
                [ ! -e "$work/mirror" ] || { echo "FAIL: $label: retained the verified journal" >&2; exit 1; }
            else
                [ -s "$work/mirror" ] || { echo "FAIL: $label: cleared unresolved journal" >&2; exit 1; }
            fi
            ;;
    esac
    actual_stores=$(cat "$work/store-count" 2>/dev/null || printf '%s\n' 0)
    if [ "$actual_stores" -ne "$expected_stores" ]; then
        cat "$out" >&2
        echo "FAIL: $label: expected $expected_stores stores, got $actual_stores" >&2
        exit 1
    fi
    attempt=1
    while [ "$attempt" -le "$actual_stores" ]; do
        cmp -s "$work/expected-stdin" "$work/stdin.$attempt" || {
            echo "FAIL: $label: store $attempt did not consume the exact deletion script" >&2
            exit 1
        }
        attempt=$((attempt + 1))
    done

    echo "ok - $label"
}

run_term_cases() {
    # Run these independently on the base overlay: the TERM assertion only
    # counts once the shim has admitted an actual store (or seen the settle).
    run_case zynq_term_finishes_current_store_and_classification term_desired committed 1 "CRC-valid exact readback" 3 143
    run_case zynq_term_proven_old term_old blocked 1 "exact old environment still present" 3 143
    run_case zynq_term_manual term_manual blocked 1 "Manual resolution required" 3 143
    run_case zynq_term_before_store term_before absent 0 "Settling NAND" 3 143
    echo "PASS: zynq_term_finishes_current_store_and_classification"
}

case "${1:-}" in
    --term-only) run_term_cases; echo PASS; exit 0 ;;
    --term-only-ash)
        S99_SHELL=$(command -v busybox) || { echo "FAIL: BusyBox ash required" >&2; exit 1; }
        run_term_cases
        echo PASS
        exit 0
        ;;
    '') ;;
    *) echo "Usage: $0 [--term-only|--term-only-ash]" >&2; exit 2 ;;
esac

run_case missing_fw_setenv missing_fw_setenv blocked 0 "fw_setenv missing"
run_case missing_fw_printenv missing_fw_printenv blocked 0 "fw_printenv missing"
run_case missing_fw_env_config missing_fw_env_config blocked 0 "canonical U-Boot environment admission failed"
run_case bad_crc bad_crc blocked 0 "current U-Boot env reads Bad CRC / default"
run_case read_failure read_failure blocked 0 "could not read a CRC-valid current U-Boot environment"
run_case duplicate_stage duplicate_stage blocked 0 "duplicate upgrade_stage records"
run_case invalid_firmware invalid_firmware blocked 0 "firmware must be exactly one selector"
run_case empty_stage empty_stage blocked 0 "upgrade_stage must be present and non-empty"
run_case wrong_first_boot wrong_first_boot blocked 0 "first_boot must be exactly yes"
run_case duplicate_unrelated duplicate_unrelated blocked 0 "malformed or duplicated"
run_case wrong_slot wrong_slot blocked 0 "does not match the running NAND slot"
run_case missing_cmdline missing_cmdline blocked 0 "cannot establish the running NAND slot"
run_case duplicate_mtd duplicate_mtd blocked 0 "cannot establish the running NAND slot"
run_case foreign_root foreign_root blocked 0 "cannot establish the running NAND slot"
run_case wrong_ubi wrong_ubi blocked 0 "cannot establish the running NAND slot"
run_case missing_ubi missing_ubi blocked 0 "cannot establish the running NAND slot"
run_case health_drift health_drift blocked 0 "environment changed during the health checks"
run_case settle_drift settle_drift blocked 0 "environment changed before the commit store"
run_case retry_drift retry_drift blocked 1 "environment changed before the commit store"
run_case lost_dashboard lost_dashboard blocked 0 "lost qualified manageability before the commit store"
run_case lost_daemon_health lost_daemon_health blocked 0 "lost qualified manageability before the commit store"
run_case legacy_unknown_health legacy_unknown_health committed 1 "committed via one fw_setenv store"
run_case success success committed 1 "committed via one fw_setenv store"
run_case slot2 slot2 committed 1 "committed via one fw_setenv store"
run_case legacy_named legacy_named committed 1 "committed via one fw_setenv store"
run_case late_error_desired late_error_desired committed 1 "committed via one fw_setenv store"
run_case retry_then_desired retry_then_desired committed 2 "committed via one fw_setenv store"
run_case old_state old_state blocked 2 "could NOT be cleared after 2 proven-old retries" 2
run_case mixed_state mixed_state blocked 1 "Manual resolution required"
run_case firmware_drift firmware_drift blocked 1 "Manual resolution required"
run_case unrelated_drift unrelated_drift blocked 1 "Manual resolution required"
run_case order_drift order_drift blocked 1 "Manual resolution required"
run_case duplicate_verify duplicate_verify blocked 1 "Manual resolution required"
run_case unreadable_verify unreadable_verify blocked 1 "Manual resolution required"

mkdir -p "$ROOT/mgmt_fallback_mining/data" "$ROOT/mgmt_fallback_idle/data"
printf '[mining]\nenabled = true\n' > "$ROOT/mgmt_fallback_mining/data/dcentrald.toml"
printf '[mining]\nenabled = false\n' > "$ROOT/mgmt_fallback_idle/data/dcentrald.toml"
run_case mgmt_fallback_mining mgmt_fallback_mining blocked 0 "previously-mining config fell back to management_only_default()"
run_case mgmt_fallback_idle mgmt_fallback_idle committed 1 "committed via one fw_setenv store"

run_term_cases
echo "S99UPGRADE_COMMIT_REFUSALS_OK"

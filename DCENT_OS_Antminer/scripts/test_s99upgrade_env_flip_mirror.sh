#!/bin/sh
# Host-side behavior tests for the S99upgrade durable env-flip journal
# surface (OTA-4, 2026-11-05). The init script runs against isolated command
# shims. Writes stay in private fixtures; absolute product metadata probes
# may read host paths. An empty product /etc and generic /dev isolate those
# probes when this test is qualified in a namespace.
#
# Cases:
#   * normal boot (no upgrade_stage) with an ARMED mirror: the in-flight
#     flip is SURFACED and the record is RETAINED (unresolved evidence
#     stays visible);
#   * healthy upgrade commit: surfaced AND cleared (the only clear path is
#     S99's own proven-healthy commit);
#   * blocked commit (health failure): surfaced AND retained;
#   * malformed record: manual-inspection surface, retained;
#   * no record: no surface lines at all;
#   * absent mtd4: the surface still runs (it precedes the mtd4 gate).
set -eu

DIR=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
S99="$DIR/br2_external_dcentos/board/zynq/rootfs-overlay/etc/init.d/S99upgrade"

if [ ! -f "$S99" ]; then
    echo "SKIP: zynq S99upgrade not found at $S99" >&2
    exit 0
fi

ROOT=$(mktemp -d "${TMPDIR:-/tmp}/dcent-s99-envflip.XXXXXX")
ALIVE_PID=
cleanup() {
    if [ -n "$ALIVE_PID" ]; then
        kill "$ALIVE_PID" 2>/dev/null || true
        wait "$ALIVE_PID" 2>/dev/null || true
    fi
    rm -rf "$ROOT"
}
trap cleanup EXIT INT TERM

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
    *"/api/system/health"*) printf '%s' '{"daemon":{"uptime_s":42}}' ;;
esac
exit 0
EOF

    cat >"$shim/sleep" <<'EOF'
#!/bin/sh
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
[ "${1:-}" = -c ] || exit 96
[ "${2:-}" = "$S99_TEST_WORK/fw_env.config" ] || exit 97
[ "$#" -eq 2 ] || exit 98

reads=$(cat "$S99_TEST_WORK/read-count" 2>/dev/null || printf '%s\n' 0)
reads=$((reads + 1))
printf '%s\n' "$reads" > "$S99_TEST_WORK/read-count"

if [ "$reads" -eq 1 ]; then
    case "$S99_TEST_MODE" in
        normal_boot)
            printf '%s\n' firmware=1 bootdelay=3 custom=value
            exit 0
            ;;
        healthy_commit|blocked_health)
            printf '%s\n' firmware=1 upgrade_stage=0 first_boot=yes bootdelay=3 custom=value
            exit 0
            ;;
    esac
fi

case "$(cat "$S99_TEST_WORK/state" 2>/dev/null)" in
    old)
        printf '%s\n' firmware=1 upgrade_stage=0 first_boot=yes bootdelay=3 custom=value
        ;;
    desired)
        printf '%s\n' firmware=1 bootdelay=3 custom=value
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
[ "${1:-}" = -c ] || exit 96
[ "${2:-}" = "$S99_TEST_WORK/fw_env.config" ] || exit 97
[ "${3:-}" = --script ] || exit 98
[ "${4:-}" = - ] || exit 99
[ "$#" -eq 4 ] || exit 95
printf '%s\n' desired > "$S99_TEST_WORK/state"
exit 0
EOF
    chmod 0755 "$shim/fw_setenv"
}

write_mirror() {
    path=$1
    phase=$2
    mkdir -p "${path%/*}"
    cat >"$path" <<EOF
schema=dcentos-sysupgrade-env-flip-v1
boot_id=0d1e2f30-4051-4603-8172-93a4b5c6d7e8
pid=4242
phase=$phase
flip_firmware=2
written_at=1762300000
owner=zynq-sysupgrade
EOF
}

run_case() {
    label=$1
    mode=$2
    mirror_phase=$3       # none | armed | committed | malformed
    want_surface=$4       # yes | no
    want_retained=$5      # yes | no
    want_commit=$6        # none | committed | blocked
    want_mtd4=$7          # yes | no
    need_alive_pid=$8     # yes | no

    work="$ROOT/$label"
    shim="$work/shims"
    mkdir -p "$shim" "$work/etc/dcentos" "$work/etc/default" \
        "$work/root/.ssh" "$work/data/keys/dropbear" "$work/data/dcent/sysupgrade"
    : > "$work/mtd4"
    : > "$work/fw_env.config"
    : > "$work/fw_env.config.absent"
    : > "$work/dcentrald"
    printf '%s\n' old > "$work/state"
    printf '%s\n' dcent-s99upgrade-offline-test-v1 > "$work/offline.marker"
    printf '%s\n' 'ubi.mtd=7 root=/dev/ubiblock0_1' > "$work/cmdline"
    printf '%s\n' 7 > "$work/ubi0-mtd-num"
    cat >"$work/uboot-env-admission.sh" <<'EOF'
dcent_zynq_uboot_env_admit() { [ "$#" -eq 4 ] && [ -f "$1" ]; }
EOF
    chmod 0755 "$work/dcentrald"

    case "$mirror_phase" in
        none) : ;;
        env-commit-armed|env-committed) write_mirror "$work/env-flip" "$mirror_phase" ;;
        malformed)
            printf 'this is not a receipt\n' > "$work/env-flip"
            ;;
    esac

    make_common_shims "$shim"
    make_fw_printenv "$shim"
    if [ "$mode" = healthy_commit ]; then
        make_fw_setenv "$shim"
    fi
    if [ "$want_mtd4" = no ]; then
        rm -f "$work/mtd4"
    fi

    if [ "$need_alive_pid" = yes ]; then
        /bin/sleep 300 &
        ALIVE_PID=$!
    fi

    out="$work/s99.out"
    set +e
    PATH="$shim" \
    S99_TEST_WORK="$work" \
    S99_TEST_MODE="$mode" \
    S99_TEST_PID="${ALIVE_PID:-}" \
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
    DCENTOS_UPGRADE_COMMIT_MARKER="$work/commit-marker" \
    DCENTOS_ENV_FLIP_MIRROR="$work/env-flip" \
    DCENTOS_BOOT_SUCCESS_WINDOW_S=1 \
    DCENTOS_FW_COMMIT_RETRIES=3 \
    DCENTOS_FW_COMMIT_SETTLE_S=0 \
    DCENTOS_CONFIG_DIR="$work/etc/dcentos" \
    DCENTOS_DROPBEAR_DEFAULTS="$work/etc/default/dropbear" \
    DCENTOS_ROOT_AUTHORIZED_KEYS="$work/root/.ssh/authorized_keys" \
    DCENTOS_DATA_AUTHORIZED_KEYS="$work/data/keys/dropbear/authorized_keys" \
        /bin/sh "$S99" start >"$out" 2>&1
    rc=$?
    set -e

    if [ "$need_alive_pid" = yes ]; then
        kill "$ALIVE_PID" 2>/dev/null || true
        wait "$ALIVE_PID" 2>/dev/null || true
        ALIVE_PID=
    fi

    fail() {
        cat "$out" >&2
        echo "FAIL: $label: $1" >&2
        exit 1
    }

    [ "$rc" -eq 0 ] || fail "exited $rc"

    if [ "$want_surface" = yes ]; then
        if [ "$mirror_phase" = malformed ]; then
            grep -F "[env-flip-journal] malformed record" "$out" >/dev/null || \
                fail "missing malformed-record surface"
        else
            grep -F "[env-flip-journal] an environment flip was in flight" "$out" >/dev/null || \
                fail "missing in-flight surface"
            grep -F "phase=$mirror_phase" "$out" >/dev/null || fail "missing phase fact"
        fi
    else
        if grep -F "[env-flip-journal]" "$out" >/dev/null; then
            fail "unexpected surface output"
        fi
    fi

    case "$want_retained" in
        yes)
            [ -f "$work/env-flip" ] || fail "mirror was not retained"
            ;;
        no)
            [ ! -e "$work/env-flip" ] || fail "mirror was not cleared"
            ;;
        none)
            [ ! -e "$work/env-flip" ] || fail "mirror fabricated"
            ;;
    esac

    case "$want_commit" in
        committed)
            grep -Fx committed "$work/commit-marker" >/dev/null 2>&1 || fail "expected committed marker"
            ;;
        blocked)
            grep -Fx blocked "$work/commit-marker" >/dev/null 2>&1 || fail "expected blocked marker"
            ;;
        none)
            [ ! -e "$work/commit-marker" ] || fail "unexpected commit marker"
            ;;
    esac

    echo "ok - $label"
}

#                label              mode            mirror           surface retain commit     mtd4  alive
run_case         normal_boot_retains_armed_mirror \
                                   normal_boot     env-commit-armed yes     yes    none      yes   no
run_case         normal_boot_no_mirror_no_surface \
                                   normal_boot     none             no      none   none      yes   no
run_case         healthy_commit_clears_armed_mirror \
                                   healthy_commit  env-commit-armed yes     no     committed yes   yes
run_case         healthy_commit_clears_committed_mirror \
                                   healthy_commit  env-committed    yes     no     committed yes   yes
run_case         blocked_health_retains_armed_mirror \
                                   blocked_health  env-commit-armed yes     yes    blocked   yes   no
run_case         malformed_mirror_demands_inspection \
                                   normal_boot     malformed        yes     yes    none      yes   no
run_case         absent_mtd4_still_surfaces \
                                   normal_boot     env-commit-armed yes     yes    none      no    no

# The malformed case surfaces the manual-inspection line, not the
# in-flight fact (its surface text differs; verified separately).
grep -F "malformed record" "$ROOT/malformed_mirror_demands_inspection/s99.out" >/dev/null || {
    cat "$ROOT/malformed_mirror_demands_inspection/s99.out" >&2
    echo "FAIL: malformed mirror must demand manual inspection" >&2
    exit 1
}
if grep -F "an environment flip was in flight" \
        "$ROOT/malformed_mirror_demands_inspection/s99.out" >/dev/null; then
    echo "FAIL: malformed mirror must not be reported as a known in-flight flip" >&2
    exit 1
fi

# The armed record carries the stronger do-not-trust guidance.
grep -F "ARMED but never proven committed" \
        "$ROOT/normal_boot_retains_armed_mirror/s99.out" >/dev/null || {
    cat "$ROOT/normal_boot_retains_armed_mirror/s99.out" >&2
    echo "FAIL: armed record must carry the inspect-before-trusting guidance" >&2
    exit 1
}

echo "PASS: S99upgrade durable env-flip journal surface pinned (OTA-4)"

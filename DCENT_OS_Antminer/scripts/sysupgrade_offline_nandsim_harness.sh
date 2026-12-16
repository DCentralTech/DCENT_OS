#!/usr/bin/env bash
#
# Offline sysupgrade write-path proof harness.
#
# Runs the REAL on-miner sysupgrade script against Linux MTD/UBI emulation.
# This is intentionally not a mock harness: if nandsim/UBI/libubootenv cannot
# be used, it exits 77 with SKIP_NANDSIM_UNAVAILABLE instead of reporting proof.
#
# Intended execution environment:
#   dedicated, networkless disposable Linux VM with a private tmpfs root:
#     nandsim, ubi/ubifs kernel modules, mtd-utils, u-boot-tools
#
# Example:
#   DCENT_SYSUPGRADE_OFFLINE_CONTAINER=1 \
#     scripts/sysupgrade_offline_nandsim_harness.sh \
#       --target am2-s19jpro \
#       --package output/.../dcentos-sysupgrade-am2-s19jpro.tar \
#       --workdir /tmp/dcent-nandsim-proof

set -euo pipefail

SCRIPT_DIR=$(CDPATH='' cd "$(dirname "$0")" && pwd)
PROJECT_DIR=$(CDPATH='' cd "$SCRIPT_DIR/.." && pwd)
PERSIST_HELPER="$PROJECT_DIR/br2_external_dcentos/board/zynq/rootfs-overlay/usr/libexec/dcentos/sysupgrade-persistent-state.sh"
TRANSACTION_LOCK_HELPER="$PROJECT_DIR/br2_external_dcentos/board/zynq/rootfs-overlay/usr/libexec/dcentos/sysupgrade-transaction-lock.sh"
TRANSACTION_WORKSPACE_HELPER="$PROJECT_DIR/br2_external_dcentos/board/zynq/rootfs-overlay/usr/libexec/dcentos/sysupgrade-transaction-workspace.sh"
PACKAGE_INPUT_HELPER="$PROJECT_DIR/br2_external_dcentos/board/zynq/rootfs-overlay/usr/libexec/dcentos/sysupgrade-package-input.sh"
ARCHIVE_ADMISSION_HELPER="$PROJECT_DIR/scripts/lib/sysupgrade_archive_admission.sh"
MANIFEST_JSON_HELPER="$PROJECT_DIR/scripts/lib/sysupgrade_manifest_json.py"
SESSION_LATCH_HELPER="$PROJECT_DIR/br2_external_dcentos/board/common/rootfs-overlay/usr/libexec/dcentos/dcentrald-session-latch.sh"
UBI_IDENTITY_HELPER="$PROJECT_DIR/br2_external_dcentos/board/zynq/rootfs-overlay/usr/libexec/dcentos/sysupgrade-ubi-identity.sh"
UBI_NODE_HELPER="$PROJECT_DIR/br2_external_dcentos/board/zynq/rootfs-overlay/usr/libexec/dcentos/sysupgrade-ubi-node.sh"
ZYNQ_GEOMETRY_HELPER="$PROJECT_DIR/scripts/lib/sysupgrade_zynq_geometry.sh"
UBOOT_ENV_ADMISSION_HELPER="$PROJECT_DIR/br2_external_dcentos/board/zynq/rootfs-overlay/usr/libexec/dcentos/sysupgrade-uboot-env-admission.sh"
NANDSIM_GEOMETRY_HELPER="$PROJECT_DIR/scripts/lib/zynq_nandsim_geometry.sh"
# 2026-09-15 (C1 adjudication, brief 1): the am2 writers hard-require the
# native AM2 OTA participant (05124af24) even in -T mode. The deployed
# participant (am2-native-ota.sh + am2_ota_boot.py + am2-nand-window) cannot
# run offline — no signed FPGA package, no dual10 window writer — so the
# offline stub keeps the env-snapshot/commit/apply custody real while
# no-oping the fabric rung. The writers refuse these overrides on the
# deployed /usr/sbin/sysupgrade path, so this stays an offline-proof-only
# channel.
AM2_OTA_OFFLINE_STUB="$PROJECT_DIR/scripts/lib/sysupgrade_am2_ota_offline_stub.sh"

[ -r "$NANDSIM_GEOMETRY_HELPER" ] || {
    echo "ERROR: missing nandsim geometry helper: $NANDSIM_GEOMETRY_HELPER" >&2
    exit 1
}
. "$NANDSIM_GEOMETRY_HELPER"
. "$SCRIPT_DIR/lib/nandsim_mtd_inventory.sh"

TARGET=""
PACKAGE=""
WORKDIR=""
RELEASE_KEY=""
INSTALLED_BASE_ROOT=""
EXPECTED_PACKAGE_SHA256=""
LADDER_MODE=""
LADDER_ENABLED=0
LADDER_CONTROLS="all"
WP19_S99=0
WP41_OBSERVER=""
WP41_CUT_SPEC=""
WP41_EVIDENCE_DIR=""
PROBE_ONLY=0
GEOMETRY_ONLY=0
ALLOW_LAB_PACKAGE=0
REQUIRE_NANDSIM=${DCENT_REQUIRE_NANDSIM:-0}
NANDSIM_ID_BYTES=${DCENT_NANDSIM_ID_BYTES:-0x20,0xaa,0x00,0x15}
NANDSIM_OVERRIDESIZE=${DCENT_NANDSIM_OVERRIDESIZE:-11}
NANDSIM_PARTS=
NANDSIM_INACTIVE_MTD=${DCENT_NANDSIM_INACTIVE_MTD:-7}
NANDSIM_ERASESIZE_HEX=00020000
# CE-026 reverse A/B: the default is forward (current-fw=2, active mtd8 ->
# inactive mtd7).  Both layouts include both slots so the active rootfs_data can
# be mounted as ubi0 while the inactive slot is exercised as ubi1. --current-fw
# 1 selects active mtd7 -> inactive mtd8.
CURRENT_FW=${DCENT_NANDSIM_CURRENT_FW:-2}
NANDSIM_PARTS_REVERSE=
NANDSIM_LOADED_BY_HARNESS=0
NANDSIM_MTD_NUMBERS=
ACTIVE_DATA_MOUNTED=0
ACTIVE_DATA_MOUNTPOINT_CREATED=0
INACTIVE_SEED_MOUNTED=0
INACTIVE_VERIFY_MOUNTED=0
INACTIVE_SEED_MOUNT=""
INACTIVE_VERIFY_MOUNT=""
CALLER_PERSIST_MOUNT=""
OFFLINE_FW_ENV_CONFIG=""
OFFLINE_UBOOT_ENV_PROC_MTD=""
OFFLINE_UBOOT_ENV_SYSFS_MTD_ROOT=""

usage() {
    cat <<'EOF'
Usage: sysupgrade_offline_nandsim_harness.sh --target TARGET --package TAR --workdir DIR [options]

Targets:
  am1-s9
  am2-s17pro
  am2-s19jpro
  am2-s19pro

Options:
  --release-key PATH       Embedded release_ed25519.pub used by sysupgrade
  --current-fw {1,2}       A/B direction. 2 (default) = forward (active mtd8 ->
                           inactive mtd7). 1 = reverse (active mtd7 -> inactive
                           mtd8); both slots exist in the nandsim layout.
  --allow-lab-package      Permit unsigned/non-release lab packages for harness development
  --installed-base-root D  Pinned Drop-1 installed rootfs for WP-13 ladder replay
  --expected-package-sha256 H Expected SHA-256 of --package (required in Mode B)
  --ladder                 Run WP-13 OTA release ladder (modes A, B, or C)
  --mode {A,B,C}           Select WP-13 ladder mode (A=bridge+5 controls, B=verify-only, C=2-key TEST)
  --controls LIST          Comma-separated refusal controls or 'all' (Mode A)
  --wp19-s99-interruptions Exercise first-boot TERM and torn writers in the owned am1-s9 simulator
  --wp41-observer PATH     Opt-in WP-41 QA observer script/binary wrapping the admitted sysupgrade writer
  --wp41-cut-spec SPEC     Opt-in WP-41 cut boundary specifier (e.g. ubi-interior-write, fw-setenv-between-mutations)
  --wp41-evidence-dir DIR  Opt-in WP-41 guest /tmp/dcent-wp41-* evidence output directory
  --probe-only             Only check kernel/tool availability
  --geometry-only          Attach one exact AM2 slot and prove its complete
                           authoritative UBI tuple without parsing a package
  --require-nandsim        Missing nandsim/UBI support exits 1 instead of 77
  -h, --help               Show this help

Success prints OFFLINE_NANDSIM_PROOF_OK only after the real sysupgrade writer
has refused to flip on injected session-admission and persistence failures,
copied the complete operator-resolved persistent-state fixture, survived a
read-only remount, updated inactive UBI payload volumes, and fw_printenv
verifies the boot-selector flip.  This is a write-path proof: it does not boot
the new slot or claim S82/S99 first-boot commit/rollback coverage.
The reverse direction prints a DISTINCT sentinel (direction=reverse).
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --target) TARGET=${2:-}; shift 2 ;;
        --current-fw) CURRENT_FW=${2:-}; shift 2 ;;
        --package) PACKAGE=${2:-}; shift 2 ;;
        --workdir) WORKDIR=${2:-}; shift 2 ;;
        --release-key) RELEASE_KEY=${2:-}; shift 2 ;;
        --allow-lab-package) ALLOW_LAB_PACKAGE=1; shift ;;
        --installed-base-root) INSTALLED_BASE_ROOT=${2:-}; shift 2 ;;
        --expected-package-sha256) EXPECTED_PACKAGE_SHA256=${2:-}; shift 2 ;;
        --ladder) LADDER_ENABLED=1; shift ;;
        --mode) LADDER_MODE=${2:-}; shift 2 ;;
        --controls) LADDER_CONTROLS=${2:-}; shift 2 ;;
        --wp19-s99-interruptions) WP19_S99=1; shift ;;
        --wp41-observer) WP41_OBSERVER=${2:-}; shift 2 ;;
        --wp41-cut-spec) WP41_CUT_SPEC=${2:-}; shift 2 ;;
        --wp41-evidence-dir) WP41_EVIDENCE_DIR=${2:-}; shift 2 ;;
        --probe-only) PROBE_ONLY=1; shift ;;
        --geometry-only) GEOMETRY_ONLY=1; shift ;;
        --require-nandsim) REQUIRE_NANDSIM=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

skip_unavailable() {
    echo "SKIP_NANDSIM_UNAVAILABLE: $*" >&2
    if [ "$REQUIRE_NANDSIM" = "1" ]; then
        exit 1
    fi
    exit 77
}

die() {
    echo "ERROR: $*" >&2
    exit 1
}

path_is_mounted() {
    local path=$1
    awk -v path="$path" '$5 == path { found=1 } END { exit found ? 0 : 1 }' \
        /proc/self/mountinfo 2>/dev/null
}

validate_requested_workdir() {
    case "$WORKDIR" in
        /tmp/dcent-nandsim-*) ;;
        *) die "--workdir must be a direct /tmp/dcent-nandsim-* disposable base" ;;
    esac
    local name=${WORKDIR#/tmp/}
    case "$name" in
        ""|*/*) die "--workdir contains an unsafe disposable-base name" ;;
    esac
    printf '%s\n' "$name" | LC_ALL=C grep -Eq '^[A-Za-z0-9._-]+$' || \
        die "--workdir contains an unsafe disposable-base name"
    path_is_mounted "$WORKDIR" && die "--workdir is a mountpoint; refusing reuse"
    [ ! -e "$WORKDIR" ] && [ ! -L "$WORKDIR" ] || \
        die "--workdir base must not already exist (including symlinks)"
}

admit_private_guest() {
    [ "${DCENT_SYSUPGRADE_OFFLINE_CONTAINER:-0}" = 1 ] || \
        skip_unavailable "refusing outside the dedicated disposable guest"
    need_root
    grep -Eq '(^| )dcent.offline_nandsim=1( |$)' /proc/cmdline || \
        skip_unavailable "dedicated VM boot marker is absent; a container is not kernel-module isolation"
    awk '$2 == "/" && $3 == "tmpfs" { found=1 } END { exit found ? 0 : 1 }' /proc/mounts || \
        skip_unavailable "private guest root must be tmpfs"
    local receipt=/run/dcent-nandsim-private-root boot_id
    [ -f "$receipt" ] && [ ! -L "$receipt" ] || \
        skip_unavailable "private guest-root admission receipt is absent"
    [ "$(stat -c '%u:%g:%a:%h:%F' "$receipt")" = '0:0:600:1:regular file' ] || \
        skip_unavailable "private guest-root receipt metadata differs"
    [ "$(stat -c '%d' "$receipt")" = "$(stat -c '%d' /)" ] || \
        skip_unavailable "private guest-root receipt is on a different filesystem"
    boot_id=$(cat /proc/sys/kernel/random/boot_id)
    [ "$(cat "$receipt")" = "$(printf '%s\n' 'schema=dcent-nandsim-private-root-v1' "boot_id=$boot_id")" ] || \
        skip_unavailable "private guest-root receipt is not bound to this kernel boot"
    local entry
    for entry in /sys/class/net/*; do
        [ "${entry##*/}" = lo ] || skip_unavailable "guest unexpectedly has networking"
    done
    [ ! -e /sys/module/nandsim ] || skip_unavailable "refusing pre-existing simulator ownership"
    for entry in /sys/class/mtd/mtd[0-9]* /sys/class/ubi/ubi[0-9]*; do
        [ ! -e "$entry" ] || skip_unavailable "refusing pre-existing MTD/UBI devices"
    done
}

nandsim_mtd_is_owned() {
    local mtd=$1
    [ "$NANDSIM_LOADED_BY_HARNESS" = 1 ] || return 1
    case " $NANDSIM_MTD_NUMBERS " in
        *" $mtd "*) ;;
        *) return 1 ;;
    esac
    awk -v mtd="mtd$mtd:" -v label="\"NAND simulator partition $mtd\"" '
        $1 == mtd && index($0, label) { found=1 }
        END { exit found ? 0 : 1 }
    ' /proc/mtd
}

require_owned_ubi() {
    local ubi_num=$1 mtd
    [ "$NANDSIM_LOADED_BY_HARNESS" = 1 ] || return 1
    mtd=$(cat "/sys/class/ubi/ubi$ubi_num/mtd_num") || return 1
    nandsim_mtd_is_owned "$mtd" || {
        echo "ERROR: refusing unowned ubi$ubi_num on mtd$mtd" >&2
        return 1
    }
}

detach_owned_ubi() {
    local ubi_num=$1
    [ ! -e "/sys/class/ubi/ubi$ubi_num" ] || {
        require_owned_ubi "$ubi_num" || return 1
        ubidetach -d "$ubi_num"
    }
}

unmount_owned_ubi() {
    local mountpoint=$1 ubi_num=$2
    path_is_mounted "$mountpoint" || return 0
    require_owned_ubi "$ubi_num" || return 1
    # A recorded path can have been covered by a different mount. Check the
    # actual filesystem/source before unmounting, including same-fs bind mounts.
    awk -v path="$mountpoint" -v source="ubi$ubi_num:rootfs_data" \
        -v device="/dev/ubi${ubi_num}_2" '
        $5 == path {
            for (i=7; i<=NF; i++) if ($i == "-") {
                if ($4 == "/" && $(i+1) == "ubifs" && ($(i+2) == source || $(i+2) == device)) found=1
                else invalid=1
                break
            }
        }
        END { exit found && !invalid ? 0 : 1 }
    ' /proc/self/mountinfo || {
        echo "ERROR: refusing to unmount unexpected filesystem at $mountpoint" >&2
        return 1
    }
    umount "$mountpoint"
}

cleanup() {
    local status=$?
    trap - EXIT INT TERM
    set +e
    # No cleanup is authorized until this invocation successfully loaded the
    # initially absent simulator and recorded its newly-created MTD numbers.
    if [ "$NANDSIM_LOADED_BY_HARNESS" = 1 ]; then
        if [ "$INACTIVE_VERIFY_MOUNTED" = 1 ] && [ -n "$INACTIVE_VERIFY_MOUNT" ]; then
            unmount_owned_ubi "$INACTIVE_VERIFY_MOUNT" 1 || status=1
        fi
        if [ "$INACTIVE_SEED_MOUNTED" = 1 ] && [ -n "$INACTIVE_SEED_MOUNT" ]; then
            unmount_owned_ubi "$INACTIVE_SEED_MOUNT" 1 || status=1
        fi
        if [ -n "$CALLER_PERSIST_MOUNT" ]; then
            case "$CALLER_PERSIST_MOUNT" in
                "$WORKDIR"/caller-inactive-data) unmount_owned_ubi "$CALLER_PERSIST_MOUNT" 1 || status=1 ;;
                *) echo "ERROR: refusing cleanup outside owned workdir" >&2; status=1 ;;
            esac
        fi
        detach_owned_ubi 1 >/dev/null || status=1
        if [ "$ACTIVE_DATA_MOUNTED" = 1 ]; then
            if unmount_owned_ubi /data 0; then
                ACTIVE_DATA_MOUNTED=0
            else
                status=1
            fi
        fi
        detach_owned_ubi 0 >/dev/null || status=1
        if [ "$ACTIVE_DATA_MOUNTPOINT_CREATED" = 1 ] && [ "$ACTIVE_DATA_MOUNTED" = 0 ]; then
            rmdir /data || status=1
        fi
        modprobe -r nandsim >/dev/null || status=1
    fi
    # Diagnostics remain in the private guest until VM teardown. Never walk
    # or recursively remove a caller-selected path during cleanup.
    exit "$status"
}

need_tool() {
    command -v "$1" >/dev/null 2>&1 || skip_unavailable "missing tool: $1"
}

need_root() {
    [ "$(id -u)" = "0" ] || skip_unavailable "must run as root in a dedicated disposable Linux VM"
}

load_module() {
    local module=$1
    if grep -q "^${module} " /proc/modules 2>/dev/null; then
        return 0
    fi
    modprobe "$module" >/tmp/dcent-nandsim-modprobe.out 2>&1 || {
        cat /tmp/dcent-nandsim-modprobe.out >&2 || true
        skip_unavailable "cannot load kernel module: $module"
    }
}

load_ubi_module() {
    if grep -q '^ubi ' /proc/modules 2>/dev/null; then
        return 0
    fi
    modprobe ubi fm_autoconvert=0 >/tmp/dcent-nandsim-modprobe.out 2>&1 || {
        cat /tmp/dcent-nandsim-modprobe.out >&2 || true
        skip_unavailable "cannot load kernel module: ubi"
    }
}

verify_nandsim_geometry() {
    dcent_nandsim_validate_mtd_inventory "$NANDSIM_ERASESIZE_HEX" < /proc/mtd || {
        cat /proc/mtd >&2 2>/dev/null || true
        die "refusing non-nandsim or geometry-mismatched /proc/mtd inventory"
    }
}

load_nandsim() {
    if [ -e /sys/module/nandsim ]; then
        [ "$NANDSIM_LOADED_BY_HARNESS" = 1 ] || die "refusing simulator owned by another caller"
        verify_nandsim_geometry
        return 0
    fi
    modprobe nandsim "id_bytes=$NANDSIM_ID_BYTES" "overridesize=$NANDSIM_OVERRIDESIZE" \
        "parts=$NANDSIM_PARTS" \
        >/tmp/dcent-nandsim-modprobe.out 2>&1 || {
        cat /tmp/dcent-nandsim-modprobe.out >&2 || true
        skip_unavailable "cannot load kernel module: nandsim"
    }
    NANDSIM_LOADED_BY_HARNESS=1
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    NANDSIM_MTD_NUMBERS=$(awk '/^mtd[0-9]+:/ { n=$1; sub(/^mtd/, "", n); sub(/:$/, "", n); printf "%s ", n }' /proc/mtd)
    [ -n "$NANDSIM_MTD_NUMBERS" ] || die "owned simulator produced no MTD devices"
    verify_nandsim_geometry
}

sysupgrade_path_for_target() {
    case "$1" in
        am1-s9)
            printf '%s\n' "$PROJECT_DIR/br2_external_dcentos/board/zynq/rootfs-overlay/usr/sbin/sysupgrade"
            ;;
        am2-s17pro)
            printf '%s\n' "$PROJECT_DIR/br2_external_dcentos/board/zynq/am2-s17pro/rootfs-overlay/usr/sbin/sysupgrade"
            ;;
        am2-s19jpro)
            printf '%s\n' "$PROJECT_DIR/br2_external_dcentos/board/zynq/am2-s19jpro/rootfs-overlay/usr/sbin/sysupgrade"
            ;;
        am2-s19pro)
            printf '%s\n' "$PROJECT_DIR/br2_external_dcentos/board/zynq/am2-s19pro/rootfs-overlay/usr/sbin/sysupgrade"
            ;;
        *)
            die "unsupported target '$1' (expected am1-s9, am2-s17pro, am2-s19jpro, or am2-s19pro)"
            ;;
    esac
}

coarse_board_for_target() {
    case "$1" in
        am1-s9) printf 'am1-s9\n' ;;
        am2-s17pro) printf 'am2-s17p\n' ;;
        am2-s19jpro) printf 'am2-s19j\n' ;;
        am2-s19pro) printf 'am2-s19pro\n' ;;
        *) die "unsupported target '$1'" ;;
    esac
}

volume_lebs_for_target() {
    case "$1" in
        # rootfs_data is operator-managed on S9.  Twenty-four LEBs are the
        # smallest default-mkfs UBIFS fixture at this geometry; the historical
        # eight-LEB placeholder cannot contain a mountable UBIFS filesystem.
        am1-s9) printf '32 134 24\n' ;;
        am2-s17pro|am2-s19jpro|am2-s19pro) printf '23 179 210\n' ;;
        *) die "unsupported target '$1'" ;;
    esac
}

ceil_div() {
    local value=$1 divisor=$2
    printf '%s\n' "$(( (value + divisor - 1) / divisor ))"
}

max_int() {
    if [ "$1" -gt "$2" ]; then
        printf '%s\n' "$1"
    else
        printf '%s\n' "$2"
    fi
}

require_nandsim_partition() {
    local mtd=$1 expected_size=${2:-} label="NAND simulator partition $1"
    if [ -n "$expected_size" ]; then
        awk -v mtd="mtd${mtd}:" -v size="$expected_size" -v erase="$NANDSIM_ERASESIZE_HEX" -v label="$label" '
            $1 == mtd && $2 == size && $3 == erase && index($0, label) { found=1 }
            END { exit found ? 0 : 1 }
        ' /proc/mtd 2>/dev/null || {
            awk -v mtd="mtd${mtd}:" '$1 == mtd { print }' /proc/mtd >&2 2>/dev/null || true
            skip_unavailable "mtd$mtd is not the expected nandsim partition '$label'"
        }
    else
        awk -v mtd="mtd${mtd}:" -v erase="$NANDSIM_ERASESIZE_HEX" -v label="$label" '
            $1 == mtd && $3 == erase && index($0, label) { found=1 }
            END { exit found ? 0 : 1 }
        ' /proc/mtd 2>/dev/null || {
            awk -v mtd="mtd${mtd}:" '$1 == mtd { print }' /proc/mtd >&2 2>/dev/null || true
            skip_unavailable "mtd$mtd is not the expected nandsim partition '$label'"
        }
    fi
    [ -c "/dev/mtd$mtd" ] || skip_unavailable "missing real MTD character device /dev/mtd$mtd for nandsim"
}

find_nandsim_mtd() {
    require_nandsim_partition 4 00080000
    # Persistence proof needs the active slot attached as ubi0 and the inactive
    # slot attached as ubi1 in both A/B directions.
    if [ "$DCENT_ZYNQ_NANDSIM_SLOT_MTD_SIZE_HEX" = - ]; then
        require_nandsim_partition "$CMDLINE_UBI_MTD" ""
        require_nandsim_partition "$NANDSIM_INACTIVE_MTD" ""
    else
        require_nandsim_partition "$CMDLINE_UBI_MTD" \
            "$DCENT_ZYNQ_NANDSIM_SLOT_MTD_SIZE_HEX"
        require_nandsim_partition "$NANDSIM_INACTIVE_MTD" \
            "$DCENT_ZYNQ_NANDSIM_SLOT_MTD_SIZE_HEX"
    fi
    printf '%s\n' "$NANDSIM_INACTIVE_MTD"
}

verify_attached_ubi_geometry() {
    local ubi_num=$1 mtd=$2 peb leb total reserved bad available expected

    [ "$DCENT_ZYNQ_NANDSIM_PROFILE_PROVENANCE" = am2-live-derived ] || return 0
    peb=$(cat "/sys/class/mtd/mtd$mtd/erasesize" 2>/dev/null || true)
    leb=$(cat "/sys/class/ubi/ubi$ubi_num/eraseblock_size" 2>/dev/null || true)
    total=$(cat "/sys/class/ubi/ubi$ubi_num/total_eraseblocks" 2>/dev/null || true)
    reserved=$(cat "/sys/class/ubi/ubi$ubi_num/reserved_for_bad" 2>/dev/null || true)
    bad=$(cat "/sys/class/ubi/ubi$ubi_num/bad_peb_count" 2>/dev/null || true)
    available=$(cat "/sys/class/ubi/ubi$ubi_num/avail_eraseblocks" 2>/dev/null || true)
    if ! dcent_zynq_nandsim_attached_tuple_matches \
        "$peb" "$leb" "$total" "$reserved" "$bad" "$available"; then
        expected=$(dcent_zynq_nandsim_expected_tuple)
        skip_unavailable "ubi$ubi_num on mtd$mtd is not AM2 geometry authority: expected $expected; observed peb=$peb leb=$leb total=$total reserved_for_bad=$reserved bad=$bad available=$available (the loaded UBI implementation must have CONFIG_MTD_UBI_FASTMAP=n)"
    fi
}

format_nandsim_mtd() {
    local mtd=$1
    nandsim_mtd_is_owned "$mtd" || die "refusing to format unowned mtd$mtd"
    if [ "$DCENT_ZYNQ_NANDSIM_VID_OFFSET" = - ]; then
        ubiformat "/dev/mtd$mtd" -y >/dev/null
    else
        ubiformat "/dev/mtd$mtd" -y -O "$DCENT_ZYNQ_NANDSIM_VID_OFFSET" >/dev/null
    fi
}

attach_nandsim_mtd() {
    local mtd=$1 ubi_num=$2
    nandsim_mtd_is_owned "$mtd" || die "refusing to attach unowned mtd$mtd"
    [ ! -e "/sys/class/ubi/ubi$ubi_num" ] || die "refusing existing ubi$ubi_num before attach"
    if [ "$DCENT_ZYNQ_NANDSIM_VID_OFFSET" = - ]; then
        ubiattach /dev/ubi_ctrl -m "$mtd" -d "$ubi_num" >/dev/null
    else
        ubiattach /dev/ubi_ctrl -m "$mtd" -d "$ubi_num" \
            -O "$DCENT_ZYNQ_NANDSIM_VID_OFFSET" \
            -b "$DCENT_ZYNQ_NANDSIM_BEB_LIMIT" >/dev/null
    fi
    verify_attached_ubi_geometry "$ubi_num" "$mtd"
}

create_nandsim_mtd() {
    local mtd
    load_nandsim
    mtd=$(find_nandsim_mtd)
    [ -n "$mtd" ] || skip_unavailable "nandsim loaded but no simulator MTD appeared in /proc/mtd"
    [ -e "/dev/mtd$mtd" ] || skip_unavailable "missing /dev/mtd$mtd for nandsim"
    printf '%s\n' "$mtd"
}

create_ubi_device_nodes() {
    local ubi_path name dev major minor
    for ubi_path in /sys/class/ubi/ubi[01]*; do
        [ -d "$ubi_path" ] || continue
        name=$(basename "$ubi_path")
        dev=$(cat "$ubi_path/dev" 2>/dev/null || true)
        [ -n "$dev" ] || continue
        major=${dev%%:*}
        minor=${dev##*:}
        [ -e "/dev/$name" ] || mknod -m 600 "/dev/$name" c "$major" "$minor" 2>/dev/null || true
    done
}

format_empty_rootfs_data() {
    local ubi_num=$1 volume_dev=$2 data_lebs=$3
    local leb_size min_io_size
    local empty_data_root="$WORKDIR/empty-rootfs-data-ubi$ubi_num"
    local empty_data_image="$WORKDIR/empty-rootfs-data-ubi$ubi_num.ubifs"

    leb_size=$(cat "/sys/class/ubi/ubi$ubi_num/eraseblock_size" 2>/dev/null || true)
    min_io_size=$(cat "/sys/class/ubi/ubi$ubi_num/min_io_size" 2>/dev/null || true)
    case "$leb_size" in
        *[!0-9]*|"") skip_unavailable "cannot read UBI LEB size for rootfs_data fixture" ;;
    esac
    case "$min_io_size" in
        *[!0-9]*|"") skip_unavailable "cannot read UBI minimum I/O size for rootfs_data fixture" ;;
    esac

    [ ! -e "$empty_data_root" ] && [ ! -L "$empty_data_root" ] || die "empty data fixture already exists"
    [ ! -e "$empty_data_image" ] && [ ! -L "$empty_data_image" ] || die "empty data image already exists"
    mkdir "$empty_data_root"
    mkfs.ubifs -q -r "$empty_data_root" -m "$min_io_size" -e "$leb_size" \
        -c "$data_lebs" -o "$empty_data_image"
    ubiupdatevol "$volume_dev" "$empty_data_image" >/dev/null
}

prepare_inactive_ubi() {
    local mtd=$1 target=$2 kernel_lebs=$3 rootfs_lebs=$4 data_lebs=$5 kernel_src=$6 rootfs_src=$7
    local leb_size required_kernel_lebs required_rootfs_lebs

    detach_owned_ubi 1 >/dev/null || die "cannot release owned inactive UBI"
    format_nandsim_mtd "$mtd"
    attach_nandsim_mtd "$mtd" 1

    leb_size=$(cat /sys/class/ubi/ubi1/eraseblock_size 2>/dev/null || true)
    case "$leb_size" in
        *[!0-9]*|"") skip_unavailable "cannot read UBI LEB size for offline fixture" ;;
    esac

    if [ "$target" = "am1-s9" ]; then
        required_kernel_lebs=$(ceil_div "$(wc -c < "$kernel_src" | tr -d '[:space:]')" "$leb_size")
        required_rootfs_lebs=$(ceil_div "$(wc -c < "$rootfs_src" | tr -d '[:space:]')" "$leb_size")
        kernel_lebs=$(max_int "$kernel_lebs" "$required_kernel_lebs")
        rootfs_lebs=$(max_int "$rootfs_lebs" "$required_rootfs_lebs")
    fi

    ubimkvol /dev/ubi1 -N kernel -s "$((kernel_lebs * leb_size))" -t dynamic >/dev/null
    ubimkvol /dev/ubi1 -N rootfs -s "$((rootfs_lebs * leb_size))" -t dynamic >/dev/null
    if [ "$data_lebs" -gt 0 ]; then
        ubimkvol /dev/ubi1 -N rootfs_data -s "$((data_lebs * leb_size))" -t dynamic >/dev/null
    fi
    create_ubi_device_nodes
    if [ "$data_lebs" -gt 0 ]; then
        format_empty_rootfs_data 1 /dev/ubi1_2 "$data_lebs"
    fi
    detach_owned_ubi 1 >/dev/null
}

seed_active_data_fixture() {
    local root=$1

    umask 077
    mkdir -p "$root/keys/dropbear" "$root/config" "$root/profiles" \
        "$root/dcent" "$root/overlay/etc/upper" "$root/overlay/etc/work"
    printf '%s\n' 'ssh-ed25519 ACTIVE-DATA-KEY dcent-offline-test' \
        >"$root/keys/dropbear/authorized_keys"
    printf '%s\n' 'ACTIVE-HOST-KEY-BYTES' \
        >"$root/keys/dropbear/dropbear_ed25519_host_key"
    printf '%s\n' 'include-hidden-key-state' >"$root/keys/.key-policy"
    dd if=/dev/zero of="$root/keys/random-seed" bs=512 count=1 2>/dev/null
    printf '%s\n' '{"fleet":"offline-proof"}' >"$root/config/.fleet.json"
    printf '%s\n' 'voltage_mv = 8600' >"$root/profiles/.factory-calibration"
    printf '%s\n' '{"credential":"ACTIVE-CREDENTIAL"}' >"$root/dcent/auth.json"
    printf '%s\n' 'ssh-ed25519 ACTIVE-DASHBOARD-KEY dcent-dashboard' \
        >"$root/dcent/authorized_keys"
    printf '%s\n' 'include-hidden-dashboard-state' >"$root/dcent/.identity"
    printf '%s\n' '[mining]' 'enabled = true' >"$root/dcentrald.toml"
    printf '%s\n' 'active-hot-deploy-binary-must-not-migrate' >"$root/dcentrald"
    printf '%s\n' 'DCENT_RUNTIME_DERIVED=1' >"$root/dcentrald-env"
    printf '%s\n' '#!/bin/sh' 'active-derived-launcher-must-not-migrate' \
        >"$root/dcentrald_standalone_boot.sh"
    printf '%s\n' 'active-management-backup-must-not-migrate' \
        >"$root/dcentrald.toml.mgmt-bak"
    printf '%s\n' 'slot-local-overlay-must-not-migrate' \
        >"$root/overlay/etc/upper/.slot-local"

    chmod 0700 "$root/keys" "$root/keys/dropbear" "$root/config" \
        "$root/profiles" "$root/dcent"
    chmod 0600 "$root/keys/dropbear/authorized_keys" \
        "$root/keys/dropbear/dropbear_ed25519_host_key" \
        "$root/keys/random-seed" \
        "$root/dcent/auth.json" "$root/dcent/authorized_keys" \
        "$root/dcentrald.toml"
}

prepare_active_data_mount() {
    local mtd=$1 kernel_lebs=$2 rootfs_lebs=$3 data_lebs=$4 leb_size

    if path_is_mounted /data; then
        die "refusing to cover an existing /data mount; use a clean disposable guest"
    fi
    if [ -e /data ] || [ -L /data ]; then
        [ -d /data ] && [ ! -L /data ] || \
            die "refusing non-directory or symlink /data in disposable guest"
        # virtme shares the host root tree, so the covered directory may have
        # host-visible entries.  The harness never edits those underlying
        # bytes: ubi0:rootfs_data covers them until the EXIT cleanup unmount.
    else
        mkdir /data
        ACTIVE_DATA_MOUNTPOINT_CREATED=1
    fi

    detach_owned_ubi 0 >/dev/null || die "cannot release owned active UBI"
    format_nandsim_mtd "$mtd"
    attach_nandsim_mtd "$mtd" 0
    leb_size=$(cat /sys/class/ubi/ubi0/eraseblock_size 2>/dev/null || true)
    case "$leb_size" in
        *[!0-9]*|"") skip_unavailable "cannot read active UBI LEB size for offline fixture" ;;
    esac
    ubimkvol /dev/ubi0 -N kernel -s "$((kernel_lebs * leb_size))" -t dynamic >/dev/null
    ubimkvol /dev/ubi0 -N rootfs -s "$((rootfs_lebs * leb_size))" -t dynamic >/dev/null
    ubimkvol /dev/ubi0 -N rootfs_data -s "$((data_lebs * leb_size))" -t dynamic >/dev/null
    create_ubi_device_nodes
    format_empty_rootfs_data 0 /dev/ubi0_2 "$data_lebs"
    mount -t ubifs -o rw ubi0:rootfs_data /data
    ACTIVE_DATA_MOUNTED=1
    path_is_mounted /data || die "active ubi0:rootfs_data fixture mount is not visible"
    seed_active_data_fixture /data
}

seed_stale_inactive_data_fixture() {
    local mtd=$1 mountpoint=$2

    attach_nandsim_mtd "$mtd" 1
    create_ubi_device_nodes
    mkdir -p "$mountpoint"
    mount -t ubifs -o rw ubi1:rootfs_data "$mountpoint"
    INACTIVE_SEED_MOUNTED=1

    umask 077
    mkdir -p "$mountpoint/keys/dropbear" "$mountpoint/dcent" \
        "$mountpoint/overlay/etc/upper" "$mountpoint/overlay/etc/work"
    printf '%s\n' 'STALE-INACTIVE-HOST-KEY' \
        >"$mountpoint/keys/dropbear/dropbear_ed25519_host_key"
    printf '%s\n' '{"credential":"STALE-INACTIVE-CREDENTIAL"}' \
        >"$mountpoint/dcent/auth.json"
    printf '%s\n' 'stale-inactive-unresolved-session' \
        >"$mountpoint/dcent/dcentrald-hardware-session.unresolved"
    printf '%s\n' 'stale-inactive-crash-latch' \
        >"$mountpoint/dcent/dcentrald-hardware-session.crash-latched"
    mkdir "$mountpoint/dcent/.dcentrald-session-latch.lock"
    printf '%s\n' 'stale-managed-entry-with-no-active-source' \
        >"$mountpoint/dcentos-compat"
    printf '%s\n' 'stale-hot-deploy-binary' >"$mountpoint/dcentrald"
    printf '%s\n' 'STALE-INACTIVE-ENV' >"$mountpoint/dcentrald-env"
    printf '%s\n' 'STALE-INACTIVE-LAUNCHER' \
        >"$mountpoint/dcentrald_standalone_boot.sh"
    printf '%s\n' 'STALE-INACTIVE-MANAGEMENT-BACKUP' \
        >"$mountpoint/dcentrald.toml.mgmt-bak"
    dd if=/dev/zero of="$mountpoint/keys/random-seed" \
        bs=512 count=1 2>/dev/null
    printf '%s\n' 'stale-slot-overlay' \
        >"$mountpoint/overlay/etc/upper/stale.conf"
    chmod 0700 "$mountpoint/dcent"
    chmod 0600 "$mountpoint/dcent/auth.json" \
        "$mountpoint/keys/dropbear/dropbear_ed25519_host_key" \
        "$mountpoint/keys/random-seed"
    sync

    umount "$mountpoint"
    INACTIVE_SEED_MOUNTED=0
    rmdir "$mountpoint"
    detach_owned_ubi 1 >/dev/null
}

extract_package_payloads() {
    local tarball=$1 outdir=$2 expected_prefix=$3
    mkdir -p "$outdir"
    tar xf "$tarball" -C "$outdir"
    local subdir="$outdir/sysupgrade-$expected_prefix"
    [ -f "$subdir/kernel" ] || die "package missing $subdir/kernel"
    [ -f "$subdir/root" ] || die "package missing $subdir/root"
    printf '%s\n' "$subdir"
}

package_manifest_version() {
    local manifest=$1
    sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$manifest" | sed -n '1p'
}

seed_fw_env_fixture() {
    local work=$1
    local env_txt="$work/fw_env.txt"
    local env_a="$work/fw_env_a.bin"
    local env_img="$work/fw_env.bin"

    # RESCUE-PHASE-1 (2026-11-05): the fixture models the at-risk fleet unit —
    # the exact PRE-LAW ladderless saved env our own S9 two-reboot flow
    # authored before 2026-11-05 (dcent_toolbox/core/uboot_env.py
    # build_install_env, pre-law: no auto_recovery, no firmware_select, a
    # nand_boot that never runs the ladder, bootargs without panic=5). The
    # main run below proves the OTA-time rescue-env migration converts this
    # unit to the ladder-bearing stock form (OTA2-RESCUE-DESIGN §3.1(b)2/§3.5).
    {
        printf 'firmware=%s\n' "${SEED_FIRMWARE:-2}"
        cat <<'LADDER_SEED_EOF'
bootcmd=run nand_boot
nand_boot=ubi part firmware${firmware} && ubi read 0x3000000 kernel && bootm 0x3000000
bootargs=console=ttyPS0,115200 root=ubi0:rootfs rootfstype=squashfs ubi.mtd=firmware${firmware}
LADDER_SEED_EOF
    } >"$env_txt"
    mkenvimage -r -s 0x20000 -o "$env_a" "$env_txt" >/dev/null
    rm -f "$env_img"
    dd if=/dev/zero of="$env_img" bs=1 count=0 seek=$((0x40000)) >/dev/null 2>&1
    dd if="$env_a" of="$env_img" bs=1 seek=0 conv=notrunc >/dev/null 2>&1
    dd if="$env_a" of="$env_img" bs=1 seek=$((0x20000)) conv=notrunc >/dev/null 2>&1

    require_nandsim_partition 4 00080000
    flash_erase /dev/mtd4 0 0 >/dev/null
    nandwrite -p /dev/mtd4 "$env_img" >/dev/null

    [ -n "$OFFLINE_FW_ENV_CONFIG" ] || die "offline fw_env config path is unset"
    [ -n "$OFFLINE_UBOOT_ENV_PROC_MTD" ] || die "offline proc MTD evidence path is unset"
    [ -n "$OFFLINE_UBOOT_ENV_SYSFS_MTD_ROOT" ] || die "offline sysfs MTD evidence root is unset"

    cat >"$OFFLINE_FW_ENV_CONFIG" <<EOF
/dev/mtd4 0x00000 0x20000 0x20000 1
/dev/mtd4 0x20000 0x20000 0x20000 1
EOF
    chown 0:0 "$OFFLINE_FW_ENV_CONFIG"
    chmod 0644 "$OFFLINE_FW_ENV_CONFIG"

    cat >"$OFFLINE_UBOOT_ENV_PROC_MTD" <<EOF
dev:    size   erasesize  name
mtd4: 00080000 00020000 "uboot_env"
EOF
    mkdir -p "$OFFLINE_UBOOT_ENV_SYSFS_MTD_ROOT/mtd4"
    printf '%s\n' uboot_env >"$OFFLINE_UBOOT_ENV_SYSFS_MTD_ROOT/mtd4/name"
    printf '%s\n' 524288 >"$OFFLINE_UBOOT_ENV_SYSFS_MTD_ROOT/mtd4/size"
    printf '%s\n' 131072 >"$OFFLINE_UBOOT_ENV_SYSFS_MTD_ROOT/mtd4/erasesize"
    cat /sys/class/mtd/mtd4/dev >"$OFFLINE_UBOOT_ENV_SYSFS_MTD_ROOT/mtd4/dev"

    chown 0:0 /dev/mtd4
    chmod 0600 /dev/mtd4
    fw_printenv -c "$OFFLINE_FW_ENV_CONFIG" firmware >/dev/null 2>&1 || \
        skip_unavailable "fw_printenv cannot read the offline fw_env fixture"
}

assert_boot_environment() {
    local expected_firmware=$1 expected_stage=$2 expected_first_boot=$3 context=$4
    local snapshot firmware stage first_boot firmware_count stage_count first_boot_count
    # A committed source has NO trial markers. A named-key read returns
    # nonzero for absent keys, so classify absence from one full valid read.
    snapshot=$(fw_printenv -c "$OFFLINE_FW_ENV_CONFIG" 2>/dev/null) || \
        die "$context: cannot read the complete boot environment"
    firmware=$(printf '%s\n' "$snapshot" | sed -n 's/^firmware=//p')
    stage=$(printf '%s\n' "$snapshot" | sed -n 's/^upgrade_stage=//p')
    first_boot=$(printf '%s\n' "$snapshot" | sed -n 's/^first_boot=//p')
    firmware_count=$(printf '%s\n' "$snapshot" | awk '/^firmware=/{n++} END{print n+0}')
    stage_count=$(printf '%s\n' "$snapshot" | awk '/^upgrade_stage=/{n++} END{print n+0}')
    first_boot_count=$(printf '%s\n' "$snapshot" | awk '/^first_boot=/{n++} END{print n+0}')
    [ "$firmware_count" = 1 ] || die "$context: firmware key is missing or duplicated"
    if [ -z "$expected_stage" ]; then
        [ "$stage_count" = 0 ] || die "$context: upgrade_stage must be absent"
    else
        [ "$stage_count" = 1 ] || die "$context: upgrade_stage key is missing or duplicated"
    fi
    if [ -z "$expected_first_boot" ]; then
        [ "$first_boot_count" = 0 ] || die "$context: first_boot must be absent"
    else
        [ "$first_boot_count" = 1 ] || die "$context: first_boot key is missing or duplicated"
    fi
    [ "$firmware" = "$expected_firmware" ] || \
        die "$context: firmware=$firmware, expected $expected_firmware"
    [ "$stage" = "$expected_stage" ] || \
        die "$context: upgrade_stage=$stage, expected $expected_stage"
    [ "$first_boot" = "$expected_first_boot" ] || \
        die "$context: first_boot=${first_boot:-missing}, expected $expected_first_boot"
}

run_first_boot_readback_negative_probes() {
    fw_setenv -c "$OFFLINE_FW_ENV_CONFIG" first_boot no
    if (assert_boot_environment "$EXPECTED_POSTFLIP_FIRMWARE" 0 yes \
        "wrong first_boot negative probe") >/dev/null 2>&1; then
        die "boot-environment assertion accepted wrong first_boot=no"
    fi

    fw_setenv -c "$OFFLINE_FW_ENV_CONFIG" first_boot
    if (assert_boot_environment "$EXPECTED_POSTFLIP_FIRMWARE" 0 yes \
        "missing first_boot negative probe") >/dev/null 2>&1; then
        die "boot-environment assertion accepted missing first_boot"
    fi

    fw_setenv -c "$OFFLINE_FW_ENV_CONFIG" first_boot yes
    assert_boot_environment "$EXPECTED_POSTFLIP_FIRMWARE" 0 yes \
        "first_boot negative-probe restoration failed"
    echo "OFFLINE_NANDSIM_FIRST_BOOT_READBACK_NEGATIVE_PROOF_OK target=$TARGET"
}

run_pending_trial_refusal_probes() {
    local pending_case marker value log status before after
    for pending_case in stage0 stage1 first-boot; do
        case "$pending_case" in
            stage0) marker=upgrade_stage; value=0 ;;
            stage1) marker=upgrade_stage; value=1 ;;
            first-boot) marker=first_boot; value=yes ;;
        esac
        log="$WORKDIR/pending-trial-$pending_case.log"
        fw_setenv -c "$OFFLINE_FW_ENV_CONFIG" "$marker" "$value"
        before=$(fw_printenv -c "$OFFLINE_FW_ENV_CONFIG") || \
            die "pending-trial fixture is not CRC-valid"
        rm -f "$UBIUPDATEVOL_AUDIT_LOG"
        set +e
        env "${ENV_ARGS[@]}" "$SYSUPGRADE_SHELL" "$SYSUPGRADE" -f "$PACKAGE" \
            >"$log" 2>&1
        status=$?
        set -e
        if [ "$status" = 0 ] || ! grep -Fq \
            'source boot trial is pending or ambiguous; refusing before inactive-slot mutation.' "$log"; then
            cat "$log" >&2
            die "pending trial $pending_case was not refused by the pre-write guard"
        fi
        [ ! -s "$UBIUPDATEVOL_AUDIT_LOG" ] || \
            die "pending trial $pending_case overwrote the rollback slot"
        after=$(fw_printenv -c "$OFFLINE_FW_ENV_CONFIG") || \
            die "pending-trial refusal left an unreadable environment"
        [ "$after" = "$before" ] || \
            die "pending-trial refusal changed the complete environment"
        [ ! -e "$SYSUPGRADE_LOCK_DIR" ] && [ ! -L "$SYSUPGRADE_LOCK_DIR" ] || \
            die "pending-trial refusal retained its transaction lock"
        fw_setenv -c "$OFFLINE_FW_ENV_CONFIG" "$marker"
        echo "OFFLINE_NANDSIM_PENDING_TRIAL_REFUSAL_OK target=$TARGET case=$pending_case ubiupdatevol_calls=0 env=unchanged"
    done
    assert_boot_environment "$SEED_FIRMWARE" "" "" \
        "pending-trial probes did not restore a committed source"
}

# --- RESCUE-PHASE-1 (2026-11-05): ladder-gate proofs -----------------------
#
# The sysupgrade flip now GATES on the ladder posture (OTA2-RESCUE-DESIGN
# §3.1(b)): ladderless env -> rescue-env migration -> still ladderless ->
# REFUSE unless DCENT_ALLOW_LADDERLESS_OTA=1. Two proofs:
#
#   REFUSAL (before the main run, while the env selector is still consistent
#   with the modeled running slot): an UNKNOWN ladderless boot script must
#   refuse the migration AND the flip — exit 1, the refusal vocabulary, and
#   the boot selector provably untouched (the unit keeps booting its active
#   slot). The env is then restored to the pre-law seed.
#
#   MIGRATION (the main run itself): the seeded pre-law ladderless-convert
#   env is migrated to the ladder-bearing stock form in the same armed
#   transaction as the flip (one store, one verified readback), and the
#   post-flip unit verifies ladder=armed — self-reverting from then on.
#   The post-run ladder readback is asserted below by
#   assert_ladder_migrated_env.

run_ladder_refusal_probe() {
    local log=$1 status
    local surgery="$WORKDIR/ladder-refusal-surgery.env"
    local restore="$WORKDIR/ladder-refusal-restore.env"
    # An unknown ladderless vintage: not any text we ever authored, so the
    # exact-match migration must refuse and the gate must refuse the flip.
    cat >"$surgery" <<'SURGERY_EOF'
nand_boot=echo foreign ladderless vintage; nand read 0x2000000 0x2800000 0x800000; bootm 0x2000000
SURGERY_EOF
    fw_setenv -c "$OFFLINE_FW_ENV_CONFIG" --script "$surgery"
    rm -f "$surgery"

    set +e
    env "${ENV_ARGS[@]}" "$SYSUPGRADE_SHELL" "$SYSUPGRADE" -f "$PACKAGE" \
        >"$log" 2>&1
    status=$?
    set -e
    if [ "$status" -eq 0 ]; then
        cat "$log" || true
        die "sysupgrade accepted a ladderless OTA with an unmigratable env"
    fi
    grep -Fq "migration REFUSED" "$log" || {
        cat "$log" >&2
        die "unmigratable env did not refuse the rescue-env migration"
    }
    grep -Fq "REFUSING to flip a ladderless U-Boot environment" "$log" || {
        cat "$log" >&2
        die "ladder gate refusal vocabulary missing"
    }
    grep -Fq "DCENT_ALLOW_LADDERLESS_OTA" "$log" || {
        cat "$log" >&2
        die "refusal did not surface the operator acknowledgment door"
    }
    # The refusal is the safe one: the boot selector and the seed tuple are
    # untouched (no env-commit store ever ran).
    assert_boot_environment "$SEED_FIRMWARE" "" "" \
        "ladder gate refusal disturbed the boot-selector tuple"

    # Restore the pre-law seed env for the main migration run.
    cat >"$restore" <<'SURGERY_EOF'
nand_boot=ubi part firmware${firmware} && ubi read 0x3000000 kernel && bootm 0x3000000
SURGERY_EOF
    fw_setenv -c "$OFFLINE_FW_ENV_CONFIG" --script "$restore"
    rm -f "$restore"
    echo "OFFLINE_NANDSIM_LADDER_REFUSAL_PROOF_OK target=$TARGET firmware=$SEED_FIRMWARE upgrade_stage=absent first_boot=absent"
}

assert_ladder_migrated_env() {
    local context=$1
    local snapshot nand_boot auto_recovery firmware_select bootargs
    snapshot=$(fw_printenv -c "$OFFLINE_FW_ENV_CONFIG" \
        nand_boot auto_recovery firmware_select bootargs 2>/dev/null) || \
        die "$context: post-migration ladder readback failed"
    nand_boot=$(printf '%s\n' "$snapshot" | sed -n 's/^nand_boot=//p')
    auto_recovery=$(printf '%s\n' "$snapshot" | sed -n 's/^auto_recovery=//p')
    firmware_select=$(printf '%s\n' "$snapshot" | sed -n 's/^firmware_select=//p')
    bootargs=$(printf '%s\n' "$snapshot" | sed -n 's/^bootargs=//p')
    case "$nand_boot" in
        *"run firmware_select && run auto_recovery"*) ;;
        *) die "$context: migrated nand_boot does not run the ladder" ;;
    esac
    case "$auto_recovery" in
        *'x${upgrade_stage} = x0'*'x${upgrade_stage} = x1'*) ;;
        *) die "$context: migrated auto_recovery lacks the x0/x1 stage law" ;;
    esac
    [ -n "$firmware_select" ] || die "$context: migrated env lost firmware_select"
    case "$bootargs" in
        *"panic=5"*) ;;
        *) die "$context: migrated authored bootargs lack the panic=5 law" ;;
    esac
}

run_session_interlock_failure_probe() {
    local log=$1 status
    local unresolved=/data/dcent/dcentrald-hardware-session.unresolved

    [ ! -e "$unresolved" ] && [ ! -L "$unresolved" ] || \
        die "operator-resolved fixture unexpectedly contains an unresolved session"
    [ ! -e /data/dcent/dcentrald-hardware-session.crash-latched ] && \
        [ ! -L /data/dcent/dcentrald-hardware-session.crash-latched ] || \
        die "operator-resolved fixture unexpectedly contains a crash latch"
    [ ! -e /data/dcent/.dcentrald-session-latch.lock ] && \
        [ ! -L /data/dcent/.dcentrald-session-latch.lock ] || \
        die "operator-resolved fixture unexpectedly contains a session admission lock"

    umask 077
    printf '%s\n' 'offline-proof-active-unresolved-session' >"$unresolved"
    chmod 0600 "$unresolved"
    sync
    rm -f "$UBIUPDATEVOL_AUDIT_LOG"

    set +e
    env "${ENV_ARGS[@]}" "$SYSUPGRADE_SHELL" "$SYSUPGRADE" -f "$PACKAGE" \
        >"$log" 2>&1
    status=$?
    set -e
    [ "$status" -ne 0 ] || \
        die "sysupgrade accepted an active unresolved hardware session"
    grep -Eq '^Error: (a )?stopped daemon with successful software SafeOff is required\.$' "$log" || {
        cat "$log" >&2
        die "session-interlock probe did not reach the active-state refusal"
    }
    grep -Fq 'dcentrald-session-latch: update blocked by active or unresolved hardware session /data/dcent/dcentrald-hardware-session.unresolved' "$log" || {
        cat "$log" >&2
        die "session-interlock refusal was not caused by the exact unresolved-session marker"
    }
    if [ -s "$UBIUPDATEVOL_AUDIT_LOG" ]; then
        cat "$UBIUPDATEVOL_AUDIT_LOG" >&2
        die "session-interlock refusal invoked ubiupdatevol"
    fi
    assert_boot_environment "$SEED_FIRMWARE" "" "" \
        "session-interlock refusal changed the pre-flip boot environment"
    [ ! -e "$SYSUPGRADE_LOCK_DIR" ] && [ ! -L "$SYSUPGRADE_LOCK_DIR" ] || \
        die "session-interlock refusal did not release its transaction lock"

    rm -f "$unresolved"
    sync
    echo "OFFLINE_NANDSIM_SESSION_INTERLOCK_PROOF_OK target=$TARGET ubiupdatevol_calls=0 firmware=$SEED_FIRMWARE upgrade_stage=absent first_boot=absent"
}

run_persistence_preflip_failure_probe() {
    local log=$1 concurrent_log=$2 owner_pid owner_status lock_wait

    # The helper requires dashboard credentials to remain owner-only.  Make
    # the active credential unsafe, prove that this exact persistence gate is
    # reached, and prove that neither boot selector has changed.
    chmod 0644 /data/dcent/auth.json
    rm -f "$UBIUPDATEVOL_AUDIT_LOG"
    env "${ENV_ARGS[@]}" "$SYSUPGRADE_SHELL" "$SYSUPGRADE" -f "$PACKAGE" \
        >"$log" 2>&1 &
    owner_pid=$!

    lock_wait=0
    while [ ! -f "$SYSUPGRADE_LOCK_DIR/owner" ] && [ "$lock_wait" -lt 200 ]; do
        kill -0 "$owner_pid" 2>/dev/null || break
        sleep 0.05
        lock_wait=$((lock_wait + 1))
    done
    [ -f "$SYSUPGRADE_LOCK_DIR/owner" ] || {
        set +e
        wait "$owner_pid"
        set -e
        cat "$log" >&2
        die "first sysupgrade did not publish its transaction lock"
    }

    if env "${ENV_ARGS[@]}" "$SYSUPGRADE_SHELL" "$SYSUPGRADE" \
        "$WORKDIR/concurrent-package-must-not-be-parsed.tar" \
        >"$concurrent_log" 2>&1; then
        die "concurrent sysupgrade unexpectedly acquired the live transaction lock"
    fi
    grep -Fq 'another sysupgrade transaction is active' "$concurrent_log" || {
        cat "$concurrent_log" >&2
        die "concurrent sysupgrade did not refuse the live transaction owner"
    }

    set +e
    wait "$owner_pid"
    owner_status=$?
    set -e
    [ "$owner_status" -ne 0 ] || \
        die "sysupgrade unexpectedly succeeded with unsafe active credential mode"
    grep -Fq 'unsafe mode 644 for source dashboard credential' "$log" || {
        cat "$log" >&2
        die "persistence failure probe did not reach the unsafe-credential refusal"
    }
    grep -Fq 'Error: active persistent state failed preflight validation.' "$log" || {
        cat "$log" >&2
        die "sysupgrade did not report the persistent-state pre-flip refusal"
    }
    if [ -s "$UBIUPDATEVOL_AUDIT_LOG" ]; then
        cat "$UBIUPDATEVOL_AUDIT_LOG" >&2
        die "persistent-state preflight refusal invoked ubiupdatevol"
    fi
    assert_boot_environment "$SEED_FIRMWARE" "" "" \
        "persistence failure changed the pre-flip boot environment"
    [ ! -e "$SYSUPGRADE_LOCK_DIR" ] && [ ! -L "$SYSUPGRADE_LOCK_DIR" ] || \
        die "failed sysupgrade did not release its transaction lock"
    chmod 0600 /data/dcent/auth.json
    echo "OFFLINE_NANDSIM_CONCURRENT_WRITER_REFUSAL_OK target=$TARGET"
    echo "OFFLINE_NANDSIM_PERSISTENCE_FAILURE_PROOF_OK target=$TARGET ubiupdatevol_calls=0 firmware=$SEED_FIRMWARE upgrade_stage=absent first_boot=absent"
}

assert_success_lock_preserved() {
    [ -d "$SYSUPGRADE_LOCK_DIR" ] && [ ! -L "$SYSUPGRADE_LOCK_DIR" ] || \
        die "successful sysupgrade did not preserve its transaction lock"
    [ -f "$SYSUPGRADE_LOCK_DIR/owner" ] && [ ! -L "$SYSUPGRADE_LOCK_DIR/owner" ] || \
        die "successful sysupgrade preserved no safe lock receipt"
    grep -Fq 'schema=dcentos-sysupgrade-lock-v2' "$SYSUPGRADE_LOCK_DIR/owner" || \
        die "successful sysupgrade lock receipt has the wrong schema"
    grep -Fq 'owner=zynq-sysupgrade' "$SYSUPGRADE_LOCK_DIR/owner" || \
        die "successful sysupgrade lock receipt has the wrong owner kind"
    [ "$(grep -c '^phase=env-committed$' "$SYSUPGRADE_LOCK_DIR/owner")" = 1 ] || \
        die "successful sysupgrade lock receipt is not exactly phase=env-committed"
    echo "OFFLINE_NANDSIM_SUCCESS_LOCK_PRESERVED_OK target=$TARGET"
}

verify_written_volume() {
    local label=$1 dev=$2 source=$3 work=$4
    local size expected actual tmp blocks
    size=$(wc -c < "$source" | tr -d '[:space:]')
    expected=$(sha256sum "$source" | awk '{print $1}')
    tmp="$work/readback-$label.bin"
    blocks=$(( (size + 1048575) / 1048576 ))
    [ "$blocks" -gt 0 ] || blocks=1
    dd if="$dev" of="$tmp" bs=1048576 count="$blocks" >/dev/null 2>&1
    actual=$(head -c "$size" "$tmp" | sha256sum | awk '{print $1}')
    [ "$actual" = "$expected" ] || die "$label readback hash mismatch from $dev"
}

verify_persistent_state_after_remount() {
    local mountpoint=$1 mode protected derived session_state

    mkdir -p "$mountpoint"
    mount -t ubifs -o ro ubi1:rootfs_data "$mountpoint"
    INACTIVE_VERIFY_MOUNTED=1
    path_is_mounted "$mountpoint" || die "inactive rootfs_data read-only mount is not visible"

    # Source the exact helper supplied to the production callers, then add
    # direct fixture assertions so this harness reports concrete credential,
    # dotfile, stale-state, and mode evidence rather than only API success.
    # shellcheck source=/dev/null
    . "$PERSIST_HELPER"
    dcent_persist_verify /data "$mountpoint" || \
        die "persistent-state helper rejected the harness read-only remount"

    cmp -s /data/dcent/auth.json "$mountpoint/dcent/auth.json" || \
        die "dashboard credential bytes differ after read-only remount"
    cmp -s /data/keys/dropbear/dropbear_ed25519_host_key \
        "$mountpoint/keys/dropbear/dropbear_ed25519_host_key" || \
        die "SSH host-key bytes differ after read-only remount"
    cmp -s /data/keys/.key-policy "$mountpoint/keys/.key-policy" || \
        die "hidden key state differs after read-only remount"
    cmp -s /data/config/.fleet.json "$mountpoint/config/.fleet.json" || \
        die "hidden config state differs after read-only remount"
    cmp -s /data/profiles/.factory-calibration \
        "$mountpoint/profiles/.factory-calibration" || \
        die "hidden profile state differs after read-only remount"
    cmp -s /data/dcent/.identity "$mountpoint/dcent/.identity" || \
        die "hidden dashboard state differs after read-only remount"

    [ ! -e "$mountpoint/dcentos-compat" ] && [ ! -L "$mountpoint/dcentos-compat" ] || \
        die "stale inactive dcentos-compat survived without an active source"
    for derived in dcentrald dcentrald-env dcentrald_standalone_boot.sh \
        dcentrald.toml.mgmt-bak; do
        [ ! -e "$mountpoint/$derived" ] && [ ! -L "$mountpoint/$derived" ] || \
            die "runtime-derived state survived persistence staging: $derived"
    done
    [ ! -e "$mountpoint/overlay/etc/upper/stale.conf" ] || \
        die "stale inactive overlay state survived persistence staging"
    [ ! -e "$mountpoint/overlay/etc/upper/.slot-local" ] || \
        die "active slot-local overlay state was incorrectly migrated"
    # Successful sysupgrade is admitted only from an operator-resolved active
    # state.  All three files below were deliberately stale on the inactive
    # slot and must be removed by exact replacement.  Cross-slot preservation
    # of active unresolved/crash evidence is covered directly by the shared
    # persistent-helper regression, never by this successful caller path.
    for session_state in dcentrald-hardware-session.unresolved \
        dcentrald-hardware-session.crash-latched \
        .dcentrald-session-latch.lock; do
        [ ! -e "$mountpoint/dcent/$session_state" ] && \
            [ ! -L "$mountpoint/dcent/$session_state" ] || \
            die "stale inactive hardware-session state was resurrected: $session_state"
    done
    if grep -Fq 'STALE-INACTIVE' "$mountpoint/dcent/auth.json" \
        "$mountpoint/keys/dropbear/dropbear_ed25519_host_key"; then
        die "stale inactive credentials survived persistence staging"
    fi
    [ "$(stat -c '%s' "$mountpoint/keys/random-seed")" = 512 ] || \
        die "fresh inactive entropy seed is not 512 bytes"
    mode=$(stat -c '%a' "$mountpoint/keys/random-seed")
    [ "$mode" = 600 ] || die "fresh inactive entropy seed mode=$mode, expected 600"
    cmp -s /data/keys/random-seed "$mountpoint/keys/random-seed" && \
        die "inactive slot reused the active entropy seed"

    mode=$(stat -c '%a' "$mountpoint/dcent")
    [ "$mode" = 700 ] || die "dashboard state mode=$mode after remount, expected 700"
    for protected in \
        "$mountpoint/dcent/auth.json" \
        "$mountpoint/dcent/authorized_keys" \
        "$mountpoint/keys/dropbear/authorized_keys" \
        "$mountpoint/keys/dropbear/dropbear_ed25519_host_key"; do
        mode=$(stat -c '%a' "$protected")
        [ "$mode" = 600 ] || die "protected persistent file $protected mode=$mode, expected 600"
    done
    mode=$(stat -c '%a' "$mountpoint/overlay/etc/upper")
    [ "$mode" = 700 ] || die "inactive overlay upper mode=$mode, expected 700"
    mode=$(stat -c '%a' "$mountpoint/overlay/etc/work")
    [ "$mode" = 700 ] || die "inactive overlay work mode=$mode, expected 700"
    if touch "$mountpoint/.read-only-probe" 2>/dev/null; then
        rm -f "$mountpoint/.read-only-probe"
        die "inactive rootfs_data accepted a write after read-only remount"
    fi

    umount "$mountpoint"
    INACTIVE_VERIFY_MOUNTED=0
    rmdir "$mountpoint"
}

probe_capabilities() {
    need_root
    for tool in awk basename cat chmod chown cmp cp dd find grep head id mkenvimage mkdir mkfs.ubifs mktemp mknod modprobe mount openssl python3 \
        kill mv readlink rm rmdir sed sha256sum sleep sort stat sync tar touch tr umount wc \
        flash_erase nandwrite ubidetach ubiformat ubiattach ubimkvol ubiupdatevol fw_printenv fw_setenv; do
        need_tool "$tool"
    done
    load_ubi_module
    load_module ubifs
    load_nandsim
}

probe_geometry_capabilities() {
    need_root
    for tool in awk cat grep id modprobe ubidetach ubiformat ubiattach; do
        need_tool "$tool"
    done
    load_ubi_module
    load_module ubifs
    load_nandsim
}

# --- CE-026: resolve A/B direction (default forward = today's behavior) ---
# Forward (current-fw=2) mounts active mtd8 as ubi0 and targets inactive mtd7.
# Reverse (current-fw=1) mounts active mtd7 as ubi0, targets inactive mtd8, and
# expects a post-flip firmware=2 / upgrade_stage=0.
case "$CURRENT_FW" in
    2)
        DIRECTION=forward
        SEED_FIRMWARE=2
        EXPECTED_POSTFLIP_FIRMWARE=1
        CMDLINE_UBI_MTD=8
        ;;
    1)
        DIRECTION=reverse
        NANDSIM_PARTS=$NANDSIM_PARTS_REVERSE
        NANDSIM_INACTIVE_MTD=8
        SEED_FIRMWARE=1
        EXPECTED_POSTFLIP_FIRMWARE=2
        CMDLINE_UBI_MTD=7
        ;;
    *)
        die "--current-fw must be 1 or 2 (got '$CURRENT_FW')"
        ;;
esac

if [ "$WP19_S99" = 1 ]; then
    [ "$REQUIRE_NANDSIM" = 1 ] && [ "$TARGET" = am1-s9 ] &&
        [ "$PROBE_ONLY" = 0 ] && [ "$GEOMETRY_ONLY" = 0 ] || die "WP-19 requires an am1-s9 write-path run with --require-nandsim"
fi
if [ "$LADDER_ENABLED" = 1 ]; then
    [ "$TARGET" = am1-s9 ] || die "--ladder is scoped to am1-s9"
    case "${LADDER_MODE:-A}" in
        A|B|C) LADDER_MODE=${LADDER_MODE:-A} ;;
        *) die "--mode must be A, B, or C" ;;
    esac
    if [ "$LADDER_MODE" = B ]; then
        [ -z "$RELEASE_KEY" ] || die "Mode B verify-only forbids --release-key override"
        [ -z "${DCENT_SYSUPGRADE_RELEASE_PUBKEY:-}" ] || die "Mode B verify-only forbids DCENT_SYSUPGRADE_RELEASE_PUBKEY"
        [ -n "$EXPECTED_PACKAGE_SHA256" ] || die "Mode B verify-only requires --expected-package-sha256"
    fi
fi
if [ "$PROBE_ONLY" = 1 ] && [ "$GEOMETRY_ONLY" = 1 ]; then
    die "--probe-only and --geometry-only are mutually exclusive"
fi

if [ "$PROBE_ONLY" = 1 ]; then
    dcent_zynq_nandsim_profile_select capability-only || \
        die "cannot select capability-only nandsim profile"
elif [ "$GEOMETRY_ONLY" = 1 ]; then
    case "$TARGET" in
        am2-s17pro|am2-s19jpro|am2-s19pro) ;;
        *) die "--geometry-only requires an AM2 target" ;;
    esac
    dcent_zynq_nandsim_profile_select "$TARGET" || \
        die "unsupported nandsim target '$TARGET'"
    [ "$DCENT_ZYNQ_NANDSIM_PROFILE_PROVENANCE" = am2-live-derived ] || \
        die "--geometry-only did not select the AM2 live-derived geometry profile"
else
    [ -n "$TARGET" ] || die "--target is required"
    [ -n "$PACKAGE" ] || die "--package is required"
    [ -n "$WORKDIR" ] || die "--workdir is required"
    [ -f "$PACKAGE" ] || die "package not found: $PACKAGE"
    dcent_zynq_nandsim_profile_select "$TARGET" || \
        die "unsupported nandsim target '$TARGET'"
fi
NANDSIM_PARTS=$DCENT_ZYNQ_NANDSIM_PARTS
NANDSIM_PARTS_REVERSE=$DCENT_ZYNQ_NANDSIM_PARTS

if [ "$PROBE_ONLY" = 0 ] && [ "$GEOMETRY_ONLY" = 0 ]; then
    validate_requested_workdir
fi
admit_private_guest

if [ "$GEOMETRY_ONLY" = "1" ]; then
    probe_geometry_capabilities
else
    probe_capabilities
fi
if [ "$PROBE_ONLY" = "1" ]; then
    echo "NANDSIM_PROBE_OK: kernel modules and userspace tools are available geometry=functional-only"
    exit 0
fi
if [ "$GEOMETRY_ONLY" = "1" ]; then
    MTD_NUM=$(find_nandsim_mtd)
    [ "$MTD_NUM" = "$NANDSIM_INACTIVE_MTD" ] || \
        die "geometry-only nandsim slot is mtd$MTD_NUM, expected mtd$NANDSIM_INACTIVE_MTD"
    format_nandsim_mtd "$MTD_NUM"
    attach_nandsim_mtd "$MTD_NUM" 1
    ATTACHED_MTD=$(cat /sys/class/ubi/ubi1/mtd_num)
    [ "$ATTACHED_MTD" = "$MTD_NUM" ] || \
        die "geometry-only ubi1 attachment drifted to mtd$ATTACHED_MTD"
    PEB=$(cat "/sys/class/mtd/mtd$MTD_NUM/erasesize")
    LEB=$(cat /sys/class/ubi/ubi1/eraseblock_size)
    TOTAL=$(cat /sys/class/ubi/ubi1/total_eraseblocks)
    RESERVED=$(cat /sys/class/ubi/ubi1/reserved_for_bad)
    BAD=$(cat /sys/class/ubi/ubi1/bad_peb_count)
    AVAILABLE=$(cat /sys/class/ubi/ubi1/avail_eraseblocks)
    detach_owned_ubi 1 >/dev/null
    echo "OFFLINE_NANDSIM_GEOMETRY_PROOF_OK target=$TARGET mtd=$MTD_NUM profile_provenance=$DCENT_ZYNQ_NANDSIM_PROFILE_PROVENANCE peb=$PEB leb=$LEB total=$TOTAL reserved_for_bad=$RESERVED bad=$BAD available=$AVAILABLE"
    exit 0
fi

PACKAGE_SOURCE=$PACKAGE
REQUESTED_WORKDIR=$WORKDIR
mkdir -m 0700 "$REQUESTED_WORKDIR" || die "cannot create harness-owned workdir base"
REQUESTED_WORKDIR_REAL=$(CDPATH='' cd -P "$REQUESTED_WORKDIR" 2>/dev/null && pwd -P) || \
    die "cannot canonicalize harness-owned workdir base"
[ "$REQUESTED_WORKDIR_REAL" = "$REQUESTED_WORKDIR" ] || \
    die "harness-owned workdir base escaped canonical /tmp containment"
WORKDIR=$(mktemp -d "$REQUESTED_WORKDIR/run.XXXXXX") || \
    die "cannot create harness-owned workdir child"
case "$WORKDIR" in
    "$REQUESTED_WORKDIR"/run.*) ;;
    *) die "mktemp workdir escaped its harness-owned base" ;;
esac

# A host/9p bind mount does not model the production intake boundary: its uid,
# gid, mode, and ancestors belong to the VM transport.  Copy the exact bytes
# into a newly-created root-owned, non-writable staging tree so the real
# sysupgrade package-input admission sees the same trust properties as an
# upload created by the root daemon or scp as root.  This normalizes evidence;
# it does not weaken or bypass the deployed helper.
TRUSTED_PACKAGE_DIR="$WORKDIR/sysupgrade-input"
TRUSTED_PACKAGE="$TRUSTED_PACKAGE_DIR/package.tar"
mkdir -m 0700 "$TRUSTED_PACKAGE_DIR" || die "cannot create trusted package staging directory"
cp -- "$PACKAGE_SOURCE" "$TRUSTED_PACKAGE" || die "cannot stage package from host/9p input"
chown 0:0 "$TRUSTED_PACKAGE" || die "cannot bind staged package ownership to root:root"
chmod 0600 "$TRUSTED_PACKAGE" || die "cannot bind staged package mode to 0600"
cmp -s "$PACKAGE_SOURCE" "$TRUSTED_PACKAGE" || die "trusted package staging copy differs from host input"
[ "$(stat -c '%u:%g:%a:%h:%F' "$TRUSTED_PACKAGE")" = '0:0:600:1:regular file' ] || \
    die "trusted staged package metadata is not root:root 0600 one-link regular-file"
PACKAGE=$TRUSTED_PACKAGE

SYSUPGRADE=$(sysupgrade_path_for_target "$TARGET")
[ -f "$SYSUPGRADE" ] || die "sysupgrade script not found: $SYSUPGRADE"
[ -r "$PERSIST_HELPER" ] || die "persistent-state helper not found: $PERSIST_HELPER"
    [ -r "$TRANSACTION_LOCK_HELPER" ] || \
        die "sysupgrade transaction-lock helper not found: $TRANSACTION_LOCK_HELPER"
    [ -r "$TRANSACTION_WORKSPACE_HELPER" ] || \
        die "sysupgrade transaction-workspace helper not found: $TRANSACTION_WORKSPACE_HELPER"
[ -r "$PACKAGE_INPUT_HELPER" ] || \
    die "sysupgrade package-input helper not found: $PACKAGE_INPUT_HELPER"
[ -r "$ARCHIVE_ADMISSION_HELPER" ] || \
    die "sysupgrade archive-admission helper not found: $ARCHIVE_ADMISSION_HELPER"
[ -r "$MANIFEST_JSON_HELPER" ] || \
    die "sysupgrade manifest admission helper not found: $MANIFEST_JSON_HELPER"
[ -r "$SESSION_LATCH_HELPER" ] || \
    die "hardware-session latch helper not found: $SESSION_LATCH_HELPER"
[ -r "$UBI_IDENTITY_HELPER" ] || \
    die "UBI identity helper not found: $UBI_IDENTITY_HELPER"
[ -r "$UBI_NODE_HELPER" ] || \
    die "UBI node helper not found: $UBI_NODE_HELPER"
[ -r "$ZYNQ_GEOMETRY_HELPER" ] || \
    die "canonical Zynq geometry helper not found: $ZYNQ_GEOMETRY_HELPER"
[ -r "$UBOOT_ENV_ADMISSION_HELPER" ] || \
    die "U-Boot environment admission helper not found: $UBOOT_ENV_ADMISSION_HELPER"

BOARD=$(coarse_board_for_target "$TARGET")
read -r KERNEL_LEBS ROOTFS_LEBS DATA_LEBS < <(volume_lebs_for_target "$TARGET")

CMDLINE_FILE="$WORKDIR/proc_cmdline"
BOARD_FILE="$WORKDIR/board_target"
MARKER_FILE="$WORKDIR/offline_harness.marker"
SHIM_DIR="$WORKDIR/shims"
PAYLOAD_DIR="$WORKDIR/pkg"
VERSION_FILE="$WORKDIR/dcentos-version"
INACTIVE_SEED_MOUNT="$WORKDIR/inactive-data-seed"
INACTIVE_VERIFY_MOUNT="$WORKDIR/inactive-data-readonly"
CALLER_PERSIST_MOUNT="$WORKDIR/caller-inactive-data"
PERSIST_FAILURE_LOG="$WORKDIR/persistence-preflip-failure.log"
CONCURRENT_REFUSAL_LOG="$WORKDIR/concurrent-writer-refusal.log"
SESSION_INTERLOCK_LOG="$WORKDIR/session-interlock-refusal.log"
LADDER_REFUSAL_LOG="$WORKDIR/ladder-refusal-run.log"
UBIUPDATEVOL_AUDIT_LOG="$WORKDIR/ubiupdatevol-audit.log"
FAKE_PROC_ROOT="$WORKDIR/proc"
BOOT_ID_FILE="$WORKDIR/boot_id"
OFFLINE_FW_ENV_CONFIG="$WORKDIR/fw_env.config"
OFFLINE_UBOOT_ENV_PROC_MTD="$WORKDIR/proc_mtd"
OFFLINE_UBOOT_ENV_SYSFS_MTD_ROOT="$WORKDIR/sys/class/mtd"
SYSUPGRADE_LOCK_DIR="$WORKDIR/sysupgrade-transaction.lock"
SYSUPGRADE_SHELL="$SHIM_DIR/sysupgrade-shell"

printf 'console=ttyPS0 ubi.mtd=%s root=ubi0:rootfs\n' "$CMDLINE_UBI_MTD" >"$CMDLINE_FILE"
printf '%s\n' "$BOARD" >"$BOARD_FILE"
printf 'dcent-sysupgrade-offline-nandsim-harness-v1\n' >"$MARKER_FILE"
mkdir -p "$SHIM_DIR"
cat >"$SHIM_DIR/reboot" <<'EOF'
#!/bin/sh
echo "OFFLINE_HARNESS_REBOOT_SHADOWED"
exit 0
EOF
chmod 0755 "$SHIM_DIR/reboot"
REAL_UBIUPDATEVOL=$(command -v ubiupdatevol)
[ -n "$REAL_UBIUPDATEVOL" ] || skip_unavailable "cannot resolve the real ubiupdatevol"
cat >"$SHIM_DIR/ubiupdatevol" <<'EOF'
#!/bin/sh
set -eu
: "${DCENT_SYSUPGRADE_REAL_UBIUPDATEVOL:?}"
: "${DCENT_SYSUPGRADE_UBIUPDATEVOL_AUDIT_LOG:?}"
printf '%s\n' "$*" >>"$DCENT_SYSUPGRADE_UBIUPDATEVOL_AUDIT_LOG"
exec "$DCENT_SYSUPGRADE_REAL_UBIUPDATEVOL" "$@"
EOF
chmod 0755 "$SHIM_DIR/ubiupdatevol"
mkdir -p "$FAKE_PROC_ROOT"
printf '%s\n' '01234567-89ab-cdef-0123-456789abcdef' >"$BOOT_ID_FILE"
cat >"$SYSUPGRADE_SHELL" <<'EOF'
#!/bin/sh
set -eu
proc_root=${DCENT_SYSUPGRADE_PROC_ROOT:?}
pid=$$
starttime=$((1000000 + pid))
mkdir -p "$proc_root/$pid"
line="$pid (dcent-sysupgrade) S"
field=1
while [ "$field" -le 18 ]; do
    line="$line 0"
    field=$((field + 1))
done
printf '%s %s 0\n' "$line" "$starttime" >"$proc_root/$pid/stat"
chmod 0444 "$proc_root/$pid/stat"
exec /bin/sh "$@"
EOF
chmod 0755 "$SYSUPGRADE_SHELL"

PREFIX=$BOARD
PAYLOAD_SUBDIR=$(extract_package_payloads "$PACKAGE" "$PAYLOAD_DIR" "$PREFIX")
PACKAGE_VERSION=$(package_manifest_version "$PAYLOAD_SUBDIR/MANIFEST.json")
[ -n "$PACKAGE_VERSION" ] || die "package manifest missing version for offline sysupgrade fixture"
printf '%s\n' "$PACKAGE_VERSION" >"$VERSION_FILE"

MTD_NUM=$(create_nandsim_mtd)
[ "$MTD_NUM" = "$NANDSIM_INACTIVE_MTD" ] || die "nandsim inactive MTD is mtd$MTD_NUM; direction=$DIRECTION expects mtd$NANDSIM_INACTIVE_MTD from ubi.mtd=$CMDLINE_UBI_MTD"
prepare_inactive_ubi "$MTD_NUM" "$TARGET" "$KERNEL_LEBS" "$ROOTFS_LEBS" "$DATA_LEBS" \
    "$PAYLOAD_SUBDIR/kernel" "$PAYLOAD_SUBDIR/root"
prepare_active_data_mount "$CMDLINE_UBI_MTD" "$KERNEL_LEBS" "$ROOTFS_LEBS" "$DATA_LEBS"
seed_stale_inactive_data_fixture "$MTD_NUM" "$INACTIVE_SEED_MOUNT"
seed_fw_env_fixture "$WORKDIR"

ENV_ARGS=(
    "PATH=$SHIM_DIR:$PATH"
    "DCENT_SYSUPGRADE_OFFLINE_HARNESS=1"
    "DCENT_SYSUPGRADE_OFFLINE_MARKER=$MARKER_FILE"
    "DCENT_SYSUPGRADE_PROC_CMDLINE_PATH=$CMDLINE_FILE"
    "DCENT_SYSUPGRADE_BOARD_TARGET_PATH=$BOARD_FILE"
    "DCENT_SYSUPGRADE_VERSION_PATH=$VERSION_FILE"
    "DCENT_SYSUPGRADE_PERSIST_HELPER=$PERSIST_HELPER"
    "DCENT_SYSUPGRADE_PERSIST_SOURCE_ROOT=/data"
    "DCENT_SYSUPGRADE_PERSIST_MOUNT_ROOT=$CALLER_PERSIST_MOUNT"
    "DCENT_SYSUPGRADE_PROC_MOUNTS_PATH=/proc/mounts"
    "DCENT_SYSUPGRADE_TRANSACTION_LOCK_HELPER=$TRANSACTION_LOCK_HELPER"
    "DCENT_SYSUPGRADE_TRANSACTION_WORKSPACE_HELPER=$TRANSACTION_WORKSPACE_HELPER"
    "DCENT_SYSUPGRADE_PACKAGE_INPUT_HELPER=$PACKAGE_INPUT_HELPER"
    "DCENT_SYSUPGRADE_ARCHIVE_ADMISSION_HELPER=$ARCHIVE_ADMISSION_HELPER"
    "DCENT_SYSUPGRADE_MANIFEST_JSON_HELPER=$MANIFEST_JSON_HELPER"
    "DCENT_SYSUPGRADE_SESSION_LATCH_HELPER=$SESSION_LATCH_HELPER"
    "DCENT_SYSUPGRADE_S9_STOCK95_HELPER=$PROJECT_DIR/scripts/lib/sysupgrade_s9_stock95.py"
    "DCENT_SYSUPGRADE_UBI_IDENTITY_HELPER=$UBI_IDENTITY_HELPER"
    "DCENT_SYSUPGRADE_UBI_NODE_HELPER=$UBI_NODE_HELPER"
    "DCENT_SYSUPGRADE_ZYNQ_GEOMETRY_HELPER=$ZYNQ_GEOMETRY_HELPER"
    "DCENT_SYSUPGRADE_UBOOT_ENV_ADMISSION_HELPER=$UBOOT_ENV_ADMISSION_HELPER"
    "DCENT_SYSUPGRADE_AM2_OTA_HELPER=$AM2_OTA_OFFLINE_STUB"
    "DCENT_SYSUPGRADE_AM2_OTA_TOOL=$PROJECT_DIR/scripts/lib/am2_ota_boot.py"
    "DCENT_SYSUPGRADE_FW_ENV_CONFIG=$OFFLINE_FW_ENV_CONFIG"
    "DCENT_SYSUPGRADE_UBOOT_ENV_PROC_MTD=$OFFLINE_UBOOT_ENV_PROC_MTD"
    "DCENT_SYSUPGRADE_UBOOT_ENV_SYSFS_MTD_ROOT=$OFFLINE_UBOOT_ENV_SYSFS_MTD_ROOT"
    "DCENT_SYSUPGRADE_UBOOT_ENV_MTD4_DEVICE=/dev/mtd4"
    "DCENT_SYSUPGRADE_LOCK_DIR=$SYSUPGRADE_LOCK_DIR"
    "DCENT_SYSUPGRADE_PROC_ROOT=$FAKE_PROC_ROOT"
    "DCENT_SYSUPGRADE_BOOT_ID_PATH=$BOOT_ID_FILE"
    "DCENT_SYSUPGRADE_REAL_UBIUPDATEVOL=$REAL_UBIUPDATEVOL"
    "DCENT_SYSUPGRADE_UBIUPDATEVOL_AUDIT_LOG=$UBIUPDATEVOL_AUDIT_LOG"
)
if [ -n "$RELEASE_KEY" ]; then
    ENV_ARGS+=("DCENT_SYSUPGRADE_RELEASE_PUBKEY=$RELEASE_KEY")
fi
if [ "$ALLOW_LAB_PACKAGE" = "1" ]; then
    ENV_ARGS+=("DCENT_ALLOW_UNSIGNED_SYSUPGRADE=1" "DCENT_PACKAGE_STATUS=lab")
fi

run_session_interlock_failure_probe "$SESSION_INTERLOCK_LOG"
run_persistence_preflip_failure_probe "$PERSIST_FAILURE_LOG" "$CONCURRENT_REFUSAL_LOG"
if [ "$TARGET" = am1-s9 ]; then
    run_pending_trial_refusal_probes
fi
# RESCUE-PHASE-1 ladder proofs exercise the BASE zynq writer (am1-s9): the
# am2 variant writers carry their own native-OTA env participant (the
# dcent_nandboot dispatch runs auto_recovery + panic=5, pinned toolbox-side
# by DCENT_OS_Antminer/scripts/test_am2_fabric_boot.py), not the base
# writer's rescue-env migration/gate — that variant-side gate is follow-up
# work (see RESCUE-PHASE1-WAVE23.md); the fleet rail's --ack-no-ladder gate
# already covers am2 targets at scheduling time.
if [ "$TARGET" = am1-s9 ]; then
    run_ladder_refusal_probe "$LADDER_REFUSAL_LOG"
else
    echo "OFFLINE_NANDSIM_LADDER_PROOFS_SKIPPED target=$TARGET reason=base-writer-only"
fi
# RESCUE-PHASE-1: capture the success run so the ladder classification, the
# rescue-env migration commitment and the post-flip verify line
# (ladder=armed) can be asserted (the serial log still flows via tee for
# the virtme evidence stream).
SUCCESS_LOG="$WORKDIR/success-run.log"
if [ -n "$WP41_OBSERVER" ] || [ -n "$WP41_CUT_SPEC" ]; then
    WP41_OUT_DIR="${WP41_EVIDENCE_DIR:-$WORKDIR/wp41-evidence}"
    case "$WP41_OUT_DIR" in
        /tmp/dcent-wp41-*|"$WORKDIR"/wp41-evidence) ;;
        *) die "--wp41-evidence-dir must be a direct /tmp/dcent-wp41-* path" ;;
    esac
    case "$WP41_OUT_DIR" in
        *..*) die "--wp41-evidence-dir must not contain '..'" ;;
    esac
    [ ! -L "$WP41_OUT_DIR" ] || die "--wp41-evidence-dir must not be a symlink"
    mkdir -p -m 0700 "$WP41_OUT_DIR"
    WP41_PKG_SHA=$(sha256sum "$PACKAGE" | awk '{print $1}')
    dd if=/dev/mtd4 of="$WP41_OUT_DIR/mtd4-before-copy0.bin" bs=131072 count=1 skip=0 status=none
    dd if=/dev/mtd4 of="$WP41_OUT_DIR/mtd4-before-copy1.bin" bs=131072 count=1 skip=1 status=none
    python3 -I - "$WP41_OUT_DIR/context.json" "$TARGET" "$DIRECTION" "$CURRENT_FW" "$MTD_NUM" \
        "$WP41_PKG_SHA" "$WP41_CUT_SPEC" "${INSTALLED_BASE_ROOT:-}" <<'PYCTX'
import json, pathlib, sys
out, target, direction, cur_fw, inactive_mtd, pkg_sha, cut_spec, base_root = sys.argv[1:9]
pathlib.Path(out).write_text(
    json.dumps({
        "schema": "dcentos-wp41-ota-context/v1",
        "target": target,
        "direction": direction,
        "current_fw": int(cur_fw),
        "inactive_mtd": int(inactive_mtd),
        "package_sha256": pkg_sha,
        "cut_spec": cut_spec,
        "installed_base_root": base_root,
    }, indent=2, sort_keys=True) + "\n",
    encoding="utf-8",
)
PYCTX
    WP41_OBS_RC=0
    set +e
    if [ -n "$WP41_OBSERVER" ]; then
        case "$WP41_OBSERVER" in
            *.py)
                [ -f "$WP41_OBSERVER" ] || die "WP-41 observer script not found: $WP41_OBSERVER"
                env "${ENV_ARGS[@]}" \
                    "DCENT_WP41_CUT_SPEC=$WP41_CUT_SPEC" \
                    "DCENT_WP41_EVIDENCE_DIR=$WP41_OUT_DIR" \
                    "DCENT_WP41_PACKAGE_SHA256=$WP41_PKG_SHA" \
                    "DCENT_WP41_INSTALLED_BASE_ROOT=${INSTALLED_BASE_ROOT:-}" \
                    python3 -I "$WP41_OBSERVER" -- "$SYSUPGRADE_SHELL" "$SYSUPGRADE" -f "$PACKAGE" \
                    2>&1 | tee "$SUCCESS_LOG"
                WP41_OBS_RC=${PIPESTATUS[0]}
                ;;
            *)
                [ -x "$WP41_OBSERVER" ] || die "WP-41 observer is not executable: $WP41_OBSERVER"
                env "${ENV_ARGS[@]}" \
                    "DCENT_WP41_CUT_SPEC=$WP41_CUT_SPEC" \
                    "DCENT_WP41_EVIDENCE_DIR=$WP41_OUT_DIR" \
                    "DCENT_WP41_PACKAGE_SHA256=$WP41_PKG_SHA" \
                    "DCENT_WP41_INSTALLED_BASE_ROOT=${INSTALLED_BASE_ROOT:-}" \
                    "$WP41_OBSERVER" -- "$SYSUPGRADE_SHELL" "$SYSUPGRADE" -f "$PACKAGE" \
                    2>&1 | tee "$SUCCESS_LOG"
                WP41_OBS_RC=${PIPESTATUS[0]}
                ;;
        esac
    else
        WP41_STOP_AT=""
        case "$WP41_CUT_SPEC" in
            ubi-interior-write|s9-ota-cut)
                WP41_STOP_AT="ubiupdatevol:interior-write"
                ;;
            fw-setenv-between-mutations)
                WP41_STOP_AT="fw_setenv:syscall-16,fw_setenv:syscall-18,fw_setenv:syscall-1"
                ;;
            "")
                WP41_STOP_AT=""
                ;;
            *)
                die "unsupported --wp41-cut-spec '$WP41_CUT_SPEC'"
                ;;
        esac
        WP41_TRACE_ARGS=(--output "$WP41_OUT_DIR/trace-events.json")
        if [ -n "$WP41_STOP_AT" ]; then
            WP41_TRACE_ARGS+=(--stop-at "$WP41_STOP_AT")
        fi
        env "${ENV_ARGS[@]}" \
            "DCENT_WP41_CUT_SPEC=$WP41_CUT_SPEC" \
            "DCENT_WP41_EVIDENCE_DIR=$WP41_OUT_DIR" \
            "DCENT_WP41_PACKAGE_SHA256=$WP41_PKG_SHA" \
            "DCENT_WP41_INSTALLED_BASE_ROOT=${INSTALLED_BASE_ROOT:-}" \
            python3 -I "$SCRIPT_DIR/virtme/am2-ubi/trace_boundaries.py" \
            "${WP41_TRACE_ARGS[@]}" \
            -- "$SYSUPGRADE_SHELL" "$SYSUPGRADE" -f "$PACKAGE" \
            2>&1 | tee "$SUCCESS_LOG"
        WP41_OBS_RC=${PIPESTATUS[0]}
    fi
    set -e
    dd if=/dev/mtd4 of="$WP41_OUT_DIR/mtd4-after-copy0.bin" bs=131072 count=1 skip=0 status=none
    dd if=/dev/mtd4 of="$WP41_OUT_DIR/mtd4-after-copy1.bin" bs=131072 count=1 skip=1 status=none
    if [ "$WP41_OBS_RC" -ne 0 ]; then
        die "WP-41 observer failed (rc=$WP41_OBS_RC) for cut_spec=${WP41_CUT_SPEC:-observe}"
    fi
    if [ -z "$WP41_OBSERVER" ] && [ -n "$WP41_CUT_SPEC" ]; then
        python3 -I - "$WP41_OUT_DIR/trace-events.json" "$WP41_CUT_SPEC" <<'PYCHK' || \
            die "WP-41 cut observer did not trigger target boundary for cut_spec=$WP41_CUT_SPEC"
import json, pathlib, sys
doc = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if doc.get("stopped_on_target") is not True:
    print(f"ERROR: trace-events.json stopped_on_target={doc.get('stopped_on_target')!r} for {sys.argv[2]}", file=sys.stderr)
    raise SystemExit(1)
PYCHK
    fi
    echo "OFFLINE_NANDSIM_WP41_OBSERVER_OK target=$TARGET cut_spec=${WP41_CUT_SPEC:-observe} rc=$WP41_OBS_RC pkg_sha256=$WP41_PKG_SHA evidence_dir=$WP41_OUT_DIR"
    exit 0
fi
env "${ENV_ARGS[@]}" "$SYSUPGRADE_SHELL" "$SYSUPGRADE" -f "$PACKAGE" 2>&1 | tee "$SUCCESS_LOG"
assert_success_lock_preserved
if [ "$TARGET" = am1-s9 ]; then
    grep -Fq "NO auto-revert ladder detected" "$SUCCESS_LOG" || \
        die "success run did not classify the pre-law seed env as ladderless"
    grep -Fq "rescue-env migration COMMITTED" "$SUCCESS_LOG" || \
        die "ladderless-convert OTA did not commit the rescue-env migration"
    grep -Fq "ladder=armed" "$SUCCESS_LOG" || \
        die "migrated flip did not verify ladder=armed"
fi

attach_nandsim_mtd "$MTD_NUM" 1
create_ubi_device_nodes
verify_written_volume kernel /dev/ubi1_0 "$PAYLOAD_SUBDIR/kernel" "$WORKDIR"
verify_written_volume rootfs /dev/ubi1_1 "$PAYLOAD_SUBDIR/root" "$WORKDIR"
verify_persistent_state_after_remount "$INACTIVE_VERIFY_MOUNT"

assert_boot_environment "$EXPECTED_POSTFLIP_FIRMWARE" 0 yes \
    "successful sysupgrade boot-selector verification failed"
[ "$TARGET" = am1-s9 ] && assert_ladder_migrated_env "successful sysupgrade"
run_first_boot_readback_negative_probes

if [ "$LADDER_ENABLED" = 1 ]; then
    python3 -I "$SCRIPT_DIR/sysupgrade_release_ladder.py" emit-guest-controls \
        --mode "$LADDER_MODE" \
        --controls "$LADDER_CONTROLS" \
        --package "$PACKAGE" \
        ${INSTALLED_BASE_ROOT:+--installed-base-root "$INSTALLED_BASE_ROOT"} \
        ${EXPECTED_PACKAGE_SHA256:+--expected-package-sha256 "$EXPECTED_PACKAGE_SHA256"} \
        --workdir "$WORKDIR/ladder-controls" || die "WP-13 ladder mode $LADDER_MODE controls failed"
fi

if [ "$WP19_S99" = 1 ]; then
    . "$SCRIPT_DIR/lib/wp19_s99_nandsim.sh"
    run_wp19_s99_interruptions
fi

detach_owned_ubi 1 >/dev/null || die "cannot release owned inactive UBI"
# Repeat this gated result in the stable final summary.  Early virtme serial
# output can interleave with delayed UBI/kernel messages even though the proof
# function completed successfully.
echo "OFFLINE_NANDSIM_SESSION_INTERLOCK_PROOF_OK target=$TARGET ubiupdatevol_calls=0 firmware=$SEED_FIRMWARE upgrade_stage=absent first_boot=absent final_summary=yes"
if [ "$TARGET" = am1-s9 ]; then
    echo "OFFLINE_NANDSIM_LADDER_MIGRATION_PROOF_OK target=$TARGET firmware=$EXPECTED_POSTFLIP_FIRMWARE ladder=armed final_summary=yes"
    echo "OFFLINE_NANDSIM_LADDER_REFUSAL_PROOF_OK target=$TARGET final_summary=yes"
fi
if [ "$DIRECTION" = "reverse" ]; then
    echo "OFFLINE_NANDSIM_PROOF_OK target=$TARGET direction=reverse current_fw=1 inactive_mtd=8 mtd=$MTD_NUM profile_provenance=$DCENT_ZYNQ_NANDSIM_PROFILE_PROVENANCE scope=write-path-only boot_commit_proof=no package=$PACKAGE"
else
    echo "OFFLINE_NANDSIM_PROOF_OK target=$TARGET mtd=$MTD_NUM profile_provenance=$DCENT_ZYNQ_NANDSIM_PROFILE_PROVENANCE scope=write-path-only boot_commit_proof=no package=$PACKAGE"
fi

#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Post-boot OTA trial health committer for Avalon Nano 3S.
#
# Clears dcent_trial_pending=0 / dcent_trial_attempts=0 ONLY after proving:
#   1. A trial is pending (dcent_trial_pending == 1) and this boot actually
#      loaded the candidate Linux slot (chosen/dcent,loaded-linux-slot == linux_partition).
#   2. Rootfs and app UBI mounts are attached to the active slot's MTD devices.
#   3. The miner supervisor (mm_miner) and core_miner stay healthy across the
#      stability hold window and local read-only status (port 4028) responds.
#
# On any check failure this script exits non-zero WITHOUT clearing the trial
# flag, so U-Boot automatically rolls back to dcent_prev_* on the next reset.

set -eu

CHOSEN_DIR="${DCENT_BOOT_CHOSEN:-/sys/firmware/devicetree/base/chosen}"
MOUNTS_FILE="${DCENT_MOUNTS:-/proc/self/mounts}"
UBI_SYSFS="${DCENT_UBI_SYSFS:-/sys/class/ubi}"
MTD_SYSFS="${DCENT_MTD_SYSFS:-/sys/class/mtd}"
HOLD_SECS="${DCENT_HEALTH_HOLD_SECS:-60}"
POLL_SECS="${DCENT_HEALTH_POLL_SECS:-5}"
FW_PRINTENV="${DCENT_FW_PRINTENV:-fw_printenv}"
FW_SETENV="${DCENT_FW_SETENV:-fw_setenv}"
STATUS_BIN="${DCENT_STATUS_BIN:-dcent-nano3s-status}"
CHECK_PROCS="${DCENT_HEALTH_CHECK_PROCS:-1}"
FW_ENV_CFG="${DCENT_FW_ENV_CONFIG:-}"

log() {
    printf 'dcent-nano3s-health-commit: %s\n' "$*" >&2
}

env_get() {
    if [ -n "$FW_ENV_CFG" ]; then
        "$FW_PRINTENV" -c "$FW_ENV_CFG" -n "$1" 2>/dev/null || true
    else
        "$FW_PRINTENV" -n "$1" 2>/dev/null || true
    fi
}

env_apply_file() {
    if [ -n "$FW_ENV_CFG" ]; then
        "$FW_SETENV" -c "$FW_ENV_CFG" -s "$1"
    else
        "$FW_SETENV" -s "$1"
    fi
}

read_chosen_slot() {
    path="$CHOSEN_DIR/$1"
    [ -r "$path" ] || return 1
    tr -d '\000\r\n' < "$path"
}

mtd_num_for_label() {
    want="$1"
    for name_file in "$MTD_SYSFS"/mtd*/name; do
        [ -r "$name_file" ] || continue
        label=$(tr -d '\r\n' < "$name_file")
        if [ "$label" = "$want" ]; then
            dir=$(dirname "$name_file")
            base=$(basename "$dir")
            printf '%s\n' "${base#mtd}"
            return 0
        fi
    done
    return 1
}

check_ubi_slot() {
    ubi_idx="$1"
    mount_point="$2"
    fs_source="$3"
    part_prefix="$4"
    slot="$5"

    case "$slot" in
        A) suffix="a" ;;
        B) suffix="b" ;;
        *) return 1 ;;
    esac

    grep -Eq "^${fs_source} ${mount_point} ubifs " "$MOUNTS_FILE" || {
        log "missing expected ubifs mount ${fs_source} on ${mount_point}"
        return 1
    }
    want_mtd=$(mtd_num_for_label "${part_prefix}_${suffix}") || {
        log "could not find MTD partition ${part_prefix}_${suffix}"
        return 1
    }
    actual_mtd=$(tr -d '\r\n' < "${UBI_SYSFS}/ubi${ubi_idx}/mtd_num" 2>/dev/null || true)
    if [ "$actual_mtd" != "$want_mtd" ]; then
        log "ubi${ubi_idx} attached to mtd${actual_mtd}, expected mtd${want_mtd} (${part_prefix}_${suffix})"
        return 1
    fi
    return 0
}

check_runtime_health() {
    if [ "$CHECK_PROCS" = "1" ]; then
        for proc in mm_miner core_miner; do
            if ! pidof "$proc" >/dev/null 2>&1; then
                log "required process ${proc} is not running"
                return 1
            fi
        done
    fi
    "$STATUS_BIN" version >/dev/null 2>&1 || {
        log "local status probe (${STATUS_BIN} version) failed"
        return 1
    }
    return 0
}

pending=$(env_get dcent_trial_pending)
if [ "$pending" != "1" ]; then
    exit 0
fi

linux_slot=$(env_get linux_partition)
rootfs_slot=$(env_get rootfs_partition)
app_slot=$(env_get app_partition)

case "$linux_slot" in
    A|B) ;;
    *) log "invalid linux_partition='$linux_slot'; refusing trial commit"; exit 1 ;;
esac

loaded_linux=$(read_chosen_slot "dcent,loaded-linux-slot") || {
    log "missing chosen/dcent,loaded-linux-slot; refusing trial commit"
    exit 1
}
if [ "$loaded_linux" != "$linux_slot" ]; then
    log "loaded linux slot '$loaded_linux' != env linux_partition '$linux_slot'; refusing trial commit"
    exit 1
fi

check_ubi_slot 0 "/" "ubi0:ubi_rootfs_part" "rootfs" "$rootfs_slot" || exit 1
check_ubi_slot 1 "/mntapp/release" "ubi1:ubi_app_part" "app" "$app_slot" || exit 1

elapsed=0
while [ "$elapsed" -lt "$HOLD_SECS" ]; do
    check_runtime_health || exit 1
    step="$POLL_SECS"
    rem=$((HOLD_SECS - elapsed))
    if [ "$step" -gt "$rem" ]; then
        step="$rem"
    fi
    if [ "$step" -gt 0 ]; then
        sleep "$step"
    fi
    elapsed=$((elapsed + step))
done

check_runtime_health || exit 1

tmpfile=$(mktemp /tmp/dcent-trial-commit.XXXXXX)
trap 'rm -f -- "$tmpfile"' EXIT HUP INT TERM
cat > "$tmpfile" <<'EOF'
dcent_trial_pending=0
dcent_trial_attempts=0
EOF

env_apply_file "$tmpfile"

new_pending=$(env_get dcent_trial_pending)
new_attempts=$(env_get dcent_trial_attempts)
if [ "$new_pending" != "0" ] || [ "$new_attempts" != "0" ]; then
    log "trial commit readback failed (pending='$new_pending', attempts='$new_attempts')"
    exit 1
fi

log "committed healthy OTA trial on slot linux=${linux_slot} rootfs=${rootfs_slot} app=${app_slot}"
exit 0

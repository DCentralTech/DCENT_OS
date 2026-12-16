#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Own one rollback attachment under the transaction lock. The caller supplies
# admitted attach/detach operations and a private workspace for the receipt.

RB_UBI_PENDING=0

dcent_rollback_ubi_identity()
{
    _rb_ubi_path=$RB_UBI_SYSFS/ubi$RB_UBI_NUMBER
    [ "$(dcent_ubi_identity_read_attr "$_rb_ubi_path/mtd_num" mtd_num)" = "$RB_UBI_MTD" ] || return 1
    _rb_ubi_node=$(dcent_ubi_identity_read_attr "$_rb_ubi_path/dev" dev) || return 1
    _rb_ubi_inode=$(stat -Lc '%d:%i' "$_rb_ubi_path") || return 1
    printf '%s:%s\n' "$_rb_ubi_node" "$_rb_ubi_inode"
}

dcent_rollback_ubi_attach_owned()
{
    RB_UBI_SYSFS=$1
    RB_UBI_RECEIPTS=$2
    RB_UBI_MTD=$3
    RB_UBI_NUMBER=1
    while [ "$RB_UBI_NUMBER" -lt 32 ]; do
        _rb_ubi_candidate=$RB_UBI_SYSFS/ubi$RB_UBI_NUMBER
        if [ ! -e "$_rb_ubi_candidate" ] && [ ! -L "$_rb_ubi_candidate" ]; then
            break
        fi
        RB_UBI_NUMBER=$((RB_UBI_NUMBER + 1))
    done
    [ "$RB_UBI_NUMBER" -lt 32 ] || return 1
    dcent_ubi_attachment_require_absent "$RB_UBI_SYSFS" "$RB_UBI_NUMBER" "$RB_UBI_MTD" || return 1
    (set -C; umask 077; printf 'ubi=%s\nmtd=%s\n' "$RB_UBI_NUMBER" "$RB_UBI_MTD" > "$RB_UBI_RECEIPTS/intent") || return 1
    dcent_sysupgrade_lock_require_cleanup || return 1
    RB_UBI_PENDING=1

    # Foreground operation and readback complete before the parent's signal
    # handler can take custody. Missing success evidence is left for recovery.
    (
        trap '' HUP INT TERM
        dcent_rollback_ubi_attach_device "$RB_UBI_MTD" "$RB_UBI_NUMBER" || exit 1
        _rb_ubi_owned_identity=$(dcent_rollback_ubi_identity) || exit 1
        set -C
        umask 077
        printf '%s\n' "$_rb_ubi_owned_identity" > "$RB_UBI_RECEIPTS/identity"
    )
}

dcent_rollback_ubi_detach_owned()
{
    [ "$RB_UBI_PENDING" = 1 ] || return 0
    if ! dcent_ubi_attachment_require_absent "$RB_UBI_SYSFS" "$RB_UBI_NUMBER" "$RB_UBI_MTD" 2>/dev/null; then
        [ -f "$RB_UBI_RECEIPTS/identity" ] && [ ! -L "$RB_UBI_RECEIPTS/identity" ] || return 1
        _rb_ubi_recorded=$(cat "$RB_UBI_RECEIPTS/identity") || return 1
        _rb_ubi_current=$(dcent_rollback_ubi_identity) || return 1
        [ "$_rb_ubi_current" = "$_rb_ubi_recorded" ] || return 1
        (trap '' HUP INT TERM; dcent_rollback_ubi_detach_device "$RB_UBI_NUMBER") || :
        # A nonzero exit may still have detached, and a zero exit needs proof.
        dcent_ubi_attachment_require_absent "$RB_UBI_SYSFS" "$RB_UBI_NUMBER" "$RB_UBI_MTD" || return 1
    fi
    dcent_sysupgrade_lock_confirm_cleanup || return 1
    RB_UBI_PENDING=0
}

#!/bin/sh
# Test the production rollback attachment helper with ordinary-file sysfs and
# lock fixtures. This script never invokes UBI utilities or accesses /dev.
set -eu

PROJECT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
HELPERS=$PROJECT/br2_external_dcentos/board/zynq/rootfs-overlay/usr/libexec/dcentos

if [ "${1:-}" = --fixture ]; then
    ROOT=$2
    MODE=$3
    . "$HELPERS/sysupgrade-ubi-identity.sh"
    . "$HELPERS/sysupgrade-rollback-attachment.sh"

    dcent_sysupgrade_lock_require_cleanup() { printf '%s\n' cleanup-required > "$ROOT/lock"; }
    dcent_sysupgrade_lock_confirm_cleanup() { printf '%s\n' active > "$ROOT/lock"; }

    write_attachment() {
        mkdir "$ROOT/sys/ubi$1"
        printf '%s\n' "$2" > "$ROOT/sys/ubi$1/mtd_num"
        printf '250:%s\n' "$1" > "$ROOT/sys/ubi$1/dev"
    }

    dcent_rollback_ubi_attach_device() {
        printf 'attach:%s:%s\n' "$1" "$2" >> "$ROOT/operations"
        write_attachment "$2" "$1"
        case "$MODE" in
            term) kill -TERM "$$" ;;
            hup) kill -HUP "$$" ;;
            late-attach-error) return 1 ;;
        esac
    }

    dcent_rollback_ubi_detach_device() {
        printf 'detach:%s\n' "$1" >> "$ROOT/operations"
        case "$MODE" in
            detach-error) return 1 ;;
            retry)
                if [ "$(wc -l < "$ROOT/operations")" -eq 2 ]; then
                    return 1
                fi
                ;;
        esac
        rm -r -- "$ROOT/sys/ubi$1"
    }

    cleanup() {
        status=$?
        trap - EXIT HUP INT TERM
        if dcent_rollback_ubi_detach_owned; then
            printf '%s\n' released > "$ROOT/lock"
        else
            status=1
        fi
        exit "$status"
    }
    mkdir "$ROOT/sys" "$ROOT/receipts"
    write_attachment 0 7
    write_attachment 2 9
    mkdir "$ROOT/sys/ubi0_0" "$ROOT/sys/ubi0_1"
    if [ "$MODE" = borrowed ]; then
        write_attachment 8 8
    fi
    : > "$ROOT/operations"
    printf '%s\n' active > "$ROOT/lock"
    trap cleanup EXIT
    trap 'exit 129' HUP
    trap 'exit 143' TERM
    dcent_rollback_ubi_attach_owned "$ROOT/sys" "$ROOT/receipts" 8 || exit 21
    if [ "$MODE" = replaced ]; then
        mv "$ROOT/sys/ubi1" "$ROOT/original"
        write_attachment 1 8
    fi
    dcent_rollback_ubi_detach_owned || exit 1
    printf '%s\n' commit > "$ROOT/env-store"
    exit 0
fi

ROOT=$(mktemp -d "${TMPDIR:-/tmp}/dcent-rollback-ubi.XXXXXX")
trap 'rm -rf -- "$ROOT"' EXIT HUP INT TERM

check_case() {
    mode=$1
    expected_status=$2
    expected_phase=$3
    expected_detaches=$4
    case_dir=$ROOT/$mode
    mkdir "$case_dir"
    status=0
    if [ "${ROLLBACK_TEST_BUSYBOX:-0}" = 1 ]; then
        busybox ash "$0" --fixture "$case_dir" "$mode" >"$case_dir/output" 2>&1 || status=$?
    else
        sh "$0" --fixture "$case_dir" "$mode" >"$case_dir/output" 2>&1 || status=$?
    fi
    if [ "$status" -ne "$expected_status" ]; then
        cat "$case_dir/output" >&2
        echo "$mode: expected status $expected_status, got $status" >&2
        exit 1
    fi
    [ "$(cat "$case_dir/sys/ubi0/mtd_num")" = 7 ]
    [ "$(cat "$case_dir/sys/ubi2/mtd_num")" = 9 ]
    [ "$(cat "$case_dir/lock")" = "$expected_phase" ]
    [ "$(grep -c '^detach:1$' "$case_dir/operations" || :)" -eq "$expected_detaches" ]
    if [ "$expected_phase" = cleanup-required ]; then
        [ "$(cat "$case_dir/sys/ubi1/mtd_num")" = 8 ]
        [ -f "$case_dir/receipts/intent" ]
    else
        [ ! -e "$case_dir/sys/ubi1" ]
    fi
    if [ "$mode" = normal ]; then
        [ "$(cat "$case_dir/env-store")" = commit ]
    else
        [ ! -e "$case_dir/env-store" ]
    fi
    if [ "$mode" = borrowed ]; then
        [ "$(cat "$case_dir/sys/ubi8/mtd_num")" = 8 ]
        [ ! -s "$case_dir/operations" ]
    fi
    printf 'ok - rollback UBI %s\n' "$mode"
}

check_case normal 0 released 1
check_case term 143 released 1
check_case hup 129 released 1
check_case retry 1 released 2
check_case detach-error 1 cleanup-required 2
check_case replaced 1 cleanup-required 0
check_case late-attach-error 1 cleanup-required 0
check_case borrowed 21 released 0
printf 'PASS\n'

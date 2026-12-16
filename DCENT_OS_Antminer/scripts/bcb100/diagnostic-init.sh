#!/bin/busybox sh
# SPDX-License-Identifier: GPL-3.0-only

set -u
bb=/bin/busybox

fail() {
    printf 'DCENT_BCB100_STARTUP_ERROR %s\n' "$1"
    # A pending physical diagnostic can be stopped at the UART by powering off.
    # Keep PID 1 alive if the platform cannot power off.
    "$bb" poweroff -f
    while :; do "$bb" sleep 60; done
}

"$bb" mount -t proc -o ro,nosuid,nodev,noexec proc /proc || fail proc
"$bb" mount -t sysfs -o ro,nosuid,nodev,noexec sysfs /sys || fail sysfs
"$bb" grep -q ' / squashfs ro,' /proc/mounts || fail root-must-be-read-only
"$bb" mount -t tmpfs -o nosuid,nodev,noexec,mode=0755,size=8m tmpfs /run || fail run
"$bb" mount -t tmpfs -o nosuid,nodev,noexec,mode=1777,size=8m tmpfs /tmp || fail tmp
"$bb" mount -t tmpfs -o nosuid,nodev,noexec,mode=0700,size=16m tmpfs /data || fail data
"$bb" chown 65534:65534 /data || fail data-owner
"$bb" ip link set dev lo up || fail loopback

printf 'DCENT_BCB100_START pid=%s revision=%s\n' "$$" "$("$bb" cat /etc/dcentos/board_revision)"
"$bb" grep ' / squashfs ro,' /proc/mounts
"$bb" chpst -u 65534:65534 /usr/bin/dcentrald --config /etc/dcentrald.toml &
daemon=$!

stop() {
    trap '' INT TERM
    printf 'DCENT_BCB100_STOP request\n'
    "$bb" kill -TERM "$daemon" 2>/dev/null || true
    remaining=10
    while [ "$remaining" -gt 0 ] && "$bb" kill -0 "$daemon" 2>/dev/null; do
        "$bb" sleep 1
        remaining=$((remaining - 1))
    done
    if "$bb" kill -0 "$daemon" 2>/dev/null; then
        printf 'DCENT_BCB100_STOP timeout=10\n'
        "$bb" kill -KILL "$daemon" 2>/dev/null || true
    else
        wait "$daemon"
        result=$?
        printf 'DCENT_BCB100_STOP exit=%s\n' "$result"
    fi
    "$bb" poweroff -f
    while :; do "$bb" sleep 60; done
}
trap stop INT TERM

attempt=0
until "$bb" wget -q -T 1 -O /run/management.json http://127.0.0.1:8080/api/auth/status \
    2>/run/management.err; do
    "$bb" kill -0 "$daemon" 2>/dev/null || fail management-exited
    attempt=$((attempt + 1))
    if [ "$attempt" -ge 30 ]; then
        "$bb" cat /run/management.err
        "$bb" grep -e '^Name:' -e '^State:' -e '^Threads:' "/proc/$daemon/status"
        "$bb" cat "/proc/$daemon/syscall" 2>/dev/null || true
        fail management-timeout
    fi
    "$bb" sleep 1
done
printf 'DCENT_BCB100_MANAGEMENT '
"$bb" cat /run/management.json
printf '\n'
"$bb" grep -e '^Uid:' -e '^CapEff:' "/proc/$daemon/status" || fail management-credentials

if "$bb" grep -q 'dcent.selftest=1' /proc/cmdline &&
    "$bb" tr '\000' '\n' < /sys/firmware/devicetree/base/compatible |
        "$bb" grep -qx 'linux,dummy-virt'; then
    if "$bb" wget -q -T 1 -O /run/protected-health.json http://127.0.0.1:8080/api/health \
        2>/run/protected-health.err; then
        fail health-authentication
    fi
    "$bb" grep -q 'HTTP/1.1 403 Forbidden' /run/protected-health.err || fail health-authentication
    printf 'DCENT_BCB100_AUTH_GATE status=403\n'
    stop
fi

wait "$daemon"
fail management-exited

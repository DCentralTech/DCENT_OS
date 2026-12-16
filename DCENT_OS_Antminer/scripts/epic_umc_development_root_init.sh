#!/bin/busybox sh
# SPDX-License-Identifier: GPL-3.0-only
# Management starts without hardware ownership. State lives in tmpfs.
set -u
bb=/bin/busybox
log=/bin/epic-root-log
worker=0

fail() {
    "$log" "DCENT_EPIC_ROOT_ERROR $1"
    if [ "$worker" -gt 1 ]; then
        "$bb" kill -TERM "$worker" 2>/dev/null || true
    fi
    if [ -n "${DCENT_EPIC_MODEL:-}" ]; then
        "$bb" reboot -f
    fi
    while :; do "$bb" sleep 60; done
}

"$bb" mount -t sysfs -o ro,nosuid,nodev,noexec sysfs /sys || fail sysfs
if ! "$bb" grep -q '^[^ ]* /dev devtmpfs ' /proc/mounts; then
    "$bb" mount -t devtmpfs -o nosuid devtmpfs /dev || fail devtmpfs
fi
"$bb" mount -t tmpfs -o nosuid,nodev,noexec,mode=0755,size=8m tmpfs /run || fail run
"$bb" mount -t tmpfs -o nosuid,nodev,noexec,mode=1777,size=8m tmpfs /tmp || fail tmp
"$bb" mount -t tmpfs -o nosuid,nodev,noexec,mode=0700,size=16m tmpfs /data || fail data
"$bb" chown 65534:65534 /data || fail ownership
"$bb" ip link set dev lo up || fail loopback
"$bb" chpst -u 65534:65534 /usr/bin/dcentrald --config /etc/dcentrald.toml >/run/daemon.log 2>&1 &
worker=$!

attempt=0
until "$bb" wget -q -T 1 -O /run/status.json http://127.0.0.1:8080/api/auth/status; do
    "$bb" kill -0 "$worker" 2>/dev/null || fail daemon-exited
    attempt=$((attempt + 1))
    [ "$attempt" -lt 25 ] || fail management-timeout
    "$bb" sleep 1
done
status=$("$bb" cat /run/status.json)
[ "$status" = '{"active_sessions":0,"auth_required":true,"password_set":false}' ] || fail unexpected-auth-state
"$bb" grep -Eq '^Uid:[[:space:]]+65534[[:space:]]+65534[[:space:]]+65534[[:space:]]+65534$' "/proc/$worker/status" || fail user-id
"$bb" grep -Eq '^CapEff:[[:space:]]+0{16}$' "/proc/$worker/status" || fail capability
if "$bb" wget -S -T 1 -O /run/protected.json http://127.0.0.1:8080/api/health 2>/run/protected.log; then
    fail protected-endpoint
fi
"$bb" grep -q '403 Forbidden' /run/protected.log || fail authorization-control
"$log" "DCENT_EPIC_ROOT_MANAGEMENT uid=65534 cap_effective=0 protected=403 $status"

if [ -n "${DCENT_EPIC_MODEL:-}" ]; then
    "$bb" kill -TERM "$worker" || fail signal
    wait "$worker" || fail daemon-stop
    worker=0
    "$log" 'DCENT_EPIC_ROOT_STOP exit=0'
    "$bb" poweroff -f
else
    wait "$worker"
    worker=0
    fail daemon-stopped
fi
while :; do "$bb" sleep 60; done

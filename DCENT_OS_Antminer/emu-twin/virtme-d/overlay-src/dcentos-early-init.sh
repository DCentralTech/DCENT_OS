#!/bin/sh
# /etc/dcentos-early-init.sh — K1R TWIN OVERLAY (class-D admission march).
#
# This file uses the REAL init's OWN documented extension point (the Rust
# dcentos-init runs /etc/dcentos-early-init.sh in Phase 2 when present as an
# executable regular file). The capsule PID1 binary is untouched; this hook
# applies the twin-local equivalents of the two drop-1 capsule defects K1
# found (wave8/k1-classd.md §6.3) plus the twin platform shaping the
# admission gates need. Every action below is a disclosed twin-scope seam:
#
#   1. /dev: the capsule init mounts a 512k tmpfs OVER the devtmpfs /init
#      already mounted, hiding every kernel device node (defect 2). Remount
#      devtmpfs on /dev — devtmpfs is a singleton instance, so this
#      re-exposes all kernel nodes (ttyS*, i2c-*, gpiochip*, vda) without
#      dropping anything the init did on top.
#   2. /data: mount the twin ext4 image (virtio-blk /dev/vda) so the
#      dcentrald session latch's persistent-fs allowlist (ext4) passes.
#      Real hardware uses mtd4/UBI; the twin uses ext4-on-virtio-blk
#      (disclosed). No vda → tmpfs fallback (latch will fail closed, honest).
#   3. Plug population: chains 1+2 populated (plugs 440/441=1, plug 439=0)
#      on the gpio-mockup chip — value 1 latched by direction high→in
#      (mockup keeps the last driven value on direction_input). Matches the
#      held .88 two-chain S19k population the native admission expects
#      (four thermal channels, physical addresses 2 and 3).
#   4. Fan tach pulsar: the twin has no physical fans; a background loop
#      toggles gpio-mockup debugfs lines 447-450 (falling edges) so the
#      daemon's sysfs edge counters see real kernel edges at a plausible
#      ~3540 RPM. Disclosed twin seam (no airflow exists).
#
# GPIO numbering: gpio-mockup chip at base 437 (41 lines, 437..477).

TWIN_LOG=/run/dcentos/k1r-early-init.log
mkdir -p /run/dcentos 2>/dev/null
log() { echo "[k1r-early] $*" >> "$TWIN_LOG" 2>/dev/null; }

# --- 1. /dev: re-expose devtmpfs (capsule defect 2, twin-local fix) ---
if grep -q ' /dev tmpfs ' /proc/mounts 2>/dev/null; then
    if mount -t devtmpfs devtmpfs /dev 2>/dev/null; then
        log "devtmpfs remounted over the init tmpfs (defect 2 fix)"
    else
        log "WARN: devtmpfs remount failed"
    fi
fi

# --- 2. /data: twin ext4 (persistent-fs allowlist) ---
mkdir -p /data
if [ -b /dev/vda ] && ! grep -q ' /data ' /proc/mounts 2>/dev/null; then
    if mount -t ext4 -o rw /dev/vda /data 2>/dev/null; then
        log "/data mounted ext4 on /dev/vda (twin persistent seam)"
    else
        log "WARN: ext4 /data mount failed; falling back to tmpfs"
        mount -t tmpfs tmpfs /data 2>/dev/null || true
    fi
elif ! grep -q ' /data ' /proc/mounts 2>/dev/null; then
    mount -t tmpfs tmpfs /data 2>/dev/null || true
    log "/data tmpfs fallback (latch persistence will fail closed)"
fi

# --- 2b. PWM pre-conditioning: sysfs rejects duty writes while period==0
# (pwm_apply_state EINVAL), and S37 writes duty FIRST. Pre-setting the
# boot-safe period/duty/enable for both channels lets S37's readbacks pass
# without touching its write order (march1: "zero-duty transition failed").
PWM_ROOT=/sys/class/pwm/pwmchip0
pwm_precond() {
    c=$1
    [ -d "$PWM_ROOT/pwm$c" ] || echo "$c" > "$PWM_ROOT/export" 2>/dev/null
    [ -d "$PWM_ROOT/pwm$c" ] || { log "WARN: pwm$c export failed"; return 1; }
    echo 100000 > "$PWM_ROOT/pwm$c/period" 2>/dev/null
    echo 30000 > "$PWM_ROOT/pwm$c/duty_cycle" 2>/dev/null
    echo 1 > "$PWM_ROOT/pwm$c/enable" 2>/dev/null
    log "pwm$c pre-set: period=$(cat $PWM_ROOT/pwm$c/period 2>/dev/null) duty=$(cat $PWM_ROOT/pwm$c/duty_cycle 2>/dev/null)"
}
[ -d "$PWM_ROOT" ] && { pwm_precond 0; pwm_precond 1; }

# --- 3. Plug population (chains 1+2 present, chain 0 absent) ---
GPIO_ROOT=/sys/class/gpio
export_line() { # n value: latch a mockup input at value via high->in
    n=$1
    [ -d "$GPIO_ROOT/gpio$n" ] || echo "$n" > "$GPIO_ROOT/export" 2>/dev/null
    [ -d "$GPIO_ROOT/gpio$n" ] || { log "WARN: gpio$n export failed"; return 1; }
    echo high > "$GPIO_ROOT/gpio$n/direction" 2>/dev/null
    echo in   > "$GPIO_ROOT/gpio$n/direction" 2>/dev/null
}
for n in 440 441; do export_line "$n"; done
# chain 0 slot deliberately absent (value 0): export as plain input
for n in 439; do
    [ -d "$GPIO_ROOT/gpio$n" ] || echo "$n" > "$GPIO_ROOT/export" 2>/dev/null
    echo in > "$GPIO_ROOT/gpio$n/direction" 2>/dev/null
done
log "plug topology set: 439=0 440=1 441=1 (two-chain .88 population)"

# --- 4. Fan tach pulsar (~59 falling edges/s per fan = ~1770 RPM... the
# daemon computes RPM = edges*30 per 1 s window; 59 edges/s -> 1770 RPM) ---
mount -t debugfs none /sys/kernel/debug 2>/dev/null || true
PULSAR=/usr/local/bin/k1r-tach-pulsar.sh
if [ -d /sys/kernel/debug/gpio-mockup ] && [ -x "$PULSAR" ]; then
    if ! pidof -x k1r-tach-pulsar.sh >/dev/null 2>&1; then
        setsid "$PULSAR" >/dev/null 2>&1 < /dev/null &
        log "tach pulsar started (debugfs edge source, disclosed seam)"
    fi
fi

# --- 4b. K1R3: AM3 GPIO PSU SLAVE (GPIO476 SCL / GPIO477 SDA) — replaces
# K1R2's pull-up-only daemon. One python process owns BOTH the pull-up law
# (SCL/SDA debugfs 1-writes, applied only when the master releases = exact
# open-drain emulation) AND the framed PSU protocol slave at address 0x10:
# 55 AA len cmd payload u16le-byte-sum frames, version 0x76 (0x75..=0x77
# admitted), 0x83/0x81 echo readbacks, 0x0a heartbeats; unqueued reads are
# NACKed (honest drain). Full-wire model disclosed seam; the "rails" are
# the echo of the daemon's own request. See overlay-src/k1r3-psu-slave.py.
# (k1r2-psu-pullups.py stays staged for rollback but is NOT launched.)
# W9-B3: engine selection via /etc/dcentos/psu-slave-select — "c" launches
# the C port (overlay-src/k1r3-psu-slave-c.c: same law, native syscall
# rate — the F-5 vCPU-skew escalation); anything else (default/absent)
# launches the python slave. The python binary stays staged for rollback.
PSUSLAVE=/usr/local/bin/k1r3-psu-slave.py
ENGINE=py
if [ -r /etc/dcentos/psu-slave-select ]; then
    ENGINE=$(cat /etc/dcentos/psu-slave-select 2>/dev/null)
fi
if [ "$ENGINE" = "c" ] && [ -x /usr/local/bin/k1r3-psu-slave-c ]; then
    PSUSLAVE=/usr/local/bin/k1r3-psu-slave-c
    # W9-B3 (march53/54): dedicated SCL pull-up refresher on cpu2 — the
    # mockup has no passive pull-up, and a single-vCPU stall inside the
    # daemon's 20 ms clock_high poll reads "SCL stuck low". SCL-only
    # (SDA stays state-machine-owned by the slave); CFS, ~200us cadence.
    if [ -x /usr/local/bin/k1r3-scl-helper ]; then
        setsid /usr/local/bin/k1r3-scl-helper >/dev/null 2>&1 < /dev/null &
        log "scl helper started (cpu2 pull-up refresher, disclosed seam)"
    fi
fi
if [ -d /sys/kernel/debug/gpio-mockup ] && [ -x "$PSUSLAVE" ]; then
    # W9-B2 (march28-33 root cause): the slave is a soft-realtime wire
    # model — under host/vCPU load the guest CFS can deschedule it across
    # whole transactions, losing the register-prefix byte and corrupting
    # frames (march33: reg=0x55/0xaa/0x04 WARNs). SCHED_FIFO (chrt -f 80)
    # pins it ahead of CFS on one vCPU; the daemon is multi-threaded on
    # the other 3. Falls back to nice -20 then plain launch. Disclosed
    # twin-harness seam.
    if chrt -f 80 true 2>/dev/null; then
        # march37: CPU pinning moved INTO the slave (python
        # os.sched_setaffinity — busybox has no taskset; march36's
        # taskset launch killed the slave). SCHED_FIFO + cpu3: the wire
        # model owns one vCPU; the daemon keeps 0-2.
        setsid chrt -f 80 "$PSUSLAVE" >/dev/null 2>&1 < /dev/null &
        log "psu slave started (engine=$ENGINE, full wire model, disclosed seam, SCHED_FIFO 80 + self-pin cpu3)"
    else
        setsid nice -n -20 "$PSUSLAVE" >/dev/null 2>&1 < /dev/null &
        log "psu slave started (engine=$ENGINE, full wire model, disclosed seam, nice -20)"
    fi
fi

log "early-init hook complete"
exit 0

#!/usr/bin/env python3
# k1r-tach-pulsar.sh (python3) — TWIN SEAM (class-D march): drive
# gpio-mockup debugfs lines 447-450 so the daemon's sysfs falling-edge tach
# counters observe real kernel edges. No physical fan exists; each 1->0
# transition on a REQUESTED INPUT line with edge=falling fires the mockup
# irq_sim (drivers/gpio/gpio-mockup.c law).
#
# K1R2 pacing history (wave8/k1r2-classd-irq.md §7-§9):
#   - march13: the original shell pulsar was DEAD AT BIRTH in every march —
#     5.4 gpio-mockup names debugfs dirs gpiochip<INDEX> (ranges order),
#     not gpiochip<BASE>; the name-based lookup found nothing.
#   - march14 (mapping fixed, one shell loop): 40 edges/s/fan = 1110 RPM,
#     decayed to 690 — under the 2000 RPM admission floor.
#   - march15 (four per-line shell loops): WORSE (510-660 RPM) — 4 tight
#     shells contend on the single chip mutex + per-edge IRQ cost saturate
#     TCG; open+write+close per echo (3 syscalls/transition) is the waste.
#   - this version: ONE python3 process, fds opened ONCE, one os.write per
#     transition, brief sleep every other pass. Target ~100-200 edges/s
#     per line (3000-6000 RPM) with decay margin over the 2000 RPM floor
#     (FanTachSafety floor = 2 pulses/rev x 60 s/min -> 67 edges/s/fan;
#     edge ceiling 100k/window — no RPM ceiling).
# Line mapping: sysfs gpiochip*/base+ngpio locate the chip; the fixed
# cmdline (march_aml2.py gpio_mockup_ranges=437,442 445,447 447,451
# 453,457 476,478) gives the debugfs chip INDEX order (437->0 .. 476->4).
# License: GPL-3.0 (DCENT_OS emu-twin).
import os
import time

DBG = "/sys/kernel/debug/gpio-mockup"
LOGF = "/run/dcentos/k1r-tach-pulsar.log"
BASE_IDX = {437: 0, 445: 1, 447: 2, 453: 3, 476: 4}
TACH_GLOBALS = (447, 448, 449, 450)


def log(msg):
    try:
        with open(LOGF, "a") as fh:
            fh.write(msg + "\n")
    except OSError:
        pass


def find_files():
    files = []
    try:
        chips = sorted(os.listdir("/sys/class/gpio"))
    except OSError:
        return files
    for name in chips:
        if not name.startswith("gpiochip"):
            continue
        try:
            base = int(open("/sys/class/gpio/%s/base" % name).read())
            ng = int(open("/sys/class/gpio/%s/ngpio" % name).read())
        except (OSError, ValueError):
            continue
        if base not in BASE_IDX:
            continue  # the virt board PL061 (base 504) is not a mockup chip
        for g in TACH_GLOBALS:
            if base <= g < base + ng:
                path = "%s/gpiochip%d/%d" % (DBG, BASE_IDX[base], g - base)
                if os.path.exists(path):
                    files.append((g, path))
    return files


files = find_files()
if not files:
    log("no gpio-mockup debugfs lines found")
    raise SystemExit(1)

fds = []
for g, path in files:
    try:
        fds.append((g, os.open(path, os.O_WRONLY)))
    except OSError as exc:
        log("open %s failed: %s" % (path, exc))
if not fds:
    log("no tach debugfs files could be opened")
    raise SystemExit(1)
log("pulsar start (python, persistent fds): %s" % [p for _, p in fds])

passes = 0
try:
    while True:
        for _, fd in fds:
            os.write(fd, b"1")
            os.write(fd, b"0")
        passes += 1
        if passes % 500 == 0:
            log("pass %d at %d" % (passes, int(time.time())))
        if passes % 2 == 0:
            time.sleep(0.001)
except KeyboardInterrupt:
    pass

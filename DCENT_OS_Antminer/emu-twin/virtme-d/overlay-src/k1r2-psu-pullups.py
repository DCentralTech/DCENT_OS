#!/usr/bin/env python3
# k1r2-psu-pullups.py — TWIN SEAM (class-D march, K1R2): emulate I2C bus
# pull-ups on the AM3 PSU bit-bang pair GPIO476 (SCL) / GPIO477 (SDA).
#
# The daemon's AM3 GPIO PSU provider (dcentrald-hal s21_psu.rs GpioWire) is
# an open-drain sysfs bit-bang master: release = direction "in", drive low =
# direction "low". gpio-mockup retains the LAST DRIVEN VALUE on direction
# changes, so a released line reads 0 forever and the master's
# clock_high() 20 ms stuck-low check fires ("SCL stuck low" — march17).
#
# Emulation law (drivers/gpio/gpio-mockup.c gpio_mockup_debugfs_write): a
# debugfs value write changes the stored line value UNLESS the line is
# REQUESTED AND IS_OUT — i.e. while the daemon actively drives a line low,
# our 1-writes are ignored (pull updated only); when the daemon releases
# the line (input), the next 1-write sets the value — exactly pull-up
# semantics. This loop does NOT answer the PSU frame protocol: every SDA
# bit the master reads will sample 1 (NACK) — this deliberately advances
# the gate from "SCL stuck low" to the address-NACK rung and proves the
# wire mechanics; a software I2C slave answering the 55 AA framed protocol
# (version 0x75..=0x77) is follow-on model work.
#
# Line mapping: gpiochip4 = mockup base 476 (fixed cmdline ranges order).
# License: GPL-3.0 (DCENT_OS emu-twin).
import os
import time

DBG = "/sys/kernel/debug/gpio-mockup"
LOGF = "/run/dcentos/k1r2-psu-pullups.log"
PINS = (476, 477)


def log(msg):
    try:
        with open(LOGF, "a") as fh:
            fh.write(msg + "\n")
    except OSError:
        pass


def find_file(gpio):
    try:
        base = int(open("/sys/class/gpio/gpiochip476/base").read())
        path = "%s/gpiochip4/%d" % (DBG, gpio - base)
        return path if os.path.exists(path) else None
    except (OSError, ValueError):
        return None


files = [f for f in (find_file(p) for p in PINS) if f]
if not files:
    log("no debugfs files for %s" % (PINS,))
    raise SystemExit(1)
fds = [os.open(f, os.O_WRONLY) for f in files]
log("psu pull-up daemon start: %s" % files)

try:
    while True:
        for fd in fds:
            os.write(fd, b"1")
        time.sleep(0.001)
except KeyboardInterrupt:
    pass

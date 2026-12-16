#!/usr/bin/env python3
# k1r3-psu-slave.py — TWIN SEAM (class-D march, K1R3): the AM3 GPIO PSU
# slave model. ONE process owns BOTH the bus pull-up law AND the framed
# PSU protocol on the bit-banged wire GPIO476 (SCL) / GPIO477 (SDA).
#
# Law (RE'd from dcentrald-hal s21_psu.rs + drivers/gpio/gpio-mockup.c):
#  - Master = the daemon's open-drain sysfs bit-bang I2C master at slave
#    address 0x10 (write 0x20 / read 0x21), half-bit 1001 us, ACK checked
#    per byte, one frame byte per write transaction (register 0x11
#    prefixed) and one data byte per read transaction (master NACKs).
#  - gpio-mockup debugfs write changes the stored line value unless the
#    line is requested AND driven out by the master (exact open-drain +
#    pull-up law; f_pos never advances on write, persistent fds are fine;
#    READS must use pread — the seq read advances the offset).
#  - Frame = 55 AA <len=payload+4> <cmd> <payload> <u16 LE byte-sum of
#    len+cmd+payload>. S19kApw121215 dialect (RegisterByteSum).
#  - Replies: 0x02 version -> [0x76, 0x00] (0x75..=0x77 admitted);
#    0x83 set-voltage -> ECHO payload (readback-equality policy);
#    0x81 watchdog-enable -> echo [1,0]; 0x0a heartbeat -> [0,0];
#    0x01 firmware -> [4,0]; default echo. A read with an empty queue is
#    NACKed (the honest drain answer — nothing answers before a query).
#
# Bit-law notes (I2C correctness under TCG polling):
#  - Slave samples master data bits on SCL RISING edges (master changes
#    SDA only while SCL is low; each phase is >=1 ms wall).
#  - Slave ACK / TX-0 assertion begins on the byte's 8th FALLING edge
#    (asserting while SCL is high would falsify a START) and ends on the
#    next falling edge (after the master's sample point).
#  - Full-speed polling only while the master owns the wire (detected by
#    the daemon's /sys/class/gpio/gpio476 export); deep-idle otherwise —
#    a throttled loop could sleep through the ~1 ms START window.
#
# Disclosed twin seam: there is no physical PSU; this model answers the
# daemon's production admission wire from the guest. Disclosed absurdity:
# the "rails" are the echo of the daemon's own request.
# License: GPL-3.0 (DCENT_OS emu-twin).
import os
import time

DBG = "/sys/kernel/debug/gpio-mockup"
LOGF = "/run/dcentos/k1r3-psu-slave.log"
SCL_GPIO, SDA_GPIO = 476, 477
EXPORT_MARKER = "/sys/class/gpio/gpio%d" % SCL_GPIO
ADDR_W, ADDR_R = 0x20, 0x21  # 0x10 << 1 | rw
VERSION = 0x76

_start = time.monotonic()


def log(msg):
    try:
        with open(LOGF, "a") as fh:
            fh.write("%8.3f %s\n" % (time.monotonic() - _start, msg))
    except OSError:
        pass


def find_dbg_file(gpio):
    """gpio-mockup debugfs dirs are named by chip ENUMERATION index
    (K1R2 march13 lesson); the sysfs chip label is 'gpio-mockup-<A..>'
    (kernel: kasprintf "%s-%c", pdev->name, id+'A') — match by PREFIX.
    Primary law: index = rank among mockup chips sorted by base (true for
    the fixed cmdline ranges). Fallback: K1R2's verified fixed table."""
    chips = []
    for d in sorted(os.listdir("/sys/class/gpio")):
        if not d.startswith("gpiochip"):
            continue
        try:
            np, bp = ("/sys/class/gpio/%s/%s" % (d, f) for f in ("name", "base"))
            if not open(np).read().strip().startswith("gpio-mockup"):
                continue
            chips.append(int(open(bp).read().strip()))
        except (OSError, ValueError):
            continue
    chips.sort()
    for i, b in enumerate(chips):
        nxt = chips[i + 1] if i + 1 < len(chips) else 1 << 30
        if b <= gpio < nxt:
            path = "%s/gpiochip%d/%d" % (DBG, i, gpio - b)
            if os.path.exists(path):
                return path
    # fallback: K1R2's empirically verified fixed cmdline table (the two
    # PSU lines only — this slave touches nothing else)
    if gpio in (476, 477):
        path = "%s/gpiochip4/%d" % (DBG, gpio - 476)
        if os.path.exists(path):
            return path
    return None


class DbgLine:
    """Write side: gpio-mockup debugfs line file (created 0200 = WRITE-ONLY
    — open O_WRONLY, never read; K1R2's pull-up law: writes apply whenever
    the master is not driving the line; the fop never advances f_pos)."""

    def __init__(self, gpio):
        path = find_dbg_file(gpio)
        if path is None:
            raise SystemExit("no gpio-mockup debugfs file for gpio%d" % gpio)
        self.fd = os.open(path, os.O_WRONLY)
        self.gpio = gpio

    def write(self, val):
        os.write(self.fd, b"1" if val else b"0")


class SysLine:
    """Read side: sysfs /sys/class/gpio/gpioN/value. A sysfs attribute fd
    goes stale (EOF or frozen buffer) when its export is destroyed and a
    LATER export creates a fresh inode — so verify the inode periodically
    (march22's blind-slave lesson) and EOF is treated as stale."""

    def __init__(self, gpio):
        self.path = "/sys/class/gpio/gpio%d/value" % gpio
        self.gpio = gpio
        self.fd = None
        self.ino = None

    def open(self):
        self.fd = os.open(self.path, os.O_RDONLY)
        self.ino = os.fstat(self.fd).st_ino

    def close(self):
        if self.fd is not None:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = None

    def verify(self):
        """Raise if the live file at self.path is no longer OUR inode."""
        if os.stat(self.path).st_ino != self.ino:
            raise OSError("sysfs value inode replaced (re-export)")

    def read(self):
        # kernfs attribute reads are ONE-SHOT per f_pos: a second plain
        # read returns b"" (proven on-kernel in WSL — this exact bug made
        # march22's slave blind and march23's flap). pread at offset 0
        # re-shows the value every time.
        v = os.pread(self.fd, 4, 0)
        if not v:
            raise OSError("stale sysfs value fd (export lifecycle)")
        return 1 if v[:1] == b"1" else 0


def frame(cmd, payload):
    body = bytearray([len(payload) + 4, cmd]) + bytearray(payload)
    ck = sum(body) & 0xFFFF
    return bytearray([0x55, 0xAA]) + body + bytearray([ck & 0xFF, ck >> 8])


class PsuSlave:
    def __init__(self):
        self.tx_queue = bytearray()
        self.frame_buf = bytearray()
        self.prev_scl = 1
        self.prev_sda = 1
        self.nreads = 0
        self.nwrites = 0
        self.nack_reads = 0
        self.reset_xfer()

    def reset_xfer(self):
        self.mode = None  # None=IDLE, 'addr', 'rx', 'tx'
        self.bit_i = 0
        self.shift = 0
        self.rx_bytes = []
        self.need_ack = False   # byte complete at RE8; assert at FE8
        self.ack_pending = False  # asserting low; release at next FE
        self.sda_assert = False
        self.tx_byte = 0
        self.tx_bit_i = 0
        self.last_edge = time.monotonic()

    # -- frame layer -------------------------------------------------
    def handle_frame(self, cmd, payload):
        if cmd == 0x02:
            reply = bytes([VERSION, 0x00])
        elif cmd in (0x83, 0x81):
            reply = bytes(payload)  # echo: the daemon's readback policy
        elif cmd == 0x0a:
            reply = b"\x00\x00"
        elif cmd == 0x01:
            reply = b"\x04\x00"
        else:
            reply = bytes(payload)
        self.tx_queue = frame(cmd, reply)  # replace: single outstanding
        log("RX cmd=0x%02x payload=%s -> TX %d B %s [wr=%d rd=%d]" % (
            cmd, payload.hex(), len(self.tx_queue),
            bytes(self.tx_queue).hex(), self.nwrites, self.nreads))

    def end_write_transaction(self):
        self.nwrites += 1
        if not self.rx_bytes:
            return
        if self.rx_bytes[0] != 0x11:
            # W9-B2 fix (march28 root cause): rx_bytes is a plain list —
            # bytes() it before .hex(). The old line threw AttributeError
            # on the very condition it tried to report (a corrupt first
            # byte under host load), aborting end_write_transaction and
            # dropping the whole transaction's frame bytes.
            log("WARN reg=0x%02x != 0x11, bytes=%s" % (
                self.rx_bytes[0], bytes(self.rx_bytes).hex()))
        for b in self.rx_bytes[1:]:
            self.frame_buf.append(b)
        fb = self.frame_buf
        if len(fb) >= 4 and fb[0] == 0x55 and fb[1] == 0xAA:
            total = fb[2] + 2
            if 4 <= fb[2] <= 32 and len(fb) >= total:
                ck = fb[total - 2] | (fb[total - 1] << 8)
                if sum(fb[2:total - 2]) & 0xFFFF == ck:
                    self.handle_frame(fb[3], bytes(fb[4:total - 2]))
                    self.frame_buf = bytearray()
                else:
                    log("WARN checksum mismatch, drop %s" % fb.hex())
                    self.frame_buf = bytearray()
        elif len(fb) > 40 or (len(fb) >= 2 and fb[0] != 0x55):
            self.frame_buf = bytearray()

    # -- bit layer ---------------------------------------------------
    def set_tx_bit(self):
        """Set the next TX bit (MSB first); called on falling edges."""
        if self.tx_bit_i < 8:
            bit = (self.tx_byte >> (7 - self.tx_bit_i)) & 1
            self.tx_bit_i += 1
            self.sda_assert = bit == 0  # 1-bits: released (pull-up)

    def step(self, scl, sda):
        now = time.monotonic()
        scl_rise = not self.prev_scl and scl
        scl_fall = self.prev_scl and not scl
        start = (self.prev_sda and not sda and scl) or (
            self.mode is None and scl and not sda)
        stop = not self.prev_sda and sda and scl
        if scl_rise or scl_fall:
            self.last_edge = now
        self.prev_scl, self.prev_sda = scl, sda

        if start:  # also the resync law (missed STOPs recovered below)
            if self.mode == "rx":  # missed STOP: salvage the frame byte
                try:
                    self.end_write_transaction()
                except Exception as exc:
                    log("WARN salvage error: %r" % exc)
            elif self.mode == "tx":
                self.nreads += 1
            self.reset_xfer()
            self.mode = "addr"
            return self.sda_assert
        if stop:
            if self.mode == "rx":
                try:
                    self.end_write_transaction()
                except Exception as exc:
                    log("WARN frame error: %r" % exc)
            elif self.mode == "tx":
                self.nreads += 1
            self.reset_xfer()
            return self.sda_assert

        if scl_rise:
            if self.ack_pending:
                pass  # the ACK clock: the master samples OUR low; not data
            elif self.mode in ("addr", "rx") and self.bit_i < 8:
                self.shift = ((self.shift << 1) | sda) & 0xFF
                self.bit_i += 1
                if self.bit_i == 8:
                    b, self.bit_i = self.shift, 0
                    if self.mode == "addr":
                        if b == ADDR_W:
                            self.mode, self.need_ack = "rx", True
                        elif b == ADDR_R and self.tx_queue:
                            self.mode = "tx"
                            self.tx_byte = self.tx_queue.pop(0)
                            self.tx_bit_i = 0
                            self.need_ack = True
                        else:  # unqueued read or wrong address: NACK
                            self.nack_reads += 1
                            if self.nack_reads <= 5 or \
                                    self.nack_reads % 100 == 0:
                                log("NACK read addr=0x%02x #%d" % (
                                    b, self.nack_reads))
                    else:  # rx data byte (reg 0x11 or frame byte)
                        self.rx_bytes.append(b)
                        self.need_ack = True
            return self.sda_assert

        if scl_fall:
            if self.ack_pending:  # FE after the ACK clock: release
                self.ack_pending = False
                self.sda_assert = False
                if self.mode == "tx":
                    self.set_tx_bit()  # MSB right after the addr ACK
            elif self.need_ack:  # FE8: byte done, assert ACK now
                self.need_ack = False
                self.ack_pending = True
                self.sda_assert = True
            elif self.mode == "tx":
                if self.tx_bit_i < 8:
                    self.set_tx_bit()
                else:  # FE after LSB sampled: release for NACK/STOP
                    self.sda_assert = False
            return self.sda_assert

        if self.mode is not None and now - self.last_edge > 2.0:
            log("WARN scl idle >2s mid-transaction; resync IDLE "
                "(mode=%s)" % self.mode)
            self.reset_xfer()
        return self.sda_assert


def main():
    # W9-B2 (march37): pin to guest CPU 3 via python (busybox has no
    # taskset applet — march36's taskset launch killed the slave and the
    # walk died "SCL stuck low"). Best-effort; the caller's chrt -f 80
    # (if it worked) still applies.
    try:
        os.sched_setaffinity(0, {3})
        pinned = " cpu3"
    except (AttributeError, OSError):
        pinned = ""
    scl, sda = DbgLine(SCL_GPIO), DbgLine(SDA_GPIO)
    rscl, rsda = SysLine(SCL_GPIO), SysLine(SDA_GPIO)
    slave = PsuSlave()
    log("psu slave start scl=%d sda=%d version=0x%02x addr=0x10 "
        "(dbg-write-only + sysfs-read law%s)" % (SCL_GPIO, SDA_GPIO,
                                                 VERSION, pinned))
    wire_owned = False
    iters = 0
    last_alive = time.monotonic()
    # W9-B2 conditional-write state (see the pull-up law comment below)
    last_scl, last_sda = 1, 1
    sda_written_low = False
    while True:
        try:
            if not wire_owned:
                # deep idle until the daemon exports the wire (GpioWire::
                # open) — a throttled loop could sleep through a START
                if os.path.exists(EXPORT_MARKER):
                    try:
                        rscl.open()
                        rsda.open()
                    except OSError:
                        time.sleep(0.02)  # gpio477 not exported yet
                        continue
                    wire_owned = True
                    iters = 0
                    log("gpio%d export seen — full speed (iters reset)" %
                        SCL_GPIO)
                    scl.write(1)
                    sda.write(1)
                    sda_written_low = False
                    slave.prev_scl, slave.prev_sda = rscl.read(), rsda.read()
                    last_scl, last_sda = slave.prev_scl, slave.prev_sda
                else:
                    time.sleep(0.02)
                continue
            # pull-up law: SCL always; SDA unless asserting low.
            # W9-B2 (march34 post-mortem): the every-iteration write is
            # RESTORED — a conditional-write variant (march31-34) corrupted
            # reply bytes: gpio-mockup's pull field is updated by WRITES,
            # so a released-high SDA must be ACTIVELY refreshed every
            # iteration or the line can sag exactly where the master
            # samples a TX 1-bit (march33/34: daemon over-read the reply,
            # 9th read NACKed, walk died). Original semantics, proven in
            # march24/27.
            scl.write(1)
            sda.write(0 if slave.sda_assert else 1)
            assert_low = slave.step(rscl.read(), rsda.read())
            if assert_low:
                sda.write(0)
            iters += 1
            if iters % 32 == 0:
                rscl.verify()
                rsda.verify()
            now = time.monotonic()
            if now - last_alive > 30.0:
                log("alive iters=%dk mode=%s" % (iters // 1000, slave.mode))
                last_alive = now
        except OSError as exc:
            # stale/vanished sysfs fd (export lifecycle) — reopen via the
            # deep-idle arm; the marker check re-arms on the next export
            io_errs = getattr(slave, "io_errs", 0) + 1
            slave.io_errs = io_errs
            if io_errs <= 2 or io_errs % 200 == 0:
                log("WARN io#%d: %r" % (io_errs, exc))
            rscl.close()
            rsda.close()
            wire_owned = False
            slave.reset_xfer()
            time.sleep(0.02)
        except Exception as exc:
            log("WARN loop error: %r" % exc)
            time.sleep(0.01)
            try:
                slave.reset_xfer()
            except Exception:
                pass


if __name__ == "__main__":
    main()

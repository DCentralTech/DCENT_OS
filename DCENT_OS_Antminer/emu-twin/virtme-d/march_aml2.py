#!/usr/bin/env python3
"""march_aml2.py — K1R class-D admission-march driver (wave 8).

Boots the UNMODIFIED drop-1 am3-s19k capsule rootfs (root-aml2.cpio.gz = real
capsule cpio + the disclosed twin overlay) on the foreign 5.4.242 kernel
(Image-virt3: donor tty naming + meson/gpio-mockup/pwm/cadence built-ins)
with the class-D patched QEMU (own-copy build; meson chain UARTs at the donor
addresses, cadence i2c-0/1, at24 EEPROMs, tmp105s, APW12 PMBus).

Optionally attaches emu-twin/chain_server.py --connect bridges to the chain
UART chardev sockets (CHAIN=1) so the daemon's chain probes are answered.

Usage (WSL):
  python3 march_aml2.py <name> [console_port] [chain_port_base]
Env:
  CHAIN=1          attach chain_server bridges (77 chips, ttyS1/ttyS2)
  CHAIN_ALL=1      also attach ttyS3 (absent chain stays unattached by default)
  PROBE_FILE=path  boot then run the shell commands from this file (one per
                   line) instead of the default census
  TMO_BOOT=<s>     boot wait budget (default 300)
  TMO_RUN=<s>      per-command timeout (default 90)
License: GPL-3.0 (DCENT_OS emu-twin).
"""
import os
import socket
import subprocess
import sys
import time

VD_DIR = os.path.dirname(os.path.abspath(__file__))
TWIN = os.path.dirname(VD_DIR)  # emu-twin/
SCRATCH = os.path.join(VD_DIR, "scratch")
NAME = sys.argv[1] if len(sys.argv) > 1 else "march1"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 46461
CPB = int(sys.argv[3]) if len(sys.argv) > 3 else 17031  # ttyS1(+0), S2(+1), S3(+2)

QEMU_BIN = os.environ.get(
    "QEMU_BIN", "/root/dcent-k1r-qemu/build/qemu-system-aarch64")
# K1R2: KERNEL overridable (Image-virt4 = virt3 + donor-parity cpuinfo
# "Hardware : Amlogic" line; default stays K1R's virt3).
KERNEL = os.environ.get("KERNEL", os.path.join(SCRATCH, "Image-virt3"))
# W9-B: INITRD overridable — root-aml2-w9b.cpio.gz is the TWIN-SCOPE
# capsule swap artifact (rebuilt dcentrald layered over the capsule cpio;
# disclosed at every claim surface — the run is NOT the unmodified drop-1
# capsule). Default stays the stock K1R root-aml2.cpio.gz.
INITRD = os.environ.get("INITRD", os.path.join(SCRATCH, "root-aml2.cpio.gz"))
DTB = os.path.join(SCRATCH, "virt-classd.dtb")
DATA = os.path.join(SCRATCH, "data-k1r.ext4")

OUT = os.path.join(SCRATCH, f"march-{NAME}-transcript.log")
CONSOLE_LOG = os.path.join(SCRATCH, f"march-{NAME}-console.log")

APPEND = ("console=ttyAMA0 earlycon=pl011,mmio32,0x09000000 rdinit=/init "
          # five small mockup chips covering exactly the S37/daemon globals.
          # 5.4 gpio-mockup semantics for EXPLICIT base: pairs are (base, END)
          # EXCLUSIVE — ngpio = end - base (drivers/gpio/gpio-mockup.c:518-521)
          "gpio-mockup.gpio_mockup_ranges=437,442,445,447,447,451,453,457,476,478 "
          # the 8250 core pre-creates phantom ttyS0-3 devices that shadow
          # the meson ttyS1-3 class entries (march1: duplicate /class/tty)
          "8250.nr_uarts=0")

qemu_cmd = [
    QEMU_BIN, "-M", "virt", "-cpu", "cortex-a53",
    "-m", "1024", "-smp", "4", "-display", "none",
    "-chardev", f"socket,id=con0,host=127.0.0.1,port={PORT},server=on,wait=off,logfile={CONSOLE_LOG}",
    "-serial", "chardev:con0",
    "-chardev", f"socket,id=chainS1,host=127.0.0.1,port={CPB},server=on,wait=off",
    "-device", "amlogic,meson-uart,chardev=chainS1",  # not a -device; wiring is board-side
]

# NOTE: the meson UARTs are wired BOARD-SIDE (virt_classd_wiring.c) and pick
# up their chardevs BY NAME ("chainS1"/"chainS2"/"chainS3"); they must still
# be DECLARED as chardevs. Drop the bogus -device line above.
qemu_cmd = qemu_cmd[:-2] + [
    "-chardev", f"socket,id=chainS2,host=127.0.0.1,port={CPB + 1},server=on,wait=off",
    "-chardev", f"socket,id=chainS3,host=127.0.0.1,port={CPB + 2},server=on,wait=off",
    "-kernel", KERNEL,
    "-initrd", INITRD,
    "-dtb", DTB,
    "-append", APPEND,
    # K1R2: emulated PCI watchdog for the native NoPic cold-start gate
    # (disclosed twin seam — see make_virt_kernel5.sh; expiry logs only).
    "-device", "i6300esb",
    "-watchdog-action", "none",
    "-netdev", "user,id=n0", "-device", "virtio-net-pci,netdev=n0",
    "-drive", f"if=none,id=datadisk,file={DATA},format=raw",
    "-device", "virtio-blk-pci,drive=datadisk",
]

# Optional chain bridges (host-side, real BM13xx semantics).
# CHAIN_SERVER (W9-B2): override the bridge program (default: the committed
# class-A chain_server.py). The class-D marches point this at
# virtme-d/chaind/chain_server.py — the copied/patched BM1366 variant
# (0x1366 enum identity, BM1366 fill-dialect nonce frames, --c-scan).
bridges = []
if os.environ.get("CHAIN"):
    chain_server = os.environ.get(
        "CHAIN_SERVER", os.path.join(TWIN, "chain_server.py"))
    chain_extra = os.environ.get("CHAIN_ARGS", "").split()
    ports = [CPB, CPB + 1]
    if os.environ.get("CHAIN_ALL"):
        ports.append(CPB + 2)
    for i, p in enumerate(ports):
        tag = ["ttyS1", "ttyS2", "ttyS3"][i]
        wl = os.path.join(SCRATCH, f"march-{NAME}-{tag}-wire.log")
        sl = os.path.join(SCRATCH, f"march-{NAME}-{tag}-status.log")
        bridges.append(subprocess.Popen(
            ["python3", chain_server,
             "--connect", f"127.0.0.1:{p}", "--chips", "77",
             "--no-hw-errors",
             "--wire-log", wl, "--status-log", sl,
             "--print-status-interval", "10"] + chain_extra,
            stdout=open(os.path.join(SCRATCH, f"march-{NAME}-{tag}-bridge.out"), "w"),
            stderr=subprocess.STDOUT))
        print(f"[march] chain bridge {tag} -> 127.0.0.1:{p} pid={bridges[-1].pid} "
              f"({chain_server})", flush=True)

transcript = open(OUT, "wb")
# K1R2: keep qemu stderr (K1R2WIRE wiring print + env-gated K1RI2C model
# instrumentation) in a file instead of DEVNULL — the evidence chain for the
# IRQ-delivery fix needs it.
QEMU_ERR = os.path.join(SCRATCH, f"march-{NAME}-qemu.err")
print(f"[march] launching qemu: {' '.join(qemu_cmd[:12])} ...", flush=True)
# W9-B2 (march38): optional host-side nice for the QEMU process. The PSU
# bit-bang wire has the master (daemon I2C thread) and the slave (wire
# model) on different guest vCPUs; when QEMU's host vCPU threads contend
# with sibling load, one vCPU can run 10-20 ms ahead of the other and the
# slave misses whole bit phases (march37: heartbeat address 0x21 misread
# 0x41 one bit flipped -> thermal poll NACK -> fail-closed). QEMU_NICE=-10
# makes the scheduler prefer the twin's vCPU threads. Default 0 unchanged.
qemu_nice = int(os.environ.get("QEMU_NICE", "0"))
if qemu_nice:
    qemu_cmd = ["nice", "-n", str(qemu_nice)] + qemu_cmd
proc = subprocess.Popen(qemu_cmd, stdout=subprocess.DEVNULL,
                        stderr=open(QEMU_ERR, "wb"),
                        cwd=SCRATCH)
print(f"[march] qemu pid={proc.pid} (stderr -> {QEMU_ERR})", flush=True)

sock = None
for _ in range(60):
    try:
        sock = socket.create_connection(("127.0.0.1", PORT), timeout=2)
        break
    except OSError:
        if proc.poll() is not None:
            break
        time.sleep(0.5)
if sock is None:
    print("[march] FAILED to connect to console chardev")
    for b in bridges:
        b.kill()
    proc.kill()
    sys.exit(2)
sock.settimeout(5)
buf = b""
started = time.time()
first_byte = None


def pump():
    global buf, first_byte
    try:
        data = sock.recv(4096)
        if data:
            transcript.write(data)
            transcript.flush()
            if first_byte is None:
                first_byte = time.time() - started
                print(f"[march] FIRST CONSOLE BYTE at t+{first_byte:.1f}s", flush=True)
            buf += data
    except socket.timeout:
        pass


def wait_for(token, timeout_s):
    global buf
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if token.encode() in buf:
            return True
        if proc.poll() is not None:
            print("[march] qemu exited early")
            return False
        pump()
    return False


tmo_boot = int(os.environ.get("TMO_BOOT", "300"))
print(f"[march] waiting for 'Boot complete' (budget {tmo_boot}s) ...", flush=True)
boot_ok = wait_for("Boot complete", tmo_boot)
if not boot_ok:
    for token in ("login:", "~#", "Starting kernel"):
        if wait_for(token, 30):
            boot_ok = True
            break
print(f"[march] boot banner seen: {boot_ok}", flush=True)

# Let S38..S82 march finish after the banner (daemon admission walk)
time.sleep(int(os.environ.get("TMO_SETTLE", "45")))

N = 0


def run(cmd, timeout_s=None):
    global N, buf
    N += 1
    timeout_s = timeout_s or int(os.environ.get("TMO_RUN", "90"))
    marker = f"K1R-{N:02d}-DONE"
    buf = b""
    sock.sendall(cmd.encode() + b"; echo " + marker.encode() + b"\n")
    # K1R2: the console ECHOES the command (marker occurrence #1); the real
    # output + its marker follow. Wait for the SECOND occurrence (class-A
    # 4r4 lesson, already applied in probe_live.py) — a single-occurrence
    # match produced false "ok"s during march9's console freeze.
    deadline = time.time() + timeout_s
    got = False
    while time.time() < deadline:
        if buf.count(marker.encode()) >= 2:
            got = True
            break
        if proc.poll() is not None:
            break
        try:
            data = sock.recv(4096)
            if data:
                transcript.write(data)
                transcript.flush()
                buf += data
        except socket.timeout:
            pass
    print(f"[march] {N:02d} {'ok ' if got else 'TIMEOUT'} :: {cmd[:76]}", flush=True)


probe_file = os.environ.get("PROBE_FILE")
if probe_file:
    with open(probe_file) as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#"):
                run(line)
else:
    # Default census: the admission surfaces, post-S82.
    run("echo ---id---; uname -a; cat /proc/cmdline")
    run("echo ---dev---; ls -la /dev/ttyS* /dev/i2c-* /dev/gpiochip* /dev/vda 2>&1")
    run("echo ---uart-join---; for t in ttyS1 ttyS2 ttyS3; do echo $t: $(readlink -f /sys/class/tty/$t/device 2>&1); done; ls /sys/bus/platform/drivers/meson_uart 2>&1")
    run("echo ---gpio---; ls /sys/class/gpio; for p in 439 440 441; do echo gpio$p=$(cat /sys/class/gpio/gpio$p/value 2>&1); done")
    run("echo ---pwm---; ls /sys/class/pwm; for c in 0 1; do echo pwm$c: period=$(cat /sys/class/pwm/pwmchip0/pwm$c/period 2>&1) duty=$(cat /sys/class/pwm/pwmchip0/pwm$c/duty_cycle 2>&1) enable=$(cat /sys/class/pwm/pwmchip0/pwm$c/enable 2>&1); done")
    run("echo ---receipt---; cat /run/dcentos/amlogic-boot-safe-state-v2 2>&1")
    run("echo ---data---; mount | grep -E ' /data| /dev'; ls /data 2>&1")
    run("echo ---stat---; stat -c 'uid=%u mode=%a links=%h size=%s' /etc/dcentos/mutation_policy 2>&1")
    run("echo ---i2c-adapters---; ls -la /dev/i2c* 2>&1; for a in /sys/class/i2c-adapter/*; do echo $a: $(cat $a/name 2>&1); done 2>&1; ls /sys/bus/i2c/devices/ 2>&1")
    run("echo ---daemon---; pidof dcentrald; tail -40 /tmp/dcentrald.log 2>&1")
    run("echo ---s82-latch---; ls -la /data/dcent/ 2>&1; cat /tmp/dcentrald.log 2>/dev/null | grep -iE 'admission|refus|fail|denied|chain|eeprom|identity' | tail -25 2>&1")
    run("echo ---bridge-health---; cat /sys/class/tty/ttyS1/device/uevent 2>&1 | head -3")
    run("echo ---k1r-early---; cat /run/dcentos/k1r-early-init.log 2>&1")
    # K1R3: the PSU slave's own wire log — every completed 55AA frame the
    # daemon sent and the reply we queued (the PSU gate's wire receipt).
    run("echo ---psu-slave---; ps w | grep -v grep | grep k1r3-psu | head -2; tail -40 /run/dcentos/k1r3-psu-slave.log 2>&1")
    # W9-B: binary-custody disclosure — which dcentrald is actually running
    # (twin-scope swap vs stock capsule), printed in EVERY march console.
    run("echo ---w9b-swap---; md5sum /usr/local/bin/dcentrald 2>&1; head -6 /etc/dcentos/TWIN-SCOPE-SWAP 2>&1 || echo STOCK-CAPSULE-BINARY")
    run("echo ---march-done---; true")

sock.close()
transcript.close()
if os.environ.get("KEEP_QEMU"):
    # K1R2: leave qemu + bridges up for post-mortem probing (probe_live.py
    # needs the console port; the census result is already captured).
    print(f"[march] KEEP_QEMU set — qemu {proc.pid} LEFT RUNNING "
          f"(console 127.0.0.1:{PORT}, chains {CPB}..{CPB + 2})", flush=True)
else:
    proc.kill()
    proc.wait()
    for b in bridges:
        b.terminate()
print(f"[march] transcript: {OUT}", flush=True)
print(f"[march] console log: {CONSOLE_LOG}", flush=True)

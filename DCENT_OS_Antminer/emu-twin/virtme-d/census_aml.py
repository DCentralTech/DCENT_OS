#!/usr/bin/env python3
"""census_aml.py — K1 class-D census driver: boot the am3-s19k capsule on
qemu-system-aarch64 -M virt and census the daemon's first minutes.

Marker-handshake console driver (class-A census_driver2.py pattern): every
command ends with a unique DONE marker; the driver waits for THAT marker
before sending the next (115200-baud TCG-slow console safe).

The class-D census targets the daemon's admission surfaces (requirement map
in wave8/k1-classd.md §2): ttyS chain UARTs, i2c-0/1, gpio chips + sysfs,
/etc/dcentos identity markers, boot_id, kernel config virt-lines, the
boot-safe receipt path, dcentrald binary + log.

Run inside WSL:  timeout 400 python3 census_aml.py <attempt-name> [console-port]
License: GPL-3.0 (DCENT_OS emu-twin).
"""
import os
import socket
import subprocess
import sys
import time

VD_DIR = os.path.dirname(os.path.abspath(__file__))
SCRATCH = os.path.join(VD_DIR, "scratch")
NAME = sys.argv[1] if len(sys.argv) > 1 else "census1"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 46461
OUT = os.path.join(SCRATCH, f"census-{NAME}-transcript.log")

# Default to the foreign virt kernel when present (the only kernel that can
# drive the virt console); fall back to the capsule kernel (silence evidence).
_virt = os.path.join(SCRATCH, "Image-virt")
KERNEL = os.environ.get(
    "KERNEL", _virt if os.path.exists(_virt) else os.path.join(SCRATCH, "Image-aml")
)
INITRD = os.path.join(SCRATCH, "root-aml.cpio.gz")
EARLYCON = os.environ.get("EARLYCON", "earlycon=pl011,mmio32,0x09000000")

qemu_cmd = [
    "qemu-system-aarch64", "-M", "virt", "-cpu", "cortex-a53",
    "-m", "1024", "-smp", "4", "-display", "none",
    "-chardev", f"socket,id=con0,host=127.0.0.1,port={PORT},server=on,wait=off",
    "-serial", "chardev:con0",
    "-kernel", KERNEL,
    "-initrd", INITRD,
    "-append", f"console=ttyAMA0 {EARLYCON} rdinit=/init",
    "-netdev", "user,id=n0", "-device", "virtio-net-pci,netdev=n0",
]

transcript = open(OUT, "wb")
print(f"[driver] launching: {' '.join(qemu_cmd[:14])} ...", flush=True)
proc = subprocess.Popen(qemu_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
print(f"[driver] qemu pid={proc.pid}", flush=True)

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
    print("[driver] FAILED to connect to console chardev (qemu alive: "
          f"{proc.poll() is None})")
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
                print(f"[driver] FIRST CONSOLE BYTE at t+{first_byte:.1f}s", flush=True)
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
            print("[driver] qemu exited early")
            return False
        pump()
    return False


print("[driver] waiting for boot banner (Boot complete) — TCG can take ~4 min ...", flush=True)
boot_ok = wait_for("Boot complete", 300)
if not boot_ok:
    for token in ("login:", "~#", "Starting kernel"):
        if wait_for(token, 30):
            boot_ok = True
            break
print(f"[driver] boot banner seen: {boot_ok}", flush=True)

N = 0


def run(cmd, timeout_s=90):
    global N, buf
    N += 1
    marker = f"K1-{N:02d}-DONE"
    buf = b""
    sock.sendall(cmd.encode() + b"; echo " + marker.encode() + b"\n")
    got = wait_for(marker, timeout_s)
    print(f"[driver] {N:02d} {'ok ' if got else 'TIMEOUT'} :: {cmd[:64]}", flush=True)


run("echo ---id---; uname -a; cat /proc/cmdline")
run("echo ---tty---; ls -la /dev/ttyS* /dev/ttyAMA* /dev/vport* 2>&1")
run("echo ---i2c---; ls -la /dev/i2c* 2>&1; ls /sys/bus/i2c/devices 2>&1")
run("echo ---detect-order---; ls /dev/uio* 2>&1; ls /sys/module/uart_trans 2>&1")
run("echo ---dcentos-id---; cat /etc/dcentos/platform /etc/dcentos/board_target /etc/dcentos/rail_gpio 2>&1")
run("echo ---boot-id---; cat /proc/sys/kernel/random/boot_id 2>&1")
run("echo ---gpio---; ls /sys/class/gpio 2>&1; ls -la /dev/gpiochip* 2>&1; for c in /sys/class/gpio/gpiochip*; do echo $c: $(cat $c/label 2>/dev/null) base=$(cat $c/ngpio 2>/dev/null); done 2>&1")
run("echo ---dcentrald---; ls -la /usr/local/bin 2>&1; (dcentrald --version 2>&1 || /usr/local/bin/dcentrald --version 2>&1) | head -4")
run("echo ---kconfig-virt---; zcat /proc/config.gz > /tmp/k.txt 2>/dev/null; grep -cE '^CONFIG' /tmp/k.txt 2>&1; grep -E '^CONFIG_(ARCH_VIRT|SERIAL_AMBA_PL011|SERIAL_MESON_UART|VIRTIO|VIRTIO_MMIO|VIRTIO_CONSOLE|VIRTIO_BLK|VIRTIO_NET|VIRTIO_PCI|I2C|GPIOSIM|DEVTMPFS|BLK_DEV_INITRD)' /tmp/k.txt 2>&1 | head -40")
run("echo ---receipt---; ls -la /run/dcentos/ 2>&1; head -40 /run/dcentos/amlogic-boot-safe-state-v2 2>&1")
run("echo ---dcentrald-log---; tail -60 /tmp/dcentrald.log /var/log/dcentrald.log 2>&1")
run("echo ---data---; mount 2>&1 | head -12; df -h /data 2>&1")
run("echo ---s19k-census-done---; true")

sock.close()
transcript.close()
proc.kill()
proc.wait()
print(f"[driver] transcript: {OUT}", flush=True)

#!/usr/bin/env python3
"""s37_probe.py — K1 class-D follow-up: root-cause the S37board_setup
'boot-safeoff capability is missing' refusal in-guest (mutation_policy stat
matrix + policy helper invocation + gpio/pwm visibility), plus the tty census
that the first driver's echo burst ate.

Run inside WSL:  timeout 560 python3 s37_probe.py [console-port]
License: GPL-3.0 (DCENT_OS emu-twin).
"""
import os
import socket
import subprocess
import sys
import time

VD_DIR = os.path.dirname(os.path.abspath(__file__))
SCRATCH = os.path.join(VD_DIR, "scratch")
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 46563
OUT = os.path.join(SCRATCH, "s37-probe-transcript.log")

qemu_cmd = [
    "qemu-system-aarch64", "-M", "virt", "-cpu", "cortex-a53",
    "-m", "1024", "-smp", "4", "-display", "none",
    "-chardev", f"socket,id=con0,host=127.0.0.1,port={PORT},server=on,wait=off",
    "-serial", "chardev:con0",
    "-kernel", os.path.join(SCRATCH, "Image-virt"),
    "-initrd", os.path.join(SCRATCH, "root-aml.cpio.gz"),
    "-append", "console=ttyAMA0 rdinit=/init",
    "-netdev", "user,id=n0", "-device", "virtio-net-pci,netdev=n0",
]

transcript = open(OUT, "wb")
proc = subprocess.Popen(qemu_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
print(f"[probe] qemu pid={proc.pid}", flush=True)
sock = None
for _ in range(120):
    try:
        sock = socket.create_connection(("127.0.0.1", PORT), timeout=2)
        break
    except OSError:
        time.sleep(1)
if sock is None:
    proc.kill()
    sys.exit(2)
sock.settimeout(5)
buf = b""


def pump():
    global buf
    try:
        data = sock.recv(4096)
        if data:
            transcript.write(data)
            transcript.flush()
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
            return False
        pump()
    return False


print("[probe] waiting for Boot complete ...", flush=True)
wait_for("Boot complete", 360)
time.sleep(3)
N = 0


def run(cmd, timeout_s=60):
    global N, buf
    N += 1
    marker = f"P-{N:02d}-DONE"
    buf = b""
    sock.sendall(cmd.encode() + b"; echo " + marker.encode() + b"\n")
    got = wait_for(marker, timeout_s)
    print(f"[probe] {N:02d} {'ok ' if got else 'TIMEOUT'} :: {cmd[:70]}", flush=True)


# Let the initial echo burst drain before the first real command.
time.sleep(2)
run("true", 30)  # marker warm-up; output discarded
run("ls -la /dev/ttyS* /dev/ttyAMA* /dev/vport* 2>&1")
run("stat -c 'uid=%u mode=%a links=%h size=%s type=%F' /etc/dcentos/mutation_policy; ls -la /etc/dcentos/mutation_policy")
run("od -c /etc/dcentos/mutation_policy | head -4")
run(". /usr/libexec/dcentos/mutation-policy.sh; dcent_mutation_policy_has /etc/dcentos/mutation_policy boot-safeoff; echo has_rc=$?")
run(". /usr/share/dcentos/amlogic-gpio437.sh 2>/dev/null; dcent_gpio437_policy_state am3-s19k; echo state_rc=$?")
run("ls /sys/class/gpio/; cat /sys/class/gpio/gpiochip504/label /sys/class/gpio/gpiochip504/ngpio 2>&1")
run("ls /sys/class/pwm 2>&1; ls /dev/gpiochip* 2>&1")
run("ls /run/dcentos/ 2>&1; cat /etc/dcentos/release-image 2>&1 | head -3")
run("grep -n 'ttyAMA0' /proc/cmdline; ls -la /dev/console 2>&1")

sock.close()
transcript.close()
proc.kill()
proc.wait()
print(f"[probe] transcript: {OUT}", flush=True)

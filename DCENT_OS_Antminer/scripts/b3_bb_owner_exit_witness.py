#!/usr/bin/env python3
"""WP-03 root witness for BB owner death, exact installed safety script, and re-admission fencing.

Run through release_root.sh on the reviewed combined tree. Each fixture owner
lives in a new PID namespace and sees only synthetic GPIO/PWM and private
persistent storage. The fixture uses the production latch and parent-death
helper. A GPIO readback records software state only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import struct
import subprocess
import tempfile
import time

PROJECT = Path(__file__).resolve().parents[1]
BOARD = PROJECT / "br2_external_dcentos/board"
SOURCE_S82 = BOARD / "beaglebone/am3-bb-s19jpro/rootfs-overlay/etc/init.d/S82dcentrald"
SOURCE_LATCH = BOARD / "common/rootfs-overlay/usr/libexec/dcentos/dcentrald-session-latch.sh"
SOURCE_HELPER = PROJECT / "br2_external_dcentos/packages/dcentos-deploy-lock/src/dcentos-deploy-lock.c"
LATCH = "/usr/libexec/dcentos/dcentrald-session-latch.sh"
S82 = "/etc/init.d/S82dcentrald"
FAULTS = ("confirmed-off", "missing", "still-on", "unconfirmed", "crossed-bank")
ARMED_OWNER = "/run/b3-owner-libtest"
ARMED_NODE = "am3_bb_mining::tests::b3_bb_process_loss_after_gpio65_arming"


def put(path, content, mode=0o600):
    path.parent.mkdir(exist_ok=True, parents=True)
    path.write_bytes(content)
    path.chmod(mode)


def create_fixture(root, fault):
    gpio = root / "gpio"
    put(gpio / "export", b"")
    put(gpio / "device-tree/model", b"BeagleBone_Black_v2.1 on S19J_IO_BOARD_V2_0\0")
    put(gpio / "device-tree/compatible", b"ti,am335x-bone-black\0")
    bank = gpio / "gpiochip64"
    put(bank / "base", b"64\n")
    put(bank / "ngpio", b"32\n")
    node = bank / "device/of_node"
    put(node / "compatible", b"ti,omap4-gpio\0")
    put(node / "#gpio-cells", struct.pack(">I", 2))
    register = 0x44E07000 if fault == "crossed-bank" else 0x481AC000
    put(node / "reg", struct.pack(">II", register, 0x1000))
    for number in (65, 59, 49, 60, 27, 22):
        if number == 65 and fault == "missing":
            continue
        pin = gpio / f"gpio{number}"
        put(pin / "active_low", b"1\n" if number == 65 else b"0\n")
        put(pin / "direction", b"out\n")
        put(pin / "value", b"1\n")
    for name in ("pwmchip0/pwm1", "pwmchip2/pwm0"):
        fan = root / "pwm" / name
        put(fan / "enable", b"1\n")
        put(fan / "period", b"100000\n")
        put(fan / "duty_cycle", b"23000\n")
    (root / "data").mkdir(mode=0o700)
    # The latch resets PATH on entry. Replace only its private namespace's cat
    # and delegate every unrelated read to the real executable.
    put(root / "observe", b'#!/bin/sh\n'
        b'if [ "$1" = /case/gpio/gpio65/value ]; then\n'
        b'  case "$BB_FAULT" in still-on) echo 1; exit 0;; unconfirmed) exit 1;; esac\n'
        b'fi\nexec /run/cat.real "$@"\n', 0o700)


def inside(fault, parent_pidns, parent_mntns, parent_netns):
    assert all(os.stat(f"/proc/self/ns/{ns}").st_ino != orig for ns, orig in (
        ("pid", parent_pidns), ("mnt", parent_mntns), ("net", parent_netns),
    ))
    if Path(__file__).resolve() != Path("/run/witness.py") or not Path("/case/data").samefile("/data"):
        raise RuntimeError("isolated BB witness backing is required")
    assert not Path("/sys/class/gpio").exists()
    for device in ("mem", "uio0", "i2c-0", "watchdog", "mtd0"):
        assert not Path("/dev", device).exists()
    env = {
        "PATH": "/usr/bin:/bin", "PLATFORM": "beaglebone",
        "BB_FAULT": fault, "DCENT_TEST_ONLY_SYSFS_ROOTS": "1",
        "DCENT_TEST_PLATFORM": "beaglebone", "DCENT_TEST_BOARD_TARGET": "am3-bb-s19jpro",
        "DCENT_TEST_GPIO_SYSFS_ROOT": "/case/gpio", "DCENT_TEST_PWM_SYSFS_ROOT": "/case/pwm",
        "DCENT_TEST_LOGFILE": "/run/s82.log", "DCENT_TEST_WRITE_JOURNAL": "/run/writes",
    }
    began = time.monotonic_ns()
    events = []

    def event(name):
        events.append({"event": name, "elapsed_ns": time.monotonic_ns() - began})

    def prepare():
        return subprocess.run(["/bin/sh", LATCH, "prepare"], text=True, capture_output=True,
                              env=env, timeout=20)

    session = prepare()
    assert session.returncode == 0, session.stderr
    token = session.stdout.strip()
    state = Path("/data/dcent")
    assert (state.stat().st_mode & 0o777, state.stat().st_uid) == (0o700, 0)
    assert (state / "dcentrald-hardware-session.unresolved").is_file()
    event("durable-unresolved")
    child_file = Path("/run/child")
    armed = Path(ARMED_OWNER).is_file()
    child_argv = ([ARMED_OWNER, "--exact", ARMED_NODE, "--skip",
                   "b3_armed_gpio65_fixture_child", "--test-threads=1"]
                  if armed else ["/bin/sleep", "60"])
    supervisor = subprocess.Popen(
        ["/bin/sh", LATCH, "supervise", token, S82, "/run/latch.log", str(child_file),
         "/run/expected", *child_argv], env=env, cwd="/case/gpio" if armed else "/",
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        fields = child_file.read_text().split() if child_file.exists() else []
        if len(fields) == 4:
            pid = int(fields[0])
            # The published pid may still be in the parent-death helper's exec.
            target = Path(f"/proc/{pid}/exe")
            if target.exists() and target.samefile(child_argv[0]):
                assert fields[2] == token
                assert Path(f"/proc/{pid}/stat").read_text().split()[21] == fields[1]
                if not armed:
                    break
                ready = Path("/case/gpio/b3-armed-ready")
                if ready.is_file() and ready.read_text() == str(pid):
                    assert Path("/case/gpio/gpio65/value").read_text().strip() == "1"
                    event("process-armed-and-gpio65-high")
                    break
        assert supervisor.poll() is None, "supervisor exited before fixture owner publication"
        time.sleep(0.02)
    else:
        raise AssertionError("fixture child identity did not become ready")
    assert not Path("/run/writes").exists()
    event("fixture-owner-live")
    if armed:
        # The real owner armed on a valid fixture. Introduce an independent
        # cleanup fault only after publication and before the supervisor runs.
        if fault == "missing":
            Path("/case/gpio/gpio65").rename("/case/gpio/withdrawn-pin")
        elif fault == "crossed-bank":
            Path("/case/gpio/gpiochip64/device/of_node/reg").write_bytes(
                struct.pack(">II", 0x44E07000, 0x1000))
    os.kill(pid, signal.SIGKILL)
    event("kill-requested")
    out, err = supervisor.communicate(timeout=30)
    assert supervisor.returncode != 0, (out, err)
    assert not Path(f"/proc/{pid}").exists()
    event("supervisor-complete")
    log = Path("/run/s82.log").read_text()
    writes = Path("/run/writes").read_text().splitlines()
    crash = (state / "dcentrald-hardware-session.crash-latched").read_text()
    reason = f"session-{token}-boot-{fields[3]}-pid-{pid}-start-{fields[1]}-unexpected-exit-137"
    suffix = "" if fault == "confirmed-off" else "-safeoff-failed"
    assert f"state=crash-latched:{reason}{suffix}" in crash.splitlines()
    assert supervisor.returncode == (137 if fault == "confirmed-off" else 1)
    assert "gpio59/direction=low" in "\n".join(writes)
    assert Path("/case/gpio/gpio59/value").read_text().strip() == "0"
    duties = [p.read_text().strip() for p in (
        Path("/case/pwm/pwmchip0/pwm1/duty_cycle"), Path("/case/pwm/pwmchip2/pwm0/duty_cycle"),
    )]
    if fault == "confirmed-off":
        assert "safeoff-verified" in log and "safeoff-failed" not in crash
        assert Path("/case/gpio/gpio65/value").read_text().strip() == "0"
        a = writes.index("/case/gpio/gpio65/direction=low")
        b = writes.index("/case/gpio/gpio65/active_low=0")
        c = writes.index("/case/gpio/gpio59/direction=low")
        assert a < b < c < min(i for i, w in enumerate(writes) if w.startswith("/case/pwm/"))
        assert duties == ["30000", "30000"]
    else:
        assert "safeoff-failed gpio_cut=failed fan=preserved" in log and "safeoff-failed" in crash
        assert not any(w.startswith("/case/pwm/") for w in writes)
        assert duties == ["23000", "23000"]
    assert prepare().returncode != 0, "a crashed session unexpectedly obtained another token"
    event("next-admission-refused")
    return {"control": fault, "events": events, "supervisor_rc": supervisor.returncode,
            "owner": "prearmed GPIO65 libtest" if armed else "inert sleep control",
            "writes": writes, "fan_duty_ns": duties, "next_admission": "refused"}


def witness(output, armed_owner=None):
    if os.geteuid() != 0:
        raise SystemExit("use the orchestrator release_root.sh root suite")
    results = []
    with tempfile.TemporaryDirectory(prefix="b3-bb-owner-exit-", dir="/var/tmp") as tmp:
        work = Path(tmp)
        helper = work / "deploy-lock"
        subprocess.run(["cc", "-std=c11", "-O2", str(SOURCE_HELPER), "-o", str(helper)], check=True)
        for fault in FAULTS:
            root = work / fault
            create_fixture(root, "confirmed-off" if armed_owner else fault)
            if armed_owner:
                put(root / "gpio/gpio65/value", b"0")
                put(root / "gpio/b3-ordinary-gpio", b"B3 ordinary GPIO65 process-loss fixture\n")
            # /data points at private, disk-backed storage. The production
            # latch performs its real filesystem, ownership and mode checks.
            cmd = ["bwrap", "--unshare-all", "--die-with-parent", "--new-session",
                   "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/run"]
            for name in ("/usr/bin", "/usr/sbin", "/usr/lib", "/lib", "/lib64"):
                if Path(name).exists():
                    cmd += ["--ro-bind", name, name]
            if armed_owner:
                cmd += ["--ro-bind", str(armed_owner.resolve(strict=True)), ARMED_OWNER]
            # Merged-/usr distributions expose /bin as a link into /usr/bin.
            cmd += ["--symlink", "usr/bin", "/bin", "--symlink", "usr/sbin", "/sbin",
                    "--ro-bind", str(Path("/usr/bin/awk").resolve()), "/etc/alternatives/awk",
                    "--ro-bind", "/usr/bin/cat", "/run/cat.real",
                    "--ro-bind", str(root / "observe"), "/usr/bin/cat",
                    "--bind", str(root), "/case", "--bind", str(root / "data"), "/data",
                    "--ro-bind", str(SOURCE_LATCH), LATCH, "--ro-bind", str(SOURCE_S82), S82,
                    "--ro-bind", str(helper), "/usr/libexec/dcentos/dcentos-deploy-lock",
                    "--ro-bind", str(Path(__file__).resolve()), "/run/witness.py",
                    "--clearenv", "--setenv", "PATH", "/usr/bin:/bin",
                    "/usr/bin/python3", "-I", "/run/witness.py", "--inside", fault]
            cmd += [str(os.stat(f"/proc/self/ns/{ns}").st_ino) for ns in ("pid", "mnt", "net")]
            completed = subprocess.run(cmd, text=True, capture_output=True, timeout=90)
            if completed.returncode:
                raise RuntimeError(f"{fault}: rc {completed.returncode}\n{completed.stderr[-4000:]}")
            results.append(json.loads(completed.stdout))
    report = {"evidence_class": "S", "scope": "installed post-exit latch and S82 with inert process",
              "input_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                               for p in (SOURCE_HELPER, SOURCE_LATCH, SOURCE_S82)}, "cases": results}
    if armed_owner:
        report["scope"] = "installed latch and S82 after SIGKILL of a fixture-armed BB GPIO65 owner"
        with armed_owner.open("rb") as source:
            report["input_sha256"]["armed_owner_libtest"] = hashlib.file_digest(source, "sha256").hexdigest()
        report["libtest_node"] = ARMED_NODE
    output.parent.mkdir(exist_ok=True, parents=True)
    with tempfile.NamedTemporaryFile(mode="w", dir=output.parent, prefix=".b3-receipt-") as handle:
        json.dump(report, handle, indent=2)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
        os.link(handle.name, output)
    print(f"{len(results)} post-exit cases passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=Path)
    mode.add_argument("--inside", choices=FAULTS, help=argparse.SUPPRESS)
    parser.add_argument("--armed-owner", type=Path,
                        help="default-feature daemon libtest built from the reviewed combined tree")
    parser.add_argument("parent_namespaces", type=int, nargs="*")
    args = parser.parse_args()
    if args.inside:
        if len(args.parent_namespaces) != 3:
            parser.error("three parent namespace identities required")
        print(json.dumps(inside(args.inside, *args.parent_namespaces)))
    else:
        witness(args.output, args.armed_owner)

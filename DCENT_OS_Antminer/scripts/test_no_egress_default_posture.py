#!/usr/bin/env python3
"""Default-posture no-egress proof: the real daemon, isolated, dials nothing.

Runs the real `dcentrald` cold-idle surface (no pool configured, explicit pause or armed intent,
loopback-only API binds) inside the proven chroot + private-namespace fixture
(the same discipline as `test_software_closeout_integration.py`), under
`strace -f -e trace=%network`, and asserts the syscall trace contains ZERO
non-loopback IP connect/send attempts. This is the CI-side proof behind the
published falsification recipe in
`DCENT_OS_Antminer/tools/trust/docs/NO_TELEMETRY_STATEMENT.md` §3 and the
axis-6 gap-closer "promote the no-egress falsification test into CI"
(`docs/superiority/2026-10-12-axis-matrix.md` §4).

Why the assertion is on the SYSCALL TRACE, not on connectivity: the network
namespace starts with only a DOWN loopback device, so an egress attempt could
never succeed anyway. Parsing `strace` output instead proves the stronger
claim — the daemon never even TRIED — and a regression that adds any outbound
dial (telemetry, update check, "phone home") fails this gate even though it
would also fail at runtime. Netlink and AF_UNIX sockets are kernel-/host-local
and are not IP egress; loopback (127.0.0.1 / ::1) is the documented local
control surface and is expected.

Tier decision (why this is the comprehensive nightly tier, not the blocking
battery): the gate needs (a) a built `dcentrald` binary — the offline cargo
build takes minutes on the reference host, and the blocking tier's ten-minute
serial budget is already marginal (root , "Still open on this
host"); and (b) root-equivalent namespace + mount + chroot privileges plus
`strace`. It IS hermetic (private mount/net/pid namespaces, disposable
/var/tmp fixture, PID 1 teardown) and the per-run wall time after the build is
small, so it runs in the comprehensive tier next to
`test_software_closeout_integration.sh`, which shares the same build and
fixture discipline (`DCENT_OS_Antminer/scripts/test_nightly_gates.sh`).

Requires Linux, root (or the wrapper's `unshare --user --map-root-user`),
unshare/mount/strace, and an already built daemon. Only a disposable copy of
the daemon is executed.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

PROJECT = Path(__file__).resolve().parents[1]
DAEMON = Path("/usr/local/bin/dcentrald")
LOG = Path("/run/noegress.log")
TRACE = Path("/run/noegress.strace")
READINESS = "Initial idle: save a pool and enable mining"
# Syscalls that can carry an IP datagram or connection attempt to a
# destination. `socket`/`bind`/`listen`/`accept` are excluded: they cannot
# egress by themselves, and loopback listeners are the documented surface.
EGRESS_SYSCALLS = ("connect(", "sendto(", "sendmsg(", "sendmmsg(", "send(")
ADDR_INET = re.compile(r'sin_addr=inet_addr\("([0-9.]+)"\)')
ADDR_INET6 = re.compile(r"sin6_addr=inet_pton\(AF_INET6, \"([0-9a-fA-F:.]+)\"\)")
FAMILY = re.compile(r"sa_family=(AF_\w+)")


def run(*arguments, **kwargs):
    result = subprocess.run(list(map(str, arguments)), capture_output=True,
                            text=True, timeout=30, **kwargs)
    if result.returncode:
        raise RuntimeError(f"{arguments!r} exited {result.returncode}: "
                           + result.stdout[-4000:] + result.stderr[-4000:])
    return result


def write(path: Path, content: str, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")
    path.chmod(mode)


def non_loopback_attempts(trace_text: str) -> list[str]:
    """Every egress-capable syscall line whose destination is a non-loopback IP.

    AF_NETLINK (interface enumeration) and AF_UNIX (local IPC) carry no IP
    datagram and are ignored. Loopback destinations are the local control
    surface and are ignored. Everything else — any public or LAN address, any
    port — is collected verbatim as a violation.
    """
    violations: list[str] = []
    for line in trace_text.splitlines():
        if not any(call in line for call in EGRESS_SYSCALLS):
            continue
        family = FAMILY.search(line)
        if family and family.group(1) not in ("AF_INET", "AF_INET6"):
            continue
        addresses = ADDR_INET.findall(line) + ADDR_INET6.findall(line)
        # A connect/sendto line with no parsed address cannot be shown to be
        # IP egress (e.g. a truncated argument); only penalize parsed ones.
        for address in addresses:
            if address in ("127.0.0.1", "::1"):
                continue
            violations.append(line.strip())
            break
    return violations


def inside(root: Path, parent_mount: int, soak: float):
    # Refuse before mounting unless unshare actually created the requested
    # namespaces. PID 1's exit tears down all fixture children on any failure.
    assert os.geteuid() == 0 and os.getpid() == 1
    assert os.stat("/proc/self/ns/mnt").st_ino != parent_mount
    assert soak >= 0
    # A private root provides every fixed production mountpoint even when the
    # host has no /data or /usr/libexec. Never mkdir a mountpoint on the host.
    run("mount", "--bind", root, root)
    for source in ("/bin", "/sbin", "/lib", "/lib64", "/usr/bin", "/usr/sbin",
                   "/usr/lib", "/usr/lib64"):
        if Path(source).is_dir():
            destination = root / source.lstrip("/")
            destination.mkdir(parents=True, exist_ok=True)
            run("mount", "--rbind", source, destination)
            mounts = [line.split()[4] for line in Path("/proc/self/mountinfo").read_text().splitlines()]
            for mounted in sorted((path for path in mounts if path == str(destination)
                                   or path.startswith(str(destination) + "/")),
                                  key=len, reverse=True):
                run("mount", "-o", "remount,bind,ro", mounted)
    run("mount", "--rbind", "/proc", root / "proc")

    # Only generic kernel devices are exposed in the private root.
    for name in ("null", "zero", "random", "urandom"):
        destination = root / "dev" / name
        destination.touch()
        run("mount", "--bind", "/dev/" + name, destination)
    for name, target in (("fd", "/proc/self/fd"), ("stdin", "/proc/self/fd/0"),
                         ("stdout", "/proc/self/fd/1"), ("stderr", "/proc/self/fd/2")):
        (root / "dev" / name).symlink_to(target)
    os.chroot(root)
    os.chdir("/")
    assert not Path("/dev/i2c-0").exists() and not Path("/dev/uio0").exists()
    assert not Path("/sys/class/gpio").exists()
    # The network namespace starts with only a down loopback device: even a
    # rogue dial could not succeed. The assertion is still made on the strace
    # below (the daemon must not even ATTEMPT it).
    assert len(Path("/proc/net/dev").read_text().splitlines()) == 3

    version = Path("/etc/dcentos-version").read_text().strip()
    assert version in run(DAEMON, "--version").stdout

    # Both idle fixtures use an empty primary, loopback-only API binds and
    # ephemeral ports, matching the closeout fixture. The
    # daemon's own stdout/stderr land in the fixture-local log; nothing is
    # piped to the parent, so nothing can block on a full pipe.
    with LOG.open("wb") as log_sink:
        daemon = subprocess.Popen(
            ["strace", "-f", "-e", "trace=%network", "-o", str(TRACE),
             str(DAEMON), "--serial-mining", "--config", "/etc/dcentrald.toml"],
            stdout=log_sink, stderr=subprocess.STDOUT, start_new_session=True,
        )
    try:
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            log = LOG.read_text(errors="replace") if LOG.exists() else ""
            if READINESS in log:
                break
            assert daemon.poll() is None, "daemon exited before cold idle: " + log[-8000:]
            time.sleep(0.05)
        else:
            raise AssertionError("real cold idle readiness timed out: " + log[-8000:])
        assert "PRESENT but INVALID" not in log and "<management-only-default:" not in log, (
            "daemon reached fallback instead of loading the tested config: " + log[-8000:])
        assert "/etc/dcentrald.toml" in log, "expected the tested config in the startup trace"
        # Post-readiness soak: the no-attempt claim must hold across steady
        # state, not only across boot.
        deadline = time.monotonic() + soak
        while time.monotonic() < deadline:
            assert daemon.poll() is None, "daemon died during soak: " + \
                LOG.read_text(errors="replace")[-8000:]
            time.sleep(0.1)
    finally:
        if daemon.poll() is None:
            os.killpg(daemon.pid, signal.SIGTERM)
            try:
                daemon.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(daemon.pid, signal.SIGKILL)
                daemon.communicate(timeout=5)
        time.sleep(0.2)  # let strace flush the trace file

    assert TRACE.is_file(), "strace produced no trace file"
    text = TRACE.read_text(errors="replace")
    # Negative control for the trace itself: %network must have captured
    # socket activity (socket/bind lines), otherwise "zero egress" could pass
    # on an empty (broken) trace.
    assert any(call in text for call in ("socket(", "bind(")), \
        "strace trace shows no socket activity at all — tracing was not live"
    violations = non_loopback_attempts(text)
    assert not violations, (
        f"{len(violations)} non-loopback egress attempt(s) by the default posture:\n  "
        + "\n  ".join(violations[:20])
    )
    print(f"default-posture no-egress passed: 0 non-loopback attempts across "
          f"{sum(text.count(call) for call in EGRESS_SYSCALLS)} egress-capable syscall lines")


class NoEgressDefaultPosture(unittest.TestCase):
    daemon_path: Path

    def test_default_posture_makes_zero_non_loopback_attempts(self):
        self.check_posture(False)

    def test_enabled_with_blank_primary_makes_zero_non_loopback_attempts(self):
        self.check_posture(True)

    def check_posture(self, enabled):
        self.assertEqual(sys.platform, "linux", "fixture requires Linux namespaces")
        self.assertEqual(os.geteuid(), 0, "fixture requires root in the isolated Linux test environment")
        for tool in ("unshare", "mount", "strace"):
            self.assertIsNotNone(shutil.which(tool), f"missing mandatory fixture tool: {tool}")
        original = self.daemon_path.resolve(strict=True)
        before = original.stat()
        with tempfile.TemporaryDirectory(prefix="dcent-noegress-", dir="/var/tmp") as temporary:
            root = Path(temporary)
            for name in ("etc", "data", "run", "tmp", "usr/local/bin", "sys", "dev", "proc"):
                (root / name).mkdir(parents=True)
            # Debian's /usr/bin/awk resolves through /etc/alternatives. Keep
            # that executable link available after hiding the host /etc.
            (root / "etc/alternatives").mkdir()
            (root / "etc/alternatives/awk").symlink_to(Path("/usr/bin/awk").resolve(strict=True))
            daemon = root / "usr/local/bin/dcentrald"
            shutil.copyfile(original, daemon)
            daemon.chmod(0o700)
            workspace = (PROJECT / "dcentrald/Cargo.toml").read_text()
            version = re.search(r'^version = "([^"]+)"$', workspace, re.MULTILINE).group(1)
            for name, value in (("board_target", "am3-s21"), ("platform", "am3-aml-s21"), ("rail_gpio", "437")):
                write(root / "etc/dcentos" / name, value + "\n", 0o644)
            write(root / "etc/dcentos-version", version + "\n", 0o644)
            # Exercise both a deliberate pause and the enabled factory posture.
            write(root / "etc/dcentrald.toml", f'''[general]
log_level = "info"
[pool]
url = ""
worker = ""
password = "x"
[mining]
enabled = {str(enabled).lower()}
passthrough = false
model = "s21"
serial_chip_type = "BM1368"
[api]
http_bind = "127.0.0.1"
http_port = 0
cgminer_port = 0
cgminer_bind_lan = false
''')
            # Where the daemon's own log lines land inside the fixture.
            write(root / "run/noegress.log", "", 0o600)
            environment = {key: value for key, value in os.environ.items()
                           if not key.startswith(("DCENT", "S19K", "RUST_LOG"))}
            environment.update(TMPDIR="/tmp", LC_ALL="C")
            command = ["unshare", "--mount", "--net", "--pid", "--fork", "--mount-proc",
                       "--kill-child=KILL", "--propagation", "private", sys.executable,
                       str(Path(__file__).resolve()), "--inside", str(root),
                       "--parent-mount", str(os.stat("/proc/self/ns/mnt").st_ino),
                       "--soak", str(float(os.environ.get("DCENT_NOEGRESS_SOAK", "10")))]
            result = subprocess.run(command, capture_output=True, text=True, timeout=120, env=environment)
            self.assertEqual(result.returncode, 0, result.stdout[-8000:] + result.stderr[-8000:])
        after = original.stat()
        self.assertEqual((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns),
                         (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--daemon", type=Path)
    parser.add_argument("--soak", type=float, default=10.0)
    parser.add_argument("--inside", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--parent-mount", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.inside is not None:
        inside(args.inside, args.parent_mount, args.soak)
    else:
        if args.daemon is None:
            parser.error("--daemon must name an already built production daemon")
        NoEgressDefaultPosture.daemon_path = args.daemon
        result = unittest.TextTestRunner(verbosity=2).run(
            unittest.defaultTestLoader.loadTestsFromTestCase(NoEgressDefaultPosture))
        raise SystemExit(0 if result.wasSuccessful() else 1)

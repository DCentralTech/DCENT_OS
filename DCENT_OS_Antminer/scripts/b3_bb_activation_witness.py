#!/usr/bin/env python3
"""WP-03 offline component witness for installed BB blank boot and authenticated saves.

Run through release_root.sh. Each case gets the real launcher, default-feature
native daemon, real session helpers, a private supported /data and a fresh PID,
mount and network namespace. Only its own loopback serves HTTP. The namespace
exposes regular-file prestart GPIO/PWM and no hardware. A same-owner self-exec
and subsequent refusal are a component result; the full mining gate stays open.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import subprocess
import tempfile
import time
import tomllib

PROJECT = Path(__file__).resolve().parents[1]
BOARD = PROJECT / "br2_external_dcentos/board"
EXACT = BOARD / "beaglebone/am3-bb-s19jpro/rootfs-overlay/etc"
HELPERS = BOARD / "common/rootfs-overlay/usr/libexec/dcentos"
S82 = "/etc/init.d/S82dcentrald"
DAEMON = "/usr/local/bin/dcentrald"
CASE = Path("/case")
STATE = Path("/data/dcent")
CHILD = Path("/run/dcentrald-child.pid")
CONFIG = Path("/data/dcentrald.toml")
LOG = Path("/run/b3-activation.log")
JOURNAL = Path("/run/b3-prestart-writes")
URL = "stratum+tcp://pool.fixture.invalid:3333"
CASES = ("wizard", "ordinary", "incomplete-wizard", "paused", "restart-pending", "write-failure", "stale-latch")
NAMESPACES = ("mnt", "pid", "net")


class WitnessError(RuntimeError):
    """Safe, bounded reason for the public receipt."""


def require(condition, message):
    if not condition:
        raise WitnessError(message)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def run(command, *, env=None, timeout=30):
    return subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, env=env, timeout=timeout).returncode


def ns_ids():
    return [os.stat(f"/proc/self/ns/{name}").st_ino for name in NAMESPACES]


def identity():
    # The private latch also publishes session and boot identifiers. Neither
    # leaves the namespace. Get the independently observed start time from proc.
    pid, start = CHILD.read_text().split()[:2]
    proc = Path("/proc", pid)
    observed = (proc / "stat").read_text().rsplit(") ", 1)[1].split()[19]
    require(start == observed and (proc / "exe").samefile(DAEMON), "daemon identity differs from latch")
    args = (proc / "cmdline").read_bytes().split(b"\0")
    require(b"--am3-bb-mining" in args, "native BB argument missing")
    option = args.index(b"--config")
    return int(pid), int(observed), args[option + 1].decode()


def pool_selection():
    document = tomllib.loads(CONFIG.read_text()) if CONFIG.exists() else {}
    pool = document.get("pool", {})
    return pool.get("url", ""), pool.get("worker", ""), pool.get("owner_selected", False)


def pause_in_idle(initial, events, label):
    until = time.monotonic() + 3.2  # the production waiter polls every second
    while time.monotonic() < until:
        require(identity() == initial, f"{label}: unexpected process or config change")
        time.sleep(0.1)
    events.append({"event": label, "elapsed_min_ms": 3200})


class ExecObserver:
    """Count kernel exec results and reboot attempts during the save window."""

    FILTER = ["-ff", "-qq", "-e", "trace=execve,execveat,reboot", "-e", "signal=none",
              "-e", "raw=execve,execveat,reboot"]

    def __init__(self, pid, prefix):
        self.pid = pid
        self.prefix = prefix
        self.tracer = None

    def attach(self):
        self.tracer = subprocess.Popen(
            ["strace", *self.FILTER, "-o", str(self.prefix), "-p", str(self.pid)],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and self.tracer.poll() is None:
            statuses = []
            for task in Path("/proc", str(self.pid), "task").glob("*/status"):
                try:
                    match = re.search(r"^TracerPid:\s*(\d+)$", task.read_text(), re.MULTILINE)
                except FileNotFoundError:
                    continue
                statuses.append(match is not None and int(match[1]) == self.tracer.pid)
            if statuses and all(statuses):
                return
            time.sleep(0.02)
        raise WitnessError("syscall observer did not attach to the supervision fixture")

    def close(self):
        if self.tracer is not None and self.tracer.poll() is None:
            self.tracer.terminate()
            try:
                self.tracer.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.tracer.kill()
                self.tracer.wait()
                raise WitnessError("syscall observer did not detach cleanly")

    def observed(self):
        self.close()
        files = sorted(self.prefix.parent.glob(self.prefix.name + ".*"))
        leader_file = self.prefix.with_name(self.prefix.name + "." + str(self.pid))
        require(leader_file in files, "supervised PID omitted from syscall observation")
        leader = others = reboot = 0
        for path in files:
            unfinished = False
            for line in path.read_text().splitlines():
                if line.startswith("reboot("):
                    reboot += 1
                if re.match(r"^(?:execve(?:at)?\(|<\.\.\. execve(?:at)? resumed>)", line):
                    if line.endswith("<unfinished ...>"):
                        require(not unfinished, "overlapping syscall records")
                        unfinished = True
                        continue
                    if line.startswith("<..."):
                        require(unfinished, "exec result without its syscall entry")
                        unfinished = False
                    result = re.search(r"\s=\s+(0x[0-9a-f]+|-?\d+)\b", line)
                    require(result is not None, "incomplete exec observation")
                    if int(result[1], 0) == 0:
                        if path == leader_file:
                            leader += 1
                        else:
                            others += 1
            require(not unfinished, "trace ended before the exec result")
        return {"leader_successful_execs": leader, "other_successful_execs": others,
                "reboot_syscall_attempts": reboot}

    def check(self, expected, events):
        require(self.tracer is not None and self.tracer.poll() is None,
                "syscall observer exited before the end of the save window")
        data = self.observed()
        events.append({"event": "save-window-syscalls", "pid": self.pid, **data})
        require(data["leader_successful_execs"] == expected, "unexpected number of supervised execs")
        require(data["reboot_syscall_attempts"] == 0, "a reboot syscall was attempted")
        require(Path("/proc", str(self.pid), "exe").samefile(DAEMON),
                "supervised executable disappeared when its observer detached")


class LocalApi:
    def __init__(self, events):
        self.events = events
        self.session = None

    def call(self, path, body=None, *, post=False, authenticated=True, expected=(200,)):
        # No proxy/environment discovery or host interfaces. Never log headers,
        # bodies, session material, auth files, or raw daemon stdout.
        headers = {"Content-Type": "application/json"}
        if authenticated and self.session:
            headers["Authorization"] = "Bearer " + self.session
        conn = http.client.HTTPConnection("127.0.0.1", 8080, timeout=10)
        method = "POST" if post else "GET"
        try:
            conn.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers)
            result = conn.getresponse()
            raw = result.read(1024 * 1024 + 1)
            self.events.append({"method": method, "path": path, "http_status": result.status})
            require(result.status in expected, f"{method} {path} returned {result.status}")
            require(len(raw) <= 1024 * 1024, "response exceeded fixture bound")
            return json.loads(raw) if result.status < 400 else {}
        finally:
            conn.close()

    def ready(self, path, *, seconds=10):
        # A newly spawned listener may still be binding its private socket
        # when the supervisor publishes the child or the old process execs.
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            try:
                return self.call(path)
            except (ConnectionRefusedError, http.client.RemoteDisconnected):
                time.sleep(0.05)
        raise WitnessError(f"listener readiness timed out for {path}")

    def register_fixture_owner(self):
        # Generated only when this orchestrator fixture runs, never from a
        # release credential or file. The production API handles its own state.
        result = self.call("/api/auth/setup", {"password": secrets.token_urlsafe(32)}, post=True)
        self.session = result.get("session_token")
        require(isinstance(self.session, str) and bool(self.session), "owner setup did not issue a session")


def inside(case, parent_ns, events, cleanup):
    require(os.geteuid() == 0 and all(old != new for old, new in zip(parent_ns, ns_ids(), strict=True)),
            "distinct root mount/PID/network namespaces required")
    require(Path(__file__).resolve() == Path("/run/witness.py") and (CASE / "data").samefile("/data"),
            "private witness root required")
    require([name for _, name in socket.if_nameindex()] == ["lo"], "unexpected network interface")
    for name in ("mem", "mtd0", "watchdog", "watchdog0", "i2c-0", "i2c-1", "ttyS1", "uio0"):
        require(not Path("/dev", name).exists(), "a hardware endpoint is exposed")
    require(not Path("/sys/class/gpio").exists() and not list(Path("/data").iterdir()), "fixture not blank")
    require(run(["ip", "link", "set", "dev", "lo", "up"]) == 0, "private loopback setup failed")
    env = {
        "PATH": "/usr/bin:/usr/sbin:/bin:/sbin", "DCENT_TEST_ONLY_SYSFS_ROOTS": "1",
        "DCENT_TEST_PLATFORM": "beaglebone", "DCENT_TEST_BOARD_TARGET": "am3-bb-s19jpro",
        "DCENT_TEST_RELEASE_MARKER": "/etc/dcentos/release-image",
        "DCENT_TEST_GPIO_SYSFS_ROOT": "/case/gpio", "DCENT_TEST_PWM_SYSFS_ROOT": "/case/pwm",
        "DCENT_TEST_LOGFILE": str(LOG), "DCENT_TEST_WRITE_JOURNAL": str(JOURNAL),
    }
    if case == "stale-latch":
        prepare = ["/bin/sh", "/usr/libexec/dcentos/dcentrald-session-latch.sh", "prepare"]
        require(run(prepare, env=env) == 0, "initial durable session preparation failed")
        require((STATE / "dcentrald-hardware-session.unresolved").is_file(),
                "fixture's unclosed session was not durable")
        blocked = subprocess.run(["/bin/sh", S82, "start"], stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, timeout=40)
        require(blocked.returncode == 1 and b"Hardware-session admission is blocked" in blocked.stdout,
                "stale session did not block the installed launcher at admission")
        require((STATE / "dcentrald-hardware-session.crash-latched").is_file() and not CHILD.exists(),
                "stale launch did not retain a crash latch without a child")
        require((CASE / "gpio/gpio65/value").read_text().strip() == "0" and run(prepare, env=env) != 0,
                "stale session failed to retain the cut and re-admission fence")
        events.append({"event":"stale-session-refused", "launcher_rc":blocked.returncode,
                       "crash_latch":True, "published_child":False, "fixture_gpio65":"0"})
        return {"component":"passed", "mining_owner":"crash-latched", "evidence_class":"S", "events":events}
    rc = run(["/bin/sh", S82, "start"], env=env, timeout=40)
    events.append({"event": "installed-s82-start", "rc": rc})
    require(rc == 0, "installed launcher refused or failed to start the native daemon")
    initial = identity()
    require(initial[2] == "/etc/dcentrald.toml", "blank boot selected a different config")
    require((STATE.stat().st_uid, stat.S_IMODE(STATE.stat().st_mode)) == (0, 0o700), "latch backing is not private")
    require((STATE / "dcentrald-hardware-session.unresolved").is_file(), "durable prepared session missing")
    initial_gpio = JOURNAL.read_bytes()
    require(b"gpio65/direction=low" in initial_gpio, "qualified GPIO65 low missing during prestart")
    for pin in (59, 65):
        require((CASE / "gpio" / f"gpio{pin}" / "value").read_text().strip() == "0", "prestart rail not cut")
    events.append({"event":"factory-owner", "pid": initial[0], "start_ticks":initial[1], "config":initial[2]})
    duplicate = subprocess.run(["/bin/sh", S82, "start"], stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, timeout=10)
    require(duplicate.returncode == 1 and b"Refusing a second dcentrald owner" in duplicate.stdout,
            "second installed launch did not refuse the existing native owner")
    require(identity() == initial and JOURNAL.read_bytes() == initial_gpio,
            "duplicate launch changed the supervised child or journal")
    events.append({"event":"second-owner-refused", "launcher_rc":duplicate.returncode})
    api = LocalApi(events)
    setup = api.ready("/api/setup/status")
    require(setup.get("needs_setup") is True and setup.get("pool_activation_without_reboot") is True,
            "initial BB setup API or activation capability missing")
    require(pool_selection() == ("", "", False), "factory boot published an owner pool")
    def watch(pid, label):
        observer = ExecObserver(pid, Path("/run", "b3-exec-" + label))
        cleanup.callback(observer.close)
        observer.attach()
        return observer

    observer = watch(initial[0], "initial")
    api.register_fixture_owner()
    api.call("/api/pools", {"pools": []}, post=True, authenticated=False, expected=(401, 403))
    config = api.call("/api/config")
    require(config.get("initial_idle_activation_available") is True, "API is not the real cold waiter")
    selected = {"url": URL, "worker": "b3-fixture"}
    if case in ("incomplete-wizard", "restart-pending"):
        staged = api.call("/api/setup/step5-pool", selected, post=True)
        require(staged.get("persisted") is True, "incomplete-wizard stage failed")
        api.call("/api/setup/complete?confirm_pool=true", post=True, expected=(400,))
        require(pool_selection() == (URL, "b3-fixture", False), "unsuccessful completion committed the pool")
        pause_in_idle(initial, events, "failed-completion-held-in-idle")
        if case == "restart-pending":
            observer.check(0, events)
            stopped = run(["/bin/sh", S82, "stop"], env=env, timeout=40)
            require(stopped == 0 and not Path("/proc", str(initial[0])).exists(),
                    "supervised daemon did not stop cleanly")
            restarted = run(["/bin/sh", S82, "start"], env=env, timeout=40)
            require(restarted == 0, "installed restart refused")
            fresh = identity()
            require(fresh[:2] != initial[:2] and fresh[2] == str(CONFIG),
                    "fresh supervised daemon did not read the persisted staged config")
            fresh_observer = watch(fresh[0], "restarted")
            require(api.ready("/api/config").get("initial_idle_activation_available") is True,
                    "restarted daemon omitted its initial idle waiter")
            cold_journal = JOURNAL.read_bytes()
            pause_in_idle(fresh, events, "incomplete-commissioning-across-restart")
            require(pool_selection() == (URL, "b3-fixture", False),
                    "restart promoted the staged primary")
            require(JOURNAL.read_bytes() == cold_journal, "prestart journal changed after restart")
            fresh_observer.check(0, events)
            events.append({"event": "fresh-idle-with-uncommitted-primary", "pid": fresh[0],
                           "start_ticks": fresh[1], "prior_pid": initial[0], "prior_start_ticks": initial[1]})
            return {"component":"passed", "mining_owner":"awaiting-commissioning",
                    "evidence_class":"S", "events":events}
    api.call("/api/setup/step1-safety", post=True)
    api.call("/api/setup/step2-circuit", {"source": "grid", "voltage": 120, "amperage": 15}, post=True)
    api.call("/api/setup/step4-mode", {"mode":"home"}, post=True)
    if case in ("wizard", "incomplete-wizard"):
        if case == "wizard":
            saved = api.call("/api/setup/step5-pool", selected, post=True)
            require(saved.get("persisted") is True and pool_selection() == (URL, "b3-fixture", False),
                    "wizard selection did not persist as uncommitted")
            pause_in_idle(initial, events, "staged-primary-held-in-idle")
        result = api.call("/api/setup/complete?confirm_pool=true", post=True)
        require(result.get("pool_selection_confirmed") is True, "wizard did not commit its staged selection")
    else:
        result = api.call("/api/setup/complete?confirm_pool=false", post=True)
        require(result.get("pool_selection_confirmed") is False and pool_selection() == ("", "", False),
                "skipping setup published a primary")
        pause_in_idle(initial, events, "skip-held-in-idle")
        if case == "paused":
            api.call("/api/config", {"mining": {"enabled":False}}, post=True)
        if case == "write-failure":
            # Only in this private persistent mount. A directory cannot be
            # atomically replaced by the pending-marker file. A writable mode
            # bit is insufficient fault injection when the daemon runs as root.
            marker = CONFIG.parent / ".dcentrald-bb-pool-save-pending"
            before = CONFIG.read_bytes() if CONFIG.exists() else None
            marker.mkdir(mode=0o700)
            try:
                api.call("/api/pools", {"pools":[selected]}, post=True, expected=(500,))
                require((CONFIG.read_bytes() if CONFIG.exists() else None) == before,
                        "failed pool transaction changed the config")
                pause_in_idle(initial, events, "failed-pool-commit-held-in-idle")
                require(JOURNAL.read_bytes() == initial_gpio, "prestart journal changed after failed save")
                require(api.call("/api/config").get("initial_idle_activation_available") is True,
                        "failed pool save retired the waiter")
            finally:
                marker.rmdir()
        api.call("/api/pools", {"pools":[selected]}, post=True)
    require(pool_selection() == (URL, "b3-fixture", True), "durable confirmed owner pool missing")
    enabled = tomllib.loads(CONFIG.read_text())["mining"]["enabled"]
    if case == "paused":
        require(enabled is False, "ordinary save erased the explicit pause")
        pause_in_idle(initial, events, "paused-primary-held-in-idle")
        require(JOURNAL.read_bytes() == initial_gpio, "prestart journal changed on paused save")
        require(api.call("/api/config").get("initial_idle_activation_available") is True, "paused waiter retired")
        observer.check(0, events)
        return {"component":"passed", "mining_owner":"paused", "evidence_class":"S", "events":events}
    require(enabled is True, "durable posture disabled")
    events.append({"event":"confirmed-primary-on-disk"})
    deadline = time.monotonic() + 18
    while time.monotonic() < deadline:
        current = identity()
        require(current[:2] == initial[:2], "latch child identity changed after pool save")
        if current[2] == str(CONFIG):
            break
        time.sleep(0.025)
    else:
        raise WitnessError("same-owner transition to persistent config timed out")
    events.append({"event":"same-pid-persistent-config", "pid": current[0], "start_ticks":current[1]})
    # The real x86 procfs may have no /proc/device-tree. Both this earlier
    # refusal and the later unavailable-watchdog refusal park this owner.
    while time.monotonic() < deadline:
        log = LOG.read_text(errors="replace") if LOG.exists() else ""
        if "am3-bb-watchdog-admission" in log and "Entering AM335x BB mining mode" in log:
            break
        time.sleep(0.1)
    else:
        raise WitnessError("fresh native BB admission/observer disposition missing")
    require(JOURNAL.read_bytes() == initial_gpio, "launcher wrote GPIO/PWM after cold admission")
    require(api.ready("/api/config").get("initial_idle_activation_available") is False, "old idle API remained active")
    require(identity() == current, "parked observer lost its supervised process")
    observer.check(1, events)
    events.append({"event":"fresh-bb-admission-refused", "recording_watchdog_available":False,
                   "kernel_bb_device_tree_available":Path("/proc/device-tree/model").is_file()})
    return {"component":"passed", "mining_owner":"blocked", "evidence_class":"S", "events":events}


def outer(args):
    # Reuse the B3-07 ordinary-file bank and fan topology, never its inert owner.
    fixture_path = PROJECT / "scripts/b3_bb_owner_exit_witness.py"
    module = importlib.util.spec_from_file_location("b3_owner_exit_fixture", fixture_path)
    require(module is not None and module.loader is not None, "B3-07 fixture source unavailable")
    exit_fixture = importlib.util.module_from_spec(module)
    module.loader.exec_module(exit_fixture)
    daemon = args.daemon.resolve(strict=True)
    require(os.geteuid() == 0 and daemon.is_file() and os.access(daemon, os.X_OK), "WP-03 root/native daemon required")
    require(not args.output.exists(), "receipt output exists")
    inputs = {
        DAEMON: daemon, S82: EXACT / "init.d/S82dcentrald",
        "/etc/dcentrald.toml": EXACT / "dcentrald.toml",
        "/etc/dcentrald.management-only.toml": EXACT / "dcentrald.management-only.toml",
        "/etc/dcentos/board_targets/am3-bb-s19jpro.toml": PROJECT / "etc/board_target/am3-bb-s19jpro.toml",
        "/usr/libexec/dcentos/dcentrald-process-identity.sh": HELPERS / "dcentrald-process-identity.sh",
        "/usr/libexec/dcentos/dcentrald-session-latch.sh": HELPERS / "dcentrald-session-latch.sh",
    }
    summary = {"evidence_class":"S", "cases":{}, "input_sha256":{k:sha(p) for k,p in inputs.items()},
               "harness_sha256":sha(Path(__file__)), "prestart_fixture_sha256":sha(Path(exit_fixture.__file__)),
               "full_mining_gate":"blocked: namespace omits physical hardware and a recording BB watchdog/bus"}
    summary["checkout_head"] = subprocess.check_output(
        ["git", "-C", str(PROJECT), "rev-parse", "HEAD"], text=True, timeout=10
    ).strip()
    with tempfile.TemporaryDirectory(prefix="b3-bb-activation-", dir="/var/tmp") as tmp:
        work = Path(tmp)
        helper = work / "deploy-lock"
        require(run(["cc", "-std=c11", "-O2", str(exit_fixture.SOURCE_HELPER), "-o", str(helper)]) == 0,
                "parent-death helper compile failed")
        inputs["/usr/libexec/dcentos/dcentos-deploy-lock"] = helper
        summary["input_sha256"]["/usr/libexec/dcentos/dcentos-deploy-lock"] = sha(helper)
        summary["helper_source_sha256"] = sha(exit_fixture.SOURCE_HELPER)
        for case in CASES:
            private = work / case
            exit_fixture.create_fixture(private, "confirmed-off")
            (private / "board_target").write_text("am3-bb-s19jpro\n")
            (private / "platform").write_text("beaglebone\n")
            (private / "release-image").touch()
            cmd = ["bwrap","--unshare-all","--die-with-parent","--new-session","--cap-add","CAP_NET_ADMIN",
                   "--cap-add", "CAP_SYS_PTRACE",
                   "--proc","/proc","--dev","/dev","--tmpfs","/run","--tmpfs","/tmp","--dir","/var",
                   "--symlink","/run","/var/run","--dir","/sys","--symlink","usr/bin","/bin","--symlink","usr/sbin","/sbin"]
            for directory in ("/usr/bin","/usr/sbin","/usr/lib","/lib","/lib64"):
                if Path(directory).is_dir():
                    cmd.extend(["--ro-bind",directory,directory])
            for target, src in inputs.items():
                cmd.extend(["--ro-bind",str(src),target])
            for name in ("board_target","platform","release-image"):
                cmd.extend(["--ro-bind",str(private/name),"/etc/dcentos/"+name])
            cmd.extend(["--ro-bind",str(Path("/usr/bin/awk").resolve()),"/etc/alternatives/awk",
                        "--bind",str(private),"/case","--bind",str(private/"data"),"/data",
                        "--ro-bind",str(Path(__file__).resolve()),"/run/witness.py",
                        "--clearenv","--setenv","PATH","/usr/bin:/usr/sbin:/bin:/sbin",
                        "/usr/bin/python3","-I","/run/witness.py","--inside",case,*map(str, ns_ids())])
            try:
                result = subprocess.run(cmd, capture_output=True, timeout=90)
                report = json.loads(result.stdout) if result.stdout else {}
                if result.returncode and not report:
                    report = {"component":"failed","reason":f"namespace setup rc={result.returncode}","events":[]}
            except (subprocess.TimeoutExpired, ValueError, FileNotFoundError) as exc:
                report = {"component":"failed","reason":type(exc).__name__,"events":[]}
            summary["cases"][case] = report
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x") as output:
        json.dump(summary, output, indent=2)
        output.write("\n")
    if any(row.get("component") != "passed" for row in summary["cases"].values()):
        return 1
    return 0 if args.through_save else 3


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--daemon", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--through-save", action="store_true", help="exit 0 for the save-only component")
    parser.add_argument("--inside", choices=CASES, help=argparse.SUPPRESS)
    parser.add_argument("parent_ns", nargs="*", type=int)
    options = parser.parse_args()
    if options.inside:
        rows = []
        try:
            with ExitStack() as cleanup:
                report = inside(options.inside, options.parent_ns, rows, cleanup)
        except Exception as error:
            # Exceptions from Python dependencies or payloads may contain
            # session material. Only our own bounded, controlled reasons leave.
            report = {"component":"failed","reason":str(error) if isinstance(error, WitnessError)
                      else type(error).__name__, "events":rows}
        print(json.dumps(report))
        raise SystemExit(0 if report["component"] == "passed" else 1)
    if not options.daemon or not options.output:
        parser.error("--daemon and --output required")
    raise SystemExit(outer(options))

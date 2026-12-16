#!/usr/bin/env python3
"""Send TERM only to the real session supervisor, around child publication."""

import os
from pathlib import Path
import shlex
import signal
import subprocess
import sys
import tempfile
import time
import unittest

BR2 = Path(__file__).resolve().parents[1] / "br2_external_dcentos"
LATCH = BR2 / "board/common/rootfs-overlay/usr/libexec/dcentos/dcentrald-session-latch.sh"
DEPLOY_LOCK = BR2 / "packages/dcentos-deploy-lock/src/dcentos-deploy-lock.c"
SUPPLIED_HELPER = None
FIXTURE_ENV = {"PATH": "/usr/bin:/bin"}


class SupervisorTermTest(unittest.TestCase):
    def test_shutdown_marker_closes_prepared_admission(self):
        with tempfile.TemporaryDirectory(prefix="pid1-admission-") as scratch:
            root = Path(scratch)
            script, safety = self.make_fixture(root, "")
            def run(*args):
                return subprocess.run(
                    ["/bin/sh", str(script), *args], cwd=root, env=FIXTURE_ENV,
                    capture_output=True, text=True, timeout=3,
                )

            (root / "dcentos-pid1-shutdown.previous-boot").touch()
            prepared = run("prepare")
            self.assertEqual(prepared.returncode, 0, prepared.stderr)
            token = prepared.stdout.strip()
            boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            (root / f"dcentos-pid1-shutdown.{boot}").touch()
            refused = run("supervise", token, str(safety), "log", "identity", "expected",
                          "/bin/sh", "-c", ": > launched")
            self.assertFalse((root / "launched").exists(), "daemon launched after PID 1 shutdown")
            self.assertNotEqual(refused.returncode, 0)
            self.assertFalse((root / "identity").exists())
            self.assertFalse((root / "cuts").exists())
            self.assertNotEqual(run("prepare").returncode, 0, "new admission during shutdown")

    @staticmethod
    def exit_status(process):
        # Keep the fixture's process-group ID reserved until final cleanup.
        info = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        if info is None:
            return None
        return info.si_status if info.si_code == os.CLD_EXITED else -info.si_status

    def wait_for_exit(self, process):
        deadline = time.monotonic() + 3
        while (status := self.exit_status(process)) is None:
            self.assertLess(time.monotonic(), deadline, "fixture process did not exit")
            time.sleep(0.01)
        return status

    def wait_for_file(self, file, process, *, populated=False):
        deadline = time.monotonic() + 3
        while not file.exists() or (populated and not file.stat().st_size):
            self.assertIsNone(self.exit_status(process), f"supervisor exited before {file.name}")
            self.assertLess(time.monotonic(), deadline, f"missing {file.name}")
            time.sleep(0.01)

    def make_fixture(self, root, helper):
        # Anchor fixture paths in this subprocess's private working directory.
        # Stub only backing/ownership/sync and hold the existing boot-id read.
        source = LATCH.read_text()
        for old, new in (
            ("PERSISTENCE_PATH=/data", 'PERSISTENCE_PATH="$PWD/data"'),
            ("STATE_DIR=/data/dcent", 'STATE_DIR="$PWD/data/dcent"'),
            ("MOUNTS_FILE=/proc/mounts", 'MOUNTS_FILE="$PWD/mounts"'),
            ("UPDATE_LOCK_DIR=/run/dcentos-sysupgrade.lock", 'UPDATE_LOCK_DIR="$PWD/update-lock"'),
            ("PARENT_DEATH_HELPER=/usr/libexec/dcentos/dcentos-deploy-lock",
             "PARENT_DEATH_HELPER=" + shlex.quote(str(helper))),
        ):
            if old + "\n" not in source:
                raise RuntimeError(f"missing private-fixture binding for {old}")
            source = source.replace(old + "\n", new + "\n", 1)
        # This directory is used only by revisions with token-bound cancellation.
        source = source.replace("START_SIGNAL_DIR=/var/run\n", 'START_SIGNAL_DIR="$PWD"\n', 1)
        shims = """
sync() { :; }
chown() { [ "$1" = 0:0 ] && [ "$2" = "$PWD/data/dcent" ]; }
cat() {
    if [ "$1" = /proc/sys/kernel/random/boot_id ] && [ -n "${CHILD_PID:-}" ] && [ -f hold ]; then
        : > before-publication
        while [ -f hold ]; do sleep 0.02; done
    fi
    /bin/cat "$@"
}
"""
        script = root / "supervisor.sh"
        script.write_text(source.replace("log() {", shims + "\nlog() {", 1))
        (root / "mounts").write_text(f"ubi0:rootfs_data {root}/data ubifs rw 0 0\n")
        safety = root / "safety"
        safety.write_text('#!/bin/sh\n[ "$1" = safety ] && [ -f completed ] || exit 1\necho safety >> cuts\n')
        safety.chmod(0o700)
        return script, safety

    def run_case(self, root, shell, before_publication, helper):
        script, safety = self.make_fixture(root, helper)
        invoke = [*shell, str(script)]
        token = subprocess.check_output([*invoke, "prepare"], cwd=root, env=FIXTURE_ENV, timeout=3, text=True).strip()
        if before_publication:
            (root / "hold").touch()
        child = """
trap 'echo TERM >> signals
      while [ ! -e release ]; do sleep 0.02; done
      : > completed
      exit 23' TERM
: > ready
while :; do sleep 0.02; done
"""
        supervisor = subprocess.Popen(
            [*invoke, "supervise", token, str(safety), "log", "identity", "expected",
             "/bin/sh", "-c", child], cwd=root, env=FIXTURE_ENV, start_new_session=True,
        )
        try:
            self.wait_for_file(root / "ready", supervisor)
            self.wait_for_file(root / ("before-publication" if before_publication else "identity"),
                               supervisor, populated=not before_publication)
            if before_publication:
                self.assertFalse((root / "identity").exists())
            supervisor.send_signal(signal.SIGTERM)
            (root / "hold").unlink(missing_ok=True)
            self.wait_for_file(root / "signals", supervisor)
            self.wait_for_file(root / "identity", supervisor, populated=True)
            pid, ticks, published_token, boot = (root / "identity").read_text().split()
            self.assertEqual(published_token, token)
            supervisor.send_signal(signal.SIGTERM)
            self.assertFalse((root / "cuts").exists(), "safety ran beside a live child")
            (root / "release").touch()
            self.assertEqual(self.wait_for_exit(supervisor), 23)
            self.assertEqual((root / "signals").read_text().splitlines(), ["TERM"])
            self.assertEqual((root / "cuts").read_text().splitlines(), ["safety"])
            state = root / "data/dcent"
            marker = state / "dcentrald-hardware-session.crash-latched"
            self.assertIn(f"state=crash-latched:session-{token}-boot-{boot}-pid-{pid}"
                          f"-start-{ticks}-unexpected-exit-23", marker.read_text().splitlines())
            self.assertFalse((root / "identity").exists())
            self.assertFalse((state / "dcentrald-hardware-session.unresolved").exists())
            self.assertNotEqual(subprocess.run([*invoke, "prepare"], cwd=root, env=FIXTURE_ENV, timeout=3).returncode, 0)
        finally:
            try:
                os.killpg(supervisor.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            supervisor.wait(timeout=3)

    def run_admission_case(self, root, edge):
        script, safety = self.make_fixture(root, "")
        source = (BR2 / "board/zynq/rootfs-overlay/etc/init.d/S82dcentrald").read_text()
        # Replay the actual admission and synchronous-to-background handoff
        # stanzas. Exclude board I/O. These anchors exist on the release base.
        running = source.index("        RUNNING_PIDS=$(pidof dcentrald")
        prepare = source[running:source.index("        # W1.5 ", running)]
        launch = source.index('        set -- "$DAEMON" --config "$CONFIG"', running)
        handoff = source[launch:source.index("        ADMITTED_CHILD=", launch)]
        start_helper = LATCH.with_name("dcentrald-start-interruption.sh")
        prepare = prepare.replace("/usr/libexec/dcentos/dcentrald-start-interruption.sh",
                                  shlex.quote(str(start_helper)))
        daemon = root / "dcentrald"
        daemon.write_text("#!/bin/sh\ntrap ': > completed; exit 23' TERM\n"
                          ": > ready\nwhile :; do sleep 0.02; done\n")
        daemon.chmod(0o700)
        if edge == "prepublication":
            (root / "hold").touch()
        start_script = """
SESSION_LATCH_HELPER=$PWD/supervisor.sh
CHILD_PIDFILE=$PWD/identity
PIDFILE=$PWD/wrapper
SCRIPT=$PWD/safety
LOGFILE=$PWD/log
EXPECTFILE=$PWD/expected
DAEMON=$PWD/dcentrald
PROCESS_IDENTITY_AVAILABLE=1
pidof() { return 1; }
trap 'exit 1' 1 2 15
""" + prepare
        if edge != "prelaunch":
            start_script += handoff
        start_script += ": > stalled\nwhile :; do sleep 0.02; done\n"
        start = subprocess.Popen(["/bin/sh", "-c", start_script], cwd=root, env=FIXTURE_ENV,
                                 start_new_session=True, stdout=subprocess.DEVNULL)
        try:
            self.wait_for_file(root / "stalled", start)
            state = root / "data/dcent"
            current = state / "dcentrald-hardware-session.unresolved"
            token = next(row.removeprefix("session_token=") for row in current.read_text().splitlines()
                         if row.startswith("session_token="))
            if edge != "prelaunch":
                self.wait_for_file(root / "ready", start)
                self.wait_for_file(root / ("before-publication" if edge == "prepublication"
                                           else "identity"), start, populated=edge == "published")
            start.send_signal(signal.SIGTERM)
            self.wait_for_exit(start)
            (root / "hold").unlink(missing_ok=True)
            marker = state / "dcentrald-hardware-session.crash-latched"
            deadline = time.monotonic() + 4
            while not marker.exists() or current.exists() or (root / "identity").exists():
                self.assertLess(time.monotonic(), deadline,
                                f"interrupted_admission_retains_one_owner: {edge} disposition missing")
                time.sleep(0.02)
            self.assertIn("session_token=" + token, marker.read_text().splitlines())
            if edge == "prelaunch":
                self.assertFalse((root / "ready").exists())
                self.assertFalse((root / "cuts").exists())
                self.assertIn("state=crash-latched:interrupted-before-launch",
                              marker.read_text().splitlines())
            else:
                self.assertTrue((root / "completed").is_file())
                self.assertEqual((root / "cuts").read_text().splitlines(), ["safety"])
                self.assertIn("-unexpected-exit-23\n", marker.read_text())
            self.assertNotEqual(subprocess.run(["/bin/sh", str(script), "prepare"],
                                               cwd=root, env=FIXTURE_ENV, timeout=3).returncode, 0)
        finally:
            try:
                os.killpg(start.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            start.wait(timeout=3)

    def test_interrupted_admission_retains_one_owner(self):
        for edge in ["prelaunch", "prepublication", "published"]:
            with self.subTest(edge=edge), tempfile.TemporaryDirectory() as case:
                self.run_admission_case(Path(case), edge)

    def test_supervisor_term_forwards_and_classifies(self):
        with tempfile.TemporaryDirectory(prefix="session-term-") as directory:
            root = Path(directory)
            helper = SUPPLIED_HELPER or root / "deploy-lock"
            if SUPPLIED_HELPER is None:
                subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
                                "-DDCENTOS_DEPLOY_LOCK_TEST_ALLOW_NONROOT=1", "-o", str(helper), str(DEPLOY_LOCK)], check=True, timeout=30)
            with subprocess.Popen(["/bin/sleep", "30"]) as unrelated:
                try:
                    for shell in [["/bin/sh"], ["busybox", "sh"]]:
                        for before in [True, False]:
                            with self.subTest(shell=shell, before_publication=before):
                                with tempfile.TemporaryDirectory(dir=root) as case:
                                    self.run_case(Path(case), shell, before, helper)
                                self.assertIsNone(unrelated.poll(), "TERM reached an unrelated process")
                finally:
                    unrelated.terminate()


if __name__ == "__main__":
    check = SupervisorTermTest().test_supervisor_term_forwards_and_classifies
    labels = ["supervisor_term_forwards_and_classifies"]
    if len(sys.argv) == 3 and sys.argv[1] == "--parent-death-helper":
        SUPPLIED_HELPER = Path(sys.argv[2]).resolve(strict=True)
        labels.append("supervisor_term_preserves_pdeath_boundary")
    elif sys.argv[1:] == ["--admission-only"]:
        check = SupervisorTermTest().test_interrupted_admission_retains_one_owner
        labels = ["interrupted_admission_retains_one_owner"]
    elif len(sys.argv) != 1:
        sys.exit("expected --parent-death-helper PATH or --admission-only")
    # The plain release gate consumes check labels. Only an assertion earns
    # a named base red. Missing tools and fixture errors propagate separately.
    try:
        check()
    except AssertionError as error:
        print(error, file=sys.stderr)
        for label in labels:
            print(f"FAIL: {label}", file=sys.stderr)
        sys.exit(1)
    for label in labels:
        print(f"PASS: {label}")
    print("PASS")

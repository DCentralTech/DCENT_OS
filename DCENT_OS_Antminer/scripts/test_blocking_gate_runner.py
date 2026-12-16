#!/usr/bin/env python3
"""Behavioral fixtures for gate selection, failure propagation and Git hooks."""
import hashlib
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock


SCRIPTS = Path(__file__).resolve().parent
GATE = (SCRIPTS / "ci_offline_gates.sh").read_text(encoding="utf-8")
RUNNER = (SCRIPTS / "test_blocking_gates.sh").read_text(encoding="utf-8")


def checkout_lock(checkout_root):
    """The per-checkout heavy lock path every consumer must derive identically."""
    digest = hashlib.sha256(str(checkout_root).encode("utf-8")).hexdigest()[:16]
    return "/tmp/dcent-heavy.%s.lock" % digest
# The runner keeps one literal command line per suite in its roster heredoc
# ("<command> ## G=<group> L=<label>"); the scheduler executes each command
# verbatim and check_test_gate_reachability.py follows the same lines, so this
# parse failing means the roster contract itself broke.
ROSTER_BLOCK = re.search(
    r"<<'DCENT_BLOCKING_ROSTER'[^\n]*\n(.*?)\nDCENT_BLOCKING_ROSTER\n", RUNNER, re.S
).group(1)
CALLS = [
    line.split(" ## ", 1)[0]
    for line in ROSTER_BLOCK.splitlines()
    if line and not line.lstrip().startswith("#")
]


def roster_script(call):
    """The in-project script path one roster command executes.

    Historically every suite lived under `scripts/`; the public-trust lane
    added suites under `tools/whitepaper/`, so any project-relative `.py` /
    `.sh` path argument identifies the suite (cargo roster lines are skipped
    by their callers; none of their `.toml` arguments can match).
    """
    return next(
        arg
        for arg in shlex.split(call)
        if "/" in arg and (arg.endswith(".py") or arg.endswith(".sh"))
    )


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    path.chmod(0o755)


class HostSigningSelectionTests(unittest.TestCase):
    def test_host_selection_owns_every_test_once_and_refuses_unclassified_tests(self):
        import test_release_signing_authority as signing
        portable = set(signing.PORTABLE_TESTS)
        posix = {test._testMethodName for test in signing.host_platform_suite("posix")}
        windows = {test._testMethodName for test in signing.host_platform_suite("nt")}
        self.assertEqual(posix & windows, portable)
        self.assertEqual(posix - portable, set(signing.POSIX_TESTS))
        self.assertEqual(windows - portable, set(signing.WINDOWS_TESTS))
        with self.assertRaises(ValueError):
            signing.host_platform_suite("unknown")
        with mock.patch.object(signing.ReleaseSigningAuthorityTests, "test_unclassified", lambda self: None, create=True):
            with self.assertRaises(ValueError):
                signing.host_platform_suite("posix")
        with mock.patch.object(signing, "POSIX_TESTS", signing.POSIX_TESTS + (signing.PORTABLE_TESTS[0],)):
            with self.assertRaises(ValueError):
                signing.host_platform_suite("nt")


class FixtureBase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="dcent-blocking-gates-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.project = self.root / "DCENT_OS_Antminer"
        self.scripts = self.project / "scripts"
        self.trace = self.root / "calls"
        # Hermetic: a battery run exports DCENT_HEAVY_LOCK/DCENT_REPO into
        # every suite it spawns, and the hook deliberately honors a
        # pre-existing DCENT_HEAVY_LOCK (operator pinning). Without this
        # scrub the lock assertions compare against the REAL checkout's
        # lock when the suite itself runs inside a gated commit.
        self.env = {k: v for k, v in os.environ.items()
                    if k not in ("DCENT_HEAVY_LOCK", "DCENT_REPO",
                                 "DCENT_SKIP_VERIFY")}
        self.env["TRACE"] = str(self.trace)

    def invoke(self, source, *args, env=None):
        path = self.scripts / "ci_offline_gates.sh"
        write(path, source)
        # bash: the parallel blocking runner needs bash job control; the
        # dispatcher fixtures stay POSIX and run identically under bash.
        return subprocess.run(
            ["bash", str(path), *args], text=True, capture_output=True,
            env=env or self.env, timeout=20,
        )

    def calls(self):
        return self.trace.read_text().splitlines() if self.trace.exists() else []

class GateFixtures(FixtureBase):
    def dispatcher(self):
        write(self.scripts / "test_blocking_gates.sh", '#!/bin/sh\nprintf "blocking:%s\\n" "$*" >> "$TRACE"\nexit "${BLOCKING_STATUS:-0}"\n')
        write(self.scripts / "test_nightly_gates.sh", '#!/bin/sh\nprintf "nightly:%s\\n" "$*" >> "$TRACE"\nexit "${NIGHTLY_STATUS:-0}"\n')
        return GATE.split("\nfailures=0\n", 1)[0] + '\nprintf "legacy:%s\\n" "$STATIC_ONLY" >> "$TRACE"\nexit "${LEGACY_STATUS:-0}"\n'

    def test_default_and_static_preserve_legacy_selection(self):
        for args, expected in (((), "legacy:0"), (("--static-only",), "legacy:1")):
            with self.subTest(args=args):
                self.trace.unlink(missing_ok=True)
                result = self.invoke(self.dispatcher(), *args)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.calls(), [expected])

    def test_blocking_dispatch_excludes_legacy_and_forwards_fail_fast(self):
        result = self.invoke(self.dispatcher(), "--blocking", "--fail-fast")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), ["blocking:1"])

    def test_nightly_runs_blocking_before_comprehensive(self):
        result = self.invoke(self.dispatcher(), "--nightly")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), ["blocking:0", "nightly:0", "legacy:0"])

    def test_child_failure_propagates_in_both_tiers(self):
        for tier in ("--blocking", "--nightly"):
            with self.subTest(tier=tier):
                self.trace.unlink(missing_ok=True)
                result = self.invoke(self.dispatcher(), tier, env={**self.env, "BLOCKING_STATUS": "7"})
                self.assertEqual(result.returncode, 7)
                self.assertEqual(self.calls(), ["blocking:0"])
        self.trace.unlink()
        result = self.invoke(self.dispatcher(), "--nightly", env={**self.env, "LEGACY_STATUS": "9"})
        self.assertEqual(result.returncode, 9)
        self.trace.unlink()
        result = self.invoke(self.dispatcher(), "--nightly", env={**self.env, "NIGHTLY_STATUS": "8"})
        self.assertEqual(result.returncode, 8)
        self.assertEqual(self.calls(), ["blocking:0", "nightly:0"])

    def test_invalid_or_conflicting_options_do_not_execute_tests(self):
        for args in (("--blocking", "--nightly"), ("--static-only", "--blocking"),
                     ("--nightly", "--static-only"), ("--unknown",)):
            with self.subTest(args=args):
                result = self.invoke(self.dispatcher(), *args)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(self.calls(), [])

    def runner_environment(self):
        # Minimal ordinary-file fixtures: shell/Python suites become recording
        # stubs, so testing dispatch never recursively executes the real gate.
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        for tool in ("sh", "bash", "cc", "cargo", "rustup", "flock", "openssl", "busybox", "fw_setenv", "fw_printenv",
                     "git", "awk", "sed", "grep", "tar", "sha256sum", "od", "tail", "dirname",
                     "mksquashfs", "unsquashfs", "mkimage", "dumpimage",
                     "arm-linux-gnueabihf-gcc", "mkfs.fat", "mke2fs", "mcopy", "debugfs"):
            actual = shutil.which(tool)
            if tool in ("sh", "bash", "dirname", "grep"):
                (bin_dir / tool).symlink_to(actual)
            else:
                write(bin_dir / tool, "#!/bin/sh\nexit 0\n")
        write(bin_dir / "uname", "#!/bin/sh\necho Linux\n")
        write(bin_dir / "cargo", '#!/bin/sh\necho cargo >> "$TRACE"\nexit 0\n')
        write(bin_dir / "python3", '#!/bin/sh\n[ "$1" != -c ] || exit 0\nif [ "$1" = -I ]; then shift; fi\nif [ "$1" = -m ]; then shift 3; fi\nexec /bin/sh "$@"\n')
        write(bin_dir / "date", '#!/bin/sh\nif [ -f "$CLOCK_STATE" ]; then echo "${ELAPSED:-0}"; else : > "$CLOCK_STATE"; echo 0; fi\n')
        # Scheduler tools: mktemp/rm/mv act on real per-run work directories
        # (mv publishes the atomic completion markers); timeout drops its
        # duration argument; the poll sleep returns at once.
        for tool in ("mktemp", "rm", "mv"):
            (bin_dir / tool).symlink_to(shutil.which(tool))
        write(bin_dir / "timeout", '#!/bin/sh\nshift\nexec "$@"\n')
        write(bin_dir / "sleep", '#!/bin/sh\nexit 0\n')
        for call in CALLS:
            if call.startswith("cargo "):
                continue
            script = roster_script(call)
            write(self.project / script, f'#!/bin/sh\necho {shlex.quote(script)} >> "$TRACE"\nexit 0\n')
        return {**self.env, "PATH": str(bin_dir), "CLOCK_STATE": str(self.root / "clock")}

    def test_blocking_fpga_contract_failure_propagates(self):
        env = self.runner_environment()
        label = "dcentrald-api-types fpga_bitstream"
        write(self.root / "bin/cargo", """#!/bin/sh
case " $* " in
    *" -p dcentrald-api-types --lib fpga_bitstream "*)
        echo 'dcentrald-api-types fpga_bitstream' >> "$TRACE"
        exit 77 ;;
esac
exit 0
""")
        result = self.invoke(RUNNER, env=env)
        self.assertEqual(self.calls().count(label), 1)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("1 failed", result.stdout)
        self.assertIn(f"BLOCKING FAIL: {label}", result.stderr.splitlines())
        metadata = [line.split(" ## ")[1] for line in ROSTER_BLOCK.splitlines()
                    if line.endswith(f" L={label}")]
        self.assertEqual(metadata, [f"G=cargo L={label}"])

    def test_roster_runs_and_failed_suite_is_not_counted_as_pass(self):
        env = self.runner_environment()
        self.assertGreater(len(CALLS), 30)
        first = roster_script(CALLS[0])
        write(self.project / first, '#!/bin/sh\necho failure >> "$TRACE"\nexit 77\n')
        result = self.invoke(RUNNER, env=env)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("1 failed", result.stdout)
        self.assertEqual(len(self.calls()), len(CALLS))
        self.assertIn("BLOCKING FAIL:", result.stderr)

    def test_runner_fail_fast_stops_at_first_failure(self):
        env = self.runner_environment()
        first = roster_script(CALLS[0])
        write(self.project / first, '#!/bin/sh\necho failure >> "$TRACE"\nexit 1\n')
        result = self.invoke(RUNNER, "1", env=env)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.calls(), ["failure"])

    def test_skipped_or_zero_tests_are_not_counted_as_pass(self):
        env = self.runner_environment()
        first = roster_script(CALLS[0])
        for diagnostic in ("SKIP: utility missing", "OK (skipped=1)",
                           "2 passed, 1 skipped in 0.01s", "Ran 0 tests in 0.000s"):
            with self.subTest(diagnostic=diagnostic):
                self.trace.unlink(missing_ok=True)
                (self.root / "clock").unlink(missing_ok=True)
                write(self.project / first,
                      f'#!/bin/sh\necho ran >> "$TRACE"\necho {shlex.quote(diagnostic)}\nexit 0\n')
                result = self.invoke(RUNNER, env=env)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("1 failed", result.stdout)
                self.assertIn("did not execute all selected tests", result.stderr)
                self.assertEqual(len(self.calls()), len(CALLS))

    def test_zero_match_rust_selector_fails_the_blocking_tier(self):
        env = self.runner_environment()
        cargo = Path(env["PATH"]) / "cargo"
        write(
            cargo,
            "#!/bin/sh\n"
            "case \"$*\" in\n"
            "  *amlogic_gpio437*) echo 'running 0 tests'; "
            "echo 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 100 filtered out' ;;\n"
            "  *) echo 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out' ;;\n"
            "esac\n"
            "exit 0\n",
        )
        result = self.invoke(RUNNER, env=env)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("did not execute all selected tests", result.stderr)
        self.assertIn("BLOCKING FAIL: dcentrald-common amlogic_gpio437", result.stderr)
        self.assertNotIn("BLOCKING PASS: dcentrald-common amlogic_gpio437", result.stdout)

    def test_missing_fw_setenv_fails_before_any_suite(self):
        env = self.runner_environment()
        (self.root / "bin/fw_setenv").unlink()
        result = self.invoke(RUNNER, env=env)
        self.assertEqual(result.returncode, 1)
        self.assertIn("prerequisite is missing: fw_setenv", result.stderr)
        self.assertEqual(self.calls(), [])

    def test_missing_image_tools_fail_before_any_suite(self):
        env = self.runner_environment()
        for tool in ("mksquashfs", "unsquashfs", "mkimage", "dumpimage"):
            with self.subTest(tool=tool):
                path = self.root / "bin" / tool
                original = path.read_text()
                path.unlink()
                try:
                    result = self.invoke(RUNNER, env=env)
                    self.assertEqual(result.returncode, 1)
                    self.assertIn(f"prerequisite is missing: {tool}", result.stderr)
                    self.assertEqual(self.calls(), [])
                finally:
                    write(path, original)

    def test_ten_minute_overrun_is_not_reported_as_success(self):
        env = {**self.runner_environment(), "ELAPSED": "600"}
        result = self.invoke(RUNNER, env=env)
        self.assertEqual(result.returncode, 1)
        self.assertIn("ten-minute budget", result.stderr)


class HookFixtures(FixtureBase):
    # Git itself supplies the effective hook path; emulate its response so the
    # fixture never registers a real worktree or changes the user's Git config.
    # The fake `id` pins the hook's privilege view (uid 1000) so the root
    # delegation branch is exercised identically under root (the wrapper runs
    # the whole battery as root) and under the developer account.
    def mock_git(self, home=None, expect_lock=None):
        bin_dir = self.root / "git-bin"
        bin_dir.mkdir(exist_ok=True)
        write(bin_dir / "git", r'''#!/bin/sh
case "$*" in
    *--show-toplevel*) printf '%s\n' "$REPO_FIXTURE" ;;
    *--local-env-vars*) echo GIT_DIR ;;
    *--git-path*) printf '%s\n' "$HOOK_FIXTURE" ;;
    *diff*) printf '%s\n' "${STAGED_FIXTURE:-}" ;;
    *) exit 2 ;;
esac
''')
        write(bin_dir / "id", '#!/bin/sh\necho 1000\n')
        write(bin_dir / "flock", '#!/bin/sh\n[ "$1" = --close ] || exit 90\nshift\nprintf \'%s\\n\' "$1" >> "$LOCK_TRACE"\n[ "$1" = "$EXPECT_LOCK" ] || exit 91\nshift\nexec "$@"\n')
        write(bin_dir / "cargo", '#!/bin/sh\ncase "$*" in *dcentrald-api*) printf \'cargo-check\\n\' >> "$TRACE"; exit 0;; *) exit 92;; esac\n')
        home_dir = Path(home) if home is not None else self.root / "home"
        home_dir.mkdir(parents=True, exist_ok=True)
        return {**self.env, "PATH": str(bin_dir) + os.pathsep + os.environ["PATH"],
                "REPO_FIXTURE": str(self.root), "HOOK_FIXTURE": str(self.root / "shared/hooks"),
                "LOCK_TRACE": str(self.root / "lock-calls"),
                "EXPECT_LOCK": expect_lock or checkout_lock(self.root),
                "HOME": str(home_dir)}

    def run_hook(self, env):
        hook = self.scripts / "git-hooks/pre-commit"
        write(hook, (SCRIPTS / "git-hooks/pre-commit").read_text())
        return subprocess.run(["bash", str(hook)], env=env, capture_output=True, timeout=20)

    def lock_calls(self):
        path = self.root / "lock-calls"
        return path.read_text().splitlines() if path.exists() else []

    def failing_gates(self):
        write(self.scripts / "ci_offline_gates.sh", '#!/bin/sh\nprintf "%s\\n" "$*" >> "$TRACE"\nexit 7\n')

    def test_hook_runs_only_blocking_and_propagates_failure(self):
        env = self.mock_git()
        self.failing_gates()
        result = self.run_hook(env)
        self.assertEqual(result.returncode, 7)
        self.assertEqual(self.calls(), ["--blocking"])
        self.assertEqual(self.lock_calls(), [checkout_lock(self.root)])

    def test_unprivileged_host_delegates_root_run_to_wrapper(self):
        home = self.root / "delegate-home"
        write(home / "bin/dcent-gates-as-root",
              '#!/bin/sh\nprintf \'delegate:%s repo=%s lock=%s\\n\' "$*" "$DCENT_REPO" "$DCENT_HEAVY_LOCK" >> "$TRACE"\nexit "${WRAPPER_STATUS:-0}"\n')
        env = self.mock_git(home=home)
        # The gates must run through the wrapper only: the direct fixture
        # script records "unexpected-direct-run" and fails hard if executed.
        write(self.scripts / "ci_offline_gates.sh", '#!/bin/sh\necho unexpected-direct-run >> "$TRACE"\nexit 9\n')
        (self.project / "dcentrald").mkdir(parents=True, exist_ok=True)
        result = self.run_hook(env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), ["delegate:--blocking repo=%s lock=%s" % (self.root, checkout_lock(self.root)),
                                        "cargo-check"])
        self.assertIn("delegating blocking gates", result.stderr.decode("utf-8", errors="replace"))

    def test_wrapper_failure_blocks_the_commit_before_compile_honesty(self):
        home = self.root / "delegate-home"
        write(home / "bin/dcent-gates-as-root",
              '#!/bin/sh\nprintf \'delegate:%s\\n\' "$*" >> "$TRACE"\nexit "${WRAPPER_STATUS:-0}"\n')
        env = self.mock_git(home=home)
        env["WRAPPER_STATUS"] = "7"
        write(self.scripts / "ci_offline_gates.sh", '#!/bin/sh\necho unexpected-direct-run >> "$TRACE"\nexit 9\n')
        (self.project / "dcentrald").mkdir(parents=True, exist_ok=True)
        result = self.run_hook(env)
        self.assertEqual(result.returncode, 7)
        self.assertEqual(self.calls(), ["delegate:--blocking"])
        self.assertEqual(self.lock_calls(), [])

    def test_missing_wrapper_falls_back_to_direct_run_with_clear_message(self):
        env = self.mock_git()
        self.failing_gates()
        result = self.run_hook(env)
        self.assertEqual(result.returncode, 7)
        self.assertEqual(self.calls(), ["--blocking"])
        self.assertEqual(self.lock_calls(), [checkout_lock(self.root)])
        stderr = result.stderr.decode("utf-8", errors="replace")
        self.assertIn("dcent-gates-as-root not found; running the blocking tier unprivileged", stderr)
        self.assertIn("root-owned fixtures", stderr)

    def test_heavy_lock_is_scoped_per_checkout_and_overridable(self):
        # Two sibling lane worktrees must derive disjoint locks, so their
        # batteries certify concurrently; an explicit DCENT_HEAVY_LOCK pins
        # every flock call (diagnostics / operator override) and crosses the
        # delegation boundary because the hook exports it.
        for lane in ("lane-a", "lane-b"):
            with self.subTest(lane=lane):
                self.trace.unlink(missing_ok=True)
                (self.root / "lock-calls").unlink(missing_ok=True)
                lane_scripts = self.root / lane / "DCENT_OS_Antminer/scripts"
                write(lane_scripts / "ci_offline_gates.sh", '#!/bin/sh\nexit 7\n')
                env = self.mock_git()
                env["REPO_FIXTURE"] = str(self.root / lane)
                env["EXPECT_LOCK"] = checkout_lock(self.root / lane)
                self.run_hook(env)
                self.assertEqual(self.lock_calls(), [checkout_lock(self.root / lane)])
        locks = {checkout_lock(self.root / "lane-a"), checkout_lock(self.root / "lane-b")}
        self.assertEqual(len(locks), 2)
        self.trace.unlink(missing_ok=True)
        (self.root / "lock-calls").unlink(missing_ok=True)
        env = self.mock_git(expect_lock="/tmp/dcent-heavy.override.lock")
        env["DCENT_HEAVY_LOCK"] = "/tmp/dcent-heavy.override.lock"
        self.failing_gates()
        self.run_hook(env)
        self.assertEqual(self.lock_calls(), ["/tmp/dcent-heavy.override.lock"])

    def test_hygiene_cannot_be_bypassed(self):
        env = {**self.mock_git(), "DCENT_SKIP_VERIFY": "1", "STAGED_FIXTURE": "tmp/garbage"}
        write(self.scripts / "ci_offline_gates.sh", '#!/bin/sh\necho ran >> "$TRACE"\n')
        result = self.run_hook(env)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.calls(), [])
        env["STAGED_FIXTURE"] = "DCENT_OS_Antminer/safe.txt"
        result = self.run_hook(env)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(self.calls(), [])

    def test_installer_uses_git_effective_path_with_dot_git_file(self):
        env = self.mock_git()
        write(self.root / ".git", "gitdir: shared/worktrees/lane\n")
        for name in ("pre-commit", "pre-push"):
            write(self.scripts / "git-hooks" / name, "#!/bin/sh\nexit 0\n")
        write(self.scripts / "git-hooks" / "dcent-gates-as-root.sh", "#!/bin/sh\nexit 0\n")
        helper = self.scripts / "install_git_hooks.sh"
        write(helper, (SCRIPTS / "install_git_hooks.sh").read_text())
        result = subprocess.run(["sh", str(helper)], env=env, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        installed = sorted(p.name for p in Path(env["HOOK_FIXTURE"]).iterdir())
        self.assertEqual(installed, ["pre-commit", "pre-push"])
        for name in ("pre-commit", "pre-push"):
            target = Path(env["HOOK_FIXTURE"]) / name
            self.assertEqual(target.read_bytes(), (self.scripts / "git-hooks" / name).read_bytes())
            self.assertTrue(os.access(target, os.X_OK))


if __name__ == "__main__":
    unittest.main()

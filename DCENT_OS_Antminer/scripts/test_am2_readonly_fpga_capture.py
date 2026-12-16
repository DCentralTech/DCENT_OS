#!/usr/bin/env python3
"""Unprivileged AM2 read-only FPGA capture admission and caller regression.

Run from the repository root: python3 scripts/test_am2_readonly_fpga_capture.py
Only Source-authored ordinary files and the test-only syscall wrapper are used.
The small FIT fixture substitutes its payload pin only inside this test process;
production fabric pins and all physical/vendor admission remain unchanged.
"""
import hashlib
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from lib import am2_ota_boot as ota
import test_am2_nand_window as base

ROOT = Path(__file__).resolve().parent
PROJECT = ROOT.parent
OVERLAY = PROJECT / "br2_external_dcentos/board/zynq/rootfs-overlay"
SHARED = OVERLAY / "usr/libexec/dcentos/am2-native-ota.sh"
MIB = 1024 * 1024


@unittest.skipUnless(sys.platform == "linux" and shutil.which("gcc"), "Linux GCC and MTD UAPI headers required")
class NativeReadonlyAdmissionTests(unittest.TestCase):
    setUp = base.AM2EccTests.setUp
    fixture = base.AM2EccTests.fixture
    invoke = base.AM2EccTests.invoke
    refused = base.AM2EccTests.refused

    @classmethod
    def setUpClass(cls):
        cls.build = tempfile.TemporaryDirectory(prefix="am2-readonly-build-")
        cls.binary = Path(cls.build.name) / "am2-readonly-fixture"
        for source, output in (
            (ROOT / "first_install/am2_nand_window.c", Path(cls.build.name) / "am2-production"),
            (ROOT / "first_install/test_am2_readonly_fpga_shim.c", cls.binary),
        ):
            subprocess.run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                            str(source), "-o", str(output)],
                           check=True, capture_output=True, text=True, timeout=60)

    @classmethod
    def tearDownClass(cls):
        cls.build.cleanup()

    def native(self, current):
        case = tempfile.TemporaryDirectory(prefix="native-", dir=self.root)
        self.addCleanup(case.cleanup)
        saved = self.root
        self.root = Path(case.name)
        try:
            root, _, _, _, _, payload = self.fixture("dual10")
        finally:
            self.root = saved
        (root / "proc/cmdline").write_text(f"console=ttyPS0 ubi.mtd={current+6} rootwait\n")
        for part in (2, 3):
            with (root / f"dev/mtd{part}").open("r+b") as handle:
                handle.write(f"Source-authored FPGA partition {part}\n".encode())
        return root, payload

    def test_all_four_native_reads_preserve_corrected_and_historical_failed_compatibility(self):
        for current in (1, 2):
            for selected in (1, 2):
                for fault in ("", "corrected", "preexisting-failed"):
                    with self.subTest(current=current, selected=selected, fault=fault):
                        root, _ = self.native(current)
                        result = self.invoke(root, "read", "dual10", f"fpga{selected}", root / "capture", fault=fault)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertIn("state=captured", result.stdout)
                        self.assertEqual((root / "capture").read_bytes(), (root / f"dev/mtd{selected+1}").read_bytes())
                        self.assertEqual((root / "access-events").read_text().splitlines(),
                                         [f"open mtd{selected+1} access={os.O_RDONLY}"])
                        self.assertFalse((root / "events").exists())

    def test_active_check_and_write_remain_refused_before_device_open(self):
        for current in (1, 2):
            for command in ("check", "write"):
                with self.subTest(current=current, command=command):
                    root, payload = self.native(current)
                    args = [command, "dual10", f"fpga{current}"]
                    if command == "write":
                        args.append(payload)
                    result = self.invoke(root, *args)
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    self.assertIn("inactive FPGA", result.stderr)
                    self.assertFalse((root / "access-events").exists())
                    self.assertFalse((root / "events").exists())

    def test_opposite_check_and_write_keep_existing_admission_and_readback(self):
        for current in (1, 2):
            with self.subTest(current=current):
                root, payload = self.native(current)
                selected = 3 - current
                checked = self.invoke(root, "check", "dual10", f"fpga{selected}")
                self.assertEqual(checked.returncode, 0, checked.stderr)
                written = self.invoke(root, "write", "dual10", f"fpga{selected}", payload)
                self.assertEqual(written.returncode, 0, written.stderr)
                self.assertIn("state=readback_verified", written.stdout)
                self.assertEqual((root / f"dev/mtd{selected+1}").read_bytes()[:payload.stat().st_size], payload.read_bytes())

    def test_native_read_refuses_first_late_wrapped_or_missing_ecc_status(self):
        for current in (1, 2):
            for selected in (1, 2):
                for fault in ("failed-first", "failed-last", "failed-wrap", "stats-before", "stats-after"):
                    with self.subTest(current=current, selected=selected, fault=fault):
                        root, _ = self.native(current)
                        result = self.invoke(root, "read", "dual10", f"fpga{selected}", root / "capture", fault=fault)
                        self.refused(result)
                        self.assertFalse((root / "events").exists())
                        self.assertEqual((root / "access-events").read_text().splitlines(),
                                         [f"open mtd{selected+1} access={os.O_RDONLY}"])

    def test_selector_non_fpga_window_badblock_and_capture_collision_refuse(self):
        for cmdline in ("ubi.mtd=7 ubi.mtd=8", "ubi.mtd=7x", "ubi.mtd=9"):
            with self.subTest(cmdline=cmdline):
                root, _ = self.native(1)
                (root / "proc/cmdline").write_text(cmdline + "\n")
                result = self.invoke(root, "read", "dual10", "fpga1", root / "capture")
                self.assertEqual(result.returncode, 1)
                self.assertFalse((root / "access-events").exists())
        for window in ("fpga-staging", "stock-reserve29"):
            root, _ = self.native(1)
            result = self.invoke(root, "read", "dual10", window, root / "capture")
            self.assertEqual(result.returncode, 1)
            self.assertFalse((root / "access-events").exists())
        root, _ = self.native(1)
        result = self.invoke(root, "read", "dual10", "fpga1", root / "capture", fault="bad-block")
        self.assertEqual(result.returncode, 1)
        self.assertFalse((root / "capture").exists())
        root, _ = self.native(1)
        (root / "capture").write_bytes(b"preserve")
        result = self.invoke(root, "read", "dual10", "fpga1", root / "capture")
        self.assertEqual(result.returncode, 1)
        self.assertEqual((root / "capture").read_bytes(), b"preserve")
        self.assertFalse((root / "events").exists())


class RegularCaptureConsumerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="am2-capture-consumer-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.raw = b"Source-authored non-production fabric fixture\n" * 73
        self.pin_size = mock.patch.object(ota.fabric, "BITSTREAM_SIZE", len(self.raw))
        self.pin_sha = mock.patch.object(ota.fabric, "BITSTREAM_SHA256", hashlib.sha256(self.raw).hexdigest())
        self.pin_size.start()
        self.pin_sha.start()
        self.addCleanup(self.pin_size.stop)
        self.addCleanup(self.pin_sha.stop)
        self.fit = ota.fit_from_raw(self.raw)
        self.capture_bytes = self.fit.ljust(2*MIB, b"\xff")

    def capture(self, name="capture", data=None):
        path = self.root / name
        path.write_bytes(self.capture_bytes if data is None else data)
        path.chmod(0o600)
        return path

    def test_exact_private_capture_keeps_existing_fit_hash_validation(self):
        path = self.capture()
        self.assertEqual(ota.read_fpga_capture(path), self.capture_bytes)
        self.assertEqual(hashlib.sha256(ota.read_fpga_capture(path)).hexdigest(), hashlib.sha256(self.capture_bytes).hexdigest())

    def test_wrong_uid_capture_is_refused(self):
        path = self.capture()
        other_uid = os.geteuid() + 1
        with mock.patch.object(ota.os, "geteuid", return_value=other_uid):
            with self.assertRaisesRegex(ValueError, "private regular"):
                ota.read_fpga_capture(path)

    def test_real_prepare_and_both_rollback_positions_bind_the_capture_hash(self):
        for previous in (1, 2):
            with self.subTest(previous=previous):
                capture = self.capture(f"active-{previous}")
                bitstream = self.root / f"payload-{previous}"
                bitstream.write_bytes(self.raw)
                before = {**ota.fabric.nand_boot_environment(previous, "run nandboot_recovery"),
                          "firmware": str(previous), "bootcmd": "run $modeboot",
                          "miner_hwid": "Source-authored-unit"}
                environment = self.root / f"env-before-{previous}"
                environment.write_text("".join(f"{k}={v}\n" for k, v in before.items()))
                cmdline = self.root / f"cmdline-prepare-{previous}"
                cmdline.write_text(f"ubi.mtd={previous+6} dcent.fpga_load_completed=1 "
                                   f"dcent.fpga_sha256={ota.fabric.BITSTREAM_SHA256}")
                output = self.root / f"prepared-{previous}"
                argv = ["am2_ota_boot.py", "prepare", "--bitstream", str(bitstream),
                        "--active-fpga-capture", str(capture), "--environment", str(environment),
                        "--output", str(output), "--cmdline", str(cmdline),
                        "--current", str(previous), "--package-sha256", "b"*64]
                with mock.patch.object(sys, "argv", argv), mock.patch.dict(os.environ, {}, clear=True):
                    ota.main()
                receipt = json.loads((output / "receipt.json").read_text())
                self.assertEqual(receipt["active_fpga_sha256"], hashlib.sha256(self.capture_bytes).hexdigest())
                self.assertEqual(receipt["fpga_sha256"], hashlib.sha256(self.fit).hexdigest())
                nonce = receipt["after"]["dcent_native_transaction"]
                _, forward, rollback = ota.transition(before, previous, nonce)
                self.assertEqual((output / "env.change").read_bytes(), forward)
                self.assertEqual((output / "env.rollback").read_bytes(), rollback)
                self.assertEqual((output / "am2-fabric.itb").read_bytes(), self.fit)

                changed = bytearray(self.capture_bytes)
                changed[changed.index(b"DCENT AM2 exact FPGA")] ^= 1
                ota.validate_fit(changed)
                different = self.capture(f"different-previous-{previous}", changed)
                for current in (previous, 3-previous):
                    running = {**receipt["unchanged"],
                               **{k:v for k,v in receipt["after"].items() if v is not None},
                               "firmware": str(current)}
                    observed = self.root / f"env-running-{previous}-{current}"
                    observed.write_text("".join(f"{k}={v}\n" for k,v in running.items()))
                    cmdline.write_text(f"ubi.mtd={current+6} dcent.fpga_load_completed=1 "
                                       f"dcent.fpga_sha256={ota.fabric.BITSTREAM_SHA256}")
                    result = self.root / f"rollback-{previous}-{current}"
                    argv = ["am2_ota_boot.py", "rollback-script", "--receipt", str(output / "receipt.json"),
                            "--environment", str(observed), "--cmdline", str(cmdline),
                            "--current", str(current), "--previous-fpga-capture", str(capture),
                            "--output", str(result)]
                    with mock.patch.object(sys, "argv", argv):
                        ota.main()
                    self.assertEqual(result.read_bytes(), rollback)
                    refused = self.root / f"refused-rollback-{previous}-{current}"
                    argv[argv.index("--previous-fpga-capture")+1] = str(different)
                    argv[argv.index("--output")+1] = str(refused)
                    with mock.patch.object(sys, "argv", argv):
                        with self.assertRaisesRegex(ValueError, "changed since OTA preparation"):
                            ota.main()
                    self.assertFalse(refused.exists())

    def test_old_capture_option_spellings_are_not_accepted_as_abbreviations(self):
        cases = (
            ["prepare", "--bitstream", "unused", "--active-fpga-capture", "unused",
             "--environment", "unused", "--output", "unused", "--cmdline", "unused",
             "--current", "1", "--package-sha256", "b"*64, "--active-fpga", "unused"],
            ["rollback-script", "--receipt", "unused", "--environment", "unused",
             "--previous-fpga-capture", "unused", "--cmdline", "unused", "--output", "unused",
             "--current", "1", "--previous-fpga", "unused"],
        )
        for args in cases:
            with self.subTest(command=args[0]), mock.patch.object(sys, "argv", ["am2_ota_boot.py", *args]):
                errors = io.StringIO()
                with contextlib.redirect_stderr(errors), self.assertRaises(SystemExit) as stopped:
                    ota.main()
                self.assertEqual(stopped.exception.code, 2)
                self.assertIn("unrecognized arguments", errors.getvalue())

    def test_nonregular_linked_wrongmode_and_short_or_oversize_capture_refuse(self):
        source = self.capture("source")
        symlink = self.root / "symlink"
        symlink.symlink_to(source)
        linked = self.root / "hardlink"
        os.link(source, linked)
        directory = self.root / "directory"
        directory.mkdir()
        fifo = self.root / "fifo"
        os.mkfifo(fifo, 0o600)
        short = self.capture("short", self.fit)
        oversize = self.capture("oversize", self.capture_bytes + b"\xff")
        wrongmode = self.capture("wrongmode")
        wrongmode.chmod(0o644)
        for path in (symlink, linked, source, directory, fifo, short, oversize, wrongmode):
            with self.subTest(path=path.name), self.assertRaises(ValueError):
                ota.read_fpga_capture(path)

    def test_exact_size_payload_hash_and_erased_tail_corruption_refuse(self):
        bad_hash = bytearray(self.capture_bytes)
        bad_hash[self.fit.index(self.raw)] ^= 1
        bad_tail = self.capture_bytes[:-1] + b"\0"
        for name, data in (("bad-hash", bad_hash), ("bad-tail", bad_tail)):
            with self.subTest(name=name), self.assertRaises(ValueError):
                ota.read_fpga_capture(self.capture(name, data))

    def test_open_races_to_symlink_and_fifo_refuse_without_follow_or_block(self):
        for kind in ("symlink", "fifo"):
            path = self.capture(kind + "-capture")
            alternate = self.capture(kind + "-alternate")
            real_open = os.open
            def swap_open(target, flags):
                path.unlink()
                if kind == "symlink":
                    path.symlink_to(alternate)
                else:
                    os.mkfifo(path, 0o600)
                return real_open(target, flags)
            with self.subTest(kind=kind), mock.patch.object(ota.os, "open", side_effect=swap_open):
                with self.assertRaises((ValueError, OSError)):
                    ota.read_fpga_capture(path)

    def test_replacement_and_in_place_mutation_after_open_refuse(self):
        for kind in ("replace", "mutate"):
            path = self.capture(kind)
            real_read = os.read
            done = False
            def changing_read(fd, amount):
                nonlocal done
                data = real_read(fd, amount)
                if not done:
                    done = True
                    before = path.stat()
                    if kind == "replace":
                        replacement = self.capture("replacement")
                        replacement.replace(path)
                    else:
                        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns + 1))
                return data
            with self.subTest(kind=kind), mock.patch.object(ota.os, "read", side_effect=changing_read):
                with self.assertRaisesRegex(ValueError, "changed"):
                    ota.read_fpga_capture(path)

    def test_rollback_cli_wrong_previous_hash_never_creates_environment_script(self):
        # Synthetic pin applies only to the test-created FIT, not production.
        # The previous slot may equal the current slot after automatic fallback.
        for current in (1, 2):
            for previous in (1, 2):
                with self.subTest(current=current, previous=previous):
                    capture = self.capture(f"previous-{current}-{previous}")
                    env = {**ota.fabric.nand_boot_environment(previous, "run nandboot_recovery"),
                           "firmware": str(previous), "bootcmd": "run $modeboot"}
                    receipt, _, _ = ota.transition(env, previous, "a"*64)
                    receipt["active_fpga_sha256"] = "0"*64
                    receipt_path = self.root / f"receipt-{current}-{previous}.json"
                    receipt_path.write_text(json.dumps(receipt))
                    cmdline = self.root / f"cmdline-{current}-{previous}"
                    cmdline.write_text(f"ubi.mtd={current+6} dcent.fpga_load_completed=1 "
                                       f"dcent.fpga_sha256={ota.fabric.BITSTREAM_SHA256}")
                    output = self.root / f"env-rollback-{current}-{previous}"
                    argv = ["am2_ota_boot.py", "rollback-script", "--receipt", str(receipt_path),
                            "--environment", str(self.root / "not-read-environment"),
                            "--cmdline", str(cmdline), "--current", str(current),
                            "--previous-fpga-capture", str(capture), "--output", str(output)]
                    with mock.patch.object(sys, "argv", argv):
                        with self.assertRaisesRegex(ValueError, "changed since OTA preparation"):
                            ota.main()
                    self.assertFalse(output.exists())


@unittest.skipUnless(sys.platform == "linux", "POSIX shell adapters")
class CaptureCallerOrderingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="am2-capture-callers-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def invoke(self, role, current, previous, failure="read-fails", collision=False):
        case = self.root / f"{role}-{current}-{previous}-{failure}-{int(collision)}"
        case.mkdir()
        trace = case / "trace"
        writer = case / "writer"
        writer.write_text('''#!/bin/sh
printf 'writer %s\\n' "$*" >> "$TRACE"
if [ "$1" = read ]; then
    [ "$FAILURE" != read-fails ] || exit 1
    # A successful helper exit is insufficient: the actual Python consumer
    # below still rejects this Source-authored invalid all-zero capture.
    "$PYTHON" -c 'import os,sys; f=os.open(sys.argv[1],os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600); os.write(f,bytes(2097152)); os.close(f)' "$4" || exit 1
fi
''')
        writer.chmod(0o700)
        source_env = {
            **ota.fabric.nand_boot_environment(current, "run nandboot_recovery"),
            "firmware": str(current), "bootcmd": "run $modeboot",
        }
        (case / "source.env").write_text("".join(f"{k}={v}\n" for k, v in source_env.items()))
        output = case / "plan"
        if role == "rollback":
            output.mkdir()
            env = {**ota.fabric.nand_boot_environment(previous, "run nandboot_recovery"),
                   "firmware": str(previous), "bootcmd": "run $modeboot"}
            receipt, _, _ = ota.transition(env, previous, "a"*64)
            (output / "receipt.json").write_text(json.dumps(receipt))
        if collision:
            (case / ("am2-native-active-fpga" if role == "prepare" else "am2-native-previous-fpga")).write_text("keep")
        script = '''set -u
. "$SHARED"
dcent_sysupgrade_workspace_path() { printf '%s/%s\\n' "$CASE" "$1"; }
dcent_sysupgrade_workspace_require_absent() { [ ! -e "$1" ] && [ ! -L "$1" ]; }
am2_ota_probe_environment_tools() { return 0; }
fw_printenv() { cat "$CASE/source.env"; }
python3() { printf 'python %s\\n' "$*" >> "$TRACE"; "$PYTHON" "$@"; }
fw_setenv() { echo ENV_COMMIT >> "$TRACE"; }
am2_ota_write_fabric() { echo FABRIC_WRITE >> "$TRACE"; }
if [ "$ROLE" = prepare ]; then
    am2_ota_prepare && { am2_ota_write_fabric; fw_setenv; }
else
    am2_ota_plan_rollback && fw_setenv
fi
'''
        result = subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, timeout=10,
            env=dict(os.environ, SHARED=str(SHARED), CASE=str(case), TRACE=str(trace), FAILURE=failure,
                     PYTHON=sys.executable, ROLE=role, CURRENT_FW=str(current), PREVIOUS_FW=str(previous),
                     INACTIVE_FW=str(3-current), AM2_OTA_WRITER=str(writer), AM2_OTA_TOOL=str(ROOT / "lib/am2_ota_boot.py"),
                     AM2_OTA_DIR=str(output), FW_ENV_CONFIG=str(case / "env-config"),
                     PACKAGE_BITSTREAM=str(case / "bitstream"), AM2_OTA_PACKAGE_SHA256="b"*64,
                     PROC_CMDLINE_PATH=str(case / "cmdline")))
        return result, trace.read_text() if trace.exists() else "", case

    def test_failed_capture_blocks_prepare_and_both_rollback_slot_relationships_before_planning_or_commit(self):
        for role in ("prepare", "rollback"):
            for current in (1, 2):
                for previous in ((1, 2) if role == "rollback" else (current,)):
                    with self.subTest(role=role, current=current, previous=previous):
                        result, trace, case = self.invoke(role, current, previous)
                        self.assertNotEqual(result.returncode, 0)
                        selected = previous if role == "rollback" else current
                        self.assertIn(f"writer read dual10 fpga{selected} ", trace)
                        # Read-only recovery admission now precedes capture;
                        # no payload preparation/rollback plan may follow it.
                        self.assertNotIn(" prepare --bitstream ", trace)
                        self.assertNotIn(" rollback-script ", trace)
                        self.assertNotIn("ENV_COMMIT", trace)
                        self.assertNotIn("FABRIC_WRITE", trace)

    def test_existing_capture_never_reused_or_replaced(self):
        for role in ("prepare", "rollback"):
            result, trace, case = self.invoke(role, 1, 1, collision=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("writer read", trace)
            self.assertNotIn(" prepare --bitstream ", trace)
            self.assertNotIn(" rollback-script ", trace)
            self.assertNotIn("ENV_COMMIT", trace)
            capture = case / ("am2-native-active-fpga" if role == "prepare" else "am2-native-previous-fpga")
            self.assertEqual(capture.read_text(), "keep")

    def test_exit_zero_invalid_capture_still_blocks_actual_python_plan_before_commit(self):
        # Prepare validates capture before other input files; this executes the
        # actual Python CLI and must fail its FIT check, not a mocked verdict.
        result, trace, case = self.invoke("prepare", 1, 1, failure="invalid-capture")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("python ", trace)
        self.assertIn("FPGA FIT", result.stderr)
        self.assertNotIn("ENV_COMMIT", trace)
        self.assertNotIn("FABRIC_WRITE", trace)
        self.assertFalse((case / "am2-native-boot").exists())


if __name__ == "__main__":
    unittest.main()

"""Private preparer boundaries; mocked initializer never credits kernel entropy."""
import contextlib
import hashlib
import io
import json
import os
import platform
import shlex
import shutil
import stat
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import prepare_device_entropy as subject

BOOT = "11111111-1111-4111-8111-111111111111"
TRANSACTION = "22222222-2222-4222-8222-222222222222"
SEED = bytes(range(256)) * 2  # Test fixture only; never claimed as real entropy.
REAL_INITIALIZER = subject._run_initializer


class EntropyPreparationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.root.chmod(0o700)
        self.output = self.root / "prepared"
        raw = bytearray(96)
        raw[:6] = b"\x7fELF\x02\x01"
        kind, machine = {"x86_64": (2, 62), "aarch64": (2, 183), "armv7l": (1, 40)}[platform.machine().lower()]
        raw[4] = kind
        struct.pack_into("<HH", raw, 16, 2, machine)
        self.helper = self.root / "native-helper-fixture"
        self.helper.write_bytes(raw)
        self.helper.chmod(0o755)
        self.helper_hash = subject.digest(raw)
        self.declaration = subject._declaration("operator-claimed-lab-device", "am2-s19", TRANSACTION)
        self.boot = mock.patch.object(subject, "_boot_id", return_value=BOOT)
        self.boot.start()
        self.addCleanup(self.boot.stop)
        self.initializer = mock.patch.object(subject, "_run_initializer", side_effect=self.initialize_fixture)
        self.initialize = self.initializer.start()
        self.addCleanup(self.initializer.stop)

    @staticmethod
    def initialize_fixture(_output, _helper, keys_fd):
        subject._write_at(keys_fd, "random-seed", SEED)
        marker = f"v1 {BOOT} {subject.digest(SEED)}".encode()
        subject._write_at(keys_fd, ".random-seed.born", marker)

    def prepare(self):
        return subject.prepare(self.output, self.helper, self.helper_hash, self.declaration)

    def state(self):
        return json.loads((self.output / "state.json").read_text())["state"]

    def test_private_prepare_and_exactly_one_claim(self):
        prepared = self.prepare()
        self.assertEqual(self.state(), "prepared")
        self.assertFalse(prepared["physical_identity_verified"])
        self.assertFalse(prepared["installation_performed"])
        self.assertNotIn(subject.digest(SEED), json.dumps(prepared))
        manifest = json.loads((self.output / "private-manifest.json").read_text())
        self.assertNotIn("credit_ioctl_performed", manifest)
        self.assertEqual(manifest["requested_helper_mode"], "--initialize-if-missing-at")
        self.assertIn("do not attest source or behavior", manifest["helper_provenance"])
        for name in ["private-manifest.json", "state.json", "keys/random-seed", "keys/.random-seed.born"]:
            self.assertEqual(stat.S_IMODE((self.output / name).stat().st_mode), 0o600)
        claimed = subject.claim(self.output, self.declaration)
        self.assertEqual(claimed["status"], "claimed")
        self.assertEqual(self.state(), "claimed")
        self.assertNotIn(subject.digest(SEED), json.dumps(claimed))
        with self.assertRaises(subject.PreparationError):
            subject.claim(self.output, self.declaration)
        self.assertEqual(self.initialize.call_count, 1)

    def test_declared_device_or_transaction_mismatch_does_not_claim(self):
        self.prepare()
        for wrong in [{**self.declaration, "device_id": "another-device"},
                      {**self.declaration, "transaction_id": "33333333-3333-4333-8333-333333333333"}]:
            with self.assertRaises(subject.PreparationError):
                subject.claim(self.output, wrong)
            self.assertEqual(self.state(), "prepared")

    def test_changed_seed_is_not_claimed(self):
        self.prepare()
        (self.output / "keys/random-seed").write_bytes(SEED[::-1])
        with self.assertRaises(subject.PreparationError):
            subject.claim(self.output, self.declaration)
        self.assertEqual(self.state(), "prepared")

    def test_reusing_output_preserves_every_original_byte(self):
        self.prepare()
        before = {p.relative_to(self.output): p.read_bytes() for p in self.output.rglob("*") if p.is_file()}
        with self.assertRaises(FileExistsError):
            self.prepare()
        after = {p.relative_to(self.output): p.read_bytes() for p in self.output.rglob("*") if p.is_file()}
        self.assertEqual(before, after)
        self.assertEqual(self.initialize.call_count, 1)

    def test_wrong_helper_hash_or_test_build_never_creates_output(self):
        with self.assertRaises(subject.PreparationError):
            subject.prepare(self.output, self.helper, "0" * 64, self.declaration)
        self.assertFalse(self.output.exists())
        raw = self.helper.read_bytes() + b"SEED_ENTROPY_TEST_READINESS"
        self.helper.write_bytes(raw)
        with self.assertRaises(subject.PreparationError):
            subject.prepare(self.output, self.helper, subject.digest(raw), self.declaration)
        self.assertFalse(self.output.exists())
        self.initialize.assert_not_called()

    def test_foreign_machine_and_fifo_helpers_are_rejected_without_execution(self):
        raw = bytearray(self.helper.read_bytes())
        struct.pack_into("<H", raw, 18, 999)
        self.helper.write_bytes(raw)
        with self.assertRaises(subject.PreparationError):
            subject.prepare(self.output, self.helper, subject.digest(raw), self.declaration)
        self.helper.unlink()
        os.mkfifo(self.helper, 0o755)
        with self.assertRaises(subject.PreparationError):
            self.prepare()
        self.initialize.assert_not_called()

    def test_symlink_parent_never_touches_external_sentinel(self):
        outside = self.root / "outside"
        outside.mkdir(mode=0o700)
        sentinel = outside / "sentinel"
        sentinel.write_text("untouched")
        alias = self.root / "alias"
        alias.symlink_to(outside, target_is_directory=True)
        with self.assertRaises(OSError):
            subject.prepare(alias / "new", self.helper, self.helper_hash, self.declaration)
        self.assertEqual(sentinel.read_text(), "untouched")
        self.assertFalse((outside / "new").exists())
        self.initialize.assert_not_called()

    @unittest.skipUnless(Path("/usr/bin/fakeroot").is_file() and Path("/usr/bin/true").is_file(),
                         "requires the Linux host packaging tools")
    def test_ancestor_rename_cannot_redirect_executable_or_diagnostics(self):
        # A real trusted host ELF returns without creating seed state. A
        # replacement pathname contains a benign execution sentinel instead.
        self.helper.write_bytes(Path("/usr/bin/true").read_bytes())
        self.helper_hash = subject.digest(self.helper.read_bytes())
        moved = self.root.with_name(self.root.name + "-original-inode")
        flag = self.root / "attacker-executed"

        def redirect_ancestor(output_fd, helper_fd, keys_fd):
            os.rename(self.root, moved)
            self.root.mkdir(mode=0o700)
            self.root.chmod(0o777)
            self.output.mkdir(mode=0o755)
            replacement = self.output / ".host-helper"
            replacement.write_text("#!/bin/sh\nprintf redirected > " + shlex.quote(str(flag)) + "\n")
            replacement.chmod(0o755)
            REAL_INITIALIZER(output_fd, helper_fd, keys_fd)

        self.initialize.side_effect = redirect_ancestor
        try:
            with self.assertRaises(subject.PreparationError):
                self.prepare()
            self.assertFalse(flag.exists())
            original = moved / "prepared"
            self.assertTrue((original / "initializer.stdout").is_file())
            self.assertFalse((self.output / "initializer.stdout").exists())
            self.assertEqual(json.loads((original / "state.json").read_text())["state"], "failed")
        finally:
            if moved.exists():
                shutil.rmtree(self.root)
                os.rename(moved, self.root)

    def test_group_readable_parent_is_not_a_secret_output_parent(self):
        self.root.chmod(0o750)
        with self.assertRaises(subject.PreparationError):
            self.prepare()
        self.assertFalse(self.output.exists())

    def test_imported_api_cannot_skip_operator_declaration_bounds(self):
        for value in [{**self.declaration, "device_id": "x" * 257},
                      {**self.declaration, "device_id": "line\nbreak"},
                      {**self.declaration, "transaction_id": "not-a-uuid"},
                      {**self.declaration, "unexpected": "value"},
                      {**self.declaration, "board_target": 9}]:
            with self.assertRaises(subject.PreparationError):
                subject.prepare(self.output, self.helper, self.helper_hash, value)
            self.assertFalse(self.output.exists())
        self.initialize.assert_not_called()

    def test_initializer_failure_leaves_unclaimable_failed_state(self):
        self.initialize.side_effect = subject.PreparationError("not ready")
        with self.assertRaises(subject.PreparationError):
            self.prepare()
        self.assertEqual(self.state(), "failed")
        self.assertFalse((self.output / "keys/random-seed").exists())
        with self.assertRaises((OSError, subject.PreparationError)):
            subject.claim(self.output, self.declaration)

    def test_staged_symlink_cannot_borrow_external_seed(self):
        sentinel = self.root / "external-seed"
        sentinel.write_bytes(SEED)
        sentinel.chmod(0o600)

        def unsafe(_output, _helper, keys_fd):
            os.symlink(sentinel, "random-seed", dir_fd=keys_fd)
            subject._write_at(keys_fd, ".random-seed.born", f"v1 {BOOT} {subject.digest(SEED)}".encode())

        self.initialize.side_effect = unsafe
        with self.assertRaises(OSError):
            self.prepare()
        self.assertEqual(sentinel.read_bytes(), SEED)
        self.assertEqual(self.state(), "failed")

    def test_hardlinked_seed_cannot_be_claimed(self):
        self.prepare()
        os.link(self.output / "keys/random-seed", self.root / "extra-link")
        with self.assertRaises(subject.PreparationError):
            subject.claim(self.output, self.declaration)
        self.assertEqual(self.state(), "prepared")

    def test_failed_claim_commit_does_not_reoffer_changed_tool_state(self):
        self.prepare()
        save = subject._save_state

        def fail_after_write(fd, state):
            save(fd, state)
            raise OSError("injected response interruption")

        with mock.patch.object(subject, "_save_state", side_effect=fail_after_write), self.assertRaises(OSError):
            subject.claim(self.output, self.declaration)
        self.assertEqual(self.state(), "claimed")
        with self.assertRaises(subject.PreparationError):
            subject.claim(self.output, self.declaration)

    def test_cli_does_not_echo_private_error_or_seed_digest(self):
        output, errors = io.StringIO(), io.StringIO()
        with mock.patch.object(subject, "prepare", side_effect=subject.PreparationError(subject.digest(SEED))), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            rc = subject.main(["prepare", "--output", str(self.output), "--helper", str(self.helper),
                               "--helper-sha256", self.helper_hash, "--device-id", "lab-device",
                               "--board-target", "am2-s19", "--transaction-id", TRANSACTION])
        self.assertEqual(rc, 1)
        self.assertEqual(output.getvalue(), "")
        self.assertNotIn(hashlib.sha256(SEED).hexdigest(), errors.getvalue())
        self.assertIn("no installation performed", errors.getvalue())

    def test_help_has_fund_affordance(self):
        for args in [["--help"], ["prepare", "--help"], ["claim", "--help"]]:
            output = io.StringIO()
            with self.assertRaises(SystemExit), contextlib.redirect_stdout(output):
                subject.main(args)
            self.assertIn("https://d-central.tech/fund/", output.getvalue())


if __name__ == "__main__":
    unittest.main()

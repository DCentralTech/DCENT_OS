#!/usr/bin/env python3
"""Ordinary-file payload and inert preparer-seam tests; no payload execution."""
import argparse
import ast
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("am2_matched_payload_under_test", HERE / "am2_matched_payload.py")
payload = importlib.util.module_from_spec(spec)
spec.loader.exec_module(payload)
PREPARER = HERE / "prepare_am2_ota_guest.py"
FIELDS = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")


def row(path):
    status = path.lstat()
    return dict(path=str(path), type="file", **{key: getattr(status, key) for key in FIELDS},
                sha256=hashlib.sha256(path.read_bytes()).hexdigest())


class MatchedPayloadTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="am2-matched-payload-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.serial = 0

    def fixture(self):
        self.serial += 1
        prefix = self.root / str(self.serial)
        prefix.mkdir()
        files = {}
        for name, mode in payload.MODES.items():
            path = prefix / "payload" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(("Source-authored inert role: " + name + "\n").encode())
            path.chmod(mode)
            files[name] = row(path)
        receipt = dict(schema="ROOT-AM2-matched-helper-scripts-packaging/v1",
            accepted=True, failures=[], no_payload_execution=True, no_compile=True,
            no_install=True, full_rootfs_qualified=False,
            tar_whole_members_and_metadata_equal=True,
            payload_root=str(prefix / "payload"), files=files)
        return prefix, receipt, self.repin(prefix, receipt)

    def repin(self, prefix, receipt):
        raw = (json.dumps(receipt, sort_keys=True) + "\n").encode()
        (prefix / "CONSISTENCY.json").write_bytes(raw)
        return hashlib.sha256(raw).hexdigest()

    def guest(self):
        path = self.root / ("guest-" + str(self.serial))
        path.mkdir()
        return path

    def seams(self, preflight, pack):
        source = ast.parse(PREPARER.read_text(), filename=str(PREPARER))
        selected = [node for node in source.body if isinstance(node, ast.FunctionDef)
                    and node.name in {"preflight_guest", "pack_checked_guest"}]
        self.assertEqual(len(selected), 2)
        namespace = dict(verify_installed_payload=payload.verify_installed_payload,
                         preflight_package=preflight, pack_guest=pack)
        exec(compile(ast.Module(body=selected, type_ignores=[]), str(PREPARER), "exec"), namespace)
        return namespace

    def test_valid_payload_replaces_stale_guest_roles_and_preserves_exact_modes(self):
        prefix, receipt, pin = self.fixture()
        original = {name: dict(value) for name, value in receipt["files"].items()}
        verified = payload.verify_payload(prefix, pin)
        guest = self.guest()
        for name in payload.MODES:
            target = guest / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b"stale donor file\n")
        (guest / "unrelated").write_bytes(b"preserve\n")
        joined = payload.install_payload(verified, guest)
        self.assertEqual(set(joined["guest_files"]), set(payload.MODES))
        for name, mode in payload.MODES.items():
            self.assertEqual((guest / name).read_bytes(), (prefix / "payload" / name).read_bytes())
            self.assertEqual(stat.S_IMODE((guest / name).stat().st_mode), mode)
            self.assertEqual(row(prefix / "payload" / name), original[name])
        self.assertEqual((guest / "unrelated").read_bytes(), b"preserve\n")

    def test_wrong_receipt_pin_or_incomplete_verdict_refuses(self):
        prefix, receipt, pin = self.fixture()
        with self.assertRaises(ValueError):
            payload.verify_payload(prefix, "0" * 64)
        for key, value in (("accepted", False), ("accepted", 1), ("schema", "old"),
                           ("failures", ["failure"]), ("no_install", False),
                           ("full_rootfs_qualified", True), ("tar_whole_members_and_metadata_equal", False)):
            with self.subTest(key=key, value=value):
                other = dict(receipt, **{key: value})
                with self.assertRaises(ValueError):
                    payload.verify_payload(prefix, self.repin(prefix, other))

    def test_duplicate_receipt_keys_refuse(self):
        prefix, _, _ = self.fixture()
        raw = b'{"accepted":false,"accepted":true}\n'
        (prefix / "CONSISTENCY.json").write_bytes(raw)
        with self.assertRaises(ValueError):
            payload.verify_payload(prefix, hashlib.sha256(raw).hexdigest())

    def test_missing_extra_or_escaping_role_refuses(self):
        for fault in ("missing-file", "extra-file", "missing-row", "extra-row", "escaping-row"):
            with self.subTest(fault=fault):
                prefix, receipt, pin = self.fixture()
                name = next(iter(payload.MODES))
                if fault == "missing-file":
                    (prefix / "payload" / name).unlink()
                elif fault == "extra-file":
                    (prefix / "payload/extra").write_bytes(b"extra")
                elif fault == "missing-row":
                    del receipt["files"][name]
                    pin = self.repin(prefix, receipt)
                elif fault == "extra-row":
                    receipt["files"]["extra"] = receipt["files"][name]
                    pin = self.repin(prefix, receipt)
                else:
                    receipt["files"][name]["path"] = str(prefix / "elsewhere")
                    pin = self.repin(prefix, receipt)
                with self.assertRaises((ValueError, FileNotFoundError)):
                    payload.verify_payload(prefix, pin)

    def test_wrong_source_mode_or_changed_bytes_refuse(self):
        prefix, receipt, pin = self.fixture()
        name = "usr/libexec/dcentos/prepare_am2_fabric_boot.py"
        path = prefix / "payload" / name
        path.chmod(0o755)
        receipt["files"][name] = row(path)
        with self.assertRaises(ValueError):
            payload.verify_payload(prefix, self.repin(prefix, receipt))
        prefix, _, pin = self.fixture()
        path = prefix / "payload" / name
        path.write_bytes(b"changed body\n")
        with self.assertRaises(ValueError):
            payload.verify_payload(prefix, pin)

    def test_symlink_and_hardlink_payload_inputs_refuse(self):
        for fault in ("symlink", "hardlink"):
            with self.subTest(fault=fault):
                prefix, _, pin = self.fixture()
                name = next(iter(payload.MODES))
                path = prefix / "payload" / name
                external = prefix / "kept-source"
                path.rename(external)
                if fault == "symlink":
                    path.symlink_to(external)
                else:
                    os.link(external, path)
                with self.assertRaises(ValueError):
                    payload.verify_payload(prefix, pin)

    def test_changed_payload_after_verification_refuses_before_guest_writes(self):
        for fault in ("body", "namespace"):
            with self.subTest(fault=fault):
                prefix, _, pin = self.fixture()
                verified = payload.verify_payload(prefix, pin)
                path = prefix / "payload" / (next(iter(payload.MODES)) if fault == "body" else "extra")
                path.write_bytes(b"later mutation\n")
                guest = self.guest()
                with self.assertRaises(ValueError):
                    payload.install_payload(verified, guest)
                self.assertEqual(list(guest.iterdir()), [])

    def test_destination_alias_hardlink_or_temporary_collision_refuses(self):
        for fault in ("symlink-parent", "hardlinked-file", "temporary"):
            with self.subTest(fault=fault):
                prefix, _, pin = self.fixture()
                verified = payload.verify_payload(prefix, pin)
                guest = self.guest()
                target = guest / next(iter(payload.MODES))
                target.parent.mkdir(parents=True)
                if fault == "symlink-parent":
                    target.parent.rename(guest / "kept-directory")
                    target.parent.symlink_to(guest / "kept-directory", target_is_directory=True)
                elif fault == "hardlinked-file":
                    target.write_bytes(b"keep\n")
                    os.link(target, guest / "keep-link")
                else:
                    target.with_name("." + target.name + ".matched-payload.tmp").write_bytes(b"keep\n")
                with self.assertRaises(ValueError):
                    payload.install_payload(verified, guest)
        for fault in ("same-payload", "inside-prefix", "ancestor"):
            with self.subTest(overlap=fault):
                prefix, receipt, pin = self.fixture()
                verified = payload.verify_payload(prefix, pin)
                if fault == "same-payload":
                    guest = prefix / "payload"
                elif fault == "inside-prefix":
                    guest = prefix / "nested-guest"
                    guest.mkdir()
                else:
                    guest = prefix.parent
                before = {name: row(Path(item["path"])) for name, item in receipt["files"].items()}
                receipt_before = row(prefix / "CONSISTENCY.json")
                with self.assertRaises(ValueError):
                    payload.install_payload(verified, guest)
                self.assertEqual(row(prefix / "CONSISTENCY.json"), receipt_before)
                self.assertEqual({name: row(Path(item["path"])) for name, item in receipt["files"].items()}, before)

    def test_preflight_rejects_changed_postimage_before_calling_other_code(self):
        prefix, _, pin = self.fixture()
        verified = payload.verify_payload(prefix, pin)
        guest = self.guest()
        report = dict(matched_payload=payload.install_payload(verified, guest))
        (guest / next(iter(payload.MODES))).write_bytes(b"mutated\n")
        calls = []
        seams = self.seams(lambda path: calls.append("preflight"), lambda path: {})
        with self.assertRaises(ValueError):
            seams["preflight_guest"](guest, report, verified)
        self.assertEqual(calls, [])

    def test_preflight_cannot_silently_mutate_a_verified_package(self):
        prefix, _, pin = self.fixture()
        verified = payload.verify_payload(prefix, pin)
        guest = self.guest()
        report = dict(matched_payload=payload.install_payload(verified, guest))
        def mutate(path):
            (path / next(iter(payload.MODES))).write_bytes(b"mutated\n")
            return "inert preflight"
        seams = self.seams(mutate, lambda path: {})
        with self.assertRaises(ValueError):
            seams["preflight_guest"](guest, report, verified)

    def test_pack_cannot_silently_mutate_a_verified_package(self):
        prefix, _, pin = self.fixture()
        verified = payload.verify_payload(prefix, pin)
        guest = self.guest()
        report = dict(matched_payload=payload.install_payload(verified, guest))
        def mutate(path):
            (path / next(iter(payload.MODES))).chmod(0o600)
            return dict(inert_pack=True)
        seams = self.seams(lambda path: "inert preflight", mutate)
        with self.assertRaises(ValueError):
            seams["pack_checked_guest"](guest, report, verified)

    def test_valid_preflight_and_pack_join_retains_package_epoch(self):
        prefix, _, pin = self.fixture()
        verified = payload.verify_payload(prefix, pin)
        guest = self.guest()
        report = dict(matched_payload=payload.install_payload(verified, guest))
        calls = []
        seams = self.seams(lambda path: calls.append("preflight") or "inert preflight",
                           lambda path: calls.append("pack") or dict(inert_pack=True))
        seams["preflight_guest"](guest, report, verified)
        self.assertEqual(seams["pack_checked_guest"](guest, report, verified), dict(inert_pack=True))
        self.assertEqual(calls, ["preflight", "pack"])
        self.assertEqual(report["host_package_test"], "inert preflight")

    def test_legacy_seams_do_not_require_or_invent_matched_payload(self):
        calls = []
        seams = self.seams(lambda path: calls.append("preflight") or "legacy",
                           lambda path: calls.append("pack") or {})
        report = {}
        seams["preflight_guest"](self.root, report)
        seams["pack_checked_guest"](self.root, report)
        self.assertEqual(calls, ["preflight", "pack"])
        self.assertNotIn("matched_payload", report)

    def test_actual_refresh_skips_mutable_package_sources_and_installs_payload_last(self):
        prefix, _, pin = self.fixture()
        verified = payload.verify_payload(prefix, pin)
        parent = self.root / "accepted-disposable-parent"
        guest = parent / "guest-ota-v-fixture"
        for name in ("usr/libexec/dcentos", "usr/sbin", "etc/init.d", "i01"):
            (guest / name).mkdir(parents=True, exist_ok=True)
        (guest / "i01/FIXTURE").write_text("dcent-i01-arm-kernel-ordinary-identity-v1\n")
        for name in payload.MODES:
            (guest / name).write_bytes(b"stale donor role\n")
        project = self.root / "fake-project"
        here = project / "scripts/first_install"
        overlay = project / "br2_external_dcentos/board/zynq/rootfs-overlay"
        sources = {
            here / "am2_native_ota_arm_guest.sh": b"#!/bin/sh\n# inert init fixture\n",
            overlay / "etc/init.d/S40network": b"network fixture\n",
            overlay / "etc/init.d/S99upgrade": b"upgrade fixture\n",
            project / "br2_external_dcentos/board/common/rootfs-overlay/usr/libexec/dcentos/dcentos-update-observer.py": b"observer fixture\n",
            project / "scripts/lib/sysupgrade_fixture.sh": b"#!/bin/sh\n# inert helper fixture\n",
            project / "br2_external_dcentos/board/zynq/am2-s19jpro/rootfs-overlay/usr/sbin/sysupgrade": b"sysupgrade fixture\n",
        }
        forbidden = {
            project / "scripts/lib/am2_ota_boot.py",
            project / "scripts/prepare_am2_fabric_boot.py",
            overlay / "usr/libexec/dcentos/am2-native-ota.sh",
            overlay / "usr/sbin/dcent-am2-ota-rollback",
            self.root / "unused-legacy-tools/am2-nand-window-armv7",
        }
        for path, body in sources.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(body)
        # These intentionally absent canonical package paths must never be read.
        self.assertTrue(all(not path.exists() for path in forbidden))
        copies, syntax = [], []
        def copy(source, destination):
            self.assertNotIn(source, forbidden)
            copies.append((source, destination))
            return shutil.copyfile(source, destination)
        class InertTar:
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def extractfile(self, name):
                self_outer.assertEqual(name, "sysupgrade-am2-s19j/fpga_bitstream.bit")
                return io.BytesIO(b"Source-authored inert bitstream bytes")
        self_outer = self
        def tar_open(path):
            self.assertEqual(path, guest / "i01/native-ota.tar")
            return InertTar()
        def mapped_path(value):
            return parent if str(value) == "/root/dcent-beta-i01-arm-guest" else Path(value)
        source = ast.parse(PREPARER.read_text(), filename=str(PREPARER))
        functions = [node for node in source.body if isinstance(node, ast.FunctionDef)
                     and node.name == "refresh_sources"]
        self.assertEqual(len(functions), 1)
        namespace = dict(Path=mapped_path, HERE=here, MATCHED_MODES=payload.MODES,
            verify_writer_bundle=lambda path: self.fail("legacy two-ELF verifier called in matched mode"),
            shutil=SimpleNamespace(copyfile=copy), tarfile=SimpleNamespace(open=tar_open),
            ota=SimpleNamespace(fit_from_raw=lambda raw: b"inert-fit:" + raw),
            subprocess=SimpleNamespace(run=lambda *args, **kwargs: syntax.append((args, kwargs))),
            install_payload=payload.install_payload, _sha=lambda raw: hashlib.sha256(raw).hexdigest())
        exec(compile(ast.Module(body=functions, type_ignores=[]), str(PREPARER), "exec"), namespace)
        report = namespace["refresh_sources"](guest, self.root / "unused-legacy-tools", verified)
        self.assertEqual({source for source, _ in copies}, set(sources))
        self.assertEqual((guest / "init").read_bytes(), sources[here / "am2_native_ota_arm_guest.sh"])
        self.assertEqual((guest / "usr/libexec/dcentos/sysupgrade-fixture.sh").read_bytes(), sources[project / "scripts/lib/sysupgrade_fixture.sh"])
        self.assertTrue(syntax)
        for name, mode in payload.MODES.items():
            self.assertEqual((guest / name).read_bytes(), verified["files"][name]["body"])
            self.assertEqual(stat.S_IMODE((guest / name).stat().st_mode), mode)
            self.assertNotIn(name, report["refreshed"])
        self.assertEqual(set(report["matched_payload"]["guest_files"]), set(payload.MODES))

    def test_cli_refresh_selection_uses_only_inert_dependencies(self):
        tree = ast.parse(PREPARER.read_text(), filename=str(PREPARER))
        main = [node for node in tree.body if isinstance(node, ast.If)
                and isinstance(node.test, ast.Compare) and isinstance(node.test.left, ast.Name)
                and node.test.left.id == "__name__"]
        self.assertEqual(len(main), 1)
        code = compile(ast.Module(body=main[0].body, type_ignores=[]), str(PREPARER), "exec")
        calls = []
        token = object()
        def verify(path, pin):
            calls.append(("verify", path, pin))
            return token
        namespace = dict(argparse=argparse, Path=Path, json=json,
            verify_payload=verify,
            refresh_sources=lambda *args: calls.append(("refresh", args)) or {},
            build=lambda *args: self.fail("refresh must not build or generate keys"),
            preflight_guest=lambda *args: calls.append(("preflight", args)),
            pack_checked_guest=lambda *args: calls.append(("pack", args)) or {})
        args = ["prepare", "--refresh", "--guest", str(self.root),
                "--matched-payload", str(self.root / "bundle"), "--matched-payload-sha256", "a" * 64]
        with mock.patch.object(sys, "argv", args), contextlib.redirect_stdout(io.StringIO()):
            exec(code, namespace)
        self.assertEqual(calls[1], ("refresh", (self.root, None, token)))
        self.assertEqual([call[0] for call in calls], ["verify", "refresh", "preflight"])
        for tail in (["--tools", "legacy"], ["--matched-payload-sha256", "pin"],
                     ["--matched-payload", "bundle"], ["--matched-payloa", "bundle"], []):
            bad = ["prepare", "--refresh", "--guest", str(self.root)] + tail
            if tail == ["--tools", "legacy"]:
                bad += ["--matched-payload", "bundle", "--matched-payload-sha256", "a" * 64]
            with self.subTest(tail=tail), mock.patch.object(sys, "argv", bad), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as error:
                    exec(code, dict(namespace))
                self.assertEqual(error.exception.code, 2)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Regression tests for the ESP target registry and its release consumers."""

from __future__ import annotations

import importlib.util
import json
import hashlib
import copy
import tempfile
import sys
import os
import shutil
import subprocess
import unittest
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

from target_matrix import (  # noqa: E402
    ROOT,
    load_manifest,
    require_valid,
    targets_for_scope,
    validate_manifest,
)
from promotion_candidate import create_descriptor, canonical_bytes  # noqa: E402
from hardware_evidence import sha256_file  # noqa: E402


def _find_runnable_pwsh() -> str | None:
    candidates = ["/snap/powershell/current/opt/powershell/pwsh", shutil.which("pwsh")]
    for candidate in candidates:
        if not candidate or not Path(candidate).is_file():
            continue
        try:
            probe = subprocess.run([candidate, "-NoProfile", "-Command", "exit 0"],
                                   capture_output=True, text=True, timeout=10)
            if probe.returncode == 0:
                return candidate
        except (OSError, subprocess.SubprocessError):
            continue
    return None


def load_verifier():
    path = ROOT / "scripts" / "verify_ota_package.py"
    spec = importlib.util.spec_from_file_location("verify_ota_package", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TargetMatrixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.data = load_manifest()
        require_valid(cls.data)

    def test_ds4432u_registry_and_package_matrix(self):
        expected = {
            "bitaxe-max": ["2.2", "102"],
            "bitaxe-ultra": ["0.11", "201", "202", "203", "204", "205"],
            "bitaxe-supra": ["400", "401"], "nerdaxe": ["4004"],
        }
        affected = {t["board_target"]: t["ds4432u"] for t in self.data["targets"] if "ds4432u" in t}
        self.assertEqual({k: v["revisions"] for k, v in affected.items()}, expected)
        self.assertEqual({v["install_policy"] for v in affected.values()}, {"lab-only"})
        self.assertEqual({k for k, v in affected.items() if v["all_revisions"]}, {"bitaxe-max", "nerdaxe"})
        from target_matrix import package_eligible
        self.assertEqual(
            {row["board_target"] for row in targets_for_scope(self.data, "public") if package_eligible(row)},
            {"bitaxe-gamma", "bitaxe-hex-ultra", "bitaxe-hex-supra"},
        )
        self.assertEqual({t["board_target"] for t in targets_for_scope(self.data, "public")},
                         {"bitaxe-max", "bitaxe-ultra", "bitaxe-supra", "bitaxe-gamma",
                          "bitaxe-hex-ultra", "bitaxe-hex-supra"})
        for row in self.data["targets"]:
            if row["board_target"] in expected:
                self.assertEqual(row["support_tier"], "experimental")
                self.assertIn("unverified-physical-rail-cut", row["blockers"])
                self.assertFalse(package_eligible(row))
        invalid_public = copy.deepcopy(self.data)
        next(t for t in invalid_public["targets"] if t["board_target"] == "bitaxe-gamma")["install_policy"] = "lab-only"
        self.assertTrue(validate_manifest(invalid_public))
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp)
            reviewed = fixture / "reviewed.txt"
            reviewed.write_text("\n".join(sorted(expected)) + "\n")
            from check_ds4432u_targets import check
            self.assertEqual(check(ROOT / "esp-targets.json", reviewed), sorted(expected))
            with self.assertRaises(FileNotFoundError):
                check(fixture / "missing.json", reviewed)
            for name in ("dcentaxe-hal", "knowledge-base"):
                (fixture / name).symlink_to(ROOT / name, target_is_directory=True)
            planted = copy.deepcopy(self.data)
            next(t for t in planted["targets"] if t["board_target"] == "bitaxe-max")["ds4432u"]["install_policy"] = "public-beta"
            registry = fixture / "esp-targets.json"
            registry.write_text(json.dumps(planted))
            with self.assertRaisesRegex(ValueError, "DS4432U"):
                check(registry, reviewed)

        changed = copy.deepcopy(self.data)
        next(t for t in changed["targets"] if t["board_target"] == "bitaxe-ultra")["ds4432u"]["revisions"].remove("204")
        self.assertTrue(any("DS4432U" in err for err in validate_manifest(changed)))

    def test_ds4432u_packagers_and_candidates_fail_before_output(self):
        target = next(t for t in self.data["targets"] if t["board_target"] == "nerdaxe")
        with self.assertRaisesRegex(ValueError, "DS4432U"):
            create_descriptor(self.data, target, "nerdaxe-unit-test", "a" * 40, "1234567890",
                              sha256_file(ROOT / "esp-targets.json"), "0.3.0")
        stamp = b"DCENTAXE-RAIL-V1[bitaxe-gamma|default]"
        pwsh = _find_runnable_pwsh()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build = root / "build/esp-idf-sys-fixture/out/build"
            for name in ("bootloader/bootloader.bin", "partition_table/partition-table.bin", "ota_data_initial.bin"):
                path = build / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"fixture")
            (build / "sdkconfig").write_text(
                "CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y\n", encoding="utf-8"
            )
            stub = root / "converter"
            # Stand in for elf2image and merge_bin only. The packagers and
            # verifier still produce and check the real metadata and flash map.
            stub.write_text(f"#!{sys.executable} -IB\n" + """import os
from pathlib import Path
import sys
args = sys.argv[1:]
Path(os.environ["CONVERSION_MARKER"]).touch()
if "elf2image" in args:
    Path(args[args.index("--output") + 1]).write_bytes(Path(args[-1]).read_bytes())
else:
    pieces = args[args.index("80m") + 1:args.index("-o")]
    with Path(args[-1]).open("wb") as output:
        for offset, path in zip(pieces[::2], pieces[1::2]):
            output.seek(int(offset, 0))
            output.write(Path(path).read_bytes())
""")
            stub.chmod(0o755)
            scripts = ("package-firmware.sh", "package-firmware.ps1") if pwsh else ("package-firmware.sh",)
            for script in scripts:
                for index, (board, image, converts) in enumerate([
                    ("bitaxe-max", b"DCENTAXE-RAIL-V1[bitaxe-max|default]", False),
                    ("bitaxe-ultra", b"DCENTAXE-RAIL-V1[bitaxe-ultra|default]", False),
                    ("bitaxe-supra", b"DCENTAXE-RAIL-V1[bitaxe-supra|default]", False),
                    ("bitaxe-ultra", b"DCENTAXE-RAIL-V1[bitaxe-ultra|scoped-consent-v1]", False),
                    ("bitaxe-gamma", b"DCENTAXE-RAIL-V1[nerdaxe|default]", False),
                    ("bitaxe-gamma", stamp.replace(b"default", b"owner-override"), False),
                    ("bitaxe-gamma", stamp.replace(b"default", b"upstream-math"), False),
                    ("bitaxe-gamma", stamp * 2, False), ("bitaxe-gamma", b"", False),
                    ("bitaxe-gamma", stamp, True),
                ]):
                    with self.subTest(script=script, board=board, index=index):
                        elf = root / "dcentaxe"
                        elf.write_bytes(b"\x7fELF" + image)
                        out = root / f"{script}-{index}"
                        marker = root / f"visited-{script}-{index}"
                        env = {"PATH": os.defpath, "PYTHONDONTWRITEBYTECODE": "1",
                               "CONVERSION_MARKER": str(marker), "DOTNET_CLI_TELEMETRY_OPTOUT": "1"}
                        if script.endswith(".sh"):
                            cmd = ["sh", str(SCRIPT_DIR / script), str(root), board, "0.3.0", str(out)]
                            env.update(PYTHON=sys.executable, ESPTOOL=str(stub))
                        else:
                            cmd = [pwsh, "-NoProfile", "-File", str(SCRIPT_DIR / script),
                                   "-TargetDir", str(root), "-BoardTarget", board, "-Version", "0.3.0",
                                   "-OutDir", str(out), "-Python", sys.executable, "-Esptool", str(stub)]
                        run = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=30)
                        self.assertEqual(marker.exists(), converts, run.stderr)
                        if converts:
                            self.assertEqual(run.returncode, 0, run.stderr)
                            manifest, = out.glob("*-manifest.json")
                            load_verifier().verify_manifest(manifest, None, False, ROOT / "partitions.csv")
                        else:
                            self.assertNotEqual(run.returncode, 0)
                            self.assertIn("DS4432U", run.stderr)
                            self.assertFalse(out.exists())

        # Conversion can leave a binary even when subsequent verification fails.
        from unittest.mock import patch
        import production_gauntlet as gauntlet
        gamma = next(t for t in self.data["targets"] if t["board_target"] == "bitaxe-gamma")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            verification_ok = False

            def run(command, env):
                if "OUT_DIR" in env and not command[0] == sys.executable:
                    dest = Path(env["OUT_DIR"])
                    for name in ("factory.bin", "update.bin", "unverified.bin"):
                        (dest / name).write_bytes(b"fixture")
                    (dest / "pkg-manifest.json").write_text(json.dumps({"payloads": [
                        {"name": n, "path": n + ".bin"} for n in ("factory", "update")]}))
                return {"passed": verification_ok or "scripts/verify_ota_package.py" not in command}
            with patch.object(gauntlet, "target_environment", return_value=({}, root/"partitions.csv")), patch.object(gauntlet, "run_command", side_effect=run):
                result = gauntlet.package_gate(gamma, root, root)
            self.assertTrue(list(root.rglob("unverified.bin")))
            self.assertFalse(result["passed"])
            self.assertEqual(result["verified_files"], [])
            failed_dir = Path(result["manifest"]).parent
            verification_ok = True
            with patch.object(gauntlet, "target_environment", return_value=({}, root/"partitions.csv")), patch.object(gauntlet, "run_command", side_effect=run):
                proof = gauntlet.package_gate(gamma, root, root)
            self.assertTrue(proof["passed"])
            self.assertNotEqual(failed_dir, Path(proof["manifest"]).parent)
            self.assertEqual([Path(f).name for f in proof["verified_files"]],
                             ["pkg-manifest.json", "factory.bin", "update.bin"])
            workflow = (ROOT.parents[1]/".github/workflows/dcentos-esp-production-gauntlet.yml").read_text()
            self.assertIn("if: success() && matrix.package_eligible", workflow)
            self.assertIn("path: ${{ steps.gauntlet.outputs.files }}", workflow)

    def test_registry_has_every_compiled_board(self) -> None:
        self.assertEqual(len(self.data["targets"]), 37)
        self.assertEqual(len(targets_for_scope(self.data, "public")), 6)
        self.assertEqual(len(targets_for_scope(self.data, "internal")), 31)

    def test_hammer_is_fail_closed(self) -> None:
        hammer = [target for target in self.data["targets"] if target["board_target"].startswith("hammer-")]
        self.assertEqual(len(hammer), 7)
        for target in hammer:
            self.assertEqual(target["runtime_mode"], "identity-only")
            self.assertEqual(target["install_policy"], "blocked")
            self.assertEqual(target["package_policy"], "diagnostic")

    def test_hammer_can_only_leave_identity_mode_after_rail_and_thermal_blockers_close(self) -> None:
        data = copy.deepcopy(self.data)
        hammer = next(
            target for target in data["targets"] if target["board_target"] == "hammer-bc04"
        )
        hammer.update(
            runtime_mode="mining",
            install_policy="lab-only",
            package_policy="lab",
            blockers=["exact-sku-bench", "accepted-share", "ota-rollback", "sustained-soak"],
        )
        self.assertEqual(validate_manifest(data, validate_evidence=False), [])
        hammer["blockers"].append("trusted-thermal")
        self.assertTrue(
            any("trusted-thermal" in error for error in validate_manifest(data, validate_evidence=False))
        )

    def test_public_n16r8_requires_exact_receipt_production_policy(self) -> None:
        data = copy.deepcopy(self.data)
        lucky = next(
            target for target in data["targets"] if target["board_target"] == "lucky-lv08"
        )
        lucky.update(
            release_scope="public",
            support_tier="beta",
            evidence_level="host",
            install_policy="public-beta",
            package_policy="public",
        )
        self.assertTrue(
            any("public n16r8" in error for error in validate_manifest(data, validate_evidence=False))
        )

    def test_lucky_is_lab_only_without_bench_evidence(self) -> None:
        lucky = [target for target in self.data["targets"] if target["board_target"].startswith("lucky-")]
        self.assertEqual(len(lucky), 3)
        for target in lucky:
            self.assertEqual(target["evidence_level"], "none")
            self.assertEqual(target["install_policy"], "lab-only")
            self.assertIn("first-article", target["blockers"])

    def test_internal_binding_is_exact_when_explicitly_allowed(self) -> None:
        verifier = load_verifier()
        target = next(item for item in self.data["targets"] if item["board_target"] == "nerdqx")
        manifest = {
            "boardTarget": target["board_target"],
            "deviceModel": target["device_model"],
            "hardwareFamily": target["hardware_family"],
            "supportTier": target["support_tier"],
            "evidenceLevel": target["evidence_level"],
            "runtimeMode": target["runtime_mode"],
            "installPolicy": target["install_policy"],
            "packagePolicy": target["package_policy"],
            "flashLayout": target["flash_layout"],
            "productionBlockers": target["blockers"],
            "promotionReceiptId": target.get("promotion_receipt_id"),
            "promotionState": "registry",
            "promotionCandidateId": None,
            "promotionCandidateDescriptorSha256": None,
            "qualificationOnly": False,
            "hardwareEvidenceIndexSha256": hashlib.sha256(
                (ROOT / "hardware-evidence" / "index.json").read_bytes()
            ).hexdigest(),
        }
        verifier.verify_public_target_binding(manifest, True)
        manifest["promotionReceiptId"] = "forged-receipt"
        with self.assertRaises(SystemExit):
            verifier.verify_public_target_binding(manifest, True)
        manifest["promotionReceiptId"] = target.get("promotion_receipt_id")
        manifest["hardwareEvidenceIndexSha256"] = "0" * 64
        with self.assertRaises(SystemExit):
            verifier.verify_public_target_binding(manifest, True)
        manifest["hardwareEvidenceIndexSha256"] = hashlib.sha256(
            (ROOT / "hardware-evidence" / "index.json").read_bytes()
        ).hexdigest()
        manifest["deviceModel"] = "gamma"
        with self.assertRaises(SystemExit):
            verifier.verify_public_target_binding(manifest, True)

    def test_per_revision_tps546_packaging_and_ds4432u_lockout(self) -> None:
        from target_matrix import package_eligible
        ultra = next(t for t in self.data["targets"] if t["board_target"] == "bitaxe-ultra")
        supra = next(t for t in self.data["targets"] if t["board_target"] == "bitaxe-supra")
        max_row = next(t for t in self.data["targets"] if t["board_target"] == "bitaxe-max")
        # Blanket mixed-family targets remain locked out; explicit TPS546 revisions pass.
        self.assertFalse(package_eligible(ultra))
        self.assertFalse(package_eligible(ultra, revision="204"))
        self.assertTrue(package_eligible(ultra, revision="207"))
        self.assertFalse(package_eligible(supra))
        self.assertFalse(package_eligible(supra, revision="401"))
        self.assertTrue(package_eligible(supra, revision="402"))
        self.assertTrue(package_eligible(supra, revision="403"))
        # All-DS4432U target stays locked out even with a revision supplied.
        self.assertFalse(package_eligible(max_row, revision="102"))

    def test_packagers_require_matching_rollback_config(self) -> None:
        import rollback_build_inputs as rbi

        stamp = b"DCENTAXE-RAIL-V1[bitaxe-gamma|default]"
        pwsh = _find_runnable_pwsh()
        scripts = ("package-firmware.sh", "package-firmware.ps1") if pwsh else ("package-firmware.sh",)

        for mode, sdkconfig_text, extra_build, expect_ok in [
            ("missing-sdkconfig", None, False, False),
            ("disabled-rollback", "# CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE is not set\n", False, False),
            ("contradictory-rollback", "CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y\nCONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=n\n", False, False),
            ("ambiguous-sibling-builds", "CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y\n", True, False),
            ("valid-rollback", "CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y\n", False, True),
        ]:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                build = root / "build/esp-idf-sys-primary/out/build"
                for name in ("bootloader/bootloader.bin", "partition_table/partition-table.bin", "ota_data_initial.bin"):
                    p = build / name
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_bytes(b"fixture")
                if sdkconfig_text is not None:
                    (build / "sdkconfig").write_text(sdkconfig_text, encoding="utf-8")
                if extra_build:
                    alt = root / "build/esp-idf-sys-stale/out/build"
                    for name in ("bootloader/bootloader.bin", "partition_table/partition-table.bin", "ota_data_initial.bin"):
                        p = alt / name
                        p.parent.mkdir(parents=True, exist_ok=True)
                        p.write_bytes(b"fixture")
                    (alt / "sdkconfig").write_text("CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y\n", encoding="utf-8")

                # Direct Python resolver check
                if expect_ok:
                    resolved = rbi.resolve_rollback_build_inputs(root)
                    self.assertTrue(resolved["bootloader_rollback_enabled"])
                    self.assertEqual(len(resolved["sdkconfig_sha256"]), 64)
                else:
                    with self.assertRaises(rbi.RollbackInputError):
                        rbi.resolve_rollback_build_inputs(root)

                stub = root / "converter"
                stub.write_text(f"#!{sys.executable} -IB\n" + """import os
from pathlib import Path
import sys
args = sys.argv[1:]
Path(os.environ["CONVERSION_MARKER"]).touch()
if "elf2image" in args:
    Path(args[args.index("--output") + 1]).write_bytes(Path(args[-1]).read_bytes())
else:
    pieces = args[args.index("80m") + 1:args.index("-o")]
    with Path(args[-1]).open("wb") as output:
        for offset, path in zip(pieces[::2], pieces[1::2]):
            output.seek(int(offset, 0))
            output.write(Path(path).read_bytes())
""")
                stub.chmod(0o755)
                elf = root / "dcentaxe"
                elf.write_bytes(b"\x7fELF" + stamp)

                for script in scripts:
                    with self.subTest(mode=mode, script=script):
                        out = root / f"out-{script}-{mode}"
                        marker = root / f"visited-{script}-{mode}"
                        env = {"PATH": os.defpath, "PYTHONDONTWRITEBYTECODE": "1",
                               "CONVERSION_MARKER": str(marker), "DOTNET_CLI_TELEMETRY_OPTOUT": "1"}
                        if script.endswith(".sh"):
                            cmd = ["sh", str(SCRIPT_DIR / script), str(root), "bitaxe-gamma", "0.3.0", str(out)]
                            env.update(PYTHON=sys.executable, ESPTOOL=str(stub))
                        else:
                            cmd = [pwsh, "-NoProfile", "-File", str(SCRIPT_DIR / script),
                                   "-TargetDir", str(root), "-BoardTarget", "bitaxe-gamma", "-Version", "0.3.0",
                                   "-OutDir", str(out), "-Python", sys.executable, "-Esptool", str(stub)]
                        run = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=30)
                        self.assertEqual(marker.exists(), expect_ok, run.stderr)
                        if expect_ok:
                            self.assertEqual(run.returncode, 0, run.stderr)
                            manifest_path, = out.glob("*-manifest.json")
                            manifest_json = json.loads(manifest_path.read_text(encoding="utf-8"))
                            self.assertTrue(manifest_json["ota"].get("bootloaderRollbackEnabled"))
                            self.assertEqual(len(manifest_json["ota"].get("sdkconfigSha256", "")), 64)
                        else:
                            self.assertNotEqual(run.returncode, 0)
                            self.assertFalse(out.exists())

    def test_both_partition_layouts_are_parseable(self) -> None:
        verifier = load_verifier()
        standard = verifier.read_partition_table(ROOT / "partitions.csv")
        n16r8 = verifier.read_partition_table(ROOT / "partitions-16mb.csv")
        self.assertEqual(standard["ota_0"][1], 0x300000)
        self.assertEqual(n16r8["ota_0"][1], 0x400000)
        # #8: 8 MB standard partition table must fit strictly inside 8 MiB (0x800000).
        for name, (offset, size) in standard.items():
            self.assertLessEqual(
                offset + size,
                0x800000,
                f"partitions.csv partition {name!r} ends at {hex(offset + size)} > 0x800000",
            )
        for name, (offset, size) in n16r8.items():
            self.assertLessEqual(
                offset + size,
                0x1000000,
                f"partitions-16mb.csv partition {name!r} ends at {hex(offset + size)} > 0x1000000",
            )

    def test_qualification_binding_is_explicit_and_descriptor_hashed(self) -> None:
        verifier = load_verifier()
        source = next(
            item for item in self.data["targets"] if item["board_target"] == "lucky-lv08"
        )
        descriptor = create_descriptor(
            self.data,
            source,
            "lucky-lv08-unit-a-20260823",
            "a" * 40,
            "1786482223",
            sha256_file(ROOT / "esp-targets.json"),
            "0.3.0",
        )
        row = descriptor["registry_row"]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "candidate.json"
            path.write_bytes(canonical_bytes(descriptor))
            manifest = {
                "boardTarget": row["board_target"],
                "deviceModel": row["device_model"],
                "hardwareFamily": row["hardware_family"],
                "supportTier": row["support_tier"],
                "evidenceLevel": row["evidence_level"],
                "runtimeMode": row["runtime_mode"],
                "installPolicy": row["install_policy"],
                "packagePolicy": row["package_policy"],
                "flashLayout": row["flash_layout"],
                "productionBlockers": row["blockers"],
                "promotionReceiptId": row["promotion_receipt_id"],
                "promotionState": "qualification",
                "promotionCandidateId": descriptor["candidate_id"],
                "promotionCandidateDescriptorSha256": sha256_file(path),
                "qualificationOnly": True,
                "hardwareEvidenceIndexSha256": "b" * 64,
                "version": "0.3.0",
            }
            verifier.verify_public_target_binding(manifest, False, descriptor, path)
            manifest["promotionCandidateId"] = "forged"
            with self.assertRaises(SystemExit):
                verifier.verify_public_target_binding(manifest, False, descriptor, path)

    def test_packagers_consume_registry(self) -> None:
        shell = (ROOT / "scripts" / "package-firmware.sh").read_text(encoding="utf-8")
        powershell = (ROOT / "scripts" / "package-firmware.ps1").read_text(encoding="utf-8")
        self.assertIn("target_matrix.py", shell)
        self.assertIn("esp-targets.json", powershell)
        self.assertIn("hardwareEvidenceIndexSha256", shell)
        self.assertIn("hardwareEvidenceIndexSha256", powershell)
        self.assertIn("promotionReceiptId", shell)
        self.assertIn("promotionReceiptId", powershell)
        for token in (
            "promotionState",
            "promotionCandidateId",
            "promotionCandidateDescriptorSha256",
            "qualificationOnly",
        ):
            self.assertIn(token, shell)
            self.assertIn(token, powershell)
        self.assertIn("compiled promotion receipt ID", shell)
        self.assertIn("compiled promotion receipt ID", powershell)
        self.assertNotIn("bitaxe-max) printf", shell)

    def test_release_build_paths_pin_source_date_epoch(self) -> None:
        build_rs = (ROOT / "dcentaxe" / "build.rs").read_text(encoding="utf-8")
        gauntlet = (ROOT / "scripts" / "production_gauntlet.py").read_text(encoding="utf-8")
        shell = (ROOT / "scripts" / "build-matrix.sh").read_text(encoding="utf-8")
        powershell = (ROOT / "scripts" / "build-matrix.ps1").read_text(encoding="utf-8")
        self.assertIn('std::env::var("SOURCE_DATE_EPOCH")', build_rs)
        self.assertIn('env.setdefault("SOURCE_DATE_EPOCH", source_date_epoch())', gauntlet)
        self.assertIn("--candidate requires an explicit retained --dist-root", gauntlet)
        self.assertIn("export SOURCE_DATE_EPOCH", shell)
        self.assertIn("$env:SOURCE_DATE_EPOCH", powershell)
        release = (
            ROOT.parents[1] / ".github" / "workflows" / "dcentos-esp-release.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("SOURCE_DATE_EPOCH=$(git log -1 --format=%ct -- .)", release)
        self.assertIn("qualification package cannot publish", release)
        self.assertNotIn('"bitaxe-max" { return', powershell)

    def test_running_workflows_consume_registry(self) -> None:
        workflows = ROOT.parents[1] / ".github" / "workflows"
        release = (workflows / "dcentos-esp-release.yml").read_text(encoding="utf-8")
        internal = (workflows / "dcentos-esp-internal-boards.yml").read_text(encoding="utf-8")
        gauntlet = (workflows / "dcentos-esp-production-gauntlet.yml").read_text(encoding="utf-8")
        self.assertIn("target_matrix.py list --scope public", release)
        self.assertIn("target_matrix.py list --scope internal", internal)
        self.assertIn("production_gauntlet.py", gauntlet)
        self.assertIn("hardware_evidence.py validate", gauntlet)
        self.assertIn("test_hardware_evidence.py", gauntlet)
        self.assertIn("test_promotion_candidate.py", gauntlet)
        self.assertIn("test_hardware_session.py", gauntlet)


if __name__ == "__main__":
    unittest.main()

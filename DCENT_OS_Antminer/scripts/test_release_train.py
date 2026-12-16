#!/usr/bin/env python3
"""Tests for release_train.py (campaign Phase 0.7).

Run: py -3 -m pytest scripts/test_release_train.py -q   (from DCENT_OS_Antminer)

The suite never executes a real lane: run-mode behavior is exercised through
monkeypatched execution against temporary fixtures.
"""

from __future__ import annotations

import hashlib
import json
import importlib.util
import io
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from dataclasses import replace
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import release_train as train  # noqa: E402
import release_capsule_target_policy as capsule_policy  # noqa: E402
import runtime_image_manifest as runtime
import export_install_route_catalog as catalog


def toolbox_consumer():
    """Load the actual wheel consumer, not a permissive test-local imitation."""
    path = Path(train.DCENTOS_DIR).parent / "dcent-toolbox/src/dcent_toolbox/core/dcentos_install_matrix.py"
    spec = importlib.util.spec_from_file_location("train_test_toolbox_matrix", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


BOARD_DESC_FIXTURE = '''
pub enum ReleaseChannel { Beta, Stable, Unsupported }

impl BoardDesc {
    pub const fn am1_s9() -> Self {
        Self {
            board_target: "am1-s9",
            enablement: AM1_S9_PUBLIC_UPDATE_ENABLEMENT,
            release_channel: ReleaseChannel::Beta,
            mining_default_enabled: false,
        }
    }

    pub const fn am2_s17() -> Self {
        Self {
            board_target: "am2-s17p",
            enablement: ZYNQ_RUNTIME_ONLY_ENABLEMENT,
            release_channel: ReleaseChannel::Beta,
            mining_default_enabled: false,
        }
    }

    pub const fn am2_s19jpro() -> Self {
        Self {
            board_target: "am2-s19j",
            enablement: AM2_PUBLIC_UPDATE_ENABLEMENT,
            release_channel: ReleaseChannel::Unsupported,
            mining_default_enabled: false,
        }
    }
}
'''


@unittest.skipUnless(os.name == "posix", "real shell adapter runs under Linux")
class NativeBm1391AdapterTests(unittest.TestCase):
    def run_adapter(self, target, donor=True):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            shim = root / "sh"
            shim.write_text(
                "#!/usr/bin/env python3\n"
                "import json, os, pathlib, sys\n"
                "pathlib.Path(os.environ['DCENT_TEST_ARGV']).write_text(json.dumps(sys.argv[1:]))\n"
                "pathlib.Path(sys.argv[-1]).mkdir()\n",
                encoding="utf-8",
            )
            shim.chmod(0o755)
            captured = root / "argv.json"
            output = root / "image output"
            env = dict(os.environ, PATH=str(root) + os.pathsep + os.environ["PATH"],
                       DCENT_NATIVE_SD_ROOTFS="current root.squashfs",
                       DCENT_NATIVE_SD_BINARIES="current ARM binaries",
                       DCENT_TEST_ARGV=str(captured))
            env.pop("DCENT_BM1391_SD_DONOR", None)
            if donor:
                env["DCENT_BM1391_SD_DONOR"] = "exact " + target + " boot"
            result = subprocess.run(
                ["/bin/sh", str(Path(train.SCRIPT_DIR) / "build_native_am1_sd_beta.sh"),
                 target, str(output)], env=env, capture_output=True, text=True,
            )
            argv = json.loads(captured.read_text()) if captured.exists() else None
            guide = output / "TESTER_README.txt"
            return result, argv, guide.read_bytes() if guide.exists() else None

    def test_exact_bm1391_models_keep_explicit_inputs_and_canonical_guide(self):
        guide = Path(train.DCENTOS_DIR).parent / "dcent-toolbox/docs/BM1391_SD.md"
        for target in ("am1-s15", "am1-t15"):
            with self.subTest(target=target):
                result, argv, readme = self.run_adapter(target)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(Path(argv[0]).name, "build_sd_bm1391.sh")
                self.assertEqual(argv[1:5], [target, "exact " + target + " boot",
                                           "current root.squashfs", "current ARM binaries"])
                self.assertEqual(readme, guide.read_bytes())

    def test_missing_exact_donor_never_calls_an_image_builder(self):
        result, argv, guide = self.run_adapter("am1-s15", donor=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIsNone(argv)
        self.assertIsNone(guide)

    def test_unregistered_target_never_calls_an_image_builder(self):
        result, argv, guide = self.run_adapter("am1-s15-other")
        self.assertNotEqual(result.returncode, 0)
        self.assertIsNone(argv)
        self.assertIsNone(guide)


class AdmissionParserTests(unittest.TestCase):
    def test_parses_rings_per_board_target(self):
        table = train.parse_install_admissions(BOARD_DESC_FIXTURE)
        self.assertEqual(
            table,
            {
                "am1-s9": "Beta",
                "am2-s17p": "Beta",
                "am2-s19j": "Unsupported",
            },
        )

    def test_real_board_desc_parses_and_matches_expected_rings(self):
        dcentos_dir = train.DCENTOS_DIR
        table = train.load_admissions(dcentos_dir)
        self.assertGreater(len(table), 20)
        self.assertEqual(table.get("am1-s9"), "Beta")
        self.assertEqual(table.get("am2-s17p"), "Beta")
        self.assertEqual(table.get("am2-s19j"), "Beta")

    def test_helper_created_hydro_rows_reach_the_producer(self):
        table = train.load_admissions()
        for board in ("am2-s21plus-hydro-hv", "am2-s21xp-hydro-hv", "am2-s21e-hydro"):
            self.assertEqual(table[board], "Beta")
        for board in ("am2-s19pro-hydro-120", "am2-u3s21exph", "amlogic-s21ehydro"):
            self.assertEqual(table[board], "Unsupported")

    def test_empty_source_refuses(self):
        with self.assertRaises(train.TrainError):
            train.parse_install_admissions("")

    def test_unknown_missing_and_duplicate_registry_channels_refuse(self):
        for source in (BOARD_DESC_FIXTURE.replace("ReleaseChannel::Beta", "ReleaseChannel::Lab"),
                       BOARD_DESC_FIXTURE.replace("release_channel:", "absent_channel:"),
                       BOARD_DESC_FIXTURE + BOARD_DESC_FIXTURE):
            with self.assertRaises(train.TrainError):
                train.parse_install_admissions(source)


class CatalogChannelTests(unittest.TestCase):
    def test_export_joins_channel_to_registry_preserving_media_routes(self):
        document = catalog.build_catalog()
        channels = train.load_admissions()
        self.assertEqual(len(document["routes"]), 54)
        for row in document["routes"]:
            self.assertEqual(row["channel"], channels[row["board_target"]].lower())

    @unittest.skipUnless(os.name == "posix", "WSL read-only Git fallback")
    def test_windows_linked_worktree_uses_windows_git_readonly(self):
        failure = subprocess.CalledProcessError(128, ["git"])
        success = subprocess.CompletedProcess(["git.exe"], 0, "a" * 40 + "\n", "")
        with patch.object(catalog.shutil, "which", return_value="git.exe"), patch.object(catalog.subprocess, "run", side_effect=[failure, success]) as run:
            self.assertEqual(catalog._source_git_head(train.DCENTOS_DIR), "a" * 40)
        self.assertEqual([call.args[0][0] for call in run.call_args_list], ["git", "git.exe"])

    @unittest.skipUnless(shutil.which("git"), "requires Git")
    def test_catalog_provenance_follows_newest_source_change_only(self):
        with tempfile.TemporaryDirectory(prefix="dcent-catalog-history-") as temporary:
            root = Path(temporary)
            env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                       GIT_AUTHOR_NAME="Fixture", GIT_AUTHOR_EMAIL="fixture@example.invalid",
                       GIT_COMMITTER_NAME="Fixture", GIT_COMMITTER_EMAIL="fixture@example.invalid")

            def git(*args):
                return subprocess.check_output(["git", *args], cwd=root, env=env, text=True).strip()

            def commit(path, body):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(body)
                git("add", "--", str(path.relative_to(root)))
                git("commit", "-qm", "fixture change")
                return git("rev-parse", "HEAD")

            git("init", "-q")
            commit(root / "scripts/release_train.py", "old train\n")
            latest = commit(root / "dcentrald/dcentrald-common/src/board_desc.rs", "new policy\n")
            commit(root / "unrelated.txt", "unrelated history must not change provenance\n")
            self.assertEqual(catalog._source_git_head(str(root)), latest)
            latest = commit(root / "scripts/release_producer.py", "new producer\n")
            self.assertEqual(catalog._source_git_head(str(root)), latest)
            latest = commit(root / "scripts/release_capsule_target_policy.py", "new route policy\n")
            self.assertEqual(catalog._source_git_head(str(root)), latest)
            latest = commit(root / "scripts/export_install_route_catalog.py", "new presentation\n")
            commit(root / "unrelated.txt", "still unrelated\n")
            self.assertEqual(catalog._source_git_head(str(root)), latest)


class TargetTableTests(unittest.TestCase):
    def setUp(self):
        self.admissions = train.load_admissions()

    def test_every_target_resolves_a_known_ring(self):
        for target in train.TARGETS:
            self.assertIn(
                target.board_target,
                self.admissions,
                f"{target.name}: board_target {target.board_target} not in registry",
            )

    def test_all_beta_rows_have_truthful_plan_slots(self):
        slots = train.drop_targets(1)
        beta = {board for board, channel in self.admissions.items() if channel == "Beta"}
        self.assertEqual(len(beta), 54)
        self.assertEqual({slot.board_target for slot in slots if self.admissions[slot.board_target] == "Beta"}, beta)
        executable = [slot for slot in slots if self.admissions[slot.board_target] == "Beta" and train.plan_target(slot, self.admissions).executable]
        self.assertEqual(len(executable), 54)
        missing = [slot for slot in slots if self.admissions[slot.board_target] == "Beta" and not slot.lane_command]
        self.assertEqual(missing, [])
        t17e = next(slot for slot in slots if slot.board_target == "am2-t17e")
        self.assertEqual(t17e.install_route, train.ROUTE_SD_TRIAL)
        self.assertEqual(t17e.lane_command[3], "am2-t17e")
        native = next(slot for slot in slots if slot.name == "am3-s19k")
        self.assertEqual(native.board_target, "am3-s19k")
        self.assertEqual(native.producer, "am3-s19k")
        self.assertEqual(native.lane_command[3], "am3-s19k")

    def test_route_ring_consistency_all_targets(self):
        for target in train.TARGETS:
            planned = train.plan_target(target, self.admissions)
            self.assertEqual(
                planned.issues,
                [],
                f"{target.name}: {planned.issues}",
            )

    def test_policy_targets_resolve_and_match_board(self):
        aliases = train.load_aliases()
        for target in train.TARGETS:
            if not target.policy_target:
                continue
            record = capsule_policy.policy_for(target.policy_target)
            canonical = train.canonical_board_target(record.package_board, aliases)
            self.assertEqual(
                canonical,
                target.board_target,
                f"{target.name}: policy package_board {record.package_board!r} "
                f"does not canonicalize to {target.board_target!r}",
            )

    def test_am3_s19kpro_slot_is_its_own_denied_row_never_published(self):
        # am3-s19kpro (7-MTD S19k Pro NoPic) stays its OWN registered board_desc
        # row, never aliased onto 6-MTD am3-s19k, while uncaptured rows remain
        # Unsupported and fail closed.
        slot = next(t for t in train.TARGETS if t.name == "am3-s19kpro")
        self.assertEqual(slot.board_target, "am3-s19kpro")
        self.assertNotIn(
            ("am3-s19kpro", "am3-s19k"),
            train.load_aliases().items(),
            "alias would shadow the registered am3-s19kpro row",
        )
        admissions = train.load_admissions()
        self.assertEqual(admissions.get(slot.board_target), "Beta")
        self.assertEqual(admissions.get("am1-t9"), "Unsupported")
        self.assertEqual(slot.install_route, train.ROUTE_FIRST_INSTALL)

    def test_first_install_route_requires_public_beta_ring(self):
        denied = replace(
            next(t for t in train.TARGETS if t.name == "s9"),
            board_target="am1-t9",
        )
        planned = train.plan_target(denied, self.admissions)
        self.assertTrue(planned.hard_violation)

    def test_sd_trial_route_requires_publishable_channel(self):
        wrong_ring = replace(
            next(t for t in train.TARGETS if t.name == "s17-s17pro"),
            board_target="am1-t9",
        )
        planned = train.plan_target(wrong_ring, self.admissions)
        self.assertTrue(planned.hard_violation)

    def test_denied_ring_never_occupies_a_publish_route(self):
        # A Unsupported ring may only sit on operator-staged or self-update-only
        # slots (both are kept out of the public publish tree).  A Unsupported
        # ring on a first-install or SD-trial slot is a hard violation.
        for target in train.TARGETS:
            if target.install_route not in (
                train.ROUTE_FIRST_INSTALL,
                train.ROUTE_SD_TRIAL,
            ):
                continue
            ring = self.admissions[target.board_target]
            self.assertNotEqual(
                ring,
                "Unsupported",
                f"{target.name} occupies a publish route with a Unsupported ring",
            )

    def test_pending_route_requires_blocked_reason(self):
        unblocked = replace(
            next(t for t in train.TARGETS if t.name == "am2-t17e"),
            install_route=train.ROUTE_PENDING, lane_command=(), producer=None, blocked_reason="",
        )
        planned = train.plan_target(unblocked, self.admissions)
        self.assertTrue(planned.hard_violation)

    def test_am2_lane_selects_its_release_target(self):
        am2 = next(t for t in train.TARGETS if t.name == "am2-s19jpro")
        self.assertEqual(am2.lane_command[2:4], ("--producer", "am2-s19jpro"))
        self.assertFalse(am2.blocked_reason, "am2 lane parameterization landed")

    def test_capsule_names_validate_through_frozen_policy(self):
        from release_train import _today

        for target in train.TARGETS:
            if not target.policy_target:
                continue
            name = train.validate_capsule_name(target.policy_target, _today())
            stem = capsule_policy.policy_for(target.policy_target).release_stem
            self.assertTrue(name.startswith(stem + "_beta"))

    def test_expected_artifact_globs_resolve(self):
        date = "20260901"
        for target in train.TARGETS:
            if not target.expected_artifact:
                continue
            glob = train.expected_artifact_glob(target, date)
            self.assertNotIn("{", glob, f"{target.name}: unresolved placeholder in {glob}")


class FundLinkTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def _write(self, name, text):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path

    def test_tar_member_fund_link_found(self):
        tar_path = os.path.join(self.tmp, "capsule.tar")
        member = os.path.join(self.tmp, "README.md")
        self._write("README.md", "docs at https://d-central.tech/fund/ thanks")
        with tarfile.open(tar_path, "w") as tar:
            tar.add(member, arcname="README.md")
        ok, where = train.scan_fund_link(tar_path)
        self.assertTrue(ok)
        self.assertIn("README.md", where)

    def test_missing_fund_link_fails(self):
        tar_path = os.path.join(self.tmp, "capsule.tar")
        member = self._write("README.md", "no link here")
        with tarfile.open(tar_path, "w") as tar:
            tar.add(member, arcname="README.md")
        ok, _ = train.scan_fund_link(tar_path)
        self.assertFalse(ok)

    def test_sidecar_readme_satisfies_gate(self):
        img = self._write("image.img", "\0" * 64)
        self._write(
            "TESTER_README.txt",
            "DCENT_OS SD trial media.\nFund development: https://d-central.tech/fund/\n",
        )
        ok, where = train.scan_fund_link(img)
        self.assertTrue(ok)
        self.assertEqual(where, "sidecar TESTER_README.txt")

    def test_authenticated_release_metadata_ancillary_satisfies_bound_gate(self):
        # Shape documentation for the emitter fix: the fund URL inside the
        # signed .release.txt ancillary recorded in the result document
        # (drop1-20260922 latent: no emitter carried it, so the publication
        # gate failed all 12 tar lanes deterministically). The scanner here is
        # unchanged; the emitter-side guard is the static pin on the writer.
        self._write("capsule.tar", "\0" * 64)
        metadata = ("release_name=DCENTOS_S9_BETA_20260922\n"
                    "fund_url=https://d-central.tech/fund/\n")
        self._write("DCENTOS_S9_BETA_20260922.release.txt", metadata)
        document = {"files": {"primary": {"path": "capsule.tar"}},
                    "ancillary": [{"path": "DCENTOS_S9_BETA_20260922.release.txt",
                                   "size": len(metadata.encode())}]}
        ok, where = train.scan_result_fund_link(document, self.tmp)
        self.assertTrue(ok)
        self.assertEqual(where, "result ancillary DCENTOS_S9_BETA_20260922.release.txt")


class PublishStagingTests(unittest.TestCase):
    """Real signed packages and actual packaged-ELF verifier, never text stand-ins.

    The runner must hold the shared heavy lock for the one production ELF
    compilation in setUpClass. Every test reuses those immutable fixture bytes.
    """
    @classmethod
    def setUpClass(cls):
        from test_release_runtime_exports import package_fixture
        cls.shared_temporary = tempfile.TemporaryDirectory(prefix="dcent-train-package-")
        cls.addClassCleanup(cls.shared_temporary.cleanup)
        cls.fixture = package_fixture(Path(cls.shared_temporary.name) / "base")

    def setUp(self):
        import release_producer
        self.temporary = tempfile.TemporaryDirectory(prefix="dcent-train-publish-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.publish, self.staging = str(self.root / "publish"), str(self.root / "staging")
        self.output = self.root / "producer"
        self.output.mkdir()
        self.row = release_producer.get_producer("s9")
        self.artifact = self.output / self.row.primary_artifact
        for suffix in ("", ".sig", ".runtime-image.json", ".runtime-image.sig"):
            shutil.copyfile(str(self.fixture["artifact"]) + suffix, str(self.artifact) + suffix)
        (self.output / "TESTER_README.txt").write_text(train.FUND_URL + "\n", encoding="utf-8")
        self.key, self.pubkey = self.fixture["key"], self.fixture["pubkey"]
        environment = patch.dict(os.environ, DCENT_RELEASE_PUBKEY_FILE=str(self.pubkey), DCENT_RELEASE_SIGNING_KEY=str(self.key))
        environment.start()
        self.addCleanup(environment.stop)
        self.result = {"name": "s9", "board_target": "am1-s9", "channel": "beta", "version": "1.2.3",
                       "source_commit": "a" * 40, "hardware_recipe": "board-default",
                       "install_route": train.ROUTE_FIRST_INSTALL, "status": "built",
                       "fund_link": {"ok": True}, "producer_output_root": str(self.output),
                       "reproducibility": {"compared": True, "identical": True}}
        self.refresh()

    def refresh(self, ancillary=None):
        import release_producer
        ancillary = ["TESTER_README.txt"] if ancillary is None else ancillary
        signed = release_producer.create_result(
            self.output, self.row, "a" * 40, "1.2.3", "beta", self.artifact.name,
            ancillary, install_mode="target_sysupgrade")
        subject = self.output / "producer-result.json"
        subject.write_text(json.dumps(signed), encoding="utf-8")
        runtime.openssl("pkeyutl", "-sign", "-inkey", self.key, "-rawin", "-in", subject,
                        "-out", str(subject) + ".sig")
        self.result["producer_result"] = release_producer.create_result(
            self.output, self.row, "a" * 40, "1.2.3", "beta", self.artifact.name,
            ancillary + ["producer-result.json", "producer-result.json.sig"],
            install_mode="target_sysupgrade")
        record = self.result["producer_result"]["files"]["primary"]
        self.result["artifact"] = {"path": os.path.relpath(self.artifact, train.DCENTOS_DIR),
                                   "sha256": record["sha256"], "bytes": record["size"]}

    def publish_result(self):
        return train.stage_publish(self.result, self.publish, self.staging)

    def test_signed_actual_package_stages_every_bound_member_at_immutable_address(self):
        outcome = self.publish_result()
        self.assertTrue(outcome["staged"], outcome)
        destination = Path(train.DCENTOS_DIR) / outcome["path"]
        self.assertRegex(destination.parent.name, r"^[a-f0-9]{64}$")
        for record in outcome["files"]:
            self.assertEqual((Path(self.publish) / record["path"]).read_bytes(),
                             (self.output / Path(record["path"]).name).read_bytes())
        # Segment resume re-stages the same content address: complete staged
        # bytes are re-verified in place and reused unchanged.
        again = self.publish_result()
        self.assertTrue(again["staged"], again)
        self.assertEqual(again["files"], outcome["files"])
        # A tampered or partial staged directory is derived output, never
        # evidence: staging regenerates it from the still-verified capsule
        # originals and the healed bytes re-verify against the signed record.
        staged_member = Path(self.publish) / outcome["files"][0]["path"]
        original_member = staged_member.read_bytes()
        staged_member.write_bytes(original_member + b"tamper")
        healed = self.publish_result()
        self.assertTrue(healed["staged"], healed)
        self.assertEqual(staged_member.read_bytes(), original_member)
        staged_member.unlink()
        partial = self.publish_result()
        self.assertTrue(partial["staged"], partial)
        self.assertEqual(staged_member.read_bytes(), original_member)

    def test_only_bound_fund_link_members_count(self):
        self.refresh(ancillary=[])
        outcome = self.publish_result()
        self.assertFalse(outcome["staged"])
        self.assertIn("fund", outcome["reason"])

    def test_bm1391_board_publication_consults_native_media_gate(self):
        self.result["board_target"] = "am1-s15"
        self.result["producer_result"]["producer"] = "am1-s15"
        with patch.object(train, "verify_publication"), \
                patch.object(train, "validate_native_media_candidate", return_value={}) as gate:
            outcome = self.publish_result()
        self.assertTrue(outcome["staged"], outcome)
        gate.assert_called_once()
        self.assertEqual(gate.call_args[0][1].board_target, "am1-s15")

    def test_unsupported_or_wrong_board_and_wrong_route_are_refused(self):
        for field, value in (("board_target", "am3-s19kpro"), ("board_target", "am1-s9i"),
                             ("channel", "unsupported"), ("install_route", train.ROUTE_SD_TRIAL)):
            original = self.result[field]
            with self.subTest(field=field, value=value):
                self.result[field] = value
                self.assertFalse(self.publish_result()["staged"])
                self.result[field] = original

    def test_missing_each_signature_or_runtime_companion_is_refused(self):
        for suffix in (".sig", ".runtime-image.json", ".runtime-image.sig"):
            path = Path(str(self.artifact) + suffix)
            data = path.read_bytes()
            with self.subTest(suffix=suffix):
                path.unlink()
                self.assertFalse(self.publish_result()["staged"])
                path.write_bytes(data)

    def test_signed_arbitrary_payload_cannot_pass_as_a_runtime_image(self):
        self.artifact.write_bytes(b"arbitrary signed bytes with plausible sidecar")
        runtime.openssl("pkeyutl", "-sign", "-inkey", self.key, "-rawin", "-in", self.artifact,
                        "-out", str(self.artifact) + ".sig")
        self.refresh()
        self.assertFalse(self.publish_result()["staged"])

    def test_tampered_outer_signature_fails_even_with_refreshed_result_digest(self):
        Path(str(self.artifact) + ".sig").write_bytes(b"x" * 64)
        self.refresh()
        self.assertFalse(self.publish_result()["staged"])

    def test_changed_artifact_never_uses_earlier_verification(self):
        with self.artifact.open("ab") as stream:
            stream.write(b"changed")
        self.assertFalse(self.publish_result()["staged"])

    def test_result_cannot_select_another_file(self):
        self.result["artifact"]["path"] = str(self.output / "other.tar")
        self.assertFalse(self.publish_result()["staged"])

    def test_external_result_cannot_claim_a_different_source_commit(self):
        self.result["source_commit"] = "b" * 40
        self.result["producer_result"]["source_commit"] = "b" * 40
        outcome = self.publish_result()
        self.assertFalse(outcome["staged"])
        self.assertIn("signed producer identity", outcome["reason"])

    def test_unbuilt_target_cannot_stage(self):
        self.result["status"] = "blocked"
        self.assertFalse(self.publish_result()["staged"])

    def test_cohort_cli_verifies_exact_signed_members_and_refuses_different_selection(self):
        import release_producer
        document = dict(manifest_profile=release_producer.COHORT_PROFILE, cargo_variant="zynq",
                        source_commit="a" * 40, version="1.2.3", channel="beta",
                        results=[self.result["producer_result"]])
        path = self.root / "cohort.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        command = [sys.executable, str(Path(train.SCRIPT_DIR) / "release_producer.py"),
                   "verify-cohort-result", "--producer", "s9", "--source-commit", "a" * 40,
                   "--version", "1.2.3", "--channel", "beta", "--root", str(self.output),
                   "--result-json", str(path), "--pubkey", str(self.pubkey)]
        outcome = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual(outcome.returncode, 0, outcome.stderr)
        self.assertEqual(json.loads(outcome.stdout), document)
        command[command.index("s9")] = "am2-s19jpro"
        outcome = subprocess.run(command, capture_output=True, text=True)
        self.assertNotEqual(outcome.returncode, 0)
        self.assertEqual(outcome.stdout, "")

    def test_cumulative_manifest_has_verified_signature_and_immutable_member_urls(self):
        self.result["publish"] = self.publish_result()
        self.assertTrue(self.result["publish"]["staged"])
        target = next(target for target in train.TARGETS if target.name == "s9")
        path = self.root / "MANIFEST_DROP1.json"
        with patch.object(train, "load_admissions", return_value={"am1-s9": "Beta"}):
            train.write_manifest(str(path), 1, [self.result], "a" * 40, targets=[target],
                                 base_url="https://releases.example.test/dcentos", publish_root=self.publish)
        runtime.verify_signature(path, Path(str(path) + ".sig"), self.pubkey)
        document = json.loads(path.read_text())
        self.assertTrue(document["complete_selected_beta"])
        self.assertEqual(document["targets"][0]["release_channel"], "beta")
        for record in document["targets"][0]["files"]:
            self.assertIn("/beta/am1-s9/", record["url"])
            self.assertIn(record["path"], record["url"])
        path.write_bytes(path.read_bytes() + b"tamper")
        with self.assertRaises(ValueError):
            runtime.verify_signature(path, Path(str(path) + ".sig"), self.pubkey)

    def test_successful_second_process_without_result_cannot_reuse_first_artifact(self):
        import release_producer
        calls = []
        target = next(target for target in train.TARGETS if target.name == "s9")
        planned = train.plan_target(target, train.load_admissions())
        def execute(_target, _date, _scratch, _log, extra_args=()):
            calls.append(extra_args)
            if len(calls) == 1:
                root = Path(extra_args[extra_args.index("--output-root") + 1])
                root.mkdir(parents=True)
                for path in self.output.iterdir():
                    shutil.copyfile(path, root / path.name)
                result = release_producer.create_result(root, self.row, "a" * 40, "1.2.3", "beta",
                                                        self.artifact.name, ["TESTER_README.txt", "producer-result.json", "producer-result.json.sig"],
                                                        install_mode="target_sysupgrade")
                group = dict(manifest_profile=release_producer.COHORT_PROFILE, cargo_variant="zynq",
                             source_commit="a" * 40, version="1.2.3", channel="beta", results=[result])
                Path(extra_args[extra_args.index("--result-json") + 1]).write_text(json.dumps(group), encoding="utf-8")
            return 0, "test-process.log"
        with patch.object(train, "_execute_lane", side_effect=execute), patch.object(train, "_git_head", return_value="a" * 40), patch.object(train, "workspace_version", return_value="1.2.3"):
            outcome = train.run_lane(planned, "20260913", str(self.root / "repro"), set(), with_repro=True)
        self.assertEqual(len(calls), 2)
        self.assertEqual(outcome["status"], "repro-mismatch")
        self.assertFalse(outcome["reproducibility"]["identical"])


class SbomLaneTests(PublishStagingTests):
    """E5 design §1: the SBOM lane derives + signs SBOMs INSIDE stage_publish.

    SBOMs must be ordinary publish members (they ride targets[].files[], are
    covered by the manifest signature and per-file .sig siblings, and change
    the set_digest), never stowaways — a post-hoc file in a staged dir is
    destroyed by the next endgame pass, while the four SBOM members are
    re-derived deterministically and accepted byte-for-byte.
    """

    def setUp(self):
        super().setUp()
        self.publish2 = str(self.root / "publish2")

    def _evidence_documents(self):
        import hashlib
        primary = self.result["producer_result"]["files"]["primary"]
        artifact = {"path": "releases/fixture/" + self.artifact.name,
                    "size": primary["size"], "sha256": primary["sha256"]}
        rust = {"schema": "org.dcentral.dcentos.rust-dependency-inventory.v1",
                "created_at_utc": "2026-10-07T00:00:00+00:00",
                "artifact": artifact,
                "graph": {"components": [
                    {"name": "serde", "version": "1.0.200",
                     "source": "registry+https://github.com/rust-lang/crates.io-index",
                     "license_declared": "MIT OR Apache-2.0",
                     "features_enabled": ["std"], "manifest_path": "/Cargo.toml"}]}}
        buildroot = {"schema": "org.dcentral.dcentos.buildroot-legal-inventory.v1",
                     "created_at_utc": "2026-10-07T00:00:00+00:00",
                     "artifact": artifact,
                     "build": {"buildroot_commit": "b" * 40, "arch": "arm",
                               "target": "arm-buildroot-linux-musleabihf"},
                     "legal_info": {"files": [
                         {"path": "licenses/zlib-1.2.13/README",
                          "sha256": "ab" * 32, "size": 100}]}}
        return rust, buildroot

    def _add_evidence(self, rust=None, buildroot=None):
        """Publish the dependency-evidence pair as authenticated ancillary members."""
        default_rust, default_buildroot = self._evidence_documents()
        rust, buildroot = rust or default_rust, buildroot or default_buildroot
        for document, suffix in ((rust, ".rust-dependencies.json"),
                                 (buildroot, ".buildroot-legal.json")):
            (self.output / (self.artifact.name + suffix)).write_text(
                json.dumps(document), encoding="utf-8")
        self.refresh(ancillary=["TESTER_README.txt",
                                self.artifact.name + ".rust-dependencies.json",
                                self.artifact.name + ".buildroot-legal.json"])

    def _sbom_names(self):
        names = {self.artifact.name + suffix for suffix in
                 (".sbom.cyclonedx.json", ".sbom.spdx.json")}
        return names | {name + ".sig" for name in names}

    def test_sbom_lane_publishes_signed_members_and_changes_the_content_address(self):
        self._add_evidence()
        plain = train.stage_publish(self.result, self.publish, self.staging)
        self.assertTrue(plain["staged"], plain)
        staged = train.stage_publish(self.result, self.publish2, self.staging, sbom=True)
        self.assertTrue(staged["staged"], staged)
        self.assertEqual(len(staged["files"]), len(plain["files"]) + 4)
        self.assertTrue(self._sbom_names()
                        <= {Path(record["path"]).name for record in staged["files"]})
        # The SBOM bytes are INSIDE the content address: +4 members rotate it.
        self.assertNotEqual(Path(staged["path"]).parent.name,
                            Path(plain["path"]).parent.name)
        by_name = {Path(record["path"]).name: record for record in staged["files"]}
        for name in sorted(self._sbom_names()):
            self.assertEqual(set(by_name[name]), {"path", "size", "sha256"})
            if not name.endswith(".sig"):
                subject = Path(self.publish2) / by_name[name]["path"]
                signature = Path(self.publish2) / by_name[name + ".sig"]["path"]
                runtime.verify_signature(subject, signature, self.pubkey)
                document = json.loads(subject.read_text(encoding="utf-8"))
                if "cyclonedx" in name:
                    self.assertEqual(document["bomFormat"], "CycloneDX")
                    self.assertEqual(document["specVersion"], "1.6")
                else:
                    self.assertEqual(document["spdxVersion"], "SPDX-2.3")

    def test_sbom_members_ride_the_signed_manifest_targets_files(self):
        self._add_evidence()
        self.result["publish"] = train.stage_publish(self.result, self.publish,
                                                     self.staging, sbom=True)
        self.assertTrue(self.result["publish"]["staged"])
        target = next(target for target in train.TARGETS if target.name == "s9")
        path = self.root / "MANIFEST_DROP1.json"
        with patch.object(train, "load_admissions", return_value={"am1-s9": "Beta"}):
            train.write_manifest(str(path), 1, [self.result], "a" * 40, targets=[target],
                                 base_url="https://releases.example.test/dcentos",
                                 publish_root=self.publish)
        runtime.verify_signature(path, Path(str(path) + ".sig"), self.pubkey)
        files = json.loads(path.read_text(encoding="utf-8"))["targets"][0]["files"]
        names = {record["url"].rsplit("/", 1)[-1] for record in files}
        self.assertTrue(self._sbom_names() <= names)
        for record in files:
            self.assertEqual(set(record), {"path", "size", "sha256", "url"})
            # Feed-emitter contract: URL basename must equal the file name.
            self.assertTrue(record["url"].endswith("/" + Path(record["path"]).name))

    def test_post_hoc_files_are_destroyed_but_derived_sboms_are_accepted(self):
        self._add_evidence()
        outcome = train.stage_publish(self.result, self.publish, self.staging, sbom=True)
        self.assertTrue(outcome["staged"], outcome)
        staged_dir = (Path(self.publish) / outcome["files"][0]["path"]).parent
        cyclonedx = self.artifact.name + ".sbom.cyclonedx.json"
        original = (staged_dir / cyclonedx).read_bytes()
        # A post-hoc 5th file is tampering by the _staged_bytes_match contract:
        # the next endgame pass destroys the staged tree and re-derives it.
        stowaway = staged_dir / "STOWAWAY.txt"
        stowaway.write_text("dropped after staging", encoding="utf-8")
        again = train.stage_publish(self.result, self.publish, self.staging, sbom=True)
        self.assertTrue(again["staged"], again)
        self.assertFalse(stowaway.exists(), "post-hoc files must be destroyed")
        # The four SBOM members ARE records: deterministic re-derivation stages
        # the identical content address with identical bytes.
        self.assertEqual(again["files"], outcome["files"])
        self.assertEqual((staged_dir / cyclonedx).read_bytes(), original)
        # Tampering with a derived SBOM heals the same way.
        (staged_dir / cyclonedx).write_bytes(original + b"tamper")
        healed = train.stage_publish(self.result, self.publish, self.staging, sbom=True)
        self.assertTrue(healed["staged"], healed)
        self.assertEqual((staged_dir / cyclonedx).read_bytes(), original)

    def test_sbom_lane_refuses_without_evidence_or_on_foreign_binding(self):
        # Missing evidence pair: fail-closed publication refusal, not a crash.
        outcome = train.stage_publish(self.result, self.publish, self.staging, sbom=True)
        self.assertFalse(outcome["staged"])
        self.assertIn("evidence", outcome["reason"])
        # Evidence bound to a different artifact than the authenticated primary:
        # rust and buildroot must AGREE (else the generator refuses first), so
        # tamper both to the same foreign digest.
        rust, buildroot = self._evidence_documents()
        rust["artifact"] = dict(rust["artifact"], sha256="c" * 64)
        buildroot["artifact"] = dict(buildroot["artifact"], sha256="c" * 64)
        self._add_evidence(rust=rust, buildroot=buildroot)
        foreign = train.stage_publish(self.result, self.publish, self.staging, sbom=True)
        self.assertFalse(foreign["staged"])
        self.assertIn("primary artifact", foreign["reason"])
        # The lane rides the signing lane: verify_publication still has its
        # trusted public key, but without the private signing key the SBOM
        # members cannot exist, so publication refuses fail-closed.
        environment = patch.dict(os.environ)
        os.environ.pop("DCENT_RELEASE_SIGNING_KEY", None)
        with environment:
            unkeyed = train.stage_publish(self.result, self.publish, self.staging, sbom=True)
        self.assertFalse(unkeyed["staged"])
        self.assertIn("signing lane", unkeyed["reason"])

    def test_unlisted_buildroot_evidence_cannot_feed_signed_sbom(self):
        # Put both matching inventories on disk, but authenticate ONLY the Rust record.
        rust, buildroot = self._evidence_documents()
        for document, suffix in ((rust, ".rust-dependencies.json"),
                                 (buildroot, ".buildroot-legal.json")):
            (self.output / (self.artifact.name + suffix)).write_text(
                json.dumps(document), encoding="utf-8")
        self.refresh(ancillary=["TESTER_README.txt",
                                self.artifact.name + ".rust-dependencies.json"])
        outcome = train.stage_publish(self.result, self.publish, self.staging, sbom=True)
        self.assertFalse(outcome["staged"])
        self.assertIn("buildroot-legal", outcome["reason"])
        # Re-signing with the exact Buildroot member succeeds.
        self._add_evidence(rust=rust, buildroot=buildroot)
        ok = train.stage_publish(self.result, self.publish, self.staging, sbom=True)
        self.assertTrue(ok["staged"], ok)

    def test_release_refuses_inventory_only_and_missing_sbom(self):
        # Enforce RG-26 compliance on an otherwise valid fixture: inventory-only fails,
        # and sbom=False fails even when compliance lineage is present.
        self._add_evidence()
        inv_only = train.stage_publish(self.result, self.publish, self.staging,
                                       sbom=True, require_compliance=True)
        self.assertFalse(inv_only["staged"])
        self.assertIn("source-lineage", inv_only["reason"])

        # Add complete source-lineage + source/legal-info archives, then test sbom=False refusal.
        import release_compliance as rc
        src_arc = self.output / "SOURCES-zynq.tar.gz"
        legal_arc = self.output / "legal-info-zynq.tar.gz"
        for arc, members in (
            (src_arc, {"SOURCE_META.json": json.dumps({
                "family": "zynq",
                "components": {"busybox": {"version": "1.36.1", "component_sha256": "e" * 64}},
            }).encode(),
                       "busybox-1.36.1/README": b"busybox source fixture\n"}),
            (legal_arc, {"legal-info/manifest.csv": b"PACKAGE,VERSION,LICENSE\nzlib,1.2.13,Zlib\n"}),
        ):
            with tarfile.open(arc, "w:gz") as tf:
                for mname, data in members.items():
                    ti = tarfile.TarInfo(mname)
                    ti.size = len(data)
                    tf.addfile(ti, io.BytesIO(data))
        primary = self.result["producer_result"]["files"]["primary"]
        lineage = {
            "schema": rc.LINEAGE_SCHEMA,
            "source_commit": "a" * 40,
            "board_target": "am1-s9",
            "family": "zynq",
            "delivery_mode": "source_archive",
            "artifact": primary,
            "legal_info_bundle": {
                "path": legal_arc.name, "size": legal_arc.stat().st_size,
                "sha256": hashlib.sha256(legal_arc.read_bytes()).hexdigest(),
            },
            "components": [{
                "kind": "rootfs-gpl", "name": "busybox", "version": "1.36.1",
                "component_sha256": "e" * 64,
                "source_archive": {
                    "path": src_arc.name, "size": src_arc.stat().st_size,
                    "sha256": hashlib.sha256(src_arc.read_bytes()).hexdigest(),
                },
            }],
        }
        lineage_name = self.artifact.name + rc.LINEAGE_SUFFIX
        (self.output / lineage_name).write_text(json.dumps(lineage), encoding="utf-8")
        self.refresh(ancillary=[
            "TESTER_README.txt",
            self.artifact.name + ".rust-dependencies.json",
            self.artifact.name + ".buildroot-legal.json",
            lineage_name,
            src_arc.name,
            legal_arc.name,
        ])
        no_sbom = train.stage_publish(self.result, self.publish, self.staging,
                                      sbom=False, require_compliance=True)
        self.assertFalse(no_sbom["staged"])
        self.assertIn("--sbom off refused", no_sbom["reason"])
        staged = train.stage_publish(self.result, self.publish, self.staging,
                                     sbom=True, require_compliance=True)
        self.assertTrue(staged["staged"], staged)

    def test_release_manifest_refuses_omitted_compliance_member(self):
        self._add_evidence()
        self.result["publish"] = train.stage_publish(self.result, self.publish,
                                                     self.staging, sbom=True)
        self.assertTrue(self.result["publish"]["staged"])
        # Drop one SBOM member from publish.files while keeping all remaining digests valid.
        trimmed = dict(self.result)
        trimmed["publish"] = dict(self.result["publish"], files=[
            rec for rec in self.result["publish"]["files"]
            if not rec["path"].endswith(".sbom.spdx.json")
        ])
        target = next(t for t in train.TARGETS if t.name == "s9")
        manifest_path = self.root / "MANIFEST_OMITTED.json"
        with patch.object(train, "load_admissions", return_value={"am1-s9": "Beta"}):
            with self.assertRaisesRegex(train.TrainError, "omitted from publish.files"):
                train.write_manifest(str(manifest_path), 1, [trimmed], "a" * 40,
                                     targets=[target],
                                     base_url="https://releases.example.test/dcentos",
                                     publish_root=self.publish)
        self.assertFalse(manifest_path.exists())


class SegmentResumeTests(PublishStagingTests):
    """Segmented drops: sealed lanes persist, re-verify from disk, and only
    the missing lanes rebuild — with exactly one endgame over the merged set.
    """

    def _verifiable_result(self, scratch: str):
        """setUp's s9 result with the on-disk evidence a sealed lane owes:
        run-dir-contained capsule output plus byte-identical pass-2 proof."""
        import release_producer
        output = Path(scratch) / "out-s9"
        output.mkdir(parents=True, exist_ok=True)
        row = release_producer.get_producer("s9")
        artifact = output / row.primary_artifact
        for suffix in ("", ".sig", ".runtime-image.json", ".runtime-image.sig"):
            shutil.copyfile(str(self.fixture["artifact"]) + suffix, str(artifact) + suffix)
        (output / "TESTER_README.txt").write_text(train.FUND_URL + "\n", encoding="utf-8")
        first = release_producer.create_result(output, row, "a" * 40, "1.2.3", "beta",
                                               artifact.name, ["TESTER_README.txt"],
                                               install_mode="target_sysupgrade")
        subject = output / "producer-result.json"
        subject.write_text(json.dumps(first), encoding="utf-8")
        runtime.openssl("pkeyutl", "-sign", "-inkey", self.key, "-rawin", "-in", subject,
                        "-out", str(subject) + ".sig")
        document = release_producer.create_result(
            output, row, "a" * 40, "1.2.3", "beta", artifact.name,
            ["TESTER_README.txt", "producer-result.json", "producer-result.json.sig"],
            install_mode="target_sysupgrade")
        record = document["files"]["primary"]
        # Pass-2 proof in the repro cohort tree with its full signed members.
        pass2_root = Path(scratch) / "cohort-zynq-repro" / "capsule" / "pass2-s9"
        pass2_root.mkdir(parents=True, exist_ok=True)
        for member in [*document["files"].values(), *document["ancillary"]]:
            shutil.copyfile(output / Path(member["path"]).name, pass2_root / Path(member["path"]).name)
        result = dict(self.result)
        result.update(producer_output_root=str(output), producer_result=document,
                      artifact={"path": os.path.relpath(artifact, train.DCENTOS_DIR),
                                "sha256": record["sha256"], "bytes": record["size"]},
                      reproducibility={"compared": True, "identical": True, "pass2_log": "pass2.log",
                                       "pass2_root": str(pass2_root), "pass2_document": document,
                                       "pass2_primary": {"path": artifact.name,
                                                         "sha256": record["sha256"]}})
        return result

    def test_sealed_result_rejects_tampering_and_removal(self):
        import release_producer
        import release_producer_evidence

        # The cohort-evidence layer needs a real capsule tree the plain
        # fixture lacks, so it is replaced by a SHAPE-ASSERTING stand-in: a
        # member document passed where a cohort group belongs must fail here
        # (round-2 critic U caught exactly that regression class).
        def evidence_contract(document, _root, producers, *_rest):
            self.assertEqual(document.get("manifest_profile"), release_producer.COHORT_PROFILE)
            self.assertEqual(document.get("source_commit"), "a" * 40)
            self.assertEqual(len(document["results"]), len(producers))
            # The evidence verifier derives the expected cohort owner from
            # rows[0]; members must arrive in invocation order, never as
            # per-member singletons (live refusal, Oct 1 2026).
            self.assertEqual([member["producer"] for member in document["results"]], producers)

        scratch = str(self.root / "run")
        result = self._verifiable_result(scratch)
        train.persist_segment_result(scratch, result)
        sealed = train.load_segment_results(scratch)
        self.assertEqual(list(sealed), ["s9"])
        with patch.object(release_producer_evidence, "verify_cohort_evidence", side_effect=evidence_contract):
            train.verify_sealed_segment_result(sealed["s9"], scratch, None)  # fixture bytes verify
            artifact_path = Path(sealed["s9"]["producer_output_root"]) / Path(sealed["s9"]["artifact"]["path"]).name
            original = artifact_path.read_bytes()
            artifact_path.write_bytes(original + b"tamper")
            with self.assertRaises((train.TrainError, ValueError)):
                train.verify_sealed_segment_result(sealed["s9"], scratch, None)
            artifact_path.write_bytes(original)
            # Forged reproducibility without signed pass-2 evidence, with
            # tampered pass-2 bytes, or aliasing the pass-1 capsule output
            # as its own pass-2, is refused outright.
            forged = json.loads(json.dumps(sealed["s9"]))
            forged["reproducibility"] = {"compared": True, "identical": True}
            with self.assertRaises((train.TrainError, ValueError)):
                train.verify_sealed_segment_result(forged, scratch, None)
            mismatched = json.loads(json.dumps(sealed["s9"]))
            pass2_artifact = Path(mismatched["reproducibility"]["pass2_root"]) / "dcentos-unit.tar"
            pass2_artifact.write_bytes(b"different rebuild")
            with self.assertRaises((train.TrainError, ValueError)):
                train.verify_sealed_segment_result(mismatched, scratch, None)
            pass2_artifact.write_bytes(original)
            aliased = json.loads(json.dumps(sealed["s9"]))
            aliased["reproducibility"]["pass2_root"] = aliased["producer_output_root"]
            with self.assertRaises((train.TrainError, ValueError)):
                train.verify_sealed_segment_result(aliased, scratch, None)
            outside = json.loads(json.dumps(sealed["s9"]))
            outside["reproducibility"]["pass2_root"] = str(self.root / "pass2-elsewhere")
            with self.assertRaises((train.TrainError, ValueError)):
                train.verify_sealed_segment_result(outside, scratch, None)
            # Capsule output outside the run directory is a graft, not a seal.
            grafted = json.loads(json.dumps(sealed["s9"]))
            grafted["producer_output_root"] = str(self.root / "elsewhere")
            with self.assertRaises(train.TrainError):
                train.verify_sealed_segment_result(grafted, scratch, None)
            os.remove(artifact_path)
            with self.assertRaises((train.TrainError, ValueError, OSError)):
                train.verify_sealed_segment_result(sealed["s9"], scratch, None)

    def test_sealed_invocations_reverify_as_ordered_cohort_groups(self):
        """Live refusal, Oct 1 2026: every member of one capsule invocation
        carries the FIRST member's build target as its stamped cohort owner,
        so members must re-verify together and in planned order — verifying
        any member against a singleton list computes a different owner and
        refuses honest evidence. Grouping is by the shared invocation log."""
        import release_producer
        import release_producer_evidence

        run = self.root / "run"
        capsule = run / "cohort-zynq" / "capsule"
        capsule.mkdir(parents=True, exist_ok=True)

        def lane(name: str, log: str) -> Dict:
            return {"name": name, "status": "built", "lane_log": log,
                    "producer_result": {"producer": name},
                    "producer_output_root": str(capsule),
                    "artifact": {"path": "scripts/release_train.py", "sha256": "0" * 64, "bytes": 1},
                    "source_commit": "a" * 40, "version": "1.2.3", "channel": "beta",
                    "hardware_recipe": "board-default"}

        shared = str(run / "cohort-zynq" / "cohort-seg1.log")
        resealed = str(run / "cohort-zynq" / "cohort-seg2.log")
        sealed = {
            "am1-s9i": lane("am1-s9i", shared),   # planned third of the invocation
            "am1-s9j": lane("am1-s9j", shared),   # planned second
            "s9": lane("s9", shared),             # planned first — the stamped owner
            "am1-s15": lane("am1-s15", resealed),  # a later partial-invocation seal
        }
        seen: List[List[str]] = []

        def evidence_contract(document, _root, producers, *_rest):
            seen.append(list(producers))
            self.assertEqual(document.get("manifest_profile"), release_producer.COHORT_PROFILE)
            self.assertEqual([member["producer"] for member in document["results"]], producers)

        with patch.object(train, "verify_publication"), \
             patch.object(train, "scan_result_fund_link", return_value=(True, "TESTER_README.txt")), \
             patch.object(release_producer, "verify_cohort"), \
             patch.object(release_producer_evidence, "verify_cohort_evidence", side_effect=evidence_contract):
            train.verify_sealed_segment_results(sealed, str(run), None,
                                                ["s9", "am1-s9j", "am1-s9i", "am1-s15"])
        # One evidence call per invocation; the shared-log invocation arrives
        # in planned order with the owner first — never per-member singletons.
        self.assertEqual(seen, [["s9", "am1-s9j", "am1-s9i"], ["am1-s15"]])

        # A sealed lane outside the planned drop is refused outright.
        with patch.object(train, "verify_publication"), \
             patch.object(train, "scan_result_fund_link", return_value=(True, "TESTER_README.txt")):
            with self.assertRaises(train.TrainError):
                train.verify_sealed_segment_results(sealed, str(run), None,
                                                    ["s9", "am1-s9j", "am1-s9i"])

    def test_segment_state_requires_known_schema(self):
        with self.assertRaises(train.TrainError):
            train.load_segment_state(str(self.root / "missing"))
        bad = self.root / "run2"
        (bad / "segments").mkdir(parents=True)
        (bad / "segments" / "state.json").write_text(json.dumps({"schema": "other"}), encoding="utf-8")
        with self.assertRaises(train.TrainError):
            train.load_segment_state(str(bad))

    def test_cohort_session_files_never_collide_or_truncate(self):
        target = replace(next(t for t in train.TARGETS if t.name == "s9"), lane_command=("bash", "x"))
        planned = train.plan_target(target, {"am1-s9": "Beta"})
        seen = []

        def execute(_target, _date, _scratch, log, extra_args=()):
            seen.append((_scratch + "/" + log, extra_args[extra_args.index("--result-json") + 1]))
            return 1, "failed.log"  # rc!=0 skips result parsing; naming is the subject

        with patch.object(train, "_execute_lane", side_effect=execute):
            for session in ("seg1", "seg2"):
                train._execute_cohort([planned], "20260924", str(self.root / "run"), session=session)
        self.assertNotEqual(seen[0][0], seen[1][0])
        self.assertNotEqual(seen[0][1], seen[1][1])
        self.assertTrue(seen[0][0].endswith("cohort-seg1.log"))
        self.assertTrue(seen[1][0].endswith("cohort-seg2.log"))
        self.assertTrue(seen[1][1].endswith("cohort-result-seg2.json"))

    def test_session_number_skips_artifacts_of_a_dead_unrecorded_session(self):
        """A crash between the first per-lane seals and the segment-record
        write leaves seg1 artifacts on disk with an empty segments list; the
        naive counter would reuse seg1, merging two invocations into one
        resume group (critic W RISK-1, Oct 2026)."""
        run = self.root / "run"
        cohort = run / "cohort-zynq"
        cohort.mkdir(parents=True, exist_ok=True)
        (cohort / "cohort-seg1.log").write_text("dead session log\n", encoding="utf-8")
        state = {"segments": []}
        self.assertEqual(train.next_segment_session(str(run), state), "seg2")
        (cohort / "cohort-result-seg2.json").write_text("{}", encoding="utf-8")
        self.assertEqual(train.next_segment_session(str(run), state), "seg3")
        state = {"segments": [{"session": "seg3"}]}
        self.assertEqual(train.next_segment_session(str(run), state), "seg4")
        # A clean run directory numbers from one.
        clean = self.root / "clean"
        clean.mkdir()
        self.assertEqual(train.next_segment_session(str(clean), {"segments": []}), "seg1")

    def test_stale_release_output_cleared_for_rebuilt_lanes_only(self):
        from release_producer import get_producer
        scratch = self.root / "run"
        target = next(t for t in train.TARGETS if t.name == "s9")
        planned = train.plan_target(target, {"am1-s9": "Beta"})
        variant = get_producer(target.producer).cargo_variant
        for tree in ("cohort-" + variant, "cohort-" + variant + "-repro"):
            releases = scratch / tree / "capsule" / "releases"
            releases.mkdir(parents=True)
            (releases / "DCENTOS_XIL1_S9_beta20260901").mkdir()
            (releases / "DCENTOS_XIL1_S9k_beta20260901").mkdir()
        with patch.object(train, "canonical_release_name", return_value="DCENTOS_XIL1_S9_beta20260901"):
            train.clear_stale_release_output(str(scratch), [planned], "20260901")
        for tree in ("cohort-" + variant, "cohort-" + variant + "-repro"):
            self.assertFalse((scratch / tree / "capsule" / "releases" / "DCENTOS_XIL1_S9_beta20260901").exists())
            self.assertTrue((scratch / tree / "capsule" / "releases" / "DCENTOS_XIL1_S9k_beta20260901").exists())

    def test_resume_refuses_a_dirty_working_tree(self):
        from subprocess import CompletedProcess
        real_run = subprocess.run

        def git_dirty(command, *args, **kwargs):
            if command[:3] == ["git", "status", "--porcelain"]:
                return CompletedProcess(command, 0, stdout=" M DCENT_OS_Antminer/scripts/release_train.py\n", stderr="")
            return real_run(command, *args, **kwargs)

        with patch.object(train.subprocess, "run", side_effect=git_dirty):
            with self.assertRaises(train.TrainError):
                train.require_clean_worktree("resume")
        clean = CompletedProcess(["git", "status", "--porcelain"], 0, stdout="", stderr="")
        with patch.object(train.subprocess, "run", return_value=clean):
            train.require_clean_worktree("resume")  # clean tree passes
        broken = CompletedProcess(["git", "status", "--porcelain"], 128, stdout="", stderr="not a repo")
        with patch.object(train.subprocess, "run", return_value=broken),                 redirect_stdout(io.StringIO()):
            train.require_clean_worktree("resume")  # git failure is loud but non-fatal

    @classmethod
    def board_fixture(cls, board: str) -> dict:
        """Board-matched signed package (inner tar members are board-named);
        reuses the class fixture's ELF and keys, so only repackaging runs."""
        cached = getattr(cls, "_board_fixtures", None)
        if cached is None:
            cached = cls._board_fixtures = {}
        if board not in cached:
            from test_release_runtime_exports import package_fixture
            cached[board] = package_fixture(
                Path(cls.shared_temporary.name) / ("fixture-" + board), board=board,
                key=cls.fixture["key"], pubkey=cls.fixture["pubkey"],
                daemon=cls.fixture["daemon"])
        return cached[board]

    def _canned_result(self, name, producer, base=None):
        """Fixture-backed built result for a second lane, mirroring refresh().

        `base` anchors the capsule output (and the byte-identical pass-2
        copy) inside a specific tree — segment resume requires capsule output
        contained in the run directory.
        """
        import release_producer
        root = base or self.root
        output = root / ("out-" + name)
        output.mkdir()
        row = release_producer.get_producer(producer)
        source = self.fixture if row.board_target == "am1-s9" else self.board_fixture(row.board_target)
        artifact = output / row.primary_artifact
        for suffix in ("", ".sig", ".runtime-image.json", ".runtime-image.sig"):
            shutil.copyfile(str(source["artifact"]) + suffix, str(artifact) + suffix)
        (output / "TESTER_README.txt").write_text(train.FUND_URL + "\n", encoding="utf-8")
        first = release_producer.create_result(output, row, "a" * 40, "1.2.3", "beta", artifact.name,
                                               ["TESTER_README.txt"],
                                               install_mode="target_sysupgrade")
        subject = output / "producer-result.json"
        subject.write_text(json.dumps(first), encoding="utf-8")
        runtime.openssl("pkeyutl", "-sign", "-inkey", self.key, "-rawin", "-in", subject,
                        "-out", str(subject) + ".sig")
        document = release_producer.create_result(
            output, row, "a" * 40, "1.2.3", "beta", artifact.name,
            ["TESTER_README.txt", "producer-result.json", "producer-result.json.sig"],
            install_mode="target_sysupgrade")
        record = document["files"]["primary"]
        # The pass-2 proof lives in the repro cohort tree with its full
        # signed member set, exactly as a real second-build capsule output.
        pass2_root = root / ("cohort-" + row.cargo_variant + "-repro") / "capsule" / ("pass2-" + name)
        pass2_root.mkdir(parents=True)
        for member in [*document["files"].values(), *document["ancillary"]]:
            shutil.copyfile(output / Path(member["path"]).name, pass2_root / Path(member["path"]).name)
        return {"name": name, "board_target": row.board_target, "ring": "Beta", "channel": "beta",
                "version": "1.2.3", "source_commit": "a" * 40, "hardware_recipe": "board-default",
                "install_route": row.install_route, "status": "built",
                "fund_link": {"ok": True, "where": "result ancillary TESTER_README.txt"},
                "producer_output_root": str(output), "producer_result": document,
                # Faithful lane_log: segment resume attributes sealed lanes to
                # their invocation (and its stamped cohort owner) by this log.
                "lane_log": str(root / f"canned-{name}-invocation.log"),
                "reproducibility": {"compared": True, "identical": True, "pass2_log": "pass2.log",
                                    "pass2_root": str(pass2_root), "pass2_document": document,
                                    "pass2_primary": {"path": artifact.name, "sha256": record["sha256"]}},
                "artifact": {"path": os.path.relpath(artifact, train.DCENTOS_DIR),
                             "sha256": record["sha256"], "bytes": record["size"]}}

    def test_cmd_run_segments_resume_and_finish_one_drop(self):
        import release_channel_feed
        targets = [next(t for t in train.TARGETS if t.name == name) for name in ("s9", "am2-s19jpro")]
        admissions = {"am1-s9": "Beta", "am2-s19j": "Beta"}
        home = self.root / "train-home"
        (home / "output" / ".release-train").mkdir(parents=True)
        real_dcentos = os.path.dirname(train.SCRIPT_DIR)
        matrix_destination = home / "docs" / "architecture"
        matrix_destination.mkdir(parents=True)
        shutil.copyfile(os.path.join(real_dcentos, "docs", "architecture", "hardware_enablement_matrix.json"),
                        str(matrix_destination / "hardware_enablement_matrix.json"))
        # load_aliases binds DCENTOS_DIR as a definition-time default argument,
        # so the real board registry file must exist under the patched root.
        board_destination = home / "dcentrald" / "dcentrald-common" / "src"
        board_destination.mkdir(parents=True)
        shutil.copyfile(os.path.join(real_dcentos, "dcentrald", "dcentrald-common", "src", "board_desc.rs"),
                        str(board_destination / "board_desc.rs"))
        # plan_target stats the lane script relative to the patched root.
        (home / "scripts").mkdir()
        shutil.copyfile(os.path.join(real_dcentos, "scripts", "build_release_capsule.sh"),
                        str(home / "scripts" / "build_release_capsule.sh"))
        builds: list = []
        dates: list = []
        canned: dict = {}
        producers = {"s9": "s9", "am2-s19jpro": "am2-s19jpro"}

        def fake_cohorts(planned, date, scratch, _skip, with_repro=False,
                         channel_base_url=None, session=None, on_result=None, recovered=None,
                         recovered_comparison=None, protect=None):
            names = [item.target.name for item in planned]
            builds.extend(names)
            dates.append(date)
            # Capsule output is created inside the run directory, exactly as
            # production cohort capsule trees live under the run root.
            for name in names:
                if name not in canned:
                    canned[name] = self._canned_result(name, producers[name], base=Path(scratch))
            outcomes = [json.loads(json.dumps(canned[name])) for name in names]
            if on_result is not None:
                for outcome in outcomes:
                    on_result(outcome)
            return outcomes

        def fake_emit(manifest, channel, _key, _pubkey, _minimum):
            channel.write_bytes(b"signed-feed")

        environment = patch.dict(os.environ, DCENT_RELEASE_BASE_URL="https://releases.example.test/dcentos/")
        environment.start()
        self.addCleanup(environment.stop)
        # Synthetic lane fixtures carry no dependency-evidence pair, so the
        # SBOM lane (default-on for numbered drops) would refuse publication;
        # the real-drop evidence contract is owned by SbomLaneTests.
        base_argv = ["--run", "--drop", "1", "--repro", "--minimum-version", "0.9.0",
                     "--sbom", "off",
                     "--channel-base-url", "https://releases.example.test/dcentos/channel/"]
        import release_producer
        import release_producer_evidence

        # Cohort-evidence stands in with a shape contract: the verifier must
        # receive a cohort GROUP document (regression guard for the
        # member-vs-group round-2 finding).
        def evidence_contract(document, _root, producers, *_rest):
            assert document.get("manifest_profile") == release_producer.COHORT_PROFILE
            assert len(document["results"]) == len(producers)

        patches = [
            patch.object(train, "DCENTOS_DIR", str(home)),
            patch.object(train, "drop_targets", return_value=targets),
            patch.object(train, "load_admissions", return_value=admissions),
            patch.object(train, "run_selected_cohorts", side_effect=fake_cohorts),
            patch.object(train, "_git_head", return_value="a" * 40),
            patch.object(train, "workspace_version", return_value="1.2.3"),
            patch.object(release_channel_feed, "emit", side_effect=fake_emit),
            patch.object(release_producer_evidence, "verify_cohort_evidence", side_effect=evidence_contract),
        ]
        for active in patches:
            active.start()
            self.addCleanup(active.stop)
        # Lane results are materialized lazily inside the fake cohort runner,
        # under the run directory the train created (capsule containment).

        # Segment 1 (pinned calendar date D1): one lane budget, clean exit.
        with patch.object(train, "_today", return_value="20260901"), \
                redirect_stdout(io.StringIO()) as captured:
            rc = train.main(base_argv + ["--stop-after-lanes", "1"])
        self.assertEqual(rc, 0, captured.getvalue())
        self.assertIn("SEGMENT_COMPLETE", captured.getvalue())
        self.assertIn("sealed=1/2 remaining=1 next=am2-s19jpro", captured.getvalue())
        self.assertEqual(builds, ["s9"])
        run_dirs = [p for p in (home / "output" / ".release-train").iterdir() if p.is_dir()]
        self.assertEqual(len(run_dirs), 1)
        run_dir = run_dirs[0]
        self.assertIn(f"run={run_dir.name}", captured.getvalue())
        self.assertTrue((run_dir / "segments" / "results" / "s9.json").is_file())
        state = json.loads((run_dir / "segments" / "state.json").read_text(encoding="utf-8"))
        self.assertEqual(state["drop"], 1)
        self.assertEqual(state["drop_date"], "20260901")
        self.assertEqual(len(state["segments"]), 1)
        self.assertEqual(state["segments"][0]["built"], ["s9"])
        status = json.loads((run_dir / "RUN_STATUS.json").read_text(encoding="utf-8"))
        self.assertFalse(status["complete_selected_beta"])
        self.assertEqual(status["deferred"], ["am2-s19jpro"])

        # A tampered sealed lane is refused before any new lane is built.
        tampered_artifact = Path(canned["s9"]["producer_output_root"]) / Path(canned["s9"]["artifact"]["path"]).name
        original_bytes = tampered_artifact.read_bytes()
        tampered_artifact.write_bytes(original_bytes + b"tamper")
        with redirect_stdout(io.StringIO()):
            rc = train.main(base_argv + ["--resume", run_dir.name])
        self.assertNotEqual(rc, 0)
        self.assertEqual(builds, ["s9"], "no lane may build after a sealed lane fails re-verification")
        tampered_artifact.write_bytes(original_bytes)

        # A corrupted pinned drop date is refused before anything builds.
        state_path = run_dir / "segments" / "state.json"
        state_document = json.loads(state_path.read_text(encoding="utf-8"))
        state_document["drop_date"] = "2099-13-99"
        state_path.write_text(json.dumps(state_document), encoding="utf-8")
        with redirect_stdout(io.StringIO()):
            rc = train.main(base_argv + ["--resume", run_dir.name])
        self.assertNotEqual(rc, 0)
        self.assertEqual(builds, ["s9"])
        state_document["drop_date"] = "20260901"
        state_path.write_text(json.dumps(state_document), encoding="utf-8")

        # Segment 2 (a DIFFERENT calendar date): the pinned drop date drives
        # the remaining lanes and the manifest name; build, resume, endgame.
        with patch.object(train, "_today", return_value="20260902"), \
                redirect_stdout(io.StringIO()) as captured:
            rc = train.main(base_argv + ["--resume", run_dir.name])
        self.assertEqual(rc, 0, captured.getvalue())
        self.assertEqual(builds, ["s9", "am2-s19jpro"])
        self.assertEqual(dates, ["20260901", "20260901"], "resume must build at the pinned drop date")
        manifests = list(run_dir.glob("MANIFEST_DROP1_*.json"))
        self.assertEqual(len(manifests), 1)
        self.assertIn("20260901", manifests[0].name)
        document = json.loads(manifests[0].read_text(encoding="utf-8"))
        self.assertEqual(sorted(row["board_target"] for row in document["targets"]), ["am1-s9", "am2-s19j"])
        self.assertTrue((run_dir / "beta.json").is_file())
        state = json.loads((run_dir / "segments" / "state.json").read_text(encoding="utf-8"))
        self.assertTrue(state["completed"])
        status = json.loads((run_dir / "RUN_STATUS.json").read_text(encoding="utf-8"))
        self.assertTrue(status["complete_selected_beta"])
        self.assertEqual(status["deferred"], [])

        # A completed drop is final: resuming it again is refused outright.
        with redirect_stdout(io.StringIO()):
            rc = train.main(base_argv + ["--resume", run_dir.name])
        self.assertNotEqual(rc, 0)

        # HEAD drift after any segment is an unrecoverable mismatch.
        with patch.object(train, "_git_head", return_value="b" * 40), \
                redirect_stdout(io.StringIO()):
            rc = train.main(base_argv + ["--resume", run_dir.name])
        self.assertNotEqual(rc, 0)

    def _orphaned_run(self, home, run_name="drop1-20260901-orphan", tampered=False):
        """A crashed session-1 run dir: capsule invocation complete, no state,
        no seals. Returns (run_dir, cohort capsule root, canned document)."""
        import release_producer
        run_dir = home / "output" / ".release-train" / run_name
        cohort = run_dir / "cohort-zynq"
        capsule = cohort / "capsule"
        capsule.mkdir(parents=True)
        result = self._canned_result("s9", "s9", base=capsule.parent)
        # The capsule root carries the invocation's member files.
        for member in [*result["producer_result"]["files"].values(), *result["producer_result"]["ancillary"]]:
            shutil.copyfile(Path(result["producer_output_root"]) / Path(member["path"]).name,
                            capsule / Path(member["path"]).name)
        group = {"manifest_profile": release_producer.COHORT_PROFILE, "cargo_variant": "zynq",
                 "source_commit": "a" * 40, "version": "1.2.3", "channel": "beta",
                 "results": [result["producer_result"]]}
        if tampered:
            group["results"][0]["files"]["primary"]["sha256"] = "0" * 64
        (cohort / "cohort-result-seg1.json").write_text(json.dumps(group), encoding="utf-8")
        return run_dir, capsule, result

    def test_orphaned_run_recovers_completed_invocation_without_rebuild(self):
        import release_channel_feed
        import release_producer
        import release_producer_evidence

        def evidence_contract(document, _root, producers, *_rest):
            assert document.get("manifest_profile") == release_producer.COHORT_PROFILE
            assert len(document["results"]) == len(producers)

        targets = [next(t for t in train.TARGETS if t.name == "s9")]
        admissions = {"am1-s9": "Beta"}
        home = self.root / "train-home"
        (home / "output" / ".release-train").mkdir(parents=True)
        real_dcentos = os.path.dirname(train.SCRIPT_DIR)
        for relative in ("docs/architecture/hardware_enablement_matrix.json",
                         "dcentrald/dcentrald-common/src/board_desc.rs",
                         "scripts/build_release_capsule.sh"):
            destination = home / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(os.path.join(real_dcentos, *relative.split("/")), str(destination))
        run_dir, capsule, canned = self._orphaned_run(home)

        calls = []

        def fake_execute_cohort(planned, _date, scratch, channel_base_url=None, session=None, protect=None):
            calls.append(scratch)
            # Only the repro pass may build: a byte-identical second result
            # in the repro cohort tree (members copied in place).
            repro_root = Path(scratch) / "capsule"
            repro_root.mkdir(parents=True, exist_ok=True)
            for member in [*canned["producer_result"]["files"].values(), *canned["producer_result"]["ancillary"]]:
                shutil.copyfile(capsule / Path(member["path"]).name, repro_root / Path(member["path"]).name)
            return {canned["producer_result"]["producer"]:
                    {"status": "built", "root": str(repro_root), "rc": 0,
                     "source_commit": "a" * 40, "log": "repro.log",
                     "document": canned["producer_result"]}}

        environment = patch.dict(os.environ, DCENT_RELEASE_BASE_URL="https://releases.example.test/dcentos/")
        environment.start()
        self.addCleanup(environment.stop)
        argv = ["--run", "--drop", "1", "--repro", "--minimum-version", "0.9.0",
                "--channel-base-url", "https://releases.example.test/dcentos/channel/",
                "--sbom", "off",
                "--resume", run_dir.name]
        with patch.object(train, "DCENTOS_DIR", str(home)), \
                patch.object(train, "drop_targets", return_value=targets), \
                patch.object(train, "load_admissions", return_value=admissions), \
                patch.object(train, "_git_head", return_value="a" * 40), \
                patch.object(train, "workspace_version", return_value="1.2.3"), \
                patch.object(train, "_today", return_value="20260902"), \
                patch.object(release_channel_feed, "emit",
                             side_effect=lambda m, c, k, p, mv: c.write_bytes(b"feed")), \
                patch.object(release_producer_evidence, "verify_cohort_evidence",
                             side_effect=evidence_contract), \
                patch.object(train, "_execute_cohort", side_effect=fake_execute_cohort), \
                redirect_stdout(io.StringIO()) as captured:
            rc = train.main(argv)
        self.assertEqual(rc, 0, captured.getvalue())
        # The completed invocation recovered: NO first-pass cohort build ran,
        # only the repro pass (in the -repro tree) rebuilt for comparison.
        self.assertEqual([os.path.basename(c) for c in calls], ["cohort-zynq-repro"])
        # Bootstrap derived the pins from the orphaned directory itself.
        state = json.loads((run_dir / "segments" / "state.json").read_text(encoding="utf-8"))
        self.assertEqual(state["git_head"], "a" * 40)
        self.assertEqual(state["drop_date"], "20260901")
        self.assertTrue(state["orphan_adopted"])
        self.assertEqual(state["segments"][-1]["recovered"], ["s9"])
        self.assertTrue((run_dir / "segments" / "results" / "s9.json").is_file())
        self.assertTrue(list(run_dir.glob("MANIFEST_DROP1_20260901.json")))

    def test_orphaned_run_with_tampered_invocation_falls_back_to_rebuild(self):
        import release_producer_evidence
        home = self.root / "train-home2"
        (home / "output" / ".release-train").mkdir(parents=True)
        run_dir, _capsule, _canned = self._orphaned_run(home, tampered=True)
        planned = train.plan_target(next(t for t in train.TARGETS if t.name == "s9"),
                                    {"am1-s9": "Beta"})
        with patch.object(release_producer_evidence, "verify_cohort_evidence"):
            recovered, adopted = train.recover_completed_invocations(str(run_dir), [planned], None)
        self.assertEqual(recovered, {}, "a tampered invocation must not be adopted")
        self.assertEqual(adopted, set())

    def test_bootstrap_refuses_inconsistent_or_undated_orphans(self):
        home = self.root / "train-home3"
        (home / "output" / ".release-train").mkdir(parents=True)
        empty = home / "output" / ".release-train" / "drop1-20260901-empty"
        empty.mkdir()
        with self.assertRaises(train.TrainError):
            train.bootstrap_orphaned_segment_state(str(empty), 1, False)
        mixed = home / "output" / ".release-train" / "drop1-20260901-mixed"
        (mixed / "cohort-zynq").mkdir(parents=True)
        for commit in ("a" * 40, "b" * 40):
            (mixed / "cohort-zynq" / f"cohort-result-{commit[:4]}.json").write_text(
                json.dumps({"source_commit": commit}), encoding="utf-8")
        with self.assertRaises(train.TrainError):
            train.bootstrap_orphaned_segment_state(str(mixed), 1, False)


class MediaQualificationTests(unittest.TestCase):
    def test_native_media_gate_rejects_placeholder_bytes(self):
        import release_producer
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "dcentos-sd.img"
            path.write_bytes(b"placeholder")
            key = Path(directory) / "pub.pem"
            # A real key keeps the failure on the image side (missing media
            # constructs), not on key deserialization.
            subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519",
                            "-out", str(key)], check=True, capture_output=True)
            with self.assertRaises((ValueError, OSError)):
                train.validate_native_media_candidate(
                    str(path), release_producer.get_producer("am1-s15"),
                    "1.2.3", "beta", str(key), "board-default")

    def test_native_media_gate_delegates_to_the_capsule_reader(self):
        import release_producer
        row = release_producer.get_producer("am1-t15")
        sentinel = {"validated": True}
        with patch.object(release_producer, "verify_native_media", return_value=sentinel) as router:
            outcome = train.validate_native_media_candidate(
                "media.img", row, "1.2.3", "beta", "pub.pem", "board-default")
        self.assertIs(outcome, sentinel)
        args, kwargs = router.call_args
        self.assertEqual(args, (Path("media.img"), row, "1.2.3", "beta", Path("pub.pem")))
        self.assertEqual(kwargs, {"hardware_recipe": "board-default"})


class ProducerPublicationNameTests(unittest.TestCase):
    def test_every_producer_target_resolves_its_canonical_stem(self):
        # drop1-20260922 latents: t17e/s17e and s19a/s19plus lacked
        # firmware_release_name.sh arms; the capsule exits at the provenance
        # gate only ~15 h in. Sweep the whole matrix so the class is closed.
        import release_producer
        name_script = Path(train.DCENTOS_DIR) / "scripts" / "firmware_release_name.sh"
        for row in release_producer.list_producers():
            with self.subTest(producer=row.producer):
                completed = subprocess.run(
                    ["sh", str(name_script), row.build_target, "beta", "20260922"],
                    capture_output=True, text=True)
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertEqual(completed.stdout.strip().rsplit("_beta", 1)[0],
                                 row.release_stem)

    def test_every_linaro_defconfig_declares_its_toolchain_features(self):
        # drop1-20260922 run-25 lane 20 latent: the BB defconfigs used the
        # Linaro 7.2.1 toolchain without declaring FORTRAN/OPENMP, and the
        # external-toolchain check hard-errors on available-but-unselected
        # capabilities (buildroot/toolchain/helpers.mk). Sweep EVERY file
        # carrying that toolchain — zynq defconfigs, the amlogic fragment,
        # and the first-install recovery defconfig — so the class stays
        # closed (critics Q+R fold: fragment/recovery are the same hazard).
        configs = Path(train.DCENTOS_DIR) / "br2_external_dcentos" / "configs"
        candidates = [*configs.glob("*_defconfig"), *configs.glob("*.fragment"),
                      *(Path(train.DCENTOS_DIR) / "scripts" / "first_install").glob("*_defconfig")]
        users = [p for p in sorted(candidates)
                 if not p.name.endswith("_full_defconfig")
                 and "gcc-linaro-7.2.1" in p.read_text(encoding="utf-8", errors="replace")]
        self.assertGreaterEqual(len(users), 10, "expected the known Linaro toolchain family")
        for path in users:
            with self.subTest(file=path.name):
                lines = [line.strip() for line in
                         path.read_text(encoding="utf-8", errors="replace").splitlines()]
                self.assertIn("BR2_TOOLCHAIN_EXTERNAL_FORTRAN=y", lines)
                self.assertIn("BR2_TOOLCHAIN_EXTERNAL_OPENMP=y", lines)


class RunModeTests(unittest.TestCase):
    """run_lane against a fake lane executable — never a real build."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.scratch = os.path.join(self.tmp, "scratch")
        os.makedirs(self.scratch)

    def _fake_lane(self, body):
        program = os.path.join(self.tmp, "fake_lane.cmd")
        with open(program, "w", encoding="utf-8") as handle:
            handle.write("@echo off\n" + body if os.name == "nt" else "#!/bin/sh\n" + body)
        os.chmod(program, 0o755 if os.name != "nt" else stat.S_IWRITE)
        return program

    def _target(self, program, artifact_name):
        return train.TrainTarget(
            name="fake",
            drops=(1,),
            board_target="am1-s9",
            policy_target="s9",
            lane_kind="s9_release_capsule",
            lane_command=("true",),  # replaced below by monkeypatched exec
            expected_artifact=artifact_name,
            install_route=train.ROUTE_FIRST_INSTALL,
            reproducible=False,
        )

    def test_blocked_target_is_recorded_not_run(self):
        target = replace(
            next(t for t in train.TARGETS if t.name == "am3-s19kpro"),
            blocked_reason="test",
        )
        planned = train.plan_target(target, train.load_admissions())
        result = train.run_lane(planned, "20260901", self.scratch, set())
        self.assertEqual(result["status"], "blocked")

    def test_lane_failure_recorded_with_rc(self):
        target = replace(
            next(t for t in train.TARGETS if t.name == "s9"),
            lane_command=(sys.executable, "-c", "import sys; sys.exit(3)"),
        )
        planned = train.plan_target(target, train.load_admissions())
        result = train.run_lane(planned, "20260901", self.scratch, set())
        self.assertEqual(result["status"], "lane-failed")
        self.assertEqual(result["lane_rc"], 3)

    def test_skip_short_circuits(self):
        target = next(t for t in train.TARGETS if t.name == "s9")
        planned = train.plan_target(target, train.load_admissions())
        result = train.run_lane(planned, "20260901", self.scratch, {"s9"})
        self.assertEqual(result["status"], "skipped")

    def test_incomplete_run_cannot_create_a_signed_manifest(self):
        target = next(target for target in train.TARGETS if target.name == "s9")
        path = os.path.join(self.tmp, "MANIFEST.json")
        with self.assertRaisesRegex(train.TrainError, "incomplete"):
            train.write_manifest(path, 1, [{"name": "s9", "status": "blocked"}], "a" * 40,
                                 targets=[target], base_url="https://release.example.test/", publish_root=self.tmp)
        self.assertFalse(Path(path).exists())

    def test_toolbox_row_matches_matrix_schema_fields(self):
        row = train.emit_toolbox_row(
            {
                "board_target": "am2-s17p",
                "ring": "Beta",
                "install_route": train.ROUTE_SD_TRIAL,
                "channel": train.CHANNEL_EXPBETA,
                "artifact": None,
            }
        )
        consumer = toolbox_consumer()
        self.assertEqual(set(row), consumer._ROW_FIELDS)
        path = Path(self.scratch) / "strict-policy.json"
        path.write_text(json.dumps({"schema": 4, "targets": [row]}), encoding="utf-8")
        loaded = consumer.load_enablement_matrix(path)
        self.assertEqual(loaded[0].board_target, "am2-s17p")
        self.assertNotIn("experimental_acknowledgment_required", row)
        self.assertTrue(row["public_beta_install"])

    def test_every_train_target_exports_a_strictly_loadable_policy_matrix(self):
        document = train.emit_toolbox_matrix([
            {"board_target": target.board_target} for target in train.TARGETS
        ])
        path = Path(self.scratch) / "all-targets.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        loaded = toolbox_consumer().load_enablement_matrix(path)
        self.assertEqual({row.board_target for row in loaded}, {target.board_target for target in train.TARGETS})

    def test_release_metadata_cannot_mint_policy_or_duplicate_targets(self):
        result = {"board_target": "am1-t9", "install_route": train.ROUTE_FIRST_INSTALL,
                  "public_beta_install": True, "ring": "Beta", "artifact_sha256": "a" * 64}
        document = train.emit_toolbox_matrix([result, result])
        self.assertEqual(len(document["targets"]), 1)
        row = document["targets"][0]
        self.assertFalse(row["public_beta_install"])
        self.assertEqual(row, train.load_toolbox_policy()["am1-t9"])
        self.assertNotIn("artifact_sha256", row)

    def test_unknown_or_malformed_policy_never_produces_a_fallback_row(self):
        with self.assertRaises(train.TrainError):
            train.emit_toolbox_row({"board_target": "future-miner"})
        with self.assertRaises(train.TrainError):
            train.emit_toolbox_matrix([])
        path = Path(self.scratch) / "bad-policy.json"
        for document in (
            {"schema": 3, "targets": [{"board_target": "am1-s9"}]},
            {"schema": 4, "targets": [{"board_target": "am1-s9"}] * 2},
            {"schema": 4, "targets": []},
        ):
            path.write_text(json.dumps(document), encoding="utf-8")
            with self.assertRaises(train.TrainError):
                train.load_toolbox_policy(str(path))

    def test_skipped_debug_target_fails_without_signing_a_manifest(self):
        target = next(target for target in train.TARGETS if target.name == "s9")
        planned = train.plan_target(target, train.load_admissions())
        policy = train.load_toolbox_policy()
        admissions = train.load_admissions()
        with (patch.object(train, "DCENTOS_DIR", self.scratch),
              patch.object(train, "load_admissions", return_value=admissions),
              patch.object(train, "workspace_version", return_value="1.2.3"),
              patch.object(train, "plan_target", return_value=planned),
              patch.object(train, "load_toolbox_policy", return_value=policy),
              patch.dict(os.environ, DCENT_RELEASE_SIGNING_KEY="unused-test", DCENT_RELEASE_PUBKEY_FILE="unused-test"),
              redirect_stdout(io.StringIO())):
            code = train.main(["--run", "--debug-subset", "--target", "s9", "--skip", "s9"])
        self.assertEqual(code, 1)
        statuses = list(Path(self.scratch).glob("output/.release-train/*/RUN_STATUS.json"))
        self.assertEqual(len(statuses), 1)
        self.assertFalse(json.loads(statuses[0].read_text())["complete_selected_beta"])
        self.assertEqual(list(statuses[0].parent.glob("MANIFEST*")), [])

    def test_repro_not_requested_is_honest(self):
        target = replace(
            next(t for t in train.TARGETS if t.name == "s9"),
            lane_command=(sys.executable, "-c", "print('ok')"),
        )
        planned = train.plan_target(target, train.load_admissions())
        result = train.run_lane(planned, "20260901", self.scratch, set())
        # the lane "succeeds" but produces no capsule artifact
        self.assertIn(result["status"], ("artifact-unqualified", "lane-failed"))
        self.assertIsNone(result["reproducibility"])


class BoundedLaneOutputTests(unittest.TestCase):
    def test_lane_uses_resolved_bash_and_retains_environment(self):
        shell = (Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Git/bin/bash.exe"
                 if os.name == "nt" else Path(shutil.which("bash") or ""))
        self.assertTrue(shell.is_file(), "Bash is required for release acceptance")
        target = replace(next(target for target in train.TARGETS if target.name == "s9"),
            lane_command=("bash", "-c", 'printf "%s:%s" "$OSTYPE" "$DCENT_TEST_RELEASE_INHERIT"'))
        with tempfile.TemporaryDirectory() as directory, patch.object(train.shutil, "which", return_value=str(shell)), patch.dict(os.environ, DCENT_TEST_RELEASE_INHERIT="nonsecret-fixture"):
            status, path = train._execute_lane(target, "20260913", directory, "shell.log")
            self.assertEqual(status, 0)
            output = Path(path).read_text()
            self.assertTrue(output.endswith(":nonsecret-fixture"))
            self.assertTrue(output.split(":", 1)[0])
            if os.name == "nt":
                self.assertEqual(output, "msys:nonsecret-fixture")

    def test_missing_shell_refuses_before_a_lane_process_is_created(self):
        target = next(target for target in train.TARGETS if target.name == "s9")
        with tempfile.TemporaryDirectory() as directory, patch.object(train.shutil, "which", return_value=None), patch.object(train.subprocess, "Popen") as process:
            with self.assertRaisesRegex(train.TrainError, "Git Bash"):
                train._execute_lane(target, "20260913", directory, "shell.log")
            process.assert_not_called()

    def test_long_failed_build_preserves_exit_and_recent_diagnostics_within_limit(self):
        target = next(target for target in train.TARGETS if target.name == "s9")
        target = replace(target, lane_command=(sys.executable, "-c",
            "import sys; sys.stdout.write('x'*(6*1024**2)); print('FINAL_FAILURE_MARKER'); sys.exit(7)"))
        with tempfile.TemporaryDirectory() as directory:
            status, path = train._execute_lane(target, "20260913", directory, "build.log")
            self.assertEqual(status, 7)
            self.assertLessEqual(Path(path).stat().st_size, 5_000_000)
            self.assertTrue(Path(path).read_bytes().rstrip(b"\r\n").endswith(b"FINAL_FAILURE_MARKER"))

    def test_subchunk_output_reaches_the_log_before_lane_exit(self):
        # A plain read(64 KiB) withholds output until a full chunk or EOF, so
        # silent link phases read as a hung producer; read1 must surface each
        # fragment as it arrives.
        import threading
        import time
        target = replace(next(target for target in train.TARGETS if target.name == "s9"),
            lane_command=(sys.executable, "-c",
                "print('EARLY_OUTPUT_MARKER', flush=True); import time; time.sleep(5)"))
        with tempfile.TemporaryDirectory() as directory:
            outcome = {}
            worker = threading.Thread(target=lambda: outcome.update(
                zip(("status", "path"), train._execute_lane(target, "20260913", directory, "stream.log"))))
            worker.start()
            log_path = Path(directory) / "stream.log"
            deadline = time.monotonic() + 2.0
            seen = False
            while time.monotonic() < deadline:
                if log_path.exists() and b"EARLY_OUTPUT_MARKER" in log_path.read_bytes():
                    seen = True
                    break
                time.sleep(0.05)
            worker.join()
            self.assertTrue(seen, "sub-chunk output must reach the lane log before the lane exits")
            self.assertEqual(outcome["status"], 0)


class EndgameDivergenceGateTests(unittest.TestCase):
    """C9-F2 pre-sign gate: the endgame refuses a drop that advertises a
    route the canonical enablement matrix refutes — before the manifest or
    channel feed sees a signing key.

    Publication staging is stubbed (its real-fixture contract belongs to
    PublishStagingTests); everything from planning through the endgame gate
    runs for real against the canonical matrix copy.
    """

    def setUp(self):
        import release_channel_feed
        self.release_channel_feed = release_channel_feed
        self.temporary = tempfile.TemporaryDirectory(prefix="dcent-train-gate-")
        self.addCleanup(self.temporary.cleanup)
        home = Path(self.temporary.name) / "home"
        (home / "output" / ".release-train").mkdir(parents=True)
        real_dcentos = os.path.dirname(train.SCRIPT_DIR)
        for relative in ("docs/architecture/hardware_enablement_matrix.json",
                         "dcentrald/dcentrald-common/src/board_desc.rs",
                         "scripts/build_release_capsule.sh"):
            destination = home / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(os.path.join(real_dcentos, *relative.split("/")), str(destination))
        self.home = home
        environment = patch.dict(os.environ,
                                 DCENT_RELEASE_BASE_URL="https://releases.example.test/dcentos/",
                                 DCENT_RELEASE_SIGNING_KEY="unused.key",
                                 DCENT_RELEASE_PUBKEY_FILE="unused.pub")
        environment.start()
        self.addCleanup(environment.stop)

    def _run_drop(self, target_name, write_manifest_effect=None):
        target = next(t for t in train.TARGETS if t.name == target_name)

        def fake_cohorts(planned, _date, scratch, _skip, with_repro=False,
                         channel_base_url=None, session=None, on_result=None,
                         recovered=None, recovered_comparison=None, protect=None):
            outcomes = [{"name": item.target.name, "board_target": item.target.board_target,
                         "ring": "Beta", "channel": "beta", "version": "1.2.3",
                         "source_commit": "a" * 40, "hardware_recipe": "board-default",
                         "install_route": item.target.install_route, "status": "built",
                         "producer": item.target.producer, "lane_command": None, "lane_log": None,
                         "reproducibility": {"compared": True, "identical": True}}
                        for item in planned]
            if on_result is not None:
                for outcome in outcomes:
                    on_result(outcome)
            return outcomes

        def fake_stage_publish(result, _publish_root, _scratch, sbom=False):
            result["fund_link"] = {"ok": True}
            return {"staged": True, "files": [], "sbom": bool(sbom)}

        argv = ["--run", "--drop", "1", "--minimum-version", "0.9.0",
                "--channel-base-url", "https://releases.example.test/dcentos/channel/",
                "--sbom", "off"]
        patches = [
            patch.object(train, "DCENTOS_DIR", str(self.home)),
            patch.object(train, "drop_targets", return_value=[target]),
            patch.object(train, "load_admissions", return_value={target.board_target: "Beta"}),
            patch.object(train, "run_selected_cohorts", side_effect=fake_cohorts),
            patch.object(train, "stage_publish", side_effect=fake_stage_publish),
            patch.object(train, "_git_head", return_value="a" * 40),
            patch.object(train, "workspace_version", return_value="1.2.3"),
            patch.object(train, "_today", return_value="20260903"),
            patch.object(train, "write_manifest",
                         side_effect=write_manifest_effect or AssertionError("must not sign")),
            patch.object(self.release_channel_feed, "emit", side_effect=AssertionError("must not emit")),
        ]
        for active in patches:
            active.start()
            self.addCleanup(active.stop)
        with redirect_stdout(io.StringIO()) as captured:
            errors = io.StringIO()
            with redirect_stderr(errors):
                rc = train.main(argv)
        return rc, captured.getvalue(), errors.getvalue()

    def _run_dir(self):
        dirs = [p for p in (self.home / "output" / ".release-train").iterdir() if p.is_dir()]
        self.assertEqual(len(dirs), 1)
        return dirs[0]

    def test_endgame_refuses_divergent_route_before_signing(self):
        # am2-s19 is the drop-1 divergence class: sd_trial_boot_only over a
        # matrix row whose external-media authorization is 'denied'. The real
        # matrix moved am2-s19 to lab_only (REA campaign, 2026-10 S17-family
        # SD trial), so the divergence row is synthesized in this test's
        # private matrix copy: the refusal path under test is unchanged.
        matrix_copy = self.home / "docs/architecture/hardware_enablement_matrix.json"
        matrix = json.loads(matrix_copy.read_text(encoding="utf-8"))
        row = next(r for r in matrix["targets"] if r["board_target"] == "am2-s19")
        row["external_media_authorization"] = "denied"
        matrix_copy.write_text(json.dumps(matrix, indent=2) + "\n", encoding="utf-8")
        rc, _out, err = self._run_drop("am2-s19")
        self.assertEqual(rc, 2, err)
        self.assertIn("feed-vs-matrix divergence", err)
        self.assertIn("am2-s19", err)
        self.assertIn("sd_trial_requires_authorized_media", err)
        run_dir = self._run_dir()
        self.assertFalse(list(run_dir.glob("MANIFEST_DROP1_*.json")), "manifest must not be written")
        self.assertFalse((run_dir / "beta.json").exists(), "channel feed must not be emitted")

    def test_endgame_allows_admitted_route_to_reach_signing(self):
        # am1-s9's first-install route is admitted by its matrix row; the
        # endgame proceeds past the gate to manifest signing.
        signed = []

        def record_write(manifest_path, *args, **kwargs):
            signed.append(manifest_path)
            raise train.TrainError("stop after the gate")

        rc, _out, _err = self._run_drop("s9", write_manifest_effect=record_write)
        self.assertTrue(signed, "an admitted route must reach manifest signing")
        self.assertEqual(rc, 2)
        self.assertFalse(list(self._run_dir().glob("MANIFEST_DROP1_*.json")))


class CompleteBetaTests(unittest.TestCase):
    def setUp(self):
        self.target = next(target for target in train.TARGETS if target.name == "s9")
        self.good = {"name": "s9", "board_target": "am1-s9", "channel": "beta", "status": "built",
                     "publish": {"staged": True}, "fund_link": {"ok": True},
                     "reproducibility": {"compared": True, "identical": True}}

    def test_every_incomplete_status_fails_including_old_false_success_cases(self):
        self.assertTrue(train.complete_selected_beta([self.target], [self.good]))
        for status in ("blocked", "skipped", "no-lane", "lane-failed", "artifact-unqualified",
                       "artifact-missing", "package-failed", "fund-link-failed", "repro-mismatch", None):
            with self.subTest(status=status):
                self.assertFalse(train.complete_selected_beta([self.target], [{**self.good, "status": status}]))
        for field, value in (("publish", {"staged": False}), ("publish", None),
                             ("fund_link", {"ok": False}), ("channel", "unsupported"),
                             ("board_target", "am3-s19kpro"), ("reproducibility", {"compared": False}),
                             ("reproducibility", {"compared": True, "identical": False})):
            with self.subTest(field=field, value=value):
                self.assertFalse(train.complete_selected_beta([self.target], [{**self.good, field: value}]))

    def test_missing_duplicate_or_unselected_results_fail(self):
        for results in ([], [self.good, self.good], [{**self.good, "name": "unselected"}]):
            self.assertFalse(train.complete_selected_beta([self.target], results))
        self.assertFalse(train.complete_selected_beta([], []))

    def test_cumulative_drop_selection_preserves_every_earlier_beta_row(self):
        expected = {target.board_target for target in train.drop_targets(1)}
        self.assertEqual(len(expected), 54)
        for drop in (2, 3):
            self.assertEqual({target.board_target for target in train.drop_targets(drop)}, expected)
        self.assertIn("am3-s19kpro", expected)
        self.assertNotIn("am1-t9", expected)

    def test_unavailable_producer_preflight_fails_before_build_or_sign(self):
        unavailable = [replace(target, lane_command=(), blocked_reason="fixture producer unavailable")
                       if target.board_target == "am2-t17e" else target for target in train.TARGETS]
        with patch.object(train, "TARGETS", unavailable), patch.object(train, "_execute_cohort", side_effect=AssertionError("must not build")), patch.object(train, "write_manifest", side_effect=AssertionError("must not sign")):
            self.assertEqual(train.main(["--run", "--drop", "1", "--minimum-version", "0.9.0", "--channel-base-url", "https://releases.example.invalid/channels"]), 1)

    def test_new_beta_registry_row_cannot_be_silently_omitted(self):
        admissions = {**train.load_admissions(), "future-beta-board": "Beta"}
        with patch.object(train, "load_admissions", return_value=admissions), patch.object(train, "_execute_cohort", side_effect=AssertionError("must not build")):
            self.assertEqual(train.main(["--run", "--drop", "1", "--minimum-version", "0.9.0", "--channel-base-url", "https://releases.example.invalid/channels"]), 2)

    def test_partial_selected_list_cannot_be_signed_as_a_numbered_drop(self):
        with tempfile.TemporaryDirectory() as directory, self.assertRaisesRegex(train.TrainError, "every registered Beta"):
            train.write_manifest(str(Path(directory) / "MANIFEST.json"), 1, [self.good], "a" * 40,
                                 targets=[self.target], base_url="https://releases.example.test", publish_root=directory)

    def test_numbered_drop_cannot_skip_or_silently_select_a_subset(self):
        for args in (["--drop", "1", "--skip", "s9"], ["--target", "s9"],
                     ["--drop", "1", "--debug-subset", "--target", "s9"]):
            self.assertEqual(train.main(["--run", "--minimum-version", "0.9.0", "--channel-base-url", "https://releases.example.invalid/channels", *args]), 2)

    def test_missing_or_noncanonical_minimum_refuses_before_any_materialization(self):
        for minimum in (None, "", "unsupported", "v1.2.3", "1.2", "01.2.3", "1.0.0-"):
            args = ["--run", "--drop", "1"]
            if minimum is not None:
                args.extend(["--minimum-version", minimum])
            with (patch.object(train.os, "makedirs", side_effect=AssertionError("must not materialize")),
                  patch.object(train, "run_selected_cohorts", side_effect=AssertionError("must not build")),
                  patch.object(train, "write_manifest", side_effect=AssertionError("must not sign"))):
                self.assertEqual(train.main(args), 2, minimum)

    def test_complete_run_emits_authenticated_feed_after_signed_cumulative_manifest(self):
        from test_release_channel_feed import fixture
        from release_channel_feed import feed
        from contextlib import ExitStack
        # This orchestration test must not depend on the tree's live
        # adjudication state (drop-1 shipped 9 feed-vs-matrix divergences;
        # the endgame pre-sign gate refuses them until ratified). An
        # all-admitting synthetic policy keeps the manifest->feed path under
        # test regardless of open adjudications.
        policy = {}
        for target in train.drop_targets(1):
            policy[target.board_target] = {
                "board_target": target.board_target, "family": "zynq",
                "storage_topology": "redundant_slots",
                "update_mechanism": "zynq_ubi_fw_setenv",
                "update_maturity": "experimental",
                "install_authorization": "public_beta",
                "recovery_maturity": "not_implemented",
                "artifact_kind": "sysupgrade", "artifact_maturity": "experimental",
                "external_media_mode": "boot_only",
                "external_media_maturity": "artifact_generated",
                "external_media_authorization": "lab_only",
                "external_media_write_allowed": True,
                "public_beta_install": True, "persistent_update_allowed": True,
                "transport": "fpga_uio"}
        admissions = train.load_admissions()
        planned = {target.name:train.plan_target(target,admissions) for target in train.TARGETS}
        with tempfile.TemporaryDirectory() as temporary, ExitStack() as stack:
            directory = Path(temporary)
            document, _, source, key, public = fixture(directory)
            results = [{"name": target.name, "board_target": target.board_target, "channel":"beta",
                        "status":"built", "fund_link":{"ok":True}, "install_route": target.install_route,
                        "reproducibility":{"compared":True,"identical":True}} for target in train.drop_targets(1)]
            def signed_manifest(path, *_args, **_kwargs):
                Path(path).write_bytes(source.read_bytes())
                Path(path + ".sig").write_bytes(Path(str(source) + ".sig").read_bytes())
            # This exercises orchestration against authenticated synthetic drop
            # records. Existing result/manifest tests own real package validation.
            for owner, name, replacement in (
                (train,"DCENTOS_DIR",str(directory)), (train,"_git_head",lambda:"a"*40),
                (train,"load_admissions",lambda:admissions),
                (train,"plan_target",lambda target,_admissions:planned[target.name]),
                (train,"load_toolbox_policy",lambda:policy),
                (train,"run_selected_cohorts",lambda *_args,**_kwargs:results),
                (train,"stage_publish",lambda *_args,**_kwargs:{"staged":True}),
                (train,"write_manifest",signed_manifest)):
                stack.enter_context(patch.object(owner,name,replacement))
            stack.enter_context(patch.dict(os.environ, DCENT_RELEASE_SIGNING_KEY=str(key), DCENT_RELEASE_PUBKEY_FILE=str(public)))
            self.assertEqual(train.main(["--run","--drop","1","--minimum-version","0.9.0","--base-url","https://releases.example.invalid", "--channel-base-url","https://releases.example.invalid/channels"]),0)
            outputs = list(directory.glob("output/.release-train/*/beta.json"))
            self.assertEqual(len(outputs),1)
            payload,_ = feed.load(outputs[0],public,"beta")
            self.assertEqual({row["board_target"] for row in payload["targets"]},
                             {row["board_target"] for row in document["targets"]})

    def test_missing_or_unsafe_channel_base_refuses_before_materialization(self):
        for base in (None,"","http://example.invalid","https://user:password@example.invalid", "https://example.invalid/?token=x"):
            args=["--run","--drop","1","--minimum-version","0.9.0"]
            if base is not None: args.extend(["--channel-base-url",base])
            with patch.object(train.os,"makedirs",side_effect=AssertionError("must not materialize")):
                self.assertEqual(train.main(args),2,base)

    def test_selected_producers_build_once_per_architecture_cohort(self):
        targets = [target for target in train.TARGETS if target.producer]
        planned = [train.plan_target(target, train.load_admissions()) for target in targets]
        calls = []
        def failed_build(members, _date, scratch, channel_base_url=None, session=None, protect=None):
            calls.append([member.target.producer for member in members])
            return {member.target.producer: {"status": "lane-failed", "root": scratch,
                                            "source_commit": "a" * 40, "rc": 3} for member in members}
        with tempfile.TemporaryDirectory() as directory, patch.object(train, "_execute_cohort", side_effect=failed_build):
            results = train.run_selected_cohorts(planned, "20260913", directory, set(), with_repro=True)
        self.assertEqual(len(calls), 2)
        self.assertEqual(sorted(sum(calls, [])), sorted(target.producer for target in targets))
        self.assertEqual(len(results), 54)
        self.assertTrue(all(result["status"] == "lane-failed" for result in results))



@unittest.skipUnless(sys.platform == "linux", "Drop-2 signing uses Linux custody and file permissions")
class Drop2ManifestTests(unittest.TestCase):
    """Exercise the signing boundary independently of the cross-compiled ELF tests."""
    base = "https://github.com/DCentralTech/DCENT_OS/releases/download/v0.11.0"
    freeze = "a" * 40

    def setUp(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        self.authority = Ed25519PrivateKey.generate()
        # The broker's per-job TMPDIR can live under host Git metadata. Its
        # private /tmp mount supplies a genuinely external fixture custody path.
        temp = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.run = self.root / "run"
        self.run.mkdir(mode=0o700)
        self.staging = self.run / "publish"
        self.receipt = self.run / "MANIFEST_DROP2_20261201.json"
        key = self.root / "throwaway-test-authority"
        self.public = self.root / "fixture.pub"
        key.write_bytes(self.authority.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                      serialization.NoEncryption()))
        key.chmod(0o600)
        self.public.write_bytes(self.authority.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        # Substitute the disposable public identity for the production snapshot.
        # Keep these tests overlayable on the historical Drop-1 writer.
        if (Path(train.SCRIPT_DIR) / "release_preparation.py").is_file():
            self.start(patch("release_preparation.ANCHOR", hashlib.sha256(self.public.read_bytes()).hexdigest()))
        retained = self.root / "retained-Drop1-public"
        shutil.copyfile(self.public, retained)
        (self.root / "FREEZE").write_text(self.freeze + "\n")
        self.start(patch.dict(os.environ, DCENT_RELEASE_SIGNING_KEY=str(key), DCENT_RELEASE_PUBKEY_FILE=str(self.public),
                              DROP1_PEM=str(retained), ML=str(self.root),
                              DCENT_DEV_IMAGE="0", DCENT_ALLOW_UNSIGNED_SYSUPGRADE="0"))
        self.start(patch("lib.release_key_registry.load_registry", return_value=[
            {"hex": runtime.public_key_bytes(self.public).hex(), "status": "current"}]))
        self.start(patch("release_runtime_exports.verify_artifact_runtime"))
        self.results = []
        self.targets = []
        self.channels = []

    def start(self, patcher):
        self.addCleanup(patcher.stop)
        return patcher.start()

    def candidate(self, producer_id="s9", maturity="experimental"):
        from release_producer import create_result, file_record, get_producer
        producer = get_producer(producer_id)
        target = next(t for t in train.TARGETS if t.producer == producer_id)
        self.targets.append(target)
        output = self.run / producer_id
        output.mkdir()
        primary = output / producer.primary_artifact
        inner = json.dumps({"artifact_maturity": maturity, "version": "0.11.0", "board_target": producer.board_target,
                            "toolbox": {"install_mode": "target_sysupgrade"},
                            "provenance": {"source_commit": self.freeze}}).encode()
        with tarfile.open(primary, "w") as tar:
            for name, data in (("MANIFEST.json", inner), ("MANIFEST.sig", self.authority.sign(inner)),
                               ("release_ed25519.pub", self.public.read_bytes())):
                member = tarfile.TarInfo("sysupgrade-" + producer.board_target + "/" + name)
                member.size = len(data)
                tar.addfile(member, io.BytesIO(data))
        manifest = output / (primary.name + ".runtime-image.json")
        manifest.write_text('{"fixture": true}')
        for subject, sig in ((primary, primary.name + ".sig"), (manifest, primary.name + ".runtime-image.sig")):
            (output / sig).write_bytes(self.authority.sign(subject.read_bytes()))
        (output / "TESTER_README.txt").write_text(train.FUND_URL)
        def result(ancillary):
            return create_result(output, producer, self.freeze, "0.11.0", "beta", primary.name,
                                 ancillary, install_mode="target_sysupgrade")
        proof = output / "producer-result.json"
        members = ["TESTER_README.txt", "RG-07.json", "RG-07.json.sig"]
        built = file_record(output, primary.name)
        finish = dict(profile="dcentos-deterministic-finish/v1", source_commit=self.freeze, producer=producer_id,
                      board_target=producer.board_target, hardware_recipe="board-default",
                      signer=runtime.public_key_bytes(self.public).hex(), unsigned_prepare_sha256="d" * 64,
                      builder_id="sha256:" + "e" * 64, finished=built, repeat_finish=built)
        (output / "RG-07.json").write_text(json.dumps(finish))
        (output / "RG-07.json.sig").write_bytes(self.authority.sign((output / "RG-07.json").read_bytes()))
        proof.write_text(json.dumps(result(members)))
        (output / (proof.name + ".sig")).write_bytes(self.authority.sign(proof.read_bytes()))
        document = result([*members, proof.name, proof.name + ".sig"])
        repro = self.run / "cohort-zynq-repro" / producer_id
        shutil.copytree(output, repro)
        staged = self.staging / "beta" / producer.board_target / ("b" * 64)
        shutil.copytree(output, staged)
        for fmt in ("cyclonedx", "spdx"):
            sbom = staged / (primary.name + ".sbom." + fmt + ".json")
            sha = document["files"]["primary"]["sha256"]
            contents = ({"bomFormat": "CycloneDX", "specVersion": "1.6",
                         "metadata": {"component": {"hashes": [{"alg": "SHA-256", "content": sha}]}}}
                        if fmt == "cyclonedx" else {
                            "spdxVersion": "SPDX-2.3",
                            "dataLicense": "CC0-1.0",
                            "SPDXID": "SPDXRef-DOCUMENT",
                            "documentNamespace": "urn:fixture/" + sha,
                            "packages": [{
                                "name": primary.name,
                                "SPDXID": "SPDXRef-Package-00001",
                                "versionInfo": "0.11.0",
                                "checksums": [{"algorithm": "SHA256", "checksumValue": sha}],
                            }],
                            "relationships": [{
                                "spdxElementId": "SPDXRef-DOCUMENT",
                                "relationshipType": "DESCRIBES",
                                "relatedSpdxElement": "SPDXRef-Package-00001",
                            }],
                        })
            sbom.write_text(json.dumps(contents))
            (staged / (sbom.name + ".sig")).write_bytes(self.authority.sign(sbom.read_bytes()))
        record = document["files"]["primary"]
        self.channels.append({
            "board_target": producer.board_target,
            "sha256": record["sha256"],
            "source_commit": self.freeze,
            "revision": "rev-fixture",
            "route_kind": producer.install_route,
            "channel": "beta",
            "evidence_class": "S",
            "mining_owners": [{
                "dispatch": "standard-daemon",
                "operation": "mining",
                "energizing_owner": "dcentrald::daemon::fixture_owner",
                "rg17_cut_receipt_sha256": "c" * 64,
            }],
        })
        (self.run / "CHANNELS.json").write_text(json.dumps({"rows": self.channels}))
        self.results.append({"name": target.name, "board_target": producer.board_target, "channel": "beta",
                             "version": "0.11.0", "hardware_recipe": "board-default", "source_commit": self.freeze,
                             "install_route": producer.install_route, "status": "built", "fund_link": {"ok": True},
                             "producer_output_root": str(output), "producer_result": document,
                             "artifact": {"path": os.path.relpath(primary, train.DCENTOS_DIR),
                                          "bytes": record["size"], "sha256": record["sha256"]},
                             "publish": {"staged": True, "files": [file_record(self.staging, p.relative_to(
                                 self.staging).as_posix()) for p in sorted(staged.iterdir())]},
                             "reproducibility": {"compared": True, "identical": True, "pass2_root": str(repro),
                                                 "pass2_log": str(self.run / "second.log"), "pass2_primary": record,
                                                 "pass2_document": document}})

    def write(self, url=None):
        with patch.object(train, "load_admissions", return_value={t.board_target: "Beta" for t in self.targets}):
            train.write_manifest(str(self.receipt), 2, self.results, self.freeze, targets=self.targets,
                                 base_url=url or self.base, publish_root=str(self.staging))
        return json.loads(self.receipt.read_text())

    def test_public_reproducibility_projection_preserves_private_resume_proof(self):
        self.candidate()
        doc = self.write()
        public = doc["targets"][0]["reproducibility"]
        self.assertNotIn("pass2_root", public)
        self.assertEqual(public, {"unsigned_prepares_identical": True, "unsigned_prepare_sha256": "d" * 64,
                                  "deterministic_finish": True, "builder_id": "sha256:" + "e" * 64,
                                  "sha256": self.results[0]["artifact"]["sha256"]})
        self.assertNotIn(str(self.root), self.receipt.read_text())
        proof = self.results[0]["reproducibility"]
        Path(proof["pass2_root"], "producer-result.json.sig").write_bytes(b"!" * 64)
        with self.assertRaises(ValueError):
            self.write()

        for producer in ("s9", "am2-s17p", "am3-s19k", "am3-bb-s19jpro"):
            with self.subTest(producer=producer):
                self.exercise_finish(producer)

    def exercise_finish(self, producer_id):
        """Run the selected packaging recipe locally in place of Docker. No mounts or devices."""
        import struct
        import release_preparation as prep
        from dcent_toolbox.core import squashfs_files
        from release_producer import get_producer
        product = get_producer(producer_id)
        home = self.root / ("build-" + producer_id)
        home.mkdir(mode=0o700)
        inputs = home / "unsigned-inputs"
        inputs.mkdir()
        fixture_path = prep.ROOT / "projects/dcent-toolbox/tests/test_signed_runtime_image.py"
        spec = importlib.util.spec_from_file_location("decoder_fixture", fixture_path)
        fixture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixture)
        daemon = fixture.structural_elf(runtime.public_key_bytes(self.public), "0.11.0",
                                       machine=183 if product.cargo_variant == "amlogic" else 40)
        a7_cfg = (
            b"[mining]\nenabled = true\n\n"
            b"[pool]\nurl = \"\"\nworker = \"\"\n\n"
            b"[thermal]\nfan_max_pwm = 30\n"
        )
        a7_cfg_sha = prep.digest(a7_cfg)
        a7_cfg_paths = (runtime.signed_runtime.FIRST_BOOT_CONFIG, runtime.SETTINGS_DEFAULT)
        with tarfile.open(inputs / "rootfs.tar", "x:") as tar:
            for name in sorted({str(d) for f in (prep.PAIR[0], runtime.DAEMON, *a7_cfg_paths) for d in Path(f).parents}):
                m = tarfile.TarInfo(name)
                m.type, m.mode = tarfile.DIRTYPE, 0o755
                tar.addfile(m)
            for name, value in (
                (runtime.DAEMON, daemon),
                ("etc/dcentos/release_ed25519.pub", self.public.read_bytes()),
                (runtime.signed_runtime.FIRST_BOOT_CONFIG, a7_cfg),
                (runtime.SETTINGS_DEFAULT, a7_cfg),
            ):
                m = tarfile.TarInfo(name)
                m.size = len(value)
                tar.addfile(m, io.BytesIO(value))
        subject = dict(board_target=product.board_target, version="0.11.0", channel="beta",
                       hardware_recipe=product.hardware_recipe, daemon_sha256=prep.digest(daemon), daemon_size=len(daemon),
                       manifest_profile=runtime.signed_runtime.PROFILE_A7,
                       first_boot_config_sha256=a7_cfg_sha, settings_default_sha256=a7_cfg_sha)
        import drop2_build_inputs as cut
        target = home / "buildroot-target"
        for name, data in ((runtime.DAEMON, daemon), ("etc/dcentos-version", b"0.11.0\n"),
                           ("etc/dcentos/board_target", product.board_target.encode()),
                           ("etc/dcentos/release_ed25519.pub", self.public.read_bytes()),
                           (runtime.signed_runtime.FIRST_BOOT_CONFIG, a7_cfg),
                           (runtime.SETTINGS_DEFAULT, a7_cfg)):
            path = target / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        with patch.object(cut, "context", return_value=(product, self.public, inputs)), patch.dict(
                os.environ, BOARD_TARGET=product.board_target):
            self.assertEqual(cut.subject(target, product.board_target), subject)
            self.assertEqual(cut.subject(target, product.board_target, verify_only=True), subject)
        raw_root = None
        if product.cargo_variant == "zynq" and product.runtime_root != "bb-ramdisk":
            squash = home / "template.sqfs"
            with (inputs / "rootfs.tar").open("rb") as stream:
                subprocess.run(["sqfstar", "-processors", "1", "-quiet", "-no-xattrs", "-comp",
                                "xz" if product.artifact_kind == "native-sd-image" else "gzip", str(squash)],
                               env=dict(os.environ, SOURCE_DATE_EPOCH="1700000000"), stdin=stream, check=True)
            raw_root = squash.read_bytes()
        if product.artifact_kind != "native-sd-image":
            from test_release_runtime_exports import newc, wrap_ramdisk
            bb = product.artifact_kind == "sd-payload-tar"
            prefix = prep.package_prefix(product.board_target, bb)
            payloads = {"rootfs": "root"}
            if bb or product.cargo_variant == "amlogic":
                entries = [(str(d), 0o040755, b"", 2) for d in sorted({d for f in (prep.PAIR[0], runtime.DAEMON, *a7_cfg_paths)
                                                                        for d in Path(f).parents})]
                entries += [(runtime.DAEMON, 0o100755, daemon, 1),
                            ("etc/dcentos/release_ed25519.pub", 0o100644, self.public.read_bytes(), 1),
                            (runtime.signed_runtime.FIRST_BOOT_CONFIG, 0o100644, a7_cfg, 1),
                            (runtime.SETTINGS_DEFAULT, 0o100644, a7_cfg, 1)]
                raw_root = wrap_ramdisk(newc(entries), arm64=not bb)
            files = {"root": raw_root, "kernel": b"fixed kernel"}
            if bb:
                files = {"ramdisk.gz": raw_root, "uramdisk.image.gz": raw_root[64:], "README.txt": b"SD only"}
                payloads = {k: k for k in files}
            manifest = dict(artifact_maturity="experimental", version="0.11.0", board_target=product.board_target,
                            toolbox={"install_mode": "target_sysupgrade"}, provenance={"source_commit": self.freeze},
                            payloads={label: {"path": prefix + k, "size": len(files[k]), "sha256": prep.digest(files[k])}
                                      for label, k in payloads.items()})
            if bb:
                manifest.update(package_type="sdcard_payload", nand_install=False)
            files["release_ed25519.pub"] = self.public.read_bytes()
            files["SHA256SUMS"] = "".join(prep.digest(v) + "  " + k + "\n" for k, v in files.items()).encode()
            files["MANIFEST.json"] = prep.drop.json_bytes(manifest)
            for name, raw in files.items():
                (inputs / name).write_bytes(raw)
        else:
            mbr = bytearray(512)
            mbr[510:] = bytes.fromhex("55aa")
            struct.pack_into("<B3sB3sII", mbr, 462, 0, bytes(3), 0x83, bytes(3), 2, 256)
            for i, extent in enumerate((mbr + b"B"*512, raw_root.ljust(256*512, bytes(1)), b"fixed trailer")):
                (inputs / f"extent-{i:03d}.bin").write_bytes(extent)
        (inputs / "rootfs.tar").unlink()
        script = prep.SC / "drop2_media_recipe.py"
        recipe = script.read_bytes()
        import source_snapshot as snapshots
        upstream = "DCENT_OS_Antminer/scripts/wp33_build.sh"
        snapshot = home / "source" / "snapshot.json"
        tree = snapshot.parent / "tree"
        (tree / upstream).parent.mkdir(parents=True)
        (tree / upstream).write_bytes(b"# fixture upstream producer\n")
        snapshot.write_bytes(b"fixture source descriptor")
        dependencies = home / "dependencies"
        dependencies.mkdir()
        (dependencies / "build-kit").write_bytes(b"fixture offline inputs")
        (dependencies / "freeze.pack").write_bytes(b"fixture frozen object pack")
        shutil.copyfile(self.public, dependencies / "release_ed25519.pub")
        row = dict(producer=producer_id, board_target=product.board_target, hardware_recipe=product.hardware_recipe,
                   artifact_kind=product.artifact_kind, builder_id="sha256:" + "7"*64, device_anchor_sha256=prep.ANCHOR,
                   toolchain_sha256=prep.digest((dependencies / "build-kit").read_bytes()), build_inputs_sha256="9"*64,
                   inputs=prep.members(dependencies), build_recipe=script.relative_to(prep.ROOT).as_posix(),
                   source_build_recipe=upstream, source_snapshot_id="6"*64,
                   source_build_recipe_sha256=prep.digest((tree / upstream).read_bytes()),
                   build_recipe_sha256=prep.digest(recipe))
        selection = home / "selection.json"
        epoch = 1700000000
        def keep(name, document):
            raw = prep.drop.json_bytes(document)
            (home / name).write_bytes(raw)
            return {"file": name, "sha256": prep.digest(raw), "size": len(raw)}
        owners = {}
        for owner in ("B1", "B4", "B5", "B6", "B8", "B9", "WP-01r", "WP-15a", "WP-16", "WP-24d"):
            observations = {k: keep(owner + "-" + k + ".log", {"fixture": k}) for k in ("known_answer", "replay", "mining_path")}
            owners[owner] = keep(owner + ".json", dict(source_commit=self.freeze, owner=owner, accepted=True,
                        independent_reviewer="fixture reviewer", boards=[product.board_target], producer=producer_id,
                        checks=observations))
        readiness = keep("MINING-FREEZE.json", dict(profile="dcentos-mining-freeze/v1", source_commit=self.freeze,
                                                     predecessors=owners))
        selection.write_bytes(prep.drop.json_bytes(dict(profile="dcentos-build-selection/v1", source_commit=self.freeze,
                                version="0.11.0", source_date_epoch=epoch, mining_readiness=readiness, targets=[row])))
        git = subprocess.check_output
        def frozen_git(cmd, **kw):
            if cmd[:2] == ["git", "show"]:
                if cmd[2].endswith(":" + upstream):
                    return (tree / upstream).read_bytes()
                return str(epoch).encode() if cmd[2] == "-s" else recipe
            return git(cmd, **kw)
        def in_container(action, selected, program, mounted_inputs, output, pair=None, *, source=None, log=None):
            self.assertEqual(selected["builder_id"], row["builder_id"])
            if action == "produce":
                self.assertEqual(program, (tree / upstream).read_bytes())
                self.assertEqual(source, tree)
                self.assertEqual(prep.members(mounted_inputs), prep.members(dependencies))
                output.mkdir(mode=0o700)
                shutil.copytree(inputs, output / "members")
                (output / "audit").mkdir()
                (output / "audit" / "build-proof").write_text("fixture projection")
                log.write(b"fixture upstream build output\n")
                return
            self.assertEqual(program, recipe)
            output.mkdir(mode=0o700)
            with patch.dict(sys.modules, squashfs_files=squashfs_files), patch.dict(os.environ,
                    SOURCE_DATE_EPOCH=str(epoch), BOARD_TARGET=product.board_target, ARTIFACT_KIND=product.artifact_kind,
                    RUNTIME_ROOT=product.runtime_root, CARGO_VARIANT=product.cargo_variant):
                spec = importlib.util.spec_from_file_location("wp30_recipe", script)
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                mod.INPUT, mod.OUTPUT, mod.RUNTIME = mounted_inputs, output, pair
                mod.main(action)
        with patch.object(subprocess, "check_output", side_effect=frozen_git):
            selected, _ = prep.read_policy(selection, self.freeze, producer_id)
            with patch.object(subprocess, "run") as docker:
                prep.build("produce", selected, (tree / upstream).read_bytes(), dependencies, home / "docker-out",
                           source=tree)
                args = docker.call_args.args[0]
                self.assertEqual(args[:5], ["docker", "run", "--rm", "--pull=never", "--network=none"])
                self.assertIn("--read-only", args)
                self.assertIn("--cap-drop=ALL", args)
                self.assertIn(selected["builder_id"], args)
                self.assertIn(f"type=bind,src={tree},dst=/source,readonly", args)
                self.assertNotIn("DCENT_RELEASE_SIGNING_KEY", " ".join(args))
                self.assertEqual(set(docker.call_args.kwargs["env"]), {"PATH", "HOME", "LC_ALL"})
        a, b, dest = (home / k for k in ("a", "b", "finished"))
        approvals = home / "double-build.json"
        with patch.object(prep, "build", side_effect=in_container), patch.object(subprocess, "check_output", side_effect=frozen_git), \
                patch.object(snapshots, "verify_against_git", return_value={"tree": str(tree), "snapshot_id": "6"*64}):
            def ordinary(dest):
                return prep.prepare_build(selection, self.freeze, producer_id, snapshot, dependencies, dest,
                                          home / ("audit-" + dest.name))
            with patch.dict(os.environ):
                with self.assertRaisesRegex(ValueError, "signing environment"):
                    ordinary(a)
                os.environ.pop("DCENT_RELEASE_SIGNING_KEY")
                binds = [ordinary(d) for d in (a, b)]
                self.assertEqual((home / "audit-a/build.log").read_bytes(), b"fixture upstream build output\n")
            builds = {phase: keep("receipt-" + phase, dict(row, profile="dcentos-wp33-build/v1", build=phase,
                    source_commit=self.freeze, version="0.11.0", invocation=phase*64, unsigned_prepare_sha256=binding,
                    build_log=keep(phase + ".log", {"phase": phase}))) for phase, binding in zip(("a", "b"), binds)}
            approvals.write_bytes(prep.drop.json_bytes(dict(profile="dcentos-double-build/v1", source_commit=self.freeze,
                    selection_sha256=prep.digest(selection.read_bytes()), targets={producer_id: builds})))
            def finish(right=b):
                prep.finish(selection, approvals, self.freeze, producer_id, a, right, dest, self.public,
                            self.root / "retained-Drop1-public")
            data = (a / prep.PACKAGE).read_bytes()
            with patch.object(prep, "sign", wraps=prep.sign) as signer:
                with self.assertRaisesRegex(ValueError, "alias"):
                    finish(a)
                wrong_key = self.root / ("wrong-fixture-authority-" + producer_id)
                runtime.openssl("genpkey", "-algorithm", "ED25519", "-out", wrong_key)
                with patch.dict(os.environ, DCENT_RELEASE_SIGNING_KEY=str(wrong_key)), self.assertRaisesRegex(
                        ValueError, "wrong offline signer"):
                    finish()
                (a / "extra").touch()
                with self.assertRaisesRegex(ValueError, "extra prepared"):
                    finish()
                (a / "extra").unlink()
                (a / prep.PACKAGE).write_bytes(data + b"changed")
                with self.assertRaisesRegex(ValueError, "binding"):
                    finish()
                (a / prep.PACKAGE).write_bytes(data)
                dest.mkdir(mode=0o700)
                (dest / "partial").touch()
                with self.assertRaisesRegex(ValueError, "incomplete resumed"):
                    finish()
                (dest / "partial").unlink()
                dest.rmdir()
                signer.assert_not_called()
            finish()
            import release_runtime_exports as exports
            embedded = exports.artifact_files(dest / product.primary_artifact, product.board_target,
                                              artifact_kind=product.artifact_kind)
            self.assertEqual(exports.verify_files(embedded, product.board_target, "beta", "0.11.0", self.public,
                                                  product.hardware_recipe), subject)
            proof = prep.drop.signed_document(dest / prep.FINISHED, self.public)
            self.assertEqual(proof["finished"], proof["repeat_finish"])
            self.assertEqual(proof["unsigned_prepare_sha256"], binds[0])
            actual = prep.members(dest)
            finish()
            self.assertEqual(prep.members(dest), actual)

    def test_public_host_path_is_rejected_before_manifest_signing(self):
        self.candidate()
        with patch.object(subprocess, "run", wraps=subprocess.run) as spy:
            suffixes = ("C:/x", "c:%5Cx", "/home/user", "/mnt/work", "/tmp/x", "file:/x", "%5C%5Chost")
            for day, suffix in enumerate(suffixes, 1):
                # Each control can reach the historical no-replace signer independently.
                self.receipt = self.run / f"MANIFEST_DROP2_202612{day:02d}.json"
                with self.subTest(suffix=suffix), self.assertRaisesRegex((ValueError, train.TrainError), "host path"):
                    self.write(self.base + "/" + suffix)
            self.assertFalse(any("sign_release_artifact.py" in str(call.args) for call in spy.call_args_list))
        self.write()
        from release_drop2 import check_public_text, signing_key
        check_public_text(json.dumps(train.FUND_URL).encode())
        for path in ("/C:/x", r"C:\x"):
            with self.assertRaisesRegex(ValueError, "host path"):
                check_public_text(json.dumps(path).encode())
        if sys.platform == "linux":
            # An unreadable or empty manifest must also fail this independent
            # verification. grep exit 2 cannot masquerade as no match.
            gate = r'''test -s "$1" && if LC_ALL=C grep -Eq '/home/|/mnt/|/tmp/|file:|(^|[^[:alnum:]])[A-Za-z]:(/|\\)' "$1"; then exit 1; else test "$?" -eq 1; fi'''
            subject = self.root / "path-check"
            for data, rc in ((self.receipt.read_bytes(), 0), (b'"/C:/x"', 1), (br'"C:\\x"', 1), (b"", 1)):
                subject.write_bytes(data)
                self.assertEqual(subprocess.run(["sh", "-c", gate, "gate", str(subject)]).returncode, rc)
        custody = self.root / "throwaway-test-authority"
        self.run.chmod(0o755)
        try:
            with self.assertRaisesRegex(ValueError, "private directory"):
                self.write()
        finally:
            self.run.chmod(0o700)
        alias = self.root / "alias"
        alias.symlink_to(custody)
        twin = self.root / "emu-twin" / "fixture"
        twin.parent.mkdir()
        twin.write_bytes(b"location fixture")
        twin.chmod(0o600)
        for location in (alias, twin, Path(train.__file__)):
            with patch.dict(os.environ, DCENT_RELEASE_SIGNING_KEY=str(location)), self.assertRaisesRegex(ValueError, "custody"):
                signing_key(self.run)
        alias.unlink()
        os.link(custody, alias)
        with self.assertRaisesRegex(ValueError, "custody"):
            signing_key(self.run)

    def test_beta_inner_manifest_fails_before_drop_signer(self):
        self.candidate(maturity="beta")
        with patch.object(subprocess, "run", wraps=subprocess.run) as spy:
            with self.assertRaisesRegex(ValueError, "artifact_maturity"):
                self.write()
            self.assertFalse(any("sign_release_artifact.py" in str(call.args) for call in spy.call_args_list))
        # Also enter via the operator CLI, where the first signer is the SBOM lane.
        train.write_segment_state(str(self.run), dict(schema=train.SEGMENT_SCHEMA, drop=2, debug=False,
                                                      git_head=self.freeze, drop_date="20261201"))
        train.persist_segment_result(str(self.run), self.results[0])
        actual_output = subprocess.check_output
        def clean_status(cmd, **kwargs):
            return b"" if cmd[:2] == ["git", "status"] else actual_output(cmd, **kwargs)
        self.start(patch.object(subprocess, "check_output", side_effect=clean_status))
        self.start(patch.object(train, "_git_head", return_value=self.freeze))
        self.start(patch.object(train, "workspace_version", return_value="0.11.0"))
        self.start(patch.object(train, "drop_targets", return_value=self.targets))
        self.start(patch.object(train, "verify_sealed_segment_results"))
        with patch.object(train, "stage_publish") as sbom, redirect_stderr(io.StringIO()) as err:
            rc = train.main(["--run", "--drop", "2", "--sign", "--freeze", self.freeze, "--resume", str(self.run)])
            self.assertEqual(rc, 2)
            self.assertIn("artifact_maturity", err.getvalue())
            sbom.assert_not_called()

    def test_verified_release_rows_supply_deterministic_toolbox_pins(self):
        self.candidate()
        self.candidate("am2-s19jpro")
        doc = self.write()
        paths = [r["path"] for row in doc["targets"] for r in row["files"]]
        self.assertTrue(all(Path(n).name == n for n in paths))
        self.assertEqual(len(set(paths)), len(paths))
        from release_drop2 import MANIFEST, PUBLIC_KEY
        assets = self.run / "assets"
        self.assertEqual((assets / PUBLIC_KEY).read_bytes(), self.public.read_bytes())
        self.assertEqual((assets / MANIFEST).read_bytes(), self.receipt.read_bytes())
        output = self.run / "pins.json"
        args = ["--emit-toolbox-pins", "--manifest", str(self.receipt), "--assets", str(assets),
                "--freeze", self.freeze, "--output", str(output)]
        self.assertEqual(train.main(args), 0)
        first = output.read_bytes()
        self.assertEqual(len(json.loads(first)["pins"]), 2)
        self.assertEqual(train.main(args), 0)
        self.assertEqual(first, output.read_bytes())
        without_freeze = args.copy()
        without_freeze.remove("--freeze")
        without_freeze.remove(self.freeze)
        self.assertEqual(train.main(without_freeze), 0)
        self.assertEqual(first, output.read_bytes())
        output.unlink()
        original = self.receipt.read_bytes()
        duplicate = dict(doc, targets=doc["targets"] + doc["targets"][:1])
        self.receipt.write_bytes(json.dumps(duplicate).encode())
        sig = Path(str(self.receipt) + ".sig")
        sig.write_bytes(self.authority.sign(self.receipt.read_bytes()))
        self.assertNotEqual(train.main(args), 0)
        self.assertFalse(output.exists())
        self.receipt.write_bytes(original)
        sig.write_bytes(self.authority.sign(original))
        args[args.index(self.freeze)] = "e" * 40
        self.assertNotEqual(train.main(args), 0)
        args[args.index("e" * 40)] = self.freeze
        self.receipt.write_bytes(self.receipt.read_bytes() + b" ")
        self.assertNotEqual(train.main(args), 0)
        self.assertFalse(output.exists())

    def test_public_release_review_requires_complete_signed_set(self):
        self.candidate()
        doc = self.write()
        self.assertTrue(all(Path(r["path"]).name == r["path"] for r in doc["targets"][0]["files"]))
        module = Path(train.SCRIPT_DIR).parents[2] / "tools/public-release/github_release.py"
        spec = importlib.util.spec_from_file_location("github_release", module)
        publisher = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(publisher)
        assets = self.run / "assets"
        for name in publisher.PUBLIC - {publisher.drop.MANIFEST, publisher.drop.MANIFEST + ".sig", publisher.drop.PUBLIC_KEY}:
            if name == "THIRD_PARTY_NOTICES.md":
                (assets / name).write_text(
                    "# Third-Party Notices\n"
                    "BraiinsOS braiins/braiins-os\n"
                    "| Mujina | [256foundation/mujina](https://github.com/256foundation/mujina) | GPL-3.0-or-later | ref |\n"
                    "Pinned: 2439d6061c20d0294da66875f2fa6390c25b0ffb\n"
                    "Corresponding source: SOURCES-zynq.tar.gz legal-info-zynq.tar.gz\n"
                    + train.FUND_URL + "\n",
                    encoding="utf-8",
                )
            else:
                (assets / name).write_text("WP-30 fixture " + train.FUND_URL)
        self.assertEqual((assets / publisher.drop.PUBLIC_KEY).read_bytes(), self.public.read_bytes())
        for n in ("legal-info-zynq.tar.gz", "SOURCES-zynq.tar.gz"):
            (assets / n).write_bytes(b"WP-30 fixture")
        sums = assets / "SHA256SUMS"
        expected_sums = publisher.checksums(publisher.inventory(assets))
        names = sorted([p.name for p in assets.iterdir()] + ["SHA256SUMS", "SHA256SUMS.sig"])
        allow = self.run / "allowlist.txt"
        allow.write_text("\n".join(names) + "\n")
        args = ["--tag", "v0.11.0", "--dir", str(assets), "--drop1-pubkey", str(self.public), "--list"]
        sign_args = args[:-1] + ["--sign-sums", "--allowlist", str(allow), "--freeze", self.freeze]
        offer = assets / "WRITTEN-OFFER.txt"
        offer.write_text("fixture offer")
        with redirect_stderr(io.StringIO()) as err:
            self.assertNotEqual(publisher.main(sign_args), 0)
            self.assertIn("WP-35 approved", err.getvalue())
        offer.unlink()
        self.assertEqual(publisher.main(sign_args), 0)
        self.assertEqual(sums.read_bytes(), expected_sums)
        self.assertEqual(publisher.main(sign_args), 0)
        # Resume a partial draft against a local gh double. All cryptographic
        # subprocesses still inspect the real fixture bytes.
        digests = publisher.inventory(assets)
        remote = {"tagName": publisher.TAG, "isDraft": True, "isPrerelease": True,
                  "body": (assets / publisher.DEFAULT_NOTES).read_text(),
                  "assets": [{"name": n, "digest": "sha256:" + digests[n]} for n in names[1:]]}
        actual_run = subprocess.run
        actions = []
        def local_gh(command, **options):
            if command[0] != "gh":
                return actual_run(command, **options)
            action = command[2]
            actions.append(action)
            if action == "upload":
                path = Path(command[4])
                self.assertNotEqual(path.parent, assets)
                self.assertEqual(path.read_bytes(), (assets / names[0]).read_bytes())
                remote["assets"].append({"name": path.name, "digest": "sha256:" + digests[path.name]})
            elif action == "edit":
                remote["isDraft"] = False
            else:
                self.assertEqual(action, "view")
            return subprocess.CompletedProcess(command, 0, json.dumps(remote), "")
        approve = args[:-1] + ["--publish", "--allowlist", str(allow), "--freeze", self.freeze,
                               "--approve", publisher.review_id(digests)]
        with patch.object(subprocess, "run", side_effect=local_gh):
            self.assertEqual(publisher.main(approve), 0)
            self.assertEqual(actions, ["view", "upload", "view", "edit"])
            actions.clear()
            self.assertEqual(publisher.main(approve), 0)
            self.assertEqual(actions, ["view", "view"])
            remote["assets"][0]["digest"] = "sha256:" + "0" * 64
            actions.clear()
            self.assertNotEqual(publisher.main(approve), 0)
            self.assertEqual(actions, ["view"])
            guide = assets / "RECOVERY.md"
            original = guide.read_bytes()
            review = publisher.review
            def replace_after_review(options):
                result = review(options)
                if options.dir == assets:
                    guide.write_bytes(original + b"changed after approval")
                return result
            actions.clear()
            with patch.object(publisher, "review", side_effect=replace_after_review):
                self.assertNotEqual(publisher.main(approve), 0)
            self.assertEqual(actions, [])
            guide.write_bytes(original)
        with patch.object(publisher, "publish", side_effect=AssertionError("no network")):
            for flags in ([], ["--dry-run", "--allowlist", str(allow)]):
                with redirect_stdout(io.StringIO()) as stdout:
                    self.assertEqual(publisher.main(args + flags), 0)
                    self.assertEqual(stdout.getvalue().splitlines(), names)
            self.assertNotEqual(publisher.main([a for a in args if a != "--list"] + ["--publish"]), 0)
            (assets / "unexpected.md").write_text("extra")
            self.assertNotEqual(publisher.main(args + ["--allowlist", str(allow)]), 0)
            (assets / "unexpected.md").unlink()
            sums.write_bytes(sums.read_bytes() + b" ")
            self.assertNotEqual(publisher.main(args), 0)
            sig = next(assets.glob("*.tar.sig"))
            sig.write_bytes(b"!" * 64)
            # Re-seal the fixture metadata around the fault. A stale checksum
            # would otherwise conceal a missing signature check.
            def reseal():
                manifest = assets / publisher.drop.MANIFEST
                manifest.write_bytes(publisher.drop.json_bytes(doc))
                Path(str(manifest) + ".sig").write_bytes(self.authority.sign(manifest.read_bytes()))
                sums.write_bytes(publisher.checksums(publisher.inventory(assets, omit_sums=True)))
                (assets / "SHA256SUMS.sig").write_bytes(self.authority.sign(sums.read_bytes()))
            entries = doc["targets"][0]["files"]
            record = next(r for r in entries if r["path"] == sig.name)
            record["sha256"] = publisher.file_record(assets, sig.name)["sha256"]
            reseal()
            with redirect_stderr(io.StringIO()) as err:
                self.assertNotEqual(publisher.main(args), 0)
                self.assertIn("OpenSSL rejected key/signature", err.getvalue())
            sig.unlink()
            entries.remove(record)
            reseal()
            with redirect_stderr(io.StringIO()) as err:
                self.assertNotEqual(publisher.main(args), 0)
                self.assertIn("missing signed artifact", err.getvalue())


class Drop2RoutingTests(unittest.TestCase):
    def test_drop2_does_not_start_a_legacy_signing_build(self):
        with patch.object(train, "run_selected_cohorts", side_effect=AssertionError("must not build")), \
                redirect_stderr(io.StringIO()) as err:
            self.assertEqual(train.main(["--run", "--drop", "2"]), 77)
        self.assertIn("W1-D22", err.getvalue())
        gates = Path(train.SCRIPT_DIR) / "check_release_gates.py"
        checked = subprocess.run([sys.executable, "-I", "-B", str(gates), "--self-test"],
                                 capture_output=True, text=True, timeout=60)
        self.assertEqual(checked.returncode, 0, checked.stderr)
        self.assertEqual(checked.stdout.splitlines()[-1], "PASS")

    def test_drop2_plan_separates_build_inventory_from_qualified_tuples(self):
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(train.main(["--plan", "--drop", "2"]), 0)
        self.assertIn("Engineering inventory: 54 rows", out.getvalue())
        self.assertIn("Qualified Beta tuples: 0", out.getvalue())
        self.assertIn("Toolbox offline", out.getvalue())
        admissions = {**train.load_admissions(), "am1-s9": "Unsupported"}
        with patch.object(train, "load_admissions", return_value=admissions), redirect_stdout(io.StringIO()) as out:
            self.assertEqual(train.main(["--plan", "--drop", "2"]), 0)
        self.assertIn("54 declared producers, 0 hard violations", out.getvalue())

    def test_toolbox_only_workflow_selection_keeps_the_reader_contract(self):
        import re
        root = Path(train.DCENTOS_DIR).parents[1]
        workflows = {p.name: p.read_text() for p in (root / ".github/workflows").glob("*.yml")
                     if "  release-reader-contracts:" in p.read_text() or p.name == "dcentos-offline-gates.yml"}
        def selected(text, event, edits):
            block = text.split("  " + event + ":\n")[1].split("\n  pull_request:")[0].split("\npermissions:")[0]
            patterns = re.findall(r"^      - '([^']+)'", block, re.M)
            return any(re.fullmatch(re.escape(p).replace(r"\*\*", ".*").replace(r"\*", "[^/]*"), f)
                       for p in patterns for f in edits)
        core = "projects/dcent-toolbox/src/dcent_toolbox/core/installer.py"
        data = "projects/dcent-toolbox/src/dcent_toolbox/data/"
        fw = "DCENT_OS_Antminer/scripts/test_release_producer.py"
        for event in ("push", "pull_request"):
            for edits in ([core], [data + "control_board_atlas.json"], [data + "native_sd_ext2_reviews.json"],
                          [fw], [core, fw]):
                jobs = "\n".join(t for t in workflows.values() if selected(t, event, edits))
                self.assertIn("  release-reader-contracts:", jobs)
                self.assertIn("python3 scripts/test_release_producer.py", jobs)
                self.assertIn("python3 scripts/test_release_runtime_exports.py", jobs)
                self.assertIn("sh scripts/ci_offline_gates.sh --toolbox-signatures", jobs)
                self.assertEqual("  native-positive-spine:" in jobs, fw in edits)
        self.assertTrue(all("  workflow_dispatch:" in t for t in workflows.values()))
        if sys.platform != "linux":
            return
        checked = subprocess.run(["sh", str(Path(train.SCRIPT_DIR) / "ci_offline_gates.sh"), "--toolbox-signatures"],
                                 capture_output=True, text=True, timeout=30, check=True)
        self.assertEqual(checked.stdout.splitlines(), [
            "PASS: toolbox install package exposes a central signature_status",
            "PASS: toolbox install package tracks board-bound signature identity",
            "PASS: toolbox target-sysupgrade executor refuses unsigned packages by default",
            "PASS: toolbox target-sysupgrade writer receives only explicit unsigned-lab override"])
        with tempfile.TemporaryDirectory() as directory:
            # Use a temp HOME even when the outer tier already holds its heavy lock.
            launcher = Path(train.SCRIPT_DIR) / "producer_drop2.sh"
            import fcntl
            import time
            lock = Path(directory) / ".cache/dcent-beta/heavy.lock"
            lock.parent.mkdir(parents=True)
            marker = Path(directory) / "lock-argv"
            wrapper = Path(directory) / "flock"
            wrapper.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$WP30_LOCK_ARGV.tmp"\n'
                               'mv "$WP30_LOCK_ARGV.tmp" "$WP30_LOCK_ARGV"\nexec "$WP30_FLOCK" "$@"\n')
            wrapper.chmod(0o755)
            env = {**os.environ, "HOME": directory, "PATH": directory + os.pathsep + os.defpath,
                   "WP30_LOCK_ARGV": str(marker), "WP30_FLOCK": shutil.which("flock")}
            with lock.open("w") as held:
                fcntl.flock(held, fcntl.LOCK_EX)
                with subprocess.Popen(["bash", str(launcher), "--plan"], env=env,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
                    try:
                        deadline = time.monotonic() + 5
                        while not marker.exists() and proc.poll() is None and time.monotonic() < deadline:
                            time.sleep(0.01)
                        self.assertTrue(marker.is_file(), "launcher never attempted to acquire flock")
                        self.assertEqual(marker.read_text().splitlines()[:3], ["--close", str(lock), "bash"])
                        with self.assertRaises(subprocess.TimeoutExpired):
                            proc.wait(timeout=0.2)
                    finally:
                        fcntl.flock(held, fcntl.LOCK_UN)
                    stdout, stderr = proc.communicate(timeout=30)
                    self.assertEqual(proc.returncode, 0, stderr)
                    self.assertIn(b"Qualified Beta tuples: 0", stdout)


class CliTests(unittest.TestCase):
    def test_admission_dump_runs(self):
        rc = train.main(["--admission"])
        self.assertEqual(rc, 0)

    def test_plan_drop1_is_clean_on_real_tree(self):
        rc = train.main(["--plan", "--drop", "1"])
        self.assertEqual(rc, 0, "drop-1 plan must have zero hard violations")

    def test_plan_without_drop_or_target_fails_closed(self):
        # resolve_targets refuses, and main() converts that to rc=2.
        self.assertRaises(train.TrainError, train.resolve_targets, None, None)
        self.assertEqual(train.main(["--plan"]), 2)

    def test_unknown_target_rejected(self):
        with self.assertRaises(train.TrainError):
            train.resolve_targets(None, ["no-such-target"])


if __name__ == "__main__":
    unittest.main()

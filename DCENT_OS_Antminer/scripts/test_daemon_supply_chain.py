"""Adversarial checks for the narrow MQTT dormant-code advisory boundary."""

from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import tempfile
import unittest

import daemon_supply_chain as gate
from check_dependency_age import CRATES_IO, GateError

REVIEW = {"reviewer": "DCENT_SEC (test fixture)", "reviewed_at": "2026-09-07T00:00:00Z"}


class DormantSourcePolicyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.workspace = Path(self.temp.name)
        source = self.workspace / "registry/rumqttc"
        (source / "src").mkdir(parents=True)
        (source / "src/tls.rs").write_text("enum Error { Legacy(webpki::Error) }\n")
        (source / "Cargo.toml").write_text('[package]\nname="rumqttc"\nversion="0.25.1"\n')
        adapter = self.workspace / "dcentrald-api/src/mqtt.rs"
        adapter.parent.mkdir(parents=True)
        adapter.write_text("/// Apply TLS transport when the broker URL requests it.\n"
                           "fn tls() { modern_verified_transport(); }\n"
                           "pub fn mqtt_command_token_is_present() {}\n")
        self.source = source
        self.adapter = adapter
        self.package_pins = [{"name": name, "version": version, "source": CRATES_IO, "checksum": "a" * 64}
                             for name, version in [("rumqttc", "0.25.1"),
                                                   ("rustls-webpki", "0.102.8"),
                                                   ("rustls-pemfile", "2.2.0")]]
        self.lock = {"package": deepcopy(self.package_pins)}
        self.metadata = {
            "packages": [{"id": p["name"], **p, "manifest_path": str(source / "Cargo.toml"),
                          "targets": [{"kind": ["lib"]}]} for p in self.package_pins] +
                        [{"id": "rustls", "name": "rustls", "version": "0.23.41"}],
            "resolve": {"nodes": [{"id": "rumqttc", "features": ["use-rustls-no-provider"],
                                    "dependencies": ["rustls-webpki", "rustls-pemfile"]},
                                   {"id": "rustls-webpki", "features": [], "dependencies": []},
                                   {"id": "rustls-pemfile", "features": [], "dependencies": []}]}}
        self.policy = {"schema_version": 1, "expires_at": "2026-12-07T00:00:00Z",
                       "packages": deepcopy(self.package_pins),
                       "rumqttc_source_sha256": gate.source_digest(source),
                       "rumqttc_manifest_sha256": hashlib.sha256((source / "Cargo.toml").read_bytes()).hexdigest(),
                       "dcent_mqtt_adapter_sha256": gate.mqtt_adapter_digest(adapter),
                       "findings": [{"advisory": "RUSTSEC-2026-0098", "package": "rustls-webpki", "version": "0.102.8",
                                     **REVIEW}]}
        self.now = datetime(2026, 9, 7, tzinfo=timezone.utc)

    def run_guard(self):
        return gate.guard_dormant_findings(self.policy, self.lock, self.metadata,
                                          self.now, workspace=self.workspace)

    def test_exact_reviewed_source_and_graph_admitted(self):
        self.assertEqual(self.run_guard(), {("RUSTSEC-2026-0098", "rustls-webpki", "0.102.8")})

    def test_changed_or_new_runtime_source_refuses_exception(self):
        (self.source / "src/verification.rs").write_text("fn verify() { webpki::verify(); }")
        with self.assertRaisesRegex(GateError, "runtime callers"):
            self.run_guard()

    def test_changed_manifest_cannot_repurpose_a_dependency(self):
        with (self.source / "Cargo.toml").open("a") as file:
            file.write('[features]\ndefault=["use-rustls"]\n')
        with self.assertRaisesRegex(GateError, "manifest changed"):
            self.run_guard()

    def test_another_old_verifier_consumer_refuses_exception(self):
        self.metadata["resolve"]["nodes"].append({"id": "another-client", "dependencies": ["rustls-webpki"]})
        with self.assertRaisesRegex(GateError, "gained a caller"):
            self.run_guard()

    def test_older_rustls_or_changed_provider_refuses_exception(self):
        self.metadata["packages"][-1]["version"] = "0.22.4"
        with self.assertRaisesRegex(GateError, "older active rustls"):
            self.run_guard()
        self.metadata["packages"][-1]["version"] = "0.23.41"
        self.metadata["resolve"]["nodes"][0]["features"].append("use-rustls")
        with self.assertRaisesRegex(GateError, "provider policy"):
            self.run_guard()

    def test_tls_adapter_change_requires_fresh_review(self):
        self.adapter.write_text(self.adapter.read_text().replace("modern_verified_transport", "legacy_pem_branch"))
        with self.assertRaisesRegex(GateError, "adapter changed"):
            self.run_guard()

    def test_expiry_checksum_or_source_change_refuses_exception(self):
        self.now = datetime(2026, 12, 7, tzinfo=timezone.utc)
        with self.assertRaisesRegex(GateError, "expired"):
            self.run_guard()
        self.now = datetime(2026, 9, 7, tzinfo=timezone.utc)
        self.lock["package"][0]["checksum"] = "b" * 64
        with self.assertRaisesRegex(GateError, "package pin"):
            self.run_guard()

    def test_new_advisory_yank_and_other_version_are_never_hidden(self):
        def row(advisory, version="0.102.8"):
            return {"advisory": {"id": advisory}, "package": {"name": "rustls-webpki", "version": version}}
        accepted = row("RUSTSEC-2026-0098")
        new_advisory = row("RUSTSEC-2026-9999")
        new_version = row("RUSTSEC-2026-0098", "0.103.1")
        yank = {"kind": "yanked", "package": {"name": "rustls-webpki", "version": "0.102.8"}}
        audit = {"database": {}, "vulnerabilities": {"list": [accepted, new_advisory, new_version]},
                 "warnings": {"yanked": [yank]}}
        blocked, dormant = gate.classify_audit(audit, self.run_guard())
        self.assertEqual(dormant, [accepted])
        self.assertEqual(blocked, [new_advisory, new_version, yank])

    def test_incomplete_audit_does_not_pass(self):
        with self.assertRaises(GateError):
            gate.classify_audit({"error": "could not fetch advisory database"}, set())

    def test_reviewed_distrusted_intermediate_advisory_admitted_on_same_dormant_path(self):
        self.policy["findings"].append({"advisory": "RUSTSEC-2026-0382", "package": "rustls-webpki", "version": "0.102.8",
                                        **REVIEW})
        self.assertIn(("RUSTSEC-2026-0382", "rustls-webpki", "0.102.8"), self.run_guard())

    def test_policy_file_cannot_add_a_broader_ignore_or_omit_package_pins(self):
        self.policy["findings"].append({"advisory": "RUSTSEC-2026-9999", "package": "other", "version": "1.0.0"})
        with self.assertRaisesRegex(GateError, "outside the reviewed"):
            self.run_guard()
        self.policy["findings"].pop()
        self.policy["packages"].pop()
        with self.assertRaisesRegex(GateError, "every reviewed package"):
            self.run_guard()

    def test_finding_without_a_named_reviewer_refuses(self):
        finding = self.policy["findings"][0]
        for reviewer in (None, "", "  ", 7):
            with self.subTest(reviewer=reviewer):
                finding["reviewer"] = reviewer
                with self.assertRaisesRegex(GateError, "must name its reviewer"):
                    self.run_guard()
        finding.pop("reviewer")
        with self.assertRaisesRegex(GateError, "must name its reviewer"):
            self.run_guard()

    def test_finding_without_a_review_date_refuses(self):
        self.policy["findings"][0].pop("reviewed_at")
        with self.assertRaisesRegex(GateError, "must record when it was reviewed"):
            self.run_guard()
        self.policy["findings"][0]["reviewed_at"] = "2026-09-07"
        with self.assertRaisesRegex(GateError, "timezone"):
            self.run_guard()

    def test_review_dated_after_the_gate_run_refuses(self):
        self.policy["findings"][0]["reviewed_at"] = (self.now + timedelta(days=1)).isoformat()
        with self.assertRaisesRegex(GateError, "dated in the future"):
            self.run_guard()

    def test_expiry_renewed_without_a_fresh_named_review_refuses(self):
        reviewed = datetime.fromisoformat(self.policy["findings"][0]["reviewed_at"].replace("Z", "+00:00"))
        self.policy["expires_at"] = (reviewed + gate.MAX_REVIEW_VALIDITY + timedelta(seconds=1)).isoformat()
        with self.assertRaisesRegex(GateError, "re-review required"):
            self.run_guard()
        self.policy["expires_at"] = (reviewed + gate.MAX_REVIEW_VALIDITY).isoformat()
        self.assertTrue(self.run_guard())


class ToolchainGatedPolicyTests(unittest.TestCase):
    """curve25519-dalek 4.1.3 compiles its AVX-512 backend only under cfg(nightly)."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.workspace = Path(self.temp.name)
        (self.workspace / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.90.0"\n')
        self.lock = {"package": [
            {"name": "curve25519-dalek", "version": "4.1.3", "source": CRATES_IO, "checksum": "c" * 64},
            {"name": "curve25519-dalek", "version": "5.1.0", "source": CRATES_IO, "checksum": "d" * 64}]}
        self.policy = {"schema_version": 1, "expires_at": "2027-03-01T00:00:00Z",
                       "findings": [{"advisory": "RUSTSEC-2026-0620", "package": "curve25519-dalek", "version": "4.1.3",
                                     "source": CRATES_IO, "checksum": "c" * 64, "rationale": "nightly-only backend",
                                     "consumers": ["crypto_box 0.9.1", "ed25519-dalek 2.2.0"],
                                     "reviewer": "DCENT_SEC (test fixture)", "reviewed_at": "2026-11-30T00:00:00Z"}]}
        package = lambda pid, name, version: {"id": pid, "name": name, "version": version}
        self.metadata = {
            "packages": [package("curve4", "curve25519-dalek", "4.1.3"), package("curve5", "curve25519-dalek", "5.1.0"),
                         package("ed2", "ed25519-dalek", "2.2.0"), package("cbox", "crypto_box", "0.9.1"),
                         package("ed3", "ed25519-dalek", "3.0.0")],
            "resolve": {"nodes": [{"id": "ed2", "dependencies": ["curve4"]}, {"id": "cbox", "dependencies": ["curve4"]},
                                  {"id": "ed3", "dependencies": ["curve5"]}, {"id": "curve4", "dependencies": []},
                                  {"id": "curve5", "dependencies": []}]}}
        self.now = datetime(2026, 12, 1, tzinfo=timezone.utc)

    def run_guard(self, rust_pin="1.90.0"):
        return gate.guard_toolchain_gated(self.policy, self.lock, self.metadata, rust_pin, self.now,
                                          workspace=self.workspace)

    def test_exact_stable_pin_and_matching_workspace_toolchain_admitted(self):
        self.assertEqual(self.run_guard(), {("RUSTSEC-2026-0620", "curve25519-dalek", "4.1.3")})

    def test_nightly_beta_or_floating_pins_refuse(self):
        for pin in ("nightly", "1.90.0-beta.1", "stable", "1.90", "nightly-2026-11-01"):
            with self.subTest(pin=pin), self.assertRaisesRegex(GateError, "exact stable"):
                self.run_guard(pin)

    def test_workspace_toolchain_drift_refuses(self):
        (self.workspace / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "nightly"\n')
        with self.assertRaisesRegex(GateError, "differs"):
            self.run_guard()

    def test_release_with_stable_avx512_backend_is_never_admitted(self):
        self.policy["findings"][0]["version"] = "5.0.0"
        with self.assertRaisesRegex(GateError, "outside the reviewed set"):
            self.run_guard()

    def test_checksum_or_source_change_refuses(self):
        self.lock["package"][0]["checksum"] = "e" * 64
        with self.assertRaisesRegex(GateError, "package pin changed"):
            self.run_guard()
        self.lock["package"][0]["checksum"] = "c" * 64
        self.lock["package"][0]["source"] = "git+https://example.invalid/fork#" + "0" * 40
        with self.assertRaisesRegex(GateError, "package pin changed"):
            self.run_guard()

    def test_expired_review_refuses(self):
        self.now = datetime(2027, 3, 1, tzinfo=timezone.utc)
        with self.assertRaisesRegex(GateError, "expired"):
            self.run_guard()

    def test_other_versions_and_advisories_stay_blocked(self):
        allowed = self.run_guard()
        accepted = {"advisory": {"id": "RUSTSEC-2026-0620"}, "package": {"name": "curve25519-dalek", "version": "4.1.3"}}
        other_version = {"advisory": {"id": "RUSTSEC-2026-0620"}, "package": {"name": "curve25519-dalek", "version": "5.0.0"}}
        other_advisory = {"advisory": {"id": "RUSTSEC-2026-9998"}, "package": {"name": "curve25519-dalek", "version": "4.1.3"}}
        audit = {"database": {}, "vulnerabilities": {"list": [accepted, other_version, other_advisory]}, "warnings": {}}
        blocked, dormant = gate.classify_audit(audit, allowed)
        self.assertEqual(dormant, [accepted])
        self.assertEqual(blocked, [other_version, other_advisory])

    def test_new_consumer_of_the_admitted_release_requires_re_review(self):
        self.metadata["packages"].append({"id": "x", "name": "x25519-dalek", "version": "2.0.1"})
        self.metadata["resolve"]["nodes"].append({"id": "x", "dependencies": ["curve4"]})
        with self.assertRaisesRegex(GateError, "consumers changed"):
            self.run_guard()

    def test_dropped_consumer_cannot_leave_an_overstated_record(self):
        self.metadata["resolve"]["nodes"][1]["dependencies"] = []
        with self.assertRaisesRegex(GateError, "consumers changed"):
            self.run_guard()

    def test_missing_consumer_record_refuses(self):
        self.policy["findings"][0].pop("consumers")
        with self.assertRaisesRegex(GateError, "consumers changed"):
            self.run_guard()

    def test_unlocked_entry_admits_only_its_exact_key(self):
        self.lock["package"].pop(0)
        self.assertEqual(self.run_guard(), {("RUSTSEC-2026-0620", "curve25519-dalek", "4.1.3")})

    def test_finding_without_a_named_reviewer_refuses(self):
        finding = self.policy["findings"][0]
        for reviewer in (None, "", "  ", 7):
            with self.subTest(reviewer=reviewer):
                finding["reviewer"] = reviewer
                with self.assertRaisesRegex(GateError, "must name its reviewer"):
                    self.run_guard()
        finding.pop("reviewer")
        with self.assertRaisesRegex(GateError, "must name its reviewer"):
            self.run_guard()

    def test_finding_without_a_review_date_refuses(self):
        self.policy["findings"][0].pop("reviewed_at")
        with self.assertRaisesRegex(GateError, "must record when it was reviewed"):
            self.run_guard()
        self.policy["findings"][0]["reviewed_at"] = "2026-09-07"
        with self.assertRaisesRegex(GateError, "timezone"):
            self.run_guard()

    def test_review_dated_after_the_gate_run_refuses(self):
        self.policy["findings"][0]["reviewed_at"] = (self.now + timedelta(days=1)).isoformat()
        with self.assertRaisesRegex(GateError, "dated in the future"):
            self.run_guard()

    def test_expiry_renewed_without_a_fresh_named_review_refuses(self):
        reviewed = datetime.fromisoformat(self.policy["findings"][0]["reviewed_at"].replace("Z", "+00:00"))
        self.policy["expires_at"] = (reviewed + gate.MAX_REVIEW_VALIDITY + timedelta(seconds=1)).isoformat()
        with self.assertRaisesRegex(GateError, "re-review required"):
            self.run_guard()
        self.policy["expires_at"] = (reviewed + gate.MAX_REVIEW_VALIDITY).isoformat()
        self.assertTrue(self.run_guard())


class SupplyChainRenewalFreshnessTests(unittest.TestCase):
    """WP-34 / RG-08 7-day report freshness, >30d policy expiry, and ed25519-dalek readiness."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="wp34-freshness-")
        self.addCleanup(self.temp.cleanup)
        self.tmp = Path(self.temp.name)
        self.scripts = Path(__file__).resolve().parent
        self.renew_sh = self.scripts / "wp34_supply_chain_renew.sh"
        self.lock_path = self.scripts.parent / "dcentrald/Cargo.lock"
        self.lock_sha = hashlib.sha256(self.lock_path.read_bytes()).hexdigest()

    def _run_check(self, report: dict, *, tag_date: str = "2026-12-15T00:00:00Z", extra: list[str] | None = None):
        import json
        import subprocess
        rep_path = self.tmp / "daemon-audit.json"
        rep_path.write_text(json.dumps(report), encoding="utf-8")
        cmd = ["bash", str(self.renew_sh), "--check-report", str(rep_path), "--tag-date", tag_date, *(extra or [])]
        return subprocess.run(cmd, capture_output=True, text=True, check=False)

    def test_fresh_report_within_seven_days_passes_and_reports_ed25519_readiness(self):
        proc = self._run_check({
            "checked_at": "2026-12-08T00:00:00Z",
            "blocked": [],
            "reviewed_dormant": [],
            "lock_sha256": self.lock_sha,
        })
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("RG-08 report fresh", proc.stdout)
        self.assertIn("ed25519-dalek", proc.stdout)

    def test_report_older_than_seven_days_refuses(self):
        proc = self._run_check({
            "checked_at": "2026-12-07T23:59:59Z",
            "blocked": [],
            "reviewed_dormant": [],
            "lock_sha256": self.lock_sha,
        })
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("freshness limit", proc.stderr)

    def test_future_dated_report_or_blocked_finding_refuses(self):
        proc_future = self._run_check({
            "checked_at": "2026-12-16T00:00:00Z",
            "blocked": [],
            "reviewed_dormant": [],
            "lock_sha256": self.lock_sha,
        })
        self.assertNotEqual(proc_future.returncode, 0)
        self.assertIn("in the future", proc_future.stderr)

        proc_blocked = self._run_check({
            "checked_at": "2026-12-14T00:00:00Z",
            "blocked": [{"advisory": {"id": "RUSTSEC-2026-9999"}}],
            "reviewed_dormant": [],
            "lock_sha256": self.lock_sha,
        })
        self.assertNotEqual(proc_blocked.returncode, 0)
        self.assertIn("blocked findings", proc_blocked.stderr)

    def test_policy_expiring_within_thirty_days_of_tag_refuses(self):
        import json
        exp_policy = self.tmp / "near-expiry.json"
        exp_policy.write_text(
            json.dumps({"schema_version": 1, "expires_at": "2027-01-13T00:00:00Z", "findings": []}),
            encoding="utf-8",
        )
        proc = self._run_check(
            {"checked_at": "2026-12-14T00:00:00Z", "blocked": [], "lock_sha256": self.lock_sha},
            extra=["--mqtt-policy", str(exp_policy)],
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("tag+30d", proc.stderr)


if __name__ == "__main__":
    unittest.main()

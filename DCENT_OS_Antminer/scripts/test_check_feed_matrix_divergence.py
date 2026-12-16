#!/usr/bin/env python3
"""Tests for check_feed_matrix_divergence.py (wave-8 J1, P1 — C9-F2 gate).

Run: py -3 -m pytest scripts/test_check_feed_matrix_divergence.py -q
     py -3 -m unittest scripts.test_check_feed_matrix_divergence -v
   (from DCENT_OS_Antminer)

Covers:
  * the route-class contract predicates (one positive + one negative per
    route class — the deliberately-divergent fixtures are the negative
    test the freeze checklist relies on);
  * structural failures (missing matrix row, duplicate feed target, unknown
    route token, pending_adjudication advertised);
  * document parsing (signed envelope, bare payload, drop manifest);
  * assert_reconciled refusal + the CLI exit codes;
  * the drift pin: at HEAD the divergent set is EXACTLY the 9 drop-1 rows
    under adjudication (update this pin in the same commit as the operator
    ratification that resolves them — never before).
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import check_feed_matrix_divergence as gate  # noqa: E402
import release_train as train  # noqa: E402


def matrix_row(board, **overrides):
    """A fully-admitted policy row; overrides build the refuting variants."""
    row = {
        "board_target": board,
        "family": "zynq",
        "storage_topology": "redundant_slots",
        "update_mechanism": "zynq_ubi_fw_setenv",
        "update_maturity": "experimental",
        "install_authorization": "public_beta",
        "recovery_maturity": "not_implemented",
        "artifact_kind": "sysupgrade",
        "artifact_maturity": "experimental",
        "external_media_mode": "boot_only",
        "external_media_maturity": "artifact_generated",
        "external_media_authorization": "lab_only",
        "external_media_write_allowed": True,
        "public_beta_install": True,
        "persistent_update_allowed": True,
        "transport": "fpga_uio",
    }
    row.update(overrides)
    return row


def sd_trial_row(board, **overrides):
    return matrix_row(board, install_authorization="denied", public_beta_install=False,
                      update_maturity="not_implemented", **overrides)


def package_only_row(board, **overrides):
    row = matrix_row(board, storage_topology="unknown", update_mechanism="none",
                     update_maturity="not_implemented", install_authorization="denied",
                     public_beta_install=False, persistent_update_allowed=False,
                     external_media_authorization="denied",
                     external_media_write_allowed=False,
                     external_media_maturity="not_implemented",
                     external_media_mode="none")
    row.update(overrides)
    return row


class RouteContractTests(unittest.TestCase):
    def test_first_install_admitted_passes(self):
        self.assertEqual(
            gate.divergences([{"board_target": "b", "install_route": gate.ROUTE_FIRST_INSTALL}],
                             {"b": matrix_row("b")}),
            [])

    def test_first_install_refused_without_public_beta_authorization(self):
        findings = gate.divergences(
            [{"board_target": "b", "install_route": gate.ROUTE_FIRST_INSTALL}],
            {"b": matrix_row("b", install_authorization="lab_only", public_beta_install=False)})
        self.assertTrue(any(f.rule == "first_install_requires_public_beta_update_lane"
                            and "public_beta" in f.detail for f in findings))

    def test_self_update_admitted_passes(self):
        row = matrix_row("b", install_authorization="lab_only", public_beta_install=False)
        self.assertEqual(
            gate.divergences([{"board_target": "b", "install_route": gate.ROUTE_SELF_UPDATE}],
                             {"b": row}), [])

    def test_self_update_refused_over_mechanism_none(self):
        findings = gate.divergences(
            [{"board_target": "b", "install_route": gate.ROUTE_SELF_UPDATE}],
            {"b": package_only_row("b")})
        rules = {f.rule for f in findings}
        self.assertIn("self_update_requires_persistent_mechanism", rules)
        self.assertTrue(any("update_mechanism is 'none'" in f.detail for f in findings))
        self.assertTrue(any("storage_topology is 'unknown'" in f.detail for f in findings))

    def test_operator_staged_admitted_passes(self):
        row = matrix_row("b", install_authorization="lab_only", public_beta_install=False,
                         persistent_update_allowed=False, update_mechanism="sd_image",
                         storage_topology="external_media_only", artifact_kind="sdcard_payload")
        self.assertEqual(
            gate.divergences([{"board_target": "b", "install_route": gate.ROUTE_OPERATOR_STAGED}],
                             {"b": row}), [])

    def test_operator_staged_refused_over_unknown_storage(self):
        findings = gate.divergences(
            [{"board_target": "b", "install_route": gate.ROUTE_OPERATOR_STAGED}],
            {"b": package_only_row("b", storage_topology="single_slot")})
        self.assertEqual({f.rule for f in findings}, {"operator_staged_requires_named_mechanism"})
        self.assertTrue(any("update_mechanism is 'none'" in f.detail for f in findings))

    def test_sd_trial_admitted_passes(self):
        self.assertEqual(
            gate.divergences([{"board_target": "b", "install_route": gate.ROUTE_SD_TRIAL}],
                             {"b": sd_trial_row("b")}), [])

    def test_sd_trial_refused_over_denied_media(self):
        findings = gate.divergences(
            [{"board_target": "b", "install_route": gate.ROUTE_SD_TRIAL}],
            {"b": package_only_row("b")})
        self.assertEqual({f.rule for f in findings}, {"sd_trial_requires_authorized_media"})
        self.assertTrue(any("refuses the media write" in f.detail for f in findings))

    def test_pending_route_is_never_publishable(self):
        findings = gate.divergences(
            [{"board_target": "b", "install_route": gate.ROUTE_PENDING}], {"b": matrix_row("b")})
        self.assertEqual([f.rule for f in findings], ["route_adjudicated"])

    def test_unknown_route_token_refused(self):
        findings = gate.divergences(
            [{"board_target": "b", "install_route": "automatic"}], {"b": matrix_row("b")})
        self.assertEqual([f.rule for f in findings], ["route_token_known"])

    def test_missing_matrix_row_refused(self):
        findings = gate.divergences(
            [{"board_target": "ghost", "install_route": gate.ROUTE_SD_TRIAL}], {})
        self.assertEqual([f.rule for f in findings], ["matrix_row_exists"])

    def test_duplicate_feed_target_refused(self):
        findings = gate.divergences(
            [{"board_target": "b", "install_route": gate.ROUTE_SD_TRIAL},
             {"board_target": "b", "install_route": gate.ROUTE_SD_TRIAL}],
            {"b": sd_trial_row("b")})
        self.assertEqual([f.rule for f in findings], ["feed_target_unique"])


class DocumentParsingTests(unittest.TestCase):
    def test_signed_envelope_payload_is_parsed(self):
        payload = {"schema": 1, "product": "DCENT_OS", "release_channel": "beta",
                   "source_commit": "0" * 40,
                   "targets": [{"board_target": "b", "install_route": gate.ROUTE_SELF_UPDATE}]}
        envelope = {"profile": "dcentos.signed-channel-feed/v1",
                    "payload": json.dumps(payload), "signature": "ff" * 64}
        rows = gate.feed_targets_from_document(envelope)
        self.assertEqual(rows, [{"board_target": "b", "install_route": gate.ROUTE_SELF_UPDATE}])

    def test_drop_manifest_targets_are_accepted(self):
        manifest = {"manifest_profile": "dcentos-release-train-drop-manifest/v2",
                    "targets": [{"board_target": "b", "install_route": gate.ROUTE_SD_TRIAL,
                                 "version": "0.9.0"}]}
        rows = gate.feed_targets_from_document(manifest)
        self.assertEqual(rows, [{"board_target": "b", "install_route": gate.ROUTE_SD_TRIAL}])

    def test_documents_without_targets_refuse(self):
        with self.assertRaises(gate.FeedMatrixError):
            gate.feed_targets_from_document({"schema": 1})

    def test_matrix_document_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "m.json")
            with open(path, "w", encoding="utf-8") as handle:
                json.dump({"schema": 3, "targets": []}, handle)
            with self.assertRaises(gate.FeedMatrixError):
                gate.load_matrix_document(path)
            with open(path, "w", encoding="utf-8") as handle:
                json.dump({"schema": 4, "targets": [
                    {"board_target": "b"}, {"board_target": "b"}]}, handle)
            with self.assertRaises(gate.FeedMatrixError):
                gate.load_matrix_document(path)


class RefusalTests(unittest.TestCase):
    def test_assert_reconciled_passes_when_admitted(self):
        gate.assert_reconciled(
            [{"board_target": "b", "install_route": gate.ROUTE_SD_TRIAL}],
            {"b": sd_trial_row("b")}, context="unit")

    def test_assert_reconciled_names_every_divergent_board(self):
        with self.assertRaises(gate.FeedMatrixDivergence) as caught:
            gate.assert_reconciled(
                [{"board_target": "am2-s19", "install_route": gate.ROUTE_SD_TRIAL},
                 {"board_target": "am3-s21xp", "install_route": gate.ROUTE_OPERATOR_STAGED}],
                {"am2-s19": package_only_row("am2-s19"),
                 "am3-s21xp": package_only_row("am3-s21xp")})
        message = str(caught.exception)
        self.assertIn("am2-s19", message)
        self.assertIn("am3-s21xp", message)
        self.assertIn("board_desc.rs", message)
        self.assertIn("release_producer.py", message)
        self.assertIn(gate.FeedMatrixError.__mro__[1].__name__,  # ValueError compat
                      [c.__name__ for c in type(caught.exception).__mro__])


class CliTests(unittest.TestCase):
    def _write(self, tmp, name, document):
        path = os.path.join(tmp, name)
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(document, handle)
        return path

    def test_cli_refuses_divergent_feed(self):
        matrix = {"schema": 4, "targets": [package_only_row("am2-s19")]}
        payload = {"schema": 1, "product": "DCENT_OS", "release_channel": "beta",
                   "source_commit": "0" * 40, "targets": [
                       {"board_target": "am2-s19", "install_route": gate.ROUTE_SD_TRIAL,
                        "version": "0.9.0", "minimum_version": "0.9.0"}]}
        with tempfile.TemporaryDirectory() as tmp:
            matrix_path = self._write(tmp, "matrix.json", matrix)
            feed_path = self._write(tmp, "beta.json", {
                "profile": "dcentos.signed-channel-feed/v1",
                "payload": json.dumps(payload), "signature": "ff" * 64})
            import contextlib
            import io
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = gate.main(["--feed", feed_path, "--matrix", matrix_path])
            self.assertEqual(code, 1)
            self.assertIn("DIVERGENCE am2-s19", out.getvalue())
            self.assertIn("REFUSED", out.getvalue())

    def test_cli_accepts_reconciled_feed_with_json_output(self):
        matrix = {"schema": 4, "targets": [sd_trial_row("am2-s19")]}
        payload = {"schema": 1, "product": "DCENT_OS", "release_channel": "beta",
                   "source_commit": "0" * 40, "targets": [
                       {"board_target": "am2-s19", "install_route": gate.ROUTE_SD_TRIAL,
                        "version": "0.9.0", "minimum_version": "0.9.0"}]}
        with tempfile.TemporaryDirectory() as tmp:
            matrix_path = self._write(tmp, "matrix.json", matrix)
            feed_path = self._write(tmp, "beta.json", payload)
            import contextlib
            import io
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = gate.main(["--feed", feed_path, "--matrix", matrix_path, "--json"])
            self.assertEqual(code, 0)
            report = json.loads(out.getvalue())
            self.assertEqual(report["divergence_count"], 0)
            self.assertEqual(report["targets"], 1)

    def test_cli_input_error_exit_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            feed_path = self._write(tmp, "beta.json", {"no": "targets"})
            self.assertEqual(gate.main(["--feed", feed_path]), 2)


class Drop1LiveArtifactTests(unittest.TestCase):
    """The negative test against the REAL published drop-1 pair, when present.

    The run directory is an untracked artifact; CI machines without it skip.
    When the operator ratification resolves the 9 rows, drop-1's historical
    artifacts STILL diverge (they are immutable published history) — this test
    asserts exactly that, pinning the adjudication record.
    """

    DROP_DIR = os.path.join("output", ".release-train", "drop1-20261002-94057d1j")
    EXPECTED_BOARDS = {
        "am2-s19", "am2-s19a", "am2-s19plus", "am2-t19",
        "am3-s19jpro-aml", "am3-s19jproa", "am3-s19jxp", "am3-s19xp", "am3-s21xp",
    }

    @classmethod
    def setUpClass(cls):
        feed_path = os.path.join(cls.DROP_DIR, "beta.json")
        matrix_path = os.path.join(cls.DROP_DIR, "hardware_enablement_matrix.json")
        if not (os.path.isfile(feed_path) and os.path.isfile(matrix_path)):
            raise unittest.SkipTest("drop-1 run artifacts not present on this machine")
        with open(feed_path, encoding="utf-8") as handle:
            envelope = json.load(handle)
        cls.rows = gate.feed_targets_from_document(envelope)
        with open(matrix_path, encoding="utf-8") as handle:
            document = json.load(handle)
        cls.matrix = {row["board_target"]: row for row in document["targets"]}

    def test_drop1_divergence_set_is_exactly_the_nine_adjudicated_rows(self):
        findings = gate.divergences(self.rows, self.matrix)
        self.assertEqual({f.board_target for f in findings}, self.EXPECTED_BOARDS)
        self.assertEqual(len(self.rows), 29)


class HeadDriftPinTests(unittest.TestCase):
    """Pin the CURRENT tree's divergent set (train.TARGETS vs canonical matrix).

    This is the machine half of the adjudication record: the set can only
    change in the same commit as the operator-ratified fix (board_desc.rs
    enablement rows and/or release_producer.py route declarations). It also
    proves the release_train import surface the endgame gate uses.
    """

    def test_head_divergent_set_is_exactly_the_nine_adjudicated_rows(self):
        policy = train.load_toolbox_policy()
        rows = [{"board_target": target.board_target, "install_route": target.install_route}
                for target in train.TARGETS
                if target.install_route != train.ROUTE_PENDING]
        findings = gate.divergences(rows, policy)
        self.assertEqual(
            {f.board_target for f in findings},
            Drop1LiveArtifactTests.EXPECTED_BOARDS,
            "the divergent set changed — update this pin in the SAME commit as "
            "the operator ratification and record it in the adjudication report")


if __name__ == "__main__":
    unittest.main()

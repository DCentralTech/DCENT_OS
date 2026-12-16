#!/usr/bin/env python3
"""Tests for verify_evidence_pack.py — the Python receive-side of the T3
telemetry evidence packs (wave 8; Rust side: J4, commit 53cc9e035).

Mirrors the trust-lane test style (unittest, in-process calls into the
module under test, tamper negatives as first-class cases). The fixed seed
below is a TEST FIXTURE ONLY — the obvious-seed practice the Rust tests
use (OperatorSigner::from_seed([42u8; 32]) in dcent-fleet-controller
telemetry tests); it is not, and can never become, production key
material. No real key files are read; production signing keys are never touched.

Run (Windows Git Bash; `py -3` never `python`):

    cd DCENT_OS_Antminer
    py -3 -m pytest tools/trust/tests/test_verify_evidence_pack.py -q
    # or: py -3 tools/trust/tests/test_verify_evidence_pack.py
"""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import verify_evidence_pack as vep

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

# TEST FIXTURE seed (mirrors the Rust test's OperatorSigner::from_seed
# ([42u8; 32])); a second one ([43u8; 32]) plays the WRONG key. Labeled,
# fixed, public — never production material.
TEST_OPERATOR_SEED = bytes([42] * 32)
TEST_WRONG_SEED = bytes([43] * 32)

PID_A = "61" * 16
PID_B = "62" * 16
PID_C = "63" * 16


def operator_key(seed: bytes = TEST_OPERATOR_SEED) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(seed)


def sign_payload(priv: Ed25519PrivateKey, payload: dict) -> str:
    signing = vep.canonical_json(payload).encode("utf-8")
    return priv.sign(signing).hex()


def make_row(
    seq: int,
    pid: str,
    version: str = "0.9.0",
    board: str = "am1-s9",
    admission: str = "route_admitted_mining",
    cls: str = "boot_witness",
    payload=None,
    unix: int = 1_700_000_000,
) -> dict:
    if payload is None:
        payload = {
            "admission": admission,
            "phases": [{"name": "boot", "ms": 100}],
        }
    return {
        "schema": 1,
        "profile": "dcent.telemetry.receipts/v1",
        "class": cls,
        "seq": seq,
        "unix": unix + seq,
        "board_target": board,
        "hardware_recipe": "board-default",
        "image": {
            "version": version,
            "manifest_sha256": "aa" * 32,
            "daemon_sha256": "bb" * 32,
        },
        "uptime_s": 60,
        "receipt_pid": pid,
        "payload": payload,
        # Row device signatures are verified at controller intake, not by
        # this tool; shape (128 hex) is what the strict parse pins.
        "sig": "00" * 64,
    }


def eligible_rows() -> list:
    """3 pids x 2 versions x 10 healthy mining boots -> ELIGIBLE."""
    rows = []
    pids = [PID_A, PID_B, PID_C]
    versions = ["0.9.0", "0.9.1"]
    for seq in range(10):
        rows.append(make_row(seq, pids[seq % 3], versions[seq % 2]))
    return rows


def build_pack(rows: list, kind: str = "controller",
               coverage=None, board_targets=None,
               attestation=None, priv: Ed25519PrivateKey = None) -> dict:
    priv = priv if priv is not None else operator_key()
    if coverage is None:
        coverage = (
            vep.coverage_attestation(rows) if kind == "controller"
            else vep.device_coverage(rows)
        )
    if board_targets is None:
        board_targets = sorted({r["board_target"] for r in rows})
    payload = {
        "schema": 1,
        "profile": "dcent.telemetry.evidence-pack/v1",
        "kind": kind,
        "created_unix": 1_234,
        "board_targets": board_targets,
        "rows": rows,
        "coverage": coverage,
        "attestation": (
            attestation if attestation is not None else vep.ATTESTATION_SENTENCE
        ),
    }
    return {"payload": payload, "sig": sign_payload(priv, payload)}


class CanonicalJsonTests(unittest.TestCase):
    """Golden vectors pinning the Python canonical_json byte-for-byte to
    the Rust canonical_json (dcent-fleet-controller/-sim/-api telemetry)."""

    def test_golden_vector_controller_pin(self):
        # Pinned by the Rust test golden_envelope_matches_the_device_side_
        # byte_for_byte: {"b": 1, "a": [true, null, "x"]}.
        self.assertEqual(
            vep.canonical_json({"b": 1, "a": [True, None, "x"]}),
            '{"a":[true,null,"x"],"b":1}',
        )

    def test_golden_vector_sim_pin_nested(self):
        # Pinned by the sim/daemon canonical_json_is_the_python_contract.
        self.assertEqual(
            vep.canonical_json({"b": 1, "a": [True, None, "x"], "n": {"z": "y"}}),
            '{"a":[true,null,"x"],"b":1,"n":{"z":"y"}}',
        )

    def test_nested_arrays_objects_and_key_order(self):
        self.assertEqual(
            vep.canonical_json(
                {"z": {"b": [1, [2, {"k": None}]], "a": {}}, "a": []}
            ),
            '{"a":[],"z":{"a":{},"b":[1,[2,{"k":null}]]}}',
        )

    def test_unicode_is_utf8_text_not_escaped(self):
        # serde_json emits raw UTF-8 (no \u escaping of printable chars);
        # ensure_ascii=False is load-bearing for byte equality.
        self.assertEqual(
            vep.canonical_json({"é": "μiner", "board": "—≥"}),
            '{"board":"—≥","é":"μiner"}',
        )

    def test_control_chars_escape_as_lowercase_u(self):
        # Both serde_json and Python use \u00XX lowercase hex for control
        # characters; keys are sorted by code point.
        self.assertEqual(
            vep.canonical_json({"k\u0001": "\b\t\n\f\r\u001f"}),
            '{"k\\u0001":"\\b\\t\\n\\f\\r\\u001f"}',
        )

    def test_codepoint_key_ordering(self):
        self.assertEqual(
            vep.canonical_json({"~": 1, "é": 2, "Z": 3}),
            '{"Z":3,"~":1,"é":2}',
        )

    def test_large_integers_render_exactly(self):
        u64_max = 2**64 - 1
        self.assertEqual(
            vep.canonical_json({"m": u64_max, "z": 0}),
            '{"m":18446744073709551615,"z":0}',
        )

    def test_floats_are_refused(self):
        # The grammar is no-floats by law (cross-language verifiability).
        for bad in ({"x": 1.5}, {"x": [0.0]}, {"x": {"y": float("nan")}}):
            with self.assertRaises(vep.RefusalError):
                vep.canonical_json(bad)


class RollupRenderTests(unittest.TestCase):
    """SkuTelemetryRollup::compute/render_line semantics, replicated."""

    def test_insufficient_shows_label_and_adjacent_deltas(self):
        # 2 pids x 1 version x 8 boots (the Rust diversity-gates test case).
        rows = [
            make_row(seq, PID_A if seq % 2 == 0 else PID_B)
            for seq in range(8)
        ]
        r = vep.compute_rollup("am1-s9", rows)
        self.assertEqual(r["distinct_pids"], 2)
        self.assertFalse(r["t3_eligible"])
        line = vep.render_line(r)
        self.assertIn("INSUFFICIENT", line)
        self.assertIn("T3 telemetry-witnessed (self-reported, 2 testers)", line)
        # Missing-threshold deltas adjacent to the verdict (C10-F4).
        self.assertIn("distinct_image_versions:1", line)
        self.assertIn("distinct_pids:1", line)
        self.assertIn("healthy_boots:2", line)
        self.assertIn(
            "≥3 distinct testers (have 2), ≥2 distinct image versions "
            "(have 1), ≥10 healthy boots (have 8), "
            "0 unresolved safety faults (have 0)",
            line,
        )

    def test_eligible_line_matches_rust_wording(self):
        r = vep.compute_rollup("am1-s9", eligible_rows())
        self.assertTrue(r["t3_eligible"])
        self.assertEqual(r["witnessed_mining_boots"], 10)
        line = vep.render_line(r)
        self.assertEqual(
            line,
            "am1-s9: T3 telemetry-witnessed (self-reported, 3 testers) — "
            "ELIGIBLE for boot_witnessed adjudication "
            "(human owner decides; never automatic)",
        )

    def test_unresolved_safety_fault_flips_eligibility(self):
        rows = eligible_rows()
        rows.append(make_row(
            99, PID_A, cls="fault",
            payload={
                "source": "tune_guard", "event": "divergence",
                "disposition": "open",
                "guard_state_at_trip": {"counts": 2},
            },
        ))
        r = vep.compute_rollup("am1-s9", rows)
        self.assertFalse(r["t3_eligible"])
        self.assertEqual(r["unresolved_safety_faults"], 1)
        self.assertIn("unresolved_safety_faults:-1", vep.render_line(r))
        # A resolved fault does not block.
        rows[-1]["payload"]["disposition"] = "resolved_by_operator"
        r2 = vep.compute_rollup("am1-s9", rows)
        self.assertTrue(r2["t3_eligible"])

    def test_update_refusal_histogram(self):
        rows = eligible_rows()
        rows.append(make_row(
            11, PID_B, cls="update_transition",
            payload={
                "stage": "route", "outcome": "refused",
                "route": "sysupgrade_ab", "boot_id_bound": False,
                "refusal_class": "route_contract_refusal",
            },
        ))
        rows.append(make_row(
            12, PID_B, cls="update_transition",
            payload={"stage": "fetch", "outcome": "applied",
                     "route": "sysupgrade_ab", "boot_id_bound": True},
        ))
        r = vep.compute_rollup("am1-s9", rows)
        self.assertEqual(r["refusal_classes"], {"route_contract_refusal": 1})

    def test_no_percentage_anywhere_in_render_or_coverage(self):
        rows = eligible_rows()
        rows.append(make_row(
            98, PID_C, board="bm13-s9",
            payload={"admission": "route_admitted_idle"},
        ))
        rows.append(make_row(
            99, PID_C, cls="fault", board="bm13-s9",
            payload={"source": "telemetry_spool", "event": "spool_overflow",
                     "disposition": "drop_oldest_witnessed",
                     "guard_state_at_trip": {"dropped_files": 1}},
        ))
        text = json.dumps(vep.coverage_attestation(rows), ensure_ascii=False)
        for row in rows:
            text += vep.render_line(vep.compute_rollup(row["board_target"], rows))
        self.assertNotIn("%", text)
        self.assertIn("T3 telemetry-witnessed (self-reported)", text)


class PackVerificationTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="dcent-j4r-pack-")
        self.tmp = Path(self._tmp.name)
        self.pub_hex = self.tmp / "operator.pub.hex"
        self.pub_hex.write_text(operator_key().public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        ).hex())
        self.addCleanup(self._tmp.cleanup)

    def write_pack(self, pack: dict, name: str = "pack.json") -> str:
        path = self.tmp / name
        path.write_text(json.dumps(pack, ensure_ascii=False), encoding="utf-8")
        return str(path)

    def run_tool(self, pack: dict, pubkey=None, json_mode=False, name="pack.json"):
        argv = ["--pack", self.write_pack(pack, name=name),
                "--pubkey", pubkey or str(self.pub_hex)]
        if json_mode:
            argv.append("--json")
        out = io.StringIO()
        with redirect_stdout(out):
            code = vep.main(argv)
        return code, out.getvalue()

    def test_verified_pack_renders_eligible_sku(self):
        code, out = self.run_tool(build_pack(eligible_rows()))
        self.assertEqual(code, 0, out)
        self.assertIn("VERIFIED", out)
        self.assertIn("ELIGIBLE for boot_witnessed adjudication", out)
        self.assertIn("never automatic", out)
        self.assertIn("T3 telemetry-witnessed (self-reported)", out)
        self.assertNotIn("%", out)
        self.assertIn("coverage attestation echo", out)

    def test_verified_pack_json_machine_mode(self):
        code, out = self.run_tool(build_pack(eligible_rows()), json_mode=True)
        self.assertEqual(code, 0, out)
        report = json.loads(out)
        self.assertEqual(report["result"], "VERIFIED")
        self.assertEqual(report["pack"]["kind"], "controller")
        self.assertEqual(report["pack"]["rows_total"], 10)
        self.assertEqual(report["pack"]["skus"][0]["distinct_pids"], 3)
        self.assertTrue(report["pack"]["skus"][0]["t3_eligible"])
        self.assertNotIn("%", out)

    def test_insufficient_sku_renders_with_deltas(self):
        rows = [make_row(seq, PID_A if seq % 2 == 0 else PID_B) for seq in range(8)]
        code, out = self.run_tool(build_pack(rows))
        self.assertEqual(code, 0, out)
        self.assertIn("INSUFFICIENT", out)
        self.assertIn("distinct_pids:1", out)
        self.assertIn("healthy_boots:2", out)

    def test_pem_pubkey_matches_hex_pubkey(self):
        pem = self.tmp / "operator.pub.pem"
        pem.write_bytes(operator_key().public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ))
        code, _ = self.run_tool(build_pack(eligible_rows()), pubkey=str(pem))
        self.assertEqual(code, 0)

    def test_tamper_row_edit_refused(self):
        pack = build_pack(eligible_rows())
        pack["payload"]["rows"][0]["unix"] = 1
        code, out = self.run_tool(pack)
        self.assertEqual(code, 1)
        self.assertIn("signature invalid", out)

    def test_tamper_sig_swap_refused(self):
        # Sig of a DIFFERENT payload under the right key, plus zero-sig.
        pack = build_pack(eligible_rows())
        swapped = dict(pack)
        swapped["sig"] = sign_payload(operator_key(), {"x": 1})
        code, out = self.run_tool(swapped)
        self.assertEqual(code, 1)
        self.assertIn("signature invalid", out)
        zeroed = dict(pack)
        zeroed["sig"] = "00" * 64
        code, out = self.run_tool(zeroed)
        self.assertEqual(code, 1)
        self.assertIn("signature invalid", out)

    def test_wrong_operator_key_refused(self):
        other_hex = self.tmp / "other.pub.hex"
        other_hex.write_text(operator_key(TEST_WRONG_SEED).public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        ).hex())
        code, out = self.run_tool(build_pack(eligible_rows()), pubkey=str(other_hex))
        self.assertEqual(code, 1)
        self.assertIn("signature invalid", out)

    def test_unknown_fields_refused_even_when_resigned(self):
        # Re-signed variants isolate the STRICT-PARSE layer from the
        # signature layer: these packs carry valid signatures over
        # malformed grammars and must still be refused.
        base = build_pack(eligible_rows())
        cases = {
            "pack-level": lambda p: p["payload"].update({"rogue": True}),
            "row-level": lambda p: p["payload"]["rows"][0].update({"rogue": 1}),
            "image-leg": lambda p: p["payload"]["rows"][0]["image"].update(
                {"rogue": 1}),
            "top-level": None,
        }
        for name, mutate in cases.items():
            pack = json.loads(json.dumps(base))
            if name == "top-level":
                pack["extra"] = 1
            else:
                mutate(pack)
            # Re-sign so ONLY the grammar is wrong.
            pack["sig"] = sign_payload(operator_key(), pack["payload"])
            code, out = self.run_tool(pack, name=f"unknown-{name}.json")
            self.assertEqual(code, 1, f"{name}: {out}")
            self.assertIn("unknown field", out)

    def test_missing_envelope_field_refused(self):
        pack = build_pack(eligible_rows())
        del pack["payload"]["rows"][0]["uptime_s"]
        pack["sig"] = sign_payload(operator_key(), pack["payload"])
        code, out = self.run_tool(pack)
        self.assertEqual(code, 1)
        self.assertIn("missing field", out)

    def test_never_in_payload_families_refused(self):
        # Every NEVER-IN family, riding a payload string value, re-signed
        # so only the sweep can catch it.
        for bad_note in (
            "stratum+tcp://pool.example.com",   # stratum + pool
            "wallet 1BvBMsE...",                # wallet
            "hostname miner-01",                # hostname
            "serial AB12345",                   # serial
            "mac 00:11:22:33:44:55",            # mac
        ):
            rows = eligible_rows()
            rows[0] = dict(rows[0])
            rows[0]["payload"] = dict(rows[0]["payload"], note=bad_note)
            pack = build_pack(rows)
            code, out = self.run_tool(pack, name=f"neverin-{bad_note[:6]}.json")
            self.assertEqual(code, 1, bad_note)
            self.assertIn("forbidden identifier family", out)

    def test_device_id_leak_refused(self):
        # (a) unknown envelope field named device_id — the pid-keyed belt
        #     fires before the strict row parse, with its own reason;
        # (b) device_id riding INSIDE the free-form payload object — the
        #     strict field set alone cannot see it; the pid-keyed law does.
        rows = eligible_rows()
        rows[0] = json.loads(json.dumps(rows[0]))
        rows[0]["device_id"] = "dev-123"
        pack = build_pack(rows)
        code, out = self.run_tool(pack, name="leak-envelope.json")
        self.assertEqual(code, 1)
        self.assertIn("device identifier", out)

        rows = eligible_rows()
        rows[0] = json.loads(json.dumps(rows[0]))
        rows[0]["payload"]["device_id"] = "dev-123"
        pack = build_pack(rows)
        code, out = self.run_tool(pack, name="leak-payload.json")
        self.assertEqual(code, 1)
        self.assertIn("device identifier", out)

    def test_coverage_echo_mismatch_refused(self):
        rows = eligible_rows()
        pack = build_pack(rows)
        pack["payload"]["coverage"]["per_sku"]["am1-s9"]["healthy_boots"] = 99
        pack["sig"] = sign_payload(operator_key(), pack["payload"])
        code, out = self.run_tool(pack)
        self.assertEqual(code, 1)
        self.assertIn("coverage attestation mismatch", out)

    def test_bad_profile_schema_kind_attestation_refused(self):
        base = build_pack(eligible_rows())
        mutations = {
            "profile": lambda p: p["payload"].update(
                {"profile": "something.else/v9"}),
            "schema": lambda p: p["payload"].update({"schema": 2}),
            "kind": lambda p: p["payload"].update({"kind": "vendor"}),
            "attestation": lambda p: p["payload"].update(
                {"attestation": "certified world-class efficiency 20%"}),
            "row-profile": lambda p: p["payload"]["rows"][0].update(
                {"profile": "dcent.telemetry.other/v2"}),
            "row-class": lambda p: p["payload"]["rows"][0].update(
                {"class": "secret_sixth_class"}),
            "row-pid": lambda p: p["payload"]["rows"][0].update(
                {"receipt_pid": "not-hex!"}),
        }
        for name, mutate in mutations.items():
            pack = json.loads(json.dumps(base))
            mutate(pack)
            pack["sig"] = sign_payload(operator_key(), pack["payload"])
            code, out = self.run_tool(pack, name=f"grammar-{name}.json")
            self.assertEqual(code, 1, f"{name}: {out}")
            self.assertNotIn("%", out)

    def test_float_in_payload_refused(self):
        # The tool's canonicalizer refuses floats itself, so sign with a
        # plain serializer — the refusal must come from the no-floats law.
        pack = build_pack(eligible_rows())
        pack["payload"]["rows"][0]["payload"]["watts"] = 1234.5
        signing = json.dumps(
            pack["payload"], sort_keys=True, separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        pack["sig"] = operator_key().sign(signing).hex()
        code, out = self.run_tool(pack)
        self.assertEqual(code, 1)
        self.assertIn("float", out)

    def test_device_kind_pack_with_device_coverage_verified(self):
        rows = eligible_rows()[:3]
        pack = build_pack(rows, kind="device")
        code, out = self.run_tool(pack)
        self.assertEqual(code, 0, out)
        self.assertIn("kind: device", out)
        # Device coverage shape must also echo exactly.
        tampered = json.loads(json.dumps(pack))
        tampered["payload"]["coverage"]["classes"]["boot_witness"]["count"] = 9
        tampered["sig"] = sign_payload(operator_key(), tampered["payload"])
        code, out = self.run_tool(tampered, name="device-cov.json")
        self.assertEqual(code, 1)
        self.assertIn("coverage attestation mismatch", out)

    def test_missing_files_and_bad_json_refused_exit_1(self):
        argv = ["--pack", str(self.tmp / "nope.json"),
                "--pubkey", str(self.pub_hex)]
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(vep.main(argv), 1)
        bad = self.tmp / "bad.json"
        bad.write_text("{not json", encoding="utf-8")
        with redirect_stdout(io.StringIO()) as out2:
            self.assertEqual(
                vep.main(["--pack", str(bad), "--pubkey", str(self.pub_hex)]), 1)
        self.assertIn("not valid JSON", out2.getvalue())

    def test_usage_error_exits_2(self):
        with self.assertRaises(SystemExit) as ctx:
            vep.main([])
        self.assertEqual(ctx.exception.code, 2)


if __name__ == "__main__":
    unittest.main()

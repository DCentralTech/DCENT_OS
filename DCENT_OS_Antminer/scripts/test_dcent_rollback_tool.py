#!/usr/bin/env python3
"""dcent-rollback fixture tests — the rail core proven WITHOUT devices.

Covers (wave-17 revert-rail lane):
- the PURE enumeration core over golden probe documents: per-class honest
  states (redundant_slots eligible/unknown, external_media_only and
  single_slot not-eligible with the honest alternative, unknown refuses),
  selector vocabulary + ambiguity, slot-census gating;
- the am2 native OTA replay target from persisted receipts (valid schema
  -> verified_previous; corrupt/no receipt -> unknown with reason);
- the plan renderer (admitted executors per kind, plan JSON shape for the
  device-side executor, not-eligible refusal, stale/no-target refusal);
- `--list-classes` rendering from the REAL repo install matrix (single
  source of truth smoke) and a small matrix fixture;
- the confirmation gate (execute without --yes refuses with exit 3) and
  the usage parser (missing kind/target-id -> exit 2);
- a shellcheck-style smoke: `bash -n` parses.

Laws: NO root, NO ssh, no live hardware contact. Fixture documents only
(the probe document format is exactly what `probe_device` emits).
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parent
PROJECT = SCRIPTS.parent
TOOL = PROJECT / "tools" / "dcent-rollback"

REAL_MATRIX = PROJECT / "docs" / "architecture" / "install_matrix.tsv"


def bash_source(body: str, *, stdin_file: Path | None = None,
                env: dict | None = None) -> subprocess.CompletedProcess:
    """Run `body` in bash after sourcing the tool (functions only, no main)."""
    command = f'set -euo pipefail; source "{TOOL}"; {body}'
    stdin = open(stdin_file, "rb") if stdin_file else subprocess.DEVNULL
    try:
        return subprocess.run(
            ["bash", "-c", command], stdin=stdin, capture_output=True, text=True,
            timeout=60, env={**os.environ, **(env or {})},
        )
    finally:
        if stdin_file:
            stdin.close()


@pytest.fixture
def write_doc(tmp_path):
    def write(name: str, lines: list[str]) -> Path:
        path = tmp_path / name
        path.write_text("\n".join(lines) + "\n")
        return path
    return write


def render_targets(doc: Path, matrix: Path | None = None) -> dict:
    env = {"DCENT_ROLLBACK_INSTALL_MATRIX": str(matrix or REAL_MATRIX)}
    result = bash_source("render_targets", stdin_file=doc, env=env)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


ZYNQ_MTD = [
    "mtd:dev:    size   erasesize  name",
    'mtd:mtd0: 00800000 00020000 "boot"',
    'mtd:mtd4: 00080000 00020000 "uboot_env"',
    'mtd:mtd7: 03900000 00020000 "firmware1"',
    'mtd:mtd8: 03900000 00020000 "firmware2"',
]


class TestSyntaxSmoke:
    def test_bash_n_parses(self):
        result = subprocess.run(["bash", "-n", str(TOOL)], capture_output=True, text=True)
        assert result.returncode == 0, result.stderr

    def test_shellcheck_clean_or_skipped(self):
        import shutil
        if shutil.which("shellcheck") is None:
            pytest.skip("shellcheck not installed (bash -n covers the parse gate)")
        result = subprocess.run(
            ["shellcheck", "-S", "warning", str(TOOL)], capture_output=True, text=True
        )
        assert result.returncode == 0, result.stdout + result.stderr


class TestEnumeration:
    def test_zynq_slot_flip_eligible(self, write_doc):
        doc = write_doc("zynq-ok.txt", ["board:am2-s19j", "env:firmware=2"] + ZYNQ_MTD)
        out = render_targets(doc)
        flip = next(t for t in out["targets"] if t["kind"] == "zynq_slot_flip")
        assert out["storage_topology"] == "redundant_slots"
        assert flip["state"] == "eligible"
        assert flip["env_value_target"] == "1"
        assert flip["target_slot_mtd"] == "/dev/mtd7"

    def test_zynq_slot_flip_unknown_without_slot_census(self, write_doc):
        doc = write_doc("zynq-nomtd.txt", ["board:am2-s19j", "env:firmware=2"])
        out = render_targets(doc)
        flip = next(t for t in out["targets"] if t["kind"] == "zynq_slot_flip")
        assert flip["state"] == "unknown"
        assert "census is absent" in flip["reason"]

    def test_zynq_slot_flip_unknown_without_selector(self, write_doc):
        doc = write_doc("zynq-nosel.txt", ["board:am2-s19j", "env:bootcount=9"] + ZYNQ_MTD)
        out = render_targets(doc)
        flip = next(t for t in out["targets"] if t["kind"] == "zynq_slot_flip")
        assert flip["state"] == "unknown"

    def test_conflicting_selectors_are_not_a_guess(self, write_doc):
        doc = write_doc("zynq-conflict.txt",
                        ["board:am2-s19j", "env:firmware=1", "env:bootslot=2"] + ZYNQ_MTD)
        out = render_targets(doc)
        flip = next(t for t in out["targets"] if t["kind"] == "zynq_slot_flip")
        assert flip["state"] == "unknown"
        assert "selector" in flip["reason"]

    def test_external_media_class_honestly_not_eligible(self, write_doc):
        doc = write_doc("bb.txt", ["board:am3-bb-s19jpro", "env:firmware=1"])
        out = render_targets(doc)
        target = next(t for t in out["targets"] if t["kind"] == "media_swap_back")
        assert target["state"] == "not_eligible"
        assert "external media" in target["reason"].lower()

    def test_single_slot_class_points_at_restore_to_stock(self, write_doc):
        doc = write_doc("aml.txt", ["board:am3-s21"])
        out = render_targets(doc)
        target = next(t for t in out["targets"] if t["kind"] == "single_slot_no_ab")
        assert target["state"] == "not_eligible"
        assert "restore-to-stock" in target["reason"]

    def test_unknown_board_refuses(self, write_doc):
        doc = write_doc("unknown.txt", ["env:firmware=1"])
        out = render_targets(doc)
        assert out["storage_topology"] == "unknown"
        target = next(t for t in out["targets"] if t["kind"] == "unknown_class")
        assert target["state"] == "not_eligible"

    def test_update_job_states_carried(self, write_doc):
        doc = write_doc("jobs.txt",
                        ["board:am2-s19j", "jobs:command_completed", "jobs:scheduled"])
        out = render_targets(doc)
        assert out["update_job_states"] == ["command_completed", "scheduled"]


class TestOtaNativeReplay:
    def test_valid_receipt_yields_verified_previous(self, write_doc):
        receipt = json.dumps({
            "schema": "dcentos.am2-native-boot/v1",
            "previous_firmware": 1,
            "package_sha256": "a" * 64,
        })
        doc = write_doc("ota-ok.txt", [
            "board:am2-s19j", "env:firmware=2",
            f"ota:txn-1|{base64.b64encode(receipt.encode()).decode()}",
        ] + ZYNQ_MTD)
        out = render_targets(doc)
        replay = next(t for t in out["targets"] if t["kind"] == "am2_native_env_replay")
        assert replay["state"] == "verified_previous"
        assert replay["target_slot_mtd"] == "/dev/mtd7"

    def test_wrong_schema_receipt_is_unknown(self, write_doc):
        receipt = json.dumps({"schema": "something-else/v9"})
        doc = write_doc("ota-bad-schema.txt", [
            "board:am2-s19j",
            f"ota:txn-2|{base64.b64encode(receipt.encode()).decode()}",
        ])
        out = render_targets(doc)
        replay = next(t for t in out["targets"] if t["kind"] == "am2_native_env_replay")
        assert replay["state"] == "unknown"
        assert "native OTA receipt" in replay["reason"]

    def test_missing_receipt_is_unknown(self, write_doc):
        doc = write_doc("ota-none.txt", ["board:am2-s19j", "ota:txn-3|(no-receipt)"])
        out = render_targets(doc)
        replay = next(t for t in out["targets"] if t["kind"] == "am2_native_env_replay")
        assert replay["state"] == "unknown"
        assert "no receipt" in replay["reason"]


class TestPlanRenderer:
    def test_plan_json_shape_for_the_executor(self, write_doc):
        doc = write_doc("plan-ok.txt", ["board:am2-s19j", "env:firmware=2"] + ZYNQ_MTD)
        targets_json = json.dumps(render_targets(doc))
        result = bash_source(
            'render_plan_json zynq_slot_flip slot:1 "$DOC_JSON"',
            env={"DOC_JSON": targets_json},
        )
        assert result.returncode == 0, result.stderr
        plan = json.loads(result.stdout)
        assert plan["schema"] == 1
        assert plan["kind"] == "zynq_slot_flip"
        assert plan["env_key"] == "firmware"
        assert plan["env_value_current"] == "2"
        assert plan["env_value_target"] == "1"
        assert plan["destination_config"] == "pending"
        assert plan["plan_id"]

    def test_plan_refuses_not_eligible(self, write_doc):
        doc = write_doc("plan-aml.txt", ["board:am3-s21"])
        targets_json = json.dumps(render_targets(doc))
        result = bash_source(
            f'render_plan_json single_slot_no_ab single_slot \'{targets_json}\' || exit $?',
        )
        assert result.returncode == 21, result.stderr + result.stdout

    def test_plan_refuses_unknown_target(self, write_doc):
        doc = write_doc("plan-miss.txt", ["board:am2-s19j", "env:firmware=2"] + ZYNQ_MTD)
        targets_json = json.dumps(render_targets(doc))
        result = bash_source(
            'render_plan_json zynq_slot_flip slot:9 "$DOC_JSON"',
            env={"DOC_JSON": targets_json},
        )
        assert result.returncode == 20


class TestListClasses:
    def test_real_matrix_renders_all_four_classes(self):
        result = bash_source("cmd_list_classes")
        assert result.returncode == 0, result.stderr
        for cls in ("redundant_slots", "external_media_only", "single_slot"):
            assert cls in result.stdout
        assert "Restore the previous media or preserved boot environment" in result.stdout
        assert "Use restore-to-stock" in result.stdout
        rows = {
            name: detail
            for name, _, detail in (line.split(None, 2) for line in result.stdout.splitlines()[1:])
        }
        for name in ("external_media_only", "single_slot"):
            assert "not eligible for a slot flip" in rows[name].lower()


class TestCliGates:
    def test_execute_without_yes_refuses_with_3(self):
        result = subprocess.run(
            ["bash", str(TOOL), "--execute", "127.0.0.1",
             "--kind", "zynq_slot_flip", "--target-id", "slot:1"],
            capture_output=True, text=True, timeout=30,
        )
        assert result.returncode == 3
        assert "--yes" in result.stderr

    def test_missing_kind_is_usage_error(self):
        result = subprocess.run(
            ["bash", str(TOOL), "--plan", "127.0.0.1"],
            capture_output=True, text=True, timeout=30,
        )
        assert result.returncode == 2

    def test_am2_execute_rejects_injection_txn_names_before_any_ssh(self):
        #  fleet-rollback fix: the am2 execute leg passes the
        # TRANSACTION NAME to the executor's positional interface
        # ("dcent-am2-ota-rollback [--stop-miner] TRANSACTION_DIRECTORY_NAME"),
        # validated against the executor's own character class BEFORE it
        # is embedded in the remote command (injection guard). The
        # refusal fires before any device contact (rc 2, not 10: the
        # probe never runs).
        for bad in ("slot;rm -rf /", "../escape", "a b", "ota-native:"):
            result = subprocess.run(
                ["bash", str(TOOL), "--execute", "127.0.0.1",
                 "--kind", "am2_native_env_replay",
                 "--target-id", f"ota-native:{bad}", "--yes"],
                capture_output=True, text=True, timeout=30,
            )
            assert result.returncode == 2, bad
            assert "invalid transaction name" in result.stderr, bad
            assert "SSH probe failed" not in result.stderr, (
                "the malformed name must refuse BEFORE the probe")

    def test_help_lists_fund_link(self):
        result = subprocess.run(
            ["bash", str(TOOL), "--help"], capture_output=True, text=True, timeout=30
        )
        assert result.returncode == 0
        assert "d-central.tech/fund" in result.stdout


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))

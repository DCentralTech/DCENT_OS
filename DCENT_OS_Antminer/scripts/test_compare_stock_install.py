"""Offline stock installation comparison and evidence custody regressions."""

import json
from pathlib import Path
import subprocess
import sys

import pytest

from compare_stock_install import PAIR, PLAN, RUN, compare
from score_wall_work import InvalidEvidence, sha256


SCRIPT = Path(__file__).with_name("compare_stock_install.py").resolve()
SUCCESS = {"stock_ready_before": 0, "install_started": 1000, "media_ready": 4000, "first_boot_requested": 5000,
           "firmware_ready": 9000, "rollback_started": 12000, "stock_ready_after": 16000, "capture_closed": 17000}


def record(path, value):
    payload = (json.dumps(value) + "\n").encode()
    path.write_bytes(payload)
    return sha256(payload)


@pytest.fixture
def bench(tmp_path):
    plan_path = tmp_path / "plan.json"
    pair_path = tmp_path / "pair.json"
    plan_pin = record(plan_path, {"schema": PLAN, "install_window_ms": 15000, "rollback_window_ms": 10000,
                                  "firmware_ready_check_id": "auth-dashboard-idle", "stock_ready_check_id": "auth-stock-status"})
    pair = {"schema": PAIR, "plan_sha256": plan_pin}

    def side(role, events=None, *, controls=None, run_changes=None, line_changes=None, capture_tag=None):
        directory = tmp_path / role
        directory.mkdir(exist_ok=True)
        installer = f"example immutable installer for {role}".encode()
        (directory / "installer.bin").write_bytes(installer)
        installer_pin = sha256(installer)
        baseline = {"unit_identity_sha256": "9" * 64, "board_target": "am3-s19jpro-aml", "stock_version": "20221226-v1",
                    "stock_firmware_sha256": "8" * 64, "hardware_setup_id": "bench-A", "installer_host_id": "host-A"}
        baseline.update(controls or {})
        version = "candidate-v1" if role == "candidate" else "reference-v1"
        versions = {"stock_ready_before": baseline["stock_version"], "firmware_ready": version,
                    "stock_ready_after": baseline["stock_version"]}
        observations, lines = [], []
        for line, (stage, elapsed) in enumerate((events or SUCCESS).items(), 1):
            observed_version = versions.get(stage)
            observations.append({"stage": stage, "elapsed_ms": elapsed, "source_line": line,
                                 "observed_version": observed_version})
            lines.append((line_changes or {}).get(stage, f"{capture_tag or role} {stage} {observed_version}"))
        capture = ("\n".join(lines) + "\n").encode()
        (directory / "capture.txt").write_bytes(capture)
        run = {"schema": RUN, "run_id": role, "scope": "synthetic", "start_unix_ms": 1000000 if role == "reference" else 2000000,
               "plan_sha256": plan_pin, "installer_sha256": installer_pin, "route": role + "-default-route", "controls": baseline,
               "capture_sha256": sha256(capture), "observations": observations, **(run_changes or {})}
        pair[role] = {"label": role, "version": version, "run_sha256": record(directory / "run.json", run),
                      "installer_sha256": installer_pin}

    args = (pair_path, plan_path, tmp_path / "reference", tmp_path / "candidate")

    def score():
        record(pair_path, pair)
        return compare(*args)

    def cli():
        record(pair_path, pair)
        return subprocess.run([sys.executable, str(SCRIPT), "--pair", str(args[0]), "--plan", str(args[1]),
                               "--reference", str(args[2]), "--candidate", str(args[3])],
                              capture_output=True, text=True, check=False, timeout=15)

    return side, score, cli, tmp_path


def test_full_cli_compares_elapsed_and_preserves_setup_and_scope(bench):
    side, _, cli, _ = bench
    side("reference")
    side("candidate", SUCCESS | {"firmware_ready": 7000, "stock_ready_after": 15000})
    result = cli()
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["status"] == "compared"
    assert report["candidate_minus_reference_install_ms"] == -2000
    assert report["candidate_minus_reference_rollback_ms"] == -1000
    assert report["same_observed_rollback_start_stage"] is True
    assert report["candidate"]["segments_ms"] == {"install_to_media_ready": 3000, "install_to_boot_request": 4000,
                                                       "boot_request_to_firmware_ready": 2000}
    assert report["reference"]["scope"] == "synthetic"
    assert report["candidate"]["route"] != report["reference"]["route"]


@pytest.mark.parametrize(("after", "status", "value"), [
    ({"capture_closed": 16000}, "right_censored", 15000),
    ({"install_failed": 8500}, "observed_failure", 7500),
    ({"first_boot_requested": 8000, "rollback_started": 11000}, "ended_for_rollback", 10000),
    ({"first_boot_requested": 8000, "rollback_started": 16000}, "right_censored", 15000),
    ({"first_boot_requested": 8000, "capture_closed": 10000}, "unobserved", None),
    ({"first_boot_requested": 8000, "firmware_ready": 16001}, "right_censored", 15000),
])
def test_install_outcome_is_retained_and_never_invented(bench, after, status, value):
    side, score, _, _ = bench
    side("reference")
    side("candidate", {"stock_ready_before": 0, "install_started": 1000, **after})
    report = score()
    assert report["candidate"]["install"] == {"status": status, "elapsed_ms": value}
    assert report["candidate_minus_reference_install_ms"] is None
    assert report["status"] == ("unscored" if status == "unobserved" else "compared")


def test_rollback_from_failed_boot_cannot_be_timed_against_working_firmware(bench):
    side, score, _, _ = bench
    side("reference")
    side("candidate", {"stock_ready_before": 0, "install_started": 1000, "first_boot_requested": 6000,
                       "install_failed": 9000, "rollback_started": 12000, "stock_ready_after": 13000})
    report = score()
    assert report["candidate"]["rollback"] == {"status": "observed", "elapsed_ms": 1000}
    assert report["same_observed_rollback_start_stage"] is False
    assert report["candidate_minus_reference_rollback_ms"] is None


def test_rollback_failure_keeps_comparable_install_timing(bench):
    side, score, _, _ = bench
    side("reference")
    candidate = {k: v for k, v in SUCCESS.items() if k not in {"stock_ready_after", "capture_closed"}}
    side("candidate", candidate | {"rollback_failed": 16000, "capture_closed": 17000})
    report = score()
    assert report["candidate"]["rollback"] == {"status": "observed_failure", "elapsed_ms": 4000}
    assert report["candidate_minus_reference_rollback_ms"] is None
    assert report["candidate_minus_reference_install_ms"] == 0


def test_incomparable_hardware_and_overlapping_observations_exit_three(bench):
    side, _, cli, _ = bench
    side("reference")
    side("candidate", controls={"unit_identity_sha256": "7" * 64}, run_changes={"start_unix_ms": 1000100})
    result = cli()
    assert result.returncode == 3
    assert json.loads(result.stdout)["reasons"] == ["different_unit_identity_sha256", "overlapping_capture_observations"]


def test_reused_capture_is_unscored(bench):
    side, score, _, _ = bench
    events = {"stock_ready_before": 0, "install_started": 1000, "capture_closed": 16000}
    side("reference", events, capture_tag="reused")
    side("candidate", events, capture_tag="reused")
    assert score()["reasons"] == ["same_capture_sha256"]


@pytest.mark.parametrize(("which", "error"), [
    ("installer.bin", "declared artifact digest"), ("capture.txt", "recorded digest"), ("run.json", "manifest digest"),
])
def test_mutated_original_or_run_record_is_rejected_by_cli(bench, which, error):
    side, _, cli, root = bench
    side("reference")
    side("candidate")
    with (root / "candidate" / which).open("ab") as output:
        output.write(b"\npost-review change")
    result = cli()
    assert result.returncode == 2
    assert error in json.loads(result.stdout)["reason"]


def test_stock_return_requires_exact_version_in_original_capture(bench):
    side, score, _, _ = bench
    side("reference")
    side("candidate", line_changes={"stock_ready_after": "claimed ready from 20221226-v10"})
    with pytest.raises(InvalidEvidence, match="stock_ready_after.*does not show"):
        score()


def test_conflicting_ready_and_terminal_failure_are_rejected(bench):
    side, score, _, _ = bench
    side("reference")
    side("candidate", {"stock_ready_before": 0, "install_started": 1000, "first_boot_requested": 6000,
                       "firmware_ready": 7000, "install_failed": 8000, "capture_closed": 10000})
    with pytest.raises(InvalidEvidence, match="both an observed success and a terminal failure"):
        score()

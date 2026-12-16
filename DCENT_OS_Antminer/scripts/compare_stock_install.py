#!/usr/bin/env python3
"""Compare independent stock install and rollback captures for the same miner."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

from s19k_endurance_verify import require_real_directory, stable_regular_bytes
from score_wall_work import InvalidEvidence, hash_value, identifier, read_json, sha256, uint, validate_keys


PAIR = "dcentos-stock-install-pair/v1"
PLAN = "dcentos-stock-install-plan/v1"
RUN = "dcentos-stock-install-run/v1"
CONTROLS = ("unit_identity_sha256", "board_target", "stock_version", "stock_firmware_sha256",
            "hardware_setup_id", "installer_host_id")
STAGES = ("stock_ready_before", "install_started", "media_ready", "first_boot_requested", "firmware_ready",
          "install_failed", "rollback_started", "stock_ready_after", "rollback_failed", "capture_closed")
VERSION_STAGES = ("stock_ready_before", "firmware_ready", "stock_ready_after")


def read_plan(path: Path, digest: str) -> dict:
    plan = validate_keys(read_json(path, digest), (
        "schema", "install_window_ms", "rollback_window_ms", "firmware_ready_check_id", "stock_ready_check_id",
    ), "stock install plan")
    if plan["schema"] != PLAN:
        raise InvalidEvidence("unsupported stock install plan schema")
    for field in ("install_window_ms", "rollback_window_ms"):
        uint(plan[field], field, minimum=1)
    for field in ("firmware_ready_check_id", "stock_ready_check_id"):
        identifier(plan[field], field)
    return plan


def read_stages(raw_events: object, capture: bytes, versions: dict) -> dict[str, int]:
    if not isinstance(raw_events, list) or not 2 <= len(raw_events) <= len(STAGES):
        raise InvalidEvidence("observations must include the stock baseline and install start")
    lines = capture.splitlines()
    stages: dict[str, int] = {}
    last_stage, last_line, last_time = -1, 0, -1
    for entry in raw_events:
        entry = validate_keys(entry, ("stage", "elapsed_ms", "source_line", "observed_version"), "install observation")
        name = entry["stage"]
        if name not in STAGES or STAGES.index(name) <= last_stage:
            raise InvalidEvidence("install stages must be known, unique and in order")
        elapsed = uint(entry["elapsed_ms"], name)
        line = uint(entry["source_line"], "capture line number", minimum=1)
        if elapsed <= last_time or not last_line < line <= len(lines) or not lines[line - 1].strip():
            raise InvalidEvidence("install observation timing or capture line is out of order or missing")
        if entry["observed_version"] != versions.get(name):
            raise InvalidEvidence(f"wrong observed firmware version at {name}")
        if name in VERSION_STAGES:
            token = re.escape(versions[name].encode("utf-8"))
            if re.search(rb"(?<![\w.+-])" + token + rb"(?![\w.+-])", lines[line - 1]) is None:
                raise InvalidEvidence(f"the capture line for {name} does not show its declared version")
        stages[name] = elapsed
        last_stage, last_line, last_time = STAGES.index(name), line, elapsed
    if stages.get("stock_ready_before") != 0 or "install_started" not in stages:
        raise InvalidEvidence("a witnessed stock baseline at elapsed zero must precede install start")
    for stage, prerequisite in (("firmware_ready", "first_boot_requested"), ("stock_ready_after", "rollback_started"),
                                ("rollback_failed", "rollback_started")):
        if stage in stages and prerequisite not in stages:
            raise InvalidEvidence(f"{stage} requires {prerequisite}")
    if any(ready in stages and failed in stages for ready, failed in (
        ("firmware_ready", "install_failed"), ("stock_ready_after", "rollback_failed"),
    )):
        raise InvalidEvidence("one attempt cannot have both an observed success and a terminal failure")
    return stages


def read_run(directory: Path, binding: dict, plan_digest: str) -> dict:
    require_real_directory(directory, "install capture directory")
    binding = validate_keys(binding, ("label", "version", "run_sha256", "installer_sha256"), "install artifact binding")
    installer_pin = hash_value(binding["installer_sha256"], "installer artifact")
    version = identifier(binding["version"], "installed firmware version")
    run = validate_keys(read_json(directory / "run.json", binding["run_sha256"]), (
        "schema", "run_id", "scope", "start_unix_ms", "plan_sha256", "installer_sha256", "route",
        "controls", "capture_sha256", "observations",
    ), "stock install run")
    if run["schema"] != RUN or run["plan_sha256"] != plan_digest or run["installer_sha256"] != installer_pin:
        raise InvalidEvidence("stock install run does not match the declared plan or artifact")
    start = uint(run["start_unix_ms"], "capture start time", minimum=1)
    if run["scope"] not in ("physical", "synthetic"):
        raise InvalidEvidence("run scope must be physical or synthetic")
    controls = validate_keys(run["controls"], CONTROLS, "stock install controls")
    for field in CONTROLS:
        validator = hash_value if field.endswith("_sha256") else identifier
        validator(controls[field], field)
    installer = stable_regular_bytes(directory / "installer.bin", "original installer", 512 * 1024 * 1024)
    if not installer or sha256(installer) != installer_pin:
        raise InvalidEvidence("installer.bin does not match its declared artifact digest")
    del installer
    capture_pin = hash_value(run["capture_sha256"], "install capture")
    capture = stable_regular_bytes(directory / "capture.txt", "original install capture", 16 * 1024 * 1024)
    if sha256(capture) != capture_pin:
        raise InvalidEvidence("capture.txt does not match its recorded digest")
    stock = controls["stock_version"]
    versions = {"stock_ready_before": stock, "firmware_ready": version, "stock_ready_after": stock}
    stages = read_stages(run["observations"], capture, versions)
    end = uint(start + max(stages.values()), "capture end time", minimum=1)
    return {"label": identifier(binding["label"], "firmware label"), "version": version,
            "run_id": identifier(run["run_id"], "run id"), "scope": run["scope"], "start_unix_ms": start,
            "last_observation_unix_ms": end, "route": identifier(run["route"], "installation route"),
            "controls": controls, "installer_sha256": installer_pin, "capture_sha256": capture_pin, "stages_ms": stages}


def phase(start: int | None, ready: int | None, closed: int | None, limit: int, *,
          failed: int | None = None, abandoned: int | None = None) -> dict:
    if start is None:
        return {"status": "not_attempted", "elapsed_ms": None}
    if ready is not None and ready - start <= limit:
        return {"status": "observed", "elapsed_ms": ready - start}
    if failed is not None and failed - start <= limit:
        return {"status": "observed_failure", "elapsed_ms": failed - start}
    if abandoned is not None and abandoned - start < limit:
        return {"status": "ended_for_rollback", "elapsed_ms": abandoned - start}
    if any(end is not None and end - start >= limit for end in (closed, ready, failed, abandoned)):
        return {"status": "right_censored", "elapsed_ms": limit}
    return {"status": "unobserved", "elapsed_ms": None}


def score_run(run: dict, plan: dict) -> dict:
    stages = run["stages_ms"]
    install_start, closed = stages["install_started"], stages.get("capture_closed")
    rollback_start = stages.get("rollback_started")
    run["install"] = phase(install_start, stages.get("firmware_ready"), closed, plan["install_window_ms"],
                           failed=stages.get("install_failed"), abandoned=rollback_start)
    run["rollback"] = phase(rollback_start, stages.get("stock_ready_after"), closed, plan["rollback_window_ms"],
                            failed=stages.get("rollback_failed"))
    rollback_stages = ("firmware_ready", "first_boot_requested", "media_ready", "install_started")
    run["rollback_from"] = next(stage for stage in rollback_stages if stage in stages) if rollback_start is not None else None
    segments = {
        "install_to_media_ready": ("install_started", "media_ready"),
        "install_to_boot_request": ("install_started", "first_boot_requested"),
        "boot_request_to_firmware_ready": ("first_boot_requested", "firmware_ready"),
    }
    run["segments_ms"] = {name: stages[end] - stages[begin] for name, (begin, end) in segments.items()
                          if begin in stages and end in stages}
    return run


def observed_delta(reference: dict, candidate: dict) -> int | None:
    if reference["status"] == candidate["status"] == "observed":
        return candidate["elapsed_ms"] - reference["elapsed_ms"]
    return None


def compare(pair_path: Path, plan_path: Path, reference_dir: Path, candidate_dir: Path) -> dict:
    pair = validate_keys(read_json(pair_path), ("schema", "plan_sha256", "reference", "candidate"), "stock install pair")
    if pair["schema"] != PAIR:
        raise InvalidEvidence("unsupported stock install pair schema")
    plan_digest = hash_value(pair["plan_sha256"], "stock install plan")
    plan = read_plan(plan_path, plan_digest)
    reference = score_run(read_run(reference_dir, pair["reference"], plan_digest), plan)
    candidate = score_run(read_run(candidate_dir, pair["candidate"], plan_digest), plan)
    reasons = [f"different_{field}" for field in CONTROLS if reference["controls"][field] != candidate["controls"][field]]
    reasons += [f"same_{field}" for field in ("run_id", "capture_sha256", "installer_sha256")
                if reference[field] == candidate[field]]
    if reference["scope"] != candidate["scope"]:
        reasons.append("different_observation_scopes")
    earlier, later = sorted((reference, candidate), key=lambda run: run["start_unix_ms"])
    if earlier["last_observation_unix_ms"] >= later["start_unix_ms"]:
        reasons.append("overlapping_capture_observations")
    if "unobserved" in (reference["install"]["status"], candidate["install"]["status"]):
        reasons.append("incomplete_install_observation")
    rollback_matches = reference["rollback_from"] == candidate["rollback_from"]
    return {
        "schema": PAIR, "status": "unscored" if reasons else "compared", "reasons": reasons,
        "plan_sha256": plan_digest, "plan": plan, "reference": reference, "candidate": candidate,
        "candidate_minus_reference_install_ms": None if reasons else observed_delta(reference["install"], candidate["install"]),
        "candidate_minus_reference_rollback_ms": (observed_delta(reference["rollback"], candidate["rollback"])
                                                   if not reasons and rollback_matches else None),
        "same_observed_rollback_start_stage": rollback_matches if reference["rollback_from"] and candidate["rollback_from"] else None,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name, help_text in (("pair", "paired run manifest"), ("plan", "predeclared observation plan"),
                            ("reference", "reference capture directory"), ("candidate", "candidate capture directory")):
        parser.add_argument("--" + name, type=Path, required=True, help=help_text)
    args = parser.parse_args()
    try:
        result = compare(args.pair, args.plan, args.reference, args.candidate)
    except (OSError, ValueError) as error:
        print(json.dumps({"schema": PAIR, "status": "invalid", "reason": str(error)}))
        return 2
    print(json.dumps(result, indent=2))
    return 0 if result["status"] == "compared" else 3


if __name__ == "__main__":
    raise SystemExit(main())

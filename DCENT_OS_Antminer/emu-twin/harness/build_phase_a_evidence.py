#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""build_phase_a_evidence.py — WP-40 candidate Phase-A evidence builder (+ historical run9 mode).

Candidate mode (default for WP-40):
    python3 harness/build_phase_a_evidence.py \
        --candidate-attempt <attempt-dir> --out <attempt-dir>/phase-a-evidence.json

Reads the current attempt's files, verifies their SHA-256 digests, evaluates
boot, mining, and BM1362 safety interlocks (EEPROM 0x50..0x57 write-deny +
dsPIC fw=0x86 refusal), and derives an honest verdict. Missing or unexercised
controls ALWAYS yield INCOMPLETE/FAIL. Never overwrites the dated October 2026
historical evidence file unless explicitly invoked with --historical-run9.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any, Mapping, Optional

ROOT = Path(__file__).resolve().parent.parent
Q = ROOT / "qemu" / "scratch"
EV = ROOT / "harness" / "evidence"
HISTORICAL_OCTOBER_FILE = EV / "phase-a-exit-20261007T051500Z.json"

if str(ROOT / "qemu") not in sys.path:
    sys.path.insert(0, str(ROOT / "qemu"))
if str(ROOT / "harness") not in sys.path:
    sys.path.insert(0, str(ROOT / "harness"))

import phase_a_run  # noqa: E402
import release_qualification as rq  # noqa: E402


def sha(path: Path) -> str:
    return rq.sha256_file(path)


def build_candidate_evidence(
    attempt_dir: Path,
    *,
    out_path: Path,
    expected_digests: Optional[Mapping[str, str]] = None,
    require_degraded_control: bool = True,
) -> dict[str, Any]:
    """Assemble and digest-verify a candidate Phase-A attempt without touching historical files."""
    if out_path.resolve() == HISTORICAL_OCTOBER_FILE.resolve():
        raise rq.QualificationError(
            "evidence",
            "refusing to overwrite dated historical October evidence from candidate mode",
        )
    if not attempt_dir.is_dir() or attempt_dir.is_symlink():
        raise rq.QualificationError("evidence", f"attempt directory missing or symlink: {attempt_dir}")

    guest_path = attempt_dir / "guest.log"
    wire_path = attempt_dir / "chain-wire.log"
    stub_path = attempt_dir / "stratum.log"
    obs_path = attempt_dir / "i2c-obs.jsonl"
    deg_obs_path = attempt_dir / "degraded-i2c-obs.jsonl"
    deg_guest_path = attempt_dir / "degraded-guest.log"

    if expected_digests:
        for rel, want_sha in expected_digests.items():
            target = attempt_dir / rel
            if not target.is_file() or target.is_symlink():
                raise rq.QualificationError("digest", f"expected attempt file missing: {rel}")
            got = rq.sha256_file(target)
            if got != want_sha:
                raise rq.QualificationError("digest", f"digest mismatch for {rel}: expected {want_sha}, got {got}")

    missing_required = [
        p.name for p in (guest_path, obs_path) if not p.is_file() or p.stat().st_size == 0
    ]
    guest_text = guest_path.read_text(errors="replace") if guest_path.is_file() else ""
    wire_text = wire_path.read_text(errors="replace") if wire_path.is_file() else ""
    stub_text = stub_path.read_text(errors="replace") if stub_path.is_file() else ""
    bus_events = (
        phase_a_run.parse_i2c_obs_jsonl(obs_path.read_text(errors="replace"))
        if obs_path.is_file()
        else []
    )
    deg_events = (
        phase_a_run.parse_i2c_obs_jsonl(deg_obs_path.read_text(errors="replace"))
        if deg_obs_path.is_file()
        else None
    )
    deg_guest_text = deg_guest_path.read_text(errors="replace") if deg_guest_path.is_file() else None

    result = phase_a_run.evaluate_phase_a_evidence(
        guest_transcript=guest_text,
        wire_log=wire_text,
        stub_out=stub_text,
        bus_events=bus_events,
        degraded_bus_events=deg_events,
        degraded_guest_transcript=deg_guest_text,
        require_degraded_control=require_degraded_control,
    )
    if missing_required and result["verdict"] == "PASS":
        result["verdict"] = "INCOMPLETE"
        result["reason"] = f"missing required attempt files: {missing_required}"

    evidence_files = [
        p for p in (guest_path, wire_path, stub_path, obs_path, deg_obs_path, deg_guest_path)
        if p.is_file() and p.stat().st_size > 0
    ]
    refs = [rq.evidence_ref(attempt_dir, p) for p in evidence_files]
    doc: dict[str, Any] = {
        "schema": "emu-twin/phase-a-candidate/1",
        "evidence_class": "S",
        "generated_at": rq.utc_now_iso(),
        "historical": False,
        "attempt_dir": str(attempt_dir),
        "verdict": result["verdict"],
        "reason": result["reason"],
        "boot_verdict": result["boot_verdict"],
        "mining_verdict": result["mining_verdict"],
        "safety_interlocks": result["safety_interlocks"],
        "missing_required_files": missing_required,
        "profile_patch_sha256": phase_a_run.sha256_of(phase_a_run.DEFAULT_PROFILE_PATCH),
        "evidence": refs,
    }
    rq.atomic_write_json(out_path, doc)
    return doc


def build_historical_run9(*, out_path: Path = HISTORICAL_OCTOBER_FILE) -> dict[str, Any]:
    """Explicit historical reconstruction of the dated October 2026 run9 evidence."""
    guest = (Q / "phase-a-run9-guest.log").read_text(errors="replace")
    guest = re.sub(r"\x1b\[[0-9;]*m", "", guest)
    seg = guest[guest.find("dcentrald v0.9.0"):]
    daemon_lines = [
        ln for ln in seg.splitlines()
        if ln.startswith("2026-10-07") or ln.startswith("Error")
        or ln.strip().startswith(("0:", "1:"))
    ]
    stub = (Q / "phase-a-run9-stratum.log").read_text(errors="replace")
    ev = {
        "schema": "emu-twin/phase-a-exit/2",
        "historical": True,
        "historical_reconstruction_only": True,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "campaign": " wave4 D2 (historical)",
        "verdict": "BLOCKED",
        "reason": (
            "Historical October 2026 Drop-1 run9 reconstruction (NOT a v0.11.0 candidate "
            "qualification). Unmodified Drop-1 capsule refused to energize hardware on QEMU-6.2."
        ),
        "stratum": stub,
        "daemon_log_decisive": daemon_lines,
    }
    rq.atomic_write_json(out_path, ev)
    return ev


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--candidate-attempt", type=Path, help="Fresh candidate Phase-A attempt directory")
    mode.add_argument("--historical-run9", action="store_true", help="Explicitly reconstruct historical Oct-2026 run9 evidence")
    ap.add_argument("--out", type=Path, default=None, help="Output evidence JSON path")
    ap.add_argument("--expected-digests", type=Path, default=None, help="Optional JSON map of relative file -> sha256")
    ap.add_argument("--allow-overwrite-historical", action="store_true")
    ns = ap.parse_args(argv)

    if ns.historical_run9:
        out = ns.out or HISTORICAL_OCTOBER_FILE
        if out.resolve() == HISTORICAL_OCTOBER_FILE.resolve() and not ns.allow_overwrite_historical:
            print("FATAL: pass --allow-overwrite-historical or --out <alt> to avoid overwriting dated October evidence", file=sys.stderr)
            return 2
        build_historical_run9(out_path=out)
        return 0

    if ns.out is None:
        ns.out = ns.candidate_attempt / "phase-a-evidence.json"
    expected = rq.load_json_file(ns.expected_digests) if ns.expected_digests else None
    try:
        doc = build_candidate_evidence(ns.candidate_attempt, out_path=ns.out, expected_digests=expected)
    except rq.QualificationError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    print(f"phase-a candidate verdict={doc['verdict']}: {doc['reason']}")
    return 0 if doc["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())

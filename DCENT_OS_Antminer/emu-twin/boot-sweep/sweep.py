#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""sweep.py — W9-F / WP-40: tuple-keyed QEMU boot-sweep & release qualification orchestrator.

Two entry modes:
  1. Release qualification mode:
       python3 -I sweep.py --release-inputs "$ML/WP-40/INPUTS.json" --out "$ML/WP-40" \
           [--channels "$ML/CHANNELS.json"] [--trusted-pubkey <pem>]
  2. Inventory / fixture sweep mode (compatible with existing board invocation):
       python3 sweep.py <board_target> [<board_target> ...]

Invariants (WP-40):
  - Candidate bytes are admitted (digest + Ed25519 signature + inner tar checks)
    BEFORE preparation or launch; stale PREP_OK or missing/swapped media cannot
    bypass preparation.
  - Every attempt runs in a fresh attempt directory; any prior result.json is
    invalidated before retry so failed, nonzero, or timed-out children NEVER
    replay a prior green result.
  - Passing requires live guest observations in one process lifetime: PID > 1
    with unchanged start_ticks, matching candidate dcentrald ELF SHA-256,
    loopback GET /api/status HTTP 200 with real status JSON, and positive
    VmRSS <= declared rss_budget_kib.
  - Dispatch and aggregate results are keyed by the complete release tuple
    (board_target, starting_firmware, route_kind, sha256), never collapsing
    multiple routes/origins of one board onto a single board key.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import time
from typing import Any, Mapping, Optional

HERE = Path(__file__).resolve().parent
EMU_TWIN = HERE.parent
HARNESS_DIR = EMU_TWIN / "harness"
QEMU_DIR = EMU_TWIN / "qemu"
SCRATCH = HERE / "scratch"
if not HARNESS_DIR.is_dir():
    # Support isolated boot-sweep test fixtures copied into a temp directory
    for _cand in (
        Path(os.environ.get("EMU_TWIN_HARNESS_DIR", "")),
        Path(__file__).resolve().parent.parent / "harness",
    ):
        if _cand and _cand.is_dir():
            HARNESS_DIR = _cand
            break
if str(HARNESS_DIR) not in sys.path:
    sys.path.insert(0, str(HARNESS_DIR))

import release_qualification as rq  # noqa: E402

LOAD_MAX = float(os.environ.get("SWEEP_LOAD_MAX", "3.0"))
SKIP_LOAD_WAIT = os.environ.get("SWEEP_SKIP_LOAD_WAIT", "0") == "1"


def load_ok() -> bool:
    if SKIP_LOAD_WAIT:
        return True
    try:
        with open("/proc/loadavg") as f:
            return float(f.read().split()[0]) < LOAD_MAX
    except OSError:
        return True


def wait_quiet(tag: str, max_wait_s: float = 300.0) -> None:
    deadline = time.monotonic() + max_wait_s
    while not load_ok():
        if time.monotonic() >= deadline:
            break
        print(f"[sweep:{tag}] load >= {LOAD_MAX}, deferring 5 s", flush=True)
        time.sleep(5)


def _row_has_tuple_identity(row: Mapping[str, Any]) -> bool:
    return bool(row.get("starting_firmware") and row.get("route_kind"))


def _row_result_key(row: Mapping[str, Any]) -> str:
    if _row_has_tuple_identity(row):
        sha = str(row.get("sha256") or "")
        if rq.SHA256_RE.fullmatch(sha):
            return rq.tuple_slug(row)
        parts = [
            re.sub(r"[^A-Za-z0-9._-]+", "_", str(row.get(k, "")))
            for k in ("board_target", "starting_firmware", "route_kind")
        ]
        return "__".join(parts)
    return str(row["board_target"])


def prep_is_valid(sku_dir: Path, expected_source_sha: Optional[str] = None) -> tuple[bool, str]:
    """Verify prep.json AND every prepared boot file + custody digest on disk."""
    prep_path = sku_dir / "prep.json"
    if not prep_path.is_file() or prep_path.is_symlink():
        return False, "missing prep.json"
    try:
        prep = rq.load_json_file(prep_path)
    except Exception as exc:
        return False, f"corrupt prep.json: {exc}"
    if prep.get("status") != "PREP_OK":
        return False, f"prep status={prep.get('status')!r}"
    if expected_source_sha:
        if prep.get("source_sha256") != expected_source_sha:
            return False, (
                f"prepared source_sha256 {prep.get('source_sha256')!r} != "
                f"declared candidate {expected_source_sha!r}"
            )
    try:
        rq.verify_prep_inputs(prep, sku_dir)
    except rq.QualificationError as exc:
        return False, exc.message
    return True, "ok"


def parse_session(
    bt: str,
    *,
    sku_dir: Optional[Path] = None,
    result_path: Optional[Path] = None,
    transcript_path: Optional[Path] = None,
    expected_elf_sha256: Optional[str] = None,
    rss_budget_kib: Optional[int] = None,
    require_service_startup: bool = False,
    expected_board_target: Optional[str] = None,
) -> dict[str, Any]:
    """Extract and strictly validate session evidence from result.json + transcript."""
    sku = sku_dir if sku_dir is not None else (SCRATCH / bt)
    res_file = result_path if result_path is not None else (sku / "result.json")
    log_file = transcript_path if transcript_path is not None else (sku / f"session-{bt}.log")
    res = rq.load_json_file(res_file)
    t = log_file.read_bytes().decode(errors="replace") if log_file.is_file() else ""

    def find(pat: str, limit: int = 2, flags: int = 0) -> list[str]:
        out = []
        for line in t.splitlines():
            if line.startswith(("echo W9F", "grep -a", "dcentos", "printf ")) or "# " in line[:20]:
                continue
            if re.search(pat, line, flags):
                out.append(line.strip())
                if len(out) >= limit:
                    break
        return out

    obs = res.get("observations")
    if not isinstance(obs, dict):
        # Reconstruct from transcript when a legacy/scripted session wrote only result.json + log
        obs = rq.parse_transcript_observations(
            t,
            nonce=res.get("probe_nonce"),
            qemu_rc=res.get("qemu_rc", 0),
            timed_out=bool(res.get("timed_out", False)),
            clean_stop=bool(res.get("clean_stop", True)),
        )
        # Preserve explicit fields if result.json carried them
        for field in (
            "daemon_pid_before", "daemon_pid_after",
            "daemon_start_ticks_before", "daemon_start_ticks_after",
            "daemon_exe_sha256", "http_raw", "proc_status_samples",
            "board_target_observed", "daemon_launch_mode", "daemon_log_lines",
            "prompt_only", "echo_only", "init_progress",
        ):
            if field in res and res[field] is not None:
                obs[field] = res[field]
        if "boot_complete" in res and not obs.get("boot_complete"):
            # Never trust bare boot_complete without real init progress
            obs["boot_complete"] = bool(res["boot_complete"]) and bool(obs.get("init_progress"))

    eff_elf = expected_elf_sha256 or res.get("expected_elf_sha256") or ""
    eff_budget = rss_budget_kib if rss_budget_kib is not None else res.get("rss_budget_kib")
    eval_out = rq.evaluate_session_result(
        obs,
        expected_elf_sha256=eff_elf,
        rss_budget_kib=eff_budget,
        expected_board_target=expected_board_target or bt,
        require_service_startup=require_service_startup,
    )

    row: dict[str, Any] = {
        "board_target": bt,
        "boot_complete": bool(res.get("boot_complete")) and eval_out["verdict"] == "PASS",
        "kernel": str(res.get("kernel_banner", ""))[:120],
        "board_target_file": find(r"^am[123]-", 1) or find(r"am[123]-[a-z0-9-]+", 1),
        "runtime_image": find(r"manifest_profile", 1),
        "daemon_version": find(r"dcentrald v?0\.", 1),
        "admission": find(r"BoardDesc runtime (transport/work|dispatch)", 1),
        "silicon_profiles": find(r"silicon-profile registry loaded", 1),
        "parking": find(r"(INFO|WARN).*(auto-start|idle-first|bring-up|parking|gated by config)", 1),
        "init_lines": find(
            r"(\[init\]|DCENTos Init|Boot complete|External-media safety gate|"
            r"Hardware-session admission|/data backing store|SAFETY: fans)",
            6,
        ),
        "refusals": find(r"(REFUSED|refused|panicked|admission is blocked|panic)", 3),
        "daemon_exit": find(r"daemon-rc=\d+", 1),
        "qualification": eval_out,
        "failure_stage": eval_out["failure_stage"],
        "failure_reason": eval_out["failure_reason"],
    }
    if eval_out["evaluation"]:
        ev = eval_out["evaluation"]
        row.update({
            "daemon_pid": ev["daemon_pid"],
            "daemon_exe_sha256": ev["daemon_exe_sha256"],
            "http_status": ev["http_status"],
            "rss_kib": ev["rss_kib"],
            "vm_hwm_kib": ev["vm_hwm_kib"],
            "rss_budget_kib": ev["rss_budget_kib"],
            "verdict": "PASS",
        })
    else:
        row["verdict"] = f"FAIL:{eval_out['failure_stage']}"
    return row


def _invalidate_prior_result(sku_dir: Path) -> None:
    """Remove any stale result.json before starting a retry attempt."""
    res_file = sku_dir / "result.json"
    if res_file.exists() or res_file.is_symlink():
        res_file.unlink()


def _admit_inventory_row_if_declared(
    row: Mapping[str, Any],
    staging_dir: Path,
    *,
    trusted_pubkey_pem: Optional[Path] = None,
    allow_fixture_pubkey: bool = False,
) -> Optional[dict[str, Any]]:
    """Admit candidate artifact bytes before prep/launch when path/sha256/sig are declared."""
    artifact_path = row.get("artifact_path") or row.get("path")
    expected_sha = row.get("sha256")
    sig_path = row.get("sig_path")
    require_sig = bool(sig_path or row.get("require_signature") or trusted_pubkey_pem)

    if not artifact_path:
        return None
    src = Path(str(artifact_path))
    if not src.exists():
        # Legacy inventory rows may resolve via RELEASES_DIR in prepare_sku.sh unless release mode
        if require_sig or row.get("artifact_path"):
            raise rq.QualificationError("admission", f"candidate artifact missing: {src}")
        return None

    if require_sig:
        pub = trusted_pubkey_pem or (Path(row["trusted_pubkey_pem"]) if row.get("trusted_pubkey_pem") else None)
        if pub is None:
            raise rq.QualificationError("trust", "signature verification required but no trusted public key supplied")
        entry = dict(row)
        entry["artifact_path"] = str(src)
        return rq.admit_candidate_artifact(
            entry,
            staging_dir,
            trusted_pubkey_pem=pub,
            allow_fixture_pubkey=allow_fixture_pubkey or bool(row.get("allow_fixture_pubkey")),
            require_detached_sig=True,
        )

    if expected_sha:
        actual_sha = rq.sha256_file(src)
        if actual_sha != str(expected_sha).lower():
            raise rq.QualificationError(
                "admission",
                f"candidate artifact SHA-256 mismatch for {src.name}: expected {expected_sha}, got {actual_sha}",
            )
        return {
            "staged_path": str(src),
            "source_name": src.name,
            "artifact_kind": row.get("artifact_kind", "sysupgrade-tar"),
            "size": src.stat().st_size,
            "sha256": actual_sha,
            "detached_sig_sha256": None,
            "inner_tar_verified": False,
        }
    return None


def run_inventory_sweep(
    targets: list[str],
    *,
    here: Path = HERE,
    scratch: Path = SCRATCH,
    session_timeout_s: int = 1500,
    trusted_pubkey_pem: Optional[Path] = None,
    allow_fixture_pubkey: bool = False,
) -> int:
    """Run sweep against scratch/inventory.json (supporting both legacy and tuple rows)."""
    inv = rq.load_json_file(scratch / "inventory.json")
    rows_pool: list[dict[str, Any]] = list(inv.get("capsules", []))
    if isinstance(inv.get("tuples"), list):
        rows_pool.extend(inv["tuples"])

    known_boards = {c["board_target"] for c in rows_pool}
    for bt in targets:
        if bt not in known_boards:
            raise AssertionError(f"{bt} not in inventory")

    selected_rows: list[dict[str, Any]] = []
    seen_keys: set[str] = set()
    for bt in targets:
        matching = [c for c in rows_pool if c["board_target"] == bt]
        for row in matching:
            key = _row_result_key(row)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            selected_rows.append(row)

    results_path = scratch / "results.json"
    results: dict[str, Any] = rq.load_json_file(results_path) if results_path.exists() else {}
    rows_path = scratch / "rows.md"
    had_failure = False

    for entry in selected_rows:
        bt = entry["board_target"]
        rkey = _row_result_key(entry)
        wait_quiet(rkey)

        sku = scratch / (rkey if _row_has_tuple_identity(entry) else bt)
        sku.mkdir(parents=True, exist_ok=True)
        attempt_id = f"attempt-{int(time.time())}-{secrets.token_hex(4)}"
        attempt_dir = sku / "attempts" / attempt_id
        attempt_dir.mkdir(parents=True, exist_ok=True)

        # Invalidate prior current result BEFORE prep or session retry
        _invalidate_prior_result(sku)

        # Adapter guard when adapter is declared
        adapter = entry.get("adapter")
        if adapter is not None and adapter not in rq.DECLARED_ADAPTERS:
            had_failure = True
            fail_row = {
                "board_target": bt,
                "tuple_key": rkey,
                "starting_firmware": entry.get("starting_firmware"),
                "route_kind": entry.get("route_kind"),
                "sha256": entry.get("sha256"),
                "adapter": adapter,
                "attempt_id": attempt_id,
                "boot_complete": False,
                "verdict": "UNDECLARED-ADAPTER",
                "failure_stage": "adapter",
                "failure_reason": f"undeclared adapter: {adapter!r}",
            }
            results[rkey] = fail_row
            rq.atomic_write_json(results_path, results)
            continue

        # Candidate byte & signature admission BEFORE prep or boot
        try:
            admission = _admit_inventory_row_if_declared(
                entry,
                attempt_dir / "staging",
                trusted_pubkey_pem=trusted_pubkey_pem,
                allow_fixture_pubkey=allow_fixture_pubkey,
            )
        except rq.QualificationError as exc:
            had_failure = True
            fail_row = {
                "board_target": bt,
                "tuple_key": rkey,
                "starting_firmware": entry.get("starting_firmware"),
                "route_kind": entry.get("route_kind"),
                "sha256": entry.get("sha256"),
                "attempt_id": attempt_id,
                "boot_complete": False,
                "verdict": f"ADMISSION-FAILED:{exc.stage}",
                "failure_stage": exc.stage,
                "failure_reason": exc.message,
            }
            results[rkey] = fail_row
            rq.atomic_write_json(results_path, results)
            print(f"[sweep:{rkey}] ADMISSION FAILED ({exc.stage}): {exc.message}", flush=True)
            continue

        expected_sha = (admission or {}).get("sha256") or entry.get("sha256")
        ok_prep, prep_reason = prep_is_valid(sku, expected_source_sha=expected_sha)
        if not ok_prep:
            print(f"[sweep:{rkey}] preparing ({prep_reason})...", flush=True)
            prep_env = dict(os.environ)
            prep_env["SKU_DIR"] = str(sku)
            prep_env["SCRATCH_DIR"] = str(scratch)
            prep_env["INVENTORY_JSON"] = str(scratch / "inventory.json")
            if admission and admission.get("staged_path"):
                prep_env["CANDIDATE_SRC"] = str(admission["staged_path"])
                prep_env["CANDIDATE_SHA256"] = str(admission["sha256"])
                prep_env["CANDIDATE_KIND"] = str(entry.get("artifact_kind", "sysupgrade-tar"))
                prep_env["CANDIDATE_FAMILY"] = str(entry.get("family", "am1"))
                prep_env["PREP_RELEASE_MODE"] = "1"
            r = subprocess.run(
                ["bash", str(here / "prepare_sku.sh"), bt],
                cwd=here,
                env=prep_env,
                capture_output=True,
                text=True,
            )
            (attempt_dir / "prepare.log").write_text(r.stdout + "\n" + r.stderr, encoding="utf-8")
            (sku / "prepare.log").write_text(r.stdout + "\n" + r.stderr, encoding="utf-8")
            if r.returncode != 0:
                had_failure = True
                fail_row = {
                    "board_target": bt,
                    "tuple_key": rkey,
                    "starting_firmware": entry.get("starting_firmware"),
                    "route_kind": entry.get("route_kind"),
                    "sha256": expected_sha,
                    "attempt_id": attempt_id,
                    "boot_complete": False,
                    "verdict": "PREP-FAILED",
                    "failure_stage": "prepare",
                    "failure_reason": f"prepare_sku.sh exited {r.returncode}",
                    "returncode": r.returncode,
                }
                results[rkey] = fail_row
                rq.atomic_write_json(results_path, results)
                print(f"[sweep:{rkey}] PREP FAILED rc={r.returncode}", flush=True)
                continue

            # Re-verify custody of prepared outputs immediately after prep
            ok_after, reason_after = prep_is_valid(sku, expected_source_sha=expected_sha)
            if not ok_after:
                had_failure = True
                fail_row = {
                    "board_target": bt,
                    "tuple_key": rkey,
                    "attempt_id": attempt_id,
                    "boot_complete": False,
                    "verdict": "PREP-CUSTODY-FAILED",
                    "failure_stage": "prep-custody",
                    "failure_reason": reason_after,
                }
                results[rkey] = fail_row
                rq.atomic_write_json(results_path, results)
                continue

        wait_quiet(rkey)
        print(f"[sweep:{rkey}] boot session ({attempt_id})...", flush=True)
        sess_env = dict(os.environ)
        sess_env["SWEEP_ATTEMPT_ID"] = attempt_id
        sess_env["SWEEP_SKU_DIR"] = str(sku)
        sess_env["SWEEP_TUPLE_KEY"] = rkey
        try:
            sess_proc = subprocess.run(
                ["python3", str(here / "boot_session.py"), bt, "75"],
                cwd=here,
                env=sess_env,
                timeout=session_timeout_s,
            )
        except subprocess.TimeoutExpired:
            had_failure = True
            fail_row = {
                "board_target": bt,
                "tuple_key": rkey,
                "starting_firmware": entry.get("starting_firmware"),
                "route_kind": entry.get("route_kind"),
                "sha256": expected_sha,
                "attempt_id": attempt_id,
                "boot_complete": False,
                "verdict": "SESSION-TIMEOUT",
                "failure_stage": "timeout",
                "failure_reason": f"boot_session.py exceeded timeout {session_timeout_s}s",
            }
            results[rkey] = fail_row
            rq.atomic_write_json(results_path, results)
            print(f"[sweep:{rkey}] SESSION TIMEOUT", flush=True)
            continue

        if sess_proc.returncode != 0:
            had_failure = True
            fail_row = {
                "board_target": bt,
                "tuple_key": rkey,
                "starting_firmware": entry.get("starting_firmware"),
                "route_kind": entry.get("route_kind"),
                "sha256": expected_sha,
                "attempt_id": attempt_id,
                "boot_complete": False,
                "verdict": "SESSION-FAILED",
                "failure_stage": "session",
                "failure_reason": f"boot_session.py exited nonzero (rc={sess_proc.returncode})",
                "returncode": sess_proc.returncode,
            }
            results[rkey] = fail_row
            rq.atomic_write_json(results_path, results)
            print(f"[sweep:{rkey}] SESSION FAILED rc={sess_proc.returncode}", flush=True)
            continue

        try:
            row = parse_session(
                bt,
                sku_dir=sku,
                expected_elf_sha256=entry.get("expected_daemon_sha256") or entry.get("daemon_sidecar_sha256"),
                rss_budget_kib=entry.get("rss_budget_kib"),
                require_service_startup=bool(entry.get("require_service_startup", False)),
                expected_board_target=bt,
            )
        except Exception as exc:
            had_failure = True
            row = {
                "board_target": bt,
                "boot_complete": False,
                "verdict": "PARSE-ERROR",
                "failure_stage": "parse",
                "failure_reason": str(exc),
            }

        row["tuple_key"] = rkey
        row["attempt_id"] = attempt_id
        if _row_has_tuple_identity(entry):
            row["starting_firmware"] = entry.get("starting_firmware")
            row["route_kind"] = entry.get("route_kind")
            row["sha256"] = expected_sha

        if row.get("verdict") != "PASS":
            had_failure = True

        # Archive attempt receipt and publish aggregate atomically
        rq.atomic_write_json(attempt_dir / "result.json", row)
        results[rkey] = row
        rq.atomic_write_json(results_path, results)
        with rows_path.open("a", encoding="utf-8") as f:
            f.write(f"\n### {rkey} — {row['verdict']}\n")
            f.write(f"- kernel: `{row.get('kernel', '?')}`\n")
            if row.get("failure_reason"):
                f.write(f"- failure: `{row['failure_stage']}: {row['failure_reason']}`\n")

        print(f"[sweep:{rkey}] DONE verdict={row['verdict']}", flush=True)

    return 1 if had_failure else 0


def run_release_campaign(
    *,
    inputs_path: Path,
    out_dir: Path,
    channels_path: Optional[Path] = None,
    trusted_pubkey_pem: Optional[Path] = None,
    allow_fixture_pubkey: bool = False,
    selected_tuple_ids: Optional[list[str]] = None,
    adapter_runner: Optional[Any] = None,
) -> int:
    """Execute WP-40 exact signed-artifact qualification campaign from INPUTS.json."""
    manifest = rq.load_release_inputs(inputs_path)
    out_dir.mkdir(parents=True, exist_ok=True)
    rc_id = manifest["rc"]
    source_commit = manifest["source_commit"]

    pub = trusted_pubkey_pem
    if pub is None and manifest.get("trusted_pubkey_pem"):
        pub = Path(manifest["trusted_pubkey_pem"])
    if pub is None:
        raise rq.QualificationError("trust", "release campaign requires --trusted-pubkey or trusted_pubkey_pem")

    tuples = manifest["tuples"]
    if selected_tuple_ids:
        wanted = set(selected_tuple_ids)
        tuples = [t for t in tuples if t["tuple_id"] in wanted]
        if not tuples:
            raise rq.QualificationError("inputs", f"no tuples matched {selected_tuple_ids}")

    receipt_pairs: list[tuple[Path, dict[str, Any]]] = []
    rg15_pairs: list[tuple[dict[str, Any], Path]] = []

    for entry in tuples:
        tid = entry["tuple_id"]
        tuple_root = out_dir / rc_id / tid
        tuple_root.mkdir(parents=True, exist_ok=True)
        # Invalidate previous current receipt before retry; old attempts stay retained
        current_link = tuple_root / "QUALIFICATION.json"
        if current_link.exists() or current_link.is_symlink():
            current_link.unlink()

        attempt_id = f"attempt-{int(time.time())}-{secrets.token_hex(4)}"
        attempt_dir = tuple_root / attempt_id
        attempt_dir.mkdir(parents=True, exist_ok=False)

        adapter = str(entry["adapter"])
        admission: Optional[dict[str, Any]] = None
        evaluation: Optional[dict[str, Any]] = None
        evidence_files: list[Path] = []
        verdict = "FAIL"
        failure_stage: Optional[str] = None
        failure_reason: Optional[str] = None
        first_missing: Optional[str] = None

        if adapter not in rq.DECLARED_ADAPTERS:
            failure_stage = "adapter"
            failure_reason = f"undeclared adapter: {adapter!r}"
            first_missing = "declared_adapter"
            diag = attempt_dir / "adapter-error.log"
            diag.write_text(f"{failure_reason}\n", encoding="utf-8")
            evidence_files.append(diag)
        else:
            try:
                admission = rq.admit_candidate_artifact(
                    entry,
                    attempt_dir / "staging",
                    trusted_pubkey_pem=pub,
                    allow_fixture_pubkey=allow_fixture_pubkey,
                )
                if adapter_runner is not None:
                    evaluation, ev_files = adapter_runner(entry, attempt_dir, admission)
                    evidence_files.extend(ev_files)
                    verdict = "PASS" if evaluation and evaluation.get("verdict") == "PASS" else "FAIL"
                else:
                    evaluation, ev_files = _dispatch_adapter(entry, attempt_dir, admission)
                    evidence_files.extend(ev_files)
                    verdict = "PASS"
            except rq.QualificationError as exc:
                failure_stage = exc.stage
                failure_reason = exc.message
                first_missing = exc.stage
                err_log = attempt_dir / "failure.log"
                err_log.write_text(f"{exc}\n", encoding="utf-8")
                evidence_files.append(err_log)

        receipt = rq.build_tuple_qualification_receipt(
            entry=entry,
            attempt_id=attempt_id,
            attempt_dir=attempt_dir,
            run_root=out_dir,
            admission=admission,
            evaluation=evaluation,
            evidence_files=evidence_files,
            adapter=adapter,
            verdict=verdict,
            failure_stage=failure_stage,
            failure_reason=failure_reason,
            first_missing_milestone=first_missing,
        )
        q_path = rq.publish_attempt_receipt(attempt_dir, receipt, evidence_files)
        # Publish current tuple receipt atomically ONLY after validation
        if verdict == "PASS":
            rq.atomic_write_json(current_link, receipt)
            rg15_pairs.append((entry, q_path))
        receipt_pairs.append((q_path, receipt))

    channels_rows = None
    channels_sha = manifest.get("channels_sha256")
    if channels_path is not None:
        raw_channels = channels_path.read_bytes()
        channels_sha = rq.sha256_bytes(raw_channels)
        channels_rows = rq.decode_json_strict(raw_channels)["rows"]

    coverage = rq.reconcile_coverage(
        manifest["tuples"],
        receipt_pairs,
        expected_source_commit=source_commit,
        expected_rc=rc_id,
        channels_rows=channels_rows,
    )
    agg_path = out_dir / "QUALIFICATION.json"
    rq.atomic_write_json(agg_path, coverage)

    if channels_sha and coverage["verdict"] == "PASS":
        rq.write_rg15_index(
            out_dir,
            source_commit=source_commit,
            channels_sha256=channels_sha,
            receipt_paths=rg15_pairs,
        )

    if coverage["verdict"] == "PASS":
        print(f"PASS: {coverage['passed_count']}/{coverage['requested_count']} tuples qualified")
        return 0
    print(
        f"FAIL: {coverage['passed_count']}/{coverage['requested_count']} passed; "
        f"errors={coverage['errors']}",
        file=sys.stderr,
    )
    return 1


def _dispatch_adapter(
    entry: Mapping[str, Any],
    attempt_dir: Path,
    admission: Mapping[str, Any],
) -> tuple[dict[str, Any], list[Path]]:
    """Invoke the matching WP-40 route adapter for one admitted candidate."""
    adapter = str(entry["adapter"])
    bt = str(entry["board_target"])
    staged = Path(str(admission["staged_path"]))
    expected_elf = str(entry.get("expected_daemon_sha256") or "")
    budget = entry["rss_budget_kib"]

    if adapter == "zynq-boot-sweep":
        prep_dir = attempt_dir / "prep"
        prep_dir.mkdir(parents=True, exist_ok=True)
        env = dict(os.environ)
        env.update({
            "SKU_DIR": str(prep_dir),
            "CANDIDATE_SRC": str(staged),
            "CANDIDATE_SHA256": str(admission["sha256"]),
            "CANDIDATE_KIND": str(entry.get("artifact_kind", "sysupgrade-tar")),
            "CANDIDATE_FAMILY": str(entry.get("family", "am1")),
            "PREP_RELEASE_MODE": "1",
        })
        prep_log = attempt_dir / "prepare.log"
        pr = subprocess.run(
            ["bash", str(HERE / "prepare_sku.sh"), bt],
            cwd=HERE,
            env=env,
            capture_output=True,
            text=True,
            timeout=300,
        )
        prep_log.write_text(pr.stdout + "\n" + pr.stderr, encoding="utf-8")
        if pr.returncode != 0:
            raise rq.QualificationError("prepare", f"prepare_sku.sh failed (rc={pr.returncode})")
        res_path = attempt_dir / "result.json"
        sr = subprocess.run(
            [
                sys.executable, str(HERE / "boot_session.py"),
                "--board-target", bt,
                "--prep", str(prep_dir / "prep.json"),
                "--attempt-dir", str(attempt_dir),
                "--out-result", str(res_path),
                "--expected-elf-sha256", expected_elf,
                "--rss-budget-kib", str(budget),
                "--release-mode",
                "--host-lock",
            ],
            cwd=HERE,
            timeout=1500,
        )
        if sr.returncode != 0 or not res_path.is_file():
            raise rq.QualificationError("session", f"boot_session.py failed (rc={sr.returncode})")
        res_doc = rq.load_json_file(res_path)
        ev = rq.evaluate_guest_observation(
            res_doc.get("observations", {}),
            expected_elf_sha256=expected_elf,
            rss_budget_kib=budget,
            expected_board_target=bt,
        )
        ev_files = [p for p in (prep_log, res_path, attempt_dir / f"session-{bt}.log") if p.is_file() and p.stat().st_size > 0]
        return ev, ev_files

    if adapter == "am2-sd-mode":
        sd_out = attempt_dir / "sd-mode"
        proc = subprocess.run(
            [
                "bash", str(QEMU_DIR / "boot_sd_mode.sh"),
                "--qualify",
                "--out-dir", str(sd_out),
                "--expected-sha256", str(admission["sha256"]),
                "--expected-elf-sha256", expected_elf,
                "--rss-budget-kib", str(budget),
                "--expected-board", bt,
                str(staged),
                entry["tuple_id"],
            ],
            cwd=QEMU_DIR,
            capture_output=True,
            text=True,
            timeout=600,
        )
        run_log = attempt_dir / "boot-sd-mode.log"
        run_log.write_text(proc.stdout + "\n" + proc.stderr, encoding="utf-8")
        if proc.returncode != 0:
            raise rq.QualificationError("am2-sd-mode", f"boot_sd_mode.sh failed (rc={proc.returncode})")
        rec = rq.load_json_file(sd_out / "qualification-observation.json")
        obs = rec.get("observations") if isinstance(rec.get("observations"), dict) else {}
        ev = rq.evaluate_guest_observation(
            obs, expected_elf_sha256=expected_elf, rss_budget_kib=budget, expected_board_target=bt
        )
        return ev, [run_log, sd_out / "qualification-observation.json"]

    raise rq.QualificationError(
        "adapter",
        f"adapter {adapter!r} requires its dedicated route driver invocation or pre-collected attempt artifacts",
    )


def main(argv: Optional[list[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and not raw_argv[0].startswith("-"):
        return run_inventory_sweep(raw_argv)

    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--release-inputs", type=Path, default=None, help="Path to $ML/WP-40/INPUTS.json")
    ap.add_argument("--out", type=Path, default=None, help="Output root directory ($ML/WP-40)")
    ap.add_argument("--channels", type=Path, default=None, help="Optional CHANNELS.json for coverage reconciliation & RG-15")
    ap.add_argument("--trusted-pubkey", type=Path, default=None, help="Ed25519 release public key PEM")
    ap.add_argument("--allow-fixture-pubkey", action="store_true", help="Fixture-only: skip production key registry match")
    ap.add_argument("--tuple", action="append", default=[], help="Filter specific tuple_id(s)")
    ap.add_argument("boards", nargs="*", help="Historical/inventory board targets")
    ns = ap.parse_args(raw_argv)

    if ns.release_inputs:
        if not ns.out:
            print("FATAL: --out is required with --release-inputs", file=sys.stderr)
            return 2
        try:
            return run_release_campaign(
                inputs_path=ns.release_inputs,
                out_dir=ns.out,
                channels_path=ns.channels,
                trusted_pubkey_pem=ns.trusted_pubkey,
                allow_fixture_pubkey=ns.allow_fixture_pubkey,
                selected_tuple_ids=ns.tuple or None,
            )
        except rq.QualificationError as exc:
            print(f"FAIL: {exc}", file=sys.stderr)
            return 1

    if ns.boards:
        return run_inventory_sweep(
            ns.boards,
            trusted_pubkey_pem=ns.trusted_pubkey,
            allow_fixture_pubkey=ns.allow_fixture_pubkey,
        )

    ap.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

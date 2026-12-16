#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Journey-pinning tests for the wave-19 s17-update lane (G-161/G-166).

Two layers, all offline and root-free:

1. THE JOURNEY EVIDENCE PINS — the committed twin-run transcripts + journey
   JSONs under `` must carry the
   verdict lines the S17-UPDATE.md stage tables claim for BOTH targets: the
   stock kernel banner, the ext2 root mount on the medium's own p2, the
   medium's own BM1396 storage-ready law, the S12 fabric-gate fail-closed, the
   S80dashboard start, and the daemon's own refusal line. A dead or drifting
   transcript fails here, not in prose.
2. THE CUSTODY + HONESTY PINS — the prep JSONs pin each medium's release.txt
   sha256 and kernel custody; the journey JSONs must declare the twin
   disclosures (no FPGA / fail-closed S12, the $-variable uEnv seam, the QEMU
   single-VM law) and the boot-only EmulatedJourney evidence class — the lane
   may never quietly read as mining or live-hardware evidence.
3. THE IDENTITY LAW — the two transcripts share the boot chain and differ in
   the per-medium target stamp (the only intended delta besides a pid), and
   the journey script keeps its marker set so a future rerun drifts loudly.

Run from the scripts/ cwd (house rule for dcentos script tests):
    python3 test_s17_update_journeys.py
"""

from __future__ import annotations

import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent                                  # DCENT_OS_Antminer
REPO_ROOT = HERE.parents[2]                            # worktree root
EVIDENCE = REPO_ROOT / "docs" / "dev" / "2026-10-17-s17-update" / "evidence"
JOURNEY_SCRIPT = PROJECT / "emu-twin" / "qemu" / "s17e_boot_journey.py"

TARGETS = {
    "am2-s17e": "c5b4791f89562359acede59680b2a8b642901d20cc6b2dbdb15cb2e888ae88b5",
    "am2-t17e": "eade6abb68ab80b5bc75190b6da234b7afe553d3fabb8793d55f04794f890532",
}

TRANSCRIPT_NEEDLES = {
    "B_kernel_banner": "Linux version 4.6.0-xilinx-gff8137b-dirty",
    "B_root_mount": "VFS: Mounted root (ext2 filesystem) readonly on device 179:2.",
    "C_storage_law": "BM1396 native SD storage and device nodes ready.",
    "C_data_mount": "EXT4-fs (mmcblk0p3): mounted filesystem",
    "D_s12_fail_closed": "[WARN] /etc/init.d/S12fpga_identity exited Some(1)",
    "D_dropbear": "[RUN] S50dropbear start",
    "D_dashboard": "[OK] dashboard supervisor started (HTTPS :443, redirect :80)",
    "E_daemon_refusal": (
        "BM1396 SD data or boot source observation unavailable; daemon startup refused"
    ),
    "ssh_locked_release_gate": "Starting dropbear: BLOCKED (gate=locked-release-image)",
}


# ── 1. journey evidence pins ───────────────────────────────────────────────

def test_both_transcripts_carry_every_claimed_verdict_line():
    for target in TARGETS:
        transcript = (EVIDENCE / f"{target}-session.log").read_text(errors="replace")
        for label, needle in TRANSCRIPT_NEEDLES.items():
            assert needle in transcript, f"{target}: missing {label}: {needle!r}"


def test_both_journey_jsons_declare_all_stages_met():
    for target in TARGETS:
        journey = json.loads((EVIDENCE / f"{target}-journey.json").read_text())
        assert journey["target"] == target
        assert journey["stages"] == {
            "A_custody": True,
            "B_kernel_boot": True,
            "C_early_init_storage": True,
            "D_service_march": True,
            "E_daemon_admission_attempt": True,
        }, target
        for marker in journey["markers"].values():
            assert marker["met"] is True, (target, marker)


# ── 2. custody + honesty pins ──────────────────────────────────────────────

def test_prep_jsons_pin_the_release_custody():
    for target, sha in TARGETS.items():
        prep = json.loads((EVIDENCE / f"{target}-prep.json").read_text())
        custody = prep["prep"]["custody"]
        assert custody["release_sha256"] == sha, target
        assert custody["kernel_size"] == 4006768, target
        # zero DTB surgery: the medium's own DTB, verbatim
        assert prep["prep"]["prune_report"]["dtb_surgery"].startswith("none"), target


def test_journey_jsons_keep_the_twin_disclosures():
    disclosures = {
        "no FPGA on the twin",
        "${dcent_*} U-Boot variables stripped",
        "kill by recorded PID only",
    }
    for target in TARGETS:
        journey = json.loads((EVIDENCE / f"{target}-journey.json").read_text())
        text = " ".join(journey["twin_disclosures"])
        for needle in disclosures:
            assert needle in text, (target, needle)
        assert journey["evidence_class"].startswith("EmulatedJourney (boot-only")
        assert journey["medium"].startswith("SIGNED release medium bytes")
        # the QEMU single-VM law stayed inside the 300 s budget
        assert journey["session"]["hard_timeout_s"] <= 300


def test_bootargs_come_from_the_mediums_own_uenv_with_target_stamps():
    for target in TARGETS:
        prep = json.loads((EVIDENCE / f"{target}-prep.json").read_text())
        bootargs = prep["prep"]["bootargs"]
        assert bootargs.startswith("console=ttyPS0,115200 root=/dev/mmcblk0p2 ro")
        assert f"dcent.bm1396_target={target}" in bootargs
        assert (
            "dcent.bm1396_sha256=39109da8ab92a08842141bd960d70987a47f368c9529c124540dce71c4098195"
            in bootargs
        )
        # the U-Boot variable seam: expanded variables are stripped, never
        # passed through raw
        assert "${" not in bootargs


# ── 3. identity law ────────────────────────────────────────────────────────

def test_transcripts_share_the_boot_chain_and_differ_only_by_target_stamp():
    s17e = (EVIDENCE / "am2-s17e-session.log").read_text(errors="replace").splitlines()
    t17e = (EVIDENCE / "am2-t17e-session.log").read_text(errors="replace").splitlines()
    s17e_cmd = next(line for line in s17e if line.startswith("Kernel command line:"))
    t17e_cmd = next(line for line in t17e if line.startswith("Kernel command line:"))
    assert "dcent.bm1396_target=am2-s17e" in s17e_cmd
    assert "dcent.bm1396_target=am2-t17e" in t17e_cmd
    # everything else in the march is the shared boot chain: the line-wise
    # diff must not contain any OTHER semantic difference (a log pid is the
    # only allowed drift)
    diff = [line for line in set(s17e) ^ set(t17e)]
    semantic = [
        line
        for line in diff
        if "pid" not in line and "Kernel command line" not in line
    ]
    assert not semantic, f"unexpected transcript drift: {semantic[:5]}"


def test_journey_script_keeps_its_marker_set_and_qemu_law():
    source = JOURNEY_SCRIPT.read_text()
    # the script's own MARKERS entries (generic kernel-banner prefix is fine;
    # the exact banner is pinned on the transcripts above)
    for needle in (
        "Linux version ",
        "VFS: Mounted root (ext2 filesystem)",
        "BM1396 native SD storage and device nodes ready.",
        "[WARN] /etc/init.d/S12fpga_identity exited Some(1)",
        "[RUN] S50dropbear start",
        "[OK] S80dashboard",
        "daemon startup refused",
    ):
        assert needle in source, f"journey script dropped marker: {needle!r}"
    assert "/tmp/dcent-qemu-arm.lock" in source
    assert "HARD_TIMEOUT_S = 295" in source
    assert "127.0.0.1" in source
    # the two media are the pinned signed releases, nothing else
    for sha in TARGETS.values():
        assert sha in source


def test_s17_update_doc_names_the_five_rows_and_both_parts():
    doc = (
        REPO_ROOT / "docs" / "dev" / "2026-10-17-s17-update" / "S17-UPDATE.md"
    ).read_text()
    for row in ("G-160", "G-161", "G-164", "G-165", "G-166"):
        assert row in doc
    assert "b→c" in doc or "b->c" in doc
    assert "am2-s17p" in doc  # the deliberate non-upgrade stays documented


def _run_native() -> int:
    """Native runner (house rule: python3 scripts/test_*.py): collect and
    execute every module-level test_* function, printing PASS/FAIL per test
    and exiting non-zero on any failure or missing evidence."""
    module = __import__(__name__, fromlist=["*"])
    failures = []
    count = 0
    for name in sorted(dir(module)):
        if not name.startswith("test_"):
            continue
        func = getattr(module, name)
        if not callable(func):
            continue
        count += 1
        try:
            func()
        except Exception as exc:  # noqa: BLE001 - the runner reports everything
            failures.append((name, exc))
            print(f"FAIL: {name}: {exc}")
        else:
            print(f"PASS: {name}")
    print(f"test_s17_update_journeys: {count - len(failures)}/{count} passed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(_run_native())

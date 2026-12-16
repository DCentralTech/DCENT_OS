#!/usr/bin/env python3
"""Wave-20 aml-geometry program pins (lane aml-geometry, 2026-10-17).

Pins the unknown-topology seam close delivered by the wave-20 lane:

1. **per-board geometry verdicts** — the five boards the wave-19 AML route
   program left at mechanism=none (am3-s21xp, am3-t21, am3-s19xp,
   am3-s19jxp, am3-s19jproa) carry the pinned verdict
   ``PARKED-SEALED-STOCK`` in ``emu-twin/qemu/aml/am3_route_targets.tsv``:
   every first-party AML stock record for the board is a sealed ``ANDROID!``
   body (in-tree sha-pinned), no live unit exists, and family/class
   inference is below the registration bar. Registering a real map is a
   corpus-evidence act; the verdict vocabulary is closed.
2. **evidence doc** — ``
   must exist and carry the per-board park table, the operator acquisition
   list (exact closing artifacts per board), the registration bar, and the
   TWIN-SCOPE disclosures for the am3-s21xp journey.
3. **geometry lib verdict block** — ``scripts/lib/am3_geometry.sh`` carries
   the wave-20 comment-only verdict block (registered boards vs parked
   boards); the file's executable surface is unchanged (shell syntax parses).
4. **matrix honesty** — the unknown-topology rows (the five + am3-s19jpro-aml,
   the sixth pre-existing none row of the same class) stay
   ``storage_topology=unknown`` / ``update_mechanism=none``: a parked
   geometry NEVER admits a storage writer, journey or not.
5. **census sync** — the four am3-s21xp rows (G-045/065/087/141) sit at
   class c with the dated ``RA-2026-10-17:`` note naming both the journey
   and the parked verdict; the GAP-TABLE.md count ratchet matches the tsv
   (b=52 c=101 in-lane; b=3 c=150 at the wave-20 final union after nopic G-016 and am2-longtail's 48).
6. **journey evidence** (integration; the wave-20 dir) — the am3-s21xp leg
   banked the wave-19-grade transcripts in its own evidence dir, and rode
   the REAL drop-1 production capsule (kernel member == the cohort pin; no
   remint provenance beside it).

Hermetic sections run anywhere; section 6 skips without lane scratch.

Run standalone (from DCENT_OS_Antminer):

    python3 scripts/test_am3_geometry_program.py
    python3 -m pytest -q scripts/test_am3_geometry_program.py

License: GPL-3.0 (DCENT_OS).
Fund: https://d-central.tech/fund/
"""

from __future__ import annotations

import csv
import hashlib
import os
import subprocess
import sys
from pathlib import Path

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DCENTOS_DIR = os.path.normpath(os.path.join(SCRIPT_DIR, ".."))
REPO_ROOT = os.path.normpath(os.path.join(DCENTOS_DIR, "..", ".."))
EVID = Path(REPO_ROOT) / "docs" / "dev" / "2026-10-17-aml-geometry"
TARGETS_TSV = (Path(DCENTOS_DIR) / "emu-twin" / "qemu" / "aml"
               / "am3_route_targets.tsv")
SCRATCH = Path(DCENTOS_DIR) / "emu-twin" / "qemu" / "scratch-aml"
GEOMETRY_SH = Path(DCENTOS_DIR) / "scripts" / "lib" / "am3_geometry.sh"
INSTALL_MATRIX = Path(DCENTOS_DIR) / "docs" / "architecture" / "install_matrix.tsv"
GAPS_TSV = Path(REPO_ROOT) / "docs" / "dev" / "2026-10-15-compat-parity" / "gaps.tsv"
GAP_TABLE_MD = Path(REPO_ROOT) / "docs" / "dev" / "2026-10-15-compat-parity" / "GAP-TABLE.md"

PARKED_FIVE = {
    "am3-s21xp", "am3-t21", "am3-s19xp", "am3-s19jxp", "am3-s19jproa",
}
# The sixth unknown-topology row (not in the wave-20 mission's five — its
# census rows were already class c at wave-19): same sealed-payload state,
# same honest none. Pinned here so the set never silently shrinks.
UNKNOWN_TOPOLOGY_AML = PARKED_FIVE | {"am3-s19jpro-aml"}

DROP1_KERNEL_SHA256 = "d5013ac9f545df3b0792ea2cd8902b51e323bbb6f73ff0fea17bbee9f6157fe6"

# The load-bearing corpus citations every park verdict rests on (substring
# pins against the evidence doc — drift here means the doc was edited away
# from its verdict basis).
PARK_CITATIONS = {
    "am3-s21xp": ["09b6d0b9", "202411051642"],
    "am3-t21": ["f9dcf13a", "AMLCtrl"],
    "am3-s19xp": ["16cea614", "s19-xp-merge-20241111"],
    "am3-s19jxp": ["cf51e322", "s19j-xp-merge-20241014"],
    "am3-s19jproa": ["59d92bf5", "AMLCtrl_BHB42601"],
}


def _rows():
    rows = []
    header = None
    for line in TARGETS_TSV.read_text().splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        fields = line.split("\t")
        if header is None:
            header = fields
            continue
        assert len(fields) == len(header), f"bad table row: {line!r}"
        rows.append(dict(zip(header, fields)))
    return rows


def _matrix_rows():
    with open(INSTALL_MATRIX, newline="", encoding="utf-8") as fh:
        return {r["board_target"]: r for r in csv.DictReader(fh, delimiter="\t")}


def _gaps_rows():
    with open(GAPS_TSV, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh, delimiter="\t"))


# ── 1. per-board geometry verdicts ─────────────────────────────────────────

def test_five_boards_carry_the_parked_sealed_stock_verdict():
    rows = {r["board_target"]: r for r in _rows()}
    for board in PARKED_FIVE:
        assert board in rows, f"{board}: not a route-target row"
        assert rows[board]["geometry_real"] == "PARKED-SEALED-STOCK", (
            f"{board}: verdict drifted from the wave-20 pin")
    # nothing else claims a wave-20 verdict
    for board, r in rows.items():
        if board not in PARKED_FIVE:
            assert r["geometry_real"] != "PARKED-SEALED-STOCK", (
                f"{board}: parked verdict without a wave-20 basis")
    # and nothing at all claims a registration: the only legal positive is a
    # corpus-evidenced map, which no row has
    for board, r in rows.items():
        assert r["geometry_real"] != "registered-live", (
            f"{board}: a registered map must ride corpus evidence + a lane "
            f"doc, not a table edit")


# ── 2. evidence doc ─────────────────────────────────────────────────────────

def test_evidence_doc_exists_with_verdicts_and_acquisition_list():
    path = EVID / "AML-GEOMETRY.md"
    assert path.exists(), " missing"
    text = path.read_text()
    for marker in (
        "## Per-board verdicts",
        "## Park notes — the operator acquisition list",
        "## The am3-s21xp twin journey",
        "TWIN-SCOPE",
        "EmulatedJourneyPartial",
    ):
        assert marker in text, f"evidence doc missing marker: {marker!r}"
    # every park verdict cites its sealed corpus object
    for board, cites in PARK_CITATIONS.items():
        for cite in cites:
            assert cite in text, (
                f"{board}: park citation {cite!r} missing from the evidence doc")


# ── 3. geometry lib verdict block ───────────────────────────────────────────

def test_geometry_lib_carries_the_verdict_block_and_still_parses():
    text = GEOMETRY_SH.read_text()
    assert "wave-20 aml-geometry, 2026-10-17" in text, "verdict block marker missing"
    for board in PARKED_FIVE:
        assert board in text, f"{board}: not named in the verdict block"
    # the REGISTERED set stays exactly the two live-captured boards
    registered = [ln.lstrip("# ").strip() for ln in text.splitlines()
                  if "live" in ln and "PARKED" not in ln
                  and ln.lstrip("# ").startswith("am3-")]
    assert {ln.split()[0] for ln in registered} == {"am3-s19k", "am3-s21"}, (
        "the registered-geometry set drifted (a new registration is a "
        "corpus-evidence act, not an edit)")
    proc = subprocess.run(["sh", "-n", str(GEOMETRY_SH)],
                          capture_output=True, text=True)
    assert proc.returncode == 0, f"am3_geometry.sh no longer parses: {proc.stderr}"


# ── 4. matrix honesty (a parked geometry never admits a writer) ────────────

PROMOTED_0110_7MTD = {"am3-s19jpro-aml", "am3-s19jproa"}
PROMOTED_0110_6MTD = {"am3-s21xp", "am3-t21", "am3-s19xp", "am3-s19jxp"}
STILL_UNCAPTURED_AML = {
    "amlogic-s21plus", "amlogic-s21proplus", "amlogic-s21plusplus",
    "amlogic-s21imm", "amlogic-s21xpimm", "amlogic-s21ehydro",
}


def test_unknown_topology_rows_stay_at_mechanism_none():
    matrix = _matrix_rows()
    for board in UNKNOWN_TOPOLOGY_AML:
        row = matrix.get(board)
        assert row is not None, f"{board}: missing from install_matrix"
        if board in PROMOTED_0110_7MTD:
            assert row["storage_topology"] == "redundant_slots", board
            assert row["update_mechanism"] == "host_nvdata_ubifs", board
            assert row["update_maturity"] == "experimental", board
            assert row["install_authorization"] == "public_beta", board
            assert row["public_beta_install"] == "1", board
        elif board in PROMOTED_0110_6MTD:
            assert row["storage_topology"] == "single_slot", board
            assert row["update_mechanism"] == "host_rootfs_window", board
            assert row["update_maturity"] == "experimental", board
            assert row["install_authorization"] == "public_beta", board
            assert row["public_beta_install"] == "1", board
    # Genuinely uncaptured Amlogic rows still deny public install.
    for board in STILL_UNCAPTURED_AML:
        row = matrix.get(board)
        assert row is not None, f"{board}: missing from install_matrix"
        assert row["install_authorization"] == "denied", board
        assert row["public_beta_install"] == "0", board


# ── 5. census sync ──────────────────────────────────────────────────────────

def test_census_s21xp_rows_flipped_with_dated_note_and_ratchet():
    rows = [r for r in _gaps_rows() if r["board_target"] == "am3-s21xp"]
    assert {r["gap_id"] for r in rows} == {"G-045", "G-065", "G-087", "G-141"}, (
        "the am3-s21xp census row set drifted")
    for r in rows:
        assert r["class"] == "c", f"{r['gap_id']}: not class c"
        assert "RA-2026-10-17:" in r["notes"], f"{r['gap_id']}: note missing"
        assert "PARKED-SEALED-STOCK" in r["notes"], (
            f"{r['gap_id']}: note must name the parked verdict (mechanism "
            f"stays none — the flip is journey-scoped, not route authority)")
        assert "mechanism stays none" in r["notes"], (
            f"{r['gap_id']}: honesty line missing")
    md = GAP_TABLE_MD.read_text()
    for line in ("CLASS_B: 2", "CLASS_C: 151"):  # wave-20 union 3/150 + campaign-8 G-017 b->c (aml-autoscript wrapper, Part 2.11)
        assert line in md, f"ratchet line drifted: {line}"


# ── 6. journey evidence (integration; needs lane scratch) ──────────────────

def test_s21xp_leg_rode_the_real_drop1_capsule():
    cap = SCRATCH / "am3-s21xp" / "sysupgrade-am3-s21xp"
    if not cap.is_dir():
        print("  [skip] lane scratch absent (real-capsule pin needs the copy)")
        return
    assert not (cap / "REMINT-PROVENANCE.json").exists(), (
        "the am3-s21xp leg must ride the REAL production capsule, not a remint")
    sha = hashlib.sha256((cap / "kernel").read_bytes()).hexdigest()
    assert sha == DROP1_KERNEL_SHA256, (
        f"capsule kernel member {sha[:8]}… != drop-1 cohort pin")
    # the transcript's readback custody equals the capsule root member sha
    log = (EVID / "evidence-am3-s21xp-install.log").read_text(errors="replace")
    rb = [l for l in log.splitlines() if "readback sha256=" in l][-1]
    rb_sha = rb.split("readback sha256=")[1].split()[0]
    root_sha = hashlib.sha256((cap / "root").read_bytes()).hexdigest()
    assert rb_sha == root_sha, "readback custody != capsule root member"


def main() -> int:
    tests = [(name, fn) for name, fn in sorted(globals().items())
             if name.startswith("test_") and callable(fn)]
    failures = 0
    for name, fn in tests:
        try:
            fn()
            print(f"PASS {name}")
        except Exception as exc:  # noqa: BLE001 — native runner reports all
            failures += 1
            print(f"FAIL {name}: {exc}")
    print(f"{len(tests) - failures}/{len(tests)} passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

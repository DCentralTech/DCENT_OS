#!/usr/bin/env python3
"""Wave-19 aml-route program pins (lane aml-route, 2026-10-16).

Pins the per-model AML route program delivered by the wave-19 lane:

1. **targets-table grammar** — ``emu-twin/qemu/aml/am3_route_targets.tsv``
   (the machine companion of the per-target program): header, unique board
   ids that all resolve in install_matrix.tsv, the honest stage plan, unique
   console ports, and the no-registered-geometry law for every target: the
   twin synthesizes the registered s19k-class .78 map for every leg; that is
   a TWIN-SCOPE disclosure, never a board-geometry registration. Wave 20
   (aml-geometry) deepened the verdict vocabulary: the five
   unknown-topology boards pin ``PARKED-SEALED-STOCK`` (sealed first-party
   records, no live unit, class inference below the bar —
   ``); every other row
   stays ``NOT-REGISTERED``.
2. **journey evidence pins** — for every row whose ``evidence_status`` is
   ``run``, the committed transcripts under
   `` (wave-19 rows) or
   `` (the wave-20 am3-s21xp row) must
   carry the load-bearing verdict lines (install PASS with board identity +
   readback custody, boot complete, host guards 3/3, installed-state
   fail-closed rcS + census-park). A row may never claim more than its
   transcripts show; a ``planned``/``parked`` row must NOT have matrix/census
   claims (see 4).
3. **remint builder output pins** (integration; skipped when the lane
   scratch is absent) — every lane-remint capsule: MANIFEST board_target ==
   the target board, SHA256SUMS verifies, the MANIFEST.sig verifies against
   the capsule's own embedded key, the uImage header size/data-crc are
   self-consistent, the kernel member is byte-identical to the drop-1
   cohort kernel, and the root cpio's board_target file carries the target
   board id.
4. **matrix/census sync** — install_matrix.tsv rows move ONLY as far as
   evidence: run rows carry host_rootfs_window experimental + sysupgrade
   experimental; not-run rows keep their prior route columns; gaps.tsv rows
   over run targets carry the dated re-adjudication note (RA-2026-10-16 for
   the wave-19 fifteen, RA-2026-10-17 for the wave-20 am3-s21xp leg) and
   sit at class c, while rows over not-run targets keep class b.

Hermetic sections (1,2,4) run anywhere; section 3 skips without scratch.

Run standalone (from DCENT_OS_Antminer):

    python3 scripts/test_am3_route_program.py
    python3 -m pytest -q scripts/test_am3_route_program.py

License: GPL-3.0 (DCENT_OS).
Fund: https://d-central.tech/fund/
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

import pytest

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DCENTOS_DIR = os.path.normpath(os.path.join(SCRIPT_DIR, ".."))
REPO_ROOT = os.path.normpath(os.path.join(DCENTOS_DIR, "..", ".."))
EVID_WAVE19 = Path(REPO_ROOT) / "docs" / "dev" / "2026-10-16-aml-route"
EVID_WAVE20 = Path(REPO_ROOT) / "docs" / "dev" / "2026-10-17-aml-geometry"
TARGETS_TSV = (Path(DCENTOS_DIR) / "emu-twin" / "qemu" / "aml"
               / "am3_route_targets.tsv")
SCRATCH = Path(DCENTOS_DIR) / "emu-twin" / "qemu" / "scratch-aml"
INSTALL_MATRIX = Path(DCENTOS_DIR) / "docs" / "architecture" / "install_matrix.tsv"
GAPS_TSV = Path(REPO_ROOT) / "docs" / "dev" / "2026-10-15-compat-parity" / "gaps.tsv"

#  aml-geometry (2026-10-17): the boards whose real-geometry verdict
# this lane pinned to PARKED-SEALED-STOCK (sealed first-party AML records,
# no live unit, class inference below the bar).
WAVE20_PARKED_BOARDS = {
    "am3-s19jproa", "am3-s19jxp", "am3-s19xp", "am3-t21", "am3-s21xp",
}
# The wave-20 journey row banks its transcripts in its own evidence dir.
WAVE20_EVIDENCE_BOARDS = {"am3-s21xp"}

# The drop-1 cohort kernel member (byte-identical across all nine real
# capsules; measured wave-19 lane start, pinned here).
DROP1_KERNEL_SHA256 = "d5013ac9f545df3b0792ea2cd8902b51e323bbb6f73ff0fea17bbee9f6157fe6"

TARGET_COLUMNS = [
    "board_target", "capsule_source", "base_board", "journey_stages",
    "console_port", "geometry_real", "evidence_status",
]
CAPSULE_SOURCES = {"real-drop1", "lane-remint"}
EVIDENCE_STATUSES = {"planned", "run", "parked"}


def _rows():
    rows = []
    header = "\t".join(TARGET_COLUMNS)
    for line in TARGETS_TSV.read_text().splitlines():
        if not line.strip() or line.startswith("#") or line == header:
            continue
        fields = line.split("\t")
        assert len(fields) == len(TARGET_COLUMNS), f"bad table row: {line!r}"
        rows.append(dict(zip(TARGET_COLUMNS, fields)))
    return rows


def _matrix_rows():
    with open(INSTALL_MATRIX, newline="", encoding="utf-8") as fh:
        return {r["board_target"]: r for r in csv.DictReader(fh, delimiter="\t")}


def _gaps_rows():
    with open(GAPS_TSV, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh, delimiter="\t"))


def _evidence(board: str, name: str) -> str:
    evid = EVID_WAVE20 if board in WAVE20_EVIDENCE_BOARDS else EVID_WAVE19
    path = evid / name
    assert path.exists(), f"journey evidence {name} is missing"
    return path.read_text(errors="replace")


def _skip(msg: str) -> None:
    """Scratch-dependent skip that is safe under BOTH runners: pytest marks
    the test skipped; the native runner prints the SKIP line and passes
    (pytest.skip outside pytest raises Skipped and crashed the native
    runner whenever the lane scratch was absent — fixed by the wave-20
    nopic-capsule lane, 2026-10-17, so a fresh tree stays battery-clean)."""
    if os.environ.get("PYTEST_CURRENT_TEST"):
        pytest.skip(msg)
    print(f"SKIP {msg}")


# ── 1. targets-table grammar ───────────────────────────────────────────────

def test_targets_table_grammar():
    rows = _rows()
    assert rows, "targets table is empty"
    boards = [r["board_target"] for r in rows]
    assert len(boards) == len(set(boards)), "duplicate board_target rows"
    matrix = _matrix_rows()
    ports = []
    for r in rows:
        where = r["board_target"]
        assert r["capsule_source"] in CAPSULE_SOURCES, where
        assert r["evidence_status"] in EVIDENCE_STATUSES, where
        assert r["journey_stages"] == "6-stage", (
            f"{where}: the honest wave-19 stage plan is 6-stage (only the "
            f"am3-s19k image carries the mtd4 /data overlay owner)")
        allowed = {"NOT-REGISTERED", "PARKED-SEALED-STOCK"}
        assert r["geometry_real"] in allowed, (
            f"{where}: geometry verdict {r['geometry_real']!r} outside the "
            f"pinned vocabulary; registering a real map is a corpus-evidence "
            f"act, never a table edit")
        assert (r["geometry_real"] == "PARKED-SEALED-STOCK") == (
            where in WAVE20_PARKED_BOARDS), (
            f"{where}: wave-20 parked-verdict set drifted")
        assert where in matrix, f"{where}: not an install_matrix board_target"
        assert r["console_port"].isdigit() and 17360 <= int(r["console_port"]) <= 17379
        ports.append(int(r["console_port"]))
        if r["capsule_source"] == "real-drop1":
            assert r["base_board"] == r["board_target"], where
    assert len(ports) == len(set(ports)), "duplicate console ports"


def test_wave19_targets_are_the_census_amlogic_rows():
    """Every wave-19 target with class-b census rows at lane start is in the
    table; the proven wave-14 legs are NOT (their journeys are banked). The
    wave-20 aml-geometry lane added am3-s21xp (the last unjournaled Amlogic
    census target — its 4 rows were the residual)."""
    rows = {r["board_target"] for r in _rows()}
    expected = {
        "am3-s19-88", "am3-s19-126", "am3-s19jplus", "am3-s19jproa",
        "am3-s19jxp", "am3-s19xp", "am3-s19xp-plus", "amlogic-s21plus",
        "amlogic-s21proplus", "amlogic-s21plusplus", "amlogic-s21xpimm",
        "amlogic-s21imm", "amlogic-s21ehydro", "am3-t21", "am3-s19jpro-aml",
        "am3-s21xp",
    }
    assert rows == expected, f"table drift: {rows ^ expected}"


# ── 2. journey evidence pins ───────────────────────────────────────────────

def _run_rows():
    return [r for r in _rows() if r["evidence_status"] == "run"]


def test_run_rows_have_install_pass_with_board_identity_and_custody():
    for r in _run_rows():
        board = r["board_target"]
        log = _evidence(board, f"evidence-{board}-install.log")
        assert "TWIN-STAGE-INSTALL-RESULT: PASS (verify+write+commit on twin mtd5)" in log
        assert f"MANIFEST board_target={board} live board_target={board}" in log
        assert "readback sha256=" in log
        # readback custody: the sha printed for the readback equals the
        # payload sha printed on the same transcript (parse both lines).
        rb = [l for l in log.splitlines() if "readback sha256=" in l][-1]
        pay = [l for l in log.splitlines() if "(payload " in l][-1]
        rb_sha = rb.split("readback sha256=")[1].split()[0]
        pay_sha = pay.split("(payload")[1].strip(" )\n")
        assert rb_sha == pay_sha, f"{board}: readback/payload custody mismatch"
        # the payload sha equals the capsule root member sha (remint or real)
        cap = SCRATCH / board / f"sysupgrade-{board}" / "root"
        if cap.exists():
            assert rb_sha == hashlib.sha256(cap.read_bytes()).hexdigest(), (
                f"{board}: transcript payload sha != capsule root sha")


def test_run_rows_have_boot_and_guards():
    for r in _run_rows():
        board = r["board_target"]
        boot = _evidence(board, f"evidence-{board}-boot-medium-realinit.log")
        assert "Boot complete" in boot
        guards = _evidence(board, f"evidence-{board}-host-guards.txt")
        for verdict in ("GUARD exact-six-map: PASS",
                        "GUARD flag-EB-exclusive: PASS",
                        "GUARD mtd5-covers-recovery: PASS"):
            assert verdict in guards, f"{board}: {verdict} missing"


def test_run_rows_have_installed_failclosed_bringup():
    """The installed-state rcS bringup refuses daemon admission on the virt
    guest in one of three honestly-recorded classes:
      real-capsule legs — S37 refuses the missing GPIO437 electrical baseline;
      the am3-s19jpro-aml leg — same S37 refusal, and the daemon itself
        refuses an API-only start ("no initial idle API composition");
      lane-remint legs — S37 refuses the UNSEALED platform:target identity
        (base platform file + re-targeted board_target), and the daemon parks
        management-only ("runtime dispatch contradiction").
    All three carry the common admission-blocked line; none crash-loops."""
    for r in _run_rows():
        board = r["board_target"]
        log = _evidence(board, f"evidence-{board}-installed.log")
        s37 = ("[FAIL] S37board_setup: GPIO437 did not appear after export" in log
               or "[FAIL] S37board_setup: unsealed Amlogic identity" in log)
        assert s37, f"{board}: no S37 fail-closed refusal in installed log"
        assert "dcentrald admission must remain blocked" in log
        parked = ("Serial mining startup gated by config" in log
                  or "Initial idle: save a pool and enable mining" in log
                  or "no initial idle API composition" in log
                  or "parking management-only before mining hardware" in log)
        assert parked, f"{board}: no census-park probe wording in installed log"


def test_run_rows_have_sigverify_three_legs():
    for r in _run_rows():
        board = r["board_target"]
        main = _evidence(board, f"evidence-{board}-host-sigverify.txt")
        neg = _evidence(board, f"evidence-{board}-host-sigverify-negative.txt")
        # production pin REFUSED (dev-key drop — the recorded expectation)
        refused = ("REFUSED" in main or "refused" in main
                   or "production-pin refusal recorded" in main)
        assert refused, f"{board}: production-pin refusal not recorded"
        # embedded-key leg verified against the capsule's own key
        assert "VERIFIED" in main, f"{board}: embedded-key leg missing"
        assert "REFUSED" in neg or "SIGNATURE INVALID" in neg, (
            f"{board}: tamper negative did not refuse")


def test_not_run_rows_claim_no_evidence():
    for r in _rows():
        if r["evidence_status"] == "run":
            continue
        board = r["board_target"]
        evid = EVID_WAVE20 if board in WAVE20_EVIDENCE_BOARDS else EVID_WAVE19
        assert not (evid / f"evidence-{board}-install.log").exists(), (
            f"{board}: evidence present but row says {r['evidence_status']}")


# ── 3. remint builder outputs (integration; needs lane scratch) ────────────

def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_remint_capsules_pin_to_their_board():
    remints = [r for r in _rows() if r["capsule_source"] == "lane-remint"]
    if not any((SCRATCH / r["board_target"] / f"sysupgrade-{r['board_target']}")
               .is_dir() for r in remints):
        _skip("lane scratch remints absent (run build_am3_route_capsule.py)")
        return
    for r in remints:
        board, base = r["board_target"], r["base_board"]
        cap = SCRATCH / board / f"sysupgrade-{board}"
        if not cap.is_dir():
            continue
        manifest = json.loads((cap / "MANIFEST.json").read_text())
        assert manifest["board"] == board
        assert manifest["board_target"] == board
        assert manifest["payloads"]["rootfs"]["sha256"] == _sha(cap / "root")
        assert manifest["payloads"]["rootfs"]["size"] == (cap / "root").stat().st_size
        assert (cap / "REMINT-PROVENANCE.json").exists()
        prov = json.loads((cap / "REMINT-PROVENANCE.json").read_text())
        assert prov["base_board"] == base
        assert prov["remint_root_sha256"] == _sha(cap / "root")
        # kernel member: byte-identical drop-1 cohort kernel
        assert _sha(cap / "kernel") == DROP1_KERNEL_SHA256
        # SHA256SUMS verifies inside a copy (read-only capsule dirs)
        with tempfile.TemporaryDirectory() as td:
            link = Path(td) / "cap"
            link.symlink_to(cap.resolve())
            out = subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=link,
                                 capture_output=True, text=True)
            assert out.returncode == 0, f"{board}: SHA256SUMS verify failed"
        # MANIFEST.sig verifies against the capsule's own embedded key
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        raw_pub = (cap / "release_ed25519.pub").read_bytes()
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
        key = load_pem_public_key(raw_pub)
        assert isinstance(key, Ed25519PublicKey)
        key.verify((cap / "MANIFEST.sig").read_bytes(),
                   (cap / "MANIFEST.json").read_bytes())
        # uImage header self-consistency (size + data crc)
        root = (cap / "root").read_bytes()
        magic, hcrc, tstamp, size, load, ep, dcrc = struct.unpack(">7I", root[:28])
        assert magic == 0x27051956
        assert size == len(root) - 64
        assert dcrc == (zlib.crc32(root[64:]) & 0xFFFFFFFF)
        # the twin initrd cpio carries the target board_target
        import gzip as gz
        cpio = gz.decompress((SCRATCH / board / "root.cpio.gz").read_bytes())
        marker = f"etc/dcentos/board_target\0".encode()
        idx = cpio.index(marker)
        # newc header: magic(6) + 13 x 8-hex fields; filesize is field 6
        # (header offsets 54..62), name starts at header_start+110.
        fsize = int(cpio[idx - 110 + 54:idx - 110 + 62], 16)
        data_off = idx + len(marker) + ((4 - ((110 + len(marker)) % 4)) % 4)
        assert cpio[data_off:data_off + fsize] == f"{board}\n".encode()


def test_real_drop1_targets_use_unmodified_cohort_capsules():
    for r in _rows():
        if r["capsule_source"] != "real-drop1":
            continue
        board = r["board_target"]
        cap = SCRATCH / board / f"sysupgrade-{board}"
        if not cap.is_dir():
            continue
        assert not (cap / "REMINT-PROVENANCE.json").exists(), (
            f"{board}: real-drop1 leg must not carry a remint provenance")


# ── 4. matrix/census sync (rows move only as far as evidence) ─────────────

PROMOTED_0110_AML_7MTD = {"am3-s19jpro-aml", "am3-s19jproa"}
PROMOTED_0110_AML_6MTD = {"am3-s19jxp", "am3-s19xp", "am3-t21", "am3-s21xp"}


def test_install_matrix_moves_only_for_run_rows():
    """Verify matrix alignment for every wave-19/20 Amlogic row:
    - 0.11.0 promoted 7-MTD UBIFS targets (`am3-s19jpro-aml`, `am3-s19jproa`)
      use `redundant_slots` / `host_driven_7mtd_nvdata_ubifs` at `public_beta`.
    - 0.11.0 promoted 6-MTD targets (`am3-s19jxp`, `am3-s19xp`, `am3-t21`,
      `am3-s21xp`) use `single_slot` / `host_rootfs_window` at `public_beta`.
    - Uncaptured Amlogic rows keep first-install closed (`public_beta_install=0`,
      `install_authorization` in denied/lab_only)."""
    matrix = _matrix_rows()
    for r in _rows():
        board = r["board_target"]
        row = matrix[board]
        if board in PROMOTED_0110_AML_7MTD:
            assert row["artifact_kind"] == "sysupgrade", board
            assert row["artifact_maturity"] == "experimental", board
            assert row["storage_topology"] == "redundant_slots", board
            assert row["update_mechanism"] == "host_nvdata_ubifs", board
            assert row["update_maturity"] == "experimental", board
            assert row["install_authorization"] == "public_beta", board
            assert row["public_beta_install"] == "1", board
        elif board in PROMOTED_0110_AML_6MTD:
            assert row["artifact_kind"] == "sysupgrade", board
            assert row["artifact_maturity"] == "experimental", board
            assert row["storage_topology"] == "single_slot", board
            assert row["update_mechanism"] == "host_rootfs_window", board
            assert row["update_maturity"] == "experimental", board
            assert row["install_authorization"] == "public_beta", board
            assert row["public_beta_install"] == "1", board
        elif r["evidence_status"] == "run":
            assert row["artifact_kind"] == "sysupgrade", board
            assert row["artifact_maturity"] == "experimental", board
            # Uncaptured/untraced-GPIO437 rows keep first-install closed.
            assert row["public_beta_install"] == "0", board
            assert row["install_authorization"] in ("denied", "lab_only"), board
            if row["storage_topology"] == "single_slot":
                assert row["update_mechanism"] == "host_rootfs_window", board
                assert row["update_maturity"] == "experimental", board
            else:
                assert row["storage_topology"] == "unknown", board
                assert row["update_mechanism"] == "none", (
                    f"{board}: unknown-geometry row must not claim an "
                    f"admitted storage writer")
                assert row["update_maturity"] == "not_implemented", board
        else:
            assert row["update_maturity"] == "not_implemented", (
                f"{board}: matrix row moved without run evidence")


def test_census_rows_re_adjudicated_only_for_run_targets():
    gaps = _gaps_rows()
    for row in gaps:
        bt = row["board_target"]
        if bt not in {r["board_target"] for r in _rows()}:
            continue
        ran = any(r["board_target"] == bt and r["evidence_status"] == "run"
                  for r in _rows())
        if ran:
            assert row["class"] == "c", (
                f"G-row {row['gap_id']} ({bt}): run target must sit at class c")
            expected_note = ("RA-2026-10-17:" if bt in WAVE20_EVIDENCE_BOARDS
                             else "RA-2026-10-16:")
            assert expected_note in row["notes"], (
                f"G-row {row['gap_id']} ({bt}): missing dated re-adjudication "
                f"note ({expected_note})")
        else:
            assert row["class"] == "b", (
                f"G-row {row['gap_id']} ({bt}): not-run target flipped from b")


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

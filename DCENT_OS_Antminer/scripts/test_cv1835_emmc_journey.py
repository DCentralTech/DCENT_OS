#!/usr/bin/env python3
"""Wave-19 cv1835-emmc containment-journey pinning suite.

Pins the banked evidence of the first end-to-end CV1835 eMMC route journey
(, lane prod-ready/cv1835-emmc-20261016):

* the REAL safe_sysupgrade_cv_emmc.sh in the working tree is still the
  fail-closed containment stub (byte pin + live refusal);
* the twin transcripts prove six/six invocation classes refusing rc=78 with
  the exact three-line message, on a twin whose eMMC carries the held
  7-partition GPT topology (live LBA parity) and the observed all-zero
  marker selector state;
* zero mutation: host-side whole-image custody identical across BOTH boots
  and the in-guest window baselines equal post-refusal;
* the host guard suites re-ran green and the REAL transaction module
  refuses to mint install authority for this board family;
* the per-model evidence-only capsule cv1835-u3s19xph passed all five
  capsule-rail gates, with the held-LBA image refusals banked verbatim;
* the honest ledger: install_matrix.tsv cv1835 rows did NOT move (denied /
  not_implemented) and the gaps.tsv wave-19 RA stamps are present.

Hermetic and read-only apart from executing the refusal script itself in a
temporary directory. No QEMU, no network, no hardware.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
DCENTOS_DIR = SCRIPT_DIR.parent
REPO = DCENTOS_DIR.parents[1]

EVID = REPO / ""
EVID_FILES = {
    "anchors": EVID / "evidence/evidence-0-host-anchors.txt",
    "synthesis": EVID / "evidence/evidence-0b-emmc-synthesis.json",
    "bringup_log": EVID / "evidence/evidence-1-twin-bringup.log",
    "bringup_driver": EVID / "evidence/evidence-1-twin-bringup.driver.txt.hostside",
    "refusals_log": EVID / "evidence/evidence-2-twin-refusals.log",
    "refusals_driver": EVID / "evidence/evidence-2-twin-refusals.driver.txt.hostside",
    "guards": EVID / "evidence/evidence-5-host-guards.txt",
    "capsule": EVID / "evidence/evidence-6-capsule.txt",
    "verdict": EVID / "evidence/VERDICT.txt",
    "report": EVID / "CV1835-EMMC.md",
}

UPDATER = DCENTOS_DIR / "scripts/safe_sysupgrade_cv_emmc.sh"
UPDATER_SHA256 = (
    "4050016e9501b8bfddf9043d6f628645d3a5b05b3b430e7fdddad901d25dfcc5"
)
PRISTINE_IMAGE_SHA256 = (
    "4b7b90f6852751cc0eedba94fb6fb57b885fbad7a5f4a6e4c7753b54936695ab"
)
CAPSULE_SHA256 = (
    "73bc75399a865f65e04b287320d8a79154fb45c26733db6da5239e5ef0a560f1"
)
MARKER_WINDOW_SHA256 = hashlib.sha256(b"\x00" * (2048 * 512)).hexdigest()

RC_STAMPS = ("NOARG-RC=78", "HELP-RC=78", "AUTHARGV-RC=78", "EXEC-RC=78",
             "ENV-RC=78", "ENVI-RC=78")

# The pinned held topology (mirror of cv1835_emmc_install_transaction).
PINNED_TOPOLOGY = (
    ("kernel", 8192, 32768),
    ("marker", 40960, 2048),
    ("minerfs", 43008, 65536),
    ("sig", 108544, 4096),
    ("config", 112640, 17824),
    ("miner", 130464, 17824),
    ("nvdata", 148288, 2097152),
)

GAPS_TSV = REPO / ""
INSTALL_MATRIX_TSV = DCENTOS_DIR / "docs/architecture/install_matrix.tsv"
RAIL_DIR = DCENTOS_DIR / "emu-twin/qemu/cv"


class Cv1835EmmcJourneyPins(unittest.TestCase):
    def test_evidence_tree_complete(self) -> None:
        for name, path in EVID_FILES.items():
            with self.subTest(file=name):
                self.assertTrue(path.is_file(), f"missing evidence: {path}")
                self.assertGreater(path.stat().st_size, 0, name)

    def test_working_tree_script_is_the_pinned_stub(self) -> None:
        digest = hashlib.sha256(UPDATER.read_bytes()).hexdigest()
        self.assertEqual(digest, UPDATER_SHA256,
                         "safe_sysupgrade_cv_emmc.sh drifted from the "
                         "journey-evidenced bytes")

    def test_working_tree_script_refuses_live(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cv1835-pin-") as tmp:
            env = {"PATH": ""}
            result = subprocess.run(
                ["/bin/sh", str(UPDATER), "--help", "ignored"],
                capture_output=True, text=True, env=env, cwd=tmp, timeout=30,
            )
        self.assertEqual(result.returncode, 78)
        self.assertIn("CV1835 persistent update refused: NOT IMPLEMENTED",
                      result.stderr)
        self.assertIn("BuiltInVolatile/mutation-denied", result.stderr)
        self.assertIn("LBA 40960 (0xa000), 2048 sectors", result.stderr)

    def test_six_invocation_classes_refused_in_twin(self) -> None:
        log = EVID_FILES["refusals_log"].read_text(encoding="utf-8", errors="replace")
        for stamp in RC_STAMPS:
            self.assertIn(stamp, log, f"missing refusal verdict {stamp}")
        # The exact three-line refusal fired once per class (6 classes).
        self.assertEqual(
            log.count("CV1835 persistent update refused: NOT IMPLEMENTED"), 6,
            "the refusal banner must appear once per invocation class",
        )
        self.assertEqual(
            log.count("BuiltInVolatile/mutation-denied"), 6,
        )
        # The staged script in the twin is byte-identical to the repo one.
        self.assertIn(UPDATER_SHA256, log)

    def test_zero_mutation_across_both_boots(self) -> None:
        for leg in ("bringup_driver", "refusals_driver"):
            text = EVID_FILES[leg].read_text(encoding="utf-8")
            with self.subTest(leg=leg):
                self.assertIn("ZERO-MUTATION (host-side whole-image custody): PASS",
                              text)
                self.assertEqual(
                    text.count(PRISTINE_IMAGE_SHA256), 2,
                    "pre- and post-boot whole-image hashes must both be the "
                    "pristine digest",
                )

    def test_twin_partition_map_matches_pinned_topology(self) -> None:
        log = EVID_FILES["bringup_log"].read_text(encoding="utf-8", errors="replace")
        for name, start, size in PINNED_TOPOLOGY:
            self.assertRegex(
                log, rf"/sys/block/vda/vda\d+ start={start} size={size}",
                f"live LBA map missing pinned window {name}",
            )

    def test_marker_window_observed_all_zero(self) -> None:
        log = EVID_FILES["bringup_log"].read_text(encoding="utf-8", errors="replace")
        self.assertIn(MARKER_WINDOW_SHA256, log,
                      "marker window digest is not the all-zero 1 MiB state")
        # And it stays all-zero after the refusals.
        log2 = EVID_FILES["refusals_log"].read_text(encoding="utf-8", errors="replace")
        self.assertIn(MARKER_WINDOW_SHA256, log2)

    def test_in_guest_window_baselines_stable(self) -> None:
        """The four window-baseline digests (kernel/minerfs/nvdata heads +
        GPT-34) read in-guest must be identical before and after the
        refusals. Pin the standalone digest LINES, not the banners — the tty
        echo wraps long phrases at unpredictable columns."""
        win_re = re.compile(r"^([0-9a-f]{64})  -$", re.M)
        bring = EVID_FILES["bringup_log"].read_text(encoding="utf-8", errors="replace")
        refuse = EVID_FILES["refusals_log"].read_text(encoding="utf-8", errors="replace")
        pre = [d for d in win_re.findall(bring) if d != MARKER_WINDOW_SHA256]
        post = [d for d in win_re.findall(refuse) if d != MARKER_WINDOW_SHA256]
        self.assertEqual(len(pre), 4, "bringup must bank exactly four window digests")
        self.assertEqual(post, pre,
                         "post-refusal window hashes drifted from baselines")

    def test_host_guards_green(self) -> None:
        text = EVID_FILES["guards"].read_text(encoding="utf-8")
        self.assertIn("CV1835 brick-vector retirement tests: 62 passed, 0 failed", text)
        self.assertIn("Ran 8 tests", text)
        self.assertIn(
            "AUTHORITY-REFUSAL (cv1835-u3s19xph): "
            "board_target 'cv1835-u3s19xph' is not a CV1835 target", text)
        self.assertIn("install_authorization='denied'", text)
        self.assertIn("ERROR: CV1835 overlay plan denied: not_implemented", text)

    def test_capsule_evidence_all_gates_and_refusals(self) -> None:
        text = EVID_FILES["capsule"].read_text(encoding="utf-8")
        self.assertIn("REAL-LBA MINT REFUSED (full twin image (3.7 GB)): ContainerError", text)
        self.assertIn(
            "REAL-LBA MINT REFUSED (twin head extent (128 MiB)): GeometryError", text)
        for gate in ("g1_container", "g2_manifest", "g3_geometry",
                     "g4_signature", "g5_honesty"):
            self.assertIn(f'"{gate}": "pass"', text)
        self.assertIn(CAPSULE_SHA256, text)
        self.assertIn("BYTE-IDENTICAL: True", text)
        self.assertIn("no install authority (not-yet)", text)

    def test_anchor_census_discloses_unheld_bytes(self) -> None:
        text = EVID_FILES["anchors"].read_text(encoding="utf-8")
        self.assertIn(UPDATER_SHA256, text)
        self.assertIn("e335909efcdf7e2385fbd61b559513313d845cfe7c4ad4d9c96a7e9ae891f235", text)
        self.assertIn("cc2894e19c8b0d5756bd0e2d8714b8dd9d56855a9e38c4e19ffb340b47a0c53b", text)
        self.assertIn("bd5c89e26fb7f86c23db0536f9a919668f8d6f654bcd435709fa92a1fc1daa9d", text)
        self.assertIn("CONFIRMED NOT-HELD", text,
                      "the 874efb83 anchor FIP must stay disclosed as not byte-held")

    def test_synthesis_report_pins_topology_and_digest(self) -> None:
        report = json.loads(EVID_FILES["synthesis"].read_text(encoding="utf-8"))
        self.assertEqual(report["sha256"], PRISTINE_IMAGE_SHA256)
        self.assertEqual(report["total_lbas"], 7_400_000)
        observed = [(w["name"], w["start_lba"], w["size_lbas"])
                    for w in report["windows"]]
        self.assertEqual(observed, list(PINNED_TOPOLOGY))

    def test_install_matrix_rows_did_not_move(self) -> None:
        """The honesty tripwire: raw eMMC content-selector remains evidence-only;
        promoted CV1835 SKUs ride ONLY the reversible /nvdata + p3 overlay lane,
        never raw eMMC/FIP/p1."""
        rows = [line.split("\t") for line in
                INSTALL_MATRIX_TSV.read_text(encoding="utf-8").splitlines()[1:]]
        cv = {r[0]: r for r in rows if r[0].startswith("cv1835-")}
        promoted = {"cv1835-s19jpro", "cv1835-s19kpro", "cv1835-s19xp",
                    "cv1835-s19jxp", "cv1835-t21", "cv1835-s21plus-hydro"}
        gated = {"cv1835-u3s19xph", "cv1835-u3s19xpplush"}
        self.assertEqual(set(cv), promoted | gated)
        for target in promoted:
            row = cv[target]
            with self.subTest(board=target):
                self.assertEqual(row[3], "cv1835_nvdata_overlay")
                self.assertEqual(row[5], "public_beta", "install_authorization")
                self.assertNotEqual(row[3], "emmc_content_selector_evidence_only")
        for target in gated:
            row = cv[target]
            with self.subTest(board=target):
                self.assertEqual(row[4], "not_implemented", "update_maturity")
                self.assertEqual(row[5], "denied", "install_authorization")
                self.assertEqual(row[7], "none", "artifact_kind")
                self.assertEqual(row[8], "not_implemented", "artifact_maturity")
                self.assertEqual(row[3], "emmc_content_selector_evidence_only")

    def test_gaps_rows_carry_wave19_stamps(self) -> None:
        text = GAPS_TSV.read_text(encoding="utf-8")
        g156 = next(line for line in text.splitlines() if line.startswith("G-156\t"))
        self.assertIn("wave-19 cv1835-emmc", g156)
        self.assertIn("", g156)
        self.assertIn("row stays b honestly", g156)
        g083 = next(line for line in text.splitlines() if line.startswith("G-083\t"))
        self.assertIn("wave-19", g083)

    def test_twin_rail_files_exist_and_scratch_ignored(self) -> None:
        for name in ("make_emmc_cv.py", "make_initrd_cv.sh", "cv_session.py",
                     "run_cv_journey.sh"):
            path = RAIL_DIR / name
            self.assertTrue(path.is_file(), f"missing rail file {path}")
            self.assertTrue(os.access(path, os.X_OK), f"{name} not executable")
        result = subprocess.run(
            ["git", "check-ignore", "-q",
             str(DCENTOS_DIR / "emu-twin/qemu/scratch-cv/x")],
            cwd=REPO, capture_output=True,
        )
        self.assertEqual(result.returncode, 0,
                         "twin scratch must stay gitignored (never committed)")

    def test_verdict_file_states_the_honest_ceiling(self) -> None:
        text = EVID_FILES["verdict"].read_text(encoding="utf-8")
        self.assertIn("containment journey PASS", text)
        self.assertIn("NO install capability claimed", text)
        self.assertIn("install_matrix row does NOT move", text)
        self.assertIn("PARKED", text)
        self.assertIn("N/A by design", text)


if __name__ == "__main__":
    unittest.main()

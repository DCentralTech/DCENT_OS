#!/usr/bin/env python3
"""Integrity gate for the public safety/security whitepaper (lane P4).

The whitepaper (`docs/whitepaper/SAFETY_SECURITY_ARCHITECTURE.md`) claims
that every safety/security mechanism is enforced by code that exists in this
repository, with every claim carrying a backticked in-repo path. This test
makes that claim machine-checked:

1. every backticked token that looks like an in-repo path resolves to an
   existing file (with mirror-style `dcentrald/...` paths mapped under
   `DCENT_OS_Antminer/` for citation parity with the public mirror docs);
2. the fund link (hard rule: every DCENT_ open-source surface carries
   https://d-central.tech/fund/) is present;
3. the honesty caveats are pinned: the third-party-audit / SOC 2 posture is
   a roadmap-not-claim, the disclosure policy + security.txt are DRAFT for
   operator sign-off, and the signing-key caveat (TRANSITIONAL development
   beta key) is stated;
4. the sixteen-invariant table is complete — exactly rows 1..16, each with
   at least one enforcing citation.

Tier: blocking (fast, hermetic: path resolution + text assertions only; no
build, no network, no fixtures).

Run directly or via pytest:

    python3 tools/whitepaper/test_whitepaper_integrity.py
"""
from __future__ import annotations

import pathlib
import re
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[4]
WHITEPAPER = REPO_ROOT / "docs" / "whitepaper" / "SAFETY_SECURITY_ARCHITECTURE.md"
FUND_URL = "https://d-central.tech/fund/"
INVARIANT_ROW = re.compile(r"^\|\s*(\d+)\s*\|", re.MULTILINE)
PATH_LIKE = re.compile(r"^[A-Za-z0-9_.][A-Za-z0-9_./-]*$")
# Backticked spans in the markdown body.
BACKTICKED = re.compile(r"`([^`\n]+)`")
# Extensions that mark a backticked token as a file path worth resolving.
PATH_SUFFIXES = (
    ".rs", ".py", ".sh", ".md", ".toml", ".json", ".txt", ".yml", ".yaml",
    ".conf",
)


def cited_paths(text: str) -> list[str]:
    """Every backticked token that looks like an in-repo path."""
    paths: list[str] = []
    for token in BACKTICKED.findall(text):
        # Strip trailing sentence punctuation only (a leading dot can start
        # a real path like `.github/...`).
        token = token.strip().rstrip(".,;:()")
        if "/" not in token:
            continue
        if not PATH_LIKE.match(token):
            continue
        if not token.endswith(PATH_SUFFIXES):
            continue
        paths.append(token)
    return paths


def resolve(repo_root: pathlib.Path, cited: str) -> pathlib.Path | None:
    """Resolve one citation, with the public-mirror `dcentrald/` mapping."""
    candidate = repo_root / cited
    if candidate.exists():
        return candidate
    if cited.startswith("dcentrald/"):
        mapped = repo_root / "projects" / "dcentos" / cited
        if mapped.exists():
            return mapped
    return None


class WhitepaperIntegrity(unittest.TestCase):
    def setUp(self):
        self.assertTrue(WHITEPAPER.is_file(), f"missing whitepaper: {WHITEPAPER}")
        self.text = WHITEPAPER.read_text(encoding="utf-8")

    def test_every_cited_in_repo_path_exists(self):
        paths = cited_paths(self.text)
        self.assertGreater(
            len(paths), 40,
            "suspiciously few citations extracted — the parser or the "
            "whitepaper lost its citation fence",
        )
        missing = [
            cited
            for cited in paths
            if resolve(REPO_ROOT, cited) is None
        ]
        self.assertEqual(
            missing, [],
            "whitepaper cites paths that do not exist in this repository "
            "(a claim outlived its evidence)",
        )

    def test_fund_link_present(self):
        self.assertIn(FUND_URL, self.text, "fund link (hard rule) missing")

    def test_third_party_audit_is_roadmap_not_claim(self):
        self.assertIn("SOC 2", self.text)
        self.assertIn("roadmap", self.text.lower())
        self.assertIn("AUDIT_PREP_CHECKLIST.md", self.text)
        self.assertNotIn("SOC 2 certified", self.text)
        self.assertNotIn("SOC2 certified", self.text)

    def test_disclosure_policy_and_security_txt_marked_draft(self):
        self.assertIn("DRAFT", self.text)
        self.assertIn("security.txt", self.text)
        self.assertIn("OPERATOR", self.text)

    def test_transitional_signing_key_caveat_present(self):
        self.assertIn("TRANSITIONAL", self.text)
        self.assertIn("KEY_CEREMONY_RUNBOOK.md", self.text)

    def test_sixteen_invariant_table_complete(self):
        rows = [int(match) for match in INVARIANT_ROW.findall(self.text)]
        self.assertEqual(
            rows, list(range(1, 17)),
            f"invariant table must number exactly 1..16, got {rows}",
        )
        # Every row must carry at least one resolving citation.
        for line in self.text.splitlines():
            match = re.match(r"^\|\s*(\d+)\s*\|", line)
            if not match:
                continue
            row_paths = cited_paths(line)
            self.assertTrue(
                row_paths,
                f"invariant row {match.group(1)} cites no in-repo path: {line[:120]}",
            )
            for cited in row_paths:
                self.assertIsNotNone(
                    resolve(REPO_ROOT, cited),
                    f"invariant row {match.group(1)} cites missing path {cited}",
                )

    def test_no_egress_gate_and_staged_security_txt_cited(self):
        # The whitepaper's §4/§9 claims point at this lane's own artifacts;
        # if they are moved or renamed the citations must move with them.
        for cited in (
            "DCENT_OS_Antminer/scripts/test_no_egress_default_posture.py",
            "DCENT_OS_Antminer/scripts/test_no_egress_default_posture.sh",
            "DCENT_OS_Antminer/docs/security-posture/security.txt",
        ):
            self.assertIn(cited, self.text)
            self.assertTrue(
                (REPO_ROOT / cited).exists(), f"cited artifact missing: {cited}"
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)

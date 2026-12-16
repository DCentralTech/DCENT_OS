#!/usr/bin/env python3
"""Consistency gate for the staged RFC 9116 `security.txt` bytes (lane P4).

`DCENT_OS_Antminer/docs/security-posture/security.txt` is the staged,
not-yet-deployed `security.txt` for `https://d-central.tech/.well-known/security.txt`.
Its field lines are proposed in
`DCENT_OS_Antminer/docs/security-posture/SECURITY.md` §3 inside a fenced
block. This test fails when the two diverge, so the staged bytes can never
drift from the operator-reviewed policy text, and fails when the staged
`Expires` date has passed (an expired security.txt is worse than none —
renewal is the annual operator task named in SECURITY.md §3).

Tier: blocking (fast, hermetic: text parsing only).

Run directly or via pytest:

    python3 tools/whitepaper/test_security_txt_staged.py
"""
from __future__ import annotations

import datetime as dt
import pathlib
import re
import unittest

SECURITY_TXT = (
    pathlib.Path(__file__).resolve().parents[2]
    / "docs" / "security-posture" / "security.txt"
)
SECURITY_MD = (
    pathlib.Path(__file__).resolve().parents[2]
    / "docs" / "security-posture" / "SECURITY.md"
)
FIELD = re.compile(r"^(Contact|Expires|Preferred-Languages|Canonical|Policy|"
                   r"Acknowledgments|Encryption|Hiring|No-Security-Contact):")
FENCED = re.compile(r"```text\n(.*?)```", re.S)
EXPIRES_VALUE = re.compile(r"^Expires:\s*(.+)$", re.M)
# RFC 9116 §2.5 dates: YYYY-MM-DDThh:mm:ssTZ (optionally :ss fractional).
EXPIRES_DATE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?([+-]\d{2}:\d{2}|Z)$"
)


def field_lines(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines()
            if FIELD.match(line.strip())]


class StagedSecurityTxt(unittest.TestCase):
    def setUp(self):
        self.assertTrue(SECURITY_TXT.is_file(), f"missing staged file: {SECURITY_TXT}")
        self.assertTrue(SECURITY_MD.is_file(), f"missing policy doc: {SECURITY_MD}")
        self.staged = SECURITY_TXT.read_text(encoding="utf-8")
        self.policy = SECURITY_MD.read_text(encoding="utf-8")

    def test_staged_bytes_match_policy_block(self):
        blocks = FENCED.findall(self.policy)
        proposed = [field_lines(block) for block in blocks]
        self.assertTrue(
            any(proposed), "SECURITY.md §3 carries no field lines to pin against"
        )
        staged = field_lines(self.staged)
        self.assertIn(
            staged, proposed,
            "staged security.txt field lines diverge from the SECURITY.md §3 "
            "proposed block — re-stage the bytes or update the policy",
        )

    def test_staged_file_is_rfc9116_shaped(self):
        # Every non-comment, non-blank line is a recognized field.
        for line in self.staged.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            self.assertTrue(
                FIELD.match(stripped),
                f"unrecognized security.txt line (not a comment, not an "
                f"RFC 9116 field): {line!r}",
            )
        self.assertIn("Contact: mailto:", self.staged,
                      "Contact field must carry a mailto URI")

    def test_staged_expires_is_in_the_future(self):
        match = EXPIRES_VALUE.search(self.staged)
        self.assertIsNotNone(match, "staged security.txt has no Expires field")
        date_match = EXPIRES_DATE.match(match.group(1).strip())
        self.assertIsNotNone(
            date_match,
            f"Expires value is not an RFC 9116 date: {match.group(1)!r}",
        )
        year, month, day, hour, minute, second, zone = date_match.groups()
        offset = dt.timedelta(0)
        if zone != "Z":
            sign = 1 if zone[0] == "+" else -1
            zh, zm = int(zone[1:3]), int(zone[4:6])
            offset = sign * dt.timedelta(hours=zh, minutes=zm)
        expires_utc = (
            dt.datetime(int(year), int(month), int(day), int(hour), int(minute),
                        int(second), tzinfo=dt.timezone.utc)
            - offset
        )
        self.assertGreater(
            expires_utc, dt.datetime.now(dt.timezone.utc),
            "staged security.txt Expires date has passed — renewal is the "
            "annual operator task (SECURITY.md §3); an expired security.txt "
            "is worse than none",
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)

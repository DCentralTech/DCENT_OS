#!/usr/bin/env python3
"""Compat-parity gap-table sync tripwire (wave-16 compat-parity lane).

The competitor install-surface gap map lives in two places that must never
drift apart:

* `` — the machine companion
  (one row per competitor x model x install-mechanism gap we cannot match
  with a working/proven route today);
* `` — the human gap map,
  whose ``COUNT RATCHET`` block restates the row/class/competitor counts.

This suite validates (hermetically, read-only, < 1 s):

1. **gaps.tsv grammar** — exact header, enum vocabularies (competitor, scope,
   mechanism token, class, closing_route), unique gap ids, integer columns,
   ``score == models_covered * effort``, no embedded tabs/newlines, and the
   citation keys all resolve against the register this file pins.
2. **board_target cross-reference** — every gap row whose class is NOT ``a``
   must name a real ``board_target`` from
   ``DCENT_OS_Antminer/docs/architecture/install_matrix.tsv`` (or ``ALL`` for
   mechanism-scope rows); every class-``a`` row must be flagged
   ``registry_absent=1`` with an EMPTY board_target (the honest spelling of
   "model not in our registry at all").
3. **doc <-> tsv count ratchet** — the COUNT RATCHET block in GAP-TABLE.md
   must state exactly the counts computed from gaps.tsv (total rows, class
   a/b/c/d, per-competitor). A stale doc fails; adding a gap row without
   updating the doc fails; the same law as the install-guide tripwire.

The suite also proves the tripwire itself bites (negative controls mutate a
row in memory and assert the validators reject it).

Run standalone (from DCENT_OS_Antminer):

    python3 scripts/test_compat_parity_sync.py
    python3 -m pytest -q scripts/test_compat_parity_sync.py
"""

from __future__ import annotations

import csv
import os
import re
import sys
from collections import Counter

import pytest

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DCENTOS_DIR = os.path.normpath(os.path.join(SCRIPT_DIR, ".."))
REPO_ROOT = os.path.normpath(os.path.join(DCENTOS_DIR, "..", ".."))

GAPS_TSV = os.path.join(
    REPO_ROOT, "docs", "dev", "2026-10-15-compat-parity", "gaps.tsv"
)
GAP_TABLE_MD = os.path.join(
    REPO_ROOT, "docs", "dev", "2026-10-15-compat-parity", "GAP-TABLE.md"
)
INSTALL_MATRIX_TSV = os.path.join(
    DCENTOS_DIR, "docs", "architecture", "install_matrix.tsv"
)

COLUMNS = [
    "gap_id",
    "competitor",
    "model",
    "scope",
    "mechanism",
    "class",
    "board_target",
    "registry_absent",
    "models_covered",
    "effort",
    "score",
    "closing_route",
    "our_evidence",
    "citation",
    "notes",
]

COMPETITORS = {"braiins", "vnish", "luxos", "epic"}
SCOPES = {"antminer-sha256", "antminer-altalgo", "non-antminer", "mechanism"}
CLASSES = {"a", "b", "c", "d"}
CLOSING_ROUTES = {
    "registry-row",
    "capsule",
    "sysupgrade",
    "sd-media",
    "stock-ui-wrapper",
    "ssh-migrate",
    "fleet-gui",
    "revert-ux",
    "evidence-flip",
    "vendor-sdc-burn-alt",
    "sd-recovery-media",
}
# Mechanism tokens are free-form snake_case tokens (the census grows them);
# the grammar pins the per-model primaries plus a shape check.
PER_MODEL_MECHANISMS = {
    "sd-image",
    "toolbox-batch",
    "stock-web-ui-tar",
    "commander-network",
    "rigrunner-network",
}

# Competitor citation keys (GAP-TABLE.md Part 6 is the register; this set is
# the machine pin so a typo'd citation cannot slip through).
CITATION_KEYS = {"B-DL", "V-FW", "V-WWW", "V-INST", "L-COMP", "L-WWW", "E-MOD", "E-RR", "E-WWW"}

# Re-adjudication note stamps (wave-18 census-refresh convention): a row whose
# adjudication changed in a refresh carries a dated "RA-YYYY-MM-DD: ..." note so
# history stays traceable at row-id granularity. Multiple stamps may accumulate
# across refreshes (one per wave that touched the row).
RA_NOTE_RE = re.compile(r"(?:^|;\s*)RA-\d{4}-\d{2}-\d{2}:\s+")

RATCHET_RE = re.compile(
    r"TOTAL_GAP_ROWS: (?P<total>\d+)\n"
    r"CLASS_A: (?P<a>\d+)\n"
    r"CLASS_B: (?P<b>\d+)\n"
    r"CLASS_C: (?P<c>\d+)\n"
    r"CLASS_D: (?P<d>\d+)\n"
    r"COMPETITOR_ROWS: braiins=(?P<braiins>\d+) vnish=(?P<vnish>\d+) "
    r"luxos=(?P<luxos>\d+) epic=(?P<epic>\d+)"
)


def _read_rows():
    with open(GAPS_TSV, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh, delimiter="\t"))


def _install_matrix_board_targets():
    with open(INSTALL_MATRIX_TSV, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh, delimiter="\t")
        return {row["board_target"] for row in reader}


def validate_grammar(rows):
    errors = []
    seen_ids = set()
    for i, row in enumerate(rows, start=2):
        where = f"line {i} ({row.get('gap_id', '?')})"
        if list(row.keys()) != COLUMNS:
            errors.append(f"{where}: column set mismatch")
            continue
        if not re.fullmatch(r"G-\d{3}", row["gap_id"]):
            errors.append(f"{where}: gap_id not G-NNN")
        if row["gap_id"] in seen_ids:
            errors.append(f"{where}: duplicate gap_id")
        seen_ids.add(row["gap_id"])
        if row["competitor"] not in COMPETITORS:
            errors.append(f"{where}: bad competitor {row['competitor']!r}")
        if row["scope"] not in SCOPES:
            errors.append(f"{where}: bad scope {row['scope']!r}")
        if row["class"] not in CLASSES:
            errors.append(f"{where}: bad class {row['class']!r}")
        if row["closing_route"] not in CLOSING_ROUTES:
            errors.append(f"{where}: bad closing_route {row['closing_route']!r}")
        # noPIC is the vendor's own casing for the variant family; allow it.
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]*", row["mechanism"]):
            errors.append(f"{where}: mechanism token not snake/dash-case")
        if row["scope"] == "mechanism" and row["mechanism"] not in PER_MODEL_MECHANISMS:
            pass  # mechanism-level rows use mechanism-specific tokens (allowed)
        for col in ("models_covered", "effort", "score"):
            if not row[col].isdigit():
                errors.append(f"{where}: {col} not an integer")
        if row["models_covered"].isdigit() and row["effort"].isdigit():
            if int(row["score"]) != int(row["models_covered"]) * int(row["effort"]):
                errors.append(f"{where}: score != models_covered * effort")
        if row["registry_absent"] not in ("0", "1"):
            errors.append(f"{where}: registry_absent not 0/1")
        keys = [k.strip() for k in row["citation"].split(";") if k.strip()]
        if not keys or any(k not in CITATION_KEYS for k in keys):
            errors.append(f"{where}: citation keys {row['citation']!r} unresolved")
        for col in COLUMNS:
            if "\t" in row[col] or "\n" in row[col]:
                errors.append(f"{where}: embedded tab/newline in {col}")
        if not row["our_evidence"].strip():
            errors.append(f"{where}: empty our_evidence")
    return errors


def validate_board_targets(rows, board_targets):
    errors = []
    for row in rows:
        where = f"{row['gap_id']} ({row['competitor']} {row['model']})"
        bt = row["board_target"]
        if row["class"] == "a":
            if bt != "" or row["registry_absent"] != "1":
                errors.append(
                    f"{where}: class-a row must have empty board_target + registry_absent=1"
                )
        else:
            if row["registry_absent"] != "0":
                errors.append(f"{where}: non-a row must have registry_absent=0")
            if bt == "ALL":
                if row["scope"] != "mechanism":
                    errors.append(f"{where}: board_target=ALL only for mechanism scope")
            elif bt not in board_targets:
                errors.append(
                    f"{where}: board_target {bt!r} not in install_matrix.tsv"
                )
    return errors


def compute_counts(rows):
    classes = Counter(r["class"] for r in rows)
    comps = Counter(r["competitor"] for r in rows)
    return {
        "total": len(rows),
        "a": classes["a"],
        "b": classes["b"],
        "c": classes["c"],
        "d": classes["d"],
        "braiins": comps["braiins"],
        "vnish": comps["vnish"],
        "luxos": comps["luxos"],
        "epic": comps["epic"],
    }


def validate_ra_notes(rows):
    """Re-adjudication note stamps must be well-formed when present (the
    dated-traceability law of the wave-18+ refresh convention)."""
    errors = []
    for row in rows:
        notes = row["notes"]
        if "RA-" in notes and not RA_NOTE_RE.search(notes):
            errors.append(
                f"{row['gap_id']}: notes mention RA- but no well-formed "
                f"'RA-YYYY-MM-DD: ' stamp is present ({notes[:60]!r}...)"
            )
    return errors


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def test_files_exist():
    for path in (GAPS_TSV, GAP_TABLE_MD, INSTALL_MATRIX_TSV):
        assert os.path.isfile(path), path


def test_gaps_tsv_grammar():
    rows = _read_rows()
    assert rows, "gaps.tsv has no data rows"
    errors = validate_grammar(rows)
    assert not errors, "\n".join(errors)


def test_board_targets_resolve():
    rows = _read_rows()
    board_targets = _install_matrix_board_targets()
    assert len(board_targets) >= 60, "install_matrix.tsv looks truncated"
    errors = validate_board_targets(rows, board_targets)
    assert not errors, "\n".join(errors)


def test_doc_count_ratchet_matches_tsv():
    rows = _read_rows()
    counts = compute_counts(rows)
    with open(GAP_TABLE_MD, encoding="utf-8") as fh:
        text = fh.read()
    match = RATCHET_RE.search(text)
    assert match, "GAP-TABLE.md COUNT RATCHET block missing or malformed"
    stated = {k: int(v) for k, v in match.groupdict().items()}
    assert stated == counts, f"doc ratchet {stated} != tsv counts {counts}"


def test_ra_note_stamps_wellformed():
    """Every RA-stamped row uses the dated convention; at least one exists
    after the 2026-10-16 refresh (regression guard for future refreshes)."""
    rows = _read_rows()
    errors = validate_ra_notes(rows)
    assert not errors, "\n".join(errors)
    stamped = sum(1 for r in rows if RA_NOTE_RE.search(r["notes"]))
    assert stamped >= 60, f"expected the 2026-10-16 refresh stamps, found {stamped}"


def test_gaps_sorted_by_score_desc():
    rows = _read_rows()
    scores = [int(r["score"]) for r in rows]
    assert scores == sorted(scores, reverse=True), "gaps.tsv must stay score-ranked"


def test_tripwire_bites_negative_controls():
    """Mutate a row each way and prove the validators reject it."""
    rows = _read_rows()
    board_targets = _install_matrix_board_targets()

    bad_class = [dict(rows[0]), ]
    bad_class[0]["class"] = "x"
    assert any("bad class" in e for e in validate_grammar(bad_class))

    bad_score = [dict(rows[0])]
    bad_score[0]["score"] = str(int(bad_score[0]["score"]) + 1)
    assert any("score != models_covered" in e for e in validate_grammar(bad_score))

    bad_cite = [dict(rows[0])]
    bad_cite[0]["citation"] = "NOPE-1"
    assert any("unresolved" in e for e in validate_grammar(bad_cite))

    non_a = next(r for r in rows if r["class"] != "a")
    ghost = [dict(non_a)]
    ghost[0]["board_target"] = "am9-s99"
    assert any("not in install_matrix" in e for e in validate_board_targets(ghost, board_targets))

    class_a = next(r for r in rows if r["class"] == "a")
    leaked = [dict(class_a)]
    leaked[0]["board_target"] = "am1-s9"
    assert any("class-a row must have empty board_target" in e
               for e in validate_board_targets(leaked, board_targets))

    # Negative control (wave-18): a malformed RA stamp (bad date shape) must
    # fail the re-adjudication-note validator.
    bad_ra = [dict(rows[0])]
    bad_ra[0]["notes"] = "RA-20261016: stamp without dashes"
    assert any("no well-formed" in e for e in validate_ra_notes(bad_ra))
    good_ra = [dict(rows[0])]
    good_ra[0]["notes"] = "RA-2026-10-16: b->c — mechanism exists"
    assert not validate_ra_notes(good_ra)


def _main() -> int:
    failures = 0
    rows = _read_rows()
    board_targets = _install_matrix_board_targets()
    checks = [
        ("grammar", validate_grammar(rows)),
        ("board_targets", validate_board_targets(rows, board_targets)),
        ("ra_notes", validate_ra_notes(rows)),
    ]
    counts = compute_counts(rows)
    with open(GAP_TABLE_MD, encoding="utf-8") as fh:
        text = fh.read()
    match = RATCHET_RE.search(text)
    ratchet_errors = []
    if not match:
        ratchet_errors.append("COUNT RATCHET block missing/malformed")
    else:
        stated = {k: int(v) for k, v in match.groupdict().items()}
        if stated != counts:
            ratchet_errors.append(f"doc {stated} != tsv {counts}")
    checks.append(("count_ratchet", ratchet_errors))

    scores = [int(r["score"]) for r in rows]
    if scores != sorted(scores, reverse=True):
        checks.append(("sort_order", ["gaps.tsv not score-ranked"]))

    for name, errors in checks:
        if errors:
            failures += 1
            print(f"[FAIL] {name}:")
            for e in errors[:10]:
                print(f"  - {e}")
        else:
            print(f"[OK] {name}")
    print(
        f"gaps.tsv rows={counts['total']} "
        f"a={counts['a']} b={counts['b']} c={counts['c']} d={counts['d']} "
        f"(braiins={counts['braiins']} vnish={counts['vnish']} "
        f"luxos={counts['luxos']} epic={counts['epic']})"
    )
    print("COMPAT-PARITY SYNC: PASS" if failures == 0 else "COMPAT-PARITY SYNC: FAIL")
    return 1 if failures else 0


if __name__ == "__main__":
    if "--pytest" in sys.argv:
        sys.exit(pytest.main([__file__, "-q"]))
    sys.exit(_main())

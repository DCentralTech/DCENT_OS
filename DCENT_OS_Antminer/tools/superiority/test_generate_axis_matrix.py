#!/usr/bin/env python3
"""Pinned integrity tests for the superiority axis matrix.

Run (one file per process per the toolbox rule):

    python3 -m pytest DCENT_OS_Antminer/tools/superiority/test_generate_axis_matrix.py -q

What is pinned (the lane's two hard requirements, plus the honesty rules):

  1. every matrix cell (10 axes x 4 competitors) carries at least one
     citation, and all citations resolve to declared sources;
  2. every axis appears for all four competitors (grid completeness);
  3. classifications come from the exact 4-word vocabulary;
  4. BEHIND / NOT-ESTABLISHED cells name a gap-closer with an opener class;
  5. single-source advisory citations stay UNVERIFIED-marked;
  6. the rendered markdown round-trips: regenerate == committed companion
     (the H7 law: generated-not-hand-claimed);
  7. tamper tests - removing a citation, dropping a competitor cell, and
     renaming a classification each FAIL the checker (the gate is real).

Fund / support DCENT_: https://d-central.tech/fund/
"""

from __future__ import annotations

import copy
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import generate_axis_matrix as gen  # noqa: E402

SOURCE = gen.DEFAULT_SOURCE
COMPANION = gen.DEFAULT_OUT
COMPETITORS = {"braiinsos", "vnish", "luxos", "epic_umcos"}


def _data() -> dict:
    return gen.load(SOURCE)


def test_grid_completeness_every_axis_every_competitor():
    data = _data()
    assert len(data["axes"]) == 10, "must be the 10 axes of PLAN section 1"
    assert [a["id"] for a in data["axes"]] == list(range(1, 11))
    for axis in data["axes"]:
        cells = axis["cells"]
        missing = COMPETITORS - set(cells)
        assert not missing, f"axis {axis['id']} missing cells: {missing}"
        assert set(cells) == COMPETITORS, f"axis {axis['id']} unexpected competitors"


def test_every_cell_cited_and_resolvable():
    data = _data()
    srcs = set(data["sources"])
    checked = 0
    for axis in data["axes"]:
        for comp, cell in axis["cells"].items():
            cites = cell.get("citations") or []
            assert cites, f"axis {axis['id']}/{comp}: no citation"
            for c in cites:
                assert c in srcs, f"axis {axis['id']}/{comp}: unresolved {c}"
            assert cell.get("justification"), f"axis {axis['id']}/{comp}: no justification"
            checked += 1
    assert checked == 40, f"expected 40 cells, checked {checked}"


def test_classification_vocabulary_exact():
    allowed = {"LEAD", "PARITY", "BEHIND", "NOT-ESTABLISHED"}
    data = _data()
    for axis in data["axes"]:
        for comp, cell in axis["cells"].items():
            assert cell["classification"] in allowed, (
                f"axis {axis['id']}/{comp}: {cell['classification']!r}")


def test_gap_closers_on_every_behind_or_not_established_cell():
    data = _data()
    openers = {"desk", "operator-gated", "desk+operator", "desk+operator-gated",
               "operator-gated+desk", "none"}
    count = 0
    for axis in data["axes"]:
        for comp, cell in axis["cells"].items():
            if cell["classification"] in {"BEHIND", "NOT-ESTABLISHED"}:
                gc = cell.get("gap_closer") or {}
                assert gc.get("text"), f"axis {axis['id']}/{comp}: no gap-closer text"
                assert gc.get("kind") in openers, (
                    f"axis {axis['id']}/{comp}: bad opener kind {gc.get('kind')!r}")
                count += 1
    assert count >= 15, f"expected the honest matrix to carry >=15 gap cells, got {count}"


def test_single_source_advisory_findings_stay_unverified():
    data = _data()
    for axis in data["axes"]:
        for comp, cell in axis["cells"].items():
            if any(c in gen.SINGLE_SOURCE_IDS for c in cell.get("citations", [])):
                assert "UNVERIFIED" in cell["justification"], (
                    f"axis {axis['id']}/{comp}: VNish advisory cited without UNVERIFIED")


def test_checker_green_on_committed_source():
    errors = gen.check(_data())
    assert errors == [], f"committed source must pass its own checker: {errors}"


def test_render_matches_committed_companion():
    text = gen.render(_data())
    committed = COMPANION.read_text(encoding="utf-8")
    assert text == committed, (
        "committed companion is stale - regenerate with "
        "python3 DCENT_OS_Antminer/tools/superiority/generate_axis_matrix.py")


def test_tamper_removing_a_citation_fails_the_checker():
    data = copy.deepcopy(_data())
    data["axes"][0]["cells"]["braiinsos"]["citations"] = []
    assert any("no citations" in e for e in gen.check(data))


def test_tamper_dropping_a_competitor_cell_fails_the_checker():
    data = copy.deepcopy(_data())
    del data["axes"][4]["cells"]["vnish"]
    assert any("cell MISSING" in e for e in gen.check(data))


def test_tamper_invented_classification_fails_the_checker():
    data = copy.deepcopy(_data())
    data["axes"][5]["cells"]["luxos"]["classification"] = "DOMINANT"
    assert any("vocabulary" in e for e in gen.check(data))


def test_generated_copy_never_uses_the_banned_word_outside_the_rule_quote():
    text = gen.render(_data())
    for line in text.splitlines():
        if gen.BANNED_WORD in line:
            assert "verdict rule" in line.lower(), (
                f"banned word escaped the quote: {line!r}")

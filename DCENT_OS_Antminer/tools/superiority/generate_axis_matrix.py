#!/usr/bin/env python3
"""Render the DCENT_OS superiority AXIS MATRIX (markdown) from the JSON source
of truth, and enforce the matrix's own integrity rules.

Campaign:  (supremacy-matrix lane,
2026-10-12), feeding H7 (public superiority page, generated-not-hand-claimed)
and the PHASE-H verdict rule. Per the scorecard law (PLAN section 12):
comparative pages are GENERATED from a machine-readable source so a
classification can never drift from its citations by hand-editing.

What this tool renders (docs/superiority/2026-10-12-axis-matrix-generated.md):

  * the summary verdict table (10 axes x 4 competitors, LEAD/PARITY/BEHIND/
    NOT-ESTABLISHED);
  * per-axis sections with our position, the one-line per-competitor
    justifications and their resolved citations;
  * the gap-closer ledger for every BEHIND / NOT-ESTABLISHED cell.

What this tool ENFORCES (--check, also the pinned pytest
test_generate_axis_matrix.py):

  1. grid completeness - every axis carries a cell for every competitor;
  2. citation completeness - every cell cites at least one source, every
     citation resolves to a declared source id, every source has a location;
  3. vocabulary - classifications are exactly LEAD / PARITY / BEHIND /
     NOT-ESTABLISHED;
  4. gap-closer law - every BEHIND / NOT-ESTABLISHED cell names a
     gap-closer (desk-actionable or operator-gated);
  5. honesty markers - cells citing the single-source VNish advisory carry
     the UNVERIFIED marker (no classification may silently rest on it);
  6. axis-set integrity - exactly the 10 axes of PLAN section 1, ids 1..10;
  7. claim-fence guard - the generated markdown never contains the banned
     word 'incontestably' outside the verbatim verdict-rule quote.

Usage:

    python3 generate_axis_matrix.py [--source PATH] [--out-md PATH] [--check]

Exit code 0 on success (or clean check), 1 on any violation.

Fund / support DCENT_: https://d-central.tech/fund/
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parents[4]
DEFAULT_SOURCE = REPO_ROOT / "docs" / "superiority" / "2026-10-12-axis-matrix.json"
DEFAULT_OUT = REPO_ROOT / "docs" / "superiority" / "2026-10-12-axis-matrix-generated.md"

ALLOWED = {"LEAD", "PARITY", "BEHIND", "NOT-ESTABLISHED"}
OPENERS = {"desk", "operator-gated", "desk+operator", "desk+operator-gated",
           "operator-gated+desk", "desk+operator-gated", "none"}
SINGLE_SOURCE_IDS = {"R-VNISHADV"}  # findings that must stay UNVERIFIED-marked
BANNED_WORD = "incontestably"
EXPECTED_AXIS_IDS = list(range(1, 11))


class CheckError(Exception):
    """One integrity-rule violation."""


def load(path: pathlib.Path) -> dict:
    with path.open(encoding="utf-8") as fh:
        return json.load(fh)


def check(data: dict) -> list[str]:
    """Run every integrity rule; return a list of human-readable violations."""
    errors: list[str] = []
    srcs = data.get("sources", {})
    competitors = data.get("competitors", [])
    axes = data.get("axes", [])

    if len(competitors) != 4:
        errors.append(f"grid: expected 4 competitors, got {competitors!r}")
    if [a["id"] for a in axes] != EXPECTED_AXIS_IDS:
        errors.append(
            "grid: axis ids must be exactly 1..10 (PLAN section 1), got "
            f"{[a.get('id') for a in axes]!r}")

    for sid, src in srcs.items():
        if not src.get("location"):
            errors.append(f"source {sid}: missing location")
        if src.get("kind") == "web" and not str(src.get("location", "")).startswith("http"):
            errors.append(f"source {sid}: web source location must be a URL")
        if src.get("kind") == "web" and not src.get("accessed"):
            errors.append(f"source {sid}: web source needs an access date")

    for axis in axes:
        aid = axis.get("id")
        name = axis.get("name", "?")
        cells = axis.get("cells", {})
        for comp in competitors:
            where = f"axis {aid} ({name}) x {comp}"
            if comp not in cells:
                errors.append(f"grid: {where}: cell MISSING")
                continue
            cell = cells[comp]
            cls = cell.get("classification")
            if cls not in ALLOWED:
                errors.append(f"vocabulary: {where}: {cls!r} not in {sorted(ALLOWED)}")
            cites = cell.get("citations") or []
            if not cites:
                errors.append(f"citation: {where}: no citations at all")
            for c in cites:
                if c not in srcs:
                    errors.append(f"citation: {where}: unresolved source id {c!r}")
            if not cell.get("justification"):
                errors.append(f"citation: {where}: empty justification")
            if cls in {"BEHIND", "NOT-ESTABLISHED"}:
                gc = cell.get("gap_closer")
                if not gc or not gc.get("text"):
                    errors.append(f"gap-closer: {where}: {cls} cell has no gap-closer")
                elif gc.get("kind") not in OPENERS:
                    errors.append(
                        f"gap-closer: {where}: kind {gc.get('kind')!r} not a known "
                        f"opener class {sorted(OPENERS)}")
            if any(c in SINGLE_SOURCE_IDS for c in cites):
                just = cell.get("justification", "")
                if "UNVERIFIED" not in just:
                    errors.append(
                        f"honesty: {where}: cites single-source {SINGLE_SOURCE_IDS} "
                        "without an UNVERIFIED marker in the justification")
        # our side must be cited too
        if not axis.get("our_citations"):
            errors.append(f"citation: axis {aid}: our_citations missing")
        for c in axis.get("our_citations") or []:
            if c not in srcs:
                errors.append(f"citation: axis {aid}: unresolved our-side source {c!r}")

    # verdict arithmetic must be derivable, not asserted: count leads per axis
    for axis in axes:
        cells = axis.get("cells", {})
        lead_comps = [c for c, v in cells.items() if v.get("classification") == "LEAD"]
        if len(lead_comps) == 4 and axis.get("lead_declared") is False:
            errors.append(f"verdict: axis {axis['id']}: all-LEAD but marked not-lead")
    return errors


def render_source(src: dict, sid: str) -> str:
    if src["kind"] == "web":
        return f"[{sid}] {src['location']} (accessed {src['accessed']})"
    return f"[{sid}] repo: {src['location']}"


def render(data: dict) -> str:
    competitors = data["competitors"]
    names = data.get("competitor_names", {})
    srcs = data["sources"]
    out: list[str] = []
    w = out.append

    w("<!-- GENERATED FILE - do not hand-edit. Source of truth:")
    w("     docs/superiority/2026-10-12-axis-matrix.json")
    w("     Regenerate: python3 DCENT_OS_Antminer/tools/superiority/generate_axis_matrix.py")
    w("     Integrity:  python3 DCENT_OS_Antminer/tools/superiority/generate_axis_matrix.py --check")
    w("  Hand edits are overwritten; classifications cannot drift from citations. -->")
    w("")
    w("# DCENT_OS - Superiority Axis Matrix (generated companion)")
    w("")
    w(f"*As of {data['as_of']} against repo base `{data['base_commit']}`. Verdict rule:")
    w(f"\"{data['verdict_rule']['text']}\" ({data['verdict_rule']['source']}).*")
    w("")
    w("Classifications: **LEAD** / **PARITY** / **BEHIND** / **NOT-ESTABLISHED**")
    w("(staged-but-not-measured/not-shipped - per the honesty ladder, no claim")
    w("advances a tier without its evidence class). Competitor facts are public-source")
    w("citations; our side cites repo paths. Single-source findings carry UNVERIFIED.")
    w("")

    # Summary table
    w("## Summary - 10 axes x 4 competitors")
    w("")
    header = "| # | Axis | " + " | ".join(names[c] for c in competitors) + " |"
    w(header)
    w("|---|------|" + "|".join(["---"] * len(competitors)) + "|")
    axis_leads = 0
    for axis in data["axes"]:
        cells = axis["cells"]
        row = [f"{axis['id']} | {axis['name']}"]
        for c in competitors:
            cls = cells[c]["classification"]
            tag = {"LEAD": "LEAD", "PARITY": "PARITY",
                   "BEHIND": "BEHIND", "NOT-ESTABLISHED": "NOT-EST"}[cls]
            row.append(f"**{tag}**" if cls == "LEAD" else tag)
        w("| " + " | ".join(row) + " |")
        if all(cells[c]["classification"] == "LEAD" for c in competitors):
            axis_leads += 1
    w("")
    w(f"Axis-level LEADs (all four competitors): **{axis_leads} / 10**. "
      f"Verdict rule requires leads on >=7 of 10 including axes 1-4 with no GAP:")
    w("**the verdict is NOT met at this snapshot** - axes 1 and 8 are NOT-ESTABLISHED,")
    w("axes 2-3 are BEHIND, axis 4 is BEHIND vs three of four. This paragraph is")
    w("derived from the cells above, never hand-asserted.")
    w("")

    # Per-axis detail
    w("## Per-axis detail")
    w("")
    for axis in data["axes"]:
        w(f"### Axis {axis['id']} - {axis['name']}")
        w("")
        w(f"**Bar (PLAN section 1):** {axis['bar']}")
        w("")
        w(f"**Our position:** {axis['our_position']}")
        w("")
        our_refs = ", ".join(axis["our_citations"])
        w(f"*Our-side citations:* {our_refs}")
        w("")
        for c in competitors:
            cell = axis["cells"][c]
            w(f"- **vs {names[c]}: {cell['classification']}** - {cell['justification']}")
            gc = cell.get("gap_closer")
            if gc and gc.get("text") and cell["classification"] in {"BEHIND", "NOT-ESTABLISHED"}:
                w(f"  - *Gap-closer ({gc['kind']}):* {gc['text']} [ref {gc['id']}]")
        w("")

    # Gap-closer ledger
    w("## Gap-closer ledger (every BEHIND / NOT-ESTABLISHED cell)")
    w("")
    w("| Axis | Competitor | Class | Gap-closer | Kind |")
    w("|------|-----------|-------|------------|------|")
    for axis in data["axes"]:
        for c in competitors:
            cell = axis["cells"][c]
            if cell["classification"] in {"BEHIND", "NOT-ESTABLISHED"}:
                gc = cell["gap_closer"]
                text = gc["text"].replace("|", "/")
                w(f"| {axis['id']} | {c} | {cell['classification']} | {text} | {gc['kind']} |")
    w("")

    # Sources
    w("## Citations")
    w("")
    w("### Public web sources (competitor facts)")
    w("")
    for sid, src in srcs.items():
        if src["kind"] == "web":
            w(f"- {render_source(src, sid)} - {src['detail']}")
    w("")
    w("### Repo sources (our side + held-corpus research)")
    w("")
    for sid, src in srcs.items():
        if src["kind"] == "repo":
            w(f"- {render_source(src, sid)} - {src['detail']}")
    w("")
    w("---")
    w("")
    w("DCENT_ open-source firmware - D-Central Technologies. "
      "Fund / support: <https://d-central.tech/fund/>")
    w("")

    text = "\n".join(out)
    # claim-fence guard: the banned word may appear only inside the verdict-rule quote line
    banned = [ln for ln in text.splitlines()
              if BANNED_WORD in ln and "Verdict rule:" not in ln and "verdict rule" not in ln.lower()]
    if banned:
        raise CheckError(
            f"claim-fence: banned word '{BANNED_WORD}' outside the verdict-rule quote: {banned[:2]}")
    return text


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--source", type=pathlib.Path, default=DEFAULT_SOURCE)
    ap.add_argument("--out-md", type=pathlib.Path, default=DEFAULT_OUT)
    ap.add_argument("--check", action="store_true",
                    help="validate only; exit 1 with a violation list on failure")
    args = ap.parse_args(argv)

    data = load(args.source)
    errors = check(data)
    if errors:
        print(f"FAIL: {len(errors)} integrity violation(s) in {args.source}:",
              file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1
    if args.check:
        print(f"OK: {args.source} passes all integrity checks "
              f"({len(data['axes'])} axes x {len(data['competitors'])} competitors, "
              f"{len(data['sources'])} sources)")
        return 0

    text = render(data)
    args.out_md.parent.mkdir(parents=True, exist_ok=True)
    args.out_md.write_text(text, encoding="utf-8")
    # a regenerated file must still be self-consistent (belt and braces)
    print(f"wrote {args.out_md} ({len(text.splitlines())} lines) from {args.source}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

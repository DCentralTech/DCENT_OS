#!/usr/bin/env python3
"""Ledger artifact-integrity tripwire (wave 15, 2026-10-15).

The wave-12/13/14 cherry-pick unions silently dropped parts of lanes while other
parts landed ( §forensics). This
suite is the permanent fix: it pins every ledger-claimed durable artifact listed
in  and fails the commit
battery if any of them disappears or empties.

Checks:
  1. manifest parses; every non-comment line is `path<TAB>claim-source`;
  2. no duplicate paths;
  3. every path exists and is non-empty (file: size > 0; dir: >= 1 entry);
  4. the manifest covers at least the wave-12/13/14 restoration set (hardcoded
     below — the set this lane restored or verified);
  5. SUPERIORITY-MATRIX.md headline counts cannot drift from matrix.json
     (scored_summary AND recomputed per-row verdicts must agree with every
     "N LEAD / N PARITY / N TRAIL / N UNEVIDENCED" occurrence in the doc;
     matrix.json verdicts are never hand-edited — its generator was never
     committed, so the doc is prose-only and must track the JSON).

Run: python3 scripts/test_ledger_artifact_integrity.py   (or pytest -q)
Expected: 4 passed (or exit code 0 standalone).
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
MANIFEST = REPO_ROOT / ""
MATRIX_JSON = REPO_ROOT / ""
MATRIX_DOC = REPO_ROOT / ""

# The wave-12/13/14 restoration set: artifacts that were dropped by the unions
# and restored (ec58cb135 / 57cc4c108 / this lane 341bec96e), plus their anchor
# docs. The manifest may never fall below this coverage.
RESTORATION_SET = [
    "",
    "",
    "",
    "",
    "",
    "",
    "DCENT_OS_Antminer/dcentrald/dcentrald-stratum/tests/sri_stack/docker-compose.yml",
    "DCENT_OS_Antminer/dcentrald/dcentrald-stratum/tests/sri_stack/test_harness_config.py",
    "DCENT_OS_Antminer/dcentrald/dcentrald-stratum/tests/run_sri_interop.sh",
    "DCENT_OS_Antminer/dcentrald/dcentrald-stratum/tests/sri_interop.rs",
    "DCENT_OS_Antminer/docs/CHAIN_OBSERVABILITY.md",
    "DCENT_OS_Antminer/emu-twin/qemu/aml/phram-multi-dev.patch",
    "",
    "",
    "",
    "",
    "",
    "",
]

HEADLINE_RE = re.compile(
    r"\*{0,2}(\d+)\*{0,2}\s*LEAD\*{0,2}\s*/\s*\*{0,2}(\d+)\*{0,2}\s*PARITY\*{0,2}\s*/\s*"
    r"\*{0,2}(\d+)\*{0,2}\s*TRAIL\*{0,2}\s*/\s*\*{0,2}(\d+)\*{0,2}\s*UNEVIDENCED\*{0,2}",
    re.IGNORECASE,
)


def _load_manifest() -> list[tuple[str, str]]:
    if not MANIFEST.is_file():
        raise AssertionError(f"manifest missing: {MANIFEST.relative_to(REPO_ROOT)}")
    entries: list[tuple[str, str]] = []
    for lineno, raw in enumerate(MANIFEST.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "\t" not in line:
            raise AssertionError(
                f"{MANIFEST.relative_to(REPO_ROOT)}:{lineno}: not `path<TAB>claim-source`: {raw!r}"
            )
        path, claim = line.split("\t", 1)
        path, claim = path.strip(), claim.strip()
        if not path or not claim:
            raise AssertionError(
                f"{MANIFEST.relative_to(REPO_ROOT)}:{lineno}: empty path or claim-source"
            )
        entries.append((path, claim))
    if not entries:
        raise AssertionError("manifest has no artifact rows")
    return entries


def test_manifest_has_no_duplicate_paths():
    entries = _load_manifest()
    seen: dict[str, str] = {}
    for path, _ in entries:
        if path in seen:
            raise AssertionError(f"duplicate manifest path: {path}")
        seen[path] = "1"
    assert len(seen) == len(entries)


def test_every_artifact_exists_and_is_non_empty():
    entries = _load_manifest()
    missing, empty = [], []
    for path, claim in entries:
        p = REPO_ROOT / path
        if not p.exists():
            missing.append(f"{path}  (claimed by {claim})")
        elif p.is_file():
            if p.stat().st_size == 0:
                empty.append(path)
        elif p.is_dir():
            if not any(p.iterdir()):
                empty.append(f"{path}/ (dir)")
        else:
            missing.append(f"{path} (not a regular file/dir, claimed by {claim})")
    assert not missing, "ledger artifacts MISSING (silent drop class!):\n  " + "\n  ".join(missing)
    assert not empty, "ledger artifacts EMPTY:\n  " + "\n  ".join(empty)


def test_manifest_covers_restoration_set():
    entries = _load_manifest()
    have = {path for path, _ in entries}
    gaps = [p for p in RESTORATION_SET if p not in have]
    assert not gaps, "manifest no longer covers the wave-12/13/14 restoration set:\n  " + "\n  ".join(gaps)


def test_supremacy_matrix_doc_matches_json():
    """The doc is prose-only (generator never committed); it must track matrix.json.

    matrix.json verdicts are never hand-edited — this check is the one-way
    ratchet that keeps the doc's headline counts pinned to the JSON.
    """
    data = json.loads(MATRIX_JSON.read_text(encoding="utf-8"))
    summary = data["scored_summary"]
    recomputed: dict[str, int] = {}
    for row in data["rows"]:
        for verdict in row["verdicts"].values():
            recomputed[verdict] = recomputed.get(verdict, 0) + 1
    for key in ("LEAD", "PARITY", "TRAIL", "UNEVIDENCED"):
        assert summary[key] == recomputed.get(key, 0), (
            f"matrix.json internal drift: scored_summary {key}={summary[key]} "
            f"but rows recompute {recomputed.get(key, 0)}"
        )
    json_quad = (summary["LEAD"], summary["PARITY"], summary["TRAIL"], summary["UNEVIDENCED"])
    doc = MATRIX_DOC.read_text(encoding="utf-8")
    found = HEADLINE_RE.findall(doc)
    assert found, "SUPERIORITY-MATRIX.md lost its 'N LEAD / N PARITY / N TRAIL / N UNEVIDENCED' headline"
    drifted = []
    for quad in found:
        got = tuple(int(x) for x in quad)
        if got != json_quad:
            drifted.append(f"{quad} != matrix.json {json_quad}")
    assert not drifted, "SUPERIORITY-MATRIX.md headline counts drifted from matrix.json:\n  " + "\n  ".join(drifted)
    # cell-count sanity: 39 metrics x 4 competitors = 156
    assert summary["cells"] == summary["rows"] * len(data["competitors"]) == sum(json_quad), (
        "matrix.json cells/rows/competitors/verdict totals disagree"
    )


def main() -> int:
    tests = [
        test_manifest_has_no_duplicate_paths,
        test_every_artifact_exists_and_is_non_empty,
        test_manifest_covers_restoration_set,
        test_supremacy_matrix_doc_matches_json,
    ]
    failures = 0
    for t in tests:
        try:
            t()
            print(f"PASS {t.__name__}")
        except AssertionError as e:
            failures += 1
            print(f"FAIL {t.__name__}: {e}")
    if failures:
        print(f"{failures} FAILED")
        return 1
    print(f"{len(tests)} passed (pytest collects {len(tests)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())

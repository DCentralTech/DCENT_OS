#!/usr/bin/env python3
"""Feed vs hardware-enablement-matrix divergence gate (C9-F2 enforcement).

A signed channel feed (``beta.json``) advertises exactly one ``install_route``
per board target. The canonical hardware-enablement matrix — exported from
``board_desc.rs`` ``HardwareEnablementPolicy`` rows via ``install_matrix.rs``
into ``docs/architecture/hardware_enablement_matrix.json`` — is the sole
authority for what each board's storage, update and external-media policy
actually admits. Drop-1 shipped 9 rows where the two disagreed (wave-8 R8
plan-input 6): the feed advertised routes the matrix refutes. This module makes
that disagreement a hard, machine-detected failure at the authoritative points:

  1. **Train endgame, pre-signing** — ``release_train.py`` calls
     :func:`assert_reconciled` on the sealed lane results against the canonical
     policy rows before the manifest or feed sees a signing key.
  2. **Feed publish / re-publish** — the operator runs this CLI against the
     hosted feed (or a candidate feed) and the canonical matrix of the feed's
     source tree before and after any (re)placement at the channel base URL
     (drop-2 freeze checklist, rollback step 6.8).
  3. **CI / drift checking** — machine-consumable exit codes and ``--json``.

The route-class contract encoded here is deliberately ONE-DIRECTIONAL: a feed
row may never advertise more than the matrix admits. A matrix row admitting a
capability the feed does not offer is not a divergence (the feed is cumulative
and partial by design); it is the matrix's own honesty surface.

Authorization law (wave-8 C9-F1): the fix for any reported row is an
operator-ratified change on the ADJUDICATED side — either the enablement rows
in ``board_desc.rs`` or the route declarations in ``release_producer.py``.
This tool never decides which side is right; it refuses publication while the
two disagree.

Usage:

    python3 check_feed_matrix_divergence.py --feed beta.json \
        [--matrix docs/architecture/hardware_enablement_matrix.json] [--json]

    python3 check_feed_matrix_divergence.py --manifest MANIFEST_DROP1_*.json

Exit codes: 0 reconciled, 1 divergence (refuse publication), 2 input error.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass
from typing import Dict, Iterable, List, Mapping, Optional, Sequence

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DCENTOS_DIR = os.path.dirname(SCRIPT_DIR)
DEFAULT_MATRIX = os.path.join(
    DCENTOS_DIR, "docs", "architecture", "hardware_enablement_matrix.json"
)

ROUTE_FIRST_INSTALL = "first_install_and_self_update"
ROUTE_SELF_UPDATE = "self_update_only"
ROUTE_SD_TRIAL = "sd_trial_boot_only"
ROUTE_OPERATOR_STAGED = "operator_staged"
ROUTE_PENDING = "pending_adjudication"

KNOWN_ROUTES = (
    ROUTE_FIRST_INSTALL,
    ROUTE_SELF_UPDATE,
    ROUTE_SD_TRIAL,
    ROUTE_OPERATOR_STAGED,
    ROUTE_PENDING,
)

# Matrix field value tokens this contract reasons about (schema 4 exports
# snake_case enum names; keep in sync with dcent-schema/src/hardware.rs).
MEDIA_DENIED = "denied"
MECHANISM_NONE = "none"
STORAGE_UNKNOWN = "unknown"
MEDIA_MATURITY_NOT_IMPLEMENTED = "not_implemented"
MEDIA_MODE_NONE = "none"


class FeedMatrixError(ValueError):
    """Malformed input document (never used for a policy disagreement)."""


class FeedMatrixDivergence(FeedMatrixError):
    """The feed advertises at least one route the canonical matrix refutes.

    Subclasses ValueError so the release train's existing error handling
    (``except (TrainError, ValueError, ...)``) reports it without a crash
    traceback. Publication must not proceed while this is raised.
    """


@dataclass(frozen=True)
class Divergence:
    """One machine-detected feed-vs-matrix disagreement."""

    board_target: str
    route: str
    rule: str
    detail: str

    def line(self) -> str:
        return (
            f"{self.board_target}: route {self.route!r} violates {self.rule} "
            f"({self.detail})"
        )


def _row_problems_first_install(row: Mapping) -> List[str]:
    problems = []
    if row.get("install_authorization") != "public_beta":
        problems.append(
            f"install_authorization={row.get('install_authorization')!r} "
            "is not 'public_beta'"
        )
    if row.get("public_beta_install") is not True:
        problems.append("public_beta_install is not true")
    if row.get("persistent_update_allowed") is not True:
        problems.append("persistent_update_allowed is not true")
    if row.get("update_mechanism") == MECHANISM_NONE:
        problems.append("update_mechanism is 'none'")
    return problems


def _row_problems_self_update(row: Mapping) -> List[str]:
    problems = []
    if row.get("update_mechanism") == MECHANISM_NONE:
        problems.append("update_mechanism is 'none'")
    if row.get("storage_topology") == STORAGE_UNKNOWN:
        problems.append("storage_topology is 'unknown'")
    if row.get("persistent_update_allowed") is not True:
        problems.append("persistent_update_allowed is not true")
    return problems


def _row_problems_operator_staged(row: Mapping) -> List[str]:
    # An operator-staged route must still name a mechanism and a storage
    # topology: the operator stages SOMETHING onto SOMETHING. Drop-1's five
    # amlogic package-only rows advertised staged routes over
    # update_mechanism:none / storage_topology:unknown — the exact defect this
    # gate exists to refuse (R8 rows 21/22/24/26/29).
    problems = []
    if row.get("update_mechanism") == MECHANISM_NONE:
        problems.append("update_mechanism is 'none'")
    if row.get("storage_topology") == STORAGE_UNKNOWN:
        problems.append("storage_topology is 'unknown'")
    return problems


def _row_problems_sd_trial(row: Mapping) -> List[str]:
    # Publishing a native SD-trial image requires the removable-media facet to
    # admit at least a lab-generated boot artifact (the S17/S19 Pro precedent
    # shape: authorization lab_only, maturity artifact_generated, mode
    # boot_only, write allowed). A 'denied' media authorization refutes the
    # publication outright (R8 rows 14/15/17/19).
    problems = []
    if row.get("external_media_authorization") == MEDIA_DENIED:
        problems.append(
            f"external_media_authorization={MEDIA_DENIED!r} refuses the media write"
        )
    if row.get("external_media_write_allowed") is not True:
        problems.append("external_media_write_allowed is not true")
    if row.get("external_media_maturity") == MEDIA_MATURITY_NOT_IMPLEMENTED:
        problems.append("external_media_maturity is 'not_implemented'")
    if row.get("external_media_mode") == MEDIA_MODE_NONE:
        problems.append("external_media_mode is 'none'")
    return problems


# route token -> (rule id, human contract, predicate)
ROUTE_REQUIREMENTS = {
    ROUTE_FIRST_INSTALL: (
        "first_install_requires_public_beta_update_lane",
        "first install + self update requires public_beta install "
        "authorization, persistent update allowed and a non-none mechanism",
        _row_problems_first_install,
    ),
    ROUTE_SELF_UPDATE: (
        "self_update_requires_persistent_mechanism",
        "self update requires a persistent update mechanism, a known storage "
        "topology and persistent_update_allowed",
        _row_problems_self_update,
    ),
    ROUTE_OPERATOR_STAGED: (
        "operator_staged_requires_named_mechanism",
        "operator staging requires a named update mechanism and a known "
        "storage topology",
        _row_problems_operator_staged,
    ),
    ROUTE_SD_TRIAL: (
        "sd_trial_requires_authorized_media",
        "SD trial boot requires an authorized, generated, writable "
        "external-media facet",
        _row_problems_sd_trial,
    ),
}


def load_matrix_document(path: str) -> Dict[str, Mapping]:
    """Read and strictly validate a schema-4 enablement matrix document.

    Mirrors release_train.load_toolbox_policy's fail-closed parsing (exact top
    keys, schema 4, nonempty, unique exact board targets) so this gate can
    never be silenced by a quietly reshaped matrix.
    """
    try:
        with open(path, encoding="utf-8") as handle:
            document = json.load(handle)
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise FeedMatrixError(f"cannot read enablement matrix {path}: {error}") from error
    if (not isinstance(document, dict) or set(document) != {"schema", "targets"}
            or type(document["schema"]) is not int or document["schema"] != 4
            or not isinstance(document["targets"], list) or not document["targets"]):
        raise FeedMatrixError(f"{path} is not a nonempty schema-4 enablement matrix")
    rows: Dict[str, Mapping] = {}
    for row in document["targets"]:
        if not isinstance(row, dict):
            raise FeedMatrixError(f"{path}: matrix row is not an object")
        target = row.get("board_target")
        if not isinstance(target, str) or not target or target != target.strip():
            raise FeedMatrixError(f"{path}: matrix row lacks exact board_target")
        if target in rows:
            raise FeedMatrixError(f"{path}: duplicate matrix target {target}")
        rows[target] = row
    return rows


def feed_targets_from_document(document: object, *, source: str = "feed") -> List[Dict]:
    """Extract (board_target, install_route) rows from a feed-shaped document.

    Accepts the signed channel envelope (``{"payload": "<json>", ...}``), a
    bare channel payload, or a drop manifest (``targets[].install_route``).
    Returns plain dicts; unknown extra fields are ignored so the gate tracks
    the route contract, not the whole feed schema (dcent-schema owns that).
    """
    if isinstance(document, dict) and isinstance(document.get("payload"), str):
        try:
            document = json.loads(document["payload"])
        except json.JSONDecodeError as error:
            raise FeedMatrixError(f"{source}: envelope payload is not JSON: {error}") from error
    if not isinstance(document, dict) or not isinstance(document.get("targets"), list):
        raise FeedMatrixError(f"{source}: no targets list found")
    rows: List[Dict] = []
    for row in document["targets"]:
        if not isinstance(row, dict):
            raise FeedMatrixError(f"{source}: target row is not an object")
        board = row.get("board_target")
        route = row.get("install_route")
        if not isinstance(board, str) or not board:
            raise FeedMatrixError(f"{source}: target row lacks board_target")
        if not isinstance(route, str) or not route:
            raise FeedMatrixError(f"{source}: target {board} lacks install_route")
        rows.append({"board_target": board, "install_route": route})
    if not rows:
        raise FeedMatrixError(f"{source}: targets list is empty")
    return rows


def divergences(feed_rows: Sequence[Mapping], matrix_rows: Mapping[str, Mapping]) -> List[Divergence]:
    """Compare advertised routes against admitted policy, row by row.

    Pure function over plain data: the train endgame passes sealed results and
    already-loaded policy rows; the CLI passes parsed documents. Structural
    failures (missing matrix row, duplicate feed target, unknown or
    unadjudicated route token) are divergences too — silence is not consent.
    """
    findings: List[Divergence] = []
    seen: Dict[str, str] = {}
    for row in feed_rows:
        board = row["board_target"]
        route = row["install_route"]
        if board in seen:
            findings.append(Divergence(
                board, route, "feed_target_unique",
                f"board advertised twice ({seen[board]} and {route})"))
            continue
        seen[board] = route
        policy = matrix_rows.get(board)
        if policy is None:
            findings.append(Divergence(
                board, route, "matrix_row_exists",
                "no enablement-matrix row for advertised board"))
            continue
        if route == ROUTE_PENDING:
            findings.append(Divergence(
                board, route, "route_adjudicated",
                "pending_adjudication route advertised in a publishable feed"))
            continue
        requirement = ROUTE_REQUIREMENTS.get(route)
        if requirement is None:
            findings.append(Divergence(
                board, route, "route_token_known",
                "install_route token is not part of the route contract"))
            continue
        rule, _contract, predicate = requirement
        for problem in predicate(policy):
            findings.append(Divergence(board, route, rule, problem))
    return findings


def assert_reconciled(feed_rows: Sequence[Mapping], matrix_rows: Mapping[str, Mapping],
                      *, context: str = "feed publication") -> None:
    """Refuse publication while any advertised route is refuted by policy."""
    findings = divergences(feed_rows, matrix_rows)
    if findings:
        listed = "; ".join(finding.line() for finding in findings)
        raise FeedMatrixDivergence(
            f"{context}: {len(findings)} feed-vs-matrix divergence(s) — "
            f"resolve (operator adjudication: board_desc.rs enablement rows or "
            f"release_producer.py route declarations) before signing/publishing: {listed}"
        )


def _load_feed(path: str) -> List[Dict]:
    try:
        with open(path, encoding="utf-8") as handle:
            document = json.load(handle)
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise FeedMatrixError(f"cannot read feed document {path}: {error}") from error
    return feed_targets_from_document(document, source=path)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Refuse feed publication when advertised install routes "
                    "diverge from the canonical hardware-enablement matrix.")
    feed = parser.add_mutually_exclusive_group(required=True)
    feed.add_argument("--feed", help="signed channel feed (beta.json envelope or bare payload)")
    feed.add_argument("--manifest", help="release-train drop manifest (targets[].install_route)")
    parser.add_argument("--matrix", default=DEFAULT_MATRIX,
                        help="canonical hardware_enablement_matrix.json "
                             "(default: the tree's docs/architecture copy)")
    parser.add_argument("--json", action="store_true",
                        help="print structured findings instead of human lines")
    args = parser.parse_args(argv)

    source = args.feed or args.manifest
    try:
        rows = _load_feed(source)
        matrix = load_matrix_document(args.matrix)
        findings = divergences(rows, matrix)
    except FeedMatrixError as error:
        print(f"INPUT ERROR: {error}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps({
            "feed": os.path.abspath(source),
            "matrix": os.path.abspath(args.matrix),
            "targets": len(rows),
            "divergence_count": len(findings),
            "divergences": [finding.__dict__ for finding in findings],
        }, indent=2, sort_keys=True))
    else:
        for finding in findings:
            print(f"DIVERGENCE {finding.line()}")
        verdict = "RECONCILED" if not findings else "REFUSED"
        print(f"{verdict}: {len(findings)} divergence(s) across {len(rows)} advertised targets")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())

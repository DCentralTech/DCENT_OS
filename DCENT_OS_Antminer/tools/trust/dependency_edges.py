#!/usr/bin/env python3
"""Dependency-edge retention — the VEX wave-2 precursor (R2 §4, E5 §4).

Campaign:  wave 7.

R2's verdict: DEFER the signed VEX statement set to wave-2, but BUILD the
precursor NOW — cargo graph edges retained in a v2 rust-dependencies schema —
so the future graph-shaped SBOM and VEX justifications have their raw
material, and deferring stays a schedule rather than an excuse.

What this tool does (data-only, honest):

  ``upgrade``  Read a v1 rust-dependency inventory
               (``org.dcentral.dcentos.rust-dependency-inventory.v1``,
               produced by ``scripts/rust_dependency_inventory.py`` from
               ``cargo metadata --locked --offline``) and emit a v2 document
               that retains the resolver graph EXPLICITLY as a flat, deduped,
               deterministically sorted ``edges`` array (from → to, with dep
               kinds and platform targets). The v2 scope block states exactly
               what the edges are and are NOT: resolver-graph edges are not a
               reachability proof, no load-path analysis was performed, and no
               vulnerability analysis exists. Provenance binds the source v1
               document by sha256.

  ``verify``   Re-derive the edge set from the v1 inventory and confirm the v2
               document still matches (CI-regenerable gate).

  ``report``   Emit the read-only, UNSIGNED "dependency vulnerability report"
               R2 scoped as the precursor's companion: every component
               honestly reads ``analysis: not_performed`` /
               ``exploitability: unknown`` / ``status: under_investigation``.
               Offline and deterministic: NO OSV/NVD queries, hence ZERO
               ``affected=false`` claims — none are provable without the
               query data, and asserting reachability-based justifications the
               inventories do not claim would be tier laundering.

This tool never writes inside the evidence directory (default output goes
beside --out paths or stdout), never touches signing keys, and makes no
network calls.

Usage (Windows Git Bash, ``py -3`` — never ``python``):

    py -3 dependency_edges.py upgrade <v1-inventory.json> --out <v2-path>
    py -3 dependency_edges.py verify  <v1-inventory.json> <v2-path>
    py -3 dependency_edges.py report  <v2-path> --out <report-path>

Fund / support DCENT_: https://d-central.tech/fund/
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import pathlib
import sys

TOOL_NAME = "dcent-trust-dep-edges"
TOOL_VERSION = "0.1.0"
FUND_URL = "https://d-central.tech/fund/"
V1_SCHEMA = "org.dcentral.dcentos.rust-dependency-inventory.v1"
V2_SCHEMA = "org.dcentral.dcentos.rust-dependency-inventory.v2"
REPORT_SCHEMA = "org.dcentral.dcentos.dependency-vulnerability-report.v1"

V2_SCOPE = {
    "format": "dcentos-custom-rust-inventory",
    "spdx_conformance": "not_claimed",
    "cyclonedx_conformance": "not_claimed",
    "includes": "Cargo-resolved Rust workspace and transitive package graph, with resolver edges",
    "dependency_edges": (
        "retained: cargo resolve-graph edges (from -> to, dep kinds, platform "
        "targets) as emitted by `cargo metadata --locked --offline`; these are "
        "resolver edges only — NOT a reachability, load-path, or linkage proof"
    ),
    "artifact_reachability": "not_claimed",
    "feature_resolution": (
        "per-component `features_enabled` as resolved by cargo for the "
        "recorded target; feature-disjunction analysis not performed"
    ),
    "vulnerability_analysis": "not_performed",
    "vex_statements": "not_emitted (deferred to wave-2; this document is the data precursor)",
    "unresolved": [
        "Buildroot, Linux kernel, bootloader, container, dashboard, and system packages are excluded",
        "edges reflect the target-filtered resolver graph, not shipped-binary linkage",
        "dev-dependency edges of non-workspace crates are outside the recorded kinds",
        "no OSV/NVD data is consulted by this tool",
    ],
}


class EdgeError(ValueError):
    pass


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical_bytes(doc: dict) -> bytes:
    return (json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")


def load_v1(path: pathlib.Path) -> dict:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise EdgeError(f"cannot read v1 inventory {path}: {exc}")
    if doc.get("schema") != V1_SCHEMA:
        raise EdgeError(f"unexpected schema {doc.get('schema')!r} (want {V1_SCHEMA})")
    graph = doc.get("graph", {})
    if not isinstance(graph.get("components"), list) or not isinstance(graph.get("relationships"), list):
        raise EdgeError("v1 inventory lacks graph.components/graph.relationships")
    return doc


def derive_edges(v1: dict) -> list[dict]:
    """Flatten v1 relationships into a deduped, sorted edge array."""
    edges: dict[tuple[str, str, str, str], dict] = {}
    for rel in v1["graph"]["relationships"]:
        src = rel.get("component_id", "")
        for dep in rel.get("depends_on", []):
            dst = dep.get("component_id", "")
            name = dep.get("dependency_name", "")
            for kind in dep.get("kinds", []):
                k = kind.get("kind") or "normal"
                target = kind.get("target")
                key = (src, dst, k, target or "")
                if key not in edges:
                    edges[key] = {
                        "from": src,
                        "to": dst,
                        "dependency_name": name,
                        "dep_kind": k,
                        "target": target,
                    }
    return [edges[k] for k in sorted(edges, key=lambda e: (e[0], e[1], e[2], e[3]))]


def workspace_reachable(edges: list[dict], workspace_members: list[str]) -> set[str]:
    """Components reachable from workspace members along normal/dev/build edges.

    Honest label: resolver-reachability within the recorded graph — used only
    as report metadata (a 'resolver_reachable' flag), never as a security
    reachability claim.
    """
    adj: dict[str, set[str]] = {}
    for e in edges:
        adj.setdefault(e["from"], set()).add(e["to"])
    seen: set[str] = set()
    stack = list(workspace_members)
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        stack.extend(adj.get(cur, ()))
    return seen


def build_v2(v1_path: pathlib.Path, v1: dict) -> dict:
    edges = derive_edges(v1)
    members = v1["graph"].get("workspace_members", [])
    reachable = workspace_reachable(edges, members)
    artifact = v1.get("artifact", {})
    return {
        "schema": V2_SCHEMA,
        "created_at_utc": v1.get("created_at_utc"),
        "scope": V2_SCOPE,
        "provenance": {
            "source_schema": V1_SCHEMA,
            "source_path": v1_path.name,
            "source_sha256": sha256_file(v1_path),
            "derived_by": f"{TOOL_NAME}-{TOOL_VERSION}",
            "derivation": "deterministic flattening of graph.relationships[].depends_on",
        },
        "resolver": v1.get("resolver", {}),
        "artifact": artifact,
        "workspace_members": sorted(members),
        "graph": {
            "component_count": v1["graph"].get("component_count"),
            "edge_count": len(edges),
            "edges": edges,
            "components": [
                {
                    "component_id": c.get("component_id", ""),
                    "name": c.get("name", ""),
                    "version": c.get("version", ""),
                    "source": c.get("source", ""),
                    "features_enabled": c.get("features_enabled", []),
                    "resolver_reachable_from_workspace": c.get("component_id", "") in reachable,
                }
                for c in sorted(v1["graph"]["components"], key=lambda c: c.get("component_id", ""))
            ],
        },
    }


def build_report(v2: dict) -> dict:
    """Read-only, unsigned, offline vulnerability-report placeholder (R2 §4).

    Every component reads analysis:not_performed / exploitability:unknown /
    status:under_investigation — the honest VEX starting point. Zero
    affected=false claims: none are provable without OSV/NVD query data, and
    reachability-based justifications are explicitly not claimed.
    """
    comps = []
    for c in v2["graph"]["components"]:
        comps.append({
            "component_id": c["component_id"],
            "name": c["name"],
            "version": c["version"],
            "source": c["source"],
            "purl": (f"pkg:cargo/{c['name'].lower()}@{c['version']}"
                     if c["source"].startswith("registry+") else None),
            "vulnerability_status": "under_investigation",
            "analysis": "not_performed",
            "exploitability": "unknown",
            "justification_codes": [],
            "resolver_reachable_from_workspace": c["resolver_reachable_from_workspace"],
        })
    return {
        "schema": REPORT_SCHEMA,
        "created_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "statement": (
            "READ-ONLY, UNSIGNED dependency vulnerability report (VEX wave-2 "
            "precursor). No vulnerability database was queried; no reachability "
            "or load-path analysis was performed; every component honestly "
            "reads under_investigation / not_performed / unknown. Signed VEX "
            "statements arrive in wave-2 with OSV/NVD matching and a "
            "suppression list carrying reason codes."
        ),
        "scope": {
            "vulnerability_analysis": "not_performed",
            "artifact_reachability": "not_claimed",
            "osv_query_date": None,
            "affected_false_count": 0,
        },
        "provenance": {
            "source_schema": V2_SCHEMA,
            "source_sha256": None,  # filled by caller with the v2 file hash
            "derived_by": f"{TOOL_NAME}-{TOOL_VERSION}",
        },
        "artifact": v2.get("artifact", {}),
        "components": comps,
        "fund_url": FUND_URL,
    }


def write_doc(path: pathlib.Path, doc: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    with open(tmp, "wb") as fh:
        fh.write(canonical_bytes(doc))
    tmp.replace(path)
    print(path)


def cmd_upgrade(args) -> int:
    v1_path = pathlib.Path(args.inventory).resolve(strict=True)
    v1 = load_v1(v1_path)
    v2 = build_v2(v1_path, v1)
    if args.out:
        out = pathlib.Path(args.out)
        if out.resolve() == v1_path:
            print("ERROR: refusing to overwrite the v1 evidence file", file=sys.stderr)
            return 1
        write_doc(out, v2)
    else:
        sys.stdout.write(canonical_bytes(v2).decode("ascii"))
    print(f"v2 edges retained: {v2['graph']['edge_count']} "
          f"(components: {v2['graph']['component_count']})", file=sys.stderr)
    return 0


def cmd_verify(args) -> int:
    v1_path = pathlib.Path(args.inventory).resolve(strict=True)
    v2_path = pathlib.Path(args.v2).resolve(strict=True)
    v1 = load_v1(v1_path)
    try:
        v2 = json.loads(v2_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: cannot read v2 document: {exc}", file=sys.stderr)
        return 1
    if v2.get("schema") != V2_SCHEMA:
        print(f"ERROR: unexpected v2 schema {v2.get('schema')!r}", file=sys.stderr)
        return 1
    if canonical_bytes(v2) != v2_path.read_bytes():
        print("ERROR: v2 document is not canonical JSON", file=sys.stderr)
        return 1
    expected = build_v2(v1_path, v1)
    if v2 != expected:
        print("ERROR: v2 document no longer matches the v1 inventory "
              "(edges or provenance drifted)", file=sys.stderr)
        return 1
    print(f"dependency-edge retention verified: {v2_path} "
          f"({v2['graph']['edge_count']} edges match {v1_path.name})")
    return 0


def cmd_report(args) -> int:
    v2_path = pathlib.Path(args.v2).resolve(strict=True)
    try:
        v2 = json.loads(v2_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: cannot read v2 document: {exc}", file=sys.stderr)
        return 1
    if v2.get("schema") != V2_SCHEMA:
        print(f"ERROR: unexpected schema {v2.get('schema')!r} (want {V2_SCHEMA})", file=sys.stderr)
        return 1
    report = build_report(v2)
    report["provenance"]["source_sha256"] = sha256_file(v2_path)
    if args.out:
        write_doc(pathlib.Path(args.out), report)
    else:
        sys.stdout.write(canonical_bytes(report).decode("ascii"))
    n = len(report["components"])
    print(f"dependency vulnerability report: {n} components, all "
          f"under_investigation/not_performed/unknown, 0 affected=false claims",
          file=sys.stderr)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="VEX wave-2 precursor: retain cargo graph edges (v2 schema) "
                    "+ honest unsigned vulnerability report.",
        epilog=f"DCENT_ open-source trust tooling — D-Central Technologies. "
               f"Fund / support: {FUND_URL}",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    up = sub.add_parser("upgrade", help="v1 inventory -> v2 edge-retaining document")
    up.add_argument("inventory")
    up.add_argument("--out")
    up.set_defaults(fn=cmd_upgrade)

    ve = sub.add_parser("verify", help="verify a v2 document against its v1 source")
    ve.add_argument("inventory")
    ve.add_argument("v2")
    ve.set_defaults(fn=cmd_verify)

    rp = sub.add_parser("report", help="emit the read-only unsigned vulnerability report")
    rp.add_argument("v2")
    rp.add_argument("--out")
    rp.set_defaults(fn=cmd_report)

    args = ap.parse_args(argv)
    try:
        return args.fn(args)
    except (EdgeError, FileNotFoundError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

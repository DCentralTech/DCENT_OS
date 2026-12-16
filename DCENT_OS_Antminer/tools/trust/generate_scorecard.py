#!/usr/bin/env python3
"""Render the DCENT_OS superiority SCORECARD (markdown + JSON) from the
machine-readable evidence manifest.

Campaign:  wave 7,
per R2's methodology (wave7/r2-claims-methodology.md §2.1) and ADJ-8: the
scorecard page is GENERATED, never hand-written, so tiers cannot drift from
reality by hand-editing. This generator only renders what the manifest says;
it additionally refuses to emit tier-laundered wording itself:

  * a row whose evidence is BLOCKED (commit not public-reachable / suite
    missing) renders a do-not-cite banner instead of the TODAY sentence;
  * a row older than 60 days renders a STALE banner (auto, from the manifest);
  * the Phase-A milestone sentence is emitted ONLY when the manifest flag
    ``phase_a_pass`` is true, and then uses the C8-F11 fixed sentence template
    plus the ADJ-1/C6-F2 dissent verbatim-class, from manifest DATA;
  * the dev-key TRANSITIONAL label renders wherever trust artifacts are
    claimed (axis 14 + trust section) while ``dev_key_transitional`` is true;
  * axis 4 renders as a methodology annex with the six forced caveats and
    ZERO numeric content — no efficiency percentage can appear from data that
    does not exist.

Public-safety: the rendered page contains no internal campaign paths and no
markdown links into excluded trees (evidence is cited as commit + suite +
sha256 text), so it can ride the public mirror verbatim.

Usage (Windows Git Bash, ``py -3``):

    py -3 generate_scorecard.py [--manifest PATH] [--out-md PATH] [--out-json PATH]

Fund / support DCENT_: https://d-central.tech/fund/
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import pathlib
import sys

TOOL_NAME = "dcent-trust-scorecardgen"
TOOL_VERSION = "0.1.0"
FUND_URL = "https://d-central.tech/fund/"
REPO_ROOT = pathlib.Path(__file__).resolve().parents[4]
DEFAULT_MANIFEST = REPO_ROOT / "docs/superiority/evidence_manifest.json"
DEFAULT_OUT_MD = REPO_ROOT / "docs/superiority/SCORECARD.md"
DEFAULT_OUT_JSON = REPO_ROOT / "docs/superiority/scorecard.json"

GENERATED_NOTICE = (
    "<!-- GENERATED FILE — do not hand-edit. Regenerate with:\n"
    "     py -3 DCENT_OS_Antminer/tools/trust/evidence_manifest.py\n"
    "     py -3 DCENT_OS_Antminer/tools/trust/generate_scorecard.py\n"
    "   Tiers/counts/flags come from the evidence manifest (machine-verified\n"
    "   against the git tree); hand edits are overwritten on the next run. -->"
)

GROUP_TITLES = {
    "structural-lead": "Uncontested TODAY — structural leads (evidence-linked)",
    "parity": "The parity fight — sim-proven, twin-proof pending",
    "no-cloud": "The no-cloud differentiator — simulator-proven",
    "annex": "Efficiency evidence — methodology annex (no numbers until T3/T4)",
    "other": "Further axes",
}
GROUP_ORDER = ["structural-lead", "parity", "no-cloud", "other", "annex"]


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def short(sha: str | None, n: int = 12) -> str:
    return (sha[:n] + "…") if sha else "n/a"


def count_text(suite: dict) -> str:
    c = suite.get("count")
    if not c:
        return "no count claimed"
    basis = c.get("basis", "")
    value = c.get("value")
    src = c.get("source") or {}
    tracked = src.get("git_tracked")
    parts = [f"{value} ({basis})"]
    if src.get("sha256"):
        suffix = "" if tracked else " [report not yet committed]"
        parts.append(f"report sha256 {short(src['sha256'])}{suffix}")
    return "; ".join(parts)


def artifact_text(suite: dict) -> str | None:
    a = suite.get("artifact")
    if not a:
        return None
    parsed = a.get("parsed") or {}
    detail = ""
    if "passed" in parsed:
        detail = (f" — machine-parsed: {parsed.get('passed')}/{parsed.get('total')} "
                  f"passed, {parsed.get('failed')} failed")
    elif "verdict" in parsed:
        rungs = parsed.get("rung_results") or {}
        n_pass = sum(1 for v in rungs.values() if v == "PASS")
        detail = (f" — machine-parsed: verdict {parsed.get('verdict')}, "
                  f"{n_pass}/{len(rungs)} admission rungs PASS")
    return (f"run artifact {pathlib.PurePosixPath(a['path']).name} "
            f"sha256 {short(a.get('sha256'))} (local run artifact, gitignored — "
            f"operator-auditable, not publicly retained){detail}")


def evidence_line(axis: dict) -> str:
    adj, ver = axis["adjudicated"], axis["verified"]
    cv = ver["commit"]
    bits: list[str] = []
    if adj.get("evidence_kind") == "live-mirror":
        bits.append(f"live public surface: {adj.get('evidence_ref')}")
        bits.append(f"verified {ver['last_verified']}")
        return " · ".join(bits)
    if adj.get("evidence_kind") == "public-release":
        bits.append(f"public release ledger: {adj.get('evidence_ref')}")
        bits.append(f"verified {ver['last_verified']}")
        return " · ".join(bits)
    bits.append(f"evidence commit `{cv['commit']}` ({cv.get('date')})")
    if ver.get("extra_commits"):
        bits.append("also " + ", ".join(f"`{c}`" for c in ver["extra_commits"]))
    for s in ver["suites"]:
        pub = s.get("public_mirror_path")
        loc = f"`{pub}` (public tree)" if pub else f"`{s['path']}` (internal)"
        bits.append(f"suite {loc}: {count_text(s)}")
        art = artifact_text(s)
        if art:
            bits.append(art)
    bits.append(f"verified {ver['last_verified']}")
    return " · ".join(bits)


def state_banner(axis: dict) -> list[str]:
    cv = axis["verified"]["commit"]
    lines: list[str] = []
    if cv["state"] == "BLOCKED":
        lines.append(
            f"> ⛔ **BLOCKED — DO NOT CITE PUBLICLY:** {cv.get('stale_reason')}. "
            "This row renders without its TODAY statement until the evidence "
            "is committed and mirror-reachable."
        )
    elif cv["state"] == "STALE":
        lines.append(
            f"> ⚠ **STALE:** {cv.get('stale_reason')}. Re-verify the cited "
            "suite before relying on this row."
        )
    return lines


def fence_text(axis: dict) -> str | None:
    fence = axis["adjudicated"].get("claims_fence") or []
    if not fence:
        return None
    return "; ".join(f"until {f['until']}: {f['condition']}" for f in fence)


def render_axis(axis: dict, flags: dict) -> str:
    adj, ver = axis["adjudicated"], axis["verified"]
    out = [f"### Axis {axis['axis']} — {axis['name']}", ""]
    out.append(f"**Tier now: {adj['tier_now']}** (wave-1: {adj['tier_wave1']})")
    out.append("")
    out.extend(state_banner(axis))
    if ver["commit"]["state"] != "BLOCKED":
        out.append(f"> {adj['today_sentence']}")
        out.append("")
        out.append(f"*Evidence:* {evidence_line(axis)}")
    if axis["axis"] == 14 and flags.get("dev_key_transitional"):
        out.append("")
        out.append(f"> **Transitional signing label (binding):** {flags['dev_key_label_text']}")
    if axis["axis"] == 15:
        out.append("")
        if flags.get("phase_a_pass"):
            out.append(
                "> **Phase A — PASS.** With the disclosed twin-configuration "
                f"annex: {flags['phase_a_sentence']}"
            )
        else:
            out.append(
                "> **Phase A — current verdict: PARTIAL.** Every hardware "
                "admission gate passed on emulated evidence; no accepted share "
                "yet. No milestone sentence is claimable in this state."
            )
        out.append(">")
        out.append(f"> *Dissent (carried verbatim-class on every Phase-A claim surface):* "
                   f"\"{flags['dissent_text']}\"")
    f = fence_text(axis)
    if f:
        out.append("")
        out.append(f"*Claim fence:* {f}.")
    out.append("")
    return "\n".join(out)


def render_table(axes: list[dict]) -> str:
    rows = [
        "| # | Axis | Tier now | Evidence commit | State |",
        "|---|------|----------|-----------------|-------|",
    ]
    for a in axes:
        adj, ver = a["adjudicated"], a["verified"]
        cv = ver["commit"]
        commit = cv.get("commit") or "—"
        date = cv.get("date") or ""
        rows.append(
            f"| {a['axis']} | {a['name']} | {adj['tier_now']} | "
            f"`{commit}`{(' (' + date + ')') if date else ''} | {cv['state']} |"
        )
    return "\n".join(rows)


def render_annex(manifest: dict) -> str:
    caveats = manifest.get("efficiency_annex_caveats", [])
    cav_lines = "\n".join(f"{i}. {c}" for i, c in enumerate(caveats, 1))
    return f"""### Axis 4 — efficiency evidence (methodology annex)

**No efficiency percentage is claimed anywhere on this page, in any badge,
headline, or comparison.** DCENT_OS publishes provenance-ranked silicon
operating points; competitor tuning tables are used exclusively as test
oracles, never as shipped defaults. Numeric convergence claims become possible
only when the convergence harness exists, and then only in this annex, in this
format:

> **[Model] [Mode]: modeled [J/TH] at [W] vs oracle step [n] ([source table],
> [provenance label]) — twin simulation (T1), model output.** The DCENT_OS
> tuner converges to within [X%] of the [LuxOS BM1362 21-step] table's
> step-matched operating point in simulation. The vendor table is used as a
> TEST ORACLE, not ground truth; it is never shipped as a default
> (measured-anchor rule). This is a model-vs-model consistency result, not a
> measurement of silicon. Certified efficiency figures will be published only from consented fleet telemetry (T3) or lab qualification (T4).

Required caveats (all six, every future table):

{cav_lines}

Percentages never appear in headlines, badges, comparison charts aimed at lay
readers, or the README — only inside this annex. A competitor's own published
figures may be cited only as their claim about their firmware, attributed and
unimitated. Items in [brackets] are placeholders: today there is no numeric
basis in-tree, so the annex carries none.
"""


def build_flags(manifest: dict) -> dict:
    flags = dict(manifest.get("flags", {}))
    flags["dev_key_label_text"] = manifest.get("dev_key_transitional_label", "")
    flags["dissent_text"] = manifest.get("dissent", {}).get("adj1_c6f2_verbatim_class", "")
    flags["phase_a_sentence"] = manifest.get("phase_a_pass_sentence_template", "")
    return flags


def render_markdown(manifest: dict, manifest_sha: str, gen_ts: str) -> str:
    flags = build_flags(manifest)
    axes = manifest["axes"]
    gen = manifest["generator"]
    L: list[str] = []
    L.append(GENERATED_NOTICE)
    L.append("")
    L.append("# DCENT_OS — Superiority Scorecard")
    L.append("")
    L.append(
        "*Every claim on this page is tier-labelled, dated, and evidence-linked. "
        "Tiers cannot drift from reality by hand-editing: the page is generated "
        "from a machine-verified evidence manifest (commit hashes, suite "
        "existence, artifact hashes, and staleness are checked against the "
        "source tree at build time).*"
    )
    L.append("")
    L.append(
        f"[![Fund the Sovereign Stack](https://img.shields.io/badge/Fund%20the%20Sovereign%20Stack-"
        f"%E2%9A%A1%20Bitcoin%20%7C%20Card-F7931A)]({FUND_URL})"
    )
    L.append("")
    L.append("## How to read this page")
    L.append("")
    L.append(
        "Every comparative sentence carries an honesty tier and an evidence "
        "link, so superiority claims are falsifiable rather than rhetorical:"
    )
    L.append("")
    for t in manifest.get("tier_definitions", []):
        L.append(f"- **{t['tier']}** — {t['definition']}.")
    L.append("")
    L.append(f"Presentation rule: {manifest.get('verdict_rule', '')}")
    L.append("")
    L.append(f"Manifest: sha256 `{short(manifest_sha, 16)}` · generated from tree "
             f"HEAD `{gen.get('repo_head_short')}` on {manifest.get('verification_date')} "
             f"(dirty tree: {'yes' if gen.get('tree_dirty') else 'no'}). "
             f"{manifest.get('stale_rule')}.")
    L.append("")
    L.append("## Summary table")
    L.append("")
    L.append(render_table(axes))
    L.append("")
    for group in GROUP_ORDER:
        members = [a for a in axes if a["group"] == group]
        if not members:
            continue
        L.append(f"## {GROUP_TITLES[group]}")
        L.append("")
        if group == "annex":
            L.append(render_annex(manifest))
            continue
        for a in members:
            L.append(render_axis(a, flags))
    L.append("## Standing disclosures")
    L.append("")
    L.append(
        "- **Transitional signing key (until the production ceremony):** "
        f"{flags['dev_key_label_text']}"
    )
    L.append(
        "- **ADJ-1/C6-F2 dissent (carried wherever the Phase-A milestone is "
        f"claimed):** \"{flags['dissent_text']}\""
    )
    L.append(
        "- **Claim fence enforcement:** the export claim-language gate "
        "machine-bans superlative-class wording, unqualified efficiency "
        "percentages, and tier-early claims from all public copy; this page is "
        "inside that scan."
    )
    L.append(
        "- **Cannot-claim-without-hardware register:** efficiency "
        "percentages, witnessed boots, rail-move validation on real silicon, "
        "acoustic behavior, PSU interactions, and per-bin silicon spread stay "
        "unclaimed until measured (T3/T4 paths)."
    )
    L.append("")
    L.append("---")
    L.append("")
    L.append(
        f"DCENT_ open-source firmware — D-Central Technologies. "
        f"Fund / support: <{FUND_URL}>"
    )
    L.append("")
    return "\n".join(L)


def build_public_json(manifest: dict, manifest_sha: str) -> dict:
    """Public machine-readable scorecard: everything above minus internal paths."""
    flags = build_flags(manifest)
    axes_out = []
    for a in manifest["axes"]:
        adj, ver = a["adjudicated"], a["verified"]
        suites_out = []
        for s in ver["suites"]:
            so = {
                "suite": s.get("public_mirror_path") or s.get("path"),
                "public": bool(s.get("public_mirror_path")),
                "count": s.get("count"),
            }
            if s.get("artifact"):
                so["artifact"] = {
                    "file": pathlib.PurePosixPath(s["artifact"]["path"]).name,
                    "sha256": s["artifact"].get("sha256"),
                    "retention": s["artifact"].get("retention"),
                    "parsed": s["artifact"].get("parsed"),
                }
            suites_out.append(so)
        axes_out.append({
            "axis": a["axis"],
            "name": a["name"],
            "group": a["group"],
            "tier_wave1": adj["tier_wave1"],
            "tier_now": adj["tier_now"],
            "today_sentence": adj["today_sentence"],
            "claims_fence": adj["claims_fence"],
            "evidence": {
                "kind": adj.get("evidence_kind", "commit"),
                "ref": adj.get("evidence_ref"),
                "commit": ver["commit"].get("commit"),
                "commit_date": ver["commit"].get("date"),
                "state": ver["commit"]["state"],
                "suites": suites_out,
                "last_verified": ver["last_verified"],
            },
        })
    return {
        "schema": "org.dcentral.dcentos.superiority.scorecard.v1",
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "generator": {"tool": TOOL_NAME, "version": TOOL_VERSION,
                      "repo_head": manifest["generator"]["repo_head"]},
        "manifest_sha256": manifest_sha,
        "tier_definitions": manifest.get("tier_definitions"),
        "verdict_rule": manifest.get("verdict_rule"),
        "flags": manifest.get("flags"),
        "dev_key_transitional_label": flags["dev_key_label_text"],
        "dissent": manifest.get("dissent"),
        "phase_a_pass_sentence_template": flags["phase_a_sentence"],
        "stale_rule": manifest.get("stale_rule"),
        "axes": axes_out,
        "fund_url": FUND_URL,
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Render the superiority SCORECARD.md + scorecard.json from the evidence manifest.",
        epilog=f"DCENT_ open-source trust tooling — D-Central Technologies. Fund / support: {FUND_URL}",
    )
    ap.add_argument("--manifest", default=str(DEFAULT_MANIFEST))
    ap.add_argument("--out-md", default=str(DEFAULT_OUT_MD))
    ap.add_argument("--out-json", default=str(DEFAULT_OUT_JSON))
    args = ap.parse_args(argv)

    manifest_path = pathlib.Path(args.manifest)
    if not manifest_path.is_file():
        print(f"ERROR: manifest not found: {manifest_path} — run evidence_manifest.py first", file=sys.stderr)
        return 1
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"ERROR: manifest is not valid JSON: {exc}", file=sys.stderr)
        return 1

    manifest_sha = sha256_file(manifest_path)
    gen_ts = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    md = render_markdown(manifest, manifest_sha, gen_ts)
    out_md = pathlib.Path(args.out_md)
    out_md.parent.mkdir(parents=True, exist_ok=True)
    with open(out_md, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(md)

    pub = build_public_json(manifest, manifest_sha)
    out_json = pathlib.Path(args.out_json)
    with open(out_json, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(pub, fh, indent=1, sort_keys=True, ensure_ascii=True)
        fh.write("\n")

    n_blocked = sum(1 for a in manifest["axes"] if a["verified"]["commit"]["state"] == "BLOCKED")
    n_stale = sum(1 for a in manifest["axes"] if a["verified"]["commit"]["state"] == "STALE")
    print(f"wrote {out_md}")
    print(f"wrote {out_json}")
    print(f"axes={len(manifest['axes'])} blocked={n_blocked} stale={n_stale} "
          f"dev_key_transitional={manifest['flags'].get('dev_key_transitional')} "
          f"phase_a={manifest['flags'].get('phase_a_verdict')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

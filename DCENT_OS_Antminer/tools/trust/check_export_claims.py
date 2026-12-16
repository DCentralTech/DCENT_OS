#!/usr/bin/env python3
"""DCENT_OS public-copy CLAIMS HONESTY gate (trust-seat scanner).

Campaign:  wave 7,
implementing R2 §2.1/§5.3 + the C8-F12 fold. This is the SUPERIORITY-program
companion to ``tools/public-release/check_export_claims.py`` (the pre-existing
marketing gate that bans one-click / world-first / zero-risk class wording).
This one bans the claims classes R2's methodology forbids:

  1. SUPERLATIVE-CLASS STEMS (C8-F12(a)): incontestable/uncontestable
     (+ -ably), unmatched, unrivaled, unsurpassed, unbeatable, undefeated,
     best-in-class, world-leading, industry-leading, world-beating,
     second-to-none, peerless, definitively. NOTE the reconciliation with
     R2 §5.3: "uncontested TODAY" is the APPROVED public vocabulary (dated,
     evidence-linked) — the ban covers the incontestable/-ably forms, not the
     participle. "unmatched" is exempted in component-pairing engineering
     context ("this decoupling cap bank would go unmatched" = not paired, not
     a superlative).
  2. COMPETITOR-BEATING phrasing (beats/outperforms/superior to + named
     competitor).
  3. EFFICIENCY PERCENTAGES outside allowed contexts (modeled/simulation/oracle
     annex contexts, fee/license percentages, attributed competitor figures).
  4. UNQUALIFIED WALL-WATT claims (performance assertion without a vs-model /
     simulation / estimate qualifier — C2-F6).
  5. TIER-UNLOCKED-EARLY wording: production-proven outside the V1 path,
     production-signed before the ceremony, SRI-verified interop, production
     SV2, self-calibrating-as-shipped-feature, twin-proven without the
     pending/Phase-A qualifier, hydro/immersion-tested, certified
     efficiency-class wording.
  6. DEV-KEY TRANSITIONAL label: while the ceremony flag stands, trust
     surfaces that speak of signatures must carry the transitional notice.
  7. FUND LINK (operator hard rule 2026-07-10): README-class surfaces must
     carry https://d-central.tech/fund/.

Exit 0 = clean, 1 = violations (printed), 2 = usage error. Positive and
negative self-tests: ``--self-test``.

Fund / support DCENT_: https://d-central.tech/fund/
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import pathlib
import re
import sys
import tempfile

FUND_URL_MARK = "d-central.tech/fund"
REPO_ROOT = pathlib.Path(__file__).resolve().parents[4]
DEFAULT_ROOTS = [
    "public-releases",
    "docs/superiority",
    "tools/public-release/dcent-os-mirror-extras",
    "DCENT_OS_Antminer/tools/trust",
]
USER_COPY_SUFFIXES = {".md", ".markdown", ".txt", ".rst", ".html", ".htm", ".json"}
SKIP_PARTS = {".git", ".pytest_cache", ".ruff_cache", "__pycache__", "node_modules", "target", "dist"}

# Lines that DESCRIBE a ban (claim fences, methodology statements) are policy
# copy, not claims. They may name the forbidden class in restrained words.
POLICY_MARKERS = re.compile(
    r"forbidden|banned|ban\b|not claimable|claim fence|do not claim|never claim|"
    r"never appears|never advertised|only from consented|cannot-claim|fence:|"
    r"\"condition\"\s*:|claims_fence|tier definition|the definition of|defines",
    re.IGNORECASE,
)

COMPETITORS = r"braiins|luxos|vnish|epic|bitmain|antminer|whatsminer|canaan|avalon"

EFFICIENCY_TERMS = re.compile(
    r"efficien|j/th|joule|watt|power draw|power saving|less power|lower power|"
    r"hashrate (?:gain|increase|boost)|th/s",
    re.IGNORECASE,
)
EFFICIENCY_ALLOWED = re.compile(
    r"model|simulat|oracle|twin|fixture|probe|fee|licen[cs]e|donation|payout|"
    r"dev fee|pool fee|accept(?:ance|ed| rate)|their (?:claim|published)|"
    r"attributed|uptime|availability|yield|accept|fan|temp|rpm|frequency|"
    r"clock|voltage|preset|rescaled|corpus|vendor|psu losses|their published",
    re.IGNORECASE,
)

WALL_WATT = re.compile(r"wall[\s-]?watt", re.IGNORECASE)
WALL_WATT_PERFORMANCE = re.compile(
    r"\b(?:holds?|holding|accuracy|accurate|precise|exact|guarantee(?:s|d)?|"
    r"within|maintains?)\b",
    re.IGNORECASE,
)
WALL_WATT_QUALIFIED = re.compile(
    r"vs\.? model|model[\s-]?watt|model(?:l)?ed|estimat|predict|simulat|"
    r"default-off|pid|setpoint|budget you set|as a target|targets? a",
    re.IGNORECASE,
)

RADIO_CERT_CONTEXT = re.compile(
    r"\b(?:fcc|ic-certified|\bce\b|radio|antenna|module|rss-247|part 15|etsi|"
    r"dbi|gain|pre-certified|modular grant|unintentional radiator)\b",
    re.IGNORECASE,
)
CERTIFIED_SUBJECTS = re.compile(
    r"certif\w*\s+(?:efficien|firmware|performance|security|mining)|"
    r"(?:efficien|firmware|performance|security|mining)\s+\w*\s*certif",
    re.IGNORECASE,
)

TRUST_DOC_NAMES = {
    "SCORECARD.md",
    "VERIFY_A_RELEASE.md",
    "KEY_CEREMONY_TEMPLATE.md",
    "NO_TELEMETRY_STATEMENT.md",
    "AUDIT_PREP_CHECKLIST.md",
    #  / J4R: the public receipts schema is a mirror-facing trust
    # doc (NO_TELEMETRY_STATEMENT §1 promises a field-by-field public
    # schema); claims-ban scanning must cover it like its siblings.
    "TELEMETRY_RECEIPTS_SCHEMA.md",
    "PRIVACY_REVIEW_LOG.md",
}


@dataclasses.dataclass(frozen=True)
class Rule:
    name: str
    pattern: re.Pattern
    desc: str
    always: bool = True  # False => rule consults per-match exemption context


def window(line: str, m: re.Match, radius: int = 90) -> str:
    return line[max(0, m.start() - radius): min(len(line), m.end() + radius)]


def exempt_unmatched(line: str, m: re.Match) -> bool:
    w = window(line, m)
    return bool(re.search(
        r"\b(?:bank|pair(?:ed|ing)?|capacitor|resistor|component|circuit|"
        r"netlist|bom|footprint|assembly|exclusion|matched set|tolerance)\b",
        w, re.IGNORECASE))


def exempt_efficiency_pct(line: str, m: re.Match) -> bool:
    w = window(line, m)
    if not EFFICIENCY_TERMS.search(w):
        return True  # a percent that is not about efficiency/power (fees, loads…)
    return bool(EFFICIENCY_ALLOWED.search(w))


def exempt_wall_watt(line: str, m: re.Match) -> bool:
    w = window(line, m)
    if not WALL_WATT_PERFORMANCE.search(w):
        return True  # naming the feature is fine; asserting performance is not
    return bool(WALL_WATT_QUALIFIED.search(w))


def exempt_negation(line: str, m: re.Match, words: str) -> bool:
    w = window(line, m, radius=70)
    return bool(re.search(words, w, re.IGNORECASE))


RULES: tuple[Rule, ...] = (
    Rule("superlative_incontestable",
         re.compile(r"\b(?:in|un)contest(?:ab(?:ly|le))\b", re.IGNORECASE),
         "incontestable/uncontestable class (C8-F12; 'uncontested TODAY' is the approved form)"),
    Rule("superlative_unrivaled",
         re.compile(r"\bunrivaled?\b|\bunsurpassed\b|\bunbeatable\b|\bundefeated\b", re.IGNORECASE),
         "superlative class stem (C8-F12(a))"),
    Rule("superlative_best_in_class",
         re.compile(r"\bbest-in-class\b|\bworld-leading\b|\bindustry-leading\b|"
                    r"\bworld-beating\b|\bsecond to none\b|\bpeerless\b|\bdefinitively\b",
                    re.IGNORECASE),
         "superlative class stem (C8-F12(a))"),
    Rule("superlative_unmatched",
         re.compile(r"\bunmatched\b", re.IGNORECASE),
         "superlative 'unmatched' outside component-pairing engineering context"),
    Rule("beats_competitor",
         re.compile(rf"\b(?:beats?|beating|outperforms?|superior to|better than|"
                    rf"crush(?:es)?|dominates?)\s+(?:the\s+)?(?:{COMPETITORS})\b",
                    re.IGNORECASE),
         "competitor-beating phrasing (R2 §2.1)"),
    Rule("efficiency_pct",
         re.compile(r"\d+(?:\.\d+)?\s*(?:[–—-]|to)?\s*\d*(?:\.\d+)?\s*%", re.IGNORECASE),
         "efficiency-adjacent percentage outside modeled/fee/attributed contexts"),
    Rule("wall_watt_claim",
         WALL_WATT,
         "wall-watt performance assertion without a vs-model/simulation qualifier (C2-F6)"),
    Rule("production_proven_early",
         re.compile(r"\bproduction-proven\b", re.IGNORECASE),
         "'production-proven' outside the V1 path (allowed only scoped to V1/Stratum V1)"),
    Rule("production_signed_early",
         re.compile(r"\bproduction-signed\b", re.IGNORECASE),
         "'production-signed' before the ceremony (dev key is transitional)"),
    Rule("sri_verified_early",
         re.compile(r"\bSRI-verified\b", re.IGNORECASE),
         "'SRI-verified' interop claim (the 2026-10-14 SRI run is PARTIAL: "
         "standard-channel + v1-translator setup legs proven, jd-declare + "
         "extended-channel + v1 share-submit NOT MET — the blanket phrase "
         "overclaims; cite the proven scope instead, per OUTCOME.md)"),
    Rule("production_sv2_early",
         re.compile(r"\bproduction\s+(?:SV2|Stratum\s+V2)\b", re.IGNORECASE),
         "'production SV2' before live-pool soak (the SRI run is loopback "
         "containers, desk evidence — the Phase-3 soak gate stands)"),
    Rule("self_calibrating_shipped",
         re.compile(r"\bself-calibrating\s+firmware\b", re.IGNORECASE),
         "'self-calibrating firmware' as a shipped feature (default stays OFF, C2-F10)"),
    Rule("twin_proven_early",
         re.compile(r"\btwin-pro(?:ven|of)\b", re.IGNORECASE),
         "'twin-proven' without the pending/Phase-A qualifier"),
    Rule("hydro_tested_early",
         re.compile(r"\b(?:hydro|immersion)[\s-]+(?:tested|proven)\b", re.IGNORECASE),
         "hydro/immersion tested/proven before T2"),
    Rule("certified_scope",
         re.compile(r"\bcertif(?:ied|ication)\b", re.IGNORECASE),
         "certification wording on efficiency/firmware class claims"),
)


def rule_exempt(rule: Rule, line: str, m: re.Match) -> bool:
    if POLICY_MARKERS.search(line):
        return True
    if rule.name == "superlative_unmatched":
        return exempt_unmatched(line, m)
    if rule.name == "efficiency_pct":
        return exempt_efficiency_pct(line, m)
    if rule.name == "wall_watt_claim":
        return exempt_wall_watt(line, m)
    if rule.name == "production_proven_early":
        return exempt_negation(line, m, r"\b(?:v1|stratum\s+v1)\b|\bnot\b|\bnever\b|until")
    if rule.name == "production_signed_early":
        return exempt_negation(line, m, r"ceremony|transitional|until|\bnot\b|\bnever\b")
    if rule.name == "sri_verified_early":
        return exempt_negation(line, m, r"\bnot\b|\bnever\b|until|pending|scripted")
    if rule.name == "production_sv2_early":
        return exempt_negation(line, m, r"\bnot\b|\bnever\b|until|remains|fallback|"
                               r"rather than|experimental|instead|marked")
    if rule.name == "self_calibrating_shipped":
        return exempt_negation(line, m, r"\bnot\b|\bnever\b|until|default-off|default off")
    if rule.name == "twin_proven_early":
        return exempt_negation(line, m, r"pending|until|awaiting|phase a|not yet|"
                               r"runs in qemu|definition|the unmodified published capsule")
    if rule.name == "hydro_tested_early":
        return exempt_negation(line, m, r"\bnot\b|\bnever\b|until")
    if rule.name == "certified_scope":
        w = window(line, m)
        if not CERTIFIED_SUBJECTS.search(w):
            return True  # certification of radios/antennas/etc. is legitimate
        if RADIO_CERT_CONTEXT.search(w):
            return True
        return bool(re.search(
            r"no performance or certification|claim is (?:made|final)|"
            r"not\b|never\b|until|placeholder|research/prototype",
            w, re.IGNORECASE))
    return False


def iter_files(root: pathlib.Path):
    for dirpath, dirnames, filenames in os.walk(root, onerror=lambda _e: None):
        cur = pathlib.Path(dirpath)
        try:
            rel = cur.relative_to(root)
        except ValueError:
            dirnames[:] = []
            continue
        if any(p in SKIP_PARTS for p in rel.parts):
            dirnames[:] = []
            continue
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_PARTS)
        for f in sorted(filenames):
            if pathlib.Path(f).suffix.lower() in USER_COPY_SUFFIXES:
                yield cur / f


def read_text(path: pathlib.Path) -> str | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("utf-8", errors="replace")


def short(line: str, n: int = 170) -> str:
    line = line.strip()
    return line if len(line) <= n else line[: n - 3] + "..."


def scan_root(root: pathlib.Path, ceremony_done: bool) -> tuple[list[str], int]:
    hits: list[str] = []
    scanned = 0
    if not root.is_dir():
        return [f"scan root missing: {root}"], 0
    root_name = root.name.lower()
    is_release_root = root_name in {"dcent-os", "dcent-axe", "dcent-toolbox", "dcent-pool"}
    for path in iter_files(root):
        text = read_text(path)
        if text is None:
            continue
        scanned += 1
        rel = path.relative_to(root).as_posix()
        for lineno, line in enumerate(text.splitlines(), start=1):
            if len(line) > 1000:
                continue  # minified/built bundle line — not authored copy
            for rule in RULES:
                for m in rule.pattern.finditer(line):
                    if rule_exempt(rule, line, m):
                        continue
                    hits.append(f"{rel}:{lineno}: {rule.name} ({rule.desc}): {short(line)}")
        # --- dev-key transitional label lint (trust surfaces) ----------------
        name = path.name
        under_trust = "tools/trust" in path.as_posix().replace("\\", "/").lower()
        if (name in TRUST_DOC_NAMES or (under_trust and name == "README.md")) \
                and not ceremony_done:
            if re.search(r"\bsign(?:ed|ature|ing|s)?\b", text, re.IGNORECASE) \
                    and not re.search(r"transitional", text, re.IGNORECASE):
                hits.append(f"{rel}:0: dev_key_label_missing "
                            f"(trust surface speaks of signatures without the TRANSITIONAL dev-key notice)")
        # --- fund-link lint (README-class surfaces + scorecard) ---------------
        # README-class = the curated public surfaces: a root's own README, the
        # first-level directory READMEs, and trust docs. Nested READMEs
        # (vendored upstream trees, test fixtures, internal module notes) are
        # NOT surfaces and must not be edited to carry marketing links
        # (fixed 2026-10-13, drop-2 rehearsal: the previous `is_release_root`
        # clause blanket-required the link on EVERY README under a
        # release-named root — including vendored esp-miner content — and
        # would have blocked the drop-2 OS re-export on 24 non-surfaces).
        depth = rel.count("/")
        private_index = root.name == "public-releases" and rel == "README.md"
        fund_required = (
            (name == "README.md"
             and (depth <= 1 or under_trust or (is_release_root and depth == 0))
             and not private_index)
        ) or name == "SCORECARD.md"
        if fund_required and FUND_URL_MARK not in text:
            hits.append(f"{rel}:0: fund_link_missing "
                        f"(README-class public surface without {FUND_URL_MARK})")
    return hits, scanned


def run_self_test() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp) / "scan"
        root.mkdir()
        bad_cases = {
            "a.md": "Our firmware is incontestably superior.\n",
            "b.md": "An unmatched efficiency story.\n",
            "c.md": "Best-in-class tuning, world-leading uptime.\n",
            "d.md": "Unrivaled performance. Second to none.\n",
            "e.md": "DCENT_OS beats Braiins on efficiency.\n",
            "f.md": "Get 12% more efficiency with our tuner.\n",
            "g.md": "Set a wall-watt budget and the miner holds it exactly.\n",
            "h.md": "This is production-proven fleet software.\n",
            "i.md": "Production-signed releases available now.\n",
            "j.md": "SRI-verified interop and production SV2 mining.\n",
            "k.md": "Self-calibrating firmware out of the box.\n",
            "l.md": "The twin-proven invariant suite ships today.\n",
            "m.md": "Certified efficiency gains for every miner.\n",
            "n.md": "Undefeated and definitively faster.\n",
        }
        for name, body in bad_cases.items():
            (root / name).write_text(body, encoding="utf-8")
            hits, _ = scan_root(root, ceremony_done=False)
            if not hits:
                print(f"SELF_TEST_FAIL: expected a hit for {name}", file=sys.stderr)
                return 1
        for child in root.iterdir():
            child.unlink()
        good_cases = {
            "ok1.md": "Uncontested TODAY, as of 2026-10-08, evidence-linked.\n",
            "ok2.md": "The PVIN C46-C49 bank would go unmatched and risk exclusion.\n",
            "ok3.md": "0% mandatory dev fee; optional donation 1-5%.\n",
            "ok4.md": "Modeled convergence within 3% of the oracle table in simulation.\n",
            "ok5.md": "V1 remains the default and production-proven path.\n",
            "ok6.md": "Twin-proof pending Phase A PASS.\n",
            "ok7.md": "Claim fence: until T3 no efficiency percentage is claimable.\n",
            "ok8.md": "A pre-certified radio module under an inherited FCC grant.\n",
            "ok9.md": "Tell it a wall-watt budget; the PID targets a modeled estimate.\n",
        }
        for name, body in good_cases.items():
            (root / name).write_text(body, encoding="utf-8")
            hits, _ = scan_root(root, ceremony_done=False)
            if hits:
                print(f"SELF_TEST_FAIL: expected no hits for {name}:", file=sys.stderr)
                print("\n".join(hits), file=sys.stderr)
                return 1
        # dev-key label lint: a trust doc that signs without the notice trips.
        (root / "VERIFY_A_RELEASE.md").write_text(
            "Every artifact is signed and verified.\n", encoding="utf-8")
        hits, _ = scan_root(root, ceremony_done=False)
        if not any("dev_key_label_missing" in h for h in hits):
            print("SELF_TEST_FAIL: expected dev_key_label_missing", file=sys.stderr)
            return 1
        (root / "VERIFY_A_RELEASE.md").write_text(
            "Every artifact is signed. Signatures use the TRANSITIONAL dev key.\n",
            encoding="utf-8")
        # fund-link lint: a README without the fund link trips.
        (root / "README.md").write_text("Project readme.\n", encoding="utf-8")
        hits, _ = scan_root(root, ceremony_done=False)
        if not any("fund_link_missing" in h for h in hits):
            print("SELF_TEST_FAIL: expected fund_link_missing", file=sys.stderr)
            return 1
        (root / "README.md").write_text(
            "Project readme. Fund: https://d-central.tech/fund/\n", encoding="utf-8")
        hits, _ = scan_root(root, ceremony_done=False)
        if hits:
            print("SELF_TEST_FAIL: expected clean after fixes:", file=sys.stderr)
            print("\n".join(hits), file=sys.stderr)
            return 1
    print("TRUST_CLAIMS_SELF_TEST_OK")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Scan public copy sources for banned superlative stems, "
                    "efficiency percentages, and tier-unlocked-early wording.",
        epilog="DCENT_ open-source trust tooling — D-Central Technologies. "
               "Fund / support: https://d-central.tech/fund/",
    )
    ap.add_argument("roots", nargs="*", type=pathlib.Path,
                    help="scan roots (default: public-releases, docs/superiority, "
                         "mirror extras, trust pack)")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--ceremony-done", action="store_true",
                    help="flip the dev-key flag: transitional label no longer required")
    ap.add_argument("--json-out", type=pathlib.Path, default=None)
    args = ap.parse_args(argv)

    if args.self_test:
        return run_self_test()

    roots = args.roots or [REPO_ROOT / r for r in DEFAULT_ROOTS]
    all_hits: list[str] = []
    total_scanned = 0
    for root in roots:
        root = root.resolve()
        hits, scanned = scan_root(root, args.ceremony_done)
        all_hits.extend(f"{root.name}/{h}" if not h.startswith("scan root missing") else h
                        for h in hits)
        total_scanned += scanned
        status = "OK" if not hits else f"{len(hits)} violation(s)"
        print(f"root {root}: {status} ({scanned} files scanned)", file=sys.stderr)

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        with open(args.json_out, "w", encoding="utf-8", newline="\n") as fh:
            json.dump({"violations": all_hits, "files_scanned": total_scanned,
                       "ceremony_done": args.ceremony_done}, fh, indent=1)
            fh.write("\n")

    if all_hits:
        for h in all_hits:
            print(f"FAIL: {h}", file=sys.stderr)
        print(f"TRUST_CLAIMS_GATE_FAIL ({len(all_hits)} violations, "
              f"{total_scanned} files scanned)", file=sys.stderr)
        return 1
    print(f"TRUST_CLAIMS_GATE_OK ({total_scanned} files scanned)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

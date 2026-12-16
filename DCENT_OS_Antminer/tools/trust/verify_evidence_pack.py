#!/usr/bin/env python3
"""verify_evidence_pack.py — verify a DCENT_OS T3 telemetry evidence pack
against the controller operator's Ed25519 PUBLIC key, then render the
per-SKU qualification rollup exactly the way the Rust controller does.

Campaign:  wave8
(Python receive-side of the J4 Rust T3 telemetry, commit 53cc9e035).
Rust contract mirrored here: dcentrald/dcent-fleet-controller/src/telemetry.rs
and the byte-identical device grammars in dcent-fleet-sim/dcentrald-api.

What it checks (all fail-closed; exit 1 on ANY refusal):
  * pack shape is exactly {payload, sig} — unknown fields are a refusal,
    never a pass-through (deny_unknown_fields mirror);
  * the Ed25519 signature over the EXACT canonical JSON bytes of
    `payload` — the Rust `canonical_json` replicated byte-for-byte
    (sorted keys, compact separators, no floats anywhere in the grammar;
    golden vector pinned by the test suite:
    {"b": 1, "a": [true, null, "x"]} -> {"a":[true,null,"x"],"b":1});
  * payload grammar `dcent.telemetry.evidence-pack/v1`: profile, schema,
    kind ("controller"|"device"), and the FIXED honesty attestation
    sentence (a pack whose attestation deviates is refused — the sentence
    is law, R6 §6 / C10);
  * every receipt row re-verified: strict `dcent.telemetry.receipts/v1`
    envelope shape, the NEVER-IN payload sweep (pool/wallet/stratum/
    hostname/serial/mac families), and device_id-leak refusal (exports
    are pid-keyed; a device identifier anywhere in the pack is refused);
  * coverage attestation echo: the per-SKU rollup is RECOMPUTED from the
    signed rows and must match the coverage the pack carries;
  * RENDER: per-SKU lines with the Rust `render_line` semantics —
    ELIGIBLE-for-adjudication vs INSUFFICIENT with threshold deltas
    adjacent; the label "T3 telemetry-witnessed (self-reported)" on every
    line; never a percentage.

Per-row DEVICE signatures are not re-checked here: controller packs'
rows were verified at controller intake against enrolled identity keys
(the announce can never self-certify); device packs carry rows signed by
the same key as the pack (single-signer law). This tool re-verifies row
shape, the NEVER-IN sweep, and the coverage echo for both kinds.

Signature math uses the `cryptography` package (the DCENT scripts'
Ed25519 lane). No network access, no private key, nothing written.

Usage (Windows Git Bash; `py -3` never `python`):

    py -3 verify_evidence_pack.py --pack evidence-pack.json \
        --pubkey operator-receipts.pub.hex [--json]

`--pubkey` accepts either 64 hex chars (the controller operator public
key, `public_key_hex`) or a PEM PUBLIC KEY file (trust-lane style).

Exit codes: 0 verified · 1 refusal (reason printed) · 2 usage error.

DCENT_ open-source trust tooling — D-Central Technologies.
Fund / support: https://d-central.tech/fund/
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
except ImportError as exc:  # pragma: no cover - environment guard
    raise SystemExit(
        "verify_evidence_pack.py needs the 'cryptography' package "
        "(the DCENT scripts' Ed25519 lane): " + str(exc)
    )

FUND_URL = "https://d-central.tech/fund/"

# --- Rust contract constants (dcent-fleet-controller/src/telemetry.rs) ------
RECEIPT_PROFILE = "dcent.telemetry.receipts/v1"
PULL_PROFILE = "dcent.telemetry.pull/v1"
EVIDENCE_PACK_PROFILE = "dcent.telemetry.evidence-pack/v1"
RECEIPT_SCHEMA = 1

CLASSES = [
    "boot_witness",
    "update_transition",
    "mining_health",
    "tuning_convergence",
    "fault",
]

T3_MIN_DISTINCT_PIDS = 3
T3_MIN_DISTINCT_IMAGE_VERSIONS = 2
T3_MIN_HEALTHY_BOOTS = 10

# NEVER-IN identifier families (controller-side validate() sweep).
NEVER_IN = ["pool", "wallet", "stratum", "hostname", "serial", "mac"]

# The fixed honesty attestation sentence (label law, R6 §6 / C10).
ATTESTATION_SENTENCE = (
    "T3 telemetry-witnessed (self-reported). Rows are "
    "device-signed evidence pulled by the operator's own controller or "
    "exported by explicit human action; witnessed never means certified; "
    "no efficiency percentage is claimed."
)

ENVELOPE_FIELDS = {
    "schema", "profile", "class", "seq", "unix", "board_target",
    "hardware_recipe", "image", "uptime_s", "receipt_pid", "payload", "sig",
}
IMAGE_FIELDS = {"version", "manifest_sha256", "daemon_sha256"}
PACK_FIELDS = {
    "schema", "profile", "kind", "created_unix", "board_targets",
    "rows", "coverage", "attestation",
}

ROLLUP_LABEL = "T3 telemetry-witnessed (self-reported)"


class RefusalError(Exception):
    """A verification refusal — printed with the reason, exit code 1."""


# ---------------------------------------------------------------------------
# Canonical JSON — byte-exact with the Rust canonical_json on the
# no-floats receipt grammar (sorted keys, compact separators, UTF-8 text,
# \uXXXX lowercase-hex control escapes). Floats are refused outright:
# the grammar has none, and float rendering differs across languages.
# ---------------------------------------------------------------------------

def canonical_json(value) -> str:
    _reject_floats(value, "$")
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        allow_nan=False,
    )


def _reject_floats(value, path: str) -> None:
    if isinstance(value, float):
        raise RefusalError(
            f"{path}: float in canonical JSON — the receipt grammar is "
            "no-floats by law (verifiable forever, across languages)"
        )
    if isinstance(value, dict):
        for k, v in value.items():
            _reject_floats(v, f"{path}.{k}")
    elif isinstance(value, list):
        for i, v in enumerate(value):
            _reject_floats(v, f"{path}[{i}]")


def _is_hex(s: str, n: int) -> bool:
    return (
        isinstance(s, str) and len(s) == n
        and all(c in "0123456789abcdefABCDEF" for c in s)
    )


def _uint(value, name: str) -> int:
    # bool is an int subclass in Python; the Rust u* parse refuses bools.
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise RefusalError(f"{name} must be an unsigned integer")
    return value


def _strict_fields(obj, expected: set, name: str) -> None:
    if not isinstance(obj, dict):
        raise RefusalError(f"{name} must be an object")
    unknown = sorted(set(obj) - expected)
    if unknown:
        raise RefusalError(
            f"{name}: unknown field(s) {unknown} — strict parse, "
            "unknown fields are a refusal, never a pass-through"
        )
    missing = sorted(expected - set(obj))
    if missing:
        raise RefusalError(f"{name}: missing field(s) {missing}")


# ---------------------------------------------------------------------------
# NEVER-IN sweep + device-identifier refusal (privacy law, R6 §4)
# ---------------------------------------------------------------------------

def never_in_sweep(payload, where: str) -> None:
    text = json.dumps(payload, ensure_ascii=False).lower()
    for family in NEVER_IN:
        if family in text:
            raise RefusalError(
                f"{where}: payload mentions forbidden identifier family "
                f"{family!r} (NEVER-IN list)"
            )


def refuse_device_identifiers(node, path: str) -> None:
    """Exports are pid-keyed: any device_id-looking field is a refusal."""
    if isinstance(node, dict):
        for k, v in node.items():
            lk = k.lower()
            if "device_id" in lk or lk in ("device", "deviceid"):
                raise RefusalError(
                    f"{path}.{k}: device identifier field in an export — "
                    "exports are keyed by receipt_pid only"
                )
            refuse_device_identifiers(v, f"{path}.{k}")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            refuse_device_identifiers(v, f"{path}[{i}]")


# ---------------------------------------------------------------------------
# Receipt envelope — strict parse + shape validation (controller semantics,
# INCLUDING the NEVER-IN sweep the controller runs on every row)
# ---------------------------------------------------------------------------

def parse_row(raw, index: int) -> dict:
    where = f"rows[{index}]"
    _strict_fields(raw, ENVELOPE_FIELDS, where)
    if raw["schema"] != RECEIPT_SCHEMA or isinstance(raw["schema"], bool):
        raise RefusalError(
            f"{where}: receipt schema {raw['schema']!r} != {RECEIPT_SCHEMA}"
        )
    if raw["profile"] != RECEIPT_PROFILE:
        raise RefusalError(
            f"{where}: receipt profile {raw['profile']!r} != {RECEIPT_PROFILE!r}"
        )
    if raw["class"] not in CLASSES:
        raise RefusalError(f"{where}: unknown receipt class {raw['class']!r}")
    if not _is_hex(raw["sig"], 128):
        raise RefusalError(f"{where}: sig must be 128 hex chars")
    image = raw["image"]
    _strict_fields(image, IMAGE_FIELDS, f"{where}.image")
    if not isinstance(image["version"], str):
        raise RefusalError(f"{where}.image.version must be a string")
    for leg in ("manifest_sha256", "daemon_sha256"):
        if not _is_hex(image[leg], 64):
            raise RefusalError(f"{where}.image.{leg} must be 64 hex chars")
    if not _is_hex(raw["receipt_pid"], 32):
        raise RefusalError(f"{where}: receipt_pid must be 32 hex chars")
    for field in ("board_target", "hardware_recipe"):
        if not isinstance(raw[field], str):
            raise RefusalError(f"{where}.{field} must be a string")
    for field in ("seq", "unix", "uptime_s"):
        _uint(raw[field], f"{where}.{field}")
    if not isinstance(raw["payload"], dict):
        raise RefusalError(f"{where}: payload must be an object")
    never_in_sweep(raw["payload"], where)
    return raw


# ---------------------------------------------------------------------------
# Per-SKU rollup + render (SkuTelemetryRollup::compute / render_line,
# replicated so this tool's lines ARE the controller's lines)
# ---------------------------------------------------------------------------

def compute_rollup(board_target: str, rows: list) -> dict:
    pids: set = set()
    versions: set = set()
    healthy_boots = 0
    mining_boots = 0
    safety_faults = 0
    refusals: dict = {}
    for row in rows:
        if row["board_target"] != board_target:
            continue
        pids.add(row["receipt_pid"])
        cls = row["class"]
        payload = row["payload"]
        if cls == "boot_witness":
            healthy_boots += 1
            versions.add(row["image"]["version"])
            admission = payload.get("admission")
            if isinstance(admission, str) and "mining" in admission:
                mining_boots += 1
        elif cls == "update_transition":
            if payload.get("outcome") == "refused":
                refusal_class = payload.get("refusal_class")
                key = refusal_class if isinstance(refusal_class, str) else "unknown"
                refusals[key] = refusals.get(key, 0) + 1
        elif cls == "fault":
            disposition = payload.get("disposition")
            disposition = disposition if isinstance(disposition, str) else ""
            if "resolved" not in disposition:
                safety_faults += 1
    deltas = {
        # BTreeMap iteration order == sorted keys (Rust render relies on it).
        "distinct_image_versions":
            T3_MIN_DISTINCT_IMAGE_VERSIONS - len(versions),
        "distinct_pids": T3_MIN_DISTINCT_PIDS - len(pids),
        "healthy_boots": T3_MIN_HEALTHY_BOOTS - healthy_boots,
        "unresolved_safety_faults": -safety_faults,
    }
    eligible = (
        len(pids) >= T3_MIN_DISTINCT_PIDS
        and len(versions) >= T3_MIN_DISTINCT_IMAGE_VERSIONS
        and healthy_boots >= T3_MIN_HEALTHY_BOOTS
        and safety_faults == 0
    )
    return {
        "board_target": board_target,
        "distinct_pids": len(pids),
        "distinct_image_versions": len(versions),
        "healthy_boots": healthy_boots,
        "witnessed_mining_boots": mining_boots,
        "unresolved_safety_faults": safety_faults,
        "refusal_classes": dict(sorted(refusals.items())),
        "t3_eligible": eligible,
        "t3_threshold_deltas": deltas,
    }


def threshold_sentence(r: dict) -> str:
    return (
        f"≥{T3_MIN_DISTINCT_PIDS} distinct testers (have {r['distinct_pids']}), "
        f"≥{T3_MIN_DISTINCT_IMAGE_VERSIONS} distinct image versions "
        f"(have {r['distinct_image_versions']}), "
        f"≥{T3_MIN_HEALTHY_BOOTS} healthy boots (have {r['healthy_boots']}), "
        f"0 unresolved safety faults (have {r['unresolved_safety_faults']})"
    )


def render_line(r: dict) -> str:
    if r["t3_eligible"]:
        return (
            f"{r['board_target']}: T3 telemetry-witnessed "
            f"(self-reported, {r['distinct_pids']} testers) — ELIGIBLE for "
            "boot_witnessed adjudication "
            "(human owner decides; never automatic)"
        )
    missing = [
        f"{k}:{d}" for k, d in r["t3_threshold_deltas"].items()
        if d > 0 or (k == "unresolved_safety_faults" and d < 0)
    ]
    return (
        f"{r['board_target']}: INSUFFICIENT — T3 telemetry-witnessed "
        f"(self-reported, {r['distinct_pids']} testers) needs "
        f"{', '.join(missing)} (threshold deltas: {threshold_sentence(r)})"
    )


def coverage_attestation(rows: list) -> dict:
    """The controller export's coverage: per-SKU rollups + gates (never %)."""
    per_sku = {}
    for sku in sorted({row["board_target"] for row in rows}):
        r = compute_rollup(sku, rows)
        per_sku[sku] = {
            "distinct_pids": r["distinct_pids"],
            "distinct_image_versions": r["distinct_image_versions"],
            "healthy_boots": r["healthy_boots"],
            "witnessed_mining_boots": r["witnessed_mining_boots"],
            "unresolved_safety_faults": r["unresolved_safety_faults"],
            "t3_eligible": r["t3_eligible"],
            "threshold_deltas": r["t3_threshold_deltas"],
            "render_line": render_line(r),
            "label": ROLLUP_LABEL,
        }
    return {
        "rows": len(rows),
        "per_sku": per_sku,
        "diversity_gates": {
            "min_distinct_pids": T3_MIN_DISTINCT_PIDS,
            "min_distinct_image_versions": T3_MIN_DISTINCT_IMAGE_VERSIONS,
            "min_healthy_boots": T3_MIN_HEALTHY_BOOTS,
        },
    }


def device_coverage(rows: list) -> dict:
    """The device packager's coverage: per-class count/seq_max/seq_min."""
    classes = {}
    for cls in sorted({row["class"] for row in rows}):
        seqs = [row["seq"] for row in rows if row["class"] == cls]
        classes[cls] = {
            "count": len(seqs),
            "seq_max": max(seqs),
            "seq_min": min(seqs),
        }
    return {"classes": classes}


# ---------------------------------------------------------------------------
# Pack verification
# ---------------------------------------------------------------------------

def load_pubkey(path: str) -> Ed25519PublicKey:
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read().strip()
    if "-----BEGIN" in text:
        key = serialization.load_pem_public_key(text.encode("ascii"))
        if not isinstance(key, Ed25519PublicKey):
            raise RefusalError(f"{path}: PEM key is not an Ed25519 public key")
        return key
    cleaned = "".join(text.split())
    if len(cleaned) == 64 and all(c in "0123456789abcdefABCDEF" for c in cleaned):
        return Ed25519PublicKey.from_public_bytes(bytes.fromhex(cleaned))
    raise RefusalError(
        f"{path}: expected 64 hex chars (raw Ed25519 public key) or a "
        "PEM PUBLIC KEY file"
    )


def pubkey_fingerprint(pubkey: Ed25519PublicKey) -> str:
    der = pubkey.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(der).hexdigest()


def verify_pack(pack, pubkey: Ed25519PublicKey) -> dict:
    """Verify one pack; raise RefusalError with the reason on any refusal.

    Order mirrors the Rust EvidencePack::verify: signature first, then the
    strict payload grammar, then per-row re-verification, then the
    coverage echo. Returns the summary the renderer prints.
    """
    _strict_fields(pack, {"payload", "sig"}, "pack")
    payload = pack["payload"]
    sig = pack["sig"]
    if not _is_hex(sig, 128):
        raise RefusalError("pack sig must be 128 hex chars (64 bytes Ed25519)")
    signing = canonical_json(payload)
    try:
        signing_bytes = signing.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise RefusalError(f"pack payload is not encodable UTF-8: {exc}") from exc
    try:
        pubkey.verify(bytes.fromhex(sig), signing_bytes)
    except InvalidSignature as exc:
        raise RefusalError(
            "pack signature invalid (Ed25519 over the canonical JSON "
            "payload bytes)"
        ) from exc

    _strict_fields(payload, PACK_FIELDS, "payload")
    if payload["schema"] != RECEIPT_SCHEMA or isinstance(payload["schema"], bool):
        raise RefusalError(
            f"unsupported pack schema {payload['schema']!r} "
            f"(expected {RECEIPT_SCHEMA})"
        )
    if payload["profile"] != EVIDENCE_PACK_PROFILE:
        raise RefusalError(
            f"unsupported pack profile {payload['profile']!r} "
            f"(expected {EVIDENCE_PACK_PROFILE!r})"
        )
    kind = payload["kind"]
    if kind not in ("controller", "device"):
        raise RefusalError(f"unknown pack kind {kind!r}")
    _uint(payload["created_unix"], "payload.created_unix")
    if not isinstance(payload["board_targets"], list) or not all(
        isinstance(b, str) for b in payload["board_targets"]
    ):
        raise RefusalError("payload.board_targets must be an array of strings")
    if not isinstance(payload["rows"], list):
        raise RefusalError("payload.rows must be an array")
    if not isinstance(payload["coverage"], dict):
        raise RefusalError("payload.coverage must be an object")
    if payload["attestation"] != ATTESTATION_SENTENCE:
        raise RefusalError(
            "payload.attestation is not the fixed honesty sentence — "
            "witnessed never means certified; no efficiency percentage "
            "is claimed (R6 §6 / C10 label law)"
        )

    # Privacy belt: exports are pid-keyed. The strict field sets above
    # already refuse unknown envelope fields; this catches a device_id
    # riding inside a free-form payload value or key.
    refuse_device_identifiers(payload, "payload")
    if "device_id" in signing:
        raise RefusalError(
            "pack payload contains the literal 'device_id' — exports are "
            "keyed by receipt_pid only"
        )

    rows = [parse_row(raw, i) for i, raw in enumerate(payload["rows"])]

    # Coverage attestation echo: recompute from the signed rows.
    recomputed = (
        coverage_attestation(rows) if kind == "controller" else device_coverage(rows)
    )
    if recomputed != payload["coverage"]:
        raise RefusalError(
            "coverage attestation mismatch: the per-SKU rollup recomputed "
            "from the signed rows does not match the coverage in the pack"
        )

    skus = []
    for sku in sorted({row["board_target"] for row in rows}):
        r = compute_rollup(sku, rows)
        r["render_line"] = render_line(r)
        r["label"] = ROLLUP_LABEL
        skus.append(r)
    return {
        "kind": kind,
        "created_unix": payload["created_unix"],
        "board_targets": payload["board_targets"],
        "rows_total": len(rows),
        "row_classes": {
            cls: sum(1 for row in rows if row["class"] == cls)
            for cls in sorted({row["class"] for row in rows})
        },
        "skus": skus,
        "attestation": ATTESTATION_SENTENCE,
        "row_signatures": (
            "not re-checked by this tool (controller packs: verified at "
            "controller intake against enrolled device keys; this tool "
            "re-verifies shape, the NEVER-IN sweep, and the coverage echo)"
            if kind == "controller" else
            "not re-checked by this tool (device packs: single-signer law; "
            "supply the device receipt public key to the Rust verifier to "
            "check row signatures end-to-end)"
        ),
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _print_checks(checks: list) -> None:
    for label, status in checks:
        print(f"  [{status}] {label}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Verify a DCENT_OS T3 telemetry evidence pack against "
                    "the controller operator's Ed25519 public key and "
                    "render the per-SKU qualification rollup.",
        epilog=f"DCENT_ open-source trust tooling — D-Central Technologies. "
               f"Fund / support: {FUND_URL}",
    )
    ap.add_argument("--pack", required=True,
                    help="evidence pack JSON (controller EvidencePack::export "
                         "or the device /api/telemetry/export-pack response)")
    ap.add_argument("--pubkey", required=True,
                    help="operator Ed25519 PUBLIC key: 64 hex chars "
                         "(controller public_key_hex) or a PEM PUBLIC KEY file")
    ap.add_argument("--json", action="store_true",
                    help="machine-readable JSON output on stdout")
    args = ap.parse_args(argv)

    if hasattr(sys.stdout, "reconfigure"):  # render lines carry "—" and "≥"
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    checks: list = []
    try:
        if not os.path.isfile(args.pack):
            raise RefusalError(f"pack file not found: {args.pack}")
        if not os.path.isfile(args.pubkey):
            raise RefusalError(f"pubkey file not found: {args.pubkey}")
        pubkey = load_pubkey(args.pubkey)
        fingerprint = pubkey_fingerprint(pubkey)
        with open(args.pack, "r", encoding="utf-8") as fh:
            try:
                pack = json.load(fh)
            except json.JSONDecodeError as exc:
                raise RefusalError(f"pack is not valid JSON: {exc}") from exc
        # verify_pack runs every stage fail-closed; the PASS lines are only
        # recorded (and only printed) when the whole pack verified.
        summary = verify_pack(pack, pubkey)
        checks.append(("pack shape {payload, sig} (strict, unknown fields refused)", "PASS"))
        checks.append(("pack signature (Ed25519 over canonical JSON payload bytes)", "PASS"))
        checks.append((f"payload grammar {EVIDENCE_PACK_PROFILE} (profile/schema/kind/attestation)", "PASS"))
        checks.append((f"{summary['rows_total']} receipt rows: strict envelope + NEVER-IN sweep + no device identifiers", "PASS"))
        checks.append(("coverage attestation echo (rollup recomputed from rows)", "PASS"))
    except RefusalError as exc:
        reason = str(exc)
        if args.json:
            print(json.dumps({
                "tool": "verify_evidence_pack.py",
                "result": "REFUSED",
                "reason": reason,
                "fund_url": FUND_URL,
            }, indent=1, sort_keys=True, ensure_ascii=False))
        else:
            print("\nDCENT_OS T3 evidence pack verification: REFUSED (fail-closed)")
            print(f"  reason: {reason}")
            print(f"  fund/support: {FUND_URL}")
        return 1

    if args.json:
        print(json.dumps({
            "tool": "verify_evidence_pack.py",
            "result": "VERIFIED",
            "pubkey_sha256_fingerprint": fingerprint,
            "pack": summary,
            "checks": [{"check": c, "status": s} for c, s in checks],
            "fund_url": FUND_URL,
        }, indent=1, sort_keys=True, ensure_ascii=False))
        return 0

    print("\nDCENT_OS T3 evidence pack verification: VERIFIED")
    _print_checks(checks)
    print(f"  kind: {summary['kind']}  rows: {summary['rows_total']}  "
          f"classes: {', '.join(sorted(summary['row_classes'])) or 'none'}")
    print(f"  operator pubkey fingerprint (sha256): {fingerprint[:16]}…")
    print(f"  attestation: \"{summary['attestation']}\"")
    print("  row signatures: " + summary["row_signatures"])
    print("Per-SKU rollup (promotion-ELIGIBILITY only; adjudication stays human):")
    for sku in summary["skus"]:
        print(f"  {sku['render_line']}")
        if sku["refusal_classes"]:
            parts = ", ".join(f"{k}:{v}" for k, v in sku["refusal_classes"].items())
            print(f"    update refusal classes: {parts}")
    print(f"  fund/support: {FUND_URL}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

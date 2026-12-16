"""The DCENT_OS release key registry loader (WP-12 single source of trust).

One source of truth for the release Ed25519 public keys across the producer,
firmware builds, standalone verifier, and Toolbox pins.

The registry holds a BOUNDED ORDERED LIST — at most two keys (``current``
then ``previous``) — with explicit role/policy separation so host verification
can cover Drop-1 + 0.11.0 + historical June Xilinx artifacts while the device
rootfs anchor and ELF pin remain strictly ``[131d]`` under operator decision D1.

Backward compatibility: legacy schema-1 fixtures carrying only ``schema`` and
``keys`` with ``{hex, status, note}`` remain valid and derive device/host lists
from ``all_hexes(keys)`` (preserving genuine two-device-key overlap tests).
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path
from typing import Any

MAX_KEYS = 2
_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_RELEASE_ID_RE = re.compile(r"\A[A-Za-z0-9._+-]{1,128}\Z")
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
PLACEHOLDER_PUBKEY_HEX = (
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
)

_ALLOWED_TOP_FIELDS = frozenset({"schema", "keys", "policy", "revocations"})
_ALLOWED_ROW_FIELDS = frozenset(
    {"hex", "status", "note", "lineage", "der_sha256", "pem_sha256", "roles"}
)
_ALLOWED_ROLES = frozenset(
    {
        "release_signing",
        "device_anchor",
        "host_verify",
        "verify_only_legacy",
        "s19k_stage1_operational_w1_d14_exception",
    }
)
_ALLOWED_POLICY_FIELDS = frozenset(
    {
        "signing_hex",
        "device_anchor_hexes",
        "host_verify_hexes",
        "historical_xil_hex",
        "bridge",
        "s19k_operational_exception",
    }
)
_ALLOWED_BRIDGE_FIELDS = frozenset({"admission_hex", "destination_hex", "note"})
_ALLOWED_REVOCATION_FIELDS = frozenset({"revoked_key_ids", "revoked_releases"})


class KeyRegistryError(ValueError):
    """The registry violates the bounded ordered-list or role-policy law."""


def spki_der_bytes(hex_key: str) -> bytes:
    if not isinstance(hex_key, str) or not _HEX_RE.fullmatch(hex_key):
        raise KeyRegistryError("Ed25519 key hex must be 64 lowercase hex characters")
    return ED25519_SPKI_PREFIX + bytes.fromhex(hex_key)


def spki_der_sha256(hex_key: str) -> str:
    return hashlib.sha256(spki_der_bytes(hex_key)).hexdigest()


def canonical_pem_bytes(hex_key: str) -> bytes:
    b64 = base64.b64encode(spki_der_bytes(hex_key)).decode("ascii")
    lines = "\n".join(b64[i : i + 64] for i in range(0, len(b64), 64))
    return f"-----BEGIN PUBLIC KEY-----\n{lines}\n-----END PUBLIC KEY-----\n".encode(
        "ascii"
    )


def canonical_pem_sha256(hex_key: str) -> str:
    return hashlib.sha256(canonical_pem_bytes(hex_key)).hexdigest()


def _validate_hex_list(value: Any, label: str, *, registered: set[str], max_len: int = MAX_KEYS) -> list[str]:
    if not isinstance(value, list) or not 1 <= len(value) <= max_len:
        raise KeyRegistryError(f"{label} must be a list of 1..{max_len} hex keys")
    seen: set[str] = set()
    out: list[str] = []
    for item in value:
        if not isinstance(item, str) or not _HEX_RE.fullmatch(item):
            raise KeyRegistryError(f"{label} entry must be 64 lowercase hex characters")
        if item == PLACEHOLDER_PUBKEY_HEX:
            raise KeyRegistryError(f"{label} must not contain placeholder pubkey")
        if item not in registered:
            raise KeyRegistryError(f"{label} entry {item[:12]} is not in registry keys")
        if item in seen:
            raise KeyRegistryError(f"{label} contains duplicate key {item[:12]}")
        seen.add(item)
        out.append(item)
    return out


def _validate_document(document: Any) -> dict[str, Any]:
    if not isinstance(document, dict) or document.get("schema") != 1:
        raise KeyRegistryError("registry schema must be exactly 1")
    extra_top = set(document) - _ALLOWED_TOP_FIELDS
    if extra_top:
        raise KeyRegistryError(f"unknown registry top-level fields: {sorted(extra_top)}")
    keys = document.get("keys")
    if not isinstance(keys, list) or not keys:
        raise KeyRegistryError("registry keys list must be non-empty")
    if len(keys) > MAX_KEYS:
        raise KeyRegistryError(
            f"registry is bounded at {MAX_KEYS} keys (current + previous); "
            f"found {len(keys)}"
        )

    seen: set[str] = set()
    statuses: list[str] = []
    legacy_only: set[str] = set()
    for row in keys:
        if not isinstance(row, dict):
            raise KeyRegistryError("registry key row must be an object")
        extra = set(row) - _ALLOWED_ROW_FIELDS
        if extra:
            raise KeyRegistryError(f"unknown registry key fields: {sorted(extra)}")
        hex_value = row.get("hex")
        if not isinstance(hex_value, str) or not _HEX_RE.fullmatch(hex_value):
            raise KeyRegistryError(
                "registry key hex must be exactly 64 lowercase hex characters"
            )
        if hex_value == PLACEHOLDER_PUBKEY_HEX:
            raise KeyRegistryError("registry must never admit the SEC-PIN-1 placeholder key")
        if hex_value in seen:
            raise KeyRegistryError("registry contains a duplicate key hex")
        seen.add(hex_value)
        status = row.get("status")
        if status not in ("current", "previous"):
            raise KeyRegistryError(f"registry key status must be current|previous: {status!r}")
        statuses.append(status)
        if "der_sha256" in row:
            expected_der = spki_der_sha256(hex_value)
            if row["der_sha256"] != expected_der:
                raise KeyRegistryError(
                    f"registry key {hex_value[:8]} der_sha256 mismatch: "
                    f"{row['der_sha256']!r} != {expected_der!r}"
                )
        if "pem_sha256" in row:
            expected_pem = canonical_pem_sha256(hex_value)
            if row["pem_sha256"] != expected_pem:
                raise KeyRegistryError(
                    f"registry key {hex_value[:8]} pem_sha256 mismatch: "
                    f"{row['pem_sha256']!r} != {expected_pem!r}"
                )
        if "lineage" in row:
            if not isinstance(row["lineage"], str) or not row["lineage"].strip():
                raise KeyRegistryError("registry key lineage must be a non-empty string")
        if "roles" in row:
            roles = row["roles"]
            if not isinstance(roles, list) or not roles or any(r not in _ALLOWED_ROLES for r in roles):
                raise KeyRegistryError(f"invalid registry key roles: {roles!r}")
            if "verify_only_legacy" in roles:
                if "release_signing" in roles or "device_anchor" in roles:
                    raise KeyRegistryError(
                        "verify_only_legacy key cannot hold release_signing or device_anchor role"
                    )
                if status == "current":
                    raise KeyRegistryError("verify_only_legacy key cannot be current")
                legacy_only.add(hex_value)

    if statuses.count("current") != 1:
        raise KeyRegistryError("registry requires exactly one current key")
    if "previous" in statuses and statuses.index("previous") < statuses.index("current"):
        raise KeyRegistryError(
            "registry list order is the try order: current first, previous second"
        )

    cur = next(row["hex"] for row in keys if row["status"] == "current")

    if "policy" in document:
        policy = document["policy"]
        if not isinstance(policy, dict):
            raise KeyRegistryError("registry policy must be an object")
        extra_pol = set(policy) - _ALLOWED_POLICY_FIELDS
        if extra_pol:
            raise KeyRegistryError(f"unknown registry policy fields: {sorted(extra_pol)}")
        if "signing_hex" in policy:
            if policy["signing_hex"] != cur or policy["signing_hex"] in legacy_only:
                raise KeyRegistryError("policy.signing_hex must equal current non-legacy key")
        if "device_anchor_hexes" in policy:
            dev_list = _validate_hex_list(policy["device_anchor_hexes"], "policy.device_anchor_hexes", registered=seen)
            if dev_list[0] != cur:
                raise KeyRegistryError("policy.device_anchor_hexes must list current key first")
            if any(h in legacy_only for h in dev_list):
                raise KeyRegistryError("policy.device_anchor_hexes must never include a verify_only_legacy key")
        if "host_verify_hexes" in policy:
            host_list = _validate_hex_list(policy["host_verify_hexes"], "policy.host_verify_hexes", registered=seen)
            if host_list[0] != cur:
                raise KeyRegistryError("policy.host_verify_hexes must list current key first")
        if "historical_xil_hex" in policy and policy["historical_xil_hex"] is not None:
            hist = policy["historical_xil_hex"]
            if not isinstance(hist, str) or hist not in seen:
                raise KeyRegistryError("policy.historical_xil_hex must be a registered key hex")
        if "bridge" in policy and policy["bridge"] is not None:
            bridge = policy["bridge"]
            if not isinstance(bridge, dict):
                raise KeyRegistryError("policy.bridge must be null or an object")
            extra_br = set(bridge) - _ALLOWED_BRIDGE_FIELDS
            if extra_br:
                raise KeyRegistryError(f"unknown policy.bridge fields: {sorted(extra_br)}")
            adm = bridge.get("admission_hex")
            dst = bridge.get("destination_hex")
            if not isinstance(adm, str) or not _HEX_RE.fullmatch(adm) or adm not in seen:
                raise KeyRegistryError("policy.bridge.admission_hex must be a registered key")
            if not isinstance(dst, str) or not _HEX_RE.fullmatch(dst) or dst not in seen:
                raise KeyRegistryError("policy.bridge.destination_hex must be a registered key")
            if adm == dst:
                raise KeyRegistryError("policy.bridge admission_hex and destination_hex must differ")
            if dst in legacy_only:
                raise KeyRegistryError("policy.bridge.destination_hex cannot be a verify_only_legacy key")

    if "revocations" in document:
        rev = document["revocations"]
        if not isinstance(rev, dict):
            raise KeyRegistryError("registry revocations must be an object")
        extra_rev = set(rev) - _ALLOWED_REVOCATION_FIELDS
        if extra_rev:
            raise KeyRegistryError(f"unknown registry revocations fields: {sorted(extra_rev)}")
        rk = rev.get("revoked_key_ids", [])
        rr = rev.get("revoked_releases", [])
        if not isinstance(rk, list) or any(not isinstance(x, str) or not _HEX_RE.fullmatch(x) for x in rk):
            raise KeyRegistryError("revocations.revoked_key_ids must be a list of 64-char lowercase hex IDs")
        if cur in rk or spki_der_sha256(cur) in rk:
            raise KeyRegistryError("current signing key cannot be listed in revocations.revoked_key_ids")
        if not isinstance(rr, list) or any(not isinstance(x, str) or not _RELEASE_ID_RE.fullmatch(x) for x in rr):
            raise KeyRegistryError("revocations.revoked_releases must be a list of bounded release identifiers")

    return document


def load_registry_document(path: Path | str) -> dict[str, Any]:
    """Load and fully validate the registry document (keys + policy + revocations)."""
    raw = Path(path).read_text(encoding="utf-8")
    try:
        document = json.loads(raw)
    except json.JSONDecodeError as error:
        raise KeyRegistryError(f"registry is not valid JSON: {error}") from error
    return _validate_document(document)


def load_registry(path: Path | str) -> list[dict[str, Any]]:
    """Load and fully validate the registry; return the ordered key rows."""
    return load_registry_document(path)["keys"]


def _keys_of(doc_or_keys: dict[str, Any] | list[dict[str, Any]]) -> list[dict[str, Any]]:
    if isinstance(doc_or_keys, dict):
        return doc_or_keys["keys"]
    return doc_or_keys


def current_hex(doc_or_keys: dict[str, Any] | list[dict[str, Any]]) -> str:
    """The single current key hex (signing authority)."""
    keys = _keys_of(doc_or_keys)
    return str(next(row["hex"] for row in keys if row["status"] == "current"))


def signing_hex(doc_or_keys: dict[str, Any] | list[dict[str, Any]]) -> str:
    """Authoritative current signing key hex."""
    if isinstance(doc_or_keys, dict):
        policy = doc_or_keys.get("policy")
        if isinstance(policy, dict) and "signing_hex" in policy:
            return str(policy["signing_hex"])
    return current_hex(doc_or_keys)


def all_hexes(doc_or_keys: dict[str, Any] | list[dict[str, Any]]) -> list[str]:
    """The ordered try-list (current first) of all registered keys."""
    return [str(row["hex"]) for row in _keys_of(doc_or_keys)]


def device_anchor_hexes(doc_or_keys: dict[str, Any] | list[dict[str, Any]]) -> list[str]:
    """Ordered Ed25519 keys embedded in built device rootfs anchors and ELFs.

    Under D1, historical verify-only keys (2698) are excluded from device trust
    even while present in host verification lists. Legacy schema-1 overlap
    fixtures without an explicit policy or verify_only_legacy role retain full
    two-key overlap.
    """
    if isinstance(doc_or_keys, dict):
        policy = doc_or_keys.get("policy")
        if isinstance(policy, dict) and "device_anchor_hexes" in policy:
            return [str(h) for h in policy["device_anchor_hexes"]]
    keys = _keys_of(doc_or_keys)
    return [
        str(row["hex"])
        for row in keys
        if "verify_only_legacy" not in row.get("roles", ())
    ]


def host_verify_hexes(doc_or_keys: dict[str, Any] | list[dict[str, Any]]) -> list[str]:
    """Ordered Ed25519 keys trusted by host Toolbox default verification."""
    if isinstance(doc_or_keys, dict):
        policy = doc_or_keys.get("policy")
        if isinstance(policy, dict) and "host_verify_hexes" in policy:
            return [str(h) for h in policy["host_verify_hexes"]]
    return all_hexes(doc_or_keys)


def historical_xil_hex(doc_or_keys: dict[str, Any] | list[dict[str, Any]]) -> str | None:
    """Historical June 2026 Xilinx verification-only key hex, if registered."""
    if isinstance(doc_or_keys, dict):
        policy = doc_or_keys.get("policy")
        if isinstance(policy, dict) and "historical_xil_hex" in policy:
            value = policy["historical_xil_hex"]
            return None if value is None else str(value)
    for row in _keys_of(doc_or_keys):
        if row.get("lineage") == "historical-xil-202606":
            return str(row["hex"])
    return None


def bridge_policy(doc_or_keys: dict[str, Any] | list[dict[str, Any]]) -> dict[str, Any] | None:
    """Explicit bridge transition policy when configured, else None."""
    if isinstance(doc_or_keys, dict):
        policy = doc_or_keys.get("policy")
        if isinstance(policy, dict):
            bridge = policy.get("bridge")
            return dict(bridge) if isinstance(bridge, dict) else None
    return None


def revoked_key_ids(doc_or_keys: dict[str, Any] | list[dict[str, Any]]) -> list[str]:
    if isinstance(doc_or_keys, dict):
        rev = doc_or_keys.get("revocations")
        if isinstance(rev, dict):
            return [str(x) for x in rev.get("revoked_key_ids", [])]
    return []


def revoked_releases(doc_or_keys: dict[str, Any] | list[dict[str, Any]]) -> list[str]:
    if isinstance(doc_or_keys, dict):
        rev = doc_or_keys.get("revocations")
        if isinstance(rev, dict):
            return [str(x) for x in rev.get("revoked_releases", [])]
    return []

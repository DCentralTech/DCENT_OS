#!/usr/bin/env python3
"""Offline acceptance runner for release asset inventories (WP-12 / RG-10).

Verifies every declared file in a SHA256SUMS inventory and its detached
``.sig`` sidecar against the registry's authoritative Ed25519 public key(s)
using OpenSSL (no private keys, no network access, no external Python deps).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS / "lib"))

from release_key_registry import (  # noqa: E402
    canonical_pem_bytes,
    host_verify_hexes,
    load_registry_document,
    revoked_key_ids,
    revoked_releases,
    signing_hex,
    spki_der_sha256,
)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _verify_sig(pubkey_pem_path: Path, data_path: Path, sig_path: Path) -> bool:
    proc = subprocess.run(
        [
            "openssl", "pkeyutl", "-verify", "-rawin", "-pubin",
            "-inkey", str(pubkey_pem_path),
            "-sigfile", str(sig_path), "-in", str(data_path),
        ],
        capture_output=True,
    )
    return proc.returncode == 0


def parse_sha256sums(path: Path) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    seen: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split(None, 1)
        if len(parts) != 2 or len(parts[0]) != 64:
            raise ValueError(f"malformed SHA256SUMS row: {line!r}")
        digest, name = parts[0].lower(), parts[1].lstrip("*").strip()
        if name in seen:
            raise ValueError(f"duplicate inventory entry: {name}")
        seen.add(name)
        rows.append((digest, name))
    if not rows:
        raise ValueError("inventory SHA256SUMS is empty")
    return rows


def verify_inventory(
    *,
    release: str,
    inventory: Path,
    assets_dir: Path,
    registry_path: Path,
    allow_historical: bool = False,
) -> dict:
    doc = load_registry_document(registry_path)
    if release in revoked_releases(doc):
        raise ValueError(f"release {release!r} is revoked in registry")
    candidates = host_verify_hexes(doc) if allow_historical else [signing_hex(doc)]
    revoked = set(revoked_key_ids(doc))
    candidates = [h for h in candidates if h not in revoked and spki_der_sha256(h) not in revoked]
    if not candidates:
        raise ValueError("no unrevoked verification keys available")

    rows = parse_sha256sums(inventory)
    verified_records = []
    signed_count = 0

    with tempfile.TemporaryDirectory(prefix="dcent-rg10-") as tmp:
        pem_paths = []
        for hex_key in candidates:
            p = Path(tmp) / f"{hex_key[:12]}.pem"
            p.write_bytes(canonical_pem_bytes(hex_key))
            pem_paths.append((hex_key, p))

        for expected_sha, rel_name in rows:
            target = assets_dir / rel_name
            if not target.is_file():
                raise ValueError(f"missing declared asset: {rel_name}")
            actual_sha = _sha256_file(target)
            if actual_sha != expected_sha:
                raise ValueError(f"digest mismatch for {rel_name}: {actual_sha} != {expected_sha}")
            sig_path = assets_dir / (rel_name + ".sig")
            signer_hex = None
            if sig_path.is_file():
                for hex_key, pem_path in pem_paths:
                    if _verify_sig(pem_path, target, sig_path):
                        signer_hex = hex_key
                        break
                if signer_hex is None:
                    raise ValueError(f"signature verification failed for {rel_name}")
                signed_count += 1
            verified_records.append(
                {
                    "name": rel_name,
                    "sha256": actual_sha,
                    "size": target.stat().st_size,
                    "signed": sig_path.is_file(),
                    "signer_hex": signer_hex,
                }
            )

    if signed_count == 0:
        raise ValueError("zero signed assets verified in inventory")
    return {
        "schema": "dcentos.rg10-asset-trust-report/v1",
        "release": release,
        "inventory": str(inventory),
        "verified_assets": len(verified_records),
        "verified_signatures": signed_count,
        "assets": verified_records,
        "result": "PASS",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", required=True)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--assets", type=Path, required=True)
    parser.add_argument("--registry", type=Path, default=SCRIPTS / "release_key_registry.json")
    parser.add_argument("--allow-historical", action="store_true")
    parser.add_argument("--report", type=Path)
    args = parser.parse_args(argv)
    try:
        report = verify_inventory(
            release=args.release,
            inventory=args.inventory,
            assets_dir=args.assets,
            registry_path=args.registry,
            allow_historical=args.allow_historical,
        )
    except (OSError, ValueError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(
        f"PASS: verified {report['verified_assets']} assets "
        f"({report['verified_signatures']} detached Ed25519 signatures) for {args.release}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

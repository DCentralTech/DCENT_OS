#!/usr/bin/env python3
"""Bind current release compilation to its independently trusted OTA key.

This supplements current producer builds. Historical receipt schemas and the
separate stock-firmware manifest key keep their original meanings.

S22-1 (ADV-OTA-1 producer close, wave-23): the OTA pin may be the registry's
BOUNDED ORDERED LIST — "current[,previous]", current first — so the first
key-rotation release is buildable and admissible (the device-side try-list
landed in dcentrald-api; this chain no longer collapses it to one key). The
registry (scripts/lib/release_key_registry.py) is the source the chain reads:
with --registry, the pin is ``all_hexes()`` comma-joined, the supplied pubkey
must be the registry's CURRENT key, and the verified ELF must raise the
rotation-list identity flag exactly when the registry lists two keys. Without
--registry the historical single-key contract holds unchanged — and a
rotation-list observation or ELF then refuses, because a consumer that only
knows one key must never admit a comma-list pin.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

import runtime_image_manifest as runtime

sys.path.insert(0, str(Path(__file__).resolve().parent / "lib"))
from release_key_registry import (  # noqa: E402
    KeyRegistryError,
    current_hex,
    device_anchor_hexes,
    load_registry_document,
)

OTA_KEY = "DCENT_OTA_PUBLIC_KEY_HEX"


def key_hex(pubkey: Path, expected: str | None = None) -> str:
    """Historical single-key forge: the pin is the trusted pubkey file."""
    value = runtime.public_key_bytes(pubkey).hex()
    if expected is not None and (re.fullmatch(r"[0-9a-f]{64}", expected) is None or expected != value):
        raise runtime.ManifestError("compiled OTA key must equal the independently trusted release public key")
    return value


def registry_pin(pubkey: Path, registry: Path, expected: str | None = None) -> str:
    """WP-12 / S22-1 registry forge: the ELF pin is the bounded DEVICE anchor list.

    Under D1, a historical verify-only host key (2698) does NOT enter device
    trust or raise the ELF rotation flag; only keys admitted to
    ``device_anchor_hexes(document)`` enter the compiled daemon pin.
    """
    document = load_registry_document(registry)
    device_keys = device_anchor_hexes(document)
    pin = ",".join(device_keys)
    if runtime.public_key_bytes(pubkey).hex() != current_hex(document):
        raise runtime.ManifestError("compiled OTA key must equal the independently trusted release public key")
    if expected is not None and expected != pin:
        raise runtime.ManifestError("compiled OTA key must equal the independently trusted release public key")
    return pin


def verify(binary: Path, compile_environment: Path, pubkey: Path, version: str, registry: Path | None = None) -> None:
    if registry is not None:
        document = load_registry_document(registry)
        device_keys = device_anchor_hexes(document)
        expected = ",".join(device_keys)
        current = current_hex(document)
        if runtime.public_key_bytes(pubkey).hex() != current:
            raise runtime.ManifestError("compiled OTA key must equal the independently trusted release public key")
        rotation_expected = len(device_keys) == 2
    else:
        expected = current = key_hex(pubkey)
        rotation_expected = False
    entries: dict[str, str] = {}
    for line in runtime.regular_bytes(compile_environment, 1024 * 1024).decode("utf-8").splitlines():
        if "=" not in line:
            raise runtime.ManifestError("malformed compile environment")
        name, value = line.split("=", 1)
        if not name or name in entries:
            raise runtime.ManifestError("duplicate or empty compile environment key")
        entries[name] = value
    if entries.get(OTA_KEY) != expected:
        raise runtime.ManifestError("compile observation is missing the exact trusted OTA public key")
    identity = runtime.build_identity(runtime.regular_bytes(binary, runtime.MAX_DAEMON))
    if identity["version"] != version or identity["public_key"].hex() != current:
        raise runtime.ManifestError("actual daemon ELF does not contain the expected release key/version")
    if identity["ota_rotation_list"] != rotation_expected:
        # A two-key registry must produce the rotation-list identity flag, and
        # a single-key expectation must never admit a rotation-built ELF: a
        # consumer that only knows one key refuses the comma-list pin shape.
        raise runtime.ManifestError("actual daemon ELF OTA pin shape disagrees with the trusted key registry")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    key = commands.add_parser("key")
    key.add_argument("--pubkey", required=True, type=Path)
    key.add_argument("--registry", type=Path,
                     help="bounded ordered key registry (scripts/release_key_registry.json); "
                          "the pin becomes its current[,previous] try-list")
    key.add_argument("--expected")
    check = commands.add_parser("verify")
    check.add_argument("--pubkey", required=True, type=Path)
    check.add_argument("--registry", type=Path)
    check.add_argument("--binary", required=True, type=Path)
    check.add_argument("--compile-environment", required=True, type=Path)
    check.add_argument("--version", required=True)
    args = parser.parse_args()
    try:
        if args.action == "key":
            if args.registry is not None:
                print(registry_pin(args.pubkey, args.registry, args.expected))
            else:
                print(key_hex(args.pubkey, args.expected))
        else:
            verify(args.binary, args.compile_environment, args.pubkey, args.version, args.registry)
            print("verified compiled release OTA identity")
        return 0
    except (OSError, ValueError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

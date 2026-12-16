#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Review a source-built native ext2 runtime successor for settings qualification."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

import review_native_ext2_dashboard as native

TARGETS = native.catalog.TARGETS
SCHEMA = "dcentos.native-ext2-runtime-review/v1"
DAEMON = "usr/local/bin/dcentrald"
DAEMON_ALIAS = "usr/bin/dcentrald"
ROLES = {"dcentrald": DAEMON, "dcentos-init": "sbin/init", "dcentos-discovery": "usr/bin/dcentos-discovery"}
SIGNED_RECORDS = ("etc/dcentos/runtime-image.json", "etc/dcentos/runtime-image.sig")


def compiled_roles(directory):
    return {name: native.ext2.runtime.regular_bytes(directory / name, native.ext2.runtime.MAX_DAEMON,
                                                    single_link=False)
            for name in ROLES}


def runtime_replacements(binaries, *, family="bm1396"):
    pins = {name: native.ext2.pin(body) for name, body in binaries.items()}
    replacements = {path: pins[name] for name, path in ROLES.items()}
    replacements[DAEMON_ALIAS] = pins["dcentrald"]
    for name, digest in pins.items():
        replacements[f"etc/dcentos/{name}.sha256"] = native.ext2.pin((digest["sha256"] + "\n").encode())
    md5 = hashlib.md5(binaries["dcentrald"], usedforsecurity=False).hexdigest()
    replacements["etc/dcentos/dcentrald.md5"] = native.ext2.pin((md5 + "\n").encode())
    replacements[f"etc/dcentos/{family}-runtime-inputs.json"] = native.ext2.pin(
        (json.dumps(pins, indent=2) + "\n").encode())
    return pins, replacements


def row_pin(rows, path):
    row = rows.get(path, {})
    if row.get("kind") != "file" or not {"bytes", "sha256"} <= row.keys():
        raise ValueError("required exact ext2 file is missing: " + path)
    return {"bytes": row["bytes"], "sha256": row["sha256"]}


def review(previous_image, successor_image, target, version, key, binaries, provenance_sha256,
           *, previous_key=None, schema=SCHEMA):
    if target not in TARGETS:
        raise ValueError("exact reviewed native ext2 target required")
    if re.fullmatch(r"[0-9a-f]{64}", provenance_sha256) is None:
        raise ValueError("the independently reviewed provenance SHA-256 is required")
    if previous_key is None:
        previous_key = key
    key_pins = {path: native.ext2.pin(native.ext2.runtime.regular_bytes(path, 16384))
                for path in (previous_key, key)}
    family = "bm1396" if target in native.bm1396.TARGETS else native.ext2.family(target)[3]
    built, replacements = runtime_replacements(compiled_roles(binaries), family=family)
    previous = native.snapshot(previous_image, target, version, previous_key)
    if previous["selection"] is None:
        raise ValueError("the baseline must already qualify for bundled-daemon settings")
    successor = native.snapshot(successor_image, target, version, key)
    for field in ("identifiers", "boot", "inode_custody"):
        if previous[field] != successor[field]:
            raise ValueError("reviewed native runtime successor differs in " + field)
    daemon = built["dcentrald"]
    expected_runtime = {**previous["runtime"], "daemon_size": daemon["bytes"], "daemon_sha256": daemon["sha256"]}
    if previous["runtime"] == expected_runtime or successor["runtime"] != expected_runtime:
        raise ValueError("expected a new authenticated daemon with the same runtime recipe and default config")

    # The successor's embedded signature and manifest were checked with its explicit key.
    rows = successor["rows"]
    replacements.update({path: row_pin(rows, path) for path in SIGNED_RECORDS})
    provenance = row_pin(rows, native.PROVENANCE)
    if provenance["sha256"] != provenance_sha256:
        raise ValueError("independently reviewed runtime provenance differs")
    replacements[native.PROVENANCE] = provenance
    links = sorted((DAEMON, DAEMON_ALIAS))
    for path in links:
        if rows.get(path, {}).get("hardlinks") != links:
            raise ValueError("exact two-path native daemon hardlink required")
    changes = native.reviewed_delta(previous["rows"], rows, replacements,
                                    approved_links={path: links for path in links})
    if (any(expected != native.ext2.pin(native.ext2.runtime.regular_bytes(path, 16384))
            for path, expected in key_pins.items())
            or built != {name: native.ext2.pin(body) for name, body in compiled_roles(binaries).items()}):
        raise ValueError("compiled roles or publisher key changed during comparison")
    supervisor = previous["selection"]["supervisor"]["sha256"]
    if row_pin(rows, native.SUPERVISOR)["sha256"] != supervisor:
        raise ValueError("reviewed successor supervisor differs")
    return {"schema": schema, "board_target": target,
            "version": version, "publisher": key_pins[key], "previous_publisher": key_pins[previous_key],
            "previous_image": previous["image"],
            "successor_image": successor["image"], "root": successor["root"], "compiled_roles": built,
            "reviewed_changes": changes, "verified_paths": len(rows),
            "requires_installed_settings_and_model_qualification": True,
            "catalog_record": {target: {successor["root"]["sha256"]: supervisor}}}


def main(*, targets=TARGETS, schema=SCHEMA, description=__doc__):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--board-target", required=True, choices=sorted(targets))
    parser.add_argument("--release-version", required=True, help="Exact shared signed beta release version")
    for argument in ("previous", "successor", "trusted-publisher-key", "binaries"):
        parser.add_argument("--" + argument, required=True, type=Path)
    parser.add_argument("--previous-publisher-key", type=Path,
                        help="Independent public key for the predecessor when the publisher key rotated")
    parser.add_argument("--provenance-sha256", required=True, help="Digest of the independently reviewed successor provenance file")
    parser.add_argument("--catalog-output", type=Path, help="Write a candidate for isolated settings and model qualification")
    args = parser.parse_args()
    try:
        result = review(args.previous, args.successor, args.board_target, args.release_version,
                        args.trusted_publisher_key, args.binaries, args.provenance_sha256,
                        previous_key=args.previous_publisher_key, schema=schema)
        if args.catalog_output is not None:
            native.write_catalog_candidate(args.catalog_output, result)
        print(json.dumps(result, indent=2, sort_keys=True))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(str(error), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

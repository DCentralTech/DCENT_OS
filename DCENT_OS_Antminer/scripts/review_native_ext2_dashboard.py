#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Review a dashboard-only successor of a settings-qualified native SD image."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

import build_ext2_sd_development as ext2
import build_bm1396_sd_development as bm1396
from dcent_toolbox.core import native_sd_ext2_reviews as catalog

DASHBOARD = ("etc/init.d/S80dashboard", "root/web/server.py")
PROVENANCE = "etc/dcentos/development-media.json"
SUPERVISOR = "etc/init.d/S82dcentrald"
CATALOG = ext2.native.WORKSPACE / "projects/dcent-toolbox/src/dcent_toolbox/data" / catalog.RESOURCE
IMAGE_BYTES = bm1396.reader.IMAGE_BYTES


def inode_custody(root, rows):
    """Keep the review limited to the observed ext2 inode profile."""
    custody = {}
    for name, row in rows.items():
        number = root.fs.find(name) if name else 2
        inode = root.fs.inode(number)
        extra = struct.unpack_from("<H", inode, 128)[0] if len(inode) > 128 else 0
        trailer = 128 + extra
        if (trailer > len(inode) or any(inode[trailer:])
                or struct.unpack_from("<I", inode, 32)[0] or struct.unpack_from("<I", inode, 104)[0]):
            raise ValueError("unexpected ext2 inode flags or attribute custody: " + name)
        if row["kind"] == "directory":
            custody[name] = (extra, struct.unpack_from("<H", inode, 26)[0])
        else:
            custody[name] = (extra,)
    return custody


def snapshot(path, target, version, key):
    am2 = target in bm1396.TARGETS
    reader = bm1396.reader if am2 else ext2.reader
    verify = reader.validate_bm1396_image if am2 else reader.validate_current_native_release
    checked = verify(path, target, version=version, channel="beta", pubkey=key)
    raw = ext2.runtime.regular_bytes(path, IMAGE_BYTES)
    verified_image = ext2.pin(raw)
    if len(raw) != IMAGE_BYTES or verified_image["sha256"] != checked["image_sha256"]:
        raise ValueError("signed image changed after verification")
    root, _, parts, *_, identifiers = reader.native_contents(raw, target)
    rootfs = parts["rootfs.ext2"]
    capture = bm1396.capture_tree if am2 else ext2.capture_tree
    with tempfile.TemporaryDirectory(prefix="dcent-ext2-review-") as raw_work:
        work = Path(raw_work)
        root_path = work / "root.ext2"
        root_path.write_bytes(rootfs)
        ext2.native.command("/usr/sbin/e2fsck", "-f", "-n", root_path)
        rows, _, _, _ = capture(root, root_path, work)
    return {"image": verified_image, "root": ext2.pin(rootfs), "identifiers": identifiers,
            "boot": {name: ext2.pin(body) for name, body in parts.items()
                     if name not in ("rootfs.ext2", "data.ext4")},
            "rows": rows, "inode_custody": inode_custody(root, rows),
            "runtime": checked["runtime_manifest"], "selection": checked["daemon_selection"]}


def reviewed_delta(previous, successor, replacements, *, approved_links=None):
    """Verify only reviewed file contents change, holding the entire tree fixed."""
    approved_links = approved_links or {}
    if previous.keys() != successor.keys():
        raise ValueError("native ext2 path set differs")
    differences = {}
    for name, after in successor.items():
        before = previous[name]
        if before == after:
            continue
        expected = replacements.get(name)
        if (expected is None or not isinstance(before, dict) or before.get("kind") != "file"
                or before.get("hardlinks") != approved_links.get(name, [name])
                or after != {**before, **expected}):
            raise ValueError("unreviewed ext2 content or file custody change: " + name)
        differences[name] = {"before": before, "after": after}
    for name, expected in replacements.items():
        row = successor.get(name, {})
        if any(row.get(field) != value for field, value in expected.items()):
            raise ValueError("approved ext2 file content differs: " + name)
    return differences


def review(previous_image, successor_image, target, version, key, provenance_sha256):
    if re.fullmatch(r"[0-9a-f]{64}", provenance_sha256) is None:
        raise ValueError("the independently reviewed provenance SHA-256 is required")
    overlay = ext2.native.PROJECT / "br2_external_dcentos/board/zynq/rootfs-overlay"
    expected = {name: ext2.pin(ext2.runtime.regular_bytes(overlay / name, 1024**2)) for name in DASHBOARD}
    key_before = ext2.pin(ext2.runtime.regular_bytes(key, 16384))
    previous = snapshot(previous_image, target, version, key)
    if previous["selection"] is None:
        raise ValueError("the baseline must already qualify for bundled-daemon settings")
    successor = snapshot(successor_image, target, version, key)
    for field in ("identifiers", "boot", "inode_custody", "runtime"):
        if previous[field] != successor[field]:
            raise ValueError("reviewed native ext2 successor differs in " + field)
    replacements = {**expected, PROVENANCE: {"sha256": provenance_sha256}}
    # The separately reviewed provenance pin covers its bytes and therefore its length.
    marker = successor["rows"].get(PROVENANCE, {})
    if marker.get("sha256") == provenance_sha256:
        replacements[PROVENANCE]["bytes"] = marker["bytes"]
    differences = reviewed_delta(previous["rows"], successor["rows"], replacements)
    if key_before != ext2.pin(ext2.runtime.regular_bytes(key, 16384)) or any(
        pin != ext2.pin(ext2.runtime.regular_bytes(overlay / name, 1024**2))
        for name, pin in expected.items()
    ):
        raise ValueError("review source or publisher key changed during comparison")
    supervisor = previous["selection"]["supervisor"]["sha256"]
    if successor["rows"][SUPERVISOR]["sha256"] != supervisor:
        raise ValueError("reviewed successor supervisor differs")
    return {"schema": "dcentos.native-sd-ext2-dashboard-review/v1", "board_target": target,
            "version": version, "publisher": key_before, "previous_image": previous["image"],
            "successor_image": successor["image"], "root": successor["root"], "supervisor_sha256": supervisor,
            "reviewed_changes": differences, "verified_paths": len(successor["rows"]),
            "catalog_record": {target: {successor["root"]["sha256"]: supervisor}}}


def write_catalog_candidate(path, result):
    """Publish an amended candidate without replacing existing operator output."""
    table = catalog.parse_catalog(CATALOG.read_bytes())
    target = result["board_target"]
    desired = result["catalog_record"][target]
    current = table.setdefault(target, {})
    if any(digest in current and current[digest] != supervisor
           for digest, supervisor in desired.items()):
        raise ValueError("an existing reviewed root has a conflicting supervisor")
    current.update(desired)
    with tempfile.TemporaryDirectory(prefix=".ext2-catalog-", dir=path.parent) as work:
        draft = Path(work) / "catalog.json"
        with draft.open("w", encoding="utf-8") as output:
            json.dump({"schema": catalog.SCHEMA, "targets": table}, output, indent=2, sort_keys=True)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        os.link(draft, path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--board-target", required=True, choices=sorted(catalog.TARGETS))
    parser.add_argument("--release-version", required=True, help="Exact shared signed beta release version")
    for argument in ("previous", "successor", "trusted-publisher-key"):
        parser.add_argument("--" + argument, required=True, type=Path)
    parser.add_argument("--provenance-sha256", required=True, help="Digest of the independently reviewed successor provenance file")
    parser.add_argument("--catalog-output", type=Path, help="Write the amended catalog to a new ordinary file")
    args = parser.parse_args()
    try:
        result = review(args.previous, args.successor, args.board_target, args.release_version,
                        args.trusted_publisher_key, args.provenance_sha256)
        if args.catalog_output is not None:
            write_catalog_candidate(args.catalog_output, result)
        print(json.dumps(result, indent=2, sort_keys=True))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(str(error), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

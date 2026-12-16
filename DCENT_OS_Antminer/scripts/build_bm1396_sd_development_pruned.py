#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compose DEVELOPMENT_ONLY BM1396 media with exact writer-entry pruning.

Retains the sealed predecessor's authentication, boot joins, inode observers,
normal runtime verification/reseal and special-family assembly/readback owners.
Only the exact environment-writer entry gains a bounded deletion allowance.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path

import build_bm1396_sd_development as predecessor
import removable_media_tools as pruning

common, inode, native, runtime = predecessor.common, predecessor.inode, predecessor.native, predecessor.runtime
media, boot, reader, TARGETS = predecessor.media, predecessor.boot, predecessor.reader, predecessor.TARGETS
capture_boot, capture_tree = predecessor.capture_boot, predecessor.capture_tree
squash_tree, ordinary_ledger = predecessor.squash_tree, predecessor.ordinary_ledger
dashboard, creation_mask = predecessor.dashboard, predecessor.creation_mask


def source_inputs(target):
    pins = predecessor.source_inputs(target)
    for path in (Path(__file__), Path(pruning.__file__),
                 Path(media.checked_path.__code__.co_filename),
                 Path(common.sign_release_artifact.__file__), Path(native.exports.__file__),
                 Path(native.provision_runtime_policy.__file__)):
        pins[str(path.relative_to(native.WORKSPACE))] = inode.pin(runtime.regular_bytes(path, 16 * 1024**2))
    return pins


def check_changes(before, after):
    original = dict(before)
    name = pruning.ENVIRONMENT_WRITER
    if name in after:
        raise ValueError("environment writer remains after removable-media preparation")
    if name in before:
        if before[name]["kind"] not in ("file", "symlink"):
            raise ValueError("writer cleanup cannot remove a directory or special entry")
        if before.get("usr/bin/fw_printenv") != after.get("usr/bin/fw_printenv"):
            raise ValueError("writer cleanup must preserve the read peer")
        original.pop(name)
    predecessor.check_changes(original, after)
    return {name: {"before": before.get(name), "after": after.get(name)}
            for name in sorted(before.keys() | after.keys()) if before.get(name) != after.get(name)}


def build(args):
    target = args.board_target
    if target not in TARGETS:
        raise ValueError("exact BM1396 S17e/T17e development target required")
    if os.geteuid() != 0:
        raise ValueError("run the ordinary-file composer under fakeroot")
    key, public = args.development_key.absolute(), args.development_public_key.absolute()
    public_raw = common.development_authority(key, public, args.carrier_public_key)
    job = args.job_root.absolute()
    if job.exists() or job.is_symlink():
        raise ValueError("preserve previous output; choose a new private job directory")
    carrier = reader.validate_bm1396_image(args.carrier, target, version=args.carrier_version,
                                          channel="beta", pubkey=args.carrier_public_key)
    source = runtime.regular_bytes(args.carrier, reader.IMAGE_BYTES)
    if inode.pin(source)["sha256"] != carrier["image_sha256"]:
        raise ValueError("BM1396 carrier changed after authentication")
    decoded, _, parts, _ = reader.native_contents(source, target)
    userspace, userspace_origin = common.userspace_input(args, parts["rootfs.ext2"])
    inherited = userspace_origin == "authenticated-carrier"
    frozen = source_inputs(target)
    with tempfile.TemporaryDirectory(prefix=".bm1396-boot-join-", dir=job.parent) as temporary:
        boot_files, boot_inputs, joined = capture_boot(target, parts, Path(temporary))
    job.mkdir(mode=0o700)
    binaries, images = job / "binaries", job / "images"
    binaries.mkdir(mode=0o700); images.mkdir(mode=0o700)
    for name in ("dcentrald", "dcentos-init", "dcentos-discovery"):
        native.install(binaries, name, runtime.regular_bytes(args.binaries / name, runtime.MAX_DAEMON, single_link=False), 0o755)
    identity = runtime.build_identity((binaries / "dcentrald").read_bytes())
    if identity["machine"] != 40 or identity["version"] != args.version or identity["public_key"] != public_raw:
        raise ValueError("current ARMv7 daemon must match explicit development key/version")
    rootfs = job / ("input-root.ext2" if inherited else "input-root.squashfs")
    rootfs.write_bytes(userspace)
    if inherited:
        before, contents, groups, sparse = capture_tree(decoded, rootfs, job)
    else:
        before, contents, groups = squash_tree(userspace)
        sparse = []
    root = job / "root"
    inode.materialize(root, before, contents, groups)
    source_board = runtime.regular_bytes(native.direct(root, "etc/dcentos/board_target"), 128).decode().strip()
    if source_board not in ((target,) if inherited else (target, "am1-s9", "am2-s19j")):
        raise ValueError("exact signed BM1396 target or canonical ARM userspace carrier required")
    original = runtime.verify(root, source_board, "beta", args.carrier_version if inherited else args.version,
                              args.carrier_public_key if inherited else public)
    # ext2 creates this empty recovery directory even for a SquashFS base.
    # Stage the exact format-owned addition so packed and prepared trees agree.
    lost_found = {"kind": "directory", "mode": 0o700, "uid": 0, "gid": 0}
    if "lost+found" in before:
        if before["lost+found"] != lost_found or any(name.startswith("lost+found/") for name in before):
            raise ValueError("empty root-owned ext2 recovery directory required")
    else:
        (root / "lost+found").mkdir(mode=0o700)
        os.chown(root / "lost+found", 0, 0)
    for name, destination in (("dcentrald", runtime.DAEMON), ("dcentos-init", "sbin/init"),
                              ("dcentos-discovery", "usr/bin/dcentos-discovery")):
        native.install(root, destination, (binaries / name).read_bytes(), 0o755)
    native.remove(root, "usr/bin/dcentrald")
    os.link(root / runtime.DAEMON, root / "usr/bin/dcentrald")
    native.install(root, "etc/dcentos-version", (args.version + "\n").encode())
    rebound = runtime.prepare(root, source_board, "beta", args.version, key, public)
    evidence = {"schema": "dcentos.development-bm1396-native-media/v2", "board_target": target,
        "version": args.version, "development_only": True, "release_grade": False,
        "writer_pruning": {"exact_path": pruning.ENVIRONMENT_WRITER, "read_peer_preserved": "usr/bin/fw_printenv"},
        "publication_authorized": False, "physical_qualification": "pending", "inherited_userspace": inherited,
        "userspace_origin": userspace_origin, "userspace_source_board": source_board,
        "userspace_root": inode.pin(userspace), "source_ordinary_metadata": ordinary_ledger(before),
        "carrier_image_sha256": carrier["image_sha256"], "carrier_version": args.carrier_version,
        "carrier_root": inode.pin(parts["rootfs.ext2"]), "original_runtime": original,
        "development_rebound_runtime": rebound, "boot_inputs": boot_inputs, "boot_join": joined,
        "source_inputs": frozen, "binaries": {n: native.pin(binaries / n) for n in ("dcentrald", "dcentos-init", "dcentos-discovery")},
        "sparse_inode_reads": sparse, "dashboard_origin": "authenticated-selected-userspace"}
    native.install(root, "etc/dcentos/development-media.json", (json.dumps(evidence, indent=2, sort_keys=True) + "\n").encode())
    for name, value in boot_files.items():
        (images / name).write_bytes(value)
    root_uuid, data_uuid = native.root_uuid(target), media.DATA_UUIDS[target]
    with common.scoped_signer(key, public), dashboard(root / "usr/share/dcentos-dashboard"), creation_mask():
        media.prepare_root(root, target, binaries, root_uuid, data_uuid, base_sha256=inode.pin(userspace)["sha256"])
        after = inode.host_tree(root)
        changes = check_changes(before, after)
        if ordinary_ledger(after) != evidence["source_ordinary_metadata"]:
            raise ValueError("family owner changed authenticated ordinary userspace metadata")
        for filename, size, kind, uid, label in (
            ("rootfs.ext2", reader.PARTITIONS[1][1] * 512, "ext2", root_uuid, "DCENT_BM1396_RT"),
            ("data.ext4", reader.PARTITIONS[2][1] * 512, "ext4", data_uuid, "DCENT_BM1396_DT")):
            native.new_filesystem(images / filename, size, kind, uid, label, root=root if kind == "ext2" else None)
        native.fat_image(images, {name: boot_files[name] for name in reader.BOOT_NAMES},
                         reader.PARTITIONS[0][1] * 512, "DCENT1396")
        image = media.assemble(images, target, args.version)
        destination = images / f"dcentos-{target}-DEVELOPMENT_ONLY.img"
        for suffix in (".manifest.json", ".runtime-image.json", ".runtime-image.sig", ""):
            Path(str(image) + suffix).rename(Path(str(destination) + suffix))
        image = destination
        sidecar = Path(str(image) + ".manifest.json")
        document = json.loads(sidecar.read_text())
        document.update(image=image.name, development_only=True, release_grade=False,
                        publication_authorized=False, inherited_userspace=inherited, development_evidence=evidence)
        sidecar.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
        common.sign_release_artifact.sign_artifact(argparse.Namespace(
            artifact=str(image), output_sig=str(image) + ".sig", key=str(key), pubkey=str(public)))
        observed = reader.validate_bm1396_image(image, target, version=args.version, channel="beta", pubkey=public)
    packed, _, packed_parts, ids = reader.native_contents(image.read_bytes(), target)
    packed_path = job / "packed-root.ext2"
    packed_path.write_bytes(packed_parts["rootfs.ext2"])
    packed_rows, _, _, _ = capture_tree(packed, packed_path, job)
    if packed_rows != after:
        raise ValueError("packed BM1396 bytes/owners/modes/links differ from prepared root")
    if any(packed_parts[name] != parts[name] for name in reader.BOOT_NAMES):
        raise ValueError("packed BM1396 boot differs from exact authenticated source")
    if source_inputs(target) != frozen or native.pin(args.carrier)["sha256"] != carrier["image_sha256"]:
        raise ValueError("BM1396 source/carrier changed during composition")
    result = {**evidence, "image_path": str(image), "image": native.pin(image),
        "independent_inspection": observed, "root_data_identity": ids,
        "original_inode_tree": before, "prepared_inode_tree": after, "intended_changes": changes,
        "packed_tree_matches_prepared": True, "source_carrier_unchanged": True,
        "device_contact": "none", "network_contact": "none"}
    (job / "development-result.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    warning = ("DEVELOPMENT ONLY. Explicit disposable signing authority.\n"
        "Userspace origin: " + userspace_origin + ". Current ARM binaries/source overlays.\n"
        "No physical boot/mining qualification, NAND installation or publication authority.\n"
        "Support open-source mining development: https://d-central.tech/fund/\n")
    for name in ("DEVELOPMENT_ONLY.txt", "TESTER_README.txt"):
        (images / name).write_text(warning)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--board-target", choices=sorted(TARGETS), required=True)
    for name in ("carrier", "carrier-public-key", "binaries", "development-key", "development-public-key", "job-root"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--userspace-rootfs", type=Path, help="Optional separately signed bounded SquashFS ARM base")
    parser.add_argument("--userspace-rootfs-sha256", help="Required exact lowercase digest with --userspace-rootfs")
    parser.add_argument("--carrier-version", required=True)
    parser.add_argument("--version", required=True)
    args = parser.parse_args()
    try:
        result = build(args)
        print(json.dumps({k: result[k] for k in ("board_target", "development_only", "release_grade", "image_path", "image")}, indent=2))
        return 0
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print("Development BM1396 composition failed: " + str(error), file=__import__("sys").stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

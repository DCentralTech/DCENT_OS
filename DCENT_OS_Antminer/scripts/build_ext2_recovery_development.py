#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Compose DEVELOPMENT_ONLY C43/BM1391 media with explicit server/recovery files.

An authenticated same-target carrier supplies only its exact boot closure.
Separately pinned, signed am1-s9 SquashFS supplies complete userspace custody.
Explicit dashboard server/recovery bytes join the source-owned file metadata.
Use ordinary files under fakeroot; no devices, mounts or target execution.
Support open-source mining development: https://d-central.tech/fund/
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

import build_bm1396_sd_development as metadata
import build_ext2_current_development as predecessor
import build_ext2_sd_development as inode
import removable_media_tools as pruning

common, native, runtime, reader = inode.common, inode.native, inode.runtime, inode.reader
TARGETS = inode.TARGETS


SERVER = predecessor.SERVER
RECOVERY = "root/web/static/recovery.html"
selected_server = predecessor.selected_server
server_row = predecessor.server_row


def selected_recovery(args):
    """Require an explicit digest and bounded, direct, single-link HTML input."""
    if re.fullmatch(r"[0-9a-f]{64}", args.dashboard_recovery_sha256) is None:
        raise ValueError("dashboard recovery requires a lowercase SHA-256 digest")
    path = args.dashboard_recovery.absolute()
    path = native.direct(Path(path.anchor), path.relative_to(path.anchor).as_posix())
    content = runtime.regular_bytes(path, 1024 * 1024)
    observed = inode.pin(content)
    if observed["sha256"] != args.dashboard_recovery_sha256:
        raise ValueError("dashboard recovery SHA-256 mismatch")
    return content, {"path": str(path), **observed}


def recovery_row(source, selected):
    """Preserve the authenticated ordinary file's full metadata and link group."""
    required = {"kind", "mode", "uid", "gid", "bytes", "sha256", "links", "hardlinks"}
    if (source is None or set(source) != required or source["kind"] != "file"
            or source["links"] != 1 or source["hardlinks"] != [RECOVERY]):
        raise ValueError("source recovery HTML must be an ordinary single-link file")
    return {**source, "bytes": selected["bytes"], "sha256": selected["sha256"]}


def install_recovery(root, before, content, selected):
    expected = recovery_row(before.get(RECOVERY), selected)
    if inode.host_tree(root).get(RECOVERY) != before[RECOVERY]:
        raise ValueError("recovery HTML source changed after authentication")
    native.install(root, RECOVERY, content, before[RECOVERY]["mode"])
    os.chown(native.direct(root, RECOVERY), before[RECOVERY]["uid"], before[RECOVERY]["gid"])
    if inode.host_tree(root).get(RECOVERY) != expected:
        raise ValueError("staged recovery differs from explicit bytes/source-owned metadata")


def check_changes(before, after, target, selected, recovery):
    expected = recovery_row(before.get(RECOVERY), recovery)
    if after.get(RECOVERY) != expected:
        raise ValueError("recovery replacement differs from explicit bytes/source-owned metadata")
    original = dict(before)
    original[RECOVERY] = expected
    predecessor.check_changes(original, after, target, selected)
    return {name: {"before": before.get(name), "after": after.get(name)}
            for name in sorted(before.keys() | after.keys()) if before.get(name) != after.get(name)}


def prepare_source(args, directory, content, selected, recovery_content, recovery):
    userspace, before, root, original = predecessor.prepare_source(args, directory, content, selected)
    install_recovery(root, before, recovery_content, recovery)
    return userspace, before, root, original


def source_inputs(target):
    pins = predecessor.source_inputs(target)
    for path in (Path(__file__), Path(native.assets.__file__),
                 native.PROJECT / "scripts/release_train.py",
                 native.PROJECT / "scripts/release_producer.py",
                 native.PROJECT / "dcentrald/dcentrald-common/src/board_desc.rs"):
        pins[str(path.relative_to(native.WORKSPACE))] = inode.pin(
            runtime.regular_bytes(path, 1024 * 1024))
    return pins


def build(args):
    target = args.board_target
    inode.family(target)
    if os.geteuid() != 0:
        raise ValueError("run the ordinary-file composer under fakeroot")
    key, public = args.development_key.absolute(), args.development_public_key.absolute()
    public_raw = common.development_authority(key, public, args.carrier_public_key)
    job = args.job_root.absolute()
    if job.exists() or job.is_symlink():
        raise ValueError("preserve previous output; choose a new private job directory")
    carrier = reader.validate_current_native_release(args.carrier, target, version=args.carrier_version,
                                                     channel="beta", pubkey=args.carrier_public_key)
    carrier_bytes = runtime.regular_bytes(args.carrier, 512 * 1024**2)
    if inode.pin(carrier_bytes)["sha256"] != carrier["image_sha256"]:
        raise ValueError("carrier changed after authentication")
    _, _, parts, _, _ = reader.native_contents(carrier_bytes, target)
    frozen = source_inputs(target)
    server_content, server_input = selected_server(args)
    recovery_content, recovery_input = selected_recovery(args)
    binary_inputs = {name: inode.pin(runtime.regular_bytes(
                         args.binaries / name, runtime.MAX_DAEMON, single_link=False))
                     for name in ("dcentrald", "dcentos-init", "dcentos-discovery")}
    with tempfile.TemporaryDirectory(prefix=".fresh-ext2-boot-join-", dir=job.parent) as temporary:
        inputs, origins, boot_join = inode.capture_boot(target, parts, Path(temporary))
    job.mkdir(mode=0o700)
    binaries, boots, images = job / "binaries", job / "boot-inputs", job / "images"
    for directory in (binaries, boots, images):
        directory.mkdir(mode=0o700)
    source_authority = inode.pin(runtime.regular_bytes(args.userspace_public_key, 16384))
    userspace, before, root, original_runtime = prepare_source(args, job, server_content, server_input, recovery_content, recovery_input)
    ordinary = metadata.ordinary_ledger(before)
    for name in ("dcentrald", "dcentos-init", "dcentos-discovery"):
        native.install(binaries, name, runtime.regular_bytes(args.binaries / name, runtime.MAX_DAEMON,
                                                            single_link=False), 0o755)
    if runtime.build_identity((binaries / "dcentrald").read_bytes()) != {
            "machine": 40, "version": args.version, "public_key": public_raw}:
        raise ValueError("sealed ARMv7 daemon must match explicit development key/version")
    for name, content in inputs.items():
        (boots / name).write_bytes(content)
    (job / "input-root.squashfs").write_bytes(userspace)
    # Preserve original source identity through the normal re-sign boundary;
    # the existing family owner then verifies/converts it to its exact target.
    recovery = {"kind": "directory", "mode": 0o700, "uid": 0, "gid": 0}
    if "lost+found" in before:
        if before["lost+found"] != recovery or any(name.startswith("lost+found/") for name in before):
            raise ValueError("empty root-owned format recovery directory required")
    else:
        (root / "lost+found").mkdir(mode=0o700)
        os.chown(root / "lost+found", 0, 0)
    for name, destination in (("dcentrald", runtime.DAEMON), ("dcentos-init", "sbin/init"),
                              ("dcentos-discovery", "usr/bin/dcentos-discovery")):
        native.install(root, destination, (binaries / name).read_bytes(), 0o755)
    native.remove(root, "usr/bin/dcentrald")
    os.link(root / runtime.DAEMON, root / "usr/bin/dcentrald")
    for name in ("dcentrald", "dcentos-init", "dcentos-discovery"):
        native.install(root, "etc/dcentos/" + name + ".sha256",
                       (native.pin(binaries / name)["sha256"] + "\n").encode())
    native.install(root, "etc/dcentos-version", (args.version + "\n").encode())
    rebound = runtime.prepare(root, "am1-s9", "beta", args.version, key, public)
    evidence = {"schema": "dcentos.development-recovery-ext2-native-media/v1", "board_target": target,
        "version": args.version, "development_only": True, "release_grade": False,
        "publication_authorized": False, "physical_qualification": "pending", "inherited_userspace": False,
        "userspace_origin": "supplied-authenticated-am1-s9-squashfs", "userspace_source_board": "am1-s9",
        "userspace_root": inode.pin(userspace), "userspace_authority": source_authority,
        "writer_pruning": {"exact_path": pruning.ENVIRONMENT_WRITER, "read_peer_preserved": "usr/bin/fw_printenv"},
        "source_ordinary_metadata": ordinary, "carrier_image_sha256": carrier["image_sha256"],
        "carrier_version": args.carrier_version, "carrier_root": inode.pin(parts["rootfs.ext2"]),
        "original_runtime": original_runtime, "development_rebound_runtime": rebound,
        "boot_inputs": origins, "boot_join": boot_join, "source_inputs": frozen,
        "binaries": {name: native.pin(binaries / name) for name in ("dcentrald", "dcentos-init", "dcentos-discovery")},
        "dashboard_origin": "authenticated-selected-userspace-spa-and-explicit-server-recovery",
        "dashboard_server": {**server_input, "source_row": before[SERVER],
                             "prepared_row": server_row(before[SERVER], server_input)},
        "dashboard_recovery": {**recovery_input, "source_row": before[RECOVERY],
                               "prepared_row": recovery_row(before[RECOVERY], recovery_input)},
        "binary_inputs": binary_inputs, "sparse_inode_reads": []}
    native.install(root, "etc/dcentos/development-media.json",
                   (json.dumps(evidence, indent=2, sort_keys=True) + "\n").encode())
    with common.scoped_signer(key, public), metadata.creation_mask():
        native._compose_verified_root(root, target, binaries, native.exports.producer_for(target),
                                      key, public, "beta", "board-default", "am1-s9", args.version)
        after = inode.host_tree(root)
        changes = check_changes(before, after, target, server_input, recovery_input)
        if metadata.ordinary_ledger(after) != ordinary:
            raise ValueError("family owner changed authenticated ordinary userspace metadata")
        with inode.epoch(inode.boot_epoch(target, parts)):
            image = native.assemble(root, images, target, boots)
        destination = images / f"dcentos-{target}-DEVELOPMENT_ONLY.img"
        for suffix in (".manifest.json", ".runtime-image.json", ".runtime-image.sig", ""):
            Path(str(image) + suffix).rename(Path(str(destination) + suffix))
        image = destination
        sidecar = Path(str(image) + ".manifest.json")
        document = json.loads(sidecar.read_text())
        document.update(development_only=True, release_grade=False, publication_authorized=False,
                        inherited_userspace=False, development_evidence=evidence, image=image.name)
        sidecar.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
        common.sign_release_artifact.sign_artifact(argparse.Namespace(
            artifact=str(image), output_sig=str(image) + ".sig", key=str(key), pubkey=str(public)))
        observed = reader.validate_current_native_release(image, target, version=args.version, channel="beta", pubkey=public)
    packed, _, packed_parts, _, ids = reader.native_contents(image.read_bytes(), target)
    packed_root = job / "packed-root.ext2"
    packed_root.write_bytes(packed_parts["rootfs.ext2"])
    packed_tree, _, _, sparse = metadata.capture_tree(packed, packed_root, job)
    if packed_tree != after:
        raise ValueError("packed bytes/owners/modes/link groups differ from prepared source")
    if any(packed_parts[name] != parts[name] for name in boot_join):
        raise ValueError("packed boot differs from authenticated same-target source")
    if (source_inputs(target) != frozen or native.pin(args.carrier)["sha256"] != carrier["image_sha256"]
            or native.pin(args.userspace_rootfs) != inode.pin(userspace)
            or inode.pin(runtime.regular_bytes(args.userspace_public_key, 16384)) != source_authority
            or selected_server(args)[1] != server_input
            or selected_recovery(args)[1] != recovery_input
            or any(inode.pin(runtime.regular_bytes(args.binaries / name, runtime.MAX_DAEMON,
                                                  single_link=False)) != value
                   for name, value in binary_inputs.items())):
        raise ValueError("source/carrier changed during composition")
    result = {**evidence, "image_path": str(image), "image": native.pin(image),
        "independent_inspection": observed, "root_data_identity": ids, "original_inode_tree": before,
        "prepared_inode_tree": after, "intended_changes": changes, "packed_sparse_inode_reads": sparse,
        "packed_tree_matches_prepared": True, "source_carrier_unchanged": True,
        "device_contact": "none", "network_contact": "none"}
    (job / "development-result.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    warning = ("DEVELOPMENT ONLY. Explicit disposable signing authority.\n"
               "Authenticated am1-s9 userspace; exact same-target boot carrier; explicit server/recovery and ARM tuple.\n"
               "No physical boot/mining qualification, onboard installer or publication authority.\n"
               "Support open-source mining development: https://d-central.tech/fund/\n")
    for name in ("DEVELOPMENT_ONLY.txt", "TESTER_README.txt"):
        (images / name).write_text(warning)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--board-target", choices=sorted(TARGETS), required=True)
    for name in ("carrier", "carrier-public-key", "binaries", "development-key", "development-public-key",
                 "userspace-rootfs", "userspace-public-key", "dashboard-server", "dashboard-recovery", "job-root"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--userspace-rootfs-sha256", required=True)
    parser.add_argument("--dashboard-server-sha256", required=True)
    parser.add_argument("--dashboard-recovery-sha256", required=True)
    parser.add_argument("--carrier-version", required=True)
    parser.add_argument("--version", required=True)
    try:
        result = build(parser.parse_args())
        print(json.dumps({k: result[k] for k in ("board_target", "development_only", "image_path", "image")}, indent=2))
        return 0
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print("Current ext2 development composition failed: " + str(error), file=__import__("sys").stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Compose DEVELOPMENT_ONLY C43/BM1391 SD media with signed AM1 userspace.

An authenticated same-target carrier supplies only its exact boot closure.
Separately pinned, signed am1-s9 SquashFS supplies complete userspace custody.
Use ordinary files under fakeroot; no devices, mounts or target execution.
Support open-source mining development: https://d-central.tech/fund/
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import subprocess
import tempfile
from pathlib import Path

import build_bm1396_sd_development as metadata
import build_ext2_sd_development as inode

common, native, runtime, reader = inode.common, inode.native, inode.runtime, inode.reader
TARGETS = inode.TARGETS


def cleanup_paths(target):
    """Read removal declarations from the exact selected, unchanged owners."""
    owner, _, _, _ = inode.family(target)
    tree = ast.parse(runtime.regular_bytes(Path(owner.__file__), 1024**2))
    function = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "prepare_root")
    foreign = [n.value for n in ast.walk(function) if isinstance(n, ast.Assign)
               and any(isinstance(t, ast.Name) and t.id == "foreign_files" for t in n.targets)]
    services = [n.iter for n in function.body if isinstance(n, ast.For)
                and isinstance(n.target, ast.Name) and n.target.id == "name"
                and isinstance(n.iter, ast.Tuple) and n.iter.elts
                and all(isinstance(p, ast.Constant) and isinstance(p.value, str)
                        and p.value.startswith("S") for p in n.iter.elts)]
    if len(foreign) != 1 or len(services) != 1:
        raise ValueError("canonical family cleanup declaration changed")
    foreign, services = ast.literal_eval(foreign[0]), ast.literal_eval(services[0])
    if (not isinstance(foreign, tuple) or not isinstance(services, tuple)
            or any(not isinstance(p, str) or not p for p in foreign)
            or any(not isinstance(p, str) or not p.startswith("S") or "/" in p for p in services)):
        raise ValueError("literal family removal paths required")
    # Common release preparation has one top-level removal loop. Do not admit
    # removals from another board's conditional branch or copy a policy list.
    tree = ast.parse(runtime.regular_bytes(Path(native.__file__), 1024**2))
    function = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_compose_verified_root")
    loops = [n for n in function.body if isinstance(n, ast.For)
             and isinstance(n.target, ast.Name) and n.target.id == "name"
             and isinstance(n.iter, ast.Tuple) and len(n.body) == 1
             and isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Call)
             and ast.unparse(n.body[0].value) == "remove(root, name)"]
    if len(loops) != 1 or len(loops[0].body) != 1:
        raise ValueError("canonical common removal declaration changed")
    call = loops[0].body[0]
    if (not isinstance(call, ast.Expr) or not isinstance(call.value, ast.Call)
            or ast.unparse(call.value) != "remove(root, name)"):
        raise ValueError("canonical common removal operation changed")
    common_removals = ast.literal_eval(loops[0].iter)
    if not isinstance(common_removals, tuple) or any(not isinstance(p, str) for p in common_removals):
        raise ValueError("literal common removal paths required")
    return set(foreign) | {"etc/init.d/" + p for p in services} | set(common_removals)


def check_changes(before, after, target):
    """Extend frozen custody only for actual owner-declared regular deletions."""
    original = dict(before)
    for name in cleanup_paths(target):
        if name in before and name not in after:
            if before[name]["kind"] != "file":
                raise ValueError("declared cleanup must remove a regular file: " + name)
            original.pop(name)
    compared = dict(after)
    recovery = {"kind": "directory", "mode": 0o700, "uid": 0, "gid": 0}
    if "lost+found" not in before and after.get("lost+found") == recovery:
        if any(name.startswith("lost+found/") for name in after):
            raise ValueError("fresh recovery directory must remain empty")
        compared.pop("lost+found")
    inode.check_changes(original, compared, target)
    return {name: {"before": before.get(name), "after": after.get(name)}
            for name in sorted(before.keys() | after.keys()) if before.get(name) != after.get(name)}


def capture_source(args, directory):
    content, _ = common.userspace_input(args, b"")
    if getattr(args, "userspace_rootfs", None) is None:
        raise ValueError("explicit signed AM1 SquashFS input required")
    rows, contents, groups = metadata.squash_tree(content)
    root = directory / "root"
    inode.materialize(root, rows, contents, groups)
    source_board = runtime.regular_bytes(native.direct(root, "etc/dcentos/board_target"), 128).decode().strip()
    if source_board != "am1-s9":
        raise ValueError("genuine signed am1-s9 source identity required")
    original = runtime.verify(root, source_board, "beta", args.version, args.userspace_public_key)
    return content, rows, root, original


def source_inputs(target):
    pins = inode.source_inputs(target)
    extra = [Path(__file__), Path(metadata.__file__), Path(metadata.media.__file__),
             Path(metadata.boot.__file__), Path(metadata.reader.__file__), Path(reader.__file__),
             Path(common.sign_release_artifact.__file__), Path(native.exports.__file__),
             Path(native.boot_assets.__file__), Path(native.current_release.__file__),
             Path(native.provision_runtime_policy.__file__),
             native.WORKSPACE / "projects/dcent-toolbox/src/dcent_toolbox/core/squashfs_files.py",
             native.WORKSPACE / "projects/dcent-toolbox/src/dcent_toolbox/core/bm1391_sd_media.py",
             native.WORKSPACE / "projects/dcent-toolbox/src/dcent_toolbox/core/c43_native_image.py",
             native.PROJECT / "scripts/source_closure.py", native.PROJECT / "scripts/held_assets.py"]
    for path in extra:
        pins[str(path.relative_to(native.WORKSPACE))] = inode.pin(runtime.regular_bytes(path, 16 * 1024**2))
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
    with tempfile.TemporaryDirectory(prefix=".fresh-ext2-boot-join-", dir=job.parent) as temporary:
        inputs, origins, boot_join = inode.capture_boot(target, parts, Path(temporary))
    job.mkdir(mode=0o700)
    binaries, boots, images = job / "binaries", job / "boot-inputs", job / "images"
    for directory in (binaries, boots, images):
        directory.mkdir(mode=0o700)
    source_authority = inode.pin(runtime.regular_bytes(args.userspace_public_key, 16384))
    userspace, before, root, original_runtime = capture_source(args, job)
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
    evidence = {"schema": "dcentos.development-fresh-ext2-native-media/v1", "board_target": target,
        "version": args.version, "development_only": True, "release_grade": False,
        "publication_authorized": False, "physical_qualification": "pending", "inherited_userspace": False,
        "userspace_origin": "supplied-authenticated-am1-s9-squashfs", "userspace_source_board": "am1-s9",
        "userspace_root": inode.pin(userspace), "userspace_authority": source_authority,
        "source_ordinary_metadata": ordinary, "carrier_image_sha256": carrier["image_sha256"],
        "carrier_version": args.carrier_version, "carrier_root": inode.pin(parts["rootfs.ext2"]),
        "original_runtime": original_runtime, "development_rebound_runtime": rebound,
        "boot_inputs": origins, "boot_join": boot_join, "source_inputs": frozen,
        "binaries": {name: native.pin(binaries / name) for name in ("dcentrald", "dcentos-init", "dcentos-discovery")},
        "dashboard_origin": "authenticated-selected-userspace", "sparse_inode_reads": []}
    native.install(root, "etc/dcentos/development-media.json",
                   (json.dumps(evidence, indent=2, sort_keys=True) + "\n").encode())
    with common.scoped_signer(key, public), metadata.creation_mask():
        native._compose_verified_root(root, target, binaries, native.exports.producer_for(target),
                                      key, public, "beta", "board-default", "am1-s9", args.version)
        after = inode.host_tree(root)
        changes = check_changes(before, after, target)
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
            or inode.pin(runtime.regular_bytes(args.userspace_public_key, 16384)) != source_authority):
        raise ValueError("source/carrier changed during composition")
    result = {**evidence, "image_path": str(image), "image": native.pin(image),
        "independent_inspection": observed, "root_data_identity": ids, "original_inode_tree": before,
        "prepared_inode_tree": after, "intended_changes": changes, "packed_sparse_inode_reads": sparse,
        "packed_tree_matches_prepared": True, "source_carrier_unchanged": True,
        "device_contact": "none", "network_contact": "none"}
    (job / "development-result.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    warning = ("DEVELOPMENT ONLY. Explicit disposable signing authority.\n"
               "Authenticated am1-s9 userspace; exact same-target boot carrier; current supplied ARM tuple.\n"
               "No physical boot/mining qualification, onboard installer or publication authority.\n"
               "Support open-source mining development: https://d-central.tech/fund/\n")
    for name in ("DEVELOPMENT_ONLY.txt", "TESTER_README.txt"):
        (images / name).write_text(warning)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--board-target", choices=sorted(TARGETS), required=True)
    for name in ("carrier", "carrier-public-key", "binaries", "development-key", "development-public-key",
                 "userspace-rootfs", "userspace-public-key", "job-root"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--userspace-rootfs-sha256", required=True)
    parser.add_argument("--carrier-version", required=True)
    parser.add_argument("--version", required=True)
    try:
        result = build(parser.parse_args())
        print(json.dumps({k: result[k] for k in ("board_target", "development_only", "image_path", "image")}, indent=2))
        return 0
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print("Fresh ext2 development composition failed: " + str(error), file=__import__("sys").stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

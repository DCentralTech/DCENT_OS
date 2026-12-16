#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Compose DEVELOPMENT_ONLY C43/BM1391 media from a signed same-target carrier.

Inherits authenticated userspace, not a fresh Buildroot build. Uses ordinary
files under fakeroot; no mount, device, network or target execution. Exact boot
and root preparation stay with the existing family owners and independent reader.
Support open-source mining development: https://d-central.tech/fund/
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import struct
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path

import build_native_sd_development as common
import prepare_bm1391_sd_boot as bm1391_boot
import prepare_bm1391_sd_image as bm1391
import prepare_c43_sd_image as c43
import removable_media_tools as pruning
from source_closure import BM1391_NATIVE_INPUTS, C43_NATIVE_INPUTS

native, runtime, reader = common.native, common.runtime, common.reader
TARGETS = frozenset(c43.TARGETS) | frozenset(bm1391.TARGETS)
DASHBOARD_FILES = ("etc/init.d/S80dashboard", "root/web/server.py")


def pin(data):
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def family(target):
    if target not in TARGETS:
        raise ValueError("exact existing C43/BM1391 ext2 target required")
    return (c43, c43, C43_NATIVE_INPUTS, "c43") if target in c43.TARGETS else (
        bm1391, bm1391_boot, BM1391_NATIVE_INPUTS, "bm1391")


@contextmanager
def epoch(value):
    previous = os.environ.get("SOURCE_DATE_EPOCH")
    try:
        os.environ["SOURCE_DATE_EPOCH"] = str(value)
        yield
    finally:
        if previous is None:
            os.environ.pop("SOURCE_DATE_EPOCH", None)
        else:
            os.environ["SOURCE_DATE_EPOCH"] = previous


def boot_epoch(target, parts):
    owner, _, _, prefix = family(target)
    if owner is not c43:
        return struct.unpack_from(">I", parts["uImage"], 8)[0]
    properties = c43.fdt_properties(parts[prefix + "-fabric.itb"])
    timestamp = properties.get(("", "timestamp"))
    if timestamp is None or len(timestamp) != 4:
        raise ValueError("authenticated C43 FIT timestamp required")
    return struct.unpack(">I", timestamp)[0]


def capture_boot(target, parts, directory):
    """Join all six existing derived boot outputs to this authenticated image."""
    owner, boot, closure, prefix = family(target)
    raw, derived = directory / "raw", directory / "derived"
    raw.mkdir(); derived.mkdir()
    origins = {}
    held = common.held_root(native.WORKSPACE)
    if len(closure) != len(boot.PINS):
        raise ValueError("raw source closure differs from its existing boot owner")
    for name, relative in zip(boot.PINS, closure):
        base, source = common.input_location(native.WORKSPACE, relative, held)
        content = runtime.regular_bytes(base / source, 16 * 1024**2)
        (raw / name).write_bytes(content)
        origins[name] = {"source": relative, **pin(content)}
    if owner is c43:
        # Preserve the authenticated FIT's timestamp while deriving its bytes.
        with epoch(boot_epoch(target, parts)):
            boot.prepare_boot(derived, raw)
    else:
        boot.prepare_boot(derived, raw, target)
    names = ("BOOT.BIN", "uImage", "devicetree.dtb", prefix + "-system.bin",
             prefix + "-fabric.itb", "uEnv.txt")
    joined = {}
    for name in names:
        content = runtime.regular_bytes(derived / name, 16 * 1024**2)
        if content != parts.get(name):
            raise ValueError("derived boot bytes differ from authenticated carrier: " + name)
        joined[name] = pin(content)
    return {name: (raw / name).read_bytes() for name in boot.PINS}, origins, joined


def sparse_bytes(number, inode, source, directory):
    """Read a bounded sparse regular inode with system debugfs, without a mount."""
    size = struct.unpack_from("<I", inode, 4)[0]
    # i_blocks includes indirect metadata and cannot identify a small hole by
    # comparison with logical size. Ask the filesystem's read-only checker to
    # reject corrupt allocation before its reader supplies zero-filled holes.
    native.command("/usr/sbin/e2fsck", "-f", "-n", source)
    with tempfile.TemporaryDirectory(prefix=".sparse-", dir=directory) as temporary:
        output = Path(temporary) / "inode-output"
        native.command("/usr/sbin/debugfs", "-R", f"dump <{number}> inode-output", source,
                       cwd=temporary)
        info = output.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size != size:
            raise ValueError("debugfs did not produce the exact bounded regular inode")
        content = output.read_bytes()
    if len(content) != size:
        raise ValueError("sparse inode changed during readback")
    return content


def capture_tree(root, source, directory):
    """Snapshot original inode ownership, links and bytes before materialization.

    The canonical ExtFiles owner validates geometry, allocation and ordinary
    file/directory reads. Sparse inherited libraries use a read-only tool;
    no verifier rule is relaxed or copied into the canonical parser.
    """
    fs, rows, contents, groups, directories, sparse = root.fs, {}, {}, {}, set(), []
    if runtime.regular_bytes(source, len(fs.raw)) != fs.raw:
        raise ValueError("ext2 readback source differs from immutable snapshot")

    def visit(number, path, parent, depth):
        if depth > 64 or len(rows) >= 16384 or len(path) > 4096:
            raise ValueError("bounded ext2 tree required")
        raw = fs.inode(number)
        mode, uid = struct.unpack_from("<HH", raw)
        gid, links = struct.unpack_from("<HH", raw, 24)
        kind = stat.S_IFMT(mode)
        if uid or gid or any(raw[120:124]) or kind not in (stat.S_IFDIR, stat.S_IFREG, stat.S_IFLNK):
            raise ValueError("root-owned directory, regular file or inline symlink required")
        row = {"mode": stat.S_IMODE(mode), "uid": uid, "gid": gid}
        rows[path] = row
        if kind == stat.S_IFDIR:
            if number in directories:
                raise ValueError("ext2 directory alias or cycle")
            directories.add(number)
            entries = fs.entries(number)
            if entries.get(".") != number or entries.get("..") != parent:
                raise ValueError("ext2 parent/dot identity differs")
            row["kind"] = "directory"
            for name, child in sorted(entries.items()):
                if name in (".", ".."):
                    continue
                if any(ord(c) < 32 for c in name) or "\\" in name:
                    raise ValueError("canonical ext2 component required")
                visit(child, path + "/" + name if path else name, number, depth + 1)
        else:
            groups.setdefault(number, []).append(path)
            row["links"] = links
            if kind == stat.S_IFLNK:
                entry = root._entry(path)
                if links != 1:
                    raise ValueError("unique inline symlink required")
                row.update(kind="symlink", target=entry[5].decode("utf-8"))
            else:
                row["kind"] = "file"
                if number not in contents:
                    try:
                        data = fs.contents(number, maximum=runtime.MAX_DAEMON, expected_links=links)
                    except ValueError as error:
                        if str(error) != "file references an unallocated or invalid block":
                            raise
                        # Independently retain the same owner/mode/size boundary.
                        size = struct.unpack_from("<I", raw, 4)[0]
                        if mode & 0o022 or not 0 <= size <= runtime.MAX_DAEMON or struct.unpack_from("<I", raw, 108)[0]:
                            raise ValueError("bounded protected sparse inode required") from error
                        data = sparse_bytes(number, raw, source, directory)
                        sparse.append({"path": path, "inode": number, **pin(data)})
                    contents[number] = data
                row.update(pin(contents[number]))
    visit(2, "", 2, 0)
    for paths in groups.values():
        if any(rows[path]["links"] != len(paths) for path in paths):
            raise ValueError("ext2 hardlink count differs from complete tree")
        for path in paths:
            rows[path]["hardlinks"] = sorted(paths)
    return rows, contents, groups, sparse


def host_tree(root):
    rows, groups = {}, {}
    for path in [root, *sorted(root.rglob("*"))]:
        name, info = str(path.relative_to(root)), path.lstat()
        if name == ".":
            name = ""
        row = {"mode": stat.S_IMODE(info.st_mode), "uid": info.st_uid, "gid": info.st_gid}
        if stat.S_ISDIR(info.st_mode):
            row["kind"] = "directory"
        elif stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
            groups.setdefault((info.st_dev, info.st_ino), []).append(name)
            row["links"] = info.st_nlink
            if stat.S_ISLNK(info.st_mode):
                row.update(kind="symlink", target=os.readlink(path))
            else:
                row.update(kind="file", **pin(path.read_bytes()))
        else:
            raise ValueError("unexpected materialized special file")
        rows[name] = row
    for paths in groups.values():
        for name in paths:
            rows[name]["hardlinks"] = sorted(paths)
    return rows


def materialize(root, rows, contents, groups):
    root.mkdir()
    for name, row in sorted(rows.items(), key=lambda item: (item[0].count("/"), item[0])):
        if row["kind"] == "directory":
            path = root / name
            if name:
                path.mkdir()
            path.chmod(row["mode"])
            os.chown(path, row["uid"], row["gid"])
    # Never follow an inherited symlink while creating a file or directory.
    for inode, paths in groups.items():
        first, *aliases = paths
        row, path = rows[first], root / first
        if row["kind"] == "file":
            path.write_bytes(contents[inode]); path.chmod(row["mode"])
            os.chown(path, row["uid"], row["gid"])
            for alias in aliases:
                os.link(path, root / alias)
    for name, row in rows.items():
        if row["kind"] == "symlink":
            os.symlink(row["target"], root / name)
            os.chown(root / name, row["uid"], row["gid"], follow_symlinks=False)
    if host_tree(root) != rows:
        raise ValueError("materialized root differs from original inode snapshot")


def source_inputs(target):
    owner, boot, _, _ = family(target)
    paths = [*owner.OVERLAY.rglob("*"),
             *owner.COMMON_OVERLAY.joinpath("usr/libexec/dcentos").glob("dcentrald-*.sh"),
             *(owner.ZYNQ_OVERLAY / name for name in (
                 "etc/init.d/S82dcentrald", "etc/init.d/S50dropbear", "usr/sbin/dcent-enable-ssh", *DASHBOARD_FILES)),
             native.PROJECT / f"dcentrald/configs/beta/{target}-baked-default.toml",
             native.provision_runtime_policy.POLICY, native.provision_runtime_policy.HELPER,
             Path(__file__), Path(common.__file__), Path(native.__file__), Path(runtime.__file__),
             Path(owner.__file__), Path(boot.__file__), Path(pruning.__file__)]
    return {str(path.relative_to(native.WORKSPACE)): pin(runtime.regular_bytes(path, 16 * 1024**2))
            for path in paths if path.is_file()}


def current_dashboard(target, frozen):
    owner, _, _, _ = family(target)
    files = {}
    for name in DASHBOARD_FILES:
        path = owner.ZYNQ_OVERLAY / name
        content = runtime.regular_bytes(path, 1024**2)
        if frozen.get(str(path.relative_to(native.WORKSPACE))) != pin(content):
            raise ValueError("dashboard source changed during capture: " + name)
        files[name] = content
    return files


def install_current_dashboard(root, before, dashboard):
    """Replace the two source-owned dashboard bodies with carrier metadata intact."""
    expected = {}
    for name, content in dashboard.items():
        entry = before.get(name, {})
        if (entry.get("kind") != "file" or entry.get("hardlinks") != [name]
                or entry.get("uid") != 0 or entry.get("gid") != 0 or entry["mode"] & 0o022):
            raise ValueError("protected direct dashboard carrier file required: " + name)
        expected[name] = {**entry, **pin(content)}
    for name, content in dashboard.items():
        native.install(root, name, content, expected[name]["mode"])
    return expected


def check_changes(before, after, target):
    """Keep all inherited account/userspace bytes outside family-owned outputs."""
    owner, _, _, prefix = family(target)
    allowed = {str(p.relative_to(owner.OVERLAY)) for p in owner.OVERLAY.rglob("*") if p.is_file()}
    allowed |= {"usr/libexec/dcentos/" + p.name for p in (owner.COMMON_OVERLAY / "usr/libexec/dcentos").glob("dcentrald-*.sh")}
    allowed |= {"sbin/init", "usr/bin/dcentrald", "usr/local/bin/dcentrald", "usr/bin/dcentos-discovery",
                "etc/dcentos-version", "etc/dcentrald.toml", "etc/dcentrald-target.conf", "etc/hostname",
                "etc/init.d/S82dcentrald", "etc/init.d/S50dropbear", "usr/sbin/dcent-enable-ssh",
                "usr/libexec/dcentos/mutation-policy.sh"}
    allowed |= {"etc/dcentos/" + name for name in (
        "board_target", "board_family", "platform", "release-image", "mutation_policy", "runtime-image.json",
        "runtime-image.sig", "development-media.json", "dcentrald.sha256", "dcentrald.md5", "dcentos-init.sha256",
        "dcentos-discovery.sha256", prefix + "-bitstream.sha256", prefix + "-root-uuid", prefix + "-data-uuid",
        prefix + "-runtime-inputs.json", prefix + "-userspace-source.json")}
    changed = {name: {"before": before.get(name), "after": after.get(name)}
               for name in sorted(before.keys() | after.keys()) if before.get(name) != after.get(name)}
    if set(changed) - allowed:
        raise ValueError("unexpected inherited userspace mutation: " + ", ".join(sorted(set(changed) - allowed)))
    return changed


def checked_environment_writer_removal(before, after):
    """Identify the canonical writer removal and verify the read peer."""
    writer = pruning.ENVIRONMENT_WRITER
    if writer in after:
        raise ValueError("environment writer remains after removable-media preparation")
    if writer not in before:
        return None
    if before[writer]["kind"] not in ("file", "symlink"):
        raise ValueError("writer cleanup cannot remove a directory or special entry")
    if before.get("usr/bin/fw_printenv") != after.get("usr/bin/fw_printenv"):
        raise ValueError("writer cleanup must preserve the read peer")
    return writer


def check_inherited_root_changes(before, after, target):
    """Account for the canonical removable-media environment writer cleanup."""
    writer = checked_environment_writer_removal(before, after)
    if writer is None:
        return check_changes(before, after, target)
    retained = dict(before)
    removed = retained.pop(writer)
    changes = check_changes(retained, after, target)
    changes[writer] = {"before": removed, "after": None}
    return changes


def build(args):
    target = args.board_target
    family(target)
    if os.geteuid() != 0:
        raise ValueError("run the ordinary-file composer under fakeroot")
    key, public = args.development_key.absolute(), args.development_public_key.absolute()
    public_raw = common.development_authority(key, public, args.carrier_public_key)
    job = args.job_root.absolute()
    if job.exists() or job.is_symlink():
        raise ValueError("preserve previous output; choose a new private job directory")
    carrier, source = common.authenticated_carrier(
        args.carrier, target, args.carrier_version, args.carrier_public_key
    )
    decoded, _, parts, _, _ = reader.native_contents(source, target)
    frozen = source_inputs(target)
    dashboard = current_dashboard(target, frozen)
    with tempfile.TemporaryDirectory(prefix=".ext2-boot-join-", dir=job.parent) as temporary:
        inputs, origins, boot_join = capture_boot(target, parts, Path(temporary))
    job.mkdir(mode=0o700)
    binaries, boots, images = job / "binaries", job / "boot-inputs", job / "images"
    for directory in (binaries, boots, images):
        directory.mkdir(mode=0o700)
    for name in ("dcentrald", "dcentos-init", "dcentos-discovery"):
        native.install(binaries, name, runtime.regular_bytes(args.binaries / name, runtime.MAX_DAEMON, single_link=False), 0o755)
    identity = runtime.build_identity((binaries / "dcentrald").read_bytes())
    if identity["machine"] != 40 or identity["version"] != args.version or identity["public_key"] != public_raw:
        raise ValueError("sealed ARMv7 daemon must match explicit development key/version")
    for name, data in inputs.items():
        (boots / name).write_bytes(data)
    rootfs = job / "input-root.ext2"
    rootfs.write_bytes(parts["rootfs.ext2"])
    before, content, groups, sparse = capture_tree(decoded, rootfs, job)
    root = job / "root"
    materialize(root, before, content, groups)
    original_runtime = runtime.verify(root, target, "beta", args.carrier_version, args.carrier_public_key)
    dashboard_rows = install_current_dashboard(root, before, dashboard)
    # Only after independent carrier/owner checks and old runtime verification,
    # bind this exact same-target staged root to the explicit development tuple.
    for name, destination in (("dcentrald", runtime.DAEMON), ("dcentos-init", "sbin/init"),
                              ("dcentos-discovery", "usr/bin/dcentos-discovery")):
        native.install(root, destination, (binaries / name).read_bytes(), 0o755)
    native.remove(root, "usr/bin/dcentrald")
    os.link(root / runtime.DAEMON, root / "usr/bin/dcentrald")
    for name in ("dcentrald", "dcentos-init", "dcentos-discovery"):
        native.install(root, "etc/dcentos/" + name + ".sha256", (native.pin(binaries / name)["sha256"] + "\n").encode())
    native.install(root, "etc/dcentos-version", (args.version + "\n").encode())
    rebound = runtime.prepare(root, target, "beta", args.version, key, public)
    evidence = {"schema": "dcentos.development-ext2-native-media/v1", "board_target": target,
                "version": args.version, "development_only": True, "release_grade": False,
                "publication_authorized": False, "physical_qualification": "pending",
                "inherited_userspace": True, "userspace_origin": "authenticated-same-target-ext2-carrier",
                "carrier_image_sha256": carrier["image_sha256"], "carrier_version": args.carrier_version,
                "carrier_root": pin(parts["rootfs.ext2"]), "original_runtime": original_runtime,
                "development_rebound_runtime": rebound, "boot_inputs": origins, "boot_join": boot_join,
                "source_inputs": frozen, "dashboard_source": {name: pin(body) for name, body in dashboard.items()},
                "binaries": {n: native.pin(binaries / n) for n in ("dcentrald", "dcentos-init", "dcentos-discovery")},
                "sparse_inode_reads": sparse, "debugfs": {**native.pin(Path("/usr/sbin/debugfs")),
                    "path": "/usr/sbin/debugfs", "version": subprocess.run(["/usr/sbin/debugfs", "-V"], capture_output=True, check=True).stderr.decode().strip()},
                "sparse_allocation_checker": {"path": "/usr/sbin/e2fsck", **native.pin(Path("/usr/sbin/e2fsck"))}}
    native.install(root, "etc/dcentos/development-media.json", (json.dumps(evidence, indent=2, sort_keys=True) + "\n").encode())
    with common.scoped_signer(key, public):
        native._compose_verified_root(root, target, binaries, native.exports.producer_for(target),
                                      key, public, "beta", "board-default", target, args.version)
        after = host_tree(root)
        changes = check_inherited_root_changes({**before, **dashboard_rows}, after, target)
        changes.update({name: {"before": before[name], "after": row}
                        for name, row in dashboard_rows.items() if before[name] != row})
        # The unchanged C43 assembler derives its FIT again. Reuse the same
        # authenticated timestamp at this second boundary as at the raw join.
        with epoch(boot_epoch(target, parts)):
            image = native.assemble(root, images, target, boots)
        destination = images / f"dcentos-{target}-DEVELOPMENT_ONLY.img"
        for suffix in (".manifest.json", ".runtime-image.json", ".runtime-image.sig", ""):
            Path(str(image) + suffix).rename(Path(str(destination) + suffix))
        image = destination
        sidecar = Path(str(image) + ".manifest.json")
        doc = json.loads(sidecar.read_text())
        doc.update(development_only=True, release_grade=False, publication_authorized=False,
                   inherited_userspace=True, development_evidence=evidence, image=image.name)
        sidecar.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
        common.sign_release_artifact.sign_artifact(argparse.Namespace(
            artifact=str(image), output_sig=str(image) + ".sig", key=str(key), pubkey=str(public)))
        observed = reader.validate_current_native_release(image, target, version=args.version, channel="beta", pubkey=public)
    packed, _, packed_parts, _, ids = reader.native_contents(image.read_bytes(), target)
    packed_root = job / "packed-root.ext2"
    packed_root.write_bytes(packed_parts["rootfs.ext2"])
    packed_tree, _, _, _ = capture_tree(packed, packed_root, job)
    if packed_tree != after:
        raise ValueError("actual packed root bytes/owners/modes/link groups differ from prepared tree")
    if any(packed_parts[name] != parts[name] for name in boot_join):
        raise ValueError("packed boot differs from authenticated same-target source join")
    if source_inputs(target) != frozen or native.pin(args.carrier)["sha256"] != common.carrier_file_sha256(carrier):
        raise ValueError("source/carrier changed during composition")
    result = {**evidence, "image_path": str(image), "image": native.pin(image),
              "independent_inspection": observed, "root_data_identity": ids,
              "original_inode_tree": before, "prepared_inode_tree": after,
              "intended_changes": changes, "packed_tree_matches_prepared": True,
              "source_carrier_unchanged": True, "device_contact": "none", "network_contact": "none"}
    if "source_archive" in carrier:
        result["carrier_archive"] = carrier["source_archive"]
    (job / "development-result.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    warning = ("DEVELOPMENT ONLY. Disposable development signing authority.\n"
               "Inherited authenticated same-target userspace; current ARM binaries/source overlays.\n"
               "No physical boot/mining qualification, onboard installer or publication authority.\n"
               "Support open-source mining development: https://d-central.tech/fund/\n")
    for name in ("DEVELOPMENT_ONLY.txt", "TESTER_README.txt"):
        (images / name).write_text(warning)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--board-target", choices=sorted(TARGETS), required=True)
    parser.add_argument("--carrier", type=Path, required=True,
                        help="Native SD bundle, image with adjacent detached .sig, or signed native SD ZIP.")
    for name in ("carrier-public-key", "binaries", "development-key", "development-public-key", "job-root"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--carrier-version", required=True)
    parser.add_argument("--version", required=True)
    args = parser.parse_args()
    try:
        result = build(args)
        print(json.dumps({k: result[k] for k in ("board_target", "development_only", "release_grade", "image_path", "image")}, indent=2))
        return 0
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print("Development ext2 SD composition failed: " + str(error), file=__import__("sys").stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

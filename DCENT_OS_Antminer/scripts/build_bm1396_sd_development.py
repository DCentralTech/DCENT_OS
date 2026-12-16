#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Compose DEVELOPMENT_ONLY S17e/T17e media from a signed same-target carrier.

Inherits authenticated ext2 userspace or an explicitly pinned, signed SquashFS base.
Uses the existing BM1396 boot/root/assembly/reader owners and ordinary files
under fakeroot. No mount, hardware, production authority or publication.
Support open-source mining development: https://d-central.tech/fund/
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import stat
import struct
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path

import build_ext2_sd_development as inode
import prepare_bm1396_sd_boot as boot
import prepare_bm1396_sd_image as media
from dcent_toolbox.core import bm1396_sd_media as reader
from dcent_toolbox.core.squashfs_files import SquashfsFiles
from source_closure import BM1396_NATIVE_INPUTS, BM1396_S17E_NATIVE_INPUTS

common, native, runtime = inode.common, inode.native, inode.runtime
TARGETS = frozenset(reader.TARGETS)


@contextmanager
def dashboard(directory):
    previous = os.environ.get("DCENT_RELEASE_DASHBOARD_DIR")
    try:
        os.environ["DCENT_RELEASE_DASHBOARD_DIR"] = str(directory)
        yield
    finally:
        if previous is None:
            os.environ.pop("DCENT_RELEASE_DASHBOARD_DIR", None)
        else:
            os.environ["DCENT_RELEASE_DASHBOARD_DIR"] = previous


@contextmanager
def creation_mask():
    """Apply release-owner creation modes without normalizing inherited inodes."""
    previous = os.umask(0o022)
    try:
        yield
    finally:
        os.umask(previous)


def capture_boot(target, parts, directory):
    if target not in TARGETS:
        raise ValueError("exact BM1396 S17e/T17e development target required")
    closure = BM1396_S17E_NATIVE_INPUTS if target == "am2-s17e" else BM1396_NATIVE_INPUTS
    raw, derived = directory / "raw", directory / "derived"
    raw.mkdir(); derived.mkdir()
    held, inputs = common.held_root(native.WORKSPACE), {}
    if len(closure) != len(boot.PINS):
        raise ValueError("BM1396 raw source closure differs from its boot owner")
    for name, relative in zip(boot.PINS, closure):
        root, path = common.input_location(native.WORKSPACE, relative, held)
        content = runtime.regular_bytes(root / path, 16 * 1024**2)
        (raw / name).write_bytes(content)
        inputs[name] = {"source": relative, **inode.pin(content)}
    boot.prepare_boot(derived, raw, target)
    media.verify_boot_files(derived, target)
    joined = {}
    for name in reader.BOOT_NAMES:
        value = runtime.regular_bytes(derived / name, 16 * 1024**2)
        if value != parts.get(name):
            raise ValueError("BM1396 derived boot differs from authenticated carrier: " + name)
        joined[name] = inode.pin(value)
    files = {p.name: runtime.regular_bytes(p, 16 * 1024**2) for p in derived.iterdir()}
    return files, inputs, joined


def ordinary_empty_directory(fs, number, parent, path):
    """Decode two explicit ordinary userspace directories without owner spoofing.

    The full filesystem is already authenticated. Allocation, direct-block
    custody and actual dot/parent records are checked independently here;
    protected runtime paths continue to use the unchanged canonical reader.
    """
    node = fs.inode(number)
    mode, uid = struct.unpack_from("<HH", node)
    gid, links = struct.unpack_from("<HH", node, 24)
    expected = {"tmp": (0o41777, 0, 0), "var/www": (0o40755, 33, 33)}
    if expected.get(path) != (mode, uid, gid):
        raise ValueError("unhandled ordinary userspace directory metadata: " + path)
    size, blocks = struct.unpack_from("<I", node, 4)[0], struct.unpack_from("<I", node, 28)[0]
    pointers = struct.unpack_from("<15I", node, 40)
    if (size != 4096 or blocks != 8 or links != 2 or not pointers[0] or any(pointers[1:])
            or any(node[32:40]) or any(node[100:124])
            or (len(node) > 128 and any(node[130:132]))):
        raise ValueError("bounded empty ordinary directory allocation/metadata required")
    raw, entries, at = fs.block(pointers[0]), {}, 0
    while at < size:
        child, length, width, kind = struct.unpack_from("<IHBB", raw, at)
        if (length < 8 or length % 4 or at + length > size or width > length - 8):
            raise ValueError("ordinary directory record bounds differ")
        if child:
            name = raw[at + 8:at + 8 + width].decode("utf-8")
            if name not in (".", "..") or name in entries or kind != 2:
                raise ValueError("ordinary userspace directory must remain empty")
            fs.inode(child)
            entries[name] = child
        at += length
    if entries != {".": number, "..": parent}:
        raise ValueError("ordinary directory dot/parent identity differs")
    return entries


def capture_tree(root, source, directory):
    """Observe complete authenticated BM1396 metadata without relaxing policy."""
    fs, rows, contents, groups, seen, sparse = root.fs, {}, {}, {}, set(), []
    if runtime.regular_bytes(source, len(fs.raw)) != fs.raw:
        raise ValueError("ext2 source differs from authenticated snapshot")

    def visit(number, path, parent, depth):
        if depth > 64 or len(rows) >= 16384 or len(path) > 4096:
            raise ValueError("bounded ordinary ext2 tree required")
        node = fs.inode(number)
        mode, uid = struct.unpack_from("<HH", node)
        gid, links = struct.unpack_from("<HH", node, 24)
        kind = stat.S_IFMT(mode)
        if (any(node[32:40]) or any(node[100:124])
                or (len(node) > 128 and any(node[130:132]))):
            raise ValueError("unhandled inode flags, ACL, high ownership or version metadata: " + path)
        row = {"mode": stat.S_IMODE(mode), "uid": uid, "gid": gid}
        rows[path] = row
        if kind == stat.S_IFDIR:
            if number in seen:
                raise ValueError("ext2 directory alias or cycle")
            seen.add(number)
            if uid or gid or mode & 0o022:
                entries = ordinary_empty_directory(fs, number, parent, path)
            else:
                entries = fs.entries(number)
            if entries.get(".") != number or entries.get("..") != parent:
                raise ValueError("ext2 dot/parent identity differs")
            row["kind"] = "directory"
            children = []
            for name, child in sorted(entries.items()):
                if name in (".", ".."):
                    continue
                if any(ord(c) < 32 for c in name) or "\\" in name:
                    raise ValueError("canonical ext2 component required")
                children.append(child)
                visit(child, path + "/" + name if path else name, number, depth + 1)
            if links != 2 + sum(stat.S_ISDIR(struct.unpack_from("<H", fs.inode(n))[0]) for n in children):
                raise ValueError("directory link count differs from complete child set")
            return
        if uid or gid or kind not in (stat.S_IFREG, stat.S_IFLNK):
            raise ValueError("root-owned ordinary file or inline symlink required")
        groups.setdefault(number, []).append(path)
        row["links"] = links
        if kind == stat.S_IFLNK:
            if links != 1:
                raise ValueError("unique inline symlink required")
            row.update(kind="symlink", target=root._entry(path)[5].decode("utf-8"))
        else:
            if number not in contents:
                try:
                    contents[number] = fs.contents(number, maximum=runtime.MAX_DAEMON, expected_links=links)
                except ValueError as error:
                    if str(error) != "file references an unallocated or invalid block":
                        raise
                    size = struct.unpack_from("<I", node, 4)[0]
                    if mode & 0o022 or size > runtime.MAX_DAEMON:
                        raise ValueError("bounded protected sparse inode required") from error
                    contents[number] = inode.sparse_bytes(number, node, source, directory)
                    sparse.append({"path": path, "inode": number, **inode.pin(contents[number])})
            row.update(kind="file", **inode.pin(contents[number]))
    visit(2, "", 2, 0)
    for paths in groups.values():
        for path in paths:
            if rows[path]["links"] != len(paths):
                raise ValueError("hardlink custody differs from complete tree")
            rows[path]["hardlinks"] = sorted(paths)
    return rows, contents, groups, sparse


def squash_tree(content):
    """Bind extracted source custody to the complete bounded SquashFS decoder."""
    fs = SquashfsFiles(content)
    inventory = fs.inventory()
    rows, contents, groups = {}, {}, {}
    for name, observed in inventory.items():
        node = fs.find(name) if name else fs.inode(fs.root_reference)
        row = {"mode": observed["mode"], "uid": observed["uid"], "gid": observed["gid"]}
        kind = observed["kind"]
        if kind == 1:
            row["kind"] = "directory"
            if row["uid"] or row["gid"] or row["mode"] & 0o022:
                expected = {"tmp": (0o1777, 0, 0), "var/www": (0o755, 33, 33)}
                if (row["mode"], row["uid"], row["gid"]) != expected.get(name) or fs.entries(node):
                    raise ValueError("unhandled signed userspace directory metadata: " + name)
        elif kind in (2, 3) and not row["uid"] and not row["gid"]:
            groups.setdefault(node.number, []).append(name)
            row["links"] = observed["nlink"]
            if kind == 2:
                if node.number not in contents:
                    contents[node.number] = fs.read_inode(node, runtime.MAX_DAEMON)
                row.update(kind="file", **inode.pin(contents[node.number]))
            else:
                row.update(kind="symlink", target=node.target.decode("utf-8"))
        else:
            raise ValueError("unhandled signed userspace inode kind/owner: " + name)
        rows[name] = row
    for paths in groups.values():
        for name in paths:
            if rows[name]["links"] != len(paths):
                raise ValueError("SquashFS complete hardlink custody differs")
            rows[name]["hardlinks"] = sorted(paths)
    return rows, contents, groups


def ordinary_ledger(rows):
    return {name: row for name, row in rows.items()
            if row["uid"] or row["gid"] or (row["kind"] == "directory" and row["mode"] & 0o022)}


def source_inputs(target):
    paths = [*media.OVERLAY.rglob("*"),
             *media.COMMON_OVERLAY.joinpath("usr/libexec/dcentos").glob("dcentrald-*.sh"),
             *(media.ZYNQ_OVERLAY / "etc/init.d" / name for name in media.CURRENT_SERVICES),
             *(media.ZYNQ_OVERLAY / name for name in ("usr/sbin/dcent-enable-ssh", "root/web/server.py",
               "root/web/static/recovery.html", "root/web/static/diagnostic.html", "root/web/static/diagnostic-banner.js")),
             native.PROJECT / f"dcentrald/configs/beta/{target}-baked-default.toml",
             media.provision_runtime_policy.POLICY, media.provision_runtime_policy.HELPER,
             Path(__file__), Path(inode.__file__), Path(common.__file__), Path(native.__file__),
             Path(runtime.__file__), Path(media.__file__), Path(boot.__file__), Path(reader.__file__),
             native.WORKSPACE / "projects/dcent-toolbox/src/dcent_toolbox/core/squashfs_files.py",
             native.PROJECT / "scripts/source_closure.py", native.PROJECT / "scripts/held_assets.py"]
    return {str(p.relative_to(native.WORKSPACE)): inode.pin(runtime.regular_bytes(p, 16 * 1024**2))
            for p in paths if p.is_file()}


def family_owned_removals(before):
    """Read the unchanged owner's own cleanup declaration, without copied lists."""
    tree = ast.parse(runtime.regular_bytes(Path(media.__file__), 1024**2))
    functions = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "prepare_root"]
    declarations = [node.value for function in functions for node in ast.walk(function)
                    if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name)
                    and target.id == "foreign_files" for target in node.targets)]
    if len(declarations) != 1:
        raise ValueError("canonical BM1396 foreign-file cleanup declaration changed")
    foreign = ast.literal_eval(declarations[0])
    if not isinstance(foreign, tuple) or any(not isinstance(path, str) for path in foreign):
        raise ValueError("canonical BM1396 cleanup paths must remain literal")
    retained_services = set(media.BASE_SERVICES) | set(media.CURRENT_SERVICES) | set(media.OWN_SERVICES)
    return set(foreign) | {name for name in before if name.startswith("etc/init.d/")
                           and name.removeprefix("etc/init.d/") not in retained_services}


def check_changes(before, after):
    allowed = {str(p.relative_to(media.OVERLAY)) for p in media.OVERLAY.rglob("*") if p.is_file()}
    allowed |= {"usr/libexec/dcentos/" + p.name for p in (media.COMMON_OVERLAY / "usr/libexec/dcentos").glob("dcentrald-*.sh")}
    allowed |= {"etc/init.d/" + name for name in media.CURRENT_SERVICES}
    allowed |= {"sbin/init", "usr/bin/dcentrald", "usr/local/bin/dcentrald", "usr/bin/dcentos-discovery",
                "etc/dcentos-version", "etc/dcentrald.toml", "etc/dcentrald-target.conf", "etc/hostname",
                "usr/sbin/dcent-enable-ssh", "usr/libexec/dcentos/mutation-policy.sh",
                "root/web/server.py", "root/web/static/recovery.html", "root/web/static/diagnostic.html",
                "root/web/static/diagnostic-banner.js"}
    allowed |= {"etc/dcentos/" + name for name in ("board_target", "board_family", "platform", "release-image",
                "mutation_policy", "runtime-image.json", "runtime-image.sig", "development-media.json",
                "dcentrald.sha256", "dcentrald.md5", "dcentos-init.sha256", "dcentos-discovery.sha256",
                "bm1396-bitstream.sha256", "bm1396-root-uuid", "bm1396-data-uuid", "bm1396-runtime-inputs.json",
                "bm1396-userspace-source.json")}
    allowed |= {name for name in before if name.startswith("usr/share/dcentos-dashboard/")}
    writer = inode.checked_environment_writer_removal(before, after)
    if writer is not None:
        allowed.add(writer)
    changed = {name: {"before": before.get(name), "after": after.get(name)}
               for name in sorted(before.keys() | after.keys()) if before.get(name) != after.get(name)}
    if before.get("lost+found") is None and after.get("lost+found") == {"kind": "directory", "mode": 0o700, "uid": 0, "gid": 0}:
        allowed.add("lost+found")
    removals = family_owned_removals(before)
    unsupported = {name for name in changed if name not in allowed
                   and not (name in removals and name in before and name not in after and before[name]["kind"] == "file")}
    if unsupported:
        raise ValueError("unexpected inherited BM1396 userspace mutation: " + ", ".join(sorted(unsupported)))
    return changed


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
    carrier, source = common.authenticated_carrier(
        args.carrier, target, args.carrier_version, args.carrier_public_key,
        bundle_validator=reader.validate_bm1396_image, maximum=reader.IMAGE_BYTES
    )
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
    evidence = {"schema": "dcentos.development-bm1396-native-media/v1", "board_target": target,
        "version": args.version, "development_only": True, "release_grade": False,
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
    if source_inputs(target) != frozen or native.pin(args.carrier)["sha256"] != common.carrier_file_sha256(carrier):
        raise ValueError("BM1396 source/carrier changed during composition")
    result = {**evidence, "image_path": str(image), "image": native.pin(image),
        "independent_inspection": observed, "root_data_identity": ids,
        "original_inode_tree": before, "prepared_inode_tree": after, "intended_changes": changes,
        "packed_tree_matches_prepared": True, "source_carrier_unchanged": True,
        "device_contact": "none", "network_contact": "none"}
    if "source_archive" in carrier:
        result["carrier_archive"] = carrier["source_archive"]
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
    parser.add_argument("--carrier", type=Path, required=True,
                        help="Native SD bundle, image with adjacent detached .sig, or signed native SD ZIP.")
    for name in ("carrier-public-key", "binaries", "development-key", "development-public-key", "job-root"):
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

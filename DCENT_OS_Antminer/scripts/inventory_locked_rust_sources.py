#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Inventory locked local Rust distributions without copying or executing sources.

Python 3.11+ (stdlib tomllib). Cargo resolver receipts are explicit inputs;
this command runs no Cargo command, build script, compiler, or network request.
The output is metadata only, not a source bundle or compliance determination.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import stat
import sys
import tarfile
import tomllib
from pathlib import Path, PurePosixPath

REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
CACHE = "index.crates.io-1949cf8c6b5b557f"
MAX_FILE = 64 * 1024 * 1024
MAX_MEMBERS = 30000
MAX_UNPACKED = 256 * 1024 * 1024
NAME = re.compile(r"[A-Za-z0-9_-]+\Z")
VERSION = re.compile(r"[0-9A-Za-z.+-]+\Z")
TREE = re.compile(r"^([A-Za-z0-9_-]+) v([0-9A-Za-z.+-]+)(?: |\|)")
LIMITS = [
    "Metadata only: no source archives, target files, keys, or build caches are copied.",
    "Lock coverage is wider than the selected ARM normal/build dependency graph.",
    "Normal dependency graphs include host procedural macros; they are not target-only link graphs.",
    "Cargo tree receipts are resolver evidence, not a sealed per-compilation host/target unit graph.",
    "Local pins cover only their enumerated files; current depfiles are additional observations, not build-time pins.",
    "Registry distributions may contain prebuilt executables/static libraries; their presence proves no compiler source closure.",
    "Compiler, standard library, Zig/C tools, Buildroot, post-build inputs and license obligations remain separate audits.",
    "Declared license strings and retained notice hashes are context, not a legal-compliance determination.",
]


def plain(path):
    path = Path(os.path.abspath(path))
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError("symlink input/output path: " + str(path))
    return path


def relative(value):
    name = PurePosixPath(value)
    if not value or name.is_absolute() or str(name) != value or ".." in name.parts or "\\" in value:
        raise ValueError("noncanonical relative path: " + value)
    return name


def identity(item):
    return (item.st_dev, item.st_ino, item.st_mode, item.st_size,
            item.st_mtime_ns, item.st_ctime_ns)


class Reader:
    """Read bounded regular files and retain identities for a final drift check."""

    def __init__(self):
        self.observed = {}

    def read(self, path):
        path = plain(path)
        before = path.stat()
        if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_FILE:
            raise ValueError("input must be a bounded regular file: " + str(path))
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            opened = os.fstat(stream.fileno())
            if not stat.S_ISREG(opened.st_mode):
                raise ValueError("input is no longer regular")
            raw = stream.read(MAX_FILE + 1)
            after = os.fstat(stream.fileno())
        token = identity(before)
        if len(raw) > MAX_FILE or token != identity(opened) or token != identity(after) or token != identity(path.stat()):
            raise ValueError("input changed during read: " + str(path))
        if path in self.observed and self.observed[path] != token:
            raise ValueError("input changed between reads: " + str(path))
        self.observed[path] = token
        return raw

    def json(self, path):
        return json.loads(self.read(path))

    def directory(self, path):
        path = plain(path)
        item = path.stat()
        if not stat.S_ISDIR(item.st_mode):
            raise ValueError("source path is not a directory")
        self.observed[path] = identity(item)

    def recheck(self):
        for path, token in self.observed.items():
            if identity(plain(path).stat()) != token:
                raise ValueError("input changed before completion: " + str(path))


def digest(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def binary_kind(raw):
    if raw.startswith(b"\x7fELF"):
        return "ELF"
    if raw.startswith(b"MZ"):
        return "PE/DOS signature"
    if raw.startswith(b"!<arch>\n"):
        return "ar static archive"
    if raw[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "Mach-O/fat signature"
    if raw.startswith(b"\0asm"):
        return "WebAssembly"
    return None


def inspect_crate(reader, cargo_home, package):
    name, version = package["name"], package["version"]
    if package.get("source") != REGISTRY or not NAME.fullmatch(name) or not VERSION.fullmatch(version):
        raise ValueError("unsupported registry/package identity")
    stem = name + "-" + version
    archive = reader.read(cargo_home / "registry/cache" / CACHE / (stem + ".crate"))
    if hashlib.sha256(archive).hexdigest() != package["checksum"]:
        raise ValueError("locked archive checksum mismatch: " + stem)
    notices, binaries, mismatches, members = [], [], [], set()
    manifest = None
    unpacked = 0
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as source:
        for member in source:
            relative(member.name)
            parts = PurePosixPath(member.name).parts
            if parts[0] != stem or len(parts) < 2 or member.name in members:
                raise ValueError("crate path root/duplicate violation: " + member.name)
            members.add(member.name)
            if len(members) > MAX_MEMBERS or not member.isfile() or member.size > MAX_FILE:
                raise ValueError("crate member is not a bounded regular source member")
            rel = str(PurePosixPath(*parts[1:]))
            raw = source.extractfile(member).read(MAX_FILE + 1)
            if len(raw) != member.size:
                raise ValueError("crate member length mismatch")
            unpacked += len(raw)
            if unpacked > MAX_UNPACKED:
                raise ValueError("crate exceeds unpacked byte bound")
            cached = reader.read(cargo_home / "registry/src" / CACHE / stem / rel)
            if cached != raw:
                mismatches.append(rel)
            if rel == "Cargo.toml":
                manifest = tomllib.loads(raw.decode())["package"]
            base = PurePosixPath(rel).name.lower()
            if base.startswith(("license", "licence", "copying", "notice", "copyright")):
                notices.append({"path": rel, **digest(raw)})
            kind = binary_kind(raw)
            if kind:
                binaries.append({"path": rel, "kind": kind, **digest(raw)})
    if manifest is None or manifest.get("name") != name or manifest.get("version") != version:
        raise ValueError("archive manifest identity mismatch")
    if mismatches:
        raise ValueError("unpacked registry source differs from locked archive: " + stem + ": " + repr(mismatches))
    src = plain(cargo_home / "registry/src" / CACHE / stem)
    expected = {name[len(stem) + 1:] for name in members}
    actual = set()
    for directory, dirs, files in os.walk(src, followlinks=False):
        reader.directory(directory)
        for name in dirs + files:
            plain(Path(directory) / name)
        actual.update((Path(directory) / name).relative_to(src).as_posix() for name in files)
        if len(actual) > MAX_MEMBERS + 1:
            raise ValueError("unpacked source exceeds member bound")
    if actual - expected - {".cargo-ok"} or expected - actual:
        raise ValueError("unexpected/missing unpacked source members: " + stem)
    license_file = manifest.get("license-file")
    if license_file:
        relative(license_file)
        if stem + "/" + license_file not in members:
            raise ValueError("declared license file absent from archive")
    return {"name": name, "version": version, "registry": REGISTRY,
            "archive": {"path": "registry/cache/" + CACHE + "/" + stem + ".crate", **digest(archive)},
            "member_count": len(members), "unpacked_bytes": unpacked,
            "cached_source_members_equal_archive": True,
            "unexpected_cached_source_members": [],
            "declared_license": manifest.get("license"), "declared_license_file": license_file,
            "notice_members": notices, "binary_signature_members": binaries}


def tree_packages(raw):
    packages, proc_macros = set(), set()
    for line in raw.decode().splitlines():
        if not line:
            continue
        found = TREE.match(line)
        if not found or "|" not in line:
            raise ValueError("unsupported Cargo tree receipt line")
        pair = found.group(1), found.group(2)
        packages.add(pair)
        if "(proc-macro)" in line.split("|", 1)[0]:
            proc_macros.add(pair)
    return packages, proc_macros


def observe_depfile(reader, repo, path, pins):
    raw = reader.read(path)
    first = raw.decode().splitlines()[0]
    # Scope is deliberately narrower than make's escaping grammar. Refuse rather
    # than misparse a renamed checkout containing whitespace/escaped filenames.
    if "\\" in first or first.count(": ") != 1:
        raise ValueError("unsupported depfile escaping")
    inputs = first.split(": ", 1)[1].split()
    result = []
    for value in sorted(set(inputs)):
        if not Path(value).is_absolute():
            result.append({"path": value, "kind": "unresolved relative input; not read"})
            continue
        absolute = Path(os.path.abspath(value))
        try:
            rel = absolute.relative_to(repo).as_posix()
        except ValueError:
            # A retained depfile may belong to an earlier container checkout.
            # Do not follow outside paths or invent a relocation to this tree.
            result.append({"path": value, "kind": "unresolved outside-repository input; not read"})
            continue
        absolute = plain(absolute)
        if absolute.is_dir():
            result.append({"path": rel, "kind": "directory dependency"})
            continue
        data = reader.read(absolute)
        generated = "target" in absolute.relative_to(repo).parts
        result.append({"path": rel, "kind": "generated build output" if generated else "current local source",
                       "in_build_time_pin_snapshot": rel in pins, **digest(data)})
    return {"depfile": path.relative_to(repo).as_posix(), **digest(raw), "inputs": result}


def inventory(args):
    repo, cargo_home = plain(args.repo_root), plain(args.cargo_home)
    output = plain(args.output)
    # Never place even metadata in a source, registry, target or existing path.
    workspace = repo / "DCENT_OS_Antminer/dcentrald"
    if (output.exists() or output.is_relative_to(workspace) or output.is_relative_to(cargo_home)
            or any(part in ("target", "target-debug", "target-release", "cache", "src") for part in output.parts)):
        raise ValueError("output must be fresh and outside source/registry/build trees")
    reader = Reader()
    raw_lock = reader.read(workspace / "Cargo.lock")
    locked = tomllib.loads(raw_lock.decode())["package"]
    pairs = {(p["name"], p["version"]) for p in locked}
    if len(pairs) != len(locked):
        raise ValueError("duplicate locked name/version identities are unsupported")
    normal, macros = tree_packages(reader.read(args.normal_tree))
    combined, _ = tree_packages(reader.read(args.normal_build_tree))
    if not normal <= combined <= pairs:
        raise ValueError("Cargo tree receipt is inconsistent with lock")
    metadata = reader.json(args.metadata)
    for package in metadata["packages"]:
        pair = package["name"], package["version"]
        if pair not in pairs:
            raise ValueError("metadata package absent from lock")
        if package["source"] and package["source"] != REGISTRY:
            raise ValueError("unsupported metadata source")
    pins = reader.json(args.source_pins)
    for rel, expected in pins.items():
        relative(rel)
        if not (rel.endswith((".rs", ".toml")) or PurePosixPath(rel).name == "Cargo.lock"):
            raise ValueError("source pin is outside Rust/manifest allowlist")
        if hashlib.sha256(reader.read(repo / rel)).hexdigest() != expected:
            raise ValueError("build-time local source pin changed: " + rel)
    sealed = reader.json(args.sealed_binaries)
    binary_records = []
    depfiles = []
    for name, expected in sorted(sealed["binaries"].items()):
        if name not in ("dcentrald", "dcentos-init", "dcentos-discovery"):
            raise ValueError("unexpected sealed binary")
        raw = reader.read(plain(sealed["binaries_directory"]) / name)
        if digest(raw) != expected:
            raise ValueError("sealed binary changed")
        binary_records.append({"name": name, **expected})
        depfiles.append(observe_depfile(reader, repo, workspace / "target/armv7-unknown-linux-musleabihf/release" / (name + ".d"), pins))
    crates, local = [], []
    metadata_by_pair = {(p["name"], p["version"]): p for p in metadata["packages"]}
    for package in sorted(locked, key=lambda p: (p["name"], p["version"])):
        pair = package["name"], package["version"]
        flags = {"in_selected_normal_graph": pair in normal,
                 "in_selected_normal_build_graph": pair in combined,
                 "host_proc_macro_in_normal_graph": pair in macros}
        if package.get("source"):
            crates.append({**inspect_crate(reader, cargo_home, package), **flags})
        else:
            meta = metadata_by_pair[pair]
            manifest = plain(meta["manifest_path"])
            rel = manifest.relative_to(repo).as_posix()
            local.append({"name": pair[0], "version": pair[1], "manifest": rel,
                          "manifest_in_build_time_pins": rel in pins,
                          "declared_license": meta.get("license"), **flags})
    context = {}
    for rel in ("DCENT_OS_Antminer/LICENSE", "DCENT_OS_Antminer/dcentrald/rust-toolchain.toml"):
        context[rel] = digest(reader.read(repo / rel))
    if args.legal_info:
        legal = plain(args.legal_info)
        for name in ("README", "manifest.csv", "legal-info.sha256"):
            context["legal-info/" + name] = digest(reader.read(legal / name))
    inputs = {name: digest(reader.read(getattr(args, name))) for name in (
        "metadata", "normal_tree", "normal_build_tree", "source_pins", "sealed_binaries")}
    report = {"schema": "dcent-locked-rust-source-inventory-v1", "limits": LIMITS,
              "cargo_lock": digest(raw_lock), "input_receipts": inputs,
              "binary_join": binary_records, "context": context,
              "summary": {"locked_registry_packages": len(crates), "locked_local_packages": len(local),
                          "workspace_members": len(metadata["workspace_members"]),
                          "selected_normal_packages_including_host_proc_macros": len(normal),
                          "selected_normal_build_packages": len(combined),
                          "host_proc_macro_packages_in_normal_graph": len(macros),
                          "build_only_additions_to_normal_graph": len(combined - normal),
                          "rechecked_build_time_local_source_pins": len(pins),
                          "archive_bytes": sum(p["archive"]["bytes"] for p in crates),
                          "registry_source_members_rechecked": sum(p["member_count"] for p in crates)},
              "registry_packages": crates, "local_packages": local,
              "current_unsealed_depfile_observations": depfiles}
    reader.recheck()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.mkdir(mode=0o700)
    # Final identity check after making the fresh destination, before publishing
    # the sole output. No complete-looking report exists on input drift.
    reader.recheck()
    target = output / "inventory.json"
    with target.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")
    target.chmod(0o600)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__, epilog="Support open-source mining development: https://d-central.tech/fund/")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[3])
    parser.add_argument("--cargo-home", type=Path, default=Path.home() / ".cargo")
    for name in ("metadata", "normal-tree", "normal-build-tree", "source-pins", "sealed-binaries", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--legal-info", type=Path)
    args = parser.parse_args()
    try:
        report = inventory(args)
    except (ValueError, OSError, KeyError, TypeError, tarfile.TarError) as error:
        print("inventory failed: " + str(error), file=sys.stderr)
        return 1
    print(json.dumps(report["summary"], sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

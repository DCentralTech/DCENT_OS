#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Boundary tests for metadata-only locked Rust source inventory."""
import argparse
import hashlib
import io
import json
import tarfile
from pathlib import Path

import inventory_locked_rust_sources as audit
import pytest


def crate(tmp_path, members=None):
    members = members or {
        "Cargo.toml": b'[package]\nname="sample"\nversion="1.0.0"\nlicense="MIT OR Apache-2.0"\n',
        "src/lib.rs": b"pub fn sample() {}\n", "LICENSE-MIT": b"license example\n",
        "bin/tool": b"\x7fELFprebuilt example\n"}
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w:gz") as stream:
        for name, body in members.items():
            info = tarfile.TarInfo("sample-1.0.0/" + name)
            info.size = len(body)
            stream.addfile(info, io.BytesIO(body))
    home = tmp_path / "cargo-home"
    archive = home / "registry/cache" / audit.CACHE / "sample-1.0.0.crate"
    archive.parent.mkdir(parents=True)
    archive.write_bytes(raw.getvalue())
    src = home / "registry/src" / audit.CACHE / "sample-1.0.0"
    for name, body in members.items():
        if ".." in Path(name).parts:
            continue
        path = src / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
    package = {"name": "sample", "version": "1.0.0", "source": audit.REGISTRY,
               "checksum": hashlib.sha256(raw.getvalue()).hexdigest()}
    return home, archive, src, package


def test_distribution_binary_and_license_context(tmp_path):
    home, _, _, package = crate(tmp_path)
    result = audit.inspect_crate(audit.Reader(), home, package)
    assert result["cached_source_members_equal_archive"]
    assert result["member_count"] == 4
    assert result["declared_license"] == "MIT OR Apache-2.0"
    assert result["notice_members"][0]["path"] == "LICENSE-MIT"
    assert result["binary_signature_members"][0]["kind"] == "ELF"


def test_archive_and_unpacked_drift_are_distinct(tmp_path):
    home, archive, src, package = crate(tmp_path)
    original = archive.read_bytes()
    archive.write_bytes(original + b"tampered")
    with pytest.raises(ValueError, match="checksum mismatch"):
        audit.inspect_crate(audit.Reader(), home, package)
    archive.write_bytes(original)
    (src / "src/lib.rs").write_bytes(b"altered source\n")
    with pytest.raises(ValueError, match="unpacked registry source differs"):
        audit.inspect_crate(audit.Reader(), home, package)


def test_traversal_is_not_extracted(tmp_path):
    home, _, _, package = crate(tmp_path, {"../outside": b"sentinel"})
    with pytest.raises(ValueError, match="noncanonical"):
        audit.inspect_crate(audit.Reader(), home, package)
    assert not (tmp_path / "outside").exists()


def test_source_symlink_not_followed(tmp_path):
    home, _, src, package = crate(tmp_path)
    outside = tmp_path / "private"
    outside.write_bytes(b"secret not copied")
    (src / "src/lib.rs").unlink()
    (src / "src/lib.rs").symlink_to(outside)
    with pytest.raises(ValueError, match="symlink"):
        audit.inspect_crate(audit.Reader(), home, package)
    assert outside.read_bytes() == b"secret not copied"


def test_final_check_detects_same_length_change(tmp_path):
    source = tmp_path / "source.rs"
    source.write_bytes(b"old")
    reader = audit.Reader()
    reader.read(source)
    source.write_bytes(b"new")
    with pytest.raises(ValueError, match="changed before completion"):
        reader.recheck()


def test_normal_graph_retains_host_macro_boundary():
    normal, macros = audit.tree_packages(b"daemon v0.10.0 (/checkout)|default\nmacro v1.0.0 (proc-macro)|\nmacro v1.0.0 (proc-macro)| (*)\n")
    assert normal == {("daemon", "0.10.0"), ("macro", "1.0.0")}
    assert macros == {("macro", "1.0.0")}
    with pytest.raises(ValueError, match="unsupported Cargo tree"):
        audit.tree_packages(b"not a cargo package\n")


def test_depfile_never_relocates_container_inputs(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    depfile = repo / "daemon.d"
    depfile.write_text("/src/target/daemon: /src/daemon/src/main.rs\n")
    result = audit.observe_depfile(audit.Reader(), repo, depfile, {})
    assert result["inputs"] == [{"path": "/src/daemon/src/main.rs", "kind": "unresolved outside-repository input; not read"}]
    depfile.write_text("daemon: source\\ file.rs\n")
    with pytest.raises(ValueError, match="unsupported depfile escaping"):
        audit.observe_depfile(audit.Reader(), repo, depfile, {})


def fixture(tmp_path):
    home, _, _, package = crate(tmp_path)
    repo = tmp_path / "repo"
    ws = repo / "DCENT_OS_Antminer/dcentrald"
    ws.mkdir(parents=True)
    lock = 'version=4\n[[package]]\nname="sample"\nversion="1.0.0"\nsource="' + audit.REGISTRY + '"\nchecksum="' + package['checksum'] + '"\n'
    (ws / "Cargo.lock").write_text(lock)
    (ws / "rust-toolchain.toml").write_text('[toolchain]\nchannel="1.90.0"\n')
    (repo / "DCENT_OS_Antminer/LICENSE").write_text("project license example\n")
    source = ws / "sample.rs"
    source.write_text("pub fn sample() {}\n")
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    metadata = evidence / "metadata.json"
    metadata.write_text(json.dumps({"packages": [{"name": "sample", "version": "1.0.0", "source": audit.REGISTRY}], "workspace_members": []}))
    tree = evidence / "tree"
    tree.write_text("sample v1.0.0|\n")
    pins = evidence / "pins.json"
    pins.write_text(json.dumps({p.relative_to(repo).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in (source, ws / "Cargo.lock")}))
    bins = tmp_path / "sealed"
    bins.mkdir()
    (bins / "dcentrald").write_bytes(b"sealed example")
    sealed = evidence / "sealed.json"
    sealed.write_text(json.dumps({"binaries_directory": str(bins), "binaries": {"dcentrald": audit.digest((bins / "dcentrald").read_bytes())}}))
    depfile = ws / "target/armv7-unknown-linux-musleabihf/release/dcentrald.d"
    depfile.parent.mkdir(parents=True)
    depfile.write_text("daemon: " + str(source) + "\n")
    return argparse.Namespace(repo_root=repo, cargo_home=home, output=tmp_path / "private-report", metadata=metadata, normal_tree=tree, normal_build_tree=tree, source_pins=pins, sealed_binaries=sealed, legal_info=None)


def test_inventory_is_metadata_only_and_private(tmp_path):
    args = fixture(tmp_path)
    result = audit.inventory(args)
    assert result["summary"]["locked_registry_packages"] == 1
    assert result["binary_join"][0]["name"] == "dcentrald"
    assert sorted(p.name for p in args.output.iterdir()) == ["inventory.json"]
    assert args.output.stat().st_mode & 0o777 == 0o700
    assert (args.output / "inventory.json").stat().st_mode & 0o777 == 0o600
    with pytest.raises(ValueError, match="fresh"):
        audit.inventory(args)


def test_changed_pin_or_symlink_cannot_publish(tmp_path):
    args = fixture(tmp_path)
    (args.repo_root / "DCENT_OS_Antminer/dcentrald/sample.rs").write_text("changed")
    with pytest.raises(ValueError, match="source pin changed"):
        audit.inventory(args)
    assert not args.output.exists()
    sentinel = tmp_path / "external"
    sentinel.mkdir()
    args.output.symlink_to(sentinel, target_is_directory=True)
    with pytest.raises(ValueError, match="symlink"):
        audit.inventory(args)
    assert not list(sentinel.iterdir())


def test_target_destination_rejected_before_reads(tmp_path):
    args = fixture(tmp_path)
    args.output = tmp_path / "other-build/target/inventory"
    with pytest.raises(ValueError, match="outside source/registry/build"):
        audit.inventory(args)
    assert not args.output.exists()


def test_extra_unpacked_source_is_not_hidden_by_archive_match(tmp_path):
    home, _, src, package = crate(tmp_path)
    (src / '.cargo-ok').write_text('generated Cargo marker')
    assert audit.inspect_crate(audit.Reader(), home, package)['unexpected_cached_source_members'] == []
    (src / 'src/injected.rs').write_text('unexpected source')
    with pytest.raises(ValueError, match='unexpected/missing unpacked source'):
        audit.inspect_crate(audit.Reader(), home, package)


def test_depfile_dotdot_cannot_escape_repo(tmp_path):
    repo = tmp_path / 'repo'
    repo.mkdir()
    secret = tmp_path / 'key.pem'
    secret.write_text('private sentinel')
    depfile = repo / 'daemon.d'
    depfile.write_text('daemon: ' + str(repo / '../key.pem') + '\n')
    reader = audit.Reader()
    result = audit.observe_depfile(reader, repo, depfile, {})
    assert result['inputs'][0]['kind'] == 'unresolved outside-repository input; not read'
    assert secret not in reader.observed

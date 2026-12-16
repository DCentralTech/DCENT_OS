#!/usr/bin/env python3
"""Verify/copy the five-role AM2 package payload into a caller-owned guest tree.

The caller pins a trusted consistency receipt. This checks ordinary-file
consistency, not receipt authenticity, a full rootfs or installation authority.
Only the tree is consumed; no tar extraction or payload execution occurs.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat

MODES = {
    "usr/libexec/dcentos/am2-nand-window": 0o755,
    "usr/libexec/dcentos/am2_ota_boot.py": 0o755,
    "usr/libexec/dcentos/prepare_am2_fabric_boot.py": 0o644,
    "usr/libexec/dcentos/am2-native-ota.sh": 0o755,
    "usr/sbin/dcent-am2-ota-rollback": 0o755,
}
FIELDS = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink",
          "st_size", "st_mtime_ns", "st_ctime_ns")
LIMIT = 2 * 1024 * 1024


def _plain(path):
    path = Path(os.path.abspath(path))
    if any(part.is_symlink() for part in (path, *path.parents)):
        raise ValueError("symlink path component: " + str(path))
    return path


def _read(path, expected=None):
    path = _plain(path)
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > LIMIT:
        raise ValueError("bounded nonlinked regular file required: " + str(path))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        opened = os.fstat(fd)
        with os.fdopen(fd, "rb", closefd=False) as source:
            raw = source.read(LIMIT + 1)
        final = os.fstat(fd)
    finally:
        os.close(fd)
    identity = lambda item: tuple(getattr(item, key) for key in FIELDS)
    if len(raw) != before.st_size or identity(before) != identity(opened) or identity(opened) != identity(final) or identity(final) != identity(path.lstat()):
        raise ValueError("file extent/identity changed: " + str(path))
    row = dict(path=str(path), type="file", **{key: getattr(final, key) for key in FIELDS},
               sha256=hashlib.sha256(raw).hexdigest())
    if expected is not None and row != expected:
        raise ValueError("whole SHA/full9 mismatch: " + str(path))
    return row, raw


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate receipt key: " + key)
        result[key] = value
    return result


def _namespace(root):
    directories = {str(parent) for name in MODES for parent in Path(name).parents if str(parent) != "."}
    names = directories | set(MODES)
    for parent in ("", *sorted(directories)):
        path = _plain(root / parent)
        if not stat.S_ISDIR(path.lstat().st_mode):
            raise ValueError("ordinary payload directory required")
        expected = {Path(name).name for name in names if str(Path(name).parent) == (parent or ".")}
        with os.scandir(path) as entries:
            actual = {entry.name for entry in entries}
        if actual != expected:
            raise ValueError("extra or missing payload tree entry")


def verify_payload(prefix, expected_receipt_sha256):
    """Read a pinned receipt and its exact five current ordinary payload files."""
    prefix = _plain(prefix)
    if not prefix.is_dir() or not re.fullmatch(r"[0-9a-f]{64}", expected_receipt_sha256):
        raise ValueError("payload directory and exact receipt SHA256 required")
    receipt_row, raw = _read(prefix / "CONSISTENCY.json")
    if receipt_row["sha256"] != expected_receipt_sha256:
        raise ValueError("consistency receipt SHA256 differs")
    receipt = json.loads(raw, object_pairs_hook=_unique)
    if (receipt.get("schema") != "ROOT-AM2-matched-helper-scripts-packaging/v1"
            or receipt.get("accepted") is not True or receipt.get("failures") != []
            or receipt.get("no_payload_execution") is not True
            or receipt.get("no_compile") is not True or receipt.get("no_install") is not True
            or receipt.get("full_rootfs_qualified") is not False
            or receipt.get("tar_whole_members_and_metadata_equal") is not True):
        raise ValueError("completed scoped package receipt required")
    root = prefix / "payload"
    if receipt.get("payload_root") != str(root) or set(receipt.get("files", {})) != set(MODES):
        raise ValueError("exact five-role payload namespace required")
    _namespace(root)
    files = {}
    for name, mode in MODES.items():
        expected = receipt["files"][name]
        if expected.get("path") != str(root / name):
            raise ValueError("payload row escapes its fixed role")
        row, body = _read(root / name, expected)
        if stat.S_IMODE(row["st_mode"]) != mode:
            raise ValueError("package role mode differs: " + name)
        files[name] = dict(row=row, body=body)
    verified = dict(receipt=receipt_row, root=str(root), files=files)
    _recheck(verified)
    return verified


def _recheck(verified):
    _namespace(Path(verified["root"]))
    _read(verified["receipt"]["path"], verified["receipt"])
    for item in verified["files"].values():
        _read(item["row"]["path"], item["row"])


def _guest_root(verified, guest):
    guest = _plain(guest)
    prefix = Path(verified["receipt"]["path"]).parent
    if guest.is_relative_to(prefix) or prefix.is_relative_to(guest):
        raise ValueError("guest and receipt-prefix trees must be disjoint")
    if not guest.is_dir():
        raise ValueError("existing caller-owned guest directory required")
    return guest


def verify_installed_payload(verified, guest, prior_rows=None):
    """Check exact guest bytes/modes and optionally the earlier guest epoch."""
    _recheck(verified)
    guest = _guest_root(verified, guest)
    rows = {}
    for name, mode in MODES.items():
        row, body = _read(guest / name, None if prior_rows is None else prior_rows[name])
        if body != verified["files"][name]["body"] or stat.S_IMODE(row["st_mode"]) != mode:
            raise ValueError("guest package postimage differs: " + name)
        rows[name] = row
    _recheck(verified)
    return dict(receipt=verified["receipt"], guest_files=rows,
                scope="Five-role package join only; no full-rootfs or install qualification")


def install_payload(verified, guest):
    """Replace five ordinary guest files individually; no cross-file atomic claim.

    Parent trees must be controlled by the caller. No archive is extracted and
    symlink destinations/ancestors or existing temporary names are refused.
    """
    _recheck(verified)
    guest = _guest_root(verified, guest)
    destinations = []
    for name, mode in MODES.items():
        target = _plain(guest / name)
        if target.exists() and (not target.is_file() or target.lstat().st_nlink != 1):
            raise ValueError("ordinary guest destination required")
        temporary = target.with_name("." + target.name + ".matched-payload.tmp")
        if os.path.lexists(temporary):
            raise ValueError("guest temporary collision")
        destinations.append((name, target, temporary, mode))
    for name, target, temporary, mode in destinations:
        target.parent.mkdir(parents=True, exist_ok=True)
        _plain(target.parent)
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
        try:
            os.fchmod(fd, mode)
            view = memoryview(verified["files"][name]["body"])
            while view:
                count = os.write(fd, view)
                if count <= 0:
                    raise OSError("short guest payload write")
                view = view[count:]
            os.fsync(fd)
        finally:
            os.close(fd)
        if _read(temporary)[1] != verified["files"][name]["body"]:
            raise ValueError("guest temporary postimage differs")
        os.replace(temporary, target)
        directory = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    return verify_installed_payload(verified, guest)

"""Pack declared image metadata without root, extraction, chown or mounts.

The ordinary tar carries target uid/gid, modes and hardlinks explicitly. The
host's ownership never becomes target metadata. This is a build component,
not a release signature, model admission or installation permission.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import posixpath
import shutil
import signal
import stat
import struct
import subprocess
import tarfile
import threading
import time
from collections.abc import Callable
from pathlib import Path

from atomic_publish_file import CommitSignalGuard
from dcent_toolbox.core.squashfs_files import SquashfsFiles

from .boot_assets import EPOCH

MAX_MEMBERS = 8192
MAX_CONTENT_BYTES = 256 * 1024**2
MAX_FILE_BYTES = 32 * 1024**2
MAX_ROOT_BYTES = 48 * 1024**2


def _pin(raw: bytes) -> dict:
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def _groups(inventory: dict) -> list[list[str]]:
    groups = {}
    for name, row in inventory.items():
        if row["kind"] == 2:
            groups.setdefault(row["inode"], []).append(name)
    return sorted(sorted(names) for names in groups.values())


def _validate(inventory: dict) -> None:
    if not isinstance(inventory, dict) or not 1 <= len(inventory) <= MAX_MEMBERS:
        raise ValueError("bounded complete root inventory required")
    if inventory.get("", {}).get("kind") != 1:
        raise ValueError("explicit root directory required")
    total = 0
    inode_kinds = {}
    common = {"kind", "mode", "uid", "gid", "inode", "nlink"}
    for name, row in inventory.items():
        if not isinstance(name, str) or len(os.fsencode(name)) > 4096 or "\0" in name:
            raise ValueError("bounded root-relative member required")
        if name and (name.startswith("/") or any(x in ("", ".", "..") for x in name.split("/"))):
            raise ValueError("canonical root-relative member required")
        if not isinstance(row, dict) or type(row.get("kind")) is not int or row["kind"] not in (1, 2, 3):
            raise ValueError("only directory, regular file and symlink metadata supported")
        expected = common | ({"bytes", "sha256"} if row["kind"] == 2 else {"target_hex"} if row["kind"] == 3 else set())
        if set(row) != expected:
            raise ValueError("complete exact inventory row required")
        for key, maximum in (("mode", 0o7777), ("uid", 2**32 - 1), ("gid", 2**32 - 1), ("inode", 2**32 - 1), ("nlink", MAX_MEMBERS)):
            if type(row[key]) is not int or not 0 <= row[key] <= maximum:
                raise ValueError("bounded integer inventory metadata required")
        if not row["inode"] or not row["nlink"]:
            raise ValueError("positive inode identity and link count required")
        if name and inventory.get(posixpath.dirname(name), {}).get("kind") != 1:
            raise ValueError("every member requires a direct directory parent")
        previous = inode_kinds.setdefault(row["inode"], row["kind"])
        if previous != row["kind"]:
            raise ValueError("inode identity has conflicting kinds")
        if row["kind"] == 2:
            if type(row["bytes"]) is not int or not 0 <= row["bytes"] <= MAX_FILE_BYTES:
                raise ValueError("bounded file content required")
            digest = row["sha256"]
            if not isinstance(digest, str) or len(digest) != 64 or any(x not in "0123456789abcdef" for x in digest):
                raise ValueError("canonical content hash required")
            total += row["bytes"]
        elif row["kind"] == 3:
            try:
                target = bytes.fromhex(row["target_hex"])
            except (TypeError, ValueError) as error:
                raise ValueError("literal symlink bytes required") from error
            if not 0 < len(target) <= 4096 or b"\0" in target or row["mode"] != 0o777 or row["nlink"] != 1:
                raise ValueError("bounded ordinary symlink required")
        else:
            children = sum(bool(child) and posixpath.dirname(child) == name and item["kind"] == 1 for child, item in inventory.items())
            if row["nlink"] != 2 + children:
                raise ValueError("directory link count differs from its children")
    if total > MAX_CONTENT_BYTES:
        raise ValueError("total root content exceeds build bound")
    for group in _groups(inventory):
        first = inventory[group[0]]
        if first["nlink"] != len(group) or any(inventory[name] != first for name in group):
            raise ValueError("complete consistent regular-file inode group required")
    other_inodes = [row["inode"] for row in inventory.values() if row["kind"] != 2]
    if len(set(other_inodes)) != len(other_inodes):
        raise ValueError("directory and symlink inode identities must be unique")


def inspect_packed_root(raw: bytes, wanted: dict) -> dict:
    """Read all packed bytes, metadata, inode times and hardlink relationships."""
    _validate(wanted)
    if type(raw) is not bytes or not 96 <= len(raw) <= MAX_ROOT_BYTES:
        raise ValueError("bounded complete packed root required")
    fs = SquashfsFiles(raw)
    if fs.compressor != 1 or struct.unpack_from("<I", raw, 8)[0] != EPOCH:
        raise ValueError("exact gzip SquashFS and build epoch required")
    actual = fs.inventory()
    if set(actual) != set(wanted):
        raise ValueError("packed root member set differs")
    for name, row in actual.items():
        if {k: v for k, v in row.items() if k != "inode"} != {k: v for k, v in wanted[name].items() if k != "inode"}:
            raise ValueError("packed root metadata or content differs: " + name)
        inode = fs.find(name) if name else fs.inode(fs.root_reference)
        header = fs._read_metadata(fs.inode_frames, inode.reference >> 16, inode.reference & 0xFFFF, 16)
        if struct.unpack_from("<I", header, 8)[0] != EPOCH:
            raise ValueError("packed root inode time differs: " + name)
    if _groups(actual) != _groups(wanted):
        raise ValueError("packed root hardlink relationships differ")
    return {"root": _pin(raw), "entries": len(actual), "all_target_metadata_and_content_verified": True,
            "all_inode_times_verified": True, "hardlink_groups": [g for g in _groups(actual) if len(g) > 1],
            "ownership_from_tar_not_host": True}


def _pack_command(command: list[str], source, log, environment: dict, result: dict) -> None:
    """Defer termination across spawn/assignment and retire the captured group."""
    process = None
    with CommitSignalGuard("ordinary root packing", ValueError) as signals:
        try:
            signals.refuse_pending_before_commit()
            process = subprocess.Popen(command, stdin=source, stdout=log, stderr=subprocess.STDOUT,
                                       env=environment, start_new_session=True)
            result["owned_pid"] = process.pid
            deadline = time.monotonic() + 180
            while True:
                signals.refuse_pending_before_commit()
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("root packing exceeded180 seconds")
                try:
                    result["exit_code"] = process.wait(timeout=min(remaining, 0.1))
                    break
                except subprocess.TimeoutExpired:
                    continue
        finally:
            if process is not None:
                leader_done = process.poll() is not None
                try:
                    os.killpg(process.pid, 0)
                except ProcessLookupError:
                    group_alive = False
                else:
                    group_alive = True
                result["group_outlived_completed_leader"] = leader_done and group_alive
                if group_alive:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                process.wait(timeout=5)
                result["owned_child_reaped"] = True
                result["owned_child_returncode"] = process.returncode
                retired_by = time.monotonic() + 2
                while True:
                    try:
                        os.killpg(process.pid, 0)
                    except ProcessLookupError:
                        result["owned_process_group_absent"] = True
                        break
                    if time.monotonic() >= retired_by:
                        result["owned_process_group_absent"] = False
                        raise RuntimeError("packing group retirement remains unresolved")
                    time.sleep(0.01)
        signals.refuse_pending_before_commit()
    if result["group_outlived_completed_leader"]:
        raise ValueError("packing group outlived its completed leader")


def pack_root_tar(inventory: dict, read_file: Callable[[str], bytes], job: Path) -> dict:
    """Create one new ordinary tar/root job and retain its completion receipt."""
    # Copy caller data once so subsequent mutation cannot change this job's plan.
    wanted = json.loads(json.dumps(inventory))
    _validate(wanted)
    if threading.current_thread() is not threading.main_thread():
        raise ValueError("root packing requires the main thread for signal custody")
    job = Path(job)
    if os.name != "posix" or not job.is_absolute() or job.parent.resolve() != job.parent:
        raise ValueError("direct absolute Linux build directory required")
    parent = job.parent.stat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid() or stat.S_IMODE(parent.st_mode) & 0o022:
        raise ValueError("private caller-owned parent required")
    if job.exists() or job.is_symlink():
        raise ValueError("preserve previous build; select a new job directory")
    tool = shutil.which("mksquashfs")
    if tool is None:
        raise ValueError("mksquashfs with tar input is required")
    tool_pin = _pin(Path(tool).read_bytes())
    job.mkdir(mode=0o700)
    result = {"schema": "dcentos.native_root_tar_pack.v1", "status": "RUNNING", "epoch": EPOCH,
              "inventory": _pin((json.dumps(wanted, sort_keys=True) + "\n").encode()),
              "tool": {"path": tool, **tool_pin}, "host_euid": os.geteuid(),
              "host_chown_extraction_mount_or_device_io": False, "release_authentication_verified": False}
    try:
        archive = job / "root.tar"
        with archive.open("xb") as output, tarfile.open(fileobj=output, mode="w", format=tarfile.GNU_FORMAT) as tar:
            def emit(name, row, *, link=None):
                info = tarfile.TarInfo(name or ".")
                info.uid, info.gid, info.mode, info.mtime = row["uid"], row["gid"], row["mode"], EPOCH
                if row["kind"] == 1:
                    info.type = tarfile.DIRTYPE
                elif row["kind"] == 3:
                    info.type, info.linkname = tarfile.SYMTYPE, os.fsdecode(bytes.fromhex(row["target_hex"]))
                elif link is not None:
                    info.type, info.linkname = tarfile.LNKTYPE, link
                else:
                    raw = read_file(name)
                    if type(raw) is not bytes or _pin(raw) != {k: row[k] for k in ("bytes", "sha256")}:
                        raise ValueError("planned file content changed: " + name)
                    info.size = len(raw)
                    tar.addfile(info, io.BytesIO(raw))
                    return
                tar.addfile(info)

            for name in sorted((n for n, r in wanted.items() if r["kind"] == 1), key=lambda n: (n.count("/"), n)):
                emit(name, wanted[name])
            for group in _groups(wanted):
                leader = group[0]
                emit(leader, wanted[leader])
                for name in group[1:]:
                    emit(name, wanted[name], link=leader)
            for name, row in sorted(wanted.items()):
                if row["kind"] == 3:
                    emit(name, row)
        archive.chmod(0o600)
        result["tar"] = _pin(archive.read_bytes())
        root = job / "rootfs.squashfs"
        command = [tool, "-", str(root), "-tar", "-numeric-owner", "-comp", "gzip", "-b", "131072",
                   "-noappend", "-no-xattrs", "-no-progress", "-exit-on-error", "-processors", "1",
                   "-mkfs-time", str(EPOCH), "-inode-time", str(EPOCH),
                   "-root-mode", oct(wanted[""]["mode"])[2:], "-root-uid", str(wanted[""]["uid"]), "-root-gid", str(wanted[""]["gid"])]
        result["command"] = command
        environment = {k: v for k, v in os.environ.items() if k != "SOURCE_DATE_EPOCH"}
        environment.update(LC_ALL="C", TZ="UTC")
        with archive.open("rb") as source, (job / "mksquashfs.log").open("xb") as log:
            _pack_command(command, source, log, environment, result)
        if result["exit_code"] != 0:
            raise ValueError("tar root packing failed; preserve job and log")
        if root.stat().st_size > MAX_ROOT_BYTES:
            raise ValueError("packed root exceeds allocated ramdisk bound")
        result["inspection"] = inspect_packed_root(root.read_bytes(), wanted)
        if _pin(Path(tool).read_bytes()) != tool_pin:
            raise ValueError("packing tool changed")
        root.chmod(0o600)
        result["status"] = "PASS"
    except BaseException as error:
        result.update(status="FAIL", error=repr(error))
        raise
    finally:
        with (job / "root-pack.json").open("x") as output:
            json.dump(result, output, indent=2)
            output.write("\n")
    return result

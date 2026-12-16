#!/usr/bin/env python3
"""Prepare optional private per-device entropy state without installing it.

The operator's device/transaction declaration is not measured physical identity.
The claim operation enforces this tool's durable state only: copies of a secret,
malicious root, installation and kernel entropy accounting remain outside it.
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import platform
import re
import stat
import struct
import subprocess
import sys
import uuid
from pathlib import Path

PROFILE = "dcentos.private-device-entropy/v1"
MAX_HELPER = 2 * 1024 * 1024
FUND = "Support open-source development: https://d-central.tech/fund/"
INITIALIZE_DRIVER = """import os,subprocess,sys
helper_fd,keys_fd,tmp_fd=map(int,sys.argv[1:])
os.fchown(keys_fd,0,0)
result=subprocess.run(['/proc/self/fd/'+str(helper_fd),'--initialize-if-missing-at',str(keys_fd),'random-seed'],pass_fds=(helper_fd,keys_fd,tmp_fd))
raise SystemExit(result.returncode)
"""


class PreparationError(ValueError):
    """The optional private entropy operation did not complete safely."""


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _parts(path: Path) -> list[str]:
    raw = os.fspath(path)
    if not raw.startswith("/") or raw.startswith("//"):
        raise PreparationError("path must be absolute")
    parts = raw[1:].split("/")
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise PreparationError("path has an unsafe component")
    return parts


def _open_directory(path: Path, *, private: bool = True) -> int:
    parts = _parts(path)
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for name in parts:
            following = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = following
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or private and stat.S_IMODE(info.st_mode) != 0o700:
            raise PreparationError("private directory must belong to this user and have mode 0700")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _same_directory(path: Path, fd: int) -> None:
    current = _open_directory(path)
    try:
        before, after = os.fstat(fd), os.fstat(current)
        if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
            raise PreparationError("private directory identity changed")
    finally:
        os.close(current)


def _read_at(fd: int, name: str, limit: int, mode: int = 0o600) -> bytes:
    child = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd)
    try:
        before = os.fstat(child)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                or stat.S_IMODE(before.st_mode) != mode or before.st_nlink != 1 or before.st_size > limit):
            raise PreparationError("private file has unsafe metadata")
        raw = bytearray()
        while len(raw) <= limit:
            chunk = os.read(child, min(65536, limit + 1 - len(raw)))
            if not chunk:
                break
            raw.extend(chunk)
        after = os.fstat(child)
        named = os.stat(name, dir_fd=fd, follow_symlinks=False)
        def stable(value):
            return (value.st_dev, value.st_ino, value.st_size, value.st_mode,
                    value.st_uid, value.st_gid, value.st_nlink,
                    value.st_mtime_ns, value.st_ctime_ns)
        if len(raw) != before.st_size or len(raw) > limit or stable(before) != stable(after) or stable(after) != stable(named):
            raise PreparationError("private file changed while reading")
        return bytes(raw)
    finally:
        os.close(child)


def _write_at(fd: int, name: str, raw: bytes, mode: int = 0o600) -> None:
    child = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode, dir_fd=fd)
    try:
        os.fchmod(child, mode)
        view = memoryview(raw)
        while view:
            count = os.write(child, view)
            if count <= 0:
                raise PreparationError("short private-file write")
            view = view[count:]
        os.fsync(child)
    finally:
        os.close(child)


def _save_state(fd: int, state: str) -> None:
    _write_at(fd, ".state.new", (json.dumps({"profile": PROFILE, "state": state}, sort_keys=True) + "\n").encode())
    os.rename(".state.new", "state.json", src_dir_fd=fd, dst_dir_fd=fd)
    os.fsync(fd)


def _declaration(device_id: str, board_target: str, transaction_id: str) -> dict:
    if not 1 <= len(device_id.encode()) <= 256 or any(ord(value) < 32 or ord(value) == 127 for value in device_id):
        raise PreparationError("device declaration must be bounded text")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", board_target):
        raise PreparationError("invalid board declaration")
    try:
        transaction = str(uuid.UUID(transaction_id))
    except (ValueError, AttributeError) as error:
        raise PreparationError("transaction declaration must be a UUID") from error
    return {"device_id": device_id, "board_target": board_target, "transaction_id": transaction}


def _validated_declaration(value: dict) -> dict:
    fields = {"device_id", "board_target", "transaction_id"}
    if not isinstance(value, dict) or set(value) != fields or not all(isinstance(item, str) for item in value.values()):
        raise PreparationError("operator declaration has an invalid schema")
    return _declaration(**value)


def _helper_bytes(path: Path, expected: str) -> bytes:
    if not re.fullmatch("[0-9a-f]{64}", expected):
        raise PreparationError("helper SHA-256 must be explicit lowercase hex")
    parent = _open_directory(path.parent)
    try:
        raw = _read_at(parent, path.name, MAX_HELPER, 0o755)
    finally:
        os.close(parent)
    identities = {"x86_64": (2, 62), "aarch64": (2, 183), "armv7l": (1, 40)}
    identity = identities.get(platform.machine().lower())
    if (digest(raw) != expected or len(raw) < 64 or raw[:4] != b"\x7fELF"
            or raw[5] != 1 or identity != (raw[4], struct.unpack_from("<H", raw, 18)[0])
            or struct.unpack_from("<H", raw, 16)[0] not in (2, 3)
            or b"SEED_ENTROPY_TEST_" in raw):
        raise PreparationError("helper is not the caller-pinned native ELF")
    return raw


def _boot_id() -> str:
    value = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    if str(uuid.UUID(value)) != value:
        raise PreparationError("host boot identifier is invalid")
    return value


def _pair(keys_fd: int, expected_boot: str | None = None) -> dict:
    if set(os.listdir(keys_fd)) != {"random-seed", ".random-seed.born"}:
        raise PreparationError("initializer left unexpected or unresolved state")
    seed = _read_at(keys_fd, "random-seed", 512)
    marker = _read_at(keys_fd, ".random-seed.born", 104)
    if len(seed) != 512 or len(set(seed)) < 2:
        raise PreparationError("seed size or obvious corruption check failed")
    try:
        version, boot, bound = marker.decode("ascii").split(" ")
    except (UnicodeError, ValueError) as error:
        raise PreparationError("invalid birth-marker format") from error
    if (len(marker) != 104 or version != "v1" or str(uuid.UUID(boot)) != boot
            or bound != digest(seed) or expected_boot is not None and boot != expected_boot):
        raise PreparationError("birth marker does not bind this initializer output")
    return {"seed_sha256": bound, "marker_sha256": digest(marker), "birth_boot": boot}


def _run_initializer(output_fd: int, helper_fd: int, keys_fd: int) -> None:
    tmp_fd = os.open(".tmp", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=output_fd)
    try:
        environment = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C", "TMPDIR": f"/proc/self/fd/{tmp_fd}"}
        command = ["/usr/bin/fakeroot", "--", sys.executable, "-I", "-S", "-c", INITIALIZE_DRIVER,
                   str(helper_fd), str(keys_fd), str(tmp_fd)]
        result = subprocess.run(command, cwd="/", env=environment, pass_fds=(helper_fd, keys_fd, tmp_fd),
                                capture_output=True, timeout=30, check=False)
        # The executable, payload, temp space and diagnostic writes stay bound
        # to opened inodes even if a renameable ancestor redirects a pathname.
        _write_at(output_fd, "initializer.stdout", result.stdout[:65536])
        _write_at(output_fd, "initializer.stderr", result.stderr[:65536])
    finally:
        os.close(tmp_fd)
    if result.returncode:
        raise PreparationError("initializer failed; private diagnostics retained")


def prepare(output: Path, helper: Path, helper_sha256: str, declaration: dict) -> dict:
    """Prepare fresh nonpublic state; no device is accessed or seed credited."""
    declaration = _validated_declaration(declaration)
    parts = _parts(output)
    helper_raw = _helper_bytes(helper, helper_sha256)
    host_boot = _boot_id()
    parent = _open_directory(output.parent)
    fd = keys_fd = helper_fd = -1
    try:
        os.mkdir(parts[-1], 0o700, dir_fd=parent)
        os.chmod(parts[-1], 0o700, dir_fd=parent)
        os.fsync(parent)
        fd = os.open(parts[-1], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        os.fchmod(fd, 0o700)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _save_state(fd, "preparing")
        _write_at(fd, ".host-helper", helper_raw, 0o700)
        helper_fd = os.open(".host-helper", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
        os.mkdir(".tmp", 0o700, dir_fd=fd)
        os.mkdir("keys", 0o700, dir_fd=fd)
        os.chmod(".tmp", 0o700, dir_fd=fd)
        os.chmod("keys", 0o700, dir_fd=fd)
        keys_fd = os.open("keys", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
        _run_initializer(fd, helper_fd, keys_fd)
        pair = _pair(keys_fd, host_boot)
        if _boot_id() != host_boot:
            raise PreparationError("host boot identity changed")
        manifest = {"profile": PROFILE, "declaration": declaration, "pair": pair,
                    "helper_sha256": helper_sha256, "seed_bytes": 512,
                    "requested_helper_mode": "--initialize-if-missing-at",
                    "helper_provenance": "caller-pinned; native header/hash do not attest source or behavior",
                    "physical_identity_verified": False, "installation_performed": False,
                    "root_metadata": "fakeroot packaging only; installer must apply actual root ownership",
                    "scope": "optional private host-CRNG bootstrap; operator declaration and tool state only"}
        _write_at(fd, "private-manifest.json", (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode())
        os.fsync(keys_fd)
        _same_directory(output.parent, parent)
        _same_directory(output, fd)
        _save_state(fd, "prepared")
        return {"status": "prepared", "private_output": str(output), "seed_bytes": 512,
                "physical_identity_verified": False, "installation_performed": False}
    except BaseException:
        if fd >= 0:
            try:
                _save_state(fd, "failed")
            except OSError:
                pass
        raise
    finally:
        if keys_fd >= 0:
            os.close(keys_fd)
        if helper_fd >= 0:
            os.close(helper_fd)
        if fd >= 0:
            os.close(fd)
        os.close(parent)


def claim(package: Path, declaration: dict) -> dict:
    """Durably claim this tool state once, before returning private payload paths."""
    declaration = _validated_declaration(declaration)
    fd = _open_directory(package)
    keys_fd = -1
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        state = json.loads(_read_at(fd, "state.json", 4096))
        if state != {"profile": PROFILE, "state": "prepared"}:
            raise PreparationError("package is not available for a new tool claim")
        manifest = json.loads(_read_at(fd, "private-manifest.json", 8192))
        if manifest.get("profile") != PROFILE or manifest.get("declaration") != declaration:
            raise PreparationError("operator transaction declaration does not match")
        keys_fd = os.open("keys", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
        info = os.fstat(keys_fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise PreparationError("private keys directory has unsafe metadata")
        if _pair(keys_fd) != manifest.get("pair"):
            raise PreparationError("private pair changed after preparation")
        _same_directory(package, fd)
        # A crash after this durable transition intentionally does not re-offer
        # the package. Copied secrets or direct file access remain out of scope.
        _save_state(fd, "claimed")
        return {"status": "claimed", "private_keys": str(package / "keys"),
                "physical_identity_verified": False, "installation_performed": False,
                "scope": "one claim of tool state; not a defense against copied secrets or malicious root"}
    finally:
        if keys_fd >= 0:
            os.close(keys_fd)
        os.close(fd)


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__, epilog=FUND)
    modes = result.add_subparsers(dest="operation", required=True)
    create = modes.add_parser("prepare", help="create fresh private optional bootstrap state", epilog=FUND)
    create.add_argument("--output", required=True, type=Path, help="fresh directory under an owned 0700 parent")
    create.add_argument("--helper", required=True, type=Path,
                        help="caller-pinned native seed-entropy ELF under an owned 0700 parent; caller verifies production source provenance")
    create.add_argument("--helper-sha256", required=True)
    use = modes.add_parser("claim", help="durably claim prepared tool state once; never install", epilog=FUND)
    use.add_argument("--package", required=True, type=Path)
    for subparser in (create, use):
        subparser.add_argument("--device-id", required=True, help="operator declaration, not measured physical identity")
        subparser.add_argument("--board-target", required=True, help="operator board declaration; no support promotion")
        subparser.add_argument("--transaction-id", required=True, help="installer/operator UUID declaration")
    return result


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        declaration = _declaration(args.device_id, args.board_target, args.transaction_id)
        if args.operation == "prepare":
            result = prepare(args.output, args.helper, args.helper_sha256, declaration)
        else:
            result = claim(args.package, declaration)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"Optional entropy preparation failed ({type(error).__name__}); no installation performed.", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

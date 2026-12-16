"""Canonical source of the early, standalone stock95 capsule verifier.

Embedded byte-for-byte into sysupgrade: verification cannot import code from
the unverified capsule. Only the installed pinned key grants staging authority.
The filesystem-root parameter is library I/O composition; the embedded entry
always uses '/', exposes no override and requires root.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
ED25519_SPKI_DER_BYTES = len(ED25519_SPKI_PREFIX) + 32
MAX_ANCHOR_BYTES = 16384
MAX_ANCHOR_KEYS = 2
PEM_BEGIN = "-----BEGIN PUBLIC KEY-----"
PEM_END = "-----END PUBLIC KEY-----"

MEMBERS = (
    "launch", "sysupgrade",
    "libexec/dcentos/sysupgrade-persistent-state.sh",
    "libexec/dcentos/sysupgrade-transaction-lock.sh",
    "libexec/dcentos/sysupgrade-transaction-workspace.sh",
    "libexec/dcentos/sysupgrade-package-input.sh",
    "libexec/dcentos/sysupgrade-archive-admission.sh",
    "libexec/dcentos/sysupgrade-manifest-json.py",
    "libexec/dcentos/sysupgrade-ubi-identity.sh",
    "libexec/dcentos/sysupgrade-ubi-node.sh",
    "libexec/dcentos/sysupgrade-zynq-geometry.sh",
    "libexec/dcentos/sysupgrade-uboot-env-admission.sh",
    "libexec/dcentos/dcentrald-session-latch.sh",
    "libexec/dcentos/dcentos-deploy-lock",
    "libexec/dcentos/dcentrald-deploy-upgrade-guard.sh",
    "libexec/dcentos/sysupgrade-s9-stock95.py",
    "libexec/dcentos/s9-nand-window",
)
CAPSULE_MAX = 16 * 1024 * 1024
PACKAGE_MAX = 8 * 1024 * 1024 + 20 * 1024 * 1024 + CAPSULE_MAX + 8 * 1024 * 1024


def insist(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def parse_ed25519_pem_keys(raw, max_keys=MAX_ANCHOR_KEYS):
    insist(isinstance(raw, (bytes, bytearray)) and 0 < len(raw) <= MAX_ANCHOR_BYTES,
           "installed release key PEM size out of bounds")
    insist(b"\x00" not in raw, "installed release key PEM contains NUL bytes")
    try:
        text = bytes(raw).decode("ascii", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError("installed release key PEM must be strict ASCII") from exc
    keys = []
    seen = set()
    in_block = False
    body_lines = []
    for line in text.splitlines():
        stripped = line.strip()
        if not in_block:
            if not stripped:
                continue
            insist(stripped == PEM_BEGIN, "unexpected content outside installed release key PEM block")
            in_block = True
            body_lines = []
            continue
        insist(stripped != PEM_BEGIN, "nested BEGIN marker in installed release key PEM")
        if stripped == PEM_END:
            insist(bool(body_lines), "empty installed release key PEM block")
            try:
                der = base64.b64decode("".join(body_lines).encode("ascii"), validate=True)
            except (binascii.Error, ValueError) as exc:
                raise ValueError("invalid base64 in installed release key PEM") from exc
            insist(len(der) == ED25519_SPKI_DER_BYTES and der.startswith(ED25519_SPKI_PREFIX),
                   "installed release key PEM is not a strict Ed25519 SPKI")
            raw_key = der[len(ED25519_SPKI_PREFIX):]
            insist(raw_key not in seen, "duplicate key in installed release key PEM")
            insist(len(keys) < max_keys, "installed release key PEM exceeds maximum key count")
            seen.add(raw_key)
            keys.append(raw_key)
            in_block = False
            body_lines = []
            continue
        insist(not stripped.startswith("-----"), "malformed marker in installed release key PEM")
        insist(bool(stripped) and not any(ch in " \t" for ch in stripped),
               "invalid base64 line in installed release key PEM")
        body_lines.append(stripped)
    insist(not in_block and bool(keys), "unterminated or empty installed release key PEM")
    return keys


def select_anchor_member(anchor_raw, package_key_raw):
    package_keys = parse_ed25519_pem_keys(package_key_raw, max_keys=1)
    anchor_keys = parse_ed25519_pem_keys(anchor_raw, max_keys=MAX_ANCHOR_KEYS)
    matched = package_keys[0]
    insist(matched in anchor_keys, "installed release key rejects package signer")
    b64 = base64.b64encode(ED25519_SPKI_PREFIX + matched).decode("ascii")
    return matched, f"{PEM_BEGIN}\n{b64}\n{PEM_END}\n".encode("ascii")


def unique(pairs):
    result = {}
    for key, value in pairs:
        insist(key not in result, "duplicate decoded manifest member")
        result[key] = value
    return result


def protected_read(path, limit, private=False):
    before = path.lstat()
    insist(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
           and before.st_nlink == 1 and not before.st_mode & 0o022
           and 0 < before.st_size <= limit, "unsafe input identity/size")
    if private:
        insist(stat.S_IMODE(before.st_mode) in (0o600, 0o700), "nonprivate capsule input")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as handle:
        opened = os.fstat(handle.fileno())
        insist((opened.st_dev, opened.st_ino) == (before.st_dev, before.st_ino), "input changed before open")
        data = handle.read(limit + 1)
    after = path.lstat()
    insist((before.st_dev, before.st_ino, before.st_mode, before.st_uid,
            before.st_nlink, before.st_size, before.st_mtime_ns)
           == (after.st_dev, after.st_ino, after.st_mode, after.st_uid,
               after.st_nlink, after.st_size, after.st_mtime_ns)
           and len(data) == before.st_size, "input changed during read")
    return data


def protected_archive(path, limit):
    before = path.lstat()
    insist(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
           and before.st_nlink == 1 and stat.S_IMODE(before.st_mode) == 0o600
           and 0 < before.st_size <= limit, "unsafe archive identity/size")
    handle = os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb")
    opened = os.fstat(handle.fileno())
    insist((opened.st_dev, opened.st_ino) == (before.st_dev, before.st_ino), "archive changed before open")
    return handle, before


def stream_digest(handle):
    value = hashlib.sha256()
    while True:
        block = handle.read(65536)
        if not block:
            return value.hexdigest()
        value.update(block)


def verify(script, root, archive, arguments, filesystem=Path("/")):
    def actual(value):
        return filesystem / str(Path(value)).lstrip("/")

    insist(bool(re.fullmatch(r"/data/\.dcent-stock95\.[0-9a-f]{64}", root)), "noncanonical capsule root")
    insist(script == root + "/sysupgrade" and archive == root + "/stock95-updater.tar", "capsule location mismatch")
    for directory in ("/data", root, root + "/libexec", root + "/libexec/dcentos"):
        info = actual(directory).lstat()
        insist(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
               and not info.st_mode & 0o022, "unsafe capsule ancestry")
        if directory != "/data":
            insist(stat.S_IMODE(info.st_mode) == 0o700, "capsule directory is not private")
    package = None
    nonce = None
    index = 0
    while index < len(arguments):
        value = arguments[index]
        if value == "--request-nonce":
            index += 1
            insist(index < len(arguments) and nonce is None, "invalid request nonce option")
            nonce = arguments[index]
        elif value in ("-f", "--force", "-T", "--test", "--stop-miner"):
            pass
        else:
            insist(not value.startswith("-") and package is None, "invalid capsule invocation")
            package = value
        index += 1
    insist(package == root + "/package.tar" and nonce == root.rsplit(".", 1)[1], "package/request custody differs")
    insist("--stop-miner" in arguments, "capsule must own health-to-SafeOff handover")
    package_handle, package_before = protected_archive(actual(package), PACKAGE_MAX)
    top = "sysupgrade-am1-s9"
    allowed = {top + "/" + leaf for leaf in (
        "MANIFEST.json", "MANIFEST.sig", "release_ed25519.pub", "METADATA", "SHA256SUMS", "kernel", "root",
        "fpga_bitstream.bit", "system.bit.gz", "stock95-updater.tar", "recovery.itb")}
    files = {}
    with package_handle, tarfile.open(fileobj=package_handle, mode="r:") as tar:
        package_names = set()
        for member in tar:
            name = member.name.rstrip("/")
            insist(name not in package_names and len(package_names) < 32, "duplicate/overfull package inventory")
            package_names.add(name)
            if member.isdir():
                insist(member.name.rstrip("/") == top, "unexpected package directory")
                continue
            insist(member.isfile() and member.name in allowed and member.name not in files,
                   "foreign/duplicate/special package member")
            files[member.name] = member
        insist(top + "/MANIFEST.json" in files and top + "/MANIFEST.sig" in files
               and top + "/release_ed25519.pub" in files, "missing detached authority")
        insist(files[top + "/MANIFEST.json"].size <= 256 * 1024
               and files[top + "/MANIFEST.sig"].size <= 8192
               and 0 < files[top + "/release_ed25519.pub"].size <= MAX_ANCHOR_BYTES,
               "oversized detached authority")
        manifest_bytes = tar.extractfile(files[top + "/MANIFEST.json"]).read()
        signature = tar.extractfile(files[top + "/MANIFEST.sig"]).read()
        package_key_bytes = tar.extractfile(files[top + "/release_ed25519.pub"]).read()
        manifest = json.loads(manifest_bytes, object_pairs_hook=unique)
        # Signed stock95-only recovery contract: recovery.itb is admitted in the
        # outer inventory only when this signed storage profile is present.
        insist(manifest.get("manifest_profile") == "dcentos.sysupgrade-authority/v1"
               and manifest.get("storage_profile") == "am1-s9-stock95-v1"
               and manifest.get("initialize_inactive") is True
               and manifest.get("board") == manifest.get("board_target") == "am1-s9"
               and manifest.get("toolbox", {}).get("install_mode") == "target_sysupgrade",
               "not explicit signed stock95 update authority")
        key = actual("/etc/dcentos/release_ed25519.pub")
        anchor_bytes = protected_read(key, MAX_ANCHOR_BYTES)  # Package-supplied/self-signed keys grant nothing.
        _, selected_pem = select_anchor_member(anchor_bytes, package_key_bytes)
        with tempfile.TemporaryDirectory(prefix="stock95-bootstrap-", dir=actual("/run")) as temporary:
            message = Path(temporary) / "manifest"
            detached = Path(temporary) / "signature"
            selected = Path(temporary) / "selected_key.pem"
            message.write_bytes(manifest_bytes)
            detached.write_bytes(signature)
            fd = os.open(selected, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(selected_pem)
            result = subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(selected),
                                     "-sigfile", str(detached), "-in", str(message)], capture_output=True)
            insist(result.returncode == 0, "installed release key rejects capsule authority")
        artifact = manifest.get("artifacts", {}).get("updater", {})
        insist(artifact.get("file") == "stock95-updater.tar" and type(artifact.get("size")) is int
               and 0 < artifact["size"] <= CAPSULE_MAX, "invalid updater artifact declaration")
        capsule = protected_read(actual(archive), CAPSULE_MAX, private=True)
        insist(len(capsule) == artifact["size"] and digest(capsule) == artifact.get("sha256"), "capsule digest differs")
        outer_member = files.get(top + "/stock95-updater.tar")
        insist(outer_member is not None and outer_member.size == len(capsule)
               and stream_digest(tar.extractfile(outer_member)) == digest(capsule), "staged capsule differs from package member")
        package_after = actual(package).lstat()
        insist((package_before.st_dev, package_before.st_ino, package_before.st_size, package_before.st_mtime_ns)
               == (package_after.st_dev, package_after.st_ino, package_after.st_size, package_after.st_mtime_ns),
               "package changed during authority verification")
    seen = set()
    with tarfile.open(fileobj=io.BytesIO(capsule), mode="r:") as tar:
        capsule_names = set()
        for member in tar:
            name = member.name.rstrip("/")
            insist(name not in capsule_names and len(capsule_names) < 32, "duplicate/overfull capsule inventory")
            capsule_names.add(name)
            if member.isdir():
                insist(member.name.rstrip("/") in ("libexec", "libexec/dcentos"), "foreign capsule directory")
                continue
            insist(member.isfile() and member.name in MEMBERS and member.name not in seen
                   and 0 < member.size <= CAPSULE_MAX and not member.mode & ~0o700,
                   "foreign/duplicate/special capsule member")
            seen.add(member.name)
            staged = protected_read(actual(root + "/" + member.name), CAPSULE_MAX, private=True)
            insist(len(staged) == member.size and digest(staged) == digest(tar.extractfile(member).read()),
                   "staged runtime member differs from signed capsule")
    insist(seen == set(MEMBERS), "capsule runtime closure incomplete")
    actual_files = set()
    for current, directories, filenames in os.walk(actual(root), followlinks=False):
        for directory in directories:
            path = Path(current) / directory
            insist(not path.is_symlink(), "symlink capsule directory")
            insist(str(path.relative_to(actual(root))) in ("libexec", "libexec/dcentos"), "extra capsule directory")
        for filename in filenames:
            actual_files.add(str((Path(current) / filename).relative_to(actual(root))))
    insist(actual_files == set(MEMBERS) | {"package.tar", "stock95-updater.tar"}, "extra/missing capsule input")
    return digest(manifest_bytes), digest(capsule)


def main():
    try:
        insist(os.geteuid() == 0, "capsule bootstrap requires root")
        manifest_sha, capsule_sha = verify(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:])
        print(manifest_sha)
        print(capsule_sha)
        return 0
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError) as error:
        print(f"stock95 bootstrap: refusing: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

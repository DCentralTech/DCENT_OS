#!/usr/bin/python3
"""Publish authenticated native-boot files in the already-owned Classic UBIFS.

No archive extraction, raw NAND, environment, selector, format or mount action.
A completed namespace is only a console-selectable source of ordinary files.
"""
import argparse
import base64
import binascii
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import tempfile

PAYLOADS = ("Image", "ramdisk.uimage", "final.dtb", "boot-guard.bin", "boot-sd.scr", "boot-ubifs.scr")
FILES = set(PAYLOADS) | {"NATIVE_BOOT.json", "NATIVE_BOOT.sig"}
BASE = "/mnt/dcentos-nvdata/dcentos/native-boot"
RESERVE = 16 * 1024 * 1024
MAXIMUM = 64 * 1024 * 1024
KERNEL_SHA = "d5013ac9f545df3b0792ea2cd8902b51e323bbb6f73ff0fea17bbee9f6157fe6"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def canonical(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def unique_pairs(pairs):
    result = {}
    for name, value in pairs:
        require(name not in result, "duplicate manifest key")
        result[name] = value
    return result


def regular(path, maximum, owner, links=1):
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == links
            and before.st_uid == owner and before.st_mode & 0o022 == 0
            and 0 < before.st_size <= maximum, "unsafe or oversized file: " + str(path))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        actual = os.fstat(fd)
        require((actual.st_dev, actual.st_ino, actual.st_size, actual.st_mtime_ns, actual.st_ctime_ns)
                == (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns),
                "file identity changed")
        with os.fdopen(os.dup(fd), "rb") as stream:
            raw = stream.read(maximum + 1)
        after = os.fstat(fd)
        require(len(raw) == before.st_size
                and (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                == (actual.st_dev, actual.st_ino, actual.st_size, actual.st_mtime_ns, actual.st_ctime_ns),
                "file changed while reading")
        return raw
    finally:
        os.close(fd)


def verify_signature(raw, signature, anchor):
    """Only the installed anchor supplies keys; the bundle supplies none."""
    require(len(signature) == 64, "Ed25519 signature must be64 bytes")
    blocks = re.findall(rb"-----BEGIN PUBLIC KEY-----\s+[A-Za-z0-9+/=\s]+?-----END PUBLIC KEY-----", anchor)
    if blocks:
        require(len(blocks) <= 8 and not re.sub(rb"-----BEGIN PUBLIC KEY-----\s+[A-Za-z0-9+/=\s]+?-----END PUBLIC KEY-----", b"", anchor).strip(),
                "invalid installed key roster")
        for block in blocks:
            encoded = block.removeprefix(b"-----BEGIN PUBLIC KEY-----").removesuffix(b"-----END PUBLIC KEY-----")
            der = base64.b64decode(re.sub(rb"\s", b"", encoded), validate=True)
            require(len(der) == 44 and der[:12] == bytes.fromhex("302a300506032b6570032100"),
                    "installed key must be Ed25519 SPKI")
        keys = [(block, "PEM") for block in blocks]
    else:
        require(re.fullmatch(rb"[0-9a-f]{64}\s*", anchor), "invalid installed release anchor")
        keys = [(bytes.fromhex("302a300506032b6570032100") + bytes.fromhex(anchor.decode().strip()), "DER")]
    with tempfile.TemporaryDirectory(prefix="classic-native-verify-") as directory:
        work = Path(directory)
        for name, body in (("manifest", raw), ("signature", signature)):
            (work / name).write_bytes(body)
        for key, encoding in keys:
            (work / "key").write_bytes(key)
            run = subprocess.run(["/usr/bin/openssl", "pkeyutl", "-verify", "-rawin", "-pubin",
                                  "-keyform", encoding, "-inkey", str(work / "key"),
                                  "-in", str(work / "manifest"), "-sigfile", str(work / "signature")],
                                 capture_output=True, timeout=15,
                                 env={"PATH": "/usr/bin:/bin"})
            if run.returncode == 0:
                return
    raise ValueError("native manifest signature not accepted by installed release anchor")


def legacy(raw, kind, compression):
    require(len(raw) > 64, "short legacy image")
    row = struct.unpack(">7I4B32s", raw[:64])
    require(row[0] == 0x27051956 and row[1] == binascii.crc32(raw[:4] + bytes(4) + raw[8:64])
            and row[3] == len(raw) - 64 and row[6] == binascii.crc32(raw[64:])
            and row[7:11] == (5, 22, kind, compression), "legacy image metadata/CRC differs")


def authenticated_bundle(source, anchor, owner):
    metadata = source.lstat()
    require(stat.S_ISDIR(metadata.st_mode) and metadata.st_uid == owner
            and metadata.st_mode & 0o022 == 0, "unsafe bundle directory")
    require({item.name for item in source.iterdir()} == FILES, "exact flat native bundle required")
    limits = {"Image": 16 * 1024 * 1024, "ramdisk.uimage": 40 * 1024 * 1024,
              "final.dtb": 65536, "boot-guard.bin": 65536, "boot-sd.scr": 65536,
              "boot-ubifs.scr": 65536, "NATIVE_BOOT.json": 32768, "NATIVE_BOOT.sig": 64}
    files = {name: regular(source / name, limits[name], owner) for name in sorted(FILES)}
    require(sum(map(len, files.values())) <= MAXIMUM, "native bundle exceeds total bound")
    raw = files["NATIVE_BOOT.json"]
    manifest = json.loads(raw, object_pairs_hook=unique_pairs)
    require(canonical(manifest) == raw, "native manifest is not canonical")
    verify_signature(raw, files["NATIVE_BOOT.sig"], anchor)
    identity = manifest.get("authenticated_manifest_sha256")
    require(isinstance(identity, str) and re.fullmatch(r"[0-9a-f]{64}", identity), "invalid package identity")
    require(manifest.get("schema") == "dcentos.classic-native-boot/v1"
            and manifest.get("publication_scope") == "classic-existing-nvdata-boot-files/v1"
            and manifest.get("board_target") == "am3-s19jpro-aml"
            and manifest.get("copy_directory") == "/dcentos/native-boot/" + identity
            and manifest.get("source_package_signature_verified") is True
            and manifest.get("boot_selector_changed") is False
            and manifest.get("vendor_data_reformatted") is False, "foreign native publication contract")
    require(isinstance(manifest.get("members"), dict) and isinstance(manifest.get("scripts"), dict)
            and set(manifest["members"]) == set(PAYLOADS[:4])
            and set(manifest["scripts"]) == {"sd", "ubifs"}, "foreign native payload roster")
    for name in PAYLOADS:
        pin = manifest["scripts"][name[5:-4]] if name.startswith("boot-") and name.endswith(".scr") else manifest["members"][name]
        require(set(pin) == {"bytes", "sha256"} and type(pin["bytes"]) is int
                and pin["bytes"] == len(files[name])
                and pin["sha256"] == hashlib.sha256(files[name]).hexdigest(), "native file digest differs: " + name)
    require(hashlib.sha256(files["Image"]).hexdigest() == KERNEL_SHA, "foreign Classic kernel")
    legacy(files["ramdisk.uimage"], 3, 1)
    for name in ("boot-sd.scr", "boot-ubifs.scr"):
        legacy(files[name], 6, 0)
    require(files["final.dtb"][:4] == bytes.fromhex("d00dfeed")
            and struct.unpack_from(">I", files["final.dtb"], 4)[0] == len(files["final.dtb"]), "invalid exact final DTB")
    # Recheck the flat source after all bounded reads. Publication uses only
    # the authenticated byte snapshots above, never reopens user payloads.
    require({item.name for item in source.iterdir()} == FILES, "bundle population changed")
    return files, identity


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Publisher:
    # Injection supports ordinary offline fixtures. CLI fixes root, installed
    # anchor and Storage owner; there is no bypass flag on the target.
    def __init__(self, storage, owner=0, checkpoint=None):
        self.storage, self.owner = storage, owner
        self.checkpoint = checkpoint or (lambda name: None)

    def checked_storage(self, ownership=None):
        self.storage.check()
        actual = self.storage.mounted()
        require(ownership is None or actual == ownership, "storage mount ownership changed")
        # The storage owner proves the three expected mounts. A subsequent
        # mount below nvdata must not redirect this namespace to another
        # filesystem or bind root, even when its directories are root-owned.
        volume = "/mnt/dcentos-nvdata"
        for item in self.storage.mounts():
            raw = item["target"]
            # mountinfo escapes space, tab, newline and literal backslash.
            escapes = {"040": " ", "011": "\t", "012": "\n", "134": "\\"}
            require("\\" not in re.sub(r"\\(040|011|012|134)", "", raw),
                    "invalid escaped mountpoint")
            point = re.sub(r"\\(040|011|012|134)", lambda match: escapes[match[1]], raw)
            if point.startswith(volume + "/"):
                require(not (point == BASE or BASE.startswith(point + "/")
                             or point.startswith(BASE + "/")),
                        "foreign mount inside native publication namespace")
        return actual

    def resumable_leaves(self, staging, target, files):
        """Authenticate finals before omitting their already-written payload.

        Validate the entire plan before deleting disposable private staging.
        Never infer reclaimed space from logical length or st_blocks: unlink,
        sync, then let statvfs report what the filesystem actually made free.
        """
        completed, disposable = set(), []
        for name, body in files.items():
            final, pending = target / name, staging / name
            has_final = final.exists() or final.is_symlink()
            has_pending = pending.exists() or pending.is_symlink()
            if has_final:
                if has_pending:
                    a, b = final.lstat(), pending.lstat()
                    require((a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)
                            and a.st_nlink == b.st_nlink == 2, "foreign staging/final link pair")
                    require(regular(final, MAXIMUM, self.owner, links=2) == body,
                            "existing namespace differs: " + name)
                    disposable.append((pending, b, final))
                else:
                    require(regular(final, MAXIMUM, self.owner) == body,
                            "existing namespace differs: " + name)
                completed.add(name)
            elif has_pending:
                row = pending.lstat()
                require(stat.S_ISREG(row.st_mode) and row.st_uid == self.owner
                        and row.st_nlink == 1 and stat.S_IMODE(row.st_mode) == 0o600
                        and row.st_size <= len(body), "unsafe interrupted staging file")
                disposable.append((pending, row, None))

        def custody(row):
            return (row.st_dev, row.st_ino, row.st_mode, row.st_uid, row.st_gid,
                    row.st_nlink, row.st_size, row.st_mtime_ns, row.st_ctime_ns)

        for pending, before, final in disposable:
            require(custody(pending.lstat()) == custody(before), "interrupted staging identity changed")
            if final is not None:
                actual = final.lstat()
                require((actual.st_dev, actual.st_ino, actual.st_nlink)
                        == (before.st_dev, before.st_ino, 2), "staging/final link custody changed")
            pending.unlink()
        if disposable:
            sync_directory(staging)
        for name in completed:
            require(regular(target / name, MAXIMUM, self.owner) == files[name],
                    "existing namespace differs: " + name)
        return {name: body for name, body in files.items() if name not in completed}

    @staticmethod
    def capacity(base, files, new_directories=0):
        """Budget only future allocation, including receipt and name metadata.

        Three filesystem units per new leaf allow an inode and both staging
        and final names; two per new directory allow inode and parent name.
        This is conservative application headroom, not an exact UBIFS journal
        cost or a reservation against independent vendor writers. Recheck the
        real available-space observation as each synced leaf completes.
        """
        require(len(files) <= len(FILES) + 1 and 0 <= new_directories <= 2,
                "unbounded native publication allocation plan")
        space = os.statvfs(base)
        unit = space.f_frsize
        require(type(unit) is int and 0 < unit <= 1024 * 1024
                and type(space.f_bavail) is int and 0 <= space.f_bavail < 2**63,
                "invalid publication filesystem allocation unit or available space")
        payload = sum(((len(body) + unit - 1) // unit) * unit for body in files.values())
        metadata = (3 * len(files) + 2 * new_directories) * unit
        require(space.f_bavail * unit >= payload + metadata + RESERVE,
                "native publication would consume the vendor-data reserve")

    def publish_leaf(self, staging, target, name, body, *, must_exist=False):
        """A final path never contains a partial write and is never replaced.

        link() is the atomic no-clobber commit, supported by this UBIFS. A
        crash between link and staging unlink leaves a recognized two-name
        inode; unrelated hardlinks remain refused. Torn private staging files
        are disposable because no final name has referred to them.
        """
        final, pending = target / name, staging / name
        require(not must_exist or final.exists() or final.is_symlink(),
                "authenticated existing namespace leaf disappeared: " + name)
        if final.exists() or final.is_symlink():
            if pending.exists() or pending.is_symlink():
                a, b = final.lstat(), pending.lstat()
                require((a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)
                        and a.st_nlink == b.st_nlink == 2, "foreign staging/final link pair")
                require(regular(final, MAXIMUM, self.owner, links=2) == body,
                        "existing namespace differs: " + name)
                pending.unlink()
                sync_directory(staging)
            require(regular(final, MAXIMUM, self.owner) == body, "existing namespace differs: " + name)
            return
        if pending.exists() or pending.is_symlink():
            row = pending.lstat()
            require(stat.S_ISREG(row.st_mode) and row.st_uid == self.owner and row.st_nlink == 1
                    and stat.S_IMODE(row.st_mode) == 0o600 and row.st_size <= MAXIMUM,
                    "unsafe interrupted staging file")
            pending.unlink()
            sync_directory(staging)
        fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, "wb", buffering=0) as output:
            half = max(1, len(body) // 2)
            require(output.write(body[:half]) == half, "short staging write")
            self.checkpoint("partial:" + name)
            require(output.write(body[half:]) == len(body) - half, "short staging write")
            os.fsync(output.fileno())
        require(regular(pending, MAXIMUM, self.owner) == body, "staging readback differs")
        sync_directory(staging)
        self.checkpoint("staged:" + name)
        os.link(pending, final, follow_symlinks=False)
        sync_directory(target)
        self.checkpoint("linked:" + name)
        pending.unlink()
        sync_directory(staging)
        require(regular(final, MAXIMUM, self.owner) == body, "published file readback differs")
        self.checkpoint(name)

    def publish(self, source):
        ownership = self.checked_storage()
        anchor = regular(self.storage.path("/etc/dcentos/release_ed25519.pub"), 8192, self.owner)
        files, identity = authenticated_bundle(Path(source), anchor, self.owner)
        # Authentication and all payload checks precede destination mutation.
        base = self.storage.secure_directory(BASE, create=True, mode=0o700)
        lock_fd = os.open(base / ".publish.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            row = os.fstat(lock_fd)
            require(stat.S_ISREG(row.st_mode) and row.st_uid == self.owner and row.st_nlink == 1
                    and stat.S_IMODE(row.st_mode) == 0o600, "unsafe publication lock")
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.checked_storage(ownership)
            target = base / identity
            staging = base / (".staging-" + identity)
            receipt = canonical({"schema": "dcentos.classic-native-published/v1",
                                 "manifest_sha256": hashlib.sha256(files["NATIVE_BOOT.json"]).hexdigest(),
                                 "copy_directory": "/dcentos/native-boot/" + identity,
                                 "boot_selector_changed": False})
            if target.exists() or target.is_symlink():
                self.storage.secure_directory(BASE + "/" + identity)
                require({p.name for p in target.iterdir()} <= FILES | {"PUBLISHED.json"}, "foreign namespace contents")
                if (target / "PUBLISHED.json").exists() and not staging.exists() and not staging.is_symlink():
                    require({p.name for p in target.iterdir()} == FILES | {"PUBLISHED.json"}, "incomplete published namespace")
                    for name, body in {**files, "PUBLISHED.json": receipt}.items():
                        require(regular(target / name, MAXIMUM, self.owner) == body, "existing namespace differs: " + name)
                    self.checked_storage(ownership)
                    return json.loads(receipt)
            if staging.exists() or staging.is_symlink():
                self.storage.secure_directory(BASE + "/.staging-" + identity)
                require(stat.S_IMODE(staging.lstat().st_mode) == 0o700, "staging directory must be private")
                require({p.name for p in staging.iterdir()} <= FILES | {"PUBLISHED.json"}, "foreign staging contents")
            all_files = {**files, "PUBLISHED.json": receipt}
            remaining = self.resumable_leaves(staging, target, all_files)
            if not remaining:
                if staging.exists():
                    staging.rmdir()
                    sync_directory(base)
                self.checked_storage(ownership)
                return json.loads(receipt)
            self.checked_storage(ownership)
            self.capacity(base, remaining, int(not target.exists()) + int(not staging.exists()))
            if not target.exists():
                target.mkdir(mode=0o700)
                sync_directory(base)
            self.storage.secure_directory(BASE + "/.staging-" + identity, create=True, mode=0o700)
            require(stat.S_IMODE(staging.lstat().st_mode) == 0o700, "staging directory must be private")
            require({p.name for p in staging.iterdir()} <= FILES | {"PUBLISHED.json"}, "foreign staging contents")
            sync_directory(base)
            for name in sorted(FILES) + ["PUBLISHED.json"]:
                self.checked_storage(ownership)
                self.capacity(base, remaining)
                self.publish_leaf(staging, target, name, all_files[name], must_exist=name not in remaining)
                remaining.pop(name, None)
                self.capacity(base, remaining)
            self.checked_storage(ownership)
            sync_directory(target)
            staging.rmdir()
            sync_directory(base)
            return json.loads(receipt)
        finally:
            os.close(lock_fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path, help="Exact signed prepare_native_boot.py publish directory")
    args = parser.parse_args()
    require(os.geteuid() == 0, "root required")
    helper = Path(__file__).with_name("classic-aml-storage.py")
    spec = importlib.util.spec_from_file_location("classic_storage", helper)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    try:
        print(json.dumps(Publisher(module.Storage()).publish(args.bundle), sort_keys=True))
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(1, "native publication refused: " + str(error) + "\n")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Offline WP-33 recipe for the canonical OTA, SD and BB release carriers.

WP-33 supplies the raw post-image members or SD extents, and the prospective
runtime subject from its release-profile build. Prepare assembles the medium
and derives the complete root inventory from the bytes actually assembled.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile

sys.path.insert(0, "/recipe-lib")
from squashfs_files import SquashfsFiles

INPUT, OUTPUT, RUNTIME = Path("/inputs"), Path("/out"), Path("/runtime")
PACKAGE = "package.unsigned"
EPOCH = int(os.environ["SOURCE_DATE_EPOCH"])
BOARD = os.environ["BOARD_TARGET"]


def require(value, reason):
    if not value:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def sd_extent(path, index=1):
    size = path.stat().st_size
    with path.open("rb") as image:
        mbr = image.read(512)
    require(mbr[510:] == b"\x55\xaa", "expected SD MBR")
    extents = {}
    for i in range(4):
        boot, _, typ, _, sector, sectors = struct.unpack_from("<B3sB3sII", mbr, 446 + 16*i)
        if typ == 0:
            require(sector == sectors == 0, "invalid empty partition")
            continue
        a, b = 512 * sector, 512 * (sector + sectors)
        require(boot in (0, 128) and 512 <= a < b <= size and
                all(b <= lo or a >= hi for lo, hi in extents.values()), "invalid SD partition table")
        extents[i] = (a, b)
    require(index in extents and mbr[450 + 16*index] in ((0x0b, 0x0c) if index == 0 else (0x83,)),
            "unexpected runtime partition")
    return extents[index]


def media(path, replacement=None, destination=None):
    """Read or replace just the root carrier, preserving all other package bytes."""
    if os.environ["ARTIFACT_KIND"] == "native-sd-image":
        start, end = sd_extent(path)
        with path.open("rb") as image:
            image.seek(start)
            root = b""
            if replacement is None:
                superblock = image.read(96)
                length = struct.unpack_from("<Q", superblock, 40)[0]
                require(96 <= length <= min(end-start, 64*1024**2), "invalid SquashFS extent")
                root = superblock + image.read(length-96)
                for remaining in range(end-start-length, 0, -1024**2):
                    require(not any(image.read(min(remaining, 1024**2))), "nonzero bytes after SD root")
            image.seek(0)
            carrier = hashlib.sha256()
            for remaining in range(start, 0, -1024**2):
                carrier.update(image.read(min(remaining, 1024**2)))
            image.seek(end)
            for block in iter(lambda: image.read(1024**2), b""):
                carrier.update(block)
        if replacement is not None:
            require(len(replacement) <= end-start, "rebuilt root exceeds SD partition")
            shutil.copyfile(path, destination)
            with destination.open("r+b") as out:
                out.seek(start)
                out.write(replacement)
                for remaining in range(end-start-len(replacement), 0, -1024**2):
                    out.write(bytes(min(remaining, 1024**2)))
        return root, carrier.hexdigest()
    prefix = "sysupgrade-" + BOARD + "/"
    with tarfile.open(path, "r:") as tar:
        root = tar.extractfile(prefix + "root").read()
        if replacement is not None:
            with tarfile.open(destination, "x:", format=tarfile.PAX_FORMAT) as out:
                for m in tar:
                    if m.isdir():
                        out.addfile(m)
                        continue
                    require(m.isfile() and m.name.startswith(prefix) and not m.name.endswith("/MANIFEST.sig"),
                            "expected unsigned OTA template")
                    original = tar.extractfile(m)
                    if m.name == prefix + "root":
                        m.size = len(replacement)
                        out.addfile(m, io.BytesIO(replacement))
                    elif m.name == prefix + "MANIFEST.json":
                        doc = json.load(original)
                        doc["payloads"]["rootfs"].update(size=len(replacement), sha256=sha(replacement))
                        body = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()
                        m.size = len(body)
                        out.addfile(m, io.BytesIO(body))
                    elif m.name == prefix + "SHA256SUMS":
                        checks = original.read(64 * 1024 + 1)
                        require(len(checks) <= 64 * 1024, "oversize OTA checksum list")
                        new, count = re.subn(rb"(?m)^[a-f0-9]{64}(  root)$",
                                             lambda match: sha(replacement).encode() + match[1], checks)
                        require(count == 1, "expected one root checksum")
                        out.addfile(m, io.BytesIO(new))
                    else:
                        out.addfile(m, original)
    # The host independently checks all OTA members and the decoded manifest delta.
    return root, sha(prefix.encode())


def dump_tree(raw, dest):
    fs = SquashfsFiles(raw)
    inventory = fs.inventory()
    first = {}
    with tarfile.open(dest, "x:", format=tarfile.PAX_FORMAT) as out:
        for path, row in sorted(inventory.items()):
            ino = fs.inode(fs.root_reference) if not path else fs.find(path)
            m = tarfile.TarInfo(path or ".")
            # Read the actual on-media timestamp. SquashfsFiles exposes its
            # validated metadata frames but omits timestamps from inventory().
            header = fs._read_metadata(fs.inode_frames, ino.reference >> 16, ino.reference & 65535, 16)
            m.uid, m.gid, m.mode, m.mtime = ino.uid, ino.gid, ino.mode, struct.unpack_from("<I", header, 8)[0]
            m.type = {1: tarfile.DIRTYPE, 2: tarfile.REGTYPE, 3: tarfile.SYMTYPE, 4: tarfile.BLKTYPE,
                      5: tarfile.CHRTYPE, 6: tarfile.FIFOTYPE}[ino.kind]
            data = None
            if ino.kind != 1 and ino.number in first:
                m.type, m.linkname = tarfile.LNKTYPE, first[ino.number]
            elif ino.kind == 2:
                content = fs.read_inode(ino)
                m.size, data = len(content), io.BytesIO(content)
            elif ino.kind == 3:
                m.linkname = os.fsdecode(ino.target)
            elif ino.kind in (4, 5):
                m.devmajor, m.devminor = os.major(ino.device), os.minor(ino.device)
            first.setdefault(ino.number, path)
            out.addfile(m, data)


def pack_tree(archive, work, original):
    fs = SquashfsFiles(original)
    codec = {1: "gzip", 4: "xz"}[fs.compressor]
    root = work / "root.sqfs"
    with archive.open("rb") as inp:
        subprocess.run(["sqfstar", "-processors", "1", "-quiet", "-no-xattrs", "-b", str(fs.block_size),
                        "-comp", codec, *(["-Xbcj", "arm"] if codec == "xz" else []), str(root)],
                       stdin=inp, check=True)
    return root.read_bytes()


def with_pair(source, dest):
    shutil.copyfile(source, dest)
    with tarfile.open(dest, "a:") as tar:
        for name in ("runtime-image.json", "runtime-image.sig"):
            value = (RUNTIME / name).read_bytes()
            m = tarfile.TarInfo("etc/dcentos/" + name)
            m.mode, m.size, m.mtime = 0o644, len(value), EPOCH
            tar.addfile(m, io.BytesIO(value))


def other_carrier(action, layout, src):
    import drop2_carriers as other
    if layout in ("sysupgrade-root", "bb-ramdisk"):
        carrier = other.archive_action(src, OUTPUT, BOARD, os.environ["ARTIFACT_KIND"], action, RUNTIME, EPOCH)
    else:
        fat = layout == "fat-ramdisk"
        require(fat or layout == "partition2-ext2", "unknown rootfs carrier")
        start, end = sd_extent(src, 0 if fat else 1)
        fixed = hashlib.sha256()
        with src.open("rb") as disk:
            for n in range(start, 0, -1024**2):
                fixed.update(disk.read(min(n, 1024**2)))
            if fat:
                from flat_fat32 import read_flat_fat32
                partition = disk.read(end-start)
                limits = {"BOOT.BIN": 4*1024**2, "devicetree.dtb": 1024**2, "system.bit": 4*1024**2,
                          "uImage": 8*1024**2, "uEnv.txt": 65536, "uramdisk.image.gz": 48*1024**2}
                boot = read_flat_fat32(partition, label="DCENTOS", limits=limits, partition_bytes=len(partition))
                wrapped = boot.pop("uramdisk.image.gz")
                # Header identity (OS, arch, load/entry, image name and original time).
                fixed.update(wrapped[:4] + wrapped[8:12] + wrapped[16:24] + wrapped[28:64])
                for name, data in sorted(boot.items()):
                    fixed.update(name.encode() + bytes.fromhex(sha(data)))
            disk.seek(end)
            for block in iter(lambda: disk.read(1024**2), b""):
                fixed.update(block)
        carrier = fixed.hexdigest()
        if fat:
            with tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp)
                root = other.inflate(wrapped)
                if action == "finish":
                    archive = work / "root.tar"
                    with_pair(INPUT / "rootfs.tar", archive)
                    ramdisk = work / "uramdisk.image.gz"
                    ramdisk.write_bytes(other.wrap(wrapped, pack_tree(archive, work, root)))
                    os.utime(ramdisk, (EPOCH, EPOCH))
                    volume = work / "boot.fat"
                    volume.write_bytes(partition)
                    subprocess.run(["faketime", "-f", "@" + str(EPOCH), "mcopy", "-o", "-m", "-i", volume,
                                    ramdisk, "::uramdisk.image.gz"], env=dict(os.environ, TZ="UTC"), check=True)
                    require(volume.stat().st_size == end-start, "changed FAT geometry")
                    shutil.copyfile(src, OUTPUT / PACKAGE)
                    with (OUTPUT / PACKAGE).open("r+b") as disk, volume.open("rb") as part:
                        disk.seek(start)
                        shutil.copyfileobj(part, disk)
                else:
                    dump_tree(root, OUTPUT / "rootfs.tar")
        else:
            other.ext_action(src, OUTPUT, start, end, action, RUNTIME, EPOCH)
    if action == "inspect":
        (OUTPUT / "carrier.sha256").write_text(carrier + "\n")


def assemble(members_dir, dest):
    """Build the same primary bytes for the upstream v4 audit and the independent prepare."""
    members = sorted(p for p in members_dir.iterdir() if p.name != "runtime-image.json")
    require(members and all(p.is_file() and not p.is_symlink() for p in members), "invalid build members")
    if os.environ["ARTIFACT_KIND"] == "native-sd-image":
        require([p.name for p in members] == [f"extent-{i:03d}.bin" for i in range(len(members))] and
                len(members) >= 2, "expected contiguous SD extents starting with the partition table")
        with dest.open("xb") as disk:
            for member in members:
                with member.open("rb") as part:
                    shutil.copyfileobj(part, disk)
    else:
        prefix = ("dcentos-" + BOARD + "-sdcard" if os.environ["ARTIFACT_KIND"] == "sd-payload-tar"
                  else "sysupgrade-" + BOARD)
        names = {p.name for p in members}
        require({"MANIFEST.json", "release_ed25519.pub"} <= names and not
                any(n.endswith((".sig", ".unsigned")) for n in names), "expected unsigned post-image members")
        with tarfile.open(dest, "x:", format=tarfile.USTAR_FORMAT) as archive:
            folder = tarfile.TarInfo(prefix)
            folder.type, folder.mode, folder.mtime = tarfile.DIRTYPE, 0o755, EPOCH
            archive.addfile(folder)
            for member in members:
                info = tarfile.TarInfo(prefix + "/" + member.name)
                info.mode, info.mtime, info.size = 0o644, EPOCH, member.stat().st_size
                with member.open("rb") as stream:
                    archive.addfile(info, stream)
    return dest


def main(action, src=None):
    if action == "prepare":
        main("inspect", assemble(INPUT, OUTPUT / PACKAGE))
        (OUTPUT / "carrier.sha256").unlink()
        shutil.copyfile(INPUT / "runtime-image.json", OUTPUT / "runtime-image.json")
        return
    require(action in ("inspect", "finish"), "unknown media operation")
    src = src or INPUT / PACKAGE
    layout = os.environ["RUNTIME_ROOT"]
    if not (layout == "partition2-squashfs" or layout == "sysupgrade-root" and os.environ["CARGO_VARIANT"] == "zynq"):
        other_carrier(action, layout, src)
        return
    root, carrier = media(src)
    if action == "finish":
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            archive = work / "root.tar"
            with_pair(INPUT / "rootfs.tar", archive)
            media(src, pack_tree(archive, work, root), OUTPUT / PACKAGE)
        return
    dump_tree(root, OUTPUT / "rootfs.tar")
    (OUTPUT / "carrier.sha256").write_text(carrier + "\n")


if __name__ == "__main__":
    main(sys.argv[1])

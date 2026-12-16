"""Offline readback and deterministic runtime-pair insertion for non-plain SquashFS carriers."""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import tarfile
import tempfile
import zlib

PAIR = ("runtime-image.json", "runtime-image.sig")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def inflate(wrapped):
    require(len(wrapped) >= 64, "invalid U-Boot ramdisk")
    header = bytearray(wrapped[:64])
    magic, crc, _, size, _, _, data_crc = struct.unpack_from(">7I", header)
    header[4:8] = bytes(4)
    require(magic == 0x27051956 and zlib.crc32(header) == crc and size == len(wrapped)-64 and
            data_crc == zlib.crc32(wrapped[64:]) and header[28] == 5 and header[30:32] == bytes((3, 1)),
            "invalid U-Boot ramdisk header or CRC")
    dec = zlib.decompressobj(31)
    raw = dec.decompress(wrapped[64:], 256*1024**2)
    require(dec.eof and not dec.unused_data and not dec.unconsumed_tail, "invalid ramdisk gzip")
    return raw


def wrap(original, raw):
    body = gzip.compress(raw, mtime=0)
    header = bytearray(original[:64])
    struct.pack_into(">I", header, 12, len(body))
    struct.pack_into(">I", header, 24, zlib.crc32(body))
    header[4:8] = bytes(4)
    struct.pack_into(">I", header, 4, zlib.crc32(header))
    return bytes(header) + body


def cpio(raw, output_tar, pair, epoch):
    """Inspect a newc without extraction. Finish preserves all existing entries byte-for-byte."""
    rows, bodies, seen = [], {}, set()
    pos = 0
    while len(rows) < 150000:
        start = pos
        header = raw[pos:pos+110]
        require(header[:6] in (b"070701", b"070702") and len(header) == 110, "invalid newc header")
        fields = [int(header[i:i+8], 16) for i in range(6, 110, 8)]
        ino, mode, uid, gid, links, mtime, size, major, minor, devmajor, devminor, nlen, crc = fields
        pos += 110
        require(1 <= nlen <= 4097 and raw[pos+nlen-1:pos+nlen] == b"\0", "invalid newc name")
        name = raw[pos:pos+nlen-1].decode()
        pos = (pos+nlen+3) & ~3
        value = raw[pos:pos+size]
        require(len(value) == size and (header[:6] == b"070701" or sum(value) & 0xffffffff == crc),
                "invalid newc payload")
        pos = (pos+size+3) & ~3
        if name == "TRAILER!!!":
            require(not size and not any(raw[pos:]), "invalid newc trailer")
            break
        name = name.removeprefix("./") or "."
        require(name not in seen and (name == "." or Path(name).as_posix() == name and not name.startswith("/")
                and ".." not in Path(name).parts), "aliased newc member")
        seen.add(name)
        m = tarfile.TarInfo(name)
        m.mode, m.uid, m.gid, m.mtime = stat.S_IMODE(mode), uid, gid, mtime
        m.type = {stat.S_IFDIR: tarfile.DIRTYPE, stat.S_IFREG: tarfile.REGTYPE, stat.S_IFLNK: tarfile.SYMTYPE,
                  stat.S_IFBLK: tarfile.BLKTYPE, stat.S_IFCHR: tarfile.CHRTYPE, stat.S_IFIFO: tarfile.FIFOTYPE}[stat.S_IFMT(mode)]
        identity = (major, minor, ino)
        if m.isfile() and value:
            require(identity not in bodies, "duplicate hardlink contents")
            bodies[identity] = value
        if m.issym():
            m.linkname = value.decode()
        m.devmajor, m.devminor = devmajor, devminor
        rows.append((m, identity))
    else:
        raise ValueError("unterminated newc")
    if pair is not None:
        encoded = bytearray(raw[:start])
        ino = max(ident[2] for _, ident in rows)
        for leaf in PAIR:
            name = "etc/dcentos/" + leaf
            require(name not in seen, "existing runtime pair")
            data = (pair / leaf).read_bytes()
            ino += 1
            vals = (ino, stat.S_IFREG | 0o644, 0, 0, 1, epoch, len(data), 0, 0, 0, 0, len(name)+1, 0)
            encoded.extend(b"070701" + b"".join(("%08x" % v).encode() for v in vals) + name.encode() + b"\0")
            encoded.extend(bytes(-len(encoded) % 4))
            encoded.extend(data)
            encoded.extend(bytes(-len(encoded) % 4))
        encoded.extend(raw[start:pos])
        encoded.extend(bytes(-len(encoded) % 512))
        return bytes(encoded)
    first = {}
    with tarfile.open(output_tar, "x:") as archive:
        for m, identity in sorted(rows, key=lambda entry: entry[0].name):
            stream = None
            if m.isfile():
                if identity in first:
                    m.type, m.linkname = tarfile.LNKTYPE, first[identity]
                else:
                    data = bodies.get(identity, b"")
                    m.size, stream = len(data), io.BytesIO(data)
                    first[identity] = m.name
            archive.addfile(m, stream)


def tar_media(src, prefix, replacements, dest, changed):
    """Only the admitted carrier members and their checksum records may change."""
    bindings = {}
    with tarfile.open(src, "r:") as archive:
        for m in archive:
            if m.isdir() and m.name.rstrip("/") == prefix[:-1]:
                continue
            require(m.isfile() and m.name.startswith(prefix), "unexpected package member")
            name = m.name[len(prefix):]
            require(name and "/" not in name and name not in bindings, "aliased package member")
            bindings[name] = (m.size, hashlib.sha256(archive.extractfile(m).read()).hexdigest())
        require(changed <= bindings.keys(), "missing package carrier")
        if replacements:
            inner = json.load(archive.extractfile(prefix + "MANIFEST.json"))
            for payload in inner["payloads"].values():
                name = payload["path"].removeprefix(prefix)
                if name in replacements:
                    payload.update(size=len(replacements[name]), sha256=hashlib.sha256(replacements[name]).hexdigest())
            replacements["MANIFEST.json"] = (json.dumps(inner, sort_keys=True, indent=2) + "\n").encode()
            if "SHA256SUMS" in bindings:
                checks = archive.extractfile(prefix + "SHA256SUMS").read().splitlines(True)
                for name in changed:
                    old = (bindings[name][1] + "  " + name + "\n").encode()
                    require(checks.count(old) == 1, "invalid root checksum")
                    checks[checks.index(old)] = (hashlib.sha256(replacements[name]).hexdigest() + "  " + name + "\n").encode()
                replacements["SHA256SUMS"] = b"".join(checks)
            with tarfile.open(dest, "x:") as out:
                for m in archive:
                    name = m.name.removeprefix(prefix)
                    if name in replacements:
                        data = replacements[name]
                        m.size = len(data)
                        out.addfile(m, io.BytesIO(data))
                    else:
                        out.addfile(m, archive.extractfile(m) if m.isfile() else None)
    fixed = {k: v for k, v in bindings.items() if k not in changed | {"MANIFEST.json", "SHA256SUMS"}}
    return hashlib.sha256(json.dumps(fixed, sort_keys=True).encode()).hexdigest()


def archive_action(source, dest, board, kind, action, pair, epoch):
    bb = kind == "sd-payload-tar"
    prefix = f"dcentos-{board}-sdcard/" if bb else f"sysupgrade-{board}/"
    wrapped = "ramdisk.gz" if bb else "root"
    changed = {wrapped, "uramdisk.image.gz"} if bb else {wrapped}
    with tarfile.open(source, "r:") as archive:
        boot = archive.extractfile(prefix + wrapped).read()
        if bb:
            require(archive.extractfile(prefix + "uramdisk.image.gz").read() == boot[64:], "BB ramdisk copies differ")
    raw = inflate(boot)
    replacements = {}
    if action == "finish":
        rebuilt = wrap(boot, cpio(raw, None, pair, epoch))
        replacements[wrapped] = rebuilt
        if bb:
            replacements["uramdisk.image.gz"] = rebuilt[64:]
    else:
        cpio(raw, dest / "rootfs.tar", None, epoch)
    return tar_media(source, prefix, replacements, dest / "package.unsigned", changed)


def ext_action(source, dest, start, end, action, pair, epoch):
    """Use a read-only software appliance for POSIX tar readback. Edit only the private partition copy."""
    with tempfile.TemporaryDirectory() as tmp:
        part = Path(tmp) / "root.ext2"
        with source.open("rb") as f, part.open("xb") as out:
            f.seek(start)
            for n in range(end-start, 0, -1024**2):
                out.write(f.read(min(n, 1024**2)))
        if action == "finish":
            env = dict(os.environ, E2FSPROGS_FAKE_TIME=str(epoch))
            with part.open("rb") as f:
                require(f.read(2) != b"", "missing ext2 filesystem")
            for leaf in PAIR:
                path = "/etc/dcentos/" + leaf
                subprocess.run(["debugfs", "-w", "-R", f"write {pair / leaf} {path}", part], env=env, check=True)
                for field, value in (("mode", "0100644"), ("uid", "0"), ("gid", "0"), ("mtime", "@" + str(epoch))):
                    subprocess.run(["debugfs", "-w", "-R", f"set_inode_field {path} {field} {value}", part],
                                   env=env, check=True)
            subprocess.run(["e2fsck", "-fn", part], check=True)
            target = dest / "package.unsigned"
            shutil.copyfile(source, target)
            with target.open("r+b") as out, part.open("rb") as f:
                out.seek(start)
                shutil.copyfileobj(f, out)
        else:
            # Force TCG and mount only the supplied image file inside the appliance.
            subprocess.run(["guestfish", "--ro", "--format=raw", "-a", part, "-m", "/dev/sda", "tar-out",
                            "/", dest / "rootfs.tar", "xattrs:true", "acls:true", "selinux:true"],
                           env=dict(os.environ, LIBGUESTFS_BACKEND="direct", LIBGUESTFS_BACKEND_SETTINGS="force_tcg"),
                           check=True)

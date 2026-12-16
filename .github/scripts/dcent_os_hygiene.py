"""Check release files and nested archive members. Report paths, never matched bytes."""
import bz2
import gzip
import io
import lzma
import os
from pathlib import Path
import sys
import tarfile
import zipfile
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_private_keys import BODY_WINDOW, HEADER, _is_body


MAX_FILE = 256 * 1024 * 1024
MAX_EXPANDED = 512 * 1024 * 1024
MAX_MEMBERS = 50000
MAX_DEPTH = 6


def check_file(path, label):
    remaining = MAX_EXPANDED
    members = MAX_MEMBERS

    def inspect(stream, name, depth):
        nonlocal remaining, members
        members -= 1
        if depth > MAX_DEPTH or members < 0:
            raise ValueError(f"archive inspection limit: {label}")
        cap = min(remaining, MAX_FILE)
        data = stream.read(cap + 1)
        if len(data) > cap:
            raise ValueError(f"archive size limit: {label}")
        remaining -= len(data)
        for header in HEADER.finditer(data):
            window = data[header.end():header.end() + 8192].replace(b"\\n", b"\n")
            if any(_is_body(line) for line in window.split(b"\n", BODY_WINDOW + 1)[:BODY_WINDOW + 1]):
                raise ValueError(f"private key body: {label}")
        buf = io.BytesIO(data)
        name = name.lower()
        if data.startswith((b"PK\x03\x04", b"PK\x05\x06")) or name.endswith(".zip"):
            with zipfile.ZipFile(buf) as archive:
                for member in archive.infolist():
                    if not member.is_dir():
                        with archive.open(member) as entry:
                            inspect(entry, member.filename, depth + 1)
            return
        for signature, suffixes, opener in (
            (b"\x1f\x8b", (".gz", ".tgz"), gzip.GzipFile),
            (b"BZh", (".bz2", ".tbz2"), bz2.BZ2File),
            (b"\xfd7zXZ\x00", (".xz", ".txz"), lzma.LZMAFile),
        ):
            if data.startswith(signature) or name.endswith(suffixes):
                reader = opener(fileobj=buf) if opener is gzip.GzipFile else opener(buf)
                with reader:
                    inspect(reader, name.rsplit(".", 1)[0], depth + 1)
                return
        if data[257:262] == b"ustar" or name.endswith(".tar"):
            with tarfile.open(fileobj=buf, mode="r:") as archive:
                for member in archive:
                    if member.isfile():
                        with archive.extractfile(member) as entry:
                            inspect(entry, member.name, depth + 1)
            return
        if (name.endswith((".7z", ".zst", ".rar")) or
                data.startswith((b"7z\xbc\xaf\x27\x1c", b"\x28\xb5\x2f\xfd", b"Rar!\x1a\x07"))):
            raise ValueError(f"unsupported archive: {label}")

    with path.open("rb") as source:
        inspect(source, path.name, 0)


def check(root):
    if not root.is_dir():
        raise ValueError("missing export directory")
    def raise_walk_error(error):
        raise error
    for parent, dirs, names in os.walk(root, onerror=raise_walk_error):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        for filename in sorted(names):
            path = Path(parent, filename)
            if filename == ".git" or path.is_symlink():
                continue
            label = path.relative_to(root)
            try:
                check_file(path, label)
            except (EOFError, OSError, RuntimeError, tarfile.TarError, zipfile.BadZipFile,
                    lzma.LZMAError, zlib.error, NotImplementedError):
                raise ValueError(f"unreadable file or archive: {label}") from None


if __name__ == "__main__":
    try:
        check(Path(sys.argv[1]))
    except (ValueError, OSError, IndexError) as error:
        sys.exit(f"FAIL: {error}")
    print("PASS: private-key body scan including nested archives")

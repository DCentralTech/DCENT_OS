#!/usr/bin/env python3
"""Private-key leak gate for workspaces, staging trees, and public-release mirrors.

A bare ``grep 'BEGIN [A-Z ]*PRIVATE KEY'`` over an export is wrong: our own
security code legitimately carries those strings as DETECTION PATTERNS. The
toolbox refuses to package a Nano 3 recovery payload that contains key
material, so ``core/nano3_recovery_payload.py`` holds a ``_PRIVATE_KEY_MARKERS``
tuple and its tests assert the refusal fires. Flagging those blocks the release
on the very feature that prevents key leaks.

WP-10 upgrades this gate to:
  1. Detect real PEM private keys (PKCS#8, RSA, EC, DSA, ENCRYPTED, OpenSSH)
     when a header is accompanied by a >=40-character base64 body (keeping
     bare detection-pattern literals exempt).
  2. Detect binary OpenSSH private keys (``openssh-key-v1\\x00`` wire layout)
     and PKCS#8 Ed25519 DER private-key blobs.
  3. Detect raw 64-hex (32-byte) / 128-hex (64-byte) private keys in key-named
     files and labeled private-key assignments without false-positiving on
     SHA-256 digests or public key hexes.
  4. Inspect ``.gz``, ``.zip``, ``.xz``, and ``.tar*`` archives recursively
     (with strict decompression size and depth bounds).
  5. Derive Ed25519 public keys from detected private-key material and flag
     explicit matches against ``release_key_registry.json`` trust anchors.
  6. Provide ``--self-test`` exercising every positive and negative fixture.

Never echoes secret key bytes in diagnostic output.

Usage:
    check_private_keys.py [--registry PATH] [--json] <EXPORT_ROOT_OR_FILE>
    check_private_keys.py --self-test

Exit:
    0 clean / self-test PASS
    1 private-key material detected / self-test FAIL
    2 usage or input error
"""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import io
import json
import lzma
import os
import re
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

# PEM header for any private-key flavour (PKCS#8, encrypted, OpenSSH, RSA, EC…).
HEADER = re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
PEM_BLOCK = re.compile(
    rb"-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----(.*?)-----END \1-----",
    re.DOTALL,
)
# A real PEM body line is PURELY base64 — that strictness is the whole gate.
BODY_LINE = re.compile(rb"^[A-Za-z0-9+/=]{40,}$")
BODY_WRAPPING = b"\"' \t\r,\\+;`"
BODY_WINDOW = 3

# Binary OpenSSH private key header: "openssh-key-v1\0" followed by 4-byte BE ciphername len (<= 64).
OPENSSH_BIN_MAGIC = re.compile(rb"openssh-key-v1\x00\x00\x00\x00[\x04-\x40]")

# ASN.1 DER prefix for PKCS#8 v1 Ed25519 private key (16 bytes followed by 32-byte seed).
PKCS8_ED25519_DER_PREFIX = bytes.fromhex("302e020100300506032b657004220420")

# Labeled raw 64-hex (32-byte seed) or 128-hex (seed+pub) private key assignment.
LABELED_HEX_KEY = re.compile(
    rb"""(?ix)
    (?:^|[\s,{(\["'])
    (?:
        private[_-]?key(?:_hex|_seed)?
        | priv[_-]?key(?:_hex)?
        | secret[_-]?key(?:_hex)?
        | signing[_-]?key(?:_hex|_seed)?
        | ed25519[_-]?(?:priv(?:ate)?|seed|secret)(?:_key|_hex)?
        | release[_-]?priv(?:ate)?[_-]?key(?:_hex)?
        | dcent[_-]?release[_-]?signing[_-]?key
    )
    ["']?\s*[:=]\s*["']?
    ([0-9a-f]{64}(?:[0-9a-f]{64})?)
    ["']?(?:[\s,})\];#]|$)
    """
)
PURE_HEX_KEY = re.compile(rb"^\s*([0-9a-fA-F]{64}|[0-9a-fA-F]{128})\s*$")

# Filenames strongly indicating private key storage when carrying raw hex/key bytes.
KEY_FILE_RE = re.compile(
    r"(?:^|[._/-])(?:id_ed25519|id_rsa|id_ecdsa|id_dsa)$"
    r"|(?:^|[._-])(?:priv|private|secret|signing|seed)(?:[._-]?key)?\.(?:key|hex|txt|seed|raw|bin|env)$"
    r"|\.priv(?:\.pem|\.hex|\.key)?$"
    r"|\.key$"
    r"|^release[-_]dev\.key(?:\.pem)?$",
    re.IGNORECASE,
)
PUBLIC_SUFFIXES = {".pub", ".crt", ".cer"}
SOURCE_OR_DOC_SUFFIXES = {
    ".py", ".rs", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
    ".c", ".h", ".go", ".sh", ".md", ".rst", ".html", ".css", ".toml",
}

SKIP_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg",
    ".woff", ".woff2", ".pdf",
}
BINARY_SCAN_SUFFIXES = {".bin", ".elf", ".img", ".squashfs", ".sqfs", ".itb", ".ubi", ".ubifs", ".dtb"}
SKIP_DIRS = {".git", "node_modules", "target", "__pycache__", ".pytest_cache"}

MAX_ARCHIVE_DEPTH = 3
MAX_MEMBER_BYTES = 16 * 1024 * 1024
MAX_ARCHIVE_TOTAL_BYTES = 64 * 1024 * 1024
MAX_TEXT_FILE_BYTES = 8 * 1024 * 1024
BINARY_CHUNK_BYTES = 4 * 1024 * 1024
BINARY_OVERLAP_BYTES = 4096

DEFAULT_REGISTRY = (
    Path(__file__).resolve().parents[2]
    / "projects" / "dcentos" / "scripts" / "release_key_registry.json"
)

# ---------------------------------------------------------------------------
# Pure-Python RFC 8032 Ed25519 public-key derivation (zero external deps).
# Used ONLY to check whether a detected private-key seed derives to a
# registered trust anchor.

_ED_P = (1 << 255) - 19
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_GY = (4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P
_ED_GX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
_ED_G = (_ED_GX, _ED_GY, 1, (_ED_GX * _ED_GY) % _ED_P)


def _ed_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    p = _ED_P
    a = ((y1 - x1) * (y2 - x2)) % p
    b = ((y1 + x1) * (y2 + x2)) % p
    c = (2 * t1 * t2 * _ED_D) % p
    d = (2 * z1 * z2) % p
    e = (b - a) % p
    f = (d - c) % p
    g = (d + c) % p
    h = (b + a) % p
    return ((e * f) % p, (g * h) % p, (f * g) % p, (e * h) % p)


def _ed_scalarmult(scalar: int, point: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    acc = (0, 1, 1, 0)
    cur = point
    while scalar > 0:
        if scalar & 1:
            acc = _ed_add(acc, cur)
        cur = _ed_add(cur, cur)
        scalar >>= 1
    return acc


def ed25519_pubkey_from_seed(seed: bytes) -> str | None:
    """Derive lowercase 64-hex Ed25519 public key from a 32-byte seed."""
    if len(seed) != 32:
        return None
    digest = hashlib.sha512(seed).digest()
    a = int.from_bytes(digest[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    x, y, z, _ = _ed_scalarmult(a, _ED_G)
    zi = pow(z, _ED_P - 2, _ED_P)
    rx = (x * zi) % _ED_P
    ry = (y * zi) % _ED_P
    encoded = ry | ((rx & 1) << 255)
    return encoded.to_bytes(32, "little").hex()


def load_registry_anchors(registry_path: Path | None) -> dict[str, str]:
    """Return {pubkey_hex_lower: label} from release_key_registry.json."""
    anchors: dict[str, str] = {}
    if registry_path is None or not registry_path.is_file():
        return anchors
    try:
        doc = json.loads(registry_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return anchors
    for entry in doc.get("keys") or []:
        hx = str(entry.get("hex", "")).strip().lower()
        if re.fullmatch(r"[0-9a-f]{64}", hx):
            lineage = entry.get("lineage") or entry.get("status") or "registry"
            anchors[hx] = f"{hx[:8]} ({lineage})"
    policy = doc.get("policy") or {}
    for field in ("signing_hex", "historical_xil_hex"):
        hx = str(policy.get(field) or "").strip().lower()
        if re.fullmatch(r"[0-9a-f]{64}", hx) and hx not in anchors:
            anchors[hx] = f"{hx[:8]} ({field})"
    for field in ("device_anchor_hexes", "host_verify_hexes"):
        for item in policy.get(field) or []:
            hx = str(item).strip().lower()
            if re.fullmatch(r"[0-9a-f]{64}", hx) and hx not in anchors:
                anchors[hx] = f"{hx[:8]} ({field})"
    return anchors


def _extract_openssh_ed25519_pubkeys(blob: bytes) -> list[str]:
    """Parse an OpenSSH v1 private key binary blob to recover embedded Ed25519 pubkeys."""
    pubkeys: list[str] = []
    idx = blob.find(b"openssh-key-v1\x00")
    if idx < 0:
        return pubkeys
    pos = idx + len(b"openssh-key-v1\x00")

    def read_bytes(cursor: int) -> tuple[bytes, int] | None:
        if cursor + 4 > len(blob):
            return None
        length = struct.unpack_from(">I", blob, cursor)[0]
        cursor += 4
        if length > 65536 or cursor + length > len(blob):
            return None
        return blob[cursor : cursor + length], cursor + length

    # ciphername, kdfname, kdfoptions
    for _ in range(3):
        item = read_bytes(pos)
        if item is None:
            return pubkeys
        _, pos = item
    if pos + 4 > len(blob):
        return pubkeys
    num_keys = struct.unpack_from(">I", blob, pos)[0]
    pos += 4
    if not 1 <= num_keys <= 16:
        return pubkeys
    for _ in range(num_keys):
        item = read_bytes(pos)
        if item is None:
            break
        pub_blob, pos = item
        # Wire format for ssh-ed25519 public key: string "ssh-ed25519" + string <32 bytes>
        if len(pub_blob) >= 4 + 11 + 4 + 32:
            algo_len = struct.unpack_from(">I", pub_blob, 0)[0]
            if algo_len == 11 and pub_blob[4:15] == b"ssh-ed25519":
                key_len = struct.unpack_from(">I", pub_blob, 15)[0]
                if key_len == 32 and len(pub_blob) >= 19 + 32:
                    pubkeys.append(pub_blob[19:51].hex())
    return pubkeys


def _match_pem_anchors(pem_kind: bytes, body_raw: bytes, anchors: dict[str, str]) -> list[str]:
    """Return registry anchor labels matched by a PEM private key block."""
    if not anchors:
        return []
    # Strip source-literal escape sequences and whitespace before base64 decode.
    cleaned = body_raw.replace(b"\\n", b"").replace(b"\\r", b"")
    b64 = re.sub(rb"[^A-Za-z0-9+/=]", b"", cleaned)
    if len(b64) < 40:
        return []
    try:
        der = base64.b64decode(b64, validate=False)
    except ValueError:
        return []
    matched: list[str] = []
    if b"OPENSSH" in pem_kind or b"openssh-key-v1\x00" in der:
        for pub_hex in _extract_openssh_ed25519_pubkeys(der):
            if pub_hex in anchors:
                matched.append(anchors[pub_hex])
    idx = der.find(PKCS8_ED25519_DER_PREFIX)
    if idx >= 0 and idx + len(PKCS8_ED25519_DER_PREFIX) + 32 <= len(der):
        seed = der[idx + len(PKCS8_ED25519_DER_PREFIX) : idx + len(PKCS8_ED25519_DER_PREFIX) + 32]
        pub_hex = ed25519_pubkey_from_seed(seed)
        if pub_hex and pub_hex in anchors:
            matched.append(anchors[pub_hex])
    return sorted(set(matched))


def _is_body(line: bytes) -> bool:
    """True when ``line`` is a PEM base64 body line, not code that resembles one."""
    return bool(BODY_LINE.match(line.strip().strip(BODY_WRAPPING)))


def _is_trivial_placeholder_hex(hex_bytes: bytes) -> bool:
    """Exempt obvious synthetic placeholders (e.g. all-zeros, repeated nibble)."""
    lower = hex_bytes.lower()
    if len(set(lower)) <= 2:
        return True
    if lower in (
        b"0123456789abcdef" * 4,
        b"0123456789abcdef" * 8,
        b"deadbeef" * 8,
        b"cafebabe" * 8,
    ):
        return True
    return False


def _logical_lines(raw: bytes) -> list[tuple[int, bytes]]:
    """Flatten ``raw`` into (physical lineno, segment) pairs."""
    flattened = []
    for lineno, line in enumerate(raw.split(b"\n"), start=1):
        for segment in line.split(b"\\n"):
            flattened.append((lineno, segment))
    return flattened


def scan_bytes(
    raw: bytes,
    label: str,
    *,
    anchors: dict[str, str] | None = None,
    binary_only: bool = False,
) -> list[tuple[int, str]]:
    """Return (lineno, sanitized_finding) for private-key material in ``raw``.

    Never returns raw secret key material in the diagnostic string.
    """
    anchors = anchors or {}
    findings: list[tuple[int, str]] = []
    seen: set[tuple[int, str]] = set()

    def record(lineno: int, message: str) -> None:
        item = (lineno, message)
        if item not in seen:
            seen.add(item)
            findings.append(item)

    # 1. Full PEM blocks (allows anchor derivation on Ed25519/OpenSSH PEMs).
    pem_header_lines: set[int] = set()
    if b"-----BEGIN " in raw and b"PRIVATE KEY-----" in raw:
        for match in PEM_BLOCK.finditer(raw):
            body = match.group(2)
            body_lines = [seg for _, seg in _logical_lines(body)]
            if not any(_is_body(seg) for seg in body_lines):
                continue
            lineno = raw.count(b"\n", 0, match.start()) + 1
            pem_header_lines.add(lineno)
            kind = match.group(1).decode("ascii", "replace")
            anchor_hits = _match_pem_anchors(match.group(1), body, anchors)
            suffix = f" [REGISTRY-ANCHOR MATCH: {', '.join(anchor_hits)}]" if anchor_hits else ""
            record(lineno, f"PEM private key (-----BEGIN {kind}-----){suffix}")

        # Also catch truncated/unterminated PEM blocks (header + >=40b base64 body).
        flattened = _logical_lines(raw)
        for index, (lineno, segment) in enumerate(flattened):
            if lineno in pem_header_lines:
                continue
            m = HEADER.search(segment)
            if not m:
                continue
            tail = segment[m.start() :]
            after_header = HEADER.sub(b"", tail, count=1)
            window = [after_header]
            window += [seg for _, seg in flattened[index + 1 : index + 1 + BODY_WINDOW]]
            if any(_is_body(candidate) for candidate in window):
                header_text = m.group(0).decode("ascii", "replace")
                anchor_hits = _match_pem_anchors(m.group(0), b"\n".join(window), anchors)
                suffix = f" [REGISTRY-ANCHOR MATCH: {', '.join(anchor_hits)}]" if anchor_hits else ""
                record(lineno, f"PEM private key ({header_text}){suffix}")

    # 2. Binary OpenSSH private key payload.
    for match in OPENSSH_BIN_MAGIC.finditer(raw):
        lineno = 0 if binary_only else raw.count(b"\n", 0, match.start()) + 1
        pubkeys = _extract_openssh_ed25519_pubkeys(raw[match.start() : match.start() + 4096])
        anchor_hits = sorted({anchors[p] for p in pubkeys if p in anchors})
        suffix = f" [REGISTRY-ANCHOR MATCH: {', '.join(anchor_hits)}]" if anchor_hits else ""
        record(lineno, f"OpenSSH binary private key (openssh-key-v1){suffix}")

    # 3. Binary PKCS#8 Ed25519 DER private key blob.
    start = 0
    while True:
        idx = raw.find(PKCS8_ED25519_DER_PREFIX, start)
        if idx < 0:
            break
        start = idx + 1
        if idx + len(PKCS8_ED25519_DER_PREFIX) + 32 <= len(raw):
            seed = raw[idx + len(PKCS8_ED25519_DER_PREFIX) : idx + len(PKCS8_ED25519_DER_PREFIX) + 32]
            pub_hex = ed25519_pubkey_from_seed(seed)
            anchor_hit = anchors.get(pub_hex) if pub_hex else None
            suffix = f" [REGISTRY-ANCHOR MATCH: {anchor_hit}]" if anchor_hit else ""
            lineno = 0 if binary_only else raw.count(b"\n", 0, idx) + 1
            record(lineno, f"PKCS#8 Ed25519 DER private key{suffix}")

    if binary_only:
        return findings

    # 4. Raw 64-hex / 128-hex private keys (labeled assignments or key-named files).
    base_name = Path(label.split("::")[-1]).name
    ext = Path(base_name).suffix.lower()
    is_key_named = (
        ext not in PUBLIC_SUFFIXES
        and ext not in SOURCE_OR_DOC_SUFFIXES
        and bool(KEY_FILE_RE.search(base_name))
    )

    if is_key_named and len(raw) <= 8192:
        pure = PURE_HEX_KEY.match(raw)
        if pure:
            hx = pure.group(1).lower()
            seed_bytes = bytes.fromhex(hx[:64].decode("ascii"))
            pub_hex = ed25519_pubkey_from_seed(seed_bytes)
            anchor_hit = anchors.get(pub_hex) if pub_hex else None
            suffix = f" [REGISTRY-ANCHOR MATCH: {anchor_hit}]" if anchor_hit else ""
            record(1, f"raw {len(hx)}-hex private key in key-named file{suffix}")

    for match in LABELED_HEX_KEY.finditer(raw):
        hx = match.group(1).lower()
        seed_bytes = bytes.fromhex(hx[:64].decode("ascii"))
        pub_hex = ed25519_pubkey_from_seed(seed_bytes)
        anchor_hit = anchors.get(pub_hex) if pub_hex else None
        if anchor_hit is None and _is_trivial_placeholder_hex(hx):
            continue
        lineno = raw.count(b"\n", 0, match.start()) + 1
        suffix = f" [REGISTRY-ANCHOR MATCH: {anchor_hit}]" if anchor_hit else ""
        record(lineno, f"labeled raw {len(hx)}-hex private key{suffix}")

    return findings


def _archive_kind(name: str) -> str | None:
    lower = name.lower()
    if lower.endswith((".tar.gz", ".tgz")):
        return "tar.gz"
    if lower.endswith((".tar.xz", ".txz")):
        return "tar.xz"
    if lower.endswith((".tar.bz2", ".tbz2")):
        return "tar.bz2"
    if lower.endswith(".tar"):
        return "tar"
    if lower.endswith(".zip"):
        return "zip"
    if lower.endswith(".gz"):
        return "gz"
    if lower.endswith(".xz"):
        return "xz"
    return None


def _read_bounded(stream, limit: int) -> tuple[bytes, bool]:
    """Read up to ``limit`` bytes from stream; return (data, truncated)."""
    chunks = []
    remaining = limit + 1
    while remaining > 0:
        chunk = stream.read(min(remaining, 256 * 1024))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    data = b"".join(chunks)
    if len(data) > limit:
        return data[:limit], True
    return data, False


def _scan_stream_chunked(
    stream,
    label: str,
    *,
    anchors: dict[str, str],
) -> list[tuple[int, str]]:
    """Bounded binary scan over very large files/members without loading all bytes."""
    findings: list[tuple[int, str]] = []
    overlap = b""
    while True:
        chunk = stream.read(BINARY_CHUNK_BYTES)
        if not chunk:
            break
        buf = overlap + chunk
        for lineno, msg in scan_bytes(buf, label, anchors=anchors, binary_only=True):
            findings.append((lineno, msg))
        overlap = buf[-BINARY_OVERLAP_BYTES:]
    # Deduplicate while preserving order.
    deduped: list[tuple[int, str]] = []
    for item in findings:
        if item not in deduped:
            deduped.append(item)
    return deduped


def _scan_archive_bytes(
    raw: bytes,
    label: str,
    kind: str,
    *,
    anchors: dict[str, str],
    depth: int,
) -> list[str]:
    """Recursively scan archive bytes with bounded decompression."""
    if depth > MAX_ARCHIVE_DEPTH:
        return [f"{label}:0: archive nesting depth exceeds {MAX_ARCHIVE_DEPTH} (refused)"]
    hits: list[str] = []
    bio = io.BytesIO(raw)
    try:
        if kind in ("tar", "tar.gz", "tar.xz", "tar.bz2"):
            mode = {"tar": "r:", "tar.gz": "r:gz", "tar.xz": "r:xz", "tar.bz2": "r:bz2"}[kind]
            total = 0
            with tarfile.open(fileobj=bio, mode=mode) as tf:
                for member in tf:
                    if not member.isfile():
                        continue
                    member_label = f"{label}::{member.name}"
                    extracted = tf.extractfile(member)
                    if extracted is None:
                        continue
                    with extracted:
                        nested_kind = _archive_kind(member.name)
                        if member.size > MAX_MEMBER_BYTES or total + member.size > MAX_ARCHIVE_TOTAL_BYTES:
                            for lineno, msg in _scan_stream_chunked(extracted, member_label, anchors=anchors):
                                hits.append(f"{member_label}:{lineno}: {msg}")
                            continue
                        data, _ = _read_bounded(extracted, MAX_MEMBER_BYTES)
                        total += len(data)
                        if nested_kind is not None:
                            hits.extend(_scan_archive_bytes(data, member_label, nested_kind, anchors=anchors, depth=depth + 1))
                        else:
                            binary_only = Path(member.name).suffix.lower() in BINARY_SCAN_SUFFIXES
                            for lineno, msg in scan_bytes(data, member_label, anchors=anchors, binary_only=binary_only):
                                hits.append(f"{member_label}:{lineno}: {msg}")
        elif kind == "zip":
            total = 0
            with zipfile.ZipFile(bio, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    member_label = f"{label}::{info.filename}"
                    nested_kind = _archive_kind(info.filename)
                    with zf.open(info, "r") as member_stream:
                        if info.file_size > MAX_MEMBER_BYTES or total + info.file_size > MAX_ARCHIVE_TOTAL_BYTES:
                            for lineno, msg in _scan_stream_chunked(member_stream, member_label, anchors=anchors):
                                hits.append(f"{member_label}:{lineno}: {msg}")
                            continue
                        data, _ = _read_bounded(member_stream, MAX_MEMBER_BYTES)
                        total += len(data)
                        if nested_kind is not None:
                            hits.extend(_scan_archive_bytes(data, member_label, nested_kind, anchors=anchors, depth=depth + 1))
                        else:
                            binary_only = Path(info.filename).suffix.lower() in BINARY_SCAN_SUFFIXES
                            for lineno, msg in scan_bytes(data, member_label, anchors=anchors, binary_only=binary_only):
                                hits.append(f"{member_label}:{lineno}: {msg}")
        elif kind in ("gz", "xz"):
            inner_name = label[:-3] if label.lower().endswith((".gz", ".xz")) else label + "::decompressed"
            inner_label = f"{label}::{Path(inner_name).name}"
            opener = gzip.open if kind == "gz" else lzma.open
            with opener(bio, mode="rb") as dec:
                data, truncated = _read_bounded(dec, MAX_MEMBER_BYTES)
            if truncated:
                # Re-open for streaming binary scan if larger than member cap.
                bio.seek(0)
                with opener(bio, mode="rb") as dec2:
                    for lineno, msg in _scan_stream_chunked(dec2, inner_label, anchors=anchors):
                        hits.append(f"{inner_label}:{lineno}: {msg}")
            else:
                nested_kind = _archive_kind(Path(inner_name).name)
                if nested_kind is not None:
                    hits.extend(_scan_archive_bytes(data, inner_label, nested_kind, anchors=anchors, depth=depth + 1))
                else:
                    # Also detect tar-inside-gz when extension wasn't .tar.gz
                    if len(data) >= 265 and data[257:262] == b"ustar":
                        hits.extend(_scan_archive_bytes(data, inner_label, "tar", anchors=anchors, depth=depth + 1))
                    else:
                        binary_only = Path(inner_name).suffix.lower() in BINARY_SCAN_SUFFIXES
                        for lineno, msg in scan_bytes(data, inner_label, anchors=anchors, binary_only=binary_only):
                            hits.append(f"{inner_label}:{lineno}: {msg}")
    except (tarfile.TarError, zipfile.BadZipFile, gzip.BadGzipFile, lzma.LZMAError, EOFError, OSError):
        # Corrupt or non-archive stream with archive extension: fall back to raw binary scan.
        for lineno, msg in scan_bytes(raw[:MAX_MEMBER_BYTES], label, anchors=anchors, binary_only=True):
            hits.append(f"{label}:{lineno}: {msg}")
    return hits


def scan(path: Path, *, anchors: dict[str, str] | None = None) -> list[tuple[int, str]]:
    """Return (lineno, sanitized finding) for a single regular file (legacy API)."""
    anchors = anchors or {}
    try:
        size = path.stat().st_size
    except OSError:
        return []
    kind = _archive_kind(path.name)
    if kind is not None:
        archive_hits = scan_file(path, path.name, anchors=anchors)
        parsed: list[tuple[int, str]] = []
        for entry in archive_hits:
            parts = entry.split(":", 2)
            lineno = int(parts[1]) if len(parts) >= 3 and parts[1].isdigit() else 0
            parsed.append((lineno, parts[2].strip() if len(parts) >= 3 else entry))
        return parsed
    if size > MAX_TEXT_FILE_BYTES or path.suffix.lower() in BINARY_SCAN_SUFFIXES:
        try:
            with path.open("rb") as stream:
                return _scan_stream_chunked(stream, path.name, anchors=anchors)
        except OSError:
            return []
    try:
        raw = path.read_bytes()
    except OSError:
        return []
    return scan_bytes(raw, path.name, anchors=anchors)


def scan_file(path: Path, display_name: str, *, anchors: dict[str, str]) -> list[str]:
    """Scan one file (plain text, binary, or archive) and return formatted findings."""
    kind = _archive_kind(path.name)
    try:
        size = path.stat().st_size
    except OSError:
        return []

    if kind is not None:
        if size <= MAX_ARCHIVE_TOTAL_BYTES:
            try:
                raw = path.read_bytes()
            except OSError:
                return []
            return _scan_archive_bytes(raw, display_name, kind, anchors=anchors, depth=1)
        # Large archive (> 64 MiB): stream-open directly from disk.
        hits: list[str] = []
        try:
            if kind in ("tar", "tar.gz", "tar.xz", "tar.bz2"):
                mode = {"tar": "r:", "tar.gz": "r:gz", "tar.xz": "r:xz", "tar.bz2": "r:bz2"}[kind]
                with tarfile.open(path, mode=mode) as tf:
                    for member in tf:
                        if not member.isfile():
                            continue
                        mlabel = f"{display_name}::{member.name}"
                        ext_stream = tf.extractfile(member)
                        if ext_stream is None:
                            continue
                        with ext_stream:
                            if member.size <= MAX_MEMBER_BYTES:
                                data, _ = _read_bounded(ext_stream, MAX_MEMBER_BYTES)
                                nk = _archive_kind(member.name)
                                if nk is not None:
                                    hits.extend(_scan_archive_bytes(data, mlabel, nk, anchors=anchors, depth=2))
                                else:
                                    bo = Path(member.name).suffix.lower() in BINARY_SCAN_SUFFIXES
                                    for ln, msg in scan_bytes(data, mlabel, anchors=anchors, binary_only=bo):
                                        hits.append(f"{mlabel}:{ln}: {msg}")
                            else:
                                for ln, msg in _scan_stream_chunked(ext_stream, mlabel, anchors=anchors):
                                    hits.append(f"{mlabel}:{ln}: {msg}")
            elif kind == "zip":
                with zipfile.ZipFile(path, "r") as zf:
                    for info in zf.infolist():
                        if info.is_dir():
                            continue
                        mlabel = f"{display_name}::{info.filename}"
                        with zf.open(info, "r") as ms:
                            if info.file_size <= MAX_MEMBER_BYTES:
                                data, _ = _read_bounded(ms, MAX_MEMBER_BYTES)
                                nk = _archive_kind(info.filename)
                                if nk is not None:
                                    hits.extend(_scan_archive_bytes(data, mlabel, nk, anchors=anchors, depth=2))
                                else:
                                    bo = Path(info.filename).suffix.lower() in BINARY_SCAN_SUFFIXES
                                    for ln, msg in scan_bytes(data, mlabel, anchors=anchors, binary_only=bo):
                                        hits.append(f"{mlabel}:{ln}: {msg}")
                            else:
                                for ln, msg in _scan_stream_chunked(ms, mlabel, anchors=anchors):
                                    hits.append(f"{mlabel}:{ln}: {msg}")
            elif kind in ("gz", "xz"):
                opener = gzip.open if kind == "gz" else lzma.open
                with opener(path, "rb") as dec:
                    for ln, msg in _scan_stream_chunked(dec, f"{display_name}::stream", anchors=anchors):
                        hits.append(f"{display_name}::stream:{ln}: {msg}")
        except (tarfile.TarError, zipfile.BadZipFile, gzip.BadGzipFile, lzma.LZMAError, EOFError, OSError):
            with path.open("rb") as stream:
                for ln, msg in _scan_stream_chunked(stream, display_name, anchors=anchors):
                    hits.append(f"{display_name}:{ln}: {msg}")
        return hits

    if size > MAX_TEXT_FILE_BYTES or path.suffix.lower() in BINARY_SCAN_SUFFIXES:
        try:
            with path.open("rb") as stream:
                return [f"{display_name}:{ln}: {msg}" for ln, msg in _scan_stream_chunked(stream, display_name, anchors=anchors)]
        except OSError:
            return []

    try:
        raw = path.read_bytes()
    except OSError:
        return []
    return [f"{display_name}:{ln}: {msg}" for ln, msg in scan_bytes(raw, display_name, anchors=anchors)]


def scan_root(root: Path, *, anchors: dict[str, str] | None = None) -> list[str]:
    """Scan a directory tree or single regular file; return formatted findings."""
    anchors = anchors or {}
    if root.is_file() and not root.is_symlink():
        return scan_file(root, root.name, anchors=anchors)
    hits: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        base = Path(dirpath)
        for fname in sorted(filenames):
            path = base / fname
            if path.is_symlink() or not path.is_file():
                continue
            if path.suffix.lower() in SKIP_SUFFIXES:
                continue
            rel = path.relative_to(root).as_posix()
            hits.extend(scan_file(path, rel, anchors=anchors))
    return hits


def _build_openssh_ed25519_key(seed: bytes, pub: bytes) -> bytes:
    """Build a synthetic unencrypted OpenSSH v1 Ed25519 private key binary payload."""
    def s(b: bytes) -> bytes:
        return struct.pack(">I", len(b)) + b

    pub_blob = s(b"ssh-ed25519") + s(pub)
    check = struct.pack(">II", 0x12345678, 0x12345678)
    priv_inner = check + s(b"ssh-ed25519") + s(pub) + s(seed + pub) + s(b"selftest@invalid")
    pad_len = (8 - (len(priv_inner) % 8)) % 8
    priv_inner += bytes(range(1, pad_len + 1))
    return (
        b"openssh-key-v1\x00"
        + s(b"none")
        + s(b"none")
        + s(b"")
        + struct.pack(">I", 1)
        + s(pub_blob)
        + s(priv_inner)
    )


def self_test() -> int:
    """Exercise every WP-10 positive and negative private-key fixture offline."""
    # RFC 8032 §7.1 TEST 1 known-answer check for pure-Python Ed25519 pubkey derivation.
    rfc_seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    rfc_pub = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    derived_rfc = ed25519_pubkey_from_seed(rfc_seed)
    if derived_rfc != rfc_pub:
        print(f"FAIL: RFC 8032 Ed25519 derivation mismatch: {derived_rfc} != {rfc_pub}", file=sys.stderr)
        return 1

    # Synthetic throwaway seed (never any real key).
    synth_seed = hashlib.sha256(b"dcent-wp10-selftest-seed-v1").digest()
    synth_pub_hex = ed25519_pubkey_from_seed(synth_seed)
    assert synth_pub_hex is not None
    synth_der = PKCS8_ED25519_DER_PREFIX + synth_seed
    synth_pem = (
        b"-----BEGIN PRIVATE KEY-----\n"
        + base64.encodebytes(synth_der)
        + b"-----END PRIVATE KEY-----\n"
    )
    synth_openssh_bin = _build_openssh_ed25519_key(synth_seed, bytes.fromhex(synth_pub_hex))
    synth_openssh_pem = (
        b"-----BEGIN OPENSSH PRIVATE KEY-----\n"
        + base64.encodebytes(synth_openssh_bin)
        + b"-----END OPENSSH PRIVATE KEY-----\n"
    )

    with tempfile.TemporaryDirectory(prefix="wp10-keygate-selftest-") as tmp:
        root = Path(tmp)
        reg_path = root / "release_key_registry.json"
        reg_path.write_text(
            json.dumps({
                "schema": 1,
                "keys": [{"hex": synth_pub_hex, "status": "current", "lineage": "selftest-anchor"}],
                "policy": {"signing_hex": synth_pub_hex},
            }),
            encoding="utf-8",
        )
        anchors = load_registry_anchors(reg_path)
        assert synth_pub_hex in anchors

        # Cross-check pure-Python derivation against OpenSSL when available.
        pem_tmp = root / "check.pem"
        pem_tmp.write_bytes(synth_pem)
        proc = subprocess.run(
            ["openssl", "pkey", "-in", str(pem_tmp), "-pubout", "-outform", "DER"],
            capture_output=True, check=False,
        )
        if proc.returncode == 0:
            openssl_pub_hex = proc.stdout[-32:].hex()
            if openssl_pub_hex != synth_pub_hex:
                print(f"FAIL: OpenSSL pubkey mismatch: {openssl_pub_hex} != {synth_pub_hex}", file=sys.stderr)
                return 1
        pem_tmp.unlink()

        def make_case(name: str) -> Path:
            d = root / name
            d.mkdir()
            return d

        # Negative 1: clean tree + marker literals + SHA-256 checksums + clean archives.
        clean = make_case("clean")
        (clean / "scanner.py").write_text(
            '_MARKERS = ("-----BEGIN PRIVATE KEY-----", "-----BEGIN OPENSSH PRIVATE KEY-----")\n'
            'SHA256 = "' + synth_pub_hex + '"\n'
            'PUBLIC_KEY_HEX = "' + synth_pub_hex + '"\n'
            'PLACEHOLDER_PRIVATE_KEY = "0" * 64\n',
            encoding="utf-8",
        )
        (clean / "id_ed25519.pub").write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA test@host\n", encoding="utf-8")
        with gzip.open(clean / "notes.txt.gz", "wb") as gz:
            gz.write(b"clean compressed release notes without any private key\n")
        with zipfile.ZipFile(clean / "clean.zip", "w") as zf:
            zf.writestr("README.txt", "clean zip member\n")
        with lzma.open(clean / "clean.txt.xz", "wb") as xzf:
            xzf.write(b"clean xz member\n")
        clean_hits = scan_root(clean, anchors=anchors)
        if clean_hits:
            print(f"FAIL: clean fixture produced false hits: {clean_hits}", file=sys.stderr)
            return 1

        # Positive 1: PEM Ed25519 key with registry anchor match.
        p1 = make_case("pem-anchor")
        (p1 / "leaked.pem").write_bytes(synth_pem)
        h1 = scan_root(p1, anchors=anchors)
        if not (h1 and any("REGISTRY-ANCHOR MATCH" in h for h in h1)):
            print(f"FAIL: PEM anchor fixture missed: {h1}", file=sys.stderr)
            return 1
        # Verify zero secret bytes leaked in output.
        if synth_seed.hex() in "\n".join(h1):
            print("FAIL: secret bytes echoed in finding output", file=sys.stderr)
            return 1

        # Positive 2: OpenSSH PEM key with registry anchor match.
        p2 = make_case("openssh-pem")
        (p2 / "synthetic_unit_id_ed25519").write_bytes(synth_openssh_pem)
        h2 = scan_root(p2, anchors=anchors)
        if not (h2 and any("OPENSSH PRIVATE KEY" in h and "REGISTRY-ANCHOR MATCH" in h for h in h2)):
            print(f"FAIL: OpenSSH PEM fixture missed: {h2}", file=sys.stderr)
            return 1

        # Positive 3: Binary OpenSSH + binary DER inside .bin file.
        p3 = make_case("binary-der")
        (p3 / "blob.bin").write_bytes(b"\x00" * 64 + synth_der + b"\xff" * 64)
        h3 = scan_root(p3, anchors=anchors)
        if not (h3 and any("PKCS#8 Ed25519 DER" in h and "REGISTRY-ANCHOR MATCH" in h for h in h3)):
            print(f"FAIL: binary DER fixture missed: {h3}", file=sys.stderr)
            return 1

        # Positive 4: Raw 64-hex key in key-named file & labeled assignment.
        p4 = make_case("raw-hex")
        (p4 / "signing.key").write_text(synth_seed.hex() + "\n", encoding="utf-8")
        (p4 / "config.env").write_text(f"PRIVATE_KEY={synth_seed.hex()}\n", encoding="utf-8")
        h4 = scan_root(p4, anchors=anchors)
        if len(h4) < 2 or not all("REGISTRY-ANCHOR MATCH" in h for h in h4):
            print(f"FAIL: raw 64-hex fixture missed: {h4}", file=sys.stderr)
            return 1

        # Positive 5: Hidden keys inside .gz, .tar.gz, .zip, and .xz archives!
        p5_gz = make_case("archive-gz")
        with gzip.open(p5_gz / "secret.pem.gz", "wb") as gz:
            gz.write(synth_pem)
        h5_gz = scan_root(p5_gz, anchors=anchors)
        if not (h5_gz and any("REGISTRY-ANCHOR MATCH" in h for h in h5_gz)):
            print(f"FAIL: .gz archive fixture missed: {h5_gz}", file=sys.stderr)
            return 1

        p5_tgz = make_case("archive-tgz")
        with tarfile.open(p5_tgz / "evidence.tar.gz", "w:gz") as tf:
            ti = tarfile.TarInfo("nested/id_ed25519")
            ti.size = len(synth_openssh_pem)
            tf.addfile(ti, io.BytesIO(synth_openssh_pem))
        h5_tgz = scan_root(p5_tgz, anchors=anchors)
        if not (h5_tgz and any("evidence.tar.gz::nested/id_ed25519" in h for h in h5_tgz)):
            print(f"FAIL: .tar.gz archive fixture missed: {h5_tgz}", file=sys.stderr)
            return 1

        p5_zip = make_case("archive-zip")
        with zipfile.ZipFile(p5_zip / "bundle.zip", "w") as zf:
            zf.writestr("keys/release.key", synth_seed.hex() + "\n")
        h5_zip = scan_root(p5_zip, anchors=anchors)
        if not (h5_zip and any("bundle.zip::keys/release.key" in h and "REGISTRY-ANCHOR MATCH" in h for h in h5_zip)):
            print(f"FAIL: .zip archive fixture missed: {h5_zip}", file=sys.stderr)
            return 1

        p5_xz = make_case("archive-xz")
        with lzma.open(p5_xz / "blob.openssh.xz", "wb") as xzf:
            xzf.write(synth_openssh_bin)
        h5_xz = scan_root(p5_xz, anchors=anchors)
        if not (h5_xz and any("openssh-key-v1" in h and "REGISTRY-ANCHOR MATCH" in h for h in h5_xz)):
            print(f"FAIL: .xz archive fixture missed: {h5_xz}", file=sys.stderr)
            return 1

    print(
        "PASS: check_private_keys self-test "
        "(clean/exempt, PEM, OpenSSH, PKCS#8 DER, raw 64-hex, .gz/.tar.gz/.zip/.xz archives, registry-anchor match)"
    )
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("target", nargs="?", type=Path, help="Directory or archive file to scan")
    parser.add_argument("--self-test", action="store_true", help="Run built-in WP-10 fixture tests and exit")
    parser.add_argument(
        "--registry",
        type=Path,
        default=DEFAULT_REGISTRY if DEFAULT_REGISTRY.is_file() else None,
        help="Path to release_key_registry.json for Ed25519 trust-anchor matching",
    )
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON report")
    args = parser.parse_args(argv[1:])

    if args.self_test:
        return self_test()

    if args.target is None:
        parser.print_usage(sys.stderr)
        return 2

    root = args.target
    if not (root.is_dir() or (root.is_file() and not root.is_symlink())):
        print(f"FAIL: not a directory or regular file: {root}", file=sys.stderr)
        return 2

    anchors = load_registry_anchors(args.registry)
    hits = scan_root(root, anchors=anchors)

    if args.json:
        print(json.dumps({
            "target": str(root),
            "status": "FAIL" if hits else "PASS",
            "anchors_loaded": len(anchors),
            "findings": hits,
        }, indent=2))
        return 1 if hits else 0

    if hits:
        print("FAIL: private key material detected:", file=sys.stderr)
        for hit in hits[:30]:
            print(f"  {hit}", file=sys.stderr)
        if len(hits) > 30:
            print(f"  ... and {len(hits) - 30} more", file=sys.stderr)
        return 1

    print(
        f"PASS: no private key material detected "
        f"(PEM/OpenSSH/DER/raw-hex/archives checked; {len(anchors)} registry anchor(s); marker literals exempt)."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

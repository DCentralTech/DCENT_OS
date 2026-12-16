#!/usr/bin/env python3
"""build_am3_route_capsule.py — generalized AML per-model route capsule builder
(wave-19 aml-route lane, 2026-10-16; wave-20 nopic-capsule variant arm).

The wave-13/14 drop-1 AML capsule cohort (drop1-20261002-94057d1j) minted real
signed capsules for nine am3 board targets only. The wave-19 route program
needs a capsule per census target board; this builder emits, for any target in
``emu-twin/qemu/aml/am3_route_targets.tsv`` marked ``lane-remint``, a
sysupgrade capsule directory whose members are byte-derived from the named
REAL drop-1 base capsule with exactly one image-level retarget:

  * the root cpio's ``etc/dcentos/board_target`` file is rewritten to the
    target board id (every other cpio entry — content, mode, uid/gid, mtime,
    order — is carried through byte-for-byte);
  * the root member is re-wrapped in a fresh uImage header (load/ep/os/arch/
    type/comp/name copied from the base header; time=0; size + data-crc +
    header-crc recomputed) and re-gzipped deterministically (mtime=0);
  * MANIFEST.json carries the exact package-only board and final sizes and
    hashes for every payload; MANIFEST.sig is re-signed with the LANE
    dev ed25519 key (generated once under scratch, NEVER a production key —
    production signing is operator-gated H5);
  * METADATA carries a Board: line for the target plus a Lineage: line;
  * SHA256SUMS is regenerated over kernel/root/METADATA/release_ed25519.pub;
  * ``kernel`` is copied byte-identical from the base (the drop-1 cohort
    kernel member is one byte-identical image across all nine capsules);
  * ``release_ed25519.pub`` is the lane dev public key;
  * ``REMINT-PROVENANCE.json`` records base lineage + hashes.

TWIN-SCOPE disclosure (the honesty contract): a lane-remint capsule is NOT a
production capsule. Its signature is a lane dev key, exactly like the drop-1
capsules it derives from (which are dev-key minted — the production-pin leg of
the twin sigverify REFUSES them by design and that refusal is recorded). The
remint exists so the per-target install journey proves the REAL verify/write/
readback/commit transaction for the target's board_target against the twin
NAND — the same evidence class the wave-14 am3-s19k/am3-s21 journeys banked
(EmulatedJourneyPartial, never qualifying).

Wave-20 nopic-capsule variant arm (census G-016, 2026-10-17): the Braiins
noPIC SKUs ship WITHOUT the PIC/dsPIC hashboard voltage controller (factory
PIC omission). ``--nopic-variant BOARD`` / ``--all-nopic`` emit a noPIC-marked
variant capsule from the named REAL drop-1 base: the root cpio gains an
``etc/dcentos/voltage_profile`` file = ``nopic`` (the electrical-posture
marker; ``board_target`` stays the base key except S19k Pro, which stamps its
own deployed NoPic identity ``am3-s19kpro``), MANIFEST carries a
``voltage_variant`` identity object, METADATA carries a Voltage-Profile line,
and the same lane dev-key signing/provenance rails apply. The S19j noPIC SKU
(am2 XIL Zynq carrier) is deliberately NOT in the AML variant table — it has
no drop-1 AML base; its electrical posture is carried by the silicon-profiles
``nopic_voltage_profile`` module only.

Usage (from anywhere):
    python3 build_am3_route_capsule.py --board am3-s19jplus
    python3 build_am3_route_capsule.py --board amlogic-s21plusplus --base-public-key /owned/beta-public.pem
    python3 build_am3_route_capsule.py --all
    python3 build_am3_route_capsule.py --nopic-variant am3-s19xp
    python3 build_am3_route_capsule.py --all-nopic

Outputs (scratch only, never committed):
    emu-twin/qemu/scratch-aml/<board>/sysupgrade-<board>/   (capsule members)
    emu-twin/qemu/scratch-aml/<board>/root.cpio.gz          (twin initrd)
    emu-twin/qemu/scratch-aml/<board>-nopic/sysupgrade-<board>-nopic/
                                                            (wave-20 variants)

License: GPL-3.0 (DCENT_OS).
Fund: https://d-central.tech/fund/
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import zlib
from pathlib import Path
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
DCENTOS = HERE.parent
REPO_ROOT = DCENTOS.parents[1]
SCRATCH = DCENTOS / "emu-twin" / "qemu" / "scratch-aml"
TARGETS_TSV = DCENTOS / "emu-twin" / "qemu" / "aml" / "am3_route_targets.tsv"
LANE_STAMP_UTC = "2026-10-16T00:00:00Z"  # fixed lane stamp (deterministic remints)
LANE_KEY = SCRATCH / "lane-dev-ed25519.key.pem"
LANE_PUB = SCRATCH / "lane-dev-ed25519.pub.pem"

UIMAGE_MAGIC = 0x27051956


def die(msg: str) -> None:
    print(f"build_am3_route_capsule: FATAL: {msg}", file=sys.stderr)
    raise SystemExit(1)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_targets() -> list[dict]:
    rows = []
    with open(TARGETS_TSV, encoding="utf-8") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            fields = line.split("\t")
            if len(fields) != 7:
                die(f"targets table row has {len(fields)} fields: {line!r}")
            rows.append(dict(zip(
                ("board_target", "capsule_source", "base_board",
                 "journey_stages", "console_port", "geometry_real",
                 "evidence_status"), fields)))
    return rows


# ── cpio newc (odc-free, newc only) pass-through with members upserted ──────

def _pad4(n: int) -> int:
    return (4 - (n % 4)) % 4


def _cpio_entry(name_str: str, data: bytes) -> bytes:
    """One newc regular-file entry (mode 0644, uid/gid 0, mtime 0) — used
    only to INSERT a member the base archive does not carry (wave-20
    variant markers); replaced members keep the base entry's own header."""
    name = name_str.encode("utf-8") + b"\x00"
    hdr = (b"070701"
           + f"{len(data) & 0xFFFFFFFF:08X}".encode()   # ino (synthetic)
           + f"{0o100644:08X}".encode()                 # mode
           + f"{0:08X}".encode()                        # uid
           + f"{0:08X}".encode()                        # gid
           + f"{1:08X}".encode()                        # nlink
           + f"{0:08X}".encode()                        # mtime
           + f"{len(data):08X}".encode()                # filesize
           + f"{0:08X}".encode()                        # devmajor
           + f"{0:08X}".encode()                        # devminor
           + f"{0:08X}".encode()                        # rdevmajor
           + f"{0:08X}".encode()                        # rdevminor
           + f"{len(name):08X}".encode()                # namesize
           + f"{0:08X}".encode())                       # check
    out = hdr + name + b"\x00" * _pad4(110 + len(name)) + data
    out += b"\x00" * _pad4(len(data))
    return out


def cpio_upsert(data: bytes, updates: dict[str, bytes]) -> bytes:
    """Rebuild a newc cpio archive byte stream, replacing the content of
    every ``updates`` member present and INSERTING (before TRAILER!!!) every
    member that is not. Every pre-existing entry is emitted with identical
    header fields and data (order preserved; only upserted entries' sizes
    shift offsets)."""
    out = bytearray()
    pos = 0
    replaced: set[str] = set()
    seen_trailer = False
    while True:
        if len(data) - pos < 110:
            die("cpio stream truncated before a valid header")
        hdr = data[pos:pos + 110]
        if hdr[:6] not in (b"070701", b"070702"):
            die(f"bad cpio magic at offset {pos}: {hdr[:6]!r}")
        fields = [int(hdr[6 + i * 8:6 + (i + 1) * 8], 16) for i in range(13)]
        (ino, mode, uid, gid, nlink, mtime, fsize, devmaj, devmin,
         rdevmaj, rdevmin, namesize, chksum) = fields
        name = data[pos + 110:pos + 110 + namesize - 1]
        name_str = name.decode("utf-8", "surrogateescape")
        file_data = data[pos + 110 + namesize + _pad4(110 + namesize):
                         pos + 110 + namesize + _pad4(110 + namesize) + fsize]
        next_pos = (pos + 110 + namesize + _pad4(110 + namesize) + fsize
                    + _pad4(fsize))
        if name_str == "TRAILER!!!":
            # insert every member the base did not carry, before the trailer
            for member, new_bytes in updates.items():
                if member not in replaced:
                    out += _cpio_entry(member, new_bytes)
            out += hdr
            out += data[pos + 110:next_pos]
            seen_trailer = True
            break
        emit_data = file_data
        emit_size = fsize
        if name_str in updates:
            emit_data = updates[name_str]
            emit_size = len(updates[name_str])
            replaced.add(name_str)
        new_hdr = bytearray(hdr)
        new_hdr[6 + 6 * 8:6 + 7 * 8] = f"{emit_size:08X}".encode("ascii")
        out += new_hdr
        out += data[pos + 110:pos + 110 + namesize]  # name incl. NUL
        out += b"\x00" * _pad4(110 + namesize)
        out += emit_data
        out += b"\x00" * _pad4(emit_size)
        pos = next_pos
    if not seen_trailer:
        die("cpio stream had no TRAILER!!! entry")
    return bytes(out)


def cpio_member_exists(data: bytes, member: str) -> bool:
    """Whether ``member`` is present in the newc stream (host pure)."""
    pos = 0
    while pos + 110 <= len(data):
        hdr = data[pos:pos + 110]
        if hdr[:6] not in (b"070701", b"070702"):
            die(f"bad cpio magic at offset {pos}: {hdr[:6]!r}")
        namesize = int(hdr[6 + 11 * 8:6 + 12 * 8], 16)
        fsize = int(hdr[6 + 6 * 8:6 + 7 * 8], 16)
        name_str = data[pos + 110:pos + 110 + namesize - 1].decode(
            "utf-8", "surrogateescape")
        if name_str == member:
            return True
        if name_str == "TRAILER!!!":
            return False
        pos = (pos + 110 + namesize + _pad4(110 + namesize) + fsize
               + _pad4(fsize))
    die("cpio stream truncated while scanning for a member")
    raise AssertionError("unreachable")


def cpio_replace(data: bytes, member: str, new_bytes: bytes) -> bytes:
    """Wave-19 remint law (unchanged): replace exactly one member's content;
    a member absent from the base is a FATAL error (the remint path may only
    re-target what exists)."""
    if not cpio_member_exists(data, member):
        die(f"member {member!r} not found in the base cpio")
    return cpio_upsert(data, {member: new_bytes})


def unwrap_uimage(root_member: bytes) -> tuple[bytes, bytes]:
    if len(root_member) < 64:
        die("root member shorter than a uImage header")
    (magic, hcrc, tstamp, size, load, ep, dcrc, _os, _arch, _type,
     _comp) = struct.unpack(">7I4B", root_member[:32])
    if magic != UIMAGE_MAGIC:
        die(f"root member is not a uImage (magic {magic:#x})")
    if 64 + size != len(root_member):
        die(f"uImage size field {size} does not match member bytes")
    return root_member[:64], root_member[64:]


def wrap_u_image(header64: bytes, payload: bytes) -> bytes:
    """Rebuild the uImage header: load/ep/os/arch/type/comp/name carried from
    the base header, time=0, size/data-crc recomputed, header crc fixed."""
    (_magic, _hcrc, _t, _size, load, ep, _dcrc, os_, arch, type_, comp) = \
        struct.unpack(">7I4B", header64[:32])
    name = header64[32:64]
    dcrc = zlib_crc32(payload)
    hdr = struct.pack(">7I4B", UIMAGE_MAGIC, 0, 0, len(payload), load, ep,
                      dcrc, os_, arch, type_, comp) + name
    assert len(hdr) == 64
    hcrc = zlib_crc32(hdr)
    return struct.pack(">7I4B", UIMAGE_MAGIC, hcrc, 0, len(payload), load,
                       ep, dcrc, os_, arch, type_, comp) + name + payload


def zlib_crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def gzip_deterministic(data: bytes) -> bytes:
    import io
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0, filename="") as gz:
        gz.write(data)
    return buf.getvalue()


def ensure_lane_key(key_dir: Path | None = None) -> tuple[Path, Path]:
    """Generate (once) the LANE dev ed25519 keypair under ``key_dir``
    (default: the lane scratch). Returns (key, pub). NEVER a production
    key — production signing is operator-gated H5."""
    if key_dir is None:
        key_dir = SCRATCH
    key = key_dir / "lane-dev-ed25519.key.pem"
    pub = key_dir / "lane-dev-ed25519.pub.pem"
    if key.exists() and pub.exists():
        return key, pub
    key_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "ed25519",
         "-out", str(key)], check=True, capture_output=True)
    subprocess.run(
        ["openssl", "pkey", "-in", str(key), "-pubout",
         "-out", str(pub)], check=True, capture_output=True)
    os.chmod(key, 0o600)
    if key_dir == SCRATCH:
        print(f"lane dev ed25519 key generated: {key} (scratch only; "
              f"NEVER a production key)")
    return key, pub


def sign_manifest(manifest_bytes: bytes, key: Path | None = None) -> bytes:
    import tempfile
    if key is None:
        key = LANE_KEY
        if not key.exists():
            key, _pub = ensure_lane_key()
    with tempfile.NamedTemporaryFile() as tmp:
        tmp.write(manifest_bytes)
        tmp.flush()
        proc = subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-rawin",
             "-inkey", str(key), "-in", tmp.name],
            capture_output=True, check=True)
    if len(proc.stdout) != 64:
        die(f"ed25519 signature is {len(proc.stdout)} bytes")
    return proc.stdout


_CAPSULE_MEMBERS = {
    "kernel": "kernel",
    "rootfs": "root",
    "metadata": "METADATA",
    "verification_key": "release_ed25519.pub",
}


def verify_base_capsule(
    base: Path, board: str, manifest_bytes: bytes, manifest: dict, members: dict[str, bytes], key: Path,
) -> None:
    """Bind the bytes the remint will use to an independently chosen public key."""
    with TemporaryDirectory(prefix="dcent-aml-remint-base-") as temp:
        folder = Path(temp)
        signed_manifest = folder / "base-manifest.json"
        signature = folder / "base-manifest.sig"
        signed_manifest.write_bytes(manifest_bytes)
        signature.write_bytes((base / "MANIFEST.sig").read_bytes())
        result = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(key),
             "-in", str(signed_manifest), "-sigfile", str(signature)],
            capture_output=True, timeout=20,
        )
        if result.returncode:
            die("base capsule signature did not verify with the supplied public key")
    if (not isinstance(manifest, dict) or manifest.get("board") != board or manifest.get("board_target") != board
            or manifest.get("manifest_profile") != "dcentos.sysupgrade-authority/v1"):
        die("base capsule board or manifest profile differs")
    payloads = manifest.get("payloads")
    if not isinstance(payloads, dict):
        die("base capsule signed payload dictionary is missing")
    for role, leaf in _CAPSULE_MEMBERS.items():
        entry = payloads.get(role)
        content = members[role]
        if not isinstance(entry, dict) or (entry.get("path"), entry.get("size"), entry.get("sha256")) != (
            f"sysupgrade-{board}/{leaf}", len(content), hashlib.sha256(content).hexdigest(),
        ):
            die(f"base capsule {role} differs from its signed manifest")


def build_one(board: str, base_board: str, *, base_public_key: Path | None = None) -> Path:
    src = SCRATCH / base_board / f"sysupgrade-{base_board}"
    dst = SCRATCH / board / f"sysupgrade-{board}"
    required = ("kernel", "root", "MANIFEST.json", "METADATA")
    if base_public_key is not None:
        required += ("release_ed25519.pub", "MANIFEST.sig")
    for member in required:
        if not (src / member).exists():
            die(f"base capsule {src} lacks {member} (run the drop-1 "
                f"extraction first)")
    manifest_bytes = (src / "MANIFEST.json").read_bytes()
    manifest = json.loads(manifest_bytes)
    members = {role: (src / leaf).read_bytes() for role, leaf in _CAPSULE_MEMBERS.items() if leaf in required}
    if base_public_key is not None:
        verify_base_capsule(src, base_board, manifest_bytes, manifest, members, base_public_key)
    signing_key, published_key = ensure_lane_key()
    if dst.exists():
        shutil.rmtree(dst)
    dst.mkdir(parents=True)

    # 1. root member: unwrap uImage -> gunzip -> cpio retarget -> regzip
    root_member = members["rootfs"]
    header, gz_payload = unwrap_uimage(root_member)
    cpio_bytes = gzip.decompress(gz_payload)
    new_cpio = cpio_replace(cpio_bytes, "etc/dcentos/board_target",
                            f"{board}\n".encode("ascii"))
    new_gz = gzip_deterministic(new_cpio)
    new_root = wrap_u_image(header, new_gz)
    (dst / "root").write_bytes(new_root)
    # twin initrd (kernel.org-bootable gzip cpio, same as extract_capsule)
    (SCRATCH / board / "root.cpio.gz").write_bytes(new_gz)

    # 2. byte-identical kernel member (the drop-1 cohort kernel is one image)
    (dst / "kernel").write_bytes(members["kernel"])

    # 3. Stage final metadata and the lane public key before binding them.
    meta = members["metadata"].decode("utf-8")
    meta_lines = []
    for line in meta.splitlines():
        if line.startswith("Board: "):
            meta_lines.append(f"Board: {board}")
        else:
            meta_lines.append(line)
    meta_lines.append(
        f"Lineage: wave-19 aml-route lane remint from drop-1 base "
        f"{base_board} (board_target re-targeted; lane dev-key; NOT a "
        f"production capsule)")
    (dst / "METADATA").write_text("\n".join(meta_lines) + "\n")
    shutil.copyfile(published_key, dst / "release_ed25519.pub")

    # 4. Bind the exact staged files and retain the package-only contract.
    manifest.update(board=board, board_target=board, created_at_utc=LANE_STAMP_UTC,
                    installable=False, target_side_sysupgrade=False)
    manifest["toolbox"] = {
        "install_mode": "package_only_denied",
        "install_command": None,
        "update_command": None,
        "upload_endpoint": None,
        "board_target_header": None,
        "requires_inactive_slot": False,
        "target_side_sysupgrade": False,
    }
    manifest["payloads"] = {
        role: {"path": f"sysupgrade-{board}/{leaf}", "size": (dst / leaf).stat().st_size,
               "sha256": sha256_file(dst / leaf)}
        for role, leaf in _CAPSULE_MEMBERS.items()
    }
    manifest_bytes = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
    (dst / "MANIFEST.json").write_bytes(manifest_bytes)
    (dst / "MANIFEST.sig").write_bytes(sign_manifest(manifest_bytes, signing_key))
    sums = "".join(
        f"{sha256_file(dst / name)}  {name}\n"
        for name in _CAPSULE_MEMBERS.values())
    (dst / "SHA256SUMS").write_text(sums)

    # 6. provenance record
    provenance = {
        "board_target": board,
        "base_board": base_board,
        "base_root_sha256": hashlib.sha256(root_member).hexdigest(),
        "base_signature_verified_with_supplied_key": base_public_key is not None,
        "remint_root_sha256": sha256_file(dst / "root"),
        "kernel_sha256": sha256_file(dst / "kernel"),
        "lane_stamp_utc": LANE_STAMP_UTC,
        "class": "wave-19 aml-route lane remint (NOT a production capsule)",
        "board_target_file": f"{board}\\n",
    }
    (dst / "REMINT-PROVENANCE.json").write_text(
        json.dumps(provenance, indent=2) + "\n")

    print(f"== remint {board} <- {base_board}: {dst}")
    print(f"   root sha256 {provenance['remint_root_sha256']} "
          f"({len(new_root)} bytes)")
    return dst


# ── wave-20 nopic-capsule variant arm (census G-016) ────────────────────────

# The named electrical refusal, byte-matching the Rust SSOT constant
# NOPIC_VOLTAGE_ACTUATION_REFUSED in
# dcentrald-silicon-profiles/src/nopic_voltage_profile.rs (the pinning suite
# pins the two sources together — this phrase is load-bearing, do not reword
# one side alone).
NOPIC_VOLTAGE_ACTUATION_REFUSED = (
    "noPIC voltage actuation refused: this SKU ships without a PIC/dsPIC "
    "voltage controller (factory PIC omission) — there is no controller to "
    "drive; rail cut belongs to the retained GPIO437/kernel power owner, "
    "never a PIC-class adapter, never raw-dd pl35x")

# The cpio marker member every noPIC variant capsule stamps (the profile
# flag the installed runtime reads to state its electrical posture).
NOPIC_MARKER_MEMBER = "etc/dcentos/voltage_profile"
NOPIC_MARKER_BYTES = b"nopic\n"

# The AML-rideable noPIC variants (census G-016 SKUs with a drop-1 AML base
# capsule). The S19j noPIC SKU rides the am2 XIL Zynq carrier — NO drop-1
# AML base exists for it, so it is deliberately absent here; its electrical
# posture is carried by the silicon-profiles nopic_voltage_profile module.
# variant_board_target: what the variant capsule stamps as board_target
# (the S19k Pro variant stamps its own deployed NoPic identity am3-s19kpro;
# every other variant keeps its base key — the wave-16 model-longtail law).
NOPIC_VARIANT_TARGETS: list[dict] = [
    {
        "sku_label": "S19j Pro noPIC",
        "base_model_key": "s19jpro",
        "base_board": "am3-s19jpro-aml",
        "variant_board_target": "am3-s19jpro-aml",
    },
    {
        "sku_label": "S19j Pro+ noPIC",
        "base_model_key": "s19jproplus",
        "base_board": "am3-s19jproplus",
        "variant_board_target": "am3-s19jproplus",
    },
    {
        "sku_label": "S19k Pro noPIC",
        "base_model_key": "s19k",
        "base_board": "am3-s19k",
        "variant_board_target": "am3-s19kpro",
    },
    {
        "sku_label": "S19 XP noPIC",
        "base_model_key": "s19xp",
        "base_board": "am3-s19xp",
        "variant_board_target": "am3-s19xp",
    },
]


def nopic_variant_row(board_or_sku: str) -> dict | None:
    for row in NOPIC_VARIANT_TARGETS:
        if board_or_sku in (row["base_board"], row["sku_label"],
                            row["base_model_key"]):
            return row
    return None


def refuse_voltage_plan(manifest: dict | None, request: str) -> str | None:
    """Host-side capsule voltage-plan adjudication (the python edge of the
    Rust ``admit_voltage_plan_against_capsule`` law in
    dcentrald-silicon-profiles/src/nopic_voltage_profile.rs).

    ``manifest`` is a capsule MANIFEST.json dict (or any dict carrying a
    ``voltage_variant`` object; ``None`` refuses everything fail-closed).
    ``request`` is either a PIC/dsPIC controller-class string
    (``dspic33ep``...) or ``nopic-posture:<base_model_key>``.

    Returns ``None`` when the plan is admitted, or the NAMED refusal
    message when it refuses. The cross-language constant
    ``NOPIC_VOLTAGE_ACTUATION_REFUSED`` is pinned byte-identical against
    the Rust SSOT by scripts/test_nopic_capsule_variant.py — never reword
    one side alone."""
    if manifest is None:
        return (f"voltage plan refused: no capsule manifest — fail-closed "
                f"({request})")
    vv = manifest.get("voltage_variant")
    marker_key = (vv.get("base_model_key")
                  if isinstance(vv, dict) and vv.get("class") == "nopic"
                  else None)
    if request.startswith("nopic-posture:"):
        requested_key = request.split(":", 1)[1]
        if marker_key is None:
            return (f"noPIC posture request for base key {requested_key} "
                    f"refused: capsule carries no noPIC voltage_profile "
                    f"marker (PIC-fitted base image) — posture and capsule "
                    f"must match")
        if marker_key != requested_key:
            return (f"noPIC posture request for base key {requested_key} "
                    f"refused: capsule marker names base key {marker_key} "
                    f"— variant identity mismatch")
        return None
    # a PIC/dsPIC-class controller plan
    if marker_key is not None:
        return (f"{NOPIC_VOLTAGE_ACTUATION_REFUSED} [capsule base key "
                f"{marker_key}; requested controller class {request!r}]")
    # unmarked (PIC-fitted) base capsule serving a PIC-class plan: the
    # pre-existing base-tier story, governed by the base rows' own
    # admission laws (out of the variant scope)
    return None


def build_nopic_variant(row: dict, root: Path | None = None) -> Path:
    """Emit the noPIC-marked variant capsule for one G-016 SKU from its REAL
    drop-1 base (wave-20 nopic-capsule lane).

    Same rails as the wave-19 remint (byte-carried cpio entries, uImage
    rebuild, lane dev-key sig, provenance) with the variant identity riding
    THREE places: the ``etc/dcentos/voltage_profile`` = ``nopic`` marker in
    the root cpio, a ``voltage_variant`` object in MANIFEST.json, and a
    Voltage-Profile line in METADATA. ``root`` lets hermetic tests drive the
    builder against a fixture tree; production use is the lane scratch."""
    base_root_dir = root if root is not None else SCRATCH
    sku = row["sku_label"]
    base_model_key = row["base_model_key"]
    base_board = row["base_board"]
    board = row["variant_board_target"]
    variant_dir = f"{base_board}-nopic"
    lane_key, lane_pub = ensure_lane_key(base_root_dir)
    src = base_root_dir / base_board / f"sysupgrade-{base_board}"
    dst = base_root_dir / variant_dir / f"sysupgrade-{variant_dir}"
    for member in ("kernel", "root", "MANIFEST.json", "METADATA"):
        if not (src / member).exists():
            die(f"base capsule {src} lacks {member} (run the drop-1 "
                f"extraction first)")
    if dst.exists():
        shutil.rmtree(dst)
    dst.mkdir(parents=True)

    # 1. root member: board_target (base-key law / deployed identity) +
    #    the noPIC voltage_profile marker
    root_member = (src / "root").read_bytes()
    header, gz_payload = unwrap_uimage(root_member)
    cpio_bytes = gzip.decompress(gz_payload)
    updates = {NOPIC_MARKER_MEMBER: NOPIC_MARKER_BYTES}
    if board != base_board:
        updates["etc/dcentos/board_target"] = f"{board}\n".encode("ascii")
    new_cpio = cpio_upsert(cpio_bytes, updates)
    new_gz = gzip_deterministic(new_cpio)
    new_root = wrap_u_image(header, new_gz)
    (dst / "root").write_bytes(new_root)
    (base_root_dir / variant_dir / "root.cpio.gz").write_bytes(new_gz)

    # 2. byte-identical kernel member
    shutil.copyfile(src / "kernel", dst / "kernel")

    # 3. MANIFEST: board identity + the voltage_variant identity object
    manifest = json.loads((src / "MANIFEST.json").read_text())
    manifest["board"] = board
    manifest["board_target"] = board
    manifest["created_at_utc"] = LANE_STAMP_UTC
    manifest["voltage_variant"] = {
        "class": "nopic",
        "sku": sku,
        "base_model_key": base_model_key,
        "marker_member": NOPIC_MARKER_MEMBER,
        "actuation": "refused-no-controller",
        "named_refusal": NOPIC_VOLTAGE_ACTUATION_REFUSED,
    }
    if "payloads" in manifest and "rootfs" in manifest["payloads"]:
        manifest["payloads"]["rootfs"]["size"] = len(new_root)
        manifest["payloads"]["rootfs"]["sha256"] = sha256_file(dst / "root")
    for _payload in manifest.get("payloads", {}).values():
        if isinstance(_payload.get("path"), str):
            _payload["path"] = _payload["path"].replace(
                f"sysupgrade-{base_board}/", f"sysupgrade-{variant_dir}/")
    manifest_bytes = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
    (dst / "MANIFEST.json").write_bytes(manifest_bytes)
    (dst / "MANIFEST.sig").write_bytes(sign_manifest(manifest_bytes, lane_key))

    # 4. METADATA: Board + Voltage-Profile + lineage
    meta = (src / "METADATA").read_text()
    meta_lines = []
    for line in meta.splitlines():
        if line.startswith("Board: "):
            meta_lines.append(f"Board: {board}")
        else:
            meta_lines.append(line)
    meta_lines.append(
        f"Voltage-Profile: nopic ({sku}; PIC/dsPIC voltage actuation "
        f"refused — factory PIC omission; base model key {base_model_key})")
    meta_lines.append(
        f"Lineage: wave-20 nopic-capsule variant remint from drop-1 base "
        f"{base_board} (voltage_profile marker + variant identity; lane "
        f"dev-key; NOT a production capsule)")
    (dst / "METADATA").write_text("\n".join(meta_lines) + "\n")

    # 5. lane dev pub + SHA256SUMS
    shutil.copyfile(lane_pub, dst / "release_ed25519.pub")
    sums = "".join(
        f"{sha256_file(dst / name)}  {name}\n"
        for name in ("kernel", "root", "METADATA", "release_ed25519.pub"))
    (dst / "SHA256SUMS").write_text(sums)

    # 6. provenance record
    provenance = {
        "board_target": board,
        "base_board": base_board,
        "sku_label": sku,
        "base_model_key": base_model_key,
        "voltage_variant_class": "nopic",
        "marker_member": NOPIC_MARKER_MEMBER,
        "marker_bytes": NOPIC_MARKER_BYTES.decode("ascii").strip(),
        "base_root_sha256": sha256_file(src / "root"),
        "variant_root_sha256": sha256_file(dst / "root"),
        "kernel_sha256": sha256_file(dst / "kernel"),
        "lane_stamp_utc": LANE_STAMP_UTC,
        "class": ("wave-20 nopic-capsule variant remint (voltage actuation "
                  "refused — no PIC/dsPIC controller; NOT a production "
                  "capsule)"),
        "board_target_file": f"{board}\\n",
    }
    (dst / "REMINT-PROVENANCE.json").write_text(
        json.dumps(provenance, indent=2) + "\n")

    print(f"== nopic variant {sku} <- {base_board}: {dst}")
    print(f"   root sha256 {provenance['variant_root_sha256']} "
          f"({len(new_root)} bytes)")
    return dst


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--board", help="target board_target from the table")
    ap.add_argument("--base-public-key", type=Path, help="independent trusted public key for the base of one --board remint")
    ap.add_argument("--all", action="store_true",
                    help="build every lane-remint row")
    ap.add_argument("--nopic-variant",
                    help="build the noPIC variant capsule for one G-016 SKU "
                    "(base board, SKU label, or base model key)")
    ap.add_argument("--all-nopic", action="store_true",
                    help="build every AML-rideable noPIC variant "
                    f"({len(NOPIC_VARIANT_TARGETS)} SKUs; the am2-carried "
                    "S19j noPIC has no AML base and stays profile-only)")
    args = ap.parse_args()
    if args.base_public_key is not None and (not args.board or args.all or args.all_nopic or args.nopic_variant):
        ap.error("--base-public-key requires one --board remint")
    if args.all_nopic:
        for row in NOPIC_VARIANT_TARGETS:
            build_nopic_variant(row)
        print(f"built {len(NOPIC_VARIANT_TARGETS)} noPIC variant capsules")
        return 0
    if args.nopic_variant:
        row = nopic_variant_row(args.nopic_variant)
        if row is None:
            die(f"{args.nopic_variant!r} is not a noPIC variant target "
                f"(known: {[r['sku_label'] for r in NOPIC_VARIANT_TARGETS]})")
        build_nopic_variant(row)
        return 0
    rows = read_targets()
    remints = [r for r in rows if r["capsule_source"] == "lane-remint"]
    if args.all:
        for row in remints:
            build_one(row["board_target"], row["base_board"])
        print(f"built {len(remints)} lane-remint capsules")
        return 0
    if not args.board:
        ap.error("--board, --all, --nopic-variant, or --all-nopic required")
    row = next((r for r in rows if r["board_target"] == args.board), None)
    if row is None:
        die(f"board {args.board!r} is not in {TARGETS_TSV}")
    if row["capsule_source"] != "lane-remint":
        print(f"board {args.board} is {row['capsule_source']} (no remint "
              f"needed; use the drop-1 capsule directly)")
        return 0
    build_one(row["board_target"], row["base_board"], base_public_key=args.base_public_key)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

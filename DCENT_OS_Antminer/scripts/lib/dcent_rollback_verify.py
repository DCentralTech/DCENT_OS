#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""dcent_rollback_verify.py — never-destructive rollback verification cores.

REVERT-RAIL law (wave 17): a rollback that cannot VERIFY the previous
image intact REFUSES. "Best-effort rollback" is how operators get
bricked units, so every rollback target must present positive
integrity evidence before the boot selection may be flipped.

This module owns the pure verification primitives shared by the
device-side slot-flip executor (`/usr/sbin/dcent-rollback-slot-flip`)
and the daemon's enumeration surface:

  - U-Boot legacy uImage header parse + header-CRC + data-CRC verify
    (the same contract `mkimage -l` enforces; a truncated or corrupted
    kernel volume can never pass both CRCs).
  - Squashfs superblock magic + geometry sanity for the rootfs volume.
  - `/proc/mtd` census parsing (slot partitions present, named, sized).
  - Redundant U-Boot env script emission for `fw_setenv --script`
    (libubootenv batch ABI; NEVER raw env writes — the pl35x law).
  - Env snapshot diff/classification (committed / unchanged /
    indeterminate) mirroring the am2 native OTA readback law.

The verification routines read supplied bytes, streams and files on the
mounted destination. The executors own mounts, attach/detach, locking,
and env admission.
"""
from __future__ import annotations

import binascii
import struct
from pathlib import Path

UIMAGE_MAGIC = 0x27051956
UIMAGE_HEADER_SIZE = 64
SQUASHFS_MAGIC = b"hsqs"
UBIFS_MAGIC = b"\x31\x18\x10\x06"

# Selector keys admitted for a Zynq A/B slot flip. Fail-closed allowlist:
# a plan naming anything else is refused before any env mutation. Values
# are per-platform evidenced vocabularies ("1"/"2" from the live `a lab unit`
# firmware_select law; "a"/"b" from the BraiinsOS bootslot dialect).
ALLOWED_SELECTOR_KEYS = ("firmware", "bootslot", "active_slot", "dcent_boot_slot")
SLOT_VALUE_VOCABULARIES = {
    ("1", "2"),
    ("2", "1"),
    ("a", "b"),
    ("b", "a"),
}
# Slot value -> (kernel-bearing mtd index, other mtd index) on the
# evidenced Zynq 10-partition layout (mtd7=firmware1, mtd8=firmware2;
# live `a lab unit` extraction: firmware=1 -> firmware_mtd 7, else 8).
ZYNQ_SLOT_MTDS = {
    "1": (7, 8),
    "2": (8, 7),
    "a": (7, 8),
    "b": (8, 7),
}


class VerificationError(Exception):
    """A rollback verification refused. The message is operator-facing."""


# ---------------------------------------------------------------------------
# uImage (legacy) verification
# ---------------------------------------------------------------------------

def parse_uimage_header(data: bytes) -> dict:
    """Parse and CRC-verify a 64-byte legacy uImage header.

    Returns the decoded header fields. Raises VerificationError when the
    magic, the header CRC, or the declared geometry is invalid. The data
    CRC is checked by :func:`verify_uimage` once the payload is present.
    """
    if len(data) < UIMAGE_HEADER_SIZE:
        raise VerificationError(
            f"kernel volume is shorter than a uImage header ({len(data)} bytes)"
        )
    (magic, hcrc, timestamp, size, load, ep, dcrc, os_type, arch, image_type,
     compression) = struct.unpack(">IIIIIIIBBBB", data[:32])
    if magic != UIMAGE_MAGIC:
        raise VerificationError(
            f"kernel volume has no uImage magic (found 0x{magic:08x})"
        )
    # Header CRC covers the header with the CRC field itself zeroed.
    zeroed = bytearray(data[:UIMAGE_HEADER_SIZE])
    struct.pack_into(">I", zeroed, 4, 0)
    if binascii.crc32(bytes(zeroed)) & 0xFFFFFFFF != hcrc:
        raise VerificationError("kernel uImage header CRC mismatch")
    if size == 0:
        raise VerificationError("kernel uImage declares a zero-length payload")
    return {
        "timestamp": timestamp,
        "size": size,
        "load": load,
        "entry_point": ep,
        "data_crc": dcrc,
        "os": os_type,
        "arch": arch,
        "type": image_type,
        "compression": compression,
    }


def verify_uimage(data: bytes) -> dict:
    """Fully verify a kernel uImage: header CRC + payload CRC + length.

    A truncated prefix cannot pass: the declared size must match the
    bytes present and the payload CRC must match the payload. This is
    the exact guard class the recovery-rails lane proved was missing
    from presence-keyed guards (magic-only verification passes on any
    nontrivial prefix because magic lives at +0x24 of the volume).
    """
    header = parse_uimage_header(data)
    payload = data[UIMAGE_HEADER_SIZE:]
    if len(payload) < header["size"]:
        raise VerificationError(
            f"kernel uImage payload truncated: {len(payload)} of "
            f"{header['size']} declared bytes"
        )
    if binascii.crc32(payload[: header["size"]]) & 0xFFFFFFFF != header["data_crc"]:
        raise VerificationError("kernel uImage data CRC mismatch")
    header["data_crc_ok"] = True
    return header


# ---------------------------------------------------------------------------
# Rootfs magic verification
# ---------------------------------------------------------------------------

def verify_rootfs_magic(data: bytes, max_bytes: int) -> str:
    """Verify the rootfs volume magic (squashfs or ubifs) and geometry.

    Returns the detected filesystem kind. `max_bytes` is the volume
    size: a squashfs superblock declaring more bytes than the volume
    can hold is corruption, not a rollback target.
    """
    if data[:4] == SQUASHFS_MAGIC:
        if len(data) < 96:
            raise VerificationError("squashfs superblock truncated")
        (bytes_used,) = struct.unpack("<Q", data[40:48])
        if bytes_used < 96 or bytes_used > max_bytes:
            raise VerificationError(
                f"squashfs superblock declares {bytes_used} bytes used, "
                f"outside the volume's {max_bytes} bytes"
            )
        return "squashfs"
    if data[:4] == UBIFS_MAGIC:
        return "ubifs"
    raise VerificationError(
        f"rootfs volume has neither squashfs nor ubifs magic "
        f"({data[:4].hex()})"
    )


# ---------------------------------------------------------------------------
# /proc/mtd census
# ---------------------------------------------------------------------------

def parse_proc_mtd(text: str) -> dict[str, dict]:
    """Parse `/proc/mtd` into {name: {index, size, erasesize}}.

    Names are the quoted trailing field; duplicates are refused (an
    ambiguous slot census is a conflict, never a guess).
    """
    partitions: dict[str, dict] = {}
    for line in text.splitlines()[1:]:
        line = line.strip()
        if not line:
            continue
        # mtd7: 03900000 00020000 "firmware1"
        dev, size, erasesize, name = line.split(None, 3)
        index = int(dev[:-1].removeprefix("mtd"))
        name = name.strip().strip('"')
        if name in partitions:
            raise VerificationError(f"duplicate mtd partition name: {name}")
        partitions[name] = {
            "index": index,
            "size": int(size, 16),
            "erasesize": int(erasesize, 16),
        }
    return partitions


def slot_pair_from_proc_mtd(text: str) -> dict:
    """Resolve the Zynq firmware1/firmware2 slot pair from /proc/mtd."""
    partitions = parse_proc_mtd(text)
    firmware1 = partitions.get("firmware1")
    firmware2 = partitions.get("firmware2")
    if firmware1 is None or firmware2 is None:
        return {
            "present": False,
            "partitions": sorted(partitions),
            "reason": "firmware1/firmware2 slot partitions are absent",
        }
    if firmware1["index"] >= firmware2["index"]:
        raise VerificationError(
            "firmware1 must precede firmware2 in the mtd census"
        )
    return {
        "present": True,
        "partitions": sorted(partitions),
        "firmware1": firmware1,
        "firmware2": firmware2,
    }


def destination_mtd_index(proc_mtd: str, target: str) -> int:
    slots = slot_pair_from_proc_mtd(proc_mtd)
    if not slots["present"]:
        raise VerificationError(slots["reason"])
    if slots["firmware1"]["index"] != 7 or slots["firmware2"]["index"] != 8:
        raise VerificationError("firmware slot partitions do not match the Zynq layout")
    first, second = slots["firmware1"], slots["firmware2"]
    if (not first["size"] or not first["erasesize"] or first["size"] % first["erasesize"]
            or (first["size"], first["erasesize"]) != (second["size"], second["erasesize"])):
        raise VerificationError("firmware slot sizes or erase geometry do not agree")
    if target not in ZYNQ_SLOT_MTDS:
        raise VerificationError("unrecognized destination slot selector")
    return ZYNQ_SLOT_MTDS[target][0]


# ---------------------------------------------------------------------------
# Env snapshot handling
# ---------------------------------------------------------------------------

def parse_env(text: str) -> dict[str, str]:
    """Parse a `fw_printenv` full dump into key/value pairs."""
    env: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key in env:
            raise VerificationError(f"duplicate env key in snapshot: {key}")
        env[key] = value
    return env


def flip_value(value: str) -> str:
    """The other slot value in the same platform vocabulary."""
    for current, other in SLOT_VALUE_VOCABULARIES:
        if current == value:
            return other
    raise VerificationError(
        f"slot selector value 0x{value!r} is outside every evidenced vocabulary"
    )


def selector_from_env(env: dict[str, str], keys: tuple[str, ...]) -> tuple[str, str]:
    """Find the first present selector key; return (key, value).

    Refuses when two selector keys disagree — an ambiguous boot
    selection is a conflict, never a guess.
    """
    found: list[tuple[str, str]] = [
        (key, env[key]) for key in keys if key in env
    ]
    if not found:
        raise VerificationError(
            "no slot selector key is set in the boot environment"
        )
    values = {value for _, value in found}
    if len(values) != 1:
        raise VerificationError(
            f"selector keys disagree: {found!r}"
        )
    return found[0]


def build_flip_script(env: dict[str, str], key: str, target_value: str) -> bytes:
    """Emit the minimal `fw_setenv --script` body for one selector flip.

    The script sets exactly ONE key — the selector — leaving every
    unrelated factory variable untouched (the am2 native OTA
    "unrelated keys must remain untouched" law). The value is validated
    against the allowlist before emission.
    """
    if key not in ALLOWED_SELECTOR_KEYS:
        raise VerificationError(f"selector key {key!r} is not admitted")
    if target_value not in {v for pair in SLOT_VALUE_VOCABULARIES for v in pair}:
        raise VerificationError(
            f"selector target value {target_value!r} is not admitted"
        )
    # libubootenv script ABI: `key=value` lines; NUL-terminated records.
    return f"{key}={target_value}\0".encode()


def classify_env_transition(before: dict[str, str], after: dict[str, str],
                            key: str, target_value: str) -> str:
    """Classify a post-flip readback: committed / unchanged / indeterminate.

    Mirrors the am2 native OTA classification law: only an exact
    post-mutation observation authorizes a `committed` verdict, and an
    unchanged environment is reported honestly so the caller can retry.
    Anything else is `indeterminate` — never a success claim.
    """
    if after.get(key) == target_value:
        return "committed"
    if after.get(key) == before.get(key):
        return "unchanged"
    return "indeterminate"


# ---------------------------------------------------------------------------
# Volume evidence (whole-slot reads handed in by the executor)
# ---------------------------------------------------------------------------

def verify_slot_volumes(kernel_bytes: bytes, rootfs_bytes: bytes,
                        rootfs_volume_bytes: int,
                        expected_kernel_sha256: str | None = None) -> dict:
    """Verify one rollback slot's kernel + rootfs evidence.

    `kernel_bytes` is the FULL kernel volume content and `rootfs_bytes`
    the rootfs volume's first bytes (at least 96). When the plan pinned
    a kernel digest (recorded at install time) it is enforced too.
    """
    header = verify_uimage(kernel_bytes)
    kind = verify_rootfs_magic(rootfs_bytes, rootfs_volume_bytes)
    evidence = {
        "kernel_uimage": {
            "payload_bytes": header["size"],
            "timestamp": header["timestamp"],
            "data_crc_ok": True,
        },
        "rootfs_kind": kind,
        "verified": True,
    }
    if expected_kernel_sha256 is not None:
        import hashlib
        digest = hashlib.sha256(kernel_bytes).hexdigest()
        if digest != expected_kernel_sha256:
            raise VerificationError(
                "kernel volume digest does not match the recorded install digest"
            )
        evidence["kernel_sha256_ok"] = True
    return evidence


def load_file_bytes(path: Path, max_bytes: int) -> bytes:
    """Bounded, symlink-refusing file read for evidence files."""
    st = path.lstat()
    if not st.st_mode & 0o100000:  # S_IFREG
        raise VerificationError(f"evidence path is not a regular file: {path}")
    if st.st_size > max_bytes:
        raise VerificationError(
            f"evidence file exceeds the {max_bytes}-byte bound: {path}"
        )
    return path.read_bytes()


# The rootfs member of DCENTOS_XIL1_S9_beta20261002.tar. A matching
# SquashFS prefix binds both the historical schema and its baked fallback.
DROP1_S9_ROOT_BYTES = 17747968
DROP1_S9_ROOT_SHA256 = "163549cbbda527313e4034cef3fe45ca89e10d66743ca30f9f4b495bb51e8cf9"
DROP1_S9_KERNEL_BYTES = 2844144
MAX_CONFIG_BYTES = 1024 * 1024


def drop1_s9_kernel_matches(raw):
    import hashlib
    return hashlib.sha256(raw[:DROP1_S9_KERNEL_BYTES]).hexdigest() == "8610c2f79597759e4262c8948398e3977599505a4c216bd32bf3cd2b40cd11a7"


def drop1_s9_root_matches(stream) -> bool:
    import hashlib

    digest = hashlib.sha256()
    remaining = DROP1_S9_ROOT_BYTES
    while remaining:
        chunk = stream.read(min(remaining, 128 * 1024))
        if not chunk:
            return False
        digest.update(chunk)
        remaining -= len(chunk)
    return digest.hexdigest() == DROP1_S9_ROOT_SHA256


def _schema_issue(schema, kind, value, path=""):
    """Return only pinned schema paths. Arbitrary TOML keys may contain secrets."""
    if kind.startswith("Vec<"):
        if not isinstance(value, list):
            return "wrong_type", path
        for item in value:
            issue = _schema_issue(schema, kind[4:-1], item, path + "[]")
            if issue:
                return issue
        return None
    if kind in schema["tagged"]:
        if not isinstance(value, dict):
            return "wrong_type", path
        tagged = schema["tagged"][kind]
        tag = value.get(tagged["tag"])
        if not isinstance(tag, str) or tag not in tagged["variants"]:
            return "unknown_variant", f"{path}.{tagged['tag']}"
        table = tagged["variants"][tag]
    else:
        table = schema["tables"].get(kind)
    if table is not None:
        if not isinstance(value, dict):
            return "wrong_type", path
        seen = set()
        for key, item in value.items():
            key = table.get("aliases", {}).get(key, key)
            if key not in table["fields"]:
                if table.get("strict"):
                    # These names belong to the candidate schema. For arbitrary
                    # input, identify the enclosing table without echoing it.
                    field = f"{path}.{key}" if path else key
                    if field in {"datum", "telemetry", "platform", "sv2.experimental_ack",
                                 "autotuner.schedule", "autotuner.night_power"}:
                        return "unknown_key", field
                    return "unknown_key", path or "<root>"
                continue
            field = f"{path}.{key}" if path else key
            if key in seen:
                return "duplicate_field", field
            seen.add(key)
            issue = _schema_issue(schema, table["fields"][key], item, field)
            if issue:
                return issue
        for key in table.get("required", []):
            if key not in seen:
                return "missing_field", f"{path}.{key}"
        return None
    if kind in schema["enums"]:
        valid = isinstance(value, str) and value in schema["enums"][kind]
    elif kind == "bool":
        valid = type(value) is bool
    elif kind == "String":
        valid = isinstance(value, str)
    elif kind in ("f32", "f64"):
        valid = type(value) in (int, float)
    else:
        signed = kind.startswith("i")
        bits = 32 if kind == "usize" else int(kind[1:])
        limit = 1 << (bits - int(signed))
        valid = type(value) is int and (-limit if signed else 0) <= value < limit
    return None if valid else ("invalid_value_type_or_range", path)


def destination_config_schema(root_matches: bool, data_mount: Path | None) -> dict:
    """Classify the selected bank before rollback admission and detachment."""
    import os
    import stat

    if not root_matches:
        return {"status": "unknown", "reason": "unrecognized_destination_rootfs"}
    if data_mount is None:
        return {"status": "unknown", "reason": "destination_data_unavailable"}
    try:
        directory = os.open(data_mount, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return {"status": "unknown", "reason": "destination_data_unavailable"}
    try:
        try:
            meta = os.stat("dcentrald.toml", dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            # The exact pinned image supplies the baked fallback only when the
            # primary is absent from the mounted destination data volume.
            return {"status": "compatible", "source": "baked", "schema": "drop1_s9"}
        if not stat.S_ISREG(meta.st_mode):
            return {"status": "incompatible", "reason": "not_bounded_regular_file"}
        fd = os.open("dcentrald.toml", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                     dir_fd=directory)
    except OSError:
        return {"status": "unknown", "reason": "destination_config_unreadable"}
    finally:
        os.close(directory)
    try:
        with os.fdopen(fd, "rb") as primary:
            meta = os.fstat(primary.fileno())
            if not stat.S_ISREG(meta.st_mode) or meta.st_size > MAX_CONFIG_BYTES:
                return {"status": "incompatible", "reason": "not_bounded_regular_file"}
            raw = primary.read(MAX_CONFIG_BYTES + 1)
    except OSError:
        return {"status": "unknown", "reason": "destination_config_unreadable"}
    if len(raw) > MAX_CONFIG_BYTES:
        return {"status": "incompatible", "reason": "config_too_large"}
    return inspect_drop1_bytes(raw)


def inspect_drop1_bytes(raw: bytes) -> dict:
    import json
    try:
        import tomllib
        schema = json.loads(Path(__file__).with_name("drop1_config_schema.json").read_bytes())
    except (ImportError, OSError, ValueError):
        return {"status": "unknown", "reason": "schema_reader_unavailable"}
    try:
        config = tomllib.loads(raw.decode("utf-8"))
        issue = _schema_issue(schema, schema["root"], config)
    except (ValueError, OverflowError):
        return {"status": "incompatible", "reason": "invalid_toml"}
    except RecursionError:
        return {"status": "unknown", "reason": "config_nesting_limit"}
    result = {"status": "compatible", "source": "primary", "schema": "drop1_s9"}
    if issue:
        result.update(status="incompatible", reason=issue[0], field=issue[1])
    return result


def active_data_bank(target_mtd: int) -> Path:
    """Prove the active /data mount belongs to the bank opposite the selector."""
    import re
    rows = [row.split() for row in Path("/proc/mounts").read_text().splitlines()]
    sources = [row[0] for row in rows if row[1:3] == ["/data", "ubifs"]]
    match = re.fullmatch(r"ubi(\d+):rootfs_data", sources[0]) if len(sources) == 1 else None
    if target_mtd not in (7, 8) or match is None:
        raise VerificationError("cannot establish the running data bank")
    mtd = Path(f"/sys/class/ubi/ubi{match[1]}/mtd_num").read_text().strip()
    if mtd != str(15 - target_mtd):
        raise VerificationError("rollback target conflicts with the running data bank")
    return Path("/data")


def bounded_primary(path: Path, private_owner=None) -> bytes:
    import os
    import stat
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(f.fileno())
        if private_owner is not None and (info.st_uid != private_owner or stat.S_IMODE(info.st_mode) != 0o600):
            raise VerificationError("upgrade snapshot must be private and owned by the updater")
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_CONFIG_BYTES:
            raise VerificationError("expected a bounded regular config file")
        raw = f.read(MAX_CONFIG_BYTES + 1)
    if len(raw) > MAX_CONFIG_BYTES:
        raise VerificationError("config grew beyond its bound")
    return raw


def rollback_repair(data, raw, active_data=None):
    """Prefer an original from this device, starting with the destination bank."""
    import os
    for bank in (data, active_data):
        if bank is None:
            continue
        try:
            snapshot = bounded_primary(bank / "dcentrald.toml.pre-0.11.0", private_owner=os.geteuid())
        except FileNotFoundError:
            continue
        if inspect_drop1_bytes(snapshot)["status"] == "compatible":
            return "restore_snapshot", snapshot

    # The only synthetic downgrade transform is the reviewed protocol field.
    # Parse before and after to prove the edit removed exactly that boolean.
    import re
    import tomllib
    try:
        doc = tomllib.loads(raw.decode())
        sv2 = doc.get("sv2")
        if not isinstance(sv2, dict) or type(sv2.get("experimental_ack")) is not bool:
            return None, None
        del sv2["experimental_ack"]
        lines = raw.splitlines(keepends=True)
        in_sv2 = False
        kept = []
        for line in lines:
            if line.lstrip().startswith(b"["):
                in_sv2 = bool(re.fullmatch(rb"\s*\[sv2\]\s*(?:#[^\n]*)?\s*", line))
            if not (in_sv2 and re.fullmatch(rb"\s*experimental_ack\s*=\s*(?:true|false)\s*(?:#[^\n]*)?\s*", line)):
                kept.append(line)
        clean = b"".join(kept)
        if tomllib.loads(clean.decode()) == doc and inspect_drop1_bytes(clean)["status"] == "compatible":
            return "remove_sv2_ack", clean
    except (ValueError, RecursionError):
        pass
    return None, None


def rollback_config_action(config, data, binding, plan, active_data=None):
    """Run after kernel/rootfs verification under the same transaction lock."""
    import hashlib
    import json
    from hmac import compare_digest
    status = config["status"]
    if status == "compatible":
        if plan.get("accept_incompatible_rollback_config"):
            raise VerificationError("destination has changed since acknowledgement")
        return "compatible", None
    if status != "incompatible" or data is None:
        raise VerificationError("destination config evidence unknown")
    raw = bounded_primary(data / "dcentrald.toml")
    if inspect_drop1_bytes(raw) != config:
        raise VerificationError("destination config changed during inspection")
    action, replacement = rollback_repair(data, raw, active_data)
    digest = hashlib.sha256(raw).hexdigest()
    token = hashlib.sha256(json.dumps([*binding, digest, config], sort_keys=True).encode()).hexdigest()
    consent = plan.get("accept_incompatible_rollback_config")
    if action and consent:
        raise VerificationError("a compatible repair is available; review the new destination plan")
    if action:
        return action, (digest, replacement)
    slot = binding[1]
    warning = (f"Slot {slot}: {config.get('field', '<document>')} ({config.get('reason')}). "
               "The historical image will boot management-only with mining disabled until config repair. "
               "Restore a compatible config through the previous image's dashboard, restart, and verify boot and mining separately. ")
    if (plan.get("target_id") != f"slot:{slot}" or plan.get("confirm_string_typed") != "ROLL BACK FIRMWARE"
            or not isinstance(consent, str) or not compare_digest(consent, token)):
        raise VerificationError(warning + f"Confirm this exact slot and pass --accept-incompatible-rollback-config {token}")
    return "acknowledged_incompatible", None


def install_rollback_repair(data, expected_digest, replacement):
    """Private original first; retry either observes it intact or refuses."""
    import hashlib
    import os
    import tempfile
    primary = data / "dcentrald.toml"
    original = bounded_primary(primary)
    if hashlib.sha256(original).hexdigest() != expected_digest:
        raise VerificationError("destination config changed before restoration")
    if inspect_drop1_bytes(replacement)["status"] != "compatible":
        raise VerificationError("replacement is incompatible with the destination")
    directory = os.open(data, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for raw, final, preserve in (
            (original, data / ("dcentrald.toml.pre-rollback-" + expected_digest), True),
            (replacement, primary, False),
        ):
            fd, name = tempfile.mkstemp(dir=data, prefix=".rollback-")
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(raw)
                    f.flush()
                    os.fsync(f.fileno())
                if preserve:
                    try:
                        os.link(name, final)
                    except FileExistsError:
                        if bounded_primary(final, private_owner=os.geteuid()) != raw:
                            raise VerificationError("original config backup conflicts")
                else:
                    os.replace(name, final)
                os.fsync(directory)
            finally:
                Path(name).unlink(missing_ok=True)
    finally:
        os.close(directory)

#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Wrap a DCENT_OS capsule into the stock Bitmain web-UI upgrade container.

Wave 16 lane ``stock-upgrade-re``. This tool is the PACKAGER ONLY: it takes
an existing capsule built by the established rails (``build_release_capsule.sh``
and friends) and produces the container the stock web-UI upgrade handler
expects for exactly those board generations where reverse engineering shows
acceptance is achievable WITHOUT Bitmain-held signing keys.

Per-generation verdicts (
for the full acceptance matrix and corpus citations):

======================  ==========================  =============================
generation             container                   verdict
======================  ==========================  =============================
am1-s9-xil-era-a       legacy tar.gz + runme.sh     ACCEPTED (buildable)
am1-s9-xil-era-b       legacy tar.gz + runme.sh     REFUSED: runme.sh.sig must
                                                   verify against the device
                                                   key /etc/bitmain-pub.pem
am2-xil-legacy-om      legacy tar.gz + runme.sh     REFUSED: same device-key
                                                   wall (S17/T17/S9se OM era)
am2-xil-bmu            update.bmu                   REFUSED: FileParser RSA
                                                   chain vs /etc/bitmain.pub
am3-aml-bmu            update.bmu                   REFUSED: same wall
am3-bb-bmu             update.bmu                   REFUSED: same wall
cv-bmu                 update.bmu                   REFUSED: same wall
aml-sd-burn            aml_sdc_burn / .ENC image    REFUSED: Amlogic ROM-level
                                                   cryptographic container
======================  ==========================  =============================

Refusals are precise and honest: where a generation enforces signatures we
cannot honestly satisfy, this tool REFUSES with a diagnostic and points at
the SD/SSH recovery rails from the install atlas. No key-forgery, no
signature bypass, no handler-overwrite payload is ever generated.

Determinism: identical inputs produce a byte-identical container (sorted
members, mtime-0 tar, mtime-0 gzip). Output is no-replace.

The on-target installer is NEVER invented here: ``--installer`` must point
at a POSIX sh entry (the capsule rails' stage1-style script) which travels
inside the container and is executed by the generated wrapper.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import re
import sys
import tarfile
from dataclasses import dataclass, field
from pathlib import Path

# ---------------------------------------------------------------------------
# Generation registry (clean-room: our words, derived from corpus RE)
# ---------------------------------------------------------------------------

ERA_A_OPEN = "accepted: legacy container rides the stock handler"

GENERATIONS: dict[str, dict[str, str]] = {
    "am1-s9-xil-era-a": {
        "container": "legacy tar.gz (runme.sh + fw.tar.gz + version_number + ubi_info)",
        "verdict": ERA_A_OPEN,
        "wall": "",
        "route": "stock web UI (System -> Upgrade) on pre-2019-07-31 stock firmware",
    },
    "am1-s9-xil-era-b": {
        "container": "legacy tar.gz + runme.sh.sig",
        "verdict": "refused: signature-walled",
        "wall": (
            "stock upgrade.cgi verifies runme.sh.sig with RSA-SHA256 against the "
            "device key /etc/bitmain-pub.pem (present in 2019-07-31+ rootfs) and "
            "blocks known installer md5s via /etc/blacklist; the stock OpenSSL "
            "1.0.1g binary returns exit code 1 for missing key, garbage key, "
            "missing signature and wrong signature (qemu-user verified), so the "
            "handler's `res -eq 1` check fails closed"
        ),
        "route": "SD boot (JP4) or SSH bootstrap per the install atlas",
    },
    "am2-xil-legacy-om": {
        "container": "legacy tar.gz + runme.sh.sig (S17/S17+/T17/S9se/S15 OM era)",
        "verdict": "refused: signature-walled",
        "wall": (
            "same upgrade.cgi device-key wall as am1-s9-xil-era-b, shipped on the "
            "S17/T17-generation OM firmware (T17 2020-04 handler verified in corpus)"
        ),
        "route": "SD boot or SSH bootstrap per the install atlas",
    },
    "am2-xil-bmu": {
        "container": "update.bmu (S19/S19 Pro/S19i/S19a/T19 incl. hydro, 2020-2024)",
        "verdict": "refused: signature-walled",
        "wall": (
            "upgrade.cgi delegates to daemonc -> updateporc.sh -> FileParser, which "
            "enforces the BMU hash table plus an RSA-2048 chain: miner.pem.sig must "
            "verify against the device root key /etc/bitmain.pub and every payload "
            "component carries a miner.pem signature"
        ),
        "route": "SSH A/B sysupgrade rail (zynq_ubi_fw_setenv) or SD per the atlas",
    },
    "am3-aml-bmu": {
        "container": "update.bmu (S19j Pro AML / S19k / S19k Pro / S21 family)",
        "verdict": "refused: signature-walled",
        "wall": (
            "identical BMU + FileParser RSA chain as am2-xil-bmu, shipped per board "
            "in the merge packages (AMLCtrl BHB42/56 confirmed in corpus)"
        ),
        "route": "SSH host-rootfs-window rail or authorized SD media per the atlas",
    },
    "am3-bb-bmu": {
        "container": "update.bmu (S19j Pro BBCtrl)",
        "verdict": "refused: signature-walled",
        "wall": (
            "identical BMU + FileParser RSA chain; BBCtrl ships in the same merge "
            "packages (BHB42XXX/BHB42601 confirmed in corpus)"
        ),
        "route": "am3-bb SD first-install capsule rail (nvdata kernel window)",
    },
    "cv-bmu": {
        "container": "update.bmu (S19j Pro / S19k Pro / S19 XP CVCtrl)",
        "verdict": "refused: signature-walled",
        "wall": (
            "identical BMU + FileParser RSA chain; CVCtrl (CVITEK CV183x) ships in "
            "the same merge packages (BHB42XXX confirmed in corpus)"
        ),
        "route": "SSH safe-sysupgrade eMMC rail or authorized SD media per the atlas",
    },
    "aml-sd-burn": {
        "container": "aml_sdc_burn.UBOOT.ENC + aml_upgrade_package_enc.img",
        "verdict": "refused: signature-walled",
        "wall": (
            "the Amlogic ROM-level sdcard-burn container (.ENC images) is "
            "cryptographically sealed by the SoC boot chain; third-party rides "
            "require Amlogic-encrypted images (observed interface only)"
        ),
        "route": "DCENT AML transition capsule rail over SSH, or authorized SD media",
    },
}

SUPPORTED_BUILD_GENERATIONS = ("am1-s9-xil-era-a",)

# Stock floor observed in the 2019-07-31 handler: the numeric `version`
# member inside fw.tar.gz must compare >= 4000.
STOCK_VERSION_FLOOR = 4000

# Naming law of the distributed packages: version_number file observed as
# e.g. "V1.3.58"; the distributed filename embeds the numeric fw version
# (Antminer-<MODEL>-user-OM-<YYYYMMDDHHMM>-sig_<version>.tar.gz).
_VERSION_NUMBER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$")
_FW_VERSION_RE = re.compile(r"^[0-9]+$")

MAX_INSTALLER_BYTES = 4 * 1024 * 1024
MAX_CAPSULE_BYTES = 256 * 1024 * 1024

_UBI_INFO_TEXT = (
    "DCENT_OS stock web-UI container (generation am1-s9-xil-era-a).\n"
    "Members and validation characterized in "
    "\n"
)

# Generated wrapper (our code, clean-room). The stock handler runs
# `sh runme.sh` with stderr already redirected to /tmp/upgrade_result and
# treats ANY content there as failure, so the wrapper must keep the success
# path silent: all output goes to a private log and /tmp/upgrade_result is
# appended to ONLY on failure.
_RUNME_TEMPLATE = """#!/bin/sh
# DCENT_OS stock web-UI upgrade wrapper (generation am1-s9-xil-era-a).
# Packaged by build_stock_upgrade_image.py; on-target semantics are owned by
# install/stage1.sh from the capsule rails. The stock handler treats any
# bytes in /tmp/upgrade_result as failure, so this wrapper stays silent on
# success and appends a diagnostic ONLY on failure.
LOG=/tmp/dcent-stock-ui.log
exec >>"$LOG" 2>&1
fail() {
    echo "DCENT: $1" >> /tmp/upgrade_result
    exit 1
}
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
[ -f "$here/fw.tar.gz" ] || fail "container missing fw.tar.gz"
rm -rf /tmp/dcent-stock-ui
mkdir -p /tmp/dcent-stock-ui || fail "cannot create staging dir"
tar zxf "$here/fw.tar.gz" -C /tmp/dcent-stock-ui || fail "cannot extract fw.tar.gz"
[ -f /tmp/dcent-stock-ui/version ] || fail "payload missing version"
[ -f /tmp/dcent-stock-ui/install/stage1.sh ] || fail "payload missing install/stage1.sh"
payload=$(ls /tmp/dcent-stock-ui/payload/*.tar* 2>/dev/null | head -n 1)
[ -n "$payload" ] || fail "payload capsule missing"
DCENT_STOCK_UI_PAYLOAD="$payload"
export DCENT_STOCK_UI_PAYLOAD
sh /tmp/dcent-stock-ui/install/stage1.sh
rc=$?
[ $rc -eq 0 ] || fail "stage1 failed with status $rc"
exit 0
"""


class StockUpgradeBuildError(ValueError):
    """Raised when inputs violate the container contract or the build is refused."""


def _fail(message: str) -> None:
    print(f"ERROR: {message}", file=sys.stderr)
    raise StockUpgradeBuildError(message)


# ---------------------------------------------------------------------------
# Deterministic archive helpers
# ---------------------------------------------------------------------------

def _deterministic_tar_bytes(members: list[tuple[str, bytes, int]]) -> bytes:
    """Sorted, mtime-0 tar of (name, data, mode) triples; no symlinks ever."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tar:
        for name, data, mode in sorted(members, key=lambda m: m[0]):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 0
            info.mode = mode
            info.type = tarfile.REGTYPE
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _gzip_zero_mtime(data: bytes) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz:
        gz.write(data)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# Stock-handler parse oracle (clean-room re-implementation of the documented
# validation logic; parse-only, never executes anything)
# ---------------------------------------------------------------------------

@dataclass
class OracleResult:
    accepted: bool
    reasons: list[str] = field(default_factory=list)

    def note(self, reason: str) -> None:
        self.reasons.append(reason)


def _tar_members(path: Path) -> list[tarfile.TarInfo]:
    with tarfile.open(path, "r:gz") as tar:
        return tar.getmembers()


def _normalize(name: str) -> str:
    """Stock handlers extract relative trees; normalize './x' to 'x'."""
    parts = [part for part in name.split("/") if part not in ("", ".", "..")]
    return "/".join(parts)


def _read_member(path: Path, name: str, limit: int = 1024 * 1024) -> bytes | None:
    with tarfile.open(path, "r:gz") as tar:
        try:
            handle = tar.extractfile(name)
        except KeyError:
            return None
        if handle is None:
            return None
        return handle.read(limit)


def validate_legacy_container(
    path: Path,
    *,
    era: str,
    blacklist_md5: set[str] | None = None,
    signature_verifier=None,
) -> OracleResult:
    """Parse-only emulation of the stock legacy upgrade.cgi validation.

    ``era="a"`` models the pre-2019-07-31 handler: readable tar, members
    ``ubi_info`` and ``runme.sh`` present, no other checks (the window our
    live-proven 2026-03-18 procedure used). ``era="b"`` models the
    2019-07-31+ handler exactly: symlink members refused, runme.sh.sig
    required and verified with RSA-SHA256 against the device key (only an
    openssl exit code of exactly 1 fails, which qemu-user measurement showed
    is every failure mode of the stock OpenSSL 1.0.1g), md5 blacklist, and
    the numeric ``version`` member inside fw.tar.gz must compare >= 4000.

    ``signature_verifier(runme_sh_bytes, sig_bytes) -> int`` returns the
    openssl exit code (0 verified, 1 failure). Default: no device key present
    on the verifying host, i.e. unsigned containers fail era-b.
    """
    result = OracleResult(accepted=False)
    if era not in ("a", "b"):
        raise ValueError(f"unknown era: {era!r}")

    try:
        members = _tar_members(path)
    except Exception as exc:  # noqa: BLE001 - parse oracle reports, not raises
        result.note(f"not a readable gzip tar: {exc}")
        return result

    names = [_normalize(m.name) for m in members if m.isfile()]
    member_map = {_normalize(m.name): m for m in members}

    if era == "b":
        symlinks = [m.name for m in members if m.issym() or m.islnk()]
        if symlinks:
            result.note(f"tarball contains symbol link: {sorted(symlinks)}")
            return result

    if "ubi_info" not in names:
        result.note("Incorrect firmware no ubi_info!!!")
    has_runme = "runme.sh" in names
    if not has_runme:
        result.note("Incorrect firmware!!!! (no runme.sh)")

    if era == "b":
        if "runme.sh.sig" not in names:
            result.note("Cannot Find Signature!!! (no runme.sh.sig)")
        elif has_runme:
            runme = _read_member(path, member_map["runme.sh"].name) or b""
            sig = _read_member(path, member_map["runme.sh.sig"].name) or b""
            if signature_verifier is None:
                result.note("Installer Not Signtured!!! (no device key -> openssl rc=1)")
            else:
                code = signature_verifier(runme, sig)
                # Stock law: ONLY exit code 1 fails. Measured stock OpenSSL
                # returns 1 for every failure mode, so unsigned fails closed;
                # non-1 non-0 codes (never observed on stock) are accepted,
                # faithfully to the handler's `res -eq 1` comparison.
                if code == 1:
                    result.note(f"Installer Not Signtured!!! (openssl rc={code})")
        if blacklist_md5 and has_runme:
            runme = _read_member(path, member_map["runme.sh"].name) or b""
            digest = hashlib.md5(runme).hexdigest()  # noqa: S324 - stock law
            if digest in blacklist_md5:
                result.note("CANNOT USE THIS RUNME!!! (md5 blacklisted)")

    if era == "b" and "fw.tar.gz" in names:
        fw_bytes = _read_member(path, member_map["fw.tar.gz"].name, MAX_CAPSULE_BYTES)
        if fw_bytes is None:
            result.note("cannot read fw.tar.gz")
        else:
            try:
                with tarfile.open(fileobj=io.BytesIO(fw_bytes), mode="r:gz") as fw:
                    try:
                        version_handle = fw.extractfile("version")
                    except KeyError:
                        version_handle = None
                    if version_handle is None:
                        result.note("tar ball does not contain version")
                    else:
                        raw = version_handle.read(64).decode("ascii", "replace").strip()
                        if not _FW_VERSION_RE.match(raw):
                            result.note(f"version not numeric: {raw!r}")
                        elif int(raw) < STOCK_VERSION_FLOOR:
                            result.note(f"lower version!!! ({raw} < {STOCK_VERSION_FLOOR})")
            except Exception as exc:  # noqa: BLE001
                result.note(f"fw.tar.gz unreadable: {exc}")

    result.accepted = not result.reasons
    return result


BMU_MAGIC = bytes([0x26, 0x01, 0x02, 0x00])


def looks_like_bmu(path: Path) -> bool:
    """Classify a file as a BMU container (observed header law).

    Observed corpus shape: 24-byte little-endian header starting with
    26 01 02 00, immediately followed by the inline PEM public key at
    offset 0x18 ('-----BEGIN PUBLIC KEY-----').
    """
    try:
        with open(path, "rb") as handle:
            head = handle.read(0x40)
    except OSError:
        return False
    return head.startswith(BMU_MAGIC) and head[0x18:0x3B].startswith(b"-----BEGIN PUBLIC KEY-----")


def bmu_refusal_reason() -> str:
    return (
        "BMU containers are validated by the stock FileParser with an RSA-2048 "
        "chain against the device root key /etc/bitmain.pub; DCENT cannot "
        "honestly produce miner.pem.sig under Bitmain's key"
    )


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------

def _check_readable_capsule(path: Path) -> int:
    if not path.is_file():
        _fail(f"capsule not found: {path}")
    size = path.stat().st_size
    if size == 0:
        _fail(f"capsule is empty: {path}")
    if size > MAX_CAPSULE_BYTES:
        _fail(f"capsule exceeds {MAX_CAPSULE_BYTES} bytes: {path}")
    try:
        with tarfile.open(path, "r:*") as tar:
            names = tar.getnames()
    except Exception as exc:  # noqa: BLE001
        _fail(f"capsule is not a readable tar archive ({path}): {exc}")
    if not names:
        _fail(f"capsule tar has no members: {path}")
    return size


def _check_installer(path: Path) -> bytes:
    if not path.is_file():
        _fail(f"installer not found: {path} (--installer is mandatory; the builder never invents on-target behavior)")
    data = path.read_bytes()
    if not data:
        _fail(f"installer is empty: {path}")
    if len(data) > MAX_INSTALLER_BYTES:
        _fail(f"installer exceeds {MAX_INSTALLER_BYTES} bytes: {path}")
    if b"\x00" in data:
        _fail(f"installer is not a text script (NUL byte): {path}")
    if not (data.startswith(b"#!") or data.lstrip().startswith(b"#!")):
        # POSIX sh fragments without shebang are legal for `sh stage1.sh`
        # invocation, so only hard binary content is refused.
        text = data.decode("utf-8", "replace")
        if "\x1b" in text:
            _fail(f"installer does not look like a shell script: {path}")
    return data


def _check_fw_version(raw: str) -> int:
    if not _FW_VERSION_RE.match(raw):
        _fail(f"--fw-version must be a plain non-negative integer, got {raw!r}")
    value = int(raw)
    if value < STOCK_VERSION_FLOOR:
        _fail(
            f"--fw-version {value} is below the stock floor {STOCK_VERSION_FLOOR} "
            "(the 2019-07-31 handler rejects `lower version!!!`)"
        )
    return value


def _check_package_version(raw: str) -> str:
    if not _VERSION_NUMBER_RE.match(raw):
        _fail(f"--package-version must match {_VERSION_NUMBER_RE.pattern}, got {raw!r}")
    return raw


# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------

def build_stock_upgrade_image(
    *,
    generation: str,
    capsule_path: Path,
    installer_path: Path,
    output_path: Path,
    fw_version: str,
    package_version: str,
    plan_only: bool = False,
) -> dict:
    if generation not in GENERATIONS:
        _fail(
            f"unknown generation {generation!r}; known: {', '.join(sorted(GENERATIONS))}"
        )
    spec = GENERATIONS[generation]
    if generation not in SUPPORTED_BUILD_GENERATIONS:
        _fail(
            f"generation {generation} is {spec['verdict']}: {spec['wall']} "
            f"| route instead: {spec['route']}"
        )

    capsule_bytes_path = Path(capsule_path)
    installer = Path(installer_path)
    output = Path(output_path)

    version = _check_fw_version(fw_version)
    package = _check_package_version(package_version)

    if looks_like_bmu(capsule_bytes_path):
        _fail(
            "the input capsule looks like a BMU container; the builder wraps "
            "DCENT capsules, it does not re-seal third-party BMU files"
        )
    capsule_size = _check_readable_capsule(capsule_bytes_path)
    installer_bytes = _check_installer(installer)

    capsule_data = capsule_bytes_path.read_bytes()
    capsule_name = capsule_bytes_path.name
    payload_member = f"payload/{capsule_name}"

    inner_members: list[tuple[str, bytes, int]] = [
        ("version", f"{version}\n".encode("ascii"), 0o644),
        (payload_member, capsule_data, 0o644),
        ("install/stage1.sh", installer_bytes, 0o755),
    ]
    fw_tar_gz = _gzip_zero_mtime(_deterministic_tar_bytes(inner_members))

    outer_members: list[tuple[str, bytes, int]] = [
        ("runme.sh", _RUNME_TEMPLATE.encode("ascii"), 0o755),
        ("fw.tar.gz", fw_tar_gz, 0o644),
        ("ubi_info", _UBI_INFO_TEXT.encode("ascii"), 0o644),
        ("version_number", f"{package}\n".encode("ascii"), 0o644),
    ]
    container = _gzip_zero_mtime(_deterministic_tar_bytes(outer_members))

    manifest = {
        "generation": generation,
        "container_members": [m[0] for m in outer_members],
        "fw_tar_members": [m[0] for m in inner_members],
        "fw_version": version,
        "package_version": package,
        "capsule_member": payload_member,
        "capsule_bytes": capsule_size,
        "capsule_sha256": hashlib.sha256(capsule_data).hexdigest(),
        "container_sha256": hashlib.sha256(container).hexdigest(),
        "container_bytes": len(container),
        "stock_route": spec["route"],
    }

    if plan_only:
        return manifest

    if output.exists():
        _fail(f"output exists (no-replace policy): {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(container)

    # Post-build proof: our own container must pass the era-a oracle and be
    # refused by the era-b oracle (it is honestly unsigned).
    era_a = validate_legacy_container(output, era="a")
    era_b = validate_legacy_container(output, era="b")
    manifest["oracle_era_a"] = "accept" if era_a.accepted else f"reject: {era_a.reasons}"
    manifest["oracle_era_b"] = "reject" if not era_b.accepted else "accept"
    if not era_a.accepted:
        output.unlink(missing_ok=True)
        _fail(f"built container failed the era-a parse oracle: {era_a.reasons}")
    if era_b.accepted:
        output.unlink(missing_ok=True)
        _fail("built container unexpectedly passed the era-b oracle (unsigned must be refused)")
    return manifest


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Wrap a DCENT_OS capsule into the stock web-UI upgrade container.",
    )
    parser.add_argument("--generation", help="board generation key (see --list)")
    parser.add_argument("--capsule", type=Path, help="existing DCENT_OS capsule (tar)")
    parser.add_argument("--installer", type=Path,
                        help="POSIX sh stage1-style installer owned by the capsule rails")
    parser.add_argument("--fw-version",
                        help=f"numeric firmware version >= {STOCK_VERSION_FLOOR} (stock floor)")
    parser.add_argument("--package-version", default="",
                        help="version_number file content (default V<fw-version>)")
    parser.add_argument("--output", type=Path, help="output container path (no-replace)")
    parser.add_argument("--plan", action="store_true", help="print the manifest, write nothing")
    parser.add_argument("--list", action="store_true", help="list generations and verdicts")
    args = parser.parse_args(argv)

    if args.list:
        for name in sorted(GENERATIONS):
            spec = GENERATIONS[name]
            marker = "BUILDABLE" if name in SUPPORTED_BUILD_GENERATIONS else "REFUSED  "
            print(f"{marker}  {name:22s} {spec['verdict']}")
            if spec["wall"]:
                print(f"          wall: {spec['wall']}")
            print(f"          route: {spec['route']}")
        return 0

    missing = [
        flag for flag, value in (
            ("--generation", args.generation),
            ("--capsule", args.capsule),
            ("--installer", args.installer),
            ("--fw-version", args.fw_version),
        ) if not value
    ]
    if missing:
        parser.error(f"the following arguments are required (or pass --list): {', '.join(missing)}")

    package_version = args.package_version or f"V{args.fw_version}"
    default_output = Path(
        f"dcent-stock-upgrade-{args.generation}-{package_version}.tar.gz"
    )
    output = args.output or default_output

    try:
        manifest = build_stock_upgrade_image(
            generation=args.generation,
            capsule_path=args.capsule,
            installer_path=args.installer,
            output_path=output,
            fw_version=args.fw_version,
            package_version=package_version,
            plan_only=args.plan,
        )
    except StockUpgradeBuildError:
        return 2

    import json

    print(json.dumps(manifest, indent=2, sort_keys=True))
    if not args.plan:
        print(f"OK: wrote {output} ({manifest['container_bytes']} bytes)")
        print(f"    era-a oracle: {manifest['oracle_era_a']}; era-b oracle: {manifest['oracle_era_b']} (honest unsigned refusal)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Prepare the exact SDK AUP signing input or assemble a custodian's signature."""
import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
from uuid import UUID

from build_nano3s_sdk import (
    AUP_MAX_BYTES, FLASH_FILENAME, MODEL, NAND_SLOTS, OTA_TARGETS, SDK_LAB_PUBLIC, SDK_RELEASE, SDK_REVISION,
    parse_k230_aup, sha256_file, verify_bundle, verify_sdk_signature,
)
from dcent_toolbox.core.k230_aup import K230AupItemSpec, build_k230_aup

PAYLOADS = {
    "uboot": "linux/uboot/fn_ug_u-boot.bin", "uboot_env": "linux/uboot/spinand.env",
    "linux": "linux/linux_system.bin", "rootfs": "rootfs.ubi", "app": "app.ubi",
}
PUBLIC = re.compile(rb"-----BEGIN PUBLIC KEY-----([A-Za-z0-9+/=\s]+)-----END PUBLIC KEY-----")
SIGNED_BYTES = 1192
SIG_BYTES = 128
HEADER_BYTES = 2048


def public_der(path):
    text = path.read_bytes()
    match = PUBLIC.fullmatch(text.strip())
    if not match:
        raise ValueError("expected one public SubjectPublicKeyInfo verifier")
    # Check that the parser accepts this as an RSA-1024 public key.
    der = base64.b64decode(b"".join(match[1].split()), validate=True)
    from cryptography.hazmat.primitives.serialization import load_der_public_key
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
    key = load_der_public_key(der)
    if not isinstance(key, RSAPublicKey) or key.key_size != SIG_BYTES * 8:
        raise ValueError("Nano 3S requires an RSA-1024 public verifier")
    return der


def check_profile(public, profile):
    key = public_der(public)
    if profile not in ("lab", "production"):
        raise ValueError("unknown signing profile")
    if profile == "production" and key == public_der(SDK_LAB_PUBLIC):
        raise ValueError("development authority cannot sign the production profile")
    return key


def prepare(root, firmware, public, profile, epoch, suffix, image_type, dest):
    key = check_profile(public, profile)
    if not re.fullmatch(r"dcent[0-9a-f]{12}", suffix) or image_type not in ("dbg", "release"):
        raise ValueError("invalid build suffix or image type")
    installed = firmware.read_bytes()
    embedded = {base64.b64decode(b"".join(m[1].split()), validate=True)
                for m in PUBLIC.finditer(installed)}
    if key not in embedded or (profile == "production" and public_der(SDK_LAB_PUBLIC) in embedded):
        raise ValueError("installed mm_miner verifier does not match the selected profile")
    stamp = datetime.fromtimestamp(epoch, tz=timezone.utc)
    version = f"Avalon_Nano3s_{image_type}_OTA_{stamp:%Y%m%d}01_{SDK_REVISION[:8]}_{suffix}"
    if len(version) >= 64:
        raise ValueError("firmware version exceeds SDK header capacity")
    items = []
    for name, relative in PAYLOADS.items():
        a, b = NAND_SLOTS[f"{name}_a"], NAND_SLOTS[f"{name}_b"]
        with (root / relative).open("rb") as f:
            data = f.read(a[1] + 1)
        if not 0 < len(data) <= a[1]:
            raise ValueError(f"invalid payload size for {name}")
        items.append(K230AupItemSpec(name, data.ljust((len(data) + 31) // 32 * 32, b"\0"), a, b))
    raw = bytearray(build_k230_aup(items, product="Nano3s", hardware_tag="N_MM1v1_X1",
                                   software_tag="MM319", build_time=stamp.strftime("%Y-%m-%d %H:%M:%S"),
                                   firmware_name=version))
    struct.pack_into(">II", raw, 0x40, len(items), len(raw))
    raw[0xa8:0xab] = b"OTA"
    manifest = {
        "dcent_release": "0.11.0", "sdk": SDK_RELEASE, "board": "N_MM1v1_X1/MM319",
        "artifact_maturity": "experimental", "profile": profile, "suffix": suffix, "epoch": epoch,
        "header_sha256": hashlib.sha256(raw[:SIGNED_BYTES]).hexdigest(),
        "payloads_sha256": hashlib.sha256(raw[HEADER_BYTES:]).hexdigest(),
        "mm_miner_sha256": hashlib.sha256(installed).hexdigest(),
        "verifier_spki_sha256": hashlib.sha256(key).hexdigest(),
    }
    # Publish the directory only after every input and digest is available.
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        complete = Path(tmp) / "prepared"
        complete.mkdir()
        (complete / "verifier.der").write_bytes(key)
        (complete / "mm_miner").write_bytes(installed)
        (complete / "header").write_bytes(raw[:SIGNED_BYTES])
        (complete / "payloads").write_bytes(raw[HEADER_BYTES:])
        (complete / "build-inputs.json").write_text(json.dumps(manifest, indent=2) + "\n")
        if dest.exists():
            raise ValueError("prepared directory already exists")
        complete.rename(dest)


def finalize(prepared, signature, public, profile, output):
    key = check_profile(public, profile)
    manifest = json.loads((prepared / "build-inputs.json").read_text())
    if (prepared / "verifier.der").read_bytes() != key:
        raise ValueError("retained verifier differs from externally supplied authority")
    if sha256_file(prepared / "mm_miner") != manifest.get("mm_miner_sha256"):
        raise ValueError("retained miner differs from producer manifest")
    header = (prepared / "header").read_bytes()
    with (prepared / "payloads").open("rb") as f:
        payloads = f.read(AUP_MAX_BYTES + 1)
    sig = signature.read_bytes()
    if len(header) != SIGNED_BYTES or len(sig) != SIG_BYTES or len(payloads) + HEADER_BYTES > AUP_MAX_BYTES:
        raise ValueError("invalid length for retained package fields")
    if manifest.get("sdk") != SDK_RELEASE or manifest.get("profile") != profile or any(
        hashlib.sha256(data).hexdigest() != manifest.get(field) for field, data in (
            ("header_sha256", header), ("payloads_sha256", payloads), ("verifier_spki_sha256", key),
        )
    ):
        raise ValueError("retained inputs differ from producer manifest or authority")
    data = (header + sig).ljust(HEADER_BYTES, b"\xff") + payloads
    verify_sdk_signature(data, public)
    pkg = parse_k230_aup(data)
    if (pkg.vendor, pkg.product, pkg.soc, pkg.hardware_tag, pkg.software_tag) != (
        "canaan", "Nano3s", "k230", "N_MM1v1_X1", "MM319",
    ) or data[0xA8:0xB8].rstrip(b"\0") != b"OTA" or (
        tuple(item.name for item in pkg.items) != OTA_TARGETS
        or struct.unpack_from(">II", data, 0x40) != (len(OTA_TARGETS), len(data))
    ):
        raise ValueError("unexpected candidate board, type or component count")
    for item in pkg.items:
        if (item.nand_a, item.nand_b) != (NAND_SLOTS[item.name + "_a"], NAND_SLOTS[item.name + "_b"]):
            raise ValueError("unexpected candidate component geometry")
    with tempfile.NamedTemporaryFile(dir=output.parent) as tmp:
        tmp.write(data)
        tmp.flush()
        os.fsync(tmp.fileno())
        os.link(tmp.name, output)


def compare_native(left, right):
    manifests = []
    runs = []
    for prepared in (left, right):
        frozen = prepared / "build-inputs.json"
        run = json.loads((prepared / "producer-run.json").read_text())
        if (run.get("schema") != "dcent.nano3s.native-preparation.v1"
                or run.get("inputs_sha256") != sha256_file(frozen)
                or UUID(run["id"]).version != 4):
            raise ValueError("native preparation record does not bind these inputs")
        runs.append(run)
        manifest = json.loads(frozen.read_text())
        flash = manifest["kdimg_gz"]
        if not FLASH_FILENAME.fullmatch(flash["name"]):
            raise ValueError("invalid retained KDIMG name")
        for f, want in ((prepared / flash["name"], flash["sha256"]),
                        (prepared / "header", manifest["header_sha256"]),
                        (prepared / "mm_miner", manifest["mm_miner_sha256"]),
                        (prepared / "verifier.der", manifest["verifier_spki_sha256"]),
                        (prepared / "payloads", manifest["payloads_sha256"])):
            if sha256_file(f) != want:
                raise ValueError(f"changed producer input: {f.name}")
        manifests.append(manifest)
    if left.samefile(right) or runs[0]["id"] == runs[1]["id"]:
        raise ValueError("the same native preparation was supplied twice")
    if manifests[0] != manifests[1]:
        raise ValueError("the two native preparation outputs differ")
    return {**manifests[0], "native_producer_runs": runs}


def finalize_bundle(first, second, signature, public, output):
    manifest = compare_native(first, second)
    flash = manifest["kdimg_gz"]["name"]
    name = flash.removesuffix(".kdimg.gz") + ".aup"
    if output.exists():
        raise ValueError("output bundle already exists")
    with tempfile.TemporaryDirectory(dir=output.parent) as folder:
        bundle = Path(folder) / "bundle"
        bundle.mkdir()
        finalize(first, signature, public, "production", bundle / name)
        shutil.copyfile(first / flash, bundle / flash)
        receipt = {**manifest, "qualification": "rc-build", "model": MODEL,
                   "ota_signing": "production-rsa1024",
                   "artifacts": {n: sha256_file(bundle / n) for n in (flash, name)}}
        (bundle / "build.json").write_text(json.dumps(receipt, indent=2) + "\n")
        verify_bundle(bundle, public, "production")
        bundle.rename(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    prep = sub.add_parser("prepare")
    for name in ("root", "mm-miner"):
        prep.add_argument("--" + name, type=Path, required=True)
    prep.add_argument("--epoch", type=int, required=True)
    prep.add_argument("--suffix", required=True)
    prep.add_argument("--image-type", choices=["dbg", "release"], required=True)
    finish = sub.add_parser("finalize")
    finish.add_argument("--signature", type=Path, required=True)
    finish.add_argument("--output", type=Path, required=True)
    finish.add_argument("--second-native-build", type=Path,
                        help="verify the second WP-33 build and output a complete production bundle")
    for p in (prep, finish):
        p.add_argument("--prepared", type=Path, required=True)
        p.add_argument("--trusted-public", type=Path, required=True)
        p.add_argument("--profile", choices=["lab", "production"], required=True)
    args = parser.parse_args()
    try:
        if args.action == "prepare":
            prepare(args.root, args.mm_miner, args.trusted_public, args.profile, args.epoch,
                    args.suffix, args.image_type, args.prepared)
        elif args.second_native_build:
            if args.profile != "production":
                parser.error("--second-native-build requires the production profile")
            finalize_bundle(args.prepared, args.second_native_build, args.signature,
                            args.trusted_public, args.output)
        else:
            finalize(args.prepared, args.signature, args.trusted_public, args.profile, args.output)
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"Nano 3S producer failed: {exc}\n")


if __name__ == "__main__":
    main()

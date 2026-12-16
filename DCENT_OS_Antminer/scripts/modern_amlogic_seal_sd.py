#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Seal the qualified S21 DEVELOPMENT card for compiler-free Toolbox intake.

Only the exact TEST model-key card is admitted. The explicit envelope signing
authority is separate from package/runtime authority and consumer trust. No
image is built, booted or written to a device, and no private SSH key is copied.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "dcent-toolbox/src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from dcent_toolbox.core import modern_amlogic_native_sd as envelope  # noqa: E402
from dcent_toolbox.core import current_sd_copy as ordinary  # noqa: E402
import modern_amlogic_managed_sd as managed  # noqa: E402

CARD = {"bytes": 67108864, "sha256": "1661b1d0a4c2d1808dfcb1868f5054766f71fa4b6afcd8f8dfdd4680016f83b6"}


def _document(raw, canonical_required=True):
    value = json.loads(raw, object_pairs_hook=envelope._unique)
    envelope._need(not canonical_required or envelope.canonical(value) == raw, "Canonical sealing input JSON required")
    return value


def seal(card_directory, source_manifest, qualification_files, public_key, signing_key, output):
    reader, fat = managed.reader, managed.fat
    directory, output = reader._plain_path(card_directory), reader._plain_path(output)
    envelope._need(directory.is_dir() and not output.exists(), "Direct source and fresh output required")
    report_raw = reader.regular_bytes(directory / "MANAGED_SD.json", envelope.MANIFEST_MAX)
    report = _document(report_raw)
    image = directory / envelope.IMAGE
    image_raw = reader.regular_bytes(image, envelope.IMAGE_BYTES)
    envelope._need(envelope.pin(image_raw) == CARD == report.get("card", {}).get("image"),
                   "Exact independently qualified1661 whole card required")
    envelope._need(set(qualification_files) == set(envelope.QUALIFICATION), "Five qualification inputs required")
    qualification_raw = {}
    for name, path in qualification_files.items():
        raw = reader.regular_bytes(path, 128 * 1024)
        envelope._need(hashlib.sha256(raw).hexdigest() == envelope.QUALIFICATION[name],
                       "Qualification identity differs: " + name)
        value = _document(raw, canonical_required=False)
        envelope._need(value.get("accepted", value.get("approved", False)) is True,
                       "Qualification did not pass: " + name)
        qualification_raw[name] = raw
    readback = _document(qualification_raw["card_readback_sha256"], canonical_required=False)
    envelope._need(readback["image"] == CARD and readback["derived_root"] == envelope.ROOT
                   and readback["separate_qualified_owned_key_model_witness"]["actual_model_public_key_sha256"]
                   == envelope.PUBLIC_KEY["sha256"], "Qualified card/root/key witness differs")
    source_raw = reader.regular_bytes(source_manifest, 8 * 1024**2)
    _document(source_raw)
    value = {"schema": envelope.SCHEMA, "purpose": envelope.PURPOSE, "board_target": envelope.TARGET,
             "version": "0.10.0-DEVELOPMENT6508-model-key-TEST", "recipe": envelope.RECIPE,
             "image": {"name": envelope.IMAGE, **CARD}, "resident_bl33": envelope.RESIDENT,
             "kernel": envelope.KERNEL, "source_dtb": envelope.DTB, "producer_report": report,
             "producer_source": {"source_manifest_sha256": hashlib.sha256(source_raw).hexdigest(),
                                 "producer_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()},
             "qualification": envelope.QUALIFICATION, "entry": envelope.ENTRY, "key_scope": envelope.KEY_SCOPE}
    envelope.validate_envelope(value)
    files = {}
    device = str(image) + "@@" + str(fat.START * fat.SECTOR)
    for name, expected in report["card_files"].items():
        body = fat.run([fat.TOOLS["read"], "-i", device, "::/" + name])
        envelope._need(envelope.pin(body) == expected, "Full card member differs: " + name)
        files[name] = body
    prefix = report["copy_directory"].lstrip("/") + "/"
    payloads = {n: files[prefix + n] for n in managed.PAYLOAD_NAMES}
    command = managed.command(payloads, report)
    script = managed.console.legacy_script(command, report["source_date_epoch"])
    launcher = managed.launcher(report, len(script))
    envelope._need(files[prefix + "boot-managed.scr"] == script and files["DCENT-MANAGED.cmd"] == launcher
                   and files["aml_autoscript"] == managed.update.entry_script(launcher, report["source_date_epoch"]),
                   "Actual managed script commands/containers differ")
    envelope._need(files["DCENT-S21-MANAGED.json"] == envelope.canonical({
        k: v for k, v in report.items() if k not in ("card", "card_files")}), "Inner managed manifest differs")
    observed = fat.verify_card(image, files)
    envelope._need(observed == {k: report["card"][k] for k in observed}, "Complete mtools readback differs")
    release_public_raw = reader.regular_bytes(public_key, 4096)
    private_raw = reader.regular_bytes(signing_key, 4096)
    key_stat = Path(signing_key).lstat()
    envelope._need(key_stat.st_uid == os.geteuid() and key_stat.st_mode & 0o077 == 0,
                   "Envelope signing key must be private to its owner")
    private = serialization.load_pem_private_key(private_raw, password=None)
    public = serialization.load_pem_public_key(release_public_raw)
    envelope._need(isinstance(private, Ed25519PrivateKey) and isinstance(public, Ed25519PublicKey),
                   "Explicit Ed25519 envelope authority required")
    raw_format = serialization.Encoding.Raw, serialization.PublicFormat.Raw
    envelope._need(private.public_key().public_bytes(*raw_format) == public.public_bytes(*raw_format),
                   "Signing key differs from explicit envelope authority")
    metadata = envelope.canonical(value)
    envelope._need(len(metadata) <= envelope.MANIFEST_MAX, "Envelope exceeds bounded manifest size")
    signature = private.sign(metadata)
    public.verify(signature, metadata)
    selected = [(image, envelope.IMAGE_BYTES, image_raw), (directory / "MANAGED_SD.json", envelope.MANIFEST_MAX, report_raw),
                (Path(source_manifest), 8 * 1024**2, source_raw), (Path(public_key), 4096, release_public_raw),
                (Path(signing_key), 4096, private_raw)]
    selected += [(Path(qualification_files[n]), 128 * 1024, b) for n, b in qualification_raw.items()]
    envelope._need(all(reader.regular_bytes(p, cap) == b for p, cap, b in selected), "Sealing input changed")
    with ordinary._resources() as resources:
        parent = ordinary._Directory(output.parent)
        resources.append(parent)
        info = os.fstat(parent.fd)
        envelope._need(info.st_uid == os.geteuid() and not info.st_mode & 0o022, "Owned private output parent required")
        os.mkdir(output.name, 0o700, dir_fd=parent.fd)
        out = ordinary._Directory(output, parent=parent)
        resources.append(out)
        for name, body in ((envelope.IMAGE, image_raw), (envelope.IMAGE + ".manifest.json", metadata),
                           (envelope.IMAGE + ".sig", signature)):
            ordinary._write(out, name, (body,))
            item = ordinary._File(out, name, max(len(body), 64))
            resources.append(item)
            envelope._need(b"".join(item.chunks()) == body, "Whole sealed output readback differs")
        envelope._need(set(os.listdir(out.fd)) == {envelope.IMAGE, envelope.IMAGE + ".manifest.json", envelope.IMAGE + ".sig"},
                       "Sealed output namespace differs")
        os.fsync(out.fd)
        os.fsync(parent.fd)
    envelope._need(all(reader.regular_bytes(p, cap) == b for p, cap, b in selected), "Sealing source changed after copy")
    return {"schema": envelope.SCHEMA, "output_image": str(output / envelope.IMAGE), "image": CARD,
            "manifest": envelope.pin(metadata), "complete_mtools_readback": True,
            "signature_matches_explicit_envelope_authority": True, "source_package_signature_created": False,
            "current_runtime_rebuilt": False, "physical_boot_witnessed": False, "model_key_TEST_only": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("card-directory", "source-manifest", "release-public-key", "signing-key", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in envelope.QUALIFICATION:
        parser.add_argument("--" + name.removesuffix("_sha256").replace("_", "-"), type=Path, required=True)
    args = parser.parse_args()
    qualifications = {name: getattr(args, name.removesuffix("_sha256")) for name in envelope.QUALIFICATION}
    print(json.dumps(seal(args.card_directory, args.source_manifest, qualifications, args.release_public_key,
                          args.signing_key, args.output), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()

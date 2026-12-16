#!/usr/bin/env python3
"""Offline bridge-mode sysupgrade packager & verifier (WP-12 / R03).

Bridge mode lets an explicitly authorized key rotation ship an outer sysupgrade
package authenticated under the predecessor installed key (``admission_hex``)
while keeping the sealed destination rootfs anchor and inner runtime signature
bound strictly to the successor key (``destination_hex``).

Under operator decision D1, 0.11.0 ships ``policy.bridge = null`` (dormant).
This module delivers and verifies the complete offline bridge path using
disposable TEST keys so the 0.11.x/0.12 rotation ceremony (WP-10b) can proceed
without locking out deployed devices.
"""
from __future__ import annotations

import hashlib
import io
import json
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS / "lib"))

from release_key_registry import (  # noqa: E402
    KeyRegistryError,
    bridge_policy,
    canonical_pem_bytes,
    load_registry_document,
)
from sysupgrade_manifest_json import (  # noqa: E402
    parse_ed25519_pem_keys,
)


class BridgeError(ValueError):
    """Bridge transition violates source policy or cryptographic bindings."""


def _openssl_verify(pubkey_pem: bytes, message: bytes, signature: bytes) -> None:
    with tempfile.TemporaryDirectory(prefix="dcent-bridge-verify-") as tmp:
        root = Path(tmp)
        pub = root / "pub.pem"
        msg = root / "msg.bin"
        sig = root / "msg.sig"
        pub.write_bytes(pubkey_pem)
        msg.write_bytes(message)
        sig.write_bytes(signature)
        proc = subprocess.run(
            [
                "openssl", "pkeyutl", "-verify", "-rawin", "-pubin",
                "-inkey", str(pub), "-sigfile", str(sig), "-in", str(msg),
            ],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise BridgeError(f"Ed25519 signature verification failed: {proc.stderr.strip()}")


def _openssl_sign(privkey_path: Path, message: bytes) -> bytes:
    with tempfile.TemporaryDirectory(prefix="dcent-bridge-sign-") as tmp:
        msg = Path(tmp) / "msg.bin"
        msg.write_bytes(message)
        proc = subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(privkey_path), "-in", str(msg)],
            capture_output=True,
        )
        if proc.returncode != 0 or len(proc.stdout) != 64:
            raise BridgeError(f"Ed25519 signing failed: {proc.stderr.decode(errors='replace')}")
        return proc.stdout


def _require_bridge_policy(registry_path: Path) -> tuple[str, str]:
    try:
        document = load_registry_document(registry_path)
    except KeyRegistryError as exc:
        raise BridgeError(str(exc)) from exc
    bridge = bridge_policy(document)
    if bridge is None:
        raise BridgeError("registry policy.bridge is disabled (null); bridge packaging refused")
    admission_hex = bridge["admission_hex"]
    destination_hex = bridge["destination_hex"]
    if admission_hex == destination_hex:
        raise BridgeError("bridge admission_hex and destination_hex must differ")
    return admission_hex, destination_hex


def build_bridge_package(
    *,
    registry_path: Path,
    board_target: str,
    version: str,
    kernel_bytes: bytes,
    rootfs_bytes: bytes,
    rootfs_anchor_pem: bytes,
    runtime_manifest_bytes: bytes,
    runtime_signature_bytes: bytes,
    admission_privkey_path: Path,
    admission_pubkey_pem: bytes,
    output_tar: Path,
    output_sig: Path,
) -> dict[str, Any]:
    """Wrap a successor-authenticated runtime into a predecessor-admitted bridge tar."""
    admission_hex, destination_hex = _require_bridge_policy(registry_path)

    # 1. Verify admission leaf matches policy.bridge.admission_hex (exact 1-key PEM)
    adm_keys = parse_ed25519_pem_keys(admission_pubkey_pem, max_keys=1)
    if adm_keys[0].hex() != admission_hex:
        raise BridgeError("admission_pubkey_pem does not match registry policy.bridge.admission_hex")

    # 2. Verify destination rootfs anchor contains ONLY [destination_hex]
    dest_anchor_keys = parse_ed25519_pem_keys(rootfs_anchor_pem, max_keys=2)
    if [k.hex() for k in dest_anchor_keys] != [destination_hex]:
        raise BridgeError("destination rootfs anchor must contain only policy.bridge.destination_hex")

    # 3. Independently verify the inner runtime pair under destination_hex (never admission_hex)
    dest_pem = canonical_pem_bytes(destination_hex)
    _openssl_verify(dest_pem, runtime_manifest_bytes, runtime_signature_bytes)
    runtime_doc = json.loads(runtime_manifest_bytes.decode("utf-8"))
    if runtime_doc.get("board_target") != board_target or runtime_doc.get("version") != version:
        raise BridgeError("inner runtime manifest identity does not match bridge tuple")

    # 4. Compose authority-v1 outer package carrying exact predecessor leaf bytes
    metadata_bytes = (
        f"product=DCENT_OS\nboard={board_target}\nversion={version}\n"
        f"bridge_destination_key={destination_hex}\n"
    ).encode("utf-8")
    top = f"sysupgrade-{board_target}"
    manifest = {
        "schema": 1,
        "manifest_profile": "dcentos.sysupgrade-authority/v1",
        "product": "DCENT_OS",
        "package_type": "sysupgrade",
        "installable": True,
        "artifact_maturity": "experimental",
        "board": board_target,
        "board_target": board_target,
        "version": version,
        "bridge": {
            "admission_key_hex": admission_hex,
            "destination_key_hex": destination_hex,
            "destination_anchor_sha256": hashlib.sha256(rootfs_anchor_pem).hexdigest(),
        },
        "payloads": {
            "kernel": {
                "path": "kernel",
                "size": len(kernel_bytes),
                "sha256": hashlib.sha256(kernel_bytes).hexdigest(),
            },
            "rootfs": {
                "path": "root",
                "size": len(rootfs_bytes),
                "sha256": hashlib.sha256(rootfs_bytes).hexdigest(),
            },
            "metadata": {
                "path": "METADATA",
                "size": len(metadata_bytes),
                "sha256": hashlib.sha256(metadata_bytes).hexdigest(),
            },
            "verification_key": {
                "path": "release_ed25519.pub",
                "size": len(admission_pubkey_pem),
                "sha256": hashlib.sha256(admission_pubkey_pem).hexdigest(),
            },
        },
    }
    manifest_bytes = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode("utf-8")
    manifest_sig = _openssl_sign(admission_privkey_path, manifest_bytes)
    _openssl_verify(admission_pubkey_pem, manifest_bytes, manifest_sig)

    sha_lines = [
        f"{hashlib.sha256(kernel_bytes).hexdigest()}  kernel",
        f"{hashlib.sha256(rootfs_bytes).hexdigest()}  root",
        f"{hashlib.sha256(metadata_bytes).hexdigest()}  METADATA",
        f"{hashlib.sha256(admission_pubkey_pem).hexdigest()}  release_ed25519.pub",
    ]
    sha256sums = ("\n".join(sha_lines) + "\n").encode("utf-8")

    members = {
        f"{top}/MANIFEST.json": manifest_bytes,
        f"{top}/MANIFEST.sig": manifest_sig,
        f"{top}/METADATA": metadata_bytes,
        f"{top}/SHA256SUMS": sha256sums,
        f"{top}/kernel": kernel_bytes,
        f"{top}/release_ed25519.pub": admission_pubkey_pem,
        f"{top}/root": rootfs_bytes,
    }
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:", format=tarfile.USTAR_FORMAT) as tf:
        for name in sorted(members):
            data = members[name]
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            ti.mode = 0o644
            ti.uid = ti.gid = 0
            ti.mtime = 0
            tf.addfile(ti, io.BytesIO(data))
    tar_bytes = buf.getvalue()
    outer_sig = _openssl_sign(admission_privkey_path, tar_bytes)
    _openssl_verify(admission_pubkey_pem, tar_bytes, outer_sig)

    output_tar.write_bytes(tar_bytes)
    output_sig.write_bytes(outer_sig)
    return {
        "admission_hex": admission_hex,
        "destination_hex": destination_hex,
        "tar_sha256": hashlib.sha256(tar_bytes).hexdigest(),
        "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
        "rootfs_sha256": hashlib.sha256(rootfs_bytes).hexdigest(),
    }


def verify_bridge_package(
    *,
    registry_path: Path,
    tar_path: Path,
    sig_path: Path,
    rootfs_anchor_pem: bytes,
    runtime_manifest_bytes: bytes,
    runtime_signature_bytes: bytes,
) -> dict[str, Any]:
    """Independently verify outer admission (predecessor) + inner runtime (successor)."""
    admission_hex, destination_hex = _require_bridge_policy(registry_path)
    adm_pem = canonical_pem_bytes(admission_hex)
    dest_pem = canonical_pem_bytes(destination_hex)

    tar_bytes = tar_path.read_bytes()
    outer_sig = sig_path.read_bytes()
    _openssl_verify(adm_pem, tar_bytes, outer_sig)

    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
        by_leaf = {Path(m.name).name: tf.extractfile(m).read() for m in tf.getmembers() if m.isfile()}

    for required in ("MANIFEST.json", "MANIFEST.sig", "release_ed25519.pub", "kernel", "root", "METADATA"):
        if required not in by_leaf:
            raise BridgeError(f"bridge package missing required member {required}")

    leaf_keys = parse_ed25519_pem_keys(by_leaf["release_ed25519.pub"], max_keys=1)
    if leaf_keys[0].hex() != admission_hex:
        raise BridgeError("bridge outer leaf does not match policy.bridge.admission_hex")
    _openssl_verify(adm_pem, by_leaf["MANIFEST.json"], by_leaf["MANIFEST.sig"])
    manifest = json.loads(by_leaf["MANIFEST.json"].decode("utf-8"))
    if manifest.get("artifact_maturity") != "experimental":
        raise BridgeError("bridge package must preserve artifact_maturity=experimental")
    vk = manifest["payloads"]["verification_key"]
    if (
        vk["size"] != len(by_leaf["release_ed25519.pub"])
        or vk["sha256"] != hashlib.sha256(by_leaf["release_ed25519.pub"]).hexdigest()
    ):
        raise BridgeError("bridge manifest verification_key binding mismatch")

    dest_keys = parse_ed25519_pem_keys(rootfs_anchor_pem, max_keys=2)
    if [k.hex() for k in dest_keys] != [destination_hex]:
        raise BridgeError("destination rootfs anchor does not match policy.bridge.destination_hex only")
    _openssl_verify(dest_pem, runtime_manifest_bytes, runtime_signature_bytes)
    return {
        "verified": True,
        "admission_hex": admission_hex,
        "destination_hex": destination_hex,
        "tar_sha256": hashlib.sha256(tar_bytes).hexdigest(),
    }

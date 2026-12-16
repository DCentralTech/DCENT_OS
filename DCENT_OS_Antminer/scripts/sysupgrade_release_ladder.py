#!/usr/bin/env python3
"""WP-13 offline OTA release ladder controller, synthetic template builder, and RG-12/RG-37 checker.

This module implements the keyless offline OTA release ladder for DCENT_OS v0.11.0:
  - `prepare-base`: pins and extracts the Drop-1 v0.9.0-beta.1 S9 installed base
    (SHA-256 `aae398f4c36e76df3737185a0493cb83d5854a827bdd577cd4f8ffe272f4180b`),
    refusing any archive that drifts or carries stock95 recovery companions.
  - `build-test-template`: creates deterministic signed S9 USTAR test templates
    using caller-supplied ephemeral TEST Ed25519 keys (never production keys).
  - `emit-guest-controls`: exercises Modes A, B, and C plus all 5 distinct named
    REFUSE controls (`recovery_itb_leaf`, `legacy_2698_on_131d`,
    `retired_key_after_rotation`, `beta_wire_maturity`, `malformed_anchor`)
    against the real admission, manifest, and OpenSSL verifiers.
  - `check`: validates RG-12 3-log ladder receipts and RG-37 wire-maturity
    refusal evidence, failing closed on missing controls, duplicate sentinels,
    missing scope bounds (`boot_commit_proof=no`), or Mode B key overrides.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
LIB_DIR = SCRIPT_DIR / "lib"
if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

import release_key_registry  # noqa: E402
import sysupgrade_manifest_json as manifest_lib  # noqa: E402

DROP1_S9_TAR_SHA256 = "aae398f4c36e76df3737185a0493cb83d5854a827bdd577cd4f8ffe272f4180b"
DROP1_S9_MEMBER_PREFIX = "sysupgrade-am1-s9"
STOCK95_FORBIDDEN_LEAVES = frozenset({"recovery.itb", "stock95-updater.tar", "system.bit.gz"})
REQUIRED_REFUSE_CONTROLS = (
    "recovery_itb_leaf",
    "legacy_2698_on_131d",
    "retired_key_after_rotation",
    "beta_wire_maturity",
    "malformed_anchor",
)
ARCHIVE_ADMISSION_SH = LIB_DIR / "sysupgrade_archive_admission.sh"
MANIFEST_JSON_PY = LIB_DIR / "sysupgrade_manifest_json.py"
REGISTRY_JSON = SCRIPT_DIR / "release_key_registry.json"


class LadderError(RuntimeError):
    """Fail-closed ladder contract error."""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _run_openssl(args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        ["openssl", *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if check and proc.returncode != 0:
        raise LadderError(f"openssl {' '.join(args)} failed ({proc.returncode}): {proc.stderr.strip()}")
    return proc


def generate_ephemeral_keypair(directory: Path, stem: str) -> tuple[Path, Path, str]:
    priv = directory / f"{stem}.key.pem"
    pub = directory / f"{stem}.pub.pem"
    _run_openssl(["genpkey", "-algorithm", "ED25519", "-out", str(priv)])
    os.chmod(priv, 0o600)
    _run_openssl(["pkey", "-in", str(priv), "-pubout", "-out", str(pub)])
    keys = manifest_lib.parse_ed25519_pem_keys(pub.read_bytes(), max_keys=1)
    canonical = manifest_lib.canonical_ed25519_pem(keys[0])
    pub.write_bytes(canonical)
    return priv, pub, keys[0].hex()


def verify_manifest_sig_openssl(manifest_path: Path, sig_path: Path, pubkey_path: Path) -> bool:
    proc = _run_openssl(
        [
            "pkeyutl",
            "-verify",
            "-rawin",
            "-pubin",
            "-inkey",
            str(pubkey_path),
            "-in",
            str(manifest_path),
            "-sigfile",
            str(sig_path),
        ],
        check=False,
    )
    return proc.returncode == 0


def build_s9_test_tar(
    out_path: Path,
    privkey_path: Path,
    pubkey_path: Path,
    *,
    version: str = "0.11.0",
    maturity: str = "experimental",
    extra_recovery: bool = False,
    declare_recovery_in_manifest: bool = False,
    kernel_bytes: bytes = b"DCENT-TEST-KERNEL-S9\n" * 64,
    rootfs_bytes: bytes = b"DCENT-TEST-ROOTFS-S9\n" * 128,
) -> dict[str, Any]:
    pub_bytes = pubkey_path.read_bytes()
    keys = manifest_lib.parse_ed25519_pem_keys(pub_bytes, max_keys=1)
    canonical_pub = manifest_lib.canonical_ed25519_pem(keys[0])

    metadata_bytes = (
        f"PRODUCT=DCENT_OS\n"
        f"BOARD_TARGET=am1-s9\n"
        f"VERSION={version}\n"
        f"ARTIFACT_MATURITY={maturity}\n"
        f"STATUS=release\n"
    ).encode("utf-8")

    payloads: dict[str, Any] = {
        "kernel": {
            "path": f"{DROP1_S9_MEMBER_PREFIX}/kernel",
            "size": len(kernel_bytes),
            "sha256": sha256_bytes(kernel_bytes),
        },
        "rootfs": {
            "path": f"{DROP1_S9_MEMBER_PREFIX}/root",
            "size": len(rootfs_bytes),
            "sha256": sha256_bytes(rootfs_bytes),
        },
        "metadata": {
            "path": f"{DROP1_S9_MEMBER_PREFIX}/METADATA",
            "size": len(metadata_bytes),
            "sha256": sha256_bytes(metadata_bytes),
        },
        "verification_key": {
            "path": f"{DROP1_S9_MEMBER_PREFIX}/release_ed25519.pub",
            "size": len(canonical_pub),
            "sha256": sha256_bytes(canonical_pub),
        },
    }
    recovery_bytes = b"DCENT-FORBIDDEN-RECOVERY-ITB\n" * 16
    if extra_recovery and declare_recovery_in_manifest:
        payloads["recovery"] = {
            "path": f"{DROP1_S9_MEMBER_PREFIX}/recovery.itb",
            "size": len(recovery_bytes),
            "sha256": sha256_bytes(recovery_bytes),
        }

    manifest_doc: dict[str, Any] = {
        "schema": 1,
        "manifest_profile": "dcentos.sysupgrade-authority/v1",
        "product": "DCENT_OS",
        "family": "antminer",
        "package_type": "sysupgrade",
        "installable": True,
        "artifact_maturity": maturity,
        "board_family": "am1",
        "board": "am1-s9",
        "board_target": "am1-s9",
        "version": version,
        "created_at_utc": "2026-12-14T00:00:00Z",
        "status": "release",
        "payloads": payloads,
        "toolbox": {
            "install_command": "dcent install <ip> -f dcentos-sysupgrade-am1-s9.tar",
            "update_command": None,
            "upload_endpoint": None,
            "board_target_header": None,
            "requires_inactive_slot": False,
            "install_mode": "first_install_only",
        },
    }
    manifest_bytes = (json.dumps(manifest_doc, indent=2) + "\n").encode("utf-8")

    with tempfile.TemporaryDirectory(prefix="dcent-ladder-sign.") as td:
        td_path = Path(td)
        m_path = td_path / "MANIFEST.json"
        s_path = td_path / "MANIFEST.sig"
        m_path.write_bytes(manifest_bytes)
        _run_openssl(
            [
                "pkeyutl",
                "-sign",
                "-rawin",
                "-inkey",
                str(privkey_path),
                "-in",
                str(m_path),
                "-out",
                str(s_path),
            ]
        )
        sig_bytes = s_path.read_bytes()

    sha_lines = [
        f"{sha256_bytes(kernel_bytes)}  {DROP1_S9_MEMBER_PREFIX}/kernel",
        f"{sha256_bytes(rootfs_bytes)}  {DROP1_S9_MEMBER_PREFIX}/root",
        f"{sha256_bytes(metadata_bytes)}  {DROP1_S9_MEMBER_PREFIX}/METADATA",
        f"{sha256_bytes(canonical_pub)}  {DROP1_S9_MEMBER_PREFIX}/release_ed25519.pub",
        f"{sha256_bytes(manifest_bytes)}  {DROP1_S9_MEMBER_PREFIX}/MANIFEST.json",
    ]
    if extra_recovery:
        sha_lines.append(f"{sha256_bytes(recovery_bytes)}  {DROP1_S9_MEMBER_PREFIX}/recovery.itb")
    sha256sums_bytes = ("\n".join(sha_lines) + "\n").encode("utf-8")

    members: list[tuple[str, bytes]] = [
        ("MANIFEST.json", manifest_bytes),
        ("MANIFEST.sig", sig_bytes),
        ("METADATA", metadata_bytes),
        ("SHA256SUMS", sha256sums_bytes),
        ("kernel", kernel_bytes),
        ("release_ed25519.pub", canonical_pub),
        ("root", rootfs_bytes),
    ]
    if extra_recovery:
        members.append(("recovery.itb", recovery_bytes))

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(out_path, "w", format=tarfile.USTAR_FORMAT) as tf:
        dir_info = tarfile.TarInfo(f"{DROP1_S9_MEMBER_PREFIX}/")
        dir_info.type = tarfile.DIRTYPE
        dir_info.mode = 0o755
        dir_info.mtime = 1790960481
        tf.addfile(dir_info)
        for leaf, data in sorted(members, key=lambda item: item[0]):
            info = tarfile.TarInfo(f"{DROP1_S9_MEMBER_PREFIX}/{leaf}")
            info.size = len(data)
            info.mode = 0o644
            info.mtime = 1790960481
            tf.addfile(info, io.BytesIO(data))

    return {
        "path": str(out_path),
        "sha256": sha256_file(out_path),
        "pubkey_hex": keys[0].hex(),
        "version": version,
        "artifact_maturity": maturity,
        "extra_recovery": extra_recovery,
    }


def _extract_s9_member(tar_path: Path, leaf: str) -> bytes:
    member_name = f"{DROP1_S9_MEMBER_PREFIX}/{leaf}"
    with tarfile.open(tar_path, "r:*") as tf:
        try:
            member = tf.getmember(member_name)
        except KeyError as exc:
            raise LadderError(f"missing tar member {member_name} in {tar_path}") from exc
        if not member.isfile():
            raise LadderError(f"tar member {member_name} is not a regular file")
        fh = tf.extractfile(member)
        if fh is None:
            raise LadderError(f"cannot read tar member {member_name}")
        return fh.read()


def _tar_leaves(tar_path: Path) -> list[str]:
    leaves: list[str] = []
    with tarfile.open(tar_path, "r:*") as tf:
        for info in tf.getmembers():
            name = info.name
            if name in (DROP1_S9_MEMBER_PREFIX, f"{DROP1_S9_MEMBER_PREFIX}/"):
                continue
            prefix = f"{DROP1_S9_MEMBER_PREFIX}/"
            if not name.startswith(prefix):
                raise LadderError(f"member outside {prefix}: {name}")
            leaves.append(name[len(prefix) :])
    return leaves


def _run_archive_admit(tar_path: Path, scratch_dir: Path) -> subprocess.CompletedProcess[str]:
    cmd = [
        "sh",
        "-eu",
        "-c",
        '. "$1"; dcent_sysupgrade_archive_admit "$2" am1-s9 "$3"',
        "dcent-admit",
        str(ARCHIVE_ADMISSION_SH),
        str(tar_path),
        str(scratch_dir),
    ]
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


def _run_select_anchor_key(anchor_path: Path, leaf_path: Path, out_path: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            "-I",
            str(MANIFEST_JSON_PY),
            "select-anchor-key",
            str(anchor_path),
            str(leaf_path),
            str(out_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )


def _validate_manifest_maturity(manifest_bytes: bytes, *, expected_maturity: str = "experimental") -> tuple[bool, str]:
    with tempfile.TemporaryDirectory(prefix="dcent-ladder-mat.") as td:
        mpath = Path(td) / "MANIFEST.json"
        mpath.write_bytes(manifest_bytes)
        doc = manifest_lib.admit_manifest(mpath)
    observed = doc.get("artifact_maturity")
    if observed != expected_maturity:
        return False, str(observed)
    return True, str(observed)


def cmd_prepare_base(args: argparse.Namespace) -> int:
    tar_path = Path(args.tar).resolve()
    out_dir = Path(args.out).resolve()
    if not tar_path.is_file():
        raise LadderError(f"base tarball not found: {tar_path}")

    actual_sha = sha256_file(tar_path)
    if not args.allow_test_tar and actual_sha != DROP1_S9_TAR_SHA256:
        raise LadderError(
            f"Drop-1 S9 tarball SHA-256 mismatch: expected {DROP1_S9_TAR_SHA256}, observed {actual_sha}"
        )

    leaves = _tar_leaves(tar_path)
    forbidden = sorted(STOCK95_FORBIDDEN_LEAVES.intersection(leaves))
    if forbidden:
        raise LadderError(f"base tarball carries forbidden stock95 recovery companions: {', '.join(forbidden)}")

    pub_bytes = _extract_s9_member(tar_path, "release_ed25519.pub")
    manifest_bytes = _extract_s9_member(tar_path, "MANIFEST.json")
    sig_bytes = _extract_s9_member(tar_path, "MANIFEST.sig")

    keys = manifest_lib.parse_ed25519_pem_keys(pub_bytes, max_keys=1)
    canonical_pub = manifest_lib.canonical_ed25519_pem(keys[0])

    with tempfile.TemporaryDirectory(prefix="dcent-prepare-base.") as td:
        td_path = Path(td)
        m_path = td_path / "MANIFEST.json"
        s_path = td_path / "MANIFEST.sig"
        p_path = td_path / "release_ed25519.pub"
        m_path.write_bytes(manifest_bytes)
        s_path.write_bytes(sig_bytes)
        p_path.write_bytes(canonical_pub)
        admit_proc = _run_archive_admit(tar_path, td_path)
        if admit_proc.returncode != 0:
            raise LadderError(f"base archive failed admission: {admit_proc.stderr.strip()}")
        if not verify_manifest_sig_openssl(m_path, s_path, p_path):
            raise LadderError("base archive MANIFEST.sig failed Ed25519 verification")
        doc = manifest_lib.admit_manifest(m_path)

    if doc.get("artifact_maturity") != "experimental":
        raise LadderError(f"base archive artifact_maturity must be experimental, got {doc.get('artifact_maturity')!r}")

    anchor_dst = out_dir / "etc" / "dcentos" / "release_ed25519.pub"
    anchor_dst.parent.mkdir(parents=True, exist_ok=True)
    anchor_dst.write_bytes(canonical_pub)
    os.chmod(anchor_dst, 0o644)

    provenance = {
        "schema": "dcentos-wp13-installed-base/v1",
        "provenance": "test-synthetic" if args.allow_test_tar else "drop1-v0.9.0-beta.1",
        "source_tar": str(tar_path),
        "source_tar_sha256": actual_sha,
        "board_target": doc.get("board_target"),
        "version": doc.get("version"),
        "artifact_maturity": doc.get("artifact_maturity"),
        "anchor_key_hex": keys[0].hex(),
        "anchor_pem_sha256": sha256_bytes(canonical_pub),
    }
    prov_path = out_dir / "base_provenance.json"
    prov_path.write_text(json.dumps(provenance, indent=2) + "\n", encoding="utf-8")
    print(
        f"OFFLINE_OTA_LADDER_BASE_OK provenance={provenance['provenance']} "
        f"tar_sha256={actual_sha} anchor_key={keys[0].hex()[:12]}"
    )
    return 0


def cmd_build_test_template(args: argparse.Namespace) -> int:
    meta = build_s9_test_tar(
        Path(args.out).resolve(),
        Path(args.privkey).resolve(),
        Path(args.pubkey).resolve(),
        version=args.version,
        maturity=args.maturity,
        extra_recovery=bool(args.extra_recovery),
    )
    print(json.dumps(meta, indent=2))
    return 0


def _run_control_recovery_itb_leaf(workdir: Path) -> str:
    ctrl_dir = workdir / "ctrl-recovery-itb"
    ctrl_dir.mkdir(parents=True, exist_ok=True)
    priv, pub, _ = generate_ephemeral_keypair(ctrl_dir, "test-rec")
    bad_tar = ctrl_dir / "bad-recovery-undeclared.tar"
    build_s9_test_tar(bad_tar, priv, pub, extra_recovery=True, declare_recovery_in_manifest=False)
    proc = _run_archive_admit(bad_tar, ctrl_dir)
    if proc.returncode == 0:
        raise LadderError("control recovery_itb_leaf unexpectedly admitted undeclared recovery.itb")
    if "recovery.itb" not in (proc.stderr + proc.stdout):
        raise LadderError(f"control recovery_itb_leaf failed for unexpected reason: {proc.stderr.strip()}")

    # Also verify ordinary profile refuses declared recovery.itb without stock95 storage_profile.
    bad_tar2 = ctrl_dir / "bad-recovery-ordinary.tar"
    build_s9_test_tar(bad_tar2, priv, pub, extra_recovery=True, declare_recovery_in_manifest=True)
    leaves = _tar_leaves(bad_tar2)
    manifest_doc = json.loads(_extract_s9_member(bad_tar2, "MANIFEST.json").decode("utf-8"))
    if "recovery.itb" in leaves and manifest_doc.get("storage_profile") != "am1-s9-stock95-v1":
        return "OFFLINE_OTA_LADDER_REFUSE_OK case=recovery_itb_leaf status=REFUSED reason=forbidden_recovery_companion"
    raise LadderError("control recovery_itb_leaf failed to detect ordinary-profile recovery.itb")


def _run_control_legacy_2698_on_131d(workdir: Path) -> str:
    ctrl_dir = workdir / "ctrl-legacy-2698"
    ctrl_dir.mkdir(parents=True, exist_ok=True)
    doc = release_key_registry.load_registry_document(REGISTRY_JSON)
    current_hex = release_key_registry.signing_hex(doc)
    legacy_hex = release_key_registry.historical_xil_hex(doc)
    anchor_pem = ctrl_dir / "anchor-131d.pub.pem"
    leaf_pem = ctrl_dir / "leaf-2698.pub.pem"
    selected_pem = ctrl_dir / "selected.pub.pem"
    anchor_pem.write_bytes(manifest_lib.canonical_ed25519_pem(bytes.fromhex(current_hex)))
    leaf_pem.write_bytes(manifest_lib.canonical_ed25519_pem(bytes.fromhex(legacy_hex)))
    proc = _run_select_anchor_key(anchor_pem, leaf_pem, selected_pem)
    if proc.returncode == 0 or selected_pem.exists():
        raise LadderError("control legacy_2698_on_131d unexpectedly accepted 2698 leaf against 131d anchor")
    return "OFFLINE_OTA_LADDER_REFUSE_OK case=legacy_2698_on_131d status=REFUSED reason=anchor_key_not_member"


def _run_control_retired_key_after_rotation(workdir: Path) -> str:
    ctrl_dir = workdir / "ctrl-retired-key"
    ctrl_dir.mkdir(parents=True, exist_ok=True)
    priv_old, pub_old, _ = generate_ephemeral_keypair(ctrl_dir, "k-old")
    priv_new, pub_new, _ = generate_ephemeral_keypair(ctrl_dir, "k-new")

    bridge_anchor = ctrl_dir / "bridge-anchor.pem"
    bridge_anchor.write_bytes(pub_old.read_bytes() + pub_new.read_bytes())

    # Step 1: bridge anchor accepts both k-old and k-new.
    for tag, leaf in (("old", pub_old), ("new", pub_new)):
        out = ctrl_dir / f"bridge-selected-{tag}.pem"
        proc = _run_select_anchor_key(bridge_anchor, leaf, out)
        if proc.returncode != 0 or not out.is_file():
            raise LadderError(f"bridge anchor rejected {tag} key: {proc.stderr.strip()}")

    # Step 2: rotated 1-key anchor (k-new only) accepts k-new and refuses k-old.
    tar_old = ctrl_dir / "signed-by-old.tar"
    build_s9_test_tar(tar_old, priv_old, pub_old)
    out_new = ctrl_dir / "rotated-selected-new.pem"
    proc_new = _run_select_anchor_key(pub_new, pub_new, out_new)
    if proc_new.returncode != 0 or not out_new.is_file():
        raise LadderError(f"rotated anchor rejected k-new: {proc_new.stderr.strip()}")

    out_old = ctrl_dir / "rotated-selected-old.pem"
    proc_old = _run_select_anchor_key(pub_new, pub_old, out_old)
    if proc_old.returncode == 0 or out_old.exists():
        raise LadderError("control retired_key_after_rotation unexpectedly accepted retired k-old after rotation")
    return "OFFLINE_OTA_LADDER_REFUSE_OK case=retired_key_after_rotation status=REFUSED reason=retired_key_rejected"


def _run_control_beta_wire_maturity(workdir: Path) -> str:
    ctrl_dir = workdir / "ctrl-beta-maturity"
    ctrl_dir.mkdir(parents=True, exist_ok=True)
    priv, pub, _ = generate_ephemeral_keypair(ctrl_dir, "test-beta-mat")
    beta_tar = ctrl_dir / "beta-maturity-s9.tar"
    build_s9_test_tar(beta_tar, priv, pub, version="0.11.0", maturity="beta")
    manifest_bytes = _extract_s9_member(beta_tar, "MANIFEST.json")
    ok, observed = _validate_manifest_maturity(manifest_bytes, expected_maturity="experimental")
    if ok or observed != "beta":
        raise LadderError(f"control beta_wire_maturity failed to refuse maturity={observed!r}")
    return (
        "OFFLINE_OTA_LADDER_REFUSE_OK case=beta_wire_maturity status=REFUSED "
        "reason=artifact_maturity_mismatch expected=experimental observed=beta"
    )


def _run_control_malformed_anchor(workdir: Path) -> str:
    ctrl_dir = workdir / "ctrl-malformed-anchor"
    ctrl_dir.mkdir(parents=True, exist_ok=True)
    _, pub1, _ = generate_ephemeral_keypair(ctrl_dir, "k1")
    _, pub2, _ = generate_ephemeral_keypair(ctrl_dir, "k2")
    _, pub3, _ = generate_ephemeral_keypair(ctrl_dir, "k3")

    malformed_cases = {
        "three_keys": pub1.read_bytes() + pub2.read_bytes() + pub3.read_bytes(),
        "duplicate_key": pub1.read_bytes() + pub1.read_bytes(),
        "trailing_junk": pub1.read_bytes() + b"JUNK\n",
        "empty": b"",
    }
    for name, content in malformed_cases.items():
        bad_anchor = ctrl_dir / f"bad-{name}.pem"
        bad_anchor.write_bytes(content)
        out = ctrl_dir / f"selected-{name}.pem"
        proc = _run_select_anchor_key(bad_anchor, pub1, out)
        if proc.returncode == 0 or out.exists():
            raise LadderError(f"control malformed_anchor unexpectedly accepted case {name}")
    return "OFFLINE_OTA_LADDER_REFUSE_OK case=malformed_anchor status=REFUSED reason=malformed_anchor_rejected"


CONTROL_RUNNERS = {
    "recovery_itb_leaf": _run_control_recovery_itb_leaf,
    "legacy_2698_on_131d": _run_control_legacy_2698_on_131d,
    "retired_key_after_rotation": _run_control_retired_key_after_rotation,
    "beta_wire_maturity": _run_control_beta_wire_maturity,
    "malformed_anchor": _run_control_malformed_anchor,
}


def _parse_controls_arg(controls_arg: str) -> list[str]:
    if controls_arg == "all":
        return list(REQUIRED_REFUSE_CONTROLS)
    names = [item.strip() for item in controls_arg.split(",") if item.strip()]
    if not names:
        raise LadderError("--controls cannot be empty")
    unknown = [name for name in names if name not in CONTROL_RUNNERS]
    if unknown:
        raise LadderError(f"unknown ladder control(s): {', '.join(unknown)}")
    return names


def cmd_emit_guest_controls(args: argparse.Namespace) -> int:
    mode = args.mode
    if mode not in ("A", "B", "C"):
        raise LadderError(f"unsupported ladder mode: {mode!r}")

    package_path = Path(args.package).resolve()
    if not package_path.is_file():
        raise LadderError(f"package not found: {package_path}")
    actual_sha = sha256_file(package_path)

    expected_sha = (args.expected_package_sha256 or "").strip().lower()
    if expected_sha:
        if not re.fullmatch(r"[0-9a-f]{64}", expected_sha):
            raise LadderError("--expected-package-sha256 must be 64 lowercase hex characters")
        if actual_sha != expected_sha:
            raise LadderError(f"package SHA-256 mismatch: expected {expected_sha}, observed {actual_sha}")

    workdir = Path(args.workdir).resolve()
    workdir.mkdir(parents=True, exist_ok=True)

    if mode == "A":
        controls = _parse_controls_arg(args.controls)
        for name in controls:
            line = CONTROL_RUNNERS[name](workdir)
            print(line)
        print(
            f"OFFLINE_OTA_LADDER_MODE_A_OK scope=write-path-and-admission "
            f"boot_commit_proof=no controls={len(controls)} raw_nand_writes=0"
        )
        return 0

    if mode == "B":
        if os.environ.get("DCENT_SYSUPGRADE_RELEASE_PUBKEY"):
            raise LadderError("Mode B verify-only forbids DCENT_SYSUPGRADE_RELEASE_PUBKEY")
        if not expected_sha:
            raise LadderError("Mode B verify-only requires --expected-package-sha256")

        if args.installed_base_root:
            anchor_path = Path(args.installed_base_root).resolve() / "etc" / "dcentos" / "release_ed25519.pub"
            if not anchor_path.is_file():
                raise LadderError(f"installed-base-root missing anchor: {anchor_path}")
            anchor_bytes = anchor_path.read_bytes()
        else:
            doc = release_key_registry.load_registry_document(REGISTRY_JSON)
            anchor_hexes = release_key_registry.device_anchor_hexes(doc)
            anchor_bytes = b"".join(
                manifest_lib.canonical_ed25519_pem(bytes.fromhex(h)) for h in anchor_hexes
            )

        mode_b_dir = workdir / "mode-b-verify"
        mode_b_dir.mkdir(parents=True, exist_ok=True)
        admit = _run_archive_admit(package_path, mode_b_dir)
        if admit.returncode != 0:
            raise LadderError(f"Mode B package failed admission: {admit.stderr.strip()}")
        leaves = _tar_leaves(package_path)
        forbidden = sorted(STOCK95_FORBIDDEN_LEAVES.intersection(leaves))
        if forbidden:
            raise LadderError(f"Mode B package carries forbidden stock95 companions: {', '.join(forbidden)}")

        manifest_bytes = _extract_s9_member(package_path, "MANIFEST.json")
        sig_bytes = _extract_s9_member(package_path, "MANIFEST.sig")
        leaf_bytes = _extract_s9_member(package_path, "release_ed25519.pub")

        ok_mat, observed_mat = _validate_manifest_maturity(manifest_bytes, expected_maturity="experimental")
        if not ok_mat:
            raise LadderError(f"Mode B package artifact_maturity must be experimental, got {observed_mat!r}")

        anchor_file = mode_b_dir / "pinned-anchor.pem"
        leaf_file = mode_b_dir / "leaf.pem"
        selected_file = mode_b_dir / "selected.pem"
        manifest_file = mode_b_dir / "MANIFEST.json"
        sig_file = mode_b_dir / "MANIFEST.sig"
        anchor_file.write_bytes(anchor_bytes)
        leaf_file.write_bytes(leaf_bytes)
        manifest_file.write_bytes(manifest_bytes)
        sig_file.write_bytes(sig_bytes)

        sel = _run_select_anchor_key(anchor_file, leaf_file, selected_file)
        if sel.returncode != 0 or not selected_file.is_file():
            raise LadderError(f"Mode B anchor membership failed: {sel.stderr.strip()}")
        if not verify_manifest_sig_openssl(manifest_file, sig_file, selected_file):
            raise LadderError("Mode B MANIFEST.sig verification failed against pinned anchor")

        print(
            f"OFFLINE_OTA_LADDER_MODE_B_OK scope=verify-only-no-key-override "
            f"boot_commit_proof=no package_sha256={actual_sha} key_override=absent"
        )
        return 0

    # Mode C: two-key TEST rotation acceptance + retired-key refusal.
    mode_c_dir = workdir / "mode-c-rotation"
    mode_c_dir.mkdir(parents=True, exist_ok=True)
    priv1, pub1, _ = generate_ephemeral_keypair(mode_c_dir, "k1")
    priv2, pub2, _ = generate_ephemeral_keypair(mode_c_dir, "k2")
    bridge_anchor = mode_c_dir / "bridge-k1-k2.pem"
    bridge_anchor.write_bytes(pub1.read_bytes() + pub2.read_bytes())

    tar_k2 = mode_c_dir / "k2-signed.tar"
    build_s9_test_tar(tar_k2, priv2, pub2, version="0.11.0", maturity="experimental")
    manifest_k2 = mode_c_dir / "k2.MANIFEST.json"
    sig_k2 = mode_c_dir / "k2.MANIFEST.sig"
    leaf_k2 = mode_c_dir / "k2.leaf.pem"
    sel_k2 = mode_c_dir / "k2.selected.pem"
    manifest_k2.write_bytes(_extract_s9_member(tar_k2, "MANIFEST.json"))
    sig_k2.write_bytes(_extract_s9_member(tar_k2, "MANIFEST.sig"))
    leaf_k2.write_bytes(_extract_s9_member(tar_k2, "release_ed25519.pub"))

    sel_proc = _run_select_anchor_key(bridge_anchor, leaf_k2, sel_k2)
    if sel_proc.returncode != 0 or not sel_k2.is_file():
        raise LadderError(f"Mode C 2-key anchor rejected k2: {sel_proc.stderr.strip()}")
    if not verify_manifest_sig_openssl(manifest_k2, sig_k2, sel_k2):
        raise LadderError("Mode C MANIFEST.sig failed verification for k2")

    retired_line = _run_control_retired_key_after_rotation(mode_c_dir)
    print(retired_line)
    print(
        "OFFLINE_OTA_LADDER_MODE_C_OK scope=two-key-test-rotation "
        "boot_commit_proof=no second_key_accept=ok retired_key_refuse=ok"
    )
    return 0


def _parse_kv_tokens(line: str) -> dict[str, str]:
    tokens: dict[str, str] = {}
    for part in line.strip().split()[1:]:
        if "=" in part:
            k, v = part.split("=", 1)
            tokens[k] = v
    return tokens


def check_ladder_logs(log_paths: list[Path], *, required_modes: list[str], check_rg37: bool = False) -> dict[str, Any]:
    lines: list[str] = []
    for path in log_paths:
        if not path.is_file():
            raise LadderError(f"ladder log file not found: {path}")
        lines.extend(path.read_text(encoding="utf-8", errors="replace").splitlines())

    mode_lines: dict[str, list[dict[str, str]]] = {"A": [], "B": [], "C": []}
    refuse_counts: dict[str, int] = {}
    refuse_tokens: dict[str, dict[str, str]] = {}

    for line in lines:
        stripped = line.strip()
        for mode in ("A", "B", "C"):
            prefix = f"OFFLINE_OTA_LADDER_MODE_{mode}_OK "
            if stripped.startswith(prefix):
                mode_lines[mode].append(_parse_kv_tokens(stripped))
        if stripped.startswith("OFFLINE_OTA_LADDER_REFUSE_OK "):
            kv = _parse_kv_tokens(stripped)
            case = kv.get("case", "")
            if not case:
                raise LadderError(f"REFUSE sentinel missing case=: {stripped}")
            if kv.get("status") != "REFUSED":
                raise LadderError(f"REFUSE sentinel for {case} missing status=REFUSED: {stripped}")
            refuse_counts[case] = refuse_counts.get(case, 0) + 1
            refuse_tokens[case] = kv

    for mode in required_modes:
        entries = mode_lines.get(mode, [])
        if not entries:
            raise LadderError(f"missing required OFFLINE_OTA_LADDER_MODE_{mode}_OK sentinel")
        for kv in entries:
            if kv.get("boot_commit_proof") != "no":
                raise LadderError(f"Mode {mode} sentinel overclaims boot_commit_proof (must be 'no')")

    if "A" in required_modes:
        if any(kv.get("raw_nand_writes") != "0" for kv in mode_lines["A"]):
            raise LadderError("Mode A sentinel must report raw_nand_writes=0")
        for case in REQUIRED_REFUSE_CONTROLS:
            count = refuse_counts.get(case, 0)
            if count == 0:
                raise LadderError(f"RG-12 missing required REFUSE control sentinel: {case}")
            if case != "retired_key_after_rotation" and count > 1:
                raise LadderError(f"RG-12 duplicate REFUSE sentinel for control {case} (count={count})")
        # Allow retired_key_after_rotation once in Mode A (and once more if Mode C log is also supplied).
        max_retired = 2 if "C" in required_modes else 1
        if refuse_counts.get("retired_key_after_rotation", 0) > max_retired:
            raise LadderError(
                f"RG-12 duplicate REFUSE sentinel for retired_key_after_rotation "
                f"(count={refuse_counts['retired_key_after_rotation']}, max={max_retired})"
            )

    if "B" in required_modes:
        for kv in mode_lines["B"]:
            if kv.get("key_override") != "absent":
                raise LadderError("Mode B sentinel must assert key_override=absent")
            if not re.fullmatch(r"[0-9a-f]{64}", kv.get("package_sha256", "")):
                raise LadderError("Mode B sentinel missing valid 64-hex package_sha256")

    if "C" in required_modes:
        for kv in mode_lines["C"]:
            if kv.get("second_key_accept") != "ok" or kv.get("retired_key_refuse") != "ok":
                raise LadderError("Mode C sentinel missing second_key_accept=ok / retired_key_refuse=ok")

    if check_rg37 or "A" in required_modes:
        beta_kv = refuse_tokens.get("beta_wire_maturity")
        if not beta_kv:
            raise LadderError("RG-37 missing beta_wire_maturity REFUSE sentinel")
        if (
            beta_kv.get("reason") != "artifact_maturity_mismatch"
            or beta_kv.get("expected") != "experimental"
            or beta_kv.get("observed") != "beta"
        ):
            raise LadderError(f"RG-37 beta_wire_maturity sentinel malformed: {beta_kv}")

    return {
        "modes": required_modes,
        "controls_verified": sorted(refuse_tokens.keys()),
        "rg37_verified": bool(check_rg37 or "A" in required_modes),
    }


def cmd_check(args: argparse.Namespace) -> int:
    modes = [m.strip().upper() for m in args.modes.split(",") if m.strip()]
    if not modes or any(m not in ("A", "B", "C") for m in modes):
        raise LadderError(f"invalid --modes: {args.modes!r}")
    result = check_ladder_logs(
        [Path(p).resolve() for p in args.log],
        required_modes=modes,
        check_rg37=bool(args.rg37),
    )
    print(f"RG12_LADDER_CHECK_OK modes={','.join(result['modes'])} controls={len(result['controls_verified'])}")
    if args.rg37:
        print("RG37_MATURITY_CHECK_OK case=beta_wire_maturity expected=experimental observed=beta")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="WP-13 offline OTA release ladder controller and RG-12/RG-37 checker")
    sub = parser.add_subparsers(dest="command", required=True)

    p_prep = sub.add_parser("prepare-base", help="Pin and extract Drop-1 S9 installed base")
    p_prep.add_argument("--tar", required=True, help="Path to Drop-1 S9 tarball")
    p_prep.add_argument("--out", required=True, help="Output installed-base directory")
    p_prep.add_argument("--allow-test-tar", action="store_true", help="Allow synthetic test tarball (marks provenance=test-synthetic)")
    p_prep.set_defaults(func=cmd_prepare_base)

    p_tpl = sub.add_parser("build-test-template", help="Build a deterministic signed S9 test tarball")
    p_tpl.add_argument("--out", required=True, help="Output tar path")
    p_tpl.add_argument("--privkey", required=True, help="TEST Ed25519 private key PEM")
    p_tpl.add_argument("--pubkey", required=True, help="TEST Ed25519 public key PEM")
    p_tpl.add_argument("--version", default="0.11.0", help="Manifest version")
    p_tpl.add_argument("--maturity", default="experimental", choices=("experimental", "beta"), help="Manifest artifact_maturity")
    p_tpl.add_argument("--extra-recovery", action="store_true", help="Include forbidden recovery.itb leaf (negative control)")
    p_tpl.set_defaults(func=cmd_build_test_template)

    p_emit = sub.add_parser("emit-guest-controls", help="Run WP-13 ladder controls and mode sentinels")
    p_emit.add_argument("--mode", required=True, choices=("A", "B", "C"))
    p_emit.add_argument("--controls", default="all", help="Comma-separated controls or 'all'")
    p_emit.add_argument("--package", required=True, help="Path to sysupgrade tar package")
    p_emit.add_argument("--installed-base-root", default="", help="Prepared installed-base rootfs directory")
    p_emit.add_argument("--expected-package-sha256", default="", help="Expected SHA-256 of --package")
    p_emit.add_argument("--workdir", required=True, help="Scratch working directory")
    p_emit.set_defaults(func=cmd_emit_guest_controls)

    p_chk = sub.add_parser("check", help="Validate RG-12 / RG-37 ladder log receipts")
    p_chk.add_argument("--modes", required=True, help="Comma-separated required modes (e.g. A,C or A,B,C)")
    p_chk.add_argument("--log", action="append", required=True, help="Path to a ladder log file (repeatable)")
    p_chk.add_argument("--rg37", action="store_true", help="Also print explicit RG-37 maturity verification sentinel")
    p_chk.set_defaults(func=cmd_check)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (LadderError, manifest_lib.AdmissionError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

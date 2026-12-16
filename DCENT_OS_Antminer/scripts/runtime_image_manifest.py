#!/usr/bin/env python3
"""Prepare/verify signed runtime metadata after the daemon's final placement/strip.

Trust comes from an explicitly supplied release public key and the immutable
compiler-emitted ELF identity, never from rootfs metadata or strings output.
This helper does not generate keys. Its runtime manifest deliberately excludes
the enclosing rootfs digest, avoiding a self-referential image hash.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

# The installed Toolbox owns the pure signed-byte parser. Publication policy
# stays here; neither the package parser nor its key input can grant admission.
_TOOLBOX = Path(__file__).resolve().parents[2] / "dcent-toolbox/src"
if _TOOLBOX.is_dir() and str(_TOOLBOX) not in sys.path:
    sys.path.insert(0, str(_TOOLBOX))
from dcent_toolbox.core import signed_runtime_image as signed_runtime
from dcent_toolbox.core.signed_runtime_image import (
    PROFILE, MANIFEST, SIGNATURE, DAEMON, SETTINGS_DEFAULT, BUILD_PROFILE,
    MAX_DAEMON, FIELDS, OPTIONAL_FIELDS, ManifestError, build_identity,
    validate_hardware_recipe,
)


def regular_bytes(path: Path, maximum: int, *, single_link: bool = True) -> bytes:
    """Bound reads and refuse symlinks, devices and multi-link mutable inputs."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or (single_link and before.st_nlink != 1):
        raise ManifestError(f"expected single-link regular file: {path}")
    with os.fdopen(os.open(path, flags), "rb") as handle:
        opened = os.fstat(handle.fileno())
        if (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino):
            raise ManifestError(f"input changed while opening: {path}")
        if not 0 < opened.st_size <= maximum:
            raise ManifestError(f"input size outside bounds: {path}")
        data = handle.read(maximum + 1)
        after = os.fstat(handle.fileno())
    identity = lambda item: (item.st_dev, item.st_ino, item.st_mode, item.st_nlink, item.st_size, item.st_mtime_ns, item.st_ctime_ns)
    if identity(opened) != identity(after) or len(data) != opened.st_size:
        raise ManifestError(f"input changed while reading: {path}")
    return data


def openssl(*arguments: str) -> bytes:
    # The MSYS openssl on the release host cannot open \\?\-prefixed NT long
    # paths (recorded by the signing-authority stage). Strip the prefix and
    # hand it the plain native path; MSYS resolves the drive itself.
    normalized = tuple(
        argument.replace("\\\\?\\", "") for argument in map(str, arguments)
    )
    result = subprocess.run(["openssl", *normalized], capture_output=True, check=False, timeout=30)
    if result.returncode:
        raise ManifestError("OpenSSL rejected key/signature: " + result.stderr.decode(errors="replace").strip())
    return result.stdout


def public_key_bytes(path: Path) -> bytes:
    regular_bytes(path, 16384)
    der = openssl("pkey", "-pubin", "-in", path, "-outform", "DER")
    if len(der) != 44 or der[:12] != bytes.fromhex("302a300506032b6570032100"):
        raise ManifestError("trusted public key must be Ed25519")
    return der[12:]


def registry_channel(board: str, channel: str) -> None:
    # Keep the parser shared with the release train/exporter.
    from release_train import load_admissions
    labels = {"beta": "Beta", "stable": "Stable", "experimental": "Experimental", "lab-preview": "LabPreview"}
    if channel not in labels or load_admissions().get(board) != labels[channel]:
        raise ManifestError(f"board/channel is not publishable: {board}/{channel}")


def manifest_document(raw: bytes) -> dict:
    document = signed_runtime.manifest_document(raw)
    registry_channel(document["board_target"], document["channel"])
    return document


def verify_signature(subject: Path, signature: Path, pubkey: Path) -> None:
    public_key_bytes(pubkey)
    if len(regular_bytes(signature, 64)) != 64:
        raise ManifestError("detached Ed25519 signature must be raw 64 bytes")
    openssl("pkeyutl", "-verify", "-pubin", "-inkey", pubkey, "-rawin", "-in", subject, "-sigfile", signature)


def verify(rootfs: Path, board: str, channel: str, version: str, pubkey: Path, hardware_recipe: str = None) -> dict:
    registry_channel(board, channel)
    manifest = regular_bytes(rootfs / MANIFEST, 4096)
    manifest_document(manifest)
    files = {name: manifest if name == MANIFEST else regular_bytes(rootfs / name, maximum, single_link=name != DAEMON)
             for name, maximum in signed_runtime.required_files(manifest).items()}
    return signed_runtime.verify_files(files, public_key_bytes(pubkey), board, channel, version, hardware_recipe)


def _trial_channels() -> tuple[str, ...]:
    return tuple(getattr(signed_runtime, "TRIAL_CHANNELS", ("experimental", "lab-preview")))


def _expected_machine(board: str, b6_profile: dict = None) -> int:
    fn = getattr(signed_runtime, "expected_machine", None)
    if fn is not None:
        return fn(board, b6_profile)
    return 183 if board.startswith("am3-") and not board.startswith("am3-bb") else 40


def prepare(rootfs: Path, board: str, channel: str, version: str, key: Path, pubkey: Path, hardware_recipe: str = "board-default", *, native_sd_profile: bool = False, b6_profile: dict = None, a7_defaults: bool = False) -> dict:
    try:
        from release_runtime_subject import unsigned_subject
    except ImportError:
        unsigned_subject = None
    if unsigned_subject is not None:
        document, daemon = unsigned_subject(rootfs, board, channel, version, pubkey, hardware_recipe,
                                            native_sd_profile=native_sd_profile,
                                            b6_profile=b6_profile, a7_defaults=a7_defaults)
    else:
        registry_channel(board, channel)
        validate_hardware_recipe(board, hardware_recipe)
        daemon = regular_bytes(rootfs / DAEMON, MAX_DAEMON, single_link=False)
        identity = build_identity(daemon)
        a7 = a7_defaults or version.split("+", 1)[0].split("-", 1)[0] == "0.11.0" or b6_profile is not None
        if channel in _trial_channels() and b6_profile is None:
            raise ManifestError("trial production requires an exact B6 member profile")
        if identity["machine"] != _expected_machine(board, b6_profile):
            raise ManifestError("daemon architecture does not match exact board target")
        if identity["version"] != version or identity["public_key"] != public_key_bytes(pubkey):
            raise ManifestError("compiled daemon version/key mismatch")
        document = dict(manifest_profile=PROFILE, board_target=board, channel=channel, version=version,
                        daemon_sha256=hashlib.sha256(daemon).hexdigest(), daemon_size=len(daemon), hardware_recipe=hardware_recipe)
        if a7 and hasattr(signed_runtime, "PROFILE_A7") and hasattr(signed_runtime, "a7_config_digest"):
            document["manifest_profile"] = signed_runtime.PROFILE_A7
            document["first_boot_config_sha256"] = signed_runtime.a7_config_digest(
                regular_bytes(rootfs / (signed_runtime.XIL_CONFIG if board == "am2-s19j" and hardware_recipe == "am2-s19j-xil-loki" and not native_sd_profile else signed_runtime.FIRST_BOOT_CONFIG), signed_runtime.MAX_SETTINGS), require_disconnect_off=b6_profile is not None)
            document["settings_default_sha256"] = signed_runtime.a7_config_digest(
                regular_bytes(rootfs / SETTINGS_DEFAULT, signed_runtime.MAX_SETTINGS), require_disconnect_off=b6_profile is not None)
        if b6_profile is not None:
            document["b6_mining"] = b6_profile
        if native_sd_profile:
            signed_runtime.require_native_sd_idle_capability(daemon)
            if board != "am2-s19j" or hardware_recipe != "board-default":
                raise ManifestError("signed native SD profile requires exact S19j board-default producer")
            content = regular_bytes(rootfs / signed_runtime.NATIVE_SD_PROFILE,
                                    signed_runtime.MAX_NATIVE_SD_PROFILE)
            # The caller is the explicit media producer. Mere presence of a profile
            # in an ordinary NAND/root carrier never requests this authority.
            from native_zynq_sd.current_release import profile
            selected = profile(board)
            expected = {"schema": "dcentos.native_zynq_sd_storage.v1", **{
                name: selected[name] for name in (
                    "board_target", "board_family", "platform", "root_source", "root_fstype",
                    "data_device", "data_uuid", "data_bytes", "data_label")},
                "data_start_sector": selected["partitions"][-1][0]}
            def unique(pairs):
                result = {}
                for name, value in pairs:
                    if name in result:
                        raise ManifestError("duplicate native SD profile field")
                    result[name] = value
                return result
            observed = json.loads(content, object_pairs_hook=unique)
            if (observed != expected or any(type(observed[name]) is not type(value)
                                            for name, value in expected.items())):
                raise ManifestError("exact native S19j media profile required")
            document["native_sd_profile_sha256"] = hashlib.sha256(content).hexdigest()
        if not (a7 and hasattr(signed_runtime, "PROFILE_A7")) and ((rootfs / SETTINGS_DEFAULT).exists() or (rootfs / SETTINGS_DEFAULT).is_symlink()):
            content = regular_bytes(rootfs / SETTINGS_DEFAULT, signed_runtime.MAX_SETTINGS)
            document["settings_default_sha256"] = signed_runtime.settings_default_digest(content)
    directory = rootfs / "etc/dcentos"
    if not directory.is_dir() or directory.is_symlink():
        raise ManifestError("runtime metadata directory must be a real directory")
    # Verify in an isolated directory first; no failed preparation leaves a
    # partially trusted pair. The existing durable signer owns key handling.
    import sign_release_artifact
    with tempfile.TemporaryDirectory(prefix=".runtime-image-", dir=directory) as temporary:
        staged = Path(temporary)
        payload = staged / "runtime-image.json"
        signature = staged / "runtime-image.sig"
        payload.write_bytes((json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode())
        sign_release_artifact.sign_artifact(argparse.Namespace(artifact=str(payload), output_sig=str(signature), key=str(key), pubkey=str(pubkey)))
        verify_signature(payload, signature, pubkey)
        # Refuse a daemon changed between inspection and publication.
        if regular_bytes(rootfs / DAEMON, MAX_DAEMON, single_link=False) != daemon:
            raise ManifestError("daemon changed during manifest preparation")
        for source, destination in ((payload, rootfs / MANIFEST), (signature, rootfs / SIGNATURE)):
            os.chmod(source, 0o644)
            os.replace(source, destination)
    try:
        return verify(rootfs, board, channel, version, pubkey)
    except Exception:
        (rootfs / MANIFEST).unlink(missing_ok=True)
        (rootfs / SIGNATURE).unlink(missing_ok=True)
        raise


def read_b6_profile(path: Path) -> dict:
    def unique(pairs):
        data = {}
        for key, value in pairs:
            if key in data:
                raise ManifestError("duplicate B6 profile field")
            data[key] = value
        return data
    value = json.loads(regular_bytes(path, 4096), object_pairs_hook=unique)
    if not isinstance(value, dict):
        raise ManifestError("B6 profile must be an object")
    return value


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "verify"))
    parser.add_argument("--rootfs", required=True, type=Path)
    parser.add_argument("--board-target", required=True)
    parser.add_argument("--channel", required=True, choices=("beta", "stable", *_trial_channels()))
    parser.add_argument("--version", required=True)
    parser.add_argument("--b6-profile", type=Path, help="prepare the exact signed B6 stock association")
    parser.add_argument("--hardware-recipe", choices=("board-default", "am2-s19j-xil-loki"))
    parser.add_argument("--pubkey", default=os.environ.get("DCENT_RELEASE_PUBKEY_FILE"), type=Path)
    parser.add_argument("--key", default=os.environ.get("DCENT_RELEASE_SIGNING_KEY"), type=Path)
    args = parser.parse_args()
    try:
        if not args.pubkey or (args.action == "prepare" and not args.key):
            raise ManifestError("explicit signing key and trusted public key are required for release preparation")
        arguments = (args.rootfs, args.board_target, args.channel, args.version)
        if args.b6_profile is not None and args.action != "prepare":
            raise ManifestError("--b6-profile is a producer input")
        if args.action == "prepare":
            profile = read_b6_profile(args.b6_profile) if args.b6_profile is not None else None
            document = prepare(*arguments, args.key, args.pubkey, args.hardware_recipe or "board-default", b6_profile=profile)
        else:
            document = verify(*arguments, args.pubkey, args.hardware_recipe)
        print(json.dumps(document, sort_keys=True))
        return 0
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"ERROR: runtime image: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

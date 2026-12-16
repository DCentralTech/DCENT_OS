#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Build explicitly development-only SD media from an authenticated carrier.

It authenticates the complete carrier before mutation, installs current source
overlays/current key-compatible ARM binaries, and reuses the canonical native
assembler and independent reader. No release authority, device I/O or target
execution is provided. Run in fakeroot to retain protected image ownership.
By default userspace comes from the carrier. A separately signed rootfs may be
supplied with its exact digest, allowing fresh Buildroot userspace to use the
same development-only composition and independent validation path.
On one-UID usernamespace hosts, use FAKEROOTDONTTRYCHOWN=1 fakeroot so
ownership stays in fakeroot metadata without attempting unmapped host IDs.
Fund DCENT_OS development: https://d-central.tech/fund/
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import zlib
from contextlib import contextmanager
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import release_native_sd as native
import runtime_image_manifest as runtime
import sign_release_artifact
from binary_build_receipt import ReceiptError, assert_no_symlink_components
from dcent_toolbox.core import current_native_release as reader
from dcent_toolbox.core import current_sd_install
from dcent_toolbox.core.install_package import DEFAULT_RELEASE_PUBKEY_HEX
from dcent_toolbox.core.native_sd_zip import is_native_pair_zip, read_native_pair_zip
from held_assets import held_root, input_location
from source_closure import AM1_S9_NATIVE_INPUTS

TARGETS = frozenset(native.current_release.TARGETS)
DASHBOARD_DIRECTORY = "usr/share/dcentos-dashboard"
# The same normal limits used by dashboard/scripts/check-build-size.mjs.
DASHBOARD_BOUNDS = {"index.html": 2_621_440, "index.html.gz": 615 * 1024,
                    "index.html.sha256": 65}


def authenticated_boot_inputs(target: str, parts: dict[str, bytes]):
    """Capture the exact assembler input tuple, joined to this signed carrier.

    AM2 stores its original input tuple directly on FAT. AM1 stores the
    composed legacy kernel/FPGA representation: retain the existing raw-source
    pins and prove their composed static bytes equal this carrier before use.
    No other model's image or alternate boot ABI is selected here.
    """
    selected = native.current_release.profile(target)
    if selected["board_family"] == "am2":
        names = native.current_release.am2_input_pins(target)
        if not names.keys() <= parts.keys():
            raise ValueError("authenticated carrier lacks exact AM2 boot inputs")
        inputs = native.current_release.am2_boot_assets(target, {name: parts[name] for name in names})
        origins = {name: "authenticated-carrier:" + name for name in inputs}
    else:
        names = tuple(native.boot_assets.S9_INPUTS)
        if len(names) != len(AM1_S9_NATIVE_INPUTS):
            raise ValueError("AM1 raw boot source closure differs from its pinned input tuple")
        assets = held_root(native.WORKSPACE)
        inputs, origins = {}, {}
        for name, relative in zip(names, AM1_S9_NATIVE_INPUTS):
            directory, source = input_location(native.WORKSPACE, relative, assets)
            inputs[name] = runtime.regular_bytes(directory / source, 16 * 1024**2)
            origins[name] = relative
        static = native.current_release.am1_boot_assets(target, inputs)
        if any(parts.get(name) != content for name, content in static.items()):
            raise ValueError("AM1 raw source boot assets differ from the authenticated carrier")
    pins = {name: {"source": origins[name], "bytes": len(content),
                   "sha256": hashlib.sha256(content).hexdigest()}
            for name, content in inputs.items()}
    return inputs, pins


def source_pins(plan):
    return {name: {"source": asset.source, "source_sha256": asset.source_sha256,
                   "mode": asset.mode, "sha256": hashlib.sha256(asset.content).hexdigest()}
            for name, asset in plan.items()}


def verify_packed_sources(root, plan):
    """Prove every source-owned asset and mode, not only the early-init file."""
    for name, asset in plan.items():
        entry = root._entry(name)
        if (entry is None or entry[0] != 2 or entry[1] & 0o7777 != asset.mode
                or root.read(name, max(128 * 1024, len(asset.content))) != asset.content):
            raise ValueError("packed source asset differs from frozen plan: " + name)


def dashboard_input(args):
    """Capture the three shipped dashboard assets with one expected HTML hash."""
    directory = getattr(args, "dashboard_dist", None)
    expected = getattr(args, "dashboard_html_sha256", None)
    if (directory is None) != (expected is None):
        raise ValueError("--dashboard-dist and --dashboard-html-sha256 are required together")
    if directory is None:
        return {}
    if re.fullmatch(r"[0-9a-f]{64}", expected) is None:
        raise ValueError("invalid expected dashboard HTML SHA-256")
    directory = assert_no_symlink_components(directory, "dashboard dist")
    if not directory.is_dir():
        raise ValueError("dashboard dist must be a directory")
    bodies = {name: runtime.regular_bytes(directory / name, limit)
              for name, limit in DASHBOARD_BOUNDS.items()}
    html = bodies["index.html"]
    if (len(html) < 100_000 or hashlib.sha256(html).hexdigest() != expected
            or bodies["index.html.sha256"] != (expected + "\n").encode("ascii")
            or b"<html" not in html.lower() or b"/static/diagnostic-banner.js" not in html):
        raise ValueError("dashboard HTML, expected SHA-256 or digest file differs")
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        expanded = decoder.decompress(bodies["index.html.gz"], len(html) + 1)
    except zlib.error as error:
        raise ValueError("dashboard gzip is invalid") from error
    if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail or expanded != html:
        raise ValueError("dashboard gzip must exactly contain the selected HTML")
    return {
        f"{DASHBOARD_DIRECTORY}/{name}": native.assets.Asset(
            content, 0o644, str(directory / name), hashlib.sha256(content).hexdigest())
        for name, content in bodies.items()
    }


def userspace_input(args, inherited: bytes):
    """Capture a separately pinned filesystem without claiming its build origin.

    The selected filesystem's runtime signature is checked after extraction,
    before mutation. A digest alone is not used as its runtime authority.
    """
    path = getattr(args, "userspace_rootfs", None)
    expected = getattr(args, "userspace_rootfs_sha256", None)
    if (path is None) != (expected is None):
        raise ValueError("--userspace-rootfs and --userspace-rootfs-sha256 are required together")
    if path is None:
        return inherited, "authenticated-carrier"
    if re.fullmatch(r"[0-9a-f]{64}", expected) is None:
        raise ValueError("userspace rootfs requires a lowercase SHA-256 digest")
    content = runtime.regular_bytes(path, 512 * 1024**2)
    if hashlib.sha256(content).hexdigest() != expected:
        raise ValueError("supplied userspace rootfs SHA-256 mismatch")
    return content, "supplied-authenticated-rootfs"


def development_authority(key: Path, public: Path, carrier_public: Path) -> bytes:
    """Require explicit separate authority; never inherit a release signer."""
    raw = runtime.public_key_bytes(public)
    if raw == bytes.fromhex(DEFAULT_RELEASE_PUBKEY_HEX) or raw == runtime.public_key_bytes(carrier_public):
        raise ValueError("development authority must differ from production and carrier trust")
    info = key.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600
            or stat.S_IMODE(key.parent.stat().st_mode) != 0o700):
        raise ValueError("development private key requires a private directory and mode 0600")
    return raw


@contextmanager
def scoped_signer(key, public):
    values = {"DCENT_RELEASE_SIGNING_KEY": str(key), "DCENT_RELEASE_PUBKEY_FILE": str(public),
              "DCENT_RELEASE_CHANNEL": "beta", "DCENT_RELEASE_HARDWARE_RECIPE": "board-default",
              # Use the native epoch in SquashFS and UTC for FAT's local timestamps.
              "SOURCE_DATE_EPOCH": str(native.boot_assets.EPOCH), "TZ": "UTC"}
    previous = {name: os.environ.get(name) for name in values}
    try:
        os.environ.update(values)
        yield
    finally:
        for name, value in previous.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


def _authenticate_published_carrier(image, target, version, public, source, signature):
    key = Ed25519PublicKey.from_public_bytes(runtime.public_key_bytes(public))
    try:
        report, _ = current_sd_install._verify_published_snapshot(
            image, target, version, "beta", key, source, signature
        )
    except ValueError as error:
        if isinstance(error.__cause__, InvalidSignature):
            raise ValueError("published carrier signature verification failed with --carrier-public-key") from error
        raise
    return report


def authenticated_carrier(image: Path, target: str, version: str, public: Path, *,
                          bundle_validator=None, maximum=512 * 1024**2):
    image = image.absolute()
    if is_native_pair_zip(image):
        member, source, signature, archive_sha = read_native_pair_zip(image)
        if len(source) > maximum:
            raise ValueError("native SD ZIP image exceeds the carrier size bound")
        report = _authenticate_published_carrier(image.with_name(member), target, version, public, source, signature)
        report = dict(report, image_path=str(image), source_archive={"sha256": archive_sha, "image_member": member})
        return report, source

    signature_path = Path(str(image) + ".sig")
    if not os.path.lexists(signature_path):
        raise ValueError("development carrier requires its adjacent detached .sig")
    if current_sd_install._published_pair(image, target, "beta"):
        source = runtime.regular_bytes(image, maximum)
        signature = runtime.regular_bytes(signature_path, 64)
        report = _authenticate_published_carrier(image, target, version, public, source, signature)
        return report, source

    validate = reader.validate_current_native_release if bundle_validator is None else bundle_validator
    report = validate(
        image, target, version=version, channel="beta", pubkey=public
    )
    source = runtime.regular_bytes(image, maximum)
    if hashlib.sha256(source).hexdigest() != report["image_sha256"]:
        raise ValueError("carrier changed after authentication")
    return report, source


def carrier_file_sha256(report):
    archive = report.get("source_archive")
    return archive["sha256"] if archive else report["image_sha256"]


def build(args) -> dict:
    target = args.board_target
    if target not in TARGETS:
        raise ValueError("exact current native AM1/AM2 SquashFS development target required")
    compact_128mb = getattr(args, "compact_128mb", False)
    if compact_128mb:
        native.current_release.compact_profile(target)
    if os.geteuid() != 0:
        raise ValueError("run the ordinary-file composer under fakeroot for image ownership")
    key, public = args.development_key.absolute(), args.development_public_key.absolute()
    public_bytes = development_authority(key, public, args.carrier_public_key)
    job = args.job_root.absolute()
    if job.exists() or job.is_symlink():
        raise ValueError("preserve previous output; choose a new private job directory")
    # Authenticate the complete image and runtime before creating a root.
    carrier, source = authenticated_carrier(
        args.carrier, target, args.carrier_version, args.carrier_public_key
    )
    _, _, parts, _, _ = reader.native_contents(source, target)
    boot_inputs, boot_pins = authenticated_boot_inputs(target, parts)
    userspace, userspace_origin = userspace_input(args, parts["rootfs.squashfs"])
    dashboard = dashboard_input(args)
    inherited_userspace = userspace_origin == "authenticated-carrier"
    job.mkdir(mode=0o700, parents=False)
    binaries, boots, images = job / "binaries", job / "boot-inputs", job / "images"
    for directory in (binaries, boots, images):
        directory.mkdir(mode=0o700)
    for name in ("dcentrald", "dcentos-init", "dcentos-discovery"):
        content = runtime.regular_bytes(args.binaries / name, runtime.MAX_DAEMON, single_link=False)
        native.install(binaries, name, content, 0o755)
    identity = runtime.build_identity((binaries / "dcentrald").read_bytes())
    if identity["public_key"] != public_bytes or identity["version"] != args.version or identity["machine"] != 40:
        raise ValueError("current ARMv7 daemon must match the explicit development key/version")
    rootfs = job / "input-root.squashfs"
    rootfs.write_bytes(userspace)
    root = job / "root"
    native.command("/usr/bin/unsquashfs", "-no-progress", "-processors", "1",
                   "-d", root, rootfs)
    # Re-prove extraction content/signatures before the first mutation.
    source_board = runtime.regular_bytes(native.direct(root, "etc/dcentos/board_target"), 128).decode().strip()
    runtime.verify(root, source_board, "beta",
                   args.carrier_version if inherited_userspace else args.version,
                   args.carrier_public_key if inherited_userspace else public)
    for name, content in boot_inputs.items():
        (boots / name).write_bytes(content)
    source_plan = native.current_release.source_assets(native.WORKSPACE, target, compact_128mb=compact_128mb)
    evidence = {"schema": "dcentos.development-native-media/v1", "development_only": True,
                "release_grade": False, "publication_authorized": False,
                "physical_qualification": "pending", "board_target": target,
                "version": args.version, "inherited_userspace": inherited_userspace,
                "userspace_origin": userspace_origin,
                "userspace_root_sha256": hashlib.sha256(userspace).hexdigest(),
                "userspace_source_board": source_board,
                "runtime_compatibility_channel": "beta",
                "carrier_image_sha256": carrier["image_sha256"],
                "carrier_version": args.carrier_version,
                "carrier_root_sha256": hashlib.sha256(parts["rootfs.squashfs"]).hexdigest(),
                "boot_inputs": boot_pins,
                "development_public_key_sha256": hashlib.sha256(public_bytes).hexdigest(),
                "composer_sources": {name: hashlib.sha256((native.PROJECT / "scripts" / name).read_bytes()).hexdigest()
                                     for name in ("build_native_sd_development.py", "release_native_sd.py", "runtime_image_manifest.py",
                                                  "native_zynq_sd/boot_assets.py", "native_zynq_sd/current_release.py",
                                                  "held_assets.py", "source_closure.py")},
                "source_overlay": source_pins(source_plan),
                "binaries": {name: native.pin(binaries / name) for name in ("dcentrald", "dcentos-init", "dcentos-discovery")}}
    if compact_128mb:
        evidence["compact_128mb"] = True
    if dashboard:
        evidence["dashboard_overlay"] = source_pins(dashboard)
        for name, asset in dashboard.items():
            native.install(root, name, asset.content, asset.mode)
    native.install(root, "etc/dcentos-version", (args.version + "\n").encode())
    native.install(root, "etc/dcentos/development-media.json",
                   (json.dumps(evidence, sort_keys=True, indent=2) + "\n").encode())
    with scoped_signer(key, public):
        native._compose_verified_root(root, target, binaries, native.exports.producer_for(target, artifact_kind="native-sd-image"),
                                      key, public, "beta", "board-default", source_board, args.version,
                                      source_plan=source_plan)
        image = native.assemble(root, images, target, boots, compact_128mb=compact_128mb)
        development_image = images / ("dcentos-" + target + "-DEVELOPMENT_ONLY.img")
        for suffix in (".manifest.json", ".runtime-image.json", ".runtime-image.sig", ""):
            Path(str(image) + suffix).rename(Path(str(development_image) + suffix))
        image = development_image
        sidecar = Path(str(image) + ".manifest.json")
        document = json.loads(sidecar.read_text())
        document.update(development_only=True, release_grade=False, publication_authorized=False,
                        inherited_userspace=inherited_userspace, development_evidence=evidence, image=image.name)
        sidecar.write_text(json.dumps(document, sort_keys=True, indent=2) + "\n")
        sign_release_artifact.sign_artifact(argparse.Namespace(
            artifact=str(image), output_sig=str(image) + ".sig", key=str(key), pubkey=str(public)))
        observed = reader.validate_current_native_release(image, target, version=args.version,
                                                          channel="beta", pubkey=public)
    observed_root, _, _, _, _ = reader.native_contents(image.read_bytes(), target)
    verify_packed_sources(observed_root, source_plan)
    verify_packed_sources(observed_root, dashboard)
    if source_pins(native.current_release.source_assets(
        native.WORKSPACE, target, compact_128mb=compact_128mb
    )) != source_pins(source_plan):
        raise ValueError("source overlay changed during development composition")
    if json.loads(observed_root.read("etc/dcentos/development-media.json")) != evidence:
        raise ValueError("packed development provenance differs")
    (images / "DEVELOPMENT_ONLY.txt").write_text(
        "DEVELOPMENT ONLY. Disposable signing authority.\n"
        "Userspace origin: " + userspace_origin + ".\n"
        "Current source overlays and current ARM binaries. Not a production release.\n"
        "No physical boot/mining qualification; no onboard installer or NAND writes.\n"
        "Do not publish or distribute as an official firmware image.\n"
        "Fund DCENT_OS development: https://d-central.tech/fund/\n")
    (images / "TESTER_README.txt").write_bytes((images / "DEVELOPMENT_ONLY.txt").read_bytes())
    result = {**evidence, "image": native.pin(image), "image_path": str(image),
              "independent_inspection": observed, "device_contact": "none", "network_contact": "none"}
    if "source_archive" in carrier:
        result["carrier_archive"] = carrier["source_archive"]
    (job / "development-result.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--board-target", choices=sorted(TARGETS), required=True)
    parser.add_argument("--carrier", type=Path, required=True,
                        help="Native SD bundle, image with adjacent detached .sig, or signed native SD ZIP.")
    parser.add_argument("--carrier-public-key", type=Path, required=True)
    parser.add_argument("--carrier-version", required=True)
    parser.add_argument("--userspace-rootfs", type=Path,
                        help="Separately signed rootfs, authenticated with the development public key.")
    parser.add_argument("--userspace-rootfs-sha256",
                        help="Exact lowercase digest of the separately supplied rootfs; required with --userspace-rootfs.")
    parser.add_argument("--dashboard-dist", type=Path,
                        help="Use the HTML, gzip and SHA-256 from this dashboard build.")
    parser.add_argument("--dashboard-html-sha256",
                        help="Expected HTML SHA-256, required with --dashboard-dist.")
    parser.add_argument("--binaries", type=Path, required=True)
    parser.add_argument("--development-key", type=Path, required=True)
    parser.add_argument("--development-public-key", type=Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--job-root", type=Path, required=True)
    parser.add_argument("--compact-128mb", action="store_true",
                        help="Use the exact compact BM1397 development geometry.")
    args = parser.parse_args()
    try:
        result = build(args)
        print(json.dumps({name: result[name] for name in ("development_only", "release_grade", "board_target", "image_path", "image")}, indent=2))
        return 0
    except (ValueError, OSError, ReceiptError, subprocess.SubprocessError) as error:
        print("Development SD composition failed: " + str(error), file=__import__("sys").stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

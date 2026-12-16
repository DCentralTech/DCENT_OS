#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Build and verify exact Amlogic management CPU models."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import stat
import subprocess
import sys
import tarfile
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from build_am3_route_capsule import cpio_upsert, gzip_deterministic, sign_manifest

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS.parents[1] / "dcent-toolbox/src"))
from dcent_toolbox.bmu.identity import identity_for_header_hash
from dcent_toolbox.core.amlogic_model_lineage import (
    MODEL_DAEMON_PATH,
    S19_CLASSIC_DAEMON_SHA256,
    S19_CLASSIC_PREDECESSOR,
    S19J_PRO_PLUS_NOPIC_PREDECESSOR,
    S19J_PRO_PREDECESSOR,
    PublishedPredecessor,
)
from dcent_toolbox.core.classic_aml_candidate import cpio_entries, gunzip, regular_bytes
from dcent_toolbox.core.nopic_aml_candidate import _ramdisk_from_uimage
from dcent_toolbox.core.amlogic_s19_stock_boot_inputs import process_stock_boot_inputs
from dcent_toolbox.core.s23_hydro_model_media import S19J_PRO_NOPIC_MODELS, S19J_PRO_NOPIC_STOCK_TARGET
from dcent_toolbox.core.s23_stock_recovery import inspect_amlogic_stock_recovery_source

DEFAULT_BOARD = "amlogic-s21imm"
SOURCE_SHA = "8f15110ff5be37f10bfd2a6904adaa74cca03cdcc495c0bea641f190c549e696"
KERNEL_SHA = "48c7d161b85252c3e40be2758796015ad11f8f2022eddf203bb33e22692ee159"
CAPSULE_ROOT = "sysupgrade-am3-s21pro"
SUPERVISOR = SCRIPTS.parent / "br2_external_dcentos/board/amlogic/management-only-S82dcentrald"
IMAGE = "rootfs.cpio.gz"
KERNEL = "kernel.Image"
RECEIPT = "MODEL.json"
SIGNATURE = "MODEL.sig"
LIMIT = 40 * 1024**2
STOCK_WITNESS = "etc/dcentos/model_stock_witness.json"


@dataclass(frozen=True)
class ModelProfile:
    board: str
    platform: str
    schema: str
    owner: str
    label: str
    config: Path
    published_predecessor: PublishedPredecessor | None = None
    stock_header_hash: int | None = None
    daemon_sha256: str | None = None
    stock_release: str | None = None
    merged_stock_identity: dict[str, str] | None = None
    merged_stock_hashboard: str | None = None

    def stock_witness(self) -> dict[str, str] | None:
        if self.merged_stock_identity is not None:
            return self.merged_stock_identity
        if self.stock_header_hash is None:
            return None
        identity = identity_for_header_hash(self.stock_header_hash)
        if identity is None:
            raise ValueError("Exact model stock identity is missing")
        return {"name": Path(identity.artifact).name, "sha256": identity.artifact_sha256,
                "subtype": identity.identity}

    def settings(self) -> dict[str, bytes]:
        settings = {
            "etc/dcentos/board_target": f"{self.board}\n".encode(),
            "etc/dcentos/platform": f"{self.platform}\n".encode(),
            "etc/dcentos-platform": f"{self.platform}\n".encode(),
            "etc/dcentos/mutation_policy": b"management-only\n",
            "etc/dcentrald.toml": self.config.read_bytes(),
        }
        if stock := self.stock_witness():
            settings[STOCK_WITNESS] = (json.dumps(stock, sort_keys=True) + "\n").encode()
        return settings


MODELS = {
    "amlogic-s23": ModelProfile(
        "amlogic-s23", "am3-aml-s23", "dcentos.s23-hydro-amlogic-management-model/v1",
        "dcentos-s23-hydro-management", "S23 Hydro", SCRIPTS / "fixtures/s23_hydro_management.toml",
        stock_header_hash=0x97605662F4CB290B,
    ),
    "amlogic-u3s23h": ModelProfile(
        "amlogic-u3s23h", "am3-aml-u3s23h", "dcentos.u3s23h-amlogic-management-model/v1",
        "dcentos-u3s23h-management", "U3S23H", SCRIPTS / "fixtures/u3s23h_management.toml",
        stock_header_hash=0x630BD9942133E403,
    ),
    "amlogic-s21plusplus": ModelProfile(
        "amlogic-s21plusplus", "am3-aml-s21plusplus", "dcentos.s21-plus-plus-amlogic-management-model/v1",
        "dcentos-s21-plus-plus-management", "S21++", SCRIPTS / "fixtures/s21_plus_plus_management.toml",
        stock_header_hash=0x09D01FBDA379D0B2, daemon_sha256=S19_CLASSIC_DAEMON_SHA256, stock_release="20260630",
    ),
    "amlogic-s21proplus": ModelProfile(
        "amlogic-s21proplus", "am3-aml-s21proplus", "dcentos.s21-pro-plus-amlogic-management-model/v1",
        "dcentos-s21-pro-plus-management", "S21 Pro+", SCRIPTS / "fixtures/s21_pro_plus_management.toml",
        stock_header_hash=0x55F1D49CEF9C579D, daemon_sha256=S19_CLASSIC_DAEMON_SHA256, stock_release="20260814",
    ),
    DEFAULT_BOARD: ModelProfile(
        DEFAULT_BOARD, "am3-aml-s21imm", "dcentos.s21-immersion-amlogic-management-model/v1",
        "dcentos-s21imm-management", "S21 Immersion", SCRIPTS / "fixtures/s21_immersion_management.toml",
    ),
    "amlogic-s21xpimm": ModelProfile(
        "amlogic-s21xpimm", "am3-aml-s21xpimm", "dcentos.s21-xp-immersion-amlogic-management-model/v1",
        "dcentos-s21xpimm-management", "S21 XP Immersion", SCRIPTS / "fixtures/s21_xp_immersion_management.toml",
    ),
    "amlogic-s21plus": ModelProfile(
        "amlogic-s21plus", "am3-aml-s21plus", "dcentos.s21-plus-air-amlogic-management-model/v1",
        "dcentos-s21plus-management", "S21+ air", SCRIPTS / "fixtures/s21_plus_air_management.toml",
    ),
    "am3-s19xp-plus": ModelProfile(
        "am3-s19xp-plus", "am3-aml-s19xp-plus", "dcentos.s19-xp-plus-air-amlogic-management-model/v1",
        "dcentos-s19xp-plus-management", "S19 XP+ air", SCRIPTS / "fixtures/s19_xp_plus_air_management.toml",
        PublishedPredecessor(
            label="S19 XP",
            archive_size=43100160,
            archive_sha256="8719743457c2a009849871d113a66ffcabf5485db9e2d1c315ea1e5ce17b8fb6",
            signature_sha256="e0fc39099396d4c2d79669fb65b59381b5c0970ca76170c1fa377470b6972d46",
            public_key_sha256="e56e4fe6a4fc23d300b43fb0ef4ede0dcfda19c8988eb9c11476981445e55ee3",
        ),
    ),
    "am3-s19-classic": ModelProfile(
        "am3-s19-classic", "am3-aml-s19-classic", "dcentos.s19-nbs1902-amlogic-management-model/v1",
        "dcentos-s19-classic-management", "S19 NBS1902", SCRIPTS / "fixtures/s19_classic_amlogic_management.toml",
        S19_CLASSIC_PREDECESSOR, daemon_sha256=S19_CLASSIC_DAEMON_SHA256,
    ),
    "am3-s19jpro-plus-nopic": ModelProfile(
        "am3-s19jpro-plus-nopic", "am3-aml-s19jpro-plus-nopic",
        "dcentos.s19j-pro-plus-nopic-aml-amlogic-management-model/v1",
        "dcentos-s19j-pro-plus-nopic-management", "S19j Pro Plus NoPIC",
        SCRIPTS / "fixtures/s19j_pro_plus_nopic_amlogic_management.toml",
        S19J_PRO_PLUS_NOPIC_PREDECESSOR, daemon_sha256=S19_CLASSIC_DAEMON_SHA256,
    ),
    "am3-s19-88": ModelProfile(
        "am3-s19-88", "am3-aml-s19-88", "dcentos.s19-88-amlogic-management-model/v1",
        "dcentos-unit-management", "S19 (88)", SCRIPTS / "fixtures/s19_88_amlogic_management.toml",
        S19J_PRO_PREDECESSOR,
    ),
    "am3-s19-126": ModelProfile(
        "am3-s19-126", "am3-aml-s19-126", "dcentos.s19-126-amlogic-management-model/v1",
        "dcentos-unit-management", "S19 (126)", SCRIPTS / "fixtures/s19_126_amlogic_management.toml",
        S19J_PRO_PREDECESSOR,
    ),
    "am3-s19jplus": ModelProfile(
        "am3-s19jplus", "am3-aml-s19jplus", "dcentos.s19j-plus-amlogic-management-model/v1",
        "dcentos-s19jplus-management", "S19j+", SCRIPTS / "fixtures/s19j_plus_amlogic_management.toml",
        S19J_PRO_PREDECESSOR,
    ),
    "am3-s19pro-aml": ModelProfile(
        "am3-s19pro-aml", "am3-aml-s19pro", "dcentos.s19-pro-amlogic-management-model/v1",
        "dcentos-s19pro-aml-management", "S19 Pro Amlogic", SCRIPTS / "fixtures/s19_pro_amlogic_management.toml",
        PublishedPredecessor(
            label="S19 Pro Xilinx",
            archive_size=219152384,
            archive_sha256="3e487b7b1aba93a9a38940aa82bbeeb4d6b0a175e506311faf79766855307b57",
            signature_sha256="066a663761b40555b436b2760b6d98816c01a197720e9f0c787b973acf04c1b9",
            public_key_sha256="e56e4fe6a4fc23d300b43fb0ef4ede0dcfda19c8988eb9c11476981445e55ee3",
        ),
    ),
}
MODELS.update({
    profile.target: ModelProfile(
        profile.target, profile.platform, profile.management_schema, f"dcentos-{profile.slug}-management",
        f"S19j Pro NoPIC {profile.model_variant}",
        SCRIPTS / f"fixtures/s19jpro_nopic_{profile.model_variant.lower()}_management.toml",
        profile.predecessor, daemon_sha256=profile.daemon_sha256,
        merged_stock_identity=profile.stock, merged_stock_hashboard=profile.model_variant,
    )
    for profile in S19J_PRO_NOPIC_MODELS
})


def pin(data: bytes) -> dict:
    return {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def verify_signature(data: bytes, signature: bytes, key: Path, *, key_sha256: str | None = None,
                     key_name: str = "Beta publisher") -> None:
    if len(signature) != 64:
        raise ValueError("Expected a raw Ed25519 detached signature")
    key_material = regular_bytes(key, 8192)
    if key_sha256 is not None and pin(key_material)["sha256"] != key_sha256:
        raise ValueError(f"Lineage key differs from the pinned {key_name}")
    with TemporaryDirectory(prefix="dcent-s21imm-verify-") as work:
        files = (Path(work) / name for name in ("data", "signature", "public.pem"))
        subject, detached, public = files
        subject.write_bytes(data)
        detached.write_bytes(signature)
        public.write_bytes(key_material)
        result = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", public,
             "-in", subject, "-sigfile", detached],
            capture_output=True, check=False, timeout=20,
        )
        if result.returncode:
            raise ValueError("Detached signature differs from the independently selected public key")


def indexed_cpio(cpio: bytes) -> dict:
    entries = cpio_entries(cpio)
    indexed = {name.removeprefix("./"): (name, fields, body) for name, (fields, body) in entries.items()}
    if len(indexed) != len(entries):
        raise ValueError("Duplicate normalized ramdisk path")
    return indexed


def management_ramdisk(source: bytes, profile: ModelProfile, daemon: bytes | None = None) -> bytes:
    with tarfile.open(fileobj=io.BytesIO(source), mode="r:") as capsule:
        name = f"{CAPSULE_ROOT}/root"
        matches = [row for row in capsule.getmembers() if row.name == name]
        if len(matches) != 1 or not matches[0].isfile() or not 64 < matches[0].size <= LIMIT:
            raise ValueError("Exact AArch64 source ramdisk is missing")
        original = capsule.extractfile(matches[0]).read()
    cpio = gunzip(_ramdisk_from_uimage(original), 256 * 1024**2)
    entries = indexed_cpio(cpio)
    if "etc/dcentos/release-image" in entries:
        raise ValueError("The management model requires the exact development posture")

    supervisor = SUPERVISOR.read_bytes()
    for previous, desired in ((b"am3-aml-t21", profile.platform), (b"am3-t21", profile.board),
                              (b"dcentos-t21-management", profile.owner), (b"T21", profile.label)):
        if previous not in supervisor:
            raise ValueError("Maintained exact management supervisor source has changed")
        supervisor = supervisor.replace(previous, desired.encode())
    disabled = b"#!/bin/sh\n# The isolated management CPU model carries no external services.\nexit 0\n"
    replacements = {
        **{name: (content, 0o644) for name, content in profile.settings().items()},
        "etc/init.d/S82dcentrald": (supervisor, 0o755),
        "etc/init.d/S40network": (b"#!/bin/sh\n[ \"$1\" != start ] || ip link set lo up\n", 0o755),
        "etc/init.d/S50dropbear": (disabled, 0o755),
        "etc/init.d/S80dashboard": (disabled, 0o755),
        "etc/init.d/S81mcp": (disabled, 0o755),
    }
    if daemon is not None:
        replacements[MODEL_DAEMON_PATH] = (daemon, 0o755)
    updates = {}
    for name, (content, mode) in replacements.items():
        if name == STOCK_WITNESS and name not in entries:
            updates[name] = content
            continue
        if name not in entries or entries[name][1][1:5] != [stat.S_IFREG | mode, 0, 0, 1]:
            raise ValueError(f"Protected source member differs for {name}")
        updates[entries[name][0]] = content
    return gzip_deterministic(cpio_upsert(cpio, updates))


def build(args: argparse.Namespace, profile: ModelProfile) -> dict:
    stock = profile.stock_witness()
    if stock is not None:
        if args.stock_bmu is None:
            raise ValueError("This board requires the exact stock BMU as identity evidence")
        if profile.merged_stock_identity is not None:
            observed = process_stock_boot_inputs(S19J_PRO_NOPIC_STOCK_TARGET, args.stock_bmu, "inspect")["receipt"]
            member, product = observed["selected_inner_bmu"], observed["signed_zynq_product_lineage"]
            if (stock["sha256"] != observed["source_bmu"]["sha256"] or stock["subtype"] != member["variant"]
                    or stock["member_sha256"] != member["sha256"]
                    or stock["topology_subtype"] != product["selected_inner_bmu"]["variant"]
                    or stock["topology_sha256"] != product["stock_topology_sha256"]
                    or profile.merged_stock_hashboard not in product["stock_hashboard_selectors"]):
                raise ValueError("Rooted Amlogic carrier and exact signed product topology are required")
        else:
            observed = inspect_amlogic_stock_recovery_source(args.stock_bmu, profile.board, profile.stock_release)
            artifact = observed["stock_artifact"]
            if stock != {"name": artifact["name"], "sha256": artifact["sha256"], "subtype": observed["stock_subtype"]}:
                raise ValueError("Authenticated stock BMU does not match the exact model identity")
    elif args.stock_bmu is not None:
        raise ValueError("This board does not take a stock BMU identity input")
    predecessor = profile.published_predecessor
    archive, detached, publisher = args.published_predecessor, args.predecessor_signature, args.predecessor_public_key
    if predecessor is not None:
        if not (archive and detached and publisher):
            raise ValueError("This board requires the published predecessor archive, signature, and public key")
        archived = regular_bytes(archive, max(64 * 1024**2, predecessor.archive_size))
        signature = regular_bytes(detached, 64)
        if pin(archived) != predecessor.receipt()["archive"] or pin(signature)["sha256"] != predecessor.signature_sha256:
            raise ValueError(f"Published predecessor differs from the pinned {predecessor.label} archive and signature")
        verify_signature(archived, signature, publisher, key_sha256=predecessor.public_key_sha256)
    elif archive or detached or publisher:
        raise ValueError("This board does not take published predecessor inputs")

    source = regular_bytes(args.source, 64 * 1024**2)
    if pin(source)["sha256"] != SOURCE_SHA:
        raise ValueError("Source differs from the held first-party AArch64 development capsule")
    verify_signature(source, regular_bytes(args.source_signature, 64), args.source_public_key)
    kernel = regular_bytes(args.model_kernel, LIMIT)
    if pin(kernel)["sha256"] != KERNEL_SHA:
        raise ValueError("AArch64 model kernel differs from the held first-party model")
    daemon = None
    daemon_path = getattr(args, "model_daemon", None)
    if profile.daemon_sha256 is not None:
        if daemon_path is None:
            raise ValueError("This board requires the pinned first-party AArch64 model daemon")
        daemon = regular_bytes(daemon_path, LIMIT)
        if pin(daemon)["sha256"] != profile.daemon_sha256:
            raise ValueError("The first-party AArch64 model daemon differs from the pinned binary")
    elif daemon_path is not None:
        raise ValueError("This board does not take a separate model daemon")
    root = management_ramdisk(source, profile, daemon)
    receipt = {
        "schema": profile.schema, "board_target": profile.board, "platform": profile.platform,
        "source_development_archive": pin(source), "hardware_policy": "management-only",
        "network": "isolated-loopback", "physical_boot_authorized": False, "install_authorized": False,
        "payloads": {IMAGE: pin(root), KERNEL: pin(kernel)},
    }
    if predecessor is not None:
        receipt["published_predecessor"] = predecessor.receipt()
    if stock is not None:
        receipt["stock_identity_evidence"] = stock
    if daemon is not None:
        receipt["model_daemon"] = pin(daemon)
    data = (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode()
    signature = sign_manifest(data, args.signing_key)
    verify_signature(data, signature, args.public_key)
    args.output.mkdir(mode=0o700)
    for name, payload in ((IMAGE, root), (KERNEL, kernel), (SIGNATURE, signature), (RECEIPT, data)):
        with (args.output / name).open("xb") as file:
            file.write(payload)
    return verify(args.output, args.public_key, profile)


def verify(folder: Path, key: Path, profile: ModelProfile) -> dict:
    data = regular_bytes(folder / RECEIPT, 8192)
    verify_signature(data, regular_bytes(folder / SIGNATURE, 64), key)
    receipt = json.loads(data)
    if (not isinstance(receipt, dict) or receipt.get("schema") != profile.schema
            or receipt.get("board_target") != profile.board or receipt.get("platform") != profile.platform
            or receipt.get("hardware_policy") != "management-only" or receipt.get("network") != "isolated-loopback"
            or receipt.get("physical_boot_authorized") is not False or receipt.get("install_authorized") is not False):
        raise ValueError("Signed model identity or authority differs")
    source = receipt.get("source_development_archive")
    if not isinstance(source, dict) or source.get("sha256") != SOURCE_SHA:
        raise ValueError("Signed model source identity differs")
    predecessor = profile.published_predecessor
    if receipt.get("published_predecessor") != (predecessor.receipt() if predecessor is not None else None):
        raise ValueError("Signed model published predecessor identity differs")
    if receipt.get("stock_identity_evidence") != profile.stock_witness():
        raise ValueError("Signed model stock identity differs")
    payloads = receipt.get("payloads")
    if not isinstance(payloads, dict) or set(payloads) != {IMAGE, KERNEL}:
        raise ValueError("Signed model payload roster differs")
    bodies = {name: regular_bytes(folder / name, LIMIT) for name in payloads}
    for name, body in bodies.items():
        if pin(body) != payloads[name]:
            raise ValueError(f"Signed model payload differs for {name}")
    if payloads[KERNEL]["sha256"] != KERNEL_SHA:
        raise ValueError("Signed AArch64 model kernel differs from the held model")
    entries = indexed_cpio(gunzip(bodies[IMAGE], 256 * 1024**2))
    if profile.daemon_sha256 is not None:
        _, fields, daemon = entries.get(MODEL_DAEMON_PATH, (None, [], b""))
        daemon_pin = pin(daemon)
        if (fields[1:5] != [stat.S_IFREG | 0o755, 0, 0, 1] or daemon_pin["sha256"] != profile.daemon_sha256
                or receipt.get("model_daemon") != daemon_pin):
            raise ValueError("Signed model daemon protection or bytes differ")
    for name, expected in profile.settings().items():
        item = entries.get(name)
        if item is None or item[1][1:5] != [stat.S_IFREG | 0o644, 0, 0, 1] or item[2] != expected:
            raise ValueError(f"Signed model protection or content differs for {name}")
    return receipt


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    command = parser.add_subparsers(dest="action", required=True)
    create = command.add_parser("build", help="Build an isolated signed development model")
    for flag in ("source", "source-signature", "source-public-key", "model-kernel", "signing-key", "public-key", "output"):
        create.add_argument(f"--{flag}", type=Path, required=True)
    create.add_argument("--published-predecessor", type=Path, help="Original publisher-signed lineage file required by the exact board")
    create.add_argument("--predecessor-signature", type=Path, help="Exact detached Beta publisher signature for that archive")
    create.add_argument("--predecessor-public-key", type=Path, help="Independently retained Beta publisher Ed25519 public key")
    create.add_argument("--stock-bmu", type=Path, help="Exact stock BMU to authenticate as model identity evidence")
    create.add_argument("--model-daemon", type=Path, help="Pinned first-party AArch64 daemon where required by the exact board")
    check = command.add_parser("verify", help="Verify signed model roles in an ordinary directory")
    check.add_argument("--output", type=Path, required=True)
    check.add_argument("--public-key", type=Path, required=True)
    for action in (create, check):
        action.add_argument("--board", choices=tuple(MODELS), default=DEFAULT_BOARD)
    args = parser.parse_args()
    profile = MODELS[args.board]
    try:
        result = build(args, profile) if args.action == "build" else verify(args.output, args.public_key, profile)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Amlogic management model refused: {error}\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

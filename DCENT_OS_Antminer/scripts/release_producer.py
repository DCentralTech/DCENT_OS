#!/usr/bin/env python3
"""Current release producers and their strict, path-bounded result contract.

This contract is independent of frozen portable-evidence v1/v2. A producer
declares an artifact route, never first-install or physical qualification.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import datetime as dt
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import tempfile
from types import MappingProxyType
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from durable_file_io import fsync_directory


PROFILE = "dcentos-release-producer-result/v1"
COHORT_PROFILE = "dcentos-release-producer-cohort/v1"
MAX_ARTIFACT = 64 * 1024**3
MAX_RESULT = 1024**2
ROLES = ("primary", "primary_signature", "runtime_manifest", "runtime_signature")

#: SD-ADV-H1 (round-5 adversarial, SD-BUILDS-ADVERSARIAL §2.6): the per-rail
#: TESTER_README.txt shipped in the published beta directories said only
#: "Write the complete .img to removable SD media" — omitting the mandatory
#: boot-selector step (a NAND-strapped board silently ignores the card), the
#: concrete write command and the concrete signature-verification command.
#: An operator following the shipped README alone produced a silent non-boot.
#: The gate below therefore requires those three procedural elements in the
#: actual shipped bytes, not mere existence of the file.
#:
#: S22-10 (ADVERSARIAL-S22 LOW, recorded): needle matching is a REGRESSION
#: BACKSTOP, not tamper-proof — inverted English satisfies it ("No boot
#: selector step is needed" contains the selector needle; proven in the
#: report). The gate's real job is catching the regression to the
#: contentless published-beta README shape (which it refuses byte-for-
#: byte); it cannot judge procedural truth, and the README bytes are
#: code-composed in this same repo, so the honest fix for a wrong README
#: is the composer, not a stronger needle.
README_MAX_BYTES = 64 * 1024
#: Any one of these proves the selector step is stated (spaced and hyphenated
#: spellings both appear across the per-family quickstart guides).
README_SELECTOR_NEEDLES = ("boot selector", "boot selection", "boot-selector", "boot-selection")
#: The exact guarded-writer command shape, digest-bound end to end.
README_WRITE_NEEDLES = ("dcent sdcard write", "--expected-sha256")
#: The raw Ed25519 artifact-signature verification command (the same
#: pkeyutl invocation runtime_image_manifest.verify_signature runs).
README_VERIFY_NEEDLES = ("openssl pkeyutl -verify",)
#: S22-5 (ADVERSARIAL-S22): a cross-carrier target's README must carry the
#: alternate-carrier discriminator. The atlas records S9k units on a second
#: control-board class (bitmain-bm1880-s9k, RISC-V, no DCENT rail); a README
#: naming only the served class hands that owner the H2-class silent
#: non-boot. Demanded ONLY for boards whose census row carries cross-carrier
#: ids — see cross_carrier_alternates() below.
README_ALTERNATE_NEEDLES = ("identify first", "no install rail")


def cross_carrier_alternates(board_target: str) -> tuple[str, ...]:
    """Atlas boards serving this target but OUTSIDE its class card (S22-5).

    The census derivation (omniboard_rails): every atlas row whose serves
    list names the target, minus the rows the target's own class card
    admits (family-purity law). Today this is exactly the am1-s9k /
    bitmain-bm1880-s9k shape among the native-SD lanes. Fail-closed: an
    unreadable atlas refuses rather than letting a README ship without
    knowing its alternates — the silent non-boot shape the gate exists
    to prevent.
    """
    toolbox = Path(__file__).resolve().parents[2] / "dcent-toolbox/src"
    if str(toolbox) not in sys.path:
        sys.path.insert(0, str(toolbox))
    from dcent_toolbox.core.omniboard_rails import (
        AtlasExportError,
        atlas_boards_for_target,
        board_class_card,
        load_control_board_atlas,
    )
    try:
        boards = load_control_board_atlas()
    except AtlasExportError as error:
        raise ProducerError(
            "cross-carrier discrimination requires the boot-rail atlas — "
            f"unreadable: {error}"
        ) from error
    card = board_class_card(board_target, boards=boards)
    serving = atlas_boards_for_target(board_target, boards)
    return tuple(board.id for board in serving if board.id not in card.board_ids)


class ProducerError(ValueError):
    pass


@dataclass(frozen=True)
class Producer:
    producer: str
    board_target: str
    build_target: str
    cargo_variant: str
    artifact_kind: str
    primary_artifact: str
    release_stem: str
    install_route: str
    input_profile: str
    reproducible: bool = False
    hardware_recipe: str = "board-default"
    runtime_root: str = "sysupgrade-root"


def _table() -> dict[str, Producer]:
    rows = [
        Producer("s9", "am1-s9", "s9", "zynq", "sysupgrade-tar",
                 "dcentos-unit.tar", "DCENTOS_XIL1_S9",
                 "first_install_and_self_update", "s9", True),
        Producer("am2-s19jpro", "am2-s19j", "am2-s19jpro", "zynq", "sysupgrade-tar",
                 "dcentos-sysupgrade-am2-s19jpro.tar", "DCENTOS_XIL3_S19jPro",
                 "self_update_only", "am2-s19jpro", True),
    ]
    for model, stem in (("s9i", "S9i"), ("s9j", "S9j"), ("s9se", "S9SE"),
                        ("s9k", "S9k"), ("t9plus", "T9Plus"), ("s15", "S15"), ("t15", "T15")):
        board = "am1-" + model
        rows.append(Producer(board, board, board, "zynq", "native-sd-image",
                             "dcentos-sd.img", "DCENTOS_XIL1_" + stem,
                             "sd_trial_boot_only", board,
                             runtime_root="fat-ramdisk" if model in ("s9i", "s9j", "t9plus") else "partition2-ext2"))
    for board, build, basename, stem in (
        ("am2-s17p", "am2-s17pro", "s17pro", "DCENTOS_XIL2_S17"),
        ("am2-s17plus", "am2-s17plus", "s17plus", "DCENTOS_XIL2_S17Plus"),
        ("am2-t17", "am2-t17", "t17", "DCENTOS_XIL2_T17"),
        ("am2-t17plus", "am2-t17plus", "t17plus", "DCENTOS_XIL2_T17Plus"),
        ("am2-s19pro", "am2-s19pro", "s19pro", "DCENTOS_XIL3_S19Pro"),
        ("am2-s19", "am2-s19", "s19", "DCENTOS_XIL3_S19"),
        ("am2-t19", "am2-t19", "t19", "DCENTOS_XIL3_T19"),
        ("am2-s19a", "am2-s19a", "s19a", "DCENTOS_XIL3_S19a"),
        ("am2-s19plus", "am2-s19plus", "s19plus", "DCENTOS_XIL3_S19Plus"),
    ):
        rows.append(Producer(board, board, build, "zynq", "native-sd-image",
                             f"dcentos-{basename}-sd.img", stem,
                             "sd_trial_boot_only", build, runtime_root="partition2-squashfs"))
    for model, stem in (("t17e", "T17e"), ("s17e", "S17e")):
        board = "am2-" + model
        rows.append(Producer(board, board, board, "zynq", "native-sd-image",
                             "dcentos-sd.img", "DCENTOS_XIL2_" + stem, "sd_trial_boot_only", board,
                             runtime_root="partition2-ext2"))
    for board, stem in (
        ("am2-s19apro", "DCENTOS_XIL3_S19aPro"),
        ("am2-s19j-classic", "DCENTOS_XIL3_S19jClassic"),
        ("am2-s19-hydro", "DCENTOS_XIL3_S19Hydro"),
        ("am2-t19-hydro", "DCENTOS_XIL3_T19Hydro"),
        ("am2-s19pro-hydro", "DCENTOS_XIL3_S19ProHydro"),
        ("am2-s19pro-plus-hydro", "DCENTOS_XIL3_S19ProPlusHydro"),
        ("am2-s19xp-hydro", "DCENTOS_XIL3_S19XPHydro"),
        ("am2-s19exp-hydro", "DCENTOS_XIL3_S19eXPHydro"),
        ("am2-t19pro-hydro", "DCENTOS_XIL3_T19ProHydro"),
        ("am2-s21-hydro", "DCENTOS_XIL3_S21Hydro"),
        ("am2-s21xp-hydro", "DCENTOS_XIL3_S21XPHydro"),
        ("am2-s21xp-hydro-hv", "DCENTOS_XIL3_S21XPHydroHV"),
        ("am2-s21plus-hydro", "DCENTOS_XIL3_S21PlusHydro"),
        ("am2-s21plus-hydro-hv", "DCENTOS_XIL3_S21PlusHydroHV"),
        ("am2-s21e-hydro", "DCENTOS_XIL3_S21eHydro"),
        ("am2-s21e-xp-hydro", "DCENTOS_XIL3_S21eXPHydro"),
    ):
        rows.append(Producer(board, board, board, "zynq", "sysupgrade-tar",
                             f"dcentos-sysupgrade-{board}.tar", stem,
                             "first_install_and_self_update", board))
    for board, build, stem in (
        ("am3-s19k", "am3-s19kpro", "S19kPro"),
        ("am3-s19kpro", "am3-s19kpro-nopic", "S19kProNoPic"),
        ("am3-s19xp", "am3-s19xp", "S19XP"),
        ("am3-s19jxp", "am3-s19jxp", "S19jXP"),
        ("am3-s19jproa", "am3-s19jproa", "S19jProA"),
        ("am3-s19jproplus", "am3-s19jproplus", "S19jProPlus"),
        ("am3-s19jpro-aml", "am3-s19jpro-aml", "S19jPro"),
        ("am3-s21", "am3-s21", "S21"),
        ("am3-s21pro", "am3-s21pro", "S21Pro"),
        ("am3-s21xp", "am3-s21xp", "S21XP"),
        ("am3-t21", "am3-t21", "T21"),
    ):
        rows.append(Producer(board, board, build, "amlogic", "sysupgrade-tar",
                             f"dcentos-sysupgrade-{build}.tar", "DCENTOS_AML3_" + stem,
                             "first_install_and_self_update", build))
    for board, stem in (
        ("cv1835-s19jpro", "S19jPro"),
        ("cv1835-s19kpro", "S19kPro"),
        ("cv1835-s19xp", "S19XP"),
        ("cv1835-s19jxp", "S19jXP"),
        ("cv1835-t21", "T21"),
        ("cv1835-s21plus-hydro", "S21PlusHydro"),
    ):
        rows.append(Producer(board, board, board, "amlogic", "cv1835-overlay-cpio",
                             f"dcentos-{board}-p3-overlay.cpio.gz", "DCENTOS_CV1835_" + stem,
                             "first_install_and_self_update", board,
                             runtime_root="cpio-gz"))
    rows.append(Producer("am3-bb-s19jpro", "am3-bb-s19jpro", "am3-bb-s19jpro-payload",
                         "zynq", "sd-payload-tar", "dcentos-am3-bb-s19jpro-sdcard.tar",
                         "DCENTOS_BB3_S19jPro", "operator_staged", "am3-bb-s19jpro-payload",
                         runtime_root="bb-ramdisk"))
    if len({row.producer for row in rows}) != len(rows) or len({row.board_target for row in rows}) != len(rows):
        raise ProducerError("duplicate producer or board identity")
    return {row.producer: row for row in rows}


PRODUCERS = MappingProxyType(_table())
# Optional media products do not replace the one default release/feed product
# per board. Consumers must request their artifact kind or explicit producer ID.
MEDIA_PRODUCERS = MappingProxyType({
    "am1-s9-sd": Producer("am1-s9-sd", "am1-s9", "am1-s9-native-sd", "zynq", "native-sd-image",
                         "dcentos-s9-native-sd.img", "DCENTOS_XIL1_S9_SD",
                         "sd_trial_boot_only", "am1-s9-native-sd", runtime_root="fat-ramdisk"),
    "am2-s19j-sd": Producer("am2-s19j-sd", "am2-s19j", "am2-s19j-native-sd", "zynq", "native-sd-image",
                           "dcentos-s19jpro-native-sd.img", "DCENTOS_XIL3_S19jPro_SD",
                           "sd_trial_boot_only", "am2-s19j-native-sd", runtime_root="partition2-squashfs"),
    "am2-s17p-sysupgrade": Producer("am2-s17p-sysupgrade", "am2-s17p", "am2-s17pro", "zynq", "sysupgrade-tar",
                                   "dcentos-sysupgrade-am2-s17pro.tar", "DCENTOS_XIL2_S17_OTA",
                                   "operator_staged", "am2-s17pro", runtime_root="sysupgrade-root"),
    "am2-s17plus-sysupgrade": Producer("am2-s17plus-sysupgrade", "am2-s17plus", "am2-s17plus", "zynq", "sysupgrade-tar",
                                      "dcentos-sysupgrade-am2-s17plus.tar", "DCENTOS_XIL2_S17Plus_OTA",
                                      "operator_staged", "am2-s17plus", runtime_root="sysupgrade-root"),
    "am2-t17-sysupgrade": Producer("am2-t17-sysupgrade", "am2-t17", "am2-t17", "zynq", "sysupgrade-tar",
                                  "dcentos-sysupgrade-am2-t17.tar", "DCENTOS_XIL2_T17_OTA",
                                  "operator_staged", "am2-t17", runtime_root="sysupgrade-root"),
    "am2-t17plus-sysupgrade": Producer("am2-t17plus-sysupgrade", "am2-t17plus", "am2-t17plus", "zynq", "sysupgrade-tar",
                                      "dcentos-sysupgrade-am2-t17plus.tar", "DCENTOS_XIL2_T17Plus_OTA",
                                      "operator_staged", "am2-t17plus", runtime_root="sysupgrade-root"),
    "am2-s19pro-sysupgrade": Producer("am2-s19pro-sysupgrade", "am2-s19pro", "am2-s19pro", "zynq", "sysupgrade-tar",
                                     "dcentos-sysupgrade-am2-s19pro.tar", "DCENTOS_XIL3_S19Pro_OTA",
                                     "first_install_and_self_update", "am2-s19pro", runtime_root="sysupgrade-root"),
    "am2-s19-sysupgrade": Producer("am2-s19-sysupgrade", "am2-s19", "am2-s19-sysupgrade", "zynq", "sysupgrade-tar",
                                   "dcentos-sysupgrade-am2-s19.tar", "DCENTOS_XIL3_S19_OTA",
                                   "first_install_and_self_update", "am2-s19-sysupgrade", runtime_root="sysupgrade-root"),
    "am2-t19-sysupgrade": Producer("am2-t19-sysupgrade", "am2-t19", "am2-t19-sysupgrade", "zynq", "sysupgrade-tar",
                                   "dcentos-sysupgrade-am2-t19.tar", "DCENTOS_XIL3_T19_OTA",
                                   "first_install_and_self_update", "am2-t19-sysupgrade", runtime_root="sysupgrade-root"),
    "am2-s19a-sysupgrade": Producer("am2-s19a-sysupgrade", "am2-s19a", "am2-s19a-sysupgrade", "zynq", "sysupgrade-tar",
                                    "dcentos-sysupgrade-am2-s19a.tar", "DCENTOS_XIL3_S19a_OTA",
                                    "first_install_and_self_update", "am2-s19a-sysupgrade", runtime_root="sysupgrade-root"),
    "am2-s19plus-sysupgrade": Producer("am2-s19plus-sysupgrade", "am2-s19plus", "am2-s19plus-sysupgrade", "zynq", "sysupgrade-tar",
                                       "dcentos-sysupgrade-am2-s19plus.tar", "DCENTOS_XIL3_S19Plus_OTA",
                                       "first_install_and_self_update", "am2-s19plus-sysupgrade", runtime_root="sysupgrade-root"),
    "am2-s17e-sysupgrade": Producer("am2-s17e-sysupgrade", "am2-s17e", "am2-s17e-sysupgrade", "zynq", "sysupgrade-tar",
                                    "dcentos-sysupgrade-am2-s17e.tar", "DCENTOS_XIL2_S17e_OTA",
                                    "first_install_and_self_update", "am2-s17e-sysupgrade", runtime_root="sysupgrade-root"),
    "am2-t17e-sysupgrade": Producer("am2-t17e-sysupgrade", "am2-t17e", "am2-t17e-sysupgrade", "zynq", "sysupgrade-tar",
                                    "dcentos-sysupgrade-am2-t17e.tar", "DCENTOS_XIL2_T17e_OTA",
                                    "first_install_and_self_update", "am2-t17e-sysupgrade", runtime_root="sysupgrade-root"),
})
if (set(PRODUCERS) & set(MEDIA_PRODUCERS)
        or len({(row.board_target, row.artifact_kind) for row in (*PRODUCERS.values(), *MEDIA_PRODUCERS.values())})
        != len(PRODUCERS) + len(MEDIA_PRODUCERS)):
    raise ProducerError("duplicate explicit producer or board/media route")

MISSING_PRODUCERS = MappingProxyType({})


def cv_service_candidates() -> list[dict]:
    """Assembly registry for the voluntary preview package command."""
    toolbox = str(Path(__file__).resolve().parents[2] / "dcent-toolbox/src")
    if toolbox not in sys.path:
        sys.path.insert(0, toolbox)
    from dcent_toolbox.core.cv1835_service_products import CHANNELS, PRODUCT_ORIGINS

    return [{"board_target": product, "starting_firmware": origin,
             "candidate_channels": list(CHANNELS), "artifact_kind": "cv-service-tar",
             "expected_artifact": f"dcentos-{product}-service.tar",
             "install_route": "competitor_migration", "publishable": False,
             "qualified": False}
            for product, origin in PRODUCT_ORIGINS.items()]


def get_producer(producer: str) -> Producer:
    if not isinstance(producer, str):
        raise ProducerError("exact producer identifier required")
    if producer in MISSING_PRODUCERS:
        raise ProducerError(MISSING_PRODUCERS[producer])
    try:
        return MEDIA_PRODUCERS[producer] if producer in MEDIA_PRODUCERS else PRODUCERS[producer]
    except (KeyError, TypeError) as error:
        raise ProducerError(f"unknown release producer: {producer!r}") from error


def list_producers(*, include_media: bool = False) -> tuple[Producer, ...]:
    return tuple(PRODUCERS.values()) + (tuple(MEDIA_PRODUCERS.values()) if include_media else ())


def cohort(producers: list[str]) -> tuple[Producer, ...]:
    if (not isinstance(producers, (list, tuple)) or not producers
            or len(producers) > len(PRODUCERS) + len(MEDIA_PRODUCERS) or any(not isinstance(name, str) for name in producers)
            or len(set(producers)) != len(producers)):
        raise ProducerError("cohort requires unique declared producers")
    rows = tuple(get_producer(name) for name in producers)
    if len({row.cargo_variant for row in rows}) != 1:
        raise ProducerError("one cohort must use exactly one Cargo variant")
    return rows


def release_name(producer: Producer, channel: str, date: str) -> str:
    if channel not in ("beta", "stable", "experimental", "lab-preview") or not re.fullmatch(r"[0-9]{8}", date):
        raise ProducerError("publishable channel and YYYYMMDD date required")
    try:
        dt.datetime.strptime(date, "%Y%m%d")
    except ValueError as error:
        raise ProducerError("invalid release date") from error
    return f"{producer.release_stem}_{channel}{date}"


def _unique(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ProducerError(f"duplicate result field: {key}")
        value[key] = item
    return value


def _keys(value: object, fields: set[str], subject: str) -> dict:
    if not isinstance(value, dict) or set(value) != fields:
        raise ProducerError(f"invalid {subject} fields")
    return value


def regular_path(root: Path, relative: str) -> Path:
    """Reject traversal, ambiguous separators and symlinks at every level."""
    if not isinstance(relative, str) or not relative or len(relative) > 1024:
        raise ProducerError("bounded relative file path required")
    parts = PurePosixPath(relative).parts
    if (PurePosixPath(relative).is_absolute() or ":" in relative or "\\" in relative
            or any(part in ("", ".", "..") for part in relative.split("/"))
            or any(ord(char) < 0x20 for char in relative)):
        raise ProducerError("noncanonical result path")
    reserved = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}
    if len(parts) > 16 or any(not re.fullmatch(r"[A-Za-z0-9_.-]{1,200}", part)
                              or part.endswith(".") or part.split(".")[0].lower() in reserved for part in parts):
        raise ProducerError("nonportable result path")
    root = Path(root).absolute()
    if root.is_symlink() or not root.is_dir():
        raise ProducerError("regular result root directory required")
    current = root
    for part in parts:
        current = current / part
        info = current.lstat()
        if stat.S_ISLNK(info.st_mode):
            raise ProducerError("result path contains a symlink")
    info = current.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ProducerError("single-link regular result file required")
    return current


def file_record(root: Path, relative: str) -> dict:
    path = regular_path(root, relative)
    before = path.stat()
    if not 0 < before.st_size <= MAX_ARTIFACT:
        raise ProducerError("result file outside size bounds")
    digest = hashlib.sha256()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        for chunk in iter(lambda: stream.read(1024**2), b""):
            digest.update(chunk)
        after = os.fstat(stream.fileno())
    def identity(item):
        return (item.st_dev, item.st_ino, item.st_mode, item.st_nlink,
                item.st_size, item.st_mtime_ns)
    final = path.stat()
    # Python on Windows reports different ctime semantics through stat/fstat.
    # Compare that timestamp within each API, and the file identity across both.
    if (identity(before) != identity(opened) or identity(opened) != identity(after)
            or identity(after) != identity(final) or before.st_ctime_ns != final.st_ctime_ns
            or opened.st_ctime_ns != after.st_ctime_ns):
        raise ProducerError("result file changed while hashing")
    return {"path": relative, "size": before.st_size, "sha256": digest.hexdigest()}


#: A3a (round-5 v2 revision): the packaged artifact's typed install mode —
#: the four-value contract shared with scripts/lib/sysupgrade_manifest_json.py
#: INSTALL_MODES and the toolbox PackageManifest.toolbox_install_mode. The
#: feed emitter's one-way route map consumes this: only target_sysupgrade
#: artifacts may carry a self-update feed route.
INSTALL_MODES = frozenset(
    {
        "target_sysupgrade",
        "host_driven_rootfs_window_lab",
        "host_driven_7mtd_nvdata_ubifs",
        "first_install_only",
        "package_only_denied",
    }
)


def _identity(producer: Producer, source_commit: str, version: str, channel: str,
              hardware_recipe: str, install_mode: str) -> dict:
    import runtime_image_manifest as runtime
    if not isinstance(source_commit, str) or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", source_commit):
        raise ProducerError("full Git source commit required")
    if not isinstance(version, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.+-]+)?", version):
        raise ProducerError("exact build version required")
    # A3a: the mode is the PACKAGED artifact's typed contract (sealed inside
    # the package by its packager), never a static producer attribute — the
    # S9's own mode varies per build with the rootfs-window fit.
    if install_mode not in INSTALL_MODES:
        raise ProducerError(
            f"packaged install_mode {install_mode!r} is not one of {sorted(INSTALL_MODES)}"
        )
    runtime.registry_channel(producer.board_target, channel)
    runtime.validate_hardware_recipe(producer.board_target, hardware_recipe)
    if hardware_recipe != producer.hardware_recipe:
        raise ProducerError(
            f"producer {producer.producer!r} requires hardware_recipe {producer.hardware_recipe!r}, "
            f"got {hardware_recipe!r}"
        )
    return {"manifest_profile": PROFILE, "producer": producer.producer,
            "board_target": producer.board_target, "build_target": producer.build_target,
            "cargo_variant": producer.cargo_variant, "artifact_kind": producer.artifact_kind,
            "runtime_root": producer.runtime_root, "install_mode": install_mode,
            "source_commit": source_commit, "version": version, "channel": channel,
            "hardware_recipe": hardware_recipe}


def create_result(root: Path, producer: Producer, source_commit: str, version: str,
                  channel: str, primary: str, ancillary: list[str],
                  hardware_recipe: str = "board-default",
                  install_mode: str = "") -> dict:
    if not install_mode:
        raise ProducerError(
            "create-result requires --install-mode: the packaged artifact's "
            "typed install contract (extract it from the sealed package)"
        )
    document = _identity(producer, source_commit, version, channel, hardware_recipe, install_mode)
    names = (primary, primary + ".sig", primary + ".runtime-image.json", primary + ".runtime-image.sig")
    document["files"] = {role: file_record(root, name) for role, name in zip(ROLES, names)}
    document["ancillary"] = [file_record(root, name) for name in ancillary]
    return document


def verify_native_media(artifact: Path, producer: Producer, version: str, channel: str,
                        pubkey: Path, hardware_recipe: str = "board-default") -> dict:
    if producer.artifact_kind != "native-sd-image":
        raise ProducerError("complete native SD producer required")
    toolbox = Path(__file__).resolve().parents[2] / "dcent-toolbox/src"
    if str(toolbox) not in sys.path:
        sys.path.insert(0, str(toolbox))
    if producer.board_target in ("am2-t17e", "am2-s17e"):
        if hardware_recipe != "board-default":
            raise ProducerError("T17e media requires its exact board-default recipe")
        from dcent_toolbox.core.bm1396_sd_media import validate_bm1396_image
        return validate_bm1396_image(artifact, producer.board_target, version=version,
                                    channel=channel, pubkey=pubkey)
    from dcent_toolbox.core.current_native_release import validate_current_native_release
    return validate_current_native_release(artifact, producer.board_target, version=version,
                                           channel=channel, pubkey=pubkey,
                                           hardware_recipe=hardware_recipe)


def package_native_media(artifact: Path, producer: Producer, version: str, channel: str,
                         pubkey: Path, output: Path, hardware_recipe: str = "board-default") -> dict:
    """Wrap one authenticated native image and detached signature for Toolbox."""
    if producer.artifact_kind != "native-sd-image" or artifact.suffix != ".img" or output.suffix != ".zip":
        raise ProducerError("native SD producer, source .img and new output .zip required")
    if os.path.lexists(output):
        raise ProducerError("native SD ZIP output already exists")
    toolbox = Path(__file__).resolve().parents[2] / "dcent-toolbox/src"
    if str(toolbox) not in sys.path:
        sys.path.insert(0, str(toolbox))
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    from dcent_toolbox.core import current_sd_install, native_sd_zip
    from dcent_toolbox.core.native_sd_image import read_regular_snapshot

    target = producer.board_target
    if target not in current_sd_install.TARGETS:
        raise ProducerError("the Toolbox signed-pair reader must support this exact native SD target")
    key = load_pem_public_key(read_regular_snapshot(pubkey, 4096))
    if not isinstance(key, Ed25519PublicKey):
        raise ProducerError("explicit Ed25519 release public key required")
    raw = read_regular_snapshot(artifact, native_sd_zip.MAX_NATIVE_IMAGE_BYTES)
    signature_name = artifact.name + ".sig"
    signature = read_regular_snapshot(artifact.with_name(signature_name), 64)
    report = current_sd_install._inspect_native_pair(artifact, target, version, channel, key, raw, signature)
    if report["hardware_recipe"] != hardware_recipe:
        raise ProducerError("signed native SD hardware recipe differs")

    with tempfile.TemporaryDirectory(prefix=".dcent-native-zip-", dir=output.parent) as directory:
        staged = Path(directory) / "native.zip"
        with ZipFile(staged, "x", allowZip64=False) as archive:
            for name, body in ((artifact.name, raw), (signature_name, signature)):
                member = ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                member.create_system = 3
                member.external_attr = (stat.S_IFREG | 0o644) << 16
                archive.writestr(member, body, compress_type=ZIP_DEFLATED, compresslevel=6)
        del raw
        restored_name, restored, restored_signature, archive_sha = native_sd_zip.read_native_pair_zip(staged)
        if (restored_name != artifact.name or restored_signature != signature
                or len(restored) != report["image_bytes"]
                or hashlib.sha256(restored).hexdigest() != report["image_sha256"]):
            raise ProducerError("native SD ZIP readback differs from the authenticated source pair")
        archive_bytes = staged.stat().st_size
        with staged.open("rb") as stream:
            os.fsync(stream.fileno())
        os.link(staged, output)
    fsync_directory(output.parent)

    result = {"state": "signed_native_sd_zip_prepared", "board_target": target,
              "version": report["version"], "channel": channel, "output": str(output),
              "archive": {"bytes": archive_bytes, "sha256": archive_sha},
              "image": {"member": restored_name, "bytes": report["image_bytes"], "sha256": report["image_sha256"]},
              "detached_signature_sha256": hashlib.sha256(signature).hexdigest(),
              "device_contact": "none"}
    if "startup_advisory" in report:
        result["startup_advisory"] = report["startup_advisory"]
    return result


def _verify_native_tester_readme(root: Path, record: dict, board_target: str) -> None:
    """SD-ADV-H1 + S22-5: demand the procedural elements in the shipped README.

    The record's digest was already bound by ``file_record`` over the same
    path; re-hash the bytes read here so the needle judgement is made against
    exactly the bytes the signed record names (no TOCTOU gap between the
    record check and the content check).
    """
    path = regular_path(root, record["path"])
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        data = stream.read(README_MAX_BYTES + 1)
    if not 0 < len(data) <= README_MAX_BYTES:
        raise ProducerError("native SD tester README outside size bounds")
    if hashlib.sha256(data).hexdigest() != record["sha256"]:
        raise ProducerError("native SD tester README changed while verifying")
    text = data.decode("utf-8", errors="replace").lower()
    missing = []
    if not any(needle in text for needle in README_SELECTOR_NEEDLES):
        missing.append("the mandatory boot-selector step ('boot selector'/'boot selection')")
    if not all(needle in text for needle in README_WRITE_NEEDLES):
        missing.append("the exact write command ('dcent sdcard write ... --expected-sha256')")
    if not any(needle in text for needle in README_VERIFY_NEEDLES):
        missing.append("the exact signature-verification command ('openssl pkeyutl -verify')")
    if cross_carrier_alternates(board_target) and not all(
            needle in text for needle in README_ALTERNATE_NEEDLES):
        missing.append(
            "the alternate-carrier discriminator ('identify first … no "
            "install rail') — the boot-rail atlas records another "
            "control-board class serving this target with no DCENT rail"
        )
    if missing:
        raise ProducerError(
            "native SD TESTER_README.txt lacks " + "; ".join(missing)
            + " — a README without them yields a silent non-boot at the miner (SD-ADV-H1)"
        )


def _verify_result_payload(document: dict, root: Path, producer: Producer, source_commit: str,
                  version: str, channel: str, pubkey: Path,
                  hardware_recipe: str = "board-default",
                  install_mode: str | None = None,
                  require_compliance: bool = False) -> dict:
    """Rejoin expected identity, exact bytes, signatures and packaged runtime."""
    import runtime_image_manifest as runtime
    if install_mode is None:
        # A3a: verify paths read the mode from the signed document itself
        # (it is part of the exact identity the signature binds); the
        # create path passes its CLI value explicitly.
        install_mode = str(document.get("install_mode", ""))
    identity = _identity(producer, source_commit, version, channel, hardware_recipe, install_mode)
    _keys(document, set(identity) | {"files", "ancillary"}, "producer result")
    if any(document[key] != value for key, value in identity.items()):
        raise ProducerError("producer result identity mismatch")
    files = _keys(document["files"], set(ROLES), "result file roles")
    ancillary = document["ancillary"]
    if not isinstance(ancillary, list) or len(ancillary) > 64:
        raise ProducerError("bounded ancillary file list required")
    seen = set()
    for record in [*files.values(), *ancillary]:
        _keys(record, {"path", "size", "sha256"}, "file record")
        if (type(record["size"]) is not int or not isinstance(record["sha256"], str)
                or not re.fullmatch(r"[0-9a-f]{64}", record["sha256"])):
            raise ProducerError("invalid result size/digest")
        regular_path(root, record["path"])
        if record["path"].casefold() in seen:
            raise ProducerError("duplicate result file path")
        seen.add(record["path"].casefold())
        if file_record(root, record["path"]) != record:
            raise ProducerError("result file size/digest mismatch")
    primary = files["primary"]["path"]
    if PurePosixPath(primary).name != producer.primary_artifact:
        raise ProducerError("primary artifact does not match producer basename")
    if producer.artifact_kind == "native-sd-image":
        readme_path = str(PurePosixPath(primary).parent / "TESTER_README.txt")
        required = {primary + ".manifest.json", readme_path}
        if not required <= {record["path"] for record in ancillary}:
            raise ProducerError("native SD media manifest and tester instructions required")
        # SD-ADV-H1: existence alone published silent-non-boot READMEs; the
        # shipped bytes must carry the selector step, the write command and
        # the signature-verification command. S22-5: a cross-carrier target
        # must also carry the alternate-carrier discriminator.
        readme = next(record for record in ancillary if record["path"] == readme_path)
        _verify_native_tester_readme(root, readme, producer.board_target)
    for role, suffix in (("primary_signature", ".sig"), ("runtime_manifest", ".runtime-image.json"),
                         ("runtime_signature", ".runtime-image.sig")):
        if files[role]["path"] != primary + suffix:
            raise ProducerError("runtime/signature companion path mismatch")
    artifact = regular_path(root, primary)
    runtime.verify_signature(artifact, regular_path(root, files["primary_signature"]["path"]), pubkey)
    # The image/package parser independently verifies the actual in-image pair
    # and executable; a signed sidecar alone is insufficient for publication.
    from release_runtime_exports import verify_artifact_runtime
    verify_artifact_runtime(
        artifact, regular_path(root, files["runtime_manifest"]["path"]),
        regular_path(root, files["runtime_signature"]["path"]), pubkey,
        producer.board_target, channel, version, hardware_recipe, artifact_kind=producer.artifact_kind)
    if producer.artifact_kind == "native-sd-image":
        verify_native_media(artifact, producer, version, channel, pubkey, hardware_recipe)
    # WP-35 / RG-26: when corresponding-source lineage is present or compliance
    # enforcement is requested, verify exact primary/component/source bindings.
    from release_compliance import ComplianceError, verify_producer_compliance
    try:
        verify_producer_compliance(document, root, require=require_compliance)
    except ComplianceError as exc:
        raise ProducerError(str(exc)) from exc
    return document


def load_result(path: Path) -> dict:
    import runtime_image_manifest as runtime
    return json.loads(runtime.regular_bytes(path, MAX_RESULT), object_pairs_hook=_unique)


def verify_signed_result(document: dict, root: Path, pubkey: Path) -> None:
    """Bind the external handoff to the signed, in-directory producer result.

    Runtime signatures bind executable identity; this signature additionally
    binds the source commit, producer route and ancillary files. Paths differ
    only by the release-directory prefix in the external handoff.
    """
    import runtime_image_manifest as runtime
    directory = PurePosixPath(document["files"]["primary"]["path"]).parent
    result_path = str(directory / "producer-result.json")
    signature_path = result_path + ".sig"
    authority = {result_path, signature_path}
    if not authority <= {record["path"] for record in document["ancillary"]}:
        raise ProducerError("signed producer result and signature required for publication")
    subject = regular_path(root, result_path)
    runtime.verify_signature(subject, regular_path(root, signature_path), pubkey)
    def relative(record):
        path = PurePosixPath(record["path"])
        if path.parent != directory:
            raise ProducerError("producer result members must share one release directory")
        return {**record, "path": path.name}
    expected = {key: value for key, value in document.items() if key not in ("files", "ancillary")}
    expected["files"] = {role: relative(record) for role, record in document["files"].items()}
    expected["ancillary"] = [relative(record) for record in document["ancillary"] if record["path"] not in authority]
    if load_result(subject) != expected:
        raise ProducerError("external result differs from signed producer identity or files")


def verify_result(document: dict, root: Path, producer: Producer, source_commit: str,
                  version: str, channel: str, pubkey: Path,
                  hardware_recipe: str = "board-default",
                  require_compliance: bool = False) -> dict:
    """Verify publishable bytes and the signed source/producer result binding."""
    _verify_result_payload(document, root, producer, source_commit, version, channel, pubkey,
                           hardware_recipe, require_compliance=require_compliance)
    verify_signed_result(document, root, pubkey)
    return document


def verify_cohort(document: dict, root: Path, producers: list[str], source_commit: str,
                  version: str, channel: str, pubkey: Path,
                  hardware_recipe: str = "board-default") -> dict:
    rows = cohort(producers)
    _keys(document, {"manifest_profile", "cargo_variant", "source_commit", "version", "channel", "results"}, "producer cohort")
    if (document["manifest_profile"], document["cargo_variant"], document["source_commit"], document["version"], document["channel"]) != (
            COHORT_PROFILE, rows[0].cargo_variant, source_commit, version, channel):
        raise ProducerError("cohort identity mismatch")
    results = document["results"]
    if not isinstance(results, list) or len(results) != len(rows):
        raise ProducerError("cohort must contain every selected producer exactly once")
    for row, result in zip(rows, results):
        verify_result(result, root, row, source_commit, version, channel, pubkey, hardware_recipe)
    return document


def host_path_text(value: str) -> str:
    """Rewrite Git-Bash (MSYS) drive paths (/d/dir) and long-path prefixes.

    MSYS automatic argument conversion is per-argument and inconsistent on
    long release command lines (producer runs drop1-20260916-cyg3sjwi and
    drop1-20260917-gnscaudk; the same fix landed in rust_dependency_inventory
    commit b1ae659fa and source_closure commit 4fd3d8b0e). Producer result
    paths arrive as argparse ``type=Path`` values whose spelling is already
    consumed, so normalization happens in the type converter at the parse
    layer, making the shell conversion behavior irrelevant. POSIX and native
    inputs are returned unchanged; on non-Windows hosts this is the identity.
    """
    if os.name != "nt" or not isinstance(value, str):
        return value
    text = value
    if text.startswith("\\\\?\\UNC\\"):
        text = "\\\\" + text[8:]
    elif text.startswith("//?/UNC/"):
        text = "//" + text[8:]
    else:
        for prefix in ("\\\\?\\", "//?/"):
            if text.startswith(prefix):
                text = text[len(prefix) :]
                break
    if (
        len(text) >= 2
        and text[0] == "/"
        and text[1].isascii()
        and text[1].isalpha()
        and (len(text) == 2 or text[2] == "/")
    ):
        return text[1].upper() + ":/" + text[3:]
    return text



def host_path(value: str) -> Path:
    """argparse Path type normalized through host_path_text."""
    return Path(host_path_text(value))


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "cv-service":
        from cv1835_release.produce import main as produce_cv_service
        produce_cv_service(argv[1:])
        return 0
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("cv-service", help="prepare a manifest or package an externally signed exact preview service")
    listing = actions.add_parser("list")
    listing.add_argument("--include-cv-services", action="store_true")
    listing.add_argument("--include-media", action="store_true")
    query = actions.add_parser("query")
    query.add_argument("producer")
    query.add_argument("field", choices=tuple(Producer.__dataclass_fields__))
    for action in ("verify-native-media", "pack-native-zip"):
        native = actions.add_parser(action)
        for option in ("producer", "version", "channel"):
            native.add_argument("--" + option, required=True)
        for option in ("artifact", "pubkey"):
            native.add_argument("--" + option, type=host_path, required=True)
        native.add_argument("--hardware-recipe", default="board-default")
        if action == "pack-native-zip":
            native.add_argument("--output", type=host_path, required=True)
    for action in ("create-cohort-result", "verify-cohort-result"):
        grouped = actions.add_parser(action)
        grouped.add_argument("--producer", action="append", required=True)
        if action == "create-cohort-result":
            grouped.add_argument("--member-result", type=host_path, action="append", required=True)
        for option in ("source-commit", "version", "channel"):
            grouped.add_argument("--" + option, required=True)
        for option in ("root", "result-json", "pubkey"):
            grouped.add_argument("--" + option, type=host_path, required=True)
        grouped.add_argument("--hardware-recipe", default="board-default")
    for action in ("create-result", "verify-result"):
        sub = actions.add_parser(action)
        for option in ("producer", "source-commit", "version", "channel"):
            sub.add_argument("--" + option, required=True)
        sub.add_argument("--root", type=host_path, required=True)
        sub.add_argument("--result-json", type=host_path, required=True)
        sub.add_argument("--pubkey", type=host_path, required=True)
        sub.add_argument("--hardware-recipe", default="board-default")
        if action == "create-result":
            sub.add_argument("--primary", required=True)
            sub.add_argument("--ancillary", action="append", default=[])
            sub.add_argument("--install-mode", required=True)
    args = parser.parse_args(argv)
    try:
        if args.action == "list":
            result = {"producers": [asdict(row) for row in list_producers(include_media=args.include_media)],
                      "missing_producers": dict(MISSING_PRODUCERS)}
            if args.include_cv_services:
                result["cv_service_candidates"] = cv_service_candidates()
            print(json.dumps(result, sort_keys=True, indent=2))
        elif args.action == "query":
            value = getattr(get_producer(args.producer), args.field)
            print(str(value).lower() if isinstance(value, bool) else value)
        elif args.action == "verify-native-media":
            result = verify_native_media(args.artifact, get_producer(args.producer),
                                         args.version, args.channel, args.pubkey, args.hardware_recipe)
            print(json.dumps(result, sort_keys=True))
        elif args.action == "pack-native-zip":
            result = package_native_media(args.artifact, get_producer(args.producer), args.version,
                                          args.channel, args.pubkey, args.output, args.hardware_recipe)
            print(json.dumps(result, sort_keys=True))
        elif args.action in ("create-cohort-result", "verify-cohort-result"):
            rows = cohort(args.producer)
            if args.action == "create-cohort-result":
                document = {"manifest_profile": COHORT_PROFILE, "cargo_variant": rows[0].cargo_variant,
                            "source_commit": args.source_commit, "version": args.version, "channel": args.channel,
                            "results": [load_result(path) for path in args.member_result]}
            else:
                document = load_result(args.result_json)
            verify_cohort(document, args.root, args.producer, args.source_commit, args.version,
                          args.channel, args.pubkey, args.hardware_recipe)
            if args.action == "create-cohort-result":
                with args.result_json.open("x", encoding="utf-8", newline="\n") as stream:
                    stream.write(json.dumps(document, sort_keys=True, indent=2) + "\n")
            print(json.dumps(document, sort_keys=True))
        else:
            producer = get_producer(args.producer)
            if args.action == "create-result":
                document = create_result(args.root, producer, args.source_commit, args.version,
                                         args.channel, args.primary, args.ancillary, args.hardware_recipe,
                                         install_mode=args.install_mode)
            else:
                document = load_result(args.result_json)
            verifier = _verify_result_payload if args.action == "create-result" else verify_result
            verifier(document, args.root, producer, args.source_commit, args.version,
                     args.channel, args.pubkey, args.hardware_recipe)
            if args.action == "create-result":
                with args.result_json.open("x", encoding="utf-8", newline="\n") as stream:
                    stream.write(json.dumps(document, sort_keys=True, indent=2) + "\n")
            print(json.dumps(document, sort_keys=True))
        return 0
    except (ValueError, OSError) as error:
        print("ERROR: release producer: " + str(error), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

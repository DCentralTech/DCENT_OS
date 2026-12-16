#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Restore independently verified U3 QEMU BOOT with byte-identical used model DATA."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import uuid
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path

import build_u3s21exph_qemu_sd as u3
import recover_s23e_u2h_qemu_sd as custody

model = u3.model
ordinary = model.ordinary
need = u3.need
SCHEMA = "dcentos.u3s21exph-zynq-qemu-sd-recovery/v1"
DATA_BYTES = u3.DATA_KIB * 1024
DATA_END = model.DATA_OFFSET + DATA_BYTES

@dataclass(frozen=True)
class RecoveryProfile:
    idle: u3.IdleModelProfile
    label: str
    schema: str
    prepared_state: str
    preview_state: str | None = None

U3 = RecoveryProfile(u3.U3, "U3", SCHEMA, "signed_u3s21exph_qemu_recovery_prepared")


def _require_pristine(report, stock, profile=U3):
    idle = profile.idle
    need(report.get("schema") == idle.schema and report.get("board_target") == idle.target
         and report.get("state") == idle.state
         and report.get("model_only") is True and report.get("fit_required_key_verified") is True
         and report.get("required_model_configuration") == idle.fit_configuration
         and report.get("source_bmu") == stock["source_bmu"]
         and report.get("stock_bundled_root") == stock["bundled_root"]
         and report.get("resident_loader_admission_verified") is False
         and report.get("permits_hardware_publication") is False,
         f"Exact independently authenticated {profile.label} QEMU producer package required")
    need(type(report.get("files")) is dict and set(report["files"]) == set(model.OUTPUT_FILES),
         f"Exact {profile.label} model package file roster required")
    need(type(report.get("fit_members")) is dict and set(report["fit_members"]) == set(model.RUNTIME_FILES[:3]),
         f"Exact {profile.label} model FIT member roster required")
    for name in model.RUNTIME_FILES[:2]:
        need(report["fit_members"][name] == stock["files"][name],
             f"{profile.label} model {name} differs from the rooted stock export")


def _package(base, expected_receipt, checker, work, stock, resources, profile=U3):
    label, idle = profile.label, profile.idle
    need(re.fullmatch(r"[0-9a-f]{64}", expected_receipt),
         f"An independently retained {label} model receipt SHA-256 is required")
    directory = ordinary._Directory(ordinary._canonical(base))
    resources.callback(directory.close)
    receipt = custody._open(directory, model.RECEIPT_NAME, 65536, resources)
    need(receipt.sha == expected_receipt, f"{label} model receipt differs from the independently supplied SHA-256")
    raw = b"".join(receipt.chunks())
    report = json.loads(raw)
    need(type(report) is dict and raw == ordinary._encoded(report), f"Canonical {label} model producer receipt required")
    _require_pristine(report, stock, profile)
    need(set(os.listdir(directory.fd)) == set(model.OUTPUT_FILES) | {model.RECEIPT_NAME},
         f"Only original {label} model producer files are allowed")
    work.mkdir()
    held = [receipt]
    for name, limit in custody.LIMITS.items():
        pin = report["files"][name]
        minimum = model.CARD_BYTES if name == model.IMAGE_NAME else 1
        need(type(pin) is dict and type(pin.get("bytes")) is int and minimum <= pin["bytes"] <= limit
             and type(pin.get("sha256")) is str and re.fullmatch(r"[0-9a-f]{64}", pin["sha256"]),
             f"Bounded {label} package file pin required for {name}")
        held.append(model._capture(directory.path / name, pin, work / name, resources))
    need((work / "BOOTARGS.txt").read_text() == idle.bootargs, f"Exact {label} model boot arguments required")
    custody._validate_loader(work)
    fit = work / model.FIT_NAME
    model._run(work, "mcopy", "-i", f"{work / model.IMAGE_NAME}@@{model.BOOT_OFFSET}", f"::/{model.FIT_NAME}", fit)
    need(model._digest_file(fit) == report["fit"], f"FAT FIT readback differs from the independently pinned {label} package")
    u3._verify_fit(work, checker, report["fit_members"], idle)
    root = work / "verified-root.ext2"
    with gzip.open(work / "verified-runtime.ext2.gz", "rb") as image:
        body = image.read(u3.runtime.ROOT_BYTES + 1)
    need(len(body) == u3.runtime.ROOT_BYTES, f"Exact {label} signed EXT2 root length required")
    root.write_bytes(body)
    expected_root = {**idle.text, "bin/management-init": idle.pid1, "usr/bin/dcentrald": u3.DAEMON}
    observed = u3.runtime.inventory(root, work, expected_root)
    need(observed == report["root"], f"{label} signed EXT2 inventory differs from the pinned producer receipt")
    return held, report


def _used_card(path, work, resources, label):
    path = ordinary._canonical(path)
    parent = ordinary._Directory(path.parent)
    resources.callback(parent.close)
    held = custody._open(parent, path.name, model.CARD_BYTES, resources)
    need(held.size == model.CARD_BYTES, f"Exact 128 MiB {label} model used card required")
    copy = work / "used.raw"
    with copy.open("xb") as stage:
        for block in held.chunks():
            stage.write(block)
    need(model._digest_file(copy) == {"bytes": held.size, "sha256": held.sha}, f"Complete used {label} card snapshot differs")
    return held, copy


def _retained_data(work, used, current, replacement, profile=U3):
    label, idle = profile.label, profile.idle
    same = custody._same_extent
    need(same(used, current, 0, model.DATA_OFFSET), f"Used {label} MBR, gap and BOOT do not match the pinned current base")
    need(same(current, replacement, 0, model.BOOT_OFFSET), f"Prospective {label} model card geometry differs")
    need(same(used, current, DATA_END, model.CARD_BYTES), f"Used {label} card's trailing extent differs from its original base")
    data = custody._extent(used, model.DATA_OFFSET, DATA_END)
    try:
        used_id = custody._filesystem_id(data)
        base_id = custody._filesystem_id(custody._extent(current, model.DATA_OFFSET, DATA_END))
        replacement_id = custody._filesystem_id(custody._extent(replacement, model.DATA_OFFSET, DATA_END))
    except ValueError as error:
        raise ValueError(f"Clean and complete {label} EXT2 model DATA required") from error
    need(used_id == base_id == replacement_id and used_id[-1] == uuid.UUID(idle.data_uuid).bytes,
         f"Used and replacement {label} model EXT2 identity differs")
    extent = work / "retained.ext2"
    extent.write_bytes(data)
    model._run(work, "e2fsck", "-fn", extent)
    need(model._run(work, "debugfs", "-R", "cat /model-tag", extent) == idle.marker,
         f"Exact {label} idle model DATA marker required")
    return data


def recover(*, stock_bmu, stock_inputs, current_base, current_receipt_sha256, used_card,
            replacement_base, replacement_receipt_sha256, model_fit_checker, output):
    return _recover(U3, u3.stock.produce, stock_bmu=stock_bmu, stock_inputs=stock_inputs,
                    current_base=current_base, current_receipt_sha256=current_receipt_sha256, used_card=used_card,
                    replacement_base=replacement_base, replacement_receipt_sha256=replacement_receipt_sha256,
                    model_fit_checker=model_fit_checker, output=output)


def _recover(profile, verify_stock, *, stock_bmu, stock_inputs, current_base, current_receipt_sha256, used_card,
             replacement_base, replacement_receipt_sha256, model_fit_checker, output,
             replacement_stock_source=None):
    label, idle = profile.label, profile.idle
    ordinary._require_backend()
    preview = output is None
    if preview:
        need(profile.preview_state is not None, f"{label} model recovery output directory required")
    else:
        output = ordinary._canonical(output)
        need(not output.exists(), f"Select a new ordinary {label} model recovery directory")
    stock = verify_stock(stock_bmu, stock_inputs, "verify")["receipt"]
    need(stock["board_target"] == idle.target, f"Authenticated stock boot inputs differ from the {label} model")
    replacement_stock = stock
    if replacement_stock_source is not None:
        replacement_bmu, replacement_inputs = replacement_stock_source
        replacement_stock = verify_stock(replacement_bmu, replacement_inputs, "verify")["receipt"]
        need(replacement_stock["board_target"] == idle.target,
             f"Authenticated replacement boot inputs differ from the {label} model")
    with ExitStack() as resources:
        parent = None
        if not preview:
            parent = ordinary._Directory(output.parent)
            resources.callback(parent.close)
            model._owned(parent)
        work = Path(resources.enter_context(tempfile.TemporaryDirectory(
            prefix=".zynq-model-recovery-", dir=None if parent is None else parent.path)))
        checker = work / "fit_check_sign"
        size, sha256 = model.MODEL_PINS["model_fit_checker"]
        verified_checker = model._capture(model_fit_checker, {"bytes": size, "sha256": sha256}, checker, resources)
        checker.chmod(0o700)
        current = work / "current"
        replacement = work / "replacement"
        current_held, before = _package(current_base, current_receipt_sha256, checker, current, stock, resources, profile)
        replacement_held, after = _package(replacement_base, replacement_receipt_sha256, checker, replacement,
                                           replacement_stock, resources, profile)
        used_held, used = _used_card(used_card, work, resources, label)
        source = replacement / model.IMAGE_NAME
        data = _retained_data(work, used, current / model.IMAGE_NAME, source, profile)
        image = work / model.IMAGE_NAME
        with source.open("rb") as base, image.open("xb") as recovered:
            model._copy_extent(base, recovered, model.DATA_OFFSET)
            recovered.write(data)
            base.seek(DATA_END)
            model._copy_extent(base, recovered, model.CARD_BYTES - DATA_END)
        need(custody._same_extent(image, source, 0, model.DATA_OFFSET)
             and custody._same_extent(image, source, DATA_END, model.CARD_BYTES)
             and custody._extent(image, model.DATA_OFFSET, DATA_END) == data,
             f"Recovered {label} model card does not read back byte-for-byte")
        for name in model.OUTPUT_FILES[1:]:
            shutil.copyfile(replacement / name, work / name)
        files = {name: model._digest_file(work / name) for name in model.OUTPUT_FILES}
        need(all(files[name] == after["files"][name] for name in model.OUTPUT_FILES[1:]),
             f"Replacement {label} loader, key, control or arguments readback differs")
        for selected in (*current_held, *replacement_held, used_held, verified_checker):
            selected.check()
        result = {
            "schema": profile.schema, "state": profile.preview_state if preview else profile.prepared_state,
            "board_target": idle.target,
            "source_bmu": replacement_stock["source_bmu"], "stock_bundled_root": replacement_stock["bundled_root"],
            "files": files, "fit": after["fit"], "fit_members": after["fit_members"],
            "fit_required_key_verified": True, "required_model_configuration": idle.fit_configuration,
            "current_receipt_sha256": current_receipt_sha256, "replacement_receipt_sha256": replacement_receipt_sha256,
            "previous_boot_fit": before["fit"], "replacement_base_image": after["files"][model.IMAGE_NAME],
            "used_card": {"bytes": used_held.size, "sha256": used_held.sha},
            "retained_data": {"offset": model.DATA_OFFSET, "bytes": DATA_BYTES, "sha256": hashlib.sha256(data).hexdigest()},
            "both_signed_fits_and_root_inventories_reverified": True, "used_card_matches_signed_current_boot": True,
            "complete_replacement_boot_and_used_data_readback": True, "retained_ext2_read_only_check_passed": True,
            "model_only": True, "resident_loader_admission_verified": False, "permits_hardware_publication": False,
            "device_contact": "none", "network_contact": "none",
        }
        if profile.preview_state is not None:
            result.update(operation="preview" if preview else "prepare", output_created=not preview, inputs_modified=False)
        if replacement_stock_source is not None:
            result.update(current_source_bmu=stock["source_bmu"], current_stock_release=stock["stock_release"],
                          replacement_stock_release=replacement_stock["stock_release"])
        if not preview:
            model._publish(parent, output, work, files, result, resources)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("stock-bmu", "stock-inputs", "current-base", "used-card", "replacement-base",
                   "model-fit-checker", "output"):
        parser.add_argument("--" + option, type=Path, required=True)
    for side in ("current", "replacement"):
        parser.add_argument("--" + side + "-receipt-sha256", required=True,
                            help="Expected QEMU-MODEL.json SHA-256 from independent model package custody")
    args = parser.parse_args(argv)
    try:
        result = recover(**vars(args))
    except (OSError, ValueError, TypeError, KeyError, EOFError, subprocess.SubprocessError) as error:
        print(json.dumps({"state": "u3s21exph_qemu_recovery_failed", "error": str(error),
                          "model_only": True, "device_contact": "none", "permits_hardware_publication": False}))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

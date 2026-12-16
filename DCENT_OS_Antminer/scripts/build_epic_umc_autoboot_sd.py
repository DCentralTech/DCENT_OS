#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Build an explicit STM32 removable-SD autoboot image from a verified management bundle."""

import argparse
import json
import os
import re
import shutil
import subprocess
import tempfile
from contextlib import ExitStack
from pathlib import Path

from build_epic_umc_management_root import BOARD_FILENAME, BOARD_PIN
from build_epic_umc_qemu_sd import KERNELS
from build_epic_umc_source_sd import PINS, _make_disk, _make_fip, _readback, model
from dcent_toolbox.core.epic_umc_sd_recovery import PROFILES
from dcent_toolbox.core.epic_umc_source_management import verify_source_management
from dcent_toolbox.core.epic_umc_root_handoff import RAM_HANDOFF, verify_native_memory
from dcent_toolbox.core.flattened_device_tree import parse_fdt
from epic_umc_autoboot_contract import (
    ALIASES,
    ROOT_IMAGE,
    SOURCE_COMMIT,
    SOURCE_PIN,
    boot_command,
    configure_control_tree,
)

IMAGE = "epic-umc-source-autoboot.img"
RECEIPT = "AUTOBOOT-SD.json"
LOADER = "u-boot-nodtb.bin"
CONTROL_TREE = "u-boot.dtb"
CONFIG = "UBOOT.config"


def _configure_loader(work, command):
    archive = work / "source.tar.gz"
    source = work / f"u-boot-{SOURCE_COMMIT}"
    build = work / "uboot-build"
    build.mkdir()
    model._run(work, "tar", "-xzf", archive, "-C", work)
    args = ("make", "-C", source, f"O={build}", "ARCH=arm", "CROSS_COMPILE=arm-linux-gnueabihf-",
            f"EXT_DTB={work / 'control-input.dtb'}")
    env = dict(os.environ, LC_ALL="C", TZ="UTC", SOURCE_DATE_EPOCH="1793491200", PYTHONDONTWRITEBYTECODE="1")
    config = build / ".config"
    with tempfile.TemporaryFile() as log:
        try:
            subprocess.run((*args, "stm32mp15_defconfig"), env=env, stdout=log, stderr=log, check=True)
            subprocess.run((source / "scripts/config", "--file", config,
                            "--disable", "ENV_IS_IN_MMC", "--disable", "ENV_IS_IN_SPI_FLASH", "--disable", "ENV_IS_IN_UBI",
                            "--enable", "ENV_IS_NOWHERE", "--enable", "CMD_HASH", "--enable", "HASH_VERIFY",
                            "--set-str", "IDENT_STRING", "-dcent-umc-sd-autoboot"),
                           env=env, stdout=log, stderr=log, check=True)
            exact_command = f"CONFIG_BOOTCOMMAND={json.dumps(command)}"
            original = config.read_text()
            updated, matches = re.subn(r"^CONFIG_BOOTCOMMAND=.*$", lambda _: exact_command, original, flags=re.MULTILINE)
            model.runtime.need(matches == 1, "Expected one STM32 default boot command")
            config.write_text(updated)
            subprocess.run((*args, "olddefconfig"), env=env, stdout=log, stderr=log, check=True)
            final_config = config.read_text()
            model.runtime.need(exact_command in final_config.splitlines(), "STM32 config changed the autoboot command")
            for option in ("CMD_HASH", "HASH_VERIFY", "CMD_BOOTZ", "ENV_IS_NOWHERE", "DM_SEQ_ALIAS"):
                model.runtime.need(f"CONFIG_{option}=y" in final_config.splitlines(),
                                   f"STM32 loader configuration lacks {option}")
            subprocess.run((*args, "-j4", LOADER, CONTROL_TREE), env=env, stdout=log, stderr=log, check=True)
        except subprocess.CalledProcessError as error:
            log.seek(max(0, log.tell() - 8192))
            raise ValueError(log.read().decode(errors="replace").strip()) from error
    for name in (LOADER, CONTROL_TREE):
        shutil.copyfile(build / name, work / name)
    shutil.copyfile(config, work / CONFIG)
    loader = (work / LOADER).read_bytes()
    control = (work / CONTROL_TREE).read_bytes()
    model.runtime.need(b"bootcmd=" + command.encode() + b"\0" in loader, "Compiled STM32 loader lost its exact boot command")
    model.runtime.need(control == (work / "control-input.dtb").read_bytes(), "Built STM32 control tree differs")
    registry = parse_fdt((work / "fw-config.dtb").read_bytes())
    for role, body in (("nt_fw", loader), ("hw-config", control)):
        maximum, = registry.u32_cells(f"/dtb-registry/{role}", "max-size")
        model.runtime.need(len(body) <= maximum, f"STM32 {role} exceeds its trusted firmware load window")


def build_autoboot(source_archive, inputs, management_directory, receipt_sha256, rail, output):
    authenticated = verify_source_management(management_directory, rail, receipt_sha256)
    inputs = model.ordinary._canonical(inputs)
    output = model.ordinary._canonical(output)
    model.runtime.need(not output.exists(), "Select a new ordinary autoboot SD directory")
    with ExitStack() as resources:
        parent = model.ordinary._Directory(output.parent)
        resources.callback(parent.close)
        model._owned(parent)
        work = Path(resources.enter_context(tempfile.TemporaryDirectory(prefix=".epic-umc-autoboot-", dir=parent.path)))
        bundle = model.ordinary._Directory(Path(management_directory).expanduser())
        resources.callback(bundle.close)
        source_receipt = model.ordinary._File(bundle, "SOURCE-SD.json", 16 * 1024)
        resources.callback(source_receipt.close)
        model.runtime.need(source_receipt.sha == authenticated["receipt_sha256"], "Management receipt changed before build")
        original = json.loads(b"".join(source_receipt.chunks()))
        root = original["management_root"]
        _, kernel_bytes, kernel_sha = KERNELS[rail]
        verified = root.get("verified_files", {})
        model.runtime.need(root.get("witness_signature_verified") is True
                           and verified.get("boot/zImage") == {"bytes": kernel_bytes, "sha256": kernel_sha}
                           and verified.get(f"boot/{BOARD_FILENAME}") == BOARD_PIN,
                           "Management bundle lacks the exact qualified kernel and board witness")
        static_inputs = {name: {"bytes": size, "sha256": digest} for name, (size, digest) in PINS.items() if name != LOADER}
        held = [model._capture(source_archive, SOURCE_PIN, work / "source.tar.gz", resources),
                model._capture(bundle.path / ROOT_IMAGE, original["files"][ROOT_IMAGE], work / ROOT_IMAGE, resources)]
        for name, pin in static_inputs.items():
            destination = "original-control.dtb" if name == CONTROL_TREE else name
            held.append(model._capture(inputs / name, pin, work / destination, resources))
        configure_control_tree(work, work / "original-control.dtb", work / "control-input.dtb")
        ram_report = {"root_handoff": RAM_HANDOFF} if root.get("verified_ram_root_supported") is True else {}
        if ram_report:
            verify_native_memory(parse_fdt((work / "control-input.dtb").read_bytes()))
        command = boot_command({**original, **ram_report})
        _configure_loader(work, command)
        pins = dict(PINS)
        for generated in (LOADER, CONTROL_TREE):
            match = model._digest_file(work / generated)
            pins[generated] = (match["bytes"], match["sha256"])
        fip, roles = _make_fip(work, pins)
        (work / "fip.bin").write_bytes(fip)
        first = (work / "tf-a.stm32").read_bytes()
        payloads = {"fsbl1": first, "fsbl2": first, "fip": fip, "rootfs": (work / ROOT_IMAGE).read_bytes()}
        image = _make_disk(work, payloads, name=IMAGE)
        partitions = _readback(work, image, payloads)
        for item in (source_receipt, *held):
            item.check()
        files = {name: model._digest_file(work / name) for name in (IMAGE, ROOT_IMAGE, "fip.bin", LOADER, CONTROL_TREE, CONFIG)}
        version = 2 if ram_report else 1
        report = {"schema": f"dcentos.epic-umc-source-autoboot-sd/v{version}", "state": "source_built_removable_sd_autoboot_prepared",
                  "board_family": original["board_family"], "source_uboot_commit": SOURCE_COMMIT, "source_archive": SOURCE_PIN,
                  "source_receipt_sha256": source_receipt.sha, "management_root": root,
                  "source_stage_inputs": static_inputs, "fip_roles": roles, "control_aliases": ALIASES,
                  "boot_command": command, "partitions": partitions, "secondary_root_slot_empty": True,
                  "files": files, "device_contact": "none", "physical_boot_verified": False,
                  "permits_hardware_publication": False, **ram_report}
        model._publish(parent, output, work, files, report, resources, receipt_name=RECEIPT)
        return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-archive", type=Path, required=True, help="Exact pinned public ST U-Boot source archive")
    parser.add_argument("--inputs", type=Path, required=True, help="Previously pinned TF-A, FIP inputs and original control DTB")
    parser.add_argument("--management-directory", type=Path, required=True, help="Prior ordinary source management bundle")
    parser.add_argument("--receipt-sha256", required=True, help="Independently obtained SHA-256 of the source management receipt")
    parser.add_argument("--rail", choices=tuple(PROFILES), required=True)
    parser.add_argument("--output", type=Path, required=True, help="New ordinary output directory")
    try:
        report = build_autoboot(**vars(parser.parse_args(argv)))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(2, f"ePIC UMC autoboot SD preparation failed: {error}\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

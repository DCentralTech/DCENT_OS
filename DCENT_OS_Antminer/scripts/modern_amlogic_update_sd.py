#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Add resident update-path discovery to the qualified S21 console card.

This producer consumes exact qualified artifacts, preserves their payloads,
and adds root aml_autoscript plus the first-party Linux RESTART2 helper.
It writes ordinary files only. Running the helper's reboot operation is an
operator action on a matching controller; this producer never runs it.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import modern_amlogic_console_sd as console  # noqa: E402

reader, fat, need, pin = console.reader, console.fat, console.need, console.pin
SCHEMA = "dcentos.modern-aml-update-console-sd/v1"
IMAGE = {"bytes": 67108864, "sha256": "b45c60088e43f6ef155dcc4386fd24dd6af9c7a8fb5b505d03e5fcf029dad212"}
REPORT = {"bytes": 9916, "sha256": "21b8268c5880211e77b062a2db17b435141b3e044a8b99777b1ee424f655c777"}
HELPER = {"bytes": 705816, "sha256": "990e0c3d3ed1c3787938d172a1e10eaf234649f34da8630003880690db0aa880"}
HELPER_REPORT = {"bytes": 1497, "sha256": "a580b9a6d4c793bb7b1714d961442e327b84bf8cf9cfa9067f0425d3f108fd6e"}
KERNEL_CONTRACT = {"bytes": 2723, "sha256": "423eed633901fb934c3c590d68927822de33f953180a9e9a43aef0f7dca3d277"}
PREFIX = "dcentos/s21-console/" + console.PACKAGE["sha256"] + "/"
ORIGINAL_FILES = {"DCENT-CONSOLE.cmd", "DCENT-S21-CONSOLE.json", "DCENT-S21-README.txt"} | {
    PREFIX + leaf for leaf in ("Image", "ramdisk.uimage", "final.dtb", "boot-guard.bin", "boot-console.scr")}
ADDED_FILES = {"aml_autoscript", "dcent-aml-restart2-update", "DCENT-S21-AUTO-ENTRY.txt",
               "DCENT-S21-AUTO-ENTRY.json"}


def admit_inputs(image, report, helper, helper_report, kernel_contract):
    """Bind the actual old DEVELOPMENT payload and both new qualified components."""
    for raw, expected, description in (
        (image, IMAGE, "qualified corrected manual card"),
        (report, REPORT, "qualified corrected manual report"),
        (helper, HELPER, "qualified first-party Linux helper"),
        (helper_report, HELPER_REPORT, "qualified helper component report"),
        (kernel_contract, KERNEL_CONTRACT, "actual donor kernel restart contract"),
    ):
        console.exact(raw, expected, description)
    source = reader.object_json(report)
    component = reader.object_json(helper_report)
    contract = reader.object_json(kernel_contract)
    need(source["schema"] == console.SCHEMA and source["card"]["image"] == IMAGE
         and source["status"] == "DEVELOPMENT_CONSOLE_ONLY"
         and source["resident_bl33"] == console.RESIDENT
         and source["source_package"] == console.PACKAGE
         and source["source_dtb"] == console.DTB
         and set(source["card_files"]) == ORIGINAL_FILES
         and source["card"]["files"] == source["card_files"], "qualified source report joins differ")
    need(component["accepted"] and component["binary"] == HELPER
         and component["real_reboot_syscall_executed"] is False
         and contract["accepted"] and contract["kernel_sha256"] == console.KERNEL["sha256"]
         and contract["driver"]["DT_sys_reset"] == "0x84000009",
         "qualified Linux helper and exact kernel contract differ")
    return source


def check_roster(files):
    # Exact names also exclude all burn INIs, recovery.img, alternate loaders,
    # aliased paths, unused payloads and accidentally inherited stock writers.
    need(set(files) == ORIGINAL_FILES | ADDED_FILES, "complete twelve-file update-console roster required")


def entry_script(launcher, epoch):
    """The measured autoscr copies the body to heap before executing hush."""
    need(0 < len(launcher) < console.guard.SCRIPT_MAX - 72, "entry script exceeds resident allocation")
    return console.legacy_script(launcher, epoch)


def entry_readme():
    return (
        "DCENT_OS exact S21 DEVELOPMENT console: operator-triggered resident update entry.\n"
        "This card preserves the October23 DEVELOPMENT kernel/root and selects rdinit=/bin/sh.\n"
        "It provides automatic script discovery after update mode, without a UART menu selection.\n"
        "The resulting shell uses the serial console; normal init/daemon/storage/hashing are separate.\n"
        "Required resident BL33 SHA256: " + console.RESIDENT["sha256"] + "\n"
        "Measured Linux restart-chain kernel SHA256: " + console.KERNEL["sha256"] + "\n"
        "A different running kernel or resident loader has no inherited qualification.\n"
        "The operator must use trusted verified media: the vendor outer script load has no byte cap,\n"
        "and legacy script CRC is not authentication. Resident verify must be absent or enabled.\n"
        "After staging the card and matching the measured controller software, copy\n"
        "dcent-aml-restart2-update to an executable ordinary file under /tmp on that controller.\n"
        "Verify its whole SHA256: " + HELPER["sha256"] + "\n"
        "Its --describe operation prints the Linux AArch64 syscall ABI without rebooting.\n"
        "Explicit --reboot-update requests Linux RESTART2(reason=update); it requires CAP_SYS_BOOT.\n"
        "This Linux helper is distinct from U-Boot reboot update and ARM32 BusyBox reboot update.\n"
        "The helper itself does not write persistent environment or install firmware. Linux restart\n"
        "runs its normal notifiers/device shutdown. Inherited bootloader USB/GPIO/I2C actions remain.\n"
        "No aml_sdc_burn.ini, recovery.img, raw SD boot loader or stock burn payload is supplied.\n"
        "On the measured default update flow, missing burn INI returns before its burn/erase body;\n"
        "recovery_from_sdcard then loads root aml_autoscript. It runs the bounded console launcher,\n"
        "which sets volatile verify=yes and checks reservations, lengths, guard CRC and RAM hashes.\n"
        "If script/guard/boot returns, the vendor recovery/update fallback continues; no success is implied.\n"
        "Physical reset/SD entry/boot have not been witnessed. Insertion-only boot is not established.\n"
    ).encode()


def additions(source, files, helper):
    need(set(files) == ORIGINAL_FILES and all(pin(body) == source["card_files"][name]
         for name, body in files.items()), "all original qualified FAT bodies required")
    # Reuse the qualified launcher verbatim: preflight, verify=yes, count+1
    # probe, exact filesize and nested autoscr all retain their measured order.
    launcher = files["DCENT-CONSOLE.cmd"]
    result = {
        "aml_autoscript": entry_script(launcher, source["source_date_epoch"]),
        "dcent-aml-restart2-update": helper,
        "DCENT-S21-AUTO-ENTRY.txt": entry_readme(),
    }
    report = {"schema": SCHEMA, "status": "DEVELOPMENT_OPERATOR_TRIGGERED_CONSOLE_ONLY",
              "board_target": console.TARGET, "source_image": IMAGE, "source_report": REPORT,
              "source_package": console.PACKAGE, "source_dtb": console.DTB,
              "resident_bl33_required": console.RESIDENT, "measured_linux_kernel": console.KERNEL,
              "linux_helper": HELPER, "helper_component_report": HELPER_REPORT,
              "kernel_restart_contract": KERNEL_CONTRACT,
              "source_date_epoch": source["source_date_epoch"],
              "entry": "Linux RESTART2(update) -> reason3 -> resident update -> recovery_from_sdcard -> aml_autoscript",
              "original_files": source["card_files"],
              "added_payloads": {name: pin(body) for name, body in result.items()},
              "outer_script_load_bounded": False, "outer_script_authenticated": False,
              "trusted_verified_media_required": True, "resident_verify_absent_or_enabled_required": True,
              "inner_launcher_unchanged": True, "raw_SD_loader_supplied": False,
              "burn_INI_supplied": False, "persistent_selector_written_by_payload": False,
              "inherited_bootloader_actions_removed": False, "runtime_identity_observed": False,
              "physical_reset_or_entry_witnessed": False, "normal_init_started": False,
              "daemon_started": False, "persistent_install_performed": False,
              "current_source_runtime_rebuild": False, "device_contact": "none"}
    result["DCENT-S21-AUTO-ENTRY.json"] = console.canonical(report)
    check_roster({**files, **result})
    return result, report


def prepare(image, report, helper, helper_report, kernel_contract, output):
    output = reader._plain_path(output)
    need(not output.exists(), "fresh update-console output directory required")
    paths = [image, report, helper, helper_report, kernel_contract]
    identities = [IMAGE, REPORT, HELPER, HELPER_REPORT, KERNEL_CONTRACT]
    blobs = [reader.regular_bytes(path, expected["bytes"]) for path, expected in zip(paths, identities)]
    source = admit_inputs(*blobs)
    device = str(image) + "@@" + str(fat.START * fat.SECTOR)
    files = {name: fat.run([fat.TOOLS["read"], "-i", device, "::/" + name])
             for name in sorted(ORIGINAL_FILES)}
    original = fat.verify_card(image, files)
    need(original == source["card"], "qualified source complete FAT readback differs")
    extra, entry = additions(source, files, blobs[2])
    files.update(extra)
    output.mkdir(mode=0o700)
    target = output / "update-console-sd.img"
    reader._write_new(target, blobs[0])
    device = str(target) + "@@" + str(fat.START * fat.SECTOR)
    with tempfile.TemporaryDirectory(prefix=".update-console-", dir=output) as directory:
        path = Path(directory) / "input"
        for name, body in sorted(extra.items()):
            path.write_bytes(body)
            os.utime(path, (source["source_date_epoch"], source["source_date_epoch"]))
            fat.run([fat.TOOLS["copy"], "-m", "-i", device, str(path), "::/" + name],
                    env=dict(os.environ, TZ="UTC"))
    with target.open("rb") as stream:
        os.fsync(stream.fileno())
    observed = fat.verify_card(target, files)
    # Complete selected inputs must remain unchanged through card production.
    for path, expected in zip(paths, identities):
        console.exact(reader.regular_bytes(path, expected["bytes"]), expected, "post-producer input")
    final = {**entry, "card": observed, "card_files": {name: pin(body) for name, body in files.items()}}
    reader._write_new(output / "UPDATE_CONSOLE_SD.json", console.canonical(final))
    reader._sync_directory(output)
    reader._sync_directory(output.parent)
    return final


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("inspect", "prepare"))
    parser.add_argument("--console-image", type=Path, required=True)
    parser.add_argument("--console-report", type=Path, required=True)
    parser.add_argument("--restart-helper", type=Path, required=True)
    parser.add_argument("--helper-report", type=Path, required=True)
    parser.add_argument("--kernel-contract", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    values = (args.console_image, args.console_report, args.restart_helper, args.helper_report,
              args.kernel_contract)
    if args.action == "prepare":
        if args.output is None:
            parser.error("prepare requires --output")
        result = prepare(*values, args.output)
    else:
        identities = (IMAGE, REPORT, HELPER, HELPER_REPORT, KERNEL_CONTRACT)
        source = admit_inputs(*(reader.regular_bytes(path, expected["bytes"])
                                for path, expected in zip(values, identities)))
        result = {"schema": SCHEMA, "inputs_exact": True, "source_report": pin(console.canonical(source)),
                  "status": "DEVELOPMENT_OPERATOR_TRIGGERED_CONSOLE_ONLY", "device_contact": "none"}
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()

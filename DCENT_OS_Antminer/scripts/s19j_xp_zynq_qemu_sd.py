#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Build and recover signed S19j XP Xilinx development SD media for QEMU."""
from __future__ import annotations

import argparse
from dataclasses import replace
import json
from pathlib import Path
import subprocess
from uuid import NAMESPACE_URL, uuid5

import build_u3s21exph_qemu_sd as idle
import recover_u3s21exph_qemu_sd as recovery
from dcent_toolbox.core import zynq_stock_boot_inputs as stock
from dcent_toolbox.core import s19j_xp_zynq_reference as dashed


TARGET = stock.S19J_XP.target
FIT_KEY = "s19j-xp-zynq-qemu-only"
FIT_CONFIGURATION = "s19j-xp-zynq-model"
PROFILE = idle.IdleModelProfile(
    target=TARGET,
    label="S19j XP Xilinx",
    schema="dcentos.s19j-xp-zynq-qemu-signed-idle-sd/v1",
    state="signed_s19j_xp_zynq_qemu_idle_media_prepared",
    pid1={"bytes": 464048, "sha256": "aecfeb9bf1379204eb7640dcc77ac93f87dd670723b697dc7ddce2cea24659bd"},
    bootargs=idle.runtime.BOOTARGS + " dcent.model=s19j-xp-zynq-idle-v1\n",
    marker=b"am2-xil-s19j-xp BHB56XXX signed idle management model SD\n",
    root_uuid="19bc5601-2026-5000-8000-000000000001",
    data_uuid="19bc5601-2026-5000-8000-000000000002",
    fit_key=FIT_KEY,
    fit_configuration=FIT_CONFIGURATION,
    its=idle.ITS.replace("U3S21EXPH", "S19j XP BHB56XXX").replace("FR-1.76", "STOCK-RELEASE")
    .replace(idle.FIT_KEY, FIT_KEY).replace(idle.FIT_CONFIGURATION, FIT_CONFIGURATION),
    text={
        **idle.runtime.TEXT_FILES,
        "etc/dcentos/board_target": TARGET.encode() + b"\n",
        "etc/dcentrald-model.toml": idle.runtime.CONFIG.replace(b"s23e-u2h-model", b"s19j-xp-zynq-idle-model"),
    },
)
RECOVERY = recovery.RecoveryProfile(
    idle=PROFILE,
    label=PROFILE.label,
    schema="dcentos.s19j-xp-zynq-qemu-sd-recovery/v1",
    prepared_state="signed_s19j_xp_zynq_qemu_recovery_prepared",
    preview_state="signed_s19j_xp_zynq_qemu_recovery_preview_verified",
)
REFERENCE_PROFILE = replace(
    PROFILE,
    target=dashed.TARGET,
    label="S19j XP Xilinx BHB56804- development reference",
    schema=f"dcentos.{dashed.NAME}-zynq-qemu-signed-idle-sd/v1",
    state=dashed.STATE + "_idle_media_prepared",
    pid1=dashed.PID1,
    bootargs=idle.runtime.BOOTARGS + f" dcent.model={dashed.NAME}-idle-v1\n",
    marker=f"{dashed.TARGET} signed idle management model SD\n".encode(),
    root_uuid=str(uuid5(NAMESPACE_URL, f"https://d-central.tech/dcent-os/models/{dashed.NAME}/root")),
    data_uuid=str(uuid5(NAMESPACE_URL, f"https://d-central.tech/dcent-os/models/{dashed.NAME}/data")),
    fit_key=dashed.NAME + "-qemu-only",
    fit_configuration=dashed.NAME + "-model",
    its=PROFILE.its.replace("S19j XP BHB56XXX STOCK-RELEASE", "S19j XP BHB56804- development reference 20250213")
    .replace(FIT_KEY, dashed.NAME + "-qemu-only").replace(FIT_CONFIGURATION, dashed.NAME + "-model"),
    text={
        **idle.runtime.TEXT_FILES,
        "etc/dcentos/board_target": f"{dashed.TARGET}\n".encode(),
        "etc/dcentos/model_hardware_witness": dashed.WITNESS,
        "etc/dcentrald-model.toml": idle.runtime.CONFIG.replace(b"s23e-u2h-model", dashed.NAME.encode()),
    },
    controller_input_target=TARGET,
    model_reference=dashed.model_reference(),
    runtime_pin=dashed.RUNTIME,
)


def _verify_stock(source, directory, action):
    return stock.process_stock_boot_inputs(TARGET, source, action, directory)


def _version_description(model, verified):
    return replace(model, its=model.its.replace("STOCK-RELEASE", verified["stock_release"]))


def _build(**inputs):
    return idle._build(PROFILE, _verify_stock, profile_for_stock=_version_description, **inputs)


def _build_reference(**inputs):
    return idle._build(
        REFERENCE_PROFILE, _verify_stock, profile_for_stock=_reference_stock, daemon_pin=dashed.DAEMON,
        stock_receipt_fields=("selected_inner_bmu", "stock_hashboard_topology"), **inputs,
    )


def _reference_stock(model, verified):
    idle.need(verified["source_bmu"] == dashed.STOCK.source_pin
              and verified["files"]["stock-kernel.zImage"] == dashed.KERNEL,
              "The exact authenticated February 2025 S19j XP Zynq stock input is required")
    return model


def _recover(*, replacement_stock_bmu, replacement_stock_inputs, **inputs):
    return recovery._recover(
        RECOVERY, _verify_stock, replacement_stock_source=(replacement_stock_bmu, replacement_stock_inputs),
        **inputs,
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    common = argparse.ArgumentParser(add_help=False)
    for name in ("stock-bmu", "stock-inputs", "model-fit-checker"):
        common.add_argument("--" + name, type=Path, required=True)
    recovery_inputs = argparse.ArgumentParser(add_help=False)
    for name in ("current-base", "replacement-base", "used-card", "replacement-stock-bmu",
                 "replacement-stock-inputs"):
        recovery_inputs.add_argument("--" + name, type=Path, required=True)
    for side in ("current", "replacement"):
        recovery_inputs.add_argument("--" + side + "-receipt-sha256", required=True,
                                     help="Independently retained SHA-256 of the producer receipt")
    commands = parser.add_subparsers(dest="operation", required=True)
    build = commands.add_parser("build", parents=[common], help="Build a new development-signed QEMU SD image")
    reference = commands.add_parser("build-reference", parents=[common], help="Build the BHB56804- development model")
    for name in ("daemon", "pid1", "model-loader", "model-control", "test-key-work-dir", "output"):
        build.add_argument("--" + name, type=Path, required=True)
        reference.add_argument("--" + name, type=Path, required=True)
    preview = commands.add_parser("preview", parents=[common, recovery_inputs],
                                  help="Verify an update or rollback without publishing a card file")
    preview.set_defaults(output=None)
    prepare = commands.add_parser("prepare", parents=[common, recovery_inputs],
                                   help="Prepare an ordinary replacement QEMU image preserving DATA")
    prepare.add_argument("--output", type=Path, required=True)
    inputs = vars(parser.parse_args(argv))
    operation = inputs.pop("operation")
    action = {"build": _build, "build-reference": _build_reference}.get(operation, _recover)
    try:
        result = action(**inputs)
    except (OSError, ValueError, TypeError, KeyError, EOFError, subprocess.SubprocessError) as error:
        print(json.dumps({"state": "s19j_xp_zynq_qemu_media_failed", "operation": operation, "error": str(error),
                          "model_only": True, "device_contact": "none", "permits_hardware_publication": False}))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

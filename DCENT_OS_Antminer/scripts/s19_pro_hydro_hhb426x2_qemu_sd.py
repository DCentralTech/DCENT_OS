#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Build, preview or prepare exact S19 Pro Hydro HHB426X2 signed QEMU SD media."""
from __future__ import annotations

import argparse
from dataclasses import replace
import json
from pathlib import Path
import subprocess

import build_u3s21exph_qemu_sd as idle
import recover_u3s21exph_qemu_sd as recovery
from dcent_toolbox.core import zynq_stock_boot_inputs as stock

FIT_KEY = "s19-pro-hydro-hhb426x2-qemu-only"
FIT_CONFIGURATION = "s19-pro-hydro-hhb426x2-model"
PROFILE = idle.IdleModelProfile(
    target=stock.S19_PRO_HYDRO.target,
    label="S19 Pro Hydro HHB426X2",
    schema="dcentos.s19-pro-hydro-hhb426x2-qemu-signed-idle-sd/v1",
    state="signed_s19_pro_hydro_hhb426x2_qemu_idle_media_prepared",
    pid1={"bytes": 464048, "sha256": "bf8ac23a06a322bb9723c274e175eec83b9229b7cf6198654a5055d013b9b24b"},
    bootargs=idle.runtime.BOOTARGS + " dcent.model=s19-pro-hydro-hhb426x2-idle-v1\n",
    marker=b"am2-s19pro-hydro HHB426X2 signed idle management model SD\n",
    root_uuid="83194260-2026-5000-8000-000000000001",
    data_uuid="83194260-2026-5000-8000-000000000002",
    fit_key=FIT_KEY,
    fit_configuration=FIT_CONFIGURATION,
    its=(idle.ITS.replace("U3S21EXPH", "S19 Pro Hydro HHB426X2").replace("FR-1.76", stock.S19_PRO_HYDRO.release)
         .replace(idle.FIT_KEY, FIT_KEY).replace(idle.FIT_CONFIGURATION, FIT_CONFIGURATION)),
    text={
        **idle.runtime.TEXT_FILES,
        "etc/dcentos/board_target": stock.S19_PRO_HYDRO.target.encode() + b"\n",
        "etc/dcentrald-model.toml": idle.runtime.CONFIG.replace(
            b"s23e-u2h-model", b"s19-pro-hydro-hhb426x2-idle-model"),
    },
)
RECOVERY = recovery.RecoveryProfile(
    idle=PROFILE,
    label=PROFILE.label,
    schema="dcentos.s19-pro-hydro-hhb426x2-zynq-qemu-sd-recovery/v1",
    prepared_state="signed_s19_pro_hydro_hhb426x2_qemu_recovery_prepared",
    preview_state="signed_s19_pro_hydro_hhb426x2_qemu_recovery_preview_verified",
)


def _verify_stock(source, directory, action):
    return stock.process_stock_boot_inputs(PROFILE.target, source, action, directory)


def _profile_for_stock(profile, verified):
    return replace(profile, its=profile.its.replace(stock.S19_PRO_HYDRO.release, verified["stock_release"]))


def build(**inputs):
    return idle._build(PROFILE, _verify_stock, profile_for_stock=_profile_for_stock, **inputs)


def recover(**inputs):
    return recovery._recover(RECOVERY, _verify_stock, **inputs)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    common = argparse.ArgumentParser(add_help=False)
    for option in ("stock-bmu", "stock-inputs", "model-fit-checker"):
        common.add_argument("--" + option, type=Path, required=True)
    recovery_inputs = argparse.ArgumentParser(add_help=False)
    for option in ("current-base", "used-card", "replacement-base"):
        recovery_inputs.add_argument("--" + option, type=Path, required=True)
    for side in ("current", "replacement"):
        recovery_inputs.add_argument("--" + side + "-receipt-sha256", required=True,
                                     help="Expected QEMU-MODEL.json SHA-256 from independent model package custody")

    commands = parser.add_subparsers(dest="operation", required=True)
    compose = commands.add_parser("build", parents=[common], help="Compose a new development-signed QEMU package")
    for option in ("daemon", "pid1", "model-loader", "model-control", "test-key-work-dir", "output"):
        compose.add_argument("--" + option, type=Path, required=True)
    preview = commands.add_parser("preview", parents=[common, recovery_inputs],
                                  help="Verify and read back a candidate in temporary storage")
    preview.set_defaults(output=None)
    prepare = commands.add_parser("prepare", parents=[common, recovery_inputs],
                                  help="Publish a new ordinary QEMU package preserving complete DATA")
    prepare.add_argument("--output", type=Path, required=True)

    inputs = vars(parser.parse_args(argv))
    operation = inputs.pop("operation")
    action = build if operation == "build" else recover
    try:
        result = action(**inputs)
    except (OSError, ValueError, TypeError, KeyError, EOFError, subprocess.SubprocessError) as error:
        print(json.dumps({"state": "s19_pro_hydro_hhb426x2_qemu_media_failed", "operation": operation,
                          "error": str(error), "model_only": True, "device_contact": "none",
                          "permits_hardware_publication": False}))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

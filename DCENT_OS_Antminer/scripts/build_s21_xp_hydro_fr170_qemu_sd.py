#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Build an exact S21 XP Hydro FR-1.70 signed idle-management SD for Zynq QEMU."""
from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

import build_u3s21exph_qemu_sd as idle
import export_s21_xp_hydro_stock_boot as stock

FIT_KEY = "s21-xp-hydro-fr170-qemu-only"
FIT_CONFIGURATION = "s21-xp-hydro-fr170-model"
PROFILE = idle.IdleModelProfile(
    target=stock.TARGET,
    label="S21 XP Hydro FR-1.70",
    schema="dcentos.s21-xp-hydro-fr170-zynq-qemu-signed-idle-sd/v1",
    state="signed_s21_xp_hydro_fr170_qemu_idle_media_prepared",
    pid1={"bytes": 464048, "sha256": "a6d9f542c85bad0a00f8faef3d9ff55567846896e8fe687a00b804d679e8c67b"},
    bootargs=idle.runtime.BOOTARGS + " dcent.model=s21-xp-hydro-fr170-idle-v1\n",
    marker=b"am2-s21xp-hydro FR-1.70 signed idle management model SD\n",
    root_uuid="83217050-2026-5000-8000-000000000001",
    data_uuid="83217050-2026-5000-8000-000000000002",
    fit_key=FIT_KEY,
    fit_configuration=FIT_CONFIGURATION,
    its=(idle.ITS.replace("U3S21EXPH", "S21 XP Hydro").replace("FR-1.76", "FR-1.70")
         .replace(idle.FIT_KEY, FIT_KEY).replace(idle.FIT_CONFIGURATION, FIT_CONFIGURATION)),
    text={
        **idle.runtime.TEXT_FILES,
        "etc/dcentos/board_target": stock.TARGET.encode() + b"\n",
        "etc/dcentrald-model.toml": idle.runtime.CONFIG.replace(
            b"s23e-u2h-model", b"s21-xp-hydro-fr170-idle-model"),
    },
)


def _verify_stock(source, directory, action):
    return stock.produce(source, directory, action)


def build(**inputs):
    return idle._build(PROFILE, _verify_stock, **inputs)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("stock-bmu", "stock-inputs", "daemon", "pid1", "model-loader", "model-control",
                   "model-fit-checker", "test-key-work-dir", "output"):
        parser.add_argument("--" + option, type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        result = build(**vars(args))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(json.dumps({"state": "s21_xp_hydro_fr170_qemu_model_preparation_failed", "error": str(error),
                          "model_only": True, "device_contact": "none", "permits_hardware_publication": False}))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

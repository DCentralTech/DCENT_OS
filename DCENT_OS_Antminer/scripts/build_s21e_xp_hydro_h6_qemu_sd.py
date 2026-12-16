#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Build an exact S21e XP Hydro H6 signed idle-management model for Zynq QEMU."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess

import build_u3s21exph_qemu_sd as idle
import export_s21e_xp_hydro_h6_stock_boot as stock

FIT_KEY = "s21e-xp-hydro-h6-qemu-only"
FIT_CONFIGURATION = "s21e-xp-hydro-h6-model"
PROFILE = idle.IdleModelProfile(
    target=stock.TARGET,
    label="S21e XP Hydro H6",
    schema="dcentos.s21e-xp-hydro-h6-zynq-qemu-signed-idle-sd/v1",
    state="signed_s21e_xp_hydro_h6_qemu_idle_media_prepared",
    pid1={"bytes": 464048, "sha256": "87ccfb5c329529ccdf2ec5ede5e9ee45384ae885057764bcca2e0648ca06d89f"},
    bootargs=idle.runtime.BOOTARGS + " dcent.model=s21e-xp-hydro-h6-idle-v1\n",
    marker=b"am2-xil-s21e-xp-hydro H6 signed idle management model SD\n",
    root_uuid="83210602-2026-5000-8000-000000000001",
    data_uuid="83210602-2026-5000-8000-000000000002",
    fit_key=FIT_KEY,
    fit_configuration=FIT_CONFIGURATION,
    its=(idle.ITS.replace("U3S21EXPH", "S21e XP Hydro H6").replace("FR-1.76", "20250106")
         .replace(idle.FIT_KEY, FIT_KEY).replace(idle.FIT_CONFIGURATION, FIT_CONFIGURATION)),
    text={**idle.runtime.TEXT_FILES, "etc/dcentos/board_target": stock.TARGET.encode() + b"\n",
          "etc/dcentrald-model.toml": idle.runtime.CONFIG.replace(b"s23e-u2h-model", b"s21e-xp-hydro-h6-idle-model")},
)


def build(**inputs):
    return idle._build(PROFILE, stock.produce, **inputs)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("stock-bmu", "stock-inputs", "daemon", "pid1", "model-loader", "model-control",
                   "model-fit-checker", "test-key-work-dir", "output"):
        parser.add_argument("--" + option, type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        result = build(**vars(args))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(json.dumps({"state": "s21e_xp_hydro_h6_qemu_model_preparation_failed", "error": str(error),
                          "model_only": True, "device_contact": "none", "permits_hardware_publication": False}))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Build a signed S21 Hydro FR-1.20 idle-management model for Zynq QEMU."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess

import build_u3s21exph_qemu_sd as idle
import export_s21_hydro_fr120_stock_boot as stock

FIT_KEY = "s21-hydro-fr120-qemu-only"
FIT_CONFIGURATION = "s21-hydro-fr120-model"
PROFILE = idle.IdleModelProfile(
    target=stock.TARGET,
    label="S21 Hydro FR-1.20",
    schema="dcentos.s21-hydro-fr120-zynq-qemu-signed-idle-sd/v1",
    state="signed_s21_hydro_fr120_qemu_idle_media_prepared",
    pid1={"bytes": 464048, "sha256": "f3634fd547a668b156d438511c9f40df4535cd39da142c151ccfac158c49071f"},
    bootargs=idle.runtime.BOOTARGS + " dcent.model=s21-hydro-fr120-idle-v1\n",
    marker=b"am2-s21-hydro FR-1.20 signed idle management model SD\n",
    root_uuid="83216800-2026-5000-8000-000000000001",
    data_uuid="83216800-2026-5000-8000-000000000002",
    fit_key=FIT_KEY,
    fit_configuration=FIT_CONFIGURATION,
    its=(idle.ITS.replace("U3S21EXPH", "S21 Hydro").replace("FR-1.76", "FR-1.20")
         .replace(idle.FIT_KEY, FIT_KEY).replace(idle.FIT_CONFIGURATION, FIT_CONFIGURATION)),
    text={**idle.runtime.TEXT_FILES, "etc/dcentos/board_target": stock.TARGET.encode() + b"\n",
          "etc/dcentrald-model.toml": idle.runtime.CONFIG.replace(b"s23e-u2h-model", b"s21-hydro-fr120-idle-model")},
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
        print(json.dumps({"state": "s21_hydro_fr120_qemu_model_preparation_failed", "error": str(error),
                          "model_only": True, "device_contact": "none", "permits_hardware_publication": False}))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Build an exact S21e Hydro FR-1.42 signed idle-management SD for Zynq QEMU."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess

import build_u3s21exph_qemu_sd as idle
from dcent_toolbox.core.zynq_stock_boot_inputs import S21E_HYDRO, process_stock_boot_inputs

FIT_KEY = "s21e-hydro-fr142-qemu-only"
FIT_CONFIGURATION = "s21e-hydro-fr142-model"
PROFILE = idle.IdleModelProfile(
    target=S21E_HYDRO.target,
    label="S21e Hydro FR-1.42",
    schema="dcentos.s21e-hydro-fr142-zynq-qemu-signed-idle-sd/v1",
    state="signed_s21e_hydro_fr142_qemu_idle_media_prepared",
    pid1={"bytes": 464048, "sha256": "3f64c6e1384054c9e260277892917b26d26cd2b67e19abb80589c3f4a064ba42"},
    bootargs=idle.runtime.BOOTARGS + " dcent.model=s21e-hydro-fr142-idle-v1\n",
    marker=b"am2-s21e-hydro FR-1.42 signed idle management model SD\n",
    root_uuid="83217080-2026-5000-8000-000000000001",
    data_uuid="83217080-2026-5000-8000-000000000002",
    fit_key=FIT_KEY,
    fit_configuration=FIT_CONFIGURATION,
    its=(idle.ITS.replace("U3S21EXPH", "S21e Hydro").replace("FR-1.76", "FR-1.42")
         .replace(idle.FIT_KEY, FIT_KEY).replace(idle.FIT_CONFIGURATION, FIT_CONFIGURATION)),
    text={
        **idle.runtime.TEXT_FILES,
        "etc/dcentos/board_target": S21E_HYDRO.target.encode() + b"\n",
        "etc/dcentrald-model.toml": idle.runtime.CONFIG.replace(
            b"s23e-u2h-model", b"s21e-hydro-fr142-idle-model",
        ),
    },
)


def _verify_stock(source, directory, action):
    result = process_stock_boot_inputs(PROFILE.target, source, action, directory)
    idle.need(result["receipt"]["source_bmu"] == S21E_HYDRO.source_pin,
              "Signed QEMU profile requires the exact FR-1.42 stock release")
    return result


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
        print(json.dumps({
            "state": "s21e_hydro_fr142_qemu_model_preparation_failed",
            "error": str(error),
            "model_only": True,
            "device_contact": "none",
            "permits_hardware_publication": False,
        }))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

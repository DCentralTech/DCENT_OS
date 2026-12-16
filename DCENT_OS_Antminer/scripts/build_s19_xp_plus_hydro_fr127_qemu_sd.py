#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Build a signed S19 XP+ Hydro FR-1.27 idle-management model for Zynq QEMU."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess

import build_u3s21exph_qemu_sd as idle
from dcent_toolbox.core import zynq_stock_boot_inputs as stock

FIT_KEY = "s19-xp-plus-hydro-fr127-qemu-only"
FIT_CONFIGURATION = "s19-xp-plus-hydro-fr127-model"
PROFILE = idle.IdleModelProfile(
    target=stock.S19_XP_PLUS_HYDRO.target,
    label="S19 XP+ Hydro FR-1.27",
    schema="dcentos.s19-xp-plus-hydro-fr127-zynq-qemu-signed-idle-sd/v1",
    state="signed_s19_xp_plus_hydro_fr127_qemu_idle_media_prepared",
    pid1={"bytes": 464048, "sha256": "5be3d7e12a98c563ae1c18b5520c5fac2f170c0a201136bb6a6fdb260e41dba7"},
    bootargs=idle.runtime.BOOTARGS + " dcent.model=s19-xp-plus-hydro-fr127-idle-v1\n",
    marker=b"am2-s19xp-plus-hydro FR-1.27 signed idle management model SD\n",
    root_uuid="83192700-2026-5000-8000-000000000001",
    data_uuid="83192700-2026-5000-8000-000000000002",
    fit_key=FIT_KEY,
    fit_configuration=FIT_CONFIGURATION,
    its=(idle.ITS.replace("U3S21EXPH", "S19 XP+ Hydro").replace("FR-1.76", "FR-1.27")
         .replace(idle.FIT_KEY, FIT_KEY).replace(idle.FIT_CONFIGURATION, FIT_CONFIGURATION)),
    text={
        **idle.runtime.TEXT_FILES,
        "etc/dcentos/board_target": stock.S19_XP_PLUS_HYDRO.target.encode() + b"\n",
        "etc/dcentrald-model.toml": idle.runtime.CONFIG.replace(b"s23e-u2h-model", b"s19-xp-plus-hydro-fr127-idle-model"),
    },
)


def _verify_stock(source, directory, action):
    return stock.process_stock_boot_inputs(PROFILE.target, source, action, directory)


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
        print(json.dumps({"state": "s19_xp_plus_hydro_fr127_qemu_model_preparation_failed", "error": str(error),
                          "model_only": True, "device_contact": "none", "permits_hardware_publication": False}))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

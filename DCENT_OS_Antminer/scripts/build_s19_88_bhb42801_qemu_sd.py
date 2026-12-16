#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Build the S19 (88) BHB42801 December 2022 signed Zynq QEMU idle SD."""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

import build_u3s21exph_qemu_sd as idle
from dcent_toolbox.core import zynq_stock_boot_inputs as stock

FIT_KEY = "s19-88-bhb42801-qemu-only"
FIT_CONFIGURATION = "s19-88-bhb42801-model"
PROFILE = idle.IdleModelProfile(
    target=stock.S19_88.target,
    label="S19 (88) BHB42801 December 2022",
    schema="dcentos.s19-88-bhb42801-20221227-zynq-qemu-signed-idle-sd/v1",
    state="signed_s19_88_bhb42801_20221227_qemu_idle_media_prepared",
    pid1={"bytes": 464048, "sha256": "0fef67b1602aaff85b4c92384a65507735b2c3b883ec76b5cd0fc3b979ba667b"},
    bootargs=idle.runtime.BOOTARGS + " dcent.model=s19-88-bhb42801-idle-v1\n",
    marker=b"am2-s19-88 20221227 BHB42801 signed idle management model SD\n",
    root_uuid="19428001-2026-5000-8000-000000000001",
    data_uuid="19428001-2026-5000-8000-000000000002",
    fit_key=FIT_KEY,
    fit_configuration=FIT_CONFIGURATION,
    its=(idle.ITS.replace("U3S21EXPH", "S19 (88) BHB42801").replace("FR-1.76", "20221227")
         .replace(idle.FIT_KEY, FIT_KEY).replace(idle.FIT_CONFIGURATION, FIT_CONFIGURATION)),
    text={
        **idle.runtime.TEXT_FILES,
        "etc/dcentos/board_target": stock.S19_88.target.encode() + b"\n",
        "etc/dcentrald-model.toml": idle.runtime.CONFIG.replace(
            b"s23e-u2h-model", b"s19-88-bhb42801-idle-model"),
    },
)


def _verify_stock(source, directory, action):
    verified = stock.process_stock_boot_inputs(PROFILE.target, source, action, directory)
    receipt = verified["receipt"]
    idle.need(receipt["schema"] == stock.S19_88.schema and receipt["source_bmu"] == stock.S19_88.source_pin,
              "Exact December 2022 S19 (88) BHB42801 source required for this model")
    return verified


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
        print(json.dumps({"state": "s19_88_bhb42801_qemu_model_preparation_failed", "error": str(error),
                          "model_only": True, "device_contact": "none", "permits_hardware_publication": False}))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

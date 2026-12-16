#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Build the exact FR-1.56 S21e XP Hydro H6 signed idle SD model."""

import argparse
import json
from pathlib import Path
import subprocess

import build_u3s21exph_qemu_sd as idle
from dcent_toolbox.core.s21e_xp_h6_model import FR156
from dcent_toolbox.core.zynq_stock_boot_inputs import process_stock_boot_inputs


FIT_KEY = FR156.name + "-qemu-only"
FIT_CONFIGURATION = FR156.name + "-model"
PROFILE = idle.IdleModelProfile(
    target=FR156.stock.target,
    label=FR156.stock.label,
    schema=f"dcentos.{FR156.name}-zynq-qemu-signed-idle-sd/v1",
    state=FR156.producer_state,
    pid1={"bytes": 464048, "sha256": "afdd4674ea59cf016394f9dbff6214e7defc75951e5401c7b1475ef78c0369af"},
    bootargs=idle.runtime.BOOTARGS + f" dcent.model={FR156.name}-idle-v1\n",
    marker=FR156.marker,
    root_uuid="83210656-2026-5000-8000-000000000001",
    data_uuid=str(FR156.data_uuid),
    fit_key=FIT_KEY,
    fit_configuration=FIT_CONFIGURATION,
    its=(idle.ITS.replace("U3S21EXPH", "S21e XP Hydro H6")
         .replace(idle.FIT_KEY, FIT_KEY).replace(idle.FIT_CONFIGURATION, FIT_CONFIGURATION)),
    text={
        **idle.runtime.TEXT_FILES,
        "etc/dcentos/board_target": FR156.stock.target.encode() + b"\n",
        "etc/dcentrald-model.toml": idle.runtime.CONFIG.replace(
            b"s23e-u2h-model", FR156.name.encode() + b"-idle-model",
        ),
    },
)


def _verify_stock(source, directory, action):
    result = process_stock_boot_inputs(FR156.stock.target, source, action, directory)
    receipt = result["receipt"]
    idle.need(receipt["source_bmu"] == FR156.stock.source_pin and receipt["schema"] == FR156.stock.schema,
              "The signed model requires the exact FR-1.56 stock release")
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
        parser.exit(2, f"H6 FR-1.56 model preparation failed ({error})\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

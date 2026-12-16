#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Build the signed S19 Pro+ Hydro March 2023 Zynq development package."""

import argparse
import json
import os
import subprocess
from pathlib import Path

import build_u3s21exph_qemu_sd as idle
from dcent_toolbox.core import s19_pro_plus_hydro_model_media as media
from dcent_toolbox.core import zynq_stock_boot_inputs as stock

PROFILE = idle.IdleModelProfile(
    target=media.TARGET,
    label=media.LABEL,
    schema=media.PRODUCER_SCHEMA,
    state=media.PRODUCER_STATE,
    pid1={"bytes": 464048, "sha256": "e51576351713e2c5ce2b7818c121e2453c75dc6369e8dd2d0d45f1a6f11239fb"},
    bootargs=media.BOOTARGS,
    marker=media.MARKER,
    root_uuid="83194263-2026-5000-8000-000000000001",
    data_uuid=media.DATA_UUID,
    fit_key=media.FIT_KEY,
    fit_configuration=media.FIT_CONFIGURATION,
    its=(idle.ITS.replace("U3S21EXPH", "S19 Pro+ Hydro").replace("FR-1.76", "20230308")
         .replace(idle.FIT_KEY, media.FIT_KEY).replace(idle.FIT_CONFIGURATION, media.FIT_CONFIGURATION)),
    text={
        **idle.runtime.TEXT_FILES,
        "etc/dcentos/board_target": media.TARGET.encode() + b"\n",
        "etc/dcentrald-model.toml": idle.runtime.CONFIG.replace(
            b"s23e-u2h-model", b"s19-pro-plus-hydro-20230308-idle-model"),
    },
)
DAEMON = {"bytes": 19112604, "sha256": "d5aaac7e46df964b2f71d4beae254192d6d3751502f8679a33d16e257f01da29"}


def _verify_stock(source, directory, action):
    return stock.process_stock_boot_inputs(media.TARGET, source, action, directory)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("stock-bmu", "stock-inputs", "daemon", "pid1", "model-loader", "model-control",
                   "model-fit-checker", "test-key-work-dir", "output"):
        parser.add_argument("--" + option, type=Path, required=True)
    previous_umask = os.umask(0o077)
    try:
        result = idle._build(PROFILE, _verify_stock, daemon_pin=DAEMON, **vars(parser.parse_args(argv)))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(2, f"S19 Pro+ Hydro development package refused: {error}\n")
    finally:
        os.umask(previous_umask)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Build a signed Zynq idle-management SD for an exact S21 Hydro HV variant."""

from __future__ import annotations

import argparse
from dataclasses import replace
import json
from pathlib import Path
import subprocess

import build_u3s21exph_qemu_sd as idle
from dcent_toolbox.core.s21_hydro_hv_model import LEGACY_DESCRIPTION, MODELS, STATE, fit_description
from dcent_toolbox.core.zynq_stock_boot_inputs import S21_PLUS_HYDRO_HV, S21_XP_HYDRO_HV, process_stock_boot_inputs


def _idle_profile(stock, root_uuid, pid1_sha256):
    model = MODELS[stock.target]
    name = model.name
    key = name + "-qemu-only"
    configuration = name + "-model"
    witness = (f"stock_hashboard={stock.selector}\n"
               f"original_psu_from_publisher={stock.hydro_variant.original_psu_from_publisher}\n")
    return idle.IdleModelProfile(
        target=stock.target, label=stock.label, schema=f"dcentos.{name}-zynq-qemu-signed-idle-sd/v1",
        state=STATE + "_idle_media_prepared",
        pid1={"bytes": 464048, "sha256": pid1_sha256},
        bootargs=idle.runtime.BOOTARGS + f" dcent.model={name}-idle-v1\n",
        marker=f"{stock.target} signed idle management model SD\n".encode(),
        root_uuid=root_uuid, data_uuid=str(model.data_uuid),
        fit_key=key, fit_configuration=configuration,
        its=(idle.ITS.replace(LEGACY_DESCRIPTION, fit_description(stock))
             .replace(idle.FIT_KEY, key).replace(idle.FIT_CONFIGURATION, configuration)),
        text={**idle.runtime.TEXT_FILES,
              "etc/dcentos/board_target": f"{stock.target}\n".encode(),
              "etc/dcentos/model_hardware_witness": witness.encode(),
              "etc/dcentrald-model.toml": idle.runtime.CONFIG.replace(b"s23e-u2h-model", name.encode())},
    )


_PROFILES = {
    S21_XP_HYDRO_HV.target: _idle_profile(
        S21_XP_HYDRO_HV, "83217502-2026-5000-8000-000000000001",
        "0a4f6a2106d113d2f5fc4ff5adea49adcdefe3c10b88c045abfe425ea2febb56"),
    S21_PLUS_HYDRO_HV.target: _idle_profile(
        S21_PLUS_HYDRO_HV, "83217704-2026-5000-8000-000000000001",
        "1eb32feca55e1847e5a37ab7fee918311ec3c49577e4c1b7f12513eb7c0d3a2d"),
}


def build(board_target, **inputs):
    hv = MODELS[board_target]
    profile = _PROFILES[board_target]

    def verify_stock(source, directory, action):
        return process_stock_boot_inputs(board_target, source, action, directory)

    def selected_release(model, receipt):
        release = hv.stock_release(receipt["source_bmu"])
        idle.need(receipt["schema"] == release.schema, f"An authenticated {board_target} stock release is required")
        its = model.its.replace(fit_description(hv.releases[0]), fit_description(release))
        idle.need(fit_description(release) in its, "Signed FIT description must identify the selected stock release")
        return replace(model, label=release.label, its=its)

    return idle._build(profile, verify_stock, profile_for_stock=selected_release, **inputs)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--board-target", choices=tuple(_PROFILES), required=True)
    for option in ("stock-bmu", "stock-inputs", "daemon", "pid1", "model-loader", "model-control",
                   "model-fit-checker", "test-key-work-dir", "output"):
        parser.add_argument("--" + option, type=Path, required=True)
    try:
        result = build(**vars(parser.parse_args(argv)))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(2, f"S21 Hydro HV model preparation failed ({error})\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

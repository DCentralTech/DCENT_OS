#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Build signed S19 NoPIC Zynq idle SD models from authenticated controller inputs."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
from uuid import NAMESPACE_URL, uuid5

import build_u3s21exph_qemu_sd as idle
from dcent_toolbox.core.s19kpro_dashed_reference import ZYNQ_TARGET as DASHED_TARGET
from dcent_toolbox.core.s19kpro_zynq_reference import CONTROLLER_SOURCE, PROFILES as REFERENCES
from dcent_toolbox.core.zynq_stock_boot_inputs import S19_NOPIC_STOCK_INPUTS, process_stock_boot_inputs


_DAEMON_PIN = {"bytes": 19112604, "sha256": "d5aaac7e46df964b2f71d4beae254192d6d3751502f8679a33d16e257f01da29"}
_PID1_DIGESTS = {
    "am2-s19j-88-nopic": "8ca82155d504978527cea73a3dd593cd09cffd8912d1600b350e77c6879ac73e",
    "am2-s19j-126-nopic": "535e03b8739e2df6417257e27fb9acbde7ef6aad58af7543b3f43d4cb26207df",
    "am2-s19jpro-nopic": "33d954aa02a88533f6695bb65faa8091bd3ebf089f35e7037e1a672fc63a9139",
    "am2-s19jpro-plus-nopic": "9360920b1192dd0f476b7b58b173036f83de6180a0eefc9529d19d7f93e0c0ba",
    "am2-s19kpro-bhb56902": "8e02ad5092ef873184c63c26bc0d3ec6b3b7718c0afd1e5beed575cc62056b2d",
}
_STOCK = {stock.target: stock for stock in S19_NOPIC_STOCK_INPUTS}
_TARGETS = {**_STOCK, **REFERENCES}


def _model_profile(candidate, *, reference=None):
    name = candidate.target.removeprefix("am2-")
    key = name + "-qemu-only"
    configuration = name + "-model"
    if reference:
        pid1 = reference.pid1
        witness = f"reference_hashboard={reference.hashboard}\n"
    else:
        pid1 = {"bytes": 464048, "sha256": _PID1_DIGESTS[candidate.target]}
        witness = "stock_hashboards=" + ",".join(candidate.nopic_variant.hashboard_ids) + "\n"
    return idle.IdleModelProfile(
        target=candidate.target, label=candidate.label, schema=f"dcentos.{name}-zynq-qemu-signed-idle-sd/v1",
        state="signed_s19_nopic_qemu_idle_media_prepared",
        pid1=pid1,
        bootargs=idle.runtime.BOOTARGS + f" dcent.model={name}-idle-v1\n",
        marker=f"{candidate.target} signed idle management model SD\n".encode(),
        root_uuid=str(uuid5(NAMESPACE_URL, f"https://d-central.tech/dcent-os/models/{name}/root")),
        data_uuid=str(uuid5(NAMESPACE_URL, f"https://d-central.tech/dcent-os/models/{name}/data")),
        fit_key=key, fit_configuration=configuration,
        its=(idle.ITS.replace("U3S21EXPH FR-1.76", candidate.label)
             .replace(idle.FIT_KEY, key).replace(idle.FIT_CONFIGURATION, configuration)),
        text={**idle.runtime.TEXT_FILES,
              "etc/dcentos/board_target": f"{candidate.target}\n".encode(),
              "etc/dcentos/model_hardware_witness": witness.encode(),
              "etc/dcentrald-model.toml": idle.runtime.CONFIG.replace(b"s23e-u2h-model", name.encode())},
        controller_input_target=CONTROLLER_SOURCE.target if reference else None,
        model_reference=reference.evidence if reference else None,
        runtime_pin=reference.runtime if reference else None,
    )


def build(board_target, **inputs):
    candidate = _TARGETS[board_target]
    reference = REFERENCES.get(board_target)
    controller_target = CONTROLLER_SOURCE.target if reference else board_target

    def verify_stock(source, directory, action):
        return process_stock_boot_inputs(controller_target, source, action, directory)

    stock_fields = ("selected_inner_bmu", "nopic_variant_evidence") if board_target == DASHED_TARGET else ()
    return idle._build(_model_profile(candidate, reference=reference), verify_stock, daemon_pin=_DAEMON_PIN,
                       stock_receipt_fields=stock_fields, **inputs)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--board-target", choices=tuple(_TARGETS), required=True)
    for option in ("stock-bmu", "stock-inputs", "daemon", "pid1", "model-loader", "model-control",
                   "model-fit-checker", "test-key-work-dir", "output"):
        parser.add_argument("--" + option, type=Path, required=True)
    try:
        result = build(**vars(parser.parse_args(argv)))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(2, f"S19 NoPIC model preparation failed ({error})\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

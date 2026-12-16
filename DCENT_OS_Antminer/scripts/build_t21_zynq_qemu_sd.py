#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Build a signed idle SD using the authenticated T21 FR-1.20 Zynq kernel."""

import argparse
import json
from pathlib import Path
import subprocess
from uuid import NAMESPACE_URL, uuid5

import build_u3s21exph_qemu_sd as idle
from dcent_toolbox.core.t21_hashboard_reference import WITNESS, ZYNQ_RUNTIME, ZYNQ_TARGET, model_reference
from dcent_toolbox.core.t21_stock_topology import HASHBOARDS
from dcent_toolbox.core.zynq_stock_boot_inputs import T21, process_stock_boot_inputs


DAEMON = {"bytes": 19112604, "sha256": "d5aaac7e46df964b2f71d4beae254192d6d3751502f8679a33d16e257f01da29"}
_PID1 = {
    T21.target: "2cd235cc92abc952cff74455e0e9e646d24f8ee0e373a85f46c5f626e13a7616",
    ZYNQ_TARGET: "e05c8d2602b33c5ed0da622d106b57b21f4f273c34f818e938bd3b7df38453f4",
}


def _profile(target):
    reference = target == ZYNQ_TARGET
    label = T21.label + " BHB68701- reference" if reference else T21.label
    key = target + "-qemu-only"
    configuration = target + "-model"
    base_url = f"https://d-central.tech/dcent-os/models/{target}"
    return idle.IdleModelProfile(
        target=target, label=label, schema=f"dcentos.{target}-zynq-qemu-signed-idle-sd/v1",
        state="signed_t21_zynq_qemu_idle_media_prepared",
        pid1={"bytes": 464048, "sha256": _PID1[target]},
        bootargs=idle.runtime.BOOTARGS + f" dcent.model={target}-idle-v1\n",
        marker=f"{target} signed idle management model SD\n".encode(),
        root_uuid=str(uuid5(NAMESPACE_URL, base_url + "/root")),
        data_uuid=str(uuid5(NAMESPACE_URL, base_url + "/data")),
        fit_key=key, fit_configuration=configuration,
        its=(idle.ITS.replace("U3S21EXPH FR-1.76", label)
             .replace(idle.FIT_KEY, key).replace(idle.FIT_CONFIGURATION, configuration)),
        text={**idle.runtime.TEXT_FILES,
              "etc/dcentos/board_target": f"{target}\n".encode(),
              "etc/dcentos/model_hardware_witness": WITNESS if reference else
              ("stock_hashboards=" + ",".join(HASHBOARDS) + "\n").encode(),
              "etc/dcentrald-model.toml": idle.runtime.CONFIG.replace(b"s23e-u2h-model", configuration.encode())},
        controller_input_target=T21.target,
        model_reference=model_reference(T21.target) if reference else None,
        runtime_pin=ZYNQ_RUNTIME if reference else None,
    )


MODEL = _profile(T21.target)


def build(board_target=T21.target, **inputs):
    def verify_stock(source, directory, action):
        return process_stock_boot_inputs(T21.target, source, action, directory)

    return idle._build(_profile(board_target), verify_stock, daemon_pin=DAEMON,
                       stock_receipt_fields=("selected_inner_bmu", "t21_stock_topology"), **inputs)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--board-target", choices=tuple(_PID1), default=T21.target)
    for option in ("stock-bmu", "stock-inputs", "daemon", "pid1", "model-loader", "model-control",
                   "model-fit-checker", "test-key-work-dir", "output"):
        parser.add_argument("--" + option, type=Path, required=True)
    try:
        result = build(**vars(parser.parse_args(argv)))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(2, f"T21 Zynq model preparation failed ({error})\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

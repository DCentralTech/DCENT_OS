#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Preview or prepare S19 XP+ Hydro FR-1.27 signed QEMU SD recovery."""
from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

import build_s19_xp_plus_hydro_fr127_qemu_sd as xp_plus
import recover_u3s21exph_qemu_sd as recovery

PROFILE = recovery.RecoveryProfile(
    idle=xp_plus.PROFILE,
    label="S19 XP+ Hydro FR-1.27",
    schema="dcentos.s19-xp-plus-hydro-fr127-zynq-qemu-sd-recovery/v1",
    prepared_state="signed_s19_xp_plus_hydro_fr127_qemu_recovery_prepared",
    preview_state="signed_s19_xp_plus_hydro_fr127_qemu_recovery_preview_verified",
)


def recover(**inputs):
    return recovery._recover(PROFILE, xp_plus._verify_stock, **inputs)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    common = argparse.ArgumentParser(add_help=False)
    for option in ("stock-bmu", "stock-inputs", "current-base", "used-card", "replacement-base", "model-fit-checker"):
        common.add_argument("--" + option, type=Path, required=True)
    for side in ("current", "replacement"):
        common.add_argument("--" + side + "-receipt-sha256", required=True,
                            help="Expected QEMU-MODEL.json SHA-256 from independent model package custody")
    commands = parser.add_subparsers(dest="operation", required=True)
    preview = commands.add_parser("preview", parents=[common], help="Verify and read back a candidate in temporary storage")
    preview.set_defaults(output=None)
    prepare = commands.add_parser("prepare", parents=[common], help="Publish a new ordinary QEMU model output directory")
    prepare.add_argument("--output", type=Path, required=True)
    inputs = vars(parser.parse_args(argv))
    operation = inputs.pop("operation")
    try:
        result = recover(**inputs)
    except (OSError, ValueError, TypeError, KeyError, EOFError, subprocess.SubprocessError) as error:
        print(json.dumps({"state": "s19_xp_plus_hydro_fr127_qemu_recovery_failed", "operation": operation,
                          "error": str(error), "model_only": True, "device_contact": "none",
                          "permits_hardware_publication": False}))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

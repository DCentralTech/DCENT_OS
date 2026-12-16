#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Export exact authenticated S21 XP Hydro FR-1.70 boot roles to ordinary files."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from dcent_toolbox.core import zynq_stock_boot_inputs as custody

PROFILE = custody.S21_XP_HYDRO
TARGET, SUBTYPE, RECEIPT, SCHEMA = PROFILE.target, PROFILE.subtype, PROFILE.receipt, PROFILE.schema
SOURCE = PROFILE.source_pin


def produce(source, directory, action):
    return custody._produce(source, directory, action, profiles=(PROFILE,))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("export", "verify"))
    parser.add_argument("--stock-bmu", type=Path, required=True)
    parser.add_argument("--directory", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        result = produce(args.stock_bmu, args.directory, args.action)
    except (OSError, ValueError) as error:
        print(json.dumps({"state": "s21_xp_hydro_stock_boot_inputs_refused", "reason": str(error)}))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

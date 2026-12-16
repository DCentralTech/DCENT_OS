#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Prepare exact U3S21EXPH FR-1.76 signed stock boot inputs in ordinary files."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from dcent_toolbox.core import zynq_stock_boot_inputs as custody
from dcent_toolbox.core.zynq_stock_boot_inputs import ordinary as ordinary

PROFILE = custody.U3S21EXPH
TARGET, SUBTYPE, RECEIPT = PROFILE.target, PROFILE.subtype, PROFILE.receipt
SOURCE = PROFILE.source_pin


def produce(source, directory, action):
    return custody._produce(source, directory, action, profiles=(PROFILE,))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("export", "verify"))
    parser.add_argument("--stock-bmu", type=Path, required=True)
    parser.add_argument("--directory", type=Path, required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(produce(args.stock_bmu, args.directory, args.action), indent=2, sort_keys=True))
    except (OSError, ValueError) as error:
        print(json.dumps({"state": "u3s21exph_stock_boot_inputs_refused", "reason": str(error)}))
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compose or authenticate exact S19j-series BBCtrl volatile model cards."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

TOOLBOX_SOURCE = Path(__file__).resolve().parents[2] / "dcent-toolbox" / "src"
if TOOLBOX_SOURCE.is_dir():
    sys.path.insert(0, str(TOOLBOX_SOURCE))

from dcent_toolbox.core.am3_bb_volatile_model import PROFILES, S19J, process_card  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("compose", "verify"):
        command = commands.add_parser(action)
        command.add_argument("--board-target", choices=PROFILES, default=S19J.target)
        command.add_argument("--stock-archive", "--stock-bmu", required=True, type=Path)
        for name in ("stock-inputs", "image"):
            command.add_argument("--" + name, required=True, type=Path)
        if action == "compose":
            for name in ("kernel", "dtb", "init", "signing-key"):
                command.add_argument("--" + name, required=True, type=Path)
        else:
            command.add_argument("--trusted-key", required=True, type=Path)
            command.add_argument("--expected-image-sha256")
    try:
        print(json.dumps(process_card(parser.parse_args(argv)), indent=2, sort_keys=True))
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

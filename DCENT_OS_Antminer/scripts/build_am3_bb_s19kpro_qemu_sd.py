#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compose or verify signed S19k Pro and classic S19 BBCtrl CPU-model SD images."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

TOOLBOX = Path(__file__).resolve().parents[2] / "dcent-toolbox/src"
if TOOLBOX.is_dir():
    sys.path.insert(0, str(TOOLBOX))

from dcent_toolbox.core import am3_bb_reference_model as reference  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    for action in ("compose", "verify"):
        command = actions.add_parser(action)
        command.add_argument("--board-target", default=reference.S19K_PRO.target,
                             choices=(reference.S19K_PRO.target, reference.S19_CLASSIC.target))
        command.add_argument("--hashboard", help="Exact hashboard selector")
        command.add_argument("--profile-evidence", type=Path, required=True)
        command.add_argument("--image", type=Path, required=True)
        if action == "compose":
            for name in ("kernel", "dtb", "init", "signing-key"):
                command.add_argument(f"--{name}", type=Path, required=True)
        else:
            command.add_argument("--public-key", type=Path, required=True)
            command.add_argument("--expected-image-sha256", required=True)
    try:
        args = parser.parse_args(argv)
        result = reference.process(args, reference.select_profile(args.board_target, args.hashboard))
    except (OSError, ValueError) as error:
        parser.exit(2, f"BBCtrl CPU model card refused: {error}\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

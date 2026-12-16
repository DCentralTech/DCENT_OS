#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Repository launcher for the packaged BBCtrl development SD author."""
import sys
from pathlib import Path

TOOLBOX_SOURCE = Path(__file__).resolve().parents[2] / "dcent-toolbox" / "src"
if TOOLBOX_SOURCE.is_dir():
    sys.path.insert(0, str(TOOLBOX_SOURCE))

from dcent_toolbox.core.am3_bb_execution_compose import build, main  # noqa: E402

__all__ = ["build", "main"]


if __name__ == "__main__":
    raise SystemExit(main())

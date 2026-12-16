#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Review a source-built BM1396 runtime successor for settings qualification."""

from build_bm1396_sd_development import TARGETS
from review_native_ext2_runtime import main as review_main


def main():
    return review_main(targets=TARGETS, schema="dcentos.native-bm1396-runtime-review/v1",
                       description=__doc__)


if __name__ == "__main__":
    raise SystemExit(main())

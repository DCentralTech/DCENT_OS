#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Build the February 2025 S21+ Hydro signed Cvitek management SD for QEMU."""

from build_cv1835_qemu_sd import main


if __name__ == "__main__":
    raise SystemExit(main(default_target="cv1835-s21plus-hydro"))

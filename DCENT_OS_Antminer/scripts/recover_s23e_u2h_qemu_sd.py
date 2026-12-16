#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compatibility entry point for ordinary S23e QEMU model recovery."""
import sys

from dcent_toolbox.core import s23e_model_media


def __getattr__(name):
    return getattr(s23e_model_media, name)


if __name__ == "__main__":
    raise SystemExit(s23e_model_media.main())

sys.modules[__name__] = s23e_model_media

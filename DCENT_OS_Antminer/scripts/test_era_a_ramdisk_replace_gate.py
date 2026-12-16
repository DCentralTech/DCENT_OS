#!/usr/bin/env python3
"""Blocking-gate wrapper: the era-A ramdisk-replace suite (toolbox module).

Runs the pytest-style toolbox test file with the toolbox src on sys.path,
one file per process per the repo's law.
"""
import sys
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
TOOLBOX_SRC = SCRIPTS.parents[1] / "dcent-toolbox" / "src"
TEST_FILE = SCRIPTS.parents[1] / "dcent-toolbox" / "tests" / "test_stock_zynq_ramdisk_replace.py"
sys.path.insert(0, str(TOOLBOX_SRC))

import pytest

raise SystemExit(pytest.main([str(TEST_FILE), "-q"]))

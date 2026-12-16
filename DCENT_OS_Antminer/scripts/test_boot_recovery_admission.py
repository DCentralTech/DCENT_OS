#!/usr/bin/env python3
"""Hermetic blocking bridge for recovery admission and both-bank journaling.

Runs each toolbox test file in its own process, without its shared conftest or
optional plugins. These tests require no firmware corpus, miner or virtual NAND.
The real host fw_printenv ABI cases are mandatory. Exact donor/kernel and ARM
execution legs run separately with held inputs and a cross toolchain; their
explicit selection here preserves the blocking tier's corpus-free contract.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
REPO = SCRIPTS.parents[2]
TOOLBOX = REPO / "projects/dcent-toolbox"


def main() -> int:
    for command in ("fw_printenv", "sh", "bash", "awk", "sed", "cut", "sha256sum", "cmp"):
        if not shutil.which(command):
            print(f"ERROR: recovery blocking prerequisite is missing: {command}", file=sys.stderr)
            return 1
    env = os.environ | {
        "PYTHONPATH": str(TOOLBOX / "src"),
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
    }
    selections = [
        ("test_uboot_ladder_admission.py", None),
        ("test_uboot_install_bootargs.py", "not exact_held"),
        ("test_s9_env_commit.py", "not exact_held"),
        ("test_stock_fpga_mirror.py", None),
        ("test_s9_nand_tool.py", "not actual_shipped_arm and not fresh_controlled_build"),
        ("test_first_install_harness_isolation.py", None),
        ("test_sysupgrade_harness_isolation.py", None),
        # The retained June evidence bundle is an optional historical corpus,
        # separate from current executing contracts. Never turn its absence
        # into a skipped required blocking test.
        ("test_sysupgrade_offline_harness_contract.py",
         "not retained_beta_offline_evidence_bundle_records_real_sentinels"),
    ]
    commands = []
    for name, selection in selections:
        command = [sys.executable, "-m", "pytest", "-q", "--noconftest", "-c", os.devnull,
                   "-p", "no:cacheprovider", str(TOOLBOX / "tests" / name)]
        if selection:
            command += ["-k", selection]
        commands.append(command)
    commands += [
        [sys.executable, str(SCRIPTS / "test_sysupgrade_ladder_migration_table.py")],
        [sys.executable, str(SCRIPTS / "test_sysupgrade_env_flip_mirror.py")],
    ]
    for command in commands:
        result = subprocess.run(command, env=env, check=False)
        if result.returncode:
            return result.returncode
    print("BOOT_RECOVERY_ADMISSION_BLOCKING_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Source-contract gate: the sysupgrade rescue-env migration table is the
toolbox ladder table is the stock receipt (RESCUE-PHASE-1, 2026-11-05).

The ladder-bearing texts now live in THREE places that must never drift:

* ``dcent_toolbox/core/uboot_env.py`` — the authoring law + the pure
  migration function (host-side: first installs, env rebuilds);
* ``sysupgrade`` (zynq rootfs overlay) — the device-side rescue-env
  migration at OTA time, implemented in POSIX shell against the same
  exact-match splice table;
* the held stock receipts (vendor-inputs, read-only) — the am2 .139
  saved env and the am1 2016.03 default env, byte-pinned by
  ``tests/test_uboot_ladder_law.py`` (toolbox) on checkouts that carry
  the evidence tree.

This suite extracts the sysupgrade shell constants region and evaluates it
in a sandboxed ``bash`` (assignments only — the region is safety-scanned
for command substitution before evaluation), then asserts every legacy and
migrated text equals its toolbox counterpart. If someone edits one table
and not the other, this gate refuses.

Unprivileged by construction: pure source parsing, no devices, no root.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
# scripts -> dcentos -> projects -> repo root
REPO_ROOT = SCRIPTS.parents[2]
TOOLBOX_SOURCE = REPO_ROOT / "projects/dcent-toolbox/src"
if str(TOOLBOX_SOURCE) not in sys.path:
    sys.path.insert(0, str(TOOLBOX_SOURCE))

from dcent_toolbox.core.uboot_env import (
    AM2_VENDOR_NANDBOOT_RECEIPT,
    AUTO_RECOVERY_SCRIPT,
    BRAIINS_MTDPARTS,
    FIRMWARE_SELECT_SCRIPT,
    LADDER_CALL,
    LEGACY_AM2_VENDOR_NANDBOOT,
    LEGACY_LADDER_MINIMAL_NAND_BOOT,
    LEGACY_MINIMAL_BOOTARGS,
    LEGACY_MINIMAL_NAND_BOOT,
    LEGACY_S9_VENDOR_NANDBOOT,
    LEGACY_TRANSITION_NANDBOOT,
    LEGACY_TRANSITION_SET_BOOTARGS,
    MINIMAL_NAND_BOOT,
    S9_FIRST_INSTALL_RECOVERY,
    S9_VENDOR_NANDBOOT_RECEIPT,
    TRANSITION_NANDBOOT,
    ladder_bootargs_guard,
)

SYSUPGRADE = (
    REPO_ROOT
    / "DCENT_OS_Antminer/br2_external_dcentos/board/zynq/rootfs-overlay/usr/sbin/sysupgrade"
)

REGION_START = "_LADDER_AUTO_RECOVERY="
REGION_END = "_LADDER_TABLE_END=1"


def extract_shell_table(text: str) -> str:
    start = text.index(REGION_START)
    end = text.index(REGION_END, start)
    region = text[start:end]
    # Safety: the sandbox only ever evaluates assignments, comments and
    # blank lines. Anything else — command substitution, backticks, a
    # stray command — refuses here rather than reaching bash.
    for line in region.splitlines():
        stripped = line.strip()
        if (
            not stripped
            or stripped.startswith("#")
            or re.match(r"^_?[A-Z0-9_]+=", stripped)
        ):
            continue
        raise AssertionError(f"non-assignment line in shell table region: {line!r}")
    for forbidden in ("$(", "`"):
        assert forbidden not in region, f"forbidden shell token {forbidden!r} in region"
    return region


def evaluate_shell_table(region: str) -> dict[str, str]:
    names = [
        "_LADDER_AUTO_RECOVERY",
        "_LADDER_FIRMWARE_SELECT",
        "_LADDER_PREFIX",
        "_LEGACY_TRANSITION_NANDBOOT",
        "_MIG_TRANSITION_NANDBOOT",
        "_LEGACY_AM2_VENDOR_NANDBOOT",
        "_MIG_AM2_VENDOR_NANDBOOT",
        "_LEGACY_S9_VENDOR_NANDBOOT",
        "_MIG_S9_VENDOR_NANDBOOT",
        "_LEGACY_MINIMAL_NAND_BOOT",
        "_LEGACY_LADDER_MINIMAL_NAND_BOOT",
        "_MIG_MINIMAL_NAND_BOOT",
        "_MINIMAL_MTDPARTS",
        "_MINIMAL_MTDIDS",
        "_MINIMAL_RECOVERY",
        "_LEGACY_MINIMAL_BOOTARGS",
        "_MIG_MINIMAL_BOOTARGS",
        "_LEGACY_TRANSITION_SET_BOOTARGS",
        "_MIG_TRANSITION_SET_BOOTARGS",
    ]
    emit = "\n".join(
        f'printf \'%s\\0%s\\n\' "{name}" "${name}"' for name in names
    )
    proc = subprocess.run(
        ["bash", "-c", f"set -eu\n{region}\n{emit}"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"shell table evaluation failed: {proc.stderr}"
    table: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        name, sep, value = line.partition("\0")
        if sep:
            table[name] = value
    missing = [n for n in names if n not in table]
    assert not missing, f"shell table did not emit: {missing}"
    return table


def main() -> int:
    text = SYSUPGRADE.read_text(encoding="utf-8")
    table = evaluate_shell_table(extract_shell_table(text))

    expected = {
        "_LADDER_AUTO_RECOVERY": AUTO_RECOVERY_SCRIPT,
        "_LADDER_FIRMWARE_SELECT": FIRMWARE_SELECT_SCRIPT,
        "_LADDER_PREFIX": f"{LADDER_CALL} && ",
        "_LEGACY_TRANSITION_NANDBOOT": LEGACY_TRANSITION_NANDBOOT,
        "_MIG_TRANSITION_NANDBOOT": TRANSITION_NANDBOOT,
        "_LEGACY_AM2_VENDOR_NANDBOOT": LEGACY_AM2_VENDOR_NANDBOOT,
        # The am2 vendor cure IS the .139 receipt nandboot, byte-for-byte.
        "_MIG_AM2_VENDOR_NANDBOOT": AM2_VENDOR_NANDBOOT_RECEIPT,
        "_LEGACY_S9_VENDOR_NANDBOOT": LEGACY_S9_VENDOR_NANDBOOT,
        "_MIG_S9_VENDOR_NANDBOOT": S9_VENDOR_NANDBOOT_RECEIPT,
        "_LEGACY_MINIMAL_NAND_BOOT": LEGACY_MINIMAL_NAND_BOOT,
        "_LEGACY_LADDER_MINIMAL_NAND_BOOT": LEGACY_LADDER_MINIMAL_NAND_BOOT,
        "_MIG_MINIMAL_NAND_BOOT": MINIMAL_NAND_BOOT,
        "_MINIMAL_MTDPARTS": BRAIINS_MTDPARTS,
        "_MINIMAL_MTDIDS": "nand0=pl35x-nand",
        "_MINIMAL_RECOVERY": S9_FIRST_INSTALL_RECOVERY,
        "_LEGACY_MINIMAL_BOOTARGS": LEGACY_MINIMAL_BOOTARGS,
        "_MIG_MINIMAL_BOOTARGS": ladder_bootargs_guard(LEGACY_MINIMAL_BOOTARGS),
        "_LEGACY_TRANSITION_SET_BOOTARGS": LEGACY_TRANSITION_SET_BOOTARGS,
        "_MIG_TRANSITION_SET_BOOTARGS": (
            f"setenv bootargs {ladder_bootargs_guard(LEGACY_TRANSITION_SET_BOOTARGS.removeprefix('setenv bootargs '))}"
        ),
    }
    drift = {
        name: (table[name], want)
        for name, want in expected.items()
        if table[name] != want
    }
    assert not drift, (
        "sysupgrade migration table drifted from the toolbox ladder table: "
        f"{sorted(drift)} — the device-side splice and the host-side "
        "migration must carry identical texts"
    )

    # The offline nandsim harness seeds the SAME pre-law ladderless env (the
    # at-risk fleet unit) and restores it after the refusal probe — pin both
    # sites to the toolbox legacy text so the fixture cannot drift from the
    # migration table it exercises.
    harness = (
        REPO_ROOT / "DCENT_OS_Antminer/scripts/sysupgrade_offline_nandsim_harness.sh"
    ).read_text(encoding="utf-8")
    legacy_seed_line = f"nand_boot={LEGACY_MINIMAL_NAND_BOOT}\n"
    assert harness.count(legacy_seed_line) == 2, (
        "harness pre-law seed/restore lines must carry the exact toolbox "
        "LEGACY_MINIMAL_NAND_BOOT text (found "
        f"{harness.count(legacy_seed_line)} of 2)"
    )

    print("PASS: sysupgrade rescue-env migration table == toolbox ladder table")
    return 0


if __name__ == "__main__":
    sys.exit(main())

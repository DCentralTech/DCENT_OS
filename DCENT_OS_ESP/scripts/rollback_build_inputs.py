#!/usr/bin/env python3
"""WP-28 single-build ESP-IDF rollback input resolver for offline packagers.

Reconciled with `scripts/resolve_package_inputs.py`. Enforces that BOTH
`package-firmware.sh` and `package-firmware.ps1`:
  1. Resolve `bootloader.bin`, `partition-table.bin`, `ota_data_initial.bin`,
     and the generated `sdkconfig` from ONE unambiguous `esp-idf-sys-*` build
     directory under `TARGET_DIR/build/`.
  2. Refuse missing, disabled, unset, contradictory, or sibling-build
     `sdkconfig` files before `elf2image` or `merge_bin` runs.
  3. Require exact `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y` in that build's
     generated `sdkconfig`.
  4. Optionally enforce the B7 same-build producer record when `--producer` is
     supplied.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

if __name__ == "__main__" and sys.flags.isolated:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from resolve_package_inputs import IDF_PRODUCTS, resolve as resolve_b7_root

ROLLBACK_ENABLED_LINE = "CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y"
ROLLBACK_DISABLED_LINES = (
    "# CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE is not set",
    "CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=n",
)


class RollbackInputError(ValueError):
    """Build directory failed WP-28 rollback / single-build provenance checks."""


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _locate_matching_sdkconfig(build_root: Path) -> Path:
    """Locate the generated `sdkconfig` belonging strictly to `build_root`."""
    candidates = [
        p
        for p in (build_root / "sdkconfig", build_root.parent / "sdkconfig")
        if p.is_file()
    ]
    if not candidates:
        raise RollbackInputError(
            f"generated sdkconfig missing for IDF build root {build_root} "
            "(expected out/build/sdkconfig or out/sdkconfig); refusing unverified bootloader"
        )
    if len(candidates) > 1:
        # Both exist: they must agree byte-for-byte, otherwise refuse ambiguity.
        if candidates[0].read_bytes() != candidates[1].read_bytes():
            raise RollbackInputError(
                f"contradictory generated sdkconfig files under {build_root.parent}"
            )
    sdkconfig = candidates[0].resolve()
    if not sdkconfig.is_relative_to(build_root.parent.resolve()):
        raise RollbackInputError(f"sdkconfig escapes its IDF build directory: {sdkconfig}")
    return sdkconfig


def verify_sdkconfig_rollback(sdkconfig: Path) -> str:
    """Require exact CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y with no contradiction."""
    text = sdkconfig.read_text(encoding="utf-8", errors="replace")
    lines = [line.strip() for line in text.splitlines()]
    has_enabled = any(line == ROLLBACK_ENABLED_LINE for line in lines)
    has_disabled = any(line in ROLLBACK_DISABLED_LINES for line in lines)
    if has_enabled and has_disabled:
        raise RollbackInputError(
            f"{sdkconfig}: contradictory CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE entries"
        )
    if not has_enabled:
        raise RollbackInputError(
            f"{sdkconfig}: missing required {ROLLBACK_ENABLED_LINE} "
            "(bootloader A/B OTA rollback is not enabled)"
        )
    return _sha256_file(sdkconfig)


def resolve_rollback_build_inputs(
    target_dir: Path,
    elf_path: Path | None = None,
    partitions_csv: Path | None = None,
    board_target: str | None = None,
    producer: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Resolve and verify all IDF build inputs from one unambiguous build dir."""
    directory = Path(target_dir).resolve(strict=True)
    sys_dirs = sorted(p for p in directory.glob("build/esp-idf-sys-*") if p.is_dir())
    complete_roots = [
        d / "out" / "build"
        for d in sys_dirs
        if all((d / "out" / "build" / rel).is_file() for rel in IDF_PRODUCTS.values())
    ]

    if producer is not None:
        if elf_path is None or partitions_csv is None or not board_target:
            raise RollbackInputError(
                "--producer requires --elf, --partitions-csv, and --board-target"
            )
        try:
            build_root = resolve_b7_root(
                directory, elf_path, partitions_csv, board_target, producer
            )
        except ValueError as exc:
            raise RollbackInputError(str(exc)) from exc
    else:
        if len(sys_dirs) > 1 and len(complete_roots) != 1:
            raise RollbackInputError(
                f"ambiguous IDF build directories under {directory / 'build'}: "
                f"found {len(sys_dirs)} esp-idf-sys-* directories"
            )
        if len(sys_dirs) > 1:
            raise RollbackInputError(
                f"ambiguous IDF build directories under {directory / 'build'}: "
                f"found {len(sys_dirs)} esp-idf-sys-* directories (clean stale builds before packaging)"
            )
        if len(complete_roots) != 1:
            raise RollbackInputError(
                f"expected exactly one complete IDF build directory under {directory / 'build'} "
                f"(found {len(complete_roots)})"
            )
        build_root = complete_roots[0]

    build_root_resolved = build_root.resolve()
    products: dict[str, Path] = {}
    for key, rel in IDF_PRODUCTS.items():
        path = (build_root / rel).resolve()
        if not path.is_file() or not path.is_relative_to(build_root_resolved):
            raise RollbackInputError(f"IDF artifact {key} missing or outside {build_root}")
        products[key] = path

    sdkconfig = _locate_matching_sdkconfig(build_root)
    sdkconfig_sha256 = verify_sdkconfig_rollback(sdkconfig)

    return {
        "build_root": str(build_root_resolved),
        "bootloader": str(products["bootloader"]),
        "partition_table": str(products["partition-table"]),
        "ota_data": str(products["ota-data-initial"]),
        "sdkconfig": str(sdkconfig),
        "sdkconfig_sha256": sdkconfig_sha256,
        "bootloader_sha256": _sha256_file(products["bootloader"]),
        "partition_table_sha256": _sha256_file(products["partition-table"]),
        "ota_data_sha256": _sha256_file(products["ota-data-initial"]),
        "bootloader_rollback_enabled": True,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target_dir", type=Path)
    parser.add_argument("--elf", type=Path, default=None)
    parser.add_argument("--partitions-csv", type=Path, default=None)
    parser.add_argument("--board-target", default=None)
    parser.add_argument("--producer", type=Path, default=None)
    parser.add_argument(
        "--field",
        choices=(
            "build_root",
            "bootloader",
            "partition_table",
            "ota_data",
            "sdkconfig",
            "sdkconfig_sha256",
            "bootloader_sha256",
            "bootloader_rollback_enabled",
        ),
        default=None,
    )
    args = parser.parse_args(argv)
    try:
        producer = (
            json.loads(args.producer.read_text(encoding="utf-8"))
            if args.producer is not None
            else None
        )
        result = resolve_rollback_build_inputs(
            args.target_dir,
            elf_path=args.elf,
            partitions_csv=args.partitions_csv,
            board_target=args.board_target,
            producer=producer,
        )
        if args.field:
            val = result[args.field]
            print(str(val).lower() if isinstance(val, bool) else val)
        else:
            print(json.dumps(result, sort_keys=True))
        return 0
    except (RollbackInputError, OSError, json.JSONDecodeError) as exc:
        print(f"rollback build input error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Validate CV1835 parasitic overlay rail assets, manifests, archives, and
fail-closed admission status without modifying SHA-256-pinned producer files.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[3]
sys.path.insert(0, str(REPO_ROOT / "projects" / "dcent-toolbox" / "src"))

from dcent_toolbox.core.cv1835_overlay_rail import (  # noqa: E402
    build_selector_admission_matrix,
    validate_bm1362_write_stream,
    validate_defaults_toml,
    validate_entry_script,
    validate_manifest_bytes,
    validate_overlay_archive,
    validate_p3_overlay_manifest,
)


def cmd_check_assets(_args: argparse.Namespace) -> dict:
    defaults_path = HERE / "defaults.toml"
    entry_path = HERE / "entry"
    loader_path = REPO_ROOT / "docs" / "dev" / "2026-12-02-track-b5-cv1835" / "loader-evidence.json"

    defaults = validate_defaults_toml(defaults_path.read_bytes())
    validate_entry_script(entry_path.read_bytes())
    matrix = build_selector_admission_matrix(loader_path if loader_path.is_file() else None)
    return {
        "assets_valid": True,
        "defaults_contract": defaults,
        "entry_valid": True,
        "admission_matrix": matrix,
    }


def cmd_check_manifest(args: argparse.Namespace) -> dict:
    return validate_manifest_bytes(args.manifest.read_bytes())


def cmd_check_archive(args: argparse.Namespace) -> dict:
    return validate_overlay_archive(args.archive.read_bytes())


def cmd_check_a6(args: argparse.Namespace) -> dict:
    frames = [
        line.strip()
        for line in args.frames.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    result = validate_bm1362_write_stream(frames)
    return {
        "frames_checked": result.frames_checked,
        "writes_0x2c": result.writes_0x2c,
        "writes_0x34": result.writes_0x34,
        "passed": result.passed,
    }


def cmd_check_p3_overlay(args: argparse.Namespace) -> dict:
    return validate_p3_overlay_manifest(args.manifest.read_bytes())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_assets = sub.add_parser("check-assets", help="Validate packaged defaults.toml, entry, and admission matrix")
    p_assets.set_defaults(func=cmd_check_assets)

    p_manifest = sub.add_parser("check-manifest", help="Validate a dcentos-cv-service/v1 manifest JSON")
    p_manifest.add_argument("manifest", type=Path)
    p_manifest.set_defaults(func=cmd_check_manifest)

    p_archive = sub.add_parser("check-archive", help="Validate a parasitic CV overlay USTAR archive")
    p_archive.add_argument("archive", type=Path)
    p_archive.set_defaults(func=cmd_check_archive)

    p_a6 = sub.add_parser("check-a6", help="Audit a BM1362 UART write frame list for 0x2C / 0x34 violations")
    p_a6.add_argument("frames", type=Path)
    p_a6.set_defaults(func=cmd_check_a6)

    p_p3 = sub.add_parser("check-p3-overlay", help="Validate a Layer B reversible p3 (minerfs) overlay manifest")
    p_p3.add_argument("manifest", type=Path)
    p_p3.set_defaults(func=cmd_check_p3_overlay)

    args = parser.parse_args(argv)
    try:
        report = args.func(args)
    except (OSError, ValueError) as err:
        print(json.dumps({"ok": False, "error": str(err)}, sort_keys=True), file=sys.stderr)
        return 1
    print(json.dumps({"ok": True, **report}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

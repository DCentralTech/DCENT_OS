#!/usr/bin/env python3
"""Prepare exact current S19j SD boot inputs; preserve every prior output.

Reads retained source files only. The old donor root is never copied. This
host transform does not sign, mount, touch a device or qualify a physical unit.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

import extract_am2_s17_kernel as donor
import prepare_am2_s19j_sd_boot as capture
from native_zynq_sd import s19j_boot


def prepare(card: Path, source_fit: Path, source_fabric: Path, output: Path) -> dict:
    if output.exists() or output.is_symlink() or not output.parent.is_dir() or output.parent.is_symlink():
        raise ValueError("new boot workspace in a direct existing parent required")
    card_bytes = capture.read_source(card, donor.MAX_DONOR_BYTES)
    if (len(card_bytes), hashlib.sha256(card_bytes).hexdigest()) != (donor.DONOR_SIZE, donor.DONOR_SHA256):
        raise ValueError("exact held split-chain AM2 source card required")
    files = donor._fat16_files(card_bytes)
    fit = capture.read_source(source_fit, s19j_boot.SOURCE_FIT_PIN[0])
    fabric_bytes = capture.read_source(source_fabric, capture.PADDED_SIZE)
    boot = s19j_boot.compose(files["BOOT.BIN"], files["U-BOOT.IMG"], fit, fabric_bytes)
    _, normalization = capture.normalize(fabric_bytes)
    receipt = {
        "schema": "dcentos.am2-s19j-native-sd-boot-inputs.v1",
        "board_target": "am2-s19j", "scope": "exact-held-input-composition-only",
        "physical_qualification": "pending", "nand_mutation_authorized": False,
        "sources": {"split_boot_card": {"bytes": len(card_bytes), "sha256": hashlib.sha256(card_bytes).hexdigest()},
                    "x19_kernel_fit": {"bytes": len(fit), "sha256": hashlib.sha256(fit).hexdigest()}},
        "fabric_normalization": normalization,
        "artifacts": {name: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()} for name, raw in boot.items()},
    }
    output.mkdir(mode=0o700)
    for name, raw in boot.items():
        with (output / name).open("xb") as handle:
            handle.write(raw)
    with (output / "boot-inputs.json").open("x", encoding="utf-8") as handle:
        json.dump(receipt, handle, indent=2, sort_keys=True)
        handle.write("\n")
    return receipt


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--card", type=Path, required=True)
    parser.add_argument("--kernel-fit", type=Path, required=True)
    parser.add_argument("--fabric", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(prepare(args.card, args.kernel_fit, args.fabric, args.output), sort_keys=True))
    except (OSError, ValueError) as error:
        parser.exit(1, f"ERROR: {error}\n")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Export the boot-rail atlas (control_board_desc.rs) as JSON (wave 13).

Campaign:  (BOOTLOADER-ATLAS lane,
INSTALL SUPREMACY wave). The Rust ``BootRailDesc`` table in
``dcentrald-common/src/control_board_desc.rs`` is the single source of
truth for every boot/install authority cell per control board. This
exporter is the single generation point for its machine-readable twins:

  * `` (canonical
    narrative copy), and
  * ``../dcent-toolbox/src/dcent_toolbox/data/boot_rail_atlas.json``
    (the copy the Homer wizard / homer-omniboard lane consumes — the
    toolbox ships to PyPI as a standalone package and must not import the
    firmware repo at runtime).

The exporter PARSES the Rust source (same pattern as
``release_train.load_admissions`` over ``board_desc.rs``): no install fact
is ever re-typed here. It also joins the board-atlas ``serves`` mapping
(parsed from the same file) so each row carries the skus it routes, and
cross-checks every rail bit against the generated toolbox install-route
catalog so the rail taxonomy can never drift from the published routes.

Run from anywhere (paths resolve via ``__file__``):

    python3 export_boot_rail_atlas.py            # write both copies
    python3 export_boot_rail_atlas.py --check    # verify no drift

Unknown cells are exported verbatim (``unevidenced`` / empty lists) —
UNKNOWN is bankable; the exporter never guesses a value the Rust table
does not carry.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import subprocess
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DCENTOS_DIR = os.path.dirname(SCRIPT_DIR)          # DCENT_OS_Antminer
PROJECTS_DIR = os.path.dirname(DCENTOS_DIR)        # projects/
REPO_ROOT = os.path.dirname(PROJECTS_DIR)          # workspace root
SOURCE_RELPATH = os.path.join(
    "dcentrald", "dcentrald-common", "src", "control_board_desc.rs"
)
SOURCE_PATH = os.path.join(DCENTOS_DIR, SOURCE_RELPATH)

SCHEMA_VERSION = 1
ATLAS_JSON_RELPATH = os.path.join(
    "docs", "dev", "2026-10-15-bootloader-atlas", "atlas.json"
)
TOOLBOX_JSON_RELPATH = os.path.join(
    "projects", "dcent-toolbox", "src", "dcent_toolbox", "data",
    "boot_rail_atlas.json",
)

RAIL_TOKENS = {
    "SD_MEDIA": "sd-media",
    "SYSUPGRADE": "sysupgrade",
    "CAPSULE": "capsule",
    "FLASHER": "flasher",
    "VENDOR_WEB_UI": "vendor-web-ui",
    "USB_AUTOSCRIPT": "usb-autoscript",
}

TIER_TOKENS = {
    "T0Public": "T0-public",
    "T1Corpus": "T1-corpus",
    "T2Held": "T2-held",
    "T3Emulated": "T3-emulated",
    "T4Witnessed": "T4-witnessed",
}

MEDIUM_TOKENS = {
    "SdCard": "sd-card",
    "Nand": "nand",
    "Emmc": "emmc",
    "SpiNor": "spi-nor",
    "Unevidenced": "unevidenced",
}

SELECTION_TOKENS = {
    "Jumper": "jumper",
    "Automatic": "automatic",
    "BoardStrap": "board-strap",
    "VendorSdcBurn": "vendor-sdc-burn",
    "UBootGpio": "uboot-gpio",
    "InsertAndReset": "insert-and-reset",
    "Unevidenced": "unevidenced",
}

RECOVERY_TOKENS = {
    "UartConsole": "uart-console",
    "SdRecoveryMedia": "sd-recovery-media",
    "RecoveryButton": "recovery-button",
    "FactoryKernelFallback": "factory-kernel-fallback",
    "VendorSdcBurn": "vendor-sdc-burn",
    "UsbAutoscriptRestore": "usb-autoscript-restore",
    "EmmcDirectWrite": "emmc-direct-write",
    "BootEnvRecovery": "boot-env-recovery",
    "Unevidenced": "unevidenced",
}

PARTITION_TOKENS = {
    "NandMtdTenSlotAbS9": "nand-mtd-10-slot-ab-s9",
    "NandMtdDualUbiAm2": "nand-mtd-dual-ubi-am2",
    "NandMtdTwelveBb": "nand-mtd-12-bb",
    "EmmcGptSevenCv": "emmc-gpt-7-cv",
    "NandMtdAmlAndroidAml42": "nand-mtd-aml-android-aml42",
    "NandMtdAmlStandard": "nand-mtd-aml-standard",
    "NandMtdRamdiskC43": "nand-mtd-ramdisk-c43",
    "NandMtdBl1Bl2VectorBm1880": "nand-mtd-bl1-bl2-vector-bm1880",
    "EmmcGptStm32Mp15Bcb": "emmc-gpt-stm32mp15-bcb",
    "Unevidenced": "unevidenced",
}

# Route-catalog rail anchor: each rail bit requires at least one served sku
# with a published route of the mapped kind. FLASHER is anchored to the Rust
# install_channels TOOLBOX_FLASH bit instead (C1 authority), VENDOR_WEB_UI
# to the web_packages artifacts (both parsed from the same source file).
# CAPSULE additionally anchors to a NAMED capsule builder in the row's
# Rust-side evidence citation (e.g. build_s9_release_capsule) — builder
# existence is curated in the Rust table, not derivable from the catalog.
ROUTE_KIND_FOR_RAIL = {
    "sd-media": {"sd_trial_boot_only", "first_install_and_self_update"},
    "sysupgrade": {"self_update_only", "first_install_and_self_update"},
    "capsule": {"operator_staged", "first_install_and_self_update"},
    # G-017 install rail: DCENT aml_autoscript USB media is operator-staged or
    # promoted first-install media.
    "usb-autoscript": {"operator_staged", "first_install_and_self_update"},
}


def _unescape(rust_string: str) -> str:
    """Collapse Rust line-continuation string literals and escapes."""
    text = rust_string.replace("\\\n", "").replace('\\"', '"')
    return re.sub(r"\s+", " ", text).strip()


def _source_git_head() -> str:
    for rel in (SOURCE_RELPATH,):
        try:
            completed = subprocess.run(
                ["git", "log", "-1", "--format=%H", "--", rel],
                cwd=DCENTOS_DIR, capture_output=True, text=True, check=True,
            )
            head = completed.stdout.strip()
            if head:
                return head
        except (OSError, subprocess.CalledProcessError):
            continue
    return "unknown"


def _split_blocks(text: str) -> list[str]:
    """Extract each table-row ``BootRailDesc { ... }`` literal body
    (brace-depth walk). Only literals whose type name is preceded by ``[``
    or ``,`` are rows — this skips the ``pub struct`` definition and the
    ``impl BootRailDesc {`` block (whose body would otherwise swallow the
    whole static table)."""
    blocks: list[str] = []
    for match in re.finditer(r"BootRailDesc\s*\{", text):
        back = match.start() - 1
        while back >= 0 and text[back].isspace():
            back -= 1
        if back < 0 or text[back] not in "[,":
            continue
        depth = 1
        cursor = match.end()
        while depth and cursor < len(text):
            char = text[cursor]
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
            cursor += 1
        blocks.append(text[match.end() : cursor - 1])
    return blocks


def parse_boot_rails(source: str) -> list[dict]:
    rows: list[dict] = []
    for body in _split_blocks(source):
        board = re.search(r'board:\s*"([^"]+)"', body)
        if not board:
            continue  # the `static` declaration itself / non-row literal
        row: dict = {"board_id": board.group(1)}

        numbers = re.search(r"board_numbers:\s*&\[(.*?)\]", body, re.S)
        row["board_numbers"] = (
            re.findall(r'"([^"]+)"', numbers.group(1)) if numbers else []
        )

        order: list[dict] = []
        order_match = re.search(r"boot_order:\s*&\[(.*?)\],", body, re.S)
        if order_match:
            for medium, selection in re.findall(
                r"BootMediumKind::(\w+),\s*BootSelection::(\w+)",
                order_match.group(1),
            ):
                order.append(
                    {
                        "medium": MEDIUM_TOKENS[medium],
                        "selection": SELECTION_TOKENS[selection],
                    }
                )
        row["boot_order"] = order

        recovery: list[dict] = []
        recovery_match = re.search(r"recovery:\s*&\[(.*?)\n\s*\)?\],", body, re.S)
        if recovery_match:
            for kind, note in re.findall(
                r'RecoveryKind::(\w+),\s*\n?\s*"((?:[^"\\]|\\.)*)"',
                recovery_match.group(1),
                re.S,
            ):
                recovery.append(
                    {"kind": RECOVERY_TOKENS[kind], "note": _unescape(note)}
                )
        row["recovery"] = recovery

        partitions = re.search(r"partitions:\s*PartitionLayout::(\w+)", body)
        row["partitions"] = (
            PARTITION_TOKENS[partitions.group(1)] if partitions else "unevidenced"
        )

        rails_field = re.search(r"rails:\s*(InstallRails[^,\n]*(?:\s*\n\s*\.union\(InstallRails::\w+\))*)", body)
        rails: list[str] = []
        if rails_field:
            rails = [
                RAIL_TOKENS[token]
                for token in re.findall(r"InstallRails::(\w+)", rails_field.group(1))
                if token in RAIL_TOKENS
            ]
        row["install_rails"] = rails

        tier = re.search(r"evidence_tier:\s*EvidenceTier::(\w+)", body)
        row["evidence_tier"] = TIER_TOKENS[tier.group(1)] if tier else "T0-public"

        evidence = re.search(
            r'evidence:\s*"((?:[^"\\]|\\.)*)"', body, re.S
        )
        row["evidence"] = _unescape(evidence.group(1)) if evidence else ""
        rows.append(row)
    return rows


def parse_board_atlas_serves(source: str) -> dict[str, list[str]]:
    """board-id -> serves[] from the ControlBoardDesc constructors."""
    serves: dict[str, list[str]] = {}
    for match in re.finditer(
        r"pub const fn (\w+)\(\) -> Self \{", source
    ):
        start = match.start()
        chunk = source[start : start + 4000]
        board_id = re.search(r'id:\s*"([^"]+)"', chunk)
        if not board_id or not re.search(r"serves:\s*&\[", chunk):
            continue
        block = chunk[chunk.index("serves:") :]
        block = block[: block.index("]")] if "]" in block else block
        serves[board_id.group(1)] = re.findall(r'"([^"]+)"', block)
    return serves


def _route_catalog_index() -> dict[str, set[str]]:
    """board_target -> {install_route, ...} from the generated catalog."""
    path = os.path.join(
        PROJECTS_DIR, "dcent-toolbox", "src", "dcent_toolbox", "data",
        "install_route_catalog.json",
    )
    with open(path, "r", encoding="utf-8") as handle:
        catalog = json.load(handle)
    index: dict[str, set[str]] = {}
    for route in catalog["routes"]:
        index.setdefault(route["board_target"], set()).add(route["install_route"])
        index.setdefault(route["canonical_board_target"], set()).add(
            route["install_route"]
        )
    return index


def cross_check_rails(rows: list[dict], serves: dict[str, list[str]]) -> None:
    """Every route-anchored rail bit must map to a published route for at
    least one served sku, or (capsule only) to a named builder in the
    Rust-side evidence citation. FLASHER/VENDOR_WEB_UI anchor in Rust
    instead — checked by the Rust tests. Raises on drift."""
    routes = _route_catalog_index()
    problems: list[str] = []
    for row in rows:
        skus = serves.get(row["board_id"], [])
        for rail in row["install_rails"]:
            required = ROUTE_KIND_FOR_RAIL.get(rail)
            if not required:
                continue
            if rail == "capsule" and re.search(
                r"build_\w*capsule\w*", row["evidence"], re.I
            ):
                continue  # named builder in the curated evidence citation
            if not any(routes.get(sku, set()) & required for sku in skus):
                problems.append(
                    f"{row['board_id']} claims rail '{rail}' but no served sku "
                    f"({skus}) has a published route of {sorted(required)} "
                    "and the evidence names no capsule builder"
                )
    if problems:
        raise SystemExit(
            "rail/catalog cross-check FAILED:\n  " + "\n  ".join(problems)
        )


def build_atlas() -> dict:
    with open(SOURCE_PATH, "r", encoding="utf-8") as handle:
        source = handle.read()
    rows = parse_boot_rails(source)
    serves = parse_board_atlas_serves(source)
    cross_check_rails(rows, serves)
    for row in rows:
        row["serves"] = serves.get(row["board_id"], [])
    return {
        "schema_version": SCHEMA_VERSION,
        "source": f"DCENT_OS_Antminer/{SOURCE_RELPATH}",
        "generated_utc": dt.datetime.now(dt.timezone.utc).isoformat(
            timespec="seconds"
        ),
        "generated_from_git_head": _source_git_head(),
        "rail_taxonomy": {
            "sd-media": "generated SD boot/trial media for a served sku "
            "(published sd_trial route or proven SD fleet image)",
            "sysupgrade": "A/B slot sysupgrade rail (self_update or "
            "first_install_and_self_update route, or proven live persistent flash)",
            "capsule": "signed operator-staged capsule (operator_staged route "
            "or reviewed capsule builder)",
            "flasher": "DCENT_Toolbox staged flash (anchored to the board "
            "TOOLBOX_FLASH install channel; per-sku authority stays in "
            "board_desc first_install_supported)",
            "vendor-web-ui": "web-uploadable unlock/enabler packages on the "
            "stock vendor upgrade channel (DCENT_OS_Antminer/web_packages)",
            "usb-autoscript": "DCENT-authored aml_autoscript USB install "
            "media riding the on-board vendor U-Boot (window-writer law, "
            "authored tier; NOT the usb-autoscript-restore recovery rail "
            "and NOT the ROM sdc-burn OTP wall — dcent aml-autoscript-"
            "install, GAP-TABLE Part 2.11)",
        },
        "boards": rows,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify the existing files match a fresh export; exit 1 on drift",
    )
    args = parser.parse_args(argv)

    atlas = build_atlas()
    payload = json.dumps(atlas, indent=2, sort_keys=True) + "\n"

    def _stable(text: str) -> str:
        doc = json.loads(text)
        doc.pop("generated_utc", None)
        doc.pop("generated_from_git_head", None)
        return json.dumps(doc, indent=2, sort_keys=True)

    outputs = [
        os.path.join(REPO_ROOT, ATLAS_JSON_RELPATH),
        os.path.join(REPO_ROOT, TOOLBOX_JSON_RELPATH),
    ]
    if args.check:
        drifted = []
        for path in outputs:
            try:
                with open(path, "r", encoding="utf-8") as handle:
                    current = handle.read()
            except OSError:
                drifted.append(path)
                continue
            try:
                if _stable(current) != _stable(payload):
                    drifted.append(path)
            except json.JSONDecodeError:
                drifted.append(path)
        if drifted:
            print(
                "DRIFT: " + "; ".join(drifted)
                + " — regenerate with export_boot_rail_atlas.py",
                file=sys.stderr,
            )
            return 1
        print(
            f"OK: boot-rail atlas matches {SOURCE_RELPATH} "
            f"({len(atlas['boards'])} boards)"
        )
        return 0

    for path in outputs:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(payload)
        print(f"wrote {path} ({len(atlas['boards'])} boards)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

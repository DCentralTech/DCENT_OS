#!/usr/bin/env python3
"""Export the control-board atlas for the Toolbox omniboard install wizard.

Campaign: DCENT_OS wave 13 (2026-10-15) — INSTALL SUPREMACY, HOMER-OMNIBOARD
lane. The wave-9 guided installer (`dcent install --guide`) knew model routes;
the omniboard wizard additionally answers "which control board is this, and
which install rails exist for it, honestly classified?" for EVERY admitted
target. The authority for board-class identity is the Rust control-board
atlas (``dcentrald-common/src/control_board_desc.rs``, BOARD-ATLAS lane
2026-10-13); this exporter is the single generation point for
``../dcent-toolbox/src/dcent_toolbox/data/control_board_atlas.json`` so the
Toolbox (a standalone PyPI package) never imports the firmware repo at
runtime — the same generation pattern as ``export_install_route_catalog.py``.

BOOT-RAIL SEAM (parallel lane; do not block): the bootloader-atlas lane is
building the boot-rail authority table and ``boot_rail`` descriptors may land
in ``control_board_desc.rs`` on ITS branch. This exporter therefore:

  * parses the CURRENT atlas shape only (id/soc/ram_class/boot_media/
    install_channels/serves/evidence_tier/evidence);
  * emits ``boot_rail: null`` on every row and a top-level ``seam_note``
    documenting the reservation. When the atlas lane lands its descriptors,
    extend ``_BOOT_RAIL_RE`` here to pick the new field up — the Toolbox
    consumer already accepts a populated ``boot_rail`` object verbatim and
    renders it as the board's rail authority, so no Toolbox rework is
    expected.

Run from anywhere (paths resolve via ``__file__``):

    python3 export_control_board_atlas.py            # write the toolbox copy
    python3 export_control_board_atlas.py --check    # verify no drift (CI pin)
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
DCENTOS_DIR = os.path.normpath(os.path.join(SCRIPT_DIR, ".."))
ATLAS_RELPATH = os.path.join(
    "dcentrald", "dcentrald-common", "src", "control_board_desc.rs"
)
DEFAULT_OUTPUT = os.path.normpath(
    os.path.join(
        DCENTOS_DIR,
        "..",
        "dcent-toolbox",
        "src",
        "dcent_toolbox",
        "data",
        "control_board_atlas.json",
    )
)

SCHEMA_VERSION = 1

SEAM_NOTE = (
    "boot_rail is RESERVED for the bootloader-atlas lane's boot-rail authority "
    "table (dcentrald-common control_board_desc.rs descriptors, in flight on a "
    "parallel branch as of 2026-10-15). It is null until that lane lands; "
    "install-rail classifications in the Toolbox come from the generated "
    "hardware-enablement matrix, never from this seam."
)


class AtlasExportError(RuntimeError):
    """Hard atlas-contract violation (parse or consistency)."""


_CONSTRUCTOR_RE = re.compile(
    r"pub const fn (\w+)\(\) -> Self \{\s*Self \{(.*?)\n        \}\n    \}", re.S
)
_ID_RE = re.compile(r'id:\s*"([^"]+)"')
_SOC_RE = re.compile(r'soc:\s*"([^"]+)"')
_RAM_RE = re.compile(r"ram_class:\s*RamClass::(\w+)")
_BOOT_MEDIA_RE = re.compile(r"boot_media:\s*BootMedia::(\w+)")
_CHANNELS_RE = re.compile(r"install_channels:\s*InstallChannels::(\w+)")
_UNION_RE = re.compile(r"\.union\(InstallChannels::(\w+)\)")
_SERVES_RE = re.compile(r"serves:\s*&\[(.*?)\],\s*\n\s*evidence_tier", re.S)
_SERVED_SKU_RE = re.compile(r'"([^"]+)"')
_TIER_RE = re.compile(r"evidence_tier:\s*EvidenceTier::(\w+)")
_EVIDENCE_RE = re.compile(r'evidence:\s*("(?:[^"\\]|\\.)*")', re.S)
_BOOT_RAIL_RE = re.compile(r"boot_rail:\s*([A-Za-z]+::\w+|[\"{])")

_KNOWN_RAM = {"Mb512", "Mb228To512", "Unevidenced"}
_KNOWN_BOOT_MEDIA = {
    "Nand",
    "NandWithSd",
    "Emmc",
    "EmmcWithSpiNor",
    "EmmcWithSd",
    "Unevidenced",
}
_KNOWN_CHANNELS = {"NOT_YET", "SD_SWAP", "STOCK_UI_UPGRADE", "TOOLBOX_FLASH"}
_KNOWN_TIERS = {
    "T0Public",
    "T1Corpus",
    "T2Held",
    "T3Emulated",
    "T4Witnessed",
}


def _rust_string_continuations(literal: str) -> str:
    """Join a multi-line Rust string literal's ``\\`` continuations."""
    inner = literal.strip()
    if inner.startswith('"') and inner.endswith('"'):
        inner = inner[1:-1]
    # A backslash-newline-plus-indent continuation splices the next line in
    # with NO space (Rust semantics) — the source aligns them for humans.
    return re.sub(r"\\\s*\n\s*", "", inner)


def _git_head() -> str:
    try:
        head = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=DCENTOS_DIR,
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""
    return head


def parse_control_board_atlas(source: str) -> list[dict]:
    """Extract every ControlBoardDesc constructor row, validated closed."""
    rows: list[dict] = []
    seen_ids: set[str] = set()
    for match in _CONSTRUCTOR_RE.finditer(source):
        constructor, body = match.group(1), match.group(2)
        # Seam check FIRST: a landed boot_rail descriptor must produce the
        # precise seam error, not a downstream missing-field confusion.
        if _BOOT_RAIL_RE.search(body):
            raise AtlasExportError(
                f"constructor {constructor!r} carries a boot_rail descriptor — the "
                "bootloader-atlas lane landed; extend this exporter (see SEAM_NOTE) "
                "instead of shipping rows the Toolbox cannot classify"
            )
        board_id = _ID_RE.search(body)
        soc = _SOC_RE.search(body)
        ram = _RAM_RE.search(body)
        boot_media = _BOOT_MEDIA_RE.search(body)
        channels = _CHANNELS_RE.search(body)
        serves = _SERVES_RE.search(body)
        tier = _TIER_RE.search(body)
        evidence = _EVIDENCE_RE.search(body)
        missing = [
            name
            for name, found in (
                ("id", board_id),
                ("soc", soc),
                ("ram_class", ram),
                ("boot_media", boot_media),
                ("install_channels", channels),
                ("serves", serves),
                ("evidence_tier", tier),
                ("evidence", evidence),
            )
            if not found
        ]
        if missing:
            raise AtlasExportError(
                f"constructor {constructor!r} is missing field(s): {', '.join(missing)}"
            )
        if board_id.group(1) in seen_ids:
            raise AtlasExportError(f"duplicate atlas id {board_id.group(1)!r}")
        seen_ids.add(board_id.group(1))
        if ram.group(1) not in _KNOWN_RAM:
            raise AtlasExportError(
                f"{board_id.group(1)}: unknown RamClass {ram.group(1)!r}"
            )
        if boot_media.group(1) not in _KNOWN_BOOT_MEDIA:
            raise AtlasExportError(
                f"{board_id.group(1)}: unknown BootMedia {boot_media.group(1)!r}"
            )
        if tier.group(1) not in _KNOWN_TIERS:
            raise AtlasExportError(
                f"{board_id.group(1)}: unknown EvidenceTier {tier.group(1)!r}"
            )
        channel_names = [channels.group(1)]
        channel_names.extend(_UNION_RE.findall(body))
        for name in channel_names:
            if name not in _KNOWN_CHANNELS:
                raise AtlasExportError(
                    f"{board_id.group(1)}: unknown InstallChannels {name!r}"
                )
        served = _SERVED_SKU_RE.findall(serves.group(1))
        if not served:
            raise AtlasExportError(f"{board_id.group(1)}: serves[] is empty")
        if len(served) != len(set(served)):
            raise AtlasExportError(f"{board_id.group(1)}: serves[] has duplicates")
        evidence_text = _rust_string_continuations(evidence.group(1))
        if tier.group(1).replace("T", "T", 1) not in evidence_text:
            # The atlas test pins that the tier string appears in its own
            # citation; keep that invariant through the export.
            tier_str = {
                "T0Public": "T0-public",
                "T1Corpus": "T1-corpus",
                "T2Held": "T2-held",
                "T3Emulated": "T3-emulated",
                "T4Witnessed": "T4-witnessed",
            }[tier.group(1)]
            if tier_str not in evidence_text:
                raise AtlasExportError(
                    f"{board_id.group(1)}: evidence citation does not name its own tier"
                )
        rows.append(
            {
                "id": board_id.group(1),
                "constructor": constructor,
                "soc": soc.group(1),
                "ram_class": ram.group(1),
                "boot_media": boot_media.group(1),
                "install_channels": channel_names,
                "serves": served,
                "evidence_tier": tier.group(1),
                "evidence": evidence_text,
                "boot_rail": None,
            }
        )
    if not rows:
        raise AtlasExportError("no ControlBoardDesc constructors parsed from atlas")
    return rows


def compose_document(source_path: str) -> dict:
    with open(source_path, "r", encoding="utf-8") as handle:
        source = handle.read()
    boards = parse_control_board_atlas(source)
    total_serves = sum(len(row["serves"]) for row in boards)
    return {
        "schema_version": SCHEMA_VERSION,
        "source": "DCENT_OS_Antminer/dcentrald/dcentrald-common/src/control_board_desc.rs",
        "admissions_source": "DCENT_OS_Antminer/dcentrald/dcentrald-common/src/board_desc.rs",
        "generated_from_git_head": _git_head(),
        "generated_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "seam_note": SEAM_NOTE,
        "row_count": len(boards),
        "service_entry_count": total_serves,
        "boards": boards,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        default=DEFAULT_OUTPUT,
        help="destination JSON (default: the toolbox data copy)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify the toolbox copy is up to date with the Rust source (exit 1 on drift)",
    )
    args = parser.parse_args(argv)

    source_path = os.path.join(DCENTOS_DIR, ATLAS_RELPATH)
    document = compose_document(source_path)
    rendered = json.dumps(document, indent=2, sort_keys=False, ensure_ascii=False)
    rendered += "\n"

    if args.check:
        try:
            with open(args.output, "r", encoding="utf-8") as handle:
                current = handle.read()
        except OSError:
            print(f"FAIL: {args.output} is missing — run the exporter without --check")
            return 1
        current_doc = json.loads(current)
        # Timestamps/git-head legitimately drift; compare the data payload.
        for volatile in ("generated_from_git_head", "generated_utc"):
            current_doc.pop(volatile, None)
            document.pop(volatile, None)
        if json.dumps(current_doc, sort_keys=True, ensure_ascii=False) != json.dumps(
            document, sort_keys=True, ensure_ascii=False
        ):
            print(
                f"FAIL: {args.output} drifted from {ATLAS_RELPATH} — "
                "run: python3 DCENT_OS_Antminer/scripts/export_control_board_atlas.py"
            )
            return 1
        print(f"OK: control-board atlas export is in sync ({document['row_count']} rows)")
        return 0

    os.makedirs(os.path.dirname(args.output), exist_ok=True)
    with open(args.output, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(rendered)
    print(
        f"wrote {args.output} — {document['row_count']} board rows, "
        f"{document['service_entry_count']} serves[] entries "
        f"(boot_rail seam: null — see seam_note)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Render the operator install guide from machine truth (wave-15 install-ux).

Rumor-driven install guides are how operators brick miners. This generator
renders the operator decision surface — "which image do I flash on MY miner,
and what happens next" — from four machine sources, so the guide can never
silently drift from the engineering truth:

  Source A  
            board classes, boot media + selection, recovery rails, install rails
  Source B  DCENT_OS_Antminer/dcentrald/dcentrald-common/src/control_board_desc.rs
            the 11-class control-board atlas (81 serves) — parsed with the SAME
            constructor-regex approach as export_control_board_atlas.py
  Source C  DCENT_OS_Antminer/dcentrald/dcentrald-common/src/install_evidence.rs
            the install-evidence ledger. EmulatedJourneyPartial NEVER qualifies;
            per-target status is rendered in the ledger's own readout grammar
            (CERTIFIED / STAGED banked / STAGED), never paraphrased.
  Source D  DCENT_OS_Antminer/scripts/build_sd_image.sh
            the board targets + modes the deterministic builder produces

Outputs (repo runbook convention — runbooks live FLAT in DCENT_OS_Antminer/docs/,
there is no docs/runbooks/ in this repository):

  DCENT_OS_Antminer/docs/INSTALL-GUIDE.md        (the full per-class guide)
  DCENT_OS_Antminer/docs/INSTALL-QUICKSTART.md   (one page, three big families)

Determinism: no timestamps, no host paths, no git head in the output — the
same sources always render the same bytes, which is what
``test_install_guide_sync.py`` byte-compares.

Run from anywhere (paths resolve via ``__file__``):

    python3 render_install_guide.py             # write both committed copies
    python3 render_install_guide.py --check     # verify no drift (exit 1)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DCENTOS_DIR = os.path.normpath(os.path.join(SCRIPT_DIR, ".."))
REPO_ROOT = os.path.normpath(os.path.join(DCENTOS_DIR, "..", ".."))

sys.path.insert(0, SCRIPT_DIR)
from export_control_board_atlas import (  # noqa: E402  (established parse seam)
    parse_control_board_atlas,
)

ATLAS_JSON_RELPATH = os.path.join(
    "docs", "dev", "2026-10-15-bootloader-atlas", "atlas.json"
)
CONTROL_BOARD_RELPATH = os.path.join(
    "dcentrald", "dcentrald-common", "src", "control_board_desc.rs"
)
INSTALL_EVIDENCE_RELPATH = os.path.join(
    "dcentrald", "dcentrald-common", "src", "install_evidence.rs"
)
BOARD_DESC_RELPATH = os.path.join("dcentrald", "dcentrald-common", "src", "board_desc.rs")
BUILD_SD_RELPATH = os.path.join("scripts", "build_sd_image.sh")

GUIDE_DEFAULT = os.path.normpath(
    os.path.join(DCENTOS_DIR, "docs", "INSTALL-GUIDE.md")
)
QUICKSTART_DEFAULT = os.path.normpath(
    os.path.join(DCENTOS_DIR, "docs", "INSTALL-QUICKSTART.md")
)

EXPECTED_BOARD_CLASSES = 15
EXPECTED_TOTAL_SERVES = 95  # round-5 u2l9h +1, G3 nano3s +1, WP-32 Zynq hydro +3, Wave-1 CV1835 +1 (cv1835-s19jxp)

# ---------------------------------------------------------------------------
# Source C — the install-evidence ledger (install_evidence.rs)
# ---------------------------------------------------------------------------

# Mirror of the Rust ladder (InstallEvidenceTier::rank, ascending). The parse
# below fails closed if the enum's own declaration order or the minimum
# qualifying tier ever changes without this file moving with it.
_TIER_RANK = {
    "EmulatedJourneyPartial": 0,
    "EmulatedJourney": 1,
    "WitnessedInstall": 2,
    "BenchInstall": 3,
}
_TIER_NEXT_MILESTONE = {
    # Mirror of install_support_report()'s next_milestone arms (the ledger's
    # own words for what unblocks the next rung).
    "EmulatedJourneyPartial": "complete emulated journey",
    "EmulatedJourney": "witnessed install",
    "WitnessedInstall": "bench install",
    "BenchInstall": "none — bench-hardened is the top tier",
}

_LEDGER_RE = re.compile(
    r"const LEDGER: &\[\(&str, &\[EvidenceEntry\]\)\] = &\[(.*?)\n\)\];", re.S
)
_LEDGER_ROW_RE = re.compile(r'\(\s*(?://[^\n]*\s*)*"([a-z0-9-]+)",\s*&\[', re.S)
_ENTRY_RE = re.compile(
    r"EvidenceEntry \{\s*"
    r"tier: InstallEvidenceTier::(\w+),\s*"
    r'date: "([^"]+)",\s*'
    r'artifact: "([^"]+)",\s*'
    r'note: ("(?:[^"\\]|\\.)*")',
    re.S,
)
_MIN_TIER_RE = re.compile(
    r"pub const MINIMUM_QUALIFYING_TIER: InstallEvidenceTier = "
    r"InstallEvidenceTier::(\w+)"
)
_ENUM_ORDER_RE = re.compile(
    r"pub enum InstallEvidenceTier \{(.*?)\n\}", re.S
)
_ENUM_VARIANT_RE = re.compile(r"^\s{4}(\w+),", re.M)


def _rust_string_continuations(literal: str) -> str:
    """Join a multi-line Rust string literal's ``\\`` continuations."""
    inner = literal.strip()
    if inner.startswith('"') and inner.endswith('"'):
        inner = inner[1:-1]
    return re.sub(r"\\\s*\n\s*", "", inner)


class GuideSourceError(RuntimeError):
    """Hard source-contract violation (parse or cross-source consistency)."""


def parse_install_evidence(source: str) -> dict:
    """Parse the LEDGER, the tier enum order and the minimum qualifying tier.

    Returns ``{"rows": [(sku, [entry, ...])], "minimum_tier": str}`` where each
    entry is ``{"tier", "date", "artifact", "note"}``. Fails closed on shape
    drift so a ledger edit cannot silently de-render a sku's status.
    """
    enum_block = _ENUM_ORDER_RE.search(source)
    if not enum_block:
        raise GuideSourceError("InstallEvidenceTier enum not found")
    variants = _ENUM_VARIANT_RE.findall(enum_block.group(1))
    if variants != list(_TIER_RANK):
        raise GuideSourceError(
            f"InstallEvidenceTier variant order changed: {variants} — update "
            "_TIER_RANK here in the same change (the ladder rank is load-bearing)"
        )
    min_tier = _MIN_TIER_RE.search(source)
    if not min_tier:
        raise GuideSourceError("MINIMUM_QUALIFYING_TIER not found")
    minimum = min_tier.group(1)
    if _TIER_RANK[minimum] != min(_TIER_RANK.values()) + 1:
        # The qualifying bar must sit exactly one rung above the sub-qualifying
        # bank tier — the module's own ladder law.
        raise GuideSourceError(
            f"MINIMUM_QUALIFYING_TIER={minimum} no longer sits directly above "
            "the banked partial tier; the guide's verdict grammar must move "
            "with it"
        )

    block = _LEDGER_RE.search(source)
    if not block:
        raise GuideSourceError("LEDGER block not found in install_evidence.rs")
    body = block.group(1)
    rows: list[tuple[str, list[dict]]] = []
    cursor = 0
    row_matches = list(_LEDGER_ROW_RE.finditer(body))
    if not row_matches:
        raise GuideSourceError("no ledger rows parsed")
    for index, row in enumerate(row_matches):
        sku = row.group(1)
        end = row_matches[index + 1].start() if index + 1 < len(row_matches) else len(body)
        entries = [
            {
                "tier": tier,
                "date": date,
                "artifact": artifact,
                "note": _rust_string_continuations(note),
            }
            for tier, date, artifact, note in _ENTRY_RE.findall(body[row.end():end])
        ]
        if not entries:
            raise GuideSourceError(f"ledger row {sku!r} has no EvidenceEntry entries")
        for entry in entries:
            if entry["tier"] not in _TIER_RANK:
                raise GuideSourceError(
                    f"{sku}: unknown tier {entry['tier']!r} — new ladder rung; "
                    "update _TIER_RANK + verdict grammar here"
                )
        rows.append((sku, entries))
    return {"rows": rows, "minimum_tier": minimum}


def best_tier(entries: list[dict]) -> tuple[str, str]:
    """(tier, date) of the highest-ranked entry; date = latest at that tier."""
    best = max(entries, key=lambda e: _TIER_RANK[e["tier"]])["tier"]
    date = max(e["date"] for e in entries if e["tier"] == best)
    return best, date


def ledger_readout_line(sku: str, entries: list[dict] | None, supported: bool) -> str:
    """The ledger's own line grammar (format_install_support_line mirror).

    CERTIFIED / PUBLIC-BETA [banked] / STAGED [banked] — never a paraphrase.
    """
    if entries is None:
        if supported:
            return f"{sku}: PUBLIC-BETA (needs: emulated journey or witnessed install)"
        return f"{sku}: STAGED (needs: emulated journey or witnessed install)"
    tier, date = best_tier(entries)
    qualifies = _TIER_RANK[tier] >= _TIER_RANK["EmulatedJourney"]
    if qualifies and supported:
        return f"{sku}: CERTIFIED ({tier} {date})"
    if not qualifies and supported:
        return (
            f"{sku}: PUBLIC-BETA (banked: {tier} {date}; "
            f"needs: {_TIER_NEXT_MILESTONE[tier]})"
        )
    if not qualifies and not supported:
        return (
            f"{sku}: STAGED (banked: {tier} {date}; "
            f"needs: {_TIER_NEXT_MILESTONE[tier]})"
        )
    raise GuideSourceError(
        f"{sku}: DRIFT (ledger carries qualifying evidence but the registry bit is false)"
    )


# ---------------------------------------------------------------------------
# Registry bits (board_desc.rs) — the render-side mirror of the Rust gate
# ---------------------------------------------------------------------------

_ROW_CONSTRUCTOR_RE = re.compile(
    r"pub const fn (\w+)\(\) -> Self \{\s*Self \{(.*?)\n {4,8}\}\n {0,4}\}", re.S
)
_HYDRO_HELPER_CALL_RE = re.compile(
    r'pub const fn \w+\(\) -> Self \{\s*Self::am2_zynq_hydro_promoted\(\s*"([^"]+)"', re.S
)
_BOARD_TARGET_RE = re.compile(r'board_target:\s*"([^"]+)"')
_FIRST_INSTALL_RE = re.compile(r"first_install_supported:\s*(true|false)")


def parse_first_install_bits(source: str) -> dict[str, bool]:
    """sku -> first_install_supported, parsed from board_desc.rs rows."""
    bits: dict[str, bool] = {}
    for match in _ROW_CONSTRUCTOR_RE.finditer(source):
        body = match.group(2)
        target = _BOARD_TARGET_RE.search(body)
        bit = _FIRST_INSTALL_RE.search(body)
        if not target or not bit:
            continue
        sku = target.group(1)
        if sku in bits and bits[sku] != (bit.group(1) == "true"):
            raise GuideSourceError(f"conflicting first_install bits for {sku}")
        bits[sku] = bit.group(1) == "true"
    for match in _HYDRO_HELPER_CALL_RE.finditer(source):
        bits[match.group(1)] = True
    if not bits:
        raise GuideSourceError("no board_desc rows parsed")
    return bits


# ---------------------------------------------------------------------------
# Source D — build_sd_image.sh routes
# ---------------------------------------------------------------------------

_AM2_TARGET_RE = re.compile(r"^ {8}(am2-[a-z0-9-]+)\)$", re.M)
_AM2_MODEL_RE = re.compile(r'AM2_MODEL_NAME="([^"]+)"')
_AM2_CHIP_RE = re.compile(r'AM2_CHIP_CLASS="([^"]+)"')
_AM1_TARGET_RE = re.compile(r"^ {4}(am1-[a-z0-9|]+)\)?(?:\||\) )", re.M)


def parse_builder_routes(source: str) -> dict:
    """Extract the board targets + modes build_sd_image.sh actually produces."""
    am2_targets = []
    for target_match in _AM2_TARGET_RE.finditer(source):
        sku = target_match.group(1)
        window = source[target_match.start():target_match.start() + 400]
        model = _AM2_MODEL_RE.search(window)
        chip = _AM2_CHIP_RE.search(window)
        am2_targets.append(
            {
                "target": sku,
                "model": model.group(1) if model else "",
                "chip_class": chip.group(1) if chip else "",
            }
        )
    if not am2_targets:
        raise GuideSourceError("no am2 case arms parsed from build_sd_image.sh")

    # The am1 case arms: `am1-s9)` and `am1-s9i|am1-s9j)` (standalone-only).
    am1_arm = re.search(r"case \"\$S9_BOARD_TARGET\" in(.*?)esac", source, re.S)
    if not am1_arm:
        raise GuideSourceError("S9_BOARD_TARGET case not found")
    am1_targets = re.findall(r"\b(am1-[a-z0-9|]+)\)?(?:\s|\|)", am1_arm.group(1))
    am1_targets = sorted({t for group in am1_targets for t in group.split("|") if t})
    if not am1_targets:
        raise GuideSourceError("no am1 case arms parsed from build_sd_image.sh")

    sd_swap_on_am1 = "--sd-swap selects the am2 sd-swap channel mode" in source
    am2_requires_disk_image = "The am2 route REQUIRES --disk-image" in source
    if not am2_requires_disk_image:
        raise GuideSourceError(
            "build_sd_image.sh am2 REQUIRES --disk-image law not found — the "
            "builder contract moved; update the am2 build-route wording"
        )
    if not re.search(r"--piggyback:.*?ZERO NAND writes", source, re.S):
        raise GuideSourceError(
            "build_sd_image.sh piggyback ZERO-NAND-writes law not found — "
            "the builder's revert law moved; update the guide narrative"
        )
    modes = []
    for flag_doc in ("--standalone", "--piggyback", "--sd-swap"):
        if re.search(re.escape(flag_doc), source):
            modes.append(flag_doc)
    if not modes:
        raise GuideSourceError("no mode flags parsed from build_sd_image.sh usage")
    return {
        "am1_targets": am1_targets,
        "am2_targets": am2_targets,
        "modes": modes,
        "sd_swap_on_am1_forbidden": sd_swap_on_am1,
        "am2_requires_disk_image": am2_requires_disk_image,
    }


# ---------------------------------------------------------------------------
# Fixed narrative (per-class physical/post-flash facts, each cited)
# ---------------------------------------------------------------------------
# Every string below states only what a machine source states; the citation
# names the source. PROVEN/REHEARSED/OPERATOR-GATED labels are derived from
# parsed data at render time, not baked into prose.

_SOURCES_NOTE = """Regenerate with:

    python3 DCENT_OS_Antminer/scripts/render_install_guide.py

Drift is machine-checked: `test_install_guide_sync.py` re-renders and
byte-compares the committed copy, so the guide and the engineering truth can
only change together, in one commit."""

_VERDICT_VOCAB = """| guide label | meaning (the ledger's own grammar) |
|---|---|
| **PROVEN** | ledger line `CERTIFIED (<tier> <date>)` — best evidence tier at or above `EmulatedJourney`, registry bit `first_install_supported` = true. Today this is the am1-s9 route only. |
| **REHEARSED** | ledger line `STAGED (banked: EmulatedJourneyPartial <date>; needs: complete emulated journey)` — full journeys rehearsed on the emu-twin, artifacts committed, but a sub-qualifying tier: it NEVER qualifies a target for install (the ledger's own law). |
| **OPERATOR-GATED** | install rails exist for the class (atlas `install_rails`) but the next step is an operator action — operator-staged capsule, stock-UI sysupgrade, or the operator-signed drop-2 image. No sku here is first-install certified. |
| **NOT SERVED** | atlas `install_rails: []` — no DCENT install rail is evidenced for this class. Nothing to flash; this guide names what the atlas does register (recovery rails) and nothing more. |"""

_FLASH_TOOL_NOTE = """Write the `.img` to the card with the wave-15 flasher tool
(`DCENT_OS_Antminer/tools/dcent-flash`, parallel lane):

    dcent-flash --image <image>.img --device /dev/sdX --yes

If your tree predates that tool, the classic fallback:

    sudo dd if=<image>.img of=/dev/sdX bs=4M conv=fsync status=progress
    sync

`/dev/sdX` must be YOUR card device — a wrong device destroys whatever is
attached to it. Verify the image sha256 against the builder's
`manifest.json` `image_sha256` before writing (the builder mints the manifest
only after a custody-green build)."""

_NOBRIEF_NOTE = """No-brick law (machine-proven, not a promise): the recovery-rails
injection matrix drove a power-cut/write-interruption at every write point of
the SD install rails — 44/44 cells OK post-fix (A14 + B5 + C10 + D9 + E3 host
cells + R3 twin reboot-boundary cells; the six pre-fix FALSE_OK/FAIL_LOUD
findings are reproduced and banked). Custody: stock boot intact, safe-state
park reachable, one unchanged retry idempotent — a failed install cannot
brick. Sources: ,
."""

# Per-class fixed facts. Keys: board id from control_board_desc.rs.
_CLASS_FACTS = {
    "xilinx-zynq-7010-am1": {
        "family_line": "S9 series Zynq XIL — the classic 2016-2018 control board.",
        "sd_boot": (
            "SD boot: YES, hardware-jumper selected. Boot order is SD-card "
            "(jumper) before NAND (board strap): move **JP4 to the LEFT "
            "position** for SD boot (atlas: `build_sd_image.sh` boot-order law "
            "'JP4 jumper LEFT; strapped-NAND + card fallback does NOT work'). "
            "Photograph the jumper's original position first. Board-revision "
            "gate: the JP4 SD-boot jumper is carried by the full-board "
            "CRT0401/CRT0402 revisions (`docs/unbrick/am1-s9.md`)."
        ),
        "rollback": (
            "Rollback: power off, move JP4 back, remove the card — the stock "
            "NAND chain is untouched by every SD mode (piggyback performs ZERO "
            "NAND writes; standalone writes only the card)."
        ),
    },
    "xilinx-zynq-7007s-am2": {
        "family_line": "am2 Zynq — the X17/X19 XIL line (S17/T17/S19 families and hydro containers).",
        "sd_boot": (
            "SD boot: YES, jumper-class boot selection. The atlas pins the "
            "am2 boot order as SD-card (jumper) first, NAND (board strap) "
            "second, but the exact S17-era selector pinout is NOT "
            "independently established (atlas: 'select SD boot using the exact "
            "controller's boot procedure' per "
            "`quickstart-s17-family-sd-trial.md`). Do not guess a jumper "
            "position on this class; use your controller's own documented "
            "boot-selection procedure."
        ),
        "rollback": (
            "Rollback: power off, pull the card (standalone / sd-swap: "
            "restore the boot selection to stock and pull the card; "
            "piggyback: the stock NAND chain was never written — power off, "
            "pull the card)."
        ),
    },
    "amlogic-axg-bhb42": {
        "family_line": "Amlogic AXG AML board — S19-family air units.",
        "sd_boot": (
            "SD boot: NO DCENT SD-media rail. The Amlogic A113D/AXG boot ROM "
            "order is SPI NOR -> eMMC -> NAND -> USB Device with NO SD step, "
            "and the OTP-AES payload wall blocks DCENT-authored SD media "
            "(atlas row, OTP-AES wall per "
            "`2026-05-16-aml-autoscript-sdc-burn-decode.md`)."
        ),
    },
    "amlogic-axg-bhb56": {
        "family_line": "Amlogic AXG AML board — S19k / S19k Pro.",
        "sd_boot": (
            "SD boot: NO DCENT SD-media rail (same AML ROM order + OTP-AES "
            "wall as the BHB42 class; atlas: 'No DCENT-authored SD flash is "
            "possible (OTP wall)')."
        ),
    },
    "amlogic-bhb68-s21": {
        "family_line": "Amlogic BHB68 AML board — S21 / T21 family.",
        "sd_boot": (
            "SD boot: NO DCENT SD-media rail (same AML ROM order + OTP-AES "
            "wall; atlas: 'No DCENT SD flash (OTP wall)')."
        ),
    },
    "amlogic-h6hb83-s23": {
        "family_line": "Amlogic S23-generation AML board (H6HB836xx/H1HB836xx "
        "families, 2026) — identity rows only (S23 Hyd. / U3S23H).",
        "sd_boot": (
            "SD boot: NO DCENT SD-media rail — identity row only, no DCENT "
            "rail, no unit contacted; the class-law vendor SDC-burn kit is "
            "the only SD knowledge (vendor-only) and NO S23-specific kit is "
            "held (atlas row)."
        ),
    },
    "amlogic-u2l9h-carrier": {
        "family_line": "Amlogic U2L9H carrier (AXG-class per the held VNish "
        "corpus DTB) — the prior-gen U2 Scrypt container, evidence-only row.",
        "sd_boot": (
            "SD boot: NO DCENT SD-media rail — evidence-only registration "
            "(HAMMER-U3-PARITY round-5 top lane): zero DCENT bytes on any "
            "U2L9H carrier, no unit held; the class-law vendor SDC-burn kit "
            "is the only SD knowledge (vendor-only) and no U2L9H-specific "
            "kit is held (atlas row)."
        ),
    },
    "ti-am335x-bbctrl": {
        "family_line": "BeagleBone-class BB control board (TI AM335x) — S19j Pro units on the BB carrier.",
        "sd_boot": (
            "SD boot: NOT a published route. The BootROM walks NAND SPL "
            "partitions first; the SD FAT-loader alt path exists in the boot "
            "chain corpus but SD-first cold boot is live-deferred and the SD "
            "selection mechanism is UNEVIDENCED (atlas row)."
        ),
    },
    "microbt-cb6": {
        "family_line": "Microbt WhatsMiner CB6 board — the M60 family (evidence-only row).",
        "sd_boot": (
            "SD boot: NO DCENT SD-media rail — the evidence-only posture "
            "(WHATSMINER-SCOPE R5): zero DCENT bytes have booted on any CB6; "
            "the SD lane is tractable-now but bench-gated behind the Phase-0 "
            "UART witness (atlas row)."
        ),
    },
    "canaan-k230-nano3s": {
        "family_line": "Canaan Kendryte K230 board (Avalon Nano 3S home miner) — "
        "the first Canaan/K230 registry row (round-5 G3, evidence-only).",
        "sd_boot": (
            "SD boot: NO SD-CARD ROUTE EXISTS on this device class at all "
            "(gapmap: 'no SD-card route exists on either device') — the only "
            "flash rail is the maskrom/USB KBURN loader, which is pinned as "
            "transport evidence but admits no install (UpdateMechanism none "
            "until a DCENT image in 3S geometry boots; atlas row)."
        ),
    },
    "cvitek-cv1835-cvctrl": {
        "family_line": "Cvitek CV1835 CV control board.",
        "sd_boot": (
            "SD boot: structurally IMPOSSIBLE — eMMC 7-partition GPT, no A/B, "
            "no SD path exists (atlas row; "
            ")."
        ),
    },
    "xilinx-zynq-c43": {
        "family_line": "C43 Zynq board — S9 SE / S9k (BM1393 hashboards).",
        "sd_boot": (
            "SD boot: WRITABLE MEDIA, UNPROVEN SELECTOR. Stock U-Boot "
            "dispatches nandboot/sdboot on a boot-mode GPIO, but the physical "
            "selector/pin position is UNKNOWN (atlas: closing evidence = "
            "serial capture of the boot-gpio line on a live C43 unit, or a "
            "schematic)."
        ),
    },
    "bitmain-bm1880-s9k": {
        "family_line": "Bitmain Sophon BM1880 (RISC-V) — the SECOND S9k control board.",
        "sd_boot": (
            "SD boot: none evidenced. NAND-only boot order (board strap); the "
            "atlas registers NO install rail and NO recovery entry for this "
            "board — an S9k unit is ONE of the two boards (C43 Zynq or BM1880 "
            "RISC-V), and no DCENT rail reaches the BM1880 one."
        ),
    },
    "xilinx-zynq-bm1391": {
        "family_line": "BM1391 Zynq board — S15 / T15.",
        "sd_boot": (
            "SD boot: stock U-Boot carries the same boot-gpio nandboot/sdboot "
            "dispatch as C43 (shared pinned BOOT.bin, sha256 e6b85d66…); the "
            "selector position is UNKNOWN (atlas)."
        ),
    },
    "stm32mp15-bcb100": {
        "family_line": "Braiins BCB100 replacement control board (third-party, lab class).",
        "sd_boot": (
            "SD boot: eMMC-first with insert-and-reset SD law ('when an SD "
            "card is inserted after an eMMC boot, the MPU must be reset ... "
            "after reset the MPU will boot OS from the SD card' — T0-public "
            "BCB100 README, atlas). Third-party lab board: no DCENT rail, no "
            "held unit."
        ),
    },
}

# Ledger-adjacent honest frontier wording, quoted from the sources (never
# paraphrased into a promise).
_DROP2_QUOTE = {
    "am1-s9i": "Sole blocker: the drop-2 signed image. (ledger note, 2026-10-15)",
    "am1-s9j": "Same law as am1-s9i: both stages refused on the signed medium's own daemon; all stages MET on the wired medium (local build). (ledger note, 2026-10-15)",
    "am2-s19": "The drop-2 signed image remains the sole blocker for both flips. (AM2-WIRED-JOURNEY-OUTCOME, 2026-10-15)",
    "am2-s17p": "The drop-2 signed image remains the sole blocker for both flips. (AM2-WIRED-JOURNEY-OUTCOME, 2026-10-15)",
}

_FIRST_BOOT_SD = """Expected first-boot evidence (machine-proven markers on the
twin, per the committed journey transcripts): the console/banner reaches
`Boot complete. Entering main loop.` after `DCENTos Init`, and the running
medium reports its own `board_target`. Operator-side verification: open the
dashboard at `http://MINER_IP/` — the setup wizard plus Pools/shares view is
the product surface (`BETA_QUICKSTART.md`); a rising ACCEPTED shares count
(and only that) means mining is real. Fresh installations start with mining
off; press Start after reviewing boards, temperatures and fans."""

def _render_rails(atlas_row: dict, atlas_doc: dict) -> str:
    """Render the class's install rails in the atlas rail taxonomy's own words.

    Labels are derived from the taxonomy itself (Source A), never invented:
    `capsule` IS the operator-staged rail, `sysupgrade` IS the stock-channel
    route, `sd-media` IS boot/trial media — the taxonomy says so verbatim.
    """
    taxonomy = atlas_doc["rail_taxonomy"]
    lines = []
    for rail in atlas_row["install_rails"]:
        definition = taxonomy.get(rail, "UNPARSEABLE RAIL — atlas drift")
        if rail == "sd-media":
            verdict = "TRIAL-CLASS: boot/trial media, not an install route"
        elif rail in ("sysupgrade", "capsule"):
            verdict = "OPERATOR-GATED"
        elif rail == "flasher":
            verdict = "requires the per-sku first_install authority (board_desc)"
        elif rail == "vendor-web-ui":
            verdict = "runs on the stock vendor channel"
        else:
            verdict = "OPERATOR-GATED"
        lines.append(f"`{rail}` ({verdict}) — {definition}")
    return "; ".join(lines) + "." if lines else ""


def _render_board_section(board, atlas_row, atlas_doc, ledger, bits, builder) -> list[str]:
    """Render one board-class section (all claims traced to parsed sources)."""
    board_id = board["id"]
    facts = _CLASS_FACTS[board_id]
    serves = board["serves"]
    out: list[str] = []
    out.append(f"## {board_id}")
    out.append("")
    soc = _rust_string_continuations(f'"{board["soc"]}"')
    out.append(f"{facts['family_line']} SoC: {soc} (evidence tier {board['evidence_tier']}).")
    out.append("")

    # Miners this class serves (Source B, cross-checked against Source A).
    out.append(f"**Miners (serves, {len(serves)}):** {', '.join(serves)}.")
    out.append("")

    # Install status per served sku — the ledger's own lines (Source C).
    out.append("**Install status per target (the ledger's own lines):**")
    out.append("")
    out.append("```text")
    for sku in serves:
        entries = ledger.get(sku)
        out.append(ledger_readout_line(sku, entries, bits.get(sku, False)))
    out.append("```")
    out.append("")

    # SD-boot verdict (Source A + fixed cited narrative).
    out.append(facts["sd_boot"])
    out.append("")

    # Boot order + rails straight from the atlas row. BC-04: a boot order
    # whose atlas evidence carries the desk-inference marker must NEVER
    # render as a confident claim — the caveat rides inline on the same
    # line, not in a distant prose paragraph a skimming reader misses.
    # The trigger phrases below are the twin of the toolbox atlas reader's
    # DESK_INFERENCE_MARKERS (dcent_toolbox/core/boot_rail_atlas.py) — keep
    # the two surfaces phrase-for-phrase in lockstep.
    boot_order = ", ".join(
        f"{step['medium']} ({step['selection']})" for step in atlas_row["boot_order"]
    )
    evidence_text = atlas_row.get("evidence", "")
    caveat = ""
    if "desk inference" in evidence_text or "ZERO boot receipts" in evidence_text:
        caveat = " [DESK INFERENCE — zero boot receipts; bench-gated, do not design around this order]"
    rails = atlas_row["install_rails"]
    rails_text = ", ".join(rails) if rails else "NONE (no DCENT install rail is evidenced for this class)"
    out.append(
        f"Atlas boot order: {boot_order}{caveat}. Atlas install rails: {rails_text}."
    )
    out.append("")

    # Build route (Source D) — only for classes the builder actually serves.
    if board_id == "xilinx-zynq-7010-am1":
        am1_targets = builder["am1_targets"]
        out.append("**Build route** (`DCENT_OS_Antminer/scripts/build_sd_image.sh`,")
        out.append("run from `DCENT_OS_Antminer/scripts/`):")
        out.append("")
        out.append("```bash")
        out.append("# Standalone SD boot, am1-s9 (the default target; requires JP4 -> SD):")
        out.append("./build_sd_image.sh --standalone --disk-image")
        out.append("# Standalone SD beta, S9i / S9j (standalone-only targets):")
        out.append("DCENTOS_S9_BOARD_TARGET=am1-s9i ./build_sd_image.sh --standalone --disk-image")
        out.append("DCENTOS_S9_BOARD_TARGET=am1-s9j ./build_sd_image.sh --standalone --disk-image")
        out.append("# BraiinsOS-compatibility card (stock/BraiinsOS u-boot stays on NAND;")
        out.append("# enable once with: ssh root@<miner-ip> 'fw_setenv sd_boot yes'):")
        out.append("./build_sd_image.sh --piggyback --disk-image")
        out.append("```")
        out.append("")
        out.append(
            f"Board targets the builder accepts on this route: {', '.join(am1_targets)} "
            "(s9i/s9j standalone-only, parsed from the builder's own case arms). "
            "`--sd-swap` is REJECTED on the am1 route (builder law)."
        )
        out.append("")
        out.append(_FLASH_TOOL_NOTE)
        out.append("")
        out.append(_FIRST_BOOT_SD)
        out.append("")
        out.append(facts["rollback"])
        out.append("")
    elif board_id == "xilinx-zynq-7007s-am2":
        out.append("**Build route** (`DCENT_OS_Antminer/scripts/build_sd_image.sh`,")
        out.append("run from `DCENT_OS_Antminer/scripts/`; the am2 route REQUIRES")
        out.append("`--disk-image` — the raw-squashfs p2 cannot be staged onto a FAT")
        out.append("card by hand):")
        out.append("")
        out.append("```bash")
        for target in builder["am2_targets"]:
            t = target["target"]
            out.append(f"# {t} ({target['model']}, {target['chip_class']}):")
            out.append(f"DCENTOS_AM2_BOARD_TARGET={t} ./build_sd_image.sh --disk-image")
            out.append(f"DCENTOS_AM2_BOARD_TARGET={t} ./build_sd_image.sh --sd-swap --disk-image")
            out.append(f"DCENTOS_AM2_BOARD_TARGET={t} ./build_sd_image.sh --piggyback --disk-image")
        out.append("```")
        out.append("")
        out.append(
            "Modes (builder's own law): default/--standalone = the full "
            "self-sufficient card (ten pinned files incl. boot.bin); "
            "--sd-swap = the atlas sd-swap channel product (byte-identical "
            "product, mode-named alias; both boot channels live on one card); "
            "--piggyback = stock-NAND-coexistence card (NINE files, NO "
            "boot.bin — the stock NAND u-boot chain-loads the card via the "
            "pinned uenvcmd; ZERO NAND writes). All three modes are "
            "twin-boot-proven."
        )
        out.append("")
        out.append(_FLASH_TOOL_NOTE)
        out.append("")
        out.append(_FIRST_BOOT_SD)
        out.append("")
        out.append(facts["rollback"])
        out.append("")
    else:
        recovery = "; ".join(
            f"{r['kind']} ({r['note']})" for r in atlas_row["recovery"]
        )
        if rails:
            out.append(
                "No SD builder route exists for this class in "
                "`build_sd_image.sh`. What the atlas registers instead: "
                f"{_render_rails(atlas_row, atlas_doc)} Recovery rails the "
                f"atlas registers: {recovery}."
            )
        else:
            out.append(
                "There is NO build route and NO install rail for this class — "
                "do not attempt to flash DCENT_OS on it. The atlas registers "
                f"these recovery paths only: {recovery}."
            )
        out.append("")
    return out


def load_truth() -> dict:
    """Load + cross-check all four machine sources (fails closed on drift)."""
    atlas_path = os.path.join(REPO_ROOT, ATLAS_JSON_RELPATH)
    with open(atlas_path, "r", encoding="utf-8") as handle:
        atlas_doc = json.load(handle)
    atlas_rows = {b["board_id"]: b for b in atlas_doc["boards"]}

    with open(
        os.path.join(REPO_ROOT, "projects", "dcentos", CONTROL_BOARD_RELPATH),
        "r",
        encoding="utf-8",
    ) as handle:
        rust_source = handle.read()
    boards = parse_control_board_atlas(rust_source)

    if len(boards) != EXPECTED_BOARD_CLASSES:
        raise GuideSourceError(
            f"expected {EXPECTED_BOARD_CLASSES} board classes, parsed {len(boards)} "
            "— the count moved; update EXPECTED_BOARD_CLASSES and the guide's "
            "class sections in the SAME change"
        )
    total_serves = sum(len(b["serves"]) for b in boards)
    if total_serves != EXPECTED_TOTAL_SERVES:
        raise GuideSourceError(
            f"expected {EXPECTED_TOTAL_SERVES} total serves, parsed {total_serves} "
            "— the service map moved; update EXPECTED_TOTAL_SERVES in the same "
            "change (atlas narrative + Rust pin must move with it)"
        )
    for board in boards:
        atlas_row = atlas_rows.get(board["id"])
        if atlas_row is None:
            raise GuideSourceError(
                f"{board['id']}: in the Rust atlas but NOT in atlas.json — the "
                "two atlases drifted; regenerate atlas.json before this guide"
            )
        if set(atlas_row["serves"]) != set(board["serves"]):
            raise GuideSourceError(
                f"{board['id']}: serves[] disagree between atlas.json and "
                "control_board_desc.rs — the guide refuses to render on "
                "disagreeing sources"
            )

    with open(
        os.path.join(REPO_ROOT, "projects", "dcentos", INSTALL_EVIDENCE_RELPATH),
        "r",
        encoding="utf-8",
    ) as handle:
        evidence_source = handle.read()
    evidence = parse_install_evidence(evidence_source)
    ledger = {sku: entries for sku, entries in evidence["rows"]}

    with open(
        os.path.join(REPO_ROOT, "projects", "dcentos", BOARD_DESC_RELPATH),
        "r",
        encoding="utf-8",
    ) as handle:
        board_desc_source = handle.read()
    bits = parse_first_install_bits(board_desc_source)

    # The render-side mirror of the Rust gate: every ledger-qualified SKU must
    # stay first_install_supported=true (no silent regression of certified SKUs).
    qualified = {
        sku
        for sku, entries in ledger.items()
        if _TIER_RANK[best_tier(entries)[0]] >= _TIER_RANK[evidence["minimum_tier"]]
    }
    flipped = {sku for sku, bit in bits.items() if bit}
    if not qualified.issubset(flipped):
        raise GuideSourceError(
            "registry bits and the evidence ledger disagree (mirror of the "
            f"Rust gate): evidence-without-flip={sorted(qualified - flipped)} — "
            "the guide refuses to render"
        )

    with open(
        os.path.join(DCENTOS_DIR, BUILD_SD_RELPATH), "r", encoding="utf-8"
    ) as handle:
        builder_source = handle.read()
    builder = parse_builder_routes(builder_source)

    # Sanity: every builder target must be a served sku of its class.
    for target in builder["am2_targets"]:
        am2 = next(b for b in boards if b["id"] == "xilinx-zynq-7007s-am2")
        if target["target"] not in am2["serves"]:
            raise GuideSourceError(
                f"builder am2 target {target['target']} is not served by "
                "xilinx-zynq-7007s-am2 (builder/atlas drift)"
            )
    for target in builder["am1_targets"]:
        am1 = next(b for b in boards if b["id"] == "xilinx-zynq-7010-am1")
        if target not in am1["serves"]:
            raise GuideSourceError(
                f"builder am1 target {target} is not served by "
                "xilinx-zynq-7010-am1 (builder/atlas drift)"
            )

    # ---- Derived verdicts (validated, not assumed) ------------------------
    certified = [
        (sku, entries)
        for sku, entries in ledger.items()
        if _TIER_RANK[best_tier(entries)[0]] >= _TIER_RANK[evidence["minimum_tier"]]
    ]
    # The drop-2 frontier set is pinned here and VALIDATED against the
    # ledger: each member must currently be banked at EmulatedJourneyPartial
    # and NOT certified. A flip (or any tier change) fails the render and
    # forces this file — and both documents — to move in the same commit.
    drop2 = ("am1-s9i", "am1-s9j", "am2-s19", "am2-s17p")
    certified_skus = {sku for sku, _ in certified}
    # The verdict-vocabulary table states "Today this is the am1-s9 route
    # only" — validate that sentence against the ledger or fail the render.
    if certified_skus != {"am1-s9"}:
        raise GuideSourceError(
            f"certified set moved to {sorted(certified_skus)} — the PROVEN "
            "wording in _VERDICT_VOCAB, the quickstart family table and the "
            "frontier membership must be updated in the SAME commit"
        )
    for sku in drop2:
        if sku not in ledger:
            raise GuideSourceError(
                f"{sku}: drop-2 frontier target has no ledger row — the "
                "frontier moved; update _DROP2_QUOTE and the frontier "
                "section together"
            )
        if sku in certified_skus:
            raise GuideSourceError(
                f"{sku}: drop-2 frontier target is now CERTIFIED — move it "
                "out of the frontier section into the PROVEN list (same commit)"
            )
        if best_tier(ledger[sku])[0] != "EmulatedJourneyPartial":
            raise GuideSourceError(
                f"{sku}: drop-2 frontier target tier changed from "
                "EmulatedJourneyPartial — update the frontier wording"
            )
    return {
        "atlas_doc": atlas_doc,
        "atlas_rows": atlas_rows,
        "boards": boards,
        "total_serves": total_serves,
        "ledger": ledger,
        "bits": bits,
        "builder": builder,
        "certified": certified,
        "drop2": drop2,
    }


def render_guide() -> str:
    """Render INSTALL-GUIDE.md from the four sources. Deterministic."""
    ctx = load_truth()
    atlas_doc = ctx["atlas_doc"]
    atlas_rows = ctx["atlas_rows"]
    boards = ctx["boards"]
    total_serves = ctx["total_serves"]
    ledger = ctx["ledger"]
    bits = ctx["bits"]
    builder = ctx["builder"]
    certified = ctx["certified"]
    drop2 = ctx["drop2"]

    out: list[str] = []
    out.append("# DCENT_OS Install Guide — which image do I flash, and what happens next")
    out.append("")
    out.append("**GENERATED FILE — DO NOT EDIT.** " + _SOURCES_NOTE)
    out.append("")
    out.append("Machine sources this guide is rendered from:")
    out.append("")
    out.append(f"1. `docs/{ATLAS_JSON_RELPATH.split('docs/', 1)[1]}` — board classes, boot media, recovery rails")
    out.append(f"2. `DCENT_OS_Antminer/{CONTROL_BOARD_RELPATH}` — {len(boards)} board classes / {total_serves} serves")
    out.append(f"3. `DCENT_OS_Antminer/{INSTALL_EVIDENCE_RELPATH}` — the install-evidence ledger (the honesty authority)")
    out.append(f"4. `DCENT_OS_Antminer/{BUILD_SD_RELPATH}` — the deterministic SD builder's routes")
    out.append("")
    out.append(
        "Honesty law for this document: every claim traces to one of those "
        "four sources; no marketing language; no unverifiable performance "
        "claims; operator-gated items are labeled as such."
    )
    out.append("")

    # How to read + verdict vocabulary.
    out.append("## How to read this guide")
    out.append("")
    out.append(
        "Identify your miner's CONTROL BOARD first — the model on the case "
        "alone does not identify it (multiple boards serve the same models; "
        "e.g. an S9k is either the C43 Zynq board or the BM1880 RISC-V board, "
        "and an S19j Pro rides one of four carriers). The board classes below "
        "are the atlas's own."
    )
    out.append("")
    out.append(_VERDICT_VOCAB)
    out.append("")
    out.append(
        f"Installable TODAY (PROVEN): {', '.join(sku for sku, _ in certified)} "
        f"— {len(certified)} of {total_serves} served targets. Every other "
        "target is honestly labeled below."
    )
    out.append("")

    # Board-class sections in registry order.
    for board in boards:
        out.extend(
            _render_board_section(
                board, atlas_rows[board["id"]], atlas_doc, ledger, bits, builder
            )
        )

    # Frontier — the rehearsed drop-2 targets, ledger wording only.
    out.append("## Frontier: the rehearsed install targets (drop-2)")
    out.append("")
    out.append(
        f"{len(drop2)} targets carry full REHEARSED journeys — every journey "
        "stage met on the wired/builder-built medium — but on a LOCAL build, "
        "not the signed image, so the ledger banks them at "
        "`EmulatedJourneyPartial`, which NEVER qualifies. They flip to "
        "installable only when the OPERATOR-SIGNED drop-2 image lands and the "
        "certification rerun passes on it. In the ledger's own words:"
    )
    out.append("")
    for sku in drop2:
        out.append(f"- `{ledger_readout_line(sku, ledger[sku], bits.get(sku, False))}` — {_DROP2_QUOTE[sku]}")
    out.append("")
    out.append(
        "No date, no promise: the flip is an auditable one-commit evidence-gate "
        "change, and until it "
        "happens these targets are NOT installable — their SD media are trial "
        "media only."
    )
    out.append("")

    # No-brick + recovery.
    out.append("## Rollback, recovery, and the no-brick law")
    out.append("")
    out.append(_NOBRIEF_NOTE)
    out.append("")
    out.append(
        "Per-class recovery rails are listed in each board section (from "
        "atlas.json `recovery`). The SD install modes write only the card: "
        "standalone/sd-swap own their SPL chain on the card; piggyback "
        "performs ZERO NAND writes; revert is power off + pull the card."
    )
    out.append("")
    out.append(
        "If a miner will not boot: `docs/unbrick/am1-s9.md` (JP4 boards; SD "
        "recovery media / serial), `DCENT_OS_Antminer/docs/UART_CONSOLE_RECOVERY.md`, "
        "and the AML recovery-button rails (gpio446) in the atlas rows above."
    )
    out.append("")

    # Machine-generated footer (no timestamps — determinism contract).
    out.append("---")
    out.append("")
    out.append(
        f"Rendered from {len(boards)} board classes / {total_serves} serves. "
        "Sync tripwire: `DCENT_OS_Antminer/scripts/test_install_guide_sync.py`."
    )
    out.append("")
    return "\n".join(out)


def render_quickstart(ctx: dict) -> str:
    """Render INSTALL-QUICKSTART.md — one page, three big families.

    Every status cell is DERIVED from the parsed machine truth (same context
    as the full guide) so the two documents cannot disagree.
    """
    boards = ctx["boards"]
    ledger = ctx["ledger"]
    bits = ctx["bits"]
    builder = ctx["builder"]
    certified = ctx["certified"]
    drop2 = ctx["drop2"]
    total_serves = ctx["total_serves"]

    am1 = next(b for b in boards if b["id"] == "xilinx-zynq-7010-am1")
    am2 = next(b for b in boards if b["id"] == "xilinx-zynq-7007s-am2")
    am2_targets = "|".join(t["target"] for t in builder["am2_targets"])
    certified_lines = [
        ledger_readout_line(sku, entries, bits.get(sku, False))
        for sku, entries in certified
    ]
    am1_rehearsed = [s for s in drop2 if s in am1["serves"]]
    am2_rehearsed = [s for s in drop2 if s in am2["serves"]]

    out: list[str] = []
    out.append("# DCENT_OS Install Quickstart (one page)")
    out.append("")
    out.append("**GENERATED FILE — DO NOT EDIT.** Regenerate with")
    out.append("`python3 DCENT_OS_Antminer/scripts/render_install_guide.py`. Full")
    out.append("detail, evidence and per-board recovery rails: **[INSTALL-GUIDE.md](INSTALL-GUIDE.md)**.")
    out.append("")
    out.append(f"Three big families cover the fleet ({len(boards)} board classes /")
    out.append(f"{total_serves} serves). Identify the CONTROL BOARD, not just the model")
    out.append("on the case:")
    out.append("")
    out.append("| family | boards | first-install status (ledger's own lines) |")
    out.append("|---|---|---|")
    out.append(
        f"| S9 series Zynq XIL | `xilinx-zynq-7010-am1` ({len(am1['serves'])} skus) | "
        + "; ".join(f"`{line}`" for line in certified_lines)
        + (f"; {'/'.join(am1_rehearsed)} REHEARSED — drop-2" if am1_rehearsed else "")
        + " |"
    )
    out.append(
        f"| am2 Zynq (XIL) | `xilinx-zynq-7007s-am2` ({len(am2['serves'])} skus: S17/T17/S19 families + hydro containers) | "
        "all STAGED — "
        + (f"{'/'.join(am2_rehearsed)} REHEARSED (drop-2); " if am2_rehearsed else "")
        + "SD media are TRIAL media |"
    )
    out.append(
        f"| am3 AML / CVITEK / BB / others | the other {len(boards) - 2} classes (AML BHB42/56/68, TI BB, CV1835, BM1880, C43, BM1391, BCB100) | "
        "no SD media rail (AML OTP-AES wall / eMMC CV); OPERATOR-GATED routes only — read the full guide |"
    )
    out.append("")
    out.append("## Six steps, download to first hash")
    out.append("")
    out.append("1. **Identify** the miner's control board (label, toolbox discovery, or the")
    out.append("   board-class table in the [full guide](INSTALL-GUIDE.md#how-to-read-this-guide)).")
    out.append("2. **Get the image**: obtain the signed beta package supplied for your")
    out.append("   exact model and control board, or build the SD medium with the exact")
    out.append("   builder invocation named in your board's section of the full guide")
    out.append("   (am1: `./build_sd_image.sh --standalone --disk-image`; am2:")
    out.append(f"   `DCENTOS_AM2_BOARD_TARGET=<{am2_targets}> ./build_sd_image.sh --disk-image`).")
    out.append("   AML/CVITEK/BB families: no SD medium exists — operator-gated routes only.")
    out.append("3. **Write the card**: `dcent-flash --image <image>.img --device /dev/sdX --yes`")
    out.append("   (or `dd if=<image>.img of=/dev/sdX bs=4M conv=fsync status=progress && sync`).")
    out.append("   Check the image sha256 against the builder manifest before writing.")
    out.append("4. **Set boot selection** (physical): am1 = JP4 jumper LEFT (photograph first);")
    out.append("   am2 = the controller's own documented SD-boot procedure (pinout not")
    out.append("   independently established — do not guess). Insert the card, power on.")
    out.append("5. **Verify first boot**: dashboard at `http://MINER_IP/` — setup wizard,")
    out.append("   boards/temps/fans, then Pools and its shares view. A rising ACCEPTED")
    out.append("   shares count (and only that) means mining. Fresh installs start with")
    out.append("   mining OFF; press Start when the checks pass.")
    out.append("6. **Recover an SD trial**: power off and remove the card. Restore the")
    out.append("   stock boot selection on boards with a boot jumper. See the full guide")
    out.append("   for the tested power-cut cases and model-specific recovery steps.")
    out.append("")
    out.append(
        "Status honesty: "
        + "; ".join(f"`{line}`" for line in certified_lines)
        + f" — that is the ENTIRE certified set today ({len(certified)} of"
        f" {total_serves} served targets). Every am2 SD medium is TRIAL/journey"
        " media until the operator-signed drop-2 image lands the rehearsed"
        " flips. The full guide names, per target, exactly what is PROVEN,"
        " REHEARSED, OPERATOR-GATED or NOT SERVED."
    )
    out.append("")
    out.append("Support the project: <https://d-central.tech/fund/>.")
    out.append("")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default=GUIDE_DEFAULT, help="guide destination")
    parser.add_argument(
        "--quickstart-output", default=QUICKSTART_DEFAULT, help="quickstart destination"
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify both committed copies are in sync (exit 1 on drift)",
    )
    args = parser.parse_args(argv)

    guide = render_guide()
    quickstart = render_quickstart(load_truth())

    if args.check:
        ok = True
        for path, content in ((args.output, guide), (args.quickstart_output, quickstart)):
            try:
                with open(path, "r", encoding="utf-8") as handle:
                    current = handle.read()
            except OSError:
                print(f"FAIL: {path} is missing — run the renderer without --check")
                ok = False
                continue
            if current != content:
                print(
                    f"FAIL: {path} drifted from the machine sources — run: "
                    "python3 DCENT_OS_Antminer/scripts/render_install_guide.py"
                )
                ok = False
        if ok:
            print("OK: install guide + quickstart are in sync with the machine sources")
        return 0 if ok else 1

    for path, content in ((args.output, guide), (args.quickstart_output, quickstart)):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
        print(f"wrote {path} ({len(content.splitlines())} lines)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

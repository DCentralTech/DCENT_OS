#!/usr/bin/env python3
"""Source-contract gate: the sysupgrade flip carries the S9-UBOOT-LADDER
classification, the RESCUE-PHASE-1 rescue-env migration, and the ladder
GATE (round-5, 2026-11-05; RESCUE-PHASE-1 same day).

PIN MOVE (deliberate, disclosed): until 2026-11-05 this suite pinned the
INFORM-NOT-BLOCK contract — "the classification must never gate the OTA".
That contract changed BY DESIGN in RESCUE-PHASE-1
( §3.1(b)): the
ladderless bad-boot exposure (ADV-OTA-2) is closed by (a) authoring the
ladder into every env we write, (b) migrating already-converted ladderless
units at OTA time, and (c) REFUSING the flip when the target env is
ladderless, migration is impossible, and the operator has not explicitly
acknowledged (DCENT_ALLOW_LADDERLESS_OTA=1 — the same discipline as the
fleet rail's --ack-no-ladder). This suite now pins THAT contract:

* the classification reads the operative boot script (stock ``nandboot`` OR
  our authored ``nand_boot``) and requires it to RUN ``auto_recovery``, AND
  the ``auto_recovery`` script to carry the ``x0``/``x1`` stage law;
* the rescue-env migration exists BEFORE the flip: exact-match splice of
  the known pre-law texts (transition env, .139-shaped am2 vendor nandboot,
  minimal install env), one fw_setenv --script store under the SHARED armed
  journal (env_txn_arm), verified from ONE readback snapshot, refusing
  unknown boot-script/bootargs shapes;
* the GATE refuses the flip when the env is ladderless without migration
  and without the acknowledgment, and prints the ladder=armed/absent state
  in the post-flip verify line (the fleet rail's exit-status surface);
* the refusal is the SAFE one: the boot selector is never flipped (the
  recovery hint says the unit still boots its ACTIVE slot).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
SYSUPGRADE = (
    SCRIPTS.parent
    / "br2_external_dcentos"
    / "board"
    / "zynq"
    / "rootfs-overlay"
    / "usr"
    / "sbin"
    / "sysupgrade"
)

CLASSIFY_START = "# S9-UBOOT-LADDER classification"
MIGRATION_START = "# ── RESCUE-PHASE-1: the rescue-env migration"
GATE_START = "# ── RESCUE-PHASE-1: the ladder GATE at the flip decision"
SNAPSHOT_START = "# Forensic-only snapshot of the pre-flip env"
FLIP_START = "# THE FLIP — a single libubootenv redundant-environment transaction."


def main() -> int:
    text = SYSUPGRADE.read_text(encoding="utf-8")

    classify_start = text.index(CLASSIFY_START)
    renderer_start = text.index("# BEGIN stock_ladder_shell")
    renderer_end = text.index("# END stock_ladder_shell", renderer_start)
    classify = text[renderer_start:renderer_end] + text[classify_start : text.index(MIGRATION_START, classify_start)]
    migration = text[text.index(MIGRATION_START) : text.index(GATE_START)]
    gate = text[text.index(GATE_START) : text.index(SNAPSHOT_START, text.index(GATE_START))]

    # (a) The classification gates on BOTH ladder signals and the extended
    # boot-script law (nandboot OR nand_boot — our authored key).
    assert 's/^nandboot=//p' in classify, "must extract the nandboot line"
    assert 's/^nand_boot=//p' in classify, "must fall back to the authored nand_boot key"
    assert 's/^auto_recovery=//p' in classify, "must extract the auto_recovery line"
    assert '[ "$_lc_script" = "$_LADDER_AUTO_RECOVERY" ]' in classify
    assert '[ "$_lc_select" = "$_LADDER_FIRMWARE_SELECT" ]' in classify
    assert 's/^bootcmd=//p' in classify, "the actual dispatch must reach the proven boot script"
    assert '*"run auto_recovery"*' not in classify, "a substring is not a recovery proof"
    assert "auto-revert ladder PRESENT" in classify  # U-Boot bootcount classification.
    assert "ARMED trial state" in classify and "auto-reverts on the next" in classify
    assert "NO auto-revert ladder detected" in classify
    assert "rescue-env migration" in classify
    prewrite_start = text.index("# BEGIN prewrite boot-trial admission")
    prewrite_end = text.index("# END prewrite boot-trial admission", prewrite_start)
    assert renderer_end < prewrite_start < prewrite_end < classify_start
    assert '_dcent_ladder_classify "$_PREWRITE_ENV_SNAPSHOT"' in text[prewrite_start:prewrite_end]
    assert '_LC_VENDOR_BYPASS' in text[prewrite_start:prewrite_end]

    # (b) The migration: exact-match splice, one store under the shared
    # armed journal, one-snapshot readback, refusal on unknown shapes.
    assert "_LADDER_AUTO_RECOVERY=" in classify, "the pinned ladder script constant"
    assert "_LADDER_FIRMWARE_SELECT=" in classify, "the pinned slot-selector constant"
    assert "_LADDER_PREFIX=" in classify
    for legacy in (
        "_LEGACY_TRANSITION_NANDBOOT",
        "_LEGACY_AM2_VENDOR_NANDBOOT",
        "_LEGACY_MINIMAL_NAND_BOOT",
        "_LEGACY_TRANSITION_SET_BOOTARGS",
        "_LEGACY_MINIMAL_BOOTARGS",
    ):
        assert legacy in migration, f"known pre-law text table must name {legacy}"
    assert 'if ! fw_setenv -c "$FW_ENV_CONFIG" --script "$ENV_MIGRATION_SCRIPT"' in migration
    assert "_env_txn_arm" in migration, "the migration store must run under the SHARED armed journal"
    assert "_MIGCHK=$(fw_printenv -c" in migration or '_MIGCHK=$(fw_printenv -c "$FW_ENV_CONFIG"' in migration, \
        "one-snapshot verified readback of the migration"
    assert "migration REFUSED" in migration
    assert "unknown bootargs shape" in migration and "unknown set_bootargs shape" in migration
    assert "panic=" in migration, "the panic=5 guard rides the migration"
    # Fail-closed postures: proven-untouched -> safe refusal; ambiguous ->
    # journal retained, DO NOT power-cycle.
    assert "readback proved the complete environment unchanged" in migration
    assert "armed journal is retained" in migration and "DO NOT power-cycle" in migration

    # (c) The GATE: refusal vocabulary + the operator acknowledgment.
    assert 'Error: REFUSING to flip a ladderless U-Boot environment.' in gate
    assert "DCENT_ALLOW_LADDERLESS_OTA" in gate
    assert "--ack-no-ladder" in gate, "must cite the fleet-rail acknowledgment discipline"
    assert "_recovery_hint" in gate, "the refusal must carry the safe-recovery hint"
    assert re.search(r"^\s*exit 1$", gate, flags=re.MULTILINE), "the gate must be a hard refusal"

    # (d) Ordering: classification -> migration -> gate -> snapshot -> flip.
    order = [
        text.index(CLASSIFY_START),
        text.index(MIGRATION_START),
        text.index(GATE_START),
        text.index(SNAPSHOT_START, text.index(GATE_START)),
        text.index(FLIP_START),
    ]
    assert order == sorted(order), "rescue-env migration must sit between classification and flip"
    # The shared arm helper is defined before the migration uses it.
    assert text.index("_env_txn_arm() {") < text.index(MIGRATION_START)

    # (e) Exit-status surface: the post-flip verify line reports the ladder
    # state from the SAME one-snapshot readback that verified the flip.
    verify = text[text.index("# --- Post-flip verify") : text.index('echo "  U-Boot env updated: firmware=$INACTIVE_FW ladder=$_FLIP_LADDER_STATE"') + 200]
    assert "_dcent_ladder_classify \"$_FWP\"" in verify, "classify the flip's own readback snapshot"
    assert 'ladder=$_FLIP_LADDER_STATE' in text
    assert "_FLIP_LADDER_STATE=armed" in text and "_FLIP_LADDER_STATE=absent" in text

    # (f) The flip itself still writes the armed tuple unchanged, and its
    # arming goes through the shared helper (arms once for the migration +
    # the flip).
    assert "first_boot=yes\nupgrade_stage=0\nfirmware=" in text
    # Stock95 rescue relocation now stores the pointer BEFORE the inactive
    # data bank exists. Its child is separately armed on disk; the later
    # migration/flip still share exactly one paired-mirror arming helper.
    assert text.count("dcent_sysupgrade_lock_arm_env_commit ||") == 2, \
        "arming belongs to the early stock95 child and shared _env_txn_arm"
    child_start = text.index("# Explicit signed stock95 initialization")
    child_end = text.index("# --- Step 1:", child_start)
    child = text[child_start:child_end]
    assert child.index("dcent_sysupgrade_lock_arm_env_commit || exit 1") < child.index(
        'python3 "$S9_STOCK95_HELPER" provision')

    print("PASS: sysupgrade ladder classification + rescue-env migration + gate pinned")
    return 0


if __name__ == "__main__":
    sys.exit(main())

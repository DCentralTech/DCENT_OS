#!/usr/bin/env python3
"""Source-contract gate: the durable env-flip journal mirror (OTA-4, 2026-11-05).

The armed/committed transaction journal lives in /run (tmpfs,
SYSUPGRADE_LOCK_DIR), so it only blocks same-boot retries; after a
crash+reboot the in-flight evidence was gone and the operator-facing
fw_setenv ambiguity (readback cannot prove either complete tuple) required
serial just to LEARN a flip was in flight. The fix mirrors the phase into
the durable /data tree BEFORE fw_setenv runs and teaches S99upgrade to
surface it. This suite pins the sysupgrade half:

* the mirror helper exists, writes the v1 receipt schema, and accepts ONLY
  the env-commit-armed / env-committed phases;
* RESCUE-PHASE-1 (2026-11-05) pin move, disclosed: one env-commit
  transaction now arms ONCE and brackets EVERY fw_setenv store in the run
  (the rescue-env migration AND the flip) through the shared _env_txn_arm
  helper — the ARMED record is still written after the transaction lock
  arms and before ANY store, so a crash between stores leaves durable
  evidence (previously the pin anchored the flip's private arming block).
  Stock95 rescue relocation (2026-11-09) has an earlier child-owned store
  before the inactive UBI/data bank exists. Its separate persistent recovery
  receipt and the SAME armed on-disk lock bracket both redundant env stores;
  only verified completion/typed settled refusal may disarm that early lock;
* the armed write is fail-closed: an unwritable mirror disarms the journal,
  and BOTH call sites (migration, flip) refuse with the recovery hint and
  exit 1 with the env never touched by THAT store;
* the proven-old-tuple abort REMOVES the mirror (that flip never happened);
* the migration's ambiguous-outcome branch RETAINS the armed journal (the
  same discipline as the flip's ambiguous branch);
* the verified commit updates BOTH mirrors to env-committed, refusing an
  automatic reboot if the durable pair cannot be proved;
* the offline-harness override exists (DCENT_SYSUPGRADE_ENV_FLIP_MIRROR).
"""

from __future__ import annotations

import re
import subprocess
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


def main() -> int:
    text = SYSUPGRADE.read_text(encoding="utf-8")

    # (a) The durable path + its offline-harness override.
    assert 'SYSUPGRADE_ENV_FLIP_MIRROR="/data/dcent/sysupgrade/env-flip"' in text
    assert "DCENT_SYSUPGRADE_ENV_FLIP_MIRROR" in text

    helper_start = text.index("_dcent_env_flip_mirror_write()")
    helper_end = text.index("_env_txn_arm() {", helper_start)
    helper = text[helper_start:helper_end]

    # (b) Receipt schema + the two admissible phases.
    assert "schema=dcentos-sysupgrade-env-flip-v1" in helper
    assert "env-commit-armed|env-committed" in helper
    # The receipt carries the lock's OWN validated boot-id + pid (no second,
    # unvalidated boot-id read), the flip target, and the optional job binding.
    assert "DCENT_SYSUPGRADE_LOCK_BOOT_ID" in helper
    assert "DCENT_SYSUPGRADE_LOCK_PID" in helper
    assert "flip_firmware=%s" in helper
    assert "DCENT_UPDATE_JOB_ID" in helper
    # Atomic publish shape: temp receipt, restrictive modes, sync + rename.
    assert "mv -f" in helper and "sync" in helper
    assert "umask 077" in helper

    # (c) RESCUE-PHASE-1 ordering: the shared arm helper writes the ARMED
    # record after the lock arms and before returning; EVERY store site
    # (migration first, flip last) sits after the helper definition and
    # arms through it. Arming happens in exactly one place.
    arm_helper = text.index("_env_txn_arm() {")
    assert "dcent_sysupgrade_lock_arm_env_commit || return 1" in text[arm_helper:text.index("}", arm_helper)]
    armed_write = text.index(
        "_dcent_env_flip_mirror_write env-commit-armed", arm_helper
    )
    migration_store = text.index(
        'if ! fw_setenv -c "$FW_ENV_CONFIG" --script "$ENV_MIGRATION_SCRIPT"'
    )
    flip_store = text.index(
        'if ! fw_setenv -c "$FW_ENV_CONFIG" --script "$FW_SETENV_SCRIPT"; then'
    )
    assert arm_helper < armed_write < migration_store < flip_store, (
        "shared arming must precede the migration store and the flip store"
    )
    assert text.count("dcent_sysupgrade_lock_arm_env_commit ||") == 2, (
        "the lock arms before the stock95 recovery child and in shared _env_txn_arm"
    )
    child_start = text.index("# Explicit signed stock95 initialization")
    child_end = text.index("# --- Step 1:", child_start)
    child = text[child_start:child_end]
    assert child.index("dcent_sysupgrade_lock_arm_env_commit || exit 1") < child.index(
        'python3 "$S9_STOCK95_HELPER" provision')
    assert 'if [ "$_STOCK95_PROVISION_RC" -eq 1 ]; then' in child
    assert child.count("dcent_sysupgrade_lock_abort_env_commit || exit 1") == 2
    initializer = (SCRIPTS / "lib/sysupgrade_s9_stock95.py").read_text()
    recovery = initializer[initializer.index("def preserve_recovery("):initializer.index("def provision_fabric(")]
    assert recovery.index('phase="env-store-pending"') < recovery.index("system.recovery_env_store(")
    assert recovery.index('phase="env-pair-store-pending"') < recovery.index(
        'system.run(["fw_setenv"')
    assert "system.verify_recovery_env_pair()" in recovery
    # Both store sites arm through the helper immediately before storing.
    migration_arm = text.index("if ! _env_txn_arm; then", 0, migration_store)
    flip_arm = text.index("if ! _env_txn_arm; then", migration_store, flip_store)
    assert migration_arm < migration_store and flip_arm < flip_store

    # (d) The armed write is fail-closed INSIDE the helper (disarm on
    # mirror failure), and BOTH call sites refuse with the recovery hint
    # and exit 1 BEFORE their store runs.
    arm_helper_block = text[arm_helper : text.index("\n}", arm_helper)]
    assert "dcent_sysupgrade_lock_abort_env_commit" in arm_helper_block
    for call_site, store, cleanup in (
        (migration_arm, migration_store, 'rm -f "$ENV_MIGRATION_SCRIPT"'),
        (flip_arm, flip_store, 'rm -f "$FW_SETENV_SCRIPT"'),
    ):
        guard = text[call_site:store]
        assert cleanup in guard
        assert "_recovery_hint" in guard
        exits = re.findall(r"^\s*exit 1\s*$", guard, flags=re.MULTILINE)
        assert exits, "armed-transaction failure must be a hard refusal"

    # (e) The abort path (proven old tuple intact) removes the mirror.
    abort = text.index('if [ "$_POSTFAIL_OLD_TUPLE" = 1 ]; then')
    abort_end = text.index("echo \"Error: fw_setenv failed, but one successful", abort)
    abort_block = text[abort:abort_end]
    assert '_dcent_env_flip_mirror_remove' in abort_block

    # (e2) RESCUE-PHASE-1: the migration's ambiguous-outcome branch RETAINS
    # the armed journal + mirror (no removal; DO NOT power-cycle wording).
    migration_ambiguous = text.index(
        "migration store failed and readback did NOT", migration_store
    )
    migration_ambiguous_block = text[migration_ambiguous : migration_ambiguous + 700]
    assert "armed journal is retained" in migration_ambiguous_block
    assert "DO NOT power-cycle" in migration_ambiguous_block
    assert 'rm -f "$SYSUPGRADE_ENV_FLIP_MIRROR"' not in migration_ambiguous_block
    # ...and its proven-untouched branch DOES clean up (that migration
    # provably never happened).
    migration_untouched = text.index('if [ "$_MIGFAIL_UNTOUCHED" = 1 ]; then', migration_store)
    migration_untouched_block = text[migration_untouched : migration_untouched + 900]
    assert '_dcent_env_flip_mirror_remove' in migration_untouched_block
    assert "dcent_sysupgrade_lock_abort_env_commit" in migration_untouched_block
    assert "readback proved the complete environment unchanged" in migration_untouched_block

    # (f) Both banks must retain identical committed data. A partial pair
    # cannot be declared successful even when the env tuple itself verified.
    preserve = text.index("dcent_sysupgrade_lock_preserve || exit 1")
    committed = text.index("_dcent_env_flip_mirror_write env-committed", preserve)
    reboot = text.index('echo "[5/5] Update complete! Rebooting..."', preserve)
    assert preserve < committed < reboot
    committed_block = text[preserve:reboot]
    assert "No automatic reboot" in committed_block
    assert re.search(r"^\s*exit 1\b", committed_block, flags=re.MULTILINE)
    assert 'dcent_persist_verify "$PERSIST_SOURCE_ROOT" "$PERSIST_MOUNT_ROOT"' in helper
    assert 'persist_mount_has_mode ubi1:rootfs_data "$PERSIST_MOUNT_ROOT" ro' in helper
    assert "_efmw_cleanup" in helper and "dcent_ubi_detach_device 1" in helper
    assert helper.count('[ ! -e "$_efmw_target" ] && [ ! -L "$_efmw_target" ]') == 2
    assert helper.count('cmp -s "$_efmw_payload" "$_efmw_target"') == 2

    # (g) The ambiguous fw_setenv branch and the verify-fail branch RETAIN
    # the armed mirror (no rm between the arm write and the verified commit
    # except the proven-old-tuple abort handled above).
    ambiguous = text.index("readback did not prove either complete", flip_store)
    assert "rm -f \"$SYSUPGRADE_ENV_FLIP_MIRROR\"" not in text[ambiguous:ambiguous + 900]

    subprocess.run([sys.executable, str(SCRIPTS / "test_sysupgrade_env_flip_mirror_execution.py")], check=True)
    print("PASS: sysupgrade dual-bank durable env-flip journal + executing fault tests")
    return 0


if __name__ == "__main__":
    sys.exit(main())

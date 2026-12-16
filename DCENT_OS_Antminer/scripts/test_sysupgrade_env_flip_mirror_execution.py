#!/usr/bin/env python3
"""Execute real dual-bank journal publication with file-only mount/UBI shims.

The actual full persistent-state verifier runs unchanged. No mount, MTD node,
or UBI command reaches the host: explicit shell functions and private command
shims model attachment and flush ordinary directory trees on unmount.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
OVERLAY = SCRIPTS.parent / "br2_external_dcentos/board/zynq/rootfs-overlay"
WRITER = OVERLAY / "usr/sbin/sysupgrade"
PERSIST = OVERLAY / "usr/libexec/dcentos/sysupgrade-persistent-state.sh"


def mirror_source() -> str:
    text = WRITER.read_text()
    start = text.index("_dcent_env_flip_mirror_write()")
    end = text.index("# ── RESCUE-PHASE-1: the rescue-env migration", start)
    return text[start:end]


SHIMS = r'''
log() { printf '%s\n' "$*" >> "$TRACE"; }
persist_mount_has_mode() {
    if [ "$1" = ubi0:rootfs_data ]; then
        [ "$2" = "$PERSIST_SOURCE_ROOT" ] && [ "$3" = rw ]
    else
        [ "$2" = "$PERSIST_MOUNT_ROOT" ] && [ "$(cat "$MODE_FILE" 2>/dev/null)" = "$3" ]
    fi
}
dcent_ubi_attachment_require_absent() { log absent; [ ! -e "$ATTACHED" ]; }
dcent_ubi_attach_mtd() { log attach; [ "$FAULT" != attach ] && touch "$ATTACHED"; }
dcent_ubi_semantic_identity_admit() { log identity; [ "$FAULT" != identity ]; }
dcent_ubi_volume_admit() { log volume; return 0; }
dcent_ubi_detach_device() { log detach; [ "$FAULT" != detach ] && rm -f "$ATTACHED"; }
dcent_sysupgrade_workspace_path() { printf '%s/%s\n' "$WORKSPACE" "$1"; }
dcent_sysupgrade_workspace_require_absent() { [ ! -e "$1" ] && [ ! -L "$1" ]; }
dcent_sysupgrade_lock_arm_env_commit() { log arm; printf armed > "$JOURNAL"; }
dcent_sysupgrade_lock_abort_env_commit() { log abort; rm -f "$JOURNAL"; }
sync() { log sync; [ "$FAULT" != sync ]; }
dcent_persist_verify() (
    log "verify:$(cat "$MODE_FILE")"
    if [ "$FAULT" = ro_verify ] && [ "$(cat "$MODE_FILE")" = ro ]; then return 1; fi
    . "$PERSIST_HELPER"
    dcent_persist_verify "$@"
)
'''


MODEL = r'''
import os, pathlib, shutil, sys
verb=pathlib.Path(sys.argv[0]).name
source=pathlib.Path(os.environ['STORE'])
view=pathlib.Path(os.environ['PERSIST_MOUNT_ROOT'])
trace=pathlib.Path(os.environ['TRACE'])
mode_file=pathlib.Path(os.environ['MODE_FILE'])
fault=os.environ['FAULT']
def clear(tree):
    for item in tree.iterdir():
        if item.is_dir() and not item.is_symlink(): shutil.rmtree(item)
        else: item.unlink()
def log(line):
    with trace.open('a') as out: out.write(line+'\n')
if verb == 'mount':
    mode=sys.argv[sys.argv.index('-o')+1]
    log('mount:'+mode)
    if fault == 'rw_mount' and mode == 'rw': sys.exit(1)
    clear(view)
    shutil.copytree(source,view,dirs_exist_ok=True,symlinks=True)
    mode_file.write_text(mode)
    if mode == 'ro' and fault in ('resurrect_removed', 'equal_corrupt_publication'):
        saved=pathlib.Path(os.environ['WORKSPACE'])/'removed-receipt'
        for tree in (pathlib.Path(os.environ['PERSIST_SOURCE_ROOT']),view):
            receipt=tree/'dcent/sysupgrade/env-flip'
            if fault == 'resurrect_removed': shutil.copy2(saved,receipt)
            else:
                receipt.write_bytes(b'equally-corrupted-receipt\n')
                os.utime(receipt,(1700000000,1700000000))
            for directory in (receipt.parent,receipt.parent.parent):
                os.utime(directory,(1700000000,1700000000))
elif verb == 'umount':
    log('unmount:'+mode_file.read_text())
    clear(source)
    shutil.copytree(view,source,dirs_exist_ok=True,symlinks=True)
    clear(view)
    mode_file.unlink()
elif verb == 'mv':
    target=pathlib.Path(sys.argv[-1])
    log('publish:'+('inactive' if str(target).startswith(str(view)) else 'active'))
    if fault == 'inactive_publish' and str(target).startswith(str(view)): sys.exit(1)
    os.replace(sys.argv[-2],target)
    # Force independent bank directory timestamps apart. Production must
    # align only the directories it changes, not weaken full verification.
    if str(target).startswith(str(view)): os.utime(target.parent,(1600000000,1600000000))
elif verb == 'rm':
    target=pathlib.Path(sys.argv[-1])
    if str(target).endswith('/dcent/sysupgrade/env-flip'):
        if fault == 'dropped_unlink': sys.exit(0)
        if fault == 'broken_link_unlink':
            target.unlink(missing_ok=True)
            target.symlink_to('/nonexistent-dcent-mirror-test-target')
            sys.exit(0)
        if fault == 'resurrect_removed' and target.is_file():
            saved=pathlib.Path(os.environ['WORKSPACE'])/'removed-receipt'
            shutil.copy2(target,saved)
    import subprocess
    sys.exit(subprocess.run(['/bin/rm',*sys.argv[1:]]).returncode)
else: sys.exit(91)
'''


class MirrorExecution(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="dcent-mirror-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.active = self.root / "active"
        self.store = self.root / "inactive-backing"
        self.workspace = self.root / "workspace"
        self.workspace.mkdir(mode=0o700)
        self.view = self.workspace / "inactive-data"
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.active.mkdir(mode=0o700)
        for directory in ("keys", "dcent"):
            (self.active / directory).mkdir(mode=0o700)
        note = self.active / "dcent/operator-note"
        note.write_bytes(b"operator data survives\n")
        note.chmod(0o600)
        self.seed(self.active, b"A" * 512)
        shutil.copytree(self.active, self.store, symlinks=True)
        self.seed(self.store, b"B" * 512)
        for suffix in ("overlay/etc/upper", "overlay/etc/work"):
            (self.store / suffix).mkdir(parents=True, mode=0o700)
        for tree in (self.active, self.store):
            for path in sorted(tree.rglob("*"), reverse=True):
                os.utime(path, (1700000000, 1700000000))
        for name in ("mount", "umount", "mv", "rm"):
            path = self.bin / name
            path.write_text(f"#!{sys.executable}\n" + MODEL)
            path.chmod(0o755)

    @staticmethod
    def seed(root: Path, payload: bytes):
        seed = root / "keys/random-seed"
        seed.write_bytes(payload)
        seed.chmod(0o600)
        marker = root / "keys/.random-seed.born"
        marker.write_text("v1 11111111-1111-1111-1111-111111111111 " + hashlib.sha256(payload).hexdigest())
        marker.chmod(0o600)

    def run_script(self, action: str, fault: str = ""):
        env = os.environ | {
            "PATH": str(self.bin) + os.pathsep + os.environ["PATH"],
            "FAULT": fault, "TRACE": str(self.root / "trace"),
            "JOURNAL": str(self.root / "journal"), "ATTACHED": str(self.root / "attached"),
            "MODE_FILE": str(self.root / "mode"), "WORKSPACE": str(self.workspace),
            "STORE": str(self.store), "PERSIST_SOURCE_ROOT": str(self.active),
            "PERSIST_MOUNT_ROOT": str(self.view), "PERSIST_HELPER": str(PERSIST),
            "SYSUPGRADE_ENV_FLIP_MIRROR": str(self.active / "dcent/sysupgrade/env-flip"),
            "INACTIVE_MTD": "8", "INACTIVE_FW": "2",
            "DCENT_SYSUPGRADE_LOCK_BOOT_ID": "11111111-1111-1111-1111-111111111111",
            "DCENT_SYSUPGRADE_LOCK_PID": "12345",
        }
        return subprocess.run(["sh", "-c", SHIMS + mirror_source() + action],
                              env=env, text=True, capture_output=True, check=False)

    def record(self, tree: Path):
        return tree / "dcent/sysupgrade/env-flip"

    def assert_pair(self, phase: str):
        a = self.record(self.active)
        b = self.record(self.store)
        self.assertEqual(a.read_bytes(), b.read_bytes())
        self.assertIn(f"phase={phase}\n", a.read_text())
        self.assertEqual(a.stat().st_mtime_ns, b.stat().st_mtime_ns)
        self.assertEqual((self.store / "keys/random-seed").read_bytes(), b"B" * 512)
        self.assertEqual((self.active / "dcent/operator-note").read_bytes(), b"operator data survives\n")
        self.assertFalse((self.root / "attached").exists())
        self.assertFalse(self.view.exists())

    def test_both_banks_are_durable_and_detached_before_first_env_store(self):
        result = self.run_script('_env_txn_arm && log ENV_STORE')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assert_pair("env-commit-armed")
        trace = (self.root / "trace").read_text().splitlines()
        self.assertLess(trace.index("verify:ro"), trace.index("detach"))
        self.assertLess(trace.index("detach"), trace.index("ENV_STORE"))

    def test_committed_publication_preserves_full_inventory_and_seed(self):
        result = self.run_script('_env_txn_arm && log ENV_STORE && _dcent_env_flip_mirror_write env-committed')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assert_pair("env-committed")

    def test_safe_abort_removes_both_receipts_before_disarming(self):
        result = self.run_script('_env_txn_arm && _dcent_env_flip_mirror_remove && dcent_sysupgrade_lock_abort_env_commit')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(self.record(self.active).exists())
        self.assertFalse(self.record(self.store).exists())
        self.assertFalse((self.root / "journal").exists())

    def test_acknowledged_unlink_without_absence_never_disarms(self):
        # These injected acknowledgements do not claim Linux rm lies. They
        # prove that the production helper independently admits desired state.
        for fault in ("dropped_unlink", "broken_link_unlink", "resurrect_removed"):
            with self.subTest(fault=fault):
                case = type(self)("test_safe_abort_removes_both_receipts_before_disarming")
                case.setUp()
                try:
                    action = '_env_txn_arm || exit 91\nFAULT=' + fault + '\n_dcent_env_flip_mirror_remove && dcent_sysupgrade_lock_abort_env_commit'
                    result = case.run_script(action)
                    self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertTrue((case.root / "journal").exists())
                    self.assertNotIn("abort", (case.root / "trace").read_text().splitlines())
                    receipt = case.record(case.active)
                    self.assertTrue(receipt.exists() or receipt.is_symlink())
                    if fault == "resurrect_removed":
                        self.assertTrue(case.record(case.store).exists())
                        self.assertIn("verify:ro", (case.root / "trace").read_text())
                finally:
                    case.doCleanups()

    def test_equal_corruption_after_remount_does_not_prove_publication(self):
        result = self.run_script('_env_txn_arm && log ENV_STORE', "equal_corrupt_publication")
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("ENV_STORE", (self.root / "trace").read_text())

    def test_storage_or_identity_failures_never_reach_an_env_store(self):
        for fault in ("attach", "identity", "rw_mount", "sync", "inactive_publish", "ro_verify", "detach"):
            with self.subTest(fault=fault):
                # Each fault needs a pristine isolated resource model.
                case = type(self)("test_both_banks_are_durable_and_detached_before_first_env_store")
                case.setUp()
                try:
                    result = case.run_script('_env_txn_arm && log ENV_STORE', fault)
                    self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertNotIn("ENV_STORE", (case.root / "trace").read_text())
                    self.assertEqual((case.root / "journal").exists(), fault != "inactive_publish")
                    if fault == "inactive_publish":
                        self.assertFalse(case.record(case.active).exists())
                        self.assertFalse(case.record(case.store).exists())
                finally:
                    case.doCleanups()

    def test_postflip_partial_publication_keeps_journal_and_refuses_reboot(self):
        source = WRITER.read_text()
        start = source.index("# OTA-4 dual-bank correction:")
        end = source.index('echo "  U-Boot env updated:', start)
        action = '_env_txn_arm || exit 92\nlog ENV_STORE\nFAULT=inactive_publish\n' + source[start:end] + '\nlog REBOOT\n'
        result = self.run_script(action)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("No automatic reboot", result.stdout)
        self.assertNotIn("REBOOT", (self.root / "trace").read_text())
        self.assertTrue((self.root / "journal").exists())
        self.assertIn("phase=env-committed", self.record(self.active).read_text())
        self.assertIn("phase=env-commit-armed", self.record(self.store).read_text())


if __name__ == "__main__":
    unittest.main()

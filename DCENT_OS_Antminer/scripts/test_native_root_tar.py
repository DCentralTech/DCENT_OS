"""Real rootless SquashFS metadata and hardlink packing regressions."""

import hashlib
import json
import os
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from native_zynq_sd.pack_root_tar import pack_root_tar


def fixture():
    def row(kind, inode, links=1, mode=0o755, uid=0):
        return {"kind": kind, "inode": inode, "nlink": links,
                "mode": mode, "uid": uid, "gid": uid}

    content = {"bin/daemon": b"fixed executable bytes\n", "var/www/empty": b""}
    entries = {"": row(1, 1, 4), "bin": row(1, 2, 2), "var": row(1, 3, 3),
               "var/www": row(1, 4, 2, 0o2775, 33)}
    for name, inode, uid in (("bin/daemon", 5, 0), ("var/www/empty", 6, 33)):
        entries[name] = {**row(2, inode, 2 if inode == 5 else 1, 0o755 if inode == 5 else 0o644, uid),
                         "bytes": len(content[name]), "sha256": hashlib.sha256(content[name]).hexdigest()}
    entries["bin/alias"] = dict(entries["bin/daemon"])
    entries["bin/link"] = {**row(3, 7, mode=0o777),
                           "target_hex": b"/tmp/nonexistent-target".hex()}
    return entries, content


class RootTarTests(unittest.TestCase):
    def test_actual_pack_preserves_target_ownership_links_modes_and_reproducibility(self):
        entries, content = fixture()
        # Producer selects the first sorted hardlink member as its data leader.
        content["bin/alias"] = content["bin/daemon"]
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            first = pack_root_tar(entries, content.__getitem__, parent / "first")
            second = pack_root_tar(entries, content.__getitem__, parent / "second")
            self.assertEqual(first["status"], "PASS")
            self.assertTrue(first["owned_process_group_absent"])
            self.assertEqual(first["inspection"]["hardlink_groups"], [["bin/alias", "bin/daemon"]])
            self.assertEqual(first["inspection"]["root"], second["inspection"]["root"])
            self.assertTrue(first["inspection"]["all_target_metadata_and_content_verified"])
            self.assertFalse(first["host_chown_extraction_mount_or_device_io"])

    def test_changed_source_retains_failed_job_without_packed_success(self):
        entries, _ = fixture()
        with tempfile.TemporaryDirectory() as directory:
            job = Path(directory) / "failed"
            with self.assertRaisesRegex(ValueError, "content changed"):
                pack_root_tar(entries, lambda name: b"changed", job)
            self.assertEqual(json.loads((job / "root-pack.json").read_text())["status"], "FAIL")
            self.assertFalse((job / "rootfs.squashfs").exists())

    def test_incomplete_hardlink_group_rejected_before_output_creation(self):
        entries, content = fixture()
        del entries["bin/alias"]
        with tempfile.TemporaryDirectory() as directory:
            job = Path(directory) / "invalid"
            with self.assertRaisesRegex(ValueError, "inode group"):
                pack_root_tar(entries, content.__getitem__, job)
            self.assertFalse(job.exists())

    def test_actual_TERM_before_spawn_assignment_retires_and_reaps_captured_child(self):
        entries, content = fixture()
        content["bin/alias"] = content["bin/daemon"]
        original = subprocess.Popen
        owned = []

        def interrupted_spawn(command, **kwargs):
            process = original([sys.executable, "-c", "import time; time.sleep(30)"], **kwargs)
            owned.append(process)
            # Actual repeated signals land after native spawn but before the
            # caller records its returned process: the difficult custody gap.
            os.kill(os.getpid(), signal.SIGTERM)
            os.kill(os.getpid(), signal.SIGTERM)
            return process

        with tempfile.TemporaryDirectory() as directory:
            job = Path(directory) / "interrupted"
            with patch("native_zynq_sd.pack_root_tar.subprocess.Popen", interrupted_spawn), self.assertRaisesRegex(ValueError, "received signal"):
                pack_root_tar(entries, content.__getitem__, job)
            result = json.loads((job / "root-pack.json").read_text())
            self.assertEqual(result["status"], "FAIL")
            self.assertTrue(result["owned_child_reaped"])
            self.assertTrue(result["owned_process_group_absent"])
            self.assertEqual(owned[0].returncode, -signal.SIGKILL)
            with self.assertRaises(ProcessLookupError):
                os.killpg(owned[0].pid, 0)


if __name__ == "__main__":
    unittest.main()

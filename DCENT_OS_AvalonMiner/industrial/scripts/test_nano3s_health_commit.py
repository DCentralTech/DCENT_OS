#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Host unit tests for dcent-nano3s-health-commit.sh."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest

SCRIPT = (
    Path(__file__).resolve().parents[1]
    / "meta-dcent-nano3s/recipes-support/dcent-nano3s-health-commit/files/dcent-nano3s-health-commit.sh"
)


def _write_exec(path: Path, body: str) -> None:
    path.write_text(body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


class Nano3sHealthCommitTests(unittest.TestCase):
    def _setup_env(
        self,
        root: Path,
        env_vars: dict[str, str],
        *,
        loaded_linux: str | None = "B",
        rootfs_mtd: int = 5,
        app_mtd: int = 7,
        status_ok: bool = True,
    ) -> tuple[dict[str, str], Path]:
        store = root / "env.json"
        store.write_text(json.dumps(env_vars))

        fw_printenv = root / "fw_printenv"
        _write_exec(
            fw_printenv,
            f"""#!/usr/bin/env python3
import json, sys
data = json.loads(open({str(store)!r}).read())
args = sys.argv[1:]
key = args[-1]
if key in data:
    print(data[key])
""",
        )

        fw_setenv = root / "fw_setenv"
        _write_exec(
            fw_setenv,
            f"""#!/usr/bin/env python3
import json, sys
data = json.loads(open({str(store)!r}).read())
args = sys.argv[1:]
idx = args.index("-s")
for line in open(args[idx + 1]).read().splitlines():
    if "=" in line:
        k, v = line.split("=", 1)
        data[k] = v
open({str(store)!r}, "w").write(json.dumps(data))
""",
        )

        status_bin = root / "dcent-nano3s-status"
        _write_exec(
            status_bin,
            "#!/bin/sh\n" + ("echo '{\"STATUS\":[{\"STATUS\":\"S\"}]}'\nexit 0\n" if status_ok else "exit 1\n"),
        )

        chosen = root / "chosen"
        chosen.mkdir()
        if loaded_linux is not None:
            (chosen / "dcent,loaded-linux-slot").write_bytes(loaded_linux.encode() + b"\x00")

        mounts = root / "mounts"
        mounts.write_text(
            "ubi0:ubi_rootfs_part / ubifs rw 0 0\n"
            "ubi1:ubi_app_part /mntapp/release ubifs rw 0 0\n"
        )

        mtd = root / "mtd"
        for idx, label in enumerate(
            ("uboot_a", "uboot_b", "linux_a", "linux_b", "rootfs_a", "rootfs_b", "app_a", "app_b")
        ):
            d = mtd / f"mtd{idx}"
            d.mkdir(parents=True)
            (d / "name").write_text(label + "\n")

        ubi = root / "ubi"
        for idx, mtd_num in ((0, rootfs_mtd), (1, app_mtd)):
            d = ubi / f"ubi{idx}"
            d.mkdir(parents=True)
            (d / "mtd_num").write_text(f"{mtd_num}\n")

        proc_env = {
            **os.environ,
            "DCENT_BOOT_CHOSEN": str(chosen),
            "DCENT_MOUNTS": str(mounts),
            "DCENT_MTD_SYSFS": str(mtd),
            "DCENT_UBI_SYSFS": str(ubi),
            "DCENT_FW_PRINTENV": str(fw_printenv),
            "DCENT_FW_SETENV": str(fw_setenv),
            "DCENT_STATUS_BIN": str(status_bin),
            "DCENT_HEALTH_CHECK_PROCS": "0",
            "DCENT_HEALTH_HOLD_SECS": "0",
            "DCENT_HEALTH_POLL_SECS": "0",
        }
        return proc_env, store

    def test_noop_when_no_trial_pending(self):
        with tempfile.TemporaryDirectory() as td:
            env, store = self._setup_env(
                Path(td),
                {
                    "dcent_trial_pending": "0",
                    "dcent_trial_attempts": "0",
                    "linux_partition": "A",
                    "rootfs_partition": "A",
                    "app_partition": "A",
                },
                loaded_linux=None,
                status_ok=False,
            )
            res = subprocess.run(["sh", str(SCRIPT)], env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(json.loads(store.read_text())["dcent_trial_pending"], "0")

    def test_commits_when_loaded_slot_mounts_and_status_are_healthy(self):
        with tempfile.TemporaryDirectory() as td:
            env, store = self._setup_env(
                Path(td),
                {
                    "dcent_trial_pending": "1",
                    "dcent_trial_attempts": "1",
                    "linux_partition": "B",
                    "rootfs_partition": "B",
                    "app_partition": "B",
                },
                loaded_linux="B",
                rootfs_mtd=5,
                app_mtd=7,
                status_ok=True,
            )
            res = subprocess.run(["sh", str(SCRIPT)], env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            after = json.loads(store.read_text())
            self.assertEqual(after["dcent_trial_pending"], "0")
            self.assertEqual(after["dcent_trial_attempts"], "0")

    def test_refuses_commit_on_slot_mismatch_ubi_mismatch_or_unhealthy_status(self):
        cases = [
            ("wrong_loaded_slot", dict(loaded_linux="A", rootfs_mtd=5, app_mtd=7, status_ok=True)),
            ("missing_loaded_slot", dict(loaded_linux=None, rootfs_mtd=5, app_mtd=7, status_ok=True)),
            ("wrong_rootfs_mtd", dict(loaded_linux="B", rootfs_mtd=4, app_mtd=7, status_ok=True)),
            ("wrong_app_mtd", dict(loaded_linux="B", rootfs_mtd=5, app_mtd=6, status_ok=True)),
            ("status_failed", dict(loaded_linux="B", rootfs_mtd=5, app_mtd=7, status_ok=False)),
        ]
        for label, kwargs in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as td:
                env, store = self._setup_env(
                    Path(td),
                    {
                        "dcent_trial_pending": "1",
                        "dcent_trial_attempts": "1",
                        "linux_partition": "B",
                        "rootfs_partition": "B",
                        "app_partition": "B",
                    },
                    **kwargs,
                )
                res = subprocess.run(["sh", str(SCRIPT)], env=env, capture_output=True, text=True)
                self.assertNotEqual(res.returncode, 0, f"{label} should refuse commit")
                after = json.loads(store.read_text())
                self.assertEqual(after["dcent_trial_pending"], "1")
                self.assertEqual(after["dcent_trial_attempts"], "1")


if __name__ == "__main__":
    unittest.main()

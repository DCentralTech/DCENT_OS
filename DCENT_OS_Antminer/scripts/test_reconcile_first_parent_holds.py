#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for reconcile_first_parent_holds.py against real git fixtures."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import check_release_holds as holds  # noqa: E402
import reconcile_first_parent_holds as reconciler  # noqa: E402


class ReconcileFixture:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.repo = root / "repo"
        self.repo.mkdir()
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update({
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "HOME": str(root),
            "LC_ALL": "C",
            "GIT_AUTHOR_NAME": "Fixture",
            "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
            "GIT_COMMITTER_NAME": "Fixture",
            "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        })
        self.clock = 1_750_000_000
        self.git("init", "-q")
        self.git("symbolic-ref", "HEAD", "refs/heads/main")
        self.git("config", "commit.gpgsign", "false")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@example.invalid")

    def git(self, *args: str) -> str:
        proc = subprocess.run(
            ["git", "-C", str(self.repo), *args],
            env=self.env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        if proc.returncode != 0:
            raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr.decode(errors='replace')}")
        return proc.stdout.decode("utf-8", "replace").strip()

    def _tick(self) -> None:
        self.clock += 60
        stamp = f"@{self.clock} +0000"
        self.env["GIT_AUTHOR_DATE"] = stamp
        self.env["GIT_COMMITTER_DATE"] = stamp

    def commit(self, subject: str, changes: dict[str, tuple[str, int] | str | None]) -> str:
        for rel, spec in sorted(changes.items()):
            full = self.repo / rel
            if spec is None:
                full.unlink()
                continue
            full.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(spec, tuple):
                body, mode = spec
                full.write_text(body, encoding="utf-8")
                os.chmod(full, mode)
            else:
                full.write_text(spec, encoding="utf-8")
        self.git("add", "-A")
        self._tick()
        self.git("commit", "-q", "--allow-empty", "--no-verify", "-m", subject)
        return self.git("rev-parse", "HEAD")

    def merge_no_ff(self, branch: str, subject: str) -> str:
        self._tick()
        self.git("merge", "-q", "--no-ff", "--no-edit", "-m", subject, branch)
        return self.git("rev-parse", "HEAD")

    def write_manifest(self, base: str, tree: str, paths: dict[str, dict]) -> Path:
        manifest = self.root / "expected.json"
        manifest.write_text(
            json.dumps({"schema": 1, "base": base, "tree": tree, "paths": paths}, indent=2),
            encoding="utf-8",
        )
        return manifest


class ReconcileFirstParentHoldsTests(unittest.TestCase):
    def _build_side_branch_scenario(self, root: Path) -> tuple[ReconcileFixture, str, Path]:
        fx = ReconcileFixture(root)
        base = fx.commit("base", {
            "keep.txt": "keep-base\n",
            "wp13/a.sh": ("#!/bin/sh\necho base\n", 0o755),
            "wp13/del.txt": "remove-me\n",
            "wp17/b.rs": "fn base() {}\n",
            "wp33/hold_later.md": "wp33-base\n",
        })
        # Replay HOLD commits on first-parent chain (including new file, modified exec file, deleted file).
        fx.commit("HOLD(WP-13): hold wp13 files", {
            "wp13/a.sh": ("#!/bin/sh\necho held-v1\n", 0o755),
            "wp13/new_file.txt": "brand-new\n",
            "wp13/del.txt": None,
        })
        fx.commit("HOLD(WP-17): hold wp17 file", {"wp17/b.rs": "fn held() {}\n"})
        fx.commit("HOLD(WP-33): hold wp33 doc", {"wp33/hold_later.md": "wp33-held\n"})
        manifest_tree = fx.git("rev-parse", "HEAD^{tree}")

        # Simulate side-branch RESOLVE merged via --no-ff (gets no first-parent credit!).
        fx.git("checkout", "-q", "-b", "lane/wp13")
        fx.commit("RESOLVE(WP-13): replace with verified fix", {
            "wp13/a.sh": ("#!/bin/sh\necho verified-v2\n", 0o755),
            "wp13/new_file.txt": "verified-new\n",
        })
        fx.git("checkout", "-q", "main")
        fx.merge_no_ff("lane/wp13", "Merge branch 'lane/wp13' into main")

        # Also simulate an edge-case open hold path that returned to BASE via a plain commit.
        fx.commit("plain: temporarily match base on wp17", {"wp17/b.rs": "fn base() {}\n"})

        manifest = fx.write_manifest(
            base,
            manifest_tree,
            {
                "keep.txt": {"part": "keep"},
                "wp13/a.sh": {"part": "hold:WP-13", "hold_wp": "WP-13"},
                "wp13/new_file.txt": {"part": "hold:WP-13", "hold_wp": "WP-13"},
                "wp13/del.txt": {"part": "hold:WP-13", "hold_wp": "WP-13"},
                "wp17/b.rs": {"part": "hold:WP-17", "hold_wp": "WP-17"},
                "wp33/hold_later.md": {"part": "hold:WP-33", "hold_wp": "WP-33"},
            },
        )
        return fx, base, manifest

    def test_dry_run_makes_no_commits_and_reports_exact_counts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-reconcile-dry-") as tmp:
            fx, base, manifest = self._build_side_branch_scenario(Path(tmp))
            head_before = fx.git("rev-parse", "HEAD")
            report = reconciler.reconcile(
                repo=str(fx.repo),
                expected=str(manifest),
                base_arg=base,
                exclude_wps=["WP-33"],
                dry_run=True,
            )
            self.assertEqual(fx.git("rev-parse", "HEAD"), head_before)
            self.assertTrue(report["dry_run"])
            self.assertEqual(report["wps_to_reconcile"], 2)
            self.assertEqual(report["total_open_paths"], 4)
            self.assertEqual(report["planned_commits"], 4)
            self.assertEqual([s["wp"] for s in report["steps"]], ["WP-13", "WP-17"])
            self.assertEqual(report["steps"][1]["equal_to_base_count"], 1)

    def test_execute_closes_all_holds_and_preserves_verified_tree_byte_exact(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-reconcile-exec-") as tmp:
            fx, base, manifest = self._build_side_branch_scenario(Path(tmp))
            tree_before = fx.git("rev-parse", "HEAD^{tree}")

            # Before reconciliation, --require-none-open MUST fail.
            pre = subprocess.run(
                [sys.executable, "-I", str(SCRIPT_DIR / "check_release_holds.py"),
                 "check", "-C", str(fx.repo), "--expected", str(manifest),
                 "--base", base, "--rev", "HEAD", "--require-none-open"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(pre.returncode, 1)

            # Reconcile ALL WPs cleanly.
            report = reconciler.reconcile(
                repo=str(fx.repo),
                expected=str(manifest),
                base_arg=base,
                dry_run=False,
            )
            self.assertEqual(report["holds_check"], "PASS")
            self.assertTrue(report["tree_unchanged"])
            self.assertEqual(fx.git("rev-parse", "HEAD^{tree}"), tree_before)
            self.assertEqual(fx.git("status", "--porcelain", "-uall"), "")
            # Executable mode on wp13/a.sh preserved byte-exact.
            self.assertTrue(os.access(fx.repo / "wp13/a.sh", os.X_OK))
            self.assertFalse((fx.repo / "wp13/del.txt").exists())
            self.assertEqual((fx.repo / "wp13/new_file.txt").read_text(encoding="utf-8"), "verified-new\n")

            # Now check_release_holds.py --require-none-open MUST PASS with 0 open holds, 0 violations!
            post = subprocess.run(
                [sys.executable, "-I", str(SCRIPT_DIR / "check_release_holds.py"),
                 "check", "-C", str(fx.repo), "--expected", str(manifest),
                 "--base", base, "--rev", "HEAD", "--require-none-open"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(post.returncode, 0, post.stdout + post.stderr)
            self.assertIn("violations: 0", post.stdout)
            self.assertIn("open holds: 0 in 0 WP(s)", post.stdout)

    def test_execute_scoped_with_exclude_leaves_excluded_wp_open(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-reconcile-excl-") as tmp:
            fx, base, manifest = self._build_side_branch_scenario(Path(tmp))
            tree_before = fx.git("rev-parse", "HEAD^{tree}")
            report = reconciler.reconcile(
                repo=str(fx.repo),
                expected=str(manifest),
                base_arg=base,
                exclude_wps=["WP-33"],
                dry_run=False,
            )
            self.assertEqual(fx.git("rev-parse", "HEAD^{tree}"), tree_before)
            self.assertEqual([s["wp"] for s in report["steps"]], ["WP-13", "WP-17"])
            # WP-13 and WP-17 pass --require-none-open; WP-33 remains open as intended.
            wp33 = subprocess.run(
                [sys.executable, "-I", str(SCRIPT_DIR / "check_release_holds.py"),
                 "check", "-C", str(fx.repo), "--expected", str(manifest),
                 "--base", base, "--rev", "HEAD", "--wp", "WP-33", "--require-none-open"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(wp33.returncode, 1)

    def test_refuses_dirty_tree_and_existing_violations(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-reconcile-refuse-") as tmp:
            fx, base, manifest = self._build_side_branch_scenario(Path(tmp))
            (fx.repo / "dirty.tmp").write_text("untracked\n", encoding="utf-8")
            with self.assertRaisesRegex(reconciler.ReconcileError, "dirty"):
                reconciler.reconcile(repo=str(fx.repo), expected=str(manifest), base_arg=base, dry_run=False)
            (fx.repo / "dirty.tmp").unlink()

            # Introduce an illegal HOLD violation (plain commit touching unheld hold path).
            fx2_dir = Path(tmp) / "v2"
            fx2_dir.mkdir()
            fx2 = ReconcileFixture(fx2_dir)
            b2 = fx2.commit("base", {"x.txt": "base\n"})
            fx2.commit("plain: illegal edit to hold path", {"x.txt": "bad\n"})
            m2 = fx2.write_manifest(b2, fx2.git("rev-parse", "HEAD^{tree}"), {
                "x.txt": {"part": "hold:WP-10", "hold_wp": "WP-10"},
            })
            with self.assertRaisesRegex(reconciler.ReconcileError, "violation"):
                reconciler.reconcile(repo=str(fx2.repo), expected=str(m2), base_arg=b2, dry_run=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)

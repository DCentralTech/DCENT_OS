#!/usr/bin/env python3
"""Execute release rendering and retained guards without updater/device I/O."""
from __future__ import annotations

import importlib.util
import contextlib
import io
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS = Path(__file__).resolve().parent
EXTERNAL = SCRIPTS.parent / "br2_external_dcentos"
SOURCE = EXTERNAL / "board/zynq/rootfs-overlay/usr/sbin/sysupgrade"
RENDERER = SCRIPTS / "lib/sysupgrade_release_render.py"
spec = importlib.util.spec_from_file_location("release_render", RENDERER)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class ReleaseRenderTests(unittest.TestCase):
    def setUp(self):
        self.raw = SOURCE.read_text()
        self.rendered = module.render_writer(self.raw)
        self.temporary = tempfile.TemporaryDirectory(prefix="dcent-release-render-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def run_shell(self, source, **extra):
        return subprocess.run(["sh", "-c", source], env=dict(os.environ, **extra),
                              capture_output=True, text=True, timeout=15)

    def test_real_postbuilds_render_identical_hook_free_syntax_valid_writer(self):
        for board in ("zynq", "zynq/am2-s19jpro"):
            with self.subTest(board=board):
                target = self.root / board.replace("/", "-")
                writer = target / "usr/sbin/sysupgrade"
                writer.parent.mkdir(parents=True)
                writer.write_text(self.raw)
                post = (EXTERNAL / "board" / board / "post-build.sh").read_text()
                match = re.search(r"(?ms)^strip_sysupgrade_offline_harness\(\) \{\n.*?^\}", post)
                self.assertIsNotNone(match)
                run = self.run_shell(match[0] + "\nstrip_sysupgrade_offline_harness\n",
                                     TARGET_DIR=str(target), BR2_EXTERNAL_DCENTOS_PATH=str(EXTERNAL))
                self.assertEqual(run.returncode, 0, run.stderr)
                self.assertEqual(writer.read_text(), self.rendered)
                self.assertEqual(writer.stat().st_mode & 0o777, 0o755)
                self.assertEqual(subprocess.run(["sh", "-n", str(writer)], capture_output=True).returncode, 0)
                for token in module.FORBIDDEN:
                    self.assertNotIn(token, writer.read_text())

    def test_already_rendered_writer_is_idempotent(self):
        self.assertEqual(module.render_writer(self.rendered), self.rendered)

    def deploy_fragment(self):
        start = self.rendered.index('    if [ "${DCENT_SYSUPGRADE_DEPLOY_LOCK_HELD:-0}" != "1" ]; then')
        end = self.rendered.index('\nif [ ! -r "$PERSIST_HELPER" ]', start)
        return self.rendered[start:end]

    def test_rendered_deploy_guard_refuses_missing_helper_and_foreign_parent(self):
        for held in ("0", "1"):
            with self.subTest(held=held):
                result = self.run_shell(self.deploy_fragment(),
                                        DEPLOY_LOCK_HELPER=str(self.root / "absent-lock"),
                                        DCENT_SYSUPGRADE_DEPLOY_LOCK_HELD=held)
                self.assertEqual(result.returncode, 1)
                self.assertIn("Error:", result.stdout)

    def test_rendered_deploy_guard_executes_exclusion_owner(self):
        helper = self.root / "lock"
        trace = self.root / "lock-argv"
        helper.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$TRACE"\nexit 0\n')
        helper.chmod(0o700)
        result = self.run_shell(self.deploy_fragment(), DEPLOY_LOCK_HELPER=str(helper),
                                DCENT_SYSUPGRADE_DEPLOY_LOCK_HELD="0", TRACE=str(trace))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(trace.read_text().splitlines()[:3],
                         ["--", "env", "DCENT_SYSUPGRADE_DEPLOY_LOCK_HELD=1"])

    def upgrade_fragment(self):
        start = self.rendered.index('    [ -r "$DEPLOY_UPGRADE_GUARD" ] || {')
        end = self.rendered.index('\nif [ "$FORCE" -eq 0 ]; then', start)
        return self.rendered[start:end]

    def test_rendered_upgrade_guard_is_executed_and_failed_disposition_refuses(self):
        guard = self.root / "guard"
        trace = self.root / "guard-trace"
        missing = self.run_shell(self.upgrade_fragment(), DEPLOY_UPGRADE_GUARD=str(guard))
        self.assertEqual(missing.returncode, 1)
        for code in (0, 1):
            with self.subTest(guard_result=code):
                guard.write_text('dcent_deploy_upgrade_guard() {\n'
                                 'printf invoked > "$TRACE"\n'
                                 f'return {code}\n' + '}\n')
                result = self.run_shell(self.upgrade_fragment(),
                                        DEPLOY_UPGRADE_GUARD=str(guard), TRACE=str(trace))
                self.assertEqual(result.returncode, code, result.stderr)
                self.assertEqual(trace.read_text(), "invoked")

    def test_unknown_hook_forms_and_missing_production_guards_fail_closed(self):
        cases = [self.raw.replace(module.POSITIVE, module.POSITIVE.replace('"1"', '"2"'), 1),
                 self.raw + '\n# DCENT_SYSUPGRADE_OFFLINE_MARKER\n',
                 self.raw.replace(module.GUARDS[0], ': removed_exclusion', 1),
                 self.raw.replace(module.GUARDS[2], ': removed_upgrade_guard', 1)]
        for source in cases:
            with self.subTest(source_suffix=source[-50:]):
                with self.assertRaises(ValueError):
                    module.render_writer(source)

    def test_cli_refusal_preserves_original_unknown_hook_and_symlink_target(self):
        original = self.raw + '\n# DCENT_SYSUPGRADE_OFFLINE_MARKER\n'
        writer = self.root / "writer"
        writer.write_text(original)
        result = subprocess.run(["python3", str(RENDERER), str(writer)], capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(writer.read_text(), original)
        link = self.root / "link"
        link.symlink_to(writer)
        result = subprocess.run(["python3", str(RENDERER), str(link)], capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(link.is_symlink())
        self.assertEqual(writer.read_text(), original)

    def test_valid_hook_heredoc_cannot_produce_or_publish_invalid_shell(self):
        boundary = '    BOOT_ID_PATH="${DCENT_SYSUPGRADE_BOOT_ID_PATH:-$BOOT_ID_PATH}"\nfi\n'
        self.assertIn(boundary, self.raw)
        source = self.raw.replace(boundary, boundary[:-3]
                                  + "cat <<'DCENT_TEST_BODY'\nfi\nDCENT_TEST_BODY\nfi\n", 1)
        self.assertEqual(subprocess.run(["sh", "-n"], input=source, text=True,
                                        capture_output=True).returncode, 0)
        with self.assertRaisesRegex(ValueError, "heredoc"):
            module.render_writer(source)
        writer = self.root / "writer-heredoc"
        writer.write_text(source)
        result = subprocess.run(["python3", str(RENDERER), str(writer)], capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(writer.read_text(), source)

    def test_commented_guards_and_invalid_emitted_shell_are_refused(self):
        cases = [self.raw + '\nfi\n', self.raw.replace('. "$DEPLOY_UPGRADE_GUARD"',
                                                        '# . "$DEPLOY_UPGRADE_GUARD"', 1)]
        for source in cases:
            with self.subTest(source_suffix=source[-40:]):
                with self.assertRaises(ValueError):
                    module.render_writer(source)

    def test_edit_during_temporary_output_write_is_preserved(self):
        writer = self.root / "raced-writer"
        writer.write_text(self.raw)
        replacement = self.raw + '\n# independently updated source\n'
        original_create = module.tempfile.mkstemp

        def racing_create(*args, **kwargs):
            result = original_create(*args, **kwargs)
            writer.write_text(replacement)
            return result

        with mock.patch.object(module.tempfile, "mkstemp", side_effect=racing_create), \
                mock.patch.object(sys, "argv", [str(RENDERER), str(writer)]), \
                contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as error:
                module.main()
        self.assertEqual(error.exception.code, 2)
        self.assertEqual(writer.read_text(), replacement)
        self.assertEqual(list(self.root.glob('.sysupgrade-render-*')), [])


if __name__ == "__main__":
    unittest.main()

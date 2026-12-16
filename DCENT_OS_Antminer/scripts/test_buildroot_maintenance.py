"""Unrun tiny ordinary Git fixtures; no Buildroot clone, build or vendor calls."""
import copy
import difflib
import hashlib
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest

import buildroot_maintenance as subject


class MaintenanceFixtures(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="buildroot-maintenance-fixture-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "checkout"
        self.root.mkdir()
        self.env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null",
                        GIT_TERMINAL_PROMPT="0", HOME=str(self.base))
        self.git("init", "-q")
        self.git("config", "user.name", "maintenance-fixture")
        self.git("config", "user.email", "maintenance-fixture.invalid")
        self.old = {
            subject.PATHS[0]: b"# authored fixture\nLIBOPENSSL_VERSION = 3.6.0\n",
            subject.PATHS[1]: b"old-archive-hash  openssl-3.6.0.tar.gz\nlicense-stays\n",
            subject.PATHS[2]: b"authored redundant patch fixture\n",
        }
        self.new = {
            subject.PATHS[0]: b"# authored fixture\nLIBOPENSSL_VERSION = 3.6.5\n",
            subject.PATHS[1]: b"new-archive-hash  openssl-3.6.5.tar.gz\nlicense-stays\n",
        }
        for name, body in dict(self.old, Makefile=b"authored nonexecuted fixture\n").items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(body)
            path.chmod(0o644)
        self.git("add", ".")
        self.git("-c", "commit.gpgsign=false", "commit", "-q", "-m", "private authored fixture")
        commit = self.git("rev-parse", "HEAD").decode().strip()
        patch = b"".join("".join(difflib.unified_diff(
            self.old[name].decode().splitlines(True), self.new.get(name, b"").decode().splitlines(True),
            fromfile="a/" + name, tofile="b/" + name if name in self.new else "/dev/null",
        )).encode() for name in subject.PATHS)
        # Only this private algorithm fixture substitutes its newly created
        # base object. The real CLI has no commit/policy override.
        self.policy = {
            "base_commit": commit, "patch_sha256": hashlib.sha256(patch).hexdigest(),
            "_patch": patch, "_bodies": self.new,
            "actions": [{"path": name, "action": "replace" if name in self.new else "delete",
                         "before_sha256": hashlib.sha256(self.old[name]).hexdigest(),
                         "after_sha256": hashlib.sha256(self.new[name]).hexdigest() if name in self.new else None}
                        for name in subject.PATHS],
        }

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.root), *args], env=self.env,
                              check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5).stdout

    def assert_old(self):
        self.assertEqual({name: (self.root / name).read_bytes() for name in subject.PATHS}, self.old)

    def test_fresh_apply_exact_postimages_and_old_open_inode_preserved(self):
        before_head = self.git("rev-parse", "HEAD")
        (self.root / ".git/info/exclude").write_bytes(b"")
        with (self.root / subject.PATHS[0]).open("rb") as old:
            result = subject.apply(self.root, self.policy)
            self.assertEqual(old.read(), self.old[subject.PATHS[0]])
            self.assertEqual(os.fstat(old.fileno()).st_nlink, 0)
        self.assertEqual(result["state"], "approved-maintenance")
        self.assertTrue(result["changed"])
        self.assertEqual(self.git("rev-parse", "HEAD"), before_head)
        for name, body in self.new.items():
            self.assertEqual((self.root / name).read_bytes(), body)
            self.assertEqual(stat.S_IMODE((self.root / name).stat().st_mode), 0o644)
        self.assertFalse((self.root / subject.PATHS[2]).exists())
        self.assertEqual((self.root / "Makefile").read_bytes(), b"authored nonexecuted fixture\n")

    def test_second_apply_is_idempotent_and_verify_does_not_rewrite(self):
        subject.apply(self.root, self.policy)
        before = {name: subject.meta((self.root / name).lstat()) for name in self.new}
        self.assertFalse(subject.apply(self.root, self.policy)["changed"])
        self.assertEqual(subject.inspect(self.root, self.policy)["patch_sha256"], self.policy["patch_sha256"])
        self.assertEqual({name: subject.meta((self.root / name).lstat()) for name in self.new}, before)

    def test_readonly_retained_hardlink_is_accepted_unchanged_and_alias_drift_refuses(self):
        name = "package/libopenssl/0001-authored-retained.patch"
        path = self.root / name
        body = b"authored retained fixture, never executed\n"
        path.write_bytes(body)
        path.chmod(0o644)
        self.git("add", name)
        self.git("-c", "commit.gpgsign=false", "commit", "-q", "-m", "private retained fixture")
        self.policy["base_commit"] = self.git("rev-parse", "HEAD").decode().strip()
        self.policy["retained_sha256"] = {name: hashlib.sha256(body).hexdigest()}
        alias = self.base / "retained-public-alias"
        os.link(path, alias)
        before = subject.meta(path.lstat())
        self.assertEqual(before[5], 2)
        self.assertEqual(subject.inspect(self.root, self.policy)["state"], "base-clean")
        subject.apply(self.root, self.policy)
        self.assertEqual(subject.inspect(self.root, self.policy)["state"], "approved-maintenance")
        self.assertEqual(subject.meta(path.lstat()), before)
        self.assertEqual(subject.meta(alias.lstat()), before)
        self.assertEqual(alias.read_bytes(), body)
        recipes = {key: subject.meta((self.root / key).lstat()) for key in self.new}
        alias.write_bytes(b"changed through retained alias\n")
        with self.assertRaisesRegex(ValueError, "retained upstream patch differs"):
            subject.apply(self.root, self.policy)
        self.assertEqual({key: subject.meta((self.root / key).lstat()) for key in self.new}, recipes)

    def test_wrong_base_refuses_before_mutation(self):
        policy = dict(self.policy, base_commit="0" * 40)
        with self.assertRaisesRegex(ValueError, "HEAD differs"):
            subject.apply(self.root, policy)
        self.assert_old()

    def test_staged_modification_refuses_before_mutation(self):
        (self.root / "Makefile").write_bytes(b"unexpected staged source\n")
        self.git("add", "Makefile")
        with self.assertRaisesRegex(ValueError, "staged source"):
            subject.apply(self.root, self.policy)
        self.assert_old()

    def test_untracked_source_refuses_before_mutation(self):
        (self.root / "local.mk").write_bytes(b"untracked source\n")
        with self.assertRaisesRegex(ValueError, "other tracked/untracked"):
            subject.apply(self.root, self.policy)
        self.assert_old()

    def test_unrelated_tracked_change_refuses_before_mutation(self):
        (self.root / "Makefile").write_bytes(b"unexpected source\n")
        with self.assertRaisesRegex(ValueError, "other tracked/untracked"):
            subject.apply(self.root, self.policy)
        self.assert_old()

    def test_assume_unchanged_cannot_hide_an_unrelated_change(self):
        self.git("update-index", "--assume-unchanged", "Makefile")
        (self.root / "Makefile").write_bytes(b"hidden tracked source change\n")
        with self.assertRaisesRegex(ValueError, "index flags forbidden"):
            subject.apply(self.root, self.policy)
        self.assert_old()

    def test_local_excludes_cannot_hide_an_untracked_source(self):
        (self.root / ".git/info/exclude").write_bytes(b"local.mk\n")
        (self.root / "local.mk").write_bytes(b"hidden untracked source\n")
        with self.assertRaisesRegex(ValueError, "exclusion rules forbidden"):
            subject.apply(self.root, self.policy)
        self.assert_old()

    def test_partial_previous_maintenance_is_not_completed_silently(self):
        name = subject.PATHS[0]
        (self.root / name).write_bytes(self.new[name])
        with self.assertRaisesRegex(ValueError, "only exact"):
            subject.apply(self.root, self.policy)
        self.assertEqual((self.root / name).read_bytes(), self.new[name])
        self.assertEqual((self.root / subject.PATHS[1]).read_bytes(), self.old[subject.PATHS[1]])
        self.assertTrue((self.root / subject.PATHS[2]).exists())

    def test_modified_approved_postimage_is_not_overwritten(self):
        subject.apply(self.root, self.policy)
        name = subject.PATHS[0]
        (self.root / name).write_bytes(b"altered approved source\n")
        with self.assertRaisesRegex(ValueError, "recipe bytes/mode"):
            subject.apply(self.root, self.policy)
        self.assertEqual((self.root / name).read_bytes(), b"altered approved source\n")

    def test_nonexecutability_mode_drift_refuses(self):
        (self.root / subject.PATHS[0]).chmod(0o640)
        with self.assertRaisesRegex(ValueError, "recipe bytes/mode"):
            subject.apply(self.root, self.policy)
        self.assert_old()

    def test_hardlink_and_symlink_inputs_are_not_mutated(self):
        name = subject.PATHS[0]
        path = self.root / name
        alias = self.base / "external-alias"
        os.link(path, alias)
        with self.assertRaisesRegex(ValueError, "unique regular"):
            subject.apply(self.root, self.policy)
        self.assertEqual(alias.read_bytes(), self.old[name])
        alias.unlink()
        path.unlink()
        alias.write_bytes(self.old[name])
        path.symlink_to(alias)
        with self.assertRaises((ValueError, OSError)):
            subject.apply(self.root, self.policy)
        self.assertEqual(alias.read_bytes(), self.old[name])

    def test_ignored_subtree_of_parent_monorepo_is_not_a_vendor_checkout(self):
        nested = self.root / "ignored-vendor"
        nested.mkdir()
        with self.assertRaisesRegex(ValueError, "own Git checkout"):
            subject.apply(nested, self.policy)
        self.assert_old()

    def composed_fixture(self):
        name = subject.NCURSES_PATH
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        body = b"authored ncurses preimage fixture; never executed\n"
        path.write_bytes(body)
        path.chmod(0o644)
        self.git("add", name)
        self.git("-c", "commit.gpgsign=false", "commit", "-q", "-m", "private composed fixture")
        before = dict(self.old, **{name: body})
        after = dict(self.new, **{name: subject.load_policy(profile=subject.COMPOSED_PROFILE)["_bodies"][name]})
        patch = b"".join("".join(difflib.unified_diff(
            before[key].decode().splitlines(True), after.get(key, b"").decode().splitlines(True),
            fromfile="a/" + key, tofile="b/" + key if key in after else "/dev/null",
        )).encode() for key in before)
        policy = {"base_commit": self.git("rev-parse", "HEAD").decode().strip(),
                  "patch_sha256": hashlib.sha256(patch).hexdigest(), "_patch": patch,
                  "_bodies": after, "_checkout_policy": subject.COMPOSED_POLICY,
                  "actions": [{"path": key, "action": "replace" if key in after else "delete",
                               "before_sha256": hashlib.sha256(value).hexdigest(),
                               "after_sha256": hashlib.sha256(after[key]).hexdigest() if key in after else None}
                              for key, value in before.items()]}
        return policy, before, after

    def test_fixed_profiles_load_exact_v1_and_qualified_composed_ncurses(self):
        old = subject.load_policy()
        new = subject.load_policy(profile=subject.COMPOSED_PROFILE)
        self.assertEqual([row["path"] for row in old["actions"]], list(subject.PATHS))
        self.assertNotIn("_checkout_policy", old)
        self.assertEqual([row["path"] for row in new["actions"]], [*subject.PATHS, subject.NCURSES_PATH])
        self.assertEqual(hashlib.sha256(new["_bodies"][subject.NCURSES_PATH]).hexdigest(),
                         "056704515d1a812fe4d91b9fecf401adbc90e830a64615bd63310c75e89d64d0")
        with self.assertRaisesRegex(ValueError, "known maintenance profile"):
            subject.load_policy(profile="unreviewed")

    def test_composed_apply_preserves_exact_ncurses_body_and_base_modes(self):
        policy, _before, after = self.composed_fixture()
        result = subject.apply(self.root, policy)
        self.assertEqual(result["checkout_policy"], subject.COMPOSED_POLICY)
        for name, body in after.items():
            self.assertEqual((self.root / name).read_bytes(), body)
            self.assertEqual(stat.S_IMODE((self.root / name).stat().st_mode), 0o644)
        self.assertEqual(subject.inspect(self.root, policy)["state"], "approved-maintenance")

    def test_composed_second_apply_and_verify_do_not_rewrite(self):
        policy, _before, after = self.composed_fixture()
        subject.apply(self.root, policy)
        rows = {name: subject.meta((self.root / name).lstat()) for name in after}
        self.assertFalse(subject.apply(self.root, policy)["changed"])
        subject.inspect(self.root, policy)
        self.assertEqual({name: subject.meta((self.root / name).lstat()) for name in after}, rows)

    def test_v1_profile_refuses_composed_checkout(self):
        policy, _before, _after = self.composed_fixture()
        subject.apply(self.root, policy)
        legacy = dict(policy, actions=policy["actions"][:3], _bodies=self.new)
        legacy["_patch"] = self.policy["_patch"]
        legacy["patch_sha256"] = self.policy["patch_sha256"]
        legacy.pop("_checkout_policy")
        with self.assertRaisesRegex(ValueError, "only exact"):
            subject.inspect(self.root, legacy)

    def test_composed_profile_refuses_unrelated_source_delta(self):
        policy, before, _after = self.composed_fixture()
        (self.root / "Makefile").write_bytes(b"unrelated source change\n")
        with self.assertRaisesRegex(ValueError, "other tracked/untracked"):
            subject.apply(self.root, policy)
        self.assertEqual({name: (self.root / name).read_bytes() for name in before}, before)

    def test_composed_profile_refuses_modified_ncurses_preimage(self):
        policy, before, _after = self.composed_fixture()
        (self.root / subject.NCURSES_PATH).write_bytes(b"foreign ncurses source\n")
        with self.assertRaisesRegex(ValueError, "only exact"):
            subject.apply(self.root, policy)
        self.assertEqual({name: (self.root / name).read_bytes() for name in self.old}, self.old)
        self.assertEqual((self.root / subject.NCURSES_PATH).read_bytes(), b"foreign ncurses source\n")

    def test_composed_profile_refuses_modified_ncurses_postimage(self):
        policy, _before, after = self.composed_fixture()
        subject.apply(self.root, policy)
        (self.root / subject.NCURSES_PATH).write_bytes(b"altered composed source\n")
        with self.assertRaisesRegex(ValueError, "recipe bytes/mode"):
            subject.apply(self.root, policy)
        self.assertEqual((self.root / subject.NCURSES_PATH).read_bytes(), b"altered composed source\n")
        self.assertEqual({name: (self.root / name).read_bytes() for name in self.new}, self.new)

    def test_patch_identity_must_describe_actual_preimages_and_postimages(self):
        policy = copy.deepcopy(self.policy)
        policy["_patch"] = b"not the exact delta\n"
        policy["patch_sha256"] = hashlib.sha256(policy["_patch"]).hexdigest()
        with self.assertRaisesRegex(ValueError, "exact HEAD-to-postimage"):
            subject.apply(self.root, policy)
        self.assert_old()


if __name__ == "__main__":
    unittest.main()

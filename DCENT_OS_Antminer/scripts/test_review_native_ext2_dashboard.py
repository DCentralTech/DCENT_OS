#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Keep the exact successor review scoped to independently reviewed file content."""
from copy import deepcopy
import hashlib
import json
import unittest

import review_native_ext2_dashboard as review
import review_native_ext2_runtime as runtime


class DashboardReviewTests(unittest.TestCase):
    def setUp(self):
        self.server = "root/web/server.py"
        self.predecessor = {name: {"kind": "file", "mode": 0o755, "uid": 0, "gid": 0,
                                  "hardlinks": [name], **review.ext2.pin(name.encode())}
                            for name in (self.server, review.SUPERVISOR, review.PROVENANCE)}
        self.replacements = {self.server: review.ext2.pin(b"new dashboard"),
                             review.PROVENANCE: review.ext2.pin(b"independently reviewed provenance")}
        self.successor = deepcopy(self.predecessor)
        for name, pin in self.replacements.items():
            self.successor[name].update(pin)

    def test_exact_bodies_and_predecessor_metadata_qualify(self):
        self.assertEqual(set(review.reviewed_delta(self.predecessor, self.successor, self.replacements)),
                         set(self.replacements))

    def test_unreviewed_change_or_extra_path_refuses(self):
        for name in (review.SUPERVISOR, self.server, review.PROVENANCE):
            with self.subTest(name=name):
                candidate = deepcopy(self.successor)
                candidate[name].update(review.ext2.pin(b"foreign replacement"))
                with self.assertRaisesRegex(ValueError, "unreviewed ext2 content"):
                    review.reviewed_delta(self.predecessor, candidate, self.replacements)
        with self.assertRaisesRegex(ValueError, "path set differs"):
            review.reviewed_delta(self.predecessor, {**self.successor, "etc/init.d/extra": {}}, self.replacements)

    def test_approved_body_cannot_change_mode_owner_or_hardlink(self):
        for change in ({"mode": 0o777}, {"uid": 1}, {"hardlinks": [self.server, "root/web/alias"]}):
            with self.subTest(change=change):
                candidate = deepcopy(self.successor)
                candidate[self.server].update(change)
                with self.assertRaisesRegex(ValueError, "file custody"):
                    review.reviewed_delta(self.predecessor, candidate, self.replacements)

    def test_runtime_role_replacements_bind_exact_daemon_links_and_checksums(self):
        bodies = {name: name.encode() for name in runtime.ROLES}
        pins, replacements = runtime.runtime_replacements(bodies)
        alias = replacements[runtime.DAEMON_ALIAS]
        daemon = replacements[runtime.DAEMON]
        self.assertEqual(alias, daemon)
        self.assertEqual(daemon, review.ext2.pin(bodies["dcentrald"]))
        md5 = hashlib.md5(bodies["dcentrald"], usedforsecurity=False).hexdigest() + "\n"
        self.assertEqual(replacements["etc/dcentos/dcentrald.md5"], review.ext2.pin(md5.encode()))
        inputs = (json.dumps(pins, indent=2) + "\n").encode()
        self.assertEqual(replacements["etc/dcentos/bm1396-runtime-inputs.json"], review.ext2.pin(inputs))
        for family in ("c43", "bm1391"):
            with self.subTest(family=family):
                _, family_replacements = runtime.runtime_replacements(bodies, family=family)
                path = f"etc/dcentos/{family}-runtime-inputs.json"
                self.assertEqual(family_replacements[path], review.ext2.pin(inputs))
                self.assertNotIn("etc/dcentos/bm1396-runtime-inputs.json", family_replacements)

    def test_only_declared_runtime_links_may_share_a_changed_body(self):
        names = sorted((runtime.DAEMON, runtime.DAEMON_ALIAS))
        old = {name: {"kind": "file", "uid": 0, "mode": 0o755, "hardlinks": names,
                      **review.ext2.pin(b"previous daemon")} for name in names}
        replacements = {name: review.ext2.pin(b"new daemon") for name in names}
        changed = {name: {**row, **replacements[name]} for name, row in old.items()}
        with self.assertRaisesRegex(ValueError, "file custody"):
            review.reviewed_delta(old, changed, replacements)
        authorized_links = {name: names for name in names}
        self.assertEqual(set(review.reviewed_delta(old, changed, replacements, approved_links=authorized_links)),
                         set(names))
        changed[names[0]]["hardlinks"] = [names[0]]
        with self.assertRaisesRegex(ValueError, "file custody"):
            review.reviewed_delta(old, changed, replacements, approved_links=authorized_links)


if __name__ == "__main__":
    unittest.main()

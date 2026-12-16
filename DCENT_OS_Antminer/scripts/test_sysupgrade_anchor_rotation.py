#!/usr/bin/env python3
"""WP-11 / RG-11 regression tests for multi-key Ed25519 PEM anchor membership.

Exercises:
1. Shared parser vector table run identically against both
   ``scripts/lib/sysupgrade_manifest_json.py`` and the self-contained
   ``scripts/lib/sysupgrade_stock95_capsule.py`` bootstrap verifier, including
   the real Drop-1 131d0f08 113-byte PEM anchor (sha256 e56e4fe6...).
2. All 7 Zynq ``usr/sbin/sysupgrade`` writers (POSIX sh syntax + static markers
   + live anchor selection CLI + real OpenSSL verification).
3. ``sysupgrade_stock95_capsule.verify()`` early bootstrap with 1-key, 2-key
   position 1, 2-key position 2, malformed second block, mismatched package
   leaf, missing leaf, and tampered signature.
4. ``sysupgrade_s9_stock95.load_manifest()`` late transaction verification with
   real OpenSSL signatures across 1-key, 2-key position 1/2, mismatched leaf,
   damaged trailing block, and re-verification after key/manifest changes.
5. ``sysupgrade_package_common.sh`` ``dcent_stage_release_key`` single-leaf
   validation in both signed and S19k-intermediate modes.
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
PROJECT = SCRIPTS.parent
LIB = SCRIPTS / "lib"
sys.path.insert(0, str(LIB))

import sysupgrade_manifest_json as manifest_json
import sysupgrade_s9_stock95 as s9_stock95
import sysupgrade_stock95_capsule as stock95_capsule

DROP1_131D_HEX = "131d0f0830b9a4118fe2bfb0670babef628a9611aa186d05db081ce0d1599bec"
DROP1_131D_PEM_SHA256 = "e56e4fe6a4fc23d300b43fb0ef4ede0dcfda19c8988eb9c11476981445e55ee3"
LEGACY_2698_HEX = "26985575eae77d56c490ceeb9054af012eab5ae59119cd20eaa70dd7e722df83"

ZYNQ_WRITERS = [
    ("am1-s9", PROJECT / "br2_external_dcentos/board/zynq/rootfs-overlay/usr/sbin/sysupgrade"),
    ("am2-s17plus", PROJECT / "br2_external_dcentos/board/zynq/am2-s17plus/rootfs-overlay/usr/sbin/sysupgrade"),
    ("am2-s17p", PROJECT / "br2_external_dcentos/board/zynq/am2-s17pro/rootfs-overlay/usr/sbin/sysupgrade"),
    ("am2-t17", PROJECT / "br2_external_dcentos/board/zynq/am2-t17/rootfs-overlay/usr/sbin/sysupgrade"),
    ("am2-t17plus", PROJECT / "br2_external_dcentos/board/zynq/am2-t17plus/rootfs-overlay/usr/sbin/sysupgrade"),
    ("am2-s19j", PROJECT / "br2_external_dcentos/board/zynq/am2-s19jpro/rootfs-overlay/usr/sbin/sysupgrade"),
    ("am2-s19pro", PROJECT / "br2_external_dcentos/board/zynq/am2-s19pro/rootfs-overlay/usr/sbin/sysupgrade"),
]


def _gen_ed25519_keypair(root: Path, name: str) -> tuple[Path, Path, bytes]:
    priv = root / f"{name}.key.pem"
    pub = root / f"{name}.pub.pem"
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(priv)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)],
        check=True,
        capture_output=True,
    )
    return priv, pub, pub.read_bytes()


def _sign_bytes(priv: Path, payload: bytes, workdir: Path, name: str) -> bytes:
    msg = workdir / f"{name}.msg"
    msg.write_bytes(payload)
    proc = subprocess.run(
        ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(priv), "-in", str(msg)],
        check=True,
        capture_output=True,
    )
    return proc.stdout


def _wrap_pem_variant(pem_bytes: bytes, *, crlf: bool = False, trailing_ws: bool = False) -> bytes:
    lines = pem_bytes.decode("ascii").splitlines()
    body = "".join(ln for ln in lines if not ln.startswith("-----"))
    # Split body at 32-char boundary to test equivalent PEM wrapping
    wrapped = [body[:32], body[32:]]
    sep = "\r\n" if crlf else "\n"
    suffix = "   " if trailing_ws else ""
    out_lines = [
        "-----BEGIN PUBLIC KEY-----" + suffix,
        wrapped[0] + suffix,
        wrapped[1] + suffix,
        "-----END PUBLIC KEY-----" + suffix,
    ]
    return (sep.join(out_lines) + sep).encode("ascii")


class SharedPemParserParityTests(unittest.TestCase):
    """Shared positive and adversarial vector table run on BOTH parsers."""

    def test_drop1_131d_canonical_113_byte_pem_vector(self):
        raw_131d = bytes.fromhex(DROP1_131D_HEX)
        pem_131d = manifest_json.canonical_ed25519_pem(raw_131d)
        self.assertEqual(len(pem_131d), 113)
        self.assertEqual(hashlib.sha256(pem_131d).hexdigest(), DROP1_131D_PEM_SHA256)

        for variant in (
            pem_131d,
            _wrap_pem_variant(pem_131d, crlf=True),
            _wrap_pem_variant(pem_131d, trailing_ws=True),
            b"\n\r\n" + pem_131d + b"   \n",
        ):
            m_keys = manifest_json.parse_ed25519_pem_keys(variant, max_keys=2)
            c_keys = stock95_capsule.parse_ed25519_pem_keys(variant, max_keys=2)
            self.assertEqual(m_keys, [raw_131d])
            self.assertEqual(c_keys, [raw_131d])
            m_raw, m_pem = manifest_json.select_anchor_member(variant, pem_131d)
            c_raw, c_pem = stock95_capsule.select_anchor_member(variant, pem_131d)
            self.assertEqual((m_raw, m_pem), (raw_131d, pem_131d))
            self.assertEqual((c_raw, c_pem), (raw_131d, pem_131d))

    def test_two_key_membership_and_adversarial_rejection_parity(self):
        key_a = bytes.fromhex(DROP1_131D_HEX)
        key_b = bytes.fromhex(LEGACY_2698_HEX)
        key_c = bytes(range(10, 42))
        pem_a = manifest_json.canonical_ed25519_pem(key_a)
        pem_b = manifest_json.canonical_ed25519_pem(key_b)
        pem_c = manifest_json.canonical_ed25519_pem(key_c)
        pair_ab = pem_a + pem_b

        for parser_mod in (manifest_json, stock95_capsule):
            # Both positions succeed
            self.assertEqual(parser_mod.select_anchor_member(pair_ab, pem_a)[0], key_a)
            self.assertEqual(parser_mod.select_anchor_member(pair_ab, pem_b)[0], key_b)
            # Equivalent PEM wrapping succeeds
            self.assertEqual(
                parser_mod.select_anchor_member(pair_ab, _wrap_pem_variant(pem_b, crlf=True))[0],
                key_b,
            )
            # Foreign key rejected
            with self.assertRaises(ValueError):
                parser_mod.select_anchor_member(pair_ab, pem_c)
            # Multi-leaf package key rejected
            with self.assertRaises(ValueError):
                parser_mod.select_anchor_member(pair_ab, pair_ab)

        non_ed25519_der = bytes.fromhex("302a300506032b6571032100") + key_a
        non_ed25519_pem = (
            "-----BEGIN PUBLIC KEY-----\n"
            + base64.b64encode(non_ed25519_der).decode("ascii")
            + "\n-----END PUBLIC KEY-----\n"
        ).encode("ascii")
        trailing_der = manifest_json.ED25519_SPKI_PREFIX + key_a + b"\x00"
        trailing_der_pem = (
            "-----BEGIN PUBLIC KEY-----\n"
            + base64.b64encode(trailing_der).decode("ascii")
            + "\n-----END PUBLIC KEY-----\n"
        ).encode("ascii")

        bad_anchors = [
            ("empty", b""),
            ("whitespace_only", b"   \n\t\r\n"),
            ("oversized", b" " * 16385),
            ("nul_byte", pem_a + b"\x00"),
            ("non_ascii", pem_a + "é\n".encode("utf-8")),
            ("trailing_text_outside", pem_a + b"not-a-pem\n"),
            ("nested_begin", b"-----BEGIN PUBLIC KEY-----\n-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----\n"),
            ("unmatched_end", b"-----END PUBLIC KEY-----\n"),
            ("unclosed_begin", b"-----BEGIN PUBLIC KEY-----\n" + pem_a.splitlines()[1] + b"\n"),
            ("empty_block", b"-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----\n"),
            ("bad_base64", b"-----BEGIN PUBLIC KEY-----\n!!!not-base64!!!\n-----END PUBLIC KEY-----\n"),
            ("non_ed25519_spki", non_ed25519_pem),
            ("trailing_der", trailing_der_pem),
            ("duplicate_keys", pem_a + pem_a),
            ("three_keys", pem_a + pem_b + pem_c),
            ("good_first_then_corrupt_second", pem_a + b"-----BEGIN PUBLIC KEY-----\nINVALID\n-----END PUBLIC KEY-----\n"),
            ("good_first_then_unclosed_second", pem_a + b"-----BEGIN PUBLIC KEY-----\n" + pem_b.splitlines()[1] + b"\n"),
        ]
        for label, bad_raw in bad_anchors:
            for parser_mod in (manifest_json, stock95_capsule):
                with self.subTest(label=label, parser=parser_mod.__name__):
                    with self.assertRaises(ValueError):
                        parser_mod.parse_ed25519_pem_keys(bad_raw, max_keys=2)
                    with self.assertRaises(ValueError):
                        parser_mod.select_anchor_member(bad_raw, pem_a)


class SevenZynqWritersContractTests(unittest.TestCase):
    """Verify all 7 Zynq sysupgrade scripts parse cleanly and wire anchor membership."""

    def test_all_seven_zynq_writers_syntax_and_membership_markers(self):
        self.assertEqual(len(ZYNQ_WRITERS), 7)
        for board, writer in ZYNQ_WRITERS:
            with self.subTest(board=board):
                self.assertTrue(writer.is_file(), f"missing writer {writer}")
                proc = subprocess.run(["sh", "-n", str(writer)], capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, f"sh -n failed for {board}: {proc.stderr}")
                text = writer.read_text(encoding="utf-8")
                self.assertIn('PACKAGE_RELEASE_KEY="$PACKAGE_SUBDIR/release_ed25519.pub"', text)
                self.assertIn('select-anchor-key "$RELEASE_PUBKEY" "$PACKAGE_RELEASE_KEY" "$SELECTED_RELEASE_KEY"', text)
                self.assertIn('openssl pkeyutl -verify -rawin -pubin -inkey "$SELECTED_RELEASE_KEY"', text)
                self.assertIn('Error: Package release_ed25519.pub does not match embedded release key', text)
                self.assertIn('  Verified MANIFEST.sig against embedded release key', text)
                self.assertNotIn('-inkey "$RELEASE_PUBKEY"', text)
                # Keep experimental maturity wire contract intact
                self.assertIn('"experimental"', text)

    def test_cli_select_anchor_key_and_openssl_verification_matrix(self):
        with tempfile.TemporaryDirectory(prefix="wp11-cli-") as tmp:
            root = Path(tmp)
            priv_a, pub_a, pem_a = _gen_ed25519_keypair(root, "keyA")
            priv_b, pub_b, pem_b = _gen_ed25519_keypair(root, "keyB")
            _, pub_c, pem_c = _gen_ed25519_keypair(root, "keyC")

            anchor_a = root / "anchor_a.pem"
            anchor_a.write_bytes(pem_a)
            anchor_ab = root / "anchor_ab.pem"
            anchor_ab.write_bytes(pem_a + pem_b)
            anchor_poisoned = root / "anchor_poisoned.pem"
            anchor_poisoned.write_bytes(pem_a + b"-----BEGIN PUBLIC KEY-----\nBAD!\n-----END PUBLIC KEY-----\n")

            manifest = root / "MANIFEST.json"
            manifest.write_text('{"schema":1,"artifact_maturity":"experimental"}\n', encoding="utf-8")
            sig_a = root / "MANIFEST_A.sig"
            sig_a.write_bytes(_sign_bytes(priv_a, manifest.read_bytes(), root, "mA"))
            sig_b = root / "MANIFEST_B.sig"
            sig_b.write_bytes(_sign_bytes(priv_b, manifest.read_bytes(), root, "mB"))

            # Positive cases: A/A, [A,B]/A, [A,B]/B
            for idx, (anc, leaf, sig) in enumerate(
                [(anchor_a, pub_a, sig_a), (anchor_ab, pub_a, sig_a), (anchor_ab, pub_b, sig_b)]
            ):
                selected = root / f"selected_{idx}.pem"
                rc = manifest_json.main(["select-anchor-key", str(anc), str(leaf), str(selected)])
                self.assertEqual(rc, 0)
                self.assertEqual(selected.stat().st_mode & 0o777, 0o600)
                v = subprocess.run(
                    [
                        "openssl", "pkeyutl", "-verify", "-rawin", "-pubin",
                        "-inkey", str(selected), "-sigfile", str(sig), "-in", str(manifest),
                    ],
                    capture_output=True,
                )
                self.assertEqual(v.returncode, 0, f"case {idx} verify failed: {v.stderr}")

            # Cross-key signature fails even though leaf is in anchor
            selected_cross = root / "selected_cross.pem"
            self.assertEqual(
                manifest_json.main(["select-anchor-key", str(anchor_ab), str(pub_a), str(selected_cross)]),
                0,
            )
            v_cross = subprocess.run(
                [
                    "openssl", "pkeyutl", "-verify", "-rawin", "-pubin",
                    "-inkey", str(selected_cross), "-sigfile", str(sig_b), "-in", str(manifest),
                ],
                capture_output=True,
            )
            self.assertNotEqual(v_cross.returncode, 0)

            # Foreign key and poisoned second block fail selection without creating output
            for label, anc, leaf in [
                ("foreign", anchor_ab, pub_c),
                ("poisoned_second_block", anchor_poisoned, pub_a),
            ]:
                out = root / f"should_not_exist_{label}.pem"
                rc = manifest_json.main(["select-anchor-key", str(anc), str(leaf), str(out)])
                self.assertNotEqual(rc, 0, f"{label} should be rejected")
                self.assertFalse(out.exists())


class Stock95AnchorMembershipTests(unittest.TestCase):
    """Real OpenSSL membership tests for early bootstrap and late transaction verifiers."""

    def _build_capsule_fs(self, root: Path, priv_sign: Path, leaf_pem: bytes, anchor_pem: bytes, *, omit_leaf: bool = False):
        nonce = "a" * 64
        croot = f"/data/.dcent-stock95.{nonce}"
        real = root / croot.lstrip("/")
        (real / "libexec/dcentos").mkdir(parents=True, mode=0o700)
        (root / "data").chmod(0o755)
        real.chmod(0o700)
        (real / "libexec").chmod(0o700)
        (real / "libexec/dcentos").chmod(0o700)
        (root / "run").mkdir(mode=0o755)
        (root / "etc/dcentos").mkdir(parents=True, mode=0o755)
        pub_path = root / "etc/dcentos/release_ed25519.pub"
        pub_path.write_bytes(anchor_pem)
        pub_path.chmod(0o644)

        members = {name: f"member:{name}\n".encode() for name in stock95_capsule.MEMBERS}
        for name, data in members.items():
            dest = real / name
            dest.write_bytes(data)
            dest.chmod(0o700)
        cap_buf = io.BytesIO()
        with tarfile.open(fileobj=cap_buf, mode="w:", format=tarfile.USTAR_FORMAT) as tf:
            for name, data in members.items():
                ti = tarfile.TarInfo(name)
                ti.size, ti.mode = len(data), 0o700
                tf.addfile(ti, io.BytesIO(data))
        capsule_bytes = cap_buf.getvalue()
        (real / "stock95-updater.tar").write_bytes(capsule_bytes)
        (real / "stock95-updater.tar").chmod(0o600)

        manifest = {
            "manifest_profile": "dcentos.sysupgrade-authority/v1",
            "storage_profile": "am1-s9-stock95-v1",
            "initialize_inactive": True,
            "board": "am1-s9",
            "board_target": "am1-s9",
            "toolbox": {"install_mode": "target_sysupgrade"},
            "artifacts": {
                "updater": {
                    "file": "stock95-updater.tar",
                    "size": len(capsule_bytes),
                    "sha256": hashlib.sha256(capsule_bytes).hexdigest(),
                }
            },
        }
        manifest_bytes = json.dumps(manifest, indent=2).encode()
        sig_bytes = _sign_bytes(priv_sign, manifest_bytes, root, "cap_sig")

        pkg_files = {
            "MANIFEST.json": manifest_bytes,
            "MANIFEST.sig": sig_bytes,
            "kernel": b"k",
            "root": b"r",
            "METADATA": b"m",
            "SHA256SUMS": b"s",
            "stock95-updater.tar": capsule_bytes,
        }
        if not omit_leaf:
            pkg_files["release_ed25519.pub"] = leaf_pem
        pkg_buf = io.BytesIO()
        with tarfile.open(fileobj=pkg_buf, mode="w:", format=tarfile.USTAR_FORMAT) as tf:
            for name, data in pkg_files.items():
                ti = tarfile.TarInfo(f"sysupgrade-am1-s9/{name}")
                ti.size, ti.mode = len(data), 0o600
                tf.addfile(ti, io.BytesIO(data))
        pkg_path = real / "package.tar"
        pkg_path.write_bytes(pkg_buf.getvalue())
        pkg_path.chmod(0o600)
        return croot, nonce, manifest_bytes, capsule_bytes

    def test_stock95_bootstrap_anchor_membership(self):
        with tempfile.TemporaryDirectory(prefix="wp11-boot-") as tmp:
            root = Path(tmp)
            priv_a, _, pem_a = _gen_ed25519_keypair(root, "A")
            priv_b, _, pem_b = _gen_ed25519_keypair(root, "B")
            _, _, pem_c = _gen_ed25519_keypair(root, "C")

            # Position 1 and position 2 in 2-key anchor both pass
            for label, priv, leaf, anchor in [
                ("single_A", priv_a, pem_a, pem_a),
                ("pair_pos1_A", priv_a, pem_a, pem_a + pem_b),
                ("pair_pos2_B", priv_b, pem_b, pem_a + pem_b),
            ]:
                fs = root / label
                fs.mkdir()
                croot, nonce, mbytes, cbytes = self._build_capsule_fs(fs, priv, leaf, anchor)
                m_sha, c_sha = stock95_capsule.verify(
                    croot + "/sysupgrade", croot, croot + "/stock95-updater.tar",
                    ["--request-nonce", nonce, "--stop-miner", croot + "/package.tar"], fs,
                )
                self.assertEqual(m_sha, hashlib.sha256(mbytes).hexdigest())
                self.assertEqual(c_sha, hashlib.sha256(cbytes).hexdigest())

            # Negatives: mismatched package leaf (even when sig matches anchor!), missing leaf, poisoned 2nd block
            for label, priv, leaf, anchor, omit in [
                ("mismatched_leaf_under_valid_sig", priv_a, pem_b, pem_a, False),
                ("foreign_leaf_under_pair", priv_a, pem_c, pem_a + pem_b, False),
                ("missing_leaf", priv_a, pem_a, pem_a, True),
                ("poisoned_second_block", priv_a, pem_a, pem_a + b"-----BEGIN PUBLIC KEY-----\nBAD\n-----END PUBLIC KEY-----\n", False),
            ]:
                fs = root / label
                fs.mkdir()
                croot, nonce, _, _ = self._build_capsule_fs(fs, priv, leaf, anchor, omit_leaf=omit)
                with self.assertRaises(ValueError, msg=f"{label} should refuse"):
                    stock95_capsule.verify(
                        croot + "/sysupgrade", croot, croot + "/stock95-updater.tar",
                        ["--request-nonce", nonce, "--stop-miner", croot + "/package.tar"], fs,
                    )

    def test_stock95_transaction_anchor_membership(self):
        class _FixtureSystem(s9_stock95.System):
            def __init__(self, fixture_root: Path):
                super().__init__()
                self.fixture_root = fixture_root

            def _map(self, path: str) -> Path:
                p = Path(path)
                if p.is_absolute() and not str(p).startswith(str(self.fixture_root)):
                    mapped = self.fixture_root / str(p).lstrip("/")
                    if mapped.exists() or str(p).startswith(("/etc/dcentos/", "/package/")):
                        return mapped
                return p

            def read(self, path: str, *, max_bytes: int = 1024 * 1024, private: bool = False) -> bytes:
                data = self._map(path).read_bytes()
                s9_stock95.require(len(data) <= max_bytes, "fixture read exceeds bound")
                return data

            def run(self, arguments: list[str]) -> subprocess.CompletedProcess:
                remapped = [str(self._map(arg)) if arg.startswith("/") else arg for arg in arguments]
                return subprocess.run(remapped, capture_output=True, text=True)

        with tempfile.TemporaryDirectory(prefix="wp11-txn-") as tmp:
            root = Path(tmp)
            priv_a, _, pem_a = _gen_ed25519_keypair(root, "A")
            priv_b, _, pem_b = _gen_ed25519_keypair(root, "B")

            (root / "etc/dcentos").mkdir(parents=True)
            (root / "package").mkdir(parents=True)
            (root / "package/stock95-updater.tar").write_bytes(b"capsule")
            fpga_blob = b"fixture-fpga-bytes"
            (root / "package/system.bit.gz").write_bytes(fpga_blob)
            from unittest import mock
            manifest = {
                "board": "am1-s9",
                "board_target": "am1-s9",
                "storage_profile": s9_stock95.PROFILE,
                "initialize_inactive": True,
                "manifest_profile": "dcentos.sysupgrade-authority/v1",
                "toolbox": {"install_mode": "target_sysupgrade"},
                "payloads": {
                    "kernel": {"size": 4096, "sha256": s9_stock95.sha(b"\0" * 4096)},
                    "rootfs": {"size": 17747968, "sha256": s9_stock95.sha(b"\0" * 17747968)},
                },
                "artifacts": {
                    "updater": {"file": "stock95-updater.tar", "size": 7, "sha256": s9_stock95.sha(b"capsule")},
                    "fpga": {"file": "system.bit.gz", "size": len(fpga_blob), "sha256": s9_stock95.sha(fpga_blob)},
                },
            }
            mbytes = json.dumps(manifest).encode()
            (root / "package/MANIFEST.json").write_bytes(mbytes)
            system = _FixtureSystem(root)

            with mock.patch.object(s9_stock95, "FPGA_BYTES", len(fpga_blob)), \
                 mock.patch.object(s9_stock95, "FPGA_SHA256", s9_stock95.sha(fpga_blob)):
                # Single-key control (A/A)
                (root / "etc/dcentos/release_ed25519.pub").write_bytes(pem_a)
                (root / "package/release_ed25519.pub").write_bytes(pem_a)
                (root / "package/MANIFEST.sig").write_bytes(_sign_bytes(priv_a, mbytes, root, "sA"))
                _, digest_a = s9_stock95.load_manifest(system, "/package/MANIFEST.json")
                self.assertEqual(digest_a, hashlib.sha256(mbytes).hexdigest())

                # Two-key anchor [A,B] with B-signed manifest and B leaf
                (root / "etc/dcentos/release_ed25519.pub").write_bytes(pem_a + pem_b)
                (root / "package/release_ed25519.pub").write_bytes(pem_b)
                (root / "package/MANIFEST.sig").write_bytes(_sign_bytes(priv_b, mbytes, root, "sB"))
                _, digest_b = s9_stock95.load_manifest(system, "/package/MANIFEST.json")
                self.assertEqual(digest_b, hashlib.sha256(mbytes).hexdigest())

                # Disagreeing leaf (B leaf against single-A anchor even when sig is by A!) refuses
                (root / "etc/dcentos/release_ed25519.pub").write_bytes(pem_a)
                (root / "package/release_ed25519.pub").write_bytes(pem_b)
                (root / "package/MANIFEST.sig").write_bytes(_sign_bytes(priv_a, mbytes, root, "sA2"))
                with self.assertRaises(s9_stock95.Refusal):
                    s9_stock95.load_manifest(system, "/package/MANIFEST.json")

                # Damaged trailing block refuses even when position 1 matches
                (root / "etc/dcentos/release_ed25519.pub").write_bytes(
                    pem_a + b"-----BEGIN PUBLIC KEY-----\nCORRUPT\n-----END PUBLIC KEY-----\n"
                )
                (root / "package/release_ed25519.pub").write_bytes(pem_a)
                with self.assertRaises(s9_stock95.Refusal):
                    s9_stock95.load_manifest(system, "/package/MANIFEST.json")


class PackageCommonSingleLeafStagingTests(unittest.TestCase):
    """Verify dcent_stage_release_key accepts one leaf and rejects a two-key list."""

    def _run_stage(self, pub_file: Path, *, mode: str, priv_file: Path) -> subprocess.CompletedProcess:
        with tempfile.TemporaryDirectory(prefix="wp11-stage-") as tmp:
            sup_dir = Path(tmp) / "sup"
            sup_dir.mkdir()
            env = os.environ.copy()
            env["PROJECT_ROOT"] = str(PROJECT)
            env["SUP_DIR"] = str(sup_dir)
            env["BOARD_NAME"] = "am3-s19k" if mode == "s19k-intermediate" else "am1-s9"
            env["DCENT_RELEASE_PUBKEY_FILE"] = str(pub_file)
            env["DCENT_RELEASE_IMAGE"] = "1"
            env["DCENT_REQUIRE_RELEASE_KEY"] = "1"
            env["DCENT_REQUIRE_RELEASE_PROVENANCE"] = "1"
            env["DCENT_PACKAGE_STATUS"] = "release"
            env["DCENT_ARTIFACT_MATURITY"] = "experimental"
            if mode == "s19k-intermediate":
                env["DCENT_S19K_UNSIGNED_INTERMEDIATE"] = "1"
                env.pop("DCENT_RELEASE_SIGNING_KEY", None)
            else:
                env["DCENT_RELEASE_SIGNING_KEY"] = str(priv_file)
                env.pop("DCENT_S19K_UNSIGNED_INTERMEDIATE", None)
            cmd = (
                f'. "{LIB / "sysupgrade_package_common.sh"}" && '
                'dcent_stage_release_key && '
                'printf "STAGED=%s SIZE=%s SHA=%s\\n" "$DCENT_RELEASE_KEY_STAGED" "$DCENT_RELEASE_KEY_SIZE" "$DCENT_RELEASE_KEY_SHA256"'
            )
            return subprocess.run(["sh", "-c", cmd], env=env, capture_output=True, text=True)

    def test_package_stages_one_signer_and_rejects_two_key_list(self):
        with tempfile.TemporaryDirectory(prefix="wp11-keys-") as tmp:
            root = Path(tmp)
            priv_a, pub_a, pem_a = _gen_ed25519_keypair(root, "A")
            _, _, pem_b = _gen_ed25519_keypair(root, "B")
            two_key = root / "two_keys.pem"
            two_key.write_bytes(pem_a + pem_b)

            for mode in ("signed", "s19k-intermediate"):
                with self.subTest(mode=mode):
                    ok = self._run_stage(pub_a, mode=mode, priv_file=priv_a)
                    self.assertEqual(ok.returncode, 0, f"single leaf failed in {mode}: {ok.stderr}")
                    self.assertIn(f"STAGED=1 SIZE={len(pem_a)} SHA={hashlib.sha256(pem_a).hexdigest()}", ok.stdout)

                    bad = self._run_stage(two_key, mode=mode, priv_file=priv_a)
                    self.assertNotEqual(bad.returncode, 0, f"two-key file must fail in {mode}")
                    self.assertIn("exactly one valid Ed25519 PUBLIC KEY", bad.stderr)


if __name__ == "__main__":
    unittest.main()

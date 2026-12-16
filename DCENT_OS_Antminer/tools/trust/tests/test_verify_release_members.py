"""Standalone regression tests for verify_release.py (WP-30 + WP-12 CRL/yank)."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import subprocess
import tempfile
import unittest
from pathlib import Path


def _load_verifier(module_name: str):
    path = Path(__file__).resolve().parents[1] / "verify_release.py"
    spec = importlib.util.spec_from_file_location(module_name, path)
    verifier = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(verifier)
    return verifier


def _openssl_keygen(root: Path, name: str = "signer") -> tuple[Path, Path]:
    priv = root / f"{name}.key.pem"
    pub = root / f"{name}.pub.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(priv)], check=True, capture_output=True)
    subprocess.run(["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)], check=True, capture_output=True)
    return priv, pub


def _openssl_sign(priv: Path, data: bytes, scratch: Path, tag: str) -> bytes:
    msg = scratch / f"{tag}.msg"
    msg.write_bytes(data)
    return subprocess.run(
        ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(priv), "-in", str(msg)],
        check=True,
        capture_output=True,
    ).stdout


class Drop2DownloadedVerifierTests(unittest.TestCase):
    def test_downloaded_manifest_cannot_omit_or_swap_runtime_signature(self):
        verifier = _load_verifier("downloaded_verifier")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scratch = root / "_scratch"
            scratch.mkdir()
            priv, pub = _openssl_keygen(scratch)
            pub_copy = root / "fixture.pub"
            pub_copy.write_bytes(pub.read_bytes())
            args = argparse.Namespace(pubkey=str(pub_copy), manifest=str(root / "MANIFEST_DROP1.json"))
            tar, descriptor = b"tar bytes", b"runtime descriptor"
            names = {
                "board.tar": tar,
                "board.tar.sig": _openssl_sign(priv, tar, scratch, "tar"),
                "board.tar.runtime-image.json": descriptor,
                "board.tar.runtime-image.sig": _openssl_sign(priv, descriptor, scratch, "desc"),
            }

            def verify(files):
                records = []
                for name, raw in files.items():
                    (root / name).write_bytes(raw)
                    records.append(dict(path=name, size=len(raw), sha256=hashlib.sha256(raw).hexdigest()))
                manifest = Path(args.manifest)
                manifest.write_text(json.dumps({"targets": [{"files": records}]}))
                Path(str(manifest) + ".sig").write_bytes(_openssl_sign(priv, manifest.read_bytes(), scratch, "man"))
                parsed = verifier.verify_manifest(args, [])
                verifier.verify_manifest_files(parsed, tmp, args, [])

            verify(names)
            with self.assertRaisesRegex(verifier.VerifyError, "signature INVALID"):
                verify({**names, "board.tar.runtime-image.sig": _openssl_sign(priv, tar, scratch, "swap")})
            (root / "board.tar.sig").unlink()
            with self.assertRaisesRegex(verifier.VerifyError, "missing firmware companion"):
                verify({k: v for k, v in names.items() if k != "board.tar.sig"})

    def test_downloaded_flat_release_requires_signed_exact_checksums(self):
        verifier = _load_verifier("flat_verifier")
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "download"
            scratch = base / "scratch"
            root.mkdir()
            scratch.mkdir()
            priv, pub_src = _openssl_keygen(scratch)
            pub = root / "DCENTOS_BETA_RELEASE_ED25519.pub.pem"
            pub.write_bytes(pub_src.read_bytes())
            manifest = root / "MANIFEST_0.11.0.json"
            args = argparse.Namespace(manifest=str(manifest), pubkey=str(pub))
            primary = "DCENTOS_XIL1_S9_beta20261201.tar"
            files = {}
            for name in (
                primary,
                primary + ".runtime-image.json",
                primary + ".sbom.spdx.json",
                primary + ".sbom.cyclonedx.json",
                "s9--producer-result.json",
            ):
                files[name] = ("fixture bytes " + name).encode()
                signature = name[:-5] + ".sig" if name.endswith(".runtime-image.json") else name + ".sig"
                files[signature] = _openssl_sign(priv, files[name], scratch, name)
            records = []
            for name, data in files.items():
                (root / name).write_bytes(data)
                records.append(
                    dict(
                        path=name,
                        size=len(data),
                        sha256=hashlib.sha256(data).hexdigest(),
                        url="https://github.com/DCentralTech/DCENT_OS/releases/download/v0.11.0/" + name,
                    )
                )
            manifest.write_text(
                json.dumps(
                    dict(
                        manifest_profile="dcentos-offline-release/v1",
                        version="0.11.0",
                        drop=2,
                        fund_url=verifier.FUND_URL,
                        targets=[dict(producer="s9", files=records)],
                    )
                )
            )
            Path(str(manifest) + ".sig").write_bytes(_openssl_sign(priv, manifest.read_bytes(), scratch, "man0110"))
            sums = root / "SHA256SUMS"

            def seal_sums():
                raw = "".join(
                    f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n"
                    for p in sorted(root.iterdir())
                    if p.name not in ("SHA256SUMS", "SHA256SUMS.sig")
                ).encode()
                sums.write_bytes(raw)
                (root / "SHA256SUMS.sig").write_bytes(_openssl_sign(priv, raw, scratch, "sums"))

            def verify():
                verifier.verify_manifest_files(verifier.verify_manifest(args, []), str(root), args, [])

            seal_sums()
            verify()
            (root / "extra.md").write_text("unreviewed")
            with self.assertRaisesRegex(verifier.VerifyError, "exact downloaded directory"):
                verify()
            (root / "extra.md").unlink()
            (root / "SHA256SUMS.sig").write_bytes(_openssl_sign(priv, b"foreign checksum list", scratch, "badsums"))
            with self.assertRaisesRegex(verifier.VerifyError, "signature INVALID"):
                verify()
            (root / "unlisted.tar").write_bytes(b"unbound firmware")
            seal_sums()
            with self.assertRaisesRegex(verifier.VerifyError, "missing from signed manifest"):
                verify()

    def test_signed_feed_crl_revocations_and_yanked_enforcement(self):
        verifier = _load_verifier("crl_verifier")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            priv, pub = _openssl_keygen(root)
            pub_fp = verifier.pubkey_fingerprint(str(pub))
            url = "https://github.com/DCentralTech/DCENT_OS/releases/download/v0.11.0/am1-s9.tar"
            tar_bytes = b"s9-tar-fixture"
            tar_sha = hashlib.sha256(tar_bytes).hexdigest()
            manifest = {
                "version": "0.11.0",
                "source_commit": "a" * 40,
                "targets": [{"files": [{"path": "am1-s9.tar", "url": url, "sha256": tar_sha, "size": len(tar_bytes)}]}],
            }

            def write_feed(payload_obj: dict) -> Path:
                raw_payload = json.dumps(payload_obj, sort_keys=True) + "\n"
                sig = _openssl_sign(priv, raw_payload.encode("utf-8"), root, "feed")
                feed_path = root / "beta.json"
                feed_path.write_text(
                    json.dumps(
                        {
                            "profile": "dcentos.signed-channel-feed/v1",
                            "payload": raw_payload,
                            "signature": sig.hex(),
                        }
                    )
                )
                return feed_path

            base_payload = {
                "schema": 1,
                "product": "DCENT_OS",
                "release_channel": "beta",
                "source_commit": "a" * 40,
                "revoked_key_ids": [],
                "revoked_releases": [],
                "targets": [
                    {
                        "board_target": "am1-s9",
                        "version": "0.11.0",
                        "minimum_version": "0.9.0-beta.1",
                        "release_channel": "beta",
                        "artifact_kind": "sysupgrade-tar",
                        "install_route": "first_install_and_self_update",
                        "hardware_recipe": "board-default",
                        "sha256": tar_sha,
                        "url": url,
                        "size": len(tar_bytes),
                        "yanked": False,
                    }
                ],
            }
            feed_path = write_feed(base_payload)
            args = argparse.Namespace(pubkey=str(pub), feed=str(feed_path), allow_yanked=False)
            checks = []
            verifier.verify_feed(args, manifest, checks)

            # Yanked target fails closed unless --allow-yanked
            yanked_payload = json.loads(json.dumps(base_payload))
            yanked_payload["targets"][0]["yanked"] = True
            args.feed = str(write_feed(yanked_payload))
            with self.assertRaisesRegex(verifier.VerifyError, "YANKED"):
                verifier.verify_feed(args, manifest, [])
            args.allow_yanked = True
            verifier.verify_feed(args, manifest, [])
            args.allow_yanked = False

            # Revoked release fails closed
            rev_rel = json.loads(json.dumps(base_payload))
            rev_rel["revoked_releases"] = ["0.11.0"]
            args.feed = str(write_feed(rev_rel))
            with self.assertRaisesRegex(verifier.VerifyError, "revoked"):
                verifier.verify_feed(args, manifest, [])

            # Revoked signing key fails closed
            rev_key = json.loads(json.dumps(base_payload))
            rev_key["revoked_key_ids"] = [pub_fp]
            args.feed = str(write_feed(rev_key))
            with self.assertRaisesRegex(verifier.VerifyError, "revoked_key_ids"):
                verifier.verify_feed(args, manifest, [])


if __name__ == "__main__":
    unittest.main()

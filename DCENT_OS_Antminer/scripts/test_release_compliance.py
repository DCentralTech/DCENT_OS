#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""WP-35 / RG-26 offline compliance test suite.

Runnable both with stdlib ``python3 DCENT_OS_Antminer/scripts/test_release_compliance.py``
and ``pytest DCENT_OS_Antminer/scripts/test_release_compliance.py``.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

SCRIPT_DIR = Path(__file__).resolve().parent
DCENTOS_DIR = SCRIPT_DIR.parent
REPO_ROOT = DCENTOS_DIR.parents[1]
TRUST_DIR = DCENTOS_DIR / "tools" / "trust"

if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
if str(TRUST_DIR) not in sys.path:
    sys.path.insert(0, str(TRUST_DIR))

import release_compliance as rc  # noqa: E402
import release_sbom  # noqa: E402
import sbom_from_drop  # noqa: E402


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _make_tar(path: Path, files: dict[str, bytes], compress: bool = False) -> dict:
    mode = "w:gz" if compress else "w"
    with tarfile.open(path, mode) as tf:
        for name, data in sorted(files.items()):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 1700000000
            info.uid = 0
            info.gid = 0
            tf.addfile(info, io.BytesIO(data))
    raw = path.read_bytes()
    return {"path": path.name, "size": len(raw), "sha256": _sha256_bytes(raw)}


def _valid_notices_text() -> str:
    return (
        "# Third-Party Notices\n"
        "BraiinsOS braiins/braiins-os\n"
        "| Mujina | [256foundation/mujina](https://github.com/256foundation/mujina) | "
        "GPL-3.0-or-later (held revision `16a4549b`) | ref |\n"
        f"Pinned revision: {rc.AMLOGIC_CB_TOOLS_REV}\n"
        "Corresponding source: SOURCES-zynq.tar.gz and legal-info-zynq.tar.gz\n"
    )


class ReleaseComplianceTests(unittest.TestCase):
    def _build_complete_source_fixture(self, root: Path, *, family: str = "zynq",
                                       board: str = "am1-s9",
                                       primary_name: str = "DCENTOS_XIL1_S9_beta20261215.tar",
                                       source_commit: str = "a" * 40):
        kernel_bytes = b"Linux version 4.4.0-xilinx-dcent #1 SMP\nKERNEL_PAYLOAD_V1"
        uboot_bytes = b"U-Boot 2024.04-dcent-zynq\nUBOOT_PAYLOAD_V1"
        kernel_sha = _sha256_bytes(kernel_bytes)
        uboot_sha = _sha256_bytes(uboot_bytes)
        config_sha = _sha256_bytes(b"CONFIG_ZYNQ=y\n")
        patch_sha = _sha256_bytes(b"0001-zynq.patch\n")

        art_ref = _make_tar(
            root / primary_name,
            {
                f"sysupgrade-{board}/uImage": kernel_bytes,
                f"sysupgrade-{board}/u-boot.bin": uboot_bytes,
            },
            compress=False,
        )
        legal_ref = _make_tar(
            root / f"legal-info-{family}.tar.gz",
            {"legal-info/manifest.csv": b"PACKAGE,VERSION,LICENSE\nzlib,1.2.13,Zlib\n"},
            compress=True,
        )
        source_meta = {
            "family": family,
            "components": {
                "linux-zynq": {
                    "version": "4.4.0-xilinx-dcent",
                    "banner": "Linux version 4.4.0-xilinx-dcent #1 SMP",
                    "component_sha256": kernel_sha,
                    "config_sha256": config_sha,
                    "patch_set_sha256": patch_sha,
                },
                "u-boot-zynq": {
                    "version": "2024.04-dcent-zynq",
                    "component_sha256": uboot_sha,
                },
            },
        }
        src_ref = _make_tar(
            root / f"SOURCES-{family}.tar.gz",
            {
                "SOURCE_META.json": json.dumps(source_meta, sort_keys=True).encode(),
                "linux/Makefile": b"VERSION = 4\nPATCHLEVEL = 4\n",
                "u-boot/Makefile": b"VERSION = 2024\nPATCHLEVEL = 04\n",
            },
            compress=True,
        )
        lineage = {
            "schema": rc.LINEAGE_SCHEMA,
            "source_commit": source_commit,
            "board_target": board,
            "family": family,
            "delivery_mode": "source_archive",
            "artifact": art_ref,
            "legal_info_bundle": legal_ref,
            "components": [
                {
                    "kind": "kernel",
                    "name": "linux-zynq",
                    "version": "4.4.0-xilinx-dcent",
                    "banner": "Linux version 4.4.0-xilinx-dcent #1 SMP",
                    "component_sha256": kernel_sha,
                    "config_sha256": config_sha,
                    "patch_set_sha256": patch_sha,
                    "license_declared": "GPL-2.0-only",
                    "source_revision": "braiins-4.4-pinned",
                    "source_archive": src_ref,
                    "required_archive_members": ["linux/Makefile"],
                },
                {
                    "kind": "uboot",
                    "name": "u-boot-zynq",
                    "version": "2024.04-dcent-zynq",
                    "component_sha256": uboot_sha,
                    "license_declared": "UNKNOWN",
                    "source_revision": "uboot-2024.04-pinned",
                    "source_archive": src_ref,
                    "required_archive_members": ["u-boot/Makefile"],
                },
            ],
        }
        lineage_path = root / (primary_name + rc.LINEAGE_SUFFIX)
        lineage_path.write_text(json.dumps(lineage, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return {
            "art_ref": art_ref,
            "legal_ref": legal_ref,
            "src_ref": src_ref,
            "lineage": lineage,
            "lineage_path": lineage_path,
            "kernel_sha": kernel_sha,
            "uboot_sha": uboot_sha,
            "source_commit": source_commit,
            "primary_name": primary_name,
            "board": board,
            "family": family,
        }

    def test_release_requires_matching_kernel_bootloader_and_offer(self):
        with tempfile.TemporaryDirectory(prefix="wp35-lineage-") as tmp:
            root = Path(tmp) / "stage"
            ext = Path(tmp) / "external-legal"
            root.mkdir()
            ext.mkdir()
            fx = self._build_complete_source_fixture(root)

            # 1. Positive source_archive passes
            validated = rc.validate_lineage_document(
                fx["lineage"], root,
                expected_primary_name=fx["primary_name"],
                expected_primary_sha256=fx["art_ref"]["sha256"],
                expected_source_commit=fx["source_commit"],
                expected_board_target=fx["board"],
                expected_family=fx["family"],
                inspect_artifact_path=root / fx["primary_name"],
            )
            self.assertEqual(validated["delivery_mode"], "source_archive")

            # 2. Positive written_offer with independent legal approval & retained fulfillment bundle passes
            offer_bytes = (
                b"Written offer valid for three years from distribution date to supply "
                b"complete corresponding source code for DCENT_OS v0.11.0.\n"
            )
            offer_path = root / "WRITTEN-OFFER.txt"
            offer_path.write_bytes(offer_bytes)
            offer_ref = {"path": "WRITTEN-OFFER.txt", "size": len(offer_bytes), "sha256": _sha256_bytes(offer_bytes)}
            fulfill_ref = _make_tar(ext / "FULFILLMENT-zynq.tar.gz", {"README.txt": b"full source tree\n"}, compress=True)
            approval_doc = {
                "schema": rc.APPROVAL_SCHEMA,
                "approved": True,
                "approved_by": "counsel@d-central.tech",
                "authority_role": "legal",
                "approval_signature": "sig-ed25519-placeholder-verified",
                "source_commit": fx["source_commit"],
                "artifact_sha256": fx["art_ref"]["sha256"],
                "offer_sha256": offer_ref["sha256"],
                "family": fx["family"],
            }
            approval_path = ext / "offer-approval.json"
            approval_bytes = json.dumps(approval_doc, sort_keys=True).encode()
            approval_path.write_bytes(approval_bytes)
            approval_ref = {"path": approval_path.name, "size": len(approval_bytes), "sha256": _sha256_bytes(approval_bytes)}

            offer_lineage = json.loads(json.dumps(fx["lineage"]))
            offer_lineage["delivery_mode"] = "written_offer"
            for comp in offer_lineage["components"]:
                comp.pop("source_archive", None)
            offer_lineage["written_offer"] = {
                "offer_file": offer_ref,
                "approval": approval_ref,
                "fulfillment_bundle": fulfill_ref,
            }
            rc.validate_lineage_document(
                offer_lineage, root,
                expected_primary_name=fx["primary_name"],
                expected_primary_sha256=fx["art_ref"]["sha256"],
                expected_source_commit=fx["source_commit"],
                expected_board_target=fx["board"],
                expected_family=fx["family"],
                external_approval_dir=ext,
                inspect_artifact_path=root / fx["primary_name"],
            )

            # 3. Negative: second kernel silently omitted from lineage
            two_kernels = root / "two-kernels.tar"
            two_ref = _make_tar(two_kernels, {
                "sysupgrade-am1-s9/uImage": b"Linux version 4.4.0-xilinx-dcent #1 SMP\nKERNEL_PAYLOAD_V1",
                "sysupgrade-am1-s9/zImage": b"Linux version 4.4.0-second-hidden\nSECOND_KERNEL",
                "sysupgrade-am1-s9/u-boot.bin": b"U-Boot 2024.04-dcent-zynq\nUBOOT_PAYLOAD_V1",
            })
            bad_omit = json.loads(json.dumps(fx["lineage"]))
            bad_omit["artifact"] = two_ref
            with self.assertRaisesRegex(rc.ComplianceError, "shipped kernel member.*not covered"):
                rc.validate_lineage_document(
                    bad_omit, root,
                    expected_primary_name=two_kernels.name,
                    expected_primary_sha256=two_ref["sha256"],
                    expected_source_commit=fx["source_commit"],
                    inspect_artifact_path=two_kernels,
                )

            # 4. Negative: different kernel binary carrying the SAME banner
            same_banner_diff_bytes = b"Linux version 4.4.0-xilinx-dcent #1 SMP\nDIFFERENT_PATCHED_BYTES"
            same_banner_tar = root / "same-banner.tar"
            sb_ref = _make_tar(same_banner_tar, {
                "sysupgrade-am1-s9/uImage": same_banner_diff_bytes,
                "sysupgrade-am1-s9/u-boot.bin": b"U-Boot 2024.04-dcent-zynq\nUBOOT_PAYLOAD_V1",
            })
            bad_banner = json.loads(json.dumps(fx["lineage"]))
            bad_banner["artifact"] = sb_ref
            bad_banner["components"][0]["component_sha256"] = _sha256_bytes(same_banner_diff_bytes)
            with self.assertRaisesRegex(rc.ComplianceError, "built-bytes digest mismatch"):
                rc.validate_lineage_document(
                    bad_banner, root,
                    expected_primary_name=same_banner_tar.name,
                    expected_primary_sha256=sb_ref["sha256"],
                    expected_source_commit=fx["source_commit"],
                    inspect_artifact_path=same_banner_tar,
                )

            # 5. Negative: wrong config or patch digest
            bad_cfg = json.loads(json.dumps(fx["lineage"]))
            bad_cfg["components"][0]["config_sha256"] = "0" * 64
            with self.assertRaisesRegex(rc.ComplianceError, "config digest mismatch"):
                rc.validate_lineage_document(
                    bad_cfg, root,
                    expected_primary_name=fx["primary_name"],
                    expected_primary_sha256=fx["art_ref"]["sha256"],
                    expected_source_commit=fx["source_commit"],
                )

            bad_patch = json.loads(json.dumps(fx["lineage"]))
            bad_patch["components"][0]["patch_set_sha256"] = "1" * 64
            with self.assertRaisesRegex(rc.ComplianceError, "patch-set digest mismatch"):
                rc.validate_lineage_document(
                    bad_patch, root,
                    expected_primary_name=fx["primary_name"],
                    expected_primary_sha256=fx["art_ref"]["sha256"],
                    expected_source_commit=fx["source_commit"],
                )

            # 6. Negative: unmatched U-Boot
            bad_uboot = json.loads(json.dumps(fx["lineage"]))
            bad_uboot["components"] = [bad_uboot["components"][0]]
            with self.assertRaisesRegex(rc.ComplianceError, "shipped uboot member.*not covered"):
                rc.validate_lineage_document(
                    bad_uboot, root,
                    expected_primary_name=fx["primary_name"],
                    expected_primary_sha256=fx["art_ref"]["sha256"],
                    expected_source_commit=fx["source_commit"],
                    inspect_artifact_path=root / fx["primary_name"],
                )

            # 7. Negative: inventory-only (missing legal_info_bundle or invalid delivery_mode)
            inv_only = json.loads(json.dumps(fx["lineage"]))
            inv_only["delivery_mode"] = "inventory_only"
            with self.assertRaisesRegex(rc.ComplianceError, "invalid delivery_mode"):
                rc.validate_lineage_document(
                    inv_only, root,
                    expected_primary_name=fx["primary_name"],
                    expected_primary_sha256=fx["art_ref"]["sha256"],
                    expected_source_commit=fx["source_commit"],
                )

            no_legal = json.loads(json.dumps(fx["lineage"]))
            no_legal.pop("legal_info_bundle")
            with self.assertRaisesRegex(rc.ComplianceError, "missing Buildroot legal-info archive"):
                rc.validate_lineage_document(
                    no_legal, root,
                    expected_primary_name=fx["primary_name"],
                    expected_primary_sha256=fx["art_ref"]["sha256"],
                    expected_source_commit=fx["source_commit"],
                )

            # 8. Negative: unsigned self-approval, stale approval, unfulfillable offer
            for field_name, bad_val, pattern in (
                ("approved_by", "self", "self-approval"),
                ("approval_signature", "", "unsigned written-offer approval"),
                ("source_commit", "f" * 40, "stale written-offer approval"),
                ("family", "amlogic", "family"),
            ):
                mut = dict(approval_doc, **{field_name: bad_val})
                mut_bytes = json.dumps(mut, sort_keys=True).encode()
                p = ext / f"bad-{field_name}.json"
                p.write_bytes(mut_bytes)
                mut_offer = json.loads(json.dumps(offer_lineage))
                mut_offer["written_offer"]["approval"] = {
                    "path": p.name, "size": len(mut_bytes), "sha256": _sha256_bytes(mut_bytes),
                }
                with self.assertRaisesRegex(rc.ComplianceError, pattern):
                    rc.validate_lineage_document(
                        mut_offer, root,
                        expected_primary_name=fx["primary_name"],
                        expected_primary_sha256=fx["art_ref"]["sha256"],
                        expected_source_commit=fx["source_commit"],
                        expected_family=fx["family"],
                        external_approval_dir=ext,
                    )

            unfulfillable = json.loads(json.dumps(offer_lineage))
            unfulfillable["written_offer"].pop("fulfillment_bundle")
            with self.assertRaisesRegex(rc.ComplianceError, "retained fulfillable source bundle"):
                rc.validate_lineage_document(
                    unfulfillable, root,
                    expected_primary_name=fx["primary_name"],
                    expected_primary_sha256=fx["art_ref"]["sha256"],
                    expected_source_commit=fx["source_commit"],
                    expected_family=fx["family"],
                    external_approval_dir=ext,
                )

            # 9. Negative: cross-family substitution (amlogic archive supplied for zynq)
            aml_ref = _make_tar(
                root / "SOURCES-amlogic.tar.gz",
                {"SOURCE_META.json": json.dumps({"family": "amlogic", "components": {}}).encode()},
                compress=True,
            )
            cross_fam = json.loads(json.dumps(fx["lineage"]))
            cross_fam["components"][0]["source_archive"] = aml_ref
            with self.assertRaisesRegex(rc.ComplianceError, "cross-family substitution"):
                rc.validate_lineage_document(
                    cross_fam, root,
                    expected_primary_name=fx["primary_name"],
                    expected_primary_sha256=fx["art_ref"]["sha256"],
                    expected_source_commit=fx["source_commit"],
                )

            # 10. Passing sibling tuple remains valid even when another tuple is held
            sib_dir = Path(tmp) / "sibling"
            sib_dir.mkdir()
            sib = self._build_complete_source_fixture(
                sib_dir, family="bb", board="am3-bb-s19jpro",
                primary_name="DCENTOS_BB_S19JPRO_beta20261215.tar",
            )
            rc.validate_lineage_document(
                sib["lineage"], sib_dir,
                expected_primary_name=sib["primary_name"],
                expected_primary_sha256=sib["art_ref"]["sha256"],
                expected_source_commit=sib["source_commit"],
                expected_board_target="am3-bb-s19jpro",
                expected_family="bb",
                inspect_artifact_path=sib_dir / sib["primary_name"],
            )

    def test_public_spdx_describes_exact_primary_and_boot_sources(self):
        with tempfile.TemporaryDirectory(prefix="wp35-spdx-") as tmp:
            ev_dir = Path(tmp) / "evidence"
            out1 = Path(tmp) / "out1"
            out2 = Path(tmp) / "out2"
            legacy_dir = Path(tmp) / "legacy"
            legacy_out = Path(tmp) / "legacy-out"
            for d in (ev_dir, out1, out2, legacy_dir, legacy_out):
                d.mkdir()

            fx = self._build_complete_source_fixture(ev_dir)
            pname = fx["primary_name"]
            art_meta = fx["art_ref"]

            rust_doc = {
                "schema": sbom_from_drop.RUST_SCHEMA,
                "created_at_utc": "2026-12-15T00:00:00Z",
                "artifact": art_meta,
                "graph": {"components": [{
                    "name": "serde", "version": "1.0.210",
                    "source": "registry+https://github.com/rust-lang/crates.io-index",
                    "license_declared": "MIT OR Apache-2.0",
                    "features_enabled": ["std"], "manifest_path": "/Cargo.toml",
                }]},
            }
            br_doc = {
                "schema": sbom_from_drop.BR_SCHEMA,
                "created_at_utc": "2026-12-15T00:00:00Z",
                "artifact": art_meta,
                "build": {"buildroot_commit": "b" * 40, "arch": "arm", "target": "am1-s9"},
                "legal_info": {"files": [{"path": "licenses/zlib-1.2.13/README", "sha256": "cd" * 32, "size": 42}]},
            }
            for target_dir in (ev_dir, legacy_dir):
                (target_dir / (pname + ".rust-dependencies.json")).write_text(json.dumps(rust_doc), encoding="utf-8")
                (target_dir / (pname + ".buildroot-legal.json")).write_text(json.dumps(br_doc), encoding="utf-8")

            # Run CLI twice with lineage -> byte-identical SPDX + CycloneDX
            for out_dir in (out1, out2):
                proc = subprocess.run(
                    [sys.executable, str(TRUST_DIR / "sbom_from_drop.py"), str(ev_dir),
                     "--artifact", pname, "--format", "both", "--out-dir", str(out_dir)],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)

            spdx1 = (out1 / (pname + ".sbom.spdx.json")).read_bytes()
            spdx2 = (out2 / (pname + ".sbom.spdx.json")).read_bytes()
            cdx1 = (out1 / (pname + ".sbom.cyclonedx.json")).read_bytes()
            cdx2 = (out2 / (pname + ".sbom.cyclonedx.json")).read_bytes()
            self.assertEqual(spdx1, spdx2, "SPDX generation must be byte-deterministic")
            self.assertEqual(cdx1, cdx2, "CycloneDX generation must be byte-deterministic")

            spdx = rc.validate_spdx_binding(
                out1 / (pname + ".sbom.spdx.json"),
                expected_primary_name=pname,
                expected_primary_sha256=art_meta["sha256"],
                lineage=fx["lineage"],
            )
            by_name = {p["name"]: p for p in spdx["packages"]}
            self.assertEqual(by_name["linux-zynq"]["downloadLocation"], "SOURCES-zynq.tar.gz")
            self.assertEqual(by_name["linux-zynq"]["licenseDeclared"], "GPL-2.0-only")
            # Unsupported/UNKNOWN license stays explicitly NOASSERTION
            self.assertEqual(by_name["u-boot-zynq"]["licenseDeclared"], "NOASSERTION")
            self.assertIn("source_revision=uboot-2024.04-pinned", by_name["u-boot-zynq"]["sourceInfo"])

            # Legacy two-inventory control (no lineage file) still succeeds with primary SHA-256
            proc_legacy = subprocess.run(
                [sys.executable, str(TRUST_DIR / "sbom_from_drop.py"), str(legacy_dir),
                 "--artifact", pname, "--format", "spdx", "--out-dir", str(legacy_out)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_legacy.returncode, 0, proc_legacy.stderr + proc_legacy.stdout)
            rc.validate_spdx_binding(
                legacy_out / (pname + ".sbom.spdx.json"),
                expected_primary_name=pname,
                expected_primary_sha256=art_meta["sha256"],
            )

    def test_unlisted_buildroot_and_prefix_collision_refused(self):
        with tempfile.TemporaryDirectory(prefix="wp35-iso-") as tmp:
            root = Path(tmp)
            pname = "DCENTOS_XIL1_S9.tar"
            art_sha = "1" * 64
            art = {"path": pname, "size": 10, "sha256": art_sha}
            rust = {"schema": sbom_from_drop.RUST_SCHEMA, "created_at_utc": "2026-12-15T00:00:00Z",
                    "artifact": art, "graph": {"components": []}}
            br = {"schema": sbom_from_drop.BR_SCHEMA, "created_at_utc": "2026-12-15T00:00:00Z",
                  "artifact": art, "build": {"buildroot_commit": "b" * 40, "arch": "arm", "target": "am1-s9"},
                  "legal_info": {"files": []}}
            (root / (pname + ".rust-dependencies.json")).write_text(json.dumps(rust), encoding="utf-8")
            (root / (pname + ".buildroot-legal.json")).write_text(json.dumps(br), encoding="utf-8")
            # Prefix-colliding neighbor on disk
            (root / (pname + ".extra.rust-dependencies.json")).write_text(json.dumps(rust), encoding="utf-8")
            (root / (pname + ".extra.buildroot-legal.json")).write_text(json.dumps(br), encoding="utf-8")

            # Exact hint ignores prefix-colliding neighbors
            ev = sbom_from_drop.load_evidence(str(root), pname)
            self.assertEqual(Path(ev["rust_path"]).name, pname + ".rust-dependencies.json")
            self.assertEqual(Path(ev["br_path"]).name, pname + ".buildroot-legal.json")

            # release_sbom refuses when Buildroot inventory is on disk but NOT in authenticated producer_result
            rust_bytes = (root / (pname + ".rust-dependencies.json")).read_bytes()
            fake_result = {
                "producer_output_root": str(root),
                "producer_result": {
                    "files": {"primary": art},
                    "ancillary": [{
                        "path": pname + ".rust-dependencies.json",
                        "size": len(rust_bytes),
                        "sha256": _sha256_bytes(rust_bytes),
                    }],
                },
            }
            with self.assertRaisesRegex(release_sbom.SbomLaneError, "lacks required SBOM evidence.*buildroot-legal"):
                release_sbom.stage_sbom_pair(fake_result, "k", "p")

            # Tampered authenticated member bytes are refused before generation
            br_bytes = (root / (pname + ".buildroot-legal.json")).read_bytes()
            fake_result["producer_result"]["ancillary"].append({
                "path": pname + ".buildroot-legal.json",
                "size": len(br_bytes),
                "sha256": "0" * 64,
            })
            with self.assertRaisesRegex(release_sbom.SbomLaneError, "bytes changed before SBOM generation"):
                release_sbom.stage_sbom_pair(fake_result, "k", "p")

    def test_rg26_staging_end_to_end_controls(self):
        with tempfile.TemporaryDirectory(prefix="wp35-rg26-") as tmp:
            stage = Path(tmp) / "staging"
            stage.mkdir()
            fx = self._build_complete_source_fixture(stage)
            pname = fx["primary_name"]

            # Generate real SPDX + CycloneDX via sbom_from_drop
            rust_doc = {
                "schema": sbom_from_drop.RUST_SCHEMA,
                "created_at_utc": "2026-12-15T00:00:00Z",
                "artifact": fx["art_ref"],
                "graph": {"components": []},
            }
            br_doc = {
                "schema": sbom_from_drop.BR_SCHEMA,
                "created_at_utc": "2026-12-15T00:00:00Z",
                "artifact": fx["art_ref"],
                "build": {"buildroot_commit": "b" * 40, "arch": "arm", "target": fx["board"]},
                "legal_info": {"files": [{"path": "licenses/zlib-1.2.13/README", "sha256": "cd" * 32, "size": 42}]},
            }
            ev_tmp = Path(tmp) / "ev"
            ev_tmp.mkdir()
            (ev_tmp / (pname + ".rust-dependencies.json")).write_text(json.dumps(rust_doc), encoding="utf-8")
            (ev_tmp / (pname + ".buildroot-legal.json")).write_text(json.dumps(br_doc), encoding="utf-8")
            (ev_tmp / (pname + rc.LINEAGE_SUFFIX)).write_bytes(fx["lineage_path"].read_bytes())
            self.assertEqual(sbom_from_drop.main([str(ev_tmp), "--artifact", pname, "--format", "both", "--out-dir", str(stage)]), 0)
            (stage / (pname + ".sbom.spdx.json.sig")).write_bytes(b"s" * 64)
            (stage / (pname + ".sbom.cyclonedx.json.sig")).write_bytes(b"s" * 64)
            (stage / "THIRD_PARTY_NOTICES.md").write_text(_valid_notices_text(), encoding="utf-8")
            (stage / "MANIFEST_0.11.0.json").write_text(json.dumps({
                "source_commit": fx["source_commit"],
                "targets": [{"board_target": fx["board"], "source_commit": fx["source_commit"],
                             "files": [fx["art_ref"]]}],
            }), encoding="utf-8")

            def rewrite_sums():
                lines = []
                for p in sorted(stage.iterdir()):
                    if p.name in ("SHA256SUMS", "SHA256SUMS.sig"):
                        continue
                    lines.append(f"{_sha256_bytes(p.read_bytes())}  {p.name}\n")
                (stage / "SHA256SUMS").write_text("".join(lines), encoding="utf-8")

            rewrite_sums()
            # Valid staging passes CLI check_release_gates.py --rg 26 --staging
            proc = subprocess.run(
                [sys.executable, "-I", str(SCRIPT_DIR / "check_release_gates.py"),
                 "--rg", "26", "--staging", str(stage)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            self.assertIn("PASS RG-26", proc.stdout)

            # Held tuple fails
            with self.assertRaisesRegex(rc.ComplianceError, "legally held tuple"):
                rc.verify_staging_rg26(stage, held_tuples=["am1-s9"])

            # Escaping path in SHA256SUMS fails
            orig_sums = (stage / "SHA256SUMS").read_text(encoding="utf-8")
            (stage / "SHA256SUMS").write_text(orig_sums + ("0" * 64 + "  ../escape.txt\n"), encoding="utf-8")
            with self.assertRaisesRegex(rc.ComplianceError, "escaping or invalid filename"):
                rc.verify_staging_rg26(stage)

            # Duplicate row in SHA256SUMS fails
            first_row = orig_sums.splitlines()[0]
            (stage / "SHA256SUMS").write_text(orig_sums + first_row + "\n", encoding="utf-8")
            with self.assertRaisesRegex(rc.ComplianceError, "duplicate filename"):
                rc.verify_staging_rg26(stage)

            # Restore and check bad hash
            (stage / "SHA256SUMS").write_text(orig_sums, encoding="utf-8")
            (stage / "THIRD_PARTY_NOTICES.md").write_text(_valid_notices_text() + "tamper", encoding="utf-8")
            with self.assertRaisesRegex(rc.ComplianceError, "hash mismatch"):
                rc.verify_staging_rg26(stage)

            # Restore and check missing SPDX
            (stage / "THIRD_PARTY_NOTICES.md").write_text(_valid_notices_text(), encoding="utf-8")
            spdx_bytes = (stage / (pname + ".sbom.spdx.json")).read_bytes()
            (stage / (pname + ".sbom.spdx.json")).unlink()
            rewrite_sums()
            with self.assertRaisesRegex(rc.ComplianceError, "missing required SBOM asset"):
                rc.verify_staging_rg26(stage)
            (stage / (pname + ".sbom.spdx.json")).write_bytes(spdx_bytes)
            rewrite_sums()
            self.assertTrue(rc.verify_staging_rg26(stage)["ok"])

    def test_release_notices_and_scoped_spdx_headers(self):
        dcentos_notices = REPO_ROOT / "DCENT_OS_Antminer/THIRD_PARTY_NOTICES.md"
        toolbox_notices = REPO_ROOT / "projects/dcent-toolbox/THIRD_PARTY_NOTICES.md"
        deployed_eeprom = REPO_ROOT / "DCENT_OS_Antminer/dcentrald/dcentrald-api-types/src/deployed_eeprom.rs"
        hashboard_eeprom = REPO_ROOT / "DCENT_OS_Antminer/dcentrald/dcentrald-api-types/src/hashboard_eeprom.rs"

        for p in (dcentos_notices, toolbox_notices, deployed_eeprom, hashboard_eeprom):
            self.assertTrue(p.is_file(), f"required source file must exist: {p}")

        errs = rc.check_notices_text(
            dcentos_notices.read_text(encoding="utf-8"),
            toolbox_notices.read_text(encoding="utf-8"),
            deployed_eeprom.read_text(encoding="utf-8"),
        )
        self.assertEqual(errs, [], f"notice/provenance errors: {errs}")

        # FU-64 invariant preservation: trailing-dash refusal remains intact
        hb_text = hashboard_eeprom.read_text(encoding="utf-8")
        self.assertIn("identity.board_name.ends_with('-')", hb_text)
        # Deployed EEPROM KEY_LARGE remains intact
        dep_text = deployed_eeprom.read_text(encoding="utf-8")
        self.assertIn("pub const KEY_LARGE: [[u8; 16]; 4]", dep_text)

        # Scoped SPDX header hygiene on WP-35 owned scripts
        for rel in (
            "DCENT_OS_Antminer/scripts/release_compliance.py",
            "DCENT_OS_Antminer/scripts/test_release_compliance.py",
            "DCENT_OS_Antminer/scripts/generate_sbom.py",
            "DCENT_OS_Antminer/scripts/producer_drop2.sh",
        ):
            path = REPO_ROOT / rel
            self.assertTrue(path.is_file(), f"missing {rel}")
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: GPL-3.0-only", head, f"{rel} missing SPDX header")

    def test_wp60_channels_template_validator_and_readme_renderer(self):
        freeze = "a" * 40
        tpl = rc.generate_channels_template(freeze, rows=[
            {
                "board_target": "am1-s9",
                "starting_firmware": "stock",
                "route_kind": "first_install_stock",
                "sha256": "b" * 64,
                "source_commit": freeze,
                "channel": "beta",
                "hashes": True,
                "executable_lane": True,
                "evidence_class": "physical",
            },
            {
                "board_target": "am2-s19j",
                "starting_firmware": "DCENT Drop-1",
                "route_kind": "ota_self_update",
                "sha256": "c" * 64,
                "source_commit": freeze,
                "channel": "experimental",
                "hashes": True,
                "executable_lane": True,
                "risk_warning": "Experimental image.",
                "risk_ack_required": True,
                "evidence_class": "historical-unwitnessed",
            },
        ])
        rows = rc.validate_channels_document(tpl, expected_freeze=freeze)
        self.assertEqual(len(rows), 2)
        table = rc.render_channels_platform_table(tpl)
        self.assertIn("Hashes in 0.11.0", table)
        self.assertIn("historical proof on an earlier tree, not re-witnessed", table)
        # Reject Stable designation (RG-34) and hashes=False on an image (A7)
        bad_stable = json.loads(json.dumps(tpl))
        bad_stable["rows"][0]["channel"] = "stable"
        with self.assertRaisesRegex(rc.ComplianceError, "Stable channel is forbidden"):
            rc.validate_channels_document(bad_stable)
        bad_hash = json.loads(json.dumps(tpl))
        bad_hash["rows"][0]["hashes"] = False
        with self.assertRaisesRegex(rc.ComplianceError, "A7 requires hashes=true"):
            rc.validate_channels_document(bad_hash)

    def test_drop2_dated_rename_accepts_original_primary_name_and_rejects_foreign(self):
        with tempfile.TemporaryDirectory(prefix="wp35-drop2-rename-") as tmp:
            stage = Path(tmp) / "staging"
            ev_tmp = Path(tmp) / "ev"
            out_tmp = Path(tmp) / "sbom-out"
            stage.mkdir()
            ev_tmp.mkdir()
            out_tmp.mkdir()
            orig_name = "dcentos-unit.tar"
            dated_name = "DCENTOS_XIL1_S9_beta20261215.tar"

            # Producer signs lineage & SPDX with original producer basename.
            fx = self._build_complete_source_fixture(stage, primary_name=orig_name)
            rust_doc = {
                "schema": sbom_from_drop.RUST_SCHEMA,
                "created_at_utc": "2026-12-15T00:00:00Z",
                "artifact": fx["art_ref"],
                "graph": {"components": []},
            }
            br_doc = {
                "schema": sbom_from_drop.BR_SCHEMA,
                "created_at_utc": "2026-12-15T00:00:00Z",
                "artifact": fx["art_ref"],
                "build": {"buildroot_commit": "b" * 40, "arch": "arm", "target": fx["board"]},
                "legal_info": {"files": [{"path": "licenses/zlib-1.2.13/README", "sha256": "cd" * 32, "size": 42}]},
            }
            (ev_tmp / (orig_name + ".rust-dependencies.json")).write_text(json.dumps(rust_doc), encoding="utf-8")
            (ev_tmp / (orig_name + ".buildroot-legal.json")).write_text(json.dumps(br_doc), encoding="utf-8")
            (ev_tmp / (orig_name + rc.LINEAGE_SUFFIX)).write_bytes(fx["lineage_path"].read_bytes())
            self.assertEqual(sbom_from_drop.main([str(ev_tmp), "--artifact", orig_name, "--format", "both", "--out-dir", str(out_tmp)]), 0)

            # Drop-2 flat rename: rename files to dated names WITHOUT mutating signed JSON bytes.
            (stage / orig_name).rename(stage / dated_name)
            fx["lineage_path"].rename(stage / (dated_name + rc.LINEAGE_SUFFIX))
            (stage / (dated_name + ".sbom.spdx.json")).write_bytes((out_tmp / (orig_name + ".sbom.spdx.json")).read_bytes())
            (stage / (dated_name + ".sbom.spdx.json.sig")).write_bytes(b"s" * 64)
            (stage / (dated_name + ".sbom.cyclonedx.json")).write_bytes((out_tmp / (orig_name + ".sbom.cyclonedx.json")).read_bytes())
            (stage / (dated_name + ".sbom.cyclonedx.json.sig")).write_bytes(b"s" * 64)
            (stage / "THIRD_PARTY_NOTICES.md").write_text(_valid_notices_text(), encoding="utf-8")
            (stage / "MANIFEST_0.11.0.json").write_text(json.dumps({
                "source_commit": fx["source_commit"],
                "targets": [{
                    "board_target": fx["board"],
                    "source_commit": fx["source_commit"],
                    "files": [{
                        "path": dated_name,
                        "original": orig_name,
                        "size": fx["art_ref"]["size"],
                        "sha256": fx["art_ref"]["sha256"],
                    }],
                }],
            }), encoding="utf-8")

            def rewrite_sums():
                lines = []
                for p in sorted(stage.iterdir()):
                    if p.name in ("SHA256SUMS", "SHA256SUMS.sig"):
                        continue
                    lines.append(f"{_sha256_bytes(p.read_bytes())}  {p.name}\n")
                (stage / "SHA256SUMS").write_text("".join(lines), encoding="utf-8")

            rewrite_sums()
            # 1. Exact Drop-2 rename with original producer basename passes RG-26 staging
            summary = rc.verify_staging_rg26(stage)
            self.assertTrue(summary["ok"])
            self.assertEqual(summary["verified_artifacts"], [dated_name])

            # 2. Foreign primary name (neither dated path nor declared original) is refused
            spdx_path = stage / (dated_name + ".sbom.spdx.json")
            with self.assertRaisesRegex(rc.ComplianceError, "SPDX primary package name"):
                rc.validate_spdx_binding(
                    spdx_path,
                    expected_primary_name=dated_name,
                    expected_primary_sha256=fx["art_ref"]["sha256"],
                    original_primary_name="foreign-other-board.tar",
                )

            # 3. Wrong SHA-256 is still refused even when original name matches
            with self.assertRaisesRegex(rc.ComplianceError, "documentNamespace does not bind primary sha256"):
                rc.validate_spdx_binding(
                    spdx_path,
                    expected_primary_name=dated_name,
                    expected_primary_sha256="0" * 64,
                    original_primary_name=orig_name,
                )


if __name__ == "__main__":
    unittest.main()

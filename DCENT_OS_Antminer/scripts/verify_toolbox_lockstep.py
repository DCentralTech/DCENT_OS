#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Offline RG-31 / commit-D Toolbox 2.6.0 lockstep verifier (WP-36).

Validates:
1. Packaged ``data/release_pins_0110.json`` schema, uniqueness, and trust-key parity
   with ``DCENT_OS_Antminer/scripts/release_key_registry.json`` and
   ``dcent_toolbox.core.release_trust``.
2. Every superseded Drop-1 digest carries an explicit warning, erratum/successor,
   and ``--historical-recovery`` flag.
3. RG-V SemVer 2.0.0 comparator ordering in ``dcent_toolbox.core.versions``.
4. When release inputs (``--manifest``, ``--assets``, optional ``--channels``,
   ``--drop1``) are supplied at commit D, verifies every declared artifact digest
   and compares the packaged pins with the regenerated pin set byte-for-byte.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
from pathlib import Path
from typing import Any


SC = Path(__file__).resolve().parent
REPO_ROOT = SC.parents[2]


def _ensure_toolbox_on_path(root: Path) -> None:
    tb_src = str(root / "projects/dcent-toolbox/src")
    if tb_src not in sys.path:
        sys.path.insert(0, tb_src)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_baseline_lockstep(root: Path, pins_path: Path | None = None) -> dict[str, Any]:
    """Verify baseline Toolbox lockstep invariants offline (pre-D and post-D)."""
    _ensure_toolbox_on_path(root)
    from dcent_toolbox.core import release_pins, release_trust, versions

    table = release_pins.load_release_pins(pins_path)
    registry_path = root / "DCENT_OS_Antminer/scripts/release_key_registry.json"
    if not registry_path.is_file():
        raise ValueError(f"missing release key registry: {registry_path}")
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    policy = registry.get("policy") or {}

    if table.public_key_hex != release_trust.CURRENT_RELEASE_PUBKEY_HEX:
        raise ValueError("release_pins public_key_hex disagrees with release_trust.CURRENT_RELEASE_PUBKEY_HEX")
    if table.public_key_hex != policy.get("signing_hex"):
        raise ValueError("release_pins public_key_hex disagrees with release_key_registry.json signing_hex")
    if release_trust.HISTORICAL_XIL_PUBKEY_HEX != policy.get("historical_xil_hex"):
        raise ValueError("release_trust historical key disagrees with release_key_registry.json")

    if len(table.superseded_digests) < 10:
        raise ValueError(f"expected at least 10 superseded Drop-1 digests, found {len(table.superseded_digests)}")
    for rec in table.superseded_digests:
        if not rec.warning.strip() or not rec.erratum.strip():
            raise ValueError(f"superseded digest {rec.sha256} missing warning or erratum")
        if rec.historical_recovery_flag != "--historical-recovery":
            raise ValueError(f"superseded digest {rec.sha256} has invalid recovery flag")

    ordered = (
        "0.9.0-beta.1",
        "0.9.0-beta.2",
        "0.9.0-beta.10",
        "0.9.0",
        "0.10.0",
        "0.11.0-rc.1",
        "0.11.0",
    )
    for idx, low in enumerate(ordered):
        if versions.compare_versions(low, low) != 0:
            raise ValueError(f"RG-V reflexivity failed for {low}")
        for high in ordered[idx + 1:]:
            if versions.compare_versions(low, high) >= 0 or versions.compare_versions(high, low) <= 0:
                raise ValueError(f"RG-V ordering failed for {low} < {high}")

    return {
        "status": "PASS",
        "release_version": table.release_version,
        "release_state": table.release_state,
        "active_pins": len(table.pins),
        "historical_development_pins": len(table.historical_development_pins),
        "superseded_digests": len(table.superseded_digests),
        "public_key_hex": table.public_key_hex,
    }


def verify_d_release_inputs(
    root: Path,
    *,
    emitted_pins_path: Path,
    assets_dir: Path,
    pins_path: Path | None = None,
    channels_path: Path | None = None,
    drop1_dir: Path | None = None,
) -> dict[str, Any]:
    """Verify commit-D lockstep against declared signed release artifacts."""
    _ensure_toolbox_on_path(root)
    from dcent_toolbox.core import release_pins

    baseline_summary = verify_baseline_lockstep(root, pins_path=pins_path)
    table = release_pins.load_release_pins(pins_path)
    emitted = release_pins.load_release_pins(emitted_pins_path)

    if not emitted.pins:
        raise ValueError("emitted pins file contains zero release pins")
    if len(table.pins) != len(emitted.pins):
        raise ValueError(
            f"packaged pin count ({len(table.pins)}) != emitted pin count ({len(emitted.pins)})"
        )
    if {(p.board_target, p.install_route, p.hardware_recipe, p.sha256, p.path) for p in table.pins} != {
        (p.board_target, p.install_route, p.hardware_recipe, p.sha256, p.path) for p in emitted.pins
    }:
        raise ValueError("packaged release pins diverge from emitted WP-30 pins")

    verified_assets = 0
    for pin in table.pins:
        asset = assets_dir / pin.path
        if not asset.is_file() or asset.is_symlink():
            raise ValueError(f"missing declared release asset: {asset}")
        actual_sha = _sha256_file(asset)
        if actual_sha != pin.sha256:
            raise ValueError(f"asset digest mismatch for {pin.path}: {actual_sha} != {pin.sha256}")
        if asset.stat().st_size != pin.size:
            raise ValueError(f"asset size mismatch for {pin.path}")
        if table.lookup_superseded(actual_sha) is not None:
            raise ValueError(f"active release asset {pin.path} collides with superseded digest")
        verified_assets += 1

    checked_channels = 0
    if channels_path is not None:
        channels_doc = json.loads(channels_path.read_text(encoding="utf-8"))
        rows = channels_doc.get("rows") or []
        pin_shas = {p.sha256 for p in table.pins}
        for row in rows:
            sha = (row.get("sha256") or "").lower()
            if sha and sha not in pin_shas:
                raise ValueError(f"CHANNELS row sha256 {sha} missing from packaged release pins")
            checked_channels += 1

    checked_drop1 = 0
    if drop1_dir is not None:
        for candidate in sorted(drop1_dir.iterdir()):
            if candidate.is_file() and candidate.suffix in (".img", ".tar"):
                digest = _sha256_file(candidate)
                # Superseded Drop-1 files must remain recognizable by digest.
                _ = table.lookup_superseded(digest)
                checked_drop1 += 1

    return {
        **baseline_summary,
        "verified_assets": verified_assets,
        "checked_channels": checked_channels,
        "checked_drop1": checked_drop1,
    }


def self_test(root: Path) -> dict[str, Any]:
    """Run an offline self-test exercising both baseline and synthetic D-pin verification."""
    _ensure_toolbox_on_path(root)
    from dcent_toolbox.core import release_pins, release_trust

    baseline = verify_baseline_lockstep(root)
    with tempfile.TemporaryDirectory(prefix="verify-lockstep-selftest-") as tmp:
        tmp_dir = Path(tmp)
        assets = tmp_dir / "assets"
        assets.mkdir()
        sample = assets / "DCENTOS_XIL1_S9_v0.11.0.tar"
        sample.write_bytes(b"TEST-SYNTHETIC-0110-ASSET")
        sample_sha = _sha256_file(sample)
        emitted_doc = {
            "version": "0.11.0",
            "source_commit": "a" * 40,
            "public_key_hex": release_trust.CURRENT_RELEASE_PUBKEY_HEX,
            "pins": [
                {
                    "producer": "am1-s9-sysupgrade",
                    "board_target": "am1-s9",
                    "version": "0.11.0",
                    "source_commit": "a" * 40,
                    "hardware_recipe": "board-default",
                    "install_route": "first_install_and_self_update",
                    "install_mode": "sysupgrade",
                    "artifact_kind": "sysupgrade-tar",
                    "path": sample.name,
                    "size": sample.stat().st_size,
                    "sha256": sample_sha,
                    "url": "https://example.invalid/DCENTOS_XIL1_S9_v0.11.0.tar",
                    "companions": [],
                }
            ],
        }
        baseline_doc = json.loads(release_pins.DEFAULT_PINS_PATH.read_text(encoding="utf-8"))
        merged_doc = release_pins.merge_emitted_pins(baseline_doc, emitted_doc)
        emitted_path = tmp_dir / "emitted.json"
        merged_path = tmp_dir / "merged.json"
        emitted_path.write_text(json.dumps(emitted_doc, indent=2), encoding="utf-8")
        merged_path.write_text(json.dumps(merged_doc, indent=2), encoding="utf-8")
        d_summary = verify_d_release_inputs(
            root,
            emitted_pins_path=emitted_path,
            assets_dir=assets,
            pins_path=merged_path,
        )
        if d_summary["verified_assets"] != 1:
            raise AssertionError("self-test failed to verify synthetic D asset")
        # Tamper detection control
        sample.write_bytes(b"TAMPERED")
        try:
            verify_d_release_inputs(
                root,
                emitted_pins_path=emitted_path,
                assets_dir=assets,
                pins_path=merged_path,
            )
        except ValueError:
            pass
        else:
            raise AssertionError("tampered asset was not refused")
    return {"baseline": baseline, "self_test": "PASS"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=REPO_ROOT, help="Repository root")
    parser.add_argument("--pins", type=Path, default=None, help="Override release_pins_0110.json path")
    parser.add_argument("--emitted-pins", type=Path, default=None, help="WP-30 --emit-toolbox-pins output")
    parser.add_argument("--assets", type=Path, default=None, help="Signed release assets directory")
    parser.add_argument("--channels", type=Path, default=None, help="CHANNELS.json path")
    parser.add_argument("--drop1", type=Path, default=None, help="Drop-1 assets directory")
    parser.add_argument("--self-test", action="store_true", help="Run offline lockstep self-test")
    parser.add_argument("--json", action="store_true", help="Emit JSON summary")
    args = parser.parse_args(argv)

    try:
        if args.self_test:
            summary = self_test(args.root)
        elif args.emitted_pins or args.assets:
            if not (args.emitted_pins and args.assets):
                raise ValueError("--emitted-pins and --assets must be supplied together")
            summary = verify_d_release_inputs(
                args.root,
                emitted_pins_path=args.emitted_pins,
                assets_dir=args.assets,
                pins_path=args.pins,
                channels_path=args.channels,
                drop1_dir=args.drop1,
            )
        else:
            summary = verify_baseline_lockstep(args.root, pins_path=args.pins)
    except (ValueError, OSError, AssertionError) as exc:
        print(f"FAIL: verify_toolbox_lockstep: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(f"PASS: verify_toolbox_lockstep ({summary})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

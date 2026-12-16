#!/usr/bin/env python3
"""Generate and verify release-trust projections from release_key_registry.json.

Single source of truth (WP-12 / RG-10):
- Renders ``projects/dcent-toolbox/src/dcent_toolbox/core/release_trust.py``
  (dependency-free module packaged inside the Toolbox wheel).
- Verifies (``--check``) exact agreement across:
  * ``projects/dcent-toolbox/src/dcent_toolbox/core/release_trust.py``
  * ``DCENT_OS_Antminer/tools/trust/verify_release.py`` (DER SHA-256 fingerprint)
  * ``DCENT_OS_Antminer/tools/trust/docs/KEY_CEREMONY_TEMPLATE.md`` (DER SHA-256)
  * ``DCENT_OS_Antminer/docs/security-posture/SECURITY.md`` (DER SHA-256)
  * ``DCENT_OS_Antminer/scripts/s19k_release_gate.py`` (current release pin)
  * ``.github/workflows/xil-beta-publication-verify.yml`` (historical 2698 pin)
  * ``.github/workflows/xil-beta-release-candidate-gate.yml`` (historical 2698 pin)

Per W1-D14, S19k operational pins (``s19k_aml_install_executor.py:82``,
``s19k_aml_transition_stage1.sh:39/479``, ``s19k_postinstall_witness.py:73``)
are explicitly EXCLUDED from release-key generation and equality checks.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS.parents[2]
sys.path.insert(0, str(SCRIPTS / "lib"))

from release_key_registry import (  # noqa: E402
    canonical_pem_sha256,
    device_anchor_hexes,
    historical_xil_hex,
    host_verify_hexes,
    load_registry_document,
    revoked_key_ids,
    revoked_releases,
    signing_hex,
    spki_der_sha256,
)

DEFAULT_REGISTRY = SCRIPTS / "release_key_registry.json"
TOOLBOX_TRUST_MODULE = (
    REPO_ROOT / "projects/dcent-toolbox/src/dcent_toolbox/core/release_trust.py"
)


def render_toolbox_module(document: dict) -> str:
    cur = signing_hex(document)
    cur_der = spki_der_sha256(cur)
    cur_pem = canonical_pem_sha256(cur)
    dev_keys = tuple(device_anchor_hexes(document))
    host_keys = tuple(host_verify_hexes(document))
    hist = historical_xil_hex(document)
    hist_der = spki_der_sha256(hist) if hist else ""
    hist_pem = canonical_pem_sha256(hist) if hist else ""
    rev_keys = tuple(revoked_key_ids(document))
    rev_rels = tuple(revoked_releases(document))
    return (
        '"""Generated from DCENT_OS_Antminer/scripts/release_key_registry.json.\n'
        "\n"
        "DO NOT HAND-EDIT: regenerate with\n"
        "``python3 DCENT_OS_Antminer/scripts/generate_release_trust.py --write``\n"
        "and verify with ``--check``. Dependency-free for installed wheels.\n"
        '"""\n'
        "from __future__ import annotations\n"
        "\n"
        f"CURRENT_RELEASE_PUBKEY_HEX: str = {cur!r}\n"
        f"CURRENT_RELEASE_PUBKEY_DER_SHA256: str = {cur_der!r}\n"
        f"CURRENT_RELEASE_PUBKEY_PEM_SHA256: str = {cur_pem!r}\n"
        f"DEVICE_ANCHOR_PUBKEY_HEXES: tuple[str, ...] = {dev_keys!r}\n"
        f"HOST_VERIFY_PUBKEY_HEXES: tuple[str, ...] = {host_keys!r}\n"
        f"HISTORICAL_XIL_PUBKEY_HEX: str = {(hist or '')!r}\n"
        f"HISTORICAL_XIL_PUBKEY_DER_SHA256: str = {hist_der!r}\n"
        f"HISTORICAL_XIL_PUBKEY_PEM_SHA256: str = {hist_pem!r}\n"
        f"REVOKED_KEY_IDS: tuple[str, ...] = {rev_keys!r}\n"
        f"REVOKED_RELEASES: tuple[str, ...] = {rev_rels!r}\n"
        "\n"
        "# Compatibility aliases consumed by dcent_toolbox.core.install_package.\n"
        "DEFAULT_RELEASE_PUBKEY_HEX: str = CURRENT_RELEASE_PUBKEY_HEX\n"
        "DEFAULT_RELEASE_PUBKEY_HEXES: tuple[str, ...] = HOST_VERIFY_PUBKEY_HEXES\n"
    )


def check_projections(repo_root: Path, document: dict) -> list[str]:
    errors: list[str] = []
    cur = signing_hex(document)
    cur_der = spki_der_sha256(cur)
    hist = historical_xil_hex(document)

    # 1. Generated Toolbox module
    tb_mod = repo_root / "projects/dcent-toolbox/src/dcent_toolbox/core/release_trust.py"
    expected_mod = render_toolbox_module(document)
    if not tb_mod.is_file() or tb_mod.read_text(encoding="utf-8") != expected_mod:
        errors.append(f"{tb_mod.relative_to(repo_root)}: out of sync with release_key_registry.json")

    # 2. Standalone verify_release.py DER fingerprint pin
    vr = repo_root / "DCENT_OS_Antminer/tools/trust/verify_release.py"
    if not vr.is_file():
        errors.append("missing verify_release.py")
    else:
        vr_text = vr.read_text(encoding="utf-8")
        m = re.search(r'EXPECTED_PUBKEY_SHA256\s*=\s*\(\s*"([0-9a-f]{64})"\s*\)', vr_text)
        if not m or m.group(1) != cur_der:
            errors.append(
                f"{vr.relative_to(repo_root)}: EXPECTED_PUBKEY_SHA256 != registry DER sha256 {cur_der}"
            )

    # 3. Exported trust docs: KEY_CEREMONY_TEMPLATE.md & SECURITY.md
    for rel in (
        "DCENT_OS_Antminer/tools/trust/docs/KEY_CEREMONY_TEMPLATE.md",
        "DCENT_OS_Antminer/docs/security-posture/SECURITY.md",
    ):
        p = repo_root / rel
        if not p.is_file() or cur_der not in p.read_text(encoding="utf-8"):
            errors.append(f"{rel}: missing current DER sha256 {cur_der}")

    # 4. s19k_release_gate.py follows Toolbox current release signer (per W1-D14)
    gate = repo_root / "DCENT_OS_Antminer/scripts/s19k_release_gate.py"
    if not gate.is_file():
        errors.append("missing s19k_release_gate.py")
    else:
        g_text = gate.read_text(encoding="utf-8")
        m = re.search(r'DEFAULT_EXPECTED_PUBKEY_HEX\s*=\s*\(\s*"([0-9a-f]{64})"\s*\)', g_text)
        if not m or m.group(1) != cur:
            errors.append(
                f"{gate.relative_to(repo_root)}: DEFAULT_EXPECTED_PUBKEY_HEX != current {cur}"
            )

    # 5. Historical Xilinx workflows pin historical lineage key (2698)
    if hist:
        for rel in (
            ".github/workflows/xil-beta-publication-verify.yml",
            ".github/workflows/xil-beta-release-candidate-gate.yml",
        ):
            wf = repo_root / rel
            if not wf.is_file() or f"DCENT_BETA_PUBKEY_HEX: {hist}" not in wf.read_text(encoding="utf-8"):
                errors.append(f"{rel}: DCENT_BETA_PUBKEY_HEX != historical lineage {hist}")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, default=DEFAULT_REGISTRY)
    parser.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="Write generated release_trust.py")
    mode.add_argument("--check", action="store_true", help="Fail nonzero on any drift")
    args = parser.parse_args(argv)

    document = load_registry_document(args.registry)
    if args.write:
        target = args.repo_root / "projects/dcent-toolbox/src/dcent_toolbox/core/release_trust.py"
        target.write_text(render_toolbox_module(document), encoding="utf-8")
        print(f"wrote {target}")
        return 0

    errors = check_projections(args.repo_root, document)
    if errors:
        for err in errors:
            print(f"DRIFT: {err}", file=sys.stderr)
        return 1
    print("PASS: all release trust projections match release_key_registry.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

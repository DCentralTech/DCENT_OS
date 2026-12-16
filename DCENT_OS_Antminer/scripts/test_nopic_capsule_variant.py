#!/usr/bin/env python3
"""Wave-20 nopic-capsule pins (lane nopic-capsule, 2026-10-17).

Pins the G-016 deliverables — the noPIC SKU voltage-control variant profile
(dcentrald-silicon-profiles ``nopic_voltage_profile``) and the noPIC capsule
variant arm of ``build_am3_route_capsule.py``:

1. **variant table law** — the four AML-rideable noPIC variants (S19j Pro,
   S19j Pro+, S19k Pro, S19 XP) name REAL install_matrix boards, and the
   S19j noPIC SKU is deliberately absent (am2 XIL Zynq carrier — no drop-1
   AML base; its posture is profile-only, honestly scoped).
2. **cross-language refusal pin** — the builder's
   ``NOPIC_VOLTAGE_ACTUATION_REFUSED`` is byte-identical to the Rust SSOT
   constant in ``nopic_voltage_profile.rs`` (one named error, two edges,
   never reworded on one side alone).
3. **registry law** — the silicon-profiles module registry carries the
   ``nopic_voltage_profile`` module row (default-enabled, ledger-scoped,
   authority ceiling >= 80 chars).
4. **hermetic builder proof** — a synthetic base capsule (tempdir, same
   member grammar) drives ``build_nopic_variant`` end-to-end: marker member
   ``etc/dcentos/voltage_profile`` = ``nopic`` lands in the root cpio,
   board_target follows the variant table (base-key law; the S19k Pro
   variant stamps its own deployed NoPic identity ``am3-s19kpro``),
   MANIFEST carries the ``voltage_variant`` identity, SHA256SUMS verifies,
   the MANIFEST.sig verifies against the capsule's embedded lane dev key,
   and the uImage header is self-consistent.
5. **refusal cross-proofs** (the deliverable IS the refusal):
   ``admit_voltage_plan_against_capsule`` — a PIC/dsPIC voltage plan against
   a noPIC-marked capsule REFUSES with the named error; a noPIC posture
   against an unmarked (PIC-fitted base) capsule REFUSES; the matching
   marker+posture combination admits.
6. **integration (skips without lane scratch)** — every REAL drop-1-derived
   variant capsule under ``emu-twin/qemu/scratch-aml/`` pins to its table
   row: variant identity + marker + sig + kernel byte-identity + provenance,
   and the cross-refusals run against the real MANIFESTs.
7. **census sync** — gaps.tsv G-016 sits at class c with the dated
   RA-2026-10-17 note naming what was built (profile + capsule variant).

Run standalone (from DCENT_OS_Antminer):

    python3 scripts/test_nopic_capsule_variant.py
    python3 -m pytest -q scripts/test_nopic_capsule_variant.py

License: GPL-3.0 (DCENT_OS).
Fund: https://d-central.tech/fund/
"""

from __future__ import annotations

import csv
import gzip
import hashlib
import importlib.util
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

import pytest

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DCENTOS_DIR = os.path.normpath(os.path.join(SCRIPT_DIR, ".."))
REPO_ROOT = os.path.normpath(os.path.join(DCENTOS_DIR, "..", ".."))
SCRATCH = Path(DCENTOS_DIR) / "emu-twin" / "qemu" / "scratch-aml"
INSTALL_MATRIX = Path(DCENTOS_DIR) / "docs" / "architecture" / "install_matrix.tsv"
GAPS_TSV = Path(REPO_ROOT) / "docs" / "dev" / "2026-10-15-compat-parity" / "gaps.tsv"
SILICON_REGISTRY = (
    Path(DCENTOS_DIR) / "docs" / "architecture"
    / "dcentrald_silicon_profiles_module_registry.json"
)
RUST_PROFILE_MODULE = (
    Path(DCENTOS_DIR) / "dcentrald" / "dcentrald-silicon-profiles" / "src"
    / "nopic_voltage_profile.rs"
)

_SPEC = importlib.util.spec_from_file_location(
    "build_am3_route_capsule",
    os.path.join(SCRIPT_DIR, "build_am3_route_capsule.py"),
)
BUILDER = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(BUILDER)

NOPIC_VARIANT_TARGETS = BUILDER.NOPIC_VARIANT_TARGETS
NOPIC_MARKER_MEMBER = BUILDER.NOPIC_MARKER_MEMBER
NOPIC_MARKER_BYTES = BUILDER.NOPIC_MARKER_BYTES
REFUSAL = BUILDER.NOPIC_VOLTAGE_ACTUATION_REFUSED


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _skip(msg: str) -> None:
    """Scratch-dependent skip that is safe under BOTH runners: pytest marks
    the test skipped; the native runner prints the SKIP line and passes
    (pytest.skip outside pytest raises and would crash the native runner —
    the same law the wave-19 am3-route suite follows)."""
    if os.environ.get("PYTEST_CURRENT_TEST"):
        pytest.skip(msg)
    print(f"SKIP {msg}")


def _read_cpio_member(cpio: bytes, member: str) -> bytes | None:
    """Extract one regular file's bytes from a newc cpio stream."""
    marker = f"{member}\0".encode()
    idx = cpio.find(marker)
    if idx < 0:
        return None
    fsize = int(cpio[idx - 110 + 54:idx - 110 + 62], 16)
    data_off = idx + len(marker) + ((4 - ((110 + len(marker)) % 4)) % 4)
    return cpio[data_off:data_off + fsize]


def _unwrap_root(root_path: Path) -> bytes:
    root = root_path.read_bytes()
    magic, _hcrc, _t, size, *_ = struct.unpack(">7I", root[:28])
    assert magic == 0x27051956, "root member is not a uImage"
    assert size == len(root) - 64, "uImage size field mismatch"
    return gzip.decompress(root[64:])


def _matrix_rows():
    with open(INSTALL_MATRIX, newline="", encoding="utf-8") as fh:
        return {r["board_target"]: r for r in csv.DictReader(fh, delimiter="\t")}


def _gaps_rows():
    with open(GAPS_TSV, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh, delimiter="\t"))


# ── 1. variant table law ────────────────────────────────────────────────────

def test_variant_table_covers_the_four_aml_skus_only():
    matrix = _matrix_rows()
    skus = [r["sku_label"] for r in NOPIC_VARIANT_TARGETS]
    assert skus == [
        "S19j Pro noPIC", "S19j Pro+ noPIC",
        "S19k Pro noPIC", "S19 XP noPIC",
    ], "the AML-rideable G-016 SKUs, pinned"
    for r in NOPIC_VARIANT_TARGETS:
        where = r["sku_label"]
        assert r["base_board"] in matrix, f"{where}: base board not in matrix"
        assert r["variant_board_target"] in matrix, (
            f"{where}: variant board_target not in matrix")
    # the am2-carried S19j noPIC has NO AML base — profile-only, honestly
    # scoped (the Rust module carries it; this builder does not).
    assert not any(r["base_model_key"] == "s19j" for r in NOPIC_VARIANT_TARGETS)
    assert "S19j noPIC" not in skus


def test_variant_board_targets_follow_the_base_key_law():
    by_key = {r["base_model_key"]: r for r in NOPIC_VARIANT_TARGETS}
    # every variant keeps its base board_target EXCEPT S19k Pro, which
    # stamps its own deployed NoPic identity am3-s19kpro (the distinct
    # registry row the physical unit flashes).
    assert by_key["s19jpro"]["variant_board_target"] == "am3-s19jpro-aml"
    assert by_key["s19jproplus"]["variant_board_target"] == "am3-s19jproplus"
    assert by_key["s19k"]["variant_board_target"] == "am3-s19kpro"
    assert by_key["s19xp"]["variant_board_target"] == "am3-s19xp"


# ── 2. cross-language refusal pin ───────────────────────────────────────────

def test_the_named_refusal_is_one_constant_in_both_languages():
    src = RUST_PROFILE_MODULE.read_text(encoding="utf-8")
    anchor = "pub const NOPIC_VOLTAGE_ACTUATION_REFUSED: &str ="
    start = src.index(anchor) + len(anchor)
    # the constant is Rust adjacent-string-literal concatenation over
    # several quoted segments; walk to the TERMINATING ';' (outside any
    # quote — the pinned text itself contains "to drive; rail cut").
    segments = []
    i = start
    while i < len(src):
        ch = src[i]
        if ch == '"':
            e = src.index('"', i + 1)
            segments.append(src[i + 1:e])
            i = e + 1
            continue
        if ch == ";":
            break
        i += 1
    # Rust line continuations (backslash-newline-leading-whitespace inside
    # the literal) are stripped by rustc; mirror that semantic here.
    rust_const = re.sub(r"\\\n\s*", "", "".join(segments))
    assert rust_const, "Rust SSOT constant body did not parse"
    assert rust_const == REFUSAL, (
        "the Rust and Python refusal constants must be byte-identical "
        f"(rust={rust_const!r} python={REFUSAL!r})")
    # the load-bearing needles (electrical law) hold in the one constant
    for needle in (
        "noPIC voltage actuation refused",
        "factory PIC omission",
        "there is no controller to drive",
        "GPIO437/kernel power owner",
        "never raw-dd pl35x",
    ):
        assert needle in REFUSAL, needle


# ── 3. registry law ─────────────────────────────────────────────────────────

def test_silicon_profiles_registry_carries_the_profile_module():
    reg = json.loads(SILICON_REGISTRY.read_text(encoding="utf-8"))
    row = next(
        (m for m in reg["modules"] if m["module"] == "nopic_voltage_profile"),
        None,
    )
    assert row is not None, "nopic_voltage_profile module missing from registry"
    assert row["default_enabled"] is True
    assert row["default_tests"] >= 14
    assert len(row["authority_ceiling"]) >= 80
    assert row["ledger_rows"], "module must scope ledger rows"
    # the module source exists at the registered path
    assert (Path(REPO_ROOT) / row["source"]).is_file()


# ── 4. hermetic builder proof (synthetic base, tempdir) ─────────────────────

def _synthetic_base(root: Path, board: str) -> Path:
    """A minimal drop-1-grammar base capsule: kernel bytes, uImage-wrapped
    gzip cpio carrying etc/dcentos/board_target, MANIFEST.json with a
    rootfs payload entry, METADATA with a Board: line."""
    src = root / board / f"sysupgrade-{board}"
    src.mkdir(parents=True)
    (src / "kernel").write_bytes(b"SYNTHETIC-KERNEL-" + board.encode() + b"\x00" * 64)
    cpio = BUILDER._cpio_entry("etc/dcentos/board_target", f"{board}\n".encode())
    cpio += BUILDER._cpio_entry("TRAILER!!!", b"")
    gz = BUILDER.gzip_deterministic(cpio)
    header = struct.pack(">7I4B", 0x27051956, 0, 0, len(gz),
                         0x1080000, 0x1080000, zlib.crc32(gz) & 0xFFFFFFFF,
                         5, 2, 2, 0) + b"synthetic-base".ljust(32, b"\x00")
    assert len(header) == 64
    hcrc = zlib.crc32(header[8:]) & 0xFFFFFFFF
    header = header[:4] + struct.pack(">I", hcrc) + header[8:]
    root_member = header + gz
    (src / "root").write_bytes(root_member)
    manifest = {
        "board": board,
        "board_target": board,
        "created_at_utc": "2026-10-02T00:00:00Z",
        "payloads": {"rootfs": {"path": f"sysupgrade-{board}/root",
                                "size": len(root_member),
                                "sha256": _sha(src / "root")}},
    }
    (src / "MANIFEST.json").write_text(json.dumps(manifest, indent=2) + "\n")
    (src / "METADATA").write_text(f"Board: {board}\nSynthetic: base fixture\n")
    return src


def test_hermetic_variant_build_from_synthetic_base():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        row = next(r for r in NOPIC_VARIANT_TARGETS
                   if r["base_model_key"] == "s19xp")
        _synthetic_base(root, row["base_board"])
        dst = BUILDER.build_nopic_variant(row, root=root)
        board = row["variant_board_target"]
        # MANIFEST variant identity
        manifest = json.loads((dst / "MANIFEST.json").read_text())
        assert manifest["board"] == board
        vv = manifest["voltage_variant"]
        assert vv["class"] == "nopic"
        assert vv["sku"] == row["sku_label"]
        assert vv["base_model_key"] == row["base_model_key"]
        assert vv["actuation"] == "refused-no-controller"
        assert vv["named_refusal"] == REFUSAL
        assert manifest["payloads"]["rootfs"]["sha256"] == _sha(dst / "root")
        assert manifest["payloads"]["rootfs"]["path"].endswith(
            f"sysupgrade-{row['base_board']}-nopic/root")
        # marker + board_target in the root cpio
        cpio = _unwrap_root(dst / "root")
        assert _read_cpio_member(cpio, NOPIC_MARKER_MEMBER) == NOPIC_MARKER_BYTES
        assert _read_cpio_member(cpio, "etc/dcentos/board_target") == (
            f"{board}\n".encode())
        # uImage self-consistency
        root_bytes = (dst / "root").read_bytes()
        _magic, _hcrc, _t, size, _load, _ep, dcrc = struct.unpack(
            ">7I", root_bytes[:28])
        assert size == len(root_bytes) - 64
        assert dcrc == (zlib.crc32(root_bytes[64:]) & 0xFFFFFFFF)
        # kernel byte-identical to base
        base_kernel = (root / row["base_board"] / f"sysupgrade-{row['base_board']}"
                       / "kernel").read_bytes()
        assert (dst / "kernel").read_bytes() == base_kernel
        # SHA256SUMS verifies
        out = subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=dst,
                             capture_output=True, text=True)
        assert out.returncode == 0, out.stdout + out.stderr
        # MANIFEST.sig verifies against the capsule's embedded key
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        key = load_pem_public_key((dst / "release_ed25519.pub").read_bytes())
        assert isinstance(key, Ed25519PublicKey)
        key.verify((dst / "MANIFEST.sig").read_bytes(),
                   (dst / "MANIFEST.json").read_bytes())
        # provenance records the variant class + lineage
        prov = json.loads((dst / "REMINT-PROVENANCE.json").read_text())
        assert prov["voltage_variant_class"] == "nopic"
        assert prov["base_board"] == row["base_board"]
        assert prov["sku_label"] == row["sku_label"]
        assert prov["variant_root_sha256"] == _sha(dst / "root")
        # METADATA carries the Voltage-Profile line
        meta = (dst / "METADATA").read_text()
        assert f"Voltage-Profile: nopic ({row['sku_label']}" in meta
        assert "factory PIC omission" in meta


def test_s19k_variant_stamps_the_deployed_nopic_identity_hermetically():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        row = next(r for r in NOPIC_VARIANT_TARGETS
                   if r["base_model_key"] == "s19k")
        _synthetic_base(root, row["base_board"])
        dst = BUILDER.build_nopic_variant(row, root=root)
        cpio = _unwrap_root(dst / "root")
        assert _read_cpio_member(cpio, "etc/dcentos/board_target") == (
            b"am3-s19kpro\n")
        assert _read_cpio_member(cpio, NOPIC_MARKER_MEMBER) == NOPIC_MARKER_BYTES


# ── 5. refusal cross-proofs (pure; the deliverable IS the refusal) ──────────

def _capsule_voltage_marker(manifest: dict | None):
    """Capsule voltage marker from a MANIFEST (integration edge of the
    Rust CapsuleVoltageMarker law)."""
    if manifest is None:
        return None
    vv = manifest.get("voltage_variant")
    if vv is None or vv.get("class") != "nopic":
        return None
    return vv.get("base_model_key")


def test_pic_plan_on_a_nopic_capsule_refuses_with_the_named_error():
    marker = {"voltage_variant": {"class": "nopic", "base_model_key": "s19k"}}
    for controller in ("dspic33ep", "pic16f1704", "pic1704"):
        refused = BUILDER.refuse_voltage_plan(marker, controller)
        assert refused is not None, controller
        assert REFUSAL in refused, refused
        assert controller in refused, refused
        assert "s19k" in refused, refused


def test_nopic_posture_on_an_unmarked_capsule_refuses_and_vice_versa():
    # vice versa: the base (PIC-fitted, unmarked) capsule refuses the noPIC
    # posture — treating a PIC unit as noPIC would strand the real
    # controller's safety state.
    base_manifest = {"board": "am3-s19xp"}  # no voltage_variant
    refused = BUILDER.refuse_voltage_plan(base_manifest, "nopic-posture:s19xp")
    assert refused is not None
    assert "no noPIC voltage_profile marker" in refused, refused
    # None (no manifest at all) refuses everything fail-closed
    assert BUILDER.refuse_voltage_plan(None, "dspic33ep") is not None


def test_matching_marker_and_posture_admits():
    marker = {"voltage_variant": {"class": "nopic", "base_model_key": "s19xp"}}
    assert BUILDER.refuse_voltage_plan(marker, "nopic-posture:s19xp") is None
    # mismatched base key refuses (variant identity may not float)
    refused = BUILDER.refuse_voltage_plan(marker, "nopic-posture:s19k")
    assert refused is not None and "mismatch" in refused, refused


# ── 6. integration: real drop-1-derived variant capsules (needs scratch) ────

def _real_variants():
    out = []
    for row in NOPIC_VARIANT_TARGETS:
        cap = (SCRATCH / f"{row['base_board']}-nopic"
               / f"sysupgrade-{row['base_board']}-nopic")
        if cap.is_dir():
            out.append((row, cap))
    return out


def test_real_variant_capsules_pin_to_their_table_rows():
    variants = _real_variants()
    if not variants:
        _skip("lane scratch nopic variants absent "
              "(run: build_am3_route_capsule.py --all-nopic)")
        return
    assert len(variants) == len(NOPIC_VARIANT_TARGETS), (
        "partial variant set in scratch")
    for row, cap in variants:
        board = row["variant_board_target"]
        manifest = json.loads((cap / "MANIFEST.json").read_text())
        assert manifest["board"] == board, board
        assert manifest["board_target"] == board, board
        vv = manifest["voltage_variant"]
        assert vv["sku"] == row["sku_label"], board
        assert vv["base_model_key"] == row["base_model_key"], board
        assert vv["named_refusal"] == REFUSAL, board
        assert manifest["payloads"]["rootfs"]["sha256"] == _sha(cap / "root")
        # marker rides the real root cpio
        cpio = _unwrap_root(cap / "root")
        assert _read_cpio_member(cpio, NOPIC_MARKER_MEMBER) == NOPIC_MARKER_BYTES
        assert _read_cpio_member(cpio, "etc/dcentos/board_target") == (
            f"{board}\n".encode())
        # kernel byte-identical to the real drop-1 cohort kernel
        assert _sha(cap / "kernel") == (
            "d5013ac9f545df3b0792ea2cd8902b51e323bbb6f73ff0fea17bbee9f6157fe6"), board
        # SHA256SUMS + sig verify
        out = subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=cap,
                             capture_output=True, text=True)
        assert out.returncode == 0, board
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        key = load_pem_public_key((cap / "release_ed25519.pub").read_bytes())
        key.verify((cap / "MANIFEST.sig").read_bytes(),
                   (cap / "MANIFEST.json").read_bytes())
        # provenance + lineage against the real base
        prov = json.loads((cap / "REMINT-PROVENANCE.json").read_text())
        assert prov["base_board"] == row["base_board"], board
        assert "NOT a production capsule" in prov["class"], board
        # twin initrd carries the marker too
        initrd = (SCRATCH / f"{row['base_board']}-nopic" / "root.cpio.gz")
        assert _read_cpio_member(gzip.decompress(initrd.read_bytes()),
                                 NOPIC_MARKER_MEMBER) == NOPIC_MARKER_BYTES


def test_real_cross_refusals_run_against_real_manifests():
    variants = _real_variants()
    if not variants:
        _skip("lane scratch nopic variants absent")
        return
    for row, cap in variants:
        nopic_manifest = json.loads((cap / "MANIFEST.json").read_text())
        # PIC plan against the noPIC capsule: refused, named
        refused = BUILDER.refuse_voltage_plan(nopic_manifest, "dspic33ep")
        assert refused is not None and REFUSAL in refused, row["sku_label"]
        # matching noPIC posture: admitted
        assert BUILDER.refuse_voltage_plan(
            nopic_manifest, f"nopic-posture:{row['base_model_key']}") is None
        # the BASE capsule (unmarked) refuses the noPIC posture
        base_cap = (SCRATCH / row["base_board"] / f"sysupgrade-{row['base_board']}")
        if base_cap.is_dir():
            base_manifest = json.loads((base_cap / "MANIFEST.json").read_text())
            assert "voltage_variant" not in base_manifest, row["base_board"]
            refused = BUILDER.refuse_voltage_plan(
                base_manifest, f"nopic-posture:{row['base_model_key']}")
            assert refused is not None, row["base_board"]
            assert "no noPIC voltage_profile marker" in refused


# ── 7. census sync ──────────────────────────────────────────────────────────

def test_g016_re_adjudicated_with_dated_note():
    row = next(r for r in _gaps_rows() if r["gap_id"] == "G-016")
    assert row["class"] == "c", "G-016 must sit at class c after wave-20"
    assert "RA-2026-10-17:" in row["notes"], row["notes"]
    assert "profile" in row["notes"] and "capsule" in row["notes"], (
        "the RA note must name what was built")


def main() -> int:
    tests = [(name, fn) for name, fn in sorted(globals().items())
             if name.startswith("test_") and callable(fn)]
    failures = 0
    for name, fn in tests:
        try:
            fn()
            print(f"PASS {name}")
        except Exception as exc:  # noqa: BLE001 — native runner reports all
            failures += 1
            print(f"FAIL {name}: {exc}")
    print(f"{len(tests) - failures}/{len(tests)} passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

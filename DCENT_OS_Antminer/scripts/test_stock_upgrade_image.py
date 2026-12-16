#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Offline tests for the stock web-UI upgrade container builder.

All fixtures are tiny synthetic capsules built in tmp dirs - never corpus
bytes. The oracle tests re-implement the stock handler validation laws
documented in  and prove:

* our era-a container passes the era-a (pre-2019-07-31) stock validation;
* the same unsigned container is refused by the era-b (2019-07-31+)
  validation exactly the way the stock handler refuses it;
* every signature-walled generation is refused by the builder with a
  precise diagnostic and a route pointer to the authorized media rails.

Run from the scripts/ cwd (house rule for dcentos script tests).
"""

from __future__ import annotations

import gzip
import hashlib
import importlib.util
import io
import json
import os
import sys
import tarfile
from pathlib import Path

import pytest

SCRIPT = Path(__file__).with_name("build_stock_upgrade_image.py")
SPEC = importlib.util.spec_from_file_location("build_stock_upgrade_image", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)


# ---------------------------------------------------------------------------
# Synthetic fixtures (never corpus bytes)
# ---------------------------------------------------------------------------

INSTALLER_TEXT = (
    "#!/bin/sh\n"
    "# synthetic stage1 owned by the capsule rails\n"
    "echo \"stage1: payload at $DCENT_STOCK_UI_PAYLOAD\"\n"
    "exit 0\n"
)


def make_synthetic_capsule(directory: Path, name: str = "dcent-capsule-test.tar") -> Path:
    path = directory / name
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tar:
        for member, data in (
            ("MANIFEST.json", b'{"board_target": "am1-s9", "version": "9.9.9"}\n'),
            ("root/README", b"synthetic dcent capsule payload\n"),
        ):
            info = tarfile.TarInfo(member)
            info.size = len(data)
            info.mtime = 0
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))
    path.write_bytes(buf.getvalue())
    return path


@pytest.fixture()
def workspace(tmp_path: Path) -> dict:
    capsule = make_synthetic_capsule(tmp_path)
    installer = tmp_path / "stage1.sh"
    installer.write_text(INSTALLER_TEXT)
    return {
        "capsule": capsule,
        "installer": installer,
        "output": tmp_path / "dcent-stock-upgrade-am1-s9-xil-era-a-V4000.tar.gz",
        "tmp": tmp_path,
    }


def build_default(ws: dict, **overrides) -> dict:
    kwargs = dict(
        generation="am1-s9-xil-era-a",
        capsule_path=ws["capsule"],
        installer_path=ws["installer"],
        output_path=ws["output"],
        fw_version="4000",
        package_version="V4000",
    )
    kwargs.update(overrides)
    return MODULE.build_stock_upgrade_image(**kwargs)


def tar_names(path: Path) -> list[tarfile.TarInfo]:
    with tarfile.open(path, "r:gz") as tar:
        return tar.getmembers()


def read_member(path: Path, name: str) -> bytes:
    with tarfile.open(path, "r:gz") as tar:
        handle = tar.extractfile(name)
        assert handle is not None
        return handle.read()


# ---------------------------------------------------------------------------
# CLI registry
# ---------------------------------------------------------------------------

def test_cli_lists_all_generations_with_honest_verdicts(capsys):
    code = MODULE.main(["--list"])
    out = capsys.readouterr().out
    assert code == 0
    for generation in MODULE.GENERATIONS:
        assert generation in out
    assert out.count("BUILDABLE") == 1
    assert "am1-s9-xil-era-a" in out
    for walled in ("am1-s9-xil-era-b", "am2-xil-bmu", "am3-aml-bmu", "am3-bb-bmu", "cv-bmu", "aml-sd-burn"):
        assert walled in out
        assert "REFUSED" in out


# ---------------------------------------------------------------------------
# Golden container shape (era a)
# ---------------------------------------------------------------------------

def test_build_era_a_golden_shape(workspace):
    manifest = build_default(workspace)
    members = {m.name: m for m in tar_names(workspace["output"])}
    assert set(members) == {"runme.sh", "fw.tar.gz", "ubi_info", "version_number"}
    assert members["runme.sh"].mode == 0o755
    assert members["fw.tar.gz"].mode == 0o644
    assert members["ubi_info"].mode == 0o644
    assert members["version_number"].mode == 0o644
    assert not any(m.issym() or m.islnk() for m in members.values())

    fw_bytes = read_member(workspace["output"], "fw.tar.gz")
    with tarfile.open(fileobj=io.BytesIO(fw_bytes), mode="r:gz") as fw:
        fw_members = {m.name: m for m in fw.getmembers()}
    assert set(fw_members) == {"version", "payload/dcent-capsule-test.tar", "install/stage1.sh"}
    assert fw_members["install/stage1.sh"].mode == 0o755

    version_raw = read_member(workspace["output"], "version_number")
    assert version_raw == b"V4000\n"


def test_build_is_deterministic(workspace, tmp_path_factory):
    manifest1 = build_default(workspace)
    first = workspace["output"].read_bytes()
    second_dir = tmp_path_factory.mktemp("rebuild")
    manifest2 = MODULE.build_stock_upgrade_image(
        generation="am1-s9-xil-era-a",
        capsule_path=workspace["capsule"],
        installer_path=workspace["installer"],
        output_path=second_dir / "again.tar.gz",
        fw_version="4000",
        package_version="V4000",
    )
    assert (second_dir / "again.tar.gz").read_bytes() == first
    assert manifest1["container_sha256"] == manifest2["container_sha256"]


def test_build_no_replace_policy(workspace):
    build_default(workspace)
    with pytest.raises(MODULE.StockUpgradeBuildError, match="no-replace"):
        build_default(workspace)


def test_plan_mode_writes_nothing(workspace):
    ws_out = workspace["output"]
    manifest = MODULE.build_stock_upgrade_image(
        generation="am1-s9-xil-era-a",
        capsule_path=workspace["capsule"],
        installer_path=workspace["installer"],
        output_path=ws_out,
        fw_version="4000",
        package_version="V4000",
        plan_only=True,
    )
    assert not ws_out.exists()
    assert manifest["generation"] == "am1-s9-xil-era-a"
    assert manifest["fw_version"] == 4000
    assert manifest["capsule_sha256"] == hashlib.sha256(workspace["capsule"].read_bytes()).hexdigest()


def test_capsule_bytes_round_trip(workspace):
    build_default(workspace)
    fw_bytes = read_member(workspace["output"], "fw.tar.gz")
    with tarfile.open(fileobj=io.BytesIO(fw_bytes), mode="r:gz") as fw:
        handle = fw.extractfile("payload/dcent-capsule-test.tar")
        assert handle is not None
        carried = handle.read()
    assert carried == workspace["capsule"].read_bytes()


# ---------------------------------------------------------------------------
# Version-file naming laws
# ---------------------------------------------------------------------------

def test_fw_version_floor_enforced(workspace):
    with pytest.raises(MODULE.StockUpgradeBuildError, match="4000"):
        build_default(workspace, fw_version="3999")
    with pytest.raises(MODULE.StockUpgradeBuildError, match="integer"):
        build_default(workspace, fw_version="V4000")


def test_package_version_law(workspace):
    with pytest.raises(MODULE.StockUpgradeBuildError, match="package-version"):
        build_default(workspace, package_version="bad version!")


def test_default_package_version_derives_from_fw_version(capsys, workspace):
    code = MODULE.main([
        "--generation", "am1-s9-xil-era-a",
        "--capsule", str(workspace["capsule"]),
        "--installer", str(workspace["installer"]),
        "--fw-version", "4100",
        "--output", str(workspace["tmp"] / "derived.tar.gz"),
    ])
    assert code == 0
    out = capsys.readouterr().out
    assert '"package_version": "V4100"' in out


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------

def test_missing_capsule_refused(workspace):
    with pytest.raises(MODULE.StockUpgradeBuildError, match="capsule not found"):
        build_default(workspace, capsule_path=workspace["tmp"] / "nope.tar")


def test_non_tar_capsule_refused(workspace):
    junk = workspace["tmp"] / "junk.tar"
    junk.write_bytes(b"this is not a tar archive at all")
    with pytest.raises(MODULE.StockUpgradeBuildError, match="not a readable tar"):
        build_default(workspace, capsule_path=junk)


def test_empty_capsule_refused(workspace):
    empty = workspace["tmp"] / "empty.tar"
    empty.write_bytes(b"")
    with pytest.raises(MODULE.StockUpgradeBuildError, match="capsule"):
        build_default(workspace, capsule_path=empty)


def test_bmu_shaped_capsule_input_refused(workspace):
    bmu_like = workspace["tmp"] / "sneaky.bmu"
    header = bytes([0x26, 0x01, 0x02, 0x00]) + b"\x00" * 0x14
    header += b"-----BEGIN PUBLIC KEY-----\nMIIB...\n-----END PUBLIC KEY-----\n"
    bmu_like.write_bytes(header)
    with pytest.raises(MODULE.StockUpgradeBuildError, match="BMU"):
        build_default(workspace, capsule_path=bmu_like)


def test_missing_installer_refused(workspace):
    with pytest.raises(MODULE.StockUpgradeBuildError, match="installer not found"):
        build_default(workspace, installer_path=workspace["tmp"] / "no-stage1.sh")


def test_binary_installer_refused(workspace):
    binary = workspace["tmp"] / "stage1.bin"
    binary.write_bytes(b"#!/bin/sh\n\x00\x01binary\x1b[31m")
    with pytest.raises(MODULE.StockUpgradeBuildError, match="text script"):
        build_default(workspace, installer_path=binary)


def test_unknown_generation_refused(workspace):
    with pytest.raises(MODULE.StockUpgradeBuildError, match="unknown generation"):
        build_default(workspace, generation="am4-s99-quantum")


# ---------------------------------------------------------------------------
# Signature-walled generation refusals
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("generation", [
    "am1-s9-xil-era-b",
    "am2-xil-legacy-om",
    "am2-xil-bmu",
    "am3-aml-bmu",
    "am3-bb-bmu",
    "cv-bmu",
    "aml-sd-burn",
])
def test_walled_generations_refused_with_diagnostic(workspace, generation):
    with pytest.raises(MODULE.StockUpgradeBuildError) as excinfo:
        build_default(workspace, generation=generation)
    message = str(excinfo.value)
    assert "signature-walled" in message or "cryptographic" in message
    assert "route instead" in message


def test_bmu_refusal_names_fileparser_chain():
    reason = MODULE.bmu_refusal_reason()
    assert "FileParser" in reason
    assert "/etc/bitmain.pub" in reason


# ---------------------------------------------------------------------------
# Parse-oracle: stock-handler emulation
# ---------------------------------------------------------------------------

def test_oracle_era_a_accepts_our_build(workspace):
    build_default(workspace)
    result = MODULE.validate_legacy_container(workspace["output"], era="a")
    assert result.accepted, result.reasons


def test_oracle_era_b_rejects_our_unsigned_build(workspace):
    build_default(workspace)
    result = MODULE.validate_legacy_container(workspace["output"], era="b")
    assert not result.accepted
    assert any("Cannot Find Signature" in r or "Not Signtured" in r for r in result.reasons)


def test_oracle_era_b_exit_code_law_matches_stock(workspace):
    """The stock handler fails ONLY on openssl exit code exactly 1.

    Measured on the actual stock ARM OpenSSL 1.0.1g under qemu-user:
    valid=0, missing key=1, garbage key=1, missing sig=1, wrong sig=1.
    """
    build_default(workspace)
    # A container WITH a runme.sh.sig member but no device key on the
    # verifying host: unsigned must fail closed (rc=1).
    with tarfile.open(workspace["output"], "r:gz") as tar:
        runme_info = tar.getmember("runme.sh")
        runme_bytes = tar.extractfile(runme_info).read()

    def rewrite_with_sig(sig_bytes: bytes) -> Path:
        source = tarfile.open(workspace["output"], "r:gz")
        out = workspace["tmp"] / f"with-sig-{hashlib.sha256(sig_bytes).hexdigest()[:8]}.tar.gz"
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as new:
            for member in source.getmembers():
                data = source.extractfile(member).read() if member.isfile() else None
                if member.name == "runme.sh.sig":
                    continue
                info = tarfile.TarInfo(member.name)
                info.size = len(data or b"")
                info.mtime = 0
                info.mode = member.mode
                new.addfile(info, io.BytesIO(data or b""))
            info = tarfile.TarInfo("runme.sh.sig")
            info.size = len(sig_bytes)
            info.mtime = 0
            info.mode = 0o644
            new.addfile(info, io.BytesIO(sig_bytes))
        out.write_bytes(gzip.compress(buf.getvalue(), mtime=0))
        return out

    signed_container = rewrite_with_sig(b"\x01" * 512)
    # rc=0 (valid signature): stock accepts everything else checks out
    ok = MODULE.validate_legacy_container(
        signed_container, era="b", signature_verifier=lambda r, s: 0
    )
    assert ok.accepted, ok.reasons
    # rc=1 (any failure mode of the stock openssl): stock refuses
    bad = MODULE.validate_legacy_container(
        signed_container, era="b", signature_verifier=lambda r, s: 1
    )
    assert not bad.accepted
    # rc=127 (openssl missing entirely - NOT observed on stock): stock's
    # `res -eq 1` comparison lets it through; the oracle documents the law.
    weird = MODULE.validate_legacy_container(
        signed_container, era="b", signature_verifier=lambda r, s: 127
    )
    assert weird.accepted, weird.reasons
    # No verifier at all (our honest default: we hold no device key)
    unsigned = MODULE.validate_legacy_container(signed_container, era="b")
    assert not unsigned.accepted


def test_oracle_blacklist_law(workspace):
    build_default(workspace)
    with tarfile.open(workspace["output"], "r:gz") as tar:
        runme_bytes = tar.extractfile("runme.sh").read()
    digest = hashlib.md5(runme_bytes).hexdigest()  # noqa: S324 - stock law
    # With a verifier that passes, a blacklisted installer is still refused.
    def rewrite_with_sig(sig_bytes: bytes) -> Path:
        source = tarfile.open(workspace["output"], "r:gz")
        out = workspace["tmp"] / f"bl-{digest[:8]}.tar.gz"
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as new:
            for member in source.getmembers():
                if member.name == "runme.sh.sig":
                    continue
                data = source.extractfile(member).read() if member.isfile() else b""
                info = tarfile.TarInfo(member.name)
                info.size = len(data)
                info.mtime = 0
                info.mode = member.mode
                new.addfile(info, io.BytesIO(data))
            info = tarfile.TarInfo("runme.sh.sig")
            info.size = len(sig_bytes)
            info.mtime = 0
            info.mode = 0o644
            new.addfile(info, io.BytesIO(sig_bytes))
        out.write_bytes(gzip.compress(buf.getvalue(), mtime=0))
        return out

    container = rewrite_with_sig(b"\x01" * 512)
    result = MODULE.validate_legacy_container(
        container, era="b", blacklist_md5={digest}, signature_verifier=lambda r, s: 0
    )
    assert not result.accepted
    assert any("CANNOT USE THIS RUNME" in r for r in result.reasons)


def make_bare_container(directory: Path, members: list[tuple[str, bytes | None, int]], symlink: tuple[str, str] | None = None) -> Path:
    path = directory / "bare.tar.gz"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tar:
        for name, data, mode in members:
            if data is None:
                continue
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 0
            info.mode = mode
            tar.addfile(info, io.BytesIO(data))
        if symlink:
            info = tarfile.TarInfo(symlink[0])
            info.type = tarfile.SYMTYPE
            info.linkname = symlink[1]
            info.mtime = 0
            tar.addfile(info)
    path.write_bytes(gzip.compress(buf.getvalue(), mtime=0))
    return path


def test_oracle_symlink_refusal_is_era_b_law(tmp_path):
    runme = b"#!/bin/sh\nexit 0\n"
    container = make_bare_container(
        tmp_path,
        [("runme.sh", runme, 0o755), ("ubi_info", b"synthetic\n", 0o644)],
        symlink=("cgi-bin", "/www/pages/cgi-bin"),
    )
    era_a = MODULE.validate_legacy_container(container, era="a")
    assert era_a.accepted  # era-a stock did not refuse symlinks (documented)
    era_b = MODULE.validate_legacy_container(container, era="b")
    assert not era_b.accepted
    assert any("symbol link" in r for r in era_b.reasons)


def test_oracle_required_members(tmp_path):
    runme = b"#!/bin/sh\nexit 0\n"
    no_ubi = make_bare_container(tmp_path, [("runme.sh", runme, 0o755)])
    result = MODULE.validate_legacy_container(no_ubi, era="a")
    assert not result.accepted
    assert any("ubi_info" in r for r in result.reasons)

    no_runme = make_bare_container(tmp_path, [("ubi_info", b"synthetic\n", 0o644)])
    result = MODULE.validate_legacy_container(no_runme, era="a")
    assert not result.accepted
    assert any("runme.sh" in r for r in result.reasons)


def test_oracle_version_member_law_era_b(tmp_path):
    runme = b"#!/bin/sh\nexit 0\n"

    def inner_fw(version_bytes: bytes | None) -> bytes:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tar:
            if version_bytes is not None:
                info = tarfile.TarInfo("version")
                info.size = len(version_bytes)
                info.mtime = 0
                tar.addfile(info, io.BytesIO(version_bytes))
        return gzip.compress(buf.getvalue(), mtime=0)

    low = make_bare_container(
        tmp_path,
        [("runme.sh", runme, 0o755), ("ubi_info", b"x\n", 0o644),
         ("fw.tar.gz", inner_fw(b"3999\n"), 0o644)],
    )
    result = MODULE.validate_legacy_container(low, era="b", signature_verifier=lambda r, s: 0)
    # unsigned will refuse anyway; craft with a sig member for the clean check
    with_sig = make_bare_container(
        tmp_path,
        [("runme.sh", runme, 0o755), ("runme.sh.sig", b"\x01" * 512, 0o644),
         ("ubi_info", b"x\n", 0o644), ("fw.tar.gz", inner_fw(b"3999\n"), 0o644)],
    )
    result = MODULE.validate_legacy_container(with_sig, era="b", signature_verifier=lambda r, s: 0)
    assert not result.accepted
    assert any("lower version" in r for r in result.reasons)

    floor = make_bare_container(
        tmp_path,
        [("runme.sh", runme, 0o755), ("runme.sh.sig", b"\x01" * 512, 0o644),
         ("ubi_info", b"x\n", 0o644), ("fw.tar.gz", inner_fw(b"4000\n"), 0o644)],
    )
    result = MODULE.validate_legacy_container(floor, era="b", signature_verifier=lambda r, s: 0)
    assert result.accepted, result.reasons

    no_version = make_bare_container(
        tmp_path,
        [("runme.sh", runme, 0o755), ("runme.sh.sig", b"\x01" * 512, 0o644),
         ("ubi_info", b"x\n", 0o644), ("fw.tar.gz", inner_fw(None), 0o644)],
    )
    result = MODULE.validate_legacy_container(no_version, era="b", signature_verifier=lambda r, s: 0)
    assert not result.accepted
    assert any("does not contain version" in r for r in result.reasons)


def test_oracle_rejects_non_tar(tmp_path):
    junk = tmp_path / "junk.tar.gz"
    junk.write_bytes(b"definitely not gzip")
    result = MODULE.validate_legacy_container(junk, era="a")
    assert not result.accepted
    assert any("readable gzip tar" in r for r in result.reasons)


# ---------------------------------------------------------------------------
# BMU classification
# ---------------------------------------------------------------------------

def test_bmu_detection():
    assert not MODULE.looks_like_bmu(Path(__file__))  # a python file
    # synthetic header matching the observed law (magic + inline PEM at 0x18)
    header = bytes([0x26, 0x01, 0x02, 0x00]) + b"\x00" * 0x14
    header += b"-----BEGIN PUBLIC KEY-----\nMIIx\n-----END PUBLIC KEY-----\n"
    tmp = Path("/tmp") / f"dcent-test-bmu-{os.getpid()}.bmu"
    tmp.write_bytes(header)
    try:
        assert MODULE.looks_like_bmu(tmp)
    finally:
        tmp.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# Generated wrapper contract (success must stay silent for the stock page)
# ---------------------------------------------------------------------------

def test_runme_wrapper_success_silence_contract(workspace):
    build_default(workspace)
    runme = read_member(workspace["output"], "runme.sh").decode("ascii")
    # All wrapper output goes to a private log...
    assert 'exec >>"$LOG" 2>&1' in runme
    # ...and /tmp/upgrade_result is written ONLY by fail() (one write site).
    assert runme.count(">> /tmp/upgrade_result") == 1
    assert ">> /tmp/upgrade_result" in runme
    assert "fail()" in runme


def test_runme_wrapper_delegates_to_stage1(workspace):
    build_default(workspace)
    fw_bytes = read_member(workspace["output"], "fw.tar.gz")
    with tarfile.open(fileobj=io.BytesIO(fw_bytes), mode="r:gz") as fw:
        stage1 = fw.extractfile("install/stage1.sh").read()
    assert stage1 == INSTALLER_TEXT.encode("ascii")


def test_manifest_reports_both_oracles(workspace, capsys):
    code = MODULE.main([
        "--generation", "am1-s9-xil-era-a",
        "--capsule", str(workspace["capsule"]),
        "--installer", str(workspace["installer"]),
        "--fw-version", "4000",
        "--output", str(workspace["output"]),
    ])
    assert code == 0
    payload = json.loads(capsys.readouterr().out.split("OK: wrote")[0])
    assert payload["oracle_era_a"] == "accept"
    assert payload["oracle_era_b"].startswith("reject")


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))

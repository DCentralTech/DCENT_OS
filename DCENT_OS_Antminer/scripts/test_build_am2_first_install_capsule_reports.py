# SPDX-License-Identifier: GPL-3.0-only
"""Authored inert signer controls: container/report behavior, never authenticity."""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tarfile
from types import SimpleNamespace

import pytest

SCRIPT = Path(__file__).with_name("build_am2_first_install_capsule.py")
SPEC = importlib.util.spec_from_file_location("am2_capsule_report_controls_builder", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)

BRAIINS = "braiins-dual-ubi-mtd7-mtd8"
LUX = "luxos-dual-ubi-mtd7-mtd8"
PAIR = [BRAIINS, LUX]
FIXTURE_KEY_PATH_BYTES = b"AUTHORED PUBLIC TEST DATA: NOT A SIGNING KEY\n"
FIXTURE_PUBLIC_PATH_BYTES = b"AUTHORED PUBLIC TEST DATA: NOT A PUBLIC KEY\n"
INERT_SIGNATURE = b"NO CRYPTOGRAPHY: AUTHORED SIGNER DOUBLE ONLY".ljust(64, b"!")
MEMBER_BYTES = b"ordinary metadata fixture; no executable payload\n"


@pytest.fixture
def authored_signer(tmp_path, monkeypatch):
    """Real ordinary files and tar; explicit no-process/no-crypto signer boundary."""
    monkeypatch.delenv("DCENT_RELEASE_SIGNING_KEY", raising=False)
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_FILE", raising=False)
    key = tmp_path / "NOT-A-KEY.public-fixture"
    public = tmp_path / "NOT-A-PUBLIC-KEY.public-fixture"
    member = tmp_path / "metadata.fixture"
    key.write_bytes(FIXTURE_KEY_PATH_BYTES)
    public.write_bytes(FIXTURE_PUBLIC_PATH_BYTES)
    member.write_bytes(MEMBER_BYTES)
    calls = []
    state = {"expected_sources": None, "before_signer_return": None}

    def manifest_for(sources):
        return {
            "schema": MODULE.CAPSULE_SCHEMA,
            "package_type": MODULE.CAPSULE_PACKAGE_TYPE,
            "version": "1.2.3-test",
            "board_target": "am2-s19jpro-zynq",
            "accepted_source_layouts": sources,
            "transition_mechanism": "inactive_slot_write",
            "post_install_artifact": "X.tar",
            "migration_scope": "none",
            "checksums": {"metadata/info": hashlib.sha256(MEMBER_BYTES).hexdigest()},
        }

    def signer_double(argv, *, capture_output, text):
        assert capture_output is True and text is True
        assert len(argv) == 9
        manifest = Path(argv[2])
        signature = Path(argv[8])
        assert argv == [
            sys.executable, str(SCRIPT.with_name("sign_release_artifact.py")),
            str(manifest), "--key", str(key), "--pubkey", str(public),
            "--output-sig", str(signature),
        ]
        assert manifest.name == MODULE.MANIFEST_MEMBER
        assert signature.name == MODULE.SIGNATURE_MEMBER
        assert manifest.parent == signature.parent
        assert key.read_bytes() == FIXTURE_KEY_PATH_BYTES
        assert public.read_bytes() == FIXTURE_PUBLIC_PATH_BYTES
        expected = manifest_for(state["expected_sources"])
        manifest_bytes = manifest.read_bytes()
        assert manifest_bytes == json.dumps(expected, indent=2, sort_keys=True).encode("utf-8")
        assert json.loads(manifest_bytes) == expected
        assert len(INERT_SIGNATURE) == 64
        signature.write_bytes(INERT_SIGNATURE)
        calls.append({"argv": argv, "manifest": manifest_bytes})
        if state["before_signer_return"] is not None:
            state["before_signer_return"]()
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(MODULE.subprocess, "run", signer_double)

    def arguments(output, source=BRAIINS, extras=(LUX,), json_report=True):
        state["expected_sources"] = PAIR if extras else [BRAIINS]
        argv = [
            "--board-target", "am2-s19jpro-zynq", "--source-layout", source,
            "--version", "1.2.3-test", "--post-install-artifact", "X.tar",
            "--migration-scope", "none", "--member", "metadata/info=" + str(member),
            "--key", str(key), "--pubkey", str(public), "--output", str(output),
        ]
        for extra in extras:
            argv += ["--also-accept-source-layout", extra]
        if json_report:
            argv.append("--json")
        return MODULE.parser().parse_args(argv)

    return arguments, calls, state, manifest_for


def inspect_authored_container(raw, expected_manifest):
    """Inspect only test-authored bytes; no signature verification is claimed."""
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        members = archive.getmembers()
        assert [item.name for item in members] == sorted([
            MODULE.MANIFEST_MEMBER, MODULE.SIGNATURE_MEMBER, "metadata/info",
        ])
        for item in members:
            assert item.isfile() and item.mtime == item.uid == item.gid == 0
            assert item.uname == item.gname == ""
        files = {}
        for item in members:
            handle = archive.extractfile(item)
            assert handle is not None
            with handle:
                files[item.name] = handle.read()
    assert files[MODULE.MANIFEST_MEMBER] == json.dumps(expected_manifest, indent=2, sort_keys=True).encode("utf-8")
    assert files[MODULE.SIGNATURE_MEMBER] == INERT_SIGNATURE
    assert files["metadata/info"] == MEMBER_BYTES


def test_pair_nonplan_manifest_container_and_json_report_are_deterministic(tmp_path, capsys, authored_signer):
    arguments, calls, state, manifest_for = authored_signer
    containers, manifests, reports = [], [], []
    for index, (source, extras) in enumerate([
        (BRAIINS, [LUX]), (LUX, [BRAIINS]),
        (" BRAIINS-DUAL-UBI-MTD7-MTD8 ", [LUX, BRAIINS, LUX]),
    ]):
        output = tmp_path / (str(index) + ".authored-inert.tar.gz")
        assert MODULE.build(arguments(output, source, extras)) == 0
        raw = output.read_bytes()
        report = json.loads(capsys.readouterr().out)
        inspect_authored_container(raw, manifest_for(PAIR))
        assert report["mode"] == "built" and report["capsule"] == str(output)
        assert report["source_layout"] == "multiple_accepted"
        assert report["accepted_source_layouts"] == PAIR
        assert report["source_facts"][BRAIINS]["dialect_proven"] is True
        assert report["source_facts"][LUX]["dialect_proven"] is False
        assert report["dialect_proven"] is False
        assert report["members"] == ["metadata/info"]
        assert report["bytes"] == len(raw)
        assert report["sha256"] == hashlib.sha256(raw).hexdigest()
        assert report["verify_command"] == "dcent am2-first-install inspect --capsule " + str(output)
        # Only explicit output-path report fields vary; no input/manifest facts do.
        report.pop("capsule")
        report.pop("verify_command")
        containers.append(raw)
        manifests.append(calls[-1]["manifest"])
        reports.append(report)
    assert len(calls) == 3
    assert containers[0] == containers[1] == containers[2]
    assert manifests[0] == manifests[1] == manifests[2]
    assert reports[0] == reports[1] == reports[2]
    assert state["expected_sources"] == PAIR


def test_pair_nonplan_text_report_names_both_canonical_sources(tmp_path, capsys, authored_signer):
    arguments, calls, _, _ = authored_signer
    output = tmp_path / "text.authored-inert.tar.gz"
    assert MODULE.build(arguments(output, LUX, [BRAIINS], json_report=False)) == 0
    text = capsys.readouterr().out
    assert "accepted sources: " + ", ".join(PAIR) in text
    assert "source: multiple_accepted" not in text
    assert "board: am2-s19jpro-zynq" in text and "mechanism: inactive_slot_write" in text
    assert "sha256: " + hashlib.sha256(output.read_bytes()).hexdigest() in text
    assert len(calls) == 1


def test_single_nonplan_json_report_keeps_legacy_shape(tmp_path, capsys, authored_signer):
    arguments, calls, _, manifest_for = authored_signer
    output = tmp_path / "single.authored-inert.tar.gz"
    assert MODULE.build(arguments(output, extras=[])) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["source_layout"] == BRAIINS
    assert set(report) == {
        "mode", "capsule", "bytes", "sha256", "board_target", "source_layout",
        "transition_mechanism", "version", "members", "verify_command",
    }
    inspect_authored_container(output.read_bytes(), manifest_for([BRAIINS]))
    assert len(calls) == 1


def test_existing_output_refused_before_signer_and_preserved(tmp_path, authored_signer):
    arguments, calls, _, _ = authored_signer
    output = tmp_path / "already-exists.fixture"
    old = b"AUTHORED ordinary old destination; preserve exactly\n"
    output.write_bytes(old)
    with pytest.raises(MODULE.CapsuleBuildError, match="output already exists"):
        MODULE.build(arguments(output))
    assert output.read_bytes() == old and calls == []


def test_output_appearing_during_signer_is_not_overwritten(tmp_path, authored_signer):
    arguments, calls, state, _ = authored_signer
    output = tmp_path / "appeared-during-double.fixture"
    raced = b"AUTHORED output collision; preserve exactly\n"
    state["before_signer_return"] = lambda: output.write_bytes(raced)
    with pytest.raises(MODULE.CapsuleBuildError, match="output appeared during build"):
        MODULE.build(arguments(output))
    assert output.read_bytes() == raced and len(calls) == 1

# SPDX-License-Identifier: GPL-3.0-only
"""No-key source-selection and real-plan controls; auth/payload doubles explicit."""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import sys

import pytest

SCRIPT = Path(__file__).with_name("build_am2_first_install_capsule.py")
SPEC = importlib.util.spec_from_file_location("am2_capsule_sources_builder", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)

BRAIINS = "braiins-dual-ubi-mtd7-mtd8"
LUX = "luxos-dual-ubi-mtd7-mtd8"
PAIR = [BRAIINS, LUX]
SINGLE_SOURCES = ["stock-3part-single-slot", "stock-8part-single-slot", BRAIINS, LUX,
                  "vnish-legacy-ramfs-mtd1-mtd4", "vnish-xil-rootfs-mtd1"]


def arguments(tmp_path, source=BRAIINS, extras=()):
    argv = ["--board-target", "am2-s19jpro-zynq", "--source-layout", source,
            "--version", "1.2.3-test", "--post-install-artifact", "X.tar",
            "--migration-scope", "none", "--output", str(tmp_path / "capsule.tar.gz"),
            "--plan", "--json"]
    for extra in extras:
        argv += ["--also-accept-source-layout", extra]
    return MODULE.parser().parse_args(argv)


@pytest.fixture(autouse=True)
def no_signer_or_key_process(monkeypatch):
    monkeypatch.delenv("DCENT_RELEASE_SIGNING_KEY", raising=False)
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_FILE", raising=False)
    def forbidden(*args, **kwargs):
        pytest.fail("no-key control reached signer/process/staging")
    monkeypatch.setattr(MODULE.subprocess, "run", forbidden)
    monkeypatch.setattr(MODULE.tempfile, "TemporaryDirectory", forbidden)


@pytest.mark.parametrize("form", ["missing", "none", "list", "tuple"])
def test_old_namespace_and_empty_extra_forms_keep_exact_single_plan(tmp_path, capsys, form):
    args = arguments(tmp_path)
    if form == "missing":
        del args.also_accept_source_layout
    else:
        args.also_accept_source_layout = {"none": None, "list": [], "tuple": ()}[form]
    assert MODULE.build(args) == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["source_layout"] == BRAIINS and plan["dialect_proven"] is True
    assert "accepted_source_layouts" not in plan and "source_facts" not in plan
    assert plan["manifest"] == {
        "schema": "dcentos.am2_xil_first_install.v1",
        "package_type": "am2_first_install_transition", "version": "1.2.3-test",
        "board_target": "am2-s19jpro-zynq", "accepted_source_layouts": [BRAIINS],
        "transition_mechanism": "inactive_slot_write", "post_install_artifact": "X.tar",
        "migration_scope": "none", "checksums": {},
    }
    assert set(plan) == {"mode", "output", "board_target", "source_layout", "transition_mechanism",
                         "dialect_proven", "members", "manifest", "signing"}
    assert not args.output.exists()


@pytest.mark.parametrize("source", SINGLE_SOURCES)
def test_every_existing_single_source_retains_its_mechanism(tmp_path, capsys, source):
    args = arguments(tmp_path, source)
    facts = MODULE.first_install_source_facts(source)
    if facts["transition_mechanism"] == "boot_chain_repartition":
        args.stage1 = tmp_path / "stage1.sh"
        args.stage1.write_bytes(b"#!/bin/sh\n# ordinary plan fixture, not executed\n")
    assert MODULE.build(args) == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["source_layout"] == source
    assert plan["manifest"]["accepted_source_layouts"] == [source]
    assert plan["transition_mechanism"] == facts["transition_mechanism"]
    assert plan["dialect_proven"] == facts["dialect_proven"]
    assert "source_facts" not in plan and not args.output.exists()


@pytest.mark.parametrize("source,extras,selected", [
    (BRAIINS, [LUX], PAIR), (LUX, (BRAIINS,), PAIR),
    (" BRAIINS-DUAL-UBI-MTD7-MTD8 ", [LUX, BRAIINS, LUX], PAIR),
    (BRAIINS, [BRAIINS, BRAIINS], [BRAIINS]), (LUX, (LUX,), [LUX]),
])
def test_selection_canonicalizes_deduplicates_and_only_sorts_pair(source, extras, selected):
    primary, sources, facts = MODULE._source_selection(source, extras)
    assert primary == source.strip().lower()
    assert list(sources) == selected and list(facts) == selected
    assert all(fact["transition_mechanism"] == "inactive_slot_write" for fact in facts.values())
    if len(sources) == 2:
        assert facts[BRAIINS]["dialect_proven"] is True
        assert facts[LUX]["dialect_proven"] is False


class UntouchedPath:
    def __fspath__(self):
        pytest.fail("invalid source input reached key/path conversion")
    def expanduser(self):
        pytest.fail("invalid source input reached output selection")


@pytest.mark.parametrize("extras", ["", LUX, True, False, {}, {"source": LUX},
                                     set(), 1, [None], [True], [1], (LUX, None)])
def test_invalid_programmatic_container_or_member_refuses_before_side_effects(tmp_path, monkeypatch, extras):
    args = arguments(tmp_path)
    args.also_accept_source_layout = extras
    args.key = args.pubkey = args.output = UntouchedPath()
    args.member = ["metadata/info=must-not-open"]
    monkeypatch.setattr(MODULE, "_member_bytes", lambda *a, **k: pytest.fail("invalid type read payload"))
    with pytest.raises(MODULE.CapsuleBuildError, match="list or tuple of strings"):
        MODULE.build(args)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("source,extra", [
    (BRAIINS, "unknown-source"), (BRAIINS, "dcent-dual-ubi-mtd7-mtd8"),
    (BRAIINS, "stock-3part-single-slot"), (BRAIINS, "stock-8part-single-slot"),
    (LUX, "vnish-legacy-ramfs-mtd1-mtd4"), (LUX, "vnish-xil-rootfs-mtd1"),
    ("stock-3part-single-slot", "vnish-legacy-ramfs-mtd1-mtd4"),
])
def test_invalid_multi_source_set_refuses_before_payload_key_or_output(tmp_path, monkeypatch, source, extra):
    args = arguments(tmp_path, source, [extra])
    args.key = args.pubkey = args.output = UntouchedPath()
    args.member = ["metadata/info=must-not-open"]
    monkeypatch.setattr(MODULE, "_member_bytes", lambda *a, **k: pytest.fail("invalid pair read payload"))
    with pytest.raises(MODULE.CapsuleBuildError):
        MODULE.build(args)
    assert list(tmp_path.iterdir()) == []


def test_reversed_pair_real_member_plans_are_identical_and_truthful(tmp_path, capsys):
    member = tmp_path / "info.data"
    body = b"ordinary metadata fixture; not an executable image"
    member.write_bytes(body)
    plans = []
    for source, extra in [(BRAIINS, LUX), (LUX, BRAIINS)]:
        args = arguments(tmp_path, source, [extra])
        args.member = ["metadata/info=" + str(member)]
        assert MODULE.build(args) == 0
        plans.append(json.loads(capsys.readouterr().out))
        assert not args.output.exists()
    assert plans[0] == plans[1]
    plan = plans[0]
    assert plan["source_layout"] == "multiple_accepted"
    assert plan["accepted_source_layouts"] == plan["manifest"]["accepted_source_layouts"] == PAIR
    assert plan["dialect_proven"] is False
    assert plan["source_facts"][BRAIINS]["dialect_proven"] is True
    assert plan["source_facts"][LUX]["dialect_proven"] is False
    assert plan["members"] == [{"name": "metadata/info", "bytes": len(body),
                                "sha256": hashlib.sha256(body).hexdigest()}]


def test_repeated_primary_stays_byte_identical_single_plan(tmp_path, capsys):
    plans = []
    for extras in [[], [BRAIINS], [" BRAIINS-DUAL-UBI-MTD7-MTD8 ", BRAIINS]]:
        assert MODULE.build(arguments(tmp_path, extras=extras)) == 0
        plans.append(capsys.readouterr().out)
    assert plans[0] == plans[1] == plans[2]


def test_multi_source_stage1_override_stays_refused(tmp_path, monkeypatch):
    args = arguments(tmp_path, extras=[LUX])
    args.stage1 = tmp_path / "unread-stage1"
    monkeypatch.setattr(MODULE, "_member_bytes", lambda *a, **k: pytest.fail("override read source"))
    with pytest.raises(MODULE.CapsuleBuildError, match="applies only to"):
        MODULE.build(args)


@pytest.fixture
def executable_plan_doubles(tmp_path, monkeypatch):
    from dcent_toolbox.core import am2_first_install_executor as executor
    import runtime_image_manifest as runtime
    inputs = {}
    for name in ("kernel", "rootfs", "fpga", "writer"):
        inputs[name] = tmp_path / (name + ".data")
        inputs[name].write_bytes(("explicit " + name + " validation double").encode())
    calls = []
    def kernel(raw, board):
        assert raw == inputs["kernel"].read_bytes() and board == "am2-s19jpro-zynq"
        calls.append("kernel")
    monkeypatch.setattr(executor, "validate_kernel_image", kernel)
    for name in ("rootfs", "fpga", "writer"):
        attribute = {"rootfs": "validate_rootfs_image", "fpga": "validate_fpga_image",
                     "writer": "validate_static_arm_writer"}[name]
        def admit(raw, name=name):
            assert raw == inputs[name].read_bytes()
            calls.append(name)
        monkeypatch.setattr(executor, attribute, admit)
    decoded = {"boundary": b"explicit runtime authentication double"}
    def decode(raw):
        assert raw == inputs["rootfs"].read_bytes()
        calls.append("decode")
        return decoded
    def public(path):
        assert path == tmp_path / "public.fixture"
        calls.append("public")
        return b"p" * 32
    def verify(files, key, board, channel, version, profile):
        assert files is decoded and key == b"p" * 32
        assert (board, channel, version, profile) == ("am2-s19j", "beta", "1.2.3-test", "board-default")
        calls.append("verify")
    def registry(board, channel):
        assert (board, channel) == ("am2-s19j", "beta")
        calls.append("registry")
    monkeypatch.setattr(runtime, "registry_channel", registry)
    monkeypatch.setattr(runtime, "public_key_bytes", public)
    monkeypatch.setattr(runtime.signed_runtime, "squashfs_files", decode)
    monkeypatch.setattr(runtime.signed_runtime, "verify_files", verify)
    return inputs, calls, executor


def test_real_executable_plan_preserves_member_and_explicit_auth_boundaries(tmp_path, capsys, executable_plan_doubles):
    inputs, calls, executor = executable_plan_doubles
    args = arguments(tmp_path, extras=[LUX])
    for name, path in inputs.items():
        setattr(args, "dual_ubi_" + name, path)
    args.pubkey = str(tmp_path / "public.fixture")
    assert MODULE.build(args) == 0
    plan = json.loads(capsys.readouterr().out)
    assert set(plan["manifest"]["checksums"]) == {
        "transition/stage1.sh", "payload/kernel", "payload/rootfs", "payload/am2-fabric.itb",
        "tools/am2-nand-window-armv7", "payload/bootenv1.json", "payload/bootenv2.json"}
    stage = next(row for row in plan["members"] if row["name"] == "transition/stage1.sh")
    assert stage["sha256"] == hashlib.sha256(executor.STAGE1_PATH.read_bytes()).hexdigest()
    for name in inputs:
        assert calls.count(name) == 2
    assert calls[-4:] == ["registry", "decode", "public", "verify"]
    assert plan["accepted_source_layouts"] == PAIR and plan["dialect_proven"] is False
    assert not args.output.exists()


@pytest.mark.parametrize("pubkey", [None, ""])
def test_executable_plan_still_requires_explicit_trusted_key(tmp_path, executable_plan_doubles, pubkey):
    inputs, calls, _ = executable_plan_doubles
    args = arguments(tmp_path, extras=[LUX])
    for name, path in inputs.items():
        setattr(args, "dual_ubi_" + name, path)
    args.pubkey = pubkey
    with pytest.raises(MODULE.CapsuleBuildError, match="explicit trusted runtime public key"):
        MODULE.build(args)
    assert "decode" not in calls and "public" not in calls and "verify" not in calls
    assert not args.output.exists()


def test_nonplan_pair_still_requires_both_signing_inputs_without_publication(tmp_path):
    args = arguments(tmp_path, extras=[LUX])
    args.plan = False
    with pytest.raises(MODULE.CapsuleBuildError, match="signing requires"):
        MODULE.build(args)
    assert not args.output.exists() and list(tmp_path.iterdir()) == []

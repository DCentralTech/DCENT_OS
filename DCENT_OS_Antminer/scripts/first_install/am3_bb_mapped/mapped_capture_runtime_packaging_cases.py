"""Explicit Linux packaging fixtures: authored data and tool boundaries only.

Root alone selects this file in the bounded qualification namespace. No real
Buildroot/compiler/helper/device is executed, and no retained archive is read.
"""
import gzip
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat

import pytest

ROOT = Path(os.environ.get("DCENT_BB_RUNTIME_REPOSITORY", str(Path(__file__).resolve().parents[5])))
BUILDER_SOURCE = Path(os.environ.get("DCENT_BB_RUNTIME_BUILDER_SOURCE",
    str(ROOT/"DCENT_OS_Antminer/scripts/build_am3_bb_recovery_runtime.py")))
INSPECTOR_SOURCE = Path(os.environ.get("DCENT_BB_RUNTIME_INSPECTOR_SOURCE",
    str(ROOT/"projects/dcent-toolbox/src/dcent_toolbox/core/am3_bb_recovery_ramdisk.py")))
OWNER = "usr/lib/python3.13/site-packages/dcent_toolbox/core/am3_bb_mapped_capture_owner.py"
OWNER_SHA256 = "194d8f9aaa96d655bd7778c19185391b73c034df420a647363dc250470b99131"
SERVICE = "usr/lib/python3.13/site-packages/dcent_toolbox/core/am3_bb_recovery_service.py"
MAPPED = "usr/sbin/am3-bb-mapped-capture"
# Finite human-Source fixture inputs for this reviewed revision. The product
# closure resolver is still exercised; no product module count is hardcoded.
CLOSURE_SOURCES = (
    "dcent_toolbox/__init__.py", "dcent_toolbox/core/__init__.py",
    "dcent_toolbox/core/published_sysupgrade.py", "dcent_toolbox/core/native_sd_image.py",
    "dcent_toolbox/core/am3_bb_mapped_capture_owner.py", "dcent_toolbox/core/am3_bb_nand_transaction.py",
    "dcent_toolbox/core/am3_bb_recovery_ramdisk.py", "dcent_toolbox/core/am3_bb_modern_boot.py",
    "dcent_toolbox/core/flattened_device_tree.py", "dcent_toolbox/core/am3_bb_nand_first_install.py",
    "dcent_toolbox/core/install_package.py", "dcent_toolbox/core/image_posture.py",
    "dcent_toolbox/core/artifact_contract.py", "dcent_toolbox/core/am2_xil_first_install.py",
    "dcent_toolbox/core/am2_persistent_transaction.py", "dcent_toolbox/core/am2_vendor_capsule.py",
    "dcent_toolbox/core/am3_bb_bootenv.py", "dcent_toolbox/core/am3_bb_recovery_service.py",
)


def load_source(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def newc(members):
    """Explicit field oracle: (name, mode, data, uid, gid, links)."""
    output = bytearray()
    for number, (name, mode, data, uid, gid, links) in enumerate(
            [*members, ("TRAILER!!!", 0, b"", 0, 0, 1)]):
        encoded = name.encode()+b"\0"
        fields = [number+1, mode, uid, gid, links, 0, len(data), 0, 0, 0, 0, len(encoded), 0]
        output.extend(b"070701"+b"".join(f"{value:08x}".encode() for value in fields)+encoded)
        output.extend(bytes((-len(output)) % 4))
        output.extend(data)
        output.extend(bytes((-len(output)) % 4))
    return gzip.compress(output, mtime=0)


def archive_members(inspector, *, capture=True):
    # Startup is the actual named reviewed human Source; capture bodies are
    # plainly authored bytes, not an ELF/target/cryptographic validity oracle.
    bodies = {
        "init": (ROOT/"DCENT_OS_Antminer/scripts/first_install/am3_bb_recovery_init").read_bytes(),
        "usr/bin/dcent-bb-recovery-service": b"#!/usr/bin/python3 -I\nfrom dcent_toolbox.core.am3_bb_recovery_service import main\nraise SystemExit(main())\n",
        SERVICE: (ROOT/"projects/dcent-toolbox/src/dcent_toolbox/core/am3_bb_recovery_service.py").read_bytes(),
        inspector.HELPER: b"AUTHORED fixed helper; never executed",
    }
    if capture:
        bodies.update({OWNER: b"# AUTHORED owner A\n", MAPPED: b"AUTHORED mapped helper A; never executed"})
    manifest = {"schema": inspector.PROFILE, "automatic_installation": False,
                "files": {"/"+name: hashlib.sha256(data).hexdigest() for name, data in bodies.items()}}
    bodies.update({"etc/inittab": inspector.INITTAB, "etc/dcentos/board_target": b"am3-bb-s19jpro\n",
                   inspector.METADATA: json.dumps(manifest).encode()})
    return [(name, stat.S_IFREG | (0o755 if name in ("init", inspector.HELPER, MAPPED,
             "usr/bin/dcent-bb-recovery-service") else 0o644), data, 0, 0, 1) for name, data in bodies.items()]


def pair_pins(members):
    bodies = {item[0]: item[2] for item in members}
    return dict(expected_mapped_owner_sha256=hashlib.sha256(bodies[OWNER]).hexdigest(),
                expected_mapped_helper_sha256=hashlib.sha256(bodies[MAPPED]).hexdigest())


def change_manifest(members, change):
    result = []
    for name, mode, data, uid, gid, links in members:
        if name == "etc/dcentos/recovery-runtime.json":
            manifest = json.loads(data)
            change(manifest["files"])
            data = json.dumps(manifest).encode()
        result.append((name, mode, data, uid, gid, links))
    return result


@pytest.fixture
def subjects(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT/"projects/dcent-toolbox/src"))
    inspector = load_source("authored_capture_runtime_inspector", INSPECTOR_SOURCE)
    builder = load_source("authored_capture_runtime_builder", BUILDER_SOURCE)
    # Select the actual candidate inspector, never a permissive parser stub.
    monkeypatch.setattr(builder, "inspect_runtime", inspector.inspect_runtime)
    monkeypatch.setattr(builder, "TOOLBOX", ROOT/"projects/dcent-toolbox/src")
    return builder, inspector


@pytest.fixture
def inputs(tmp_path, monkeypatch, subjects):
    builder, inspector = subjects
    toolbox = tmp_path/"retained-human-toolbox-src"
    for name in CLOSURE_SOURCES:
        target = toolbox/name
        target.parent.mkdir(parents=True, exist_ok=True)
        source = INSPECTOR_SOURCE if name.endswith("/am3_bb_recovery_ramdisk.py") else ROOT/"projects/dcent-toolbox/src"/name
        target.write_bytes(source.read_bytes())
    monkeypatch.setattr(builder, "TOOLBOX", toolbox)
    scripts = tmp_path/"scripts"
    first = scripts/"first_install"
    first.mkdir(parents=True)
    canonical = ROOT/"DCENT_OS_Antminer/scripts/first_install"
    for name in ("am3_bb_recovery_init", "am3_bb_nand_window.c", *builder.MAPPED_SOURCES):
        target = first/name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((canonical/name).read_bytes())
    (first/"am3_bb_recovery_runtime_defconfig").write_text("# authored minimal preparation configuration\n")
    monkeypatch.setattr(builder, "SCRIPT_DIR", scripts)
    source = tmp_path/"authored-buildroot-source"
    source.mkdir()
    for name in builder.SOURCE_FILES:
        (source/name).write_text("export BR2_VERSION := 2025.11-rc1\n" if name == "Makefile" else "AUTHORED source\n")
    for name in builder.SOURCE_DIRS:
        (source/name).mkdir()
    (source/"package/python3").mkdir()
    (source/"package/python3/python3.mk").write_text("PYTHON3_VERSION_MAJOR = 3.13\n")
    cache = tmp_path/"empty-authored-download-cache"
    cache.mkdir()
    return builder, inspector, source, cache, first


def install_tool_boundary(builder, monkeypatch, output):
    commands = []
    compiled_sources = []

    def run(command, log):
        commands.append(list(command))
        log.write((json.dumps(command)+"\n").encode())
        if command[0] == "make":
            if command[-1] == "defconfig":
                (output/"build").mkdir(exist_ok=True)
                (output/"build/.config").write_text("\n".join(key+"="+value for key, value in builder.REQUIRED.items())+"\n")
            elif command[-1] != "toolchain":
                members = []
                for path in sorted((output/"overlay").rglob("*")):
                    if path.is_file():
                        members.append((path.relative_to(output/"overlay").as_posix(),
                            stat.S_IFREG | stat.S_IMODE(path.stat().st_mode), path.read_bytes(), 0, 0, 1))
                (output/"build/images").mkdir(exist_ok=True)
                (output/"build/images/rootfs.cpio.gz").write_bytes(newc(members))
            return
        assert command[0] == str(output/"build/host/bin/arm-linux-gnueabihf-gcc")
        destination = Path(command[command.index("-o")+1])
        destination.parent.mkdir(parents=True, exist_ok=True)
        if "-c" in command:
            source = Path(command[command.index("-c")+1])
            compiled_sources.append((str(source), source.read_bytes()))
            destination.write_bytes(b"AUTHORED object "+destination.name.encode())
        elif any(str(part).endswith(".o") for part in command):
            assert "-static" in command and len([part for part in command if str(part).endswith(".o")]) == 4
            destination.write_bytes(b"AUTHORED freshly linked mapped helper; no ELF or ARM claim")
        else:
            assert Path(command[-3]) == output/"am3_bb_nand_window.c"
            destination.write_bytes(b"AUTHORED fixed-window helper; no ELF or ARM claim")
    monkeypatch.setattr(builder, "run", run)
    return commands, compiled_sources


def test_default_preparation_keeps_legacy_closure_and_missing_recipe(inputs, tmp_path):
    builder, _inspector, source, cache, _first = inputs
    output = tmp_path/"legacy-output"
    receipt = builder.prepare(source, cache, output)
    assert "preparation_recipe" not in receipt and "mapped_capture" not in receipt
    assert builder.mapped_recipe(receipt) is None
    assert not (output/builder.MAPPED_SOURCE_DIR).exists()
    assert not any(name.endswith("/am3_bb_mapped_capture_owner.py") for name in receipt["files"])
    assert receipt["files"]["/usr/lib/python3.13/site-packages/dcent_toolbox/core/am3_bb_recovery_service.py"] == "9033b3be1548d2dd925fb0739f9f43954ecbc63ecf694b2fc4938e5a9f277401"


def test_explicit_preparation_pins_actual_owner_union_and_seven_sources(inputs, tmp_path):
    builder, _inspector, source, cache, first = inputs
    output = tmp_path/"capture-output"
    receipt = builder.prepare(source, cache, output, include_mapped_capture=True)
    recipe = builder.mapped_recipe(receipt)
    assert receipt["preparation_recipe"] == builder.MAPPED_RECIPE
    assert recipe["owner_sha256"] == OWNER_SHA256
    assert receipt["files"][recipe["owner_path"]] == recipe["owner_sha256"]
    assert len(recipe["source_files"]) == 7 and set(recipe["source_files"]) == set(builder.MAPPED_SOURCES)
    for name, pin in recipe["source_files"].items():
        copied = output/builder.MAPPED_SOURCE_DIR/name
        assert copied.read_bytes() == (first/name).read_bytes()
        assert pin == {"sha256": hashlib.sha256(copied.read_bytes()).hexdigest(), "mode": 0o444}
        assert stat.S_IMODE(copied.stat().st_mode) == 0o444
    service = recipe["owner_path"].rsplit("/", 1)[0]+"/am3_bb_recovery_service.py"
    assert receipt["files"][service] == "9033b3be1548d2dd925fb0739f9f43954ecbc63ecf694b2fc4938e5a9f277401"


def test_build_uses_frozen_sources_after_public_replacement_and_real_inspection(inputs, tmp_path, monkeypatch):
    builder, _inspector, source, cache, first = inputs
    output = tmp_path/"frozen-build"
    prepared = builder.prepare(source, cache, output, include_mapped_capture=True)
    expected = {name: (first/name).read_bytes() for name in builder.MAPPED_SOURCES}
    for name in builder.MAPPED_SOURCES:
        (first/name).write_bytes(b"AUTHORED public replacement B; never compile this\n")
    (builder.TOOLBOX/"dcent_toolbox/core/am3_bb_mapped_capture_owner.py").write_bytes(b"# AUTHORED public owner replacement B\n")
    commands, compiled = install_tool_boundary(builder, monkeypatch, output)
    built = builder.build_prepared(output)
    assert len(compiled) == 4
    assert {str(Path(path).relative_to(output/builder.MAPPED_SOURCE_DIR)): data for path, data in compiled} == {
        name: expected[name] for name in builder.MAPPED_UNITS}
    for command in [row for row in commands if "-c" in row]:
        assert "-D_FILE_OFFSET_BITS=64" in command and "-march=armv7-a" in command and "-mfloat-abi=hard" in command
        assert "-MD" in command
    manifest = json.loads((output/"overlay/etc/dcentos/recovery-runtime.json").read_bytes())
    assert set(manifest) == {"schema", "files", "automatic_installation"} and manifest["automatic_installation"] is False
    assert manifest["files"][builder.MAPPED_HELPER] == hashlib.sha256((output/"overlay"/MAPPED).read_bytes()).hexdigest()
    assert built["initramfs_inspection"]["mapped_capture"]["pins_verified"] is True
    assert built["initramfs_inspection"]["mapped_capture"]["service_routed"] is False
    assert built["helper_source_sha256"] == prepared["helper_source_sha256"]
    assert built["initramfs_inspection"]["mapped_capture"]["owner_sha256"] == OWNER_SHA256
    for name in builder.MAPPED_SOURCES:
        assert (output/builder.MAPPED_SOURCE_DIR/name).read_bytes() == expected[name]


@pytest.mark.parametrize("fault", ["source-bytes", "source-mode", "source-hardlink", "flags", "owner-bytes"])
def test_retained_source_recipe_or_owner_drift_refuses_before_tools(inputs, tmp_path, monkeypatch, fault):
    builder, _inspector, source, cache, _first = inputs
    output = tmp_path/("drift-"+fault)
    receipt = builder.prepare(source, cache, output, include_mapped_capture=True)
    leaf = output/builder.MAPPED_SOURCE_DIR/builder.MAPPED_SOURCES[0]
    if fault == "source-bytes":
        leaf.chmod(0o644); leaf.write_bytes(b"AUTHORED retained drift"); leaf.chmod(0o444)
    elif fault == "source-mode":
        leaf.chmod(0o644)
    elif fault == "source-hardlink":
        os.link(leaf, output/"authored-alias")
    elif fault == "flags":
        receipt["mapped_capture"]["compiler_flags"].remove("-D_FILE_OFFSET_BITS=64")
        (output/"prepared.json").write_text(json.dumps(receipt))
    else:
        (output/"overlay"/receipt["mapped_capture"]["owner_path"].lstrip("/")).write_bytes(b"AUTHORED owner drift")
    commands, _ = install_tool_boundary(builder, monkeypatch, output)
    with pytest.raises(ValueError, match="mapped capture"):
        builder.build_prepared(output)
    assert commands == []


@pytest.mark.parametrize("fault", ["root-shadow-header", "library-extra-header", "extra-symlink", "unexpected-directory",
                                  "library-directory-symlink"])
def test_undeclared_snapshot_members_refuse_before_tools(inputs, tmp_path, monkeypatch, fault):
    builder, _inspector, source, cache, _first = inputs
    output = tmp_path/("roster-"+fault)
    builder.prepare(source, cache, output, include_mapped_capture=True)
    retained = output/builder.MAPPED_SOURCE_DIR
    if fault == "root-shadow-header":
        (retained/"stdint.h").write_bytes(b"/* AUTHORED SDK header shadow */\n")
    elif fault == "library-extra-header":
        (retained/"am3_bb_mapped/extra.h").write_bytes(b"/* AUTHORED extra header */\n")
    elif fault == "extra-symlink":
        (retained/"extra-link.h").symlink_to("am3_bb_mapped_capture.c")
    elif fault == "library-directory-symlink":
        (retained/"am3_bb_mapped").rename(output/"authored-moved-library")
        (retained/"am3_bb_mapped").symlink_to(output/"authored-moved-library", target_is_directory=True)
    else:
        (retained/"unexpected").mkdir()
    commands, _ = install_tool_boundary(builder, monkeypatch, output)
    with pytest.raises(ValueError, match="Source (roster|directory) differs"):
        builder.build_prepared(output)
    assert commands == []


def test_explicit_null_recipe_is_not_the_missing_legacy_recipe(inputs, tmp_path, monkeypatch):
    builder, _inspector, source, cache, _first = inputs
    output = tmp_path/"null-recipe"
    receipt = builder.prepare(source, cache, output)
    receipt["preparation_recipe"] = None
    (output/"prepared.json").write_text(json.dumps(receipt))
    commands, _ = install_tool_boundary(builder, monkeypatch, output)
    with pytest.raises(ValueError, match="mapped capture preparation recipe differs"):
        builder.build_prepared(output)
    assert commands == []


def test_source_mutation_by_tool_boundary_cancels_manifest_publication(inputs, tmp_path, monkeypatch):
    builder, _inspector, source, cache, _first = inputs
    output = tmp_path/"during-tool-drift"
    builder.prepare(source, cache, output, include_mapped_capture=True)
    commands, _ = install_tool_boundary(builder, monkeypatch, output)
    boundary = builder.run
    changed = []

    def run(command, log):
        boundary(command, log)
        if "-c" in command and not changed:
            leaf = output/builder.MAPPED_SOURCE_DIR/builder.MAPPED_SOURCES[0]
            leaf.chmod(0o644); leaf.write_bytes(b"AUTHORED tool-time Source drift"); leaf.chmod(0o444)
            changed.append(True)
    monkeypatch.setattr(builder, "run", run)
    with pytest.raises(ValueError, match="prepared mapped capture Source changed"):
        builder.build_prepared(output)
    assert changed == [True] and len([row for row in commands if "-c" in row]) == 4
    assert not (output/"overlay/etc/dcentos/recovery-runtime.json").exists()
    assert not (output/"runtime-receipt.json").exists()


def test_explicit_revision_archives_capture_sources_and_partial_objects(inputs, tmp_path):
    builder, _inspector, source, cache, _first = inputs
    output = tmp_path/"revision"
    before = builder.prepare(source, cache, output, include_mapped_capture=True)
    old = (output/"prepared.json").read_bytes()
    (output/"mapped_capture_build").mkdir()
    (output/"mapped_capture_build/unit0.o").write_bytes(b"AUTHORED incomplete object frontier")
    revised = builder.revise_prepared(output)
    archive = output/"preparation-before-revision-001"
    assert (archive/"prepared.json").read_bytes() == old
    assert (archive/builder.MAPPED_SOURCE_DIR/builder.MAPPED_SOURCES[0]).read_bytes()
    assert (archive/"mapped_capture_build/unit0.o").read_bytes() == b"AUTHORED incomplete object frontier"
    assert not (output/"mapped_capture_build").exists()
    assert revised["mapped_capture"] == before["mapped_capture"]
    assert revised["previous_preparation_sha256"] == hashlib.sha256(old).hexdigest()


def test_legacy_revision_only_adds_capture_after_explicit_request(inputs, tmp_path):
    builder, _inspector, source, cache, _first = inputs
    output = tmp_path/"legacy-revision"
    builder.prepare(source, cache, output)
    first = builder.revise_prepared(output)
    assert builder.mapped_recipe(first) is None
    second = builder.revise_prepared(output, include_mapped_capture=True)
    assert builder.mapped_recipe(second) is not None and second["preparation_revision"] == 2


@pytest.mark.parametrize("state", ["configured-python", "completed-runtime"])
def test_revision_keeps_configured_python_and_completed_receipt_refusals(inputs, tmp_path, state):
    builder, _inspector, source, cache, _first = inputs
    output = tmp_path/state
    builder.prepare(source, cache, output)
    if state == "configured-python":
        stamp = output/"build/build/python3-authored/.stamp_configured"
        stamp.parent.mkdir(parents=True); stamp.write_bytes(b"")
    else:
        (output/"runtime-receipt.json").write_bytes(b"AUTHORED completed receipt marker")
    with pytest.raises(ValueError, match="pre-userspace"):
        builder.revise_prepared(output, include_mapped_capture=True)
    assert not (output/"preparation-before-revision-001").exists()


def test_inspector_legacy_absent_and_complete_pair_have_separate_pin_scope(subjects):
    _builder, inspector = subjects
    old = inspector.inspect_runtime(newc(archive_members(inspector, capture=False)))
    assert old["mapped_capture"] == {"present": False, "complete": False, "pins_verified": False,
        "expected_pins_supplied": False, "owner_path": None, "owner_sha256": None, "helper_sha256": None,
        "service_routed": False, "write_authorized": False, "durable_backup": False}
    members = archive_members(inspector)
    generic = inspector.inspect_runtime(newc(members))
    assert generic["mapped_capture"]["complete"] is True and generic["mapped_capture"]["pins_verified"] is False
    result = inspector.inspect_runtime(newc(members), **pair_pins(members))
    assert result["mapped_capture"]["pins_verified"] is True and result["reviewed_startup"] is True
    for key in ("service_routed", "write_authorized", "durable_backup"):
        assert result["mapped_capture"][key] is False
    with pytest.raises(ValueError, match="signed transition helper"):
        inspector.inspect_runtime(newc(members), expected_helper_sha256="0"*64, **pair_pins(members))


@pytest.mark.parametrize("fault", ["one-expectation", "missing-owner", "missing-helper", "unlisted-owner", "unlisted-helper", "wrong-site"])
def test_inspector_requires_both_expectations_and_exact_declared_pair(subjects, fault):
    _builder, inspector = subjects
    members = archive_members(inspector); pins = pair_pins(members)
    if fault == "one-expectation":
        pins.pop("expected_mapped_helper_sha256")
    elif fault.startswith("missing-"):
        name = OWNER if fault == "missing-owner" else MAPPED
        members = [item for item in members if item[0] != name]
        members = change_manifest(members, lambda files: files.pop("/"+name))
    elif fault.startswith("unlisted-"):
        name = OWNER if fault == "unlisted-owner" else MAPPED
        members = change_manifest(members, lambda files: files.pop("/"+name))
    else:
        replacement = OWNER.replace("python3.13", "python3.14")
        members = [(replacement if name == OWNER else name, mode, body, uid, gid, links)
                   for name, mode, body, uid, gid, links in members]
        members = change_manifest(members, lambda files: files.update({"/"+replacement: files.pop("/"+OWNER)}))
    with pytest.raises(ValueError, match="mapped"):
        inspector.inspect_runtime(newc(members), **pins)


@pytest.mark.parametrize("fault", ["owner-pin", "helper-pin", "owner-bytes", "helper-bytes"])
def test_inspector_pair_pins_and_actual_bytes_are_independent_checks(subjects, fault):
    _builder, inspector = subjects
    members = archive_members(inspector); pins = pair_pins(members)
    if fault.endswith("-pin"):
        pins["expected_mapped_owner_sha256" if fault == "owner-pin" else "expected_mapped_helper_sha256"] = "0"*64
    else:
        selected = OWNER if fault == "owner-bytes" else MAPPED
        members = [(name, mode, b"AUTHORED drift B" if name == selected else body, uid, gid, links)
                   for name, mode, body, uid, gid, links in members]
    with pytest.raises(ValueError):
        inspector.inspect_runtime(newc(members), **pins)


@pytest.mark.parametrize("fault", ["owner-symlink", "helper-writable", "helper-hardlink", "owner-uid", "helper-gid",
                                  "helper-not-executable", "owner-no-user-read", "helper-group-execute-only", "helper-no-user-read"])
def test_inspector_pair_metadata_custody_and_executable_helper_are_required(subjects, fault):
    _builder, inspector = subjects
    members = archive_members(inspector); pins = pair_pins(members); changed = []
    for name, mode, body, uid, gid, links in members:
        if name == OWNER:
            if fault == "owner-symlink": mode = stat.S_IFLNK | 0o777
            if fault == "owner-uid": uid = 1000
            if fault == "owner-no-user-read": mode = stat.S_IFREG | 0o040
        if name == MAPPED:
            if fault == "helper-writable": mode = stat.S_IFREG | 0o777
            if fault == "helper-hardlink": links = 2
            if fault == "helper-gid": gid = 1000
            if fault == "helper-not-executable": mode = stat.S_IFREG | 0o644
            if fault == "helper-group-execute-only": mode = stat.S_IFREG | 0o654
            if fault == "helper-no-user-read": mode = stat.S_IFREG | 0o155
        changed.append((name, mode, body, uid, gid, links))
    with pytest.raises(ValueError):
        inspector.inspect_runtime(newc(changed), **pins)


def test_inspector_duplicate_owner_leaf_is_not_resolved_by_matching_hash(subjects):
    _builder, inspector = subjects
    members = archive_members(inspector); pins = pair_pins(members)
    alternate = OWNER.replace("python3.13", "python3.14")
    body = next(item[2] for item in members if item[0] == OWNER)
    members.append((alternate, stat.S_IFREG | 0o644, body, 0, 0, 1))
    members = change_manifest(members, lambda files: files.update({"/"+alternate: hashlib.sha256(body).hexdigest()}))
    with pytest.raises(ValueError, match="ambiguous"):
        inspector.inspect_runtime(newc(members), **pins)


def test_present_parent_search_permission_is_required_only_for_paired_capture(subjects):
    _builder, inspector = subjects
    members = archive_members(inspector); pins = pair_pins(members)
    members.append(("usr/sbin", stat.S_IFDIR | 0o400, b"", 0, 0, 1))
    generic = inspector.inspect_runtime(newc(members))
    assert generic["reviewed_startup"] is True and generic["mapped_capture"]["pins_verified"] is False
    with pytest.raises(ValueError, match="mapped capture parent lacks owner search"):
        inspector.inspect_runtime(newc(members), **pins)

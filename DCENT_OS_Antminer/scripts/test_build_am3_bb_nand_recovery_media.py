import importlib.util
from pathlib import Path
import struct
import subprocess

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

SOURCE = Path(__file__).with_name("build_am3_bb_nand_recovery_media.py")
spec = importlib.util.spec_from_file_location("bb_media_producer", SOURCE)
producer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(producer)


def arm_elf(*, dynamic=False, entry=0x8000, filesz=84):
    header = struct.pack("<16sHHIIIIIHHHHHH", b"\x7fELF\x01\x01\x01"+bytes(9), 2, 40, 1,
                         entry, 52, 0, 0x05000000, 52, 32, 1, 0, 0, 0)
    return header+struct.pack("<8I", 3 if dynamic else 1, 0, 0x8000, 0x8000, filesz, 84, 5, 4096)


def test_helper_requires_static_arm_executable_and_bounded_load_segments():
    producer.static_arm_helper(arm_elf())
    for data in (arm_elf(dynamic=True), arm_elf(entry=0x9000), arm_elf(filesz=85), arm_elf()[:-1], b"#!/bin/sh\n"):
        with pytest.raises(ValueError):
            producer.static_arm_helper(data)


def test_media_geometry_preserves_resident_loader_and_allocates_backup_capacity():
    result = producer.mbr(1024)
    assert result[:446] == bytes(446)
    assert result[510:] == b"\x55\xaa"
    first = struct.unpack("<B3sB3sII", result[446:462])
    second = struct.unpack("<B3sB3sII", result[462:478])
    assert (first[0], first[2], first[4], first[5]) == (0x80, 0x0c, 1, 262143)
    assert (second[0], second[2], second[4], second[5]) == (0, 0x83, 262144, 1835008)
    for size in (512, 1023, 8193, 1024.0, True):
        with pytest.raises(ValueError):
            producer.mbr(size)


def test_first_recovery_entry_uses_modern_safe_memory_windows_only():
    text = producer.uenv("ttyS0").decode()
    assert "bootm 0x80200000 0x85000000 0x84000000" in text
    assert "root=/dev/ram0 rw rdinit=/init" in text
    assert all(command not in text for command in ("nand erase", "nand write", "saveenv", "run update"))
    with pytest.raises(ValueError):
        producer.uenv("ttyO0")


def test_plan_retains_public_transport_identity_and_no_key_material(tmp_path, monkeypatch):
    from dcent_toolbox.core.am3_bb_recovery_keys import create_transport_keys
    directory = tmp_path/"keys"
    identity = create_transport_keys(directory)
    capsule = tmp_path/"capsule.tar.gz"
    capsule.write_bytes(b"mock capsule inputs are independently validated in coordinator tests")
    bundle = {"capsule_sha256": "a"*64, "plan": {"console": "ttyS0", "bootloader_image_sha256": "b"*64}}
    monkeypatch.setattr(producer, "inputs", lambda *_, **__: (bundle, {name: b"bounded-fixture" for name in producer.RECOVERY_FILES}, arm_elf()))
    receipt = producer.build(capsule, tmp_path, tmp_path/"card.img", operator_key=directory/"operator.pub",
                             host_key=directory/"ssh_host_ed25519_key", plan_only=True)
    assert receipt["transport"]["host_key_sha256"] == identity["host_key_sha256"]
    assert receipt["persistent_install_ready"] is False
    assert receipt["device_contact"] == "none"
    assert not (tmp_path/"card.img").exists()
    assert "private" not in repr(receipt["transport"])


# --- the ext4 epoch determinism law (ADVERSARIAL-S22 S22-3) -------------------
#
# The am3-bb recovery-media mke2fs call carried NO epoch pin: the ext4
# s_wtime family floated with the wall clock run-to-run — the exact
# SD-ADV-M1 defect class, one producer left behind. The law here matches
# release_native_sd.py: BOTH env names pinned to one epoch, and the pin
# overrides anything inherited from os.environ (a leaked SOURCE_DATE_EPOCH
# must never silently move the "pinned" epoch on mke2fs >=1.47).


def test_mke2fs_epoch_pin_is_both_names_one_epoch():
    assert producer.EPOCH_PIN_ENV == {
        "E2FSPROGS_FAKE_TIME": "1700000000",
        "SOURCE_DATE_EPOCH": "1700000000",
    }


def test_mke2fs_call_site_carries_the_epoch_pin():
    source = SOURCE.read_text(encoding="utf-8")
    start = source.index('run(["mke2fs')
    end = source.index("run(", start + 1)  # the next tool call after mke2fs
    call_site = source[start:end]
    assert "env_extra=dict(EPOCH_PIN_ENV)" in call_site, (
        "the mke2fs invocation must pass the both-names epoch pin — "
        "S22-3 regressed if this call site lost it"
    )
    # The law's other half: the random directory hash seed must be bound to
    # the capsule-derived identity (live-proven on mke2fs 1.47.2: without
    # hash_seed, 16 superblock bytes at s_hash_seed float across builds even
    # with both epoch names pinned — release_native_sd.py binds it too).
    assert "hash_seed=" in call_site and "-U" in call_site, (
        "the mke2fs invocation must bind the directory hash seed to the "
        "same capsule-derived identity as the UUID"
    )


def test_epoch_pin_overrides_a_leaked_source_date_epoch(tmp_path, monkeypatch):
    seen = {}

    class FakeResult:
        returncode = 0
        stdout = ""

    def fake_run(argv, *, cwd, text, stdout, stderr, check, env):
        seen["argv"] = argv
        seen["env"] = env
        return FakeResult()

    monkeypatch.setattr(subprocess, "run", fake_run)
    # A hostile inherited epoch (the Buildroot recipe-export shape): the
    # call-site pin must win over it, and LC_ALL stays pinned too.
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "9999999999")
    monkeypatch.setenv("E2FSPROGS_FAKE_TIME", "9999999999")
    producer.run(["mke2fs", "-q"], cwd=tmp_path, env_extra=dict(producer.EPOCH_PIN_ENV))
    assert seen["argv"] == ["mke2fs", "-q"]
    assert seen["env"]["E2FSPROGS_FAKE_TIME"] == "1700000000"
    assert seen["env"]["SOURCE_DATE_EPOCH"] == "1700000000"
    assert seen["env"]["LC_ALL"] == "C"

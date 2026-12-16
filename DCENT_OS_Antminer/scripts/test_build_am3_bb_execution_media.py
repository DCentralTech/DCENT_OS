# SPDX-License-Identifier: GPL-3.0-only
"""Exercise the ordinary publication boundary without rebuilding filesystems."""

import os
import stat
from pathlib import Path

import pytest
from dcent_toolbox.core import am3_bb_execution_compose as media
from dcent_toolbox.core.am3_bb_recovery_keys import create_transport_keys
from dcent_toolbox.core.current_sd_copy import _backend_available

pytestmark = pytest.mark.skipif(not _backend_available(), reason="Linux anchored-file backend required")
REVIEWED_BYTES = b"fixture bytes after the independent image readback"


@pytest.fixture
def build_image(monkeypatch):
    def assemble(stage, members, keys, data_id):
        image = stage / "sd.img"
        image.write_bytes(REVIEWED_BYTES)
        image.chmod(0o600)
        return image, stage / "boot.fat", stage / "data.ext4"

    monkeypatch.setattr(media, "IMAGE_BYTES", len(REVIEWED_BYTES))
    monkeypatch.setattr(media, "payload", lambda path: {})
    monkeypatch.setattr(media, "assemble", assemble)
    monkeypatch.setattr(media, "verify_image",
                        lambda image, members, boot, data: {"image_sha256": media.file_sha(image)})
    return lambda destination, **options: media.build(Path("fixture-map.json"), destination, **options)


@pytest.fixture
def transport_keys(tmp_path):
    folder = tmp_path / "original-keys"
    identity = create_transport_keys(folder)
    return {"operator_key": folder / "operator.pub", "host_key": folder / "ssh_host_ed25519_key"}, identity


def test_execution_entry_uses_the_resident_selector_and_keeps_recovery():
    recovery = b"bootenv=uEnv.txt\nuenvcmd=run recovery\n"
    cmd = b"if fatload mmc 0:1 0x80200000 dcent-raw-bootz-execution/uImage; then bootm 0x80200000; fi"
    execution = b"bootargs=console=ttyS0,115200n8 rdinit=/init\nbootcmd=" + cmd + b"\n"
    members = {media.DEFAULT_ENVIRONMENT: recovery, media.EXECUTION_ENVIRONMENT: execution}
    assert media.select_boot_entry(members, "recovery") is None
    assert members == {media.DEFAULT_ENVIRONMENT: recovery, media.EXECUTION_ENVIRONMENT: execution}

    media.select_boot_entry(members, "execution")

    assert members == {
        media.DEFAULT_ENVIRONMENT: b"bootenv=uEnv.txt\nuenvcmd=setenv bootargs console=ttyS0,115200n8 rdinit=/init; "
        + cmd + b"\n",
        media.RECOVERY_ENVIRONMENT: recovery,
        media.EXECUTION_ENVIRONMENT: execution,
    }


def test_execution_entry_requires_reviewed_environment_fields():
    original = {media.DEFAULT_ENVIRONMENT: b"recovery", media.EXECUTION_ENVIRONMENT: b"bootcmd=bad\n"}
    members = original.copy()
    with pytest.raises(ValueError, match="requires bootargs and bootcmd"):
        media.select_boot_entry(members, "execution")
    assert members == original


def test_published_image_matches_reviewed_bytes(tmp_path, build_image):
    output = tmp_path / "new.img"
    result = build_image(output)
    assert output.read_bytes() == REVIEWED_BYTES
    assert result["image_sha256"] == media.file_sha(output)
    assert output.stat().st_nlink == 1


def test_existing_image_is_preserved(tmp_path, build_image):
    output = tmp_path / "existing.img"
    output.write_bytes(b"operator file")
    with pytest.raises(ValueError, match="Choose a new ordinary"):
        build_image(output)
    assert output.read_bytes() == b"operator file"


def test_staged_mutation_after_verification_prevents_publication(tmp_path, monkeypatch, build_image):
    def changed_after_verification(image, *args):
        digest = media.file_sha(image)
        image.write_bytes(REVIEWED_BYTES.upper())
        return {"image_sha256": digest}

    monkeypatch.setattr(media, "verify_image", changed_after_verification)
    output = tmp_path / "new.img"
    with pytest.raises(ValueError, match="Staged image changed during verification"):
        build_image(output)
    assert not output.exists()


def test_mutated_published_bytes_refuse_and_report_retained_output(tmp_path, monkeypatch, build_image):
    output = tmp_path / "new.img"
    link = os.link

    def change_after_link(source, name, **kwargs):
        link(source, name, **kwargs)
        output.write_bytes(REVIEWED_BYTES.upper())

    monkeypatch.setattr(os, "link", change_after_link)
    with pytest.raises(ValueError, match="Output remains at .*Published image bytes"):
        build_image(output)
    assert output.read_bytes() == REVIEWED_BYTES.upper()


def test_directory_sync_failure_refuses_and_reports_retained_output(tmp_path, monkeypatch, build_image):
    fsync = os.fsync

    def sync(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError("test directory sync failure")
        fsync(fd)

    monkeypatch.setattr(os, "fsync", sync)
    output = tmp_path / "new.img"
    with pytest.raises(ValueError, match="Output remains at .*test directory sync failure"):
        build_image(output)
    assert output.read_bytes() == REVIEWED_BYTES


def test_provisioning_reports_only_public_transport_identity(tmp_path, build_image, transport_keys):
    keys, identity = transport_keys
    result = build_image(tmp_path / "with-transport.img", **keys)
    assert result["recovery_credentials_provisioned"]
    assert result["recovery_transport"] == {
        name: identity[name] for name in ("host_key_sha256", "host_public_key", "operator_public_key_sha256")
    }


def test_missing_or_unprotected_transport_key_refuses_before_publication(tmp_path, build_image, transport_keys):
    keys, _ = transport_keys
    output = tmp_path / "with-transport.img"
    with pytest.raises(ValueError, match="Supply both"):
        build_image(output, operator_key=keys["operator_key"])
    keys["host_key"].chmod(0o644)
    with pytest.raises(ValueError, match="mode-0600"):
        build_image(output, **keys)
    assert not output.exists()


def test_changed_reviewed_key_refuses_before_publication(tmp_path, monkeypatch, build_image, transport_keys):
    keys, _ = transport_keys

    def changed_operator_key(image, *args):
        with keys["operator_key"].open("ab") as stream:
            stream.write(b"\n")
        return {"image_sha256": media.file_sha(image)}

    monkeypatch.setattr(media, "verify_image", changed_operator_key)
    output = tmp_path / "with-transport.img"
    with pytest.raises(ValueError, match="identity changed|content changed"):
        build_image(output, **keys)
    assert not output.exists()

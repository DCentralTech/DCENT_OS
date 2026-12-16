# SPDX-License-Identifier: GPL-3.0-only
"""Qualify the lane-only remint contract against the held signed S21 base."""

import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tarfile
import zlib

import pytest

_BUILDER = importlib.util.spec_from_file_location(
    "build_am3_route_capsule_under_test", Path(__file__).with_name("build_am3_route_capsule.py"),
)
builder = importlib.util.module_from_spec(_BUILDER)
_BUILDER.loader.exec_module(builder)
RELEASES = Path(__file__).resolve().parents[3] / "public-releases/dcent-os-release-assets/v0.9.0-beta.1"
BASE = RELEASES / "DCENTOS_AML3_S21_beta20261002.tar"
PUBLIC = RELEASES / "DCENTOS_BETA_RELEASE_ED25519.pub.pem"
TARGET = "amlogic-s21plusplus"
BASE_BOARD = "am3-s21"

pytestmark = pytest.mark.skipif(
    not BASE.is_file() or not PUBLIC.is_file() or not shutil.which("openssl"),
    reason="the exact signed base and OpenSSL are required",
)


@pytest.fixture
def stage(tmp_path, monkeypatch):
    monkeypatch.setattr(builder, "SCRATCH", tmp_path)
    root = tmp_path / BASE_BOARD / f"sysupgrade-{BASE_BOARD}"
    root.mkdir(parents=True)
    with tarfile.open(BASE, "r:") as archive:
        for member in ("MANIFEST.json", "MANIFEST.sig", "kernel", "root", "METADATA", "release_ed25519.pub"):
            entry = archive.getmember(f"sysupgrade-{BASE_BOARD}/{member}")
            assert entry.isfile()
            (root / member).write_bytes(archive.extractfile(entry).read())
    return root


def test_signed_remint_binds_new_metadata_and_test_key(stage):
    output = builder.build_one(TARGET, BASE_BOARD, base_public_key=PUBLIC)
    manifest = json.loads((output / "MANIFEST.json").read_bytes())
    assert manifest["board"] == manifest["board_target"] == TARGET
    assert manifest["installable"] is manifest["target_side_sysupgrade"] is False
    assert manifest["toolbox"]["install_mode"] == "package_only_denied"
    assert manifest["toolbox"]["install_command"] is manifest["toolbox"]["update_command"] is None
    for role, leaf in (("kernel", "kernel"), ("rootfs", "root"), ("metadata", "METADATA"),
                       ("verification_key", "release_ed25519.pub")):
        data = (output / leaf).read_bytes()
        assert manifest["payloads"][role] == {
            "path": f"sysupgrade-{TARGET}/{leaf}", "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
        }
    assert (output / "kernel").read_bytes() == (stage / "kernel").read_bytes()
    assert (output / "release_ed25519.pub").read_bytes() != (stage / "release_ed25519.pub").read_bytes()
    wrapped = (output / "root").read_bytes()
    assert struct.unpack_from(">I", wrapped, 4)[0] == zlib.crc32(wrapped[:4] + bytes(4) + wrapped[8:64])
    assert struct.unpack_from(">I", wrapped, 24)[0] == zlib.crc32(wrapped[64:])
    assert json.loads((output / "REMINT-PROVENANCE.json").read_bytes())["base_signature_verified_with_supplied_key"]
    subprocess.run([
        "openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", output / "release_ed25519.pub",
        "-in", output / "MANIFEST.json", "-sigfile", output / "MANIFEST.sig",
    ], check=True, capture_output=True, timeout=20)


def test_changed_signed_base_is_refused_before_creating_output(stage, capsys):
    path = stage / "kernel"
    with path.open("r+b") as handle:
        old = handle.read(1)
        handle.seek(0)
        handle.write(bytes([old[0] ^ 1]))
    with pytest.raises(SystemExit, match="1"):
        builder.build_one(TARGET, BASE_BOARD, base_public_key=PUBLIC)
    assert "base capsule kernel differs from its signed manifest" in capsys.readouterr().err
    assert not (builder.SCRATCH / TARGET).exists()
    assert not (builder.SCRATCH / "lane-dev-ed25519.key.pem").exists()

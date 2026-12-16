"""The Rust startup loader replay supplies the behavioral red on base."""
import hashlib
import runpy
import shutil
from pathlib import Path

import pytest


def test_predecessor_capture_survives_slot_copy_and_cannot_reauthorize_edits(tmp_path):
    project = Path(__file__).resolve().parents[1]
    raw = (project / "dcentrald/dcentrald/tests/fixtures/config_migration/drop1_wizard_bare_apw3.toml").read_bytes()
    helper = runpy.run_path(str(project / "tools/prepare-drop1-config-handoff"))
    binary = b"synthetic measured release"
    build_info = b"synthetic release metadata"
    helper["capture"].__globals__["DROP1_BUILD_INFO"] = hashlib.sha256(build_info).hexdigest()
    board = "am3-bb-s19jpro"
    helper["BUILDS"][board] = hashlib.sha256(binary).hexdigest()
    src = tmp_path / "source"
    (src / "dcent").mkdir(parents=True)
    (src / "dcentrald.toml").write_bytes(raw)
    device = "02:11:22:33:44:55"
    record = helper["capture"]("upgrade-1", board, device, raw, binary, build_info)
    receipt = src / "dcent/drop1-source-upgrade-1.json"
    helper["publish"](receipt, record)
    helper["publish"](receipt, record)
    assert receipt.stat().st_mode & 0o777 == 0o600
    with pytest.raises(ValueError):
        helper["publish"](receipt, b"conflicting source receipt")
    receipt.chmod(0o644)
    with pytest.raises(ValueError):
        helper["read"](receipt, 8192, private=True)
    receipt.chmod(0o600)
    dest = tmp_path / "destination"
    shutil.copytree(src, dest)
    saved = (dest / "dcent/drop1-source-upgrade-1.json").read_bytes()
    assert helper["admit"]("upgrade-1", board, device, raw, saved, record) == hashlib.sha256(raw).hexdigest()
    for transaction, target, mac, data, trusted in [
        ("upgrade-2", board, device, raw, record), ("upgrade-1", "am1-s9", device, raw, record),
        ("upgrade-1", board, "02:aa:bb:cc:dd:ee", raw, record), ("upgrade-1", board, device, raw + b"\n", record),
        ("upgrade-1", board, device, raw, b"{}"), ("upgrade-1", board, device, b"", record),
    ]:
        with pytest.raises(ValueError):
            helper["admit"](transaction, target, mac, data, saved, trusted)
    with pytest.raises(ValueError):
        helper["capture"]("upgrade-1", board, device, raw, b"other build", build_info)
    with pytest.raises(ValueError):
        helper["capture"]("upgrade-1", board, device, raw, binary, b"other metadata")
    xil = "am2-s19jpro"
    with pytest.raises(ValueError):
        helper["capture"]("upgrade-1", xil, device, raw, binary, build_info)
    qualification = {"source_revision": helper["SOURCE_REVISION"], "board": xil, "device": device,
                     "transaction": "upgrade-1", "target_release": "0.11.0",
                     "predecessor_build_info_sha256": hashlib.sha256(build_info).hexdigest(),
                     "predecessor_daemon_sha256": hashlib.sha256(binary).hexdigest()}
    xil_record = helper["capture"]("upgrade-1", xil, device, raw, binary, build_info, qualification)
    assert helper["admit"]("upgrade-1", xil, device, raw, xil_record, xil_record, qualification) == hashlib.sha256(raw).hexdigest()
    with pytest.raises(ValueError):
        helper["admit"]("upgrade-1", xil, device, raw, xil_record, xil_record, dict(qualification, board="am1-s9"))

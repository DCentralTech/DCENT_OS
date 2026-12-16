#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Journey-pinning tests for the era-A stock web-UI install route (wave 17,
lane ``eraa-journey``).

Three layers, all offline and root-free:

1. THE PRECHECK GATE MATRIX — the pure-function core of
   ``DCENT_OS_Antminer/tools/dcent-eraa-precheck`` over fixture version
   strings, including the boundary dates 2019-07-01 +/- 1 day and the
   closing boundary 2019-07-31, with honest refusal wording pinned.
2. THE JOURNEY EVIDENCE PINS — the committed twin-run transcripts under
   `` must carry the verdict
   lines the JOURNEY.md stage table claims (a dead or drifting transcript
   fails here, not in prose).
3. THE TWIN MACHINERY — a fast in-test mini-journey: the stock-S9 twin
   (era-A and era-B) is started on 127.0.0.1 with a tiny synthetic
   container built by the wave-16 builder; the era-A twin accepts +
   executes the wrapper/stage1 for real (userns /tmp sandbox, PATH shims),
   the era-B twin refuses the same bytes. The byte-parity law is proven by
   building twice and comparing.

Run from the scripts/ cwd (house rule for dcentos script tests). The twin
test needs its run dir OUTSIDE host /tmp (the userns sandbox overlays /tmp),
so it uses the gitignored ``DCENT_OS_Antminer/tmp/`` scratch.
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE
PROJECT = SCRIPTS.parent                      # DCENT_OS_Antminer
REPO_ROOT = SCRIPTS.parents[2]                # worktree root
EVIDENCE = REPO_ROOT / "docs" / "dev" / "2026-10-15-eraa-journey" / "evidence"
PRECHECK = PROJECT / "tools" / "dcent-eraa-precheck"
TWIN = EVIDENCE / "twin_stock_s9.py"
BUILDER = SCRIPTS / "build_stock_upgrade_image.py"
SCRATCH = PROJECT / "tmp" / "eraa-journey-tests"

from importlib.machinery import SourceFileLoader

_precheck_loader = SourceFileLoader("dcent_eraa_precheck", str(PRECHECK))
_spec = importlib.util.spec_from_loader("dcent_eraa_precheck", _precheck_loader)
assert _spec is not None and _spec.loader is not None
precheck = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = precheck
_spec.loader.exec_module(precheck)

_bspec = importlib.util.spec_from_file_location("build_stock_upgrade_image", BUILDER)
assert _bspec is not None and _bspec.loader is not None
builder = importlib.util.module_from_spec(_bspec)
sys.modules[_bspec.name] = builder
_bspec.loader.exec_module(builder)


LIVE_PROVEN_DATE = "Mon Jul 1 11:19:33 CST 2019"       # unit .82 (2026-03-18)
ERA_B_DATE = "Wed Jul 31 16:18:27 CST 2019"            # the wall rootfs


# ===========================================================================
# 1. The precheck gate matrix (pure functions)
# ===========================================================================

class TestPrecheckGateMatrix:
    @pytest.mark.parametrize("string,expected_verdict", [
        # boundary dates 2019-07-01 +/- 1 day, then the closing boundary
        ("Sun Jun 30 12:00:00 CST 2019", precheck.VERDICT_OPEN_LIVE),
        (LIVE_PROVEN_DATE, precheck.VERDICT_OPEN_LIVE),
        ("Tue Jul 2 12:00:00 CST 2019", precheck.VERDICT_OPEN_RE),
        ("Tue Jul 30 23:59:59 CST 2019", precheck.VERDICT_OPEN_RE),
        (ERA_B_DATE, precheck.VERDICT_WALLED),
        ("Thu Aug 1 09:00:00 CST 2019", precheck.VERDICT_WALLED),
        ("Fri Dec 13 10:00:00 CST 2024", precheck.VERDICT_WALLED),
        ("Thu Jun 15 10:02:11 CST 2017", precheck.VERDICT_OPEN_LIVE),
    ])
    def test_gate_matrix(self, string, expected_verdict):
        verdict = precheck.classify_era(string)
        assert verdict.verdict == expected_verdict
        assert verdict.open == (expected_verdict in (
            precheck.VERDICT_OPEN_LIVE, precheck.VERDICT_OPEN_RE))

    def test_boundary_dates_parse_to_the_exact_days(self):
        assert precheck.parse_version_date(LIVE_PROVEN_DATE).isoformat() == "2019-07-01"
        assert precheck.parse_version_date(ERA_B_DATE).isoformat() == "2019-07-31"
        # ctime-style padded day and non-CST zones still parse
        assert precheck.parse_version_date("Mon Jul  1 11:19:33 UTC 2019").isoformat() == "2019-07-01"

    def test_live_proven_band_is_distinguished_from_characterized_band(self):
        live = precheck.classify_era(LIVE_PROVEN_DATE)
        characterized = precheck.classify_era("Tue Jul 2 12:00:00 CST 2019")
        assert live.verdict != characterized.verdict
        assert "live-proven" in "\n".join(live.lines)
        assert "NOT live-proven" in "\n".join(characterized.lines)

    def test_walled_refusal_wording_is_honest(self):
        verdict = precheck.classify_era(ERA_B_DATE)
        text = "\n".join(verdict.lines)
        assert verdict.exit_code == precheck.EXIT_WALLED == 3
        assert "ERA-B-WALLED" in text and "REFUSED" in text
        assert "/etc/bitmain-pub.pem" in text          # the real wall, named
        assert "will not forge or bypass" in text      # no-forgery stance
        # the authorized-media alternative must be pointed at
        assert "SD boot" in text and "dcent-migrate" in text

    def test_unknown_version_refuses_to_guess(self):
        for bad in ("garbage", "", "Mon Jul 1 2019", "Jul 1 11:19:33 CST 2019",
                    "Mon Feb 31 11:19:33 CST 2019"):
            verdict = precheck.classify_era(bad)
            assert verdict.verdict == precheck.VERDICT_UNKNOWN
            assert verdict.exit_code == precheck.EXIT_UNKNOWN == 4
            assert "refusing to gate on an unread date" in "\n".join(verdict.lines)
            assert "do NOT upload" in "\n".join(verdict.lines)

    def test_known_fixtures_self_consistent(self):
        for label, string in precheck.FIXTURES.items():
            verdict = precheck.classify_era(string)
            assert verdict.verdict != precheck.VERDICT_UNKNOWN, label

    def test_cli_exit_codes_and_list(self):
        run = subprocess.run(
            [sys.executable, str(PRECHECK), "--version-string", ERA_B_DATE],
            capture_output=True, text=True, timeout=30)
        assert run.returncode == 3
        assert "ERA-B-WALLED" in run.stdout
        run = subprocess.run(
            [sys.executable, str(PRECHECK), "--list"],
            capture_output=True, text=True, timeout=30)
        assert run.returncode == 0
        assert "ERA-A-OPEN-LIVE-PROVEN" in run.stdout and "ERA-B-WALLED" in run.stdout

    def test_non_loopback_device_needs_the_exact_token(self):
        with pytest.raises(precheck.PrecheckError, match="live-hardware contact"):
            precheck.fetch_version_from_device(
                "http://203.0.113.82/", user="root", password="admin")


# ===========================================================================
# 2. Journey evidence pins (the committed transcripts must say what
#    JOURNEY.md claims)
# ===========================================================================

def _evidence(name: str) -> str:
    path = EVIDENCE / name
    assert path.is_file(), f"missing committed journey evidence: {path}"
    return path.read_text(encoding="utf-8")


class TestJourneyEvidencePins:
    def test_overall_verdict_pass(self):
        verdict = _evidence("evidence-verdict.txt")
        assert "VERDICT: PASS — full era-A journey" in verdict
        for stage in "(a)", "(b)", "(c)", "(d)", "(e)":
            assert stage in verdict
        assert "rc=0" in verdict and "rc=3" in verdict      # precheck both sides
        assert "byte-parity=1" in verdict
        assert "NEG tampered-payload refused=1" in verdict

    def test_stage_b_byte_parity_from_the_real_capsule(self):
        build = _evidence("evidence-b-build.log")
        assert "BYTE-PARITY: PASS (deterministic re-build is byte-identical)" in build
        # the real drop-1 capsule pin (release.txt custody hash)
        assert "aae398f4c36e76df3737185a0493cb83d5854a827bdd577cd4f8ffe272f4180b" in build
        assert "capsule sha256:" in build

    def test_stage_c_acceptance_verdicts(self):
        oracle = _evidence("evidence-c-oracle.txt")
        assert "era-a oracle: ACCEPT" in oracle
        assert "era-b oracle: REJECT" in oracle
        assert "Cannot Find Signature" in oracle
        upload_a = _evidence("evidence-c1-upload-era-a.log")
        assert "ERA-A UPLOAD: ACCEPTED (success page; result contract empty)" in upload_a
        upload_b = _evidence("evidence-c2-upload-era-b.log")
        assert "ERA-B UPLOAD: REFUSED (failure page; no runme.sh.sig wall)" in upload_b

    def test_stage_d_device_evidence(self):
        stage_d = _evidence("evidence-d-stage1-execution.txt")
        assert "STAGE-D VERDICT: PASS" in stage_d
        assert "/tmp/upgrade_result: 0 bytes (silent-success law: expect 0)" in stage_d
        assert "bootslot=1" in stage_d and "atomic" in stage_d
        assert "leftovers: 0 (teardown law: expect 0)" in stage_d
        assert "untouched (all 0xFF)" in stage_d
        for op in ("nandwrite", "nandread", "fw_setenv"):
            assert f"device op: ('{op}'" in stage_d

    def test_stage_e_boot_verification(self):
        boot = _evidence("evidence-e-boot-verification.log")
        assert "VERDICT: POST-INSTALL BOOT VERIFICATION PASS" in boot
        assert "board_target_file: am1-s9" in boot
        assert "manifest_profile: dcentos.sysupgrade-authority/v1" in boot
        assert "daemon_version: dcentrald 0.9.0 (installed binary, qemu-arm)" in boot
        assert "daemon sha256 pin MATCH" in boot
        assert "INDEPENDENT-SLOT-READBACK: MATCH" in boot
        # twin scope is disclosed in the verdict line itself
        assert "kernel/init/firstlight owned by the 2026-10-13 am1-s9 EmulatedJourney" in boot

    def test_negative_leg_verify_or_refuse(self):
        neg = _evidence("evidence-neg-tampered-payload.log")
        assert "page: FAILURE (verify-or-refuse held)" in neg
        assert "stage1 failed with status 67" in neg
        assert "refusing to write slot" in neg
        assert "/dev/mtd7 written bytes: 0" in neg

    def test_device_journals(self):
        journal_a = [json.loads(ln) for ln in
                     _evidence("evidence-device-journal-era-a.jsonl").splitlines() if ln.strip()]
        shims = [op for op in journal_a if op["op"] in ("nandwrite", "nandread", "fw_setenv")]
        assert any(op["op"] == "nandwrite" and op["mtd"] == "/dev/mtd8" for op in shims)
        assert any(op["op"] == "fw_setenv" and op["key"] == "bootslot"
                   and op["value"] == "1" and op["atomic"] == "tmp+rename" for op in shims)
        assert any(op["op"] == "runme-exec" and op["rc"] == 0 for op in journal_a)
        assert any(op.get("name") == "upgrade.cgi" and op.get("result") == "success-page"
                   for op in journal_a)
        journal_b = [json.loads(ln) for ln in
                     _evidence("evidence-device-journal-era-b.jsonl").splitlines() if ln.strip()]
        refused = [op for op in journal_b if op.get("result") == "era-b-refused"]
        assert refused and any("Cannot Find Signature!!!" in r
                               for op in refused for r in op["reasons"])

    def test_install_matrix_row_carries_the_conditional_vector(self):
        tsv = (PROJECT / "docs" / "architecture" / "install_matrix.tsv").read_text()
        header = tsv.splitlines()[0].split("\t")
        mech = header.index("update_mechanism")
        bt = header.index("board_target")
        rows = [ln.split("\t") for ln in tsv.splitlines()[1:] if ln.strip()]
        era_a_rows = [r for r in rows if r[mech] == "zynq_ubi_fw_setenv+stock_web_ui_era_a"]
        assert [r[bt] for r in era_a_rows] == ["am1-s9"], "exactly am1-s9 carries the vector"
        s9 = next(r for r in rows if r[bt] == "am1-s9")
        assert s9[header.index("update_maturity")] == "experimental"
        assert s9[header.index("install_authorization")] == "public_beta"


# ===========================================================================
# 3. Byte-parity law + the twin machinery (fast mini-journey)
# ===========================================================================

STAGE1_TEXT = (
    "#!/bin/sh\n"
    "# synthetic twin-journey stage1 (verify-or-refuse + slot write + env flip)\n"
    "set -eu\n"
    "[ -n \"${DCENT_STOCK_UI_PAYLOAD:-}\" ] || exit 64\n"
    "nandwrite -p -s 0 /dev/mtd8 \"$DCENT_STOCK_UI_PAYLOAD\"\n"
    "fw_setenv bootslot 1\n"
    "exit 0\n"
)


def _synthetic_capsule(directory: Path) -> Path:
    path = directory / "capsule.tar"
    with tarfile.open(path, "w", format=tarfile.GNU_FORMAT) as tar:
        info = tarfile.TarInfo("sysupgrade-am1-s9/MANIFEST.json")
        data = b'{"board_target": "am1-s9", "manifest_profile": "test"}\n'
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    return path


class TestByteParityLaw:
    def test_rebuild_is_byte_identical_and_input_sensitive(self, tmp_path):
        capsule = _synthetic_capsule(tmp_path)
        stage1 = tmp_path / "stage1.sh"
        stage1.write_text(STAGE1_TEXT)
        outs = []
        for n in (1, 2):
            out = tmp_path / f"container-{n}.tar.gz"
            manifest = builder.build_stock_upgrade_image(
                generation="am1-s9-xil-era-a", capsule_path=capsule,
                installer_path=stage1, output_path=out,
                fw_version="9000", package_version="VTWIN.1")
            assert manifest["oracle_era_a"] == "accept"
            assert manifest["oracle_era_b"] == "reject"
            outs.append(out.read_bytes())
        assert outs[0] == outs[1], "deterministic re-build must be byte-identical"
        # a different installer must change the bytes (epoch-pinned, not constant)
        stage1.write_text(STAGE1_TEXT.replace("bootslot 1", "bootslot 2"))
        out3 = tmp_path / "container-3.tar.gz"
        builder.build_stock_upgrade_image(
            generation="am1-s9-xil-era-a", capsule_path=capsule,
            installer_path=stage1, output_path=out3,
            fw_version="9000", package_version="VTWIN.1")
        assert out3.read_bytes() != outs[0]


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _http_digest_get(url: str, user: str, password: str, timeout: float = 10) -> object:
    manager = urllib.request.HTTPPasswordMgrWithDefaultRealm()
    manager.add_password(None, url, user, password)
    opener = urllib.request.build_opener(urllib.request.HTTPDigestAuthHandler(manager))
    return opener.open(url, timeout=timeout)


def _multipart(body_file: Path, field: str = "file") -> tuple[bytes, str]:
    boundary = "dcentEraaJourneyBoundary7351"
    payload = body_file.read_bytes()
    parts = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{field}"; '
        f'filename="{body_file.name}"\r\n'
        f"Content-Type: application/x-tar\r\n\r\n"
    ).encode() + payload + f"\r\n--{boundary}--\r\n".encode()
    return parts, f"multipart/form-data; boundary={boundary}"


def _start_twin(root: Path, journal: Path, port: int, firmware_date: str):
    console = root.parent / f"console-{port}.log"
    proc = subprocess.Popen(
        [sys.executable, str(TWIN), "--http-port", str(port), "--root", str(root),
         "--journal", str(journal), "--firmware-date", firmware_date,
         "--listen-secs", "120"],
        stdout=open(console, "w"), stderr=subprocess.STDOUT)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if console.exists() and "TWIN-READY" in console.read_text():
            return proc, console
        if proc.poll() is not None:
            raise AssertionError(f"twin died at startup:\n{console.read_text()}")
        time.sleep(0.1)
    proc.kill()
    raise AssertionError("twin did not become ready")


@pytest.fixture()
def twin_scratch():
    SCRATCH.mkdir(parents=True, exist_ok=True)
    run = SCRATCH / f"run-{os.getpid()}-{time.monotonic_ns()}"
    run.mkdir()
    yield run
    shutil.rmtree(run, ignore_errors=True)


class TestTwinMachinery:
    def test_era_a_mini_journey_and_era_b_wall(self, twin_scratch):
        capsule = _synthetic_capsule(twin_scratch)
        stage1 = twin_scratch / "stage1.sh"
        stage1.write_text(STAGE1_TEXT)
        container = twin_scratch / "container.tar.gz"
        builder.build_stock_upgrade_image(
            generation="am1-s9-xil-era-a", capsule_path=capsule,
            installer_path=stage1, output_path=container,
            fw_version="9000", package_version="VTWIN.1")

        port = _free_port()
        root = twin_scratch / "twinroot"
        journal = twin_scratch / "journal.jsonl"
        proc, _console = _start_twin(root, journal, port, LIVE_PROVEN_DATE)
        try:
            # get_system_info.cgi serves the date the precheck gates on
            with _http_digest_get(f"http://127.0.0.1:{port}/cgi-bin/get_system_info.cgi",
                                  "root", "admin") as resp:
                info = json.loads(resp.read())
            assert info["system_filesystem_version"] == LIVE_PROVEN_DATE
            assert precheck.classify_era(info["system_filesystem_version"]).open

            # the upload through the emulated era-A handler flow
            body, content_type = _multipart(container)
            request = urllib.request.Request(
                f"http://127.0.0.1:{port}/cgi-bin/upgrade.cgi",
                data=body, headers={"Content-Type": content_type}, method="POST")
            manager = urllib.request.HTTPPasswordMgrWithDefaultRealm()
            manager.add_password(None, f"http://127.0.0.1:{port}/cgi-bin/upgrade.cgi",
                                 "root", "root")
            opener = urllib.request.build_opener(
                urllib.request.HTTPDigestAuthHandler(manager))
            with opener.open(request, timeout=60) as resp:
                page = resp.read().decode()
            assert "Upgrade success" in page

            # device state: silent success, slot write, atomic env flip
            assert (root / "tmp" / "upgrade_result").read_bytes() == b""
            assert (root / "tmp" / "dcent-stock-ui.log").exists()
            assert "bootslot=1" in (root / "dev" / "uboot.env").read_text()
            slot = (root / "dev" / "mtd8").read_bytes()
            assert slot[:capsule.stat().st_size] == capsule.read_bytes()
            assert len(slot.rstrip(b"\xff")) == capsule.stat().st_size
            ops = [json.loads(ln) for ln in journal.read_text().splitlines() if ln.strip()]
            assert any(op["op"] == "runme-exec" and op["rc"] == 0 for op in ops)
            assert any(op["op"] == "nandwrite" and op["mtd"] == "/dev/mtd8" for op in ops)
            assert any(op["op"] == "fw_setenv" and op["key"] == "bootslot" for op in ops)
        finally:
            proc.kill()
            proc.wait(timeout=10)

        # the era-B twin refuses the same bytes (the wall, upload-path side)
        port_b = _free_port()
        root_b = twin_scratch / "twinroot-b"
        journal_b = twin_scratch / "journal-b.jsonl"
        proc_b, _ = _start_twin(root_b, journal_b, port_b, ERA_B_DATE)
        try:
            body, content_type = _multipart(container)
            request = urllib.request.Request(
                f"http://127.0.0.1:{port_b}/cgi-bin/upgrade.cgi",
                data=body, headers={"Content-Type": content_type}, method="POST")
            manager = urllib.request.HTTPPasswordMgrWithDefaultRealm()
            manager.add_password(None, f"http://127.0.0.1:{port_b}/cgi-bin/upgrade.cgi",
                                 "root", "root")
            opener = urllib.request.build_opener(
                urllib.request.HTTPDigestAuthHandler(manager))
            with opener.open(request, timeout=30) as resp:
                page = resp.read().decode()
            assert "Upgrade failed" in page
            ops = [json.loads(ln) for ln in journal_b.read_text().splitlines() if ln.strip()]
            refused = [op for op in ops if op.get("result") == "era-b-refused"]
            assert refused and any("Cannot Find Signature!!!" in r
                                   for op in refused for r in op["reasons"])
            assert len((root_b / "dev" / "mtd8").read_bytes().rstrip(b"\xff")) == 0
        finally:
            proc_b.kill()
            proc_b.wait(timeout=10)

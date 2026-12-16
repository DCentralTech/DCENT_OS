#!/usr/bin/env python3
"""dcent-flash fixture tests — the safety core proven WITHOUT root or block devices.

Covers (wave-15 flash-tool lane):
- the PURE device-eligibility core over golden `lsblk -J` fixtures: the full
  refusal matrix with distinct exit codes (not-found 10 / partition 11 /
  non-removable+loop 12 / mounted 13 / read-only 14 / too-small 15 /
  ambiguous 16) and the ALLOW verdict,
- sidecar parsing (valid / missing / malformed / wrong length),
- the full-image readback verify (ok / mismatch) against regular FILES,
- the confirmation gate (no TTY + no --yes refuses; --yes proceeds),
- `--list-boards` rendering from a small atlas fixture (+ the real repo
  atlas smoke: every atlas row is rendered — single source of truth),
- the argument parser (mutually exclusive / conflicting flags -> exit 2),
- a shellcheck-style smoke: `bash -n` parses; shellcheck runs when present
  (skipped with a stated reason on hosts without it),
- the build_sd_image.sh sidecar emission helper (extracted verbatim from the
  builder: emits a `sha256sum -c`-compatible sidecar, refuses a missing
  image) and the two call-site contracts.

Laws: NO root, NO real block devices, no live hardware contact. Fixture
files only.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parent
PROJECT = SCRIPTS.parent
TOOL = PROJECT / "tools" / "dcent-flash"
BUILDER = SCRIPTS / "build_sd_image.sh"
FIXTURES = SCRIPTS / "fixtures" / "flash_tool"
ATLAS_FIXTURE = FIXTURES / "atlas-fixture.json"
REAL_ATLAS = PROJECT.parent.parent / ""

# The shipped am2 SD image size (XIL2/XIL3 209 MiB geometry law).
AM2_IMAGE_BYTES = 219152384


def bash_source(body: str, *, stdin_file: Path | None = None,
                env: dict | None = None) -> subprocess.CompletedProcess:
    """Run `body` in bash after sourcing the tool (functions only, no main)."""
    command = f'set -euo pipefail; source "{TOOL}"; {body}'
    stdin = open(stdin_file, "rb") if stdin_file else subprocess.DEVNULL
    try:
        return subprocess.run(
            ["bash", "-c", command], stdin=stdin, capture_output=True, text=True,
            timeout=60, env={**os.environ, **(env or {})},
        )
    finally:
        if stdin_file:
            stdin.close()


def eligibility(fixture: Path, device: str, image_bytes: int, allow_loop: str = "0"):
    return bash_source(
        f'dcent_flash_device_eligibility "{device}" "{image_bytes}" "{allow_loop}"',
        stdin_file=fixture,
    )


class TestSyntaxSmoke:
    def test_bash_n_parses(self):
        result = subprocess.run(["bash", "-n", str(TOOL)], capture_output=True, text=True)
        assert result.returncode == 0, result.stderr

    def test_shellcheck_clean_or_skipped(self):
        if shutil.which("shellcheck") is None:
            pytest.skip("shellcheck not installed on this host (bash -n covers the parse gate)")
        result = subprocess.run(
            ["shellcheck", "-S", "warning", str(TOOL)], capture_output=True, text=True
        )
        assert result.returncode == 0, result.stdout + result.stderr

    def test_executable_bit_set(self):
        assert os.access(TOOL, os.X_OK), "dcent-flash must be committed 100755"

    def test_help_exits_zero_and_names_every_flag(self):
        result = subprocess.run([str(TOOL), "--help"], capture_output=True, text=True)
        assert result.returncode == 0
        for flag in ("--list-boards", "--image", "--device", "--check-device",
                     "--yes", "--no-verify", "--allow-loop", "--board"):
            assert flag in result.stdout

    def test_help_carries_fund_link(self):
        """Hard rule: every DCENT_ open-source tool shows the fund affordance."""
        result = subprocess.run([str(TOOL), "--help"], capture_output=True, text=True)
        assert "https://d-central.tech/fund/" in result.stdout


class TestEligibilityMatrix:
    """The pure safety core: allow/refuse + DISTINCT exit code per refusal."""

    CASES = [
        # fixture, device, image_bytes, allow_loop, expected_rc
        ("removable-ok.json", "/dev/sdb", AM2_IMAGE_BYTES, "0", 0),
        ("removable-ok.json", "/dev/sdb1", AM2_IMAGE_BYTES, "0", 11),
        ("removable-ok.json", "/dev/sda", AM2_IMAGE_BYTES, "0", 12),
        ("removable-ok.json", "/dev/sdz", AM2_IMAGE_BYTES, "0", 10),
        ("non-removable.json", "/dev/nvme0n1", AM2_IMAGE_BYTES, "0", 12),
        ("mounted.json", "/dev/sdb", AM2_IMAGE_BYTES, "0", 13),
        ("ro.json", "/dev/sdb", AM2_IMAGE_BYTES, "0", 14),
        ("too-small.json", "/dev/sdb", AM2_IMAGE_BYTES, "0", 15),
        ("too-small.json", "/dev/sdb", 134217728, "0", 0),
        ("partition-target.json", "/dev/mmcblk0p1", AM2_IMAGE_BYTES, "0", 11),
        ("partition-target.json", "/dev/mmcblk0", AM2_IMAGE_BYTES, "0", 0),
        ("loop-dev.json", "/dev/loop0", AM2_IMAGE_BYTES, "0", 12),
        ("loop-dev.json", "/dev/loop0", AM2_IMAGE_BYTES, "1", 0),
        ("ambiguous.json", "/dev/sdb", AM2_IMAGE_BYTES, "0", 16),
        ("missing.json", "/dev/sdb", AM2_IMAGE_BYTES, "0", 10),
    ]

    @pytest.mark.parametrize("fixture,device,image_bytes,allow_loop,expected", CASES)
    def test_case(self, fixture, device, image_bytes, allow_loop, expected):
        result = eligibility(FIXTURES / fixture, device, image_bytes, allow_loop)
        assert result.returncode == expected, (
            f"{fixture} {device} allow_loop={allow_loop}: rc={result.returncode} "
            f"want {expected}\nstdout: {result.stdout}\nstderr: {result.stderr}"
        )

    def test_allow_verdict_is_machine_parseable(self):
        result = eligibility(FIXTURES / "removable-ok.json", "/dev/sdb", AM2_IMAGE_BYTES)
        fields = result.stdout.strip().split("|")
        assert fields[0] == "ALLOW"
        assert fields[1] == "sdb"
        assert fields[2] == str(8053063680)  # 7.5G human size -> bytes
        assert fields[3] == "SanDisk Ultra"

    def test_refusal_messages_are_distinct_and_plain_language(self):
        expectations = {
            "/dev/sdb1": "PARTITION",
            "/dev/sda": "NOT a removable",
            "/dev/sdz": "not found",
        }
        for device, needle in expectations.items():
            result = eligibility(FIXTURES / "removable-ok.json", device, AM2_IMAGE_BYTES)
            assert needle in result.stderr, f"{device}: {result.stderr}"

    def test_loop_refusal_names_the_escape_hatch(self):
        result = eligibility(FIXTURES / "loop-dev.json", "/dev/loop0", AM2_IMAGE_BYTES)
        assert "--allow-loop" in result.stderr

    def test_mounted_refusal_names_the_mount_and_the_fix(self):
        result = eligibility(FIXTURES / "mounted.json", "/dev/sdb", AM2_IMAGE_BYTES)
        assert "sdb1:/media/operator/SD" in result.stderr
        assert "umount" in result.stderr

    def test_garbage_json_refuses_not_crashes(self):
        garbage = Path("/tmp/dcent-flash-garbage.json")
        garbage.write_text("this is not json", encoding="utf-8")
        try:
            result = eligibility(garbage, "/dev/sdb", AM2_IMAGE_BYTES)
        finally:
            garbage.unlink(missing_ok=True)
        assert result.returncode == 1  # EC_INTERNAL: decode failure is a refusal, not a crash

    def test_check_device_cli_uses_real_lsblk_and_refuses_missing(self):
        """Real-lsblk smoke (no block device touched): a nonexistent target is 10."""
        result = subprocess.run(
            [str(TOOL), "--check-device", "--image", str(TOOL), "--device",
             "/dev/dcent-flash-does-not-exist"],
            capture_output=True, text=True, env={**os.environ},
        )
        assert result.returncode == 10


class TestSidecarParsing:
    def _image_with_sidecar(self, tmp_path: Path, content: bytes, sidecar_text: str | None):
        image = tmp_path / "dcentos-am2-sd.img"
        image.write_bytes(content)
        if sidecar_text is not None:
            (tmp_path / "dcentos-am2-sd.img.sha256").write_text(sidecar_text, encoding="utf-8")
        return image

    def test_valid_sidecar_loads(self, tmp_path):
        payload = os.urandom(65536)
        digest = hashlib.sha256(payload).hexdigest()
        image = self._image_with_sidecar(
            tmp_path, payload, f"{digest}  dcentos-am2-sd.img\n"
        )
        result = bash_source(f'flash_load_sidecar_hash "{image}"')
        assert result.returncode == 0
        assert result.stdout.strip() == digest

    def test_missing_sidecar_refuses_20(self, tmp_path):
        image = self._image_with_sidecar(tmp_path, b"x", None)
        result = bash_source(f'flash_load_sidecar_hash "{image}"')
        assert result.returncode == 20
        assert "--no-verify" in result.stderr  # the escape is named in the message

    def test_malformed_sidecar_refuses_20(self, tmp_path):
        image = self._image_with_sidecar(tmp_path, b"x", "not-a-hash  img\n")
        result = bash_source(f'flash_load_sidecar_hash "{image}"')
        assert result.returncode == 20

    def test_short_digest_sidecar_refuses_20(self, tmp_path):
        image = self._image_with_sidecar(tmp_path, b"x", "deadbeef  img\n")
        result = bash_source(f'flash_load_sidecar_hash "{image}"')
        assert result.returncode == 20

    def test_sidecar_is_sha256sum_c_compatible(self, tmp_path):
        payload = os.urandom(32768)
        image = self._image_with_sidecar(tmp_path, payload, None)
        subprocess.run(
            ["sha256sum", str(image)], check=True, capture_output=True,
        ).stdout  # (the builder emits via sha256sum; emulate to prove compat)
        sidecar = tmp_path / (image.name + ".sha256")
        digest = hashlib.sha256(payload).hexdigest()
        sidecar.write_text(f"{digest}  {image.name}\n", encoding="utf-8")
        check = subprocess.run(
            ["sha256sum", "-c", str(sidecar)], cwd=tmp_path, capture_output=True, text=True
        )
        assert check.returncode == 0, check.stderr


class TestReadbackVerify:
    def test_readback_ok(self, tmp_path):
        payload = os.urandom(1048576)
        image = tmp_path / "card.img"
        image.write_bytes(payload)
        digest = hashlib.sha256(payload).hexdigest()
        result = bash_source(
            f'flash_verify_readback "{image}" 1048576 "{digest}"'
        )
        assert result.returncode == 0

    def test_readback_mismatch_refuses_21(self, tmp_path):
        payload = os.urandom(1048576)
        image = tmp_path / "card.img"
        image.write_bytes(payload)
        wrong = "0" * 64
        result = bash_source(
            f'flash_verify_readback "{image}" 1048576 "{wrong}"'
        )
        assert result.returncode == 21
        assert "MISMATCH" in result.stderr

    def test_readback_truncated_source_is_a_mismatch_not_a_pass(self, tmp_path):
        """A source shorter than the image length must never verify (fail-loud)."""
        payload = os.urandom(65536)
        image = tmp_path / "short.img"
        image.write_bytes(payload)
        digest_of_longer = hashlib.sha256(payload + b"\x00" * 65536).hexdigest()
        result = bash_source(
            f'flash_verify_readback "{image}" 131072 "{digest_of_longer}"'
        )
        assert result.returncode == 21

    def test_readback_exact_length_only(self, tmp_path):
        """Trailing bytes on the device beyond the image must not change the verdict."""
        payload = os.urandom(65536)
        device = tmp_path / "padded.img"
        device.write_bytes(payload + b"\xff" * 4096)  # extra junk after the image
        digest = hashlib.sha256(payload).hexdigest()
        result = bash_source(
            f'flash_verify_readback "{device}" 65536 "{digest}"'
        )
        assert result.returncode == 0


class TestConfirmationGate:
    def test_no_tty_no_yes_refuses_3(self):
        result = bash_source("flash_confirm_proceed 0")
        assert result.returncode == 3
        assert "--yes" in result.stderr

    def test_yes_flag_proceeds(self):
        result = bash_source("flash_confirm_proceed 1")
        assert result.returncode == 0


class TestListBoards:
    def _run(self, atlas: Path):
        env = {**os.environ, "DCENT_FLASH_ATLAS": str(atlas)}
        return subprocess.run(
            [str(TOOL), "--list-boards"], capture_output=True, text=True, env=env
        )

    def test_fixture_atlas_renders_every_class_with_sd_column(self):
        result = self._run(ATLAS_FIXTURE)
        assert result.returncode == 0, result.stderr
        atlas = json.loads(ATLAS_FIXTURE.read_text(encoding="utf-8"))
        for board in atlas["boards"]:
            assert board["board_id"] in result.stdout
        assert "test-zynq-jumper" in result.stdout and "jumper" in result.stdout
        assert "test-nosd" in result.stdout and "NO" in result.stdout
        # vendor-sdc-burn rows must be identifiable as the vendor channel
        assert "vendor-sdc-burn" in result.stdout
        assert "vendor channel" in result.stdout

    def test_real_atlas_renders_every_row(self):
        """Single source of truth: every board in the shipped atlas is listed."""
        if not REAL_ATLAS.is_file():
            pytest.skip("repo atlas not present in this checkout")
        atlas = json.loads(REAL_ATLAS.read_text(encoding="utf-8"))
        result = self._run(REAL_ATLAS)
        assert result.returncode == 0, result.stderr
        for board in atlas["boards"]:
            assert board["board_id"] in result.stdout

    def test_missing_atlas_fails_loud(self, tmp_path):
        result = self._run(tmp_path / "nope.json")
        assert result.returncode == 1
        assert "atlas" in result.stderr

    def test_no_board_data_duplicated_in_tool(self):
        """The tool must not carry its own board table — only atlas paths."""
        text = TOOL.read_text(encoding="utf-8")
        for board_id in ("xilinx-zynq-7010-am1", "amlogic-bhb68-s21", "ti-am335x-bbctrl"):
            assert board_id not in text, f"board data leaked into the tool: {board_id}"


class TestBoardResolution:
    def _run(self, args: list[str], atlas: Path = ATLAS_FIXTURE):
        env = {**os.environ, "DCENT_FLASH_ATLAS": str(atlas)}
        return subprocess.run(
            [str(TOOL), *args], capture_output=True, text=True, env=env
        )

    def test_unknown_board_refuses_2_with_guidance(self):
        result = self._run(["--image", str(TOOL), "--device", "/dev/sdz",
                            "--board", "not-a-board"])
        assert result.returncode == 2
        assert "--list-boards" in result.stderr

    def test_known_sku_resolves_then_fails_on_missing_device(self):
        """Board resolution must PASS (sku served by the fixture atlas) before
        the eligibility refusal fires — proves the two stages are ordered."""
        result = self._run(["--image", str(TOOL), "--device", "/dev/sdz",
                            "--board", "am1-s9"])
        assert result.returncode == 10  # not 2: the board resolved fine

    def test_post_flash_steps_render_from_fixture_atlas(self):
        result = bash_source(
            "flash_print_next_steps dcentos-sd.img test-zynq-jumper",
            env={"DCENT_FLASH_ATLAS": str(ATLAS_FIXTURE)},
        )
        assert result.returncode == 0
        assert "JUMPER" in result.stdout
        assert "JP4" in result.stdout
        assert "INSTALL-GUIDE.md" in result.stdout

    def test_post_flash_steps_flag_vendor_channel(self):
        result = bash_source(
            "flash_print_next_steps img.img test-aml-vendor",
            env={"DCENT_FLASH_ATLAS": str(ATLAS_FIXTURE)},
        )
        assert result.returncode == 0
        assert "vendor" in result.stdout.lower()

    def test_post_flash_steps_generic_when_uninferable(self):
        result = bash_source("flash_print_next_steps mystery.img ''")
        assert result.returncode == 0
        assert "--board" in result.stdout


class TestArgumentParser:
    def _run(self, *args):
        return subprocess.run([str(TOOL), *args], capture_output=True, text=True)

    def test_list_boards_conflicts_with_image(self):
        assert self._run("--list-boards", "--image", str(TOOL)).returncode == 2

    def test_list_boards_conflicts_with_device(self):
        assert self._run("--list-boards", "--device", "/dev/sdb").returncode == 2

    def test_image_without_device(self):
        assert self._run("--image", str(TOOL)).returncode == 2

    def test_device_without_image(self):
        assert self._run("--device", "/dev/sdb").returncode == 2

    def test_unknown_flag(self):
        assert self._run("--bogus").returncode == 2

    def test_no_arguments(self):
        assert self._run().returncode == 2

    def test_check_device_conflicts_with_yes(self):
        assert self._run("--check-device", "--image", str(TOOL),
                         "--device", "/dev/sdb", "--yes").returncode == 2

    def test_check_device_conflicts_with_no_verify(self):
        assert self._run("--check-device", "--image", str(TOOL),
                         "--device", "/dev/sdb", "--no-verify").returncode == 2

    def test_missing_option_argument(self):
        assert self._run("--image").returncode == 2

    def test_unreadable_image_refuses_2(self):
        assert self._run("--image", "/nonexistent/image.img",
                         "--device", "/dev/sdb").returncode == 2


class TestBuilderSidecarEmission:
    """build_sd_image.sh emits <image>.sha256 after each successful build."""

    def _extract_helper(self) -> str:
        text = BUILDER.read_text(encoding="utf-8")
        start = text.index("emit_sha256_sidecar() {")
        end = text.index("\n}\n", start) + 3
        return text[start:end]

    def _run_helper(self, tmp_path: Path, image: Path | None):
        helpers = (
            "info() { echo \"[INFO] $*\"; }\n"
            "error() { echo \"[ERROR] $*\" >&2; exit 1; }\n"
        )
        target = str(image) if image else str(tmp_path / "nope.img")
        script = f'{helpers}{self._extract_helper()}emit_sha256_sidecar "{target}"\n'
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True)

    def test_emits_sha256sum_c_compatible_sidecar(self, tmp_path):
        payload = os.urandom(131072)
        image = tmp_path / "dcentos-sd.img"
        image.write_bytes(payload)
        result = self._run_helper(tmp_path, image)
        assert result.returncode == 0, result.stderr
        sidecar = tmp_path / "dcentos-sd.img.sha256"
        assert sidecar.is_file()
        expected = hashlib.sha256(payload).hexdigest()
        assert sidecar.read_text(encoding="utf-8").split()[0] == expected
        check = subprocess.run(
            ["sha256sum", "-c", sidecar.name], cwd=tmp_path, capture_output=True, text=True
        )
        assert check.returncode == 0, check.stderr

    def test_missing_image_fails_loud(self, tmp_path):
        result = self._run_helper(tmp_path, None)
        assert result.returncode == 1
        assert "not found" in result.stderr

    def test_builder_carries_both_call_sites(self):
        text = BUILDER.read_text(encoding="utf-8")
        assert 'emit_sha256_sidecar "$AM2_IMG"' in text, "am2 route lost the sidecar emission"
        assert 'emit_sha256_sidecar "$SD_OUTPUT_DIR/dcentos-sd.img"' in text, (
            "am1 route lost the sidecar emission"
        )

    def test_builder_sidecar_sits_after_sign_admission(self):
        """The sidecar is emitted only after the sign admission gates (contract:
        a failed sign must not leave a 'successful build' sidecar behind)."""
        text = BUILDER.read_text(encoding="utf-8")
        am2_sign = text.index("--allow-unsigned-lab || error \"unsigned-lab SD .img admission failed\"")
        am2_sidecar = text.index('emit_sha256_sidecar "$AM2_IMG"')
        assert am2_sign < am2_sidecar
        am1_sign = text.rindex("--allow-unsigned-lab \\")
        am1_sidecar = text.rindex('emit_sha256_sidecar "$SD_OUTPUT_DIR/dcentos-sd.img"')
        assert am1_sign < am1_sidecar

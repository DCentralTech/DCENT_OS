"""AML install-twin machinery tests (lane aml-twin-guest, 2026-10-15).

Certifies the NON-QEMU parts of the Amlogic-class install twin — the pieces
pytest can own without a running emulator (the journey evidence itself is the
committed console logs under , produced
by aml_session.py on qemu-system-aarch64 -M virt):

  1. the twin phram MTD map in aml_session.PHRAM synthesizes EXACTLY the
     six-entry .78 /proc/mtd map that the REAL repo guard
     (scripts/lib/am3_geometry.sh dcent_am3_require_exact_s19k_mtd_map_file)
     admits — the guard is executed, not re-implemented;
  2. the twin mtd5 local offsets used by the installer/driver equal the real
     geometry constants (rootfs window 0x05100000/0x02800000, flag 0x04D00000)
     — parsed from the repo library, not duplicated;
  3. twin_install_aml.sh is POSIX-sh clean, sources the REAL geometry library,
     runs the REAL guard, enforces one-run-per-boot, and emits its stage
     markers in the journey order;
  4. the medium builder carries the capsule members byte-identically and the
     real geometry library unmodified (integration — skipped unless the lane
     scratch medium exists);
  5. the installed-state image builder never writes outside mtd5 (unit law of
     the builder embedded in run_aml_journey.sh, re-implemented here against
     the same constants).

Oracle-fixture policy: every constant is derived from the in-tree sources
(am3_geometry.sh, aml_session.py) or labeled [DCENT-in-tree].

License: GPL-3.0 (DCENT_OS emu-twin).
Fund: https://d-central.tech/fund/
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

EMU = Path(__file__).resolve().parents[1]
QEMU = EMU / "qemu"
AML = QEMU / "aml"
REPO_ROOT = EMU.parents[2]
GEOM = REPO_ROOT / "projects" / "dcentos" / "scripts" / "lib" / "am3_geometry.sh"

sys.path.insert(0, str(AML))
import aml_session  # noqa: E402


def _sh(library: Path, snippet: str) -> str:
    """Run a POSIX snippet with the REAL am3_geometry.sh sourced (dash)."""
    out = subprocess.run(
        ["/bin/sh", "-c", f". {library}; {snippet}"],
        capture_output=True, text=True, check=True,
    )
    return out.stdout.strip()


# ── 1. twin phram map == the real guard's exact six-entry map ───────────────

def test_twin_phram_map_passes_the_real_exact_map_guard():
    lines = ["dev:    size   erasesize  name"]
    for i, (name, addr, size) in enumerate(aml_session.PHRAM):
        assert size % aml_session.ES == 0
        lines.append(f"mtd{i}: {size:08x} {aml_session.ES:08x} {name}")
    with tempfile.NamedTemporaryFile("w", suffix=".mtd", delete=False) as f:
        f.write("\n".join(lines) + "\n")
        path = f.name
    try:
        rc = subprocess.run(
            ["/bin/sh", "-c",
             f'. {GEOM}; dcent_am3_require_exact_s19k_mtd_map_file "{path}"'
             f' && echo GUARD-PASS || echo GUARD-FAIL'],
            capture_output=True, text=True, check=True,
        )
        assert "GUARD-PASS" in rc.stdout, rc.stdout + rc.stderr
    finally:
        os.unlink(path)


def test_twin_phram_layout_fits_the_reserved_ram_carveout():
    carve_base, carve_end = 0x70000000, 0x80000000
    cursor = carve_base
    for name, addr, size in aml_session.PHRAM:
        assert addr == cursor, f"{name} breaks the contiguous carveout"
        cursor += size
    assert cursor <= carve_end, "phram set exceeds the mem=768M carveout"
    # mtd5 base must be exactly what the real arithmetic derives from the map.
    map_lines = [
        "dev:    size   erasesize  name",
        *[
            f"mtd{i}: {s:08x} {aml_session.ES:08x} {n}"
            for i, (n, a, s) in enumerate(aml_session.PHRAM)
        ],
    ]
    with tempfile.NamedTemporaryFile("w", suffix=".mtd", delete=False) as f:
        f.write("\n".join(map_lines) + "\n")
        mpath = f.name
    try:
        derived = _sh(GEOM, f'dcent_am3_mtd5_base_from_proc_mtd "{mpath}"')
    finally:
        os.unlink(mpath)
    assert derived.lower() == "0x06700000", derived


# ── 2. twin offsets == real geometry constants ──────────────────────────────

def test_twin_mtd5_local_offsets_equal_the_real_geometry_constants():
    assert aml_session.MTD5_BASE == dict(
        (n, a) for n, a, s in aml_session.PHRAM
    )["system"]
    rootfs_off = _sh(GEOM, 'printf "0x%08X" $((DCENT_AM3_ROOTFS_OFFSET_HEX))')
    window = _sh(GEOM, 'printf "0x%08X" $((DCENT_AM3_ROOTFS_WINDOW_HEX))')
    flag = _sh(GEOM, 'printf "0x%08X" $((DCENT_AM3_RECOVERY_FLAG_OFFSET_HEX))')
    assert aml_session.ROOTFS_LOCAL == int(rootfs_off, 16)
    assert int(window, 16) == 0x02800000
    assert aml_session.FLAG_LOCAL == int(flag, 16)
    # [DCENT-in-tree] eraseblock law: 320 EB x 131072 = the window.
    erases = _sh(GEOM, 'echo $DCENT_AM3_ROOTFS_ERASE_COUNT')
    ebsize = _sh(GEOM, 'echo $DCENT_AM3_ROOTFS_ERASESIZE_EXPECTED')
    assert int(erases) * int(ebsize) == 0x02800000


def test_installed_state_layout_stays_inside_mtd5():
    mtd5_size = dict((n, s) for n, a, s in aml_session.PHRAM)["system"]
    window_end = aml_session.ROOTFS_LOCAL + 0x02800000
    assert window_end <= mtd5_size
    assert aml_session.FLAG_LOCAL + aml_session.ES <= mtd5_size
    assert aml_session.FLAG_LOCAL % aml_session.ES == 0, "flag EB alignment"


# ── 3. the in-guest installer ───────────────────────────────────────────────

INSTALLER = (AML / "twin_install_aml.sh").read_text()


def test_installer_is_posix_sh_clean():
    subprocess.run(
        ["/bin/sh", "-n", str(AML / "twin_install_aml.sh")], check=True,
        capture_output=True,
    )


def test_installer_sources_the_real_geometry_and_runs_the_real_guard():
    assert 'am3_geometry.sh' in INSTALLER
    assert "dcent_am3_require_exact_s19k_mtd_map_file" in INSTALLER
    assert "dcent_am3_geometry_init" in INSTALLER


def test_installer_enforces_one_run_per_boot():
    assert '.twin-install.lock' in INSTALLER
    assert "install already ran this boot" in INSTALLER


def test_installer_stage_marker_order():
    order = [
        "TWIN-STAGE-INSTALLER-RUNS: begin",
        "TWIN-STAGE-VERIFY: begin",
        "TWIN-STAGE-WRITE: begin",
        "TWIN-STAGE-COMMIT: begin",
        "TWIN-STAGE-INSTALL-RESULT: PASS",
    ]
    pos = [INSTALLER.index(m) for m in order]
    assert pos == sorted(pos), "stage markers out of journey order"


def test_installer_uses_real_mtd_tools_not_dd():
    for tool in ("flash_erase", "nandwrite", "nanddump"):
        assert tool in INSTALLER
    # The window write must go through the real tools (no dd fallback).
    assert not re.search(r"dd\s+if=\S*root\s+of=/dev/mtd", INSTALLER)


# ── 4. medium builder (integration; skipped without lane scratch) ───────────

def _medium(leg: str):
    img = QEMU / "scratch-aml" / leg / f"medium-{leg}.img"
    return img if img.exists() else None


def test_medium_carries_capsule_members_and_real_geometry_library():
    img = _medium("s19k")
    if img is None:
        import pytest
        pytest.skip("lane scratch medium absent (run make_medium_aml.sh)")
    listing = subprocess.run(
        ["mdir", "-i", str(img), "::/payload/"], capture_output=True, text=True, check=True
    ).stdout
    # mdir renders some long names in mangled 8.3 form with a space
    # (MANIFEST.json -> "MANIFE~1 JSO"); match both spellings per member.
    spellings = {
        "kernel": ("kernel",),
        "root": ("root",),
        "MANIFEST.json": ("MANIFEST.json", "MANIFE~1"),
        "MANIFEST.sig": ("MANIFEST.sig", "MANIFEST sig"),
        "METADATA": ("METADATA",),
        "SHA256SUMS": ("SHA256SUMS", "SHA256~1"),
        "release_ed25519.pub": ("release_ed25519.pub", "RELEAS~1"),
    }
    for member, forms in spellings.items():
        assert any(f in listing for f in forms), \
            f"medium missing capsule member {member}"
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "am3_geometry.sh"
        subprocess.run(
            ["mcopy", "-i", str(img), "::/lib/am3_geometry.sh", str(out)],
            check=True, capture_output=True,
        )
        assert out.read_bytes() == GEOM.read_bytes(), \
            "medium geometry library drifted from the repo file"


# ── 5. driver phram cmdline ─────────────────────────────────────────────────

def test_phram_cmdline_names_sizes_and_erasesize():
    cmd = aml_session.phram_cmdline()
    # ONE param, semicolon-separated (5.4 built-in keeps only the last
    # phram.phram= token; the twin kernel patch splits on ';').
    assert cmd.count("phram.phram=") == 1
    specs = cmd.split("=", 1)[1].split(";")
    assert len(specs) == len(aml_session.PHRAM)
    for (name, addr, size), spec in zip(aml_session.PHRAM, specs):
        # 5 fields: name,addr,size,erasesize,writesize — the 5th
        # (writesize/writebufsize 0x1000, the real Amlogic NAND page) was
        # added by the wave-14 aml-journey-full lane: UBI refuses to attach
        # an MTD whose writebufsize is below the min. I/O unit (live-proven
        # "bad write buffer size 0 for 4096 min. I/O unit"), and byte-wise
        # writesize-1 nandwrite/nanddump blows every stage budget.
        assert spec == (
            f"{name},0x{addr:08X},0x{size:08X},"
            f"0x{aml_session.ES:08X},0x{aml_session.WS:08X}"
        )


# ── 6. journey evidence (wave-14 lane aml-journey-full, 2026-10-15) ─────────
#
# The committed console transcripts under
# ARE the journey evidence (raw console bytes; the s9-journey test pattern).
# These tests pin the load-bearing verdict lines so the banked rows in
# dcentrald-common/src/install_evidence.rs cannot silently outlive their
# artifacts' content (the artifact-existence gate checks paths; these check
# the verdicts inside them).

EVID = REPO_ROOT / "docs" / "dev" / "2026-10-15-aml-install-twin"


def _evidence(name: str) -> str:
    path = EVID / name
    assert path.exists(), f"journey evidence {name} is missing"
    return path.read_text(errors="replace")


def test_s19k_install_transaction_passes_with_real_data_mount():
    log = _evidence("evidence-s19k-install.log")
    assert "TWIN-STAGE-INSTALL-RESULT: PASS (verify+write+commit on twin mtd5)"
    assert "TWIN-STAGE-INSTALL-RESULT: PASS (verify+write+commit on twin mtd5)" in log
    # readback custody: the sha printed for readback equals the payload sha
    # (84089f03…, the am3-s19k capsule root).
    assert "readback sha256=84089f032b0d446080f20c2286d89f1f5a107c368462ef656df86b3670001a99" in log
    assert "(payload  84089f032b0d446080f20c2286d89f1f5a107c368462ef656df86b3670001a99)" in log
    # the REAL fail-closed /data owner helper: pristine D1 refusal recorded
    # FIRST, then the VERIFIED real mount (stat shim disclosed in the doc).
    assert "BLOCKED: release-image marker is not single-link" in log
    assert "S19k persistent data: VERIFIED mtd4 -> ubi0_0 -> /data (rw,nosuid,nodev,noexec)" in log
    # the WAL companion landed on the REAL persistent ubifs (not the RAM dir)
    assert "firstboot WAL companion staged at /data/.firstboot-pending" in log


def test_s19k_installed_boot_carries_wal_and_refuses_daemon_admission():
    log = _evidence("evidence-s19k-installed.log")
    # WAL companion survived the twin reboot into the installed state
    assert "WAL-ACROSS-REBOOT-RC=0" in log
    # the real rcS bringup on the installed image: /data mounted inside rcS,
    # S37's electrical baseline refused on virt, S82 blocks admission
    assert "Starting s19k-persistent-data: OK (exact mtd4/UBI overlay mounted at /data)" in log
    assert "[FAIL] S37board_setup: GPIO437 did not appear after export" in log
    assert "[FAIL] S37board_setup: safe baseline incomplete; dcentrald admission must remain blocked" in log
    assert "[FAIL] Amlogic boot-safe receipt/revalidation is unavailable" in log
    # census-park probe: the daemon itself runs API-only, no crash loop
    assert "Serial mining startup gated by config; starting API/dashboard only and skipping hardware init" in log
    # the S99 WAL replay names the boot-ROM twin boundary verbatim
    assert "[WAL] /data/.firstboot-pending present - replaying firstboot=0 commit" in log
    assert "U-Boot did not write 0x02; refuse OTA-08" in log


def test_s19k_persisted_boot_sees_wal_after_two_reboots():
    log = _evidence("evidence-s19k-persisted.log")
    assert "PERSIST-BOOT-B-RC=0" in log
    assert "S19k persistent data: VERIFIED mtd4 -> ubi0_0 -> /data (rw,nosuid,nodev,noexec)" in log
    assert "S99-REPLAY-B-RC=0" in log  # idempotent replay attempt


def test_s21_install_transaction_passes():
    log = _evidence("evidence-s21-install.log")
    assert "TWIN-STAGE-INSTALL-RESULT: PASS (verify+write+commit on twin mtd5)" in log
    assert "readback sha256=0a1f613f728a785e6135132d5ea60478d5419629ecb95608448eeb6b2fb10b1f" in log
    assert "MANIFEST board_target=am3-s21 live board_target=am3-s21" in log


def test_s21_installed_boot_refuses_daemon_admission_and_parks():
    log = _evidence("evidence-s21-installed.log")
    assert "[FAIL] S37board_setup: GPIO437 did not appear after export" in log
    assert "[FAIL] Amlogic boot-safe receipt/revalidation is unavailable" in log
    # census-park class, s21 wording: the daemon reaches cold-activation
    # initial idle (API-only guidance, no hardware init, no crash loop)
    assert "Initial idle: save a pool and enable mining to start from the dashboard" in log


def test_capsule_kernel_members_are_silent_on_virt():
    # The honest refusal: the Amlogic 4.9.113 capsule kernels emit ZERO
    # console bytes on -M virt (no platform/console support) — the empty
    # transcript plus the driver log IS the attempt evidence.
    for leg in ("s19k", "s21"):
        attempt = EVID / f"evidence-{leg}-capsule-kernel-attempt.log"
        assert attempt.exists(), f"{leg} capsule-kernel attempt transcript missing"
        assert attempt.read_bytes() == b"", f"{leg} attempt transcript must be empty"
        driver = _evidence(f"evidence-{leg}-capsule-kernel-driver.txt")
        assert "boot-complete: False" in driver


def test_host_guards_pass_on_both_legs():
    for leg in ("s19k", "s21"):
        guards = _evidence(f"evidence-{leg}-host-guards.txt")
        assert "GUARD exact-six-map: PASS" in guards
        assert "GUARD flag-EB-exclusive: PASS" in guards
        assert "GUARD mtd5-covers-recovery: PASS" in guards

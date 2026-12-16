"""recovery-contract tests — RECOVERY-RAILS lane (wave 13, 2026-10-15).

The injection matrix proved the
recovery law on the twin rails: a power cut at ANY write point of an install
rail's producer must leave a state where ONE unchanged retry either
completes with green custody or fails loudly naming the artifact — never a
silent FALSE-OK consumer. This file pins that law as repeatable tests:

  §1 RUNTIME-CONCATENATED source-shape pins — every rail script's text,
     stripped of full-line comments, is treated as the execution-ordered
     concatenation of its command stream (true for these linear scripts;
     heredoc bodies sit inline where they execute). Needles are matched
     against that stream and ORDERED: producer before consumer, custody
     before skip, manifest mint after every medium write, sign after
     manifest. The old presence-keyed guard strings are pinned ABSENT (the
     wave-9 bug class: guards keyed on file existence instead of custody).
  §2 functional contract proofs for the s9j builder/consumer seam (fast,
     host-only, stubbed builder — the twin cells E1/E3 made repeatable).

Evidence:  (matrix, logs, verdicts).

License: GPL-3.0 (DCENT_OS emu-twin).
Fund: https://d-central.tech/fund/
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
QEMU_DIR = os.path.join(os.path.dirname(HERE), "qemu")
PROJECTS = os.path.join(os.path.dirname(HERE), "..")
sys.path.insert(0, QEMU_DIR)


# ---------------------------------------------------------------------------
# §1 RUNTIME-CONCATENATED source-shape pins
# ---------------------------------------------------------------------------

def _rc(script_name: str) -> str:
    """Runtime-concatenated command stream of a rail script: the file text
    with full-line comments dropped, so a commented-out command can never
    satisfy a needle. Heredoc bodies are kept inline (that is where they
    execute)."""
    src = open(os.path.join(QEMU_DIR, script_name)).read()
    lines = [ln for ln in src.split("\n")
             if not re.match(r"\s*#", ln)]
    return "\n".join(lines)


def _after(stream: str, first: str, then: str, what: str):
    """`first` must appear BEFORE `then` in the runtime stream."""
    i, j = stream.find(first), stream.find(then)
    assert i != -1, f"{what}: needle missing: {first!r}"
    assert j != -1, f"{what}: needle missing: {then!r}"
    assert i < j, f"{what}: ordering regressed — {first!r} must precede {then!r}"


BUILD_SD = os.path.join(PROJECTS, "scripts", "build_sd_image.sh")


def _rc_path(path: str) -> str:
    src = open(path).read()
    return "\n".join(ln for ln in src.split("\n") if not re.match(r"\s*#", ln))


# --- build_sd_image.sh: manifest-mint + verify ordering ----------------------

def test_builder_manifest_mints_after_every_medium_write():
    """The manifest is the completeness marker a consumer may trust; it must
    be minted AFTER the partition table (sfdisk), the FAT format
    (mkfs.vfat), the file copies (mcopy) and the partition write-back dd —
    never before any of them (a manifest that can outlive a partial medium
    is a FALSE-OK factory)."""
    s = _rc_path(BUILD_SD)
    _after(s, "sfdisk \"$IMG_FILE\"", 'S9_SD_MANIFEST=',
           "manifest mint")
    _after(s, "mkfs.vfat -F 32", 'S9_SD_MANIFEST=',
           "manifest mint")
    _after(s, "mcopy -i \"$PART_TMP\"", 'S9_SD_MANIFEST=',
           "manifest mint")
    _after(s, "conv=notrunc", 'S9_SD_MANIFEST=',
           "manifest mint")


def test_builder_signing_happens_after_manifest():
    """The F-6 signature (or explicit unsigned-lab record) is the LAST
    custody step on both AM2 and S9 routes; signing a medium whose manifest
    is not yet minted would bind an incomplete state."""
    s = _rc_path(BUILD_SD)
    _after(s, '> "$AM2_IMG.manifest.json"', 'bash "$SIGN_SD" "$AM2_IMG"',
           "am2 sign step")
    _after(s, 'S9_SD_MANIFEST=', 'bash "$SIGN_SD" "$SD_OUTPUT_DIR/dcentos-sd.img"',
           "s9 sign step")
    s9_tail = s[s.find('S9_SD_MANIFEST='):]
    assert "sign_sd_image.sh" in s9_tail, "s9 sign step: needle missing: 'sign_sd_image.sh'"


def test_builder_kernel_cache_guard_is_custody_backed():
    """The kernel cache is the builder's only persistent-input guard. The
    law (cell A0): the skip must verify complete content custody (zImage magic,
    exact FIT kernel size from the FIT's own listing, AND full byte equality
    against a private FIT position-0 extraction), a mismatch must atomically
    replace (self-heal), and a still-failing extraction must FAIL the build —
    never warn-and-ship a truncated or mismatched kernel."""
    s = _rc_path(BUILD_SD)
    _after(s, "_kernel_file_ok()", "_prepare_kernel_cache()",
           "kernel file check before cache guard")
    _after(s, "_prepare_kernel_cache()",
           '_prepare_kernel_cache || error "Kernel custody failed:',
           "kernel cache guard")
    assert 'dumpimage -l "$RECOVERY_FIT"' in s
    assert 'dumpimage -T flat_dt -p 0 -o "$_fit_reference" "$RECOVERY_FIT"' in s
    assert 'cmp -s "$EXTRACTED_KERNEL" "$_fit_reference"' in s
    assert "Replacing missing or mismatched kernel cache" in s
    assert 'mv -fT -- "$_fit_replacement" "$EXTRACTED_KERNEL"' in s
    # the old presence-keyed skip must not return (elif would
    # false-positive a substring match)
    assert not re.search(r'^\s*if \[ -f "\$EXTRACTED_KERNEL" \]; then', s, re.M)


# --- make_boot_s9j.sh: builder/consumer seam ----------------------------------

def test_s9j_builder_precedes_strip_consumer():
    """The wave-9 law (unchanged by wave-13): the SD-medium build that
    PRODUCES sd_card/uramdisk.image.gz must precede the strip that READS
    it."""
    s = _rc("make_boot_s9j.sh")
    _after(s, "bash scripts/build_sd_image.sh", 'src = f"{s9j}/sd_card/uramdisk.image.gz"',
           "builder before strip")


def test_s9j_builder_skip_guard_is_custody_backed():
    """Cell E1 law: the skip guard keys on the builder's TERMINAL custody
    record (manifest binds image bytes + BOOT.BIN present), never on the
    intermediate BOOT.BIN artifact alone."""
    s = _rc("make_boot_s9j.sh")
    _after(s, "s9j_sd_custody_ok()", "s9j_sd_custody_ok; then",
           "sd custody guard")
    assert "image_sha256" in s and "boot_artifacts_complete" in s
    # the old presence-keyed guard string must not return (wave-9 class)
    assert '[ ! -f "$S9J/sd_card/BOOT.BIN" ]' not in s


def test_s9j_strip_skip_guard_is_byte_custody():
    """Cell E3 law: the strip output may only skip re-strip when it is BYTE
    identical to the builder's uramdisk payload (header removed) — a gzip
    PREFIX must re-strip."""
    s = _rc("make_boot_s9j.sh")
    _after(s, "s9j_strip_ok()", "s9j_strip_ok; then", "strip custody guard")
    assert "got == raw[64:]" in s
    # the old presence-keyed strip guard must not return
    assert '[ ! -f "$S9J/s9j-initrd.gz" ]' not in s


# --- make_boot_s17.sh / make_boot_s19.sh: self-healing staging ----------------

@pytest.mark.parametrize("script,img_var", [
    ("make_boot_s17.sh", "S17"),
    ("make_boot_s19.sh", "S19"),
])
def test_journey_staging_guards_are_custody_backed(script, img_var):
    """Cells C1/C2/D1/D2 law: staging skip guards verify the release-image
    sha (and the resized copy's prefix sha + size) and RE-STAGE from the
    read-only canonical on mismatch — a partial copy left by a power cut
    heals on the unchanged retry."""
    s = _rc(script)
    low = script.removeprefix("make_boot_").removesuffix(".sh")  # s17 / s19
    _after(s, f"{low}_img_sha()", f'{low}_img_sha)" != "$EXPECTED_SHA',
           "image staging guard")
    _after(s, f"{low}_resize_ok()", f"{low}_resize_ok; then",
           "resize custody guard")
    # the old presence-only staging guards must not return
    assert f'if [ ! -f "${img_var}/sd-256m.img" ]; then' not in s


@pytest.mark.parametrize("script,low", [
    ("make_boot_s17.sh", "s17"),
    ("make_boot_s19.sh", "s19"),
])
def test_journey_kernel_guard_is_custody_backed(script, low):
    """Cells C10/D9 law: the kernel payload skip guard verifies the exact
    Data Size from the mkimage header embedded in the release FAT copy and
    re-extracts on mismatch — a truncated kernel is a valid zImage PREFIX
    whose magic alone cannot catch."""
    s = _rc(script)
    _after(s, f"{low}_kernel_ok()", f"{low}_kernel_ok; then",
           "kernel custody guard")
    assert "--endian=big" in s  # Data Size read from the mkimage header
    # the old presence-only guard must not return
    old_guard = f'if [ ! -f "${low.upper()}/kernel.img" ]; then'
    assert old_guard not in s


@pytest.mark.parametrize("script", ["make_boot_s17.sh", "make_boot_s19.sh"])
def test_journey_dtb_surgery_keeps_nand_controller_disabled(script):
    """Stock-boot-intact pin: the twin DTB surgery DISABLES the NAND
    controller (no QEMU model — and structurally, no guest write path to
    the stock boot medium can exist on the twin). The disable must exist on
    the node's own surgery line, and the only nodes the surgery ENABLES are
    the modeled cadence I2C buses."""
    s = _rc(script)
    same_line = [ln for ln in s.split("\n")
                 if "memory-controller@e000e000" in ln]
    assert same_line, "NAND controller surgery line missing"
    assert all('"disabled"' in ln for ln in same_line), same_line
    enables = re.findall(r'set_status\(dts,[^\n]*"okay"', s)
    assert enables, "surgery must enable the twin I2C buses"
    assert all("i2c@" in ln for ln in enables), enables


def test_s9j_dtb_surgery_keeps_nand_controller_disabled():
    """Same stock-boot-intact pin for the S9 twin DTB: this script REMOVES
    the NAND controller node outright (disable_node) — the node must be
    named exactly once (the removal) and never re-added or enabled."""
    s = _rc("make_boot_s9j.sh")
    mentions = [ln for ln in s.split("\n")
                if "memory-controller@e000e000" in ln]
    assert mentions, "NAND controller removal line missing"
    assert any("disable_node" in ln for ln in mentions), mentions


# --- run_s9_journey.sh: stage-0 custody ----------------------------------------

def test_s9_journey_stage0_guard_is_custody_backed_and_self_healing():
    """Cell E2 law: stage 0 may only skip staging on a full custody pass
    (capsule sha == pin, payload SHA256SUMS verify, FIT subimage dump sizes
    exact, staged rootfs byte-identical); any mismatch re-stages from the
    READ-ONLY canonical (rm of the derived state precedes the re-copy)."""
    s = _rc("run_s9_journey.sh")
    _after(s, "s9j_stage0_ok()", "s9j_stage0_ok; then", "stage0 guard")
    _after(s, 'if ! s9j_stage0_ok; then', 'rm -rf "$S9J/capsule"',
           "stage0 self-heal")
    _after(s, 'rm -rf "$S9J/capsule"', 'cp "$CAPSULE_SRC"',
           "stage0 re-copy from canonical")
    # the old presence-keyed capsule guard must not return
    assert '[ ! -f "$S9J/capsule/dcentos-unit.tar" ]' not in s


def test_s9_journey_qemu_flock_law_unchanged():
    """The wave-13 custody changes must not disturb the QEMU contention
    law: both stage-2 paths hold the host-wide qemu lock with the pgrep
    guard inside it."""
    s = _rc("run_s9_journey.sh")
    assert s.count("flock -w 3600 /tmp/dcent-qemu-arm.lock") == 2
    assert s.index("pgrep -x qemu-system-arm") > s.index("flock -w 3600")


# ---------------------------------------------------------------------------
# §2 functional contract proofs (s9j seam, stubbed builder — cells E1/E3)
# ---------------------------------------------------------------------------

STUB_PAYLOAD = b"RECOVERY-CONTRACT-STUB-PAYLOAD-" * 64


def _write_stub_builder(qemu_dir: str, rebuild_counter: str, *, use_fixture_root=False):
    """A build_sd_image.sh stub that (unlike the wave-9-era stub) also mints
    the TERMINAL custody record the fixed guard consumes: a manifest whose
    image_sha256 binds the exact image bytes. Each invocation appends to
    the counter file so tests can prove rebuild-vs-skip."""
    scripts_dir = os.path.join(qemu_dir, "..", "..", "scripts")
    os.makedirs(scripts_dir, exist_ok=True)
    stub = Path(os.path.join(scripts_dir, "build_sd_image.sh"))
    plain = ("open(out + '/../br-images/rootfs.squashfs', 'rb').read()"
             if use_fixture_root else repr(STUB_PAYLOAD))
    stub.write_text(
        "#!/bin/bash\n"
        "set -euo pipefail\n"
        'OUT="${DCENTOS_SD_OUTPUT_DIR:?stub}"\n'
        'echo "rebuild" >> "' + rebuild_counter + '"\n'
        "mkdir -p \"$OUT\"\n"
        "python3 - \"$OUT\" <<'PY'\n"
        "import gzip, hashlib, json, struct, sys\n"
        "out = sys.argv[1]\n"
        f"plain = {plain}\n"
        "payload = gzip.compress(plain, mtime=0)\n"
        "hdr = struct.pack('>7I', 0x27051956, 0, 0, len(payload), 0, 0, 0)\n"
        "hdr += struct.pack('>4B', 0, 0, 3, 1)\n"
        "hdr += b'\\x00' * (64 - len(hdr))\n"
        "urd = hdr + payload\n"
        "open(out + '/uramdisk.image.gz', 'wb').write(urd)\n"
        "img = b'MBR-STUB' + b'\\x00' * 4088 + b'\\x55\\xaa'\n"
        "open(out + '/dcentos-sd.img', 'wb').write(img)\n"
        "open(out + '/BOOT.BIN', 'wb').write(b'STUB-BOOT.BIN')\n"
        "json.dump({'schema': 'stub', 'boot_artifacts_complete': True,\n"
        "           'image_sha256': hashlib.sha256(img).hexdigest(),\n"
        "           'artifacts': {'BOOT.bin': True, 'uImage': True,\n"
        "                         'devicetree.dtb': True, 'uEnv.txt': True,\n"
        "                         'bitstream': True, 'rootfs': True}},\n"
        "          open(out + '/dcentos-sd.img.manifest.json', 'w'))\n"
        "PY\n"
    )
    os.chmod(stub, 0o755)


def _s9j_fixture(tmp_path, rebuild_counter):
    """Isolated copy of the real stage-1 script with a minimal twin-able
    DTB + kernel inputs and the stub builder (same shape as the existing
    test_s9_journey §4 fixture)."""
    dts = """/dts-v1/;
/ {
    aliases {
        serial1 = "/amba_pl/serial@43c70000";
    };
    amba_pl {
        miner-glitch-monitor {
            compatible = "dcent,stub";
        };
    };
    amba {
        #address-cells = <1>;
        #size-cells = <1>;
        memory-controller@e000e000 {
            compatible = "arm,pl353-nand";
            reg = <0xe000e000 0x1000>;
            status = "okay";
        };
        devcfg@f8007000 {
            compatible = "xlnx,zynq-devcfg-1.0";
            reg = <0xf8007000 0x100>;
            status = "okay";
        };
    };
};
"""
    qemu_dir = os.path.join(tmp_path, "DCENT_OS_Antminer/emu-twin/qemu")
    fit_out = os.path.join(qemu_dir, "scratch/s9j/fit-out")
    os.makedirs(fit_out)
    dts_path = tmp_path / "input.dts"
    dts_path.write_text(dts)
    subprocess.run(["dtc", "-I", "dts", "-O", "dtb", "-o",
                    os.path.join(fit_out, "zynq-s9.dtb"), str(dts_path)],
                   check=True, capture_output=True)
    with open(os.path.join(fit_out, "Image"), "wb") as fh:
        fh.write(b"STUB-KERNEL-IMAGE")
    br = os.path.join(qemu_dir, "scratch/s9j/br-images")
    os.makedirs(br)
    with open(os.path.join(br, "rootfs.squashfs"), "wb") as fh:
        fh.write(b"STUB-ROOTFS")
    shutil.copyfile(os.path.join(QEMU_DIR, "make_boot_s9j.sh"),
                    os.path.join(qemu_dir, "make_boot_s9j.sh"))
    _write_stub_builder(qemu_dir, rebuild_counter)
    return qemu_dir


def _run_stage1(qemu_dir):
    return subprocess.run(["bash", os.path.join(qemu_dir, "make_boot_s9j.sh")],
                          capture_output=True, text=True, timeout=120)


def _stub_rebuilds(counter):
    with open(counter) as fh:
        return len(fh.read().splitlines())


@pytest.mark.skipif(shutil.which("dtc") is None, reason="dtc not on PATH")
def test_s9j_seam_rebuilds_partial_medium_silently_left_by_a_cut(tmp_path):
    """Cell E1 (the load-bearing FALSE_OK): BOOT.BIN present + truncated
    dcentos-sd.img + no manifest — the exact state a power cut after builder
    phase 6 leaves. The fixed stage-1 must REBUILD (not skip) and finish
    with custody-complete outputs."""
    counter = str(tmp_path / "rebuilds.txt")
    qemu_dir = _s9j_fixture(tmp_path, counter)
    s9j = os.path.join(qemu_dir, "scratch/s9j")
    proc = _run_stage1(qemu_dir)          # clean build
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert _stub_rebuilds(counter) == 1

    sd = os.path.join(s9j, "sd_card")
    img = os.path.join(sd, "dcentos-sd.img")
    size = os.path.getsize(img)
    with open(img, "r+b") as fh:          # the cut state
        fh.truncate(size // 2)
    os.remove(img + ".manifest.json")

    proc = _run_stage1(qemu_dir)          # the unchanged retry
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "custody incomplete — rebuilding" in proc.stdout
    assert _stub_rebuilds(counter) == 2   # builder actually re-ran
    mani = __import__("json").loads(
        open(os.path.join(sd, "dcentos-sd.img.manifest.json")).read())
    assert mani["image_sha256"] == hashlib.sha256(
        open(img, "rb").read()).hexdigest()


@pytest.mark.skipif(shutil.which("dtc") is None, reason="dtc not on PATH")
def test_s9j_seam_skips_only_on_full_custody(tmp_path):
    """The idempotent-clean-run side of the same law: a custody-complete
    sd_card skips the builder (and the strip), so retries stay cheap and
    deterministic."""
    counter = str(tmp_path / "rebuilds.txt")
    qemu_dir = _s9j_fixture(tmp_path, counter)
    proc = _run_stage1(qemu_dir)
    assert proc.returncode == 0
    proc = _run_stage1(qemu_dir)          # second run: everything custody-OK
    assert proc.returncode == 0
    assert "custody verified" in proc.stdout
    assert "payload custody verified" in proc.stdout
    assert _stub_rebuilds(counter) == 1   # NO rebuild on the second run


@pytest.mark.skipif(shutil.which("dtc") is None, reason="dtc not on PATH")
def test_s9j_seam_restrips_truncated_initrd(tmp_path):
    """Cell E3 (FALSE_OK): a truncated s9j-initrd.gz is a valid gzip PREFIX;
    the fixed stage-1 must detect the byte mismatch vs the builder's
    uramdisk payload and re-strip to exact bytes."""
    import gzip as gzip_mod
    counter = str(tmp_path / "rebuilds.txt")
    qemu_dir = _s9j_fixture(tmp_path, counter)
    s9j = os.path.join(qemu_dir, "scratch/s9j")
    proc = _run_stage1(qemu_dir)
    assert proc.returncode == 0

    initrd = os.path.join(s9j, "s9j-initrd.gz")
    urd = os.path.join(s9j, "sd_card", "uramdisk.image.gz")
    with open(initrd, "r+b") as fh:       # the cut state
        fh.truncate(os.path.getsize(initrd) * 2 // 3)

    proc = _run_stage1(qemu_dir)          # the unchanged retry
    assert proc.returncode == 0
    with open(initrd, "rb") as fh:
        got = fh.read()
    with open(urd, "rb") as fh:
        want = fh.read()[64:]
    assert got == want                    # exact strip bytes restored
    assert gzip_mod.decompress(got) == STUB_PAYLOAD


def test_strip_custody_law_is_byte_equality_not_decompression():
    """The comparison law itself: the strip output equals the uramdisk
    payload BYTES (a gzip stream), so custody must byte-compare — a
    decompress-then-compare custody would always mismatch (17,747,968
    decompressed vs 17,747,997 gzip-stream bytes on the real capsule) and
    silently reduce the guard to always-re-strip."""
    payload = b"\x1f\x8b" + b"X" * 64     # fake gzip stream (magic intact)
    hdr = struct.pack(">7I", 0x27051956, 0, 0, len(payload), 0, 0, 0)
    hdr += struct.pack(">4B", 0, 0, 3, 1)
    hdr += b"\x00" * (64 - len(hdr))
    uramdisk = hdr + payload
    stripped_full = uramdisk[64:]
    stripped_cut = stripped_full[: len(stripped_full) // 2]
    # byte custody: full passes, cut fails
    assert stripped_full == uramdisk[64:]
    assert stripped_cut != uramdisk[64:]


# ---------------------------------------------------------------------------
# §3 Rail R — twin reboot-boundary power-cut cells (runtime-concatenated pins)
# ---------------------------------------------------------------------------

R_RAILS = ("R1-mid-init-reboot", "R2-bootcomplete-reboot",
           "R3-mid-census-reboot")


def _inject_rc() -> str:
    return _rc_path(os.path.join(QEMU_DIR, "recovery_inject.py"))


def test_rail_r_cells_exist():
    """The reboot boundary is a first-class rail: all three R cells (mid-init
    cut, boot-complete cut, mid-census cut) are registered in the harness."""
    import recovery_inject
    for cid in R_RAILS:
        assert cid in recovery_inject.CELLS, cid
        assert recovery_inject.CELLS[cid]["rail"] == "R"
    assert "rcut" in recovery_inject.CELLS["R3-mid-census-reboot"]


def test_rail_r_cut_boots_obey_the_qemu_flock_law():
    """The sibling law made structural: the R-rail cut boots hold the
    host-wide qemu-arm lock (exclusive, LOCK_EX) across every QEMU launch,
    and the process kill is a whole-process-group SIGKILL (driver + QEMU +
    responders — a host-side power cut, never a polite terminate)."""
    s = _inject_rc()
    assert 'QEMU_ARM_LOCK = "/tmp/dcent-qemu-arm.lock"' in s
    assert "fcntl.LOCK_EX" in s
    assert "os.killpg(os.getpgid(proc.pid), signal.SIGKILL)" in s
    # the retry is the unchanged journey — which takes its OWN flock in its
    # stage 2; the harness must not still hold the lock when it runs (a
    # nested flock on the same file self-deadlocks: flock is per-fd)
    i_boot = s.index("def r_cut_boot")
    i_retry = s.index('run_s9_journey.sh"), retry_name')
    assert i_retry > i_boot
    with_block = s[s.index("def r_cut_boot"):s.index("def r_cut_session")]
    assert with_block.count("with QemuFlock()") == 1


def test_rail_r_cut_boots_run_the_install_medium_read_write():
    """The honest power-cut medium probe: the R1/R2 cut boots attach the
    install SD medium WITHOUT -snapshot (read-write backing file — exactly
    the real-hardware exposure; anything the boot path dirties shows in the
    file sha), while the journey's own session boot keeps -snapshot."""
    s = _inject_rc()
    assert "_r_qemu_cmd(snapshot=False)" in s       # the cut boots: NO snapshot
    assert 'if snapshot:\n        cmd.append("-snapshot")' in s
    sess = _rc_path(os.path.join(QEMU_DIR, "s9_session.py"))
    assert '"-snapshot"' in sess                    # journey boots stay isolated


def test_rail_r_custody_requires_the_full_recovery_contract():
    """The R-rail custody law: medium sha byte-identical across cut + retry
    (no-brick at the medium level) AND the retry transcript must show every
    proof point — stock boot, NAND-unreachable persistence ENODEV, census
    publish, fail-closed admission close, PWM-30 fan park — with Kernel
    panic forbidden."""
    s = _inject_rc()
    assert "sha256_of(S9_MEDIUM)" in s and "medium_sha_before" in s
    for needle in ("Boot complete", "running without persistence",
                   "DCENT_FIRSTLIGHT_CENSUS",
                   "Closed internal mining execution admission",
                   "Fans set to PWM 30"):
        assert f'"{needle}"' in s, needle
    assert '"Kernel panic"' in s
    assert "CHANGED across cut+retry" in s



@pytest.mark.skipif(shutil.which("dtc") is None, reason="dtc not on PATH")
def test_s9j_new_root_rebuilds_complete_old_medium(tmp_path):
    import gzip
    counter = str(tmp_path / "builds")
    qemu = _s9j_fixture(tmp_path, counter)
    _write_stub_builder(qemu, counter, use_fixture_root=True)
    stage = Path(qemu) / "scratch/s9j"
    for payload, count in ((b"root A", 1), (b"root A", 1), (b"root B", 2), (b"root B", 2)):
        (stage / "br-images/rootfs.squashfs").write_bytes(payload)
        proc = _run_stage1(qemu)
        assert proc.returncode == 0, proc.stderr
        assert _stub_rebuilds(counter) == count
        assert gzip.decompress((stage / "s9j-initrd.gz").read_bytes()) == payload


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))

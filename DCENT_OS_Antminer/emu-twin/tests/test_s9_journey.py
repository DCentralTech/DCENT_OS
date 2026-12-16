"""s9-journey machinery tests (lane s9-journey, 2026-10-13).

Certifies the NON-QEMU parts of the am1-s9 first-install journey — the pieces
pytest can own one-at-a-time without a running emulator (the boot/census
evidence itself is the committed serial logs under
, produced by s9_session.py on the patched
QEMU):

  1. the BM1387 responder law vs the in-tree constants it cites
     (dcentrald-asic/src/protocol.rs word encodings + chain.rs enumeration
     validation law);
  2. the journey config shapes vs the daemon's own census/work admission law
     (dcentrald/src/firstlight_census.rs + config.rs defaults);
  3. the mkimage-header strip law used for the -initrd bytes.

Oracle-fixture policy: constants are pinned to the in-tree Rust sources and
labeled [DCENT-in-tree]; no vectors are invented.

License: GPL-3.0 (DCENT_OS emu-twin).
Fund: https://d-central.tech/fund/
"""

from __future__ import annotations

import os
import shutil
import struct
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
QEMU_DIR = os.path.join(os.path.dirname(HERE), "qemu")
sys.path.insert(0, QEMU_DIR)


# ---------------------------------------------------------------------------
# 1. BM1387 responder law (s9_responder.py)
# ---------------------------------------------------------------------------

def test_getaddress_word0_is_the_daemon_example():
    """[DCENT-in-tree] chain.rs try_enumerate_at_baud doc: "Response word 0
    format: 0x00908713 -> ChipID = bytes[1:0] = 0x1387" — the responder's
    GetAddress pair must reproduce that exact word0 byte order."""
    import s9_responder
    pair = s9_responder.GETADDR_PAIR
    w0 = struct.unpack("<I", pair[:4])[0]
    assert w0 == 0x00908713
    # normalize_enumerated_chip_id(word0): swap halves when high>low -> 0x1387
    chip_id = w0 & 0xFFFF
    if chip_id & 0xFF00 > chip_id & 0x00FF:
        chip_id = ((chip_id & 0xFF) << 8) | (chip_id >> 8)
    assert chip_id == 0x1387


def test_getaddress_reply_count_matches_chain_population():
    """One 8-byte pair per chip, 63 chips (MinerProfile BM1387
    chips_per_chain — dcentrald-asic/src/drivers/mod.rs 0x1387 row)."""
    import s9_responder
    assert s9_responder.CHIPS == 63
    assert len(s9_responder.GETADDR_PAIR) == 8
    assert len(s9_responder.EXPECTED_ADDRESSES) == 63


def test_address_plan_is_interval_four_from_zero():
    """[DCENT-in-tree] chain.rs resolve_fpga_address_assignment_plan:
    0x1387 -> LinearAddressPlan::try_new(0, 63, 4)."""
    import s9_responder
    addrs = s9_responder.EXPECTED_ADDRESSES
    assert addrs[0] == 0
    assert addrs[1] == 4
    assert addrs[-1] == 62 * 4
    assert s9_responder.ADDR_INTERVAL == 4


def test_responder_register_read_reply_is_be_value_pair():
    """A register read must answer word0 = value big-endian (daemon:
    unpack_lsb_first(r0) then u32::from_be_bytes) + a zero word1."""
    import s9_responder
    r = s9_responder.Bm1387Responder(log_fn=lambda *_: None)
    # broadcast PLL write 0x80400222 (frame words: 58 09 00 0c + value BE)
    out = r.feed(bytes([0x58, 0x09, 0x00, 0x0C])
                 + (0x80400222).to_bytes(4, "big"))
    assert out == b""  # writes are silent
    # single-chip read of PLL from chip address 0: 44 05 00 0c
    out = r.feed(bytes([0x44, 0x05, 0x00, 0x0C]))
    assert len(out) == 8
    expected = 0x80400222 | s9_responder.PLL_LOCKED_BIT
    # the daemon decodes: unpack_lsb_first(word) then u32::from_be_bytes of
    # the wire bytes — so the wire bytes must BE the big-endian value
    assert out[:4] == expected.to_bytes(4, "big")
    assert out[4:] == b"\x00\x00\x00\x00"


def test_responder_chain_inactive_and_set_address_are_silent():
    """[DCENT-in-tree] assign_addresses: ChainInactive x3 expects NO
    responses; SetChipAddress gets no reply either."""
    import s9_responder
    r = s9_responder.Bm1387Responder(log_fn=lambda *_: None)
    assert r.feed(bytes([0x55, 0x05, 0x00, 0x00])) == b""
    assert r.feed(bytes([0x41, 0x05, 0x04, 0x00])) == b""
    assert r.assigned == 1


def test_responder_getaddress_emits_population_pairs():
    import s9_responder
    r = s9_responder.Bm1387Responder(log_fn=lambda *_: None)
    out = r.feed(bytes([0x54, 0x05, 0x00, 0x00]))
    assert len(out) == 63 * 8
    assert out == s9_responder.GETADDR_PAIR * 63


# ---------------------------------------------------------------------------
# 2. Journey config shapes (s9_session.py) vs the daemon admission law
# ---------------------------------------------------------------------------

def _session_toml_blocks():
    import importlib.util
    src = open(os.path.join(QEMU_DIR, "s9_session.py")).read()
    # extract the two triple-quoted toml blocks without executing the module
    import re
    blocks = re.findall(r'(?:CENSUS_TOML|WORK_TOML) = """\\\n(.*?)"""',
                        src, re.S)
    assert len(blocks) == 2, "both config blocks must exist in s9_session.py"
    return blocks


def _toml_parse(text):
    import tomllib
    return tomllib.loads(text)


def test_census_config_is_pool_free_and_idle():
    """firstlight_census.rs census law: s19k_install_custody_pool_free() =
    !mining.enabled and every pool/donation route field empty (the c2/c3
    lessons), plus watchdog on and fan_max_pwm <= 30."""
    census = _toml_parse(_session_toml_blocks()[0])
    assert census["mining"]["enabled"] is False
    pool = census["pool"]
    assert pool["url"] == "" and pool["worker"] == "" and pool["password"] == ""
    d = census["donation"]
    assert d["enabled"] is False and d["fallback_enabled"] is False
    assert d["pool_url"] == "" and d["fallback_pool_url"] == ""
    assert census["watchdog"]["enabled"] is True
    assert census["thermal"]["fan_max_pwm"] <= 30
    assert census["mining"]["passthrough"] if "passthrough" in census["mining"] else True


def test_work_config_is_idle_with_explicit_pool():
    """firstlight_census.rs work law: !mining.enabled && has_configured_pool,
    and no_primary (pool fields cleared) must still be pool_free — no
    donation/failover/SV2 routes."""
    work = _toml_parse(_session_toml_blocks()[1])
    assert work["mining"]["enabled"] is False
    pool = work["pool"]
    assert pool["url"].startswith("stratum+tcp://10.0.2.2:")
    assert pool["worker"] and pool["password"]
    d = work["donation"]
    assert d["enabled"] is False and d["fallback_enabled"] is False
    assert d["pool_url"] == "" and d["fallback_pool_url"] == ""
    assert work["watchdog"]["enabled"] is True
    assert work["thermal"]["fan_max_pwm"] <= 30
    assert not work.get("hash_on_disconnect", {}).get("enabled", False)
    assert not work.get("job_declaration", {}).get("enabled", False)


# ---------------------------------------------------------------------------
# 3. mkimage header strip law (the -initrd bytes)
# ---------------------------------------------------------------------------

def test_mkimage_ramdisk_strip_roundtrip(tmp_path):
    """A legacy mkimage ramdisk (magic 0x27051956, IH_TYPE_RAMDISK=3) strips
    to its exact gzip payload — the U-Boot bootm role played host-side."""
    payload = b"\x1f\x8b" + b"A" * 100
    hdr = struct.pack(">7I", 0x27051956, 0, 0, len(payload), 0, 0, 0)
    hdr += struct.pack(">4B", 0, 0, 3, 1)
    hdr += b"\x00" * (64 - len(hdr))  # data + name padding to the 64-byte header
    assert len(hdr) == 64
    img = hdr + payload
    src = tmp_path / "uramdisk.image.gz"
    src.write_bytes(img)
    magic, _, _, size, _, _, _ = struct.unpack(">7I", img[:28])
    _, _, type_, _ = struct.unpack(">4B", img[28:32])
    assert magic == 0x27051956 and type_ == 3 and size == len(payload)
    assert img[64:] == payload


# ---------------------------------------------------------------------------
# 4. Stage-1 ordering law (make_boot_s9j.sh) — the wave-9 clean-scratch fix
# ---------------------------------------------------------------------------

def _make_boot_s9j_src():
    return open(os.path.join(QEMU_DIR, "make_boot_s9j.sh")).read()


def test_stage1_orders_sd_medium_before_header_strip():
    """The strip step READS sd_card/uramdisk.image.gz; the SD-medium builder
    invocation (`bash scripts/build_sd_image.sh ...`) is what PRODUCES it. The
    builder must appear BEFORE the strip's read in the script — the pre-fix
    order (strip first) only ever worked when a manually-built sd_card/
    pre-existed in scratch and died FileNotFoundError from clean scratch
    (wave-9 live repro, 2026-10-13).

    Wave-13 recovery-rails update: both steps keep idempotence guards, but
    CUSTODY-BACKED, not presence-keyed (cells E1/E3: a partial artifact the
    presence guard false-skipped shipped silently). Full pins live in
    test_recovery_contract.py."""
    src = _make_boot_s9j_src()
    read_off = src.index('src = f"{s9j}/sd_card/uramdisk.image.gz"')
    build_off = src.index("bash scripts/build_sd_image.sh")
    assert build_off < read_off, (
        "make_boot_s9j.sh regressed: the SD medium build no longer precedes "
        "the mkimage header strip (clean-scratch runs will FileNotFoundError)"
    )
    # Idempotence guards exist and are custody-backed (wave-13 law).
    assert "s9j_sd_custody_ok" in src
    assert "s9j_strip_ok" in src
    assert '[ ! -f "$S9J/sd_card/BOOT.BIN" ]' not in src
    assert '[ ! -f "$S9J/s9j-initrd.gz" ]' not in src


@pytest.mark.skipif(shutil.which("dtc") is None, reason="dtc not on PATH")
def test_stage1_clean_scratch_run_with_stubbed_builder(tmp_path):
    """Functional ordering proof, fast: run make_boot_s9j.sh end-to-end in an
    isolated temp worktree with a STUB scripts/build_sd_image.sh that writes a
    valid legacy-mkimage uramdisk.image.gz. If the ordering regresses (strip
    before builder) the strip finds no file and the script exits non-zero; if
    the ordering holds, it reaches 'boot inputs ready' with all four artifacts
    and the stripped -initrd bytes are exactly the stub's gzip payload."""
    import gzip as gzip_mod
    import subprocess

    # Minimal twin-able DTB: the surgery law requires these nodes/alias.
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
    fit_out = tmp_path / "DCENT_OS_Antminer/emu-twin/qemu/scratch/s9j/fit-out"
    fit_out.mkdir(parents=True)
    dts_path = tmp_path / "input.dts"
    dts_path.write_text(dts)
    subprocess.run(["dtc", "-I", "dts", "-O", "dtb",
                    "-o", str(fit_out / "zynq-s9.dtb"), str(dts_path)],
                   check=True, capture_output=True)
    (fit_out / "Image").write_bytes(b"STUB-KERNEL-IMAGE")
    br_images = tmp_path / "DCENT_OS_Antminer/emu-twin/qemu/scratch/s9j/br-images"
    br_images.mkdir(parents=True)
    (br_images / "rootfs.squashfs").write_bytes(b"STUB-ROOTFS")

    # The real stage-1 script, byte-for-byte from the tree under test.
    qemu_dir = tmp_path / "DCENT_OS_Antminer/emu-twin/qemu"
    shutil.copyfile(os.path.join(QEMU_DIR, "make_boot_s9j.sh"),
                    qemu_dir / "make_boot_s9j.sh")

    # Stub builder: the outputs stage 1's strip step, final ls AND the
    # wave-13 custody guard consume (the stub mints the manifest that binds
    # the image bytes — without it the fixed guard correctly rebuilds every
    # run and the idempotence skip can never engage).
    scripts_dir = tmp_path / "DCENT_OS_Antminer/scripts"
    scripts_dir.mkdir(parents=True)
    stub = scripts_dir / "build_sd_image.sh"
    payload_plain = b"STUB-SD-MEDIUM-PAYLOAD-" * 32
    stub.write_text(
        "#!/bin/bash\n"
        "set -euo pipefail\n"
        'OUT="${DCENTOS_SD_OUTPUT_DIR:?stub needs DCENTOS_SD_OUTPUT_DIR}"\n'
        "mkdir -p \"$OUT\"\n"
        "python3 - \"$OUT\" <<'PY'\n"
        "import gzip, hashlib, json, struct, sys\n"
        "out = sys.argv[1]\n"
        f"plain = {payload_plain!r}\n"
        "payload = gzip.compress(plain, mtime=0)\n"
        "hdr = struct.pack('>7I', 0x27051956, 0, 0, len(payload), 0, 0, 0)\n"
        "hdr += struct.pack('>4B', 0, 0, 3, 1)\n"
        "hdr += b'\\x00' * (64 - len(hdr))\n"
        "open(out + '/uramdisk.image.gz', 'wb').write(hdr + payload)\n"
        "img = b'STUB-dcentos-sd.img'\n"
        "open(out + '/dcentos-sd.img', 'wb').write(img)\n"
        "json.dump({'boot_artifacts_complete': True,\n"
        "           'image_sha256': hashlib.sha256(img).hexdigest(),\n"
        "           'artifacts': {}},\n"
        "          open(out + '/dcentos-sd.img.manifest.json', 'w'))\n"
        "open(out + '/BOOT.BIN', 'wb').write(b'STUB-BOOT.BIN-not-real')\n"
        "PY\n"
        "echo \"stub build_sd_image.sh assembled $OUT\"\n"
    )
    stub.chmod(0o755)

    proc = subprocess.run(["bash", str(qemu_dir / "make_boot_s9j.sh")],
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, (
        f"clean-scratch make_boot_s9j.sh failed (ordering regression?):\n"
        f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
    )
    assert "== s9j: boot inputs ready" in proc.stdout

    s9j = qemu_dir / "scratch/s9j"
    for rel in ("dtb/s9j-pruned-uio.dtb", "s9j-initrd.gz",
                "sd_card/dcentos-sd.img", "fit-out/Image"):
        assert (s9j / rel).is_file(), f"missing stage-1 artifact {rel}"
    # The strip must have consumed the BUILDER's uramdisk (not a pre-existing
    # one): the -initrd bytes gunzip to exactly the stub payload.
    stripped = (s9j / "s9j-initrd.gz").read_bytes()
    assert stripped[:2] == b"\x1f\x8b"
    assert gzip_mod.decompress(stripped) == payload_plain

    # Idempotence: a second run skips both heavy steps and still succeeds.
    proc2 = subprocess.run(["bash", str(qemu_dir / "make_boot_s9j.sh")],
                           capture_output=True, text=True, timeout=60)
    assert proc2.returncode == 0
    assert "already assembled" in proc2.stdout
    assert "already stripped" in proc2.stdout


# ---------------------------------------------------------------------------
# 5. SHARE-PLUMBING: the stub-difficulty control surface (2026-10-13)
# ---------------------------------------------------------------------------

DAEMON_ROOT = os.path.join(os.path.dirname(HERE), "..", "dcentrald")


def test_stub_difficulty_parse_law_mirrors_daemon_wire_gate(monkeypatch):
    """S9J_STUB_DIFF must obey the daemon's own parse_set_difficulty law
    (dcentrald-stratum/src/v1/messages.rs:263-307): numeric, finite,
    strictly positive. The stub must never send the emulated daemon a value
    the daemon would classify Unknown (ignored, last-known-good kept)."""
    import stub_s9j
    monkeypatch.delenv("S9J_STUB_DIFF", raising=False)
    assert stub_s9j.parse_stub_difficulty(os.environ.get("S9J_STUB_DIFF", "1.0")) == 1.0
    assert stub_s9j.parse_stub_difficulty("0.001") == 0.001
    assert stub_s9j.parse_stub_difficulty("  65536 ") == 65536.0
    for bad in ("0", "-1", "0.0", "inf", "-inf", "nan", "abc", ""):
        with pytest.raises(SystemExit):
            stub_s9j.parse_stub_difficulty(bad)
    assert stub_s9j.DAEMON_DIFFICULTY_FLOOR == 1.0


def test_low_diff_disclosure_carries_honest_labels():
    """The label law: every run names itself an emulated stub-accepted share
    (never a network share); a sub-1.0 run additionally carries the
    low-difficulty label AND the daemon-clamp disclosure."""
    import stub_s9j
    d1 = stub_s9j.difficulty_disclosure(1.0)
    assert "EMULATED STUB-ACCEPTED share" in d1
    assert "not a network share" in d1
    assert "low-difficulty" not in d1
    dlow = stub_s9j.difficulty_disclosure(0.001)
    assert "emulated stub-accepted low-difficulty share" in dlow
    assert "pdiff-1" in dlow and "clamp" in dlow
    assert "not a network share" in dlow
    # the disclosure names the exact target in use (evidence-grade)
    assert "target=0x" in dlow


def test_stub_target_math_pdiff1_and_sub_one_scaling():
    """[DCENT-in-tree] difficulty.rs PDIFF1_TARGET = 2^224-1; the stub's
    Python mirror must agree at 1.0 and scale wider below 1.0 (the stub-only
    divergence, documented in stratum_stub.py)."""
    import stratum_stub
    pdiff1 = (1 << 224) - 1
    assert stratum_stub.difficulty_to_target_int(1.0) == pdiff1
    t_low = stratum_stub.difficulty_to_target_int(0.001)
    assert t_low > pdiff1  # wider (easier) than pdiff-1
    assert t_low == min(int(float(pdiff1) / 0.001), (1 << 256) - 1)


def test_daemon_difficulty_clamp_is_pinned_in_tree():
    """[DCENT-in-tree] The load-bearing audit finding, pinned to the daemon
    source this journey actually runs: difficulty_to_target clamps every
    difficulty <= 1.0 to PDIFF1_TARGET (so 1.0 is the daemon's effective
    floor), the wire parser refuses non-finite/non-positive values, and the
    in-tree tests pin both laws. If this pin breaks, the lane's honesty
    labels are stale."""
    src = open(os.path.join(
        DAEMON_ROOT, "dcentrald-stratum", "src", "v1", "difficulty.rs")).read()
    assert "if difficulty <= 1.0 {" in src
    assert "return PDIFF1_TARGET;" in src
    assert "difficulty_to_target(0.5), PDIFF1_TARGET" in src  # in-tree test
    msgs = open(os.path.join(
        DAEMON_ROOT, "dcentrald-stratum", "src", "v1", "messages.rs")).read()
    assert "is not a finite positive number" in msgs  # parse_set_difficulty gate


def test_pool_config_has_no_difficulty_key():
    """[DCENT-in-tree] PoolConfig carries no difficulty field — the stub's
    mining.set_difficulty is the journey's ONLY difficulty source, so
    work.toml 'alignment' must be a disclosed comment, never a config key."""
    src = open(os.path.join(
        DAEMON_ROOT, "dcentrald-stratum", "src", "types.rs")).read()
    block = src[src.index("pub struct PoolConfig"):]
    block = block[:block.index("}")]
    assert "difficulty" not in block
    assert "pub url: String" in block  # sanity: we captured the right struct


def test_work_toml_alignment_note_is_opt_in_comment_only():
    """Default difficulty leaves the staged work.toml BYTE-IDENTICAL (the
    low-diff journey mode is opt-in); a sub-1.0 difficulty appends only a
    TOML comment naming the value + the honest label, and the result still
    parses."""
    import stub_s9j
    import tomllib
    assert stub_s9j.work_toml_difficulty_note(1.0) == ""
    note = stub_s9j.work_toml_difficulty_note(0.001)
    assert "0.001" in note
    assert "emulated stub-accepted low-difficulty share" in note
    base = _session_toml_blocks()[1]
    assert "difficulty" not in tomllib.loads(base)  # default stays key-free
    with_note = tomllib.loads(base + note)          # comment-only alignment
    assert with_note["pool"]["worker"] == "twin-s9.0"


def test_s9_session_source_carries_optin_and_freshness_defaults():
    """Source-pinned (importing s9_session.py boots QEMU — same policy as the
    TOML-block tests): the journey defaults are opt-in (stub diff 1.0) and
    the STALE fix is on (retarget 0.8 s + small scan chunk, both
    env-overridable), with the disclosure note appended to the staged
    work.toml only in low-diff mode."""
    src = open(os.path.join(QEMU_DIR, "s9_session.py")).read()
    assert 'os.environ.get("S9J_STUB_DIFF", "1.0")' in src
    assert 'os.environ.setdefault("S19_RETARGET_S"' in src
    assert '"0.8"' in src  # the ~1.3 s stale-window derivation lands 0.8 s
    assert 'os.environ.setdefault("S19_SCAN_CHUNK"' in src
    assert "WORK_TOML += stub_s9j.work_toml_difficulty_note(STUB_DIFF)" in src


def test_nonce_agent_scan_target_is_the_daemon_floor():
    """The nonce agent must keep scanning at pdiff-1 regardless of the stub
    difficulty: the daemon clamps <= 1.0 to PDIFF1 and locally rejects softer
    nonces, so a wider scan target would only produce daemon-rejected noise.
    CHUNK is env-driven for the tight-retarget journey."""
    import importlib
    import s19_nonce_agent
    assert s19_nonce_agent.PDIFF1 == (1 << 224) - 1
    old = os.environ.get("S19_SCAN_CHUNK")
    try:
        os.environ["S19_SCAN_CHUNK"] = "131072"
        agent = importlib.reload(s19_nonce_agent)
        assert agent.CHUNK == 131072
    finally:
        if old is None:
            os.environ.pop("S19_SCAN_CHUNK", None)
        else:
            os.environ["S19_SCAN_CHUNK"] = old
        importlib.reload(s19_nonce_agent)


def test_run_journey_holds_qemu_lock_and_labels_low_diff():
    """QEMU CONTENTION LAW: the whole stage-2 session (it owns the
    qemu-system-arm Popen) runs under the host-wide qemu lock, with the
    pgrep guard INSIDE the lock; the WORK banner discloses the opt-in
    low-diff mode with the honest label."""
    src = open(os.path.join(QEMU_DIR, "run_s9_journey.sh")).read()
    assert src.count("flock -w 3600 /tmp/dcent-qemu-arm.lock") == 2
    assert src.index("pgrep -x qemu-system-arm") > src.index("flock -w 3600")
    assert "emulated stub-accepted LOW-DIFFICULTY share" in src
    assert "not a network share" in src


def test_stub_easier_share_accepted_at_low_diff_daemon_gate_rejects():
    """The control's core proof, real sha256d, no QEMU: a share found at
    stub difficulty 0.001 (expected ~2^32*0.001 hashes — milliseconds-to-
    seconds of genuine hashing) is ACCEPTED by the stub's wire path, while
    the SAME share fails the difficulty-1.0 gate — the daemon's pdiff-1
    clamp made real. This is exactly why the accepted journey share is
    honestly labeled a genuine difficulty-1 find even in low-diff mode."""
    import json as json_mod
    import socket
    import stratum_stub

    stub = stratum_stub.StratumStub(host="127.0.0.1", port=0,
                                    difficulty=0.001).start()
    try:
        sock = socket.create_connection(("127.0.0.1", stub.port), timeout=10)
        f = sock.makefile("rwb")
        f.write(b'{"id":1,"method":"mining.subscribe","params":["t"]}\n')
        f.flush()
        sub = json_mod.loads(f.readline())
        en1 = bytes.fromhex(sub["result"][1])
        f.write(b'{"id":2,"method":"mining.authorize",'
                b'"params":["twin-s9.0","x"]}\n')
        f.flush()
        json_mod.loads(f.readline())          # authorize result
        json_mod.loads(f.readline())          # mining.set_difficulty 0.001
        notify = json_mod.loads(f.readline())  # mining.notify
        assert notify["method"] == "mining.notify"
        params = notify["params"]
        job = stratum_stub.Job(
            params[0], params[1], params[2], params[3], params[4],
            params[5], params[6], params[7], params[8])
        share = stratum_stub.find_share(job, en1, 0.001,
                                        max_attempts=6_000_000,
                                        timeout_secs=90)
        assert share is not None, "no low-diff share in bounded window"
        f.write(json_mod.dumps({
            "id": 3, "method": "mining.submit",
            "params": ["twin-s9.0", job.job_id, share["extranonce2_hex"],
                       share["ntime_hex"], share["nonce_hex"]],
        }).encode() + b"\n")
        f.flush()
        verdict = json_mod.loads(f.readline())
        assert verdict["result"] is True, verdict
        rec = stub.stats()["shares"][-1]
        assert rec["difficulty"] == 0.001 and rec["meets_target"] is True
        sock.close()

        # The daemon-gate side: difficulty 1.0 -> the pdiff-1 clamp target.
        # Same deterministic job (make_job(0)) + same session extranonce1:
        # the identical header hash is recomputed by the stub's own math.
        stub2 = stratum_stub.StratumStub(host="127.0.0.1", port=0,
                                         difficulty=1.0).start()
        try:
            job2 = stub2.issue_job()  # make_job(0) — deterministic
            assert job2.job_id == job.job_id
            sess2 = stratum_stub._Session(stub2, None)
            sess2.authorized = True
            sess2.extranonce1 = en1
            ok2, reason2, rec2 = stub2.validate_share(
                sess2, "twin-s9.0", job2.job_id, share["extranonce2_hex"],
                share["ntime_hex"], share["nonce_hex"], None)
            if rec2["meets_target"]:
                pytest.skip("freak: the low-diff share also meets pdiff-1 "
                            "(p ~= 2^-10.3 given it met 0.001)")
            assert ok2 is False and reason2 == "share-hash-above-target"
            assert rec2["difficulty"] == 1.0
        finally:
            stub2.stop()
    finally:
        stub.stop()


def test_s9_qualification_returns_the_searched_midstate(tmp_path, monkeypatch):
    import socket
    import s19_nonce_agent as agent
    # Genesis midstate occupies slot 1. Slot 0 contains a different midstate.
    mid = bytes.fromhex("bc909a336358bff090ccac7d1e59caa8c3c8d8e94f0103c896b187364719f91b")
    raw = struct.pack("<4I", 12, 0x1d00ffff, 0x495fab29, 0x4a5e1e4b) + bytes(32) + mid[::-1] + bytes(64)
    monkeypatch.setattr(agent, "SCAN_LANE", 1, raising=False)
    slot, _, _, _, selected, tail = agent.decode_frame(raw)
    assert selected == mid
    key = (slot, 7, 1)
    tx, rx = socket.socketpair()
    source = agent.NonceAgent(work_log=tmp_path / "frames", nonce_log=tmp_path / "hits")
    with tx, rx, source.fh, source.nh:
        source.sock = tx
        source._remember(key, selected, tail)
        source._submit((slot, 6, 1), 0, 2083236893, 1)
        source._submit((slot, 7, 0), 0, 2083236893, 1)
        source._submit(key, 0, 2083236893, 1)
        tx.shutdown(socket.SHUT_WR)
        assert rx.recv(64) == struct.pack("<II", 2083236893, 13 << 8)

    # A hit on the third hash returns early from C, including for nonces
    # whose int32 return value is negative.
    import queue
    from types import SimpleNamespace
    monkeypatch.setattr(agent, "_load_lib", lambda: SimpleNamespace(
        s19_scan_window=lambda *args: -2147483646))
    count, hits = agent.mp.Value("Q", 0), queue.SimpleQueue()
    agent._worker(selected, tail, key, 0x80000000, 100, hits, agent.mp.Event(), 0, count)
    assert count.value == 3 and hits.get() == (key, 0, 0x80000002, 3)


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))

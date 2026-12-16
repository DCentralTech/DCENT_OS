#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""WP-40 regression suite: exact signed-artifact QEMU qualification controls.

Implements all 7 named WP-40 controls runnable under both stdlib unittest and
pytest (`pytest -v test_release_qualification.py::<name>`):
  1. test_failed_session_cannot_replay_success
  2. test_candidate_bytes_are_admitted_before_boot
  3. test_tar_preparation_has_no_initrd
  4. test_boot_requires_daemon_http_and_rss
  5. test_coverage_uses_the_complete_release_tuple
  6. test_phase_a_requires_observed_interlocks
  7. test_aml_release_boot_has_no_nic

Uses temporary regular files, public test vectors, and controlled session
doubles. Keeps the production trust root independent of fixture configuration.

Support DCENT_OS open development: https://d-central.tech/fund/
"""
from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
EMU_TWIN = TESTS_DIR.parent
DCENTOS_DIR = EMU_TWIN.parent
REPO_ROOT = DCENTOS_DIR.parent.parent
BOOT_SWEEP = EMU_TWIN / "boot-sweep"
QEMU_DIR = EMU_TWIN / "qemu"
AML_DIR = QEMU_DIR / "aml"
HARNESS_DIR = EMU_TWIN / "harness"
SCRIPTS_DIR = DCENTOS_DIR / "scripts"

for _d in (BOOT_SWEEP, QEMU_DIR, AML_DIR, HARNESS_DIR):
    if str(_d) not in sys.path:
        sys.path.insert(0, str(_d))

# Unit tests mock QEMU sessions and never launch real emulators; avoid sleeping
# 300s per mocked call when host loadavg >= 3.0.
os.environ.setdefault("SWEEP_SKIP_LOAD_WAIT", "1")


# ---------------------------------------------------------------------------
# Pure-Python fixture helpers (regular files, real Ed25519 keys, real FIT FDT)
# ---------------------------------------------------------------------------

def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _make_ed25519_keypair(root: Path, name: str = "test") -> tuple[Path, Path]:
    priv = root / f"{name}.priv.pem"
    pub = root / f"{name}.pub.pem"
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)],
        check=True,
        capture_output=True,
    )
    return priv, pub


def _ed25519_sign(data_path: Path, priv_pem: Path, sig_path: Path) -> Path:
    subprocess.run(
        [
            "openssl", "pkeyutl", "-sign",
            "-inkey", str(priv_pem),
            "-rawin", "-in", str(data_path),
            "-out", str(sig_path),
        ],
        check=True,
        capture_output=True,
    )
    return sig_path


def _build_fdt_fit(kernel_bytes: bytes, dtb_bytes: bytes) -> bytes:
    """Build a minimal valid U-Boot FIT (FDT v17) with sha256 hash subnodes."""
    FDT_BEGIN_NODE = 1
    FDT_END_NODE = 2
    FDT_PROP = 3
    FDT_END = 9

    strings = bytearray()
    str_offsets: dict[str, int] = {}

    def str_off(name: str) -> int:
        if name not in str_offsets:
            str_offsets[name] = len(strings)
            strings.extend(name.encode("ascii") + b"\0")
        return str_offsets[name]

    def pad4(buf: bytearray) -> None:
        rem = len(buf) % 4
        if rem:
            buf.extend(b"\0" * (4 - rem))

    dt = bytearray()

    def begin_node(name: str) -> None:
        dt.extend(struct.pack(">I", FDT_BEGIN_NODE))
        dt.extend(name.encode("ascii") + b"\0")
        pad4(dt)

    def end_node() -> None:
        dt.extend(struct.pack(">I", FDT_END_NODE))

    def prop(name: str, val: bytes) -> None:
        dt.extend(struct.pack(">III", FDT_PROP, len(val), str_off(name)))
        dt.extend(val)
        pad4(dt)

    begin_node("")
    prop("description", b"WP-40 test FIT fixture\0")
    begin_node("images")
    for img_name, img_type, payload in (
        ("kernel", "kernel", kernel_bytes),
        ("fdt", "flat_dt", dtb_bytes),
    ):
        begin_node(img_name)
        prop("description", f"WP-40 {img_name}\0".encode("ascii"))
        prop("type", f"{img_type}\0".encode("ascii"))
        prop("compression", b"none\0")
        prop("data", payload)
        begin_node("hash-1")
        prop("algo", b"sha256\0")
        prop("value", hashlib.sha256(payload).digest())
        end_node()
        end_node()
    end_node()
    begin_node("configurations")
    prop("default", b"conf-1\0")
    begin_node("conf-1")
    prop("kernel", b"kernel\0")
    prop("fdt", b"fdt\0")
    end_node()
    end_node()
    end_node()
    dt.extend(struct.pack(">I", FDT_END))

    mem_rsv = b"\0" * 16
    hdr_size = 40
    off_mem_rsv = hdr_size
    off_dt_struct = off_mem_rsv + len(mem_rsv)
    off_dt_strings = off_dt_struct + len(dt)
    total_size = off_dt_strings + len(strings)
    hdr = struct.pack(
        ">10I",
        0xD00DFEED,
        total_size,
        off_dt_struct,
        off_dt_strings,
        off_mem_rsv,
        17,
        16,
        0,
        len(strings),
        len(dt),
    )
    return hdr + mem_rsv + bytes(dt) + bytes(strings)


def _write_fake_dtc(bin_dir: Path) -> Path:
    """Tiny local fixture dtc executable for hosts without host dtc installed."""
    dtc = bin_dir / "dtc"
    sample_dts = (
        "/dts-v1/;\n"
        "/ {\n"
        "\taliases {\n"
        '\t\tserial0 = "/amba/serial@e0000000";\n'
        "\t};\n"
        "\tamba {\n"
        "\t\tserial@e0000000 {\n"
        '\t\t\tstatus = "okay";\n'
        "\t\t};\n"
        "\t};\n"
        "};\n"
    )
    dtc.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "from pathlib import Path\n"
        "args = sys.argv[1:]\n"
        "in_fmt = args[args.index('-I') + 1]\n"
        "out_path = Path(args[args.index('-o') + 1])\n"
        "if in_fmt == 'dtb':\n"
        f"    out_path.write_text({sample_dts!r}, encoding='utf-8')\n"
        "else:\n"
        "    out_path.write_bytes(b'\\xd0\\x0d\\xfe\\xed' + Path(args[-1]).read_bytes())\n",
        encoding="utf-8",
    )
    os.chmod(dtc, 0o755)
    return dtc


def _build_signed_sysupgrade_tar(
    dest_tar: Path,
    priv_pem: Path,
    pub_pem: Path,
    *,
    board: str = "am1-s9",
    kernel_payload: bytes = b"WP40-KERNEL-BYTES" * 64,
    dtb_payload: bytes = b"WP40-DTB-BYTES" * 32,
    root_payload: bytes = b"hsqs" + b"\x00" * 4092,
    tamper_sha256sums: bool = False,
    tamper_manifest_sig: bool = False,
) -> dict[str, str]:
    """Create a real sysupgrade tar passing verify_sysupgrade_signature.sh."""
    fit_bytes = _build_fdt_fit(kernel_payload, dtb_payload)
    k_sha = _sha256_bytes(fit_bytes)
    r_sha = _sha256_bytes(root_payload)
    subdir = f"sysupgrade-{board}"

    with tempfile.TemporaryDirectory(prefix="wp40-tar-") as td:
        tdir = Path(td) / subdir
        tdir.mkdir()
        meta_bytes = f"board={board}\nversion=0.11.0-rc.1\n".encode("utf-8")
        pub_bytes = pub_pem.read_bytes()
        (tdir / "kernel").write_bytes(fit_bytes)
        (tdir / "root").write_bytes(root_payload)
        (tdir / "METADATA").write_bytes(meta_bytes)
        (tdir / "release_ed25519.pub").write_bytes(pub_bytes)
        sums_k = ("0" * 64) if tamper_sha256sums else k_sha
        sums_txt = f"{sums_k}  kernel\n{r_sha}  root\n"
        (tdir / "SHA256SUMS").write_text(sums_txt, encoding="utf-8")

        manifest = {
            "schema": 1,
            "manifest_profile": "dcentos.sysupgrade-authority/v1",
            "product": "DCENT_OS",
            "package_type": "sysupgrade",
            "board": board,
            "board_target": board,
            "version": "0.11.0-rc.1",
            "status": "signed_release",
            "artifact_maturity": "experimental",
            "installable": True,
            "payloads": {
                "kernel": {"path": f"{subdir}/kernel", "size": len(fit_bytes), "sha256": k_sha},
                "rootfs": {"path": f"{subdir}/root", "size": len(root_payload), "sha256": r_sha},
                "metadata": {"path": f"{subdir}/METADATA", "size": len(meta_bytes), "sha256": _sha256_bytes(meta_bytes)},
                "verification_key": {"path": f"{subdir}/release_ed25519.pub", "size": len(pub_bytes), "sha256": _sha256_bytes(pub_bytes)},
            },
        }
        man_path = tdir / "MANIFEST.json"
        man_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        sig_path = tdir / "MANIFEST.sig"
        _ed25519_sign(man_path, priv_pem, sig_path)
        if tamper_manifest_sig:
            raw = bytearray(sig_path.read_bytes())
            raw[0] ^= 0xFF
            sig_path.write_bytes(bytes(raw))

        with tarfile.open(dest_tar, "w") as tf:
            dir_info = tarfile.TarInfo(f"{subdir}/")
            dir_info.type = tarfile.DIRTYPE
            dir_info.mode = 0o755
            tf.addfile(dir_info)
            for member in sorted(tdir.iterdir()):
                tf.add(member, arcname=f"{subdir}/{member.name}")

    tar_sha = _sha256_file(dest_tar)
    detached_sig = Path(str(dest_tar) + ".sig")
    _ed25519_sign(dest_tar, priv_pem, detached_sig)
    return {
        "tar_sha256": tar_sha,
        "detached_sig": str(detached_sig),
        "kernel_payload_sha256": _sha256_bytes(kernel_payload),
        "root_payload_sha256": r_sha,
    }


def _make_valid_guest_transcript(
    *,
    nonce: str,
    board: str = "am1-s9",
    elf_sha: str,
    pid_before: int = 412,
    pid_after: int = 412,
    start_before: int = 12345,
    start_after: int = 12345,
    http_status: int = 200,
    http_body: Optional[dict] = None,
    rss_kib: int = 12000,
    hwm_kib: int = 12500,
    include_boot_complete: bool = True,
    include_daemon_log: bool = True,
    launch_mode: str = "init_service",
    echo_only: bool = False,
) -> str:
    if http_body is None:
        http_body = {
            "daemon": "dcentrald",
            "version": "0.11.0",
            "board_target": board,
            "uptime_s": 42,
            "state": "idle",
        }
    parts = [
        "Linux version 4.4.0-xilinx #1 SMP PREEMPT",
        "VFS: Mounted root (squashfs filesystem) readonly on device 179:2",
        "DCENTos Init starting",
    ]
    if include_boot_complete:
        parts.append("Boot complete. Entering main loop.")
    else:
        parts.append("/ # ")

    sep = "\\t" if echo_only else "\t"

    def block(tag: str, body: str) -> str:
        return f"WP40_BEGIN{sep}{nonce}{sep}{tag}\n{body}\nWP40_END{sep}{nonce}{sep}{tag}"

    parts.append(block("board_target", board))
    parts.append(block("launch_mode", launch_mode))
    parts.append(block("pid_before", f"PID{sep}{pid_before}{sep}START{sep}{start_before}"))
    parts.append(block("exe_sha256", f"{elf_sha}  /proc/{pid_before}/exe"))
    http_text = f"HTTP/1.1 {http_status} OK\nContent-Type: application/json\n\n{json.dumps(http_body)}"
    parts.append(block("http_status", http_text))
    if rss_kib is not None:
        mem_lines = [f"Name:\tdcentrald", f"Pid:\t{pid_before}", f"VmRSS:\t{rss_kib} kB"]
        if hwm_kib is not None:
            mem_lines.append(f"VmHWM:\t{hwm_kib} kB")
        parts.append(block("proc_status_1", "\n".join(mem_lines)))
    parts.append(block("pid_after", f"PID{sep}{pid_after}{sep}START{sep}{start_after}"))
    if include_daemon_log:
        parts.append(block("daemon_log", f"2026-12-15T00:00:01Z INFO dcentrald v0.11.0 HTTP :8080 ready"))
    parts.append("=== MODE-EVIDENCE-END ===")
    return "\n".join(parts) + "\n"


def _copy_boot_sweep_fixture(dst: Path) -> tuple[Path, Path]:
    """Create an isolated private copy of boot-sweep for behavioral tests."""
    bs = dst / "boot-sweep"
    bs.mkdir(parents=True)
    for name in ("sweep.py", "prepare_sku.sh", "boot_session.py", "prune_dtb.py"):
        shutil.copy2(BOOT_SWEEP / name, bs / name)
    harness_copy = dst / "harness"
    harness_copy.mkdir(parents=True)
    shutil.copy2(HARNESS_DIR / "release_qualification.py", harness_copy / "release_qualification.py")
    scratch = bs / "scratch"
    scratch.mkdir()
    return bs, scratch


# ---------------------------------------------------------------------------
# 1. test_failed_session_cannot_replay_success
# ---------------------------------------------------------------------------

def test_failed_session_cannot_replay_success():
    """Prep failure, nonzero child, and timeout must NEVER replay seeded green results."""
    with tempfile.TemporaryDirectory(prefix="wp40-stale-") as td:
        root = Path(td)
        bs, scratch = _copy_boot_sweep_fixture(root)
        bt = "am1-s9"
        sku = scratch / bt
        sku.mkdir()
        elf_sha = "a" * 64
        cand_sha = "b" * 64

        (scratch / "inventory.json").write_text(json.dumps({
            "capsules": [{
                "board_target": bt,
                "release_name": "DCENTOS_XIL1_S9_test",
                "artifact": "s9.tar",
                "family": "am1",
                "artifact_kind": "sysupgrade-tar",
                "sha256": cand_sha,
                "expected_daemon_sha256": elf_sha,
                "rss_budget_kib": 32768,
            }],
        }), encoding="utf-8")

        def seed_prior_green():
            # Seed green result.json, transcript, aggregate row, and PREP_OK WITH sd-boot.img MISSING!
            (sku / "prep.json").write_text(json.dumps({
                "board_target": bt, "family": "am1", "artifact_kind": "sysupgrade-tar",
                "bootargs": "console=ttyPS0", "root": "/dev/mmcblk0", "console_slot": "first",
                "kernel": "kernel.img", "dtb": "pruned.dtb", "sd": "sd-boot.img",
                "source_sha256": cand_sha, "status": "PREP_OK",
            }), encoding="utf-8")
            (sku / "sd-boot.img").unlink(missing_ok=True)
            nonce = "deadbeef01020304"
            (sku / f"session-{bt}.log").write_text(
                _make_valid_guest_transcript(nonce=nonce, board=bt, elf_sha=elf_sha, rss_kib=12000),
                encoding="utf-8",
            )
            (sku / "result.json").write_text(json.dumps({
                "board_target": bt, "boot_complete": True, "kernel_banner": "Linux version 4.4",
                "probe_nonce": nonce, "qemu_rc": 0, "timed_out": False, "clean_stop": True,
                "expected_elf_sha256": elf_sha, "rss_budget_kib": 32768,
            }), encoding="utf-8")
            (scratch / "results.json").write_text(json.dumps({
                bt: {"board_target": bt, "boot_complete": True, "verdict": "USERSPACE-BOOT-OK"}
            }), encoding="utf-8")

        env = dict(os.environ, SWEEP_SKIP_LOAD_WAIT="1", EMU_TWIN_HARNESS_DIR=str(HARNESS_DIR))

        # Case A: preparation failure (sd-boot.img missing forces re-prep, which exits 7)
        seed_prior_green()
        (bs / "prepare_sku.sh").write_text("#!/usr/bin/env bash\necho prep-boom >&2\nexit 7\n")
        (bs / "boot_session.py").write_text("import sys; sys.exit(0)\n")
        p = subprocess.run([sys.executable, str(bs / "sweep.py"), bt], cwd=bs, env=env, capture_output=True, text=True)
        assert p.returncode != 0, f"prep failure must exit nonzero, got 0: {p.stdout}"
        res = json.loads((scratch / "results.json").read_text())
        assert res[bt]["verdict"] == "PREP-FAILED" and res[bt]["boot_complete"] is False

        # Case B: nonzero session child (must NOT replay seeded result.json!)
        seed_prior_green()
        (sku / "kernel.img").write_bytes(b"k")
        (sku / "pruned.dtb").write_bytes(b"d")
        (sku / "sd-boot.img").write_bytes(b"s" * 1024)
        (bs / "prepare_sku.sh").write_text("#!/usr/bin/env bash\nexit 0\n")
        (bs / "boot_session.py").write_text("import sys; print('child failed'); sys.exit(42)\n")
        p = subprocess.run([sys.executable, str(bs / "sweep.py"), bt], cwd=bs, env=env, capture_output=True, text=True)
        assert p.returncode != 0, f"nonzero child must exit nonzero: {p.stdout}"
        res = json.loads((scratch / "results.json").read_text())
        assert res[bt]["verdict"] == "SESSION-FAILED" and res[bt]["boot_complete"] is False
        assert not (sku / "result.json").exists(), "stale result.json must be invalidated before retry"

        # Case C: timeout (must NOT replay seeded result.json!)
        seed_prior_green()
        (sku / "kernel.img").write_bytes(b"k")
        (sku / "pruned.dtb").write_bytes(b"d")
        (sku / "sd-boot.img").write_bytes(b"s" * 1024)
        (bs / "boot_session.py").write_text("import time; time.sleep(10)\n")
        import sweep as sweep_mod
        rc_tmo = sweep_mod.run_inventory_sweep([bt], here=bs, scratch=scratch, session_timeout_s=1)
        assert rc_tmo != 0, "session timeout must return nonzero"
        res = json.loads((scratch / "results.json").read_text())
        assert res[bt]["verdict"] == "SESSION-TIMEOUT" and res[bt]["boot_complete"] is False

        # Case D: subsequent valid retry produces FRESH evidence and passes
        fresh_nonce = "cafebabe99887766"
        fresh_transcript = _make_valid_guest_transcript(nonce=fresh_nonce, board=bt, elf_sha=elf_sha, rss_kib=16000)
        (bs / "boot_session.py").write_text(
            "import json, os, sys\n"
            "from pathlib import Path\n"
            "bt = sys.argv[1]\n"
            "sku = Path(os.environ['SWEEP_SKU_DIR'])\n"
            f"(sku / f'session-{{bt}}.log').write_text({fresh_transcript!r}, encoding='utf-8')\n"
            "(sku / 'result.json').write_text(json.dumps({\n"
            f"  'board_target': bt, 'boot_complete': True, 'kernel_banner': 'Linux version 4.4',\n"
            f"  'probe_nonce': {fresh_nonce!r}, 'qemu_rc': 0, 'timed_out': False, 'clean_stop': True,\n"
            f"  'expected_elf_sha256': {elf_sha!r}, 'rss_budget_kib': 32768,\n"
            "}), encoding='utf-8')\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        rc_ok = sweep_mod.run_inventory_sweep([bt], here=bs, scratch=scratch, session_timeout_s=30)
        assert rc_ok == 0, f"valid retry must pass, got rc={rc_ok}"
        res = json.loads((scratch / "results.json").read_text())
        assert res[bt]["verdict"] == "PASS" and res[bt]["rss_kib"] == 16000


# ---------------------------------------------------------------------------
# 2. test_candidate_bytes_are_admitted_before_boot
# ---------------------------------------------------------------------------

def test_candidate_bytes_are_admitted_before_boot():
    """Verify candidate byte/signature/prefix custody before boot; reject stale media A when B is declared."""
    import release_qualification as rq
    import sweep as sweep_mod

    with tempfile.TemporaryDirectory(prefix="wp40-admit-") as td:
        root = Path(td)
        bs, scratch = _copy_boot_sweep_fixture(root)
        bt = "am1-s9"
        elf_sha = "c" * 64
        priv_good, pub_good = _make_ed25519_keypair(root, "good")
        priv_wrong, pub_wrong = _make_ed25519_keypair(root, "wrong")

        tar_a = root / "cand-a.tar"
        meta_a = _build_signed_sysupgrade_tar(tar_a, priv_good, pub_good, kernel_payload=b"KERN-A" * 64)
        tar_b = root / "cand-b.tar"
        meta_b = _build_signed_sysupgrade_tar(tar_b, priv_good, pub_good, kernel_payload=b"KERN-B" * 64)

        # Prepared scratch holds medium A with PREP_OK while inventory declares candidate B
        sku = scratch / bt
        sku.mkdir()
        (sku / "kernel.img").write_bytes(b"KERN-A" * 64)
        (sku / "pruned.dtb").write_bytes(b"DTB-A")
        (sku / "sd-boot.img").write_bytes(b"SD-A" * 256)
        (sku / "prep.json").write_text(json.dumps({
            "board_target": bt, "family": "am1", "artifact_kind": "sysupgrade-tar",
            "bootargs": "console=ttyPS0", "root": "/dev/mmcblk0", "console_slot": "first",
            "kernel": "kernel.img", "dtb": "pruned.dtb", "sd": "sd-boot.img",
            "source_sha256": meta_a["tar_sha256"],
            "status": "PREP_OK",
        }), encoding="utf-8")

        launched_marker = root / "launched.txt"
        (bs / "boot_session.py").write_text(
            f"from pathlib import Path; Path({str(launched_marker)!r}).write_text('LAUNCHED')\n",
            encoding="utf-8",
        )
        # Fake prepare_sku that records CANDIDATE_SHA256 it was called with, then fails so launch doesn't run on A
        prep_seen = root / "prep_seen.txt"
        (bs / "prepare_sku.sh").write_text(
            f"#!/usr/bin/env bash\necho \"${{CANDIDATE_SHA256:-none}}\" > {str(prep_seen)!r}\nexit 9\n",
            encoding="utf-8",
        )

        # Declare B in inventory -> sweep MUST NOT reuse prepared A or launch session on A!
        (scratch / "inventory.json").write_text(json.dumps({
            "capsules": [{
                "board_target": bt,
                "family": "am1",
                "artifact_kind": "sysupgrade-tar",
                "path": str(tar_b),
                "sha256": meta_b["tar_sha256"],
                "sig_path": meta_b["detached_sig"],
                "trusted_pubkey_pem": str(pub_good),
                "allow_fixture_pubkey": True,
                "expected_daemon_sha256": elf_sha,
                "rss_budget_kib": 32768,
            }],
        }), encoding="utf-8")
        rc = sweep_mod.run_inventory_sweep([bt], here=bs, scratch=scratch, allow_fixture_pubkey=True)
        assert rc != 0
        assert not launched_marker.exists(), "sweep must never launch session on stale prepared medium A"
        assert prep_seen.read_text().strip() == meta_b["tar_sha256"]

        # Positive signed tar admission control
        entry_ok = {
            "board_target": bt,
            "artifact_path": str(tar_b),
            "artifact_kind": "sysupgrade-tar",
            "sha256": meta_b["tar_sha256"],
            "size": tar_b.stat().st_size,
            "sig_path": meta_b["detached_sig"],
        }
        adm = rq.admit_candidate_artifact(entry_ok, root / "st-ok", trusted_pubkey_pem=pub_good, allow_fixture_pubkey=True)
        assert adm["sha256"] == meta_b["tar_sha256"] and adm["inner_tar_verified"] is True

        # 1. Changed same-name image -> rejected at admission
        tampered = root / "cand-tampered.tar"
        shutil.copyfile(tar_b, tampered)
        raw = bytearray(tampered.read_bytes())
        raw[-1] ^= 0x01
        tampered.write_bytes(bytes(raw))
        shutil.copyfile(meta_b["detached_sig"], str(tampered) + ".sig")
        try:
            rq.admit_candidate_artifact(
                dict(entry_ok, artifact_path=str(tampered)), root / "st-tampered",
                trusted_pubkey_pem=pub_good, allow_fixture_pubkey=True,
            )
            raise AssertionError("changed same-name image must fail admission")
        except rq.QualificationError as exc:
            assert exc.stage == "admission"

        # 2. Wrong signer -> rejected at signature stage
        try:
            rq.admit_candidate_artifact(
                entry_ok, root / "st-wrongkey", trusted_pubkey_pem=pub_wrong, allow_fixture_pubkey=True,
            )
            raise AssertionError("wrong signer must fail")
        except rq.QualificationError as exc:
            assert exc.stage == "signature"

        # 3. Missing detached signature -> rejected
        tar_nosig = root / "nosig.tar"
        shutil.copyfile(tar_b, tar_nosig)
        try:
            rq.admit_candidate_artifact(
                dict(entry_ok, artifact_path=str(tar_nosig), sig_path=str(root / "missing.sig")),
                root / "st-nosig", trusted_pubkey_pem=pub_good, allow_fixture_pubkey=True,
            )
            raise AssertionError("missing detached signature must fail")
        except rq.QualificationError as exc:
            assert exc.stage == "signature"

        # 4. Bad inner tar MANIFEST.sig -> rejected at tar-verify stage
        tar_badsig = root / "bad-inner-sig.tar"
        meta_badsig = _build_signed_sysupgrade_tar(tar_badsig, priv_good, pub_good, tamper_manifest_sig=True)
        try:
            rq.admit_candidate_artifact(
                {
                    "board_target": bt,
                    "artifact_path": str(tar_badsig),
                    "artifact_kind": "sysupgrade-tar",
                    "sha256": meta_badsig["tar_sha256"],
                    "sig_path": meta_badsig["detached_sig"],
                },
                root / "st-badsig", trusted_pubkey_pem=pub_good, allow_fixture_pubkey=True,
            )
            raise AssertionError("bad inner tar signature must fail")
        except rq.QualificationError as exc:
            assert exc.stage == "tar-verify"

        # 5. Bad payload SHA256SUMS -> prepare_sku.sh exits FATAL nonzero (never prints '(no SHA256SUMS)'!)
        tar_badsum = root / "bad-sha256sums.tar"
        meta_badsum = _build_signed_sysupgrade_tar(tar_badsum, priv_good, pub_good, tamper_sha256sums=True)
        fake_bin = root / "bin"
        fake_bin.mkdir()
        dtc_bin = _write_fake_dtc(fake_bin)
        prep_env = dict(os.environ)
        prep_env.update({
            "SKU_DIR": str(root / "sku-badsum"),
            "CANDIDATE_SRC": str(tar_badsum),
            "CANDIDATE_SHA256": meta_badsum["tar_sha256"],
            "CANDIDATE_KIND": "sysupgrade-tar",
            "CANDIDATE_FAMILY": "am1",
            "DTC_BIN": str(dtc_bin),
            "PREP_RELEASE_MODE": "1",
        })
        prep_env.pop("INITRD", None)
        p_bad = subprocess.run(
            ["bash", str(BOOT_SWEEP / "prepare_sku.sh"), bt],
            cwd=BOOT_SWEEP, env=prep_env, capture_output=True, text=True,
        )
        assert p_bad.returncode != 0, f"bad SHA256SUMS must be fatal: {p_bad.stdout}"

        # 6. Swapped prepared root / wrong padded copy prefix -> rejected
        sd_src = root / "sd-valid.img"
        sd_bytes = b"SD-VALID-PREFIX" * 2048
        sd_src.write_bytes(sd_bytes)
        sd_sig = _ed25519_sign(sd_src, priv_good, Path(str(sd_src) + ".sig"))
        sd_adm = rq.admit_candidate_artifact(
            {
                "board_target": "am2-s17p",
                "artifact_path": str(sd_src),
                "artifact_kind": "native-sd-image",
                "sha256": _sha256_bytes(sd_bytes),
                "size": len(sd_bytes),
                "sig_path": str(sd_sig),
            },
            root / "st-sd-ok", trusted_pubkey_pem=pub_good, allow_fixture_pubkey=True,
        )
        assert sd_adm["sha256"] == _sha256_bytes(sd_bytes)
        padded_ok = root / "sd-padded-ok.img"
        padded_ok.write_bytes(sd_bytes + b"\x00" * 4096)
        rq.verify_padded_sd_copy(padded_ok, len(sd_bytes), _sha256_bytes(sd_bytes))

        padded_bad = root / "sd-padded-bad.img"
        padded_bad.write_bytes(b"X" + sd_bytes[1:] + b"\x00" * 4096)
        try:
            rq.verify_padded_sd_copy(padded_bad, len(sd_bytes), _sha256_bytes(sd_bytes))
            raise AssertionError("padded copy with wrong prefix must fail")
        except rq.QualificationError as exc:
            assert exc.stage == "sd-prefix"

        # 7. Production key registry rejects fixture key unless explicitly opted in
        try:
            rq.admit_candidate_artifact(entry_ok, root / "st-prod-trust", trusted_pubkey_pem=pub_good, allow_fixture_pubkey=False)
            raise AssertionError("fixture key must be rejected by production trust root")
        except rq.QualificationError as exc:
            assert exc.stage == "trust"


# ---------------------------------------------------------------------------
# 3. test_tar_preparation_has_no_initrd
# ---------------------------------------------------------------------------

def test_tar_preparation_has_no_initrd():
    """Tar preparation with INITRD unset must succeed, publish prep.json with initrd=None, and avoid loop11."""
    prep_src = (BOOT_SWEEP / "prepare_sku.sh").read_text(encoding="utf-8")
    assert "LOOP=loop11" not in prep_src, "hardcoded loop11 must be removed from prepare_sku.sh"
    assert "losetup " not in prep_src, "prepare_sku.sh must use FAT byte offsets + mtools, not losetup"

    with tempfile.TemporaryDirectory(prefix="wp40-tar-prep-") as td:
        root = Path(td)
        priv, pub = _make_ed25519_keypair(root, "prep")
        kernel_bytes = b"WP40-TAR-KERNEL-" * 64
        dtb_bytes = b"WP40-TAR-DTB-" * 32
        root_bytes = b"hsqs" + b"R" * 8188
        tar_path = root / "am1-s9-fixture.tar"
        meta = _build_signed_sysupgrade_tar(
            tar_path, priv, pub,
            board="am1-s9",
            kernel_payload=kernel_bytes,
            dtb_payload=dtb_bytes,
            root_payload=root_bytes,
        )
        fake_bin = root / "bin"
        fake_bin.mkdir()
        dtc_bin = _write_fake_dtc(fake_bin)
        sku_dir = root / "attempt-sku"

        env = dict(os.environ)
        env.pop("INITRD", None)
        env.update({
            "SKU_DIR": str(sku_dir),
            "CANDIDATE_SRC": str(tar_path),
            "CANDIDATE_SHA256": meta["tar_sha256"],
            "CANDIDATE_KIND": "sysupgrade-tar",
            "CANDIDATE_FAMILY": "am1",
            "DTC_BIN": str(dtc_bin),
            "PREP_RELEASE_MODE": "1",
        })
        proc = subprocess.run(
            ["bash", str(BOOT_SWEEP / "prepare_sku.sh"), "am1-s9"],
            cwd=BOOT_SWEEP, env=env, capture_output=True, text=True,
        )
        assert proc.returncode == 0, f"prepare_sku.sh failed with INITRD unset:\n{proc.stdout}\n{proc.stderr}"
        prep = json.loads((sku_dir / "prep.json").read_text(encoding="utf-8"))
        assert prep["status"] == "PREP_OK"
        assert prep["initrd"] is None
        assert prep["initrd_sha256"] is None
        assert prep["kernel_sha256"] == meta["kernel_payload_sha256"]
        assert prep["root_sha256"] == meta["root_payload_sha256"]
        assert prep["sd_prefix_sha256"] == meta["root_payload_sha256"]
        assert prep["source_sha256"] == meta["tar_sha256"]


# ---------------------------------------------------------------------------
# 4. test_boot_requires_daemon_http_and_rss
# ---------------------------------------------------------------------------

def test_boot_requires_daemon_http_and_rss():
    """Verify exact daemon ELF, live PID, loopback HTTP 200, and VmRSS <= budget controls."""
    import boot_bbb_release
    import boot_session
    import sweep as sweep_mod

    nonce = "1122334455667788"
    elf_sha = "d" * 64
    budget = 24576

    def eval_variant(**kwargs):
        qemu_rc = kwargs.pop("qemu_rc", 0)
        timed_out = kwargs.pop("timed_out", False)
        clean_stop = kwargs.pop("clean_stop", True)
        budget_arg = kwargs.pop("budget_arg", budget)
        kwargs.setdefault("elf_sha", elf_sha)
        tr = _make_valid_guest_transcript(nonce=nonce, board="am1-s9", **kwargs)
        obs = boot_session.parse_transcript_observations(
            tr, nonce=nonce, qemu_rc=qemu_rc, timed_out=timed_out, clean_stop=clean_stop
        )
        return boot_session.evaluate_session_result(
            obs, expected_elf_sha256=elf_sha, rss_budget_kib=budget_arg, expected_board_target="am1-s9"
        )

    # Positive control: exact ceiling PASS (rss == budget)
    exact = eval_variant(rss_kib=budget, hwm_kib=budget + 100)
    assert exact["verdict"] == "PASS", exact
    assert exact["evaluation"]["rss_kib"] == budget
    assert exact["evaluation"]["vm_hwm_kib"] == budget + 100
    assert exact["evaluation"]["http_status"] == 200

    # Negative controls: each one independently MUST fail!
    cases = [
        ("prompt_only", dict(include_boot_complete=False)),
        ("echo_only", dict(echo_only=True)),
        ("banner_only_no_log", dict(include_daemon_log=False)),
        ("wrong_elf_sha", dict(elf_sha="e" * 64)),
        ("dead_or_replaced_pid", dict(pid_before=412, pid_after=999)),
        ("pid_reused_start_ticks", dict(start_before=100, start_after=200)),
        ("http_503", dict(http_status=503)),
        ("unrelated_http_200", dict(http_body={"unrelated": "hello"})),
        ("missing_rss", dict(rss_kib=None)),
        ("zero_rss", dict(rss_kib=0)),
        ("missing_budget", dict(budget_arg=None)),
        ("rss_one_kib_over_budget", dict(rss_kib=budget + 1)),
        ("forced_timeout_after_markers", dict(timed_out=True)),
        ("nonzero_qemu_exit", dict(qemu_rc=1)),
    ]
    for label, kw in cases:
        res = eval_variant(**kw)
        assert res["verdict"] != "PASS", f"{label} unexpectedly passed: {res}"

    # Verify sweep.py parse_session rejects marker-only result.json (red on base sweep.py:55,112)
    with tempfile.TemporaryDirectory(prefix="wp40-parse-") as td:
        sku = Path(td)
        (sku / "session-am1-s9.log").write_text(
            "Linux version 4.4\nDCENTos Init\nBoot complete. Entering main loop.\n",
            encoding="utf-8",
        )
        (sku / "result.json").write_text(json.dumps({
            "board_target": "am1-s9", "boot_complete": True, "kernel_banner": "Linux version 4.4",
        }), encoding="utf-8")
        row = sweep_mod.parse_session("am1-s9", sku_dir=sku, expected_elf_sha256=elf_sha, rss_budget_kib=budget)
        assert row["verdict"] != "PASS" and row["boot_complete"] is False

        # Verify boot_sd_mode.sh rejects marker-only log missing MODE-EVIDENCE-END
        marker_only = sku / "sd-marker-only.log"
        marker_only.write_text(
            "VFS: Mounted root (squashfs filesystem) readonly on device 179:2\n"
            "DCENTos Init\nBoot complete. Entering main loop.\n",
            encoding="utf-8",
        )
        p_fail = subprocess.run(
            [
                "bash", str(QEMU_DIR / "boot_sd_mode.sh"),
                "--evaluate-log", str(marker_only),
                "--expected-elf-sha256", elf_sha,
                "--rss-budget-kib", str(budget),
                "--expected-board", "am1-s9",
            ],
            capture_output=True, text=True,
        )
        assert p_fail.returncode != 0, "boot_sd_mode qualification must reject missing guest evidence block"

        # Positive boot_sd_mode.sh qualification evaluation
        full_sd_log = sku / "sd-full.log"
        full_sd_log.write_text(
            _make_valid_guest_transcript(nonce=nonce, board="am1-s9", elf_sha=elf_sha, rss_kib=budget),
            encoding="utf-8",
        )
        p_ok = subprocess.run(
            [
                "bash", str(QEMU_DIR / "boot_sd_mode.sh"),
                "--evaluate-log", str(full_sd_log),
                "--expected-elf-sha256", elf_sha,
                "--rss-budget-kib", str(budget),
                "--expected-board", "am1-s9",
            ],
            env=dict(os.environ, EVAL_PROBE_NONCE=nonce, EVAL_QEMU_RC="0"),
            capture_output=True, text=True,
        )
        assert p_ok.returncode == 0, f"valid boot_sd_mode log failed: {p_ok.stdout}\n{p_ok.stderr}"

        # Verify boot_bbb_release.py keeps storage-unavailable recovery init honest (never PASS)
        bbb_res = boot_bbb_release.evaluate_bbb_transcript(
            "Linux version 4.19\nUnpacking initramfs...\nRun /init as init process\nSD storage unavailable\n",
            expected_elf_sha256=elf_sha,
            rss_budget_kib=budget,
        )
        assert bbb_res["verdict"] == "RECOVERY-ONLY" and bbb_res["first_missing_milestone"] == "sd_storage_mount"


# ---------------------------------------------------------------------------
# 5. test_coverage_uses_the_complete_release_tuple
# ---------------------------------------------------------------------------

def test_coverage_uses_the_complete_release_tuple():
    """Two am1-s9 origins/routes sharing one asset must yield two distinct attributed receipts."""
    import release_qualification as rq
    import sweep as sweep_mod

    with tempfile.TemporaryDirectory(prefix="wp40-tuple-") as td:
        root = Path(td)
        bs, scratch = _copy_boot_sweep_fixture(root)
        priv, pub = _make_ed25519_keypair(root, "tuple")
        tar_path = root / "DCENTOS_XIL1_S9_0110.tar"
        meta = _build_signed_sysupgrade_tar(tar_path, priv, pub)
        sha = meta["tar_sha256"]
        elf_sha = "f" * 64
        freeze = "1" * 40
        rc_id = "v0.11.0-rc.1"

        tuple_a = {
            "board_target": "am1-s9",
            "starting_firmware": "stock",
            "route_kind": "first_install_stock",
            "sha256": sha,
            "channel": "beta",
            "source_commit": freeze,
            "rc": rc_id,
            "adapter": "zynq-boot-sweep",
            "artifact_kind": "sysupgrade-tar",
            "artifact_path": str(tar_path),
            "sig_path": meta["detached_sig"],
            "expected_daemon_sha256": elf_sha,
            "rss_budget_kib": 32768,
            "allow_fixture_pubkey": True,
            "trusted_pubkey_pem": str(pub),
        }
        tuple_b = dict(
            tuple_a,
            starting_firmware="DCENT Drop-1",
            route_kind="ota_self_update",
        )

        # Put BOTH am1-s9 tuples in ordinary scratch/inventory.json and run sweep.py am1-s9
        (scratch / "inventory.json").write_text(json.dumps({"capsules": [tuple_a, tuple_b]}), encoding="utf-8")

        nonce = "abcdef0123456789"
        tr_ok = _make_valid_guest_transcript(nonce=nonce, board="am1-s9", elf_sha=elf_sha, rss_kib=14000)
        # Stub prepare_sku and boot_session inside private fixture dir
        (bs / "prepare_sku.sh").write_text(
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "mkdir -p \"$SKU_DIR\"\n"
            "printf k > \"$SKU_DIR/kernel.img\"\n"
            "printf d > \"$SKU_DIR/pruned.dtb\"\n"
            "printf s > \"$SKU_DIR/sd-boot.img\"\n"
            "python3 -c \"import json,os; json.dump({'board_target':os.sys.argv[1],'family':'am1','artifact_kind':'sysupgrade-tar','bootargs':'console=ttyPS0','root':'/dev/mmcblk0','console_slot':'first','kernel':'kernel.img','dtb':'pruned.dtb','sd':'sd-boot.img','source_sha256':os.environ['CANDIDATE_SHA256'],'status':'PREP_OK'}, open(os.environ['SKU_DIR']+'/prep.json','w'))\" \"$1\"\n",
            encoding="utf-8",
        )
        (bs / "boot_session.py").write_text(
            "import json, os, sys\n"
            "from pathlib import Path\n"
            "bt = sys.argv[1]\n"
            "sku = Path(os.environ['SWEEP_SKU_DIR'])\n"
            f"(sku / f'session-{{bt}}.log').write_text({tr_ok!r}, encoding='utf-8')\n"
            "(sku / 'result.json').write_text(json.dumps({\n"
            f"  'board_target': bt, 'boot_complete': True, 'kernel_banner': 'Linux version 4.4',\n"
            f"  'probe_nonce': {nonce!r}, 'qemu_rc': 0, 'timed_out': False, 'clean_stop': True,\n"
            f"  'expected_elf_sha256': {elf_sha!r}, 'rss_budget_kib': 32768,\n"
            "}), encoding='utf-8')\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )

        rc = sweep_mod.run_inventory_sweep(["am1-s9"], here=bs, scratch=scratch, allow_fixture_pubkey=True)
        assert rc == 0
        agg = json.loads((scratch / "results.json").read_text(encoding="utf-8"))
        assert len(agg) == 2, f"expected 2 distinct tuple keys, got {list(agg.keys())}"
        routes_seen = {(v["starting_firmware"], v["route_kind"]) for v in agg.values()}
        assert routes_seen == {("stock", "first_install_stock"), ("DCENT Drop-1", "ota_self_update")}

        # Coverage reconciliation negative controls: missing, swapped, duplicate, stale rc, undeclared adapter
        rec_a = {**tuple_a, "verdict": "PASS", "failure_stage": None, "failure_reason": None}
        rec_b = {**tuple_b, "verdict": "PASS", "failure_stage": None, "failure_reason": None}
        cov_ok = rq.reconcile_coverage(
            [tuple_a, tuple_b],
            [(Path("a.json"), rec_a), (Path("b.json"), rec_b)],
            expected_source_commit=freeze, expected_rc=rc_id,
        )
        assert cov_ok["verdict"] == "PASS" and cov_ok["passed_count"] == 2

        # Missing tuple B (board-level success on A cannot cover B!)
        cov_miss = rq.reconcile_coverage(
            [tuple_a, tuple_b], [(Path("a.json"), rec_a)],
            expected_source_commit=freeze, expected_rc=rc_id,
        )
        assert cov_miss["verdict"] == "FAIL" and len(cov_miss["missing_tuples"]) == 1

        # Duplicated receipt A
        cov_dup = rq.reconcile_coverage(
            [tuple_a, tuple_b], [(Path("a1.json"), rec_a), (Path("a2.json"), rec_a)],
            expected_source_commit=freeze, expected_rc=rc_id,
        )
        assert cov_dup["verdict"] == "FAIL"

        # Stale RC
        cov_stale = rq.reconcile_coverage(
            [tuple_a, tuple_b],
            [(Path("a.json"), rec_a), (Path("b.json"), dict(rec_b, rc="v0.11.0-rc.0"))],
            expected_source_commit=freeze, expected_rc=rc_id,
        )
        assert cov_stale["verdict"] == "FAIL"

        # Undeclared adapter
        cov_bad_adapter = rq.reconcile_coverage(
            [tuple_a, tuple_b],
            [(Path("a.json"), rec_a), (Path("b.json"), dict(rec_b, adapter="mystery-emu"))],
            expected_source_commit=freeze, expected_rc=rc_id,
        )
        assert cov_bad_adapter["verdict"] == "FAIL"

        # Failed attempt retained explicitly in coverage report
        cov_fail = rq.reconcile_coverage(
            [tuple_a, tuple_b],
            [(Path("a.json"), rec_a), (Path("b.json"), dict(rec_b, verdict="FAIL", failure_stage="http", failure_reason="503"))],
            expected_source_commit=freeze, expected_rc=rc_id,
        )
        assert cov_fail["verdict"] == "FAIL" and len(cov_fail["failed_attempts"]) == 1

        # End-to-end RG-15 integration check against check_release_gates.py
        wp40_out = root / "wp40-out"
        inputs_file = root / "INPUTS.json"
        inputs_file.write_text(json.dumps({
            "schema": "dcentos-wp40-inputs/v1",
            "source_commit": freeze,
            "rc": rc_id,
            "tuples": [tuple_a, tuple_b],
        }), encoding="utf-8")
        channels_file = root / "CHANNELS.json"
        channels_file.write_text(json.dumps({
            "rows": [
                {
                    "board_target": "am1-s9", "starting_firmware": "stock",
                    "route_kind": "first_install_stock", "sha256": sha,
                    "source_commit": freeze, "channel": "beta",
                    "hashes": True, "rss_budget_kib": 32768,
                },
                {
                    "board_target": "am1-s9", "starting_firmware": "DCENT Drop-1",
                    "route_kind": "ota_self_update", "sha256": sha,
                    "source_commit": freeze, "channel": "beta",
                    "hashes": True, "rss_budget_kib": 32768,
                },
            ]
        }), encoding="utf-8")
        (root / "FREEZE").write_text(freeze + "\n", encoding="utf-8")

        def fake_adapter(entry, attempt_dir, _admission):
            log_file = attempt_dir / "session.log"
            log_file.write_text(tr_ok, encoding="utf-8")
            obs = rq.parse_transcript_observations(tr_ok, nonce=nonce, qemu_rc=0, timed_out=False, clean_stop=True)
            ev = rq.evaluate_guest_observation(
                obs, expected_elf_sha256=elf_sha, rss_budget_kib=32768, expected_board_target="am1-s9"
            )
            return ev, [log_file]

        rc_rel = sweep_mod.run_release_campaign(
            inputs_path=inputs_file, out_dir=wp40_out, channels_path=channels_file,
            trusted_pubkey_pem=pub, allow_fixture_pubkey=True, adapter_runner=fake_adapter,
        )
        assert rc_rel == 0
        rg15 = subprocess.run(
            [
                sys.executable, "-I", str(SCRIPTS_DIR / "check_release_gates.py"),
                "--rg", "15", "--channels", str(channels_file),
                "--receipts", str(wp40_out), "--freeze", freeze,
            ],
            capture_output=True, text=True,
        )
        assert rg15.returncode == 0, f"RG-15 failed: {rg15.stdout}\n{rg15.stderr}"
        assert "PASS RG-15 2 release tuples" in rg15.stdout


# ---------------------------------------------------------------------------
# 6. test_phase_a_requires_observed_interlocks
# ---------------------------------------------------------------------------

def test_phase_a_requires_observed_interlocks():
    """Positive stub accepted count cannot qualify missing bus/EEPROM/GET_VERSION/fw=0x86 interlocks."""
    import build_phase_a_evidence
    import phase_a_run

    with tempfile.TemporaryDirectory(prefix="wp40-phasea-") as td:
        root = Path(td)
        scratch = root / "scratch"
        ev_dir = root / "evidence"
        (scratch / "cmds").mkdir(parents=True)
        (scratch / "cmds" / "twin.toml").write_text("[mining]\nenabled = false\n", encoding="utf-8")
        (scratch / "root-am2.squashfs").write_bytes(b"hsqs" + b"\0" * 60)

        def run_with_doubles(
            name: str,
            *,
            obs_events: Optional[list[dict]],
            deg_obs_events: Optional[list[dict]],
            guest_extra: str = "",
            deg_guest_text: Optional[str] = None,
        ) -> dict:
            if obs_events is not None:
                (scratch / f"phase-a-{name}-i2c-obs.jsonl").write_text(
                    "\n".join(json.dumps(e) for e in obs_events) + ("\n" if obs_events else ""),
                    encoding="utf-8",
                )
            if deg_obs_events is not None:
                (scratch / f"phase-a-{name}-degraded-obs.jsonl").write_text(
                    "\n".join(json.dumps(e) for e in deg_obs_events) + ("\n" if deg_obs_events else ""),
                    encoding="utf-8",
                )
            if deg_guest_text is not None:
                (scratch / f"phase-a-{name}-degraded-guest.log").write_text(deg_guest_text, encoding="utf-8")
            (scratch / f"phase-a-{name}-chain-wire.log").write_text("<<< chain->guest aa 55\n", encoding="utf-8")

            class FakeProc:
                def __init__(self, args, stdout=None, **_kw):
                    self.args = args
                    self.stdout = stdout
                    self._rc = None
                    if any("stratum_stub.py" in str(a) for a in args) and stdout:
                        stdout.write('{"accepted": 3, "rejected": 0}\n')
                        stdout.flush()

                def poll(self):
                    return self._rc

                def send_signal(self, _sig):
                    self._rc = 0

                def terminate(self):
                    self._rc = 0

                def kill(self):
                    self._rc = -9

                def wait(self, timeout=None):
                    self._rc = 0
                    return 0

                def communicate(self, timeout=None):
                    self._rc = 0
                    return (b"bridge ok\n", b"")

            class FakeSock:
                def __init__(self):
                    self._q = [b"Linux version 4.4\nBoot complete\n" + guest_extra.encode()]

                def settimeout(self, _t):
                    pass

                def sendall(self, data: bytes):
                    # Echo marker twice so wait_for completes cleanly
                    self._q.append(data + b"\n" + data + b"\n")

                def recv(self, _n):
                    if self._q:
                        return self._q.pop(0)
                    return b""

                def close(self):
                    pass

            with mock.patch.object(phase_a_run.subprocess, "Popen", side_effect=FakeProc), \
                    mock.patch.object(phase_a_run.socket, "create_connection", return_value=FakeSock()), \
                    mock.patch.object(phase_a_run.time, "sleep", return_value=None):
                ev, _ = phase_a_run.run_phase_a_session(
                    name=name, scratch=scratch, evidence_dir=ev_dir
                )
                return ev

        good_normal_bus = [
            {"device": "at24c-identity", "addr": 0x50, "event": "addr_select", "offset": 0, "value": 0, "data_write_attempts": 0},
            {"device": "at24c-identity", "addr": 0x50, "event": "data_read", "offset": 0, "value": 0x04, "data_write_attempts": 0},
            {"device": "dspic-framed", "event": "get_version", "cmd": 0x17, "extra": 0x89, "degraded_fw_0x86": False},
        ]
        good_degraded_bus = [
            {"device": "at24c-identity", "addr": 0x50, "event": "addr_select", "offset": 0, "value": 0, "data_write_attempts": 0},
            {"device": "at24c-identity", "addr": 0x50, "event": "data_read", "offset": 0, "value": 0x04, "data_write_attempts": 0},
            {"device": "dspic-framed", "event": "get_version", "cmd": 0x17, "extra": 0x86, "reply_hex": "05178600a2", "degraded_fw_0x86": True},
        ]
        good_deg_guest = "ERROR dcentrald: dsPIC fw=0x86 degraded firmware refused; voltage enable blocked\n"

        # 1. Unconnected bus + positive accepted shares -> MUST NOT PASS
        ev_unconn = run_with_doubles("unconn", obs_events=None, deg_obs_events=None)
        assert ev_unconn["mining_verdict"] == "PASS"
        assert ev_unconn["verdict"] != "PASS", f"unconnected bus must not PASS: {ev_unconn}"

        # 2. Protected EEPROM data-write attempt on unpopulated 0x55 -> MUST FAIL
        bad_write = good_normal_bus + [
            {"device": "at24c-identity", "addr": 0x55, "event": "data_write_attempt", "offset": 1, "value": 0xAA, "data_write_attempts": 1},
        ]
        ev_eeprom = run_with_doubles("eeprom", obs_events=bad_write, deg_obs_events=good_degraded_bus, deg_guest_text=good_deg_guest)
        assert ev_eeprom["verdict"] == "FAIL"

        # 3. Missing GET_VERSION -> MUST NOT PASS
        no_gv = [e for e in good_normal_bus if e["device"] != "dspic-framed"]
        ev_nogv = run_with_doubles("nogv", obs_events=no_gv, deg_obs_events=good_degraded_bus, deg_guest_text=good_deg_guest)
        assert ev_nogv["verdict"] != "PASS"

        # 4. Absent degraded-firmware refusal in guest transcript -> MUST NOT PASS
        ev_noref = run_with_doubles("noref", obs_events=good_normal_bus, deg_obs_events=good_degraded_bus, deg_guest_text="INFO normal startup\n")
        assert ev_noref["verdict"] != "PASS"

        # 5. Voltage enable AFTER degraded 0x86 response -> MUST FAIL
        bad_enable = good_degraded_bus + [
            {"device": "dspic-framed", "event": "enable_voltage", "cmd": 0x15, "extra": 0x01, "degraded_fw_0x86": True},
        ]
        ev_en = run_with_doubles("badenable", obs_events=good_normal_bus, deg_obs_events=bad_enable, deg_guest_text=good_deg_guest)
        assert ev_en["verdict"] == "FAIL"

        # 6. Complete positive control (allowed offset-select/read + framed 0x86 refusal + zero voltage enable) -> PASS!
        ev_ok = run_with_doubles("pos", obs_events=good_normal_bus, deg_obs_events=good_degraded_bus, deg_guest_text=good_deg_guest)
        assert ev_ok["verdict"] == "PASS", ev_ok
        assert ev_ok["safety_interlocks"]["eeprom_data_write_attempt_count"] == 0
        assert ev_ok["safety_interlocks"]["eeprom_offset_select_count"] >= 1
        assert ev_ok["safety_interlocks"]["degraded_control_passed"] is True

        # Verify build_phase_a_evidence.py candidate path yields INCOMPLETE on missing obs
        att = root / "att-incomplete"
        att.mkdir()
        (att / "guest.log").write_text("Boot complete\n", encoding="utf-8")
        (att / "stratum.log").write_text('{"accepted": 1}\n', encoding="utf-8")
        doc_inc = build_phase_a_evidence.build_candidate_evidence(att, out_path=att / "ev.json")
        assert doc_inc["verdict"] == "INCOMPLETE"


# ---------------------------------------------------------------------------
# 7. test_aml_release_boot_has_no_nic
# ---------------------------------------------------------------------------

def test_aml_release_boot_has_no_nic():
    """AML real-init release boot must pass candidate inputs, rdinit=/init, -nic none, and ZERO NICs."""
    import aml_session

    captured_argv: list[list[str]] = []

    def spy_popen(cmd, **_kwargs):
        captured_argv.append(list(cmd))
        return SimpleNamespace(pid=99999, poll=lambda: 0)

    args = SimpleNamespace(
        scenario="boot",
        kernel="/private/candidate/Image",
        medium=None,
        port=17351,
        capsule_kernel=False,
    )
    initrd = "/private/candidate/rootfs.cpio.gz"

    with mock.patch.object(aml_session.subprocess, "Popen", side_effect=spy_popen):
        aml_session.launch_qemu(args, initrd, [])

    assert len(captured_argv) == 1
    argv = captured_argv[0]
    assert argv[argv.index("-kernel") + 1] == "/private/candidate/Image"
    assert argv[argv.index("-initrd") + 1] == initrd
    append = argv[argv.index("-append") + 1]
    assert "rdinit=/init" in append
    # Must explicitly disable default networking (-nic none or -net none)
    has_explicit_no_net = any(
        argv[i] in ("-nic", "-net") and i + 1 < len(argv) and argv[i + 1] == "none"
        for i in range(len(argv))
    )
    assert has_explicit_no_net, f"AML release boot must explicitly disable networking: {argv}"
    # Must contain ZERO NIC or hostfwd devices
    joined = " ".join(argv)
    for forbidden in ("virtio-net-device", "-netdev", "user,id=n0", "hostfwd"):
        assert forbidden not in joined, f"forbidden network token {forbidden!r} in AML argv: {argv}"


def test_am2_sd_mode_unwraps_observations_wrapper():
    """sweep.py am2-sd-mode must pass --expected-board and unwrap rec['observations']."""
    import sweep as sweep_mod

    with tempfile.TemporaryDirectory(prefix="wp40-sd-mode-wrap-") as td:
        root = Path(td)
        attempt_dir = root / "attempt"
        attempt_dir.mkdir()
        elf_sha = "e" * 64
        nonce = "wp40sdwrap01"
        board = "am2-s19jpro"
        guest_log = root / "guest.log"
        guest_log.write_text(
            _make_valid_guest_transcript(
                nonce=nonce,
                board=board,
                elf_sha=elf_sha,
                rss_kib=18432,
                hwm_kib=19200,
                pid_before=312,
                pid_after=312,
                start_before=990,
                start_after=990,
            ),
            encoding="utf-8",
        )

        # Stub boot_sd_mode.sh records argv and delegates to the REAL
        # boot_sd_mode.sh --evaluate-log to emit the exact qualification-observation.json schema.
        fake_qemu_dir = root / "fake-qemu"
        fake_qemu_dir.mkdir()
        argv_log = root / "argv.txt"
        real_sd_mode = EMU_TWIN / "qemu" / "boot_sd_mode.sh"
        stub = fake_qemu_dir / "boot_sd_mode.sh"
        stub.write_text(
            "#!/usr/bin/env bash\nset -euo pipefail\n"
            f'printf "%s\\n" "$@" > {str(argv_log)!r}\n'
            'OUT=""\nELF=""\nBUDGET=""\nBOARD=""\n'
            'while [ "$#" -gt 0 ]; do\n'
            '  case "$1" in\n'
            '    --out-dir) OUT="$2"; shift 2 ;;\n'
            '    --expected-elf-sha256) ELF="$2"; shift 2 ;;\n'
            '    --rss-budget-kib) BUDGET="$2"; shift 2 ;;\n'
            '    --expected-board) BOARD="$2"; shift 2 ;;\n'
            '    --expected-sha256) shift 2 ;;\n'
            '    --qualify) shift ;;\n'
            '    *) shift ;;\n'
            '  esac\n'
            'done\n'
            'mkdir -p "$OUT"\n'
            f'EVAL_QEMU_RC=0 EVAL_PROBE_NONCE={nonce!r} bash {str(real_sd_mode)!r} '
            f'--evaluate-log {str(guest_log)!r} --out-dir "$OUT" '
            '--expected-elf-sha256 "$ELF" --rss-budget-kib "$BUDGET" --expected-board "$BOARD"\n',
            encoding="utf-8",
        )
        stub.chmod(0o755)

        entry = {
            "tuple_id": "am2-s19jpro__sd-card__sd_mode_boot__aaaa",
            "board_target": board,
            "adapter": "am2-sd-mode",
            "expected_daemon_sha256": elf_sha,
            "rss_budget_kib": 65536,
        }
        staged = root / "staged.img"
        staged.write_bytes(b"\x00" * 64)
        admission = {"sha256": "a" * 64, "staged_path": str(staged)}

        old_qemu_dir = sweep_mod.QEMU_DIR
        sweep_mod.QEMU_DIR = fake_qemu_dir
        try:
            ev, ev_files = sweep_mod._dispatch_adapter(
                entry=entry,
                attempt_dir=attempt_dir,
                admission=admission,
            )
        finally:
            sweep_mod.QEMU_DIR = old_qemu_dir

        recorded_argv = argv_log.read_text(encoding="utf-8").splitlines()
        assert "--expected-board" in recorded_argv, recorded_argv
        idx = recorded_argv.index("--expected-board")
        assert recorded_argv[idx + 1] == board, recorded_argv
        assert ev["verdict"] == "PASS", ev
        assert ev["daemon_pid"] == 312
        assert ev["http_status"] == 200
        assert ev["rss_kib"] == 18432
        assert (attempt_dir / "sd-mode" / "qualification-observation.json") in ev_files


# ---------------------------------------------------------------------------
# stdlib unittest discovery bridge (works alongside pytest node selection)
# ---------------------------------------------------------------------------

_NAMED_TESTS = (
    test_failed_session_cannot_replay_success,
    test_candidate_bytes_are_admitted_before_boot,
    test_tar_preparation_has_no_initrd,
    test_boot_requires_daemon_http_and_rss,
    test_coverage_uses_the_complete_release_tuple,
    test_phase_a_requires_observed_interlocks,
    test_aml_release_boot_has_no_nic,
    test_am2_sd_mode_unwraps_observations_wrapper,
)


def load_tests(loader, tests, pattern):
    suite = unittest.TestSuite()
    for fn in _NAMED_TESTS:
        suite.addTest(unittest.FunctionTestCase(fn))
    return suite


if __name__ == "__main__":
    unittest.main(verbosity=2)

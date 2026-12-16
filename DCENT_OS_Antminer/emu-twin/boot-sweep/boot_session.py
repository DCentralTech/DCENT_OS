#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""boot_session.py — W9-F / WP-40: per-tuple QEMU userspace boot & qualification session.

Boots ONE candidate image (verified prep.json custody; unmodified candidate
bytes; pruned DTB; QEMU -snapshot) with offline networking (-nic none) in
release mode, observes PID 1 and the running dcentrald daemon in the SAME
process lifetime (live PID + start_ticks + /proc/<pid>/exe SHA-256 + loopback
GET /api/status HTTP 200 + /proc/<pid>/status VmRSS <= budget_kib), and writes
an atomic result.json. Partial milestones remain diagnostic; incomplete
evidence exits nonzero.

Legacy usage:   python3 boot_session.py <board_target> [daemon_timeout_s]
Release usage:  python3 boot_session.py --release-mode --prep <prep.json> ...
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import subprocess
import sys
import threading
import time
from typing import Any, Mapping, Optional

HERE = Path(__file__).resolve().parent
EMU_TWIN = HERE.parent
HARNESS_DIR = EMU_TWIN / "harness"
SCRATCH = HERE / "scratch"
if not HARNESS_DIR.is_dir():
    for _cand in (
        Path(os.environ.get("EMU_TWIN_HARNESS_DIR", "")),
        Path(__file__).resolve().parent.parent / "harness",
    ):
        if _cand and _cand.is_dir():
            HARNESS_DIR = _cand
            break
if str(HARNESS_DIR) not in sys.path:
    sys.path.insert(0, str(HARNESS_DIR))

import release_qualification as rq  # noqa: E402

QEMU_BIN_DEFAULT = os.environ.get(
    "QEMU_BIN", "/root/qemu-dcent/install/bin/qemu-system-arm"
)

MILESTONES = (
    b"Linux version",
    b"Starting init",
    b"DCENTos Init",
    b"Boot complete",
    b"Hardware-session admission",
    b"# ",
)


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def verify_prep_inputs(prep: Mapping[str, Any], sku_dir: Path) -> None:
    """Re-verify every boot input recorded in prep.json before launching QEMU."""
    if prep.get("status") != "PREP_OK":
        raise rq.QualificationError("prep", f"prep.json status is not PREP_OK: {prep.get('status')!r}")
    for key, digest_key in (
        ("kernel", "kernel_sha256"),
        ("dtb", "dtb_pruned_sha256"),
        ("initrd", "initrd_sha256"),
    ):
        fname = prep.get(key)
        if not fname:
            if key in ("kernel", "dtb"):
                raise rq.QualificationError("prep", f"prep.json missing required {key}")
            continue
        p = sku_dir / str(fname)
        if not p.is_file() or p.is_symlink():
            raise rq.QualificationError("prep", f"prepared {key} missing or symlink: {p}")
        want = prep.get(digest_key)
        if want:
            got = rq.sha256_file(p)
            if got != want:
                raise rq.QualificationError(
                    "prep", f"prepared {key} modified after prep: expected {want}, got {got}"
                )
    sd_name = prep.get("sd")
    if not sd_name:
        raise rq.QualificationError("prep", "prep.json missing sd image")
    sd_path = sku_dir / str(sd_name)
    if not sd_path.is_file() or sd_path.is_symlink():
        raise rq.QualificationError("prep", f"prepared SD missing or symlink: {sd_path}")
    prefix_sz = prep.get("sd_prefix_size")
    prefix_sha = prep.get("sd_prefix_sha256")
    if prefix_sz and prefix_sha:
        rq.verify_padded_sd_copy(sd_path, int(prefix_sz), str(prefix_sha))


def build_qemu_cmd(
    prep: Mapping[str, Any],
    sku_dir: Path,
    *,
    qemu_bin: str = QEMU_BIN_DEFAULT,
    console_port: int = 27569,
    cmd_port: int = 27032,
    work_port: int = 27033,
    offline_net: bool = True,
) -> list[str]:
    """Construct the QEMU xilinx-zynq-a9 argument vector."""
    cmd = [
        qemu_bin,
        "-M", "xilinx-zynq-a9",
        "-m", "512",
        "-display", "none",
        "-snapshot",
        "-no-reboot",
        "-chardev", f"socket,id=con0,host=127.0.0.1,port={console_port},server=on,wait=off",
    ]
    fam = prep.get("dtb_family", prep.get("family", "am1"))
    if fam == "am2":
        cmd += [
            "-chardev", f"socket,id=fpgachain0-cmd,host=127.0.0.1,port={cmd_port},server=on,wait=off",
            "-chardev", f"socket,id=fpgachain0-work,host=127.0.0.1,port={work_port},server=on,wait=off",
        ]
    if prep.get("console_slot", "first") == "first":
        cmd += ["-serial", "chardev:con0", "-serial", "null", "-serial", "null"]
    else:
        cmd += ["-serial", "null", "-serial", "chardev:con0", "-serial", "null"]
    cmd += [
        "-kernel", str(sku_dir / str(prep["kernel"])),
        "-dtb", str(sku_dir / str(prep["dtb"])),
    ]
    if prep.get("initrd"):
        cmd += ["-initrd", str(sku_dir / str(prep["initrd"]))]
    cmd += [
        "-append", str(prep["bootargs"]),
        "-drive", f"if=sd,format=raw,file={sku_dir / str(prep['sd'])}",
    ]
    if offline_net:
        cmd += ["-nic", "none"]
    else:
        cmd += ["-netdev", "user,id=n0", "-net", "nic,netdev=n0"]
    return cmd


def _parse_pid_stat_line(text: str) -> tuple[Optional[int], Optional[int]]:
    """Parse `<pid> <start_ticks>` from framed PID probe output."""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        m = re.fullmatch(r"PID\t(\d+)\tSTART\t(\d+)", line)
        if m:
            return int(m.group(1)), int(m.group(2))
    return None, None


def _parse_exe_sha(text: str) -> Optional[str]:
    for raw_line in text.splitlines():
        m = re.search(r"(?i)\b([0-9a-f]{64})\b", raw_line.strip())
        if m:
            return m.group(1).lower()
    return None


def parse_transcript_observations(
    transcript: str,
    *,
    nonce: Optional[str] = None,
    qemu_rc: Optional[int] = 0,
    timed_out: bool = False,
    clean_stop: bool = True,
) -> dict[str, Any]:
    """Extract structured boot, daemon, HTTP, and RSS observations from raw transcript.

    Only executed guest output (TAB-framed blocks when nonce is provided, or
    strict non-echo lines) is accepted. Command echoes never satisfy checks.
    """
    text = transcript.replace("\r\n", "\n")
    lines = text.splitlines()

    def _non_echo_lines(pat: str, flags: int = 0) -> list[str]:
        out = []
        for ln in lines:
            stripped = ln.strip()
            if not stripped:
                continue
            if stripped.startswith(("echo ", "printf ", "grep ", "cat ", "sha256sum ", "wget ", "timeout ")):
                continue
            if "# " in ln[:24] and any(tok in ln for tok in ("echo ", "printf ", "WP40_BEGIN")):
                continue
            if re.search(pat, ln, flags):
                out.append(stripped)
        return out

    init_progress = _non_echo_lines(
        r"(DCENTos Init|Starting init|Boot complete|External-media safety gate|"
        r"Hardware-session admission|VFS: Mounted root)"
    )
    boot_complete = bool(_non_echo_lines(r"Boot complete"))
    prompt_only = (not boot_complete) and bool(re.search(r"(?m)(?:^|\s)#\s*$", text))

    obs: dict[str, Any] = {
        "boot_complete": boot_complete,
        "prompt_only": prompt_only,
        "init_progress": init_progress,
        "board_target_observed": None,
        "daemon_launch_mode": "init_service",
        "daemon_log_lines": [],
        "daemon_pid_before": None,
        "daemon_start_ticks_before": None,
        "daemon_pid_after": None,
        "daemon_start_ticks_after": None,
        "daemon_exe_sha256": None,
        "http_raw": None,
        "proc_status_samples": [],
        "qemu_rc": qemu_rc,
        "timed_out": timed_out,
        "clean_stop": clean_stop,
        "echo_only": False,
    }

    blocks = rq.extract_framed_probe_blocks(text, nonce) if nonce else {}
    if nonce and not blocks:
        # Detect if the nonce appeared in echoed commands without any real TAB block
        if f"WP40_BEGIN\\t{nonce}" in text or f"WP40_BEGIN {nonce}" in text:
            obs["echo_only"] = True
        return obs

    if "board_target" in blocks:
        for ln in blocks["board_target"].splitlines():
            s = ln.strip()
            if s and not s.startswith("cat:"):
                obs["board_target_observed"] = s
                break

    if "launch_mode" in blocks:
        mode = blocks["launch_mode"].strip()
        if mode in ("init_service", "manual_diagnostic"):
            obs["daemon_launch_mode"] = mode

    if "pid_before" in blocks:
        obs["daemon_pid_before"], obs["daemon_start_ticks_before"] = _parse_pid_stat_line(
            blocks["pid_before"]
        )
    if "pid_after" in blocks:
        obs["daemon_pid_after"], obs["daemon_start_ticks_after"] = _parse_pid_stat_line(
            blocks["pid_after"]
        )
    if "exe_sha256" in blocks:
        obs["daemon_exe_sha256"] = _parse_exe_sha(blocks["exe_sha256"])

    if "http_status" in blocks:
        obs["http_raw"] = blocks["http_status"].strip()

    samples: list[str] = []
    for key in sorted(blocks.keys()):
        if key == "proc_status" or key.startswith("proc_status_"):
            body = blocks[key].strip()
            if body:
                samples.append(body)
    obs["proc_status_samples"] = samples

    if "daemon_log" in blocks:
        obs["daemon_log_lines"] = [
            ln.strip() for ln in blocks["daemon_log"].splitlines() if ln.strip()
        ]
    else:
        obs["daemon_log_lines"] = _non_echo_lines(
            r"(dcentrald\s+v?0\.|BoardDesc|VerifiedRuntimeImage|HTTP.*8080|INFO\s+dcentrald)"
        )

    return obs


def evaluate_session_result(
    obs: Mapping[str, Any],
    *,
    expected_elf_sha256: str,
    rss_budget_kib: Any,
    expected_board_target: Optional[str] = None,
    require_service_startup: bool = False,
) -> dict[str, Any]:
    """Evaluate observations and return structured verdict dict (never raises)."""
    try:
        ev = rq.evaluate_guest_observation(
            obs,
            expected_elf_sha256=expected_elf_sha256,
            rss_budget_kib=rss_budget_kib,
            expected_board_target=expected_board_target,
            require_service_startup=require_service_startup,
        )
        return {
            "verdict": "PASS",
            "failure_stage": None,
            "failure_reason": None,
            "evaluation": ev,
        }
    except rq.QualificationError as exc:
        return {
            "verdict": "FAIL",
            "failure_stage": exc.stage,
            "failure_reason": exc.message,
            "evaluation": None,
        }


def _framed_cmd(nonce: str, tag: str, body: str) -> str:
    """Wrap a guest shell command so only executed output emits real TAB delimiters."""
    return (
        f"printf 'WP40_BEGIN\\t{nonce}\\t{tag}\\n'; "
        f"{{ {body}; }}; "
        f"printf '\\nWP40_END\\t{nonce}\\t{tag}\\n'"
    )


def run_boot_session(
    *,
    board_target: str,
    sku_dir: Path,
    prep_path: Path,
    out_result: Path,
    transcript_path: Path,
    qemu_log_path: Path,
    daemon_timeout_s: int = 75,
    boot_timeout_s: int = 360,
    qemu_bin: str = QEMU_BIN_DEFAULT,
    release_mode: bool = False,
    offline_net: bool = True,
    expected_elf_sha256: Optional[str] = None,
    rss_budget_kib: Optional[int] = None,
    require_service_startup: bool = False,
    use_host_lock: bool = False,
) -> int:
    prep = rq.load_json_file(prep_path)
    verify_prep_inputs(prep, sku_dir)

    console_port = _pick_free_port()
    cmd_port = _pick_free_port()
    work_port = _pick_free_port()
    nonce = secrets.token_hex(8)

    qemu_cmd = build_qemu_cmd(
        prep,
        sku_dir,
        qemu_bin=qemu_bin,
        console_port=console_port,
        cmd_port=cmd_port,
        work_port=work_port,
        offline_net=offline_net,
    )

    out_result.parent.mkdir(parents=True, exist_ok=True)
    transcript_path.parent.mkdir(parents=True, exist_ok=True)
    # Invalidate any stale result file before launch
    out_result.unlink(missing_ok=True)

    lock_ctx = rq.qemu_host_lock() if use_host_lock else _nullcontext()
    with lock_ctx:
        return _execute_qemu_session(
            board_target=board_target,
            sku_dir=sku_dir,
            prep=prep,
            qemu_cmd=qemu_cmd,
            console_port=console_port,
            cmd_port=cmd_port,
            work_port=work_port,
            nonce=nonce,
            out_result=out_result,
            transcript_path=transcript_path,
            qemu_log_path=qemu_log_path,
            daemon_timeout_s=daemon_timeout_s,
            boot_timeout_s=boot_timeout_s,
            qemu_bin=qemu_bin,
            release_mode=release_mode,
            expected_elf_sha256=expected_elf_sha256,
            rss_budget_kib=rss_budget_kib,
            require_service_startup=require_service_startup,
        )


from contextlib import nullcontext as _nullcontext  # noqa: E402


def _execute_qemu_session(
    *,
    board_target: str,
    sku_dir: Path,
    prep: Mapping[str, Any],
    qemu_cmd: list[str],
    console_port: int,
    cmd_port: int,
    work_port: int,
    nonce: str,
    out_result: Path,
    transcript_path: Path,
    qemu_log_path: Path,
    daemon_timeout_s: int,
    boot_timeout_s: int,
    qemu_bin: str,
    release_mode: bool,
    expected_elf_sha256: Optional[str],
    rss_budget_kib: Optional[int],
    require_service_startup: bool,
) -> int:
    transcript = open(transcript_path, "wb")
    stderr_fh = open(qemu_log_path, "wb")
    proc = subprocess.Popen(
        qemu_cmd,
        stdout=subprocess.DEVNULL,
        stderr=stderr_fh,
        start_new_session=True,
    )
    print(
        f"[boot-session] qemu pid={proc.pid} console={console_port} "
        f"slot={prep.get('console_slot')} release_mode={release_mode}",
        flush=True,
    )

    stop_flag = [False]
    t0 = time.monotonic()
    log_threads: list[threading.Thread] = []
    fam = prep.get("dtb_family", prep.get("family", "am1"))

    def port_logger(port: int, path: Path) -> threading.Thread:
        fh = open(path, "wb")

        def _worker() -> None:
            sock = None
            for _ in range(120):
                if stop_flag[0]:
                    fh.close()
                    return
                try:
                    sock = socket.create_connection(("127.0.0.1", port), timeout=2)
                    break
                except OSError:
                    time.sleep(0.5)
            if sock is None:
                fh.write(b"(logger: never connected)\n")
                fh.close()
                return
            fh.write(f"(logger connected to {port})\n".encode())
            fh.flush()
            sock.settimeout(0.5)
            while not stop_flag[0]:
                try:
                    data = sock.recv(4096)
                    if data:
                        fh.write(f"[+{time.monotonic() - t0:8.2f}s] {data.hex()}\n".encode())
                        fh.flush()
                except socket.timeout:
                    pass
                except OSError:
                    break
            sock.close()
            fh.close()

        th = threading.Thread(target=_worker, daemon=True)
        th.start()
        return th

    if fam == "am2":
        log_threads.append(port_logger(cmd_port, sku_dir / f"session-{board_target}-cmd.log"))
        log_threads.append(port_logger(work_port, sku_dir / f"session-{board_target}-work.log"))

    sock: Optional[socket.socket] = None
    buf = b""
    found: set[bytes] = set()
    timed_out = False
    clean_stop = False
    qemu_rc: Optional[int] = None

    def cleanup_child() -> int:
        nonlocal clean_stop
        stop_flag[0] = True
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        rc = proc.poll()
        if rc is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                rc = proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                rc = proc.wait(timeout=10)
                clean_stop = False
        for th in log_threads:
            th.join(timeout=3)
        transcript.close()
        stderr_fh.close()
        return rc

    try:
        for _ in range(60):
            if proc.poll() is not None:
                break
            try:
                sock = socket.create_connection(("127.0.0.1", console_port), timeout=2)
                break
            except OSError:
                time.sleep(0.5)
        if sock is None:
            qemu_rc = cleanup_child()
            rq.atomic_write_json(out_result, {
                "board_target": board_target,
                "boot_complete": False,
                "verdict": "FAIL",
                "failure_stage": "console",
                "failure_reason": "failed to connect to QEMU serial console",
                "qemu_rc": qemu_rc,
                "probe_nonce": nonce,
            })
            return 2

        sock.settimeout(5)

        def wait_for(token: bytes, timeout_s: float, count: int = 1) -> bool:
            nonlocal buf
            deadline = time.monotonic() + timeout_s
            while time.monotonic() < deadline:
                if buf.count(token) >= count:
                    return True
                if proc.poll() is not None:
                    return False
                try:
                    data = sock.recv(4096)
                    if data:
                        transcript.write(data)
                        transcript.flush()
                        buf += data
                except socket.timeout:
                    pass
            return False

        def milestone_scan() -> None:
            for m in MILESTONES:
                if m in buf and m not in found:
                    found.add(m)

        boot_ok = wait_for(b"Boot complete", boot_timeout_s, count=1)
        prompt_reached = False
        if not boot_ok:
            sock.sendall(b"\n")
            prompt_reached = wait_for(b"# ", 45, count=2)
            # NEVER promote bare shell prompt to boot_complete in release mode!
            if not release_mode and prompt_reached:
                boot_ok = True
        milestone_scan()

        kernel_banner = ""
        for line in buf.split(b"\n"):
            if b"Linux version" in line:
                kernel_banner = line.strip().decode(errors="replace")
                break

        time.sleep(4)
        buf = b""
        step_n = 0

        def run_step(cmd: str, timeout_s: int = 120) -> bool:
            nonlocal step_n, buf, timed_out
            step_n += 1
            marker = f"W9F-{step_n:02d}-{nonce}\tDONE"
            buf = b""
            sock.sendall((cmd + f"; printf '{marker.replace(chr(9), chr(92) + 't')}\\n'\n").encode())
            got = wait_for(marker.encode(), timeout_s, count=1)
            milestone_scan()
            if not got:
                timed_out = True
            return got

        # Identity + loopback + live daemon/HTTP/RSS observation in one lifetime
        run_step(_framed_cmd(nonce, "board_target", "cat /etc/dcentos/board_target 2>&1"))
        run_step(
            "grep -q ' /run ' /proc/mounts || mount -t tmpfs -o mode=0755 none /run 2>/dev/null || true; "
            "grep -q ' /tmp ' /proc/mounts || mount -t tmpfs none /tmp 2>/dev/null || true; "
            "ip link set lo up 2>/dev/null || ifconfig lo 127.0.0.1 up 2>/dev/null || true"
        )
        # Filter out AM2's persistent `dcentrald --hold-fan` / `--set-fan` custodian helpers
        # so we always locate the actual HTTP/API dcentrald daemon process.
        find_dpid = (
            "DPID=''; for _p in $(pidof dcentrald 2>/dev/null); do "
            "tr '\\0' ' ' < \"/proc/$_p/cmdline\" 2>/dev/null | grep -Eq -- '--(hold|set)-fan' "
            "|| { DPID=\"$_p\"; break; }; done"
        )
        # Check if init already started dcentrald; if not and diagnostic allowed, start bounded
        run_step(_framed_cmd(
            nonce,
            "launch_mode",
            f"{find_dpid}; "
            "if [ -n \"$DPID\" ]; then echo init_service; "
            "else (/usr/local/bin/dcentrald </dev/null >/tmp/sweepd.log 2>&1 & echo $! > /tmp/sweepd.pid); "
            "sleep 6; echo manual_diagnostic; fi",
        ))
        # Capture PID + start_ticks BEFORE exe hash, HTTP /api/status, and /proc/<pid>/status
        pid_cmd = (
            f"{find_dpid}; "
            "if [ -n \"$DPID\" ] && [ -r \"/proc/$DPID/stat\" ]; then "
            "ST=$(awk '{print $22}' \"/proc/$DPID/stat\"); "
            "printf 'PID\\t%s\\tSTART\\t%s\\n' \"$DPID\" \"$ST\"; fi"
        )
        run_step(_framed_cmd(nonce, "pid_before", pid_cmd))
        run_step(_framed_cmd(
            nonce,
            "exe_sha256",
            f"{find_dpid}; "
            "[ -n \"$DPID\" ] && sha256sum \"/proc/$DPID/exe\" 2>&1",
        ))
        run_step(_framed_cmd(
            nonce,
            "http_status",
            "for _i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do "
            "if command -v wget >/dev/null 2>&1; then "
            "rm -f /tmp/wp40_h.hdr /tmp/wp40_h.body; "
            "if wget -S -T 10 -O /tmp/wp40_h.body http://127.0.0.1:8080/api/status 2>/tmp/wp40_h.hdr; then "
            "sed 's/^[[:space:]]*//' /tmp/wp40_h.hdr | awk '/^HTTP\\/1\\.[01] /{p=1} p{if($0==\"\") exit; print}'; "
            "printf '\\n'; cat /tmp/wp40_h.body; break; fi; "
            "if [ \"$_i\" = 15 ]; then cat /tmp/wp40_h.hdr; break; fi; "
            "else OUT=$(printf 'GET /api/status HTTP/1.0\\r\\nHost: 127.0.0.1\\r\\n\\r\\n' | nc 127.0.0.1 8080 2>&1) && { printf '%s\\n' \"$OUT\"; break; }; "
            "if [ \"$_i\" = 15 ]; then printf '%s\\n' \"$OUT\"; break; fi; fi; sleep 1; done",
        ), timeout_s=90)
        run_step(_framed_cmd(
            nonce,
            "proc_status_1",
            f"{find_dpid}; "
            "[ -n \"$DPID\" ] && grep -E '^(Name|Pid|VmRSS|VmHWM):' \"/proc/$DPID/status\" 2>&1",
        ))
        time.sleep(2)
        run_step(_framed_cmd(
            nonce,
            "proc_status_2",
            f"{find_dpid}; "
            "[ -n \"$DPID\" ] && grep -E '^(Name|Pid|VmRSS|VmHWM):' \"/proc/$DPID/status\" 2>&1",
        ))
        run_step(_framed_cmd(nonce, "pid_after", pid_cmd))
        run_step(_framed_cmd(
            nonce,
            "daemon_log",
            "for f in /var/log/dcentrald.log /tmp/dcentrald.log /tmp/sweepd.log; do [ -f \"$f\" ] && tail -40 \"$f\"; done",
        ))
        # Orderly daemon stop, then trigger guest reset (under -no-reboot, Zynq SLCR
        # reboot exits QEMU cleanly with rc=0, whereas poweroff -f halts CPU without exit).
        run_step(f"{find_dpid}; [ -n \"$DPID\" ] && kill -TERM \"$DPID\" 2>/dev/null; sleep 2", timeout_s=30)
        try:
            sock.sendall(b"reboot -f\n")
        except OSError:
            pass
        try:
            qemu_rc = proc.wait(timeout=20)
            clean_stop = qemu_rc == 0
        except subprocess.TimeoutExpired:
            clean_stop = False
            qemu_rc = None
    finally:
        if qemu_rc is None:
            qemu_rc = cleanup_child()
        else:
            stop_flag[0] = True
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            for th in log_threads:
                th.join(timeout=3)
            transcript.close()
            stderr_fh.close()

    raw_transcript = transcript_path.read_bytes().decode(errors="replace")
    obs = parse_transcript_observations(
        raw_transcript,
        nonce=nonce,
        qemu_rc=qemu_rc,
        timed_out=timed_out,
        clean_stop=clean_stop,
    )

    result: dict[str, Any] = {
        "board_target": board_target,
        "boot_complete": bool(obs["boot_complete"]),
        "prompt_reached": bool(prompt_reached),
        "kernel_banner": kernel_banner,
        "milestones": sorted(m.decode(errors="replace") for m in found),
        "daemon_timeout_s": daemon_timeout_s,
        "qemu": qemu_bin,
        "qemu_rc": qemu_rc,
        "timed_out": timed_out,
        "clean_stop": clean_stop,
        "probe_nonce": nonce,
        "bootargs": prep.get("bootargs"),
        "console_slot": prep.get("console_slot"),
        "observations": obs,
    }

    if release_mode:
        verdict_obj = evaluate_session_result(
            obs,
            expected_elf_sha256=expected_elf_sha256 or "",
            rss_budget_kib=rss_budget_kib,
            expected_board_target=board_target,
            require_service_startup=require_service_startup,
        )
        result.update(verdict_obj)
        rq.atomic_write_json(out_result, result)
        return 0 if verdict_obj["verdict"] == "PASS" else 3

    result["verdict"] = "PASS" if obs["boot_complete"] and not timed_out else "FAIL"
    rq.atomic_write_json(out_result, result)
    return 0 if (obs["boot_complete"] and not timed_out) else 3


def main(argv: Optional[list[str]] = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    # Preserve legacy positional invocation: boot_session.py <bt> [daemon_timeout]
    if args_list and not args_list[0].startswith("-"):
        bt = args_list[0]
        timeout_s = int(args_list[1]) if len(args_list) > 1 else 75
        sku_dir = SCRATCH / bt
        return run_boot_session(
            board_target=bt,
            sku_dir=sku_dir,
            prep_path=sku_dir / "prep.json",
            out_result=sku_dir / "result.json",
            transcript_path=sku_dir / f"session-{bt}.log",
            qemu_log_path=sku_dir / f"session-{bt}-qemu.log",
            daemon_timeout_s=timeout_s,
            release_mode=False,
            offline_net=True,
        )

    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--board-target", required=True)
    ap.add_argument("--prep", type=Path, required=True)
    ap.add_argument("--attempt-dir", type=Path, required=True)
    ap.add_argument("--out-result", type=Path, default=None)
    ap.add_argument("--expected-elf-sha256", default=None)
    ap.add_argument("--rss-budget-kib", type=int, default=None)
    ap.add_argument("--daemon-timeout", type=int, default=75)
    ap.add_argument("--boot-timeout", type=int, default=360)
    ap.add_argument("--qemu-bin", default=QEMU_BIN_DEFAULT)
    ap.add_argument("--release-mode", action="store_true")
    ap.add_argument("--require-service-startup", action="store_true")
    ap.add_argument("--with-nic", action="store_true", help="diagnostic only; forbidden in release mode")
    ap.add_argument("--host-lock", action="store_true")
    ns = ap.parse_args(args_list)
    if ns.release_mode and ns.with_nic:
        print("FATAL: --with-nic is forbidden in --release-mode", file=sys.stderr)
        return 2

    out_result = ns.out_result or (ns.attempt_dir / "result.json")
    return run_boot_session(
        board_target=ns.board_target,
        sku_dir=ns.prep.parent,
        prep_path=ns.prep,
        out_result=out_result,
        transcript_path=ns.attempt_dir / f"session-{ns.board_target}.log",
        qemu_log_path=ns.attempt_dir / f"session-{ns.board_target}-qemu.log",
        daemon_timeout_s=ns.daemon_timeout,
        boot_timeout_s=ns.boot_timeout,
        qemu_bin=ns.qemu_bin,
        release_mode=ns.release_mode,
        offline_net=not ns.with_nic,
        expected_elf_sha256=ns.expected_elf_sha256,
        rss_budget_kib=ns.rss_budget_kib,
        require_service_startup=ns.require_service_startup,
        use_host_lock=ns.host_lock,
    )


if __name__ == "__main__":
    raise SystemExit(main())

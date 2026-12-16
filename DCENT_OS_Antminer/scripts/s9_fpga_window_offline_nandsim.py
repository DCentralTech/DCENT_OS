#!/usr/bin/env python3
"""Execute the real S9 bounded writer against guest-only Linux nandsim.

The private identity view changes names only after verifying the real simulator
geometry. No deployed helper hook is added. This proves Linux MTD API behavior,
not physical NAND, the target ARM binary, U-Boot execution or FPGA acceptance.
"""
from __future__ import annotations

import argparse
import array
import base64
import fcntl
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

ERASE = 0x20000
PAGE = 0x800
WINDOW = 0x200000
ENV = 0x700000
BOOT_SIZE = 0x2000000
# mtd/mtd-abi.h: _IOW('M', 11, __kernel_loff_t), fixed-width signed 64-bit.
MEMGETBADBLOCK = 0x40084D0B
PARTS = (
    (0x2000000, "BOOT.bin-env-dts-kernel"),
    (0x9000000, "angstram-rootfs"),
    (0x5000000, "upgrade-rootfs"),
)


def need(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def call(argv: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, check=check, text=True, capture_output=True, timeout=180)


def read_at(fd: int, offset: int, size: int) -> bytes:
    chunks = []
    while size:
        data = os.pread(fd, min(size, 256 * 1024), offset)
        need(bool(data), "short simulator read")
        chunks.append(data)
        offset += len(data)
        size -= len(data)
    return b"".join(chunks)


def digest_outside(fd: int, start: int) -> str:
    digest = hashlib.sha256()
    digest.update(read_at(fd, 0, start))
    digest.update(read_at(fd, start + WINDOW, BOOT_SIZE - start - WINDOW))
    return digest.hexdigest()


def good_blocks(fd: int, start: int) -> list[int]:
    result = []
    for physical in range(start, start + WINDOW, ERASE):
        offset = array.array("q", [physical])
        need(offset.itemsize == 8, "loff_t fixture ABI differs")
        bad = fcntl.ioctl(fd, MEMGETBADBLOCK, offset, True)
        need(bad in (0, 1), "bad-block map returned an unexpected result")
        if bad == 0:
            result.append(physical)
    return result


def logical_read(fd: int, blocks: list[int], count: int) -> bytes:
    output = bytearray()
    for physical in blocks:
        amount = min(ERASE, count - len(output))
        if amount <= 0:
            break
        output.extend(read_at(fd, physical, amount))
    need(len(output) == count, "logical read escaped admitted good capacity")
    return bytes(output)


def vm_admission() -> None:
    need(os.geteuid() == 0, "requires root inside the dedicated disposable VM")
    need("dcent.offline_nandsim=1" in Path("/proc/cmdline").read_text().split(),
         "refusing outside the dedicated VM boot marker")
    need({p.name for p in Path("/sys/class/net").iterdir()} == {"lo"},
         "unexpected guest network interface")
    need(not Path("/sys/module/nandsim").exists(), "refusing pre-existing simulator ownership")


def verify_real_simulator() -> str:
    original = Path("/proc/mtd").read_bytes()
    rows = original.decode().splitlines()
    need(len(rows) == 4 and rows[0].startswith("dev:"), "simulator must expose exactly three partitions")
    for index, (size, _) in enumerate(PARTS):
        match = re.fullmatch(r'mtd(\d+): ([0-9a-f]+) ([0-9a-f]+) "NAND simulator partition (\d+)"', rows[index + 1])
        need(match is not None, "original MTD name is not simulator-issued")
        assert match is not None
        need(tuple(int(match[i], 16 if i in (2, 3) else 10) for i in range(1, 5))
             == (index, size, ERASE, index), "simulator physical geometry differs")
        node = Path(f"/dev/mtd{index}")
        if not node.exists():
            major, minor = map(int, Path(f"/sys/class/mtd/mtd{index}/dev").read_text().split(":"))
            os.mknod(node, stat.S_IFCHR | 0o600, os.makedev(major, minor))
        need(stat.S_ISCHR(node.stat().st_mode), "simulator MTD node is not a character device")
    need(Path("/sys/class/mtd/mtd0/writesize").read_text().strip() == str(PAGE), "simulator page size differs")
    return hashlib.sha256(original).hexdigest()


def identity_view(directory: Path, bound: list[str]) -> None:
    proc = directory / "proc-mtd"
    proc.write_text("dev:    size   erasesize  name\n" + "".join(
        f'mtd{i}: {size:08x} {ERASE:08x} "{name}"\n'
        for i, (size, name) in enumerate(PARTS)
    ))
    name = directory / "mtd0-name"
    name.write_text(PARTS[0][1] + "\n")
    for source, target in ((proc, "/proc/mtd"), (name, "/sys/class/mtd/mtd0/name")):
        source.chmod(0o444)
        call(["mount", "--bind", str(source), target])
        bound.append(target)


READ_ONLY_MTD_IOCTL_IDS = frozenset({0x80204D01, 0x40084D0B, 0x80104D12})


def parse_ioctl_calls(text: str, permitted: frozenset[int]) -> list[tuple[int, int, str, int]]:
    """Admit every complete raw-ID ioctl call; unknown/partial lines fail closed."""
    calls = []
    pattern = re.compile(r"^\s*(?:\d+\s+)?ioctl\((\d+),\s*(0x[0-9a-fA-F]+|[0-9]+),\s*(.*)\)\s+=\s+(-?[0-9]+)(?:\s+.*)?$")
    for line in text.splitlines():
        if "ioctl(" not in line and "ioctl resumed>" not in line:
            continue
        match = pattern.fullmatch(line)
        need(match is not None, "unparsed/partial ioctl trace line: " + line)
        assert match is not None
        request = int(match[2], 0)
        need(request in permitted, f"unadmitted ioctl request 0x{request:x}")
        calls.append((int(match[1]), request, match[3], int(match[4])))
    return calls


def invoke(binary: Path, verb: str, window: str, payload: Path, directory: Path) -> tuple[subprocess.CompletedProcess[str], str, list[tuple[int, int, int]]]:
    trace = directory / f"{verb}.strace"
    result = call(["strace", "-qq", "-X", "raw", "-s", "0", "-o", str(trace),
                   "-e", "trace=ioctl,pwrite64", str(binary), verb, window, str(payload)], check=False)
    text = trace.read_text()
    writes = [(int(size), int(offset), int(rc)) for size, offset, rc in re.findall(
        r"pwrite64\(.*?,\s*(\d+),\s*(\d+)\)\s+=\s+(-?\d+)", text
    )]
    calls = parse_ioctl_calls(text, READ_ONLY_MTD_IOCTL_IDS)
    need(bool(calls), "helper produced no admitted MTD ioctl evidence")
    (directory / f"{verb}.stdout").write_text(result.stdout)
    (directory / f"{verb}.stderr").write_text(result.stderr)
    return result, hashlib.sha256(text.encode()).hexdigest(), writes


def run_case(root: Path, binary: Path, name: str, window: str,
             bad: tuple[int, ...], weak_page: int | None, payload_capacity: int,
             outcome: str) -> dict:
    directory = root / name
    directory.mkdir(mode=0o700)
    start = 0x300000 if window == "fpga1" else 0x500000
    raw = hashlib.shake_256(("S9 NAND TEST ONLY " + name).encode()).digest(payload_capacity - 8192)
    payload_bytes = gzip.compress(raw, mtime=0)
    payload = directory / "TEST_ONLY-system.bit.gz"
    payload.write_bytes(payload_bytes)
    payload.chmod(0o400)
    padded = (len(payload_bytes) + PAGE - 1) // PAGE * PAGE
    need(payload_capacity - ERASE < padded <= payload_capacity, "fixture does not reach the last intended good block")
    args = ["modprobe", "nandsim", "id_bytes=0x20,0xaa,0x00,0x15", "overridesize=11", "parts=256,1152,640"]
    if bad:
        args.append("badblocks=" + ",".join(map(str, bad)))
    if weak_page is not None:
        args.append(f"weakpages={weak_page}:0")
    call(args)
    bound: list[str] = []
    fd = -1
    try:
        original_proc_sha = verify_real_simulator()
        (directory / "original-proc-mtd").write_bytes(Path("/proc/mtd").read_bytes())
        (directory / "nandsim-parameters.json").write_text(json.dumps({
            key: Path(f"/sys/module/nandsim/parameters/{key}").read_text().strip()
            for key in ("badblocks", "weakpages", "parts", "id_bytes", "overridesize")
        }, sort_keys=True))
        fd = os.open("/dev/mtd0", os.O_RDWR | os.O_CLOEXEC)
        marker = (b"DCENT_S9_SIMULATOR_ENV_PROTECTED\n" * 80)[:PAGE]
        need(len(marker) == PAGE, "sentinel size")
        for offset in (ENV, ENV + ERASE):
            need(os.pwrite(fd, marker, offset) == PAGE, "cannot seed protected simulator env page")
        env_before = read_at(fd, ENV, 2 * ERASE)
        outside_before = digest_outside(fd, start)
        target_before = read_at(fd, start, WINDOW) if outcome == "capacity-refusal" else b""
        blocks = good_blocks(fd, start)
        need(len(blocks) == WINDOW // ERASE - len(bad), "injected bad blocks were not observed through MEMGETBADBLOCK")
        identity_view(directory, bound)
        checked, check_trace_sha, check_writes = invoke(binary, "check", window, payload, directory)
        need(not check_writes, "check performed physical page writes")
        if outcome == "capacity-refusal":
            need(checked.returncode != 0 and "insufficient good capacity" in checked.stderr,
                 "capacity failure did not refuse before caller erase")
        else:
            need(checked.returncode == 0 and "state=checked" in checked.stdout,
                 "valid known-good capacity was refused: " + checked.stderr)
        written, write_trace_sha, writes = invoke(binary, "write", window, payload, directory)
        for amount, offset, _ in writes:
            need(amount == PAGE and start <= offset and offset + amount <= start + WINDOW,
                 "physical write escaped the fixed FPGA window")
            need(offset // ERASE not in bad, "writer programmed a known-bad eraseblock")
        if outcome == "success":
            need(written.returncode == 0 and "state=readback_verified" in written.stdout,
                 "known-bad bounded write did not complete: " + written.stderr)
            need(writes and all(rc == PAGE for _, _, rc in writes), "page write trace is incomplete")
            logical = logical_read(fd, blocks, len(payload_bytes))
            need(logical == payload_bytes and gzip.decompress(logical) == raw,
                 "independent logical gzip readback differs")
        elif outcome == "capacity-refusal":
            need(written.returncode != 0 and "insufficient good capacity" in written.stderr and not writes,
                 "capacity failure performed writes or returned success")
            need(read_at(fd, start, WINDOW) == target_before, "capacity refusal changed target bytes")
        else:
            need(written.returncode != 0 and "bounded page write failed (errno=5)" in written.stderr,
                 "runtime EIO was not observed at the actual page write: " + written.stderr)
            need(writes and writes[-1] == (PAGE, weak_page * PAGE, -1), "fault is not the intended late physical page")
            need(all(rc == PAGE for _, _, rc in writes[:-1]), "unexpected earlier write failure")
            need("state=readback_verified" not in written.stdout, "failed write fabricated verified state")
        need(read_at(fd, ENV, 2 * ERASE) == env_before, "protected environment bytes changed")
        need(digest_outside(fd, start) == outside_before, "bytes outside the fixed window changed")
        result = {
            "case": name, "window": window, "outcome": outcome,
            "helper_source_sha256": SOURCE_SHA,
            "native_guest_binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
            "payload_bytes": len(payload_bytes), "payload_sha256": hashlib.sha256(payload_bytes).hexdigest(),
            "bad_blocks": list(bad), "good_capacity": len(blocks) * ERASE,
            "weak_page": weak_page, "check_rc": checked.returncode, "write_rc": written.returncode,
            "page_write_calls": len(writes), "last_page_write": writes[-1] if writes else None,
            "no_erase_or_markbad_ioctl": True, "no_write_after_EIO": outcome == "runtime-eio",
            "env_sha256": hashlib.sha256(env_before).hexdigest(), "env_unchanged": True,
            "outside_window_sha256": outside_before, "outside_window_unchanged": True,
            "original_simulator_proc_sha256": original_proc_sha,
            "check_trace_sha256": check_trace_sha, "write_trace_sha256": write_trace_sha,
            "physical_or_boot_qualification": False,
        }
        # Preserve the actual syscall evidence through the existing stdout
        # transport; no writable host-directory export is needed in the VM.
        print("OFFLINE_S9_WINDOW_TRACE_BUNDLE " + json.dumps({
            "case": name,
            "files": {path.name: base64.b64encode(gzip.compress(path.read_bytes(), mtime=0)).decode()
                      for path in sorted(directory.iterdir())
                      if path.suffix in {".strace", ".stdout", ".stderr", ".json"}
                      or path.name in {"proc-mtd", "mtd0-name", "original-proc-mtd"}},
        }, sort_keys=True), flush=True)
        print("OFFLINE_S9_WINDOW_CASE_OK " + json.dumps(result, sort_keys=True), flush=True)
        return result
    finally:
        if fd >= 0:
            os.close(fd)
        for target in reversed(bound):
            call(["umount", target])
        call(["modprobe", "-r", "nandsim"])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--helper-source", type=Path, required=True)
    parser.add_argument("--expected-source-sha256", required=True)
    args = parser.parse_args()
    vm_admission()
    global SOURCE_SHA
    SOURCE_SHA = hashlib.sha256(args.helper_source.read_bytes()).hexdigest()
    need(SOURCE_SHA == args.expected_source_sha256, "bounded helper source differs from the reviewed input")
    root = Path(tempfile.mkdtemp(prefix="dcent-s9-window-"))
    binary = root / "s9-nand-window"
    call(["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", str(args.helper_source), "-o", str(binary)])
    rows = [
        run_case(root, binary, "clean-fpga1", "fpga1", (), None, WINDOW, "success"),
        run_case(root, binary, "known-bad-fpga2", "fpga2", (40, 47), None, 14 * ERASE, "success"),
        run_case(root, binary, "capacity-refusal-fpga2", "fpga2", (40,), None, WINDOW, "capacity-refusal"),
        run_case(root, binary, "new-EIO-last-good-block", "fpga2", (40,), 55 * ERASE // PAGE, 15 * ERASE, "runtime-eio"),
    ]
    print("OFFLINE_S9_BOUNDED_WINDOW_PROOF_OK " + json.dumps({
        "cases": len(rows), "helper_source_sha256": SOURCE_SHA,
        "scope": "Linux nandsim API; synthetic names; native guest CPU; no physical/boot authority",
    }, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print("OFFLINE_S9_BOUNDED_WINDOW_PROOF_REFUSED " + json.dumps({
            "error": str(error), "error_type": type(error).__name__,
        }), file=sys.stderr, flush=True)
        raise SystemExit(1)

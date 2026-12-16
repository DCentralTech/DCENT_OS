#!/usr/bin/env python3
"""Guest-only stock95 FPGA bounds/fault proof on actual Linux nandsim.

Names are mapped privately only after original simulator geometry verification.
The running kernel's actual ubi.mtd parameter and real UBI0 attachment admit the
active bank. This is Linux MTD API evidence, not board boot/PL qualification.
"""

from __future__ import annotations
import argparse
import base64
import gzip
import hashlib
import importlib.util
import json
import os
import re
import stat
import tempfile
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "s9_sim_base", SCRIPT_DIR / "s9_fpga_window_offline_nandsim.py"
)
sim = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sim)
ERASE = sim.ERASE
PAGE = sim.PAGE
WINDOW = sim.WINDOW
EXTENT = 164570
PARTS = (
    (0x80000, "boot"),
    (0x280000, "uboot"),
    (WINDOW, "fpga1"),
    (WINDOW, "fpga2"),
    (0x80000, "uboot_env"),
    (0x80000, "miner_cfg"),
    (0x1600000, "recovery"),
    (0x5F00000, "firmware1"),
    (0x5F00000, "firmware2"),
    (0x2400000, "factory"),
)
need = sim.need
call = sim.call


def admit(active):
    sim.vm_admission()
    receipt = Path("/run/dcent-nandsim-private-root")
    info = receipt.lstat()
    need(
        stat.S_ISREG(info.st_mode)
        and info.st_uid == 0
        and stat.S_IMODE(info.st_mode) == 0o600
        and info.st_nlink == 1
        and info.st_dev == Path("/").stat().st_dev,
        "private root receipt metadata",
    )
    need(
        receipt.read_text()
        == "schema=dcent-nandsim-private-root-v1\nboot_id="
        + Path("/proc/sys/kernel/random/boot_id").read_text(),
        "private root boot binding",
    )
    need(
        any(
            row.split()[1:3] == ["/", "tmpfs"]
            for row in Path("/proc/mounts").read_text().splitlines()
        ),
        "private tmpfs root required",
    )
    tokens = [x for x in Path("/proc/cmdline").read_text().split() if x.startswith("ubi.mtd=")]
    need(
        tokens == [f"ubi.mtd={active + 6}"],
        "actual guest kernel must carry exactly the selected active UBI parameter",
    )
    need(
        not list(Path("/sys/class/mtd").glob("mtd[0-9]*"))
        and not list(Path("/sys/class/ubi").glob("ubi[0-9]*")),
        "refusing pre-existing MTD/UBI",
    )


def verify_simulator():
    original = Path("/proc/mtd").read_bytes()
    rows = original.decode().splitlines()
    need(len(rows) == 11 and rows[0].startswith("dev:"), "expected ten real simulator partitions")
    for index, (size, _) in enumerate(PARTS):
        match = re.fullmatch(
            r'mtd(\d+): ([0-9a-f]+) ([0-9a-f]+) "NAND simulator partition (\d+)"', rows[index + 1]
        )
        need(match is not None, "original MTD name is not simulator-issued")
        need(
            tuple(int(match[i], 16 if i in (2, 3) else 10) for i in range(1, 5))
            == (index, size, ERASE, index),
            "original simulator map differs",
        )
        base = Path(f"/sys/class/mtd/mtd{index}")
        need(
            int((base / "size").read_text()) == size
            and int((base / "erasesize").read_text()) == ERASE
            and int((base / "writesize").read_text()) == PAGE,
            "sysfs geometry mismatch",
        )
        major, minor = map(int, (base / "dev").read_text().split(":"))
        node = Path(f"/dev/mtd{index}")
        if not node.exists():
            os.mknod(node, stat.S_IFCHR | 0o600, os.makedev(major, minor))
        info = node.stat()
        need(
            stat.S_ISCHR(info.st_mode) and info.st_rdev == os.makedev(major, minor),
            "MTD character identity differs",
        )
    return original


def names_view(directory, bound):
    proc = directory / "proc-mtd"
    proc.write_text(
        "dev: size erasesize name\n"
        + "".join(
            f'mtd{i}: {size:08x} {ERASE:08x} "{name}"\n' for i, (size, name) in enumerate(PARTS)
        )
    )
    pairs = [(proc, "/proc/mtd")]
    for i, (_, name) in enumerate(PARTS):
        file = directory / f"mtd{i}-name"
        file.write_text(name + "\n")
        pairs.append((file, f"/sys/class/mtd/mtd{i}/name"))
    for source, target in pairs:
        source.chmod(0o444)
        call(["mount", "--bind", str(source), target])
        bound.append(target)


def ubi_nodes():
    for base in Path("/sys/class/ubi").glob("ubi*"):
        if not (base / "dev").exists():
            continue
        major, minor = map(int, (base / "dev").read_text().split(":"))
        node = Path("/dev") / base.name
        if not node.exists():
            os.mknod(node, stat.S_IFCHR | 0o600, os.makedev(major, minor))


def digest_partition(index):
    fd = os.open(f"/dev/mtd{index}", os.O_RDONLY | os.O_CLOEXEC)
    try:
        digest = hashlib.sha256()
        size = PARTS[index][0]
        for offset in range(0, size, 256 * 1024):
            digest.update(sim.read_at(fd, offset, min(256 * 1024, size - offset)))
        return digest.hexdigest()
    finally:
        os.close(fd)


def trace(binary, args, directory, label):
    path = directory / (label + ".strace")
    result = call(
        [
            "strace",
            "-f",
            "-qq",
            "-X",
            "raw",
            "-s",
            "128",
            "-o",
            str(path),
            "-e",
            "trace=execve,ioctl,pwrite64",
            str(binary),
            *map(str, args),
        ],
        check=False,
    )
    (directory / (label + ".stdout")).write_text(result.stdout)
    (directory / (label + ".stderr")).write_text(result.stderr)
    text = path.read_text()
    writes = [
        (int(size), int(offset), int(rc))
        for size, offset, rc in re.findall(r"pwrite64\(.*?,\s*(\d+),\s*(\d+)\)\s+=\s+(-?\d+)", text)
    ]
    calls = sim.parse_ioctl_calls(text, sim.READ_ONLY_MTD_IOCTL_IDS | {0x40084D02})
    erases = []
    for _, request, argument, rc in calls:
        if request != 0x40084D02:
            continue
        match = re.fullmatch(
            r"\{start=(0x[0-9a-f]+|[0-9]+), length=(0x[0-9a-f]+|[0-9]+)\}", argument
        )
        need(match is not None, "unparsed erase extent: " + argument)
        erases.append((int(match[1], 0), int(match[2], 0), rc))
    return result, writes, erases


def run_case(
    root,
    binary,
    payload,
    active,
    name,
    bad_local=(),
    weak=False,
    capacity=False,
    active_refusal=False,
    erase_eio=False,
):
    directory = root / name
    directory.mkdir(mode=0o700)
    target = 3 - active
    target_mtd = target + 1
    base_block = 24 if target == 1 else 40
    bad = tuple(base_block + i for i in bad_local)
    weak_page = (base_block + 15) * ERASE // PAGE if weak else None
    args = [
        "modprobe",
        "nandsim",
        "id_bytes=0x20,0xaa,0x00,0x15",
        "overridesize=11",
        "parts=4,20,16,16,4,4,176,760,760,288",
    ]
    if bad:
        args.append("badblocks=" + ",".join(map(str, bad)))
    if weak:
        args.append(f"weakpages={weak_page}:0")
    if erase_eio:
        args.append(f"weakblocks={base_block + 15}:0")
    owned = False
    ubi_owned = False
    bound = []
    fd = -1
    exported = False
    try:
        call(args)
        owned = True
        original = verify_simulator()
        (directory / "original-proc-mtd").write_bytes(original)
        (directory / "original-cmdline").write_bytes(Path("/proc/cmdline").read_bytes())
        call(["ubiformat", f"/dev/mtd{active + 6}", "-y"])
        call(["modprobe", "ubi", "fm_autoconvert=0"])
        if not Path("/sys/class/ubi/ubi0").exists():
            call(["ubiattach", "/dev/ubi_ctrl", "-m", str(active + 6), "-d", "0"])
        need(
            Path("/sys/class/ubi/ubi0/mtd_num").read_text().strip() == str(active + 6),
            "actual UBI0 source mismatch",
        )
        ubi_owned = True
        ubi_nodes()
        for volume in ("kernel", "rootfs", "rootfs_data"):
            call(["ubimkvol", "/dev/ubi0", "-N", volume, "-s", "1MiB"])
        ubi_nodes()
        names_view(directory, bound)
        # Actual donor bytes protect the active PL image; all non-target
        # partitions (including the entire environment) are hashed independently.
        protected = os.open(f"/dev/mtd{active + 1}", os.O_RDWR | os.O_CLOEXEC)
        data = payload.read_bytes()
        padded = data + b"\xff" * ((-len(data)) % PAGE)
        need(os.pwrite(protected, padded, 0) == len(padded), "seed active FPGA")
        os.close(protected)
        env_fd = os.open("/dev/mtd4", os.O_RDWR | os.O_CLOEXEC)
        for offset in (0, ERASE):
            need(
                os.pwrite(env_fd, b"ENV-PROTECTED".ljust(PAGE, b"X"), offset) == PAGE,
                "seed env sentinel",
            )
        os.close(env_fd)
        fd = os.open(f"/dev/mtd{target_mtd}", os.O_RDWR | os.O_CLOEXEC)
        good = sim.good_blocks(fd, 0)
        need(len(good) == 16 - len(bad_local), "real injected bad map differs")
        if good and not weak:
            need(
                os.pwrite(fd, b"OLD-FPGA".ljust(PAGE, b"X"), good[0]) == PAGE,
                "seed old inactive prefix",
            )
        before = {str(i): digest_partition(i) for i in range(10) if i != target_mtd}
        target_before = digest_partition(target_mtd)
        bank = f"fpga{active if active_refusal else target}"
        checked, cw, ce = trace(binary, ["stock95-check", bank, payload], directory, "check")
        need(not cw and not ce, "capacity check mutated flash")
        installed, writes, erases = trace(
            binary, ["stock95-install", bank, payload], directory, "install"
        )
        print(
            "OFFLINE_S9_STOCK95_OBSERVED "
            + json.dumps(
                {
                    "case": name,
                    "install_rc": installed.returncode,
                    "install_stdout": installed.stdout,
                    "install_stderr": installed.stderr,
                    "parsed_erases": len(erases),
                    "parsed_writes": len(writes),
                },
                sort_keys=True,
            ),
            flush=True,
        )
        if active_refusal:
            need(
                checked.returncode != 0
                and installed.returncode != 0
                and "active FPGA bank is immutable" in installed.stderr,
                "active bank was not refused",
            )
            need(not writes and not erases, "active bank mutation occurred")
        elif capacity:
            need(
                checked.returncode != 0
                and installed.returncode != 0
                and "insufficient good capacity before erase" in installed.stderr,
                "capacity denial failed",
            )
            need(not writes and not erases, "capacity failure mutated target")
            need(
                digest_partition(target_mtd) == target_before,
                "capacity failure changed target bytes",
            )
        else:
            need(checked.returncode == 0, "inactive capacity check failed: " + checked.stderr)
            need(
                len(erases) == len(good), "erase trace does not cover exactly admitted good blocks"
            )
            need(
                [pos for pos, _, _ in erases] == good, "erases differ from physical good-block map"
            )
            for pos, length, _ in erases:
                need(length == ERASE and 0 <= pos and pos + length <= WINDOW, "erase escaped 2MiB")
            for amount, pos, _ in writes:
                need(
                    amount == PAGE
                    and 0 <= pos
                    and pos + amount <= WINDOW
                    and pos // ERASE not in bad_local,
                    "write escaped known-good 2MiB",
                )
            if erase_eio:
                need(
                    installed.returncode != 0
                    and "stock95 bounded erase failed (errno=5)" in installed.stderr,
                    "new erase EIO was not observed",
                )
                need(
                    erases[-1] == (15 * ERASE, ERASE, -1) and not writes,
                    "erase EIO was not terminal before page writes",
                )
                need(
                    "state=readback_verified" not in installed.stdout,
                    "failed erase fabricated success",
                )
            elif weak:
                need(
                    installed.returncode != 0
                    and "bounded page write failed (errno=5)" in installed.stderr,
                    "new program EIO was not observed",
                )
                need(
                    writes and writes[-1] == (PAGE, 15 * ERASE, -1),
                    "new EIO was not at last good block",
                )
                need(all(rc == PAGE for _, _, rc in writes[:-1]), "earlier write failed")
                need(
                    "state=readback_verified" not in installed.stdout,
                    "failed write fabricated success",
                )
            else:
                need(
                    installed.returncode == 0 and "state=readback_verified" in installed.stdout,
                    "bounded install failed: " + installed.stderr,
                )
                need(
                    len(writes) == 81 and all(rc == PAGE for _, _, rc in writes),
                    "page trace incomplete",
                )
                outfile = directory / "exclusive-read.bin"
                read, _, _ = trace(
                    binary, ["stock95-read", bank, EXTENT, outfile], directory, "read"
                )
                verified, _, _ = trace(
                    binary, ["stock95-verify", bank, payload], directory, "verify"
                )
                need(
                    read.returncode == 0
                    and verified.returncode == 0
                    and outfile.read_bytes() == data,
                    "independent logical read/verify differs",
                )
        after = {str(i): digest_partition(i) for i in range(10) if i != target_mtd}
        need(before == after, "active FPGA, env or outside partition changed")
        if active_refusal:
            need(
                digest_partition(target_mtd) == target_before,
                "active refusal changed inactive target",
            )
        row = {
            "case": name,
            "active_bank": active,
            "inactive_bank": target,
            "bad_local_blocks": list(bad_local),
            "weak_page": weak_page,
            "check_rc": checked.returncode,
            "install_rc": installed.returncode,
            "page_write_calls": len(writes),
            "last_page_write": writes[-1] if writes else None,
            "erase_calls": len(erases),
            "outside_partition_sha256": before,
            "active_environment_and_outside_unchanged": True,
            "original_simulator_proc_sha256": hashlib.sha256(original).hexdigest(),
            "actual_kernel_cmdline_sha256": hashlib.sha256(
                Path("/proc/cmdline").read_bytes()
            ).hexdigest(),
            "actual_ubi0_mtd": active + 6,
            "source_sha256": SOURCE_SHA,
            "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
            "execution": EXECUTION,
            "physical_or_boot_proof": False,
        }
        print("OFFLINE_S9_STOCK95_CASE_OK " + json.dumps(row, sort_keys=True), flush=True)
        print(
            "OFFLINE_S9_STOCK95_TRACE_BUNDLE "
            + json.dumps(
                {
                    "case": name,
                    "files": {
                        p.name: base64.b64encode(gzip.compress(p.read_bytes(), mtime=0)).decode()
                        for p in sorted(directory.iterdir())
                        if p.is_file() and p.suffix != "bin"
                    },
                },
                sort_keys=True,
            ),
            flush=True,
        )
        exported = True
        return row
    finally:
        if not exported:
            print(
                "OFFLINE_S9_STOCK95_TRACE_BUNDLE "
                + json.dumps(
                    {
                        "case": name,
                        "failed": True,
                        "files": {
                            p.name: base64.b64encode(
                                gzip.compress(p.read_bytes(), mtime=0)
                            ).decode()
                            for p in sorted(directory.iterdir())
                            if p.is_file() and p.suffix != "bin"
                        },
                    },
                    sort_keys=True,
                ),
                flush=True,
            )
        if fd >= 0:
            os.close(fd)
        for target_path in reversed(bound):
            call(["umount", target_path])
        if ubi_owned:
            need(
                Path("/sys/class/ubi/ubi0/mtd_num").read_text().strip() == str(active + 6),
                "cleanup UBI ownership changed",
            )
            call(["ubidetach", "-d", "0"])
        if owned:
            call(["modprobe", "-r", "nandsim"])


def packaged_arm(binary, args, root):
    need(
        args.interpreter is not None and args.expected_binary_sha256 is not None,
        "ARM proof needs pinned binary/interpreter",
    )
    interpreter = args.interpreter.resolve()
    need(
        hashlib.sha256(interpreter.read_bytes()).hexdigest()
        == "d915a5b46ba2aba3d9a08a51d1c3fd429d144d1f7be83b238c50b840d46532c2",
        "unreviewed MTD QEMU interpreter",
    )
    tool_path = args.helper_source.parent.parent / "core/s9_nand_tool.py"
    tool_spec = importlib.util.spec_from_file_location("reviewed_s9_tool", tool_path)
    tool = importlib.util.module_from_spec(tool_spec)
    tool_spec.loader.exec_module(tool)
    blob = tool.verify_bundle(args.packaged_arm.parent)
    need(
        blob == args.packaged_arm.read_bytes()
        and hashlib.sha256(blob).hexdigest() == args.expected_binary_sha256,
        "packaged ARM pair/hash mismatch",
    )
    binary.write_bytes(blob)
    binary.chmod(0o755)
    call(["modprobe", "binfmt_misc"])
    register = Path("/proc/sys/fs/binfmt_misc/register")
    mounted = False
    if not register.exists():
        call(["mount", "-t", "binfmt_misc", "dcent-stock95-binfmt", str(register.parent)])
        mounted = True
    entry = register.parent / "dcent-stock95-arm"
    need(not entry.exists(), "refusing existing ARM binfmt owner")
    magic = bytes.fromhex("7f454c4601010100000000000000000002002800")
    mask = bytes.fromhex("ffffffffffffff00fffffffffffffffffeffffff")

    def escaped(data):
        return "".join("\\x" + format(byte, "02x") for byte in data).encode()

    register.write_bytes(
        b":dcent-stock95-arm:M::"
        + escaped(magic)
        + b":"
        + escaped(mask)
        + b":"
        + str(interpreter).encode()
        + b":F\n"
    )
    (root / "binfmt-registration").write_text(entry.read_text())
    print(
        "OFFLINE_S9_STOCK95_ARM_ENGINE_OK "
        + json.dumps(
            {
                "interpreter_sha256": hashlib.sha256(interpreter.read_bytes()).hexdigest(),
                "binary_sha256": hashlib.sha256(blob).hexdigest(),
            },
            sort_keys=True,
        ),
        flush=True,
    )
    return entry, mounted


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--helper-source", type=Path, required=True)
    parser.add_argument("--expected-source-sha256", required=True)
    parser.add_argument("--active-bank", type=int, choices=(1, 2), required=True)
    parser.add_argument("--donor-archive", type=Path, required=True)
    parser.add_argument("--packaged-arm", type=Path)
    parser.add_argument("--expected-binary-sha256")
    parser.add_argument("--interpreter", type=Path)
    args = parser.parse_args()
    admit(args.active_bank)
    global SOURCE_SHA, EXECUTION
    SOURCE_SHA = hashlib.sha256(args.helper_source.read_bytes()).hexdigest()
    need(SOURCE_SHA == args.expected_source_sha256, "source hash mismatch")
    EXECUTION = "native-source"
    root = Path(tempfile.mkdtemp(prefix="dcent-stock95-proof-"))
    binary = root / "s9-nand-window"
    entry = None
    binfmt_mounted = False
    if args.packaged_arm:
        EXECUTION = "packaged-arm-qemu-mtd"
        entry, binfmt_mounted = packaged_arm(binary, args, root)
    else:
        call(
            [
                "cc",
                "-std=c11",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                str(args.helper_source),
                "-o",
                str(binary),
            ]
        )
    need(
        hashlib.sha256(args.donor_archive.read_bytes()).hexdigest()
        == "c1cd8a658bd940f9eef5e3372839e037fcd330bbf8f7ced7c9b6b76bd09162ac",
        "donor archive changed",
    )
    import tarfile

    with tarfile.open(args.donor_archive) as tar:
        names = [
            n
            for n in tar.getnames()
            if n.endswith("/firmware/system.bit.gz") or n == "firmware/system.bit.gz"
        ]
        need(len(names) == 1, "donor FPGA inventory")
        data = tar.extractfile(names[0]).read()
    need(
        len(data) == EXTENT
        and hashlib.sha256(data).hexdigest()
        == "bdf2b3bff4f5f06169b302ccfac8424e46bb2089b6313e363457bf2ae1d4bd40",
        "donor FPGA pin changed",
    )
    payload = root / "system.bit.gz"
    payload.write_bytes(data)
    payload.chmod(0o400)
    try:
        rows = [
            run_case(root, binary, payload, args.active_bank, "clean"),
            run_case(root, binary, payload, args.active_bank, "known-bad", (0, 15)),
            run_case(
                root,
                binary,
                payload,
                args.active_bank,
                "capacity-refusal",
                tuple(range(15)),
                capacity=True,
            ),
            run_case(
                root,
                binary,
                payload,
                args.active_bank,
                "new-EIO-last-good",
                tuple(range(14)),
                weak=True,
            ),
            run_case(
                root,
                binary,
                payload,
                args.active_bank,
                "new-erase-EIO-last-good",
                tuple(range(14)),
                erase_eio=True,
            ),
            run_case(
                root, binary, payload, args.active_bank, "active-refusal", active_refusal=True
            ),
        ]
        print(
            "OFFLINE_S9_STOCK95_FPGA_PROOF_OK "
            + json.dumps(
                {
                    "cases": len(rows),
                    "active_bank": args.active_bank,
                    "source_sha256": SOURCE_SHA,
                    "execution": EXECUTION,
                    "physical_or_boot_proof": False,
                },
                sort_keys=True,
            ),
            flush=True,
        )
    finally:
        if entry is not None:
            entry.write_text("-1\n")
        if binfmt_mounted:
            call(["umount", "/proc/sys/fs/binfmt_misc"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

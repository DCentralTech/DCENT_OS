#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Run the K210 Phase A and console firmware in a headless Renode model."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from build_k210_candidate import BuildError, inspect_k210_elf


ELF_DIR = Path(__file__).resolve().parent.parent / "k210-firmware/target/riscv64gc-unknown-none-elf/release"
UART_BEACON = b"DCENT-K210 RENODE safe-idle v1\n"
ECALL_ADDRESS = 0x80010000
ECALL = 0x00000073
WFI = b"\x73\x00\x50\x10"


class EmulationError(ValueError):
    pass


def register(log: str, key: str) -> int:
    value = re.search(rf"^{key}\n+(0x[0-9a-fA-F]+)\s*$", log, re.MULTILINE)
    if value is None:
        raise EmulationError(f"missing Renode register result {key}\n{log}")
    return int(value[1], 16)


def boot_commands(platform: Path, elf: Path, uart_path: Path) -> str:
    return f'''mach create
machine LoadPlatformDescription @{platform}
machine SetSerialExecution True
sysbus LoadELF @{elf}
uart CreateFileBackend @{uart_path}
emulation RunFor "00:00:00.010"
echo "HART0_PC"
cpu1 PC
echo "HART1_PC"
cpu2 PC
echo "HART0_SP"
cpu1 SP
echo "HART1_SP"
cpu2 SP
echo "HART0_MTVEC"
cpu1 MTVEC
echo "HART1_MTVEC"
cpu2 MTVEC
echo "HART0_BOOT_MIE"
cpu1 MIE
echo "HART1_BOOT_MIE"
cpu2 MIE
$trap = `cpu1 MTVEC`
machine Reset
sysbus LoadELF @{elf}
emulation RunFor "00:00:00.010"
echo "HART0_PC_AFTER_RESET"
cpu1 PC
echo "HART1_PC_AFTER_RESET"
cpu2 PC
machine Reset
sysbus LoadELF @{elf}
cpu1 MTVEC $trap
cpu1 MIE 0x8
sysbus WriteDoubleWord {ECALL_ADDRESS:#x} {ECALL:#x}
cpu1 PC {ECALL_ADDRESS:#x}
emulation RunFor "00:00:00.010"
echo "HART0_PC_AFTER_TRAP"
cpu1 PC
echo "HART0_MCAUSE"
cpu1 MCAUSE
echo "HART0_MEPC"
cpu1 MEPC
echo "HART0_MIE"
cpu1 MIE
echo "END_BOOT_REPLAY"
quit
'''


def run_boot(renode: Path, platform: bytes, elf: Path, expected_uart: bytes) -> dict:
    data = elf.read_bytes()
    info = inspect_k210_elf(data)
    segments = info["load_segments"]
    text = next(segment for segment in segments if segment["flags"] & 1)
    start = int(text["virtual_address"], 16)
    offset, size = text["file_offset"], text["file_size"]
    image_end = max(int(p["virtual_address"], 16) + p["memory_size"] for p in segments)
    if image_end > ECALL_ADDRESS:
        raise EmulationError("emulator trap injection address would overlap the ELF")
    # Renode reports the PC immediately after the WFI instruction while waiting.
    wait_pcs = {start + i + 4 for i in range(0, size - 3, 2) if data[offset + i:offset + i + 4] == WFI}
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="dcent-k210-renode-") as directory:
        scratch = Path(directory)
        script, uart_path = scratch / "boot.resc", scratch / "uart.log"
        copied_platform, copied_elf = scratch / "kendryte_k210.repl", scratch / elf.name
        copied_platform.write_bytes(platform)
        copied_elf.write_bytes(data)
        script.write_text(boot_commands(copied_platform, copied_elf, uart_path), encoding="utf-8")
        process = subprocess.run(
            [str(renode), "--plain", "--console", "--disable-gui", "--hide-analyzers", "--hide-log", str(script)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=40,
        )
        log = process.stdout.replace("\r", "")
        if process.returncode or "\nEND_BOOT_REPLAY\n" not in log:
            raise EmulationError(f"Renode did not finish the K210 replay for {elf.name}\n{log}")
        uart = uart_path.read_bytes()

    first = [register(log, f"HART{hart}_PC") for hart in (0, 1)]
    reset = [register(log, f"HART{hart}_PC_AFTER_RESET") for hart in (0, 1)]
    if first != reset or any(pc not in wait_pcs for pc in first):
        raise EmulationError(f"{elf.name}: both harts must reach the same WFI sites after reset")
    if any(register(log, f"HART{hart}_BOOT_MIE") for hart in (0, 1)):
        raise EmulationError(f"{elf.name}: a boot hart reached WFI with interrupt sources enabled")
    stack = register(log, "HART0_SP")
    if stack != image_end or stack % 16 or register(log, "HART1_SP") != 0:
        raise EmulationError(f"{elf.name}: invalid stack initialization or hart 1 park")
    trap_vector = register(log, "HART0_MTVEC")
    if not start <= trap_vector < start + size or trap_vector != register(log, "HART1_MTVEC"):
        raise EmulationError(f"{elf.name}: machine trap vector was not installed on both harts")
    trap_pc = register(log, "HART0_PC_AFTER_TRAP")
    if (trap_pc != first[1] or register(log, "HART0_MCAUSE") != 11
            or register(log, "HART0_MEPC") != ECALL_ADDRESS or register(log, "HART0_MIE") != 0):
        raise EmulationError(f"{elf.name}: an injected M-mode ECALL failed to enter the interrupt-disabled park loop")
    if uart != expected_uart:
        raise EmulationError(f"{elf.name}: unexpected UART data {uart!r}")
    return {
        "elf_sha256": hashlib.sha256(data).hexdigest(),
        "boot_pc": list(map(hex, first)),
        "reset_pc": list(map(hex, reset)),
        "trap_vector": hex(trap_vector),
        "trap_pc": hex(trap_pc),
        "trap_cause": 11,
        "uart_bytes": len(uart),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--renode-dir", type=Path, required=True, help="extracted Renode portable directory")
    parser.add_argument("--elf-dir", type=Path, default=ELF_DIR)
    args = parser.parse_args()
    renode = (args.renode_dir / "renode").resolve()
    try:
        platform = (args.renode_dir / "platforms/cpus/kendryte_k210.repl").read_bytes()
        version = subprocess.check_output([str(renode), "--version"], text=True, timeout=20)
        report = {"renode_version": version.splitlines()[0],
                  "platform_sha256": hashlib.sha256(platform).hexdigest()}
        for variant, uart in (("safe-idle-runtime", b""), ("renode-console", UART_BEACON * 2)):
            report[variant] = run_boot(renode, platform, args.elf_dir / f"dcent-k210-{variant}", uart)
        print(json.dumps(report, indent=2))
    except (OSError, BuildError, EmulationError, subprocess.SubprocessError) as exc:
        print(f"K210 Renode boot: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

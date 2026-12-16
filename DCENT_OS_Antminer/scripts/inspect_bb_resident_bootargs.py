#!/usr/bin/env python3
"""Compare a resident-SD producer's literal uEnv bootargs with one guest observation.

The producer supplies uEnv.txt from the candidate disk, and WP-40 supplies the
observed guest command line. WP-40 and WP-23 issue their respective release verdicts.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat


def compare_bootargs(uenv: bytes, observed: bytes, expected_panic_seconds: int) -> dict:
    if type(expected_panic_seconds) is not int or expected_panic_seconds <= 0:
        raise ValueError("positive approved panic timeout required")
    values = {}
    for raw_line in uenv.splitlines():
        if not raw_line.strip() or raw_line.startswith(b"#"):
            continue
        name, sep, value = raw_line.decode("ascii").partition("=")
        if not sep or name in values:
            raise ValueError("ambiguous uEnv assignment")
        values[name] = value

    # This is the literal four-command grammar emitted by the resident-uEnv
    # producer. Unknown boot scripts need their own observed loader trace.
    launch = values.get("uenvcmd", "").split("; ")
    if len(launch) == 2 and re.fullmatch(r"echo [A-Za-z0-9 _-]+", launch[0]):
        launch = launch[1:]
    route = {
        "mmcdev": "0",
        "mmcpart": "1",
        "loaduimage": "load mmc ${mmcdev}:${mmcpart} ${loadaddr} ${bootfile}",
        "loadfdt": "load mmc ${mmcdev}:${mmcpart} ${fdtaddr} ${fdtfile}",
        "loadinitramfs": "load mmc ${mmcdev}:${mmcpart} ${initramfsaddr} ${initramfsfile}",
        "bootinitramfs": "bootm ${loadaddr} ${initramfsaddr} ${fdtaddr}",
    }
    if launch != ["run loaduimage loadfdt loadinitramfs bootinitramfs"] or any(
        values.get(k) != v for k, v in route.items()
    ):
        raise ValueError("resident mmc0:1 launch grammar unobserved")
    for name in ("loadaddr", "fdtaddr", "initramfsaddr"):
        if not re.fullmatch(r"0x[0-9a-fA-F]+", values.get(name, "")):
            raise ValueError("unsupported load address")
    for name in ("bootfile", "fdtfile", "initramfsfile"):
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", values.get(name, "")):
            raise ValueError("unsupported payload filename")

    args = values.get("bootargs", "").split()
    if not args or any(not re.fullmatch(r"[A-Za-z0-9_.,/=:+@-]+", arg) for arg in args):
        raise ValueError("literal bootargs required")
    if args != observed.decode("ascii").split():
        raise ValueError("guest cmdline differs from selected bootargs")
    kernel_args = args[:args.index("--")] if "--" in args else args
    if [a for a in kernel_args if a.startswith("panic=")] != [f"panic={expected_panic_seconds}"]:
        raise ValueError("missing, ambiguous or unapproved panic timeout")
    return {
        "uenv_sha256": hashlib.sha256(uenv).hexdigest(),
        "observed_cmdline_sha256": hashlib.sha256(observed).hexdigest(),
        "panic_seconds": expected_panic_seconds,
        "files": [values[name] for name in ("bootfile", "fdtfile", "initramfsfile")],
    }


def read_capture(path: Path) -> bytes:
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("ordinary capture file required")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise ValueError("ordinary capture file required")
        data = source.read(65537)
    if len(data) > 65536:
        raise ValueError("capture exceeds 64 KiB")
    return data


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--uenv", type=Path, required=True)
    parser.add_argument("--observed-cmdline", type=Path, required=True)
    parser.add_argument("--expected-panic-seconds", type=int, required=True)
    args = parser.parse_args()
    try:
        result = compare_bootargs(
            read_capture(args.uenv), read_capture(args.observed_cmdline), args.expected_panic_seconds
        )
    except (ValueError, OSError) as exc:
        parser.exit(1, f"{exc}\n")
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

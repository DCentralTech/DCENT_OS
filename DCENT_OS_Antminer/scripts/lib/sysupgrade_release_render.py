#!/usr/bin/env python3
"""Remove offline fixtures while preserving the production updater guards.

The three supported outer conditions are deliberately exact. An unfamiliar
hook form is a build error, never permission to discard an unknown shell body.
This is a renderer for this source contract, not a general shell parser.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

HOOK = "DCENT_SYSUPGRADE_OFFLINE_HARNESS"
POSITIVE = 'if [ "${DCENT_SYSUPGRADE_OFFLINE_HARNESS:-0}" = "1" ]; then'
NEGATIVE = 'if [ "${DCENT_SYSUPGRADE_OFFLINE_HARNESS:-0}" != "1" ]; then'
CAPSULE_CHECK = '[ "${DCENT_SYSUPGRADE_OFFLINE_HARNESS:-0}" != 1 ] || exit 1'
FORBIDDEN = (
    HOOK, "DCENT_SYSUPGRADE_OFFLINE_MARKER",
    "dcent-sysupgrade-offline-nandsim-harness-v1",
    "offline harness overrides are disabled",
)
GUARDS = (
    'exec "$DEPLOY_LOCK_HELPER" -- env DCENT_SYSUPGRADE_DEPLOY_LOCK_HELD=1 "$0" "$@"',
    '[ "$(readlink "/proc/$PPID/exe" 2>/dev/null)" = "$DEPLOY_LOCK_HELPER" ] || {',
    '. "$DEPLOY_UPGRADE_GUARD"',
    'command -v dcent_deploy_upgrade_guard >/dev/null 2>&1 && dcent_deploy_upgrade_guard || exit 1',
)


def _end_if(lines: list[str], start: int) -> int:
    depth = 0
    for index in range(start, len(lines)):
        line = lines[index].strip()
        if "<<" in line:
            raise ValueError("offline wrapper contains unsupported shell heredoc")
        if re.match(r"^if(?:\s|$)", line):
            if not line.endswith("; then"):
                raise ValueError("offline wrapper contains unsupported multiline shell if")
            depth += 1
        elif line == "fi":
            depth -= 1
            if depth == 0:
                return index
        elif depth == 1 and re.match(r"^(?:else|elif)(?:\s|$)", line):
            raise ValueError("offline wrapper has an unexpected alternative branch")
    raise ValueError("unterminated offline wrapper")


def render_writer(source: str) -> str:
    if (not source.startswith("#!/bin/sh\n") or "\0" in source or "\r" in source
            or len(source.encode()) > 1024 * 1024):
        raise ValueError("updater must be a canonical LF-only POSIX shell script")
    lines = source.splitlines(keepends=True)
    output: list[str] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        stripped = line.strip()
        if stripped in (POSITIVE, NEGATIVE):
            end = _end_if(lines, index)
            if stripped == NEGATIVE:
                output.extend(lines[index + 1:end])
            index = end + 1
        elif stripped == CAPSULE_CHECK:
            index += 1
        else:
            output.append(line)
            index += 1
    rendered = "".join(output)
    if any(token in rendered for token in FORBIDDEN):
        raise ValueError("unrecognized offline hook remains in production updater")
    # Comments or quoted diagnostic strings containing an old guard must not
    # satisfy this source contract. Require each complete expected shell line.
    lines_present = {" ".join(line.strip().split()) for line in rendered.splitlines()
                     if not line.lstrip().startswith("#")}
    if any(" ".join(guard.split()) not in lines_present for guard in GUARDS):
        raise ValueError("production deploy exclusion/upgrade guard is missing")
    try:
        syntax = subprocess.run(["sh", "-n"], input=rendered, text=True,
                                capture_output=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ValueError("production shell syntax could not be verified") from error
    if syntax.returncode:
        raise ValueError("rendered production shell is invalid: " + syntax.stderr[:300])
    return rendered


def _identity(value: os.stat_result) -> tuple:
    return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns,
            value.st_ctime_ns, value.st_mode, value.st_nlink, value.st_uid, value.st_gid)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("writer", type=Path)
    args = parser.parse_args()
    path = args.writer
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
        parser.error("writer must be a single-link regular file")
    if before.st_size > 1024 * 1024:
        parser.error("writer exceeds its source bound")
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(descriptor, "rb") as stream:
            if _identity(os.fstat(stream.fileno())) != _identity(before):
                parser.error("writer changed before source read")
            data = stream.read(1024 * 1024 + 1)
            if _identity(os.fstat(stream.fileno())) != _identity(before):
                parser.error("writer changed during source read")
        rendered = render_writer(data.decode("utf-8"))
    except (ValueError, UnicodeError) as error:
        parser.error(str(error))
    current = path.lstat()
    if _identity(before) != _identity(current):
        parser.error("writer changed while rendering")
    descriptor, temporary = tempfile.mkstemp(prefix=".sysupgrade-render-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(rendered)
            stream.flush()
            os.fsync(stream.fileno())
            os.fchmod(stream.fileno(), 0o755)
        if _identity(path.lstat()) != _identity(before):
            parser.error("writer changed before publication")
        os.replace(temporary, path)
    finally:
        if os.path.lexists(temporary):
            os.unlink(temporary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

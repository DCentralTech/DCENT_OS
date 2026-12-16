#!/usr/bin/python3
"""Finish saved-seed initialization after native SD admission; never credit it."""

from __future__ import annotations

import argparse
import fcntl
import importlib.util
import json
import os
import re
import stat
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

RUN = Path("/run/dcentos/seed-entropy")
READY = Path("/run/dcentos/native-zynq-sd-ready")
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
DATA = Path("/data")
STORAGE = Path("/usr/libexec/dcentos/native-zynq-sd-storage.py")
HELPER = Path("/usr/sbin/seed-entropy")
OWNER = 0
LOCK_FD = 9
TOTAL_SECONDS = 180
HELPER_SECONDS = 5
RETRY_SECONDS = 1
NOT_READY = b"seed-entropy: kernel random pool is not initialized"
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


def directory(path: Path) -> int:
    fd = os.open(path, FLAGS | os.O_DIRECTORY)
    try:
        info = os.fstat(fd)
        if info.st_uid != OWNER or info.st_mode & 0o022:
            raise ValueError("trusted directory required")
        if not os.path.samestat(info, path.lstat()):
            raise ValueError("directory identity changed")
        return fd
    except BaseException:
        os.close(fd)
        raise


def regular(info, *, limit=4096):
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != OWNER
        or stat.S_IMODE(info.st_mode) != 0o600
        or info.st_nlink != 1
        or info.st_size > limit
    ):
        raise ValueError("bounded private regular file required")


def read_at(parent: int, name: str, limit=4096) -> bytes:
    fd = os.open(name, FLAGS, dir_fd=parent)
    try:
        before = os.fstat(fd)
        regular(before, limit=limit)
        body = os.read(fd, limit + 1)
        after = os.fstat(fd)
        path = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if (
            len(body) > limit
            or not os.path.samestat(before, path)
            or (before.st_size, before.st_mtime_ns, before.st_ctime_ns)
            != (after.st_size, after.st_mtime_ns, after.st_ctime_ns)
        ):
            raise ValueError("private file identity changed")
        return body
    finally:
        os.close(fd)


def boot_epoch() -> str:
    boot = BOOT_ID.read_text(encoding="ascii").strip()
    if not UUID.fullmatch(boot):
        raise ValueError("kernel boot epoch required")
    parent = directory(READY.parent)
    try:
        if read_at(parent, READY.name, 128).decode("ascii").strip() != boot:
            raise ValueError("current native SD readiness required")
    finally:
        os.close(parent)
    return boot


def cancelled(parent: int, boot: str) -> bool:
    try:
        body = read_at(parent, "cancel", 128)
    except FileNotFoundError:
        return False
    if body != (boot + "\n").encode("ascii"):
        raise ValueError("cancellation epoch differs")
    return True


def status(parent: int, boot: str, phase: str, attempt: int):
    # Diagnostic state only: no seed bytes, seed digests or CRNG-ready claim.
    body = json.dumps({"boot_id": boot, "phase": phase, "attempt": attempt})
    name = f".status.{os.getpid()}.{time.monotonic_ns()}.new"
    fd = os.open(
        name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600, dir_fd=parent,
    )
    try:
        with os.fdopen(fd, "w", closefd=False, encoding="ascii") as stream:
            stream.write(body + "\n")
            stream.flush()
        os.replace(name, "status.json", src_dir_fd=parent, dst_dir_fd=parent)
    finally:
        os.close(fd)
        try:
            os.unlink(name, dir_fd=parent)
        except FileNotFoundError:
            pass


def load_storage():
    spec = importlib.util.spec_from_file_location("native_sd_storage", STORAGE)
    if spec is None or spec.loader is None:
        raise ValueError("native SD storage verifier required")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@contextmanager
def admitted_keys(storage):
    profile = storage.prepare(verification_only=True)
    parent = directory(DATA)
    keys = -1
    try:
        info = os.fstat(parent)
        node = Path(profile["data_device"]).lstat()
        if not stat.S_ISBLK(node.st_mode) or info.st_dev != node.st_rdev:
            raise ValueError("data descriptor must match the admitted SD device")
        keys = os.open("keys", FLAGS | os.O_DIRECTORY, dir_fd=parent)
        key_info = os.fstat(keys)
        if (
            key_info.st_uid != OWNER
            or stat.S_IMODE(key_info.st_mode) != 0o700
            or key_info.st_dev != info.st_dev
            or not os.path.samestat(
                key_info, os.stat("keys", dir_fd=parent, follow_symlinks=False)
            )
        ):
            raise ValueError("private keys directory on admitted data required")
        again = storage.prepare(verification_only=True)
        if again != profile or not os.path.samestat(info, DATA.lstat()):
            raise ValueError("data admission changed while opening keys")
        yield keys
        if (
            storage.prepare(verification_only=True) != profile
            or not os.path.samestat(info, DATA.lstat())
            or not os.path.samestat(
                key_info, os.stat("keys", dir_fd=parent, follow_symlinks=False)
            )
        ):
            raise ValueError("data admission changed during initialization")
    finally:
        if keys >= 0:
            os.close(keys)
        os.close(parent)


def reconcile(parent, boot, storage, *, clock=time.monotonic, sleep=time.sleep,
              invoke=subprocess.run, keys=admitted_keys):
    deadline = clock() + TOTAL_SECONDS
    attempt = 0
    while clock() < deadline:
        if cancelled(parent, boot):
            status(parent, boot, "cancelled", attempt)
            return 0
        if boot_epoch() != boot:
            raise ValueError("boot epoch changed")
        with keys(storage) as descriptor:
            if cancelled(parent, boot):
                status(parent, boot, "cancelled", attempt)
                return 0
            if clock() >= deadline:
                status(parent, boot, "readiness_deadline", attempt)
                return 1
            attempt += 1
            status(parent, boot, "initializing_without_credit", attempt)
            try:
                result = invoke(
                    [str(HELPER), "--initialize-if-missing-at", str(descriptor),
                     "random-seed"],
                    pass_fds=(descriptor,), capture_output=True,
                    env={**os.environ, "LC_ALL": "C"},
                    timeout=min(HELPER_SECONDS, max(0.01, deadline - clock())),
                    check=False,
                )
            except subprocess.TimeoutExpired:
                status(parent, boot, "initializer_timed_out", attempt)
                return 1
        if result.returncode == 0:
            # Existing valid seed is also success; this does not certify CRNG
            # readiness, service health, a new rotation or a new entropy credit.
            status(parent, boot, "seed_available_or_reconciled", attempt)
            return 0
        if result.returncode != 1 or result.stdout or result.stderr.strip() != NOT_READY:
            status(parent, boot, "initializer_rejected_state", attempt)
            print("native SD seed initialization deferred: helper rejected state", file=sys.stderr)
            return 1
        status(parent, boot, "waiting_for_crng", attempt)
        sleep(min(RETRY_SECONDS, max(0, deadline - clock())))
    status(parent, boot, "readiness_deadline", attempt)
    return 1


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="Support open-source development: https://d-central.tech/fund/",
    )
    parser.add_argument("--worker", action="store_true", required=True)
    parser.parse_args(argv)
    parent = directory(RUN)
    boot = ""
    try:
        lock = os.fstat(LOCK_FD)
        regular(lock, limit=0)
        if not os.path.samestat(
            lock, os.stat("worker.lock", dir_fd=parent, follow_symlinks=False)
        ):
            raise ValueError("inherited worker lock differs")
        fcntl.flock(LOCK_FD, fcntl.LOCK_EX | fcntl.LOCK_NB)
        boot = boot_epoch()
        return reconcile(parent, boot, load_storage())
    except (OSError, ValueError) as error:
        if boot:
            status(parent, boot, "admission_or_state_rejected", 0)
        print("native SD seed initialization deferred: " + str(error), file=sys.stderr)
        return 1
    finally:
        os.close(parent)


if __name__ == "__main__":
    raise SystemExit(main())

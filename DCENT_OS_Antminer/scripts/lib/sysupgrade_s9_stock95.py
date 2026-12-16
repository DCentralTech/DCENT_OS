#!/usr/bin/env python3
"""Qualified S9 stock95 health custody and inactive UBI provisioning.

The CLI has fixed production evidence/mutation paths. Tests import the same
state machine with an explicit file/command adapter; no runtime environment
variable can replace health, devices, signature authority or SafeOff evidence.
"""
from __future__ import annotations

import argparse
import binascii
import hashlib
import json
import os
import re
import secrets
import select
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any

PROFILE = "am1-s9-stock95-v1"
KERNEL_BYTES = 8 * 1024 * 1024
ROOTFS_BYTES = 20 * 1024 * 1024
SLOT_BYTES = 95 * 1024 * 1024
FPGA_BYTES = 164570
FPGA_SHA256 = "bdf2b3bff4f5f06169b302ccfac8424e46bb2089b6313e363457bf2ae1d4bd40"
HEALTH_WINDOW = 25
ATTESTATION_TTL = 300
UDEV_SETTLE_SECONDS = 10
HEALTH_URL = "http://127.0.0.1:8080/api/system/health"
MAX_RECORD = 128 * 1024
HEALTH_PATH = "/data/dcent/sysupgrade/s9-health-v1.json"
INTENT_PATH = "/data/dcent/sysupgrade/s9-inactive-init-v1.json"
RECOVERY_PATH = "/data/dcent/sysupgrade/s9-recovery-relocation-v1.json"
RECOVERY_BYTES = 5888772
RECOVERY_READ_SECONDS = 30
RECOVERY_STREAM_CHUNK = 64 * 1024
RECOVERY_STDERR_LIMIT = 2048
RECOVERY_SHA256 = "ecd346bc2944666b77d689358c338c781e46625fb5546b2919cff1d071ed0767"
RECOVERY_KEY = "dcent_s9_first_install_recovery"
RECOVERY_LOCATION_KEY = "dcent_s9_recovery_location"
RECOVERY_LEGACY = (
    "nand read 0x3000000 fpga1 0x282da && unzip 0x3000000 0x100000 && "
    "fpga loadb 0 0x100000 ${filesize} && setenv bootargs console=ttyPS0,115200 "
    "root=/dev/ram0 r rootfstype=squashfs ${mtdparts} earlyprintk panic=5 && "
    "nand read 0x3000000 0xb000000 0x59db04 && iminfo 0x3000000 && bootm 0x3000000"
)
RECOVERY_PARTITION = RECOVERY_LEGACY.replace("0xb000000", "recovery")
LOCK_PATH = "/run/dcentos-sysupgrade.lock"
SESSION_PATH = "/data/dcent/dcentrald-hardware-session.unresolved"
CRASH_PATH = "/data/dcent/dcentrald-hardware-session.crash-latched"
CHILD_PATH = "/var/run/dcentrald-child.pid"
SESSION_HELPER = str(Path(__file__).with_name("dcentrald-session-latch.sh"))
FPGA_HELPER = str(Path(__file__).with_name("s9-nand-window"))
PARTITIONS = (
    ("boot", 512 * 1024), ("uboot", 2560 * 1024),
    ("fpga1", 2 * 1024**2), ("fpga2", 2 * 1024**2),
    ("uboot_env", 512 * 1024), ("miner_cfg", 512 * 1024),
    ("recovery", 22 * 1024**2), ("firmware1", SLOT_BYTES),
    ("firmware2", SLOT_BYTES), ("factory", 36 * 1024**2),
)
BOOT_HASHES = {
    "nand_boot": "000503bedfafb7ea5e9cd0fce68654fb72f57dfc9b5844b6e394c93d42397da8",
    "auto_recovery": "6006cb19ff62f18c275cdaaf23614e660ce9aaadf1782c78eb16f50fde37bb41",
    "firmware_select": "236fbe665b43d31ee12e112652e89008b04fea5c93444fbbd800e93d26a06dd5",
    "mtdparts": "df952af5861b33f75db537da55bea41ad11cadcc74eee4d1d2ba63132944b3c6",
    "dcent_s9_first_install_recovery": "27cf1e0c58e66d1502d4aa3759a8aeb32831941951cd946b6e467bebc6c415ad",
}


class Refusal(ValueError):
    pass


class NoHealthRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, file, code, message, headers, new_url):
        return None


def require(condition: bool, message: str) -> None:
    if not condition:
        raise Refusal(message)


def sha(data: bytes | str) -> str:
    return hashlib.sha256(data.encode() if isinstance(data, str) else data).hexdigest()


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON member {key}")
        result[key] = value
    return result


def json_bytes(data: bytes) -> Any:
    require(0 < len(data) <= MAX_RECORD, "record outside byte bound")
    try:
        result = json.loads(data, object_pairs_hook=unique,
                            parse_constant=lambda _: (_ for _ in ()).throw(Refusal("nonfinite JSON")))
    except (UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise Refusal("malformed bounded JSON") from error
    def bounded(value, depth=0):
        require(depth <= 32, "record nesting exceeds bound")
        children = value.values() if isinstance(value, dict) else value if isinstance(value, list) else ()
        count = 1
        for child in children:
            count += bounded(child, depth + 1)
            require(count <= 4096, "record node count exceeds bound")
        return count
    bounded(result)
    return result


def canonical(value: Any) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def environment(data: str) -> tuple[str, dict[str, str]]:
    require(0 < len(data.encode()) <= MAX_RECORD and "\r" not in data and "\0" not in data,
            "malformed environment bytes")
    raw = data[:-1] if data.endswith("\n") else data
    result = {}
    for line in raw.split("\n"):
        key, separator, value = line.partition("=")
        require(bool(separator and key) and key not in result, "malformed/duplicate environment")
        result[key] = value
    return raw, result


def key_values(data: str) -> dict[str, str]:
    return environment(data)[1]


def raw_environment(data: bytes) -> dict[str, str]:
    """Decode one physical redundant bank before any line-based projection."""
    require(len(data) == 0x20000
            and binascii.crc32(data[5:]) == int.from_bytes(data[:4], "little"),
            "redundant environment bank must be CRC-valid")
    body, separator, _ = data[5:].partition(b"\0\0")
    require(bool(separator and body), "unterminated/empty redundant environment")
    # fw_printenv does not escape values: an embedded LF can forge another
    # printed key. CRC validity alone cannot authenticate that projection.
    records = body.split(b"\0")
    require(all(b"\n" not in record and b"\r" not in record for record in records),
            "raw environment record contains inline LF/CR")
    return environment("\n".join(record.decode() for record in records))[1]


def env_digest(data: str) -> str:
    values = environment(data)[1]
    return sha("\n".join(f"{key}={values[key]}" for key in sorted(values)) + "\n")


def uint(value: str) -> int:
    require(bool(re.fullmatch(r"0|[1-9][0-9]{0,11}", value)), "noncanonical integer")
    return int(value)


def storage_contract(manifest: dict, for_update: bool = True) -> str:
    """Typed additive package route; absence retains every legacy capacity."""
    require(isinstance(manifest, dict), "manifest is not an object")
    toolbox = manifest.get("toolbox", {})
    require(isinstance(toolbox, dict), "toolbox metadata is not an object")
    mode = toolbox.get("install_mode")
    require(not for_update or mode != "first_install_only", "first_install_only explicitly denies self-update")
    require(mode in (None, "target_sysupgrade") or (not for_update and mode in (
        "first_install_only", "host_driven_rootfs_window_lab",
        "host_driven_7mtd_nvdata_ubifs", "package_only_denied")),
        "unsupported typed update route")
    profile = manifest.get("storage_profile")
    if profile is None:
        require("initialize_inactive" not in manifest, "initialization without storage profile")
        return "legacy"
    require(profile == PROFILE and manifest.get("board_target") == "am1-s9"
            and manifest.get("board") == "am1-s9", "unknown/foreign storage profile")
    require(mode == "target_sysupgrade" and manifest.get("initialize_inactive") is True,
            "stock95 requires explicit typed update/provision authority")
    require(manifest.get("manifest_profile") == "dcentos.sysupgrade-authority/v1",
            "stock95 requires signed package authority")
    payloads = manifest.get("payloads")
    require(isinstance(payloads, dict), "payloads is not an object")
    for name, limit in (("kernel", KERNEL_BYTES), ("rootfs", ROOTFS_BYTES)):
        payload = payloads.get(name)
        require(isinstance(payload, dict) and type(payload.get("size")) is int and 0 < payload["size"] <= limit,
                f"stock95 {name} exceeds nominal byte capacity")
    artifacts = manifest.get("artifacts")
    require(isinstance(artifacts, dict) and set(artifacts) in (
        {"updater", "fpga"}, {"updater", "fpga", "recovery"}),
        "stock95 requires exact updater/FPGA and optional recovery artifact descriptors")
    updater = artifacts["updater"]
    require(isinstance(updater, dict) and set(updater) == {"file", "size", "sha256"}
            and updater["file"] == "stock95-updater.tar" and type(updater["size"]) is int
            and 0 < updater["size"] <= 16 * 1024 * 1024
            and isinstance(updater["sha256"], str) and bool(re.fullmatch(r"[0-9a-f]{64}", updater["sha256"])),
            "invalid updater artifact descriptor")
    require(artifacts["fpga"] == {"file": "system.bit.gz", "size": FPGA_BYTES, "sha256": FPGA_SHA256},
            "not the admitted source-bound FPGA artifact")
    if "recovery" in artifacts:
        require(artifacts["recovery"] == recovery_descriptor(),
                "not the admitted source-bound recovery FIT artifact")
    return PROFILE


def recovery_descriptor() -> dict:
    return {"file": "recovery.itb", "size": RECOVERY_BYTES, "sha256": RECOVERY_SHA256}


class System:
    """Evidence and command I/O; production CLI always constructs System()."""
    def __init__(self, root: Path = Path("/")):
        self.root = root

    def path(self, path: str) -> Path:
        return self.root / path.lstrip("/")

    def exists(self, path: str) -> bool:
        return os.path.lexists(self.path(path))

    def read(self, path: str, private: bool = False, max_bytes: int = MAX_RECORD) -> bytes:
        target = self.path(path)
        before = target.lstat()
        require(stat.S_ISREG(before.st_mode) and before.st_size <= max_bytes,
                f"not a bounded regular record: {path}")
        if private:
            require(before.st_uid == os.geteuid() and before.st_nlink == 1
                    and stat.S_IMODE(before.st_mode) == 0o600, f"unprotected record: {path}")
        with target.open("rb") as handle:
            opened = os.fstat(handle.fileno())
            require((before.st_dev, before.st_ino) == (opened.st_dev, opened.st_ino), "record changed")
            data = handle.read(max_bytes + 1)
        after = target.lstat()
        require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns,
                 before.st_mode, before.st_uid, before.st_nlink)
                == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
                    after.st_mode, after.st_uid, after.st_nlink)
                and len(data) <= max_bytes
                and (path.startswith(("/proc/", "/sys/")) or len(data) == before.st_size),
                "record changed during read")
        return data

    def text(self, path: str) -> str:
        return self.read(path).decode()

    def attr(self, path: str) -> str:
        value = self.text(path)
        require(value.endswith("\n") and value.count("\n") == 1, f"malformed attribute {path}")
        return value[:-1]

    def atomic(self, path: str, value: dict) -> None:
        target = self.path(path)
        # Every real directory from /data downward is admitted; no symlink
        # ancestry or borrowed writable directory can redirect publication.
        current = self.path("/data")
        for part in target.relative_to(current).parts[:-1]:
            info = current.lstat()
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
                    and not info.st_mode & 0o022, "unsafe persistent directory")
            current = current / part
            if not current.exists():
                current.mkdir(mode=0o700)
        info = current.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
                and not info.st_mode & 0o022, "unsafe receipt directory")
        if os.path.lexists(target):
            self.read(path, private=True)
        data = canonical(value)
        require(len(data) <= MAX_RECORD, "oversized receipt")
        descriptor, temporary = tempfile.mkstemp(prefix=".stock95-", dir=target.parent)
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, target)
            directory = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
            require(self.read(path, private=True) == data, "receipt publication differs")
        finally:
            if os.path.lexists(temporary):
                os.unlink(temporary)

    def run(self, arguments: list[str]) -> subprocess.CompletedProcess:
        return subprocess.run(arguments, capture_output=True, text=True, check=False)

    def boot(self) -> str:
        value = self.attr("/proc/sys/kernel/random/boot_id")
        require(bool(re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", value)), "invalid boot UUID")
        return value

    def process(self, pid: int) -> int:
        value = self.text(f"/proc/{pid}/stat")
        prefix, separator, tail = value.rpartition(") ")
        require(bool(separator) and prefix.startswith(f"{pid} ("), "invalid process identity")
        fields = tail.split()
        require(len(fields) >= 20, "short process identity")
        return uint(fields[19])

    def node(self, name: str, dev: str, character: bool = True) -> None:
        info = self.path("/dev/" + name).lstat()
        admitted_modes = (0o600,) if character else (0o600, 0o640, 0o660)
        # The image's udev block rule assigns disk:GID6 after early init.
        # Only the exact active ubiblock root may use that group. Its source
        # authority remains the kernel sysfs/rdev, readonly SquashFS root,
        # and UBI-volume identity checked by mount_identity/source_metadata.
        # Neither the gendisk ro bit nor a write-open attempt qualifies this
        # driver: held Linux4.4 rejects writes in its request queue instead.
        require(character or name == "ubiblock0_1", "not the qualified active ubiblock root")
        admitted_groups = (0,) if character else (0, 6)
        require((stat.S_ISCHR(info.st_mode) if character else stat.S_ISBLK(info.st_mode))
                and info.st_uid == 0 and info.st_gid in admitted_groups
                and stat.S_IMODE(info.st_mode) in admitted_modes,
                f"unprotected/wrong device node {name}")
        require(dev == f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}", "node/sysfs dev mismatch")

    def volume_hash(self, name: str, size: int) -> str:
        digest = hashlib.sha256()
        descriptor = os.open(self.path("/dev/" + name), os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        with os.fdopen(descriptor, "rb", buffering=0) as handle:
            remaining = size
            while remaining:
                block = handle.read(min(65536, remaining))
                require(bool(block), "short immutable volume read")
                digest.update(block)
                remaining -= len(block)
        return digest.hexdigest()

    def mount_identity(self) -> None:
        block = self.attr("/sys/class/block/ubiblock0_1/dev")
        self.node("ubiblock0_1", block, character=False)
        root_dev = self.path("/").stat().st_dev
        require(block == f"{os.major(root_dev)}:{os.minor(root_dev)}", "running root is not active rootfs block")
        observed = {"/": [], "/data": []}
        for line in self.text("/proc/self/mountinfo").splitlines():
            before, separator, after = line.partition(" - ")
            fields, tail = before.split(), after.split()
            if separator and len(fields) >= 6 and len(tail) >= 3 and fields[4] in observed:
                observed[fields[4]].append((fields, tail))
        roots = [(fields, tail) for fields, tail in observed["/"] if tail[0] == "squashfs"]
        require(len(roots) == 1 and roots[0][0][2] == block and "ro" in roots[0][0][5].split(","),
                "running root mount is not exact readonly squashfs")
        require(len(observed["/data"]) == 1, "ambiguous rootfs_data mount identity")
        fields, tail = observed["/data"][0]
        data_dev = self.path("/data").stat().st_dev
        require(fields[3] == "/" and fields[2] == f"{os.major(data_dev)}:{os.minor(data_dev)}"
                and tail[0] == "ubifs" and tail[1] == "ubi0:rootfs_data"
                and "rw" in fields[5].split(","), "data mountinfo/root identity differs")

    def health(self) -> dict:
        result = self.run(["pidof", "dcentrald"])
        require(result.returncode == 0 and bool(re.fullmatch(r"[1-9][0-9]*\n?", result.stdout)),
                "not exactly one running daemon")
        pid = int(result.stdout)
        start = self.process(pid)
        boot = self.boot()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoHealthRedirect())
        with opener.open(HEALTH_URL, timeout=4) as response:
            require(response.geturl() == HEALTH_URL, "health response left the fixed loopback endpoint")
            body = response.read(65537)
        require(len(body) <= 65536, "oversized health JSON")
        body = json_bytes(body)
        daemon = body.get("daemon") if isinstance(body, dict) else None
        uptime = daemon.get("uptime_s") if isinstance(daemon, dict) else None
        require(type(uptime) is int and uptime > 0, "no positive qualified daemon uptime")
        require(type(daemon.get("pid")) is int and daemon["pid"] == pid,
                "health endpoint does not belong to the supervised daemon")
        marker_bytes = self.read(SESSION_PATH, private=True)
        marker = key_values(marker_bytes.decode())
        require(marker.get("schema") == "1" and marker.get("state") == "unresolved"
                and marker.get("boot_id") == boot and bool(marker.get("session_token"))
                and not self.exists(CRASH_PATH), "no exact live supervised session")
        child = self.read(CHILD_PATH, private=True)
        require(child.decode() == f'{pid} {start} {marker["session_token"]} {boot}\n',
                "health daemon is not the admitted supervised child")
        require(self.process(pid) == start and self.boot() == boot, "health owner/boot drift")
        return {"pid": pid, "start_ticks": start, "boot_id": boot, "uptime_s": uptime,
                "monotonic": time.monotonic(), "session_token": marker["session_token"],
                "session_sha256": sha(marker_bytes), "child_sha256": sha(child)}

    def fpga_hash(self, slot: int) -> str:
        require(slot in (1, 2), "invalid FPGA slot")
        with self.data_scratch(FPGA_BYTES, "stock95-fpga-") as directory:
            output = str(Path(directory) / "readback")  # Must not exist before bounded C reader.
            result = self.run([FPGA_HELPER, "stock95-read", f"fpga{slot}", str(FPGA_BYTES), output])
            require(result.returncode == 0, "bounded FPGA logical read failed")
            # Absolute output is within this system's actual private directory.
            relative = "/" + str(Path(output).relative_to(self.root))
            data = self.read(relative, private=True, max_bytes=FPGA_BYTES)
            require(len(data) == FPGA_BYTES, "short bounded FPGA extent")
            return sha(data)

    def data_scratch(self, required_bytes: int, prefix: str):
        # /run is only1MiB and also holds the actual udev queue. Bulk NAND
        # observations belong on the independently admitted active UBIFS
        # data mount; /tmp extraction headroom grants no capacity here.
        root = self.path("/data")
        info = root.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
                and stat.S_IMODE(info.st_mode) in (0o700, 0o755),
                "unprotected NAND scratch root")
        space = os.statvfs(root)
        require(space.f_bavail * space.f_frsize >= required_bytes + 1024 * 1024,
                "active data lacks NAND scratch space plus 1MiB headroom")
        return tempfile.TemporaryDirectory(prefix=prefix, dir=root)

    def recovery_scratch(self):
        return self.data_scratch(RECOVERY_BYTES, ".dcent-recovery-")

    def _recovery_process(self, arguments):
        return subprocess.Popen(arguments, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)

    def recovery_hash(self) -> str:
        """Hash exact ECC/skipbad recovery bytes without writing active NAND.

        The initial legacy copy still needs protected staging. Repeated mtd6
        observations instead drain binary stdout and bounded stderr together,
        enforce a wall deadline and reap the exact reader on every outcome.
        No shell, pipeline status, temporary file or environment override is
        involved. FF page padding is checked separately from the FIT digest.
        """
        padded = (RECOVERY_BYTES + 2047) // 2048 * 2048
        arguments = ["nanddump", "--omitoob", "--bb=skipbad", "--length", str(padded),
                     "--start", "0", "/dev/mtd6"]
        process = self._recovery_process(arguments)
        count = 0
        digest = hashlib.sha256()
        diagnostic = b""
        deadline = time.monotonic() + RECOVERY_READ_SECONDS
        try:
            poller = select.poll()
            streams = {process.stdout.fileno(), process.stderr.fileno()}
            output_fd = process.stdout.fileno()
            for descriptor in streams:
                os.set_blocking(descriptor, False)
                poller.register(descriptor, select.POLLIN | select.POLLHUP | select.POLLERR)
            while streams:
                remaining = deadline - time.monotonic()
                require(remaining > 0, "bounded recovery stream deadline expired")
                for descriptor, event in poller.poll(max(1, min(250, int(remaining * 1000)))):
                    require(not event & select.POLLNVAL, "invalid recovery stream descriptor")
                    try:
                        block = os.read(descriptor, RECOVERY_STREAM_CHUNK)
                    except (BlockingIOError, InterruptedError):
                        continue
                    if not block:
                        poller.unregister(descriptor)
                        streams.remove(descriptor)
                    elif descriptor == output_fd:
                        require(count + len(block) <= padded, "oversized recovery stream")
                        payload_bytes = min(len(block), max(0, RECOVERY_BYTES - count))
                        digest.update(block[:payload_bytes])
                        padding = block[payload_bytes:]
                        require(padding == b"\xff" * len(padding), "noncanonical recovery stream padding")
                        count += len(block)
                    else:
                        diagnostic = (diagnostic + block)[-RECOVERY_STDERR_LIMIT:]
            remaining = deadline - time.monotonic()
            require(remaining > 0, "bounded recovery stream deadline expired")
            try:
                status = process.wait(timeout=remaining)
            except subprocess.TimeoutExpired as error:
                raise Refusal("bounded recovery reader exit deadline expired") from error
            require(status == 0, f"ECC-corrected recovery stream failed: rc={status}, stderr={diagnostic!r}")
            require(count == padded, "short recovery stream")
            return digest.hexdigest()
        finally:
            try:
                if process.poll() is None:
                    try:
                        process.kill()
                    except ProcessLookupError:
                        pass
                process.wait(timeout=2)
            finally:
                process.stdout.close()
                process.stderr.close()

    def nand_read(self, mtd: int, offset: int = 0) -> bytes:
        """Read one pinned FIT, ECC-corrected, with mtd-utils skipbad semantics.

        Page padding is part of the checked extent. A failed/short command
        never yields an apparently valid digest from a pipeline's last stage.
        The selected character partition bounds every physical read.
        """
        require((mtd, offset) in ((6, 0), (8, 0x03300000)), "unbounded recovery read")
        padded = (RECOVERY_BYTES + 2047) // 2048 * 2048
        with self.recovery_scratch() as directory:
            output = Path(directory) / "readback"
            output.touch(mode=0o600)
            result = self.run(["nanddump", "--omitoob", "--bb=skipbad", "--length", str(padded),
                               "--start", str(offset), "--file", str(output), f"/dev/mtd{mtd}"])
            require(result.returncode == 0, "ECC-corrected recovery read failed")
            relative = "/" + str(output.relative_to(self.root))
            data = self.read(relative, private=True, max_bytes=padded)
            require(len(data) == padded and data[RECOVERY_BYTES:] == b"\xff" * (padded - RECOVERY_BYTES),
                    "short/noncanonical recovery FIT page extent")
            return data[:RECOVERY_BYTES]

    def nand_recovery_write(self, data: bytes) -> None:
        require(len(data) == RECOVERY_BYTES and sha(data) == RECOVERY_SHA256,
                "foreign recovery FIT cannot be written")
        with self.recovery_scratch() as directory:
            payload = Path(directory) / "recovery.itb"
            descriptor = os.open(payload, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            require(self.run(["flash_erase", "/dev/mtd6", "0", "0"]).returncode == 0,
                    "dedicated recovery erase failed; firmware slots were not modified")
            require(self.run(["nandwrite", "-p", "/dev/mtd6", str(payload)]).returncode == 0,
                    "dedicated recovery write failed; firmware slots were not modified")

    def recovery_env_store(self, desired: str) -> subprocess.CompletedProcess:
        # This is one redundant-environment store, not erase+raw-write.
        # Explicit argv avoids the incompatible `name value`/`name=value`
        # --script dialects in held BOSP and modern libubootenv tools.
        return self.run(["fw_setenv", "-c", "/etc/fw_env.config", RECOVERY_KEY, desired])

    def environment_pair(self) -> tuple[bytes, bytes]:
        """Stable fixed physical banks; no bad-block remapping or scratch file."""
        root = "/sys/class/mtd/mtd4"
        for key, expected in (("name", "uboot_env"), ("size", "524288"),
                              ("erasesize", "131072"), ("writesize", "2048"), ("type", "nand")):
            require(self.attr(root + "/" + key) == expected, "recovery env-pair geometry differs")
        self.node("mtd4", self.attr(root + "/dev"))
        descriptor = os.open(self.path("/dev/mtd4"), os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            copies = []
            for offset in (0, 0x20000):
                data = os.pread(descriptor, 0x20000, offset)
                require(len(data) == 0x20000, "short physical environment bank")
                copies.append(data)
            for offset, data in zip((0, 0x20000), copies):
                require(os.pread(descriptor, 0x20000, offset) == data,
                        "physical environment pair changed during read")
            return copies[0], copies[1]
        finally:
            os.close(descriptor)

    def verify_environment_inventory(self, raw: str, copies: tuple[bytes, bytes] | None = None) -> None:
        """Raw inventory membership; fresh selected authority also needs the CLI join."""
        observed = environment(raw)[1]
        values = []
        for copy in copies if copies is not None else self.environment_pair():
            if binascii.crc32(copy[5:]) == int.from_bytes(copy[:4], "little"):
                values.append(raw_environment(copy))
        # A historical source may retain one invalid redundant bank. Never
        # accept a default environment or a CLI inventory absent from both
        # independent CRC-valid physical banks.
        require(bool(values) and observed in values,
                "printed environment differs from CRC-valid raw inventory")

    def verify_recovery_env_pair(self) -> None:
        """The old redundant generation must not retain the erased FIT pointer."""
        for copy in self.environment_pair():
            require(raw_environment(copy).get(RECOVERY_KEY) == RECOVERY_PARTITION,
                    "a redundant environment still points inside firmware2")


def finish_health(system: System, start: dict) -> dict:
    end = system.health()
    for field in ("pid", "start_ticks", "boot_id", "session_token", "session_sha256", "child_sha256"):
        require(start.get(field) == end[field], "qualified health owner/session/boot changed")
    elapsed = end["monotonic"] - start.get("monotonic", end["monotonic"])
    require(elapsed >= HEALTH_WINDOW and end["uptime_s"] >= HEALTH_WINDOW
            and end["uptime_s"] >= start.get("uptime_s", end["uptime_s"]) + int(elapsed) - 1,
            "positive health success window not proved")
    end["window_s"] = elapsed
    end["qualified"] = True
    end["verdict"] = "healthy"
    return end


def volume_metadata(system: System, number: int, mtd: int, prefix: int = 3) -> dict:
    root = f"/sys/class/ubi/ubi{number}"
    require(uint(system.attr(root + "/mtd_num")) == mtd, "UBI/MTD identity mismatch")
    system.node(f"ubi{number}", system.attr(root + "/dev"))
    leb = uint(system.attr(root + "/eraseblock_size"))
    require(4096 <= leb < 131072, "unsupported LEB byte size")
    names = sorted(path.name for path in system.path("/sys/class/ubi").glob(f"ubi{number}_*"))
    require(names == [f"ubi{number}_{index}" for index in range(prefix)], "unexpected volume prefix")
    volumes = []
    for index, name in enumerate(("kernel", "rootfs", "rootfs_data")[:prefix]):
        path = f"/sys/class/ubi/ubi{number}_{index}"
        require(system.attr(path + "/name") == name and system.attr(path + "/type") == "dynamic",
                "foreign semantic volume")
        system.node(f"ubi{number}_{index}", system.attr(path + "/dev"))
        count = uint(system.attr(path + "/reserved_ebs"))
        require(count > 0, "empty volume reservation")
        if index < 2:
            nominal = (KERNEL_BYTES, ROOTFS_BYTES)[index]
            require(count == (nominal + leb - 1) // leb, "foreign stock95 volume capacity")
        volumes.append({"id": index, "name": name, "type": "dynamic", "lebs": count,
                        "bytes": count * leb})
    return {"mtd": mtd, "leb": leb, "volumes": volumes}


def source_metadata(system: System, raw: str, pending: bool = False) -> dict:
    raw, env = environment(raw)
    system.verify_environment_inventory(raw)
    require(env == key_values(read_environment(system)),
            "supplied environment differs from freshly selected raw inventory")
    require(system.attr("/etc/dcentos/board_target") == "am1-s9", "wrong board")
    rows = [line for line in system.text("/proc/mtd").splitlines() if line.startswith("mtd")]
    expected = [f'mtd{index}: {size:08x} 00020000 "{name}"'
                for index, (name, size) in enumerate(PARTITIONS)]
    require(rows == expected, "not exact S9 stock95 partition map")
    slots = re.findall(r"(?:^|\s)ubi\.mtd=([^\s]+)", system.text("/proc/cmdline"))
    require(len(slots) == 1 and slots[0] in ("7", "8"), "ambiguous running MTD")
    mtd = int(slots[0])
    firmware = str(mtd - 6)
    require(env.get("firmware") == firmware and env.get("bootcmd") == "run nand_boot"
            and env.get("mtdids") == "nand0=pl35x-nand", "wrong source selector/dispatch")
    for key, digest in BOOT_HASHES.items():
        if key == RECOVERY_KEY:
            require(env.get(key) in (RECOVERY_LEGACY, RECOVERY_PARTITION),
                    "unknown operative S9 recovery boot helper")
            continue
        require(sha(env.get(key, "")) == digest, f"unknown operative S9 boot helper {key}")
    if pending:
        require(env.get("upgrade_stage") == "1" and env.get("first_boot") == "yes",
                "no exact running trial tuple")
    else:
        require("upgrade_stage" not in env and env.get("first_boot", "no") == "no",
                "source trial pending/ambiguous")
    for number in (7, 8):
        root = f"/sys/class/mtd/mtd{number}"
        require(system.attr(root + "/name") == f"firmware{number - 6}"
                and uint(system.attr(root + "/size")) == SLOT_BYTES
                and uint(system.attr(root + "/erasesize")) == 131072
                and system.attr(root + "/type") == "nand"
                and uint(system.attr(root + "/writesize")) == 2048, "MTD sysfs map mismatch")
        system.node(f"mtd{number}", system.attr(root + "/dev"))
    mounts = [line.split() for line in system.text("/proc/self/mounts").splitlines()
              if len(line.split()) >= 4 and line.split()[1] == "/data"]
    require(len(mounts) == 1 and mounts[0][0] == "ubi0:rootfs_data"
            and mounts[0][2] == "ubifs" and "rw" in mounts[0][3].split(","),
            "data is not the exact active writable rootfs_data mount")
    system.mount_identity()
    result = volume_metadata(system, 0, mtd)
    result.update({"slot": int(firmware), "map_sha256": sha("\n".join(expected)),
                   "boot_id": system.boot(), "env_sha256": env_digest(raw)})
    active_fpga = system.fpga_hash(int(firmware))
    require(active_fpga == FPGA_SHA256, "active FPGA is not the admitted source fabric")
    result["active_fpga_sha256"] = active_fpga
    if env[RECOVERY_KEY] == RECOVERY_PARTITION:
        recovery_target_absent(system)
        require(system.recovery_hash() == RECOVERY_SHA256,
                "dedicated recovery FIT differs from pinned first-install image")
        # The preformat migration checks this separately while transitioning
        # the pair; normal source admission requires the completed pair.
        if env.get(RECOVERY_LOCATION_KEY) == "recovery-v1":
            system.verify_recovery_env_pair()
    return result


def observe_source(system: System, raw: str, pending: bool = False) -> dict:
    metadata = source_metadata(system, raw, pending)
    hashes = {volume["name"]: system.volume_hash(f'ubi0_{volume["id"]}', volume["bytes"])
              for volume in metadata["volumes"][:2]}
    require(source_metadata(system, raw, pending) == metadata, "source identity changed while hashing")
    metadata["payload_sha256"] = hashes
    return metadata


def stable_source(source: dict) -> dict:
    return {key: value for key, value in source.items() if key != "boot_id"}


def read_environment(system: System) -> str:
    copies = system.environment_pair()
    result = system.run(["fw_printenv", "-c", "/etc/fw_env.config"])
    require(result.returncode == 0 and not result.stderr, "warning-bearing/unreadable boot environment")
    require(system.environment_pair() == copies, "physical environment changed during fw_printenv")
    system.verify_environment_inventory(result.stdout, copies)
    return environment(result.stdout)[0]


def _load_manifest_helper():
    here = Path(__file__).resolve().parent
    for name in ("sysupgrade_manifest_json.py", "sysupgrade-manifest-json.py"):
        candidate = here / name
        if candidate.is_file():
            import importlib.util
            spec = importlib.util.spec_from_file_location("dcent_sysupgrade_manifest_json", candidate)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
    raise Refusal("trusted sysupgrade manifest helper unavailable")


def load_manifest(system: System, path: str) -> tuple[dict, str]:
    data = system.read(path)
    manifest = json_bytes(data)
    require(isinstance(manifest, dict) and storage_contract(manifest) == PROFILE, "not stock95 authority")
    signature = str(Path(path).with_name("MANIFEST.sig"))
    package_key_path = str(Path(path).with_name("release_ed25519.pub"))
    anchor_bytes = system.read("/etc/dcentos/release_ed25519.pub", max_bytes=16384)
    package_key_bytes = system.read(package_key_path, max_bytes=16384)
    helper = _load_manifest_helper()
    try:
        _, selected_pem = helper.select_anchor_member(anchor_bytes, package_key_bytes)
    except ValueError as error:
        raise Refusal(f"stock95 release key does not match installed anchor: {error}") from error
    with tempfile.TemporaryDirectory(prefix="stock95-anchor-") as tmp:
        selected_key = Path(tmp) / "selected_key.pem"
        fd = os.open(selected_key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(selected_pem)
        result = system.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin",
                             "-inkey", str(selected_key),
                             "-sigfile", signature, "-in", path])
    require(result.returncode == 0, "stock95 detached signature did not verify against installed key")
    require(system.read(path) == data, "manifest changed during verification")
    validate_artifacts(system, manifest, path)
    return manifest, sha(data)


def validate_artifacts(system: System, manifest: dict, manifest_path: str) -> None:
    for descriptor in manifest["artifacts"].values():
        path = str(Path(manifest_path).with_name(descriptor["file"]))
        data = system.read(path, max_bytes=descriptor["size"])
        require(len(data) == descriptor["size"] and sha(data) == descriptor["sha256"],
                "actual artifact differs from signed bytes")


def prepare_commit(system: System, raw: str, health_start: dict | None) -> None:
    raw, _ = environment(raw)
    source = observe_source(system, raw, pending=True)
    desired = "\n".join(line for line in raw.split("\n")
                        if line.partition("=")[0] not in ("first_boot", "upgrade_stage"))
    health = None
    if health_start is not None:
        try:
            health = finish_health(system, health_start)
        except (Refusal, OSError, ValueError):
            pass  # Preserve legacy S99 commit decisions; do not mint health.
    record = {
        "schema": "dcentos-s9-health-v1", "phase": "commit-prepared", "profile": PROFILE,
        "source": source, "committed_env_sha256": env_digest(desired), "health": health,
    }
    if system.exists(INTENT_PATH):
        intent = json_bytes(system.read(INTENT_PATH, private=True))
        identity = intent.get("identity", {})
        if identity.get("target_mtd") == source["mtd"] and intent.get("phase") == "initialized":
            payloads = identity.get("target_payloads", {})
            for index, name in enumerate(("kernel", "rootfs")):
                payload = payloads.get(name, {})
                require(type(payload.get("size")) is int and 0 < payload["size"] <= (KERNEL_BYTES, ROOTFS_BYTES)[index]
                        and system.volume_hash(f"ubi0_{index}", payload["size"]) == payload.get("sha256"),
                        "new-boot payload differs from initialized transaction")
            record["transaction"] = {"manifest_sha256": identity["manifest_sha256"],
                                     "attestation_nonce": intent["attestation_nonce"],
                                     "target_slot": source["slot"], "payloads": payloads}
    system.atomic(HEALTH_PATH, record)


def finalize_commit(system: System, raw: str, health_start: dict | None = None) -> None:
    raw, _ = environment(raw)
    record = json_bytes(system.read(HEALTH_PATH, private=True))
    require(record.get("schema") == "dcentos-s9-health-v1" and record.get("profile") == PROFILE
            and record.get("phase") in ("commit-prepared", "commit-observed", "healthy-committed"),
            "no retained commit custody")
    require(env_digest(raw) == record.get("committed_env_sha256"), "commit readback differs from exact desired snapshot")
    source = observe_source(system, raw)
    expected = dict(record["source"])
    expected["env_sha256"] = env_digest(raw)
    require(stable_source(source) == stable_source(expected), "committed source payload/identity drift")
    health = record.get("health")
    if health_start is not None:
        health = finish_health(system, health_start)
    if health is not None:
        require(health.get("boot_id") == system.boot(), "qualified commit health is from another boot")
        require(system.process(health["pid"]) == health["start_ticks"], "daemon changed after qualified health")
    record.update(phase="healthy-committed" if health else "commit-observed", source=source, health=health)
    system.atomic(HEALTH_PATH, record)


def assert_update_owner(system: System) -> dict:
    owner = key_values(system.read(LOCK_PATH + "/owner", private=True).decode())
    require(owner.get("schema") == "dcentos-sysupgrade-lock-v2"
            and owner.get("phase") in ("active", "env-commit-armed")
            and owner.get("boot_id") == system.boot() and owner.get("owner") == "zynq-sysupgrade",
            "no active updater custody")
    pid = uint(owner.get("pid", ""))
    start = uint(owner.get("starttime", ""))
    require(pid == os.getppid() and system.process(pid) == start, "initializer is not the updater's child")
    metadata = system.path(LOCK_PATH).lstat()
    require(stat.S_ISDIR(metadata.st_mode) and stat.S_IMODE(metadata.st_mode) == 0o700
            and metadata.st_uid == os.geteuid(), "unsafe updater lock directory")
    return {"pid": pid, "start_ticks": start, "boot_id": system.boot(),
            "lock_dev": metadata.st_dev, "lock_ino": metadata.st_ino}


def require_udev_settle(system: System) -> None:
    # This read-only capability check happens while mining is still running.
    # The publisher separately binds the shipped executable and ELF closure.
    result = system.run(["udevadm", "settle", "--help"])
    require(result.returncode == 0 and "--timeout=" in result.stdout,
            "timeout-capable udevadm settle is unavailable before stop")


def attest(system: System, manifest_path: str, raw: str, request_nonce: str | None = None) -> dict:
    _, manifest_sha = load_manifest(system, manifest_path)
    owner = assert_update_owner(system)
    source = observe_source(system, raw)
    require_udev_settle(system)
    first = system.health()
    time.sleep(HEALTH_WINDOW)
    health = finish_health(system, first)
    require(observe_source(system, read_environment(system)) == source, "source changed during attestation")
    require(assert_update_owner(system) == owner, "updater custody changed during attestation")
    nonce = request_nonce or secrets.token_hex(32)
    require(bool(re.fullmatch(r"[0-9a-f]{64}", nonce)), "invalid request nonce")
    if system.exists(HEALTH_PATH):
        previous = json_bytes(system.read(HEALTH_PATH, private=True))
        require(previous.get("nonce") != nonce
                and previous.get("transaction", {}).get("attestation_nonce") != nonce,
                "request nonce was already used")
    record = {"schema": "dcentos-s9-health-v1", "phase": "healthy-attested", "profile": PROFILE,
              "source": source, "manifest_sha256": manifest_sha, "health": health,
              "nonce": nonce, "owner": owner,
              "expires_monotonic": time.monotonic() + ATTESTATION_TTL}
    system.atomic(HEALTH_PATH, record)
    return record


def prestop(system: System, manifest_path: str, raw: str) -> dict:
    _, manifest_sha = load_manifest(system, manifest_path)
    record = json_bytes(system.read(HEALTH_PATH, private=True))
    require(record.get("schema") == "dcentos-s9-health-v1" and record.get("phase") == "healthy-attested"
            and record.get("manifest_sha256") == manifest_sha and record.get("owner") == assert_update_owner(system)
            and time.monotonic() <= record.get("expires_monotonic", 0), "attestation absent/stale/replayed")
    require(read_environment(system) == environment(raw)[0], "complete boot snapshot changed before stop")
    require(observe_source(system, raw) == record.get("source"), "prestop source changed")
    require_udev_settle(system)
    now = system.health()
    for field in ("pid", "start_ticks", "boot_id", "session_token", "session_sha256", "child_sha256"):
        require(now[field] == record["health"].get(field), "prestop hardware-session owner changed")
    record["phase"] = "stop-armed"
    system.atomic(HEALTH_PATH, record)
    return record


def consume_stop(system: System, manifest_path: str, raw: str) -> dict:
    _, manifest_sha = load_manifest(system, manifest_path)
    record = json_bytes(system.read(HEALTH_PATH, private=True))
    require(record.get("schema") == "dcentos-s9-health-v1" and record.get("phase") == "stop-armed"
            and record.get("manifest_sha256") == manifest_sha and record.get("owner") == assert_update_owner(system)
            and time.monotonic() <= record.get("expires_monotonic", 0), "no fresh one-use stop custody")
    require(read_environment(system) == environment(raw)[0], "complete boot snapshot changed before provisioning")
    health = record["health"]
    require(health["boot_id"] == system.boot(), "stop custody crossed reboot")
    try:
        same_process = system.process(health["pid"]) == health["start_ticks"]
    except FileNotFoundError:
        same_process = False
    require(not same_process and system.run(["pidof", "dcentrald"]).returncode != 0,
            "attested daemon/new hardware owner is still alive")
    require(not system.exists(SESSION_PATH), "hardware session remains unresolved")
    if system.exists(CHILD_PATH):
        require(sha(system.read(CHILD_PATH, private=True)) == health["child_sha256"],
                "a different supervised child replaced the attested instance")
    if system.exists(CRASH_PATH):
        marker = key_values(system.read(CRASH_PATH, private=True).decode())
        expected = (f'session-{health["session_token"]}-boot-{health["boot_id"]}'
                    f'-pid-{health["pid"]}-start-{health["start_ticks"]}'
                    '-expected-zero-awaiting-typed-disposition')
        require(marker.get("state") == "crash-latched:" + expected
                and marker.get("boot_id") == health["boot_id"]
                and marker.get("session_token") == health["session_token"], "foreign/failed terminal SafeOff marker")
    result = system.run(["/bin/sh", SESSION_HELPER, "admit-update", "/data", LOCK_PATH,
                         str(record["source"]["mtd"])])
    require(result.returncode == 0, "normal software SafeOff update admission refused")
    require(observe_source(system, raw) == record["source"], "stopped source bytes/identity changed")
    record["phase"] = "stop-consumed"
    system.atomic(HEALTH_PATH, record)
    return record


def target_absent(system: System, mtd: int) -> None:
    require(mtd in (7, 8), "not a firmware target")
    for path in system.path("/sys/class/ubi").glob("ubi*"):
        if re.fullmatch(r"ubi[0-9]+", path.name):
            require(path.name != "ubi1" and uint(system.attr(f"/sys/class/ubi/{path.name}/mtd_num")) != mtd,
                    "borrowed target/UBI1 attachment")
        elif path.name.startswith("ubi1_"):
            raise Refusal("residual UBI1 volume")
    for line in system.text("/proc/self/mounts").splitlines():
        fields = line.split()
        if fields:
            require(fields[0] not in (f"/dev/mtd{mtd}", f"/dev/mtdblock{mtd}", f"mtd{mtd}", f"mtd:{PARTITIONS[mtd][0]}"),
                    "inactive raw/block target is mounted")
    block_attr = f"/sys/class/block/mtdblock{mtd}/dev"
    if system.exists(block_attr):
        block = system.attr(block_attr)
        for line in system.text("/proc/self/mountinfo").splitlines():
            fields = line.split()
            require(len(fields) < 3 or fields[2] != block, "inactive block alias is mounted")


def verify_fabrics(system: System, slot: int) -> None:
    require(system.fpga_hash(slot) == FPGA_SHA256, "active FPGA bytes differ")
    require(system.fpga_hash(3 - slot) == FPGA_SHA256, "inactive FPGA bytes differ")


def recovery_target_absent(system: System) -> None:
    """Admit only the dedicated 22MiB recovery character partition."""
    root = "/sys/class/mtd/mtd6"
    for key, expected in (("name", "recovery"), ("size", str(PARTITIONS[6][1])),
                          ("erasesize", "131072"), ("writesize", "2048"), ("type", "nand")):
        require(system.attr(root + "/" + key) == expected, "dedicated recovery geometry differs")
    system.node("mtd6", system.attr(root + "/dev"))
    for path in system.path("/sys/class/ubi").glob("ubi*"):
        if re.fullmatch(r"ubi[0-9]+", path.name):
            require(uint(system.attr(f"/sys/class/ubi/{path.name}/mtd_num")) != 6,
                    "recovery partition has a borrowed UBI attachment")
    aliases = ("/dev/mtd6", "/dev/mtdblock6", "mtd6", "mtd:recovery")
    for line in system.text("/proc/self/mounts").splitlines():
        fields = line.split()
        require(not fields or fields[0] not in aliases, "dedicated recovery partition is mounted")
    if system.exists("/sys/class/block/mtdblock6/dev"):
        block = system.attr("/sys/class/block/mtdblock6/dev")
        for line in system.text("/proc/self/mountinfo").splitlines():
            fields = line.split()
            require(len(fields) < 3 or fields[2] != block, "recovery block alias is mounted")


def preserve_recovery(system: System, raw: str, source: dict, stopped: dict,
                      recovery_data: bytes | None = None) -> tuple[str, dict]:
    """Move the rescue out of firmware2 BEFORE granting any UBI mutation.

    An intact legacy FIT remains untouched; an optional independently signed
    FIT can replace a lost legacy source without reading active firmware2.
    Both redundant environment pointers must select the verified destination
    before either firmware slot can change. An interrupted copy is retryable;
    an ambiguous environment store never grants formatting authority.
    """
    if recovery_data is not None:
        require(len(recovery_data) == RECOVERY_BYTES and sha(recovery_data) == RECOVERY_SHA256,
                "signed recovery FIT bytes differ; no rescue mutation authorized")
    _, before = environment(raw)
    require(before.get(RECOVERY_LOCATION_KEY) in (None, "recovery-v1")
            and (RECOVERY_LOCATION_KEY not in before or before[RECOVERY_KEY] == RECOVERY_PARTITION),
            "unrecognized recovery-location marker")
    recovery_target_absent(system)
    if before[RECOVERY_KEY] == RECOVERY_PARTITION:
        require(system.recovery_hash() == RECOVERY_SHA256, "dedicated recovery FIT differs")
        # A crash after the first pointer store may leave the old generation
        # at the legacy pointer. Complete the second store below without
        # ever erasing the now-selected recovery partition.
        if before.get(RECOVERY_LOCATION_KEY) == "recovery-v1":
            system.verify_recovery_env_pair()
            return raw, source
        data = None
        fit_source = "existing-nand"
        prior_mtd6_sha256 = None
    else:
        # W1-D13 precedence: when slot==1 and the legacy FIT at mtd8+0x03300000
        # verifies, always use the base existing-nand path unchanged. Package
        # recovery_data is used ONLY as a fallback when slot==2 or when the
        # legacy digest differs (and never touches active firmware2).
        fit_source = "existing-nand"
        prior_mtd6_sha256 = None
        if source["slot"] == 1:
            target_absent(system, 8)
            legacy_data = system.nand_read(8, 0x03300000)
            if sha(legacy_data) == RECOVERY_SHA256:
                data = legacy_data
            elif recovery_data is not None:
                data = recovery_data
                fit_source = "signed-package"
            else:
                raise Refusal("legacy recovery FIT differs; no rescue mutation authorized")
        elif recovery_data is not None:
            data = recovery_data
            fit_source = "signed-package"
        else:
            raise Refusal("legacy rescue inside active firmware2 requires serial/SD recovery")
        if fit_source == "signed-package":
            # W1-D13: record the prior mtd6 digest before erasing mtd6 in fallback.
            try:
                prior_mtd6_sha256 = system.recovery_hash()
            except (Refusal, OSError, ValueError):
                prior_mtd6_sha256 = "unreadable"
    record = {"schema": "dcentos-s9-recovery-relocation-v1", "phase": "copy-pending",
              "source": stable_source(source), "owner": stopped["owner"],
              "manifest_sha256": stopped["manifest_sha256"], "attestation_nonce": stopped["nonce"],
              "fit_sha256": RECOVERY_SHA256, "fit_bytes": RECOVERY_BYTES,
              "fit_source": fit_source}
    if prior_mtd6_sha256 is not None:
        record["prior_mtd6_sha256"] = prior_mtd6_sha256
    system.atomic(RECOVERY_PATH, record)
    require(assert_update_owner(system) == stopped["owner"]
            and observe_source(system, read_environment(system)) == source,
            "source/custody changed before recovery copy")
    recovery_target_absent(system)
    if data is not None:
        system.nand_recovery_write(data)
    recovery_target_absent(system)
    require(system.recovery_hash() == RECOVERY_SHA256, "dedicated recovery readback differs")
    desired = dict(before)
    desired[RECOVERY_KEY] = RECOVERY_PARTITION
    record.update(phase="env-store-pending", desired_env_sha256=env_digest(
        "\n".join(f"{key}={value}" for key, value in desired.items())))
    system.atomic(RECOVERY_PATH, record)
    require(assert_update_owner(system) == stopped["owner"]
            and observe_source(system, read_environment(system)) == source,
            "source/custody changed before rescue pointer store")
    system.recovery_env_inflight = True
    result = (system.recovery_env_store(RECOVERY_PARTITION) if data is not None
              else subprocess.CompletedProcess([], 0, "", ""))
    try:
        observed = read_environment(system)
        require(environment(observed)[1] == desired, "complete recovery-pointer env readback differs")
        require(result.returncode == 0 and not result.stderr, "recovery pointer store reported failure")
        # A second *changed* key forces a redundant store; a same-value store
        # may be optimized away. Thus the older copy also loses its dangling
        # rescue pointer before firmware2 can be erased. Independently read
        # and CRC-check both five-byte records, not fw_printenv's one good copy.
        require(RECOVERY_LOCATION_KEY not in desired, "unrecognized recovery-location marker")
        desired[RECOVERY_LOCATION_KEY] = "recovery-v1"
        record.update(phase="env-pair-store-pending", desired_env_sha256=env_digest(
            "\n".join(f"{key}={value}" for key, value in desired.items())))
        system.atomic(RECOVERY_PATH, record)
        result = system.run(["fw_setenv", "-c", "/etc/fw_env.config", RECOVERY_LOCATION_KEY, "recovery-v1"])
        observed = read_environment(system)
        require(environment(observed)[1] == desired and result.returncode == 0 and not result.stderr,
                "complete redundant recovery env readback differs")
        system.verify_recovery_env_pair()
    except (Refusal, OSError) as error:
        record["phase"] = "env-store-indeterminate"
        system.atomic(RECOVERY_PATH, record)
        raise Refusal("recovery pointer store is indeterminate; no firmware mutation. DO NOT power-cycle; "
                      "inspect full CRC-valid environment through serial/SD recovery") from error
    updated = observe_source(system, observed)
    expected = dict(source, env_sha256=env_digest(observed))
    require(updated == expected and assert_update_owner(system) == stopped["owner"],
            "source/custody changed after rescue pointer store")
    record.update(phase="relocated", source=stable_source(updated))
    system.atomic(RECOVERY_PATH, record)
    system.recovery_env_inflight = False
    return observed, updated


def provision_fabric(system: System, manifest: dict, manifest_path: str, source: dict) -> None:
    source_slot = source["slot"]
    require(system.fpga_hash(source_slot) == FPGA_SHA256, "active FPGA corruption cannot be repaired by OTA")
    inactive = 3 - source_slot
    if system.fpga_hash(inactive) != FPGA_SHA256:
        artifact = manifest.get("artifacts", {}).get("fpga", {})
        require(artifact == {"file": "system.bit.gz", "size": FPGA_BYTES, "sha256": FPGA_SHA256},
                "missing exact signed inactive FPGA repair artifact")
        path = str(Path(manifest_path).with_name("system.bit.gz"))
        data = system.read(path, max_bytes=FPGA_BYTES)
        require(len(data) == FPGA_BYTES and sha(data) == FPGA_SHA256, "inactive FPGA artifact bytes differ")
        require(observe_source(system, read_environment(system)) == source,
                "complete source changed before inactive FPGA mutation")
        require(system.run([FPGA_HELPER, "stock95-install", f"fpga{inactive}", path]).returncode == 0,
                "bounded inactive FPGA repair failed")
    verify_fabrics(system, source_slot)


def provision(system: System, manifest_path: str, raw: str) -> str:
    stopped = consume_stop(system, manifest_path, raw)
    source = stopped["source"]
    target = 15 - source["mtd"]
    manifest, manifest_sha = load_manifest(system, manifest_path)
    require(manifest_sha == stopped["manifest_sha256"], "manifest changed after stop consumption")
    recovery_data = None
    if "recovery" in manifest["artifacts"]:
        recovery_data = system.read(str(Path(manifest_path).with_name("recovery.itb")),
                                    max_bytes=RECOVERY_BYTES)
    raw, source = preserve_recovery(system, raw, source, stopped, recovery_data)
    identity = {"manifest_sha256": stopped["manifest_sha256"], "source": stable_source(source), "target_mtd": target,
                "target_payloads": {name: {"size": manifest["payloads"][name]["size"],
                                            "sha256": manifest["payloads"][name]["sha256"]}
                                    for name in ("kernel", "rootfs")}}
    old = json_bytes(system.read(INTENT_PATH, private=True)) if system.exists(INTENT_PATH) else None
    if old:
        require(old.get("schema") == "dcentos-s9-inactive-init-v1", "unknown initialization receipt")
        require(old.get("identity") == identity or old.get("phase") == "initialized",
                "interrupted initialization belongs to another package/source")
    intent = {"schema": "dcentos-s9-inactive-init-v1", "identity": identity,
              "owner": stopped["owner"], "attestation_nonce": stopped["nonce"], "phase": "admitted"}
    owned = False
    owned_dev = None
    drain_attempted = False

    def publish(phase: str) -> None:
        intent["phase"] = phase
        system.atomic(INTENT_PATH, intent)

    def attachment() -> None:
        nonlocal owned, owned_dev, drain_attempted
        target_absent(system, target)
        publish("attach-pending")
        result = system.run(["ubiattach", "-m", str(target), "-d", "1"])
        if result.returncode != 0:
            # A failed command may have allocated anyway. Never detach that
            # ambiguous object or treat it as permission to erase.
            target_absent(system, target)
            raise Refusal("target is not attachable")
        root = "/sys/class/ubi/ubi1"
        require(uint(system.attr(root + "/mtd_num")) == target, "allocated attachment has wrong MTD")
        owned_dev = system.attr(root + "/dev")
        system.node("ubi1", owned_dev)
        owned = True
        drain_attempted = False
        intent["attachment_dev"] = owned_dev
        publish("attached")

    def owned_identity() -> None:
        require(uint(system.attr("/sys/class/ubi/ubi1/mtd_num")) == target
                and system.attr("/sys/class/ubi/ubi1/dev") == owned_dev, "owned attachment identity drift")
        system.node("ubi1", owned_dev)
        require(assert_update_owner(system) == stopped["owner"], "updater custody changed before detach")
        require(observe_source(system, read_environment(system)) == source, "source changed before detach")

    def detach() -> None:
        nonlocal owned, drain_attempted
        if owned:
            owned_identity()
            if not drain_attempted:
                # Volume creation emits udev events; blkid workers briefly
                # hold UBI references. Drain their real event queue once,
                # within a fixed bound, then reprove every mutation identity.
                # The existing finally cleanup must not add a second wait.
                drain_attempted = True
                result = system.run(["udevadm", "settle", f"--timeout={UDEV_SETTLE_SECONDS}"])
                require(result.returncode == 0, "bounded udev event drain failed before owned detach")
                owned_identity()
            result = system.run(["ubidetach", "-d", "1"])
            # Keep the actual tool failure available without letting control
            # bytes or unbounded output enter the operator/transaction log.
            details = "; ".join(
                f"{name}=" + "".join(character if character.isprintable() else "?"
                                     for character in (getattr(result, name) or "")[:256])
                for name in ("stderr", "stdout")
            )
            require(result.returncode == 0,
                    f"owned attachment detach failed: rc={result.returncode}; {details}")
            target_absent(system, target)
            owned = False

    target_absent(system, target)
    publish("admitted")
    try:
        publish("fpga-provision-pending")
        provision_fabric(system, manifest, manifest_path, source)
        try:
            attachment()
        except Refusal as error:
            require(str(error) == "target is not attachable", str(error))
            # Only explicit signed initialization + qualified healthy source
            # grants format. The failure itself grants nothing.
        else:
            try:
                volume_metadata(system, 1, target)
            except Refusal:
                prefix = None
                for count in range(3):
                    try:
                        volume_metadata(system, 1, target, prefix=count)
                    except Refusal:
                        continue
                    prefix = count
                    break
                require(prefix is not None, "foreign volume map cannot authorize formatting")
                require(prefix == 0 or (old is not None and old.get("identity") == identity),
                        "incomplete UBI has no matching provisioning intent")
            else:
                detach()
                publish("initialized")
                return raw
            detach()
        require(old is None or old.get("identity") == identity,
                "foreign completed intent cannot authorize reformat")
        require(observe_source(system, read_environment(system)) == source, "source changed before format")
        target_absent(system, target)
        publish("format-pending")
        require(system.run(["ubiformat", f"/dev/mtd{target}", "-y", "-q"]).returncode == 0,
                "inactive format failed; retained matching intent permits safe retry")
        publish("formatted")
        attachment()
        volume_metadata(system, 1, target, prefix=0)
        leb = uint(system.attr("/sys/class/ubi/ubi1/eraseblock_size"))
        available = uint(system.attr("/sys/class/ubi/ubi1/avail_eraseblocks"))
        require(available >= (KERNEL_BYTES + leb - 1) // leb + (ROOTFS_BYTES + leb - 1) // leb + 1,
                "usable PEBs cannot hold stock95 kernel/rootfs/data plan")
        for index, name in enumerate(("kernel", "rootfs", "rootfs_data")):
            volume_metadata(system, 1, target, prefix=index)
            publish(f"create-{index}-pending")
            size = ["-s", str((KERNEL_BYTES, ROOTFS_BYTES)[index])] if index < 2 else ["-m"]
            command = ["ubimkvol", "/dev/ubi1", "-n", str(index), "-N", name, "-t", "dynamic", *size]
            require(system.run(command).returncode == 0, f"inactive volume {index} creation failed")
            volume_metadata(system, 1, target, prefix=index + 1)
        detach()
        publish("initialized")
        return raw
    finally:
        detach()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("contract", "health-start", "prepare-commit", "finalize-commit",
                                            "attest", "prestop", "provision", "verify-fabrics"))
    parser.add_argument("--manifest")
    parser.add_argument("--health-start")
    parser.add_argument("--request-nonce")
    args = parser.parse_args()
    system = System()
    try:
        require(os.geteuid() == 0, "device helper requires root")
        if args.command == "contract":
            manifest = json_bytes(system.read(args.manifest))
            profile = storage_contract(manifest)
            if profile == PROFILE:
                validate_artifacts(system, manifest, args.manifest)
            print(profile)
        elif args.command == "health-start":
            print(canonical(system.health()).decode(), end="")
        else:
            raw = sys.stdin.read(MAX_RECORD + 1)
            start = json_bytes(args.health_start.encode()) if args.health_start else None
            if args.command == "prepare-commit":
                prepare_commit(system, raw, start)
            elif args.command == "finalize-commit":
                finalize_commit(system, raw, start)
            elif args.command == "attest":
                print(attest(system, args.manifest, raw, args.request_nonce)["nonce"])
            elif args.command == "prestop":
                prestop(system, args.manifest, raw)
            elif args.command == "provision":
                print(provision(system, args.manifest, raw))
            elif args.command == "verify-fabrics":
                source = source_metadata(system, raw)
                verify_fabrics(system, source["slot"])
        return 0
    except (Refusal, OSError, ValueError, KeyError, TypeError) as error:
        print(f"stock95: refusing: {error}", file=sys.stderr)
        # The shell may release a clean refusal. Once either redundant env
        # store starts, any unresolved outcome retains same-boot exclusion.
        return 3 if getattr(system, "recovery_env_inflight", False) else 1
    except Exception as error:
        # Unexpected child failures provide no proof that a store did not
        # run. Preserve custody rather than treating them as clean refusals.
        print(f"stock95: unresolved child failure: {type(error).__name__}: {error}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())

"""Owned exact-ARM udev fixture, admitted only inside a disposable NAND VM."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
QEMU_SHA256 = "d915a5b46ba2aba3d9a08a51d1c3fd429d144d1f7be83b238c50b840d46532c2"
DAEMON_SHA256 = "1c9f11947db38720dd1f42d991f351e3fabaa5d4d08195a98ff5f2da12f64ed1"
CLIENT_SHA256 = "68d7f258d89352969041fc9fc0b2f4638242f7d05d1386dd67102cee568ee011"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ArmUdevFixture:
    """Keep udev's real queue and exact rules separate from native test tools."""

    def __init__(self, root: Path, interpreter: Path, active_bank: int):
        self.root = root
        self.interpreter = interpreter
        self.active_bank = active_bank
        self.process = None
        self.registration = None
        self.log = root.parent / "actual-arm-udevd.log"
        self.report = {}

    @staticmethod
    def run(arguments, accepted=(0,), timeout=15, env=None):
        begin = time.monotonic()
        result = subprocess.run(
            [str(value) for value in arguments],
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
            env=env,
        )
        require(
            result.returncode in accepted,
            f"ARM udev fixture command failed: {arguments!r}; rc={result.returncode}; "
            f"stderr={result.stderr[:2048]!r}",
        )
        return result, time.monotonic() - begin

    @property
    def command(self):
        return ["chroot", self.root, "/mnt/qemu-arm-mtd", "-L", "/", "/usr/bin/udevadm"]

    def _copy_adapter(self, source, relative):
        source = Path(source).resolve(strict=True)
        data = source.read_bytes()
        require(
            data[:6] == b"\x7fELF\x02\x01" and data[18:20] == b"\x3e\x00",
            "native CPU provider is not x86_64 ELF",
        )
        current = self.root
        for part in Path(relative).parts[:-1]:
            current = current / part
            if not current.exists():
                current.mkdir(mode=0o755)
            info = current.lstat()
            require(
                stat.S_ISDIR(info.st_mode)
                and info.st_uid == 0
                and not info.st_mode & 0o022,
                "native CPU provider has unsafe destination ancestry",
            )
        target = self.root / relative
        require(not os.path.lexists(target), "CPU adapter would replace a signed file")
        with target.open("xb") as handle:
            handle.write(data)
        target.chmod(0o555)
        require(
            digest(target) == hashlib.sha256(data).hexdigest(),
            "CPU adapter copy differs",
        )
        return {"source": str(source), "sha256": digest(target), "bytes": len(data)}

    def start(self):
        try:
            return self._start()
        except (
            OSError,
            RuntimeError,
            ValueError,
            IndexError,
            subprocess.SubprocessError,
        ):
            self.close()
            raise

    def _start(self):
        require(
            not sys.flags.optimize, "ARM udev fixture requires optimization disabled"
        )
        # This guard precedes input reads, native process control, file writes,
        # mounts and module operations, including calls outside the main driver.
        spec = importlib.util.spec_from_file_location(
            "arm_udev_simulator_admission",
            SCRIPTS / "s9_stock95_fpga_offline_nandsim.py",
        )
        simulator = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(simulator)
        simulator.admit(self.active_bank)
        require(digest(self.interpreter) == QEMU_SHA256, "unqualified CPU interpreter")
        info = self.root.lstat()
        require(
            stat.S_ISDIR(info.st_mode)
            and info.st_uid == 0
            and not info.st_mode & 0o022,
            "ARM root is not a protected directory",
        )
        for relative, expected in (
            ("sbin/udevd", DAEMON_SHA256),
            ("usr/bin/udevadm", CLIENT_SHA256),
        ):
            path = self.root / relative
            require(
                stat.S_ISREG(path.lstat().st_mode) and digest(path) == expected,
                "signed-root ARM udev provider differs",
            )
        rules = {}
        for directory in (
            "lib/udev/rules.d",
            "usr/lib/udev/rules.d",
            "etc/udev/rules.d",
        ):
            for path in (self.root / directory).glob("*.rules"):
                require(
                    stat.S_ISREG(path.lstat().st_mode),
                    "udev rule is not direct regular",
                )
                rules["/" + path.relative_to(self.root).as_posix()] = digest(path)
        require(bool(rules), "signed udev rules are absent")
        libraries = {}
        for directory in ("lib", "usr/lib"):
            for path in (self.root / directory).rglob("*.so*"):
                if stat.S_ISREG(path.lstat().st_mode):
                    libraries["/" + path.relative_to(self.root).as_posix()] = digest(
                        path
                    )
        adapters = {}
        linked = self.run(["ldd", self.interpreter])[0].stdout
        for line in linked.splitlines():
            fields = line.split()
            if len(fields) >= 3 and fields[1] == "=>":
                require(
                    "/" not in fields[0] and fields[2].startswith("/"),
                    "unbounded native CPU dependency",
                )
                relative = "lib/x86_64-linux-gnu/" + fields[0]
                adapters["/" + relative] = self._copy_adapter(fields[2], relative)
        require(bool(adapters), "native CPU dependency closure is absent")
        adapters["/lib64/ld-linux-x86-64.so.2"] = self._copy_adapter(
            "/lib64/ld-linux-x86-64.so.2", "lib64/ld-linux-x86-64.so.2"
        )
        adapters["/mnt/qemu-arm-mtd"] = self._copy_adapter(
            self.interpreter, "mnt/qemu-arm-mtd"
        )

        # ARM helpers spawned by udev need the same interpreter before any MTD
        # event. Both ARM and native execution roots have its native loader.
        self.run(["modprobe", "binfmt_misc"])
        register = Path("/proc/sys/fs/binfmt_misc/register")
        if not register.exists():
            self.run(["mount", "-t", "binfmt_misc", "none", register.parent])
        entry = register.parent / "dcent-stock95-journey"
        require(not entry.exists(), "refusing an existing ARM fixture registration")
        magic = bytes.fromhex("7f454c4601010100000000000000000002002800")
        mask = bytes.fromhex("ffffffffffffff00fffffffffffffffffeffffff")

        def escape(value):
            return "".join("\\x" + format(item, "02x") for item in value).encode()

        register.write_bytes(
            b":dcent-stock95-journey:M::"
            + escape(magic)
            + b":"
            + escape(mask)
            + b":"
            + str(self.root / "mnt/qemu-arm-mtd").encode()
            + b":F\n"
        )
        self.registration = entry
        for name in ("dev", "proc", "sys"):
            self.run(["mount", "--rbind", "/" + name, self.root / name])

        daemons = []
        for process in Path("/proc").iterdir():
            if not process.name.isdecimal():
                continue
            try:
                if (process / "comm").read_text().strip() in ("systemd-udevd", "udevd"):
                    daemons.append(process)
            except FileNotFoundError:
                continue
        require(len(daemons) == 1, "expected one native guest udev owner")
        native = daemons[0]
        ticks = (native / "stat").read_text().rpartition(") ")[2].split()[19]
        native_hash = digest(native / "exe")
        actual_run = native / "root/run"
        require(
            self.run(["stat", "-f", "-c", "%T", actual_run])[0].stdout.strip()
            == "tmpfs",
            "real native guest run is not tmpfs",
        )
        queue = actual_run / "udev"
        queue_info = queue.lstat()
        require(
            stat.S_ISDIR(queue_info.st_mode)
            and queue_info.st_uid == 0
            and not queue_info.st_mode & 0o022,
            "native guest udev queue is unprotected",
        )
        self.run(
            [
                "mount",
                "--no-canonicalize",
                "-t",
                "tmpfs",
                "-o",
                "remount,size=1m",
                "tmpfs",
                actual_run,
            ]
        )
        self.run(["mount", "--no-canonicalize", "--bind", actual_run, "/run"])
        self.run(["mount", "--bind", "/run", self.root / "run"])
        space = os.statvfs("/run")
        require(
            space.f_blocks * space.f_frsize == 1048576,
            "actual shared run is not exactly 1 MiB",
        )
        controller = Path(shutil.which("udevadm"))
        controller_env = os.environ.copy()
        controller_env["SYSTEMD_IGNORE_CHROOT"] = "1"
        self.run([controller, "control", "--exit"], env=controller_env)
        deadline = time.monotonic() + 8
        while native.exists() and time.monotonic() < deadline:
            try:
                require(
                    (native / "stat").read_text().rpartition(") ")[2].split()[19]
                    == ticks,
                    "native udev owner PID was reused",
                )
            except FileNotFoundError:
                break
            time.sleep(0.02)
        require(not native.exists(), "native guest probe owner did not exit")
        for process in Path("/proc").iterdir():
            if process.name.isdecimal():
                try:
                    require(
                        "udev" not in (process / "comm").read_text(),
                        "native udev worker remains",
                    )
                except FileNotFoundError:
                    continue
        retired = Path("/run/udev.native-retired")
        require(
            not os.path.lexists(retired), "retired native queue path already exists"
        )
        Path("/run/udev").rename(retired)  # Still charged against the same 1 MiB cap.
        old_inode = queue_info.st_ino
        daemon_env = os.environ.copy()
        daemon_env["QEMU_LD_PREFIX"] = "/"
        try:
            with self.log.open("wb") as capture:
                self.process = subprocess.Popen(
                    [
                        "chroot",
                        str(self.root),
                        "/mnt/qemu-arm-mtd",
                        "-L",
                        "/",
                        "/sbin/udevd",
                        "--debug",
                    ],
                    stdout=capture,
                    stderr=subprocess.STDOUT,
                    env=daemon_env,
                )
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                require(
                    self.process.poll() is None,
                    "exact ARM daemon exited: " + self.log.read_text()[-8192:],
                )
                if Path("/run/udev/control").exists():
                    break
                time.sleep(0.02)
            else:
                raise RuntimeError(
                    "exact ARM daemon control socket did not become ready"
                )
            owned_queue = Path("/run/udev").lstat()
            require(
                stat.S_ISDIR(owned_queue.st_mode)
                and owned_queue.st_uid == 0
                and not owned_queue.st_mode & 0o022
                and owned_queue.st_ino != old_inode,
                "ARM daemon did not acquire a fresh protected queue",
            )
            self.report = {
                "daemon_pid": self.process.pid,
                "daemon_sha256": DAEMON_SHA256,
                "client_sha256": CLIENT_SHA256,
                "qualified_qemu_sha256": QEMU_SHA256,
                "native_owner_pid": int(native.name),
                "native_owner_start_ticks": ticks,
                "native_owner_sha256": native_hash,
                "native_owner_and_workers_gone": True,
                "native_controller_adapter": {"SYSTEMD_IGNORE_CHROOT": "1"},
                "retired_native_queue_still_in_capacity_budget": True,
                "queue_device": owned_queue.st_dev,
                "queue_inode": owned_queue.st_ino,
                "shared_run_cap_bytes": 1048576,
                "arm_root_device": self.root.stat().st_dev,
                "arm_root_inode": self.root.stat().st_ino,
                "arm_daemon_argv": [
                    "/mnt/qemu-arm-mtd",
                    "-L",
                    "/",
                    "/sbin/udevd",
                    "--debug",
                ],
                "signed_rule_hashes": rules,
                "signed_arm_library_hashes": libraries,
                "native_cpu_execution_adapter_files": adapters,
            }
            print(
                "OFFLINE_STOCK95_MATCHED_ARM_UDEVD_READY "
                + json.dumps(self.report, sort_keys=True),
                flush=True,
            )
            self.qualify_protocol()
        except (OSError, RuntimeError, subprocess.SubprocessError):
            self.close()
            raise
        return self

    def qualify_protocol(self):
        require(
            self.process is not None and self.process.poll() is None,
            "no owned ARM daemon",
        )
        version = self.run([*self.command, "--version"])[0].stdout.strip()
        require(version == "251", "unexpected exact ARM client version")
        syspath = Path("/sys/class/mem/null")
        require(
            syspath.resolve() == Path("/sys/devices/virtual/mem/null"),
            "not the harmless guest null event",
        )
        paused = False
        try:
            self.run([*self.command, "control", "--stop-exec-queue"])
            paused = True
            self.run([*self.command, "trigger", "--action=change", syspath])
            marker = Path("/run/udev/queue")
            deadline = time.monotonic() + 2
            while not marker.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            require(marker.exists(), "matched ARM pending queue was not observed")
            pending = marker.stat()
            result, elapsed = self.run(
                [*self.command, "settle", "--timeout=1"], accepted=(1,), timeout=8
            )
            require(
                0.8 <= elapsed <= 7 and marker.exists(),
                "ARM client did not refuse the real held pending event",
            )
        finally:
            if paused:
                self.run([*self.command, "control", "--start-exec-queue"])
        self.run([*self.command, "settle", "--timeout=10"])
        require(
            not Path("/run/udev/queue").exists() and self.process.poll() is None,
            "ARM daemon did not drain its queue after resume",
        )
        self.verify_rules()
        print(
            "OFFLINE_STOCK95_ARM_UDEV_QUEUE_PROTOCOL_OK "
            + json.dumps(
                {
                    "daemon_pid": self.process.pid,
                    "pending_marker_device": pending.st_dev,
                    "pending_marker_inode": pending.st_ino,
                    "pending_settle_returncode": result.returncode,
                    "pending_settle_elapsed_s": elapsed,
                    "resumed_settle_returncode": 0,
                    "shared_run_cap_bytes": 1048576,
                    "sysfs_action": "change",
                    "sysfs_path": str(syspath.resolve()),
                    "rules_confined_to_signed_arm_root": True,
                },
                sort_keys=True,
            ),
            flush=True,
        )

    def verify_rules(self):
        require(
            self.process is not None and self.process.poll() is None,
            "owned ARM daemon is not alive",
        )
        require(
            self.log.stat().st_size <= 2 * 1024 * 1024,
            "ARM daemon diagnostic log exceeded bound",
        )
        seen = re.findall(r"Reading rules file: (\S+)", self.log.read_text())
        require(
            seen and all(name in self.report["signed_rule_hashes"] for name in seen),
            "ARM daemon read rules outside the signed-root inventory",
        )
        return sorted(set(seen))

    def close(self):
        if self.process is not None:
            if self.process.poll() is None:
                self.process.terminate()
                try:
                    self.process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait(timeout=5)
            print(
                "OFFLINE_STOCK95_MATCHED_ARM_UDEVD_CLOSED "
                + json.dumps(
                    {
                        "pid": self.process.pid,
                        "returncode": self.process.returncode,
                        "log_sha256": digest(self.log),
                        "log_tail": self.log.read_text()[-16384:],
                    },
                    sort_keys=True,
                ),
                flush=True,
            )
            self.process = None
        if self.registration is not None and self.registration.exists():
            value = self.registration.read_text()
            require(
                "interpreter " + str(self.root / "mnt/qemu-arm-mtd") + "\n" in value,
                "ARM fixture registration changed before cleanup",
            )
            self.registration.write_text("-1")
            self.registration = None

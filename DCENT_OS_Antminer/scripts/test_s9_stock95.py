#!/usr/bin/env python3
"""Execute stock95 authority, health custody and provisioning with file I/O.

No MTD/UBI command, mount or network request reaches this host. Only the
explicit adapter replaces device-node type and command/HTTP effects; receipt,
identity, immutable-byte hashing and transaction logic run unchanged.
"""
from __future__ import annotations

import importlib.util
import http.server
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zlib
from types import SimpleNamespace
from pathlib import Path
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parent
REPO = SCRIPTS.parents[2]
sys.path.insert(0, str(REPO / "projects/dcent-toolbox/src"))
from dcent_toolbox.core import uboot_env as u

spec = importlib.util.spec_from_file_location("stock95", SCRIPTS / "lib/sysupgrade_s9_stock95.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
BOOT = "11111111-1111-1111-1111-111111111111"


class Adapter(m.System):
    def __init__(self, root):
        super().__init__(root)
        self.calls = []
        self.fault = ""
        self.clock = 100.0
        self.health_body = None
        self.env = {
            "bootcmd": "run nand_boot", "nand_boot": u.MINIMAL_NAND_BOOT,
            "auto_recovery": u.AUTO_RECOVERY_SCRIPT, "firmware_select": u.FIRMWARE_SELECT_SCRIPT,
            "mtdparts": u.BRAIINS_MTDPARTS, "mtdids": "nand0=pl35x-nand",
            "dcent_s9_first_install_recovery": u.S9_FIRST_INSTALL_RECOVERY, "firmware": "1",
        }
        self.nand = {8: b"R" * m.RECOVERY_BYTES, 6: b"\xff" * m.RECOVERY_BYTES}
        self.env_generation = 0
        self.put("/etc/dcentos/board_target", "am1-s9\n")
        self.put("/proc/sys/kernel/random/boot_id", BOOT + "\n")
        self.put("/proc/cmdline", "console=x ubi.mtd=7 root=/dev/ubiblock0_1\n")
        self.put("/proc/mtd", "dev: size erasesize name\n" + "\n".join(
            f'mtd{i}: {size:08x} 00020000 "{name}"' for i, (name, size) in enumerate(m.PARTITIONS)) + "\n")
        self.put("/proc/self/mounts", "/dev/root / squashfs ro 0 0\nubi0:rootfs_data /data ubifs rw 0 0\n")
        # Match Linux's actual topology. System.read deliberately refuses a
        # symlink leaf; fixed evidence paths must select self/mounts instead
        # of accidentally depending on a regular-file /proc/mounts mock.
        self.path("/proc/mounts").symlink_to("self/mounts")
        self.path("/data").mkdir(mode=0o700)
        dev = self.path("/").stat().st_dev
        dev = f"{os.major(dev)}:{os.minor(dev)}"
        self.put("/proc/self/mountinfo", f"10 1 {dev} / / ro - squashfs /dev/root ro\n"
                 f"11 10 {dev} / /data rw - ubifs ubi0:rootfs_data rw\n")
        self.put("/sys/class/block/ubiblock0_1/dev", dev + "\n")
        self.put("/dev/ubiblock0_1", "fake block node")
        for number in (4, 6, 7, 8):
            name, size = m.PARTITIONS[number]
            self.put(f"/sys/class/mtd/mtd{number}/name", name + "\n")
            self.put(f"/sys/class/mtd/mtd{number}/size", str(size) + "\n")
            self.put(f"/sys/class/mtd/mtd{number}/erasesize", "131072\n")
            self.put(f"/sys/class/mtd/mtd{number}/type", "nand\n")
            self.put(f"/sys/class/mtd/mtd{number}/writesize", "2048\n")
            self.put(f"/sys/class/mtd/mtd{number}/dev", f"90:{number*2}\n")
            self.put(f"/dev/mtd{number}", "fake MTD node")
        self.save_env_pair()
        self.attach(0, 7)
        self.make_volume(0, 0, "kernel", m.KERNEL_BYTES)
        self.make_volume(0, 1, "rootfs", m.ROOTFS_BYTES)
        self.make_volume(0, 2, "rootfs_data", 1024 * 1024)
        self.process_record(1337, 99)
        self.process_record(os.getppid(), 101)
        self.put(m.LOCK_PATH + "/owner", f"schema=dcentos-sysupgrade-lock-v2\nboot_id={BOOT}\npid={os.getppid()}\nstarttime=101\nphase=active\nowner=zynq-sysupgrade\n", private=True)
        self.path(m.LOCK_PATH).chmod(0o700)
        self.put(m.SESSION_PATH, f"schema=1\nstate=unresolved\nboot_id={BOOT}\nsession_token={BOOT}.100\n", private=True)
        self.put(m.CHILD_PATH, f"1337 99 {BOOT}.100 {BOOT}\n", private=True)
        self.manifest = {
            "board": "am1-s9", "board_target": "am1-s9", "storage_profile": m.PROFILE,
            "initialize_inactive": True, "manifest_profile": "dcentos.sysupgrade-authority/v1",
            "toolbox": {"install_mode": "target_sysupgrade"}, "payloads": {
                "kernel": {"size": 4096, "sha256": m.sha(b"\0" * 4096)},
                "rootfs": {"size": 17747968, "sha256": m.sha(b"\0" * 17747968)},
            },
            "artifacts": {"updater": {"file": "stock95-updater.tar", "size": 7, "sha256": m.sha(b"capsule")},
                          "fpga": {"file": "system.bit.gz", "size": m.FPGA_BYTES, "sha256": m.FPGA_SHA256}},
        }
        self.put("/package/stock95-updater.tar", "capsule")
        self.put("/package/system.bit.gz", "T" * m.FPGA_BYTES)
        test_pem = (
            "-----BEGIN PUBLIC KEY-----\n"
            "MCowBQYDK2VwAyEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n"
            "-----END PUBLIC KEY-----\n"
        )
        # Note: use deterministic 32-byte non-zero Ed25519 SPKI fixture for simulated OpenSSL adapter
        import base64
        test_pem = (
            "-----BEGIN PUBLIC KEY-----\n"
            + base64.b64encode(bytes.fromhex("302a300506032b6570032100") + bytes(range(1, 33))).decode("ascii")
            + "\n-----END PUBLIC KEY-----\n"
        )
        self.put("/etc/dcentos/release_ed25519.pub", test_pem)
        self.put("/package/release_ed25519.pub", test_pem)
        self.save_manifest()

    def save_manifest(self):
        self.put("/package/MANIFEST.json", json.dumps(self.manifest))

    def raw(self):
        return "\n".join(f"{key}={value}" for key, value in sorted(self.env.items()))

    def save_env_pair(self):
        # Ordinary files, independently encoded with the established env
        # builder. Production pread+CRC/parser sees both five-byte records.
        blob = u.build_uboot_env(self.env, header_size=5)
        self.path("/dev/mtd4").write_bytes(blob + blob)

    def put(self, path, text, private=False):
        file = self.path(path)
        file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        file.write_text(text)
        if private:
            file.chmod(0o600)

    def process_record(self, pid, start):
        self.put(f"/proc/{pid}/stat", f"{pid} (dcentrald with spaces) S " + "0 " * 18 + str(start) + "\n")

    def node(self, name, dev, character=True):
        # The only device-type substitution. Actual content hashing and all
        # sysfs/map/capacity/mount observations remain production code.
        m.require(self.path("/dev/" + name).is_file(), "fake node missing")

    def fpga_hash(self, slot):
        if getattr(self, "fabric", {}).get(slot) is not None:
            return self.fabric[slot]
        return "f" * 64 if self.fault == f"fpga-{slot}" else m.FPGA_SHA256

    def attach(self, number, target):
        root = f"/sys/class/ubi/ubi{number}"
        for key, value in {"mtd_num": target, "dev": f"250:{number*10}",
                           "eraseblock_size": 126976, "avail_eraseblocks": 700}.items():
            self.put(root + "/" + key, str(value) + "\n")
        self.put(f"/dev/ubi{number}", "fake UBI node")

    def make_volume(self, number, index, name, size):
        root = f"/sys/class/ubi/ubi{number}_{index}"
        lebs = (size + 126975) // 126976
        for key, value in {"name": name, "type": "dynamic", "dev": f"250:{number*10+index+1}", "reserved_ebs": lebs}.items():
            self.put(root + "/" + key, str(value) + "\n")
        file = self.path(f"/dev/ubi{number}_{index}")
        file.parent.mkdir(parents=True, exist_ok=True)
        with file.open("wb") as handle:
            handle.truncate(lebs * 126976)  # Sparse immutable payload fixture.

    def health(self):
        # Execute real strict JSON/daemon/session checks; only HTTP I/O is
        # explicit memory-backed, and monotonic time is a controlled clock.
        body = self.health_body if self.health_body is not None else json.dumps({"daemon": {"uptime_s": 100 + int(self.clock), "pid": 1337}}).encode()
        class Response:
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def read(self, size): return body[:size]
            def geturl(self): return m.HEALTH_URL
        class Opener:
            def open(self, url, timeout): return Response()
        with patch.object(m.urllib.request, "build_opener", return_value=Opener()):
            return super().health()

    def _recovery_process(self, arguments):
        # Only command/device I/O is substituted. The production bounded pipe
        # drain, byte count, padding check, digest and child cleanup all run.
        self.calls.append(arguments)
        m.require(arguments == ["nanddump", "--omitoob", "--bb=skipbad", "--length",
                                str((m.RECOVERY_BYTES + 2047) // 2048 * 2048),
                                "--start", "0", "/dev/mtd6"], "unexpected recovery reader argv")
        if self.fault == "recovery-read":
            script = "import sys;sys.stderr.write('ECC error');sys.exit(1)"
        else:
            payload = self.nand[6]
            if self.fault == "recovery-readback":
                payload = b"bad" + payload[3:]
            padded = (m.RECOVERY_BYTES + 2047) // 2048 * 2048
            payload += b"\xff" * (padded - len(payload))
            encoded = zlib.compress(payload).hex()
            script = ("import sys,zlib;sys.stdout.buffer.write(zlib.decompress(bytes.fromhex("
                      + repr(encoded) + ")))")
        return subprocess.Popen([sys.executable, "-B", "-c", script], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, bufsize=0)

    def run(self, arguments):
        self.calls.append(arguments)
        command = arguments[0]
        if command == "udevadm":
            if arguments == ["udevadm", "settle", "--help"]:
                return subprocess.CompletedProcess(arguments, 0, "--timeout=SECONDS", "")
            m.require(arguments == ["udevadm", "settle", "--timeout=10"], "unexpected udev command")
            return subprocess.CompletedProcess(arguments, 0, "", "")
        if command == "pidof":
            live = self.path("/proc/1337/stat").exists()
            return subprocess.CompletedProcess(arguments, 0 if live else 1, "1337\n" if live else "", "")
        if command == "fw_printenv":
            return subprocess.CompletedProcess(arguments, 0, self.raw() + "\n", "")
        if command == "fw_setenv":
            key, value = arguments[3:]
            if self.fault == "pointer-store" and key == m.RECOVERY_KEY:
                return subprocess.CompletedProcess(arguments, 1, "", "failed")
            self.env[key] = value
            if self.fault == "pointer-unknown-drift": self.env["unknown_key"] = "lost"
            if not (self.fault == "pair-stale" and key == m.RECOVERY_LOCATION_KEY):
                self.env_generation += 1
                blob = bytearray(self.path("/dev/mtd4").read_bytes())
                offset = (self.env_generation % 2) * 0x20000
                blob[offset:offset+0x20000] = u.build_uboot_env(self.env, header_size=5)
                self.path("/dev/mtd4").write_bytes(blob)
            if self.fault == "pair-store" and key == m.RECOVERY_LOCATION_KEY:
                return subprocess.CompletedProcess(arguments, 1, "", "late failure")
            return subprocess.CompletedProcess(arguments, 0, "", "")
        if command == "nanddump":
            number = int(arguments[-1].removeprefix("/dev/mtd"))
            if self.fault == "recovery-read" and number == 6:
                return subprocess.CompletedProcess(arguments, 1, "", "ECC error")
            payload = self.nand[number]
            length = int(arguments[arguments.index("--length") + 1])
            if self.fault == "recovery-readback" and number == 6: payload = b"bad" + payload[3:]
            output = Path(arguments[arguments.index("--file") + 1])
            output.write_bytes(payload + b"\xff" * (length - len(payload)))
            return subprocess.CompletedProcess(arguments, 0, "", "")
        if command == "flash_erase":
            if self.fault == "recovery-erase":
                return subprocess.CompletedProcess(arguments, 1, "", "erase failed")
            self.nand[6] = b"\xff" * m.RECOVERY_BYTES
            return subprocess.CompletedProcess(arguments, 0, "", "")
        if command == "nandwrite":
            if self.fault == "recovery-write":
                return subprocess.CompletedProcess(arguments, 1, "", "write failed")
            self.nand[6] = Path(arguments[-1]).read_bytes()
            return subprocess.CompletedProcess(arguments, 0, "", "")
        if command in ("openssl", "/bin/sh"):
            failed = (self.fault == "signature" and command == "openssl") or (self.fault == "safeoff" and command == "/bin/sh")
            return subprocess.CompletedProcess(arguments, int(failed), "", "")
        if command == m.FPGA_HELPER:
            m.require(arguments[1:3] == ["stock95-install", "fpga2"], "unexpected/active FPGA mutation")
            self.fabric = {2: m.FPGA_SHA256}
            return subprocess.CompletedProcess(arguments, 0, "", "")
        if command == "ubiattach":
            if not getattr(self, "formatted", False):
                if self.fault == "late-attach": self.attach(1, 8)
                return subprocess.CompletedProcess(arguments, 1, "", "")
            self.attach(1, int(arguments[2]))
            if self.fault == "low-space": self.put("/sys/class/ubi/ubi1/avail_eraseblocks", "2\n")
        elif command == "ubiformat":
            if self.fault == "format": return subprocess.CompletedProcess(arguments, 1, "", "")
            self.formatted = True
            for path in self.path("/sys/class/ubi").glob("ubi1*"):
                shutil.rmtree(path)
        elif command == "ubimkvol":
            index = int(arguments[arguments.index("-n") + 1])
            if self.fault == f"volume-{index}": return subprocess.CompletedProcess(arguments, 1, "", "")
            name = arguments[arguments.index("-N") + 1]
            size = int(arguments[arguments.index("-s") + 1]) if "-s" in arguments else 1024 * 1024
            self.make_volume(1, index, name, size)
        elif command == "ubidetach":
            if self.fault == "detach": return subprocess.CompletedProcess(arguments, 1, "", "")
            for path in self.path("/sys/class/ubi").glob("ubi1*"):
                shutil.rmtree(path)
        else:
            raise AssertionError(f"unmodelled command prohibited: {arguments}")
        return subprocess.CompletedProcess(arguments, 0, "", "")


class Stock95Tests(unittest.TestCase):
    def setUp(self):
        # TEST-only artifact bytes; production pin is never runtime-overridable.
        patch.object(m, "FPGA_SHA256", m.sha(b"T" * m.FPGA_BYTES)).start()
        patch.object(m, "RECOVERY_SHA256", m.sha(b"R" * m.RECOVERY_BYTES)).start()
        self.temporary = tempfile.TemporaryDirectory(prefix="dcent-stock95-")
        self.addCleanup(self.temporary.cleanup)
        self.system = Adapter(Path(self.temporary.name))
        self.addCleanup(patch.stopall)
        patch.object(m.time, "monotonic", side_effect=lambda: self.system.clock).start()
        patch.object(m.time, "sleep", side_effect=lambda duration: setattr(self.system, "clock", self.system.clock + duration)).start()

    def stopped(self):
        s = self.system
        result = m.attest(s, "/package/MANIFEST.json", s.raw(), "a" * 64)
        m.prestop(s, "/package/MANIFEST.json", s.raw())
        s.path("/proc/1337/stat").unlink()
        s.path(m.SESSION_PATH).unlink()
        return result

    def test_exact_boot_pins_and_additive_capacity(self):
        s = self.system
        for key, digest in m.BOOT_HASHES.items(): self.assertEqual(m.sha(s.env[key]), digest)
        self.assertEqual(m.storage_contract(s.manifest), m.PROFILE)
        self.assertEqual(m.observe_source(s, s.raw())["volumes"][1]["lebs"], 166)
        for changed in ({"initialize_inactive": "true"}, {"board": "am2-s19j"},
                        {"storage_profile": "unknown"}, {"manifest_profile": "dcentos.sysupgrade-unsigned-lab/v1"},
                        {"toolbox": {"install_mode": "first_install_only"}}):
            with self.subTest(changed=changed), self.assertRaises(m.Refusal): m.storage_contract(s.manifest | changed)

    def test_linux_proc_mounts_alias_remains_refused_while_canonical_source_evidence_works(self):
        s = self.system
        self.assertTrue(s.path("/proc/mounts").is_symlink())
        with self.assertRaisesRegex(m.Refusal, "bounded regular record"):
            s.read("/proc/mounts")
        self.assertEqual(m.observe_source(s, s.raw())["slot"], 1)

    def test_actual_initializer_formats_only_inactive_and_creates_explicit_plan(self):
        s = self.system
        before = m.observe_source(s, s.raw())
        self.stopped()
        updated = m.provision(s, "/package/MANIFEST.json", s.raw())
        self.assertEqual(updated, s.raw())
        self.assertEqual(m.observe_source(s, s.raw()), dict(before, env_sha256=m.env_digest(updated)))
        self.assertEqual(s.env[m.RECOVERY_KEY], u.S9_PARTITION_RECOVERY)
        self.assertEqual(s.nand[6], b"R" * m.RECOVERY_BYTES)
        s.verify_recovery_env_pair()
        formats = [call for call in s.calls if call[0] == "ubiformat"]
        self.assertEqual(formats, [["ubiformat", "/dev/mtd8", "-y", "-q"]])
        self.assertEqual([call[call.index("-n") + 1] for call in s.calls if call[0] == "ubimkvol"], ["0", "1", "2"])
        self.assertFalse(s.path("/sys/class/ubi/ubi1").exists())
        intent = m.json_bytes(s.read(m.INTENT_PATH, private=True))
        self.assertEqual(intent["phase"], "initialized")
        self.assertEqual(intent["identity"]["target_payloads"]["rootfs"]["size"], 17747968)

    def test_recovery_relocation_is_complete_before_first_inactive_mutation(self):
        s = self.system
        s.env["operator_unknown"] = "retain exactly = calibration data"
        s.save_env_pair()
        s.fabric = {2: "f" * 64}
        before = dict(s.env)
        self.stopped()
        m.provision(s, "/package/MANIFEST.json", s.raw())
        self.assertEqual({key: value for key, value in s.env.items()
                          if key not in (m.RECOVERY_KEY, m.RECOVERY_LOCATION_KEY)},
                         {key: value for key, value in before.items() if key != m.RECOVERY_KEY})
        order = [call[0] for call in s.calls]
        pair_store = next(i for i, call in enumerate(s.calls)
                          if call[0] == "fw_setenv" and call[3] == m.RECOVERY_LOCATION_KEY)
        self.assertLess(order.index("flash_erase"), order.index("nandwrite"))
        self.assertLess(order.index("nandwrite"), order.index("fw_setenv"))
        self.assertLess(pair_store, order.index(m.FPGA_HELPER))
        self.assertLess(pair_store, order.index("ubiformat"))
        self.assertEqual(m.json_bytes(s.read(m.RECOVERY_PATH))["phase"], "relocated")
        s.verify_recovery_env_pair()

    def test_bulk_recovery_uses_protected_data_instead_of_one_mib_run(self):
        s = self.system
        # This reproduces the deployed capacity distinction without mounting
        # anything on the host: production temp files/real six-megabyte I/O
        # must stay outside the /run control area, even when it is read-only.
        run = s.path("/run")
        run.chmod(0o500)
        try:
            self.stopped()
            m.provision(s, "/package/MANIFEST.json", s.raw())
        finally:
            run.chmod(0o700)
        paths = [call[call.index("--file") + 1] for call in s.calls
                 if call[0] == "nanddump" and "--file" in call]
        paths += [call[-1] for call in s.calls if call[0] == "nandwrite"]
        self.assertEqual(len(paths), 2)  # Initial legacy read and rescue write staging only.
        self.assertGreater(len([call for call in s.calls if call[0] == "nanddump"
                                and "--file" not in call]), 1)
        for path in paths:
            self.assertTrue(Path(path).is_relative_to(s.path("/data")), path)
            self.assertFalse(Path(path).exists())  # Every bulk file was removed.
        self.assertFalse(list(s.path("/data").glob(".dcent-recovery-*")))

    def test_real_fpga_read_uses_data_when_actual_udev_exhausts_one_mib_run(self):
        s = self.system
        run = s.run
        seen = []
        def reader(arguments):
            if arguments[:2] == [m.FPGA_HELPER, "stock95-read"]:
                output = Path(arguments[-1])
                self.assertTrue(output.is_relative_to(s.path("/data")))
                self.assertEqual(stat.S_IMODE(output.parent.stat().st_mode), 0o700)
                self.assertEqual(output.parent.stat().st_uid, os.geteuid())
                self.assertFalse(output.exists())  # C reader admits O_EXCL output itself.
                output.write_bytes(b"T" * m.FPGA_BYTES)
                output.chmod(0o600)
                seen.append(output)
                return subprocess.CompletedProcess(arguments, 0, "", "")
            return run(arguments)
        def space(path):
            # Exact measured real-udev geometry: 1048576total,937984used.
            return SimpleNamespace(f_bavail=110592 if Path(path) == s.path("/run") else 8 * 1024**2,
                                   f_frsize=1)
        with patch.object(s, "run", side_effect=reader), patch.object(m.os, "statvfs", side_effect=space):
            self.assertEqual(m.System.fpga_hash(s, 1), m.FPGA_SHA256)
        self.assertEqual(len(seen), 1)
        self.assertFalse(seen[0].exists())
        self.assertFalse(list(s.path("/data").glob("stock95-fpga-*")))

    def test_fpga_data_capacity_is_exact_and_independent_of_run_or_tmp_free_space(self):
        s = self.system
        reader = patch.object(s, "run", side_effect=AssertionError("capacity refusal must precede helper I/O"))
        with reader, patch.object(m.os, "statvfs", return_value=SimpleNamespace(
                f_bavail=m.FPGA_BYTES + 1024**2 - 1, f_frsize=1)):
            with self.assertRaisesRegex(m.Refusal, "NAND scratch space plus 1MiB"):
                m.System.fpga_hash(s, 1)
        s.path("/data").chmod(0o777)
        try:
            with self.assertRaisesRegex(m.Refusal, "scratch root"):
                m.System.fpga_hash(s, 1)
        finally:
            s.path("/data").chmod(0o700)

    def test_fpga_scratch_rejects_actual_data_symlink_before_helper_execution(self):
        s = self.system
        data = s.path("/data")
        saved = s.path("/data-original")
        data.rename(saved)
        data.symlink_to(saved, target_is_directory=True)
        try:
            with patch.object(s, "run", side_effect=AssertionError("redirected scratch must not run helper")):
                with self.assertRaisesRegex(m.Refusal, "unprotected NAND scratch root"):
                    m.System.fpga_hash(s, 1)
            self.assertFalse(list(saved.glob("stock95-fpga-*")))
        finally:
            data.unlink()
            saved.rename(data)

    def test_partial_fpga_reader_failure_removes_private_data_scratch(self):
        s = self.system
        outputs = []
        def partial(arguments):
            self.assertEqual(arguments[:2], [m.FPGA_HELPER, "stock95-read"])
            output = Path(arguments[-1])
            self.assertTrue(output.is_relative_to(s.path("/data")))
            self.assertFalse(output.exists())
            output.write_bytes(b"partial")
            outputs.append(output)
            return subprocess.CompletedProcess(arguments, 1, "", "read interrupted")
        with patch.object(s, "run", side_effect=partial), self.assertRaisesRegex(m.Refusal, "FPGA logical read failed"):
            m.System.fpga_hash(s, 1)
        self.assertEqual(len(outputs), 1)
        self.assertFalse(outputs[0].exists())
        self.assertFalse(outputs[0].parent.exists())

    def test_recovery_bulk_scratch_refuses_writable_or_redirected_data_root(self):
        s = self.system
        root = s.path("/data")
        root.chmod(0o777)
        try:
            with self.assertRaisesRegex(m.Refusal, "scratch root"):
                s.nand_read(8, 0x03300000)
        finally:
            root.chmod(0o700)
        self.assertFalse(any(call[0] in ("nanddump", "flash_erase", "nandwrite") for call in s.calls))

    def test_data_scratch_capacity_is_independent_of_tmp_extraction_headroom(self):
        s = self.system
        with patch.object(m.os, "statvfs", return_value=SimpleNamespace(f_bavail=1024, f_frsize=4096)):
            with self.assertRaisesRegex(m.Refusal, "scratch space plus 1MiB"):
                s.nand_read(8, 0x03300000)
        self.assertFalse(any(call[0] in ("nanddump", "flash_erase", "nandwrite") for call in s.calls))

    def test_every_recovery_failure_preserves_legacy_fit_and_refuses_all_firmware_writes(self):
        for fault in ("recovery-read", "recovery-erase", "recovery-write", "recovery-readback",
                      "pointer-store", "pointer-unknown-drift", "pair-store", "pair-stale"):
            with self.subTest(fault=fault):
                other = type(self)("test_actual_initializer_formats_only_inactive_and_creates_explicit_plan")
                other.setUp()
                try:
                    s = other.system
                    other.stopped()
                    s.fault = fault
                    with self.assertRaises(m.Refusal): m.provision(s, "/package/MANIFEST.json", s.raw())
                    self.assertEqual(s.nand[8], b"R" * m.RECOVERY_BYTES)
                    self.assertEqual(s.env["firmware"], "1")
                    self.assertNotIn("upgrade_stage", s.env)
                    self.assertFalse(any(call[0] in (m.FPGA_HELPER, "ubiformat", "ubiupdatevol") for call in s.calls))
                    if fault.startswith(("pointer-", "pair-")):
                        self.assertTrue(s.recovery_env_inflight)
                        self.assertEqual(m.json_bytes(s.read(m.RECOVERY_PATH))["phase"], "env-store-indeterminate")
                finally:
                    other.doCleanups()

    def test_missing_legacy_fit_never_erases_a_foreign_recovery_partition(self):
        s = self.system
        s.nand[8] = b"foreign" + s.nand[8][7:]
        s.nand[6] = b"vendor recovery bytes"
        self.stopped()
        with self.assertRaisesRegex(m.Refusal, "legacy recovery FIT differs"):
            m.provision(s, "/package/MANIFEST.json", s.raw())
        self.assertEqual(s.nand[6], b"vendor recovery bytes")
        self.assertFalse(any(call[0] in ("flash_erase", "nandwrite", "fw_setenv", "ubiformat") for call in s.calls))

    def signed_recovery(self, slot=1):
        s = self.system
        s.manifest["artifacts"]["recovery"] = m.recovery_descriptor()
        s.put("/package/recovery.itb", "R" * m.RECOVERY_BYTES)
        s.save_manifest()
        if slot == 2:
            s.env["firmware"] = "2"
            s.save_env_pair()
            s.put("/proc/cmdline", "ubi.mtd=8 root=/dev/ubiblock0_1\n")
            s.put("/sys/class/ubi/ubi0/mtd_num", "8\n")
        # Only the independent signed FIT remains; firmware2 is active UBI.
        s.nand[8] = b"active-or-overwritten-ubi"

    def test_signed_recovery_restores_lost_rescue_before_slot_two_source_update(self):
        self.signed_recovery(slot=2)
        s = self.system
        s.env["operator_unknown"] = "retain = exact identity"
        s.save_env_pair()
        active = s.nand[8]
        self.stopped()
        m.provision(s, "/package/MANIFEST.json", s.raw())
        self.assertEqual(s.nand[8], active)
        self.assertEqual(s.nand[6], b"R" * m.RECOVERY_BYTES)
        self.assertEqual(s.env["operator_unknown"], "retain = exact identity")
        self.assertEqual(s.env["firmware"], "2")
        s.verify_recovery_env_pair()
        self.assertFalse(any(call[0] == "nanddump" and call[-1] == "/dev/mtd8" for call in s.calls))
        self.assertEqual([call for call in s.calls if call[0] == "ubiformat"],
                         [["ubiformat", "/dev/mtd7", "-y", "-q"]])
        self.assertEqual(m.json_bytes(s.read(m.RECOVERY_PATH))["fit_source"], "signed-package")
        pair = next(index for index, call in enumerate(s.calls)
                    if call[0] == "fw_setenv" and call[3] == m.RECOVERY_LOCATION_KEY)
        formats = next(index for index, call in enumerate(s.calls) if call[0] == "ubiformat")
        self.assertLess(pair, formats)

    def test_signed_recovery_can_replace_missing_legacy_source_in_slot_one(self):
        self.signed_recovery()
        s = self.system
        self.stopped()
        m.provision(s, "/package/MANIFEST.json", s.raw())
        s.verify_recovery_env_pair()
        self.assertEqual(s.nand[6], b"R" * m.RECOVERY_BYTES)
        rec = m.json_bytes(s.read(m.RECOVERY_PATH))
        self.assertEqual(rec["fit_source"], "signed-package")
        self.assertIn("prior_mtd6_sha256", rec)

    def test_w1_d13_slot_one_prefers_intact_legacy_nand_over_package_fallback(self):
        self.signed_recovery(slot=1)
        s = self.system
        # Restore intact legacy rescue on mtd8: W1-D13 requires existing-nand precedence.
        s.nand[8] = b"R" * m.RECOVERY_BYTES
        self.stopped()
        m.provision(s, "/package/MANIFEST.json", s.raw())
        s.verify_recovery_env_pair()
        self.assertEqual(s.nand[6], b"R" * m.RECOVERY_BYTES)
        rec = m.json_bytes(s.read(m.RECOVERY_PATH))
        self.assertEqual(rec["fit_source"], "existing-nand")

    def test_w1_d13_slot_two_interrupted_erase_leaves_active_slot_untouched_and_retries(self):
        self.signed_recovery(slot=2)
        s = self.system
        active_before = s.nand[8]
        s.fault = "recovery-write"
        self.stopped()
        with self.assertRaises(m.Refusal):
            m.provision(s, "/package/MANIFEST.json", s.raw())
        # Active slot firmware2 (mtd8) untouched and no ubiformat attempted.
        self.assertEqual(s.nand[8], active_before)
        self.assertFalse(any(call[0] == "ubiformat" for call in s.calls))
        self.assertEqual(s.env[m.RECOVERY_KEY], m.RECOVERY_LEGACY)
        # Retry completes cleanly after daemon restarts with a fresh attestation nonce.
        s.fault = None
        s.process_record(1337, 99)
        s.put(m.SESSION_PATH, f"schema=1\nstate=unresolved\nboot_id={BOOT}\nsession_token={BOOT}.100\n", private=True)
        s.put(m.CHILD_PATH, f"1337 99 {BOOT}.100 {BOOT}\n", private=True)
        m.attest(s, "/package/MANIFEST.json", s.raw(), "b" * 64)
        m.prestop(s, "/package/MANIFEST.json", s.raw())
        s.path("/proc/1337/stat").unlink()
        s.path(m.SESSION_PATH).unlink()
        m.provision(s, "/package/MANIFEST.json", s.raw())
        self.assertEqual(s.nand[8], active_before)
        self.assertEqual(s.nand[6], b"R" * m.RECOVERY_BYTES)
        s.verify_recovery_env_pair()
        rec = m.json_bytes(s.read(m.RECOVERY_PATH))
        self.assertEqual(rec["fit_source"], "signed-package")
        self.assertIn("prior_mtd6_sha256", rec)

    def test_slot_two_without_signed_recovery_still_preserves_all_flash(self):
        self.signed_recovery(slot=2)
        s = self.system
        del s.manifest["artifacts"]["recovery"]
        s.save_manifest()
        self.stopped()
        with self.assertRaisesRegex(m.Refusal, "legacy rescue inside active firmware2"):
            m.provision(s, "/package/MANIFEST.json", s.raw())
        self.assertFalse(any(call[0] in ("flash_erase", "nandwrite", "fw_setenv", "ubiformat") for call in s.calls))

    def test_recovery_artifact_tamper_after_stop_refuses_without_mutation(self):
        self.signed_recovery(slot=2)
        s = self.system
        self.stopped()
        s.put("/package/recovery.itb", "X" * m.RECOVERY_BYTES)
        with self.assertRaisesRegex(m.Refusal, "artifact differs"):
            m.provision(s, "/package/MANIFEST.json", s.raw())
        self.assertFalse(any(call[0] in ("flash_erase", "nandwrite", "fw_setenv", "ubiformat") for call in s.calls))

    def test_signed_recovery_faults_never_mutate_active_slot_or_format_target(self):
        for fault in ("recovery-erase", "recovery-write", "recovery-readback", "pair-stale"):
            with self.subTest(fault=fault):
                other = type(self)("test_signed_recovery_can_replace_missing_legacy_source_in_slot_one")
                other.setUp()
                try:
                    other.signed_recovery(slot=2)
                    s = other.system
                    other.stopped()
                    active = s.nand[8]
                    s.fault = fault
                    with self.assertRaises(m.Refusal):
                        m.provision(s, "/package/MANIFEST.json", s.raw())
                    self.assertEqual(s.nand[8], active)
                    self.assertEqual(s.env["firmware"], "2")
                    self.assertFalse(any(call[0] in ("ubiformat", "ubiupdatevol", m.FPGA_HELPER) for call in s.calls))
                finally:
                    other.doCleanups()

    def test_signed_recovery_preserves_existing_dedicated_image_admission(self):
        self.signed_recovery(slot=2)
        s = self.system
        s.env[m.RECOVERY_KEY] = m.RECOVERY_PARTITION
        s.env[m.RECOVERY_LOCATION_KEY] = "recovery-v1"
        s.save_env_pair()
        with self.assertRaisesRegex(m.Refusal, "dedicated recovery FIT differs"):
            self.stopped()
        self.assertFalse(any(call[0] in ("flash_erase", "nandwrite", "fw_setenv", "ubiformat") for call in s.calls))

    def test_recovery_descriptor_is_exact_and_optional_not_arbitrary_authority(self):
        self.signed_recovery()
        s = self.system
        for change in ({"file": "foreign.itb"}, {"size": m.RECOVERY_BYTES - 1},
                       {"sha256": "f" * 64}, {"extra": True}):
            with self.subTest(change=change):
                artifacts = dict(s.manifest["artifacts"], recovery=m.recovery_descriptor() | change)
                with self.assertRaisesRegex(m.Refusal, "source-bound recovery"):
                    m.storage_contract(s.manifest | {"artifacts": artifacts})

    def test_mounted_or_attached_recovery_partition_is_never_erased(self):
        s = self.system
        self.stopped()
        original = s.text("/proc/self/mounts")
        for mounted in ("/dev/mtd6", "/dev/mtdblock6", "mtd:recovery"):
            with self.subTest(mounted=mounted):
                s.put("/proc/self/mounts", original + f"{mounted} /foreign jffs2 rw 0 0\n")
                # Direct relocation preserves the same already-consumed
                # source custody; no repeat consumption authorizes mutation.
                with self.assertRaisesRegex(m.Refusal, "partition is mounted"):
                    m.preserve_recovery(s, s.raw(), m.observe_source(s, s.raw()),
                                        m.json_bytes(s.read(m.HEALTH_PATH)))
        s.put("/proc/self/mounts", original)
        s.attach(2, 6)
        with self.assertRaisesRegex(m.Refusal, "borrowed UBI"):
            m.provision(s, "/package/MANIFEST.json", s.raw())
        self.assertFalse(any(call[0] in ("flash_erase", "nandwrite", "fw_setenv", "ubiformat") for call in s.calls))

    def test_interrupt_after_first_pointer_store_resumes_pair_without_reerasing_recovery(self):
        s = self.system
        stopped = self.stopped()
        stopped = m.consume_stop(s, "/package/MANIFEST.json", s.raw())
        source = stopped["source"]
        run = s.run
        def interrupted(arguments):
            result = run(arguments)
            if arguments[0] == "fw_setenv" and arguments[3] == m.RECOVERY_KEY:
                raise KeyboardInterrupt("simulated power interruption after pointer store")
            return result
        with patch.object(s, "run", side_effect=interrupted), self.assertRaises(KeyboardInterrupt):
            m.preserve_recovery(s, s.raw(), source, stopped)
        self.assertEqual(s.env[m.RECOVERY_KEY], m.RECOVERY_PARTITION)
        self.assertNotIn(m.RECOVERY_LOCATION_KEY, s.env)
        self.assertFalse(any(call[0] == "ubiformat" for call in s.calls))
        s.calls.clear()
        # The resumed caller must obtain fresh positive health/SafeOff in
        # production. Here the unchanged source/owner are checked directly.
        raw, source = m.preserve_recovery(s, s.raw(), m.observe_source(s, s.raw()), stopped)
        self.assertEqual(raw, s.raw())
        s.verify_recovery_env_pair()
        self.assertFalse(any(call[0] in ("flash_erase", "nandwrite") for call in s.calls))
        self.assertEqual([call[3] for call in s.calls if call[0] == "fw_setenv"], [m.RECOVERY_LOCATION_KEY])

    def test_opposite_slot_update_preserves_recovery_and_both_environment_copies(self):
        s = self.system
        s.env.update(firmware="2", **{m.RECOVERY_KEY: m.RECOVERY_PARTITION,
                                     m.RECOVERY_LOCATION_KEY: "recovery-v1"})
        s.nand[6] = b"R" * m.RECOVERY_BYTES
        s.save_env_pair()
        s.put("/proc/cmdline", "ubi.mtd=8 root=/dev/ubiblock0_1\n")
        s.put("/sys/class/ubi/ubi0/mtd_num", "8\n")
        self.stopped()
        m.provision(s, "/package/MANIFEST.json", s.raw())
        self.assertEqual([call for call in s.calls if call[0] == "ubiformat"],
                         [["ubiformat", "/dev/mtd7", "-y", "-q"]])
        self.assertFalse(any(call[0] in ("flash_erase", "nandwrite", "fw_setenv") for call in s.calls))
        s.verify_recovery_env_pair()

    def test_one_crc_bad_redundant_recovery_environment_cannot_authorize_format(self):
        s = self.system
        s.env.update(**{m.RECOVERY_KEY: m.RECOVERY_PARTITION, m.RECOVERY_LOCATION_KEY: "recovery-v1"})
        s.nand[6] = b"R" * m.RECOVERY_BYTES
        s.save_env_pair()
        with s.path("/dev/mtd4").open("r+b") as handle:
            handle.seek(0x20000 + 16)
            handle.write(b"bad")
        with self.assertRaisesRegex(m.Refusal, "CRC-valid"):
            self.stopped()
        self.assertFalse(any(call[0] in ("flash_erase", "nandwrite", "fw_setenv", "ubiformat") for call in s.calls))

    def test_unknown_or_zero_health_cannot_mint_adoption(self):
        for body in (b"{}", b'{"daemon":{"uptime_s":0}}', b'{"daemon":{"uptime_s":true}}',
                     b'{"daemon":{"uptime_s":30,"uptime_s":31}}',
                     b'{"daemon":{"uptime_s":30,"pid":999}}', b"not json"):
            with self.subTest(body=body), self.assertRaises((m.Refusal, ValueError)):
                self.system.health_body = body
                m.attest(self.system, "/package/MANIFEST.json", self.system.raw())
            self.assertFalse(self.system.exists(m.HEALTH_PATH))

    def test_window_rejects_boot_pid_session_drift(self):
        s = self.system
        first = s.health()
        s.clock += 25
        for field, value in (("boot_id", "other"), ("pid", 99), ("start_ticks", 123), ("session_token", "foreign")):
            with self.subTest(field=field), self.assertRaises(m.Refusal): m.finish_health(s, first | {field: value})

    def test_stop_custody_replay_and_owner_death(self):
        s = self.system
        m.attest(s, "/package/MANIFEST.json", s.raw(), "b" * 64)
        m.prestop(s, "/package/MANIFEST.json", s.raw())
        with self.assertRaises(m.Refusal): m.consume_stop(s, "/package/MANIFEST.json", s.raw())
        s.path("/proc/1337/stat").unlink()
        s.path(m.SESSION_PATH).unlink()
        m.consume_stop(s, "/package/MANIFEST.json", s.raw())
        with self.assertRaises(m.Refusal): m.consume_stop(s, "/package/MANIFEST.json", s.raw())

    def test_source_payload_drift_cannot_reach_stop_or_erase(self):
        s = self.system
        m.attest(s, "/package/MANIFEST.json", s.raw())
        with s.path("/dev/ubi0_1").open("r+b") as handle: handle.write(b"changed-rootfs")
        with self.assertRaisesRegex(m.Refusal, "source changed"):
            m.prestop(s, "/package/MANIFEST.json", s.raw())
        self.assertTrue(s.path("/proc/1337/stat").exists())
        self.assertFalse(any(call[0] == "ubiformat" for call in s.calls))

    def test_stale_supplied_env_cannot_authorize_first_inactive_fpga_mutation(self):
        s = self.system
        stale = s.raw()
        self.stopped()
        s.fabric = {2: "f" * 64}
        s.env["operator_drift"] = "after-positive-health"
        s.save_env_pair()
        with self.assertRaisesRegex(m.Refusal, "snapshot changed before provisioning"):
            m.provision(s, "/package/MANIFEST.json", stale)
        self.assertFalse(any(call[0] in (m.FPGA_HELPER, "ubiformat") for call in s.calls))

    def test_unknown_health_can_record_commit_but_cannot_claim_qualified_witness(self):
        s = self.system
        s.env.update(first_boot="yes", upgrade_stage="1")
        s.save_env_pair()
        m.prepare_commit(s, s.raw(), None)
        s.env.pop("first_boot"); s.env.pop("upgrade_stage")
        s.save_env_pair()
        m.finalize_commit(s, s.raw())
        record = m.json_bytes(s.read(m.HEALTH_PATH))
        self.assertEqual(record["phase"], "commit-observed")
        self.assertIsNone(record["health"])

    def relocated_empty_target(self):
        s = self.system
        s.env.update(**{m.RECOVERY_KEY: m.RECOVERY_PARTITION, m.RECOVERY_LOCATION_KEY: "recovery-v1"})
        s.nand[6] = b"R" * m.RECOVERY_BYTES
        s.save_env_pair()
        s.formatted = True
        return s

    def test_missing_or_incompatible_udevadm_refuses_before_health_and_stop(self):
        s = self.system
        run = s.run
        for outcome in (subprocess.CompletedProcess([], 1, "", "not available"),
                        subprocess.CompletedProcess([], 0, "old unsupported help", ""),
                        FileNotFoundError("udevadm absent")):
            def capability(arguments):
                if arguments[0] == "udevadm":
                    if isinstance(outcome, Exception): raise outcome
                    return outcome
                return run(arguments)
            with self.subTest(outcome=outcome), patch.object(s, "run", side_effect=capability), \
                    patch.object(s, "health", side_effect=AssertionError("health started before primitive admission")), \
                    self.assertRaises((m.Refusal, FileNotFoundError)):
                m.attest(s, "/package/MANIFEST.json", s.raw())
            self.assertFalse(s.exists(m.HEALTH_PATH))
            self.assertTrue(s.path("/proc/1337/stat").exists())
            self.assertFalse(any(call[0] in ("ubiformat", "fw_setenv", "/bin/sh") for call in s.calls))

    def test_udevadm_capability_is_rechecked_before_stop_custody(self):
        s = self.system
        m.attest(s, "/package/MANIFEST.json", s.raw())
        run = s.run
        def removed(arguments):
            if arguments[0] == "udevadm": return subprocess.CompletedProcess(arguments, 1, "", "missing")
            return run(arguments)
        with patch.object(s, "run", side_effect=removed), self.assertRaisesRegex(m.Refusal, "before stop"):
            m.prestop(s, "/package/MANIFEST.json", s.raw())
        self.assertEqual(m.json_bytes(s.read(m.HEALTH_PATH))["phase"], "healthy-attested")
        self.assertTrue(s.path("/proc/1337/stat").exists())

    def test_real_event_order_model_drains_udev_borrower_once_per_attachment(self):
        s = self.relocated_empty_target()
        before = s.raw()
        self.stopped()
        run = s.run
        pending = True
        settled = 0
        def events(arguments):
            nonlocal pending, settled
            if arguments == ["udevadm", "settle", "--timeout=10"]:
                pending = False
                settled += 1
            elif arguments[0] == "ubimkvol":
                pending = True  # Actual create events trigger a blkid UBI borrower.
            elif arguments[0] == "ubidetach" and pending:
                return subprocess.CompletedProcess(arguments, 255, "", "error16: Device or resource busy")
            return run(arguments)
        with patch.object(s, "run", side_effect=events):
            m.provision(s, "/package/MANIFEST.json", before)
        self.assertEqual(settled, 2)  # Empty initial UBI and recreated volume map.
        self.assertEqual(len([c for c in s.calls if c[0] == "ubidetach"]), 2)
        self.assertEqual(s.raw(), before)
        self.assertEqual(m.json_bytes(s.read(m.INTENT_PATH))["phase"], "initialized")

    def test_udev_timeout_refuses_format_and_does_not_repeat_wait_in_cleanup(self):
        s = self.relocated_empty_target()
        before = s.raw()
        self.stopped()
        run = s.run
        waits = []
        def timeout(arguments):
            if arguments == ["udevadm", "settle", "--timeout=10"]:
                waits.append(arguments)
                return subprocess.CompletedProcess(arguments, 1, "", "timed out")
            return run(arguments)
        with patch.object(s, "run", side_effect=timeout), self.assertRaisesRegex(m.Refusal, "bounded udev event drain failed"):
            m.provision(s, "/package/MANIFEST.json", before)
        self.assertEqual(len(waits), 1)
        self.assertFalse(any(c[0] in ("ubiformat", "ubimkvol", "fw_setenv") for c in s.calls))
        self.assertEqual(s.raw(), before)
        self.assertFalse(s.path("/sys/class/ubi/ubi1").exists())  # Existing identity-safe finally cleanup.

    def test_drift_during_udev_wait_cannot_authorize_detach_or_format(self):
        for field in ("target-mtd", "target-dev", "owner", "source-env", "source-payload"):
            other = type(self)("test_drift_during_udev_wait_cannot_authorize_detach_or_format")
            other.setUp()
            try:
                s = other.relocated_empty_target()
                before = s.raw()
                other.stopped()
                run = s.run
                def drift(arguments):
                    result = run(arguments)
                    if arguments == ["udevadm", "settle", "--timeout=10"]:
                        if field == "target-mtd": s.put("/sys/class/ubi/ubi1/mtd_num", "7\n")
                        if field == "target-dev": s.put("/sys/class/ubi/ubi1/dev", "250:999\n")
                        if field == "owner": s.process_record(os.getppid(), 999)
                        if field == "source-env": s.env["unknown-drift"] = "foreign change during wait"
                        if field == "source-payload":
                            with s.path("/dev/ubi0_1").open("r+b") as handle: handle.write(b"drift")
                    return result
                with self.subTest(field=field), patch.object(s, "run", side_effect=drift), self.assertRaises(m.Refusal):
                    m.provision(s, "/package/MANIFEST.json", before)
                self.assertFalse(any(c[0] in ("ubidetach", "ubiformat", "ubimkvol", "fw_setenv") for c in s.calls))
                self.assertEqual(s.env["firmware"], "1")
                self.assertNotIn("upgrade_stage", s.env)
            finally:
                other.doCleanups()

    def test_persistent_nonudev_borrower_still_refuses_after_successful_drain(self):
        s = self.relocated_empty_target()
        before = s.raw()
        self.stopped()
        run = s.run
        waits, detaches = [], []
        def busy(arguments):
            if arguments == ["udevadm", "settle", "--timeout=10"]: waits.append(arguments)
            if arguments[0] == "ubidetach":
                detaches.append(arguments)
                return subprocess.CompletedProcess(arguments, 255, "", "error16: Device or resource busy")
            return run(arguments)
        with patch.object(s, "run", side_effect=busy), self.assertRaisesRegex(m.Refusal, "detach failed: rc=255.*Device or resource busy"):
            m.provision(s, "/package/MANIFEST.json", before)
        self.assertEqual(len(waits), 1)
        self.assertEqual(len(detaches), 2)  # Original strict detach and pre-existing finally cleanup only.
        self.assertFalse(any(c[0] in ("ubiformat", "ubimkvol", "fw_setenv") for c in s.calls))
        self.assertEqual(s.raw(), before)
        self.assertTrue(s.path("/sys/class/ubi/ubi1").exists())

    def test_expired_attestation_never_formats(self):
        s = self.system
        self.stopped()
        s.clock += m.ATTESTATION_TTL + 1
        with self.assertRaises(m.Refusal): m.provision(s, "/package/MANIFEST.json", s.raw())
        self.assertFalse(any(call[0] == "ubiformat" for call in s.calls))

    def test_failed_safeoff_admission_never_formats(self):
        s = self.system
        self.stopped()
        s.fault = "safeoff"
        with self.assertRaisesRegex(m.Refusal, "SafeOff update admission refused"):
            m.provision(s, "/package/MANIFEST.json", s.raw())
        self.assertFalse(any(call[0] in (m.FPGA_HELPER, "ubiformat") for call in s.calls))

    def test_blank_inactive_fpga_is_repaired_only_under_signed_inactive_intent(self):
        s = self.system
        s.fabric = {2: "f" * 64}
        self.stopped()
        m.provision(s, "/package/MANIFEST.json", s.raw())
        calls = [call for call in s.calls if call[0] == m.FPGA_HELPER]
        self.assertEqual(calls, [[m.FPGA_HELPER, "stock95-install", "fpga2", "/package/system.bit.gz"]])
        self.assertEqual(s.fpga_hash(1), m.FPGA_SHA256)

    def test_corrupt_active_fpga_or_foreign_artifact_refuses_before_health_authority(self):
        s = self.system
        s.fabric = {1: "f" * 64}
        with self.assertRaisesRegex(m.Refusal, "active FPGA"):
            m.attest(s, "/package/MANIFEST.json", s.raw())
        self.assertFalse(s.exists(m.HEALTH_PATH))
        s.fabric = {}
        s.put("/package/system.bit.gz", "foreign gzip")
        with self.assertRaisesRegex(m.Refusal, "artifact differs"):
            m.attest(s, "/package/MANIFEST.json", s.raw())

    def test_wrong_root_or_data_mount_and_duplicate_running_slot_refuse(self):
        s = self.system
        original = s.text("/proc/self/mounts")
        for changed in (original.replace("ubi0:rootfs_data", "ubi1:rootfs_data"),
                        original.replace("ubifs rw", "ubifs ro")):
            s.put("/proc/self/mounts", changed)
            with self.assertRaises(m.Refusal): m.observe_source(s, s.raw())
        s.put("/proc/self/mounts", original)
        s.put("/proc/cmdline", "ubi.mtd=7 ubi.mtd=8\n")
        with self.assertRaises(m.Refusal): m.observe_source(s, s.raw())

    def test_completed_target_is_reused_without_new_format(self):
        s = self.system
        self.stopped(); s.formatted = True
        s.attach(1, 8)
        for index, (name, size) in enumerate((("kernel", m.KERNEL_BYTES), ("rootfs", m.ROOTFS_BYTES), ("rootfs_data", 1048576))):
            s.make_volume(1, index, name, size)
        # Ordinary backing volume metadata survives detach in real UBI; this
        # adapter's attach callback republishes that known complete map.
        original = s.attach
        def complete(number, target):
            original(number, target)
            for index, (name, size) in enumerate((("kernel", m.KERNEL_BYTES), ("rootfs", m.ROOTFS_BYTES), ("rootfs_data", 1048576))):
                s.make_volume(number, index, name, size)
        s.attach = complete
        for path in s.path("/sys/class/ubi").glob("ubi1*"): shutil.rmtree(path)
        m.provision(s, "/package/MANIFEST.json", s.raw())
        self.assertFalse(any(call[0] == "ubiformat" for call in s.calls))

    def test_prepare_survives_env_commit_before_witness_and_never_accepts_rollback(self):
        s = self.system
        s.env.update(first_boot="yes", upgrade_stage="1")
        s.save_env_pair()
        first = s.health()
        s.clock += 25
        m.prepare_commit(s, s.raw(), first)
        s.env.pop("first_boot"); s.env.pop("upgrade_stage")
        s.save_env_pair()
        # A restarted S99 sees retained pre-store custody and exact desired
        # current snapshot, then independently obtains fresh positive health.
        again = s.health(); s.clock += 25
        m.finalize_commit(s, s.raw(), again)
        self.assertEqual(m.json_bytes(s.read(m.HEALTH_PATH))["phase"], "healthy-committed")
        s.env["firmware"] = "2"
        s.save_env_pair()
        with self.assertRaises(m.Refusal): m.finalize_commit(s, s.raw())

    def test_borrowed_attachment_never_formats(self):
        s = self.system
        self.stopped()
        s.attach(1, 8)
        with self.assertRaises(m.Refusal): m.provision(s, "/package/MANIFEST.json", s.raw())
        self.assertFalse(any(call[0] in ("ubiformat", "ubidetach") for call in s.calls))

    def test_owned_detach_failure_keeps_bounded_tool_diagnostics_and_source_environment(self):
        s = self.system
        # Already-relocated source isolates detach diagnostics from the
        # intentionally separate first-OTA rescue-pointer migration.
        s.env[m.RECOVERY_KEY] = m.RECOVERY_PARTITION
        s.env[m.RECOVERY_LOCATION_KEY] = "recovery-v1"
        s.nand[6] = b"R" * m.RECOVERY_BYTES
        s.save_env_pair()
        before = s.raw()
        source = m.observe_source(s, before)
        self.stopped()
        s.formatted = True  # The owned attachment exposes an empty UBI map.
        original = s.run
        def failed_detach(arguments):
            if arguments[0] == "ubidetach":
                s.calls.append(arguments)
                return subprocess.CompletedProcess(arguments, 1, "partial\n" + "O" * 4096,
                    "UBI detach failed: Device or resource busy\x1b[31m\n" + "E" * 4096)
            return original(arguments)
        with patch.object(s, "run", side_effect=failed_detach), self.assertRaises(m.Refusal) as caught:
            m.provision(s, "/package/MANIFEST.json", before)
        message = str(caught.exception)
        self.assertIn("owned attachment detach failed: rc=1", message)
        self.assertIn("Device or resource busy", message)
        self.assertIn("stdout=partial?", message)
        self.assertNotIn("\x1b", message)
        self.assertNotIn("\n", message)
        self.assertLess(len(message), 600)
        self.assertEqual(s.raw(), before)
        self.assertEqual(m.observe_source(s, s.raw()), source)
        self.assertFalse(any(call[0] in ("fw_setenv", "ubiformat", "ubiupdatevol") for call in s.calls))

    def test_each_provisioning_failure_keeps_active_bytes_selector_and_intent(self):
        for fault in ("format", "late-attach", "low-space", "volume-0", "volume-1", "volume-2", "detach"):
            with self.subTest(fault=fault):
                other = type(self)("test_actual_initializer_formats_only_inactive_and_creates_explicit_plan")
                other.setUp()
                try:
                    s = other.system
                    s.env[m.RECOVERY_KEY] = m.RECOVERY_PARTITION
                    s.env[m.RECOVERY_LOCATION_KEY] = "recovery-v1"
                    s.nand[6] = b"R" * m.RECOVERY_BYTES
                    s.save_env_pair()
                    before = m.observe_source(s, s.raw())
                    other.stopped(); s.fault = fault
                    with self.assertRaises(m.Refusal): m.provision(s, "/package/MANIFEST.json", s.raw())
                    self.assertEqual(m.observe_source(s, s.raw()), before)
                    self.assertTrue(s.exists(m.INTENT_PATH))
                    self.assertFalse(any(call[0] == "fw_setenv" for call in s.calls))
                finally:
                    other.doCleanups()

    def test_oversized_stock95_payloads_refuse_admission(self):
        s = self.system
        for name, size in (("kernel", 8 * 1024 * 1024 + 1), ("rootfs", 20 * 1024 * 1024 + 1)):
            changed = {"payloads": dict(s.manifest["payloads"],
                                        **{name: dict(s.manifest["payloads"][name], size=size)})}
            with self.subTest(name=name), self.assertRaises(m.Refusal):
                m.storage_contract(s.manifest | changed)

    def test_interrupted_format_retries_only_under_matching_package(self):
        other = type(self)("test_actual_initializer_formats_only_inactive_and_creates_explicit_plan")
        other.setUp()
        nonces = iter(("b" * 64, "c" * 64))  # the first stopped() below used "a"*64
        try:
            s = other.system
            other.stopped(); s.fault = "format"
            with self.assertRaises(m.Refusal): m.provision(s, "/package/MANIFEST.json", s.raw())
            intent = m.json_bytes(s.read(m.INTENT_PATH, private=True))
            self.assertEqual(intent["phase"], "format-pending")

            def restart_daemon():
                # The failed attempt ended with the daemon stopped; a retry
                # happens after it is back up (fresh supervised instance and
                # a fresh host-generated attestation nonce).
                s.process_record(1337, 99)
                s.put(m.SESSION_PATH, f"schema=1\nstate=unresolved\nboot_id={BOOT}\nsession_token={BOOT}.100\n", private=True)
                s.put(m.CHILD_PATH, f"1337 99 {BOOT}.100 {BOOT}\n", private=True)

            # A different package may not adopt the interrupted initialization.
            s.manifest["payloads"]["rootfs"] = {"size": 1234567, "sha256": m.sha(b"different")}
            s.save_manifest()
            restart_daemon()
            m.attest(s, "/package/MANIFEST.json", s.raw(), next(nonces))
            m.prestop(s, "/package/MANIFEST.json", s.raw())
            s.path("/proc/1337/stat").unlink()
            s.path(m.SESSION_PATH).unlink()
            with self.assertRaises(m.Refusal) as refused:
                m.provision(s, "/package/MANIFEST.json", s.raw())
            self.assertIn("another package/source", str(refused.exception))
            # The exact same package resumes from the retained matching intent.
            s.manifest["payloads"]["rootfs"] = {"size": 17747968, "sha256": m.sha(b"\0" * 17747968)}
            s.save_manifest()
            restart_daemon()
            m.attest(s, "/package/MANIFEST.json", s.raw(), next(nonces))
            m.prestop(s, "/package/MANIFEST.json", s.raw())
            s.path("/proc/1337/stat").unlink()
            s.path(m.SESSION_PATH).unlink()
            s.fault = ""
            m.provision(s, "/package/MANIFEST.json", s.raw())
            self.assertEqual(m.json_bytes(s.read(m.INTENT_PATH, private=True))["phase"], "initialized")
        finally:
            other.doCleanups()

    def test_foreign_volume_map_on_target_refuses_format(self):
        other = type(self)("test_actual_initializer_formats_only_inactive_and_creates_explicit_plan")
        other.setUp()
        try:
            s = other.system
            # An inactive bank already formatted by a foreign tool: its media
            # carries volumes that appear when THIS invocation attaches. The
            # observed map is not the explicit stock95 plan, so it can never
            # authorize reformatting.
            plain_attach = s.attach

            def foreign_attach(number, target):
                plain_attach(number, target)
                if number == 1:
                    s.make_volume(1, 0, "vendor-kernel", 8 * 1024 * 1024)
                    s.make_volume(1, 1, "vendor-rootfs", 20 * 1024 * 1024)

            s.attach = foreign_attach
            s.formatted = True
            other.stopped()
            with self.assertRaises(m.Refusal) as refused:
                m.provision(s, "/package/MANIFEST.json", s.raw())
            self.assertIn("foreign volume map cannot authorize formatting", str(refused.exception))
            self.assertFalse(any(call[0] == "ubiformat" for call in s.calls))
        finally:
            other.doCleanups()


class ProvisionShellCustodyTests(unittest.TestCase):
    """Execute the production child invocation under dash and BusyBox ash."""

    def fixture(self, root, hold=False):
        writer = (SCRIPTS.parent / "br2_external_dcentos/board/zynq/rootfs-overlay/usr/sbin/sysupgrade").read_text()
        start = writer.index("# Explicit signed stock95 initialization")
        block = writer[start:writer.index("# --- Step 1:", start)]
        start = writer.index("cleanup_package() {")
        cleanup = writer[start:writer.index("\n}\n", start) + 3]
        helper = root / "child.py"
        helper.write_text('''import importlib.util, os, pathlib, sys, time
root = pathlib.Path(os.environ["CASE_ROOT"])
spec = importlib.util.spec_from_file_location("production_stock95", os.environ["REAL_HELPER_FILE"])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
module.LOCK_PATH = str(root / "lock")  # Explicit test-only private receipt path.
owner = module.assert_update_owner(module.System())  # Real PPID/start/boot/inode admission.
assert owner["pid"] == os.getppid()
if os.environ.get("HOLD_CHILD") == "1":
    (root / "ready").write_text(str(os.getpid()))
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        time.sleep(.01)
sys.stdout.write(sys.stdin.read())
sys.exit(int(os.environ.get("CHILD_RC", "0")))
''')
        lock_helper = SCRIPTS.parent / "br2_external_dcentos/board/zynq/rootfs-overlay/usr/libexec/dcentos/sysupgrade-transaction-lock.sh"
        script = '''set -u
. "$LOCK_HELPER"
dcent_sysupgrade_lock_acquire "$CASE_ROOT/lock" /proc /proc/sys/kernel/random/boot_id || exit 90
dcent_sysupgrade_workspace_require_absent() { [ ! -e "$1" ]; }
dcent_sysupgrade_workspace_cleanup() { return 0; }
dcent_sysupgrade_input_close() { return 0; }
MINER_STOP_REQUESTED=1
STOCK95_PROVISION_INFLIGHT=0
PROC_MOUNTS_PATH=/proc/mounts
PACKAGE_STORAGE_PROFILE=am1-s9-stock95-v1
S9_STOCK95_HELPER=$CASE_ROOT/child.py
STOCK95_ENV_TEMP=$CASE_ROOT/env.txt
PACKAGE_MANIFEST=$CASE_ROOT/manifest
_PREWRITE_ENV_SNAPSHOT='firmware=1
operator_unknown=retain exactly'
''' + cleanup + "\ntrap cleanup_package EXIT\n" + block + '\nprintf "SNAPSHOT:%s\\n" "$_PREWRITE_ENV_SNAPSHOT"\n'
        env = os.environ | {"CASE_ROOT": str(root), "LOCK_HELPER": str(lock_helper), "HOLD_CHILD": str(int(hold)),
                            "REAL_HELPER_FILE": str(SCRIPTS / "lib/sysupgrade_s9_stock95.py")}
        return script, env, lock_helper

    def shells(self):
        shells = [["/bin/sh"]]
        if shutil.which("busybox"):
            shells.append([shutil.which("busybox"), "ash"])
        return shells

    def test_direct_parent_and_settled_or_indeterminate_child_outcomes(self):
        for shell in self.shells():
            for code in (0, 1, 3, 143):
                with self.subTest(shell=shell, child_code=code), tempfile.TemporaryDirectory() as name:
                    root = Path(name)
                    script, env, _ = self.fixture(root)
                    result = subprocess.run(shell + ["-c", script], env=env | {"CHILD_RC": str(code)},
                                            capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, int(code != 0), result.stderr)
                    if code == 0:
                        self.assertIn("SNAPSHOT:firmware=1\noperator_unknown=retain exactly", result.stdout)
                        self.assertFalse((root / "lock").exists())
                        self.assertNotIn("Recovery:", result.stderr)
                    elif code == 1:
                        self.assertFalse((root / "lock").exists())
                        self.assertIn("supervised reboot", result.stderr)
                    else:
                        self.assertIn("phase=env-commit-armed", (root / "lock/owner").read_text())
                        self.assertIn("DO NOT power-cycle", result.stderr)
                        self.assertNotIn("use a supervised reboot", result.stderr)

    def test_killed_parent_cannot_let_a_second_writer_reclaim_live_child_custody(self):
        for shell in self.shells():
            with self.subTest(shell=shell), tempfile.TemporaryDirectory() as name:
                root = Path(name)
                script, env, lock_helper = self.fixture(root, hold=True)
                child_pid = None
                with (root / "output").open("w") as output:
                    parent = subprocess.Popen(shell + ["-c", script], env=env, stdout=output, stderr=output)
                    try:
                        deadline = time.monotonic() + 5
                        while not (root / "ready").exists() and parent.poll() is None and time.monotonic() < deadline:
                            time.sleep(.01)
                        self.assertTrue((root / "ready").exists(), (root / "output").read_text())
                        child_pid = int((root / "ready").read_text())
                        parent.kill()
                        parent.wait(timeout=5)
                        os.kill(child_pid, 0)  # The orphan child is still live now.
                        before = (root / "lock/owner").read_bytes()
                        second = subprocess.run(["/bin/sh", "-c", '. "$LOCK_HELPER"; dcent_sysupgrade_lock_acquire "$CASE_ROOT/lock" /proc /proc/sys/kernel/random/boot_id'],
                                                env=env, capture_output=True, text=True, timeout=5)
                        self.assertNotEqual(second.returncode, 0)
                        self.assertEqual((root / "lock/owner").read_bytes(), before)
                        self.assertIn(b"phase=env-commit-armed", before)
                    finally:
                        if parent.poll() is None:
                            parent.kill()
                            parent.wait(timeout=5)
                        if child_pid is not None:
                            try: os.kill(child_pid, signal.SIGTERM)
                            except ProcessLookupError: pass


class RealNodeAdmissionTests(unittest.TestCase):
    def node(self, mode, uid=0, gid=0, kind=stat.S_IFBLK, dev="253:0", character=False,
             name="ubiblock0_1"):
        info = SimpleNamespace(st_mode=kind | mode, st_uid=uid, st_gid=gid, st_rdev=os.makedev(253, 0))
        with patch.object(Path, "lstat", return_value=info):
            m.System().node(name, dev, character=character)

    def test_source_emitted_root_owned_0660_block_is_admitted(self):
        early = SCRIPTS.parent / "br2_external_dcentos/board/zynq/rootfs-overlay/etc/dcentos-early-init.sh"
        source = early.read_text()
        # This source law is deliberately separate from Adapter.node: that
        # device-type stub masked the real production0660 incompatibility.
        start = source.index("# UBI block devices")
        block = source[start:source.index("done", start)]
        self.assertIn('for blk in /sys/class/block/ubiblock*', block)
        self.assertIn('mknod -m 660 "/dev/$name" b "$major" "$minor"', block)
        for mode in (0o600, 0o640, 0o660):
            for gid in (0, 6):
                self.node(mode, gid=gid)

    def test_disk_group_is_limited_to_the_exact_qualified_root_block(self):
        for name in ("ubiblock0_0", "ubiblock1_1", "loop0", "mtdblock7"):
            for gid in (0, 6):
                with self.subTest(name=name, gid=gid), self.assertRaises(m.Refusal):
                    self.node(0o660, name=name, gid=gid)
        for mode in (0o600, 0o640, 0o660):
            with self.subTest(character_mode=mode), self.assertRaises(m.Refusal):
                self.node(mode, gid=6, kind=stat.S_IFCHR, character=True, name="mtd7")

    def test_disk6_node_still_requires_actual_readonly_root_mount_and_device_identity(self):
        with tempfile.TemporaryDirectory() as temporary:
            system = Adapter(Path(temporary))
            block = system.path("/dev/ubiblock0_1")
            real_lstat = Path.lstat
            root_dev = system.path("/").stat().st_dev
            device = SimpleNamespace(st_mode=stat.S_IFBLK | 0o660, st_uid=0, st_gid=6, st_rdev=root_dev)
            def metadata(path, *args, **kwargs):
                return device if path == block else real_lstat(path, *args, **kwargs)
            system.node = lambda name, dev, character=True: m.System.node(system, name, dev, character)
            with patch.object(Path, "lstat", autospec=True, side_effect=metadata):
                m.System.mount_identity(system)
                original = system.text("/proc/self/mountinfo")
                system.put("/proc/self/mountinfo", original.replace(" / / ro - squashfs", " / / rw - squashfs"))
                with self.assertRaisesRegex(m.Refusal, "readonly squashfs"):
                    m.System.mount_identity(system)
                system.put("/proc/self/mountinfo", original)
                device.st_rdev = os.makedev(os.major(root_dev), os.minor(root_dev) + 1)
                with self.assertRaisesRegex(m.Refusal, "node/sysfs dev mismatch"):
                    m.System.mount_identity(system)

    def test_node_identity_and_private_character_permissions_stay_required(self):
        for attributes in ({"mode": 0o666}, {"mode": 0o664}, {"mode": 0o660, "uid": 1000},
                           {"mode": 0o660, "gid": 1000}, {"mode": 0o660, "kind": stat.S_IFCHR},
                           {"mode": 0o660, "dev": "253:1"},
                           {"mode": 0o660, "kind": stat.S_IFCHR, "character": True}):
            with self.subTest(attributes=attributes), self.assertRaises(m.Refusal): self.node(**attributes)
        self.node(0o600, kind=stat.S_IFCHR, character=True)


class RealLoopbackHealthTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="stock95-loopback-")
        self.addCleanup(self.temporary.cleanup)
        self.system = Adapter(Path(self.temporary.name))

    def server(self, response, code=200, location=None):
        hits = []
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.path)
                self.send_response(code)
                if location: self.send_header("Location", location)
                self.end_headers()
                self.wfile.write(response)
            def log_message(self, *args): pass
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_port}/api/system/health", hits

    def test_real_loopback_ignores_ambient_proxy_and_contacts_origin(self):
        body = b'{"daemon":{"uptime_s":100,"pid":1337}}'
        origin, origin_hits = self.server(body)
        proxy, proxy_hits = self.server(b'fake proxy positive')
        with patch.object(m, "HEALTH_URL", origin), patch.dict(os.environ, {
            "http_proxy": proxy, "HTTP_PROXY": proxy, "no_proxy": "", "NO_PROXY": "",
        }):
            sample = m.System.health(self.system)
        self.assertEqual(sample["pid"], 1337)
        self.assertEqual(origin_hits, ["/api/system/health"])
        self.assertEqual(proxy_hits, [])

    def test_redirect_cannot_supply_remote_positive_health(self):
        destination, destination_hits = self.server(b'{"daemon":{"uptime_s":100,"pid":1337}}')
        origin, origin_hits = self.server(b"redirect", code=302, location=destination)
        with patch.object(m, "HEALTH_URL", origin), self.assertRaises(m.urllib.error.HTTPError) as caught:
            m.System.health(self.system)
        caught.exception.close()
        self.assertEqual(origin_hits, ["/api/system/health"])
        self.assertEqual(destination_hits, [])


if __name__ == "__main__":
    unittest.main()

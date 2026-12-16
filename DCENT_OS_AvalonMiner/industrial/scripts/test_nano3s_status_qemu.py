# SPDX-License-Identifier: GPL-3.0-only
"""Exercise the compiled RISC-V diagnostic program against a loopback miner fixture."""

import json
import os
import shutil
import socketserver
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

SOURCE = (
    Path(__file__).resolve().parents[1] / "meta-dcent-nano3s/recipes-support/dcent-nano3s-status"
    / "files/dcent-nano3s-status.c"
)
COMPILER = os.environ.get("DCENT_NANO3S_RISCV_CC", "riscv64-linux-gnu-gcc")
ROOTFS = os.environ.get("DCENT_NANO3S_ROOTFS")


class MinerFixture(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(2)
        data = b""
        while b"}" not in data and len(data) < 64:
            chunk = self.request.recv(64 - len(data))
            if not chunk:
                return
            data += chunk
        self.server.commands.append(json.loads(data)["command"])
        body = self.server.reply
        self.request.sendall(body[:4])
        self.request.sendall(body[4:])


@unittest.skipUnless(
    shutil.which("qemu-riscv64") and (ROOTFS or shutil.which(COMPILER)),
    "qemu-riscv64 and a target rootfs or RISC-V compiler required",
)
class Nano3sStatusQemuTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = socketserver.TCPServer(("127.0.0.1", 4028 if ROOTFS else 0), MinerFixture)
        cls.addClassCleanup(cls.server.server_close)
        cls.server.commands = []
        if ROOTFS:
            rootfs = Path(ROOTFS).resolve(strict=True)
            binary = rootfs / "usr/bin/dcent-nano3s-status"
            cls.command = ["qemu-riscv64", "-cpu", "thead-c906", "-L", rootfs, binary]
        else:
            tmp = tempfile.TemporaryDirectory()
            cls.addClassCleanup(tmp.cleanup)
            binary = Path(tmp.name) / "dcent-nano3s-status"
            subprocess.run([
                COMPILER, "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", "-static",
                f"-DMINER_PORT={cls.server.server_address[1]}", SOURCE, "-o", binary,
            ], check=True, timeout=30)
            cls.command = ["qemu-riscv64", binary]
        thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        thread.start()
        cls.addClassCleanup(cls.server.shutdown)

    def run_status(self, *args):
        self.server.commands.clear()
        return subprocess.run(
            [*self.command, *args], capture_output=True, timeout=12, check=False,
        )

    def test_all_read_only_operations(self):
        for verb in ("summary", "version", "estats", "pools"):
            with self.subTest(verb=verb):
                self.server.reply = b'{"STATUS":[{"STATUS":"S"}]}\x00'
                args = () if verb == "summary" else (verb,)
                result = self.run_status(*args)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.server.commands, [verb])
                self.assertEqual(result.stdout, self.server.reply[:-1] + b"\n")

    def test_truncated_response_fails(self):
        self.server.reply = b'{"STATUS":[]}'
        result = self.run_status("version")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.server.commands, ["version"])
        self.assertEqual(result.stdout, b"")

    def test_write_verbs_are_rejected_before_contact(self):
        result = self.run_status("ascset")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.server.commands, [])


if __name__ == "__main__":
    unittest.main()

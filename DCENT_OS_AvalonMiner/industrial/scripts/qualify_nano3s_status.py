# SPDX-License-Identifier: GPL-3.0-only
"""Exercise the installed RV64 diagnostic and its original assertions over modeled Unix IPC."""
import importlib.util
import os
from pathlib import Path
import shutil
import socketserver
import subprocess
import tempfile
import threading
from unittest.mock import patch

import build_nano3s_sdk as builder
from qualify_nano3s_ota import LAB, SCRIPTS, emit_report

ROOTFS = (LAB / "sdk/build/yocto/xuantie-build/xuantie/tmp-glibc/work/k230_nano3s-oe-linux"
          / "nano3s-image-full/1.0-r0/rootfs")
QEMU = shutil.which("qemu-riscv64", path=os.defpath)
if not QEMU or not (ROOTFS / "usr/bin/dcent-nano3s-status").is_file():
    raise RuntimeError("the retained RV64 installed diagnostic and qemu-riscv64 are required")
path = SCRIPTS / "test_nano3s_status_qemu.py"
spec = importlib.util.spec_from_file_location("b8_installed_status", path)
original = importlib.util.module_from_spec(spec)
# Supply the exact fixture at collection, before the original unittest skip condition.
with patch.object(os.environ, "get", {"DCENT_NANO3S_ROOTFS": str(ROOTFS), "PATH": os.defpath}.get):
    spec.loader.exec_module(original)


class UnixNano3sStatusTests(original.Nano3sStatusQemuTests):
    @classmethod
    def setUpClass(cls):
        # The broker's per-job TMPDIR can exceed sockaddr_un.sun_path.
        work = tempfile.TemporaryDirectory(dir="/tmp", prefix="b8s-")
        cls.addClassCleanup(work.cleanup)
        workdir = Path(work.name)
        sock = workdir / "status.sock"
        cls.server = socketserver.UnixStreamServer(str(sock), original.MinerFixture)
        cls.addClassCleanup(cls.server.server_close)
        cls.server.commands = []
        thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        thread.start()
        cls.addClassCleanup(cls.server.shutdown)
        cc = LAB / "sdk/build/yocto/riscv-toolchain-gcc/bin/riscv64-linux-gcc"
        cls.shim, cls.guard = workdir / "status-transport.so", workdir / "qemu-unix-only"
        subprocess.run([cc, "-std=gnu11", "-O2", "-Wall", "-Werror", "-shared", "-fPIC",
                        f'-DB8_FIXTURE_SOCKET="{sock}"', SCRIPTS / "fixtures/nano3s_status_unix.c",
                        "-o", cls.shim], check=True)
        subprocess.run(["cc", "-std=gnu11", "-O2", "-Wall", "-Werror", "-UNDEBUG",
                        SCRIPTS / "fixtures/nano3s_status_seccomp.c", "-o", cls.guard], check=True)
        cls.binary = ROOTFS / "usr/bin/dcent-nano3s-status"
        cls.command = [cls.guard, QEMU, "-cpu", "thead-c906", "-L", ROOTFS, "-E",
                       f"LD_PRELOAD={cls.shim}", cls.binary]
        cls.results = []

    def run_status(self, *args):
        self.server.commands.clear()
        result = subprocess.run([*self.command, *args], capture_output=True, check=False, timeout=12,
                                env={"PATH": os.defpath, "LANG": "C"})
        verb = args[0] if args else "summary"
        sockets = result.stderr.count(b"B8 Unix socket\n")
        connections = result.stderr.count(b"B8 Unix connect\n")
        assert sockets == connections == int(verb != "ascset")
        self.results.append({"verb": verb, "unix_sockets": sockets, "unix_connections": connections,
                             "exit": result.returncode})
        return result

    @classmethod
    def tearDownClass(cls):
        assert len(cls.results) == 6
        emit_report("installed-status", {
            "binary": str(cls.binary), "binary_sha256": builder.sha256_file(cls.binary),
            "emulator": QEMU, "qemu_sha256": builder.sha256_file(Path(QEMU)),
            "transport_source_sha256": builder.sha256_file(SCRIPTS / "fixtures/nano3s_status_unix.c"),
            "guard_source_sha256": builder.sha256_file(SCRIPTS / "fixtures/nano3s_status_seccomp.c"),
            "original_test_sha256": builder.sha256_file(path), "status_runs": cls.results,
            "host_guard": "seccomp kills any non-UNIX socket or socketpair syscall from QEMU",
            "scope": "retained installed RV64 userspace; original read/refusal assertions; modeled transport",
        })

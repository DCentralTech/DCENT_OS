"""Linux-only real ptrace/process cases over private ordinary files.

Filesystem classification is explicit here: no NAND or kernel-power-loss
acceptance is inferred from these ordinary-file process tests.
"""
import ctypes
import os
from pathlib import Path
import shlex
import sys
import tempfile
import unittest

from nandsim_snapshot import SnapshotError
from trace_boundaries import trace, syscall_role, ioctl_mutates, handle_syscall_exit, _new_task


class TraceTests(unittest.TestCase):
    def setUp(self):
        if os.name != "posix" or os.uname().machine != "x86_64":
            raise RuntimeError("this process suite requires its declared Linux x86-64 runner")
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.events = []

    def classifier(self, pid, regs):
        def role(path):
            return "modeled-file:" + Path(path).name if str(path).startswith(str(self.root) + "/") else None
        def fd(pid, descriptor):
            try:
                return role(os.readlink(f"/proc/{pid}/fd/{descriptor}"))
            except FileNotFoundError:
                return None
        def path(pid, value, directory=-100):
            if not value.startswith("/"):
                value = os.readlink(f"/proc/{pid}/cwd" if directory == -100 else f"/proc/{pid}/fd/{directory}") + "/" + value
            return role(value)
        return syscall_role(pid, regs, fd_classifier=fd, path_classifier=path)

    def test_actual_shell_and_forked_utility_writes_are_both_observed(self):
        source, destination, state = self.root / "source", self.root / "copy", self.root / "state"
        source.write_bytes(b"real process fixture\n" * 5000)
        command = f"cp {shlex.quote(str(source))} {shlex.quote(str(destination))}; printf done > {shlex.quote(str(state))}"
        trace(["/bin/sh", "-c", command], self.events.append, classifier=self.classifier)
        self.assertEqual(source.read_bytes(), destination.read_bytes())
        self.assertEqual(state.read_bytes(), b"done")
        self.assertTrue(any(row["operation"] == "cp:completed" and row["writes"] > 0 for row in self.events), self.events)
        self.assertTrue(any(row["operation"].startswith("shell:") for row in self.events), self.events)

    def test_failed_real_child_cannot_be_reported_as_a_successful_boundary_census(self):
        with self.assertRaisesRegex(SnapshotError, "transaction failed"):
            trace(["/bin/sh", "-c", "exit 17"], self.events.append, classifier=self.classifier)

    def test_rename_from_volatile_source_observes_persistent_destination(self):
        with tempfile.TemporaryDirectory(dir=self.root.parent) as outside:
            source, destination = Path(outside) / "volatile", self.root / "installed"
            source.write_bytes(b"actual rename without a destination write syscall")
            trace(["/bin/mv", str(source), str(destination)], self.events.append, classifier=self.classifier)
            self.assertFalse(source.exists())
            self.assertEqual(destination.read_bytes(), b"actual rename without a destination write syscall")
            self.assertTrue(any(row["operation"] == "mv:completed" and
                                "modeled-file:installed" in row["roles"] for row in self.events), self.events)

    def test_unknown_persistent_writer_is_not_silently_omitted(self):
        output = self.root / "foreign"
        command = f"printf x | tee {shlex.quote(str(output))} >/dev/null"
        with self.assertRaisesRegex(SnapshotError, "unclassified persistent executable: tee"):
            trace(["/bin/sh", "-c", command], self.events.append, classifier=self.classifier)

    def test_actual_mtd_abi_read_queries_are_not_classified_by_argument_direction(self):
        self.assertFalse(ioctl_mutates(0x40084D0B))  # MEMGETBADBLOCK.
        self.assertFalse(ioctl_mutates(0xC0104D04))  # MEMREADOOB.
        self.assertTrue(ioctl_mutates(0x800C4D10))   # OTPLOCK despite _IOR.
        self.assertTrue(ioctl_mutates(0x40084D02))   # MEMERASE.
        self.assertTrue(ioctl_mutates(0x40304D18))   # MEMWRITE.
        with self.assertRaisesRegex(SnapshotError, "unclassified MTD"):
            ioctl_mutates(0x40084D7F)

    def test_successful_environment_ioctl_is_a_separate_cut_before_its_later_write(self):
        # This is explicitly a syscall-boundary fixture, not a NAND utility:
        # an interpreter alias performs a real AF_UNIX FIONBIO ioctl and a
        # later ordinary-file write. Only that ioctl's storage classification
        # is modeled; ptrace must stop it before it observes the next write.
        executable = self.root / "fw_setenv"
        executable.symlink_to(sys.executable)
        output = self.root / "environment-model"
        script = ("import fcntl, os, socket, struct; "
                  "a,b=socket.socketpair(); fcntl.ioctl(a, 0x5421, struct.pack('i', 1)); "
                  "fd=os.open(" + repr(str(output)) + ", os.O_WRONLY|os.O_CREAT, 0o600); "
                  "os.write(fd, b'complete'); os.close(fd)")

        def classify(pid, regs):
            if regs.orig_rax == 16 and regs.rsi == 0x5421:
                return "modeled-env:erase-ioctl"
            return self.classifier(pid, regs)

        trace([str(executable), "-c", script], self.events.append, classifier=classify)
        self.assertEqual(output.read_bytes(), b"complete")
        operations = [event["operation"] for event in self.events]
        self.assertIn("fw_setenv:syscall-16", operations)
        self.assertLess(operations.index("fw_setenv:syscall-16"), operations.index("fw_setenv:syscall-1"))

    def test_ubi_progress_is_observed_before_utility_completion(self):
        # Multi-write private-file fixture for ubiupdatevol: verify positive,
        # incomplete progress is observed strictly while the tracee is stopped
        # before the final write and before ubiupdatevol:completed.
        executable = self.root / "ubiupdatevol"
        executable.symlink_to(sys.executable)
        output = self.root / "ubi-volume-model"
        chunk = b"U" * 4096
        total_bytes = len(chunk) * 4
        script = (
            "import os; "
            f"fd = os.open({str(output)!r}, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); "
            f"chunk = b'U' * 4096; "
            "os.write(fd, b''); "
            "[os.write(fd, chunk) for _ in range(4)]; "
            "os.close(fd)"
        )
        observed_mid_sizes = []

        def on_event(event):
            self.events.append(event)
            if event["operation"] == "ubiupdatevol:interior-write":
                size_now = output.stat().st_size
                observed_mid_sizes.append((size_now, event["progress"]["bytes"], event["progress"]["complete"]))

        trace([str(executable), "-c", script], on_event, classifier=self.classifier)
        self.assertEqual(output.stat().st_size, total_bytes)
        operations = [e["operation"] for e in self.events]
        self.assertIn("ubiupdatevol:interior-write", operations)
        self.assertIn("ubiupdatevol:completed", operations)
        self.assertLess(operations.index("ubiupdatevol:interior-write"), operations.index("ubiupdatevol:completed"))
        # Must observe positive, strictly incomplete progress before utility exit.
        incomplete_obs = [
            (disk_sz, prog_bytes, complete)
            for disk_sz, prog_bytes, complete in observed_mid_sizes
            if 0 < disk_sz < total_bytes and 0 < prog_bytes < total_bytes and complete is False
        ]
        self.assertTrue(incomplete_obs, f"expected strictly incomplete interior UBI progress, saw {observed_mid_sizes}")

    def test_stock_erase_and_fsbl_have_distinct_interior_edges(self):
        # Private-file tracer fixtures distinguishing flash_erase eraseblock
        # progress from nandwrite FSBL page progress (rejecting progress banners
        # and utility exit).
        eraser = self.root / "flash_erase"
        eraser.symlink_to(sys.executable)
        erase_script = (
            "import fcntl, socket, struct, sys; "
            "sys.stdout.write('Erasing 128 Kibyte @ 0 -- 0 % complete\\n'); sys.stdout.flush(); "
            "a, b = socket.socketpair(); "
            "[fcntl.ioctl(a, 0x5421, struct.pack('i', 1)) for _ in range(4)]"
        )

        def erase_classify(pid, regs):
            if regs.orig_rax == 16 and regs.rsi == 0x5421:
                return "modeled-mtd:mtd0"
            return self.classifier(pid, regs)

        erase_events = []
        trace([str(eraser), "-c", erase_script], erase_events.append, classifier=erase_classify)
        erase_interiors = [e for e in erase_events if e["operation"] == "flash_erase:interior-erase"]
        self.assertTrue(erase_interiors, erase_events)
        self.assertTrue(any(
            0 < e["progress"]["eraseblocks"] < 4
            and e["progress"]["target"] == "modeled-mtd:mtd0"
            and e["progress"]["complete"] is False
            for e in erase_interiors
        ), erase_interiors)
        erase_ops = [e["operation"] for e in erase_events]
        self.assertLess(erase_ops.index("flash_erase:interior-erase"), erase_ops.index("flash_erase:completed"))

        writer = self.root / "nandwrite"
        writer.symlink_to(sys.executable)
        fsbl_out = self.root / "mtd0-fsbl-model"
        total_fsbl = 2048 * 4
        write_script = (
            "import os, sys; "
            "sys.stdout.write('Writing data to block 0 at offset 0x0\\n'); sys.stdout.flush(); "
            f"fd = os.open({str(fsbl_out)!r}, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); "
            "os.write(fd, b''); "
            "[os.write(fd, bytes([i + 1]) * 2048) for i in range(4)]; "
            "os.close(fd)"
        )
        fsbl_events = []
        fsbl_mid_sizes = []

        def on_fsbl(event):
            fsbl_events.append(event)
            if event["operation"] == "nandwrite:interior-write":
                fsbl_mid_sizes.append((fsbl_out.stat().st_size, event["progress"]))

        trace([str(writer), "-c", write_script], on_fsbl, classifier=self.classifier)
        self.assertEqual(fsbl_out.stat().st_size, total_fsbl)
        self.assertTrue(any(
            0 < sz < total_fsbl
            and 0 < prog["pages"] < 4
            and prog["complete"] is False
            and prog["target"] == "modeled-file:mtd0-fsbl-model"
            for sz, prog in fsbl_mid_sizes
        ), fsbl_mid_sizes)
        fsbl_ops = [e["operation"] for e in fsbl_events]
        self.assertLess(fsbl_ops.index("nandwrite:interior-write"), fsbl_ops.index("nandwrite:completed"))

    def test_interior_state_machine_distinguishes_ubi_erase_and_fsbl(self):
        # Pure deterministic verification of the interior checkpoint state machine
        # (runs identically even in containers where ptrace is restricted by seccomp).
        # 1. ubiupdatevol: zero-byte write produces no interior event; positive writes emit bounded interior events.
        ubi_events = []
        ubi_task = _new_task("ubiupdatevol")
        handle_syscall_exit(ubi_task, 1, 0, "device:ubi1_0", 0, 0, ubi_events.append)
        self.assertEqual(ubi_events, [])
        for _ in range(4):
            handle_syscall_exit(ubi_task, 1, 4096, "device:ubi1_0", 0, 0, ubi_events.append)
        self.assertEqual([e["operation"] for e in ubi_events], ["ubiupdatevol:interior-write"] * 3)
        self.assertEqual(ubi_events[0]["progress"], {
            "bytes": 4096, "offset": 0, "write_ops": 1, "target": "device:ubi1_0", "complete": False,
        })
        self.assertEqual(ubi_events[1]["progress"]["bytes"], 8192)
        self.assertEqual(ubi_events[1]["progress"]["offset"], 4096)

        # 2. flash_erase: write() progress banners NEVER trigger interior-erase; only ioctl (16) does!
        erase_events = []
        erase_task = _new_task("flash_erase")
        handle_syscall_exit(erase_task, 1, 64, None, 0, 0, erase_events.append)
        handle_syscall_exit(erase_task, 1, 64, "device:mtd0", 0, 0, erase_events.append)
        self.assertEqual(erase_events, [], "write() progress banners must never emit flash_erase:interior-erase")
        for _ in range(4):
            handle_syscall_exit(erase_task, 16, 0, "device:mtd0", 0x40084D02, 0, erase_events.append)
        self.assertEqual([e["operation"] for e in erase_events], ["flash_erase:interior-erase"] * 3)
        self.assertEqual(erase_events[0]["progress"], {
            "eraseblocks": 1, "offset": 0, "target": "device:mtd0", "complete": False,
        })
        self.assertEqual(erase_events[1]["progress"]["eraseblocks"], 2)
        self.assertEqual(erase_events[1]["progress"]["offset"], 131072)

        # 3. nandwrite: distinct page progress with offset and incomplete flag.
        nw_events = []
        nw_task = _new_task("nandwrite")
        handle_syscall_exit(nw_task, 1, 0, "device:mtd0", 0, 0, nw_events.append)
        self.assertEqual(nw_events, [])
        for i in range(4):
            handle_syscall_exit(nw_task, 18, 2048, "device:mtd0", 0, i * 2048, nw_events.append)
        self.assertEqual([e["operation"] for e in nw_events], ["nandwrite:interior-write"] * 3)
        self.assertEqual(nw_events[0]["progress"], {
            "bytes": 2048, "pages": 1, "offset": 0, "write_ops": 1, "target": "device:mtd0", "complete": False,
        })
        self.assertEqual(nw_events[1]["progress"]["pages"], 2)
        self.assertEqual(nw_events[1]["progress"]["offset"], 2048)


if __name__ == "__main__":
    unittest.main()

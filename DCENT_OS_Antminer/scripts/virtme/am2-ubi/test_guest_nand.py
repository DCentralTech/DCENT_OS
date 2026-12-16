"""Pure raw replay planning tests; character devices are never substituted."""
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest import mock

import guest_nand as guest
from nandsim_snapshot import SnapshotError


def records(values):
    allocation = bytearray(16384)
    pages = bytearray()
    for number, raw in sorted(values.items()):
        allocation[number//8] |= 1 << (number%8)
        pages.extend(raw)
    return allocation, bytes(pages)


class ReplayPlanTests(unittest.TestCase):
    def test_holes_partition_edges_oob_and_allocated_erased_page_survive(self):
        last = guest.PART_BLOCKS[0] * 64 - 1
        allocation, pages = records({0: guest.ERASED, 2: b"A"*2048+b"O"*64,
                                    last: b"B"*2112, last+1: b"C"*2112})
        self.assertEqual(list(guest.replay_runs(allocation, pages)), [
            (0, 0, guest.ERASED), (0, 4096, b"A"*2048+b"O"*64),
            (0, last*2048, b"B"*2112), (1, 0, b"C"*2112)])

    def test_contiguous_runs_are_bounded_to_one_eraseblock_of_raw_data(self):
        allocation, pages = records({n: bytes([n])*2112 for n in range(65)})
        runs = list(guest.replay_runs(allocation, pages))
        self.assertEqual([(row[0], row[1], len(row[2])) for row in runs],
                         [(0, 0, 64*2112), (0, 64*2048, 2112)])
        self.assertEqual(b"".join(row[2] for row in runs), pages)

    def test_readback_checks_unallocated_pages_and_oob_not_only_payload(self):
        allocation, pages = records({1: b"A"*2048+b"O"*64})
        def raw(device, blocks):
            for number in range(131072):
                yield pages if number == 1 else guest.ERASED
        with mock.patch.object(guest, "raw_pages", raw):
            observed = guest.compare_raw(((Path("pure-model"), 2048),), allocation, pages)
        self.assertEqual(len(observed), 64)
        for damaged_page, value in ((0, b"x"+guest.ERASED[1:]), (1, b"A"*2048+b"X"*64)):
            def damaged(device, blocks):
                for number, original in enumerate(raw(device, blocks)):
                    yield value if number == damaged_page else original
            with mock.patch.object(guest, "raw_pages", damaged):
                with self.assertRaisesRegex(SnapshotError, "NAND/OOB replay differs"):
                    guest.compare_raw(((Path("pure-model"), 2048),), allocation, pages)

    def test_host_context_refuses_before_any_device_open(self):
        with mock.patch.dict(guest.os.environ, {}, clear=True), mock.patch.object(guest.os, "open") as opened:
            with self.assertRaisesRegex(SnapshotError, "exact disposable"):
                guest.guard("a"*64)
            opened.assert_not_called()

    def test_guest_without_explicit_four_level_mapping_refuses_before_device_open(self):
        for command_line in ("quiet nopti", "quiet no5lvl", "quiet"):
            with self.subTest(command_line=command_line), \
                    mock.patch.object(guest.os, "name", "posix"), \
                    mock.patch.object(guest.os, "geteuid", return_value=0), \
                    mock.patch.object(guest.os, "uname", return_value=SimpleNamespace(release=guest.RELEASE)), \
                    mock.patch.dict(guest.os.environ, {"DCENT_DISPOSABLE_VIRTME": "am2-first-install-v1"}), \
                    mock.patch.object(Path, "read_text", return_value=command_line), \
                    mock.patch.object(guest.os, "open") as opened:
                with self.assertRaisesRegex(SnapshotError, "four-level"):
                    guest.guard("a" * 64)
                opened.assert_not_called()

    def test_guest_guard_binds_each_partition_label_to_its_index(self):
        import os
        import stat
        import tempfile

        def make_proc_mtd(part_blocks, swap=None, extra_row=False):
            lines = ["dev:    size   erasesize  name"]
            labels = [f'"NAND simulator partition {i}"' for i in range(len(part_blocks))]
            if swap is not None:
                a, b = swap
                labels[a], labels[b] = labels[b], labels[a]
            for i, blocks in enumerate(part_blocks):
                lines.append(f"mtd{i}: {blocks * guest.ERASE:08x} 00020000 {labels[i]}")
            if extra_row:
                lines.append(f'mtd{len(part_blocks)}: 00020000 00020000 "NAND simulator partition {len(part_blocks)}"')
            return "\n".join(lines) + "\n"

        def run_guard(route, part_blocks, *, proc_mtd_text, symlink_index=None, env_route=None):
            token = "a" * 64
            env_val = route if env_route is None else env_route

            def fake_read_text(path_obj, *args, **kwargs):
                p = str(path_obj)
                if p == "/proc/cmdline":
                    return "quiet nopti no5lvl"
                if p == "/sys/class/dmi/id/product_serial":
                    return "DCENT-NANDSIM-" + token
                if p.startswith("/sys/module/nandsim/parameters/"):
                    name = p.rsplit("/", 1)[-1]
                    return "" if name in ("cache_file", "weakblocks", "weakpages", "gravepages") else "0"
                if p == "/proc/mtd":
                    return proc_mtd_text
                if p.startswith("/sys/class/mtd/mtd"):
                    rest = p[len("/sys/class/mtd/mtd"):]
                    idx_str, field = rest.split("/", 1)
                    idx = int(idx_str)
                    if field == "size":
                        return str(part_blocks[idx] * guest.ERASE)
                    if field == "erasesize":
                        return str(guest.ERASE)
                    if field == "writesize":
                        return str(guest.PAGE)
                    if field == "oobsize":
                        return "64"
                    if field == "dev":
                        return f"90:{idx * 2}"
                raise AssertionError(f"unexpected Path.read_text({p})")

            def fake_lstat(path_obj):
                p = str(path_obj)
                if p.startswith("/dev/mtd"):
                    idx = int(p[len("/dev/mtd"):])
                    mode = stat.S_IFLNK | 0o777 if idx == symlink_index else stat.S_IFCHR | 0o600
                    return SimpleNamespace(st_mode=mode, st_rdev=os.makedev(90, idx * 2))
                raise AssertionError(f"unexpected lstat({p})")

            with mock.patch.object(guest.os, "name", "posix"), \
                    mock.patch.object(guest.os, "geteuid", return_value=0), \
                    mock.patch.object(guest.os, "uname", return_value=SimpleNamespace(release=guest.RELEASE)), \
                    mock.patch.dict(guest.os.environ, {"DCENT_DISPOSABLE_VIRTME": env_val}, clear=True), \
                    mock.patch.object(guest, "regular", return_value=b"mod"), \
                    mock.patch.object(guest, "sha", return_value=guest.MODULE_SHA), \
                    mock.patch.object(Path, "read_text", fake_read_text), \
                    mock.patch.object(Path, "lstat", fake_lstat), \
                    mock.patch.object(guest.os, "open") as opened:
                res = guest.guard(token, route=route)
                opened.assert_not_called()
                return res

        # 1. Valid AM2 10-partition and S9 stock3 3-partition inventories pass.
        am2 = run_guard("am2-first-install-v1", guest.PART_BLOCKS, proc_mtd_text=make_proc_mtd(guest.PART_BLOCKS))
        self.assertEqual(len(am2), 10)
        s9 = run_guard("s9-stock3-first-install-v1", guest.S9_STOCK3_PART_BLOCKS, proc_mtd_text=make_proc_mtd(guest.S9_STOCK3_PART_BLOCKS))
        self.assertEqual(len(s9), 3)

        # 2. Swapped simulator label strings (e.g. mtd2 <-> mtd3) MUST fail early!
        with self.assertRaisesRegex(SnapshotError, "inventory differs at mtd2"):
            run_guard("am2-first-install-v1", guest.PART_BLOCKS, proc_mtd_text=make_proc_mtd(guest.PART_BLOCKS, swap=(2, 3)))

        # 3. Extra physical partition row MUST fail!
        with self.assertRaisesRegex(SnapshotError, "exclusive 3-partition"):
            run_guard("s9-stock3-first-install-v1", guest.S9_STOCK3_PART_BLOCKS, proc_mtd_text=make_proc_mtd(guest.S9_STOCK3_PART_BLOCKS, extra_row=True))

        # 4. Symlinked /dev/mtdN node MUST fail!
        with self.assertRaisesRegex(SnapshotError, "character device"):
            run_guard("s9-stock3-first-install-v1", guest.S9_STOCK3_PART_BLOCKS, proc_mtd_text=make_proc_mtd(guest.S9_STOCK3_PART_BLOCKS), symlink_index=0)

        # 5. Wrong declared route / unknown route MUST fail!
        with self.assertRaisesRegex(SnapshotError, "exact disposable root guest"):
            run_guard("s9-stock3-first-install-v1", guest.S9_STOCK3_PART_BLOCKS, proc_mtd_text=make_proc_mtd(guest.S9_STOCK3_PART_BLOCKS), env_route="am2-first-install-v1")
        with self.assertRaisesRegex(SnapshotError, "unsupported simulated NAND route layout"):
            guest.guard("a" * 64, route="unknown-route-v99")


if __name__ == "__main__":
    unittest.main()

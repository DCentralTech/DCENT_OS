"""Compare private AM2 flash exports before an early install cut and after recovery.

Inputs come from the persistent runner. The result covers the named raw regions.
The runner must separately authenticate the source capture, capsule, rollback
operation, redundant boot selector and observed boot.
"""
from hashlib import sha256
from pathlib import Path

from dcent_toolbox.core.am2_first_install_executor import EXPECTED_PARTITIONS, validate_partition_map
from dcent_toolbox.core.am2_stock_recovery import PROC_MTD, SOURCE_STOCK_8PART
from dcent_toolbox.core.am2_stock_restore import WINDOWS
from ota_media import SnapshotError, allocated_pages, compare_cut, load_snapshot

CLASSIC = "braiins-dual-ubi-mtd7-mtd8"
PAGE = 2048


def compare_restore(before, stopped, cold, restored, *, source, layout, boundary,
                    active_slot, kernel_sha256, module_sha256):
    paths = [Path(path) for path in (before, stopped, cold, restored)]
    if len({path.resolve() for path in paths}) != 4:
        raise SnapshotError("distinct original, cut, reopen and restore observations required")
    if not isinstance(layout, bytes):
        raise SnapshotError("missing source partition capture")
    if source == SOURCE_STOCK_8PART:
        if layout != PROC_MTD or active_slot is not None or boundary not in (
                "stock8-mid-transition-erase", "stock8-mid-transition-program"):
            raise SnapshotError("stock8 source, transition window or cut differs")
        window, = [row for row in WINDOWS if row.name == "transition-kernel"]
        if window.source_part != 0:
            raise SnapshotError("unrecognized stock8 transition partition")
        writable = window.source_offset // PAGE, (window.source_offset + window.size) // PAGE
        # An isolated pre-stage2 window recovery can restore the exact source
        # medium. Later migrations have a different semantic restore contract.
        after_exempt = []
    elif source == CLASSIC:
        if type(active_slot) is not int or active_slot not in (1, 2) or boundary != "classic-mid-inactive-firmware":
            raise SnapshotError("classic slot or cut boundary differs")
        validate_partition_map(layout.decode("ascii"))
        extents, offset = {}, 0
        for name, size in EXPECTED_PARTITIONS:
            extents[name] = offset // PAGE, (offset + size) // PAGE
            offset += size
        inactive = 3 - active_slot
        writable = extents["firmware" + str(inactive)]
        # A rollback can keep the new inactive FPGA and firmware. The live
        # redundant environment requires its separate logical selector receipt.
        after_exempt = [writable, extents["fpga" + str(inactive)], extents["uboot_env"]]
    else:
        raise SnapshotError("unsupported first-install source")
    pins = dict(kernel_sha256=kernel_sha256, module_sha256=module_sha256)
    cut = compare_cut(*paths[:3], boundary=boundary, writable_pages=writable, **pins)
    first, last = (load_snapshot(path, **pins) for path in (paths[0], paths[3]))
    if any(first[0][key] != value for key, value in cut["original"].items()):
        raise SnapshotError("source snapshot changed between cut and restore comparisons")
    if last[0]["boundary"] != "after-source-restore":
        raise SnapshotError("source restore observation missing")
    for field in ("base_btf_sha256", "module_btf_sha256", "bad_blocks", "bbt_sha256"):
        if first[0][field] != last[0][field]:
            raise SnapshotError("restore changed snapshot provenance or bad-block state")
    left = dict(allocated_pages(first[1], memoryview(first[2])))
    right = dict(allocated_pages(last[1], memoryview(last[2])))
    for page in left.keys() | right.keys():
        if not any(start <= page < end for start, end in after_exempt) and left.get(page) != right.get(page):
            raise SnapshotError("restored raw allocation, data or OOB differs from source")
    return {"evidence_class": "S", "source": source, "source_map_sha256": sha256(layout).hexdigest(),
            "original_slot": active_slot, "cut": cut, "restored_pages_sha256": last[0]["pages_sha256"],
            "exempt_from_restored_byte_equality": after_exempt}

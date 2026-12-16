"""Verify retained build inputs against a separately obtained producer record.

Signatures and release eligibility remain the responsibility of verify_ota_package.
An unsigned fixture can exercise only byte, identity and build-provenance checks.
"""
import argparse
import json
from pathlib import Path

from resolve_package_inputs import IDF_PRODUCTS, normal_features
from verify_ota_package import read_partition_table, sha256_bytes, verify_factory_flash_map

COMPONENTS = ("elf", "sdkconfig", "bootloader", "partition-table", "csv", "ota-data-initial", "update", "factory")


def verify_converted_images(producer, root, csv, update, factory):
    """Check actual converter outputs against the independent build record before signing."""
    build_id = producer["build_id"]
    if not build_id:
        raise ValueError("missing producer build ID")
    partitions = read_partition_table(csv)
    offsets = {"bootloader": 0, "partition-table": 0x8000,
               "ota-data-initial": partitions["otadata"][0], "update": partitions["ota_0"][0]}
    paths = {name: root / suffix for name, suffix in IDF_PRODUCTS.items()}
    paths.update(update=update, factory=factory)
    data = {}
    for name, path in paths.items():
        item = producer["components"][name]
        data[name] = path.read_bytes()
        if item["build_id"] != build_id or sha256_bytes(data[name]) != item["sha256"]:
            raise ValueError(f"converted package differs from producer for {name}")
    if len(data["update"]) > min(partitions[slot][1] for slot in ("ota_0", "ota_1")):
        raise ValueError("converted application exceeds slot")
    manifest = {"ota": {"appPartition": "ota_0", "slotSize": partitions["ota_0"][1]},
                "factoryFlashMap": [{"name": name, "offset": offset, "size": len(data[name]),
                                     "sha256": producer["components"][name]["sha256"]}
                                    for name, offset in offsets.items()]}
    verify_factory_flash_map(manifest, data["factory"], data["update"],
                             producer["components"]["update"]["sha256"], partitions)


def verify_build_inputs(directory: Path, manifest: dict, producer: dict) -> dict:
    for field in ("build_id", "target", "revision", "features", "layout", "profile"):
        if not producer.get(field) or producer[field] != manifest.get(field):
            raise ValueError(f"mismatched {field}")
    if producer["profile"] != "normal":
        raise ValueError("diagnostic profile")
    if not normal_features(producer["target"], producer["features"]):
        raise ValueError("unexpected normal build features")
    files = {}
    parts = manifest["components"]
    for name in COMPONENTS:
        record = parts[name]
        pin = producer["components"][name]
        if record.get("build_id") != producer["build_id"] or pin.get("build_id") != producer["build_id"]:
            raise ValueError(f"mixed build for {name}")
        path = (directory / record["path"]).resolve()
        if not path.is_relative_to(directory.resolve()):
            raise ValueError("component outside output root")
        files[name] = path.read_bytes()
        if sha256_bytes(files[name]) != pin["sha256"] or record["sha256"] != pin["sha256"]:
            raise ValueError(f"mismatched {name}")
    if b"CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y" not in files["sdkconfig"].splitlines():
        raise ValueError("rollback unavailable in generated config")
    table = read_partition_table(directory / parts["csv"]["path"])
    if manifest["ota"].get("appPartition") != "ota_0":
        raise ValueError("unexpected factory app slot")
    slots = [table[s][1] for s in ("ota_0", "ota_1")]
    if len(files["update"]) > min(slots):
        raise ValueError("converted application exceeds slot")
    entries = {e["name"]: e for e in manifest["factoryFlashMap"]}
    if len(entries) != len(manifest["factoryFlashMap"]):
        raise ValueError("duplicate flash component")
    for name in ("bootloader", "partition-table", "ota-data-initial", "update"):
        if entries[name]["sha256"] != producer["components"][name]["sha256"] or entries[name]["size"] != len(files[name]):
            raise ValueError(f"flash map differs from producer for {name}")
    verify_factory_flash_map(manifest, files["factory"], files["update"], sha256_bytes(files["update"]), table)
    return {"converted_bytes": len(files["update"]), "headroom_bytes": [s-len(files["update"]) for s in slots]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("producer", "root", "csv", "update", "factory"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    verify_converted_images(json.loads(args.producer.read_bytes()), args.root,
                            args.csv, args.update, args.factory)

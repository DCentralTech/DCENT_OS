"""Resolve one IDF build directory for both offline packagers."""
import argparse
import hashlib
import json
from pathlib import Path


IDF_PRODUCTS = {"bootloader": "bootloader/bootloader.bin",
                "partition-table": "partition_table/partition-table.bin",
                "ota-data-initial": "ota_data_initial.bin"}



def normal_features(target, features):
    restricted = ("model-only", "upstream-math", "unsafe-lab", "lab-owner", "owner-override", "host-recording")
    if not isinstance(features, list) or not all(isinstance(flag, str) for flag in features):
        return False
    matrix = json.loads((Path(__file__).resolve().parents[1] / "esp-targets.json").read_bytes())
    boards = {row["board_target"]: row["feature"] for row in matrix["targets"]}
    selected = set(features).intersection(boards.values())
    return (target in boards and selected == {boards[target]} and len(set(features)) == len(features)
            and not any(name in flag for flag in features for name in restricted))


def resolve(directory, elf, csv, target, producer=None):
    directory = Path(directory).resolve(strict=True)
    roots = [r for r in directory.glob("build/esp-idf-sys-*/out/build")
             if all((r / product).is_file() for product in IDF_PRODUCTS.values())]
    if producer is None:
        if len(roots) != 1:
            raise ValueError("expected one complete IDF build directory")
        return roots[0]

    build_id = producer.get("build_id")
    features = producer.get("features")
    if (not build_id or producer.get("target") != target or producer.get("profile") != "normal"
            or not normal_features(target, features)):
        raise ValueError("wrong build, board or profile")
    entries = producer["components"]

    def matches(part, path):
        row = entries[part]
        return (row.get("build_id") == build_id and path.is_file()
                and hashlib.sha256(path.read_bytes()).hexdigest() == row["sha256"])

    if not matches("elf", Path(elf)) or not matches("csv", Path(csv)):
        raise ValueError("ELF or layout differs from producer record")
    config = (directory / entries["sdkconfig"]["path"]).resolve()
    if config.name != "sdkconfig" or not config.is_relative_to(directory) or not matches("sdkconfig", config):
        raise ValueError("generated sdkconfig differs from producer record")
    if "CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y" not in config.read_text().splitlines():
        raise ValueError("producer sdkconfig does not enable rollback")
    roots = [r for r in roots if all(matches(part, r / file) for part, file in IDF_PRODUCTS.items())]
    if len(roots) != 1:
        raise ValueError("expected one matching IDF build for the ELF")
    root = roots[0]
    if config not in (root / "sdkconfig", root.parent / "sdkconfig"):
        raise ValueError("generated sdkconfig belongs to a different IDF root")
    if any(not (root / product).resolve().is_relative_to(root.resolve()) for product in IDF_PRODUCTS.values()):
        raise ValueError("IDF product outside its build root")
    return root


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("directory", "elf", "csv", "target"):
        parser.add_argument(arg)
    parser.add_argument("--producer", type=Path)
    parser.add_argument("--require-producer", action="store_true")
    args = parser.parse_args()
    if args.require_producer and args.producer is None:
        parser.error("signed packaging needs the authorized same-build producer record")
    record = json.loads(args.producer.read_text()) if args.producer else None
    print(resolve(args.directory, args.elf, args.csv, args.target, record))

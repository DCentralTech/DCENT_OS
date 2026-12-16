"""Capture the real Buildroot outputs at the first signing boundary inside the WP-33 builder."""
import argparse
import os
from pathlib import Path
import shutil
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_preparation as prep
import runtime_image_manifest as runtime
from release_runtime_subject import unsigned_subject


def context(board):
    expected = {"DCENT_DROP2_PREPARE": "1", "DCENT_REQUIRE_RELEASE_PROVENANCE": "1",
                "DCENT_REQUIRE_RELEASE_KEY": "1", "DCENT_RELEASE_IMAGE": "1", "DCENT_PACKAGE_STATUS": "release"}
    prep.require(all(os.environ.get(k) == v for k, v in expected.items())
                 and "DCENT_RELEASE_SIGNING_KEY" not in os.environ and os.environ.get("DCENT_DEV_IMAGE", "0") == "0"
                 and os.environ.get("DCENT_ALLOW_UNSIGNED_SYSUPGRADE", "0") == "0",
                 "unsigned capture requires the keyless release builder")
    product = prep.get_producer(os.environ["PRODUCER"])
    prep.require(board == product.board_target == os.environ["BOARD_TARGET"]
                 and os.environ["VERSION"] == prep.drop.VERSION
                 and os.environ["SOURCE_COMMIT"] == os.environ["DCENT_SOURCE_COMMIT"], "wrong upstream build identity")
    pub = Path("/inputs/release_ed25519.pub")
    prep.public_anchor(pub)
    output = Path("/out/members")
    mounts = {line.split()[4] for line in Path("/proc/self/mountinfo").read_text().splitlines()}
    prep.require({"/source", "/out", "/inputs"} <= mounts and not output.is_symlink(), "private producer mounts required")
    output.mkdir(mode=0o700, exist_ok=True)
    return product, pub, output


def subject(root, board, *, native_sd=False, verify_only=False):
    product, pub, output = context(os.environ["BOARD_TARGET"])
    permitted = {product.board_target}
    if product.board_target in ("am2-t17e", "am2-s17e"):
        permitted.update(("am1-s9", "am2-s19j"))
    elif product.artifact_kind == "native-sd-image" and product.runtime_root != "partition2-ext2" and not native_sd:
        permitted.add("am1-s9" if product.board_target.startswith("am1-") else "am2-s19j")
    prep.require(board in permitted, "foreign root board for this producer")
    prep.require(runtime.regular_bytes(root / "etc/dcentos-version", 128).decode().strip() == prep.drop.VERSION
                 and runtime.regular_bytes(root / "etc/dcentos/board_target", 256).decode().strip() == board
                 and runtime.regular_bytes(root / "etc/dcentos/release_ed25519.pub", 16384)
                     == runtime.regular_bytes(pub, 16384), "unsigned root identity or device anchor differs")
    prep.require(all(not p.exists() and not p.is_symlink() for p in (root / name for name in prep.PAIR)),
                 "unexpected prior runtime descriptor or signature")
    # The ordinary signed path shares its ELF, native profile and settings validation with this entry.
    document, _ = unsigned_subject(root, board, os.environ.get("DCENT_RELEASE_CHANNEL", "beta"),
            prep.drop.VERSION, pub, product.hardware_recipe, native_sd_profile=native_sd)
    raw = prep.drop.json_bytes(document)
    if verify_only:
        prep.require(runtime.regular_bytes(output / prep.RUNTIME, 4096) == raw, "unsigned carrier subject changed")
        return document
    staged = output / ".runtime-image.tmp"
    with staged.open("xb") as handle:
        handle.write(raw)
    os.replace(staged, output / prep.RUNTIME)
    return document


def capture_sd(image, board):
    product, _, output = context(board)
    prep.require(product.artifact_kind == "native-sd-image", "expected native SD producer")
    with image.open("rb") as disk:
        header = disk.read(512)
        prep.require(len(header) == 512 and header[-2:] == b"\x55\xaa", "expected complete SD partition table")
        with (output / "extent-000.bin").open("xb") as first:
            first.write(header)
        with (output / "extent-001.bin").open("xb") as tail:
            shutil.copyfileobj(disk, tail)
    return output


def capture_package(stage, board):
    _, pub, output = context(board)
    prep.require(stage.is_dir() and stage.resolve() == stage and
                 runtime.regular_bytes(stage / "release_ed25519.pub", 16384) == runtime.regular_bytes(pub, 16384),
                 "invalid unsigned post-image stage")
    for member in sorted(stage.iterdir()):
        name = prep.drop.asset_name(member.name)
        prep.require(not name.lower().endswith((".sig", ".pem", ".key", ".env")) and name != prep.RUNTIME,
                     "unexpected authority or runtime sidecar in package stage")
        with prep.regular_path(stage, name).open("rb") as src, (output / name).open("xb") as dst:
            shutil.copyfileobj(src, dst)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("check", "subject", "package"))
    parser.add_argument("board")
    parser.add_argument("path", type=Path, nargs="?")
    args = parser.parse_args()
    if args.operation == "check":
        context(args.board)
    elif args.operation == "subject":
        subject(args.path, args.board)
    else:
        capture_package(args.path, args.board)

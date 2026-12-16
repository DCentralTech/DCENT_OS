#!/usr/bin/env python3
"""RG-22. Check the shipped source roster and optionally the published firmware bytes."""
import argparse
from pathlib import Path
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[3]
OVERLAYS = Path("DCENT_OS_Antminer/br2_external_dcentos/board")
BAKED = Path("DCENT_OS_Antminer/dcentrald/configs/beta")
BOARDS = (
    "zynq", "beaglebone/am3-bb", "beaglebone/am3-bb-s19jpro",
    "amlogic/am3-s19jpro-aml", "amlogic/am3-s19jproa", "amlogic/am3-s19jproplus",
    "amlogic/am3-s19jxp", "amlogic/am3-s19kpro", "amlogic/am3-s19kpro-nopic",
    "amlogic/am3-s19xp", "amlogic/am3-s21", "amlogic/am3-s21pro",
    "amlogic/am3-s21xp", "amlogic/am3-t21",
)
MODELS = ("am1-s9", "am1-s9i", "am1-s9j", "am1-s9k", "am1-s9se",
          "am1-s15", "am1-t15", "am2-s17e", "am2-t17e")
DEFAULT = "etc/dcentrald.toml"
# Shipped alternatives selected by S82dcentrald or first-boot config seeding.
OVERRIDES = ("data/dcentrald.toml", "etc/dcentrald/xil_override.toml",
             "etc/dcentrald/dcentrald.toml", "etc/dcentrald.management-only.toml",
             "usr/share/dcentos/default-dcentrald.toml")
CONFIG_LIMIT = 1024 * 1024


def check_config(raw, label):
    try:
        cfg = tomllib.loads(raw.decode("utf-8"))
        if cfg.get("pool", {}).get("protocol") != "sv1":
            raise ValueError('[pool].protocol must be "sv1"')
        sv2 = cfg.get("sv2", {})
        if not isinstance(sv2, dict) or "experimental_ack" in sv2:
            raise ValueError("[sv2].experimental_ack must be absent from shipped configs")
    except (AttributeError, ValueError) as error:
        raise ValueError(f"{label}: {error}") from error


def check_sources(root):
    expected = {OVERLAYS / board / "rootfs-overlay" / DEFAULT for board in BOARDS}
    expected.update(BAKED / f"{model}-baked-default.toml" for model in MODELS)
    found = {p.relative_to(root) for p in (root / OVERLAYS).glob("**/rootfs-overlay/" + DEFAULT)}
    found.update(p.relative_to(root) for p in (root / BAKED).glob("*-baked-default.toml"))
    errors = [f"missing {p}" for p in sorted(expected - found)]
    errors.extend(f"unexpected {p}" for p in sorted(found - expected))
    for path in sorted(found & expected):
        try:
            check_config((root / path).read_bytes(), path)
        except (ValueError, OSError) as error:
            errors.append(str(error))
    if errors:
        raise ValueError("\n".join(errors))


def check_artifact(path, row):
    from release_runtime_exports import cpio_files, ext2_filesystem, read_artifact_root, TOOLBOX
    if str(TOOLBOX) not in sys.path:
        sys.path.insert(0, str(TOOLBOX))
    from dcent_toolbox.core.squashfs_files import SquashfsFiles

    limits = dict.fromkeys((DEFAULT, *OVERRIDES), CONFIG_LIMIT)

    def config_members(fs):
        return {name: fs.read(name, limit) for name, limit in limits.items()
                if name == DEFAULT or fs.find(name) is not None}

    files = read_artifact_root(
        path, row,
        lambda raw: cpio_files(raw, expected=limits, optional=OVERRIDES),
        lambda raw: config_members(SquashfsFiles(raw)),
        lambda raw, board: config_members(ext2_filesystem(raw, board)),
    )
    for name, contents in files.items():
        check_config(contents, f"{path}/{name}")


def check_staging(staging):
    from release_producer import list_producers

    # stage_release publishes <channel>/<board>/<set digest>/<primary>. The
    # producer table defines the required cohort independently of staging.
    primary = list_producers()
    declared = list_producers(include_media=True)
    recognized = set()
    for row in declared:
        paths = list(staging.glob(f"*/{row.board_target}/*/{row.primary_artifact}"))
        if not paths and row not in primary:  # optional JP4 and native trial media
            continue
        if not paths:
            raise ValueError(f"{row.producer}: missing staged {row.primary_artifact}")
        for path in sorted(paths):
            check_artifact(path, row)
            recognized.add(path)
    primary_suffixes = {Path(row.primary_artifact).suffix for row in declared}
    for path in staging.glob("*/*/*/*"):
        if path.suffix in primary_suffixes and path not in recognized:
            raise ValueError(f"unrecognized staged firmware: {path}")
    for sidecar in staging.rglob("*.runtime-image.json"):
        if sidecar.with_name(sidecar.name.removesuffix(".runtime-image.json")) not in recognized:
            raise ValueError(f"unrecognized staged runtime: {sidecar}")


def test_shipped_pool_protocols_are_explicit_sv1(tmp_path):
    import shutil
    import pytest

    # These existing base files lack the pin independently of membership.
    historical = (OVERLAYS / "zynq/rootfs-overlay" / DEFAULT, BAKED / "am1-s9i-baked-default.toml")
    pins = {str(path): tomllib.loads((ROOT / path).read_text())["pool"].get("protocol")
            for path in historical}
    assert pins == dict.fromkeys(pins, "sv1")
    check_sources(ROOT)
    for directory in (OVERLAYS, BAKED):
        for source in (ROOT / directory).rglob("*.toml"):
            if source.name != "dcentrald.toml" and not source.name.endswith("-baked-default.toml"):
                continue
            dest = tmp_path / source.relative_to(ROOT)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, dest)
    check_sources(tmp_path)
    primary = tmp_path / OVERLAYS / "zynq/rootfs-overlay" / DEFAULT
    primary.write_text('[pool]\n# protocol = "sv1"\n[other]\nprotocol = "sv1"\n')
    with pytest.raises(ValueError, match="pool.*protocol"):
        check_sources(tmp_path)
    primary.write_text('[pool]\nprotocol = "sv1"\n[sv2]\nexperimental_ack = true\n')
    with pytest.raises(ValueError, match="experimental_ack"):
        check_sources(tmp_path)
    primary.write_text('[pool]\nprotocol = "sv1"\n[sv2]\nexperimental_ack = false\n')
    with pytest.raises(ValueError, match="experimental_ack"):
        check_sources(tmp_path)
    primary.unlink()
    with pytest.raises(ValueError, match="missing"):
        check_sources(tmp_path)

    # Package an actual Amlogic ramdisk. Its override must be checked even
    # when the main config is correct and both configs exist in the archive.
    from release_runtime_exports import producer_for
    from test_release_runtime_exports import newc, wrap_ramdisk, write_tar
    import stat

    row = producer_for("am3-s19k")
    valid = b'[pool]\nprotocol = "sv1"\n'
    tar = tmp_path / row.primary_artifact
    def packaged(default, override):
        entries = [("etc", stat.S_IFDIR | 0o755, b"", 1),
                   ("data", stat.S_IFDIR | 0o755, b"", 1)]
        for name, raw in ((DEFAULT, default), ("data/dcentrald.toml", override)):
            if raw is not None:
                entries.append((name, stat.S_IFREG | 0o644, raw, 1))
        write_tar(tar, {f"sysupgrade-{row.board_target}/root": wrap_ramdisk(newc(entries), arm64=True)})
    packaged(valid, None)
    check_artifact(tar, row)
    packaged(valid, b'[pool]\nprotocol = "auto"\n')
    with pytest.raises(ValueError, match="data/dcentrald.toml"):
        check_artifact(tar, row)
    packaged(None, valid)
    with pytest.raises(ValueError, match="missing"):
        check_artifact(tar, row)
    with pytest.raises(ValueError, match="missing staged"):
        check_staging(tmp_path / "empty")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--staging", type=Path)
    args = parser.parse_args()
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    try:
        check_sources(args.root)
        if args.staging is not None:
            check_staging(args.staging)
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))
    print("RG-22 source and staged images PASS" if args.staging is not None else "RG-22 sources PASS")

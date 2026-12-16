#!/usr/bin/env python3
"""Compose current signed native SD releases from fresh Buildroot userspace.

Reuses the existing exact boot pins, board startup and partition layouts. No
old root image, daemon checkpoint, block device or mount is an input. Only a
new private directory is formatted; the final image is read back before its
embedded runtime pair is exported. Outer release signing is a separate step.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import uuid

import provision_runtime_policy
import release_runtime_exports as exports
import runtime_image_manifest as runtime
from removable_media_tools import remove_environment_writer

PROJECT = Path(__file__).resolve().parent.parent
WORKSPACE = PROJECT.parents[1]
sys.path.insert(0, str(WORKSPACE / "projects/dcent-toolbox/src"))
from native_zynq_sd import assets, boot_assets, current_release
from native_zynq_sd.current_release import profile
from native_zynq_sd.prepare_data import MKFS_CONFIG
from dcent_toolbox.core.flat_fat32 import read_flat_fat32
from dcent_toolbox.core.pristine_ext4 import inspect_pristine_ext4


def settings():
    key, pubkey = os.environ.get("DCENT_RELEASE_SIGNING_KEY"), os.environ.get("DCENT_RELEASE_PUBKEY_FILE")
    if not key or not pubkey:
        raise ValueError("native release requires explicit signing key and trusted public key")
    channel = os.environ.get("DCENT_RELEASE_CHANNEL", "beta")
    recipe = os.environ.get("DCENT_RELEASE_HARDWARE_RECIPE", "board-default")
    return Path(key), Path(pubkey), channel, recipe


def direct(root: Path, name: str, *, create=False) -> Path:
    if root.is_symlink() or not root.is_dir():
        raise ValueError("real root directory required")
    name = exports.canonical(name)
    current = root
    for part in name.split("/")[:-1]:
        current /= part
        if create and not current.exists() and not current.is_symlink():
            current.mkdir()
        if not stat.S_ISDIR(current.lstat().st_mode):
            raise ValueError("native root path traverses a non-directory")
    return current / name.split("/")[-1]


def install(root: Path, name: str, data: bytes, mode=0o644):
    path = direct(root, name, create=True)
    if path.exists() or path.is_symlink():
        if not path.is_symlink() and not path.is_file():
            raise ValueError("native overlay may replace only a file: " + name)
        path.unlink()
    path.write_bytes(data)
    path.chmod(mode)


def remove(root: Path, name: str):
    path = direct(root, name, create=True)
    if path.exists() or path.is_symlink():
        if not path.is_symlink() and not path.is_file():
            raise ValueError("unexpected non-file native override: " + name)
        path.unlink()


def remove_flat_tree(root: Path, name: str, limit: int = 64):
    """Remove a shallow all-regular-file directory, refusing surprises.

    Used for staged payload directories (the XIL .25 seed) whose shape the
    composer knows exactly: a symlinked directory, nested directories, or
    more than `limit` entries are refused rather than silently torn out.
    """
    path = direct(root, name, create=True)
    if not path.exists() and not path.is_symlink():
        return
    if path.is_symlink() or not path.is_dir():
        raise ValueError("unexpected non-directory staged payload: " + name)
    entries = sorted(path.iterdir())
    if len(entries) > limit:
        raise ValueError(f"staged payload exceeds {limit} entries: " + name)
    for entry in entries:
        if entry.is_symlink() or not entry.is_file():
            raise ValueError("unexpected nested staged payload: " + name + "/" + entry.name)
        entry.unlink()
    path.rmdir()


def root_uuid(board: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, "https://d-cent.local/native-release-root/v1/" + board))


def prepare_root(root: Path, board: str, binaries: Path) -> dict:
    producer = exports.producer_for(board, artifact_kind="native-sd-image")
    if producer.artifact_kind != "native-sd-image":
        raise ValueError("canonical native SD producer required")
    if board in ("am2-t17e", "am2-s17e"):
        raise ValueError("S17e/T17e requires its distinct BM1396 ext2 media composer")
    key, pubkey, channel, recipe = settings()
    development = direct(root, "etc/dcentos/development-media.json", create=True)
    if development.exists() or development.is_symlink():
        raise ValueError("development carrier cannot enter the fresh release root composer")
    runtime.registry_channel(board, channel)
    version = runtime.regular_bytes(direct(root, "etc/dcentos-version"), 128).decode().strip()
    # Prove the fresh carrier's existing signed daemon before any composition.
    # Same-version metadata or an old checkpoint alone cannot admit a daemon.
    source_board = runtime.regular_bytes(direct(root, "etc/dcentos/board_target"), 128).decode().strip()
    runtime.verify(root, source_board, channel, version, pubkey)
    return _compose_verified_root(root, board, binaries, producer, key, pubkey,
                                  channel, recipe, source_board, version)


def _compose_verified_root(root, board, binaries, producer, key, pubkey,
                           channel, recipe, source_board, version, *, source_plan=None):
    """Shared overlay/assembly preparation after caller-specific carrier verification.

    The release entry verifies a fresh release root. The separate development
    entry authenticates an inherited carrier and permanently labels its output.
    This helper neither selects an input carrier nor grants publication trust.
    """
    if board in current_release.S19J_TARGETS:
        stamp = direct(root, "etc/dcentos/xil25_unit_identity", create=True)
        if stamp.exists() or stamp.is_symlink():
            raise ValueError("native SD cannot inherit a .25 unit identity stamp")
    if producer.runtime_root != "partition2-ext2":
        base_boards = ({"am1-s9", board} if board.startswith("am1-") else {"am2-s19j", board})
        if source_board not in base_boards:
            raise ValueError("native release requires its exact target or corresponding fresh architecture base")
    shadow = runtime.regular_bytes(direct(root, "etc/shadow"), 16384).decode().splitlines()
    roots = [row.split(":") for row in shadow if row.startswith("root:")]
    if len(roots) != 1 or len(roots[0]) != 9 or not roots[0][1].startswith(("!", "*")):
        raise ValueError("native release requires locked root credentials")
    for name in ("data/dcentrald", "data/dcentrald.toml", "data/dcentrald-experimental.toml",
                 "data/dcent/auth.json", "data/dcent/authorized_keys", "root/.ssh/authorized_keys",
                 "etc/dcentos/first-boot-authorized_keys", "etc/dcentos/external-media-ephemeral-root"):
        candidate = direct(root, name, create=True)
        if candidate.exists() or candidate.is_symlink():
            raise ValueError("native release contains persistent/personal override: " + name)
    if producer.runtime_root == "partition2-ext2":
        import prepare_c43_sd_image as c43
        import prepare_bm1391_sd_image as bm1391
        owner = c43 if board in c43.TARGETS else bm1391
        # The old import utility keeps its strict historical input contract.
        # This entry independently verifies a current same-target/base release.
        owner.prepare_root(root, board, binaries, root_uuid(board), owner.DATA_UUIDS[board],
                           fresh_release=True)
    else:
        selected = profile(board)
        source_plan = source_plan if source_plan is not None else current_release.source_assets(WORKSPACE, board)
        for name, asset in source_plan.items():
            install(root, name, asset.content, asset.mode)
        for name, destination in (("dcentrald", runtime.DAEMON), ("dcentos-init", "sbin/init"),
                                  ("dcentos-discovery", "usr/bin/dcentos-discovery")):
            data = runtime.regular_bytes(binaries / name, runtime.MAX_DAEMON)
            if len(data) < 64 or data[:6] != b"\x7fELF\x01\x01" or struct.unpack_from("<H", data, 18)[0] != 40:
                raise ValueError("current ARMv7 native executable required: " + name)
            if name == "dcentrald":
                identity = runtime.build_identity(data)
                if identity["version"] != version or identity["public_key"] != runtime.public_key_bytes(pubkey):
                    raise ValueError("native executable version/key differs")
            install(root, destination, data, 0o755)
            install(root, "etc/dcentos/" + name + ".sha256", hashlib.sha256(data).hexdigest().encode() + b"\n")
        remove(root, "usr/bin/dcentrald")
        os.link(root / runtime.DAEMON, root / "usr/bin/dcentrald")
        allowed = set(assets.BASE_SERVICES) | set(assets.SOURCE_SERVICES) | set(assets.OWN_SERVICES) | {"rcS", "rcK"}
        if selected["board_family"] == "am2":
            allowed.add("S12fpga_identity")
        init = direct(root, "etc/init.d/rcS").parent
        if not allowed <= {path.name for path in init.iterdir()}:
            raise ValueError("native release startup dependency missing")
        for path in init.iterdir():
            if path.name not in allowed:
                remove(root, "etc/init.d/" + path.name)
        install(root, "etc/dcentos/board_family", (selected["board_family"] + "\n").encode())
        # The s19jpro-base post-build stages the operator's XIL .25 NAND-bake
        # seed (authorized 2026-06-14, s19jpro first-install flow only); the
        # BM1398 native siblings build from that base, where the seed is
        # expected and stripped — removable trial media must never carry
        # persistent board-specific overrides, and the release validator
        # refuses them (drop1-20260921-l16b8n18). On any other base the seed
        # or its launcher is contamination and fails the build, mirroring the
        # BM1396/1391/C43 ext2 preparers' reject-when-unexpected rule.
        if source_board == "am2-s19j":
            remove_flat_tree(root, "etc/dcentos/xil-seed")
            remove(root, "usr/local/bin/dcentrald_standalone_boot.sh")
        else:
            for name in ("etc/dcentos/xil-seed", "usr/local/bin/dcentrald_standalone_boot.sh"):
                candidate = direct(root, name, create=True)
                if candidate.exists() or candidate.is_symlink():
                    raise ValueError("unexpected XIL .25 seed staging in base: " + name)
        # Every am2 zynq board overlay plants rail_gpio/partial_yield_floor/
        # fan_max_pwm, and the s19j post-build stamps psu_config="override"
        # (the XIL-bake G5 hint). No code on removable trial media reads any
        # of them; the toolbox native composers strip the same class as
        # foreign (bm1391_sd_media, c43_native_image, prepare_bm1396), and
        # toolbox preflight would otherwise report a stale PSU mode off the
        # card (critics H+I, run-23 follow-up).
        for name in ("etc/default/dcentrald-am2-xil-env", "etc/dcentrald/xil_override.toml",
                     "etc/dcentos/psu_config", "etc/dcentos/rail_gpio",
                     "etc/dcentos/partial_yield_floor", "etc/dcentos/fan_max_pwm",
                     "etc/dcentos/first-boot-grace", "usr/sbin/sysupgrade", "usr/sbin/fw_setenv", "usr/sbin/nandwrite"):
            remove(root, name)
    # Restore the final release identity after native overlays. This is the
    # last daemon mutation; Buildroot excludes pre-stripped Rust executables.
    provision_runtime_policy.provision(root)
    # The removable-media composition is stricter than the board's global
    # storage capability: this image never installs an on-target NAND writer.
    install(root, "etc/dcentos/mutation_policy", b"boot-safeoff\ndaemon-hardware\n")
    for name in ("usr/sbin/sysupgrade", "usr/sbin/fw_setenv", "usr/sbin/nandwrite"):
        remove(root, name)
    remove_environment_writer(root)
    # Composition replaces the carrier's startup policy. Bind reset to the
    # final removable-media template, including the exact model and PSU.
    config = runtime.regular_bytes(direct(root, "etc/dcentrald.toml"), runtime.signed_runtime.MAX_SETTINGS)
    runtime.signed_runtime.a7_config_digest(config, require_disconnect_off=False)
    install(root, runtime.SETTINGS_DEFAULT, config)
    return runtime.prepare(root, board, channel, version, key, pubkey, recipe,
                           native_sd_profile=board in current_release.S19J_TARGETS, a7_defaults=True)


def command(*arguments, **kwargs):
    result = subprocess.run([str(value) for value in arguments], capture_output=True, timeout=180, **kwargs)
    if result.returncode:
        raise ValueError(f"native filesystem tool {arguments[0]} failed: " + result.stderr.decode(errors="replace").strip())
    return result.stdout


def pin(path: Path) -> dict:
    data = runtime.regular_bytes(path, exports.MAX_ARTIFACT)
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def new_filesystem(path: Path, size: int, kind: str, identity: str, label: str, *, root=None,
                   protected_files=()):
    protected = {runtime.DAEMON, "sbin/init", "usr/bin/dcentos-discovery"}
    for name in protected_files:
        exports.canonical(name)
        if any(not (char.isascii() and (char.isalnum() or char in "/._+-")) for char in name):
            raise ValueError("protected filesystem path is unsafe for debugfs")
        protected.add(name)
    with path.open("xb") as stream:
        stream.truncate(size)
    features = ("none,ext_attr,resize_inode,dir_index,filetype,sparse_super,large_file" if kind == "ext2" else
                "none,has_journal,ext_attr,resize_inode,dir_index,filetype,extent,flex_bg,sparse_super,large_file,uninit_bg,dir_nlink,extra_isize")
    arguments = ["/usr/sbin/mke2fs", "-q", "-F", "-t", kind, "-b", "4096", "-U", identity, "-L", label, "-O", features]
    # mke2fs otherwise generates a random directory hash seed even with a
    # fixed filesystem UUID and epoch. Bind it for both root and data images.
    extended = "hash_seed=" + identity
    if root is not None:
        arguments += ["-d", str(root)]
    else:
        extended += ",lazy_itable_init=0,lazy_journal_init=0"
    arguments += ["-E", extended]
    # SD-ADV-M1 (round-5 adversarial): without a pinned epoch the C43/BM1391
    # rails' whole-image bytes differed run-to-run in the pristine data ext4
    # superblock wall-clock fields (s_wtime/s_lastcheck and a third copy) —
    # P1/P2 identical, P3 not, so byte-reproducibility held only
    # per-partition. Pin the epoch under BOTH names exactly like the
    # squashfs branch below: e2fsprogs >=1.47 gives SOURCE_DATE_EPOCH
    # precedence over E2FSPROGS_FAKE_TIME, while Buildroot recipes export
    # SOURCE_DATE_EPOCH into the environment.
    command(*arguments, path,
            env={**os.environ, "E2FSPROGS_FAKE_TIME": str(boot_assets.EPOCH),
                 "SOURCE_DATE_EPOCH": str(boot_assets.EPOCH), "LC_ALL": "C"})
    if root is not None:
        # mke2fs -d sparsifies zero-filled ELF pages. The independent native
        # readers require allocated protected executables; allocate those holes
        # in this new regular image without changing any executable bytes.
        for name in sorted(protected):
            size = len(runtime.regular_bytes(direct(root, name), runtime.MAX_DAEMON, single_link=False))
            command("/usr/sbin/debugfs", "-w", "-R", f"fallocate /{name} 0 {(size - 1) // 4096}", path)
    command("/usr/sbin/e2fsck", "-f", "-n", path)


def fat_image(directory: Path, files: dict[str, bytes], size: int, label="DCENTOS") -> Path:
    fat = directory / "boot.vfat"
    with fat.open("xb") as stream:
        stream.truncate(size)
    command("/usr/sbin/mkfs.fat", "--invariant", "-F", "32", "-s", "1", "-n", label, fat)
    sources = directory / "fat-inputs"
    sources.mkdir()
    for name, data in sorted(files.items()):
        if "/" in exports.canonical(name):
            raise ValueError("flat native boot file required")
        source = sources / name
        source.write_bytes(data)
        os.utime(source, (boot_assets.EPOCH, boot_assets.EPOCH))
        command("/usr/bin/mcopy", "-m", "-i", fat, source, "::" + name)
    if size == 96 * 1024**2:
        if read_flat_fat32(fat.read_bytes(), label="DCENTOS", limits={name: len(data) for name, data in files.items()}) != files:
            raise ValueError("native FAT runtime/boot readback differs")
    else:
        # Read back smaller FAT32 volumes with mtools on ordinary files.
        for name, data in files.items():
            if command("/usr/bin/mtype", "-i", fat, "::" + name) != data:
                raise ValueError("native FAT boot readback differs: " + name)
    return fat


def tester_readme_text(board: str, image_name: str, image_sha256: str) -> str:
    """SD-ADV-H1 (round-5 adversarial) + S22-5: the per-rail README is procedural.

    The published beta READMEs said only "write the complete .img" — an
    operator following them produced a silent non-boot because the mandatory
    boot-selector step, the concrete write command and the concrete
    signature-verification command were all missing. This text carries all
    three, and release_producer._verify_native_tester_readme gates the
    published bytes on exactly those elements. S22-5: a target the boot-rail
    atlas records with an alternate carrier (boards serving it OUTSIDE its
    own class card) also gets the alternate-carrier discriminator — the
    am1-s9k/BM1880 shape, where a README naming only the C43 class hands a
    BM1880-S9k owner the H2-class silent non-boot. The derivation is the
    census's own (release_producer.cross_carrier_alternates) and refuses
    on an unreadable atlas: a README that cannot state its alternates must
    not ship.
    """
    import release_producer

    if board in ("am1-s9", "am1-s9i", "am1-s9j"):
        selector = (
            "3. MANDATORY BOOT-SELECTOR STEP: power the miner OFF, then move this AM1\n"
            "   control board's JP4 boot selector to the SD position (JP4 LEFT per the\n"
            "   witnessed S9 build evidence, boot_rail_atlas.json am1 row). A\n"
            "   NAND-strapped board silently ignores this card: strapped-NAND with the\n"
            "   card inserted does NOT fall back to SD."
        )
    elif board in ("am1-s9se", "am1-s9k"):
        selector = (
            "3. MANDATORY BOOT-SELECTOR STEP: power the miner OFF and select SD boot\n"
            "   using this C43 control board's exact PCB markings. C43 selector pin\n"
            "   numbers have NOT been independently established; the classic S9 JP4\n"
            "   diagram does not identify C43 positions. A NAND-strapped board\n"
            "   silently ignores this card."
        )
    elif board in ("am1-s15", "am1-t15"):
        selector = (
            "3. MANDATORY BOOT-SELECTOR STEP: power the miner OFF and select this\n"
            "   BM1391 control board's SD boot selection using the exact controller's\n"
            "   boot procedure (see the shipped BM1391_SD guide). A NAND-strapped\n"
            "   board silently ignores this card."
        )
    else:
        selector = (
            "3. MANDATORY BOOT-SELECTOR STEP: power the miner OFF and select SD boot\n"
            "   using the exact controller's boot procedure for this AM2 board\n"
            "   (jumper-class boot selection per controller; the exact selector pinout\n"
            "   is not independently established — see the S17-family quickstart).\n"
            "   A NAND-strapped board silently ignores this card."
        )
    # S22-5: the alternate-carrier discriminator, derived from the census —
    # emitted ONLY for targets the atlas records with cross-carrier rows
    # (release_producer gates the same needles; an unreadable atlas refuses
    # the compose rather than shipping a discriminator-less README).
    alternates = release_producer.cross_carrier_alternates(board)
    discriminator = ""
    if alternates:
        discriminator = (
            "\n\n"
            "   ALTERNATE CONTROL BOARD ON SOME " + board.upper() + " UNITS —\n"
            "   IDENTIFY FIRST, NO INSTALL RAIL: some " + board + " units ship\n"
            "   on a different control board (boot-rail atlas id(s): "
            + ", ".join(alternates) + ").\n"
            "   Those carriers have NO DCENT install rail and are NOT served\n"
            "   by this card — such a unit silently ignores this media.\n"
            "   Identify your control board before writing this image\n"
            "   (see the boot-rail atlas)."
        )
    return (
        f"DCENT_OS {board} signed native SD trial media\n"
        "\n"
        "This card is trial boot media, not a NAND installer and not an\n"
        "authorization to change the U-Boot environment. The SD must remain\n"
        "inserted while DCENT_OS runs. Mining waits for your pool and worker.\n"
        "Any displayed crash-cut risk requires your acknowledgement. Boot and safety still\n"
        "require the exact board bench check.\n"
        "\n"
        "Steps to a booting miner:\n"
        "\n"
        "1. Verify the artifact signature (Ed25519, raw) before writing:\n"
        f"     openssl pkeyutl -verify -pubin -inkey <trusted-release-pubkey.pem> -rawin -in {image_name} -sigfile {image_name}.sig\n"
        f"   The Toolbox consumer 'dcent sdcard install --board-target {board}\n"
        "   --payload <image-directory> --dry-run' performs the full manifest +\n"
        "   signature + digest trust join.\n"
        "\n"
        "2. Write the complete image with the guarded writer, digest-bound:\n"
        f"     dcent sdcard write {image_name} --device <sd-device> --expected-sha256 {image_sha256}\n"
        "   (<sd-device> is the raw device: \\\\.\\PhysicalDriveN on Windows,\n"
        "   /dev/sdX on Linux, /dev/rdiskN on macOS. Keep the .manifest.json\n"
        "   beside the image.)\n"
        "\n"
        + selector + discriminator +
        "\n"
        "\n"
        "4. Insert the card, power on, discover the miner, complete dashboard\n"
        "   setup and save your pool and worker. To return to the installed\n"
        "   firmware: power off, remove the card and restore the original boot\n"
        "   selection.\n"
        "\n"
        "Fund DCENT_OS development: https://d-central.tech/fund/\n"
    )


def assemble(root: Path, images: Path, board: str, boot_inputs: Path, *, compact_128mb: bool = False) -> Path:
    compact = current_release.compact_profile(board) if compact_128mb else None
    producer = exports.producer_for(board, artifact_kind="native-sd-image")
    if producer.artifact_kind != "native-sd-image" or boot_inputs.is_symlink() or not boot_inputs.is_dir():
        raise ValueError("native producer and staged exact boot-input directory required")
    _, pubkey, channel, recipe = settings()
    version = runtime.regular_bytes(direct(root, "etc/dcentos-version"), 128).decode().strip()
    runtime_document = runtime.verify(root, board, channel, version, pubkey, recipe)
    if board in current_release.S19J_TARGETS and "native_sd_profile_sha256" not in runtime_document:
        raise runtime.ManifestError("S19j native media requires signed native SD profile binding")
    if board in current_release.S19J_TARGETS:
        current_release.validate_s19j_config(runtime.regular_bytes(direct(root, "etc/dcentrald.toml"), 65536))
    if board in current_release.BM1398_DEFAULTS:
        current_release.validate_bm1398_config(
            board, runtime.regular_bytes(direct(root, "etc/dcentrald.toml"), 65536))
    if board in current_release.S9_TARGETS:
        current_release.validate_s9_config(runtime.regular_bytes(direct(root, "etc/dcentrald.toml"), 65536))
    if compact is not None:
        evidence = json.loads(runtime.regular_bytes(direct(root, "etc/dcentos/development-media.json"), 65536))
        if (not isinstance(evidence, dict) or evidence.get("board_target") != board
                or evidence.get("development_only") is not True
                or evidence.get("release_grade") is not False or evidence.get("compact_128mb") is not True):
            raise ValueError("compact 128 MB assembly requires exact development provenance")
    if board in current_release.BM1397_COMPACT_TARGETS:
        selected = compact if compact is not None else profile(board)
        observed = runtime.regular_bytes(direct(root, "etc/dcentos/native-zynq-sd.json"), 16384)
        if observed != assets.storage_asset(selected).content:
            raise ValueError("BM1397 root storage profile differs from selected partition geometry")
    images.mkdir(parents=True, exist_ok=True)
    if images.is_symlink() or not images.is_dir():
        raise ValueError("real Buildroot images directory required")
    destination = images / producer.primary_artifact
    if destination.exists() or destination.is_symlink():
        raise ValueError("preserve prior native release image; use a clean images directory")
    with tempfile.TemporaryDirectory(prefix=".native-release-", dir=images) as temporary:
        stage = Path(temporary)
        if producer.runtime_root == "partition2-ext2":
            import prepare_c43_sd_image as c43
            import prepare_bm1391_sd_image as bm1391
            import prepare_bm1391_sd_boot as bm1391_boot
            from dcent_toolbox.core.current_native_release import DirectoryRoot, supervisor_dependencies
            # The reader requires complete allocations for the supervisor's
            # actual ELF loader/library closure as well as the three binaries.
            # mke2fs -d can sparsify any of these zero-filled ELF pages.
            protected_files = supervisor_dependencies(DirectoryRoot(root))
            owner = c43 if board in c43.TARGETS else bm1391
            if owner is c43:
                c43.prepare_boot(stage, boot_inputs)
                names = ("BOOT.BIN", "uImage", "devicetree.dtb", "c43-system.bin", "c43-fabric.itb", "uEnv.txt")
            else:
                bm1391_boot.prepare_boot(stage, boot_inputs, board)
                names = ("BOOT.BIN", "uImage", "devicetree.dtb", "bm1391-system.bin", "bm1391-fabric.itb", "uEnv.txt")
            fat_image(stage, {name: runtime.regular_bytes(stage / name, 16 * 1024**2) for name in names}, 64 * 1024**2,
                      "DCENT_C43" if owner is c43 else "DCENT1391")
            new_filesystem(stage / "rootfs.ext2", 128 * 1024**2, "ext2", root_uuid(board),
                           "DCENT_C43_ROOT" if owner is c43 else "DCENT_BM1391_RT", root=root,
                           protected_files=protected_files)
            new_filesystem(stage / "data.ext4", 64 * 1024**2, "ext4", owner.DATA_UUIDS[board],
                           "DCENT_C43_DATA" if owner is c43 else "DCENT_BM1391_DT")
            image = owner.assemble(stage, board)
            layout = ((2048, 131072, 0x0C), (133120, 262144, 0x83), (395264, 131072, 0x83))
            ids = {"root_uuid": root_uuid(board), "data_uuid": owner.DATA_UUIDS[board]}
        else:
            selected = compact if compact is not None else profile(board)
            source_pins = boot_assets.S9_INPUTS if selected["board_family"] == "am1" else current_release.am2_input_pins(board)
            supplied = {name: runtime.regular_bytes(boot_inputs / name, 16 * 1024**2) for name in source_pins}
            boot = current_release.am1_boot_assets(board, supplied) if selected["board_family"] == "am1" else current_release.am2_boot_assets(board, supplied)
            squash = stage / "rootfs.squashfs"
            # am2/BM1398 xz payload carries the ARM BCJ filter: the family
            # rootfs otherwise misses the operator-ratified 179-LEB NAND
            # window by ~0.7% (drop1-20260920-nu4xg06g: 22,880,256 vs
            # 22,728,704; with BCJ 22,237,184 — 491,520 under). The stock
            # Braiins zynq-bm3-am2 production firmware itself ships two-
            # filter (BCJ+LZMA2) xz streams (203 validated streams in
            # firmware_2026-08-20-0-33fea20e-26.08.1-plus), and the pinned
            # donor vmlinux exports the kernel xz decoder symbols
            # (xz_dec_run: CONFIG_XZ_DEC=y), so the donor kernel lineage
            # decompresses BCJ squashfs; failure would be a recoverable
            # SD-card no-boot (nand_writes stays False).
            command("/usr/bin/mksquashfs", root, squash, "-noappend", "-no-xattrs",
                    "-comp", "gzip" if selected["board_family"] == "am1" else "xz",
                    "-b", "1048576", "-processors", "1", "-quiet",
                    *(["-Xbcj", "arm"] if selected["board_family"] != "am1" else []))
            root_bytes = runtime.regular_bytes(squash, 48 * 1024**2)
            current_release.check_rootfs_size(board, len(root_bytes))
            exports.verify_files(exports.squashfs_files(root_bytes), board, channel, version, pubkey, recipe)
            if selected["board_family"] == "am1":
                boot["uramdisk.image.gz"] = boot_assets.s9_ramdisk(root_bytes)
            fat = fat_image(stage, boot, selected["partitions"][0][1] * 512)
            configuration = stage / "mke2fs.conf"
            configuration.write_bytes(MKFS_CONFIG)
            with (stage / "data.ext4").open("xb") as stream:
                stream.truncate(selected["data_bytes"])
            # Buildroot builds host e2fsprogs (1.47.x) whose output/host/bin
            # shadows the container system tools inside the make recipe, and
            # >=1.47 gives SOURCE_DATE_EPOCH precedence over
            # E2FSPROGS_FAKE_TIME while Buildroot exports SOURCE_DATE_EPOCH
            # into recipes. Pin the system tool AND the epoch under both
            # names so the pristine schema below holds on any base image.
            command("/usr/sbin/mke2fs", "-q", "-F", "-t", "ext4", "-b", "4096", "-I", "256", "-N", "4096", "-m", "0",
                    "-U", selected["data_uuid"], "-L", "DCENT_SD_DATA",
                    "-O", "none,has_journal,extent,filetype,sparse_super,large_file,extra_isize",
                    "-E", "lazy_itable_init=0,lazy_journal_init=0,root_owner=0:0,nodiscard,hash_seed=" + selected["data_uuid"], stage / "data.ext4",
                    env={**os.environ, "MKE2FS_CONFIG": str(configuration),
                         "E2FSPROGS_FAKE_TIME": str(boot_assets.EPOCH),
                         "SOURCE_DATE_EPOCH": str(boot_assets.EPOCH), "LC_ALL": "C"})
            command("/usr/sbin/e2fsck", "-f", "-n", stage / "data.ext4")
            inspect_pristine_ext4((stage / "data.ext4").read_bytes(), expected_uuid=selected["data_uuid"])
            image = stage / "dcentos-sd.img"
            mbr = bytearray(512)
            parts = [fat] + ([squash] if selected["board_family"] == "am2" else []) + [stage / "data.ext4"]
            with image.open("xb") as stream:
                stream.truncate(selected["image_bytes"])
                for index, ((start, count, kind), part) in enumerate(zip(selected["partitions"], parts)):
                    if part.stat().st_size > count * 512:
                        raise ValueError("native partition payload exceeds exact layout")
                    struct.pack_into("<B3sB3sII", mbr, 446 + index * 16, 128 if index == 0 else 0, b"\xfe\xff\xff", kind, b"\xfe\xff\xff", start, count)
                    stream.seek(start * 512)
                    with part.open("rb") as source:
                        shutil.copyfileobj(source, stream)
                mbr[510:] = b"\x55\xaa"
                stream.seek(0)
                stream.write(mbr)
            # Every partition is read back, including zero tail and pristine data.
            with image.open("rb") as stream:
                for (start, count, _), part in zip(selected["partitions"], parts):
                    stream.seek(start * 512)
                    actual = stream.read(count * 512)
                    expected = part.read_bytes()
                    if actual[:len(expected)] != expected or any(actual[len(expected):]):
                        raise ValueError("native image partition readback differs")
            document = {"schema": "dcentos.native-release-media/v1", "target": board,
                        "board_target": board, "image": producer.primary_artifact,
                        "image_size_bytes": image.stat().st_size, "image_sha256": pin(image)["sha256"],
                        "boot_artifacts_complete": True, "requires_sd_present": True,
                        "nand_writes": False, "physical_qualification": "pending",
                        "partitions": selected["partitions"],
                        "artifacts": {**{name: {"bytes": len(value), "sha256": hashlib.sha256(value).hexdigest()} for name, value in boot.items()},
                                      "rootfs.squashfs": pin(squash), "data.ext4": pin(stage / "data.ext4")}}
            Path(str(image) + ".manifest.json").write_text(json.dumps(document, sort_keys=True, indent=2) + "\n", encoding="utf-8", newline="\n")
            layout, ids = selected["partitions"], {"data_uuid": selected["data_uuid"]}
        manifest = Path(str(image) + ".manifest.json")
        document = json.loads(manifest.read_text(encoding="utf-8"))
        document.update(schema="dcentos.native-release-media/v1", target=board, board_target=board,
                        image=producer.primary_artifact, version=version, channel=channel, hardware_recipe=recipe,
                        install_scope="external_media_boot", partitions=layout, **ids)
        document["artifacts"]["boot.vfat"] = pin(stage / "boot.vfat")
        manifest.write_text(json.dumps(document, sort_keys=True, indent=2) + "\n", encoding="utf-8", newline="\n")
        exports.export_artifact_runtime(image, pubkey, board, channel, version, recipe, artifact_kind="native-sd-image")
        for suffix in (".manifest.json", ".runtime-image.json", ".runtime-image.sig", ""):
            os.replace(Path(str(image) + suffix), Path(str(destination) + suffix))
        readme = images / "TESTER_README.txt"
        if readme.is_symlink() or (readme.exists() and not readme.is_file()):
            raise ValueError("native media README destination must be a regular path")
        # SD-ADV-H1: procedural per-rail README — selector step + exact write
        # command + exact signature-verification command, bound to this
        # image's name and SHA (the release gate checks the same needles).
        readme.write_text(
            tester_readme_text(board, destination.name, document["image_sha256"]),
            encoding="utf-8", newline="\n")
    return destination


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("preflight", "prepare-root", "assemble"))
    parser.add_argument("--rootfs", type=Path)
    parser.add_argument("--board-target")
    parser.add_argument("--binaries", type=Path)
    parser.add_argument("--images", type=Path)
    parser.add_argument("--boot-inputs", type=Path)
    args = parser.parse_args()
    try:
        if args.action == "preflight":
            # Import the independent reader now, before any expensive compiler
            # step, including its cryptography and Python 3.10 TOML dependency.
            from dcent_toolbox.core.current_native_release import validate_current_native_release
            from native_zynq_sd.current_release import TARGETS
            if PROJECT != WORKSPACE / "DCENT_OS_Antminer":
                raise ValueError("native source requires canonical DCENT_OS_Antminer workspace ancestry")
            for board in TARGETS:
                current_release.source_assets(WORKSPACE, board)
            assert callable(validate_current_native_release)
            print(f"Native dependencies and {len(TARGETS)} exact current source profiles verified")
            return 0
        if args.rootfs is None or args.board_target is None:
            raise ValueError("--rootfs and --board-target required for native composition")
        if args.action == "prepare-root":
            if args.binaries is None:
                raise ValueError("--binaries required for native root preparation")
            print(json.dumps(prepare_root(args.rootfs, args.board_target, args.binaries), sort_keys=True))
        else:
            if args.images is None or args.boot_inputs is None:
                raise ValueError("--images and --boot-inputs required for native assembly")
            print(assemble(args.rootfs, args.images, args.board_target, args.boot_inputs))
        return 0
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print(f"ERROR: native SD release: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

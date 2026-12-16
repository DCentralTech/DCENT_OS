#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Behavior and image-wiring tests for the S21 persistent /data owner."""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest


PROJECT = Path(__file__).resolve().parents[1]
BOARD = (
    PROJECT
    / "br2_external_dcentos"
    / "board"
    / "amlogic"
    / "am3-s21"
)
HELPER = BOARD / "rootfs-overlay/usr/sbin/dcent-s21-data-mount"


def _write_line(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="ascii", newline="\n") as handle:
        handle.write(value + "\n")


def _shell_path(path: Path) -> str:
    return path.absolute().as_posix()


def _run_host(
    argv: list[str], variables: dict[str, str]
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C", **variables},
        text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        check=False, timeout=10,
    )


class MountFixture:
    def __init__(self, root: Path, *, mounted: bool = True) -> None:
        self.root = root
        self.proc_mtd = root / "proc-mtd"
        self.mtd_sysfs = root / "sys/class/mtd"
        self.ubi_sysfs = root / "sys/class/ubi"
        self.dev_root = root / "dev"
        self.mountinfo = root / "mountinfo"
        self.data_dir = root / "data"
        self.release_marker = root / "etc/dcentos/release-image"
        self.board_target = root / "etc/dcentos/board_target"
        self.platform = root / "etc/dcentos/platform"
        self.refuse_command = root / "forbidden-host-command"
        self.refuse_command.write_text(
            "#!/bin/sh\nprintf 'unexpected physical-tool fallback\\n' >&2\nexit 97\n",
            encoding="ascii",
        )
        self.refuse_command.chmod(0o755)
        self.data_dir.mkdir(parents=True)
        self.dev_root.mkdir(parents=True)
        self.ubi_sysfs.mkdir(parents=True)
        with self.proc_mtd.open("w", encoding="ascii", newline="\n") as handle:
            handle.write(
                'dev:    size   erasesize  name\n'
                'mtd0: 00200000 00020000 "bootloader"\n'
                'mtd1: 00800000 00020000 "tpl"\n'
                'mtd2: 03200000 00020000 "stock_system"\n'
                'mtd3: 00500000 00020000 "stock_config"\n'
                'mtd4: 02000000 00020000 "overlay"\n'
                'mtd5: 09900000 00020000 "system"\n'
            )
        _write_line(self.mtd_sysfs / "mtd4/name", "overlay")
        _write_line(self.mtd_sysfs / "mtd4/size", "33554432")
        _write_line(self.mtd_sysfs / "mtd4/erasesize", "131072")
        _write_line(self.ubi_sysfs / "ubi2/mtd_num", "4")
        _write_line(self.ubi_sysfs / "ubi2_0/name", "overlay")
        _write_line(self.ubi_sysfs / "ubi2_0/type", "dynamic")
        _write_line(self.ubi_sysfs / "ubi2_0/dev", "248:1")
        (self.dev_root / "ubi2_0").write_bytes(b"")
        self.release_marker.parent.mkdir(parents=True, exist_ok=True)
        with self.release_marker.open("w", encoding="ascii", newline="\n") as handle:
            handle.write(
                "# DCENT_OS PRODUCTION/RELEASE image marker.\n"
                "# Presence => dashboard/API require a password; the freedom-first\n"
                "# passwordless opt-out is DISABLED and root SSH password login is\n"
                "# locked. Built with DCENT_RELEASE_IMAGE=1. Do not hand-create.\n"
                "release_image=1\n"
            )
        _write_line(self.board_target, "am3-s21")
        _write_line(self.platform, "am3-aml-s21")
        with self.mountinfo.open("w", encoding="ascii", newline="\n") as handle:
            handle.write(self.expected_mount_record() if mounted else "")

    @property
    def node(self) -> Path:
        return self.dev_root / "ubi2_0"

    def expected_mount_record(self) -> str:
        return (
            f"36 25 0:32 / {_shell_path(self.data_dir)} "
            "rw,nosuid,nodev,noexec,relatime - ubifs "
            f"{_shell_path(self.node)} rw,assert=read-only\n"
        )

    def environment(self) -> dict[str, str]:
        return {
            "DCENT_S21_DATA_TEST_MODE": "1",
            "DCENT_S21_UBIATTACH_BIN": _shell_path(self.refuse_command),
            "DCENT_S21_MOUNT_BIN": _shell_path(self.refuse_command),
            "DCENT_S21_PROC_MTD": _shell_path(self.proc_mtd),
            "DCENT_S21_MTD_SYSFS": _shell_path(self.mtd_sysfs),
            "DCENT_S21_UBI_SYSFS": _shell_path(self.ubi_sysfs),
            "DCENT_S21_DEV_ROOT": _shell_path(self.dev_root),
            "DCENT_S21_MOUNTINFO": _shell_path(self.mountinfo),
            "DCENT_S21_DATA_DIR": _shell_path(self.data_dir),
            "DCENT_S21_RELEASE_MARKER": _shell_path(self.release_marker),
            "DCENT_S21_BOARD_TARGET_FILE": _shell_path(self.board_target),
            "DCENT_S21_PLATFORM_FILE": _shell_path(self.platform),
        }

    def run(self, action: str = "verify") -> subprocess.CompletedProcess[str]:
        return _run_host(
            ["/bin/sh", _shell_path(HELPER), action], self.environment()
        )


def test_exact_existing_overlay_mount_is_admitted(tmp_path: Path) -> None:
    fixture = MountFixture(tmp_path)
    result = fixture.run()
    assert result.returncode == 0, result.stderr
    assert "VERIFIED mtd4 -> ubi2_0 -> /data" in result.stdout


@pytest.mark.parametrize(
    ("mutation", "reason"),
    [
        ("mtd-size", "geometry"),
        ("duplicate-mtd", "count"),
        ("foreign-map", "six-MTD"),
        ("marker-extra", "line count"),
        ("wrong-volume-name", "name"),
        ("static-volume", "type"),
        ("extra-volume", "exactly one"),
        ("ambiguous-attachment", "one exact"),
        ("wrong-filesystem", "UBIFS"),
        ("wrong-source", "admitted UBI"),
        ("read-only", "lacks rw"),
        ("exec-enabled", "lacks noexec"),
    ],
)
def test_identity_and_mount_ambiguity_fail_closed(
    tmp_path: Path,
    mutation: str,
    reason: str,
) -> None:
    fixture = MountFixture(tmp_path)
    if mutation == "mtd-size":
        _fixture_body = fixture.proc_mtd.read_text().replace('02000000', '02100000')
        with fixture.proc_mtd.open("w", encoding="ascii", newline="\n") as handle:
            handle.write(_fixture_body)
    elif mutation == "duplicate-mtd":
        with fixture.proc_mtd.open("a", encoding="ascii", newline="\n") as handle:
            handle.write('mtd4: 02000000 00020000 "overlay"\n')
    elif mutation == "foreign-map":
        _fixture_body = fixture.proc_mtd.read_text().replace('mtd3: 00500000 00020000 "stock_config"', 'mtd3: 00600000 00020000 "stock_config"')
        with fixture.proc_mtd.open("w", encoding="ascii", newline="\n") as handle:
            handle.write(_fixture_body)
    elif mutation == "marker-extra":
        _fixture_body = fixture.release_marker.read_text() + 'release_ready=true\n'
        with fixture.release_marker.open("w", encoding="ascii", newline="\n") as handle:
            handle.write(_fixture_body)
    elif mutation == "wrong-volume-name":
        _write_line(fixture.ubi_sysfs / "ubi2_0/name", "nvdata")
    elif mutation == "static-volume":
        _write_line(fixture.ubi_sysfs / "ubi2_0/type", "static")
    elif mutation == "extra-volume":
        _write_line(fixture.ubi_sysfs / "ubi2_1/name", "extra")
    elif mutation == "ambiguous-attachment":
        _write_line(fixture.ubi_sysfs / "ubi3/mtd_num", "4")
    elif mutation == "wrong-filesystem":
        with fixture.mountinfo.open("w", encoding="ascii", newline="\n") as handle:
            handle.write(fixture.expected_mount_record().replace(" - ubifs ", " - tmpfs "))
    elif mutation == "wrong-source":
        with fixture.mountinfo.open("w", encoding="ascii", newline="\n") as handle:
            handle.write(fixture.expected_mount_record().replace("ubi2_0 rw", "ubi9_0 rw"))
    elif mutation == "read-only":
        with fixture.mountinfo.open("w", encoding="ascii", newline="\n") as handle:
            handle.write(
                fixture.expected_mount_record().replace(
                    "rw,nosuid,nodev,noexec", "ro,nosuid,nodev,noexec"
                )
            )
    elif mutation == "exec-enabled":
        with fixture.mountinfo.open("w", encoding="ascii", newline="\n") as handle:
            handle.write(
                fixture.expected_mount_record().replace(
                    "rw,nosuid,nodev,noexec", "rw,nosuid,nodev"
                )
            )
    else:  # pragma: no cover - parameter table is exhaustive
        raise AssertionError(mutation)

    result = fixture.run()
    assert result.returncode != 0
    assert reason in result.stderr


def test_start_mounts_only_the_preexisting_admitted_volume(tmp_path: Path) -> None:
    fixture = MountFixture(tmp_path, mounted=False)
    fake_mount = tmp_path / "fake-mount"
    with fake_mount.open("w", encoding="ascii", newline="\n") as handle:
        handle.write(
            "#!/bin/sh\n"
            "[ \"$1\" = -t ] && [ \"$2\" = ubifs ] || exit 91\n"
            "[ \"$3\" = -o ] && [ \"$4\" = rw,nosuid,nodev,noexec ] || exit 92\n"
            "[ \"$5\" = \"$DCENT_S21_EXPECT_NODE\" ] || exit 93\n"
            "[ \"$6\" = \"$DCENT_S21_DATA_DIR\" ] || exit 94\n"
            "printf '%s\\n' \"$DCENT_S21_EXPECT_RECORD\" > \"$DCENT_S21_MOUNTINFO\"\n"
        )
    fake_mount.chmod(0o755)
    env = fixture.environment()
    env["DCENT_S21_MOUNT_BIN"] = _shell_path(fake_mount)
    env["DCENT_S21_EXPECT_NODE"] = _shell_path(fixture.node)
    env["DCENT_S21_EXPECT_RECORD"] = fixture.expected_mount_record().rstrip("\n")
    result = _run_host(
        ["/bin/sh", _shell_path(HELPER), "start"], env
    )
    assert result.returncode == 0, result.stderr
    assert fixture.mountinfo.read_text(encoding="ascii") == fixture.expected_mount_record()


def test_start_attaches_only_exact_mtd4_then_mounts_existing_volume(tmp_path: Path) -> None:
    fixture = MountFixture(tmp_path, mounted=False)
    shutil.rmtree(fixture.ubi_sysfs)
    fixture.ubi_sysfs.mkdir(parents=True)
    (fixture.dev_root / "ubi2_0").unlink()
    fake_attach = tmp_path / "fake-ubiattach"
    with fake_attach.open("w", encoding="ascii", newline="\n") as handle:
        handle.write(
            "#!/bin/sh\n"
            "[ \"$1\" = -m ] && [ \"$2\" = 4 ] || exit 81\n"
            "mkdir -p \"$DCENT_S21_UBI_SYSFS/ubi7\" "
            "\"$DCENT_S21_UBI_SYSFS/ubi7_0\"\n"
            "printf '4\\n' > \"$DCENT_S21_UBI_SYSFS/ubi7/mtd_num\"\n"
            "printf 'overlay\\n' > \"$DCENT_S21_UBI_SYSFS/ubi7_0/name\"\n"
            "printf 'dynamic\\n' > \"$DCENT_S21_UBI_SYSFS/ubi7_0/type\"\n"
            "printf '248:1\\n' > \"$DCENT_S21_UBI_SYSFS/ubi7_0/dev\"\n"
            ": > \"$DCENT_S21_DEV_ROOT/ubi7_0\"\n"
        )
    fake_attach.chmod(0o755)
    fake_mount = tmp_path / "fake-mount"
    with fake_mount.open("w", encoding="ascii", newline="\n") as handle:
        handle.write(
            "#!/bin/sh\n"
            "[ \"$1\" = -t ] && [ \"$2\" = ubifs ] || exit 91\n"
            "[ \"$3\" = -o ] && [ \"$4\" = rw,nosuid,nodev,noexec ] || exit 92\n"
            "[ \"$5\" = \"$DCENT_S21_EXPECT_NODE\" ] || exit 93\n"
            "printf '%s\\n' \"$DCENT_S21_EXPECT_RECORD\" > \"$DCENT_S21_MOUNTINFO\"\n"
        )
    fake_mount.chmod(0o755)
    expected_node = fixture.dev_root / "ubi7_0"
    expected_record = fixture.expected_mount_record().replace(
        _shell_path(fixture.node), _shell_path(expected_node)
    )
    env = fixture.environment()
    env["DCENT_S21_UBIATTACH_BIN"] = _shell_path(fake_attach)
    env["DCENT_S21_MOUNT_BIN"] = _shell_path(fake_mount)
    env["DCENT_S21_EXPECT_NODE"] = _shell_path(expected_node)
    env["DCENT_S21_EXPECT_RECORD"] = expected_record.rstrip("\n")
    result = _run_host(
        ["/bin/sh", _shell_path(HELPER), "start"], env
    )
    assert result.returncode == 0, result.stderr
    assert "ubi7_0" in result.stdout
    assert fixture.mountinfo.read_text(encoding="ascii") == expected_record


def test_unknown_media_is_refused_before_ubiattach(tmp_path: Path) -> None:
    fixture = MountFixture(tmp_path, mounted=False)
    _fixture_body = fixture.proc_mtd.read_text().replace('mtd3: 00500000 00020000 "stock_config"', 'mtd3: 00600000 00020000 "stock_config"')
    with fixture.proc_mtd.open("w", encoding="ascii", newline="\n") as handle:
        handle.write(_fixture_body)
    shutil.rmtree(fixture.ubi_sysfs)
    fixture.ubi_sysfs.mkdir(parents=True)
    attach_called = tmp_path / "attach-called"
    fake_attach = tmp_path / "fake-ubiattach"
    with fake_attach.open("w", encoding="ascii", newline="\n") as handle:
        handle.write(
            "#!/bin/sh\n"
            f": > {shlex.quote(_shell_path(attach_called))}\n"
        )
    fake_attach.chmod(0o755)
    env = fixture.environment()
    env["DCENT_S21_UBIATTACH_BIN"] = _shell_path(fake_attach)
    result = _run_host(
        ["/bin/sh", _shell_path(HELPER), "start"], env
    )
    assert result.returncode != 0
    assert "six-MTD" in result.stderr
    assert not attach_called.exists()


def test_mount_owner_contains_no_media_creation_or_write_primitive() -> None:
    source = HELPER.read_text(encoding="utf-8")
    executable = "\n".join(
        line for line in source.splitlines() if not line.lstrip().startswith("#")
    )
    for forbidden in (
        "ubiformat",
        "ubimkvol",
        "ubirmvol",
        "ubidetach",
        "flash_erase",
        "nandwrite",
        "nanddump",
        "mkfs",
        " dd ",
    ):
        assert forbidden not in executable
    assert '"$UBIATTACH_BIN" -m "$EXPECTED_MTD_INDEX"' in executable
    assert (
        '"$MOUNT_BIN" -t ubifs -o rw,nosuid,nodev,noexec '
        '"$_dcent_node" "$DATA_DIR"'
    ) in executable


def test_image_orders_and_packages_the_exact_mount_owner() -> None:
    init = BOARD / "rootfs-overlay/etc/init.d"
    assert (init / "S38s21-data").is_file()
    assert "S38s21-data" < "S49s21-persistent-access" < "S50dropbear"
    post_build = (BOARD / "post-build.sh").read_text(encoding="utf-8")
    post_image = (BOARD.parent / "post-image-family.sh").read_text(encoding="utf-8")
    defconfig = (
        PROJECT / "br2_external_dcentos/configs/dcentos_am3_s21_defconfig"
    ).read_text(encoding="utf-8")
    assert "usr/sbin/dcent-s21-data-mount" in post_build
    assert "etc/init.d/S38s21-data" in post_build
    assert 'require_rootfs_path "etc/init.d/S38s21-data"' in post_image
    assert 'require_rootfs_path "usr/sbin/dcent-s21-data-mount"' in post_image
    assert 'require_rootfs_path "usr/sbin/ubiattach"' in post_image
    assert "BR2_PACKAGE_MTD_UBIATTACH=y" in defconfig


@pytest.mark.parametrize("target", ["am3-s21pro", "am3-s21xp", "am3-s19k", "am3-s21plus"])
def test_no_sibling_alias_reaches_attach(tmp_path: Path, target: str) -> None:
    fixture = MountFixture(tmp_path, mounted=False)
    _write_line(fixture.board_target, target)
    called = tmp_path / "attach-called"
    stub = tmp_path / "attach"
    stub.write_text(f"#!/bin/sh\n: > {shlex.quote(_shell_path(called))}\n", encoding="ascii")
    stub.chmod(0o755)
    env = fixture.environment()
    env["DCENT_S21_UBIATTACH_BIN"] = _shell_path(stub)
    result = _run_host(["/bin/sh", _shell_path(HELPER), "start"], env)
    assert result.returncode != 0
    assert "board_target" in result.stderr
    assert not called.exists()


def test_current_development_without_release_marker_stays_refused(tmp_path: Path) -> None:
    fixture = MountFixture(tmp_path)
    fixture.release_marker.unlink()
    result = fixture.run()
    assert result.returncode != 0
    assert "release-image marker" in result.stderr
    assert not any(fixture.data_dir.iterdir())


@pytest.mark.parametrize("kind", ["symlink", "hardlink"])
def test_release_marker_indirection_is_not_authority(tmp_path: Path, kind: str) -> None:
    fixture = MountFixture(tmp_path)
    original = fixture.release_marker.read_bytes()
    fixture.release_marker.unlink()
    other = tmp_path / "foreign-marker"
    other.write_bytes(original)
    if kind == "symlink":
        fixture.release_marker.symlink_to(other)
    else:
        os.link(other, fixture.release_marker)
    assert fixture.environment()["DCENT_S21_RELEASE_MARKER"] == str(fixture.release_marker)
    result = fixture.run()
    assert result.returncode != 0
    assert "release-image marker" in result.stderr


class AccessFixture:
    """Authored HOST paths/commands only; never actual SSH, key or mount tools."""

    def __init__(self, root: Path) -> None:
        self.root = root
        for name in ("etc/init.d", "etc/default", "etc/dcentos", "usr/sbin", "usr/bin", "data", "root", "var/run"):
            (root / name).mkdir(parents=True, exist_ok=True)
        self.calls = root / "calls"
        self.log = shlex.quote(_shell_path(self.calls))
        for name in ("S49s21-persistent-access", "S50dropbear"):
            body = (BOARD / "rootfs-overlay/etc/init.d" / name).read_text()
            roots = ("/usr/bin/dropbearkey", "/usr/sbin", "/var/run", "/etc", "/data", "/root")
            pattern = "|".join(re.escape(value) for value in roots)
            body = re.sub(pattern, lambda match: _shell_path(root / match.group().lstrip("/")), body)
            path = root / "etc/init.d" / name
            path.write_text(body, encoding="ascii")
            path.chmod(0o755)
        self.owner = root / "usr/sbin/dcent-s21-data-mount"
        self.owner.write_text("#!/bin/sh\n[ \"$1\" = verify ] || exit 87\nexit 0\n", encoding="ascii")
        self.owner.chmod(0o755)
        key = root / "usr/bin/dropbearkey"
        key.write_text(
            f"#!/bin/sh\nprintf 'key %s\\n' \"$*\" >> {self.log}\n"
            "if [ \"$1\" = -t ]; then [ \"$2\" = ed25519 ] && [ \"$3\" = -f ] || exit 88; printf 'AUTHORED HOST KEY FIXTURE\\n' > \"$4\"; fi\n",
            encoding="ascii",
        )
        key.chmod(0o755)
        self.bin = root / "bin"
        self.bin.mkdir()
        daemon = self.bin / "start-stop-daemon"
        daemon.write_text(f"#!/bin/sh\nprintf 'daemon %s\\n' \"$*\" >> {self.log}\n", encoding="ascii")
        daemon.chmod(0o755)
        # An authored marker fixture is source input to the tests only. It is
        # never copied to a product image and supplies no real release authority.
        (root / "etc/dcentos/release-image").write_text("AUTHORED TEST ONLY\n", encoding="ascii")

    def run(self, name: str, action: str = "start") -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["/bin/sh", str(self.root / "etc/init.d" / name), action],
            env={"PATH": str(self.bin) + ":/usr/bin:/bin", "LC_ALL": "C"},
            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=5, check=False,
        )


def test_pre_enrollment_namespace_has_no_bootstrap_deadlock_or_ssh_launch(tmp_path: Path) -> None:
    fixture = AccessFixture(tmp_path)
    result = fixture.run("S49s21-persistent-access")
    assert result.returncode == 0, result.stderr
    link = tmp_path / "root/.ssh/authorized_keys"
    assert link.is_symlink()
    assert os.readlink(link) == str(tmp_path / "data/dcent/authorized_keys")
    assert not fixture.calls.exists()
    assert not (tmp_path / "data/dcent/dropbear/dropbear_ed25519_host_key").exists()
    result = fixture.run("S50dropbear")
    assert result.returncode == 0
    assert "locked-release-image" in result.stdout
    assert not fixture.calls.exists()


def test_owner_refusal_stops_namespace_preparation(tmp_path: Path) -> None:
    fixture = AccessFixture(tmp_path)
    fixture.owner.write_text("#!/bin/sh\nexit 1\n", encoding="ascii")
    result = fixture.run("S49s21-persistent-access")
    assert result.returncode != 0
    assert not (tmp_path / "root/.ssh/authorized_keys").is_symlink()
    assert not fixture.calls.exists()


def test_key_only_activation_keeps_password_and_optout_semantics(tmp_path: Path) -> None:
    fixture = AccessFixture(tmp_path)
    assert fixture.run("S49s21-persistent-access").returncode == 0
    keyfile = tmp_path / "data/dcent/authorized_keys"
    keyfile.write_text("AUTHORED PUBLIC KEY GATE FIXTURE\n", encoding="ascii")
    result = fixture.run("S50dropbear")
    assert result.returncode == 0, result.stderr
    records = fixture.calls.read_text().splitlines()
    assert sum(row.startswith("daemon ") for row in records) == 1
    assert " -- -s -r " in next(row for row in records if row.startswith("daemon "))
    assert (tmp_path / "data/dcent/dropbear/dropbear_ed25519_host_key").stat().st_mode & 0o777 == 0o600
    before = fixture.calls.read_bytes()
    (tmp_path / "data/dcent/.ssh-disabled").write_bytes(b"")
    result = fixture.run("S50dropbear")
    assert result.returncode == 0 and "disabled-by-opt-out" in result.stdout
    assert fixture.calls.read_bytes() == before

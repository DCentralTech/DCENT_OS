"""Verify that the T21 package check reads the staged ramdisk itself."""

import gzip
from pathlib import Path
import shutil
import subprocess
import sys

import pytest


BOARD = Path(__file__).resolve().parents[1] / "br2_external_dcentos/board/amlogic/am3-t21"
EARLY_INIT = "etc/dcentos-early-init.sh"
PID_ONE = "sbin/init"
SUPERVISOR = "etc/init.d/S82dcentrald"
DAEMON = "usr/local/bin/dcentrald"
FOREIGN_ROLES = (
    "etc/init.d/S45persistent",
    "usr/libexec/dcentos/classic-aml-storage.py",
    "usr/libexec/dcentos/classic-native-boot.py",
    "usr/sbin/revert_to_stock_am3_aml_s19jpro.sh",
    "usr/sbin/lib/am3_geometry.sh",
)


@pytest.mark.parametrize("change", [None, "stale supervisor", "non-executable supervisor", "sibling identity",
                                    "stale daemon", "stale early init", "stale pid1",
                                    pytest.param("stale busybox", id="stale-busybox"),
                                    pytest.param("wrong shell", id="wrong-shell"), *FOREIGN_ROLES])
def test_exact_t21_management_root(tmp_path, change):
    if not shutil.which("cpio") or not shutil.which("mkimage"):
        pytest.skip("Buildroot host ramdisk tools are unavailable")
    target = tmp_path / "tree"
    installed = {
        "bin/busybox": (b"current first-party BusyBox fixture\n", 0o755),
        EARLY_INIT: ((BOARD.parent / "rootfs-overlay" / EARLY_INIT).read_bytes(), 0o755),
        PID_ONE: (b"current first-party PID 1 fixture\n", 0o755),
        SUPERVISOR: ((BOARD.parent / "rootfs-overlay" / SUPERVISOR).read_bytes(), 0o755),
        "etc/dcentrald.toml": ((BOARD / "rootfs-overlay/etc/dcentrald.toml").read_bytes(), 0o644),
        "etc/dcentos-platform": (b"am3-aml-t21\n", 0o644),
        "etc/dcentos/platform": (b"am3-aml-t21\n", 0o644),
        "etc/dcentos/board_family": (b"am3-aml-t21\n", 0o644),
        "etc/dcentos/board_target": (b"am3-t21\n", 0o644),
        "etc/dcentos/mutation_policy": (b"boot-safeoff\ndaemon-hardware\nota-storage\n", 0o644),
        DAEMON: (b"current first-party daemon fixture\n", 0o755),
    }
    for name, (body, mode) in installed.items():
        path = target / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
        path.chmod(mode)
    (target / "bin/sh").symlink_to("busybox")
    replacements = {
        "stale busybox": ("bin/busybox", b"stale BusyBox fixture\n", 0o755),
        "stale supervisor": (SUPERVISOR, b"#!/bin/sh\nexit 1\n", 0o755),
        "non-executable supervisor": (SUPERVISOR, installed[SUPERVISOR][0], 0o644),
        "sibling identity": ("etc/dcentos/board_target", b"am3-s21\n", 0o644),
        "stale daemon": (DAEMON, b"stale first-party daemon fixture\n", 0o755),
        "stale early init": (EARLY_INIT, b"#!/bin/sh\nexit 1\n", 0o755),
        "stale pid1": (PID_ONE, b"stale first-party PID 1 fixture\n", 0o755),
    }
    for role in FOREIGN_ROLES:
        replacements[role] = (role, b"unexpected Classic AML storage owner\n", 0o755)
    archive_tree = tmp_path / "archive"
    shutil.copytree(target, archive_tree, symlinks=True)
    if change == "wrong shell":
        name = "bin/sh"
        (archive_tree / name).unlink()
        (archive_tree / name).symlink_to("../usr/bin/sh")
    elif change is not None:
        name, body, mode = replacements[change]
        path = archive_tree / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
        path.chmod(mode)

    names = b"".join(str(path.relative_to(archive_tree)).encode() + b"\0" for path in sorted(archive_tree.rglob("*")))
    cpio = subprocess.run(["cpio", "-o", "--quiet", "--null", "-H", "newc", "--owner=0:0"],
                          cwd=archive_tree, input=names, capture_output=True, check=True).stdout
    compressed = tmp_path / "rootfs.cpio.gz"
    compressed.write_bytes(gzip.compress(cpio, mtime=0))
    image = tmp_path / "root.uimage"
    subprocess.run(["mkimage", "-A", "arm64", "-O", "linux", "-T", "ramdisk", "-C", "gzip",
                    "-d", compressed, image], capture_output=True, check=True)
    result = subprocess.run([sys.executable, BOARD / "verify-management-root.py", target, image],
                            capture_output=True, text=True)
    if change is None:
        assert result.returncode == 0, result.stderr
    else:
        assert result.returncode != 0
        assert name in result.stderr


@pytest.fixture
def t21_actions(tmp_path):
    import re

    # Exercise the standalone management-only refusal template used for
    # uncaptured Amlogic management-only models (amlogic-s21imm, etc.).
    supervisor = BOARD.parent / "management-only-S82dcentrald"
    script = tmp_path / "S82dcentrald"
    script.write_text(re.sub(r"(?<![a-zA-Z0-9_/])/(?:var|usr|proc|sys|data|etc|tmp|run|dev)(?=[^a-zA-Z0-9_.-]|$)",
                             lambda match: str(tmp_path) + match[0], supervisor.read_text()))
    script.chmod(0o755)
    for directory in ("run", "var/run", "dev", "data/dcent", "proc/1", "etc/dcentos", "bin", "usr/local/bin"):
        (tmp_path / directory).mkdir(parents=True, exist_ok=True)
    (tmp_path / "proc/1/comm").write_text("init\n")
    for name in ("etc/dcentos/board_target", "etc/dcentos-platform",
                 "etc/dcentos/mutation_policy", "etc/dcentrald.toml"):
        shutil.copy(BOARD / "rootfs-overlay" / name, tmp_path / name)
    shutil.copy(tmp_path / "etc/dcentos-platform", tmp_path / "etc/dcentos/platform")
    helper = "usr/libexec/dcentos/mutation-policy.sh"
    (tmp_path / helper).parent.mkdir(parents=True)
    shutil.copy(BOARD.parent / "rootfs-overlay" / helper, tmp_path / helper)
    for command, body in {
        "stat": ('case "$2" in %u:%a:%h) echo 0:644:1 ;; %u) echo 0 ;; %a) echo 644 ;; '
                 '%h) echo 1 ;; *) exec /usr/bin/stat "$@" ;; esac'),
        "start-stop-daemon": 'echo "$*" >> "$JOURNAL"; exit 1',
    }.items():
        path = tmp_path / "bin" / command
        path.write_text("#!/bin/sh\n" + body + "\n")
        path.chmod(0o755)

    journal = tmp_path / "daemon-actions"
    env = {"PATH": str(tmp_path / "bin") + ":/usr/bin:/bin", "JOURNAL": str(journal)}

    def action(name):
        return subprocess.run(["/bin/sh", script, name], env=env, capture_output=True, text=True, timeout=3)

    return action, journal


def test_t21_without_durable_backing_never_launches(t21_actions):
    action, journal = t21_actions
    for name in ("start", "restart"):
        assert action(name).returncode != 0
    assert not journal.exists(), "unqualified storage admitted a daemon launch"


def test_t21_without_durable_backing_preserves_unknown_owner(t21_actions, tmp_path):
    action, journal = t21_actions
    assert action("stop").returncode == 0, "empty-owner stop must succeed without hardware mutation"
    assert action("status").returncode != 0
    for name in ("safety", "boot-safety"):
        assert action(name).returncode != 0, "software cannot claim hardware safe-off"

    owner = tmp_path / "proc/27"
    owner.mkdir()
    (owner / "comm").write_text("dcentrald\n")
    assert action("stop").returncode != 0, "live owner must retain unresolved disposition"
    (owner / "comm").write_text("renamed-worker\n")
    daemon = tmp_path / "usr/local/bin/dcentrald"
    daemon.write_text("daemon inode fixture\n")
    (owner / "exe").symlink_to(daemon)
    assert action("stop").returncode != 0, "exact executable must survive a renamed task"
    (tmp_path / "proc/1/comm").unlink()
    assert action("stop").returncode != 0, "unreadable process table cannot prove a clean stop"
    assert not journal.exists(), "no unqualified process can be launched or signalled"

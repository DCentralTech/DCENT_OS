#!/usr/bin/env python3
"""Pin the /dev mount sequence of shipped early-init (wave-8 M1 defect D2).

Defect class this pins (K1 twin finding D2, drop-1 amlogic capsules): a
tmpfs mounted OVER an already-live devtmpfs on /dev shadows every
kernel-created device node, so /dev/ttyS*, /dev/i2c-*, /dev/mtd*,
/dev/gpiochip* never materialize in the final namespace. On amlogic the
culprit was dcentos-init's built-in fallback (it blind-mounts a 512k tmpfs
on /dev) running because the image shipped no /etc/dcentos-early-init.sh;
the fix ships a devtmpfs-aware early-init in the shared amlogic overlay so
the script path is taken instead.

What is pinned here:
  1. every am3-family defconfig's composed overlay chain ships an
     etc/dcentos-early-init.sh (the fallback never runs on those lanes);
  2. the shared amlogic early-init NEVER stacks a tmpfs (or anything) over a
     live devtmpfs — exercised functionally against fixture mount tables
     with shimmed mount/mknod/mkdir/ln/ip/hostname;
  3. any shipped early-init that mounts tmpfs on /dev is either guarded
     (devtmpfs-first / mount-table check) or registered below as a
     no-devtmpfs-kernel lane, where the tmpfs is LOAD-BEARING (the pinned
     BraiinsOS 4.4.0-xilinx Zynq donor has CONFIG_DEVTMPFS unset).
"""
from __future__ import annotations

import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
DCENTOS_ROOT = REPO_ROOT / "projects" / "dcentos"
BR2_EXTERNAL = DCENTOS_ROOT / "br2_external_dcentos"
CONFIGS_DIR = BR2_EXTERNAL / "configs"
BOARD_DIR = BR2_EXTERNAL / "board"
AMLOGIC_EARLY_INIT = BOARD_DIR / "amlogic/rootfs-overlay/etc/dcentos-early-init.sh"

# Lanes whose KERNELS have no devtmpfs: mounting tmpfs on /dev there is the
# only way /dev can exist and CANNOT double-mount. Each must still create
# /dev/console after the tmpfs mount (the load-bearing minimal node).
NO_DEVTMPFS_KERNEL_LANES = {
    "zynq/rootfs-overlay": "BraiinsOS 4.4.0-xilinx donor kernel: CONFIG_DEVTMPFS unset",
    "zynq/bm1391/rootfs-overlay": "BraiinsOS 4.4.0-xilinx donor kernel: CONFIG_DEVTMPFS unset",
    "zynq/bm1396/rootfs-overlay": "BraiinsOS 4.4.0-xilinx donor kernel: CONFIG_DEVTMPFS unset",
    "zynq/c43/rootfs-overlay": "BraiinsOS 4.4.0-xilinx donor kernel: CONFIG_DEVTMPFS unset",
    "zynq/native-sd/rootfs-overlay": "BraiinsOS 4.4.0-xilinx donor kernel: CONFIG_DEVTMPFS unset",
}

MOUNTS_DEVTMPFS_LIVE = (
    "rootfs / rootfs rw 0 0\n"
    "devtmpfs /dev devtmpfs rw,relatime,size=470268k 0 0\n"
    "proc /proc proc rw 0 0\n"
)
MOUNTS_NO_DEVTMPFS = (
    "rootfs / rootfs rw 0 0\n"
    "proc /proc proc rw 0 0\n"
)

PATH_LINE = "PATH=/usr/bin:/bin:/usr/sbin:/sbin"


def make_shims(directory: Path) -> Path:
    """Create logging shims for every external the early-init uses except
    grep (kept real so the guard reads the fixture mount table)."""
    log = directory / "shim.log"
    for name in ("mount", "mknod", "mkdir", "ln", "ip", "hostname"):
        shim = directory / name
        shim.write_text(
            "#!/bin/sh\n"
            f'printf \'%s \' "{name}" >> "{log}"\n'
            f'printf \'%s\\n\' "$*" >> "{log}"\n'
            "exit 0\n",
            encoding="utf-8",
        )
        shim.chmod(0o755)
    # mount decides success per fstype so tests can simulate kernels with
    # and without devtmpfs support. POSIX sh only — it must run under dash.
    mount = directory / "mount"
    mount.write_text(
        "#!/bin/sh\n"
        f'printf \'mount %s\\n\' "$*" >> "{log}"\n'
        'fstype=""; prev=""\n'
        'for arg in "$@"; do\n'
        '  if [ "$prev" = "-t" ]; then fstype="$arg"; fi\n'
        '  prev="$arg"\n'
        'done\n'
        'if [ "$fstype" = devtmpfs ] && [ "${SHIM_MOUNT_DEVTMPFS_FAIL:-0}" = 1 ]; then\n'
        '  exit 1\n'
        'fi\n'
        'exit 0\n',
        encoding="utf-8",
    )
    mount.chmod(0o755)
    return log


def run_amlogic_early_init(mounts_text: str, devtmpfs_mount_fails: bool):
    """Run the shared amlogic early-init against a fixture mount table with
    shimmed externals; return the shim log."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        shim_dir = tmp_path / "shims"
        shim_dir.mkdir()
        log = make_shims(shim_dir)
        fixture = tmp_path / "mounts"
        fixture.write_text(mounts_text, encoding="utf-8")
        source = AMLOGIC_EARLY_INIT.read_text(encoding="utf-8")
        self_check = unittest.TestCase()
        self_check.assertEqual(source.count(PATH_LINE), 1)
        prepared = source.replace(
            PATH_LINE, f"PATH={shim_dir}:/usr/bin:/bin:/usr/sbin:/sbin"
        )
        script = tmp_path / "early-init"
        script.write_text(prepared, encoding="utf-8")
        script.chmod(0o755)
        env = dict(
            os.environ,
            DCENT_PROC_MOUNTS=str(fixture),
            SHIM_MOUNT_DEVTMPFS_FAIL="1" if devtmpfs_mount_fails else "0",
        )
        result = subprocess.run(
            ["/bin/sh", str(script)], env=env, text=True,
            capture_output=True, timeout=30,
        )
        unittest.TestCase().assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return log.read_text(encoding="utf-8"), result.stdout + result.stderr


def mount_calls(log: str):
    """Parse the shim log into structured (fstype, target, raw) mount calls.

    The early-init's mount shapes are `mount -t F [-o O] F T` (source
    mirrors the fstype), so option values are consumed pairwise and the
    first remaining non-fstype token is the target.
    """
    calls = []
    for line in log.splitlines():
        if not line.startswith("mount "):
            continue
        tokens = line.split()[1:]
        fstype = None
        target = None
        index = 0
        while index < len(tokens):
            token = tokens[index]
            if token in ("-t", "-o") and index + 1 < len(tokens):
                if token == "-t":
                    fstype = tokens[index + 1]
                index += 2
                continue
            if fstype is not None and token == fstype:
                index += 1
                continue
            if target is None:
                target = token
            index += 1
        calls.append((fstype, target, line))
    return calls


SH_UNAVAILABLE = os.name == "nt"
SH_SKIP = "functional leg needs /bin/sh (Windows host limitation; run under WSL)"


class AmlogicEarlyInit(unittest.TestCase):
    @unittest.skipIf(SH_UNAVAILABLE, SH_SKIP)
    def test_script_is_posix_sh_with_lf_endings(self):
        data = AMLOGIC_EARLY_INIT.read_bytes()
        self.assertTrue(data.startswith(b"#!/bin/sh\n"))
        self.assertNotIn(b"\r\n", data)
        result = subprocess.run(
            ["/bin/sh", "-n", str(AMLOGIC_EARLY_INIT)],
            text=True, capture_output=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_every_am3_family_chain_ships_an_early_init(self):
        """dcentos-init only falls back to its blind tmpfs-over-/dev minimal
        environment when /etc/dcentos-early-init.sh is absent; every am3
        defconfig's composed overlay chain must therefore provide one."""
        for defconfig in sorted(CONFIGS_DIR.glob("dcentos_am3_*_defconfig")):
            parts = [(CONFIGS_DIR / "dcentos-common.fragment").read_text(encoding="utf-8")]
            if defconfig.name.startswith("dcentos_am3_") and not defconfig.name.startswith(
                "dcentos_am3_bb"
            ):
                parts.append(
                    (CONFIGS_DIR / "dcentos_am3_aml_common.fragment").read_text(encoding="utf-8")
                )
            parts.append(defconfig.read_text(encoding="utf-8"))
            composed = "\n".join(parts)
            chains = re.findall(r'^BR2_ROOTFS_OVERLAY="([^"]+)"', composed, re.M)
            self.assertTrue(chains, defconfig.name)
            found = False
            for chain in chains:
                for entry in chain.split():
                    path = Path(entry.replace("$(BR2_EXTERNAL_DCENTOS_PATH)", str(BR2_EXTERNAL)))
                    if (path / "etc/dcentos-early-init.sh").is_file():
                        found = True
            self.assertTrue(
                found,
                f"{defconfig.name}: no overlay in its chain ships "
                "etc/dcentos-early-init.sh — dcentos-init would run its "
                "fallback and stack a bare tmpfs over the live devtmpfs (D2)",
            )

    @unittest.skipIf(SH_UNAVAILABLE, SH_SKIP)
    def test_no_tmpfs_or_devtmpfs_stacked_over_live_devtmpfs(self):
        log, _ = run_amlogic_early_init(MOUNTS_DEVTMPFS_LIVE, devtmpfs_mount_fails=False)
        calls = mount_calls(log)
        self.assertTrue(calls)
        for fstype, target, raw in calls:
            self.assertNotEqual(
                target, "/dev",
                f"mount stacked on /dev despite the live devtmpfs: {raw}",
            )
        targets = {target for _, target, _ in calls}
        # The writable runtime areas are still provided (fallback parity).
        self.assertIn("/dev/pts", targets)
        self.assertIn("/tmp", targets)
        self.assertIn("/run", targets)

    @unittest.skipIf(SH_UNAVAILABLE, SH_SKIP)
    def test_missing_devtmpfs_is_mounted_not_overmounted(self):
        log, _ = run_amlogic_early_init(MOUNTS_NO_DEVTMPFS, devtmpfs_mount_fails=False)
        calls = mount_calls(log)
        dev_mounts = [(fstype, raw) for fstype, target, raw in calls if target == "/dev"]
        self.assertEqual(
            [fstype for fstype, _ in dev_mounts], ["devtmpfs"],
            "with no devtmpfs live, exactly one devtmpfs mount on /dev is expected",
        )
        self.assertTrue(
            all(fstype != "tmpfs" for fstype, target, _ in calls if target == "/dev"),
            "tmpfs stacked on /dev while devtmpfs could be mounted",
        )

    @unittest.skipIf(SH_UNAVAILABLE, SH_SKIP)
    def test_kernel_without_devtmpfs_gets_tmpfs_and_nodes(self):
        log, _ = run_amlogic_early_init(MOUNTS_NO_DEVTMPFS, devtmpfs_mount_fails=True)
        calls = mount_calls(log)
        dev_mounts = [(fstype, raw) for fstype, target, raw in calls if target == "/dev"]
        # devtmpfs is attempted FIRST; only its failure admits the tmpfs.
        self.assertEqual([fstype for fstype, _ in dev_mounts], ["devtmpfs", "tmpfs"], calls)
        self.assertIn("size=512k", dev_mounts[1][1])
        self.assertRegex(log, r"mknod[^\n]* /dev/console")
        targets = {target for _, target, _ in calls}
        self.assertIn("/dev/pts", targets)
        self.assertIn("/tmp", targets)
        self.assertIn("/run", targets)


class ShippedEarlyInitDevPolicy(unittest.TestCase):
    def test_tmpfs_over_dev_is_guarded_or_registered(self):
        early_inits = sorted(BOARD_DIR.glob("*/*/rootfs-overlay/etc/dcentos-early-init.sh")) + \
            sorted(BOARD_DIR.glob("*/rootfs-overlay/etc/dcentos-early-init.sh"))
        self.assertTrue(early_inits)
        for script in early_inits:
            relative = script.relative_to(BOARD_DIR).parent.parent.as_posix().replace(
                "/rootfs-overlay", "/rootfs-overlay"
            )
            lane = str(script.relative_to(BOARD_DIR)).replace("/etc/dcentos-early-init.sh", "")
            text = script.read_text(encoding="utf-8")
            mounts_tmpfs_on_dev = re.search(
                r"mount[^\n]*-t\s+tmpfs[^\n]*\s/dev(?:\s|$)", text
            )
            if not mounts_tmpfs_on_dev:
                continue
            if lane in NO_DEVTMPFS_KERNEL_LANES:
                # The tmpfs is load-bearing (kernel cannot provide /dev);
                # the minimal console node must still be created after it.
                console_mknod = re.search(r"mknod[^\n]*/dev/console", text)
                self.assertIsNotNone(
                    console_mknod,
                    f"{lane}: tmpfs /dev without mknod /dev/console",
                )
                continue
            # Guarded lanes must consult the mount table or try devtmpfs
            # BEFORE any tmpfs-on-/dev, so a live devtmpfs is never stacked.
            guard = re.search(r"/proc/mounts|devtmpfs", text)
            self.assertIsNotNone(
                guard,
                f"{lane}: mounts tmpfs on /dev without a devtmpfs guard (D2 class)",
            )
            devtmpfs_first = text.find("devtmpfs") < text.find("-t tmpfs")
            self.assertTrue(
                devtmpfs_first,
                f"{lane}: tmpfs-on-/dev appears before any devtmpfs handling (D2 class)",
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)

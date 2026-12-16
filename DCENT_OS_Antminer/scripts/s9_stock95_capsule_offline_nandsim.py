#!/usr/bin/env python3
"""Guest-only S9 stock95 signed-capsule write proof on actual Linux nandsim.

Requires the existing private virtme root admission, real active UBI Squashfs
root, exact 64 MiB /tmp and 1 MiB /run. The unchanged signed owner runs with
native Python/shell, exact shipped ARM MTD/env tools and ARM helper/lock under
the qualified QEMU adapter. A synthetic daemon supplies HTTP/software-stop
fixtures. The /proc/PID/exe adapter validates interpreter and signed ARM input
and has positive/negative controls. No mining, physical SafeOff, board boot,
first-install continuity, or new-slot boot/commit claim follows.

Invoke through run_s9_stock95_capsule_proof.py, which launches the networkless
VM. Direct host execution refuses before module or MTD mutation.
"""

from __future__ import annotations

import argparse
import binascii
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tarfile
import time

_ARM_UDEV_FIXTURES = []


def capsule_runtime(data: bytes) -> dict[str, bytes]:
    """Validate the canonical signed runtime closure before staging any member."""
    source = (
        pathlib.Path(__file__).resolve().parent / "lib/sysupgrade_stock95_capsule.py"
    )
    spec = importlib.util.spec_from_file_location("stock95_capsule_contract", source)
    contract = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(contract)
    if not 0 < len(data) <= contract.CAPSULE_MAX:
        raise ValueError("capsule outside canonical byte bound")
    result = {}
    seen = set()
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            for member in archive:
                name = member.name.rstrip("/")
                if name in seen or len(seen) >= 32:
                    raise ValueError("duplicate or overfull capsule inventory")
                seen.add(name)
                if member.isdir():
                    if name not in ("libexec", "libexec/dcentos"):
                        raise ValueError("foreign capsule directory")
                    continue
                if (
                    not member.isfile()
                    or member.name not in contract.MEMBERS
                    or not 0 < member.size <= contract.CAPSULE_MAX
                    or member.mode & ~0o700
                ):
                    raise ValueError(
                        "foreign, special, unsafe or oversized capsule member"
                    )
                payload = archive.extractfile(member).read()
                if len(payload) != member.size:
                    raise ValueError("short capsule member")
                result[member.name] = payload
    except tarfile.TarError as error:
        raise ValueError("malformed capsule archive") from error
    if set(result) != set(contract.MEMBERS):
        raise ValueError("incomplete canonical capsule closure")
    return result


def main():
    if sys.flags.optimize:
        raise SystemExit("stock95 proof requires Python optimization disabled")
    sys.dont_write_bytecode = True
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--active-bank", type=int, choices=[1, 2], required=True)
    p.add_argument("--package", type=pathlib.Path, required=True)
    p.add_argument("--package-sha256", required=True)
    p.add_argument("--release-key", type=pathlib.Path, required=True)
    p.add_argument("--release-key-sha256", required=True)
    p.add_argument("--interpreter", type=pathlib.Path, required=True)
    p.add_argument("--donor-archive", type=pathlib.Path, required=True)
    p.add_argument("--toolbox-source", type=pathlib.Path, required=True)
    p.add_argument("--env-source-sha256", required=True)
    p.add_argument("--trace-ubi-references", action="store_true")
    p.add_argument("--hold-target-reference", action="store_true")
    a = p.parse_args()
    if a.hold_target_reference and a.active_bank != 2:
        p.error("persistent-borrower refusal proof requires active bank 2")
    scripts = pathlib.Path(__file__).resolve().parent
    repo = scripts.parents[2]
    spec = importlib.util.spec_from_file_location(
        "sim", scripts / "s9_stock95_fpga_offline_nandsim.py"
    )
    sim = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sim)
    sim.admit(a.active_bank)
    # Admission precedes every module mutation; VM root + boot UUID + no devices.
    w = pathlib.Path("/tmp/dcent-stock95-journey")
    w.mkdir(mode=0o700)

    def run(args, **kw):
        result = subprocess.run(
            [str(x) for x in args], capture_output=True, text=True, check=False, **kw
        )
        if result.returncode:
            raise RuntimeError(
                f"{args!r} rc={result.returncode}: {result.stdout} {result.stderr}"
            )
        return result

    # Caller-selected immutable inputs are independently authenticated before
    # loading any simulator module. Production bootstrap repeats the signature
    # and exact capsule-member checks when the owner actually starts.
    assert hashlib.sha256(a.package.read_bytes()).hexdigest() == a.package_sha256
    assert (
        hashlib.sha256(a.release_key.read_bytes()).hexdigest() == a.release_key_sha256
    )
    assert (
        hashlib.sha256(a.donor_archive.read_bytes()).hexdigest()
        == "c1cd8a658bd940f9eef5e3372839e037fcd330bbf8f7ced7c9b6b76bd09162ac"
    )
    assert (
        hashlib.sha256(
            (a.toolbox_source / "dcent_toolbox/core/uboot_env.py").read_bytes()
        ).hexdigest()
        == a.env_source_sha256
    )
    with tarfile.open(a.package) as archive:
        files = {}
        for member in archive:
            if member.isdir():
                assert member.name.rstrip("/") == "sysupgrade-am1-s9"
                continue
            assert member.isfile() and member.name.startswith("sysupgrade-am1-s9/")
            leaf = member.name.removeprefix("sysupgrade-am1-s9/")
            assert leaf and "/" not in leaf and leaf not in files
            files[leaf] = archive.extractfile(member).read()
    manifest_data = files["MANIFEST.json"]
    signature = files["MANIFEST.sig"]
    (w / "manifest.json").write_bytes(manifest_data)
    (w / "manifest.sig").write_bytes(signature)
    run(
        [
            "openssl",
            "pkeyutl",
            "-verify",
            "-rawin",
            "-pubin",
            "-inkey",
            a.release_key,
            "-in",
            w / "manifest.json",
            "-sigfile",
            w / "manifest.sig",
        ]
    )
    manifest = json.loads(manifest_data)
    assert manifest["storage_profile"] == "am1-s9-stock95-v1"
    for leaf, descriptor in [
        ("kernel", manifest["payloads"]["kernel"]),
        ("root", manifest["payloads"]["rootfs"]),
    ] + [(d["file"], d) for d in manifest["artifacts"].values()]:
        assert (
            len(files[leaf]) == descriptor["size"]
            and hashlib.sha256(files[leaf]).hexdigest() == descriptor["sha256"]
        )
    runtime_members = capsule_runtime(files["stock95-updater.tar"])
    print(
        "OFFLINE_STOCK95_INPUTS_AUTHENTICATED "
        + json.dumps(
            {
                "package_sha256": a.package_sha256,
                "release_key_sha256": a.release_key_sha256,
                "env_source_sha256": a.env_source_sha256,
                "physical_or_boot_proof": False,
                "python_optimize": sys.flags.optimize,
            },
            sort_keys=True,
        ),
        flush=True,
    )
    payload = files
    for name in ("kernel", "root", "system.bit.gz"):
        (w / name).write_bytes(payload[name])
    tools = w / "native-adapters"
    tools.mkdir(mode=0o700)
    armroot = tools / "arm-root"
    run(["unsquashfs", "-no-progress", "-no-xattrs", "-d", armroot, w / "root"])
    spec = importlib.util.spec_from_file_location(
        "stock95_arm_udev_fixture", scripts / "lib/offline_arm_udev.py"
    )
    arm_udev_helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(arm_udev_helper)
    arm_udev = arm_udev_helper.ArmUdevFixture(armroot, a.interpreter, a.active_bank)
    _ARM_UDEV_FIXTURES.append(arm_udev)
    arm_udev.start()  # Proven matched daemon/client, real queue, before MTD exists.

    run(
        [
            "modprobe",
            "nandsim",
            "id_bytes=0x20,0xaa,0x00,0x15",
            "overridesize=11",
            "parts=4,20,16,16,4,4,176,760,760,288",
        ]
    )
    original = sim.verify_simulator()
    (w / "original-mtd").write_bytes(original)
    print(
        "OFFLINE_STOCK95_SIMULATOR_IDENTITY_OK " + hashlib.sha256(original).hexdigest(),
        flush=True,
    )
    bound = []
    sim.names_view(w, bound)
    # Carry the already admitted TEST-only label projection into the isolated
    # daemon root as well; source geometry/rdev came from the untouched kernel.
    for target in bound:
        run(["mount", "--bind", target, arm_udev.root / target.lstrip("/")])
    run([*arm_udev.command, "trigger", "--subsystem-match=mtd", "--action=change"])
    run([*arm_udev.command, "settle", "--timeout=10"])
    # The source is the production phase2 geometry/env contract seeded on this
    # disposable NAND, not an executed first-install or physical boot journey.
    # The actual kernel command line selects the source slot. Both UBI payload
    # reservations follow the production phase2 8MiB/20MiB capacities exactly.
    run(["ubiformat", f"/dev/mtd{a.active_bank + 6}", "-y", "-q"])
    run(["modprobe", "ubi", "fm_autoconvert=0"])
    run(["modprobe", "ubifs"])
    if not pathlib.Path("/sys/class/ubi/ubi0").exists():
        run(["ubiattach", "-m", str(a.active_bank + 6), "-d", "0"])
    sim.ubi_nodes()
    for index, (name, size) in enumerate(
        [("kernel", "8388608"), ("rootfs", "20971520"), ("rootfs_data", None)]
    ):
        run(
            [
                "ubimkvol",
                "/dev/ubi0",
                "-n",
                str(index),
                "-N",
                name,
                "-t",
                "dynamic",
                *(["-s", size] if size else ["-m"]),
            ]
        )
        sim.ubi_nodes()
    run(["ubiupdatevol", "/dev/ubi0_0", w / "kernel"])
    run(["ubiupdatevol", "/dev/ubi0_1", w / "root"])
    leb = int(pathlib.Path("/sys/class/ubi/ubi0/eraseblock_size").read_text())
    lebs = int(pathlib.Path("/sys/class/ubi/ubi0_2/reserved_ebs").read_text())
    empty = w / "empty"
    empty.mkdir()
    run(
        [
            "mkfs.ubifs",
            "-r",
            empty,
            "-m",
            "2048",
            "-e",
            str(leb),
            "-c",
            str(lebs),
            "-o",
            w / "data.ubifs",
        ]
    )
    run(["ubiupdatevol", "/dev/ubi0_2", w / "data.ubifs"])
    run(["mount", "-t", "ubifs", "ubi0:rootfs_data", "/data"])
    # Harmless operator-state fixture exercises real persistent migration.
    for d in ["keys", "keys/dropbear", "config", "profiles", "dcent"]:
        pathlib.Path("/data", d).mkdir(mode=0o700, exist_ok=True)
    for name, data in {
        "keys/random-seed": b"\0" * 512,
        "dcentrald.toml": b"[mining]\nenabled = false\n",
        "dcent/auth.json": b'{"credential":"TEST_ONLY"}\n',
        "config/.fleet.json": b'{"fleet":"TEST_ONLY"}\n',
    }.items():
        path = pathlib.Path("/data", name)
        path.write_bytes(data)
        path.chmod(0o600)
    # Seed exact firmware source fabric; leave target fabric erased for signed
    # bounded repair coverage. This setup authority exists only inside admitted VM.
    run(["flash_erase", f"/dev/mtd{a.active_bank + 1}", "0", "0"])
    run(["nandwrite", "-p", f"/dev/mtd{a.active_bank + 1}", w / "system.bit.gz"])
    # Both copies use the held BOSP five-byte redundant ABI.
    sys.path.insert(0, str(a.toolbox_source))

    from dcent_toolbox.core import uboot_env as u

    env = u.build_install_env(
        a.active_bank,
        recovery_fit_size=u.S9_FIRST_INSTALL_RECOVERY_FIT_SIZE,
        recovery_fit_sha256=u.S9_FIRST_INSTALL_RECOVERY_FIT_SHA256,
    )
    values, _ = u.parse_uboot_env(env)
    values.pop("upgrade_stage", None)
    values.pop("first_boot", None)
    values["TEST_ONLY_unknown_key"] = "retained"
    if a.active_bank == 2 and hasattr(u, "S9_PARTITION_RECOVERY"):
        values["dcent_s9_first_install_recovery"] = u.S9_PARTITION_RECOVERY
        values["dcent_s9_recovery_location"] = "recovery-v1"
    env = u.build_uboot_env(values, header_size=5, flags_byte=b"\x01")
    (w / "env.bin").write_bytes(env + env)
    run(["flash_erase", "/dev/mtd4", "0", "0"])
    run(["nandwrite", "-p", "/dev/mtd4", w / "env.bin"])
    # Source fallback exact held bytes as phase1 would leave it (active1 only).
    donor = a.donor_archive
    with tarfile.open(donor) as t:
        fit = [m for m in t if m.isfile() and m.name.endswith("/firmware/fit.itb")]
        if not fit:
            fit = [
                m for m in t.getmembers() if m.isfile() and m.name.endswith("/fit.itb")
            ]
        assert len(fit) == 1, [m.name for m in fit]
        fitdata = t.extractfile(fit[0]).read()
    assert hashlib.sha256(fitdata).hexdigest() == u.S9_FIRST_INSTALL_RECOVERY_FIT_SHA256
    (w / "fit.itb").write_bytes(fitdata)
    if a.active_bank == 1:
        run(["nandwrite", "-p", "--start=0x3300000", "/dev/mtd8", w / "fit.itb"])
    else:
        run(["flash_erase", "/dev/mtd6", "0", "0"])
        run(["nandwrite", "-p", "/dev/mtd6", w / "fit.itb"])

    def digest_device(path, size):
        digest = hashlib.sha256()
        with open(path, "rb", buffering=0) as h:
            while size:
                block = h.read(min(size, 262144))
                assert block, "short device read"
                digest.update(block)
                size -= len(block)
        return digest.hexdigest()

    # Opaque TEST-only protected bytes make accidental erase observable.
    # This is deliberately a running-OS write-path fixture, not bootable FSBL
    # or U-Boot contents and not first-install/board-boot proof.
    for index in (0, 1, 5, 9):
        seed = w / ("TEST_ONLY-protected-" + str(index))
        block = hashlib.shake_256(
            ("DCENT TEST protected partition " + str(index)).encode()
        ).digest(1024 * 1024)
        remaining = sim.PARTS[index][0]
        with seed.open("wb") as handle:
            while remaining:
                size = min(remaining, len(block))
                handle.write(block[:size])
                remaining -= size
        run(["nandwrite", "-p", f"/dev/mtd{index}", seed])
    protected = {i: sim.digest_partition(i) for i in [0, 1, a.active_bank + 1, 5, 9]}
    env_before = sim.digest_partition(4)
    immutable = {
        i: digest_device(
            f"/dev/ubi0_{i}",
            int(pathlib.Path(f"/sys/class/ubi/ubi0_{i}/reserved_ebs").read_text())
            * leb,
        )
        for i in [0, 1]
    }
    # Mount the ACTUAL UBI root block; core root/data mount identity is never faked.
    run(["ubiblock", "--create", "/dev/ubi0_1"])
    base = pathlib.Path("/sys/class/block/ubiblock0_1/dev")
    major, minor = map(int, base.read_text().split(":"))
    node = pathlib.Path("/dev/ubiblock0_1")
    if not node.exists():
        os.mknod(node, stat.S_IFBLK | 0o660, os.makedev(major, minor))
    observed_node = node.lstat()
    if not stat.S_ISBLK(observed_node.st_mode) or observed_node.st_rdev != os.makedev(
        major, minor
    ):
        raise RuntimeError("owned source block node differs from kernel sysfs identity")
    # Preserve the kernel/udev metadata rather than normalizing away a real
    # source-image permission policy. Production S10udevd can change its group.
    print(
        "OFFLINE_STOCK95_SOURCE_BLOCK_METADATA_BEFORE "
        + json.dumps(
            {
                "uid": observed_node.st_uid,
                "gid": observed_node.st_gid,
                "mode": oct(stat.S_IMODE(observed_node.st_mode)),
                "major": major,
                "minor": minor,
            },
            sort_keys=True,
        ),
        flush=True,
    )
    root = w / "mounted-root"
    root.mkdir()
    run(["mount", "-t", "squashfs", "-o", "ro", node, root])
    assert (
        root / "etc/dcentos/release_ed25519.pub"
    ).read_bytes() == a.release_key.read_bytes()
    assert (root / "etc/fw_env.config").stat().st_uid == 0 and stat.S_IMODE(
        (root / "etc/fw_env.config").stat().st_mode
    ) == 0o644
    # The native session helper deliberately resets PATH. Resolve the
    # native host's alternatives link before entering the ARM /etc tree,
    # and bind that same ELF at its standard guest-only path. Copying into
    # virtme's /usr overlay would charge test tooling against real /run.
    native_awk = pathlib.Path(shutil.which("awk")).resolve()
    if native_awk.read_bytes()[:4] != b"\x7fELF":
        raise RuntimeError("native awk adapter requires a directly resolved ELF")
    awk_digest = hashlib.sha256(native_awk.read_bytes()).hexdigest()
    standard_awk = pathlib.Path("/usr/bin/awk")
    if native_awk != standard_awk:
        standard_awk.unlink()
        standard_awk.touch(mode=0o755)
        run(["mount", "--bind", native_awk, standard_awk])
        run(["mount", "-o", "remount,bind,ro", standard_awk])
    print("OFFLINE_STOCK95_NATIVE_AWK_ADAPTER sha256=" + awk_digest, flush=True)
    # Native CPU tools are explicit readonly test execution adapters. The UBI
    # payload bytes and mounted root device remain the signed ARM Squashfs.
    for d in ["usr", "bin", "sbin", "lib", "lib64"]:
        run(["mount", "--bind", "/" + d, root / d])
    # A nonrecursive parent bind omits the nested readonly awk file bind.
    # Rebind its verified ELF at the target path, then exercise that exact path.
    run(["mount", "--bind", native_awk, root / "usr/bin/awk"])
    run(["mount", "-o", "remount,bind,ro", root / "usr/bin/awk"])
    control = run(
        [
            "chroot",
            root,
            "/usr/bin/awk",
            'BEGIN { print "OFFLINE_STOCK95_NATIVE_AWK_CONTROL_OK" }',
        ]
    ).stdout.strip()
    if control != "OFFLINE_STOCK95_NATIVE_AWK_CONTROL_OK":
        raise RuntimeError("native awk adapter control failed inside target chroot")
    print(control, flush=True)
    for d in ["dev", "proc", "sys"]:
        run(["mount", "--rbind", "/" + d, root / d])
    run(["mount", "--bind", "/data", root / "data"])
    for d, opts in [
        ("tmp", "size=64m,mode=1777"),
        ("var", "mode=0755"),
    ]:
        run(["mount", "-t", "tmpfs", "-o", opts, "tmpfs", root / d])
    run(["mount", "--bind", "/run", root / "run"])
    shared_queue = (root / "run/udev").stat()
    daemon_queue = (
        pathlib.Path("/proc") / str(arm_udev.process.pid) / "root/run/udev"
    ).stat()
    if (shared_queue.st_dev, shared_queue.st_ino) != (
        daemon_queue.st_dev,
        daemon_queue.st_ino,
    ) or (shared_queue.st_dev, shared_queue.st_ino) != (
        arm_udev.report["queue_device"],
        arm_udev.report["queue_inode"],
    ):
        raise RuntimeError("updater and exact ARM daemon do not share their real queue")
    print(
        "OFFLINE_STOCK95_ACTUAL_UDEV_QUEUE_BOUND "
        + json.dumps(
            {
                "daemon_pid": arm_udev.process.pid,
                "queue_device": shared_queue.st_dev,
                "queue_inode": shared_queue.st_ino,
                "shared_run_cap_bytes": 1048576,
                "arm_root_device": arm_udev.root.stat().st_dev,
                "arm_root_inode": arm_udev.root.stat().st_ino,
                "updater_root_device": root.stat().st_dev,
                "updater_root_inode": root.stat().st_ino,
            },
            sort_keys=True,
        ),
        flush=True,
    )
    # Native execution fixtures live in an explicit separate adapter mount, never
    # in scarce production /run1MiB,/tmp64MiB or source UBIFS /data.
    # Preserve the pure ARM root's explicit dev/proc/sys/run mounts through
    # this private adapter tree; no native /usr enters the ARM daemon root.
    run(["mount", "--rbind", tools, root / "mnt"])
    (root / "mnt/bin").mkdir(exist_ok=True)
    (root / "mnt/bin/awk").symlink_to("/usr/bin/mawk")
    (root / "var/lock").mkdir()
    (root / "var/run").symlink_to("/run")
    (root / "mnt/bin").mkdir(exist_ok=True)
    (root / "mnt/fw/sysroot/lib").mkdir(parents=True)
    # Exact MTD adapter, ELF helper and fw tools use all original bytes.
    armroot = root / "mnt/arm-root"
    armtools = {}
    for name in ["nanddump", "nandwrite", "flash_erase"]:
        candidates = [
            relative
            for relative in ["usr/sbin/" + name, "sbin/" + name]
            if (armroot / relative).exists()
        ]
        assert len(candidates) == 1, candidates
        relative = candidates[0]
        armtools[name] = hashlib.sha256((armroot / relative).read_bytes()).hexdigest()
        wrapper = root / "mnt/bin" / name
        wrapper.write_text(
            "#!/bin/sh\nexec /mnt/qemu-arm-mtd -L /mnt/arm-root /mnt/arm-root/"
            + relative
            + ' "$@"\n'
        )
        wrapper.chmod(0o755)
    print(
        "OFFLINE_STOCK95_EXACT_ARM_MTDTOOLS " + json.dumps(armtools, sort_keys=True),
        flush=True,
    )
    # Absolute aliases in an extracted image resolve outside that image under
    # native pathlib rules. Select a direct regular signed provider instead.
    udev_candidates = []
    for relative in (
        "usr/bin/udevadm",
        "bin/udevadm",
        "sbin/udevadm",
        "usr/sbin/udevadm",
    ):
        try:
            info = (armroot / relative).lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISREG(info.st_mode):
            udev_candidates.append(relative)
    if len(udev_candidates) != 1:
        raise RuntimeError(
            "signed target must have one direct regular udevadm provider"
        )
    arm_udevadm = udev_candidates[0]
    udev_bytes = (armroot / arm_udevadm).read_bytes()
    if udev_bytes[:6] != b"\x7fELF\x01\x01" or udev_bytes[18:20] != b"\x28\x00":
        raise RuntimeError("signed udevadm provider is not ARM32 little-endian ELF")
    wrapper = root / "mnt/bin/udevadm"
    wrapper.write_text(
        "#!/bin/sh\nexec /usr/sbin/chroot /mnt/arm-root /mnt/qemu-arm-mtd -L / /"
        + arm_udevadm
        + ' "$@"\n'
    )
    wrapper.chmod(0o755)
    print(
        "OFFLINE_STOCK95_EXACT_ARM_UDEVADM sha256="
        + hashlib.sha256((armroot / arm_udevadm).read_bytes()).hexdigest(),
        flush=True,
    )
    qemu = a.interpreter
    assert (
        hashlib.sha256(qemu.read_bytes()).hexdigest()
        == "d915a5b46ba2aba3d9a08a51d1c3fd429d144d1f7be83b238c50b840d46532c2"
    )
    shutil.copyfile(qemu, root / "mnt/qemu-arm-mtd")
    (root / "mnt/qemu-arm-mtd").chmod(0o755)
    print(
        "OFFLINE_STOCK95_EXACT_ARM_UDEVADM_VERSION="
        + run(["chroot", root, "/mnt/bin/udevadm", "--version"]).stdout.strip(),
        flush=True,
    )
    for name in ["fw_printenv", "fw_setenv"]:
        target = "/mnt/arm-root/usr/bin/" + name
        f = root / "mnt/bin" / name
        f.write_text(
            "#!/bin/sh\nexec /mnt/qemu-arm-mtd -L /mnt/arm-root -0 "
            + name
            + " "
            + target
            + ' "$@"\n'
        )
        f.chmod(0o755)
    print(
        "OFFLINE_STOCK95_SHIPPED_ARM_ENV_TOOL sha256="
        + hashlib.sha256((armroot / "usr/bin/fw_printenv").read_bytes()).hexdigest(),
        flush=True,
    )
    # Stage exactly the authenticated host capsule closure without helper edits.
    nonce = "a" * 64
    stage = pathlib.Path("/data/.dcent-stock95." + nonce)
    stage.mkdir(mode=0o700)
    (stage / "libexec").mkdir(mode=0o700)
    (stage / "libexec/dcentos").mkdir(mode=0o700)
    (stage / "package.tar").write_bytes(a.package.read_bytes())
    (stage / "package.tar").chmod(0o600)
    (stage / "stock95-updater.tar").write_bytes(payload["stock95-updater.tar"])
    (stage / "stock95-updater.tar").chmod(0o600)
    for name, data in runtime_members.items():
        target = stage / name
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        target.write_bytes(data)
        target.chmod(0o700)
    # Transparent emulated-executable identity adapter: validates the real parent
    # interpreter and signed ARM input before mapping /proc/PID/exe. Every other
    # readlink is native. This avoids pretending a QEMU process is ARM hardware.
    adapter = """#!/usr/bin/python3
import sys,subprocess,pathlib,hashlib,json
args=sys.argv[1:]
if len(args)==1 and args[0].startswith('/proc/') and args[0].endswith('/exe'):
 try:
  p=pathlib.Path(args[0]);exe=p;cmd=(p.parent/'cmdline').read_bytes().split(b'\\0');target=pathlib.Path(cmd[1].decode())
  if target.name=='dcentos-deploy-lock' and hashlib.sha256(exe.read_bytes()).hexdigest()=='d915a5b46ba2aba3d9a08a51d1c3fd429d144d1f7be83b238c50b840d46532c2' and hashlib.sha256(target.read_bytes()).hexdigest()==HELPER_SHA:
   with open('/run/readlink-translations','a') as out:out.write(json.dumps({'pid':p.parent.name,'arm_input':str(target),'interpreter_sha256':hashlib.sha256(exe.read_bytes()).hexdigest()})+'\\n')
   print(target);sys.exit(0)
 except (OSError,ValueError,IndexError,UnicodeError):pass
sys.exit(subprocess.run(['/usr/bin/readlink',*args]).returncode)
""".replace(
        "HELPER_SHA",
        repr(
            hashlib.sha256(
                (stage / "libexec/dcentos/dcentos-deploy-lock").read_bytes()
            ).hexdigest()
        ),
    )
    (root / "mnt/bin/readlink").write_text(adapter)
    (root / "mnt/bin/readlink").chmod(0o755)
    # Negative controls prove translation rejects stock QEMU and a changed ARM input.
    common = [
        "chroot",
        str(root),
        "/usr/bin/env",
        "PATH=/mnt/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    ]
    probe = ["--", "/bin/sh", "-c", "readlink /proc/$PPID/exe"]
    expected = str(stage / "libexec/dcentos/dcentos-deploy-lock")
    assert (
        run([*common, "/usr/bin/qemu-arm", expected, *probe]).stdout.strip() != expected
    )
    assert (
        run([*common, "/mnt/qemu-arm-mtd", expected, *probe]).stdout.strip() == expected
    )
    tampered = root / "mnt/dcentos-deploy-lock"
    tampered.write_bytes(
        (stage / "libexec/dcentos/dcentos-deploy-lock").read_bytes()
        + b"TEST_ONLY_TAMPER"
    )
    tampered.chmod(0o700)
    assert (
        run(
            [*common, "/mnt/qemu-arm-mtd", "/mnt/dcentos-deploy-lock", *probe]
        ).stdout.strip()
        != "/mnt/dcentos-deploy-lock"
    )
    print(
        "OFFLINE_STOCK95_PROC_EXE_ADAPTER_CONTROLS_OK positive=pinned-parent negatives=wrong-interpreter,changed-ARM-input",
        flush=True,
    )
    # Compile the REAL entropy helper for the native test CPU.
    run(
        [
            "cc",
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            repo
            / "DCENT_OS_Antminer/br2_external_dcentos/packages/seed-entropy/src/seed-entropy.c",
            "-o",
            "/usr/sbin/seed-entropy",
        ]
    )
    trace = root / "mnt/bin/python3"
    trace.write_text(
        '#!/bin/sh\nprintf \'%s %s\\n\' "$$" "${1:-inline}" >>/run/device-admission-trace\n/usr/bin/stat -c \'%F uid=%u gid=%g mode=%a rdev=%t:%T inode=%i\' /dev/ubiblock0_1 >>/run/device-admission-trace\nexec /usr/bin/python3 "$@"\n'
    )
    trace.chmod(0o755)
    # Runtime-only daemon fixture serves strict positive health and records a
    # software terminal disposition; no mining, PL access or rail proof is claimed.
    shutil.copyfile(pathlib.Path(sys.executable).resolve(), root / "mnt/dcentrald")
    (root / "mnt/dcentrald").chmod(0o755)
    fixture = """import os,pathlib,time,json,signal,http.server
pid=os.getpid();boot=pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip();start=pathlib.Path('/proc/self/stat').read_text().rpartition(') ')[2].split()[19];token=boot+'.TEST_ONLY';begin=time.monotonic()
def put(path,text):
 p=pathlib.Path(path);p.write_text(text);p.chmod(0o600)
put('/data/dcent/dcentrald-hardware-session.unresolved',f'schema=1\\nstate=unresolved\\nboot_id={boot}\\nsession_token={token}\\n')
put('/var/run/dcentrald-child.pid',f'{pid} {start} {token} {boot}\\n')
def stop(sig,frame):
 put('/data/dcent/dcentrald-hardware-session.crash-latched',f'schema=1\\nstate=crash-latched:session-{token}-boot-{boot}-pid-{pid}-start-{start}-expected-zero-awaiting-typed-disposition\\nboot_id={boot}\\nsession_token={token}\\n')
 pathlib.Path('/data/dcent/dcentrald-hardware-session.unresolved').unlink();raise SystemExit(0)
signal.signal(signal.SIGTERM,stop)
class Handler(http.server.BaseHTTPRequestHandler):
 def do_GET(self):
  assert self.path=='/api/system/health';data=json.dumps({'daemon':{'pid':pid,'uptime_s':100+int(time.monotonic()-begin)}}).encode();self.send_response(200);self.end_headers();self.wfile.write(data)
 def log_message(self,*args):pass
http.server.HTTPServer(('127.0.0.1',8080),Handler).serve_forever()
"""
    (root / "mnt/daemon-fixture.py").write_text(fixture)
    stop = """#!/bin/sh
set -eu
[ "$1" = stop ]
read -r pid rest < /var/run/dcentrald-child.pid
kill -TERM "$pid"
for i in $(seq 1 100); do [ ! -e "/proc/$pid" ] && exit 0; sleep .1; done
exit 1
"""
    (w / "stop-init").write_text(stop)
    (w / "stop-init").chmod(0o755)
    run(["mount", "--bind", w / "stop-init", root / "etc/init.d/S82dcentrald"])
    f = root / "mnt/bin/reboot"
    f.write_text("#!/bin/sh\necho OFFLINE_STOCK95_REBOOT_INTERCEPTED\n")
    f.chmod(0o755)
    run(["ip", "link", "set", "lo", "up"])
    daemon = subprocess.Popen(
        ["chroot", str(root), "/mnt/dcentrald", "/mnt/daemon-fixture.py"]
    )
    import threading

    threading.Thread(target=daemon.wait, daemon=True).start()
    borrower_release = threading.Event()
    borrower_ready = threading.Event()
    borrower_state = {}
    borrower_errors = []
    borrower = None
    if a.hold_target_reference:

        def hold_target_reference():
            descriptor = None
            deadline = time.monotonic() + 300
            try:
                while not borrower_release.wait(0.001):
                    if time.monotonic() >= deadline:
                        raise RuntimeError("target reference acquisition timed out")
                    try:
                        target_ubi = pathlib.Path("/sys/class/ubi/ubi1")
                        if target_ubi.joinpath("mtd_num").read_text().strip() != "7":
                            raise RuntimeError("borrower observed a foreign target")
                        dev = (
                            (pathlib.Path("/sys/class/ubi/ubi1_0") / "dev")
                            .read_text()
                            .strip()
                        )
                        expected = os.makedev(*map(int, dev.split(":")))
                        before = pathlib.Path("/dev/ubi1_0").lstat()
                        if (
                            not stat.S_ISCHR(before.st_mode)
                            or before.st_rdev != expected
                        ):
                            raise RuntimeError(
                                "borrower node differs from target sysfs identity"
                            )
                        descriptor = os.open(
                            "/dev/ubi1_0",
                            os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW,
                        )
                    except FileNotFoundError:
                        continue
                    info = os.fstat(descriptor)
                    if (
                        not stat.S_ISCHR(info.st_mode)
                        or info.st_rdev != expected
                        or (info.st_dev, info.st_ino) != (before.st_dev, before.st_ino)
                        or target_ubi.joinpath("mtd_num").read_text().strip() != "7"
                    ):
                        raise RuntimeError(
                            "borrower descriptor differs from target sysfs identity"
                        )
                    borrower_state.update(
                        {
                            "target_mtd": 7,
                            "volume": "ubi1_0",
                            "rdev": dev,
                            "pid": os.getpid(),
                            "thread": threading.get_native_id(),
                            "held": True,
                        }
                    )
                    borrower_ready.set()
                    print(
                        "OFFLINE_STOCK95_PERSISTENT_BORROWER_HELD "
                        + json.dumps(borrower_state, sort_keys=True),
                        flush=True,
                    )
                    if not borrower_release.wait(300):
                        raise RuntimeError("held target reference deadline expired")
                    break
            except (OSError, RuntimeError, ValueError) as error:
                borrower_errors.append(repr(error))
            finally:
                if descriptor is not None:
                    os.close(descriptor)
                borrower_state["held"] = False

        borrower = threading.Thread(target=hold_target_reference, daemon=True)
        borrower.start()
    try:
        time.sleep(2)
        print("OFFLINE_STOCK95_RESOURCE_GEOMETRY_BEGIN", flush=True)
        print(
            run(["chroot", root, "df", "-B1", "/data", "/tmp", "/run"]).stdout,
            flush=True,
        )
        print(run(["du", "-B1", "-d", "2", "/data"]).stdout, flush=True)
        print("OFFLINE_STOCK95_RESOURCE_GEOMETRY_END", flush=True)
        print(
            "OFFLINE_STOCK95_EXECUTION_ADAPTERS scope=native-Python-shell,exact-ARM-MTD-tools-helper-lock-env,simulated-daemon-software-disposition,qualified-qemu-mtd-and-proc-exe no-physical-proof=yes",
            flush=True,
        )
        print(
            "OFFLINE_STOCK95_SOURCE_BLOCK_METADATA_BEFORE_ATTEST "
            + run(
                [
                    "chroot",
                    root,
                    "/usr/bin/stat",
                    "-c",
                    "%F uid=%u gid=%g mode=%a rdev=%t:%T inode=%i",
                    "/dev/ubiblock0_1",
                ]
            ).stdout,
            flush=True,
        )
        print(
            "OFFLINE_STOCK95_SOURCE_BLOCK_KERNEL_RO="
            + (root / "sys/class/block/ubiblock0_1/ro").read_text(),
            flush=True,
        )
        trace = None
        if a.trace_ubi_references:
            if os.uname().machine != "x86_64":
                raise RuntimeError("UBI reference probes require this x86_64 guest ABI")
            trace = pathlib.Path("/sys/kernel/tracing")
            if not (trace / "kprobe_events").exists():
                run(["mount", "-t", "tracefs", "tracefs", trace])
            symbols = {
                line.split()[2]
                for line in pathlib.Path("/proc/kallsyms").read_text().splitlines()
                if len(line.split()) >= 3
            }
            required = {"ubi_get_device", "ubi_put_device", "ubi_detach_mtd_dev"}
            if not required <= symbols:
                raise RuntimeError(
                    "kernel lacks required UBI reference probe symbols: "
                    + repr(sorted(required - symbols))
                )
            probes = [
                "p:dcent_stock95/get ubi_get_device ubi=%di:s32",
                "r:dcent_stock95/got ubi_get_device device=$retval:x64",
                "p:dcent_stock95/put ubi_put_device device=%di:x64",
                "p:dcent_stock95/detach ubi_detach_mtd_dev ubi=%di:s32 anyway=%si:s32",
                "r:dcent_stock95/detached ubi_detach_mtd_dev result=$retval:s32",
            ]
            for name in (
                "ubi_cdev_open",
                "ubi_cdev_release",
                "vol_cdev_open",
                "vol_cdev_release",
            ):
                if name in symbols:
                    probes.append("p:dcent_stock95/" + name + " " + name)
            (trace / "tracing_on").write_text("0")
            (trace / "buffer_size_kb").write_text("2048")
            (trace / "trace").write_text("")
            for probe in probes:
                descriptor = os.open(trace / "kprobe_events", os.O_WRONLY | os.O_APPEND)
                try:
                    encoded = (probe + "\n").encode()
                    if os.write(descriptor, encoded) != len(encoded):
                        raise RuntimeError("short kernel probe control write")
                finally:
                    os.close(descriptor)
            (trace / "events/dcent_stock95/enable").write_text("1")
            (trace / "tracing_on").write_text("1")
            print(
                "OFFLINE_STOCK95_UBI_REFERENCE_TRACE_ARMED " + json.dumps(probes),
                flush=True,
            )
        result = subprocess.run(
            [
                "chroot",
                str(root),
                "/usr/bin/env",
                "PATH=/mnt/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "/bin/sh",
                str(stage / "launch"),
                "-f",
                "--request-nonce",
                nonce,
                "--stop-miner",
                str(stage / "package.tar"),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if trace is not None:
            (trace / "tracing_on").write_text("0")
            body = (trace / "trace").read_text()
            print("OFFLINE_STOCK95_UBI_REFERENCE_TRACE_BEGIN", flush=True)
            print(
                body if len(body) <= 4 * 1024 * 1024 else body[-4 * 1024 * 1024 :],
                flush=True,
            )
            print("OFFLINE_STOCK95_UBI_REFERENCE_TRACE_END", flush=True)
        print(result.stdout, flush=True)
        print(result.stderr, file=sys.stderr, flush=True)
        print("OFFLINE_STOCK95_UPDATER_RC=" + str(result.returncode), flush=True)
        print(
            "OFFLINE_STOCK95_DEVICE_ADMISSION_TRACE "
            + (root / "run/device-admission-trace").read_text(),
            flush=True,
        )
        if (root / "run/readlink-translations").exists():
            print(
                "OFFLINE_STOCK95_PROC_EXE_TRANSLATIONS "
                + (root / "run/readlink-translations").read_text(),
                flush=True,
            )
        if a.hold_target_reference:
            if (
                not borrower_ready.is_set()
                or not borrower_state.get("held")
                or borrower_errors
                or result.returncode == 0
                or "owned attachment detach failed:" not in result.stderr
                or "error 16" not in result.stderr
                or "Device or resource busy" not in result.stderr
                or "DCENT_STOCK95_ENV_COMMITTED" in result.stdout
            ):
                raise RuntimeError(
                    "persistent borrower did not produce the exact held-reference refusal: "
                    + repr(borrower_errors)
                )
            if sim.digest_partition(4) != env_before:
                raise RuntimeError(
                    "persistent borrower refusal changed the redundant environment"
                )
            if any(
                sim.digest_partition(index) != before
                for index, before in protected.items()
            ):
                raise RuntimeError(
                    "persistent borrower refusal changed a protected partition"
                )
            if any(
                digest_device(
                    f"/dev/ubi0_{index}",
                    int(
                        pathlib.Path(
                            f"/sys/class/ubi/ubi0_{index}/reserved_ebs"
                        ).read_text()
                    )
                    * leb,
                )
                != before
                for index, before in immutable.items()
            ):
                raise RuntimeError(
                    "persistent borrower refusal changed an active immutable volume"
                )
            print(
                "OFFLINE_STOCK95_PERSISTENT_BORROWER_REFUSAL_PROOF_OK "
                + json.dumps(
                    {
                        "active_bank": 2,
                        "target_mtd": 7,
                        "borrower_held_at_refusal": True,
                        "env_partition_unchanged": env_before,
                        "protected_partitions_unchanged": protected,
                        "source_immutable_unchanged": immutable,
                        "production_returncode": result.returncode,
                        "package_sha256": a.package_sha256,
                        "boot_commit_proof": False,
                    },
                    sort_keys=True,
                ),
                flush=True,
            )
            return
        if result.returncode:
            print(
                run(["chroot", root, "df", "-B1", "/data", "/tmp", "/run"]).stdout,
                flush=True,
            )
            print(run(["du", "-B1", "-d", "2", "/data"]).stdout, flush=True)
            raise RuntimeError("production stock95 updater refused")
        assert "DCENT_STOCK95_ENV_COMMITTED" in result.stdout
        envread = run(
            ["chroot", root, "/mnt/bin/fw_printenv", "-c", "/etc/fw_env.config"]
        )
        assert not envread.stderr
        postenv = dict(line.split("=", 1) for line in envread.stdout.splitlines())
        assert (
            postenv["firmware"] == str(3 - a.active_bank)
            and postenv["upgrade_stage"] == "0"
            and postenv["first_boot"] == "yes"
        )
        assert postenv["TEST_ONLY_unknown_key"] == "retained"
        assert all(sim.digest_partition(i) == v for i, v in protected.items())
        assert all(
            digest_device(
                f"/dev/ubi0_{i}",
                int(pathlib.Path(f"/sys/class/ubi/ubi0_{i}/reserved_ebs").read_text())
                * leb,
            )
            == v
            for i, v in immutable.items()
        )
        with open("/dev/mtd4", "rb", buffering=0) as h:
            pair = h.read(0x40000)
        for offset in [0, 0x20000]:
            data = pair[offset : offset + 0x20000]
            assert len(data) == 0x20000 and binascii.crc32(data[5:]) == int.from_bytes(
                data[:4], "little"
            )
            decoded, _ = u.parse_uboot_env(data)
            if hasattr(u, "S9_PARTITION_RECOVERY"):
                assert (
                    decoded["dcent_s9_first_install_recovery"]
                    == u.S9_PARTITION_RECOVERY
                )
        if hasattr(u, "S9_PARTITION_RECOVERY"):
            assert postenv["dcent_s9_first_install_recovery"] == u.S9_PARTITION_RECOVERY
            assert (
                digest_device("/dev/mtd6", len(fitdata))
                == u.S9_FIRST_INSTALL_RECOVERY_FIT_SHA256
            )
        inactive_fpga = 4 - a.active_bank
        if (
            digest_device(f"/dev/mtd{inactive_fpga}", len(payload["system.bit.gz"]))
            != hashlib.sha256(payload["system.bit.gz"]).hexdigest()
        ):
            raise RuntimeError(
                "independent inactive FPGA readback differs from signed payload"
            )
        target = 15 - (a.active_bank + 6)
        run(["ubiattach", "-m", str(target), "-d", "1"])
        sim.ubi_nodes()
        for i, name in [(0, "kernel"), (1, "root")]:
            assert (
                digest_device(f"/dev/ubi1_{i}", len(payload[name]))
                == hashlib.sha256(payload[name]).hexdigest()
            )
        inactive = w / "inactive-readonly"
        inactive.mkdir()
        run(["mount", "-t", "ubifs", "-o", "ro", "ubi1:rootfs_data", inactive])
        for name in ["dcentrald.toml", "dcent/auth.json", "config/.fleet.json"]:
            assert (inactive / name).read_bytes() == pathlib.Path(
                "/data", name
            ).read_bytes()
        assert (inactive / "keys/random-seed").read_bytes() != b"\0" * 512
        run(["umount", inactive])
        run(["ubidetach", "-d", "1"])
        print(
            "OFFLINE_STOCK95_INDEPENDENT_READBACK_OK "
            + json.dumps(
                {
                    "active_bank": a.active_bank,
                    "target_mtd": target,
                    "source_immutable_unchanged": immutable,
                    "protected_partitions_unchanged": protected,
                    "protected_partitions_non_erased": True,
                    "inactive_fpga_independent_readback": True,
                    "env_pair_crc_valid": True,
                    "unknown_key_retained": True,
                    "recovery_fit_verified": hasattr(u, "S9_PARTITION_RECOVERY"),
                    "payloads": manifest["payloads"],
                    "operator_state_readonly_verified": True,
                    "package_sha256": hashlib.sha256(
                        a.package.read_bytes()
                    ).hexdigest(),
                    "boot_commit_proof": False,
                    "health_and_safeoff": "TEST_ONLY_simulated_daemon",
                },
                sort_keys=True,
            ),
            flush=True,
        )
        print(
            "OFFLINE_STOCK95_CAPSULE_WRITE_PROOF_OK active=" + str(a.active_bank),
            flush=True,
        )
    finally:
        borrower_release.set()
        cleanup_error = None
        if borrower is not None:
            borrower.join(timeout=5)
            if borrower.is_alive() or borrower_errors:
                cleanup_error = RuntimeError(
                    "persistent borrower did not close and reap cleanly: "
                    + repr(borrower_errors)
                )
        if daemon.poll() is None:
            daemon.terminate()
            daemon.wait(timeout=5)
        if cleanup_error is not None:
            raise cleanup_error


if __name__ == "__main__":
    try:
        main()
        for fixture in _ARM_UDEV_FIXTURES:
            fixture.verify_rules()
    finally:
        for fixture in reversed(_ARM_UDEV_FIXTURES):
            fixture.close()

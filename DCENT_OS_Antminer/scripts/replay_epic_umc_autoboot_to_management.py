#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Replay a verified ePIC STM32 development SD from power-on to management in QEMU."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import subprocess
import tempfile
from time import monotonic

from build_epic_umc_autoboot_sd import IMAGE, RECEIPT
from epic_umc_autoboot_contract import SOURCE_COMMIT, SOURCE_PIN, model, qemu_management_boot_command
from dcent_toolbox.core.epic_umc_sd_recovery import PROFILES
from dcent_toolbox.core.epic_umc_source_management import verify_source_autoboot
from dcent_toolbox.core.epic_umc_root_handoff import DDR_BYTES, RAM_HANDOFF


def build_loader(source_archive, command, work, output):
    source = work / f"u-boot-{SOURCE_COMMIT}"
    build = work / "qemu-build"
    build.mkdir()
    model._run(work, "tar", "-xzf", source_archive, "-C", work)
    environment = dict(os.environ, LC_ALL="C", TZ="UTC", SOURCE_DATE_EPOCH="1793491200")
    make = ("make", "-C", source, f"O={build}", "ARCH=arm", "CROSS_COMPILE=arm-linux-gnueabihf-")
    config = build / ".config"
    with (output / "BUILD.log").open("xb") as log:
        def run(*args):
            subprocess.run(args, check=True, env=environment, stdout=log, stderr=log)

        run(*make, "qemu_arm_defconfig")
        run(source / "scripts/config", "--file", config,
            "--enable", "CMD_BOOTZ", "--enable", "CMD_EXT4", "--enable", "CMD_PART", "--enable", "CMD_VIRTIO",
            "--enable", "CMD_HASH", "--enable", "HASH_VERIFY", "--enable", "HUSH_PARSER",
            "--disable", "ENV_IS_IN_FLASH", "--enable", "ENV_IS_NOWHERE", "--disable", "EFI_LOADER",
            "--disable", "TOOLS_MKEFICAPSULE", "--set-str", "IDENT_STRING", "-dcent-epic-full-model")
        setting = "CONFIG_BOOTCOMMAND=" + json.dumps(command)
        content, count = re.subn(r"^CONFIG_BOOTCOMMAND=.*$", lambda _: setting, config.read_text(), flags=re.MULTILINE)
        model.runtime.need(count == 1, "Expected one QEMU U-Boot boot command")
        config.write_text(content)
        run(*make, "olddefconfig")
        model.runtime.need(setting in config.read_text().splitlines(), "QEMU U-Boot changed the guarded command")
        run(*make, "-j4", "u-boot.bin")
    loader = output / "u-boot-qemu.bin"
    shutil.copyfile(build / "u-boot.bin", loader)
    shutil.copyfile(config, output / "QEMU-UBOOT.config")
    model.runtime.need(b"bootcmd=" + command.encode() + b"\0" in loader.read_bytes(), "Exact model loader required")
    return loader


def replay_card(loader, card, output, *, timeout=45, memory_mib=512):
    """Run QEMU with read-only inputs and a separate writable log directory."""
    argv = (
        "bwrap", "--unshare-all", "--die-with-parent", "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64", "--symlink", "usr/bin", "/bin",
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--bind", str(output), "/proof",
        "--ro-bind", str(card), "/card.img", "--ro-bind", str(loader), "/loader.bin", "--chdir", "/proof",
        "qemu-system-arm", "-M", "virt,gic-version=2", "-cpu", "cortex-a7", "-smp", "2", "-m", str(memory_mib),
        "-nodefaults", "-nic", "none", "-display", "none", "-serial", "file:/proof/console.log", "-monitor", "none",
        "-no-reboot", "-S", "-qmp", "stdio", "-bios", "/loader.bin", "-drive",
        "if=none,id=card,format=raw,readonly=on,file=/card.img", "-device", "virtio-blk-device,drive=card",
        "-semihosting-config", "enable=on,target=native,userspace=on",
    )
    events = []
    shutdown = None
    with (output / "semihost.log").open("xb") as error, selectors.DefaultSelector() as ready, subprocess.Popen(
            argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=error) as vm:
        ready.register(vm.stdout, selectors.EVENT_READ)
        pending = bytearray()
        deadline = monotonic() + timeout
        try:
            while shutdown is None and monotonic() < deadline:
                if not ready.select(0.25):
                    continue
                data = os.read(vm.stdout.fileno(), 16384)
                if not data:
                    break
                pending.extend(data)
                while b"\n" in pending:
                    line, _, rest = pending.partition(b"\n")
                    pending[:] = rest
                    message = json.loads(line)
                    events.append(message)
                    if "QMP" in message:
                        vm.stdin.write(b'{"execute":"qmp_capabilities","id":"ready"}\n')
                        vm.stdin.flush()
                    elif message.get("id") == "ready" and "return" in message:
                        vm.stdin.write(b'{"execute":"cont"}\n')
                        vm.stdin.flush()
                    elif message.get("event") == "SHUTDOWN":
                        shutdown = message["data"]
                        break
        finally:
            if shutdown is None and vm.poll() is None:
                vm.terminate()
            try:
                vm.wait(timeout=4)
            except subprocess.TimeoutExpired:
                vm.kill()
                vm.wait(timeout=4)
            (output / "QMP.json").write_text(json.dumps({"argv": argv, "events": events,
                                                         "exit_code": vm.returncode}, indent=2) + "\n")
    return shutdown, vm.returncode


def qualify(source_archive, directory, rail, receipt_sha256, output, *, miner=None, hashboard=None):
    verified = verify_source_autoboot(directory, rail, receipt_sha256, model=miner, hashboard=hashboard)
    output = model.ordinary._canonical(output)
    directory = model.ordinary._canonical(directory)
    with ExitStack() as resources:
        parent = model.ordinary._Directory(output.parent)
        resources.callback(parent.close)
        model._owned(parent)
        anchored = model.ordinary._Directory(directory)
        resources.callback(anchored.close)
        receipt = model.ordinary._File(anchored, RECEIPT, 16 * 1024)
        resources.callback(receipt.close)
        model.runtime.need(receipt.sha == verified["receipt_sha256"], "Verified ePIC producer receipt changed")
        report = json.loads(b"".join(receipt.chunks()))
        output.mkdir(mode=0o700)
        work = Path(resources.enter_context(tempfile.TemporaryDirectory(prefix=".epic-qemu-", dir=output)))
        archive, card = work / "source.tar.gz", work / "card.img"
        source = model._capture(source_archive, SOURCE_PIN, archive, resources)
        image = model._capture(directory / IMAGE, report["files"][IMAGE], card, resources)
        command = qemu_management_boot_command(report)
        loader = build_loader(archive, command, work, output)
        guest_logs = work / "guest-logs"
        guest_logs.mkdir(mode=0o700)
        verified_ram = report.get("root_handoff") == RAM_HANDOFF
        memory_mib = DDR_BYTES // 1024**2 if verified_ram else 512
        shutdown, status = replay_card(loader, card, guest_logs, memory_mib=memory_mib)
        for name in ("console.log", "semihost.log", "QMP.json"):
            if (guest_logs / name).is_file():
                shutil.copyfile(guest_logs / name, output / name)
        serial = (output / "console.log").read_text()
        evidence = (output / "semihost.log").read_text().splitlines()
        root_label = "verified-sd-ram" if verified_ram else "ram-block-model"
        expected = [f'DCENT_EPIC_ROOT_READY {root_label} readonly ext device=1:0 6.6.129-ePIC-0.1.0',
                    'DCENT_EPIC_ROOT_MANAGEMENT uid=65534 cap_effective=0 protected=403 '
                    '{"active_sessions":0,"auth_required":true,"password_set":false}',
                    'DCENT_EPIC_ROOT_STOP exit=0']
        model.runtime.need(status == 0 and shutdown == {"guest": True, "reason": "guest-shutdown"}
                           and "DCENT_EPIC_SD_VALIDATED_MANAGEMENT" in serial and "Starting kernel" in serial
                           and evidence == expected, "The exact card did not reach clean QEMU management shutdown")
        model.runtime.need(model._digest_file(card) == report["files"][IMAGE], "The read-only model SD changed")
        for item in (receipt, source, image):
            item.check()
        result = {"schema": "dcentos.epic-umc-autoboot-management-qemu/v1", "status": "passed", "rail": rail,
                  "operator_model": miner, "operator_hashboard": hashboard, "source_uboot_commit": SOURCE_COMMIT,
                  "receipt_sha256": receipt.sha, "card": report["files"][IMAGE], "card_unchanged": True,
                  "root_extent": report["files"]["epic-umc-rootfs.ext2"], "loader": model._digest_file(loader),
                  "readonly_ram_block_root": True, "memory_mib": memory_mib,
                  "guest_console_inputs": 0, "guest_shutdown": shutdown,
                  "management_witness": evidence, "device_contact": "none", "physical_boot_verified": False}
        (output / "QUALIFICATION.json").write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("source-archive", "directory", "output"):
        parser.add_argument("--" + flag, type=Path, required=True)
    parser.add_argument("--rail", choices=tuple(PROFILES), required=True)
    parser.add_argument("--receipt-sha256", required=True)
    parser.add_argument("--model")
    parser.add_argument("--hashboard")
    args = parser.parse_args(argv)
    try:
        result = qualify(args.source_archive, args.directory, args.rail, args.receipt_sha256, args.output,
                         miner=args.model, hashboard=args.hashboard)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(2, f"ePIC QEMU management replay failed: {error}\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

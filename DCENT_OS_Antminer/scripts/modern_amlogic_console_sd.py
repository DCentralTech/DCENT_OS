#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Compose an exact S21 DEVELOPMENT console card using the resident booti path.

The original October 23 userspace is retained byte for byte. rdinit=/bin/sh
selects its console directly, so its normal board setup, daemon, network,
enrollment and persistent-storage startup are not automatically invoked.
This is an offline development artifact producer, not a miner installer.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import sys
import tarfile
import tempfile
import zlib

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(SCRIPTS.parents[1] / "dcent-toolbox/src"))
from classic_aml_entry import prepare_native_boot as guard  # noqa: E402
from classic_aml_entry import prepare_native_sd as fat  # noqa: E402
from classic_aml_entry import native_fdt  # noqa: E402
from dcent_toolbox.core import classic_aml_candidate as reader  # noqa: E402
from dcent_toolbox.core import signed_runtime_image as runtime  # noqa: E402

TARGET = "am3-s21"
PACKAGE = {"bytes": 44677120, "sha256": "9a6a1883add49ae98bd2607cfabe938c5d8277a0a03af6ca20456809297365dc"}
RESIDENT = {"bytes": 923584, "sha256": "0b11dbd22c8e8df12587cefc3b381c4ab6e840b2a03eba8bac36d9209ed6b8c3"}
KERNEL = {"bytes": 14960648, "sha256": "d5013ac9f545df3b0792ea2cd8902b51e323bbb6f73ff0fea17bbee9f6157fe6"}
DTB = {"bytes": 20945, "sha256": "540c1770543d9620e106ea4287c2a534f5efd85c912e97d6be6295930506b257"}
CPIO = {"bytes": 72034304, "sha256": "9ebafe5f7fc70d3b5a25c2a80284639d0cc6baaeb7125035b9a516591a30f903"}
DEVELOPMENT_PUBLIC = bytes.fromhex("0af08b5566bb21b5fa5f491ff974ff6a1be88bab2c4f8910e185785621929de0")
PREFIX = "sysupgrade-am3-s21/"
BOOTARGS = "console=ttyAML0,115200n8 rdinit=/bin/sh"
FDT_WORK_MARGIN = 0x5000
SCHEMA = "dcentos.modern-aml-console-sd/v1"
need = guard.signed.require
pin = guard.pin
canonical = fat.canonical


def exact(raw, expected, description):
    need(pin(raw) == expected, "exact " + description + " identity required")


def package_members(raw):
    """Admit only the retained, qualified unsigned DEVELOPMENT package."""
    exact(raw, PACKAGE, "October23 S21 DEVELOPMENT package")
    result = {}
    directories = set()
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        for member in archive:
            need(not member.pax_headers, "extended TAR metadata refused")
            if member.isdir():
                need(member.name == PREFIX[:-1] and member.name not in directories,
                     "foreign or repeated package directory")
                directories.add(member.name)
                continue
            need(member.isfile() and member.name.startswith(PREFIX), "regular exact package member required")
            name = member.name[len(PREFIX):]
            need(name in {"kernel", "root", "METADATA", "MANIFEST.json", "SHA256SUMS"}
                 and name not in result and 0 < member.size < 48 * 1024**2,
                 "foreign, indirect, repeated or oversized package member")
            body = archive.extractfile(member).read(member.size + 1)
            need(len(body) == member.size, "truncated package member")
            result[name] = body
        need(len(raw) >= archive.offset + 1024 and not any(raw[archive.offset:]), "noncanonical TAR padding")
    need(set(result) == {"kernel", "root", "METADATA", "MANIFEST.json", "SHA256SUMS"},
         "complete DEVELOPMENT package required")
    manifest = reader.object_json(result["MANIFEST.json"])
    need((manifest["manifest_profile"], manifest["board_target"], manifest["version"], manifest["status"])
         == ("dcentos.sysupgrade-unsigned-lab/v1", TARGET, "0.10.0", "lab_unsigned"),
         "retained DEVELOPMENT package posture differs")
    for role, name in (("kernel", "kernel"), ("rootfs", "root"), ("metadata", "METADATA")):
        need(manifest["payloads"][role] == {"path": PREFIX + name, "size": len(result[name]),
                                         "sha256": pin(result[name])["sha256"]},
             "package payload join differs")
    exact(result["kernel"], KERNEL, "held S21 donor kernel")
    return result, manifest


def userspace(root):
    need(64 < len(root) < 32 * 1024**2, "rootfs uImage extent differs")
    fields = struct.unpack(">7I4B32s", root[:64])
    need(fields[0] == 0x27051956 and fields[1] == zlib.crc32(root[:4] + bytes(4) + root[8:64])
         and fields[3] == len(root) - 64 and fields[6] == zlib.crc32(root[64:])
         and (fields[4], fields[5], *fields[7:11]) == (0, 0, 5, 22, 3, 1),
         "ramdisk header/CRC/Linux/ARM64/type/compression differs")
    raw = reader.gunzip(root[64:], CPIO["bytes"])
    exact(raw, CPIO, "normal6508 CPIO")
    entries = {}
    for name, entry in reader.cpio_entries(raw).items():
        name = name[2:] if name.startswith("./") else name
        if name in ("", ".") and entry[0][1] & 0o170000 == 0o040000:
            continue
        need(all(part not in ("", ".", "..") for part in name.split("/")) and name not in entries,
             "aliased CPIO path")
        entries[name] = entry

    def regular(name):
        fields, body = entries[name]
        need(fields[1] & 0o170000 == 0o100000 and fields[2:5] == [0, 0, 1],
             "root-owned single-link regular runtime member required")
        for parent in Path(name).parents:
            parent = parent.as_posix()
            need(parent not in entries or entries[parent][0][1] & 0o170000 == 0o040000,
                 "runtime parent is indirect")
        return body

    need(regular("etc/dcentos/board_target").strip() == TARGET.encode(), "rootfs board target differs")
    manifest = regular(runtime.MANIFEST)
    runtime_files = {name: regular(name) for name in runtime.required_files(manifest)}
    verified = runtime.verify_files(runtime_files, DEVELOPMENT_PUBLIC, TARGET, "beta", "0.10.0", "board-default")
    shell, link = entries["bin/sh"]
    need(shell[1] & 0o170000 == 0o120000 and link == b"bash", "exact retained console shell link required")
    bash = regular("bin/bash")
    need(bash[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<H", bash, 18)[0] == 183,
         "actual ARM64 console executable required")
    # The normal Buildroot image's /bin/sh is Bash. Check the actual ELF loader
    # and transitive DT_NEEDED closure instead of assuming a static BusyBox.
    def resolve(name):
        visited = set()
        while entries[name][0][1] & 0o170000 == 0o120000:
            need(name not in visited and len(visited) < 16, "cyclic console runtime link")
            visited.add(name)
            target = entries[name][1].decode("ascii")
            parts = []
            for part in (target.lstrip("/") if target.startswith("/") else str(Path(name).parent / target)).split("/"):
                if part == "..":
                    need(bool(parts), "console runtime link escapes root")
                    parts.pop()
                elif part not in ("", "."):
                    parts.append(part)
            name = "/".join(parts)
        return name

    queue, closure = ["bin/bash"], {}
    while queue:
        name = resolve(queue.pop())
        if name in closure:
            continue
        body = regular(name)
        need(body[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<H", body, 18)[0] == 183,
             "console dependency must be actual ARM64 ELF")
        phoff = struct.unpack_from("<Q", body, 32)[0]
        phsize, phnum = struct.unpack_from("<HH", body, 54)
        need(phsize == 56 and 0 < phnum <= 128 and phoff + phsize * phnum <= len(body),
             "console ELF program headers differ")
        programs = [struct.unpack_from("<IIQQQQQQ", body, phoff + i * phsize) for i in range(phnum)]
        interpreter, needed, string_address, dynamic = [], [], None, []
        for kind, _, offset, address, _, filesz, _, _ in programs:
            need(offset + filesz <= len(body), "console ELF segment outside file")
            if kind == 3:
                path = body[offset:offset + filesz]
                need(path[-1:] == b"\0" and b"\0" not in path[:-1] and path.startswith(b"/"),
                     "console ELF interpreter differs")
                interpreter.append(path[:-1].decode("ascii").lstrip("/"))
            if kind == 2:
                need(filesz % 16 == 0, "console ELF dynamic table differs")
                dynamic = [struct.unpack_from("<QQ", body, at) for at in range(offset, offset + filesz, 16)]
        need(len(interpreter) <= 1, "multiple console ELF interpreters")
        for tag, value in dynamic:
            if tag == 0:
                break
            if tag == 5:
                string_address = value
            if tag == 1:
                needed.append(value)
        dependency_names = []
        if needed:
            tables = [offset + string_address - address for kind, _, offset, address, _, filesz, _, _ in programs
                      if kind == 1 and string_address is not None and address <= string_address < address + filesz]
            need(len(tables) == 1, "console ELF dynamic strings are not uniquely mapped")
            for offset in needed:
                at = tables[0] + offset
                end = body.find(b"\0", at, min(len(body), at + 256))
                need(0 <= at < end, "console ELF dependency name differs")
                leaf = body[at:end].decode("ascii")
                need("/" not in leaf and leaf not in (".", ".."), "unsafe console dependency name")
                candidates = [path + leaf for path in ("lib/", "usr/lib/") if path + leaf in entries]
                need(bool(candidates), "console ELF dependency is missing: " + leaf)
                dependency_names.append(candidates[0])
        closure[name] = {**pin(body), "interpreter": interpreter, "needed": dependency_names}
        queue.extend(interpreter + dependency_names)
    console, body = entries["dev/console"]
    need(console[1] & 0o170000 == 0o020000 and console[2:4] == [0, 0]
         and console[9:11] == [5, 1] and not body, "root-owned kernel console node required")
    return {"cpio": pin(raw), "entries": len(entries), "runtime": verified,
            "runtime_public": DEVELOPMENT_PUBLIC.hex(), "shell": pin(bash), "shell_elf_closure": closure,
            "original_init": pin(regular("init")), "normal_startup": pin(regular("etc/init.d/rcS"))}


def final_dtb(source, start, end):
    """Serialize the donor tree with explicit RAM and console-only chosen args."""
    exact(source, DTB, "held S21 donor DTB")
    nodes, _ = reader.parse_fdt(source)
    return native_fdt.boot_fdt(nodes, BOOTARGS.encode() + b"\0", start, end,
                               work_margin=FDT_WORK_MARGIN)



def compose(package, dtb, resident):
    exact(resident, RESIDENT, "S21 recovery-kit BL33")
    members, manifest = package_members(package)
    observed = userspace(members["root"])
    compressed_bytes = len(members["root"]) - 64
    start = (guard.signed.layout.INITRD_HIGH - 1 - compressed_bytes) & ~4095
    addresses = {"Image": 0x01080000, "ramdisk.uimage": start - 64,
                 "final.dtb": 0x056A2000, "boot-guard.bin": guard.GUARD_ADDRESS}
    files = {"Image": members["kernel"], "ramdisk.uimage": members["root"],
             "final.dtb": final_dtb(dtb, start, start + compressed_bytes)}
    spans = [(0x01080000, 0x01080000 + 0xF2B000),
             (addresses["final.dtb"], addresses["final.dtb"]
              + ((len(files["final.dtb"]) + FDT_WORK_MARGIN + 4095) & ~4095)),
             (start - 64, start + compressed_bytes + 1),
             (guard.GUARD_ADDRESS, guard.GUARD_ADDRESS + guard.GUARD_MAX),
             (guard.CRC_ADDRESS, guard.CRC_ADDRESS + 4),
             (guard.SCRIPT_ADDRESS, guard.SCRIPT_ADDRESS + guard.SCRIPT_MAX),
             (0x05000000, 0x05400000), (0x07400000, 0x07500000)]
    for index, (begin, end) in enumerate(spans):
        need(0 < begin < end <= 0x10000000, "memory span exceeds pinned 256MiB model")
        for lo, hi in spans[:index]:
            need(end <= lo or hi <= begin, "console boot memory spans overlap")
    return files, {"schema": SCHEMA, "board_target": TARGET, "status": "DEVELOPMENT_CONSOLE_ONLY",
        "source_package": pin(package), "resident_bl33": pin(resident), "source_dtb": pin(dtb),
        "userspace": observed, "addresses": addresses, "memory_spans": spans,
        "members": {name: pin(body) for name, body in files.items()},
        "copy_directory": "/dcentos/s21-console/" + PACKAGE["sha256"],
        "source_manifest_sha256": hashlib.sha256(members["MANIFEST.json"]).hexdigest(),
        "native_fdt_profile": native_fdt.PROFILE,
        "native_fdt_node_renames": native_fdt.RENAMES,
        "source_date_epoch": manifest["provenance"]["source_date_epoch"],
        "bootargs": BOOTARGS, "normal_init_started": False, "daemon_started": False,
        "stock_burn_slot_used": False, "boot_selector_changed": False,
        "source_package_release_signature_verified": False, "runtime_development_signature_verified": True,
        "bootloader_authenticates_guard": False, "hardware_tuple_observed": False,
        "physical_boot_witnessed": False, "device_contact": "none",
        "memory_recipe": {"dram_bytes_required": 0x10000000,
                          "secure_reservation_registers_observed": False,
                          "preload_read_only_commands": guard.memory_preflight(),
                          "raw_bl31_bytes_range": [0x300000, 0x400000], "raw_bl32_bytes": 0,
                          "rounded_bl31_pool_bytes": 0x400000, "bl31_base": 0x05000000,
                          "fdt_workspace_margin": FDT_WORK_MARGIN},
        "retained_userspace_generation": "accepted normal6508 / Oct23 DEVELOPMENT / f44-0af08b",
        "current_source_rebuild": False}


def command(files, report):
    # rsvmem check consumes these BL31/BL32 MMIO values later in the actual
    # booti path. Admit the bounded3–4MiB raw /4MiB-pool recipe BEFORE loads.
    # These are comparisons to the producer's memory recipe, not claimed
    # observations of a physical S21 or writes to secure-monitor state.
    lines = guard.memory_preflight()
    lines += ["setenv verify yes &&", "setenv ramdump_enable 0 &&"]
    for name in ("Image", "ramdisk.uimage", "final.dtb", "boot-guard.bin"):
        count, address = len(files[name]), report["addresses"][name]
        lines += [f"fatload mmc 0:1 0x{address:x} {report['copy_directory']}/{name} 0x{count + 1:x} &&",
                  f'test "${{filesize}}" = "{count:x}" &&']
    crc = int.from_bytes(zlib.crc32(files["boot-guard.bin"]).to_bytes(4, "big"), "little")
    lines += [f"crc32 0x{guard.GUARD_ADDRESS:x} 0x{len(files['boot-guard.bin']):x} 0x{guard.CRC_ADDRESS:x} &&"]
    lines += guard.itest_u32(guard.CRC_ADDRESS, crc)
    lines += ["dcache flush &&", "icache flush &&",
              f"go 0x{guard.GUARD_ADDRESS:x} &&", f"setenv bootargs '{BOOTARGS}' &&",
              "setenv dtb_mem_addr 0x56a2000 &&", "setenv fdt_high ffffffffffffffff &&",
              "setenv initrd_high ffffffffffffffff &&",
              f"booti 0x1080000 0x{report['addresses']['ramdisk.uimage']:x} 0x56a2000",
              "echo 'DCENT S21 DEVELOPMENT console returned; original NAND selector is unchanged'", "false"]
    return ("\n".join(lines) + "\n").encode()


def legacy_script(command_bytes, epoch):
    """Normal legacy script format: BE length table, terminator, then script."""
    body = struct.pack(">II", len(command_bytes), 0) + command_bytes
    header = struct.pack(">7I4B32s", 0x27051956, 0, epoch, len(body), 0, 0,
                         zlib.crc32(body), 5, 22, 6, 0, b"DCENT S21 DEVELOPMENT console")
    return header[:4] + struct.pack(">I", zlib.crc32(header)) + header[8:] + body


def launcher(report, count):
    need(64 < count < guard.SCRIPT_MAX, "script and extra probe exceed allocation")
    return (("\n".join(guard.memory_preflight()) + "\n")
            + "setenv verify yes &&\n"
            f"fatload mmc 0:1 0x{guard.SCRIPT_ADDRESS:x} {report['copy_directory']}/boot-console.scr 0x{count + 1:x} &&\n"
            f'test "${{filesize}}" = "{count:x}" &&\n'
            f"autoscr 0x{guard.SCRIPT_ADDRESS:x}\n"
            "echo 'DCENT S21 console launch returned; no persistent selector was changed'\nfalse\n").encode()


def prepare(package, dtb, resident, output):
    output = reader._plain_path(output)
    need(not output.exists(), "fresh console output directory required")
    inputs = [(package, PACKAGE["bytes"]), (dtb, DTB["bytes"]), (resident, RESIDENT["bytes"])]
    blobs = [reader.regular_bytes(path, limit) for path, limit in inputs]
    files, report = compose(*blobs)
    # This builds first-party pure-RAM guard code; no target code is executed.
    header = guard.guard_header(files, report)
    binary, elf = guard.build_guard(header)
    files["boot-guard.bin"] = binary
    report["members"]["boot-guard.bin"] = pin(binary)
    commands = command(files, report)
    script = legacy_script(commands, report["source_date_epoch"])
    need(len(script) < guard.SCRIPT_MAX, "console script exceeds 64KiB")
    prefix = report["copy_directory"].lstrip("/") + "/"
    card_files = {prefix + name: body for name, body in files.items()}
    card_files[prefix + "boot-console.scr"] = script
    card_files["DCENT-CONSOLE.cmd"] = launcher(report, len(script))
    # No aml_autoscript: only the bounded, explicitly selected console launcher
    # enters this trial. No vendor update/burn path is selected by these files.
    card_files["DCENT-S21-README.txt"] = (
        "DCENT_OS S21 DEVELOPMENT console trial; exact resident BL33 is required.\n"
        "Use trusted verified media and the supplied bounded U-Boot console launcher.\n"
        "No ROM/insertion-only or recovery-button boot is established.\n"
        "The October23 DEVELOPMENT rootfs is unchanged; rdinit=/bin/sh bypasses normal startup.\n"
        "No normal init, board setup, modules, daemon, network or persistent-storage startup is selected.\n"
        "This card provides no NAND installer, stock recovery, automatic hashing or physical boot witness.\n"
        "The guard checks RAM hashes; its CRC and resident loader do not establish secure boot.\n").encode()
    card_files["DCENT-S21-CONSOLE.json"] = canonical(report)
    output.mkdir(mode=0o700)
    # Preserve small compile evidence beside the card, outside its FAT roster.
    for name, body in (("boot-inputs.h", header), ("boot-guard.elf", elf), ("boot-console.cmd", commands)):
        reader._write_new(output / name, body)
    image = output / "native-sd.img"
    fd = os.open(image, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "r+b") as stream:
        stream.truncate(fat.IMAGE_BYTES)
        stream.write(fat.mbr())
        stream.flush()
        os.fsync(stream.fileno())
    fat.run([fat.TOOLS["mkfs"], "--invariant", "-F", "16", "-h", str(fat.START), "-i",
             PACKAGE["sha256"][:8], "-n", "DCENTS21", "--offset=" + str(fat.START),
             str(image), str(fat.PARTITION_SECTORS // 2)])
    device = str(image) + "@@" + str(fat.START * fat.SECTOR)
    for directory in sorted(fat.expected_directories(card_files), key=lambda name: (name.count("/"), name)):
        fat.run([fat.TOOLS["mkdir"], "-i", device, "::/" + directory])
    with tempfile.TemporaryDirectory(prefix=".console-files-", dir=output) as directory:
        source = Path(directory) / "input"
        for name, body in sorted(card_files.items()):
            source.write_bytes(body)
            os.utime(source, (report["source_date_epoch"], report["source_date_epoch"]))
            fat.run([fat.TOOLS["copy"], "-m", "-i", device, str(source), "::/" + name], env=dict(os.environ, TZ="UTC"))
    observed = fat.verify_card(image, card_files)
    final = {**report, "card": observed, "card_files": {name: pin(body) for name, body in card_files.items()}}
    reader._write_new(output / "CONSOLE_SD.json", canonical(final))
    reader._sync_directory(output)
    reader._sync_directory(output.parent)
    return final


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("inspect", "prepare"))
    parser.add_argument("--package", type=Path, required=True)
    parser.add_argument("--donor-dtb", type=Path, required=True)
    parser.add_argument("--resident-bl33", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.action == "prepare":
        if args.output is None:
            parser.error("prepare requires --output")
        report = prepare(args.package, args.donor_dtb, args.resident_bl33, args.output)
        print(json.dumps(report, indent=2, sort_keys=True))
        return
    _, report = compose(reader.regular_bytes(args.package, PACKAGE["bytes"]),
                        reader.regular_bytes(args.donor_dtb, DTB["bytes"]),
                        reader.regular_bytes(args.resident_bl33, RESIDENT["bytes"]))
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()

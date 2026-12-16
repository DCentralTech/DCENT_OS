#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Build a separate BBCtrl recovery kernel with a retained first-party initramfs.

No target instructions, storage writes or resident boot commands are executed.
The input generation is historical recovery v5, not the current mining rootfs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import posixpath
import re
import stat
import struct
import subprocess
import sys
import time
import zlib
from pathlib import Path

from memory_envelope import envelope

ROOT = Path(__file__).resolve().parents[5]
sys.path.insert(0, str(ROOT / "projects/dcent-toolbox/src"))
from dcent_toolbox.core.am3_bb_recovery_ramdisk import inspect_runtime
from dcent_toolbox.core.flattened_device_tree import parse_fdt

PINS = {
    "archive": "142f9aed1c9f2e409dd72c5c490ad824dddf31f955ed2097d5989c4b5074fc28",
    "runtime": "0308e2a3228957b31247b314dfc731acb7b944be940e697a9d737ce5c22060d5",
    "config": "80e87daf0873e0e887ab7fd4115631e3c6c1871ef7de35571f22730fdb183f40",
    "dtb": "1376f849cd43b789b07f541030b1cc2435f135059de188b20a7439829604ba0d",
}
LOAD = 0x84000000
OUTPUT = 0x80008000
RAM_END = 0x90000000
REQUIRED_CONFIG = ("AUTO_ZRELADDR", "ARM_APPENDED_DTB", "BLK_DEV_INITRD",
                   "RD_XZ", "DECOMPRESS_XZ", "INITRAMFS_COMPRESSION_XZ",
                   "BINFMT_ELF", "BINFMT_SCRIPT", "IKCONFIG")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pin(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"regular input required: {path}")
    data = path.read_bytes()
    return {"path": str(path), "bytes": len(data), "sha256": sha(data),
            "mode": stat.S_IMODE(path.stat().st_mode)}


def gunzip(data, limit=96 * 1024 * 1024):
    decoder = zlib.decompressobj(31)
    result = decoder.decompress(data, limit + 1)
    if (len(result) > limit or not decoder.eof or decoder.unused_data or
            decoder.unconsumed_tail):
        raise ValueError("one bounded complete gzip stream required")
    return result


def legacy_payload(data):
    if len(data) < 64:
        raise ValueError("legacy image truncated")
    magic, crc, _time, size, _load, _entry, body_crc = struct.unpack_from(">7I", data)
    header = data[:4] + bytes(4) + data[8:64]
    if (magic != 0x27051956 or zlib.crc32(header) != crc or size != len(data)-64 or
            zlib.crc32(data[64:]) != body_crc or data[28:32] != bytes((5, 2, 3, 0))):
        raise ValueError("exact ARM Linux gzip legacy ramdisk required")
    return data[64:]


def cpio_entries(data):
    entries, offset = {}, 0
    for _ in range(20000):
        if offset+110 > len(data) or data[offset:offset+6] != b"070701":
            raise ValueError("bounded newc archive required")
        f = [int(data[offset+6+i*8:offset+14+i*8], 16) for i in range(13)]
        inode, mode, uid, gid, links, _mtime, size, major, minor, _, _, namesize, check = f
        if not 1 <= namesize <= 4096 or size > 96*1024*1024 or check:
            raise ValueError("CPIO bounds/check differ")
        endname = offset+110+namesize
        if endname > len(data) or data[endname-1] != 0:
            raise ValueError("CPIO name truncated")
        name = data[offset+110:endname-1].decode().removeprefix("./")
        begin = (endname+3)&~3
        end = begin+size
        if end > len(data) or name in entries or name.startswith("/") or ".." in name.split("/"):
            raise ValueError("unsafe/duplicate/truncated CPIO member")
        offset = (end+3)&~3
        if name == "TRAILER!!!":
            if size or any(data[offset:]):
                raise ValueError("CPIO tail differs")
            break
        entries[name] = {"data": data[begin:end], "mode": mode, "uid": uid,
                         "gid": gid, "links": links, "inode_key": (major, minor, inode)}
    else:
        raise ValueError("CPIO entry limit")
    owners = {}
    for entry in entries.values():
        if stat.S_ISREG(entry["mode"]) and entry["data"] and entry["links"] > 1:
            key = entry["inode_key"]
            if key in owners and owners[key] != entry["data"]:
                raise ValueError("conflicting CPIO hardlink bodies")
            owners[key] = entry["data"]
    for entry in entries.values():
        if stat.S_ISREG(entry["mode"]) and not entry["data"] and entry["links"] > 1:
            entry["data"] = owners.get(entry["inode_key"], b"")
    return entries


def resolve(entries, path):
    path = posixpath.normpath("/"+path.lstrip("/"))
    for _ in range(40):
        pieces = path.strip("/").split("/")
        for i in range(len(pieces)):
            current = "/".join(pieces[:i+1])
            entry = entries.get(current)
            if entry and stat.S_ISLNK(entry["mode"]):
                target = entry["data"].decode()
                parent = "/"+"/".join(pieces[:i])
                path = posixpath.normpath(posixpath.join(parent, target, *pieces[i+1:]))
                break
        else:
            result = entries.get(path.lstrip("/"))
            if result is None:
                raise ValueError("runtime dependency absent: "+path)
            return path, result
    raise ValueError("runtime symlink cycle")


def elf_info(data):
    if data[:7] != b"\x7fELF\x01\x01\x01" or len(data) < 52:
        raise ValueError("ARM32 little-endian ELF required")
    e = struct.unpack_from("<HHIIIIIHHHHHH", data, 16)
    kind, machine, _version, _entry, phoff, _shoff, flags, _, phsize, phnum, *_ = e
    if machine != 40 or flags >> 24 != 5 or phsize not in (0, 32) or phnum > 256:
        raise ValueError("ARM EABI5 ELF geometry differs")
    if phoff + phnum*phsize > len(data):
        raise ValueError("ELF program table truncated")
    programs = [struct.unpack_from("<8I", data, phoff+i*phsize) for i in range(phnum)]
    interp, dynamic, loads = None, [], []
    for ptype, off, virtual, _, size, _memsize, _, _align in programs:
        if off+size > len(data):
            raise ValueError("ELF segment truncated")
        if ptype == 1:
            loads.append((virtual, virtual+size, off))
        elif ptype == 3:
            interp = data[off:off+size].rstrip(b"\0").decode()
        elif ptype == 2:
            if size % 8:
                raise ValueError("ELF dynamic table malformed")
            dynamic = [struct.unpack_from("<iI", data, x) for x in range(off, off+size, 8)]
    needed, search = [], []
    if dynamic:
        addr = next((value for tag, value in dynamic if tag == 5), None)
        bound = next((value for tag, value in dynamic if tag == 10), None)
        matches = [off+addr-start for start, end, off in loads
                   if addr is not None and start <= addr < end]
        if len(matches) != 1 or bound is None or matches[0]+bound > len(data):
            raise ValueError("ELF dynamic string table invalid")
        strings = data[matches[0]:matches[0]+bound]
        for tag, value in dynamic:
            if tag in (1, 15, 29):
                if value >= len(strings) or b"\0" not in strings[value:]:
                    raise ValueError("ELF dynamic string out of bounds")
                text = strings[value:].split(b"\0", 1)[0].decode()
                (needed if tag == 1 else search).append(text)
    return {"kind": kind, "machine": machine, "eabi": 5,
            "hard_float_flag": bool(flags & 0x400), "flags": hex(flags),
            "interpreter": interp, "needed": needed, "search": search}


def runtime_closure(cpio):
    entries = cpio_entries(cpio)
    elfs, scripts = {}, {}
    for name, entry in entries.items():
        if not stat.S_ISREG(entry["mode"]):
            continue
        data = entry["data"]
        if data.startswith(b"\x7fELF"):
            info = elf_info(data)
            dependencies = {}
            if info["interpreter"]:
                resolved, _ = resolve(entries, info["interpreter"])
                dependencies[info["interpreter"]] = resolved
            origin = posixpath.dirname("/"+name)
            search = [(part or "/").replace("$ORIGIN", origin).replace("${ORIGIN}", origin)
                      for value in info["search"] for part in value.split(":")]
            if any(not part.startswith("/") for part in search):
                raise ValueError("relative runtime ELF search path unsupported")
            for needed in info["needed"]:
                if "/" in needed:
                    raise ValueError("non-basename ELF needed entry")
                for directory in search+["/lib", "/usr/lib"]:
                    try:
                        resolved, target = resolve(entries, directory+"/"+needed)
                    except ValueError:
                        continue
                    if not target["data"].startswith(b"\x7fELF"):
                        raise ValueError("ELF dependency not ELF")
                    dependencies[needed] = resolved
                    break
                else:
                    raise ValueError(f"unresolved ELF dependency {name}: {needed}")
            elfs[name] = {**info, "sha256": sha(data), "bytes": len(data),
                          "resolved_dependencies": dependencies}
        elif data.startswith(b"#!"):
            line = data.split(b"\n", 1)[0][2:].decode().strip()
            scripts[name] = line
    required = ("init", "usr/bin/dcent-bb-recovery-service")
    script_proofs = {}
    for name in required:
        line = scripts[name]
        interpreter = line.split()[0]
        resolved, target = resolve(entries, interpreter)
        if not target["data"].startswith(b"\x7fELF"):
            raise ValueError("startup interpreter is not ELF")
        script_proofs[name] = {"shebang": line, "resolved_interpreter": resolved}
    if not elfs or not any("libc-" in name for name in elfs):
        raise ValueError("explicit glibc runtime expected")
    return {"entries": len(entries), "cpio_bytes": len(cpio), "cpio_sha256": sha(cpio),
            "elfs": elfs, "elf_count": len(elfs), "startup_scripts": script_proofs,
            "scope": "ELF interpreter/DT_NEEDED closure at boot cwd=/; empty RPATH means cwd; Python dynamic imports retain historical source receipt"}


def write_json(path, value):
    with path.open("x") as out:
        json.dump(value, out, indent=2)
        out.write("\n")


def run(argv, log):
    log.write((json.dumps(argv)+"\n").encode())
    log.flush()
    result = subprocess.run(argv, stdout=log, stderr=subprocess.STDOUT, check=False)
    if result.returncode:
        raise ValueError(f"step returned {result.returncode}; inspect build.log")


def verify_resolved_config(config, expected):
    for key, value in expected.items():
        if f"{key}={value}\n" not in config:
            raise ValueError("resolved config lost "+key)
    for key in REQUIRED_CONFIG:
        if f"CONFIG_{key}=y\n" not in config:
            raise ValueError("resolved config lacks required CONFIG_"+key)


def prepare(args):
    job = args.output.absolute()
    job.mkdir(mode=0o700)
    paths = {name: getattr(args, name).absolute() for name in PINS}
    before = {name: pin(path) for name, path in paths.items()}
    for name, expected in PINS.items():
        if before[name]["sha256"] != expected:
            raise ValueError("input differs from explicit historical/source pin: "+name)
    gzip = legacy_payload(paths["runtime"].read_bytes())
    runtime = inspect_runtime(gzip)
    cpio = gunzip(gzip)
    closure = runtime_closure(cpio)
    (job/"rootfs.cpio").write_bytes(cpio)
    (job/"devicetree.dtb").write_bytes(paths["dtb"].read_bytes())
    tree = parse_fdt(paths["dtb"].read_bytes())
    memory = [(n.path, p.value.hex()) for n in tree.nodes
              if any(p.name == "device_type" and p.value == b"memory\0" for p in n.properties)
              for p in n.properties if p.name == "reg"]
    if len(memory) != 1 or memory[0][1] != "8000000010000000":
        raise ValueError("explicit 256MiB recovery RAM map differs")
    config = paths["config"].read_text()
    changes = {"CONFIG_INITRAMFS_SOURCE": '"'+str(job/"rootfs.cpio")+'"',
               "CONFIG_INITRAMFS_ROOT_UID": "0", "CONFIG_INITRAMFS_ROOT_GID": "0",
               "CONFIG_INITRAMFS_COMPRESSION_XZ": "y", "CONFIG_LOCALVERSION": '"-dcent-bb-embedded-dev1"'}
    for key, value in changes.items():
        config = re.sub(r"^(?:"+key+r"=.*|# "+key+r" is not set)\n", "", config, flags=re.MULTILINE)
        config += f"{key}={value}\n"
    (job/"requested.config").write_text(config)
    write_json(job/"runtime-elf-closure.json", closure)
    write_json(job/"input-pins-before.json", before)
    plan = {"schema": "dcentos.bb-embedded-recovery-development/v1", "phase": "prepared",
            "source_generation": "retained recovery kernel v4 + runtime v5; not current mining rootfs",
            "inputs": before, "runtime": runtime, "cpio_sha256": sha(cpio),
            "memory": memory, "config_overrides": changes,
            "development_load": LOAD, "decompressed_output": OUTPUT,
            "physical_boot_validated": False, "resident_boot_selection_known": False,
            "automatic_installation": False, "target_execution": False,
            "dtb_scope": "bbctrl-s19j-20210622-ram-recovery/v1; twelve-part recovery; not ePIC BMS-r1"}
    write_json(job/"prepare.json", plan)
    return plan


def build(args):
    job = args.output.absolute()
    before = json.loads((job/"input-pins-before.json").read_text())
    for name in PINS:
        if pin(getattr(args, name).absolute()) != before[name]:
            raise ValueError("prepared input changed: "+name)
    source = args.source.absolute()
    command = ["make", "-C", str(source), "O="+str(job/"build"), "ARCH=arm",
               "CROSS_COMPILE="+args.cross_compile, "-j2"]
    started = time.monotonic()
    with (job/"build.log").open("xb") as log:
        (job/"build").mkdir()
        (job/"build/.config").write_bytes((job/"requested.config").read_bytes())
        run(command+["olddefconfig"], log)
        config = (job/"build/.config").read_text()
        expected = json.loads((job/"prepare.json").read_text())["config_overrides"]
        verify_resolved_config(config, expected)
        run(command+["zImage", "Image"], log)
    result = validate(job, args.cross_compile)
    after = {name: pin(getattr(args, name).absolute()) for name in PINS}
    if before != after:
        raise ValueError("build input changed")
    write_json(job/"input-pins-after.json", after)
    result.update({"returncode": 0, "elapsed_seconds": time.monotonic()-started,
                   "command": command, "inputs_unchanged": True})
    write_json(job/"build-receipt.json", result)
    return result


def validate(job, cross):
    image = (job/"build/arch/arm/boot/Image").read_bytes()
    zimage = (job/"build/arch/arm/boot/zImage").read_bytes()
    dtb = (job/"devicetree.dtb").read_bytes()
    tree = parse_fdt(dtb)
    reserved_nodes = [{"path": n.path, "properties": {p.name: p.value.hex() for p in n.properties}}
                      for n in tree.nodes if n.path == "/reserved-memory" or
                      n.path.startswith("/reserved-memory/")]
    cpio = (job/"rootfs.cpio").read_bytes()
    packed = (job/"build/usr/initramfs_data.cpio.xz").read_bytes()
    import lzma
    if lzma.decompress(packed) != cpio or image.count(packed) != 1:
        raise ValueError("actual Image does not contain exact embedded CPIO stream")
    if struct.unpack_from("<I", zimage, 36)[0] != 0x016f2818:
        raise ValueError("zImage magic differs")
    start, end = struct.unpack_from("<II", zimage, 40)
    if end-start != len(zimage):
        raise ValueError("zImage header span differs")
    symbols = subprocess.check_output([cross+"nm", "-n", str(job/"build/arch/arm/boot/compressed/vmlinux")], text=True)
    (job/"compressed-symbols.txt").write_text(symbols)
    values = {name: int(addr, 16) for line in symbols.splitlines()
              if len(parts := line.split()) == 3 for addr, _kind, name in [parts]}
    kernel_symbols = subprocess.check_output([cross+"nm", "-n", str(job/"build/vmlinux")], text=True)
    (job/"kernel-symbols.txt").write_text(kernel_symbols)
    kernel_values = {name: int(addr, 16) for line in kernel_symbols.splitlines()
                     if len(parts := line.split()) == 3 for addr, _kind, name in [parts]}
    config = (job/"build/.config").read_text()
    bounds = envelope(load=LOAD, ram_start=0x80000000, ram_bytes=RAM_END-0x80000000,
                      image_bytes=len(image), kernel_text=kernel_values["_text"],
                      kernel_end=kernel_values["_end"], compressed_start=values["_start"],
                      compressed_end=values["_end"], dtb_bytes=len(dtb),
                      atag_compat="CONFIG_ARM_ATAG_DTB_COMPAT=y\n" in config)
    if (not bounds["fits"] or bounds["output"] != OUTPUT or
            len(zimage)+len(dtb) >= 0x2000000):
        raise ValueError("development memory/32MiB package envelope exceeded")
    appended = zimage+dtb
    padded = appended+bytes((-len(appended)) % 2048)
    (job/"zImage-dtb-2048.bin").write_bytes(padded)
    header = struct.pack(">7I4B32s", 0x27051956, 0, 0, len(appended), LOAD,
                         LOAD, zlib.crc32(appended), 5, 2, 2, 0,
                         b"DCENT BB embedded recovery dev1")
    wrapped = header[:4]+struct.pack(">I", zlib.crc32(header))+header[8:]+appended
    (job/"uImage-embedded-dev").write_bytes(wrapped)
    return {"schema": "dcentos.bb-embedded-recovery-development/v1", "phase": "built-offline",
            "artifacts": {name: pin(job/name) for name in
                          ("zImage-dtb-2048.bin", "uImage-embedded-dev", "devicetree.dtb", "rootfs.cpio", "build/.config", "build/arch/arm/boot/Image")},
            "embedded_cpio_stream_sha256": sha(packed), "embedded_cpio_image_offset": image.index(packed),
            "zimage_sha256": sha(zimage), "zimage_bytes": len(zimage),
            "appended_dtb_offset": len(zimage), "appended_dtb_bytes": len(dtb),
            "development_memory": bounds,
            "physical_boot_validated": False, "resident_boot_selection_known": False,
            "dtb_memreserve": [{"address": r.address, "size": r.size} for r in tree.reservations],
            "dtb_reserved_memory_nodes": reserved_nodes,
            "loader_reservations_known": False,
            "persistent_install_ready": False, "target_execution": False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("phase", choices=("prepare", "build"))
    for name in (*PINS, "output", "source"):
        p.add_argument("--"+name, type=Path, required=True)
    p.add_argument("--cross-compile", required=True)
    args = p.parse_args()
    print(json.dumps(prepare(args) if args.phase == "prepare" else build(args), indent=2))


if __name__ == "__main__":
    main()

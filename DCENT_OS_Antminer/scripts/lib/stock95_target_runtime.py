#!/usr/bin/env python3
"""Source/capsule/target ABI admission; reads Squashfs, never executes its code."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import posixpath
import re
import struct
import subprocess
import sys
import tarfile
from pathlib import Path

from sysupgrade_stock95_capsule import CAPSULE_MAX, MEMBERS


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


FW_ENV_CONFIG_BYTES = (
    b"/dev/mtd4 0x00000 0x20000 0x20000 1\n"
    b"/dev/mtd4 0x20000 0x20000 0x20000 1\n"
)


def verify_boot_environment(target):
    """Prove the same config ABI required by on-device env admission.

    The existing listing reader proves the regular leaf/owner/mode. The
    canonical bounded native SquashFS reader independently checks the actual
    inode link count; listing or extracting one selected path cannot prove it
    has no other hard-link names inside the image. No target code executes.
    This record is independent of the published runtime-inventory schema.
    """
    name = "etc/fw_env.config"
    entry = target.entry(name)
    require(entry["mode"] == "-rw-r--r--", "target fw_env.config must be root:root 0644 regular file")
    require(target.read(name, limit=len(FW_ENV_CONFIG_BYTES), direct=True) == FW_ENV_CONFIG_BYTES,
            "target fw_env.config differs from canonical two-copy NAND geometry")
    reader = (Path(__file__).resolve().parents[4]
              / "projects/dcent-toolbox/src/dcent_toolbox/core/squashfs_files.py")
    spec = importlib.util.spec_from_file_location("_dcentos_stock95_squashfs_inode_reader", reader)
    require(spec is not None and spec.loader is not None, "canonical SquashFS inode reader unavailable")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    require(0 < target.image.stat().st_size <= module.MAX_IMAGE, "target image outside inode reader bound")
    filesystem = module.SquashfsFiles(target.image.read_bytes())
    inode = filesystem.find(name)
    require(inode is not None and inode.kind == 2 and inode.uid == 0 and inode.gid == 0
            and inode.mode == 0o644 and inode.nlink == 1 and inode.size == len(FW_ENV_CONFIG_BYTES),
            "target fw_env.config must be root:root 0644 with exactly one link")
    require(filesystem.read_inode(inode, limit=len(FW_ENV_CONFIG_BYTES)) == FW_ENV_CONFIG_BYTES,
            "target fw_env.config inode bytes differ from canonical geometry")
    return {"installed_file": name, "size": inode.size, "sha256": sha(FW_ENV_CONFIG_BYTES),
            "mode": "0644", "uid": 0, "gid": 0, "nlink": 1}


class Squashfs:
    def __init__(self, image: Path):
        self.image = image
        self.metadata = {}
        self.contents = {}

    def entry(self, name):
        require(name == posixpath.normpath(name) and not name.startswith("/") and not name.startswith("../"), "unsafe target path")
        if name not in self.metadata:
            result = subprocess.run(["unsquashfs", "-lln", str(self.image), name], capture_output=True, text=True, check=True)
            found = []
            for line in result.stdout.splitlines():
                fields = line.split()
                if len(fields) >= 6 and fields[5] == "squashfs-root/" + name:
                    require(fields[1] == "0/0", "target owner is not root:root: " + name)
                    mode = fields[0]
                    canonical_busybox = name in ("bin/busybox", "usr/bin/busybox") and mode == "-rwsr-xr-x"
                    require(len(mode) == 10 and (not any(c in mode for c in "sStT") or canonical_busybox)
                            and (mode[0] == "l" or (mode[5] != "w" and mode[8] != "w")),
                            "unsafe target permissions: " + name)
                    target = fields[7] if len(fields) == 8 and fields[6] == "->" else None
                    found.append({"mode": mode, "size": int(fields[2]), "target": target})
            require(len(found) == 1, "target runtime missing/ambiguous: " + name)
            self.metadata[name] = found[0]
        return self.metadata[name]

    def resolve(self, name):
        seen = set()
        while True:
            require(name not in seen and len(seen) < 16, "target symlink loop")
            seen.add(name)
            entry = self.entry(name)
            if entry["mode"][0] != "l":
                require(entry["mode"][0] == "-", "target dependency is not regular: " + name)
                return name
            target = entry["target"]
            require(isinstance(target, str), "unreadable target symlink")
            name = posixpath.normpath(target.lstrip("/") if target.startswith("/") else posixpath.join(posixpath.dirname(name), target))
            require(not name.startswith("../"), "target symlink escapes root")

    def read(self, name, limit=16 * 1024 * 1024, direct=False):
        entry = self.entry(name)
        if direct:
            require(entry["mode"][0] == "-", "target runtime symlink: " + name)
        name = self.resolve(name)
        entry = self.entry(name)
        require(0 < entry["size"] <= limit, "target file outside bound: " + name)
        if name not in self.contents:
            result = subprocess.run(["unsquashfs", "-cat", str(self.image), name], capture_output=True, check=True)
            require(len(result.stdout) == entry["size"], "target read differs from inode size")
            self.contents[name] = result.stdout
        return self.contents[name]

    def command(self, name):
        for parent in ("bin", "sbin", "usr/bin", "usr/sbin", "usr/local/bin"):
            path = parent + "/" + name
            try:
                self.entry(path)
            except ValueError:
                continue
            require(self.entry(path)["mode"][0] == "l" or self.entry(path)["mode"][3] == "x", "non-executable target command")
            return self.resolve(path)
        raise ValueError("target command missing: " + name)

    def directory_files(self, directory):
        result = subprocess.run(["unsquashfs", "-lln", str(self.image), directory], capture_output=True, text=True, check=True)
        prefix = "squashfs-root/" + directory + "/"
        return sorted({line.split()[5][len("squashfs-root/"):] for line in result.stdout.splitlines()
                       if len(line.split()) >= 6 and line.split()[0][0] in ("-", "l")
                       and line.split()[5].startswith(prefix)})


def elf_dependencies(data):
    require(data[:6] == b"\x7fELF\x01\x01" and len(data) >= 52 and struct.unpack_from("<H", data, 18)[0] == 40,
            "target executable is not ARM ELF32 little-endian")
    offset = struct.unpack_from("<I", data, 28)[0]
    width, count = struct.unpack_from("<HH", data, 42)
    require(width == 32 and 0 < count <= 64 and offset + count * width <= len(data), "bad target ELF program table")
    segments = [struct.unpack_from("<8I", data, offset + i * width) for i in range(count)]
    interpreter, needed = None, []
    for segment in segments:
        require(segment[1] + segment[4] <= len(data), "ELF file segment exceeds data")
        if segment[0] == 3:
            interpreter = data[segment[1]:segment[1] + segment[4]].rstrip(b"\0").decode("ascii")
    dynamic = next((s for s in segments if s[0] == 2), None)
    if dynamic:
        entries = [struct.unpack_from("<II", data, i) for i in range(dynamic[1], dynamic[1] + dynamic[4], 8)]
        table = next((value for tag, value in entries if tag == 5), None)
        length = next((value for tag, value in entries if tag == 10), None)
        require(table is not None and length is not None, "ELF dynamic string table absent")
        load = next((s for s in segments if s[0] == 1 and s[2] <= table < s[2] + s[4]), None)
        require(load is not None, "ELF strings outside file-backed load")
        start = load[1] + table - load[2]
        require(start + length <= len(data), "ELF strings outside file")
        strings = data[start:start + length]
        for tag, value in entries:
            if tag == 1:
                require(value < len(strings) and b"\0" in strings[value:], "malformed ELF dependency")
                name = strings[value:].split(b"\0", 1)[0].decode("ascii")
                require(bool(re.fullmatch(r"[A-Za-z0-9_.+-]+", name)), "unsafe ELF library name")
                needed.append(name)
    return interpreter, needed


def build_identity(receipt):
    return {"compiler": {"sha256": receipt["compiler"]["sha256"], "target": receipt["compiler"]["target"],
                         "version_sha256": sha(receipt["compiler"]["version"].encode())},
            "compile_flags": receipt["compile_flags"], "deploy_lock_source_sha256": receipt["deploy_lock_source_sha256"],
            "nand_source_sha256": receipt["nand_source_sha256"], "s99_source_sha256": receipt["s99_source_sha256"],
            "link_inputs": sorted([item["input"], item["sha256"]] for item in receipt["link_inputs"])}


def verify(image, capsule, pubkey, s99=None, build_receipt=None, declared=None):
    runtime = {}
    with tarfile.open(capsule, "r:") as tar:
        for entry in tar:
            require(entry.isfile() and entry.name in MEMBERS and entry.name not in runtime
                    and 0 < entry.size <= CAPSULE_MAX, "invalid capsule runtime inventory")
            runtime[entry.name] = tar.extractfile(entry).read()
    require(set(runtime) == set(MEMBERS), "capsule runtime closure incomplete")
    expected = {"usr/sbin/sysupgrade" if name == "sysupgrade" else "usr/" + name: data
                for name, data in runtime.items() if name != "launch"}
    if s99 is not None:
        expected["etc/init.d/S99upgrade"] = Path(s99).read_bytes()
    else:
        require(isinstance(declared, dict), "signed target runtime declaration missing")
    expected["etc/dcentos/release_ed25519.pub"] = Path(pubkey).read_bytes()
    target = Squashfs(Path(image))
    verify_boot_environment(target)
    records = []
    if s99 is None:
        files = {item["installed_file"]: item for item in declared.get("files", [])}
        require(set(files) == set(expected) | {"etc/init.d/S99upgrade"}, "signed target runtime inventory differs")
        expected["etc/init.d/S99upgrade"] = target.read("etc/init.d/S99upgrade", direct=True)
        require(sha(expected["etc/init.d/S99upgrade"]) == files["etc/init.d/S99upgrade"]["sha256"], "target S99 differs from signed source join")
    for name, data in sorted(expected.items()):
        require(target.read(name, limit=len(data), direct=True) == data, "target runtime differs from source/capsule: " + name)
        if name != "etc/dcentos/release_ed25519.pub":
            require(target.entry(name)["mode"][3] == "x", "target runtime is not executable: " + name)
        records.append({"installed_file": name, "size": len(data), "sha256": sha(data), "mode": target.entry(name)["mode"]})
    installed_build = json.loads(target.read("usr/libexec/dcentos/stock95-runtime-build.json"))
    require({x["member"]: x["sha256"] for x in installed_build["runtime"]}
            == {name: sha(data) for name, data in runtime.items()}, "installed build receipt does not bind actual capsule runtime")
    if build_receipt is not None:
        require(build_identity(installed_build) == build_identity(json.loads(Path(build_receipt).read_text())),
                "target and capsule used different source/compiler/linker inputs")
    checked = {}
    def linkage(name):
        name = target.resolve(name)
        if name in checked:
            return
        data = target.read(name, limit=64 * 1024 * 1024)
        interpreter, needed = elf_dependencies(data)
        checked[name] = {"installed_file": name, "size": len(data), "sha256": sha(data), "mode": target.entry(name)["mode"]}
        if interpreter:
            require(interpreter.startswith("/"), "noncanonical ELF interpreter")
            linkage(interpreter.lstrip("/"))
        for library in needed:
            for parent in ("lib", "usr/lib"):
                candidate = parent + "/" + library
                try:
                    target.entry(candidate)
                except ValueError:
                    continue
                linkage(candidate)
                break
            else:
                raise ValueError("target ELF dependency missing: " + library)
    for command in ("sh", "python3", "openssl", "fw_printenv", "fw_setenv", "ubiattach", "ubidetach",
                    "ubiformat", "ubimkvol", "ubiupdatevol", "mount", "umount", "mknod", "sha256sum", "stat", "pidof",
                    "dcentrald", "ip", "netstat", "wget", "nanddump", "nandwrite", "flash_erase", "udevadm"):
        linkage(target.command(command))
    for member in ("s9-nand-window", "dcentos-deploy-lock"):
        linkage("usr/libexec/dcentos/" + member)
    python = target.command("python3")
    version = re.fullmatch(r"python(3\.(?:1[0-9]|[2-9][0-9]))", posixpath.basename(python))
    require(version is not None, "target Python interpreter is not a qualified3.10+ layout")
    python_binaries = [target.contents[name] for name in checked if "libpython" in name or name == python]
    extensions = target.directory_files(f"usr/lib/python{version[1]}/lib-dynload")
    for extension in extensions:
        linkage(extension)
    def has_extension(name):
        return any(posixpath.basename(path).startswith(name + ".") for path in extensions) or any(
            ("PyInit_" + name).encode() + b"\0" in data for data in python_binaries)
    for name in ("_socket", "_posixsubprocess", "select", "math", "_random", "binascii"):
        require(has_extension(name), "required target Python binary module absent: " + name)
    require(any(has_extension(name) for name in ("_hashlib", "_sha2", "_sha256")), "target Python SHA256 backend absent")
    stdlib = []
    for module in ("argparse", "json/__init__", "hashlib", "secrets", "subprocess", "tempfile", "urllib/request", "http/client", "typing", "pathlib"):
        for suffix in (".py", ".pyc", "/__init__.py", "/__init__.pyc"):
            try:
                name = f"usr/lib/python{version[1]}/{module}{suffix}"
                data = target.read(name)
                stdlib.append({"installed_file": name, "size": len(data), "sha256": sha(data)})
                break
            except ValueError:
                continue
        else:
            raise ValueError("target Python standard library owner dependency missing: " + module)
    result = {"runtime_schema": "dcentos-stock95-target-runtime-v1", "files": records,
              "elf_dependencies": [checked[name] for name in sorted(checked)],
              "python_stdlib": stdlib,
              "build_identity": build_identity(installed_build)}
    if declared is not None:
        require(result == declared, "actual target runtime differs from signed ABI declaration")
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rootfs", type=Path, required=True)
    parser.add_argument("--capsule", type=Path, required=True)
    parser.add_argument("--pubkey", type=Path, required=True)
    parser.add_argument("--s99", type=Path)
    parser.add_argument("--build-receipt", type=Path)
    parser.add_argument("--manifest", type=Path)
    args = parser.parse_args()
    try:
        declared = json.loads(args.manifest.read_text()).get("target_runtime") if args.manifest else None
        print(json.dumps(verify(args.rootfs, args.capsule, args.pubkey, args.s99, args.build_receipt, declared), sort_keys=True, indent=2))
        return 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, tarfile.TarError) as error:
        print("stock95 target ABI: " + str(error), file=__import__("sys").stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

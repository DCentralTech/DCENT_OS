#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Prepare optional private native-SD data; never write or modify a release image.

Checkout utility, Linux only. Requires the sibling Toolbox Python dependencies,
e2fsprogs and fakeroot. The explicit tool manifest pins the selected host tools.
No physical identity, device write or protection from copied secrets is claimed.
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import sys
from contextlib import ExitStack
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
WORKSPACE = SCRIPTS.parents[2]
sys.path[:0] = [str(SCRIPTS), str(WORKSPACE / "projects/dcent-toolbox/src")]
import prepare_device_entropy as entropy

PROFILE = "dcentos.private-native-sd-entropy-data/v1"
DATA_BYTES = 64 * 1024**2
FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
FUND = "Support open-source development: https://d-central.tech/fund/"
TOOLS = frozenset({"shell", "python", "fakeroot", "faked", "preload", "getopt", "cut", "mke2fs", "e2fsck"})
# This narrow offline producer consumes the actually qualified generation.
# New generations can be qualified separately; normal installation is untouched.
CONSUMER = {
    "etc/dcentos-early-init.sh": "036bb431efd5e7f23302e770c47703031f06ebbc52d35946735691b8329b941a",
    "etc/init.d/S45persistent": "296161839768f122ff4d6a1f0d8b65c0902d41197a9e0f2f03deee14bcf11ea2",
    "usr/libexec/dcentos/native-zynq-sd-storage.py": "1cb24ed4ac6879c21fdbccc7146700fd441cd33cd8a4ccba6fb645c6282538a1",
    "usr/libexec/dcentos/native-zynq-sd-entropy.py": "f85a3872f20b1fab9edbd23843fecb27bf2de688083fc16916aae87e51abbd35",
    "usr/sbin/seed-entropy": "e674ede78917ad1c00eaede176fdbc9abe49b4edc16d9416c347e0fd377a5a55",
}
MKFS_CONFIG = b"""[defaults]
    default_mntopts = acl,user_xattr
    enable_periodic_fsck = 0
    blocksize = 4096
    inode_size = 256
    inode_ratio = 16384
[fs_types]
    ext4 = {
        features = has_journal,extent,filetype,sparse_super,large_file,extra_isize
    }
    small = {
        inode_ratio = 4096
    }
"""
# All paths used by the formatter are inherited inode FDs, including the
# executable, preload, configuration, staging tree and output. No job path/cwd
# is reopened by this driver after a renameable ancestor changes.
#
# S22-4 (ADVERSARIAL-S22): the epoch pin must set BOTH names. mke2fs >=1.47
# gives SOURCE_DATE_EPOCH precedence over E2FSPROGS_FAKE_TIME, and even with
# no leak the half-pin regime was nondeterministic — live-proven 5-build on
# this host's mke2fs 1.47.2: the freshly staged files' inode times rode the
# wall clock through mke2fs -d (9 bytes at 0x4b08/0x4b0c/0x4b10 + two more
# 256-byte-inode rows floated; 5 builds, 5 distinct digests). With BOTH
# names pinned the same 5 builds are byte-identical. The driver spreads
# **os.environ deliberately and overrides both names explicitly: never
# inherit a caller's SOURCE_DATE_EPOCH (a Buildroot recipe export would
# silently move every "pinned" time).
FORMAT_DRIVER = r"""import os,subprocess,sys
fds=list(map(int,sys.argv[1:-2])); identity,label=sys.argv[-2:]
stage,keys,seed,birth,data,config,mkfs,check=fds[:8]
p=lambda fd:'/proc/self/fd/'+str(fd)
for fd,mode in [(stage,0o755),(keys,0o700),(seed,0o600),(birth,0o600)]:
    os.fchown(fd,0,0); os.fchmod(fd,mode)
environment={**os.environ,'MKE2FS_CONFIG':p(config),'E2FSPROGS_FAKE_TIME':'1700000000','SOURCE_DATE_EPOCH':'1700000000','LC_ALL':'C'}
commands=[
 [p(mkfs),'-q','-F','-t','ext4','-b','4096','-I','256','-N','4096','-m','0',
  '-U',identity,'-L',label,'-O','none,has_journal,extent,filetype,sparse_super,large_file,extra_isize',
  '-E','lazy_itable_init=0,lazy_journal_init=0,root_owner=0:0,nodiscard,hash_seed='+identity,
  '-d',p(stage),p(data)],
 [p(check),'-f','-n',p(data)]]
for command in commands:
    subprocess.run(command,pass_fds=tuple(fds),env=environment,check=True,timeout=90)
"""


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def stable(info):
    return tuple(getattr(info, key) for key in (
        "st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink",
        "st_size", "st_mtime_ns", "st_ctime_ns"))


def directory(path, *, private=False):
    fd = os.open("/", FLAGS | os.O_DIRECTORY)
    try:
        for name in entropy._parts(path):
            child = os.open(name, FLAGS | os.O_DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        if private and (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700):
            raise ValueError("private caller-owned mode0700 directory required")
        return fd
    except BaseException:
        os.close(fd)
        raise


def same_directory(path, fd, *, private=False):
    fresh = directory(path, private=private)
    try:
        if not os.path.samestat(os.fstat(fd), os.fstat(fresh)):
            raise ValueError("directory or ancestor identity changed")
    finally:
        os.close(fresh)


class Input:
    """Hold both the parent and leaf inode through complete read/rechecks."""

    def __init__(self, parent, name, maximum, *, private=False):
        self.parent, self.name = parent, name
        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if not stat.S_ISREG(named.st_mode) or named.st_nlink != 1 or not 0 < named.st_size <= maximum:
            raise ValueError("bounded unique regular input required before opening")
        self.fd = os.open(name, FLAGS, dir_fd=parent)
        try:
            self.info = os.fstat(self.fd)
            if (stable(named) != stable(self.info)
                    or not stat.S_ISREG(self.info.st_mode) or self.info.st_nlink != 1
                    or not 0 < self.info.st_size <= maximum
                    or private and (self.info.st_uid != os.geteuid()
                                    or stat.S_IMODE(self.info.st_mode) != 0o600)):
                raise ValueError("bounded unique regular input required")
            os.lseek(self.fd, 0, os.SEEK_SET)
            chunks, size = [], 0
            while size <= maximum:
                chunk = os.read(self.fd, min(1024**2, maximum + 1 - size))
                if not chunk:
                    break
                chunks.append(chunk)
                size += len(chunk)
            self.raw = b"".join(chunks)
            if len(self.raw) != self.info.st_size:
                raise ValueError("input extent changed")
            self.check()
            self.pin = {"bytes": len(self.raw), "sha256": digest(self.raw)}
        except BaseException:
            os.close(self.fd)
            raise

    def check(self):
        named = os.stat(self.name, dir_fd=self.parent, follow_symlinks=False)
        if stable(self.info) != stable(os.fstat(self.fd)) or stable(self.info) != stable(named):
            raise ValueError("input inode or metadata changed")

    def close(self):
        os.close(self.fd)


def child_directory(parent, name):
    os.mkdir(name, 0o700, dir_fd=parent)
    return os.open(name, FLAGS | os.O_DIRECTORY, dir_fd=parent)


def new_file(parent, name, body=None, *, size=None, mode=0o600):
    fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 mode, dir_fd=parent)
    try:
        os.fchmod(fd, mode)
        if body is not None:
            view = memoryview(body)
            while view:
                count = os.write(fd, view)
                if count <= 0:
                    raise ValueError("short private output write")
                view = view[count:]
        if size is not None:
            os.ftruncate(fd, size)
        os.fsync(fd)
        return fd
    except BaseException:
        os.close(fd)
        raise


def json_at(parent, name, body):
    fd = new_file(parent, name, (json.dumps(body, indent=2, sort_keys=True) + "\n").encode())
    os.close(fd)
    os.fsync(parent)


def owners():
    from dcent_toolbox.core import current_native_release, retained_native_sd_data
    return current_native_release, retained_native_sd_data


def authenticate(snapshot, image_name, target, version, channel, *, reader=None):
    reader = reader or owners()[0]
    base = Path(f"/proc/self/fd/{snapshot}")
    checked = reader.validate_current_native_release(
        base / image_name, target, version=version, channel=channel, pubkey=base / "release.pub")
    raw = (base / image_name).read_bytes()
    if checked["image_sha256"] != digest(raw):
        raise ValueError("source authentication differs from exact snapshot")
    root, _, _, layout, identity = reader.native_contents(raw, target)
    entry = root._entry("etc/dcentos/native-zynq-sd.json")
    if entry is None:
        raise ValueError("this optional producer requires the generic native SD storage owner")
    profile = json.loads(root.read("etc/dcentos/native-zynq-sd.json"), object_pairs_hook=entropy_unique)
    if (not isinstance(profile, dict)
            or profile.get("board_target") != target or profile.get("data_bytes") != DATA_BYTES
            or profile.get("data_uuid") != identity["data_uuid"]
            or profile.get("data_label") != "DCENT_SD_DATA"
            or profile.get("data_start_sector") != layout[-1][0]
            or tuple(layout[-1][1:]) != (DATA_BYTES // 512, 0x83)):
        raise ValueError("exact generic native data profile required")
    for name, expected in CONSUMER.items():
        entry = root._entry(name)
        if (entry is None or entry[0] != 2 or entry[1] & 0o7777 != 0o755
                or digest(root.read(name, 128 * 1024)) != expected):
            raise ValueError("packed entropy consumer generation differs: " + name)
    return {"source_sha256": checked["image_sha256"], "board_target": target,
            "version": version, "channel": channel, "data_bytes": DATA_BYTES,
            "data_uuid": identity["data_uuid"], "data_label": profile["data_label"],
            "data_start_sector": layout[-1][0], "consumer": CONSUMER}


def entropy_unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate input field")
        result[key] = value
    return result


def strict_data(raw, selected, seed, birth, *, decoder=None):
    decoder = decoder or owners()[1].RetainedNativeData
    filesystem = decoder(raw, selected["data_uuid"])
    checked = filesystem.inspect()
    inventory = {bytes.fromhex(key).decode("ascii"): row for key, row in checked["inventory"].items()}
    expected = {"", "lost+found", "keys", "keys/random-seed", "keys/.random-seed.born"}
    if set(inventory) != expected or not checked["namespace_and_allocations_verified"]:
        raise ValueError("exact bootstrap namespace and allocation ownership required")
    for path, kind, mode, count in [
        ("", 0o40000, 0o755, 4), ("lost+found", 0o40000, 0o700, 2),
        ("keys", 0o40000, 0o700, 2), ("keys/random-seed", 0o100000, 0o600, 1),
        ("keys/.random-seed.born", 0o100000, 0o600, 1),
    ]:
        row = inventory[path]
        if (row["kind"], row["mode"], row["uid"], row["gid"], row["nlink"]) != (kind, mode, 0, 0, count):
            raise ValueError("packed bootstrap ownership/mode/link count differs")
    for name, expected_body in [("keys/random-seed", seed), ("keys/.random-seed.born", birth)]:
        _, body = filesystem.content(inventory[name]["inode"])
        if body != expected_body:
            raise ValueError("packed bootstrap pair differs from claimed inputs")
    # Reuse the producer's complete birth/seed binding check on input; exact
    # packed byte joins above transfer that binding without inventing a marker.
    return {"namespace_and_allocations_verified": True, "packed_pair_equal": True,
            "entries": len(inventory), "data_bytes": len(raw), "data_sha256": digest(raw)}


def tool_inputs(specification, stack):
    if not isinstance(specification, dict) or set(specification) != TOOLS:
        raise ValueError("exact declared Linux host-tool pin set required")
    result = {}
    for name, row in specification.items():
        if (not isinstance(row, dict) or set(row) != {"path", "sha256"}
                or not isinstance(row["path"], str) or not row["path"]
                or not Path(row["path"]).is_absolute()
                or not isinstance(row["sha256"], str)
                or re.fullmatch(r"[0-9a-f]{64}", row["sha256"]) is None):
            raise ValueError("host tools require explicit complete SHA256 pins")
        path = Path(row["path"])
        parent = directory(path.parent)
        stack.callback(os.close, parent)
        item = Input(parent, path.name, 128 * 1024**2)
        stack.callback(item.close)
        if item.pin["sha256"] != row["sha256"]:
            raise ValueError("host tool SHA256 differs: " + name)
        if name != "preload" and not item.info.st_mode & 0o111:
            raise ValueError("executable host tool required")
        result[name] = (path, parent, item)
    return result


def run_format(output, stage, keys, seed, birth, data, config, temporary, tools, selected):
    binary = child_directory(output, "host-bin")
    try:
        for name in ("getopt", "cut"):
            os.symlink(f"/proc/self/fd/{tools[name][2].fd}", name, dir_fd=binary)
        descriptors = [stage, keys, seed, birth, data, config, tools["mke2fs"][2].fd,
                       tools["e2fsck"][2].fd, binary, temporary]
        descriptors += [value[2].fd for value in tools.values()]
        descriptors = list(dict.fromkeys(descriptors))
        proc = lambda name: f"/proc/self/fd/{tools[name][2].fd}"
        command = [proc("shell"), proc("fakeroot"), "--lib", proc("preload"),
                   "--faked", proc("faked"), "--", proc("python"), "-I", "-S", "-c",
                   FORMAT_DRIVER, *map(str, descriptors), selected["data_uuid"], selected["data_label"]]
        environment = {"PATH": f"/proc/self/fd/{binary}", "LC_ALL": "C", "LANG": "C",
                       "TMPDIR": f"/proc/self/fd/{temporary}"}
        process = subprocess.Popen(command, cwd="/", env=environment, pass_fds=tuple(descriptors),
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        stdout = stderr = b""
        try:
            stdout, stderr = process.communicate(timeout=120)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                stdout, stderr = process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                stdout, stderr = process.communicate(timeout=5)
            raise ValueError("host formatter deadline; private output retained") from None
        finally:
            if process.poll() is not None:
                for name, body in [("formatter.stdout", stdout), ("formatter.stderr", stderr)]:
                    fd = new_file(output, name, body[:65536])
                    os.close(fd)
        if process.returncode:
            raise ValueError("host formatter failed; private diagnostics retained")
    finally:
        os.close(binary)


def loaded_sources():
    result = {}
    for module in tuple(sys.modules.values()):
        name = getattr(module, "__file__", None)
        if name:
            path = Path(name).resolve()
            if path.is_file() and (path.is_relative_to(WORKSPACE) or "cryptography" in str(path)):
                result[str(path)] = {"bytes": path.stat().st_size, "sha256": digest(path.read_bytes())}
    return result


def prepare(image, target, version, channel, public, package, declaration, output, tool_manifest,
            *, plan=False, fault=None, authenticate_source=authenticate, formatter=run_format):
    """Fresh ordinary files only. Internal call seams are for explicit host tests."""
    if sys.platform != "linux":
        raise ValueError("this optional checkout formatter requires Linux")
    declaration = entropy._validated_declaration(declaration)
    if declaration["board_target"] != target:
        raise ValueError("package declaration target differs")
    image, public, package, output, tool_manifest = map(Path, (image, public, package, output, tool_manifest))
    checkpoint = fault or (lambda _name: None)
    with ExitStack() as stack:
        def opened(path, *, private=False):
            fd = directory(path, private=private)
            stack.callback(os.close, fd)
            return fd

        parent = opened(output.parent, private=True)
        out = child_directory(parent, output.name)
        stack.callback(os.close, out)
        os.fsync(parent)
        guards, parents = [], [(output.parent, parent), (output, out)]

        def source(path, limit):
            folder = opened(path.parent)
            parents.append((path.parent, folder))
            item = Input(folder, path.name, limit)
            stack.callback(item.close)
            guards.append(item)
            return item

        try:
            image_input = source(image, 512 * 1024**2)
            authority = source(public, 16384)
            snapshot = child_directory(out, "authenticated-source")
            stack.callback(os.close, snapshot)
            if image.name == "release.pub":
                raise ValueError("source image basename is reserved for the authority snapshot")
            supplied = {image.name: image_input, "release.pub": authority}
            for suffix, maximum in [(".manifest.json", 1024**2), (".sig", 64),
                                    (".runtime-image.json", 4096), (".runtime-image.sig", 64)]:
                supplied[image.name + suffix] = source(Path(str(image) + suffix), maximum)
            for name, item in supplied.items():
                fd = new_file(snapshot, name, item.raw)
                os.close(fd)
            selected = authenticate_source(snapshot, image.name, target, version, channel)
            if selected["source_sha256"] != image_input.pin["sha256"]:
                raise ValueError("authenticated source differs from retained input")
            manifest_input = source(tool_manifest, 16384)
            tools = tool_inputs(json.loads(manifest_input.raw, object_pairs_hook=entropy_unique), stack)
            sources = loaded_sources()
            pkg = opened(package, private=True)
            keys = os.open("keys", FLAGS | os.O_DIRECTORY, dir_fd=pkg)
            stack.callback(os.close, keys)
            key_info = os.fstat(keys)
            if key_info.st_uid != os.geteuid() or stat.S_IMODE(key_info.st_mode) != 0o700:
                raise ValueError("private package keys required")
            manifest_input = Input(pkg, "private-manifest.json", 8192, private=True)
            stack.callback(manifest_input.close)
            manifest = json.loads(manifest_input.raw, object_pairs_hook=entropy_unique)
            if (not isinstance(manifest, dict)
                    or manifest.get("profile") != entropy.PROFILE or manifest.get("declaration") != declaration
                    or manifest.get("seed_bytes") != 512
                    or manifest.get("requested_helper_mode") != "--initialize-if-missing-at"):
                raise ValueError("prepared initializer package/declaration required")
            seed = Input(keys, "random-seed", 512, private=True)
            stack.callback(seed.close)
            birth = Input(keys, ".random-seed.born", 104, private=True)
            stack.callback(birth.close)
            pair = entropy._pair(keys)
            if pair != manifest.get("pair"):
                raise ValueError("prepared package pair changed")

            def recheck(*, claimed):
                for item in guards:
                    item.check()
                for path, descriptor in parents:
                    same_directory(path, descriptor)
                same_directory(output.parent, parent, private=True)
                same_directory(output, out, private=True)
                for path, folder, item in tools.values():
                    same_directory(path.parent, folder)
                    item.check()
                same_directory(package, pkg, private=True)
                if (stable(key_info) != stable(os.fstat(keys))
                        or stable(key_info) != stable(os.stat("keys", dir_fd=pkg, follow_symlinks=False))):
                    raise ValueError("package keys directory changed")
                manifest_input.check()
                seed.check()
                birth.check()
                if entropy._pair(keys) != pair:
                    raise ValueError("package binding changed")
                expected_state = {"profile": entropy.PROFILE, "state": "claimed" if claimed else "prepared"}
                if (json.loads(entropy._read_at(pkg, "state.json", 4096), object_pairs_hook=entropy_unique) != expected_state
                        or ".state.new" in os.listdir(pkg)):
                    raise ValueError("package state unavailable or partially claimed")
                current = loaded_sources()
                if any(current.get(name) != pin for name, pin in sources.items()):
                    raise ValueError("loaded source/helper changed")

            checkpoint("before_claim")
            recheck(claimed=False)
            if plan:
                result = {"profile": PROFILE, "status": "private_data_plan_validated",
                          "board_target": target, "data_bytes": DATA_BYTES,
                          "source_image_sha256": selected["source_sha256"],
                          "data_uuid": selected["data_uuid"], "data_label": selected["data_label"],
                          "data_start_sector": selected["data_start_sector"], "consumer": CONSUMER,
                          "installation_performed": False, "claim_performed": False,
                          "data_created": False}
                json_at(out, ".plan.new", result)
                recheck(claimed=False)
                os.rename(".plan.new", "plan.json", src_dir_fd=out, dst_dir_fd=out)
                os.fsync(out)
                return result
            entropy.claim(package, declaration)
            fcntl.flock(pkg, fcntl.LOCK_EX | fcntl.LOCK_NB)
            checkpoint("claimed")
            recheck(claimed=True)
            stage = child_directory(out, "data-root")
            stack.callback(os.close, stage)
            staged_keys = child_directory(stage, "keys")
            stack.callback(os.close, staged_keys)
            copied = [new_file(staged_keys, name, item.raw) for name, item in
                      [("random-seed", seed), (".random-seed.born", birth)]]
            for fd in copied:
                stack.callback(os.close, fd)
            data = new_file(out, "data.ext4", size=DATA_BYTES)
            stack.callback(os.close, data)
            config = new_file(out, "mke2fs.conf", MKFS_CONFIG)
            stack.callback(os.close, config)
            temporary = child_directory(out, "temporary")
            stack.callback(os.close, temporary)
            checkpoint("before_format")
            recheck(claimed=True)
            formatter(out, stage, staged_keys, *copied, data, config, temporary, tools, selected)
            checkpoint("formatted")
            os.fsync(data)
            os.lseek(data, 0, os.SEEK_SET)
            raw = bytearray()
            while len(raw) <= DATA_BYTES:
                chunk = os.read(data, min(1024**2, DATA_BYTES + 1 - len(raw)))
                if not chunk:
                    break
                raw.extend(chunk)
            data_info = os.fstat(data)
            if (len(raw) != DATA_BYTES or not stat.S_ISREG(data_info.st_mode)
                    or stat.S_IMODE(data_info.st_mode) != 0o600 or data_info.st_nlink != 1
                    or not os.path.samestat(data_info, os.stat("data.ext4", dir_fd=out, follow_symlinks=False))):
                raise ValueError("private data output changed")
            readback = strict_data(bytes(raw), selected, seed.raw, birth.raw)
            checkpoint("before_receipt")
            recheck(claimed=True)
            def check_data():
                if (stable(data_info) != stable(os.fstat(data))
                        or stable(data_info) != stable(os.stat("data.ext4", dir_fd=out, follow_symlinks=False))):
                    raise ValueError("private data changed after readback")

            check_data()
            result = {"profile": PROFILE, "status": "private_data_prepared_and_verified",
                      "source": selected, "declaration": declaration, "source_inputs": {name: item.pin for name, item in supplied.items()},
                      "public_key_sha256": authority.pin["sha256"], "private_pair": pair,
                      "readback": readback, "tools": {name: {"path": str(value[0]), **value[2].pin} for name, value in tools.items()},
                      "loaded_sources": sources, "source_inputs_unchanged": True,
                      "claim_consumed_before_copy": True, "physical_identity_verified": False,
                      "installation_performed": False, "output_kind": "detached-private-data-only"}
            json_at(out, ".receipt.new", result)
            recheck(claimed=True)
            check_data()
            os.rename(".receipt.new", "private-receipt.json", src_dir_fd=out, dst_dir_fd=out)
            os.fsync(out)
            return {"status": result["status"], "board_target": target, "data_bytes": DATA_BYTES,
                    "source_image_sha256": selected["source_sha256"], "installation_performed": False}
        except BaseException as error:
            json_at(out, "preparation-failed.json", {"profile": PROFILE, "status": "incomplete",
                     "error_type": type(error).__name__, "private_error": str(error), "partial_output_retained": True,
                     "claimed_material_not_reoffered": True})
            raise


def parser():
    result = argparse.ArgumentParser(description=__doc__, epilog=FUND)
    for name, help_text in [
        ("image", "Original pristine signed current native image, with all four sidecars"),
        ("public-key", "Explicitly trusted release Ed25519 PEM; never selected from the image"),
        ("package", "Unused private output of prepare_device_entropy.py, mode0700"),
        ("output", "Fresh ordinary-file directory under an existing caller-private mode0700 parent"),
        ("tool-pins", "JSON mapping shell/python/fakeroot/faked/preload/getopt/cut/mke2fs/e2fsck to path and sha256"),
    ]:
        result.add_argument("--" + name, required=True, type=Path, help=help_text)
    for name in ("target", "version", "device-id", "transaction-id"):
        result.add_argument("--" + name, required=True)
    result.add_argument("--channel", choices=("beta", "stable"), default="beta")
    result.add_argument("--plan", action="store_true", help="Validate and persist only a nonsecret plan; do not claim or create data")
    return result


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        declaration = entropy._declaration(args.device_id, args.target, args.transaction_id)
        result = prepare(args.image, args.target, args.version, args.channel, args.public_key,
                         args.package, declaration, args.output, args.tool_pins, plan=args.plan)
    except (OSError, ValueError, ImportError, subprocess.SubprocessError) as error:
        print(json.dumps({"status": "optional_data_preparation_incomplete", "error_type": type(error).__name__,
                          "installation_performed": False}), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""WP-33 keyless builds and the WP-33s deterministic offline finishing boundary."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

SC = Path(__file__).resolve().parent
sys.path.insert(0, str(SC))
import release_drop2 as drop
from release_producer import file_record, get_producer, regular_path
import runtime_image_manifest as runtime

ROOT = SC.parents[2]
ANCHOR = "e56e4fe6a4fc23d300b43fb0ef4ede0dcfda19c8988eb9c11476981445e55ee3"
PREPARED = "PREPARED.json"
FINISHED = "RG-07.json"
PACKAGE = "package.unsigned"
RUNTIME = "runtime-image.json"
PAIR = ("etc/dcentos/runtime-image.json", "etc/dcentos/runtime-image.sig")
HEX = re.compile(r"[0-9a-f]{64}")
require = drop.require


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def public_anchor(pub):
    raw = runtime.regular_bytes(pub, 16384)
    require(len(raw) == 113 and digest(raw) == ANCHOR, "expected snapshot-B Drop-1 package leaf")
    return drop.current_key(pub)


def private_dir(path):
    require(path.is_absolute() and path.resolve() == path and path.is_dir(), "absolute real private directory required")
    mode = path.stat()
    require(mode.st_uid == os.geteuid() and mode.st_mode & 0o777 == 0o700, "private directory must be owned and mode 0700")
    require(not {"releases", "public-releases", "export", "staging", "assets", "emu-twin"}.intersection(path.parts),
            "prepare and finish require private scratch outside release and export")
    trees = subprocess.check_output(["git", "worktree", "list", "--porcelain", "-z"], cwd=SC)
    roots = [Path(os.fsdecode(p[9:])).resolve() for p in trees.split(b"\0") if p.startswith(b"worktree ")]
    require(roots and not any(path.is_relative_to(r) or r.is_relative_to(path) for r in roots),
            "private scratch overlaps a checkout")
    return path


def separated(*paths):
    resolved = [p.resolve() for p in paths]
    require(all(not (a.is_relative_to(b) or b.is_relative_to(a)) for i, a in enumerate(resolved)
                for b in resolved[i + 1:]), "review record or build directories alias each other")


def members(root):
    require(root.is_dir() and not root.is_symlink(), "real member directory required")
    return [file_record(root, drop.asset_name(p.name)) for p in sorted(root.iterdir())]


def clone_members(source, target, records):
    require({p.name for p in source.iterdir()} == {r["path"] for r in records},
            "missing or extra build input")
    require(members(source) == records, "missing, extra or changed build input")
    target.mkdir(mode=0o700)
    for r in records:
        with regular_path(source, r["path"]).open("rb") as inp, (target / r["path"]).open("xb") as out:
            shutil.copyfileobj(inp, out, 1024**2)
    require(members(target) == records, "build input changed while snapshotting")


def read_policy(path, freeze, producer):
    """Selection is retained by WP-33 independently of either build directory."""
    doc = drop.read_document(path)
    require(doc["profile"] == "dcentos-build-selection/v1" and doc["source_commit"] == freeze
            and doc["version"] == drop.VERSION and re.fullmatch("[0-9a-f]{40}|[0-9a-f]{64}", freeze),
            "wrong build selection or freeze")
    from check_release_gates import freeze_readiness, retained
    freeze_readiness(retained(path.parent, doc["mining_readiness"]), freeze)
    rows = {r["producer"]: r for r in doc["targets"]}
    require(len(rows) == len(doc["targets"]), "duplicate selected producer")
    row = rows[producer]
    product = get_producer(producer)
    require(row["board_target"] == product.board_target and row["artifact_kind"] == product.artifact_kind
            and row["hardware_recipe"] == product.hardware_recipe and row["device_anchor_sha256"] == ANCHOR
            and HEX.fullmatch(row["toolchain_sha256"]) and HEX.fullmatch(row["build_inputs_sha256"])
            and re.fullmatch("sha256:[0-9a-f]{64}", row["builder_id"]) and row["inputs"],
            "wrong target, recipe, builder, inputs or trust anchor")
    require(HEX.fullmatch(row["source_build_recipe_sha256"]) and HEX.fullmatch(row["source_snapshot_id"])
            and re.fullmatch(r"DCENT_OS_Antminer/scripts/[a-z0-9_/-]+\.(py|sh)", row["source_build_recipe"])
            and ".." not in row["source_build_recipe"] and row["source_build_recipe"] != row["build_recipe"],
            "invalid upstream recipe or source snapshot identity")
    upstream = subprocess.check_output(["git", "show", freeze + ":" + row["source_build_recipe"]], cwd=ROOT)
    require(digest(upstream) == row["source_build_recipe_sha256"], "upstream recipe differs from F")
    for rec in row["inputs"]:
        name = drop.asset_name(rec["path"])
        require(not name.lower().endswith((".pem", ".key", ".sig", ".env", ".p12", ".pfx"))
                and type(rec["size"]) is int and rec["size"] > 0 and HEX.fullmatch(rec["sha256"]),
                "invalid unsigned build input")
    require(len({r["path"].casefold() for r in row["inputs"]}) == len(row["inputs"]), "aliased build inputs")
    require({"path": "release_ed25519.pub", "size": 113, "sha256": ANCHOR} in row["inputs"],
            "missing independently selected public release anchor")
    require(any(rec["sha256"] == row["toolchain_sha256"] for rec in row["inputs"]),
            "toolchain archive absent from the selected offline inputs")
    require(row["inputs"] == sorted(row["inputs"], key=lambda x: x["path"]), "build inputs must be sorted")
    rel = row["build_recipe"]
    require(rel == "DCENT_OS_Antminer/scripts/drop2_media_recipe.py", "unrecognized post-image recipe")
    recipe = subprocess.check_output(["git", "show", freeze + ":" + rel], cwd=ROOT)
    epoch = int(subprocess.check_output(["git", "show", "-s", "--format=%ct", freeze], cwd=ROOT))
    require(digest(recipe) == row["build_recipe_sha256"] and epoch == doc["source_date_epoch"],
            "builder recipe or deterministic timestamp differs from F")
    return {**row, "source_commit": freeze, "version": doc["version"], "source_date_epoch": epoch}, recipe


def build(action, selection, recipe, inputs, output, pair=None, *, source=None, log=None):
    """Only public bytes cross into the pre-provisioned WP-33 builder. Never pull an image."""
    output.mkdir(mode=0o700)
    require(all("," not in str(path) for path in (inputs, output, pair, source) if path), "ambiguous Docker mount")
    args = ["docker", "run", "--rm", "--pull=never", "--network=none", "--read-only",
            "--cap-drop=ALL", "--security-opt=no-new-privileges", "--tmpfs", "/tmp:exec",
            "-e", "HOME=/tmp", "-e", "LC_ALL=C", "-e", "TZ=UTC", "-e", "LIBGUESTFS_CACHEDIR=/tmp",
            "--user", f"{os.geteuid()}:{os.getegid()}", "--mount", f"type=bind,src={inputs},dst=/inputs,readonly",
            "--mount", f"type=bind,src={output},dst=/out"]
    if pair:
        args.extend(["--mount", f"type=bind,src={pair},dst=/runtime,readonly"])
    if source:
        snapshot = "/dcentos-source-snapshot-release"
        workspace = output.parent / "build-work"
        workspace.mkdir(mode=0o700)
        args.extend(["--mount", f"type=bind,src={source},dst=/source,readonly",
                     "--mount", f"type=bind,src={source.parent},dst={snapshot},readonly",
                     "--mount", f"type=bind,src={workspace},dst=/work"])
        for field in ("DCENT_DROP2_PREPARE=1", "DCENT_REQUIRE_RELEASE_PROVENANCE=1", "DCENT_REQUIRE_RELEASE_KEY=1",
                      "DCENT_RELEASE_IMAGE=1", "DCENT_PACKAGE_STATUS=release", "DCENT_RELEASE_PUBKEY_FILE=/inputs/release_ed25519.pub",
                      "DCENT_SOURCE_COMMIT=" + selection["source_commit"], "DCENT_SOURCE_TREE_STATE=exact_git_object_snapshot",
                      "DCENT_SOURCE_COMMIT_EPOCH=" + str(selection["source_date_epoch"]), "DCENT_CAPSULE_PROVENANCE_VERIFIED=1",
                      "DCENT_RELEASE_CAPSULE_MODE=1", "DCENT_PROVENANCE_GIT_OBJECT_REPO=/work/object-repo",
                      "DCENT_PROVENANCE_SOURCE_SNAPSHOT=" + snapshot + "/snapshot.json",
                      "DCENT_PROVENANCE_HELPER=/source/DCENT_OS_Antminer/scripts/source_snapshot.py"):
            args.extend(["-e", field])
    for key in ("source_commit", "source_date_epoch", "producer", "board_target", "hardware_recipe", "version", "artifact_kind"):
        args.extend(["-e", f"{key.upper()}={selection[key]}"])
    product = get_producer(selection["producer"])
    args.extend(["-e", "RUNTIME_ROOT=" + product.runtime_root, "-e", "CARGO_VARIANT=" + product.cargo_variant])
    recipe_name = selection["source_build_recipe"] if source else selection["build_recipe"]
    cmd = (["/usr/bin/python3", selection["builder_id"], "-I", "-B", "-", action]
           if recipe_name.endswith(".py") else ["/bin/bash", selection["builder_id"], "-se", "--", action])
    if source:
        # Give the in-container provenance checker just the selected Git objects. The
        # host's repository configuration, hooks, remotes and credentials stay outside.
        prefix = """set -eu
repo="$DCENT_PROVENANCE_GIT_OBJECT_REPO"
format=sha1
if [ "${#SOURCE_COMMIT}" -eq 64 ]; then format=sha256; fi
git init -q --template= --object-format="$format" "$repo"
git -C "$repo" index-pack --stdin </inputs/freeze.pack >/dev/null
printf '%s\\n' "$SOURCE_COMMIT" >"$repo/.git/HEAD"
python3 -I -B "$DCENT_PROVENANCE_HELPER" verify-against-git --repo-root "$repo" --commit "$SOURCE_COMMIT" "$DCENT_PROVENANCE_SOURCE_SNAPSHOT" >/dev/null
exec "$@"
"""
        cmd = ["/bin/bash", selection["builder_id"], "-ec", prefix, "drop2-build", cmd[0], *cmd[2:]]
    with tempfile.TemporaryDirectory(dir=output.parent) as library:
        for module in ("projects/dcent-toolbox/src/dcent_toolbox/core/squashfs_files.py",
                       "projects/dcent-toolbox/src/dcent_toolbox/core/flat_fat32.py",
                       "DCENT_OS_Antminer/scripts/drop2_carriers.py"):
            (Path(library) / Path(module).name).write_bytes(subprocess.check_output(
                ["git", "show", selection["source_commit"] + ":" + module], cwd=ROOT))
        subprocess.run([*args, "--mount", f"type=bind,src={library},dst=/recipe-lib,readonly",
                        "-i", "--entrypoint", *cmd], input=recipe, check=True,
                       stdout=log, stderr=subprocess.STDOUT if log else None,
                       env={"PATH": os.defpath, "HOME": library, "LC_ALL": "C"})


def tree_inventory(archive):
    """Compare unpacked rootfs metadata and payloads without extracting paths on the host."""
    tree = {}
    with tarfile.open(archive, "r:") as tar:
        for m in tar:
            name = m.name.removeprefix("./").rstrip("/")
            if name in ("", ".") and m.isdir():
                name = "."
            require(name and str(PurePosixPath(name)) == name and not name.startswith("/")
                    and ".." not in PurePosixPath(name).parts and name not in tree and len(tree) < 150000,
                    "duplicate or noncanonical rootfs path")
            require(m.isfile() or m.isdir() or m.issym() or m.islnk() or m.isdev(), "unsupported rootfs member")
            require(not m.sparse, "sparse rootfs members require explicit review")
            content = None
            if m.isfile():
                with tar.extractfile(m) as source:
                    content = hashlib.file_digest(source, "sha256").hexdigest()
            tree[name] = (m.type, m.mode, m.uid, m.gid, m.linkname, m.devmajor, m.devminor, m.size, content,
                          m.mtime, tuple(sorted((k, v) for k, v in m.pax_headers.items()
                                                if k.startswith(("SCHILY.", "LIBARCHIVE.")))))
    require(tree, "empty unpacked rootfs")
    require(all(all(parent == PurePosixPath(".") or tree.get(str(parent), (None,))[0] == tarfile.DIRTYPE
                    for parent in PurePosixPath(name).parents) for name in tree), "missing or indirect rootfs parent")
    return tree


def package_prefix(board, sd_payload):
    return f"dcentos-{board}-sdcard/" if sd_payload else f"sysupgrade-{board}/"


def ota(path, board, sd_payload=False):
    prefix = package_prefix(board, sd_payload)
    table = {}
    manifest = None
    with tarfile.open(path, "r:") as tar:
        for m in tar:
            if m.isdir() and m.name.rstrip("/") == prefix[:-1]:
                continue
            require(m.isfile() and not m.sparse and m.name.startswith(prefix), "unexpected OTA member")
            name = drop.asset_name(m.name[len(prefix):])
            require(name not in table and name != "MANIFEST.sig", "signed or duplicate unsigned OTA member")
            f = tar.extractfile(m)
            with f:
                if name == "MANIFEST.json":
                    require(0 < m.size <= 262144, "invalid inner manifest size")
                    raw = f.read()
                    manifest = json.loads(raw, object_pairs_hook=drop.unique_object)
                    sha = digest(raw)
                else:
                    sha = hashlib.file_digest(f, "sha256").hexdigest()
            table[name] = (m.size, sha)
    require(manifest and table.get("release_ed25519.pub") == (113, ANCHOR), "wrong OTA leaf")
    wire = (manifest.get("package_type") == "sdcard_payload" and manifest.get("nand_install") is False
            if sd_payload else manifest.get("artifact_maturity") == "experimental")
    require(wire and manifest["board_target"] == board
            and manifest["version"] == drop.VERSION, "wrong unsigned OTA identity or wire maturity")
    for rec in manifest["payloads"].values():
        path = rec["path"]
        require(path.startswith(prefix) and table[drop.asset_name(path[len(prefix):])] == (rec["size"], rec["sha256"]),
                "OTA manifest does not bind payload")
    return table, manifest


def inspect_prepared(root, selection):
    expected = {PACKAGE, RUNTIME, "rootfs.tar"}
    require({p.name for p in root.iterdir()} == expected, "expected exactly the unsigned media, runtime subject and rootfs")
    records = members(root)
    tree = tree_inventory(root / "rootfs.tar")
    require(not set(PAIR).intersection(tree), "unsigned rootfs already contains a runtime signature or descriptor")
    anchor = tree.get("etc/dcentos/release_ed25519.pub")
    require(anchor and anchor[0] == tarfile.REGTYPE and anchor[7:9] == (113, ANCHOR),
            "prepared rootfs device anchor differs from snapshot B")
    subject = runtime.signed_runtime.manifest_document(runtime.regular_bytes(root / RUNTIME, 4096))
    daemon_path = runtime.DAEMON
    if tree[daemon_path][0] == tarfile.LNKTYPE:
        daemon_path = tree[daemon_path][4].removeprefix("./")
    daemon = tree[daemon_path]
    require(subject["board_target"] == selection["board_target"] and subject["version"] == selection["version"]
            and subject["hardware_recipe"] == selection["hardware_recipe"]
            and (subject["daemon_size"], subject["daemon_sha256"]) == (daemon[7], daemon[8]),
            "prepared runtime subject does not describe the selected daemon")
    with tarfile.open(root / "rootfs.tar", "r:") as tar:
        regular = {m.name.removeprefix("./"): m for m in tar if m.isfile()}
        require(daemon_path in regular, "prepared daemon must resolve to a regular file")
        identity = runtime.build_identity(tar.extractfile(regular[daemon_path]).read(runtime.MAX_DAEMON + 1))
        anchor_bytes = tar.extractfile(regular["etc/dcentos/release_ed25519.pub"]).read(114)
        settings = runtime.SETTINGS_DEFAULT
        is_a7 = subject.get("manifest_profile") == getattr(runtime.signed_runtime, "PROFILE_A7", None)
        if settings in tree:
            require(settings in regular and 0 < regular[settings].size <= runtime.signed_runtime.MAX_SETTINGS,
                    "invalid in-image settings default")
            settings_bytes = tar.extractfile(regular[settings]).read()
            expected_settings_sha = (
                runtime.signed_runtime.a7_config_digest(settings_bytes, require_disconnect_off="b6_mining" in subject)
                if is_a7 else runtime.signed_runtime.settings_default_digest(settings_bytes)
            )
            require(subject.get("settings_default_sha256") == expected_settings_sha,
                    "prepared settings default differs from runtime subject")
        else:
            require("settings_default_sha256" not in subject, "prepared settings default is absent")
        if is_a7:
            first_boot = (
                runtime.signed_runtime.XIL_CONFIG
                if subject["board_target"] == "am2-s19j"
                and subject["hardware_recipe"] == "am2-s19j-xil-loki"
                and selection["producer"] != "am2-s19j-sd"
                else runtime.signed_runtime.FIRST_BOOT_CONFIG
            )
            require(first_boot in regular and 0 < regular[first_boot].size <= runtime.signed_runtime.MAX_SETTINGS,
                    "invalid in-image first-boot config")
            first_boot_bytes = tar.extractfile(regular[first_boot]).read()
            require(subject.get("first_boot_config_sha256") == runtime.signed_runtime.a7_config_digest(
                first_boot_bytes, require_disconnect_off="b6_mining" in subject),
                "prepared first-boot config differs from runtime subject")
        native = runtime.signed_runtime.NATIVE_SD_PROFILE
        if selection["producer"] == "am2-s19j-sd":
            require(native in regular and 0 < regular[native].size <= runtime.signed_runtime.MAX_NATIVE_SD_PROFILE
                    and subject.get("native_sd_profile_sha256") == tree[native][8], "native S19j storage binding differs")
        else:
            require("native_sd_profile_sha256" not in subject, "unexpected native SD profile in runtime subject")
    with tempfile.TemporaryDirectory() as directory:
        public = Path(directory) / "release.pub"
        public.write_bytes(anchor_bytes)
        require(identity["version"] == selection["version"] and identity["public_key"].hex() == public_anchor(public)
                and identity["machine"] == (183 if get_producer(selection["producer"]).cargo_variant == "amlogic" else 40),
                "compiled daemon differs from selected version, architecture or public signer")
    if selection["artifact_kind"] != "native-sd-image":
        _, inner = ota(root / PACKAGE, selection["board_target"], selection["artifact_kind"] == "sd-payload-tar")
        require(inner["provenance"]["source_commit"] == selection["source_commit"], "prepared OTA source differs from F")
    return records


def receipt(selection, files):
    return {"profile": "dcentos-unsigned-prepare/v1", "selection": selection, "members": files}


def readback(selection, recipe, package, scratch):
    """The inspector sees only the actual media, never a claimed tree or a pair of sidecars."""
    media = scratch / "media"
    media.mkdir()
    shutil.copyfile(package, media / PACKAGE)
    view = scratch / "readback"
    build("inspect", selection, recipe, media, view)
    require({p.name for p in view.iterdir()} == {"rootfs.tar", "carrier.sha256"}, "incomplete media readback")
    members(view)
    carrier = (view / "carrier.sha256").read_text().strip()
    require(HEX.fullmatch(carrier), "invalid carrier digest")
    return view / "rootfs.tar", carrier


def promote(stage, destination):
    if destination.exists():
        require(not destination.is_symlink() and members(destination) == members(stage), "conflicting resumed output")
    else:
        move_directory(stage, destination)


def move_directory(source, destination):
    from atomic_publish_directory import linux_rename_directory_noreplace
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent = os.open(source.parent, flags)
    try:
        target = os.open(destination.parent, flags)
        try:
            linux_rename_directory_noreplace(parent, source.name, target, destination.name)
        finally:
            os.close(target)
    finally:
        os.close(parent)


def prepare(policy, freeze, producer, inputs, dest, *, build_records=None):
    private_dir(dest.parent)
    separated(policy, inputs, dest)
    require("DCENT_RELEASE_SIGNING_KEY" not in os.environ, "prepare refuses a signing environment")
    selection, recipe = read_policy(policy, freeze, producer)
    if dest.exists() or dest.is_symlink():
        private_dir(dest)
        verified_prepare(dest, selection)
    with tempfile.TemporaryDirectory(dir=dest.parent) as scratch:
        scratch = Path(scratch)
        clone_members(inputs, scratch / "inputs", selection["inputs"] if build_records is None else build_records)
        output = scratch / "output"
        build("prepare", selection, recipe, scratch / "inputs", output)
        document = receipt(selection, inspect_prepared(output, selection))
        visible, _ = readback(selection, recipe, output / PACKAGE, scratch)
        require(tree_inventory(visible) == tree_inventory(output / "rootfs.tar"), "prepared rootfs differs from media")
        (output / PREPARED).write_bytes(drop.json_bytes(document))
        promote(output, dest)
    return digest(drop.json_bytes(document))


def prepare_build(policy, freeze, name, source_snapshot, inputs, dest, audit):
    """Run the independently selected WP-33 upstream invocation before packaging its raw members."""
    import source_snapshot as snapshots
    require("DCENT_RELEASE_SIGNING_KEY" not in os.environ, "prepare refuses a signing environment")
    private_dir(dest.parent)
    private_dir(audit.parent)
    separated(policy, source_snapshot.parent, inputs, dest, audit)
    selected, _ = read_policy(policy, freeze, name)
    require(any(r["path"] == "freeze.pack" for r in selected["inputs"]), "missing source-object pack for the frozen build")
    upstream = selected["source_build_recipe"]
    recipe = subprocess.check_output(["git", "show", freeze + ":" + upstream], cwd=ROOT)
    require(digest(recipe) == selected["source_build_recipe_sha256"], "upstream recipe differs from F")
    def authenticate():
        observed = snapshots.verify_against_git(ROOT, freeze, source_snapshot)
        require(observed["snapshot_id"] == selected["source_snapshot_id"], "source snapshot differs from selection")
        return Path(observed["tree"])
    tree = authenticate()
    require((tree / upstream).is_file(), "upstream recipe absent from release snapshot")
    require(not audit.exists() and not audit.is_symlink(), "build audit destination already used")
    with tempfile.TemporaryDirectory(dir=audit.parent) as temporary:
        work = Path(temporary)
        pinned = work / "inputs"
        clone_members(inputs, pinned, selected["inputs"])
        raw = work / "upstream"
        with (work / "build.log").open("xb") as log:
            build("produce", selected, recipe, pinned, raw, source=tree, log=log)
        authenticate()
        require(members(pinned) == selected["inputs"], "upstream build inputs changed")
        require({p.name for p in raw.iterdir()} == {"members", "audit"}, "upstream producer must emit members and audit")
        evidence = raw / "audit"
        for group in (evidence, raw / "members"):
            require(group.is_dir() and group.resolve() == group and any(group.iterdir()) and
                    all(not p.name.lower().endswith((".sig", ".pem", ".key", ".p12", ".pfx", ".env"))
                        for p in group.iterdir()), "unexpected signed or private upstream input")
        members(evidence)
        require((work / "build.log").stat().st_size, "missing upstream build log")
        binding = prepare(policy, freeze, name, raw / "members", dest, build_records=members(raw / "members"))
        # The build log and portable audit projections are retained independently of the reproducible members.
        bundle = work / "retained"
        bundle.mkdir(mode=0o700)
        (work / "build.log").rename(bundle / "build.log")
        evidence.rename(bundle / "audit")
        move_directory(bundle, audit)
    return binding


def verified_prepare(source, selected):
    names = {p.name for p in source.iterdir()}
    require(names == {PACKAGE, RUNTIME, "rootfs.tar", PREPARED}, "incomplete or extra prepared members")
    binding = drop.read_document(regular_path(source, PREPARED))
    actual = [r for r in members(source) if r["path"] != PREPARED]
    require(binding == receipt(selected, actual), "prepare binding, member digest or target changed")
    return digest(drop.json_bytes(binding)), actual


def bind_builds(policy, approvals, freeze, producer, a, b, *, build_receipts=None):
    private_dir(a)
    private_dir(b)
    separated(policy, approvals, a, b)
    selected, recipe = read_policy(policy, freeze, producer)
    left, records = verified_prepare(a, selected)
    right, _ = verified_prepare(b, selected)
    approval = drop.read_document(approvals)
    require(approval["profile"] == "dcentos-double-build/v1" and approval["source_commit"] == freeze
            and approval["selection_sha256"] == file_record(policy.parent, policy.name)["sha256"],
            "wrong independent WP-33 double-build record")
    from check_release_gates import retained, retained_document
    entry = approval["targets"][producer]
    invocations, logs = set(), set()
    for phase, binding in (("a", left), ("b", right)):
        path, audit = retained_document(approvals.parent, entry[phase])
        separated(a, b, path)
        require(audit["profile"] == "dcentos-wp33-build/v1" and audit["build"] == phase
                and audit["unsigned_prepare_sha256"] == binding
                and all(audit[k] == selected[k] for k in ("producer", "source_commit", "version", "board_target",
                        "hardware_recipe", "build_recipe_sha256", "toolchain_sha256", "build_inputs_sha256",
                        "device_anchor_sha256", "builder_id", "inputs")), "wrong independent build record")
        require(HEX.fullmatch(audit["invocation"]), "missing build invocation")
        log = retained(path.parent, audit["build_log"])
        separated(a, b, path, log)
        invocations.add(audit["invocation"])
        logs.add((log.stat().st_dev, log.stat().st_ino))
        for field in ("source_build_recipe_sha256", "source_snapshot_id"):
            require(audit[field] == selected[field], "upstream invocation differs from selection")
        if build_receipts is not None:
            build_receipts[phase] = (audit, log)
    require(len(invocations) == len(logs) == 2 and left == right, "independent unsigned build bindings differ")
    return selected, recipe, records, left


def root_delta(prepared, rebuilt, pair):
    before, after = tree_inventory(prepared), tree_inventory(rebuilt)
    require(not set(PAIR).intersection(before) and after.keys() == before.keys() | set(PAIR),
            "finish rootfs must add exactly the runtime pair")
    require(all(after[k] == v for k, v in before.items()), "finish changed prepared rootfs metadata or content")
    for k in PAIR:
        record = after[k]
        data = (pair / PurePosixPath(k).name).read_bytes()
        require(record[:4] == (tarfile.REGTYPE, 0o644, 0, 0) and record[7:9] == (len(data), digest(data)),
                "finished rootfs runtime member differs from verified public pair")


def ota_delta(original, rebuilt, board, sd_payload=False):
    prefix = package_prefix(board, sd_payload)
    roots = {"ramdisk.gz": "ramdisk.gz", "uramdisk.image.gz": "uramdisk.image.gz"} if sd_payload else {"rootfs": "root"}
    a, template = ota(original, board, sd_payload)
    b, final = ota(rebuilt, board, sd_payload)
    fixed = a.keys() - set(roots.values()) - {"MANIFEST.json", "SHA256SUMS"}
    require(a.keys() == b.keys() and all(a[k] == b[k] for k in fixed),
            "finish changed a non-root OTA payload")
    def headers(path):
        with tarfile.open(path, "r:") as archive:
            return [(m.name, m.type, m.mode, m.mtime, m.uid, m.gid, m.uname, m.gname, m.pax_headers) for m in archive]
    require(headers(original) == headers(rebuilt), "finish changed OTA member order or metadata")
    if "SHA256SUMS" in a:
        member = prefix + "SHA256SUMS"
        with tarfile.open(original, "r:") as pre, tarfile.open(rebuilt, "r:") as post:
            checks = pre.extractfile(member).read(65537)
            updated = post.extractfile(member).read(65537)
            for name in roots.values():
                old, new = ((table[name][1] + "  " + name + "\n").encode() for table in (a, b))
                require(len(checks) <= 65536 and checks.splitlines(True).count(old) == 1, "invalid prepared checksum")
                checks = checks.replace(old, new)
            require(updated == checks, "OTA checksum delta exceeds rebuilt root")
    for label, name in roots.items():
        root = template["payloads"][label]
        require(root["path"] == prefix + name, "wrong prepared rootfs subject")
        root.update(size=b[name][0], sha256=b[name][1])
    require(template == final, "inner manifest delta exceeds the rebuilt root payload")
    if board == "am1-s9":
        profile = final.get("storage_profile", "legacy")
        sizes = [b[name][0] for name in ("kernel", "root")]
        if profile != "legacy" or final["toolbox"]["install_mode"] != "first_install_only":
            for label, size in zip(("kernel", "rootfs"), sizes):
                subprocess.run(["sh", "-c", '. "$1" && dcent_zynq_geometry_require_storage_payload_fit "$2" "$3" "$4" "$5"',
                                "geometry", SC / "lib/sysupgrade_zynq_geometry.sh", board, profile, label, str(size)],
                               check=True, capture_output=True)
    return final


def sign(subject, key, pub):
    subprocess.run([sys.executable, "-I", "-B", str(SC / "sign_release_artifact.py"), str(subject), "--pubkey", str(pub)],
                   env={**os.environ, "DCENT_RELEASE_SIGNING_KEY": str(key)}, check=True, capture_output=True)
    signature = Path(str(subject) + ".sig")
    runtime.verify_signature(subject, signature, pub)
    return signature


def seal_ota(src, dst, board, key, pub, scratch, epoch, sd_payload=False):
    inner = package_prefix(board, sd_payload) + "MANIFEST.json"
    with tarfile.open(src, "r:") as incoming, tarfile.open(dst, "x:", format=tarfile.PAX_FORMAT) as out:
        for m in incoming:
            with_data = incoming.extractfile(m) if m.isfile() else None
            out.addfile(m, with_data)
            if m.name == inner:
                subject = scratch / "MANIFEST.json"
                subject.write_bytes(incoming.extractfile(m).read())
                signed = sign(subject, key, pub)
                sig = tarfile.TarInfo(inner[:-4] + "sig")
                sig.mtime, sig.mode, sig.size = epoch, 0o644, 64
                with signed.open("rb") as stream:
                    out.addfile(sig, stream)


def finish(policy, approvals, freeze, producer, a, b, dest, pub, retained):
    private_dir(dest.parent)
    separated(policy, approvals, a, b, dest)
    key = drop.signing_key(dest.parent)
    drop.drop1_key(pub, retained, dest.parent)
    signer = public_anchor(pub)
    separated(key, policy, approvals, a, b, dest, pub, Path(retained))
    drop.match_signer(key, pub)
    selected, recipe, records, binding = bind_builds(policy, approvals, freeze, producer, a, b)
    product = get_producer(producer)
    if dest.exists() or dest.is_symlink():
        private_dir(dest)
        primary = product.primary_artifact
        require({p.name for p in dest.iterdir()} == {primary, primary + ".sig", primary + "." + RUNTIME,
                primary + ".runtime-image.sig", FINISHED, FINISHED + ".sig"}, "incomplete resumed finish")
        prior = drop.signed_document(dest / FINISHED, pub)
        require(prior["unsigned_prepare_sha256"] == binding and prior["builder_id"] == selected["builder_id"]
                and prior["source_commit"] == freeze and prior["producer"] == producer
                and prior["finished"] == prior["repeat_finish"] == file_record(dest, primary),
                "resumed finish differs from selected build")
        runtime.verify_signature(dest / primary, dest / (primary + ".sig"), pub)
        runtime.verify_signature(dest / (primary + "." + RUNTIME), dest / (primary + ".runtime-image.sig"), pub)
        from release_runtime_exports import verify_artifact_runtime
        verify_artifact_runtime(dest / primary, dest / (primary + "." + RUNTIME), dest / (primary + ".runtime-image.sig"),
                                pub, product.board_target, drop.read_document(a / RUNTIME)["channel"], drop.VERSION,
                                product.hardware_recipe, artifact_kind=product.artifact_kind)
        require((dest / (primary + "." + RUNTIME)).read_bytes() == (a / RUNTIME).read_bytes(),
                "resumed runtime subject differs from prepared input")
    with tempfile.TemporaryDirectory(dir=dest.parent) as temporary:
        scratch = Path(temporary)
        protected = scratch / "prepared"
        protected.mkdir()
        for rec in records:
            shutil.copyfile(regular_path(a, rec["path"]), protected / rec["path"])
        require(inspect_prepared(protected, selected) == records, "protected bytes differ from reviewed builds")
        visible, carrier = readback(selected, recipe, protected / PACKAGE, scratch)
        require(tree_inventory(visible) == tree_inventory(protected / "rootfs.tar"), "prepared readback differs")
        pair = scratch / "pair"
        pair.mkdir()
        shutil.copyfile(protected / RUNTIME, pair / RUNTIME)
        signature = sign(pair / RUNTIME, key, pub)
        signature.rename(pair / "runtime-image.sig")
        materialized = []
        for attempt in ("first", "second"):
            replay = scratch / attempt
            build("finish", selected, recipe, protected, replay, pair)
            require({p.name for p in replay.iterdir()} == {PACKAGE}, "incomplete or extra finish output")
            members(replay)
            visible, shell = readback(selected, recipe, replay / PACKAGE, replay)
            require(shell == carrier, "finish changed media outside the rebuilt rootfs")
            root_delta(protected / "rootfs.tar", visible, pair)
            result = replay / product.primary_artifact
            if product.artifact_kind != "native-sd-image":
                sd_payload = product.artifact_kind == "sd-payload-tar"
                inner = ota_delta(protected / PACKAGE, replay / PACKAGE, product.board_target, sd_payload)
                seal_ota(replay / PACKAGE, result, product.board_target, key, pub, replay, selected["source_date_epoch"], sd_payload)
                mode = "first_install_only" if sd_payload else inner["toolbox"]["install_mode"]
                drop.verify_ota(result, product.board_target, mode, freeze, pub, sd_payload=sd_payload)
            else:
                (replay / PACKAGE).rename(result)
            from release_runtime_exports import verify_artifact_runtime
            verify_artifact_runtime(result, pair / RUNTIME, pair / "runtime-image.sig", pub,
                                    product.board_target, drop.read_document(pair / RUNTIME)["channel"], drop.VERSION,
                                    selected["hardware_recipe"], artifact_kind=product.artifact_kind)
            materialized.append(file_record(replay, result.name))
        require(materialized[0] == materialized[1], "two pinned-builder finishes differ")
        out = scratch / "finished"
        out.mkdir(mode=0o700)
        primary = out / product.primary_artifact
        shutil.copyfile(scratch / "first" / primary.name, primary)
        sign(primary, key, pub)
        for suffix in (RUNTIME, "runtime-image.sig"):
            shutil.copyfile(pair / suffix, out / (primary.name + "." + suffix))
        proof = {"profile": "dcentos-deterministic-finish/v1", "source_commit": freeze, "producer": producer,
                 "board_target": product.board_target, "hardware_recipe": selected["hardware_recipe"],
                 "signer": signer, "unsigned_prepare_sha256": binding, "builder_id": selected["builder_id"],
                 "finished": materialized[0], "repeat_finish": materialized[1]}
        (out / FINISHED).write_bytes(drop.json_bytes(proof))
        sign(out / FINISHED, key, pub)
        promote(out, dest)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=("prepare", "finish"))
    for k in ("selection", "inputs", "approvals", "a", "b", "out", "audit", "source-snapshot"):
        p.add_argument("--" + k, type=Path, required=k in ("selection", "out"))
    p.add_argument("--freeze", required=True)
    p.add_argument("--producer", required=True)
    p.add_argument("--date", help="WP-33s release date as YYYYMMDD")
    args = p.parse_args(argv)
    try:
        os.umask(0o077)
        require(subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT).decode().strip() == args.freeze and
                not subprocess.check_output(["git", "status", "--porcelain", "-uall"], cwd=ROOT),
                "operator entry requires a clean checkout at the selected F")
        from release_train import workspace_version
        require(workspace_version() == drop.VERSION, "freeze checkout has the wrong workspace version")
        if args.action == "prepare":
            require(args.inputs and args.source_snapshot and args.audit and not any((args.a, args.b, args.approvals, args.date)),
                    "prepare requires authenticated source, keyless upstream inputs and a fresh build audit directory")
            print(prepare_build(args.selection, args.freeze, args.producer, args.source_snapshot, args.inputs,
                                args.out, args.audit))
        else:
            require(args.approvals and args.a and args.b and args.date and args.audit and not args.inputs and not args.source_snapshot,
                    "finish requires two independently retained builds, their audit and the release date")
            from drop2_producer_result import producer_result
            producer_result(args.selection, args.approvals, args.freeze, args.producer, args.a, args.b, args.out,
                            args.audit, args.date, Path(os.environ.get("DCENT_RELEASE_PUBKEY_FILE", "")),
                            os.environ.get("DROP1_PEM"))
        return 0
    except (ValueError, RuntimeError, KeyError, TypeError, OSError, tarfile.TarError, subprocess.SubprocessError) as exc:
        print("Drop-2 " + args.action + " refused: " + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

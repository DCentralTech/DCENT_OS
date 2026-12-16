#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Compose exact S21 DEVELOPMENT media selecting the original restricted init.

One explicit SSH public-key record is added to the retained root. Original
init, marker and early-helper decisions remain intact. This ordinary-file
producer does not execute init, SSH, reboot or any controller operation.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import modern_amlogic_console_sd as console  # noqa: E402
import modern_amlogic_managed_root as managed  # noqa: E402
import modern_amlogic_update_sd as update  # noqa: E402

need, pin, reader, fat, guard = console.need, console.pin, console.reader, console.fat, console.guard
SCHEMA = "dcentos.modern-aml-restricted-init-sd/v1"
LIVE_MINING_SCHEMA = "dcentos.modern-aml-live-mining-sd/v1"
BOOTARGS = "console=ttyAML0,115200n8 rdinit=/init"
LIVE_MINING_BOOTARGS = "console=ttyAML0,115200n8 rdinit=/sbin/init dcentos.sd_profile=live-mining"
PREFIX = "/dcentos/s21-managed/"
PAYLOAD_NAMES = ("Image", "ramdisk.uimage", "final.dtb", "boot-guard.bin")
ROOT_NAMES = {"aml_autoscript", "DCENT-MANAGED.cmd", "dcent-aml-restart2-update",
              "DCENT-S21-MANAGED.txt", "DCENT-S21-MANAGED.json"}
ADMITTED_TARGETS = (
    "am3-s19xp",
    "am3-s19jxp",
    "am3-s19k",
    "am3-s21",
    "am3-s21pro",
    "am3-s21xp",
)
PROFILES = ("restricted-init", "live-mining")


def resolve_current_version() -> str:
    """Read current workspace DCENT_OS version instead of pinning a stale build."""
    project_root = Path(__file__).resolve().parent.parent
    cargo_toml = project_root / "dcentrald" / "Cargo.toml"
    if cargo_toml.is_file():
        for line in cargo_toml.read_text(encoding="utf-8").splitlines():
            match = re.match(r'^\s*version\s*=\s*"([^"]+)"', line)
            if match:
                return match.group(1)
    version_file = project_root / "br2_external_dcentos/board/amlogic/rootfs-overlay/etc/dcentos-version"
    if version_file.is_file():
        text = version_file.read_text(encoding="utf-8").strip()
        if text:
            return text.splitlines()[0].strip()
    raise ValueError("unable to determine current DCENT_OS workspace version")


def target_profile_config(
    target: str = "am3-s21",
    profile: str = "restricted-init",
    version: str | None = None,
) -> dict:
    need(target in ADMITTED_TARGETS, f"unadmitted Amlogic SD target: {target!r}")
    need(profile in PROFILES, f"unsupported Amlogic SD profile: {profile!r}")
    resolved_version = version or resolve_current_version()
    need(bool(re.fullmatch(r"[0-9A-Za-z._+-]+", resolved_version)),
         f"malformed target version: {resolved_version!r}")
    slug = target.removeprefix("am3-")
    tag = slug.upper()
    prefix = PREFIX if target == "am3-s21" else f"/dcentos/{slug}-managed/"
    is_live_mining = profile == "live-mining"
    bootargs = LIVE_MINING_BOOTARGS if is_live_mining else BOOTARGS
    root_names = (
        ROOT_NAMES
        if target == "am3-s21"
        else {
            "aml_autoscript",
            "DCENT-MANAGED.cmd",
            "dcent-aml-restart2-update",
            f"DCENT-{tag}-MANAGED.txt",
            f"DCENT-{tag}-MANAGED.json",
        }
    )
    return {
        "board_target": target,
        "slug": slug,
        "tag": tag,
        "profile": profile,
        "version": resolved_version,
        "schema": LIVE_MINING_SCHEMA if is_live_mining else SCHEMA,
        "prefix": prefix,
        "bootargs": bootargs,
        "root_names": root_names,
        "txt_name": f"DCENT-{tag}-MANAGED.txt",
        "json_name": f"DCENT-{tag}-MANAGED.json",
        "daemon_started": is_live_mining,
    }


def memory_recipe(root_bytes, fdt_bytes):
    need(type(root_bytes) is int and 64 < root_bytes < 32 * 1024**2
         and type(fdt_bytes) is int and 40 < fdt_bytes < 64 * 1024,
         "bounded legacy root and FDT extents required")
    compressed = root_bytes - 64
    start = (guard.signed.layout.INITRD_HIGH - 1 - compressed) & ~4095
    addresses = {"Image": 0x01080000, "ramdisk.uimage": start - 64,
                 "final.dtb": 0x056A2000, "boot-guard.bin": guard.GUARD_ADDRESS}
    spans = [(0x01080000, 0x01080000 + 0xF2B000),
             (addresses["final.dtb"], addresses["final.dtb"]
              + ((fdt_bytes + console.FDT_WORK_MARGIN + 4095) & ~4095)),
             (start - 64, start + compressed + 1),
             (guard.GUARD_ADDRESS, guard.GUARD_ADDRESS + guard.GUARD_MAX),
             (guard.CRC_ADDRESS, guard.CRC_ADDRESS + 4),
             (guard.SCRIPT_ADDRESS, guard.SCRIPT_ADDRESS + guard.SCRIPT_MAX),
             (0x05000000, 0x05400000), (0x07400000, 0x07500000)]
    for index, (begin, end) in enumerate(spans):
        need(0 < begin < end <= 0x10000000, "managed boot span exceeds pinned 256MiB model")
        for lo, hi in spans[:index]:
            need(end <= lo or hi <= begin, "managed boot memory spans overlap")
    return addresses, spans, start, start + compressed


def _verify_ed25519_signature(manifest_bytes: bytes, sig_bytes: bytes, pubkey_pem: bytes) -> None:
    """Verify Ed25519 MANIFEST.sig over exact MANIFEST.json bytes via openssl pkeyutl."""
    import subprocess

    need(len(sig_bytes) == 64, f"Ed25519 MANIFEST.sig must be 64 bytes (got {len(sig_bytes)})")
    need(b"BEGIN PUBLIC KEY" in pubkey_pem and b"END PUBLIC KEY" in pubkey_pem,
         "release_ed25519.pub must be a valid PEM public key")
    with tempfile.TemporaryDirectory() as vdir:
        vpath = Path(vdir)
        mfile = vpath / "MANIFEST.json"
        sfile = vpath / "MANIFEST.sig"
        kfile = vpath / "release_ed25519.pub"
        mfile.write_bytes(manifest_bytes)
        sfile.write_bytes(sig_bytes)
        kfile.write_bytes(pubkey_pem)
        res = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-rawin", "-pubin",
             "-inkey", str(kfile), "-sigfile", str(sfile), "-in", str(mfile)],
            capture_output=True,
        )
        need(res.returncode == 0,
             f"Ed25519 MANIFEST.sig verification failed: {res.stderr.decode('utf-8', 'replace').strip()}")


def _extract_signed_target_package(
    package: bytes,
    target: str,
    release_pubkey_pem: bytes | None = None,
) -> tuple[bytes, bytes, dict, int]:
    """Verify Ed25519 signature & every payload digest, then return (kernel, root, manifest, source_date_epoch)."""
    import io
    import re
    import tarfile

    top = f"sysupgrade-{target}"
    allowed = {"MANIFEST.json", "MANIFEST.sig", "release_ed25519.pub", "METADATA", "SHA256SUMS", "kernel", "root"}
    members: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(package), mode="r:*") as archive:
        for member in archive.getmembers():
            clean = member.name.rstrip("/")
            need(".." not in Path(clean).parts and not clean.startswith("/"),
                 f"unsafe archive path: {member.name}")
            if member.isdir():
                need(clean == top, f"unexpected archive directory: {member.name}")
                continue
            need(member.isfile() and not member.issym() and not member.islnk(),
                 f"non-regular archive member refused: {member.name}")
            parts = clean.split("/")
            need(len(parts) == 2 and parts[0] == top and parts[1] in allowed,
                 f"foreign archive member: {member.name}")
            need(parts[1] not in members, f"duplicate archive member: {member.name}")
            members[parts[1]] = archive.extractfile(member).read()
    for required in ("MANIFEST.json", "MANIFEST.sig", "METADATA", "kernel", "root"):
        need(required in members, f"signed sysupgrade package missing {top}/{required}")

    pkg_pub = members.get("release_ed25519.pub")
    if release_pubkey_pem is not None:
        if pkg_pub is not None:
            need(pkg_pub.strip() == release_pubkey_pem.strip(),
                 "package release_ed25519.pub does not match pinned release anchor")
        verify_pub = release_pubkey_pem
    else:
        need(pkg_pub is not None, f"signed sysupgrade package missing {top}/release_ed25519.pub")
        verify_pub = pkg_pub
    _verify_ed25519_signature(members["MANIFEST.json"], members["MANIFEST.sig"], verify_pub)

    manifest = reader.object_json(members["MANIFEST.json"])
    need(manifest.get("board_target") == target and manifest.get("board") == target,
         f"package board_target {manifest.get('board_target')!r} != requested {target!r}")

    payloads = manifest.get("payloads")
    need(isinstance(payloads, dict), "manifest payloads must be a JSON object")
    role_defaults = {"kernel": "kernel", "rootfs": "root", "metadata": "METADATA"}
    for required_role in ("kernel", "rootfs", "metadata"):
        need(required_role in payloads, f"manifest payloads missing required role {required_role!r}")
    for role, entry in payloads.items():
        need(isinstance(entry, dict), f"manifest payload {role!r} is not an object")
        rel = entry.get("path")
        if isinstance(rel, str) and rel:
            prefix = f"{top}/"
            mname = rel[len(prefix):] if rel.startswith(prefix) else rel
        else:
            mname = role_defaults.get(role)
        need(mname in members, f"manifest payload {role!r} references missing member {mname!r}")
        body = members[mname]
        need(len(body) == entry.get("size") and pin(body)["sha256"] == entry.get("sha256"),
             f"package payload {role!r} ({mname}) digest/size mismatch")

    if "SHA256SUMS" in members:
        sums_text = members["SHA256SUMS"].decode("utf-8", errors="strict")
        for raw_line in sums_text.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            m_sum = re.fullmatch(r"([0-9a-f]{64})\s+\*?([A-Za-z0-9._-]+)", line)
            need(m_sum is not None, f"malformed SHA256SUMS line: {raw_line!r}")
            s_sha, s_name = m_sum.group(1), m_sum.group(2)
            need(s_name in members and pin(members[s_name])["sha256"] == s_sha,
                 f"SHA256SUMS mismatch for {s_name!r}")

    prov = manifest.get("provenance")
    raw_sde = prov.get("source_date_epoch") if isinstance(prov, dict) else None
    if raw_sde is None:
        raw_sde = manifest.get("source_date_epoch")
    need(isinstance(raw_sde, int) and not isinstance(raw_sde, bool) and raw_sde > 0,
         f"manifest missing valid positive provenance.source_date_epoch (got {raw_sde!r})")
    return members["kernel"], members["root"], manifest, raw_sde


def compose(package, dtb, resident, public_key, *,
            target: str = "am3-s21", profile: str = "restricted-init",
            version: str | None = None, release_pubkey_pem: bytes | None = None):
    cfg = target_profile_config(target, profile, version=version)
    if target == "am3-s21" and profile == "restricted-init" and version is None:
        # Preserve the exact October23 base-S21 verified intake path when no
        # sibling target or live-mining profile override is requested.
        files, source = console.compose(package, dtb, resident)
        root, derivation = managed.derive(files["ramdisk.uimage"], public_key, source["source_date_epoch"])
        source_date_epoch = source["source_date_epoch"]
        source_userspace = source["userspace"]
        memory_recipe_name = source["memory_recipe"]
        kernel_image = files["Image"]
        initial_dtb_len = len(files["final.dtb"])
    else:
        kernel_image, raw_root, manifest, source_date_epoch = _extract_signed_target_package(
            package, target, release_pubkey_pem=release_pubkey_pem
        )
        source_userspace = {"board_target": target, "version": manifest.get("version", cfg["version"])}
        memory_recipe_name = f"{target}-{profile}-uimage-ramdisk"
        if profile == "restricted-init":
            root, derivation = managed.derive(raw_root, public_key, source_date_epoch)
        else:
            # Full-mining live-SD profile keeps S37board_setup + S82dcentrald intact.
            root = raw_root
            derivation = {
                "profile": "live-mining",
                "derived_ramdisk": pin(raw_root),
                "services_preserved": ["S37board_setup", "S38s21-data", "S50dropbear", "S82dcentrald"],
                "version": manifest.get("version", cfg["version"]),
            }
        initial_dtb_len = len(dtb)

    nodes, _ = reader.parse_fdt(dtb)
    _, _, start, end = memory_recipe(len(root), initial_dtb_len)
    bootargs = cfg["bootargs"]
    tree = console.native_fdt.boot_fdt(nodes, bootargs.encode() + b"\0", start, end,
                                      work_margin=console.FDT_WORK_MARGIN)
    addresses, spans, checked_start, checked_end = memory_recipe(len(root), len(tree))
    need((start, end) == (checked_start, checked_end), "final tree changed root placement")
    files = {"Image": kernel_image, "ramdisk.uimage": root, "final.dtb": tree}
    is_live = profile == "live-mining"
    report = {"schema": cfg["schema"],
              "status": ("LIVE_MINING_SD_MEDIA" if is_live
                         else "DEVELOPMENT_ORIGINAL_RESTRICTED_INIT_MEDIA"),
              "board_target": cfg["board_target"], "sd_profile": cfg["profile"],
              "target_version": cfg["version"], "source_package": pin(package),
              "resident_bl33_required": pin(resident), "source_dtb": pin(dtb),
              "source_date_epoch": source_date_epoch, "source_userspace": source_userspace,
              "derived_root": derivation, "members": {name: pin(body) for name, body in files.items()},
              "addresses": addresses, "memory_spans": spans, "bootargs": bootargs,
              "copy_directory": cfg["prefix"] + pin(root)["sha256"],
              "native_fdt_profile": console.native_fdt.PROFILE,
              "native_fdt_node_renames": console.native_fdt.RENAMES,
              "memory_recipe": memory_recipe_name,
              "original_init_selected": not is_live, "external_media_marker_preserved": True,
              "early_helper_decision_preserved": True, "operator_key_ownership_proven": False,
              "init_or_SSH_executed": False, "early_readiness_or_storage_fabricated": False,
              "normal_service_posture_forced": is_live, "daemon_started": is_live,
              "current_source_runtime_rebuild": target != "am3-s21" or is_live or version is not None,
              "new_release_signature_created": False,
              "bootloader_authenticates_guard": False, "hardware_tuple_observed": False,
              "physical_boot_witnessed": False, "persistent_install_performed": False,
              "boot_selector_written_by_payload": False, "device_contact": "none"}
    return files, report


def _report_prefix(report) -> str:
    target = report.get("board_target", "am3-s21")
    need(target in ADMITTED_TARGETS, f"unadmitted Amlogic SD target in report: {target!r}")
    return PREFIX if target == "am3-s21" else f"/dcentos/{target.removeprefix('am3-')}-managed/"


def checked_directory(report):
    prefix = _report_prefix(report)
    directory = report["copy_directory"]
    need(isinstance(directory, str) and re.fullmatch(re.escape(prefix) + r"[0-9a-f]{64}", directory),
         "content-addressed managed directory required")
    return directory


def command(files, report):
    need(set(files) == set(PAYLOAD_NAMES), "four complete managed boot payloads required")
    prefix = _report_prefix(report)
    directory = checked_directory(report)
    need(directory == prefix + pin(files["ramdisk.uimage"])["sha256"], "root directory digest differs")
    addresses, _, _, _ = memory_recipe(len(files["ramdisk.uimage"]), len(files["final.dtb"]))
    expected_bootargs = (
        LIVE_MINING_BOOTARGS if report.get("sd_profile") == "live-mining" else BOOTARGS
    )
    need(report["addresses"] == addresses and report["bootargs"] == expected_bootargs,
         "managed command address/bootargs recipe differs")
    need(0 < len(files["boot-guard.bin"]) < guard.GUARD_MAX, "guard/probe allocation exceeded")
    lines = guard.memory_preflight() + ["setenv verify yes &&", "setenv ramdump_enable 0 &&"]
    for name in PAYLOAD_NAMES:
        count, address = len(files[name]), addresses[name]
        lines += [f"fatload mmc 0:1 0x{address:x} {directory}/{name} 0x{count + 1:x} &&",
                  f'test "${{filesize}}" = "{count:x}" &&']
    crc = int.from_bytes(zlib.crc32(files["boot-guard.bin"]).to_bytes(4, "big"), "little")
    lines += [f"crc32 0x{guard.GUARD_ADDRESS:x} 0x{len(files['boot-guard.bin']):x} 0x{guard.CRC_ADDRESS:x} &&"]
    lines += guard.itest_u32(guard.CRC_ADDRESS, crc)
    target_tag = report.get("board_target", "am3-s21").removeprefix("am3-").upper()
    lines += ["dcache flush &&", "icache flush &&", f"go 0x{guard.GUARD_ADDRESS:x} &&",
              f"setenv bootargs '{expected_bootargs}' &&", "setenv dtb_mem_addr 0x56a2000 &&",
              "setenv fdt_high ffffffffffffffff &&", "setenv initrd_high ffffffffffffffff &&",
              f"booti 0x1080000 0x{addresses['ramdisk.uimage']:x} 0x56a2000",
              f"echo 'DCENT {target_tag} original-init boot returned; no startup success is implied'", "false"]
    return ("\n".join(lines) + "\n").encode()


def launcher(report, count):
    need(type(count) is int and 64 < count < guard.SCRIPT_MAX, "script/probe allocation exceeded")
    directory = checked_directory(report)
    target_tag = report.get("board_target", "am3-s21").removeprefix("am3-").upper()
    return (("\n".join(guard.memory_preflight()) + "\n") + "setenv verify yes &&\n"
            f"fatload mmc 0:1 0x{guard.SCRIPT_ADDRESS:x} {directory}/boot-managed.scr 0x{count + 1:x} &&\n"
            f'test "${{filesize}}" = "{count:x}" &&\n'
            f"autoscr 0x{guard.SCRIPT_ADDRESS:x}\n"
            f"echo 'DCENT {target_tag} original-init launch returned; vendor fallback continues'\nfalse\n").encode()


def check_roster(files, report):
    cfg = target_profile_config(
        report.get("board_target", "am3-s21"),
        report.get("sd_profile", "restricted-init"),
        version=report.get("target_version"),
    )
    prefix = checked_directory(report).lstrip("/") + "/"
    need(set(files) == cfg["root_names"] | {prefix + leaf for leaf in (*PAYLOAD_NAMES, "boot-managed.scr")},
         "exact ten-file managed roster required")


def readme(target: str = "am3-s21", profile: str = "restricted-init", version: str | None = None):
    cfg = target_profile_config(target, profile, version=version)
    if profile == "live-mining":
        return (
            f"DCENT_OS {cfg['board_target']} ({cfg['version']}) live-mining SD boot media.\n"
            f"Bootargs: {cfg['bootargs']} (full service posture: S37board_setup, S38s21-data, S50dropbear, S82dcentrald).\n"
            "The original external-media marker and early helper remain authoritative: real mount, PTY,\n"
            "volatile-key and readiness checks must succeed. No ready/session/device identity is fabricated.\n"
            "Use your own Ed25519 public line with the producer; the producer proves no key ownership.\n"
            "Trusted verified media and exact measured resident/kernel/default environment are required.\n"
            "Linux RESTART2(update), U-Boot reboot update and ARM32 BusyBox reboot update are distinct.\n"
            "The included first-party helper --describe prints its ABI without reboot; an explicit\n"
            "--reboot-update is the operator's CAP_SYS_BOOT action on the matching controller.\n"
            "Required helper SHA256: " + update.HELPER["sha256"] + "\n"
            "Required resident BL33 SHA256: " + console.RESIDENT["sha256"] + "\n"
            "Required measured Linux kernel SHA256: " + console.KERNEL["sha256"] + "\n"
            "Outer script load is unbounded; CRC is not authentication.\n"
            "No physical reset/entry/boot, persistent installation or hashing is witnessed by this offline producer.\n"
        ).encode()
    return (f"DCENT_OS exact {cfg['tag']} ({cfg['version']}) DEVELOPMENT original restricted-init media.\n"
            "The runtime is retained; only one explicit public-key file is added.\n"
            "rdinit=/init selects original /init and first-party /sbin/init as actual PID1 on the controller.\n"
            "The original external-media marker and early helper remain authoritative: real mount, PTY,\n"
            "volatile-key and readiness checks must succeed. No ready/session/device identity is fabricated.\n"
            "Restricted startup excludes board modules, board setup and mining daemon. SSH startup and\n"
            "normal board/daemon/storage operation have not been observed by this offline producer.\n"
            "Use your own Ed25519 public line with the producer; the producer proves no key ownership.\n"
            "Trusted verified media and exact measured resident/kernel/default environment are required.\n"
            "Linux RESTART2(update), U-Boot reboot update and ARM32 BusyBox reboot update are distinct.\n"
            "The included first-party helper --describe prints its ABI without reboot; an explicit\n"
            "--reboot-update is the operator's CAP_SYS_BOOT action on the matching controller.\n"
            "Required helper SHA256: " + update.HELPER["sha256"] + "\n"
            "Required resident BL33 SHA256: " + console.RESIDENT["sha256"] + "\n"
            "Required measured Linux kernel SHA256: " + console.KERNEL["sha256"] + "\n"
            "The measured default update path returns on missing burn INI before erase and discovers\n"
            "root aml_autoscript. No INI, recovery.img or raw SD loader is supplied. Inherited bootloader\n"
            "USB/GPIO/I2C actions and fallback remain. Outer script load is unbounded; CRC is not authentication.\n"
            "No physical reset/entry/boot, managed SSH, persistent installation or hashing is witnessed.\n").encode()


def prepare(package, dtb, resident, public_key, helper, helper_report, kernel_contract, output, *,
            target: str = "am3-s21", profile: str = "restricted-init", version: str | None = None,
            release_pubkey: Path | None = None):
    cfg = target_profile_config(target, profile, version=version)
    output = reader._plain_path(output)
    need(not output.exists(), "fresh managed media output directory required")
    paths = (package, dtb, resident, public_key, helper, helper_report, kernel_contract)
    pkg_limit = max(console.PACKAGE["bytes"], 64 * 1024 * 1024)
    limits = (pkg_limit, max(console.DTB["bytes"], 256 * 1024), console.RESIDENT["bytes"],
              1024, update.HELPER["bytes"], update.HELPER_REPORT["bytes"], update.KERNEL_CONTRACT["bytes"])
    blobs = [reader.regular_bytes(path, limit) for path, limit in zip(paths, limits)]
    release_pubkey_pem = reader.regular_bytes(release_pubkey, 16384) if release_pubkey is not None else None
    for body, expected in zip(blobs[4:], (update.HELPER, update.HELPER_REPORT, update.KERNEL_CONTRACT)):
        console.exact(body, expected, "qualified helper/kernel contract")
    component, contract = reader.object_json(blobs[5]), reader.object_json(blobs[6])
    need(component["accepted"] and component["binary"] == update.HELPER
         and component["real_reboot_syscall_executed"] is False and contract["accepted"]
         and contract["kernel_sha256"] == console.KERNEL["sha256"], "helper/kernel contract join differs")
    files, report = compose(*blobs[:4], target=target, profile=profile, version=version,
                            release_pubkey_pem=release_pubkey_pem)
    header = guard.guard_header(files, report)
    binary, elf = guard.build_guard(header)
    files["boot-guard.bin"] = binary
    report["members"]["boot-guard.bin"] = pin(binary)
    commands = command(files, report)
    script = console.legacy_script(commands, report["source_date_epoch"])
    need(len(script) < guard.SCRIPT_MAX, "managed script allocation exceeded")
    entry = launcher(report, len(script))
    prefix = checked_directory(report).lstrip("/") + "/"
    card_files = {prefix + name: body for name, body in files.items()}
    card_files.update({prefix + "boot-managed.scr": script, "DCENT-MANAGED.cmd": entry,
                       "aml_autoscript": update.entry_script(entry, report["source_date_epoch"]),
                       "dcent-aml-restart2-update": blobs[4],
                       cfg["txt_name"]: readme(target=target, profile=profile, version=cfg["version"])})
    report.update({"linux_helper": update.HELPER, "helper_component_report": update.HELPER_REPORT,
                   "kernel_restart_contract": update.KERNEL_CONTRACT,
                   "entry": "operator Linux RESTART2(update) -> resident default update -> aml_autoscript",
                   "outer_script_load_bounded": False, "outer_script_authenticated": False,
                   "trusted_verified_media_required": True, "resident_verify_absent_or_enabled_required": True})
    card_files[cfg["json_name"]] = console.canonical(report)
    check_roster(card_files, report)
    output.mkdir(mode=0o700)
    for name, body in (("boot-inputs.h", header), ("boot-guard.elf", elf), ("boot-managed.cmd", commands)):
        reader._write_new(output / name, body)
    image = output / "managed-sd.img"
    fd = os.open(image, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "r+b") as stream:
        stream.truncate(fat.IMAGE_BYTES)
        stream.write(fat.mbr())
        stream.flush()
        os.fsync(stream.fileno())
    fat.run([fat.TOOLS["mkfs"], "--invariant", "-F", "16", "-h", str(fat.START), "-i",
             report["derived_root"]["derived_ramdisk"]["sha256"][:8], "-n", "DCENTMANAGE",
             "--offset=" + str(fat.START), str(image), str(fat.PARTITION_SECTORS // 2)])
    device = str(image) + "@@" + str(fat.START * fat.SECTOR)
    for directory in sorted(fat.expected_directories(card_files), key=lambda name: (name.count("/"), name)):
        fat.run([fat.TOOLS["mkdir"], "-i", device, "::/" + directory])
    with tempfile.TemporaryDirectory(prefix=".managed-files-", dir=output) as directory:
        source = Path(directory) / "input"
        for name, body in sorted(card_files.items()):
            source.write_bytes(body)
            os.utime(source, (report["source_date_epoch"], report["source_date_epoch"]))
            fat.run([fat.TOOLS["copy"], "-m", "-i", device, str(source), "::/" + name],
                    env=dict(os.environ, TZ="UTC"))
    with image.open("rb") as stream:
        os.fsync(stream.fileno())
    observed = fat.verify_card(image, card_files)
    need(all(reader.regular_bytes(path, limit) == body for path, limit, body in zip(paths, limits, blobs)),
         "selected managed media input changed")
    final = {**report, "card": observed, "card_files": {name: pin(body) for name, body in card_files.items()}}
    reader._write_new(output / "MANAGED_SD.json", console.canonical(final))
    reader._sync_directory(output)
    reader._sync_directory(output.parent)
    return final


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=ADMITTED_TARGETS, default="am3-s21",
                        help="Exact Amlogic board target (default: am3-s21)")
    parser.add_argument("--profile", choices=PROFILES, default="restricted-init",
                        help="SD boot profile: restricted-init or live-mining (default: restricted-init)")
    parser.add_argument("--version", default=None,
                        help="Target DCENT_OS version (default: current workspace Cargo.toml version)")
    parser.add_argument("--release-pubkey", type=Path, default=None,
                        help="Optional pinned Ed25519 release public key PEM anchor for signed packages")
    for name in ("package", "donor-dtb", "resident-bl33", "operator-public-key", "restart-helper",
                 "helper-report", "kernel-contract", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    result = prepare(args.package, args.donor_dtb, args.resident_bl33, args.operator_public_key,
                     args.restart_helper, args.helper_report, args.kernel_contract, args.output,
                     target=args.target, profile=args.profile, version=args.version,
                     release_pubkey=args.release_pubkey)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()

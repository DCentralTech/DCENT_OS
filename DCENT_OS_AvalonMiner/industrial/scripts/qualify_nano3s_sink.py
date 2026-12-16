# SPDX-License-Identifier: GPL-3.0-only
"""Explicit broker qualification of the release updater against local files."""
import hashlib
import json
from pathlib import Path
import subprocess

import build_nano3s_sdk as builder
from qualify_nano3s_ota import LAB, NEXT, SCRIPTS, emit_report
from qualify_nano3s_anchors import HOST, FIXTURE, inert_public


def test_real_parser_store_and_recording_sink(tmp_path):
    exercise_sink(tmp_path)


def exercise_sink(tmp_path, *, web=False):
    sdk = LAB / "sdk"
    overlay = builder.LAYER / "recipes-apps/avalon-miner/files"
    stage = tmp_path / "sdk"
    stage.mkdir()
    patches = sorted(overlay.glob("*.patch"))
    sources = set()
    for patch in patches:
        for line in patch.read_text().splitlines():
            if line.startswith("--- a/"):
                sources.add(line[6:].split()[0])
    sources.update("""
        app/mm_ota.h app/mm_system.h common/proto/ota_proto.h hal/tests/fake/libuboot.h
        miner_mgmt/ota/aup.c miner_mgmt/ota/aup.h miner_mgmt/ota/aup_verify.c
        miner_mgmt/ota/ota_state.c miner_mgmt/ota/ota_state.h common/sha/sha256.h
        common/sha/sha256.c osif/osif.h
    """.split())
    for name in sorted(sources):
        target = stage / name
        target.parent.mkdir(parents=True, exist_ok=True)
        sdk_path = f"apps/miner/{name}"
        if name == "avalon-miner.init":
            sdk_path = "product/k230/miner/avalon-home/nano3s/services/avalon-miner.init"
        target.write_bytes(subprocess.check_output(
            ["git", "-C", sdk, "show", f"{builder.SDK_REVISION}:{sdk_path}"]
        ))
    for patch in patches:
        subprocess.run(["patch", "--batch", "--fuzz=0", "-p1", "-i", patch], cwd=stage, check=True)
    inc = ["app", "hal/platform/linux", "miner_mgmt/ota", "common/sha", "osif",
           "common/proto", "hal/tests/fake"]
    cmd = ["cc", "-std=gnu11", "-O2", "-UNDEBUG", "-DDCENT_NANO3S_RELEASE=1",
           '-DUBOOTENV_CONFIG="fw_env.config"', *(f"-I{i}" for i in inc),
           str(SCRIPTS / "fixtures/nano3s_ota_sink.c"), "miner_mgmt/ota/aup.c",
           "miner_mgmt/ota/aup_verify.c", "miner_mgmt/ota/ota_state.c", "common/sha/sha256.c",
           "hal/platform/linux/ubootenv.c", "-lcrypto", "-l:libubootenv.so.0",
           "-Wl,--wrap=libuboot_env_store"]
    resident = tmp_path / "resident"
    subprocess.run([*cmd, "-o", resident], cwd=stage, check=True)
    # Also compile against the distinct public input of the SDK's inert pre-signed test package.
    (stage / "other.h").write_text("static const char aup_public_pem[] = " + json.dumps(inert_public()) + ";\n")
    other_resident = tmp_path / "other-resident"
    subprocess.run([*cmd, "-I.", '-DAUP_PUBKEY_HEADER="other.h"', "-o", other_resident],
                   cwd=stage, check=True)
    original = next(NEXT.glob("*.aup")).read_bytes()
    assert hashlib.sha256(original).hexdigest() == "ade996f99a909ef0f066851ebfd9f00303ba536538611aa25fee400e91b611f9"
    cases = [
        ("ok", 1, 4, 4, 1), ("uboot-not-trial-aware", -5, 0, 0, 0), ("trial-pending", -5, 0, 0, 0),
        ("other-signer", -4, 0, 0, 0), ("other-fixture", -5, 0, 0, 0), ("no-signature", -4, 0, 0, 0),
        ("HW", -3, 0, 0, 0), ("SW", -2, 0, 0, 0), ("layout", -5, 0, 0, 0), ("offset", -5, 0, 0, 0),
        ("invalid-slot", -5, 0, 0, 0), ("unreadable-store", -2, 0, 0, 0),
        ("contradictory", -5, 0, 0, 0), ("unobserved", -5, 0, 0, 0),
        ("attached", -5, 0, 0, 0), ("unmounted", -5, 0, 0, 0), ("foreign-mount", -5, 0, 0, 0),
        ("corrupt-app", -6, 4, 3, 0),
        ("short-app", 0, 4, 3, 0), ("readback", -8, 4, 4, 0),
        ("list", -5, 4, 4, 0), ("store", -5, 4, 4, 1),
        ("store_lost", -5, 4, 4, 1), ("store_torn", -5, 4, 4, 1), ("store_after", -5, 4, 4, 1),
    ]
    web_results = []
    if web:
        from qualify_nano3s_web_ota import compile_web_fixture, stream_web_case
        web_client = compile_web_fixture(stage)
        cases = [case for case in cases if case[0] in ("ok", "corrupt-app")]
    reports = []
    for fault, code, stages, flashes, calls in cases:
        root = tmp_path / fault
        root.mkdir()
        selector = {component + "_partition": "A" for component in ("uboot", "linux", "app", "rootfs")}
        if fault == "invalid-slot":
            selector["linux_partition"] = "X"
        board = {"HW": "N_MM1v1_X1", "SW": "MM319"}
        if fault == "other-fixture":
            board = {"HW": "HW", "SW": "SW"}
        if fault in board:
            board[fault] = "other"
        # Maintain meaningful bytes beyond offset 512 in both copies; an
        # erased tail after this cut must differ from the completed new copy.
        seed_rows = {**board, **selector, "padding": "x" * 2048}
        if fault == "trial-pending":
            seed_rows["dcent_trial_pending"] = "1"
        (root / "seed").write_text("".join(f"{k}={v}\n" for k, v in seed_rows.items()))
        subprocess.run(["mkenvimage", "-r", "-s", "0x10000", "-o", "primary", "seed"], cwd=root, check=True)
        primary = (root / "primary").read_bytes()
        if fault == "unreadable-store":
            primary = bytes(len(primary))
            (root / "primary").write_bytes(primary)
        for copy in ("spare", "previous"):
            (root / copy).write_bytes(primary)
        (root / "fw_env.config").write_text("".join(
            f"{root / file} 0 0x10000 0x10000\n" for file in ("primary", "spare")
        ))
        (root / "chosen").mkdir()
        if fault != "uboot-not-trial-aware":
            (root / "chosen" / "dcent,spl-trial-aware").write_bytes(b"1\0")
        for name in ("uboot", "linux"):
            if fault == "unobserved" and name == "linux":
                continue
            (root / "chosen" / f"dcent,loaded-{name}-slot").write_bytes(
                b"B\0" if fault == "contradictory" and name == "linux" else b"A\0"
            )
        mounts = ["ubi0:ubi_rootfs_part / ubifs rw 0 0"]
        if fault != "unmounted":
            source = "ubi0:ubi_rootfs_part" if fault == "foreign-mount" else "ubi1:ubi_app_part"
            mounts.append(f"{source} /mntapp/release ubifs rw 0 0")
        (root / "mounts").write_text("\n".join(mounts) + "\n")
        for index, mtd in enumerate([4, 7 if fault == "attached" else 6]):
            ubi = root / "ubi" / f"ubi{index}"
            ubi.mkdir(parents=True)
            (ubi / "mtd_num").write_text(str(mtd) + "\n")
        if fault != "list":
            (root / "transaction").mkdir()
        # Match the signed geometry against per-partition kernel observations.
        logical = [name + "_" + slot for name in ("uboot", "linux", "rootfs", "app")
                   for slot in ("a", "b")]
        for number, name in enumerate(logical):
            part = root / "mtd" / f"mtd{number}"
            part.mkdir(parents=True)
            offset = builder.NAND_SLOTS[name][0] + int(fault == "offset" and name == "linux_b")
            (part / "offset").write_text(f"{offset}\n")
        media = {}
        for name, (_, size) in builder.NAND_SLOTS.items():
            path = root / name
            marker = (name + "-sentinel").encode()
            with path.open("xb") as fp:
                fp.write(marker)
                fp.seek(size - len(marker))
                fp.write(marker)
            media[name] = builder.sha256_file(path)
        payload = original
        if fault == "other-fixture":
            payload = (HOST / "aup_pkg/test" / FIXTURE).read_bytes()
            assert hashlib.sha256(payload).hexdigest() == "fe64bc2566683c8bc4a7901695ae6e96fbea48a956d264439e5699dc52a5a267"
        elif fault == "corrupt-app":
            payload = original[:-1] + bytes([original[-1] ^ 1])
        elif fault == "short-app":
            payload = original[:-1]
        elif fault == "no-signature":
            payload = original[:1192] + bytes(128) + original[1320:]
        (root / "stream").write_bytes(payload)
        binary = other_resident if fault in ("other-signer", "other-fixture") else resident
        if web:
            values, web_result = stream_web_case(web_client, binary, root, fault)
            web_results.append(web_result)
        else:
            values = list(map(int, subprocess.check_output([binary, "stream", fault], cwd=root).split()))
        rc, staged, stores, latch, reboot = values[:5]
        erased, verified = values[5::2], values[6::2]
        assert (rc, staged, stores, latch, reboot) == (code, stages, calls, int(code == 1), int(code == 1)), (fault, values)
        assert erased == [int(i % 2 == 1 and i // 2 < flashes) for i in range(8)], (fault, values)
        assert verified == [e - int(fault == "readback" and i == 7) for i, e in enumerate(erased)]
        flashed = {name + "_b" for name in ("uboot", "linux", "rootfs", "app")[:flashes]}
        for name in media.keys() - flashed:
            assert builder.sha256_file(root / name) == media[name], (fault, name)
        recovered = "unreadable"
        if fault != "unreadable-store":
            selected = subprocess.check_output(["fw_printenv", "-c", root / "fw_env.config", *selector],
                                               text=True, cwd=root)
            actual = dict(line.split("=", 1) for line in selected.splitlines())
            recovered = ("new" if all(v == "B" for v in actual.values()) else
                         "prior" if all(v == "A" for v in actual.values()) else "invalid")
            if fault == "store_after":
                # A real store can reach media before its caller observes failure.
                assert actual == dict.fromkeys(selector, "B") and not latch and not reboot
            else:
                assert actual == (dict.fromkeys(selector, "B") if rc == 1 else selector), fault
        reports.append(dict(case=fault, result=rc, staged=staged, erased=erased, verified=verified,
                            stores=stores, latched=latch, reboot=reboot,
                            reopened_selector=recovered,
                            unchanged_region_sha256={n: media[n] for n in sorted(media.keys() - flashed)},
                            unchanged_full_regions=len(media.keys() - flashed)))
        # Keep a single file-NAND trial on disk at a time.
        for name in flashed:
            (root / name).unlink()
        (root / "stream").unlink()
    if web:
        emit_report("web-ota", {"route": "POST /api/v1/upgrade", "ipc": "AF_UNIX SOCK_STREAM",
                    "scope": "registered source handler and resident serve; CivetWeb form/session and board/media modeled",
                    "web": web_results, "sink": reports})
    else:
        emit_report("sink", reports)

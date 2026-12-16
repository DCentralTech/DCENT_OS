# SPDX-License-Identifier: GPL-3.0-only
"""Run the original SDK image CI methods with an existing signed public fixture."""
import json
import struct

import build_nano3s_sdk as builder
import test_build_nano3s_sdk as original
from qualify_nano3s_ota import NEXT
from rehearse_nano3s_sdk_ota import read_factory_payloads


class PublicSdkImages(original.SdkImages):
    def pair_fixture(self, sdk):
        manifest = json.loads((NEXT / "build.json").read_text())["artifacts"]
        assert sorted(manifest.values()) == [
            "0e767c5de0b3777d5bec9fe47f48e5e871d66e7d61c8da467f6fb5999af894b2",
            "ade996f99a909ef0f066851ebfd9f00303ba536538611aa25fee400e91b611f9",
        ]
        factory = read_factory_payloads(NEXT, manifest)
        contents = {name.removesuffix("_a"): data for name, data in factory.items()
                    if name.endswith("_a") or name == "data"}
        # The legacy negative flips the last authenticated SPL payload byte.
        # genimage aligns the KDIMG content beyond the secure envelope.
        spl = contents["uboot_spl"]
        contents["uboot_spl"] = spl[:original.K230_DATA_OFFSET + struct.unpack_from("<I", spl, 4)[0]]
        ota, = NEXT.glob("*.aup")
        assert builder.sha256_file(ota) == manifest[ota.name]
        return contents, bytearray(ota.read_bytes()), builder.SDK_LAB_PUBLIC, "dcent4547a5d5c383"


def test_integration_public_only_controls(tmp_path):
    """Compare both normal verification CLIs on the same independent public input."""
    import subprocess
    import sys
    from qualify_nano3s_ota import BASE, SCRIPTS, emit_report

    stage = tmp_path / "DCENT_OS_AvalonMiner/scripts"
    stage.mkdir(parents=True)
    toolbox = tmp_path / "projects/dcent-toolbox"
    toolbox.mkdir()
    (toolbox / "src").symlink_to(builder.TOOLBOX, target_is_directory=True)
    public = tmp_path / "trusted.pub"
    public.write_bytes(builder.SDK_LAB_PUBLIC.read_bytes())
    sources = {}
    for filename in ("build_nano3s_sdk.py", "rehearse_nano3s_sdk_ota.py"):
        location = "DCENT_OS_AvalonMiner/scripts/" + filename
        (stage / filename).write_bytes(subprocess.check_output(
            ["git", "-C", SCRIPTS, "show", "3468be36d:" + location]
        ))
        sources[filename] = builder.sha256_file(stage / filename)
    results = []
    for filename, options in (
        ("build_nano3s_sdk.py", ["--verify-bundle", NEXT]),
        ("rehearse_nano3s_sdk_ota.py", ["--baseline", BASE, "--candidate", NEXT]),
    ):
        args = [*options, "--trusted-public", public]
        before = subprocess.run([sys.executable, stage / filename, *args], cwd=tmp_path,
                                text=True, capture_output=True)
        # The original CLI refuses the public-only invocation during parsing:
        # it never invokes OpenSSL, or attempts to read an SDK key.
        assert before.returncode == 2 and "--sdk" in before.stderr
        after = subprocess.run([sys.executable, SCRIPTS / filename, *args], cwd=tmp_path,
                               text=True, capture_output=True)
        assert after.returncode == 0, after.stderr
        results.append({"entry": filename, "base_source_sha256": sources[filename],
                        "changed_source_sha256": builder.sha256_file(SCRIPTS / filename),
                        "base_status": before.returncode, "changed_status": after.returncode})
    emit_report("public-differential", {"integration": "3468be36d", "verifier": builder.sha256_file(public),
                                        "base_refusal": "argument parsing, before trust or data checks",
                                        "results": results})

"""Run normal generic S9 recipe selection and exact held native boot staging."""
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "DCENT_OS_Antminer/scripts"))
import release_build_config
import release_producer
import release_stage_boot
import source_closure
from held_assets import held_root

SCRIPTS = ROOT / "DCENT_OS_Antminer/scripts"


def test_native_S9_has_distinct_complete_build_profile_preserving_NAND():
    row = release_producer.get_producer("am1-s9-sd")
    assert row.build_target == row.input_profile == "am1-s9-native-sd"
    assert source_closure.TARGET_BUILD_INPUTS[row.build_target] == source_closure.AM1_S9_NATIVE_INPUTS
    assert source_closure.PREBUILT_RUST_INPUTS_BY_TARGET[row.build_target] == ("dcentos-init", "dcentrald", "dcentos-discovery")
    assert source_closure.PREBUILT_RUST_VARIANT_BY_TARGET[row.build_target] == "zynq"
    assert source_closure.BUILD_TARGET_POLICIES[row.build_target] == source_closure.BUILD_TARGET_POLICIES["s9"]
    assert release_producer.get_producer("s9").build_target == "s9"
    assert release_producer.get_producer("s9").artifact_kind == "sysupgrade-tar"
    assert source_closure.TARGET_BUILD_INPUTS["s9"] != source_closure.AM1_S9_NATIVE_INPUTS
    result = subprocess.run(["/bin/bash", str(SCRIPTS / "firmware_release_name.sh"), row.build_target, "beta", "20261113"], capture_output=True, text=True, timeout=10)
    assert result.returncode == 0 and result.stdout.strip() == "DCENTOS_XIL1_S9_SD_beta20261113", result.stderr


def test_normal_stager_copies_all_four_actual_S9_inputs_only(tmp_path):
    snapshot = tmp_path / "snapshot"
    expected = {}
    for rel, name in zip(source_closure.AM1_S9_NATIVE_INPUTS, ("BOOT.BIN", "devicetree.dtb", "kernel.bin", "mtd2_fpga1.bin")):
        source = held_root(ROOT) / Path(rel).relative_to("vendor-inputs")
        target = snapshot / rel;target.parent.mkdir(parents=True, exist_ok=True);shutil.copyfile(source, target)
        expected[name] = source.read_bytes()
    output = tmp_path / "staged"
    release_stage_boot.stage("am1-s9-sd", snapshot, output)
    assert {p.name: p.read_bytes() for p in output.iterdir()} == expected
    marker = output / "BOOT.BIN";before = marker.read_bytes()
    try:
        release_stage_boot.stage("am1-s9-sd", snapshot, output)
    except ValueError:
        pass
    else:
        raise AssertionError("existing staged inputs overwritten")
    assert marker.read_bytes() == before


def function(text, name):
    matches = re.findall(r"^" + re.escape(name) + r"\(\) \{\n.*?^\}\n", text, re.M | re.S)
    assert len(matches) == 1
    return matches[0]


def test_actual_builder_requires_all_three_roles_and_Zynq_variant():
    text = (SCRIPTS / "build_in_docker.sh").read_text()
    helpers = "".join(function(text, name) for name in (
        "dcent_target_requires_dcentos_init", "dcent_target_requires_dcentos_discovery",
        "dcent_required_prebuilt_binaries", "dcent_expected_build_variant"))
    for target, wanted in [("am1-s9-native-sd", ["dcentrald", "dcentos-init", "dcentos-discovery", "zynq"]),
                           ("s9", ["dcentrald", "dcentos-init", "zynq"])]:
        body = helpers + '\nTARGET=' + target + '\ndcent_required_prebuilt_binaries\ndcent_expected_build_variant "$TARGET"\n'
        result = subprocess.run(["/bin/bash", "-s"], input=body, text=True, capture_output=True, timeout=10)
        assert result.returncode == 0 and result.stdout.splitlines() == wanted, (target, result.stdout, result.stderr)


def test_actual_target_selector_requires_explicit_native_producer():
    text = (SCRIPTS / "build_in_docker.sh").read_text()
    matches = re.findall(r'^case "\$TARGET" in\n.*?^esac\n', text, re.M | re.S)
    assert matches
    case = matches[0]
    for producer, expected in [("am1-s9-sd", 0), ("s9", 2)]:
        body = f'TARGET=am1-s9-native-sd\nPRODUCER={producer}\nPRODUCER_ARTIFACT_KIND=native-sd-image\n' + case
        body += 'printf "%s\\n" "$BR_DEFCONFIG" "$BOARD_PKG_NAME" "$TARBALL_NAME" "$BOARD_POST_IMAGE" "$BUILD_ARCH"\n'
        result = subprocess.run(["/bin/bash", "-s"], input=body, capture_output=True, text=True, timeout=10)
        assert result.returncode == expected, result.stderr
        if expected == 0:
            assert result.stdout.splitlines() == ["dcentos_s9_defconfig", "am1-s9", "dcentos-s9-native-sd.img", "native-sd", "armv7-unknown-linux-musleabihf"]


def test_normal_config_appends_native_signing_and_image_hooks():
    text = 'BR2_ROOTFS_POST_BUILD_SCRIPT="base-sign.sh"\nBR2_ROOTFS_POST_IMAGE_SCRIPT="old-nand-image.sh"\n'
    native = release_build_config.configure(text, "am1-s9-sd")
    assert 'base-sign.sh $(BR2_EXTERNAL_DCENTOS_PATH)/../scripts/release_native_sd_post_build.sh' in native
    assert native.endswith('BR2_ROOTFS_POST_IMAGE_SCRIPT="$(BR2_EXTERNAL_DCENTOS_PATH)/../scripts/release_native_sd_post_image.sh"\n')
    assert release_build_config.configure(text, "s9") == text

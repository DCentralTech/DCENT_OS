"""Build the prospective runtime document from the exact release root before signing."""
import hashlib
import json
from pathlib import Path

import runtime_image_manifest as runtime
from runtime_image_manifest import signed_runtime


def unsigned_subject(rootfs: Path, board: str, channel: str, version: str, pubkey: Path, hardware_recipe: str = "board-default", *, native_sd_profile: bool = False, b6_profile: dict = None, a7_defaults: bool = False) -> tuple[dict, bytes]:
    runtime.registry_channel(board, channel)
    runtime.validate_hardware_recipe(board, hardware_recipe)
    daemon = runtime.regular_bytes(rootfs / runtime.DAEMON, runtime.MAX_DAEMON, single_link=False)
    identity = runtime.build_identity(daemon)
    a7 = a7_defaults or version.split("+", 1)[0].split("-", 1)[0] == "0.11.0" or b6_profile is not None
    if channel in runtime._trial_channels() and b6_profile is None:
        raise runtime.ManifestError("trial production requires an exact B6 member profile")
    if identity["machine"] != runtime._expected_machine(board, b6_profile):
        raise runtime.ManifestError("daemon architecture does not match exact board target")
    if identity["version"] != version or identity["public_key"] != runtime.public_key_bytes(pubkey):
        raise runtime.ManifestError("compiled daemon version/key mismatch")
    document = dict(manifest_profile=runtime.PROFILE, board_target=board, channel=channel, version=version,
                    daemon_sha256=hashlib.sha256(daemon).hexdigest(), daemon_size=len(daemon), hardware_recipe=hardware_recipe)
    if a7 and hasattr(signed_runtime, "PROFILE_A7") and hasattr(signed_runtime, "a7_config_digest"):
        document["manifest_profile"] = signed_runtime.PROFILE_A7
        document["first_boot_config_sha256"] = signed_runtime.a7_config_digest(
            runtime.regular_bytes(rootfs / (signed_runtime.XIL_CONFIG if board == "am2-s19j" and hardware_recipe == "am2-s19j-xil-loki" and not native_sd_profile else signed_runtime.FIRST_BOOT_CONFIG), signed_runtime.MAX_SETTINGS), require_disconnect_off=b6_profile is not None)
        document["settings_default_sha256"] = signed_runtime.a7_config_digest(
            runtime.regular_bytes(rootfs / runtime.SETTINGS_DEFAULT, signed_runtime.MAX_SETTINGS), require_disconnect_off=b6_profile is not None)
    if b6_profile is not None:
        document["b6_mining"] = b6_profile
    if native_sd_profile:
        signed_runtime.require_native_sd_idle_capability(daemon)
        if board != "am2-s19j" or hardware_recipe != "board-default":
            raise runtime.ManifestError("signed native SD profile requires exact S19j board-default producer")
        content = runtime.regular_bytes(rootfs / signed_runtime.NATIVE_SD_PROFILE,
                                signed_runtime.MAX_NATIVE_SD_PROFILE)
        # The caller is the explicit media producer. Mere presence of a profile
        # in an ordinary NAND/root carrier never requests this authority.
        from native_zynq_sd.current_release import profile
        selected = profile(board)
        expected = {"schema": "dcentos.native_zynq_sd_storage.v1", **{
            name: selected[name] for name in (
                "board_target", "board_family", "platform", "root_source", "root_fstype",
                "data_device", "data_uuid", "data_bytes", "data_label")},
            "data_start_sector": selected["partitions"][-1][0]}
        def unique(pairs):
            result = {}
            for name, value in pairs:
                if name in result:
                    raise runtime.ManifestError("duplicate native SD profile field")
                result[name] = value
            return result
        observed = json.loads(content, object_pairs_hook=unique)
        if (observed != expected or any(type(observed[name]) is not type(value)
                                        for name, value in expected.items())):
            raise runtime.ManifestError("exact native S19j media profile required")
        document["native_sd_profile_sha256"] = hashlib.sha256(content).hexdigest()
    if not (a7 and hasattr(signed_runtime, "PROFILE_A7")) and ((rootfs / runtime.SETTINGS_DEFAULT).exists() or (rootfs / runtime.SETTINGS_DEFAULT).is_symlink()):
        content = runtime.regular_bytes(rootfs / runtime.SETTINGS_DEFAULT, signed_runtime.MAX_SETTINGS)
        document["settings_default_sha256"] = signed_runtime.settings_default_digest(content)
    return document, daemon

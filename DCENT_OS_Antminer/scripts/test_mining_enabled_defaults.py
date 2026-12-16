"""A7 shipping inputs. The BB diagnostic fallback has separate no-work custody."""
from pathlib import Path
import tomllib


ROOT = Path(__file__).resolve().parents[1]
BOARD = ROOT / "br2_external_dcentos/board"
CONFIGS = ROOT / "dcentrald/configs"


def test_every_product_default_is_armed_with_empty_owner_pool():
    def check(path):
        with path.open("rb") as stream:
            cfg = tomllib.load(stream)
        assert cfg["mining"]["enabled"] is True, path
        assert cfg["pool"]["url"] == "" and cfg["pool"]["worker"] == "", path
        assert not cfg["pool"].get("sv2_url"), path
        assert not {"failover1", "failover2"}.intersection(cfg["pool"]), path
        assert cfg.get("donation", {}).get("enabled", False) is False, path
        assert cfg.get("job_declaration", {}).get("enabled", False) is False, path
        assert cfg["watchdog"]["enabled"] is True, path
        assert cfg["thermal"]["fan_max_pwm"] <= 30, path

    # This behavioral witness also exists on the campaign base.
    check(BOARD / "zynq/rootfs-overlay/etc/dcentrald.toml")
    overlays = {
        "zynq", "beaglebone/am3-bb", "beaglebone/am3-bb-s19jpro",
        *("amlogic/am3-" + name for name in (
            "s19jpro-aml", "s19jproa", "s19jproplus", "s19jxp", "s19kpro",
            "s19kpro-nopic", "s19xp", "s21", "s21pro", "s21xp", "t21",
        )),
    }
    baked = ("am1-s9", "am1-s9i", "am1-s9j", "am1-s9k", "am1-s9se",
             "am1-s15", "am1-t15", "am2-s17e", "am2-t17e")
    primary = {BOARD / name / "rootfs-overlay/etc/dcentrald.toml" for name in overlays}
    beta = {CONFIGS / "beta" / f"{name}-baked-default.toml" for name in baked}
    assert primary == set(BOARD.glob("**/rootfs-overlay/etc/dcentrald.toml"))
    assert beta == set((CONFIGS / "beta").glob("*-baked-default.toml"))
    native = {CONFIGS / f"dcentrald_{name}_am2_baked_default.toml"
              for name in ("s17pro", "s19pro", "s19", "s19a", "s19plus", "t19", "s19jpro")}
    native.update(CONFIGS / f"dcentrald_s19jpro_{suffix}.toml"
                  for suffix in ("xil_baked_default", "sd_idle_default"))
    assert native == set(CONFIGS.glob("*_baked_default.toml")) | set(CONFIGS.glob("*_sd_idle_default.toml"))
    for path in sorted(primary | beta | native):
        check(path)

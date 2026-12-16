// SPDX-License-Identifier: GPL-3.0-or-later
//
// Minimal TOML config loader for the Avalon industrial daemon.
//
// Load order (first hit wins):
//   1. `$DCENTRALD_AVALON_CONFIG` env var path
//   2. `/data/dcentrald-avalon.toml` (Linux on K230 rootfs)
//   3. `./dcentrald-avalon.toml` (next to the binary, dev convenience)
//   4. fail closed when none exists (there is no compiled mining fallback)
//
// No compiled mining fallback exists: missing identity, pool, or operating
// parameters stop startup before any transport is opened.

use anyhow::{bail, Context, Result};
use dcent_avalon_a3197s::CORE1_WATCHDOG_STATE_DEFAULT_PATH;
use dcent_avalon_proto::{
    board::{self, AvalonBoardProfile, AvalonQTargetProfile},
    nano3_profile::{self, Nano3TargetProfile},
    nano3s_profile::{self, Nano3sTargetProfile},
};
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Deserialize, Debug, Clone)]
pub struct Config {
    pub pool: PoolConfig,
    pub miner: MinerConfig,
    #[serde(default)]
    pub api: ApiConfig,
}

#[derive(Deserialize, Debug, Clone)]
pub struct ApiConfig {
    /// Optional HTTP status + OTA bind address (e.g. `"127.0.0.1:8080"`).
    #[serde(default)]
    pub http_bind: Option<String>,
    /// Optional CGMiner-compatible port 4028 TCP bind address (e.g. `"127.0.0.1:4028"`).
    #[serde(default)]
    pub cgminer_bind: Option<String>,
    /// Directory used for UBIFS OTA staging and stale-file reclamation.
    #[serde(default = "default_ota_stage_dir")]
    pub ota_stage_dir: PathBuf,
    /// Persistent `/data` state file for `Core1Watchdog`'s 1h flash-wear reboot backoff.
    #[serde(default = "default_watchdog_state_path")]
    pub watchdog_state_path: PathBuf,
    /// When true (conservative default), enforces the Home PWM-30 fan ceiling.
    #[serde(default = "default_home_fan_cap")]
    pub home_fan_cap: bool,
}

fn default_ota_stage_dir() -> PathBuf {
    PathBuf::from("/data/ota-stage")
}

fn default_watchdog_state_path() -> PathBuf {
    PathBuf::from(CORE1_WATCHDOG_STATE_DEFAULT_PATH)
}

const fn default_home_fan_cap() -> bool {
    true
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            http_bind: None,
            cgminer_bind: None,
            ota_stage_dir: default_ota_stage_dir(),
            watchdog_state_path: default_watchdog_state_path(),
            home_fan_cap: default_home_fan_cap(),
        }
    }
}

#[derive(Deserialize, Debug, Clone)]
pub struct PoolConfig {
    pub url: String,
    pub port: u16,
    pub worker_name: String,
    pub password: String,
    #[serde(default)]
    pub version_rolling: bool,
    #[serde(default)]
    pub suggest_difficulty: u32,
}

#[derive(Deserialize, Debug, Clone)]
pub struct MinerConfig {
    pub frequency_mhz: f32,
    /// Optional explicit chip count; 0 means "let `driver.init` figure it out".
    #[serde(default)]
    pub asic_count: u8,
    /// Optional Avalon target id or product token (e.g. `"nano3"`, `"nano3s"`,
    /// `"a15x"`).
    ///
    /// ADDITIVE and optional: when absent nothing changes. When present it is
    /// resolved against the separate Nano 3S, non-S Nano 3, and industrial
    /// board registries. An identity we do not hold evidence for is a HARD
    /// startup error. `nano3s` resolves to its own development-stage profile
    /// (2026-11-03 campaign, T-11) and never inherits Nano 3.
    ///
    /// Resolving a target supplies identity only. It does not supply mining or
    /// TX authority, frequency, voltage, tuning, or safety custody.
    #[serde(default)]
    pub model: Option<String>,
}

/// A resolved target keeps the K230 home profiles distinct from the K210
/// industrial registry. In particular, Nano 3 telemetry must never make it an
/// `AvalonBoardProfile`, Nano 3S must never inherit the non-S row, and the
/// development-stage Nano 3S profile authorizes nothing beyond identity.
#[derive(Debug, Clone, Copy)]
pub enum ResolvedTargetProfile {
    Industrial(&'static AvalonBoardProfile),
    AvalonQ(&'static AvalonQTargetProfile),
    Nano3(&'static Nano3TargetProfile),
    Nano3s(&'static Nano3sTargetProfile),
}

const ENV_VAR: &str = "DCENTRALD_AVALON_CONFIG";
const SYS_PATH: &str = "/data/dcentrald-avalon.toml";
const LOCAL_PATH: &str = "./dcentrald-avalon.toml";

/// Load config from env-var path → /data → CWD → compiled defaults.
pub fn load() -> Result<Config> {
    if let Ok(env_path) = std::env::var(ENV_VAR) {
        let p = PathBuf::from(env_path);
        if p.exists() {
            return load_from(&p).with_context(|| format!("loading {}", p.display()));
        }
    }
    let sys = Path::new(SYS_PATH);
    if sys.exists() {
        return load_from(sys).with_context(|| format!("loading {}", sys.display()));
    }
    let local = Path::new(LOCAL_PATH);
    if local.exists() {
        return load_from(local).with_context(|| format!("loading {}", local.display()));
    }
    bail!("no dcentrald-avalon config found; set {ENV_VAR} or install {SYS_PATH}")
}

fn load_from(p: &Path) -> Result<Config> {
    let raw = std::fs::read_to_string(p)?;
    let cfg: Config = toml::from_str(&raw)?;
    Ok(cfg)
}

impl Config {
    /// Test-only fixture. Production builds do not contain a fallback config.
    #[cfg(test)]
    pub fn default_for_avalon() -> Self {
        Self {
            pool: PoolConfig {
                url: "127.0.0.1".to_string(),
                port: 1,
                worker_name: "test.worker".to_string(),
                password: "x".to_string(),
                version_rolling: true,
                suggest_difficulty: 0,
            },
            miner: MinerConfig {
                // Per dcentaxe_asic::AsicModel::Avalon::default_frequency()
                // — 500 MHz mid-range estimate from AVALON_ASIC_PROTOCOL.md §8.
                frequency_mhz: 100.0,
                asic_count: 0,
                // No model is asserted by default. We do not guess a SKU.
                model: None,
            },
            api: ApiConfig::default(),
        }
    }

    /// Resolve `[miner].model` against the industrial Avalon board registry.
    ///
    /// * `Ok(None)`   — no model configured; the registry is not consulted.
    /// * `Ok(Some(p))`— a SKU we hold firmware bytes for.
    /// * `Err(..)`    — configured but unknown. Fail-closed by design.
    pub fn resolve_board(&self) -> Result<Option<&'static AvalonBoardProfile>> {
        match self.miner.model.as_deref() {
            None => Ok(None),
            Some(m) => board::resolve(m).map(Some).map_err(anyhow::Error::from),
        }
    }

    /// Resolve the explicit Nano 3S, non-S Nano 3, or industrial board
    /// profile.
    ///
    /// The Nano-family resolvers run first so the two K230 home targets stay
    /// distinct from each other and from the industrial registry. The 3S
    /// resolver runs before the non-S one because non-S resolution treats 3S
    /// tokens as a hard "never inherit" error. Unrelated models then go to
    /// the existing K210 industrial registry; no profile is projected between
    /// the three.
    pub fn resolve_target(&self) -> Result<Option<ResolvedTargetProfile>> {
        let Some(model) = self.miner.model.as_deref() else {
            return Ok(None);
        };
        if let Some(profile) = nano3s_profile::resolve(model) {
            return Ok(Some(ResolvedTargetProfile::Nano3s(profile)));
        }
        if let Some(profile) = nano3_profile::resolve(model).map_err(anyhow::Error::from)? {
            return Ok(Some(ResolvedTargetProfile::Nano3(profile)));
        }
        if let Some(profile) = board::resolve_avalon_q(model) {
            return Ok(Some(ResolvedTargetProfile::AvalonQ(profile)));
        }
        board::resolve(model)
            .map(ResolvedTargetProfile::Industrial)
            .map(Some)
            .map_err(anyhow::Error::from)
    }

    /// Validate all mining inputs and require a target profile whose chain
    /// parameters and safety custody have been explicitly approved.
    ///
    /// Current descriptive-only profiles intentionally fail here. The passive
    /// stock observer returns before config loading, so it remains available.
    pub fn validate_for_mining(&self) -> Result<ResolvedTargetProfile> {
        if self.pool.url.trim().is_empty() {
            bail!("[pool].url must not be empty");
        }
        if self.pool.port == 0 {
            bail!("[pool].port must be non-zero");
        }
        if self.pool.worker_name.trim().is_empty() {
            bail!("[pool].worker_name must not be empty");
        }
        if !self.miner.frequency_mhz.is_finite() || self.miner.frequency_mhz <= 0.0 {
            bail!("[miner].frequency_mhz must be finite and positive");
        }

        let profile = self
            .resolve_target()?
            .context("[miner].model is required; model guessing is forbidden")?;
        match profile {
            ResolvedTargetProfile::Nano3(nano3) => {
                nano3.validate_for_mining().map_err(anyhow::Error::from)?;
            }
            ResolvedTargetProfile::Nano3s(nano3s) => {
                nano3s.validate_for_mining().map_err(anyhow::Error::from)?;
            }
            ResolvedTargetProfile::AvalonQ(q) => {
                q.validate_for_mining().map_err(anyhow::Error::from)?;
            }
            ResolvedTargetProfile::Industrial(board) if !board.is_energizable() => {
                bail!(
                    "board profile {} is descriptive-only; chain parameters and safety custody are not production-approved",
                    board.model_id
                );
            }
            ResolvedTargetProfile::Industrial(_) => {}
        }
        Ok(profile)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_with_model(model: Option<&str>) -> Config {
        let mut c = Config::default_for_avalon();
        c.miner.model = model.map(str::to_string);
        c
    }

    /// PRODUCTION-WIRING TEST. `board::resolve` having its own tests proves the
    /// resolver; this proves the DAEMON actually calls it and with the operator's
    /// value — the gap that lets a capability go test-only-reachable.
    #[test]
    fn a_configured_model_is_resolved_through_the_registry() {
        let p = cfg_with_model(Some("a15x"))
            .resolve_board()
            .expect("a held SKU must resolve")
            .expect("Some");
        assert_eq!(p.model_id, "a15x");
        assert_eq!(p.silicon.archive_token(), "A3197S");

        // Product tokens work too, and so does the two-product image name.
        assert_eq!(
            cfg_with_model(Some("A1466HS_A14x"))
                .resolve_board()
                .unwrap()
                .unwrap()
                .model_id,
            "a1466hs"
        );
    }

    #[test]
    fn nano3_resolves_through_a_distinct_non_s_k230_profile() {
        let target = cfg_with_model(Some("nano3"))
            .resolve_target()
            .expect("held non-S target must resolve")
            .expect("Some");
        let ResolvedTargetProfile::Nano3(profile) = target else {
            panic!("Nano 3 must not resolve through the industrial board registry")
        };
        assert_eq!(profile.controller_soc.to_string(), "K230");
        assert_eq!(profile.linux_chain_uart, "/dev/ttyS1");
        assert_eq!(profile.required_observed_asic_count, 10);
        assert_eq!(profile.enumeration_baud, 115_200);
        assert!(!profile.native_tx_authorized());
        assert!(!profile.is_energizable());

        // The existing industrial-only API remains unable to project Nano 3
        // into a K210/A3198S row.
        assert!(cfg_with_model(Some("nano3")).resolve_board().is_err());
    }

    #[test]
    fn an_unknown_model_is_a_hard_startup_error_not_a_fallback() {
        // Avalon Q is genuinely in this daemon's product scope, and we hold no
        // firmware for it — it must NOT silently resolve to a neighbour.
        // (`nano3s` is deliberately NOT in this list anymore: it resolves
        // through the development-stage 3S profile — see the test below.)
        for unknown in ["avalon-q", "a16xx", "totally-made-up"] {
            let err = cfg_with_model(Some(unknown))
                .resolve_board()
                .expect_err("unknown model must fail closed");
            assert!(err.to_string().contains(unknown), "{err}");
        }
        // The industrial-only resolver still does not know `nano3s`.
        assert!(cfg_with_model(Some("nano3s")).resolve_board().is_err());
    }

    /// NANO3S ADMISSION (2026-11-03 campaign, T-11): `nano3s` resolves to its
    /// own DEVELOPMENT-STAGE profile — identity only, distinct from the non-S
    /// row, never energizable, and mining validation fails closed naming the
    /// live-validation blocker.
    #[test]
    fn nano3s_resolves_to_its_own_dev_stage_profile_not_a_nano3_alias() {
        let target = cfg_with_model(Some("nano3s"))
            .resolve_target()
            .expect("the dev-stage 3S profile must resolve")
            .expect("Some");
        let ResolvedTargetProfile::Nano3s(profile) = target else {
            panic!("Nano 3S must resolve through its own profile, not Nano 3 or industrial")
        };
        // Every pinned 3S fact differs from the non-S row — no inheritance.
        assert_eq!(profile.controller_soc.to_string(), "K230");
        assert_eq!(profile.rt_chain_uart, "/dev/uart3");
        assert_eq!(profile.asic_family, "A3197S");
        assert_eq!(profile.required_observed_asic_count, 12);
        assert_eq!(profile.enumeration_baud, 115_200);
        assert!(!profile.native_tx_authorized());
        assert!(!profile.is_energizable());

        // Identity alone still refuses mining, and the error names the
        // desk-evidence caveat explicitly.
        let err = cfg_with_model(Some("nano3s"))
            .validate_for_mining()
            .expect_err("3S identity must not authorize mining");
        let message = err.to_string();
        assert!(
            message.contains("competitor-binary evidence, not bench proof"),
            "{message}"
        );
    }

    #[test]
    fn no_model_means_the_registry_is_not_consulted() {
        assert!(cfg_with_model(None).resolve_board().unwrap().is_none());
        assert!(Config::default_for_avalon().miner.model.is_none());
    }

    #[test]
    fn mining_validation_requires_identity_and_approved_chain_parameters() {
        let missing = cfg_with_model(None)
            .validate_for_mining()
            .expect_err("missing identity must fail before transport open");
        assert!(
            missing.to_string().contains("model is required"),
            "{missing}"
        );

        let descriptive = cfg_with_model(Some("a15x"))
            .validate_for_mining()
            .expect_err("descriptive profile must not energize hardware");
        assert!(
            descriptive.to_string().contains("descriptive-only"),
            "{descriptive}"
        );

        let nano3 = cfg_with_model(Some("nano3"))
            .validate_for_mining()
            .expect_err("Nano 3 identity alone must not authorize mining");
        let message = nano3.to_string();
        for required in [
            "independent normally-open whole-device hash-power cut",
            "complete native Nano 3 init/job contract",
            "cooling-actuator custody",
            "temperature-sensor custody",
            "watchdog custody",
        ] {
            assert!(
                message.contains(required),
                "missing `{required}` in {message}"
            );
        }
    }

    #[test]
    fn mining_validation_rejects_invalid_pool_and_frequency() {
        let mut cfg = cfg_with_model(Some("a15x"));
        cfg.pool.url.clear();
        assert!(cfg
            .validate_for_mining()
            .unwrap_err()
            .to_string()
            .contains("url"));

        let mut cfg = cfg_with_model(Some("a15x"));
        cfg.pool.port = 0;
        assert!(cfg
            .validate_for_mining()
            .unwrap_err()
            .to_string()
            .contains("port"));

        let mut cfg = cfg_with_model(Some("a15x"));
        cfg.miner.frequency_mhz = f32::NAN;
        assert!(cfg
            .validate_for_mining()
            .unwrap_err()
            .to_string()
            .contains("frequency"));
    }

    /// Resolving a board must not hand the daemon anything it could energize.
    #[test]
    fn resolving_a_board_yields_no_frequency_voltage_or_preset() {
        let p = cfg_with_model(Some("a1566hs"))
            .resolve_board()
            .unwrap()
            .unwrap();
        assert!(!p.is_energizable());
        assert!(p.chain_parameters().is_err());
        assert!(p.tuning_presets.is_empty());
    }

    #[test]
    fn the_model_field_is_optional_in_toml_and_absent_by_default() {
        // Pre-existing configs (no `model` key) must still parse unchanged.
        let legacy = r#"
            [pool]
            url = "solo.ckpool.org"
            port = 3333
            worker_name = "w"
            password = "x"

            [miner]
            frequency_mhz = 480.0
        "#;
        let cfg: Config = toml::from_str(legacy).expect("legacy config must still parse");
        assert_eq!(cfg.miner.frequency_mhz, 480.0);
        assert!(cfg.miner.model.is_none());
        assert!(cfg.resolve_board().unwrap().is_none());

        let with_model = format!("{legacy}\n            model = \"a14xi\"\n");
        let cfg: Config = toml::from_str(&with_model).expect("model key must parse");
        assert_eq!(cfg.resolve_board().unwrap().unwrap().model_id, "a14xi");
        assert!(cfg.api.home_fan_cap);
    }

    #[test]
    fn avalon_q_resolves_through_target_profile_and_fails_closed_for_mining() {
        let target = cfg_with_model(Some("avalon-q"))
            .resolve_target()
            .expect("Avalon Q target resolves")
            .expect("Some");
        let ResolvedTargetProfile::AvalonQ(profile) = target else {
            panic!("Avalon Q must resolve to ResolvedTargetProfile::AvalonQ");
        };
        assert_eq!(profile.model_id, "avalon-q-k230");
        assert_eq!(profile.chain_count, 4);
        assert_eq!(profile.fan_count, 4);
        assert_eq!(profile.psu_model, "PSU4100-G3");
        assert!(!profile.native_tx_authorized());
        assert!(!profile.is_energizable());

        // Industrial K210 AUP registry remains separate and still rejects avalon-q.
        assert!(cfg_with_model(Some("avalon-q")).resolve_board().is_err());

        let err = cfg_with_model(Some("avalon-q"))
            .validate_for_mining()
            .expect_err("Avalon Q must fail closed for mining")
            .to_string();
        assert!(err.contains("B14") && err.contains("B15") && err.contains("B16"), "{err}");
    }
}

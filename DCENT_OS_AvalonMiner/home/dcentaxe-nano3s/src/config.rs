// SPDX-License-Identifier: GPL-3.0-or-later
//
// Minimal TOML config loader for the Avalon home daemon.
//
// Load order (first hit wins):
//   1. `$DCENTAXE_NANO3S_CONFIG` env var path
//   2. `/data/dcentaxe-nano3s.toml` (Linux on K230 rootfs)
//   3. `./dcentaxe-nano3s.toml` (next to the binary, dev convenience)
//   4. None -> FAIL CLOSED TO IDLE (A7/D68 policy: NEVER fall back to a
//      hardcoded third-party pool or dummy worker address!)

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Deserialize, Debug, Clone)]
pub struct Config {
    pub pool: PoolConfig,
    pub miner: MinerConfig,
    #[serde(default)]
    pub safety: SafetyConfig,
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
}

#[derive(Deserialize, Debug, Clone)]
pub struct SafetyConfig {
    /// Enforce Home/Quiet 30% PWM fan cap (default true).
    #[serde(default = "default_home_fan_cap")]
    pub home_fan_cap: bool,
    /// Hard thermal trip ceiling in °C (cuts mining immediately).
    #[serde(default = "default_temp_cut_c")]
    pub temp_cut_c: f32,
    /// Pre-emptive warning/cooling ramp temperature in °C.
    #[serde(default = "default_temp_warn_c")]
    pub temp_warn_c: f32,
    /// Hardware `/dev/watchdog` timeout in seconds.
    #[serde(default = "default_wdt_timeout_secs")]
    pub wdt_timeout_secs: u32,
    /// Sysfs PWM chip index (`/sys/class/pwm/pwmchipN`).
    #[serde(default)]
    pub pwm_chip: u32,
    /// Sysfs PWM channel index (`pwmM`).
    #[serde(default)]
    pub pwm_channel: u32,
    /// PWM period in nanoseconds (default 40_000 ns = 25 kHz).
    #[serde(default = "default_pwm_period_ns")]
    pub pwm_period_ns: u64,
    /// Optional K230 IIO-NTC ADC channels to poll alongside SoC-die hwmon.
    #[serde(default = "default_ntc_channels")]
    pub ntc_channels: Vec<u8>,
    /// Optional Linux I2C bus node for INA226 / HUSB238A telemetry (e.g. `"/dev/i2c-2"`).
    #[serde(default)]
    pub i2c_bus: Option<String>,
}

const fn default_home_fan_cap() -> bool {
    true
}
const fn default_temp_cut_c() -> f32 {
    85.0
}
const fn default_temp_warn_c() -> f32 {
    75.0
}
const fn default_wdt_timeout_secs() -> u32 {
    30
}
const fn default_pwm_period_ns() -> u64 {
    dcentaxe_nano3s_hal::pwm::DEFAULT_PWM_PERIOD_NS
}
fn default_ntc_channels() -> Vec<u8> {
    vec![0, 1]
}

impl Default for SafetyConfig {
    fn default() -> Self {
        Self {
            home_fan_cap: default_home_fan_cap(),
            temp_cut_c: default_temp_cut_c(),
            temp_warn_c: default_temp_warn_c(),
            wdt_timeout_secs: default_wdt_timeout_secs(),
            pwm_chip: 0,
            pwm_channel: 0,
            pwm_period_ns: default_pwm_period_ns(),
            ntc_channels: default_ntc_channels(),
            i2c_bus: None,
        }
    }
}

const ENV_VAR: &str = "DCENTAXE_NANO3S_CONFIG";
const SYS_PATH: &str = "/data/dcentaxe-nano3s.toml";
const LOCAL_PATH: &str = "./dcentaxe-nano3s.toml";

/// Placeholder worker substrings that must NEVER be accepted as an owner pool.
const FORBIDDEN_WORKER_PLACEHOLDERS: [&str; 4] = [
    "replacewithyours",
    "bc1qexample",
    "your_btc_address",
    "example.worker",
];

/// Load config from env-var path → /data → CWD.
///
/// Returns `Ok(None)` when no config file exists so the daemon stays IDLE
/// instead of silently hashing to a hardcoded third-party pool (A7/D68 policy).
pub fn load() -> Result<Option<Config>> {
    if let Ok(env_path) = std::env::var(ENV_VAR) {
        let p = PathBuf::from(env_path);
        if p.exists() {
            return load_from(&p)
                .with_context(|| format!("loading {}", p.display()))
                .map(Some);
        }
    }
    let sys = Path::new(SYS_PATH);
    if sys.exists() {
        return load_from(sys)
            .with_context(|| format!("loading {}", sys.display()))
            .map(Some);
    }
    let local = Path::new(LOCAL_PATH);
    if local.exists() {
        return load_from(local)
            .with_context(|| format!("loading {}", local.display()))
            .map(Some);
    }
    Ok(None)
}

pub fn load_from(p: &Path) -> Result<Config> {
    let raw = std::fs::read_to_string(p)?;
    let cfg: Config = toml::from_str(&raw)?;
    Ok(cfg)
}

impl Config {
    /// Fail closed unless an explicit, non-placeholder owner pool and valid
    /// operating parameters have been configured (A7/D68 policy).
    pub fn validate_owner_pool(&self) -> Result<()> {
        let url = self.pool.url.trim();
        if url.is_empty() {
            bail!("[pool].url is empty — configure an owner pool before mining");
        }
        if self.pool.port == 0 {
            bail!("[pool].port must be non-zero");
        }
        let worker = self.pool.worker_name.trim();
        if worker.is_empty() {
            bail!("[pool].worker_name is empty — configure your payout/worker identity");
        }
        let worker_lower = worker.to_ascii_lowercase();
        for forbidden in FORBIDDEN_WORKER_PLACEHOLDERS {
            if worker_lower.contains(forbidden) {
                bail!(
                    "[pool].worker_name contains placeholder token `{forbidden}` — \
                     refusing to mine until replaced with owner payout/worker"
                );
            }
        }
        if !self.miner.frequency_mhz.is_finite() || self.miner.frequency_mhz <= 0.0 {
            bail!("[miner].frequency_mhz must be finite and positive");
        }
        if !self.safety.temp_cut_c.is_finite()
            || !self.safety.temp_warn_c.is_finite()
            || self.safety.temp_warn_c >= self.safety.temp_cut_c
        {
            bail!("[safety].temp_warn_c must be strictly below temp_cut_c");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholder_or_empty_pool_fails_closed() {
        let placeholder: Config = toml::from_str(
            r#"
            [pool]
            url = "pool.example.invalid"
            port = 3333
            worker_name = "bc1qexampleworkerreplacewithyours"
            password = "x"

            [miner]
            frequency_mhz = 340.0
            "#,
        )
        .unwrap();
        assert!(placeholder.validate_owner_pool().is_err());

        let empty_url: Config = toml::from_str(
            r#"
            [pool]
            url = "   "
            port = 3333
            worker_name = "bc1qrealowneraddress"
            password = "x"

            [miner]
            frequency_mhz = 340.0
            "#,
        )
        .unwrap();
        assert!(empty_url.validate_owner_pool().is_err());
    }

    #[test]
    fn valid_owner_pool_passes_with_safe_home_defaults() {
        let valid: Config = toml::from_str(
            r#"
            [pool]
            url = "stratum.owner-node.local"
            port = 3333
            worker_name = "bc1qowner12345.nano3s"
            password = "x"

            [miner]
            frequency_mhz = 340.0
            "#,
        )
        .unwrap();
        valid.validate_owner_pool().expect("valid owner pool");
        assert!(valid.safety.home_fan_cap);
        assert_eq!(valid.safety.wdt_timeout_secs, 30);
    }
}

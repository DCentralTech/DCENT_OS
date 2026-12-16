//! Configuration system for dcentrald.
//!
//! Loads and validates the dcentrald.toml configuration file. The config
//! structure matches the TOML schema defined in the architecture document
//! Section 11. All fields have sane defaults for home mining.
//!
//! File locations:
//!   /data/dcentrald.toml   - Primary config (persistent UBIFS storage)
//!   /etc/dcentrald.toml    - Default config (read-only squashfs, fallback)

use anyhow::{Context, Result};
use dcentrald_api::{solar_provider_support, supported_solar_providers, NetworkBlockConfig};
use dcentrald_stratum::router::v2_only_backup_refusal;
use dcentrald_stratum::types::{
    refuse_datum_protocol, resolve_nominal_hashrate_ghs_with_geometry,
    DonationConfig as StratumDonationConfig, HashOnDisconnectPolicy, NominalHashrateSource,
    PoolConfig as StratumPoolConfig, StratumConfig, Sv2MiningDialect,
};
use dcentrald_stratum::url_validator::{validate_sv2_pool_url, validate_v1_pool_url};
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::Read;
use std::path::Path;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

const AM1_S9_MAX_CHIP_RAIL_MV: u16 = 9_400;
const MAX_PERSISTED_CONFIG_BYTES: usize = 1024 * 1024;

use crate::model;

#[path = "config/drop1.rs"]
mod drop1;

/// Publish daemon configuration through the common bounded crash-durable
/// state-file contract. Unique sibling staging, target type and symlink
/// rejection, metadata preservation, file synchronization, atomic rename, and
/// parent-directory synchronization are shared with the other daemon state
/// writers. The one-mebibyte ceiling makes the accepted persistence envelope
/// explicit before any target replacement.
pub(crate) fn atomic_write(dest: &Path, bytes: &[u8]) -> std::io::Result<()> {
    dcentrald_common::atomic_file::atomic_write(
        dest,
        bytes,
        dcentrald_common::atomic_file::AtomicWriteOptions::state_file(MAX_PERSISTED_CONFIG_BYTES),
    )
    .map(|_| ())
    .map_err(dcentrald_common::atomic_file::AtomicWriteError::into_io_error)
}

/// Read one exact configuration document without following a symlink or
/// accepting an unbounded/special input object.
///
/// This deliberately mirrors the one-mebibyte atomic-persistence envelope.
/// On Unix, `O_NOFOLLOW` closes the final-component replacement race and
/// `O_NONBLOCK` prevents a raced-in FIFO/device from hanging startup before
/// the opened-handle type check. The bounded read catches growth after either
/// metadata observation.
fn read_bounded_config(path: &Path) -> Result<String> {
    let path_label = path.display();
    let metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("failed to inspect config file: {path_label}"))?;
    anyhow::ensure!(
        !metadata.file_type().is_symlink(),
        "config file must not be a symlink: {path_label}"
    );
    anyhow::ensure!(
        metadata.file_type().is_file(),
        "config path is not a regular file: {path_label}"
    );
    anyhow::ensure!(
        metadata.len() <= MAX_PERSISTED_CONFIG_BYTES as u64,
        "config file exceeds {MAX_PERSISTED_CONFIG_BYTES} bytes: {path_label}"
    );

    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);

    let file = options
        .open(path)
        .with_context(|| format!("failed to open config file: {path_label}"))?;
    let opened_metadata = file
        .metadata()
        .with_context(|| format!("failed to inspect opened config file: {path_label}"))?;
    anyhow::ensure!(
        opened_metadata.file_type().is_file(),
        "opened config object is not a regular file: {path_label}"
    );
    anyhow::ensure!(
        opened_metadata.len() <= MAX_PERSISTED_CONFIG_BYTES as u64,
        "opened config file exceeds {MAX_PERSISTED_CONFIG_BYTES} bytes: {path_label}"
    );

    let mut bytes = Vec::with_capacity(opened_metadata.len() as usize);
    file.take((MAX_PERSISTED_CONFIG_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .with_context(|| format!("failed to read config file: {path_label}"))?;
    anyhow::ensure!(
        bytes.len() <= MAX_PERSISTED_CONFIG_BYTES,
        "config file grew beyond {MAX_PERSISTED_CONFIG_BYTES} bytes while reading: {path_label}"
    );
    String::from_utf8(bytes).with_context(|| format!("config file is not UTF-8: {path_label}"))
}

/// Return true only when the loader's causal chain proves that the selected
/// path did not exist. No other I/O, type, size, encoding, parse, or validation
/// error is allowed to activate a lower-authority fallback configuration.
pub(crate) fn load_error_is_definitely_absent(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io_error| io_error.kind() == std::io::ErrorKind::NotFound)
    })
}

/// Convert daemon donation settings into the Stratum router contract.
pub fn stratum_donation_config(config: &DonationConfig) -> StratumDonationConfig {
    StratumDonationConfig {
        enabled: config.enabled,
        percent: config.percent,
        pool_url: config.pool_url.clone(),
        worker: config.worker.clone(),
        password: config.password.clone(),
        fallback_enabled: config.fallback_enabled,
        fallback_pool_url: config.fallback_pool_url.clone(),
        fallback_worker: config.fallback_worker.clone(),
        fallback_password: config.fallback_password.clone(),
        cycle_duration_s: config.cycle_duration_s,
    }
}

/// Donation-off Stratum config for diagnostics that must not time-slice pools.
pub fn disabled_stratum_donation_config() -> StratumDonationConfig {
    StratumDonationConfig {
        enabled: false,
        percent: 0.0,
        pool_url: String::new(),
        worker: String::new(),
        password: String::from("x"),
        fallback_enabled: false,
        fallback_pool_url: String::new(),
        fallback_worker: String::new(),
        fallback_password: String::from("x"),
        cycle_duration_s: 7200,
    }
}

fn primary_stratum_pool(config: &PoolConfig) -> StratumPoolConfig {
    StratumPoolConfig {
        url: config.url.clone(),
        worker: config.worker.clone(),
        password: config.password.clone(),
        sv2_url: config.sv2_url.clone().filter(|url| !url.trim().is_empty()),
        protocol: config.protocol.clone(),
        sv2_mining_dialect: config.sv2_mining_dialect,
        split_bps: config.split_bps,
        quota: config.quota,
    }
}

fn failover_stratum_pool(config: &PoolEndpoint) -> StratumPoolConfig {
    StratumPoolConfig {
        url: config.url.clone(),
        worker: config.worker.clone(),
        password: config.password.clone(),
        sv2_url: config.sv2_url.clone().filter(|url| !url.trim().is_empty()),
        protocol: config.protocol.clone(),
        sv2_mining_dialect: config.sv2_mining_dialect,
        split_bps: config.split_bps,
        quota: config.quota,
    }
}

/// Profile nominal GH/s from `mining.model` + frequency (no live enum).
pub fn profile_nominal_hashrate_ghs(config: &DcentraldConfig) -> Option<f32> {
    config.mining.model_chip_id().and_then(|chip_id| {
        dcentrald_asic::drivers::MinerProfile::nominal_hashrate_ghs_for_chip(
            chip_id,
            config.mining.frequency_mhz,
        )
    })
}

/// Enumerated-geometry nominal GH/s from responding chip total (P2-9).
///
/// Uses profile `ghs_per_mhz` for the chip family and
/// [`dcentrald_common::nominal_hashrate_ghs_from_geometry`]. Returns `None`
/// when chip id/freq/geometry cannot support a positive rate (fail-closed).
pub fn enumerated_nominal_hashrate_ghs(
    config: &DcentraldConfig,
    enumerated_total_chips: u32,
) -> Option<f32> {
    if enumerated_total_chips == 0 {
        return None;
    }
    let chip_id = config.mining.model_chip_id()?;
    let profile = dcentrald_asic::drivers::MinerProfile::for_chip(chip_id)?;
    dcentrald_common::nominal_hashrate_ghs_from_geometry(
        enumerated_total_chips,
        config.mining.frequency_mhz,
        profile.ghs_per_mhz,
    )
}

/// Resolve stratum nominal GH/s + provenance for tests and post-enum fill.
///
/// Priority: explicit non-S9 config (unused here — seed is always 0.0 from
/// build) → enumerated geometry → MinerProfile → UnsetZero.
pub fn resolve_stratum_nominal_hashrate(
    config: &DcentraldConfig,
    enumerated_total_chips: Option<u32>,
) -> (f32, NominalHashrateSource) {
    let profile_ghs = profile_nominal_hashrate_ghs(config);
    let enumerated_ghs =
        enumerated_total_chips.and_then(|n| enumerated_nominal_hashrate_ghs(config, n));
    resolve_nominal_hashrate_ghs_with_geometry(0.0, profile_ghs, enumerated_ghs)
}

/// Build one Stratum router config shape for every daemon mining path.
///
/// Runtime-only lanes used to duplicate this by hand and several paths dropped
/// `[pool.failover1]` / `[pool.failover2]`. Keep pool routing centralized so
/// accepted config is what the mining loop actually uses.
///
/// When chip enum is not yet known, call this with no geometry (profile only).
/// After enum, prefer [`build_stratum_config_with_enumerated_chips`].
pub fn build_stratum_config(
    config: &DcentraldConfig,
    donation: StratumDonationConfig,
    version_rolling: bool,
    sv2_extended_channel: bool,
) -> StratumConfig {
    build_stratum_config_with_enumerated_chips(
        config,
        donation,
        version_rolling,
        sv2_extended_channel,
        None,
    )
}

/// Like [`build_stratum_config`], seeding nominal GH/s from live chip totals.
///
/// `enumerated_total_chips` is the sum of responding chips across active
/// chains (not marketing product geometry alone). When `Some` and positive,
/// resolution prefers [`NominalHashrateSource::EnumeratedGeometry`] over the
/// full MinerProfile claim (partial boards must not over-claim SV2 Standard).
pub fn build_stratum_config_with_enumerated_chips(
    config: &DcentraldConfig,
    donation: StratumDonationConfig,
    version_rolling: bool,
    sv2_extended_channel: bool,
    enumerated_total_chips: Option<u32>,
) -> StratumConfig {
    let (nominal_hashrate_ghs, _source) =
        resolve_stratum_nominal_hashrate(config, enumerated_total_chips);
    StratumConfig {
        v1_policy: config.pool.v1_policy.clone(),
        pool1: primary_stratum_pool(&config.pool),
        pool2: config.pool.failover1.as_ref().map(failover_stratum_pool),
        pool3: config.pool.failover2.as_ref().map(failover_stratum_pool),
        routing_mode: config.pool.routing_mode.trim().to_owned(),
        split_cycle_duration_s: config.pool.split_cycle_duration_s,
        // H-04 quota pool group (2026-11-04): reconnect-rate bounds for the
        // share-quota scheduler; unset configs get the scheduler defaults
        // (60 s rotation interval / 120 s dead-probe cadence).
        quota_rotation_min_interval_secs: config
            .pool
            .quota_rotation_min_interval_secs
            .unwrap_or(
                dcentrald_stratum::quota_scheduler::QUOTA_ROTATION_MIN_INTERVAL_DEFAULT_SECS,
            ),
        quota_dead_retry_secs: config
            .pool
            .quota_dead_retry_secs
            .unwrap_or(dcentrald_stratum::quota_scheduler::QUOTA_DEAD_RETRY_DEFAULT_SECS),
        // QUOTA-LIVENESS (round-4, 2026-11-05): the accounting mode is a
        // scheduler-construction input (no hot-switch — see the knob's
        // field docs); unset configs keep the default accepted law, and
        // validation below refuses any value the scheduler cannot parse.
        quota_accounting: config
            .pool
            .quota_accounting
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or("accepted")
            .to_string(),
        // Operator-settable since armada 2026-06-09; the unwrap_or values are
        // the previously-hardcoded shipping defaults -- unset configs are
        // byte-identical to the pre-knob daemon.
        primary_return_stability_secs: config.pool.primary_return_stability_secs.unwrap_or(900),
        // FIX-H / H-03 (2026-11-03): dead-pool failover default 300 -> 90 s
        // (3x the ~30 s notify cadence; cgminer-class miners fail over in
        // the 45-90 s class). Paired with pool-socket TCP keepalive
        // (45 s idle / 15 s interval / 3 probes) in dcentrald-stratum and a
        // 120 s read backstop. The old 300 s remains selectable via the
        // existing [pool] no_notify_failover_secs knob.
        no_notify_failover_secs: config.pool.no_notify_failover_secs.unwrap_or(90),
        reject_rate_failover_pct: config.pool.reject_rate_failover_pct.unwrap_or(0),
        reject_rate_failover_min_samples: config
            .pool
            .reject_rate_failover_min_samples
            .unwrap_or(100),
        smart_failover_enabled: config.pool.smart_failover_enabled,
        smart_failover_drive: config.pool.smart_failover_drive,
        honor_fractional_difficulty: config.pool.honor_fractional_difficulty,
        sv2_max_inbound_frame_bytes: 1_048_576,
        v1_max_inbound_line_bytes: 65_536,
        donation,
        version_rolling,
        version_rolling_mask: config.mining.version_rolling_mask,
        suggest_difficulty: Some(config.mining.suggest_difficulty),
        hash_on_disconnect: config.hash_on_disconnect.enabled,
        protocol: config.pool.protocol.clone(),
        experimental_sv2_ack: config.sv2.experimental_ack,
        // P2-9: profile and/or enumerated geometry; UnsetZero without model.
        nominal_hashrate_ghs,
        sv2_extended_channel,
    }
}

/// Top-level dcentrald configuration.
///
/// `deny_unknown_fields` is set on every struct in this file. Any TOML key
/// that doesn't map to a named field becomes a load-time error instead of
/// silently getting discarded. This catches typos and stale templates
/// BEFORE they cause bring-up regressions. See engineering audit
/// finding #1: a phantom `[platform]` section silently zeroed 8 safety
/// flags on the am2 template.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DcentraldConfig {
    #[serde(default)]
    pub general: GeneralConfig,

    /// W1.4: structured-logging hardening. Defaults to masking wallet
    /// addresses on the log-tail passthrough. See `LoggingConfig`.
    #[serde(default)]
    pub logging: LoggingConfig,

    #[serde(default)]
    pub pool: PoolConfig,

    #[serde(default)]
    pub mining: MiningConfig,

    #[serde(default)]
    pub power: PowerConfig,

    #[serde(default)]
    pub thermal: ThermalConfig,

    #[serde(default)]
    pub api: ApiConfig,

    #[serde(default)]
    pub network_block: NetworkBlockConfig,

    #[serde(default)]
    pub donation: DonationConfig,

    #[serde(default)]
    pub mqtt: MqttConfig,

    #[serde(default)]
    pub watchdog: WatchdogConfig,

    #[serde(default)]
    pub hash_on_disconnect: HashOnDisconnectConfig,

    #[serde(default)]
    pub mode: ModeConfig,

    /// Legacy top-level heater section from older flashed images. Current
    /// config moved this under `mode.home`, but field-reality S9 units still
    /// persist `[heater]` in `/data/dcentrald.toml`.
    #[serde(default, rename = "heater", skip_serializing)]
    legacy_heater: Option<LegacyHeaterConfig>,

    #[serde(default)]
    pub autotuner: dcentrald_autotuner::AutoTunerConfig,

    /// Supremacy S4-03 + S5-02: closed-loop power-target controller +
    /// 6-variant `TunerMode` strategy enum.
    ///
    /// Distinct from `[autotuner]` (per-chip frequency search via the
    /// `dcentrald-autotuner` crate). The `[autotune.power_target]`
    /// subsection drives a PI controller that adjusts frequency to
    /// hit a wall/chip wattage target while respecting HARD voltage
    /// (≤14500 mV am2) and fan (≤30 in home mode) clamps.
    ///
    /// S5-02 adds `[autotune] mode = "manual" | "performance" |
    /// "power-target" | "hashrate-target" | "efficiency" | "heater"`
    /// — a unified strategy enum with `Efficiency` + `Heater` as
    /// DCENT_OS-unique modes (Braiins lacks them). All non-`Manual`
    /// modes enforce voltage ≤14500 mV, ±5 MHz/tick slew, and
    /// envelope clamps; `Heater` additionally enforces fan ≤30 PWM
    /// (intrinsic home-mode). See `crate::autotune::tuner_mode` for
    /// the implementation. The default is `Manual { freq: 0, voltage: 0 }`
    /// — least-surprise; the daemon should re-seed via
    /// `TunerMode::default_manual_at(current_freq, current_voltage)`
    /// at startup.
    #[serde(default)]
    pub autotune: crate::autotune::AutotuneConfig,

    #[serde(default)]
    pub led: LedConfig,

    #[serde(default)]
    pub sv2: Sv2Config,

    #[serde(default)]
    pub job_declaration: JobDeclarationConfig,

    #[serde(default)]
    pub webhook: Option<WebhookConfig>,

    #[serde(default)]
    pub psu: PsuConfig,

    #[serde(default)]
    pub hashboard: HashboardConfig,

    /// Stratum V1 TCP relay (Phase 11B MVP). Optional — only used when
    /// dcentrald is launched with `--stratum-proxy`. Leaving this unset has
    /// no effect on any other mode.
    #[serde(default)]
    pub stratum_proxy: Option<StratumProxyConfig>,

    /// DCENT Expansion Pack ("dcent-pack") bridge client. Disabled by default;
    /// a missing `[bridge]` block deserializes to `BridgeConfig::default()`
    /// (enabled = false), so existing configs and `validate()` are unaffected.
    /// See `dcentrald_bridge::BridgeConfig`.
    #[serde(default)]
    pub bridge: dcentrald_bridge::BridgeConfig,

    /// Typed `[platform]` identity (`target`, `board_target`) for /tmp trial + overlay.
    /// Identity-only — no safety flags (CE #1). `/etc/dcentos/*` markers remain authoritative.
    #[serde(default)]
    pub platform: PlatformIdentityConfig,

    /// Typed `[telemetry]` consent section (T3 qualification receipts,
    /// W9-D3). Defaults ALL OFF; the shape law lives in the consent engine
    /// (`dcentrald-api routes/telemetry_receipts.rs`) — see `TelemetryConfig`.
    #[serde(default)]
    pub telemetry: TelemetryConfig,

    /// Z4 DATUM D4 daemon wiring (2026-11-08): the `[datum]` section — the
    /// OCEAN DATUM primary pool (pinned pool identity, no certificates)
    /// with the ordinary V1 pool list (`pool`/`pool.failover1`/2) as its
    /// fallback ladder. Additive-only: absent/inert by default (no datum
    /// path, byte-identical daemon). A present section is validated at
    /// startup through the SAME `validate_datum_contract` gate the router
    /// re-runs at `run` time — and in builds without the `datum` cargo
    /// feature a present section refuses to start (fail-closed feature
    /// cut). See `DatumSectionConfig`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub datum: Option<DatumSectionConfig>,
}

#[cfg(test)]
thread_local! {
    static TEST_PLATFORM_CLAMP: std::cell::Cell<Option<(bool, bool)>> = const { std::cell::Cell::new(None) };
}

/// Classify without returning a TOML excerpt, path or operator-supplied value.
pub(crate) fn startup_config_reason(error: &anyhow::Error) -> dcentrald_api::StartupConfigReason {
    use dcentrald_api::StartupConfigReason as Reason;
    if let Some(reason) = error.downcast_ref::<Reason>() {
        *reason
    } else if error.is::<toml::de::Error>() {
        Reason::InvalidSchema
    } else if load_error_is_definitely_absent(error) {
        Reason::NoConfig
    } else if error.is::<std::io::Error>() {
        Reason::UnreadableConfig
    } else {
        Reason::InvalidSettings
    }
}

impl DcentraldConfig {
    /// Load configuration from a TOML file.
    ///
    /// Returns an error if the file cannot be read or parsed.
    pub fn load(path: &str) -> Result<Self> {
        // A fixture may supply the immutable identity directory beside its
        // isolated data bank. This exercises the real startup loader without
        // teaching production diagnostics to mutate a running configuration.
        #[cfg(test)]
        if let Some(bank) = Path::new(path).parent().and_then(Path::parent)
            .filter(|_| Path::new(path).ends_with("data/dcentrald.toml"))
        {
            let identity = bank.join("identity");
            if bank.is_absolute() && bank != Path::new("/") && identity.join("board_target").is_file() {
                return Self::load_with_board_identity(path, &identity);
            }
        }
        let contents = read_bounded_config(Path::new(path))?;
        Self::parse_loaded(path, &contents, Path::new("/etc/dcentos"))
    }

    /// Upgrade entry used by startup before the REST server or other config
    /// writers begin. Diagnostic, simulator and admission reads stay pure.
    pub(crate) fn load_with_board_identity(path: &str, identity: &Path) -> Result<Self> {
        let primary = Path::new(path);
        let contents = if drop1::is_primary(primary) {
            let _guard = dcentrald_api::atomic_io::config_write_lock();
            let raw = read_bounded_config(primary)?;
            // Only NotFound on the primary itself grants fallback authority.
            drop1::migrate(primary, &raw, identity).map_err(|err| {
                if load_error_is_definitely_absent(&err) {
                    anyhow::anyhow!("unable to preserve the existing primary during migration")
                } else { err }
            })?
        } else {
            read_bounded_config(primary)?
        };
        Self::parse_loaded(path, &contents, identity)
    }

    fn parse_loaded(path: &str, contents: &str, identity: &Path) -> Result<Self> {
        let mut config: Self = toml::from_str(&contents)
            .with_context(|| format!("failed to parse config file: {}", path))?;
        config.normalize_legacy_fields()?;
        // Efficiency is both a valid explicit request and the enum's default.
        // Resolve the Hacker default only when the original config omitted it.
        let default_target = dcentrald_autotuner::config::TuneTarget::for_mode(config.mode.active.as_str());
        if config.autotuner.target_mode != default_target
            && config.autotuner.target_mode == dcentrald_autotuner::config::TuneTarget::default()
        {
            let table: toml::Table = toml::from_str(&contents)
                .with_context(|| format!("failed to inspect autotuner target in {}", path))?;
            let has_target = table.get("autotuner")
                .and_then(toml::Value::as_table)
                .is_some_and(|section| section.contains_key("target_mode"));
            if !has_target {
                config.autotuner.target_mode = default_target;
            }
        }
        config.normalize_bm1396_profile_voltage(identity)?;
        config.validate()?;
        Ok(config)
    }

    fn normalize_bm1396_profile_voltage(&mut self, identity: &Path) -> Result<()> {
        use dcentrald_common::bm1396_config::{
            validate_legacy_factory_voltage, LEGACY_FACTORY_VOLTAGE_MV,
        };
        use dcentrald_common::AsicProtocolIdentity;

        let serial = self
            .mining
            .serial_chip_type
            .as_deref()
            .and_then(AsicProtocolIdentity::from_chip_label);
        let model = self
            .mining
            .model_chip_id()
            .and_then(AsicProtocolIdentity::from_chip_id);
        if self.mining.voltage_mv != LEGACY_FACTORY_VOLTAGE_MV
            || (serial != Some(AsicProtocolIdentity::Bm1396)
                && model != Some(AsicProtocolIdentity::Bm1396))
        {
            return Ok(());
        }

        validate_legacy_factory_voltage(
            identity,
            self.mining.model.as_deref(),
            serial,
            self.mining.serial_chip_count.map(u16::from),
        )
        // A missing identity marker cannot authorize fallback to a different config.
        .map_err(anyhow::Error::msg)?;
        anyhow::ensure!(
            model == Some(AsicProtocolIdentity::Bm1396),
            "legacy BM1396 voltage requires the configured model's BM1396 catalog identity"
        );
        self.mining.voltage_mv = 0;
        Ok(())
    }

    /// A safe, fully-defaulted, MINING-DISABLED config for fail-closed
    /// management-only boot when no valid config can be loaded.
    ///
    /// Every field of `DcentraldConfig` is `#[serde(default)]`, so an empty TOML
    /// document deserializes to the baked-in defaults; we then force
    /// `mining.enabled = false` so the daemon enters management-only
    /// (`mining_start_enabled() == false`) — API / dashboard / wizard /
    /// re-flash-detection reachable, NO PSU or chain I/O — instead of
    /// exiting into a persistent-session admission refusal when both config
    /// paths are missing or corrupt. The empty-document parse is infallible by
    /// construction; `management_only_default_is_fail_closed` pins that invariant
    /// so a future field that drops `#[serde(default)]` fails CI rather than the
    /// `expect` firing in the field on a real unit. (gap-swarm daemon-startup #1/#9)
    pub fn management_only_default() -> Self {
        let mut cfg: Self = toml::from_str("").expect(
            "empty TOML must parse to all-serde-defaults — every DcentraldConfig field is \
             #[serde(default)] (pinned by management_only_default_is_fail_closed)",
        );
        cfg.mining.enabled = false;
        cfg
    }

    /// Save configuration to a TOML file.
    ///
    /// WAVE 0 STABILIZE (2026-06-05) — atomic write. The previous
    /// `std::fs::write(path, ..)` truncated the live config in place: a crash
    /// or power loss mid-write (the S9 is a space heater that gets
    /// power-cycled) could leave `/data/dcentrald.toml` truncated/garbage,
    /// which then fails to parse on the next boot. Route every config write
    /// through a sibling tmp file + fsync + atomic rename so the on-disk config
    /// is always either the complete old contents or the complete new contents
    /// — never a partial. The directory is fsync'd too so the rename itself
    /// survives a power loss.
    pub fn save(&self, path: &str) -> Result<()> {
        let contents = if drop1::is_primary(Path::new(path)) {
            let mut table = toml::Table::try_from(self)?;
            if let Some(general) = table.get_mut("general").and_then(toml::Value::as_table_mut) {
                let version = self.general.schema_version.unwrap_or_default().max(dcentrald_api::PERSISTED_CONFIG_SCHEMA);
                general.insert("schema_version".into(), toml::Value::Integer(version));
            }
            toml::to_string_pretty(&table)?
        } else {
            toml::to_string_pretty(self).context("failed to serialize config")?
        };
        atomic_write(Path::new(path), contents.as_bytes())
            .with_context(|| format!("failed to write config file: {}", path))?;
        Ok(())
    }

    pub fn has_configured_pool(&self) -> bool {
        !self.pool.url.trim().is_empty() && !self.pool.worker.trim().is_empty()
    }

    pub fn mining_start_enabled(&self) -> bool {
        self.mining.enabled
            && (self.has_configured_pool() || crate::firstlight_census::pool_free_start_is_admitted())
    }

    /// The `[datum]` section translated for the stratum router — `Some`
    /// only when a present section survived the startup gate
    /// (`validate_datum_contract`, run in `validate`). Datum-feature
    /// builds only: every other build refused a present section at
    /// startup, so `None` there is the law, not a silent ignore.
    #[cfg(feature = "datum")]
    pub fn router_datum_config(&self) -> Option<dcentrald_stratum::datum::config::DatumConfig> {
        self.datum
            .as_ref()
            .filter(|section| section.is_present())
            .map(DatumSectionConfig::stratum_datum_config)
    }

    /// Exact credential-free policy admitted by the S19k first-install
    /// custody owner.  This is intentionally stricter than
    /// `!mining_start_enabled()`: an incomplete/disabled pool declaration is
    /// still a pool route and must not be carried into the custody process.
    pub fn s19k_install_custody_pool_free(&self) -> bool {
        !self.mining.enabled
            && self.pool.url.trim().is_empty()
            && self.pool.worker.trim().is_empty()
            && self.pool.password.trim().is_empty()
            && self
                .pool
                .sv2_url
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .is_none()
            && self.pool.failover1.is_none()
            && self.pool.failover2.is_none()
            && !self.pool.smart_failover_enabled
            && !self.pool.smart_failover_drive
            && !self.donation.enabled
            && self.donation.percent == 0.0
            && self.donation.pool_url.trim().is_empty()
            && self.donation.worker.trim().is_empty()
            && self.donation.password.trim().is_empty()
            && !self.donation.fallback_enabled
            && self.donation.fallback_pool_url.trim().is_empty()
            && self.donation.fallback_worker.trim().is_empty()
            && self.donation.fallback_password.trim().is_empty()
            && !self.hash_on_disconnect.enabled
            && !self.job_declaration.enabled
    }

    fn normalize_legacy_fields(&mut self) -> Result<()> {
        self.power.normalize_legacy_fields()?;

        // D11 mode alias migration: accept Heating/Standard/Advanced display
        // titles as well as legacy heater/mining/home/standard/hacker IDs and
        // normalize to canonical backend IDs (`home`, `standard`, `hacker`).
        let normalized_mode = normalize_mode_alias(&self.mode.active);
        if normalized_mode != self.mode.active {
            self.mode.active = normalized_mode.to_string();
        }

        if self.general.config_schema_version == 0 {
            self.general.config_schema_version = CURRENT_CONFIG_SCHEMA_VERSION;
        }

        if let Some(heater) = self.legacy_heater.take() {
            if heater.target_watts > 0 {
                self.mode.home.target_watts = heater.target_watts;
            }

            self.mode.home.night_mode.enabled = heater.night_mode;
            self.mode.home.night_mode.start_hour = heater.night_start_hour;
            self.mode.home.night_mode.end_hour = heater.night_end_hour;

            if heater.target_watts > 0
                && heater.night_target_watts > 0
                && heater.night_target_watts < heater.target_watts
            {
                let reduction = 100.0
                    - ((heater.night_target_watts as f32 / heater.target_watts as f32) * 100.0);
                self.mode.home.night_mode.power_reduction_pct =
                    reduction.round().clamp(0.0, 100.0) as u8;
            }
        }

        Ok(())
    }

    /// Validate configuration values.
    pub fn validate(&self) -> Result<()> {
        let platform = (Self::is_am1_s9_platform(), Self::is_am2_platform());
        #[cfg(test)]
        let platform = TEST_PLATFORM_CLAMP.with(|value| value.get().unwrap_or(platform));
        self.validate_for_platform(platform.0, platform.1)
    }

    fn validate_for_platform(&self, am1_s9: bool, am2: bool) -> Result<()> {
        if self.thermal.target_temp_c >= self.thermal.hot_temp_c {
            anyhow::bail!(
                "thermal.target_temp_c ({}) must be less than thermal.hot_temp_c ({})",
                self.thermal.target_temp_c,
                self.thermal.hot_temp_c
            );
        }
        if self.thermal.hot_temp_c >= self.thermal.dangerous_temp_c {
            anyhow::bail!(
                "thermal.hot_temp_c ({}) must be less than thermal.dangerous_temp_c ({})",
                self.thermal.hot_temp_c,
                self.thermal.dangerous_temp_c
            );
        }
        // Hard ceiling on dangerous_temp_c for residential safety.
        // No mode may exceed 90C — PCB trace delamination starts at ~100C,
        // and solder joint weakening at ~95C.
        if self.thermal.dangerous_temp_c > 90 {
            anyhow::bail!(
                "thermal.dangerous_temp_c ({}) must be <= 90 (residential safety limit)",
                self.thermal.dangerous_temp_c
            );
        }
        if self.mode.hacker.dangerous_temp_override > 90 {
            anyhow::bail!(
                "mode.hacker.dangerous_temp_override ({}) must be <= 90 (residential safety limit)",
                self.mode.hacker.dangerous_temp_override
            );
        }
        if self.donation.percent < 0.0 || self.donation.percent > 5.0 {
            anyhow::bail!(
                "donation.percent ({}) must be between 0.0 and 5.0",
                self.donation.percent
            );
        }
        if self.donation.cycle_duration_s < 60 || self.donation.cycle_duration_s > 86400 {
            anyhow::bail!(
                "donation.cycle_duration_s ({}) must be between 60 and 86400",
                self.donation.cycle_duration_s
            );
        }
        if let Err(e) = self.network_block.validate() {
            anyhow::bail!(e);
        }
        if self.api.http_bind.parse::<std::net::IpAddr>().is_err() {
            anyhow::bail!(
                "api.http_bind ('{}') must be an IP address such as 0.0.0.0, 127.0.0.1, or ::",
                self.api.http_bind
            );
        }
        if self.mining.pipeline_snapshot.enabled
            && self.mining.pipeline_snapshot.stale_after_ms == 0
        {
            anyhow::bail!(
                "mining.pipeline_snapshot.stale_after_ms must be > 0 when mining.pipeline_snapshot.enabled is true"
            );
        }
        // PH-3: the recovery ladder validates its bounds only when enabled
        // (a disabled/default ladder always passes, so it never blocks boot).
        if let Err(e) = self.mining.recovery_ladder.validate() {
            anyhow::bail!(e);
        }
        self.mining.validate_serial_devices()?;
        // serial_chip_count is the chain address-assignment denominator
        // (256 / chip_count) on the BM1362/BM1398 serial + XIL hybrid paths.
        // A hand-edited 0 would divide-by-zero panic at chain init (panic=abort
        // aborts the daemon). Fail closed at load instead.
        if let Some(0) = self.mining.serial_chip_count {
            anyhow::bail!(
                "mining.serial_chip_count must be >= 1 (0 chips is not a valid chain geometry; \
                 it divide-by-zero panics chain address assignment at init)"
            );
        }
        if let Some(min_chip_fraction) = self.mining.min_chip_fraction {
            if !min_chip_fraction.is_finite() || !(0.0..=1.0).contains(&min_chip_fraction) {
                anyhow::bail!(
                    "mining.min_chip_fraction ({}) must be a finite fraction between 0.0 and 1.0",
                    min_chip_fraction
                );
            }
        }
        if self.power.target_watts > self.power.max_watts {
            anyhow::bail!(
                "power.target_watts ({}) cannot exceed power.max_watts ({})",
                self.power.target_watts,
                self.power.max_watts
            );
        }
        // PSU-override rail sanity gate (fail-closed). `[power.psu_override].voltage_v`
        // is the operator-declared non-smart-PSU OUTPUT rail (APW3/APW7, Loki
        // bypass). It is used for power/efficiency estimation and recorded rail
        // telemetry only — it does NOT drive a hardware SetVoltage — but a value
        // far outside any real Antminer PSU rail (0, negative, or e.g. 128.0) is
        // a typo that would silently mis-estimate power. The hybrid path only
        // soft-warns (11.0-14.5 V) then proceeds; reject the obviously-impossible
        // range here so it fails closed at load. Shipped values are 12.8 / 14.0;
        // the default is 12.0.
        if let Some(ref ovr) = self.power.psu_override {
            if !ovr.voltage_v.is_finite() || ovr.voltage_v <= 5.0 || ovr.voltage_v > 20.0 {
                anyhow::bail!(
                    "power.psu_override.voltage_v ({:.2}) is outside the sane PSU rail range \
                     (finite 5.0-20.0 V). This is the PSU OUTPUT rail (APW3/APW7 ~12.0-14.0 V), NOT \
                     the ~1.3 V chip voltage. A value this far out is almost always a typo; \
                     set it to the PSU's physically-set output (default 12.0).",
                    ovr.voltage_v
                );
            }
            if ovr.enabled && ovr.model.trim().is_empty() {
                anyhow::bail!(
                    "enabled power.psu_override requires a non-empty model name so bypass applicability is explicit"
                );
            }
            // -----------------------------------------------------------------
            // LOKI-L1 interlock (2026-11-05, audit §5 Wave L1) — a declared
            // variant is a chassis fact, not a display string. This extends
            // the  D1-1 proof-run gate (s19j_hybrid_mining.rs
            // `am2_wave56_override_runtime_preflight`) to ORDINARY fleet
            // runs: a unit that declares the Loki / bare-APW3 topology must
            // boot into the PSU-override posture, never the smart-APW
            // auto-detect branch (the refusal-to-mine default the EE review
            // called "OVER-CONFIGURED... high blast radius if forgotten").
            // -----------------------------------------------------------------
            if let Some(variant) = ovr.psu_hardware_variant {
                if variant.is_fixed_rail() && !ovr.enabled {
                    anyhow::bail!(
                        "power.psu_override.psu_hardware_variant = \"{}\" requires enabled = true \
                         — a declared non-smart-PSU chassis must boot into the PSU-override posture, \
                         not the smart-APW auto-detect branch (LOKI-L1 interlock, extends the \
                         Wave56 D1-1 gate to ordinary fleet runs). Either set enabled = true, or \
                         declare \"stock-apw12\" if this unit really has a smart APW12.",
                        variant.as_str()
                    );
                }
                if matches!(variant, PsuHardwareVariant::BareApw3)
                    && ovr.no_smbus_peer != Some(true)
                {
                    return Err(anyhow::Error::new(
                        dcentrald_api::StartupConfigReason::BareApw3RequiresNoPeer,
                    ).context(
                        "power.psu_override.psu_hardware_variant = \"bare-apw3\" requires \
                         no_smbus_peer = true — a bare APW3 has NO SMBus peer at i2c-0@0x10, so \
                         the lenient smart-APW12 probe must be hard-skipped (EE-LOKI-001 \
                         phantom-device defense; LOKI-L1 interlock).",
                    ));
                }
                // `stock-apw12` deliberately carries no requirement: the
                // wizard's scenario (c) writes it with enabled=false (the
                // canonical smart-APW12 handshake path).
            }
            // -----------------------------------------------------------------
            // EE-LOKI-002 (LOW, 2026-05-22 EE review §2; landed LOKI-L1
            // 2026-11-05) — non-blocking semantic-conflict warning.
            // -----------------------------------------------------------------
            if psu_override_psu_voltage_mv_conflicts(ovr, self.psu.voltage_mv) {
                tracing::warn!(
                    psu_voltage_mv = self.psu.voltage_mv,
                    override_model = %ovr.model,
                    override_voltage_v = ovr.voltage_v,
                    psu_hardware_variant = ?ovr.psu_hardware_variant,
                    "EE-LOKI-002: [psu].voltage_mv is the SMART-APW12 rail target but this unit \
                     declares the fixed-PSU variant above — on the override branch it is unused \
                     (power estimation uses psu_override.voltage_v) and is kept only as the \
                     smart-branch fallback value. Non-blocking conflict warning; align \
                     [psu].voltage_mv with the declared rail or ignore."
                );
            }
        }
        if let Err(e) = self.autotuner.validate() {
            if self.autotuner.schedule.validate().as_ref().err() == Some(&e) {
                return Err(anyhow::Error::new(dcentrald_api::StartupConfigReason::InvalidSchedule)
                    .context(e));
            }
            anyhow::bail!(e);
        }
        // Off-grid voltage threshold validation
        if let Some(ref og) = self.power.offgrid {
            if og.enabled {
                // Resolve thresholds from preset + custom overrides
                let preset = match og.battery_preset.as_str() {
                    "lifepo4_48v" => dcentrald_thermal::battery::BatteryPreset::LiFePO4_48V,
                    "lifepo4_24v" => dcentrald_thermal::battery::BatteryPreset::LiFePO4_24V,
                    "lifepo4_12v" => dcentrald_thermal::battery::BatteryPreset::LiFePO4_12V,
                    "lead_acid_48v" => dcentrald_thermal::battery::BatteryPreset::LeadAcid_48V,
                    "lead_acid_24v" => dcentrald_thermal::battery::BatteryPreset::LeadAcid_24V,
                    "lead_acid_12v" => dcentrald_thermal::battery::BatteryPreset::LeadAcid_12V,
                    _ => dcentrald_thermal::battery::BatteryPreset::Custom,
                };
                let mut t = preset.thresholds();
                if let Some(v) = og.custom_critical_v {
                    t.critical_v = v;
                }
                if let Some(v) = og.custom_low_v {
                    t.low_v = v;
                }
                if let Some(v) = og.custom_high_v {
                    t.high_v = v;
                }
                if let Some(v) = og.custom_full_v {
                    t.full_v = v;
                }
                if let Some(v) = og.custom_recovery_v {
                    t.recovery_v = v;
                }

                if t.critical_v >= t.low_v {
                    anyhow::bail!(
                        "offgrid: critical_v ({:.1}) must be less than low_v ({:.1})",
                        t.critical_v,
                        t.low_v
                    );
                }
                if t.low_v >= t.high_v {
                    anyhow::bail!(
                        "offgrid: low_v ({:.1}) must be less than high_v ({:.1})",
                        t.low_v,
                        t.high_v
                    );
                }
                if t.high_v >= t.full_v {
                    anyhow::bail!(
                        "offgrid: high_v ({:.1}) must be less than full_v ({:.1})",
                        t.high_v,
                        t.full_v
                    );
                }
                if t.recovery_v <= t.critical_v {
                    anyhow::bail!("offgrid: recovery_v ({:.1}) must be greater than critical_v ({:.1}) to prevent permanent sleep", t.recovery_v, t.critical_v);
                }
                if t.critical_v < 5.0 {
                    anyhow::bail!("offgrid: critical_v ({:.1}) is dangerously low — no battery can safely discharge below 5V", t.critical_v);
                }
                // loop_interval_ms is fed verbatim into tokio::time::interval(), which
                // PANICS on a zero period — and the release profile is panic=abort, so a
                // hand-edited /data config with loop_interval_ms = 0 (bypassing the REST
                // handler's >= 500 floor) would abort the daemon at startup right after
                // off-grid curtailment is armed. Fail closed at load instead, mirroring the
                // watchdog.kick_interval_s / thermal.pid_interval_s zero-interval gates.
                if og.loop_interval_ms < 500 || og.loop_interval_ms > 600_000 {
                    anyhow::bail!(
                        "power.offgrid.loop_interval_ms ({}) must be 500-600000 ms when off-grid \
                         is enabled — a zero/too-small interval panics tokio::time::interval at \
                         daemon startup (panic=abort aborts the daemon). Matches the REST handler's \
                         500 ms floor. Default is 2000.",
                        og.loop_interval_ms
                    );
                }
            }
        }
        // Fan PWM bounds
        if self.thermal.fan_min_pwm > self.thermal.fan_max_pwm {
            anyhow::bail!(
                "thermal.fan_min_pwm ({}) must be <= thermal.fan_max_pwm ({})",
                self.thermal.fan_min_pwm,
                self.thermal.fan_max_pwm
            );
        }
        if self.thermal.fan_max_pwm > dcentrald_hal::fan::PWM_MAX {
            anyhow::bail!(
                "thermal.fan_max_pwm ({}) must be <= {} (verified fan-control PWM range)",
                self.thermal.fan_max_pwm,
                dcentrald_hal::fan::PWM_MAX
            );
        }
        // Quiet-idle park PWM is only ever driven DOWN. Fail closed if the
        // configured idle duty exceeds the fan ceiling or the absolute home
        // safety max — never let a config raise it. The runtime setter
        // additionally clamps `min(fan_max_pwm).min(PWM_SAFETY_MAX)`; this
        // bail is the fail-closed config-load gate (mirrors the fan_max_pwm
        // clamp above). See
        // .
        if self.thermal.fan_idle_pwm > self.thermal.fan_max_pwm {
            anyhow::bail!(
                "thermal.fan_idle_pwm ({}) must be <= thermal.fan_max_pwm ({})",
                self.thermal.fan_idle_pwm,
                self.thermal.fan_max_pwm
            );
        }
        if self.thermal.fan_idle_pwm > dcentrald_hal::fan::PWM_SAFETY_MAX {
            anyhow::bail!(
                "thermal.fan_idle_pwm ({}) must be <= {} (PWM_SAFETY_MAX — home-mining absolute fan cap)",
                self.thermal.fan_idle_pwm,
                dcentrald_hal::fan::PWM_SAFETY_MAX
            );
        }
        // Night-mode hour-window sanity gate (fail-closed) — only when enabled.
        // `thermal.night_mode.start_hour`/`end_hour` are compared directly
        // against the 0-23 hour-of-day at daemon.rs (`hour >= start_hour ...`).
        // Any value >= 24 can never be matched, silently disabling the home
        // quiet-mode fan/freq cap with no feedback — a regression of the
        // home/night/space-heater quiet-first contract. Reject the impossible
        // hours so a typo fails closed. Shipped night hours are 22/7; the
        // section is disabled by default so a disabled garbage section loads.
        if self.thermal.night_mode.enabled
            && (self.thermal.night_mode.start_hour >= 24 || self.thermal.night_mode.end_hour >= 24)
        {
            anyhow::bail!(
                "thermal.night_mode start_hour ({}) / end_hour ({}) must each be 0-23 (24h clock) \
                 when night_mode is enabled — an out-of-range hour silently disables the night \
                 fan/frequency cap.",
                self.thermal.night_mode.start_hour,
                self.thermal.night_mode.end_hour
            );
        }
        // FWSTAB-1: the night window is compared against LOCAL hour-of-day
        // (UTC + timezone_offset_hours); reject an out-of-range offset so a typo
        // fails closed rather than firing the quiet window at the wrong hour.
        if self.thermal.night_mode.enabled
            && !dcentrald_common::time::is_valid_tz_offset(
                self.thermal.night_mode.timezone_offset_hours,
            )
        {
            anyhow::bail!(
                "thermal.night_mode.timezone_offset_hours ({}) must be in [-12, 14] \
                 (whole-hour UTC offset, e.g. -5 for EST).",
                self.thermal.night_mode.timezone_offset_hours
            );
        }
        // Scheduled-curtailment window sanity gate (fail-closed) — only when
        // enabled. Hours are compared against the 0-23 hour-of-day; any value
        // >= 24 can never match, which would silently make the window
        // inert/ambiguous. Reject impossible hours and a degenerate cadence so
        // a typo fails closed rather than silently disabling demand-response.
        if let Some(curt) = self.power.curtailment.as_ref() {
            if curt.enabled {
                if curt.start_hour >= 24 || curt.end_hour >= 24 {
                    anyhow::bail!(
                        "power.curtailment start_hour ({}) / end_hour ({}) must each be 0-23 \
                         (24h clock) when curtailment is enabled.",
                        curt.start_hour,
                        curt.end_hour
                    );
                }
                if curt.start_hour == curt.end_hour {
                    anyhow::bail!(
                        "power.curtailment start_hour and end_hour are both {} — an empty window \
                         never curtails. Set distinct hours (the window may wrap past midnight, \
                         e.g. start_hour=22, end_hour=6).",
                        curt.start_hour
                    );
                }
                // FWSTAB-1: the window is compared against LOCAL hour-of-day
                // (UTC + timezone_offset_hours); reject an out-of-range offset.
                if !dcentrald_common::time::is_valid_tz_offset(curt.timezone_offset_hours) {
                    anyhow::bail!(
                        "power.curtailment.timezone_offset_hours ({}) must be in [-12, 14] \
                         (whole-hour UTC offset, e.g. -5 for EST).",
                        curt.timezone_offset_hours
                    );
                }
                if curt.poll_interval_s < 5 || curt.poll_interval_s > 3600 {
                    anyhow::bail!(
                        "power.curtailment.poll_interval_s ({}) must be between 5 and 3600 seconds.",
                        curt.poll_interval_s
                    );
                }
            }
        }
        if matches!(self.mode.active.trim().to_ascii_lowercase().as_str(), "home" | "heater")
            && self.mode.home.pool.requests_override()
        {
            anyhow::bail!(
                "[mode.home.pool] cannot route mining on this build. Configure the payout URL \
                 and worker in [pool] before restarting in home mode"
            );
        }
        if self.mining.enabled && !self.has_configured_pool()
            && !(self.pool.url.is_empty() && self.pool.worker.is_empty()) {
            anyhow::bail!(
                "mining.enabled requires both pool.url and pool.worker — configure a pool before enabling mining"
            );
        }
        validate_pool_endpoint_urls(
            "pool",
            &self.pool.url,
            self.pool.sv2_url.as_deref(),
            self.pool.protocol.as_deref(),
        )?;
        if let Some(endpoint) = self.pool.failover1.as_ref() {
            validate_pool_endpoint_urls(
                "pool.failover1",
                &endpoint.url,
                endpoint.sv2_url.as_deref(),
                endpoint.protocol.as_deref(),
            )?;
        }
        if let Some(endpoint) = self.pool.failover2.as_ref() {
            validate_pool_endpoint_urls(
                "pool.failover2",
                &endpoint.url,
                endpoint.sv2_url.as_deref(),
                endpoint.protocol.as_deref(),
            )?;
        }

        // PSF-1/PSF-3 (2026-06-20): the failover list is positional with no
        // compaction (`pool2 <- failover1`, `pool3 <- failover2`). A config with
        // `[pool.failover2]` but no `[pool.failover1]` would deserialize fine, then
        // silently strand the configured failover2 pool — `pool_count()` reports 2
        // (a phantom slot), but round-robin selection only ever yields {0,1} and
        // index 2 is never connected. Reject the gap fail-closed so the operator's
        // explicitly-configured backup is never silently dropped. (weighted_split
        // already rejects failover2 below; this also covers the default `failover`
        // mode.)
        if self.pool.failover2.is_some() && self.pool.failover1.is_none() {
            anyhow::bail!(
                "pool.failover2 is set without pool.failover1 — the failover list must \
                 have no gaps (configure pool.failover1 first, or move this pool to \
                 pool.failover1). The failover2 pool would otherwise never be connected."
            );
        }

        // DESK_NOW rank 12 (updated by the Z4 D4 daemon wiring, 2026-11-08):
        // the daemon's DEFAULT build does not compile the DATUM client
        // (the opt-in `datum` cargo feature forwards to
        // dcentrald-stratum/datum), so `datum*` protocol strings are
        // refused fail-closed by the naming law; V2Only must not silently
        // speak V1 on a missing/V1-incompatible backup. In datum-feature
        // builds the naming law passes the string — the routing law
        // (never a route; `[datum]` section only) is the stratum
        // router's contract (`validate_v2_only_contract`).
        refuse_datum_protocol(self.pool.protocol.as_deref()).map_err(|e| anyhow::anyhow!(e))?;
        if let Some(endpoint) = self.pool.failover1.as_ref() {
            refuse_datum_protocol(endpoint.protocol.as_deref()).map_err(|e| anyhow::anyhow!(e))?;
        }
        if let Some(endpoint) = self.pool.failover2.as_ref() {
            refuse_datum_protocol(endpoint.protocol.as_deref()).map_err(|e| anyhow::anyhow!(e))?;
        }
        {
            let mut backups: Vec<(&str, Option<&str>, Option<&str>)> = Vec::new();
            if let Some(endpoint) = self.pool.failover1.as_ref() {
                backups.push((
                    "pool.failover1",
                    endpoint.protocol.as_deref(),
                    endpoint.sv2_url.as_deref(),
                ));
            }
            if let Some(endpoint) = self.pool.failover2.as_ref() {
                backups.push((
                    "pool.failover2",
                    endpoint.protocol.as_deref(),
                    endpoint.sv2_url.as_deref(),
                ));
            }
            v2_only_backup_refusal(self.pool.protocol.as_deref(), &backups)
                .map_err(|e| anyhow::anyhow!(e))?;
        }

        // ---- [datum] section gate (Z4 DATUM D4 daemon wiring, 2026-11-08) ----
        // Absent/key-empty = inert (no datum path; byte-identical daemon).
        // Present = the DATUM primary law, enforced at STARTUP so the
        // daemon never boots an invalid datum contract:
        #[cfg(feature = "datum")]
        if let Some(section) = self.datum.as_ref().filter(|section| section.is_present()) {
            let datum = section.stratum_datum_config();
            // The payout seam belongs to a complete datum primary: a
            // payout address with no datum pool would translate to an
            // inert section (silently dead config) — refuse fail-closed.
            if section.pool_address_is_set() && !datum.is_configured() {
                anyhow::bail!(
                    "[datum].pool_address is set but the DATUM primary is not configured — \
                     pool_address belongs to a complete [datum] section (pool_host, pool_port, \
                     pool_static_sign_pk, pool_static_box_pk); a payout address with no datum \
                     pool is refused, never silently ignored"
                );
            }
            // The SAME gate the router re-runs at `run` time, with its
            // exact refusal text (quota+datum refuses; V2Only conflict
            // refuses; ≥1 ordinary V1 backup required; pinned identity
            // complete and 32-byte hex).
            let stratum = build_stratum_config(
                self,
                stratum_donation_config(&self.donation),
                self.mining.version_rolling,
                self.sv2.channel_type.eq_ignore_ascii_case("extended")
                    || self.job_declaration.enabled,
            );
            dcentrald_stratum::router::validate_datum_contract(&stratum, &datum)
                .map_err(|reason| anyhow::anyhow!(reason))?;
            if self.mining.enabled {
                anyhow::bail!(
                    "[datum] is transport-only in this build. Mining requires a production \
                     template source and operator payout-script validation. Remove [datum] to \
                     mine Stratum V1/V2 pools"
                );
            }
        }
        // Feature cut (mirrors refuse_datum_protocol's message law): a
        // present [datum] section in a build without the `datum` feature
        // refuses to start — the DATUM client is not compiled in, and the
        // operator's primary-pool intent must not be silently ignored.
        #[cfg(not(feature = "datum"))]
        if self
            .datum
            .as_ref()
            .is_some_and(DatumSectionConfig::is_present)
        {
            anyhow::bail!(
                "[datum] section is not compiled into this build: enable the `datum` \
                 cargo feature of dcentrald (the DATUM client is sim-proven, opt-in). \
                 Remove the [datum] section to mine Stratum V1/V2 pools"
            );
        }
        self.hash_on_disconnect
            .policy
            .refuse_unimplemented()
            .map_err(|e| anyhow::anyhow!(e))?;
        if self.hash_on_disconnect.policy == HashOnDisconnectPolicy::StopOnDisconnect {
            anyhow::bail!(
                "hash_on_disconnect.policy=stop_on_disconnect is unsupported by the configured \
                 mining runtime. Selecting it cannot prove an ASIC work or power cutoff"
            );
        }

        let pool_routing_mode = self.pool.routing_mode.trim();
        if pool_routing_mode != "failover"
            && pool_routing_mode != "weighted_split"
            && pool_routing_mode != "quota"
        {
            anyhow::bail!(
                "pool.routing_mode ('{}') must be 'failover', 'weighted_split', or 'quota'",
                self.pool.routing_mode
            );
        }
        if pool_routing_mode == "quota" {
            // H-04 quota-weighted pool group (2026-11-04). Additive routing
            // mode: DCENT credits accepted user-route share counts. This is
            // not target-difficulty-normalized work or cgminer generated-work
            // allocation. The scheduler is V1-only and requires a real
            // group; a single-pool quota config is meaningless (nothing to
            // arbitrate) so it is refused rather than silently ignored.
            let Some(secondary) = self.pool.failover1.as_ref() else {
                anyhow::bail!(
                    "pool.routing_mode='quota' requires [pool.failover1] — a quota group needs at least two pools"
                );
            };
            let validate_endpoint = |label: &str,
                                     url: &str,
                                     worker: &str,
                                     protocol: Option<&str>,
                                     sv2_url: Option<&str>|
             -> Result<()> {
                if url.trim().is_empty() || worker.trim().is_empty() {
                    anyhow::bail!(
                        "{label}: pool.routing_mode='quota' requires url/worker on the primary and every failover pool"
                    );
                }
                let protocol = protocol.unwrap_or_default().trim().to_ascii_lowercase();
                if !matches!(protocol.as_str(), "" | "sv1" | "v1")
                    || !sv2_url.unwrap_or_default().trim().is_empty()
                {
                    anyhow::bail!(
                        "{label}: pool.routing_mode='quota' is V1-only in this build (the quota scheduler lives in the Stratum V1 client); remove SV2 URLs and use protocol='sv1' or omit protocol"
                    );
                }
                Ok(())
            };
            validate_endpoint(
                "pool",
                &self.pool.url,
                &self.pool.worker,
                self.pool.protocol.as_deref(),
                self.pool.sv2_url.as_deref(),
            )?;
            for (label, endpoint) in [
                ("pool.failover1", Some(secondary)),
                ("pool.failover2", self.pool.failover2.as_ref()),
            ] {
                if let Some(endpoint) = endpoint {
                    validate_endpoint(
                        label,
                        &endpoint.url,
                        &endpoint.worker,
                        endpoint.protocol.as_deref(),
                        endpoint.sv2_url.as_deref(),
                    )?;
                }
            }
            if dcentrald_stratum::router::StratumRouter::is_v2_only_protocol(
                self.pool.protocol.as_deref(),
            ) {
                anyhow::bail!(
                    "pool.routing_mode='quota' cannot be combined with protocol='sv2'/'v2' — V2Only is single-pool"
                );
            }
            let mut quotas: Vec<(String, u32)> =
                vec![("pool".to_string(), self.pool.quota.unwrap_or(1))];
            if let Some(endpoint) = self.pool.failover1.as_ref() {
                quotas.push(("pool.failover1".to_string(), endpoint.quota.unwrap_or(1)));
            }
            if let Some(endpoint) = self.pool.failover2.as_ref() {
                quotas.push(("pool.failover2".to_string(), endpoint.quota.unwrap_or(1)));
            }
            for (label, quota) in quotas {
                if quota == 0 {
                    anyhow::bail!(
                        "{label} quota must be >= 1 (quota weights are relative share counts; unset means 1)"
                    );
                }
            }
            if let Some(interval) = self.pool.quota_rotation_min_interval_secs {
                if interval > dcentrald_stratum::quota_scheduler::QUOTA_INTERVAL_MAX_SECS {
                    anyhow::bail!(
                        "pool.quota_rotation_min_interval_secs ({interval}) must be between 0 and {}",
                        dcentrald_stratum::quota_scheduler::QUOTA_INTERVAL_MAX_SECS
                    );
                }
            }
            if let Some(secs) = self.pool.quota_dead_retry_secs {
                if secs == 0
                    || secs > dcentrald_stratum::quota_scheduler::QUOTA_INTERVAL_MAX_SECS
                {
                    anyhow::bail!(
                        "pool.quota_dead_retry_secs ({secs}) must be between 1 and {} \
                         (a dead-pool probe cadence of zero would hammer a down pool)",
                        dcentrald_stratum::quota_scheduler::QUOTA_INTERVAL_MAX_SECS
                    );
                }
                // QR-02 (round-4 red team): every dead-pool probe executes by
                // tearing down the healthy session (single-connection
                // standby), so a cadence below 30 s turns one permanently
                // dead pool into a near-continuous healthy-session teardown.
                // The scheduler's QR-01 backoff softens steady state, but the
                // configured floor must still bound the worst case.
                if secs < 30 {
                    anyhow::bail!(
                        "pool.quota_dead_retry_secs ({secs}) must be >= 30 — a dead-pool \
                         probe disconnects the healthy session to run (single-connection \
                         standby), so a faster cadence turns one dead pool into a \
                         near-continuous mining outage"
                    );
                }
            }
            // QUOTA-LIVENESS (round-4): the accounting mode is refused here
            // for any value the scheduler cannot construct from — there is
            // deliberately NO runtime mutation path for this key (the
            // pools API never writes it), so validation + restart is the
            // only way to switch modes: accepted counts and work charges
            // are incomparable units and a mode change rebuilds the
            // scheduler with fresh (reset) in-memory service history.
            if let Some(mode) = self.pool.quota_accounting.as_deref() {
                if dcentrald_stratum::quota_scheduler::QuotaAccounting::parse(mode).is_none() {
                    anyhow::bail!(
                        "pool.quota_accounting ('{}') must be 'accepted' or 'submitted_work' \
                         — switching modes requires a restart (the scheduler is rebuilt at \
                         client construction; in-memory service history resets)",
                        mode
                    );
                }
            }
        }
        if pool_routing_mode == "weighted_split" {
            let Some(secondary) = self.pool.failover1.as_ref() else {
                anyhow::bail!("pool.routing_mode='weighted_split' requires [pool.failover1]");
            };
            if self.pool.failover2.is_some() {
                anyhow::bail!(
                    "pool.routing_mode='weighted_split' currently supports pool.url plus pool.failover1 only"
                );
            }
            if self.pool.url.trim().is_empty()
                || self.pool.worker.trim().is_empty()
                || secondary.url.trim().is_empty()
                || secondary.worker.trim().is_empty()
            {
                anyhow::bail!(
                    "pool.routing_mode='weighted_split' requires both primary and secondary pool url/worker"
                );
            }

            let primary_bps = self.pool.split_bps.unwrap_or(8000);
            let secondary_bps = secondary.split_bps.unwrap_or(2000);
            if primary_bps == 0 || secondary_bps == 0 {
                anyhow::bail!("pool weighted split weights must both be greater than 0 bps");
            }
            if primary_bps as u32 + secondary_bps as u32 != 10_000 {
                anyhow::bail!(
                    "pool weighted split weights must sum to 10000 bps; got {} + {}",
                    primary_bps,
                    secondary_bps
                );
            }
            if self.pool.split_cycle_duration_s < 120 || self.pool.split_cycle_duration_s > 86400 {
                anyhow::bail!(
                    "pool.split_cycle_duration_s ({}) must be between 120 and 86400",
                    self.pool.split_cycle_duration_s
                );
            }
            let min_window_s = (self.pool.split_cycle_duration_s
                * u64::from(primary_bps.min(secondary_bps)))
                / 10_000;
            if min_window_s < 60 {
                anyhow::bail!(
                    "pool weighted split smallest route window is {}s; increase pool.split_cycle_duration_s or route weight so every route is at least 60s",
                    min_window_s
                );
            }

            let split_endpoint_is_v1 =
                |protocol: Option<&String>, sv2_url: &Option<String>| -> bool {
                    let protocol = protocol
                        .map(|value| value.trim().to_ascii_lowercase())
                        .unwrap_or_default();
                    let v1_protocol = protocol.is_empty() || protocol == "sv1" || protocol == "v1";
                    v1_protocol && sv2_url.as_deref().unwrap_or_default().trim().is_empty()
                };
            if !split_endpoint_is_v1(self.pool.protocol.as_ref(), &self.pool.sv2_url)
                || !split_endpoint_is_v1(secondary.protocol.as_ref(), &secondary.sv2_url)
            {
                anyhow::bail!(
                    "pool.routing_mode='weighted_split' is V1-only in this build; remove SV2 URLs and use protocol='sv1' or omit protocol"
                );
            }
        }
        if !(1..=600).contains(&self.pool.v1_policy.submit_response_timeout_secs)
            || !(1..=64).contains(&self.pool.v1_policy.max_invalid_jobs)
        {
            anyhow::bail!("pool.v1_policy requires submit_response_timeout_secs in 1..600 and max_invalid_jobs in 1..64");
        }
        if let Some(pct) = self.pool.reject_rate_failover_pct {
            if pct > 100 {
                anyhow::bail!(
                    "pool.reject_rate_failover_pct ({}) must be between 0 and 100 (0 = disabled)",
                    pct
                );
            }
        }
        if self.psu.transport != "kernel_i2c" && self.psu.transport != "gpio_bitbang" {
            anyhow::bail!(
                "psu.transport ('{}') must be 'kernel_i2c' or 'gpio_bitbang'",
                self.psu.transport
            );
        }
        // PSU rail voltage sanity gate (fail-closed). `psu.voltage_mv` is the
        // upstream PSU OUTPUT rail (APW121215a runs 15200 mV) and is consumed
        // by the am2 hybrid path at `s19j_hybrid_mining.rs` -> the live APW
        // SetVoltage path (`psu.cold_boot_sequence*()`). The HAL clamps the
        // actual write to 11.96-15.20 V, so a gross typo (e.g. a dropped
        // decimal -> 152000, or 1520) would be SILENTLY clamped at write time
        // rather than surfaced. Reject the obviously-impossible range at load
        // so a misconfigured rail fails closed loudly instead. All shipped
        // `[psu].voltage_mv` values are 15200 (inside this band); the serde
        // default is 15200. NOT the per-chain `mining.voltage_mv` (validated
        // above) — this is the PSU rail.
        if self.psu.voltage_mv < 10_000 || self.psu.voltage_mv > 16_000 {
            anyhow::bail!(
                "psu.voltage_mv ({}) is outside the sane PSU rail range (10000-16000 mV). \
                 This is the PSU OUTPUT rail (APW121215a = 15200 mV), NOT the per-chain \
                 mining.voltage_mv. A value this far out is almost always a typo (dropped \
                 or extra decimal); the HAL would silently clamp it to 11.96-15.20 V at \
                 write time. Set psu.voltage_mv to the real rail target (default 15200).",
                self.psu.voltage_mv
            );
        }
        if let Err(e) = self.hashboard.validate() {
            anyhow::bail!(e);
        }
        if let Some(ref solar) = self.power.solar {
            let provider = solar.inverter_brand.trim();
            let support = solar_provider_support(provider);

            if solar.battery_threshold_pct > 100 {
                anyhow::bail!(
                    "power.solar.battery_threshold_pct ({}) must be between 0 and 100",
                    solar.battery_threshold_pct
                );
            }

            if solar.battery_wake_hysteresis_pct > 50 {
                anyhow::bail!(
                    "power.solar.battery_wake_hysteresis_pct ({}) must be between 0 and 50",
                    solar.battery_wake_hysteresis_pct
                );
            }

            if solar.battery_threshold_pct as u16 + solar.battery_wake_hysteresis_pct as u16 > 100 {
                anyhow::bail!(
                    "power.solar battery threshold {}% plus wake hysteresis {}% must stay at or below 100%",
                    solar.battery_threshold_pct,
                    solar.battery_wake_hysteresis_pct
                );
            }

            if solar.provider_max_sample_age_ms > 300_000 {
                anyhow::bail!(
                    "power.solar.provider_max_sample_age_ms ({}) must be 0-300000 ms",
                    solar.provider_max_sample_age_ms
                );
            }

            if solar.provider_failure_hysteresis_samples == 0
                || solar.provider_failure_hysteresis_samples > 10
            {
                anyhow::bail!(
                    "power.solar.provider_failure_hysteresis_samples ({}) must be between 1 and 10",
                    solar.provider_failure_hysteresis_samples
                );
            }

            if solar.hybrid_import_deadband_watts > 5_000 {
                anyhow::bail!(
                    "power.solar.hybrid_import_deadband_watts ({}) must be between 0 and 5000 W",
                    solar.hybrid_import_deadband_watts
                );
            }

            if provider.is_empty() {
                anyhow::bail!("power.solar.inverter_brand cannot be empty");
            }

            if !supported_solar_providers().contains(&provider) {
                anyhow::bail!(
                    "power.solar provider '{}' is not supported; use manual, victron, bridge, ecoflow, enphase, solaredge, or tesla",
                    provider
                );
            }

            if solar.enabled && !support.live_backend {
                let reason = support
                    .stage_reason
                    .as_deref()
                    .unwrap_or("This provider is staged only.");
                anyhow::bail!(
                    "power.solar provider '{}' cannot be enabled for active enforcement yet. {}",
                    provider,
                    reason
                );
            }

            if provider != "manual" && solar.api_endpoint.trim().is_empty() {
                anyhow::bail!(
                    "power.solar.api_endpoint is required for non-manual solar providers"
                );
            }

            if provider == "ecoflow"
                && !(solar.api_endpoint.starts_with("http://")
                    || solar.api_endpoint.starts_with("https://")
                    || solar.api_endpoint.starts_with("mqtt://")
                    || solar.api_endpoint.starts_with("mqtts://")
                    || solar.api_endpoint.starts_with("ws://")
                    || solar.api_endpoint.starts_with("wss://"))
            {
                anyhow::bail!(
                    "power.solar provider 'ecoflow' requires an HTTP(S) or MQTT/WS endpoint that serves one of the supported normalized EcoFlow bridge payload shapes; direct EcoFlow auth/protocol coverage is intentionally out of scope"
                );
            }
        }
        if self.donation.enabled
            && (self.donation.pool_url.trim().is_empty() || self.donation.worker.trim().is_empty())
        {
            anyhow::bail!("donation.enabled requires both donation.pool_url and donation.worker");
        }
        if self.donation.enabled {
            validate_v1_pool_url(&self.donation.pool_url)
                .map_err(|e| anyhow::anyhow!("donation.pool_url is invalid: {}", e))?;
        }
        if self.donation.enabled
            && self.donation.fallback_enabled
            && (self.donation.fallback_pool_url.trim().is_empty()
                || self.donation.fallback_worker.trim().is_empty())
        {
            anyhow::bail!(
                "donation.fallback_enabled requires both donation.fallback_pool_url and donation.fallback_worker"
            );
        }
        if self.donation.enabled && self.donation.fallback_enabled {
            validate_v1_pool_url(&self.donation.fallback_pool_url)
                .map_err(|e| anyhow::anyhow!("donation.fallback_pool_url is invalid: {}", e))?;
        }
        // Frequency sanity bounds (all known Bitmain ASICs operate between 100-1000 MHz)
        if self.mining.frequency_mhz > 0
            && (self.mining.frequency_mhz < 50 || self.mining.frequency_mhz > 1200)
        {
            anyhow::bail!(
                "mining.frequency_mhz ({}) is outside safe range (50-1200 MHz)",
                self.mining.frequency_mhz
            );
        }
        // Voltage sanity bounds (all known hash boards operate between 5000-20000 mV)
        if self.mining.voltage_mv > 0
            && (self.mining.voltage_mv < 5000 || self.mining.voltage_mv > 20000)
        {
            anyhow::bail!(
                "mining.voltage_mv ({}) is outside safe range (5000-20000 mV)",
                self.mining.voltage_mv
            );
        }
        // AM1/S9 PIC16F1704 boards are capped to the 9.40 V chip-rail safety
        // boundary at the HAL write path too. Validate the S9 config loudly so
        // a typo such as 15000 mV is not silently lowered at runtime.
        if self.mining.voltage_mv > 0
            && am1_s9
            && self.mining.voltage_mv > AM1_S9_MAX_CHIP_RAIL_MV
        {
            anyhow::bail!(
                "mining.voltage_mv ({}) exceeds am1-s9 PIC16 chip-rail ceiling {} mV. \
                 S9/BM1387 voltage is commanded through a PIC DAC whose safe maximum is \
                 9.40 V; reduce voltage_mv to <= {} or leave it at 0 for profile auto-detect.",
                self.mining.voltage_mv,
                AM1_S9_MAX_CHIP_RAIL_MV,
                AM1_S9_MAX_CHIP_RAIL_MV
            );
        }
        // HLA-10: the degraded-hashrate alert floor must be a finite, non-negative
        // GH/s value (0 = disabled). A NaN/negative floor would make the
        // sustained-below comparison nonsensical.
        if !self.mining.degraded_hashrate_alert_floor_ghs.is_finite()
            || self.mining.degraded_hashrate_alert_floor_ghs < 0.0
        {
            anyhow::bail!(
                "mining.degraded_hashrate_alert_floor_ghs ({}) must be a finite, non-negative GH/s value (0 = disabled)",
                self.mining.degraded_hashrate_alert_floor_ghs
            );
        }
        // HLA-10 %-form: 0 = disabled, otherwise a percent in (0, 100].
        if !self.mining.degraded_hashrate_alert_pct.is_finite()
            || self.mining.degraded_hashrate_alert_pct < 0.0
            || self.mining.degraded_hashrate_alert_pct > 100.0
        {
            anyhow::bail!(
                "mining.degraded_hashrate_alert_pct ({}) must be a finite value in 0-100 (0 = disabled)",
                self.mining.degraded_hashrate_alert_pct
            );
        }
        // Phase 4C / EE Finding 5 #4 (2026-05-15): am2-class boards (Zynq am2
        // S19 Pro / S19j Pro on BHB42xxx hashboards via APW121215a or
        // Loki-modded APW3 + dsPIC chip-rail regulators) have a hard ceiling
        // at 14_500 mV chip-rail. Above that:
        //   - APW121215a's voltage envelope (15.2 V rail → dsPIC steps down to
        //     ~13.7 V chip-rail) does not safely tolerate >14.5 V chip-rail
        //     for steady-state operation
        //   - The dsPIC fw=0x89 SetVoltage path silently saturates at the
        //     silicon-profile max but the rail can spike during the transient
        //   - The .74 hb2 EEPROM corruption incident on 2026-04-29 was
        //     downstream of an out-of-envelope voltage write
        //
        // This clamp is platform-aware: it fires when /etc/dcentos/board_family
        // identifies "am2" (live miner) OR the active config indicates am2 via
        // mining.am2_pll_ramp / mining.am2_no_nonce_timeout_s defaults being
        // overridden. On non-am2 platforms (S9 am1 at 9.1 V chip-rail, am3-aml
        // / am3-bb / cv1835 at ~13.7 V via different topologies) the existing
        // 5000-20000 mV envelope above still applies.
        if am2 && self.mining.voltage_mv > 14_500 {
            anyhow::bail!(
                "mining.voltage_mv ({}) exceeds am2 chip-rail ceiling 14500 mV. \
                 BHB42xxx hashboards via APW121215a/dsPIC regulators are not \
                 specified above 14.5 V chip-rail and exceeding it risks dsPIC \
                 corruption and EEPROM damage (see .74 hb2 incident 2026-04-29). \
                 Reduce voltage_mv to <= 14500. Note: voltage_mv is the per-CHAIN \
                 chip rail the dsPIC regulates to — NOT the PSU rail (which is \
                 set via [psu].voltage_mv at ~15.2 V upstream).",
                self.mining.voltage_mv
            );
        }
        //  (2026-05-22) — CE §5 hardening: clamp `am2_post_eeprom_dspic_grace_ms`
        // at config-load time. The value is used directly in
        // `std::thread::sleep(Duration::from_millis(dspic_boot_grace_ms))` on
        // the hybrid-mining run thread; a typo like `2000000` (= 2000 s) would
        // stall the daemon for half an hour. Upper bound 10_000 ms is the
        // CE-recommended DoS-prevention ceiling — bosminer's implicit minimum
        // on the same hardware is ~48 s (incidental, not protocol-required),
        // and 10 s is a conservative-but-non-blocking ceiling well above the
        // 2 s default and the 4× BraiinsOS `RESET_DELAY` (500 ms × 4 = 2 s)
        // floor cited in the field doc-comment. Value `0` is permitted —
        // disables the grace sleep entirely (legacy timing).
        if self.mining.am2_post_eeprom_dspic_grace_ms > 10_000 {
            anyhow::bail!(
                "mining.am2_post_eeprom_dspic_grace_ms ({}) exceeds the 10_000 ms \
                 (10 s) safety ceiling — values above this stall the hybrid-mining \
                 run thread for an unbounded window and are almost always a typo. \
                 The default is 2000 ms (4× BraiinsOS RESET_DELAY); set to 0 to disable \
                 the grace sleep entirely. See CE review \
                  §5.",
                self.mining.am2_post_eeprom_dspic_grace_ms
            );
        }
        // prod-readiness hunt #2: the two sibling am2 cold-boot timing fields feed
        // verbatim blocking sleeps on the hybrid-mining RUN thread, same footgun
        // class as the grace field above but never bounded. A typo (e.g.
        // am2_post_enable_settle_ms = 4000000 for 4000) stalls bring-up for ~67 min;
        // am2_post_enable_settle_ms runs in Phase 3c AFTER PWR_CONTROL + dsPIC
        // ENABLE, so the stall leaves the boards energized at 13.7 V with the
        // per-work nonce-timeout guard not yet armed. am2_reset_hold_ms holds all
        // four chain RESET lines LOW. Both default to 4000; 0 stays permitted.
        // W1 RE (2026-06-13, strace-backed): the bosminer cold-boot trace holds
        // HB_RESET (gpio897/899) LOW *continuously for ~92 s* before the wake pulse
        // (re018-cold-strace 17:28:50.444 -> 17:30:22.772, zero intervening HIGH
        // writes) — an UNTESTED matrix cell vs DCENT's 4 s default / 10 s ceiling
        // and a candidate class-B reset/settle lever (W1_DEEP_RE_FINDINGS.md #1).
        // Holding RESET LOW = chips held OFF (cut-hash, home-safe), so the long
        // hold is NOT a power/thermal risk; the 10 s ceiling is pure typo-guard.
        // Allow the bosminer-faithful long hold ONLY when the operator explicitly
        // opts in via DCENT_AM2_HB_RESET_LONG_HOLD=1 (so a bare 92000 typo still
        // fails closed). Ceiling 120_000 ms covers the observed ~92 s.
        let am2_reset_hold_long = dcentrald_common::lab_env::var("DCENT_AM2_HB_RESET_LONG_HOLD")
            .map(|v| {
                matches!(
                    v.trim(),
                    "1" | "true" | "TRUE" | "yes" | "YES" | "on" | "ON"
                )
            })
            .unwrap_or(false);
        let am2_reset_hold_ceiling_ms: u64 = if am2_reset_hold_long { 120_000 } else { 10_000 };
        if self.mining.am2_reset_hold_ms > am2_reset_hold_ceiling_ms {
            anyhow::bail!(
                "mining.am2_reset_hold_ms ({}) exceeds the {} ms safety ceiling — it \
                 holds all four chain RESET lines LOW for that long on the cold-boot \
                 run thread and is almost always a typo. Default 4000; 0 disables the \
                 extended hold. For the bosminer-faithful ~92 s cold-reset hold (W1 RE \
                 2026-06-13), set DCENT_AM2_HB_RESET_LONG_HOLD=1 to raise the ceiling \
                 to 120_000 ms.",
                self.mining.am2_reset_hold_ms,
                am2_reset_hold_ceiling_ms
            );
        }
        if self.mining.am2_post_enable_settle_ms > 10_000 {
            anyhow::bail!(
                "mining.am2_post_enable_settle_ms ({}) exceeds the 10_000 ms (10 s) \
                 safety ceiling — values above this stall the run thread AFTER the \
                 chip rail is energized (Phase 3c), leaving boards at 13.7 V with no \
                 nonce-timeout feedback for the stall window. Default 4000; 0 to disable.",
                self.mining.am2_post_enable_settle_ms
            );
        }
        // prod-readiness hunt #6: thermal.pid_interval_s sets the thermal PID loop
        // cadence and is fed to tokio::time::interval(Duration::from_secs_f32(..))
        // (daemon.rs). The only runtime guard is `.max(0.5)` which floors negatives
        // and NaN but does NOT bound the upper end: a TOML value that casts to
        // f32::INFINITY (e.g. 1e40) makes Duration::from_secs_f32 PANIC -> on a
        // panic=abort build that aborts the daemon + thermal supervisor with boards
        // powered; a merely-huge finite value (86400) silently defeats thermal
        // cadence. Same fail-closed class as the watchdog/grace gates. Reject
        // non-finite / <=0 / >60 s; all shipped configs use 2.0 or the 5.0 default.
        if !self.thermal.pid_interval_s.is_finite()
            || self.thermal.pid_interval_s <= 0.0
            || self.thermal.pid_interval_s > 60.0
        {
            anyhow::bail!(
                "thermal.pid_interval_s ({}) must be finite and in (0, 60] s — a \
                 non-finite/overflowing value panics the thermal PID loop \
                 (Duration::from_secs_f32) which on a panic=abort build aborts the \
                 daemon with boards powered, and a too-large value defeats thermal \
                 reaction time. Default is 5.0 (the BM1387 time constant is ~2-4 s).",
                self.thermal.pid_interval_s
            );
        }
        // prod-readiness hunt #9: mode.active is a free-form String coerced to
        // Standard by every consumer's `_ =>` arm, so a typo ("hacking", "HACKER",
        // trailing space) silently discards operator intent on the field that gates
        // the quiet/home thermal posture. normalize_legacy_fields() already ran
        // (heater->home), so validate against the known set here, fail-loud like the
        // routing_mode/transport gates. Tolerate the "mining" alias (autotuner
        // synonym for standard) so an existing flashed unit carrying it isn't
        // over-rejected.
        {
            let m = self.mode.active.trim().to_ascii_lowercase();
            if !matches!(m.as_str(), "home" | "standard" | "hacker" | "mining") {
                anyhow::bail!(
                    "mode.active ('{}') is not a known mode — expected one of \
                     home | standard | hacker (alias: mining). An unknown value is \
                     silently coerced to Standard, discarding operator intent on the \
                     field that gates the quiet/home thermal posture.",
                    self.mode.active
                );
            }
        }
        // Watchdog cadence sanity gate (fail-closed). `watchdog.kick_interval_s`
        // is fed verbatim into `tokio::time::interval(Duration::from_secs(...))`
        // on the hardware-watchdog kicker task (daemon.rs). `tokio::time::interval`
        // PANICS when the period is zero — and on a `panic = "abort"` build that
        // takes the whole daemon down right after the HW watchdog has been armed,
        // so the SoC then auto-reboots once `timeout_s` elapses (no kicks ever
        // sent). Reject `kick_interval_s == 0` so the typo fails closed at load
        // instead of crashing a daemon that just armed the watchdog. Only gated
        // when the watchdog is enabled (the default); a disabled watchdog never
        // builds the kicker. All shipped configs use kick_interval_s = 5.
        if self.watchdog.enabled {
            if self.watchdog.kick_interval_s == 0 {
                anyhow::bail!(
                    "watchdog.kick_interval_s must be > 0 when watchdog.enabled is true — \
                     a zero kick interval panics the watchdog kicker task at startup \
                     (tokio::time::interval rejects a zero period), which on a \
                     panic=abort build aborts the daemon right after the hardware \
                     watchdog is armed, leaving the SoC to auto-reboot. Default is 5."
                );
            }
            // The kicker must fire strictly before the hardware timeout, or a
            // perfectly healthy daemon never kicks in time and the SoC reboots
            // anyway. Require a margin: kick_interval_s < timeout_s. Shipped
            // configs are kick=5 / timeout=30.
            if self.watchdog.kick_interval_s >= self.watchdog.timeout_s {
                anyhow::bail!(
                    "watchdog.kick_interval_s ({}) must be less than watchdog.timeout_s ({}) — \
                     a kick interval at or above the hardware timeout means even a healthy \
                     daemon cannot kick before the watchdog fires, so the SoC reboots on a \
                     working unit. Default is kick=5 / timeout=30.",
                    self.watchdog.kick_interval_s,
                    self.watchdog.timeout_s
                );
            }
        }
        Ok(())
    }

    /// Phase 4C / EE Finding 5 #4: detect whether this build is running on
    /// an am2-class board (Zynq am2 S19 Pro / S19j Pro). The voltage clamp
    /// at `validate()` uses this to refuse out-of-envelope chip-rail
    /// targets that would otherwise reach the dsPIC SetVoltage path.
    ///
    /// Detection rules, in order:
    ///   1. `/etc/dcentos/board_family` reads "am2" — authoritative on a
    ///      Buildroot-baked image. Stamped by `am2-s19jpro` post-build.sh.
    ///   2. `/etc/dcentos/platform` starts with "zynq-bm3-am2" — secondary
    ///      authority same source.
    ///
    /// When neither file exists (Windows dev host, unit tests without a
    /// fixture, runtime-only `/tmp` deploy on top of BraiinsOS before the
    /// am2-s19jpro overlay is flashed), this returns `false` so the broader
    /// 5000-20000 mV envelope is the only gate. The runtime-only XIL path
    /// is still safe because the operator-supplied config sets
    /// voltage_mv=13700 and the hybrid path's dsPIC service will refuse a
    /// SetVoltage above the silicon-profile max regardless.
    ///
    /// A second unconditional rail-program boundary cap also exists in
    /// `dcentrald-asic/src/dspic/mod.rs` via
    /// `clamp_dspic_voltage_to_hard_cap()` (`DSPIC_VOLTAGE_HARD_CAP_MV =
    /// 14_500`), including runtime `/tmp` deploys. This config check is the
    /// earlier fail-loud layer, not the only safety boundary.
    ///
    /// For unit tests, override via the `DCENT_FORCE_AM2_VOLTAGE_CLAMP=1`
    /// environment variable.
    fn is_am2_platform() -> bool {
        if dcentrald_common::lab_env::var("DCENT_FORCE_AM2_VOLTAGE_CLAMP").as_deref() == Ok("1") {
            return true;
        }
        if let Ok(family) = std::fs::read_to_string("/etc/dcentos/board_family") {
            if family.trim().eq_ignore_ascii_case("am2") {
                return true;
            }
        }
        if let Ok(platform) = std::fs::read_to_string("/etc/dcentos/platform") {
            if platform.trim().starts_with("zynq-bm3-am2") {
                return true;
            }
        }
        false
    }

    /// Detect the AM1/S9 image so config validation can reject impossible
    /// PIC16/BM1387 chip-rail targets before the HAL clamps them at write time.
    ///
    /// For unit tests, override via `DCENT_FORCE_AM1_S9_VOLTAGE_CLAMP=1`.
    fn is_am1_s9_platform() -> bool {
        if dcentrald_common::lab_env::var("DCENT_FORCE_AM1_S9_VOLTAGE_CLAMP").as_deref() == Ok("1") {
            return true;
        }
        if let Ok(target) = std::fs::read_to_string("/etc/dcentos/board_target") {
            if target.trim().eq_ignore_ascii_case("am1-s9") {
                return true;
            }
        }
        if let Ok(platform) = std::fs::read_to_string("/etc/dcentos/platform") {
            let platform = platform.trim().to_ascii_lowercase();
            if platform == "am1-s9" || platform.contains("bm1-s9") {
                return true;
            }
        }
        false
    }

    /// Check if a configuration file exists at the given path.
    pub fn exists(path: &str) -> bool {
        Path::new(path).exists()
    }
}

fn validate_pool_endpoint_urls(
    label: &str,
    url: &str,
    sv2_url: Option<&str>,
    protocol: Option<&str>,
) -> Result<()> {
    let has_url = !url.trim().is_empty();
    let sv2_url = sv2_url.filter(|value| !value.trim().is_empty());

    if has_url {
        if endpoint_uses_sv2_primary(protocol, sv2_url) {
            validate_sv2_pool_url(url)
                .map_err(|e| anyhow::anyhow!("{}.url is invalid: {}", label, e))?;
        } else {
            validate_v1_pool_url(url)
                .map_err(|e| anyhow::anyhow!("{}.url is invalid: {}", label, e))?;
        }
    }

    if let Some(sv2_url) = sv2_url {
        validate_sv2_pool_url(sv2_url)
            .map_err(|e| anyhow::anyhow!("{}.sv2_url is invalid: {}", label, e))?;
    }

    Ok(())
}

fn endpoint_uses_sv2_primary(protocol: Option<&str>, sv2_url: Option<&str>) -> bool {
    let protocol = protocol
        .map(|value| value.trim().to_ascii_lowercase())
        .unwrap_or_default();
    matches!(protocol.as_str(), "sv2" | "v2") && sv2_url.is_none()
}

// ---------------------------------------------------------------------------
// Platform identity (tmp-trial / overlay declaration)
// ---------------------------------------------------------------------------

/// Typed `[platform]` section: identity strings only.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PlatformIdentityConfig {
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub board_target: Option<String>,
}

impl PlatformIdentityConfig {
    pub fn board_target(&self) -> Option<&str> {
        self.board_target
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
    }
    pub fn target(&self) -> Option<&str> {
        self.target
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
    }
}

// ---------------------------------------------------------------------------
// Telemetry consent (T3 qualification receipts, W9-D3)
// ---------------------------------------------------------------------------

/// Typed `[telemetry]` section — the persisted home of the qualification
/// receipts CONSENT statement.
///
/// SHAPE LAW LIVES IN THE ENGINE: `dcentrald-api`'s
/// `routes::telemetry_receipts::TelemetryConsent::parse` (strict parse of
/// `[telemetry.qualification]`: unknown key/class/tier refuses the whole
/// subsystem) is the one law, and the REST admission surface
/// (`rest::validate_telemetry_table`) enforces it BEFORE a section is ever
/// persisted. This typed section exists so a persisted `[telemetry]` PARSES
/// under this file's `deny_unknown_fields` law (an unknown section or key
/// still fails the strict load → management-only park, the documented
/// fail-closed posture). It deliberately does NOT re-validate class names
/// or the tier range: the daemon crate cannot call the engine parser
/// (dependency cycle: `dcentrald` depends on `dcentrald-api`), and a second
/// drifting copy of the law would be worse than none. A hand-edited bad
/// VALUE (e.g. `health_tier = 9`) parses here typed, and the ENGINE's
/// live-table strict parse refuses it → subsystem inert + surfaced error.
///
/// Defaults are ALL OFF (serde defaults; no opt-out by omission anywhere).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TelemetryConfig {
    /// Two-step consent table. Always serialized (a present-but-empty
    /// `[telemetry]` is refused at the REST admission surface; the engine
    /// treats an absent section as "no statement", defaults OFF).
    #[serde(default)]
    pub qualification: TelemetryQualificationConfig,
}

/// `[telemetry.qualification]` — step 1 (collect) + step 2 (transmit).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TelemetryQualificationConfig {
    /// Step 1, collect-consent: sealed LOCAL receipts only.
    #[serde(default)]
    pub enabled: bool,
    /// Enableable classes (`boot_witness`, `update_transition`,
    /// `mining_health`, `fault`; `tuning_convergence` is reserved — the
    /// engine's `ENABLEABLE_CLASSES` is the law).
    #[serde(default)]
    pub classes: Vec<String>,
    /// Health detail tier 0|1|2 (engine range law).
    #[serde(default)]
    pub health_tier: u8,
    /// Step 2, transmit-consent: exposes the read-only receipts route to
    /// an enrolled controller. A separate flag, never a sub-toggle.
    #[serde(default)]
    pub transmit: TelemetryTransmitConfig,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TelemetryTransmitConfig {
    #[serde(default)]
    pub enabled: bool,
}

/// `[datum]` — the DATUM primary-pool section (Z4 DATUM D4 daemon wiring,
/// 2026-11-08).
///
/// The five `pool_*`/`fallback_stint_secs` fields mirror
/// `dcentrald_stratum::datum::config::DatumConfig` field-for-field. The daemon
/// re-declares the TOML shape in EVERY build (the stratum type exists only
/// behind its opt-in `datum` cargo feature) so a present section is either
/// parsed and retained for transport diagnostics, or refused at startup.
/// Production DATUM mining requires a validated template source and payout
/// script. A feature-enabled build preserves the pinned transport contract
/// while that production path is unavailable.
///
/// # Laws
///
/// - **Additive-only**: `DcentraldConfig` gains just this optional
///   section; absent or key-empty = inert (no datum path anywhere).
/// - **Fail-closed completeness**: a partially configured section is
///   refused at startup by the SAME `validate_datum_contract` gate the
///   router runs (quota+datum refuses; `protocol='sv2'/'v2'` conflict
///   refuses; ≥1 ordinary Stratum V1 backup required — the fallback
///   ladder is part of the DATUM safety contract; both pinned identity
///   keys must parse as 32-byte hex). The daemon refuses to START with
///   an invalid datum contract, with the gate's exact refusal text.
/// - **Feature cut** (mirrors `dcentrald_stratum::types::refuse_datum_protocol`'s
///   message law): a present section in a build without the daemon's
///   `datum` feature refuses to start — "not compiled into this build:
///   enable the `datum` cargo feature".
/// - **Payout seam**: `pool_address` is the operator's mainnet payout
///   address for the DATUM coinbase remainder output
///   (`dcentrald-stratum` `datum::mining::DatumMiningConfig::miner_payout_script`
///   — "the daemon wiring lane owns the operator's real payout script").
///   The client keeps its SIM `OP_TRUE` placeholder until the D5 node-config
///   wiring exposes the mining-config seam through the router; this field
///   is validated-and-held now so the operator surface does not churn
///   later. Wallet-shaped: mask it in logs (`dcentrald-common/wallet_mask`),
///   never print it raw.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct DatumSectionConfig {
    /// DATUM pool hostname or IP (e.g. `datum-beta1.mine.ocean.xyz`, the
    /// pinned OCEAN beta reference — documentation anchor only, never a
    /// default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_host: Option<String>,
    /// DATUM pool TCP port (e.g. `28915`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_port: Option<u16>,
    /// Pool STATIC Ed25519 public key, 32 bytes hex — verifies the cmd-2
    /// handshake signature (the pinned-identity trust anchor; DATUM has
    /// no certificates). OCEAN's real key is staged by the D5 operator
    /// ceremony, not shipped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_static_sign_pk: Option<String>,
    /// Pool STATIC X25519 public key, 32 bytes hex — the hello is sealed
    /// to this key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_static_box_pk: Option<String>,
    /// Override for the datum→V1 fallback stint window (seconds).
    /// `None` reuses `[pool].primary_return_stability_secs` (the 15-min
    /// anti-flap default; 0 = immediate retry — same semantics as the V1
    /// knob).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_stint_secs: Option<u64>,
    /// The operator's mainnet payout address for the DATUM coinbase
    /// remainder output — the `miner_payout_script` seam. Held for the
    /// D5 node-config wiring (the router does not expose the mining-config
    /// seam yet; the client runs its SIM `OP_TRUE` default until then).
    /// Wallet-shaped: mask in logs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_address: Option<String>,
}

impl DatumSectionConfig {
    /// True when ANY field carries a value — the daemon-side "a [datum]
    /// section is present" test (mirrors the stratum `DatumConfig::
    /// is_configured` law, plus this lane's `pool_address`). An absent or
    /// key-empty section is inert: no datum path, no startup gate.
    #[must_use]
    pub fn is_present(&self) -> bool {
        string_field_is_set(&self.pool_host)
            || self.pool_port.is_some()
            || string_field_is_set(&self.pool_static_sign_pk)
            || string_field_is_set(&self.pool_static_box_pk)
            || self.fallback_stint_secs.is_some()
            || string_field_is_set(&self.pool_address)
    }

    /// True when the payout-address seam is populated (trimmed non-empty).
    fn pool_address_is_set(&self) -> bool {
        string_field_is_set(&self.pool_address)
    }

    /// Translate to the stratum crate's `[datum]` shape (the five shared
    /// fields — `pool_address` stays daemon-held, see the struct docs).
    /// Only exists in datum-feature builds; the startup gate has already
    /// validated the translated section by the time this is handed to
    /// `StratumRouter::with_datum_config`.
    #[cfg(feature = "datum")]
    fn stratum_datum_config(&self) -> dcentrald_stratum::datum::config::DatumConfig {
        dcentrald_stratum::datum::config::DatumConfig {
            pool_host: self.pool_host.clone(),
            pool_port: self.pool_port,
            pool_static_sign_pk: self.pool_static_sign_pk.clone(),
            pool_static_box_pk: self.pool_static_box_pk.clone(),
            fallback_stint_secs: self.fallback_stint_secs,
        }
    }
}

/// A set-of-strings string field: `Some` AND trimmed non-empty (an empty
/// or whitespace-only value counts as unset — the inert law).
fn string_field_is_set(value: &Option<String>) -> bool {
    value
        .as_deref()
        .map(str::trim)
        .is_some_and(|trimmed| !trimmed.is_empty())
}

// ---------------------------------------------------------------------------
// General settings
// ---------------------------------------------------------------------------

/// Current persisted configuration schema version (P0-4 / RG-21).
pub const CURRENT_CONFIG_SCHEMA_VERSION: u32 = 2;

fn default_config_schema_version() -> u32 {
    CURRENT_CONFIG_SCHEMA_VERSION
}

fn is_default_config_schema_version(version: &u32) -> bool {
    *version == CURRENT_CONFIG_SCHEMA_VERSION
}

/// Normalize D11 display titles (`Heating`/`Standard`/`Advanced`) and legacy
/// mode aliases (`heater`/`space heater`/`mining`) to canonical backend mode
/// IDs (`home`/`standard`/`hacker`).
pub fn normalize_mode_alias(raw: &str) -> &str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "heating" | "heater" | "space heater" | "space_heater" | "home" => "home",
        "standard" | "mining" => "standard",
        "advanced" | "hacker" => "hacker",
        _ => raw,
    }
}

/// Result of a pre-flip dry-run configuration migration check (no disk writes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigMigrationDryRunReport {
    pub from_version: u32,
    pub to_version: u32,
    pub aliases_migrated: Vec<String>,
    pub notices: Vec<String>,
    pub normalized_mode: String,
    pub valid: bool,
    pub error: Option<String>,
}

/// Pre-flip dry-run migration validator (P0-4): exercises D11 alias migration
/// (`Heating`/`Standard`/`Advanced`), legacy `[heater]` folding, and strict
/// `DcentraldConfig` schema/invariant validation purely in memory without
/// mutating `/data/dcentrald.toml` or writing any snapshot to disk.
pub fn dry_run_migrate_config(
    raw_toml: &str,
    identity: &Path,
) -> Result<ConfigMigrationDryRunReport> {
    let mut table: toml::Table =
        toml::from_str(raw_toml).context("dry-run config migration: invalid TOML syntax")?;

    let from_version = table
        .get("general")
        .and_then(toml::Value::as_table)
        .and_then(|g| {
            g.get("config_schema_version")
                .or_else(|| g.get("schema_version"))
                .and_then(toml::Value::as_integer)
        })
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(1);

    let mut aliases_migrated = Vec::new();
    let mut notices = Vec::new();

    if let Some(mode_table) = table.get_mut("mode").and_then(toml::Value::as_table_mut) {
        if let Some(raw_active) = mode_table
            .get("active")
            .and_then(toml::Value::as_str)
            .map(str::to_string)
        {
            let canonical = normalize_mode_alias(&raw_active).to_string();
            if canonical != raw_active {
                aliases_migrated.push(format!("mode.active: {} -> {}", raw_active, canonical));
                mode_table.insert("active".to_string(), toml::Value::String(canonical));
            }
        }
    }

    if let Some(sv2) = table.get_mut("sv2").and_then(toml::Value::as_table_mut) {
        if sv2.get("experimental_ack").and_then(toml::Value::as_bool) == Some(false) {
            sv2.remove("experimental_ack");
            notices.push("omitted_false_sv2_experimental_ack".to_string());
        }
    }

    let general = table
        .entry("general".to_string())
        .or_insert_with(|| toml::Value::Table(toml::Table::new()));
    if let Some(general_table) = general.as_table_mut() {
        general_table.insert(
            "config_schema_version".to_string(),
            toml::Value::Integer(i64::from(CURRENT_CONFIG_SCHEMA_VERSION)),
        );
    }

    let rendered = toml::to_string_pretty(&table)
        .context("dry-run config migration: failed to serialize migrated table")?;

    match DcentraldConfig::parse_loaded("<dry-run>", &rendered, identity) {
        Ok(cfg) => Ok(ConfigMigrationDryRunReport {
            from_version,
            to_version: CURRENT_CONFIG_SCHEMA_VERSION,
            aliases_migrated,
            notices,
            normalized_mode: cfg.mode.active,
            valid: true,
            error: None,
        }),
        Err(err) => Ok(ConfigMigrationDryRunReport {
            from_version,
            to_version: CURRENT_CONFIG_SCHEMA_VERSION,
            aliases_migrated,
            notices,
            normalized_mode: String::new(),
            valid: false,
            error: Some(err.to_string()),
        }),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeneralConfig {
    /// Miner hostname for network identification.
    #[serde(default = "default_hostname")]
    pub hostname: String,

    /// Log level: trace, debug, info, warn, error.
    #[serde(default = "default_log_level")]
    pub log_level: String,

    /// Config-schema version marker (SW-13). The REST read-modify-write path
    /// (`rest::migrate_config_schema`) stamps `[general].schema_version` into
    /// `/data/dcentrald.toml` for drift detection / future migrations. Because
    /// every struct in this file is `deny_unknown_fields`, the STRICT loader
    /// (`DcentraldConfig::load`) reads the SAME file and must tolerate the
    /// marker — without this field a stamped config would be rejected and the
    /// daemon would silently fall back to management-only (mining disabled),
    /// discarding the operator's config. `default` accepts an un-stamped
    /// (pre-SW-13) config; `skip_serializing` keeps the daemon's own struct
    /// writes from emitting a possibly-stale value (the REST path owns the marker).
    #[serde(default, skip_serializing)]
    pub schema_version: Option<i64>,

    /// Explicit unsigned schema version (`#7 P0-4`) used by the pre-flip
    /// dry-run migration validator while remaining backward compatible with
    /// pre-0.11 Drop-1 configs (`RG-21`).
    #[serde(
        default = "default_config_schema_version",
        skip_serializing_if = "is_default_config_schema_version"
    )]
    pub config_schema_version: u32,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            hostname: default_hostname(),
            log_level: default_log_level(),
            schema_version: None,
            config_schema_version: CURRENT_CONFIG_SCHEMA_VERSION,
        }
    }
}

fn default_hostname() -> String {
    // Single source with `/etc/hostname`: an unset TOML hostname must not
    // invent a second identity (`dcentos-miner` vs `dcentos`). Operator-set
    // `[general].hostname` still wins because serde fills this default only
    // when the key is absent.
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "dcentos-miner".to_string())
}

fn default_log_level() -> String {
    "info".to_string()
}

// ---------------------------------------------------------------------------
// Logging configuration (W1.4 — wallet-mask + log-tail sanitization)
// ---------------------------------------------------------------------------

/// Wallet-address masking + log-tail sanitization controls.
///
/// Per-call `mask_wallet()` substitutions on `worker=` / `username=` /
/// `wallet=` fields are performed unconditionally at log-emission time
/// inside the Stratum V1 + V2 clients. They cannot be disabled — see the
/// hard rule in `dcentrald-common/src/wallet_mask.rs` (TRACE-level can
/// still inspect raw wires when `RUST_LOG=trace` is set).
///
/// `mask_logs` controls the *passthrough* sanitizer applied to the
/// `/api/debug/log` REST endpoint. With `mask_logs = true` (the default),
/// every line returned to the dashboard is scanned with
/// `mask_in_string()` and any wallet-shaped substring (e.g. left-over from
/// a third-party library log line that didn't go through our masked
/// fields) is replaced before serialization.
///
/// Operators with structured-log collectors (Loki, Splunk, Promtail) that
/// need raw addresses can set `mask_logs = false` — but the per-call
/// substitutions above still apply, so accepting full addresses requires
/// `RUST_LOG=trace` plus the correct collector pipeline.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingConfig {
    /// W1.4: mask wallet-shaped substrings in the log-tail passthrough.
    /// Default `true`. Setting this to `false` disables the passthrough
    /// sanitizer ONLY — per-call masking inside the Stratum clients is
    /// still active.
    #[serde(default = "default_mask_logs")]
    pub mask_logs: bool,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            mask_logs: default_mask_logs(),
        }
    }
}

fn default_mask_logs() -> bool {
    // W1.4 HARD RULE: default MUST be true. Privacy is the default;
    // operators must opt OUT explicitly (with full understanding that the
    // log-tail will then leak wallet addresses to the dashboard / API).
    true
}

// ---------------------------------------------------------------------------
// Pool configuration
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolConfig {
    /// Bounded V1 response/work admission policy and opt-in capacity hints.
    #[serde(default)]
    pub v1_policy: dcentrald_stratum::types::V1Policy,
    /// Primary pool URL (e.g., "stratum+tcp://pool.example.com:3333").
    #[serde(default)]
    pub url: String,

    /// Worker name sent to pool.
    #[serde(default = "default_worker")]
    pub worker: String,

    /// Pool password (usually "x").
    #[serde(default = "default_pool_password")]
    pub password: String,

    /// SV2 endpoint URL (e.g., "stratum2+tcp://v2.braiins.com:3336").
    /// When set with protocol="auto", the router will prefer SV2.
    #[serde(default)]
    pub sv2_url: Option<String>,

    /// Protocol selection: "sv1"/"v1" (default), "sv2"/"v2", or "auto".
    /// When absent, defaults to V1 for backward compatibility.
    #[serde(default)]
    pub protocol: Option<String>,

    /// Explicit SV2 mining-job layout for this pool. Existing configurations
    /// retain `legacy_braiins`; select `sri_min_ntime` for modern SRI peers.
    #[serde(default)]
    pub sv2_mining_dialect: Sv2MiningDialect,

    /// User-pool routing mode: "failover" (default) or "weighted_split".
    #[serde(default = "default_pool_routing_mode")]
    pub routing_mode: String,

    /// Weighted split cycle duration in seconds.
    #[serde(default = "default_pool_split_cycle_duration_s")]
    pub split_cycle_duration_s: u64,

    /// Primary route split weight in basis points when weighted_split is active.
    #[serde(default)]
    pub split_bps: Option<u16>,

    /// Quota weight of the PRIMARY pool in quota-weighted pool-group
    /// routing (`routing_mode = "quota"`, H-04 2026-11-04): the scheduler
    /// targets relative ACCEPTED-SHARE counts under DCENT's policy. It does
    /// not apportion hashwork across unequal pool targets or establish
    /// competitor quota equivalence. Unset → 1. Must be ≥ 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota: Option<u32>,

    /// Minimum seconds between proactive quota rotations of the primary
    /// connection (quota routing mode only). Reconnect-based rotation is
    /// rate-bounded; `0` selects the pure share-quantum law. Unset → 60.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_rotation_min_interval_secs: Option<u64>,

    /// Seconds between dead-pool retry probes (quota routing mode only;
    /// each probe is one bounded connect attempt). Unset → 120.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_dead_retry_secs: Option<u64>,

    /// Quota service accounting mode (quota routing mode only; round-4
    /// 2026-11-05, `QUOTA-LIVENESS-DESIGN.md`). `"accepted"` (default)
    /// drives rotation by accepted user-route share counts;
    /// `"submitted_work"` charges each share's original
    /// `pool_target_difficulty` once per fully-successful submit write and
    /// drives rotation by expected submitted work — closing the
    /// rejecting-pool starvation (a live pool that rejects every
    /// submission otherwise holds the route forever). Both accountings are
    /// always recorded and exported side by side. NO HOT-SWITCH: the mode
    /// constructs a fresh scheduler at stratum-client build time; the
    /// runtime pools API never writes this key, so changing it requires a
    /// daemon restart, and switching resets in-memory service history
    /// (persistent state is untouched — neither accounting persists).
    /// Unset → `"accepted"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_accounting: Option<String>,

    /// Legacy dashboard-written priority key. Older API builds wrote this into
    /// `[pool]` even though runtime ordering is defined by table position.
    #[serde(default, skip_serializing)]
    pub priority: Option<u8>,

    /// First failover pool.
    #[serde(default)]
    pub failover1: Option<PoolEndpoint>,

    /// Second failover pool.
    #[serde(default)]
    pub failover2: Option<PoolEndpoint>,

    /// **Default false.** Opt-in toggle for the LuxOS-shape SmartSwitch
    /// pool-failover FSM (RE-006, `dcentrald_stratum::pool_failover`).
    /// Threads into `StratumConfig::smart_failover_enabled` at every
    /// stratum-client construction site. With this false (the shipped
    /// default) the existing user-pool failover machinery is the sole
    /// driver of pool selection and runtime behavior is byte-identical to
    /// the pre-toggle daemon. With this ON the FSM runs in shadow (logs the
    /// decision it WOULD make); it only actually *drives* pool selection when
    /// this is ON AND a drive arm (`[pool].smart_failover_drive` or the
    /// `DCENT_POOL_FAILOVER_FSM_DRIVE` env gate) is also set — see
    /// `smart_failover_drive`. Named `[pool].smart_failover_enabled` (the
    /// operator failover knobs all live in `[pool]`, alongside
    /// `routing_mode`/`failover1`/`failover2`).
    #[serde(default)]
    pub smart_failover_enabled: bool,

    /// **Default false.** SW-01 drive arm (config form). When this is `true`
    /// AND `smart_failover_enabled` is `true`, the SmartSwitch FSM DRIVES live
    /// pool selection (its recommended pool index is applied to the V1
    /// client's `current_pool_index`) instead of only logging in shadow. The
    /// `dcentrald.toml` equivalent of the `DCENT_POOL_FAILOVER_FSM_DRIVE` env
    /// gate; either arm enables drive. Threads into
    /// `StratumConfig::smart_failover_drive`. NO hardware / voltage /
    /// frequency / fan path — drive only changes which already-configured pool
    /// the client connects to. Promoting drive to a fleet default is gated on
    /// an operator soak, not host tests alone.
    #[serde(default)]
    pub smart_failover_drive: bool,

    /// Stable-primary-return anti-flap cool-down (seconds). After failover
    /// off the primary, the primary is only re-preferred once this cool-down
    /// has fully elapsed AND the active backup itself faults. `0` = disabled
    /// (legacy round-robin). Unset = the shipped default (900).
    /// Armada 2026-06-09: previously hardcoded in `build_stratum_config`;
    /// now operator-settable (unset configs are byte-identical).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_return_stability_secs: Option<u64>,

    /// No-`mining.notify` failover timeout (seconds). Post-handshake, no new
    /// job for this long fails the session into the existing failover
    /// machinery. `0` = disabled. Unset = the shipped default (300), well
    /// beyond normal notify/vardiff cadence (no false failover on a
    /// quiet-but-healthy pool).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_notify_failover_secs: Option<u64>,

    /// Reject-rate failover threshold (percent, 0-100). HIGHEST flap risk
    /// (vardiff transitions / transient pool blips spike rejects) — OPT-IN:
    /// unset or `0` = DISABLED (the shipped default). Acts only over at
    /// least `reject_rate_failover_min_samples` post-handshake shares.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reject_rate_failover_pct: Option<u8>,

    /// Minimum post-handshake shares before reject-rate failover may act.
    /// Unset = the shipped default (100).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reject_rate_failover_min_samples: Option<u64>,

    /// **Default false.** Opt-in toggle for honoring **fractional (sub-1.0)
    /// Stratum V1 pool difficulties** (wave 11, 2026-10-13). With this false
    /// (the shipped default) every `mining.set_difficulty` value in (0, 1] is
    /// clamped to the pdiff-1 target (2^224 - 1) — wire behavior byte-identical
    /// to the pre-flag daemon (the wave-10 share-plumbing audit's load-bearing
    /// finding). With this true, a sub-1.0 pool difficulty yields its TRUE
    /// fractional target `floor(pdiff_1 / difficulty)` — spec-correct Stratum
    /// V1; solo/lottery pools (e.g. public-pool.io at 0.1) send such
    /// difficulties to low-hashrate miners. Scope: the V1 share-validation
    /// gate ONLY (never hardware/voltage/frequency/fan paths, never the wire
    /// parser's non-finite/non-positive refusal). Threads into
    /// `StratumConfig::honor_fractional_difficulty` at every stratum-client
    /// construction site. Saturation: difficulties below ~2^-32 saturate to
    /// the all-FF accept-everything sentinel. Decision record:
    /// .
    #[serde(default)]
    pub honor_fractional_difficulty: bool,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            v1_policy: Default::default(),
            url: String::new(),
            worker: default_worker(),
            password: default_pool_password(),
            sv2_url: None,
            protocol: None,
            sv2_mining_dialect: Sv2MiningDialect::default(),
            routing_mode: default_pool_routing_mode(),
            split_cycle_duration_s: default_pool_split_cycle_duration_s(),
            split_bps: None,
            quota: None,
            quota_rotation_min_interval_secs: None,
            quota_dead_retry_secs: None,
            quota_accounting: None,
            priority: None,
            failover1: None,
            failover2: None,
            smart_failover_enabled: false,
            smart_failover_drive: false,
            honor_fractional_difficulty: false,
            primary_return_stability_secs: None,
            no_notify_failover_secs: None,
            reject_rate_failover_pct: None,
            reject_rate_failover_min_samples: None,
        }
    }
}

/// A single pool endpoint (used for failover pools).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolEndpoint {
    pub url: String,
    #[serde(default = "default_worker")]
    pub worker: String,
    #[serde(default = "default_pool_password")]
    pub password: String,
    #[serde(default)]
    pub sv2_url: Option<String>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub sv2_mining_dialect: Sv2MiningDialect,
    #[serde(default)]
    pub split_bps: Option<u16>,
    /// Quota weight for quota-weighted pool-group routing (H-04). Unset → 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota: Option<u32>,
    #[serde(default, skip_serializing)]
    pub priority: Option<u8>,
}

fn default_worker() -> String {
    String::new()
}

fn default_pool_routing_mode() -> String {
    "failover".to_string()
}

fn default_pool_split_cycle_duration_s() -> u64 {
    1800
}

fn default_false() -> bool {
    false
}

fn default_pool_password() -> String {
    "x".to_string()
}

// ---------------------------------------------------------------------------
// Mining configuration
// ---------------------------------------------------------------------------

/// Declared source of AM2 hybrid startup state. This is configuration
/// intent, not a factory, carrier, controller, rail or mining capability.
/// Missing values preserve historical environment-selected launch behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Am2BootOrigin {
    NativeCold,
    InheritedHandoff,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MiningConfig {
    /// Whether hashboard mining should start automatically once a pool is
    /// configured.
    ///
    /// Defaults to true (mine-by-default once pool + Ed25519 runtime handoff
    /// are configured); unconfigured images still idle cleanly because
    /// `mining_start_enabled()` requires a configured pool, and
    /// `DcentraldConfig::management_only_default()` forces `enabled = false`
    /// for corrupt-config fail-closed recovery.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Target ASIC frequency in MHz.
    #[serde(default = "default_frequency")]
    pub frequency_mhz: u16,

    /// Target chain voltage in millivolts (PIC value).
    #[serde(default = "default_voltage")]
    pub voltage_mv: u16,

    /// Suggested difficulty to send to pool via mining.suggest_difficulty.
    /// Default 8192 keeps bring-up and dashboard use calmer than the old 256 hint.
    #[serde(default = "default_suggest_difficulty")]
    pub suggest_difficulty: u64,

    /// Passthrough mode: skip ASIC init and use inherited ASIC/FPGA state.
    ///
    /// When true: assumes a compatible runtime already configured ASICs. Skips
    /// PLL, MiscCtrl, baud upgrade, open-core, and full enumeration.
    ///
    /// When false (default): full cold boot init sequence. Resets hash boards,
    /// configures ASICs from scratch, and runs open-core activation. This is the
    /// intended clean-image DCENT_OS runtime path.
    #[serde(default = "default_false")]
    pub passthrough: bool,

    /// Explicit AM2 hybrid boot origin. Clean images select native_cold so
    /// an inherited-rail environment cannot silently replace native startup.
    /// None preserves existing standalone and handoff configuration files.
    /// This does not select or authorize a new hardware recipe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub am2_boot_origin: Option<Am2BootOrigin>,

    /// Enable ASICBoost version rolling (overt, BIP 310).
    /// Requested mask is `version_rolling_mask`; the pool may negotiate a
    /// narrower mask. FPGA uses distinct midstates per work item.
    #[serde(default = "default_true")]
    pub version_rolling: bool,

    /// Requested BIP310/SV2 version-rolling mask.
    #[serde(default = "default_version_rolling_mask")]
    pub version_rolling_mask: u32,

    /// Degraded-hashrate alert floor in GH/s (HLA-10 v1, DETECTION-ONLY).
    ///
    /// When `> 0` AND mining has produced hashrate at least once, a SUSTAINED
    /// total hashrate below this floor — but above the idle epsilon, i.e. a true
    /// degradation rather than a full stop (which `MiningStopped` already covers)
    /// — fires a `HashrateDegraded` webhook/browser alert via the existing
    /// `MiningAlertMonitor` (same 30-tick confirm + 15-min repeat-suppress).
    ///
    /// `0.0` = DISABLED (the shipped default — zero behavior change). This is
    /// purely an ALERT: it NEVER throttles, reboots, cuts power, or touches any
    /// hardware path. The bounded auto-recovery (restart/reboot) ladder that
    /// VNish/LuxOS/stock ship is an operator-gated follow-up, deliberately NOT
    /// in this detection-only increment.
    #[serde(default)]
    pub degraded_hashrate_alert_floor_ghs: f64,

    /// Degraded-hashrate alert threshold as a PERCENT of the rated nominal
    /// hashrate (HLA-10 %-form — the VNish/LuxOS-matching form, since the
    /// operator need not know their exact GH/s). `0.0` = DISABLED (default).
    ///
    /// When `> 0` it takes PRECEDENCE over `degraded_hashrate_alert_floor_ghs`:
    /// the effective alert floor becomes `pct/100 * rated_nominal_ghs` (the
    /// daemon resolves nominal from the detected `MinerProfile` + live chip
    /// count at the publisher). Same detection-only semantics: alert only,
    /// never touches hardware. Example: `80.0` alerts when the miner sustains
    /// below 80% of its rated nameplate hashrate.
    #[serde(default)]
    pub degraded_hashrate_alert_pct: f64,

    /// Reserved gate for the future mining-pipeline-owned snapshot publisher.
    ///
    /// The runtime publisher is not wired in this build. Config validation
    /// rejects `enabled = true` so operators cannot accidentally imply live
    /// job/nonce/drop telemetry before S9/S19 Pro/S21 smoke validation.
    #[serde(default)]
    pub pipeline_snapshot: MiningPipelineSnapshotConfig,

    /// PH-3 (/12): operator-gated, DEFAULT-OFF hashrate recovery
    /// ladder. Layers on the SAME resolved degraded floor (never a new
    /// threshold). Automatic process replacement is currently suspended for
    /// every platform until typed hardware-disposition receipts exist; the
    /// historical allowlist remains data for that future resolver. On AM2-Zynq/Amlogic/BB a restart leaves the
    /// chip un-enumerable, so the ladder degrades to alert-only there. The pure
    /// FSM + every safety gate live in `dcentrald_api_types::hashrate_recovery`.
    #[serde(default)]
    pub recovery_ladder: dcentrald_api_types::hashrate_recovery::HashrateRecoveryLadderConfig,

    /// Serial device path for UART-based ASIC communication (e.g., "/dev/ttyS2").
    /// When set, enables the serial mining path (bypasses FPGA work FIFOs).
    #[serde(default)]
    pub serial_device: Option<String>,

    /// Ordered serial device paths for future multi-chain UART mining.
    ///
    /// Phase 1 parses and validates the list but the S19j hybrid runtime still
    /// selects the first entry. Keep `serial_device` as the legacy single-chain
    /// fallback until the dispatcher is fully vectorized.
    #[serde(default)]
    pub serial_devices: Option<Vec<String>>,

    /// Number of ASIC chips on the serial chain.
    #[serde(default)]
    pub serial_chip_count: Option<u8>,

    /// Optional minimum fraction of the expected chips that must enumerate on
    /// a chain before Phase 7 is allowed to mine that chain.
    ///
    /// `None` keeps historical behavior. `Some(0.0)` is also permissive and
    /// preserves partial-enum bring-up recipes such as the proven `a lab unit` 28/126
    /// path; higher values are an operator/fleet hardening knob.
    #[serde(default)]
    pub min_chip_fraction: Option<f32>,

    /// `a lab unit`-class XIL safety rollout switch for HAL-2 mixed-chip refusal.
    ///
    /// Non-`a lab unit` platforms refuse divergent production chip IDs by default.
    /// `a lab unit` stays log-only unless this explicit operator/fleet gate is set,
    /// preserving the proven fingerprint while the refusal path is bench-soaked.
    #[serde(default)]
    pub enforce_mixed_chip_id_refusal_on_xil25: bool,

    /// ASIC chip type on the serial chain (e.g., "BM1362").
    #[serde(default)]
    pub serial_chip_type: Option<String>,

    /// FPGA chain physical base address for /dev/mem access (e.g., "0x43C10000").
    /// Used by S19j hybrid mode when UIO devices are not available for a chain.
    #[serde(default)]
    pub fpga_chain_base: Option<String>,

    /// FPGA chain ID number (e.g., 2 for chain 2 on S19j Pro).
    #[serde(default)]
    pub fpga_chain_id: Option<u8>,

    /// Miner model hint for forcing chip-family selection (bypasses auto-detection).
    /// Common values include sibling aliases like `t9`, `s19j`, `s19jpro`,
    /// `s19kpro`, `t21`, and `s21+`. Aliases are normalized centrally.
    /// When set, loads the corresponding MinerProfile at daemon startup.
    /// Required for passthrough mode on non-S9 models (chip enumeration is skipped).
    #[serde(default)]
    pub model: Option<String>,

    /// Diagnostic: skip WORK TX/RX FIFO reset during hot start.
    /// When true + passthrough, FIFOs are NOT reset after bosminer handoff.
    /// This allows reading residual nonces from bosminer's pipeline to verify
    /// that WORK_RX is physically connected to hash boards.
    /// Default false (normal operation resets FIFOs for clean start).
    #[serde(default)]
    pub skip_fifo_reset: bool,

    /// Diagnostic: skip board temperature reads via BM1387 I2C passthrough.
    /// Prevents MiscCtrl corruption at the cost of no board temp data.
    /// Fans stay at boot PWM (10-30). XADC die temp still available.
    #[serde(default)]
    pub skip_board_temp: bool,

    /// Diagnostic: enable AM2/BM1362 first-work timeline sampling.
    /// This emits dense FPGA/glitch-monitor snapshots around the first work
    /// writes and is intentionally opt-in because it adds sleeps and log volume.
    #[serde(default)]
    pub am2_first_work_timeline: bool,

    /// **W13.B1 (2026-05-10) RECLASSIFIED + RENAMED.**
    ///
    /// Diagnostic-only force-write of the Braiins glitch-monitor mirror
    /// registers (`0x43D00030` / `0x43D00034`). These FPGA registers are
    /// read-only mirrors of BM1362 UART_RELAY candidate state. They exist
    /// ONLY in the Braiins-am2 custom bitstream — stock CV1835 / AM335x /
    /// Amlogic / S9 hardware has zero response there.
    ///
    /// Phase 9A live tests proved the mirror writes are silently rejected
    /// from userspace. R6-7 keeps BM1362 reg `0x2C`/`0x34` candidate relay
    /// broadcasts disabled by default behind `DCENT_BM1362_ENABLE_UART_RELAY_LAB`
    /// until live captures confirm exact control semantics.
    ///
    /// This flag remains for telemetry-parity with bosminer (lab-only).
    /// Default `false` per W13.B1 — was `true` before reclassification.
    /// Backwards-compat with existing TOML configs preserved via
    /// `#[serde(alias = "am2_force_uart_relay_init")]`.
    #[serde(default, alias = "am2_force_uart_relay_init")]
    pub am2_force_braiins_glitch_mirror_write: bool,

    /// Phase 2b: HBx_RESET pulse LOW hold duration in ms (default 4000ms; S9 pattern uses 4000ms).
    /// Per  S9 cold-boot analysis: BM1362 may need a longer reset hold to flush
    /// previous-firmware state cleanly, mirroring the BraiinsOS BM1387 `init_and_split`
    /// pattern that holds chains in UART BREAK reset for ~4 seconds before any UART
    /// traffic. Set to 4000 (default) for S9-pattern parity; set to 20 to revert to
    /// the historical short pulse if the longer hold breaks something on a given unit.
    #[serde(default = "default_am2_reset_hold_ms")]
    pub am2_reset_hold_ms: u64,

    /// Phase 3c: post-ENABLE settle window before chain UART probe (default 4000ms; S9 pattern).
    /// Per  S9 cold-boot analysis: BM1362 PLL + clock distribution may need more
    /// time to stabilise at 13.7V than the legacy 1.2 s window allowed. S9 BraiinsOS
    /// waits ~4 s after PIC voltage enable before any chain UART traffic. Set to 1200
    /// to revert to the legacy short settle if the longer wait causes regressions.
    #[serde(default = "default_am2_post_enable_settle_ms")]
    pub am2_post_enable_settle_ms: u64,

    /// Stage the BM1362 PLL ramp instead of slamming the target frequency in
    /// two writes.
    ///
    ///  BM1368-vs-BM1362 comparison identified BM1362's direct
    /// PLL slam (default ~50 MHz → 525 MHz in two writes with 10 ms spacing,
    /// no lock-check) as the most likely root cause of `a lab unit`'s chain UART
    /// silence — even at 13.7 V rail engaged. BM1368 (working on `a lab unit`)
    /// ramps PLL `200 → 525 MHz` in 25 MHz steps × 100 ms settle. With this
    /// flag ON, BM1362 replicates the BM1368 cadence (`bm1362::pll_ramp_sequence`
    /// → `[400, 425, 450, 475, 500, 525] MHz`, 100 ms settle per step,
    /// best-effort PLL-lock readback after each step).
    ///
    /// Default ON. Belt-and-suspenders rollback: set `false` to fall back to
    /// the legacy two-write slam if the ramp introduces a regression on a
    /// known-good unit.
    #[serde(default = "default_true")]
    pub am2_pll_ramp: bool,

    /// AM2 home/lab fail-closed guard. After the first FPGA work dispatch,
    /// force PWR_CONTROL low and leave the mining loop if no nonce arrives
    /// within this many seconds. Set to `0` to disable for deep lab captures.
    #[serde(default = "default_am2_no_nonce_timeout_s")]
    pub am2_no_nonce_timeout_s: u64,

    /// Phase 0p (2026-05-22 XIL `a lab unit` recovery, Layer 3) — post-EEPROM dsPIC
    /// firmware-boot grace window in milliseconds.
    ///
    /// After EEPROM 0x50 first-ACKs in Phase 0a (proving the hashboard 3.3 V
    /// manageability rail is up), wait this many ms before any dsPIC opcode.
    /// Bosminer's implicit minimum on the `a lab unit`/`a lab unit` boot timeline is ~48 s
    /// (EEPROM at T+10 → first PIC touch at T+58); the dsPIC firmware-boot +
    /// I²C MSSP ISR registration takes a few hundred ms by datasheet. Default
    /// 2000 = 4× BraiinsOS `RESET_DELAY` (500 ms × 4). Set to 0 to disable.
    ///
    /// See
    /// .
    #[serde(default = "default_am2_post_eeprom_dspic_grace_ms")]
    pub am2_post_eeprom_dspic_grace_ms: u64,

    /// Phase 0d (2026-05-22 XIL `a lab unit` recovery, Layer 1+3) — run the
    /// bosminer-faithful PIC reset+start-app warmup BEFORE the first
    /// GET_VERSION.
    ///
    /// When `true` the daemon emits the bosminer-canonical chain
    /// (16-byte parser flush + `[55 AA 07]` + 500 ms + `[55 AA 06]` + 100 ms)
    /// through the safe-by-construction `dspic::bosminer_warmup` wrapper just
    /// before Phase 1's `pic_read_fw_version_service`. The wrapper always
    /// includes the parser flush — the `a lab unit` 2026-04-24 bare-RESET-without-flush
    /// corruption pattern is structurally impossible here. Default `true`;
    /// set `false` to keep the legacy "race straight to GET_VERSION" behaviour
    /// for known-good warm-boot units.
    ///
    /// An additional opt-in env gate `DCENT_AM2_PIC_RESET_AND_START_APP=1`
    /// must ALSO be set for the wrapper to actually emit bytes on the first
    /// A/B run. The env-gate exists so the very first deploy stays
    /// byte-identical to today's behaviour on `a lab unit` — the operator flips
    /// the env on `a lab unit` for the validation run; promote to default after
    /// A/B success.
    ///
    /// See
    /// .
    #[serde(default = "default_true")]
    pub am2_dspic_warmup_before_get_version: bool,

    /// Phase 0b move (2026-05-22 XIL `a lab unit` recovery, Layer 3) — run the fan
    /// autoconfig + RPM gate BEFORE the first dsPIC GET_VERSION, not after
    /// Phase 2b.
    ///
    /// Bosminer-faithful ordering: fans-OK at T+22 well before first PIC
    /// opcode at T+58. The current Phase 2c-pre location (after PIC
    /// GET_VERSION + Phase 2b HBx_RESET) is reverse vs bosminer and means
    /// the C49→C52 `board-control` mode WRITE (inside
    /// `FanController::open_with_variant`) happens AFTER PIC probe. Default
    /// `true`; set `false` to revert to the historical order.
    ///
    /// See
    ///  §(b).
    #[serde(default = "default_true")]
    pub am2_fan_gate_before_pic: bool,

    ///  W1 — divisor for the work-table stale-age eviction
    /// threshold in `WorkDispatcher::tick()`.
    ///
    /// The dispatcher evicts a work-table entry when
    /// `dispatch_generation - entry.generation >= work_id_space / N`,
    /// where `N` is this divisor. Default `4` → threshold is one-quarter
    /// of the chip's work-id space (= 64 cycles for the BM1387 8-bit
    /// ring).
    ///
    ///  capture on `.39` (8484 rejects, all `hash_above_target`
    /// with hashes uniformly random across the byte range, generation_age
    /// median 101 of max 256) showed that the legacy `>= work_id_space`
    /// guard (= 256) is too loose for the 8-bit BM1387 ring: aged work
    /// entries get overwritten by newer dispatches before nonces from
    /// the older generation arrive, so those nonces validate against
    /// the WRONG midstate → hash > target → local reject.
    ///
    /// Tightening to threshold = 64 (divisor 4) trades false-stale
    /// rejection of nonces that were going to fail validation anyway
    /// for accepted shares from the ones that would have validated
    /// correctly without the aliasing.
    ///
    /// Operators can override to `1` (= legacy behavior, threshold =
    /// work_id_space) in `/data/dcentrald.toml` if a regression appears.
    #[serde(default = "default_stale_age_divisor")]
    pub stale_age_divisor: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MiningPipelineSnapshotConfig {
    /// Default-off bounded publisher gate. When enabled, the daemon publishes
    /// a read-only watch snapshot from session mining_sync events.
    pub enabled: bool,
    /// Freshness threshold for a published snapshot.
    pub stale_after_ms: u64,
}

impl Default for MiningPipelineSnapshotConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            stale_after_ms: 5_000,
        }
    }
}

impl MiningConfig {
    /// Convert model string to chip_id for MinerProfile lookup.
    pub fn model_chip_id(&self) -> Option<u16> {
        self.model.as_deref().and_then(model::model_chip_id)
    }

    pub fn resolved_serial_devices(&self, default_device: &str) -> Vec<String> {
        if let Some(devices) = self
            .serial_devices
            .as_ref()
            .filter(|devices| !devices.is_empty())
        {
            return devices.clone();
        }

        self.serial_device
            .clone()
            .map(|device| vec![device])
            .unwrap_or_else(|| vec![default_device.to_string()])
    }

    /// Pure chain-UART name admission for `validate_serial_devices`:
    /// `/dev/ttyS*` always; `/dev/ttyPS*` only under the explicit twin-scope
    /// opt-in (`am2_topology::twin_serial_ttyps_admitted` — QEMU emulation
    /// twin ONLY, never real hardware). Nothing else (`ttyUSB`, bare names,
    /// arbitrary paths) is ever admitted, with or without the flag.
    fn serial_device_name_admitted(device: &str, admit_twin_ttyps: bool) -> bool {
        device.starts_with("/dev/ttyS") || (admit_twin_ttyps && device.starts_with("/dev/ttyPS"))
    }

    fn validate_serial_devices(&self) -> Result<()> {
        let Some(devices) = self.serial_devices.as_ref() else {
            return Ok(());
        };

        if devices.is_empty() {
            anyhow::bail!(
                "mining.serial_devices cannot be empty; remove it or list at least one tty path"
            );
        }

        let admit_twin_ttyps = dcentrald_common::am2_topology::twin_serial_ttyps_admitted();
        for (idx, device) in devices.iter().enumerate() {
            if device.trim().is_empty() {
                anyhow::bail!("mining.serial_devices[{}] cannot be empty", idx);
            }
            if !Self::serial_device_name_admitted(device, admit_twin_ttyps) {
                anyhow::bail!(
                    "mining.serial_devices[{}] ('{}') must be a /dev/ttyS* chain UART path{}",
                    idx,
                    device,
                    if admit_twin_ttyps {
                        " (twin scope admits only /dev/ttyPS1 — DCENT_TWIN_SERIAL_TTYPS=1)"
                    } else {
                        ""
                    }
                );
            }
            if devices[..idx]
                .iter()
                .any(|prior| prior.trim() == device.trim())
            {
                anyhow::bail!(
                    "mining.serial_devices contains duplicate path '{}'",
                    device.trim()
                );
            }
        }

        Ok(())
    }
}

impl Default for MiningConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            frequency_mhz: default_frequency(),
            voltage_mv: default_voltage(),
            suggest_difficulty: default_suggest_difficulty(),
            passthrough: false,
            am2_boot_origin: None,
            // P0 FIX (2026-03-25, engineering review): Default to true — ASICBoost provides
            // ~20-25% more effective hashrate. Pools that don't support it gracefully
            // degrade (mining.configure is optional). Default false cost ~$49/yr per miner.
            version_rolling: true,
            version_rolling_mask: default_version_rolling_mask(),
            degraded_hashrate_alert_floor_ghs: 0.0,
            degraded_hashrate_alert_pct: 0.0,
            pipeline_snapshot: MiningPipelineSnapshotConfig::default(),
            recovery_ladder:
                dcentrald_api_types::hashrate_recovery::HashrateRecoveryLadderConfig::default(),
            serial_device: None,
            serial_devices: None,
            serial_chip_count: None,
            min_chip_fraction: None,
            enforce_mixed_chip_id_refusal_on_xil25: false,
            serial_chip_type: None,
            fpga_chain_base: None,
            fpga_chain_id: None,
            model: None,
            skip_fifo_reset: false,
            skip_board_temp: false,
            am2_first_work_timeline: false,
            // W13.B1 (2026-05-10): default `false` per reclassification.
            // The FPGA `0x43D000xx` mirror is NOT a control surface; R6-7
            // keeps BM1362 0x2C/0x34 candidate relay broadcasts lab-gated.
            // The legacy field name + default were misleading; opt-in only
            // for lab telemetry parity.
            am2_force_braiins_glitch_mirror_write: false,
            am2_reset_hold_ms: default_am2_reset_hold_ms(),
            am2_post_enable_settle_ms: default_am2_post_enable_settle_ms(),
            // Default ON: ramp BM1362 PLL in 25 MHz steps with 100 ms settle
            // per step (BM1368 .135 cadence).  hypothesis for `a lab unit`
            // chain UART silence at engaged rail.
            am2_pll_ramp: true,
            am2_no_nonce_timeout_s: default_am2_no_nonce_timeout_s(),
            // 2026-05-22 XIL `a lab unit` dsPIC recovery defaults (consolidated fix).
            am2_post_eeprom_dspic_grace_ms: default_am2_post_eeprom_dspic_grace_ms(),
            am2_dspic_warmup_before_get_version: true,
            am2_fan_gate_before_pic: true,
            //  W1 default — threshold = work_id_space / 4.
            stale_age_divisor: default_stale_age_divisor(),
        }
    }
}

///  W1 default stale-age divisor — `4` → threshold is one-
/// quarter of the chip's work-id space. For BM1387/BM1397/BM1398
/// (8-bit ring, `work_id_space = 256`) the effective threshold is 64
/// cycles. For BM1362/BM1366/BM1368/BM1370 (16-bit ring,
/// `work_id_space = 16384`) it's 4096 cycles — still 16× more than the
/// chip's typical pipeline depth.
fn default_stale_age_divisor() -> u32 {
    4
}

fn default_am2_no_nonce_timeout_s() -> u64 {
    90
}

/// Phase 2b reset hold default — 4 s, matching S9 BraiinsOS `init_and_split`.
fn default_am2_reset_hold_ms() -> u64 {
    4000
}

/// Phase 3c post-ENABLE settle default — 4 s, matching the S9 cold-boot pattern.
fn default_am2_post_enable_settle_ms() -> u64 {
    4000
}

/// Phase 0p post-EEPROM dsPIC firmware-boot grace default — 2 s.
///
///:
/// 4× BraiinsOS `RESET_DELAY` (500 ms × 4 = 2 s) is the minimum to let the
/// dsPIC complete firmware boot + I²C MSSP slave ISR registration. Bosminer's
/// implicit minimum on the same hardware is ~48 s (incidental from its
/// serial fan-autoconfig + PSU service tasks), so 2 s is a conservative-but-
/// non-blocking lower bound.
fn default_am2_post_eeprom_dspic_grace_ms() -> u64 {
    2000
}

fn default_suggest_difficulty() -> u64 {
    8192
}

fn default_version_rolling_mask() -> u32 {
    0x1fff_e000
}

fn default_frequency() -> u16 {
    650
}

fn default_voltage() -> u16 {
    // FIX (2026-04-13, swarm #2): 0 = auto-detect from MinerProfile.
    // Was 8600 (S9-specific). Daemon voltage reduce step now checks for 0
    // and uses MinerProfile.default_voltage_mv instead.
    0
}

// ---------------------------------------------------------------------------
// Power configuration
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PowerConfig {
    /// Target power consumption in watts. 0 = no limit (full speed).
    #[serde(default)]
    pub target_watts: u32,

    /// Skip PSU I2C validation for 120V operation.
    #[serde(default)]
    pub psu_bypass: bool,

    /// Legacy persisted configs used `mode = "bypass"` before `psu_bypass`
    /// became the explicit field. Keep accepting that field for older flashed
    /// units and shipped templates, then normalize it into `psu_bypass`.
    #[serde(default, rename = "mode", skip_serializing)]
    legacy_mode: Option<String>,

    /// Absolute maximum power consumption (safety limit).
    #[serde(default = "default_max_watts")]
    pub max_watts: u32,

    /// Circuit capacity in watts (configured during first-boot setup).
    /// Default: 1800 (120V × 15A). Used for circuit headroom display.
    #[serde(default = "default_circuit_capacity")]
    pub circuit_capacity_watts: u32,

    /// Declared circuit voltage in volts for AC-backed commissioning.
    #[serde(default)]
    pub circuit_voltage_v: Option<u16>,

    /// Declared circuit amperage in amps for AC-backed commissioning.
    #[serde(default)]
    pub circuit_amperage_a: Option<u16>,

    /// Commissioning source profile selected during onboarding.
    #[serde(default)]
    pub source_profile: Option<String>,

    /// PSU override: bypass auto-detection for non-smart PSUs (APW3, APW7).
    /// When enabled, dcentrald skips I2C PSU probing and uses the user-specified
    /// fixed voltage. Eliminates the need for a Pivotal Pleb Tech Loki device
    /// when running S19-S21 miners on APW3/APW7 PSUs.
    #[serde(default)]
    pub psu_override: Option<PsuOverride>,

    /// Off-grid / Direct DC power configuration.
    /// When enabled, monitors DC bus voltage and auto-adjusts mining frequency
    /// to match available power (battery, solar, generator, capacitor).
    #[serde(default)]
    pub offgrid: Option<OffGridConfig>,

    /// Solar / hybrid integration configuration.
    #[serde(default)]
    pub solar: Option<SolarConfig>,

    /// Scheduled (time-of-day) curtailment for off-peak / demand-response /
    /// quiet-night operation. When `None` (the default — no `[power.curtailment]`
    /// section in TOML) the daemon never constructs the schedule driver and the
    /// shared `CurtailmentController` is left entirely to the off-grid / solar /
    /// API owners, so the runtime path is byte-identical to today.
    #[serde(default)]
    pub curtailment: Option<CurtailmentScheduleConfig>,

    /// Optional wall-meter correction for estimate-only power paths.
    #[serde(default)]
    pub calibration: Option<dcentrald_autotuner::PowerCalibration>,
}

/// LOKI-L1 (2026-11-05, audit §5 Wave L1) — the typed PSU hardware variant.
///
/// Promotes the  free-string metadata field to a typed chassis fact.
/// The serde wire format is byte-identical to the legacy strings — exactly
/// what the  wizard has always written and exactly what lives in the
/// functional `/etc/dcentos/psu_hardware_variant` stamp file — so existing
/// Loki-IN TOMLs round-trip unchanged. Deserialization accepts the three
/// canonical spellings case-insensitively (mirroring the
/// `eq_ignore_ascii_case` leniency of the `a lab unit` fingerprint predicates);
/// an unknown string now fails config load with an operator-facing reason:
/// a declared chassis fact may not be a silent typo. The  field never
/// had a documented fourth value — the dashboard radio offers exactly these
/// three (`PsuOverrideStep.tsx::PsuHardwareVariant`).
///
/// Semantics (audit §1.1/§2):
/// - [`Loki`] — APW3 + Loki spoof board at i2c-0@0x10. The rail is
///   pot-fixed (the spoof's `0x83 SetVoltage` is a protocol-courtesy NOP);
///   the opportunistic smart-APW12 lenient handshake is the proven `a lab unit`
///   recipe on these units and stays enabled.
/// - [`BareApw3`] — modded APW3 with NO spoof board: the software-only
///   fleet build-out target. Nothing exists at 0x10, so the lenient probe
///   must be hard-skipped (`no_smbus_peer = true` is REQUIRED — the
///   validate() interlock).
/// - [`StockApw12`] — genuine smart APW121215a/APW12+; normally runs the
///   auto-detect branch with the override disabled (wizard scenario (c)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum PsuHardwareVariant {
    /// APW3 + Loki spoof board (i2c-0@0x10 answers the APW12 handshake).
    #[serde(rename = "loki")]
    Loki,
    /// APW3 with NO Loki board — bare-modded, the kit-less fleet target.
    #[serde(rename = "bare-apw3")]
    BareApw3,
    /// Genuine smart APW121215a / APW12+ (no Loki, no APW3 mod).
    #[serde(rename = "stock-apw12")]
    StockApw12,
}

impl PsuHardwareVariant {
    /// The canonical wire/stamp-file spellings, in enum order. Mirrored by
    /// the dashboard wizard radio and the REST PUT allowlist
    /// (`rest/late.rs::ALLOWED_PSU_HARDWARE_VARIANTS`).
    pub const CANONICAL_VALUES: [&'static str; 3] = ["loki", "bare-apw3", "stock-apw12"];

    /// Parse a declared variant string (case-insensitive, surrounding
    /// whitespace tolerated — the same leniency the `a lab unit` fingerprint
    /// predicates apply to the stamp file). `None` = not a canonical value.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "loki" => Some(Self::Loki),
            "bare-apw3" => Some(Self::BareApw3),
            "stock-apw12" => Some(Self::StockApw12),
            _ => None,
        }
    }

    /// The canonical lowercase spelling (identical to the serde rename, so
    /// TOML/JSON serialization and the stamp file never disagree).
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Loki => "loki",
            Self::BareApw3 => "bare-apw3",
            Self::StockApw12 => "stock-apw12",
        }
    }

    /// Whether the PSU OUTPUT rail is physically fixed (potentiometer-set)
    /// with no software rail actuator. True for both the Loki and bare APW3
    /// mod topologies (the spoof's SetVoltage is a courtesy NOP); false for
    /// the genuine smart APW12 whose DAC the firmware drives.
    pub const fn is_fixed_rail(&self) -> bool {
        matches!(self, Self::Loki | Self::BareApw3)
    }
}

impl std::fmt::Display for PsuHardwareVariant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Case-insensitive custom deserialization (see the enum doc — plain serde
/// `rename` matching would be exact-case and needlessly brick a hand-edited
/// `"Loki"`; canonical lowercase is always re-serialized).
impl<'de> Deserialize<'de> for PsuHardwareVariant {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct VariantVisitor;
        impl<'de> serde::de::Visitor<'de> for VariantVisitor {
            type Value = PsuHardwareVariant;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(
                    f,
                    "a psu_hardware_variant string: one of {} (case-insensitive)",
                    PsuHardwareVariant::CANONICAL_VALUES.join(", ")
                )
            }
            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                PsuHardwareVariant::parse(value).ok_or_else(|| {
                    E::custom(format!(
                        "unknown psu_hardware_variant {:?} — allowed values: {}. The \
                         Wave-23 free-string metadata field is a TYPED chassis fact \
                         since LOKI-L1 (2026-11-05); fix the declaration \
                         ( §5 Wave L1)",
                        value.trim(),
                        PsuHardwareVariant::CANONICAL_VALUES.join(", ")
                    ))
                })
            }
        }
        deserializer.deserialize_str(VariantVisitor)
    }
}

/// PSU override configuration for fixed-voltage PSUs (APW3, APW7).
///
/// These PSUs have a physically-set voltage (adjustable via potentiometer)
/// with no I2C/PMBus communication. DCENT_OS uses the declared voltage
/// for power estimation instead of reading from the PSU.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PsuOverride {
    /// Enable the override (false = auto-detect via I2C).
    #[serde(default)]
    pub enabled: bool,

    /// PSU model name: "APW3", "APW7", or custom string.
    #[serde(default = "default_psu_model")]
    pub model: String,

    /// Fixed output voltage in volts (12.0-13.5V typical range).
    /// This is what the PSU is physically set to deliver.
    #[serde(default = "default_psu_voltage")]
    pub voltage_v: f64,

    ///  (2026-05-22) — EE-LOKI-001 defense-in-depth hint: when
    /// `Some(true)`, the am2 hybrid path's Phase 0c smart-APW12 lenient
    /// probe at `s19j_hybrid_mining.rs:4581-4639` is HARD-SKIPPED. Use this
    /// on bare-APW3 fleet units (no Loki spoof daughter-board on i2c-0@0x10)
    /// to close the phantom-device-on-0x10 SMBus hazard described in EE
    /// review
    /// §5 (T3 threat). Default `None` = existing lenient-probe behaviour,
    /// byte-identical wire/log shape to today.
    ///
    /// Wire-serialization: `#[serde(skip_serializing_if = "Option::is_none")]`
    /// preserves byte-identical TOML for existing units that omit the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_smbus_peer: Option<bool>,

    ///  (2026-05-22) / LOKI-L1 (2026-11-05) — operator-declared PSU
    /// hardware variant, now TYPED ([`PsuHardwareVariant`]): `"loki"` (APW3 +
    /// Loki spoof board on i2c-0), `"bare-apw3"` (APW3 with NO Loki — the
    /// bare-modded fleet build-out target), `"stock-apw12"` (genuine
    /// APW121215a / APW12+). Surfaced in `/api/config/psu-override` and
    /// `/api/status` for dashboard display, and — since LOKI-L1 — enforced
    /// as a chassis fact by the validate() interlock: a declared loki /
    /// bare-apw3 variant REQUIRES `enabled = true`, and bare-apw3 REQUIRES
    /// `no_smbus_peer = true`. The RUNTIME consumers ( recipe
    /// guard, serial D6-4 MCR-OUT2 gate, hybrid  predicate) read
    /// the `/etc/dcentos/psu_hardware_variant` stamp file, which the wizard
    /// now writes in the same transaction as this field (rest/late.rs).
    ///
    /// Default `None` = unset; byte-identical TOML for existing units.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psu_hardware_variant: Option<PsuHardwareVariant>,
}

fn default_psu_model() -> String {
    "APW7".to_string()
}

fn default_psu_voltage() -> f64 {
    12.0
}

/// EE-LOKI-002 (LOW) predicate — does `[psu].voltage_mv` (the SMART-APW12
/// rail target, serde default 15200) semantically conflict with an ACTIVE
/// declared fixed-PSU variant?
///
/// Fires only when the operator DECLARED a variant (a chassis fact) that is
/// non-stock AND the override branch is enabled AND the smart-rail target
/// sits above 14 000 mV (the EE review's trigger — a Loki/bare APW3 rail is
/// ~12.0-12.8 V, so a >14 V smart target is leftover smart-branch config).
/// Deliberately does NOT fire for `psu_hardware_variant = None`: those are
/// the legacy Loki-IN units (`a lab unit`/`a lab unit` runtime configs) whose boot log
/// shape is pinned byte-identical by the LOKI-L1 hard constraint.
pub(crate) fn psu_override_psu_voltage_mv_conflicts(
    ovr: &PsuOverride,
    psu_voltage_mv: u32,
) -> bool {
    ovr.enabled
        && ovr
            .psu_hardware_variant
            .is_some_and(|variant| variant != PsuHardwareVariant::StockApw12)
        && psu_voltage_mv > 14_000
}

#[cfg(test)]
mod tests {
    use super::{
        atomic_write, build_stratum_config, build_stratum_config_with_enumerated_chips,
        enumerated_nominal_hashrate_ghs, load_error_is_definitely_absent,
        profile_nominal_hashrate_ghs, resolve_stratum_nominal_hashrate, stratum_donation_config,
        CurtailmentScheduleConfig, DcentraldConfig, HashOnDisconnectPolicy, MiningConfig,
        NominalHashrateSource, PowerConfig, PsuHardwareVariant, PsuOverride, TelemetryConfig,
        Sv2MiningDialect, WatchdogConfig, MAX_PERSISTED_CONFIG_BYTES, TEST_PLATFORM_CLAMP,
    };
    use dcentrald_api::NetworkBlockConfig;
    use proptest::prelude::*;

    #[test]
    fn sv2_mining_dialects_survive_save_reload_and_stratum_bridge() {
        let source = r#"
[pool]
url = "stratum+tcp://primary.invalid:3333"
worker = "primary"
password = "x"
sv2_mining_dialect = "sri_min_ntime"
[pool.failover1]
url = "stratum+tcp://first.invalid:3333"
worker = "first"
password = "x"
sv2_mining_dialect = "sri_min_ntime"
[pool.failover2]
url = "stratum+tcp://second.invalid:3333"
worker = "second"
password = "x"
"#;
        let mut config: DcentraldConfig = toml::from_str(source).unwrap();
        config.mining.enabled = false;
        let path = std::env::temp_dir().join(format!(
            "dcent-sv2-dialect-{}-{}.toml", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
        ));
        config.save(path.to_str().unwrap()).unwrap();
        let reloaded = DcentraldConfig::load(path.to_str().unwrap()).unwrap();
        std::fs::remove_file(path).unwrap();
        let bridged = build_stratum_config(
            &reloaded, stratum_donation_config(&reloaded.donation), false, false,
        );
        assert_eq!(bridged.pool1.sv2_mining_dialect, Sv2MiningDialect::SriMinNtime);
        assert_eq!(bridged.pool2.unwrap().sv2_mining_dialect, Sv2MiningDialect::SriMinNtime);
        assert_eq!(bridged.pool3.unwrap().sv2_mining_dialect, Sv2MiningDialect::LegacyBraiins);
    }

    #[test]
    fn sv2_experimental_ack_round_trips_into_router_config() {
        for (setting, ack) in [("", false), ("experimental_ack = false", false), ("experimental_ack = true", true)] {
            let config: DcentraldConfig = toml::from_str(&format!("[sv2]\nprefer_sv2 = true\n{setting}")).unwrap();
            let bridged = build_stratum_config(&config, stratum_donation_config(&config.donation), false, false);
            assert_eq!(serde_json::to_value(bridged).unwrap()["experimental_sv2_ack"], ack);
            let saved = toml::Value::try_from(&config.sv2).unwrap();
            assert_eq!(saved.get("experimental_ack").map(toml::Value::as_bool), ack.then_some(Some(true)));
        }
        assert!(toml::from_str::<DcentraldConfig>("[sv2]\nexperimental_ack = 'true'").is_err());
    }

    #[test]
    fn sv2_mining_dialect_schema_defaults_legacy_and_rejects_bad_explicit_values() {
        let old: DcentraldConfig = toml::from_str("").unwrap();
        assert_eq!(old.pool.sv2_mining_dialect, Sv2MiningDialect::LegacyBraiins);
        for value in ["true", "42", "\"auto\"", "[]", "{}"] {
            for section in ["pool", "pool.failover1", "pool.failover2"] {
                let source = format!("[{section}]\nurl = \"stratum+tcp://pool.invalid:3333\"\nworker = \"w\"\npassword = \"x\"\nsv2_mining_dialect = {value}\n");
                let error = toml::from_str::<DcentraldConfig>(&source).unwrap_err();
                assert!(error.to_string().contains("sv2_mining_dialect"), "{error}");
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(96))]

        #[test]
        fn config_toml_parse_and_validate_never_panics_on_arbitrary_text(
            text in ".{0,4096}"
        ) {
            if let Ok(mut cfg) = toml::from_str::<DcentraldConfig>(&text) {
                let _ = cfg.normalize_legacy_fields();
                let _ = cfg.validate();
            }
        }
    }

    #[test]
    fn s19k_install_custody_fixture_is_strictly_pool_free() {
        let mut config: DcentraldConfig =
            toml::from_str(include_str!("../../dcentrald_s19k_install_custody.toml"))
                .expect("install-custody fixture must deserialize");
        config
            .normalize_legacy_fields()
            .expect("install-custody fixture must normalize");
        config
            .validate()
            .expect("install-custody fixture must satisfy the ordinary schema");
        assert!(config.s19k_install_custody_pool_free());
        assert!(!config.mining_start_enabled());
        assert!(config.mining.passthrough);
        assert_eq!(config.mining.model.as_deref(), Some("s19k"));
        assert_eq!(config.mining.serial_chip_type.as_deref(), Some("BM1366"));
        assert!(config.watchdog.enabled);
    }

    #[test]
    fn s19k_install_custody_rejects_every_latent_work_route() {
        let fixture = || {
            toml::from_str::<DcentraldConfig>(include_str!(
                "../../dcentrald_s19k_install_custody.toml"
            ))
            .expect("install-custody fixture")
        };
        let mut mutations: Vec<Box<dyn Fn(&mut DcentraldConfig)>> = vec![
            Box::new(|cfg| cfg.mining.enabled = true),
            Box::new(|cfg| cfg.pool.url = "stratum+tcp://pool.invalid:3333".into()),
            Box::new(|cfg| cfg.pool.worker = "worker".into()),
            Box::new(|cfg| cfg.pool.password = "secret".into()),
            Box::new(|cfg| cfg.pool.sv2_url = Some("stratum2+tcp://pool.invalid:3336".into())),
            Box::new(|cfg| {
                cfg.pool.failover1 = Some(super::PoolEndpoint {
                    url: "stratum+tcp://failover.invalid:3333".into(),
                    worker: "worker".into(),
                    password: "secret".into(),
                    sv2_url: None,
                    protocol: Some("sv1".into()),
                    sv2_mining_dialect: Sv2MiningDialect::default(),
                    split_bps: None,
                    quota: None,
                    priority: None,
                })
            }),
            Box::new(|cfg| {
                cfg.pool.failover2 = Some(super::PoolEndpoint {
                    url: "stratum+tcp://failover.invalid:3333".into(),
                    worker: "worker".into(),
                    password: "secret".into(),
                    sv2_url: None,
                    protocol: Some("sv1".into()),
                    sv2_mining_dialect: Sv2MiningDialect::default(),
                    split_bps: None,
                    quota: None,
                    priority: None,
                })
            }),
            Box::new(|cfg| cfg.pool.smart_failover_enabled = true),
            Box::new(|cfg| cfg.pool.smart_failover_drive = true),
            Box::new(|cfg| cfg.donation.enabled = true),
            Box::new(|cfg| cfg.donation.percent = 1.0),
            Box::new(|cfg| cfg.donation.pool_url = "stratum+tcp://donation.invalid:3333".into()),
            Box::new(|cfg| cfg.donation.worker = "donation-worker".into()),
            Box::new(|cfg| cfg.donation.password = "secret".into()),
            Box::new(|cfg| cfg.donation.fallback_enabled = true),
            Box::new(|cfg| {
                cfg.donation.fallback_pool_url =
                    "stratum+tcp://donation-fallback.invalid:3333".into()
            }),
            Box::new(|cfg| cfg.donation.fallback_worker = "fallback-worker".into()),
            Box::new(|cfg| cfg.donation.fallback_password = "secret".into()),
            Box::new(|cfg| cfg.hash_on_disconnect.enabled = true),
            Box::new(|cfg| cfg.job_declaration.enabled = true),
        ];
        for mutate in mutations.drain(..) {
            let mut config = fixture();
            mutate(&mut config);
            assert!(
                !config.s19k_install_custody_pool_free(),
                "one latent mining/pool route must invalidate install custody"
            );
        }
    }

    const FROZEN_BETA_CONFIG_FIXTURES: &[(&str, &str)] = &[
        (
            "frozen_beta_legacy_heater",
            include_str!("../tests/fixtures/config_migration/frozen_beta_legacy_heater.toml"),
        ),
        (
            "frozen_beta_legacy_serial",
            include_str!("../tests/fixtures/config_migration/frozen_beta_legacy_serial.toml"),
        ),
    ];

    fn load_migrated_fixture(name: &str, toml_text: &str) -> DcentraldConfig {
        let mut config: DcentraldConfig = toml::from_str(toml_text)
            .unwrap_or_else(|err| panic!("{name} fixture must deserialize: {err}"));
        config
            .normalize_legacy_fields()
            .unwrap_or_else(|err| panic!("{name} fixture must normalize: {err}"));
        config
            .validate()
            .unwrap_or_else(|err| panic!("{name} fixture must validate at HEAD: {err}"));
        config
    }

    #[test]
    fn frozen_beta_config_fixtures_load_normalize_and_validate() {
        for (name, toml_text) in FROZEN_BETA_CONFIG_FIXTURES {
            let config = load_migrated_fixture(name, toml_text);
            assert!(
                config.has_configured_pool(),
                "{name} fixture must keep its configured pool"
            );
        }
    }

    #[test]
    fn frozen_beta_config_fixture_migrations_preserve_current_fields() {
        let heater = load_migrated_fixture(
            "frozen_beta_legacy_heater",
            FROZEN_BETA_CONFIG_FIXTURES[0].1,
        );
        assert_eq!(heater.mode.active, "home");
        assert_eq!(heater.mode.home.target_watts, 800);
        assert!(heater.mode.home.night_mode.enabled);
        assert_eq!(heater.mode.home.night_mode.power_reduction_pct, 50);
        assert!(heater.power.psu_bypass);

        let serial = load_migrated_fixture(
            "frozen_beta_legacy_serial",
            FROZEN_BETA_CONFIG_FIXTURES[1].1,
        );
        assert_eq!(
            serial.mining.resolved_serial_devices("/dev/ttyS2"),
            vec!["/dev/ttyS1".to_string()]
        );
        assert!(serial.watchdog.enabled);
    }

    fn mining_config_for_model(model: &str, enabled: bool) -> DcentraldConfig {
        let mut cfg = DcentraldConfig::management_only_default();
        cfg.pool.url = "stratum+tcp://pool.example.com:3333".to_string();
        cfg.pool.worker = "worker.1".to_string();
        cfg.mining.enabled = enabled;
        cfg.mining.model = Some(model.to_string());
        cfg
    }

    /// gap-swarm daemon-startup #1/#9: the no-brick fallback config must be
    /// constructible AND fail-closed. Pins that (a) the empty-document parse the
    /// fallback relies on is infallible (every DcentraldConfig field is
    /// `#[serde(default)]`) — so a future field dropping the attr fails CI here
    /// instead of the `management_only_default()` expect() firing on a real unit —
    /// and (b) the resulting config never starts mining (management-only).
    #[test]
    fn management_only_default_is_fail_closed() {
        assert!(
            toml::from_str::<DcentraldConfig>("").is_ok(),
            "empty TOML must parse to all-serde-defaults (the no-brick fallback basis)"
        );
        let cfg = DcentraldConfig::management_only_default();
        assert!(
            !cfg.mining.enabled,
            "management-only default must have mining disabled"
        );
        assert!(
            !cfg.mining_start_enabled(),
            "management-only default must NOT start mining (no PSU/chain energize)"
        );
    }

    /// W9-D3: the `[telemetry]` consent section parses under
    /// deny_unknown_fields (so a persisted consent statement does NOT park
    /// the daemon management-only at next start), defaults ALL OFF, and
    /// unknown keys still refuse the strict load (the fail-closed posture
    /// for hand-edits). The engine (dcentrald-api
    /// routes/telemetry_receipts.rs) remains the shape law.
    #[test]
    fn telemetry_section_parses_defaults_off_and_refuses_unknowns() {
        // Absent section → all-serde-defaults → consent fully OFF.
        let cfg = DcentraldConfig::management_only_default();
        assert_eq!(cfg.telemetry, TelemetryConfig::default());
        assert!(!cfg.telemetry.qualification.enabled);
        assert!(cfg.telemetry.qualification.classes.is_empty());
        assert_eq!(cfg.telemetry.qualification.health_tier, 0);
        assert!(!cfg.telemetry.qualification.transmit.enabled);

        // The persisted form of the dashboard consent pane's opt-in POST
        // parses typed and reads back exactly.
        let cfg: DcentraldConfig = toml::from_str(
            "[telemetry.qualification]\nenabled = true\n\
             classes = [\"boot_witness\", \"fault\"]\nhealth_tier = 2\n\
             [telemetry.qualification.transmit]\nenabled = true\n",
        )
        .expect("persisted consent statement must parse");
        assert!(cfg.telemetry.qualification.enabled);
        assert_eq!(cfg.telemetry.qualification.classes, ["boot_witness", "fault"]);
        assert_eq!(cfg.telemetry.qualification.health_tier, 2);
        assert!(cfg.telemetry.qualification.transmit.enabled);

        // Serialize → parse round-trip is lossless (the daemon's own save path).
        let round: DcentraldConfig = toml::from_str(&toml::to_string(&cfg).unwrap())
            .expect("serialized telemetry section must re-parse");
        assert_eq!(round.telemetry, cfg.telemetry);

        // Unknown keys refuse the strict load (management-only park, the
        // documented posture) — both at the section and the qualification.
        assert!(toml::from_str::<DcentraldConfig>("[telemetry]\nrogue = 1\n").is_err());
        assert!(
            toml::from_str::<DcentraldConfig>(
                "[telemetry.qualification]\nenabled = true\nrogue = 1\n"
            )
            .is_err()
        );
        assert!(
            toml::from_str::<DcentraldConfig>(
                "[telemetry.qualification.transmit]\nenabled = true\npower = 999\n"
            )
            .is_err()
        );
    }

    /// C6 (operator decision 2026-09-01): DCENT_OS ships with ZERO
    /// mandatory fee. Pin the daemon-side donation posture: the
    /// all-serde-defaults parse (the no-brick fallback basis) must carry
    /// NO donation route, and the stratum conversion must preserve that.
    /// The opt-in path (enabled=true, percent 1-5, pinned D-Central
    /// pool/worker) must still validate and convert cleanly.
    #[test]
    fn donation_default_is_zero_fee_opt_in() {
        let cfg: DcentraldConfig = toml::from_str("").expect("empty TOML parses");
        assert!(
            !cfg.donation.enabled,
            "donation must default to disabled (0% mandatory-fee posture)"
        );
        assert_eq!(
            cfg.donation.percent, 0.0,
            "donation percent must default to 0.0"
        );
        let converted = stratum_donation_config(&cfg.donation);
        assert!(!converted.enabled);
        assert_eq!(converted.percent, 0.0);

        // Opt-in keeps the pinned D-Central route and still validates.
        let mut opted_in: DcentraldConfig = toml::from_str("").expect("empty TOML parses");
        opted_in.donation.enabled = true;
        opted_in.donation.percent = 2.0;
        opted_in.pool.url = "stratum+tcp://pool.example.com:3333".to_string();
        opted_in.pool.worker = "worker.1".to_string();
        opted_in
            .normalize_legacy_fields()
            .expect("opted-in donation normalizes");
        opted_in.validate().expect("opted-in donation validates");
        assert_eq!(
            opted_in.donation.pool_url,
            "stratum+tcp://pool.d-central.tech:3333"
        );
        assert_eq!(opted_in.donation.worker, "DungeonMaster");
        let converted = stratum_donation_config(&opted_in.donation);
        assert!(converted.enabled);
        assert_eq!(converted.percent, 2.0);
    }

    #[test]
    fn config_load_is_bounded_regular_file_only_and_absence_is_exact() {
        let dir = std::env::temp_dir().join(format!(
            "dcentrald_config_load_boundary_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("create config-load fixture directory");

        let missing = dir.join("missing.toml");
        let missing_error =
            DcentraldConfig::load(missing.to_str().unwrap()).expect_err("missing config must fail");
        assert!(load_error_is_definitely_absent(&missing_error));

        let directory_error = DcentraldConfig::load(dir.to_str().unwrap())
            .expect_err("directory config must fail before open");
        assert!(!load_error_is_definitely_absent(&directory_error));

        let oversized = dir.join("oversized.toml");
        std::fs::write(&oversized, vec![b'x'; MAX_PERSISTED_CONFIG_BYTES + 1])
            .expect("write oversized config fixture");
        let oversized_error = DcentraldConfig::load(oversized.to_str().unwrap())
            .expect_err("oversized config must fail before parsing");
        assert!(!load_error_is_definitely_absent(&oversized_error));
        assert!(oversized_error.to_string().contains("exceeds"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn config_load_refuses_valid_and_dangling_symlinks_without_fallback_authority() {
        use std::os::unix::fs::symlink;

        let dir = std::env::temp_dir().join(format!(
            "dcentrald_config_load_symlink_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("create symlink fixture directory");
        let referent = dir.join("referent.toml");
        let valid_link = dir.join("valid-link.toml");
        let dangling_link = dir.join("dangling-link.toml");
        std::fs::write(&referent, "[mining]\nenabled = false\n").expect("write config referent");
        symlink(&referent, &valid_link).expect("create valid config symlink");
        symlink(dir.join("absent-referent.toml"), &dangling_link)
            .expect("create dangling config symlink");

        for path in [&valid_link, &dangling_link] {
            let error = DcentraldConfig::load(path.to_str().unwrap())
                .expect_err("every config symlink must be refused");
            assert!(error.to_string().contains("symlink"));
            assert!(
                !load_error_is_definitely_absent(&error),
                "a present symlink must never activate fallback authority"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn enabled_psu_override_requires_finite_voltage_and_named_applicability() {
        let mut cfg = DcentraldConfig::management_only_default();
        cfg.power.psu_override = Some(PsuOverride {
            enabled: true,
            model: "APW3".to_string(),
            voltage_v: f64::NAN,
            no_smbus_peer: None,
            psu_hardware_variant: None,
        });
        assert!(cfg.validate().unwrap_err().to_string().contains("finite"));

        let override_config = cfg.power.psu_override.as_mut().unwrap();
        override_config.voltage_v = 12.8;
        override_config.model = "  ".to_string();
        assert!(cfg
            .validate()
            .unwrap_err()
            .to_string()
            .contains("non-empty model"));

        let override_config = cfg.power.psu_override.as_mut().unwrap();
        override_config.model = "APW3".to_string();
        cfg.validate().unwrap();
    }

    #[test]
    fn min_chip_fraction_defaults_absent_for_partial_enum_compat() {
        let cfg = MiningConfig::default();
        assert!(
            cfg.min_chip_fraction.is_none(),
            "min_chip_fraction must default absent so existing partial-enum recipes are byte-identical"
        );
        assert!(
            !cfg.enforce_mixed_chip_id_refusal_on_xil25,
            ".25 mixed-chip refusal must be default-off until operator bench soak"
        );

        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://pool.example.com:3333"
worker = "worker.1"

[mining]
model = "s19jpro"
"#,
        )
        .expect("config omitting min_chip_fraction must deserialize");
        assert!(
            config.mining.min_chip_fraction.is_none(),
            "omitted min_chip_fraction must stay None"
        );
    }

    #[test]
    fn min_chip_fraction_validates_operator_floor_bounds() {
        for value in ["0.0", "0.5", "1.0"] {
            let mut cfg = DcentraldConfig::management_only_default();
            cfg.mining.min_chip_fraction = Some(value.parse::<f32>().unwrap());
            cfg.validate()
                .unwrap_or_else(|err| panic!("min_chip_fraction={value} must validate: {err}"));
        }

        for value in [-0.01_f32, 1.01_f32, f32::INFINITY, f32::NAN] {
            let mut cfg = DcentraldConfig::management_only_default();
            cfg.mining.min_chip_fraction = Some(value);
            let err = cfg
                .validate()
                .expect_err("invalid min_chip_fraction must fail closed")
                .to_string();
            assert!(
                err.contains("mining.min_chip_fraction"),
                "error must name the invalid key: {err}"
            );
        }
    }

    #[test]
    fn enabled_factory_config_waits_for_both_owner_pool_fields() {
        let mut cfg = DcentraldConfig::management_only_default();
        cfg.mining.enabled = true;
        cfg.validate().unwrap();
        assert!(!cfg.mining_start_enabled());
        cfg.pool.url = "stratum+tcp://pool.invalid:3333".into();
        assert!(cfg.validate().is_err());
        cfg.pool.worker = "owner.worker".into();
        cfg.validate().unwrap();
        assert!(cfg.mining_start_enabled());
        cfg.pool.url.clear();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn models_validate_when_mining_is_disabled() {
        for model in ["s15", "t15", "s17", "s17pro", "s17+", "t17", "t17+", "t19"] {
            let cfg = mining_config_for_model(model, false);
            cfg.validate().unwrap_or_else(|err| {
                panic!("{model} management-only config must validate: {err}")
            });
            assert!(
                !cfg.mining_start_enabled(),
                "{model} must remain management-only with mining disabled"
            );
        }
    }

    #[test]
    fn configured_model_start_defers_hardware_authority_to_runtime() {
        for model in ["s15", "t15", "s17", "s17pro", "s17+", "t17", "t17+", "t19"] {
            let cfg = mining_config_for_model(model, true);
            cfg.validate().unwrap_or_else(|err| panic!("{model}: {err}"));
            assert!(cfg.mining_start_enabled());
        }
    }

    #[test]
    fn existing_model_configurations_still_validate() {
        for model in ["s9", "s19jproam2", "s19jpro", "s19pro", "s21", "s19k"] {
            let cfg = mining_config_for_model(model, true);
            cfg.validate()
                .unwrap_or_else(|err| panic!("{model} configuration must validate: {err}"));
            assert!(
                cfg.mining_start_enabled(),
                "{model} mining start flag should keep existing semantics"
            );
        }
    }

    /// W-notify: the webhook `format` + Telegram fields are additive and
    /// default-OFF. A legacy `[webhook]` (enabled/url/events only — predating
    /// these fields) MUST still parse despite `deny_unknown_fields`, defaulting
    /// to `Generic` with no Telegram credentials (byte-identical delivery), and
    /// an omitted `[webhook]` stays `None`.
    #[test]
    fn webhook_config_round_trip_default_off_and_back_compat() {
        use super::WebhookConfig;
        use dcentrald_api::webhook::WebhookFormat;

        // Legacy section with none of the new fields — must parse (defaults).
        let legacy: WebhookConfig = toml::from_str("enabled = false\nurl = \"\"\nevents = []\n")
            .expect("legacy webhook config must still parse");
        assert!(!legacy.enabled);
        assert_eq!(legacy.format, WebhookFormat::Generic);
        assert_eq!(legacy.telegram_bot_token, None);
        assert_eq!(legacy.telegram_chat_id, None);

        // The shipped default is byte-identical Generic delivery, default-OFF.
        let def = WebhookConfig::default();
        assert!(!def.enabled);
        assert_eq!(def.format, WebhookFormat::Generic);
        assert!(def.telegram_bot_token.is_none());

        // A Telegram config round-trips through TOML.
        let tg_src = "enabled = true\nformat = \"telegram\"\ntelegram_bot_token = \"TOK\"\ntelegram_chat_id = \"42\"\n";
        let tg: WebhookConfig = toml::from_str(tg_src).expect("telegram webhook config parses");
        assert_eq!(tg.format, WebhookFormat::Telegram);
        assert_eq!(tg.telegram_bot_token.as_deref(), Some("TOK"));
        assert_eq!(tg.telegram_chat_id.as_deref(), Some("42"));
        let reser = toml::to_string(&tg).expect("re-serialize");
        let tg2: WebhookConfig = toml::from_str(&reser).expect("re-parse");
        assert_eq!(tg2.format, WebhookFormat::Telegram);

        // An omitted [webhook] table leaves the daemon config field None.
        let whole: DcentraldConfig = toml::from_str("").expect("empty parses");
        assert!(whole.webhook.is_none());
    }

    /// WAVE 0 STABILIZE (2026-06-05) — Task 3: the daemon watchdog MUST default
    /// to enabled on production so a wedged/hung daemon self-recovers (the HW
    /// watchdog resets the SoC when kicks stop), pairing with the fixed restart
    /// path. Pin the default-on invariant on BOTH default surfaces (the serde
    /// `default_true` used for an empty/omitted `[watchdog]` section AND the
    /// `impl Default`), plus the management-only fallback config — a future
    /// edit that flips either back to `false` for production fails CI here.
    #[test]
    fn watchdog_defaults_enabled_on_production() {
        // impl Default surface.
        assert!(
            WatchdogConfig::default().enabled,
            "WatchdogConfig::default() must have the watchdog enabled"
        );
        // serde surface: a config with NO [watchdog] section must still arm it.
        let no_watchdog_section = toml::from_str::<DcentraldConfig>("")
            .expect("empty TOML must parse to all-serde-defaults");
        assert!(
            no_watchdog_section.watchdog.enabled,
            "a config that omits [watchdog] must default the watchdog ENABLED"
        );
        // An empty inline [watchdog] table (present but no `enabled` key) must
        // also default enabled via the field-level serde default.
        let empty_watchdog_table = toml::from_str::<DcentraldConfig>("[watchdog]\n")
            .expect("an empty [watchdog] table must parse");
        assert!(
            empty_watchdog_table.watchdog.enabled,
            "an empty [watchdog] table must still default the watchdog ENABLED"
        );
        // The no-brick management-only fallback must keep the watchdog armed
        // even though mining is disabled (a hung management-only daemon still
        // needs the SoC reset path).
        assert!(
            DcentraldConfig::management_only_default().watchdog.enabled,
            "management-only fallback must keep the watchdog ENABLED"
        );
        // An operator can still explicitly opt out.
        let opted_out = toml::from_str::<DcentraldConfig>("[watchdog]\nenabled = false\n")
            .expect("explicit opt-out must parse");
        assert!(
            !opted_out.watchdog.enabled,
            "explicit [watchdog] enabled = false must be honored"
        );
    }

    /// WAVE 0 STABILIZE (2026-06-05) — Task 2: `Config::save` must be atomic so
    /// a crash/power loss mid-write cannot corrupt `/data/dcentrald.toml`. Prove
    /// the atomic-write helper (a) produces a byte-complete, re-loadable file,
    /// and (b) leaves NO `.tmp` sibling behind after a successful write.
    #[test]
    fn config_save_is_atomic_and_round_trips() {
        let dir = std::env::temp_dir().join(format!(
            "dcentrald_atomic_save_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join("dcentrald.toml");
        let path_str = path.to_str().expect("utf8 temp path");

        let cfg = DcentraldConfig::management_only_default();
        cfg.save(path_str).expect("atomic save must succeed");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path)
                    .expect("saved config metadata")
                    .permissions()
                    .mode()
                    & 0o777,
                0o600,
                "new configuration files must be private by default"
            );
        }

        // The file exists, is non-empty, and re-loads to a valid config.
        let reloaded = DcentraldConfig::load(path_str)
            .expect("the atomically-written config must re-load and validate");
        assert!(
            !reloaded.mining.enabled,
            "round-tripped management-only config must keep mining disabled"
        );

        // No leftover temp sibling after a clean write.
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .expect("read temp dir")
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .map(|n| n.ends_with(".tmp"))
                    .unwrap_or(false)
            })
            .collect();
        assert!(
            leftovers.is_empty(),
            "atomic_write must not leave a .tmp sibling: {leftovers:?}"
        );

        // A second save (overwrite) must also be atomic and leave the file
        // valid (the rename-over-existing path).
        cfg.save(path_str).expect("second atomic save must succeed");
        assert!(
            DcentraldConfig::load(path_str).is_ok(),
            "config must remain valid after an in-place atomic overwrite"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_atomic_write_rejects_oversize_without_replacing_target() {
        let dir = std::env::temp_dir().join(format!(
            "dcentrald_config_bound_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join("dcentrald.toml");
        std::fs::write(&path, b"old = true\n").expect("seed old config");

        let error = atomic_write(&path, &vec![b'x'; MAX_PERSISTED_CONFIG_BYTES + 1])
            .expect_err("oversize config must be rejected");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(std::fs::read(&path).unwrap(), b"old = true\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn config_atomic_write_refuses_symlink_without_mutating_referent() {
        use std::os::unix::fs::symlink;

        let dir = std::env::temp_dir().join(format!(
            "dcentrald_config_symlink_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let referent = dir.join("referent.toml");
        let target = dir.join("dcentrald.toml");
        std::fs::write(&referent, b"old = true\n").expect("seed referent");
        symlink(&referent, &target).expect("create config symlink");

        atomic_write(&target, b"new = true\n").expect_err("symlink target must be rejected");
        assert_eq!(std::fs::read(&referent).unwrap(), b"old = true\n");
        assert!(std::fs::symlink_metadata(&target)
            .unwrap()
            .file_type()
            .is_symlink());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// SW-13 (W3 SW-13-CRIT-1 regression): the REST migration path stamps
    /// `[general].schema_version` into `/data/dcentrald.toml`, which the STRICT
    /// `deny_unknown_fields` loader reads on next start. Without a tolerant
    /// `schema_version` field on `GeneralConfig` the load would FAIL on the
    /// unknown key and the daemon would silently fall back to management-only
    /// (mining disabled), discarding the operator's whole config — the exact
    /// failure SW-13 was meant to prevent. Pin that a stamped config loads AND
    /// the operator's real settings survive the round-trip.
    #[test]
    fn stamped_schema_version_is_accepted_by_strict_loader() {
        let stamped = r#"
[general]
hostname = "rig-7"
schema_version = 1

[mining]
enabled = true
"#;
        let cfg = toml::from_str::<DcentraldConfig>(stamped)
            .expect("a config carrying [general].schema_version MUST parse (no field loss)");
        assert_eq!(
            cfg.general.hostname, "rig-7",
            "operator hostname must survive"
        );
        assert_eq!(
            cfg.general.schema_version,
            Some(1),
            "the stamped marker must round-trip in"
        );
        assert!(
            cfg.mining.enabled,
            "operator's mining setting must NOT be discarded"
        );
    }

    /// SAFETY (wave 8, 2026-04-28): The HW watchdog must default to ENABLED so a
    /// panicked or hung daemon resets the SoC instead of leaving the chains
    /// powered with no thermal supervision (documented thermal-runaway path).
    /// Per-board operators may still opt out by explicitly setting
    /// `[watchdog] enabled = false`.
    #[test]
    fn default_watchdog_enabled() {
        assert!(
            WatchdogConfig::default().enabled,
            "WatchdogConfig::default().enabled must be true — disabling it leaves \
             a panicked daemon with no thermal supervision"
        );
    }

    /// Same regression, but exercised through serde — confirms a TOML that omits
    /// the `[watchdog]` section gets the safe default.
    #[test]
    fn missing_watchdog_section_defaults_enabled() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://solo.ckpool.org:3333"
worker = "worker"
"#,
        )
        .expect("config without [watchdog] should deserialize");

        assert!(
            config.watchdog.enabled,
            "missing [watchdog] section must yield enabled=true via serde default"
        );
    }

    #[test]
    fn build_stratum_config_preserves_failover_pools() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://primary.example.com:3333"
worker = "primary.worker"
password = "x"
routing_mode = "weighted_split"
split_bps = 7000

[pool.failover1]
url = "stratum+tcp://backup1.example.com:3333"
worker = "backup1.worker"
password = "y"
split_bps = 3000

[mining]
version_rolling = true
suggest_difficulty = 2048
"#,
        )
        .expect("failover pool config should deserialize");

        let stratum_config = build_stratum_config(
            &config,
            stratum_donation_config(&config.donation),
            config.mining.version_rolling,
            false,
        );

        assert_eq!(
            stratum_config.pool1.url,
            "stratum+tcp://primary.example.com:3333"
        );
        assert_eq!(stratum_config.pool1.split_bps, Some(7000));
        let pool2 = stratum_config
            .pool2
            .as_ref()
            .expect("failover1 must reach StratumConfig.pool2");
        assert_eq!(pool2.url, "stratum+tcp://backup1.example.com:3333");
        assert_eq!(pool2.worker, "backup1.worker");
        assert_eq!(pool2.password, "y");
        assert_eq!(pool2.split_bps, Some(3000));
        assert!(stratum_config.pool3.is_none());
        assert_eq!(stratum_config.routing_mode, "weighted_split");
        assert_eq!(stratum_config.suggest_difficulty, Some(2048));
        assert!(stratum_config.version_rolling);
        // No mining.model → UnsetZero (am3-bb intentional non-claim path).
        assert_eq!(stratum_config.nominal_hashrate_ghs, 0.0);
    }

    // ------------------------------------------------------------------
    // H-04 quota-weighted pool group (adversarial campaign wave 4,
    // 2026-11-04): TOML surface, validation, and the build_stratum_config
    // threading into the stratum crate's scheduler knobs.
    // ------------------------------------------------------------------

    fn quota_toml(extra_pool_fields: &str) -> String {
        format!(
            r#"
[pool]
url = "stratum+tcp://primary.example.com:3333"
worker = "primary.worker"
password = "x"
routing_mode = "quota"
quota = 3
{extra_pool_fields}
[pool.failover1]
url = "stratum+tcp://backup1.example.com:3333"
worker = "backup1.worker"
quota = 1

[pool.failover2]
url = "stratum+tcp://backup2.example.com:3333"
worker = "backup2.worker"
"#
        )
    }

    #[test]
    fn quota_routing_mode_parses_and_threads_weights_and_knobs() {
        let text = quota_toml("quota_rotation_min_interval_secs = 45\nquota_dead_retry_secs = 90\n");
        let config: DcentraldConfig =
            toml::from_str(&text).expect("quota pool group config should deserialize");
        config.validate().expect("quota pool group config is valid");

        let stratum_config = build_stratum_config(
            &config,
            stratum_donation_config(&config.donation),
            config.mining.version_rolling,
            false,
        );
        assert_eq!(stratum_config.routing_mode, "quota");
        assert_eq!(stratum_config.pool1.quota, Some(3));
        let pool2 = stratum_config.pool2.as_ref().expect("failover1 threaded");
        assert_eq!(pool2.quota, Some(1));
        let pool3 = stratum_config.pool3.as_ref().expect("failover2 threaded");
        assert_eq!(pool3.quota, None, "unset quota means 1 at the scheduler");
        assert_eq!(stratum_config.quota_rotation_min_interval_secs, 45);
        assert_eq!(stratum_config.quota_dead_retry_secs, 90);
    }

    #[test]
    fn quota_knobs_default_to_scheduler_defaults_when_unset() {
        let text = quota_toml("");
        let config: DcentraldConfig =
            toml::from_str(&text).expect("quota config without knobs should deserialize");
        config.validate().expect("valid");
        let stratum_config = build_stratum_config(
            &config,
            stratum_donation_config(&config.donation),
            config.mining.version_rolling,
            false,
        );
        assert_eq!(
            stratum_config.quota_rotation_min_interval_secs,
            dcentrald_stratum::quota_scheduler::QUOTA_ROTATION_MIN_INTERVAL_DEFAULT_SECS
        );
        assert_eq!(
            stratum_config.quota_dead_retry_secs,
            dcentrald_stratum::quota_scheduler::QUOTA_DEAD_RETRY_DEFAULT_SECS
        );
    }

    #[test]
    fn legacy_configs_keep_failover_default_and_no_quota_fields() {
        // Backward compatibility: a pre-H-04 config parses identically —
        // routing_mode stays "failover", quota fields stay None/defaults.
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://primary.example.com:3333"
worker = "primary.worker"
"#,
        )
        .expect("legacy config should deserialize");
        config.validate().expect("legacy config is valid");
        assert_eq!(config.pool.routing_mode, "failover");
        assert!(config.pool.quota.is_none());
        assert!(config.pool.failover1.is_none());
        let stratum_config = build_stratum_config(
            &config,
            stratum_donation_config(&config.donation),
            config.mining.version_rolling,
            false,
        );
        assert_eq!(stratum_config.routing_mode, "failover");
        assert_eq!(stratum_config.pool1.quota, None);
        // Scheduler knobs get their defaults without arming anything —
        // routing_mode is what gates the scheduler in the V1 client.
        assert_eq!(
            stratum_config.quota_rotation_min_interval_secs,
            dcentrald_stratum::quota_scheduler::QUOTA_ROTATION_MIN_INTERVAL_DEFAULT_SECS
        );
    }

    #[test]
    fn quota_mode_requires_a_failover_pool() {
        let text = r#"
[pool]
url = "stratum+tcp://primary.example.com:3333"
worker = "primary.worker"
routing_mode = "quota"
"#;
        let config: DcentraldConfig = toml::from_str(text).expect("single-pool quota config parses");
        let error = config
            .validate()
            .expect_err("single-pool quota must be refused (nothing to arbitrate)");
        assert!(
            error.to_string().contains("quota"),
            "error should name the quota requirement: {error}"
        );
    }

    #[test]
    fn qr02_quota_dead_retry_floor_is_30_secs() {
        // QR-02 (round-4 red team): a dead-pool probe executes by ending the
        // healthy session, so a sub-30 s cadence turns one permanently dead
        // pool into a near-continuous healthy-session teardown. 29 s is
        // refused with the floor named; 30 s is admitted.
        let hot = toml::from_str::<DcentraldConfig>(&quota_toml("quota_dead_retry_secs = 29\n"))
            .expect("parses");
        let error = hot
            .validate()
            .expect_err("sub-30 s dead-probe cadence must be refused");
        assert!(
            error.to_string().contains("must be >= 30"),
            "error should name the floor and the teardown cost: {error}"
        );
        let floor = toml::from_str::<DcentraldConfig>(&quota_toml("quota_dead_retry_secs = 30\n"))
            .expect("parses");
        floor
            .validate()
            .expect("exactly 30 s is the admitted floor");
    }

    #[test]
    fn quota_accounting_mode_threads_to_stratum_and_defaults_to_accepted() {
        // QUOTA-LIVENESS (round-4): unset keeps the accepted law; the
        // opt-in threads verbatim (trimmed) into StratumConfig for the
        // client's scheduler construction.
        let default = toml::from_str::<DcentraldConfig>(&quota_toml(""))
            .expect("parses");
        default.validate().expect("valid");
        let stratum_config = build_stratum_config(
            &default,
            stratum_donation_config(&default.donation),
            default.mining.version_rolling,
            false,
        );
        assert_eq!(stratum_config.quota_accounting, "accepted");

        for mode in ["accepted", "submitted_work", " SUBMITTED_WORK "] {
            let config: DcentraldConfig =
                toml::from_str(&quota_toml(&format!("quota_accounting = \"{mode}\"\n")))
                    .expect("parses");
            config.validate().unwrap_or_else(|e| panic!("{mode} must validate: {e}"));
            let stratum_config = build_stratum_config(
                &config,
                stratum_donation_config(&config.donation),
                config.mining.version_rolling,
                false,
            );
            assert_eq!(
                stratum_config.quota_accounting,
                mode.trim(),
                "the knob threads verbatim (trimmed); the client parses it"
            );
        }
    }

    #[test]
    fn quota_accounting_mode_refuses_unknown_values() {
        // No silent fallback at the daemon surface: an unparsable mode is
        // refused at validation with the restart requirement named (no
        // hot-switch — the scheduler is rebuilt at client construction).
        for bad in ["work", "submittedWork", "accepted_shares", ""] {
            let config: DcentraldConfig =
                toml::from_str(&quota_toml(&format!("quota_accounting = \"{bad}\"\n")))
                    .expect("parses");
            let error = config
                .validate()
                .expect_err(&format!("{bad:?} must be refused"));
            assert!(
                error.to_string().contains("pool.quota_accounting"),
                "{bad:?}: error names the knob: {error}"
            );
            assert!(
                error.to_string().contains("restart"),
                "{bad:?}: error states the no-hot-switch rule: {error}"
            );
        }
    }

    #[test]
    fn quota_mode_refuses_zero_quota_weights() {
        for (label, text) in [
            (
                "primary",
                r#"
[pool]
url = "stratum+tcp://primary.example.com:3333"
worker = "primary.worker"
routing_mode = "quota"
quota = 0

[pool.failover1]
url = "stratum+tcp://backup.example.com:3333"
worker = "backup.worker"
"#,
            ),
            (
                "failover1",
                r#"
[pool]
url = "stratum+tcp://primary.example.com:3333"
worker = "primary.worker"
routing_mode = "quota"

[pool.failover1]
url = "stratum+tcp://backup.example.com:3333"
worker = "backup.worker"
quota = 0
"#,
            ),
        ] {
            let config: DcentraldConfig = toml::from_str(text).expect("zero-quota config parses");
            let error = config
                .validate()
                .expect_err(&format!("{label} zero quota must be refused"));
            assert!(
                error.to_string().contains("quota must be >= 1"),
                "{label}: error should refuse zero quota: {error}"
            );
        }
    }

    #[test]
    fn quota_mode_refuses_sv2_endpoints_and_v2only_protocol() {
        let sv2_endpoint = r#"
[pool]
url = "stratum+tcp://primary.example.com:3333"
worker = "primary.worker"
routing_mode = "quota"
sv2_url = "stratum2+tcp://v2.example.com:3336"

[pool.failover1]
url = "stratum+tcp://backup.example.com:3333"
worker = "backup.worker"
"#;
        let config: DcentraldConfig = toml::from_str(sv2_endpoint).expect("sv2 quota config parses");
        let error = config.validate().expect_err("SV2 quota must be refused");
        assert!(
            error.to_string().contains("V1-only"),
            "error should name the V1-only restriction: {error}"
        );

        let v2only = r#"
[pool]
url = "stratum2+tcp://v2.primary.example.com:3336"
worker = "primary.worker"
routing_mode = "quota"
protocol = "sv2"

[pool.failover1]
url = "stratum2+tcp://v2.backup.example.com:3336"
worker = "backup.worker"
protocol = "sv2"
"#;
        let config: DcentraldConfig =
            toml::from_str(v2only).expect("v2only quota config parses");
        let error = config
            .validate()
            .expect_err("V2Only + quota must be refused");
        assert!(
            error.to_string().contains("single-pool"),
            "error should explain V2Only is single-pool: {error}"
        );
    }

    #[test]
    fn quota_mode_validates_credentials_and_protocol_on_every_endpoint() {
        for label in ["pool", "pool.failover1", "pool.failover2"] {
            for invalid_field in ["url", "worker", "protocol_auto", "protocol_sv2", "sv2_url"] {
                let mut config: DcentraldConfig = toml::from_str(&quota_toml("")).unwrap();
                let (url, worker, protocol, sv2_url) = match label {
                    "pool" => (
                        &mut config.pool.url,
                        &mut config.pool.worker,
                        &mut config.pool.protocol,
                        &mut config.pool.sv2_url,
                    ),
                    _ => {
                        let endpoint = if label == "pool.failover1" {
                            config.pool.failover1.as_mut().unwrap()
                        } else {
                            config.pool.failover2.as_mut().unwrap()
                        };
                        (
                            &mut endpoint.url,
                            &mut endpoint.worker,
                            &mut endpoint.protocol,
                            &mut endpoint.sv2_url,
                        )
                    }
                };
                match invalid_field {
                    "url" => *url = " ".into(),
                    "worker" => *worker = " ".into(),
                    "protocol_auto" => *protocol = Some("auto".into()),
                    "protocol_sv2" => *protocol = Some("sv2".into()),
                    "sv2_url" => *sv2_url = Some("stratum2+tcp://v2.example.com:3336".into()),
                    _ => unreachable!(),
                }
                let error = config.validate().expect_err(&format!(
                    "{label} invalid {invalid_field} must be refused before routing"
                ));
                // Primary V2-only configurations are rejected by the existing
                // earlier backup-pool contract, before quota validation.
                if label != "pool" || invalid_field != "protocol_sv2" {
                    assert!(
                        error.to_string().contains(label),
                        "{label}/{invalid_field}: {error}"
                    );
                }
            }
        }
    }

    #[test]
    fn accepted_routing_modes_are_normalized_before_dispatch() {
        for mode in ["failover", "weighted_split", "quota"] {
            let mut config: DcentraldConfig = toml::from_str(&quota_toml("")).unwrap();
            config.pool.routing_mode = format!(" {mode} ");
            if mode == "weighted_split" {
                config.pool.failover2 = None;
            }
            config.validate().expect("surrounding mode whitespace is accepted");
            let stratum_config = build_stratum_config(
                &config,
                stratum_donation_config(&config.donation),
                config.mining.version_rolling,
                false,
            );
            assert_eq!(stratum_config.routing_mode, mode);
        }
    }

    #[test]
    fn quota_blank_sv2_endpoints_remain_absent_for_protocol_selection() {
        for blank in ["", " \t "] {
            let mut config: DcentraldConfig = toml::from_str(&quota_toml("")).unwrap();
            config.pool.sv2_url = Some(blank.into());
            config.pool.failover1.as_mut().unwrap().sv2_url = Some(blank.into());
            config.pool.failover2.as_mut().unwrap().sv2_url = Some(blank.into());
            config.validate().expect("blank SV2 URLs are admitted as absent");
            let stratum_config = build_stratum_config(
                &config,
                stratum_donation_config(&config.donation),
                config.mining.version_rolling,
                false,
            );
            assert!(stratum_config.pool1.sv2_url.is_none());
            assert!(stratum_config.pool2.as_ref().unwrap().sv2_url.is_none());
            assert!(stratum_config.pool3.as_ref().unwrap().sv2_url.is_none());
            // With implicit protocol, the router resolves Auto using endpoint
            // presence. Empty optional values must not request an SV2 session.
            assert!(stratum_config.protocol.is_none());
            assert!(stratum_config.pool1.protocol.is_none());
        }
    }

    #[test]
    fn quota_interval_knobs_are_bounds_checked() {
        let bad_rotation = quota_toml("quota_rotation_min_interval_secs = 99999\n");
        let config: DcentraldConfig = toml::from_str(&bad_rotation).expect("parses");
        let error = config
            .validate()
            .expect_err("out-of-range rotation interval must be refused");
        assert!(error.to_string().contains("quota_rotation_min_interval_secs"));

        let bad_dead_retry = quota_toml("quota_dead_retry_secs = 0\n");
        let config: DcentraldConfig = toml::from_str(&bad_dead_retry).expect("parses");
        let error = config
            .validate()
            .expect_err("zero dead-retry interval must be refused");
        assert!(error.to_string().contains("quota_dead_retry_secs"));
    }

    #[test]
    fn unknown_routing_mode_is_still_refused() {
        let text = r#"
[pool]
url = "stratum+tcp://primary.example.com:3333"
worker = "primary.worker"
routing_mode = "load_balance"
"#;
        let config: DcentraldConfig = toml::from_str(text).expect("parses");
        let error = config.validate().expect_err("unknown routing mode");
        assert!(
            error
                .to_string()
                .contains("must be 'failover', 'weighted_split', or 'quota'")
        );
    }

    /// P2-9: when `mining.model` is set, nominal GH/s comes from MinerProfile
    /// so multi-TH SV2 Standard-channel footguns are not defaulted to 0/S9.
    #[test]
    fn build_stratum_config_fills_nominal_hashrate_from_mining_model() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://primary.example.com:3333"
worker = "primary.worker"

[mining]
model = "s19j-pro"
frequency_mhz = 525
"#,
        )
        .expect("model config should deserialize");
        let stratum_config = build_stratum_config(
            &config,
            stratum_donation_config(&config.donation),
            config.mining.version_rolling,
            false,
        );
        let expected = dcentrald_asic::drivers::MinerProfile::nominal_hashrate_ghs_for_chip(
            config.mining.model_chip_id().expect("s19j-pro chip id"),
            525,
        )
        .expect("profile nominal");
        assert!(
            (stratum_config.nominal_hashrate_ghs - expected).abs() < f32::EPSILON,
            "got {} expected {}",
            stratum_config.nominal_hashrate_ghs,
            expected
        );
        assert!(stratum_config.nominal_hashrate_ghs > 1_000.0);
    }

    /// P2-9: post-enum total chips prefer EnumeratedGeometry over full profile.
    #[test]
    fn build_stratum_config_prefers_enumerated_chips_over_profile() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://primary.example.com:3333"
worker = "primary.worker"

[mining]
model = "s19j-pro"
frequency_mhz = 525
"#,
        )
        .expect("model config");
        let profile = profile_nominal_hashrate_ghs(&config).expect("profile");
        // Half the profile chip total (partial enum) must yield lower GH/s.
        let profile_struct = dcentrald_asic::drivers::MinerProfile::for_chip(
            config.mining.model_chip_id().expect("chip"),
        )
        .expect("profile");
        let full_chips = dcentrald_common::total_chips_from_profile_geometry(
            profile_struct.chain_count,
            profile_struct.chips_per_chain,
        )
        .expect("geometry");
        let half_chips = (full_chips / 2).max(1);
        let (ghs, src) = resolve_stratum_nominal_hashrate(&config, Some(half_chips));
        assert_eq!(src, NominalHashrateSource::EnumeratedGeometry);
        assert!(ghs < profile);
        assert!(ghs > 0.0);
        let sc = build_stratum_config_with_enumerated_chips(
            &config,
            stratum_donation_config(&config.donation),
            false,
            false,
            Some(half_chips),
        );
        assert!((sc.nominal_hashrate_ghs - ghs).abs() < f32::EPSILON);
        // Zero enum chips → fall back to profile (not UnsetZero when model set).
        let (ghs0, src0) = resolve_stratum_nominal_hashrate(&config, Some(0));
        assert_eq!(src0, NominalHashrateSource::MinerProfile);
        assert!((ghs0 - profile).abs() < f32::EPSILON);
        // Pure helper refuse on zero chips.
        assert!(enumerated_nominal_hashrate_ghs(&config, 0).is_none());
    }

    #[test]
    fn enumerated_nominal_matches_geometry_ssot() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[mining]
model = "s9"
frequency_mhz = 650
"#,
        )
        .expect("s9 config");
        let chips = 63u32 * 3; // one full S9 profile geometry
        let via_helper = enumerated_nominal_hashrate_ghs(&config, chips).expect("enum ghs");
        let profile = dcentrald_asic::drivers::MinerProfile::for_chip(0x1387).expect("bm1387");
        let via_ssot =
            dcentrald_common::nominal_hashrate_ghs_from_geometry(chips, 650, profile.ghs_per_mhz)
                .expect("ssot");
        assert!((via_helper - via_ssot).abs() < f32::EPSILON);
        // Profile nominal at same freq should match full geometry.
        let via_profile = profile.nominal_hashrate_ghs(650).expect("profile");
        assert!((via_helper - via_profile).abs() < 1.0);
    }

    /// Armada 2026-06-09: the four failover-robustness knobs were hardcoded
    /// in build_stratum_config (SW-7 verification finding). Pin BOTH halves
    /// of the plumb-through: unset configs keep the shipping defaults, and
    /// explicitly-set [pool] keys reach StratumConfig.
    ///
    /// FIX-H / H-03 (2026-11-03): the no-notify default changed 300 -> 90 s
    /// (dead-pool failover in the cgminer 45-90 s class; see
    /// build_stratum_config). This test pins the NEW default deliberately.
    #[test]
    fn pool_failover_knobs_default_to_prior_hardcoded_values() {
        let config: DcentraldConfig = toml::from_str("").expect("empty config should deserialize");
        let stratum_config = build_stratum_config(
            &config,
            stratum_donation_config(&config.donation),
            config.mining.version_rolling,
            false,
        );
        assert_eq!(stratum_config.primary_return_stability_secs, 900);
        assert_eq!(stratum_config.no_notify_failover_secs, 90);
        assert_eq!(stratum_config.reject_rate_failover_pct, 0);
        assert_eq!(stratum_config.reject_rate_failover_min_samples, 100);
    }

    /// FIX-H / H-03: the retired 300 s default remains explicitly
    /// selectable by operators who want the old conservative window.
    #[test]
    fn pool_no_notify_failover_retired_300s_default_still_selectable() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://primary.example.com:3333"
worker = "primary.worker"
no_notify_failover_secs = 300
"#,
        )
        .expect("300s no-notify config should deserialize");
        let stratum_config = build_stratum_config(
            &config,
            stratum_donation_config(&config.donation),
            config.mining.version_rolling,
            false,
        );
        assert_eq!(stratum_config.no_notify_failover_secs, 300);
    }

    #[test]
    fn pool_failover_knobs_are_operator_settable_from_toml() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://primary.example.com:3333"
worker = "primary.worker"
primary_return_stability_secs = 600
no_notify_failover_secs = 240
reject_rate_failover_pct = 25
reject_rate_failover_min_samples = 200
"#,
        )
        .expect("failover-knob config should deserialize");
        let stratum_config = build_stratum_config(
            &config,
            stratum_donation_config(&config.donation),
            config.mining.version_rolling,
            false,
        );
        assert_eq!(stratum_config.primary_return_stability_secs, 600);
        assert_eq!(stratum_config.no_notify_failover_secs, 240);
        assert_eq!(stratum_config.reject_rate_failover_pct, 25);
        assert_eq!(stratum_config.reject_rate_failover_min_samples, 200);
    }

    #[test]
    fn reject_rate_failover_pct_over_100_fails_validation() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://primary.example.com:3333"
worker = "w"
reject_rate_failover_pct = 101
"#,
        )
        .expect("config should deserialize before validation");
        let err = config
            .validate()
            .expect_err("pct > 100 must fail validation");
        assert!(
            err.to_string().contains("reject_rate_failover_pct"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn api_http_bind_defaults_to_existing_lan_visible_bind() {
        let config =
            toml::from_str::<DcentraldConfig>("").expect("empty TOML must parse to defaults");
        assert_eq!(config.api.http_bind, "0.0.0.0");
        assert!(!config.api.websocket_tickets);
        config.validate().expect("default http_bind must validate");
    }

    #[test]
    fn api_http_bind_rejects_non_ip_literal() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[api]
http_bind = "miner.local"
"#,
        )
        .expect("config should deserialize before validation");
        let err = config
            .validate()
            .expect_err("non-IP http_bind must fail validation");
        assert!(
            err.to_string().contains("api.http_bind"),
            "unexpected error: {err}"
        );
    }

    /// LANE R (PH-3 wiring): the hashrate recovery ladder is SAFETY-CRITICAL
    /// (its restart request is currently refused at the shared policy boundary)
    /// and MUST ship DEFAULT-OFF so the
    /// daemon's default behavior is byte-identical to a build without it. Pin the
    /// off-by-default invariant on every config surface — a future edit that flips
    /// the default ON fails CI here instead of silently arming auto-restart on a
    /// fresh unit.
    #[test]
    fn recovery_ladder_defaults_off() {
        // serde surface: a config that omits [mining.recovery_ladder] must leave
        // the ladder disabled.
        let no_section = toml::from_str::<DcentraldConfig>("")
            .expect("empty TOML must parse to all-serde-defaults");
        assert!(
            !no_section.mining.recovery_ladder.enabled,
            "a config that omits [mining.recovery_ladder] must default the ladder OFF"
        );
        // impl Default surface.
        assert!(
            !MiningConfig::default().recovery_ladder.enabled,
            "MiningConfig::default() must have the recovery ladder OFF"
        );
        // The no-brick management-only fallback must also keep it OFF.
        assert!(
            !DcentraldConfig::management_only_default()
                .mining
                .recovery_ladder
                .enabled,
            "management-only fallback must keep the recovery ladder OFF"
        );
    }

    /// LANE R (PH-3 wiring): when an operator ENABLES the ladder, its bounds are
    /// validated through `DcentraldConfig::validate()` (config.rs:440 wires
    /// `recovery_ladder.validate()` into the top-level validate). A nonsensical
    /// enabled config (max_attempts = 0 ⇒ an unbounded restart loop) must fail
    /// closed at load rather than arm a thrashing recovery loop on a real unit.
    #[test]
    fn recovery_ladder_enabled_with_bad_bounds_fails_validation() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://primary.example.com:3333"
worker = "w"

[mining.recovery_ladder]
enabled = true
max_attempts = 0
"#,
        )
        .expect("config should deserialize before validation");
        let err = config
            .validate()
            .expect_err("enabled ladder with max_attempts = 0 must fail validation");
        assert!(
            err.to_string().contains("recovery_ladder.max_attempts"),
            "unexpected error: {err}"
        );
    }

    /// LANE R (PH-3 wiring): a DISABLED ladder must NEVER block boot, even with
    /// nonsensical bounds left in the file — the validate() gate is zero-cost when
    /// the ladder is off (mirrors the FSM's own `validate()` contract). Guards
    /// against a future change that validates the ladder unconditionally and
    /// bricks boot on a stale/garbage disabled section.
    #[test]
    fn recovery_ladder_disabled_with_bad_bounds_does_not_block_boot() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://primary.example.com:3333"
worker = "w"

[mining.recovery_ladder]
enabled = false
max_attempts = 0
cooldown_s = 0
startup_grace_s = 0
"#,
        )
        .expect("config should deserialize before validation");
        config
            .validate()
            .expect("a disabled recovery ladder must never block boot");
    }

    /// PSF-3 (2026-06-20): the failover list is positional with no compaction,
    /// so `[pool.failover2]` without `[pool.failover1]` would silently strand the
    /// configured failover2 pool (phantom pool_count, never connected). validate()
    /// must reject the gap fail-closed.
    #[test]
    fn failover2_without_failover1_fails_validation() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://primary.example.com:3333"
worker = "w"

[pool.failover2]
url = "stratum+tcp://backup2.example.com:3333"
worker = "w2"
"#,
        )
        .expect("config should deserialize before validation");
        let err = config
            .validate()
            .expect_err("failover2 without failover1 must fail validation");
        assert!(
            err.to_string().contains("pool.failover2")
                && err.to_string().contains("pool.failover1"),
            "unexpected error: {err}"
        );
    }

    /// Positive control: a contiguous failover list (failover1 present, with or
    /// without failover2) must still validate cleanly — the PSF-3 guard only
    /// rejects the gap, never a well-formed list.
    #[test]
    fn contiguous_failover_list_passes_validation() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://primary.example.com:3333"
worker = "w"

[pool.failover1]
url = "stratum+tcp://backup1.example.com:3333"
worker = "w1"

[pool.failover2]
url = "stratum+tcp://backup2.example.com:3333"
worker = "w2"
"#,
        )
        .expect("config should deserialize before validation");
        config
            .validate()
            .expect("a contiguous failover1+failover2 list must validate");
    }

    #[test]
    fn legacy_power_mode_bypass_maps_to_psu_bypass() {
        let mut config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://solo.ckpool.org:3333"
worker = "worker"

[power]
mode = "bypass"
"#,
        )
        .expect("legacy power.mode should deserialize");

        config
            .normalize_legacy_fields()
            .expect("legacy power.mode should normalize");

        assert!(config.power.psu_bypass);
    }

    #[test]
    fn unknown_legacy_power_mode_is_rejected() {
        let mut config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://solo.ckpool.org:3333"
worker = "worker"

[power]
mode = "mystery"
"#,
        )
        .expect("legacy power.mode field should deserialize before normalization");

        let err = config
            .normalize_legacy_fields()
            .expect_err("unknown legacy power.mode must fail loudly");

        assert!(err.to_string().contains("power.mode"));
    }

    // ---- Scheduled curtailment (Group B wiring) ------------------------------

    #[test]
    fn no_curtailment_section_is_none_and_inert() {
        // GROUP B SAFETY: absence of [power.curtailment] must leave the field
        // None so the daemon never spawns the schedule driver — byte-identical
        // to a build without the feature.
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://solo.ckpool.org:3333"
worker = "worker"
"#,
        )
        .expect("config without curtailment section should deserialize");
        assert!(
            config.power.curtailment.is_none(),
            "absent [power.curtailment] must be None (inert / byte-identical)"
        );
        // And the default-constructed PowerConfig also leaves it None.
        assert!(PowerConfig::default().curtailment.is_none());
    }

    #[test]
    fn curtailment_window_predicate_is_pure_and_safe() {
        // Simple (non-wrapping) window 09..17.
        assert!(!CurtailmentScheduleConfig::window_active(9, 17, 8));
        assert!(CurtailmentScheduleConfig::window_active(9, 17, 9));
        assert!(CurtailmentScheduleConfig::window_active(9, 17, 16));
        assert!(!CurtailmentScheduleConfig::window_active(9, 17, 17)); // end exclusive
        assert!(!CurtailmentScheduleConfig::window_active(9, 17, 23));

        // Midnight-wrap window 22..06.
        assert!(CurtailmentScheduleConfig::window_active(22, 6, 22));
        assert!(CurtailmentScheduleConfig::window_active(22, 6, 23));
        assert!(CurtailmentScheduleConfig::window_active(22, 6, 0));
        assert!(CurtailmentScheduleConfig::window_active(22, 6, 5));
        assert!(!CurtailmentScheduleConfig::window_active(22, 6, 6)); // end exclusive
        assert!(!CurtailmentScheduleConfig::window_active(22, 6, 12));

        // Degenerate window never curtails (can't strand the miner asleep).
        for h in 0u8..24 {
            assert!(
                !CurtailmentScheduleConfig::window_active(3, 3, h),
                "empty window (start==end) must never be active, hour {h}"
            );
        }
    }

    #[test]
    fn enabled_curtailment_parses_and_validates() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://solo.ckpool.org:3333"
worker = "worker"

[power.curtailment]
enabled = true
start_hour = 22
end_hour = 6
poll_interval_s = 60
"#,
        )
        .expect("enabled curtailment section should deserialize");
        let curt = config
            .power
            .curtailment
            .as_ref()
            .expect("curtailment section present");
        assert!(curt.enabled);
        assert_eq!(curt.start_hour, 22);
        assert_eq!(curt.end_hour, 6);
        assert_eq!(curt.poll_interval_s, 60);
        config
            .validate()
            .expect("valid curtailment window should pass validation");
    }

    #[test]
    fn curtailment_rejects_out_of_range_hours() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://solo.ckpool.org:3333"
worker = "worker"

[power.curtailment]
enabled = true
start_hour = 25
end_hour = 6
"#,
        )
        .expect("deserialize (validation happens in validate())");
        let err = config.validate().expect_err("hour >= 24 must fail closed");
        assert!(err.to_string().contains("power.curtailment"));
    }

    #[test]
    fn curtailment_rejects_empty_window() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://solo.ckpool.org:3333"
worker = "worker"

[power.curtailment]
enabled = true
start_hour = 3
end_hour = 3
"#,
        )
        .expect("deserialize");
        let err = config
            .validate()
            .expect_err("empty window (start==end) must fail closed");
        assert!(err.to_string().contains("empty window"));
    }

    #[test]
    fn disabled_curtailment_with_garbage_hours_still_loads() {
        // A disabled section is inert — validation must not reject garbage in
        // a section the operator has explicitly turned off.
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://solo.ckpool.org:3333"
worker = "worker"

[power.curtailment]
enabled = false
start_hour = 99
end_hour = 99
poll_interval_s = 1
"#,
        )
        .expect("deserialize");
        config
            .validate()
            .expect("disabled curtailment section must not fail validation");
    }

    #[test]
    fn legacy_heater_section_maps_into_mode_home() {
        let mut config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://solo.ckpool.org:3333"
worker = "worker"

[heater]
target_watts = 800
night_mode = true
night_start_hour = 22
night_end_hour = 7
night_target_watts = 400
"#,
        )
        .expect("legacy heater section should deserialize");

        config
            .normalize_legacy_fields()
            .expect("legacy heater section should normalize");

        assert_eq!(config.mode.home.target_watts, 800);
        assert!(config.mode.home.night_mode.enabled);
        assert_eq!(config.mode.home.night_mode.start_hour, 22);
        assert_eq!(config.mode.home.night_mode.end_hour, 7);
        assert_eq!(config.mode.home.night_mode.power_reduction_pct, 50);
    }

    #[test]
    fn legacy_mode_active_heater_maps_to_home() {
        let mut config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://solo.ckpool.org:3333"
worker = "worker"

[mode]
active = "heater"
"#,
        )
        .expect("legacy heater mode should deserialize");

        config
            .normalize_legacy_fields()
            .expect("legacy heater mode should normalize");

        assert_eq!(config.mode.active, "home");
    }

    #[test]
    fn network_block_defaults_are_disabled_and_offline() {
        let config = NetworkBlockConfig::default();

        assert!(!config.enabled);
        assert!(!config.public_fallback_enabled);
        assert_eq!(config.request_timeout_ms, 1200);
        assert_eq!(config.cache_ttl_ms, 30000);
        assert_eq!(config.credential_source(), "none");
        config
            .validate()
            .expect("default network block config should be valid");
    }

    #[test]
    fn network_block_rejects_url_embedded_credentials() {
        let config = NetworkBlockConfig {
            enabled: true,
            local_node_rpc_url: "http://user:password@127.0.0.1:8332".to_string(),
            ..NetworkBlockConfig::default()
        };

        let err = config
            .validate()
            .expect_err("embedded RPC credentials must be rejected");

        assert!(err.contains("must not embed credentials"));
        assert_eq!(config.redacted_rpc_url(), "http://127.0.0.1:8332");
    }

    #[test]
    fn mining_pipeline_snapshot_config_defaults_disabled() {
        let config = MiningConfig::default();

        assert!(!config.pipeline_snapshot.enabled);
        assert_eq!(config.pipeline_snapshot.stale_after_ms, 5_000);
    }

    #[test]
    fn mining_serial_device_legacy_resolves_to_single_device() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://solo.ckpool.org:3333"
worker = "worker"

[mining]
serial_device = "/dev/ttyS1"
"#,
        )
        .expect("legacy serial_device should deserialize");

        assert_eq!(
            config.mining.resolved_serial_devices("/dev/ttyS2"),
            vec!["/dev/ttyS1".to_string()]
        );
    }

    #[test]
    fn mining_serial_devices_vector_precedes_legacy_single_device() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://solo.ckpool.org:3333"
worker = "worker"

[mining]
serial_device = "/dev/ttyS2"
serial_devices = ["/dev/ttyS1", "/dev/ttyS3"]
"#,
        )
        .expect("serial_devices should deserialize");

        assert_eq!(
            config.mining.resolved_serial_devices("/dev/ttyS2"),
            vec!["/dev/ttyS1".to_string(), "/dev/ttyS3".to_string()],
            "future dual-chain list must take precedence over legacy serial_device"
        );
    }

    #[test]
    fn mining_serial_devices_validate_empty_and_duplicate_entries() {
        let empty: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://solo.ckpool.org:3333"
worker = "worker"

[mining]
serial_devices = ["/dev/ttyS1", " "]
"#,
        )
        .expect("empty serial_devices entry should deserialize before validate");
        assert!(
            empty
                .validate()
                .unwrap_err()
                .to_string()
                .contains("serial_devices[1]"),
            "validate() must reject empty serial_devices entries"
        );

        let duplicate: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://solo.ckpool.org:3333"
worker = "worker"

[mining]
serial_devices = ["/dev/ttyS1", "/dev/ttyS1"]
"#,
        )
        .expect("duplicate serial_devices entry should deserialize before validate");
        assert!(
            duplicate
                .validate()
                .unwrap_err()
                .to_string()
                .contains("duplicate path"),
            "validate() must reject duplicate serial_devices entries"
        );
    }

    #[test]
    fn serial_device_name_admission_matrix() {
        // Pure matrix for the twin-scope name admission (fold C1-F2):
        // ttyS* always; ttyPS* ONLY under the explicit flag; nothing else ever.
        // (Config layer admits the ttyPS prefix; the topology leaf then admits
        // exactly /dev/ttyPS1 — everything else still fails closed there.)
        for tty in [
            "/dev/ttyS1",
            "/dev/ttyS2",
            "/dev/ttyS3",
            "/dev/ttyS4",
            "/dev/ttyS9",
        ] {
            assert!(MiningConfig::serial_device_name_admitted(tty, false));
            assert!(MiningConfig::serial_device_name_admitted(tty, true));
        }
        assert!(!MiningConfig::serial_device_name_admitted(
            "/dev/ttyPS1",
            false
        ));
        assert!(MiningConfig::serial_device_name_admitted(
            "/dev/ttyPS1",
            true
        ));
        assert!(MiningConfig::serial_device_name_admitted(
            "/dev/ttyPS0",
            true
        ));
        for refused in [
            "/dev/ttyUSB0",
            "/dev/ttyACM0",
            "ttyPS1",
            "ttyS1",
            "/dev/tty",
            "",
        ] {
            assert!(!MiningConfig::serial_device_name_admitted(refused, false));
            assert!(!MiningConfig::serial_device_name_admitted(refused, true));
        }
    }

    #[test]
    fn mining_serial_devices_ttyps_twin_flag_gates_validation() {
        // Fold C1-F2 end-to-end at the config layer. (a) Default: ttyPS
        // entries are refused fail-closed. (b) With DCENT_TWIN_SERIAL_TTYPS=1
        // a ttyPS entry validates. (c) The flag admits only the ttyPS prefix
        // (ttyUSB still refused). (d) Duplicate/empty checks are NOT relaxed.
        let _guard = crate::s19j_hybrid_mining::TWIN_TTYPS_ENV_TEST_LOCK
            .lock()
            .unwrap();

        let ttyps_config = || -> DcentraldConfig {
            toml::from_str(
                r#"
[pool]
url = "stratum+tcp://solo.ckpool.org:3333"
worker = "worker"

[mining]
serial_devices = ["/dev/ttyPS1"]
"#,
            )
            .expect("ttyPS serial_devices should deserialize before validate")
        };

        let refused = ttyps_config().validate().unwrap_err().to_string();
        assert!(
            refused.contains("must be a /dev/ttyS* chain UART path"),
            "default must refuse ttyPS: {refused}"
        );

        std::env::set_var("DCENT_TWIN_SERIAL_TTYPS", "1");
        ttyps_config()
            .validate()
            .expect("twin flag must admit ttyPS1 in serial_devices");

        let usb: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://solo.ckpool.org:3333"
worker = "worker"

[mining]
serial_devices = ["/dev/ttyUSB0"]
"#,
        )
        .expect("ttyUSB serial_devices should deserialize before validate");
        assert!(usb.validate().is_err(), "twin flag must NOT admit ttyUSB");

        let duplicate = ttyps_config_with(r#""/dev/ttyPS1", "/dev/ttyPS1""#);
        assert!(
            duplicate
                .validate()
                .unwrap_err()
                .to_string()
                .contains("duplicate path"),
            "duplicate check must survive the twin flag"
        );
        std::env::remove_var("DCENT_TWIN_SERIAL_TTYPS");
    }

    fn ttyps_config_with(list: &str) -> DcentraldConfig {
        toml::from_str(&format!(
            r#"
[pool]
url = "stratum+tcp://solo.ckpool.org:3333"
worker = "worker"

[mining]
serial_devices = [{list}]
"#
        ))
        .expect("serial_devices list should deserialize before validate")
    }

    #[test]
    fn mining_version_rolling_defaults_flow_through_serde() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://solo.ckpool.org:3333"
worker = "worker"
"#,
        )
        .expect("config without [mining] version rolling fields should deserialize");

        assert!(config.mining.version_rolling);
        assert_eq!(config.mining.version_rolling_mask, 0x1fff_e000);
    }

    #[test]
    fn mining_pipeline_snapshot_config_false_is_accepted() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://solo.ckpool.org:3333"
worker = "worker"

[mining.pipeline_snapshot]
enabled = false
stale_after_ms = 5000
"#,
        )
        .expect("default-off pipeline snapshot config should deserialize");

        config
            .validate()
            .expect("default-off pipeline snapshot config should validate");
    }

    #[test]
    fn mining_pipeline_snapshot_config_enabled_is_accepted_with_positive_stale_window() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://solo.ckpool.org:3333"
worker = "worker"

[mining.pipeline_snapshot]
enabled = true
stale_after_ms = 5000
"#,
        )
        .expect("pipeline snapshot config should deserialize");

        config.validate().expect(
            "enabled pipeline snapshot publisher with a positive stale window should validate",
        );
    }

    #[test]
    fn mining_pipeline_snapshot_config_enabled_rejects_zero_stale_window() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://solo.ckpool.org:3333"
worker = "worker"

[mining.pipeline_snapshot]
enabled = true
stale_after_ms = 0
"#,
        )
        .expect("pipeline snapshot config should deserialize");

        let err = config
            .validate()
            .expect_err("enabled pipeline snapshot publisher needs a nonzero stale window");

        assert!(err
            .to_string()
            .contains("mining.pipeline_snapshot.stale_after_ms must be > 0"));
    }

    #[test]
    fn pool_url_requires_strict_stratum_tcp_scheme() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "solo.ckpool.org:3333"
worker = "worker"
"#,
        )
        .expect("bare pool URL should deserialize before validation");

        let err = config
            .validate()
            .expect_err("bare pool URL must fail at config validation");

        assert!(err.to_string().contains("pool.url is invalid"));
    }

    #[test]
    fn pool_url_rejects_leading_or_trailing_whitespace() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = " stratum+tcp://solo.ckpool.org:3333"
worker = "worker"
"#,
        )
        .expect("whitespace-padded pool URL should deserialize before validation");

        let err = config
            .validate()
            .expect_err("pool URL whitespace must fail at config validation");

        assert!(err.to_string().contains("pool.url is invalid"));
    }

    #[test]
    fn pool_sv2_url_requires_strict_sv2_scheme() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://solo.ckpool.org:3333"
worker = "worker"
sv2_url = "sv2://pool.example.com"
protocol = "auto"
"#,
        )
        .expect("SV2 shortcut should deserialize before validation");

        let err = config
            .validate()
            .expect_err("SV2 shortcut URL must fail at config validation");

        assert!(err.to_string().contains("pool.sv2_url is invalid"));
    }

    #[test]
    fn pool_protocol_sv2_accepts_strict_sv2_primary_url() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum2+tcp://v2.pool.example.com:3336"
worker = "worker"
protocol = "sv2"
"#,
        )
        .expect("strict SV2 primary URL should deserialize");

        config
            .validate()
            .expect("strict SV2 primary URL should validate");
    }

    #[test]
    fn v2_only_refuses_v1_incompatible_backup_pool() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum2+tcp://v2.pool.example.com:3336"
worker = "worker"
protocol = "sv2"

[pool.failover1]
url = "stratum+tcp://v1.backup.example.com:3333"
worker = "backup"
"#,
        )
        .expect("V2Only + V1 backup should deserialize");

        let err = config
            .validate()
            .expect_err("V2Only must refuse a missing/V1-incompatible backup");
        let msg = err.to_string();
        assert!(
            msg.contains("V1-incompatible") || msg.contains("missing an SV2 endpoint"),
            "unexpected refuse text: {msg}"
        );
    }

    #[test]
    #[cfg(not(feature = "datum"))]
    fn datum_protocol_is_refused_fail_closed() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://pool.example.com:3333"
worker = "worker"
protocol = "datum"
"#,
        )
        .expect("DATUM protocol should deserialize before validation");

        // Post-flip law (Z4 D4): the DATUM client exists and is sim-proven,
        // but this daemon build does not compile it (the opt-in `datum`
        // feature is not enabled) — the string is refused fail-closed with
        // the feature named, never silently spoken as V1. (Datum-feature
        // daemon builds pass the naming law by design — the ROUTING law
        // "the string never selects the client" is the stratum router's
        // contract; see the datum-section battery below.)
        let err = config
            .validate()
            .expect_err("datum must not look like a supported protocol here");
        let msg = err.to_string();
        assert!(msg.contains("'datum'"), "unexpected refuse text: {msg}");
        assert!(
            msg.contains("not compiled into this build"),
            "unexpected refuse text: {msg}"
        );
    }

    // ------------------------------------------------------------------
    // Z4 DATUM D4 daemon wiring (2026-11-08) — the [datum] section battery:
    // inert absence, fail-closed partial sections, the SAME
    // validate_datum_contract gate the router runs (exact refusal text),
    // the feature-cut refusal in non-datum builds, and the payout seam.
    // ------------------------------------------------------------------

    /// A complete, contract-valid `[datum]` section body (arbitrary valid
    /// hex keys — no handshake happens at the config layer).
    const DATUM_SECTION_BODY: &str = r#"
[datum]
pool_host = "datum-beta1.mine.ocean.xyz"
pool_port = 28915
pool_static_sign_pk = "0707070707070707070707070707070707070707070707070707070707070707"
pool_static_box_pk = "d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0"
"#;

    /// An ordinary V1 primary pool (the DATUM fallback ladder's ≥1
    /// ordinary V1 backup).
    const ORDINARY_V1_POOL: &str = r#"
[pool]
url = "stratum+tcp://v1.backup.example.com:3333"
worker = "worker"
"#;

    #[test]
    fn datum_section_absent_is_inert_in_every_build() {
        // Absent section: default config validates, no datum path.
        let config: DcentraldConfig = toml::from_str("").expect("empty config parses");
        assert!(
            config.datum.is_none(),
            "absent [datum] must deserialize to None"
        );
        config.validate().expect("absent [datum] is inert");

        // Key-empty present section: parses, is_present false, inert.
        let config: DcentraldConfig =
            toml::from_str("[datum]\n").expect("key-empty [datum] parses");
        let section = config.datum.as_ref().expect("section present");
        assert!(!section.is_present(), "key-empty section is inert");
        config
            .validate()
            .expect("key-empty [datum] configures nothing (inert law)");
    }

    #[test]
    fn datum_section_unknown_keys_are_refused() {
        let err = toml::from_str::<DcentraldConfig>(
            r#"
[datum]
pool_host = "datum-beta1.mine.ocean.xyz"
pool_secret_key = "00"
"#,
        )
        .expect_err("deny_unknown_fields must refuse a phantom [datum] key");
        assert!(
            err.to_string().contains("unknown field"),
            "unexpected parse error: {err}"
        );
    }

    #[test]
    fn datum_section_round_trips_through_save_and_load() {
        let config: DcentraldConfig = toml::from_str(&format!(
            "{ORDINARY_V1_POOL}{DATUM_SECTION_BODY}"
        ))
        .expect("complete datum section parses");
        let text = toml::to_string_pretty(&config).expect("serializes for save");
        assert!(
            text.contains("[datum]"),
            "a configured section must survive the save path: {text}"
        );
        let reloaded: DcentraldConfig = toml::from_str(&text).expect("saved config re-parses");
        assert_eq!(reloaded.datum, config.datum);

        // An absent section stays absent in the save path (no phantom
        // [datum] emitted into operator configs).
        let bare: DcentraldConfig = toml::from_str("").expect("empty config parses");
        let text = toml::to_string_pretty(&bare).expect("serializes");
        assert!(
            !text.contains("[datum]"),
            "absent section must not be written: {text}"
        );
    }

    /// The feature-cut refusal: a present [datum] section in a build
    /// without the `datum` cargo feature refuses to START (mirrors the
    /// refuse_datum_protocol message law — the feature named, the
    /// alternative stated, never a silent ignore).
    #[cfg(not(feature = "datum"))]
    #[test]
    fn datum_section_present_refuses_startup_without_datum_feature() {
        let config: DcentraldConfig = toml::from_str(&format!(
            "{ORDINARY_V1_POOL}{DATUM_SECTION_BODY}"
        ))
        .expect("complete datum section parses before the feature cut");

        let err = config
            .validate()
            .expect_err("a present [datum] section must refuse in a non-datum build");
        let msg = err.to_string();
        assert!(
            msg.contains("[datum] section is not compiled into this build"),
            "unexpected refuse text: {msg}"
        );
        assert!(
            msg.contains("enable the `datum` cargo feature of dcentrald"),
            "the feature must be named: {msg}"
        );
        assert!(
            msg.contains("sim-proven, opt-in"),
            "the honesty clause must ride the refusal: {msg}"
        );
    }

    /// The wired path (datum-feature builds): a contract-valid section
    /// passes the SAME gate the router runs, translates field-for-field,
    /// and reaches `router_datum_config`.
    #[cfg(feature = "datum")]
    #[test]
    fn datum_section_valid_contract_translates_for_the_router() {
        let config: DcentraldConfig = toml::from_str(&format!(
            "{ORDINARY_V1_POOL}{DATUM_SECTION_BODY}"
        ))
        .expect("complete datum section parses");
        let mut config = config;
        config.mining.enabled = false;
        config.validate().expect("valid disabled-mining DATUM configuration");

        let datum = config
            .router_datum_config()
            .expect("present section translates");
        assert_eq!(datum.pool_host.as_deref(), Some("datum-beta1.mine.ocean.xyz"));
        assert_eq!(datum.pool_port, Some(28915));
        assert!(
            datum.pool_static_sign_pk.as_deref().is_some_and(|k| k.len() == 64),
            "sign key carried verbatim"
        );
        assert_eq!(datum.fallback_stint_secs, None, "unset stint stays None");

        // The section parses into the pinned identity (the trust anchor).
        datum
            .pool_identity()
            .expect("validated sections carry a parseable pinned identity");

        // An absent section never reaches the router.
        let bare: DcentraldConfig = toml::from_str("").expect("empty config parses");
        assert!(bare.router_datum_config().is_none());
    }

    /// The startup gate is `validate_datum_contract` with its EXACT text:
    /// quota is a V1 pool-group law — quota+datum refuses at startup.
    #[cfg(feature = "datum")]
    #[test]
    fn datum_gate_refuses_quota_with_the_stratum_text() {
        let config: DcentraldConfig = toml::from_str(&format!(
            r#"
[pool]
url = "stratum+tcp://v1.backup.example.com:3333"
worker = "worker"
routing_mode = "quota"

[pool.failover1]
url = "stratum+tcp://v1.backup2.example.com:3333"
worker = "worker2"
{DATUM_SECTION_BODY}"#
        ))
        .expect("quota + datum parses before the gate");
        let err = config
            .validate()
            .expect_err("quota routing must refuse a DATUM primary");
        let msg = err.to_string();
        assert!(
            msg.contains(
                "DATUM primary refused: routing_mode='quota' cannot be combined with a \
                 DATUM primary"
            ),
            "the gate's exact refusal text must ride the startup error: {msg}"
        );
    }

    /// The ≥1 ordinary V1 backup law: an all-SV2 pool list refuses at
    /// startup (the fallback ladder is part of the DATUM safety contract).
    #[cfg(feature = "datum")]
    #[test]
    fn datum_gate_refuses_missing_ordinary_v1_backup() {
        let config: DcentraldConfig = toml::from_str(&format!(
            r#"
[pool]
url = "stratum+tcp://v1.primary.example.com:3333"
worker = "worker"
sv2_url = "stratum2+tcp://v2.primary.example.com:3336"
{DATUM_SECTION_BODY}"#
        ))
        .expect("SV2-only pools + datum parses before the gate");
        let err = config
            .validate()
            .expect_err("no ordinary V1 backup must refuse at startup");
        assert!(
            err.to_string().contains(
                "requires at least one ordinary Stratum V1 backup"
            ),
            "the gate's exact backup-law text: {err}"
        );
    }

    /// Fail-closed completeness: a partially configured section (host
    /// without port) is refused at startup by the same gate, naming the
    /// missing field — a half-configured trust anchor never reaches the
    /// wire.
    #[cfg(feature = "datum")]
    #[test]
    fn datum_gate_refuses_partial_sections_fail_closed() {
        let config: DcentraldConfig = toml::from_str(&format!(
            r#"
{ORDINARY_V1_POOL}
[datum]
pool_host = "datum-beta1.mine.ocean.xyz"
"#
        ))
        .expect("partial section parses before the gate");
        let err = config
            .validate()
            .expect_err("host without port must refuse at startup");
        assert!(
            err.to_string()
                .contains("datum.pool_port is required when a [datum] section is configured"),
            "the gate names the missing field: {err}"
        );
    }

    /// The pinned pool identity must parse (32-byte hex, both keys) —
    /// wrong-length keys are refused, never truncated or padded.
    #[cfg(feature = "datum")]
    #[test]
    fn datum_gate_refuses_malformed_pinned_identity() {
        let config: DcentraldConfig = toml::from_str(&format!(
            r#"
{ORDINARY_V1_POOL}
[datum]
pool_host = "datum-beta1.mine.ocean.xyz"
pool_port = 28915
pool_static_sign_pk = "0707"
pool_static_box_pk = "d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0"
"#
        ))
        .expect("malformed identity parses before the gate");
        let err = config
            .validate()
            .expect_err("a wrong-length pinned key must refuse at startup");
        assert!(
            err.to_string().contains("pinned pool identity is malformed"),
            "the gate's identity text: {err}"
        );
    }

    /// The V2Only conflict law: `protocol='sv2'/'v2'` selects the SV2
    /// client while the section selects the DATUM path — refused, never
    /// resolved silently.
    #[cfg(feature = "datum")]
    #[test]
    fn datum_gate_refuses_v2only_conflict() {
        let config: DcentraldConfig = toml::from_str(&format!(
            r#"
[pool]
url = "stratum2+tcp://v2.primary.example.com:3336"
worker = "worker"
protocol = "sv2"
{DATUM_SECTION_BODY}"#
        ))
        .expect("V2Only + datum parses before the gate");
        let err = config
            .validate()
            .expect_err("V2Only must not combine with a [datum] section");
        let msg = err.to_string();
        assert!(
            msg.contains("cannot be combined with protocol='sv2'/'v2' (V2Only selects the SV2 client)"),
            "the gate's exact V2Only-conflict text: {msg}"
        );
    }

    /// The payout seam (pool_address): held for the D5 mining-config
    /// wiring; a payout address with NO datum primary would translate to
    /// an inert section (silently dead operator intent) — refused
    /// fail-closed instead.
    #[cfg(feature = "datum")]
    #[test]
    fn datum_payout_address_requires_a_datum_primary() {
        let config: DcentraldConfig = toml::from_str(&format!(
            r#"
{ORDINARY_V1_POOL}
[datum]
pool_address = "bc1qexamplepayoutaddress0000000000000000000000"
"#
        ))
        .expect("payout-only section parses before the gate");
        let err = config
            .validate()
            .expect_err("pool_address without a datum primary must refuse");
        assert!(
            err.to_string()
                .contains("[datum].pool_address is set but the DATUM primary is not configured"),
            "the payout-seam refusal text: {err}"
        );
    }

    /// A complete section WITH the payout address validates — the seam is
    /// additive, carried on the daemon config (wallet-shaped: never
    /// logged raw; masked per dcentrald-common/wallet_mask).
    #[cfg(feature = "datum")]
    #[test]
    fn datum_payout_address_rides_a_complete_section() {
        let config: DcentraldConfig = toml::from_str(&format!(
            r#"
{ORDINARY_V1_POOL}
[datum]
pool_host = "datum-beta1.mine.ocean.xyz"
pool_port = 28915
pool_static_sign_pk = "0707070707070707070707070707070707070707070707070707070707070707"
pool_static_box_pk = "d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0"
pool_address = "bc1qexamplepayoutaddress0000000000000000000000"
"#
        ))
        .expect("complete section with payout parses");
        let mut config = config;
        config.mining.enabled = true;
        let error = config.validate().expect_err("DATUM has no production template source");
        assert!(error.to_string().contains("transport-only"));
        config.mining.enabled = false;
        config.validate().expect("disabled mining retains the configured payout");
    }

    #[test]
    fn explicit_stop_on_disconnect_requires_a_runtime_owner() {
        let config: DcentraldConfig = toml::from_str(
            "[hash_on_disconnect]\npolicy = 'stop_on_disconnect'\n",
        )
        .unwrap();
        let error = config.validate_for_platform(false, false).unwrap_err();
        assert!(error.to_string().contains("stop_on_disconnect is unsupported"));
    }

    #[test]
    fn home_pool_override_refuses_unknown_payout_but_keeps_legacy_placeholders() {
        let mut config: DcentraldConfig = toml::from_str("[mode]\nactive = 'home'\n").unwrap();
        assert!(config.validate_for_platform(false, false).is_ok());
        config.mode.home.pool.url = "stratum+tcp://solo.ckpool.org:3333".into();
        config.mode.home.pool.worker = "dcentos-home".into();
        config.mode.home.pool.password = "x".into();
        assert!(config.validate_for_platform(false, false).is_ok());

        config.mode.home.pool.worker = "operator.payout".into();
        let error = config.validate_for_platform(false, false).unwrap_err();
        assert!(error.to_string().contains("[mode.home.pool] cannot route mining"));
        config.mode.active = "standard".into();
        assert!(config.validate_for_platform(false, false).is_ok());
    }

    #[test]
    fn hash_on_disconnect_policy_defaults_to_keep_last_job() {
        let config: DcentraldConfig = toml::from_str("[hash_on_disconnect]\nenabled = false\n")
            .expect("legacy enabled-only block should deserialize");
        assert_eq!(
            config.hash_on_disconnect.policy,
            HashOnDisconnectPolicy::KeepLastJob
        );
        assert!(!config.hash_on_disconnect.enabled);
        config
            .validate()
            .expect("keep_last_job + enabled=false must still load (V1 mining unchanged)");
    }

    #[test]
    fn hash_on_disconnect_pool_requested_is_refused() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[hash_on_disconnect]
policy = "pool_requested"
"#,
        )
        .expect("pool_requested should deserialize then fail validation");

        let err = config
            .validate()
            .expect_err("pool_requested is not implemented");
        assert!(err.to_string().contains("not implemented"));
    }

    #[test]
    fn hashboard_x21_aes_config_is_accepted_without_embedded_key() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[hashboard]
eeprom_parser = "x21_aes"
decoded_reference_file = "/etc/dcentos/hashboard_decoded.json"
"#,
        )
        .expect("x21_aes hashboard config should deserialize");

        assert_eq!(config.hashboard.eeprom_parser, "x21_aes");
        assert!(config.hashboard.eeprom_key_file.is_none());
        config
            .validate()
            .expect("x21_aes parser selector should validate without a bundled key");
    }

    #[test]
    fn unknown_hashboard_eeprom_parser_is_rejected() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[hashboard]
eeprom_parser = "hidden_luxos_key"
"#,
        )
        .expect("unknown parser should deserialize then fail validation");

        let err = config
            .validate()
            .expect_err("unknown hashboard parser must fail closed");
        assert!(err.to_string().contains("hashboard.eeprom_parser"));
    }

    #[test]
    fn s19k_platform_section_parses_under_deny_unknown_fields() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[platform]
target = "am3-aml-s19k"
board_target = "am3-s19k"
"#,
        )
        .expect("S19k [platform] section must deserialize");
        assert_eq!(config.platform.target.as_deref(), Some("am3-aml-s19k"));
        assert_eq!(config.platform.board_target.as_deref(), Some("am3-s19k"));
        let host = include_str!("../../dcentrald_s19k.toml");
        let mut cfg: DcentraldConfig = toml::from_str(host).expect("host toml parse");
        cfg.normalize_legacy_fields().unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.platform.target.as_deref(), Some("am3-aml-s19k"));
        assert_eq!(cfg.platform.board_target.as_deref(), Some("am3-s19k"));
        assert!(!cfg.mining_start_enabled());
        let err = toml::from_str::<DcentraldConfig>(
            r#"
[platform]
target = "am3-aml-s19k"
bogus_safety_flag = true
"#,
        )
        .expect_err("unknown platform keys fail closed");
        let msg = err.to_string();
        assert!(msg.contains("bogus_safety_flag") || msg.contains("unknown field"));
    }

    #[test]
    fn s19k_psu_template_fields_are_schema_valid() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[psu]
model = "APW121215f"
power_target_w = 754
power_step_w = 300
hashrate_target_ths = 120.0
hashrate_step_ths = 11.0
"#,
        )
        .expect("S19k per-board PSU defaults should deserialize");

        assert_eq!(config.psu.model, "APW121215f");
        assert_eq!(config.psu.power_target_w, Some(754));
        assert_eq!(config.psu.hashrate_target_ths, Some(120.0));
        config
            .validate()
            .expect("S19k PSU template fields should validate");
    }

    #[test]
    fn autotune_is_off_unless_explicitly_requested() {
        const FACTORY: &str = include_str!(
            "../../../br2_external_dcentos/board/zynq/rootfs-overlay/etc/dcentrald.toml"
        );
        let mut factory: toml::Table = toml::from_str(FACTORY).unwrap();
        let mining = factory.get_mut("mining").unwrap().as_table_mut().unwrap();
        mining.insert("model".into(), "s9".into());
        let mining_enabled = mining["enabled"].as_bool().unwrap();
        factory.remove("autotuner");

        let path = std::env::temp_dir().join(format!("dcent-d19-{}.toml", std::process::id()));
        for (settings, expected) in [
            (None, false),
            (Some("target_mode = \"efficiency\""), false),
            (Some("enabled = false"), false),
            (Some("enabled = true"), true),
        ] {
            let mut config = factory.clone();
            if let Some(settings) = settings {
                config.insert("autotuner".into(), toml::Value::Table(settings.parse().unwrap()));
            }
            std::fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
            let loaded = DcentraldConfig::load(path.to_str().unwrap());
            std::fs::remove_file(&path).unwrap();
            let loaded = loaded.expect("load S9 factory configuration");
            assert_eq!(loaded.autotuner.enabled, expected, "{settings:?}");
            assert!(!loaded.autotuner.voltage_optimization);
            assert!(!loaded.autotuner.dvfs_enabled);
            assert!(!loaded.autotuner.power_target_voltage_actuation);
            assert_eq!(loaded.mining.model.as_deref(), Some("s9"));
            assert_eq!(loaded.mining.enabled, mining_enabled);
            assert_eq!(loaded.thermal.fan_max_pwm, 30);
        }
    }

    /// Track 1 hard host parse gate: `dcentrald_s19k.toml` must load through
    /// the STRICT loader with typed identity-only `[platform]`
    /// (`target`/`board_target`) plus FS markers at runtime. Mining stays off.
    #[test]
    fn dcentrald_s19k_toml_parses_without_platform() {
        const S19K: &str = include_str!("../../dcentrald_s19k.toml");
        assert!(
            S19K.lines().any(|l| l.trim() == "[platform]"),
            "dcentrald_s19k.toml must ship typed [platform] identity"
        );
        let mut cfg: DcentraldConfig =
            toml::from_str(S19K).expect("dcentrald_s19k.toml must parse as DcentraldConfig");
        cfg.normalize_legacy_fields()
            .expect("dcentrald_s19k.toml normalize");
        cfg.validate().expect("dcentrald_s19k.toml validate");
        assert_eq!(cfg.mining.model.as_deref(), Some("s19k"));
        assert_eq!(cfg.mining.serial_chip_type.as_deref(), Some("BM1366"));
        assert_eq!(cfg.mining.serial_chip_count, Some(77));
        assert!(!cfg.mining.enabled);
        assert!(!cfg.mining_start_enabled());
        assert!(!cfg.autotuner.enabled, "D19 ships S19k autotuning off");
        assert_eq!(cfg.platform.target(), Some("am3-aml-s19k"));
        assert_eq!(cfg.platform.board_target(), Some("am3-s19k"));
    }

    /// am3-s19kpro overlay `/etc/dcentrald.toml` must also parse with typed
    /// identity-only `[platform]` (same schema gate as the host trial template).
    #[test]
    fn am3_s19kpro_overlay_dcentrald_toml_parses_without_platform_mining_disabled() {
        const OVERLAY: &str = include_str!(
            "../../../br2_external_dcentos/board/amlogic/am3-s19kpro/rootfs-overlay/etc/dcentrald.toml"
        );
        assert!(
            OVERLAY.lines().any(|l| l.trim() == "[platform]"),
            "am3-s19kpro overlay must ship typed [platform] identity"
        );
        let mut cfg: DcentraldConfig =
            toml::from_str(OVERLAY).expect("am3-s19kpro overlay etc/dcentrald.toml must parse");
        cfg.normalize_legacy_fields().expect("overlay normalize");
        cfg.validate().expect("overlay validate");
        assert_eq!(cfg.mining.model.as_deref(), Some("s19k"));
        assert_eq!(cfg.mining.serial_chip_type.as_deref(), Some("BM1366"));
        assert_eq!(cfg.mining.serial_chip_count, Some(77));
        assert!(
            cfg.mining.enabled,
            "A7 ships mining.enabled = true while empty pool keeps the image idle"
        );
        assert!(cfg.pool.url.is_empty());
        assert!(!cfg.mining_start_enabled());
        assert!(!cfg.autotuner.enabled, "D19 ships S19k autotuning off");
        assert_eq!(cfg.platform.target(), Some("am3-aml-s19k"));
        assert_eq!(cfg.platform.board_target(), Some("am3-s19k"));
    }

    /// T21 remains management-only, but its baked configuration must survive
    /// the strict schema loader rather than silently forcing generic fallback.
    #[test]
    fn am3_t21_overlay_is_schema_valid_but_mining_disabled() {
        const OVERLAY: &str = include_str!(
            "../../../br2_external_dcentos/board/amlogic/am3-t21/rootfs-overlay/etc/dcentrald.toml"
        );
        let mut cfg: DcentraldConfig =
            toml::from_str(OVERLAY).expect("am3-t21 overlay must match DcentraldConfig schema");
        cfg.normalize_legacy_fields().expect("T21 normalize");
        cfg.validate()
            .expect("T21 management-only config validates");
        assert!(!cfg.mining_start_enabled());
        assert_eq!(cfg.mining.model.as_deref(), Some("t21"));
        assert_eq!(cfg.mining.serial_chip_type.as_deref(), Some("BM1368"));
        assert_eq!(cfg.mining.serial_chip_count, Some(108));
        assert_eq!(cfg.platform.target(), Some("am3-aml-t21"));
        assert_eq!(cfg.platform.board_target(), Some("am3-t21"));

        const TOPOLOGY: &str =
            include_str!("../../dcentrald-silicon-profiles/src/hashboard_topology_v1_22_0.json");
        let topology: serde_json::Value =
            serde_json::from_str(TOPOLOGY).expect("desk topology registry must remain valid JSON");
        let mut t21_profiles: Vec<(&str, &str, u64, u64)> = topology["boards"]
            .as_array()
            .expect("desk topology registry must contain boards")
            .iter()
            .filter_map(|row| {
                let sku = row.get("sku")?.as_str()?;
                if !matches!(sku, "BHB68701" | "BHB68703") {
                    return None;
                }
                Some((
                    sku,
                    row.get("provenance")?.as_str()?,
                    row.pointer("/chain/chains_per_unit")?.as_u64()?,
                    row.pointer("/chain/chips_per_chain")?.as_u64()?,
                ))
            })
            .collect();
        t21_profiles.sort_unstable();
        assert_eq!(
            t21_profiles,
            vec![
                ("BHB68701", "desk_jig_db_experimental", 3, 108),
                ("BHB68703", "desk_jig_db_experimental", 3, 108),
            ]
        );

        const VNISH: &str =
            include_str!("../../dcentrald-silicon-profiles/src/vnish_thermal_matrix_1_2_7.json");
        let vnish: serde_json::Value =
            serde_json::from_str(VNISH).expect("VNish thermal registry must remain valid JSON");
        let mut vnish_t21_profiles: Vec<(&str, &str, u64, u64)> = vnish["models"]
            .as_array()
            .expect("VNish thermal registry must contain models")
            .iter()
            .filter_map(|row| {
                if row.get("model_code")?.as_str()? != "t21"
                    || row.get("marketing_name")?.as_str()? != "Antminer T21"
                {
                    return None;
                }
                Some((
                    row.get("btm_model")?.as_str()?,
                    row.get("provenance")?.as_str()?,
                    row.get("chains_per_unit")?.as_u64()?,
                    row.get("chips_per_chain")?.as_u64()?,
                ))
            })
            .collect();
        vnish_t21_profiles.sort_unstable();
        assert_eq!(
            vnish_t21_profiles,
            vec![
                ("BHB68701", "desk_vnish_firmware_experimental", 3, 108),
                ("BHB68701-", "desk_vnish_firmware_experimental", 3, 108),
                ("BHB68703", "desk_vnish_firmware_experimental", 3, 108),
            ]
        );
        assert!(
            t21_profiles
                .iter()
                .chain(vnish_t21_profiles.iter())
                .all(|(_, _, _, count)| Some(*count as u8) == cfg.mining.serial_chip_count),
            "disabled T21 hint must match every selected non-authorizing desk row"
        );
    }

    /// Unknown keys under typed `[platform]` still fail closed (CE finding #1:
    /// no phantom safety flags). Identity-only target/board_target remain valid.
    #[test]
    fn platform_section_unknown_keys_fail_closed() {
        let err = toml::from_str::<DcentraldConfig>(
            r#"
[platform]
target = "am3-aml-s19k"
board_target = "am3-s19k"
phantom_safety_flag = true
"#,
        )
        .expect_err("unknown keys under [platform] must fail closed");
        let msg = err.to_string();
        assert!(
            msg.contains("phantom_safety_flag") || msg.contains("unknown field"),
            "unexpected error for unknown [platform] key: {msg}"
        );
    }

    /// Track 1 host parse: both S19k trial + am3-s19kpro overlay tomls must
    /// deserialize under deny_unknown_fields with mining.enabled = false and
    /// typed identity-only `[platform]` (target/board_target).
    #[test]
    fn s19k_host_and_overlay_tomls_parse_with_mining_disabled() {
        const HOST: &str = include_str!("../../dcentrald_s19k.toml");
        const OVERLAY: &str = include_str!(
            "../../../br2_external_dcentos/board/amlogic/am3-s19kpro/rootfs-overlay/etc/dcentrald.toml"
        );
        assert!(
            HOST.lines().any(|l| l.trim() == "[platform]"),
            "host toml must contain typed [platform] section"
        );
        assert!(
            OVERLAY.lines().any(|l| l.trim() == "[platform]"),
            "overlay toml must contain typed [platform] section"
        );
        let host: DcentraldConfig =
            toml::from_str(HOST).expect("dcentrald_s19k.toml must parse as DcentraldConfig");
        assert!(
            !host.mining.enabled,
            "host mining.enabled must stay false for Track 1"
        );
        assert_eq!(host.platform.target(), Some("am3-aml-s19k"));
        assert_eq!(host.platform.board_target(), Some("am3-s19k"));
        host.validate()
            .expect("dcentrald_s19k.toml should validate after parse");
        let overlay: DcentraldConfig =
            toml::from_str(OVERLAY).expect("am3-s19kpro overlay dcentrald.toml must parse");
        assert!(
            overlay.mining.enabled && !overlay.mining_start_enabled(),
            "product overlay must wait for a configured pool"
        );
        assert_eq!(overlay.platform.target(), Some("am3-aml-s19k"));
        assert_eq!(overlay.platform.board_target(), Some("am3-s19k"));
        overlay
            .validate()
            .expect("am3-s19kpro overlay dcentrald.toml should validate after parse");
    }

    // Inject the platform into actual config validation without mutating the
    // process environment or enabling laboratory behavior in a release test.
    fn with_platform_clamp<R>(platform: (bool, bool), f: impl FnOnce() -> R) -> R {
        struct Restore(Option<(bool, bool)>);
        impl Drop for Restore {
            fn drop(&mut self) { TEST_PLATFORM_CLAMP.with(|value| value.set(self.0)); }
        }
        let _restore = Restore(TEST_PLATFORM_CLAMP.with(|value| value.replace(Some(platform))));
        f()
    }
    fn with_forced_am2_clamp<R>(f: impl FnOnce() -> R) -> R { with_platform_clamp((false, true), f) }
    fn with_forced_am1_s9_clamp<R>(f: impl FnOnce() -> R) -> R { with_platform_clamp((true, false), f) }

    #[test]
    fn bm1396_signed_predecessor_voltage_normalizes_only_for_exact_native_identity() {
        let identity = std::env::temp_dir().join(format!(
            "dcentrald-bm1396-config-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&identity).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(identity.clone());
        let path = identity.join("dcentrald.toml");
        let path_str = path.to_str().unwrap();
        let t17e = include_str!("../../configs/beta/am2-t17e-baked-default.toml")
            .replacen("voltage_mv = 0", "voltage_mv = 20000", 1);
        let s17e = include_str!("../../configs/beta/am2-s17e-baked-default.toml")
            .replacen("voltage_mv = 0", "voltage_mv = 20000", 1);
        let (t17e, s17e) = (t17e.as_str(), s17e.as_str());
        let set_marker = |name: &str, value: &str| {
            std::fs::write(identity.join(name), value).unwrap();
        };
        let load = || DcentraldConfig::load_with_board_identity(path_str, &identity);
        set_marker("board_family", "am2\n");
        set_marker("platform", "zynq-bm1396-stock\n");

        with_forced_am2_clamp(|| {
            for (target, own, sibling) in
                [("am2-t17e", t17e, s17e), ("am2-s17e", s17e, t17e)]
            {
                set_marker("board_target", target);
                std::fs::write(&path, own).unwrap();
                let loaded = load().unwrap();
                assert_eq!(loaded.mining.voltage_mv, 0);
                assert!(
                    loaded.mining.enabled,
                    "A7 ships mining.enabled = true while empty pool keeps the image idle"
                );
                assert!(!loaded.mining_start_enabled());
                assert_eq!(std::fs::read_to_string(&path).unwrap(), own);
                std::fs::write(&path, sibling).unwrap();
                assert!(load().is_err(), "cannot load sibling profile as {target}");
            }

            set_marker("board_target", "am2-t17e");
            for changed in [
                t17e.replace("\"BM1396\"", "\"BM1398\""),
                t17e.replace("serial_chip_count = 78", "serial_chip_count = 135"),
                t17e.replace("voltage_mv = 20000", "voltage_mv = 20001"),
            ] {
                std::fs::write(&path, changed).unwrap();
                assert!(load().is_err());
            }

            std::fs::write(&path, t17e).unwrap();
            set_marker("platform", "zynq-bm3-am2");
            assert!(load().is_err());
            set_marker("platform", "zynq-bm1396-stock");
            set_marker("board_family", "am3");
            assert!(load().is_err());
            set_marker("board_family", "am2");

            std::fs::remove_file(identity.join("board_target")).unwrap();
            let missing = load().unwrap_err();
            assert!(!load_error_is_definitely_absent(&missing));
            assert!(missing.to_string().contains("requires the board_target marker"));

            set_marker("board_target", "am2-s19pro");
            set_marker("platform", "zynq-bm3-am2");
            std::fs::write(&path, "[mining]\nvoltage_mv = 14501\n").unwrap();
            let ceiling = load().unwrap_err();
            assert!(ceiling.to_string().contains("chip-rail ceiling 14500"));
        });
    }

    // SmartSwitch pool-failover toggle (matrix §7 #2 / §6 SmartSwitch row).
    // Pins the default-off config plumbing of `[pool].smart_failover_enabled`
    // (threads into `StratumConfig::smart_failover_enabled` at every
    // stratum-client construction site). A config that omits the key MUST
    // default to false (existing behavior byte-identical); an explicit
    // `true` MUST round-trip so the daemon can opt in.

    #[test]
    fn am1_s9_voltage_ceiling_rejects_nonsense_before_runtime_clamp() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://public-pool.io:21496"
worker = "worker"

[mining]
enabled = false
voltage_mv = 15000
"#,
        )
        .expect("S9 over-voltage config must deserialize before validation");

        let err = with_forced_am1_s9_clamp(|| {
            config
                .validate()
                .expect_err("am1-s9 voltage_mv > 9400 must be refused")
                .to_string()
        });
        assert!(
            err.contains("am1-s9 PIC16 chip-rail ceiling"),
            "error should name the S9 ceiling, got: {err}"
        );
        assert!(
            err.contains("9400"),
            "error should include the exact 9400 mV boundary, got: {err}"
        );
    }

    #[test]
    fn am1_s9_voltage_ceiling_allows_boundary_and_default() {
        let boundary: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://public-pool.io:21496"
worker = "worker"

[mining]
enabled = false
voltage_mv = 9400
"#,
        )
        .expect("S9 boundary config must deserialize");

        with_forced_am1_s9_clamp(|| {
            boundary
                .validate()
                .expect("am1-s9 voltage_mv exactly 9400 mV must validate");

            let default_auto: DcentraldConfig =
                toml::from_str("").expect("empty config must deserialize");
            default_auto
                .validate()
                .expect("voltage_mv=0 auto-detect must remain valid on am1-s9");
        });
    }

    #[test]
    fn smart_failover_defaults_off_when_absent() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://public-pool.io:21496"
worker = ""
"#,
        )
        .expect("config without smart_failover_enabled must deserialize");
        assert!(
            !config.pool.smart_failover_enabled,
            "SmartSwitch must default OFF when [pool].smart_failover_enabled is absent"
        );
    }

    #[test]
    fn smart_failover_parses_explicit_true() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://public-pool.io:21496"
worker = ""
smart_failover_enabled = true
"#,
        )
        .expect("config with smart_failover_enabled = true must deserialize");
        assert!(
            config.pool.smart_failover_enabled,
            "explicit [pool].smart_failover_enabled = true must round-trip"
        );
    }

    //  difficulty flag: `[pool].honor_fractional_difficulty`.
    // Pins the default-off plumbing (config-robust2 conventions: the strict
    // `deny_unknown_fields` [pool] section now knows the key; absence MUST
    // default to false — wire behavior byte-identical to the pre-flag daemon;
    // an explicit `true` MUST round-trip and thread into StratumConfig at the
    // build_stratum_config construction site).
    #[test]
    fn honor_fractional_difficulty_defaults_false_when_absent() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://public-pool.io:21496"
worker = ""
"#,
        )
        .expect("config without honor_fractional_difficulty must deserialize");
        assert!(
            !config.pool.honor_fractional_difficulty,
            "fractional honoring must default OFF when [pool].honor_fractional_difficulty is absent"
        );
    }

    #[test]
    fn honor_fractional_difficulty_parses_explicit_true_and_threads_to_stratum() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://public-pool.io:21496"
worker = ""
honor_fractional_difficulty = true
"#,
        )
        .expect("config with honor_fractional_difficulty = true must deserialize");
        assert!(
            config.pool.honor_fractional_difficulty,
            "explicit [pool].honor_fractional_difficulty = true must round-trip"
        );

        let stratum = build_stratum_config(
            &config,
            crate::config::stratum_donation_config(&config.donation),
            false,
            false,
        );
        assert!(
            stratum.honor_fractional_difficulty,
            "flag must thread into StratumConfig::honor_fractional_difficulty"
        );

        // And the default path stays false end to end.
        let default_config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://public-pool.io:21496"
worker = ""
"#,
        )
        .expect("default config must deserialize");
        let default_stratum = build_stratum_config(
            &default_config,
            crate::config::stratum_donation_config(&default_config.donation),
            false,
            false,
        );
        assert!(
            !default_stratum.honor_fractional_difficulty,
            "absent flag must stay false through build_stratum_config"
        );
    }

    #[test]
    fn am2_voltage_clamp_refuses_above_14500_mv() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://public-pool.io:21496"
worker = ""

[mining]
enabled = false
frequency_mhz = 525
voltage_mv = 15000
"#,
        )
        .expect("config with voltage_mv=15000 must deserialize before validation");

        let err = with_forced_am2_clamp(|| {
            config
                .validate()
                .expect_err("am2 voltage_mv > 14500 must be refused")
        });

        let msg = err.to_string();
        assert!(
            msg.contains("14500") && msg.contains("15000"),
            "am2 clamp error must cite both the limit and the offending value; got: {}",
            msg
        );
        assert!(
            msg.contains("dsPIC") || msg.contains("BHB42xxx"),
            "am2 clamp error must explain the hardware envelope; got: {}",
            msg
        );
    }

    #[test]
    fn am2_voltage_clamp_accepts_14500_mv_boundary() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://public-pool.io:21496"
worker = ""

[mining]
enabled = false
frequency_mhz = 525
voltage_mv = 14500
"#,
        )
        .expect("voltage_mv at the 14500 boundary must deserialize");

        with_forced_am2_clamp(|| {
            config
                .validate()
                .expect("voltage_mv exactly at 14500 mV is allowed on am2")
        });
    }

    #[test]
    fn am2_voltage_clamp_accepts_proven_13700_mv() {
        // 13700 mV is the proven am2 chip-rail target (Loki-mod XIL milestone
        // + .139 cold-boot init). Must always be accepted.
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://public-pool.io:21496"
worker = ""

[mining]
enabled = false
frequency_mhz = 525
voltage_mv = 13700
"#,
        )
        .expect("13700 mV config must deserialize");

        with_forced_am2_clamp(|| {
            config
                .validate()
                .expect("voltage_mv=13700 is the proven am2 chip-rail target and must validate")
        });
    }

    #[test]
    fn am2_voltage_clamp_inactive_when_not_am2() {
        // Without `DCENT_FORCE_AM2_VOLTAGE_CLAMP=1` (and on a non-am2 host
        // like the Windows dev box where /etc/dcentos/board_family does not
        // exist), the wider 5000-20000 mV envelope is the only gate. This
        // test serves as a regression-pin: do NOT make the am2 clamp
        // platform-agnostic; S9 (9.1 V chip rail) and am3 (~13.7 V via a
        // different topology) are out of scope and have their own envelopes.

        // Skip if running on an actual am2 image (board_family file present).
        let on_am2_image = std::fs::read_to_string("/etc/dcentos/board_family")
            .map(|s| s.trim().eq_ignore_ascii_case("am2"))
            .unwrap_or(false);
        if on_am2_image {
            // We're on a Buildroot-baked am2 image; the clamp will fire even
            // without the env override. This is the correct production
            // behavior — skip the negative test rather than mutate prod
            // identity files. (The other 3 tests cover the positive path.)
            return;
        }

        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://public-pool.io:21496"
worker = "worker"

[mining]
enabled = false
voltage_mv = 14800
"#,
        )
        .expect("14800 mV config must deserialize");

        // 14800 is below the wide 20000 ceiling and above the am2 14500
        // ceiling. With the am2 clamp inactive, validate() should succeed.
        config
            .validate()
            .expect("voltage_mv=14800 must validate on non-am2 hosts (wide 5000-20000 envelope)");
    }

    #[test]
    fn am2_baked_default_config_passes_voltage_clamp_and_safety_invariants() {
        // Phase 4B (2026-05-15): the baked default config installed at
        // /etc/dcentrald.toml on every am2-s19jpro Buildroot image. Must
        // pass the schema, the am2 voltage clamp, and ship with the EE
        // Finding 5 invariants intact.
        let config_text = include_str!("../../configs/dcentrald_s19jpro_am2_baked_default.toml");
        let mut config: DcentraldConfig = toml::from_str(config_text)
            .expect("am2 baked default config must deserialize against the schema");
        config
            .normalize_legacy_fields()
            .expect("am2 baked default must normalize cleanly");
        with_forced_am2_clamp(|| {
            config
                .validate()
                .expect("am2 baked default must pass validate() incl. am2 voltage clamp")
        });

        // Invariants the post-build.sh shell gates also enforce — duplicated
        // here as a Rust-side regression-pin against a future edit that
        // accidentally relaxes the EE Finding 5 safety envelope.
        assert!(
            config.mining.voltage_mv <= 14_500,
            "baked default mining.voltage_mv ({}) must stay <= 14500 mV am2 ceiling",
            config.mining.voltage_mv
        );
        assert_eq!(
            config.mining.voltage_mv, 13_700,
            "baked default must ship the proven 13700 mV am2 chip-rail target"
        );
        assert!(
            config.thermal.fan_max_pwm <= 30,
            "baked default thermal.fan_max_pwm ({}) must stay <= 30 (home fan-cap ceiling)",
            config.thermal.fan_max_pwm
        );
        assert_eq!(
            config.thermal.dangerous_temp_c, 80,
            "baked default dangerous_temp_c must match the proven Am2ThermalSupervisor threshold"
        );
        assert_eq!(
            config.thermal.supervisor.min_fans, 3,
            "am2 baked default must require at least 3 working fans when the thermal supervisor is active"
        );
        assert!(
            !config.hash_on_disconnect.enabled,
            "baked default hash_on_disconnect.enabled must be false for home/unattended safety"
        );
        assert_eq!(
            config.hash_on_disconnect.policy,
            HashOnDisconnectPolicy::KeepLastJob,
            "V1 hash-on-disconnect policy stays keep_last_job; enabled=false is not LuxOS work-cut"
        );
        assert!(
            config.mining.enabled && !config.mining_start_enabled(),
            "baked default must wait for an owner pool"
        );
        assert!(
            config.watchdog.enabled,
            "baked default watchdog.enabled must be true (workspace SAFETY rule)"
        );
        assert!(
            config.pool.url.trim().is_empty() && config.pool.worker.trim().is_empty(),
            "baked default pool.url/pool.worker must be empty — operator configures them"
        );
        // [power.psu_override] ships disabled (stock APW12 assumption). Operator
        // with a Loki-removed unit flips this via /data/dcentrald.toml.
        let psu_override = config
            .power
            .psu_override
            .as_ref()
            .expect("baked default must declare [power.psu_override] block (Loki-bypass path)");
        assert!(
            !psu_override.enabled,
            "baked default [power.psu_override].enabled must be false (stock APW12 assumed)"
        );
    }

    #[test]
    fn am2_chain4_native_fixture_satisfies_exact_serial_watchdog_contract() {
        let config_text = include_str!("../../configs/dcentrald_s19jpro_am2_chain4_native.toml");
        let mut config: DcentraldConfig = toml::from_str(config_text)
            .expect("AM2 chain4 native fixture must deserialize against the live schema");
        config
            .normalize_legacy_fields()
            .expect("AM2 chain4 native fixture must normalize cleanly");
        with_forced_am2_clamp(|| {
            config
                .validate()
                .expect("AM2 chain4 native fixture must pass the AM2 safety envelope")
        });

        assert_eq!(config.mining.model.as_deref(), Some("s19jpro"));
        assert_eq!(config.mining.serial_chip_count, Some(126));
        assert!(!config.mining.passthrough);
        assert!(
            config.watchdog.enabled,
            "exact BM1362 direct serial must never ship an opt-out watchdog fixture"
        );
        assert!(config.watchdog.timeout_s >= 10);
        assert!(config.watchdog.kick_interval_s > 0);
        assert!(config.watchdog.kick_interval_s < config.watchdog.timeout_s);
        assert!(!config.hash_on_disconnect.enabled);
    }

    #[test]
    fn am2_baked_defaults_pin_four_fan_supervisor_floor() {
        for (label, config_text) in [
            (
                "am2-s19jpro",
                include_str!("../../configs/dcentrald_s19jpro_am2_baked_default.toml"),
            ),
            (
                "am2-s19pro",
                include_str!("../../configs/dcentrald_s19pro_am2_baked_default.toml"),
            ),
            (
                "am2-s17pro",
                include_str!("../../configs/dcentrald_s17pro_am2_baked_default.toml"),
            ),
        ] {
            let mut config: DcentraldConfig = toml::from_str(config_text)
                .unwrap_or_else(|err| panic!("{label} baked config must deserialize: {err}"));
            config
                .normalize_legacy_fields()
                .unwrap_or_else(|err| panic!("{label} baked config must normalize: {err}"));
            with_forced_am2_clamp(|| {
                config
                    .validate()
                    .unwrap_or_else(|err| panic!("{label} baked config must validate: {err}"))
            });

            assert!(
                config.thermal.supervisor.enabled,
                "{label} must enable the conservative supervisor by default"
            );
            assert_eq!(
                config.thermal.supervisor.min_fans, 3,
                "{label} must pin the am2 four-fan quorum to 3"
            );
        }
    }

    #[test]
    fn expanded_antminer_runtime_configs_parse_validate_and_stay_management_only() {
        for (label, config_text, model, chip_type, chip_count) in [
            (
                "s15",
                include_str!("../../configs/dcentrald_s15.toml"),
                "s15",
                "BM1391",
                Some(60),
            ),
            (
                "t15",
                include_str!("../../configs/dcentrald_t15.toml"),
                "t15",
                "BM1391",
                None,
            ),
            (
                "s17",
                include_str!("../../configs/dcentrald_s17.toml"),
                "s17",
                "BM1397",
                Some(48),
            ),
            (
                "s17pro",
                include_str!("../../configs/dcentrald_s17pro.toml"),
                "s17pro",
                "BM1397",
                Some(48),
            ),
            (
                "s17plus",
                include_str!("../../configs/dcentrald_s17plus.toml"),
                "s17+",
                // 2026-08-03: promoted to the registered BM1397 driver.
                "BM1397",
                Some(65),
            ),
            (
                "t17",
                include_str!("../../configs/dcentrald_t17.toml"),
                "t17",
                "BM1397",
                Some(30),
            ),
            (
                "t17plus",
                include_str!("../../configs/dcentrald_t17plus.toml"),
                "t17+",
                // 2026-08-03: promoted to the registered BM1397 driver.
                "BM1397",
                Some(44),
            ),
            (
                "t19",
                include_str!("../../configs/dcentrald_t19.toml"),
                "t19",
                "BM1398",
                None,
            ),
        ] {
            let mut config: DcentraldConfig = toml::from_str(config_text)
                .unwrap_or_else(|err| panic!("{label} runtime config must deserialize: {err}"));
            config
                .normalize_legacy_fields()
                .unwrap_or_else(|err| panic!("{label} runtime config must normalize: {err}"));
            with_forced_am2_clamp(|| {
                config
                    .validate()
                    .unwrap_or_else(|err| panic!("{label} runtime config must validate: {err}"))
            });

            assert_eq!(config.mining.model.as_deref(), Some(model));
            assert_eq!(config.mining.serial_chip_type.as_deref(), Some(chip_type));
            assert_eq!(config.mining.serial_chip_count, chip_count);
            if matches!(label, "s15" | "t15") {
                assert_eq!(config.mining.frequency_mhz, 0);
                assert_eq!(config.mining.voltage_mv, 0);
                assert_eq!(
                    config.mining.serial_device, None,
                    "BM1391 control-board endpoint is not held"
                );
            }
            assert!(
                !config.mining_start_enabled(),
                "{label} template must stay management-only"
            );
            assert!(
                config.thermal.fan_max_pwm <= 30,
                "{label} template must preserve the home fan cap"
            );
        }
    }

    #[test]
    fn s17pro_baked_default_uses_per_chain_chip_count() {
        let config_text = include_str!("../../configs/dcentrald_s17pro_am2_baked_default.toml");
        let mut config: DcentraldConfig =
            toml::from_str(config_text).expect("S17 Pro baked default must deserialize");
        config
            .normalize_legacy_fields()
            .expect("S17 Pro baked default must normalize");
        with_forced_am2_clamp(|| {
            config
                .validate()
                .expect("S17 Pro baked default must validate")
        });

        assert_eq!(config.mining.model.as_deref(), Some("s17pro"));
        assert_eq!(config.mining.serial_chip_type.as_deref(), Some("BM1397"));
        assert_eq!(
            config.mining.serial_chip_count,
            Some(48),
            "serial_chip_count is chips per chain, not the 144-chip unit total"
        );
    }

    #[test]
    fn s21xp_runtime_config_uses_dedicated_bm1370_geometry() {
        let config_text = include_str!("../../dcentrald_s21xp.toml");
        let mut config: DcentraldConfig =
            toml::from_str(config_text).expect("S21 XP runtime config must deserialize");
        config
            .normalize_legacy_fields()
            .expect("S21 XP runtime config must normalize");
        config
            .validate()
            .expect("S21 XP runtime config must validate");

        assert_eq!(config.mining.model.as_deref(), Some("s21xp"));
        assert_eq!(config.mining.serial_chip_type.as_deref(), Some("BM1370"));
        assert_eq!(
            config.mining.serial_chip_count,
            Some(91),
            "S21 XP must not ride S21 Pro's 65-chip row"
        );
        assert!(!config.mining_start_enabled());
    }

    #[test]
    fn am2_xil_config_passes_am2_voltage_clamp() {
        // End-to-end: load the proven XIL config from disk, simulate an am2
        // platform via the env-var override, and confirm the full validate()
        // pipeline succeeds. Regression-pins the milestone-config layout
        // (voltage_mv=13700, the 525 MHz traced PLL, fan_max_pwm=30, etc.)
        // against the new am2 voltage clamp.
        let config_text = include_str!("../../configs/dcentrald_s19jpro_xil.toml");
        let mut config: DcentraldConfig =
            toml::from_str(config_text).expect("XIL config must deserialize against the schema");
        config
            .normalize_legacy_fields()
            .expect("XIL config must normalize");

        with_forced_am2_clamp(|| {
            config
                .validate()
                .expect("XIL config must pass am2 voltage clamp at validate()")
        });

        assert_eq!(config.mining.voltage_mv, 13_700);
        assert!(
            config.mining.voltage_mv <= 14_500,
            "XIL voltage_mv must stay <= am2 14500 mV ceiling"
        );
    }

    #[test]
    fn s19jpro_xil_config_loads_and_round_trips_psu_override() {
        let config_text = include_str!("../../configs/dcentrald_s19jpro_xil.toml");
        let mut config: DcentraldConfig =
            toml::from_str(config_text).expect("XIL config should match the config schema");

        config
            .normalize_legacy_fields()
            .expect("XIL config should normalize cleanly");
        config.validate().expect("XIL config should validate");

        // Home-quiet + first-proof invariants the XIL bring-up depends on.
        assert_eq!(
            config.thermal.fan_max_pwm, 30,
            "XIL is a home unit — the fan ceiling must stay capped at PWM 30"
        );
        assert_eq!(
            config.thermal.dangerous_temp_c, 80,
            "XIL dangerous-temp threshold feeds the am2 thermal supervisor fail-closed gate"
        );
        assert_eq!(
            config.mining.voltage_mv, 13_700,
            "voltage_mv is the per-chain dsPIC chip-rail target — never the PSU rail"
        );
        assert_eq!(
            config.mining.frequency_mhz, 525,
            "XIL first-proof profile pins the RE-traced BM1362 525 MHz PLL condition"
        );

        let psu_override = config
            .power
            .psu_override
            .as_ref()
            .expect("XIL config should declare power.psu_override");
        assert!(
            !psu_override.enabled,
            "first XIL bring-up keeps the Loki board in place with psu_override disabled"
        );
        assert_eq!(psu_override.model, "APW3");
        assert!((psu_override.voltage_v - 12.8).abs() < 0.0001);

        let round_tripped_text =
            toml::to_string_pretty(&config).expect("XIL config should serialize");
        let round_tripped: DcentraldConfig =
            toml::from_str(&round_tripped_text).expect("serialized XIL config should deserialize");
        let round_tripped_override = round_tripped
            .power
            .psu_override
            .as_ref()
            .expect("round-tripped XIL config should preserve power.psu_override");
        assert!(!round_tripped_override.enabled);
        assert_eq!(round_tripped_override.model, "APW3");
        assert!((round_tripped_override.voltage_v - 12.8).abs() < 0.0001);
    }

    // ---- F4 + F5 (2026-05-17, .25 first-boot dcentrald-down rootcause) ------
    //
    // F4: post-build.sh bakes the conservative
    // dcentrald_s19jpro_xil_baked_default.toml (mining-disabled-until-
    // configured) as /etc/dcentrald/xil_override.toml — NOT the
    // .109-specific dcentrald_s19jpro_xil_override.toml runtime.
    //
    // F5: a fresh/unconfigured am2 unit has mining_start_enabled()==false
    // → main.rs parks it in management-only mode (no PIC preflight, no
    // crash). After the operator configures a pool + enables mining,
    // mining_start_enabled()==true.

    /// F4: the BAKED am2 first-boot default ships conservative
    /// (mining-disabled, no pool) so the F5 gate makes a fresh unit
    /// management-only by config — WHILE keeping the brick-safe
    /// [power.psu_override] enabled=true (the .109 Loki invariant).
    #[test]
    fn am2_xil_baked_default_is_conservative_but_brick_safe() {
        let config_text = include_str!("../../configs/dcentrald_s19jpro_xil_baked_default.toml");
        let mut config: DcentraldConfig =
            toml::from_str(config_text).expect("F4 baked default must match the config schema");
        config
            .normalize_legacy_fields()
            .expect("F4 baked default must normalize");
        with_forced_am2_clamp(|| {
            config
                .validate()
                .expect("F4 baked default must pass validate() incl. am2 voltage clamp")
        });

        // --- F5 precondition: a fresh unit must NOT auto-start mining ---
        assert!(
            config.mining.enabled,
            "A7 baked default must be enabled for a later pool save"
        );
        assert!(
            config.pool.url.trim().is_empty() && config.pool.worker.trim().is_empty(),
            "F4 baked default must ship NO pool (operator configures via wizard)"
        );
        assert!(
            !config.mining_start_enabled(),
            "F5: a fresh am2 unit on the baked default must have \
             mining_start_enabled()==false → management-only first boot, \
             no PIC preflight, no crash"
        );

        // --- BRICK-SAFETY INVARIANT: psu_override stays enabled=true ---
        let psu_override = config
            .power
            .psu_override
            .as_ref()
            .expect("F4 baked default must declare [power.psu_override]");
        assert!(
            psu_override.enabled,
            "BRICK-SAFETY: F4 baked default [power.psu_override].enabled \
             MUST be true — enabled=false + Loki present + APW3 takes the \
             Apw121215a path which self-disables the rail in ~30s once the \
             operator enables mining (the .109 Loki invariant). F4 makes the \
             .109 POOL/WORKER opt-in, it does NOT remove the brick-safe override"
        );
        assert_eq!(psu_override.model, "APW3");
        assert!((psu_override.voltage_v - 12.8).abs() < 0.0001);

        // --- Home-safety knobs match the proven .109 run ---
        assert_eq!(config.mining.voltage_mv, 13_700);
        assert!(config.mining.voltage_mv <= 14_500);
        assert!(config.thermal.fan_max_pwm <= 30);
        assert_eq!(config.thermal.dangerous_temp_c, 80);
        assert!(!config.hash_on_disconnect.enabled);
        assert!(
            config.watchdog.enabled,
            "baked production image: HW watchdog ON by default"
        );
    }

    /// F5: once the operator configures a pool AND enables mining,
    /// `mining_start_enabled()` flips true so the s19j-hybrid arm runs the
    /// real (proven .109) mining bring-up — i.e. F5 only suppresses
    /// cold-boot on an *unconfigured* unit, it does not break the milestone
    /// path.
    #[test]
    fn am2_xil_baked_default_starts_mining_once_operator_configures() {
        let config_text = include_str!("../../configs/dcentrald_s19jpro_xil_baked_default.toml");
        let mut config: DcentraldConfig =
            toml::from_str(config_text).expect("F4 baked default must deserialize");

        assert!(
            !config.mining_start_enabled(),
            "precondition: fresh unit is management-only"
        );

        // Operator completes the wizard: sets a pool + enables mining.
        config.pool.url = "stratum+tcp://public-pool.io:21496".to_string();
        config.pool.worker = "bc1qexampleexampleexampleexample.s19jpro".to_string();

        assert!(
            config.mining_start_enabled(),
            "F5: after the operator configures a pool + enables mining, \
             mining_start_enabled() must be true so the proven .109 \
             bring-up path runs (F5 must NOT permanently disable mining)"
        );
        // The brick-safe override is still in force for that real run.
        assert!(config.power.psu_override.as_ref().unwrap().enabled);
    }

    /// The .109 milestone runtime config (still the operator-opt-in /tmp
    /// overlay file) is UNCHANGED by F4
    /// and remains directly selectable: it carries the pool/worker +
    /// mining.enabled=true so `mining_start_enabled()` is true (the F5 gate
    /// does NOT suppress an explicitly-configured run).
    #[test]
    fn am2_xil_109_override_runtime_still_selectable() {
        let config_text = include_str!("../../configs/dcentrald_s19jpro_xil_override.toml");
        let config: DcentraldConfig = toml::from_str(config_text)
            .expect(".109 override runtime config must still deserialize");

        assert!(
            config.mining.enabled,
            ".109 override runtime keeps mining.enabled=true (the proven path)"
        );
        assert!(
            config.has_configured_pool(),
            ".109 override runtime keeps its public-pool.io worker"
        );
        assert!(
            config.mining_start_enabled(),
            "the .109 milestone path stays directly runnable — F4/F5 only \
             changed which file is BAKED as the default, not this opt-in file"
        );
        let psu_override = config
            .power
            .psu_override
            .as_ref()
            .expect(".109 override runtime declares [power.psu_override]");
        assert!(
            psu_override.enabled,
            ".109 override runtime keeps [power.psu_override].enabled=true \
             (brick-safe Loki path — )"
        );
        assert_eq!(psu_override.model, "APW3");
        assert!((psu_override.voltage_v - 12.8).abs() < 0.0001);
    }

    /// LOKI-L1 (2026-11-05) — the S19 Slim bare-APW3 fleet seed: a unit
    /// booted from it lands in the full software-only posture WITHOUT
    /// expert knowledge (audit §5 Wave L1 "fleet-default promotion") and
    /// the whole file must keep satisfying the validate() interlock.
    #[test]
    fn s19_slim_bare_apw3_seed_is_the_software_only_fleet_posture() {
        use super::psu_override_psu_voltage_mv_conflicts;

        let config_text = include_str!("../../configs/dcentrald_s19_slim_bare_apw3.toml");
        let mut config: DcentraldConfig =
            toml::from_str(config_text).expect("slim bare-apw3 seed must deserialize");
        config
            .normalize_legacy_fields()
            .expect("slim seed must normalize");
        config
            .validate()
            .expect("slim seed must satisfy the LOKI-L1 interlock");

        let ovr = config
            .power
            .psu_override
            .as_ref()
            .expect("seed bakes the override ON");
        assert!(ovr.enabled, "fleet-default promotion: no refusal-to-mine default");
        assert_eq!(ovr.model, "APW3");
        assert!((ovr.voltage_v - 12.8).abs() < 0.0001, "declared modded-APW3 rail");
        assert_eq!(
            ovr.no_smbus_peer, Some(true),
            "zero smart-PSU bytes: the probe hard-skip is baked"
        );
        assert_eq!(
            ovr.psu_hardware_variant,
            Some(PsuHardwareVariant::BareApw3),
            "the typed chassis fact is declared"
        );
        // Dataset row "S19 Loki (2 boards) ~1400W, 110V: Yes".
        assert_eq!(config.power.max_watts, 1400);
        // Home posture: PWM-30 cap.
        assert_eq!(config.thermal.fan_max_pwm, 30);
        // LOKI-L3 pending: the tuner stays off on the fixed rail.
        assert!(!config.autotuner.enabled, "autotuner off until the fixed-rail law");
        // EE-LOKI-002 stays quiet on this seed ([psu].voltage_mv is
        // aligned with the declared fixed rail, not the 15200 default).
        assert!(!psu_override_psu_voltage_mv_conflicts(ovr, config.psu.voltage_mv));
        assert!(
            config.mining_start_enabled(),
            "a commissioned fleet unit must mine out of the box"
        );
    }

    // -----------------------------------------------------------------------
    // R1 — am2 low-idle fan command: ThermalConfig.fan_idle_pwm
    //
    // -----------------------------------------------------------------------

    /// The default idle PWM is the low home-idle command (10) and is kept in
    /// lockstep with `dcentrald_hal::fan::PWM_QUIET_BOOT`. AM2/XIL acoustic
    /// proof still requires tach/RPM/operator confirmation.
    #[test]
    fn fan_idle_pwm_default_is_pwm_quiet_boot() {
        use super::ThermalConfig;
        assert_eq!(
            ThermalConfig::default().fan_idle_pwm,
            dcentrald_hal::fan::PWM_QUIET_BOOT,
            "fan_idle_pwm default must equal PWM_QUIET_BOOT (10)"
        );
        assert_eq!(ThermalConfig::default().fan_idle_pwm, 10);
    }

    /// A TOML that omits `fan_idle_pwm` under `[thermal]` gets the safe
    /// default via serde, and the default config validates clean.
    #[test]
    fn fan_idle_pwm_serde_default_and_validates() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://solo.ckpool.org:3333"
worker = "worker"
"#,
        )
        .expect("config without [thermal] should deserialize");
        assert_eq!(
            config.thermal.fan_idle_pwm, 10,
            "missing fan_idle_pwm must default to 10 via serde"
        );
        config
            .validate()
            .expect("default fan_idle_pwm (10) must pass validate()");
    }

    /// validate() fail-closes when fan_idle_pwm > fan_max_pwm (clamps DOWN
    /// by refusing to start — never raises the cap).
    #[test]
    fn fan_idle_pwm_above_fan_max_is_rejected() {
        let mut config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://solo.ckpool.org:3333"
worker = "worker"

[thermal]
fan_max_pwm = 20
fan_idle_pwm = 25
"#,
        )
        .expect("config should deserialize");
        config.normalize_legacy_fields().ok();
        let err = config
            .validate()
            .expect_err("fan_idle_pwm (25) > fan_max_pwm (20) must be rejected");
        assert!(
            err.to_string().contains("fan_idle_pwm") && err.to_string().contains("fan_max_pwm"),
            "error must name both fields, got: {err}"
        );
    }

    /// validate() fail-closes when fan_idle_pwm > PWM_SAFETY_MAX (30) even
    /// when fan_max_pwm permits it (fan_max_pwm=40 ≥ idle=35, so the
    /// fan_idle≤fan_max check passes — the absolute home cap is what stops
    /// it). This isolates the PWM_SAFETY_MAX clause specifically.
    #[test]
    fn fan_idle_pwm_above_safety_max_is_rejected() {
        let mut config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://solo.ckpool.org:3333"
worker = "worker"

[thermal]
fan_max_pwm = 40
fan_idle_pwm = 35
"#,
        )
        .expect("config should deserialize");
        config.normalize_legacy_fields().ok();
        let err = config
            .validate()
            .expect_err("fan_idle_pwm (35) > PWM_SAFETY_MAX (30) must be rejected");
        assert!(
            err.to_string().contains("fan_idle_pwm") && err.to_string().contains("PWM_SAFETY_MAX"),
            "error must cite PWM_SAFETY_MAX, got: {err}"
        );
    }

    /// fan_idle_pwm == fan_max_pwm == PWM_SAFETY_MAX (boundary) is accepted.
    #[test]
    fn fan_idle_pwm_at_boundary_is_accepted() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://solo.ckpool.org:3333"
worker = "worker"

[thermal]
fan_max_pwm = 30
fan_idle_pwm = 30
"#,
        )
        .expect("config should deserialize");
        config
            .validate()
            .expect("fan_idle_pwm == fan_max_pwm == 30 (boundary) must validate");
    }

    /// The three shipped XIL configs each carry `fan_idle_pwm = 10` and pass
    /// the full validate() pipeline (regression-pins the config wiring).
    #[test]
    fn xil_configs_carry_fan_idle_pwm_10() {
        for (name, text) in [
            (
                "baked_default",
                include_str!("../../configs/dcentrald_s19jpro_xil_baked_default.toml"),
            ),
            (
                "xil",
                include_str!("../../configs/dcentrald_s19jpro_xil.toml"),
            ),
            (
                "override",
                include_str!("../../configs/dcentrald_s19jpro_xil_override.toml"),
            ),
        ] {
            let mut config: DcentraldConfig = toml::from_str(text)
                .unwrap_or_else(|e| panic!("XIL config {name} must deserialize: {e}"));
            config
                .normalize_legacy_fields()
                .unwrap_or_else(|e| panic!("XIL config {name} must normalize: {e}"));
            assert_eq!(
                config.thermal.fan_idle_pwm, 10,
                "XIL config {name} must declare fan_idle_pwm = 10"
            );
            with_forced_am2_clamp(|| {
                config
                    .validate()
                    .unwrap_or_else(|e| panic!("XIL config {name} must validate: {e}"));
            });
        }
    }

    // 2026-05-22 (XIL `a lab unit` recovery, Layer 3) — config-knob regression pins.
    //
    // A TOML config that omits the 3 new knobs MUST deserialize with the
    // canonical defaults:
    //   am2_post_eeprom_dspic_grace_ms = 2000
    //   am2_dspic_warmup_before_get_version = true
    //   am2_fan_gate_before_pic = true
    //
    // A TOML config that explicitly sets all three values MUST round-trip.

    #[test]
    fn xil25_consolidated_fix_knobs_default_when_absent() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://public-pool.io:21496"
worker = ""
"#,
        )
        .expect("config without xil knobs must deserialize with defaults");
        assert_eq!(
            config.mining.am2_post_eeprom_dspic_grace_ms, 2000,
            "am2_post_eeprom_dspic_grace_ms must default to 2000 ms (4× BraiinsOS RESET_DELAY)"
        );
        assert!(
            config.mining.am2_dspic_warmup_before_get_version,
            "am2_dspic_warmup_before_get_version must default to true"
        );
        assert!(
            config.mining.am2_fan_gate_before_pic,
            "am2_fan_gate_before_pic must default to true"
        );
    }

    #[test]
    fn xil25_consolidated_fix_knobs_round_trip_explicit_values() {
        let config: DcentraldConfig = toml::from_str(
            r#"
[pool]
url = "stratum+tcp://public-pool.io:21496"
worker = ""

[mining]
am2_post_eeprom_dspic_grace_ms = 5000
am2_dspic_warmup_before_get_version = false
am2_fan_gate_before_pic = false
"#,
        )
        .expect("explicit xil knob values must round-trip");
        assert_eq!(config.mining.am2_post_eeprom_dspic_grace_ms, 5000);
        assert!(!config.mining.am2_dspic_warmup_before_get_version);
        assert!(!config.mining.am2_fan_gate_before_pic);
    }

    #[test]
    fn xil25_consolidated_fix_knobs_default_via_struct_default() {
        // Programmatic Default impl matches the serde default fns.
        let cfg = MiningConfig::default();
        assert_eq!(cfg.am2_post_eeprom_dspic_grace_ms, 2000);
        assert!(cfg.am2_dspic_warmup_before_get_version);
        assert!(cfg.am2_fan_gate_before_pic);
    }

    // -----------------------------------------------------------------
    //  (2026-05-22, CE §5 hardening) — am2_post_eeprom_dspic_grace_ms
    // clamp behavioral tests (QA §10 CI-5 + CI-10).
    //
    // The clamp lives in `DcentraldConfig::validate()` and refuses values
    // above 10_000 ms (10 s safety ceiling). Value 0 is permitted
    // (disables the grace sleep).
    // -----------------------------------------------------------------

    fn parse_with_grace_ms(value: &str) -> Result<DcentraldConfig, String> {
        let toml_text = format!(
            r#"
[pool]
url = "stratum+tcp://public-pool.io:21496"
worker = "test"

[mining]
am2_post_eeprom_dspic_grace_ms = {value}
"#
        );
        let config: DcentraldConfig =
            toml::from_str(&toml_text).map_err(|e| format!("deserialize: {e}"))?;
        config.validate().map(|_| config).map_err(|e| e.to_string())
    }

    #[test]
    fn am2_post_eeprom_grace_ms_zero_is_permitted() {
        // Value 0 = "disable the grace sleep entirely (legacy timing)".
        let cfg = parse_with_grace_ms("0").expect("0 must validate (disables grace)");
        assert_eq!(cfg.mining.am2_post_eeprom_dspic_grace_ms, 0);
    }

    #[test]
    fn am2_post_eeprom_grace_ms_default_2000_validates() {
        // Default TOML (knob absent) validates and produces 2000 ms.
        let toml_text = r#"
[pool]
url = "stratum+tcp://public-pool.io:21496"
worker = "test"
"#;
        let config: DcentraldConfig =
            toml::from_str(toml_text).expect("default config must deserialize");
        assert_eq!(config.mining.am2_post_eeprom_dspic_grace_ms, 2000);
        config.validate().expect("default config must validate");
    }

    #[test]
    fn am2_post_eeprom_grace_ms_at_ceiling_10000_is_accepted() {
        // Exactly at the boundary (inclusive upper bound).
        let cfg = parse_with_grace_ms("10000").expect("10000 ms (the ceiling) must validate");
        assert_eq!(cfg.mining.am2_post_eeprom_dspic_grace_ms, 10_000);
    }

    #[test]
    fn am2_post_eeprom_grace_ms_just_above_ceiling_rejected() {
        // 10_001 ms is the first rejected value — proves the boundary is
        // inclusive at 10_000 and exclusive above.
        let err = parse_with_grace_ms("10001")
            .expect_err("10001 ms must be rejected by the Wave-23 clamp");
        assert!(
            err.contains("am2_post_eeprom_dspic_grace_ms"),
            "error must name the offending field; got: {err}"
        );
        assert!(
            err.contains("10_000") || err.contains("10000"),
            "error must cite the 10_000 ms safety ceiling; got: {err}"
        );
    }

    #[test]
    fn am2_post_eeprom_grace_ms_typo_2000000_rejected() {
        // The motivating CE §5 typo: `2000000` (2_000 s) — exactly what
        // the DoS-prevention clamp must reject.
        let err = parse_with_grace_ms("2000000")
            .expect_err("2000000 ms (2_000 s — operator typo) must be rejected");
        assert!(
            err.contains("am2_post_eeprom_dspic_grace_ms"),
            "error must name the field; got: {err}"
        );
    }

    #[test]
    fn am2_post_eeprom_grace_ms_u64_max_rejected() {
        // Pathological value — must fail closed (not stall the daemon).
        let err =
            parse_with_grace_ms(&u64::MAX.to_string()).expect_err("u64::MAX ms must be rejected");
        assert!(
            err.contains("am2_post_eeprom_dspic_grace_ms"),
            "error must name the field; got: {err}"
        );
    }

    // -----------------------------------------------------------------
    //  (2026-05-22, EE-LOKI-001) — PsuOverride serde-contract tests
    // for the new operator-declared `no_smbus_peer` and
    // `psu_hardware_variant` fields. Both default `None`; missing fields
    // produce byte-identical TOML serialization to pre- configs.
    // -----------------------------------------------------------------

    #[test]
    fn psu_override_no_smbus_peer_defaults_none_when_absent() {
        let toml_text = r#"
[pool]
url = "stratum+tcp://public-pool.io:21496"
worker = "test"

[power.psu_override]
enabled = true
model = "APW3"
voltage_v = 12.8
"#;
        let cfg: DcentraldConfig =
            toml::from_str(toml_text).expect("legacy psu_override must still deserialize");
        let ovr = cfg.power.psu_override.expect("override block must exist");
        assert_eq!(
            ovr.no_smbus_peer, None,
            "no_smbus_peer must default to None"
        );
        assert_eq!(
            ovr.psu_hardware_variant, None,
            "psu_hardware_variant must default to None"
        );
    }

    #[test]
    fn psu_override_no_smbus_peer_round_trips_true() {
        let toml_text = r#"
[pool]
url = "stratum+tcp://public-pool.io:21496"
worker = "test"

[power.psu_override]
enabled = true
model = "APW3"
voltage_v = 12.8
no_smbus_peer = true
psu_hardware_variant = "bare-apw3"
"#;
        let cfg: DcentraldConfig =
            toml::from_str(toml_text).expect("Wave-23 psu_override must deserialize");
        let serialized = toml::to_string_pretty(&cfg).expect("must serialize");
        let ovr = cfg.power.psu_override.expect("override block must exist");
        assert_eq!(ovr.no_smbus_peer, Some(true));
        assert_eq!(ovr.psu_hardware_variant, Some(PsuHardwareVariant::BareApw3));
        // LOKI-L1 wire pin: the typed enum serializes back to the EXACT
        // legacy string so existing TOML/JSON surfaces stay byte-identical.
        assert!(
            serialized.contains("psu_hardware_variant = \"bare-apw3\""),
            "typed variant must serialize to the canonical kebab string; got:\n{serialized}"
        );
    }

    #[test]
    fn psu_override_psu_hardware_variant_round_trip_loki() {
        let toml_text = r#"
[pool]
url = "stratum+tcp://public-pool.io:21496"
worker = "test"

[power.psu_override]
enabled = true
model = "APW3"
voltage_v = 12.8
psu_hardware_variant = "loki"
"#;
        let cfg: DcentraldConfig = toml::from_str(toml_text).expect("loki variant must parse");
        let serialized = toml::to_string_pretty(&cfg).expect("must serialize");
        let ovr = cfg.power.psu_override.expect("override block must exist");
        assert_eq!(ovr.psu_hardware_variant, Some(PsuHardwareVariant::Loki));
        assert_eq!(ovr.no_smbus_peer, None);
        // LOKI-L1 wire pin (byte-identical for existing Loki-IN units).
        assert!(
            serialized.contains("psu_hardware_variant = \"loki\""),
            "typed variant must serialize to the canonical string; got:\n{serialized}"
        );
    }

    #[test]
    fn psu_override_psu_hardware_variant_round_trip_stock_apw12() {
        // Wizard scenario (c): stock APW12, enabled = false. The variant
        // parses fine and validate() must NOT refuse it (no interlock for
        // stock — the smart-APW auto-detect branch is the canonical path).
        let toml_text = r#"
[pool]
url = "stratum+tcp://public-pool.io:21496"
worker = "test"

[power.psu_override]
enabled = false
model = "APW12"
voltage_v = 15.2
psu_hardware_variant = "stock-apw12"
"#;
        let mut cfg: DcentraldConfig =
            toml::from_str(toml_text).expect("stock-apw12 variant must parse");
        cfg.validate().expect("stock-apw12 + disabled must validate");
        let serialized = toml::to_string_pretty(&cfg).expect("must serialize");
        let ovr = cfg.power.psu_override.expect("override block must exist");
        assert_eq!(ovr.psu_hardware_variant, Some(PsuHardwareVariant::StockApw12));
        assert!(ovr.psu_hardware_variant.is_some_and(|v| !v.is_fixed_rail()));
        assert!(
            serialized.contains("psu_hardware_variant = \"stock-apw12\""),
            "typed variant must serialize to the canonical string; got:\n{serialized}"
        );
    }

    #[test]
    fn psu_override_psu_hardware_variant_parse_is_case_insensitive_and_recanonicalizes() {
        // A hand-edited "Loki" / "BARE-APW3" parses (the .25 fingerprint
        // predicates apply eq_ignore_ascii_case leniency to the stamp file;
        // the TOML surface now matches it) and always re-serializes to the
        // canonical lowercase spelling.
        let toml_text = r#"
[pool]
url = "stratum+tcp://public-pool.io:21496"
worker = "test"

[power.psu_override]
enabled = true
model = "APW3"
voltage_v = 12.8
psu_hardware_variant = "Loki"
"#;
        let cfg: DcentraldConfig = toml::from_str(toml_text).expect("case-insensitive parse");
        let serialized = toml::to_string_pretty(&cfg).expect("must serialize");
        let ovr = cfg.power.psu_override.expect("override block must exist");
        assert_eq!(ovr.psu_hardware_variant, Some(PsuHardwareVariant::Loki));
        assert!(
            serialized.contains("psu_hardware_variant = \"loki\""),
            "serialization must recanonicalize to lowercase; got:\n{serialized}"
        );
    }

    #[test]
    fn psu_override_unknown_psu_hardware_variant_is_refused_with_reason() {
        // LOKI-L1: the declared variant is a chassis fact — a typo'd
        // declaration must fail config load loudly (never silently run the
        // smart-APW path on a declared non-smart chassis).
        let toml_text = r#"
[pool]
url = "stratum+tcp://public-pool.io:21496"
worker = "test"

[power.psu_override]
enabled = true
model = "APW3"
voltage_v = 12.8
psu_hardware_variant = "loki-kit"
"#;
        let err = toml::from_str::<DcentraldConfig>(toml_text)
            .expect_err("unknown variant string must be refused");
        let msg = err.to_string();
        assert!(
            msg.contains("unknown psu_hardware_variant") && msg.contains("bare-apw3"),
            "error must name the field and the allowed values; got: {msg}"
        );
    }

    // -----------------------------------------------------------------
    // LOKI-L1 (2026-11-05) — the variant interlock refusal matrix + the
    // EE-LOKI-002 conflict predicate (audit §5 Wave L1).
    // -----------------------------------------------------------------

    fn l1_override_config(
        variant: Option<PsuHardwareVariant>,
        enabled: bool,
        no_smbus_peer: Option<bool>,
    ) -> DcentraldConfig {
        let mut cfg = DcentraldConfig::management_only_default();
        cfg.power.psu_override = Some(PsuOverride {
            enabled,
            model: "APW3".to_string(),
            voltage_v: 12.8,
            no_smbus_peer,
            psu_hardware_variant: variant,
        });
        cfg
    }

    #[test]
    fn loki_l1_interlock_refuses_declared_fixed_rail_variant_with_override_disabled() {
        // loki + enabled=false — refuses (would silently sit at the
        // refusal-to-mine smart-APW default the EE review flagged).
        let err = l1_override_config(Some(PsuHardwareVariant::Loki), false, None)
            .validate()
            .expect_err("loki + disabled must refuse");
        let msg = err.to_string();
        assert!(
            msg.contains("\"loki\"") && msg.contains("enabled = true"),
            "error must name the variant and the fix; got: {msg}"
        );
        // bare-apw3 + enabled=false — same refusal.
        let err = l1_override_config(Some(PsuHardwareVariant::BareApw3), false, Some(true))
            .validate()
            .expect_err("bare-apw3 + disabled must refuse");
        assert!(
            err.to_string().contains("enabled = true"),
            "got: {err}"
        );
    }

    #[test]
    fn loki_l1_interlock_refuses_bare_apw3_without_no_smbus_peer() {
        // bare-apw3 (probe must be hard-skipped — no peer exists at 0x10).
        for no_smbus_peer in [None, Some(false)] {
            let err = l1_override_config(Some(PsuHardwareVariant::BareApw3), true, no_smbus_peer)
                .validate()
                .expect_err("bare-apw3 without no_smbus_peer=true must refuse");
            assert!(
                err.to_string().contains("no_smbus_peer = true"),
                "got: {err}"
            );
        }
    }

    #[test]
    fn loki_l1_interlock_accepts_the_proven_postures() {
        // The proven `a lab unit`/`a lab unit` Loki-IN posture: loki + enabled, the
        // opportunistic lenient handshake INTENTIONALLY kept (no
        // no_smbus_peer requirement on loki — byte-identical wire shape).
        l1_override_config(Some(PsuHardwareVariant::Loki), true, None)
            .validate()
            .expect("loki + enabled must validate (proven posture)");
        // The software-only posture: bare-apw3 + enabled + no_smbus_peer.
        l1_override_config(Some(PsuHardwareVariant::BareApw3), true, Some(true))
            .validate()
            .expect("bare-apw3 + enabled + no_smbus_peer must validate");
        // Wizard scenario (c): stock-apw12 + disabled (smart branch).
        l1_override_config(Some(PsuHardwareVariant::StockApw12), false, None)
            .validate()
            .expect("stock-apw12 + disabled must validate");
        // Legacy no-variant configs are untouched by the interlock.
        l1_override_config(None, true, None)
            .validate()
            .expect("no-variant enabled override must validate (legacy .109)");
        l1_override_config(None, false, None)
            .validate()
            .expect("no-variant disabled override must validate (legacy default)");
    }

    #[test]
    fn ee_loki_002_conflict_predicate_fires_only_on_declared_non_stock_active_override() {
        use super::psu_override_psu_voltage_mv_conflicts;

        let conflicting = || PsuOverride {
            enabled: true,
            model: "APW3".to_string(),
            voltage_v: 12.8,
            no_smbus_peer: None,
            psu_hardware_variant: Some(PsuHardwareVariant::Loki),
        };
        assert!(
            psu_override_psu_voltage_mv_conflicts(&conflicting(), 15_200),
            "declared loki + smart target 15200 mV = the EE-LOKI-002 conflict"
        );
        assert!(
            !psu_override_psu_voltage_mv_conflicts(&conflicting(), 12_800),
            "an aligned smart target (<= 14000 mV) is not a conflict"
        );

        let disabled = PsuOverride {
            enabled: false,
            ..conflicting()
        };
        assert!(
            !psu_override_psu_voltage_mv_conflicts(&disabled, 15_200),
            "disabled override = smart branch consumes voltage_mv legitimately"
        );

        let stock = PsuOverride {
            psu_hardware_variant: Some(PsuHardwareVariant::StockApw12),
            ..conflicting()
        };
        assert!(
            !psu_override_psu_voltage_mv_conflicts(&stock, 15_200),
            "stock-apw12 declared = smart rail target is correct, no conflict"
        );

        let legacy_unset = PsuOverride {
            psu_hardware_variant: None,
            ..conflicting()
        };
        assert!(
            !psu_override_psu_voltage_mv_conflicts(&legacy_unset, 15_200),
            "variant-unset legacy Loki-IN configs keep their byte-identical \
             boot-log shape (LOKI-L1 hard constraint) — no new warning line"
        );
    }

    #[test]
    fn psu_override_none_fields_skip_serialization_byte_identical() {
        // The `skip_serializing_if = "Option::is_none"` contract:
        // round-tripping a legacy override config through to_string +
        // from_str MUST NOT add the new fields when they are None.
        let original = r#"[pool]
url = "stratum+tcp://public-pool.io:21496"
worker = "test"

[power.psu_override]
enabled = true
model = "APW3"
voltage_v = 12.8
"#;
        let cfg: DcentraldConfig = toml::from_str(original).expect("must parse");
        let serialized = toml::to_string_pretty(&cfg).expect("must serialize");
        // The new fields MUST NOT appear in the round-tripped output when
        // they were absent in the source.
        assert!(
            !serialized.contains("no_smbus_peer"),
            "no_smbus_peer=None must NOT serialize (byte-identical contract); got:\n{serialized}"
        );
        assert!(
            !serialized.contains("psu_hardware_variant"),
            "psu_hardware_variant=None must NOT serialize; got:\n{serialized}"
        );
    }

    // -----------------------------------------------------------------------
    // W8 parity: [thermal.immersion] — default-OFF byte-identical + round-trip
    // -----------------------------------------------------------------------

    // -----------------------------------------------------------------------
    // Round-5 lane L-O wave 3: [thermal.hydro] — default-OFF byte-identical
    // + round-trip + loud-unknown-key (the daemon-level migration matrix;
    // the struct-level matrix is pinned in hydro_config.rs)
    // -----------------------------------------------------------------------

    #[test]
    fn thermal_hydro_default_is_off() {
        // A config with NO `[thermal.hydro]` section must deserialize to the
        // all-default disabled value — the pre-hydro byte-identical path
        // (the owner is never constructed).
        let toml_text = r#"
[pool]
url = "stratum+tcp://public-pool.io:21496"
worker = "test"
"#;
        let cfg: DcentraldConfig =
            toml::from_str(toml_text).expect("config without [thermal.hydro] must parse");
        assert_eq!(
            cfg.thermal.hydro,
            dcentrald_thermal::hydro_config::HydroCoolingConfig::default(),
            "missing [thermal.hydro] must default to the disabled default"
        );
        assert!(!cfg.thermal.hydro.enabled);
    }

    #[test]
    fn thermal_hydro_round_trips_and_validates() {
        let toml_text = r#"
[pool]
url = "stratum+tcp://public-pool.io:21496"
worker = "test"

[thermal.hydro]
enabled = true
feed_stale_ticks = 4

[thermal.hydro.bounds]
min_water_c = 10
"#;
        let cfg: DcentraldConfig =
            toml::from_str(toml_text).expect("explicit [thermal.hydro] must parse");
        assert!(cfg.thermal.hydro.enabled);
        assert_eq!(cfg.thermal.hydro.feed_stale_ticks, 4);
        assert_eq!(cfg.thermal.hydro.bounds.min_water_c, 10);
        cfg.validate()
            .expect("config with hydro enabled must still validate");
        let serialized = toml::to_string_pretty(&cfg).expect("must serialize");
        let reparsed: DcentraldConfig =
            toml::from_str(&serialized).expect("round-trip must reparse");
        assert!(reparsed.thermal.hydro.enabled);
        assert_eq!(reparsed.thermal.hydro.feed_stale_ticks, 4);

        // The additive-key law's loud half: an unknown key inside the new
        let unknown_key = r#"[pool]
url = "stratum+tcp://x:1"
worker = "t"

[thermal.hydro]
bogus_key = 1
"#;
        assert!(toml::from_str::<DcentraldConfig>(unknown_key).is_err());
    }

    #[test]
    fn thermal_immersion_default_is_off() {
        // A config with NO `[thermal.immersion]` section must deserialize to
        // the default (enabled = false, acknowledge_air_cooled_override =
        // false) — the air-cooled byte-identical path.
        let toml_text = r#"
[pool]
url = "stratum+tcp://public-pool.io:21496"
worker = "test"
"#;
        let cfg: DcentraldConfig =
            toml::from_str(toml_text).expect("config without [thermal.immersion] must parse");
        assert!(
            !cfg.thermal.immersion.enabled,
            "missing [thermal.immersion] must default to enabled = false (air-cooled path)"
        );
        assert!(
            !cfg.thermal.immersion.acknowledge_air_cooled_override,
            "acknowledge_air_cooled_override must default to false"
        );
        // The pure decision must be Disabled regardless of platform — the
        // controller never bypasses fans on the default config.
        use dcentrald_thermal::immersion::ImmersionDecision;
        assert_eq!(
            cfg.thermal.immersion.decide(true),
            ImmersionDecision::Disabled
        );
        assert_eq!(
            cfg.thermal.immersion.decide(false),
            ImmersionDecision::Disabled
        );
        assert!(!cfg.thermal.immersion.decide(true).fans_bypassed());
    }

    #[test]
    fn thermal_immersion_default_serializes_byte_identical_when_off() {
        // Round-tripping a config that never set `[thermal.immersion]` must NOT
        // change the immersion fields away from the all-false default. (We do
        // NOT assert the section is absent from the serialized output —
        // `ImmersionConfig` has no `skip_serializing_if`, matching the existing
        // `[thermal.supervisor]` sibling — but the VALUES must be byte-identical
        // to the default: a disabled section is behaviorally inert.)
        let original = r#"
[pool]
url = "stratum+tcp://public-pool.io:21496"
worker = "test"
"#;
        let cfg: DcentraldConfig = toml::from_str(original).expect("must parse");
        let serialized = toml::to_string_pretty(&cfg).expect("must serialize");
        let reparsed: DcentraldConfig =
            toml::from_str(&serialized).expect("round-trip must reparse");
        assert_eq!(
            reparsed.thermal.immersion,
            dcentrald_thermal::immersion::ImmersionConfig::default(),
            "an off immersion config must round-trip byte-identical to the default; got:\n{serialized}"
        );
        // Defense-in-depth: the round-tripped section must still be disabled.
        assert!(!reparsed.thermal.immersion.enabled);
        assert!(!reparsed.thermal.immersion.acknowledge_air_cooled_override);
    }

    #[test]
    fn thermal_immersion_config_round_trips_through_validate() {
        // An explicit, enabled `[thermal.immersion]` section must round-trip
        // through the full `DcentraldConfig` load+validate path (immersion does
        // not add any new validate() gate, so it must not regress validation).
        let toml_text = r#"
[pool]
url = "stratum+tcp://public-pool.io:21496"
worker = "test"

[thermal.immersion]
enabled = true
acknowledge_air_cooled_override = true
"#;
        let cfg: DcentraldConfig =
            toml::from_str(toml_text).expect("explicit [thermal.immersion] must parse");
        assert!(cfg.thermal.immersion.enabled);
        assert!(cfg.thermal.immersion.acknowledge_air_cooled_override);
        // validate() must still succeed — immersion adds no new failure mode.
        cfg.validate()
            .expect("config with immersion enabled must still validate");

        // Serialize → reparse must preserve both flags.
        let serialized = toml::to_string_pretty(&cfg).expect("must serialize");
        let reparsed: DcentraldConfig =
            toml::from_str(&serialized).expect("round-trip must reparse");
        assert!(reparsed.thermal.immersion.enabled);
        assert!(reparsed.thermal.immersion.acknowledge_air_cooled_override);

        // On an air-cooled platform WITH the explicit acknowledgement the
        // pure decision activates with the override variant (matching what the
        // daemon passes: platform_looks_air_cooled = true).
        use dcentrald_thermal::immersion::ImmersionDecision;
        assert_eq!(
            reparsed.thermal.immersion.decide(true),
            ImmersionDecision::ActivatedAirCooledOverride
        );
        assert!(reparsed.thermal.immersion.decide(true).fans_bypassed());
    }

    #[test]
    fn thermal_immersion_enabled_without_ack_refuses_on_air_cooled() {
        // The fail-closed contract the daemon relies on: enabled WITHOUT the
        // air-cooled acknowledgement must REFUSE on an air-cooled platform
        // (platform_looks_air_cooled = true, which is what the daemon passes
        // for every current control board) — fans stay managed.
        let toml_text = r#"
[pool]
url = "stratum+tcp://public-pool.io:21496"
worker = "test"

[thermal.immersion]
enabled = true
"#;
        let cfg: DcentraldConfig = toml::from_str(toml_text).expect("must parse");
        assert!(cfg.thermal.immersion.enabled);
        assert!(!cfg.thermal.immersion.acknowledge_air_cooled_override);
        use dcentrald_thermal::immersion::ImmersionDecision;
        assert_eq!(
            cfg.thermal.immersion.decide(true),
            ImmersionDecision::RefusedAirCooled
        );
        assert!(
            !cfg.thermal.immersion.decide(true).fans_bypassed(),
            "an air-cooled unit without acknowledgement must KEEP fan management"
        );
    }

    #[test]
    fn thermal_immersion_round_trips_through_dcentrald_config_load() {
        // Faithfully exercise the file-backed `DcentraldConfig::load` path
        // (read_to_string → from_str → normalize_legacy_fields → validate) for
        // an explicit `[thermal.immersion]` section, and confirm a config with
        // NO immersion section loads identically to the default (byte-identical
        // off path) through the SAME entrypoint.
        let dir = std::env::temp_dir();
        let pid = std::process::id();

        // (a) Config WITHOUT [thermal.immersion] → default (off) after load.
        let off_path = dir.join(format!("dcentrald_immersion_off_{pid}.toml"));
        std::fs::write(
            &off_path,
            r#"
[pool]
url = "stratum+tcp://public-pool.io:21496"
worker = "test"
"#,
        )
        .expect("write off-config temp file");
        let off_cfg = DcentraldConfig::load(off_path.to_str().expect("utf8 path"))
            .expect("off config must load");
        assert_eq!(
            off_cfg.thermal.immersion,
            dcentrald_thermal::immersion::ImmersionConfig::default(),
            "load() of a config without [thermal.immersion] must yield the default (off) — byte-identical path"
        );
        let _ = std::fs::remove_file(&off_path);

        // (b) Config WITH an enabled+acknowledged [thermal.immersion] → both
        // flags survive the full load() path and validate() still passes.
        let on_path = dir.join(format!("dcentrald_immersion_on_{pid}.toml"));
        std::fs::write(
            &on_path,
            r#"
[pool]
url = "stratum+tcp://public-pool.io:21496"
worker = "test"

[thermal.immersion]
enabled = true
acknowledge_air_cooled_override = true
"#,
        )
        .expect("write on-config temp file");
        let on_cfg = DcentraldConfig::load(on_path.to_str().expect("utf8 path"))
            .expect("immersion-enabled config must load + validate");
        assert!(on_cfg.thermal.immersion.enabled);
        assert!(on_cfg.thermal.immersion.acknowledge_air_cooled_override);
        let _ = std::fs::remove_file(&on_path);
    }
}

/// Off-grid / Direct DC power configuration.
///
/// Enables voltage-based frequency curtailment for battery-powered mining.
/// Protects batteries from deep discharge and maximizes solar utilization.
/// Replaces $1K-2.5K hardware products (100 Acres Ranch, Gridless) with firmware.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OffGridConfig {
    /// Enable off-grid voltage monitoring and curtailment.
    #[serde(default)]
    pub enabled: bool,

    /// Battery chemistry preset (determines voltage thresholds).
    /// Options: "lifepo4_48v", "lifepo4_24v", "lifepo4_12v",
    ///          "lead_acid_48v", "lead_acid_24v", "lead_acid_12v", "custom".
    #[serde(default = "default_battery_preset")]
    pub battery_preset: String,

    /// ADC backend for voltage monitoring.
    /// Inline JSON: { "type": "ina226", "i2c_bus": 0, "i2c_addr": 64 }
    /// Or: { "type": "simulated", "voltage_v": 52.0 }
    #[serde(default)]
    pub adc: Option<dcentrald_hal::adc::AdcBackendConfig>,

    /// Frequency step per adjustment (MHz). Default: 25.
    #[serde(default = "default_freq_step")]
    pub freq_step_mhz: u16,

    /// Minimum frequency floor (MHz). Never go below this. Default: 200.
    #[serde(default = "default_min_freq")]
    pub min_frequency_mhz: u16,

    /// Control loop interval in milliseconds. Default: 2000.
    #[serde(default = "default_offgrid_interval")]
    pub loop_interval_ms: u64,

    /// Custom voltage thresholds (override battery preset).
    #[serde(default)]
    pub custom_critical_v: Option<f32>,
    #[serde(default)]
    pub custom_low_v: Option<f32>,
    #[serde(default)]
    pub custom_high_v: Option<f32>,
    #[serde(default)]
    pub custom_full_v: Option<f32>,
    #[serde(default)]
    pub custom_recovery_v: Option<f32>,
}

/// Scheduled (time-of-day) curtailment for off-peak / demand-response /
/// quiet-night operation.
///
/// This is the missing *time-scheduled* driver of the shared
/// `dcentrald_thermal::curtailment::CurtailmentController`. The off-grid and
/// solar paths already drive that controller from battery voltage / solar
/// surplus; this adds an operator-configured daily window (e.g. a utility
/// off-peak demand-response window, or a quiet-night curtailment block) during
/// which the daemon puts the miner into the controller's low-power sleep
/// (~25 W: hash boards de-energized, fans dropped to the controller's
/// `sleep_fan_pwm`), then wakes it again when the window ends.
///
/// **Safety contract (load-bearing):** curtailment only ever moves in the
/// safe direction — it CUTS hash power (cut-hash-before-noise) and drops fans to
/// the low standby PWM. It NEVER raises fan speed and NEVER pushes power/hash
/// up. Entering the window calls `CurtailmentController::enter_sleep()`; leaving
/// it calls `wake()`. All hardware effects flow through the existing,
/// already-audited thermal-loop curtailment-state consumer (voltage disable on
/// sleep, voltage restore on wake), so the PWM-30 cap and fail-closed thermal
/// behaviour still bound everything.
///
/// **Default-OFF:** when the `[power.curtailment]` section is absent the whole
/// `Option` is `None` and the schedule driver is never spawned — byte-identical
/// to a build without this feature.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CurtailmentScheduleConfig {
    /// Enable the scheduled-curtailment driver.
    #[serde(default)]
    pub enabled: bool,

    /// Window start hour (0-23, 24h clock). At this hour the miner enters the
    /// low-power curtailment sleep. A window that wraps past midnight is
    /// supported (e.g. `start_hour = 22`, `end_hour = 6`).
    #[serde(default = "default_curtail_start")]
    pub start_hour: u8,

    /// Window end hour (0-23, 24h clock, exclusive). At this hour the miner
    /// wakes back to normal mining. If `end_hour <= start_hour` the window is
    /// treated as wrapping past midnight.
    #[serde(default = "default_curtail_end")]
    pub end_hour: u8,

    /// Driver poll cadence in seconds. The schedule only changes on hour
    /// boundaries, so a coarse cadence is plenty; default 60 s. Bounded
    /// `[5, 3600]` by `validate()`.
    #[serde(default = "default_curtail_interval")]
    pub poll_interval_s: u64,

    /// Operator's whole-hour UTC offset (e.g. `-5` for EST, `+1` for CET)
    /// applied to `start_hour`/`end_hour` so the curtailment window fires at the
    /// right LOCAL wall-clock time, not UTC. Default `0` (UTC) preserves the
    /// prior behavior for existing configs. Validated to `[-12, 14]`. FWSTAB-1.
    #[serde(default)]
    pub timezone_offset_hours: i8,
}

fn default_curtail_start() -> u8 {
    // Conservative inert-ish default; the section is disabled by default so this
    // is only the placeholder a freshly-enabled section would inherit.
    0
}
fn default_curtail_end() -> u8 {
    0
}
fn default_curtail_interval() -> u64 {
    60
}

impl Default for CurtailmentScheduleConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            start_hour: default_curtail_start(),
            end_hour: default_curtail_end(),
            poll_interval_s: default_curtail_interval(),
            timezone_offset_hours: 0,
        }
    }
}

impl CurtailmentScheduleConfig {
    /// Pure window predicate: is `hour` (0-23) inside the configured
    /// curtailment window? Supports midnight-wrap (`start > end`). When
    /// `start == end` the window is empty (never curtails) — a deliberately
    /// safe no-op so a misconfigured/degenerate window can never strand the
    /// miner asleep.
    ///
    /// Pulled out as a free-standing pure fn so the schedule logic is unit
    /// testable without spawning the async driver.
    pub fn window_active(start_hour: u8, end_hour: u8, hour: u8) -> bool {
        if start_hour == end_hour {
            // Degenerate / empty window — never curtail.
            return false;
        }
        if start_hour < end_hour {
            hour >= start_hour && hour < end_hour
        } else {
            // Wraps past midnight, e.g. 22..06.
            hour >= start_hour || hour < end_hour
        }
    }

    /// Convenience wrapper using this config's own hours.
    pub fn is_active_at_hour(&self, hour: u8) -> bool {
        Self::window_active(self.start_hour, self.end_hour, hour)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct SolarConfig {
    pub enabled: bool,
    pub inverter_brand: String,
    pub api_endpoint: String,
    pub api_key: String,
    pub solar_only_mode: bool,
    pub base_load_watts: u32,
    pub battery_threshold_pct: u8,
    pub battery_wake_hysteresis_pct: u8,
    pub provider_max_sample_age_ms: u64,
    pub provider_failure_hysteresis_samples: u8,
    pub hybrid_import_deadband_watts: u32,
    pub manual_production_watts: u32,
    pub manual_site_load_watts: u32,
    pub manual_battery_soc_pct: Option<f32>,
}

impl Default for SolarConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            inverter_brand: "manual".to_string(),
            api_endpoint: String::new(),
            api_key: String::new(),
            solar_only_mode: false,
            base_load_watts: 500,
            battery_threshold_pct: 20,
            battery_wake_hysteresis_pct: 3,
            provider_max_sample_age_ms: 60_000,
            provider_failure_hysteresis_samples: 1,
            hybrid_import_deadband_watts: 75,
            manual_production_watts: 0,
            manual_site_load_watts: 0,
            manual_battery_soc_pct: None,
        }
    }
}

fn default_battery_preset() -> String {
    "lifepo4_48v".to_string()
}
fn default_freq_step() -> u16 {
    25
}
fn default_min_freq() -> u16 {
    200
}
fn default_offgrid_interval() -> u64 {
    2000
}

impl Default for OffGridConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            battery_preset: default_battery_preset(),
            adc: None,
            freq_step_mhz: default_freq_step(),
            min_frequency_mhz: default_min_freq(),
            loop_interval_ms: default_offgrid_interval(),
            custom_critical_v: None,
            custom_low_v: None,
            custom_high_v: None,
            custom_full_v: None,
            custom_recovery_v: None,
        }
    }
}

impl Default for PowerConfig {
    fn default() -> Self {
        Self {
            target_watts: 0,
            psu_bypass: false,
            legacy_mode: None,
            max_watts: default_max_watts(),
            circuit_capacity_watts: default_circuit_capacity(),
            circuit_voltage_v: None,
            circuit_amperage_a: None,
            source_profile: None,
            psu_override: None,
            offgrid: None,
            solar: None,
            curtailment: None,
            calibration: None,
        }
    }
}

impl PowerConfig {
    fn normalize_legacy_fields(&mut self) -> Result<()> {
        let Some(mode) = self.legacy_mode.take() else {
            return Ok(());
        };

        match mode.trim().to_ascii_lowercase().as_str() {
            "" => Ok(()),
            "bypass" => {
                self.psu_bypass = true;
                Ok(())
            }
            other => anyhow::bail!(
                "power.mode = {:?} is no longer supported; use power.psu_bypass or newer power fields",
                other
            ),
        }
    }
}

fn default_max_watts() -> u32 {
    1500
}

fn default_circuit_capacity() -> u32 {
    1800 // 120V × 15A
}

// ---------------------------------------------------------------------------
// Thermal configuration
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThermalConfig {
    /// Normal operating temperature target (celsius).
    #[serde(default = "default_target_temp")]
    pub target_temp_c: u8,

    /// Begin frequency throttling at this temperature.
    #[serde(default = "default_hot_temp")]
    pub hot_temp_c: u8,

    /// Emergency shutdown threshold. X1 (competitor-diff 2026-11-01,
    /// follow-up 3): this operator knob is NOT itself the cutting
    /// threshold on supervisor-enabled units. The thermal supervisor's
    /// `board_panic_c` (default
    /// `dcentrald_thermal::supervisor::BOARD_PANIC_CUT_AUTHORITY_C` =
    /// 70 °C) is the single cutting authority there, and the effective cut
    /// is `effective_board_panic_c` = min(this value, `board_panic_c`):
    /// - a value ABOVE the supervisor panic never cuts there (upper bound
    ///   only — the pre-X1 dead-knob trap);
    /// - a value BELOW tightens and is honored (the controller's
    ///   `EmergencyShutdown` cuts first);
    /// - on supervisor-DISABLED lanes (unknown/unregistered platform, or
    ///   `[thermal.supervisor].enabled = false`) this value IS the cut
    ///   (controller fail-closed, residential ceiling 90 enforced by
    ///   `validate()` below and `ThermalController::new`).
    /// The omitted-key default is bound to the authority by construction.
    /// The pre-X1 default (75) was unreachable on supervisor-enabled units.
    #[serde(default = "default_dangerous_temp")]
    pub dangerous_temp_c: u8,

    /// Minimum fan duty cycle. T4 (competitor-diff 2026-11-01): the omitted-
    /// key default is 10 — the shipped home floor (every shipped toml sets
    /// 10 explicitly, matching `PWM_QUIET_BOOT` and the supervisor's
    /// `default_fan_min_pwm`), because every vendor floors fan duty at
    /// 10-20 % and a silent 0-percent floor is no longer shippable. The
    /// dcentrald-thermal `ThermalProfile::default()` documents RE-005's
    /// higher 51 floor; both are reconciled to `min(floor, fan_max_pwm)` at
    /// consumption (`normalize_fan_pwm_bounds` / `ThermalController::new`),
    /// so a floor can never exceed the mandatory am2 home-unit quiet cap.
    #[serde(default = "default_fan_min_pwm")]
    pub fan_min_pwm: u8,

    /// Maximum fan duty cycle (100 = ~5940 RPM).
    #[serde(default = "default_fan_max_pwm")]
    pub fan_max_pwm: u8,

    /// Idle / non-mining fan duty cycle (am2 low-idle park command path).
    ///
    /// Used by the am2 management-only park paths (`enter_management_only_idle`
    /// / `enter_management_only`) to drive the uio16-mmap `FanController` to a
    /// low PWM command when the unit is parked and NOT mining (devmem can't reach
    /// the am2 fan IP — see
    /// ). Default
    /// is `dcentrald_hal::fan::PWM_QUIET_BOOT` (10). This is only ever driven
    /// DOWN: `validate()` fail-closes if it exceeds `fan_max_pwm` or
    /// `PWM_SAFETY_MAX` (30), and the runtime setter additionally clamps
    /// `min(fan_max_pwm).min(PWM_SAFETY_MAX)`. S9/am1 + am3 paths never read
    /// this field (the low-idle call is am2-gated).
    #[serde(default = "default_fan_idle_pwm")]
    pub fan_idle_pwm: u8,

    /// Thermal control loop cadence in seconds.
    /// BM1387 thermal time constant is 2-4 s; the default of 5 s is tolerable
    /// at home-mode 500 MHz / PWM 30 / dangerous 80, but a shorter cadence
    /// (≤2 s) responds faster to sudden load transients. Change to 2.0 only
    /// after live-testing the PID response on target hardware.
    #[serde(default = "default_pid_interval_s")]
    pub pid_interval_s: f32,

    /// PWM hysteresis band in celsius — freq/fan state changes require the
    /// temperature to cross by this much to avoid oscillation around a
    /// threshold. Default 3 matches the historical hard-coded value.
    /// Matches `dcentrald-thermal::profiles::ThermalProfile::hysteresis_c` (u8).
    #[serde(default = "default_hysteresis_c")]
    pub hysteresis_c: u8,

    /// Night mode configuration.
    #[serde(default)]
    pub night_mode: NightModeConfig,

    /// LuxOS-shape thermal supervisor (RE-005 / Wave-E `ThermalSupervisor`).
    /// **Default-off** (`[thermal.supervisor].enabled = false`). When false,
    /// the existing `ThermalController` is the sole thermal authority and the
    /// runtime path is byte-identical to pre-Wave-G. When true (operator
    /// opt-in, Wave-H live-soak gated), the daemon thermal loop drives the
    /// supervisor's 6-layer FSM alongside the controller and reconciles via
    /// `dcentrald_thermal::controller::reconcile_with_supervisor`
    /// (strongest-safety-wins; the supervisor can only make the response
    /// more conservative, never weaken the controller's fail-closed floor).
    #[serde(default)]
    pub supervisor: dcentrald_thermal::supervisor::ThermalSupervisorConfig,

    /// Immersion / hydro cooling mode (related vendor settings: LuxOS `immersionswitch`
    /// / VNish `cooling_mode = "immersion"`). **Default-off**
    /// (`[thermal.immersion].enabled = false`). When false the daemon thermal
    /// loop is byte-identical to the pre-immersion path: the controller's
    /// `immersion_active()` returns false and every HAL fan write fires as
    /// before. When true (operator opt-in) the daemon calls
    /// `ThermalController::enable_immersion(&immersion, platform_looks_air_cooled)`
    /// right after constructing the controller; on a platform that looks
    /// air-cooled the controller REFUSES (fail-closed, keeps fan management)
    /// unless `acknowledge_air_cooled_override` is also set. When immersion is
    /// active the daemon SKIPS the HAL fan write in the `SetFanPwm` /
    /// `ThrottleAndFan` arms (no chassis fans on an immersion rig); the
    /// over-temp HASH-CUT safety net (`EmergencyShutdown` / `FanFailure`) is
    /// UNCHANGED. See `dcentrald_thermal::immersion::ImmersionConfig`.
    #[serde(default)]
    pub immersion: dcentrald_thermal::immersion::ImmersionConfig,

    /// Hydro cooling-custody platform owner (round-5 lane L-O, wave 3;
    /// HYDRO-PLATFORM-DESIGN §4.3). **Default-off**
    /// (`[thermal.hydro].enabled = false`): with the gate off the hydro
    /// owner is never constructed and the daemon path is byte-identical
    /// to a pre-hydro build. When true, the daemon runs the three-key
    /// admission (registry medium declaration on the BoardDesc product
    /// row + decoded hashboard wire identity ∈ the row's roster + this
    /// gate) inside the thermal task and constructs
    /// `HydroCoolingOwner` — the first runtime construction site of the
    /// `LiquidCooling` monitor and `CoolingSupervisor` water-permit gate.
    /// The owner acquires the coolant sensors through the hal source
    /// classes, publishes measured-or-None feeds into the supervisor
    /// tick (replacing the honest `hydro_inlet_c: None`), and emits the
    /// cut ladder through the EXISTING terminal thermal custody chain —
    /// it never writes GPIO/fans/power directly. Additive-key law: an
    /// old config with no `[thermal.hydro]` section parses to the
    /// all-default (disabled) value; a new key on an old daemon fails
    /// loudly. See `dcentrald_thermal::hydro_config::HydroCoolingConfig`.
    #[serde(default)]
    pub hydro: dcentrald_thermal::hydro_config::HydroCoolingConfig,

    /// Per-chip die-temperature calibration (R-13, BM1362 / am2-s19jpro-zynq).
    /// **Default-off** (`[thermal.die_temp_calibration].enabled = false`) — the
    /// `die_temp_calibration_enabled` gate. LuxOS calibrates each chip's on-die
    /// ADC against an absolute PCB sensor at a cold baseline; DCENT_OS reported
    /// the RAW die reading (`soc_die_fallback`). When false the am2 hybrid
    /// supervisor uses the raw XADC die temp exactly as before. When true
    /// (operator opt-in, OR the `DCENT_AM2_DIE_TEMP_CALIBRATION` env override)
    /// the supervisor captures a cold baseline at the pre-stratum poll and
    /// applies the per-chip offset — but the correction is fail-safe: a missing
    /// / implausible / not-cold baseline is rejected (falls back to raw), and
    /// the safety-facing reading is guaranteed NEVER below raw, so calibration
    /// can never suppress an over-temp trip. See
    /// `dcentrald_thermal::die_calibration::DieCalibrationConfig`.
    #[serde(default)]
    pub die_temp_calibration: dcentrald_thermal::die_calibration::DieCalibrationConfig,
}

impl Default for ThermalConfig {
    fn default() -> Self {
        Self {
            target_temp_c: default_target_temp(),
            hot_temp_c: default_hot_temp(),
            dangerous_temp_c: default_dangerous_temp(),
            fan_min_pwm: default_fan_min_pwm(),
            fan_max_pwm: default_fan_max_pwm(),
            fan_idle_pwm: default_fan_idle_pwm(),
            pid_interval_s: default_pid_interval_s(),
            hysteresis_c: default_hysteresis_c(),
            night_mode: NightModeConfig::default(),
            supervisor: dcentrald_thermal::supervisor::ThermalSupervisorConfig::default(),
            immersion: dcentrald_thermal::immersion::ImmersionConfig::default(),
            hydro: dcentrald_thermal::hydro_config::HydroCoolingConfig::default(),
            die_temp_calibration: dcentrald_thermal::die_calibration::DieCalibrationConfig::default(
            ),
        }
    }
}

impl ThermalConfig {
    /// X1 follow-up: the effective board temperature (°C) at which THIS
    /// config actually cuts hash power, given whether the thermal
    /// supervisor is armed on the running platform (the daemon arms it iff
    /// `self.supervisor.enabled` AND the board target is registered —
    /// `supervisor_default_enabled`). Armed ⇒ the supervisor's
    /// `board_panic_c` is the cutting authority and this operator knob is
    /// an upper bound: `min(dangerous_temp_c, board_panic_c)`. Not armed
    /// (unknown platform / explicit opt-out) ⇒ `dangerous_temp_c` is the
    /// cut (the controller's fail-closed `EmergencyShutdown`). Mirrors
    /// `dcentrald_thermal::supervisor::effective_board_panic_c` — kept as a
    /// method so the two layers a `[thermal]` doc carries (this struct owns
    /// BOTH `dangerous_temp_c` and `supervisor`) can be reconciled in one
    /// place.
    pub fn effective_board_panic_c(&self, supervisor_armed: bool) -> f32 {
        dcentrald_thermal::supervisor::effective_board_panic_c(
            self.dangerous_temp_c,
            supervisor_armed && self.supervisor.enabled,
            self.supervisor.board_panic_c,
        )
    }
}

fn default_target_temp() -> u8 {
    55
}

fn default_hot_temp() -> u8 {
    65
}

fn default_dangerous_temp() -> u8 {
    // X1 follow-up (competitor-diff 2026-11-01): bound BY CONSTRUCTION to
    // the thermal supervisor's board-panic cutting authority (70 °C) — the
    // same exported constant `ThermalSupervisorConfig::default()` reads —
    // so an omitted `[thermal] dangerous_temp_c` key can never sit above
    // the threshold that actually cuts power.
    dcentrald_thermal::supervisor::BOARD_PANIC_CUT_AUTHORITY_C as u8
}

/// T4: omitted-key fan floor. Nonzero (10) on every scale we ship; see
/// `ThermalConfig::fan_min_pwm`. Kept <= every shipped `fan_max_pwm` so
/// `validate()`'s floor<=cap invariant cannot fail-open existing configs
/// that omit the key.
fn default_fan_min_pwm() -> u8 {
    10
}

fn default_fan_max_pwm() -> u8 {
    30 // Home mining default fan cap; acoustic proof requires tach/RPM.
}

fn default_fan_idle_pwm() -> u8 {
    // Reuse the low home-idle setpoint. Kept in lockstep with
    // `dcentrald_hal::fan::PWM_QUIET_BOOT` (10) — the same value the cold-boot
    // / hard-stop paths use. Idle/non-mining duty for the am2 low-idle park;
    // AM2/XIL acoustic proof comes from tach/RPM, not PWM echo.
    dcentrald_hal::fan::PWM_QUIET_BOOT
}

fn default_pid_interval_s() -> f32 {
    5.0 // matches historical hard-coded cadence at daemon.rs:3363
}

fn default_hysteresis_c() -> u8 {
    3 // matches historical hard-coded band at daemon.rs:3313
}

/// Night mode reduces noise during sleeping hours.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NightModeConfig {
    /// Whether night mode is enabled.
    #[serde(default)]
    pub enabled: bool,

    /// Start hour (24h format, e.g., 22 = 10 PM).
    #[serde(default = "default_night_start")]
    pub start_hour: u8,

    /// End hour (24h format, e.g., 7 = 7 AM).
    #[serde(default = "default_night_end")]
    pub end_hour: u8,

    /// Reduced fan ceiling during night hours.
    #[serde(default = "default_night_fan_pwm")]
    pub max_fan_pwm: u8,

    /// Reduced frequency during night hours.
    #[serde(default = "default_night_frequency")]
    pub max_frequency_mhz: u16,

    /// Operator's whole-hour UTC offset (e.g. `-5` for EST) applied to
    /// `start_hour`/`end_hour` so the quiet window fires at the right LOCAL
    /// wall-clock time, not UTC. Default `0` (UTC) preserves the prior behavior
    /// for existing configs. Validated to `[-12, 14]`. FWSTAB-1.
    #[serde(default)]
    pub timezone_offset_hours: i8,
}

impl Default for NightModeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            start_hour: default_night_start(),
            end_hour: default_night_end(),
            max_fan_pwm: default_night_fan_pwm(),
            max_frequency_mhz: default_night_frequency(),
            timezone_offset_hours: 0,
        }
    }
}

fn default_night_start() -> u8 {
    22
}

fn default_night_end() -> u8 {
    7
}

fn default_night_fan_pwm() -> u8 {
    30
}

fn default_night_frequency() -> u16 {
    400
}

// ---------------------------------------------------------------------------
// API configuration
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiConfig {
    /// CGMiner-compatible TCP API port.
    #[serde(default = "default_cgminer_port")]
    pub cgminer_port: u16,

    /// HTTP REST API and dashboard port.
    #[serde(default = "default_http_port")]
    pub http_port: u16,

    /// HTTP REST API and dashboard bind address.
    ///
    /// Default stays LAN-visible (`0.0.0.0`) for existing deployed dashboard
    /// behavior. Operators that tunnel through SSH or a local supervisor can set
    /// `127.0.0.1` to keep the HTTP surface loopback-only.
    #[serde(default = "default_http_bind")]
    pub http_bind: String,

    /// Enable WebSocket on /ws (same port as HTTP).
    #[serde(default = "default_true")]
    pub websocket: bool,

    /// Enable one-time WebSocket auth tickets.
    ///
    /// Default false preserves the existing `?token=` browser compatibility path.
    /// When true, authenticated clients may POST `/api/auth/ws-ticket` and then
    /// connect to `/ws?ticket=...`; tickets are short-lived and one-use.
    #[serde(default)]
    pub websocket_tickets: bool,

    /// Legacy configs still persist these dashboard-auth fields. Current API
    /// auth wiring no longer reads them directly, but we must keep accepting
    /// them so older flashed units and shipped templates still load.
    #[serde(default, rename = "auth_enabled", skip_serializing)]
    _legacy_auth_enabled: Option<bool>,

    #[serde(default, rename = "auth_password", skip_serializing)]
    _legacy_auth_password: Option<String>,

    /// Expose read-only CGMiner monitoring on LAN by default. Remote writes
    /// require the separate, explicit cgminer_lan_writes opt-in.
    #[serde(default = "default_true")]
    pub cgminer_bind_lan: bool,

    /// Allow MUTATING CGMiner/LuxOS verbs from NON-loopback peers.
    /// SECURITY (API-1): `cgminer_bind_lan=true` is a documented monitoring
    /// opt-in, but the same TCP listener also serves mutating LuxOS verbs
    /// gated only by a credential-less `logon` session. Without this flag,
    /// mutations stay loopback-only even when the listener is LAN-bound (reads
    /// stay open). Default false (fail-closed); set true ONLY on a trusted LAN.
    #[serde(default)]
    pub cgminer_lan_writes: bool,

    /// gRPC server config. Default OFF until explicitly enabled.
    /// When `[api.grpc] enabled = true`, dcentrald spawns a tonic server on
    /// `port` (default 50051) alongside the REST/CGMiner APIs. See
    /// `dcentrald-api-grpc` for the v1 proto contract.
    #[serde(default)]
    pub grpc: GrpcApiConfig,

    /// Require authentication for /metrics endpoint.
    /// Default true so production images fail closed.
    #[serde(default = "default_true")]
    pub metrics_require_auth: bool,

    /// Optional upstream cgminer endpoint used by proxy/overlay mode when
    /// bosminer owns hardware telemetry.
    #[serde(default = "default_cgminer_scrape_url")]
    pub cgminer_scrape_url: String,

    /// W13.D1: expose `/api/boot/timeline` (dev-mode diagnostics).
    /// Default false. The dashboard's diagnostics tab flips this on
    /// once Hacker mode is engaged. Returning the timeline by default
    /// would leak per-boot timing fingerprints to LAN scanners.
    #[serde(default)]
    pub expose_boot_timeline: bool,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            cgminer_port: default_cgminer_port(),
            http_port: default_http_port(),
            http_bind: default_http_bind(),
            websocket: true,
            websocket_tickets: false,
            _legacy_auth_enabled: None,
            _legacy_auth_password: None,
            cgminer_bind_lan: true,
            cgminer_lan_writes: false,
            grpc: GrpcApiConfig::default(),
            metrics_require_auth: true,
            cgminer_scrape_url: default_cgminer_scrape_url(),
            expose_boot_timeline: false,
        }
    }
}

/// gRPC API server config. Default OFF.
/// When `enabled = true`, `dcentrald/src/main.rs` spawns the tonic server on
/// `port` (default 50051) alongside REST + CGMiner. Reflection is independently
/// configurable and defaults on for client discovery.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrpcApiConfig {
    #[serde(default)]
    pub enabled: bool,

    #[serde(default = "default_grpc_port")]
    pub port: u16,

    #[serde(default = "default_grpc_bind")]
    pub bind: String,

    #[serde(default = "default_true")]
    pub reflection: bool,
}

impl Default for GrpcApiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            port: default_grpc_port(),
            bind: default_grpc_bind(),
            reflection: true,
        }
    }
}

fn default_grpc_port() -> u16 {
    50051
}

fn default_grpc_bind() -> String {
    "127.0.0.1".to_string()
}

fn default_cgminer_port() -> u16 {
    4028
}

fn default_http_port() -> u16 {
    8080
}

fn default_http_bind() -> String {
    "0.0.0.0".to_string()
}

fn default_cgminer_scrape_url() -> String {
    "http://127.0.0.1:4028".to_string()
}

fn default_true() -> bool {
    true
}

// ---------------------------------------------------------------------------
// Donation configuration — 0% default (opt-in), fully transparent
// ---------------------------------------------------------------------------

/// `Deserialize` is hand-written (not derived): `percent` is validated AT
/// THE DESERIALIZATION BOUNDARY so TOML `nan` / `inf` / `-inf` literals,
/// negative values, and anything above 100.0 are rejected where they enter
/// the daemon (wave-9 config-robust2 quirk 1). A derived struct let NaN
/// through because `validate()`'s `percent < 0.0 || percent > 5.0` is
/// false on both arms for NaN (wave-8 PIN 3). This is the hard sanity
/// gate (0.0..=100.0, finite); `validate_for_platform` keeps the tighter
/// 0.0..=5.0 product policy on top of it.
#[derive(Debug, Clone, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DonationConfig {
    /// Whether donation is enabled. Default: false (0% fee posture).
    #[serde(default = "default_donation_enabled")]
    pub enabled: bool,

    /// Donation percentage (0.0 to 5.0). Default: 0.0.
    #[serde(default = "default_donation_percent")]
    pub percent: f32,

    /// Donation pool URL.
    #[serde(default = "default_donation_pool")]
    pub pool_url: String,

    /// Donation worker name.
    #[serde(default = "default_donation_worker")]
    pub worker: String,

    /// Donation pool password.
    #[serde(default = "default_donation_password")]
    pub password: String,

    /// Enable a visible backup donation route if the primary donation endpoint
    /// is unreachable during a donation window.
    #[serde(default = "default_true")]
    pub fallback_enabled: bool,

    /// Backup donation pool URL. Used only for donation windows.
    #[serde(default = "default_donation_fallback_pool")]
    pub fallback_pool_url: String,

    /// Backup donation worker name.
    #[serde(default = "default_donation_fallback_worker")]
    pub fallback_worker: String,

    /// Backup donation pool password.
    #[serde(default = "default_donation_password")]
    pub fallback_password: String,

    /// Cycle duration in seconds. Default: 3600 (1 hour).
    #[serde(default = "default_donation_cycle")]
    pub cycle_duration_s: u64,
}

impl Default for DonationConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            percent: 0.0,
            pool_url: default_donation_pool(),
            worker: default_donation_worker(),
            password: default_donation_password(),
            fallback_enabled: true,
            fallback_pool_url: default_donation_fallback_pool(),
            fallback_worker: default_donation_fallback_worker(),
            fallback_password: default_donation_password(),
            cycle_duration_s: 3600,
        }
    }
}

/// Hand-written `Deserialize` for [`DonationConfig`] (see the struct doc).
/// Mirrors the previously-derived shape exactly — same per-field serde
/// defaults, same `deny_unknown_fields` strictness on keys — and adds one
/// gate: `percent` must be finite and within 0.0..=100.0. Rejections fail
/// the whole TOML parse with a plain-language error naming the field and
/// the allowed range, instead of handing NaN to the donation scheduler.
impl<'de> serde::Deserialize<'de> for DonationConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct DonationConfigRaw {
            #[serde(default = "default_donation_enabled")]
            enabled: bool,
            #[serde(default = "default_donation_percent")]
            percent: f32,
            #[serde(default = "default_donation_pool")]
            pool_url: String,
            #[serde(default = "default_donation_worker")]
            worker: String,
            #[serde(default = "default_donation_password")]
            password: String,
            #[serde(default = "default_true")]
            fallback_enabled: bool,
            #[serde(default = "default_donation_fallback_pool")]
            fallback_pool_url: String,
            #[serde(default = "default_donation_fallback_worker")]
            fallback_worker: String,
            #[serde(default = "default_donation_password")]
            fallback_password: String,
            #[serde(default = "default_donation_cycle")]
            cycle_duration_s: u64,
        }

        let raw = DonationConfigRaw::deserialize(deserializer)?;
        // NaN fails every comparison, so gate on is_finite() FIRST (rejects
        // NaN and both infinities); the range arms then only need finite
        // garbage (negative / > 100.0).
        if !raw.percent.is_finite() || raw.percent < 0.0 || raw.percent > 100.0 {
            return Err(serde::de::Error::custom(format!(
                "donation `percent` is invalid: got {}. Write the donation percentage as a \
                 plain number between 0.0 and 100.0 (for example 2.0 for a 2% donation); \
                 NaN and infinity are not percentages.",
                raw.percent
            )));
        }
        Ok(DonationConfig {
            enabled: raw.enabled,
            percent: raw.percent,
            pool_url: raw.pool_url,
            worker: raw.worker,
            password: raw.password,
            fallback_enabled: raw.fallback_enabled,
            fallback_pool_url: raw.fallback_pool_url,
            fallback_worker: raw.fallback_worker,
            fallback_password: raw.fallback_password,
            cycle_duration_s: raw.cycle_duration_s,
        })
    }
}

fn default_donation_enabled() -> bool {
    false
}
fn default_donation_percent() -> f32 {
    0.0
}
fn default_donation_pool() -> String {
    String::from("stratum+tcp://pool.d-central.tech:3333")
}
fn default_donation_worker() -> String {
    String::from("DungeonMaster")
}
fn default_donation_fallback_pool() -> String {
    String::from("stratum+tcp://stratum.braiins.com:3333")
}
fn default_donation_fallback_worker() -> String {
    String::from("DungeonMaster")
}
fn default_donation_password() -> String {
    "x".to_string()
}
fn default_donation_cycle() -> u64 {
    3600
}

// ---------------------------------------------------------------------------
// MQTT / Home Assistant integration
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MqttConfig {
    /// Whether MQTT publishing is enabled.
    #[serde(default)]
    pub enabled: bool,

    /// MQTT broker URL (e.g., "mqtt://localhost:1883").
    #[serde(default = "default_mqtt_broker")]
    pub broker: String,

    /// Topic prefix for all published messages.
    #[serde(default = "default_mqtt_prefix")]
    pub topic_prefix: String,

    /// Enable Home Assistant MQTT auto-discovery.
    #[serde(default = "default_true")]
    pub discovery: bool,

    /// MQTT broker username (optional).
    #[serde(default)]
    pub username: Option<String>,

    /// MQTT broker password (optional).
    #[serde(default)]
    pub password: Option<String>,

    /// Publish interval in seconds (default: 5).
    #[serde(default = "default_mqtt_interval")]
    pub publish_interval_s: u16,
}

fn default_mqtt_interval() -> u16 {
    5
}

impl Default for MqttConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            broker: default_mqtt_broker(),
            topic_prefix: default_mqtt_prefix(),
            discovery: true,
            username: None,
            password: None,
            publish_interval_s: default_mqtt_interval(),
        }
    }
}

fn default_mqtt_broker() -> String {
    "mqtt://localhost:1883".to_string()
}

fn default_mqtt_prefix() -> String {
    String::new()
}

// ---------------------------------------------------------------------------
// Webhook alert configuration
// ---------------------------------------------------------------------------

/// Webhook alert configuration for push notifications.
///
/// When enabled, dcentrald POSTs JSON alert payloads to the configured URL
/// on critical events (emergency shutdown, fan failure, pool disconnect, etc.).
/// Compatible with Telegram bots, Discord webhooks, PagerDuty, ntfy.sh, etc.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookConfig {
    /// Enable webhook notifications.
    #[serde(default)]
    pub enabled: bool,

    /// URL to POST alert JSON to (e.g., Discord webhook, Telegram bot, ntfy.sh).
    #[serde(default)]
    pub url: String,

    /// Which events to send. Empty = all events.
    /// Supported: "emergency_shutdown", "fan_failure", "pool_disconnected",
    /// "mining_stopped", "hashboard_offline", "thermal_restart",
    /// "hashrate_degraded".
    #[serde(default)]
    pub events: Vec<String>,

    /// Delivery channel format. Default `generic` keeps the historical
    /// `{ miner, timestamp, alert }` POST body (byte-identical when unset);
    /// `discord` / `slack` / `telegram` reshape the body so DCENT_OS can deliver
    /// natively (no relay). Default-OFF: leaving this unset changes nothing.
    #[serde(default)]
    pub format: dcentrald_api::webhook::WebhookFormat,

    /// Telegram bot token (only used when `format = "telegram"`). SECRET — it is
    /// masked in the REST GET response and never logged.
    #[serde(default)]
    pub telegram_bot_token: Option<String>,

    /// Telegram chat id to deliver to (only used when `format = "telegram"`).
    #[serde(default)]
    pub telegram_chat_id: Option<String>,
}

// ---------------------------------------------------------------------------
// PSU configuration — APW121215a framed-I2C PSU on am2 / S19j Pro
// ---------------------------------------------------------------------------
//
// Phase 5 learning (investigation/10-psu-watchdog.md, 12-bosminer-startup-timeline.md):
// the APW121215a PSU on S19j Pro am2 runs at a 15.2 V rail and regulates down
// to per-chain 13.7 V via the dsPIC. Bosminer heartbeats the PSU at 1 Hz and
// arms a ~30 s hardware watchdog via opcode 0x81. These parameters now live in
// a dedicated [psu] section instead of being hard-coded in the am2 path so
// other PSU families (APW9/APW12) can override them without source edits.
//
// Consumers (s19j_hybrid_mining.rs): read `config.psu.voltage_mv`
// as the rail target (NOT the per-chain value — that stays in
// `config.mining.voltage_mv` and is the dsPIC's responsibility).

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PsuConfig {
    /// Human-readable PSU model hint from the board template.
    #[serde(default = "PsuConfig::default_model")]
    pub model: String,

    /// Target rail voltage in millivolts (PSU level, NOT per-chain).
    /// APW121215a runs at 15200 mV; per-chain voltage is regulated by the dsPIC.
    #[serde(default = "PsuConfig::default_voltage_mv")]
    pub voltage_mv: u32,

    /// Heartbeat cadence in Hz. APW121215a watchdog kicks in if heartbeats
    /// pause for ≥30s, so 1 Hz is the bosminer-verified baseline.
    #[serde(default = "PsuConfig::default_heartbeat_hz")]
    pub heartbeat_hz: u8,

    /// When true, daemon arms the PSU hardware watchdog (~30s timeout) via
    /// opcode 0x81. Recommended for production; disable for lab bring-up only.
    #[serde(default = "PsuConfig::default_watchdog_enabled")]
    pub watchdog_enabled: bool,

    /// I2C address of the PSU on /dev/i2c-0 (Zynq am2: 0x10 for APW121215a).
    #[serde(default = "PsuConfig::default_i2c_address")]
    pub i2c_address: u8,

    /// APW transport for startup on experimental targets.
    ///
    /// - `kernel_i2c` (default): use `/dev/i2c-0`
    /// - `gpio_bitbang`: use `a lab unit`-style `gpio895/896`
    #[serde(default = "PsuConfig::default_transport")]
    pub transport: String,

    /// Optional `PWR_CONTROL` GPIO override for the am2 PSU gate.
    ///
    /// Supported forms:
    /// - `label:PWR_CONTROL` (preferred)
    /// - `gpio:901`
    /// - `901`
    ///
    /// When unset, the am2 path resolves the `PWR_CONTROL` device-tree label
    /// at runtime and falls back to the strongest live candidate (`gpio901`).
    #[serde(default)]
    pub pwr_control_gpio: Option<String>,

    /// Optional power-target defaults for board templates. Autotuner/power
    /// policy may consume these in later waves; parsing them here keeps
    /// per-board Buildroot configs schema-valid today.
    #[serde(default)]
    pub power_target_w: Option<u32>,

    #[serde(default)]
    pub power_step_w: Option<u32>,

    #[serde(default)]
    pub hashrate_target_ths: Option<f64>,

    #[serde(default)]
    pub hashrate_step_ths: Option<f64>,
}

impl PsuConfig {
    fn default_model() -> String {
        "APW121215a".to_string()
    }
    fn default_voltage_mv() -> u32 {
        15200
    }
    fn default_heartbeat_hz() -> u8 {
        1
    }
    fn default_watchdog_enabled() -> bool {
        true
    }
    fn default_i2c_address() -> u8 {
        0x10
    }
    fn default_transport() -> String {
        "kernel_i2c".to_string()
    }
}

impl Default for PsuConfig {
    fn default() -> Self {
        Self {
            model: Self::default_model(),
            voltage_mv: Self::default_voltage_mv(),
            heartbeat_hz: Self::default_heartbeat_hz(),
            watchdog_enabled: Self::default_watchdog_enabled(),
            i2c_address: Self::default_i2c_address(),
            transport: Self::default_transport(),
            pwr_control_gpio: None,
            power_target_w: None,
            power_step_w: None,
            hashrate_target_ths: None,
            hashrate_step_ths: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Hashboard configuration
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HashboardConfig {
    /// EEPROM parser selector.
    ///
    /// `x21_aes` identifies the BHB56xxx/BHB56902 encrypted EEPROM family seen
    /// on S19k Pro .78. DCENT_OS deliberately does not ship a hidden LuxOS key;
    /// any decrypt key or decoded reference must come from explicit operator
    /// configuration.
    #[serde(default = "HashboardConfig::default_eeprom_parser")]
    pub eeprom_parser: String,

    /// Optional operator-provided key file for lab decoding. Production images
    /// should leave this unset and use the raw preamble plus reference metadata.
    #[serde(default)]
    pub eeprom_key_file: Option<String>,

    /// Optional decoded metadata reference captured from bosminer/luxminer.
    #[serde(default)]
    pub decoded_reference_file: Option<String>,
}

impl HashboardConfig {
    fn default_eeprom_parser() -> String {
        "auto".to_string()
    }

    pub fn validate(&self) -> Result<()> {
        match self.eeprom_parser.as_str() {
            "auto" | "bhb42" | "x21_aes" => Ok(()),
            other => anyhow::bail!(
                "hashboard.eeprom_parser ('{}') must be one of: auto, bhb42, x21_aes",
                other
            ),
        }
    }
}

impl Default for HashboardConfig {
    fn default() -> Self {
        Self {
            eeprom_parser: Self::default_eeprom_parser(),
            eeprom_key_file: None,
            decoded_reference_file: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Watchdog configuration
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchdogConfig {
    /// Whether watchdog is enabled.
    ///
    /// SAFETY (wave 8, 2026-04-28): Default flipped to `true`. With hashboards live,
    /// a panicked or hung daemon previously left the chain at full voltage with no
    /// thermal supervision — a documented thermal-runaway path. The hardware
    /// watchdog must reset the SoC if the daemon stops kicking it.
    /// Per-board operators can still opt out by explicitly setting `enabled = false`
    /// in the board's `[watchdog]` section.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Watchdog timeout in seconds.
    #[serde(default = "default_watchdog_timeout")]
    pub timeout_s: u32,

    /// How often to kick the watchdog (seconds).
    #[serde(default = "default_kick_interval")]
    pub kick_interval_s: u32,
}

impl Default for WatchdogConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            timeout_s: default_watchdog_timeout(),
            kick_interval_s: default_kick_interval(),
        }
    }
}

fn default_watchdog_timeout() -> u32 {
    30
}

fn default_kick_interval() -> u32 {
    5
}

// ---------------------------------------------------------------------------
// Hash-on-disconnect configuration
// ---------------------------------------------------------------------------

/// Hash-on-disconnect configuration.
///
/// This is **not** a LuxOS `hash_on_disconnect` clone. Three behaviors
/// ([`HashOnDisconnectPolicy`]):
///
/// 1. `keep_last_job` — V1 **disconnect-while-hashing** (default). ASICs keep
///    hashing the last job. Does **not** cut hash as a safety stop.
/// 2. `stop_on_disconnect` — named work-cut policy. Config validation
///    refuses it until the selected runtime owns the requested cutoff.
///    Existing exact serial owners still interpret `enabled=false`.
/// 3. `pool_requested` — future; refused fail-closed.
///
/// The legacy `enabled` bool is a V1 **log note**. `false` does not stop V1
/// hashing. `max_ntime_advance_s` is unused (not a LuxOS timer).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HashOnDisconnectConfig {
    /// Legacy V1 log-note flag. Does **not** cut V1 hash as a safety stop.
    /// Serial AM2 `false` can terminal-cut after a committed UART job — that
    /// is a different surface from the V1 flag and from LuxOS.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Documented but unused. Not a LuxOS ntime/work-cut timer. Do not
    /// treat a non-zero value as implemented stop-on-disconnect.
    #[serde(default = "default_max_ntime")]
    pub max_ntime_advance_s: u32,

    /// Operator-facing trichotomy. Default [`HashOnDisconnectPolicy::KeepLastJob`]
    /// preserves current V1 keep-last-job mining. `pool_requested` is refused.
    #[serde(default)]
    pub policy: HashOnDisconnectPolicy,
}

impl Default for HashOnDisconnectConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_ntime_advance_s: default_max_ntime(),
            policy: HashOnDisconnectPolicy::KeepLastJob,
        }
    }
}

fn default_max_ntime() -> u32 {
    7200
}

// ---------------------------------------------------------------------------
// Mode configuration (home / standard / hacker)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModeConfig {
    /// Active operating mode: "home", "standard", or "hacker".
    #[serde(default = "default_mode")]
    pub active: String,

    /// Home mode settings.
    #[serde(default)]
    pub home: HomeModeConfig,

    /// Hacker mode settings.
    #[serde(default)]
    pub hacker: HackerModeConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyHeaterConfig {
    #[serde(default)]
    target_watts: u32,

    #[serde(default)]
    night_mode: bool,

    #[serde(default = "default_night_start")]
    night_start_hour: u8,

    #[serde(default = "default_night_end")]
    night_end_hour: u8,

    #[serde(default)]
    night_target_watts: u32,
}

impl Default for ModeConfig {
    fn default() -> Self {
        Self {
            active: default_mode(),
            home: HomeModeConfig::default(),
            hacker: HackerModeConfig::default(),
        }
    }
}

// OperatingMode::display_title supplies dashboard names. Config and wire IDs stay stable.

impl std::fmt::Display for ModeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.active)
    }
}

fn default_mode() -> String {
    "standard".to_string()
}

/// Home mode configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomeModeConfig {
    /// Power preset: "whisper", "low", "medium", "high", "max".
    /// The legacy "whisper" id means the lowest-power preset, not measured dB.
    #[serde(default = "default_home_preset")]
    pub preset: String,

    /// Exact wattage target (0 = use preset).
    #[serde(default)]
    pub target_watts: u32,

    /// Temperature source: "manual", "sensor", "homeassistant", "userinput".
    #[serde(default = "default_temp_source")]
    pub temp_source: String,

    /// Default room temperature for manual/userinput modes.
    #[serde(default = "default_room_temp")]
    pub room_temp_c: f32,

    /// Electricity rate in $/kWh for cost calculations.
    #[serde(default = "default_electricity_rate")]
    pub electricity_rate: f32,

    /// Currency for cost display.
    #[serde(default = "default_currency")]
    pub currency: String,

    /// Whether the operator has explicitly confirmed an electricity rate (e.g.
    /// at first-boot setup via `POST /api/setup/step-economics`). While `false`,
    /// `electricity_rate` above is the daemon DEFAULT guess — not an
    /// operator-confirmed value — so every cost/earnings surface must label
    /// itself "uncalibrated" rather than presenting the figure as truth. This is
    /// the single source of truth for that flag; the dashboard must read it back
    /// instead of guessing from its own localStorage.
    #[serde(default)]
    pub electricity_rate_calibrated: bool,

    /// External sensor configuration.
    #[serde(default)]
    pub sensor: HomeSensorConfig,

    /// Home Assistant integration configuration.
    #[serde(default)]
    pub homeassistant: HomeAssistantConfig,

    /// Night mode (Home-specific, separate from thermal night mode).
    #[serde(default)]
    pub night_mode: HomeNightModeConfig,

    /// Reserved home-specific pool. Active overrides are refused by validation.
    #[serde(default)]
    pub pool: HomePoolConfig,
}

impl Default for HomeModeConfig {
    fn default() -> Self {
        Self {
            preset: default_home_preset(),
            target_watts: 0,
            temp_source: default_temp_source(),
            room_temp_c: default_room_temp(),
            electricity_rate: default_electricity_rate(),
            currency: default_currency(),
            electricity_rate_calibrated: false,
            sensor: HomeSensorConfig::default(),
            homeassistant: HomeAssistantConfig::default(),
            night_mode: HomeNightModeConfig::default(),
            pool: HomePoolConfig::default(),
        }
    }
}

fn default_home_preset() -> String {
    "medium".to_string()
}

fn default_temp_source() -> String {
    "manual".to_string()
}

fn default_room_temp() -> f32 {
    21.0
}

fn default_electricity_rate() -> f32 {
    0.12
}

fn default_currency() -> String {
    "USD".to_string()
}

/// External sensor configuration for Home mode.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomeSensorConfig {
    /// URL or device path for external temperature sensor.
    #[serde(default)]
    pub url: String,

    /// How often to poll the sensor (seconds).
    #[serde(default = "default_sensor_interval")]
    pub poll_interval_s: u16,
}

impl Default for HomeSensorConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            poll_interval_s: default_sensor_interval(),
        }
    }
}

fn default_sensor_interval() -> u16 {
    60
}

/// Home Assistant integration for Home mode.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomeAssistantConfig {
    /// Home Assistant entity ID (e.g., "sensor.living_room_temperature").
    #[serde(default)]
    pub entity_id: String,
}

/// Night mode configuration specific to Home mode.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomeNightModeConfig {
    /// Whether Home mode night mode is active.
    #[serde(default)]
    pub enabled: bool,

    /// Start hour (24h format).
    #[serde(default = "default_night_start")]
    pub start_hour: u8,

    /// End hour (24h format).
    #[serde(default = "default_night_end")]
    pub end_hour: u8,

    /// Maximum fan PWM during night hours.
    #[serde(default = "default_night_fan_pwm")]
    pub max_fan_pwm: u8,

    /// Reduce power target by this percentage during night hours.
    #[serde(default = "default_power_reduction")]
    pub power_reduction_pct: u8,

    /// Reduced frequency ceiling during night hours (MHz). Same default as
    /// `[thermal.night_mode].max_frequency_mhz`. Decrease-only.
    #[serde(default = "default_night_frequency")]
    pub max_frequency_mhz: u16,
}

impl Default for HomeNightModeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            start_hour: default_night_start(),
            end_hour: default_night_end(),
            max_fan_pwm: default_night_fan_pwm(),
            power_reduction_pct: default_power_reduction(),
            max_frequency_mhz: default_night_frequency(),
        }
    }
}

fn default_power_reduction() -> u8 {
    40
}

/// Reserved pool override for Home mode.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct HomePoolConfig {
    /// Pool URL for heater mode.
    #[serde(default)]
    pub url: String,

    /// Worker name.
    #[serde(default)]
    pub worker: String,

    /// Pool password.
    #[serde(default)]
    pub password: String,
}

impl HomePoolConfig {
    fn requests_override(&self) -> bool {
        let url = self.url.trim();
        let worker = self.worker.trim();
        let placeholder_password = self.password.is_empty() || self.password == "x";
        if placeholder_password && url.is_empty() && worker.is_empty() {
            return false;
        }
        // Older serializers and documentation materialized these placeholders
        // in saved configs. They never represented an active payout route.
        !(placeholder_password
            && url == "stratum+tcp://solo.ckpool.org:3333"
            && matches!(worker, "dcentos-home" | "dcentos-heater"))
    }
}

/// Hacker mode configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HackerModeConfig {
    /// Allow raw FPGA register read/write via API.
    #[serde(default = "default_true")]
    pub enable_raw_registers: bool,

    /// Allow raw I2C bus access via API.
    #[serde(default = "default_true")]
    pub enable_i2c_access: bool,

    /// Allow raw ASIC commands via API.
    #[serde(default = "default_true")]
    pub enable_asic_commands: bool,

    /// Allow PID parameter override via API.
    #[serde(default = "default_true")]
    pub enable_pid_override: bool,

    /// Maximum allowed frequency in hacker mode (MHz).
    #[serde(default = "default_hacker_max_freq")]
    pub max_frequency_mhz: u16,

    /// Minimum PIC value (= maximum voltage, ~9.1V at PIC value 50).
    #[serde(default = "default_hacker_max_voltage_pic")]
    pub max_voltage_pic: u8,

    /// Hacker mode thermal limit (absolute max, celsius).
    #[serde(default = "default_hacker_dangerous_temp")]
    pub dangerous_temp_override: u8,
}

impl Default for HackerModeConfig {
    fn default() -> Self {
        Self {
            enable_raw_registers: true,
            enable_i2c_access: true,
            enable_asic_commands: true,
            enable_pid_override: true,
            max_frequency_mhz: default_hacker_max_freq(),
            max_voltage_pic: default_hacker_max_voltage_pic(),
            dangerous_temp_override: default_hacker_dangerous_temp(),
        }
    }
}

fn default_hacker_max_freq() -> u16 {
    900
}

fn default_hacker_max_voltage_pic() -> u8 {
    50
}

fn default_hacker_dangerous_temp() -> u8 {
    85
}

// ---------------------------------------------------------------------------
// Stratum V2 configuration
// ---------------------------------------------------------------------------

/// Stratum V2 (SV2) specific configuration.
///
/// Controls SV2-specific behavior like encryption preferences,
/// pool authority verification, and channel type selection.
/// All fields have sane defaults — this entire section is optional in TOML.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sv2Config {
    /// Explicit owner opt-in. Prior versions reject unknown SV2 keys on rollback.
    #[serde(default, skip_serializing_if = "is_false")]
    pub experimental_ack: bool,
    /// Historical preference, retained for compatibility with saved configurations.
    #[serde(default = "default_true")]
    pub prefer_sv2: bool,

    /// Pool authority public key for Noise_NX certificate validation.
    /// When set, the client verifies the pool's identity during handshake.
    /// When absent, any pool certificate is accepted (TOFU model).
    #[serde(default)]
    pub pool_authority_pubkey: Option<String>,

    /// SV2 channel type: "standard" (pool builds coinbase) or "extended"
    /// (miner builds coinbase, for solo mining or custom transactions).
    #[serde(default = "default_channel_type")]
    pub channel_type: String,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl Default for Sv2Config {
    fn default() -> Self {
        Self {
            experimental_ack: false,
            prefer_sv2: true,
            pool_authority_pubkey: None,
            channel_type: default_channel_type(),
        }
    }
}

fn default_channel_type() -> String {
    "standard".to_string()
}

// ---------------------------------------------------------------------------
// Job Declaration configuration (SV2 template construction via bitcoind)
// ---------------------------------------------------------------------------

/// Job Declaration Protocol (JDP) configuration for SV2.
///
/// **Opt-in** (`enabled` default false). Supervisor `probe_once` is
/// connectivity proof, not mining-work injection. Live accepted shares
/// **BENCH_HOLD**; this is **not Braiins-parity** and **not** OCEAN DATUM.
///
/// When enabled, the miner connects to a local bitcoind to construct its own
/// block templates, enabling censorship resistance and custom transaction
/// selection. Requires SV2 extended channel.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobDeclarationConfig {
    /// Whether Job Declaration is enabled.
    #[serde(default)]
    pub enabled: bool,

    /// JD operating mode: "coinbase_only" or "full_template".
    #[serde(default = "default_jd_mode")]
    pub mode: String,

    /// bitcoind JSON-RPC URL.
    #[serde(default = "default_bitcoind_url")]
    pub bitcoind_rpc_url: String,

    /// bitcoind RPC username.
    #[serde(default)]
    pub bitcoind_rpc_user: String,

    /// bitcoind RPC password.
    #[serde(default)]
    pub bitcoind_rpc_password: String,

    /// bitcoind RPC cookie file path (alternative to user/password).
    #[serde(default)]
    pub bitcoind_rpc_cookie: String,

    /// SV2 Template Provider endpoint, usually backed by the local Bitcoin node.
    #[serde(default = "default_template_provider_url")]
    pub template_provider_url: String,

    /// Pool-side Job Declarator Server endpoint.
    #[serde(default)]
    pub job_declarator_url: String,

    /// Coinbase output address (for solo mining / JDP).
    #[serde(default)]
    pub coinbase_output_address: String,

    /// How often to refresh block templates from bitcoind (seconds).
    #[serde(default = "default_template_refresh")]
    pub template_refresh_interval_s: u32,

    /// Continue mining pool-provided templates if JD cannot commit custom work.
    #[serde(default = "default_true")]
    pub fallback_to_pool_templates: bool,

    /// Enable full-template mode where JDC agrees to reveal transaction data.
    #[serde(default)]
    pub declare_tx_data: bool,

    /// Additional serialized coinbase-output bytes reserved with the Template Provider.
    #[serde(default = "default_coinbase_output_max_additional_size")]
    pub coinbase_output_max_additional_size: u32,

    /// Additional sigops reserved with the Template Provider.
    #[serde(default)]
    pub coinbase_output_max_additional_sigops: u16,
}

fn default_bitcoind_url() -> String {
    "http://127.0.0.1:8332".to_string()
}

fn default_template_provider_url() -> String {
    "sv2+tcp://127.0.0.1:8442".to_string()
}

fn default_jd_mode() -> String {
    "coinbase_only".to_string()
}

fn default_coinbase_output_max_additional_size() -> u32 {
    512
}

fn default_template_refresh() -> u32 {
    30
}

impl Default for JobDeclarationConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: default_jd_mode(),
            bitcoind_rpc_url: default_bitcoind_url(),
            bitcoind_rpc_user: String::new(),
            bitcoind_rpc_password: String::new(),
            bitcoind_rpc_cookie: String::new(),
            template_provider_url: default_template_provider_url(),
            job_declarator_url: String::new(),
            coinbase_output_address: String::new(),
            template_refresh_interval_s: default_template_refresh(),
            fallback_to_pool_templates: true,
            declare_tx_data: false,
            coinbase_output_max_additional_size: default_coinbase_output_max_additional_size(),
            coinbase_output_max_additional_sigops: 0,
        }
    }
}

// ---------------------------------------------------------------------------
// LED configuration
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedConfig {
    /// Enable LED status indicators.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Mining heartbeat green LED on-time (milliseconds).
    #[serde(default = "default_heartbeat_on_ms")]
    pub heartbeat_on_ms: u16,

    /// Mining heartbeat green LED off-time (milliseconds).
    #[serde(default = "default_heartbeat_off_ms")]
    pub heartbeat_off_ms: u16,

    /// Default "Find My Miner" blink pattern ID from the built-in library.
    #[serde(default = "default_locate_pattern")]
    pub locate_pattern: String,

    /// How long the locate pattern plays before auto-stop (seconds).
    #[serde(default = "default_locate_duration_s")]
    pub locate_duration_s: u8,

    /// Flash green LED on accepted share.
    #[serde(default = "default_true")]
    pub flash_on_accepted_share: bool,

    /// Flash red LED on rejected share.
    #[serde(default = "default_true")]
    pub flash_on_rejected_share: bool,

    /// Disable user-facing LEDs during thermal night mode hours.
    #[serde(default)]
    pub night_mode_disable: bool,

    /// Celebrate lucky shares (10x+ above target difficulty).
    #[serde(default = "default_true")]
    pub celebration_on_lucky_share: bool,

    /// Chain status blink codes during init (flash count = chain number).
    #[serde(default = "default_true")]
    pub chain_status_blink_codes: bool,
}

impl Default for LedConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            heartbeat_on_ms: default_heartbeat_on_ms(),
            heartbeat_off_ms: default_heartbeat_off_ms(),
            locate_pattern: default_locate_pattern(),
            locate_duration_s: default_locate_duration_s(),
            flash_on_accepted_share: true,
            flash_on_rejected_share: true,
            night_mode_disable: false,
            celebration_on_lucky_share: true,
            chain_status_blink_codes: true,
        }
    }
}

fn default_heartbeat_on_ms() -> u16 {
    100
}

fn default_heartbeat_off_ms() -> u16 {
    900
}

fn default_locate_pattern() -> String {
    "imperial_march".to_string()
}

fn default_locate_duration_s() -> u8 {
    30
}

// ---------------------------------------------------------------------------
// Stratum V1 TCP relay (Phase 11B MVP)
// ---------------------------------------------------------------------------
//
// Dumb bidirectional TCP relay. bosminer connects to `listen_addr`; we forward
// the byte stream to `upstream_url` (a standard stratum+tcp:// pool). On
// S19j Pro `a lab unit` bosminer also opens a separate binary/Noise-like dev-fee
// session, so the relay can optionally route non-JSON first chunks to
// `binary_upstream_url`. Traffic stays byte-identical in both cases; only the
// session routing decision is local. See
// `DCENT_OS_Antminer/dcentrald/dcentrald/src/stratum_proxy.rs` for the full
// invariant list.

/// Stratum V1 TCP relay configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StratumProxyConfig {
    /// Address to listen on for bosminer connections, e.g. "127.0.0.1:3333".
    /// Default keeps the relay loopback-only so the LAN never sees it.
    #[serde(default = "default_proxy_listen")]
    pub listen_addr: String,

    /// Upstream pool URL, e.g. "stratum+tcp://btc.global.luxor.tech:700".
    /// Requires `stratum+tcp://host:port`. TLS schemes and bare host:port
    /// shortcuts are rejected.
    pub upstream_url: String,

    /// Optional alternate upstream for non-JSON first chunks.
    ///
    /// This exists for the S19j Pro `a lab unit` proxy path where bosminer keeps the
    /// user pool on Stratum V1 but also opens a separate 64-byte binary
    /// Noise/SV2-like dev-fee session. When set, first chunks that do not look
    /// like newline-delimited JSON-RPC are routed here instead of `upstream_url`.
    ///
    /// Example: `stratum2+tcp://a830bcc3.bos.braiins.com:3336`
    #[serde(default)]
    pub binary_upstream_url: Option<String>,
}

fn default_proxy_listen() -> String {
    "127.0.0.1:3333".to_string()
}

#[cfg(test)]
mod cgminer_lan_default_tests {
    use super::*;
    #[test]
    fn cgminer_monitoring_defaults_and_explicit_local_opt_out_are_consistent() {
        for config in [ApiConfig::default(), toml::from_str::<ApiConfig>("").unwrap()] {
            assert!(config.cgminer_bind_lan);
            assert!(!config.cgminer_lan_writes);
            assert!(!config.grpc.enabled);
            assert!(config.grpc.bind.parse::<std::net::IpAddr>().unwrap().is_loopback());
        }
        let local: ApiConfig = toml::from_str("cgminer_bind_lan=false").unwrap();
        assert!(!local.cgminer_bind_lan);
        assert!(!local.cgminer_lan_writes);
        assert!(toml::from_str::<ApiConfig>("cgminer_lan_writes='true'").is_err());
    }
}

/// X1/T4 (competitor-diff 2026-11-01): the `[thermal]` serde defaults are
/// unified with the supervisor (the ONE panic authority, RE-005) and carry a
/// nonzero fan floor, on both the `Default` impl and the omitted-key serde
/// path (the "silent zero floor" trap).
#[cfg(test)]
mod thermal_unified_default_tests {
    use super::*;

    #[test]
    fn x1_thermal_panic_default_is_unified_with_the_supervisor_authority() {
        let supervisor_panic_c =
            dcentrald_thermal::supervisor::ThermalSupervisorConfig::default().board_panic_c;
        assert_eq!(supervisor_panic_c, 70.0);
        for config in [
            ThermalConfig::default(),
            toml::from_str::<ThermalConfig>("").unwrap(),
            toml::from_str::<DcentraldConfig>("").unwrap().thermal,
            toml::from_str::<DcentraldConfig>("[thermal]").unwrap().thermal,
        ] {
            assert_eq!(
                config.dangerous_temp_c as f32,
                supervisor_panic_c,
                "the [thermal] panic default must equal the supervisor board-panic authority (X1)"
            );
        }
    }

    /// X1 follow-up: the default is BOUND to the supervisor authority by
    /// construction — `default_dangerous_temp()` reads the same exported
    /// constant the supervisor's `default_board_panic()` returns. Changing
    /// one without the other fails here instead of re-opening the
    /// three-layer drift.
    #[test]
    fn x1_panic_default_binds_by_construction_to_the_authority_constant() {
        use dcentrald_thermal::supervisor::BOARD_PANIC_CUT_AUTHORITY_C;
        assert_eq!(
            dcentrald_thermal::supervisor::ThermalSupervisorConfig::default().board_panic_c,
            BOARD_PANIC_CUT_AUTHORITY_C
        );
        for config in [
            ThermalConfig::default(),
            toml::from_str::<ThermalConfig>("").unwrap(),
            toml::from_str::<DcentraldConfig>("").unwrap().thermal,
        ] {
            assert_eq!(
                config.dangerous_temp_c as f32,
                BOARD_PANIC_CUT_AUTHORITY_C,
                "the omitted-key default must derive from the authority constant (X1)"
            );
        }
    }

    /// X1 follow-up: the effective cut from this config. Armed supervisor ⇒
    /// min(knob, board_panic_c) — the shipped explicit values (80/85) are
    /// upper bounds, cut still at 70. Not armed ⇒ the knob cuts (the
    /// controller's EmergencyShutdown path on supervisor-disabled lanes).
    #[test]
    fn x1_effective_cut_reconciles_the_operator_knob_with_the_supervisor_authority() {
        // Default config (knob 70, supervisor panic 70): 70 either way.
        let default_cfg = ThermalConfig::default();
        assert_eq!(default_cfg.effective_board_panic_c(true), 70.0);
        assert_eq!(default_cfg.effective_board_panic_c(false), 70.0);

        // Shipped-toml shape: knob 80 with the default 70 supervisor panic.
        let knob80: ThermalConfig =
            toml::from_str("dangerous_temp_c = 80\n").unwrap();
        assert_eq!(knob80.supervisor.board_panic_c, 70.0);
        assert_eq!(
            knob80.effective_board_panic_c(true),
            70.0,
            "an armed supervisor cuts at its panic — the 80 knob never cuts there (X1 dead-knob trap)"
        );
        assert_eq!(
            knob80.effective_board_panic_c(false),
            80.0,
            "supervisor-disabled lanes: the knob IS the cut"
        );

        // Operator tightening below the panic is honored on both lanes.
        let knob65: ThermalConfig =
            toml::from_str("dangerous_temp_c = 65\n").unwrap();
        assert_eq!(knob65.effective_board_panic_c(true), 65.0);

        // Explicit `[thermal.supervisor].enabled = false` disarms even when
        // the platform would arm it — the knob cuts.
        let opt_out: ThermalConfig = toml::from_str(
            "dangerous_temp_c = 80\n[supervisor]\nenabled = false\n",
        )
        .unwrap();
        assert_eq!(opt_out.effective_board_panic_c(true), 80.0);
    }

    #[test]
    fn t4_omitted_fan_min_pwm_key_no_longer_defaults_to_a_silent_zero_floor() {
        for config in [
            ThermalConfig::default(),
            toml::from_str::<ThermalConfig>("").unwrap(),
            toml::from_str::<ThermalConfig>("fan_max_pwm = 30").unwrap(),
        ] {
            assert_ne!(
                config.fan_min_pwm, 0,
                "an omitted fan_min_pwm key must never enable a 0-percent floor (T4)"
            );
            assert_eq!(config.fan_min_pwm, 10);
            // The floor reconciles to the platform cap at consumption:
            // min(floor, cap) — the mandatory am2 home-unit PWM-30 quiet
            // cap always wins.
            assert_eq!(
                dcentrald_thermal::profiles::effective_fan_min_pwm(
                    config.fan_min_pwm,
                    config.fan_max_pwm
                ),
                10,
                "floor 10 under the default home cap 30 must stay 10"
            );
        }
    }

    /// T5 (competitor-diff follow-up 5): the daemon `[thermal]` defaults
    /// equal the decided per-model baseline row of
    /// `dcentrald-thermal`'s `MODEL_THERMAL_DEFAULTS` (the truth-table-§2
    /// SSOT that replaces the three-layer default drift). The shipped tomls
    /// carry explicit operator values on top of this baseline; this test
    /// pins the DEFAULTS so the layers cannot drift apart again.
    #[test]
    fn t5_thermal_defaults_equal_the_decided_table_baseline() {
        let baseline = dcentrald_thermal::profiles::model_thermal_defaults(
            dcentrald_thermal::supervisor::SupervisorPlatform::Unknown,
        );
        let config = ThermalConfig::default();
        assert_eq!(f32::from(config.target_temp_c), baseline.board_target_c);
        assert_eq!(f32::from(config.hot_temp_c), baseline.board_hot_c);
        assert_eq!(
            f32::from(config.dangerous_temp_c),
            baseline.board_panic_c,
            "the daemon panic default must equal the decided table's baseline row (T5/X1)"
        );
        assert_eq!(config.fan_min_pwm, baseline.fan_min_pwm);
        assert_eq!(config.fan_max_pwm, baseline.fan_max_pwm);
        assert_eq!(config.supervisor.min_fans, baseline.min_fans);
        assert_eq!(
            config.supervisor.board_panic_c,
            baseline.board_panic_c,
            "the supervisor layer and the table must agree on the cutting authority"
        );
    }
}

/// Deterministic malformed-corpora suite for `dcentrald.toml` (lane
/// `prod-ready/config-robust-20261013`; wave-2 house pattern — truncations
/// at every boundary, type swaps, numeric extremes, UTF-8 abuse, duplicate
/// keys, deep nesting). Invariant: parse + normalize + validate NEVER panic;
/// invalid values fail closed with the documented error; the donation
/// 0-default posture is pinned; the validator's own donation.percent rule
/// is pinned AS-IS (see the NaN note below).
#[cfg(test)]
mod config_robustness_tests {
    use super::*;

    /// Parse + normalize + validate one TOML text; panics propagate (that
    /// is the property under test), errors are returned.
    fn run(text: &str) -> Result<DcentraldConfig> {
        let mut config: DcentraldConfig = toml::from_str(text)?;
        config.normalize_legacy_fields()?;
        config.validate()?;
        Ok(config)
    }

    /// A section-only document (every other section at its serde default).
    fn section(body: &str) -> String {
        body.to_string()
    }

    /// Every strict prefix of a realistic full config goes through the whole
    /// load path; none may panic, and none may silently parse a HALF section
    /// (deny_unknown_fields + TOML grammar make partial sections errors).
    /// Truncation is at CHAR boundaries (a `&str` cannot hold a partial
    /// UTF-8 sequence — serde delivers only whole chars on the wire).
    #[test]
    fn full_document_truncations_at_every_boundary_never_panic() {
        let full = include_str!("../../dcentrald.toml");
        for (cut, _) in full.char_indices() {
            let outcome = run(&full[..cut]);
            // A prefix ending exactly at a section boundary can parse; the
            // property pinned here is totality (no panic) + fail-closed.
            let _ = outcome;
        }
        // The FULL shipped config itself must load.
        run(full).expect("the shipped dcentrald.toml must parse and validate");
    }

    /// THE POSTURE PIN: absent donation fields mean ZERO donation. An empty
    /// document, a document with no `[donation]` section, and a `[donation]`
    /// section carrying only `enabled = true` all yield percent == 0.0 —
    /// the shipped no-fee default is structural, not a convention.
    #[test]
    fn donation_is_zero_by_default_on_absent_fields() {
        for text in ["", "[pool]\n", "[donation]\nenabled = true\n"] {
            let config = run(text).expect("defaults must validate");
            assert_eq!(config.donation.percent, 0.0, "text={text:?}");
            assert!(!config.donation.enabled || text.contains("enabled = true"));
        }
        let empty = run("").unwrap();
        assert!(!empty.donation.enabled);
        assert_eq!(empty.donation.cycle_duration_s, 3600);
        // The empty document IS the management-only default (modulo the
        // forced mining disable) — same donation posture.
        assert_eq!(
            DcentraldConfig::management_only_default().donation.percent,
            0.0
        );
    }

    /// donation.percent bounds: [0.0, 5.0] inclusive on both ends
    /// (product policy in `validate_for_platform`), with the hard sanity
    /// gate at the deserialization boundary underneath it (finite and
    /// 0.0..=100.0 — wave-9 config-robust2 quirk 1). NaN no longer
    /// sneaks through the comparisons: it is a PARSE error now. The two
    /// layers are distinguishable by message (deserialize gate names the
    /// field + 0.0..100.0 + example; validate names 0.0..5.0).
    #[test]
    fn donation_percent_bounds_and_the_nan_edge() {
        for (percent, ok) in [
            ("-1.0", false),
            ("0.0", true),
            ("2.5", true),
            ("5.0", true),
            ("5.01", false),
            ("100.0", false), // parses the sanity gate, refused by the 5.0 product policy
            ("inf", false),
            ("-inf", false),
            ("nan", false), // wave-8 PIN resolved: deserialize gate rejects NaN
        ] {
            let text = section(&format!("[donation]\npercent = {percent}"));
            let outcome = run(&text);
            assert_eq!(
                outcome.is_ok(),
                ok,
                "percent={percent}: {:?}",
                outcome.err().map(|e| e.to_string())
            );
        }
        // The NaN outcome is pinned EXACTLY: the whole TOML parse fails at
        // the deserialization boundary with the plain-language error (no
        // NaN value can leave the config layer any more).
        let err = run("[donation]\npercent = nan")
            .expect_err("NaN must be rejected at deserialize time");
        let msg = err.to_string();
        assert!(msg.contains("percent"), "names the field: {msg}");
        assert!(msg.contains("NaN"), "echoes the bad value: {msg}");
        assert!(
            msg.contains("0.0") && msg.contains("100.0"),
            "states the allowed range: {msg}"
        );
        assert!(msg.contains("2.0"), "shows a valid example: {msg}");
        // Layering pin: a finite-but-over-product-policy value (100.0)
        // passes the deserialize gate and is refused by `validate()` with
        // the 0.0..5.0 product-policy message instead.
        let policy_err = run("[donation]\npercent = 100.0")
            .expect_err("100.0 must fail the product policy");
        let policy_msg = policy_err.to_string();
        assert!(
            policy_msg.contains("5.0"),
            "product policy message: {policy_msg}"
        );
        assert!(
            !policy_msg.contains("not percentages"),
            "not the deserialize-gate message: {policy_msg}"
        );
        // And the sanity gate itself ACCEPTS the documented boundaries
        // (0.0 / 2.0 / 100.0) when validate() is not in the way — prove
        // via a bare DonationConfig deserialization.
        for good in ["percent = 0.0", "percent = 2.0", "percent = 100.0"] {
            let parsed: DonationConfig =
                toml::from_str(good).unwrap_or_else(|err| panic!("{good}: {err}"));
            assert!(
                parsed.percent.is_finite() && (0.0..=100.0).contains(&parsed.percent),
                "{good}"
            );
        }
        // The sanity gate fires inside full documents too (embedded in
        // DcentraldConfig, not just standalone).
        assert!(toml::from_str::<DcentraldConfig>("[donation]\npercent = nan\nenabled = false")
            .is_err());
        // Strictness did not leak: unknown donation keys were already
        // denied (deny_unknown_fields) — still denied.
        assert!(toml::from_str::<DonationConfig>("percent = 2.0\ntypo = 1").is_err());
    }

    /// donation.cycle_duration_s bounds: [60, 86400] u64 inclusive; 0 and
    /// u64 extremes fail closed; beyond-u64 is a TOML parse error.
    #[test]
    fn donation_cycle_duration_bounds_including_zero_and_overflow() {
        for (value, ok) in [
            ("0", false),
            ("59", false),
            ("60", true),
            ("3600", true),
            ("86400", true),
            ("86401", false),
            ("18446744073709551615", false), // u64::MAX — over the 86400 bound
        ] {
            let text = section(&format!("[donation]\ncycle_duration_s = {value}"));
            let outcome = run(&text);
            assert_eq!(
                outcome.is_ok(),
                ok,
                "cycle_duration_s={value}: {:?}",
                outcome.err().map(|e| e.to_string())
            );
        }
        // u64::MAX + 1 does not fit the field type: parse error, no panic.
        assert!(toml::from_str::<DcentraldConfig>(
            "[donation]\ncycle_duration_s = 18446744073709551616"
        )
        .is_err());
        // Negative durations are not representable (u64): parse error.
        assert!(toml::from_str::<DcentraldConfig>(
            "[donation]\ncycle_duration_s = -1"
        )
        .is_err());
    }

    /// Thermal ladder: strictly target < hot < dangerous <= 90, fan PWM
    /// ordering and the PWM_MAX ceiling. u8 extremes and type swaps.
    #[test]
    fn thermal_ladder_and_fan_bounds_corpus() {
        for (body, ok) in [
            ("[thermal]\ntarget_temp_c = 60\nhot_temp_c = 70\ndangerous_temp_c = 80\n", true),
            // Equal rungs fail.
            ("[thermal]\ntarget_temp_c = 70\nhot_temp_c = 70\ndangerous_temp_c = 80\n", false),
            ("[thermal]\ntarget_temp_c = 60\nhot_temp_c = 80\ndangerous_temp_c = 80\n", false),
            // Residential ceiling.
            ("[thermal]\ntarget_temp_c = 60\nhot_temp_c = 70\ndangerous_temp_c = 91\n", false),
            ("[thermal]\ntarget_temp_c = 60\nhot_temp_c = 70\ndangerous_temp_c = 90\n", true),
            // u8 extremes.
            ("[thermal]\ntarget_temp_c = 0\nhot_temp_c = 1\ndangerous_temp_c = 2\n", true),
            ("[thermal]\ntarget_temp_c = 254\nhot_temp_c = 255\ndangerous_temp_c = 256\n", false), // 256 over u8
            // Fan ordering + ceiling.
            ("[thermal]\nfan_min_pwm = 10\nfan_max_pwm = 30\n", true),
            ("[thermal]\nfan_min_pwm = 40\nfan_max_pwm = 30\n", false),
            ("[thermal]\nfan_max_pwm = 100\n", true),
            ("[thermal]\nfan_max_pwm = 101\n", false),
            // Type swaps.
            ("[thermal]\ntarget_temp_c = 60.5\n", false),
            ("[thermal]\ntarget_temp_c = \"60\"\n", false),
            ("[thermal]\ntarget_temp_c = -1\n", false),
        ] {
            let outcome = run(&section(body));
            assert_eq!(
                outcome.is_ok(),
                ok,
                "{body}: {:?}",
                outcome.err().map(|e| e.to_string())
            );
        }
    }

    /// Weighted-split routing: the full split contract (mode string, both
    /// pools present, bps pair sums to exactly 10000 with both > 0, cycle
    /// 120..=86400, and the minimum-window safety floor).
    #[test]
    fn weighted_split_contract_corpus() {
        let valid_split = "\
            [pool]\n\
            url = \"stratum+tcp://primary.example:3333\"\n\
            worker = \"w\"\n\
            routing_mode = \"weighted_split\"\n\
            split_bps = 8000\n\
            split_cycle_duration_s = 1800\n\
            \n\
            [pool.failover1]\n\
            url = \"stratum+tcp://secondary.example:3333\"\n\
            worker = \"w\"\n\
            split_bps = 2000\n";
        run(valid_split).expect("the canonical split must validate");

        let mutations: Vec<(&str, &str, bool)> = vec![
            // Mode string typo fails.
            ("routing_mode = \"weighted_split\"", "routing_mode = \"weighted-splat\"", false),
            // Split mode without a secondary fails.
            ("\n[pool.failover1]\nurl = \"stratum+tcp://secondary.example:3333\"\nworker = \"w\"\nsplit_bps = 2000", "", false),
            // bps must sum to exactly 10000.
            ("split_bps = 8000", "split_bps = 7000", false),
            ("split_bps = 8000", "split_bps = 8001", false),
            // cycle bounds — COMPOUND: 120..=86400 AND (cycle * min_bps)/10000
            // >= 60s, so at 2000 secondary bps the real floor is cycle 300
            // (exactly a 60s smallest window). 120 parses the range bound but
            // fails the window floor.
            ("split_cycle_duration_s = 1800", "split_cycle_duration_s = 0", false),
            ("split_cycle_duration_s = 1800", "split_cycle_duration_s = 119", false),
            ("split_cycle_duration_s = 1800", "split_cycle_duration_s = 120", false),
            ("split_cycle_duration_s = 1800", "split_cycle_duration_s = 299", false),
            ("split_cycle_duration_s = 1800", "split_cycle_duration_s = 300", true),
            ("split_cycle_duration_s = 1800", "split_cycle_duration_s = 86400", true),
            ("split_cycle_duration_s = 1800", "split_cycle_duration_s = 86401", false),
            ("split_cycle_duration_s = 1800", "split_cycle_duration_s = 18446744073709551615", false),
            // A secondary split_bps of 0 fails even though the sum check runs first.
            ("split_bps = 8000", "split_bps = 10000", false), // secondary stays 2000 -> sum 12000
        ];
        for (from, to, ok) in &mutations {
            let mutated = valid_split.replacen(from, to, 1);
            let outcome = run(&mutated);
            assert_eq!(
                outcome.is_ok(),
                *ok,
                "{to}: {:?}",
                outcome.err().map(|e| e.to_string())
            );
        }

        // Defaults: routing_mode absent = "failover", split cycle default 1800.
        let plain = run("[pool]\nurl = \"stratum+tcp://p.example:3333\"\nworker = \"w\"\n")
            .expect("plain failover config validates");
        assert_eq!(plain.pool.routing_mode, "failover");
        assert_eq!(plain.pool.split_cycle_duration_s, 1800);
        assert!(plain.pool.split_bps.is_none());
    }

    /// Watchdog zero-interval gate (tokio interval panics on zero) and the
    /// thermal pid_interval_s finite-(0,60] gate.
    #[test]
    fn zero_interval_knobs_fail_closed_at_load() {
        // Watchdog is enabled by default -> kick_interval_s = 0 must fail.
        let outcome = run("[watchdog]\nkick_interval_s = 0");
        assert!(outcome.is_err(), "zero kick interval must fail closed");
        // Explicitly disabled watchdog may carry any cadence (kicker never built).
        run("[watchdog]\nenabled = false\nkick_interval_s = 0")
            .expect("disabled watchdog is not gated");
        // pid_interval_s: NaN, 0, negative, > 60 fail; boundaries pass.
        for (value, ok) in [
            ("0.0", false),
            ("0.001", true),
            ("60.0", true),
            ("60.1", false),
            ("nan", false),
            ("inf", false),
            ("-1.0", false),
        ] {
            let outcome = run(&section(&format!("[thermal]\npid_interval_s = {value}")));
            assert_eq!(outcome.is_ok(), ok, "pid_interval_s={value}");
        }
    }

    /// Structure abuse: duplicate keys, unknown fields/sections (the CE #1
    /// phantom-section posture), deep nesting, non-string worker names and
    /// UTF-8 worker content.
    #[test]
    fn structural_abuse_corpus_fails_closed() {
        // Duplicate keys are a TOML error.
        assert!(toml::from_str::<DcentraldConfig>(
            "[general]\nhostname = \"a\"\nhostname = \"b\""
        )
        .is_err());
        // Unknown section (typo'd) is refused — the CE audit #1 posture.
        assert!(toml::from_str::<DcentraldConfig>("[genera1]\nhostname = \"a\"").is_err());
        // Unknown field inside a known section.
        assert!(toml::from_str::<DcentraldConfig>("[general]\nhostname1 = \"a\"").is_err());
        // Deep nesting as an unknown tree.
        assert!(toml::from_str::<DcentraldConfig>("[a.b.c.d.e]\nx = 1").is_err());
        // Wrong scalar types.
        assert!(toml::from_str::<DcentraldConfig>("[pool]\nurl = 3333").is_err());
        assert!(toml::from_str::<DcentraldConfig>("[general]\nlog_level = 5").is_err());
        // UTF-8 multibyte worker names PARSE (validation is elsewhere); no
        // panic anywhere in the pipeline. A worker of only whitespace is
        // "unconfigured" (has_configured_pool false).
        let cfg = run("[pool]\nurl = \"stratum+tcp://p.example:3333\"\nworker = \"英雄ワーカー\"")
            .expect("multibyte worker names are legal strings");
        assert!(cfg.has_configured_pool());
        // Half-configured pool (URL set, whitespace-only worker) is refused
        // under mine-by-default (enabled=true), while parsing cleanly as
        // unconfigured when mining is explicitly disabled.
        assert!(
            run("[pool]\nurl = \"stratum+tcp://p.example:3333\"\nworker = \"   \"").is_err(),
            "half-configured pool must fail closed when mining.enabled defaults true"
        );
        let blank = run(
            "[mining]\nenabled = false\n[pool]\nurl = \"stratum+tcp://p.example:3333\"\nworker = \"   \"",
        )
        .expect("whitespace worker parses when mining is disabled");
        assert!(!blank.has_configured_pool());
        // A 64 KiB worker name parses without panic (the 1 MiB file bound is
        // the load-path limit; parse itself must be total).
        let huge = "w".repeat(65_536);
        let text = format!(
            "[pool]\nurl = \"stratum+tcp://p.example:3333\"\nworker = \"{huge}\""
        );
        assert!(run(&text).is_ok());
    }
}

#[cfg(test)]
mod config_corpus_sweep_tests {
    //!  config-robust2 quirk 4: the shipped dcentrald TOML corpus
    //! sweep.
    //!
    //! Every operator-facing config variant the repo ships (workspace-root
    //! `dcentrald*.toml`, `configs/**.toml`, and the frozen
    //! config-migration fixtures) is:
    //!
    //! 1. parsed through the STRICT daemon schema (`deny_unknown_fields`
    //!    on every daemon config struct AND, since this wave, on
    //!    `dcentrald-autotuner`'s `[autotuner]` surface) — a variant that
    //!    stopped parsing fails here, not on a miner;
    //! 2. round-tripped parse -> serialize -> parse with stable bytes;
    //! 3. classified against the full `load()` path (normalize +
    //!    validate) with a pinned, per-file-reasoned expectation;
    //! 4. re-checked with the NEW validators firing on top of every real
    //!    variant (donation `percent = nan` injected into the parsed
    //!    table must be rejected with the quirk-1 message; an
    //!    `[autotuner]` typo must be rejected with the quirk-3
    //!    unknown-field error).
    //!
    //! The corpus is git-TRACKED (nothing here is a gitignored held
    //! fixture), so the bootstrap-marker pattern does not apply; the
    //! equivalent guard is the EXACT inventory assertion: the sweep
    //! cannot silently shrink because a deleted/renamed variant fails
    //! the pinned count. 's lane note called this corpus "55
    //! variants"; the tracked superset swept here is 62 (52
    //! root+configs `dcentrald*.toml`, 8 `configs/beta/*`, 2 frozen
    //! migration fixtures) — reconciliation in the config-robust2
    //! LANE-NOTE.md.

    use super::*;
    use std::path::{Path, PathBuf};

    type Table = toml::map::Map<String, toml::Value>;

    /// This module lives in <dcentrald-workspace>/dcentrald/src/config.rs,
    /// so the workspace root (where the corpus files live) is ONE level
    /// above CARGO_MANIFEST_DIR.
    fn workspace_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(1)
            .unwrap()
            .to_path_buf()
    }

    fn walk_toml(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(read) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in read {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk_toml(&path, out);
            } else if path.extension().is_some_and(|e| e == "toml") {
                out.push(path);
            }
        }
    }

    /// The shipped corpus: every tracked daemon-config toml variant.
    fn corpus_files() -> Vec<PathBuf> {
        let root = workspace_root();
        let mut files: Vec<PathBuf> = Vec::new();

        let mut tomls_in = |dir: &Path| -> Vec<PathBuf> {
            let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
                .unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()))
                .map(|e| e.unwrap().path())
                .filter(|p| p.is_file() && p.extension().is_some_and(|e| e == "toml"))
                .collect();
            entries.sort();
            entries
        };

        // Workspace-root shipped variants: root `dcentrald*.toml` only
        // (excludes the toolchain tomls that also live at the root —
        // Cargo.toml, deny.toml, rust-toolchain.toml, .cargo/config.toml).
        files.extend(
            tomls_in(&root).into_iter().filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.to_ascii_lowercase().starts_with("dcentrald"))
            }),
        );
        // Model/bench variant directory, recursively (incl. configs/beta/*).
        walk_toml(&root.join("configs"), &mut files);
        // Frozen config-migration fixtures.
        walk_toml(
            &root
                .join("dcentrald")
                .join("tests")
                .join("fixtures")
                .join("config_migration"),
            &mut files,
        );

        files.sort();
        files.dedup();
        files
    }

    fn rel_name(path: &Path) -> String {
        path.strip_prefix(workspace_root())
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/")
    }

    fn read_text(path: &Path) -> String {
        std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
    }

    /// The tracked-corpus guard: the sweep may never silently shrink.
    /// (This module runs from a git checkout of the repo; a corpus file
    /// is by definition tracked — wave-8's "55" reconciles to this 62.)
    #[test]
    fn corpus_inventory_is_pinned_exactly() {
        let files = corpus_files();
        let names: Vec<String> = files.iter().map(|p| rel_name(p)).collect();
        // The S19 Slim bare-APW3 seed brought the corpus to 63. The
        // guarded S19j Pro Native SD route adds its cold-idle default.
        // The native S9 image adds its baked management default, and WP-21
        // added drop1_explicit_sv2.toml bringing the tracked corpus to 70.
        assert_eq!(
            names.len(),
            70,
            "corpus size drifted — update this pin AND the classification \
             test together, with a reason per added/removed file: {names:#?}"
        );
        assert!(names.iter().all(|n| n.ends_with(".toml")), "{names:#?}");
        assert!(names.contains(&"dcentrald.toml".to_string()), "{names:#?}");
        assert!(
            names.contains(&"configs/beta/am1-s15-baked-default.toml".to_string()),
            "{names:#?}"
        );
        assert!(
            names.contains(&"configs/dcentrald_s19_slim_bare_apw3.toml".to_string()),
            "LOKI-L1 fleet seed must stay in the tracked corpus: {names:#?}"
        );
        for name in [
            "configs/dcentrald_s19jpro_sd_idle_default.toml",
            "dcentrald/tests/fixtures/config_migration/drop1_s9_baked.toml",
            "dcentrald/tests/fixtures/config_migration/drop1_s9_dashboard.toml",
            "dcentrald/tests/fixtures/config_migration/drop1_wizard_bare_apw3.toml",
            "dcentrald/tests/fixtures/config_migration/drop1_wizard_loki.toml",
            "configs/beta/am1-s9-baked-default.toml",
        ] {
            assert!(names.iter().any(|entry| entry == name), "{name}: {names:#?}");
        }
        assert!(
            names.contains(
                &"dcentrald/tests/fixtures/config_migration/frozen_beta_legacy_heater.toml"
                    .to_string()
            ),
            "{names:#?}"
        );
    }

    #[test]
    fn drop1_fixture_corpus_loads_or_reports_reason() {
        let dir = std::env::temp_dir().join(format!("drop1-wp21-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let raw = include_str!("../tests/fixtures/config_migration/drop1_explicit_sv2.toml");
        for spelling in ["sv2", "v2"] {
            let sample = dir.join(spelling);
            std::fs::create_dir_all(&sample).unwrap();
            let path = sample.join("dcentrald.toml");
            // With registered board identity and explicit mining.enabled intent,
            // SV2/V2 fallback preserves the owner's V1 endpoint and records sv1_fallback.
            std::fs::write(sample.join("board_target"), "am1-s9\n").unwrap();
            let text = format!(
                "{}\n[mining]\nenabled = true\n",
                raw.replace("protocol = \"sv2\"", &format!("protocol = \"{spelling}\""))
            );
            std::fs::write(&path, &text).unwrap();
            let migrated = drop1::migrate(&path, &text, &sample).unwrap();
            let cfg: DcentraldConfig = toml::from_str(&migrated).unwrap();
            assert_eq!(cfg.pool.protocol.as_deref(), Some("sv1"));
            assert_eq!(cfg.pool.worker, "migration-fixture");
            assert_eq!(cfg.pool.url, "stratum+tcp://owner.pool.lan:3333");
            assert!(!cfg.sv2.experimental_ack);
            assert_eq!(cfg.pool.sv2_mining_dialect, Sv2MiningDialect::LegacyBraiins);
            let notices: Vec<String> = serde_json::from_slice(
                &std::fs::read(path.with_extension("toml.upgrade-notices")).unwrap()).unwrap();
            assert!(notices.iter().any(|notice| notice == "sv1_fallback"));
            assert_eq!(drop1::migrate(&path, &migrated, &sample).unwrap(), migrated);

            // Fail-closed control: without board identity or explicit mining.enabled
            // intent, WP-24d migration clears the ambiguous pool and emits confirm_pool.
            let unreg = dir.join(format!("{spelling}-unregistered"));
            std::fs::create_dir_all(&unreg).unwrap();
            let unreg_path = unreg.join("dcentrald.toml");
            let unreg_text = raw.replace("protocol = \"sv2\"", &format!("protocol = \"{spelling}\""));
            std::fs::write(&unreg_path, &unreg_text).unwrap();
            let unreg_migrated = drop1::migrate(&unreg_path, &unreg_text, &unreg).unwrap();
            let unreg_cfg: DcentraldConfig = toml::from_str(&unreg_migrated).unwrap();
            assert_eq!(unreg_cfg.pool.protocol.as_deref(), Some("sv1"));
            assert!(unreg_cfg.pool.url.is_empty() && unreg_cfg.pool.worker.is_empty());
            let unreg_notices: Vec<String> = serde_json::from_slice(
                &std::fs::read(unreg_path.with_extension("toml.upgrade-notices")).unwrap()).unwrap();
            assert!(unreg_notices.iter().any(|notice| notice == "confirm_pool"));
        }
        std::fs::remove_dir_all(&dir).unwrap();
        let corpus = workspace_root().join("dcentrald/tests/fixtures/config_migration");
        for name in [
            "drop1_s9_baked", "drop1_s9_dashboard",
            "drop1_wizard_loki", "drop1_wizard_bare_apw3",
        ] {
            let path = corpus.join(format!("{name}.toml"));
            let original = std::fs::read(&path).unwrap();
            let loaded = DcentraldConfig::load(path.to_str().unwrap());
            if name == "drop1_wizard_bare_apw3" {
                let error = loaded.unwrap_err();
                assert!(error.chain().any(|e| e.to_string() == "bare APW3 requires an explicit no-peer declaration"));
            } else {
                let config = loaded.unwrap();
                if name == "drop1_s9_baked" {
                    assert!(config.pool.url.is_empty());
                    assert!(!config.mining.enabled);
                } else if name == "drop1_wizard_loki" {
                    let fixed_rail = config.power.psu_override.unwrap();
                    assert!(fixed_rail.enabled);
                    assert_eq!(fixed_rail.psu_hardware_variant, Some(PsuHardwareVariant::Loki));
                    assert_eq!(config.mqtt.topic_prefix, "fixture/loki");
                } else {
                    assert!(config.mining.enabled);
                    assert_eq!(config.mqtt.topic_prefix, "dcentrald");
                    let tuner = toml::Value::try_from(config.autotuner).unwrap();
                    let schedule: dcentrald_autotuner::PowerSchedule =
                        tuner.get("schedule").expect("saved overnight cap must survive loading")
                            .clone().try_into().unwrap();
                    assert_eq!(schedule.target_for_hour(23), Some(600));
                }
            }
            assert_eq!(std::fs::read(path).unwrap(), original);
        }
    }

    #[test]
    fn pre_0110_snapshot_is_exact_and_retry_safe() {
        let root = std::env::temp_dir().join(format!("drop1-snapshot-{}", std::process::id()));
        let dir = root.join("data");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("dcentrald.toml");
        let raw = include_str!("../tests/fixtures/config_migration/drop1_s9_dashboard.toml")
            .replace("pool.example.invalid", "owner.pool.lan")
            .replace("[mining]\nenabled = true", "[mining]\nenabled = false")
            .replace("start_hour = 22", "start_hour = 0").replace("end_hour = 6", "end_hour = 0");
        std::fs::write(&path, &raw).unwrap();
        let identity = root.join("identity");
        std::fs::create_dir_all(&identity).unwrap();
        std::fs::write(identity.join("board_target"), "am1-s9").unwrap();
        let load = || DcentraldConfig::load(path.to_str().unwrap()).unwrap();
        let cfg = load();
        assert!(cfg.has_configured_pool());
        assert!(!cfg.mining.enabled && !cfg.mining_start_enabled());
        assert_eq!(cfg.general.schema_version, Some(2));
        assert_eq!(cfg.mqtt.topic_prefix, "");
        assert_eq!(cfg.pool.url, "stratum+tcp://owner.pool.lan:3333");
        assert_eq!(cfg.pool.protocol.as_deref(), Some("sv1"));
        let schedule = toml::Value::try_from(cfg.autotuner).unwrap();
        assert!(schedule["schedule"]["slots"].as_array().unwrap().is_empty());
        assert_eq!(std::fs::read_to_string(path.with_extension("toml.pre-0.11.0")).unwrap(), raw);
        // An owner can now explicitly set a full-day cap on this same bank.
        let revised = raw.replace("schema_version = 1", "schema_version = 2");
        std::fs::write(&path, &revised).unwrap();
        let tuner = toml::Value::try_from(load().autotuner).unwrap();
        let schedule: dcentrald_autotuner::PowerSchedule = tuner["schedule"].clone().try_into().unwrap();
        assert_eq!(schedule.target_for_hour(15), Some(600));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), revised);
        assert_eq!(std::fs::read_to_string(path.with_extension("toml.pre-0.11.0")).unwrap(), raw);
        // Reconstruct an interrupted upgrade with its durable snapshot and
        // an old-schema primary edited before the retry.
        let edited = raw.replace("fixture.s9", "owner.edited");
        std::fs::write(&path, &edited).unwrap();
        assert!(DcentraldConfig::load(path.to_str().unwrap()).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), edited);
        assert_eq!(std::fs::read_to_string(path.with_extension("toml.pre-0.11.0")).unwrap(), raw);
        std::fs::write(&path, &raw).unwrap();
        assert_eq!(load().general.schema_version, Some(2));
        // A reset or removal of the primary must never resurrect the snapshot.
        std::fs::remove_file(&path).unwrap();
        assert!(DcentraldConfig::load(path.to_str().unwrap()).is_err());
        assert!(!path.exists());
        assert_eq!(std::fs::read_to_string(path.with_extension("toml.pre-0.11.0")).unwrap(), raw);
        for (case, board, pool, configured, reason) in [
            ("owner", "am3-s21", "owner.pool.lan", true, "sv1_fallback"),
            ("ambiguous", "am3-s21", "owner.pool.lan", false, "confirm_pool"),
            ("partial-backup", "am3-s21", "owner.pool.lan", false, "confirm_pool"),
            ("gap", "am2-s19pro", "owner.pool.lan", true, "crash_cut_ack_required"),
            ("sample", "am1-s9", "pool.example.invalid", false, "confirm_pool"),
            ("seed", "am1-s9", "btc.global.luxor.tech", false, "confirm_pool"),
        ] {
            let bank = root.join(case);
            std::fs::create_dir_all(bank.join("data")).unwrap();
            std::fs::create_dir_all(bank.join("identity")).unwrap();
            std::fs::write(bank.join("identity/board_target"), board).unwrap();
            let primary = bank.join("data/dcentrald.toml");
            let mut source = raw.replace("owner.pool.lan", pool).replace("[pool]", "[pool]\nprotocol = 'auto'");
            source = if case == "ambiguous" {
                source.replace("[mining]\nenabled = false", "[mining]")
            } else {
                source.replace("[mining]\nenabled = false", "[mining]\nenabled = true")
            };
            if case == "partial-backup" {
                source.push_str("\n[pool.failover1]\nurl = ''\nworker = 'incomplete'\n");
            }
            if case == "seed" {
                source = source.replace(":3333", ":700").replace("fixture.s9", "DCentralTech.s19jpro-am2-chain4");
            }
            source.push_str("\n[sv2]\nexperimental_ack = true\n");
            std::fs::write(&primary, &source).unwrap();
            let migrated = DcentraldConfig::load(primary.to_str().unwrap()).unwrap();
            assert_eq!(migrated.has_configured_pool(), configured);
            assert_eq!(migrated.mining_start_enabled(), configured);
            if case == "gap" { assert!(!crate::runtime::mining_risk::cold_allows(board)); }
            let saved: toml::Value = std::fs::read_to_string(&primary).unwrap().parse().unwrap();
            assert_eq!(saved["pool"]["protocol"].as_str(), Some("sv1"));
            assert!(saved["sv2"].get("experimental_ack").is_none());
            let notices = std::fs::read_to_string(primary.with_extension("toml.upgrade-notices")).unwrap();
            assert!(notices.contains(reason) && notices.contains("sv1_fallback"));
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn drop1_psu_migration_requires_original_source_bytes() {
        use sha2::{Digest, Sha256};
        let raw = include_str!("../tests/fixtures/config_migration/drop1_wizard_bare_apw3.toml")
            .replace("pool.example.invalid", "owner.pool.lan");
        let root = std::env::temp_dir().join(format!("drop1-psu-{}", std::process::id()));
        for (case, change, verified, ok) in [
            ("verified", "", true, true), ("unverified", "", false, false),
            ("false", "no_smbus_peer = false", true, false),
            ("malformed", "no_smbus_peer = 'true'", true, false),
            ("disabled", "disabled", true, false), ("unknown", "unknown", true, false),
            ("changed", "changed", true, false), ("contradictory_model", "smart", true, false),
            ("missing_model", "missing_model", true, false),
        ] {
            let dir = root.join(case);
            let identity = dir.join("identity");
            std::fs::create_dir_all(identity.join("run")).unwrap();
            std::fs::create_dir_all(dir.join("data")).unwrap();
            let path = dir.join("data/dcentrald.toml");
            let source = match change {
                "disabled" => raw.replace("enabled = true", "enabled = false"),
                "unknown" => raw.replace("bare-apw3", "unknown-variant"),
                "smart" => raw.replace("model = \"APW3\"", "model = \"APW12\""),
                "missing_model" => raw.replace("model = \"APW3\"", ""),
                "changed" | "" => raw.clone(),
                flag => format!("{raw}\n{flag}\n"),
            };
            std::fs::write(identity.join("board_target"), "am2-s19jpro").unwrap();
            if verified {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(identity.join("run"), std::fs::Permissions::from_mode(0o700)).unwrap();
                std::fs::write(identity.join("run/verified-config.sha256"),
                    format!("{:x}", Sha256::digest(source.as_bytes()))).unwrap();
                std::fs::set_permissions(identity.join("run/verified-config.sha256"), std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            let primary = if change == "changed" { format!("{source}# edited\n") } else { source };
            std::fs::write(&path, &primary).unwrap();
            let loaded = DcentraldConfig::load(path.to_str().unwrap());
            assert_eq!(loaded.is_ok(), ok, "{case}");
            if let Ok(cfg) = loaded {
                assert_eq!(cfg.power.psu_override.unwrap().no_smbus_peer, Some(true));
            }
            assert_eq!(std::fs::read_to_string(path.with_extension("toml.pre-0.11.0")).unwrap(), primary);
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    /// Quirk 4 leg 1 + quirk 3 proof: EVERY shipped variant parses under
    /// the fully-strict schema (daemon structs + the now-strict
    /// `[autotuner]`).
    #[test]
    fn entire_shipped_corpus_parses_under_strict_schema() {
        for path in corpus_files() {
            let text = read_text(&path);
            let parsed: Result<DcentraldConfig, _> = toml::from_str(&text);
            assert!(
                parsed.is_ok(),
                "{}: must parse under the strict schema: {:?}",
                rel_name(&path),
                parsed.err().map(|e| e.to_string())
            );
        }
    }

    /// Quirk 4 leg 2: parse -> serialize -> parse round-trip with stable
    /// bytes (what the daemon would write back re-parses identically).
    #[test]
    fn corpus_round_trips_stably() {
        for path in corpus_files() {
            let name = rel_name(&path);
            let text = read_text(&path);
            let first: DcentraldConfig = toml::from_str(&text)
                .unwrap_or_else(|e| panic!("{name}: first parse: {e}"));
            let once = toml::to_string_pretty(&first)
                .unwrap_or_else(|e| panic!("{name}: serialize: {e}"));
            let second: DcentraldConfig = toml::from_str(&once)
                .unwrap_or_else(|e| panic!("{name}: re-parse: {e}"));
            let twice = toml::to_string_pretty(&second)
                .unwrap_or_else(|e| panic!("{name}: re-serialize: {e}"));
            assert_eq!(once, twice, "{name}: serialize(parse(x)) must be a fixed point");
        }
    }

    /// Quirk 4 leg 4: the NEW validators fire on top of every real-world
    /// variant — the gates compose with the whole corpus, not just with
    /// hand-written minimal documents.
    #[test]
    fn new_validators_fire_on_top_of_every_corpus_variant() {
        for path in corpus_files() {
            let name = rel_name(&path);
            let text = read_text(&path);

            // (a) Quirk 1: inject donation.percent = NaN into the parsed
            // table (robust to variants that already carry [donation])
            // and re-parse strict — the whole document must be rejected
            // with the plain-language percent error.
            let mut table: Table =
                toml::from_str(&text).unwrap_or_else(|e| panic!("{name}: base parse: {e}"));
            let donation = table
                .entry("donation".to_string())
                .or_insert_with(|| toml::Value::Table(Table::new()));
            let donation_table = match donation {
                toml::Value::Table(t) => t,
                other => panic!("{name}: [donation] is not a table: {other:?}"),
            };
            donation_table.insert("percent".to_string(), toml::Value::Float(f64::NAN));
            let poisoned = toml::to_string(&toml::Value::Table(table))
                .unwrap_or_else(|e| panic!("{name}: re-serialize: {e}"));
            let err = toml::from_str::<DcentraldConfig>(&poisoned)
                .expect_err(&format!("{name}: NaN percent must be rejected on this variant"));
            let msg = err.to_string();
            assert!(msg.contains("percent"), "{name}: {msg}");
            assert!(msg.contains("NaN"), "{name}: {msg}");
            assert!(
                msg.contains("0.0") && msg.contains("100.0"),
                "{name}: message states the range: {msg}"
            );

            // (b) Quirk 3: an unknown [autotuner] key must be rejected
            // on top of every variant (strictness adopted this wave).
            let mut table: Table = toml::from_str(&text)
                .unwrap_or_else(|e| panic!("{name}: base parse (autotuner leg): {e}"));
            let autotuner = table
                .entry("autotuner".to_string())
                .or_insert_with(|| toml::Value::Table(Table::new()));
            let autotuner_table = match autotuner {
                toml::Value::Table(t) => t,
                other => panic!("{name}: [autotuner] is not a table: {other:?}"),
            };
            autotuner_table.insert(
                "mesurement_window_s".to_string(), // typo on purpose
                toml::Value::Integer(6),
            );
            let typoed = toml::to_string(&toml::Value::Table(table))
                .unwrap_or_else(|e| panic!("{name}: re-serialize (autotuner leg): {e}"));
            let err = toml::from_str::<DcentraldConfig>(&typoed).expect_err(&format!(
                "{name}: unknown [autotuner] key must be rejected"
            ));
            assert!(
                err.to_string().contains("mesurement_window_s"),
                "{name}: the unknown key is named: {err}"
            );
        }
    }

    /// Quirk 4 leg 3: full-load classification (normalize + validate on
    /// this host). Variants that do not pass the platform validate() are
    /// pinned HERE with a per-file reason — the wave-8 "per-file
    /// judgment" — so a variant silently JOINING the refused list is
    /// caught the moment it drifts. Run with --nocapture to print the
    /// live classification while curating.
    #[test]
    fn corpus_full_load_classification_is_pinned() {
        /// Curated: variants that intentionally do NOT pass the full
        /// normalize+validate path on a neutral host, with reasons
        /// (the wave-8 "per-file judgment", resolved empirically
        /// 2026-10-13 — 59/62 pass the full load path).
        const REFUSED: &[(&str, &str)] = &[
            (
                "dcentrald/tests/fixtures/config_migration/drop1_wizard_bare_apw3.toml",
                "Drop-1 PSU writer omitted no_smbus_peer. Ordinary loading requires explicit true.",
            ),
            (
                "dcentrald_s19j.toml",
                "legacy S19j serial bring-up artifact: mining.voltage_mv=320 predates the                  5000-20000 mV safe-range validator; kept byte-exact as history",
            ),
            (
                "dcentrald_s19xp.toml",
                "legacy XP bench shape: power.target_watts=1600 predates the                  target<=max_watts cross-check (default max 1500); kept byte-exact as                  bench history",
            ),
            (
                "dcentrald_coldboot_s82.toml",
                "legacy S9 cold-boot bench template sets pool.url with empty worker and omits mining.enabled; under 0.11.0 mine-by-default half-configured pools fail closed",
            ),
            (
                "dcentrald_passthrough_s82.toml",
                "legacy S9 passthrough bench template sets pool.url with empty worker and omits mining.enabled; under 0.11.0 mine-by-default half-configured pools fail closed",
            ),
            (
                "dcentrald_s19j_hybrid.toml",
                "legacy S19j hybrid bench template sets pool.url with empty worker and omits mining.enabled; under 0.11.0 mine-by-default half-configured pools fail closed",
            ),
            (
                "dcentrald_s19pro.toml",
                "legacy S19 Pro passthrough bench template sets pool.url with empty worker and omits mining.enabled; under 0.11.0 mine-by-default half-configured pools fail closed",
            ),
        ];

        // Batch the outcomes so one curation pass sees EVERY refused
        // variant (and its reason candidate), not just the first.
        let mut uncurated: Vec<String> = Vec::new();
        let mut stale: Vec<&str> = Vec::new();
        for path in corpus_files() {
            let name = rel_name(&path);
            let outcome = DcentraldConfig::load(path.to_str().unwrap());
            let curated = REFUSED.iter().find(|(f, _)| *f == name);
            match (outcome, curated) {
                (Ok(_), None) => {}
                (Ok(_), Some((f, reason))) => {
                    stale.push(f);
                    let _ = reason;
                }
                (Err(e), None) => {
                    println!("REFUSED (uncurated): {name}: {e:#}");
                    uncurated.push(format!("{name}: {e:#}"));
                }
                (Err(e), Some((f, reason))) => {
                    println!("refused (curated): {f} — {reason}: {e:#}");
                }
            }
        }
        assert!(
            uncurated.is_empty() && stale.is_empty(),
            "corpus full-load classification drifted: {} uncurated refusals, \
             {} stale curation entries ({:?})",
            uncurated.len(),
            stale.len(),
            stale
        );
    }

    #[test]
    fn dry_run_migration_validates_d11_aliases_and_schema_version() {
        let identity = Path::new("/nonexistent-dcent-identity");
        for (input, expected_mode) in [
            ("Heating", "home"),
            ("heater", "home"),
            ("Standard", "standard"),
            ("Mining", "standard"),
            ("Advanced", "hacker"),
            ("hacker", "hacker"),
        ] {
            let raw = format!(
                "[general]\nhostname = \"dcent-test\"\n\n[mode]\nactive = \"{input}\"\n"
            );
            let report = dry_run_migrate_config(&raw, identity).expect("dry-run executes");
            assert!(report.valid, "failed for alias {input}: {:?}", report.error);
            assert_eq!(report.from_version, 1);
            assert_eq!(report.to_version, CURRENT_CONFIG_SCHEMA_VERSION);
            assert_eq!(report.normalized_mode, expected_mode);
        }

        // Verify explicit config_schema_version round-trips cleanly.
        let stamped = "[general]\nhostname = \"dcent-v2\"\nconfig_schema_version = 2\n";
        let cfg: DcentraldConfig = toml::from_str(stamped).expect("parse stamped v2");
        assert_eq!(cfg.general.config_schema_version, 2);
    }
}

#[cfg(test)]
#[path = "cv1835_default_config_tests.rs"]
mod cv1835_default_config_tests;

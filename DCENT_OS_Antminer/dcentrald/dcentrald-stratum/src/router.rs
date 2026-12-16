//! Stratum protocol router: selects V1 or V2 client based on configuration.
//!
//! The router is the top-level entry point for the stratum subsystem. It reads
//! the `protocol` field from `StratumConfig` and dispatches to the appropriate
//! client implementation:
//!
//! - `V1Only` (default): Uses `StratumV1Client` — standard Stratum V1 over TCP.
//! - `V2Only`: Uses `StratumV2Client` — encrypted SV2 with Noise_NX handshake.
//! - `Auto`: Resolves protocol from the active pool's own fields first, then
//!   falls back to the global setting.
//!
//! Both clients share the same channel interface (job_tx, share_rx, status_tx),
//! so the daemon doesn't need to know which protocol is in use.
//!
//! # Backward Compatibility
//!
//! If no `protocol` field is present in config (or it's set to "sv1"/"v1"),
//! the router defaults to V1. Existing configs with no SV2 fields work unchanged.
//!
//! # Future Work
//!
//! - Cross-protocol failover between pool endpoints within one long-lived client
//! - Connection quality metrics for protocol switching decisions
//!
//! # V2Only fail-closed (DESK_NOW rank 12)
//!
//! `protocol = "sv2"` / `"v2"` is single-pool and **will not** silently speak
//! Stratum V1. A configured backup that is missing an SV2 endpoint or is
//! V1-incompatible is **refused** ([`validate_v2_only_contract`]). Live SV2
//! accepted shares remain BENCH_HOLD; this is not Braiins-parity.

#[cfg(feature = "datum")]
use crate::datum::config::DatumConfig;
#[cfg(feature = "datum")]
use crate::datum::ladder::DatumFallbackClient;
#[cfg(any(feature = "sv2", feature = "datum"))]
use crate::types::PoolConfig;
use crate::types::{
    refuse_datum_protocol, JobTemplate, StratumConfig, StratumState, StratumStatus, ValidShare,
};
use crate::StratumV1Client;
#[cfg(feature = "sv2")]
use crate::StratumV2Client;
use tokio::sync::mpsc;
#[cfg(all(feature = "sv2", feature = "jd"))]
use tokio::sync::watch;
use tracing::{error, info};

// Hard Standard ceiling + soft Extended preference: shared with types so P2-9
// resolve helpers and the router cannot drift (see
//  — S9 13 TH/s exhausts Standard in ~2.5s).
// Daemon `build_stratum_config` now fills `nominal_hashrate_ghs` from
// MinerProfile when `mining.model` is set; 0.0 remains UnsetZero without a model.
use crate::types::SV2_EXTENDED_CHANNEL_PREFER_HASHRATE_GHS;
#[cfg(any(feature = "sv2", test))]
use crate::types::SV2_STANDARD_CHANNEL_MAX_HASHRATE_GHS;

/// Protocol selection mode, derived from config at startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolMode {
    /// Stratum V1 only (default, backward compatible).
    V1Only,
    /// Stratum V2 only (encrypted, Noise_NX transport). Single-pool;
    /// missing/V1 backups and silent V1 fallback are refused.
    V2Only,
    /// Use V1 unless the active pool explicitly selects a protocol.
    Auto,
}

impl std::fmt::Display for ProtocolMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProtocolMode::V1Only => write!(f, "v1"),
            ProtocolMode::V2Only => write!(f, "v2"),
            ProtocolMode::Auto => write!(f, "auto"),
        }
    }
}

/// Stratum protocol router.
///
/// Selects and runs the appropriate stratum client based on the configured
/// protocol mode. Acts as a drop-in replacement for direct `StratumV1Client`
/// usage in the daemon.
pub struct StratumRouter {
    config: StratumConfig,
    protocol_mode: ProtocolMode,
    capacity_rx: Option<tokio::sync::watch::Receiver<crate::v1::policy::ActiveCapacity>>,
    /// The `[datum]` section (Z4 lane D3): presence selects the DATUM
    /// primary path (with the ordinary V1 pool list as its fallback
    /// ladder). Absent (the default) = no datum pool anywhere.
    #[cfg(feature = "datum")]
    datum: Option<DatumConfig>,
    #[cfg(all(feature = "sv2", feature = "jd"))]
    jd_status_rx: Option<watch::Receiver<crate::v2::jd::JdStatus>>,
    /// JD solution ingress producing half (jd-blockfound lane): forwarded to
    /// the SV2 client so a proven winning custom-job share reaches the JD
    /// session as `PushSolution` (JDP 0x60).
    #[cfg(all(feature = "sv2", feature = "jd"))]
    jd_solution_tx: Option<mpsc::Sender<crate::v2::jd::PushSolution>>,
}

impl StratumRouter {
    fn parse_protocol_mode(protocol: Option<&str>) -> Option<ProtocolMode> {
        match protocol {
            Some("sv2") | Some("v2") => Some(ProtocolMode::V2Only),
            Some("auto") => Some(ProtocolMode::Auto),
            Some("sv1") | Some("v1") => Some(ProtocolMode::V1Only),
            _ => None,
        }
    }

    fn protocol_mode_for_pool(&self, pool: &crate::types::PoolConfig) -> ProtocolMode {
        Self::effective_mode(&self.protocol_mode, pool)
    }

    fn effective_mode(global: &ProtocolMode, pool: &crate::types::PoolConfig) -> ProtocolMode {
        let selected = Self::parse_protocol_mode(pool.protocol.as_deref());
        match selected.as_ref().unwrap_or(global) {
            ProtocolMode::Auto | ProtocolMode::V1Only => ProtocolMode::V1Only,
            ProtocolMode::V2Only => ProtocolMode::V2Only,
        }
    }

    /// An omitted or unrecognized global selection uses Auto. Auto starts V1.
    pub fn new(config: StratumConfig) -> Self {
        let protocol_mode =
            Self::parse_protocol_mode(config.protocol.as_deref()).unwrap_or(ProtocolMode::Auto);

        info!(
            mode = %protocol_mode,
            "Stratum router initialized"
        );

        Self {
            config,
            protocol_mode,
            capacity_rx: None,
            #[cfg(feature = "datum")]
            datum: None,
            #[cfg(all(feature = "sv2", feature = "jd"))]
            jd_status_rx: None,
            #[cfg(all(feature = "sv2", feature = "jd"))]
            jd_solution_tx: None,
        }
    }

    /// Attach the `[datum]` section (Z4 lane D3). Presence of a datum
    /// config selects the DATUM primary path — a [`DatumFallbackClient`]
    /// whose V1-backup ladder is the ordinary pool list in `config`
    /// (validated fail-closed by [`validate_datum_contract`] at `run`
    /// time). This is the additive config seam: `StratumConfig` itself
    /// gains no field, and an unconfigured (all-`None`) section is inert.
    #[cfg(feature = "datum")]
    #[must_use]
    pub fn with_datum_config(mut self, datum: DatumConfig) -> Self {
        self.datum = Some(datum);
        self
    }

    /// The attached `[datum]` section, if any (observability/tests).
    #[cfg(feature = "datum")]
    #[must_use]
    pub fn datum_config(&self) -> Option<&DatumConfig> {
        self.datum.as_ref()
    }

    #[cfg(all(feature = "sv2", feature = "jd"))]
    pub fn with_job_declaration_status_rx(
        mut self,
        rx: watch::Receiver<crate::v2::jd::JdStatus>,
    ) -> Self {
        self.jd_status_rx = Some(rx);
        self
    }

    /// Attach the JD solution ingress producing half (jd-blockfound lane).
    /// The daemon hands the SAME channel's receiver to the JD persistent
    /// session (`JdClient::with_solution_rx`); the SV2 client pushes a
    /// `PushSolution` here when a custom-job share meets the network target.
    #[cfg(all(feature = "sv2", feature = "jd"))]
    pub fn with_jd_solution_tx(
        mut self,
        tx: mpsc::Sender<crate::v2::jd::PushSolution>,
    ) -> Self {
        self.jd_solution_tx = Some(tx);
        self
    }

    pub fn with_capacity_rx(
        mut self,
        rx: tokio::sync::watch::Receiver<crate::v1::policy::ActiveCapacity>,
    ) -> Self {
        self.capacity_rx = Some(rx);
        self
    }

    /// Get the selected protocol mode.
    pub fn protocol_mode(&self) -> &ProtocolMode {
        &self.protocol_mode
    }

    #[cfg(any(feature = "sv2", test))]
    fn sv2_standard_channel_block_reason(config: &StratumConfig) -> Option<&'static str> {
        Self::standard_channel_block_reason(config.nominal_hashrate_ghs, config.sv2_extended_channel)
    }

    #[cfg(any(feature = "sv2", test))]
    pub(crate) fn standard_channel_block_reason(rate: f32, extended: bool) -> Option<&'static str> {
        if extended {
            return None;
        }
        if !rate.is_finite() || rate <= 0.0 {
            return Some("SV2 Standard requires a known positive nominal hashrate; configure the model, enable Extended, or use SV1");
        }
        if rate > SV2_STANDARD_CHANNEL_MAX_HASHRATE_GHS {
            Some("SV2 Standard channels exhaust nonce space above 1 TH/s; enable Extended/JD or use V1")
        } else {
            None
        }
    }

    /// W5.3: returns true when the configured nominal hashrate sits at or above
    /// the Extended-channel preference threshold.
    ///
    /// The router uses this hint to log the Extended-channel preference and to
    /// help future SV2 channel-open code path-pick `OpenExtendedMiningChannel`
    /// before falling back to Standard. The decision is deliberately keyed off
    /// `StratumConfig::nominal_hashrate_ghs`, which the daemon now fills from
    /// the active silicon profile (`silicon_profile.expected_hashrate_ghs`).
    ///
    /// This is independent of `sv2_standard_channel_block_reason`: the block
    /// reason is the hard "Standard cannot work here" gate at >1 TH/s; this
    /// hint is the soft "Extended is the smarter open" preference at >=5 TH/s.
    pub fn sv2_should_prefer_extended_channel(config: &StratumConfig) -> bool {
        config.nominal_hashrate_ghs >= SV2_EXTENDED_CHANNEL_PREFER_HASHRATE_GHS
    }

    /// True when `protocol` selects V2Only (`sv2` / `v2`).
    pub fn is_v2_only_protocol(protocol: Option<&str>) -> bool {
        matches!(
            Self::parse_protocol_mode(protocol),
            Some(ProtocolMode::V2Only)
        )
    }
}

/// An endpoint can speak SV2 if it has `protocol=sv2/v2` or a non-empty `sv2_url`.
pub fn endpoint_is_sv2_capable(protocol: Option<&str>, sv2_url: Option<&str>) -> bool {
    let proto = protocol.map(str::trim).unwrap_or("");
    let sv2 = sv2_url.map(str::trim).unwrap_or("");
    matches!(proto, "sv2" | "v2") || !sv2.is_empty()
}

/// Fail-closed V2Only backup-pool contract (DESK_NOW rank 12).
///
/// If the primary is V2-only, a configured backup that is missing an SV2
/// endpoint or is V1-incompatible is refused — we will not silently ignore
/// it or speak Stratum V1 on it. SV2-capable backups are also refused
/// because V2Only is single-pool (no SV2 multi-pool failover; live shares
/// BENCH_HOLD). Use `protocol=auto` for V1 failover.
///
/// `backups` entries are `(label, protocol, sv2_url)` for each configured
/// failover endpoint (omit unconfigured slots).
pub fn v2_only_backup_refusal(
    global_protocol: Option<&str>,
    backups: &[(&str, Option<&str>, Option<&str>)],
) -> Result<(), String> {
    if !StratumRouter::is_v2_only_protocol(global_protocol) {
        return Ok(());
    }
    if let Some((label, protocol, sv2_url)) = backups.first() {
        if !endpoint_is_sv2_capable(*protocol, *sv2_url) {
            return Err(format!(
                "protocol=sv2/v2 (V2Only) refused: backup {label} is missing an SV2 endpoint \
                 or is V1-incompatible. V2Only will not silently use Stratum V1 on a backup. \
                 Remove the backup, give it sv2_url/protocol=sv2, or use protocol=auto for V1 failover"
            ));
        }
        return Err(format!(
            "protocol=sv2/v2 (V2Only) is single-pool: backup {label} is configured but SV2 \
             multi-pool failover is not implemented (live accepted shares BENCH_HOLD, not \
             Braiins-parity). Remove backups or use protocol=auto"
        ));
    }
    Ok(())
}

/// The DATUM routing law (Z4 §2.3, post-flip): a `datum*` protocol string
/// never selects the DATUM client — in ANY build, feature or not. The
/// client is reachable only through the `[datum]` section handed to
/// [`StratumRouter::with_datum_config`]: a datum endpoint is a
/// primary-upstream selection with no worker/password semantics, not a
/// pool-list entry. ([`refuse_datum_protocol`] is the naming law — in
/// builds without the `datum` feature it refuses first with the
/// feature-cut message; this routing law then holds the line for
/// datum-feature builds, where naming is honest but routing stays
/// section-only.)
fn refuse_datum_routing(protocol: Option<&str>) -> Result<(), String> {
    let p = protocol.unwrap_or("").trim().to_ascii_lowercase();
    if p == "datum" || p.starts_with("datum+") || p.starts_with("datum:") {
        return Err(
            "protocol 'datum' does not select the DATUM client: configure a [datum] section \
             instead (a datum endpoint is a primary-upstream selection, not a pool-list \
             entry; the DATUM client is sim-proven and opt-in)"
                .to_string(),
        );
    }
    Ok(())
}

pub(crate) fn configuration_refusal(config: &StratumConfig, reason: String) -> StratumStatus {
    StratumStatus::PoolFailoverUpdated(crate::types::PoolFailoverStatus {
        event: "configuration_refused".into(),
        configured_pool_count: 1 + usize::from(config.pool2.is_some()) + usize::from(config.pool3.is_some()),
        last_failure_reason: Some(reason),
        last_failure_pool_index: Some(0),
        last_failure_pool_priority: Some(1),
        ..Default::default()
    })
}

pub(crate) fn explicit_sv2_requested(config: &StratumConfig) -> bool {
    let global = StratumRouter::parse_protocol_mode(config.protocol.as_deref())
        .unwrap_or(ProtocolMode::Auto);
    StratumRouter::effective_mode(&global, &config.pool1) == ProtocolMode::V2Only
}

/// Full V2Only contract for a [`StratumConfig`]: DATUM refuse, backup-pool
/// fail-closed, and no silent V1 fallback (Standard-channel block or
/// missing `sv2` feature).
pub fn validate_v2_only_contract(config: &StratumConfig) -> Result<(), String> {
    refuse_datum_protocol(config.protocol.as_deref())?;
    refuse_datum_routing(config.protocol.as_deref())?;
    refuse_datum_protocol(config.pool1.protocol.as_deref())?;
    refuse_datum_routing(config.pool1.protocol.as_deref())?;
    if let Some(pool) = config.pool2.as_ref() {
        refuse_datum_protocol(pool.protocol.as_deref())?;
        refuse_datum_routing(pool.protocol.as_deref())?;
    }
    if let Some(pool) = config.pool3.as_ref() {
        refuse_datum_protocol(pool.protocol.as_deref())?;
        refuse_datum_routing(pool.protocol.as_deref())?;
    }

    if !explicit_sv2_requested(config) {
        return Ok(());
    }

    #[cfg(not(feature = "sv2"))]
    {
        Err(
            "protocol=sv2/v2 (V2Only) refused: SV2 is not compiled in (feature 'sv2' disabled); \
             will not silently speak Stratum V1"
                .to_string(),
        )
    }

    #[cfg(feature = "sv2")]
    {
        if !config.experimental_sv2_ack {
            return Err("SV2 requires [sv2].experimental_ack = true".to_string());
        }
        if config.routing_mode.eq_ignore_ascii_case("quota")
            || config.routing_mode.eq_ignore_ascii_case("weighted_split")
        {
            return Err("SV2 is single-pool; use SV1 for quota or weighted_split routing".into());
        }
        if let Some(reason) = StratumRouter::sv2_standard_channel_block_reason(config) {
            return Err(format!(
                "protocol=sv2/v2 (V2Only) refused: {reason}. V2Only will not silently fall back to \
                 Stratum V1; use an Extended channel, configure the actual model hashrate, or select SV1"
            ));
        }

        let mut backups: Vec<(&str, Option<&str>, Option<&str>)> = Vec::new();
        push_backup(&mut backups, "pool2", config.pool2.as_ref());
        push_backup(&mut backups, "pool3", config.pool3.as_ref());
        v2_only_backup_refusal(Some("sv2"), &backups)
    }
}

#[cfg(feature = "sv2")]
fn push_backup<'a>(
    backups: &mut Vec<(&'a str, Option<&'a str>, Option<&'a str>)>,
    label: &'a str,
    pool: Option<&'a PoolConfig>,
) {
    if let Some(pool) = pool {
        backups.push((label, pool.protocol.as_deref(), pool.sv2_url.as_deref()));
    }
}

/// The DATUM-primary config contract (Z4 lane D3, modeled on
/// [`validate_v2_only_contract`] and the daemon's V2Only+quota refusal).
///
/// A datum-configured pool ([DatumConfig] present) is refused unless ALL
/// of the following hold:
///
/// 1. **Complete section** — endpoint + both pinned pool-identity keys
///    (fail-closed: a half-configured trust anchor never reaches the
///    wire; `DatumConfig::validate` names the missing field).
/// 2. **No SV2-client conflict** — `protocol='sv2'/'v2'` selects the
///    SV2 client while the section selects the DATUM path; the
///    ambiguity is refused, not resolved silently.
/// 3. **No quota routing** (mirrors the V2Only+quota law,
///    `dcentrald/src/config.rs` "V2Only is single-pool"): quota is a
///    Stratum V1 pool-group law and the DATUM session is not part of
///    the V1 pool group.
/// 4. **≥1 ordinary Stratum V1 backup** (`pool1`/`pool2`/`pool3`) — the
///    fallback ladder is part of the DATUM safety contract
///    ("template-construction failure must NOT brick mining",
///    COMPETITIVE-PARITY-MATRIX.md:730): a DATUM primary with no
///    ordinary V1 backup behind it would brick mining on the first
///    DATUM failure, which is exactly what the ladder exists to
///    prevent.
#[cfg(feature = "datum")]
pub fn validate_datum_contract(config: &StratumConfig, datum: &DatumConfig) -> Result<(), String> {
    // 1. Complete, parseable section (fail-closed defaults). An
    //    all-`None` (inert) section is a trivial Ok — it configures
    //    nothing and the router's datum arm is not taken for it.
    datum.validate()?;
    if datum.is_configured() {
        datum.pool_identity().map_err(|error| {
            format!("DATUM primary refused: the pinned pool identity is malformed — {error}")
        })?;
    }

    // 2. No SV2-client conflict: the section selects the DATUM path; an
    //    explicit V2Only protocol string would select the SV2 client.
    if StratumRouter::is_v2_only_protocol(config.protocol.as_deref()) {
        return Err(
            "DATUM primary refused: a [datum] section cannot be combined with \
             protocol='sv2'/'v2' (V2Only selects the SV2 client). Remove the [datum] \
             section or use protocol='v1'/'auto'"
                .to_string(),
        );
    }

    // 3. Quota is a V1 pool-group law; the DATUM primary is not in the
    //    quota group (mirrors the daemon's V2Only+quota refusal).
    if config.routing_mode.eq_ignore_ascii_case("quota") {
        return Err(
            "DATUM primary refused: routing_mode='quota' cannot be combined with a \
             DATUM primary — quota is a Stratum V1 pool-group law and the DATUM session \
             is not part of that group; use routing_mode='failover' (the ordinary V1 \
             pools serve the DATUM fallback ladder)"
                .to_string(),
        );
    }

    // 4. At least one ordinary V1 backup behind the ladder.
    let any_ordinary = [
        Some(&config.pool1),
        config.pool2.as_ref(),
        config.pool3.as_ref(),
    ]
    .into_iter()
    .flatten()
    .any(|pool| pool_is_ordinary_v1(pool));
    if !any_ordinary {
        return Err(
            "DATUM primary refused: a datum-configured pool requires at least one \
             ordinary Stratum V1 backup (pool1/pool2/pool3 without sv2_url and with \
             protocol unset/'sv1'/'v1') — the V1 fallback ladder is part of the DATUM \
             safety contract (a DATUM failure must switch to the backups, never brick \
             mining). Every configured pool is SV2-only; give pool1 an ordinary \
             stratum+tcp:// endpoint"
                .to_string(),
        );
    }

    Ok(())
}

/// Strict "ordinary Stratum V1 backup" test: no SV2 endpoint and an
/// explicit-or-absent V1 protocol. Anything else (sv2/v2 protocol,
/// sv2_url set, or an unrecognized protocol string) is NOT an ordinary
/// V1 backup for the DATUM ladder — fail-closed, no guessing.
#[cfg(feature = "datum")]
fn pool_is_ordinary_v1(pool: &PoolConfig) -> bool {
    let protocol = pool.protocol.as_deref().map(str::trim).unwrap_or("");
    let sv2_url = pool.sv2_url.as_deref().map(str::trim).unwrap_or("");
    sv2_url.is_empty() && (protocol.is_empty() || matches!(protocol, "sv1" | "v1"))
}

impl StratumRouter {
    /// Run the stratum client with protocol selection.
    ///
    /// This is the main entry point — spawn as a tokio task. The router
    /// selects the appropriate client and delegates to it. The selected
    /// client runs forever with internal reconnection logic.
    ///
    /// # Channel Interface
    /// Same as `StratumV1Client::run()` and `StratumV2Client::run()`:
    /// - `job_tx`: Sends `JobTemplate` when new mining jobs arrive from pool
    /// - `share_rx`: Receives `ValidShare` from the work dispatcher for submission
    /// - `status_tx`: Sends `StratumStatus` updates (state changes, share results)
    pub async fn run(
        self,
        job_tx: mpsc::Sender<JobTemplate>,
        share_rx: mpsc::Receiver<ValidShare>,
        status_tx: mpsc::Sender<StratumStatus>,
    ) {
        // DATUM primary (Z4 lanes D3+D4): a configured `[datum]` section
        // selects the DATUM path ahead of the V1/V2 protocol modes. The
        // contract is validated fail-closed first (backup law, quota law,
        // pinned-identity law) — an invalid DATUM setup refuses to mine
        // rather than silently demoting to V1 (mirrors the V2Only arm).
        // Since the D4 atomic flip `DATUM_PROTOCOL_SUPPORTED` is `true`
        // (sim-proven client, opt-in): naming `datum` is honest, but the
        // path stays reachable ONLY through this explicitly handed-in
        // section — `datum*` protocol strings are refused as configuration
        // errors by [`refuse_datum_routing`] in every build.
        #[cfg(feature = "datum")]
        if let Some(datum) = self.datum.clone().filter(|datum| datum.is_configured()) {
            if let Err(reason) = validate_datum_contract(&self.config, &datum) {
                error!(
                    reason = %reason,
                    "DATUM configuration refused (fail-closed); not silently mining Stratum V1 as the primary"
                );
                let _ = status_tx
                    .send(StratumStatus::StateChanged(StratumState::Disconnected))
                    .await;
                return;
            }
            info!(
                mode = "datum",
                protocol_mode = %self.protocol_mode,
                "Starting DATUM fallback client (DATUM primary, ordinary V1 backups on the existing ladder)"
            );
            let client =
                DatumFallbackClient::new(self.config.clone(), datum, job_tx, share_rx, status_tx);
            let client = if let Some(rx) = self.capacity_rx.clone() {
                client.with_capacity_rx(rx)
            } else {
                client
            };
            client.run().await;
            return;
        }

        if let Err(reason) = validate_v2_only_contract(&self.config) {
            error!(%reason, "Stratum configuration refused");
            let _ = status_tx
                .send(StratumStatus::StateChanged(StratumState::Disconnected))
                .await;
            let _ = status_tx.send(configuration_refusal(&self.config, reason)).await;
            return;
        }

        match self.protocol_mode_for_pool(&self.config.pool1) {
            ProtocolMode::Auto | ProtocolMode::V1Only => {
                info!(
                    pool = %self.config.pool1.url,
                    "Starting Stratum V1 client"
                );
                let client =
                    StratumV1Client::new_firmware(self.config, job_tx, share_rx, status_tx);
                let client = if let Some(rx) = self.capacity_rx {
                    client.with_capacity_rx(rx)
                } else {
                    client
                };
                client.run().await;
            }

            #[cfg(feature = "sv2")]
            ProtocolMode::V2Only => {
                let sv2_url = self
                    .config
                    .pool1
                    .sv2_url
                    .as_deref()
                    .unwrap_or(&self.config.pool1.url);
                let prefer_extended = Self::sv2_should_prefer_extended_channel(&self.config);
                // W1.4: mask wallet-shaped worker.
                info!(
                    sv2_url = %sv2_url,
                    nominal_hashrate_ghs = self.config.nominal_hashrate_ghs,
                    sv2_extended_channel = self.config.sv2_extended_channel,
                    prefer_extended_channel = prefer_extended,
                    worker = %dcentrald_common::wallet_mask::mask_wallet(&self.config.pool1.worker),
                    "Starting Stratum V2 client (encrypted, Noise_NX)"
                );
                let client = StratumV2Client::new(
                    self.config.clone(),
                    self.config.nominal_hashrate_ghs,
                    job_tx,
                    share_rx,
                    status_tx,
                );
                let client = if let Some(rx) = self.capacity_rx {
                    client.with_capacity_rx(rx)
                } else {
                    client
                };
                #[cfg(feature = "jd")]
                let client = if let Some(rx) = self.jd_status_rx {
                    client.with_job_declaration_status_rx(rx)
                } else {
                    client
                };
                #[cfg(feature = "jd")]
                let client = if let Some(tx) = self.jd_solution_tx.clone() {
                    client.with_jd_solution_tx(tx)
                } else {
                    client
                };
                client.run().await;
            }

            // V2Only must not silently speak V1 when SV2 is not compiled in.
            #[cfg(not(feature = "sv2"))]
            ProtocolMode::V2Only => {
                error!(
                    "protocol=sv2/v2 (V2Only) refused: SV2 is not compiled in (feature 'sv2' disabled); \
                     will not silently speak Stratum V1"
                );
                let _ = status_tx
                    .send(StratumStatus::StateChanged(StratumState::Disconnected))
                    .await;
            }
        }
    }
}

/// Upper bound on queued nonces drained per router reload/flush tick.
pub const MAX_ROUTER_NONCE_DRAIN: usize = crate::quota_scheduler::MAX_BOUNDED_NONCE_DRAIN;

/// Extract configured pool endpoints from [`StratumConfig`] and reconcile them
/// through [`crate::quota_scheduler::LivePoolDirector`] (`Keep`/`Stop`/`Start`
/// with monotonic non-reused pool IDs).
pub fn diff_live_pool_endpoints(
    director: &mut crate::quota_scheduler::LivePoolDirector,
    config: &StratumConfig,
) -> crate::quota_scheduler::PoolDirectorDiff {
    let mut desired = Vec::with_capacity(3);
    if !config.pool1.url.trim().is_empty() {
        desired.push(crate::quota_scheduler::LivePoolEndpoint {
            url: config.pool1.url.clone(),
            worker: config.pool1.worker.clone(),
            password: config.pool1.password.clone(),
            priority: 0,
        });
    }
    if let Some(pool2) = config.pool2.as_ref().filter(|p| !p.url.trim().is_empty()) {
        desired.push(crate::quota_scheduler::LivePoolEndpoint {
            url: pool2.url.clone(),
            worker: pool2.worker.clone(),
            password: pool2.password.clone(),
            priority: 1,
        });
    }
    if let Some(pool3) = config.pool3.as_ref().filter(|p| !p.url.trim().is_empty()) {
        desired.push(crate::quota_scheduler::LivePoolEndpoint {
            url: pool3.url.clone(),
            worker: pool3.worker.clone(),
            password: pool3.password.clone(),
            priority: 2,
        });
    }
    director.reconcile(desired)
}

/// Non-blocking job dispatch helper using `try_send` so a backpressured
/// dispatcher cannot AB-BA deadlock the Stratum session loop under low-diff
/// pools.
pub fn try_forward_job_nonblocking(
    tx: &tokio::sync::mpsc::Sender<JobTemplate>,
    job: JobTemplate,
) -> bool {
    crate::quota_scheduler::try_send_nonblocking(tx, job)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{DonationConfig, PoolConfig};

    fn make_test_config() -> StratumConfig {
        StratumConfig {
            v1_policy: Default::default(),
            pool1: PoolConfig {
                url: "stratum+tcp://pool.example.com:3333".into(),
                worker: "test.worker".into(),
                password: "x".into(),
                sv2_url: None,
                protocol: None,
                sv2_mining_dialect: Default::default(),
                split_bps: None,
                quota: None,
            },
            pool2: None,
            pool3: None,
            routing_mode: "failover".into(),
            split_cycle_duration_s: 1800,
            quota_rotation_min_interval_secs: 60,
            quota_dead_retry_secs: 120,
            quota_accounting: "accepted".to_string(),
            primary_return_stability_secs: 900,
            no_notify_failover_secs: 300,
            reject_rate_failover_pct: 0,
            reject_rate_failover_min_samples: 100,
            smart_failover_enabled: false,
            smart_failover_drive: false,
            honor_fractional_difficulty: false,
            sv2_max_inbound_frame_bytes: 1_048_576,
            v1_max_inbound_line_bytes: 65_536,
            donation: DonationConfig::default(),
            version_rolling: true,
            version_rolling_mask: crate::types::default_version_rolling_mask(),
            suggest_difficulty: Some(256),
            hash_on_disconnect: true,
            experimental_sv2_ack: false,
            nominal_hashrate_ghs: 13500.0,
            sv2_extended_channel: false,
            protocol: None,
        }
    }

    #[test]
    fn test_default_protocol_is_auto() {
        // Auto is the configured default; endpoint capability cannot activate SV2.
        let config = make_test_config();
        let router = StratumRouter::new(config);
        assert_eq!(*router.protocol_mode(), ProtocolMode::Auto);
    }

    #[test]
    fn test_unknown_protocol_falls_back_to_auto_default() {
        // W5.3: an unrecognized protocol string must fall back to the new
        // Auto default — not silently get pinned to V1Only — so a typo
        // doesn't accidentally pin SV2-capable operators to V1.
        let mut config = make_test_config();
        config.protocol = Some("garbage-2".into());
        let router = StratumRouter::new(config);
        assert_eq!(*router.protocol_mode(), ProtocolMode::Auto);
    }

    #[test]
    fn test_explicit_v1_still_pins_v1only_after_default_flip() {
        // Operators who explicitly opted into "v1" or "sv1" must still get
        // V1Only after the W5.3 default flip — only the silent default
        // changes, not the explicit-pin contract.
        for alias in ["v1", "sv1"] {
            let mut config = make_test_config();
            config.protocol = Some(alias.into());
            let router = StratumRouter::new(config);
            assert_eq!(
                *router.protocol_mode(),
                ProtocolMode::V1Only,
                "explicit alias {alias} must still pin V1Only"
            );
        }
    }

    #[test]
    fn sv2_should_prefer_extended_channel_at_5_ths() {
        let mut config = make_test_config();
        // Below threshold: prefer Standard (assuming the standard-block gate
        // also passes — separate concern).
        config.nominal_hashrate_ghs = 4_999.0;
        assert!(!StratumRouter::sv2_should_prefer_extended_channel(&config));
        // At threshold: prefer Extended.
        config.nominal_hashrate_ghs = 5_000.0;
        assert!(StratumRouter::sv2_should_prefer_extended_channel(&config));
        // Multi-TH/s S9-class: prefer Extended.
        config.nominal_hashrate_ghs = 13_500.0;
        assert!(StratumRouter::sv2_should_prefer_extended_channel(&config));
    }

    #[test]
    fn sv2_extended_preference_is_independent_of_extended_channel_flag() {
        // The "should prefer" hint is informational and keys off hashrate.
        // The actual `sv2_extended_channel` config flag is a separate switch
        // (the consumer of the hint) — pin that the hint does not depend on
        // it so callers can use the hint to decide whether to flip the flag.
        let mut config = make_test_config();
        config.nominal_hashrate_ghs = 13_500.0;
        config.sv2_extended_channel = false;
        assert!(StratumRouter::sv2_should_prefer_extended_channel(&config));
        config.sv2_extended_channel = true;
        assert!(StratumRouter::sv2_should_prefer_extended_channel(&config));
    }

    #[test]
    fn test_explicit_sv1_protocol() {
        let mut config = make_test_config();
        config.protocol = Some("sv1".into());
        let router = StratumRouter::new(config);
        assert_eq!(*router.protocol_mode(), ProtocolMode::V1Only);
    }

    #[test]
    fn test_explicit_v1_protocol() {
        let mut config = make_test_config();
        config.protocol = Some("v1".into());
        let router = StratumRouter::new(config);
        assert_eq!(*router.protocol_mode(), ProtocolMode::V1Only);
    }

    #[test]
    fn test_sv2_protocol() {
        let mut config = make_test_config();
        config.protocol = Some("sv2".into());
        let router = StratumRouter::new(config);
        assert_eq!(*router.protocol_mode(), ProtocolMode::V2Only);
    }

    #[test]
    fn sv2_standard_channel_blocked_for_multi_ths_hashrate() {
        let mut config = make_test_config();
        config.nominal_hashrate_ghs = 13_500.0;
        config.sv2_extended_channel = false;

        assert!(StratumRouter::sv2_standard_channel_block_reason(&config).is_some());
    }

    #[test]
    fn standard_channel_refused_when_nominal_hashrate_unknown() {
        let mut config = make_test_config();
        config.protocol = Some("sv2".into());
        config.nominal_hashrate_ghs = 0.0;
        let mut value = serde_json::to_value(config).unwrap();
        value["experimental_sv2_ack"] = true.into();
        let mut config: StratumConfig = serde_json::from_value(value).unwrap();
        for rate in [0.0, -1.0, f32::NAN, f32::INFINITY] {
            config.nominal_hashrate_ghs = rate;
            assert!(StratumRouter::sv2_standard_channel_block_reason(&config)
                .is_some_and(|reason| reason.contains("known")));
            #[cfg(feature = "sv2")]
            assert!(validate_v2_only_contract(&config).is_err_and(|reason| reason.contains("known")));
        }
        config.nominal_hashrate_ghs = 0.0;
        config.sv2_extended_channel = true;
        assert!(StratumRouter::sv2_standard_channel_block_reason(&config).is_none());
        #[cfg(feature = "sv2")]
        assert!(validate_v2_only_contract(&config).is_ok());
    }

    #[cfg(feature = "sv2")]
    #[tokio::test]
    async fn explicit_sv2_requires_ack_before_mining() {
        let mut config = make_test_config();
        config.pool1.protocol = Some("sv2".into());
        config.nominal_hashrate_ghs = 500.0;
        assert_eq!(
            validate_v2_only_contract(&config).as_ref().map_err(|reason| reason.as_str()),
            Err("SV2 requires [sv2].experimental_ack = true")
        );
        let (jobs, _job_rx) = mpsc::channel(1);
        let (_producer, shares) = mpsc::channel(1);
        let (status, mut events) = mpsc::channel(2);
        StratumRouter::new(config.clone()).run(jobs, shares, status).await;
        assert!(matches!(events.recv().await, Some(StratumStatus::StateChanged(StratumState::Disconnected))));
        assert!(matches!(events.recv().await, Some(StratumStatus::PoolFailoverUpdated(f))
            if f.event == "configuration_refused"
                && f.last_failure_reason.as_deref() == Some("SV2 requires [sv2].experimental_ack = true")));
        let mut value = serde_json::to_value(config).unwrap();
        value["experimental_sv2_ack"] = true.into();
        let mut permitted: StratumConfig = serde_json::from_value(value).unwrap();
        assert!(validate_v2_only_contract(&permitted).is_ok());
        permitted.pool1.protocol = Some("v2".into());
        assert!(validate_v2_only_contract(&permitted).is_ok());
        permitted.experimental_sv2_ack = false;
        assert_eq!(validate_v2_only_contract(&permitted).as_ref().map_err(String::as_str),
                   Err("SV2 requires [sv2].experimental_ack = true"));
        permitted.experimental_sv2_ack = true;
        for mode in ["quota", "weighted_split"] {
            permitted.routing_mode = mode.into();
            assert!(validate_v2_only_contract(&permitted).is_err_and(|reason| reason.contains("single-pool")));
        }
    }

    #[test]
    fn sv2_standard_channel_allowed_below_one_ths() {
        let mut config = make_test_config();
        config.nominal_hashrate_ghs = 500.0;
        config.sv2_extended_channel = false;

        assert!(StratumRouter::sv2_standard_channel_block_reason(&config).is_none());
    }

    #[test]
    fn sv2_extended_channel_allows_multi_ths_hashrate() {
        let mut config = make_test_config();
        config.nominal_hashrate_ghs = 13_500.0;
        config.sv2_extended_channel = true;

        assert!(StratumRouter::sv2_standard_channel_block_reason(&config).is_none());
    }

    #[test]
    fn test_v2_protocol() {
        let mut config = make_test_config();
        config.protocol = Some("v2".into());
        let router = StratumRouter::new(config);
        assert_eq!(*router.protocol_mode(), ProtocolMode::V2Only);
    }

    #[test]
    fn test_auto_protocol() {
        let mut config = make_test_config();
        config.protocol = Some("auto".into());
        let router = StratumRouter::new(config);
        assert_eq!(*router.protocol_mode(), ProtocolMode::Auto);
    }

    #[test]
    fn test_unknown_protocol_defaults_to_auto() {
        // W5.3 default flip: unknown protocol values now resolve to Auto
        // (was V1Only). See test_unknown_protocol_falls_back_to_auto_default
        // above for the duplicated coverage that pins the contract change.
        let mut config = make_test_config();
        config.protocol = Some("garbage".into());
        let router = StratumRouter::new(config);
        assert_eq!(*router.protocol_mode(), ProtocolMode::Auto);
    }

    #[test]
    fn test_display_impl() {
        assert_eq!(format!("{}", ProtocolMode::V1Only), "v1");
        assert_eq!(format!("{}", ProtocolMode::V2Only), "v2");
        assert_eq!(format!("{}", ProtocolMode::Auto), "auto");
    }

    #[test]
    fn auto_with_sv2_url_without_ack_stays_v1() {
        let mut config = make_test_config();
        config.protocol = Some("auto".into());
        config.pool1.sv2_url = Some("stratum2+tcp://v2.pool.example.com:3336".into());
        let router = StratumRouter::new(config);
        assert_eq!(
            router.protocol_mode_for_pool(&router.config.pool1),
            ProtocolMode::V1Only
        );
        let mut opted = serde_json::to_value(&router.config).unwrap();
        opted["experimental_sv2_ack"] = true.into();
        let router = StratumRouter::new(serde_json::from_value(opted).unwrap());
        assert_eq!(router.protocol_mode_for_pool(&router.config.pool1), ProtocolMode::V1Only);

        let mut ack_only = router.config;
        ack_only.protocol = None;
        ack_only.pool1.sv2_url = None;
        let router = StratumRouter::new(ack_only);
        assert_eq!(router.protocol_mode_for_pool(&router.config.pool1), ProtocolMode::V1Only);
    }

    #[test]
    fn test_auto_respects_pool_level_sv1_override() {
        let mut config = make_test_config();
        config.protocol = Some("auto".into());
        config.pool1.sv2_url = Some("stratum2+tcp://v2.pool.example.com:3336".into());
        config.pool1.protocol = Some("sv1".into());
        let router = StratumRouter::new(config);
        assert_eq!(
            router.protocol_mode_for_pool(&router.config.pool1),
            ProtocolMode::V1Only
        );
    }

    #[test]
    fn test_auto_respects_pool_level_sv2_override() {
        let mut config = make_test_config();
        config.protocol = Some("auto".into());
        config.pool1.protocol = Some("sv2".into());
        let router = StratumRouter::new(config);
        assert_eq!(
            router.protocol_mode_for_pool(&router.config.pool1),
            ProtocolMode::V2Only
        );
    }

    // -----------------------------------------------------------------------
    // Pool-level Auto resolution + protocol-mode parser edge cases.
    //
    // Existing tests cover the global protocol mode + a handful of pool
    // override combinations, but several boundary cases are unpinned —
    // particularly the "pool-level auto" + sv2_url interaction, the
    // global-V2-with-pool-V1-override path, and the parser's
    // case-sensitivity behavior.
    // -----------------------------------------------------------------------

    #[test]
    fn test_pool_level_auto_with_sv2_url_resolves_to_v1() {
        let mut config = make_test_config();
        config.protocol = Some("v1".into()); // global = V1
        config.pool1.protocol = Some("auto".into()); // pool = auto
        config.pool1.sv2_url = Some("stratum2+tcp://v2.pool.example.com:3336".into());
        let router = StratumRouter::new(config);
        assert_eq!(
            router.protocol_mode_for_pool(&router.config.pool1),
            ProtocolMode::V1Only
        );
        let mut opted = serde_json::to_value(&router.config).unwrap();
        opted["experimental_sv2_ack"] = true.into();
        let router = StratumRouter::new(serde_json::from_value(opted).unwrap());
        assert_eq!(router.protocol_mode_for_pool(&router.config.pool1), ProtocolMode::V1Only);
    }

    #[test]
    fn test_pool_level_auto_without_sv2_url_resolves_to_v1() {
        let mut config = make_test_config();
        config.protocol = Some("v2".into()); // global = V2
        config.pool1.protocol = Some("auto".into()); // pool = auto
        config.pool1.sv2_url = None;
        let router = StratumRouter::new(config);
        // Pool-level "auto" without sv2_url falls back to V1, even when
        // the global mode is V2. Pool's auto resolution wins.
        assert_eq!(
            router.protocol_mode_for_pool(&router.config.pool1),
            ProtocolMode::V1Only
        );
    }

    #[test]
    fn test_global_v2_with_pool_level_v1_override_uses_v1() {
        // Pool-level explicit override beats global V2.
        let mut config = make_test_config();
        config.protocol = Some("v2".into());
        config.pool1.protocol = Some("v1".into());
        let router = StratumRouter::new(config);
        assert_eq!(
            router.protocol_mode_for_pool(&router.config.pool1),
            ProtocolMode::V1Only
        );
    }

    #[test]
    fn test_global_v1_with_pool_level_v2_override_uses_v2() {
        // Symmetric: pool-level V2 override beats global V1.
        let mut config = make_test_config();
        config.protocol = Some("v1".into());
        config.pool1.protocol = Some("v2".into());
        let router = StratumRouter::new(config);
        assert_eq!(
            router.protocol_mode_for_pool(&router.config.pool1),
            ProtocolMode::V2Only
        );
    }

    #[test]
    fn test_garbage_pool_protocol_falls_back_to_global_mode() {
        // Pool ships a misspelled protocol — the parser returns None and
        // resolution falls back to the global protocol mode.
        let mut config = make_test_config();
        config.protocol = Some("v2".into());
        config.pool1.protocol = Some("not-a-protocol".into());
        let router = StratumRouter::new(config);
        assert_eq!(
            router.protocol_mode_for_pool(&router.config.pool1),
            ProtocolMode::V2Only
        );
    }

    #[test]
    fn test_global_auto_without_pool_sv2_url_resolves_to_v1() {
        // Global "auto", no pool override, no sv2_url → V1.
        let mut config = make_test_config();
        config.protocol = Some("auto".into());
        config.pool1.sv2_url = None;
        let router = StratumRouter::new(config);
        assert_eq!(
            router.protocol_mode_for_pool(&router.config.pool1),
            ProtocolMode::V1Only
        );
    }

    #[test]
    fn parse_protocol_mode_accepts_all_aliases() {
        assert_eq!(
            StratumRouter::parse_protocol_mode(Some("sv1")),
            Some(ProtocolMode::V1Only)
        );
        assert_eq!(
            StratumRouter::parse_protocol_mode(Some("v1")),
            Some(ProtocolMode::V1Only)
        );
        assert_eq!(
            StratumRouter::parse_protocol_mode(Some("sv2")),
            Some(ProtocolMode::V2Only)
        );
        assert_eq!(
            StratumRouter::parse_protocol_mode(Some("v2")),
            Some(ProtocolMode::V2Only)
        );
        assert_eq!(
            StratumRouter::parse_protocol_mode(Some("auto")),
            Some(ProtocolMode::Auto)
        );
    }

    #[test]
    fn parse_protocol_mode_rejects_none_and_unknown() {
        // None must produce None so the caller's `.unwrap_or(V1Only)`
        // applies (backward-compat default).
        assert_eq!(StratumRouter::parse_protocol_mode(None), None);
        assert_eq!(StratumRouter::parse_protocol_mode(Some("")), None);
        assert_eq!(StratumRouter::parse_protocol_mode(Some("garbage")), None);
        assert_eq!(StratumRouter::parse_protocol_mode(Some("v3")), None);
    }

    #[test]
    fn parse_protocol_mode_is_case_sensitive() {
        // Pin the case-sensitivity contract: uppercase variants must NOT
        // match. A refactor that added case-insensitive matching would
        // be caught here so the protocol-string contract stays explicit.
        assert_eq!(StratumRouter::parse_protocol_mode(Some("SV1")), None);
        assert_eq!(StratumRouter::parse_protocol_mode(Some("V1")), None);
        assert_eq!(StratumRouter::parse_protocol_mode(Some("Sv2")), None);
        assert_eq!(StratumRouter::parse_protocol_mode(Some("AUTO")), None);
        assert_eq!(StratumRouter::parse_protocol_mode(Some("Auto")), None);
    }

    #[test]
    fn parse_protocol_mode_does_not_trim_whitespace() {
        // Whitespace around a valid mode is NOT trimmed. Pin so a refactor
        // that added trim() would change the behavior — operators relying
        // on strict-match config validation expect this.
        assert_eq!(StratumRouter::parse_protocol_mode(Some(" v1")), None);
        assert_eq!(StratumRouter::parse_protocol_mode(Some("v1 ")), None);
        assert_eq!(StratumRouter::parse_protocol_mode(Some(" sv2 ")), None);
    }

    #[test]
    fn protocol_mode_display_strings_match_config_aliases() {
        // The Display impl produces strings that round-trip through
        // parse_protocol_mode. Pin so a refactor of either side stays
        // self-consistent.
        for mode in [
            ProtocolMode::V1Only,
            ProtocolMode::V2Only,
            ProtocolMode::Auto,
        ] {
            let s = format!("{}", mode);
            let recovered = StratumRouter::parse_protocol_mode(Some(&s));
            assert_eq!(
                recovered.as_ref(),
                Some(&mode),
                "Display(\"{s}\") must round-trip through parse_protocol_mode"
            );
        }
    }

    fn v2_capable_backup(url: &str) -> PoolConfig {
        PoolConfig {
            url: url.into(),
            worker: "backup.worker".into(),
            password: "x".into(),
            sv2_url: Some("stratum2+tcp://v2.backup.example.com:3336".into()),
            protocol: Some("sv2".into()),
            sv2_mining_dialect: Default::default(),
            split_bps: None,
            quota: None,
        }
    }

    fn v1_backup(url: &str) -> PoolConfig {
        PoolConfig {
            url: url.into(),
            worker: "backup.worker".into(),
            password: "x".into(),
            sv2_url: None,
            protocol: Some("sv1".into()),
            sv2_mining_dialect: Default::default(),
            split_bps: None,
            quota: None,
        }
    }

    #[test]
    fn v2_only_without_backup_is_ok_when_standard_channel_is_safe() {
        let mut config = make_test_config();
        config.experimental_sv2_ack = true;
        config.protocol = Some("sv2".into());
        config.nominal_hashrate_ghs = 500.0;
        config.sv2_extended_channel = false;
        let result = validate_v2_only_contract(&config);
        #[cfg(feature = "sv2")]
        result.expect("single-pool V2Only below 1 TH/s must be accepted");
        #[cfg(not(feature = "sv2"))]
        {
            let err = result.expect_err("V2Only must fail closed when SV2 is not compiled");
            assert!(err.contains("feature 'sv2' disabled"));
            assert!(err.contains("will not silently speak Stratum V1"));
        }
    }

    #[test]
    fn v2_only_refuses_silent_v1_fallback_on_standard_channel_block() {
        let mut config = make_test_config();
        config.experimental_sv2_ack = true;
        config.protocol = Some("sv2".into());
        config.nominal_hashrate_ghs = 13_500.0;
        config.sv2_extended_channel = false;
        let err = validate_v2_only_contract(&config)
            .expect_err("V2Only must not silently fall back to V1 when Standard is unsafe");
        #[cfg(feature = "sv2")]
        {
            assert!(err.contains("will not silently fall back"));
            assert!(err.contains("V2Only"));
        }
        #[cfg(not(feature = "sv2"))]
        {
            assert!(err.contains("feature 'sv2' disabled"));
            assert!(err.contains("will not silently speak Stratum V1"));
        }
    }

    #[test]
    fn v2_only_refuses_missing_or_v1_incompatible_backup() {
        let mut config = make_test_config();
        config.experimental_sv2_ack = true;
        config.protocol = Some("v2".into());
        config.nominal_hashrate_ghs = 500.0;
        config.pool2 = Some(v1_backup("stratum+tcp://backup.example.com:3333"));
        let err = validate_v2_only_contract(&config)
            .expect_err("V1 backup under V2Only must fail closed");
        #[cfg(feature = "sv2")]
        {
            assert!(err.contains("V1-incompatible") || err.contains("missing an SV2 endpoint"));
            assert!(err.contains("will not silently use Stratum V1"));
        }
        #[cfg(not(feature = "sv2"))]
        {
            assert!(err.contains("feature 'sv2' disabled"));
            assert!(err.contains("will not silently speak Stratum V1"));
        }
    }

    #[test]
    fn v2_only_refuses_sv2_backup_because_single_pool() {
        let mut config = make_test_config();
        config.experimental_sv2_ack = true;
        config.protocol = Some("sv2".into());
        config.nominal_hashrate_ghs = 500.0;
        config.sv2_extended_channel = true;
        config.pool2 = Some(v2_capable_backup(
            "stratum2+tcp://v2.backup.example.com:3336",
        ));
        let err = validate_v2_only_contract(&config)
            .expect_err("even SV2-capable backups are unused on V2Only");
        #[cfg(feature = "sv2")]
        {
            assert!(err.contains("single-pool"));
            assert!(err.contains("BENCH_HOLD"));
        }
        #[cfg(not(feature = "sv2"))]
        {
            assert!(err.contains("feature 'sv2' disabled"));
            assert!(err.contains("will not silently speak Stratum V1"));
        }
    }

    #[test]
    fn v1_and_auto_may_keep_v1_backups() {
        let mut config = make_test_config();
        config.protocol = Some("sv1".into());
        config.pool2 = Some(v1_backup("stratum+tcp://backup.example.com:3333"));
        validate_v2_only_contract(&config).expect("V1Only backups are V1 failover, not V2Only");

        config.protocol = Some("auto".into());
        validate_v2_only_contract(&config).expect("Auto may use V1 backups");
        v2_only_backup_refusal(Some("auto"), &[("pool.failover1", Some("sv1"), None)])
            .expect("Auto backup check is a no-op");
    }

    #[test]
    fn v2_only_backup_refusal_names_missing_sv2_url() {
        let err = v2_only_backup_refusal(Some("sv2"), &[("pool.failover1", None, None)])
            .expect_err("configured backup with no sv2_url is missing/V1");
        assert!(err.contains("pool.failover1"));
        assert!(err.contains("missing an SV2 endpoint") || err.contains("V1-incompatible"));
    }

    #[test]
    fn endpoint_sv2_capable_requires_sv2_url_or_protocol() {
        assert!(!endpoint_is_sv2_capable(None, None));
        assert!(!endpoint_is_sv2_capable(Some("sv1"), None));
        assert!(!endpoint_is_sv2_capable(Some("v1"), Some("")));
        assert!(endpoint_is_sv2_capable(Some("sv2"), None));
        assert!(endpoint_is_sv2_capable(
            None,
            Some("stratum2+tcp://v2.example:3336")
        ));
    }

    /// Post-flip routing law (Z4 §2.3): `protocol = "datum"` NEVER routes
    /// — in every build, feature or not. The DATUM client is reachable
    /// only through the `[datum]` section; builds without the `datum`
    /// feature refuse at the naming law ("not compiled into this build"),
    /// datum-feature builds at [`refuse_datum_routing`] ("configure a
    /// [datum] section"). Both are configuration errors, never a silent
    /// V1 demotion.
    #[test]
    fn datum_protocol_string_never_routes() {
        let mut config = make_test_config();
        config.protocol = Some("datum".into());
        let err = validate_v2_only_contract(&config).expect_err("datum string must never route");
        assert!(err.contains("'datum'"), "{err}");
        #[cfg(not(feature = "datum"))]
        assert!(err.contains("not compiled into this build"), "{err}");
        #[cfg(feature = "datum")]
        assert!(
            err.contains("does not select the DATUM client") && err.contains("[datum] section"),
            "{err}"
        );
        // The pool-list arms refuse identically.
        let mut config = make_test_config();
        config.pool1.protocol = Some("datum+tcp".into());
        assert!(validate_v2_only_contract(&config).is_err());
        let mut config = make_test_config();
        config.pool2 = Some(crate::types::PoolConfig {
            protocol: Some("datum:ocean".into()),
            ..config.pool1.clone()
        });
        assert!(validate_v2_only_contract(&config).is_err());
    }

    // ------------------------------------------------------------------
    // Z4 lane D3 — the DATUM-primary config gate. Every test here is
    // feature-gated `datum` (fn-level so the module-registry profile
    // census stays exact): the `[datum]` section selects the DATUM path
    // and `validate_datum_contract` is its fail-closed contract.
    // ------------------------------------------------------------------

    /// A complete `[datum]` section for the gate tests (arbitrary valid
    /// hex keys — no handshake happens at this layer).
    #[cfg(feature = "datum")]
    fn datum_section() -> DatumConfig {
        DatumConfig {
            pool_host: Some("datum-beta1.mine.ocean.xyz".into()),
            pool_port: Some(28915),
            pool_static_sign_pk: Some("07".repeat(32)),
            pool_static_box_pk: Some("d0".repeat(32)),
            fallback_stint_secs: None,
        }
    }

    #[cfg(feature = "datum")]
    #[test]
    fn datum_contract_accepts_ordinary_v1_backup() {
        let mut config = make_test_config();
        // pool1 is ordinary V1 by default (no protocol, no sv2_url).
        validate_datum_contract(&config, &datum_section())
            .expect("an ordinary V1 pool1 satisfies the backup law");

        // The backup may also be an explicit sv1 with pool3 carrying it.
        config.pool1.protocol = Some("sv1".into());
        validate_datum_contract(&config, &datum_section())
            .expect("explicit sv1 pool1 is an ordinary V1 backup");
    }

    #[cfg(feature = "datum")]
    #[test]
    fn datum_contract_refuses_when_no_ordinary_v1_backup() {
        let mut config = make_test_config();
        // Every pool SV2-only: pool1 protocol=sv2, pool2 with sv2_url.
        config.pool1.protocol = Some("sv2".into());
        config.pool2 = Some(v2_capable_backup(
            "stratum2+tcp://v2.backup.example.com:3336",
        ));
        config.pool3 = Some(v2_capable_backup(
            "stratum2+tcp://v2.backup2.example.com:3336",
        ));
        let err = validate_datum_contract(&config, &datum_section())
            .expect_err("no ordinary V1 backup must fail closed");
        assert!(err.contains("requires at least one"), "{err}");
        assert!(err.contains("ordinary Stratum V1 backup"), "{err}");
        assert!(err.contains("safety contract"), "{err}");
    }

    #[cfg(feature = "datum")]
    #[test]
    fn datum_contract_refuses_quota_routing() {
        let mut config = make_test_config();
        config.routing_mode = "quota".into();
        let err = validate_datum_contract(&config, &datum_section())
            .expect_err("quota + DATUM must fail closed (V2Only+quota law mirror)");
        assert!(err.contains("quota"), "{err}");
        assert!(err.contains("V1 pool-group"), "{err}");
        assert!(err.contains("failover"), "{err}");
    }

    #[cfg(feature = "datum")]
    #[test]
    fn datum_contract_refuses_sv2_protocol_conflict() {
        let mut config = make_test_config();
        config.protocol = Some("sv2".into());
        let err = validate_datum_contract(&config, &datum_section())
            .expect_err("V2Only protocol + [datum] is ambiguous and must refuse");
        assert!(err.contains("cannot be combined"), "{err}");
        assert!(err.contains("SV2 client"), "{err}");
    }

    #[cfg(feature = "datum")]
    #[test]
    fn datum_contract_refuses_incomplete_section() {
        let mut config = make_test_config();
        let mut section = datum_section();
        section.pool_port = None;
        let err = validate_datum_contract(&config, &section)
            .expect_err("an incomplete section must fail closed");
        assert!(err.contains("pool_port"), "{err}");

        let mut section = datum_section();
        section.pool_static_box_pk = Some("ab".repeat(31));
        let err = validate_datum_contract(&config, &section)
            .expect_err("a malformed pinned key must fail closed");
        assert!(err.contains("pinned pool identity"), "{err}");
        assert!(err.contains("expected 64 hex chars"), "{err}");
    }

    #[cfg(feature = "datum")]
    #[test]
    fn datum_contract_is_inert_without_a_configured_section() {
        // An all-None section configures nothing: validate is a no-op Ok,
        // so the additive seam never changes a non-datum deployment.
        let config = make_test_config();
        let inert = DatumConfig::default();
        assert!(!inert.is_configured());
        validate_datum_contract(&config, &inert)
            .expect("an inert [datum] section validates trivially");
    }

    #[cfg(feature = "datum")]
    #[test]
    fn router_carries_datum_section_as_the_datum_path_selector() {
        let config = make_test_config();
        let router = StratumRouter::new(config);
        assert!(
            router.datum_config().is_none(),
            "no datum section by default — the feature stays default-OFF"
        );
        let router = router.with_datum_config(datum_section());
        assert_eq!(router.datum_config(), Some(&datum_section()));
        // The datum section does not disturb the protocol mode (the
        // datum arm runs ahead of it in `run`).
        assert_eq!(*router.protocol_mode(), ProtocolMode::Auto);
    }

    #[test]
    fn router_live_pool_diff_keeps_primary_and_rotates_backup() {
        let mut director = crate::quota_scheduler::LivePoolDirector::new();
        let mut cfg = make_test_config();
        let d1 = diff_live_pool_endpoints(&mut director, &cfg);
        assert_eq!(d1.started_ids(), vec![1]);

        cfg.pool2 = Some(PoolConfig {
            url: "stratum+tcp://backup.example:3333".into(),
            worker: "worker.backup".into(),
            password: "x".into(),
            ..cfg.pool1.clone()
        });
        let d2 = diff_live_pool_endpoints(&mut director, &cfg);
        assert_eq!(d2.kept_ids(), vec![1]);
        assert_eq!(d2.started_ids(), vec![2]);
        assert!(d2.stopped_ids().is_empty());
    }
}

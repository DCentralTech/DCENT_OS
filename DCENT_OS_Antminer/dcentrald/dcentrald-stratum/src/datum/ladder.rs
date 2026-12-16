//! DATUM→V1 fallback ladder — the typed bridge (Z4 lane D3).
//!
//! The Z4 safety line (design §2.4): **any** DATUM-side failure (socket
//! loss, handshake crypto, stall windows, framing, replay) switches to
//! the configured ordinary Stratum V1 backups **through the existing
//! failure ladder** — the `StratumV1Client`'s own pool-rotation/backoff
//! machinery over `pool1`/`pool2`/`pool3` — with zero dispatcher stall.
//! This module is that wiring:
//!
//! - [`ladder_decision`] — the typed bridge: a TOTAL function from
//!   every [`DatumFailure`] class (via its D2 `ladder_label()`) to the
//!   V1-backup switch. The exhaustive `match` is compiler-pinned: a new
//!   D2 failure variant cannot ship without landing on the ladder.
//! - [`DatumFallbackClient`] — the router-facing client. It runs one
//!   DATUM session attempt through [`super::transport`], and on the
//!   failure the bridge hands the WHOLE channel trio
//!   (`job_tx`/`share_rx`/`status_tx`) to a bounded `StratumV1Client`
//!   stint — the existing ladder serves the backups — then reclaims the
//!   channels and retries DATUM. This is exactly the shape SV2 Auto
//!   mode established (`StratumV2Client::run_auto_v1_fallback` →
//!   `StratumV1Client::run_until_sv2_retry`); the DATUM lane reuses the
//!   machinery, not a parallel one.
//!
//! # Zero-dispatcher-stall law
//!
//! The switch performs no channel rebuild and no drain-and-wait: the V1
//! stint takes over the SAME channels, so from the dispatcher's point
//! of view a datum failure is indistinguishable from an ordinary pool
//! switch (the dispatcher flushes on a pool switch by design — the
//! `hash_on_disconnect` KeepLastJob law). During DATUM uptime the
//! transport pump keeps `share_rx` drained (transport module docs), so
//! the bounded share channel never fills behind a DATUM session.
//!
//! # Return-to-primary (anti-flap)
//!
//! After a failure the V1 stint runs for a stability window before
//! DATUM is retried — default `primary_return_stability_secs` (the
//! design §5 default proposal: reuse the existing 15-min anti-flap
//! knob; `0` keeps its "disabled / immediate retry" semantics), or the
//! per-section `datum.fallback_stint_secs` override.
//!
//! [`crate::types::DATUM_PROTOCOL_SUPPORTED`] stays `false` — the
//! router only reaches this client behind `feature = "datum"` AND an
//! explicitly handed-in [`super::config::DatumConfig`], and
//! [`crate::types::refuse_datum_protocol`] keeps refusing `datum*`
//! protocol strings until D4's atomic flip.

use std::time::Duration;

use tokio::sync::mpsc;
use tracing::{info, warn};

use super::client::{DatumFailure, DatumTimeouts};
use super::config::DatumConfig;
use super::transport::{DatumConnector, DatumTransportParams, DATUM_CONNECT_TIMEOUT};
use crate::types::{JobTemplate, StratumConfig, StratumStatus, ValidShare};
use crate::StratumV1Client;

/// What the ladder does with a DATUM failure. One action today; the
/// enum keeps the bridge total and extensible (a future recoverable
/// class would add a variant, forcing every call site to decide).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LadderAction {
    /// Switch to the configured ordinary V1 backups through the
    /// existing failure ladder (bounded stint, then retry DATUM).
    SwitchToV1Backups,
}

/// The typed bridge's output: the stable D2 ladder label (telemetry
/// key) plus the action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DatumLadderDecision {
    /// Stable label from [`DatumFailure::ladder_label`] — the reason the
    /// ladder fired (status events + logs key on it; append-only law).
    pub label: &'static str,
    /// What the ladder does.
    pub action: LadderAction,
}

/// The typed bridge: every [`DatumFailure`] class fires the V1-backup
/// switch. TOTAL and compiler-pinned — the exhaustive match means a new
/// D2 variant cannot be added without deciding its ladder behavior.
///
/// This is the Z4 §2.4 law made code: "any DATUM-side failure → switch
/// to the V1 backup group through the existing failure ladder".
/// "Template-construction failure must NOT brick mining"
/// (COMPETITIVE-PARITY-MATRIX.md:730) — the template engine (D4) will
/// surface its failures as `DatumFailure` classes and thereby ride this
/// same bridge.
#[must_use]
pub fn ladder_decision(failure: &DatumFailure) -> DatumLadderDecision {
    let label = failure.ladder_label();
    // Exhaustiveness over the failure itself (not just the label) so a
    // new D2 variant breaks this match at compile time.
    match failure {
        DatumFailure::Transport(_)
        | DatumFailure::ConnectionClosed
        | DatumFailure::Frame(_)
        | DatumFailure::Crypto(_)
        | DatumFailure::Message(_)
        | DatumFailure::HandshakeSignatureInvalid
        | DatumFailure::HandshakeEchoMismatch { .. }
        | DatumFailure::HandshakeSealOpenFailed
        | DatumFailure::UnexpectedCommand { .. }
        | DatumFailure::CommandOutOfSequence { .. }
        | DatumFailure::UnsignedConfiguration
        | DatumFailure::ConfigurationSignatureInvalid
        | DatumFailure::HandshakeTimeout
        | DatumFailure::ConfigurationTimeout
        | DatumFailure::CoinbaserTimeout
        | DatumFailure::ShareResponseStall
        | DatumFailure::NoDataTimeout
        | DatumFailure::ReplayDetected => DatumLadderDecision {
            label,
            action: LadderAction::SwitchToV1Backups,
        },
    }
}

/// Template/payout failure classes that must immediately fall back to the
/// ordinary Stratum V1 backup ladder so template issues never halt mining (#7 P1-7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatumTemplateFallbackReason {
    TemplateFetchFailed,
    CoinbaseOwnershipMismatch,
    CoinbaserTimeout,
    UnattributedShareLimit,
}

impl DatumTemplateFallbackReason {
    pub fn label(self) -> &'static str {
        match self {
            Self::TemplateFetchFailed => "datum_template_fetch_failed",
            Self::CoinbaseOwnershipMismatch => "datum_coinbase_ownership_mismatch",
            Self::CoinbaserTimeout => "datum_coinbaser_timeout",
            Self::UnattributedShareLimit => "datum_unattributed_share_limit",
        }
    }
}

/// Map any DATUM template construction or payout-ownership failure directly
/// onto the V1 backup ladder (`SwitchToV1Backups`).
#[must_use]
pub fn template_failure_to_v1_ladder(reason: DatumTemplateFallbackReason) -> DatumLadderDecision {
    DatumLadderDecision {
        label: reason.label(),
        action: LadderAction::SwitchToV1Backups,
    }
}

/// The router-facing DATUM client: DATUM-primary with the V1-backup
/// ladder underneath, implementing the shared channel trio (`job_tx` /
/// `share_rx` / `status_tx`) so the daemon needs no new interface —
/// the same contract `StratumV1Client` / `StratumV2Client` implement.
pub struct DatumFallbackClient {
    config: StratumConfig,
    datum: DatumConfig,
    connector: DatumConnector,
    transport_timeouts: Option<(DatumTimeouts, Duration)>,
    capacity_rx: Option<tokio::sync::watch::Receiver<crate::v1::policy::ActiveCapacity>>,
    /// The D4 template engine wiring: when present, DATUM attempts run
    /// the full mining loop ([`super::mining::run_datum_mining_session`]
    /// — GBT → coinbaser → jobs on `job_tx`, shares → 0x27 → 0x8F);
    /// absent, the D3 no-template posture (no jobs, honest `NoJob`
    /// answers, shares drained) — the staged path until the daemon
    /// wiring hands a `[datum]` node config in.
    mining: Option<(
        std::sync::Arc<dyn super::template::DatumTemplateSource>,
        super::mining::DatumMiningConfig,
    )>,
    job_tx: mpsc::Sender<JobTemplate>,
    share_rx: mpsc::Receiver<ValidShare>,
    status_tx: mpsc::Sender<StratumStatus>,
}

impl DatumFallbackClient {
    /// Build the production client (TCP connector to the configured
    /// datum endpoint). The V1 backups are the ordinary pool list in
    /// `config` — validated by
    /// [`crate::router::validate_datum_contract`] before construction.
    #[must_use]
    pub fn new(
        config: StratumConfig,
        datum: DatumConfig,
        job_tx: mpsc::Sender<JobTemplate>,
        share_rx: mpsc::Receiver<ValidShare>,
        status_tx: mpsc::Sender<StratumStatus>,
    ) -> Self {
        let endpoint = datum
            .endpoint()
            .unwrap_or_else(|e| panic!("validate_datum_contract must run first: {e}"));
        let connector = DatumConnector::tcp(endpoint, DATUM_CONNECT_TIMEOUT);
        Self::with_connector(config, datum, connector, job_tx, share_rx, status_tx)
    }

    /// Build the client around an explicit connector (tests: the D2
    /// in-process double; never a live network).
    #[must_use]
    pub fn with_connector(
        config: StratumConfig,
        datum: DatumConfig,
        connector: DatumConnector,
        job_tx: mpsc::Sender<JobTemplate>,
        share_rx: mpsc::Receiver<ValidShare>,
        status_tx: mpsc::Sender<StratumStatus>,
    ) -> Self {
        Self {
            config,
            datum,
            connector,
            transport_timeouts: None,
            capacity_rx: None,
            mining: None,
            job_tx,
            share_rx,
            status_tx,
        }
    }

    /// Attach the D4 template engine: a template source (the operator's
    /// local node) + the mining knobs. With it, every DATUM attempt runs
    /// the full mining loop (jobs on `job_tx`, `0x27`/`0x8F` share flow,
    /// block-found submission); without it the D3 no-template posture
    /// runs (documented in the module docs). This is the seam the daemon
    /// `[datum]` wiring (a later lane) owns in production.
    #[must_use]
    pub fn with_template_source(
        mut self,
        source: std::sync::Arc<dyn super::template::DatumTemplateSource>,
        mining: super::mining::DatumMiningConfig,
    ) -> Self {
        self.mining = Some((source, mining));
        self
    }

    /// Override the transport windows (handshake/coinbaser/share/no-data
    /// bounds). Tests inject tiny values; a future D4 config pass may
    /// expose them in the `[datum]` section. The endpoint and pinned
    /// identity always stay config-derived.
    #[must_use]
    pub fn with_transport_windows(
        mut self,
        timeouts: DatumTimeouts,
        no_data_window: Duration,
    ) -> Self {
        self.transport_timeouts = Some((timeouts, no_data_window));
        self
    }

    /// Runtime capacity hints for the V1 stint (the same receiver the
    /// router hands the V1/V2 clients).
    #[must_use]
    pub fn with_capacity_rx(
        mut self,
        rx: tokio::sync::watch::Receiver<crate::v1::policy::ActiveCapacity>,
    ) -> Self {
        self.capacity_rx = Some(rx);
        self
    }

    /// Run forever: DATUM-primary sessions with the V1-backup ladder
    /// under every failure. Spawn as a tokio task (the router does).
    pub async fn run(mut self) {
        let endpoint = self
            .datum
            .endpoint()
            .expect("validated by validate_datum_contract before construction");
        let identity = self
            .datum
            .pool_identity()
            .expect("validated by validate_datum_contract before construction");
        let mut params = DatumTransportParams::new(endpoint.clone(), identity);
        if let Some((timeouts, no_data_window)) = self.transport_timeouts {
            params.timeouts = timeouts;
            params.no_data_window = no_data_window;
        }
        let stint = self.fallback_stint();

        info!(
            datum_endpoint = %endpoint,
            v1_primary = %crate::pool_api::sanitize_pool_url(&self.config.pool1.url),
            stint_s = stint.as_secs(),
            "DATUM fallback client starting (DATUM primary, ordinary V1 backups on the existing ladder)"
        );

        loop {
            // --- DATUM attempt -------------------------------------------
            // The D4 template engine changes WHAT the attempt does (the
            // full mining loop vs the D3 no-template posture), not the
            // failure law: every failure class lands on the same bridge
            // below.
            let report = if let Some((source, mining_config)) = &self.mining {
                let channels = super::mining::DatumMiningChannels {
                    job_tx: self.job_tx.clone(),
                    source: std::sync::Arc::clone(source),
                };
                let report = super::mining::run_datum_mining_session(
                    &params,
                    &mut self.connector,
                    &mut self.share_rx,
                    &self.status_tx,
                    &channels,
                    mining_config,
                )
                .await;
                info!(
                    accounting = %report.accounting.summary(),
                    "DATUM mining session accounting"
                );
                // S21-7: the session-close divergence alarms (node-refused
                // found blocks, total pool-rejection of locally-valid
                // shares) escalate HERE — the ladder owns the retry/stint
                // policy and is where a silent revenue leak must surface.
                for alarm in &report.alarms {
                    warn!(
                        alarm = %alarm.summary(),
                        "DATUM divergence alarm at session close"
                    );
                }
                report.session
            } else {
                super::transport::run_datum_session(
                    &params,
                    &mut self.connector,
                    &mut self.share_rx,
                    &self.status_tx,
                )
                .await
            };

            // Dispatcher shutdown: the pipeline is gone; stop with it.
            if self.share_rx.is_closed() {
                info!("share pipeline closed; DATUM fallback client stopping");
                return;
            }

            // --- the typed bridge ----------------------------------------
            let decision = ladder_decision(&report.failure);
            warn!(
                ladder = decision.label,
                state_reached = ?report.state_reached,
                stint_s = stint.as_secs(),
                "DATUM failure fired the ladder: switching to the ordinary V1 backups"
            );
            let _ = self
                .status_tx
                .send(StratumStatus::AutoFallbackStateChanged {
                    active: true,
                    retry_after_s: stint.as_secs(),
                    reason: decision.label.to_string(),
                })
                .await;

            // --- the EXISTING V1 ladder, bounded stint --------------------
            // Same shape as SV2 Auto's `run_auto_v1_fallback`: hand the
            // whole channel trio to a StratumV1Client stint; it runs the
            // ordinary pool ladder (rotation, backoff, donation slicing
            // unchanged) until the window expires, then returns the parts.
            let v1_client = StratumV1Client::new_firmware(
                self.config,
                self.job_tx,
                self.share_rx,
                self.status_tx,
            );
            let v1_client = if let Some(rx) = self.capacity_rx.clone() {
                v1_client.with_capacity_rx(rx)
            } else {
                v1_client
            };
            let v1_client = v1_client.run_until_datum_retry(stint).await;
            let (config, job_tx, share_rx, status_tx) = v1_client.into_parts().await;
            self.config = config;
            self.job_tx = job_tx;
            self.share_rx = share_rx;
            self.status_tx = status_tx;

            // Dispatcher shutdown during the stint: stop with the pipeline.
            if self.share_rx.is_closed() {
                info!("share pipeline closed during the V1 stint; DATUM fallback client stopping");
                return;
            }

            let _ = self
                .status_tx
                .send(StratumStatus::AutoFallbackStateChanged {
                    active: false,
                    retry_after_s: 0,
                    reason: "retrying_datum".to_string(),
                })
                .await;
            info!(
                datum_endpoint = %endpoint,
                "V1 stint elapsed; retrying the DATUM primary"
            );
        }
    }

    /// The anti-flap stint window: the per-section override, else
    /// `primary_return_stability_secs` (design §5 default proposal).
    fn fallback_stint(&self) -> Duration {
        Duration::from_secs(
            self.datum
                .fallback_stint_secs
                .unwrap_or(self.config.primary_return_stability_secs),
        )
    }
}

#[cfg(test)]
mod tests {
    //! The ladder laws: the total bridge (every one of the 19 D2 failure
    //! classes), the live fallback against a LOOPBACK mock V1 backup
    //! (the `v1/mock_pool.rs` discipline — a minimal in-module double so
    //! the `datum` feature test run needs no `mock-pool` feature), the
    //! zero-dispatcher-stall property, and the share path surviving the
    //! switch. The DATUM side of every test is the D2 in-process double
    //! over the connector seam — no live network anywhere.
    //!
    //! Test-double law (see `transport::tests`): doubles are PRE-SPAWNED
    //! and owned by the test; the connector hands their pipes out FIFO.

    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use serde_json::{json, Value};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::mpsc;

    use super::super::client::{DatumFailure, DatumTimeouts, DATUM_CLIENT_USER_AGENT};
    use super::super::crypto::CryptoError;
    use super::super::double::{
        MockDatumControl, MockDatumEvent, MockDatumFixture, MockDatumHostility, MockDatumPool,
    };
    use super::super::frame;
    use super::super::messages::MessageError;
    use super::super::transport::DatumStream;
    use super::*;
    use crate::types::{DonationConfig, JobTemplate, PoolConfig, StratumStatus};

    // ------------------------------------------------------------------
    // The total-bridge law (pure).
    // ------------------------------------------------------------------

    /// One representative of EVERY D2 failure variant — 18 classes (the
    /// exhaustive match in `ladder_decision` is the real totality law and
    /// will not compile if a 19th class appears without landing on the
    /// ladder), each with its stable label, and every one switching to
    /// the V1 backups.
    #[test]
    fn every_failure_class_fires_the_ladder() {
        let failures: Vec<DatumFailure> = vec![
            DatumFailure::Transport("dial refused".into()),
            DatumFailure::ConnectionClosed,
            DatumFailure::Frame(frame::FrameError::ReservedBitsSet(0b01)),
            DatumFailure::Crypto(CryptoError::ChannelOpenFailed),
            DatumFailure::Message(MessageError::Truncated),
            DatumFailure::HandshakeSignatureInvalid,
            DatumFailure::HandshakeEchoMismatch {
                field: "session_sign_pk",
            },
            DatumFailure::HandshakeSealOpenFailed,
            DatumFailure::UnexpectedCommand {
                state: "HelloSent",
                proto_cmd: 7,
            },
            DatumFailure::CommandOutOfSequence {
                state: "Mining",
                command: "0x11 without an outstanding 0x10",
            },
            DatumFailure::UnsignedConfiguration,
            DatumFailure::ConfigurationSignatureInvalid,
            DatumFailure::HandshakeTimeout,
            DatumFailure::ConfigurationTimeout,
            DatumFailure::CoinbaserTimeout,
            DatumFailure::ShareResponseStall,
            DatumFailure::NoDataTimeout,
            DatumFailure::ReplayDetected,
        ];
        // 18 variants — one per D2 class, no duplicates, none missing.
        let mut labels: Vec<&'static str> = failures.iter().map(|f| f.ladder_label()).collect();
        labels.sort_unstable();
        labels.dedup();
        assert_eq!(failures.len(), 18, "one representative per D2 class");
        assert_eq!(labels.len(), 18, "each class has a distinct label");

        for failure in &failures {
            let decision = ladder_decision(failure);
            assert_eq!(
                decision.action,
                LadderAction::SwitchToV1Backups,
                "{failure:?} must fire the V1-backup switch"
            );
            assert_eq!(decision.label, failure.ladder_label());
        }
    }

    // ------------------------------------------------------------------
    // Shared fixtures.
    // ------------------------------------------------------------------

    /// Minimal loopback Stratum V1 backup pool (the `v1/mock_pool.rs`
    /// discipline, in-module so the `datum` feature run needs no
    /// `mock-pool` feature): completes configure/subscribe/authorize,
    /// delivers one job, and positively acknowledges every submit.
    struct MockV1Backup {
        url: String,
        authorizes: Arc<Mutex<Vec<String>>>,
        submits: Arc<AtomicU64>,
        task: tokio::task::JoinHandle<()>,
    }

    impl MockV1Backup {
        async fn spawn() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind backup");
            let addr = listener.local_addr().expect("addr");
            let authorizes = Arc::new(Mutex::new(Vec::new()));
            let submits = Arc::new(AtomicU64::new(0));
            let authorizes_for_task = Arc::clone(&authorizes);
            let submits_for_task = Arc::clone(&submits);
            let task = tokio::spawn(async move {
                while let Ok((stream, _peer)) = listener.accept().await {
                    let authorizes = Arc::clone(&authorizes_for_task);
                    let submits = Arc::clone(&submits_for_task);
                    tokio::spawn(async move {
                        let _ = serve_backup(stream, authorizes, submits).await;
                    });
                }
            });
            Self {
                url: format!("stratum+tcp://{addr}"),
                authorizes,
                submits,
                task,
            }
        }

        fn authorized_workers(&self) -> Vec<String> {
            self.authorizes
                .lock()
                .map(|a| a.clone())
                .unwrap_or_default()
        }

        fn accepted_submits(&self) -> u64 {
            self.submits.load(Ordering::SeqCst)
        }
    }

    impl Drop for MockV1Backup {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn serve_backup(
        stream: TcpStream,
        authorizes: Arc<Mutex<Vec<String>>>,
        submits: Arc<AtomicU64>,
    ) -> std::io::Result<()> {
        let (reader, mut writer) = stream.into_split();
        let mut lines = BufReader::new(reader).lines();
        loop {
            let line = match lines.next_line().await {
                Ok(Some(line)) => line,
                _ => return Ok(()),
            };
            let Ok(message) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            let id = message.get("id").cloned().unwrap_or(Value::Null);
            match message
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or_default()
            {
                "mining.configure" => {
                    write_line(
                        &mut writer,
                        json!({"id": id, "result": {"version-rolling": true, "version-rolling.mask": "1fffe000"}, "error": null}),
                    )
                    .await?;
                }
                "mining.subscribe" => {
                    write_line(
                        &mut writer,
                        json!({"id": id, "result": [[], "deadbeef", 4], "error": null}),
                    )
                    .await?;
                }
                "mining.authorize" => {
                    if let Some(worker) = message
                        .get("params")
                        .and_then(|p| p.get(0))
                        .and_then(Value::as_str)
                    {
                        if let Ok(mut seen) = authorizes.lock() {
                            seen.push(worker.to_string());
                        }
                    }
                    write_line(
                        &mut writer,
                        json!({"id": id, "result": true, "error": null}),
                    )
                    .await?;
                    write_line(
                        &mut writer,
                        json!({"id": null, "method": "mining.set_difficulty", "params": [1.0]}),
                    )
                    .await?;
                    write_line(
                        &mut writer,
                        json!({
                            "id": null, "method": "mining.notify",
                            "params": [
                                "datum-d3-backup-job",
                                "00".repeat(32),
                                format!("0100000001{}ffffffff08", "00".repeat(32)),
                                "ffffffff010000000000000000015100000000",
                                [],
                                "20000000",
                                "1d00ffff",
                                "66112233",
                                true
                            ]
                        }),
                    )
                    .await?;
                }
                "mining.submit" => {
                    submits.fetch_add(1, Ordering::SeqCst);
                    write_line(
                        &mut writer,
                        json!({"id": id, "result": true, "error": null}),
                    )
                    .await?;
                }
                _ if !id.is_null() => {
                    write_line(
                        &mut writer,
                        json!({"id": id, "result": true, "error": null}),
                    )
                    .await?;
                }
                _ => {}
            }
        }
    }

    async fn write_line(
        writer: &mut tokio::net::tcp::OwnedWriteHalf,
        value: Value,
    ) -> std::io::Result<()> {
        writer.write_all(value.to_string().as_bytes()).await?;
        writer.write_all(b"\n").await?;
        writer.flush().await
    }

    fn ladder_test_config(backup_url: &str) -> StratumConfig {
        StratumConfig {
            v1_policy: Default::default(),
            pool1: PoolConfig {
                url: backup_url.into(),
                worker: "backup.worker".into(),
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

    /// A datum section whose pinned keys ARE the default D2 double's
    /// public identity (deterministic seeds → deterministic keys).
    fn datum_config() -> DatumConfig {
        let identity = MockDatumFixture::default().identity.public_identity();
        DatumConfig {
            pool_host: Some("double.invalid".into()),
            pool_port: Some(28915),
            pool_static_sign_pk: Some(hex::encode(identity.static_sign_pk)),
            pool_static_box_pk: Some(hex::encode(identity.static_box_pk)),
            fallback_stint_secs: Some(1),
        }
    }

    /// Fast transport windows (tests must not wait 30 s handshake or
    /// 120 s no-data defaults).
    fn fast_windows() -> (DatumTimeouts, Duration) {
        (
            DatumTimeouts {
                handshake: Duration::from_millis(250),
                configuration: Duration::from_millis(250),
                coinbaser: Duration::from_millis(120),
                share_response: Duration::from_millis(120),
            },
            Duration::from_secs(3600),
        )
    }

    fn trio() -> (
        mpsc::Sender<JobTemplate>,
        mpsc::Receiver<JobTemplate>,
        mpsc::Sender<ValidShare>,
        mpsc::Receiver<ValidShare>,
        mpsc::Sender<StratumStatus>,
        mpsc::Receiver<StratumStatus>,
    ) {
        let (job_tx, job_rx) = mpsc::channel(16);
        let (share_tx, share_rx) = mpsc::channel(8);
        let (status_tx, status_rx) = mpsc::channel(128);
        (job_tx, job_rx, share_tx, share_rx, status_tx, status_rx)
    }

    /// FIFO of pre-spawned double pipes (the test-double law; see the
    /// module docs). Enough doubles must be pre-spawned for every
    /// reconnect the client makes before the test aborts it.
    /// Panic text when the connector runs out of pre-spawned doubles.
    const EXPECT_ENOUGH_DOUBLES: &str = "test pre-spawned enough doubles for every connect";

    #[derive(Clone, Default)]
    struct StreamQueue {
        pending: Arc<Mutex<VecDeque<tokio::io::DuplexStream>>>,
    }

    impl StreamQueue {
        fn push(&self, stream: tokio::io::DuplexStream) {
            match self.pending.lock() {
                Ok(mut queue) => queue.push_back(stream),
                Err(poisoned) => poisoned.into_inner().push_back(stream),
            }
        }

        fn connector(&self) -> DatumConnector {
            let pending = Arc::clone(&self.pending);
            DatumConnector::in_memory(move || {
                let stream = match pending.lock() {
                    Ok(mut queue) => queue.pop_front(),
                    Err(poisoned) => poisoned.into_inner().pop_front(),
                }
                .expect(EXPECT_ENOUGH_DOUBLES);
                DatumStream::InMemory(stream)
            })
        }
    }

    /// Await a matching status with an OVERALL deadline (a missing status
    /// fails the test instead of hanging it).
    async fn await_status(
        status_rx: &mut mpsc::Receiver<StratumStatus>,
        what: &str,
        pred: impl Fn(&StratumStatus) -> bool,
    ) -> StratumStatus {
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            assert!(
                Instant::now() < deadline,
                "status timeout waiting for {what}"
            );
            match tokio::time::timeout(Duration::from_millis(500), status_rx.recv()).await {
                Ok(Some(status)) => {
                    if pred(&status) {
                        return status;
                    }
                }
                Ok(None) => panic!("status channel closed waiting for {what}"),
                Err(_) => continue,
            }
        }
    }

    // ------------------------------------------------------------------
    // The live ladder.
    // ------------------------------------------------------------------

    /// THE safety line, live: a healthy DATUM session fails (pool
    /// closes) → the ladder fires with the typed label → the V1 backup
    /// ladder takes the SAME channels → the backup sees the authorize
    /// and its job reaches the dispatcher — mining never stops. Then
    /// the stint expires and DATUM is retried (a fresh double connect).
    #[tokio::test]
    async fn datum_failure_switches_to_v1_backup_and_back() {
        let backup = MockV1Backup::spawn().await;
        let config = ladder_test_config(&backup.url);

        // Double 1: healthy handshake then pool-side close; double 2:
        // healthy (the retry target). The test owns both for its whole
        // lifetime (the double-actor Drop law).
        let (mut first_pool, first_stream) = MockDatumPool::spawn(MockDatumFixture::default());
        let (mut second_pool, second_stream) = MockDatumPool::spawn(MockDatumFixture::default());
        let queue = StreamQueue::default();
        queue.push(first_stream);
        queue.push(second_stream);
        let connector = queue.connector();

        let driver = tokio::spawn(async move {
            // Session 1: full transcript, then the pool closes.
            assert_eq!(
                first_pool.next_event().await,
                MockDatumEvent::HelloReceived {
                    user_agent: DATUM_CLIENT_USER_AGENT.to_string()
                }
            );
            assert_eq!(
                first_pool.next_event().await,
                MockDatumEvent::HandshakeCompleted
            );
            assert_eq!(
                first_pool.next_event().await,
                MockDatumEvent::ConfigurationSent
            );
            first_pool.control_send(MockDatumControl::Close).await;
            // Session 2 (the retry): full transcript, stays healthy.
            assert_eq!(
                second_pool.next_event().await,
                MockDatumEvent::HelloReceived {
                    user_agent: DATUM_CLIENT_USER_AGENT.to_string()
                }
            );
            assert_eq!(
                second_pool.next_event().await,
                MockDatumEvent::HandshakeCompleted
            );
            assert_eq!(
                second_pool.next_event().await,
                MockDatumEvent::ConfigurationSent
            );
        });

        let (job_tx, mut job_rx, share_tx, share_rx, status_tx, mut status_rx) = trio();
        let (timeouts, no_data) = fast_windows();
        let client = DatumFallbackClient::with_connector(
            config,
            datum_config(),
            connector,
            job_tx,
            share_rx,
            status_tx,
        )
        .with_transport_windows(timeouts, no_data);
        let task = tokio::spawn(async move { client.run().await });
        // share_tx stays alive for the whole test: a dropped share channel
        // reads as dispatcher shutdown and legitimately stops the client.
        let _share_guard = share_tx;

        // 1. The ladder fires with the connection-closed label.
        let switched = await_status(&mut status_rx, "ladder fires", |s| {
            matches!(
                s,
                StratumStatus::AutoFallbackStateChanged { active: true, reason, .. }
                    if reason == "datum_connection_closed"
            )
        })
        .await;
        assert!(matches!(
            switched,
            StratumStatus::AutoFallbackStateChanged {
                retry_after_s: 1,
                ..
            }
        ));

        // 2. The V1 backup ladder took over: the backup saw the authorize
        //    and its job reached the dispatcher (bounded — zero stall).
        let authorize_seen = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if backup
                    .authorized_workers()
                    .iter()
                    .any(|w| w == "backup.worker")
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await;
        assert!(authorize_seen.is_ok(), "V1 backup never saw the authorize");

        let job = tokio::time::timeout(Duration::from_secs(5), job_rx.recv())
            .await
            .expect("backup job timeout (dispatcher must not stall)")
            .expect("job channel closed");
        assert_eq!(job.job_id, "datum-d3-backup-job");

        // 3. The stint expires and DATUM is retried (fallback cleared,
        //    second double connect observed by the driver).
        await_status(&mut status_rx, "datum retried", |s| {
            matches!(
                s,
                StratumStatus::AutoFallbackStateChanged { active: false, reason, .. }
                    if reason == "retrying_datum"
            )
        })
        .await;

        task.abort();
        let _ = task.await;
        drop(driver);
    }

    /// Zero-dispatcher-stall property: from the moment the ladder fires
    /// to the first backup job on the dispatcher's channel is bounded
    /// well under any watchdog class — the datum failure path never
    /// blocks the shared channels (the V1 stint takes them over
    /// directly). The failing class here is a handshake-window stall
    /// (`datum_handshake_timeout`), proving pre-connection failures
    /// reach the ladder just like mid-session ones.
    #[tokio::test]
    async fn zero_dispatcher_stall_from_failure_to_backup_job() {
        let backup = MockV1Backup::spawn().await;
        let config = ladder_test_config(&backup.url);

        // Handshake-silent doubles on every reconnect (each attempt fails
        // fast in the handshake window; the client retries after each
        // 1 s stint and the test aborts it long before the queue runs
        // dry — 8 covers a very slow machine). The doubles stay owned by
        // the test for its whole lifetime (the double-actor Drop law).
        let queue = StreamQueue::default();
        let mut silence_doubles = Vec::new();
        for _ in 0..8 {
            let (pool, stream) = MockDatumPool::spawn(MockDatumFixture {
                hostility: MockDatumHostility::SilenceHandshake,
                ..MockDatumFixture::default()
            });
            queue.push(stream);
            silence_doubles.push(pool);
        }
        let connector = queue.connector();

        let (job_tx, mut job_rx, share_tx, share_rx, status_tx, mut status_rx) = trio();
        let (timeouts, no_data) = fast_windows();
        let client = DatumFallbackClient::with_connector(
            config,
            datum_config(),
            connector,
            job_tx,
            share_rx,
            status_tx,
        )
        .with_transport_windows(timeouts, no_data);
        let task = tokio::spawn(async move { client.run().await });
        let _share_guard = share_tx;

        let start = Instant::now();
        await_status(&mut status_rx, "ladder fires", |s| {
            matches!(
                s,
                StratumStatus::AutoFallbackStateChanged { active: true, reason, .. }
                    if reason == "datum_handshake_timeout"
            )
        })
        .await;
        let job = tokio::time::timeout(Duration::from_secs(5), job_rx.recv())
            .await
            .expect("backup job timeout (zero-dispatcher-stall law)")
            .expect("job channel closed");
        let elapsed = start.elapsed();
        assert_eq!(job.job_id, "datum-d3-backup-job");
        // Handshake window 250 ms + the V1 handshake: far under any
        // watchdog class. Generous CI bound: 5 s to fire + deliver.
        assert!(
            elapsed < Duration::from_secs(5),
            "failure→backup-job took {elapsed:?} (zero-stall law)"
        );

        task.abort();
        let _ = task.await;
    }

    /// The share path survives the switch: a share submitted against the
    /// BACKUP job after the datum failure is accepted by the backup —
    /// the dispatcher's submit channel is live through the ladder (the
    /// `v2/client.rs` donation-share pattern shapes the ValidShare).
    #[tokio::test]
    async fn share_roundtrips_through_backup_after_datum_failure() {
        let backup = MockV1Backup::spawn().await;
        let config = ladder_test_config(&backup.url);

        // Silence doubles, owned by the test for its whole lifetime (the
        // double-actor Drop law).
        let queue = StreamQueue::default();
        let mut silence_doubles = Vec::new();
        for _ in 0..8 {
            let (pool, stream) = MockDatumPool::spawn(MockDatumFixture {
                hostility: MockDatumHostility::SilenceHandshake,
                ..MockDatumFixture::default()
            });
            queue.push(stream);
            silence_doubles.push(pool);
        }
        let connector = queue.connector();

        let (job_tx, mut job_rx, share_tx, share_rx, status_tx, mut status_rx) = trio();
        let (timeouts, no_data) = fast_windows();
        let client = DatumFallbackClient::with_connector(
            config,
            datum_config(),
            connector,
            job_tx,
            share_rx,
            status_tx,
        )
        .with_transport_windows(timeouts, no_data);
        let task = tokio::spawn(async move { client.run().await });

        // Ladder fires, backup job arrives.
        await_status(&mut status_rx, "ladder fires", |s| {
            matches!(
                s,
                StratumStatus::AutoFallbackStateChanged { active: true, .. }
            )
        })
        .await;
        let job = tokio::time::timeout(Duration::from_secs(5), job_rx.recv())
            .await
            .expect("backup job")
            .expect("job channel closed");

        // A share against that backup job round-trips (the mock accepts
        // every submit; the V1 client gates it against the real job).
        let share = ValidShare {
            work_generation: job.work_generation,
            pool_target_difficulty: job.pool_difficulty,
            worker_name: "backup.worker".into(),
            job_id: job.job_id.clone(),
            extranonce2: "00000000".into(),
            ntime: format!("{:08x}", job.ntime),
            nonce: "00000001".into(),
            version_bits: None,
            version: job.version,
            achieved_difficulty: None,
        };
        share_tx
            .send(share)
            .await
            .expect("share send through the switch");
        let accepted = await_status(&mut status_rx, "share accepted", |s| {
            matches!(s, StratumStatus::ShareAccepted { .. })
        })
        .await;
        drop(accepted);
        assert!(
            backup.accepted_submits() >= 1,
            "the V1 backup must have received the submit"
        );

        task.abort();
        let _ = task.await;
    }

    /// Config law: the stint window defaults to
    /// `primary_return_stability_secs` when no override is set (and the
    /// override wins when present).
    #[test]
    fn stint_window_defaults_to_primary_return_stability() {
        let config = ladder_test_config("stratum+tcp://backup.example.com:3333");
        let mut datum = datum_config();
        datum.fallback_stint_secs = None;
        let (job_tx, _job_rx, _share_tx, share_rx, status_tx, _status_rx) = trio();
        let client = DatumFallbackClient::new(config.clone(), datum, job_tx, share_rx, status_tx);
        assert_eq!(client.fallback_stint(), Duration::from_secs(900));

        let mut datum = datum_config();
        datum.fallback_stint_secs = Some(7);
        let (job_tx, _job_rx, _share_tx, share_rx, status_tx, _status_rx) = trio();
        let client = DatumFallbackClient::new(config, datum, job_tx, share_rx, status_tx);
        assert_eq!(client.fallback_stint(), Duration::from_secs(7));
    }

    /// THE Z4 §2.4 safety line with the FULL D4 mining loop wired: the
    /// DATUM primary mines (GBT → coinbaser → job on the dispatcher
    /// channel → share → 0x27 → 0x8F), the pool side dies MID-LOOP → the
    /// ladder fires → the ordinary V1 backup serves jobs on the SAME
    /// channels (its share round-trips too) → the stint expires → DATUM
    /// is retried and MINING RESUMES (a fresh DATUM job flows). Zero
    /// dispatcher stall; one shared channel trio throughout.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_d4_mining_loop_falls_back_to_v1_and_resumes_after_the_stint() {
        use super::super::mining::test_support::{
            double_fixture, find_nonce, sim_mining_config, sim_source, valid_share_for,
        };

        let backup = MockV1Backup::spawn().await;
        let config = ladder_test_config(&backup.url);

        // Double 1: healthy mining, killed MID-LOOP by the test; double
        // 2: healthy (the post-stint retry). Both owned by the test for
        // their whole lifetimes (the double-actor Drop law).
        let (mut first_pool, first_stream) = MockDatumPool::spawn(double_fixture());
        let (mut second_pool, second_stream) = MockDatumPool::spawn(double_fixture());
        let queue = StreamQueue::default();
        queue.push(first_stream);
        queue.push(second_stream);
        let connector = queue.connector();

        let (job_tx, mut job_rx, share_tx, share_rx, status_tx, mut status_rx) = trio();
        let (timeouts, no_data) = fast_windows();
        let client = DatumFallbackClient::with_connector(
            config,
            datum_config(),
            connector,
            job_tx,
            share_rx,
            status_tx,
        )
        .with_transport_windows(timeouts, no_data)
        .with_template_source(sim_source(), sim_mining_config());
        let task = tokio::spawn(async move { client.run().await });

        // 1. DATUM mining is live: a dt-job reaches the dispatcher.
        let datum_job = tokio::time::timeout(Duration::from_secs(5), job_rx.recv())
            .await
            .expect("first DATUM job (no dispatcher stall)")
            .expect("job channel open");
        assert!(datum_job.job_id.starts_with("dt"), "{}", datum_job.job_id);

        // 2. A share on that job round-trips to acceptance through the
        //    double's 0x8F.
        let (nonce, _) = find_nonce(&datum_job, &[0u8; 4], &datum_job.share_target);
        share_tx
            .send(valid_share_for(&datum_job, nonce))
            .await
            .expect("datum share send");
        await_status(&mut status_rx, "datum share accepted", |s| {
            matches!(
                s,
                StratumStatus::ShareAccepted { job_id, .. } if job_id == &datum_job.job_id
            )
        })
        .await;
        // The pool saw the 0x27 (drain its transcript to the share).
        for expected in [
            MockDatumEvent::HelloReceived {
                user_agent: DATUM_CLIENT_USER_AGENT.to_string(),
            },
            MockDatumEvent::HandshakeCompleted,
            MockDatumEvent::ConfigurationSent,
        ] {
            assert_eq!(first_pool.next_event().await, expected);
        }
        assert!(matches!(
            first_pool.next_event().await,
            MockDatumEvent::CoinbaserRequested { .. }
        ));
        assert!(matches!(
            first_pool.next_event().await,
            MockDatumEvent::ShareReceived(_)
        ));

        // 3. Kill the DATUM side MID-LOOP: the ladder fires with the
        //    typed connection-closed label.
        first_pool.control_send(MockDatumControl::Close).await;
        await_status(&mut status_rx, "ladder fires", |s| {
            matches!(
                s,
                StratumStatus::AutoFallbackStateChanged { active: true, reason, .. }
                    if reason == "datum_connection_closed"
            )
        })
        .await;

        // 4. The V1 backup serves jobs on the SAME channel trio —
        //    mining never stopped.
        let backup_job = tokio::time::timeout(Duration::from_secs(5), job_rx.recv())
            .await
            .expect("backup job after the ladder (zero dispatcher stall)")
            .expect("job channel open");
        assert_eq!(backup_job.job_id, "datum-d3-backup-job");

        // 5. A share against the BACKUP job round-trips through the
        //    ordinary V1 client to the backup pool.
        let share = ValidShare {
            work_generation: backup_job.work_generation,
            pool_target_difficulty: backup_job.pool_difficulty,
            worker_name: "backup.worker".into(),
            job_id: backup_job.job_id.clone(),
            extranonce2: "00000000".into(),
            ntime: format!("{:08x}", backup_job.ntime),
            nonce: "00000001".into(),
            version_bits: None,
            version: backup_job.version,
            achieved_difficulty: None,
        };
        share_tx.send(share).await.expect("backup share send");
        await_status(&mut status_rx, "backup share accepted", |s| {
            matches!(s, StratumStatus::ShareAccepted { .. })
        })
        .await;
        assert!(
            backup.accepted_submits() >= 1,
            "the V1 backup received the submit"
        );

        // 6. The stint expires (1 s) → DATUM retried → mining RESUMES: a
        //    fresh DATUM job flows on the same channel.
        await_status(&mut status_rx, "datum retried", |s| {
            matches!(
                s,
                StratumStatus::AutoFallbackStateChanged { active: false, reason, .. }
                    if reason == "retrying_datum"
            )
        })
        .await;
        let resumed = tokio::time::timeout(Duration::from_secs(8), job_rx.recv())
            .await
            .expect("DATUM mining resumes after the stint")
            .expect("job channel open");
        assert!(resumed.job_id.starts_with("dt"), "{}", resumed.job_id);
        // The retry double completed its handshake (the second actor's
        // transcript drains).
        assert_eq!(
            second_pool.next_event().await,
            MockDatumEvent::HelloReceived {
                user_agent: DATUM_CLIENT_USER_AGENT.to_string()
            }
        );

        task.abort();
        let _ = task.await;
        drop(share_tx);
    }

    #[test]
    fn template_and_payout_failures_fall_back_to_v1_backups() {
        for reason in [
            DatumTemplateFallbackReason::TemplateFetchFailed,
            DatumTemplateFallbackReason::CoinbaseOwnershipMismatch,
            DatumTemplateFallbackReason::CoinbaserTimeout,
            DatumTemplateFallbackReason::UnattributedShareLimit,
        ] {
            let decision = template_failure_to_v1_ladder(reason);
            assert_eq!(decision.action, LadderAction::SwitchToV1Backups);
            assert_eq!(decision.label, reason.label());
        }
    }
}

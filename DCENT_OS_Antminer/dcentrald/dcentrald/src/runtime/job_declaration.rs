//! Stratum V2 Job Declaration helpers shared by every mining mode.
//!
//! W2.1 follow-up extraction (2026-05-07): the SV2 Job Declaration glue used
//! to live inline at the top of `daemon.rs`. Both the S9 / am2-passthrough
//! `Daemon` path and the BM1362 / BM1368 `SerialMiner` path call these
//! helpers, so they belong in `runtime::*` rather than the daemon-specific
//! orchestration file.
//!
//! Pure, no hardware. The supervisor task comes in two modes (H6 gated swap,
//! 2026-10-08, per the F8 wiring checklist adopted by phase-c objective 7):
//!
//! * **Disabled / not-configured (the default):** the probe heartbeat —
//!   `probe_once` early-returns `disabled` / `missing_endpoints` WITHOUT
//!   dialing any TCP, broadcast on a 5-300 s clamped interval. This
//!   default-off inertness is wire-pinned by
//!   `supervisor_disabled_default_dials_no_tcp`.
//! * **Enabled + fully configured (the existing `[job_declaration]` opt-in
//!   flag — no new config key):** the F5 persistent session
//!   (`JdClient::run_persistent_session`) — long-lived Noise connections to
//!   the Template Provider + Job Declarator with event-driven templates and
//!   its own V1-identical jittered reconnect backoff, replacing the
//!   probe-poll dial cadence. Shutdown uses the join-and-cancel contract:
//!   the session future is dropped at its current await point (both Noise
//!   connections close with it; the session spawns nothing detached),
//!   pinned by `supervisor_persistent_session_swaps_in_and_stops_on_shutdown`.
//!
//! It never touches `/dev/i2c-0`, `/dev/uio*`, or `/dev/ttyS*`.

use std::time::Duration;

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::config::JobDeclarationConfig;

/// Map a `[job_declaration]` TOML block onto the SV2 client's `JdConfig`.
///
/// The `mode` string is forgiving (case-insensitive, accepts `full`,
/// `full_template`, `declare-tx-data`, etc.) so existing operator config
/// files don't need verbatim-canonical mode strings.
pub(crate) fn job_declaration_config_to_sv2(
    config: &JobDeclarationConfig,
) -> dcentrald_stratum::v2::jd::JdConfig {
    let mode = match config
        .mode
        .trim()
        .to_ascii_lowercase()
        .replace('-', "_")
        .as_str()
    {
        "full" | "full_template" | "declare_tx_data" => {
            dcentrald_stratum::v2::jd::JdMode::FullTemplate
        }
        _ => dcentrald_stratum::v2::jd::JdMode::CoinbaseOnly,
    };
    dcentrald_stratum::v2::jd::JdConfig {
        enabled: config.enabled,
        mode,
        bitcoind_rpc_url: config.bitcoind_rpc_url.clone(),
        bitcoind_rpc_user: config.bitcoind_rpc_user.clone(),
        bitcoind_rpc_password: config.bitcoind_rpc_password.clone(),
        bitcoind_rpc_cookie: config.bitcoind_rpc_cookie.clone(),
        template_provider_url: config.template_provider_url.clone(),
        job_declarator_url: config.job_declarator_url.clone(),
        coinbase_output_address: config.coinbase_output_address.clone(),
        template_refresh_interval_s: config.template_refresh_interval_s,
        fallback_to_pool_templates: config.fallback_to_pool_templates,
        declare_tx_data: config.declare_tx_data
            || matches!(mode, dcentrald_stratum::v2::jd::JdMode::FullTemplate),
        coinbase_output_max_additional_size: config.coinbase_output_max_additional_size,
        coinbase_output_max_additional_sigops: config.coinbase_output_max_additional_sigops,
    }
}

/// Snapshot the initial Job Declaration status BEFORE the supervisor task
/// is spawned, so the API can serve a non-empty `/api/jd/status` from the
/// first request onwards.
pub(crate) fn initial_job_declaration_status(
    config: &JobDeclarationConfig,
) -> dcentrald_stratum::v2::jd::JdStatus {
    dcentrald_stratum::v2::jd::JdClient::new(job_declaration_config_to_sv2(config)).status()
}

/// Spawn the SV2 Job Declaration supervisor task (H6 gated swap, 2026-10-08).
///
/// Two modes, gated by the EXISTING `[job_declaration]` opt-in flag (no new
/// config key — denylist sweep: nothing to add):
///
/// * **`!enabled` or either endpoint URL empty** (the default): the probe
///   heartbeat. `probe_once` early-returns `disabled` / `missing_endpoints`
///   WITHOUT dialing TCP (F8 wiring step 1 — the pre-gate is `probe_once`
///   itself, preserved verbatim), broadcast every
///   `template_refresh_interval_s` clamped to 5-300 s.
/// * **`enabled` + both endpoints set:** the F5 persistent session
///   (`run_persistent_session`) — F8 wiring step 2. Long-lived Noise TP+JDS
///   connections, event-driven templates, its own V1-identical jittered
///   reconnect backoff (1 s → 60 s ±25 %). The startup
///   `initial_job_declaration_status` snapshot stays the watch channel's
///   seed (F8 wiring step 3 — taken by the caller before spawning).
///
/// **jd-blockfound lane (2026-10-13):** `solution_rx` attaches the
/// `PushSolution` ingress to the persistent session
/// (`JdClient::with_solution_rx`). The mining path creates ONE mpsc channel,
/// hands the receiver here and the sender to the stratum router: a custom-job
/// share that provably meets the network target is converted by the
/// daemon-side block-found producer (`dcentrald_stratum::v2::jd_block_found`)
/// into a `PushSolution` (JDP 0x60) and forwarded to the Job Declarator on
/// the live session. `None` (idle-first boot, tests) keeps the session on the
/// token+declare path only — no behavior change.
///
/// Shutdown is the join-and-cancel contract: `tokio::select!` races
/// `shutdown.cancelled()` against the session future, and cancelling DROPS
/// the session at its current await point — both Noise connections close
/// with it (`run_jd_connection_pair` owns TP/JDS as task-local state and
/// spawns nothing detached; a session's tokens die with the session by G9
/// design, so the next daemon start re-handshakes from a clean ring).
/// Returns the spawned task's `JoinHandle` (callers may ignore it; the test
/// suite joins it to pin the join-and-cancel shutdown contract).
pub(crate) fn spawn_job_declaration_supervisor(
    config: JobDeclarationConfig,
    status_tx: watch::Sender<dcentrald_stratum::v2::jd::JdStatus>,
    mut solution_rx: Option<tokio::sync::mpsc::Receiver<dcentrald_stratum::v2::jd::PushSolution>>,
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    let interval_s = config.template_refresh_interval_s.clamp(5, 300);
    let sv2_config = job_declaration_config_to_sv2(&config);
    // F8 wiring step 2 gate: the persistent session only ever runs for an
    // ENABLED + fully-CONFIGURED deployment. Everything else stays on the
    // TCP-free probe heartbeat. Mirrors `JdStatus.configured` (both endpoint
    // URLs non-empty) + `JdConfig.enabled` on the stratum side.
    let session_ready = sv2_config.enabled
        && !sv2_config.template_provider_url.trim().is_empty()
        && !sv2_config.job_declarator_url.trim().is_empty();
    let client = dcentrald_stratum::v2::jd::JdClient::new(sv2_config.clone());
    tokio::spawn(async move {
        loop {
            if !session_ready {
                let status = client.probe_once().await;
                let enabled = status.enabled;
                let runtime_state = status.runtime_state.clone();
                let connected = status.connected;
                let _ = status_tx.send(status);
                if enabled {
                    tracing::debug!(
                        connected,
                        runtime_state = %runtime_state,
                        "SV2 Job Declaration supervisor probe completed"
                    );
                }

                tokio::select! {
                    _ = shutdown.cancelled() => {
                        tracing::info!("SV2 Job Declaration supervisor stopping");
                        break;
                    }
                    _ = tokio::time::sleep(Duration::from_secs(interval_s as u64)) => {}
                }
                continue;
            }

            tracing::info!(
                "SV2 Job Declaration supervisor entering persistent-session mode \
                 (H6 gated swap: long-lived TP+JDS Noise sessions)"
            );
            // jd-blockfound: attach the PushSolution ingress to this session
            // incarnation BEFORE the select consumes the client. The channel
            // survives sessions — `run_persistent_session` re-arms the same
            // receiver across its own reconnects; only the wire dies with a
            // session. `take()` means an unexpected session return (the
            // "never returns on its own" contract) cannot double-attach.
            let mut session_client = dcentrald_stratum::v2::jd::JdClient::new(sv2_config.clone());
            if let Some(rx) = solution_rx.take() {
                session_client = session_client.with_solution_rx(rx);
            }
            tokio::select! {
                _ = shutdown.cancelled() => {
                    tracing::info!("SV2 Job Declaration supervisor stopping");
                    break;
                }
                // Join-and-cancel (F8 wiring step 2): the session future owns
                // its own jittered reconnect loop and never returns on its
                // own; if it ever does, fall through to the probe cadence so
                // the supervisor re-arms instead of hot-spinning.
                _ = session_client.run_persistent_session(status_tx.clone()) => {}
            }
            tracing::warn!(
                "SV2 Job Declaration persistent session returned — re-arming \
                 after the probe interval (unexpected; the session owns its \
                 own reconnect loop)"
            );
            tokio::select! {
                _ = shutdown.cancelled() => {
                    tracing::info!("SV2 Job Declaration supervisor stopping");
                    break;
                }
                _ = tokio::time::sleep(Duration::from_secs(interval_s as u64)) => {}
            }
        }
    })
}

#[cfg(test)]
mod tests {
    //! H6 gated-swap pins (C8-F16): default-off inertness on the WIRE (the
    //! disabled / not-configured supervisor dials NO TCP) + the persistent
    //! session actually swapping in for enabled+configured deployments and
    //! stopping promptly on shutdown (join-and-cancel contract). All
    //! loopback-only; no hardware, no live endpoints.

    use super::*;
    use std::net::TcpListener as StdTcpListener;
    use std::time::Duration;

    fn loopback_config(enabled: bool, tp_url: String, jd_url: String) -> JobDeclarationConfig {
        JobDeclarationConfig {
            enabled,
            template_provider_url: tp_url,
            job_declarator_url: jd_url,
            ..JobDeclarationConfig::default()
        }
    }

    /// The disabled default must stay OFF the wire even when both endpoint
    /// URLs point at a live socket (C8-F16: "default config dials NO TCP —
    /// probe_once early-return preserved").
    #[tokio::test]
    async fn supervisor_disabled_default_dials_no_tcp() {
        let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind loopback");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("local addr");
        let url = format!("sv2+tcp://{addr}");
        let config = loopback_config(false, url.clone(), url);

        let (status_tx, mut status_rx) = watch::channel(initial_job_declaration_status(&config));
        let shutdown = CancellationToken::new();
        spawn_job_declaration_supervisor(config, status_tx, None, shutdown.clone());

        // First heartbeat fires immediately (before the interval sleep).
        tokio::time::timeout(Duration::from_secs(10), status_rx.changed())
            .await
            .expect("first heartbeat status")
            .expect("watch channel alive");
        let status = status_rx.borrow_and_update().clone();
        assert_eq!(status.runtime_state, "disabled");
        assert!(!status.enabled);
        assert!(!status.connected);

        // Wire-level inertness pin: give the supervisor a moment, then prove
        // nothing arrived on the socket it was pointed at.
        tokio::time::sleep(Duration::from_millis(300)).await;
        match listener.accept() {
            Ok((_, _)) => panic!(
                "disabled JD supervisor dialed TCP — C8-F16 default-off \
                 inertness violation"
            ),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(error) => panic!("unexpected accept error: {error}"),
        }
        shutdown.cancel();
    }

    /// `enabled = true` with a missing Job Declarator endpoint must stay OFF
    /// the wire too: the pre-gate refuses before any TCP (the Template
    /// Provider URL points at a live socket that must never be dialed).
    #[tokio::test]
    async fn supervisor_missing_endpoints_dials_no_tcp() {
        let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind loopback");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("local addr");
        let config = loopback_config(true, format!("sv2+tcp://{addr}"), String::new());

        let (status_tx, mut status_rx) = watch::channel(initial_job_declaration_status(&config));
        let shutdown = CancellationToken::new();
        spawn_job_declaration_supervisor(config, status_tx, None, shutdown.clone());

        tokio::time::timeout(Duration::from_secs(10), status_rx.changed())
            .await
            .expect("first heartbeat status")
            .expect("watch channel alive");
        let status = status_rx.borrow_and_update().clone();
        assert_eq!(status.runtime_state, "missing_endpoints");
        assert!(status.enabled);
        assert!(!status.connected);
        assert!(status.last_error.is_some());

        tokio::time::sleep(Duration::from_millis(300)).await;
        match listener.accept() {
            Ok((_, _)) => panic!(
                "not-configured JD supervisor dialed TCP — C8-F16 inertness \
                 violation"
            ),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(error) => panic!("unexpected accept error: {error}"),
        }
        shutdown.cancel();
    }

    /// The swap itself: for an enabled + fully-configured deployment the
    /// supervisor must drive the PERSISTENT session (its unique
    /// `persistent_session_reconnecting` status is unreachable from the
    /// probe path), and shutdown must stop the task promptly via the
    /// join-and-cancel contract.
    #[tokio::test]
    async fn supervisor_persistent_session_swaps_in_and_stops_on_shutdown() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let url = format!("sv2+tcp://{addr}");
        let config = loopback_config(true, url.clone(), url);

        // Accept and immediately drop every connection: the Noise/Setup
        // exchange fails fast with EOF, so the session errors into its
        // reconnect backoff instead of hanging.
        let dropper = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                drop(stream);
            }
        });

        let (status_tx, mut status_rx) = watch::channel(initial_job_declaration_status(&config));
        let shutdown = CancellationToken::new();
        let supervisor =
            spawn_job_declaration_supervisor(config, status_tx, None, shutdown.clone());

        // The first status from the session path is the post-failure
        // reconnect snapshot (the probe path can never produce this
        // runtime_state — that is the swap pin).
        tokio::time::timeout(Duration::from_secs(10), status_rx.changed())
            .await
            .expect("first persistent-session status")
            .expect("watch channel alive");
        let status = status_rx.borrow_and_update().clone();
        assert_eq!(
            status.runtime_state, "persistent_session_reconnecting",
            "expected the persistent-session path, not the probe heartbeat"
        );
        assert!(!status.connected);
        assert!(status.last_error.is_some());

        // Join-and-cancel: cancelling the token must end the supervisor
        // task promptly (the session future is dropped at its await point;
        // the reconnect backoff sleep is an await, so exit is immediate).
        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(10), supervisor)
            .await
            .expect("supervisor task exited after shutdown")
            .expect("supervisor task was not aborted");
        dropper.abort();
        let _ = dropper.await;
    }
}

//! DATUM transport — TCP connector + session pump (Z4 lane D3).
//!
//! Lane D2 delivered [`super::client::DatumSession`] generic over any
//! `AsyncRead + AsyncWrite` byte pipe but wired nothing. This module is
//! the wrapper that drives it over a REAL socket in production: a
//! tokio TCP dial (with the daemon's shared pool-socket option set —
//! `TCP_NODELAY` + the FIX-H keepalive stack,
//! [`crate::v1::connection::configure_pool_stream`]), the handshake,
//! then a bounded-liveness session pump that ends only in a typed
//! [`DatumFailure`].
//!
//! # The connector seam (no live network in tests)
//!
//! [`DatumConnector`] is the single place a stream enters the transport:
//! production is [`DatumConnector::tcp`] (a dial to the configured
//! endpoint); tests inject [`DatumConnector::in_memory`], whose factory
//! hands back one end of a duplex pipe driven by the D2 in-process
//! double ([`super::double::MockDatumPool`]). The pinned live reference
//! ([`super::config::OCEAN_DATUM_BETA_ENDPOINT`]) is NEVER dialed by any
//! test in this crate — the D2-double and loopback-listener disciplines
//! are the only test transports (the mock-pool law,
//! [`crate::v2::test_server`]).
//!
//! # Session pump scope (honest boundary)
//!
//! The D3 template engine (GBT poller, coinbase assembly, `0x27`
//! submits) is NOT in this lane — lane D4 delivered it as
//! [`super::mining`], which replaces this pump whenever the ladder is
//! handed a template source. This pump therefore remains the
//! no-template-source posture: it keeps the handshake-established
//! session observable and bounded (the no-data window fails a silent
//! pool into the ladder — upstream has no ping, Z4 §1.4), answers pool
//! `0x50` job-validation requests honestly with the typed `NoJob`
//! error outcome (no template store here; never fabricate transaction
//! lists), and drains dispatcher shares that arrive during datum
//! uptime WITH A DROP + WARN — shares against V1-backup jobs cannot be
//! submitted to a DATUM pool, and the v1 client's own
//! disconnected-drop law is the precedent (the dispatcher is flushed on
//! every pool switch, so this is the rare tail, not the steady state).
//! With a template source wired, the D4 mining loop owns the `0x27`
//! submit.
//!
//! [`crate::types::DATUM_PROTOCOL_SUPPORTED`] is `true` since the lane-
//! D4 atomic flip (`cc926d0f4`); nothing here routes `datum*` protocol
//! strings — the explicitly handed-in `[datum]` config remains the only
//! DATUM path.

use std::time::Duration;

use crypto_box::aead::OsRng;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use super::client::{
    DatumFailure, DatumKeyMaterial, DatumPoolIdentity, DatumSession, DatumSessionState,
    DatumTimeouts, DATUM_CLIENT_USER_AGENT,
};
use super::messages::{
    JobValidationMessage, MiningCommand, RequestedTxnsOutcome, RequestedTxnsReply,
    ShortTxnListOutcome, ShortTxnListReply, ValidationError, WholeBlockOutcome, WholeBlockReply,
};
use crate::types::{StratumState, StratumStatus, ValidShare};
use crate::v1::connection::configure_pool_stream;

/// Connect-timeout default — the reference client's 30 s connect window
/// (datum_protocol.c:375; Z4 §1.2 "connect timeout 30 s").
pub const DATUM_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// No-data window default. Upstream has NO ping (a TODO stub,
/// datum_protocol.c:404-407) and relies on no-data timeouts for
/// staleness, but its exact window is unpublished; this lane pins a
/// generous desk-proven bound in the repo's FIX-H read-backstop class
/// (120 s, `v1/connection.rs`'s `READ_LINE_TIMEOUT`) so a
/// healthy-but-quiet session is never falsely failed while a dead peer
/// still lands on the V1 ladder in bounded time. The upstream window is
/// re-verified at the D5 live ceremony.
pub const DATUM_NO_DATA_WINDOW: Duration = Duration::from_secs(120);

/// The configured DATUM pool endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatumEndpoint {
    /// Hostname or IP (never dialed by tests; see the module docs).
    pub host: String,
    /// TCP port.
    pub port: u16,
}

impl DatumEndpoint {
    /// Build an endpoint (const-friendly: the pinned OCEAN anchor in
    /// [`super::config`] is a const).
    #[must_use]
    pub const fn new(host: String, port: u16) -> Self {
        Self { host, port }
    }

    /// `host:port` (log-friendly).
    #[must_use]
    pub fn display(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

impl std::fmt::Display for DatumEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.display())
    }
}

/// Everything one DATUM connection attempt needs.
#[derive(Debug, Clone)]
pub struct DatumTransportParams {
    /// The pool endpoint (from [`super::config::DatumConfig`]).
    pub endpoint: DatumEndpoint,
    /// The pinned pool identity — the trust anchor.
    pub pool_identity: DatumPoolIdentity,
    /// Handshake/session windows (D2).
    pub timeouts: DatumTimeouts,
    /// Connect timeout (default [`DATUM_CONNECT_TIMEOUT`]).
    pub connect_timeout: Duration,
    /// Liveness window for the session pump (default
    /// [`DATUM_NO_DATA_WINDOW`]).
    pub no_data_window: Duration,
    /// Client user agent.
    pub user_agent: String,
}

impl DatumTransportParams {
    /// Production defaults for endpoint + identity.
    #[must_use]
    pub fn new(endpoint: DatumEndpoint, pool_identity: DatumPoolIdentity) -> Self {
        Self {
            endpoint,
            pool_identity,
            timeouts: DatumTimeouts::default(),
            connect_timeout: DATUM_CONNECT_TIMEOUT,
            no_data_window: DATUM_NO_DATA_WINDOW,
            user_agent: DATUM_CLIENT_USER_AGENT.to_string(),
        }
    }
}

/// The byte pipe a DATUM session runs over: production TCP, or an
/// in-memory duplex pipe driven by the D2 double (tests only).
#[derive(Debug)]
pub enum DatumStream {
    /// A real tokio TCP socket (production).
    Tcp(TcpStream),
    /// One end of `tokio::io::duplex` — the D2 double owns the other
    /// end. Tests/sim only, never production.
    InMemory(tokio::io::DuplexStream),
}

impl AsyncRead for DatumStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            DatumStream::Tcp(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
            DatumStream::InMemory(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for DatumStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match &mut *self {
            DatumStream::Tcp(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
            DatumStream::InMemory(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            DatumStream::Tcp(stream) => std::pin::Pin::new(stream).poll_flush(cx),
            DatumStream::InMemory(stream) => std::pin::Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            DatumStream::Tcp(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
            DatumStream::InMemory(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
        }
    }
}

/// The stream factory: how one connection attempt's pipe is obtained.
///
/// Production constructs [`DatumConnector::tcp`]; tests construct
/// [`DatumConnector::in_memory`] around a spawn-per-call double factory
/// (each reconnect reaches a FRESH double — reconnect semantics are
/// testable without any network).
pub enum DatumConnector {
    /// Dial the configured endpoint over TCP (production).
    Tcp {
        /// Target endpoint.
        endpoint: DatumEndpoint,
        /// Per-attempt connect timeout.
        connect_timeout: Duration,
    },
    /// Invoke a caller factory (tests: one fresh D2 double per call).
    Factory {
        /// Produces the next byte pipe.
        connect: Box<dyn FnMut() -> DatumStream + Send>,
    },
}

impl DatumConnector {
    /// The production connector: TCP dials with the shared pool-socket
    /// option set and a bounded connect window.
    #[must_use]
    pub fn tcp(endpoint: DatumEndpoint, connect_timeout: Duration) -> Self {
        Self::Tcp {
            endpoint,
            connect_timeout,
        }
    }

    /// The test connector: each call yields the factory's pipe (the D2
    /// double's duplex end). NEVER a live network.
    #[must_use]
    pub fn in_memory(connect: impl FnMut() -> DatumStream + Send + 'static) -> Self {
        Self::Factory {
            connect: Box::new(connect),
        }
    }

    /// Obtain the next connection's stream. TCP refusals/timeouts are
    /// classified as [`DatumFailure::Transport`] so the ladder treats
    /// them like every other DATUM failure class.
    pub async fn connect(&mut self) -> Result<DatumStream, DatumFailure> {
        match self {
            Self::Tcp {
                endpoint,
                connect_timeout,
            } => {
                let future = TcpStream::connect((endpoint.host.as_str(), endpoint.port));
                let stream = tokio::time::timeout(*connect_timeout, future)
                    .await
                    .map_err(|_| {
                        DatumFailure::Transport(format!(
                            "connect to {} timed out after {:?}",
                            endpoint.display(),
                            connect_timeout
                        ))
                    })?
                    .map_err(|e| {
                        DatumFailure::Transport(format!("connect to {}: {e}", endpoint.display()))
                    })?;
                configure_pool_stream(&stream);
                Ok(DatumStream::Tcp(stream))
            }
            Self::Factory { connect } => Ok(connect()),
        }
    }
}

impl core::fmt::Debug for DatumConnector {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Tcp {
                endpoint,
                connect_timeout,
            } => f
                .debug_struct("DatumConnector::Tcp")
                .field("endpoint", endpoint)
                .field("connect_timeout", connect_timeout)
                .finish(),
            Self::Factory { .. } => f
                .debug_struct("DatumConnector::Factory")
                .finish_non_exhaustive(),
        }
    }
}

/// What one session attempt reached before failing (ladder telemetry).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatumSessionReport {
    /// Furthest session state observed (handshake phases included).
    pub state_reached: DatumSessionState,
    /// The connection-fatal failure that ended the attempt — the ladder
    /// reason. A DATUM session never ends cleanly in v0.5.1beta: the
    /// pool or the miner always tears it down.
    pub failure: DatumFailure,
}

/// Dial + handshake + observability — the shared session-establishment
/// path for the D3 no-template pump ([`run_datum_session`]) and the D4
/// mining loop ([`super::mining::run_datum_mining_session`]).
///
/// `Err` carries the pre-session report (dial/handshake failures at the
/// honest state-reached mark); `Ok` returns the live session in the
/// `Configured` state plus the verified 0x99 configuration.
pub(crate) async fn connect_and_handshake(
    params: &DatumTransportParams,
    connector: &mut DatumConnector,
    status_tx: &mpsc::Sender<StratumStatus>,
) -> Result<
    (
        DatumSession<super::transport::DatumStream>,
        super::messages::ClientConfiguration,
    ),
    DatumSessionReport,
> {
    // --- dial ------------------------------------------------------------
    let _ = status_tx
        .send(StratumStatus::StateChanged(StratumState::Connecting))
        .await;
    let stream = match connector.connect().await {
        Ok(stream) => stream,
        Err(failure) => {
            return Err(DatumSessionReport {
                state_reached: DatumSessionState::Disconnected,
                failure,
            });
        }
    };
    info!(
        endpoint = %params.endpoint,
        "DATUM transport connected; starting handshake"
    );

    // --- handshake (hello → cmd-2 → 0x99) ---------------------------------
    // Fresh per-connection keys: the C generates per-session keypairs on
    // every connect (datum_protocol.c:1081-1095 shape).
    let keys = DatumKeyMaterial::generate(&mut OsRng);
    let mut rng = OsRng;
    let (session, configuration) = match DatumSession::handshake(
        stream,
        keys,
        &params.pool_identity,
        &params.user_agent,
        &mut rng,
        params.timeouts,
    )
    .await
    {
        Ok(established) => established,
        Err(failure) => {
            let _ = status_tx
                .send(StratumStatus::StateChanged(StratumState::Disconnected))
                .await;
            return Err(DatumSessionReport {
                state_reached: DatumSessionState::HelloSent,
                failure,
            });
        }
    };
    if let Some(motd) = session.motd() {
        if !motd.is_empty() {
            let _ = status_tx
                .send(StratumStatus::PoolMessage(motd.to_string()))
                .await;
        }
    }
    debug!(
        prime_id = format!("{:#x}", configuration.prime_id),
        min_vardiff = configuration.min_vardiff,
        "DATUM session configured (pool 0x99 verified)"
    );
    let _ = status_tx
        .send(StratumStatus::StateChanged(StratumState::Authorized))
        .await;
    Ok((session, configuration))
}

/// Run ONE full DATUM connection attempt: dial (via `connector`),
/// handshake, then pump the session until a connection-fatal
/// [`DatumFailure`].
///
/// Shares arriving on `share_rx` during datum uptime are dropped with a
/// warning (the no-template-engine boundary; see the module docs) — the
/// channel never fills, so the dispatcher never stalls behind a DATUM
/// session. A closed `share_rx` (dispatcher shutdown) ends the attempt;
/// the caller observes the closed pipeline and stops with it.
///
/// `status_tx` carries the observable transitions (`Connecting` on dial,
/// `Authorized` once the 0x99 configuration is verified — the honest
/// "handshake complete" state; DATUM jobs need the template engine, so
/// `Mining` is NOT claimed).
pub async fn run_datum_session(
    params: &DatumTransportParams,
    connector: &mut DatumConnector,
    share_rx: &mut mpsc::Receiver<ValidShare>,
    status_tx: &mpsc::Sender<StratumStatus>,
) -> DatumSessionReport {
    let (mut session, _configuration) =
        match connect_and_handshake(params, connector, status_tx).await {
            Ok(established) => established,
            Err(report) => return report,
        };
    let mut state_reached = DatumSessionState::Configured;

    // --- session pump ------------------------------------------------------
    let failure = pump_session(&mut session, params, share_rx, status_tx).await;
    match session.state() {
        // Keep the pre-failure high-water mark; `Failed` is not a reach.
        DatumSessionState::Failed => {}
        reached => state_reached = reached,
    }
    let _ = status_tx
        .send(StratumStatus::StateChanged(StratumState::Disconnected))
        .await;
    DatumSessionReport {
        state_reached,
        failure,
    }
}

/// The steady-state pump: bounded-liveness receive loop + honest 0x50
/// error replies + share drain. Returns the failure that ended it.
async fn pump_session(
    session: &mut DatumSession<DatumStream>,
    params: &DatumTransportParams,
    share_rx: &mut mpsc::Receiver<ValidShare>,
    status_tx: &mpsc::Sender<StratumStatus>,
) -> DatumFailure {
    let mut blocknotifies = 0u64;
    loop {
        // Resolve first, process after: the receive future (and its borrow
        // of the session) is scoped to the block below, so 0x50 replies
        // can re-borrow the session once the command is in hand.
        let command = {
            let recv = session.recv_command();
            tokio::pin!(recv);
            tokio::select! {
                biased;
                maybe_share = share_rx.recv() => {
                    match maybe_share {
                        Some(share) => {
                            // No template engine in this lane: a share against a
                            // V1-backup job cannot become a DATUM 0x27. Drop with
                            // a warning (the v1 disconnected-drop law) so the
                            // bounded channel never fills and the dispatcher
                            // never stalls behind the DATUM session.
                            warn!(
                                job_id = %share.job_id,
                                nonce = %share.nonce,
                                "Dropping share during DATUM uptime (no template engine in this lane; the dispatcher flushes on pool switch)"
                            );
                            continue;
                        }
                        None => {
                            debug!("share_rx closed (dispatcher shutdown); ending DATUM session");
                            return DatumFailure::ConnectionClosed;
                        }
                    }
                }
                resolved = &mut recv => resolved,
                _ = tokio::time::sleep(params.no_data_window) => {
                    // The no-data law: a peer silent past the window is failed
                    // into the ladder (Z4 §1.4; upstream has no ping).
                    return DatumFailure::NoDataTimeout;
                }
            }
        };
        let command = match command {
            Ok(command) => command,
            Err(failure) => return failure,
        };
        match command {
            super::messages::DatumCommand::Mining(mining) => match mining {
                MiningCommand::JobValidation(request) => {
                    // Honest fail-closed reply: we hold no template store
                    // (the template lane is D4), so the typed NoJob error
                    // outcome is the truthful answer — never a fabricated
                    // transaction list.
                    if let Err(failure) = answer_job_validation(session, request).await {
                        return failure;
                    }
                }
                MiningCommand::BlockNotify => {
                    blocknotifies += 1;
                    debug!(
                        blocknotifies,
                        "DATUM 0xF9 blocknotify (template refresh signal; template engine is D4)"
                    );
                }
                MiningCommand::ShareResponse(verdict) => {
                    // Unsolicited here (no local 0x27 submits exist in this
                    // lane); surface the verdict for observability.
                    debug!(
                        verdict = ?verdict.verdict,
                        nonce = verdict.nonce,
                        job = verdict.job_id,
                        "DATUM 0x8F verdict observed"
                    );
                    let _ = status_tx
                        .send(StratumStatus::PoolMessage(format!(
                            "datum share verdict: {:?} nonce={} job={}",
                            verdict.verdict, verdict.nonce, verdict.job_id
                        )))
                        .await;
                }
                other => {
                    debug!(
                        command = mining_command_name(&other),
                        "DATUM inbound mining command tolerated (no consumer in this lane)"
                    );
                }
            },
            super::messages::DatumCommand::Ping => {
                // Upstream's dedicated ping response is a TODO stub
                // (datum_protocol.c:404-407); the C ignores inbound pings
                // post-handshake. So does the pump.
            }
            super::messages::DatumCommand::ServerInfo(text) => {
                let _ = status_tx.send(StratumStatus::PoolMessage(text)).await;
            }
            super::messages::DatumCommand::Unknown { proto_cmd, .. } => {
                debug!(
                    proto_cmd,
                    "DATUM unknown command tolerated (the C warns and ignores)"
                );
            }
            other => {
                debug!(
                    command = ?other,
                    "DATUM command tolerated (no consumer in this lane)"
                );
            }
        }
    }
}

/// Wire name of an inbound mining command (pump logs).
fn mining_command_name(command: &MiningCommand) -> &'static str {
    match command {
        MiningCommand::Configure(_) => "0x99",
        MiningCommand::CoinbaserRequest(_) => "0x10",
        MiningCommand::CoinbaserResponse(_) => "0x11",
        MiningCommand::JobValidation(_) => "0x50",
        MiningCommand::SubmitPow(_) => "0x27",
        MiningCommand::ShareResponse(_) => "0x8F",
        MiningCommand::BlockNotify => "0xF9",
        MiningCommand::Unknown { .. } => "unknown",
    }
}

/// Answer a pool 0x50 request with the typed NoJob error outcome (the
/// honest no-template-store reply; see the module docs). Replies we
/// never expect inbound (our own 0x90/0x91/0x92 echoed back) pass
/// through to the same ignore path.
async fn answer_job_validation(
    session: &mut DatumSession<DatumStream>,
    request: JobValidationMessage,
) -> Result<(), DatumFailure> {
    let reply = match request {
        JobValidationMessage::ShortTxnListRequest { job_index } => MiningCommand::JobValidation(
            JobValidationMessage::ShortTxnListReply(ShortTxnListReply {
                job_index,
                outcome: ShortTxnListOutcome::Error {
                    error: ValidationError::NoJob,
                    padding: vec![0x00],
                },
            }),
        ),
        JobValidationMessage::RequestedTxnsRequest { job_index, .. } => {
            MiningCommand::JobValidation(JobValidationMessage::RequestedTxnsReply(
                RequestedTxnsReply {
                    job_index,
                    outcome: RequestedTxnsOutcome::Error {
                        error: ValidationError::NoJob,
                        padding: vec![0x00],
                    },
                },
            ))
        }
        JobValidationMessage::WholeBlockRequest { job_index } => {
            MiningCommand::JobValidation(JobValidationMessage::WholeBlockReply(WholeBlockReply {
                job_index,
                outcome: WholeBlockOutcome::Error {
                    error: ValidationError::NoJob,
                    padding: vec![0x00],
                },
            }))
        }
        // Anything else cannot be a pool request in the first place — the
        // C logs-and-ignores unknown classes (datum_protocol.c:1043-1046).
        other => {
            debug!(command = ?other, "0x50 reply echoed back; ignored");
            return Ok(());
        }
    };
    session.send_mining(&reply).await
}

#[cfg(test)]
mod tests {
    //! The transport laws, all against the D2 double over the connector
    //! seam (in-memory duplex) or a LOOPBACK listener — the pinned
    //! ocean.xyz endpoint is never dialed (the mock-pool law).
    //!
    //! Test-double law: [`MockDatumPool::Drop`] ABORTS its actor, so every
    //! double a session runs over is PRE-SPAWNED and owned by the test for
    //! its whole lifetime; the connector hands out the pre-spawned pipes
    //! FIFO. A dropped handle mid-test would silently kill the pool side
    //! of the pipe and turn every assertion into a handshake timeout.

    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;

    use super::super::client::{DatumFailure, DatumPoolIdentity, DatumSessionState, DatumTimeouts};
    use super::super::double::{MockDatumControl, MockDatumEvent, MockDatumFixture, MockDatumPool};
    use super::*;
    use crate::types::{StratumState, StratumStatus, ValidShare};

    fn fast_params(identity: DatumPoolIdentity) -> DatumTransportParams {
        let mut params =
            DatumTransportParams::new(DatumEndpoint::new("double.invalid".into(), 28915), identity);
        params.timeouts = DatumTimeouts {
            handshake: Duration::from_millis(250),
            configuration: Duration::from_millis(250),
            coinbaser: Duration::from_millis(120),
            share_response: Duration::from_millis(120),
        };
        params.no_data_window = Duration::from_millis(250);
        params
    }

    fn channels() -> (
        mpsc::Sender<ValidShare>,
        mpsc::Receiver<ValidShare>,
        mpsc::Sender<StratumStatus>,
        mpsc::Receiver<StratumStatus>,
    ) {
        let (share_tx, share_rx) = mpsc::channel(8);
        let (status_tx, status_rx) = mpsc::channel(64);
        (share_tx, share_rx, status_tx, status_rx)
    }

    /// FIFO of pre-spawned double pipes for the connector seam. The
    /// doubles stay owned by the caller (see the module docs).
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

    /// Await the next matching status with an OVERALL deadline (a missing
    /// status fails the test instead of hanging it; a quiet 500 ms tick
    /// just re-checks the deadline).
    async fn await_status(
        status_rx: &mut mpsc::Receiver<StratumStatus>,
        what: &str,
        pred: impl Fn(&StratumStatus) -> bool,
    ) -> StratumStatus {
        let deadline = Instant::now() + Duration::from_secs(5);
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

    /// Consume the pool-side handshake transcript (3 events, strict FIFO).
    async fn drain_handshake_transcript(pool: &mut MockDatumPool) {
        assert_eq!(
            pool.next_event().await,
            MockDatumEvent::HelloReceived {
                user_agent: DATUM_CLIENT_USER_AGENT.to_string()
            }
        );
        assert_eq!(pool.next_event().await, MockDatumEvent::HandshakeCompleted);
        assert_eq!(pool.next_event().await, MockDatumEvent::ConfigurationSent);
    }

    /// One pool event as an Option (the relay helper; a closed actor
    /// channel yields `None` instead of the panicking `next_event`).
    async fn relay_forward(pool: &mut MockDatumPool) -> Option<MockDatumEvent> {
        use tokio::sync::mpsc as _;
        // next_event panics on a dead actor; the events receiver is
        // private, so poll via the public API and translate the deadline:
        // an actor that exited closes the channel and would panic — a
        // bounded wait keeps the driver graceful.
        match tokio::time::timeout(Duration::from_secs(5), pool.next_event()).await {
            Ok(event) => Some(event),
            Err(_) => None,
        }
    }

    /// The full double-over-transport round trip: dial through the
    /// connector seam, handshake (hello → cmd-2 → 0x99) with the double
    /// observing the same exchange from its side, status observables
    /// fire in order, and a pool-side close ends the attempt with the
    /// typed ConnectionClosed failure at the Configured high-water mark.
    #[tokio::test]
    async fn handshake_roundtrips_over_transport_against_double() {
        let (mut pool, stream) = MockDatumPool::spawn(MockDatumFixture::default());
        let queue = StreamQueue::default();
        queue.push(stream);
        let mut connector = queue.connector();
        let params = fast_params(pool.client_identity());
        let (share_tx, mut share_rx, status_tx, mut status_rx) = channels();

        // Drive the double from the side: verify the handshake transcript
        // from the pool's perspective, then close mid-session.
        let driver = tokio::spawn(async move {
            drain_handshake_transcript(&mut pool).await;
            pool.control_send(MockDatumControl::Close).await;
        });

        let report = run_datum_session(&params, &mut connector, &mut share_rx, &status_tx).await;
        driver.await.expect("driver task");

        assert_eq!(report.failure, DatumFailure::ConnectionClosed);
        assert_eq!(report.state_reached, DatumSessionState::Configured);

        // Observables: Connecting → Authorized → Disconnected.
        assert!(matches!(
            await_status(&mut status_rx, "connecting", |s| matches!(
                s,
                StratumStatus::StateChanged(StratumState::Connecting)
            ))
            .await,
            StratumStatus::StateChanged(StratumState::Connecting)
        ));
        assert!(matches!(
            await_status(&mut status_rx, "authorized", |s| matches!(
                s,
                StratumStatus::StateChanged(StratumState::Authorized)
            ))
            .await,
            StratumStatus::StateChanged(StratumState::Authorized)
        ));
        assert!(matches!(
            await_status(&mut status_rx, "disconnected", |s| matches!(
                s,
                StratumStatus::StateChanged(StratumState::Disconnected)
            ))
            .await,
            StratumStatus::StateChanged(StratumState::Disconnected)
        ));
        drop(share_tx);
    }

    /// The MOTD surfacing law: the cmd-2 MOTD reaches the status bus as
    /// a PoolMessage before the Authorized transition.
    #[tokio::test]
    async fn motd_surfaces_on_the_status_bus() {
        let mut fixture = MockDatumFixture::default();
        fixture.motd = "pool notice: datum d3 transport test".into();
        let (_pool, stream) = MockDatumPool::spawn(fixture);
        let queue = StreamQueue::default();
        queue.push(stream);
        let mut connector = queue.connector();
        let identity = MockDatumFixture::default().identity.public_identity();
        let (_share_tx, mut share_rx, status_tx, mut status_rx) = channels();

        let _report = run_datum_session(
            &fast_params(identity),
            &mut connector,
            &mut share_rx,
            &status_tx,
        )
        .await;

        let motd = await_status(&mut status_rx, "motd", |s| {
            matches!(s, StratumStatus::PoolMessage(text) if text.contains("datum d3 transport test"))
        })
        .await;
        drop(motd);
    }

    /// A pool that completes the handshake then goes silent trips the
    /// no-data window → typed NoDataTimeout (the liveness law; upstream
    /// has no ping).
    #[tokio::test]
    async fn silent_pool_after_handshake_fires_no_data_timeout() {
        let (pool, stream) = MockDatumPool::spawn(MockDatumFixture::default());
        let queue = StreamQueue::default();
        queue.push(stream);
        let mut connector = queue.connector();
        let (_share_tx, mut share_rx, status_tx, _status_rx) = channels();

        let report = run_datum_session(
            &fast_params(pool.client_identity()),
            &mut connector,
            &mut share_rx,
            &status_tx,
        )
        .await;
        assert_eq!(report.failure, DatumFailure::NoDataTimeout);
        assert_eq!(report.state_reached, DatumSessionState::Configured);
    }

    /// A hostile double (wrong pool-static signature on cmd-2) fails the
    /// handshake itself: typed HandshakeSignatureInvalid at the
    /// HelloSent mark — the transport passes D2's typed failures
    /// through unchanged.
    #[tokio::test]
    async fn handshake_failure_passes_through_typed() {
        let fixture = MockDatumFixture {
            hostility: super::super::double::MockDatumHostility::SignHandshakeWithWrongKey,
            ..MockDatumFixture::default()
        };
        let identity = fixture.identity.public_identity();
        let (_pool, stream) = MockDatumPool::spawn(fixture);
        let queue = StreamQueue::default();
        queue.push(stream);
        let mut connector = queue.connector();
        let (_share_tx, mut share_rx, status_tx, _status_rx) = channels();

        let report = run_datum_session(
            &fast_params(identity),
            &mut connector,
            &mut share_rx,
            &status_tx,
        )
        .await;
        assert_eq!(report.failure, DatumFailure::HandshakeSignatureInvalid);
        assert_eq!(report.state_reached, DatumSessionState::HelloSent);
    }

    /// Pool 0x50 requests are answered with the honest typed NoJob
    /// outcome (all three request kinds), and the session SURVIVES the
    /// exchange (only the no-data window ends it). The driver task OWNS
    /// the double for the whole session (the double-actor Drop law) and
    /// relays the reply transcript to the test.
    #[tokio::test]
    async fn job_validation_requests_answered_with_no_job_error() {
        let (mut pool, stream) = MockDatumPool::spawn(MockDatumFixture::default());
        let queue = StreamQueue::default();
        queue.push(stream);
        let mut connector = queue.connector();
        let params = fast_params(pool.client_identity());
        let (_share_tx, mut share_rx, status_tx, _status_rx) = channels();

        let (relay_tx, mut relay_rx) = mpsc::unbounded_channel::<MockDatumEvent>();
        let driven = tokio::spawn(async move {
            drain_handshake_transcript(&mut pool).await;
            pool.control_send(MockDatumControl::SendJobValidationShortTxnList { job_index: 1 })
                .await;
            pool.control_send(MockDatumControl::SendJobValidationRequestedTxns {
                job_index: 2,
                indices: vec![0],
            })
            .await;
            pool.control_send(MockDatumControl::SendJobValidationWholeBlock { job_index: 3 })
                .await;
            // Relay the three replies, then keep the double alive to the
            // end of the task (dropping it would abort the actor and tear
            // the pipe mid-session).
            for _ in 0..3 {
                if let Some(event) = relay_forward(&mut pool).await {
                    let _ = relay_tx.send(event);
                }
            }
            std::mem::forget(pool);
        });

        let report = run_datum_session(&params, &mut connector, &mut share_rx, &status_tx).await;

        driven.await.expect("driver task");
        // All three replies arrived intact, FIFO.
        assert_eq!(
            relay_rx.recv().await,
            Some(MockDatumEvent::JobValidationReplyReceived { sub: "0x90" })
        );
        assert_eq!(
            relay_rx.recv().await,
            Some(MockDatumEvent::JobValidationReplyReceived { sub: "0x91" })
        );
        assert_eq!(
            relay_rx.recv().await,
            Some(MockDatumEvent::JobValidationReplyReceived { sub: "0x92" })
        );
        // The session outlived the exchange (ended by the no-data window,
        // not by a 0x50 failure). The replies are outbound mining traffic,
        // so the D2 session law put the session into Mining.
        assert_eq!(report.failure, DatumFailure::NoDataTimeout);
        assert_eq!(report.state_reached, DatumSessionState::Mining);
    }

    /// A share arriving during datum uptime is dropped-with-warning, not
    /// queued: the channel drains and the session keeps running (the
    /// zero-dispatcher-stall half the transport owns).
    #[tokio::test]
    async fn shares_arriving_during_datum_uptime_are_drained_not_queued() {
        let (pool, stream) = MockDatumPool::spawn(MockDatumFixture::default());
        let queue = StreamQueue::default();
        queue.push(stream);
        let mut connector = queue.connector();
        let params = fast_params(pool.client_identity());
        let (share_tx, mut share_rx, status_tx, _status_rx) = channels();

        // Fill the channel capacity while the session runs; the pump must
        // drain all of them (a full channel would otherwise backpressure
        // the dispatcher). The keepalive clone holds the channel open —
        // dropping the LAST sender reads as dispatcher shutdown and would
        // legitimately end the session instead of draining.
        let keepalive = share_tx.clone();
        let sender = tokio::spawn(async move {
            for i in 0..8u32 {
                if share_tx.send(valid_share(i)).await.is_err() {
                    break;
                }
            }
        });

        let report = run_datum_session(&params, &mut connector, &mut share_rx, &status_tx).await;
        sender.await.expect("sender task");
        drop(keepalive);
        // Every share drained; the session ended by the no-data window.
        assert_eq!(report.failure, DatumFailure::NoDataTimeout);
        // And the channel is immediately usable again (capacity restored).
        assert!(share_rx.try_recv().is_err());
    }

    /// The TCP connector path against a LOOPBACK listener only (the
    /// mock-pool law; the pinned ocean.xyz endpoint is never dialed):
    /// successful dial, and a refused dial classified as Transport.
    #[tokio::test]
    async fn tcp_connector_dials_loopback_and_classifies_refusal() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let endpoint = DatumEndpoint::new(addr.ip().to_string(), addr.port());
        let mut connector = DatumConnector::tcp(endpoint, Duration::from_secs(5));

        let accept = tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.expect("accept");
            stream
        });
        let stream = connector.connect().await.expect("loopback dial");
        let _server = accept.await.expect("accept task");
        match stream {
            DatumStream::Tcp(_) => {}
            other => panic!("expected Tcp stream, got {other:?}"),
        }

        // Refused dial (nothing listens): typed Transport failure.
        let dead = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind dead port");
        let dead_addr = dead.local_addr().expect("dead addr");
        drop(dead);
        let mut refused = DatumConnector::tcp(
            DatumEndpoint::new(dead_addr.ip().to_string(), dead_addr.port()),
            Duration::from_secs(5),
        );
        let failure = refused.connect().await.expect_err("refused dial must fail");
        assert!(matches!(failure, DatumFailure::Transport(_)), "{failure:?}");
    }

    /// A bare loopback write through the DatumStream Tcp variant proves
    /// the AsyncRead/AsyncWrite delegation moves real bytes (the D2
    /// session already proves the InMemory path end-to-end).
    #[tokio::test]
    async fn datum_stream_tcp_delegates_io() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let mut connector = DatumConnector::tcp(
            DatumEndpoint::new(addr.ip().to_string(), addr.port()),
            Duration::from_secs(5),
        );
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buf = [0u8; 5];
            stream.read_exact(&mut buf).await.expect("read");
            stream.write_all(&buf).await.expect("echo");
        });
        let mut client = connector.connect().await.expect("dial");
        client.write_all(b"datum").await.expect("write");
        let mut buf = [0u8; 5];
        client.read_exact(&mut buf).await.expect("read echo");
        assert_eq!(&buf, b"datum");
        server.await.expect("server task");
    }

    fn valid_share(nonce: u32) -> ValidShare {
        // Minimal construction: the pump only reads job_id/nonce for its
        // drop warning; every other field is inert for the drain law.
        ValidShare {
            work_generation: crate::work_domain::WorkGeneration::UNTRACKED,
            pool_target_difficulty: 1.0,
            worker_name: "drain.worker".into(),
            job_id: format!("drain-job-{nonce}"),
            extranonce2: "00".to_string(),
            ntime: "00000000".to_string(),
            nonce: format!("{nonce:08x}"),
            version_bits: None,
            version: 0x2000_0000,
            achieved_difficulty: Some(1.0),
        }
    }
}

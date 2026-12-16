//! H-04 quota-weighted pool-group integration tests (adversarial campaign
//! wave 4, 2026-11-04) + the round-4 QUOTA-LIVENESS trace replays
//! (2026-11-05, `QUOTA-LIVENESS-DESIGN.md`).
//!
//! Multi-pool scenarios against the REAL `StratumV1Client` run loop, using
//! an in-test controllable Stratum V1 pool (handshake + notify + submit
//! accept, with killable connections and a rebindable listener so a pool
//! can die mid-stream and recover later on the same port):
//!
//! 1. `quota_rotation_routes_shares_to_both_pools` — the share-quota law
//!    rotates a healthy session to the under-served pool; both pools
//!    accept shares under DCENT's accepted-count quota policy.
//! 2. `primary_death_fails_over_and_recovered_primary_resumes_quota` —
//!    the primary dies mid-stream, shares continue on the secondary
//!    through the existing failover machinery; a restarted primary is
//!    probed (dead-pool probe), rejoins, and accepts shares again.
//! 3. `n1_quota_mode_is_byte_identical_to_failover` — the N=1 degenerate
//!    case: `routing_mode = "quota"` with a single pool never rotates,
//!    never reconnects, and mines exactly like `failover` mode.
//! 4. `rejecting_pool_trace_replay_rotates_under_submitted_work_mode` —
//!    the documented rejecting-pool starvation (five 24 h traces, 86,400
//!    rejects each, zero rotations) replayed in miniature against the
//!    real client: under `quota_accounting = "accepted"` the rejecting
//!    pool holds the route forever (the defect, pinned as the control);
//!    under `"submitted_work"` every successful WRITE charges service
//!    credit and the route rotates.
//! 5. `rejecting_pool_stays_live_while_dead_pool_keeps_probe_ladder` —
//!    QR-01 orthogonality in the same replay shape: the rejecting-but-
//!    writing pool stays live and is re-served promptly, while a dead
//!    third pool only ever enters the cadence/backoff probe path.
//!
//! The pure scheduling law (quota accounting, under-served selection,
//! dead-pool reweighting, recovery, interval/quantum bounds) is unit-tested
//! in `src/quota_scheduler.rs`; these tests pin the CLIENT wiring.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use dcentrald_stratum::types::{
    default_version_rolling_mask, DonationConfig, PoolConfig, StratumConfig, StratumStatus,
    ValidShare,
};
use dcentrald_stratum::StratumV1Client;

// ---------------------------------------------------------------------------
// Controllable in-test Stratum V1 pool
// ---------------------------------------------------------------------------

/// A loopback Stratum V1 pool whose connections can be killed mid-stream
/// and whose listener can be stopped and later rebound on the same port —
/// the two primitives a multi-pool failover/recovery scenario needs.
/// `spawn_rejecting` builds the QUOTA-LIVENESS shape: a pool that completes
/// the handshake, pushes jobs, READS every `mining.submit` fully — and
/// rejects every one of them (never accepts).
struct ControlPool {
    addr: SocketAddr,
    inner: Arc<ControlPoolInner>,
    listener_task: JoinHandle<()>,
}

struct ControlPoolInner {
    accepted_shares: AtomicU64,
    authorizations: AtomicU64,
    /// Every `mining.submit` line fully read off the wire (accept or
    /// reject): the QUOTA-LIVENESS charge's write boundary observable.
    received_submits: AtomicU64,
    reject_submits: bool,
    /// One kill switch per live connection. `kill_connections` notifies
    /// every one; the connection task then drops its stream, which the
    /// client sees as a mid-stream pool death (EOF/reset).
    connections: Mutex<Vec<Arc<tokio::sync::Notify>>>,
}

impl ControlPool {
    async fn spawn() -> std::io::Result<Self> {
        Self::spawn_with(false).await
    }

    /// The rejecting-pool trace-replay endpoint: live, writing-completing,
    /// accepting NOTHING.
    async fn spawn_rejecting() -> std::io::Result<Self> {
        Self::spawn_with(true).await
    }

    async fn spawn_with(reject_submits: bool) -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        Self::serve_on(listener, reject_submits).await
    }

    /// Bind on a previously used port (pool "recovery" on the same
    /// endpoint). tokio's `TcpListener::bind` arms SO_REUSEADDR on Unix,
    /// so rebinding a just-closed listener port works.
    async fn respawn_on(addr: SocketAddr) -> std::io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        Self::serve_on(listener, false).await
    }

    async fn serve_on(
        listener: TcpListener,
        reject_submits: bool,
    ) -> std::io::Result<Self> {
        let addr = listener.local_addr()?;
        let inner = Arc::new(ControlPoolInner {
            accepted_shares: AtomicU64::new(0),
            authorizations: AtomicU64::new(0),
            received_submits: AtomicU64::new(0),
            reject_submits,
            connections: Mutex::new(Vec::new()),
        });
        let inner_for_task = Arc::clone(&inner);
        let listener_task = tokio::spawn(async move {
            while let Ok((stream, _peer)) = listener.accept().await {
                let inner = Arc::clone(&inner_for_task);
                tokio::spawn(async move {
                    let _ = serve_connection(stream, inner).await;
                });
            }
        });
        Ok(Self {
            addr,
            inner,
            listener_task,
        })
    }

    fn url(&self) -> String {
        format!("stratum+tcp://{}", self.addr)
    }

    fn accepted_shares(&self) -> u64 {
        self.inner.accepted_shares.load(Ordering::SeqCst)
    }

    /// `mining.submit` requests fully READ by this pool (the write side of
    /// the trace — what the submitted-work accounting charges on).
    fn received_submits(&self) -> u64 {
        self.inner.received_submits.load(Ordering::SeqCst)
    }

    fn authorizations(&self) -> u64 {
        self.inner.authorizations.load(Ordering::SeqCst)
    }

    /// Hard-close every live connection (mid-stream death).
    fn kill_connections(&self) {
        let connections = self
            .inner
            .connections
            .lock()
            .expect("connections lock")
            .drain(..)
            .collect::<Vec<_>>();
        for killed in connections {
            killed.notify_one();
        }
    }

    /// Stop accepting (dead endpoint); live connections are killed too.
    fn stop(self) {
        self.listener_task.abort();
        self.kill_connections();
    }
}

/// A "black hole" endpoint: accepts the TCP connection and immediately
/// drops it (connect succeeds, handshake reads EOF and can never
/// complete). Every attempt = exactly one observable connection — the
/// probe counter for the QR-01 orthogonality replay. A genuinely-closed
/// port would be equally dead to the client but unobservable.
struct BlackHolePool {
    addr: SocketAddr,
    connections: Arc<AtomicU64>,
    listener_task: JoinHandle<()>,
}

impl BlackHolePool {
    async fn spawn() -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let connections = Arc::new(AtomicU64::new(0));
        let counter = Arc::clone(&connections);
        let listener_task = tokio::spawn(async move {
            while let Ok((stream, _peer)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                drop(stream); // instant EOF
            }
        });
        Ok(Self {
            addr,
            connections,
            listener_task,
        })
    }

    fn url(&self) -> String {
        format!("stratum+tcp://{}", self.addr)
    }

    fn connections(&self) -> u64 {
        self.connections.load(Ordering::SeqCst)
    }

    fn stop(self) {
        self.listener_task.abort();
    }
}

async fn write_json_line(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    value: Value,
) -> std::io::Result<()> {
    writer.write_all(value.to_string().as_bytes()).await?;
    writer.write_all(b"\n").await?;
    writer.flush().await
}

async fn serve_connection(stream: TcpStream, inner: Arc<ControlPoolInner>) -> std::io::Result<()> {
    let killed = Arc::new(tokio::sync::Notify::new());
    inner
        .connections
        .lock()
        .expect("connections lock")
        .push(Arc::clone(&killed));
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();
    loop {
        let line = tokio::select! {
            line = lines.next_line() => line,
            // Mid-stream kill: drop both halves (hard close) and exit.
            _ = killed.notified() => return Ok(()),
        };
        let line = match line {
            Ok(Some(line)) => line,
            Ok(None) => return Ok(()),
            Err(_) => return Ok(()),
        };
        let Ok(message) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let id = message.get("id").cloned().unwrap_or(Value::Null);
        let method = message
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();
        match method {
            "mining.configure" => {
                write_json_line(
                    &mut writer,
                    json!({"id": id, "result": {"version-rolling": true, "version-rolling.mask": "1fffe000"}, "error": null}),
                )
                .await?;
            }
            "mining.subscribe" => {
                write_json_line(
                    &mut writer,
                    json!({"id": id, "result": [[], "deadbeef", 4], "error": null}),
                )
                .await?;
            }
            "mining.authorize" => {
                inner.authorizations.fetch_add(1, Ordering::SeqCst);
                write_json_line(
                    &mut writer,
                    json!({"id": id, "result": true, "error": null}),
                )
                .await?;
                write_json_line(
                    &mut writer,
                    json!({"id": null, "method": "mining.set_difficulty", "params": [1.0]}),
                )
                .await?;
                write_json_line(
                    &mut writer,
                    json!({
                        "id": null,
                        "method": "mining.notify",
                        "params": [
                            "quota-job-1",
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
                // The line was fully read BEFORE this point — this is the
                // pool-side boundary the submitted-work accounting's WRITE
                // charge mirrors on the client side.
                inner.received_submits.fetch_add(1, Ordering::SeqCst);
                if inner.reject_submits {
                    // Canonical low-difficulty reject (code 23): NOT
                    // auth-fatal, so the session survives and the reject
                    // feeds only accounting/telemetry — the exact shape of
                    // the five 24 h starvation traces.
                    write_json_line(
                        &mut writer,
                        json!({"id": id, "result": null, "error": [23, "Low difficulty share", null]}),
                    )
                    .await?;
                } else {
                    inner.accepted_shares.fetch_add(1, Ordering::SeqCst);
                    write_json_line(
                        &mut writer,
                        json!({"id": id, "result": true, "error": null}),
                    )
                    .await?;
                }
            }
            _ if !id.is_null() => {
                write_json_line(
                    &mut writer,
                    json!({"id": id, "result": true, "error": null}),
                )
                .await?;
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// Client harness
// ---------------------------------------------------------------------------

fn pool_entry(url: String, quota: Option<u32>) -> PoolConfig {
    PoolConfig {
        url,
        worker: "quota.test.worker".to_string(),
        password: "x".to_string(),
        sv2_url: None,
        protocol: Some("v1".to_string()),
        sv2_mining_dialect: Default::default(),
        split_bps: None,
        quota,
    }
}

fn quota_group_config(
    primary: ControlPoolHandle,
    secondary: ControlPoolHandle,
    quotas: (Option<u32>, Option<u32>),
) -> StratumConfig {
    StratumConfig {
        v1_policy: Default::default(),
        pool1: pool_entry(primary.url, quotas.0),
        pool2: Some(pool_entry(secondary.url, quotas.1)),
        pool3: None,
        routing_mode: "quota".to_string(),
        split_cycle_duration_s: 1800,
        // Pure share-quantum law: rotate as soon as the current pool is
        // over-served by one normalized unit (tests exercise the
        // post-accept rotation path with no timer wait).
        quota_rotation_min_interval_secs: 0,
        // Fast dead-pool probes so the recovery scenario completes quickly.
        quota_dead_retry_secs: 1,
        // The H-04 accepted-count default; the QUOTA-LIVENESS replay tests
        // override this to "submitted_work".
        quota_accounting: "accepted".to_string(),
        primary_return_stability_secs: 0,
        no_notify_failover_secs: 0,
        reject_rate_failover_pct: 0,
        reject_rate_failover_min_samples: 100,
        smart_failover_enabled: false,
        smart_failover_drive: false,
        honor_fractional_difficulty: false,
        sv2_max_inbound_frame_bytes: 1_048_576,
        v1_max_inbound_line_bytes: 65_536,
        donation: DonationConfig::default(),
        version_rolling: true,
        version_rolling_mask: default_version_rolling_mask(),
        suggest_difficulty: Some(1),
        hash_on_disconnect: true,
        experimental_sv2_ack: false,
        nominal_hashrate_ghs: 100_000.0,
        sv2_extended_channel: false,
        protocol: Some("v1".to_string()),
    }
}

/// The bits of `ControlPool` the config builder needs before the client
/// consumes the actual pool.
struct ControlPoolHandle {
    url: String,
}

impl From<&ControlPool> for ControlPoolHandle {
    fn from(pool: &ControlPool) -> Self {
        ControlPoolHandle { url: pool.url() }
    }
}

/// Receive the next REAL pool job, skipping the flush-only clean-jobs
/// sentinel a pool switch sends through the same channel (the dispatcher
/// flush is part of the existing clean-jobs discipline, not a mineable
/// job).
async fn next_real_job(
    job_rx: &mut mpsc::Receiver<dcentrald_stratum::types::JobTemplate>,
    what: &str,
) -> dcentrald_stratum::types::JobTemplate {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match job_rx.recv().await {
                Some(job) if !job.is_flush_only() => return job,
                Some(_flush_only) => continue,
                None => panic!("{what}: job channel closed"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}: timed out waiting for a real pool job"))
}

async fn await_count(atomic: &AtomicU64, at_least: u64, what: &str) {
    tokio::time::timeout(Duration::from_secs(30), async {
        while atomic.load(Ordering::SeqCst) < at_least {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {at_least} {what}"));
}

/// Drain status events, collecting the last failover snapshot (if any).
fn drain_status(status_rx: &mut mpsc::Receiver<StratumStatus>, sink: &mut VecDeque<StratumStatus>) {
    while let Ok(status) = status_rx.try_recv() {
        sink.push_back(status);
    }
}

fn last_failover_reason(statuses: &VecDeque<StratumStatus>) -> Option<String> {
    statuses.iter().rev().find_map(|status| match status {
        StratumStatus::PoolFailoverUpdated(snapshot) => snapshot.last_switch_reason.clone(),
        _ => None,
    })
}

// ---------------------------------------------------------------------------
// Scenarios
// ---------------------------------------------------------------------------

/// Scenario 1: the share-quota law rotates a HEALTHY session to the
/// under-served pool, and both pools accept shares (1:1 quotas → one
/// accepted share on the primary is a full quantum of debt for the
/// secondary).
#[tokio::test]
async fn quota_rotation_routes_shares_to_both_pools() {
    let primary = ControlPool::spawn().await.expect("spawn primary");
    let secondary = ControlPool::spawn().await.expect("spawn secondary");
    let config = quota_group_config(
        ControlPoolHandle::from(&primary),
        ControlPoolHandle::from(&secondary),
        (Some(1), Some(1)),
    );

    let (job_tx, mut job_rx) = mpsc::channel(8);
    let (share_tx, share_rx) = mpsc::channel(8);
    let (status_tx, mut status_rx) = mpsc::channel(64);
    let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);
    let client_task = tokio::spawn(client.run());

    // Job from the primary (session 1).
    let job_primary = next_real_job(&mut job_rx, "primary job").await;

    // One accepted share on the primary = one full quantum of secondary
    // debt with 1:1 quotas → the post-accept rotation check must end the
    // healthy session and reconnect to the secondary.
    share_tx
        .send(share_for(&job_primary, "00000001"))
        .await
        .expect("submit share to primary");
    await_count(&primary.inner.accepted_shares, 1, "primary accepts").await;

    // The rotation reconnects; the dispatcher receives the flush-only
    // sentinel (pool switch clean-jobs discipline), then the secondary's
    // notify produces the next real job.
    let job_secondary = next_real_job(&mut job_rx, "secondary job").await;
    assert!(
        job_secondary.work_generation.session != job_primary.work_generation.session,
        "the post-rotation job must come from a NEW stratum session"
    );

    // A share on the secondary is accepted there — both pools served.
    share_tx
        .send(share_for(&job_secondary, "00000002"))
        .await
        .expect("submit share to secondary");
    await_count(&secondary.inner.accepted_shares, 1, "secondary accepts").await;

    let mut statuses = VecDeque::new();
    drain_status(&mut status_rx, &mut statuses);
    assert_eq!(
        last_failover_reason(&statuses).as_deref(),
        Some("quota_rotation"),
        "the planned switch must be reported through the existing failover telemetry"
    );

    drop(share_tx);
    tokio::time::timeout(Duration::from_secs(10), client_task)
        .await
        .expect("client stop timeout")
        .expect("client task");
    assert!(primary.authorizations() >= 1);
    assert!(secondary.authorizations() >= 1);
    primary.stop();
    secondary.stop();
}

/// Scenario 2: the primary dies MID-STREAM (established connection
/// hard-closed), shares continue on the secondary through the existing
/// failover machinery, and a restarted primary is probed per the dead-pool
/// cadence, rejoins, and accepts a share again — recovered pools resume
/// per their quota.
#[tokio::test]
async fn primary_death_fails_over_and_recovered_primary_resumes_quota() {
    let primary = ControlPool::spawn().await.expect("spawn primary");
    let secondary = ControlPool::spawn().await.expect("spawn secondary");
    let primary_url = primary.url();
    let primary_addr = primary.addr;
    let config = quota_group_config(
        ControlPoolHandle::from(&primary),
        ControlPoolHandle::from(&secondary),
        (Some(1), Some(1)),
    );

    let (job_tx, mut job_rx) = mpsc::channel(8);
    let (share_tx, share_rx) = mpsc::channel(8);
    let (status_tx, mut status_rx) = mpsc::channel(64);
    let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);
    let client_task = tokio::spawn(client.run());

    // Establish the primary session, then kill the connection mid-stream
    // and stop the listener (the endpoint is fully dead).
    let _job_primary = next_real_job(&mut job_rx, "primary job").await;
    primary.stop();

    // The client burns the ordinary failure gate on the dead primary
    // (session error + refused reconnects with backoff), marks it dead,
    // and the quota scheduler sends it to the secondary. Shares continue.
    let job_secondary = next_real_job(&mut job_rx, "secondary job").await;
    share_tx
        .send(share_for(&job_secondary, "00000003"))
        .await
        .expect("submit share to secondary");
    await_count(&secondary.inner.accepted_shares, 1, "secondary accepts").await;

    // Restart the primary on the same endpoint. The dead-pool probe cadence
    // (1 s in this config) re-probes the dead primary as soon as it is the
    // most under-served pool (it is: 0 accepted shares vs the secondary's
    // 1, plus its earlier failure deficit), it delivers a job (recovery),
    // and a share is accepted there again.
    let revived = ControlPool::respawn_on(primary_addr)
        .await
        .expect("respawn primary");
    assert_eq!(revived.url(), primary_url);

    let job_revived = next_real_job(&mut job_rx, "revived primary job").await;
    share_tx
        .send(share_for(&job_revived, "00000004"))
        .await
        .expect("submit share to revived primary");
    await_count(&revived.inner.accepted_shares, 1, "revived primary accepts").await;

    let mut statuses = VecDeque::new();
    drain_status(&mut status_rx, &mut statuses);
    let reasons: Vec<String> = statuses
        .iter()
        .filter_map(|status| match status {
            StratumStatus::PoolFailoverUpdated(snapshot) => snapshot.last_switch_reason.clone(),
            _ => None,
        })
        .collect();
    assert!(
        reasons.iter().any(|reason| reason == "quota_failover"),
        "the dead-primary advance must report quota_failover; got {reasons:?}"
    );

    drop(share_tx);
    tokio::time::timeout(Duration::from_secs(10), client_task)
        .await
        .expect("client stop timeout")
        .expect("client task");
    revived.stop();
    secondary.stop();
}

/// Scenario 3: N=1 degeneracy — `routing_mode = "quota"` with a single
/// pool is byte-identical to `failover`: one connection, one authorize,
/// shares accepted, no rotation, no reconnect, clean stop.
#[tokio::test]
async fn n1_quota_mode_is_byte_identical_to_failover() {
    let pool = ControlPool::spawn().await.expect("spawn pool");
    let mut config = quota_group_config(
        ControlPoolHandle::from(&pool),
        ControlPoolHandle { url: String::new() },
        (Some(1), Some(1)),
    );
    // Reduce to a single-pool config.
    config.pool2 = None;
    config.routing_mode = "quota".to_string();

    let (job_tx, mut job_rx) = mpsc::channel(8);
    let (share_tx, share_rx) = mpsc::channel(8);
    let (status_tx, _status_rx) = mpsc::channel(64);
    let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);
    let client_task = tokio::spawn(client.run());

    let job = next_real_job(&mut job_rx, "job").await;
    share_tx
        .send(share_for(&job, "00000005"))
        .await
        .expect("submit share");
    await_count(&pool.inner.accepted_shares, 1, "pool accepts").await;
    // Give any (buggy) rotation some time to fire — none may.
    tokio::time::sleep(Duration::from_millis(300)).await;

    drop(share_tx);
    tokio::time::timeout(Duration::from_secs(10), client_task)
        .await
        .expect("client stop timeout")
        .expect("client task");

    assert_eq!(
        pool.authorizations(),
        1,
        "exactly one authorize (no reconnects)"
    );
    assert_eq!(pool.accepted_shares(), 1);
    pool.stop();
}

/// Scenario 4 (QUOTA-LIVENESS trace replay, round-4 2026-11-05): the
/// documented rejecting-pool starvation — five 24 h traces, one share per
/// second, 86,400 rejects each, ZERO rotations — replayed in miniature
/// against the REAL client run loop. The 24 h wall clock compresses to the
/// share cadence: the charge/quantum law is wall-clock independent, and
/// the rotation interval gate is 0 here (the traces showed the stall with
/// the interval bound long satisfied).
///
/// Control leg first: under the DEFAULT `accepted` accounting a live pool
/// that completes every write but rejects every submission holds the
/// route forever — the defect, pinned end-to-end so the fix's contrast is
/// tested rather than assumed. Fix leg: identical replay under
/// `submitted_work` charges each successful WRITE, the route rotates at
/// the first quantum, and the rejecting pool keeps being re-served as a
/// LIVE (never dead-probed) member of the group.
#[tokio::test]
async fn rejecting_pool_trace_replay_rotates_under_submitted_work_mode() {
    // ---- Control: accepted accounting starves the secondary (defect). --
    {
        let rejecting =
            ControlPool::spawn_rejecting().await.expect("spawn rejecting control");
        let accepting = ControlPool::spawn().await.expect("spawn accepting control");
        let mut config = quota_group_config(
            ControlPoolHandle::from(&rejecting),
            ControlPoolHandle::from(&accepting),
            (Some(1), Some(1)),
        );
        config.quota_accounting = "accepted".to_string();

        let (job_tx, mut job_rx) = mpsc::channel(8);
        let (share_tx, share_rx) = mpsc::channel(8);
        let (status_tx, _status_rx) = mpsc::channel(64);
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);
        let client_task = tokio::spawn(client.run());

        // The trace: share-seconds. Every write completes; every submit is
        // rejected. Eight is the compressed 24 h (nothing in the accepted
        // law changes between the 8th reject and the 86,400th).
        let mut job = next_real_job(&mut job_rx, "control: rejecting job").await;
        for second in 0..8u32 {
            share_tx
                .send(share_for(&job, &format!("{second:08x}")))
                .await
                .expect("control: submit share");
            await_count(
                &rejecting.inner.received_submits,
                u64::from(second) + 1,
                "control: write",
            )
            .await;
            // Same session throughout — the mock pushes one notify per
            // authorize, and the route must never move, so reuse the job.
        }
        assert_eq!(rejecting.accepted_shares(), 0, "pool rejects everything");
        assert_eq!(
            rejecting.authorizations(),
            1,
            "control: exactly one session (no reconnect churn either)"
        );
        // Give any (buggy) rotation time to fire — none may: rejects
        // never accrue accepted credit.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(
            accepting.authorizations(),
            0,
            "DEFECT PINNED: accepted accounting never rotates off a rejecting pool"
        );

        drop(share_tx);
        tokio::time::timeout(Duration::from_secs(10), client_task)
            .await
            .expect("control client stop timeout")
            .expect("control client task");
        rejecting.stop();
        accepting.stop();
    }

    // ---- Fix: submitted_work accounting rotates on write credit. -------
    {
        let rejecting = ControlPool::spawn_rejecting().await.expect("spawn rejecting");
        let accepting = ControlPool::spawn().await.expect("spawn accepting");
        let mut config = quota_group_config(
            ControlPoolHandle::from(&rejecting),
            ControlPoolHandle::from(&accepting),
            (Some(1), Some(1)),
        );
        config.quota_accounting = "submitted_work".to_string();

        let (job_tx, mut job_rx) = mpsc::channel(8);
        let (share_tx, share_rx) = mpsc::channel(8);
        let (status_tx, mut status_rx) = mpsc::channel(64);
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);
        let client_task = tokio::spawn(client.run());

        // t=0: the rejecting pool holds the route. Its first completed
        // write charges one difficulty-1.0 quantum; the reject VERDICT
        // then triggers the rotation evaluation — the route must move.
        let job_rejecting = next_real_job(&mut job_rx, "fix: rejecting job").await;
        share_tx
            .send(share_for(&job_rejecting, "000000a1"))
            .await
            .expect("fix: submit to rejecting");
        await_count(&rejecting.inner.received_submits, 1, "fix: write").await;
        let job_accepting = next_real_job(&mut job_rx, "fix: accepting job").await;
        assert_ne!(
            job_accepting.work_generation.session, job_rejecting.work_generation.session,
            "the write credit rotated the healthy route to the other pool"
        );
        assert_eq!(rejecting.accepted_shares(), 0, "still zero accepts anywhere");

        // t=1..2: two accepted shares on the accepting pool — the second
        // completes ITS work quantum and the route rotates BACK: the
        // rejecting pool is live and under-served, not dead, not probed.
        share_tx
            .send(share_for(&job_accepting, "000000a2"))
            .await
            .expect("fix: first submit to accepting");
        await_count(&accepting.inner.accepted_shares, 1, "fix: first accept").await;
        share_tx
            .send(share_for(&job_accepting, "000000a3"))
            .await
            .expect("fix: second submit to accepting");
        await_count(&accepting.inner.accepted_shares, 2, "fix: second accept").await;
        let job_rejecting_again = next_real_job(&mut job_rx, "fix: rejecting job again").await;
        share_tx
            .send(share_for(&job_rejecting_again, "000000a4"))
            .await
            .expect("fix: rejecting pool re-served");
        await_count(&rejecting.inner.received_submits, 2, "fix: rejecting re-served").await;

        assert!(
            rejecting.authorizations() >= 2,
            "the rejecting-but-writing pool is a LIVE member: re-served promptly, \
             never degraded into the dead-probe path"
        );
        assert_eq!(rejecting.accepted_shares(), 0);
        assert!(accepting.accepted_shares() >= 2);

        let mut statuses = VecDeque::new();
        drain_status(&mut status_rx, &mut statuses);
        let rotated = statuses.iter().any(|status| matches!(status,
            StratumStatus::PoolFailoverUpdated(snapshot)
                if snapshot.last_switch_reason.as_deref() == Some("quota_rotation")));
        assert!(
            rotated,
            "the planned rotation must report quota_rotation through the existing telemetry"
        );

        drop(share_tx);
        tokio::time::timeout(Duration::from_secs(10), client_task)
            .await
            .expect("fix client stop timeout")
            .expect("fix client task");
        rejecting.stop();
        accepting.stop();
    }
}

/// Scenario 5 (QR-01 orthogonality, same replay shape): a rejecting-but-
/// writing pool, an accepting pool, and a dead black-hole third pool.
/// Under submitted_work accounting the rejecting pool stays live and is
/// re-served promptly (work credit), while the dead pool only ever enters
/// the cadence/backoff PROBE path — its connection attempts stay bounded
/// while the group keeps mining. The two protections are orthogonal:
/// work-accounting fixes REJECTING pools; the QR-01 ladder protects
/// against DEAD ones.
#[tokio::test]
async fn rejecting_pool_stays_live_while_dead_pool_keeps_probe_ladder() {
    let rejecting = ControlPool::spawn_rejecting().await.expect("spawn rejecting");
    let accepting = ControlPool::spawn().await.expect("spawn accepting");
    let dead = BlackHolePool::spawn().await.expect("spawn black hole");
    let mut config = quota_group_config(
        ControlPoolHandle::from(&rejecting),
        ControlPoolHandle::from(&accepting),
        (Some(1), Some(1)),
    );
    config.quota_accounting = "submitted_work".to_string();
    config.pool3 = Some(pool_entry(dead.url(), Some(1)));

    let (job_tx, mut job_rx) = mpsc::channel(8);
    let (share_tx, share_rx) = mpsc::channel(8);
    let (status_tx, _status_rx) = mpsc::channel(64);
    let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);
    let client_task = tokio::spawn(client.run());

    // Phase 1 — drive the trace until the rejecting pool has been served
    // twice and the accepting pool accepted twice (the dead pool burns its
    // 3-failure ladder into the probe path somewhere in here; teardown
    // drains retire the occasional candidate, so keep sending until the
    // counters land).
    let mut nonce: u32 = 0;
    let phase1 = tokio::time::timeout(Duration::from_secs(30), async {
        while rejecting.received_submits() < 2 || accepting.accepted_shares() < 2 {
            let job = next_real_job(&mut job_rx, "orthogonality job").await;
            nonce += 1;
            share_tx
                .send(share_for(&job, &format!("{nonce:08x}")))
                .await
                .expect("orthogonality: submit share");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(phase1.is_ok(), "phase 1 counters must land (nonce={nonce})");
    assert_eq!(rejecting.accepted_shares(), 0);
    assert!(
        rejecting.authorizations() >= 2,
        "orthogonality: the rejecting-but-writing pool stays LIVE and is \
         re-served promptly — work credit never lets it enter the dead path"
    );

    // Phase 2 — sample the dead pool's connection count, keep mining for
    // 3 s, and assert the probe/backoff ladder bounds its attempts. With
    // the 1 s cadence and per-pool backoff the dead pool can be probed at
    // most a couple of times in any 3 s window; an unladddered pool would
    // reconnect continuously.
    let connections_before = dead.connections();
    let phase2 = tokio::time::timeout(Duration::from_secs(15), async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            let job = match tokio::time::timeout(Duration::from_millis(500), job_rx.recv()).await
            {
                Ok(Some(job)) if !job.is_flush_only() => job,
                Ok(Some(_flush_only)) => continue,
                Ok(None) => break, // client stopped early
                Err(_quiet) => continue, // between teardown/reconnect — window ticks on
            };
            nonce += 1;
            if share_tx
                .send(share_for(&job, &format!("{nonce:08x}")))
                .await
                .is_err()
            {
                break;
            }
        }
    })
    .await;
    assert!(phase2.is_ok(), "phase 2 mining window");
    let growth = dead.connections() - connections_before;
    assert!(
        growth <= 3,
        "QR-01 orthogonality: the dead pool's attempts stay cadence/backoff \
         bounded (+{growth} in a 3 s window) while the group keeps mining"
    );

    drop(share_tx);
    tokio::time::timeout(Duration::from_secs(10), client_task)
        .await
        .expect("orthogonality client stop timeout")
        .expect("orthogonality client task");
    rejecting.stop();
    accepting.stop();
    dead.stop();
}

fn share_for(job: &dcentrald_stratum::types::JobTemplate, nonce: &str) -> ValidShare {
    ValidShare {
        work_generation: job.work_generation,
        pool_target_difficulty: job.pool_difficulty,
        worker_name: "quota.test.worker".to_string(),
        job_id: job.job_id.clone(),
        extranonce2: "00000000".to_string(),
        ntime: format!("{:08x}", job.ntime),
        nonce: nonce.to_string(),
        version_bits: None,
        version: job.version,
        achieved_difficulty: Some(1.0),
    }
}

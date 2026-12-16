//! W9.3 — broad-pool SV2 test harness.
//!
//! Drives `StratumV2Client` through the full Noise_NX handshake →
//! SetupConnection → Open*MiningChannel → first-job lifecycle against
//! two mock pool styles:
//!
//!  - **OCEAN-style** (Standard channels, no version rolling)
//!  - **DEMAND/SRI-style** (Extended channels, version-rolling allowed)
//!
//! W5.3 made V2 the auto-default protocol when an `sv2_url` is configured.
//! Before this test, the only end-to-end SV2 evidence was a single live
//! Braiins Pool session on 2026-03-20. This harness pins compatibility
//! with the broader pool ecosystem so a refactor of `noise.rs`,
//! `channel.rs`, or `client.rs` that breaks non-Braiins handshakes is
//! caught in CI on every PR — not by an operator the day they switch
//! pools.
//!
//! # Why integration tests
//!
//! `StratumV2Client::run_session_inner` is private. The only public
//! drive is `StratumV2Client::run`, which loops forever. We accept that
//! tradeoff: the test spawns the client task with `tokio::spawn`, waits
//! for the JobTemplate to come through `job_tx`, and then drops the
//! task handle (cancelling the spawned future). The mock pool writes
//! one job and closes the socket so the client's reconnect loop hits
//! `tokio::time::sleep(backoff)` while we move on to assertions.
//!
//! # Why feature-gated
//!
//! Compiled only with `--features mock-pool`. The mock pool harness is
//! a real EllSwift+ChaChaPoly server-side implementation, so it brings
//! ~zero extra binary cost (the `secp256k1` and `chacha20poly1305`
//! deps are already pulled in by `default = ["sv2", "jd"]`), but
//! gating it behind a feature ensures production sysupgrade builds
//! never link the deterministic-seed handshake helpers.

#![cfg(all(feature = "sv2", feature = "mock-pool"))]

use std::time::Duration;

use dcentrald_stratum::types::{
    DonationConfig, JobTemplate, PoolConfig, StratumConfig, StratumStatus, ValidShare,
};
use dcentrald_stratum::v2::test_server::{
    MockJdServer, MockPool, MockPoolBehavior, MockPoolOutcome, MockPoolStyle,
};
use dcentrald_stratum::StratumV2Client;
use tokio::sync::mpsc;

/// Build a minimal StratumConfig pointing at a single SV2 endpoint.
///
/// `sv2_url` is the only knob the client really cares about for V2 mode;
/// the V1 fallback fields are unreachable in this test because we never
/// call `run_auto_with_v1_fallback`.
fn build_sv2_config(sv2_addr: std::net::SocketAddr, version_rolling: bool) -> StratumConfig {
    let sv2_url = format!("stratum2+tcp://{}:{}", sv2_addr.ip(), sv2_addr.port());
    StratumConfig {
        v1_policy: Default::default(),
        pool1: PoolConfig {
            url: sv2_url.clone(),
            worker: "test.miner".into(),
            password: "x".into(),
            sv2_url: Some(sv2_url),
            protocol: Some("sv2".into()),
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
        donation: DonationConfig {
            enabled: false,
            percent: 0.0,
            pool_url: String::new(),
            worker: String::new(),
            password: String::new(),
            fallback_enabled: false,
            fallback_pool_url: String::new(),
            fallback_worker: String::new(),
            fallback_password: String::new(),
            cycle_duration_s: 3600,
        },
        version_rolling,
        version_rolling_mask: 0x1fff_e000,
        suggest_difficulty: None,
        hash_on_disconnect: false,
        experimental_sv2_ack: true,
        nominal_hashrate_ghs: 500.0,
        // Extended channel ↔ DEMAND/SRI; Standard channel ↔ OCEAN. We
        // reuse the version_rolling argument as the discriminator
        // because the two go together for these styles in practice.
        sv2_extended_channel: version_rolling,
        protocol: Some("sv2".into()),
        // Pool-failover robustness + anti-OOM cap fields (added to
        // StratumConfig after this test was first written). Literal values
        // mirror the production `default_*` fns in types.rs (the private
        // defaults aren't callable from this integration test). None of
        // these are exercised by the SV2 job/share round-trip below — they
        // only need to be present so the struct literal compiles. Keeping
        // them in lockstep with the production defaults avoids a silent
        // drift between the test fixture and shipped behavior.
        primary_return_stability_secs: 900,
        no_notify_failover_secs: 300,
        reject_rate_failover_pct: 0,
        reject_rate_failover_min_samples: 100,
        smart_failover_enabled: false,
        smart_failover_drive: false,
        honor_fractional_difficulty: false,
        sv2_max_inbound_frame_bytes: 1_048_576,
        v1_max_inbound_line_bytes: 65_536,
    }
}

/// Spawn `StratumV2Client::run` on a tokio task and return the
/// channels the test uses to observe handshake/channel/job progress.
///
/// We hold the JoinHandle so the caller can `.abort()` once the test
/// has its evidence, otherwise the client would loop forever. A
/// background drainer pulls every `StratumStatus` off `status_rx` and
/// drops it — if the client filled the buffered channel it would
/// otherwise block on `status_tx.send().await` and never deliver a
/// JobTemplate.
fn spawn_client(
    config: StratumConfig,
) -> (
    mpsc::Receiver<JobTemplate>,
    mpsc::Sender<ValidShare>,
    tokio::task::JoinHandle<()>,
) {
    let (job_tx, job_rx) = mpsc::channel::<JobTemplate>(8);
    let (share_tx, share_rx) = mpsc::channel::<ValidShare>(8);
    let (status_tx, mut status_rx) = mpsc::channel::<dcentrald_stratum::types::StratumStatus>(64);

    // Background status drainer — discards everything so the client's
    // status_tx.send() never blocks on a full channel.
    tokio::spawn(async move {
        while let Some(_status) = status_rx.recv().await {
            // Intentionally drop — the test asserts on JobTemplate
            // delivery, not status semantics.
        }
    });

    let client = StratumV2Client::new(config, 500.0, job_tx, share_rx, status_tx);
    let handle = tokio::spawn(async move {
        client.run().await;
    });

    (job_rx, share_tx, handle)
}

/// Like [`spawn_client`] but hands the caller the live `StratumStatus`
/// receiver instead of draining-and-dropping it, so a test can assert on
/// the statuses the client emits (e.g. `ShareAccepted`).
///
/// The status channel is generously buffered (256) so the client never
/// blocks on `status_tx.send()` in the window between spawn and the point
/// the test starts draining (it emits only a handful — `Connecting`, then
/// `Mining` on first job — before the share round-trip).
fn spawn_client_capturing(
    config: StratumConfig,
) -> (
    mpsc::Receiver<JobTemplate>,
    mpsc::Sender<ValidShare>,
    mpsc::Receiver<StratumStatus>,
    tokio::task::JoinHandle<()>,
) {
    let (job_tx, job_rx) = mpsc::channel::<JobTemplate>(8);
    let (share_tx, share_rx) = mpsc::channel::<ValidShare>(8);
    let (status_tx, status_rx) = mpsc::channel::<StratumStatus>(256);

    let client = StratumV2Client::new(config, 500.0, job_tx, share_rx, status_tx);
    let handle = tokio::spawn(async move {
        client.run().await;
    });

    (job_rx, share_tx, status_rx, handle)
}

/// Drain `status_rx` until a status matching `pred` arrives or `timeout`
/// elapses. Draining continuously keeps the client's `status_tx.send()`
/// from blocking on a full channel.
async fn await_status_matching<F>(
    status_rx: &mut mpsc::Receiver<StratumStatus>,
    timeout: Duration,
    label: &str,
    mut pred: F,
) -> StratumStatus
where
    F: FnMut(&StratumStatus) -> bool,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            panic!(
                "[{}] timed out after {:?} waiting for matching status",
                label, timeout
            );
        }
        match tokio::time::timeout(remaining, status_rx.recv()).await {
            Ok(Some(status)) => {
                if pred(&status) {
                    return status;
                }
                // Non-matching status — keep draining.
            }
            Ok(None) => panic!(
                "[{}] status channel closed before a matching status arrived",
                label
            ),
            Err(_) => panic!(
                "[{}] timed out after {:?} waiting for matching status",
                label, timeout
            ),
        }
    }
}

/// Assert NO `JobTemplate` is delivered within `window` — the client-side
/// proof that the session never reached mining (`reached_mining == false`).
///
/// A timeout (client still looping, no job) is success. A delivered job is
/// the failure this guards against. A closed channel (client task ended) is
/// also "no job" and accepted.
async fn assert_no_job(job_rx: &mut mpsc::Receiver<JobTemplate>, window: Duration, label: &str) {
    match tokio::time::timeout(window, job_rx.recv()).await {
        Ok(Some(_job)) => panic!(
            "[{}] expected NO job (auth reject) but a JobTemplate was delivered",
            label
        ),
        Ok(None) => { /* client task ended without a job — fine */ }
        Err(_) => { /* timed out with no job — the expected outcome */ }
    }
}

/// Assert the client makes it to the first JobTemplate within `timeout`.
async fn assert_first_job(
    job_rx: &mut mpsc::Receiver<JobTemplate>,
    timeout: Duration,
    style: &str,
) -> JobTemplate {
    match tokio::time::timeout(timeout, job_rx.recv()).await {
        Ok(Some(job)) => job,
        Ok(None) => panic!(
            "[{}] job channel closed before first JobTemplate arrived",
            style
        ),
        Err(_) => panic!(
            "[{}] timed out after {:?} waiting for first JobTemplate",
            style, timeout
        ),
    }
}

/// **OCEAN-style** broad-pool test.
///
/// OCEAN.xyz publishes Standard mining channels (no extended-channel
/// extranonce assignment, no work selection) and disables version
/// rolling on the pool side. Job delivery shape: `OpenStandardMiningChannel`
/// → `OpenStandardMiningChannelSuccess` → `SetNewPrevHash` → `NewMiningJob`.
///
/// Asserts:
///   1. Noise_NX handshake completes.
///   2. `OpenStandardMiningChannel` is the open frame the client sends.
///   3. `JobTemplate` arrives on `job_tx` with the expected version.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ocean_style_pool_completes_handshake_and_first_job() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let mut pool = MockPool::spawn(MockPoolStyle::Ocean)
        .await
        .expect("mock OCEAN-style pool failed to bind");
    let pool_addr = pool.addr;

    let config = build_sv2_config(pool_addr, /* version_rolling = */ false);
    let (mut job_rx, _share_tx, client_handle) = spawn_client(config);

    let job = assert_first_job(&mut job_rx, Duration::from_secs(15), "OCEAN").await;
    assert_eq!(job.version, 0x2000_0000, "OCEAN mock job version mismatch");

    let outcome = pool.await_outcome(Duration::from_secs(5)).await;
    client_handle.abort();
    let outcome = outcome.expect("OCEAN-style mock pool returned an error");
    assert_eq!(
        outcome,
        MockPoolOutcome::JobDelivered,
        "expected OCEAN-style flow to reach JobDelivered"
    );
}

/// **DEMAND/SRI-style** broad-pool test.
///
/// DEMAND and the Stratum Reference Implementation use Extended mining
/// channels with `version_rolling_allowed=true` and coinbase-split job
/// delivery (`coinbase_tx_prefix`/`coinbase_tx_suffix` + `merkle_path`).
/// Job delivery shape: `OpenExtendedMiningChannel` →
/// `OpenExtendedMiningChannelSuccess` → `SetNewPrevHash` →
/// `NewExtendedMiningJob`.
///
/// Asserts:
///   1. Noise_NX handshake completes.
///   2. `OpenExtendedMiningChannel` is the open frame the client sends
///      (gated by `sv2_extended_channel = true` in the config).
///   3. `JobTemplate` arrives on `job_tx` with the expected version-bits
///      and merkle-path data plumbed through the adapter.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn demand_sri_style_pool_completes_handshake_and_first_extended_job() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let mut pool = MockPool::spawn(MockPoolStyle::DemandSri)
        .await
        .expect("mock DEMAND/SRI-style pool failed to bind");
    let pool_addr = pool.addr;

    let config = build_sv2_config(pool_addr, /* version_rolling = */ true);
    let (mut job_rx, _share_tx, client_handle) = spawn_client(config);

    let job = assert_first_job(&mut job_rx, Duration::from_secs(15), "DEMAND/SRI").await;
    assert_eq!(
        job.version, 0x2000_0000,
        "DEMAND/SRI mock job version mismatch"
    );

    let outcome = pool.await_outcome(Duration::from_secs(5)).await;
    client_handle.abort();
    let outcome = outcome.expect("DEMAND/SRI-style mock pool returned an error");
    assert_eq!(
        outcome,
        MockPoolOutcome::JobDelivered,
        "expected DEMAND/SRI-style flow to reach JobDelivered"
    );
}

/// **Share-submit round-trip** — the back half of the SV2 lifecycle.
///
/// Drives an OCEAN-style (Standard channel) session all the way to a found
/// share: connect → Noise_NX handshake → SetupConnection → OpenStandard →
/// first job → **client submits a found nonce → pool decrypts a well-formed
/// `SubmitSharesStandard` → pool replies `SubmitSharesSuccess` → client emits
/// `StratumStatus::ShareAccepted`**.
///
/// Asserts:
///   1. The pool decrypted a `SubmitSharesStandard` (0x1a) carrying the exact
///      channel_id / nonce / ntime / version the dispatcher submitted — proof
///      the share bytes survived the encrypted transport intact.
///   2. The client surfaced the pool's success as `StratumStatus::ShareAccepted`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ocean_style_pool_accepts_submitted_share() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let mut pool =
        MockPool::spawn_with_behavior(MockPoolStyle::Ocean, MockPoolBehavior::JobThenShare)
            .await
            .expect("mock OCEAN-style pool failed to bind");
    let pool_addr = pool.addr;

    let config = build_sv2_config(pool_addr, /* version_rolling = */ false);
    let (mut job_rx, share_tx, mut status_rx, client_handle) = spawn_client_capturing(config);

    // 1. Wait for the first job — the channel is open by the time it arrives.
    let job = assert_first_job(&mut job_rx, Duration::from_secs(15), "OCEAN-share").await;
    assert_eq!(job.version, 0x2000_0000, "OCEAN mock job version mismatch");

    // 2. Push a found share. The hex fields mirror what the work dispatcher
    //    produces; the pool decodes them off the encrypted transport and
    //    echoes them back in MockPoolOutcome::ShareAccepted.
    let share = ValidShare {
        work_generation: job.work_generation,
        pool_target_difficulty: 1.0,
        worker_name: "test.miner".into(),
        job_id: "101".into(), // matches the OCEAN standard NewMiningJob id
        extranonce2: "00000000".into(),
        ntime: "6710a000".into(),
        nonce: "deadbeef".into(),
        version_bits: None,
        version: 0x2000_0000,
        achieved_difficulty: None,
    };
    share_tx.send(share).await.expect("share_tx send failed");

    // 3a. Pool-side proof: a well-formed SubmitSharesStandard with the exact
    //     bytes we submitted made it through the Noise transport.
    let outcome = pool
        .await_outcome(Duration::from_secs(10))
        .await
        .expect("OCEAN-style mock pool returned an error");
    match outcome {
        MockPoolOutcome::ShareAccepted {
            msg_type,
            channel_id,
            nonce,
            ntime,
            version,
            ..
        } => {
            assert_eq!(
                msg_type, 0x1a,
                "standard channel must submit SubmitSharesStandard (0x1a)"
            );
            assert_eq!(
                channel_id, 7,
                "client must echo the pool-assigned channel_id"
            );
            assert_eq!(nonce, 0xdead_beef, "submitted nonce corrupted in transit");
            assert_eq!(ntime, 0x6710_a000, "submitted ntime corrupted in transit");
            assert_eq!(
                version, 0x2000_0000,
                "submitted version corrupted in transit"
            );
        }
        other => panic!("expected ShareAccepted, got {:?}", other),
    }

    // 3b. Client-side proof: the pool's SubmitSharesSuccess surfaces as a
    //     StratumStatus::ShareAccepted.
    let status = await_status_matching(
        &mut status_rx,
        Duration::from_secs(10),
        "OCEAN-share",
        |s| matches!(s, StratumStatus::ShareAccepted { .. }),
    )
    .await;
    assert!(
        matches!(status, StratumStatus::ShareAccepted { .. }),
        "expected StratumStatus::ShareAccepted, got {:?}",
        status
    );

    client_handle.abort();
}

/// **Mid-session SetTarget** - pool target changes after mining has started.
///
/// Drives the encrypted session through first job delivery, then has the
/// mock pool send `SetTarget` before accepting a share. This pins the
/// client-side `DifficultyChanged` path e2e instead of only in the channel
/// unit tests.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ocean_style_pool_applies_mid_session_set_target_before_share_ack() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let mut pool = MockPool::spawn_with_behavior(
        MockPoolStyle::Ocean,
        MockPoolBehavior::JobThenSetTargetThenShare,
    )
    .await
    .expect("mock OCEAN-style SetTarget pool failed to bind");
    let pool_addr = pool.addr;

    let config = build_sv2_config(pool_addr, /* version_rolling = */ false);
    let (mut job_rx, share_tx, mut status_rx, client_handle) = spawn_client_capturing(config);

    let job = assert_first_job(&mut job_rx, Duration::from_secs(15), "OCEAN-settarget").await;
    assert_eq!(job.version, 0x2000_0000, "OCEAN mock job version mismatch");

    let status = await_status_matching(
        &mut status_rx,
        Duration::from_secs(10),
        "OCEAN-settarget",
        |s| matches!(s, StratumStatus::DifficultyChanged(diff) if (200.0..=300.0).contains(diff)),
    )
    .await;
    match status {
        StratumStatus::DifficultyChanged(diff) => {
            assert!(
                (200.0..=300.0).contains(&diff),
                "expected SetTarget difficulty around 256, got {diff}"
            );
        }
        other => panic!("expected DifficultyChanged from SetTarget, got {:?}", other),
    }

    let share = ValidShare {
        work_generation: job.work_generation,
        pool_target_difficulty: 1.0,
        worker_name: "test.miner".into(),
        job_id: "101".into(),
        extranonce2: "00000000".into(),
        ntime: "6710a000".into(),
        nonce: "feedcafe".into(),
        version_bits: None,
        version: 0x2000_0000,
        achieved_difficulty: None,
    };
    share_tx.send(share).await.expect("share_tx send failed");

    let outcome = pool
        .await_outcome(Duration::from_secs(10))
        .await
        .expect("OCEAN-style SetTarget mock pool returned an error");
    match outcome {
        MockPoolOutcome::ShareAccepted {
            msg_type,
            channel_id,
            nonce,
            ntime,
            version,
            ..
        } => {
            assert_eq!(
                msg_type, 0x1a,
                "standard channel must submit SubmitSharesStandard (0x1a)"
            );
            assert_eq!(
                channel_id, 7,
                "client must echo the pool-assigned channel_id"
            );
            assert_eq!(nonce, 0xfeed_cafe, "submitted nonce corrupted in transit");
            assert_eq!(ntime, 0x6710_a000, "submitted ntime corrupted in transit");
            assert_eq!(
                version, 0x2000_0000,
                "submitted version corrupted in transit"
            );
        }
        other => panic!("expected ShareAccepted after SetTarget, got {:?}", other),
    }

    let accepted = await_status_matching(
        &mut status_rx,
        Duration::from_secs(10),
        "OCEAN-settarget-share",
        |s| matches!(s, StratumStatus::ShareAccepted { .. }),
    )
    .await;
    assert!(
        matches!(accepted, StratumStatus::ShareAccepted { .. }),
        "expected StratumStatus::ShareAccepted, got {:?}",
        accepted
    );

    client_handle.abort();
}

/// **Share reject round-trip** - pool rejects a submitted share.
///
/// The mock pool decrypts a well-formed `SubmitSharesStandard`, replies
/// `SubmitSharesError`, and the client must surface it as
/// `StratumStatus::ShareRejected`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ocean_style_pool_rejects_submitted_share() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let mut pool =
        MockPool::spawn_with_behavior(MockPoolStyle::Ocean, MockPoolBehavior::JobThenShareReject)
            .await
            .expect("mock OCEAN-style reject pool failed to bind");
    let pool_addr = pool.addr;

    let config = build_sv2_config(pool_addr, /* version_rolling = */ false);
    let (mut job_rx, share_tx, mut status_rx, client_handle) = spawn_client_capturing(config);

    let job = assert_first_job(&mut job_rx, Duration::from_secs(15), "OCEAN-reject").await;
    assert_eq!(job.version, 0x2000_0000, "OCEAN mock job version mismatch");

    let share = ValidShare {
        work_generation: job.work_generation,
        pool_target_difficulty: 1.0,
        worker_name: "test.miner".into(),
        job_id: "101".into(),
        extranonce2: "00000000".into(),
        ntime: "6710a000".into(),
        nonce: "badc0ffe".into(),
        version_bits: None,
        version: 0x2000_0000,
        achieved_difficulty: None,
    };
    share_tx.send(share).await.expect("share_tx send failed");

    let outcome = pool
        .await_outcome(Duration::from_secs(10))
        .await
        .expect("OCEAN-style reject mock pool returned an error");
    match outcome {
        MockPoolOutcome::ShareRejected {
            msg_type,
            channel_id,
            nonce,
            ntime,
            version,
            reason,
            ..
        } => {
            assert_eq!(
                msg_type, 0x1a,
                "standard channel must submit SubmitSharesStandard (0x1a)"
            );
            assert_eq!(
                channel_id, 7,
                "client must echo the pool-assigned channel_id"
            );
            assert_eq!(nonce, 0xbadc_0ffe, "submitted nonce corrupted in transit");
            assert_eq!(ntime, 0x6710_a000, "submitted ntime corrupted in transit");
            assert_eq!(
                version, 0x2000_0000,
                "submitted version corrupted in transit"
            );
            assert_eq!(reason, "mock-share-rejected");
        }
        other => panic!("expected ShareRejected, got {:?}", other),
    }

    let rejected = await_status_matching(
        &mut status_rx,
        Duration::from_secs(10),
        "OCEAN-reject",
        |s| {
            matches!(
                s,
                StratumStatus::ShareRejected { error_msg, .. }
                    if error_msg == "mock-share-rejected"
            )
        },
    )
    .await;
    match rejected {
        StratumStatus::ShareRejected {
            error_code,
            error_msg,
            ..
        } => {
            assert_eq!(error_code, -1);
            assert_eq!(error_msg, "mock-share-rejected");
        }
        other => panic!("expected StratumStatus::ShareRejected, got {:?}", other),
    }

    client_handle.abort();
}

/// **Auth/setup reject** - the negative path.
///
/// The mock pool completes the Noise_NX handshake, then replies
/// `SetupConnectionError` instead of `SetupConnectionSuccess`. The client
/// must refuse to open a mining channel and exit the session cleanly
/// (its `reached_mining` stays false).
///
/// Asserts:
///   1. Pool-side: the client disconnected after the error WITHOUT sending an
///      `Open*MiningChannel` (`MockPoolOutcome::AuthRejected`).
///   2. Client-side: no `JobTemplate` was ever delivered - the session never
///      reached mining.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_reject_pool_never_opens_channel_and_client_exits_clean() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let mut pool =
        MockPool::spawn_with_behavior(MockPoolStyle::Ocean, MockPoolBehavior::AuthReject)
            .await
            .expect("mock auth-reject pool failed to bind");
    let pool_addr = pool.addr;

    let config = build_sv2_config(pool_addr, /* version_rolling = */ false);
    // `_status_rx` is held (not dropped) so the client never blocks on a full
    // status channel during its reconnect/backoff loop.
    let (mut job_rx, _share_tx, _status_rx, client_handle) = spawn_client_capturing(config);

    // 1. Pool-side proof: handshake completed, SetupConnectionError sent, and
    //    the client tore the session down without opening a channel.
    let outcome = pool
        .await_outcome(Duration::from_secs(15))
        .await
        .expect("auth-reject mock pool returned an error");
    assert_eq!(
        outcome,
        MockPoolOutcome::AuthRejected,
        "expected the client to refuse to open a channel after SetupConnectionError"
    );

    // 2. Client-side proof: no job ever reached the dispatcher — reached_mining
    //    stayed false and the session exited into reconnect/backoff.
    assert_no_job(&mut job_rx, Duration::from_secs(2), "auth-reject").await;

    client_handle.abort();
}

/// Cross-style smoke check: both pool styles in sequence on the same
/// tokio runtime. Catches global state leaks (e.g. a static mut in the
/// secp256k1 crate) that wouldn't show in the per-style tests.
///
/// Regression note (CI-10, 2026-07-04): the historical OCEAN-1 timeout
/// was a harness bug, not protocol behavior. The test destructured the
/// share sender as `_`, dropping it immediately; the client then shut down
/// its session before the first job. Keep both share senders alive until
/// each client task is aborted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_pool_styles_back_to_back() {
    // OCEAN first
    let mut ocean = MockPool::spawn(MockPoolStyle::Ocean)
        .await
        .expect("OCEAN bind");
    let cfg_ocean = build_sv2_config(ocean.addr, false);
    let (mut job_rx_ocean, _share_tx_ocean, h_ocean) = spawn_client(cfg_ocean);
    let _ = assert_first_job(&mut job_rx_ocean, Duration::from_secs(15), "OCEAN-1").await;
    let _ = ocean.await_outcome(Duration::from_secs(5)).await;
    h_ocean.abort();

    // DEMAND/SRI second
    let mut demand = MockPool::spawn(MockPoolStyle::DemandSri)
        .await
        .expect("DEMAND bind");
    let cfg_demand = build_sv2_config(demand.addr, true);
    let (mut job_rx_demand, _share_tx_demand, h_demand) = spawn_client(cfg_demand);
    let _ = assert_first_job(&mut job_rx_demand, Duration::from_secs(15), "DEMAND-2").await;
    let _ = demand.await_outcome(Duration::from_secs(5)).await;
    h_demand.abort();
}

// ===========================================================================
//  (F5) — SV2 Tier-0 core scenarios (S1–S8 core subset, E3 §4.1).
// S1–S4 are the eight original tests above (kept byte-compatible). Below:
// S5 disconnect/reconnect (drop / Reconnect request / Noise-garble), the
// S5 stale-share correctness guard, S9-lite JD Coinbase-only negotiate
// against the persistent JD session, and the S3/S4 share-path parity pin.
// ===========================================================================

/// Build the same minimal SV2 config as [`build_sv2_config`] but with the
/// legacy `hash_on_disconnect` bool set — the S5 scenarios assert the client
/// honors it as the keep-last-job log note while reconnecting (G2 parity).
fn build_sv2_config_hash_on_disconnect(
    sv2_addr: std::net::SocketAddr,
    version_rolling: bool,
) -> StratumConfig {
    let mut config = build_sv2_config(sv2_addr, version_rolling);
    config.hash_on_disconnect = true;
    config
}

/// **S5a — mid-session TCP drop → jittered reconnect → channel reopen →
/// fresh job → accepted share.**
///
/// The mock pool accepts TWO connections: the first delivers job 101 then
/// dies mid-stream; the client must reconnect (V1-identical jittered
/// backoff), re-handshake Noise from scratch, re-open the standard channel,
/// and mine job 111. The share on 111 must reach the pool intact.
///
/// `hash_on_disconnect=true` exercises the G2 keep-last-job note path: the
/// dispatcher is never flushed, so the ASIC pipeline never goes idle across
/// the reconnect window.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sv2_mid_session_drop_reconnects_and_resumes_mining() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let mut pool = MockPool::spawn_with_behavior(
        MockPoolStyle::Ocean,
        MockPoolBehavior::JobThenDropReconnectShare,
    )
    .await
    .expect("mock drop-reconnect pool failed to bind");
    let pool_addr = pool.addr;

    let config = build_sv2_config_hash_on_disconnect(pool_addr, /* version_rolling = */ false);
    let (mut job_rx, share_tx, mut status_rx, client_handle) = spawn_client_capturing(config);

    // Session 1: first job arrives, then the pool kills the stream.
    let job1 = assert_first_job(&mut job_rx, Duration::from_secs(15), "S5a-drop").await;
    assert_eq!(job1.version, 0x2000_0000);

    // The client must surface the disconnect (hash-on-disconnect window).
    let _ = await_status_matching(
        &mut status_rx,
        Duration::from_secs(10),
        "S5a-disconnect",
        |s| {
            matches!(
                s,
                StratumStatus::StateChanged(dcentrald_stratum::types::StratumState::Disconnected)
            )
        },
    )
    .await;

    // Session 2: the client reconnects with jittered backoff (≤ ~1.25 s at
    // the first doubling) and mines the FRESH job (id 111, not 101).
    let job2 = assert_first_job(&mut job_rx, Duration::from_secs(15), "S5a-resume").await;
    assert_eq!(job2.version, 0x2000_0000);

    let share = ValidShare {
        work_generation: job2.work_generation,
        pool_target_difficulty: 1.0,
        worker_name: "test.miner".into(),
        job_id: "111".into(), // session-2 job id (101 + 10*session_index)
        extranonce2: "00000000".into(),
        ntime: "6710a000".into(),
        nonce: "51515151".into(),
        version_bits: None,
        version: 0x2000_0000,
        achieved_difficulty: None,
    };
    share_tx.send(share).await.expect("share_tx send failed");

    let outcome = pool
        .await_outcome(Duration::from_secs(15))
        .await
        .expect("drop-reconnect mock pool returned an error");
    match outcome {
        MockPoolOutcome::ReconnectRecovered {
            sessions,
            msg_type,
            channel_id,
            job_id,
            nonce,
            ..
        } => {
            assert_eq!(sessions, 2, "exactly two pool connections expected");
            assert_eq!(msg_type, 0x1a, "standard channel submits 0x1a");
            assert_eq!(channel_id, 7, "client echoes the pool channel_id");
            assert_eq!(job_id, 111, "share must reference the FRESH session-2 job");
            assert_eq!(nonce, 0x5151_5151);
        }
        other => panic!("expected ReconnectRecovered, got {:?}", other),
    }

    let accepted = await_status_matching(
        &mut status_rx,
        Duration::from_secs(10),
        "S5a-share-ack",
        |s| matches!(s, StratumStatus::ShareAccepted { .. }),
    )
    .await;
    assert!(matches!(accepted, StratumStatus::ShareAccepted { .. }));

    client_handle.abort();
}

/// **S7-lite — Noise MAC tamper mid-stream: decrypt failure must fail the
/// session into the reconnect loop, never panic, never resync.**
///
/// Session 1 ends with 22 bytes of raw garbage where the next encrypted
/// header belongs. Session 2 proves the client recovered: fresh handshake,
/// fresh job, accepted share.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sv2_noise_garbage_mid_stream_reconnects_without_panic() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let mut pool = MockPool::spawn_with_behavior(
        MockPoolStyle::Ocean,
        MockPoolBehavior::JobThenGarbleReconnectShare,
    )
    .await
    .expect("mock garble-reconnect pool failed to bind");
    let pool_addr = pool.addr;

    let config = build_sv2_config(pool_addr, /* version_rolling = */ false);
    let (mut job_rx, share_tx, _status_rx, client_handle) = spawn_client_capturing(config);

    let _job1 = assert_first_job(&mut job_rx, Duration::from_secs(15), "S7-garble-1").await;
    let job2 = assert_first_job(&mut job_rx, Duration::from_secs(15), "S7-garble-2").await;

    let share = ValidShare {
        work_generation: job2.work_generation,
        pool_target_difficulty: 1.0,
        worker_name: "test.miner".into(),
        job_id: "111".into(),
        extranonce2: "00000000".into(),
        ntime: "6710a000".into(),
        nonce: "0badc0de".into(),
        version_bits: None,
        version: 0x2000_0000,
        achieved_difficulty: None,
    };
    share_tx.send(share).await.expect("share_tx send failed");

    let outcome = pool
        .await_outcome(Duration::from_secs(15))
        .await
        .expect("garble-reconnect mock pool returned an error");
    match outcome {
        MockPoolOutcome::ReconnectRecovered {
            sessions, job_id, ..
        } => {
            assert_eq!(sessions, 2);
            assert_eq!(job_id, 111);
        }
        other => panic!("expected ReconnectRecovered, got {:?}", other),
    }

    client_handle.abort();
}

/// **S5b — pool-initiated `Reconnect` honored.**
///
/// Session 1: job 101, then the pool sends `Reconnect` (common 0x04)
/// redirecting to this same endpoint. The client must surface
/// `StratumStatus::ReconnectRequested`, end the session, and reconnect.
/// Session 2: job 111 + accepted share.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sv2_pool_reconnect_request_is_honored_and_mining_resumes() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let mut pool = MockPool::spawn_with_behavior(
        MockPoolStyle::Ocean,
        MockPoolBehavior::JobThenReconnectRequestShare,
    )
    .await
    .expect("mock reconnect-request pool failed to bind");
    let pool_addr = pool.addr;

    let config = build_sv2_config(pool_addr, /* version_rolling = */ false);
    let (mut job_rx, share_tx, mut status_rx, client_handle) = spawn_client_capturing(config);

    let _job1 = assert_first_job(&mut job_rx, Duration::from_secs(15), "S5b-1").await;

    // The pool's Reconnect must surface to the daemon.
    let requested = await_status_matching(
        &mut status_rx,
        Duration::from_secs(10),
        "S5b-reconnect-requested",
        |s| matches!(s, StratumStatus::ReconnectRequested { .. }),
    )
    .await;
    match &requested {
        StratumStatus::ReconnectRequested { host, port, .. } => {
            assert_eq!(host, "127.0.0.1");
            assert_eq!(*port, pool_addr.port());
        }
        other => panic!("expected ReconnectRequested, got {:?}", other),
    }

    // Session 2 resumes mining on fresh work.
    let job2 = assert_first_job(&mut job_rx, Duration::from_secs(15), "S5b-2").await;

    let share = ValidShare {
        work_generation: job2.work_generation,
        pool_target_difficulty: 1.0,
        worker_name: "test.miner".into(),
        job_id: "111".into(),
        extranonce2: "00000000".into(),
        ntime: "6710a000".into(),
        nonce: "600df00d".into(),
        version_bits: None,
        version: 0x2000_0000,
        achieved_difficulty: None,
    };
    share_tx.send(share).await.expect("share_tx send failed");

    let outcome = pool
        .await_outcome(Duration::from_secs(15))
        .await
        .expect("reconnect-request mock pool returned an error");
    match outcome {
        MockPoolOutcome::ReconnectRecovered {
            sessions, job_id, ..
        } => {
            assert_eq!(sessions, 2);
            assert_eq!(job_id, 111);
        }
        other => panic!("expected ReconnectRecovered, got {:?}", other),
    }

    client_handle.abort();
}

/// **S5 correctness guard — a share for a PRIOR session's job is dropped
/// client-side on an extended channel.**
///
/// Session 1 delivers extended job 202, then dies. Session 2 delivers 212.
/// A share found against 202 while disconnected cannot be valid on the new
/// channel: it must NEVER reach the wire (the previous fallback of
/// submitting it as `SubmitSharesStandard` on an extended channel was
/// protocol-invalid). The very first wire share the pool sees must be the
/// 212 one, as `SubmitSharesExtended` (0x1b).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sv2_stale_share_for_prior_session_job_is_dropped_client_side() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let mut pool = MockPool::spawn_with_behavior(
        MockPoolStyle::DemandSri,
        MockPoolBehavior::JobThenDropReconnectShare,
    )
    .await
    .expect("mock extended drop-reconnect pool failed to bind");
    let pool_addr = pool.addr;

    let config = build_sv2_config_hash_on_disconnect(pool_addr, /* version_rolling = */ true);
    let (mut job_rx, share_tx, _status_rx, client_handle) = spawn_client_capturing(config);

    // Session 1: extended job 202, pool dies mid-stream.
    let job1 = assert_first_job(&mut job_rx, Duration::from_secs(15), "S5c-1").await;
    // Session 2: extended job 212.
    let job2 = assert_first_job(&mut job_rx, Duration::from_secs(15), "S5c-2").await;

    let stale = ValidShare {
        work_generation: job1.work_generation,
        pool_target_difficulty: 1.0,
        worker_name: "test.miner".into(),
        job_id: "202".into(), // prior session's job
        extranonce2: "00000000".into(),
        ntime: "6710a000".into(),
        nonce: "abadba11".into(),
        version_bits: None,
        version: 0x2000_0000,
        achieved_difficulty: None,
    };
    share_tx
        .send(stale)
        .await
        .expect("stale share_tx send failed");

    let fresh = ValidShare {
        work_generation: job2.work_generation,
        pool_target_difficulty: 1.0,
        worker_name: "test.miner".into(),
        job_id: "212".into(), // session-2 job
        extranonce2: "00000000".into(),
        ntime: "6710a000".into(),
        nonce: "facefeed".into(),
        version_bits: None,
        version: 0x2000_0000,
        achieved_difficulty: None,
    };
    share_tx
        .send(fresh)
        .await
        .expect("fresh share_tx send failed");

    // The pool reads exactly ONE wire share (the stale one never arrived);
    // it must be the 212 share as SubmitSharesExtended.
    let outcome = pool
        .await_outcome(Duration::from_secs(15))
        .await
        .expect("extended drop-reconnect mock pool returned an error");
    match outcome {
        MockPoolOutcome::ReconnectRecovered {
            sessions,
            msg_type,
            job_id,
            nonce,
            ..
        } => {
            assert_eq!(sessions, 2);
            assert_eq!(
                msg_type, 0x1b,
                "extended-channel shares must be SubmitSharesExtended"
            );
            assert_eq!(job_id, 212, "the FIRST wire share is the fresh one");
            assert_eq!(nonce, 0xface_feed);
        }
        other => panic!("expected ReconnectRecovered, got {:?}", other),
    }

    client_handle.abort();
}

/// **S9-lite — JD Coinbase-only negotiate, end to end on loopback.**
///
/// Drives the REAL persistent JD session (`JdClient::run_persistent_session`,
/// G8) against the mock TP+JDS pair, and the REAL mining client against a
/// DEMAND/SRI-style extended pool that answers `SetCustomMiningJob`:
///
///   TP stream + JDS token (persistent session, no poll window)
///     → `CustomJobCandidate` published on the watch feed
///     → mining client sends `SetCustomMiningJob` carrying the granted token
///     → pool replies `SetCustomMiningJobSuccess` (job 301)
///     → client injects the custom job into the ASIC pipeline
///     → share on 301 submitted as `SubmitSharesExtended` (fixed extranonce)
///     → `SubmitSharesSuccess` → `StratumStatus::ShareAccepted`.
///
/// Asserts the wire token equals one the mock JDS actually granted (G9
/// discipline: the token on the wire is a FRESH grant, never re-used).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jd_coinbase_only_persistent_session_negotiates_custom_job_e2e() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    // 1. Mock TP + JDS endpoints.
    let mut jd = MockJdServer::spawn()
        .await
        .expect("mock JD endpoints failed to bind");

    // 2. Persistent JD session feeding a watch channel.
    let jd_config = dcentrald_stratum::v2::jd::JdConfig {
        enabled: true,
        mode: dcentrald_stratum::v2::jd::JdMode::CoinbaseOnly,
        template_provider_url: format!("sv2+tcp://{}", jd.tp_addr),
        job_declarator_url: format!("sv2+tcp://{}", jd.jds_addr),
        ..Default::default()
    };
    let (jd_status_tx, jd_status_rx) =
        tokio::sync::watch::channel(dcentrald_stratum::v2::jd::JdStatus::default());
    let jd_supervisor = tokio::spawn(async move {
        dcentrald_stratum::v2::jd::JdClient::new(jd_config)
            .run_persistent_session(jd_status_tx)
            .await;
    });

    // Wait until the persistent session published a candidate (event-driven,
    // no poll window).
    let mut jd_ready_rx = jd_status_rx.clone();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        if tokio::time::Instant::now() >= deadline {
            panic!("[S9-lite] JD persistent session never published a candidate");
        }
        if jd_ready_rx.borrow_and_update().custom_job_candidate_ready {
            break;
        }
        if jd_ready_rx.changed().await.is_err() {
            panic!("[S9-lite] JD status watch closed before candidate ready");
        }
    }

    // 3. Extended-channel mining pool that accepts the custom job.
    let mut pool = MockPool::spawn_with_behavior(
        MockPoolStyle::DemandSri,
        MockPoolBehavior::ExtendedCustomJobThenShare,
    )
    .await
    .expect("mock extended custom-job pool failed to bind");
    let pool_addr = pool.addr;

    let config = build_sv2_config(pool_addr, /* version_rolling = */ true);
    let (job_tx, mut job_rx) = mpsc::channel::<JobTemplate>(8);
    let (share_tx, share_rx) = mpsc::channel::<ValidShare>(8);
    let (status_tx, mut status_rx) = mpsc::channel::<StratumStatus>(256);

    let client = StratumV2Client::new(config, 500.0, job_tx, share_rx, status_tx)
        .with_job_declaration_status_rx(jd_status_rx);
    let client_handle = tokio::spawn(async move {
        client.run().await;
    });

    // 4. First pool-issued extended job arrives (202).
    let job1 = assert_first_job(&mut job_rx, Duration::from_secs(15), "S9-pool-job").await;
    assert_eq!(job1.version, 0x2000_0000);

    // 5. Wait for the pool-accepted custom job (301) to be INJECTED into
    //    the mining pipeline — the client only routes shares for accepted
    //    custom jobs, so submitting before the injection would race the
    //    stale-share guard.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let custom_job = loop {
        if tokio::time::Instant::now() >= deadline {
            panic!("[S9-lite] the accepted custom job (301) was never injected");
        }
        match tokio::time::timeout(
            deadline.saturating_duration_since(tokio::time::Instant::now()),
            job_rx.recv(),
        )
        .await
        {
            Ok(Some(j)) if j.job_id == "301" => break j,
            Ok(Some(_)) => continue,
            Ok(None) => panic!("[S9-lite] job channel closed before custom job injection"),
            Err(_) => panic!("[S9-lite] timed out waiting for custom job 301"),
        }
    };

    // 6. Submit a share for the pool-accepted custom job (301).
    let share = ValidShare {
        work_generation: custom_job.work_generation,
        pool_target_difficulty: 1.0,
        worker_name: "test.miner".into(),
        job_id: "301".into(), // SetCustomMiningJobSuccess job id
        extranonce2: "00000000".into(),
        ntime: "6710a000".into(),
        nonce: "c0debabe".into(),
        version_bits: None,
        version: 0x2000_0000,
        achieved_difficulty: None,
    };
    share_tx.send(share).await.expect("share_tx send failed");

    // 6. Pool-side proof: the custom job carried a real JDS grant and the
    //    share was an extended submit on job 301 with the fixed extranonce.
    let outcome = pool
        .await_outcome(Duration::from_secs(20))
        .await
        .expect("extended custom-job mock pool returned an error");
    match outcome {
        MockPoolOutcome::CustomJobNegotiated {
            channel_id,
            request_id,
            pool_job_id,
            mining_job_token,
            share_msg_type,
            share_job_id,
            share_extranonce_len,
            ..
        } => {
            assert_eq!(
                channel_id, 13,
                "custom job declared on the extended channel"
            );
            assert!(request_id > 0);
            assert_eq!(pool_job_id, 301);
            assert_eq!(
                share_msg_type, 0x1b,
                "custom-job shares are extended submits"
            );
            assert_eq!(share_job_id, 301);

            // G9: the token on the wire must be one the JDS granted.
            let mut granted = Vec::new();
            while let Ok((_, token)) = jd.grants_rx.try_recv() {
                granted.push(token);
            }
            assert!(
                granted.contains(&mining_job_token),
                "SetCustomMiningJob token {:?} was never granted by the JDS (grants: {:?})",
                String::from_utf8_lossy(&mining_job_token),
                granted
                    .iter()
                    .map(|t| String::from_utf8_lossy(t).to_string())
                    .collect::<Vec<_>>()
            );

            // The mock extended channel assigns extranonce_size=4; the
            // client's fixed custom-job extranonce round-trips intact.
            assert_eq!(share_extranonce_len, 4);
        }
        other => panic!("expected CustomJobNegotiated, got {:?}", other),
    }

    // 7. Client-side proof: the pool's SubmitSharesSuccess surfaces as
    //    ShareAccepted (the custom-job injection was already proven in 5).
    let accepted = await_status_matching(
        &mut status_rx,
        Duration::from_secs(10),
        "S9-share-ack",
        |s| matches!(s, StratumStatus::ShareAccepted { .. }),
    )
    .await;
    assert!(matches!(accepted, StratumStatus::ShareAccepted { .. }));

    client_handle.abort();
    jd_supervisor.abort();
}

/// Lower-case hex of a byte slice (local helper — the `hex` crate is not a
/// dev-dependency of this test target).
fn to_hex_str(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// **jd-blockfound — the daemon-side block-found producer, end-to-end through
/// the REAL mining client (jd-blockfound lane, 2026-10-13).**
///
/// The full receipt → validation → producer → propagation chain on the REAL
/// session pair, with NO component mocked:
///
///   ASIC share on the pool-accepted custom job (301)
///     → `StratumV2Client` share branch routes it (SubmitSharesExtended)
///     → the daemon-side block-found producer (`v2::jd_block_found`) re-proves
///       the exact 80-byte header against the template's network target
///     → winner ⇒ ONE `StratumStatus::Sv2JdBlockFound` on the status bus +
///       ONE `PushSolution` (JDP 0x60) into the JD session ingress
///     → the persistent JD session forwards it to the mock JDS, which
///       records the parsed frame (`solutions_rx`).
///
/// The mock TP scripts an easy network target (`nbits = 0x207f_ffff` ⇒
/// target ≈ 2^255) so a winning nonce is found deterministically in a few
/// tries; the share target stays accept-all, so the pool still sees + acks
/// the share (share accounting and block submission are separate paths).
///
/// Negative + exactly-once pins at the end: a re-sent (duplicate) winning
/// share must produce NEITHER a second JDS solution NOR a second status
/// event.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jd_blockfound_winning_custom_job_share_produces_push_solution_e2e() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    // 1. Mock TP + JDS with an easy network target.
    let mut jd = MockJdServer::spawn_with_nbits(0x207f_ffff)
        .await
        .expect("mock JD endpoints failed to bind");

    // 2. Persistent JD session WITH the PushSolution ingress attached (the
    //    daemon wiring: session owns the receiver).
    let jd_config = dcentrald_stratum::v2::jd::JdConfig {
        enabled: true,
        mode: dcentrald_stratum::v2::jd::JdMode::CoinbaseOnly,
        template_provider_url: format!("sv2+tcp://{}", jd.tp_addr),
        job_declarator_url: format!("sv2+tcp://{}", jd.jds_addr),
        ..Default::default()
    };
    let (jd_status_tx, jd_status_rx) =
        tokio::sync::watch::channel(dcentrald_stratum::v2::jd::JdStatus::default());
    let (solution_tx, solution_rx) = mpsc::channel::<dcentrald_stratum::v2::jd::PushSolution>(16);
    let jd_supervisor = tokio::spawn(async move {
        dcentrald_stratum::v2::jd::JdClient::new(jd_config)
            .with_solution_rx(solution_rx)
            .run_persistent_session(jd_status_tx)
            .await;
    });

    // 3. Wait for the declared candidate.
    let mut jd_ready_rx = jd_status_rx.clone();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        if tokio::time::Instant::now() >= deadline {
            panic!("[jd-blockfound] JD persistent session never published a candidate");
        }
        if jd_ready_rx.borrow_and_update().custom_job_candidate_ready {
            break;
        }
        if jd_ready_rx.changed().await.is_err() {
            panic!("[jd-blockfound] JD status watch closed before candidate ready");
        }
    }

    // 4. Extended pool + mining client carrying the ingress PRODUCING half
    //    (the daemon wiring: router/client owns the sender).
    let mut pool = MockPool::spawn_with_behavior(
        MockPoolStyle::DemandSri,
        MockPoolBehavior::ExtendedCustomJobThenShare,
    )
    .await
    .expect("mock extended custom-job pool failed to bind");
    let pool_addr = pool.addr;

    let config = build_sv2_config(pool_addr, /* version_rolling = */ true);
    let (job_tx, mut job_rx) = mpsc::channel::<JobTemplate>(8);
    let (share_tx, share_rx) = mpsc::channel::<ValidShare>(8);
    let (status_tx, mut status_rx) = mpsc::channel::<StratumStatus>(256);

    let client = StratumV2Client::new(config, 500.0, job_tx, share_rx, status_tx)
        .with_job_declaration_status_rx(jd_status_rx)
        .with_jd_solution_tx(solution_tx);
    let client_handle = tokio::spawn(async move {
        client.run().await;
    });

    let _job1 = assert_first_job(&mut job_rx, Duration::from_secs(15), "jd-bf-pool-job").await;

    // 5. Wait for the pool-accepted custom job (301) to be injected — the
    //    injected JobTemplate carries the EXACT merkle_root/prev_hash/nbits
    //    the producer will re-prove against.
    let custom_job = 'wait_custom_job: loop {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            if tokio::time::Instant::now() >= deadline {
                panic!("[jd-blockfound] the accepted custom job (301) was never injected");
            }
            match tokio::time::timeout(
                deadline.saturating_duration_since(tokio::time::Instant::now()),
                job_rx.recv(),
            )
            .await
            {
                Ok(Some(j)) if j.job_id == "301" => break 'wait_custom_job j,
                Ok(Some(_)) => continue,
                Ok(None) => panic!("[jd-blockfound] job channel closed before 301"),
                Err(_) => panic!("[jd-blockfound] timed out waiting for custom job 301"),
            }
        }
    };
    assert_eq!(custom_job.nbits, 0x207f_ffff, "the easy network target");
    assert_eq!(custom_job.version, 0x2000_0000);

    // 6. Find a nonce that provably meets the NETWORK target for the exact
    //    header the producer will re-assemble (same discipline: big-endian
    //    reversed double-SHA256 vs nbits_to_target).
    const NTIME: u32 = 0x6710_a000;
    let nbits = custom_job.nbits;
    let target = dcentrald_stratum::v1::difficulty::nbits_to_target(nbits);
    let mut winning_nonce = None;
    let mut block_hash_display = None;
    for nonce in 0u32..100_000 {
        let mut header = [0u8; 80];
        header[0..4].copy_from_slice(&custom_job.version.to_le_bytes());
        header[4..36].copy_from_slice(&custom_job.prev_block_hash);
        header[36..68].copy_from_slice(&custom_job.merkle_root);
        header[68..72].copy_from_slice(&NTIME.to_le_bytes());
        header[72..76].copy_from_slice(&nbits.to_le_bytes());
        header[76..80].copy_from_slice(&nonce.to_le_bytes());
        let mut hash = dcentrald_stratum::work::double_sha256(&header);
        hash.reverse();
        if dcentrald_stratum::v1::difficulty::meets_target(&hash, &target) {
            winning_nonce = Some(nonce);
            block_hash_display = Some(hash);
            break;
        }
    }
    let winning_nonce =
        winning_nonce.expect("a winning nonce exists within 100k tries at target ~2^255");
    let expected_block_hash = block_hash_display.expect("winning hash");

    // 7. Submit the winning share through the real client (receipt →
    //    validation → producer → propagation).
    let share = ValidShare {
        work_generation: custom_job.work_generation,
        pool_target_difficulty: 1.0,
        worker_name: "test.miner".into(),
        job_id: "301".into(),
        extranonce2: "00000000".into(),
        ntime: format!("{NTIME:08x}"),
        nonce: format!("{winning_nonce:08x}"),
        version_bits: None,
        version: 0x2000_0000,
        achieved_difficulty: None,
    };
    share_tx.send(share.clone()).await.expect("share_tx send");

    // 8. The pool still got its extended submit (share accounting is
    //    independent of block submission).
    let outcome = pool
        .await_outcome(Duration::from_secs(20))
        .await
        .expect("extended custom-job mock pool returned an error");
    match &outcome {
        MockPoolOutcome::CustomJobNegotiated {
            share_msg_type,
            share_job_id,
            share_nonce,
            ..
        } => {
            assert_eq!(
                *share_msg_type, 0x1b,
                "custom-job shares are extended submits"
            );
            assert_eq!(*share_job_id, 301);
            assert_eq!(*share_nonce, winning_nonce);
        }
        other => panic!("expected CustomJobNegotiated, got {:?}", other),
    }

    // 9. Pool-side JDS proof: EXACTLY ONE PushSolution arrived, byte-parsed,
    //    carrying the winning header fields and the full extranonce
    //    (channel prefix || the 4-byte fixed custom-job extranonce).
    let solution = tokio::time::timeout(Duration::from_secs(10), jd.solutions_rx.recv())
        .await
        .expect("the JDS never received the PushSolution")
        .expect("mock JDS solutions channel closed");
    assert_eq!(solution.nonce, winning_nonce);
    assert_eq!(solution.ntime, NTIME);
    assert_eq!(solution.nbits, nbits);
    assert_eq!(solution.version, 0x2000_0000);
    assert_eq!(solution.prev_hash, custom_job.prev_block_hash);
    let mut expected_extranonce = custom_job.extranonce1.clone();
    expected_extranonce.extend_from_slice(&[0u8; 4]);
    assert_eq!(
        solution.extranonce, expected_extranonce,
        "PushSolution.extranonce must be the full prefix||fixed coinbase span"
    );

    // 10. Status-bus proof: exactly one Sv2JdBlockFound with the exact
    //     block hash (display order) and job refs.
    let status = await_status_matching(
        &mut status_rx,
        Duration::from_secs(10),
        "jd-bf-status",
        |s| matches!(s, StratumStatus::Sv2JdBlockFound { .. }),
    )
    .await;
    match status {
        StratumStatus::Sv2JdBlockFound {
            job_id,
            template_id,
            block_hash_hex,
            nonce,
            ntime,
            nbits,
            extranonce_hex,
            ..
        } => {
            assert_eq!(job_id, 301);
            assert_eq!(template_id, 7, "the mock TP's template");
            assert_eq!(block_hash_hex, to_hex_str(&expected_block_hash));
            assert_eq!(nonce, winning_nonce);
            assert_eq!(ntime, NTIME);
            assert_eq!(nbits, 0x207f_ffff);
            assert_eq!(extranonce_hex, to_hex_str(&expected_extranonce));
        }
        other => panic!("expected Sv2JdBlockFound, got {:?}", other),
    }

    // 11. Exactly-once pin: a replayed duplicate winning share must produce
    //     NEITHER a second JDS solution NOR a second status event.
    share_tx.send(share).await.expect("duplicate share send");
    if let Ok(Some(extra)) =
        tokio::time::timeout(Duration::from_millis(750), jd.solutions_rx.recv()).await
    {
        panic!("duplicate winning share produced a SECOND PushSolution: {extra:?}");
    }
    if let Ok(Some(extra)) =
        tokio::time::timeout(Duration::from_millis(750), status_rx.recv()).await
    {
        if matches!(extra, StratumStatus::Sv2JdBlockFound { .. }) {
            panic!("duplicate winning share produced a SECOND Sv2JdBlockFound status");
        }
    }

    client_handle.abort();
    jd_supervisor.abort();
}

/// **S3/S4 parity pin — SV2 adapter templates flow through the SAME
/// ADR-0009 share pipeline as V1 (big-endian `meets_target` law).**
///
/// E3 census (wave6/e3-sv2-exit.md, "Already-closed"): SV2 jobs go through
/// `adapter::*_to_job_template` into the same `JobTemplate` the dispatcher
/// consumes, and every engine validates through
/// `share_pipeline::validate_full_header`. This test pins that STRUCTURAL
/// claim from the outside: both adapter outputs (standard + extended) are
/// valid inputs to the shared validator, and the validator's big-endian
/// target comparison accepts exactly the hashes it should for both — no
/// protocol-specific share-validation path exists.
#[test]
fn sv2_adapter_templates_flow_through_the_shared_adr0009_share_pipeline() {
    use dcentrald_stratum::share_pipeline;
    use dcentrald_stratum::v2::adapter::{self, ExtendedJobAssembly};
    use dcentrald_stratum::v2::types::{NewMiningJob, SetNewPrevHash};

    // Loose target: leading 0x00 byte ⇒ ~1/256 of all hashes meet it, so a
    // short deterministic nonce scan finds both a meeting and a
    // non-meeting header quickly.
    let mut share_target = [0xFFu8; 32];
    share_target[0] = 0x00;

    let standard = adapter::sv2_to_job_template(
        &NewMiningJob {
            channel_id: 7,
            job_id: 101,
            future_job: false,
            version: 0x2000_0000,
            merkle_root: [0x55u8; 32],
        },
        &SetNewPrevHash {
            channel_id: 7,
            job_id: 101,
            prev_hash: [0x42u8; 32],
            min_ntime: 1_730_000_000,
            nbits: 0x1d00_ffff,
        },
        7,
        &[0xDE, 0xAD],
        0,
        share_target,
    );
    let extended = adapter::extended_job_to_job_template(ExtendedJobAssembly {
        job_id: 202,
        version: 0x2000_0000,
        version_rolling_allowed: true,
        prev_hash: [0x99u8; 32],
        nbits: 0x1d00_ffff,
        ntime: 1_730_001_000,
        coinbase_tx_prefix: &[0xCA, 0xFE, 0xBA, 0xBE],
        coinbase_tx_suffix: &[0xDE, 0xAD, 0xBE, 0xEF],
        merkle_path: &[const { [0x11u8; 32] }, const { [0x22u8; 32] }],
        extranonce_prefix: &[0xDE, 0xAD],
        extranonce: &[0, 0, 0, 0],
        version_mask: 0x1fff_e000,
        share_target,
    });

    // The two adapter paths must produce distinct, well-formed merkle roots
    // (the extended one is derived from coinbase + merkle path).
    assert_ne!(standard.merkle_root, extended.merkle_root);
    assert_eq!(standard.share_target, share_target);
    assert_eq!(extended.share_target, share_target);
    assert!(extended.pool_difficulty >= 1.0);
    assert!(standard.pool_difficulty >= 1.0);

    for template in [&standard, &extended] {
        // 80-byte header exactly as the dispatcher/dispatched ASICs see it:
        // version || prev_hash || merkle_root || ntime || nbits || nonce.
        let mut base = [0u8; 80];
        base[0..4].copy_from_slice(&template.version.to_le_bytes());
        base[4..36].copy_from_slice(&template.prev_block_hash);
        base[36..68].copy_from_slice(&template.merkle_root);
        base[68..72].copy_from_slice(&template.ntime.to_le_bytes());
        base[72..76].copy_from_slice(&template.nbits.to_le_bytes());

        let mut meeting: Option<[u8; 80]> = None;
        let mut failing: Option<[u8; 80]> = None;
        for nonce in 0u32..65_536 {
            let mut header = base;
            header[76..80].copy_from_slice(&nonce.to_le_bytes());
            let hash = share_pipeline::double_sha256(&header);
            // The big-endian meets-target law EXACTLY as
            // `validate_full_header` applies it: the double-SHA output is
            // byte-REVERSED (Bitcoin little-endian convention) before the
            // lexicographic comparison against the big-endian target.
            let mut hash_be = [0u8; 32];
            for i in 0..32 {
                hash_be[i] = hash[31 - i];
            }
            let meets = hash_be <= share_target;
            if meets && meeting.is_none() {
                meeting = Some(header);
            } else if !meets && failing.is_none() {
                failing = Some(header);
            }
            if meeting.is_some() && failing.is_some() {
                break;
            }
        }
        let meeting = meeting.expect("no meeting nonce found in 65 536 tries");
        let failing = failing.expect("no failing nonce found in 65 536 tries");

        assert!(
            share_pipeline::validate_full_header(&meeting, &share_target),
            "SV2 template share target must accept a meeting hash through the SHARED validator"
        );
        assert!(
            !share_pipeline::validate_full_header(&failing, &share_target),
            "SV2 template share target must reject a non-meeting hash through the SHARED validator"
        );
    }
}

/// **S8 — Auto fallback parity: SV2 dead → V1 backup → share accepted on V1.**
///
/// The shipped SV2 failover story (ADJ-3): Auto mode with a dead SV2
/// endpoint must land on the unmodified V1 client against the V1 backup
/// (`pool1.url`) and keep mining — shares flow and are accepted on V1.
/// This is the e2e half of the S8 scenario; the retry-after ladder (30 min
/// → 4 h escalation + deterministic jitter) and the SV2-recovery reset are
/// pinned by the existing unit tests
/// (`test_auto_retry_interval_grows_and_caps`,
/// `test_auto_retry_interval_resets_after_sv2_mining_success`) and the
/// V1-side holdoff semantics by the `run_until_sv2_retry` unit tests in
/// `src/v1/client.rs` — none of those are re-proven here.
///
/// Asserts:
///   1. `AutoFallbackStateChanged { active: true, retry_after_s: 1800 }`
///      surfaces after exactly the 2-pre-mining-failure threshold.
///   2. A V1 `JobTemplate` arrives on the SAME `job_tx` channel the SV2
///      client owns (the daemon/dispatcher sees one continuous work feed).
///   3. A share submitted on that job is accepted by the V1 pool
///      (`SubmitShares` → pool `true` → `StratumStatus::ShareAccepted`).
#[cfg(feature = "mock-pool")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sv2_auto_mode_falls_back_to_v1_backup_and_accepts_share_on_v1() {
    use dcentrald_stratum::v1::mock_pool::{MockV1Pool, MockV1PoolHandle};

    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    // 1. Live V1 backup pool (subscribe/authorize/notify/submit happy path).
    let (v1_addr, v1_pool) = MockV1Pool::spawn()
        .await
        .expect("V1 backup mock pool failed to bind");

    // 2. Dead SV2 endpoint: a loopback port that refuses connections
    //    (bind a listener, read the port, drop it — nothing is listening
    //    afterwards, so TCP connect fails immediately, twice, which is
    //    exactly the AUTO_V2_TO_V1_FALLBACK_THRESHOLD=2 early-failure path).
    let dead_sv2_port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("dead-port bind");
        let port = listener.local_addr().expect("dead-port addr").port();
        drop(listener);
        port
    };

    // Exercise the direct retry client with an acknowledged SV2 selection
    // and a V1 retry endpoint in pool1.url.
    let mut config = build_sv2_config(v1_addr, /* version_rolling = */ false);
    config.pool1.url = MockV1PoolHandle::url(v1_addr);
    config.pool1.sv2_url = Some(format!("stratum2+tcp://127.0.0.1:{}", dead_sv2_port));
    config.pool1.protocol = Some("sv2".into());
    config.protocol = Some("auto".into());

    let (job_tx, mut job_rx) = mpsc::channel::<JobTemplate>(8);
    let (share_tx, share_rx) = mpsc::channel::<ValidShare>(8);
    let (status_tx, mut status_rx) = mpsc::channel::<StratumStatus>(256);
    let client = StratumV2Client::new(config, 500.0, job_tx, share_rx, status_tx);
    let client_handle = tokio::spawn(async move {
        client.run_auto_with_v1_fallback().await;
    });

    // 4. Fallback activates with the first-ladder retry interval (1800 s).
    let fallback = await_status_matching(
        &mut status_rx,
        Duration::from_secs(20),
        "S8-fallback-active",
        |s| {
            matches!(
                s,
                StratumStatus::AutoFallbackStateChanged { active: true, .. }
            )
        },
    )
    .await;
    match &fallback {
        StratumStatus::AutoFallbackStateChanged {
            active,
            retry_after_s,
            reason,
        } => {
            assert!(*active, "fallback must be active");
            // First-ladder base is 1800 s + a deterministic URL-derived
            // jitter offset (45 s x 5 buckets, auto_retry_jitter_secs) —
            // assert the base plus jitter band, not a single value.
            assert!(
                (1800..2025).contains(retry_after_s),
                "first-ladder retry interval must be base 1800 s + jitter band, got {}",
                retry_after_s
            );
            assert_eq!(reason, "sv2_early_failures");
        }
        other => panic!("expected AutoFallbackStateChanged, got {:?}", other),
    }

    // 5. The V1 backup's job flows through the SAME work channel.
    let job = assert_first_job(&mut job_rx, Duration::from_secs(10), "S8-v1-job").await;

    // 6. A share on that job is submitted to the V1 pool and accepted.
    share_tx
        .send(ValidShare {
            work_generation: job.work_generation,
            pool_target_difficulty: job.pool_difficulty,
            worker_name: "test.miner".into(),
            job_id: job.job_id.clone(),
            extranonce2: "00000000".into(),
            ntime: format!("{:08x}", job.ntime),
            nonce: "00000001".into(),
            version_bits: None,
            version: job.version,
            achieved_difficulty: Some(1.0),
        })
        .await
        .expect("share_tx send failed");

    // Pool-side proof: the V1 pool really accepted the submit.
    tokio::time::timeout(Duration::from_secs(10), async {
        while v1_pool.accepted_shares() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("V1 backup pool must accept the submitted share");

    // Client-side proof: acceptance surfaces on the same status feed.
    let accepted = await_status_matching(
        &mut status_rx,
        Duration::from_secs(10),
        "S8-share-accepted",
        |s| matches!(s, StratumStatus::ShareAccepted { .. }),
    )
    .await;
    assert!(matches!(accepted, StratumStatus::ShareAccepted { .. }));
    assert!(v1_pool
        .requests()
        .iter()
        .any(|r| r.contains("mining.submit")));

    // The retry-after window (1800 s) is still open — the client stays on
    // V1 (does NOT spin back to the dead SV2 endpoint inside this test's
    // lifetime). Pinned by ladder unit tests; asserted here only by the
    // absence of a second Connecting-to-SV2 burst, which we do not wait for.
    client_handle.abort();
}

async fn assert_accounting_script(style: MockPoolStyle, extended: bool) {
    let mut pool = MockPool::spawn_with_behavior(style, MockPoolBehavior::JobThenAccountingScript)
        .await
        .expect("bind accounting mock");
    let config = build_sv2_config(pool.addr, extended);
    let (mut jobs, shares, mut statuses, client) = spawn_client_capturing(config);
    let job = assert_first_job(&mut jobs, Duration::from_secs(15), "accounting").await;
    let make_share = |nonce: u32| ValidShare {
        work_generation: job.work_generation,
        pool_target_difficulty: job.pool_difficulty,
        worker_name: "test.miner".into(),
        job_id: job.job_id.clone(),
        extranonce2: "00000000".into(),
        ntime: format!("{:08x}", job.ntime),
        nonce: format!("{:08x}", nonce),
        version_bits: None,
        version: job.version,
        achieved_difficulty: None,
    };
    for nonce in 1..=2 {
        shares.send(make_share(nonce)).await.unwrap();
    }
    let barrier = tokio::time::timeout(Duration::from_secs(15), async {
        while let Some(status) = statuses.recv().await {
            match status {
                StratumStatus::ShareAccepted { .. }
                | StratumStatus::ShareRejected { .. }
                | StratumStatus::RollingAcceptanceUpdated { .. } => {
                    panic!("malformed responses changed counters after two actual sends");
                }
                StratumStatus::DifficultyChanged(value) if value > 100.0 && value < 150.0 => {
                    return true
                }
                _ => {}
            }
        }
        false
    })
    .await
    .expect("two-send malformed-response barrier timeout");
    assert!(barrier, "missing ordered two-send barrier");
    for nonce in 3..=6 {
        shares.send(make_share(nonce)).await.unwrap();
    }
    let mut accepted_targets = Vec::new();
    let mut accepted_job_ids = Vec::new();
    let mut rejected_job_ids = Vec::new();
    let mut rolling = None;
    let mut observed_legacy_fallback = None;
    tokio::time::timeout(Duration::from_secs(15), async {
        while let Some(status) = statuses.recv().await {
            match status {
                StratumStatus::ShareAccepted {
                    job_id,
                    pool_target_difficulty,
                    achieved_difficulty,
                    meta,
                } => {
                    accepted_job_ids.push(job_id);
                    accepted_targets.push(pool_target_difficulty);
                    assert_eq!(achieved_difficulty, None);
                    assert!(meta.is_none());
                }
                StratumStatus::ShareRejected { job_id, .. } => rejected_job_ids.push(job_id),
                StratumStatus::RollingAcceptanceUpdated {
                    accepted, total, ..
                } => rolling = Some((accepted, total)),
                StratumStatus::DifficultyChanged(value) if value > 4000.0 => break,
                StratumStatus::DifficultyChanged(value) if value > 200.0 && value < 300.0 => {
                    assert!(
                        accepted_targets.is_empty(),
                        "infeasible prefix must not accept work"
                    );
                    assert!(
                        rejected_job_ids.is_empty(),
                        "infeasible prefix must not reject actual sends"
                    );
                    assert_eq!(rolling, None, "infeasible prefix must not update counters");
                    observed_legacy_fallback = Some(value);
                }
                _ => {}
            }
        }
    })
    .await
    .expect("accounting barrier timeout");
    assert_eq!(
        pool.await_outcome(Duration::from_secs(5)).await.unwrap(),
        MockPoolOutcome::AccountingScript { shares_received: 6 }
    );
    client.abort();
    let _ = client.await;
    assert_eq!(accepted_targets.len(), 5);
    assert_eq!(accepted_targets[..3], [32.0, 32.0, 4.0]);
    assert_eq!(Some(accepted_targets[3]), observed_legacy_fallback);
    assert!(observed_legacy_fallback.is_some());
    assert_eq!(accepted_targets[4], 8.0);
    let expected_job_id = job.job_id.as_str();
    assert_ne!(expected_job_id, "0");
    assert_eq!(
        accepted_job_ids,
        [expected_job_id, "", expected_job_id, expected_job_id, expected_job_id],
        "only the acknowledged endpoint has a known job in a batch"
    );
    assert_eq!(rejected_job_ids, [expected_job_id]);
    assert_eq!(rolling, Some((5, 6)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standard_client_accounting_conserves_actual_sends_across_ack_matrix() {
    assert_accounting_script(MockPoolStyle::Ocean, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn extended_client_accounting_conserves_actual_sends_across_ack_matrix() {
    assert_accounting_script(MockPoolStyle::DemandSri, true).await;
}

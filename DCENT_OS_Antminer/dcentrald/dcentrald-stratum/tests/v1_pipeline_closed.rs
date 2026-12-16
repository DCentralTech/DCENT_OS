//! Real loopback regressions for V1 producer closure. No HAL or target code.
//! These are integration tests deliberately using the normal (non-cfg(test))
//! library backoff, rather than its 100ms unit-test backoff floor.

#[path = "../../dcentrald/tests/f04_oracle/bitcoin_oracle.rs"]
mod bitcoin_oracle;

use dcentrald_stratum::{
    DonationConfig, JobTemplate, PoolConfig, PoolFailoverStatus, StratumConfig, StratumStatus,
    StratumV1Client, ValidShare,
};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

const IO_LIMIT: Duration = Duration::from_secs(5);
const STOP_LIMIT: Duration = Duration::from_secs(3);
const WORKER: &str = "dcent.pipeline-stop";
const F04_JOB: &str = "dcent-genesis-0";
const F04_NTIME: &str = "495fab29";

fn config_for(addr: SocketAddr) -> StratumConfig {
    let mut donation = DonationConfig::default();
    donation.enabled = false;
    StratumConfig {
        v1_policy: Default::default(),
        pool1: PoolConfig {
            url: format!("stratum+tcp://{addr}"),
            worker: WORKER.to_string(),
            password: "x".to_string(),
            sv2_url: None,
            protocol: None,
            sv2_mining_dialect: Default::default(),
            split_bps: None,
            quota: None,
        },
        pool2: None,
        pool3: None,
        routing_mode: "failover".to_string(),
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
        donation,
        version_rolling: false,
        version_rolling_mask: dcentrald_stratum::types::default_version_rolling_mask(),
        suggest_difficulty: None,
        hash_on_disconnect: true,
        experimental_sv2_ack: false,
        nominal_hashrate_ghs: 13_500.0,
        sv2_extended_channel: false,
        protocol: None,
    }
}

/// Abort+join is failure cleanup only. A test passes only for the Ok(normal
/// JoinHandle return) branch, never because its runtime dropped a live task.
async fn finish<T>(task: &mut JoinHandle<T>, limit: Duration) -> Result<T, String> {
    match tokio::time::timeout(limit, &mut *task).await {
        Ok(result) => result.map_err(|error| format!("task did not return normally: {error}")),
        Err(_) => {
            task.abort();
            let cleanup = task.await;
            Err(format!(
                "task exceeded {limit:?}; abort+join cleanup={:?}",
                cleanup.err()
            ))
        }
    }
}

fn status_drain(
    mut statuses: mpsc::Receiver<StratumStatus>,
) -> (mpsc::UnboundedReceiver<PoolFailoverStatus>, JoinHandle<()>) {
    let (events, received) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        while let Some(status) = statuses.recv().await {
            if let StratumStatus::PoolFailoverUpdated(failover) = status {
                if failover.event == "reconnect_backoff" {
                    let _ = events.send(failover);
                }
            }
        }
    });
    (received, task)
}

#[derive(Debug)]
struct PoolObservation {
    requests: Vec<Value>,
    eof: bool,
    second_connection: bool,
}

fn require_peer_eof_budget(remaining: u64) -> Result<(), String> {
    if remaining == 0 {
        Err("read limit exhausted; peer EOF is unproved".to_string())
    } else {
        Ok(())
    }
}

#[tokio::test]
async fn eof_oracle_refuses_take_exhaustion_and_accepts_real_peer_shutdown() {
    let (stream, mut peer) = tokio::io::duplex(16);
    peer.write_all(b"{}\n").await.unwrap();
    let mut limited = BufReader::new(stream.take(3)).lines();
    assert_eq!(limited.next_line().await.unwrap().as_deref(), Some("{}"));
    assert!(limited.next_line().await.unwrap().is_none());
    assert!(require_peer_eof_budget(limited.get_ref().get_ref().limit()).is_err());
    // peer is still alive and has not been shut down: that None was only Take.
    let (stream, mut real_peer) = tokio::io::duplex(16);
    real_peer.write_all(b"{}\n").await.unwrap();
    real_peer.shutdown().await.unwrap();
    let mut limited = BufReader::new(stream.take(4)).lines();
    assert_eq!(limited.next_line().await.unwrap().as_deref(), Some("{}"));
    assert!(limited.next_line().await.unwrap().is_none());
    assert_eq!(limited.get_ref().get_ref().limit(), 1);
    require_peer_eof_budget(limited.get_ref().get_ref().limit()).unwrap();
}

async fn no_second_connection(listener: &TcpListener) -> Result<bool, String> {
    match tokio::time::timeout(Duration::from_millis(200), listener.accept()).await {
        Err(_) => Ok(false),
        Ok(Ok((_stream, _))) => Ok(true),
        Ok(Err(error)) => Err(format!("listener observation failed: {error}")),
    }
}

async fn silent_handshake(
    listener: TcpListener,
    ready: oneshot::Sender<()>,
) -> Result<PoolObservation, String> {
    let (socket, _) = listener.accept().await.map_err(|error| error.to_string())?;
    let (reader, mut writer) = socket.into_split();
    let mut lines = BufReader::new(reader.take(65_536)).lines();
    let mut requests = Vec::new();
    let mut ready = Some(ready);
    let mut subscribe = false;
    let mut authorize = false;
    while let Some(line) = lines.next_line().await.map_err(|error| error.to_string())? {
        let request: Value = serde_json::from_str(&line).map_err(|error| error.to_string())?;
        subscribe |= request["method"] == "mining.subscribe";
        authorize |= request["method"] == "mining.authorize";
        requests.push(request);
        if subscribe && authorize {
            if let Some(ready) = ready.take() {
                ready
                    .send(())
                    .map_err(|_| "handshake observer lost readiness".to_string())?;
            }
        }
        if requests.len() > 16 {
            return Err("unexpected repeated handshake traffic".to_string());
        }
        // Deliberately no subscribe/authorize response. EOF must result from
        // producer closure, not a pool timeout or this server dropping first.
    }
    if !subscribe || !authorize {
        return Err("EOF before real subscribe+authorize readiness".to_string());
    }
    require_peer_eof_budget(lines.get_ref().get_ref().limit())?;
    writer.shutdown().await.map_err(|error| error.to_string())?;
    let second_connection = no_second_connection(&listener).await?;
    Ok(PoolObservation {
        requests,
        eof: true,
        second_connection,
    })
}

async fn dropped_handshake(
    listener: TcpListener,
    ready: oneshot::Sender<()>,
    client_stopped: oneshot::Receiver<()>,
) -> Result<PoolObservation, String> {
    let (socket, _) = listener.accept().await.map_err(|error| error.to_string())?;
    let (reader, mut writer) = socket.into_split();
    let mut lines = BufReader::new(reader.take(65_536)).lines();
    let line = lines
        .next_line()
        .await
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "connection closed before actual handshake request".to_string())?;
    let request: Value = serde_json::from_str(&line).map_err(|error| error.to_string())?;
    if !matches!(
        request["method"].as_str(),
        Some("mining.subscribe" | "mining.configure")
    ) {
        return Err("first connection did not exercise handshake".to_string());
    }
    ready
        .send(())
        .map_err(|_| "backoff observer lost readiness".to_string())?;
    writer.shutdown().await.map_err(|error| error.to_string())?;
    drop(writer);
    drop(lines);
    // Keep the listener alive until after the awaited client termination.
    // A retry which queued while the client was stopping remains observable.
    client_stopped
        .await
        .map_err(|_| "client stop observation was lost".to_string())?;
    let second_connection = no_second_connection(&listener).await?;
    Ok(PoolObservation {
        requests: vec![request],
        eof: false,
        second_connection,
    })
}

#[tokio::test]
async fn producer_closed_before_connect_returns_without_socket_or_reconnect() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (jobs, _job_rx) = mpsc::channel(8);
    let (shares, share_rx) = mpsc::channel(8);
    let (statuses, status_rx) = mpsc::channel(128);
    let (_events, mut status_task) = status_drain(status_rx);
    let client = StratumV1Client::new(
        config_for(listener.local_addr().unwrap()),
        jobs,
        share_rx,
        statuses,
    );
    let stats = client.stats();
    drop(shares);
    let mut task = tokio::spawn(client.run());
    let client_result = finish(&mut task, Duration::from_millis(500)).await;
    let status_result = finish(&mut status_task, Duration::from_secs(1)).await;
    let accepted = no_second_connection(&listener).await;
    assert!(client_result.is_ok(), "{client_result:?}");
    assert!(status_result.is_ok(), "{status_result:?}");
    assert_eq!(
        accepted.unwrap(),
        false,
        "preclosed producer attempted TCP connect"
    );
    let stats = stats.lock().await;
    assert_eq!(
        (
            stats.shares_submitted,
            stats.shares_accepted,
            stats.shares_rejected,
            stats.shares_unresolved
        ),
        (0, 0, 0, 0)
    );
}

#[tokio::test]
async fn producer_closed_during_silent_handshake_fins_and_returns_without_retry() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (ready_tx, ready_rx) = oneshot::channel();
    let mut server = tokio::spawn(async move {
        tokio::time::timeout(IO_LIMIT, silent_handshake(listener, ready_tx))
            .await
            .map_err(|_| "silent handshake server deadline".to_string())?
    });
    let (jobs, _job_rx) = mpsc::channel(8);
    let (shares, share_rx) = mpsc::channel(8);
    let (statuses, status_rx) = mpsc::channel(128);
    let (_events, mut status_task) = status_drain(status_rx);
    let client = StratumV1Client::new(config_for(addr), jobs, share_rx, statuses);
    let mut task = tokio::spawn(client.run());
    let readiness = tokio::time::timeout(Duration::from_secs(2), ready_rx).await;
    drop(shares);
    let client_result = finish(&mut task, STOP_LIMIT).await;
    let server_result = finish(&mut server, IO_LIMIT).await;
    let status_result = finish(&mut status_task, Duration::from_secs(1)).await;
    assert!(
        matches!(readiness, Ok(Ok(()))),
        "actual subscribe+authorize not observed: {readiness:?}"
    );
    assert!(client_result.is_ok(), "{client_result:?}");
    assert!(status_result.is_ok(), "{status_result:?}");
    let observed = server_result.unwrap().unwrap();
    assert!(observed.eof);
    assert!(!observed.second_connection);
    assert!(observed
        .requests
        .iter()
        .any(|value| value["method"] == "mining.subscribe"));
    assert!(observed
        .requests
        .iter()
        .any(|value| value["method"] == "mining.authorize"));
    assert!(!observed
        .requests
        .iter()
        .any(|value| value["method"] == "mining.submit"));
}

#[tokio::test]
async fn producer_closed_after_real_disconnect_cancels_backoff_without_second_socket() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (ready_tx, ready_rx) = oneshot::channel();
    let (stopped_tx, stopped_rx) = oneshot::channel();
    let mut server = tokio::spawn(async move {
        tokio::time::timeout(IO_LIMIT, dropped_handshake(listener, ready_tx, stopped_rx))
            .await
            .map_err(|_| "backoff server deadline".to_string())?
    });
    let (jobs, _job_rx) = mpsc::channel(8);
    let (shares, share_rx) = mpsc::channel(8);
    let (statuses, status_rx) = mpsc::channel(128);
    let (mut events, mut status_task) = status_drain(status_rx);
    let client = StratumV1Client::new(config_for(addr), jobs, share_rx, statuses);
    let mut task = tokio::spawn(client.run());
    let readiness = tokio::time::timeout(Duration::from_secs(2), ready_rx).await;
    let backoff = tokio::time::timeout(Duration::from_secs(2), events.recv()).await;
    drop(shares);
    // Normal integration-library backoff is >=750ms on this first failure.
    // This completion must precede it; EOF is intentionally server-originated
    // here, unlike the client-originated EOF asserted by the handshake test.
    let client_result = finish(&mut task, Duration::from_millis(500)).await;
    let _ = stopped_tx.send(());
    let server_result = finish(&mut server, IO_LIMIT).await;
    let status_result = finish(&mut status_task, Duration::from_secs(1)).await;
    assert!(
        matches!(readiness, Ok(Ok(()))),
        "first real request absent: {readiness:?}"
    );
    let event = backoff.unwrap().expect("backoff event channel ended");
    assert_eq!(event.event, "reconnect_backoff");
    assert_eq!(event.consecutive_failures, 1);
    assert!(
        event.backoff_ms >= 750,
        "unit-test backoff accidentally used"
    );
    assert!(client_result.is_ok(), "{client_result:?}");
    assert!(status_result.is_ok(), "{status_result:?}");
    let observed = server_result.unwrap().unwrap();
    assert_eq!(observed.requests.len(), 1);
    assert!(!observed.second_connection);
}

fn f04_coinbase1() -> String {
    format!("0100000001{}ffffffff4d", "00".repeat(32))
}

fn f04_coinbase2() -> &'static str {
    concat!(
        "1d010445",
        "5468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e20",
        "6272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73",
        "ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909",
        "a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000"
    )
}

fn f04_header(nonce: u32) -> bitcoin_oracle::BlockHeader {
    let merkle = bitcoin_oracle::stratum_coinbase_hash(
        &hex::decode(f04_coinbase1()).unwrap(),
        &[0x04, 0xff, 0xff],
        &[0],
        &hex::decode(f04_coinbase2()).unwrap(),
    );
    bitcoin_oracle::BlockHeader {
        version: 1,
        prev_hash: [0; 32],
        merkle_root: merkle,
        timestamp: 1_231_006_505,
        nbits: 0x1d00_ffff,
        nonce,
    }
}

fn valid_f04_submit(value: &Value) -> bool {
    let Some(params) = value["params"].as_array() else {
        return false;
    };
    if value["method"] != "mining.submit"
        || params.len() != 5
        || params[0] != WORKER
        || params[1] != F04_JOB
        || params[2] != "00"
        || params[3] != F04_NTIME
    {
        return false;
    }
    let Some(nonce) = params[4].as_str().filter(|nonce| nonce.len() == 8) else {
        return false;
    };
    let Ok(nonce) = u32::from_str_radix(nonce, 16) else {
        return false;
    };
    let mut pool_target = [0xff; 32];
    pool_target[..4].fill(0);
    f04_header(nonce).display_hash() <= pool_target
}

async fn authorized_f04_pool(
    listener: TcpListener,
    accepted: oneshot::Sender<Value>,
) -> Result<PoolObservation, String> {
    let (socket, _) = listener.accept().await.map_err(|error| error.to_string())?;
    let (reader, mut writer) = socket.into_split();
    let mut lines = BufReader::new(reader.take(65_536)).lines();
    let mut requests = Vec::new();
    let mut accepted = Some(accepted);
    while let Some(line) = lines.next_line().await.map_err(|error| error.to_string())? {
        let request: Value = serde_json::from_str(&line).map_err(|error| error.to_string())?;
        let method = request["method"]
            .as_str()
            .ok_or_else(|| "method absent".to_string())?;
        let result = match method {
            "mining.configure" => json!({"version-rolling": false}),
            "mining.subscribe" => json!([[], "04ffff", 1]),
            "mining.authorize" => json!(request["params"][0] == WORKER),
            // The real client always sends this opportunistic Bitmain
            // extension after subscribe/authorize. Acknowledge only this
            // known method; unknown protocol traffic still refuses the test.
            "mining.extranonce.subscribe" => json!(true),
            "mining.submit" => json!(valid_f04_submit(&request)),
            _ => return Err(format!("unexpected method {method}")),
        };
        let response = json!({"id":request["id"], "result":result, "error":null});
        writer
            .write_all(format!("{response}\n").as_bytes())
            .await
            .map_err(|error| error.to_string())?;
        if method == "mining.authorize" {
            let difficulty = json!({"id":null, "method":"mining.set_difficulty", "params":[1]});
            let notify = json!({"id":null, "method":"mining.notify", "params":[
                F04_JOB, "00".repeat(32), f04_coinbase1(), f04_coinbase2(), [],
                "00000001", "1d00ffff", F04_NTIME, true
            ]});
            writer
                .write_all(format!("{difficulty}\n{notify}\n").as_bytes())
                .await
                .map_err(|error| error.to_string())?;
        }
        if method == "mining.submit" {
            if !valid_f04_submit(&request) {
                return Err("actual wire submit failed independent F04 oracle".to_string());
            }
            accepted
                .take()
                .ok_or_else(|| "duplicate submit".to_string())?
                .send(request.clone())
                .map_err(|_| "submit observer lost readiness".to_string())?;
        }
        requests.push(request);
        if requests.len() > 16 {
            return Err("unexpected repeated pool traffic".to_string());
        }
    }
    if accepted.is_some() {
        return Err("EOF before accepted F04 submit".to_string());
    }
    require_peer_eof_budget(lines.get_ref().get_ref().limit())?;
    writer.shutdown().await.map_err(|error| error.to_string())?;
    let second_connection = no_second_connection(&listener).await?;
    Ok(PoolObservation {
        requests,
        eof: true,
        second_connection,
    })
}

#[tokio::test]
async fn authorized_stop_serializes_independent_valid_share_accounts_ack_and_fins() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (accepted_tx, accepted_rx) = oneshot::channel();
    let mut server = tokio::spawn(async move {
        tokio::time::timeout(IO_LIMIT, authorized_f04_pool(listener, accepted_tx))
            .await
            .map_err(|_| "authorized F04 server deadline".to_string())?
    });
    let (jobs, mut job_rx) = mpsc::channel::<JobTemplate>(8);
    let (shares, share_rx) = mpsc::channel(8);
    let (statuses, status_rx) = mpsc::channel(128);
    let (_events, mut status_task) = status_drain(status_rx);
    let client = StratumV1Client::new(config_for(addr), jobs, share_rx, statuses);
    let stats = client.stats();
    let mut task = tokio::spawn(client.run());
    // Capture setup failures as data, then always close producer and join
    // all three tasks before any assertion may panic.
    let queued: Result<(), String> = async {
        let job = tokio::time::timeout(Duration::from_secs(2), job_rx.recv())
            .await
            .map_err(|_| "real notification deadline".to_string())?
            .ok_or_else(|| "job channel ended".to_string())?;
        let mut expected_target = [0xff; 32];
        expected_target[..4].fill(0);
        if job.job_id != F04_JOB
            || job.extranonce1 != [0x04, 0xff, 0xff]
            || job.extranonce2_size != 1
            || job.version != 1
            || job.ntime != 1_231_006_505
            || job.nbits != 0x1d00_ffff
            || job.prev_block_hash != [0; 32]
            || job.coinbase1 != hex::decode(f04_coinbase1()).unwrap()
            || job.coinbase2 != hex::decode(f04_coinbase2()).unwrap()
            || !job.merkle_branches.is_empty()
            || !job.clean_jobs
            || job.share_target != expected_target
            || job.pool_difficulty != 1.0
        {
            return Err("actual job does not match independent fixture".to_string());
        }
        let nonce = 2_083_236_893;
        if hex::encode(f04_header(nonce).display_hash())
            != "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
        {
            return Err("independent genesis fixture digest mismatch".to_string());
        }
        shares
            .send(ValidShare {
                work_generation: job.work_generation,
                pool_target_difficulty: 1.0,
                worker_name: WORKER.to_string(),
                job_id: F04_JOB.to_string(),
                extranonce2: "00".to_string(),
                ntime: F04_NTIME.to_string(),
                nonce: format!("{nonce:08x}"),
                version_bits: None,
                version: 1,
                achieved_difficulty: None,
            })
            .await
            .map_err(|error| error.to_string())?;
        Ok(())
    }
    .await;
    // Close immediately after queueing, before waiting for any pool receipt.
    // The real client must submit this queued share and drain its actual ACK.
    drop(shares);
    let wire_result: Result<Value, String> = match queued {
        Ok(()) => tokio::time::timeout(Duration::from_secs(2), accepted_rx)
            .await
            .map_err(|_| "actual accepted submit deadline".to_string())
            .and_then(|value| value.map_err(|_| "pool ended before accepting submit".to_string())),
        Err(error) => Err(error),
    };
    let client_result = finish(&mut task, STOP_LIMIT).await;
    let server_result = finish(&mut server, IO_LIMIT).await;
    let status_result = finish(&mut status_task, Duration::from_secs(1)).await;
    let final_stats = {
        let stats = stats.lock().await;
        json!({
            "submitted":stats.shares_submitted,"accepted":stats.shares_accepted,
            "rejected":stats.shares_rejected,"unresolved":stats.shares_unresolved,
            "connected":stats.connected,"failover_event":stats.failover.event,
            "pending_share_preserved":stats.failover.pending_share_preserved,
        })
    };
    assert!(
        client_result.is_ok() && status_result.is_ok() && wire_result.is_ok()
            && matches!(&server_result, Ok(Ok(_))),
        "F04 scenario: client={client_result:?}; status={status_result:?}; wire={wire_result:?}; server={server_result:?}; stats={final_stats}"
    );
    let submitted = wire_result.unwrap();
    assert!(valid_f04_submit(&submitted));
    let observed = server_result.unwrap().unwrap();
    assert!(observed.eof, "{observed:?}; stats={final_stats}");
    assert!(
        !observed.second_connection,
        "{observed:?}; stats={final_stats}"
    );
    assert_eq!(
        observed
            .requests
            .iter()
            .filter(|value| value["method"] == "mining.extranonce.subscribe")
            .count(),
        1
    );
    assert_eq!(
        observed
            .requests
            .iter()
            .filter(|value| value["method"] == "mining.submit")
            .count(),
        1
    );
    let stats = stats.lock().await;
    assert_eq!(
        (
            stats.shares_submitted,
            stats.shares_accepted,
            stats.shares_rejected,
            stats.shares_unresolved
        ),
        (1, 1, 0, 0)
    );
}

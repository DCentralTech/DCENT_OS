use super::*;
use dcentrald_stratum::{DonationConfig, JobTemplate, PoolConfig, StratumConfig, StratumRouter, StratumStatus, ValidShare};
use serde_json::Value;
use std::future::{poll_fn, Future};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

fn config_for(addr: SocketAddr) -> StratumConfig {
    let mut donation = DonationConfig::default();
    donation.enabled = false;
    StratumConfig {
        v1_policy: Default::default(),
        pool1: PoolConfig {
            url: format!("stratum+tcp://{addr}"),
            worker: "pool.owner-test".into(), password: "x".into(),
            sv2_url: None, protocol: None, sv2_mining_dialect: Default::default(), split_bps: None, quota: None,
        },
        pool2: None, pool3: None, routing_mode: "failover".into(),
        split_cycle_duration_s: 1800, primary_return_stability_secs: 900,
        quota_rotation_min_interval_secs: 60,
        quota_dead_retry_secs: 120,
        quota_accounting: "accepted".to_string(),
        no_notify_failover_secs: 300, reject_rate_failover_pct: 0,
        reject_rate_failover_min_samples: 100, smart_failover_enabled: false,
        smart_failover_drive: false, honor_fractional_difficulty: false,
        sv2_max_inbound_frame_bytes: 1_048_576, v1_max_inbound_line_bytes: 65_536,
        donation, version_rolling: false,
        version_rolling_mask: dcentrald_stratum::types::default_version_rolling_mask(),
        suggest_difficulty: None, hash_on_disconnect: true,
        experimental_sv2_ack: false,
        nominal_hashrate_ghs: 13_500.0, sv2_extended_channel: false,
        protocol: Some("v1".into()),
    }
}

// Actual notification, submit and EOF. Deliberately withhold the submit ACK
// while keeping the server alive, so clean-stop must retire one unanswered
// successful write and emit its terminal unresolved snapshot.
async fn unacknowledged_submit_pool(
    listener: TcpListener,
    submit_seen: oneshot::Sender<()>,
) -> Result<Vec<String>, String> {
    let (socket, _) = listener.accept().await.map_err(|e| e.to_string())?;
    let (read, mut write) = socket.into_split();
    let mut read = BufReader::new(read);
    let mut methods = Vec::new();
    let mut submitted = Some(submit_seen);
    let mut subscribed = false;
    let mut authorized = false;
    loop {
        let mut line = String::new();
        let n = read.read_line(&mut line).await.map_err(|e| e.to_string())?;
        if n == 0 { break; }
        if n > 4096 || methods.len() >= 8 {
            return Err("unexpected unbounded pool traffic".into());
        }
        let request: Value = serde_json::from_str(&line).map_err(|e| e.to_string())?;
        let method = request["method"].as_str().ok_or("method absent")?;
        let result = match method {
            "mining.subscribe" => { subscribed = true; serde_json::json!([[], "deadbeef", 4]) }
            "mining.authorize" if subscribed && request["params"][0] == "pool.owner-test" => {
                authorized = true;
                serde_json::json!(true)
            }
            "mining.extranonce.subscribe" if authorized => serde_json::json!(true),
            "mining.submit" if authorized => {
                if request["params"] != serde_json::json!([
                    "pool.owner-test", "owner-closeout", "00000000", "66112233", "12345678"
                ]) {
                    return Err(format!("actual serialized submit mismatch: {request}"));
                }
                submitted.take().ok_or("duplicate submit")?.send(())
                    .map_err(|_| "lost real submit observation")?;
                methods.push(method.to_string());
                continue; // No ACK: the pending request must become unresolved.
            }
            _ => return Err(format!("unexpected pool method: {method}")),
        };
        let id = request["id"].as_u64().ok_or("request id absent")?;
        write.write_all(format!("{}\n", serde_json::json!({
            "id": id, "result": result, "error": null
        })).as_bytes()).await.map_err(|e| e.to_string())?;
        methods.push(method.to_string());
        if method == "mining.authorize" {
            // Four-byte extranonce1 plus four-byte extranonce2: total8.
            let coinbase1 = format!("0100000001{}ffffffff08", "00".repeat(32));
            let difficulty = serde_json::json!({"id": null, "method": "mining.set_difficulty", "params": [1]});
            let notify = serde_json::json!({"id": null, "method": "mining.notify", "params": [
                "owner-closeout", "00".repeat(32), coinbase1,
                "ffffffff010000000000000000015100000000", [],
                "20000000", "1d00ffff", "66112233", true
            ]});
            write.write_all(format!("{difficulty}\n{notify}\n").as_bytes())
                .await.map_err(|e| e.to_string())?;
        }
    }
    if submitted.is_some() { return Err("EOF before real submit".into()); }
    write.shutdown().await.map_err(|e| e.to_string())?;
    Ok(methods)
}

async fn joined<T>(task: &mut JoinHandle<T>) -> Result<T, String> {
    match tokio::time::timeout(Duration::from_secs(3), &mut *task).await {
        Ok(result) => result.map_err(|e| format!("task did not finish normally: {e}")),
        Err(_) => {
            task.abort();
            let cleanup = task.await;
            Err(format!("task deadline; abort+join={:?}", cleanup.err()))
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn late_terminal_accounting_drains_before_owned_tasks_return() {
    // Exercise both a still-live power publisher and one which closes before
    // the terminal accounting arrives. Neither may control status EOF.
    for close_power in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = config_for(listener.local_addr().unwrap());
        let (submit_tx, submit_rx) = oneshot::channel();
        let mut peer = tokio::spawn(unacknowledged_submit_pool(listener, submit_tx));
        let (job_tx, mut job_rx) = mpsc::channel::<JobTemplate>(8);
        let (share_tx, share_rx) = mpsc::channel::<ValidShare>(8);
        let mut producer = Some(share_tx);
        let (status_tx, mut status_rx) = mpsc::channel::<StratumStatus>(64);
        let (power_tx, mut power_rx) = watch::channel(());
        let mut power_owner = Some(power_tx);
        let (observed_tx, observed_rx) = watch::channel(None);
        let consumed_eof = Arc::new(AtomicBool::new(false));
        let status_eof = consumed_eof.clone();
        let (release_tx, release_rx) = oneshot::channel();
        let (router_done_tx, router_done_rx) = oneshot::channel();
        let mut owner = RuntimeTaskGuard::new(CancellationToken::new());
        assert!(owner.spawn("stratum-router", async move {
            StratumRouter::new(config).run(job_tx, share_rx, status_tx).await;
            let _ = router_done_tx.send(());
        }));
        assert!(owner.spawn("stratum-status", async move {
            if release_rx.await.is_err() {
                return;
            }
            let mut power_open = true;
            while let Some(event) = next_pool_status_event(
                &mut status_rx, &mut power_rx, &mut power_open,
            ).await {
                if let PoolStatusEvent::Status(StratumStatus::PoolFailoverUpdated(value)) = event {
                    observed_tx.send_replace(Some(value));
                }
            }
            status_eof.store(true, Ordering::SeqCst);
        }));
        let observation: Result<(), String> = async {
            let job = tokio::time::timeout(Duration::from_secs(3), job_rx.recv())
                .await.map_err(|_| "real notification timed out")?
                .ok_or("job channel closed")?;
            if job.job_id != "owner-closeout" || job.extranonce1 != [0xde, 0xad, 0xbe, 0xef]
                || job.extranonce2_size != 4 {
                return Err("unexpected real job/splice geometry".into());
            }
            producer.as_ref().ok_or("share producer absent")?.send(ValidShare {
                work_generation: job.work_generation, pool_target_difficulty: job.pool_difficulty,
                worker_name: "pool.owner-test".into(), job_id: job.job_id,
                extranonce2: "00000000".into(), ntime: "66112233".into(),
                nonce: "12345678".into(), version_bits: None, version: job.version,
                achieved_difficulty: None,
            }).await.map_err(|e| e.to_string())?;
            tokio::time::timeout(Duration::from_secs(3), submit_rx)
                .await.map_err(|_| "actual submit was not observed")?
                .map_err(|_| "pool lost submit observation")?;
            if close_power {
                power_owner.take();
            }
            // This models the completed dispatcher releasing its sole share
            // producer. The actual client must now publish terminal accounting.
            producer.take();
            tokio::time::timeout(POOL_TASK_DRAIN_TIMEOUT, router_done_rx)
                .await.map_err(|_| "real router did not close after producer")?
                .map_err(|_| "router did not return normally")?;
            if observed_rx.borrow().is_some() {
                return Err("status gate did not retain the late queued event".into());
            }
            Ok(())
        }.await;
        // Cleanup on either observation result precedes every test assertion.
        producer.take();
        let _ = release_tx.send(());
        let summary = finish_pool_tasks(&mut owner, POOL_TASK_DRAIN_TIMEOUT).await;
        let peer_result = joined(&mut peer).await;
        assert!(observation.is_ok(), "{observation:?}; close_power={close_power}");
        assert!(summary.all_completed(), "{summary:?}");
        assert!(consumed_eof.load(Ordering::SeqCst));
        let terminal = observed_rx.borrow().clone().expect("actual terminal status consumed");
        assert_eq!(terminal.event, "pipeline_stopped");
        assert_eq!(terminal.shares_unresolved, 1);
        assert!(!terminal.pending_share_preserved);
        let methods = peer_result.unwrap().unwrap();
        assert!(methods.iter().any(|m| m == "mining.subscribe"));
        assert!(methods.iter().any(|m| m == "mining.authorize"));
        assert_eq!(methods.iter().filter(|m| m.as_str() == "mining.submit").count(), 1);
    }
}

struct MarkDrop(Arc<AtomicUsize>);
impl Drop for MarkDrop {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocked_router_status_send_is_forced_and_joined_without_graceful_claim() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = config_for(listener.local_addr().unwrap());
    config.protocol = Some("v2".into());
    config.pool2 = Some(PoolConfig {
        protocol: Some("v1".into()),
        ..config.pool1.clone()
    });
    // Both feature configurations refuse this contract before any network
    // connection. The real refusal path still awaits its status send.
    assert!(dcentrald_stratum::router::validate_v2_only_contract(&config).is_err());
    let (job_tx, _job_rx) = mpsc::channel::<JobTemplate>(1);
    let (share_tx, share_rx) = mpsc::channel::<ValidShare>(1);
    drop(share_tx);
    let (status_tx, status_rx) = mpsc::channel::<StratumStatus>(1);
    status_tx.try_send(StratumStatus::StateChanged(
        dcentrald_stratum::types::StratumState::Connecting,
    )).unwrap();
    let dropped = Arc::new(AtomicUsize::new(0));
    let router_drop = dropped.clone();
    let status_drop = dropped.clone();
    let (pending_tx, pending_rx) = oneshot::channel();
    let mut owner = RuntimeTaskGuard::new(CancellationToken::new());
    assert!(owner.spawn("stratum-router", async move {
        let mark = MarkDrop(router_drop);
        let mut future = Box::pin(StratumRouter::new(config).run(job_tx, share_rx, status_tx));
        let mut pending = Some(pending_tx);
        poll_fn(|cx| {
            let result = future.as_mut().poll(cx);
            if result.is_pending() {
                if let Some(pending) = pending.take() {
                    let _ = pending.send(());
                }
            }
            result
        }).await;
        drop(mark);
    }));
    assert!(owner.spawn("stratum-status", async move {
        let mark = MarkDrop(status_drop);
        // Hold a real receiver without draining: this is consumer backpressure,
        // not a fake producer method or an unreachable external endpoint.
        std::future::pending::<()>().await;
        drop(status_rx);
        drop(mark);
    }));
    let reached_pending = tokio::time::timeout(Duration::from_secs(1), pending_rx).await;
    let summary = finish_pool_tasks(&mut owner, Duration::from_millis(250)).await;
    assert!(matches!(reached_pending, Ok(Ok(()))), "router never reached real blocked send");
    assert!(!summary.all_completed(), "forced close cannot claim a graceful group");
    assert!(!summary.any_timed_out(), "both task terminations must be observed: {summary:?}");
    assert!(!summary.any_panicked(), "{summary:?}");
    assert_eq!(dropped.load(Ordering::SeqCst), 2);
}

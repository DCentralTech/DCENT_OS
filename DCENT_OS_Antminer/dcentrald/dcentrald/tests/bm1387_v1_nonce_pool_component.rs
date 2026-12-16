//! Default-feature component: actual BM1387 RX decode + Stratum work/hash + V1 socket.
//! No MMIO, WorkDispatcher ledger, Daemon/main, image admission, or ASIC authority.
//! ValidShare construction below is an explicit test boundary after real hashing.
#![cfg(not(any(feature = "sim-hal", feature = "lab")))]

#[path = "f04_oracle/bitcoin_oracle.rs"]
mod bitcoin_oracle;

use anyhow::{bail, ensure, Context, Result};
use dcentrald_asic::drivers::{bm1387::Bm1387Driver, ChipDriver};
use dcentrald_stratum::{
    DonationConfig, PoolConfig, StratumConfig, StratumStatus, StratumV1Client, ValidShare,
    WorkBuilder,
};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

const MASK: u32 = 0x1fff_e000;
const WORKER: &str = "component.bm1387";
const JOB: &str = "dcent-genesis-0";
const NTIME: &str = "495fab29";
const NONCE: u32 = 2_083_236_893;
const OWNED_WORK_ID: u16 = 17;
const GENESIS_HASH: &str = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";

fn coinb1() -> String { format!("0100000001{}ffffffff4d", "00".repeat(32)) }
fn coinb2() -> &'static str {
    concat!("1d010445", "5468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e20",
        "6272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73",
        "ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909",
        "a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000")
}
fn target() -> [u8; 32] { let mut t = [0xff; 32]; t[..4].fill(0); t }
fn oracle_header(nonce: u32, version: u32) -> Result<bitcoin_oracle::BlockHeader> {
    // Entire literal subscription splice is in scriptSig and recreates block0.
    let merkle = bitcoin_oracle::stratum_coinbase_hash(
        &hex::decode(coinb1())?, &[0x04, 0xff, 0xff], &[0], &hex::decode(coinb2())?);
    let mut wire = [0; 80];
    wire[..4].copy_from_slice(&version.to_le_bytes());
    wire[36..68].copy_from_slice(&merkle);
    wire[68..72].copy_from_slice(&0x495f_ab29u32.to_le_bytes());
    wire[72..76].copy_from_slice(&0x1d00_ffffu32.to_le_bytes());
    wire[76..80].copy_from_slice(&nonce.to_le_bytes());
    bitcoin_oracle::BlockHeader::from_wire(&wire).map_err(|e| anyhow::anyhow!("F04 header: {e}"))
}
fn verify_submit(message: &Value) -> Result<()> {
    let p = message["params"].as_array().context("submit params")?;
    ensure!(message["method"] == "mining.submit" && p.len() == 6 && message["params"] == json!([
        WORKER, JOB, "00", NTIME, "7c2bac1d", "00000000"
    ]), "exact six-parameter BIP310 slot0 submit");
    let header = oracle_header(NONCE, 1)?;
    ensure!(hex::encode(header.display_hash()) == GENESIS_HASH && header.display_hash() <= target(),
        "independent scalar F04 header/hash and diff1 target");
    Ok(())
}

struct PoolEvidence { requests: Vec<Value>, verified_submits: usize, real_eof_budget_remaining: u64 }
async fn serve(listener: TcpListener, captured: Arc<Mutex<Vec<Value>>>) -> Result<PoolEvidence> {
    let (socket, _) = listener.accept().await?;
    let (read, mut write) = socket.into_split();
    let mut lines = BufReader::new(read.take(65_536)).lines();
    let (mut configured, mut subscribed, mut authorized, mut submits) = (false, false, false, 0);
    while let Some(line) = lines.next_line().await? {
        ensure!(line.len() <= 16_384 && captured.lock().unwrap().len() < 128, "bounded peer request");
        let message: Value = serde_json::from_str(&line)?;
        ensure!(message["id"].as_u64().is_some(), "typed client request id");
        captured.lock().unwrap().push(message.clone());
        let method = message["method"].as_str().context("method")?;
        let answer = match method {
            "mining.configure" => {
                ensure!(!configured, "one configure");
                let capabilities = message["params"][0].as_array().context("capabilities")?;
                ensure!(capabilities.contains(&json!("version-rolling"))
                    && capabilities.contains(&json!("subscribe-extranonce"))
                    && message["params"][1]["version-rolling.mask"] == "1fffe000"
                    && message["params"][1]["version-rolling.min-bit-count"] == 2, "real BIP310 request");
                configured = true;
                json!({"version-rolling":true,"version-rolling.mask":"1fffe000"})
            }
            "mining.subscribe" => { ensure!(configured && !subscribed, "one subscribe after configure"); subscribed = true; json!([[], "04ffff", 1]) }
            "mining.authorize" => {
                ensure!(subscribed && !authorized && message["params"] == json!([WORKER, "x"]), "one exact authorization");
                authorized = true; json!(true)
            }
            "mining.extranonce.subscribe" | "mining.suggest_difficulty" => { ensure!(subscribed, "advisory after subscribe"); json!(true) }
            "mining.submit" => {
                ensure!(configured && subscribed && authorized && submits == 0, "one submit after actual handshake");
                verify_submit(&message)?; submits += 1; json!(true)
            }
            _ => bail!("unexpected loopback method {method}"),
        };
        write.write_all(format!("{}\n", json!({"id":message["id"],"result":answer,"error":null})).as_bytes()).await?;
        if method == "mining.authorize" {
            let difficulty = json!({"id":null,"method":"mining.set_difficulty","params":[1]});
            let job = json!({"id":null,"method":"mining.notify","params":[
                JOB,"00".repeat(32),coinb1(),coinb2(),[],"00000001","1d00ffff",NTIME,true]});
            write.write_all(format!("{difficulty}\n{job}\n").as_bytes()).await?;
        }
    }
    // EOF must be actual socket EOF, not an exhausted Take/stripped-line proxy.
    let remaining = lines.into_inner().into_inner().limit();
    ensure!(remaining > 0 && authorized && submits == 1, "real EOF after one F04 verdict");
    write.shutdown().await?;
    let requests = captured.lock().unwrap().clone();
    Ok(PoolEvidence { requests, verified_submits: submits, real_eof_budget_remaining: remaining })
}

fn config(address: std::net::SocketAddr) -> StratumConfig {
    let mut donation = DonationConfig::default(); donation.enabled = false;
    StratumConfig {
        v1_policy: Default::default(),
        pool1: PoolConfig { url: format!("stratum+tcp://{address}"), worker: WORKER.into(), password: "x".into(), sv2_url: None, protocol: Some("sv1".into()), sv2_mining_dialect: Default::default(), split_bps: None, quota: None },
        pool2: None, pool3: None, routing_mode: "failover".into(), split_cycle_duration_s: 1800,
        quota_rotation_min_interval_secs: 60, quota_dead_retry_secs: 120,
        quota_accounting: "accepted".to_string(),
        primary_return_stability_secs: 900, no_notify_failover_secs: 300,
        reject_rate_failover_pct: 0, reject_rate_failover_min_samples: 100,
        smart_failover_enabled: false, smart_failover_drive: false, honor_fractional_difficulty: false,
        sv2_max_inbound_frame_bytes: 1_048_576, v1_max_inbound_line_bytes: 65_536, donation,
        version_rolling: true, version_rolling_mask: MASK, suggest_difficulty: None,
        experimental_sv2_ack: false,
        hash_on_disconnect: true, nominal_hashrate_ghs: 0.0, sv2_extended_channel: false,
        protocol: Some("sv1".into()),
    }
}

// This is a test-owned correlation/publication boundary, NOT WorkDispatcher's
// ledger or a production hardware ticket. Decode/hash themselves are genuine.
fn qualify_at_test_boundary(work: &dcentrald_stratum::MiningWork, raw: [u32; 2]) -> Result<Option<ValidShare>> {
    let decoded = Bm1387Driver::new().decode_nonce(&raw)?;
    if decoded.work_id != OWNED_WORK_ID || decoded.midstate_idx != 0 { return Ok(None); }
    ensure!(work.version_mask == MASK && work.midstates.len() == 8, "negotiated rolling work");
    let mut tail = [0; 12];
    tail[..4].copy_from_slice(&work.merkle4);
    tail[4..8].copy_from_slice(&work.ntime.to_le_bytes());
    tail[8..12].copy_from_slice(&work.nbits.to_le_bytes());
    if !dcentrald_stratum::validate_share(&work.midstates[0], &tail, decoded.nonce, &work.share_target) { return Ok(None); }
    Ok(Some(ValidShare {
        work_generation: work.work_generation, pool_target_difficulty: work.pool_target_difficulty,
        worker_name: WORKER.into(), job_id: work.job_id.clone(), extranonce2: work.extranonce2.clone(),
        ntime: format!("{:08x}", work.ntime), nonce: format!("{:08x}", decoded.nonce),
        version_bits: dcentrald_stratum::work::bip310_version_bits(work.version, work.version_mask),
        version: work.version, achieved_difficulty: None,
    }))
}
async fn join_owned<T>(mut task: JoinHandle<T>, label: &str) -> Result<T> {
    match tokio::time::timeout(Duration::from_secs(5), &mut task).await {
        Ok(result) => result.with_context(|| format!("normal {label} join")),
        Err(_) => { task.abort(); let _ = task.await; bail!("{label} did not join normally") }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bm1387_default_decode_hash_real_v1_submit_and_clean_eof() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let captured = Arc::new(Mutex::new(Vec::new()));
    let peer_requests = captured.clone();
    let pool = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(30), serve(listener, peer_requests)).await.context("pool lifetime")?
    });
    let (job_tx, mut jobs) = mpsc::channel(8);
    let (share_tx, shares) = mpsc::channel(8);
    let (status_tx, mut status_rx) = mpsc::channel(64);
    let client = StratumV1Client::new(config(address), job_tx, shares, status_tx);
    let stats = client.stats();
    let client = tokio::spawn(client.run());
    let statuses = tokio::spawn(async move {
        let mut events = Vec::new();
        while let Some(event) = status_rx.recv().await { ensure!(events.len() < 128, "bounded status drain"); events.push(event); }
        Ok::<_, anyhow::Error>(events)
    });
    let mut producer = Some(share_tx);
    let scenario = tokio::time::timeout(Duration::from_secs(20), async {
        let job = jobs.recv().await.context("actual V1 notify")?;
        ensure!(job.version_mask == MASK && job.extranonce2_size == 1 && job.job_id == JOB, "actual negotiated job");
        let mut builder = WorkBuilder::new(); builder.set_version_mask(job.version_mask);
        let work = builder.next_work(&job)?;
        let reference = oracle_header(NONCE, 1)?;
        ensure!(work.extranonce2 == "00" && work.midstates[0] == reference.midstate()
            && work.share_target == target() && hex::encode(reference.display_hash()) == GENESIS_HASH, "first finite-domain work matches F04");
        // Check two-word RX attribution separately; low8 solution byte is NOT slot.
        let hw = u32::from(OWNED_WORK_ID) << 2;
        let decoded = Bm1387Driver::new().decode_nonce(&[NONCE, (hw << 8) | 0x03])?;
        ensure!(decoded.work_id == OWNED_WORK_ID && decoded.midstate_idx == 0 && decoded.solution_id == 3, "real BM1387 fields");
        ensure!(qualify_at_test_boundary(&work, [NONCE, ((hw + 4) << 8)])?.is_none(), "foreign work id is not owned");
        ensure!(qualify_at_test_boundary(&work, [NONCE, ((hw | 1) << 8)])?.is_none(), "unselected slot is not owned");
        ensure!(oracle_header(NONCE + 1, 1)?.display_hash() > target()
            && qualify_at_test_boundary(&work, [NONCE + 1, hw << 8])?.is_none(), "adjacent nonwinner actually fails production hash gate");
        ensure!(!captured.lock().unwrap().iter().any(|v| v["method"] == "mining.submit"), "negative inputs emitted no submit");
        let share = qualify_at_test_boundary(&work, [NONCE, hw << 8])?.context("winning decoded nonce")?;
        ensure!(share.version_bits.as_deref() == Some("00000000"), "explicit zero rolling bits");
        producer.as_ref().context("live producer")?.send(share.clone()).await?;
        loop { if stats.lock().await.shares_accepted == 1 { break; } tokio::task::yield_now().await; }
        // Same complete identity must be suppressed by the REAL V1 client.
        producer.as_ref().context("live producer")?.send(share).await?;
        Ok::<_, anyhow::Error>(())
    }).await.context("component scenario deadline").and_then(|r| r);
    drop(producer.take()); // The actual producer EOF drives production clean stop.
    let client_join = join_owned(client, "V1 client").await;
    let peer_join = join_owned(pool, "pool peer").await;
    let status_join = join_owned(statuses, "status consumer").await;
    // All three handles are settled before propagating scenario or assertion errors.
    scenario?; client_join?;
    let peer = peer_join??; let events = status_join??;
    let stats = stats.lock().await;
    ensure!(peer.verified_submits == 1 && peer.real_eof_budget_remaining > 0
        && stats.shares_submitted == 1 && stats.shares_accepted == 1 && stats.shares_rejected == 0
        && stats.shares_unresolved == 0 && stats.pending_submit_dropped == 0, "exact final production accounting and real EOF");
    let submits: Vec<_> = peer.requests.iter().filter(|v| v["method"] == "mining.submit").collect();
    ensure!(submits.len() == 1, "one serialized submit despite duplicate input"); verify_submit(submits[0])?;
    let accepted: Vec<_> = events.iter().filter_map(|event| match event {
        StratumStatus::ShareAccepted { job_id, pool_target_difficulty, meta, .. } => Some((job_id, pool_target_difficulty, meta)), _ => None,
    }).collect();
    ensure!(accepted.len() == 1 && accepted[0].0 == JOB && *accepted[0].1 == 1.0
        && !events.iter().any(|event| matches!(event, StratumStatus::ShareRejected { .. })), "actual correlated acceptance status");
    let credited = &accepted[0].2.as_ref().context("correlated share metadata")?.share;
    ensure!(credited.work_generation.session != 0 && credited.work_generation.job != 0
        && credited.job_id == JOB && credited.extranonce2 == "00" && credited.nonce == "7c2bac1d"
        && credited.version == 1 && credited.version_bits.as_deref() == Some("00000000"), "exact accepted share metadata");
    println!("BM1387_COMPONENT_OK actual_rx_decode production_hash six_param_submit1 accepted1 duplicate_suppressed real_peer_eof normal_joins; excludes_MMIO_dispatcher_main_image_admission");
    Ok(())
}

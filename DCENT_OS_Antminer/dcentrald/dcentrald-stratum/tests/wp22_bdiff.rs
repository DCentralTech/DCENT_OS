//! WP-22: Exact `bdiff1` V1 share-admission regression tests through the real
//! `StratumRouter` (no new bdiff helper imported; all expected target bytes are
//! independent rational fixtures).

use std::time::Duration;

use dcentrald_stratum::types::{
    default_version_rolling_mask, DonationConfig, JobTemplate, PoolConfig, StratumConfig,
    StratumStatus, ValidShare,
};
use dcentrald_stratum::StratumRouter;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

const EXPECTED_BDIFF1: [u8; 32] = [
    0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

const EXPECTED_PDIFF1: [u8; 32] = [
    0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
];

fn hex32(hex_str: &str) -> [u8; 32] {
    let bytes = hex::decode(hex_str).expect("valid 64-char hex fixture");
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

fn be_meets_target(hash: &[u8; 32], target: &[u8; 32]) -> bool {
    hash.as_slice() <= target.as_slice()
}

fn router_config(url: String, honor_fractional_difficulty: bool) -> StratumConfig {
    let mut donation = DonationConfig::default();
    donation.enabled = false;
    StratumConfig {
        v1_policy: Default::default(),
        pool1: PoolConfig {
            url,
            worker: "wp22.bdiff.worker".to_string(),
            password: "x".to_string(),
            sv2_url: None,
            protocol: Some("sv1".to_string()),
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
        primary_return_stability_secs: 0,
        no_notify_failover_secs: 0,
        reject_rate_failover_pct: 0,
        reject_rate_failover_min_samples: 100,
        smart_failover_enabled: false,
        smart_failover_drive: false,
        honor_fractional_difficulty,
        sv2_max_inbound_frame_bytes: 1_048_576,
        v1_max_inbound_line_bytes: 65_536,
        donation,
        version_rolling: true,
        version_rolling_mask: default_version_rolling_mask(),
        suggest_difficulty: None,
        hash_on_disconnect: true,
        experimental_sv2_ack: false,
        nominal_hashrate_ghs: 13_500.0,
        sv2_extended_channel: false,
        protocol: Some("sv1".to_string()),
    }
}

fn make_notify(job_id: &str, clean_jobs: bool) -> String {
    // Valid minimal Bitcoin coinbase1/coinbase2 with 8-byte extranonce (4+4).
    let cb1 = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0c03010000";
    let cb2 = "ffffffff0100f2052a010000001976a914000000000000000000000000000000000000000088ac00000000";
    format!(
        "{}\n",
        json!({
            "id": Value::Null,
            "method": "mining.notify",
            "params": [
                job_id,
                "00".repeat(32),
                cb1,
                cb2,
                [],
                "20000000",
                "1d00ffff",
                "66112233",
                clean_jobs
            ]
        })
    )
}

async fn collect_router_jobs(
    scripted_difficulties: Vec<(&'static str, Option<f64>, bool)>,
    honor_fractional_difficulty: bool,
) -> Vec<JobTemplate> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local WP-22 bdiff pool");
    let addr = listener.local_addr().expect("local addr");
    let url = format!("stratum+tcp://127.0.0.1:{}", addr.port());
    let expected_jobs = scripted_difficulties.len();

    let expected_total = expected_jobs
        + scripted_difficulties
            .iter()
            .filter(|(_, _, refresh)| *refresh)
            .count();

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept router connection");
        let (reader, mut writer) = stream.into_split();
        let mut lines = BufReader::new(reader).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let Ok(value) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            let id = value.get("id").and_then(Value::as_u64).unwrap_or(0);
            match value.get("method").and_then(Value::as_str) {
                Some("mining.configure") => {
                    let resp = format!(
                        "{}\n",
                        json!({"id": id, "result": {"version-rolling": true, "version-rolling.mask": "1fffe000"}, "error": Value::Null})
                    );
                    writer.write_all(resp.as_bytes()).await.unwrap();
                }
                Some("mining.subscribe") => {
                    let resp = format!(
                        "{}\n",
                        json!({"id": id, "result": [[], "deadbeef", 4], "error": Value::Null})
                    );
                    writer.write_all(resp.as_bytes()).await.unwrap();
                }
                Some("mining.authorize") => {
                    let resp = format!(
                        "{}\n",
                        json!({"id": id, "result": true, "error": Value::Null})
                    );
                    writer.write_all(resp.as_bytes()).await.unwrap();

                    for (job_id, maybe_diff, send_mask_refresh_after_set_diff) in
                        &scripted_difficulties
                    {
                        if let Some(diff) = maybe_diff {
                            let set_diff = format!(
                                "{}\n",
                                json!({"id": Value::Null, "method": "mining.set_difficulty", "params": [*diff]})
                            );
                            writer.write_all(set_diff.as_bytes()).await.unwrap();
                        }
                        writer
                            .write_all(make_notify(job_id, true).as_bytes())
                            .await
                            .unwrap();
                        if *send_mask_refresh_after_set_diff {
                            // Change difficulty WITHOUT sending a new notify, then trigger a
                            // mask refresh: the retained job MUST keep its notify-time target.
                            let set_diff = format!(
                                "{}\n",
                                json!({"id": Value::Null, "method": "mining.set_difficulty", "params": [16.0]})
                            );
                            writer.write_all(set_diff.as_bytes()).await.unwrap();
                            let set_mask = format!(
                                "{}\n",
                                json!({"id": Value::Null, "method": "mining.set_version_mask", "params": ["0000e000"]})
                            );
                            writer.write_all(set_mask.as_bytes()).await.unwrap();
                        }
                    }
                    break;
                }
                Some("mining.extranonce.subscribe") => {
                    let resp = format!(
                        "{}\n",
                        json!({"id": id, "result": true, "error": Value::Null})
                    );
                    writer.write_all(resp.as_bytes()).await.unwrap();
                }
                _ => {}
            }
        }
        // Keep the socket open briefly until the caller drops share_tx.
        tokio::time::sleep(Duration::from_secs(2)).await;
    });

    let (job_tx, mut job_rx) = mpsc::channel::<JobTemplate>(32);
    let (share_tx, share_rx) = mpsc::channel::<ValidShare>(8);
    let (status_tx, _status_rx) = mpsc::channel::<StratumStatus>(64);

    let router = StratumRouter::new(router_config(url, honor_fractional_difficulty));
    let router_task = tokio::spawn(router.run(job_tx, share_rx, status_tx));

    let mut received = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while received.len() < expected_total {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(remaining, job_rx.recv()).await {
            Ok(Some(job)) => received.push(job),
            _ => break,
        }
    }

    drop(share_tx);
    let _ = tokio::time::timeout(Duration::from_secs(2), router_task).await;
    server.abort();
    received
}

#[tokio::test]
async fn firmware_v1_rejects_pdiff_only_band() {
    // 1. Default sub-unity policy (clamp <= 1.0 to BDIFF1_TARGET)
    let jobs_clamped = collect_router_jobs(
        vec![
            ("d1", Some(1.0), false),
            ("d2", Some(2.0), false),
            ("d683_515", Some(683.515), false),
            ("d0_5_clamped", Some(0.5), false),
            ("d0_001_clamped", Some(0.001), false),
            ("d4_retained", Some(4.0), true),
        ],
        false,
    )
    .await;

    let job_d1 = jobs_clamped
        .iter()
        .find(|j| j.job_id == "d1")
        .expect("d1 job delivered through StratumRouter");
    assert_eq!(job_d1.share_target, EXPECTED_BDIFF1);

    // Accept BDIFF1 and BDIFF1 - 1; reject BDIFF1 + 1 and the pdiff-only band.
    let mut bdiff1_minus_1 = EXPECTED_BDIFF1;
    bdiff1_minus_1[5] = 0xFE;
    for byte in &mut bdiff1_minus_1[6..] {
        *byte = 0xFF;
    }
    let mut bdiff1_plus_1 = EXPECTED_BDIFF1;
    bdiff1_plus_1[31] = 0x01;

    assert!(be_meets_target(&EXPECTED_BDIFF1, &job_d1.share_target));
    assert!(be_meets_target(&bdiff1_minus_1, &job_d1.share_target));
    assert!(
        !be_meets_target(&bdiff1_plus_1, &job_d1.share_target),
        "shipped V1 router target must reject BDIFF1 + 1"
    );
    assert!(
        !be_meets_target(&EXPECTED_PDIFF1, &job_d1.share_target),
        "shipped V1 router target must reject the pdiff-only band"
    );

    // Exact divided targets at d = 2 and independent rational vector d = 683.515.
    let job_d2 = jobs_clamped.iter().find(|j| j.job_id == "d2").expect("d2");
    assert_eq!(
        job_d2.share_target,
        hex32("000000007fff8000000000000000000000000000000000000000000000000000")
    );

    let job_683 = jobs_clamped
        .iter()
        .find(|j| j.job_id == "d683_515")
        .expect("d683_515");
    let expected_683 = hex32("00000000005fe11f95271c5c2844cea134b744a4f316745a6a80a58fc6ea593f");
    assert_eq!(job_683.share_target, expected_683);

    // Default policy clamps 0.5 and 0.001 to BDIFF1_TARGET.
    assert_eq!(
        jobs_clamped
            .iter()
            .find(|j| j.job_id == "d0_5_clamped")
            .expect("d0_5_clamped")
            .share_target,
        EXPECTED_BDIFF1
    );
    assert_eq!(
        jobs_clamped
            .iter()
            .find(|j| j.job_id == "d0_001_clamped")
            .expect("d0_001_clamped")
            .share_target,
        EXPECTED_BDIFF1
    );

    // Retained job after set_difficulty(16.0) + set_version_mask refresh MUST keep its d=4 target.
    let d4_jobs: Vec<&JobTemplate> = jobs_clamped
        .iter()
        .filter(|j| j.job_id == "d4_retained")
        .collect();
    assert!(
        d4_jobs.len() >= 2,
        "expected initial d4 job and refreshed d4 job, got {}",
        d4_jobs.len()
    );
    let expected_d4 = hex32("000000003fffc000000000000000000000000000000000000000000000000000");
    assert_eq!(d4_jobs[0].share_target, expected_d4);
    assert_eq!(
        d4_jobs[1].share_target, expected_d4,
        "retained job refreshed after set_difficulty must keep its original notify-time target"
    );

    // 2. Opt-in honor_fractional_difficulty = true widens 0.5 and 0.001 under exact bdiff1.
    let jobs_honoring = collect_router_jobs(
        vec![
            ("d0_5_honor", Some(0.5), false),
            ("d0_001_honor", Some(0.001), false),
        ],
        true,
    )
    .await;
    assert_eq!(
        jobs_honoring
            .iter()
            .find(|j| j.job_id == "d0_5_honor")
            .expect("d0_5_honor")
            .share_target,
        hex32("00000001fffe0000000000000000000000000000000000000000000000000000")
    );
    assert_eq!(
        jobs_honoring
            .iter()
            .find(|j| j.job_id == "d0_001_honor")
            .expect("d0_001_honor")
            .share_target,
        hex32("000003e7fc17fffffffa2405dc00000008c9f735fffffff2d10d2f00000013c6")
    );
}

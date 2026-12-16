#![cfg(all(feature = "host-recording", not(target_os = "espidf")))]
use dcentaxe_stratum::{
    submit_version::Endpoint, MiningEvent, ShareSubmission, StratumClient, StratumConfig,
    StratumEvent,
};
use serde_json::{json, Value};
use std::sync::mpsc;

#[test]
fn version_submit_fields_reconstruct_the_hashed_header() {
    const BASE: u32 = 0x20006000;
    for mask in [0, 0x6000] {
        for xor in [false, true] {
            let (events, jobs) = mpsc::channel();
            let (shares, rx) = mpsc::channel();
            let config = StratumConfig {
                url: "owner.invalid".into(),
                port: 3333,
                ..Default::default()
            };
            let mut client = StratumClient::new(config, events, rx);
            client.set_pool_version_policy(if xor {
                vec![Endpoint {
                    host: "owner.invalid".into(),
                    port: 3333,
                }]
            } else {
                vec![]
            });
            client.start_recording(vec![
                json!({"id":1,"result":{"version-rolling":true,"version-rolling.mask":format!("{mask:08x}")},"error":null}).to_string(),
                json!({"id":2,"result":[[],"ab",4],"error":null}).to_string(),
                json!({"id":3,"result":true,"error":null}).to_string(),
            ]).unwrap();
            let notify = json!({"method":"mining.notify","params":["j","12".repeat(32),"01","02",[],
                "20006000","1d00ffff","495fab29",true]});
            client.recorded_message(&notify.to_string()).unwrap();
            let job = jobs
                .try_iter()
                .find_map(|e| match e {
                    StratumEvent::NewJob(j) => Some(j),
                    _ => None,
                })
                .unwrap();
            let versions = [BASE, 0x20002000, 0x20000000, 0x20004000, 0x20008000];
            for version in versions {
                shares
                    .send(MiningEvent::SubmitShare(ShareSubmission {
                        v1_work_epoch: job.v1_work_epoch,
                        job_id: "j".into(),
                        extranonce2: "00000000".into(),
                        ntime: "495fab29".into(),
                        nonce: format!("{version:08x}"),
                        version,
                        version_bits: None,
                        difficulty: 1.0,
                    }))
                    .unwrap();
            }
            client.drain_pending_shares().unwrap();
            let tx: Vec<Value> = client
                .recorded_output()
                .iter()
                .map(|s| serde_json::from_str::<Value>(s).unwrap())
                .filter(|v| v["method"] == "mining.submit")
                .collect();
            let accepted: Vec<_> = versions
                .into_iter()
                .filter(|v| (BASE ^ *v) & !mask == 0)
                .collect();
            assert_eq!(tx.len(), accepted.len());
            for (message, actual) in tx.iter().zip(accepted) {
                let args = message["params"].as_array().unwrap();
                let bits = args
                    .get(5)
                    .map(|v| u32::from_str_radix(v.as_str().unwrap(), 16).unwrap());
                assert_eq!(bits.is_some(), if xor { actual != BASE } else { mask != 0 });
                let reconstructed = match bits {
                    None => BASE,
                    Some(bits) if xor => BASE ^ bits,
                    Some(bits) => (BASE & !mask) | bits,
                };
                assert_eq!(reconstructed, actual);
            }
        }
    }
}

#[test]
fn changed_prevhash_retires_queued_share_with_reused_job_id() {
    check_queue_retirement(0);
}

#[test]
fn evicted_job_id_cannot_revive_a_share_after_policy_table_wraps() {
    check_queue_retirement(129);
}

fn check_queue_retirement(intervening_jobs: usize) {
    let (events, jobs) = mpsc::channel();
    let (shares, queued) = mpsc::channel();
    let config = StratumConfig {
        url: "owner.invalid".into(),
        port: 3333,
        version_rolling: false,
        ..Default::default()
    };
    let mut client = StratumClient::new(config, events, queued);
    client.set_pool_version_policy(vec![]);
    client
        .start_recording(vec![
            json!({"id":2,"result":[[],"00",1],"error":null}).to_string(),
            json!({"id":3,"result":true,"error":null}).to_string(),
        ])
        .unwrap();
    let notify = |tip: &str, id: &str| {
        json!({"method":"mining.notify","params":[id,
        tip.repeat(32),"01","02",[],"20000000","1d00ffff","495fab29",false]})
        .to_string()
    };
    let current = |jobs: &mpsc::Receiver<StratumEvent>| {
        jobs.try_iter()
            .find_map(|e| {
                if let StratumEvent::NewJob(j) = e {
                    Some(j)
                } else {
                    None
                }
            })
            .unwrap()
    };
    client.recorded_message(&notify("11", "same-id")).unwrap();
    let old = current(&jobs);
    let item = |epoch| {
        MiningEvent::SubmitShare(ShareSubmission {
            v1_work_epoch: epoch,
            job_id: "same-id".into(),
            extranonce2: "00".into(),
            ntime: "495fab29".into(),
            nonce: "01020304".into(),
            version: 0x20000000,
            version_bits: None,
            difficulty: 1.0,
        })
    };
    shares.send(item(old.v1_work_epoch)).unwrap();
    for n in 0..intervening_jobs {
        client
            .recorded_message(&notify("11", &format!("filler-{n}")))
            .unwrap();
        let observed = current(&jobs);
        assert_eq!(observed.job_id, format!("filler-{n}"));
    }
    let next_tip = if intervening_jobs == 0 { "22" } else { "11" };
    client
        .recorded_message(&notify(next_tip, "same-id"))
        .unwrap();
    let fresh = current(&jobs);
    assert_ne!(old.v1_work_epoch, fresh.v1_work_epoch);
    client.drain_pending_shares().unwrap();
    let submits = |client: &StratumClient| {
        client
            .recorded_output()
            .iter()
            .filter(|s| serde_json::from_str::<Value>(s).unwrap()["method"] == "mining.submit")
            .count()
    };
    assert_eq!(submits(&client), 0);
    shares.send(item(fresh.v1_work_epoch)).unwrap();
    client.drain_pending_shares().unwrap();
    assert_eq!(submits(&client), 1);
}

#[test]
fn submit_boundary_rejects_reserved_mask_bits_even_if_header_is_unchanged() {
    use dcentaxe_stratum::submit_version::JobVersion;
    for legacy_xor in [false, true] {
        let invalid = JobVersion {
            base: 0x2000_6000,
            mask: 0x2000_6000,
            legacy_xor,
        };
        assert!(invalid.field(invalid.base).is_err());
        let valid = JobVersion {
            mask: 0x6000,
            ..invalid
        };
        assert!(valid.field(valid.base ^ 1).is_err());
    }
}

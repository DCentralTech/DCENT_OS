#![cfg(all(feature = "host-recording", not(target_os = "espidf")))]

use dcentaxe_stratum::{
    submit_version::Endpoint, MiningEvent, ShareSubmission, StratumClient, StratumConfig,
    StratumEvent,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::mpsc;

fn word(value: &Value) -> u32 {
    u32::from_str_radix(value.as_str().unwrap(), 16).unwrap()
}

#[test]
fn two_endpoint_conventions_reconstruct_the_same_accepted_header() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../dcentaxe-core/tests/data/genesis.json"
    )).unwrap();
    let mut notify = fixture["notify"].clone();
    notify["params"][5] = json!("00002001");
    let job = &notify["params"];
    for (port, expected_field) in [(3333, "00000000"), (4444, "00002000")] {
        let (events, published) = mpsc::channel();
        let (shares, pending) = mpsc::channel();
        let config = StratumConfig {
            url: "owner.invalid".into(), port, worker_name: "owner.worker".into(),
            version_rolling: true, ..Default::default()
        };
        let mut client = StratumClient::new(config, events, pending);
        client.set_pool_version_policy(vec![Endpoint { host: "owner.invalid".into(), port: 4444 }]);
        client.start_recording(vec![
            json!({"id":1,"result":{"version-rolling":true,"version-rolling.mask":"00006000"},"error":null}).to_string(),
            json!({"id":2,"result":[[],"00000000",4],"error":null}).to_string(),
            json!({"id":3,"result":true,"error":null}).to_string(),
        ]).unwrap();
        client.recorded_message(&notify.to_string()).unwrap();
        let issued = published.try_iter().find_map(|event| match event {
            StratumEvent::NewJob(job) => Some(job),
            _ => None,
        }).unwrap();
        shares.send(MiningEvent::SubmitShare(ShareSubmission {
            v1_work_epoch: issued.v1_work_epoch, job_id: issued.job_id,
            extranonce2: "00000000".into(), ntime: "495fab29".into(),
            nonce: "7c2bac1d".into(), version: 1, version_bits: None, difficulty: 1.0,
        })).unwrap();
        client.drain_pending_shares().unwrap();
        let submits: Vec<Value> = client.recorded_output().iter()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .filter(|v| v["method"] == "mining.submit").collect();
        assert_eq!(submits.len(), 1);
        let params = &submits[0]["params"];
        assert_eq!(params, &json!(["owner.worker", "genesis-b7", "00000000", "495fab29", "7c2bac1d", expected_field]));
        let base = word(&job[5]);
        let version = if port == 4444 { base ^ word(&params[5]) }
                      else { (base & !0x6000) | word(&params[5]) };
        let coinbase = format!("{}00000000{}{}", job[2].as_str().unwrap(),
                               params[2].as_str().unwrap(), job[3].as_str().unwrap());
        let merkle = Sha256::digest(Sha256::digest(hex::decode(coinbase).unwrap()));
        let mut header = version.to_le_bytes().to_vec();
        header.extend(hex::decode(job[1].as_str().unwrap()).unwrap());
        header.extend(merkle);
        for value in [&params[3], &job[6], &params[4]] {
            header.extend(word(value).to_le_bytes());
        }
        assert_eq!(hex::encode(&header), fixture["header"].as_str().unwrap());
        let mut hash = Sha256::digest(Sha256::digest(&header));
        hash.reverse();
        assert_eq!(hex::encode(hash), fixture["hash"].as_str().unwrap());
        let mut target = [0u8; 32];
        target[4..6].fill(0xff);
        assert!(hash.as_slice() <= &target[..]);
        println!("B7_ENDPOINT {}", json!({"port":port, "submit":submits[0],
                                          "header":hex::encode(header), "hash":hex::encode(hash)}));
        client.recorded_message(&json!({"id":submits[0]["id"],"result":true,"error":null}).to_string()).unwrap();
    }
}

//! Component boundary: received V1 notification -> production V1 job codec ->
//! independently pinned header -> serialized submit. No service or transport.
use dcentrald_stratum::v1::messages::{parse_pool_message, submit_request, PoolMessage};
use dcentrald_stratum::work::{bip310_version_bits, difficulty_to_target};
use dcentrald_stratum::{JobTemplate, WorkGeneration};
use serde_json::Value;

fn word(value: &str) -> u32 {
    u32::from_str_radix(value, 16).unwrap()
}

fn accepted_response(id: u64, expected: &Value) -> Value {
    let line = serde_json::json!({"id": id, "result": expected, "error": null}).to_string();
    match parse_pool_message(&line).unwrap() {
        PoolMessage::Response { id: actual, result: Some(result), error } => {
            assert_eq!(actual, id);
            assert_eq!(error, Some(Value::Null), "expected the explicit JSON null sent on the wire");
            assert_eq!(&result, expected);
            result
        }
        _ => panic!("expected an accepted pool response"),
    }
}

#[test]
fn v1_work_and_submit_match_independent_xp_job() {
    let case: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../../"
    )))
    .unwrap();
    let PoolMessage::Notify {
        job_id, prev_hash, coinbase1, coinbase2, merkle_branches, version, nbits, ntime, clean_jobs,
    } = parse_pool_message(&case["notify"].to_string()).unwrap() else {
        panic!("pool notification required")
    };
    let configure = accepted_response(1, &case["configure_result"]);
    assert_eq!(configure["version-rolling"], true);
    let subscribe = accepted_response(2, &case["subscribe_result"]);
    let width = subscribe[2].as_u64().unwrap() as usize;
    let generation = WorkGeneration { session: 1, job: 1 };
    let mask = word(configure["version-rolling.mask"].as_str().unwrap());
    let diff_message = serde_json::json!({"id": null, "method": "mining.set_difficulty",
                                          "params": [case["set_difficulty"]]});
    let PoolMessage::SetDifficulty(difficulty) = parse_pool_message(&diff_message.to_string()).unwrap() else {
        panic!("expected a difficulty notification")
    };
    let job = JobTemplate {
        work_generation: generation,
        v1_work_domain: None,
        job_id,
        prev_block_hash: hex::decode(prev_hash).unwrap().try_into().unwrap(),
        coinbase1: hex::decode(coinbase1).unwrap(),
        coinbase2: hex::decode(coinbase2).unwrap(),
        merkle_branches: merkle_branches.into_iter()
            .map(|s| hex::decode(s).unwrap().try_into().unwrap()).collect(),
        version: word(&version),
        nbits: word(&nbits),
        ntime: word(&ntime),
        clean_jobs,
        share_target: difficulty_to_target(difficulty),
        extranonce1: hex::decode(subscribe[1].as_str().unwrap()).unwrap(),
        extranonce2_size: width,
        version_mask: mask,
        merkle_root: [0; 32],
        pool_difficulty: difficulty,
    };
    let (root, _, _) = dcentrald_stratum::v1::job::process_job(&job, 0).unwrap();
    let extra2 = dcentrald_stratum::v1::job::generate_extranonce2(0, width).unwrap();
    let mut previous = job.prev_block_hash;
    for part in previous.chunks_exact_mut(4) {
        part.reverse();
    }
    let params = &case["submit"]["params"];
    let nonce = word(params[4].as_str().unwrap());
    let rolled = (job.version & !mask) | word(params[5].as_str().unwrap());
    let header = dcentrald_stratum::v1::job::build_block_header(
        rolled, &previous, &root, job.ntime, job.nbits, nonce,
    );
    assert_eq!(hex::encode(header), case["header"].as_str().unwrap());
    assert!(dcentrald_stratum::share_pipeline::validate_full_header(&header, &job.share_target));
    let message = submit_request(7, "b4.sim", &job.job_id, &hex::encode(extra2),
        &format!("{:08x}", job.ntime), &format!("{nonce:08x}"),
        bip310_version_bits(rolled, mask).as_deref());
    assert_eq!(serde_json::to_value(message).unwrap(), case["submit"]);
}

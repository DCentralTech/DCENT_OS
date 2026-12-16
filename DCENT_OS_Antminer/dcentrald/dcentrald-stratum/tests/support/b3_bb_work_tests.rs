// Included only by work.rs's cfg(test) module. No production behavior.
mod b3_bb_work_tests {
    use super::{bip310_version_bits, difficulty_to_target, validate_full_header, WorkBuilder};
    use crate::types::JobTemplate;
    use crate::v1::job::build_block_header;
    use crate::work_domain::{V1WorkDomain, WorkGeneration};

    #[test]
    fn b3_historical_bb_work_domain_reaches_each_accepted_header() {
        let capture: serde_json::Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../dcentrald/tests/fixtures/b3_bm1362_accepted_v1.json"
        )))
        .unwrap();
        let notify = &capture["notify"];
        let sub = &capture["subscription"];
        let hex_u32 = |field: &serde_json::Value| {
            u32::from_str_radix(field.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
        };
        let bytes = |field: &serde_json::Value| hex::decode(field.as_str().unwrap()).unwrap();
        // These are new replay identities. The historical daemon logged the wire job ID.
        let generation = WorkGeneration { session: 1, job: 2 };
        let width = sub["extranonce2_size"].as_u64().unwrap() as usize;
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let difficulty = capture["difficulty"].as_f64().unwrap();
        let job = JobTemplate {
            work_generation: generation,
            v1_work_domain: Some(V1WorkDomain::new(generation, width, tx).unwrap()),
            job_id: notify["job"].as_str().unwrap().into(),
            coinbase1: bytes(&notify["coinb1"]),
            coinbase2: bytes(&notify["coinb2"]),
            extranonce1: bytes(&sub["extranonce1"]),
            extranonce2_size: width,
            prev_block_hash: bytes(&notify["prevhash"]).try_into().unwrap(),
            merkle_branches: notify["merkle_branch"]
                .as_array()
                .unwrap()
                .iter()
                .map(|branch| bytes(branch).try_into().unwrap())
                .collect(),
            merkle_root: [0; 32],
            version: hex_u32(&notify["version"]),
            ntime: hex_u32(&notify["ntime"]),
            nbits: hex_u32(&notify["nbits"]),
            clean_jobs: notify["clean_jobs"].as_bool().unwrap(),
            version_mask: hex_u32(&sub["version_mask"]),
            share_target: difficulty_to_target(difficulty),
            pool_difficulty: difficulty,
        };
        let mut builder = WorkBuilder::new();
        builder.set_version_mask(job.version_mask);
        let mut last_work = builder.next_work(&job).unwrap();
        for share in capture["shares"].as_array().unwrap() {
            let expected_counter =
                u64::from_le_bytes(bytes(&share["extranonce2"]).try_into().unwrap());
            assert!(expected_counter < 4096);
            loop {
                let counter = u64::from_le_bytes(
                    hex::decode(&last_work.extranonce2)
                        .unwrap()
                        .try_into()
                        .unwrap(),
                );
                assert!(counter <= expected_counter);
                if counter == expected_counter {
                    break;
                }
                last_work = builder.next_work(&job).unwrap();
            }
            assert_eq!(last_work.work_generation, generation);
            assert_eq!(last_work.job_id, share["job"].as_str().unwrap());
            assert_eq!(
                hex::encode(last_work.share_target),
                share["pool_target"].as_str().unwrap()
            );
            let full_version = hex_u32(&share["hashed_version"]);
            let header = build_block_header(
                full_version,
                &last_work.prev_block_hash,
                &last_work.merkle_root,
                last_work.ntime,
                last_work.nbits,
                hex_u32(&share["nonce"]),
            );
            assert_eq!(hex::encode(header), share["header"].as_str().unwrap());
            assert!(validate_full_header(&header, &last_work.share_target));
            assert_eq!(
                bip310_version_bits(full_version, last_work.version_mask).as_deref(),
                share["version_bits"].as_str()
            );
        }
    }
}

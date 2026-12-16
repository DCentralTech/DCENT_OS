use super::*;
use dcentrald_stratum::v1::messages::{parse_pool_message, PoolMessage};

fn bytes<const N: usize>(value: &str) -> [u8; N] {
    hex::decode(value).unwrap().try_into().unwrap()
}

fn fixture(index: usize) -> (JobTemplate, CapturedHistory, [u32; 4], [u8; 80], [u8; 32]) {
    // Complete mainnet coinbases/branches, independently parsed and verified
    // from raw blocks in the earlier retained BM1396 CPU-oracle work. Reusing
    // ledger data imports no BM1396 wire, chip geometry or driver authority.
    let retained: serde_json::Value =
        serde_json::from_str(include_str!("bm1396_mining_probe_vectors.json")).unwrap();
    let case = &retained["cases"][index];
    let header = bytes::<80>(case["header_hex"].as_str().unwrap());
    let expected_hash = bytes::<32>(case["header_hash"].as_str().unwrap());
    let coinbase = hex::decode(case["coinbase_hex"].as_str().unwrap()).unwrap();
    let mut previous_pool = header[4..36].to_vec();
    for word in previous_pool.chunks_exact_mut(4) {
        word.reverse();
    }
    let word = |offset| u32::from_le_bytes(header[offset..offset + 4].try_into().unwrap());
    // Exercise the production ordinary-pool parser before filling the session
    // metadata. The parser receives the original V1 per-word prevhash format.
    let notify = serde_json::json!({"id": null, "method": "mining.notify", "params": [
        format!("mainnet-{}", case["height"].as_u64().unwrap()),
        hex::encode(previous_pool), hex::encode(&coinbase[..48]),
        hex::encode(&coinbase[56..]), case["merkle_branches"],
        format!("{:08x}", word(0)), format!("{:08x}", word(72)),
        format!("{:08x}", word(68)), true
    ]});
    let PoolMessage::Notify {
        job_id,
        prev_hash,
        coinbase1,
        coinbase2,
        merkle_branches,
        version,
        nbits,
        ntime,
        clean_jobs,
    } = parse_pool_message(&notify.to_string()).unwrap()
    else {
        panic!("notify expected")
    };
    let generation = WorkGeneration {
        session: 41,
        job: 71 + index as u64,
    };
    let job = JobTemplate {
        work_generation: generation,
        v1_work_domain: None, // Offline reconstruction allocates no nonce values.
        job_id: job_id.clone(),
        prev_block_hash: bytes(&prev_hash),
        coinbase1: hex::decode(coinbase1).unwrap(),
        coinbase2: hex::decode(coinbase2).unwrap(),
        merkle_branches: merkle_branches.iter().map(|branch| bytes(branch)).collect(),
        version: u32::from_str_radix(&version, 16).unwrap(),
        nbits: u32::from_str_radix(&nbits, 16).unwrap(),
        ntime: u32::from_str_radix(&ntime, 16).unwrap(),
        clean_jobs,
        share_target: expected_hash,
        extranonce1: coinbase[48..52].to_vec(),
        extranonce2_size: 4,
        version_mask: 0,
        merkle_root: [0; 32],
        pool_difficulty: 1.0,
    };
    let history = CapturedHistory {
        generation,
        job_id,
        chain_selector: 3,
        history_index: 0x1234,
        nonce2: u64::from(u32::from_le_bytes(coinbase[52..56].try_into().unwrap())),
    };
    // Synthesized already-captured words, not a physical FIFO observation.
    let fifo = [
        0x9234_5a83,
        u32::from_be_bytes(header[76..80].try_into().unwrap()),
        0xc700_006d,
        0xa1b2_c3d4,
    ];
    (job, history, fifo, header, expected_hash)
}

fn prepare(job: &JobTemplate, history: &CapturedHistory) -> PreparedJob {
    PreparedJob::from_pool_job(job, history.chain_selector, history.history_index).unwrap()
}

#[test]
fn ordinary_pool_jobs_staged_payload_and_fifo_reconstruct_two_mainnet_headers() {
    for index in 0..2 {
        let (job, history, fifo, expected_header, expected_hash) = fixture(index);
        let prepared = prepare(&job, &history);
        let padded_length = (prepared.payload().coinbase_layout() & 0xff) as usize * 64;
        assert_eq!(&prepared.payload().bytes()[52..56], &[0; 4]);
        assert_eq!(prepared.payload().coinbase_layout() >> 16, 52);
        assert_eq!(
            prepared.payload().merkle_count() as usize,
            job.merkle_branches.len()
        );
        assert_eq!(
            &prepared.payload().bytes()[padded_length..padded_length + 32],
            &job.merkle_branches[0]
        );
        let result = prepared
            .qualify_capture(fifo, &history, job.work_generation)
            .unwrap();
        assert_eq!(result.header, expected_header);
        assert_eq!(result.hash_be, expected_hash);
        assert_eq!(result.full_version, job.version);
        assert_eq!(
            result.canonical_nonce.to_le_bytes(),
            expected_header[76..80]
        );
        assert_eq!(result.extranonce2, history.nonce2.to_le_bytes()[..4]);
        assert!(
            result.meets_pool_target,
            "exact 256-bit equality is a valid share"
        );
    }
}

#[test]
fn exact_target_one_below_rejects_without_float_roundtrip() {
    for index in 0..2 {
        let (mut job, history, fifo, _, hash) = fixture(index);
        job.share_target = hash;
        job.share_target[31] -= 1;
        job.pool_difficulty = f64::NAN;
        let result = prepare(&job, &history)
            .qualify_capture(fifo, &history, job.work_generation)
            .unwrap();
        assert_eq!(result.hash_be, hash);
        assert!(!result.meets_pool_target);
        job.share_target[31] += 2;
        job.pool_difficulty = f64::INFINITY;
        assert!(
            prepare(&job, &history)
                .qualify_capture(fifo, &history, job.work_generation)
                .unwrap()
                .meets_pool_target
        );
    }
}

#[test]
fn independent_oracle_distinguishes_all_three_byte_order_faults() {
    let expected = [
        [
            "86caaa374cfeb06fd6789e39e1850d6a5633be321a41afae7f84a7fc9b61a1b6",
            "f4df6b27ee45120f42c29e1bfc8e613540ac0687585be0f5bc165bc81c49505c",
            "9c37711000f935aed41db6ac67e35b5d48b79c72d7713ca133343a1e77d5a2fc",
        ],
        [
            "9ca6cf8813012d22671b19bdf883338308ad6e90156b3c6592b54014b5e319ec",
            "a5f2b88690eee76819d40b6205cc67446e73ba89bad92577ee5d866e3655c56d",
            "666f47a9c66e636630b8e02be1de600ecec3aadd7c4fccdb1f06f8b411fbfcc9",
        ],
    ];
    // Exact constants independently derived by hashlib from retained ledger
    // bytes, not by the production Rust hashing/header helpers.
    for (index, expected_hashes) in expected.iter().enumerate() {
        for (fault, expected_hash) in expected_hashes.iter().enumerate() {
            let (mut job, mut history, mut fifo, _, _) = fixture(index);
            match fault {
                0 => history.nonce2 = u64::from((history.nonce2 as u32).swap_bytes()),
                1 => fifo[1] = fifo[1].swap_bytes(),
                2 => {
                    for word in job.prev_block_hash.chunks_exact_mut(4) {
                        word.reverse();
                    }
                }
                _ => unreachable!(),
            }
            let result = prepare(&job, &history)
                .qualify_capture(fifo, &history, job.work_generation)
                .unwrap();
            assert_eq!(result.hash_be, bytes::<32>(expected_hash));
            assert!(!result.meets_pool_target);
        }
    }
}

#[test]
fn wrong_job_chain_history_and_generation_never_join() {
    let (job, history, fifo, _, _) = fixture(0);
    let prepared = prepare(&job, &history);
    for fault in 0..7 {
        let mut changed = history.clone();
        let mut raw = fifo;
        match fault {
            0 => changed.generation.session += 1,
            1 => changed.generation.job += 1,
            2 => changed.job_id.push_str("-reused"),
            3 => changed.chain_selector ^= 1,
            4 => changed.history_index ^= 1,
            5 => raw[0] ^= 1,
            6 => raw[0] ^= 1 << 16,
            _ => unreachable!(),
        }
        assert_eq!(
            prepared
                .qualify_capture(raw, &changed, job.work_generation)
                .unwrap_err(),
            QualificationError::HistoryBindingMismatch
        );
    }
    let next = WorkGeneration {
        session: job.work_generation.session,
        job: job.work_generation.job + 1,
    };
    assert_eq!(
        prepared.qualify_capture(fifo, &history, next).unwrap_err(),
        QualificationError::SupersededGeneration
    );
}

#[test]
fn malformed_fifo_and_register_records_do_not_become_shares() {
    let (job, history, fifo, _, _) = fixture(0);
    let prepared = prepare(&job, &history);
    for (first, error) in [
        (
            fifo[0] & !0x80,
            QualificationError::Fifo(FifoReplyError::MissingNonceIndicator),
        ),
        (
            (fifo[0] & !0x80) | 0x40,
            QualificationError::Fifo(FifoReplyError::MissingNonceIndicator),
        ),
        (
            fifo[0] | 0x40,
            QualificationError::Fifo(FifoReplyError::CrcIndicator),
        ),
        (0x1234_0003, QualificationError::NotNonce),
        (
            0x6000_0003,
            QualificationError::Fifo(FifoReplyError::UnexpectedRegisterTag),
        ),
    ] {
        let mut raw = fifo;
        raw[0] = first;
        assert_eq!(
            prepared
                .qualify_capture(raw, &history, job.work_generation)
                .unwrap_err(),
            error
        );
    }
}

#[test]
fn extranonce_width_is_exact_and_never_silently_truncates_history() {
    let (base, history, fifo, _, _) = fixture(0);
    for width in 1..=8 {
        let mut job = base.clone();
        job.extranonce2_size = width;
        let prepared = prepare(&job, &history);
        let mut changed = history.clone();
        changed.nonce2 = if width == 8 {
            u64::MAX
        } else {
            (1u64 << (width * 8)) - 1
        };
        let result = prepared
            .qualify_capture(fifo, &changed, job.work_generation)
            .unwrap();
        assert_eq!(result.extranonce2, vec![0xff; width]);
        if width < 8 {
            changed.nonce2 += 1;
            assert!(matches!(
                prepared.qualify_capture(fifo, &changed, job.work_generation),
                Err(QualificationError::Extranonce2(
                    WorkBuildError::Extranonce2OutOfDomain { .. }
                ))
            ));
        }
    }
    for width in [0, 9, usize::MAX] {
        let mut job = base.clone();
        job.extranonce2_size = width;
        assert_eq!(
            PreparedJob::from_pool_job(&job, 3, 0x1234).unwrap_err(),
            QualificationError::InvalidExtranonce2Width
        );
    }
}

#[test]
fn prepared_payload_target_and_header_metadata_survive_later_pool_mutation() {
    let (mut job, history, fifo, header, hash) = fixture(0);
    let prepared = prepare(&job, &history);
    job.coinbase1.fill(0);
    job.coinbase2.fill(0);
    job.extranonce1.fill(0);
    job.merkle_branches.reverse();
    job.prev_block_hash.fill(0);
    job.version ^= 0xffff;
    job.ntime += 60;
    job.nbits = 0;
    job.version_mask = u32::MAX;
    job.share_target.fill(0);
    job.job_id.clear();
    let result = prepared
        .qualify_capture(fifo, &history, job.work_generation)
        .unwrap();
    assert_eq!(result.header, header);
    assert_eq!(result.hash_be, hash);
    assert!(result.meets_pool_target);
}

#[test]
fn native_version_field_changes_only_negotiated_bits_and_never_time() {
    let (mut job, history, mut fifo, original_header, _) = fixture(0);
    fifo[2] |= 1 << 8;
    assert_eq!(
        prepare(&job, &history)
            .qualify_capture(fifo, &history, job.work_generation)
            .unwrap_err(),
        QualificationError::ReturnedVersionOutsideMask
    );
    job.version_mask = 1 << 13;
    let result = prepare(&job, &history)
        .qualify_capture(fifo, &history, job.work_generation)
        .unwrap();
    assert_eq!(result.full_version, 0x2004);
    assert_eq!(&result.header[4..], &original_header[4..]);
    assert_eq!(
        result.hash_be,
        bytes::<32>("8137e2939b4dcfe735dfd3880ec3d0f19aa092a12dd6cb383d3750dbe0291151")
    );
    assert!(!result.meets_pool_target);
    // A repeated already-set bit is stock OR semantics, not a changed bit.
    job.version = 0x2004;
    job.version_mask = 0;
    assert_eq!(
        prepare(&job, &history)
            .qualify_capture(fifo, &history, job.work_generation)
            .unwrap()
            .header,
        result.header
    );
}

#[test]
fn selector_and_history_boundaries_are_checked_without_numeric_aliases() {
    let (job, mut history, mut fifo, header, _) = fixture(1);
    history.chain_selector = 15;
    history.history_index = 0x7fff;
    fifo[0] = 0xffff_5a8f;
    assert_eq!(
        prepare(&job, &history)
            .qualify_capture(fifo, &history, job.work_generation)
            .unwrap()
            .header,
        header
    );
    assert_eq!(
        PreparedJob::from_pool_job(&job, 16, 0).unwrap_err(),
        QualificationError::ChainSelectorOutOfRange
    );
    assert_eq!(
        PreparedJob::from_pool_job(&job, 0, 0x8000).unwrap_err(),
        QualificationError::HistoryIndexOutOfRange
    );
    let mut missing = job.clone();
    missing.job_id.clear();
    assert_eq!(
        PreparedJob::from_pool_job(&missing, 0, 0).unwrap_err(),
        QualificationError::MissingJobIdentity
    );
    missing = job.clone();
    missing.work_generation = WorkGeneration::UNTRACKED;
    assert_eq!(
        PreparedJob::from_pool_job(&missing, 0, 0).unwrap_err(),
        QualificationError::MissingJobIdentity
    );
    missing = job;
    missing.merkle_root = [1; 32];
    assert_eq!(
        PreparedJob::from_pool_job(&missing, 0, 0).unwrap_err(),
        QualificationError::CoinbaseJobRequired
    );
}

#[path = "s23e_u2h_publication.rs"]
mod publication;

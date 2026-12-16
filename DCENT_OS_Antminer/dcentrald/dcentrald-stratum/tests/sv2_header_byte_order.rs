//! Nonuniform header oracle across the SV2-to-V1 work boundary.
//! The published 80-byte header is from the Bitcoin developer reference:
//! https://developer.bitcoin.org/reference/block_chain.html#block-headers
//! SV2 U256 fields are little-endian, with prev_hash already in header order:
//! https://stratumprotocol.org/specification/03-protocol-overview/
//! The complete suite needs JD to cover all four adapter entry points.
#![cfg(feature = "jd")]

use dcentrald_stratum::types::JobTemplate;
use dcentrald_stratum::v1::difficulty::nbits_to_target;
use dcentrald_stratum::v1::job::process_job;
use dcentrald_stratum::v2::adapter::{
    custom_job_solution_context, custom_job_to_job_template, extended_job_to_job_template,
    extended_job_to_v1_notify, sv2_to_job_template, ExtendedJobAssembly,
};
use dcentrald_stratum::v2::jd::CustomJobCandidate;
use dcentrald_stratum::v2::types::{NewExtendedMiningJob, NewMiningJob, SetNewPrevHash};
use dcentrald_stratum::{
    compute_midstate_from_prefix, validate_share, WorkBuilder, WorkGeneration,
};
use sha2::{Digest, Sha256};

const PUBLISHED_HEADER: &str = concat!(
    "02000000",
    "b6ff0b1b1680a2862a30ca44d346d9e8910d334beb48ca0c0000000000000000",
    "9d10aa52ee949386ca9385695f04ede270dda20810decd12bc9b048aaab31471",
    "24d95a5430c31b18fe9f0864",
);
const PUBLISHED_HASH: &str = "000000000000000009a11b3972c8e532fe964de937c9e0096b43814e67af3728";
const V1_PREV_HASH: &str = "1b0bffb686a2801644ca302ae8d946d34b330d910cca48eb0000000000000000";

fn published_header() -> [u8; 80] {
    hex::decode(PUBLISHED_HEADER).unwrap().try_into().unwrap()
}

fn previous_block() -> SetNewPrevHash {
    let header = published_header();
    SetNewPrevHash {
        channel_id: 7,
        job_id: 11,
        prev_hash: header[4..36].try_into().unwrap(),
        min_ntime: 1_415_239_972,
        nbits: 0x181b_c330,
    }
}

fn sha256d(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(Sha256::digest(bytes)).into()
}

fn assert_work_header(template: &JobTemplate, expected: &[u8; 80]) {
    let work = WorkBuilder::new().next_work(template).unwrap();
    let mut actual = [0u8; 80];
    actual[..4].copy_from_slice(&work.version.to_le_bytes());
    actual[4..36].copy_from_slice(&work.prev_block_hash);
    actual[36..68].copy_from_slice(&work.merkle_root);
    actual[68..72].copy_from_slice(&work.ntime.to_le_bytes());
    actual[72..76].copy_from_slice(&work.nbits.to_le_bytes());
    actual[76..].copy_from_slice(&expected[76..]);
    assert_eq!(
        &actual, expected,
        "ASIC work must hash the independent raw header"
    );

    let nonce = u32::from_le_bytes(expected[76..].try_into().unwrap());
    let mut target = sha256d(expected);
    target.reverse();
    let mut tail = [0u8; 12];
    tail[..4].copy_from_slice(&work.merkle4);
    tail[4..8].copy_from_slice(&work.ntime.to_le_bytes());
    tail[8..].copy_from_slice(&work.nbits.to_le_bytes());
    assert!(
        validate_share(&work.midstates[0], &tail, nonce, &target,),
        "the canonical header's exact hash boundary must validate via the ASIC midstate path"
    );
}

fn extended_job() -> NewExtendedMiningJob {
    NewExtendedMiningJob {
        channel_id: 7,
        job_id: 11,
        future_job: false,
        version: 2,
        version_rolling_allowed: false,
        merkle_path: vec![[0x42; 32]],
        coinbase_tx_prefix: hex::decode(concat!(
            "0100000001",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "ffffffff0803010203",
        ))
        .unwrap(),
        coinbase_tx_suffix: hex::decode("ffffffff010000000000000000015100000000").unwrap(),
    }
}

fn extended_header() -> [u8; 80] {
    // Independently serialized valid transaction with EN1=aabb and EN2=0000.
    // Literal oracle avoids using either production coinbase assembler.
    let coinbase = hex::decode(concat!(
        "0100000001",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "ffffffff0803010203aabb0000ffffffff010000000000000000015100000000",
    ))
    .unwrap();
    let mut merkle_input = sha256d(&coinbase).to_vec();
    merkle_input.extend_from_slice(&[0x42; 32]);
    let merkle = sha256d(&merkle_input);
    let mut header = published_header();
    header[36..68].copy_from_slice(&merkle);
    header
}

#[test]
fn standard_work_preserves_published_bitcoin_header_and_valid_nonce() {
    let header = published_header();
    let mut displayed_hash = sha256d(&header);
    displayed_hash.reverse();
    assert_eq!(hex::encode(displayed_hash), PUBLISHED_HASH);
    assert!(displayed_hash <= nbits_to_target(previous_block().nbits));
    let job = NewMiningJob {
        channel_id: 7,
        job_id: 11,
        future_job: false,
        version: 2,
        merkle_root: header[36..68].try_into().unwrap(),
    };
    let template = sv2_to_job_template(&job, &previous_block(), 7, &[], 0, [0xff; 32]);
    assert_work_header(&template, &header);
}

#[test]
fn extended_work_preserves_raw_prev_hash_through_real_work_builder() {
    let job = extended_job();
    let prev = previous_block();
    let template = extended_job_to_job_template(ExtendedJobAssembly {
        job_id: job.job_id,
        version: job.version,
        version_rolling_allowed: false,
        prev_hash: prev.prev_hash,
        nbits: prev.nbits,
        ntime: prev.min_ntime,
        coinbase_tx_prefix: &job.coinbase_tx_prefix,
        coinbase_tx_suffix: &job.coinbase_tx_suffix,
        merkle_path: &job.merkle_path,
        extranonce_prefix: &[0xaa, 0xbb],
        extranonce: &[0, 0],
        version_mask: 0,
        share_target: [0xff; 32],
    });
    assert_work_header(&template, &extended_header());
}

#[test]
fn proxy_notify_uses_v1_order_and_v1_processing_recovers_raw_header() {
    let job = extended_job();
    let notify = extended_job_to_v1_notify(&job, &previous_block(), "proxy-11", true);
    assert_eq!(notify.prev_hash_hex, V1_PREV_HASH);
    let template = JobTemplate {
        work_generation: WorkGeneration::UNTRACKED,
        v1_work_domain: None,
        job_id: notify.job_id,
        prev_block_hash: hex::decode(notify.prev_hash_hex)
            .unwrap()
            .try_into()
            .unwrap(),
        coinbase1: hex::decode(notify.coinbase1_hex).unwrap(),
        coinbase2: hex::decode(notify.coinbase2_hex).unwrap(),
        merkle_branches: notify
            .merkle_branches_hex
            .iter()
            .map(|value| hex::decode(value).unwrap().try_into().unwrap())
            .collect(),
        version: 2,
        nbits: previous_block().nbits,
        ntime: previous_block().min_ntime,
        clean_jobs: true,
        share_target: [0xff; 32],
        extranonce1: vec![0xaa, 0xbb],
        extranonce2_size: 2,
        version_mask: 0,
        merkle_root: [0; 32],
        pool_difficulty: 1.0,
    };
    let (merkle, midstate, _) = process_job(&template, 0).unwrap();
    let expected = extended_header();
    assert_eq!(&merkle, &expected[36..68]);
    assert_eq!(
        midstate,
        compute_midstate_from_prefix(expected[..64].try_into().unwrap())
    );
}

#[test]
fn custom_job_work_and_solution_context_match_independent_header() {
    let prev = previous_block();
    let candidate = CustomJobCandidate {
        template_id: 3,
        mining_job_token: vec![1],
        version: 2,
        prev_hash: prev.prev_hash,
        min_ntime: prev.min_ntime,
        nbits: prev.nbits,
        target: [0xff; 32],
        coinbase_tx_version: 1,
        coinbase_prefix: vec![3, 1, 2, 3],
        coinbase_tx_input_nsequence: u32::MAX,
        coinbase_tx_outputs: hex::decode("0100000000000000000151").unwrap(),
        coinbase_tx_locktime: 0,
        merkle_path: vec![[0x42; 32]],
        tx_count: 2,
        coinbase_value_remaining_sats: 0,
    };
    let template =
        custom_job_to_job_template(&candidate, 11, &[0xaa, 0xbb], &[0, 0], 0, [0xff; 32]);
    let context = custom_job_solution_context(&candidate, 11, 7, &[0xaa, 0xbb], &[0, 0]);
    let expected = extended_header();
    let nonce = u32::from_le_bytes(expected[76..].try_into().unwrap());
    assert_eq!(context.assemble_header(nonce, prev.min_ntime, 2), expected);
    assert_work_header(&template, &expected);
}

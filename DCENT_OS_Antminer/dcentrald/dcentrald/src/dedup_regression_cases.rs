// SPDX-License-Identifier: GPL-3.0-only
// Proposed opt-in child test module of work_dispatcher_rx; not run by author.
// A future Root harness must include the exact baseline/candidate RX Source,
// actual work_ledger and actual SerialMiningEngineBookkeeping definitions.
use super::*;
use std::time::Instant;

const GENESIS_NONCE: u32 = 0x7c2b_ac1d;
const GENESIS_HEADER: &str = concat!(
    "01000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a",
    "29ab5f49ffff001d1dac2b7c",
);
const GENESIS_HASH_BE: &str =
    "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";

fn bytes<const N: usize>(text: &str) -> [u8; N] {
    assert_eq!(text.len(), N * 2);
    std::array::from_fn(|i| u8::from_str_radix(&text[2*i..2*i+2], 16).unwrap())
}

fn record(mask: u32, versions: &[u32], serial: u64) -> LedgerRecord<Arc<WorkEntry>> {
    let header = bytes::<80>(GENESIS_HEADER);
    let mut midstates = Vec::new();
    for version in versions {
        let mut prefix = [0; 64];
        prefix.copy_from_slice(&header[..64]);
        prefix[..4].copy_from_slice(&version.to_le_bytes());
        midstates.push(dcentrald_stratum::work::compute_midstate_from_prefix(&prefix));
    }
    let mut merkle_root = [0; 32];
    merkle_root.copy_from_slice(&header[36..68]);
    let mut header_tail = [0; 12];
    header_tail.copy_from_slice(&header[64..76]);
    LedgerRecord {
        dispatch_serial: serial,
        dispatched_at: Instant::now(),
        payload: Arc::new(WorkEntry {
            work_generation: dcentrald_stratum::WorkGeneration::UNTRACKED,
            pool_target_difficulty: 1.0,
            job_id: "AUTHORED genesis dedup".into(),
            extranonce2: "00000000".into(),
            ntime: 0x495f_ab29,
            version: 1,
            share_target: bytes("00000000ffff0000000000000000000000000000000000000000000000000000"),
            version_bits_per_midstate: versions.iter().map(|v| {
                (mask != 0).then(|| format!("{:08x}", v & mask))
            }).collect(),
            pool_version_mask: mask,
            midstates,
            merkle_root,
            prev_block_hash: [0; 32],
            header_tail,
        }),
    }
}

fn nonce(slot: u8, value: u32) -> NonceResult {
    NonceResult { nonce: value, chip_index: 0, work_id: 7,
        solution_id: 0xa7, midstate_idx: slot }
}

#[test]
fn repeated_genesis_slots_are_one_share_in_either_arrival_order() {
    // Literal one-bit rollover, independently enumerated; no candidate key
    // helper computes the expected equivalence classes {0,2} and {1,3}.
    let work = record(0x2000, &[1, 0x2001, 1, 0x2001], 0);
    let a = select_share_fields(&work.payload, 0).unwrap();
    let b = select_share_fields(&work.payload, 2).unwrap();
    let header_a = dispatcher_build_header(&work.payload, a.version, GENESIS_NONCE);
    let header_b = dispatcher_build_header(&work.payload, b.version, GENESIS_NONCE);
    assert_eq!(header_a, bytes::<80>(GENESIS_HEADER));
    assert_eq!(header_a, header_b);
    assert_eq!(full_header_hash_be(&header_a), bytes::<32>(GENESIS_HASH_BE));
    assert!(full_header_hash_be(&header_a) <= work.payload.share_target);
    for order in [[0, 2], [2, 0]] {
        let mut seen = SerialMiningEngineBookkeeping::work_dispatcher();
        assert!(admit_unique_nonce(&mut seen, &work, &nonce(order[0], GENESIS_NONCE)));
        assert!(!admit_unique_nonce(&mut seen, &work, &nonce(order[1], GENESIS_NONCE)),
            "two slots submitting the exact known valid header are one share");
    }
}

#[test]
fn repeated_nonzero_versions_are_one_share() {
    let work = record(0x2000, &[1, 0x2001, 1, 0x2001], 0);
    let mut seen = SerialMiningEngineBookkeeping::work_dispatcher();
    assert!(admit_unique_nonce(&mut seen, &work, &nonce(1, GENESIS_NONCE)));
    assert!(!admit_unique_nonce(&mut seen, &work, &nonce(3, GENESIS_NONCE)));
    // This test is dedup identity only; the rolled header is not claimed to
    // satisfy the genesis target with this nonce.
}

#[test]
fn genuinely_distinct_versions_remain_distinct_candidates() {
    let work = record(0x6000, &[1, 0x2001, 0x4001, 0x6001], 0);
    let mut seen = SerialMiningEngineBookkeeping::work_dispatcher();
    for slot in 0..4 {
        assert!(admit_unique_nonce(&mut seen, &work, &nonce(slot, GENESIS_NONCE)));
    }
}

#[test]
fn different_nonce_or_dispatch_serial_remains_distinct() {
    let work = record(0x2000, &[1, 0x2001, 1, 0x2001], 0);
    let other = record(0x2000, &[1, 0x2001, 1, 0x2001], 1);
    let mut seen = SerialMiningEngineBookkeeping::work_dispatcher();
    assert!(admit_unique_nonce(&mut seen, &work, &nonce(0, GENESIS_NONCE)));
    assert!(admit_unique_nonce(&mut seen, &work, &nonce(2, GENESIS_NONCE + 1)));
    assert!(admit_unique_nonce(&mut seen, &other, &nonce(2, GENESIS_NONCE)));
}

#[test]
fn unrolled_duplicates_keep_existing_collapse() {
    let work = record(0, &[1; 4], 0);
    let mut seen = SerialMiningEngineBookkeeping::work_dispatcher();
    assert!(admit_unique_nonce(&mut seen, &work, &nonce(0, GENESIS_NONCE)));
    assert!(!admit_unique_nonce(&mut seen, &work, &nonce(3, GENESIS_NONCE)));
}

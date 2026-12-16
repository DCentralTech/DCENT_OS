use dcentrald_stratum::{work::MiningWork, WorkGeneration};
use serde_json::Value;

pub(super) const GEN: WorkGeneration = WorkGeneration { session: 7, job: 1 };
pub(super) const KAT: &str = include_str!("../../src/serial_mining/fixtures/cv1835-kat.json");

pub(super) fn bytes<const N: usize>(s: &str) -> [u8; N] {
    hex::decode(s).unwrap().try_into().unwrap()
}

pub(super) fn work(data: &Value, row: &Value) -> MiningWork {
    let mut previous: [u8; 32] = bytes(data["notify"]["previous"].as_str().unwrap());
    for word in previous.chunks_exact_mut(4) {
        word.reverse();
    }
    let merkle: [u8; 32] = bytes(row["merkle"].as_str().unwrap());
    MiningWork {
        work_generation: GEN,
        pool_target_difficulty: dcentrald_stratum::v1::difficulty::hash_to_difficulty(&bytes(
            data["target"].as_str().unwrap(),
        )),
        midstates: vec![],
        merkle4: merkle[28..].try_into().unwrap(),
        ntime: 1700000000,
        nbits: 0x1d00ffff,
        job_id: "cv-fixture".into(),
        extranonce2: row["extra"].as_str().unwrap().into(),
        version: 0x20000000,
        version_mask: 0x6000,
        share_target: bytes(data["target"].as_str().unwrap()),
        merkle_root: merkle,
        prev_block_hash: previous,
    }
}

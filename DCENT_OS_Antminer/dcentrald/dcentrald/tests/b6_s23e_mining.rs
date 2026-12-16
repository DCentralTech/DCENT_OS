// SPDX-License-Identifier: GPL-3.0-only
//! FR-1.8 declaration plus synthetic inventories and mainnet block 400001.
//! CPU-only checks, including per-chain return association. No FIFO owner.

#[path = "../src/s23e_u2h_mining_work.rs"]
mod s23e_u2h_mining_work;
#[path = "../src/b6_mining/u2h.rs"]
mod u2h;

use dcentrald_stratum::{types::JobTemplate, work_domain::WorkGeneration};
use s23e_u2h_mining_work::{CapturedHistory, QualificationError};
use sha2::{Digest, Sha256};
use u2h::{EnumeratedChain, Inventory, Profile, StockIdentity, WorkError};

const TARGET: &str = "am2-s23e-u2h";
const STOCK: &str = "ae5c7ba7ad9fc676ed3440ce1e10db314fa9627c1d917e7d4fd3f229652458d1";
const FR18: StockIdentity<'static> = StockIdentity {
    board_target: TARGET,
    release: "20260921",
    package_sha256: STOCK,
    member_sha256: STOCK,
    minerfs_sha256: "b0e514964b6f8642c5028990283e3bccabafe83e8b31ef0a6baceb5cbdcb995e",
};
const P1: (&str, &str, Profile) = (
    "U2HB83601",
    "b766947ec4e27add208350fb1cae2aef07bddfbf9471df389a0c2cf1471976a5",
    Profile::U2hb83601,
);
const P2: (&str, &str, Profile) = (
    "U2HB83602",
    "422a5724ab460c3db79a4fe67893181ae2aae0c1619713d9194905b646f3083f",
    Profile::U2hb83602,
);

fn inventory(profile: Profile) -> [EnumeratedChain; 4] {
    [7, 15, 0, 9].map(|selector| EnumeratedChain {
        selector,
        installed_profile: profile,
        chips: 80,
    })
}

#[test]
fn u2h_inventory_rejects_crossed_inputs_before_job_preparation() {
    for (expected, sibling) in [(P1, P2), (P2, P1)] {
        let chains = inventory(expected.2);
        let bind =
            |observed: &[EnumeratedChain]| Inventory::bind(FR18, expected.0, expected.1, observed);
        assert_eq!(
            Inventory::bind(
                StockIdentity {
                    board_target: "amlogic-s23",
                    ..FR18
                },
                expected.0,
                expected.1,
                &chains
            )
            .unwrap_err(),
            WorkError::StockIdentity
        );
        assert_eq!(
            Inventory::bind(
                StockIdentity {
                    package_sha256: sibling.1,
                    ..FR18
                },
                expected.0,
                expected.1,
                &chains
            )
            .unwrap_err(),
            WorkError::StockIdentity
        );
        assert_eq!(
            Inventory::bind(FR18, expected.0, sibling.1, &chains).unwrap_err(),
            WorkError::ProfileIdentity
        );
        for changed in [
            StockIdentity {
                release: "20260920",
                ..FR18
            },
            StockIdentity {
                member_sha256: sibling.1,
                ..FR18
            },
            StockIdentity {
                minerfs_sha256: STOCK,
                ..FR18
            },
        ] {
            assert_eq!(
                Inventory::bind(changed, expected.0, expected.1, &chains).unwrap_err(),
                WorkError::StockIdentity
            );
        }
        assert_eq!(bind(&chains[..3]).unwrap_err(), WorkError::BoardCount);
        let mut extra = chains.to_vec();
        extra.push(chains[0]);
        assert_eq!(bind(&extra).unwrap_err(), WorkError::BoardCount);
        for i in 0..4 {
            let mut input = chains;
            input[i].installed_profile = sibling.2;
            assert_eq!(bind(&input).unwrap_err(), WorkError::IdentityMismatch);
            input[i] = chains[i];
            input[i].chips = 79;
            assert_eq!(bind(&input).unwrap_err(), WorkError::ChipCount);
            input[i] = chains[i];
            input[i].selector = 16;
            assert_eq!(bind(&input).unwrap_err(), WorkError::InvalidSelector);
            input[i].selector = chains[(i + 1) % 4].selector;
            assert_eq!(bind(&input).unwrap_err(), WorkError::RepeatedSelector);
        }
    }
}

fn qualify(profile: (&str, &str, Profile)) {
    let chains = inventory(profile.2);
    let bound = Inventory::bind(FR18, profile.0, profile.1, &chains).unwrap();
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../src/bm1396_mining_probe_vectors.json")).unwrap();
    let block = &vectors["cases"][0];
    assert_eq!(block["height"], 400001);
    let header: [u8; 80] = hex::decode(block["header_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let coinbase = hex::decode(block["coinbase_hex"].as_str().unwrap()).unwrap();
    let mut prevhash: [u8; 32] = header[4..36].try_into().unwrap();
    for word in prevhash.chunks_exact_mut(4) {
        word.reverse();
    }
    let word = |i| u32::from_le_bytes(header[i..i + 4].try_into().unwrap());
    let job = JobTemplate {
        work_generation: WorkGeneration {
            session: 11,
            job: 7,
        },
        job_id: "400001".into(),
        prev_block_hash: prevhash,
        coinbase1: coinbase[..48].to_vec(),
        extranonce1: coinbase[48..52].to_vec(),
        extranonce2_size: 4,
        coinbase2: coinbase[56..].to_vec(),
        merkle_branches: block["merkle_branches"]
            .as_array()
            .unwrap()
            .iter()
            .map(|b| {
                hex::decode(b.as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap()
            })
            .collect(),
        version: word(0),
        ntime: word(68),
        nbits: word(72),
        clean_jobs: true,
        share_target: hex::decode(block["header_hash"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
        version_mask: 0,
        pool_difficulty: 1.0,
        merkle_root: [0; 32],
        v1_work_domain: None,
    };
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/b6/u2h-vectors.json")).unwrap();
    let expected_payload = &fixture["test_inputs"];
    let prepared = bound.prepare(&job, 0x7534).unwrap();
    assert_eq!(prepared.len(), 4);
    for (index, work) in prepared.iter().enumerate() {
        assert_eq!(
            work.payload().bytes().len() as u64,
            expected_payload["tx_payload_length"].as_u64().unwrap()
        );
        assert_eq!(
            hex::encode(Sha256::digest(work.payload().bytes())),
            expected_payload["tx_payload_sha256"].as_str().unwrap()
        );
        let selector = chains[index].selector;
        let history = CapturedHistory {
            generation: job.work_generation,
            job_id: job.job_id.clone(),
            chain_selector: selector,
            history_index: 0x7534,
            nonce2: u64::from(u32::from_le_bytes(coinbase[52..56].try_into().unwrap())),
        };
        let fifo = [
            0xf5340080 | u32::from(selector),
            word(76).swap_bytes(),
            0,
            0,
        ];
        let result = work
            .qualify_capture(fifo, &history, job.work_generation)
            .unwrap();
        assert_eq!(result.header, header);
        assert_eq!(result.hash_be, job.share_target);
        assert!(result.meets_pool_target);
        let foreign = &prepared[(index + 1) % 4];
        assert_eq!(
            foreign
                .qualify_capture(fifo, &history, job.work_generation)
                .unwrap_err(),
            QualificationError::HistoryBindingMismatch
        );
        let stale = WorkGeneration {
            session: 12,
            job: 7,
        };
        assert_eq!(
            work.qualify_capture(fifo, &history, stale).unwrap_err(),
            QualificationError::SupersededGeneration
        );
    }
}

#[test]
fn u2hb83601_prepares_and_resolves_all_four_chains() {
    qualify(P1);
}

#[test]
fn u2hb83602_prepares_and_resolves_all_four_chains() {
    qualify(P2);
}

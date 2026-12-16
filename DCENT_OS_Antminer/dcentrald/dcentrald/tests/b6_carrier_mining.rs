// SPDX-License-Identifier: GPL-3.0-only
//! Stock identity and V1 work assignment model. No runtime image, electrical source
//! or peripheral is supplied. Work is prepared in memory only.
#[path = "../src/b6_mining/carrier.rs"]
mod carrier;

use carrier::{CarrierUnit, ChainIdentity, Controller, Medium, Refusal, StockIdentity};
use dcentrald_stratum::v1::job::build_block_header;
use dcentrald_stratum::{MiningWork, WorkGeneration};
use sha2::{Digest, Sha256};

const GEN: WorkGeneration = WorkGeneration { session: 4, job: 3 };
const PLUS_135: StockIdentity = StockIdentity {
    board_target: "am2-s21plus-hydro",
    medium: Medium::Water,
    controller: Controller::Zynq,
    stock_sha256: "ad8a695385bdd29a81975b5f8cefcc5a196546b9f825b7e5c5d5b92e937de53a",
    member_sha256: "e604ab785fa68964a35011ea73cfbeb8e25daf83d7008899ac936ed1e0b20b8d",
};
const HV_135: StockIdentity = StockIdentity {
    board_target: "am2-s21plus-hydro-hv",
    ..PLUS_135
};
const T21_XIL: StockIdentity = StockIdentity {
    board_target: "t21-xil",
    controller: Controller::Zynq,
    medium: Medium::Air,
    stock_sha256: "d08a617223c8916c717f1aa1474e116782726d5c4f9667bfd2c28a170dca9edd",
    member_sha256: "19bb2be829d0f18c53e1d821b9f7d4dc996bbe833b36dd4fa6e074452b012f25",
};

fn unit<'a>(
    id: StockIdentity<'a>,
    selector: &'a str,
    chip_id: u16,
    addresses: &[u8],
) -> Result<CarrierUnit<'a>, Refusal> {
    let chains = [2, 0, 1].map(|slot| ChainIdentity {
        slot,
        selector,
        chip_id,
        addresses,
    });
    CarrierUnit::resolve(id, &chains)
}

fn stock_addresses(n: usize, interval: u8) -> Vec<u8> {
    (0..n)
        .rev()
        .map(|pos| u8::try_from(pos).unwrap() * interval)
        .collect()
}

// The slot 0 header, nonce and expected SHA256d are from public block 400001.
// Slots 1 and 2 use synthetic Merkle roots to distinguish the work allocations.
fn allocations() -> ([MiningWork; 3], [u8; 80], String) {
    let cases: serde_json::Value =
        serde_json::from_str(include_str!("../src/bm1396_mining_probe_vectors.json")).unwrap();
    let case = &cases["cases"][0];
    let header: [u8; 80] = hex::decode(case["header_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let jobs = std::array::from_fn(|slot| {
        let mut merkle_root: [u8; 32] = header[36..68].try_into().unwrap();
        merkle_root[0] ^= slot as u8;
        MiningWork {
            work_generation: GEN,
            pool_target_difficulty: 1.0,
            midstates: vec![],
            merkle4: merkle_root[28..].try_into().unwrap(),
            ntime: u32::from_le_bytes(header[68..72].try_into().unwrap()),
            nbits: u32::from_le_bytes(header[72..76].try_into().unwrap()),
            job_id: "captured-job".to_owned(),
            extranonce2: format!("{slot:08x}"),
            version: u32::from_le_bytes(header[..4].try_into().unwrap()),
            version_mask: 0,
            share_target: hex::decode(case["header_hash"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
            merkle_root,
            prev_block_hash: header[4..36].try_into().unwrap(),
        }
    });
    (
        jobs,
        header,
        case["header_hash"].as_str().unwrap().to_owned(),
    )
}

fn check_assignment(id: StockIdentity, selector: &str, chip: u16, n: usize, interval: u8) {
    let unit = unit(id, selector, chip, &stock_addresses(n, interval)).unwrap();
    let (jobs, header, expected_hash) = allocations();
    let batch = unit.assign(GEN, jobs).unwrap();
    assert_eq!(batch.unit.identity.board_target, id.board_target);
    assert_eq!(batch.unit.identity.member_sha256, id.member_sha256);
    assert_eq!(batch.unit.selector, selector);
    for slot in 0..3 {
        assert_eq!(
            batch.work(GEN, slot).unwrap().extranonce2,
            format!("{slot:08x}")
        );
    }
    let work = batch.work(GEN, 0).unwrap();
    let reconstructed = build_block_header(
        work.version,
        &work.prev_block_hash,
        &work.merkle_root,
        work.ntime,
        work.nbits,
        u32::from_le_bytes(header[76..].try_into().unwrap()),
    );
    assert_eq!(reconstructed, header);
    let mut digest = Sha256::digest(Sha256::digest(reconstructed));
    digest.reverse();
    assert_eq!(hex::encode(digest), expected_hash);
    assert!(batch
        .work(
            WorkGeneration {
                session: GEN.session + 1,
                ..GEN
            },
            0
        )
        .is_none());
    assert!(batch.work(GEN, 3).is_none());
}

#[test]
fn ordinary_fr1135_h6hb70701_assigns_work_to_three_slots() {
    check_assignment(PLUS_135, "H6HB70701", 0x1370, 95, 2);
}

#[test]
fn hv_fr1135_h6hb70704_assigns_work_to_three_slots() {
    check_assignment(HV_135, "H6HB70704", 0x1370, 95, 2);
}

#[test]
fn t21_fr120_zynq_and_cv_each_assign_work_to_three_slots() {
    check_assignment(T21_XIL, "BHB68701", 0x1368, 108, 2);
    check_assignment(
        StockIdentity {
            board_target: "cv1835-t21",
            controller: Controller::Cv1835,
            member_sha256: "0798c01c102f594c1d58060f80adf285f37c726a8bf1522bfcb1a4bf0a92bbc5",
            ..T21_XIL
        },
        "BHB68701",
        0x1368,
        108,
        2,
    );
}

#[test]
fn fr1135_both_crossed_selectors_and_wrong_medium_refuse_before_work() {
    let addresses = stock_addresses(95, 2);
    for (id, sibling) in [(PLUS_135, "H6HB70704"), (HV_135, "H6HB70701")] {
        assert_eq!(
            unit(id, sibling, 0x1370, &addresses).unwrap_err(),
            Refusal::SelectorMismatch
        );
    }
    assert_eq!(
        unit(
            StockIdentity {
                medium: Medium::Immersion,
                ..PLUS_135
            },
            "H6HB70701",
            0x1370,
            &addresses
        )
        .unwrap_err(),
        Refusal::UnknownProductOrMember
    );
    for sibling in ["H6HB70702", "H6HB70706", "H6HB70707"] {
        assert_eq!(
            unit(PLUS_135, sibling, 0x1370, &addresses).unwrap_err(),
            Refusal::SelectorMismatch
        );
    }
}

#[test]
fn t21_dashed_and_crossed_member_refuse_before_work() {
    let addresses = stock_addresses(108, 2);
    assert_eq!(
        unit(T21_XIL, "BHB68701-", 0x1368, &addresses).unwrap_err(),
        Refusal::SelectorMismatch
    );
    for id in [
        StockIdentity {
            controller: Controller::Amlogic,
            ..T21_XIL
        },
        StockIdentity {
            member_sha256: "ed36895d79598ef9397daa05c1b70187070a3ef6ed1ab55cc75bce41e639a930",
            ..T21_XIL
        },
        StockIdentity {
            member_sha256: "0798c01c102f594c1d58060f80adf285f37c726a8bf1522bfcb1a4bf0a92bbc5",
            ..T21_XIL
        },
    ] {
        assert_eq!(
            unit(id, "BHB68701", 0x1368, &addresses).unwrap_err(),
            Refusal::UnknownProductOrMember
        );
    }
}

#[test]
fn fr123_address_interval_does_not_transfer_to_fr1135() {
    let previous = StockIdentity {
        stock_sha256: "b7ece471d71f225965db94721a95a4e3c09ef1eed50c637e30639e7e3bf08719",
        member_sha256: "16b9e67520945d5ca2009b9810539cd1b2a5f302364a31c20974b97f5e4db0bd",
        ..PLUS_135
    };
    let old = stock_addresses(95, 1);
    check_assignment(previous, "H6HB70701", 0x1370, 95, 1);
    assert_eq!(
        unit(PLUS_135, "H6HB70701", 0x1370, &old).unwrap_err(),
        Refusal::AddressPopulationMismatch
    );
}

#[test]
fn population_requires_unique_complete_addresses_and_slots() {
    let mut addresses = stock_addresses(95, 2);
    let selector = "H6HB70701";
    for bad in [stock_addresses(94, 2), stock_addresses(96, 2), vec![0; 95]] {
        assert_eq!(
            unit(PLUS_135, selector, 0x1370, &bad).unwrap_err(),
            Refusal::AddressPopulationMismatch
        );
    }
    assert_eq!(
        unit(PLUS_135, selector, 0x1368, &addresses).unwrap_err(),
        Refusal::SiliconMismatch
    );
    addresses.swap(12, 13);
    let mut chains = [0, 1, 2].map(|slot| ChainIdentity {
        slot,
        selector,
        chip_id: 0x1370,
        addresses: &addresses,
    });
    assert_eq!(
        CarrierUnit::resolve(PLUS_135, &chains[..2]).unwrap_err(),
        Refusal::MissingOrDuplicateSlot
    );
    chains[1].slot = 0;
    assert_eq!(
        CarrierUnit::resolve(PLUS_135, &chains).unwrap_err(),
        Refusal::MissingOrDuplicateSlot
    );
}

#[test]
fn job_allocation_requires_three_distinct_headers_in_one_generation() {
    let unit = unit(PLUS_135, "H6HB70701", 0x1370, &stock_addresses(95, 2)).unwrap();
    let (jobs, _, _) = allocations();
    let mut wrong = jobs.clone();
    wrong[1].work_generation.job += 1;
    assert!(matches!(unit.assign(GEN, wrong), Err(Refusal::StaleWork)));
    let mut wrong = jobs.clone();
    wrong[2].extranonce2 = wrong[1].extranonce2.clone();
    assert!(matches!(
        unit.assign(GEN, wrong),
        Err(Refusal::DuplicateWork)
    ));
    let mut wrong = jobs.clone();
    wrong[1].merkle_root = wrong[0].merkle_root;
    assert!(matches!(
        unit.assign(GEN, wrong),
        Err(Refusal::DuplicateWork)
    ));
    let mut wrong = jobs;
    wrong[2].job_id.clear();
    assert!(matches!(
        unit.assign(GEN, wrong),
        Err(Refusal::MissingPoolWork)
    ));
}

#[test]
fn immersion_and_opaque_aml_t21_require_separate_owners() {
    for (target, stock, selector) in [
        (
            "amlogic-s21imm",
            "ed69008ff01c5668374e38f0f607ca5e04a16fa8eb61bc840b04fbf1e35117ce",
            "IHB68601",
        ),
        (
            "amlogic-s21xpimm",
            "861bb50fab4e36c81c0fe4d3fdea671da5d2653604cf61a170b5e444f3d552a0",
            "M1HB70601",
        ),
    ] {
        let id = StockIdentity {
            board_target: target,
            controller: Controller::Amlogic,
            medium: Medium::Immersion,
            stock_sha256: stock,
            member_sha256: stock,
        };
        assert_eq!(
            unit(id, selector, 0x1368, &[]).unwrap_err(),
            Refusal::ImmersionOwnerUnavailable
        );
        assert_eq!(
            unit(
                StockIdentity {
                    medium: Medium::Water,
                    ..id
                },
                selector,
                0x1368,
                &[]
            )
            .unwrap_err(),
            Refusal::UnknownProductOrMember
        );
    }
    let aml = StockIdentity {
        board_target: "am3-t21",
        controller: Controller::Amlogic,
        member_sha256: "ed36895d79598ef9397daa05c1b70187070a3ef6ed1ab55cc75bce41e639a930",
        ..T21_XIL
    };
    assert_eq!(
        unit(aml, "BHB68701", 0x1368, &[]).unwrap_err(),
        Refusal::AmlT21OwnerUnavailable
    );
}

#[test]
fn no_pool_stale_job_and_missing_v1_allocator_produce_no_batch() {
    use carrier::BatchError;
    use dcentrald_stratum::{JobTemplate, WorkBuildError};
    let unit = unit(PLUS_135, "H6HB70701", 0x1370, &stock_addresses(95, 2)).unwrap();
    assert!(matches!(
        unit.prepare_v1(GEN, None),
        Err(BatchError::Identity(Refusal::MissingPoolWork))
    ));
    let mut job = JobTemplate {
        work_generation: GEN,
        v1_work_domain: None,
        job_id: "valid-id".to_owned(),
        prev_block_hash: [1; 32],
        coinbase1: vec![1],
        coinbase2: vec![2],
        merkle_branches: vec![],
        version: 0x20000000,
        nbits: 0x1d00ffff,
        ntime: 1,
        clean_jobs: true,
        share_target: [0x7f; 32],
        extranonce1: vec![3],
        extranonce2_size: 4,
        version_mask: 0,
        merkle_root: [0; 32],
        pool_difficulty: 1.0,
    };
    assert!(matches!(unit.prepare_v1(GEN,Some(&job)),
        Err(BatchError::Allocation(WorkBuildError::MissingV1WorkDomain(g))) if g == GEN));
    job.work_generation.job += 1;
    assert!(matches!(
        unit.prepare_v1(GEN, Some(&job)),
        Err(BatchError::Identity(Refusal::StaleWork))
    ));
}

#[test]
fn fr142_uses_verified_zynq_child_for_both_water_boards() {
    let id = StockIdentity {
        board_target: "am2-s21e-hydro",
        controller: Controller::Zynq,
        medium: Medium::Water,
        stock_sha256: "4c8343588ec93ce2395f0ea2fd2cb1d40d2cb88ff222d4d9f91f556a443ba660",
        member_sha256: "2c63387f2d5980f6f70dfcd7da2c3bb46eddfc05ff2748435a7dfcf9315a693d",
    };
    for selector in ["H6HB70801", "H6HB70802"] {
        check_assignment(id, selector, 0x1370, 85, 1);
        for other in [
            id.stock_sha256,
            "8e43272e96d49d3577c35eaae3ce4c84b9895fb0ea024d1610257aaabea6bed7",
        ] {
            assert_eq!(
                unit(
                    StockIdentity {
                        member_sha256: other,
                        ..id
                    },
                    selector,
                    0x1370,
                    &stock_addresses(85, 1)
                )
                .unwrap_err(),
                Refusal::UnknownProductOrMember
            );
        }
    }
}

#[test]
fn every_modeled_release_selector_builds_only_its_observed_population() {
    #[derive(serde::Deserialize)]
    struct Row {
        target: String,
        outer: String,
        member: String,
        selector: String,
        controller: String,
        medium: String,
        asic: String,
        chips: usize,
        interval: u8,
    }
    #[derive(serde::Deserialize)]
    struct Ledger {
        rows: Vec<Row>,
    }

    let ledger: Ledger = serde_json::from_str(include_str!("fixtures/b6/carriers.json")).unwrap();
    assert_eq!(ledger.rows.len(), 25);
    let mut tested = std::collections::HashSet::new();
    for row in &ledger.rows {
        assert!(tested.insert((&row.target, &row.member, &row.selector)));
        let id = StockIdentity {
            board_target: &row.target,
            stock_sha256: &row.outer,
            member_sha256: &row.member,
            controller: match row.controller.as_str() {
                "Zynq" => Controller::Zynq,
                "CV1835" => Controller::Cv1835,
                other => panic!("unexpected fixture controller {other}"),
            },
            medium: match row.medium.as_str() {
                "air" => Medium::Air,
                "liquid" => Medium::Water,
                other => panic!("unexpected fixture medium {other}"),
            },
        };
        let chip = match row.asic.as_str() {
            "BM1368" => 0x1368,
            "BM1370" => 0x1370,
            other => panic!("unexpected fixture silicon {other}"),
        };
        check_assignment(id, &row.selector, chip, row.chips, row.interval);
        assert_eq!(
            unit(
                id,
                &row.selector,
                chip,
                &stock_addresses(row.chips - 1, row.interval)
            )
            .unwrap_err(),
            Refusal::AddressPopulationMismatch,
            "{}",
            row.target
        );
    }
}

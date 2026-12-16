// SPDX-License-Identifier: GPL-3.0-only
//! Pure work-preparation tests. Only the Plus page is from a held capture.
//! The other two selectors, chip counts and nonce are modeled inputs.
#[path = "../src/b6_mining/air.rs"]
mod air;
#[allow(dead_code)]
#[path = "f04_oracle/bitcoin_oracle.rs"]
mod bitcoin_oracle;

use air::{AirChain, AirInventory, PreparationError};
use bitcoin_oracle::BlockHeader;
use dcentrald_stratum::{share_pipeline::MiningWork, WorkGeneration};
use serde::Deserialize;

#[derive(Deserialize)]
struct Member {
    target: String,
    date: String,
    member: String,
    selector: String,
    chips: u16,
}

#[derive(Deserialize)]
struct Vectors {
    header: String,
    hash: String,
    body: String,
    members: Vec<Member>,
}

fn vectors() -> Vectors {
    serde_json::from_str(include_str!("fixtures/b6/air-vectors.json")).unwrap()
}

fn factory_page(selector: &str) -> [u8; 256] {
    if selector == "A3HB70701" {
        return *include_bytes!("../src/serial_mining/fixtures/bm1370-a3hb70701.bin");
    }
    let mut page = [0; 256];
    page[0] = 1;
    page[1..1 + selector.len()].copy_from_slice(selector.as_bytes());
    page
}

fn chains<'a>(m: &Member, page: &'a [u8]) -> [AirChain<'a>; 3] {
    [2, 0, 1].map(|slot| AirChain {
        slot,
        factory_page: page,
        chip_id: 0x1370,
        observed_chips: m.chips,
    })
}

fn work(header: &BlockHeader) -> MiningWork {
    MiningWork {
        work_generation: WorkGeneration {
            session: 14,
            job: 6,
        },
        pool_target_difficulty: 64.0,
        midstates: Vec::new(),
        merkle4: header.merkle_root[28..].try_into().unwrap(),
        ntime: header.timestamp,
        nbits: header.nbits,
        job_id: "modeled-400001".into(),
        extranonce2: "00000000".into(),
        version: header.version,
        version_mask: 0,
        share_target: header.target().unwrap(),
        merkle_root: header.merkle_root,
        prev_block_hash: header.prev_hash,
    }
}

fn prepare_exact_member(index: usize) {
    let vectors = vectors();
    let m = &vectors.members[index];
    let page = factory_page(&m.selector);
    let inventory = AirInventory::bind(&m.target, &m.date, &m.member, &chains(m, &page)).unwrap();
    let header = BlockHeader::from_wire(&hex::decode(&vectors.header).unwrap()).unwrap();
    let work = work(&header);
    let (slots, frame) = inventory.prepare(24, &work, work.work_generation).unwrap();
    assert_eq!(slots, [2, 0, 1]);
    assert_eq!(hex::encode(frame), vectors.body);
    // Reconstruct only from the outbound body and the independent block nonce.
    let mut header_bytes = Vec::from(&frame[80..84]);
    for words in [&frame[48..80], &frame[16..48]] {
        for word in words.rchunks_exact(4) {
            header_bytes.extend_from_slice(word);
        }
    }
    header_bytes.extend_from_slice(&frame[12..16]);
    header_bytes.extend_from_slice(&frame[8..12]);
    header_bytes.extend_from_slice(&header.nonce.to_le_bytes());
    let reconstructed = BlockHeader::from_wire(&header_bytes).unwrap();
    assert_eq!(reconstructed, header);
    assert_eq!(hex::encode(reconstructed.display_hash()), vectors.hash);
    assert!(reconstructed.meets_target());
    for stale in [
        WorkGeneration::UNTRACKED,
        WorkGeneration {
            session: 13,
            job: 6,
        },
        WorkGeneration {
            session: 14,
            job: 7,
        },
    ] {
        assert_eq!(
            inventory.prepare(24, &work, stale),
            Err(PreparationError::JobGeneration)
        );
    }
    for invalid in [1, 7, 25, 128, 255] {
        assert_eq!(
            inventory.prepare(invalid, &work, work.work_generation),
            Err(PreparationError::AsicJobId)
        );
    }
}

#[test]
fn s21plus_fr115_prepares_exact_work() {
    prepare_exact_member(0);
}
#[test]
fn s21plusplus_fr16_prepares_exact_work() {
    prepare_exact_member(1);
}
#[test]
fn s21proplus_fr1106_prepares_exact_work() {
    prepare_exact_member(2);
}
#[test]
fn s21proplus_fr188_prepares_exact_work() {
    prepare_exact_member(3);
}

#[test]
fn every_chain_requires_exact_slot_page_member_and_enumeration() {
    let vectors = vectors();
    for m in &vectors.members {
        let page = factory_page(&m.selector);
        let population = chains(m, &page);
        let bind =
            |chains: &[AirChain<'_>]| AirInventory::bind(&m.target, &m.date, &m.member, chains);
        for sibling in &vectors.members {
            if sibling.member != m.member {
                assert_eq!(
                    AirInventory::bind(&m.target, &m.date, &sibling.member, &population)
                        .unwrap_err(),
                    PreparationError::StockMember
                );
            }
            if sibling.selector != m.selector {
                let other_page = factory_page(&sibling.selector);
                for slot in 0..3 {
                    let mut mixed = population;
                    mixed[slot].factory_page = &other_page;
                    assert_eq!(bind(&mixed).unwrap_err(), PreparationError::BoardName);
                }
            }
        }
        assert_eq!(
            bind(&population[..2]).unwrap_err(),
            PreparationError::ChainCount
        );
        let mut extra = population.to_vec();
        extra.push(population[0]);
        assert_eq!(bind(&extra).unwrap_err(), PreparationError::ChainCount);
        for slot in 0..3 {
            for chips in [m.chips - 1, m.chips + 1] {
                let mut seen = population;
                seen[slot].observed_chips = chips;
                assert_eq!(bind(&seen).unwrap_err(), PreparationError::Enumeration);
            }
            let mut seen = population;
            seen[slot].chip_id = 0x1368;
            assert_eq!(bind(&seen).unwrap_err(), PreparationError::Enumeration);
            seen[slot] = population[slot];
            seen[slot].factory_page = &page[..255];
            assert_eq!(bind(&seen).unwrap_err(), PreparationError::FactoryPage);
            for invalid in [3, population[(slot + 1) % 3].slot] {
                seen[slot] = population[slot];
                seen[slot].slot = invalid;
                assert_eq!(bind(&seen).unwrap_err(), PreparationError::Slot);
            }
        }
        assert_eq!(
            AirInventory::bind(
                &m.target,
                "20260630",
                "8a524711e24bccca82166d5c064a182f84cdd9a3976b5693a660ce0aa9c9c168",
                &population
            )
            .unwrap_err(),
            PreparationError::StockMember
        );
    }
}

use dcentrald_common::s21_generation_admission::{
    verify_power_polarity, ElectricalTarget, PolarityEvidenceError, RailSample,
};
#[path = "../../dcentrald-common/src/s21_generation_admission/metered_session.rs"]
mod metered_session;

#[test]
fn same_revision_foreign_unit_and_prior_owner_cannot_complete_unwind() {
    use metered_session::{MeteredSession, WitnessError};
    use std::num::NonZeroU128;
    let target = ElectricalTarget {
        board_target: "amlogic-s21plus",
        control_board_revision: "synthetic-carrier",
        hashboard_revision: "A3HB70701",
        psu_model: "synthetic-psu",
    };
    let first = NonZeroU128::new(1).unwrap();
    let second = NonZeroU128::new(2).unwrap();
    let owner = MeteredSession::new(target, first);
    let restart = MeteredSession::new(target, first);
    let foreign = MeteredSession::new(target, second);
    let energized = RailSample {
        target,
        commanded_gpio_level: true,
        gpio_readback_level: true,
        rail_mv: 12_000,
        elapsed_ms: 0,
    };
    let off = RailSample {
        target,
        commanded_gpio_level: false,
        gpio_readback_level: false,
        rail_mv: 100,
        elapsed_ms: 400,
    };
    let on = || owner.record(first, energized);
    let proof = || owner.pair(on(), owner.record(first, off)).unwrap();
    assert_eq!(owner.consume(proof()), Ok(()));
    assert_eq!(foreign.consume(proof()), Err(WitnessError::ForeignUnit));
    assert_eq!(restart.consume(proof()), Err(WitnessError::StaleSession));
    assert_eq!(
        owner.pair(on(), owner.record(second, off)).err(),
        Some(WitnessError::ForeignUnit)
    );
    assert_eq!(
        owner.pair(on(), foreign.record(second, off)).err(),
        Some(WitnessError::ForeignUnit)
    );
    assert_eq!(
        owner.pair(on(), restart.record(first, off)).err(),
        Some(WitnessError::StaleSession)
    );
    assert_eq!(
        owner
            .pair(
                on(),
                owner.record(
                    first,
                    RailSample {
                        target: ElectricalTarget {
                            psu_model: "other",
                            ..target
                        },
                        ..off
                    }
                )
            )
            .err(),
        Some(WitnessError::TargetMismatch)
    );
    assert_eq!(
        owner
            .pair(
                on(),
                owner.record(
                    first,
                    RailSample {
                        rail_mv: 1100,
                        ..off
                    }
                )
            )
            .err(),
        Some(WitnessError::Rail(
            PolarityEvidenceError::SafeOffRailTooHigh
        ))
    );
}

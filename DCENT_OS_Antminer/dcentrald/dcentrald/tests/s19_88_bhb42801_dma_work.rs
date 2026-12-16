// SPDX-License-Identifier: GPL-3.0-only
//! Verify exact, ordered BHB42801 DMA publication in an isolated replay.

#[path = "../src/s19_88_bhb42801_dma_work.rs"]
mod s19_88_bhb42801_dma_work;
#[path = "../src/s19_88_bhb42801_rolled_work.rs"]
mod s19_88_bhb42801_rolled_work;
#[path = "../src/s19_88_bhb42801_work_association.rs"]
mod s19_88_bhb42801_work_association;

use dcentrald_stratum::{
    types::JobTemplate, work::reverse_endianness_per_word_pub, work_domain::WorkGeneration,
};
use s19_88_bhb42801_dma_work::{
    verify_publication, DmaWindow, DmaWorkError, Observation, Replacement,
};
use s19_88_bhb42801_rolled_work::{RegisterValue, RolledWorkError};
use s19_88_bhb42801_work_association::CaptureBinding;
use serde_json::Value;

const BINDING: CaptureBinding = CaptureBinding {
    generation: WorkGeneration {
        session: 88,
        job: 1,
    },
    chain_selector: 3,
    history_index: 0x7534,
};

struct Fixture {
    dma: Value,
    job: JobTemplate,
    packet: Vec<u8>,
    payload: Vec<u8>,
    nonce2: [u8; 4],
    candidate: [u8; 16],
    history: [u8; 64],
    header: [u8; 80],
}

fn decode(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

fn number(value: &Value) -> u32 {
    value.as_u64().unwrap().try_into().unwrap()
}

impl Fixture {
    fn new(index: usize) -> Self {
        let dma_vectors: Value =
            serde_json::from_str(include_str!("fixtures/s19_88_bhb42801_dma_work.json")).unwrap();
        let dma = dma_vectors["cases"][index].clone();
        let roll: Value =
            serde_json::from_str(include_str!("fixtures/s19_88_bhb42801_rolled_work.json"))
                .unwrap();
        let case = &roll["cases"][number(&dma["rolled_case"]) as usize];
        let captured: Value = serde_json::from_str(include_str!(
            "fixtures/s19_88_bhb42801_stock_work_replay.json"
        ))
        .unwrap();
        let vectors: Value =
            serde_json::from_str(include_str!("../src/bm1396_mining_probe_vectors.json")).unwrap();
        let block = &vectors["cases"][0];
        assert_eq!(block["height"], roll["block_height"]);
        let raw = decode(&block["header_hex"]);
        let coinbase = decode(&block["coinbase_hex"]);
        let mut previous = raw[4..36].try_into().unwrap();
        reverse_endianness_per_word_pub(&mut previous);
        let header_word = |at| u32::from_le_bytes(raw[at..at + 4].try_into().unwrap());
        Self {
            job: JobTemplate {
                work_generation: BINDING.generation,
                job_id: "bhb42801-dma-400001".into(),
                prev_block_hash: previous,
                coinbase1: coinbase[..48].to_vec(),
                coinbase2: coinbase[56..].to_vec(),
                merkle_branches: block["merkle_branches"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|branch| decode(branch).try_into().unwrap())
                    .collect(),
                version: number(&case["base_version"]),
                nbits: header_word(72),
                ntime: header_word(68),
                clean_jobs: true,
                share_target: decode(&case["modeled_rolled_hash"]).try_into().unwrap(),
                extranonce1: coinbase[48..52].to_vec(),
                extranonce2_size: 4,
                version_mask: number(&roll["pool_mask"]),
                merkle_root: [0; 32],
                pool_difficulty: 1.0,
                v1_work_domain: None,
            },
            packet: decode(&case["packet"]),
            payload: decode(&dma["payload"]),
            dma,
            nonce2: coinbase[52..56].try_into().unwrap(),
            candidate: decode(&captured["return"]).try_into().unwrap(),
            history: decode(&case["modeled_rolled_history"]).try_into().unwrap(),
            header: decode(&case["modeled_rolled_header"]).try_into().unwrap(),
        }
    }

    fn window(&self) -> DmaWindow {
        DmaWindow {
            physical_base: number(&self.dma["physical_base"]),
            reserved_bytes: 0x22_0000,
        }
    }

    fn replacement(&self) -> Replacement<'_, '_> {
        Replacement {
            job: &self.job,
            packet: &self.packet,
            binding: BINDING,
            assigned_nonce2: &self.nonce2,
            register20_parameter: number(&self.dma["register20_parameter"]),
        }
    }

    fn trace<'a>(&'a self, readback: &'a [u8]) -> Vec<Observation<'a>> {
        use Observation::*;
        self.dma["observations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|step| {
                let offset = number(&step[1]);
                match step[0].as_str().unwrap() {
                    "read" => RegisterRead(RegisterValue(offset as usize, number(&step[2]))),
                    "write" => RegisterWrite(RegisterValue(offset as usize, number(&step[2]))),
                    "bank-write" => BankWrite(offset, &self.payload),
                    "bank-read" => BankReadback(offset, readback),
                    "delay-us" => DelayMicros(offset),
                    other => panic!("unexpected fixture operation {other}"),
                }
            })
            .collect()
    }
}

#[test]
fn both_inactive_banks_publish_the_independently_modeled_rolled_work() {
    for index in 0..2 {
        let fixture = Fixture::new(index);
        let published = verify_publication(
            fixture.window(),
            fixture.replacement(),
            &fixture.trace(&fixture.payload),
        )
        .unwrap();
        assert_eq!(published.bank_offset, number(&fixture.dma["expected_bank"]));
        let share = published
            .work
            .qualify(
                &fixture.candidate,
                &fixture.history,
                BINDING,
                BINDING.generation,
            )
            .unwrap();
        assert_eq!(share.bytes, fixture.header);
        assert_eq!(share.hash_be, fixture.job.share_target);
        assert!(share.meets_pool_target);
    }
}

#[test]
fn an_intact_coinbase_cannot_hide_a_damaged_merkle_branch_readback() {
    let fixture = Fixture::new(0);
    let mut damaged = fixture.payload.clone();
    let coinbase_bytes = number(&fixture.dma["padded_coinbase_bytes"]) as usize;
    damaged[coinbase_bytes + 31] ^= 1;
    assert_eq!(damaged[..coinbase_bytes], fixture.payload[..coinbase_bytes]);
    assert_eq!(
        verify_publication(
            fixture.window(),
            fixture.replacement(),
            &fixture.trace(&damaged)
        )
        .err(),
        Some(DmaWorkError::BankReadback),
    );
    assert_eq!(
        verify_publication(
            fixture.window(),
            fixture.replacement(),
            &fixture.trace(&fixture.payload[..coinbase_bytes]),
        )
        .err(),
        Some(DmaWorkError::BankReadback),
    );
}

#[test]
fn a_pending_run_a_moved_bank_or_bad_selector_readback_blocks_publication() {
    use Observation::RegisterRead;
    let fixture = Fixture::new(1);
    let verify = |record| verify_publication(fixture.window(), fixture.replacement(), record).err();
    let current = fixture.trace(&fixture.payload);
    let control = number(&fixture.dma["control_register"]) as usize;
    let bank = number(&fixture.dma["bank_register"]) as usize;
    let mut running = current.clone();
    running[4] = RegisterRead(RegisterValue(control, 0x40));
    assert_eq!(verify(&running), Some(DmaWorkError::WorkStillRunning));
    let mut moved = current.clone();
    let staged = fixture.window().physical_base + number(&fixture.dma["expected_bank"]);
    moved[5] = RegisterRead(RegisterValue(bank, staged));
    assert_eq!(verify(&moved), Some(DmaWorkError::ActiveBank));
    let active = fixture.window().physical_base + number(&fixture.dma["active_bank"]);
    let mut stale = current;
    stale[7] = RegisterRead(RegisterValue(bank, active));
    assert_eq!(verify(&stale), Some(DmaWorkError::RegisterReadback));
}

#[test]
fn reservation_bounds_and_published_length_are_checked_before_rearm() {
    use Observation::{RegisterRead, RegisterWrite};
    let fixture = Fixture::new(0);
    let record = fixture.trace(&fixture.payload);
    let window = DmaWindow {
        reserved_bytes: 0x21_ffff,
        ..fixture.window()
    };
    assert_eq!(
        verify_publication(window, fixture.replacement(), &record).err(),
        Some(DmaWorkError::Reservation),
    );
    let window = DmaWindow {
        physical_base: 0xfff0_0000,
        ..fixture.window()
    };
    assert_eq!(
        verify_publication(window, fixture.replacement(), &record).err(),
        Some(DmaWorkError::Reservation),
    );
    let mut length_changed = record.clone();
    let length_address = number(&fixture.dma["payload_length_register"]) as usize;
    let position = record
        .iter()
        .position(|event| {
            *event == RegisterWrite(RegisterValue(length_address, fixture.payload.len() as u32))
        })
        .unwrap();
    length_changed[position] = RegisterWrite(RegisterValue(
        length_address,
        fixture.payload.len() as u32 - 32,
    ));
    assert_eq!(
        verify_publication(fixture.window(), fixture.replacement(), &length_changed).err(),
        Some(DmaWorkError::UnexpectedObservation),
    );
    let mut lost_rearm = record;
    *lost_rearm.last_mut().unwrap() = RegisterRead(RegisterValue(
        number(&fixture.dma["control_register"]) as usize,
        0x0400,
    ));
    assert_eq!(
        verify_publication(fixture.window(), fixture.replacement(), &lost_rearm).err(),
        Some(DmaWorkError::Rolling(RolledWorkError::RunningControl)),
    );
}

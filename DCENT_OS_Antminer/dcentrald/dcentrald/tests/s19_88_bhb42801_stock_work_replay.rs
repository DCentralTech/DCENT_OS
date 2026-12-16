// SPDX-License-Identifier: GPL-3.0-only
//! Modeled BHB42801 format replay against the retained block 400001.

#[path = "../src/s19_88_bhb42801_work_association.rs"]
mod s19_88_bhb42801_work_association;

use dcentrald_common::bm1391_stock_work::bm1391_stock_job_crc16;
use dcentrald_hal::{
    s19_88_bhb42801_work::{decode_candidate, CandidateError, ReturnFifoCount, StockRegisterTable},
    s19_xp_hydro_work::{decode_job, WorkError},
};
use dcentrald_stratum::{
    types::JobTemplate, v1::job::build_block_header, work::reverse_endianness_per_word_pub,
    work_domain::WorkGeneration, WorkBuilder,
};
use s19_88_bhb42801_work_association::{
    AssociationError, CaptureBinding, DispatchHistory, WorkAssociation,
};
use serde_json::Value;

const CHAIN: u8 = 3;
const SLOT: u16 = 0x7534;
const GENERATION: WorkGeneration = WorkGeneration {
    session: 88,
    job: 1,
};

fn from_hex(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

struct Fixture {
    job: JobTemplate,
    packet: Vec<u8>,
    record: [u8; 16],
    history: [u8; 64],
    assigned_nonce2: [u8; 4],
    header: [u8; 80],
    capture: CaptureBinding,
}

impl Fixture {
    fn new() -> Self {
        let replay: Value = serde_json::from_str(include_str!(
            "fixtures/s19_88_bhb42801_stock_work_replay.json"
        ))
        .unwrap();
        let vectors: Value =
            serde_json::from_str(include_str!("../src/bm1396_mining_probe_vectors.json")).unwrap();
        let block = &vectors["cases"][0];
        assert_eq!(block["height"], replay["block_height"]);
        let header: [u8; 80] = from_hex(&block["header_hex"]).try_into().unwrap();
        let coinbase = from_hex(&block["coinbase_hex"]);
        let mut previous_pool = header[4..36].try_into().unwrap();
        reverse_endianness_per_word_pub(&mut previous_pool);
        let word = |at| u32::from_le_bytes(header[at..at + 4].try_into().unwrap());
        Self {
            job: JobTemplate {
                work_generation: GENERATION,
                job_id: "bhb42801-block-400001".into(),
                prev_block_hash: previous_pool,
                coinbase1: coinbase[..48].to_vec(),
                coinbase2: coinbase[56..].to_vec(),
                merkle_branches: block["merkle_branches"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|branch| from_hex(branch).try_into().unwrap())
                    .collect(),
                version: word(0),
                nbits: word(72),
                ntime: word(68),
                clean_jobs: true,
                share_target: from_hex(&block["header_hash"]).try_into().unwrap(),
                extranonce1: coinbase[48..52].to_vec(),
                extranonce2_size: 4,
                version_mask: 0,
                merkle_root: [0; 32],
                pool_difficulty: 1.0,
                v1_work_domain: None,
            },
            packet: from_hex(&replay["packet"]),
            record: from_hex(&replay["return"]).try_into().unwrap(),
            history: from_hex(&replay["history"]).try_into().unwrap(),
            assigned_nonce2: coinbase[52..56].try_into().unwrap(),
            header,
            capture: CaptureBinding {
                generation: GENERATION,
                chain_selector: CHAIN,
                history_index: SLOT,
            },
        }
    }

    fn bind(&self) -> WorkAssociation<'_> {
        WorkAssociation::bind(&self.job, &self.packet, CHAIN, SLOT).unwrap()
    }
}

#[test]
fn both_file_backed_read_plans_reconstruct_the_same_independent_header() {
    let fixture = Fixture::new();
    let envelope = decode_job(&fixture.packet).unwrap();
    assert!(envelope.fields.job_id_changed);
    assert_eq!(envelope.fields.ticket_setting, Some(0x0f));
    let association = fixture.bind();
    assert_eq!(StockRegisterTable::from_captured_plug_word(0), None);
    for (plug_word, expected_table, high_word_offset) in [
        (0x4000_0007, StockRegisterTable::ZeroBranch, 0x14),
        (0x7fff_ffff, StockRegisterTable::ZeroBranch, 0x14),
        (0x8000_0000, StockRegisterTable::NonzeroBranch, 0x18),
        (0x8100_0000, StockRegisterTable::NonzeroBranch, 0x18),
    ] {
        let table = StockRegisterTable::from_captured_plug_word(plug_word).unwrap();
        assert_eq!(table, expected_table);
        let offsets = table.return_offsets();
        assert_eq!(offsets, [0x10, high_word_offset, 0x10, high_word_offset]);
        // Each iteration provides distinct input for repeated offsets, as
        // reading a FIFO again at the same register consumes the next word.
        let capture = [0x10, high_word_offset, 0x10, high_word_offset]
            .into_iter()
            .zip(fixture.record.chunks_exact(4));
        let mut bytes = [0u8; 16];
        for ((offset, (captured, word)), destination) in offsets
            .into_iter()
            .zip(capture)
            .zip(bytes.chunks_exact_mut(4))
        {
            assert_eq!(offset, captured);
            destination.copy_from_slice(word);
        }
        let result = association
            .qualify(&bytes, &fixture.history, fixture.capture, GENERATION)
            .unwrap();
        assert_eq!(result.bytes, fixture.header);
        assert_eq!(result.hash_be, fixture.job.share_target);
        assert!(result.meets_pool_target);

        let mut root_job = fixture.job.clone();
        root_job.extranonce2_size = 0;
        root_job.merkle_root = fixture.header[36..68].try_into().unwrap();
        let work = WorkBuilder::new().next_work(&root_job).unwrap();
        let candidate = decode_candidate(&bytes).unwrap();
        assert_eq!(
            build_block_header(
                work.version,
                &work.prev_block_hash,
                &work.merkle_root,
                work.ntime,
                work.nbits,
                candidate.nonce,
            ),
            result.bytes,
        );
    }
}

#[test]
fn diagnostic_halfword_and_unused_history_seed_bytes_do_not_alter_the_header() {
    let fixture = Fixture::new();
    let association = fixture.bind();
    let mut record = fixture.record;
    record[9..11].copy_from_slice(&0xffffu16.to_le_bytes());
    let mut history = fixture.history;
    history[12..16].copy_from_slice(&[0x19; 4]);
    let result = association
        .qualify(&record, &history, fixture.capture, GENERATION)
        .unwrap();
    assert_eq!(result.bytes, fixture.header);
    assert_eq!(result.hash_be, fixture.job.share_target);
}

#[test]
fn flags_and_incomplete_fifo_records_cannot_select_a_history_row() {
    let fixture = Fixture::new();
    assert_eq!(
        decode_candidate(&fixture.record[..8]),
        Err(CandidateError::ReturnLength),
    );
    for (byte, changed, error) in [
        (
            3,
            fixture.record[3] & !0x80,
            CandidateError::MissingCandidateTag,
        ),
        (
            0,
            fixture.record[0] & !0x80,
            CandidateError::MissingCandidateIndicator,
        ),
        (
            0,
            fixture.record[0] | 0x40,
            CandidateError::RejectedStatusFlag,
        ),
    ] {
        let mut record = fixture.record;
        record[byte] = changed;
        assert_eq!(decode_candidate(&record), Err(error));
    }
}

#[test]
fn obsolete_generations_and_cross_chain_history_cannot_qualify_identical_wire_bytes() {
    let fixture = Fixture::new();
    let association = fixture.bind();
    for generation in [
        WorkGeneration {
            job: 2,
            ..GENERATION
        },
        WorkGeneration {
            session: 89,
            ..GENERATION
        },
    ] {
        let stale_capture = CaptureBinding {
            generation,
            ..fixture.capture
        };
        assert_eq!(
            association.qualify(&fixture.record, &fixture.history, stale_capture, GENERATION),
            Err(AssociationError::StaleGeneration),
        );
        assert_eq!(
            association.qualify(
                &fixture.record,
                &fixture.history,
                fixture.capture,
                generation
            ),
            Err(AssociationError::StaleGeneration),
        );
    }
    let peer = WorkAssociation::bind(&fixture.job, &fixture.packet, 2, SLOT).unwrap();
    let peer_capture = CaptureBinding {
        chain_selector: 2,
        ..fixture.capture
    };
    assert_eq!(
        peer.qualify(&fixture.record, &fixture.history, peer_capture, GENERATION),
        Err(AssociationError::HistoryBindingMismatch),
    );
    let mut peer_record = fixture.record;
    peer_record[0] = 0x82;
    assert!(peer
        .qualify(&peer_record, &fixture.history, peer_capture, GENERATION)
        .is_ok());
    let wrong_slot = CaptureBinding {
        history_index: SLOT ^ 1,
        ..fixture.capture
    };
    assert_eq!(
        association.qualify(&fixture.record, &fixture.history, wrong_slot, GENERATION),
        Err(AssociationError::HistoryBindingMismatch),
    );
}

#[test]
fn checksum_envelope_binding_and_unrolled_history_are_checked() {
    let fixture = Fixture::new();
    let association = fixture.bind();
    let use_history = |mut history: [u8; 64], byte| {
        history[byte] ^= 1;
        association.qualify(&fixture.record, &history, fixture.capture, GENERATION)
    };
    assert_eq!(
        use_history(fixture.history, 0),
        Err(AssociationError::HistoryJobMismatch)
    );
    assert_eq!(
        use_history(fixture.history, 4),
        Err(AssociationError::HistoryVersionMismatch)
    );
    let wrong_nonce2 = use_history(fixture.history, 8).unwrap();
    assert_ne!(wrong_nonce2.bytes, fixture.header);
    assert!(!wrong_nonce2.meets_pool_target);

    let bind_error = |packet: &[u8]| WorkAssociation::bind(&fixture.job, packet, CHAIN, SLOT).err();
    let mut packet = fixture.packet.clone();
    packet[0x60] ^= 1;
    assert_eq!(
        bind_error(&packet),
        Some(AssociationError::JobFormat(WorkError::Checksum))
    );

    let reseal = |packet: &mut [u8]| {
        let crc_offset = packet.len() - 2;
        let crc = bm1391_stock_job_crc16(&packet[..crc_offset]);
        packet[crc_offset..].copy_from_slice(&crc.to_le_bytes());
    };
    reseal(&mut packet);
    assert_eq!(
        bind_error(&packet),
        Some(AssociationError::EnvelopeMismatch)
    );
    packet.clone_from(&fixture.packet);
    packet[0x50] = 1;
    reseal(&mut packet);
    assert_eq!(
        bind_error(&packet),
        Some(AssociationError::UnsupportedVersionRolling)
    );
    packet.clone_from(&fixture.packet);
    packet.drain(0x58..0x60);
    let length = (packet.len() - 8) as u32;
    packet[4..8].copy_from_slice(&length.to_le_bytes());
    reseal(&mut packet);
    assert_eq!(
        bind_error(&packet),
        Some(AssociationError::JobFormat(WorkError::Length))
    );
}

#[test]
fn a_captured_dispatch_pins_the_assigned_nonce2_before_the_source_row_changes() {
    let fixture = Fixture::new();
    let mut dispatches = DispatchHistory::default();
    assert_eq!(
        dispatches
            .capture(&fixture.record, &fixture.history, GENERATION)
            .err(),
        Some(AssociationError::HistorySlotUnowned),
    );
    let assigned = &fixture.assigned_nonce2;
    assert_eq!(
        dispatches.publish(fixture.bind(), &assigned[..3]),
        Err(AssociationError::DispatchNonce2Width),
    );
    dispatches.publish(fixture.bind(), assigned).unwrap();
    let mut history = fixture.history;
    let pinned = dispatches
        .capture(&fixture.record, &history, GENERATION)
        .unwrap();
    history[8] ^= 1;
    assert_eq!(
        dispatches
            .capture(&fixture.record, &history, GENERATION)
            .err(),
        Some(AssociationError::DispatchNonce2Mismatch),
    );
    let qualified = dispatches.qualify(pinned, GENERATION).unwrap();
    assert_eq!(qualified.bytes, fixture.header);
    assert_eq!(qualified.hash_be, fixture.job.share_target);
}

#[test]
fn the_offline_ledger_refuses_slot_reuse_within_one_history_lifetime() {
    let fixture = Fixture::new();
    let mut dispatches = DispatchHistory::default();
    let assigned = &fixture.assigned_nonce2;
    dispatches.publish(fixture.bind(), assigned).unwrap();
    let mut replacement = [0; 4];
    replacement.copy_from_slice(assigned);
    replacement[0] ^= 1;
    assert_eq!(
        dispatches.publish(fixture.bind(), &replacement),
        Err(AssociationError::HistorySlotOccupied),
    );
    let same_global_slot = WorkAssociation::bind(&fixture.job, &fixture.packet, 2, SLOT).unwrap();
    assert_eq!(
        dispatches.publish(same_global_slot, assigned),
        Err(AssociationError::HistorySlotOccupied),
    );

    let other_slot = SLOT + 1;
    let peer = WorkAssociation::bind(&fixture.job, &fixture.packet, 2, other_slot).unwrap();
    dispatches.publish(peer, assigned).unwrap();
    let mut peer_return = fixture.record;
    peer_return[0] = 0x82;
    assert_eq!(
        dispatches
            .capture(&peer_return, &fixture.history, GENERATION)
            .err(),
        Some(AssociationError::HistoryBindingMismatch),
    );
    peer_return[2..4].copy_from_slice(&(0x8000 | other_slot).to_le_bytes());
    let pinned = dispatches
        .capture(&peer_return, &fixture.history, GENERATION)
        .unwrap();
    assert_eq!(
        dispatches.qualify(pinned, GENERATION).unwrap().bytes,
        fixture.header
    );
}

#[test]
fn an_identical_later_publication_cannot_claim_a_previous_snapshot() {
    let fixture = Fixture::new();
    let assigned = &fixture.assigned_nonce2;
    let mut previous = DispatchHistory::default();
    previous.publish(fixture.bind(), assigned).unwrap();
    let snapshot = previous
        .capture(&fixture.record, &fixture.history, GENERATION)
        .unwrap();
    // A second lifetime still requires a witnessed hardware drain. Raw
    // returns carry no lifetime marker that could distinguish delayed bytes.
    let mut later = DispatchHistory::default();
    later.publish(fixture.bind(), assigned).unwrap();
    assert_eq!(
        later.qualify(snapshot, GENERATION),
        Err(AssociationError::ForeignDispatch)
    );
    let snapshot = later
        .capture(&fixture.record, &fixture.history, GENERATION)
        .unwrap();
    let changed_generation = WorkGeneration {
        job: 2,
        ..GENERATION
    };
    assert_eq!(
        later.qualify(snapshot, changed_generation),
        Err(AssociationError::StaleGeneration),
    );
}

#[test]
fn the_primary_stock_count_distinguishes_a_residual_unit_from_an_empty_fifo() {
    assert_eq!(StockRegisterTable::ZeroBranch.return_count_offset(), 0x18);
    assert_eq!(
        StockRegisterTable::NonzeroBranch.return_count_offset(),
        0x1c
    );
    for (raw, complete, residual, empty) in [
        (0xffff_8000, 0, false, true),
        (0x8000_0001, 0, true, false),
        (2, 1, false, false),
        (3, 1, true, false),
        (0x200, 256, false, false),
        (0xffff_ffff, 16_383, true, false),
    ] {
        let count = ReturnFifoCount::from_register(raw);
        assert_eq!(count.complete_records(), complete);
        assert_eq!(count.has_residual_unit(), residual);
        assert_eq!(count.is_empty(), empty);
    }
}

#[test]
fn modeled_retirement_needs_a_producer_fence_and_fresh_transport_and_consumer_observations() {
    let fixture = Fixture::new();
    let mut dispatches = DispatchHistory::default();
    let nonce2 = fixture.assigned_nonce2;
    dispatches.publish(fixture.bind(), &nonce2).unwrap();
    let old_capture = dispatches
        .capture(&fixture.record, &fixture.history, GENERATION)
        .unwrap();
    let pending_cpu = dispatches
        .capture(&fixture.record, &fixture.history, GENERATION)
        .unwrap();

    assert_eq!(
        dispatches.observe_return_fifo_count(Some(0)),
        Err(AssociationError::DrainNotStarted),
    );
    dispatches.begin_retirement().unwrap();
    assert_eq!(
        dispatches.qualify(pending_cpu, GENERATION).unwrap().bytes,
        fixture.header,
    );
    assert_eq!(
        dispatches.publish(fixture.bind(), &nonce2),
        Err(AssociationError::HistoryRetiring),
    );
    assert_eq!(
        dispatches
            .capture(&fixture.record, &fixture.history, GENERATION)
            .err(),
        Some(AssociationError::HistoryRetiring),
    );
    assert_eq!(
        dispatches.observe_return_fifo_count(Some(0)),
        Err(AssociationError::ProducerUnfenced),
    );
    assert_eq!(
        dispatches.finish_retirement(0),
        Err(AssociationError::ProducerUnfenced),
    );

    dispatches.observe_modeled_producer_quiescence().unwrap();
    assert_eq!(
        dispatches.finish_retirement(0),
        Err(AssociationError::ReturnFifoPending),
    );
    let residual = dispatches.observe_return_fifo_count(Some(1)).unwrap();
    assert!(residual.has_residual_unit());
    assert_eq!(
        dispatches.finish_retirement(0),
        Err(AssociationError::ReturnFifoPending),
    );
    dispatches.observe_return_fifo_count(Some(0)).unwrap();
    assert_eq!(
        dispatches.finish_retirement(1),
        Err(AssociationError::HostWorkPending),
    );
    dispatches.observe_return_fifo_count(Some(2)).unwrap();
    assert_eq!(
        dispatches.finish_retirement(0),
        Err(AssociationError::ProducerUnfenced),
    );
    assert_eq!(
        dispatches.observe_return_fifo_count(Some(0)),
        Err(AssociationError::ProducerUnfenced),
    );
    dispatches.observe_modeled_producer_quiescence().unwrap();
    dispatches.observe_return_fifo_count(Some(0)).unwrap();
    assert_eq!(
        dispatches.observe_return_fifo_count(None),
        Err(AssociationError::ReturnFifoUnavailable),
    );
    assert_eq!(
        dispatches.finish_retirement(0),
        Err(AssociationError::ReturnFifoPending),
    );
    dispatches.observe_return_fifo_count(Some(1)).unwrap();
    assert_eq!(
        dispatches.observe_return_fifo_count(Some(0)),
        Err(AssociationError::ProducerUnfenced),
    );
    dispatches.observe_modeled_producer_quiescence().unwrap();

    dispatches.observe_return_fifo_count(Some(0)).unwrap();
    dispatches.observe_modeled_producer_quiescence().unwrap();
    assert_eq!(
        dispatches.finish_retirement(0),
        Err(AssociationError::ReturnFifoPending),
    );
    dispatches
        .observe_return_fifo_count(Some(0xffff_8000))
        .unwrap();
    dispatches.finish_retirement(0).unwrap();
    dispatches.publish(fixture.bind(), &nonce2).unwrap();
    assert_eq!(
        dispatches.qualify(old_capture, GENERATION),
        Err(AssociationError::ForeignDispatch),
    );
    let new_capture = dispatches
        .capture(&fixture.record, &fixture.history, GENERATION)
        .unwrap();
    assert_eq!(
        dispatches.qualify(new_capture, GENERATION).unwrap().bytes,
        fixture.header,
    );
}

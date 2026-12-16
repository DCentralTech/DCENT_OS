//! Offline work and return replay for the stock S19 XP Hydro HHB56XXX Zynq ABI.
//!
//! The rooted 20240923 bmminer c62d0dda… reads four words at 0x5d384.
//! Its 0x3c274 receive path extracts the 15-bit history slot and folds the
//! little-endian u16 at record byte 9 into the saved version at shift 13.
//! These are synthetic FIFO records shaped by those observations. The tests
//! make no ASIC, MMIO, pool, cooling, or hardware admission calls.

#[path = "../src/s19_xp_hydro_work_association.rs"]
mod s19_xp_hydro_work_association;
#[path = "../src/s23e_u2h_mining_work.rs"]
mod s23e_u2h_mining_work;

use dcentrald_common::{
    bm1396_decode_nonce_record, bm1396_parse_job_packet, Bm1396Model, Bm1396NonceDecodeError,
    BoardDesc, ChainTransportKind, WorkEngineKind,
};
use dcentrald_hal::{
    s19_xp_hydro_capture::{
        captured_fifo_depth, reconcile_history, stock_dma_candidates, CaptureError,
        DmaRegisterSample, FifoDepth, HistoryDump, JobBankDump, MemoryCapture, PhysicalSpan,
        RegisterSample, StockDmaCandidates,
    },
    s19_xp_hydro_work::{self as hhb56, JobFields, StockTable, VersionRolling, WorkError},
    s23e_u2h_work::{decode_fifo_reply, FifoKind, FifoReplyError},
};
use dcentrald_stratum::{types::JobTemplate, work_domain::WorkGeneration, WorkBuilder};
use s19_xp_hydro_work_association::{
    AssociationError, CapturedPublication, FifoCapture, HistoryCapture, PublicationError,
    WorkAssociation,
};
use s23e_u2h_mining_work::{CapturedHistory, PreparedJob, QualificationError};

const SLOT: u16 = 0x7534;
const CHAIN_SELECTOR: u8 = 3;
const ROLLED_FIELD: u16 = 0x1234;
const ROLLED_HASH: &str = "7b1b62cd8f24883b464089b38445e1342df4d056393b3e24c79d473062f597e7";

fn bytes<const N: usize>(hex_text: &str) -> [u8; N] {
    hex::decode(hex_text).unwrap().try_into().unwrap()
}

fn fixture() -> (JobTemplate, CapturedHistory, [u8; 80], [u8; 32]) {
    // Mainnet block 400001 supplies the independently pinned header oracle.
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../src/bm1396_mining_probe_vectors.json")).unwrap();
    let case = &vectors["cases"][0];
    assert_eq!(case["height"], 400001);
    let header: [u8; 80] = bytes(case["header_hex"].as_str().unwrap());
    let hash = bytes(case["header_hash"].as_str().unwrap());
    let coinbase = hex::decode(case["coinbase_hex"].as_str().unwrap()).unwrap();
    let word = |offset| u32::from_le_bytes(header[offset..offset + 4].try_into().unwrap());
    let mut previous_pool: [u8; 32] = header[4..36].try_into().unwrap();
    for word in previous_pool.chunks_exact_mut(4) {
        word.reverse();
    }
    let generation = WorkGeneration {
        session: 56,
        job: 1,
    };
    let job_id = "hhb56-offline-400001".to_string();
    let job = JobTemplate {
        work_generation: generation,
        job_id: job_id.clone(),
        prev_block_hash: previous_pool,
        coinbase1: coinbase[..48].to_vec(),
        coinbase2: coinbase[56..].to_vec(),
        merkle_branches: case["merkle_branches"]
            .as_array()
            .unwrap()
            .iter()
            .map(|branch| bytes(branch.as_str().unwrap()))
            .collect(),
        version: word(0),
        nbits: word(72),
        ntime: word(68),
        clean_jobs: true,
        share_target: hash,
        extranonce1: coinbase[48..52].to_vec(),
        extranonce2_size: 4,
        version_mask: 0x1fff_e000,
        merkle_root: [0; 32],
        pool_difficulty: 1.0,
        v1_work_domain: None,
    };
    let history = CapturedHistory {
        generation,
        job_id,
        chain_selector: CHAIN_SELECTOR,
        history_index: SLOT,
        nonce2: u64::from(u32::from_le_bytes(coinbase[52..56].try_into().unwrap())),
    };
    (job, history, header, hash)
}

fn stock_record(header: &[u8; 80], returned_version: u16) -> [u32; 4] {
    let tag = u32::from(0x8000 | SLOT) << 16;
    [
        tag | 0x5a00 | 0x80 | u32::from(CHAIN_SELECTOR),
        u32::from_be_bytes(header[76..80].try_into().unwrap()),
        0xa500_006b | (u32::from(returned_version) << 8),
        0x3c4d_b726,
    ]
}

#[test]
fn hhb56_work_payload_and_full_return_reconstruct_the_independent_header() {
    let (job, history, header, hash) = fixture();
    let prepared = PreparedJob::from_pool_job(&job, CHAIN_SELECTOR, SLOT).unwrap();
    let payload = prepared.payload();
    assert_eq!(&payload.bytes()[52..56], &[0; 4]);
    assert_eq!(payload.coinbase_layout() >> 16, 52);
    assert_eq!((payload.coinbase_layout() >> 8) & 0xff, 4);
    let padded = usize::try_from(payload.coinbase_layout() & 0xff).unwrap() * 64;
    assert_eq!(payload.bytes()[padded..], job.merkle_branches.concat());

    let raw = stock_record(&header, 0);
    let fifo = decode_fifo_reply(raw).unwrap();
    assert_eq!(fifo.raw_words, raw);
    assert_eq!(fifo.chain_selector, CHAIN_SELECTOR);
    assert!(matches!(
        fifo.kind,
        FifoKind::Nonce {
            work_history_index: SLOT,
            ..
        }
    ));
    let qualified = prepared
        .qualify_capture(raw, &history, job.work_generation)
        .unwrap();
    assert_eq!(qualified.header, header);
    assert_eq!(qualified.hash_be, hash);
    assert!(qualified.meets_pool_target);
}

#[test]
fn hhb56_return_word_three_carries_version_and_is_outside_the_bm1396_abi() {
    let (mut job, history, header, _) = fixture();
    // Independent hashlib oracle from the retained block with only the
    // little-endian version word changed to 0x02468004.
    job.share_target = bytes(ROLLED_HASH);
    let prepared = PreparedJob::from_pool_job(&job, CHAIN_SELECTOR, SLOT).unwrap();
    let raw = stock_record(&header, ROLLED_FIELD);
    let record: Vec<u8> = raw.into_iter().flat_map(u32::to_le_bytes).collect();
    assert_eq!(&record[9..11], &ROLLED_FIELD.to_le_bytes());
    assert_eq!(
        bm1396_decode_nonce_record(Bm1396Model::S17e, &record),
        Err(Bm1396NonceDecodeError::WrongLength { observed: 16 }),
    );
    let qualified = prepared
        .qualify_capture(raw, &history, job.work_generation)
        .unwrap();
    assert_eq!(qualified.full_version, 0x0246_8004);
    assert_eq!(qualified.hash_be, job.share_target);
    assert!(qualified.meets_pool_target);

    let mut zeroed = raw;
    zeroed[2] &= 0xff00_00ff;
    assert_ne!(
        prepared
            .qualify_capture(zeroed, &history, job.work_generation)
            .unwrap()
            .hash_be,
        job.share_target,
    );
}

#[test]
fn hhb56_stock_job_envelope_exposes_the_bm1396_payload_offset_mismatch() {
    // Both the HHB56 builder at 0x44088 and its consumer at 0x44320
    // place the coinbase at 0x60. The older job envelope uses 0x58.
    let coinbase = b"HHB56 modeled coinbase bytes";
    let branch = [0x37; 32];
    let mut packet = vec![0; 0x60];
    packet[0] = 0x52;
    let body_len = u32::try_from(0x60 - 8 + coinbase.len() + branch.len() + 2).unwrap();
    packet[0x04..0x08].copy_from_slice(&body_len.to_le_bytes());
    packet[0x3c..0x3e].copy_from_slice(&(coinbase.len() as u16).to_le_bytes());
    packet[0x42..0x44].copy_from_slice(&1u16.to_le_bytes());
    packet[0x58..0x5c].copy_from_slice(&0x1fff_e000u32.to_le_bytes());
    packet.extend_from_slice(coinbase);
    packet.extend_from_slice(&branch);
    // The older parser checks lengths. The trailing checksum contents are
    // irrelevant to this structural cross-parser control.
    packet.extend_from_slice(&[0; 2]);

    assert_eq!(&packet[0x60..0x60 + coinbase.len()], coinbase);
    let older = bm1396_parse_job_packet(&packet).unwrap();
    assert_eq!(&older.coinbase[..4], &0x1fff_e000u32.to_le_bytes());
    assert_ne!(older.coinbase, coinbase);
    assert_ne!(older.merkle_branches, branch);
}

#[test]
fn hhb56_bad_flags_and_stale_history_do_not_qualify() {
    let (job, mut history, header, _) = fixture();
    let prepared = PreparedJob::from_pool_job(&job, CHAIN_SELECTOR, SLOT).unwrap();
    let good = stock_record(&header, 0);
    let mut malformed = good;
    malformed[0] &= !0x80;
    assert_eq!(
        decode_fifo_reply(malformed),
        Err(FifoReplyError::MissingNonceIndicator)
    );
    malformed[0] = good[0] | 0x40;
    assert_eq!(
        decode_fifo_reply(malformed),
        Err(FifoReplyError::CrcIndicator)
    );
    history.history_index ^= 1;
    assert_eq!(
        prepared
            .qualify_capture(good, &history, job.work_generation)
            .unwrap_err(),
        QualificationError::HistoryBindingMismatch,
    );
    assert_eq!(
        prepared
            .qualify_capture(
                good,
                &history,
                WorkGeneration {
                    session: 56,
                    job: 2
                }
            )
            .unwrap_err(),
        QualificationError::SupersededGeneration,
    );
}

#[test]
fn hhb56_replay_keeps_the_exact_board_management_only() {
    // 0.11.0 : held-topol `am2-s19xp-hydro` is promoted to the unified
    // Zynq hydro executor (`ZynqHybrid` + `SerialWork`), while uncaptured
    // BM1360 `am2-s19pro-hydro-120` stays strictly management-only.
    let board = BoardDesc::am2_s19xp_hydro();
    assert_eq!(board.board_target, "am2-s19xp-hydro");
    assert_eq!(board.chain_transport, ChainTransportKind::ZynqHybrid);
    assert_eq!(board.work_engine, WorkEngineKind::SerialWork);
    assert!(board.mining_default_enabled);

    let uncaptured = BoardDesc::lookup("am2-s19pro-hydro-120").unwrap();
    assert_eq!(uncaptured.chain_transport, ChainTransportKind::None);
    assert_eq!(uncaptured.work_engine, WorkEngineKind::ManagementOnly);
}

const SEEDED_STOCK_PACKET: &str = concat!(
    "52000000b2000000c7030f0078563412000000041f1e1d1c1b1a19181716151413121110",
    "0f0e0d0c0b0a090807060504030201005a1234561712345638000c000300010000000000",
    "a1b2c30f10111213010000000400000000f0ff1f00000000000102030405060708090a0b",
    "0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
    "3031323334353637e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafb",
    "fcfdfeff9164",
);

fn stock_fields() -> JobFields {
    JobFields {
        sequence: 0xc7,
        job_id_changed: true,
        ticket_setting: Some(15),
        job_id: 0x1234_5678,
        version: 4,
        pool_previous_hash: std::array::from_fn(|i| 31 - i as u8),
        ntime: 0x5a12_3456,
        nbits: 0x1712_3456,
        rolling: Some(VersionRolling {
            count: 4,
            mask: 0x1fff_f000,
        }),
    }
}

#[test]
fn hhb56_codec_matches_the_original_crc_tables_and_seeded_dma_fixture() {
    // Independent stock-seed-oracle.py generated the modeled packet with
    // the two 256-byte tables from the rooted original executable.
    let raw_coinbase: Vec<u8> = (0..56).collect();
    let branches = [std::array::from_fn(|i| 0xe0 + i as u8)];
    let seed = [0xa1, 0xb2, 0xc3];
    let expected = hex::decode(SEEDED_STOCK_PACKET).unwrap();
    let actual = hhb56::encode_job(stock_fields(), &raw_coinbase, 12, &seed, &branches).unwrap();
    assert_eq!(actual, expected);

    let packet = hhb56::decode_job(&expected).unwrap();
    assert_eq!(packet.fields, stock_fields());
    assert_eq!(packet.coinbase(), raw_coinbase);
    assert_eq!(packet.merkle_branch_bytes(), &branches[0]);
    assert_eq!(packet.nonce2_width(), 3);
    assert_eq!(
        packet.nonce2_seed_word(),
        [0xa1, 0xb2, 0xc3, 15, 16, 17, 18, 19]
    );
    let dma = packet.dma_payload();
    assert_eq!(dma.coinbase_layout, 0x000c_0302);
    assert_eq!(dma.merkle_branch_count, 1);
    assert_eq!(dma.nonce2_seed_word, packet.nonce2_seed_word());
    assert_eq!(dma.bytes.len(), 160);
    assert_eq!(&dma.bytes[..56], raw_coinbase);
    assert_eq!(dma.bytes[56], 0x80);
    assert_eq!(&dma.bytes[57..120], &[0; 63]);
    assert_eq!(&dma.bytes[120..128], &(56u64 * 8).to_be_bytes());
    assert_eq!(&dma.bytes[128..], &branches[0]);
}

#[test]
fn hhb56_codec_rejects_corrupt_lengths_crc_seed_and_sibling_payload() {
    let original = hex::decode(SEEDED_STOCK_PACKET).unwrap();
    assert_eq!(hhb56::decode_job(&original[..0x58]), Err(WorkError::Length));
    assert_eq!(
        hhb56::decode_job(&original[..original.len() - 1]),
        Err(WorkError::Length)
    );
    let mut changed = original.clone();
    changed[0] = 0x53;
    assert_eq!(
        hhb56::decode_job(&changed),
        Err(WorkError::WrongHeader(0x53))
    );
    changed[0] = original[0];
    changed[0x60] ^= 1;
    assert_eq!(hhb56::decode_job(&changed), Err(WorkError::Checksum));

    let reseal = |packet: &mut [u8]| {
        let crc_at = packet.len() - 2;
        let crc = dcentrald_common::bm1391_stock_work::bm1391_stock_job_crc16(&packet[..crc_at]);
        packet[crc_at..].copy_from_slice(&crc.to_le_bytes());
    };
    changed.clone_from(&original);
    changed[0x41] = 1;
    reseal(&mut changed);
    assert_eq!(hhb56::decode_job(&changed), Err(WorkError::Nonce2Span));
    changed.clone_from(&original);
    changed[0x4b] ^= 1;
    reseal(&mut changed);
    assert_eq!(hhb56::decode_job(&changed), Err(WorkError::Nonce2SeedTail));

    // Retain all declared lengths and the old parser's 0x58 fixed prefix
    // in a modeled BM1396 sibling. Its checksum is valid on those bytes.
    let mut sibling = original.clone();
    sibling.drain(0x58..0x60);
    let length = (sibling.len() - 8) as u32;
    sibling[4..8].copy_from_slice(&length.to_le_bytes());
    reseal(&mut sibling);
    assert!(bm1396_parse_job_packet(&sibling).is_ok());
    assert_eq!(hhb56::decode_job(&sibling), Err(WorkError::Length));

    assert_eq!(
        hhb56::encode_job(stock_fields(), &[0; 162], 156, &[0; 4], &[]),
        Err(WorkError::Nonce2Span)
    );
    assert_eq!(
        hhb56::encode_job(stock_fields(), &vec![0; 16312], 0, &[0; 4], &[]),
        Err(WorkError::CoinbaseSize)
    );
    assert_eq!(
        hhb56::encode_job(stock_fields(), &[0; 56], 0, &[0; 4], &vec![[0; 32]; 2048]),
        Err(WorkError::Length)
    );
}

#[test]
fn hhb56_selector_and_full_return_are_bound_to_the_observed_word_order() {
    assert_eq!(hhb56::captured_fifo_layout(0), None);
    let v9 = hhb56::captured_fifo_layout(0x4000_0007).unwrap();
    assert_eq!(v9.table, StockTable::V9);
    assert_eq!(v9.return_offsets, [0x10, 0x14, 0x10, 0x14]);
    assert_eq!((v9.count_offset, v9.control_offset), (0x18, 0x1c));
    let t9 = hhb56::captured_fifo_layout(0x8100_0000).unwrap();
    assert_eq!(t9.table, StockTable::T9);
    assert_eq!(t9.return_offsets, [0x10, 0x18, 0x10, 0x18]);
    assert_eq!((t9.count_offset, t9.control_offset), (0x1c, 0x20));

    let (_, _, header, _) = fixture();
    let words = stock_record(&header, ROLLED_FIELD);
    let bytes: Vec<u8> = words.into_iter().flat_map(u32::to_le_bytes).collect();
    assert_eq!(hhb56::decode_return(&bytes).unwrap().raw_words, words);
    assert_eq!(
        hhb56::decode_return(&bytes[..8]),
        Err(WorkError::ReturnLength)
    );
    let mut crc_failed = bytes;
    crc_failed[0] |= 0x40;
    assert_eq!(
        hhb56::decode_return(&crc_failed),
        Err(WorkError::Fifo(FifoReplyError::CrcIndicator))
    );
}

#[test]
fn hhb56_codec_and_locked_work_builder_agree_on_the_complete_header() {
    let (job, history, expected_header, expected_hash) = fixture();
    let seed_word = history.nonce2.to_le_bytes();
    let seed = &seed_word[..job.extranonce2_size];
    let raw_coinbase = [
        job.coinbase1.as_slice(),
        &job.extranonce1,
        &[0; 4],
        &job.coinbase2,
    ]
    .concat();
    let fields = JobFields {
        sequence: 1,
        job_id_changed: false,
        ticket_setting: None,
        job_id: 401,
        version: job.version,
        pool_previous_hash: job.prev_block_hash,
        ntime: job.ntime,
        nbits: job.nbits,
        rolling: None,
    };
    let wire = hhb56::encode_job(fields, &raw_coinbase, 52, seed, &job.merkle_branches).unwrap();
    let decoded = hhb56::decode_job(&wire).unwrap();
    assert_eq!(decoded.fields, fields);
    assert_eq!(&decoded.nonce2_seed_word()[..4], seed);
    assert_eq!(&decoded.coinbase()[52..56], &[0; 4]);

    // Use the production WorkBuilder's standard precomputed-root entry
    // independent of the HHB56 S23e-style reconstruction below. The root
    // comes from the independently pinned real block header.
    let mut root_job = job.clone();
    root_job.extranonce2_size = 0;
    root_job.merkle_root = expected_header[36..68].try_into().unwrap();
    let work = WorkBuilder::new().next_work(&root_job).unwrap();
    assert_eq!(
        work.midstates[0],
        dcentrald_stratum::compute_midstate_from_prefix(expected_header[..64].try_into().unwrap())
    );
    let expected_from_builder = dcentrald_stratum::v1::job::build_block_header(
        work.version,
        &work.prev_block_hash,
        &work.merkle_root,
        work.ntime,
        work.nbits,
        u32::from_le_bytes(expected_header[76..80].try_into().unwrap()),
    );
    assert_eq!(expected_from_builder, expected_header);

    let prepared = PreparedJob::from_pool_job(&job, CHAIN_SELECTOR, SLOT).unwrap();
    assert_eq!(decoded.dma_payload().bytes, prepared.payload().bytes());
    let recorded = stock_record(&expected_header, 0);
    let record_bytes: Vec<u8> = recorded.into_iter().flat_map(u32::to_le_bytes).collect();
    let return_words = hhb56::decode_return(&record_bytes).unwrap().raw_words;
    let result = prepared
        .qualify_capture(return_words, &history, job.work_generation)
        .unwrap();
    assert_eq!(result.header, expected_from_builder);
    assert_eq!(result.hash_be, expected_hash);
    assert!(result.meets_pool_target);
}

struct AssociationFixture {
    job: JobTemplate,
    envelope: Vec<u8>,
    fifo: [u8; 16],
    row: [u8; 64],
    header: [u8; 80],
    hash: [u8; 32],
}

impl AssociationFixture {
    fn new() -> Self {
        let (job, history, header, hash) = fixture();
        let numeric_job = 0x1234_5678u32;
        let seed = history.nonce2.to_le_bytes();
        // Model nonzero discarded high bytes and an original stock raw
        // nonce2 placeholder that is overwritten during share reconstruction.
        let raw = [
            job.coinbase1.as_slice(),
            &job.extranonce1,
            &[0xfe; 4],
            &job.coinbase2,
        ]
        .concat();
        let fields = JobFields {
            job_id: numeric_job,
            version: job.version,
            pool_previous_hash: job.prev_block_hash,
            ntime: job.ntime,
            nbits: job.nbits,
            rolling: Some(VersionRolling {
                count: 4,
                mask: job.version_mask,
            }),
            ..stock_fields()
        };
        let envelope =
            hhb56::encode_job(fields, &raw, 52, &seed[..4], &job.merkle_branches).unwrap();
        let fifo = return_bytes(stock_record(&header, 0));
        let mut row = [0xa5; 64];
        row[0..4].copy_from_slice(&numeric_job.to_le_bytes());
        row[4..8].copy_from_slice(&job.version.to_be_bytes());
        row[8..12].copy_from_slice(&seed[..4]);
        Self {
            job,
            envelope,
            fifo,
            row,
            header,
            hash,
        }
    }

    fn bound(&self) -> WorkAssociation {
        WorkAssociation::bind_job(&self.job, &self.envelope, CHAIN_SELECTOR, SLOT).unwrap()
    }

    fn capture<'a>(&self, bytes: &'a [u8]) -> HistoryCapture<'a> {
        HistoryCapture {
            generation: self.job.work_generation,
            chain_selector: CHAIN_SELECTOR,
            history_index: SLOT,
            bytes,
        }
    }
}

fn return_bytes(words: [u32; 4]) -> [u8; 16] {
    let mut bytes = [0; 16];
    for (chunk, word) in bytes.chunks_exact_mut(4).zip(words) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    bytes
}

#[test]
fn hhb56_assoc_uses_stock_nonce2_width_and_recovers_the_known_block() {
    let evidence = AssociationFixture::new();
    let assoc = evidence.bound();
    let generation = evidence.job.work_generation;
    let exact = assoc
        .qualify_return(&evidence.fifo, evidence.capture(&evidence.row), generation)
        .unwrap();
    assert_eq!(exact.header, evidence.header);
    assert_eq!(exact.hash_be, evidence.hash);
    assert!(exact.meets_pool_target);
    assert_eq!(exact.extranonce2, evidence.row[8..12]);

    // A raw HHB56 row must be projected to the job width before the
    // existing S23e allocated-counter qualification is used.
    let prepared = PreparedJob::from_pool_job(&evidence.job, CHAIN_SELECTOR, SLOT).unwrap();
    let raw_history = CapturedHistory {
        generation,
        job_id: evidence.job.job_id.clone(),
        chain_selector: CHAIN_SELECTOR,
        history_index: SLOT,
        nonce2: u64::from_le_bytes(evidence.row[8..16].try_into().unwrap()),
    };
    let fifo_words = hhb56::decode_return(&evidence.fifo).unwrap().raw_words;
    assert!(matches!(
        prepared.qualify_capture(fifo_words, &raw_history, generation),
        Err(QualificationError::Extranonce2(_))
    ));
}

#[test]
fn hhb56_assoc_rejects_other_headers_coinbase_merkle_and_corrupt_envelope() {
    let evidence = AssociationFixture::new();
    for change in [0, 1, 2, 3, 4, 5, 6, 7, 8] {
        let mut job = evidence.job.clone();
        match change {
            0 => job.prev_block_hash[0] ^= 1,
            1 => job.version ^= 1,
            2 => job.ntime ^= 1,
            3 => job.nbits ^= 1,
            4 => job.version_mask ^= 0x2000,
            5 => job.coinbase1[0] ^= 1,
            6 => job.extranonce1[0] ^= 1,
            7 => job.coinbase2[0] ^= 1,
            _ => job.merkle_branches[0][0] ^= 1,
        }
        assert_eq!(
            WorkAssociation::bind_job(&job, &evidence.envelope, CHAIN_SELECTOR, SLOT).unwrap_err(),
            AssociationError::JobEnvelopeMismatch
        );
    }
    let mut wire = evidence.envelope.clone();
    wire[0x60] ^= 1;
    assert_eq!(
        WorkAssociation::bind_job(&evidence.job, &wire, CHAIN_SELECTOR, SLOT).unwrap_err(),
        AssociationError::WorkFormat(WorkError::Checksum)
    );
}

#[test]
fn hhb56_assoc_refuses_stale_generation_even_when_all_wire_bytes_match() {
    let evidence = AssociationFixture::new();
    let association = evidence.bound();
    let active = evidence.job.work_generation;
    let newer = WorkGeneration {
        session: active.session + 1,
        job: active.job,
    };
    let stale_capture = HistoryCapture {
        generation: newer,
        ..evidence.capture(&evidence.row)
    };
    assert_eq!(
        association
            .qualify_return(&evidence.fifo, stale_capture, active)
            .unwrap_err(),
        AssociationError::StaleGeneration
    );
    assert_eq!(
        association
            .qualify_return(&evidence.fifo, evidence.capture(&evidence.row), newer)
            .unwrap_err(),
        AssociationError::StaleGeneration
    );
    let mut reused = evidence.job.clone();
    reused.work_generation = newer;
    let successor =
        WorkAssociation::bind_job(&reused, &evidence.envelope, CHAIN_SELECTOR, SLOT).unwrap();
    assert_eq!(
        successor
            .qualify_return(&evidence.fifo, evidence.capture(&evidence.row), newer)
            .unwrap_err(),
        AssociationError::StaleGeneration
    );
}

#[test]
fn hhb56_assoc_refuses_malformed_or_conflicting_fifo_and_history() {
    let evidence = AssociationFixture::new();
    let association = evidence.bound();
    let active = evidence.job.work_generation;
    let qualify = |fifo: &[u8], row: &[u8]| {
        association
            .qualify_return(fifo, evidence.capture(row), active)
            .unwrap_err()
    };
    assert_eq!(
        qualify(&evidence.fifo[..8], &evidence.row),
        AssociationError::WorkFormat(WorkError::ReturnLength)
    );
    assert_eq!(
        qualify(&evidence.fifo, &evidence.row[..63]),
        AssociationError::HistoryRowLength
    );
    let mut raw = evidence.fifo;
    raw[0] ^= 1;
    assert_eq!(
        qualify(&raw, &evidence.row),
        AssociationError::HistorySlotMismatch
    );
    raw = evidence.fifo;
    raw[2] ^= 1;
    assert_eq!(
        qualify(&raw, &evidence.row),
        AssociationError::HistorySlotMismatch
    );
    assert_eq!(qualify(&[0; 16], &evidence.row), AssociationError::NotNonce);
    let misbound = HistoryCapture {
        history_index: SLOT - 1,
        ..evidence.capture(&evidence.row)
    };
    assert_eq!(
        association
            .qualify_return(&evidence.fifo, misbound, active)
            .unwrap_err(),
        AssociationError::HistorySlotMismatch
    );
    let mut row = evidence.row;
    row[0] ^= 1;
    assert_eq!(
        qualify(&evidence.fifo, &row),
        AssociationError::HistoryJobMismatch
    );
    row = evidence.row;
    row[4..8].reverse();
    assert_eq!(
        qualify(&evidence.fifo, &row),
        AssociationError::HistoryVersionMismatch
    );
}

#[test]
fn hhb56_assoc_validates_rolled_headers_against_the_bound_target() {
    let mut evidence = AssociationFixture::new();
    evidence.job.share_target = bytes(ROLLED_HASH);
    let assoc = evidence.bound();
    let raw = return_bytes(stock_record(&evidence.header, ROLLED_FIELD));
    let result = assoc
        .qualify_return(
            &raw,
            evidence.capture(&evidence.row),
            evidence.job.work_generation,
        )
        .unwrap();
    assert_eq!(result.full_version, 0x0246_8004);
    assert_eq!(result.hash_be, evidence.job.share_target);
    assert!(result.meets_pool_target);
    evidence.job.share_target[31] -= 1;
    let below = evidence
        .bound()
        .qualify_return(
            &raw,
            evidence.capture(&evidence.row),
            evidence.job.work_generation,
        )
        .unwrap();
    assert!(!below.meets_pool_target);
}

const BOOT: [u8; 16] = [0x86; 16];
const DDR_END: u32 = 0x1000_0000;
const DMA_BASE: u32 = 0x0f00_0000;
const HISTORY_SIZE: usize = 0x0020_0000;
const VISIBLE_RAM: [PhysicalSpan; 1] = [PhysicalSpan {
    start: 0,
    end: DMA_BASE,
}];

fn memory_capture() -> MemoryCapture<'static> {
    MemoryCapture {
        boot_id: BOOT,
        memtotal_kib: 225_000,
        sysinfo_totalram_raw: 225_000 * 1024,
        sysinfo_mem_unit: 1,
        ddr: PhysicalSpan {
            start: 0,
            end: DDR_END,
        },
        dma_reservation: Some(PhysicalSpan {
            start: DMA_BASE,
            end: DDR_END,
        }),
        system_ram: &VISIBLE_RAM,
    }
}

fn captured_v9() -> DmaRegisterSample {
    DmaRegisterSample {
        boot_id: BOOT,
        plug_word: 7,
        module_dma_base: DMA_BASE,
        history_base: RegisterSample {
            offset: 0x110,
            value: DMA_BASE,
        },
        active_job_base: RegisterSample {
            offset: 0x118,
            value: DMA_BASE + 0x0020_0000,
        },
        active_job_length: RegisterSample {
            offset: 0x11c,
            value: 0,
        },
        active_job_id: RegisterSample {
            offset: 0x124,
            value: 0x1234_5678,
        },
    }
}

fn history_dump(bytes: &[u8]) -> HistoryDump<'_> {
    HistoryDump {
        boot_id: BOOT,
        bytes,
    }
}

#[test]
fn hhb56_capture_reconciles_the_selected_table_and_bounds_every_history_row() {
    let case = AssociationFixture::new();
    let mut history = vec![0; HISTORY_SIZE];
    let slot = usize::from(SLOT) * 64;
    history[slot..slot + 64].copy_from_slice(&case.row);
    history[HISTORY_SIZE - 64..].fill(0x5b);
    let job_payload = hhb56::decode_job(&case.envelope).unwrap().dma_payload();
    let mut v9 = captured_v9();
    v9.active_job_length.value = job_payload.bytes.len() as u32;
    let t9 = DmaRegisterSample {
        plug_word: 0x8100_0000,
        history_base: RegisterSample {
            offset: 0x12c,
            value: DMA_BASE,
        },
        active_job_base: RegisterSample {
            offset: 0x134,
            value: DMA_BASE + 0x0021_0000,
        },
        active_job_length: RegisterSample {
            offset: 0x138,
            ..v9.active_job_length
        },
        active_job_id: RegisterSample {
            offset: 0x180,
            ..v9.active_job_id
        },
        ..v9
    };
    for (sample, table) in [(v9, StockTable::V9), (t9, StockTable::T9)] {
        let view = reconcile_history(
            "am2-s19xp-hydro",
            BOOT,
            sample,
            sample,
            &memory_capture(),
            history_dump(&history),
        )
        .unwrap();
        assert_eq!(view.table(), table);
        assert_eq!(view.row(0), Some(&[0; 64]));
        assert_eq!(view.row(0x7fff), Some(&[0x5b; 64]));
        assert_eq!(view.row(0x8000), None);
        assert_eq!(view.row(u16::MAX), None);
        let bank = JobBankDump {
            boot_id: BOOT,
            base: sample.active_job_base.value,
            bytes: &job_payload.bytes,
        };
        let publication =
            CapturedPublication::bind(&case.job, &case.envelope, CHAIN_SELECTOR, SLOT, view, bank)
                .unwrap();
        let current = case.job.work_generation;
        let fifo = FifoCapture {
            boot_id: BOOT,
            generation: current,
            bytes: &case.fifo,
        };
        let record = publication.qualify(fifo, BOOT, current).unwrap();
        assert_eq!(record.header, case.header);
        assert!(record.meets_pool_target);
    }
}

#[test]
fn hhb56_capture_refuses_cross_boot_parts_and_register_changes() {
    let history = vec![0; HISTORY_SIZE];
    let sample = captured_v9();
    let mem = memory_capture();
    let reconcile = |before, after| {
        reconcile_history(
            "am2-s19xp-hydro",
            BOOT,
            before,
            after,
            &mem,
            history_dump(&history),
        )
        .unwrap_err()
    };
    let mut different = sample;
    different.boot_id[0] ^= 1;
    assert_eq!(reconcile(sample, different), CaptureError::WrongBoot);
    let stale_mem = MemoryCapture {
        boot_id: [0xae; 16],
        ..memory_capture()
    };
    assert_eq!(
        reconcile_history(
            "am2-s19xp-hydro",
            BOOT,
            sample,
            sample,
            &stale_mem,
            history_dump(&history)
        )
        .unwrap_err(),
        CaptureError::WrongBoot
    );
    let stale_dump = HistoryDump {
        boot_id: [0xae; 16],
        bytes: &history,
    };
    assert_eq!(
        reconcile_history("am2-s19xp-hydro", BOOT, sample, sample, &mem, stale_dump).unwrap_err(),
        CaptureError::WrongBoot
    );
    assert_eq!(
        reconcile_history(
            "am2-s19xp-plus-hydro",
            BOOT,
            sample,
            sample,
            &mem,
            history_dump(&history)
        )
        .unwrap_err(),
        CaptureError::WrongBoard
    );

    different = sample;
    different.active_job_base.value = DMA_BASE + 0x0021_0000;
    assert_eq!(reconcile(sample, different), CaptureError::ChangedRegisters);
    different = sample;
    different.plug_word = 0x8100_0000;
    assert_eq!(
        reconcile(different, different),
        CaptureError::WrongRegisterLayout
    );
    different = sample;
    different.active_job_base.value += 4;
    assert_eq!(
        reconcile(different, different),
        CaptureError::UnexpectedJobBank
    );
    different = sample;
    different.module_dma_base += 64;
    assert_eq!(
        reconcile(different, different),
        CaptureError::UnexpectedDmaBase
    );
}

#[test]
fn hhb56_capture_checks_two_stock_memory_formulas_and_the_observed_reservation() {
    let history = vec![0; HISTORY_SIZE];
    let sample = captured_v9();
    let reconcile = |memory, bytes| {
        reconcile_history(
            "am2-s19xp-hydro",
            BOOT,
            sample,
            sample,
            memory,
            history_dump(bytes),
        )
        .unwrap_err()
    };
    assert_eq!(
        stock_dma_candidates(400_000, 200_000_000),
        StockDmaCandidates {
            launcher: DMA_BASE,
            daemon: 0x0700_0000
        }
    );
    assert_eq!(
        stock_dma_candidates(400_001, 500_000_000),
        StockDmaCandidates {
            launcher: 0x1f00_0000,
            daemon: DMA_BASE
        }
    );
    assert_eq!(
        stock_dma_candidates(999_999, 1_000_000_000),
        StockDmaCandidates {
            launcher: 0x1f00_0000,
            daemon: 0x1f00_0000
        }
    );
    assert_eq!(
        stock_dma_candidates(1_000_000, 1_000_000_001),
        StockDmaCandidates {
            launcher: DMA_BASE,
            daemon: 0x3f00_0000
        }
    );
    assert_eq!(
        stock_dma_candidates(1_000_001, 1_000_000_001),
        StockDmaCandidates {
            launcher: 0x3f00_0000,
            daemon: 0x3f00_0000
        }
    );

    let short_units = MemoryCapture {
        sysinfo_totalram_raw: 225_000,
        sysinfo_mem_unit: 1024,
        ..memory_capture()
    };
    assert_eq!(
        reconcile(&short_units, &history),
        CaptureError::StockDmaCandidatesDisagree(StockDmaCandidates {
            launcher: DMA_BASE,
            daemon: 0x0700_0000
        })
    );
    let stale = MemoryCapture {
        memtotal_kib: 240_000,
        ..memory_capture()
    };
    assert_eq!(
        reconcile(&stale, &history),
        CaptureError::ConflictingMemoryTotals
    );
    let missing = MemoryCapture {
        dma_reservation: None,
        ..memory_capture()
    };
    assert_eq!(
        reconcile(&missing, &history),
        CaptureError::MissingDmaReservation
    );
    let overlap = [PhysicalSpan {
        start: 0,
        end: DMA_BASE + 1,
    }];
    let memory = MemoryCapture {
        system_ram: &overlap,
        ..memory_capture()
    };
    assert_eq!(
        reconcile(&memory, &history),
        CaptureError::DmaOverlapsSystemRam
    );
    let tiny = [PhysicalSpan {
        start: 0,
        end: 4096,
    }];
    let memory = MemoryCapture {
        system_ram: &tiny,
        ..memory_capture()
    };
    assert_eq!(reconcile(&memory, &history), CaptureError::InvalidSystemRam);
    assert_eq!(
        reconcile(&memory_capture(), &history[..HISTORY_SIZE - 1]),
        CaptureError::WrongHistoryExtent
    );
}

#[test]
fn hhb56_capture_reports_fifo_depth_without_retiring_a_slot() {
    for (raw, count, partial) in [
        (0, 0, false),
        (1, 0, true),
        (2, 1, false),
        (3, 1, true),
        (0xffff_7fff, 16_383, true),
        (0xffff_8002, 1, false),
    ] {
        assert_eq!(
            captured_fifo_depth(raw),
            FifoDepth {
                complete_records: count,
                trailing_count_unit: partial
            }
        );
    }
}

#[test]
fn hhb56_publication_refuses_conflicting_active_job_bank_evidence() {
    let case = AssociationFixture::new();
    let history = vec![0; HISTORY_SIZE];
    let payload = hhb56::decode_job(&case.envelope).unwrap().dma_payload();
    let mut sample = captured_v9();
    sample.active_job_length.value = payload.bytes.len() as u32;
    let bank = || JobBankDump {
        boot_id: BOOT,
        base: sample.active_job_base.value,
        bytes: &payload.bytes,
    };
    let bind = |regs, observed_bank| {
        let view = reconcile_history(
            "am2-s19xp-hydro",
            BOOT,
            regs,
            regs,
            &memory_capture(),
            history_dump(&history),
        )
        .unwrap();
        CapturedPublication::bind(
            &case.job,
            &case.envelope,
            CHAIN_SELECTOR,
            SLOT,
            view,
            observed_bank,
        )
        .unwrap_err()
    };
    let mut other = bank();
    other.boot_id[0] ^= 1;
    assert_eq!(
        bind(sample, other),
        PublicationError::Capture(CaptureError::WrongBoot)
    );
    other = bank();
    other.base += 0x10000;
    assert_eq!(
        bind(sample, other),
        PublicationError::Capture(CaptureError::WrongJobBankAddress)
    );
    let mut changed = payload.bytes.clone();
    changed[31] ^= 1;
    other = bank();
    other.bytes = &changed;
    assert_eq!(
        bind(sample, other),
        PublicationError::Capture(CaptureError::JobBankPayloadMismatch)
    );
    other = bank();
    other.bytes = &payload.bytes[..payload.bytes.len() - 1];
    assert_eq!(
        bind(sample, other),
        PublicationError::Capture(CaptureError::WrongActiveJobLength)
    );
    let mut other_sample = sample;
    other_sample.active_job_length.value += 1;
    assert_eq!(
        bind(other_sample, bank()),
        PublicationError::Capture(CaptureError::WrongActiveJobLength)
    );
    other_sample = sample;
    other_sample.active_job_id.value ^= 1;
    assert_eq!(
        bind(other_sample, bank()),
        PublicationError::Capture(CaptureError::WrongActiveJobId)
    );
}

#[test]
fn hhb56_publication_carries_history_boot_identity_into_return_qualification() {
    let case = AssociationFixture::new();
    let mut history = vec![0; HISTORY_SIZE];
    let row = usize::from(SLOT) * 64;
    history[row..row + 64].copy_from_slice(&case.row);
    let payload = hhb56::decode_job(&case.envelope).unwrap().dma_payload();
    let mut sample = captured_v9();
    sample.active_job_length.value = payload.bytes.len() as u32;
    let recent_boot = [0x97; 16];
    let current = case.job.work_generation;
    let view = reconcile_history(
        "am2-s19xp-hydro",
        BOOT,
        sample,
        sample,
        &memory_capture(),
        history_dump(&history),
    )
    .unwrap();

    // The predecessor handoff erases the boot tag in handing out a raw row.
    let relabelled = case
        .bound()
        .qualify_return(&case.fifo, case.capture(view.row(SLOT).unwrap()), current)
        .unwrap();
    assert_eq!(relabelled.header, case.header);
    let bank = JobBankDump {
        boot_id: BOOT,
        base: sample.active_job_base.value,
        bytes: &payload.bytes,
    };
    let publication =
        CapturedPublication::bind(&case.job, &case.envelope, CHAIN_SELECTOR, SLOT, view, bank)
            .unwrap();
    let capture = |boot_id, generation| FifoCapture {
        boot_id,
        generation,
        bytes: &case.fifo,
    };
    assert_eq!(
        publication
            .qualify(capture(recent_boot, current), recent_boot, current)
            .unwrap_err(),
        PublicationError::Capture(CaptureError::WrongBoot)
    );
    assert_eq!(
        publication
            .qualify(capture(BOOT, current), recent_boot, current)
            .unwrap_err(),
        PublicationError::Capture(CaptureError::WrongBoot)
    );
    let newer = WorkGeneration {
        session: current.session + 1,
        job: current.job,
    };
    assert_eq!(
        publication
            .qualify(capture(BOOT, newer), BOOT, newer)
            .unwrap_err(),
        PublicationError::Association(AssociationError::StaleGeneration)
    );
    assert_eq!(
        publication
            .qualify(capture(BOOT, current), BOOT, current)
            .unwrap()
            .header,
        case.header
    );
}

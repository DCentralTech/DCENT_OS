// SPDX-License-Identifier: GPL-3.0-only
//! Replay both exact BHB42801 stock version-count paths on retained work bytes.

#[path = "../src/s19_88_bhb42801_rolled_work.rs"]
mod s19_88_bhb42801_rolled_work;
#[path = "../src/s19_88_bhb42801_work_association.rs"]
mod s19_88_bhb42801_work_association;

use dcentrald_common::bm1391_stock_work::bm1391_stock_job_crc16;
use dcentrald_hal::s19_xp_hydro_work::WorkError;
use dcentrald_stratum::{
    types::JobTemplate, work::reverse_endianness_per_word_pub, work_domain::WorkGeneration,
};
use s19_88_bhb42801_rolled_work::{
    BoundRolledWork, ProgrammedRolledWork, RegisterValue, RolledWorkError,
};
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

struct TableCapture {
    plug: u32,
    writes: Vec<RegisterValue>,
    control: RegisterValue,
}

struct Fixture {
    job: JobTemplate,
    packet: Vec<u8>,
    return_bytes: [u8; 16],
    history: [u8; 64],
    nonce2: [u8; 4],
    known_header: [u8; 80],
    known_hash: [u8; 32],
    modeled_header: [u8; 80],
    outside_program: u32,
    tables: Vec<TableCapture>,
}

fn hex(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

fn word(value: &Value) -> u32 {
    value.as_u64().unwrap().try_into().unwrap()
}

impl Fixture {
    fn new(index: usize) -> Self {
        let evidence: Value =
            serde_json::from_str(include_str!("fixtures/s19_88_bhb42801_rolled_work.json"))
                .unwrap();
        let case = &evidence["cases"][index];
        let prior: Value = serde_json::from_str(include_str!(
            "fixtures/s19_88_bhb42801_stock_work_replay.json"
        ))
        .unwrap();
        let vectors: Value =
            serde_json::from_str(include_str!("../src/bm1396_mining_probe_vectors.json")).unwrap();
        let block = &vectors["cases"][0];
        assert_eq!(block["height"], evidence["block_height"]);
        let known: [u8; 80] = hex(&block["header_hex"]).try_into().unwrap();
        let coinbase = hex(&block["coinbase_hex"]);
        let mut previous = known[4..36].try_into().unwrap();
        reverse_endianness_per_word_pub(&mut previous);
        let header_word =
            |offset| u32::from_le_bytes(known[offset..offset + 4].try_into().unwrap());
        let writes = case["register_words"].as_array().unwrap();
        let tables = evidence["tables"]
            .as_array()
            .unwrap()
            .iter()
            .map(|table| TableCapture {
                plug: word(&table["plug_word"]),
                control: RegisterValue(
                    word(&table["control_offset"]) as usize,
                    word(&case["count"]) << 8 | 0x8060,
                ),
                writes: table["variant_offsets"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .zip(writes)
                    .map(|(offset, value)| RegisterValue(word(offset) as usize, word(value)))
                    .collect(),
            })
            .collect();
        Self {
            job: JobTemplate {
                work_generation: BINDING.generation,
                job_id: "bhb42801-modeled-rolling-400001".into(),
                prev_block_hash: previous,
                coinbase1: coinbase[..48].to_vec(),
                coinbase2: coinbase[56..].to_vec(),
                merkle_branches: block["merkle_branches"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|branch| hex(branch).try_into().unwrap())
                    .collect(),
                version: word(&case["base_version"]),
                nbits: header_word(72),
                ntime: header_word(68),
                clean_jobs: true,
                share_target: hex(&case["modeled_rolled_hash"]).try_into().unwrap(),
                extranonce1: coinbase[48..52].to_vec(),
                extranonce2_size: 4,
                version_mask: word(&evidence["pool_mask"]),
                merkle_root: [0; 32],
                pool_difficulty: 1.0,
                v1_work_domain: None,
            },
            packet: hex(&case["packet"]),
            return_bytes: hex(&prior["return"]).try_into().unwrap(),
            history: hex(&case["modeled_rolled_history"]).try_into().unwrap(),
            nonce2: coinbase[52..56].try_into().unwrap(),
            known_header: known,
            known_hash: hex(&block["header_hash"]).try_into().unwrap(),
            modeled_header: hex(&case["modeled_rolled_header"]).try_into().unwrap(),
            outside_program: word(&case["pool_allowed_unprogrammed_version"]),
            tables,
        }
    }

    fn bind(&self) -> BoundRolledWork<'_> {
        BoundRolledWork::bind(&self.job, &self.packet, BINDING, &self.nonce2).unwrap()
    }

    fn program(&self, table: &TableCapture) -> ProgrammedRolledWork<'_> {
        self.bind()
            .confirm_programming(table.plug, &table.writes, table.control)
            .unwrap()
    }
}

fn reseal(packet: &mut [u8]) {
    let tail = packet.len() - 2;
    let crc = bm1391_stock_job_crc16(&packet[..tail]);
    packet[tail..].copy_from_slice(&crc.to_le_bytes());
}

#[test]
fn exact_tables_reconstruct_the_retained_base_and_independent_rolled_header() {
    for index in 0..3 {
        let fixture = Fixture::new(index);
        for table in &fixture.tables {
            let program = fixture.program(table);
            let mut record = fixture.return_bytes;
            record[9..11].copy_from_slice(&[0x55, 0xaa]);
            let rolled = program
                .qualify(&record, &fixture.history, BINDING, BINDING.generation)
                .unwrap();
            assert_eq!(rolled.bytes, fixture.modeled_header);
            assert_eq!(rolled.hash_be, fixture.job.share_target);
            assert!(rolled.meets_pool_target);
            if index < 2 {
                let mut base = fixture.history;
                base[4..8].copy_from_slice(&fixture.job.version.to_be_bytes());
                let actual = program
                    .qualify(&record, &base, BINDING, BINDING.generation)
                    .unwrap();
                assert_eq!(actual.bytes, fixture.known_header);
                assert_eq!(actual.hash_be, fixture.known_hash);
            }
        }
    }
    let base_set = Fixture::new(2);
    assert_eq!(
        base_set.tables[0].writes[0].1,
        base_set.tables[0].writes[1].1
    );
}

#[test]
fn wrong_count_incomplete_register_writes_and_binary_subset_order_are_refused() {
    let fixture = Fixture::new(1);
    let first = &fixture.tables[0];
    let peer = &fixture.tables[1];
    let check = |table: u32, writes: &[RegisterValue], control| {
        fixture
            .bind()
            .confirm_programming(table, writes, control)
            .err()
    };
    assert_eq!(
        check(first.plug, &first.writes[..7], first.control),
        Some(RolledWorkError::RegisterSequence)
    );
    assert_eq!(
        check(peer.plug, &first.writes, peer.control),
        Some(RolledWorkError::RegisterSequence)
    );
    let mut wrong_order = first.writes.clone();
    let fourth = wrong_order[3].1;
    wrong_order[3].1 = wrong_order[4].1;
    wrong_order[4].1 = fourth;
    assert_eq!(
        check(first.plug, &wrong_order, first.control),
        Some(RolledWorkError::RegisterSequence)
    );
    assert_eq!(
        check(
            first.plug,
            &first.writes,
            RegisterValue(first.control.0, 0x8460)
        ),
        Some(RolledWorkError::RunningControl),
    );
    assert_eq!(
        check(0, &first.writes, first.control),
        Some(RolledWorkError::MissingPlugTable)
    );
}

#[test]
fn malformed_or_underconstrained_rolling_envelopes_cannot_prepare_work() {
    let fixture = Fixture::new(1);
    let bind =
        |job, packet: &[u8]| BoundRolledWork::bind(job, packet, BINDING, &fixture.nonce2).err();
    let mut packet = fixture.packet.clone();
    packet[0x54..0x58].copy_from_slice(&3u32.to_le_bytes());
    assert_eq!(
        bind(&fixture.job, &packet),
        Some(RolledWorkError::JobFormat(WorkError::Checksum))
    );
    reseal(&mut packet);
    assert_eq!(
        bind(&fixture.job, &packet),
        Some(RolledWorkError::RollingCount)
    );
    packet.clone_from(&fixture.packet);
    packet[0x58..0x5c].copy_from_slice(&5u32.to_le_bytes());
    reseal(&mut packet);
    assert_eq!(
        bind(&fixture.job, &packet),
        Some(RolledWorkError::InsufficientMaskBits)
    );
    let mut incompatible = fixture.job.clone();
    incompatible.version_mask &= !0x0100_0000;
    assert_eq!(
        bind(&incompatible, &fixture.packet),
        Some(RolledWorkError::OutsidePoolMask)
    );
}

#[test]
fn pool_mask_membership_cannot_substitute_for_the_programmed_version() {
    let mut fixture = Fixture::new(0);
    // A permissive modeled target ensures the rejected version would be
    // admitted as a share if qualification checked only the pool mask.
    fixture.job.share_target = [0xff; 32];
    let program = fixture.program(&fixture.tables[0]);
    let acquire = |history: &[u8; 64], capture, generation| {
        program.qualify(&fixture.return_bytes, history, capture, generation)
    };
    assert_eq!(
        (fixture.outside_program ^ fixture.job.version) & !fixture.job.version_mask,
        0,
    );
    let mut missing_variant = fixture.history;
    missing_variant[4..8].copy_from_slice(&fixture.outside_program.to_be_bytes());
    assert_eq!(
        acquire(&missing_variant, BINDING, BINDING.generation),
        Err(RolledWorkError::HistoryVersionUnprogrammed)
    );
    let mut changed_nonce2 = fixture.history;
    changed_nonce2[8] ^= 1;
    assert_eq!(
        acquire(&changed_nonce2, BINDING, BINDING.generation),
        Err(RolledWorkError::HistoryNonce2Mismatch)
    );
    let obsolete = WorkGeneration {
        job: 2,
        ..BINDING.generation
    };
    assert_eq!(
        acquire(&fixture.history, BINDING, obsolete),
        Err(RolledWorkError::StaleGeneration)
    );
    let peer = CaptureBinding {
        chain_selector: 2,
        ..BINDING
    };
    assert_eq!(
        acquire(&fixture.history, peer, BINDING.generation),
        Err(RolledWorkError::HistoryBindingMismatch)
    );
}

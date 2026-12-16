// SPDX-License-Identifier: GPL-3.0-only
//! Exercise the BHB42801 work transition using recorded simulated inputs.

#[path = "../src/s19_88_bhb42801_work_association.rs"]
mod s19_88_bhb42801_work_association;
#[path = "../src/s19_88_bhb42801_work_transition.rs"]
mod s19_88_bhb42801_work_transition;

use dcentrald_common::bm1391_stock_work::bm1391_stock_job_crc16;
use dcentrald_stratum::{
    types::JobTemplate, work::reverse_endianness_per_word_pub, work_domain::WorkGeneration,
};
use s19_88_bhb42801_work_association::{AssociationError, DispatchHistory, WorkAssociation};
use s19_88_bhb42801_work_transition::{
    verify_replacement, Observation, Replacement, TransitionError,
};
use serde_json::Value;

const CHAIN: u8 = 3;
const SLOT: u16 = 0x7534;
const GENERATION: WorkGeneration = WorkGeneration {
    session: 88,
    job: 1,
};

struct Fixture {
    job: JobTemplate,
    packet: Vec<u8>,
    record: [u8; 16],
    history: [u8; 64],
    assigned_nonce2: [u8; 4],
    header: [u8; 80],
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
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
        let header: [u8; 80] = bytes(&block["header_hex"]).try_into().unwrap();
        let coinbase = bytes(&block["coinbase_hex"]);
        let mut previous = header[4..36].try_into().unwrap();
        reverse_endianness_per_word_pub(&mut previous);
        let read_word = |offset| u32::from_le_bytes(header[offset..offset + 4].try_into().unwrap());
        Self {
            job: JobTemplate {
                work_generation: GENERATION,
                job_id: "bhb42801-stock-transition-400001".into(),
                prev_block_hash: previous,
                coinbase1: coinbase[..48].to_vec(),
                coinbase2: coinbase[56..].to_vec(),
                merkle_branches: block["merkle_branches"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|entry| bytes(entry).try_into().unwrap())
                    .collect(),
                version: read_word(0),
                nbits: read_word(72),
                ntime: read_word(68),
                clean_jobs: true,
                share_target: bytes(&block["header_hash"]).try_into().unwrap(),
                extranonce1: coinbase[48..52].to_vec(),
                extranonce2_size: 4,
                version_mask: 0,
                merkle_root: [0; 32],
                pool_difficulty: 1.0,
                v1_work_domain: None,
            },
            packet: bytes(&replay["packet"]),
            record: bytes(&replay["return"]).try_into().unwrap(),
            history: bytes(&replay["history"]).try_into().unwrap(),
            assigned_nonce2: coinbase[52..56].try_into().unwrap(),
            header,
        }
    }

    fn initial_history(&self) -> DispatchHistory<'_> {
        let mut history = DispatchHistory::default();
        let old = WorkAssociation::bind(&self.job, &self.packet, CHAIN, SLOT).unwrap();
        history.publish(old, &self.assigned_nonce2).unwrap();
        history
    }

    fn replacement<'a>(&'a self, packet: &'a [u8]) -> Replacement<'a, 'a> {
        Replacement {
            job: &self.job,
            packet,
            chain: CHAIN,
            slot: SLOT,
            assigned_nonce2: &self.assigned_nonce2,
        }
    }
}

#[derive(Clone, Copy)]
struct Branch {
    plug: u32,
    work_control: usize,
    return_control: usize,
    fifo_count: usize,
}

const BRANCHES: [Branch; 2] = [
    Branch {
        plug: 0x7,
        work_control: 0x100,
        return_control: 0x1c,
        fifo_count: 0x18,
    },
    Branch {
        plug: 0x8100_0000,
        work_control: 0x118,
        return_control: 0x20,
        fifo_count: 0x1c,
    },
];

struct ModeledQueues {
    in_flight_replies: u16,
    fifo_units: u16,
    cpu_in_flight: usize,
}

impl ModeledQueues {
    fn producer_witness(&self) -> Option<Observation> {
        (self.in_flight_replies == 0).then_some(Observation::ModeledProducerQuiesced)
    }

    fn release_old_reply(&mut self) {
        self.in_flight_replies -= 1;
        self.fifo_units += 2;
    }

    fn fifo_observation(&self, branch: Branch) -> Observation {
        Observation::Read(branch.fifo_count, self.fifo_units.into())
    }
}

fn recording(branch: Branch, changed_job: bool) -> Vec<Observation> {
    use Observation::{DelayMicros, HostOutstanding, Read, Write};
    let control = branch.work_control;
    let mut recorded = vec![
        Read(0x8, branch.plug),
        Read(control, 0x4000_0f46),
        Write(control, 0x4000_0f06),
        DelayMicros(1_000),
        Read(control, 0x4000_0f46),
        Read(control, 0x6000_0f46),
        Write(control, 0x6000_0f06),
        DelayMicros(1_000),
        Read(control, 0x6000_0f06),
    ];
    let mut queues = ModeledQueues {
        in_flight_replies: 1,
        fifo_units: 1,
        cpu_in_flight: 1,
    };
    assert_eq!(queues.producer_witness(), None);
    queues.release_old_reply();
    recorded.push(queues.producer_witness().unwrap());
    recorded.push(queues.fifo_observation(branch));
    queues.fifo_units -= 2;
    recorded.push(queues.fifo_observation(branch));
    queues.fifo_units -= 1;
    recorded.push(queues.fifo_observation(branch));
    recorded.push(HostOutstanding(queues.cpu_in_flight));
    queues.cpu_in_flight -= 1;
    recorded.push(HostOutstanding(queues.cpu_in_flight));
    if changed_job {
        recorded.extend([
            Read(branch.return_control, 0x81),
            Write(branch.return_control, 0x1_0081),
            Read(branch.return_control, 0x81),
        ]);
    }
    recorded.extend([
        Read(control, 0x6000_0f06),
        Write(
            control,
            if changed_job {
                0x6000_81e6
            } else {
                0x6000_8166
            },
        ),
        Read(control, 0x6000_8166),
    ]);
    recorded
}

#[test]
fn observed_work_cut_can_replace_an_identical_slot_on_each_exact_stock_table() {
    use Observation::{DelayMicros, Read, Write};
    let fixture = Fixture::new();
    for branch in BRANCHES {
        let previous = fixture.initial_history();
        let stale = previous
            .capture(&fixture.record, &fixture.history, GENERATION)
            .unwrap();
        let mut trace = recording(branch, true);
        if branch.plug & 0x8000_0000 != 0 {
            // One busy poll is already present. Add another eight so that
            // only the last allowed poll sees the RUN bit clear.
            let control = branch.work_control;
            trace.splice(
                7..7,
                [
                    DelayMicros(1_000),
                    Read(control, 0x6000_0f46),
                    Read(control, 0x6000_0f46),
                    Write(control, 0x6000_0f06),
                ]
                .repeat(8),
            );
        }
        let later =
            verify_replacement(previous, fixture.replacement(&fixture.packet), &trace).unwrap();
        assert_eq!(
            later.qualify(stale, GENERATION),
            Err(AssociationError::ForeignDispatch)
        );
        let present = later
            .capture(&fixture.record, &fixture.history, GENERATION)
            .unwrap();
        let qualifying = later.qualify(present, GENERATION).unwrap();
        assert_eq!(qualifying.bytes, fixture.header);
        assert_eq!(qualifying.hash_be, fixture.job.share_target);
    }
}

#[test]
fn an_unchanged_unrolled_job_does_not_pulse_the_return_control_register() {
    let fixture = Fixture::new();
    let mut packet = fixture.packet.clone();
    packet[9] &= !1;
    let end = packet.len() - 2;
    let crc = bm1391_stock_job_crc16(&packet[..end]);
    packet[end..].copy_from_slice(&crc.to_le_bytes());
    assert!(verify_replacement(
        fixture.initial_history(),
        fixture.replacement(&packet),
        &recording(BRANCHES[1], false)
    )
    .is_ok());
}

#[test]
fn timeout_wrong_table_and_missing_producer_witness_cannot_rearm() {
    use Observation::{DelayMicros, Read, Write};
    let fixture = Fixture::new();
    let branch = BRANCHES[0];
    let control = branch.work_control;
    let mut timeout = vec![
        Read(0x8, branch.plug),
        Read(control, 0x40),
        Write(control, 0),
    ];
    for _ in 0..10 {
        timeout.extend([
            DelayMicros(1_000),
            Read(control, 0x40),
            Read(control, 0x42),
            Write(control, 2),
        ]);
    }
    // The rest is a valid-looking handoff. Failure to observe a clear RUN
    // bit within the stock stop window must prevent it from being used.
    timeout.extend_from_slice(&recording(branch, true)[9..]);
    let check = |trace: &[Observation]| {
        verify_replacement(
            fixture.initial_history(),
            fixture.replacement(&fixture.packet),
            trace,
        )
        .err()
    };
    assert_eq!(check(&timeout), Some(TransitionError::StopUnconfirmed));
    let mut wrong_table = recording(branch, true);
    wrong_table[0] = Read(0x8, BRANCHES[1].plug);
    assert_eq!(
        check(&wrong_table),
        Some(TransitionError::UnexpectedObservation)
    );
    let mut without_producer: Vec<_> = recording(branch, true)
        .into_iter()
        .filter(|observation| *observation != Observation::ModeledProducerQuiesced)
        .collect();
    without_producer[9] = Read(branch.fifo_count, 0);
    assert_eq!(
        check(&without_producer),
        Some(TransitionError::Association(
            AssociationError::ProducerUnfenced
        ))
    );
}

#[test]
fn stale_sample_remaining_cpu_work_and_failed_rearm_leave_no_replacement() {
    use Observation::{HostOutstanding, Read, Write};
    let fixture = Fixture::new();
    let branch = BRANCHES[1];
    let check = |trace: &[Observation]| {
        verify_replacement(
            fixture.initial_history(),
            fixture.replacement(&fixture.packet),
            trace,
        )
        .err()
    };
    let correct = recording(branch, true);
    let cpu_done = correct
        .iter()
        .position(|step| *step == HostOutstanding(0))
        .unwrap();
    let mut late = correct.clone();
    late.insert(cpu_done, Read(branch.fifo_count, 2));
    assert_eq!(
        check(&late),
        Some(TransitionError::Association(
            AssociationError::ProducerUnfenced
        ))
    );
    let mut cpu_busy = correct.clone();
    cpu_busy[cpu_done] = HostOutstanding(1);
    assert_eq!(
        check(&cpu_busy),
        Some(TransitionError::UnexpectedObservation)
    );
    let mut damaged = correct.clone();
    damaged[6] = Write(branch.work_control, 0x4000_0f06);
    assert_eq!(
        check(&damaged),
        Some(TransitionError::UnexpectedObservation)
    );
    let mut wrong_mode = correct.clone();
    *wrong_mode.last_mut().unwrap() = Read(branch.work_control, 0x6000_c166);
    assert_eq!(check(&wrong_mode), Some(TransitionError::RearmUnconfirmed));
    let mut never_rearmed = correct;
    *never_rearmed.last_mut().unwrap() = Read(branch.work_control, 0x6000_8126);
    assert_eq!(
        check(&never_rearmed),
        Some(TransitionError::RearmUnconfirmed)
    );
}

use super::*;
use crate::platform::stock_s19_hydro_management::{Delay, Registers};
use std::collections::VecDeque;
use std::sync::{mpsc, Condvar, Mutex};

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

fn raw(header: [u8; 4], value: u32) -> [u8; 16] {
    let mut bytes = [0; 16];
    bytes[..4].copy_from_slice(&header);
    bytes[4..8].copy_from_slice(&value.to_le_bytes());
    bytes[8..].copy_from_slice(&[0xa5, 0x5a, 0x33, 0x77, 0x11, 0x22, 0x44, 0x88]);
    bytes
}

struct State {
    words: VecDeque<Result<u32, String>>,
    reads: Vec<u32>,
    data_reads: usize,
    odd_count_word: bool,
    plug: u32,
    block_at: Option<usize>,
    blocked: Option<mpsc::SyncSender<()>>,
    released: bool,
}
struct RxRegisters {
    state: Mutex<State>,
    release: Condvar,
}
impl RxRegisters {
    fn new(chains: &[u8], records: &[[u8; 16]]) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                words: records
                    .iter()
                    .flat_map(|r| r.chunks_exact(4))
                    .map(|b| Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]])))
                    .collect(),
                reads: Vec::new(),
                data_reads: 0,
                odd_count_word: false,
                plug: chains.iter().fold(0, |bits, c| bits | (1 << c)),
                block_at: None,
                blocked: None,
                released: false,
            }),
            release: Condvar::new(),
        })
    }
    fn unblock(&self) {
        self.state.lock().unwrap().released = true;
        self.release.notify_all();
    }
}
impl Registers for RxRegisters {
    fn read(&self, offset: u32) -> Result<u32, String> {
        let mut s = self.state.lock().unwrap();
        s.reads.push(offset);
        match offset {
            0 => Ok(0xc501),
            8 => Ok(s.plug),
            0x18 => {
                Ok(0x8000_0000 | ((s.words.len() / 4 * 2) as u32) | u32::from(s.odd_count_word))
            }
            0x10 | 0x14 => {
                let expected = DATA_PORTS[s.data_reads % 4];
                assert_eq!(offset, expected, "native four-read record order");
                if s.block_at == Some(s.data_reads) {
                    if let Some(sent) = s.blocked.take() {
                        sent.send(()).unwrap();
                    }
                    while !s.released {
                        s = self.release.wait(s).unwrap();
                    }
                }
                s.data_reads += 1;
                s.words.pop_front().expect("no invented FIFO words")
            }
            _ => Err(format!("unexpected RX fixture offset{offset:x}")),
        }
    }
    fn write(&self, _: u32, _: u32) -> Result<(), String> {
        panic!("response collection must never write or flush the portal")
    }
}
struct NoDelay;
impl Delay for NoDelay {
    fn pause(&self, _: Duration, _: Instant) -> Result<(), String> {
        panic!("RX never uses the IIC pacing lane")
    }
}
fn make_owner(registers: Arc<RxRegisters>) -> Arc<StockHydroPicOwner> {
    StockHydroPicOwner::observe(registers, Arc::new(NoDelay)).unwrap()
}

#[test]
fn exact_sixteen_byte_classifier_preserves_register_endianness_and_flags() {
    let r = raw([3, 0x1c, 182, 0x1b], 0x1234_5678);
    assert_eq!(
        decode_stock_response(&r).unwrap(),
        StockResponsePayload::Register(StockRegisterResponse {
            chain: 3,
            chip_address: 182,
            register: 0x1c,
            crc5: 0x1b,
            value: 0x1234_5678,
        })
    );
    for len in [0, 5, 8, 14, 15, 17] {
        assert!(decode_stock_response(&vec![0; len]).is_err());
    }
    assert_eq!(
        decode_stock_response(&raw([0x80, 0, 0, 0x80], 1)).unwrap(),
        StockResponsePayload::Nonce
    );
    assert_eq!(
        decode_stock_response(&raw([0, 0, 0, 0x80], 1)).unwrap(),
        StockResponsePayload::InvalidNonceHeader
    );
    assert_eq!(
        decode_stock_response(&raw([0x40, 0x44, 0, 0x80], 1)).unwrap(),
        StockResponsePayload::InvalidNonceHeader
    );
    for nonce in [false, true] {
        assert_eq!(
            decode_stock_response(&raw(
                [
                    if nonce { 0xc0 } else { 0x40 },
                    0x44,
                    0,
                    if nonce { 0x80 } else { 0 }
                ],
                0,
            ))
            .unwrap(),
            StockResponsePayload::HardwareCrcError { nonce_route: nonce }
        );
    }
    assert_eq!(
        decode_stock_response(&raw([0, 0x1c, 0, 0x60], 0)).unwrap(),
        StockResponsePayload::UnsupportedRegisterType { kind_bits: 0x60 }
    );
}

#[test]
fn reg44_automatic_wire_fields_are_separate_from_pic_and_reg1c() {
    // 303a0 dispatches44 before checking ordinary bits5..6.
    let StockResponsePayload::AutomaticTemperature(r) =
        decode_stock_response(&raw([3, 0x44, 182, 0x60], 0x0067_015b)).unwrap()
    else {
        panic!()
    };
    assert_eq!(
        r.automatic_temperature_fields(2).unwrap(),
        StockAutomaticTemperatureFields {
            chip_index: 91,
            chip_temperature_c: 27,
            pcb_temperature_c: 39,
        }
    );
    assert!(r.automatic_temperature_fields(0).is_err());
    assert!(StockRegisterResponse {
        chip_address: 183,
        ..r
    }
    .automatic_temperature_fields(2)
    .is_err());
    assert!(StockRegisterResponse {
        register: 0x1c,
        ..r
    }
    .automatic_temperature_fields(2)
    .is_err());
    for value in [0x0167_015b, 0x0067_005b, 0x0067_025b] {
        assert!(StockRegisterResponse { value, ..r }
            .automatic_temperature_fields(2)
            .is_err());
    }
    assert_eq!(
        StockRegisterResponse {
            value: 0x0000_01ff,
            ..r
        }
        .automatic_temperature_fields(2)
        .unwrap(),
        StockAutomaticTemperatureFields {
            chip_index: 91,
            chip_temperature_c: 191,
            pcb_temperature_c: -64
        }
    );
}

#[tokio::test]
async fn same_owner_collects_all_four_words_and_all_routes_with_original_read_times() {
    let records = [
        raw([3, 0x1c, 182, 0x1b], 0x1234_5678),
        raw([0x80, 0, 0, 0x80], 9),
        raw([2, 0x44, 24, 0x60], 0x0050_0151),
        raw([0x41, 0x1c, 0, 0], 0),
        raw([0, 0x1c, 0, 0x20], 1),
    ];
    let registers = RxRegisters::new(&[0, 1, 2, 3], &records);
    registers.state.lock().unwrap().odd_count_word = true;
    let owner = make_owner(registers.clone());
    let mut receiver = owner.claim_response_receiver().unwrap();
    assert!(owner.claim_response_receiver().is_err());
    let before = Instant::now();
    let batch = receiver.collect(64, deadline()).await.unwrap();
    let after = Instant::now();
    assert!(batch.belongs_to(&owner));
    assert_eq!(batch.count_word(), 0x8000_000b);
    assert_eq!(batch.announced_records_not_collected(), 0);
    assert_eq!(batch.records().len(), 5);
    assert!(batch.error().is_none());
    for (record, expected) in batch.records().iter().zip(records) {
        assert_eq!(record.bytes(), &expected);
        assert!(record.populated_chain());
        assert!(before <= batch.count_observed_at());
        assert!(batch.count_observed_at() <= record.read_started_at());
        assert!(record.read_started_at() <= record.read_completed_at());
        assert!(record.read_completed_at() <= after);
    }
    assert!(matches!(
        batch.records()[1].payload(),
        StockResponsePayload::Nonce
    ));
    assert!(matches!(
        batch.records()[2].payload(),
        StockResponsePayload::AutomaticTemperature(_)
    ));
    assert!(matches!(
        batch.records()[3].payload(),
        StockResponsePayload::HardwareCrcError { .. }
    ));
    assert!(matches!(
        batch.records()[4].payload(),
        StockResponsePayload::UnsupportedRegisterType { .. }
    ));
    let other = make_owner(RxRegisters::new(&[0], &[]));
    assert!(!batch.belongs_to(&other));
    assert_eq!(registers.state.lock().unwrap().data_reads, 20);
}

#[tokio::test]
async fn bounded_snapshot_leaves_records_for_same_consumer_and_keeps_foreign_chain_raw() {
    let records = [
        raw([0, 0, 0, 0], 0x1398_0000),
        raw([3, 0, 0, 0], 0x1398_0000),
        raw([0, 0x1c, 0, 0], 1),
    ];
    let registers = RxRegisters::new(&[0], &records);
    let owner = make_owner(registers.clone());
    let mut receiver = owner.claim_response_receiver().unwrap();
    for limit in [0, 65, usize::MAX] {
        assert!(receiver.collect(limit, deadline()).await.is_err());
    }
    assert_eq!(registers.state.lock().unwrap().data_reads, 0);
    let batch = receiver.collect(2, deadline()).await.unwrap();
    assert_eq!(batch.announced_records_not_collected(), 1);
    assert_eq!(batch.records()[1].bytes(), &records[1]);
    assert!(!batch.records()[1].populated_chain());
    let next = receiver.collect(1, deadline()).await.unwrap();
    assert_eq!(next.records()[0].bytes(), &records[2]);
    assert_eq!(next.announced_records_not_collected(), 0);
    assert!(receiver
        .collect(64, deadline())
        .await
        .unwrap()
        .records()
        .is_empty());
    assert_eq!(registers.state.lock().unwrap().data_reads, 12);
}

#[tokio::test]
async fn receiver_does_not_wait_for_stalled_iic_lane_and_can_transfer_same_owner() {
    let registers = RxRegisters::new(&[3], &[raw([3, 0, 0, 0], 0x1398_0000)]);
    let owner = make_owner(registers);
    let mut receiver = owner.claim_response_receiver().unwrap();
    let iic = owner.lane.lock().unwrap();
    assert_eq!(
        receiver
            .collect(1, deadline())
            .await
            .unwrap()
            .records()
            .len(),
        1
    );
    drop(iic);
    let retained = Arc::downgrade(&owner);
    drop(receiver);
    let next = owner.claim_response_receiver().unwrap();
    assert!(Arc::ptr_eq(&owner, &next.owner));
    drop(owner);
    assert!(retained.upgrade().is_some());
    drop(next);
    assert!(retained.upgrade().is_none());
}

#[tokio::test]
async fn failed_partial_read_preserves_complete_prefix_and_quarantines_original_owner() {
    let first = raw([0, 0, 0, 0], 0x1398_0000);
    let registers = RxRegisters::new(&[0], &[first, raw([0, 0x1c, 0, 0], 7)]);
    registers.state.lock().unwrap().words[5] = Err("actual injected second-port failure".into());
    let owner = make_owner(registers.clone());
    let mut receiver = owner.claim_response_receiver().unwrap();
    let before = Instant::now();
    let batch = receiver.collect(2, deadline()).await.unwrap();
    assert_eq!(batch.records().len(), 1);
    assert_eq!(batch.records()[0].bytes(), &first);
    assert_eq!(batch.partial_words(), &[0x0000_1c00]);
    assert!(batch.partial_read_started_at().unwrap() >= before);
    assert!(batch.error().unwrap().contains("second-port failure"));
    assert!(owner.terminal());
    assert!(owner.quarantined.load(Ordering::SeqCst));
    assert!(receiver.collect(1, deadline()).await.is_err());
    assert_eq!(registers.state.lock().unwrap().data_reads, 6);
    assert!(owner.drain(deadline()).await.is_err());
    let retained = Arc::downgrade(&owner);
    drop(receiver);
    drop(owner);
    assert!(
        retained.upgrade().is_some(),
        "unknown FIFO alignment retains original map/lease"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancellation_finishes_inflight_record_and_drain_joins_same_rx_worker() {
    let registers = RxRegisters::new(&[0], &[raw([0, 0, 0, 0], 0x1398_0000)]);
    let (tx, rx) = mpsc::sync_channel(1);
    {
        let mut s = registers.state.lock().unwrap();
        s.block_at = Some(1);
        s.blocked = Some(tx);
    }
    let owner = make_owner(registers.clone());
    let mut receiver = owner.claim_response_receiver().unwrap();
    let task = tokio::spawn(async move { receiver.collect(1, deadline()).await });
    tokio::task::spawn_blocking(move || rx.recv_timeout(Duration::from_secs(3)).unwrap())
        .await
        .unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert!(owner.terminal());
    let draining_owner = owner.clone();
    let drain = tokio::spawn(async move { draining_owner.drain(deadline()).await });
    tokio::task::yield_now().await;
    assert!(!drain.is_finished());
    registers.unblock();
    drain.await.unwrap().unwrap();
    assert_eq!(registers.state.lock().unwrap().data_reads, 4);
    assert!(!owner.quarantined.load(Ordering::SeqCst));
    assert!(owner.claim_response_receiver().is_err());
}

#[tokio::test]
async fn changed_population_and_expired_deadline_never_consume_fifo() {
    let registers = RxRegisters::new(&[0], &[raw([0, 0, 0, 0], 0x1398_0000)]);
    let owner = make_owner(registers.clone());
    let mut receiver = owner.claim_response_receiver().unwrap();
    assert!(receiver
        .collect(1, Instant::now() - Duration::from_secs(1))
        .await
        .is_err());
    assert_eq!(registers.state.lock().unwrap().data_reads, 0);
    registers.state.lock().unwrap().plug = 2;
    assert!(receiver.collect(1, deadline()).await.is_err());
    assert_eq!(registers.state.lock().unwrap().data_reads, 0);
    assert!(owner.terminal());
}

//! Native-table vectors and actual retained-owner calibration transaction controls.
use super::*;
use std::collections::VecDeque;
use std::sync::{mpsc, Condvar};

#[derive(Default)]
struct State {
    commands: Vec<u32>,
    reply: VecDeque<u8>,
    current: u32,
    plug: u32,
    stop_on_plug: Option<std::sync::Weak<StockHydroPicOwner>>,
    block_at: Option<usize>,
    entered: Option<mpsc::SyncSender<()>>,
    released: bool,
}
struct Port {
    state: Mutex<State>,
    released: Condvar,
}
impl Port {
    fn new(bytes: impl IntoIterator<Item = u8>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                reply: bytes.into_iter().collect(),
                current: 0x8000_0000,
                plug: 0xf,
                ..Default::default()
            }),
            released: Condvar::new(),
        })
    }
    fn unblock(&self) {
        self.state.lock().unwrap().released = true;
        self.released.notify_all();
    }
}
impl Registers for Port {
    fn read(&self, offset: u32) -> Result<u32, String> {
        let state = self.state.lock().unwrap();
        if offset == 8 {
            if let Some(owner) = state
                .stop_on_plug
                .as_ref()
                .and_then(std::sync::Weak::upgrade)
            {
                // Real owner revocation during the actual preflight read;
                // the recording backend still returns unchanged wire facts.
                owner.latch_terminal();
            }
        }
        match offset {
            0 => Ok(0xc501),
            8 => Ok(state.plug),
            0x30 => Ok(state.current),
            _ => Err(format!("unexpected PSU control read {offset:x}")),
        }
    }
    fn write(&self, offset: u32, word: u32) -> Result<(), String> {
        assert_eq!(offset, 0x30);
        let mut state = self.state.lock().unwrap();
        let index = state.commands.len();
        state.commands.push(word);
        if state.block_at == Some(index) {
            state.entered.take().unwrap().send(()).unwrap();
            while !state.released {
                state = self.released.wait(state).unwrap();
            }
        }
        let byte = if word & 0x0200_0000 != 0 {
            state
                .reply
                .pop_front()
                .ok_or("actual fixture response exhausted")?
        } else {
            0
        };
        state.current = 0x8000_0000 | u32::from(byte);
        Ok(())
    }
}
#[derive(Default)]
struct Pauses(Mutex<Vec<Duration>>);
impl Delay for Pauses {
    fn pause(&self, duration: Duration, deadline: Instant) -> Result<(), String> {
        if Instant::now() >= deadline {
            return Err("private PSU fixture deadline elapsed".into());
        }
        self.0.lock().unwrap().push(duration);
        Ok(())
    }
}
fn until() -> Instant {
    Instant::now() + Duration::from_secs(5)
}
fn make_owner(port: Arc<Port>) -> (Arc<StockHydroPicOwner>, Arc<Pauses>) {
    let pauses = Arc::new(Pauses::default());
    (
        StockHydroPicOwner::observe(port, pauses.clone()).unwrap(),
        pauses,
    )
}

fn raw32(text: &str) -> [u8; 32] {
    assert_eq!(text.len(), 64);
    std::array::from_fn(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap())
}
const ZEROS: &str = "0000000000000000000000000000000000000000000000000000000000004ffe";
const SEQUENCE: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1dd47a";
const ONE: &str = "000000000000000000000000000080000000000000000000000000000000ef9f";
const TWO: &str = "0000000000000000000000000000008000000000000000000000000000002f7e";
const SIGNED: &str = "000000000000000000000000006401fe800000000000000000000000000000aa";
fn version_reply(version: u16) -> [u8; 8] {
    let [a, b] = version.to_le_bytes();
    let [x, y] = (8 + u16::from(a) + u16::from(b)).to_le_bytes();
    [0x55, 0xaa, 6, 2, a, b, x, y]
}
// This fixture uses independently fixed lengths/prefix positions and simple
// outer sums. It never calls the decoder's CRC or frame-validation helpers.
fn outer(v2: bool, payload: [u8; 32], prefix: &[u8]) -> Vec<u8> {
    assert_eq!(prefix.len(), if v2 { 2 } else { 1 });
    let mut frame = vec![0x55, 0xaa, if v2 { 38 } else { 37 }, 6];
    frame.extend(prefix);
    frame.extend(payload);
    let sum = if v2 {
        frame[2..].chunks_exact(2).fold(0_u16, |s, p| {
            s.wrapping_add(u16::from_le_bytes([p[0], p[1]]))
        })
    } else {
        frame[2..].iter().map(|&b| u16::from(b)).sum()
    };
    frame.extend(sum.to_le_bytes());
    frame
}
async fn actual_version(owner: &Arc<StockHydroPicOwner>) -> StockPsuVersionObservation {
    owner
        .acquire_psu_version(until())
        .await
        .unwrap()
        .observation()
        .unwrap()
        .clone()
}
fn expected_calibration_words(v2: bool) -> Vec<u32> {
    let request: &[u8] = if v2 {
        &[0x55, 0xaa, 8, 6, 0, 0, 0x20, 0, 0x28, 6]
    } else {
        &[0x55, 0xaa, 6, 6, 0x40, 0x20, 0x6c, 0]
    };
    let mut words: Vec<_> = request
        .iter()
        .map(|&byte| (if v2 { 0x04200000 } else { 0x05200000 }) | u32::from(byte))
        .collect();
    words.extend(vec![
        if v2 { 0x06280000 } else { 0x07280000 };
        if v2 { 40 } else { 39 }
    ]);
    words
}
#[test]
fn exact_native_crc_raw_fields_prefixes_selector_and_v2_curve_status() {
    assert_eq!(calibration_crc(b"123456789"), 0x4b37);
    assert_eq!(calibration_crc(&[0; 30]), 0x4ffe);
    assert_eq!(calibration_crc(&(0_u8..30).collect::<Vec<_>>()), 0xd47a);
    let mut selected = Vec::new();
    for version in 0..=u16::MAX {
        if calibration_dialect(version) == StockPsuChecksumDialect::LittleEndianWordSum {
            selected.push(version);
        }
    }
    assert_eq!(selected, [0x62, 0x64, 0x65, 0x66]);
    for (version, v2, prefix) in [(0x10, false, vec![0xf3]), (0x62, true, vec![0x81, 0xfe])] {
        for raw in [raw32(ZEROS), raw32(SEQUENCE)] {
            let bytes = outer(v2, raw, &prefix);
            let decoded = decode_stock_psu_calibration(version, &bytes).unwrap();
            assert_eq!(decoded.raw_reply(), bytes);
            assert_eq!(decoded.uninterpreted_prefix(), prefix);
            assert_eq!(*decoded.raw_payload(), raw);
            let body = decoded.payload().unwrap();
            assert_eq!(*body.raw(), raw);
            assert_eq!(
                body.primary_encoded_serial(),
                std::array::from_fn(|i| raw[i])
            );
            assert_eq!(
                body.secondary_encoded_serial(),
                std::array::from_fn(|i| raw[8 + i])
            );
            assert_eq!(body.encoded_date(), [raw[28], raw[29]]);
            if !v2 {
                assert!(decoded.word_sum_points().is_none());
            }
            for len in 0..bytes.len() {
                assert!(decode_stock_psu_calibration(version, &bytes[..len]).is_err());
            }
            let mut extra = bytes.clone();
            extra.push(0);
            assert!(decode_stock_psu_calibration(version, &extra).is_err());
            for index in 0..bytes.len() {
                let mut bad = bytes.clone();
                bad[index] ^= 1;
                assert!(decode_stock_psu_calibration(version, &bad).is_err());
            }
        }
    }
    let one = decode_stock_psu_calibration(0x62, &outer(true, raw32(ONE), &[2, 3])).unwrap();
    assert_eq!(one.payload().unwrap().point_count(), 1);
    assert!(one.word_sum_points().is_none());
    let two = decode_stock_psu_calibration(0x62, &outer(true, raw32(TWO), &[2, 3])).unwrap();
    let points = two.word_sum_points().unwrap();
    assert_eq!(points.len(), 2);
    assert_eq!(points[0].nominal_volts.to_bits(), 0x403599999999999a);
    assert_eq!(points[1].nominal_volts, 17.0);
    let signed = decode_stock_psu_calibration(0x62, &outer(true, raw32(SIGNED), &[2, 3])).unwrap();
    let body = signed.payload().unwrap();
    assert_eq!(body.offset_millivolts(), 100);
    assert_eq!(&body.raw_deltas()[..3], &[1, -2, -128]);
    let p = signed.word_sum_points().unwrap();
    assert_eq!(p.len(), 3);
    assert!((p[0].reported_volts - 21.7).abs() < 1e-12);
    assert!((p[1].reported_volts - 19.401).abs() < 1e-12);
    assert!((p[2].reported_volts - 17.099).abs() < 1e-12);
}
#[tokio::test]
async fn actual_v1_version_selects_v2_calibration_wire_and_preserves_read_interval() {
    let reply = outer(true, raw32(ZEROS), &[0x91, 0xfe]);
    let port = Port::new(version_reply(0x62).into_iter().chain(reply.clone()));
    let (owner, pauses) = make_owner(port.clone());
    let version = actual_version(&owner).await;
    assert_eq!(version.dialect(), StockPsuChecksumDialect::ByteSum);
    let before = Instant::now();
    let pass = owner
        .acquire_psu_calibration(&version, until())
        .await
        .unwrap();
    let after = Instant::now();
    let observed = pass.observation().unwrap();
    assert!(pass.same_owner(&owner) && observed.same_owner(&owner));
    assert!(pass.error().is_none());
    assert_eq!(pass.attempts().len(), 1);
    assert_eq!(pass.attempts()[0].completed_tx_bytes(), 10);
    assert_eq!(observed.frame().raw_reply(), reply);
    assert_eq!(observed.frame().payload().unwrap().point_count(), 15);
    assert_eq!(observed.frame().word_sum_points().unwrap().len(), 15);
    assert!(
        before <= observed.read_started_at()
            && observed.read_started_at() <= observed.completed_at()
            && observed.completed_at() <= after
    );
    assert_eq!(
        &port.state.lock().unwrap().commands[14..],
        expected_calibration_words(true)
    );
    let mut expected = vec![Duration::from_millis(10); 6];
    expected.push(Duration::from_millis(400));
    expected.extend([Duration::from_millis(10); 8]);
    expected.push(Duration::from_millis(100));
    expected.extend([Duration::from_millis(10); 10]);
    expected.push(Duration::from_millis(500));
    expected.extend([Duration::from_millis(10); 40]);
    expected.push(Duration::from_millis(100));
    assert_eq!(*pauses.0.lock().unwrap(), expected);
    assert!(!owner.terminal());
}
#[tokio::test]
async fn invalid_inner_crc_keeps_known_boundary_and_actual_pic_monitoring_usable() {
    let mut raw = raw32(ZEROS);
    raw[0] = 0x81;
    let cal = outer(true, raw, &[0xff, 0x83]);
    let mut bytes = version_reply(0x62).to_vec();
    bytes.extend(cal);
    for _ in 0..8 {
        bytes.extend([0x3b, 1]);
        bytes.extend([7, 0x3c, 1, 31, 0, 0, 0x63]);
    }
    let port = Port::new(bytes);
    let (owner, _) = make_owner(port);
    let version = actual_version(&owner).await;
    let pass = owner
        .acquire_psu_calibration(&version, until())
        .await
        .unwrap();
    let observation = pass.observation().unwrap();
    assert!(observation.frame().payload().is_err());
    assert_eq!(*observation.frame().raw_payload(), raw);
    assert!(!owner.terminal() && !owner.quarantined.load(Ordering::SeqCst));
    let readings = owner.acquire(until()).await.unwrap();
    assert_eq!(readings.attempts().len(), 8);
    assert!(readings.attempts().iter().all(|r| r.sample().is_some()));
    assert!(!owner.terminal());
}
#[tokio::test]
async fn bounded_outer_failures_and_real_short_prefix_remain_distinct() {
    for (version, v2, repeats, short) in [
        (0x10, false, 3, false),
        (0x62, true, 4, false),
        (0x62, true, 1, true),
    ] {
        let bad = if short {
            vec![0x55, 0xaa, 38, 6, 0x99]
        } else {
            vec![0; if v2 { 40 * repeats } else { 39 * repeats }]
        };
        let port = Port::new(version_reply(version).into_iter().chain(bad));
        let (owner, _) = make_owner(port.clone());
        let version = actual_version(&owner).await;
        let pass = owner
            .acquire_psu_calibration(&version, until())
            .await
            .unwrap();
        assert_eq!(pass.attempts().len(), repeats);
        assert!(pass.error().is_some() && pass.observation().is_none());
        assert!(owner.terminal() && owner.quarantined.load(Ordering::SeqCst));
        if short {
            assert_eq!(pass.attempts()[0].raw_reply(), [0x55, 0xaa, 38, 6, 0x99]);
            assert_eq!(port.state.lock().unwrap().commands.len(), 14 + 10 + 6);
        } else {
            assert_eq!(
                &port.state.lock().unwrap().commands[14..],
                expected_calibration_words(v2).repeat(repeats)
            );
        }
    }
}
#[tokio::test]
async fn cancellation_finishes_only_started_calibration_and_drains_same_owner() {
    let cal = outer(true, raw32(ZEROS), &[0x90, 0x89]);
    let port = Port::new(version_reply(0x62).into_iter().chain(cal));
    let (owner, _) = make_owner(port.clone());
    let version = actual_version(&owner).await;
    let (sent, entered) = mpsc::sync_channel(1);
    {
        let mut state = port.state.lock().unwrap();
        state.block_at = Some(14);
        state.entered = Some(sent);
    }
    let retained = owner.clone();
    let task =
        tokio::spawn(async move { retained.acquire_psu_calibration(&version, until()).await });
    tokio::task::spawn_blocking(move || entered.recv_timeout(Duration::from_secs(2)).unwrap())
        .await
        .unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert!(owner.terminal());
    port.unblock();
    owner.drain(until()).await.unwrap();
    assert_eq!(
        &port.state.lock().unwrap().commands[14..],
        expected_calibration_words(true)
    );
    assert!(!owner.quarantined.load(Ordering::SeqCst));
}
#[tokio::test]
async fn foreign_actual_version_deadline_and_changed_controller_send_no_calibration() {
    let port = Port::new(version_reply(0x62));
    let (owner, _) = make_owner(port.clone());
    let version = actual_version(&owner).await;
    let foreign_port = Port::new(version_reply(0x62));
    let (foreign, _) = make_owner(foreign_port);
    let foreign_version = actual_version(&foreign).await;
    assert!(owner
        .acquire_psu_calibration(&foreign_version, until())
        .await
        .is_err());
    assert!(owner
        .acquire_psu_calibration(&version, Instant::now())
        .await
        .is_err());
    assert_eq!(port.state.lock().unwrap().commands.len(), 14);
    assert!(!owner.terminal());
    port.state.lock().unwrap().plug = 1;
    assert!(owner
        .acquire_psu_calibration(&version, until())
        .await
        .is_err());
    assert!(owner.terminal());
    assert_eq!(port.state.lock().unwrap().commands.len(), 14);
}

#[tokio::test]
async fn preflight_stop_before_first_wire_attempt_keeps_clean_boundary() {
    let port = Port::new(version_reply(0x62));
    let (owner, _) = make_owner(port.clone());
    let version = actual_version(&owner).await;
    port.state.lock().unwrap().stop_on_plug = Some(Arc::downgrade(&owner));
    let pass = owner
        .acquire_psu_calibration(&version, until())
        .await
        .unwrap();
    assert_eq!(pass.attempts().len(), 0);
    assert!(pass.error().is_some() && pass.observation().is_none());
    assert_eq!(port.state.lock().unwrap().commands.len(), 14);
    assert!(owner.terminal() && !owner.quarantined.load(Ordering::SeqCst));
    owner.drain(until()).await.unwrap();
}

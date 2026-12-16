//! Recording-backend controls for fixed same-owner PSU version transport.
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
fn frame(dialect: StockPsuChecksumDialect, version: u16) -> [u8; 8] {
    let [low, high] = version.to_le_bytes();
    let sum = match dialect {
        StockPsuChecksumDialect::ByteSum => 6 + 2 + u16::from(low) + u16::from(high),
        StockPsuChecksumDialect::LittleEndianWordSum => 0x0206_u16.wrapping_add(version),
    };
    let [a, b] = sum.to_le_bytes();
    [0x55, 0xaa, 6, 2, low, high, a, b]
}
fn commands(dialect: StockPsuChecksumDialect) -> Vec<u32> {
    let mut words: Vec<_> = dialect
        .version_request()
        .into_iter()
        .map(|byte| version_word(dialect, Some(byte)))
        .collect();
    words.extend([version_word(dialect, None); 8]);
    words
}
#[test]
fn v1_actual_fixed_bytes_intervals_and_same_owner() {
    let dialect = StockPsuChecksumDialect::ByteSum;
    let raw = frame(dialect, 0x0062);
    let port = Port::new(raw);
    let (owner, pauses) = make_owner(port.clone());
    let before = Instant::now();
    let pass = owner.psu_version(until()).unwrap();
    let now = Instant::now();
    assert!(pass.same_owner(&owner));
    assert!(pass.error().is_none());
    assert_eq!(pass.attempts().len(), 1);
    let value = pass.observation().unwrap();
    assert!(value.same_owner(&owner));
    assert_eq!(
        (value.dialect(), value.raw_version(), value.raw_reply()),
        (dialect, 0x0062, &raw)
    );
    assert!(before <= value.read_started_at());
    assert!(value.read_started_at() <= value.completed_at() && value.completed_at() <= now);
    assert_eq!(pass.attempts()[0].completed_tx_bytes(), 6);
    assert_eq!(port.state.lock().unwrap().commands, commands(dialect));
    let mut expected = vec![Duration::from_millis(10); 6];
    expected.push(Duration::from_millis(400));
    expected.extend([Duration::from_millis(10); 8]);
    expected.push(Duration::from_millis(100));
    assert_eq!(*pauses.0.lock().unwrap(), expected);
    let (foreign, _) = make_owner(Port::new([]));
    assert!(!pass.same_owner(&foreign) && !value.same_owner(&foreign));
    assert!(!owner.terminal());
}
#[test]
fn three_v1_failures_then_exact_v2_prefix_and_checksum() {
    let a = StockPsuChecksumDialect::ByteSum;
    let b = StockPsuChecksumDialect::LittleEndianWordSum;
    let bad = [0_u8; 8];
    let valid = frame(b, 0x0064);
    let port = Port::new(bad.repeat(3).into_iter().chain(valid));
    let (owner, pauses) = make_owner(port.clone());
    let pass = owner.psu_version(until()).unwrap();
    assert_eq!(pass.attempts().len(), 4);
    for (index, attempt) in pass.attempts()[..3].iter().enumerate() {
        assert_eq!((attempt.dialect(), attempt.retry()), (a, index as u8 + 1));
        assert_eq!(attempt.raw_reply(), bad);
        assert!(attempt.error().is_some());
    }
    assert_eq!(
        (pass.attempts()[3].dialect(), pass.attempts()[3].retry()),
        (b, 1)
    );
    assert_eq!(pass.observation().unwrap().raw_version(), 0x0064);
    let mut expected = commands(a).repeat(3);
    expected.extend(commands(b));
    assert_eq!(port.state.lock().unwrap().commands, expected);
    assert_eq!(
        pauses
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|d| **d == Duration::from_millis(500))
            .count(),
        1
    );
    assert!(!owner.terminal());
}
#[test]
fn fixed_seven_attempt_exhaustion_preserves_all_raw_bytes_and_quarantines() {
    let port = Port::new([0_u8; 56]);
    let (owner, _) = make_owner(port.clone());
    let pass = owner.psu_version(until()).unwrap();
    assert_eq!(pass.attempts().len(), 7);
    assert!(pass.observation().is_none() && pass.error().is_some());
    assert_eq!(
        pass.attempts()
            .iter()
            .map(|a| a.raw_reply().len())
            .sum::<usize>(),
        56
    );
    assert_eq!(port.state.lock().unwrap().commands.len(), 98);
    assert!(owner.terminal() && owner.quarantined.load(Ordering::SeqCst));
    let before = port.state.lock().unwrap().commands.len();
    assert!(owner.psu_version(until()).is_err());
    assert_eq!(port.state.lock().unwrap().commands.len(), before);
}
#[test]
fn short_real_reply_preserves_prefix_and_stops_without_fallback() {
    let port = Port::new([0x55, 0xaa, 6]);
    let (owner, _) = make_owner(port.clone());
    let pass = owner.psu_version(until()).unwrap();
    assert_eq!(pass.attempts().len(), 1);
    assert_eq!(pass.attempts()[0].completed_tx_bytes(), 6);
    assert_eq!(pass.attempts()[0].raw_reply(), [0x55, 0xaa, 6]);
    assert!(pass.observation().is_none() && pass.error().is_some());
    assert_eq!(port.state.lock().unwrap().commands.len(), 10);
    assert!(owner.terminal() && owner.quarantined.load(Ordering::SeqCst));
}
#[tokio::test]
async fn cancel_finishes_only_started_fixed_attempt_and_drains_same_owner() {
    let port = Port::new(frame(StockPsuChecksumDialect::ByteSum, 0x62));
    let (sent, entered) = mpsc::sync_channel(1);
    {
        let mut state = port.state.lock().unwrap();
        state.block_at = Some(0);
        state.entered = Some(sent);
    }
    let (owner, _) = make_owner(port.clone());
    let retained = owner.clone();
    let task = tokio::spawn(async move { retained.acquire_psu_version(until()).await });
    tokio::task::spawn_blocking(move || entered.recv_timeout(Duration::from_secs(2)).unwrap())
        .await
        .unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert!(owner.terminal());
    port.unblock();
    owner.drain(until()).await.unwrap();
    assert_eq!(port.state.lock().unwrap().commands.len(), 14);
    assert!(!owner.quarantined.load(Ordering::SeqCst));
    assert!(owner.acquire_psu_version(until()).await.is_err());
}
#[test]
fn changed_population_or_expired_request_has_no_psu_wire_access() {
    let port = Port::new([]);
    let (owner, _) = make_owner(port.clone());
    assert!(owner.psu_version(Instant::now()).is_err());
    assert!(port.state.lock().unwrap().commands.is_empty());
    port.state.lock().unwrap().plug = 1;
    assert!(owner.psu_version(until()).is_err());
    assert!(owner.terminal());
    assert!(port.state.lock().unwrap().commands.is_empty());
}

#[tokio::test]
async fn preflight_stop_before_first_wire_attempt_keeps_clean_boundary() {
    let port = Port::new([]);
    let (owner, _) = make_owner(port.clone());
    port.state.lock().unwrap().stop_on_plug = Some(Arc::downgrade(&owner));
    let pass = owner.acquire_psu_version(until()).await.unwrap();
    assert!(pass.error().is_some() && pass.observation().is_none());
    assert_eq!(
        (
            port.state.lock().unwrap().commands.len(),
            pass.attempts().len(),
            owner.terminal(),
            owner.quarantined.load(Ordering::SeqCst)
        ),
        (0, 0, true, false),
        "known-clean zero-attempt preflight stop must not quarantine"
    );
}

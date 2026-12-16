//! Private recording-backed fixed-worker controls; no physical observations.
use super::*;
use std::collections::VecDeque;
use std::sync::{mpsc, Condvar};

struct State {
    commands: Vec<u32>,
    reply: VecDeque<u8>,
    current: u32,
    plug: u32,
    stop_on_plug: Option<std::sync::Weak<StockHydroPicOwner>>,
    block_at: Option<usize>,
    entered: Option<mpsc::SyncSender<()>>,
    released: bool,
    awaiting_completion: bool,
    write_calls: usize,
    readiness_error_once: bool,
    ready_hold_until: Option<Instant>,
    ready_entered_at: Option<Instant>,
    ready_returned_at: Option<Instant>,
    fail_write_before_effect: bool,
}
struct Port {
    state: Mutex<State>,
    released: Condvar,
}
impl Port {
    fn new(bytes: impl IntoIterator<Item = u8>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                commands: Vec::new(),
                reply: bytes.into_iter().collect(),
                current: 0x8000_0000,
                plug: 0xf,
                stop_on_plug: None,
                block_at: None,
                entered: None,
                released: false,
                awaiting_completion: false,
                write_calls: 0,
                readiness_error_once: false,
                ready_hold_until: None,
                ready_entered_at: None,
                ready_returned_at: None,
                fail_write_before_effect: false,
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
        let mut state = self.state.lock().unwrap();
        match offset {
            0 => Ok(0xc501),
            8 => {
                if let Some(owner) = state
                    .stop_on_plug
                    .as_ref()
                    .and_then(std::sync::Weak::upgrade)
                {
                    owner.latch_terminal();
                }
                Ok(state.plug)
            }
            0x30 => {
                if state.awaiting_completion {
                    state.awaiting_completion = false;
                    return Ok(state.current);
                }
                if state.readiness_error_once {
                    state.readiness_error_once = false;
                    return Err("deterministic first-ready read error before any write".into());
                }
                if let Some(until) = state.ready_hold_until.take() {
                    state.ready_entered_at = Some(Instant::now());
                    drop(state);
                    while Instant::now() < until {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    state = self.state.lock().unwrap();
                    state.ready_returned_at = Some(Instant::now());
                }
                Ok(state.current)
            }
            _ => Err(format!("unexpected fixture offset{offset:x}")),
        }
    }
    fn write(&self, offset: u32, word: u32) -> Result<(), String> {
        assert_eq!(offset, 0x30);
        let mut state = self.state.lock().unwrap();
        state.write_calls += 1;
        if state.fail_write_before_effect {
            // An Err is not proof that hardware saw no write. No fabricated
            // completion/effect is recorded; the call itself is observable.
            return Err("attempted backend write failed with unknown effect".into());
        }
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
        state.awaiting_completion = true;
        Ok(())
    }
}
#[derive(Default)]
struct Pauses(Mutex<Vec<Duration>>);
impl Delay for Pauses {
    fn pause(&self, duration: Duration, deadline: Instant) -> Result<(), String> {
        if Instant::now() >= deadline {
            return Err("fixture deadline elapsed".into());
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
fn frame(raw: u16) -> [u8; 7] {
    let [high, low] = raw.to_be_bytes();
    let sum = 0x42 + u16::from(high) + u16::from(low);
    let [a, b] = sum.to_be_bytes();
    [7, 0x3a, 1, high, low, a, b]
}
fn commands(chain: u8) -> Vec<u32> {
    AN6_REQUEST
        .into_iter()
        .map(|byte| portal_word(chain, Some(byte)))
        .chain([portal_word(chain, None); 7])
        .collect()
}

#[test]
fn all_observed_chains_use_exact_fixed_frames_same_owner_and_original_intervals() {
    let values = [855, 858, 860, 857];
    let port = Port::new(values.into_iter().flat_map(frame));
    let (owner, pauses) = make_owner(port.clone());
    let before = Instant::now();
    let pass = owner.pic_an6(until()).unwrap();
    let now = Instant::now();
    assert!(pass.same_owner(&owner) && pass.error().is_none());
    assert_eq!(pass.attempts().len(), 4);
    for (chain, attempt) in pass.attempts().iter().enumerate() {
        let value = attempt.observation().unwrap();
        assert!(value.same_owner(&owner));
        assert_eq!(value.chain(), chain as u8);
        assert_eq!(
            (
                attempt.completed_tx_bytes(),
                value.raw_adc(),
                value.raw_reply()
            ),
            (6, values[chain], &frame(values[chain]))
        );
        assert!(
            before <= value.read_started_at()
                && value.read_started_at() <= value.completed_at()
                && value.completed_at() <= now
        );
        assert_eq!(attempt.read_started_at(), Some(value.read_started_at()));
    }
    let minimum = pass.minimum(&owner, now, Duration::from_secs(5)).unwrap();
    assert_eq!(
        minimum.native_scaled_volts.to_bits(),
        (((855_f64 * 3.3) * 0.000_976_562_5) * 7.6).to_bits()
    );
    assert_eq!(
        minimum.oldest_read_started_at,
        pass.attempts()[0].observation().unwrap().read_started_at()
    );
    assert_eq!(
        port.state.lock().unwrap().commands,
        (0..4).flat_map(commands).collect::<Vec<_>>()
    );
    assert_eq!(*pauses.0.lock().unwrap(), [Duration::from_millis(10); 12]);
    assert!(!owner.terminal() && !owner.quarantined.load(Ordering::SeqCst));
}

#[test]
fn actual_zero_and_all_sixteen_raw_bits_are_preserved_without_mask_or_zero_fallback() {
    let values = [0, 1, 1023, u16::MAX];
    let (owner, _) = make_owner(Port::new(values.into_iter().flat_map(frame)));
    let pass = owner.pic_an6(until()).unwrap();
    assert_eq!(
        pass.attempts()
            .iter()
            .map(|a| a.observation().unwrap().raw_adc())
            .collect::<Vec<_>>(),
        values
    );
    assert_eq!(
        pass.minimum(&owner, Instant::now(), Duration::from_secs(5))
            .unwrap()
            .native_scaled_volts,
        0.0
    );
    assert_eq!(
        pass.attempts()[3].observation().unwrap().raw_reply(),
        &frame(u16::MAX)
    );
}

#[test]
fn full_malformed_header_or_checksum_keeps_raw_and_quarantines_without_next_chain() {
    let valid = frame(858);
    for index in [1, 6] {
        let mut bad = valid;
        bad[index] ^= 1;
        let port = Port::new(bad);
        let (owner, _) = make_owner(port.clone());
        let pass = owner.pic_an6(until()).unwrap();
        assert!(pass.error().is_some() && pass.attempts()[0].error().is_some());
        assert_eq!(pass.attempts()[0].raw_reply(), bad);
        assert!(pass.attempts().iter().all(|a| a.observation().is_none()));
        assert!(pass
            .minimum(&owner, Instant::now(), Duration::from_secs(5))
            .is_err());
        assert_eq!(port.state.lock().unwrap().commands, commands(0));
        assert!(owner.terminal() && owner.quarantined.load(Ordering::SeqCst));
        let weak = Arc::downgrade(&owner);
        drop(owner);
        assert!(weak.upgrade().is_some());
    }
}

#[test]
fn partial_reply_preserves_only_actual_prefix_and_never_publishes_zero() {
    let prefix = [7, 0x3a, 1];
    let port = Port::new(prefix);
    let (owner, _) = make_owner(port.clone());
    let pass = owner.pic_an6(until()).unwrap();
    assert_eq!(pass.attempts()[0].raw_reply(), prefix);
    assert_eq!(pass.attempts()[0].completed_tx_bytes(), 6);
    assert!(pass.attempts()[0].observation().is_none());
    assert!(owner.quarantined.load(Ordering::SeqCst));
    assert_eq!(port.state.lock().unwrap().commands.len(), 10); //6TX+3RX+one failed read.
}

#[test]
fn changed_population_expiry_and_preflight_stop_send_no_an6_commands() {
    let port = Port::new([]);
    let (owner, _) = make_owner(port.clone());
    port.state.lock().unwrap().plug = 3;
    assert!(owner.pic_an6(until()).is_err());
    assert!(port.state.lock().unwrap().commands.is_empty());
    let port = Port::new([]);
    let (owner, _) = make_owner(port.clone());
    assert!(owner.pic_an6(Instant::now()).is_err());
    assert!(port.state.lock().unwrap().commands.is_empty());
    let port = Port::new([]);
    let (owner, _) = make_owner(port.clone());
    port.state.lock().unwrap().stop_on_plug = Some(Arc::downgrade(&owner));
    let pass = owner.pic_an6(until()).unwrap();
    assert!(owner.terminal() && pass.error().is_some());
    assert!(!owner.quarantined.load(Ordering::SeqCst));
    assert!(port.state.lock().unwrap().commands.is_empty());
    assert!(pass.attempts().iter().all(|a| a.read_started_at().is_none()
        && a.completed_tx_bytes() == 0
        && a.observation().is_none()));
}

#[test]
fn foreign_future_and_expired_reads_are_absent_without_restamping_cached_intervals() {
    let (owner, _) = make_owner(Port::new([frame(858); 4].into_iter().flatten()));
    let before = Instant::now();
    let pass = owner.pic_an6(until()).unwrap();
    let now = Instant::now();
    let first = pass.minimum(&owner, now, Duration::from_secs(5)).unwrap();
    let again = pass
        .minimum(&owner, Instant::now(), Duration::from_secs(5))
        .unwrap();
    assert_eq!(first.oldest_read_started_at, again.oldest_read_started_at);
    assert!(pass
        .minimum(&owner, before, Duration::from_secs(5))
        .is_err());
    assert!(pass.minimum(&owner, now, Duration::ZERO).is_err());
    let (foreign, _) = make_owner(Port::new([]));
    assert!(!pass.same_owner(&foreign));
    assert!(pass.minimum(&foreign, now, Duration::from_secs(5)).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancellation_finishes_only_started_chain_and_same_owner_drain_joins() {
    let port = Port::new(frame(858));
    let (owner, _) = make_owner(port.clone());
    let (send, receive) = mpsc::sync_channel(1);
    {
        let mut state = port.state.lock().unwrap();
        state.block_at = Some(6);
        state.entered = Some(send);
    }
    let retained = owner.clone();
    let task = tokio::spawn(async move { retained.acquire_pic_an6(until()).await });
    receive.recv_timeout(Duration::from_secs(2)).unwrap();
    task.abort();
    assert!(task.await.is_err());
    assert!(owner.terminal());
    let retained = owner.clone();
    let drain = tokio::spawn(async move { retained.drain(until()).await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!drain.is_finished());
    port.unblock();
    drain.await.unwrap().unwrap();
    assert_eq!(port.state.lock().unwrap().commands, commands(0));
    assert!(!owner.quarantined.load(Ordering::SeqCst));
}

#[test]
fn new_real_worker_reads_advance_but_cached_pass_keeps_original_oldest_time() {
    let port = Port::new([frame(858); 8].into_iter().flatten());
    let (owner, _) = make_owner(port);
    let first = owner.pic_an6(until()).unwrap();
    let a = first
        .minimum(&owner, Instant::now(), Duration::from_secs(5))
        .unwrap();
    let second = owner.pic_an6(until()).unwrap();
    let b = second
        .minimum(&owner, Instant::now(), Duration::from_secs(5))
        .unwrap();
    assert!(b.oldest_read_started_at > a.oldest_read_started_at);
    assert_eq!(
        first
            .minimum(&owner, Instant::now(), Duration::from_secs(5))
            .unwrap()
            .oldest_read_started_at,
        a.oldest_read_started_at
    );
}

#[test]
fn readiness_error_before_first_actual_write_keeps_clean_boundary_and_replacement() {
    let port = Port::new([frame(858); 4].into_iter().flatten());
    let (owner, _) = make_owner(port.clone());
    port.state.lock().unwrap().readiness_error_once = true;
    let pass = owner.pic_an6(until()).unwrap();
    assert!(pass.error().is_some() && owner.terminal());
    let first = &pass.attempts()[0];
    let state = port.state.lock().unwrap();
    let facts = (
        state.write_calls,
        state.commands.len(),
        first.completed_tx_bytes(),
        first.raw_reply().len(),
        owner.quarantined.load(Ordering::SeqCst),
    );
    assert!(first.read_started_at().is_none() && first.observation().is_none());
    drop(state);
    let weak = Arc::downgrade(&owner);
    drop(owner);
    let retained = weak.upgrade().is_some();
    eprintln!("AN6_FIRST_READY_ERROR facts={facts:?} owner_retained={retained}");
    assert_eq!(
        (facts, retained),
        ((0, 0, 0, 0, false), false),
        "known-zero-write readiness failure must keep the clean boundary"
    );
    // Positive replacement lifecycle on the same recording service, after the
    // old owner really retires. No second live raw owner is manufactured.
    let (replacement, _) = make_owner(port.clone());
    let fresh = replacement.pic_an6(until()).unwrap();
    assert!(!pass.same_owner(&replacement));
    assert!(fresh
        .minimum(&replacement, Instant::now(), Duration::from_secs(5))
        .is_ok());
    assert_eq!(port.state.lock().unwrap().commands.len(), 52);
}

#[test]
fn ready_read_held_past_deadline_sends_no_write_and_keeps_clean_boundary() {
    let port = Port::new([frame(858); 4].into_iter().flatten());
    let (owner, _) = make_owner(port.clone());
    let deadline = Instant::now() + Duration::from_millis(500);
    port.state.lock().unwrap().ready_hold_until = Some(deadline + Duration::from_millis(10));
    let pass = owner.pic_an6(deadline).unwrap();
    assert!(pass.error().is_some() && owner.terminal());
    let first = &pass.attempts()[0];
    let state = port.state.lock().unwrap();
    let entered = state.ready_entered_at.unwrap();
    let returned = state.ready_returned_at.unwrap();
    assert!(
        entered < deadline && returned >= deadline,
        "actual controlled ready read must span the real deadline"
    );
    let facts = (
        state.write_calls,
        state.commands.len(),
        first.completed_tx_bytes(),
        first.raw_reply().len(),
        owner.quarantined.load(Ordering::SeqCst),
    );
    assert!(first.read_started_at().is_none() && first.observation().is_none());
    drop(state);
    let weak = Arc::downgrade(&owner);
    drop(owner);
    let retained = weak.upgrade().is_some();
    eprintln!(
        "AN6_LATE_READY facts={facts:?} owner_retained={retained} actual_hold_ms={}",
        returned.duration_since(entered).as_millis()
    );
    assert_eq!(
        (facts, retained),
        ((0, 0, 0, 0, false), false),
        "ready-read expiry must precede the first wire write"
    );
    let (replacement, _) = make_owner(port.clone());
    let fresh = replacement.pic_an6(until()).unwrap();
    assert!(fresh
        .minimum(&replacement, Instant::now(), Duration::from_secs(5))
        .is_ok());
    assert_eq!(port.state.lock().unwrap().commands.len(), 52);
}

#[test]
fn attempted_write_error_quarantines_even_without_observable_effect_or_completion() {
    let port = Port::new([]);
    let (owner, _) = make_owner(port.clone());
    port.state.lock().unwrap().fail_write_before_effect = true;
    let pass = owner.pic_an6(until()).unwrap();
    assert!(pass.error().is_some() && owner.terminal());
    let first = &pass.attempts()[0];
    let state = port.state.lock().unwrap();
    assert_eq!(
        (
            state.write_calls,
            state.commands.len(),
            first.completed_tx_bytes(),
            first.raw_reply().len()
        ),
        (1, 0, 0, 0)
    );
    assert!(first.read_started_at().is_none() && first.observation().is_none());
    drop(state);
    assert!(owner.quarantined.load(Ordering::SeqCst));
    let weak = Arc::downgrade(&owner);
    drop(owner);
    assert!(weak.upgrade().is_some());
}

//! Actual retained query/Arc lifecycle controls over ordinary recording I/O.
use super::*;
use std::collections::VecDeque;

struct State {
    commands: Vec<u32>,
    response: VecDeque<u8>,
    current: u32,
    awaiting_completion: bool,
    write_calls: usize,
    fail_first_ready: bool,
    hold_ready_until: Option<Instant>,
    ready_entered_at: Option<Instant>,
    ready_returned_at: Option<Instant>,
    fail_write_before_effect: bool,
}
struct RecordingPort(Mutex<State>);
impl RecordingPort {
    fn new() -> Arc<Self> {
        let mut response = VecDeque::new();
        for chain in 0..4_u8 {
            for index in 0..2_u8 {
                response.extend([0x3b, 1]);
                let frame = [7, 0x3c, 1, 30 + chain + index * 4, 0];
                let sum: u16 = frame.iter().map(|&byte| u16::from(byte)).sum();
                response.extend(frame);
                response.extend(sum.to_be_bytes());
            }
        }
        Arc::new(Self(Mutex::new(State {
            commands: Vec::new(),
            response,
            current: 0x8000_0000,
            awaiting_completion: false,
            write_calls: 0,
            fail_first_ready: false,
            hold_ready_until: None,
            ready_entered_at: None,
            ready_returned_at: None,
            fail_write_before_effect: false,
        })))
    }
}
impl Registers for RecordingPort {
    fn read(&self, offset: u32) -> Result<u32, String> {
        let mut state = self.0.lock().unwrap();
        match offset {
            0 => Ok(0xc501),
            8 => Ok(0xf),
            0x30 => {
                if state.awaiting_completion {
                    state.awaiting_completion = false;
                    return Ok(state.current);
                }
                if state.fail_first_ready {
                    state.fail_first_ready = false;
                    return Err("thermal first-ready error before a backend write".into());
                }
                if let Some(until) = state.hold_ready_until.take() {
                    state.ready_entered_at = Some(Instant::now());
                    drop(state);
                    while Instant::now() < until {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    state = self.0.lock().unwrap();
                    state.ready_returned_at = Some(Instant::now());
                }
                Ok(state.current)
            }
            _ => Err(format!("unexpected recording offset{offset:x}")),
        }
    }
    fn write(&self, offset: u32, word: u32) -> Result<(), String> {
        assert_eq!(offset, 0x30);
        let mut state = self.0.lock().unwrap();
        state.write_calls += 1;
        if state.fail_write_before_effect {
            return Err("thermal backend write attempted with unknown effect".into());
        }
        state.commands.push(word);
        let byte = if word & 0x0200_0000 != 0 {
            state
                .response
                .pop_front()
                .ok_or("recording response exhausted")?
        } else {
            0
        };
        state.current = 0x8000_0000 | u32::from(byte);
        state.awaiting_completion = true;
        Ok(())
    }
}
struct RecordingDelay;
impl Delay for RecordingDelay {
    fn pause(&self, _: Duration, deadline: Instant) -> Result<(), String> {
        if Instant::now() >= deadline {
            Err("recording delay deadline elapsed".into())
        } else {
            Ok(())
        }
    }
}
fn owner(port: Arc<RecordingPort>) -> Arc<StockHydroPicOwner> {
    StockHydroPicOwner::observe(port, Arc::new(RecordingDelay)).unwrap()
}
fn until() -> Instant {
    Instant::now() + Duration::from_secs(5)
}
fn first_failure_facts(
    port: &RecordingPort,
    owner: &StockHydroPicOwner,
    pass: &PicPass,
) -> (usize, usize, usize, usize, bool) {
    let first = &pass.attempts()[0];
    assert!(first.error().is_some() && first.sample().is_none() && owner.terminal());
    let state = port.0.lock().unwrap();
    (
        state.write_calls,
        state.commands.len(),
        first.selector_reply().len(),
        first.reply().len(),
        owner.quarantined.load(Ordering::SeqCst),
    )
}
async fn positive_replacement(port: Arc<RecordingPort>, old: &PicPass) {
    let replacement = owner(port.clone());
    let before = Instant::now();
    let fresh = replacement.acquire(until()).await.unwrap();
    let now = Instant::now();
    assert!(!old.same_owner(&replacement) && fresh.same_owner(&replacement));
    let extrema = fresh
        .extrema(&replacement, now, Duration::from_secs(1))
        .unwrap();
    assert_eq!((extrema.minimum_c, extrema.maximum_c), (30, 37));
    assert_eq!(fresh.attempts().len(), 8);
    assert!(fresh.attempts().iter().all(|attempt| {
        attempt.error().is_none()
            && attempt
                .sample()
                .is_some_and(|sample| sample.acquired_at() >= before && sample.acquired_at() <= now)
    }));
    assert_eq!(port.0.lock().unwrap().commands.len(), 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn thermal_first_ready_error_retires_zero_write_owner_and_replacement_reads_all_sensors() {
    let port = RecordingPort::new();
    let retained = owner(port.clone());
    port.0.lock().unwrap().fail_first_ready = true;
    let pass = retained.acquire(until()).await.unwrap();
    let facts = first_failure_facts(&port, &retained, &pass);
    let weak = Arc::downgrade(&retained);
    drop(retained);
    let owner_retained = weak.upgrade().is_some();
    eprintln!("THERMAL_FIRST_READY_ERROR facts={facts:?} owner_retained={owner_retained}");
    assert_eq!(
        (facts, owner_retained),
        ((0, 0, 0, 0, false), false),
        "thermal zero-write readiness failure must retire the exact owner"
    );
    positive_replacement(port, &pass).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn thermal_ready_read_crossing_deadline_retires_without_write_and_replacement_reads() {
    let port = RecordingPort::new();
    let retained = owner(port.clone());
    let deadline = Instant::now() + Duration::from_millis(500);
    port.0.lock().unwrap().hold_ready_until = Some(deadline + Duration::from_millis(10));
    let pass = retained.acquire(deadline).await.unwrap();
    let facts = first_failure_facts(&port, &retained, &pass);
    let state = port.0.lock().unwrap();
    let entered = state.ready_entered_at.unwrap();
    let returned = state.ready_returned_at.unwrap();
    assert!(entered < deadline && returned >= deadline);
    drop(state);
    let weak = Arc::downgrade(&retained);
    drop(retained);
    let owner_retained = weak.upgrade().is_some();
    eprintln!(
        "THERMAL_LATE_READY facts={facts:?} owner_retained={owner_retained} actual_hold_ms={}",
        returned.duration_since(entered).as_millis()
    );
    assert_eq!(
        (facts, owner_retained),
        ((0, 0, 0, 0, false), false),
        "thermal ready-read expiry before any write must retire the exact owner"
    );
    positive_replacement(port, &pass).await;
}

#[tokio::test]
async fn thermal_attempted_write_error_without_observable_effect_keeps_quarantine() {
    let port = RecordingPort::new();
    let retained = owner(port.clone());
    port.0.lock().unwrap().fail_write_before_effect = true;
    let pass = retained.acquire(until()).await.unwrap();
    assert_eq!(
        first_failure_facts(&port, &retained, &pass),
        (1, 0, 0, 0, true)
    );
    let weak = Arc::downgrade(&retained);
    drop(retained);
    assert!(weak.upgrade().is_some());
}

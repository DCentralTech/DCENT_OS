//! Owned ordinary GPIO attribute files and actual worker acquisitions only.
use super::*;
use crate::platform::stock_s19_hydro_management as management;
use dcentrald_common::hydro_cooling_feedback::WaterPermitBounds;
use management::{
    PicFeed, StockHydroPrepowerEnd, StockHydroPrepowerEvent, StockHydroPrepowerSampler,
};
use std::collections::VecDeque;
use std::sync::Condvar;
use tokio::sync::{mpsc as async_mpsc, watch};

struct PortState {
    current: u32,
    awaiting_completion: bool,
    response: VecDeque<u8>,
    commands: Vec<u32>,
    block_at: Option<usize>,
    entered: Option<mpsc::SyncSender<()>>,
    released: bool,
    fail_ready: bool,
}
struct Port {
    state: Mutex<PortState>,
    release: Condvar,
}
struct ReleaseOnDrop(Arc<Port>);
impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        self.0.unblock();
    }
}
impl Port {
    fn new(changing: bool) -> Arc<Self> {
        let mut response = VecDeque::new();
        for round in 0..120 {
            let minimum = if changing && round >= 2 { 33 } else { 32 };
            for _chain in 0..4 {
                for sensor in 0..2 {
                    response.extend([0x3b, 1]);
                    let frame = [7_u8, 0x3c, 1, minimum + sensor, 0];
                    let sum: u16 = frame.iter().map(|&byte| u16::from(byte)).sum();
                    response.extend(frame);
                    response.extend(sum.to_be_bytes());
                }
            }
        }
        Arc::new(Self {
            state: Mutex::new(PortState {
                current: 0x8000_0000,
                awaiting_completion: false,
                response,
                commands: Vec::new(),
                block_at: None,
                entered: None,
                released: false,
                fail_ready: false,
            }),
            release: Condvar::new(),
        })
    }
    fn block_next(&self) -> mpsc::Receiver<()> {
        let (sent, received) = mpsc::sync_channel(1);
        let mut state = self.state.lock().unwrap();
        state.block_at = Some(state.commands.len());
        state.entered = Some(sent);
        state.released = false;
        received
    }
    fn unblock(&self) {
        self.state.lock().unwrap().released = true;
        self.release.notify_all();
    }
}
impl management::Registers for Port {
    fn read(&self, offset: u32) -> Result<u32, String> {
        let mut state = self.state.lock().unwrap();
        match offset {
            0 => Ok(0xc501),
            8 => Ok(0xf),
            0x30 => {
                if state.awaiting_completion {
                    state.awaiting_completion = false;
                } else if state.fail_ready {
                    state.fail_ready = false;
                    return Err("recorded new ready read failed".into());
                }
                Ok(state.current)
            }
            _ => Err("unexpected prepower recording offset".into()),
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
                state = self.release.wait(state).unwrap();
            }
        }
        let byte = if word & 0x0200_0000 != 0 {
            state
                .response
                .pop_front()
                .ok_or("prepower recording response exhausted")?
        } else {
            0
        };
        state.current = 0x8000_0000 | u32::from(byte);
        state.awaiting_completion = true;
        Ok(())
    }
}
struct Pauses;
impl management::Delay for Pauses {
    fn pause(&self, _: Duration, deadline: Instant) -> Result<(), String> {
        // Only requested protocol sleeps are elided. Worker Instants and all
        // runtime30s/policy/freshness timers below use actual monotonic time.
        if Instant::now() >= deadline {
            Err("recording deadline expired".into())
        } else {
            Ok(())
        }
    }
}
fn setup(
    changing: bool,
) -> (
    Fixture,
    Arc<StockHydroPrepowerSampler>,
    Arc<Port>,
    Arc<StockHydroStopOwner>,
) {
    let fixture = Fixture::new();
    let io = NativeStopGpio::open_at(&fixture.0).unwrap();
    let (stop, receipt) = StockHydroStopOwner::acquire(boot(), Box::new(io)).unwrap();
    assert!(receipt.belongs_to(&stop) && !receipt.is_terminal());
    assert_eq!(fixture.text("gpio907/value"), "1");
    let port = Port::new(changing);
    let mut owner = StockHydroPicOwner::observe(port.clone(), Arc::new(Pauses)).unwrap();
    // Explicit injected unit boot observation, matching existing owned-FD
    // STOP tests. No public boot/identity/calibration issuer is manufactured.
    Arc::get_mut(&mut owner).unwrap().boot = Some(boot());
    let joined = stop.bind_management(owner.clone()).unwrap();
    let feed = PicFeed::new(owner);
    let sampler = Arc::new(
        StockHydroPrepowerSampler::new(joined, feed, WaterPermitBounds::conservative_default())
            .unwrap(),
    );
    (fixture, sampler, port, stop)
}
fn until() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stable_actual_thirty_second_soak_reports_while_sampling_and_stops_cleanly() {
    let (fixture, sampler, port, stop) = setup(false);
    let (cancel, receiver) = watch::channel(false);
    let (events, mut receive) = async_mpsc::channel(1);
    let retained = sampler.clone();
    let task = tokio::spawn(async move {
        retained
            .run(receiver, events, Instant::now() + Duration::from_secs(40))
            .await
    });
    let event = tokio::time::timeout(Duration::from_secs(38), receive.recv())
        .await
        .unwrap()
        .unwrap();
    let StockHydroPrepowerEvent::WithinStockSpread(value) = event;
    let now = Instant::now();
    let extrema = value.current_for(&sampler, now).unwrap();
    assert!(value.elapsed() >= Duration::from_secs(30));
    assert_eq!((extrema.minimum_c, extrema.maximum_c), (32, 33));
    assert!(value.flow_healthy() && !stop.terminal());
    assert_eq!(fixture.text("gpio907/value"), "1");
    cancel.send(true).unwrap();
    let report = task.await.unwrap().unwrap();
    assert_eq!(report.end, StockHydroPrepowerEnd::Cancelled);
    assert!(
        report.stock_spread_reported
            && report.policy_evaluations >= 7
            && report.successful_acquisitions >= 4
    );
    assert!(report.off.as_ref().unwrap().is_terminal() && report.drain.is_ok());
    assert!(value.current_for(&sampler, Instant::now()).is_err());
    assert!(sampler.observe(Instant::now()).is_err());
    assert_eq!(fixture.text("gpio907/value"), "1");
    assert!(port.state.lock().unwrap().commands.len() >= 800);
    eprintln!("PREPOWER_STABLE_30 elapsed_ms={} acquisitions={} evaluations={} original_age_ms={} ordinary_fd_high=true",
        value.elapsed().as_millis(), report.successful_acquisitions, report.policy_evaluations,
        now.duration_since(extrema.acquired_at).as_millis());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_read_retains_real_old_age_then_new_pass_revokes_copied_observation() {
    let (_fixture, sampler, port, _) = setup(true);
    let feed = sampler.feed().clone();
    feed.refresh(until()).await.unwrap();
    let first = feed
        .observe(Instant::now(), Duration::from_secs(10))
        .unwrap();
    let entered = port.block_next();
    let _release = ReleaseOnDrop(port.clone());
    let retained = feed.clone();
    let task = tokio::spawn(async move { retained.refresh(until()).await });
    entered.recv_timeout(Duration::from_secs(2)).unwrap();
    let pending = feed
        .observe(Instant::now(), Duration::from_secs(10))
        .unwrap();
    assert_eq!(pending.extrema().acquired_at, first.extrema().acquired_at);
    assert!(first
        .current_for(&feed, Instant::now(), Duration::from_secs(10))
        .is_ok());
    assert!(!task.is_finished());
    port.unblock();
    task.await.unwrap().unwrap();
    assert!(first
        .current_for(&feed, Instant::now(), Duration::from_secs(10))
        .is_err());
    let second = feed
        .observe(Instant::now(), Duration::from_secs(10))
        .unwrap();
    assert!(second.extrema().acquired_at > first.extrema().acquired_at);
    assert_eq!(
        (second.extrema().minimum_c, second.extrema().maximum_c),
        (32, 33)
    );
    feed.refresh(until()).await.unwrap();
    let changed = feed
        .observe(Instant::now(), Duration::from_secs(10))
        .unwrap();
    assert_eq!(
        (changed.extrema().minimum_c, changed.extrema().maximum_c),
        (33, 34)
    );
    assert!(changed.extrema().acquired_at > second.extrema().acquired_at);
}

#[tokio::test]
async fn failed_new_refresh_revokes_a_previously_copied_actual_pass() {
    let (_fixture, sampler, port, _) = setup(false);
    let feed = sampler.feed();
    feed.refresh(until()).await.unwrap();
    let first = feed
        .observe(Instant::now(), Duration::from_secs(10))
        .unwrap();
    port.state.lock().unwrap().fail_ready = true;
    assert!(feed.refresh(until()).await.is_err());
    assert!(first
        .current_for(feed, Instant::now(), Duration::from_secs(10))
        .is_err());
    assert!(feed
        .observe(Instant::now(), Duration::from_secs(10))
        .is_err());
    assert!(feed.owner().terminal());
    assert!(!feed.owner().quarantined.load(Ordering::SeqCst));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_inflight_refresh_revokes_before_same_owner_worker_drain() {
    let (_fixture, sampler, port, _) = setup(false);
    let feed = sampler.feed().clone();
    feed.refresh(until()).await.unwrap();
    let first = feed
        .observe(Instant::now(), Duration::from_secs(10))
        .unwrap();
    let entered = port.block_next();
    let _release = ReleaseOnDrop(port.clone());
    let retained = feed.clone();
    let task = tokio::spawn(async move { retained.refresh(until()).await });
    entered.recv_timeout(Duration::from_secs(2)).unwrap();
    task.abort();
    assert!(task.await.is_err());
    assert!(first
        .current_for(&feed, Instant::now(), Duration::from_secs(10))
        .is_err());
    let retained = feed.clone();
    let drain = tokio::spawn(async move { retained.drain(until()).await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!drain.is_finished());
    port.unblock();
    drain.await.unwrap().unwrap();
    assert!(feed
        .observe(Instant::now(), Duration::from_secs(10))
        .is_err());
    assert_eq!(port.state.lock().unwrap().commands.len(), 225);
    assert!(!feed.owner().quarantined.load(Ordering::SeqCst));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_revoke_blocks_late_publish_after_a_complete_actual_read() {
    let (_fixture, sampler, port, _) = setup(false);
    let feed = sampler.feed().clone();
    feed.refresh(until()).await.unwrap();
    let first = feed
        .observe(Instant::now(), Duration::from_secs(10))
        .unwrap();
    let entered = port.block_next();
    let _release = ReleaseOnDrop(port.clone());
    let retained = feed.clone();
    let task = tokio::spawn(async move { retained.refresh(until()).await });
    entered.recv_timeout(Duration::from_secs(2)).unwrap();
    feed.revoke();
    assert!(first
        .current_for(&feed, Instant::now(), Duration::from_secs(10))
        .is_err());
    port.unblock();
    assert!(task.await.unwrap().is_err());
    assert!(feed
        .observe(Instant::now(), Duration::from_secs(10))
        .is_err());
    assert!(!feed.owner().terminal());
    feed.refresh(until()).await.unwrap();
    assert!(feed
        .observe(Instant::now(), Duration::from_secs(10))
        .is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_query_cannot_delay_original_age_expiry_or_independent_gpio_stop() {
    let (fixture, sampler, port, stop) = setup(false);
    sampler.feed().refresh(until()).await.unwrap();
    let first = sampler
        .feed()
        .observe(Instant::now(), Duration::from_secs(10))
        .unwrap();
    let entered = port.block_next();
    let _release = ReleaseOnDrop(port.clone());
    let previous_value_mtime = std::fs::metadata(fixture.0.join("gpio907/value"))
        .unwrap()
        .modified()
        .unwrap();
    let (_cancel, receiver) = watch::channel(false);
    let (events, _receive) = async_mpsc::channel(1);
    let retained = sampler.clone();
    let task = tokio::spawn(async move {
        retained
            .run(receiver, events, Instant::now() + Duration::from_secs(25))
            .await
    });
    entered.recv_timeout(Duration::from_secs(2)).unwrap();
    tokio::time::timeout(Duration::from_secs(18), async {
        while !stop.terminal()
            || std::fs::metadata(fixture.0.join("gpio907/value"))
                .unwrap()
                .modified()
                .unwrap()
                == previous_value_mtime
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(fixture.text("gpio907/value"), "1");
    assert!(first
        .current_for(sampler.feed(), Instant::now(), Duration::from_secs(10))
        .is_err());
    assert!(
        !task.is_finished(),
        "same-owner drain must still await the controlled IIC worker"
    );
    port.unblock();
    let report = task.await.unwrap().unwrap();
    assert!(matches!(
        report.end,
        StockHydroPrepowerEnd::WaterUnavailable(_)
    ));
    assert!(report.off.is_ok() && report.drain.is_err());
    assert!(sampler.feed().owner().quarantined.load(Ordering::SeqCst));
    assert!(!report.stock_spread_reported && report.policy_evaluations >= 3);
}

#[tokio::test]
async fn copied_pass_keeps_its_original_age_and_foreign_feed_is_never_equivalent() {
    let (_fixture, sampler, _, _) = setup(false);
    let feed = sampler.feed();
    feed.refresh(until()).await.unwrap();
    let value = feed
        .observe(Instant::now(), Duration::from_secs(10))
        .unwrap();
    // Controlled consumer time, not a manufactured producer timestamp.
    let expired = value.extrema().acquired_at + Duration::from_secs(11);
    assert!(value
        .current_for(feed, expired, Duration::from_secs(10))
        .is_err());
    let other = PicFeed::new(feed.owner().clone());
    assert!(value
        .current_for(&other, Instant::now(), Duration::from_secs(10))
        .is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_run_cuts_before_slow_iic_and_joins_its_same_worker() {
    let (fixture, sampler, port, stop) = setup(false);
    sampler.feed().refresh(until()).await.unwrap();
    let entered = port.block_next();
    let _release = ReleaseOnDrop(port.clone());
    let before_mtime = std::fs::metadata(fixture.0.join("gpio907/value"))
        .unwrap()
        .modified()
        .unwrap();
    let (cancel, receiver) = watch::channel(false);
    let (events, _receive) = async_mpsc::channel(1);
    let retained = sampler.clone();
    let task = tokio::spawn(async move {
        retained
            .run(receiver, events, Instant::now() + Duration::from_secs(40))
            .await
    });
    entered.recv_timeout(Duration::from_secs(2)).unwrap();
    let value = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if let Ok(value) = sampler.observe(Instant::now()) {
                break value;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    cancel.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while !stop.terminal()
            || std::fs::metadata(fixture.0.join("gpio907/value"))
                .unwrap()
                .modified()
                .unwrap()
                == before_mtime
        {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    assert!(value.current_for(&sampler, Instant::now()).is_err());
    assert!(!task.is_finished());
    assert_eq!(fixture.text("gpio907/value"), "1");
    port.unblock();
    let report = task.await.unwrap().unwrap();
    assert_eq!(report.end, StockHydroPrepowerEnd::Cancelled);
    assert!(report.off.is_ok() && report.drain.is_ok());
    assert_eq!(port.state.lock().unwrap().commands.len(), 225);
    assert!(!sampler.feed().owner().quarantined.load(Ordering::SeqCst));
}

#[test]
fn sampler_constructor_needs_the_actual_same_joined_owner_not_matching_boot_text() {
    let (_fixture, sampler, port, stop) = setup(false);
    let foreign_port = Port::new(false);
    let mut foreign = StockHydroPicOwner::observe(foreign_port, Arc::new(Pauses)).unwrap();
    Arc::get_mut(&mut foreign).unwrap().boot = Some(boot());
    let foreign_feed = PicFeed::new(foreign);
    let joined = stop
        .bind_management(sampler.feed().owner().clone())
        .unwrap();
    assert!(StockHydroPrepowerSampler::new(
        joined,
        foreign_feed,
        WaterPermitBounds::conservative_default()
    )
    .is_err());
    assert!(!stop.terminal() && !sampler.feed().owner().terminal());
    assert!(port.state.lock().unwrap().commands.is_empty());
}

#[path = "stock_s19_hydro_source_binding_tests.rs"]
mod source_binding;

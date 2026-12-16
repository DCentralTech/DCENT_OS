//! Bounded STOP-first, read-only S19 Hydro sampling and descriptive soak.
//!
//! This owns no ON operation, full-policy token or mining permission. The
//! caller retains the actual task/future and the same feed for later phases.
use super::*;
use dcentrald_common::hydro_cooling_feedback::{
    s19_hydro_fused_water_healthy, WaterPermitBounds, S19_HYDRO_FLOW_FUSE_S,
};
use std::sync::atomic::AtomicU64;
use tokio::sync::{mpsc, watch};

const PASS_BOUND: Duration = Duration::from_secs(5);
const PASS_INTERVAL: Duration = Duration::from_secs(2);
const POLICY_INTERVAL: Duration = Duration::from_secs(5);
const NATIVE_MINIMUM_WAIT: Duration = Duration::from_secs(30);
const NATIVE_MAXIMUM_WAIT: Duration = Duration::from_secs(180);
const CLEANUP_BOUND: Duration = Duration::from_secs(10);

/// A real water evaluation with a live read-only revision. Historical values
/// remain inspectable; currentness must be checked against the same sampler.
#[derive(Clone, Debug)]
pub struct StockHydroPrepowerObservation {
    water: PicObservation,
    revision: Arc<AtomicU64>,
    generation: u64,
    evaluated_at: Instant,
    elapsed: Duration,
    flow_healthy: bool,
    flow_fuse_expires_at: Option<Instant>,
}
impl StockHydroPrepowerObservation {
    pub fn extrema(&self) -> PicExtrema {
        self.water.extrema()
    }
    pub fn evaluated_at(&self) -> Instant {
        self.evaluated_at
    }
    pub fn elapsed(&self) -> Duration {
        self.elapsed
    }
    pub fn flow_healthy(&self) -> bool {
        self.flow_healthy
    }
    pub fn current_for(
        &self,
        sampler: &StockHydroPrepowerSampler,
        now: Instant,
    ) -> Result<PicExtrema, String> {
        if !Arc::ptr_eq(&self.revision, &sampler.revision)
            || self.generation == u64::MAX
            || self.revision.load(Ordering::Acquire) != self.generation
            || now < self.evaluated_at
            || self.flow_fuse_expires_at.is_some_and(|end| now >= end)
            || sampler.stop.terminal()
        {
            return Err("S19 Hydro read-only prepower evaluation was revoked or expired".into());
        }
        self.water.current_for(&sampler.feed, now, sampler.max_age)
    }
}

#[derive(Clone, Debug)]
pub enum StockHydroPrepowerEvent {
    /// At least 30 real monotonic seconds and current global PIC spread<=5C.
    /// This is descriptive evidence, never permission to energize or hash.
    WithinStockSpread(StockHydroPrepowerObservation),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StockHydroPrepowerEnd {
    Cancelled,
    CallerDeadline,
    StockWaitDeadline,
    TerminalOwner,
    AcquisitionFailed(String),
    WaterUnavailable(String),
    WaterOutOfBounds,
    FlowFuseExpired,
    ObserverLost,
    PublicationExhausted,
}

#[derive(Debug)]
pub struct StockHydroPrepowerReport {
    pub end: StockHydroPrepowerEnd,
    pub started_at: Instant,
    pub finished_at: Instant,
    pub policy_evaluations: u64,
    pub successful_acquisitions: u64,
    pub stock_spread_reported: bool,
    pub off: Result<StockHydroGpioOffReceipt, String>,
    pub drain: Result<(), String>,
}

/// Constructible from the actual boot/target-bound STOP+management join and
/// ONE existing shared PicFeed. No factory page, ASIC census or model string.
pub struct StockHydroPrepowerSampler {
    stop: JoinedStockHydroStopOwner,
    feed: Arc<PicFeed>,
    bounds: WaterPermitBounds,
    max_age: Duration,
    revision: Arc<AtomicU64>,
    latest: Mutex<Option<StockHydroPrepowerObservation>>,
    running: AtomicBool,
}
struct RunGuard<'a> {
    sampler: &'a StockHydroPrepowerSampler,
    cleaned: bool,
}
impl Drop for RunGuard<'_> {
    fn drop(&mut self) {
        if !self.cleaned {
            self.sampler.revoke();
            if let Err(error) = self.sampler.stop.terminal_stop() {
                tracing::error!(%error, "S19 Hydro dropped prepower run could not confirm GPIO OFF");
            }
        }
        self.sampler.running.store(false, Ordering::Release);
    }
}
struct RunState {
    started_at: Instant,
    first_pass_deadline: Instant,
    unhealthy_since: Option<Instant>,
    policy_evaluations: u64,
    acquisitions: u64,
    spread_reported: bool,
}
fn checked_flow_fuse(
    unhealthy_since: &mut Option<Instant>,
    now: Instant,
    healthy: bool,
) -> Result<Option<Instant>, StockHydroPrepowerEnd> {
    if healthy {
        *unhealthy_since = None;
        return Ok(None);
    }
    let since = *unhealthy_since.get_or_insert(now);
    if now < since {
        return Err(StockHydroPrepowerEnd::PublicationExhausted);
    }
    let end = since
        .checked_add(Duration::from_secs(S19_HYDRO_FLOW_FUSE_S))
        .ok_or(StockHydroPrepowerEnd::PublicationExhausted)?;
    if now >= end {
        Err(StockHydroPrepowerEnd::FlowFuseExpired)
    } else {
        Ok(Some(end))
    }
}

impl StockHydroPrepowerSampler {
    pub fn new(
        stop: JoinedStockHydroStopOwner,
        feed: Arc<PicFeed>,
        bounds: WaterPermitBounds,
    ) -> Result<Self, String> {
        if stop.terminal() || !Arc::ptr_eq(stop.management(), feed.owner()) {
            return Err("S19 Hydro prepower sampler needs its active exact STOP/feed owner".into());
        }
        let bounds = bounds.tightened();
        if bounds.min_water_c > bounds.max_water_c {
            return Err("S19 Hydro prepower water window is empty".into());
        }
        Ok(Self {
            stop,
            feed,
            bounds,
            max_age: Duration::from_secs(bounds.freshness.max_age_ticks),
            revision: Arc::new(AtomicU64::new(0)),
            latest: Mutex::new(None),
            running: AtomicBool::new(false),
        })
    }
    pub fn feed(&self) -> &Arc<PicFeed> {
        &self.feed
    }
    fn advance(&self) -> u64 {
        self.revision
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                Some(value.saturating_add(1))
            })
            .unwrap()
            .saturating_add(1)
    }
    fn revoke(&self) {
        self.latest.lock().unwrap_or_else(|p| p.into_inner()).take();
        self.advance();
        self.feed.revoke();
    }
    pub fn observe(&self, now: Instant) -> Result<StockHydroPrepowerObservation, String> {
        let value = self
            .latest
            .lock()
            .map_err(|_| "S19 Hydro prepower mailbox poisoned")?
            .clone()
            .ok_or("S19 Hydro has no current prepower water evaluation")?;
        value.current_for(self, now)?;
        Ok(value)
    }
    async fn next_refresh(&self, not_before: Instant, stop_at: Instant) -> Result<(), String> {
        tokio::time::sleep_until(tokio::time::Instant::from_std(not_before)).await;
        let deadline = Instant::now()
            .checked_add(PASS_BOUND)
            .ok_or("S19 Hydro pass deadline overflow")?
            .min(stop_at);
        self.feed.refresh(deadline).await
    }
    fn evaluate(
        &self,
        state: &mut RunState,
        events: &mpsc::Sender<StockHydroPrepowerEvent>,
        now: Instant,
    ) -> Result<(), StockHydroPrepowerEnd> {
        state.policy_evaluations = state.policy_evaluations.saturating_add(1);
        self.latest.lock().unwrap_or_else(|p| p.into_inner()).take();
        let generation = self.advance();
        if generation == u64::MAX {
            return Err(StockHydroPrepowerEnd::PublicationExhausted);
        }
        if self.stop.terminal() {
            return Err(StockHydroPrepowerEnd::TerminalOwner);
        }
        let water = match self.feed.observe(now, self.max_age) {
            Ok(value) => value,
            Err(_) if state.acquisitions == 0 && now < state.first_pass_deadline => {
                // Bounded initial sensing while GPIO remains OFF is not a
                // passing water evaluation and never manufactures a sample.
                return Ok(());
            }
            Err(error) => return Err(StockHydroPrepowerEnd::WaterUnavailable(error)),
        };
        let extrema = water
            .current_for(&self.feed, now, self.max_age)
            .map_err(StockHydroPrepowerEnd::WaterUnavailable)?;
        let minimum = extrema.minimum_c;
        let maximum = extrema.maximum_c;
        if minimum < self.bounds.min_water_c
            || maximum > self.bounds.max_water_c
            || minimum.abs_diff(maximum) > self.bounds.max_inlet_outlet_delta_c as u16
        {
            return Err(StockHydroPrepowerEnd::WaterOutOfBounds);
        }
        let healthy = s19_hydro_fused_water_healthy(minimum, maximum);
        let fuse = checked_flow_fuse(&mut state.unhealthy_since, now, healthy)?;
        let value = StockHydroPrepowerObservation {
            water,
            revision: self.revision.clone(),
            generation,
            evaluated_at: now,
            elapsed: now.duration_since(state.started_at),
            flow_healthy: healthy,
            flow_fuse_expires_at: fuse,
        };
        value
            .current_for(self, now)
            .map_err(StockHydroPrepowerEnd::WaterUnavailable)?;
        *self
            .latest
            .lock()
            .map_err(|_| StockHydroPrepowerEnd::PublicationExhausted)? = Some(value.clone());
        if !state.spread_reported
            && value.elapsed >= NATIVE_MINIMUM_WAIT
            && minimum.abs_diff(maximum) <= 5
        {
            events
                .try_send(StockHydroPrepowerEvent::WithinStockSpread(value))
                .map_err(|_| StockHydroPrepowerEnd::ObserverLost)?;
            state.spread_reported = true;
        }
        Ok(())
    }
    /// Keep acquisition AND water-policy evaluation alive after reporting the
    /// 30s spread result. Caller cancellation/deadline or stock180s bound ends
    /// this read-only phase with actual STOP and same-owner drain results.
    /// The future owns no detached sampler task; its caller must retain/await it.
    pub async fn run(
        &self,
        mut cancelled: watch::Receiver<bool>,
        events: mpsc::Sender<StockHydroPrepowerEvent>,
        caller_deadline: Instant,
    ) -> Result<StockHydroPrepowerReport, String> {
        if self
            .running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err("S19 Hydro prepower sampler is already running".into());
        }
        let mut guard = RunGuard {
            sampler: self,
            cleaned: false,
        };
        let start = Instant::now();
        let stock_deadline = start
            .checked_add(NATIVE_MAXIMUM_WAIT)
            .ok_or("S19 Hydro soak deadline overflow")?;
        let stop_at = caller_deadline.min(stock_deadline);
        let mut state = RunState {
            started_at: start,
            first_pass_deadline: start + PASS_BOUND,
            unhealthy_since: None,
            policy_evaluations: 0,
            acquisitions: 0,
            spread_reported: false,
        };
        let mut policy = tokio::time::interval(POLICY_INTERVAL);
        policy.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut refresh = Box::pin(self.next_refresh(start, stop_at));
        let end = loop {
            if *cancelled.borrow() {
                break StockHydroPrepowerEnd::Cancelled;
            }
            tokio::select! {
                biased;
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(stop_at)) => {
                    break if caller_deadline < stock_deadline { StockHydroPrepowerEnd::CallerDeadline }
                        else { StockHydroPrepowerEnd::StockWaitDeadline };
                }
                changed = cancelled.changed() => {
                    if changed.is_err() || *cancelled.borrow() { break StockHydroPrepowerEnd::Cancelled; }
                }
                result = &mut refresh => {
                    if let Err(error) = result { break StockHydroPrepowerEnd::AcquisitionFailed(error); }
                    state.acquisitions = state.acquisitions.saturating_add(1);
                    if let Err(end) = self.evaluate(&mut state, &events, Instant::now()) { break end; }
                    refresh = Box::pin(self.next_refresh(Instant::now() + PASS_INTERVAL, stop_at));
                }
                _ = policy.tick() => {
                    if let Err(end) = self.evaluate(&mut state, &events, Instant::now()) { break end; }
                }
            }
        };
        drop(refresh);
        self.revoke();
        let off = self.stop.terminal_stop();
        let drain = self.feed.drain(Instant::now() + CLEANUP_BOUND).await;
        guard.cleaned = true;
        Ok(StockHydroPrepowerReport {
            end,
            started_at: start,
            finished_at: Instant::now(),
            policy_evaluations: state.policy_evaluations,
            successful_acquisitions: state.acquisitions,
            stock_spread_reported: state.spread_reported,
            off,
            drain,
        })
    }
}
impl Drop for StockHydroPrepowerSampler {
    fn drop(&mut self) {
        self.revoke();
        if let Err(error) = self.stop.terminal_stop() {
            tracing::error!(%error, "S19 Hydro dropped prepower sampler could not confirm GPIO OFF");
        }
    }
}

#[cfg(test)]
mod fuse_tests {
    use super::*;

    #[test]
    fn flow_fuse_expires_at100_independently_of_native30_and180_waits() {
        // Controlled policy history only. No sensor sample, acquisition
        // Instant or100-second physical I/O run is manufactured here.
        let start = Instant::now();
        let mut since = None;
        assert_eq!(
            checked_flow_fuse(&mut since, start, false).unwrap(),
            Some(start + Duration::from_secs(100))
        );
        assert_eq!(
            checked_flow_fuse(&mut since, start + Duration::from_secs(30), false).unwrap(),
            Some(start + Duration::from_secs(100))
        );
        assert!(checked_flow_fuse(&mut since, start + Duration::from_secs(99), false).is_ok());
        assert_eq!(
            checked_flow_fuse(&mut since, start + Duration::from_secs(100), false),
            Err(StockHydroPrepowerEnd::FlowFuseExpired)
        );
        assert_ne!(
            NATIVE_MINIMUM_WAIT,
            Duration::from_secs(S19_HYDRO_FLOW_FUSE_S)
        );
        assert_ne!(
            NATIVE_MAXIMUM_WAIT,
            Duration::from_secs(S19_HYDRO_FLOW_FUSE_S)
        );
    }

    #[test]
    fn real_healthy_evaluation_resets_fuse_and_backwards_policy_history_closes() {
        let start = Instant::now();
        let mut since = None;
        checked_flow_fuse(&mut since, start, false).unwrap();
        assert_eq!(
            checked_flow_fuse(&mut since, start + Duration::from_secs(99), true).unwrap(),
            None
        );
        assert!(since.is_none());
        let next = start + Duration::from_secs(101);
        assert_eq!(
            checked_flow_fuse(&mut since, next, false).unwrap(),
            Some(next + Duration::from_secs(100))
        );
        assert_eq!(
            checked_flow_fuse(&mut since, start, false),
            Err(StockHydroPrepowerEnd::PublicationExhausted)
        );
    }
}

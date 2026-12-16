//! One native owner for synchronous FanAccess operations. A deadline revokes
//! evidence; it never cancels a kernel read or releases an outstanding handle.
use super::{FanTachSnapshot, Am2ThermalObservation};
use anyhow::{Context, Result};
use dcentrald_hal::platform::{FanAccess, FanCommandReceipt};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

pub(super) const FAN_IO_DEADLINE: Duration = Duration::from_secs(2);
pub(super) const FAN_IO_POLL: Duration = Duration::from_millis(50);
pub(super) const FAN_IO_NAME: &str = "serial-fan-io";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Operation { Sample, Command(u8), CommandAndSample(u8), QuietAfterCheckedCut(u8) }
impl Operation {
    fn quiet(self) -> bool { matches!(self, Self::QuietAfterCheckedCut(_)) }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Ticket {
    pub sequence: u64,
    pub issued_at: Instant,
    pub deadline: Instant,
    pub operation: Operation,
}
pub(super) struct Completion {
    pub ticket: Ticket,
    pub started_at: Instant,
    pub completed_at: Instant,
    pub command: Option<FanCommandReceipt>,
    pub sample: Option<FanTachSnapshot>,
}
struct Reply {
    ticket: Ticket,
    started_at: Instant,
    completed_at: Instant,
    result: Result<(Option<FanCommandReceipt>, Option<FanTachSnapshot>)>,
}
struct State {
    next_sequence: u64,
    pending: Option<Ticket>,
    queued: Option<Ticket>,
    reply: Option<Reply>,
    ordinary_closed: bool,
    expired: bool,
    final_stop: bool,
    exited: bool,
    outstanding_on_drop: bool,
    native_id: Option<std::thread::ThreadId>,
}
struct Shared { state: Mutex<State>, wake: Condvar, cancellation: CancellationToken }
#[derive(Clone)]
pub(super) struct FanIoClient { shared: Arc<Shared>, fan: Arc<dyn FanAccess> }

/// Private, one-shot pre-watchdog custody reservation. The native handle is
/// spawned only after this owner exists, and is transferred exactly once into
/// the later watchdog-issued fixed FanIo slot. Generic roster rules are intact.
pub(super) struct PreWatchdogFanIo {
    client: FanIoClient,
    handle: Option<JoinHandle<()>>,
    transferred: bool,
}
impl PreWatchdogFanIo {
    pub fn start(fan: Arc<dyn FanAccess>, cancellation: CancellationToken) -> Result<Self> {
        let shared = Arc::new(Shared { state: Mutex::new(State {
            next_sequence: 0, pending: None, queued: None, reply: None,
            ordinary_closed: false, expired: false, final_stop: false,
            exited: false, outstanding_on_drop: false, native_id: None,
        }), wake: Condvar::new(), cancellation });
        // Reserve the exact owner/token before attempting native thread creation.
        let mut owner = Self { client: FanIoClient { shared, fan }, handle: None, transferred: false };
        let client = owner.client.clone();
        owner.handle = Some(std::thread::Builder::new().name(FAN_IO_NAME.into())
            .spawn(move || worker(client)).context("spawn reserved serial fan-I/O owner")?);
        Ok(owner)
    }
    pub fn client(&self) -> FanIoClient { self.client.clone() }
    pub fn matches(&self, fan: &Arc<dyn FanAccess>) -> bool { Arc::ptr_eq(&self.client.fan, fan) }
    pub fn transfer(&mut self) -> Result<JoinHandle<()>> {
        anyhow::ensure!(!self.transferred, "fan-I/O native handle was already transferred");
        let handle = self.handle.take().context("reserved fan-I/O handle is absent")?;
        self.transferred = true;
        Ok(handle)
    }
    pub fn final_stop(&self) { self.client.final_stop(); }
}
impl Drop for PreWatchdogFanIo {
    fn drop(&mut self) {
        self.final_stop();
        if let Some(handle) = self.handle.take() {
            if handle.is_finished() {
                if handle.join().is_err() { tracing::warn!("pre-watchdog fan-I/O owner panicked"); }
            } else {
                // Drop has no async join authority. Retain explicit negative
                // state and report the detached unfinished native operation; no clean
                // roster/disarm receipt can be minted from this early return.
                self.client.shared.state.lock().unwrap_or_else(|p| p.into_inner()).outstanding_on_drop = true;
                tracing::error!("pre-watchdog fan-I/O handle detached unfinished after final stop; completion/cancellation unproved");
                drop(handle);
            }
        }
    }
}
impl FanIoClient {
    pub fn submit(&self, operation: Operation, timeout: Duration) -> Result<Ticket> {
        let deadline = Instant::now().checked_add(timeout).context("fan-I/O deadline overflow")?;
        self.submit_until(operation, deadline)
    }
    /// A follow-on PWM request retains the tach/thermal frame's absolute
    /// evidence deadline instead of refreshing an old sample's age window.
    pub fn submit_until(&self, operation: Operation, deadline: Instant) -> Result<Ticket> {
        let mut state = self.shared.state.lock().unwrap_or_else(|p| p.into_inner());
        if self.shared.cancellation.is_cancelled() { state.ordinary_closed = true; }
        anyhow::ensure!(!state.final_stop && !state.exited && !state.expired,
            "fan-I/O owner is stopped, expired, or exited");
        anyhow::ensure!(state.pending.is_none(), "fan-I/O request is still queued, running, or unconsumed");
        anyhow::ensure!(!state.ordinary_closed || operation.quiet(), "ordinary fan-I/O admission is closed");
        if let Operation::QuietAfterCheckedCut(pwm) = operation {
            anyhow::ensure!(pwm <= dcentrald_hal::fan::PWM_SAFETY_MAX, "quiet fan command exceeds home cap");
        }
        let sequence = state.next_sequence.checked_add(1).context("fan-I/O sequence exhausted")?;
        let issued_at = Instant::now();
        if issued_at >= deadline {
            state.expired = true; state.ordinary_closed = true;
            anyhow::bail!("fan-I/O evidence deadline already elapsed");
        }
        let ticket = Ticket { sequence, issued_at, deadline, operation };
        state.next_sequence = sequence;
        state.pending = Some(ticket);
        state.queued = Some(ticket);
        self.shared.wake.notify_one();
        Ok(ticket)
    }
    /// Pending remains occupied on deadline/error. A late completion can never
    /// acquire a new timestamp, free the slot, or restore cooling authority.
    pub fn poll(&self, expected: Ticket, now: Instant) -> Result<Option<Completion>> {
        let mut state = self.shared.state.lock().unwrap_or_else(|p| p.into_inner());
        let now = now.max(Instant::now()); // caller time cannot hide lock/scheduling delay
        let pending = match state.pending {
            Some(pending) => pending,
            None => {
                state.expired = true; state.ordinary_closed = true;
                anyhow::bail!("fan-I/O completion has no pending request; owner revoked");
            }
        };
        if pending != expected {
            state.expired = true; state.ordinary_closed = true;
            anyhow::bail!("fan-I/O pending identity mismatch; owner revoked");
        }
        if self.shared.cancellation.is_cancelled() { state.ordinary_closed = true; }
        if now >= pending.deadline || state.expired {
            state.expired = true; state.ordinary_closed = true;
            anyhow::bail!("fan-I/O completion revoked or deadline expired; native completion unqualified");
        }
        if state.final_stop || (state.ordinary_closed && !pending.operation.quiet()) {
            anyhow::bail!("fan-I/O ordinary completion revoked by shutdown");
        }
        if let Some(reply) = state.reply.take() {
            if reply.ticket != pending || reply.started_at < pending.issued_at
                || reply.completed_at < reply.started_at || reply.completed_at >= pending.deadline {
                state.expired = true; state.ordinary_closed = true;
                anyhow::bail!("fan-I/O completion sequence or original timing is invalid; owner revoked");
            }
            let (command, sample) = match reply.result {
                Ok(result) => result,
                Err(error) => { state.expired = true; state.ordinary_closed = true; return Err(error); }
            };
            if Instant::now() >= pending.deadline {
                state.expired = true; state.ordinary_closed = true;
                anyhow::bail!("fan-I/O completion expired before consumption");
            }
            state.pending = None;
            Ok(Some(Completion { ticket: reply.ticket, started_at: reply.started_at,
                completed_at: reply.completed_at, command, sample }))
        } else {
            anyhow::ensure!(!state.exited, "fan-I/O worker exited without a completion");
            Ok(None)
        }
    }
    /// Called again at the consumed liveness publication site. A completion
    /// accepted earlier cannot renew evidence after a scheduling/policy delay.
    pub fn require_fresh_completion(&self, completion: &Completion) -> Result<()> {
        self.require_fresh_ticket(completion.ticket)
    }
    pub fn require_fresh_ticket(&self, ticket: Ticket) -> Result<()> {
        let mut state = self.shared.state.lock().unwrap_or_else(|p| p.into_inner());
        if self.shared.cancellation.is_cancelled() { state.ordinary_closed = true; }
        if Instant::now() >= ticket.deadline || state.next_sequence != ticket.sequence || state.pending.is_some() {
            state.expired = true; state.ordinary_closed = true;
        }
        anyhow::ensure!(state.next_sequence == ticket.sequence && state.pending.is_none()
            && !state.expired && !state.final_stop && !state.exited
            && (!state.ordinary_closed || ticket.operation.quiet()),
            "fan-I/O completion is no longer fresh at liveness publication");
        Ok(())
    }
    pub fn idle(&self) -> bool {
        let state = self.shared.state.lock().unwrap_or_else(|p| p.into_inner());
        state.pending.is_none() && !state.expired && !state.final_stop && !state.exited
    }
    // This is the sole producer of the post-cut exception. A cut attempt or
    // intention cannot supply the private checked receipt type.
    pub fn try_quiet_after_checked_cut(
        &self, _cut: &super::NoPicEmergencyCutReceipt, pwm: u8, deadline: Instant,
    ) -> Result<Option<Ticket>> {
        if Instant::now() >= deadline || !self.idle() { return Ok(None); }
        self.submit_until(Operation::QuietAfterCheckedCut(pwm), deadline).map(Some)
    }
    pub fn close_ordinary(&self) {
        self.shared.state.lock().unwrap_or_else(|p| p.into_inner()).ordinary_closed = true;
    }
    pub fn final_stop(&self) {
        let mut state = self.shared.state.lock().unwrap_or_else(|p| p.into_inner());
        state.ordinary_closed = true; state.final_stop = true;
        self.shared.wake.notify_one();
    }
    /// Used only before runtime actor admission. Runtime uses outer-loop polls.
    pub async fn request_startup(&self, operation: Operation, shutdown: &CancellationToken) -> Result<Completion> {
        let ticket = self.submit(operation, FAN_IO_DEADLINE)?;
        loop {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => {
                    self.close_ordinary();
                    anyhow::bail!("shutdown requested while startup fan-I/O remains owned");
                }
                _ = tokio::time::sleep(FAN_IO_POLL) => {
                    if let Some(reply) = self.poll(ticket, Instant::now())? { return Ok(reply); }
                }
            }
        }
    }
}
fn worker(client: FanIoClient) {
    // A panic still publishes exit; a blocked syscall retains this guard and
    // cannot falsely publish exit or satisfy the roster join.
    struct Exit(Arc<Shared>);
    impl Drop for Exit { fn drop(&mut self) {
        self.0.state.lock().unwrap_or_else(|p| p.into_inner()).exited = true;
    }}
    let _exit = Exit(client.shared.clone());
    client.shared.state.lock().unwrap_or_else(|p| p.into_inner()).native_id = Some(std::thread::current().id());
    loop {
        let ticket = {
            let mut state = client.shared.state.lock().unwrap_or_else(|p| p.into_inner());
            loop {
                if state.final_stop { return; }
                if let Some(ticket) = state.queued.take() { break ticket; }
                state = client.shared.wake.wait(state).unwrap_or_else(|p| p.into_inner());
            }
        };
        let started_at = Instant::now();
        let allowed = {
            let mut state = client.shared.state.lock().unwrap_or_else(|p| p.into_inner());
            if client.shared.cancellation.is_cancelled() { state.ordinary_closed = true; }
            !state.final_stop && !state.expired && started_at < ticket.deadline
                && (!state.ordinary_closed || ticket.operation.quiet())
        };
        let result = if !allowed { Err(anyhow::anyhow!("queued fan-I/O request revoked before start")) }
        else { perform(&client, ticket) };
        let completed_at = Instant::now();
        if ticket.operation.quiet() {
            match &result {
                Ok((Some(receipt), _)) => tracing::debug!(
                    sequence = ticket.sequence, requested_pwm = receipt.requested_pwm(),
                    observed_pwm = receipt.observed_pwm(), in_time = completed_at < ticket.deadline,
                    "Post-cut fan PWM readback completed"
                ),
                Err(error) => tracing::warn!(%error, sequence = ticket.sequence, "Post-cut fan PWM unconfirmed"),
                Ok((None, _)) => tracing::warn!(sequence = ticket.sequence, "Post-cut fan command has no readback"),
            }
        }
        let mut state = client.shared.state.lock().unwrap_or_else(|p| p.into_inner());
        // Exactly one result slot belongs to the still-pending request.
        state.reply = Some(Reply { ticket, started_at, completed_at, result });
    }
}
fn require_stage_active(client: &FanIoClient, ticket: Ticket) -> Result<()> {
    let mut state = client.shared.state.lock().unwrap_or_else(|p| p.into_inner());
    if client.shared.cancellation.is_cancelled() { state.ordinary_closed = true; }
    anyhow::ensure!(!state.final_stop && !state.expired && Instant::now() < ticket.deadline
        && (!state.ordinary_closed || ticket.operation.quiet()),
        "fan-I/O next stage revoked by shutdown or original deadline");
    Ok(())
}
fn perform(client: &FanIoClient, ticket: Ticket) -> Result<(Option<FanCommandReceipt>, Option<FanTachSnapshot>)> {
    let operation = ticket.operation;
    let fan = &*client.fan;
    require_stage_active(client, ticket)?;
    let command = match operation {
        Operation::Sample => None,
        Operation::Command(pwm) | Operation::CommandAndSample(pwm) | Operation::QuietAfterCheckedCut(pwm) =>
            Some(fan.set_speed_checked(pwm).context("owned serial fan command/readback failed")?),
    };
    let sample = if matches!(operation, Operation::Sample | Operation::CommandAndSample(_)) {
        require_stage_active(client, ticket)?;
        let readings = fan.get_per_fan_rpm();
        Some(FanTachSnapshot { readings, available: fan.tach_available(), expected_channels: fan.fan_count() as usize })
    } else { None };
    Ok((command, sample))
}

/// Owned across outer select iterations; no service/guard mutable borrow escapes.
pub(super) enum CoolingContinuation {
    NoPicSample { ticket: Ticket, temperatures: dcentrald_hal::platform::amlogic::AmlogicTemperatureSnapshot, acquired_at: Instant },
    NoPicCommand { ticket: Ticket, finish: NoPicCommandFinish },
    Am2Combined { ticket: Ticket, observation: Am2ThermalObservation },
}
impl CoolingContinuation {
    pub fn ticket(&self) -> Ticket { match self {
        Self::NoPicSample { ticket, .. } | Self::NoPicCommand { ticket, .. } | Self::Am2Combined { ticket, .. } => *ticket,
    }}
}
/// The exact awaitable used by the serial outer select. Its only await is
/// the existing absolute interval tick; it never awaits a synchronous fan call.
/// Cancelling this future to service another actor does not lose/reset the
/// timer deadline, pending request, result, or original issue timestamp.
pub(super) async fn poll_cooling_tick(
    timer: &mut tokio::time::Interval,
    frame: &Option<CoolingContinuation>,
    client: Option<&FanIoClient>,
) -> Result<Option<Completion>> {
    timer.tick().await;
    let ticket = frame.as_ref().context("cooling tick has no owned continuation")?.ticket();
    client.context("cooling tick lost its native fan-I/O owner")?.poll(ticket, Instant::now())
}

pub(super) enum NoPicCommandFinish {
    StaleTemperature { coverage: dcentrald_hal::platform::amlogic::AmlogicTemperatureCoverage },
    Healthy { airflow_healthy: bool },
}

/// The actual serial outer select and its simultaneous-ready regression share
/// this priority. An already-requested process stop wins before a healthy fan
/// completion can enqueue another command or publish cooling liveness.
macro_rules! serial_shutdown_first_select {
    (shutdown = $shutdown:expr; on_shutdown = $on_shutdown:block; $($branches:tt)*) => {
        tokio::select! {
            biased;
            _ = ($shutdown).cancelled() => $on_shutdown,
            $($branches)*
        }
    };
}
pub(super) use serial_shutdown_first_select;

#[cfg(test)]
#[path = "serial_fan_io_tests.rs"]
mod tests;

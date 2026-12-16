//! One-way operator curtailment for the admitted AM335x power owner.
//! Only the runtime endpoint can publish a checked cutoff. Re-enabling the
//! qualified GPIO requires a new cold owner and is outside this channel.
use std::time::{Duration, Instant};
use tokio::sync::watch;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BbSleepState {
    Active,
    Pending,
    ConfirmedOff,
    Terminal,
}

#[derive(Debug, Clone)]
pub struct BbSleepRequest(watch::Sender<BbSleepState>);

impl BbSleepRequest {
    pub fn request(&self) {
        self.0.send_if_modified(|state| {
            if *state != BbSleepState::Active {
                return false;
            }
            *state = BbSleepState::Pending;
            true
        });
    }

    pub fn state(&self) -> BbSleepState {
        *self.0.borrow()
    }

    pub async fn wait_for_cut(&self, timeout: Duration) -> Option<BbSleepState> {
        let mut rx = self.0.subscribe();
        let observed = tokio::time::timeout(
            timeout,
            rx.wait_for(|s| matches!(s, BbSleepState::ConfirmedOff | BbSleepState::Terminal)),
        )
        .await
        .ok()?
        .ok()?;
        Some(*observed)
    }
}

/// Independent safety workers may invalidate a report but cannot confirm OFF.
pub struct BbSleepTrip(BbSleepRequest);

impl BbSleepTrip {
    pub fn revoke(&self) {
        self.0 .0.send_replace(BbSleepState::Terminal);
    }
}

pub struct BbSleepOwner {
    request: BbSleepRequest,
    failures: u8,
    retry_at: Option<Instant>,
}

impl BbSleepOwner {
    pub fn new() -> (Self, BbSleepRequest) {
        let request = BbSleepRequest(watch::channel(BbSleepState::Active).0);
        (
            Self {
                request: request.clone(),
                failures: 0,
                retry_at: None,
            },
            request,
        )
    }

    pub fn state(&self) -> BbSleepState {
        self.request.state()
    }

    pub fn terminal_signal(&self) -> BbSleepTrip {
        BbSleepTrip(self.request.clone())
    }

    pub fn service_cooling<E>(&self, step: impl FnOnce() -> Result<(), E>) -> Result<bool, E> {
        match self.state() {
            BbSleepState::Pending | BbSleepState::Terminal => Ok(false),
            BbSleepState::Active | BbSleepState::ConfirmedOff => step().map(|_| true),
        }
    }

    /// A single synchronous mining owner calls this between UART operations.
    /// A stalled syscall cannot acknowledge sleep; the independent watchdog
    /// retains its own cutoff descriptor and feed fence.
    pub fn service_cut<E>(
        &mut self,
        now: Instant,
        cut: impl FnOnce() -> Result<(), E>,
    ) -> Result<BbSleepState, E> {
        if self.state() == BbSleepState::Pending && self.retry_at.is_none_or(|t| now >= t) {
            match cut() {
                Ok(()) => {
                    self.request.0.send_if_modified(|phase| {
                        if *phase == BbSleepState::Pending {
                            *phase = BbSleepState::ConfirmedOff;
                            true
                        } else {
                            false
                        }
                    });
                }
                Err(error) => {
                    self.failures += 1;
                    if self.failures == 3 {
                        self.request.0.send_replace(BbSleepState::Terminal);
                        return Err(error);
                    }
                    self.retry_at = Some(now + Duration::from_millis(100));
                }
            }
        }
        Ok(self.state())
    }
}

impl Drop for BbSleepOwner {
    fn drop(&mut self) {
        self.request.0.send_replace(BbSleepState::Terminal);
    }
}

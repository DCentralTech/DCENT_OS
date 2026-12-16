// SPDX-License-Identifier: GPL-3.0-or-later
use std::time::Duration;
use tokio::time::{sleep_until, Instant};

/// Absolute bound on waiting for router progress while a chain owns work.
/// Status messages and changes between the two blocked states cannot renew it.
pub(crate) struct RouterStall {
    budget: Duration,
    deadline: Option<Instant>,
}

impl RouterStall {
    pub(crate) fn new(budget: Duration) -> Self {
        Self {
            budget,
            deadline: None,
        }
    }

    pub(crate) fn observe(&mut self, pending_share: bool, awaiting_template: bool, now: Instant) {
        if pending_share || awaiting_template {
            self.deadline.get_or_insert_with(|| now + self.budget);
        }
    }

    /// A ready template or share permit alone cannot prove the task polled RX.
    /// The owners call this on a FIFO poll or a revocation of committed work.
    pub(crate) fn clear(&mut self) {
        self.deadline = None;
    }

    pub(crate) async fn expired(&self) {
        match self.deadline {
            Some(at) if at <= Instant::now() => (),
            Some(at) => sleep_until(at).await,
            None => std::future::pending().await,
        }
    }
}

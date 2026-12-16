//! Preserve the acquisition window when evaluating captured sweeps.

use dcentrald_common::hydro_cooling_feedback::FreshnessBound;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SweepWindow {
    pub started_tick: u64,
    pub finished_tick: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SweepFreshness {
    Current,
    EarlierFrame,
    AfterObservation,
    Expired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ClockError {
    #[error("frame starts after the observation tick")]
    FrameInFuture,
    #[error("sweep finishes before it starts")]
    ReversedSweep,
}

#[derive(Debug, Clone, Copy)]
pub struct FrameWindow {
    started_tick: u64,
    observed_tick: u64,
    freshness: FreshnessBound,
}

impl FrameWindow {
    pub fn new(
        started_tick: u64,
        observed_tick: u64,
        freshness: FreshnessBound,
    ) -> Result<Self, ClockError> {
        if started_tick > observed_tick {
            return Err(ClockError::FrameInFuture);
        }
        Ok(Self {
            started_tick,
            observed_tick,
            freshness,
        })
    }

    /// Use the sweep start as the oldest possible sample time. A capture
    /// from an earlier frame cannot fill a missed channel in this one.
    pub fn classify(self, sweep: SweepWindow) -> Result<SweepFreshness, ClockError> {
        if sweep.finished_tick < sweep.started_tick {
            return Err(ClockError::ReversedSweep);
        }
        Ok(if sweep.finished_tick > self.observed_tick {
            SweepFreshness::AfterObservation
        } else if sweep.started_tick < self.started_tick {
            SweepFreshness::EarlierFrame
        } else if self.observed_tick - sweep.started_tick > self.freshness.max_age_ticks {
            SweepFreshness::Expired
        } else {
            SweepFreshness::Current
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uses_the_oldest_possible_acquisition_and_keeps_frame_identity() {
        let frame = FrameWindow::new(10, 20, FreshnessBound { max_age_ticks: 5 }).unwrap();
        let classify = |started_tick, finished_tick| {
            frame.classify(SweepWindow {
                started_tick,
                finished_tick,
            })
        };
        assert_eq!(classify(15, 20), Ok(SweepFreshness::Current));
        assert_eq!(classify(14, 20), Ok(SweepFreshness::Expired));
        assert_eq!(classify(9, 19), Ok(SweepFreshness::EarlierFrame));
        assert_eq!(classify(16, 21), Ok(SweepFreshness::AfterObservation));
        assert_eq!(classify(u64::MAX, 21), Err(ClockError::ReversedSweep));
    }
}

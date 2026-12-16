// SPDX-License-Identifier: GPL-3.0-only
use dcentrald_common::hydro_cooling_feedback::FreshnessBound;
use dcentrald_hal::hydro_sensors::s21e_switch::freshness::{
    FrameWindow, SweepFreshness, SweepWindow,
};
use dcentrald_hal::hydro_sensors::s21plus_cvitek::{
    FailureKind, Observation, ReplayError, ReplayOutcome, Stage, Tmp451Read, Tmp451Register,
};
use serde::Deserialize;
#[derive(Deserialize)]
struct Fixture {
    board_target: String,
    hashboard: String,
    stock_miner_sha256: String,
    bus: u8,
    chain: u8,
    channel: u8,
    register: Tmp451Register,
    observations: Vec<Observation>,
}

impl Fixture {
    fn read(&self) -> Result<Tmp451Read, ReplayError> {
        Tmp451Read::new(
            &self.board_target,
            &self.hashboard,
            &self.stock_miner_sha256,
            self.bus,
            self.chain,
            self.channel,
            self.register,
        )
    }
}

fn fixture() -> Fixture {
    serde_json::from_str(include_str!("fixtures/b6/cv_zero.json")).unwrap()
}

#[test]
fn exact_member_zero_short_read_and_channel_disagreement_reach_hal() {
    let mut f = fixture();
    let reader = f.read().unwrap();
    assert_eq!(
        reader.replay(&f.observations).unwrap(),
        ReplayOutcome::Sample { raw: 0 }
    );
    f.observations.last_mut().unwrap().return_code = 0;
    assert_eq!(
        reader.replay(&f.observations).unwrap(),
        ReplayOutcome::TransferFailed {
            stage: Stage::SensorRead,
            kind: FailureKind::ShortTransfer,
            return_code: 0
        }
    );
    assert!(matches!(
        reader.replay(&f.observations[..3]),
        Err(ReplayError::IncompleteCapture { .. })
    ));
    f.board_target = "am2-s21plus-hydro".to_owned();
    assert_eq!(f.read(), Err(ReplayError::BoardTarget));
    let mut f = fixture();
    f.channel = 4;
    assert_eq!(f.read(), Err(ReplayError::Channel));
}

#[test]
fn cv_age_measures_from_acquisition_start_even_when_the_value_is_stable() {
    let bound = FreshnessBound { max_age_ticks: 20 };
    for (now, expected) in [
        (150, SweepFreshness::Current),
        (151, SweepFreshness::Expired),
    ] {
        let clock = FrameWindow::new(100, now, bound).unwrap();
        assert_eq!(
            clock
                .classify(SweepWindow {
                    started_tick: 130,
                    finished_tick: 140
                })
                .unwrap(),
            expected
        );
    }
    let clock = FrameWindow::new(100, 151, bound).unwrap();
    assert_eq!(
        clock
            .classify(SweepWindow {
                started_tick: 141,
                finished_tick: 148
            })
            .unwrap(),
        SweepFreshness::Current
    );
    assert_eq!(
        clock
            .classify(SweepWindow {
                started_tick: 150,
                finished_tick: 152
            })
            .unwrap(),
        SweepFreshness::AfterObservation
    );
}

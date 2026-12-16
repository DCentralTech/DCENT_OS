use std::collections::{btree_map::Entry, BTreeMap};

use dcentrald_common::hydro_cooling_feedback::FreshnessBound;
use dcentrald_hal::hydro_sensors::s21e_switch::freshness::{
    FrameWindow, SweepFreshness, SweepWindow,
};
use dcentrald_hal::hydro_sensors::s21e_switch::BOARD_TARGET;
use serde::{Deserialize, Serialize};

use super::{Capture, Report, S21eSweep, SweepOrder};

pub(super) const MAX_FRAME_BYTES: u64 = 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FrameCapture {
    schema_version: u32,
    board_target: String,
    order: SweepOrder,
    started_tick: u64,
    observed_tick: u64,
    max_age_ticks: u64,
    expected_chains: Vec<ChainIdentity>,
    sweeps: Vec<RecordedSweep>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ChainIdentity {
    chain: u8,
    hashboard: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordedSweep {
    window: SweepWindow,
    capture: Capture,
}

#[derive(Serialize)]
struct FrameReport {
    schema_version: u32,
    board_target: String,
    order: SweepOrder,
    started_tick: u64,
    observed_tick: u64,
    max_age_ticks: u64,
    complete_fresh: bool,
    fpga_word_index: Option<u8>,
    physical_binding_verified: bool,
    calibrated: bool,
    chains: Vec<ChainReport>,
}

#[derive(Serialize)]
struct ChainReport {
    #[serde(flatten)]
    identity: ChainIdentity,
    #[serde(flatten)]
    outcome: ChainOutcome,
}

#[derive(Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum ChainOutcome {
    Missing,
    Analyzed {
        freshness: SweepFreshness,
        started_tick: u64,
        finished_tick: u64,
        eligible: bool,
        diagnostics: Report,
    },
}

pub(super) fn replay(raw: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let frame: FrameCapture = serde_json::from_slice(raw)?;
    if frame.schema_version != 2 || frame.board_target != BOARD_TARGET {
        return Err("expected schema 2 for the exact am2-s21e-hydro frame".into());
    }
    let clock = FrameWindow::new(
        frame.started_tick,
        frame.observed_tick,
        FreshnessBound {
            max_age_ticks: frame.max_age_ticks,
        },
    )?;
    if !(1..=3).contains(&frame.expected_chains.len())
        || frame.sweeps.len() > frame.expected_chains.len()
    {
        return Err("expected one to three populated chains and at most one sweep for each".into());
    }
    let mut chains = BTreeMap::new();
    for identity in frame.expected_chains {
        S21eSweep::new(
            &frame.board_target,
            &identity.hashboard,
            identity.chain,
            frame.order,
        )?;
        let Entry::Vacant(entry) = chains.entry(identity.chain) else {
            return Err("duplicate expected chain in S21e frame".into());
        };
        entry.insert(ChainReport {
            identity,
            outcome: ChainOutcome::Missing,
        });
    }
    let mut active_windows = Vec::new();
    let mut active_word_index = None;
    for sweep in frame.sweeps {
        let Some(report) = chains.get_mut(&sweep.capture.chain) else {
            return Err("sweep chain is outside the expected population".into());
        };
        if !matches!(report.outcome, ChainOutcome::Missing) {
            return Err("duplicate captured chain in S21e frame".into());
        }
        if sweep.capture.hashboard != report.identity.hashboard
            || sweep.capture.order != frame.order
        {
            return Err("sweep hashboard or order differs from the S21e frame".into());
        }
        let diagnostics = super::replay(sweep.capture)?;
        let freshness = clock.classify(sweep.window)?;
        // Earlier sweeps can still occupy the transport in this frame.
        if sweep.window.started_tick <= frame.observed_tick
            && sweep.window.finished_tick > frame.started_tick
        {
            active_windows.push((sweep.window.started_tick, sweep.window.finished_tick));
        }
        if (frame.started_tick..=frame.observed_tick).contains(&sweep.window.started_tick) {
            if let Some(index) = diagnostics
                .fpga_select
                .word_index
                .or(diagnostics.fpga_sensors.word_index)
            {
                if active_word_index.is_some_and(|previous| previous != index) {
                    return Err("current S21e sweeps disagree on the FPGA register map".into());
                }
                active_word_index = Some(index);
            }
        }
        report.outcome = ChainOutcome::Analyzed {
            freshness,
            started_tick: sweep.window.started_tick,
            finished_tick: sweep.window.finished_tick,
            eligible: freshness == SweepFreshness::Current && diagnostics.complete,
            diagnostics,
        };
    }
    active_windows.sort_unstable();
    if active_windows.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        return Err("current S21e sweeps overlap the exclusive controller transport".into());
    }
    let complete_fresh = chains
        .values()
        .all(|chain| matches!(chain.outcome, ChainOutcome::Analyzed { eligible: true, .. }));
    let result = FrameReport {
        schema_version: 2,
        board_target: frame.board_target,
        order: frame.order,
        started_tick: frame.started_tick,
        observed_tick: frame.observed_tick,
        max_age_ticks: frame.max_age_ticks,
        complete_fresh,
        fpga_word_index: active_word_index,
        physical_binding_verified: false,
        calibrated: false,
        chains: chains.into_values().collect(),
    };
    Ok(serde_json::to_vec_pretty(&result)?)
}

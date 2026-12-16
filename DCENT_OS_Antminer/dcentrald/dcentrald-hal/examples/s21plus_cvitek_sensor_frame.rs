//! Replay a serial H6HB70701 TMP451 observation frame from JSON on stdin.

use std::process::ExitCode;

use dcentrald_common::hydro_cooling_feedback::FreshnessBound;
use dcentrald_hal::hydro_sensors::s21e_switch::freshness::{
    FrameWindow, SweepFreshness, SweepWindow,
};
use dcentrald_hal::hydro_sensors::s21plus_cvitek::{
    Observation, ReplayError, ReplayOutcome, Tmp451Read, Tmp451Register,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MAX_FRAME_BYTES: u64 = 128 * 1024;
// Three chains with four local registers and one remote register each.
const MAX_SLOTS: usize = 15;

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Endpoint {
    chain: u8,
    channel: u8,
    register: Tmp451Register,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordedTransfer {
    endpoint: Endpoint,
    window: SweepWindow,
    observations: Vec<Observation>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FrameCapture {
    schema_version: u32,
    board_target: String,
    hashboard: String,
    stock_miner_sha256: String,
    bus: u8,
    started_tick: u64,
    observed_tick: u64,
    max_age_ticks: u64,
    expected_endpoints: Vec<Endpoint>,
    transfers: Vec<RecordedTransfer>,
}

#[derive(Serialize)]
struct TimedSample {
    raw: u8,
    started_tick: u64,
    finished_tick: u64,
    freshness: SweepFreshness,
}

#[derive(Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum Latest {
    Missing,
    InFlight {
        started_tick: u64,
    },
    Completed {
        started_tick: u64,
        finished_tick: u64,
        freshness: SweepFreshness,
        outcome: ReplayOutcome,
    },
}

impl Latest {
    fn eligible(&self) -> bool {
        matches!(
            self,
            Latest::Completed {
                freshness: SweepFreshness::Current,
                outcome: ReplayOutcome::Sample { .. },
                ..
            }
        )
    }
}

#[derive(Serialize)]
struct SlotReport {
    endpoint: Endpoint,
    eligible: bool,
    latest: Latest,
    last_success: Option<TimedSample>,
}

struct Slot {
    reader: Tmp451Read,
    report: SlotReport,
}

#[derive(Serialize)]
struct FrameReport {
    schema_version: u32,
    board_target: String,
    hashboard: String,
    stock_miner_sha256: String,
    bus: u8,
    started_tick: u64,
    observed_tick: u64,
    max_age_ticks: u64,
    complete_fresh: bool,
    slots: Vec<SlotReport>,
}

fn evaluate(frame: FrameCapture) -> Result<FrameReport, Box<dyn std::error::Error>> {
    if frame.schema_version != 2 {
        return Err("expected Cvitek frame schema version 2".into());
    }
    if !(1..=MAX_SLOTS).contains(&frame.expected_endpoints.len()) {
        return Err("expected one to fifteen Cvitek sensor endpoints".into());
    }
    let clock = FrameWindow::new(
        frame.started_tick,
        frame.observed_tick,
        FreshnessBound {
            max_age_ticks: frame.max_age_ticks,
        },
    )?;
    let mut slots: Vec<Slot> = Vec::with_capacity(frame.expected_endpoints.len());
    for endpoint in frame.expected_endpoints {
        if slots.iter().any(|slot| slot.report.endpoint == endpoint) {
            return Err("duplicate expected Cvitek sensor endpoint".into());
        }
        let reader = Tmp451Read::new(
            &frame.board_target,
            &frame.hashboard,
            &frame.stock_miner_sha256,
            frame.bus,
            endpoint.chain,
            endpoint.channel,
            endpoint.register,
        )?;
        slots.push(Slot {
            reader,
            report: SlotReport {
                endpoint,
                eligible: false,
                latest: Latest::Missing,
                last_success: None,
            },
        });
    }

    let mut previous_finish = None;
    for transfer in frame.transfers {
        let Some(slot) = slots
            .iter_mut()
            .find(|slot| slot.report.endpoint == transfer.endpoint)
        else {
            return Err("transfer endpoint is outside the expected Cvitek population".into());
        };
        let freshness = clock.classify(transfer.window)?;
        let SweepWindow {
            started_tick,
            finished_tick,
        } = transfer.window;
        // The recorded operations share one controller bus. A failed or
        // expired transfer still occupied its interval.
        if previous_finish.is_some_and(|previous| previous > started_tick) {
            return Err("Cvitek transfers overlap or are out of order on the exclusive bus".into());
        }
        previous_finish = Some(finished_tick);
        let result = slot.reader.replay(&transfer.observations);
        if freshness == SweepFreshness::AfterObservation {
            match result {
                Ok(_) | Err(ReplayError::IncompleteCapture { .. }) => {}
                Err(error) => return Err(error.into()),
            }
            if started_tick <= frame.observed_tick {
                slot.report.latest = Latest::InFlight { started_tick };
            }
            continue;
        }
        let outcome = result?;
        if let ReplayOutcome::Sample { raw } = outcome {
            slot.report.last_success = Some(TimedSample {
                raw,
                started_tick,
                finished_tick,
                freshness,
            });
        }
        slot.report.latest = Latest::Completed {
            started_tick,
            finished_tick,
            freshness,
            outcome,
        };
    }
    let slots: Vec<_> = slots
        .into_iter()
        .map(|mut slot| {
            slot.report.eligible = slot.report.latest.eligible();
            slot.report
        })
        .collect();
    Ok(FrameReport {
        schema_version: frame.schema_version,
        board_target: frame.board_target,
        hashboard: frame.hashboard,
        stock_miner_sha256: frame.stock_miner_sha256,
        bus: frame.bus,
        started_tick: frame.started_tick,
        observed_tick: frame.observed_tick,
        max_age_ticks: frame.max_age_ticks,
        complete_fresh: slots.iter().all(|slot| slot.eligible),
        slots,
    })
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = Vec::new();
    tokio::io::stdin()
        .take(MAX_FRAME_BYTES + 1)
        .read_to_end(&mut input)
        .await?;
    if input.len() as u64 > MAX_FRAME_BYTES {
        return Err("Cvitek frame exceeds 128 KiB".into());
    }
    let report = evaluate(serde_json::from_slice(&input)?)?;
    let mut output = serde_json::to_vec(&report)?;
    output.push(b'\n');
    let mut stdout = tokio::io::stdout();
    stdout.write_all(&output).await?;
    stdout.flush().await?;
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let mut output = tokio::io::stderr();
            let _ = output.write_all(error.to_string().as_bytes()).await;
            let _ = output.write_all(b"\n").await;
            let _ = output.flush().await;
            ExitCode::from(1)
        }
    }
}

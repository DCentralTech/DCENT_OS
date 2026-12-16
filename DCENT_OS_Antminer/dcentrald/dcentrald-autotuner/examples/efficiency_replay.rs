//! Offline entry point for the firmware's measured-efficiency decision rules.

use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::io::{self, Read};

use dcentrald_autotuner::efficiency_replay::{
    plan_fixed_rail_trials, RawEfficiencyWindow, TrialChainLimits,
};
use dcentrald_autotuner::measured_efficiency::{
    evaluate_candidate, recommend_shadow, CandidateScore, EfficiencyPolicy, EfficiencyWindow,
    OperatingPoint,
};
use serde::Deserialize;
use serde_json::{json, Value};

const MAX_INPUT_BYTES: u64 = 32 * 1024 * 1024;
const MAX_CANDIDATES: usize = 32;
const MAX_WINDOWS_PER_POINT: usize = 128;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Experiment {
    schema: String,
    policy: EfficiencyPolicy,
    baseline: Vec<WindowInput>,
    candidates: Vec<Vec<WindowInput>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrialPlan {
    schema: String,
    policy: EfficiencyPolicy,
    baseline: OperatingPoint,
    chains: Vec<TrialChainLimits>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Request {
    Replay(Experiment),
    Plan(TrialPlan),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum WindowInput {
    Trace { trace: RawEfficiencyWindow },
    Integrated(EfficiencyWindow),
}

struct TimelineEntry<'a> {
    run: &'a str,
    point: &'a OperatingPoint,
    epoch: u64,
    acknowledged_at: u64,
    start: u64,
    end: u64,
}

impl WindowInput {
    fn timeline(&self) -> TimelineEntry<'_> {
        match self {
            Self::Trace { trace } => TimelineEntry {
                run: &trace.scope.run_id,
                point: &trace.point,
                epoch: trace.applied_epoch,
                acknowledged_at: trace.acknowledged_at_ms,
                start: trace.start_ms,
                end: trace.end_ms,
            },
            Self::Integrated(window) => TimelineEntry {
                run: &window.scope.run_id,
                point: &window.point,
                epoch: window.applied_epoch,
                acknowledged_at: window.acknowledged_at_ms,
                start: window.start_ms,
                end: window.end_ms,
            },
        }
    }
}

fn validate_timeline<'a>(inputs: impl Iterator<Item = TimelineEntry<'a>>) -> Result<(), io::Error> {
    let mut points = HashMap::new();
    let mut intervals: Vec<_> = inputs.collect();
    intervals.sort_unstable_by_key(|interval| (interval.run, interval.start));
    for interval in &intervals {
        let key = (interval.run, interval.point.point_id);
        if points
            .insert(key, interval.point)
            .is_some_and(|earlier| earlier != interval.point)
        {
            return Err(invalid(
                "one point ID identifies different settings in the same run",
            ));
        }
    }
    for pair in intervals.windows(2) {
        let (earlier, later) = (&pair[0], &pair[1]);
        if earlier.run != later.run {
            continue;
        }
        let compatible_epoch = if earlier.epoch == later.epoch {
            earlier.point == later.point && earlier.acknowledged_at == later.acknowledged_at
        } else {
            earlier.epoch < later.epoch && earlier.end <= later.acknowledged_at
        };
        if earlier.end > later.start || !compatible_epoch {
            return Err(invalid(
                "contradictory operating-point intervals in the same run",
            ));
        }
    }
    Ok(())
}

fn score(policy: &EfficiencyPolicy, inputs: Vec<WindowInput>) -> Result<CandidateScore, Value> {
    let windows = inputs
        .into_iter()
        .enumerate()
        .map(|(index, input)| match input {
            WindowInput::Trace { trace } => trace
                .into_window()
                .map_err(|cause| json!({ "kind": "trace", "window_index": index, "cause": cause })),
            WindowInput::Integrated(window) => Ok(window),
        })
        .collect::<Result<Vec<_>, _>>()?;
    evaluate_candidate(policy, &windows)
        .map_err(|cause| json!({ "kind": "qualification", "cause": cause }))
}

fn result_json(result: &Result<CandidateScore, Value>) -> Value {
    match result {
        Ok(score) => json!({ "score": score }),
        Err(reason) => json!({ "rejection": reason }),
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn evaluate(experiment: Experiment) -> Result<Value, io::Error> {
    if experiment.schema != "dcentos.efficiency-replay.v1" {
        return Err(invalid("unsupported efficiency replay schema"));
    }
    let groups = || std::iter::once(&experiment.baseline).chain(experiment.candidates.iter());
    if experiment.candidates.len() > MAX_CANDIDATES
        || groups().any(|group| group.len() > MAX_WINDOWS_PER_POINT)
    {
        return Err(invalid("efficiency replay has too many points or windows"));
    }
    let has_traces = groups()
        .flatten()
        .any(|input| matches!(input, WindowInput::Trace { .. }));
    validate_timeline(groups().flatten().map(WindowInput::timeline))?;
    let mut submit_ids = HashSet::new();
    for input in groups().flatten() {
        match input {
            WindowInput::Trace { trace } => {
                for submit in &trace.submissions {
                    if !submit_ids.insert((&trace.scope.run_id, submit.id)) {
                        return Err(invalid("wire submit ID reused across replay windows"));
                    }
                }
            }
            WindowInput::Integrated(_) if has_traces => {
                return Err(invalid(
                    "trace and integrated windows must use separate replays",
                ));
            }
            WindowInput::Integrated(_) => {}
        }
    }

    let baseline = score(&experiment.policy, experiment.baseline);
    let candidates: Vec<_> = experiment
        .candidates
        .into_iter()
        .map(|group| score(&experiment.policy, group))
        .collect();
    let candidate_results: Vec<_> = candidates.iter().map(result_json).collect();
    let attempted = candidates.len();
    let qualified: Vec<_> = candidates.into_iter().filter_map(Result::ok).collect();
    let decision = baseline
        .as_ref()
        .ok()
        .map(|baseline| recommend_shadow(&experiment.policy, baseline, &qualified, attempted));

    Ok(json!({
        "mode": "offline_shadow",
        "hardware_actuation": false,
        "publication_admissible": false,
        "input": if has_traces { "normalized_capture_trace" } else { "integrated_windows" },
        "baseline": result_json(&baseline),
        "candidates": candidate_results,
        "decision": decision,
    }))
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args_os().skip(1);
    let path = args
        .next()
        .filter(|_| args.next().is_none())
        .ok_or_else(|| invalid("usage: efficiency_replay <experiment.json>"))?;
    let mut input = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_INPUT_BYTES + 1)
        .read_to_end(&mut input)?;
    if input.len() as u64 > MAX_INPUT_BYTES {
        return Err(invalid("efficiency replay exceeds 32 MiB").into());
    }
    let result = match serde_json::from_slice(&input)? {
        Request::Replay(experiment) => evaluate(experiment)?,
        Request::Plan(plan) => {
            if plan.schema != "dcentos.fixed-rail-trials.v1" {
                return Err(invalid("unsupported fixed-rail trials schema").into());
            }
            let plan_result =
                match plan_fixed_rail_trials(&plan.policy, &plan.baseline, &plan.chains) {
                    Ok(trials) => json!({ "trials": trials }),
                    Err(reason) => json!({ "rejection": reason }),
                };
            json!({
                "mode": "offline_trial_plan",
                "hardware_actuation": false,
                "publication_admissible": false,
                "result": plan_result,
            })
        }
    };
    serde_json::to_writer_pretty(io::stdout().lock(), &result)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_disagreement_between_different_candidates_in_one_capture() {
        let first = OperatingPoint {
            point_id: 1,
            chains: Vec::new(),
        };
        let second = OperatingPoint {
            point_id: 2,
            chains: Vec::new(),
        };
        let timeline = |second_start, second_epoch, second_ack| {
            [
                TimelineEntry {
                    run: "paired",
                    point: &first,
                    epoch: 1,
                    acknowledged_at: 1,
                    start: 10,
                    end: 20,
                },
                TimelineEntry {
                    run: "paired",
                    point: &second,
                    epoch: second_epoch,
                    acknowledged_at: second_ack,
                    start: second_start,
                    end: 40,
                },
            ]
        };
        assert!(validate_timeline(timeline(25, 2, 20).into_iter()).is_ok());
        assert!(validate_timeline(timeline(15, 2, 12).into_iter()).is_err());
        assert!(validate_timeline(timeline(25, 1, 1).into_iter()).is_err());
    }
}

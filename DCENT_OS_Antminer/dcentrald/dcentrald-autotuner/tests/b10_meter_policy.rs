// These are synthetic wall and pool windows. Exercise the production WP-38
// evaluator without issuing a tuner or hardware command.
use dcentrald_autotuner::measured_efficiency::{evaluate_candidate, EfficiencyPolicy, EfficiencyWindow};
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
struct Fixture {
    policy: EfficiencyPolicy,
    windows: Value,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    id: String,
    changes: Vec<(String, Value)>,
    outcome: String,
}

#[test]
fn meter_provenance_and_coverage() {
    let fixture: Fixture = serde_json::from_str(include_str!(
        "../../../../../tools/trackb/b10/tuning/meter-cases.json"
    )).unwrap();
    assert_eq!(fixture.cases.len(), 8);
    for case in fixture.cases {
        let mut data = fixture.windows.clone();
        for (pointer, value) in case.changes {
            *data.pointer_mut(&pointer).expect("fixture field is required") = value;
        }
        let windows: Vec<EfficiencyWindow> = serde_json::from_value(data).unwrap();
        let result = match evaluate_candidate(&fixture.policy, &windows) {
            Ok(score) => format!("{:?}", score.source()),
            Err(reason) => format!("{reason:?}"),
        };
        assert_eq!(result, case.outcome, "{}", case.id);
        println!("B10-METER {} {}", case.id, result);
    }
}

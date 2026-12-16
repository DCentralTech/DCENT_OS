use dcentrald_autotuner::schedule::PowerSchedule;
use serde_json::json;

fn schedule(start: u8, end: u8, watts: u32) -> PowerSchedule {
    serde_json::from_value(json!({
        "enabled": true,
        "slots": [{"start_hour": start, "end_hour": end, "target_watts": watts}]
    })).unwrap()
}

#[test]
fn legacy_slots_survive_reload() {
    for (start, end, expected) in [
        (22, 2, vec![0, 1, 22, 23]),
        (8, 10, vec![8, 9]),
        (0, 0, (0..24).collect()),
    ] {
        let original = schedule(start, end, 450);
        let saved = toml::to_string(&original).unwrap();
        let reloaded: PowerSchedule = toml::from_str(&saved).unwrap();
        assert!(reloaded.validate().is_ok());
        for hour in 0..24 {
            assert_eq!(reloaded.target_for_hour(hour), expected.contains(&hour).then_some(450),
                       "legacy {start}..{end} at {hour}");
        }
    }
}

#[test]
fn rejects_invalid_caps_boundaries_and_overlap() {
    for watts in 1..200 {
        assert!(schedule(6, 10, watts).validate().is_err(), "accepted {watts} W");
    }
    for watts in [0, 200, 1800] {
        assert!(schedule(6, 10, watts).validate().is_ok());
    }
    assert!(schedule(6, 10, 1801).validate().is_err());
    assert!(schedule(6, 6, 450).validate().is_err());
    let mut overnight = schedule(22, 2, 450);
    overnight.slots.extend(schedule(1, 3, 600).slots);
    assert!(overnight.validate().is_err());
    let mut ramp = schedule(6, 10, 450);
    ramp.ramp_duration_s = 301;
    assert!(ramp.validate().is_err());
}

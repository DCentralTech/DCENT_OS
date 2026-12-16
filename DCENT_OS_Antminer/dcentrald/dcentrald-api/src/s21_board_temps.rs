//! Readback of the witnessed S21 Amlogic board sensor pair.

use std::time::{Duration, Instant};

use dcentrald_api_types::cgminer_status_codes::CgminerStatusCode;
use serde_json::{json, Value};
use tokio::sync::watch;

use crate::cgminer::CgMinerStatus;

/// Completed, role-bound acquisition carried from the native NoPIC worker.
#[derive(Debug, Clone, Copy)]
pub struct S21BoardTemperatureSample {
    acquired_at: Instant,
    valid_for: Duration,
    inlet_c: Option<f32>,
    outlet_c: Option<f32>,
}

impl S21BoardTemperatureSample {
    /// Connector 2 is the only witnessed physical slot for this route.
    pub const SLOT: u8 = 1;

    pub fn new(
        acquired_at: Instant,
        valid_for: Duration,
        inlet_c: Option<f32>,
        outlet_c: Option<f32>,
    ) -> Option<Self> {
        let inlet_c = inlet_c.filter(|value| value.is_finite());
        let outlet_c = outlet_c.filter(|value| value.is_finite());
        (inlet_c.is_some() || outlet_c.is_some()).then_some(Self {
            acquired_at,
            valid_for,
            inlet_c,
            outlet_c,
        })
    }

    fn age_at(self, now: Instant) -> Option<Duration> {
        now.checked_duration_since(self.acquired_at)
            .filter(|age| *age <= self.valid_for)
    }
}

pub(crate) fn readback(
    receiver: Option<&watch::Receiver<Option<S21BoardTemperatureSample>>>,
    parameter: Option<&str>,
) -> Value {
    if parameter.is_some() {
        return json!({
            "STATUS": [CgMinerStatus::error_for(
                CgminerStatusCode::LuxInvalidParamValue, "temps takes no parameter",
            )],
            "id": 1,
        });
    }
    let observation = receiver.and_then(|rx| {
        // A closed publisher must not leave a readable last sample.
        rx.has_changed().ok()?;
        let sample = (*rx.borrow())?;
        Some((sample, sample.age_at(Instant::now())?))
    });
    let Some((sample, age)) = observation else {
        return json!({
            "STATUS": [CgMinerStatus::error_for(
                CgminerStatusCode::NoDevs, "Live board temperatures are unavailable",
            )],
            "METADATA": [],
            "TEMPS": [],
            "_DCENTTemps": {"Available": false},
            "id": 1,
        });
    };

    let slot = S21BoardTemperatureSample::SLOT;
    let mut board = json!({"ID": slot, "TEMP": slot});
    if let Some(value) = sample.inlet_c {
        board["BoardInlet"] = json!(value);
    }
    if let Some(value) = sample.outlet_c {
        board["BoardOutlet"] = json!(value);
    }
    json!({
        "STATUS": [CgMinerStatus::success_for(CgminerStatusCode::LuxTemps, "1 Temp(s)")],
        // Positions are DCENT display coordinates. The wiring evidence binds roles.
        "METADATA": [{
            "BoardInlet": {"Label": "Board Inlet", "Position": [0, 0], "IsCritical": true},
            "BoardOutlet": {"Label": "Board Outlet", "Position": [1, 0], "IsCritical": true},
        }],
        "TEMPS": [board],
        "_DCENTTemps": {
            "Available": true,
            "AgeMs": age.as_millis().min(u128::from(u64::MAX)) as u64,
            "Source": "s21_amlogic_nopic_lm75",
            "Board": "BHB68606",
            "PositionMeaning": "display grid",
        },
        "id": 1,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cgminer::{handle_command_from_peer, CgMinerCommand};
    use crate::{build_minimal_app_state, ApiConfig, MinimalAppStateInputs, NetworkBlockConfig};
    use dcentrald_api_types::OperatingMode;
    use std::sync::Arc;

    fn state(
        receiver: Option<watch::Receiver<Option<S21BoardTemperatureSample>>>,
    ) -> Arc<crate::AppState> {
        let mut state = build_minimal_app_state(MinimalAppStateInputs {
            api_config: ApiConfig::default(),
            pool_url: "stratum+tcp://pool.example:3333".into(),
            pool_protocol: "sv1".into(),
            mode: OperatingMode::Standard,
            firmware_version: "test".into(),
            fan_pwm: 30,
            network_block: NetworkBlockConfig::default(),
            profile_path: "test-profiles".into(),
            control_board_label: "Amlogic S21".into(),
            chip_type_label: "BM1368".into(),
            external_state_rx: None,
        });
        Arc::get_mut(&mut state).unwrap().s21_board_temperature_rx = receiver;
        state
    }

    async fn dispatch(state: &Arc<crate::AppState>, name: &str, parameter: Option<&str>) -> Value {
        handle_command_from_peer(
            state,
            &CgMinerCommand {
                command: name.into(),
                parameter: parameter.map(str::to_owned),
            },
            "192.0.2.20:4028".parse().unwrap(),
        )
        .await
    }

    #[tokio::test]
    async fn s21_temps_serves_sparse_connector_and_board_roles_through_command_and_batch() {
        let (tx, rx) = watch::channel(S21BoardTemperatureSample::new(
            Instant::now(),
            Duration::from_secs(4),
            Some(42.0),
            Some(55.5),
        ));
        let state = state(Some(rx));
        let reply = dispatch(&state, "temps", None).await;
        assert_eq!(reply["STATUS"][0]["Code"], 201);
        assert_eq!(reply["STATUS"][0]["STATUS"], "S");
        assert_eq!(
            reply["TEMPS"],
            json!([{"ID": 1, "TEMP": 1, "BoardInlet": 42.0, "BoardOutlet": 55.5}])
        );
        assert_eq!(reply["METADATA"][0]["BoardInlet"]["IsCritical"], true);
        assert_eq!(reply["_DCENTTemps"]["PositionMeaning"], "display grid");
        let batch = dispatch(&state, "summary+temps", None).await;
        assert!(batch["SUMMARY"].is_array());
        assert_eq!(batch["TEMPS"], reply["TEMPS"]);
        assert_eq!(batch["METADATA"], reply["METADATA"]);
        assert_eq!(
            dispatch(&state, "check", Some("temps")).await["CHECK"],
            json!([{"Exists":"Y", "Access":"Y"}])
        );
        assert_eq!(
            dispatch(&state, "temps", Some("unexpected")).await["STATUS"][0]["Code"],
            401
        );

        tx.send_replace(S21BoardTemperatureSample::new(
            Instant::now(),
            Duration::from_secs(4),
            Some(0.0),
            None,
        ));
        assert_eq!(
            dispatch(&state, "temps", None).await["TEMPS"],
            json!([{"ID": 1, "TEMP": 1, "BoardInlet": 0.0}])
        );
    }

    #[tokio::test]
    async fn s21_temps_hides_unwired_missing_future_expired_and_closed_samples() {
        let assert_unavailable = |reply: Value| {
            assert_eq!(reply["STATUS"][0]["STATUS"], "E");
            assert_eq!(reply["TEMPS"], json!([]));
            assert_eq!(reply["METADATA"], json!([]));
            assert_eq!(reply["_DCENTTemps"]["Available"], false);
        };
        assert_unavailable(dispatch(&state(None), "temps", None).await);
        let (tx, rx) = watch::channel(None);
        let state = state(Some(rx));
        assert_unavailable(dispatch(&state, "temps", None).await);
        for instant in [
            Instant::now() - Duration::from_secs(5),
            Instant::now() + Duration::from_secs(5),
        ] {
            tx.send_replace(S21BoardTemperatureSample::new(
                instant,
                Duration::from_secs(4),
                Some(42.0),
                None,
            ));
            assert_unavailable(dispatch(&state, "temps", None).await);
        }
        let batch = dispatch(&state, "summary+temps", None).await;
        assert!(batch["SUMMARY"].is_array());
        assert_eq!(batch["TEMPS"], json!([]));
        assert_eq!(batch["_DCENTTemps"]["Available"], false);
        tx.send_replace(S21BoardTemperatureSample::new(
            Instant::now(),
            Duration::from_secs(4),
            None,
            Some(55.5),
        ));
        assert_eq!(
            dispatch(&state, "temps", None).await["STATUS"][0]["Code"],
            201
        );
        drop(tx);
        assert_unavailable(dispatch(&state, "temps", None).await);
    }
}

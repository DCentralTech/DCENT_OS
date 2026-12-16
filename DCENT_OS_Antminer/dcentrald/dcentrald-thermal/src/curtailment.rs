//! Curtailment (sleep/wake) for demand response.
//!
//! Sleep mode drops power consumption to approximately 25W:
//!   1. Disable hash board voltages via PIC (ENABLE_VOLTAGE = 0)
//!   2. Set fan PWM to 20% (maintain airflow for PSU cooling)
//!   3. Continue watchdog kicks and API serving
//!   4. Continue Stratum connection (hash-on-disconnect mode if configured)
//!
//! Wake from sleep:
//!   1. Re-run PIC initialization (voltage enable, heartbeat start)
//!   2. Wait for voltage stabilization (500ms)
//!   3. Re-enumerate chips
//!   4. Ramp frequency gradually over 60 seconds
//!   5. Ramp fans based on temperature

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

pub const ROOM_TARGET_MIN_MC: i32 = 5_000;
pub const ROOM_TARGET_MAX_MC: i32 = 35_000;
pub const ROOM_RESTART_DELTA_MC: i32 = 500;
pub const ROOM_RESTART_DWELL: Duration = Duration::from_secs(60);

/// Independent sources that can require hash power to stay off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CurtailmentOwner {
    Operator,
    OffGrid,
    Solar,
    Schedule,
    RoomThermostat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RoomHeatState {
    Manual,
    WaitingForSensor,
    AtTarget,
    WaitingForRestart,
    HeatRequested,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct RoomThermostatStatus {
    pub target_millicelsius: Option<i32>,
    pub state: RoomHeatState,
}

struct RoomThermostat {
    status: RoomThermostatStatus,
    cold_since: Option<Instant>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RoomTargetError {
    Unsupported,
    OutOfRange,
}

/// Curtailment state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CurtailmentState {
    /// Normal operation (mining).
    Active,
    /// Transitioning to sleep (shutting down boards).
    EnteringSleep,
    /// In sleep mode (~25W).
    Sleeping,
    /// Transitioning to active (ramping up boards).
    Waking,
}

/// Shared with the dispatcher, including its last check at the FPGA write.
#[derive(Clone)]
pub struct CurtailmentDispatchGate(Arc<RwLock<CurtailmentState>>);

impl CurtailmentDispatchGate {
    /// Keep a concurrent hold from changing phase between an actuator's
    /// admission check and its synchronous write.
    pub fn with_state<T>(&self, action: impl FnOnce(CurtailmentState) -> T) -> T {
        let state = self.0.read().unwrap_or_else(|poison| poison.into_inner());
        action(*state)
    }

    pub fn state(&self) -> CurtailmentState {
        self.with_state(|state| state)
    }

    fn set(&self, state: CurtailmentState) {
        *self.0.write().unwrap_or_else(|poison| poison.into_inner()) = state;
    }

    pub fn work_inhibited(&self) -> bool {
        self.state() != CurtailmentState::Active
    }

    /// Keep sleep telemetry and the owner's transition out of sleep ordered.
    pub fn with_confirmed_sleep(&self, publish: impl FnOnce()) -> bool {
        let state = self.0.read().unwrap_or_else(|poison| poison.into_inner());
        if *state == CurtailmentState::Sleeping {
            publish();
            true
        } else {
            false
        }
    }

    pub fn with_work_commit<T, E>(
        &self,
        commit: impl FnOnce() -> Result<Option<T>, E>,
    ) -> Result<Option<T>, E> {
        let state = self.0.read().unwrap_or_else(|poison| poison.into_inner());
        if *state == CurtailmentState::Active {
            commit()
        } else {
            Ok(None)
        }
    }
}

/// Curtailment controller manages sleep/wake transitions.
pub struct CurtailmentController {
    /// Current curtailment state.
    dispatch: CurtailmentDispatchGate,
    holds: BTreeSet<CurtailmentOwner>,
    room_thermostat: Option<RoomThermostat>,
    /// Fan PWM during sleep (default: ~20%, for PSU cooling).
    sleep_fan_pwm: u8,
    /// Frequency ramp duration on wake (seconds).
    #[allow(dead_code)]
    wake_ramp_duration_s: u32,
}

impl CurtailmentController {
    /// Create a new curtailment controller.
    pub fn new() -> Self {
        Self {
            dispatch: CurtailmentDispatchGate(Arc::new(RwLock::new(CurtailmentState::Active))),
            holds: BTreeSet::new(),
            room_thermostat: None,
            sleep_fan_pwm: 25,
            wake_ramp_duration_s: 60,
        }
    }

    /// Record a sleep hold. Returns true if a new hardware sleep is needed.
    pub fn request_sleep(&mut self, owner: CurtailmentOwner) -> bool {
        self.holds.insert(owner);
        match self.state() {
            CurtailmentState::Active | CurtailmentState::Waking => {
                self.dispatch.set(CurtailmentState::EnteringSleep);
                true
            }
            _ => false,
        }
    }

    /// Release only this owner's hold. A release during power-down is applied
    /// after sleep is confirmed. Returns true when a wake starts immediately.
    pub fn release_sleep(&mut self, owner: CurtailmentOwner) -> bool {
        if self.holds.remove(&owner)
            && self.holds.is_empty()
            && self.dispatch.state() == CurtailmentState::Sleeping
        {
            self.dispatch.set(CurtailmentState::Waking);
            true
        } else {
            false
        }
    }

    pub fn holds(&self) -> &BTreeSet<CurtailmentOwner> {
        &self.holds
    }

    /// Called by the runtime that owns both board voltage transitions.
    pub fn enable_room_thermostat(&mut self) {
        self.room_thermostat.get_or_insert(RoomThermostat {
            status: RoomThermostatStatus {
                target_millicelsius: None,
                state: RoomHeatState::Manual,
            },
            cold_since: None,
        });
    }

    pub fn room_thermostat_status(&self) -> Option<RoomThermostatStatus> {
        self.room_thermostat
            .as_ref()
            .map(|thermostat| thermostat.status)
    }

    /// An armed or changed target starts with the room hold asserted. Manual
    /// control releases only that hold.
    pub fn set_room_target(&mut self, target_mc: Option<i32>) -> Result<(), RoomTargetError> {
        let thermostat = self
            .room_thermostat
            .as_mut()
            .ok_or(RoomTargetError::Unsupported)?;
        if target_mc
            .is_some_and(|value| !(ROOM_TARGET_MIN_MC..=ROOM_TARGET_MAX_MC).contains(&value))
        {
            return Err(RoomTargetError::OutOfRange);
        }
        if thermostat.status.target_millicelsius == target_mc {
            return Ok(());
        }
        thermostat.status.target_millicelsius = target_mc;
        thermostat.cold_since = None;
        if target_mc.is_some() {
            thermostat.status.state = RoomHeatState::WaitingForSensor;
            self.request_sleep(CurtailmentOwner::RoomThermostat);
        } else {
            thermostat.status.state = RoomHeatState::Manual;
            self.release_sleep(CurtailmentOwner::RoomThermostat);
        }
        Ok(())
    }

    /// Only a fresh observation from the eligible sensor may be passed here.
    /// The restart dwell begins after power-down has completed.
    pub fn update_room_thermostat(
        &mut self,
        in_home_mode: bool,
        observed_mc: Option<i32>,
        now: Instant,
    ) {
        if !in_home_mode {
            if self.room_thermostat.is_some() {
                let _ = self.set_room_target(None);
            }
            return;
        }
        let Some(thermostat) = self.room_thermostat.as_mut() else {
            return;
        };
        let Some(target_mc) = thermostat.status.target_millicelsius else {
            return;
        };
        let held = self.holds.contains(&CurtailmentOwner::RoomThermostat);
        let state = match observed_mc.filter(|temp| (0..=80_000).contains(temp)) {
            None => RoomHeatState::WaitingForSensor,
            Some(temp) if temp >= target_mc => RoomHeatState::AtTarget,
            Some(_) if !held => RoomHeatState::HeatRequested,
            Some(temp)
                if temp <= target_mc - ROOM_RESTART_DELTA_MC
                    && self.dispatch.state() == CurtailmentState::Sleeping =>
            {
                let since = *thermostat.cold_since.get_or_insert(now);
                if now.saturating_duration_since(since) >= ROOM_RESTART_DWELL {
                    RoomHeatState::HeatRequested
                } else {
                    thermostat.status.state = RoomHeatState::WaitingForRestart;
                    return;
                }
            }
            Some(_) => RoomHeatState::WaitingForRestart,
        };
        thermostat.status.state = state;
        thermostat.cold_since = None;
        if state == RoomHeatState::HeatRequested {
            self.release_sleep(CurtailmentOwner::RoomThermostat);
        } else {
            self.request_sleep(CurtailmentOwner::RoomThermostat);
        }
    }

    /// Initiate operator sleep.
    pub fn enter_sleep(&mut self) -> bool {
        self.request_sleep(CurtailmentOwner::Operator)
    }

    /// Release the operator hold after power-down has completed.
    pub fn wake(&mut self) -> bool {
        self.dispatch.state() == CurtailmentState::Sleeping && self.release_sleep(CurtailmentOwner::Operator)
    }

    /// Mark the sleep transition as complete.
    pub fn sleep_complete(&mut self) {
        if self.dispatch.state() == CurtailmentState::EnteringSleep {
            self.dispatch.set(if self.holds.is_empty() {
                CurtailmentState::Waking
            } else {
                CurtailmentState::Sleeping
            });
        }
    }

    /// A partially energized wake must be cut again before retrying.
    pub fn wake_failed(&mut self) {
        if self.state() == CurtailmentState::Waking {
            self.dispatch.set(CurtailmentState::EnteringSleep);
        }
    }

    /// Mark the wake transition as complete.
    pub fn wake_complete(&mut self) {
        if self.dispatch.state() == CurtailmentState::Waking {
            self.dispatch.set(CurtailmentState::Active);
        }
    }

    /// Get the current curtailment state.
    pub fn state(&self) -> CurtailmentState {
        self.dispatch.state()
    }

    pub fn dispatch_gate(&self) -> CurtailmentDispatchGate {
        self.dispatch.clone()
    }

    /// Get the fan PWM for sleep mode.
    pub fn sleep_fan_pwm(&self) -> u8 {
        self.sleep_fan_pwm
    }

    /// Check if the system is in a sleep-related state.
    pub fn is_sleeping(&self) -> bool {
        matches!(
            self.state(),
            CurtailmentState::Sleeping | CurtailmentState::EnteringSleep
        )
    }
}

impl Default for CurtailmentController {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn room_thermostat_holds_until_a_full_cold_dwell_after_sleep() {
        let now = Instant::now();
        let mut controller = CurtailmentController::new();
        assert_eq!(
            controller.set_room_target(Some(21_000)),
            Err(RoomTargetError::Unsupported)
        );
        controller.enable_room_thermostat();
        assert_eq!(
            controller.set_room_target(Some(i32::MAX)),
            Err(RoomTargetError::OutOfRange)
        );
        controller.set_room_target(Some(21_000)).unwrap();
        controller.update_room_thermostat(true, Some(20_000), now);
        assert_eq!(controller.state(), CurtailmentState::EnteringSleep);
        controller.sleep_complete();
        let settled = now + ROOM_RESTART_DWELL;
        controller.update_room_thermostat(true, Some(20_000), settled);
        assert_eq!(controller.state(), CurtailmentState::Sleeping);
        controller.update_room_thermostat(true, Some(20_500), settled + ROOM_RESTART_DWELL);
        assert_eq!(controller.state(), CurtailmentState::Waking);
        controller.update_room_thermostat(true, None, settled + ROOM_RESTART_DWELL);
        assert_eq!(controller.state(), CurtailmentState::EnteringSleep);
        assert_eq!(
            controller.room_thermostat_status().unwrap().state,
            RoomHeatState::WaitingForSensor
        );
        controller.sleep_complete();
        let restart = settled + ROOM_RESTART_DWELL;
        controller.update_room_thermostat(true, Some(20_000), restart);
        controller.update_room_thermostat(true, None, restart + Duration::from_secs(59));
        controller.update_room_thermostat(true, Some(20_000), restart + ROOM_RESTART_DWELL);
        assert_eq!(controller.state(), CurtailmentState::Sleeping);
        controller.update_room_thermostat(true, Some(20_000), restart + ROOM_RESTART_DWELL * 2);
        assert_eq!(controller.state(), CurtailmentState::Waking);
    }

    #[test]
    fn room_thermostat_rejects_stale_dwell_and_preserves_other_sleep_holds() {
        let now = Instant::now();
        let mut controller = CurtailmentController::new();
        controller.enable_room_thermostat();
        controller.set_room_target(Some(21_000)).unwrap();
        controller.request_sleep(CurtailmentOwner::OffGrid);
        controller.sleep_complete();
        controller.update_room_thermostat(true, Some(20_000), now);
        controller.update_room_thermostat(true, Some(20_900), now + Duration::from_secs(59));
        let resumed = now + ROOM_RESTART_DWELL;
        controller.update_room_thermostat(true, Some(20_000), resumed);
        assert!(controller
            .holds()
            .contains(&CurtailmentOwner::RoomThermostat));
        controller.update_room_thermostat(true, Some(20_000), resumed + ROOM_RESTART_DWELL);
        assert_eq!(controller.state(), CurtailmentState::Sleeping);
        assert_eq!(
            controller.holds(),
            &BTreeSet::from([CurtailmentOwner::OffGrid])
        );
        controller.update_room_thermostat(true, Some(21_000), resumed + ROOM_RESTART_DWELL);
        assert_eq!(
            controller.room_thermostat_status().unwrap().state,
            RoomHeatState::AtTarget
        );
        controller.set_room_target(None).unwrap();
        assert_eq!(
            controller.holds(),
            &BTreeSet::from([CurtailmentOwner::OffGrid])
        );
    }
    use dcentrald_api_types::thermal_model::FanMode;

    #[test]
    fn a_wake_only_releases_its_own_hold() {
        use CurtailmentOwner::*;

        let mut controller = CurtailmentController::new();
        assert!(controller.request_sleep(OffGrid));
        assert!(!controller.request_sleep(Solar));
        controller.sleep_complete();
        assert!(!controller.enter_sleep());
        assert!(!controller.request_sleep(Schedule));

        assert!(!controller.release_sleep(Schedule));
        assert!(!controller.release_sleep(Solar));
        assert!(!controller.release_sleep(Solar));
        assert!(!controller.wake());
        assert_eq!(controller.state(), CurtailmentState::Sleeping);
        assert_eq!(controller.holds(), &BTreeSet::from([OffGrid]));
        assert!(controller.release_sleep(OffGrid));
        assert_eq!(controller.state(), CurtailmentState::Waking);
    }

    #[test]
    fn a_release_during_sleep_entry_waits_for_power_down() {
        let mut controller = CurtailmentController::new();
        let source = CurtailmentOwner::OffGrid;
        let gate = controller.dispatch_gate();
        let commit = || -> Result<Option<u8>, ()> { Ok(Some(7)) };
        assert_eq!(gate.with_work_commit(commit), Ok(Some(7)));
        assert!(controller.request_sleep(source));
        assert_eq!(gate.with_work_commit(commit), Ok(None));
        assert!(!gate.with_confirmed_sleep(|| panic!("pending cut published sleep")));
        assert!(!controller.release_sleep(source));
        assert_eq!(controller.state(), CurtailmentState::EnteringSleep);
        controller.sleep_complete();
        assert_eq!(controller.state(), CurtailmentState::Waking);
        assert_eq!(gate.with_work_commit(commit), Ok(None));
        controller.wake_failed();
        assert_eq!(controller.state(), CurtailmentState::EnteringSleep);
        assert_eq!(gate.with_work_commit(commit), Ok(None));
        controller.sleep_complete();
        controller.wake_complete();
        assert_eq!(gate.with_work_commit(commit), Ok(Some(7)));
    }

    #[test]
    fn a_new_hold_supersedes_an_in_progress_wake() {
        let mut controller = CurtailmentController::new();
        controller.enter_sleep();
        controller.sleep_complete();
        let gate = controller.dispatch_gate();
        let mut snapshots = 0;
        assert!(gate.with_confirmed_sleep(|| snapshots += 1));
        assert!(controller.wake());
        assert!(!gate.with_confirmed_sleep(|| snapshots += 1));
        assert_eq!(snapshots, 1);
        assert!(controller.request_sleep(CurtailmentOwner::Solar));
        controller.wake_complete();
        assert_eq!(controller.state(), CurtailmentState::EnteringSleep);
        controller.sleep_complete();
        assert_eq!(controller.state(), CurtailmentState::Sleeping);
        assert!(!controller.wake());
    }

    /// THERM-2 (safety pin): the curtailment sleep fan PWM must stay within the
    /// load-bearing PWM-30 home cap. `sleep_fan_pwm` (default 25) is commanded
    /// while the boards are de-energized in sleep mode (~25W); if it ever drifted
    /// above the home cap it would blast fans on a quiet home unit — a direct
    ///  /  regression.
    ///
    /// The cap is sourced HAL-free from `FanMode::Home.max_pwm()` (== 30, the
    /// canonical home cap mirrored by `dcentrald_hal::fan::PWM_SAFETY_MAX`) so
    /// this test compiles and runs on any host (the `hal` feature is Unix-only).
    #[test]
    fn sleep_fan_pwm_never_exceeds_home_pwm30_cap() {
        const HOME_CAP_PWM: u8 = 30;
        // Pin the cap source so a silent change to FanMode::Home is caught here.
        assert_eq!(
            FanMode::Home.max_pwm(),
            HOME_CAP_PWM,
            "FanMode::Home cap must be the load-bearing PWM-30 home cap"
        );

        let controller = CurtailmentController::new();
        assert!(
            controller.sleep_fan_pwm() <= HOME_CAP_PWM,
            "curtailment sleep_fan_pwm ({}) exceeds the PWM-30 home cap ({}) — \
              /  regression",
            controller.sleep_fan_pwm(),
            HOME_CAP_PWM,
        );
        // Default() must carry the same safe value (it delegates to new()).
        assert!(CurtailmentController::default().sleep_fan_pwm() <= HOME_CAP_PWM);
    }

    /// The sleep PWM the controller reports must never change as the curtailment
    /// FSM walks the full sleep/wake cycle — the cap holds in every state, so no
    /// transition can leak a higher fan command on the sleep path.
    #[test]
    fn sleep_fan_pwm_stays_capped_across_every_curtailment_state() {
        const HOME_CAP_PWM: u8 = 30;
        let mut controller = CurtailmentController::new();

        let assert_capped = |c: &CurtailmentController| {
            assert!(
                c.sleep_fan_pwm() <= HOME_CAP_PWM,
                "sleep_fan_pwm ({}) leaked above the PWM-30 cap in state {:?}",
                c.sleep_fan_pwm(),
                c.state(),
            );
        };

        assert_eq!(controller.state(), CurtailmentState::Active);
        assert_capped(&controller);

        assert!(controller.enter_sleep());
        assert_eq!(controller.state(), CurtailmentState::EnteringSleep);
        assert_capped(&controller);

        controller.sleep_complete();
        assert_eq!(controller.state(), CurtailmentState::Sleeping);
        assert_capped(&controller);

        assert!(controller.wake());
        assert_eq!(controller.state(), CurtailmentState::Waking);
        assert_capped(&controller);

        controller.wake_complete();
        assert_eq!(controller.state(), CurtailmentState::Active);
        assert_capped(&controller);
    }

    #[test]
    fn sleep_controller_has_no_float_sensor_surface() {
        let source = include_str!("curtailment.rs");
        let token32 = ["f", "32"].concat();
        let token64 = ["f", "64"].concat();
        assert!(
            !source.contains(&token32) && !source.contains(&token64),
            "curtailment is an integer PWM/state controller; introducing a float input requires a non-finite safety test"
        );
    }
}

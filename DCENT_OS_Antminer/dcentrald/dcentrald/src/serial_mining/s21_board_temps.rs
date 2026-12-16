//! Publish live per-slot LM75 board temperatures across all populated Amlogic
//! NoPic models and slots (S21, S21 Pro, S21 XP, S19 XP, S19j XP, S19k, S19j Pro A/Plus).

use std::time::Instant;

use dcentrald_api::s21_board_temps::S21BoardTemperatureSample;
use dcentrald_hal::platform::amlogic::{
    s21_psu::HEARTBEAT_INTERVAL, AmlogicNoPicProfile, AmlogicTemperaturePosition,
    AmlogicTemperatureSnapshot,
};
use tokio::sync::watch;

use super::FAN_IO_DEADLINE;

type Readback = Option<S21BoardTemperatureSample>;

pub(super) struct Publisher(Option<watch::Sender<Readback>>);

impl Publisher {
    pub(super) fn new(verified_connector: bool) -> (Self, Option<watch::Receiver<Readback>>) {
        if verified_connector {
            let (sender, receiver) = watch::channel(None);
            (Self(Some(sender)), Some(receiver))
        } else {
            (Self(None), None)
        }
    }

    pub(super) fn publish(&self, snapshot: &AmlogicTemperatureSnapshot, acquired_at: Instant) {
        if let Some(sender) = &self.0 {
            let sample = project(
                snapshot.required_coverage().required_slots(),
                snapshot.readings().iter().copied().map(|reading| {
                    let endpoint = reading.endpoint();
                    (
                        endpoint.slot(),
                        endpoint.address(),
                        endpoint.position(),
                        reading.celsius(),
                    )
                }),
                acquired_at,
            );
            sender.send_replace(sample);
        }
    }

    pub(super) fn clear(&self) {
        if let Some(sender) = &self.0 {
            sender.send_if_modified(|sample| sample.take().is_some());
        }
    }
}

pub(super) fn verified_connector(
    _profile: AmlogicNoPicProfile,
    slots: [bool; 3],
    board_names: [Option<&str>; 3],
) -> bool {
    let mut any_populated = false;
    for slot in 0..3 {
        if slots[slot] {
            any_populated = true;
            let named = board_names[slot]
                .map(str::trim)
                .is_some_and(|name| !name.is_empty());
            if !named {
                return false;
            }
        }
    }
    any_populated
}

/// Extract the hottest finite LM75 board reading per populated physical slot (`0..3`).
/// Unpowered / non-required slots always remain `None`.
pub(super) fn per_slot_hottest_temps(snapshot: &AmlogicTemperatureSnapshot) -> [Option<f32>; 3] {
    let required = snapshot.required_coverage().required_slots();
    let mut hottest: [Option<f32>; 3] = [None; 3];
    for reading in snapshot.readings().iter().copied() {
        let slot = usize::from(reading.endpoint().slot());
        let celsius = reading.celsius();
        if slot >= 3 || !required[slot] || !celsius.is_finite() {
            continue;
        }
        hottest[slot] = Some(match hottest[slot] {
            Some(prev) => prev.max(celsius),
            None => celsius,
        });
    }
    hottest
}

fn project(
    required_slots: [bool; 3],
    readings: impl Iterator<Item = (u8, u8, AmlogicTemperaturePosition, f32)>,
    acquired_at: Instant,
) -> Readback {
    let preferred_slot = S21BoardTemperatureSample::SLOT;
    let mut preferred_inlet_c: Option<f32> = None;
    let mut preferred_outlet_c: Option<f32> = None;
    let mut any_inlet_c: Option<f32> = None;
    let mut any_outlet_c: Option<f32> = None;

    for (physical_slot, address, position, celsius) in readings {
        let slot_idx = usize::from(physical_slot);
        if slot_idx >= 3 || !required_slots[slot_idx] || !celsius.is_finite() {
            continue;
        }
        // Only accept valid LM75 7-bit I2C addresses (0x48..=0x4F).
        if !(0x48..=0x4f).contains(&address) {
            continue;
        }
        // Preserve the exact retained S21 BHB68606 connector-2 preference
        // (0x49 inlet / 0x4d outlet) when present, while also supporting every
        // populated slot (0..2) and Amlogic model's LM75 inlet/outlet pair.
        if physical_slot == preferred_slot {
            match (address, position) {
                (0x49, AmlogicTemperaturePosition::Inlet) => preferred_inlet_c = Some(celsius),
                (0x4d, AmlogicTemperaturePosition::Outlet) => preferred_outlet_c = Some(celsius),
                _ => {}
            }
        }
        match position {
            AmlogicTemperaturePosition::Inlet => {
                any_inlet_c = Some(any_inlet_c.map_or(celsius, |prev| prev.max(celsius)));
            }
            AmlogicTemperaturePosition::Outlet => {
                any_outlet_c = Some(any_outlet_c.map_or(celsius, |prev| prev.max(celsius)));
            }
        }
    }

    let inlet_c = preferred_inlet_c.or(any_inlet_c);
    let outlet_c = preferred_outlet_c.or(any_outlet_c);
    S21BoardTemperatureSample::new(
        acquired_at,
        HEARTBEAT_INTERVAL + FAN_IO_DEADLINE,
        inlet_c,
        outlet_c,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use AmlogicTemperaturePosition::{Inlet, Outlet};

    #[test]
    fn s21_temps_identity_scopes_the_model_and_physical_connector() {
        // S21 2-board / 3-board (BHB68603 / BHB68606), S21 Pro, S21 XP,
        // S19 XP, S19j XP, and S19k all publish when populated slots are named.
        assert!(verified_connector(
            AmlogicNoPicProfile::S21,
            [true, true, false],
            [Some("BHB68603"), Some("BHB68606"), None]
        ));
        assert!(verified_connector(
            AmlogicNoPicProfile::S21,
            [true, true, true],
            [Some("BHB68603"), Some("BHB68603"), Some("BHB68603")]
        ));
        assert!(verified_connector(
            AmlogicNoPicProfile::S21Pro,
            [false, true, false],
            [None, Some("BHB68701"), None]
        ));
        assert!(verified_connector(
            AmlogicNoPicProfile::S21Xp,
            [true, true, true],
            [Some("BHB68703"), Some("BHB68703"), Some("BHB68703")]
        ));
        assert!(verified_connector(
            AmlogicNoPicProfile::S19Xp,
            [true, true, true],
            [Some("BHB56801"), Some("BHB56801"), Some("BHB56801")]
        ));
        assert!(verified_connector(
            AmlogicNoPicProfile::S19jXp,
            [true, false, false],
            [Some("BHB56804"), None, None]
        ));
        // Unpopulated chassis or populated slot lacking verified factory identity stays refused.
        assert!(!verified_connector(
            AmlogicNoPicProfile::S21,
            [false, false, false],
            [None, None, None]
        ));
        assert!(!verified_connector(
            AmlogicNoPicProfile::S21,
            [true, false, false],
            [None, Some("BHB68606"), None]
        ));
        assert!(!verified_connector(
            AmlogicNoPicProfile::S21Pro,
            [true, true, false],
            [Some("BHB68701"), Some("   "), None]
        ));
    }

    #[test]
    fn s21_temps_rejects_unpowered_slots_and_unwitnessed_roles() {
        let witnessed = [(1, 0x49, Inlet, 42.0), (1, 0x4d, Outlet, 55.5)];
        let multi_slot = [
            (0, 0x48, Inlet, 39.0),
            (0, 0x4c, Outlet, 58.0),
            (2, 0x4a, Inlet, 44.0),
            (2, 0x4e, Outlet, 61.5),
        ];
        let invalid_addr_and_nan = [
            (0, 0x50, Inlet, 45.0),
            (1, 0x49, Inlet, f32::NAN),
            (2, 0x4d, Outlet, f32::INFINITY),
        ];
        let now = Instant::now();
        assert!(project([false, true, false], witnessed.into_iter(), now).is_some());
        assert!(project([false, true, false], witnessed.into_iter().take(1), now).is_some());
        // Multi-slot readings publish when their slots are powered/required.
        assert!(project([true, false, true], multi_slot.into_iter(), now).is_some());
        // Unpowered slots, out-of-range I2C addresses, non-finite values, and empty streams stay rejected.
        assert!(project([true, false, false], witnessed.into_iter(), now).is_none());
        assert!(project([false, true, false], multi_slot.into_iter(), now).is_none());
        assert!(project([true, true, true], invalid_addr_and_nan.into_iter(), now).is_none());
        assert!(project([false, true, false], std::iter::empty(), now).is_none());
    }
}

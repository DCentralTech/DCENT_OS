//! Time-of-use power scheduling (DPS — Dynamic Power Scheduling).
//!
//! Users configure electricity rate schedules by hour of day. The autotuner
//! automatically adjusts the power target per time slot, running at maximum
//! hashrate during cheap hours and throttling during expensive hours.
//!
//! The power-target owner applies reductions promptly and spaces increases
//! using the configured ramp interval and its existing power step size.

use serde::{Deserialize, Serialize};

/// A single time slot in the power schedule.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PowerSlot {
    /// Sunday 0 through Saturday 6. Absent means every day.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub day: Option<u8>,
    /// Start hour (0-23, local time).
    pub start_hour: u8,
    /// End hour (0-24, local time). If end < start, wraps midnight.
    pub end_hour: u8,
    /// Power cap for this slot (watts). 0 leaves the operator target in effect.
    pub target_watts: u32,
    /// Optional label for this slot (e.g., "off-peak", "peak", "super-off-peak").
    #[serde(default)]
    pub label: String,
    /// Rate used by the dashboard's planning estimate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_per_kwh: Option<f64>,
}

/// Power schedule configuration.
///
/// Defines time-of-use electricity rate windows with per-slot power targets.
/// The autotuner checks the schedule every 60 seconds and adjusts power target
/// accordingly.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PowerSchedule {
    /// Whether scheduling is enabled.
    #[serde(default)]
    pub enabled: bool,
    /// Time slots defining power targets by hour.
    #[serde(default)]
    pub slots: Vec<PowerSlot>,
    /// Minimum interval between upward power steps, in seconds. Default: 60.
    #[serde(default = "default_ramp_duration")]
    pub ramp_duration_s: u32,
    /// Timezone offset from UTC in hours (e.g., -5 for EST, -4 for EDT).
    ///
    /// Slot hours are specified in LOCAL time. This offset converts UTC
    /// system clock to local time for slot matching. Without this, a
    /// "22:00 off-peak" slot would fire at 3-4 AM local time in Quebec.
    /// Default: 0 (UTC). Range: [-12, 14].
    #[serde(default)]
    pub timezone_offset_hours: i8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone_offset_minutes: Option<i16>,
}

fn default_ramp_duration() -> u32 {
    60
}

impl Default for PowerSchedule {
    fn default() -> Self {
        Self {
            enabled: false,
            slots: Vec::new(),
            ramp_duration_s: default_ramp_duration(),
            timezone_offset_hours: 0,
            timezone_offset_minutes: None,
        }
    }
}

impl PowerSchedule {
    /// Get the power target for the current time.
    ///
    /// Returns the `target_watts` from the matching slot, or None if no slot
    /// matches (use default/max hashrate).
    pub fn current_target_watts(&self) -> Option<u32> {
        self.current_slot().map(|slot| slot.target_watts)
    }

    pub fn current_slot(&self) -> Option<&PowerSlot> {
        if !self.enabled || self.slots.is_empty() {
            return None;
        }

        let utc_seconds = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs();
        let (day, hour) = self.local_day_hour(utc_seconds);
        self.slot_for_day_hour(day, hour)
    }

    pub fn local_day_hour(&self, utc_seconds: u64) -> (u8, u8) {
        let offset_minutes = self
            .timezone_offset_minutes
            .unwrap_or(i16::from(self.timezone_offset_hours) * 60);
        // 1970-01-01 was Thursday. Modulo the week before applying the offset.
        let local = ((utc_seconds % 604_800) as i64 + 4 * 86_400 + i64::from(offset_minutes) * 60)
            .rem_euclid(604_800);
        ((local / 86_400) as u8, ((local % 86_400) / 3_600) as u8)
    }

    /// Get the power target for a specific hour (0-23).
    pub fn target_for_hour(&self, hour: u8) -> Option<u32> {
        self.target_for_day_hour(0, hour)
    }

    pub fn target_for_day_hour(&self, day: u8, hour: u8) -> Option<u32> {
        self.slot_for_day_hour(day, hour)
            .map(|slot| slot.target_watts)
    }

    pub fn slot_for_day_hour(&self, day: u8, hour: u8) -> Option<&PowerSlot> {
        if day > 6 || hour > 23 {
            return None;
        }
        self.slots
            .iter()
            .find(|slot| slot_contains(slot, day, hour))
    }

    /// Validate the schedule configuration.
    pub fn validate(&self) -> std::result::Result<(), String> {
        if self.slots.len() > 168 {
            return Err("a TOU schedule supports at most 168 slots".to_string());
        }
        for (i, slot) in self.slots.iter().enumerate() {
            if slot.day.is_some_and(|day| day > 6) {
                return Err(format!(
                    "Slot {i} day must be Sunday (0) through Saturday (6)"
                ));
            }
            if slot.start_hour > 23 {
                return Err(format!("Slot {} start_hour {} > 23", i, slot.start_hour));
            }
            if slot.end_hour > 24 {
                return Err(format!("Slot {} end_hour {} > 24", i, slot.end_hour));
            }
            if slot.start_hour == slot.end_hour && slot.start_hour != 0 {
                return Err(format!("Slot {i} has equal start and end hours"));
            }
            if slot.target_watts != 0
                && !(200..=crate::config::ABSOLUTE_MAX_WATTS).contains(&slot.target_watts)
            {
                return Err(format!(
                    "Slot {i} target_watts must be 0 or between 200 and {} watts",
                    crate::config::ABSOLUTE_MAX_WATTS
                ));
            }
            if slot
                .rate_per_kwh
                .is_some_and(|rate| !rate.is_finite() || !(0.0..=10.0).contains(&rate))
            {
                return Err(format!("Slot {i} rate_per_kwh must be between 0 and 10"));
            }
        }
        if self.ramp_duration_s > 300 {
            return Err(format!(
                "ramp_duration_s {} exceeds max 300s",
                self.ramp_duration_s
            ));
        }
        if self.timezone_offset_hours < -12 || self.timezone_offset_hours > 14 {
            return Err(format!(
                "timezone_offset_hours {} out of range [-12, 14]",
                self.timezone_offset_hours,
            ));
        }
        if self
            .timezone_offset_minutes
            .is_some_and(|offset| !(-720..=840).contains(&offset))
        {
            return Err("timezone_offset_minutes must be between -720 and 840".to_string());
        }
        for day in 0..7 {
            for hour in 0..24 {
                if self
                    .slots
                    .iter()
                    .filter(|slot| slot_contains(slot, day, hour))
                    .take(2)
                    .count()
                    > 1
                {
                    return Err(format!("Overlapping slots at day {day}, hour {hour}"));
                }
            }
        }
        Ok(())
    }
}

fn slot_contains(slot: &PowerSlot, day: u8, hour: u8) -> bool {
    let start_day = if slot.end_hour < slot.start_hour && hour < slot.end_hour {
        (day + 6) % 7
    } else {
        day
    };
    slot.day
        .is_none_or(|assigned_day| assigned_day == start_day)
        && slot_contains_hour(slot.start_hour, slot.end_hour, hour)
}

/// Check if an hour falls within a slot (handles midnight wrap).
fn slot_contains_hour(start: u8, end: u8, hour: u8) -> bool {
    if start == 0 && end == 0 {
        hour < 24 // legacy full-day schedule emitted by the dashboard
    } else if start <= end {
        // Normal range: e.g., 8-16
        hour >= start && hour < end
    } else {
        // Wraps midnight: e.g., 22-6 means 22,23,0,1,2,3,4,5
        hour >= start || hour < end
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_slot_contains_hour_normal() {
        // 8:00 - 16:00
        assert!(slot_contains_hour(8, 16, 8));
        assert!(slot_contains_hour(8, 16, 12));
        assert!(slot_contains_hour(8, 16, 15));
        assert!(!slot_contains_hour(8, 16, 16)); // end is exclusive
        assert!(!slot_contains_hour(8, 16, 7));
        assert!(!slot_contains_hour(8, 16, 20));
    }

    #[test]
    fn test_slot_contains_hour_midnight_wrap() {
        // 22:00 - 06:00 (overnight)
        assert!(slot_contains_hour(22, 6, 22));
        assert!(slot_contains_hour(22, 6, 23));
        assert!(slot_contains_hour(22, 6, 0));
        assert!(slot_contains_hour(22, 6, 3));
        assert!(slot_contains_hour(22, 6, 5));
        assert!(!slot_contains_hour(22, 6, 6)); // end is exclusive
        assert!(!slot_contains_hour(22, 6, 12));
        assert!(!slot_contains_hour(22, 6, 21));
    }

    #[test]
    fn test_schedule_target_for_hour() {
        let schedule = PowerSchedule {
            enabled: true,
            slots: vec![
                PowerSlot {
                    day: None,
                    start_hour: 22,
                    end_hour: 6,
                    target_watts: 0, // max hashrate overnight
                    label: "off-peak".to_string(),
                    rate_per_kwh: None,
                },
                PowerSlot {
                    day: None,
                    start_hour: 6,
                    end_hour: 14,
                    target_watts: 800, // mid-peak
                    label: "mid-peak".to_string(),
                    rate_per_kwh: None,
                },
                PowerSlot {
                    day: None,
                    start_hour: 14,
                    end_hour: 22,
                    target_watts: 400, // peak — throttle hard
                    label: "peak".to_string(),
                    rate_per_kwh: None,
                },
            ],
            ramp_duration_s: 60,
            timezone_offset_hours: 0,
            timezone_offset_minutes: None,
        };

        assert_eq!(schedule.target_for_hour(0), Some(0));
        assert_eq!(schedule.target_for_hour(3), Some(0));
        assert_eq!(schedule.target_for_hour(8), Some(800));
        assert_eq!(schedule.target_for_hour(15), Some(400));
        assert_eq!(schedule.target_for_hour(23), Some(0));
    }

    #[test]
    fn test_schedule_disabled() {
        let schedule = PowerSchedule {
            enabled: false,
            slots: vec![PowerSlot {
                day: None,
                start_hour: 0,
                end_hour: 24,
                target_watts: 400,
                label: String::new(),
                rate_per_kwh: None,
            }],
            ramp_duration_s: 60,
            timezone_offset_hours: 0,
            timezone_offset_minutes: None,
        };
        assert_eq!(schedule.current_target_watts(), None);
    }

    #[test]
    fn test_schedule_empty_slots() {
        let schedule = PowerSchedule {
            enabled: true,
            slots: vec![],
            ramp_duration_s: 60,
            timezone_offset_hours: 0,
            timezone_offset_minutes: None,
        };
        assert_eq!(schedule.current_target_watts(), None);
    }

    #[test]
    fn test_schedule_validation() {
        let mut schedule = PowerSchedule::default();
        assert!(schedule.validate().is_ok());

        schedule.slots.push(PowerSlot {
            day: None,
            start_hour: 25,
            end_hour: 6,
            target_watts: 0,
            label: String::new(),
            rate_per_kwh: None,
        });
        assert!(schedule.validate().is_err());

        schedule.slots.clear();
        schedule.ramp_duration_s = 600;
        assert!(schedule.validate().is_err());
    }

    #[test]
    fn weekly_schedule_round_trips_full_days_and_quarter_hour_offsets() {
        let schedule: PowerSchedule = toml::from_str(
            r#"
enabled = true
timezone_offset_minutes = 345
[[slots]]
day = 0
start_hour = 0
end_hour = 24
target_watts = 700
label = "weekend"
rate_per_kwh = 0.07
[[slots]]
day = 1
start_hour = 22
end_hour = 6
target_watts = 300
"#,
        )
        .unwrap();
        let schedule: PowerSchedule = toml::from_str(&toml::to_string(&schedule).unwrap()).unwrap();
        assert!(schedule.validate().is_ok());
        for hour in 0..24 {
            assert_eq!(schedule.target_for_day_hour(0, hour), Some(700));
        }
        assert_eq!(schedule.target_for_day_hour(1, 21), None);
        assert_eq!(schedule.target_for_day_hour(1, 22), Some(300));
        assert_eq!(schedule.target_for_day_hour(2, 5), Some(300));
        assert_eq!(schedule.target_for_day_hour(2, 6), None);
        assert_eq!(schedule.local_day_hour(18 * 3600 + 15 * 60), (5, 0));
        assert!(slot_contains_hour(0, 0, 23));
    }

    #[test]
    fn wp38_schedule_cap_matches_editor_domain() {
        for (watts, should_accept) in [
            (0u32, true),
            (1, false),
            (199, false),
            (200, true),
            (1800, true),
            (1801, false),
        ] {
            let schedule = PowerSchedule {
                enabled: true,
                slots: vec![PowerSlot {
                    day: Some(1),
                    start_hour: 11,
                    end_hour: 17,
                    target_watts: watts,
                    label: "on-peak".to_string(),
                    rate_per_kwh: Some(0.18),
                }],
                ramp_duration_s: 60,
                timezone_offset_hours: -5,
                timezone_offset_minutes: Some(-300),
            };
            assert_eq!(
                schedule.validate().is_ok(),
                should_accept,
                "target_watts={watts} acceptance mismatch"
            );
        }
    }
}

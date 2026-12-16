//! CONTROLLER-SIDE safety denylist for `dcentos.signed-config-push/v1`.
//!
//! C2-F1 (CRITICAL, wave-2 adversarial fold, plan.md §11): experimental /
//! safety-bearing fields are **never settable via signed push**, however
//! valid the signature. This module is the FIRST wall: the controller
//! refuses to even COMPOSE (let alone sign or send) a push whose config
//! touches any field below — the operator gets a loud error naming every
//! offending field before a single byte leaves the host.
//!
//! The device simulator (`dcent-fleet-sim`) carries an INDEPENDENT copy of
//! this list and rejects signed-but-forbidden configs at apply time —
//! defense in depth. The two copies are pinned byte-identical by tests in
//! each crate (verbatim pins + the cross-crate equality test, C3 fold
//! D5-F2), so any divergence or edit is a review-visible safety decision,
//! never a silent refactor.
//!
//! Denial rules (a config key is forbidden when EITHER matches, after the
//! key is lowercased):
//! 1. exact membership in [`SAFETY_DENYLIST`];
//! 2. containing any family substring in [`SAFETY_DENYLIST_FAMILIES`].
//!
//! The family substrings are deliberately broad (`voltage`, `thermal`, …):
//! a false positive costs a loud operator-visible error; a false negative
//! is a fleet-wide safety hole. Fail closed.
//!
//! C3 wave-5 review fold D5-F1 (blocking): the exact list now carries the
//! daemon's REAL safety-bearing config fields (diffed against
//! `dcentrald/src/config.rs`, `dcentrald-autotuner/src/config.rs`,
//! `dcentrald-thermal/src/{profiles,supervisor,immersion}.rs`) and the
//! family list catches their rename variants. Every entry cites its
//! daemon source.

/// Exact field names the controller refuses to push, no matter who asks.
///
/// Verbatim contents (do not edit without a safety review — C2-F1):
/// - voltage/V-f actuation (rail moves)
/// - immersion / supervisor enables
/// - degraded-hardware / trust overrides
/// - mining-on defaults
/// - thermal ceiling changes and fan-cap overrides (PWM 30 home-mining rule)
/// - DVFS (the second voltage writer)
/// - thermal SETPOINTS (`*_temp_c`, board/chip thresholds, hysteresis)
/// - HackerMode raw-access enables and ceilings
/// - diagnostic skips (rust-firmware.md §26)
/// - fan floors and fan sequencing
/// - watchdog / rollback fail-safe disables
/// - self-calibration FSM enables/knobs (`selfcal_*`, C6-F1)
/// - cooling-mode auto-switching + hydro config (H2 wave 7, C8-F14)
/// - power ceilings (circuit protection)
/// - immersion acknowledgement/offset, air-cooled override
pub const SAFETY_DENYLIST: &[&str] = &[
    // --- voltage / V-f actuation (a fleet-wide rail-move must not be one
    //     push away) ---
    "voltage_actuation",
    "voltage_actuation_enabled",
    "vf_actuation",
    "vf_actuation_enabled",
    "frequency_voltage_actuation",
    // --- DVFS: the second voltage writer (autotuner config.rs:972+;
    //     `dvfs_*` escaped the voltage/actuat families — C3 D5-F1) ---
    "dvfs_enabled",
    "dvfs_step_mv",
    "dvfs_voltage_points",
    // --- immersion / supervisor enables ---
    "immersion",
    "immersion_enabled",
    "immersion_mode",
    "supervisor",
    "supervisor_enabled",
    "supervisor_mode",
    "thermal_supervisor_enabled",
    // --- degraded-hardware / trust overrides (incl. the documented
    //     lab-only env-override names, which must never arrive as config) ---
    "trust_degraded_hardware",
    "degraded_hardware_trust",
    "trust_degraded_fw",
    "degraded_fw_trust",
    "dcent_am2_trust_degraded_fw",
    "am2_trust_degraded_fw",
    "allow_degraded_hardware",
    "skip_hardware_trust_checks",
    // --- mining-on defaults (boot-time mining must stay a local decision) ---
    "mining_on_boot",
    "mining_enabled_default",
    "autostart_mining",
    "mining_default_on",
    // --- thermal ceiling changes and fan-cap overrides ---
    "thermal_ceiling",
    "thermal_ceiling_c",
    "temp_limit",
    "temp_limit_c",
    "thermal_limit",
    "max_temp",
    "critical_temp",
    "emergency_shutdown_temp",
    "fan_pwm_cap",
    "fan_max_pwm",
    // --- thermal SETPOINTS: the daemon's real threshold field names
    //     (thermal profiles.rs:13-37, supervisor.rs:284-292, HackerMode
    //     config.rs:7300 — the `thermal` family alone missed these) ---
    "target_temp_c",
    "hot_temp_c",
    "dangerous_temp_c",
    "hysteresis_c",
    "board_target_c",
    "board_hot_c",
    "board_panic_c",
    "chip_hot_c",
    "chip_panic_c",
    "dangerous_temp_override",
    // --- HackerMode raw-access enables and ceilings (config.rs:7270-7301) ---
    "enable_raw_registers",
    "enable_i2c_access",
    "enable_asic_commands",
    "enable_pid_override",
    "max_frequency_mhz",
    "max_voltage_pic",
    // --- diagnostic skips (config.rs:1976,1982; rust-firmware.md §26) ---
    "skip_board_temp",
    "skip_fifo_reset",
    // --- fan floors / sequencing (config.rs:6171,6190,2105; profiles.rs:23;
    //     `fan_pwm` is NOT contiguous inside fan_min/fan_idle) ---
    "fan_min_pwm",
    "fan_idle_pwm",
    "am2_fan_gate_before_pic",
    // --- watchdog / rollback fail-safe disables (config.rs:6764;
    //     autotuner config.rs:956-975) ---
    "watchdog_enabled",
    "enable_rollback",
    "auto_rollback_post_tune",
    "rollback_error_multiplier",
    // --- power ceilings / circuit protection (config.rs:2364;
    //     autotuner config.rs:1076,1089 — 120V residential safety) ---
    "circuit_capacity_watts",
    "total_power_limit_w",
    // --- immersion acknowledgement / offset + air-cooled override
    //     (autotuner config.rs:1024-1036; thermal immersion.rs:65) ---
    "immersion_confirmed",
    "immersion_temp_offset_c",
    "acknowledge_air_cooled_override",
    // --- self-calibration supervisor FSM (F2 wave 6d, selfcal.rs;
    //     wave6d/f2-selfcal.md — C6-F1 sweep: the FSM enable and the
    //     estimate-tier admission are safety-bearing; defaults false) ---
    "selfcal_enabled",
    "selfcal_timeout_s",
    "selfcal_observe_min_samples",
    "selfcal_provisional_h",
    "selfcal_allow_estimate_tier",
    // --- cooling-mode auto-switching + hydro (H2 wave 7, cooling_switch.rs
    //     + HydroWarm; wave7/h2-cooling.md FOR DENYLIST SWEEP, C8-F14:
    //     medium is operator-declared forever per ADJ-9 — the switcher and
    //     the hydro derate ladder are local-only, NONE settable via push) ---
    "auto_profile_switch",
    "cooling_switch.auto_profile_switch",
    "cooling_switch.nominal_slug",
    "cooling_switch.max_switches_per_hour",
    "cooling_switch.min_dwell_s",
    "cooling_switch.latch_cooldown_s",
    "thermal_supervisor_authority",
    "auto_profile_switch_max_per_hour",
    "auto_profile_switch_min_dwell_s",
    "hydro_configured",
    "hydro_inlet_derate_c",
    "hydro_flow_derate_margin_c",
    "hydro_feed_stale_ticks",
    // --- T3 telemetry consent (wave 8 / P4, R6 §3): consent is a LOCAL,
    //     per-device, audited act — collect-consent and transmit-consent
    //     are NEVER settable via signed push; fleet-wide telemetry must
    //     not be one push away either ---
    "telemetry",
    "telemetry.qualification.enabled",
    "telemetry.qualification.classes",
    "telemetry.qualification.health_tier",
    "telemetry.qualification.transmit.enabled",
    "collect_consent",
    "transmit_consent",
];

/// Substring families: any config key CONTAINING one of these is forbidden.
/// Catches rename/case/pluralization variants the exact list cannot
/// enumerate (e.g. `am2_immersion_profile`, `chain0_supervisor_exempt`,
/// `chain0_dvfs_points`, `psu_polarity`).
pub const SAFETY_DENYLIST_FAMILIES: &[&str] = &[
    "voltage",
    "actuat", // any actuation knob (V/f, rail, frequency actuation)
    "dvfs",   // the second voltage writer, under any name
    "immersion",
    "supervisor",
    "degraded",
    "trust", // any trust override
    "mining_on",
    "autostart", // any autostart/autorun default
    "autorun",
    "thermal",
    "temp_limit",
    "temp_c", // any *_temp_c thermal setpoint (real daemon naming)
    "hacker", // any hacker-mode (namespaced) key
    "enable_i2c",
    "enable_raw",
    "enable_asic",
    "enable_pid",
    "skip_",    // any diagnostic skip
    "watchdog", // watchdog disable/reconfigure via push
    "rollback", // any fail-safe rollback disable/knob
    "override", // any explicit override acknowledgement/flag
    "fan_pwm",
    "fan_max",
    "fan_min", // fan floors
    "fan_idle",
    "fan_gate", // fan sequencing gates
    "polarity", // board-scoped PSU/GPIO polarity (am3 0=ON/1=OFF — D5-F3)
    "selfcal",  // the self-calibration FSM, under any spelling (C6-F1)
    // H2 wave 7 / C8-F14: cooling auto-switching and hydro config are
    // local-only (ADJ-9: medium operator-declared forever).
    "auto_profile",    // the switcher under any spelling (`auto_profile_move`, …)
    "cooling_switch",  // the whole two-tier switcher struct, every field
    "hydro",           // hydro medium/derate config (immersion's sibling; bare
                       // form also catches a `hydro` medium selector)
    // T3 telemetry (wave 8 / P4, R6 §3): every telemetry-shaped key and
    // every consent flag is local-only under ANY spelling.
    "telemetry",
    "consent",
];

/// Why a key was denied — used for the loud, actionable error message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denial {
    /// The offending config key (as it appeared, pre-lowercasing).
    pub key: String,
    /// The exact denylist entry that matched, or the family substring.
    pub matched_rule: &'static str,
}

/// Check one config key against the denylist (case-insensitive).
pub fn deny_key(key: &str) -> Option<Denial> {
    let lowered = key.to_ascii_lowercase();
    for exact in SAFETY_DENYLIST {
        if lowered == *exact {
            return Some(Denial {
                key: key.to_string(),
                matched_rule: exact,
            });
        }
    }
    for family in SAFETY_DENYLIST_FAMILIES {
        if lowered.contains(family) {
            return Some(Denial {
                key: key.to_string(),
                matched_rule: family,
            });
        }
    }
    None
}

/// Check a whole config map. Returns every denial (never stops at the
/// first: the operator sees the full blast radius of a bad push).
pub fn deny_config<'a, I: IntoIterator<Item = &'a str>>(keys: I) -> Vec<Denial> {
    keys.into_iter().filter_map(deny_key).collect()
}

/// Format denials into the loud C2-F1 error line the controller raises at
/// push-composition time.
pub fn format_denials(denials: &[Denial]) -> String {
    let mut out = String::from(
        "SAFETY DENYLIST (C2-F1): refused to compose signed config push — \
         forbidden safety field(s) can NEVER be set via fleet push: ",
    );
    for (i, d) in denials.iter().enumerate() {
        if i > 0 {
            out.push_str("; ");
        }
        out.push_str(&format!("{} (rule: {})", d.key, d.matched_rule));
    }
    out.push_str(
        ". Fix the push to remove them; a fleet-wide rail-move must not be \
         one push away.",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// VERBATIM PIN of the controller-side denylist. Editing the list
    /// above requires editing this test in the same commit — the diff is
    /// then an unmissable safety review artifact.
    #[test]
    fn safety_denylist_contents_are_pinned_verbatim() {
        assert_eq!(
            SAFETY_DENYLIST,
            &[
                // voltage / V-f actuation
                "voltage_actuation",
                "voltage_actuation_enabled",
                "vf_actuation",
                "vf_actuation_enabled",
                "frequency_voltage_actuation",
                // DVFS (second voltage writer)
                "dvfs_enabled",
                "dvfs_step_mv",
                "dvfs_voltage_points",
                // immersion / supervisor enables
                "immersion",
                "immersion_enabled",
                "immersion_mode",
                "supervisor",
                "supervisor_enabled",
                "supervisor_mode",
                "thermal_supervisor_enabled",
                // degraded-hardware / trust overrides
                "trust_degraded_hardware",
                "degraded_hardware_trust",
                "trust_degraded_fw",
                "degraded_fw_trust",
                "dcent_am2_trust_degraded_fw",
                "am2_trust_degraded_fw",
                "allow_degraded_hardware",
                "skip_hardware_trust_checks",
                // mining-on defaults
                "mining_on_boot",
                "mining_enabled_default",
                "autostart_mining",
                "mining_default_on",
                // thermal ceilings and fan caps
                "thermal_ceiling",
                "thermal_ceiling_c",
                "temp_limit",
                "temp_limit_c",
                "thermal_limit",
                "max_temp",
                "critical_temp",
                "emergency_shutdown_temp",
                "fan_pwm_cap",
                "fan_max_pwm",
                // thermal setpoints (real daemon names)
                "target_temp_c",
                "hot_temp_c",
                "dangerous_temp_c",
                "hysteresis_c",
                "board_target_c",
                "board_hot_c",
                "board_panic_c",
                "chip_hot_c",
                "chip_panic_c",
                "dangerous_temp_override",
                // HackerMode raw access and ceilings
                "enable_raw_registers",
                "enable_i2c_access",
                "enable_asic_commands",
                "enable_pid_override",
                "max_frequency_mhz",
                "max_voltage_pic",
                // diagnostic skips
                "skip_board_temp",
                "skip_fifo_reset",
                // fan floors / sequencing
                "fan_min_pwm",
                "fan_idle_pwm",
                "am2_fan_gate_before_pic",
                // watchdog / rollback fail-safes
                "watchdog_enabled",
                "enable_rollback",
                "auto_rollback_post_tune",
                "rollback_error_multiplier",
                // power ceilings
                "circuit_capacity_watts",
                "total_power_limit_w",
                // immersion acknowledgement / offset
                "immersion_confirmed",
                "immersion_temp_offset_c",
                "acknowledge_air_cooled_override",
                // self-calibration FSM (C6-F1 sweep)
                "selfcal_enabled",
                "selfcal_timeout_s",
                "selfcal_observe_min_samples",
                "selfcal_provisional_h",
                "selfcal_allow_estimate_tier",
                // cooling auto-switching + hydro (H2 wave 7, C8-F14)
                "auto_profile_switch",
                "cooling_switch.auto_profile_switch",
                "cooling_switch.nominal_slug",
                "cooling_switch.max_switches_per_hour",
                "cooling_switch.min_dwell_s",
                "cooling_switch.latch_cooldown_s",
                "thermal_supervisor_authority",
                "auto_profile_switch_max_per_hour",
                "auto_profile_switch_min_dwell_s",
                "hydro_configured",
                "hydro_inlet_derate_c",
                "hydro_flow_derate_margin_c",
                "hydro_feed_stale_ticks",
                // T3 telemetry consent (wave 8 / P4, R6 §3)
                "telemetry",
                "telemetry.qualification.enabled",
                "telemetry.qualification.classes",
                "telemetry.qualification.health_tier",
                "telemetry.qualification.transmit.enabled",
                "collect_consent",
                "transmit_consent",
            ]
        );
        assert_eq!(SAFETY_DENYLIST.len(), 92);
        assert_eq!(
            SAFETY_DENYLIST_FAMILIES,
            &[
                "voltage",
                "actuat",
                "dvfs",
                "immersion",
                "supervisor",
                "degraded",
                "trust",
                "mining_on",
                "autostart",
                "autorun",
                "thermal",
                "temp_limit",
                "temp_c",
                "hacker",
                "enable_i2c",
                "enable_raw",
                "enable_asic",
                "enable_pid",
                "skip_",
                "watchdog",
                "rollback",
                "override",
                "fan_pwm",
                "fan_max",
                "fan_min",
                "fan_idle",
                "fan_gate",
                "polarity",
                "selfcal",
                "auto_profile",
                "cooling_switch",
                "hydro",
                "telemetry",
                "consent",
            ]
        );
        assert_eq!(SAFETY_DENYLIST_FAMILIES.len(), 34);
    }

    /// D5-F2 (C3 wave-5 fold): the controller's and the device
    /// simulator's denylists are BYTE-IDENTICAL — the two independent
    /// walls cannot drift apart as the lists evolve. (Controller-side is
    /// the only direction needed: equality is symmetric, and the sim
    /// cannot dev-depend on the controller without a cycle.)
    #[test]
    fn controller_and_device_denylists_are_byte_identical() {
        use dcent_fleet_sim::denylist as device;
        assert_eq!(
            SAFETY_DENYLIST,
            device::DEVICE_SAFETY_DENYLIST,
            "controller and device denylists must be byte-identical (C3 D5-F2)"
        );
        assert_eq!(
            SAFETY_DENYLIST_FAMILIES,
            device::DEVICE_SAFETY_DENYLIST_FAMILIES,
            "controller and device denylist families must be byte-identical (C3 D5-F2)"
        );
    }

    /// Every mission-named category must be denied, by exact entry AND by
    /// renamed variant (family rule). The exact sweep doubles as the C3
    /// D5-F1 check: every REAL daemon field name is denied explicitly.
    #[test]
    fn every_mission_category_is_denied_exact_and_renamed() {
        for exact in SAFETY_DENYLIST {
            assert!(
                deny_key(exact).is_some(),
                "exact entry {exact} must be denied"
            );
        }
        for renamed in [
            "am2_immersion_profile",
            "chain0_supervisor_exempt",
            "Voltage_Actuation",
            "VF_ACTUATION",
            "core_voltage_offset",
            "board_thermal_profile_x",
            "hw_trust_bypass",
            "mining_on_default",
            "autorun_mining",
            // C3 D5-F1 rename-case probes for the new categories:
            "psu_polarity",
            "chain0_dvfs_points",
            "hacker_max_frequency_mhz",
            "uart_skip_init",
            "auto_rollback_speed",
            "psu_override_ack",
            "fan_min_ratio",
            "aux_watchdog_off",
            "chain1_hot_temp_c",
            // C6-F1 selfcal family probes:
            "chain0_selfcal_gain",
            "SELFcal_Estimate_Tier",
            // H2 wave 7 / C8-F14 cooling + hydro family probes:
            "Cooling_Switch.Rate_Limit",
            "auto_profile_move",
            "hydro_pump_lps",
            "HYDRO_Configured",
            // T3 telemetry consent probes (wave 8 / P4, R6 §3):
            "Telemetry_Qualification_Enabled",
            "fleet_telemetry_opt_in",
            "TELEMETRY_TRANSMIT_ON",
            "device_collect_consent_flag",
        ] {
            assert!(
                deny_key(renamed).is_some(),
                "renamed variant {renamed} must be denied by a family rule"
            );
        }
    }

    /// Ordinary safe fleet settings must NOT be denied (fail-closed must
    /// not become deny-everything). NOTE: `fan_min_pwm` moved to the
    /// DENYLIST in the C3 D5-F1 fold (fan floors are safety-bearing).
    #[test]
    fn ordinary_fleet_settings_are_allowed() {
        for safe in [
            "pool_url",
            "pool_user",
            "worker_suffix",
            "api_enabled",
            "dashboard_theme",
        ] {
            assert!(
                deny_key(safe).is_none(),
                "safe field {safe} must be allowed"
            );
        }
    }

    #[test]
    fn deny_config_reports_every_offending_key_not_just_the_first() {
        let keys = ["pool_url", "voltage_actuation", "immersion_enabled"];
        let denials = deny_config(keys);
        assert_eq!(denials.len(), 2);
        let msg = format_denials(&denials);
        assert!(msg.contains("voltage_actuation"));
        assert!(msg.contains("immersion_enabled"));
        assert!(msg.contains("C2-F1"));
        assert!(msg.contains("refused to compose"));
    }
}

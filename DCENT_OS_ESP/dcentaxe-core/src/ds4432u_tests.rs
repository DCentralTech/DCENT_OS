#[test]
fn ds4432u_inhibit_precedes_all_rail_owners() {
    let main = include_str!("../../dcentaxe/src/main.rs");
    let gpio = include_str!("../../dcentaxe-hal/src/gpio.rs");
    let power = include_str!("../../dcentaxe-hal/src/power.rs");
    let enable = main
        .find("if let Err(e) = gpio_ctrl.enable_buck(true)")
        .unwrap();
    assert!(
        main[..enable].contains("let mut rail_inhibited = PowerManager::requires_ds4432u_ack"),
        "boot can enable the buck before resolving the electrical risk"
    );
    assert!(
        main.find("hold ASIC reset during provisioning").unwrap()
            < main.find("provisioning::run_provisioning(").unwrap()
    );
    assert!(
        main.find("let mut rail_inhibited = PowerManager::requires_ds4432u_ack")
            .unwrap()
            < main.find("let mut gpio_ctrl =").unwrap()
    );
    let gate = main
        .find("mining_block_reason = Some(BlockReason::RailDs4432u)")
        .unwrap();
    for owner in [
        "match gpio_ctrl.enable_ldo(true)",
        "if let Err(e) = gpio_ctrl.enable_buck(true)",
        "match PowerManager::new(",
        "match gpio_ctrl.enable_buck(true)",
        "gpio_ctrl.reset_asic().expect",
    ] {
        assert!(
            gate < main.find(owner).unwrap(),
            "{owner} precedes the DS4432U decision"
        );
    }
    let binding = main.find("let mut gpio_ctrl =").unwrap();
    let preflight = &main[..binding];
    for denied in ["board_config.buck_enable_pin = -1", "board_config.ldo_enable_pin = -1"] {
        assert!(preflight.contains(denied));
    }
    for board in ["setup_board", "board_config"] {
        let polarity = main.find(&format!("PANIC_BUCK_ACTIVE_LOW.store({board}.")).unwrap();
        let arm = main.find(&format!("PANIC_BUCK_GPIO.store({board}.")).unwrap();
        assert!(polarity < arm);
    }
    assert!(main.contains("DS_RAIL.while_permitted(write)"));
    assert!(power.contains("DS_RAIL.while_permitted(|| i2c.write"));
    assert!(gpio.contains("output_at_level(asic_reset_pin, !rail_inhibited)"));
    assert!(gpio.contains("output_at_level(buck_enable_pin, buck_active_low)"));
    for method in ["enable_ldo", "enable_buck", "reset_asic"] {
        let body = gpio
            .split(&format!("pub fn {method}("))
            .nth(1)
            .unwrap()
            .split("    pub fn ")
            .next()
            .unwrap();
        assert!(
            body.contains("self.rail_inhibited"),
            "{method} bypasses boot permission"
        );
    }
    assert!(power.contains("if Self::requires_ds4432u_ack(i2c, config)"));
    assert!(main
        .split_whitespace()
        .collect::<String>()
        .contains("gpio_ctrl.inhibit_rail()"));
    let (_, cut) = main.split_once("fn fail_closed_power_off(").unwrap();
    let reset = cut.find("let ds_reset_held = ds_cut && match gpio_ctrl.inhibit_rail()").unwrap();
    let off = cut.find("gpio_ctrl.enable_buck(false)").unwrap();
    let completion = cut.find("DS_RAIL.finish_cut(ds_reset_held)").unwrap();
    assert!(reset < off && off < completion);
    assert!(gpio.contains("self.enable_buck(true)?;"));
    assert!(main.contains("let mining_enabled = mining_permitted && chips > 0"));
}

#[test]
fn ds4432u_consent_is_checked_on_the_running_image_before_gpio() {
    let main = include_str!("../../dcentaxe/src/main.rs");
    use super::rail_consent::{matches_request, ACCEPT, REVOKE};
    let binding = "ds-mining-v1@deviceA@bitaxe-ultra@204@esp-pool-single@shaA";
    for flag in [ACCEPT, REVOKE] {
        assert!(matches_request(Some(binding), "current", flag, Some(binding), Some("204"), Some("current")));
    }
    for (old, new) in [("deviceA", "deviceB"), ("204", "205"), ("pool", "solo"), ("shaA", "shaB"),
                       ("ds-mining-v1", "ds-install-v2")] {
        assert!(!matches_request(Some(binding), "current", ACCEPT, Some(&binding.replace(old, new)), Some("204"), Some("current")));
    }
    for flag in ["--accept-risk", "--accept-crash-cut-gap", "", "--yes"] {
        assert!(!matches_request(Some(binding), "current", flag, Some(binding), Some("204"), Some("current")));
    }
    assert!(!matches_request(Some(binding), "current", ACCEPT, Some(binding), Some("205"), Some("current")));
    assert!(!matches_request(Some(binding), "current", ACCEPT, Some(binding), Some("204"), Some("stale")));
    assert!(!matches_request(None, "current", ACCEPT, None, None, Some("current")));
    let setup = include_str!("../../dcentaxe/src/provisioning.rs");
    assert!(setup.contains("BoardVersionProfile::find(board_version.trim())"));
    assert!(setup.contains("row.model == resolved_model"));
    let preflight = main.split("let mut gpio_ctrl =").next().unwrap();
    for check in ["rail_consent::boot_scope", "rail_consent::restore", "if ds_accepted && !safe_mode",
                  "config_safety_error.is_none()", "validate_pool_endpoint", "PowerManager::acknowledged_ds4432u"] {
        assert!(preflight.contains(check), "boot lacks {check} before GPIO");
    }
    let api = include_str!("../../dcentaxe/src/api.rs");
    assert!(api.contains("owner_action_authorized("));
    let handler = api.split("use crate::rail_consent::{ACCEPT, KEY, REVOKE};").nth(1).unwrap();
    let save = handler.find("nvs.set_str(KEY, binding)").unwrap();
    for check in ["request_has_owner_session", "X-DCENT-PCB-Revision", "X-DCENT-Rail-Scope",
                  "X-DCENT-Rail-Challenge", "rail_consent::matches_request"] {
        assert!(handler.find(check).unwrap() < save);
    }
    assert!(handler.contains("(REVOKE, _) => crate::rail_consent::invalidate(nvs)"));
    assert!(handler.contains("action == REVOKE && !wait_for_rail_cut()"));
    use std::time::Duration;
    use dcentaxe_hal::ds4432u_guard::RailGuard;
    use super::rail_consent::{invalidate_with, record_matches};
    let rail = RailGuard::new();
    rail.admit_at_boot();
    let mut valid = true;
    assert!(record_matches(binding, Some(binding), valid));
    assert!(!record_matches(binding, Some("changed-route"), valid));
    assert!(invalidate_with(|| Err(()), || Err(())).is_err());
    assert!(main.contains("rail_consent::retry_pending_denial(&state)"));
    invalidate_with(|| { valid = false; Ok(()) }, || Err(())).unwrap();
    assert!(!record_matches(binding, Some(binding), valid));
    assert_eq!(rail.while_permitted(|| "work"), Some("work"));
    std::thread::scope(|scope| {
        let (started, entered) = std::sync::mpsc::channel();
        let (release, resume) = std::sync::mpsc::channel();
        let (revoking, decision) = std::sync::mpsc::channel();
        let (cut, closed) = std::sync::mpsc::channel();
        let writer = &rail;
        scope.spawn(move || writer.while_permitted(|| {
            started.send(()).unwrap();
            resume.recv().unwrap();
        }));
        entered.recv().unwrap();
        let owner = &rail;
        scope.spawn(move || {
            revoking.send(()).unwrap();
            owner.request_cut();
            cut.send(()).unwrap();
        });
        decision.recv().unwrap();
        assert!(closed.try_recv().is_err());
        release.send(()).unwrap();
        closed.recv().unwrap();
    });
    std::thread::scope(|scope| {
        for op in ["work", "DAC from settings", "DAC from schedule"] {
            let rail = &rail;
            scope.spawn(move || assert_eq!(rail.while_permitted(|| op), None));
        }
    });
    assert!(!rail.wait_for_cut(Duration::ZERO));
    rail.finish_cut(false);
    assert!(rail.wait_for_request(Duration::ZERO));
    assert!(!rail.wait_for_cut(Duration::ZERO));
    assert!(rail.while_permitted(|| ()).is_none());
    rail.finish_cut(true);
    assert!(rail.wait_for_cut(Duration::ZERO));
    rail.admit_at_boot();
    assert!(rail.while_permitted(|| ()).is_none());
    assert!(setup.contains("{{DS_REVIEW}}<dl") && setup.contains("crate::rail_consent::WARNING"));
    assert!(setup.contains("/#ds4432uBanner"));

    let boot = include_str!("../../dcentaxe/src/rail_consent.rs");
    for source in ["esp_partition_get_sha256", "device_mac_string", "boardversion",
                   "config.mining_mode.as_str()", "Some(record) == scope", "nvs.remove(KEY)"] {
        assert!(boot.contains(source), "{source}");
    }
    assert!(main.contains("gpio_ctrl.preserve_off_only()"));
    let gpio = include_str!("../../dcentaxe-hal/src/gpio.rs");
    assert!(gpio.contains("if on && self.buck_off_only"));
    assert!(main.contains("Ultra 204: external rail may be live"));
}

#[test]
fn ds4432u_setpoint_is_not_actual_vcore() {
    let power = include_str!("../../dcentaxe-hal/src/power.rs");
    assert!(
        !power.contains("return Ok(self.last_set_voltage_mv as f32)"),
        "DS4432U reports the command as a measurement"
    );
    let api = include_str!("../../dcentaxe/src/api.rs");
    for needle in [
        "core_voltage: config.target_voltage_mv",
        "core_voltage_actual: telem.voltage_mv.map(",
        "voltage: telem.voltage_mv,",
        "let voltage = telem.voltage_mv.map(",
        "voltage_mv: telem.voltage_mv.unwrap_or(f32::NAN)",
        "effective_deployment(telem.ds4432u_risk)",
        "ds4432u_accepted: telem.ds4432u_accepted",
        "policy.install_policy = \"lab-only\"",
    ] {
        assert!(api.contains(needle), "{needle}");
    }
    assert!(include_str!("../../dcentaxe/src/api_system_info.rs")
        .contains("core_voltage_actual: Option<u16>"));
    assert!(include_str!("../../dcentaxe/src/shared.rs").contains("voltage_mv: None,"));
    let main = include_str!("../../dcentaxe/src/main.rs")
        .split_whitespace()
        .collect::<String>();
    assert!(main.contains("telem.voltage_mv=power.as_ref().and_then("));
    assert!(
        include_str!("../../dcentaxe/src/mcp.rs").contains("\"voltage_mv\": telem.voltage_mv,")
    );
    assert!(include_str!("../../dcentaxe/src/self_test.rs")
        .contains("else if let Some(measured) = measured"));
    let dashboard = include_str!("../../dcentaxe/src/dashboard.rs");
    assert!(dashboard.contains("VCORE unavailable"));
    assert!(!dashboard.contains("d.coreVoltageActual||d.coreVoltage"));
    let tuner = include_str!("../../dcentaxe/src/autotuner.rs");
    assert!(tuner.contains("voltage_mv: telem.voltage_mv,"));
    use super::ds_power_window::{PowerSample, PowerWindow, WINDOW_SIZE};
    use crate::chip_profiles_bitaxe::{best_fit_row_in_band, BM1397_BITAXE_PROFILE};
    let mut window = PowerWindow::new();
    for _ in 0..WINDOW_SIZE {
        window.push(PowerSample { power_w: 17.0, voltage_mv: None, ..Default::default() });
    }
    let target = 11.0;
    assert!(window.is_full() && window.mean_power_w() > target);
    assert_eq!(window.watts_requiring_adjustment(target), Some(17.0));
    assert_eq!(window.watts_requiring_adjustment(17.0), None);
    assert!(tuner.contains("self.power_window.watts_requiring_adjustment(target_watts)?"));
    assert_eq!(best_fit_row_in_band(target, BM1397_BITAXE_PROFILE, 200., 410., 1050, 1200).unwrap().0, 300);

}

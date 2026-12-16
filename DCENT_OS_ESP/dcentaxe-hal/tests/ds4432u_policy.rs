use dcentaxe_hal::board::{BoardConfig, BoardVersionProfile, PowerControllerKind};

#[test]
fn ds4432u_profiles_never_energize() {
    let mut revisions = Vec::new();
    for profile in &BoardVersionProfile::ALL {
        let board = BoardConfig::for_profile(profile);
        if profile.power_controller == PowerControllerKind::Ds4432u {
            revisions.push(profile.board_version);
            // Even a conflicting TPS response cannot authorize this profile.
            assert!(
                board.ds4432u_ack_required(true, false),
                "{}",
                profile.board_version
            );
        } else if BoardConfig::family_has_ds4432u(board.model) {
            assert!(board.ds4432u_ack_required(false, false));
            assert!(board.ds4432u_ack_required(true, true));
            assert!(!board.ds4432u_ack_required(true, false));
        }
    }
    revisions.sort_unstable();
    assert_eq!(
        revisions,
        ["0.11", "102", "2.2", "201", "202", "203", "204", "205", "400", "4004", "401"]
    );
    let mut gamma = BoardConfig::for_profile(BoardVersionProfile::find("601").unwrap());
    assert!(!gamma.ds4432u_ack_required(true, false));
    assert!(gamma.ds4432u_ack_required(false, true));
    gamma.power_controller = PowerControllerKind::Ds4432u;
    assert!(gamma.ds4432u_ack_required(false, false));

    let mut ultra = BoardConfig::for_profile(BoardVersionProfile::find("204").unwrap());
    assert!(ultra.confirmed_ds_off_pin(ultra.model, Some("204"), true));
    assert!(!ultra.confirmed_ds_off_pin(ultra.model, None, true));
    assert!(!ultra.confirmed_ds_off_pin(ultra.model, Some("204"), false));
    assert!(!ultra.confirmed_ds_off_pin(gamma.model, Some("204"), true));
    ultra.buck_enable_active_low = !ultra.buck_enable_active_low;
    assert!(!ultra.confirmed_ds_off_pin(ultra.model, Some("204"), true));

    use dcentaxe_hal::ds4432u_guard::{initialize_ina260, RailGuard};
    for failure in [0xfe, 0xff, 0x00] {
        let rail = RailGuard::new();
        let mut operations = Vec::new();
        let result = initialize_ina260(|reg, value| {
            if reg == failure { return Err(()); }
            Ok(match (reg, value) {
                (0xfe, None) => 0x5449,
                (0xff, None) => 0x2270,
                (0x00, Some(0x6227)) => 0,
                _ => panic!("unexpected monitor transaction"),
            })
        }, |_| ());
        if result.is_ok() { rail.admit_at_boot(); }
        for op in ["EN", "reset release", "DAC"] {
            rail.while_permitted(|| operations.push(op));
        }
        assert!(result.is_err() && operations.is_empty());
    }

    let mut transfers = Vec::new();
    initialize_ina260(|reg, value| {
        transfers.push((reg, value));
        match reg {
            0xfe => Ok(0x5449),
            0xff => Ok(0x2271),
            0x00 => Ok(0),
            _ => Err(()),
        }
    }, |_| ()).unwrap();
    assert_eq!(transfers, [(0xfe, None), (0xff, None), (0x00, Some(0x6227))]);
    let mut reached_config = false;
    let wrong_part = initialize_ina260(|reg, _| {
        reached_config |= reg == 0;
        Ok(if reg == 0xfe { 0x5449 } else { 0x2260 })
    }, |id| id);
    assert_eq!(wrong_part, Err(0x2260));
    assert!(!reached_config);

    // The final DAC write is target-only. In REVERT mode keep the pure board
    // decision above and restore power.rs to exercise the unguarded base write.
    let power = include_str!("../src/power.rs");
    let setter = power
        .split("impl Ds4432u {")
        .nth(1)
        .unwrap()
        .split("i2c.write(self.addr, &[DS4432U_REG_OUT0, reg])")
        .next()
        .unwrap();
    assert!(
        setter.contains("if !self.risk_acknowledged"),
        "DS4432U OUT0 accepts an unacknowledged command"
    );
    let admission = power.split("pub fn acknowledged_ds4432u(").nth(1).unwrap();
    assert!(admission.find("Ina260::new_default(i2c)?").unwrap() < admission.find("dac.risk_acknowledged = true").unwrap());
    let opposite = BoardConfig::for_profile(BoardVersionProfile::find("900").unwrap());
    assert_eq!(opposite.buck_enable_pin, 10);
    assert!(!opposite.buck_enable_active_low);
    assert!(opposite.rail_probe_inconclusive(false)); // first 0x48 probe NACKs
    assert!(opposite.ds4432u_ack_required(false, true)); // DAC responds later
    assert!(!opposite.confirmed_ds_off_pin(opposite.model, Some("900"), true));
    assert!(!opposite.rail_probe_inconclusive(true));

    let stocked_nerd = BoardConfig::for_model(dcentaxe_hal::board::BitAxeModel::NerdAxeGamma);
    let nerd_id = [6, 0x54, 0x49, 0x54, 0x6b, 0x24, 0x41];
    assert!(stocked_nerd.recognizes_tps546(&nerd_id));
    assert!(!ultra.recognizes_tps546(&nerd_id));
    assert!(!stocked_nerd.recognizes_tps546(&nerd_id[1..]));
    for suffix in [0x41, 0x62] {
        assert!(ultra.recognizes_tps546(&[6, 0x54, 0x49, 0x54, 0x6d, 0x24, suffix]));
    }
}

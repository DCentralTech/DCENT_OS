#[path = "../../dcentaxe/src/mining_admission.rs"]
mod admission;
use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};

#[test]
fn panic_during_publication_sees_only_unarmed_or_off() {
    for active_low in [true, false] {
        let gpio = AtomicI32::new(-1);
        let polarity = AtomicBool::new(false);
        let hook = || {
            let pin = gpio.load(Ordering::Acquire);
            (pin >= 0).then(|| {
                (
                    pin,
                    dcentaxe_hal::safety::buck_off_level(polarity.load(Ordering::Acquire)),
                )
            })
        };
        assert_eq!(hook(), None);
        admission::arm_discrete_cut(&gpio, &polarity, 10, active_low, || {
            assert_eq!(hook(), None)
        });
        assert_eq!(hook(), Some((10, if active_low { 1 } else { 0 })));
    }
}

#[test]
fn wifi_and_factory_defaults_cannot_supply_owner_pool() {
    for (saved, valid, name, ready) in [
        (false, true, "owner.worker", false),
        (true, false, "owner.worker", false),
        (true, true, " dcentaxe ", false),
        (true, true, " ", false),
        (true, true, ".worker", false),
        (true, true, "***.worker", false),
        (true, true, "owner.untouched\nworker", false),
        (true, true, "replace-this-with-your-btc-address.another", false),
        (true, true, "owner.worker", true),
    ] {
        assert_eq!(admission::owner_pool_ready(saved, valid, name), ready);
    }
}

#[test]
fn first_command_to_owner_pool_matrix() {
    for (pin, active_low, armed_pin, armed_low, ready) in [
        (10, true, -1, true, false),
        (10, true, 10, false, false),
        (46, false, 46, false, false),
        (10, true, 10, true, true),
    ] {
        assert_eq!(
            admission::discrete_rail_ready(pin, active_low, armed_pin, armed_low),
            ready
        );
    }
    assert!(!admission::owner_pool_ready(
        true,
        true,
        "replace-this-with-your-btc-address.bitaxe"
    ));
}

#[test]
fn cooling_sheds_hash_before_exceeding_home_pwm() {
    for (request, applied, cut) in [
        (0, 20, false),
        (20, 20, false),
        (30, 30, false),
        (31, 30, true),
        (100, 30, true),
    ] {
        assert_eq!(admission::home_fan_request(request), applied);
        assert_eq!(admission::cut_before_fan(request, true, false), cut);
        assert!(!admission::cut_before_fan(request, true, true));
    }
}

#[path = "../../dcentaxe/src/rail_consent.rs"]
mod rail_consent;

#[test]
fn image_route_and_revision_cannot_be_substituted_for_runtime_acknowledgement() {
    let scope = "ds-mining-v1@test-board@bitaxe-ultra@205@esp-pool-single@source-A";
    for (requested, pcb, challenge, action, expected) in [
        (scope, "205", "challenge", rail_consent::ACCEPT, true),
        (scope, "204", "challenge", rail_consent::ACCEPT, false),
        (scope, "205", "other", rail_consent::ACCEPT, false),
        (scope, "205", "challenge", "--accept-risk", false),
        (
            "ds-install-v2@test-board@bitaxe-ultra@205@usb-factory@source-A",
            "205",
            "challenge",
            rail_consent::ACCEPT,
            false,
        ),
        (
            "ds-mining-v1@test-board@bitaxe-ultra@205@esp-pool-split@source-A",
            "205",
            "challenge",
            rail_consent::ACCEPT,
            false,
        ),
        (
            "ds-mining-v1@test-board@bitaxe-ultra@205@esp-pool-single@source-B",
            "205",
            "challenge",
            rail_consent::ACCEPT,
            false,
        ),
    ] {
        let consent = rail_consent::matches_request(
            Some(scope),
            "challenge",
            action,
            Some(requested),
            Some(pcb),
            Some(challenge),
        );
        assert_eq!(consent, expected);
        for (owner_pool, revision_verified, safe_mode) in [
            (false, true, false),
            (true, false, false),
            (true, true, true),
            (true, true, false),
        ] {
            let boot = admission::BootAdmission {
                owner_pool,
                revision_verified,
                safe_mode,
                ds_requires_consent: true,
                scoped_consent: consent,
            };
            assert_eq!(
                boot.allows_work(),
                expected && owner_pool && revision_verified && !safe_mode
            );
        }
    }
}

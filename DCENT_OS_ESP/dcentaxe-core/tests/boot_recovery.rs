pub use dcentaxe_core::ota_signature;
#[path = "../../dcentaxe/src/boot_recovery.rs"]
mod recovery;
#[path = "fixtures/boot_recovery_vectors.rs"]
mod vectors;
use recovery::{
    classify_reset_cause, evaluate_boot_trial, BootTrialDecision, FaultWindow, OtaImgState,
    ResetCause, TrialHealth, VersionedCrashRecord,
};

#[test]
fn safe_mode_counts_panic_resets() {
    for (last, expected) in [(300_100, true), (300_101, false)] {
        let mut history = FaultWindow::default();
        for now in [100, 130_000, last] {
            history.record(Some(now));
        }
        assert_eq!(history.latched(), expected);
        if !expected {
            history.record(Some(last + 1));
            assert!(history.latched());
        }
    }
    for times in [[None, None, None], [Some(300), Some(250), None]] {
        let mut history = FaultWindow::default();
        for now in times {
            history.record(now);
        }
        assert!(history.latched());
    }
}

#[test]
fn safe_mode_holds_reset_and_requires_durable_clear() {
    let mut history = FaultWindow::legacy(2);
    history.record(None);
    let saved = serde_json::to_vec(&history).unwrap();
    let mut restored: FaultWindow = serde_json::from_slice(&saved).unwrap();
    restored.record(Some(4_000_000));
    assert!(restored.latched());
    assert!(serde_json::from_slice::<FaultWindow>(&saved[..saved.len() - 1]).is_err());
}

#[test]
fn pending_app_requires_120s_of_healthy_local_boot() {
    let mut trial = TrialHealth::default();
    assert!(!trial.ready(3, true));
    assert!(!trial.ready(122, true));
    assert!(!trial.ready(123, false));
    assert!(!trial.ready(128, true));
    assert!(!trial.ready(247, true));
    assert!(trial.ready(248, true));
}


#[test]
fn signed_floor_retry_survives_failed_storage_or_slot_selection() {
    let mut intent = String::new();
    let ok = recovery::reserve_floor(
        "0.3.1",
        "0.3.2",
        "B1",
        Ok(None),
        None,
        |id| {
            intent = id.into();
            true
        },
        |_| false,
    );
    assert!(!ok);
    assert_eq!(intent, "B1");
    // The prior intent alone cannot authorize a selector call.
    assert!(!recovery::reserve_floor(
        "0.3.1",
        "0.3.2",
        "B1",
        Err("read error".into()),
        Some("B1"),
        |_| panic!(),
        |_| panic!()
    ));
    assert!(recovery::reserve_floor(
        "0.3.1",
        "0.3.2",
        "B1",
        Ok(None),
        Some(&intent),
        |_| true,
        |_| true
    ));
    // Slot selection failed after both readbacks. Retrying from the old slot
    // requires the same payload. Reaching the new slot closes that retry.
    for (running, candidate, id, allowed) in [
        ("0.3.1", "0.3.2", "B1", true),
        ("0.3.1", "0.3.2", "B2", false),
        ("0.3.2", "0.3.2", "B1", false),
        ("0.3.0", "0.3.1", "A", false),
    ] {
        let mut writes = 0;
        let reserved = recovery::reserve_floor(
            running,
            candidate,
            id,
            Ok(Some("0.3.2".into())),
            Some(&intent),
            |_| {
                writes += 1;
                true
            },
            |_| true,
        );
        assert_eq!(reserved, allowed);
        assert_eq!(writes, usize::from(allowed));
    }
}

#[test]
fn reset_cause_classification_and_versioned_crash_record_crc() {
    for &(code, short) in vectors::QUALIFYING_RESET_CODES {
        let cause = classify_reset_cause(code);
        assert!(cause.qualifies_for_safe_mode(), "{short}");
        assert_eq!(cause.short_code(), short);
    }
    for &(code, short) in vectors::NON_QUALIFYING_RESET_CODES {
        let cause = classify_reset_cause(code);
        assert!(!cause.qualifies_for_safe_mode(), "{short}");
        assert_eq!(cause.short_code(), short);
    }

    let mut rec = VersionedCrashRecord::from_legacy(2);
    assert!(rec.verify());
    assert!(!rec.is_safe_mode());
    rec.record_reset(ResetCause::Panic, None);
    assert!(rec.verify());
    assert!(rec.is_safe_mode());
    assert_eq!(rec.last_cause, Some(ResetCause::Panic));

    let mut tampered = rec.clone();
    tampered.window.count = 0;
    assert!(!tampered.verify(), "tampered crash record must fail CRC");

    rec.clear();
    assert!(rec.verify());
    assert!(!rec.is_safe_mode());
}

#[test]
fn pending_verify_trial_confirms_only_after_120s_and_rolls_back_on_hard_fault() {
    let mut trial = TrialHealth::default();
    assert_eq!(
        evaluate_boot_trial(OtaImgState::PendingVerify, false, &mut trial, 10, true, false),
        BootTrialDecision::ContinueTrial
    );
    assert_eq!(
        evaluate_boot_trial(OtaImgState::PendingVerify, false, &mut trial, 129, true, false),
        BootTrialDecision::ContinueTrial
    );
    assert_eq!(
        evaluate_boot_trial(OtaImgState::PendingVerify, false, &mut trial, 130, true, false),
        BootTrialDecision::ConfirmValid
    );
    assert_eq!(
        evaluate_boot_trial(OtaImgState::PendingVerify, true, &mut trial, 200, true, false),
        BootTrialDecision::AlreadyConfirmed
    );
    // Hard safety fault during PENDING_VERIFY rolls back immediately.
    let mut trial2 = TrialHealth::default();
    assert_eq!(
        evaluate_boot_trial(OtaImgState::PendingVerify, false, &mut trial2, 5, false, true),
        BootTrialDecision::RollbackImmediate
    );
    // Already-valid images never trigger trial rollback.
    assert_eq!(
        evaluate_boot_trial(OtaImgState::Valid, false, &mut trial2, 5, false, true),
        BootTrialDecision::AlreadyConfirmed
    );
}

#[test]
fn wp28_firmware_and_sdkconfig_wiring_contracts() {
    let sdk_std = include_str!("../../sdkconfig.defaults");
    let sdk_16 = include_str!("../../sdkconfig.defaults.16mb");
    assert!(sdk_std.lines().any(|l| l.trim() == "CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y"));
    assert!(sdk_16.lines().any(|l| l.trim() == "CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y"));

    let main = include_str!("../../dcentaxe/src/main.rs");
    for needle in [
        "mod boot_recovery;",
        "esp_ota_get_state_partition",
        "esp_ota_mark_app_valid_cancel_rollback",
        "esp_ota_mark_app_invalid_rollback_and_reboot",
        "load_crash_record",
        "save_crash_record",
    ] {
        assert!(main.contains(needle), "main.rs missing WP-28 wiring {needle:?}");
    }

    let api = include_str!("../../dcentaxe/src/api.rs");
    assert!(
        api.contains("clear_safe_mode_durable"),
        "POST /api/system/clear-safe-mode must use durable checked NVS clear"
    );
    assert!(
        api.contains("OTA_IN_PROGRESS"),
        "POST /api/system/OTA must serialize concurrent uploads with HTTP 409"
    );
    assert!(
        !api.contains("nvs_config::update_ota_floor_if_newer(nvs, &version)"),
        "POST /api/system/OTA must not bump anti-rollback floor before the new image confirms"
    );
}

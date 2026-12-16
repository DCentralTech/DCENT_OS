//! Exact marketing aliases exercise the actual configuration/native resolver.
//! No transport, register, work/nonce codec or hardware admission is changed.
use super::*;
use crate::config::MiningConfig;

#[test]
fn configured_full_s21_names_reach_existing_native_serial_profiles() {
    for (short, full, target, chip, count) in [
        ("s21", "Antminer S21", "am3-s21", 0x1368u16, 108u8),
        ("s21pro", "Antminer S21 Pro", "am3-s21pro", 0x1370, 65),
        ("s21xp", "Antminer S21 XP", "am3-s21xp", 0x1370, 91),
    ] {
        let mut config = MiningConfig::default();
        config.model = Some(full.to_string());
        assert!(config.enabled, "0.11.0 mine-by-default keeps enabled=true");
        assert_eq!(config.model_chip_id(), Some(chip), "configured full name {full}");
        let resolved = resolve_native_serial_identity_and_geometry(config.model.as_deref(), None)
            .unwrap_or_else(|error| panic!("recognized {full} should reach its existing native resolver: {error}"));
        assert_eq!(resolved, (chip, count));
        assert_eq!(resolved, resolve_native_serial_identity_and_geometry(Some(short), None).unwrap());
        let identity = dcentrald_common::AsicProtocolIdentity::from_chip_id(resolved.0).unwrap();
        assert!(modern_s21_profile(target, identity).is_some());
        let policy = IndustrialSerialPllPolicy::for_route(target, identity).unwrap();
        assert_eq!(policy.is_bm1368(), chip == 0x1368);
        assert_eq!(policy.is_bm1370(), chip == 0x1370);
        assert_eq!(serial_job_id_increment(resolved.0, false).unwrap(),
                   serial_job_id_increment(chip, false).unwrap());
    }
}

#[test]
fn full_model_names_with_spaces_hyphens_case_keep_exact_short_name_geometry() {
    for (short, aliases) in [
        ("s21", ["Antminer S21", " ANTMINER-S21 ", "antminer_s21"]),
        ("s21pro", ["Antminer S21 Pro", " ANTMINER S21-PRO ", "antminer_s21_pro"]),
        ("s21xp", ["Antminer S21 XP", " ANTMINER-S21-XP ", "antminer_s21_xp"]),
    ] {
        let expected = model::lookup_model(short).unwrap();
        for alias in aliases {
            assert_eq!(model::lookup_model(alias), Some(expected), "alias {alias}");
            assert_eq!(resolve_native_serial_identity_and_geometry(Some(alias), None).unwrap(),
                       resolve_native_serial_identity_and_geometry(Some(short), None).unwrap());
        }
    }
}

#[test]
fn s21_marketing_aliases_keep_the_existing_experimental_driver_execution_policy() {
    for full in ["Antminer S21 Pro", "Antminer S21 XP"] {
        let (chip, _) = resolve_native_serial_identity_and_geometry(Some(full), None).unwrap();
        assert!(admit_serial_driver_execution(chip, &[]).is_err());
        assert!(admit_serial_driver_execution(chip, &[0x1368]).is_err());
        assert_eq!(admit_serial_driver_execution(chip, &[0x1370]).unwrap().chip_id(), 0x1370);
    }
    let (chip, _) = resolve_native_serial_identity_and_geometry(Some("Antminer S21"), None).unwrap();
    assert_eq!(chip, 0x1368);
    assert!(admit_serial_driver_execution(chip, &[]).is_ok());
}

#[test]
fn nearby_t21_s21plus_and_future_s23_models_do_not_inherit_air_s21_dispatch() {
    let t21 = model::lookup_model("t21").unwrap();
    assert_eq!(t21.model_key, "t21");
    assert_eq!(t21.chip_id, Some(0x1368));
    assert!(t21.support_tier.claims_callable_runtime());
    // Generic resolver still requires explicit T21 route admission (no silent air-S21 inheritance).
    assert!(resolve_native_serial_identity_and_geometry(Some("t21"), None).is_err());
    for label in ["s21+", "s21plus", "Antminer S21+", "Antminer S21 Plus"] {
        let plus = model::lookup_model(label).unwrap();
        assert_eq!(plus.model_key, "s21plus");
        assert_eq!(plus.chips_per_chain_hint, Some(55));
        assert!(!plus.support_tier.claims_callable_runtime());
        assert!(resolve_native_serial_identity_and_geometry(Some(label), None).is_err());
    }
    for label in ["s23", "t23"] {
        let future = model::lookup_model(label).unwrap();
        assert_eq!(future.chip_id, None);
        assert_eq!(future.support_tier, model::SupportTier::Blind);
        assert!(resolve_native_serial_identity_and_geometry(Some(label), Some(108)).is_err());
    }
    for label in ["Antminer S23", "Antminer T23", "Antminer T21", "Antminer S21 Pro XP"] {
        assert!(model::lookup_model(label).is_none(), "unregistered {label} stays unknown");
        assert!(resolve_native_serial_identity_and_geometry(Some(label), Some(108)).is_err());
    }
    for scaffold_id in [0x1372, 0x1373] {
        assert!(serial_job_id_increment(scaffold_id, false).is_err());
    }
}

// Compare the real resolver, including its retained voltage-policy boundary.
// In particular the current generic helper refuses even short s19jproplus:
// its BM1362/NoPic declaration is not a generic controller-family admission.
// A name alias must neither hide that refusal nor pretend a new profile exists.
fn assert_s19_public_name_native_boundary(full: &str, short: &str) {
    let actual = resolve_native_serial_identity_and_geometry(Some(full), None);
    let expected = resolve_native_serial_identity_and_geometry(Some(short), None);
    match (actual, expected) {
        (Ok(actual), Ok(expected)) => assert_eq!(actual, expected, "native alias {full}"),
        (Err(actual), Err(expected)) => {
            let actual = actual.to_string();
            let expected = expected.to_string();
            assert!(expected.contains("declares NoPic") && expected.contains("controller-only"),
                    "short name {short} must not supply an unrelated error: {expected}");
            assert!(actual.contains("declares NoPic") && actual.contains("controller-only"),
                    "full name {full} must reach the same voltage-policy boundary: {actual}");
            assert!(!actual.contains("unknown"), "recognized alias must not be false-unknown");
        }
        (actual, expected) => panic!("native alias boundary differs for {full}/{short}: {actual:?}/{expected:?}"),
    }
}

#[test]
fn configured_five_s19_public_names_reach_exact_existing_model_and_native_boundaries() {
    for (short, full, chip, count, pic) in [
        ("s19jpro", "Antminer S19j Pro", 0x1362u16, 126u8, None),
        ("s19jproplus", "Antminer S19j Pro+", 0x1362, 120, Some(model::ModelPicTypeHint::NoPic)),
        ("s19xp", "Antminer S19 XP", 0x1366, 110, Some(model::ModelPicTypeHint::NoPic)),
        ("s19jxp", "Antminer S19j XP", 0x1366, 110, Some(model::ModelPicTypeHint::NoPic)),
        ("s19kpro", "Antminer S19k Pro", 0x1366, 77, Some(model::ModelPicTypeHint::NoPic)),
    ] {
        let mut config = MiningConfig::default();
        config.model = Some(full.to_string());
        assert!(config.enabled, "0.11.0 mine-by-default keeps enabled=true");
        assert_eq!(config.model_chip_id(), Some(chip), "configured model {full}");
        let spec = model::lookup_model(full).unwrap();
        assert_eq!(Some(spec), model::lookup_model(short));
        assert_eq!(spec.chips_per_chain_hint, Some(count));
        assert_eq!(model::model_pic_type_hint(full), pic);
        assert_eq!(spec.support_tier, model::SupportTier::Experimental);
        assert_s19_public_name_native_boundary(full, short);
    }
}

#[test]
fn s19_public_case_spacing_and_hyphens_keep_complete_short_name_specs() {
    for (short, aliases) in [
        ("s19jpro", ["Antminer S19j Pro", " ANTMINER-S19J-PRO ", "antminer_s19j_pro"]),
        ("s19jproplus", ["Antminer S19j Pro+", " ANTMINER S19J-PRO+ ", "antminer_s19j_pro+"]),
        ("s19xp", ["Antminer S19 XP", " ANTMINER-S19-XP ", "antminer_s19_xp"]),
        ("s19jxp", ["Antminer S19j XP", " ANTMINER S19J-XP ", "antminer_s19j_xp"]),
        ("s19kpro", ["Antminer S19k Pro", " ANTMINER-S19K-PRO ", "antminer_s19k_pro"]),
    ] {
        let expected = model::lookup_model(short).unwrap();
        for full in aliases {
            assert_eq!(model::lookup_model(full), Some(expected), "exact alias {full}");
            assert_s19_public_name_native_boundary(full, short);
        }
    }
}

fn s19_public_driver_outcome(chip: u16, policy: &[u16]) -> std::result::Result<u16, String> {
    admit_serial_driver_execution(chip, policy)
        .map(|admission| admission.chip_id())
        .map_err(|error| error.to_string())
}

#[test]
fn s19_public_names_keep_real_driver_job_dialect_and_difficulty_dispatch() {
    let policies: &[&[u16]] = &[&[], &[0x1368], &[0x1362], &[0x1366]];
    for (short, full) in [
        ("s19jpro", "Antminer S19j Pro"),
        ("s19jproplus", "Antminer S19j Pro+"),
        ("s19xp", "Antminer S19 XP"),
        ("s19jxp", "Antminer S19j XP"),
        ("s19kpro", "Antminer S19k Pro"),
    ] {
        let chip = model::model_chip_id(full).unwrap();
        let expected_chip = model::model_chip_id(short).unwrap();
        let xp_dialect = matches!(short, "s19xp" | "s19jxp");
        assert_eq!(serial_job_id_increment(chip, xp_dialect).unwrap(),
                   serial_job_id_increment(expected_chip, xp_dialect).unwrap());
        assert_eq!(hardware_difficulty_for_serial_family(chip).unwrap(),
                   hardware_difficulty_for_serial_family(expected_chip).unwrap());
        for &policy in policies {
            assert_eq!(s19_public_driver_outcome(chip, policy),
                       s19_public_driver_outcome(expected_chip, policy));
        }
    }
}

#[test]
fn s19_public_pro_plus_and_xp_plus_controls_preserve_distinct_geometry_and_custody() {
    let classic = model::lookup_model("Antminer S19j Pro").unwrap();
    let plus120 = model::lookup_model("Antminer S19j Pro+").unwrap();
    let a126 = model::lookup_model("Antminer S19j Pro A").unwrap();
    assert_eq!(classic.chips_per_chain_hint, Some(126));
    assert_eq!(classic.pic_type_hint, None);
    assert_eq!(plus120.chips_per_chain_hint, Some(120));
    assert_eq!(plus120.pic_type_hint, Some(model::ModelPicTypeHint::NoPic));
    assert_eq!(a126.chips_per_chain_hint, Some(126));
    assert_eq!(a126.pic_type_hint, Some(model::ModelPicTypeHint::NoPic));
    assert_ne!(classic.model_key, plus120.model_key);
    assert_ne!(plus120.model_key, a126.model_key);
    assert_s19_public_name_native_boundary("Antminer S19j Pro+", "s19jproplus");

    let xp = model::lookup_model("Antminer S19 XP").unwrap();
    let xp_plus = model::lookup_model("Antminer S19 XP Plus").unwrap();
    assert_eq!((xp.chip_id, xp.chips_per_chain_hint), (Some(0x1366), Some(110)));
    assert_eq!((xp_plus.chip_id, xp_plus.chips_per_chain_hint), (Some(0x1368), Some(108)));
    assert!(!xp_plus.support_tier.claims_callable_runtime());
    assert!(resolve_native_serial_identity_and_geometry(Some("Antminer S19 XP Plus"), None).is_err());
}

#[test]
fn unregistered_s19_suffixes_and_future_s23_names_do_not_borrow_the_five_aliases() {
    for name in [
        "Antminer S19j Pro XP", "Antminer S19 XP++", "Antminer S19j XP+",
        "Antminer S19k Pro Hydro", "Antminer S23", "Antminer T23",
    ] {
        assert!(model::lookup_model(name).is_none(), "unregistered name {name}");
        assert!(resolve_native_serial_identity_and_geometry(Some(name), Some(110)).is_err());
    }
    for name in ["s23", "t23"] {
        let spec = model::lookup_model(name).unwrap();
        assert_eq!(spec.chip_id, None);
        assert_eq!(spec.chips_per_chain_hint, None);
        assert_eq!(spec.support_tier, model::SupportTier::Blind);
    }
}

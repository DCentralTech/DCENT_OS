//! Exact A126/Plus120 model-to-carrier joins. Pure declarations below are
//! test evidence only; production construction still requires image authority.
use super::*;
use dcentrald_common::{AsicProtocolIdentity, BoardDesc};

fn declared(
    target: &'static str,
    identity: AsicProtocolIdentity,
) -> crate::DeclaredRuntimeDispatchAdmission {
    crate::admit_board_desc_runtime_dispatch(
        BoardDesc::lookup(target), crate::RuntimeDispatchKind::Serial, true, Some(identity),
    ).unwrap()
}

fn route(target: &'static str, identity: AsicProtocolIdentity) -> crate::SerialRuntimeDispatchAdmission {
    declared(target, identity).require_serial_asic_protocol(identity).unwrap()
}

#[test]
fn exact_a126_and_plus120_models_reach_only_their_existing_profile() {
    for (target, names, count) in [
        ("am3-s19jproa", ["s19jproa", "Antminer S19j Pro A", " ANTMINER-S19J-PRO-A "], 126u8),
        ("am3-s19jproplus", ["s19jproplus", "s19jpro+", " ANTMINER-S19J-PRO+ "], 120),
    ] {
        let admission = route(target, AsicProtocolIdentity::Bm1362);
        for name in names {
            let mut config = crate::config::MiningConfig::default();
            config.model = Some(name.into());
            assert!(config.enabled, "0.11.0 mine-by-default keeps enabled=true");
            assert_eq!(config.model_chip_id(), Some(0x1362));
            let strict = resolve_native_serial_identity_and_geometry(config.model.as_deref(), None)
                .unwrap_err().to_string();
            assert!(strict.contains("declares NoPic") && strict.contains("controller-only"));
            for explicit_count in [None, Some(count)] {
                assert_eq!(resolve_native_serial_identity_and_geometry_for_route(
                    config.model.as_deref(), explicit_count, Some(&admission),
                ).unwrap(), (0x1362, count));
            }
            let policy = IndustrialSerialPllPolicy::for_route(target, admission.identity()).unwrap();
            assert!(policy.is_bm1362_aml());
            assert_eq!(bm1362_aml_native::industrial_pll(400, policy).unwrap().1, 400);
        }
    }
}

#[test]
fn exact_aml_geometry_cannot_be_replaced_with_a_count_override() {
    for (target, model_name, wrong) in [
        ("am3-s19jproa", "s19jproa", 120u8),
        ("am3-s19jproa", "s19jproa", 0),
        ("am3-s19jproplus", "s19jproplus", 126),
        ("am3-s19jproplus", "s19jproplus", 0),
    ] {
        let admission = route(target, AsicProtocolIdentity::Bm1362);
        let error = resolve_native_serial_identity_and_geometry_for_route(
            Some(model_name), Some(wrong), Some(&admission),
        ).unwrap_err().to_string();
        assert!(error.contains("requires") && error.contains("configured"), "{error}");
    }
}

#[test]
fn exact_typed_routes_require_matching_model_keys_in_both_directions() {
    for (target, name, matching_route_count) in [
        ("am3-s19jproa", "s19jpro", 126u8),
        ("am3-s19jproplus", "Antminer S19j Pro", 120),
        ("am3-s19jproa", "Antminer S19j Pro+", 126),
        ("am3-s19jproplus", "s19jproa", 120),
        ("am3-s19jproa", "s19xp", 126),
        ("am3-s19jproplus", "s19kpro", 120),
    ] {
        let admission = route(target, AsicProtocolIdentity::Bm1362);
        let error = resolve_native_serial_identity_and_geometry_for_route(
            Some(name), Some(matching_route_count), Some(&admission),
        ).unwrap_err().to_string();
        assert!(error.contains("does not match exact BM1362 AML route"), "{name}: {error}");
    }
}

#[test]
fn missing_exact_route_keeps_generic_bm1362_nopic_refusal() {
    for name in ["s19jproa", "s19jproplus", "Antminer S19j Pro+"] {
        let actual = resolve_native_serial_identity_and_geometry_for_route(Some(name), None, None)
            .unwrap_err().to_string();
        let strict = resolve_native_serial_identity_and_geometry(Some(name), None)
            .unwrap_err().to_string();
        assert_eq!(actual, strict);
        assert!(actual.contains("declares NoPic") && actual.contains("controller-only"));
    }
    assert!(validate_serial_model_voltage_identity(
        "bad-nopic-s19j", 0x1362, Some(model::ModelPicTypeHint::NoPic),
    ).is_err());
}

#[test]
fn a_plus_models_cannot_borrow_classic_or_foreign_native_routes() {
    for (target, identity) in [
        ("am3-s19jpro-aml", AsicProtocolIdentity::Bm1362),
        ("am3-s19xp", AsicProtocolIdentity::Bm1366),
        ("am3-s21", AsicProtocolIdentity::Bm1368),
    ] {
        let admission = route(target, identity);
        for name in ["s19jproa", "s19jproplus"] {
            assert!(resolve_native_serial_identity_and_geometry_for_route(
                Some(name), None, Some(&admission),
            ).is_err(), "{name} cannot borrow {target}");
        }
    }
}

#[test]
fn forged_typed_target_does_not_replace_the_admitted_protocol() {
    for target in ["am3-s19jproa", "am3-s19jproplus"] {
        let mut forged = route("am3-s21", AsicProtocolIdentity::Bm1368);
        // Deliberate malformed declaration fixture: production has no such
        // issuer and this must never become hardware authority.
        forged.board_target = target;
        let error = resolve_native_serial_identity_and_geometry_for_route(
            Some(if target == "am3-s19jproa" { "s19jproa" } else { "s19jproplus" }),
            None, Some(&forged),
        ).unwrap_err().to_string();
        assert!(error.contains("mismatched admitted protocol/profile"), "{error}");
    }
    let foreign = route("am3-s21", AsicProtocolIdentity::Bm1368);
    assert!(resolve_native_serial_identity_and_geometry_for_route(
        Some("s19xp"), None, Some(&foreign),
    ).unwrap_err().to_string().contains("does not match the admitted route protocol"));
}

#[test]
fn nearby_classic_xp_and_s21_routes_preserve_existing_geometry() {
    for (target, name, identity, count) in [
        ("am3-s19jpro-aml", "s19jpro", AsicProtocolIdentity::Bm1362, 126u8),
        ("am3-s19xp", "s19xp", AsicProtocolIdentity::Bm1366, 110),
        ("am3-s19jxp", "s19jxp", AsicProtocolIdentity::Bm1366, 110),
        ("am3-s21", "s21", AsicProtocolIdentity::Bm1368, 108),
        ("am3-s21pro", "s21pro", AsicProtocolIdentity::Bm1370, 65),
        ("am3-s21xp", "s21xp", AsicProtocolIdentity::Bm1370, 91),
    ] {
        let admission = route(target, identity);
        let old = resolve_native_serial_identity_and_geometry(Some(name), None).unwrap();
        let joined = resolve_native_serial_identity_and_geometry_for_route(
            Some(name), None, Some(&admission),
        ).unwrap();
        assert_eq!(joined, old);
        assert_eq!(joined.1, count);
        assert_eq!(AsicProtocolIdentity::from_chip_id(joined.0), Some(identity));
    }
}

#[test]
fn unqualified_xpplus_t21_and_future_names_do_not_inherit_the_exception() {
    let admission = route("am3-s21", AsicProtocolIdentity::Bm1368);
    for name in ["s19xp+", "t21", "s21+", "s23", "t23", "future-miner"] {
        assert!(resolve_native_serial_identity_and_geometry_for_route(
            Some(name), Some(108), Some(&admission),
        ).is_err(), "unqualified {name}");
    }
    let plus = route("am3-s19jproplus", AsicProtocolIdentity::Bm1362);
    for name in [None, Some(""), Some("future-miner")] {
        assert!(resolve_native_serial_identity_and_geometry_for_route(
            name, Some(120), Some(&plus),
        ).is_err());
    }
}

#[test]
fn image_and_dispatch_scope_requirements_remain_before_construction() {
    for target in ["am3-s19jproa", "am3-s19jproplus"] {
        assert!(crate::RuntimeDispatchAdmission::bind(
            declared(target, AsicProtocolIdentity::Bm1362), None, false,
        ).is_err(), "a registry row is not unsigned image authority");
        for cut_only in [false, true] {
            let proof = crate::runtime_image_admission::RuntimeImageAuthority::SafeOffOnly {
                board_target: target,
            };
            assert!(crate::RuntimeDispatchAdmission::bind(
                declared(target, AsicProtocolIdentity::Bm1362), Some(proof), cut_only,
            ).is_err(), "cut-only cannot authorize A/Plus mining");
        }
        assert!(crate::admit_board_desc_runtime_dispatch(
            BoardDesc::lookup(target), crate::RuntimeDispatchKind::Serial, true,
            Some(AsicProtocolIdentity::Bm1368),
        ).is_err(), "foreign ASIC cannot produce the route token");
    }
}

#[cfg(feature = "lab")]
fn construct_with_explicit_lab_image(
    target: &'static str, name: &str, count: u8,
) -> Result<SerialMiner> {
    let mut config = DcentraldConfig::management_only_default();
    config.mining.enabled = true;
    config.mining.model = Some(name.into());
    config.mining.serial_chip_count = Some(count);
    config.mining.passthrough = false;
    let authority = crate::runtime_image_admission::RuntimeImageAuthority::Lab {
        board_target: target,
    };
    let admission = crate::RuntimeDispatchAdmission::bind(
        declared(target, AsicProtocolIdentity::Bm1362), Some(authority), false,
    ).unwrap();
    SerialMiner::new(
        config, CancellationToken::new(), false, false, false, false, false, false,
        None, None, None, admission, None,
    )
}

#[cfg(feature = "lab")]
#[test]
fn lab_image_constructor_reaches_exact_a_and_plus_without_hardware() {
    // Existing explicit lab feature supplies only image scope. new() itself
    // performs no hardware I/O; run() and physical admission are not invoked.
    for (target, name, count) in [
        ("am3-s19jproa", "Antminer S19j Pro A", 126u8),
        ("am3-s19jproplus", "Antminer S19j Pro+", 120),
    ] {
        assert!(construct_with_explicit_lab_image(target, name, count).is_ok());
    }
}

#[cfg(feature = "lab")]
#[test]
fn lab_image_constructor_rejects_classic_metadata_on_both_nopic_routes() {
    for (target, count) in [("am3-s19jproa", 126u8), ("am3-s19jproplus", 120)] {
        let error = construct_with_explicit_lab_image(target, "s19jpro", count)
            .err().expect("Classic must not borrow a NoPic profile").to_string();
        assert!(error.contains("does not match exact BM1362 AML route"), "{error}");
    }
}

#[cfg(feature = "lab")]
#[test]
fn lab_image_constructor_rejects_swapped_a_and_plus_models() {
    for (target, name, count) in [
        ("am3-s19jproa", "s19jproplus", 126u8),
        ("am3-s19jproplus", "s19jproa", 120),
    ] {
        assert!(construct_with_explicit_lab_image(target, name, count).is_err());
    }
}

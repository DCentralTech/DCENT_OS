//!  nopic-capsule lane: noPIC SKU voltage-control variant profiles.
//!
//! The five Braiins noPIC SKUs — S19k Pro, S19 XP, S19j Pro, S19j Pro+,
//! S19j noPIC — ship WITHOUT the PIC/dsPIC hashboard voltage controller
//! (factory PIC omission). On those units voltage control must REFUSE:
//! there is no controller to drive, so a dsPIC/PIC actuation path can
//! never be correct. This module is the typed posture statement the
//! capsule variant carries (census row G-016; the wave-16 model-longtail
//! registry already resolves the VARIANTS through their base model keys —
//! this module adds the electrical posture the base keys cannot express).
//!
//! Evidence anchors (public corpus only):
//! -  rows 25/28/31/33/34:
//!   the five noPIC variants are factory PIC omissions that "ride" the
//!   base model keys (s19j, s19jpro, s19jproplus, s19k, s19xp);
//! - BHB5690x `Config.ini` family: `Has_Pic: false`
//!   (`crate::s19k_nopic_admission`, RE-4A);
//! - the am2 XIL hazard: `am2-s19j` normally drives a live `DspicController`
//!   (fw89), so the S19j noPIC variant on that carrier is exactly the unit
//!   that must never receive the dsPIC actuation path its base key admits;
//! - the electrical law this crate already states elsewhere: a "noPIC"
//!   control-board posture selects [`VoltageRailAdapterKind::ExternalDacNoPic`]
//!   in `dcentrald-common` and energizing refuses there; this profile module
//!   is the pure SKU-level SSOT for the same refusal, so the capsule, the
//!   planner and the registry can all cite one named error.
//!
//! ## Authority ceiling (law of this module)
//!
//! Nothing here authorizes voltage mutation, energization, controller
//! selection, mining, or any physical hardware operation. The ONLY voltage
//! statement this module can make is a REFUSAL with a named error. The
//! management surface (identity, fans, sensors, pool/work management,
//! telemetry readout) is enumerated as admitted so "voltage refuses" never
//! silently degrades into "everything refuses". Safe-off on a noPIC unit
//! belongs to the retained GPIO437 / kernel power owner — never to a
//! PIC-class adapter pretending a controller exists.

/// The named error every voltage actuation request against a noPIC variant
/// returns. Load-bearing: the capsule builder's marker and the python
/// pinning suite pin this same phrase (source-level cross-language pin).
pub const NOPIC_VOLTAGE_ACTUATION_REFUSED: &str = "noPIC voltage actuation refused: this SKU \
     ships without a PIC/dsPIC voltage controller (factory PIC omission) — there is no \
     controller to drive; rail cut belongs to the retained GPIO437/kernel power owner, \
     never a PIC-class adapter, never raw-dd pl35x";

/// Which carrier family a noPIC variant rides (hazard context only — the
/// refusal is carrier-independent).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NopicCarrier {
    /// Amlogic A113D control board (the am3 class).
    Amlogic,
    /// Zynq am2 XIL control board — the carrier whose BASE row drives a
    /// live dsPIC (am2-s19j), making the variant's refusal the load-bearing
    /// electrical gate.
    ZynqAm2,
}

/// One Braiins noPIC SKU variant profile (G-016).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NopicVariantProfile {
    /// Vendor SKU label (the census spelling).
    pub sku_label: &'static str,
    /// Base model key the variant resolves through (wave-16 model-longtail).
    pub base_model_key: &'static str,
    /// Hashboard silicon family label.
    pub chip_label: &'static str,
    /// ASIC chip id (census domain, e.g. `0x1366`).
    pub chip_id: u16,
    /// Registered board_target(s) the variant may present as (the base
    /// key's rows — the variant adds no board row of its own).
    pub base_board_targets: &'static [&'static str],
    /// Carrier family.
    pub carrier: NopicCarrier,
}

/// The five Braiins noPIC SKU variant profiles, pinned. Order follows the
/// COVERAGE.md model-union numbering (25, 28, 31, 33, 34).
pub const NOPIC_VARIANT_PROFILES: &[NopicVariantProfile] = &[
    NopicVariantProfile {
        sku_label: "S19j noPIC",
        base_model_key: "s19j",
        chip_label: "BM1362",
        chip_id: 0x1362,
        base_board_targets: &["am2-s19j"],
        carrier: NopicCarrier::ZynqAm2,
    },
    NopicVariantProfile {
        sku_label: "S19j Pro noPIC",
        base_model_key: "s19jpro",
        chip_label: "BM1362",
        chip_id: 0x1362,
        base_board_targets: &["am3-s19jpro-aml"],
        carrier: NopicCarrier::Amlogic,
    },
    NopicVariantProfile {
        sku_label: "S19j Pro+ noPIC",
        base_model_key: "s19jproplus",
        chip_label: "BM1362",
        chip_id: 0x1362,
        base_board_targets: &["am3-s19jproplus"],
        carrier: NopicCarrier::Amlogic,
    },
    NopicVariantProfile {
        sku_label: "S19k Pro noPIC",
        base_model_key: "s19k",
        chip_label: "BM1366",
        chip_id: 0x1366,
        base_board_targets: &["am3-s19k", "am3-s19kpro"],
        carrier: NopicCarrier::Amlogic,
    },
    NopicVariantProfile {
        sku_label: "S19 XP noPIC",
        base_model_key: "s19xp",
        chip_label: "BM1366",
        chip_id: 0x1366,
        base_board_targets: &["am3-s19xp"],
        carrier: NopicCarrier::Amlogic,
    },
];

/// Resolve a noPIC variant through its base model key (the wave-16
/// model-longtail resolution law). Unknown keys return `None` — a PIC unit
/// must never be handed a noPIC posture by accident.
pub fn nopic_variant_for_model_key(key: &str) -> Option<&'static NopicVariantProfile> {
    NOPIC_VARIANT_PROFILES
        .iter()
        .find(|p| p.base_model_key == key)
}

/// Resolve a noPIC variant through any board_target it may present as
/// (including the deployed `am3-s19kpro` marker identity, which resolves
/// through base `am3-s19k`).
pub fn nopic_variant_for_board_target(
    board_target: &str,
) -> Option<&'static NopicVariantProfile> {
    NOPIC_VARIANT_PROFILES
        .iter()
        .find(|p| p.base_board_targets.contains(&board_target))
}

/// A PIC/dsPIC-class voltage controller being requested against a noPIC
/// variant. Every variant refuses EVERY class — the enum exists so the
/// refusal can NAME what was attempted (an unnamed refusal cannot be
/// audited).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NopicVoltageControllerRequest {
    Pic16F1704,
    DsPic33Ep,
    Pic1704,
    Bm1396FramedI2c11,
    ClassicAmlApplication89,
    Unknown(&'static str),
}

impl NopicVoltageControllerRequest {
    /// The controller-class string this request names (aligned with the
    /// forbidden-class vocabulary of
    /// [`crate::s19k_nopic_admission::is_forbidden_pic_voltage_class`]).
    pub const fn class_str(self) -> &'static str {
        match self {
            Self::Pic16F1704 => "pic16f1704",
            Self::DsPic33Ep => "dspic33ep",
            Self::Pic1704 => "pic1704",
            Self::Bm1396FramedI2c11 => "bm1396_framed_i2c11",
            Self::ClassicAmlApplication89 => "classic_aml_application89",
            Self::Unknown(s) => s,
        }
    }
}

/// A voltage op being requested against a noPIC variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NopicVoltageOp {
    SetMv { mv: u16 },
    Enable,
    Heartbeat,
    Disable,
    Measure,
}

impl NopicVoltageOp {
    /// Energizing or reprogramming ops (the primary hazard).
    pub const fn is_energizing(self) -> bool {
        matches!(self, Self::SetMv { .. } | Self::Enable)
    }
}

/// The typed, named refusal every voltage op on a noPIC variant returns.
/// The refusal IS the deliverable — there is no `Ok` variant for voltage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NopicVoltageRefusal {
    pub sku_label: &'static str,
    pub base_model_key: &'static str,
    pub requested_controller: NopicVoltageControllerRequest,
    pub op: NopicVoltageOp,
}

impl std::fmt::Display for NopicVoltageRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} [{} noPIC variant / base key {}]: (requested controller class {:?}, op {:?})",
            NOPIC_VOLTAGE_ACTUATION_REFUSED,
            self.sku_label,
            self.base_model_key,
            self.requested_controller.class_str(),
            self.op,
        )
    }
}

impl std::error::Error for NopicVoltageRefusal {}

/// Adjudicate a voltage op against a noPIC variant profile. This function
/// has NO success path by construction: every (controller, op) pair on a
/// noPIC SKU refuses with the named error. `Disable` refuses too — there is
/// no PIC-class controller to send a cut to; the correct cut path (the
/// retained GPIO437 / kernel power owner) is named in the refusal constant.
pub fn refuse_nopic_voltage_op(
    profile: &NopicVariantProfile,
    requested_controller: NopicVoltageControllerRequest,
    op: NopicVoltageOp,
) -> NopicVoltageRefusal {
    NopicVoltageRefusal {
        sku_label: profile.sku_label,
        base_model_key: profile.base_model_key,
        requested_controller,
        op,
    }
}

/// Management-side facets that keep working on a noPIC variant (the
/// "everything management-side works" half of the G-016 posture). Voltage
/// is deliberately absent from this list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NopicManagementFacet {
    Identity,
    Fans,
    Sensors,
    PoolAndWork,
    TelemetryReadout,
}

/// The management surface admitted for every noPIC variant. Pure constant
/// table: identical for all five SKUs (the variants differ only in their
/// electrical posture — no management capability is variant-gated).
pub const NOPIC_MANAGEMENT_SURFACE: &[NopicManagementFacet] = &[
    NopicManagementFacet::Identity,
    NopicManagementFacet::Fans,
    NopicManagementFacet::Sensors,
    NopicManagementFacet::PoolAndWork,
    NopicManagementFacet::TelemetryReadout,
];

// ---------------------------------------------------------------------------
// Capsule voltage-marker adjudication (host-side cross-proof law)
// ---------------------------------------------------------------------------

/// The voltage posture marker a capsule carries. The wave-20 capsule
/// variant stamps `etc/dcentos/voltage_profile` = `nopic` into the root
/// cpio and mirrors it in MANIFEST.json; base (PIC-fitted) capsules carry
/// no marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapsuleVoltageMarker {
    NoPic { base_model_key: &'static str },
    Absent,
}

/// A voltage plan being asked of a capsule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoltagePlanRequest {
    /// A PIC/dsPIC-class controller actuation plan.
    Controller(NopicVoltageControllerRequest),
    /// Applying the noPIC voltage-refusal posture itself (what a noPIC unit
    /// installs with).
    NoPicPosture { base_model_key: &'static str },
}

/// Typed refusals for the capsule cross-proof (the "PIC plan on a noPIC
/// capsule refuses AND noPIC posture on an unmarked capsule refuses" law).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CapsuleVoltagePlanRefusal {
    /// A PIC-class plan against a noPIC-marked capsule: the exact G-016
    /// hazard, refused by name.
    #[error("noPIC capsule marker (base key {base_model_key}) refuses the {requested:?} \
            voltage plan: no PIC/dsPIC controller exists on this unit — noPIC voltage \
            actuation refused (factory PIC omission)")]
    NoPicCapsuleRefusesControllerPlan {
        base_model_key: &'static str,
        requested: NopicVoltageControllerRequest,
    },
    /// A noPIC posture against a capsule with no marker: the base capsule
    /// is PIC-fitted; treating its unit as noPIC would strand the real
    /// controller's safety state (heartbeats/cuts), so the mismatch
    /// refuses.
    #[error("noPIC posture request for base key {requested_base_model_key} refused: \
            capsule carries no noPIC voltage_profile marker (PIC-fitted base image) — \
            posture and capsule must match")]
    UnmarkedCapsuleRefusesNoPicPosture {
        requested_base_model_key: &'static str,
    },
    /// The marker's base key and the posture's base key disagree: a variant
    /// identity may never float between models.
    #[error("noPIC posture request for base key {requested_base_model_key} refused: \
            capsule marker names base key {marker_base_model_key} — variant identity \
            mismatch")]
    NoPicVariantIdentityMismatch {
        marker_base_model_key: &'static str,
        requested_base_model_key: &'static str,
    },
}

/// Adjudicate a voltage plan against a capsule's voltage marker.
///
/// - noPIC-marked capsule + PIC-class plan → refuse (G-016 hazard);
/// - unmarked (PIC-fitted) capsule + noPIC posture → refuse (stranded
///   controller safety state);
/// - noPIC-marked capsule + noPIC posture with the SAME base key → admit
///   (that is the variant installing with correct electrical posture);
/// - mismatched base keys → refuse (variant identity mismatch).
///
/// This is the pure law; the capsule builder + its pinning suite are the
/// byte-level edge (marker in cpio + MANIFEST), and the python helper pins
/// the same phrase cross-language.
pub fn admit_voltage_plan_against_capsule(
    marker: CapsuleVoltageMarker,
    request: VoltagePlanRequest,
) -> Result<(), CapsuleVoltagePlanRefusal> {
    match (marker, request) {
        (
            CapsuleVoltageMarker::NoPic { base_model_key },
            VoltagePlanRequest::Controller(requested),
        ) => Err(CapsuleVoltagePlanRefusal::NoPicCapsuleRefusesControllerPlan {
            base_model_key,
            requested,
        }),
        (CapsuleVoltageMarker::Absent, VoltagePlanRequest::NoPicPosture { base_model_key }) => {
            Err(CapsuleVoltagePlanRefusal::UnmarkedCapsuleRefusesNoPicPosture {
                requested_base_model_key: base_model_key,
            })
        }
        (
            CapsuleVoltageMarker::NoPic {
                base_model_key: marker_key,
            },
            VoltagePlanRequest::NoPicPosture {
                base_model_key: request_key,
            },
        ) if marker_key == request_key => Ok(()),
        (
            CapsuleVoltageMarker::NoPic {
                base_model_key: marker_key,
            },
            VoltagePlanRequest::NoPicPosture {
                base_model_key: request_key,
            },
        ) => Err(CapsuleVoltagePlanRefusal::NoPicVariantIdentityMismatch {
            marker_base_model_key: marker_key,
            requested_base_model_key: request_key,
        }),
        // An unmarked (PIC-fitted) capsule serving a PIC-class plan is the
        // pre-existing base-tier story — out of this module's scope; the
        // base rows' own admission laws govern it.
        (CapsuleVoltageMarker::Absent, VoltagePlanRequest::Controller(_)) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s19k_nopic_admission::is_forbidden_pic_voltage_class;

    const CONTROLLER_CLASSES: &[NopicVoltageControllerRequest] = &[
        NopicVoltageControllerRequest::Pic16F1704,
        NopicVoltageControllerRequest::DsPic33Ep,
        NopicVoltageControllerRequest::Pic1704,
        NopicVoltageControllerRequest::Bm1396FramedI2c11,
        NopicVoltageControllerRequest::ClassicAmlApplication89,
        NopicVoltageControllerRequest::Unknown("some_pic_class"),
    ];

    #[test]
    fn exactly_five_braiins_nopic_skus_are_pinned() {
        let labels: Vec<_> = NOPIC_VARIANT_PROFILES
            .iter()
            .map(|p| p.sku_label)
            .collect();
        assert_eq!(
            labels,
            &[
                "S19j noPIC",
                "S19j Pro noPIC",
                "S19j Pro+ noPIC",
                "S19k Pro noPIC",
                "S19 XP noPIC",
            ],
            "the five G-016 SKUs, COVERAGE.md order"
        );
        // base keys are unique (a base model carries at most one variant row)
        let mut keys: Vec<_> = NOPIC_VARIANT_PROFILES
            .iter()
            .map(|p| p.base_model_key)
            .collect();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), NOPIC_VARIANT_PROFILES.len());
    }

    #[test]
    fn variants_resolve_through_base_model_keys() {
        for (key, sku) in [
            ("s19j", "S19j noPIC"),
            ("s19jpro", "S19j Pro noPIC"),
            ("s19jproplus", "S19j Pro+ noPIC"),
            ("s19k", "S19k Pro noPIC"),
            ("s19xp", "S19 XP noPIC"),
        ] {
            let p = nopic_variant_for_model_key(key)
                .unwrap_or_else(|| panic!("base key {key} must resolve"));
            assert_eq!(p.sku_label, sku);
        }
        // PIC-fitted sibling keys must NOT resolve a noPIC posture.
        for key in ["s19jproa", "s19jxp", "s21", "s19pro", "s19"] {
            assert!(
                nopic_variant_for_model_key(key).is_none(),
                "{key} is not a noPIC variant base key"
            );
        }
    }

    #[test]
    fn board_target_resolution_covers_the_deployed_s19kpro_marker() {
        // The deployed S19k Pro NoPic identity stamps board_target
        // am3-s19kpro and resolves through base am3-s19k; both must land on
        // the S19k Pro noPIC variant.
        for bt in ["am3-s19k", "am3-s19kpro"] {
            let p = nopic_variant_for_board_target(bt)
                .unwrap_or_else(|| panic!("board {bt} must resolve"));
            assert_eq!(p.sku_label, "S19k Pro noPIC");
        }
        let am2 = nopic_variant_for_board_target("am2-s19j").expect("am2-s19j");
        assert_eq!(am2.sku_label, "S19j noPIC");
        assert_eq!(am2.carrier, NopicCarrier::ZynqAm2);
        // A board outside the five SKUs resolves nothing.
        assert!(nopic_variant_for_board_target("am3-s21").is_none());
        assert!(nopic_variant_for_board_target("am2-s19pro").is_none());
    }

    #[test]
    fn chip_labels_match_the_silicon_tables() {
        // The variant rows' silicon families must agree with the baked
        // family tables (no invented chips).
        for p in NOPIC_VARIANT_PROFILES {
            let table_family = match p.chip_id {
                0x1362 => crate::bm1362::BM1362_TABLE.chip_family,
                0x1366 => crate::bm1366::BM1366_TABLE.chip_family,
                other => panic!("unexpected chip id 0x{other:04X}"),
            };
            assert_eq!(p.chip_label, table_family, "{}", p.sku_label);
        }
    }

    #[test]
    fn every_sku_refuses_every_controller_class_and_op() {
        for profile in NOPIC_VARIANT_PROFILES {
            for class in CONTROLLER_CLASSES {
                for op in [
                    NopicVoltageOp::SetMv { mv: 12_000 },
                    NopicVoltageOp::Enable,
                    NopicVoltageOp::Heartbeat,
                    NopicVoltageOp::Disable,
                    NopicVoltageOp::Measure,
                ] {
                    let refusal =
                        refuse_nopic_voltage_op(profile, *class, op);
                    let msg = refusal.to_string();
                    assert!(
                        msg.contains(NOPIC_VOLTAGE_ACTUATION_REFUSED),
                        "{msg}"
                    );
                    assert!(msg.contains(profile.sku_label), "{msg}");
                    assert!(msg.contains(profile.base_model_key), "{msg}");
                    assert!(msg.contains(class.class_str()), "{msg}");
                }
            }
        }
    }

    #[test]
    fn the_named_refusal_states_the_electrical_law() {
        // The named error must say: no controller to drive (factory PIC
        // omission), cut belongs to the retained GPIO437/kernel owner,
        // never a PIC-class adapter, never raw-dd pl35x.
        for needle in [
            "noPIC voltage actuation refused",
            "factory PIC omission",
            "there is no controller to drive",
            "GPIO437/kernel power owner",
            "never raw-dd pl35x",
        ] {
            assert!(
                NOPIC_VOLTAGE_ACTUATION_REFUSED.contains(needle),
                "named refusal must state {needle}"
            );
        }
    }

    #[test]
    fn am2_s19j_nopic_refuses_the_base_keys_dspic_path() {
        // The load-bearing G-016 hazard: am2-s19j's BASE row drives a live
        // DspicController (fw89). The S19j noPIC variant on that carrier
        // must refuse exactly that class, by name.
        let profile = nopic_variant_for_board_target("am2-s19j").unwrap();
        assert_eq!(profile.carrier, NopicCarrier::ZynqAm2);
        let refusal = refuse_nopic_voltage_op(
            profile,
            NopicVoltageControllerRequest::DsPic33Ep,
            NopicVoltageOp::SetMv { mv: 13_800 },
        );
        let msg = refusal.to_string();
        assert!(msg.contains("dspic33ep"), "{msg}");
        assert!(msg.contains("S19j noPIC"), "{msg}");
        assert!(msg.contains("SetMv"), "{msg}");
    }

    #[test]
    fn management_surface_admits_management_only_never_voltage() {
        for profile in NOPIC_VARIANT_PROFILES {
            // the surface is the shared constant — no SKU gates management
            assert_eq!(NOPIC_MANAGEMENT_SURFACE.len(), 5);
            assert!(NOPIC_MANAGEMENT_SURFACE
                .contains(&NopicManagementFacet::Identity));
            assert!(NOPIC_MANAGEMENT_SURFACE
                .contains(&NopicManagementFacet::Fans));
            assert!(NOPIC_MANAGEMENT_SURFACE
                .contains(&NopicManagementFacet::Sensors));
            assert!(NOPIC_MANAGEMENT_SURFACE
                .contains(&NopicManagementFacet::PoolAndWork));
            assert!(NOPIC_MANAGEMENT_SURFACE
                .contains(&NopicManagementFacet::TelemetryReadout));
            // voltage is not a facet and never becomes one: the only
            // voltage statement is a refusal
            let _ = profile;
        }
    }

    #[test]
    fn controller_class_strings_align_with_the_forbidden_pic_vocabulary() {
        // Cross-alignment with the S19k NoPic admission vocabulary: every
        // PIC-class string this module can name is forbidden there too.
        for class in [
            NopicVoltageControllerRequest::Pic16F1704,
            NopicVoltageControllerRequest::DsPic33Ep,
        ] {
            assert!(
                is_forbidden_pic_voltage_class(class.class_str()),
                "{} must be a forbidden PIC voltage class",
                class.class_str()
            );
        }
        // pic1704 (CV/BB short-form) and the framed-0x11/application-0x89
        // classes are this module's own vocabulary (broader than the
        // S19k-specific list) — they must still be non-empty strings so a
        // refusal can name them.
        for class in CONTROLLER_CLASSES {
            assert!(!class.class_str().is_empty());
        }
    }

    #[test]
    fn nopic_capsule_marker_refuses_every_controller_plan() {
        let marker = CapsuleVoltageMarker::NoPic {
            base_model_key: "s19jproplus",
        };
        for class in CONTROLLER_CLASSES {
            match admit_voltage_plan_against_capsule(
                marker,
                VoltagePlanRequest::Controller(*class),
            ) {
                Err(CapsuleVoltagePlanRefusal::NoPicCapsuleRefusesControllerPlan {
                         base_model_key,
                         requested,
                     }) => {
                    assert_eq!(base_model_key, "s19jproplus");
                    assert_eq!(requested, *class);
                }
                other => panic!("expected refuse, got {other:?}"),
            }
        }
    }

    #[test]
    fn unmarked_capsule_refuses_the_nopic_posture_and_vice_versa() {
        // vice versa: a noPIC posture request against a PIC-fitted (base,
        // unmarked) capsule refuses — the stranded-controller hazard.
        match admit_voltage_plan_against_capsule(
            CapsuleVoltageMarker::Absent,
            VoltagePlanRequest::NoPicPosture {
                base_model_key: "s19xp",
            },
        ) {
            Err(CapsuleVoltagePlanRefusal::UnmarkedCapsuleRefusesNoPicPosture {
                requested_base_model_key,
            }) => {
                assert_eq!(requested_base_model_key, "s19xp");
            }
            other => panic!("expected refuse, got {other:?}"),
        }
        // An unmarked capsule serving a PIC-class plan stays the base-tier
        // story (out of variant scope) — admitted here, governed by the
        // base rows' own laws elsewhere.
        assert!(admit_voltage_plan_against_capsule(
            CapsuleVoltageMarker::Absent,
            VoltagePlanRequest::Controller(
                NopicVoltageControllerRequest::DsPic33Ep
            ),
        )
        .is_ok());
    }

    #[test]
    fn matching_nopic_marker_and_posture_admits_variant_identity() {
        // The one admitted combination: the noPIC capsule installing its
        // own noPIC posture (correct electrical posture install).
        for key in ["s19j", "s19jpro", "s19jproplus", "s19k", "s19xp"] {
            assert!(admit_voltage_plan_against_capsule(
                CapsuleVoltageMarker::NoPic { base_model_key: key },
                VoltagePlanRequest::NoPicPosture { base_model_key: key },
            )
            .is_ok());
        }
    }

    #[test]
    fn variant_identity_mismatch_between_marker_and_posture_refuses() {
        match admit_voltage_plan_against_capsule(
            CapsuleVoltageMarker::NoPic {
                base_model_key: "s19k",
            },
            VoltagePlanRequest::NoPicPosture {
                base_model_key: "s19xp",
            },
        ) {
            Err(CapsuleVoltagePlanRefusal::NoPicVariantIdentityMismatch {
                marker_base_model_key,
                requested_base_model_key,
            }) => {
                assert_eq!(marker_base_model_key, "s19k");
                assert_eq!(requested_base_model_key, "s19xp");
            }
            other => panic!("expected refuse, got {other:?}"),
        }
    }

    #[test]
    fn refusal_error_impl_is_usable_as_a_named_error() {
        // The refusal must be a real error type (callers propagate it, they
        // do not stringify-and-drop).
        let profile = nopic_variant_for_model_key("s19k").unwrap();
        let refusal: Box<dyn std::error::Error> = Box::new(refuse_nopic_voltage_op(
            profile,
            NopicVoltageControllerRequest::DsPic33Ep,
            NopicVoltageOp::Enable,
        ));
        assert!(refusal.to_string().contains("noPIC voltage actuation refused"));
        let plan: Box<dyn std::error::Error> = Box::new(
            CapsuleVoltagePlanRefusal::NoPicCapsuleRefusesControllerPlan {
                base_model_key: "s19k",
                requested: NopicVoltageControllerRequest::DsPic33Ep,
            },
        );
        assert!(plan.to_string().contains("noPIC capsule marker"));
    }
}

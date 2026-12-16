//! One-shot admission for the AM2/Zynq BM1362 hybrid hardware route.
//!
//! `AsicProtocolAdmission` proves only that a descriptor and one runtime ASIC
//! identity agree.  It deliberately says nothing about the carrier or the
//! selected work route, so it must not authorize the S19j hybrid engine by
//! itself.  This module binds all startup-only evidence needed by that engine
//! and returns an opaque, non-duplicable capability.

use crate::daemon_lifecycle::PlatformIdentitySnapshot;
use crate::runtime::hardware_info::OBSERVED_CONTROL_BOARD_ZYNQ_AM2;
use crate::RuntimeDispatchKind;
use dcentrald_common::{
    AsicProtocolIdentity, BoardFamily, ChainTransportKind, SlotPolicy, VoltageControllerClass,
    WorkEngineKind,
};

const BOARD_TARGET_S19J_PRO: &str = "am2-s19j";
const BOARD_TARGET_S19J_CLASSIC: &str = "am2-s19j-classic";

pub(crate) const S19J_PRO_DEFAULT_CHIPS_PER_CHAIN: u8 = 126;
pub(crate) const S19J_CLASSIC_BHB42701_CHIPS_PER_CHAIN: u8 = 108;
pub(crate) const S19J_CLASSIC_BHB42701_STOCK_BOARD_NAME: &str = "BHB42701";

/// Capability to construct and enter the AM2/Zynq BM1362 hybrid engine.
///
/// The private seal prevents sibling modules from constructing this value.
/// Deliberately do not implement `Clone` or `Copy`: one successful admission
/// authorizes one engine entry, not an indefinitely reusable protocol fact.
#[must_use = "hybrid route admission must be consumed by the admitted engine"]
#[derive(Debug)]
pub(crate) struct S19jHybridRouteAdmission {
    variant: S19jHybridVariant,
    _seal: Seal,
}

#[derive(Debug)]
enum Seal {
    Admitted,
}

/// Admitted AM2/Zynq BM1362 board variant bound into the hybrid route token.
///
/// - `S19jPro`: `am2-s19j` (BHB426xx, 3 × 126 BM1362, 42 domains × 3, interval 2).
/// - `S19jClassic`: `am2-s19j-classic` (BHB42701, 3 × 108 BM1362, 36 domains × 3,
///   interval 2, retail APW12). Never inherits `a lab unit` Loki overrides or 126-chip
///   S19j Pro geometry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum S19jHybridVariant {
    S19jPro,
    S19jClassic,
}

impl S19jHybridVariant {
    pub(crate) const fn from_board_target(board_target: &str) -> Option<Self> {
        match board_target.as_bytes() {
            b"am2-s19j" => Some(Self::S19jPro),
            b"am2-s19j-classic" => Some(Self::S19jClassic),
            _ => None,
        }
    }

    pub(crate) const fn board_target(self) -> &'static str {
        match self {
            Self::S19jPro => BOARD_TARGET_S19J_PRO,
            Self::S19jClassic => BOARD_TARGET_S19J_CLASSIC,
        }
    }

    pub(crate) const fn default_chips_per_chain(self) -> u8 {
        match self {
            Self::S19jPro => S19J_PRO_DEFAULT_CHIPS_PER_CHAIN,
            Self::S19jClassic => S19J_CLASSIC_BHB42701_CHIPS_PER_CHAIN,
        }
    }

    pub(crate) const fn address_interval(self) -> u8 {
        // floor(256 / 126) == 2 and floor(256 / 108) == 2.
        2
    }

    pub(crate) const fn voltage_domains(self) -> u8 {
        match self {
            Self::S19jPro => 42,
            Self::S19jClassic => 36,
        }
    }

    pub(crate) const fn chips_per_domain(self) -> u8 {
        3
    }

    pub(crate) const fn expected_stock_board_name(self) -> Option<&'static str> {
        match self {
            Self::S19jPro => None,
            Self::S19jClassic => Some(S19J_CLASSIC_BHB42701_STOCK_BOARD_NAME),
        }
    }

    pub(crate) const fn banner_label(self) -> &'static str {
        match self {
            Self::S19jPro => "S19J PRO HYBRID MINING (Serial init + FPGA work, APW121215a PSU)",
            Self::S19jClassic => {
                "S19J CLASSIC HYBRID MINING (BHB42701 3x108 BM1362 interval 2, APW12 PSU)"
            }
        }
    }
}

impl S19jHybridRouteAdmission {
    pub(crate) const fn variant(&self) -> S19jHybridVariant {
        self.variant
    }

    pub(crate) const fn board_target(&self) -> &'static str {
        self.variant.board_target()
    }

    pub(crate) const fn default_chips_per_chain(&self) -> u8 {
        self.variant.default_chips_per_chain()
    }
}

/// Bind immutable startup identity to the exact hardware-owning route.
///
/// This is intentionally narrower than generic `BoardDesc` dispatch
/// admission.  A different carrier can carry the same BM1362 hashboard and
/// still require completely different GPIO, I2C, UART, reset, and work paths.
/// The platform marker is not required here: explicit `--s19j-hybrid` has
/// historically remained usable when that optional package marker is absent.
pub(crate) fn admit_s19j_hybrid_route(
    identity: &PlatformIdentitySnapshot,
    dispatch: RuntimeDispatchKind,
    configured_asic_protocol: Option<AsicProtocolIdentity>,
) -> Result<S19jHybridRouteAdmission, String> {
    if dispatch != RuntimeDispatchKind::S19jHybrid {
        return Err(format!(
            "AM2 BM1362 hybrid admission requires the s19j-hybrid runtime route, got {}",
            dispatch.label()
        ));
    }

    let variant = S19jHybridVariant::from_board_target(identity.board_target()).ok_or_else(|| {
        format!(
            "AM2 BM1362 hybrid admission requires declared board target {BOARD_TARGET_S19J_PRO} or {BOARD_TARGET_S19J_CLASSIC}, got {:?}",
            identity.board_target()
        )
    })?;
    let expected_target = variant.board_target();

    let board_desc = identity.board_desc.ok_or_else(|| {
        format!("AM2 BM1362 hybrid admission requires the registered {expected_target} BoardDesc")
    })?;
    if board_desc.board_target != identity.board_target() {
        return Err(format!(
            "immutable board target {:?} contradicts bound BoardDesc {}",
            identity.board_target(),
            board_desc.board_target
        ));
    }

    let exact_facets = board_desc.board_target == expected_target
        && board_desc.family == BoardFamily::Zynq
        && board_desc.chain_transport == ChainTransportKind::ZynqHybrid
        && board_desc.work_engine == WorkEngineKind::SerialWork
        && board_desc.asic_protocol == AsicProtocolIdentity::Bm1362
        && board_desc.voltage_controller == VoltageControllerClass::DsPic33Ep
        && board_desc.slot_policy == SlotPolicy::ZynqAbFwSetenv;
    if !exact_facets {
        return Err(format!(
            "BoardDesc {} is not the exact AM2/Zynq BM1362 hybrid composition",
            board_desc.board_target
        ));
    }

    // Bind the detector's canonical AM2 fabric observation only. Product
    // suffixes are not carrier evidence; hashboard/ASIC proof remains at its
    // independent admission boundary.
    if identity.observed_control_board != OBSERVED_CONTROL_BOARD_ZYNQ_AM2 {
        return Err(format!(
            "declared AM2 hybrid composition contradicts observed control board {:?}",
            identity.observed_control_board
        ));
    }

    if configured_asic_protocol != Some(AsicProtocolIdentity::Bm1362) {
        return Err(format!(
            "AM2 BM1362 hybrid admission requires exact configured ASIC identity Bm1362, got {configured_asic_protocol:?}"
        ));
    }

    Ok(S19jHybridRouteAdmission {
        variant,
        _seal: Seal::Admitted,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOURCE: &str = include_str!("s19j_hybrid_admission.rs");

    fn identity(board_target: &str, observed_control_board: &str) -> PlatformIdentitySnapshot {
        PlatformIdentitySnapshot {
            declared_board_target: Some(board_target.to_string()),
            observed_board_target: None,
            board_desc: dcentrald_common::BoardDesc::lookup(board_target),
            declared_platform_marker: Some("zynq-bm3-am2".to_string()),
            declared_subtype: None,
            declared_psu_hardware_variant: None,
            observed_control_board: observed_control_board.to_string(),
        }
    }

    const PROMOTED_S19J_CLASSIC_DESC: dcentrald_common::BoardDesc = {
        let mut desc = dcentrald_common::BoardDesc::am2_s19j_classic();
        desc.chain_transport = ChainTransportKind::ZynqHybrid;
        desc.work_engine = WorkEngineKind::SerialWork;
        desc.voltage_controller = VoltageControllerClass::DsPic33Ep;
        desc.slot_policy = SlotPolicy::ZynqAbFwSetenv;
        desc
    };

    #[test]
    fn exact_am2_zynq_bm1362_hybrid_composition_is_admitted() {
        let admission = admit_s19j_hybrid_route(
            &identity(BOARD_TARGET_S19J_PRO, OBSERVED_CONTROL_BOARD_ZYNQ_AM2),
            RuntimeDispatchKind::S19jHybrid,
            Some(AsicProtocolIdentity::Bm1362),
        )
        .expect("the canonical AM2/Zynq BM1362 hybrid composition must admit");
        assert_eq!(admission.variant(), S19jHybridVariant::S19jPro);
        assert_eq!(admission.board_target(), "am2-s19j");
        assert_eq!(admission.default_chips_per_chain(), 126);
        assert_eq!(admission.variant().address_interval(), 2);
        assert_eq!(admission.variant().voltage_domains(), 42);
        assert_eq!(admission.variant().chips_per_domain(), 3);
    }

    #[test]
    fn s19j_classic_unpromoted_capture_first_desc_fails_closed() {
        // Until BoardDesc::am2_s19j_classic() is promoted to ZynqHybrid/SerialWork/
        // DsPic33Ep/ZynqAbFwSetenv, admission must refuse its CaptureFirst facets.
        let unpromoted = identity(BOARD_TARGET_S19J_CLASSIC, OBSERVED_CONTROL_BOARD_ZYNQ_AM2);
        let desc = unpromoted.board_desc.expect("am2-s19j-classic registered");
        if desc.chain_transport != ChainTransportKind::ZynqHybrid {
            assert!(
                admit_s19j_hybrid_route(
                    &unpromoted,
                    RuntimeDispatchKind::S19jHybrid,
                    Some(AsicProtocolIdentity::Bm1362),
                )
                .is_err(),
                "unpromoted CaptureFirst am2-s19j-classic must fail closed"
            );
        }
    }

    #[test]
    fn s19j_classic_promoted_bhb42701_admits_exact_108chip_geometry() {
        let mut snap = identity(BOARD_TARGET_S19J_CLASSIC, OBSERVED_CONTROL_BOARD_ZYNQ_AM2);
        snap.board_desc = Some(&PROMOTED_S19J_CLASSIC_DESC);

        let admission = admit_s19j_hybrid_route(
            &snap,
            RuntimeDispatchKind::S19jHybrid,
            Some(AsicProtocolIdentity::Bm1362),
        )
        .expect("promoted am2-s19j-classic AM2/Zynq BM1362 composition must admit");
        assert_eq!(admission.variant(), S19jHybridVariant::S19jClassic);
        assert_eq!(admission.board_target(), "am2-s19j-classic");
        assert_eq!(admission.default_chips_per_chain(), 108);
        assert_eq!(admission.variant().address_interval(), 2);
        assert_eq!(admission.variant().voltage_domains(), 36);
        assert_eq!(admission.variant().chips_per_domain(), 3);
        assert_eq!(
            admission.variant().expected_stock_board_name(),
            Some("BHB42701")
        );

        // Wrong observed carrier contradicts AM2 even with promoted BoardDesc.
        let mut wrong_carrier = snap;
        wrong_carrier.observed_control_board = "BeagleBone S9".to_string();
        assert!(admit_s19j_hybrid_route(
            &wrong_carrier,
            RuntimeDispatchKind::S19jHybrid,
            Some(AsicProtocolIdentity::Bm1362),
        )
        .is_err());

        // Mismatched BoardDesc (am2-s19j Pro descriptor bound to am2-s19j-classic) fails closed.
        let mut cross_desc = identity(BOARD_TARGET_S19J_CLASSIC, OBSERVED_CONTROL_BOARD_ZYNQ_AM2);
        cross_desc.board_desc = dcentrald_common::BoardDesc::lookup(BOARD_TARGET_S19J_PRO);
        assert!(admit_s19j_hybrid_route(
            &cross_desc,
            RuntimeDispatchKind::S19jHybrid,
            Some(AsicProtocolIdentity::Bm1362),
        )
        .is_err());
    }

    #[test]
    fn same_bm1362_on_other_carriers_cannot_launder_protocol_admission() {
        for (board_target, observed_control_board) in [
            ("am3-bb-s19jpro", "BeagleBone S9"),
            ("am3-s19jpro-aml", "AML Amlogic"),
            ("am3-s19jplus", "AML Amlogic"),
            ("cv1835-s19jpro", "CVITEK CV1835"),
        ] {
            let desc = dcentrald_common::BoardDesc::lookup(board_target)
                .expect("same-BM1362 comparison target must be registered");
            assert_eq!(desc.asic_protocol, AsicProtocolIdentity::Bm1362);
            assert!(
                admit_s19j_hybrid_route(
                    &identity(board_target, observed_control_board),
                    RuntimeDispatchKind::S19jHybrid,
                    Some(AsicProtocolIdentity::Bm1362),
                )
                .is_err(),
                "same ASIC protocol on {board_target} must not authorize the AM2 hybrid route"
            );
        }
    }

    #[test]
    fn stale_am2_declaration_on_wrong_observed_carrier_fails_closed() {
        for observed_control_board in ["Zynq am1-s9", "BeagleBone S9", "AML Amlogic", "Unknown"] {
            assert!(
                admit_s19j_hybrid_route(
                    &identity(BOARD_TARGET_S19J_PRO, observed_control_board),
                    RuntimeDispatchKind::S19jHybrid,
                    Some(AsicProtocolIdentity::Bm1362),
                )
                .is_err(),
                "observed carrier {observed_control_board} must contradict AM2 admission"
            );
        }
    }

    #[test]
    fn wrong_route_or_asic_identity_fails_closed() {
        let am2 = identity(BOARD_TARGET_S19J_PRO, OBSERVED_CONTROL_BOARD_ZYNQ_AM2);
        assert!(admit_s19j_hybrid_route(
            &am2,
            RuntimeDispatchKind::Serial,
            Some(AsicProtocolIdentity::Bm1362),
        )
        .is_err());
        assert!(admit_s19j_hybrid_route(
            &am2,
            RuntimeDispatchKind::S19jHybrid,
            Some(AsicProtocolIdentity::Bm1398),
        )
        .is_err());
        assert!(admit_s19j_hybrid_route(&am2, RuntimeDispatchKind::S19jHybrid, None,).is_err());
    }

    #[test]
    fn route_capability_has_no_public_mint_clone_or_copy_surface() {
        let production = SOURCE
            .split("#[cfg(test)]")
            .next()
            .expect("production source prefix");

        assert!(production.contains("pub(crate) struct S19jHybridRouteAdmission"));
        assert!(production.contains("_seal: Seal"));
        assert!(!production.contains("pub struct S19jHybridRouteAdmission"));
        assert!(!production.contains("pub fn admit_s19j_hybrid_route"));
        assert!(!production.contains("impl Clone for S19jHybridRouteAdmission"));
        assert!(!production.contains("impl Copy for S19jHybridRouteAdmission"));

        let derive = production
            .split("pub(crate) struct S19jHybridRouteAdmission")
            .next()
            .and_then(|prefix| prefix.lines().rev().find(|line| line.contains("derive")))
            .expect("route capability derive");
        assert!(!derive.contains("Clone"));
        assert!(!derive.contains("Copy"));
    }
}

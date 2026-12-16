// SPDX-License-Identifier: GPL-3.0-or-later
// D-Central Technologies - explicit Canaan Avalon Nano 3S development-stage
// profile (adversarial campaign 2026-11-03, lane NANO3S-F).
//
// Before this row the daemon rejected `nano3s` by name as an unknown target
// (`config.rs` test `nano3s_is_a_separate_unknown_target_not_a_nano3_alias`).
// The 2026-11-04 TNA-OS v0.4.7 acquisition (finding T-11) changed the evidence
// basis: we now hold a desk-recovered A3197S register/init map for this exact
// model (see `shared/dcent-avalon-a3197s/src/tna_evidence.rs`), so the model
// is ADMITTED FOR DEVELOPMENT — mirroring exactly how the non-S Nano 3 row is
// admitted: identity-only, descriptive, never energizable, no native TX
// authority, and a fail-closed `validate_for_mining` that names every missing
// production custody requirement.
//
// This row carries identity + receive-side facts only, each with its evidence
// path. It grants neither native UART transmit authority nor mining
// authority, and it never inherits the non-S Nano 3 UART contract (the chain
// UART differs: /dev/uart3 on the RT core vs /dev/ttyS1 on non-S Linux).

use core::fmt;

/// Stable config key for the Nano 3S development-stage target.
pub const NANO3S_MODEL_ID: &str = "nano3s";

/// RT-core chain UART driven by TNA's `asic_miner` (string "/dev/uart3" in the
/// held ELF). NOTE: on this architecture the Linux side does NOT own this UART
/// — TNA drives it from the K230's RT core over Canaan `k_ipcm`
/// (`/dev/ipcm_user`). Our own architecture decision is open (see the
/// NANO3S-FOUNDATION lane note); this field pins the OBSERVED fact.
pub const NANO3S_CHAIN_UART: &str = "/dev/uart3";

/// PLANNED Linux-native chain UART (architecture decision recorded
/// 2026-11-05, plan NANO3S-UART3-BRINGUP §1.1): the K230 `serial@91403000`
/// (DW-APB UART instance 3, base 0x91403000, IRQ 19) enabled as ttyS3 BY DTB
/// ALIAS (`aliases { serial3 = ... }`) on our own image. Distinct from
/// `rt_chain_uart` above, which is the OBSERVED competitor fact: same SoC
/// UART instance, different owner (their RT core vs our Linux). Carrying the
/// plan here records the decision WITHOUT granting any transmit authority —
/// the profile stays identity-only and the engine lane's admission gates own
/// the capability question.
pub const NANO3S_LINUX_CHAIN_UART: &str = "/dev/ttyS3";

/// Exact ASIC count: 12x A3197S (chip-ID loop chips 0..=0xB in the held
/// binary; the RE'd chip-ID register 0x244 expects 0x00A3197A per chip).
pub const NANO3S_REQUIRED_ASIC_COUNT: u8 = 12;

/// Silicon family of the chain.
pub const NANO3S_ASIC: &str = "A3197S";

/// Stock enumeration baud (115200; the mining switch to 3,000,000 baud
/// happens after enumeration, before PLL lock, per stock).
pub const NANO3S_ENUMERATION_BAUD: u32 = 115_200;

/// Source for the identity facts in this row.
pub const NANO3S_PROFILE_EVIDENCE: &str =
    "";
/// Desk-recovered register/init map backing this admission (TNA-OS v0.4.7
/// static RE — a sibling project, cited by path).
pub const NANO3S_REGISTER_MAP_EVIDENCE: &str = "shared/dcent-avalon-a3197s/src/tna_evidence.rs";

/// Every unresolved production requirement for the 3S profile. Operator-facing
/// by design: `validate_for_mining` includes all of them in one error.
pub const NANO3S_MINING_BLOCKERS: [&str; 7] = [
    "independent normally-open whole-device hash-power cut with observed rail collapse",
    "compile-pinned exact power-chain qualification record with numeric cooling, heartbeat, cutoff, and coast-down limits",
    "native A3197S driver live-validated on our own bench (the desk register map is competitor-binary evidence, not bench proof)",
    "complete native Nano 3S init/job contract plus externally protected TX validation",
    "exclusive cooling-actuator custody with fresh fan-tach feedback",
    "exclusive temperature-sensor custody with a stale/sensor-loss cut trip",
    "exclusive watchdog custody with verified expiry-to-cut behavior",
];

const NANO3S_MINING_BLOCKERS_TEXT: &str =
    "independent normally-open whole-device hash-power cut with observed rail collapse; \
     compile-pinned exact power-chain qualification record with numeric cooling, heartbeat, cutoff, and coast-down limits; \
     native A3197S driver live-validated on our own bench (the desk register map is competitor-binary evidence, not bench proof); \
     complete native Nano 3S init/job contract plus externally protected TX validation; \
     exclusive cooling-actuator custody with fresh fan-tach feedback; \
     exclusive temperature-sensor custody with a stale/sensor-loss cut trip; \
     exclusive watchdog custody with verified expiry-to-cut behavior";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nano3sVariant {
    /// The Canaan Avalon Nano 3S (12x A3197S). This is not the non-S Nano 3.
    S,
}

impl fmt::Display for Nano3sVariant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Nano 3S")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nano3sControllerSoc {
    /// Canaan K230 dual-RISC-V (Linux CPU0 + RT-Thread CPU1).
    K230,
}

impl fmt::Display for Nano3sControllerSoc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("K230")
    }
}

/// Identity-only facts for the Canaan Avalon Nano 3S (development stage).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Nano3sTargetProfile {
    pub model_id: &'static str,
    pub product_name: &'static str,
    pub variant: Nano3sVariant,
    pub controller_soc: Nano3sControllerSoc,
    /// OBSERVED chain UART (RT-core /dev/uart3 in the TNA build). Our Linux
    /// driver does not own it; the architectural decision is recorded in the
    /// NANO3S-FOUNDATION lane note.
    pub rt_chain_uart: &'static str,
    /// PLANNED Linux-native chain UART (ttyS3 by DTB alias on our image;
    /// plan NANO3S-UART3-BRINGUP §1.1, 2026-11-05). Planning data only — no
    /// transmit authority rides this field.
    pub linux_chain_uart: &'static str,
    pub asic_family: &'static str,
    pub required_observed_asic_count: u8,
    pub enumeration_baud: u32,
    pub evidence_path: &'static str,
    pub register_map_evidence_path: &'static str,
}

pub const NANO3S: Nano3sTargetProfile = Nano3sTargetProfile {
    model_id: NANO3S_MODEL_ID,
    product_name: "Canaan Avalon Nano 3S",
    variant: Nano3sVariant::S,
    controller_soc: Nano3sControllerSoc::K230,
    rt_chain_uart: NANO3S_CHAIN_UART,
    linux_chain_uart: NANO3S_LINUX_CHAIN_UART,
    asic_family: NANO3S_ASIC,
    required_observed_asic_count: NANO3S_REQUIRED_ASIC_COUNT,
    enumeration_baud: NANO3S_ENUMERATION_BAUD,
    evidence_path: NANO3S_PROFILE_EVIDENCE,
    register_map_evidence_path: NANO3S_REGISTER_MAP_EVIDENCE,
};

impl Nano3sTargetProfile {
    /// Identity resolution never grants permission to transmit on the chain.
    pub const fn native_tx_authorized(&self) -> bool {
        false
    }

    /// Identity resolution never grants permission to energize or mine.
    pub const fn is_energizable(&self) -> bool {
        false
    }

    /// Fail closed while naming every missing production custody requirement.
    pub fn validate_for_mining(&self) -> Result<(), Nano3sProfileError> {
        Err(Nano3sProfileError::NotMiningReady {
            model_id: self.model_id,
            missing: NANO3S_MINING_BLOCKERS_TEXT,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Nano3sProfileError {
    #[error(
        "Nano 3S profile `{model_id}` is identity-only and authorizes neither mining nor native \
         TX; missing: {missing}"
    )]
    NotMiningReady {
        model_id: &'static str,
        missing: &'static str,
    },
}

const NANO3S_ALIASES: [&str; 5] = [
    "nano3s",
    "nano-3s",
    "nano 3s",
    "avalon nano 3s",
    "canaan avalon nano 3s",
];

/// Resolve only the Nano 3S tokens (infallible: 3S resolution never errors —
/// the "never inherit the non-S profile" guard lives in `nano3_profile`,
/// which refuses 3S tokens and points here).
///
/// `Some(..)` means the development-stage 3S profile. `None` means the token
/// is unrelated and may be offered to another registry (including the non-S
/// `nano3_profile`).
pub fn resolve(model: &str) -> Option<&'static Nano3sTargetProfile> {
    let needle = model.trim();
    if NANO3S_ALIASES
        .iter()
        .any(|alias| alias.eq_ignore_ascii_case(needle))
    {
        return Some(&NANO3S);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_pins_only_observed_3s_identity_facts() {
        assert_eq!(NANO3S.model_id, "nano3s");
        assert_eq!(NANO3S.variant, Nano3sVariant::S);
        assert_eq!(NANO3S.controller_soc, Nano3sControllerSoc::K230);
        assert_eq!(NANO3S.rt_chain_uart, "/dev/uart3");
        assert_eq!(NANO3S.asic_family, "A3197S");
        assert_eq!(NANO3S.required_observed_asic_count, 12);
        assert_eq!(NANO3S.enumeration_baud, 115_200);
        assert!(NANO3S
            .register_map_evidence_path
            .ends_with("tna_evidence.rs"));
    }

    /// The planned Linux chain UART is recorded as PLANNING data, distinct
    /// from the observed RT-core fact (plan NANO3S-UART3-BRINGUP §1.1), and
    /// grants no transmit authority.
    #[test]
    fn linux_chain_uart_is_plan_data_distinct_from_the_observed_rt_fact() {
        assert_eq!(NANO3S.linux_chain_uart, "/dev/ttyS3");
        assert_ne!(NANO3S.linux_chain_uart, NANO3S.rt_chain_uart);
        // Identity fields grant no authority — re-checked with the new field.
        assert!(!NANO3S.native_tx_authorized());
        assert!(!NANO3S.is_energizable());
    }

    #[test]
    fn all_3s_aliases_resolve_to_the_dev_stage_profile() {
        for alias in NANO3S_ALIASES {
            assert_eq!(resolve(alias), Some(&NANO3S), "{alias}");
            assert_eq!(resolve(&alias.to_uppercase()), Some(&NANO3S), "{alias}");
        }
        // Unrelated tokens (including the non-S model) fall through.
        assert_eq!(resolve("nano3"), None);
        assert_eq!(resolve("a14x"), None);
    }

    #[test]
    fn identity_grants_neither_native_tx_nor_mining() {
        assert!(!NANO3S.native_tx_authorized());
        assert!(!NANO3S.is_energizable());

        let err = NANO3S
            .validate_for_mining()
            .expect_err("identity must not become mining authority")
            .to_string();
        assert!(err.contains("authorizes neither mining nor native TX"));
        for blocker in NANO3S_MINING_BLOCKERS {
            assert!(err.contains(blocker), "missing blocker in error: {blocker}");
        }
    }

    /// The 3S row must not inherit any non-S Nano 3 fact: different UART,
    /// different ASIC count, different silicon.
    #[test]
    fn the_3s_row_shares_no_chip_facts_with_the_non_s_row() {
        assert_ne!(NANO3S.rt_chain_uart, "/dev/ttyS1");
        assert_ne!(NANO3S.required_observed_asic_count, 10);
        assert_ne!(NANO3S.asic_family, "A319x");
    }
}

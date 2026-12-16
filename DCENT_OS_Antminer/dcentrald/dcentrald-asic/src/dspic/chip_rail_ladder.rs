//! LOKI-L4 (2026-11-05) — the chip-rail bring-up ladder A/B, pure and
//! fail-closed.
//!
//! Charter:
//! §5 "Wave L4 — bring-up ladder A/B + cut/watchdog custody (safety
//! interlocks)" and the "Sequencing law" paragraph ("L4 before any kit-less
//! live run (its fail-closed refusal is the interlock)").
//!
//! # The one open physics question
//!
//! The cont.19d RE refinement
//! ()
//! left ONE bring-up-order question open (audit §1.3, "OPEN RECONCILIATION —
//! do NOT treat as settled"): on `a lab unit` bosminer sends **ZERO** dsPIC
//! `0x10`/`0x15` (the dsPIC is used only as an LM75A sensor-passthrough, 17
//! `0x3B`/`0x3C` transactions), whereas LuxOS bypass drives dsPIC
//! `0x10`/`0x15` for chip-core voltage. Whether a kit-less (bare-apw3) unit's
//! chip-core rail needs a dsPIC SetVoltage standalone is **UNVALIDATED**.
//!
//! The ladder models the two candidate orderings:
//!
//! - **Ladder A — [`ChipRailLadderOrdering::DsPicOnly`]** (the default
//!   *candidate* for bare-apw3 units): LM75 ×17 passthrough warmup on the
//!   **effective-chain** dsPIC (`0x22` when the chain UART maps there) →
//!   framed `GET_VERSION` → `cold_boot_init` **with the dsPIC SetVoltage
//!   (`0x10`) skipped** (the `set_skip_setvoltage_keep_enable` posture — the
//!   ENABLE `0x15` still fires) and **NO Loki/APW12 bytes anywhere** (there
//!   is no spoof board to talk to; PWR_CONTROL-only rail custody).
//! - **Ladder B — [`ChipRailLadderOrdering::LokiSide`]** (the existing,
//!   live-proven `a lab unit` ordering): PWR_CONTROL assert → Loki/APW12 cold-wake
//!   cycle on i2c-0@0x10 (`loki_cold_wake_full_cycle`, the
//!   init→poll→follow→poll shape) → dsPIC bosminer framed warmup
//!   (flush → RESET → JUMP → GET_VERSION) → `cold_boot_init` **with** the
//!   dsPIC SetVoltage + ENABLE.
//!
//! # The interlock (fail-closed law)
//!
//! The A/B is decided by ONE documented decisive test — **the DMM slot-3
//! BM1362 V+ test (cont.19d)**: a multimeter on slot-3 BM1362 `V+`
//! downstream of the hashboard DC-DC at ENABLE, read differentially against
//! a bosminer engagement — "rail-up with NO dsPIC SetVoltage vs with"
//! ().
//! Until that test has adjudicated the ladder on the class, a **bare-apw3
//! unit REFUSES bring-up**: the refusal IS the interlock. It names the
//! missing adjudication so an operator reading one log line knows exactly
//! which bench measurement is owed. Guessing an ordering on a fixed rail
//! whose chip-core physics is unvalidated is the failure mode this module
//! exists to make impossible.
//!
//! # Lab gate
//!
//! Both orderings execute only behind the
//! `DCENT_AM2_STANDALONE_RE_FIX`-style default-off lab umbrella
//! ([`CHIP_RAIL_LADDER_LAB_GATE_ENV`] = `DCENT_AM2_CHIP_RAIL_LADDER_AB=1`),
//! matching the /55k env-gate convention. An adjudicated ladder
//! without the lab gate still refuses — executing an adjudicated ordering
//! is bench work (Wave L5), not fleet behavior. Promotion of `bare-apw3`
//! from "configuration exists" to "fully functional" is Wave L5's job, not
//! this module's.
//!
//! # Byte-identical law (hard requirement)
//!
//! This module is **pure**: it holds no I/O and mints no logs. The runtime
//! consults it ONLY on units whose operator declared
//! `psu_hardware_variant = "bare-apw3"` (a config fact that did not exist on
//! any fleet unit before LOKI-L1), so `loki`-variant and variant-unset units
//! keep a byte-identical wire/log shape (audit §5, sequencing law). The
//! [`ChipRailLadderOrdering::LokiSide`] arm documents the existing ordering;
//! consulting it from the runtime on a loki unit is deliberately NOT wired.
//!
//! # Class-recipe gate (§4.2)
//!
//! Admitting a sibling unit to any `a lab unit`-derived recipe is keyed off
//! `DCENT_AM2_ZYNQ_BM1362_CLASS_RECIPE` + `am2_zynq_bm1362_class_matches`
//! plus a per-unit operator A/B (`wave55a_recipe_guard.rs`) — never
//! auto-promoted, never keyed off unit IPs. The ladder adjudication here is
//! the chip-rail-order half of that per-unit proof, not a replacement for
//! the class gate.

use dcentrald_common::lab_env;

/// Default-off lab umbrella gate for the L4 chip-rail ladder A/B
/// (`DCENT_AM2_STANDALONE_RE_FIX`-style; /55k env convention).
pub const CHIP_RAIL_LADDER_LAB_GATE_ENV: &str = "DCENT_AM2_CHIP_RAIL_LADDER_AB";

/// Operator-recorded adjudication of the ladder A/B for the class
/// (`"a-dspic-only"` or `"b-loki-side"`, case-insensitive). Set ONLY after
/// the cont.19d decisive test (DMM slot-3 BM1362 V+) has actually run and
/// been recorded — the bench runbook owns the evidence, the env carries the
/// verdict.
pub const CHIP_RAIL_LADDER_ADJUDICATION_ENV: &str = "DCENT_AM2_CHIP_RAIL_LADDER_ADJUDICATION";

/// The decisive-test doc (cont.19d reconciliation owner) cited by every
/// refusal this module mints.
pub const CHIP_RAIL_LADDER_DECISIVE_TEST_DOC: &str =
    " (cont.19d; \
     DMM on slot-3 BM1362 V+ downstream of the hashboard DC-DC at ENABLE, \
     rail-up with NO dsPIC SetVoltage vs with)";

/// The two candidate chip-rail bring-up orderings (see the module doc).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChipRailLadderOrdering {
    /// Ladder A — dsPIC-only, the default candidate for bare-apw3: LM75 ×17
    /// warmup on the effective-chain dsPIC → framed GET_VERSION →
    /// `cold_boot_init` with SetVoltage skipped, zero PSU bytes.
    DsPicOnly,
    /// Ladder B — the existing Loki-side ordering (PWR_CONTROL assert →
    /// Loki/APW12 cold-wake → dsPIC framed warmup → `cold_boot_init` with
    /// SetVoltage + ENABLE). Live-proven on `a lab unit`/`a lab unit` in its Loki-IN form.
    LokiSide,
}

impl ChipRailLadderOrdering {
    /// The adjudication-env spelling for this ordering.
    pub const fn as_adjudication_str(&self) -> &'static str {
        match self {
            Self::DsPicOnly => "a-dspic-only",
            Self::LokiSide => "b-loki-side",
        }
    }

    fn parse_adjudication(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "a" | "a-dspic-only" | "dspic-only" => Some(Self::DsPicOnly),
            "b" | "b-loki-side" | "loki-side" => Some(Self::LokiSide),
            _ => None,
        }
    }
}

/// The PSU hardware variant input to the ladder (the daemon maps its typed
/// `config::PsuHardwareVariant` onto this; the asic crate cannot depend on
/// the daemon's config module).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LadderPsuVariant {
    /// No variant declared (legacy Loki-IN units, stock smart APW12 units).
    Unset,
    /// `psu_hardware_variant = "loki"` — spoof board present at 0x10.
    Loki,
    /// `psu_hardware_variant = "bare-apw3"` — the kit-less fleet target.
    BareApw3,
}

/// The operator-recorded verdict of the decisive test, or its absence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChipRailLadderAdjudication {
    /// The cont.19d decisive test has NOT been run/recorded for the class.
    /// A bare-apw3 unit in this state refuses bring-up.
    NotAdjudicated,
    /// The decisive test was run and recorded; `evidence` names how (e.g.
    /// the bench-card L5-4 slot-3 DMM differential reading).
    Adjudicated {
        ordering: ChipRailLadderOrdering,
        evidence: String,
    },
    /// The adjudication env holds a value this build does not understand.
    /// Treated exactly like [`Self::NotAdjudicated`] (fail-closed) but the
    /// refusal names the unparsable value so the operator fixes the env.
    Unrecognized(String),
}

/// One named step of a ladder, in execution order. Steps are descriptive
/// (the plan drives existing mechanisms at the call site); they exist so
/// tests can pin BOTH orderings' shapes and so the refusal/plan logs name
/// exactly what will happen on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChipRailLadderStep {
    /// Stable machine name (e.g. `lm75_warmup_effective_chain_dspic`).
    pub name: &'static str,
    /// One-line human description of the step.
    pub description: &'static str,
}

const LADDER_A_STEPS: &[ChipRailLadderStep] = &[
    ChipRailLadderStep {
        name: "lm75_warmup_effective_chain_dspic",
        description: "LM75A ×17 passthrough warmup (0x3B/0x3C) on the EFFECTIVE-CHAIN dsPIC \
                      (0x22 when the chain UART maps there) — warms the dsPIC MSSP parser FSM \
                      exactly like bosminer's cold boot",
    },
    ChipRailLadderStep {
        name: "framed_get_version",
        description: "framed GET_VERSION on the chain dsPIC — protocol probe / fw-byte \
                      observation, no rail actuation",
    },
    ChipRailLadderStep {
        name: "cold_boot_init_skip_setvoltage",
        description: "cold_boot_init with the dsPIC SetVoltage (0x10) SKIPPED — ENABLE (0x15) \
                      still fires; the chip rail energizes at the dsPIC power-on default \
                      voltage (the set_skip_setvoltage_keep_enable posture)",
    },
    ChipRailLadderStep {
        name: "enum_getaddress_truth",
        description: "BM1362 GetAddress enumeration is the rail-truth gate (a PIC ACK is not \
                      rail proof — wave55m)",
    },
];

const LADDER_B_STEPS: &[ChipRailLadderStep] = &[
    ChipRailLadderStep {
        name: "pwr_control_assert",
        description: "PWR_CONTROL (gpio907) assert with sysfs readback — the host-owned rail \
                      enable the Loki board merely passes through (cont.19d)",
    },
    ChipRailLadderStep {
        name: "loki_cold_wake_full_cycle",
        description: "Loki/APW12 cold-wake cycle on i2c-0@0x10 — Wave-38 init→poll→follow→poll \
                      shape (the spoof's software-recognition gate)",
    },
    ChipRailLadderStep {
        name: "dspic_bosminer_framed_warmup",
        description: "dsPIC bosminer-faithful framed warmup — flush → RESET → JUMP → \
                      GET_VERSION on the selected pic",
    },
    ChipRailLadderStep {
        name: "cold_boot_init_setvoltage_enable",
        description: "cold_boot_init with dsPIC SetVoltage (0x10) + ENABLE (0x15) — the \
                      existing live-proven `a lab unit`/`a lab unit` ordering",
    },
    ChipRailLadderStep {
        name: "enum_getaddress_truth",
        description: "BM1362 GetAddress enumeration is the rail-truth gate (a PIC ACK is not \
                      rail proof — wave55m)",
    },
];

/// An adjudicated, lab-gated ladder plan for a bare-apw3 unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChipRailLadderPlan {
    /// The adjudicated ordering.
    pub ordering: ChipRailLadderOrdering,
    /// The ordered steps (see [`ChipRailLadderStep`]).
    pub steps: &'static [ChipRailLadderStep],
    /// Whether the dsPIC SetVoltage (`0x10`) is emitted by this ladder
    /// (ladder B) or skipped (ladder A).
    pub skip_dspic_setvoltage: bool,
    /// Whether ANY byte is emitted toward a PSU SMBus address (0x10) by
    /// this ladder. Ladder A is the zero-PSU-byte posture.
    pub emits_psu_bytes: bool,
}

impl ChipRailLadderPlan {
    fn for_ordering(ordering: ChipRailLadderOrdering) -> Self {
        match ordering {
            ChipRailLadderOrdering::DsPicOnly => Self {
                ordering,
                steps: LADDER_A_STEPS,
                skip_dspic_setvoltage: true,
                emits_psu_bytes: false,
            },
            ChipRailLadderOrdering::LokiSide => Self {
                ordering,
                steps: LADDER_B_STEPS,
                skip_dspic_setvoltage: false,
                emits_psu_bytes: true,
            },
        }
    }
}

/// The fail-closed refusal (the interlock). The Display text is the
/// operator-facing refusal — it MUST name the missing adjudication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChipRailLadderRefusal {
    /// Machine-readable refusal kind.
    pub kind: ChipRailLadderRefusalKind,
    /// The operator-facing refusal text (names what is missing).
    pub message: String,
}

/// Why a bare-apw3 bring-up was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChipRailLadderRefusalKind {
    /// The decisive test (cont.19d DMM slot-3 V+) has not adjudicated the
    /// ladder A/B for the class. This is THE interlock refusal.
    LadderNotAdjudicated,
    /// The adjudication env holds a value this build does not understand.
    UnrecognizedAdjudication,
    /// The ladder was adjudicated but the default-off lab umbrella gate is
    /// not set — executing an adjudicated ordering is bench (Wave L5) work.
    LabGateNotSet,
}

impl std::fmt::Display for ChipRailLadderRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ChipRailLadderRefusal {}

/// Resolve the chip-rail ladder for a unit. Pure; no env, no I/O.
///
/// - `Loki` / `Unset` variants: returns the LokiSide plan. These units run
///   the existing ordering; the daemon does NOT consult the ladder for them
///   at runtime (byte-identical law) — this arm exists so the documented
///   ordering is typed and testable, and so callers that need a descriptive
///   answer (tooling, docs generation) get one without hardware.
/// - `BareApw3`: fail-closed. Without a RECORDED adjudication the answer is
///   always [`Err`] with [`ChipRailLadderRefusalKind::LadderNotAdjudicated`]
///   (or `UnrecognizedAdjudication`); with one, the lab gate must also be
///   set or the refusal names the gate. Only (adjudicated + lab-gated)
///   yields a plan.
pub fn resolve_chip_rail_ladder(
    variant: LadderPsuVariant,
    lab_gate_enabled: bool,
    adjudication: &ChipRailLadderAdjudication,
) -> Result<ChipRailLadderPlan, ChipRailLadderRefusal> {
    if variant != LadderPsuVariant::BareApw3 {
        return Ok(ChipRailLadderPlan::for_ordering(
            ChipRailLadderOrdering::LokiSide,
        ));
    }

    match adjudication {
        ChipRailLadderAdjudication::NotAdjudicated => Err(not_adjudicated_refusal()),
        ChipRailLadderAdjudication::Unrecognized(value) => {
            Err(ChipRailLadderRefusal {
                kind: ChipRailLadderRefusalKind::UnrecognizedAdjudication,
                message: format!(
                    "bare-apw3 chip-rail bring-up REFUSED: the ladder A/B adjudication env \
                     {CHIP_RAIL_LADDER_ADJUDICATION_ENV} holds an unrecognized value {:?} \
                     (expected \"a-dspic-only\" or \"b-loki-side\"). The refusal is the \
                     interlock: until the decisive test is recorded, DCENT_OS will not guess \
                     a chip-rail ordering on a fixed-rail chassis. Decisive test: {}",
                    value, CHIP_RAIL_LADDER_DECISIVE_TEST_DOC,
                ),
            })
        }
        ChipRailLadderAdjudication::Adjudicated { ordering, evidence } => {
            if !lab_gate_enabled {
                return Err(ChipRailLadderRefusal {
                    kind: ChipRailLadderRefusalKind::LabGateNotSet,
                    message: format!(
                        "bare-apw3 chip-rail bring-up REFUSED: the ladder A/B is adjudicated \
                         ({}, evidence: {}) but the default-off lab umbrella gate \
                         {CHIP_RAIL_LADDER_LAB_GATE_ENV}=1 is not set — executing an \
                         adjudicated chip-rail ordering is bench work (Wave L5 bench card), \
                         not fleet behavior. Sequencing law: L4's fail-closed refusal is the \
                         interlock that precedes any kit-less live run.",
                        ordering.as_adjudication_str(),
                        evidence,
                    ),
                });
            }
            Ok(ChipRailLadderPlan::for_ordering(*ordering))
        }
    }
}

/// The canonical not-adjudicated refusal (the interlock text). Kept as a
/// named constructor so the daemon wiring, the unit tests, and the source
/// contract tests all cite one string.
pub fn not_adjudicated_refusal() -> ChipRailLadderRefusal {
    ChipRailLadderRefusal {
        kind: ChipRailLadderRefusalKind::LadderNotAdjudicated,
        message: format!(
            "bare-apw3 chip-rail bring-up REFUSED: the Wave-L4 chip-rail ladder A/B has NOT \
             been adjudicated for this chassis — missing adjudication: the cont.19d decisive \
             test ({}). Whether a kit-less unit's chip-core rail needs a dsPIC SetVoltage \
             standalone is UNVALIDATED (bosminer on .25 sends ZERO dsPIC 0x10/0x15; LuxOS \
             bypass sends both), and DCENT_OS refuses to guess a rail ordering on a \
             fixed-voltage chassis. Record the adjudication via \
             {CHIP_RAIL_LADDER_ADJUDICATION_ENV}=a-dspic-only|b-loki-side after the bench \
             measurement, behind the {CHIP_RAIL_LADDER_LAB_GATE_ENV}=1 lab gate. The refusal \
             is the interlock (LOKI-SOFTWARE-MODE-AUDIT.md §5 Wave L4 / sequencing law).",
            CHIP_RAIL_LADDER_DECISIVE_TEST_DOC
        ),
    }
}

/// Read the ladder lab gate from the environment (default OFF).
pub fn chip_rail_ladder_lab_gate_from_env() -> bool {
    lab_env::var(CHIP_RAIL_LADDER_LAB_GATE_ENV)
        .ok()
        .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes" | "YES" | "on" | "ON"))
        .unwrap_or(false)
}

/// Read the operator-recorded adjudication from the environment (pure given
/// a lookup closure, so tests never poison the process env).
pub fn chip_rail_ladder_adjudication_from_env<F>(lookup: F) -> ChipRailLadderAdjudication
where
    F: Fn(&str) -> Option<String>,
{
    let Some(raw) = lookup(CHIP_RAIL_LADDER_ADJUDICATION_ENV) else {
        return ChipRailLadderAdjudication::NotAdjudicated;
    };
    let trimmed = raw.trim().to_string();
    if trimmed.is_empty() {
        return ChipRailLadderAdjudication::NotAdjudicated;
    }
    match ChipRailLadderOrdering::parse_adjudication(&trimmed) {
        Some(ordering) => ChipRailLadderAdjudication::Adjudicated {
            ordering,
            evidence: format!(
                "env {CHIP_RAIL_LADDER_ADJUDICATION_ENV}={} (operator-recorded bench verdict)",
                trimmed
            ),
        },
        None => ChipRailLadderAdjudication::Unrecognized(trimmed),
    }
}

/// Production env reader (no injection; used by the daemon call site).
pub fn chip_rail_ladder_adjudication_from_process_env() -> ChipRailLadderAdjudication {
    chip_rail_ladder_adjudication_from_env(|name| lab_env::var(name).ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ChipRailLadderAdjudication as Adj;
    use ChipRailLadderRefusalKind as Refused;
    use ChipRailLadderOrdering as Ord;
    use LadderPsuVariant as Var;

    fn adjudicated(ordering: Ord) -> Adj {
        Adj::Adjudicated {
            ordering,
            evidence: "bench-card L5-4 slot-3 DMM differential".to_string(),
        }
    }

    // ---- Ladder A shape ----

    #[test]
    fn ladder_a_is_dspic_only_with_no_setvoltage_and_zero_psu_bytes() {
        let plan = resolve_chip_rail_ladder(Var::BareApw3, true, &adjudicated(Ord::DsPicOnly))
            .expect("adjudicated + lab-gated bare-apw3 must yield ladder A");
        assert_eq!(plan.ordering, Ord::DsPicOnly);
        assert!(plan.skip_dspic_setvoltage, "ladder A skips the dsPIC SetVoltage");
        assert!(
            !plan.emits_psu_bytes,
            "ladder A is the zero-PSU-byte posture — no Loki bytes anywhere"
        );
        let names: Vec<_> = plan.steps.iter().map(|s| s.name).collect();
        assert_eq!(
            names,
            vec![
                "lm75_warmup_effective_chain_dspic",
                "framed_get_version",
                "cold_boot_init_skip_setvoltage",
                "enum_getaddress_truth",
            ],
            "ladder A ordering is LM75 x17 warmup on the EFFECTIVE-CHAIN dsPIC -> framed \
             GET_VERSION -> cold_boot_init (charter Wave L4)"
        );
        assert!(
            plan.steps[0]
                .description
                .contains("EFFECTIVE-CHAIN dsPIC (0x22"),
            "ladder A step 1 must name the effective-chain dsPIC 0x22"
        );
    }

    #[test]
    fn ladder_a_steps_never_mention_loki_cold_wake() {
        let plan = resolve_chip_rail_ladder(Var::BareApw3, true, &adjudicated(Ord::DsPicOnly))
            .unwrap();
        assert!(
            !plan.steps.iter().any(|s| s.name.contains("loki")),
            "no Loki bytes anywhere in ladder A"
        );
    }

    // ---- Ladder B shape ----

    #[test]
    fn ladder_b_is_the_existing_loki_side_ordering_with_setvoltage() {
        let plan = resolve_chip_rail_ladder(Var::BareApw3, true, &adjudicated(Ord::LokiSide))
            .expect("adjudicated + lab-gated bare-apw3 must yield ladder B");
        assert_eq!(plan.ordering, Ord::LokiSide);
        assert!(
            !plan.skip_dspic_setvoltage,
            "ladder B keeps the dsPIC SetVoltage (the A/B is 'no SetVoltage vs with')"
        );
        assert!(plan.emits_psu_bytes, "ladder B talks to the spoof at 0x10");
        let names: Vec<_> = plan.steps.iter().map(|s| s.name).collect();
        assert_eq!(
            names,
            vec![
                "pwr_control_assert",
                "loki_cold_wake_full_cycle",
                "dspic_bosminer_framed_warmup",
                "cold_boot_init_setvoltage_enable",
                "enum_getaddress_truth",
            ],
            "ladder B is the existing live-proven ordering"
        );
    }

    #[test]
    fn loki_and_unset_variants_document_the_existing_ordering() {
        // The module returns the LokiSide plan for loki/unset units; the
        // RUNTIME does not consult it there (byte-identical law) — pinned
        // by the daemon-side source contract tests.
        for variant in [Var::Loki, Var::Unset] {
            let plan = resolve_chip_rail_ladder(variant, false, &Adj::NotAdjudicated)
                .expect("loki/unset never refuse — their ordering is the proven one");
            assert_eq!(plan.ordering, Ord::LokiSide);
            assert!(!plan.skip_dspic_setvoltage);
        }
    }

    // ---- The fail-closed law ----

    #[test]
    fn bare_apw3_without_adjudication_refuses_named_interlock() {
        let refusal =
            resolve_chip_rail_ladder(Var::BareApw3, false, &Adj::NotAdjudicated).unwrap_err();
        assert_eq!(refusal.kind, Refused::LadderNotAdjudicated);
        for needle in [
            "REFUSED",
            "has NOT been adjudicated",
            "missing adjudication",
            "cont.19d decisive test",
            "DMM on slot-3 BM1362 V+",
            "refuses to guess",
            "The refusal is the interlock",
        ] {
            assert!(
                refusal.message.contains(needle),
                "refusal must name `{needle}` — got: {}",
                refusal.message
            );
        }
    }

    #[test]
    fn bare_apw3_without_adjudication_refuses_even_with_lab_gate_set() {
        // The lab gate alone must NOT unlock a bare-apw3 bring-up: the
        // missing piece is the ADJUDICATION, and the gate is not a shortcut
        // around the decisive test.
        let refusal =
            resolve_chip_rail_ladder(Var::BareApw3, true, &Adj::NotAdjudicated).unwrap_err();
        assert_eq!(refusal.kind, Refused::LadderNotAdjudicated);
    }

    #[test]
    fn unrecognized_adjudication_fails_closed_and_names_the_value() {
        let refusal = resolve_chip_rail_ladder(
            Var::BareApw3,
            true,
            &Adj::Unrecognized("maybe".to_string()),
        )
        .unwrap_err();
        assert_eq!(refusal.kind, Refused::UnrecognizedAdjudication);
        assert!(
            refusal.message.contains("\"maybe\""),
            "unrecognized refusal must name the offending value"
        );
        assert!(
            refusal.message.contains("will not guess"),
            "unrecognized refusal must stay fail-closed"
        );
    }

    #[test]
    fn adjudicated_without_lab_gate_refuses_naming_the_gate() {
        let refusal =
            resolve_chip_rail_ladder(Var::BareApw3, false, &adjudicated(Ord::DsPicOnly))
                .unwrap_err();
        assert_eq!(refusal.kind, Refused::LabGateNotSet);
        assert!(
            refusal.message.contains(CHIP_RAIL_LADDER_LAB_GATE_ENV),
            "lab-gate refusal must name the gate env"
        );
        assert!(
            refusal.message.contains("bench work (Wave L5"),
            "lab-gate refusal must keep execution bench-scoped"
        );
    }

    // ---- Lab gate default-off ----

    #[test]
    fn lab_gate_env_default_off_requires_explicit_truthy_value() {
        use std::collections::HashMap;
        let empty: HashMap<&str, String> = HashMap::new();
        assert!(
            !chip_rail_ladder_lab_gate_from_lookup(|_| empty.get("x").cloned()),
            "unset gate is OFF"
        );

        let lookup = |name: &str| match name {
            CHIP_RAIL_LADDER_LAB_GATE_ENV => Some("1".to_string()),
            _ => None,
        };
        assert!(chip_rail_ladder_lab_gate_from_lookup(lookup));

        let lookup_off = |name: &str| match name {
            CHIP_RAIL_LADDER_LAB_GATE_ENV => Some("0".to_string()),
            _ => None,
        };
        assert!(!chip_rail_ladder_lab_gate_from_lookup(lookup_off));
    }

    fn chip_rail_ladder_lab_gate_from_lookup<F>(lookup: F) -> bool
    where
        F: Fn(&str) -> Option<String>,
    {
        lookup(CHIP_RAIL_LADDER_LAB_GATE_ENV)
            .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes" | "YES" | "on" | "ON"))
            .unwrap_or(false)
    }

    #[test]
    fn adjudication_env_parses_both_spellings_and_rejects_garbage() {
        use std::collections::HashMap;
        let lookup = |value: &str| {
            let map: HashMap<&str, String> =
                [(CHIP_RAIL_LADDER_ADJUDICATION_ENV, value.to_string())]
                    .into_iter()
                    .collect();
            move |name: &str| map.get(name).cloned()
        };
        match chip_rail_ladder_adjudication_from_env(lookup("a-dspic-only")) {
            Adj::Adjudicated { ordering, .. } => assert_eq!(ordering, Ord::DsPicOnly),
            other => panic!("a-dspic-only must parse, got {other:?}"),
        }
        match chip_rail_ladder_adjudication_from_env(lookup("B-LOKI-SIDE")) {
            Adj::Adjudicated { ordering, .. } => assert_eq!(ordering, Ord::LokiSide),
            other => panic!("b-loki-side must parse case-insensitively, got {other:?}"),
        }
        assert_eq!(
            chip_rail_ladder_adjudication_from_env(lookup("b")),
            Adj::Adjudicated {
                ordering: Ord::LokiSide,
                evidence: "env DCENT_AM2_CHIP_RAIL_LADDER_ADJUDICATION=b (operator-recorded \
                           bench verdict)"
                    .to_string()
            },
            "short spellings are accepted"
        );
        assert_eq!(
            chip_rail_ladder_adjudication_from_env(lookup("")),
            Adj::NotAdjudicated,
            "empty string is not an adjudication"
        );
        assert_eq!(
            chip_rail_ladder_adjudication_from_env(|_| None),
            Adj::NotAdjudicated
        );
        assert!(matches!(
            chip_rail_ladder_adjudication_from_env(lookup("42")),
            Adj::Unrecognized(_)
        ));
    }

    // ---- Charter citations ----

    #[test]
    fn decisive_test_doc_citation_names_cont19d_and_the_dmm_measurement() {
        assert!(CHIP_RAIL_LADDER_DECISIVE_TEST_DOC.contains("cont.19d"));
        assert!(CHIP_RAIL_LADDER_DECISIVE_TEST_DOC.contains("slot-3 BM1362 V+"));
        assert!(CHIP_RAIL_LADDER_DECISIVE_TEST_DOC.contains("NO dsPIC SetVoltage"));
    }
}

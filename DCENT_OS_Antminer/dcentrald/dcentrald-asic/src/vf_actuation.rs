//! V/f actuation planner — the chain/chip-driver layer module for
//! superiority-matrix row D2 ("per-chip V/f actuation, default-on").
//!
//!  vf-actuation lane (2026-10-15). This module is the PURE,
//! host-testable decision core that turns (chip-family envelope, chain
//! census, live telemetry, target) into an ORDERED, SLEW-LIMITED command
//! plan for per-chip frequency + chain-rail voltage actuation — with a
//! bounded serde audit trail over every decision and a fail-closed
//! refusal for every missing fact. It performs no I/O: the typed steps
//! translate 1:1 onto the existing dispatcher command surface (below).
//!
//! ## Translation table (dispatcher seam — NOT wired in this lane)
//!
//! | planner step | dispatcher command |
//! |---|---|
//! | [`VfActuationStep::RailVoltage`] | `FreqCommand::SetVoltage` (+ `VerifyVoltage`) |
//! | [`VfActuationStep::ChipFrequency { chip_addr: 0xFF, .. }`] | `FreqCommand::SetChainFreq` (broadcast) |
//! | [`VfActuationStep::ChipFrequency { chip_addr, .. }`] | `FreqCommand::SetChipFreq` (dispatcher converts index→hw addr) |
//! | between rounds | `FreqCommand::Barrier` + `UpdateWorkTime` (slowest chip) |
//!
//! Wiring this into `work_dispatcher.rs` chain admission is deliberately
//! NOT done in this lane: live actuation on real hashboards is
//! operator-gated bench work. The seam above is the exact contract.
//!
//! ## Ordering law (conservative, RE-SEARCH-PENDING)
//!
//! Voltage BEFORE frequency on the way up; frequency BEFORE voltage on
//! the way down. No tracked in-repo source states the BM13xx vendor
//! ordering (grep finds only an unrelated BM1397 ticket-mask comment and
//! sim-harness internals), so the conservative CPU-DVFS ordering is
//! implemented and marked here as RE-SEARCH-PENDING; promotion to
//! vendor-verified needs a bench capture against stock/Braiins behavior.
//!
//! ## Safety invariants (all host-test-pinned)
//!
//! 1. **Envelope-fenced**: every frequency/voltage the plan commands lies
//!    inside the family envelope derived from the in-repo silicon tables
//!    ([`dcentrald_silicon_profiles::vf_envelope`]); out-of-envelope
//!    targets REFUSE (never clamp across a bound).
//! 2. **Rail-sufficiency**: the rail is never commanded below what the
//!    ladder couples to the highest currently-driven frequency
//!    (`required_rail_mv_for_freq`), in any intermediate state.
//! 3. **Slew-limited**: one actuation round moves each axis at most the
//!    family's documented largest ladder step; longer jumps clamp to the
//!    boundary and are audited ([`VfPlannerNote::SlewClampedFreq`] /
//!    `SlewClampedRail` / `SlewClampedFreqRailLimited`).
//! 4. **Fail-closed**: unknown family, never-driven family, missing rail
//!    telemetry, missing per-chip frequency telemetry, targets for chips
//!    not in the census, or an operator rail below the frequency's
//!    documented requirement ⇒ typed refusal + audit record. Never
//!    best-effort.
//! 5. **Passthrough preservation** (S9 first-hash law): a chain in
//!    [`VfChainMode::PassthroughFirstHash`] gets a NO-OP plan +
//!    [`VfDecision::NoOpPassthrough`] audit — the historical bring-up
//!    path (skip PLL/MiscCtrl/open-core, FPGA state preserved) is never
//!    actuated by this layer.
//! 6. **Default-on conservative profile**: when the operator has not
//!    configured anything at chain init,
//!    [`VfActuationEngine::chain_init_default_on`] resolves the family's
//!    stock-adjacent default ladder point (nameplate row) and plans a
//!    slew-limited climb toward it — this is the DEFAULT-ON bit: the
//!    engine policy defaults `default_on = true`. Disabling it restores
//!    the legacy no-actuation behavior with an audit record.
//!
//! ## Boundary (wave 15 lanes)
//!
//! The watts-anchor sibling lane owns watts-anchored power targeting in
//! the power-manager/service layer against the existing frequency
//! plumbing. This module does not touch `dcentrald-autotuner`,
//! `work_dispatcher.rs`, `daemon.rs`, or any shared power/thermal module
//! — additive driver-layer surface only.

use dcentrald_silicon_profiles::vf_envelope::{
    required_rail_mv_for_freq, vf_family_envelope, VfEnvelopeRefusal, VfFamilyEnvelope,
};
use serde::Serialize;
use std::collections::VecDeque;

/// Provenance marker for the V→F / F→V sequencing law (module docs).
pub const VF_SEQUENCING_PROVENANCE: &str =
    "conservative V-before-F up / F-before-V down; RE-SEARCH-PENDING (no tracked in-repo \
     BM13xx ordering source; promote only with a bench capture)";

/// Broadcast chip address (matches `ChipDriver::set_frequency`'s 0xFF).
pub const VF_BROADCAST_CHIP_ADDR: u8 = 0xFF;

// ---------------------------------------------------------------------------
// Inputs
// ---------------------------------------------------------------------------

/// What the chain census reported for one chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VfChainCensus {
    /// ASIC chip id the enumeration observed (e.g. `0x1387`).
    pub chip_id: u16,
    /// Addresses of the chips the census saw, census order.
    pub chip_addrs: Vec<u8>,
    /// Full-chain chip count when the platform knows it (e.g. profile
    /// geometry). `Some(n)` with `n > chip_addrs.len()` marks a PARTIAL
    /// census: broadcast commands are refused and only census chips are
    /// actuated.
    pub expected_chip_count: Option<u8>,
}

impl VfChainCensus {
    /// True when the census is complete (or completeness is unknown, in
    /// which case broadcast is still admitted — the caller asserted the
    /// census by construction).
    fn broadcast_admissible(&self) -> bool {
        match self.expected_chip_count {
            Some(expected) => expected as usize == self.chip_addrs.len(),
            None => true,
        }
    }
}

/// Chain operating mode. `PassthroughFirstHash` encodes the S9
/// first-hash bring-up law (FPGA state preserved, PLL/MiscCtrl skipped).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VfChainMode {
    /// Normal (non-passthrough) chain — actuation admissible.
    Normal,
    /// Historical passthrough bring-up path — this layer must NEVER
    /// actuate; plans are NO-OP with an audit record.
    PassthroughFirstHash,
}

/// Live per-chain telemetry the planner requires. Missing members are
/// REFUSALS, not defaults (fail-closed law #4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VfChainTelemetry {
    pub chain_id: u8,
    pub mode: VfChainMode,
    /// Last-known per-chip PLL frequency (MHz). Every census chip must be
    /// present or the planner refuses.
    pub per_chip_freq_mhz: Vec<(u8, u16)>,
    /// Current chain-rail voltage (mV) — measured (AT-1 0x3A) or
    /// commanded; `None` ⇒ refuse.
    pub rail_voltage_mv: Option<u16>,
}

impl VfChainTelemetry {
    fn freq_of(&self, chip_addr: u8) -> Option<u16> {
        self.per_chip_freq_mhz
            .iter()
            .find(|(addr, _)| *addr == chip_addr)
            .map(|(_, f)| *f)
    }
}

/// Operator (or upper-layer) actuation target. `None` members mean "hold"
/// — the engine's default-on path supplies the conservative default.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VfTarget {
    /// Per-chip frequency targets (MHz). Chips absent from this list hold
    /// their current frequency. `None` ⇒ every chip holds.
    pub per_chip_freq_mhz: Option<Vec<(u8, u16)>>,
    /// Chain-rail voltage target (mV). `None` ⇒ the planner derives the
    /// minimum rail the (slew-capped) target frequencies require.
    pub rail_voltage_mv: Option<u16>,
}

/// Engine policy. `Default` is the DEFAULT-ON conservative posture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VfActuationPolicy {
    /// Apply the conservative stock-adjacent default profile at chain
    /// init when the operator hasn't configured anything (row D2's
    /// default-on bit). Default: `true`.
    pub default_on: bool,
    /// Maximum audit records retained (bounded trail).
    pub audit_capacity: usize,
}

impl Default for VfActuationPolicy {
    fn default() -> Self {
        Self {
            default_on: true,
            audit_capacity: 256,
        }
    }
}

// ---------------------------------------------------------------------------
// Outputs
// ---------------------------------------------------------------------------

/// Why a plan exists (audit-facing).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VfPlanOrigin {
    /// Operator/upper-layer supplied target.
    OperatorTarget,
    /// Default-on conservative profile (stock-adjacent ladder default).
    ConservativeDefault,
    /// Passthrough chain — explicit no-op (S9 first-hash law).
    NoOpPassthrough,
}

/// One ordered actuation command. Order inside the plan is load-bearing
/// (ordering law in the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum VfActuationStep {
    /// Command the chain rail (one voltage domain per chain on the
    /// supported platforms).
    RailVoltage { from_mv: u16, to_mv: u16 },
    /// Command one chip's PLL (or broadcast at
    /// [`VF_BROADCAST_CHIP_ADDR`]).
    ChipFrequency {
        chip_addr: u8,
        from_mhz: u16,
        to_mhz: u16,
    },
}

impl VfActuationStep {
    /// True when this step raises its axis.
    pub fn is_up(&self) -> bool {
        match *self {
            VfActuationStep::RailVoltage { from_mv, to_mv } => to_mv > from_mv,
            VfActuationStep::ChipFrequency {
                from_mhz, to_mhz, ..
            } => to_mhz > from_mhz,
        }
    }

    /// True when this step lowers its axis.
    pub fn is_down(&self) -> bool {
        match *self {
            VfActuationStep::RailVoltage { from_mv, to_mv } => to_mv < from_mv,
            VfActuationStep::ChipFrequency {
                from_mhz, to_mhz, ..
            } => to_mhz < from_mhz,
        }
    }
}

/// A planned, ordered actuation round (one pass of slew-limited steps).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VfActuationPlan {
    pub chain_id: u8,
    pub origin: VfPlanOrigin,
    pub steps: Vec<VfActuationStep>,
    /// Sequencing provenance carried with every plan (RE-SEARCH-PENDING).
    pub sequencing: &'static str,
}

/// Non-refusal planner annotations the engine audits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VfPlannerNote {
    /// Frequency jump clamped to the family slew cap.
    SlewClampedFreq {
        chip_addr: u8,
        requested_mhz: u16,
        applied_mhz: u16,
    },
    /// Rail jump clamped to the family slew cap.
    SlewClampedRail {
        requested_mv: u16,
        applied_mv: u16,
    },
    /// Frequency step further limited this round because the rail (after
    /// its own slew step) does not yet support more (rail-sufficiency
    /// law #2).
    SlewClampedFreqRailLimited {
        chip_addr: u8,
        rail_after_step_mv: u16,
        applied_mhz: u16,
    },
    /// Broadcast refused because the census is partial.
    PartialCensusNoBroadcast {
        census_chips: usize,
        expected_chips: u8,
    },
    /// Broadcast emitted (uniform from/to across a full census).
    BroadcastUsed { chip_count: usize },
    /// Target already met — zero-step round.
    SteadyState,
}

/// Planner output: the plan plus its annotations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VfPlannerOutput {
    pub plan: VfActuationPlan,
    pub notes: Vec<VfPlannerNote>,
}

/// Typed fail-closed refusal. Every variant is auditable; none is
/// best-effort.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum VfRefusal {
    /// The family has no admissible envelope (unknown / never driven /
    /// placeholder data / out of scope).
    #[error("no V/f envelope: {0}")]
    Envelope(#[from] VfEnvelopeRefusal),
    /// Census family does not match the envelope handed in.
    #[error("family mismatch: census 0x{census_chip_id:04X} vs envelope 0x{envelope_chip_id:04X}")]
    FamilyMismatch {
        census_chip_id: u16,
        envelope_chip_id: u16,
    },
    /// Rail voltage telemetry absent.
    #[error("chain {chain_id}: rail voltage telemetry missing — refusing to actuate V/f")]
    MissingRailVoltageTelemetry { chain_id: u8 },
    /// A census chip's frequency telemetry is absent.
    #[error("chain {chain_id}: frequency telemetry missing for chip 0x{chip_addr:02X}")]
    MissingChipFrequencyTelemetry { chain_id: u8, chip_addr: u8 },
    /// Target frequency outside the family envelope.
    #[error(
        "chain {chain_id}: target frequency {requested_mhz} MHz outside envelope \
         [{min_mhz}, {max_mhz}] MHz for chip 0x{chip_addr:02X}"
    )]
    FrequencyOutOfEnvelope {
        chain_id: u8,
        chip_addr: u8,
        requested_mhz: u16,
        min_mhz: u16,
        max_mhz: u16,
    },
    /// Target rail voltage outside the family envelope.
    #[error(
        "chain {chain_id}: target rail {requested_mv} mV outside envelope \
         [{min_mv}, {max_mv}] mV"
    )]
    VoltageOutOfEnvelope {
        chain_id: u8,
        requested_mv: u16,
        min_mv: u16,
        max_mv: u16,
    },
    /// Operator rail target below the documented requirement of a target
    /// frequency (physically unsafe pair) — refuse, never silently
    /// under-volt.
    #[error(
        "chain {chain_id}: rail target {requested_mv} mV is below the {required_mv} mV \
         documented for target frequency {freq_mhz} MHz (chip 0x{chip_addr:02X})"
    )]
    RailBelowRequiredForFrequency {
        chain_id: u8,
        chip_addr: u8,
        freq_mhz: u16,
        requested_mv: u16,
        required_mv: u16,
    },
    /// Target names a chip the census did not see.
    #[error("chain {chain_id}: target chip 0x{chip_addr:02X} not in census")]
    TargetChipNotInCensus { chain_id: u8, chip_addr: u8 },
}

// ---------------------------------------------------------------------------
// Pure planner
// ---------------------------------------------------------------------------

/// Step `current` toward `target` by at most `cap`.
fn step_toward(current: u16, target: u16, cap: u16) -> u16 {
    if target > current {
        current.saturating_add(cap).min(target)
    } else {
        current.saturating_sub(cap).max(target)
    }
}

/// Highest ladder frequency whose documented rail requirement is `<=
/// rail_mv` (rail-sufficiency bound for a given rail).
fn max_freq_for_rail(envelope: &VfFamilyEnvelope, rail_mv: u16) -> u16 {
    envelope
        .ladder
        .iter()
        .rev()
        .find(|&&(_, v)| v <= rail_mv)
        .map(|&(f, _)| f)
        .unwrap_or(envelope.freq_min_mhz)
}

/// Plan ONE slew-limited actuation round. Pure: same inputs ⇒ same plan.
///
/// Callers loop (re-reading telemetry between rounds) until a
/// `SteadyState` round; the engine wraps that loop with the audit trail.
pub fn plan_actuation(
    envelope: &VfFamilyEnvelope,
    census: &VfChainCensus,
    telemetry: &VfChainTelemetry,
    target: &VfTarget,
) -> Result<VfPlannerOutput, VfRefusal> {
    if census.chip_id != envelope.chip_id {
        return Err(VfRefusal::FamilyMismatch {
            census_chip_id: census.chip_id,
            envelope_chip_id: envelope.chip_id,
        });
    }
    // S9 first-hash law: passthrough chains are never actuated.
    if telemetry.mode == VfChainMode::PassthroughFirstHash {
        return Ok(VfPlannerOutput {
            plan: VfActuationPlan {
                chain_id: telemetry.chain_id,
                origin: VfPlanOrigin::NoOpPassthrough,
                steps: Vec::new(),
                sequencing: VF_SEQUENCING_PROVENANCE,
            },
            notes: Vec::new(),
        });
    }
    let rail_now = telemetry
        .rail_voltage_mv
        .ok_or(VfRefusal::MissingRailVoltageTelemetry {
            chain_id: telemetry.chain_id,
        })?;

    // --- Fail-closed telemetry + target validation -----------------------
    let mut current_freqs: Vec<(u8, u16)> = Vec::with_capacity(census.chip_addrs.len());
    for &addr in &census.chip_addrs {
        let freq = telemetry
            .freq_of(addr)
            .ok_or(VfRefusal::MissingChipFrequencyTelemetry {
                chain_id: telemetry.chain_id,
                chip_addr: addr,
            })?;
        current_freqs.push((addr, freq));
    }

    let mut target_freqs: Vec<(u8, u16)> = Vec::with_capacity(current_freqs.len());
    for &(addr, current) in &current_freqs {
        let requested = target
            .per_chip_freq_mhz
            .as_ref()
            .and_then(|m| m.iter().find(|(a, _)| *a == addr))
            .map(|(_, f)| *f);
        let freq = match requested {
            Some(f) => {
                if f < envelope.freq_min_mhz || f > envelope.freq_max_mhz {
                    return Err(VfRefusal::FrequencyOutOfEnvelope {
                        chain_id: telemetry.chain_id,
                        chip_addr: addr,
                        requested_mhz: f,
                        min_mhz: envelope.freq_min_mhz,
                        max_mhz: envelope.freq_max_mhz,
                    });
                }
                f
            }
            None => current,
        };
        target_freqs.push((addr, freq));
    }
    if let Some(targets) = &target.per_chip_freq_mhz {
        for &(addr, _) in targets {
            if !census.chip_addrs.contains(&addr) {
                return Err(VfRefusal::TargetChipNotInCensus {
                    chain_id: telemetry.chain_id,
                    chip_addr: addr,
                });
            }
        }
    }

    // Operator rail target (if any) must be in-envelope AND sufficient for
    // the FINAL target frequencies (targets, not the slew-capped steps —
    // the loop must converge without ever violating rail-sufficiency).
    let rail_goal = match target.rail_voltage_mv {
        Some(mv) => {
            if mv < envelope.rail_mv_min || mv > envelope.rail_mv_max {
                return Err(VfRefusal::VoltageOutOfEnvelope {
                    chain_id: telemetry.chain_id,
                    requested_mv: mv,
                    min_mv: envelope.rail_mv_min,
                    max_mv: envelope.rail_mv_max,
                });
            }
            for &(addr, freq) in &target_freqs {
                let required = required_rail_mv_for_freq(envelope, freq);
                if mv < required {
                    return Err(VfRefusal::RailBelowRequiredForFrequency {
                        chain_id: telemetry.chain_id,
                        chip_addr: addr,
                        freq_mhz: freq,
                        requested_mv: mv,
                        required_mv: required,
                    });
                }
            }
            mv
        }
        None => {
            // No operator rail: the documented requirement of the final
            // target frequencies (never below the envelope floor).
            target_freqs
                .iter()
                .map(|&(_, f)| required_rail_mv_for_freq(envelope, f))
                .max()
                .unwrap_or(envelope.rail_mv_min)
                .max(envelope.rail_mv_min)
        }
    };

    // --- Slew-limited round geometry --------------------------------------
    let mut notes: Vec<VfPlannerNote> = Vec::new();

    // Rail moves by at most its cap toward the goal...
    let rail_after = step_toward(rail_now, rail_goal, envelope.max_rail_step_mv);
    if rail_after != rail_goal {
        notes.push(VfPlannerNote::SlewClampedRail {
            requested_mv: rail_goal,
            applied_mv: rail_after,
        });
    }
    // ...and frequencies may only land where the rail (after its step)
    // documents support (law #2) — the up case moves the rail FIRST, so
    // `rail_after` is the operative bound; the down case lowers
    // frequencies first and the rail only descends to what the new
    // frequencies still require.
    let rail_bound = if rail_after >= rail_now {
        rail_after
    } else {
        rail_now
    };
    let freq_rail_cap = max_freq_for_rail(envelope, rail_bound);

    let mut new_freqs: Vec<(u8, u16, u16)> = Vec::with_capacity(current_freqs.len()); // (addr, from, to)
    for &(addr, current) in &current_freqs {
        let goal = target_freqs
            .iter()
            .find(|(a, _)| *a == addr)
            .map(|(_, f)| *f)
            .unwrap_or(current);
        let mut stepped = step_toward(current, goal, envelope.max_freq_step_mhz);
        if stepped != goal {
            notes.push(VfPlannerNote::SlewClampedFreq {
                chip_addr: addr,
                requested_mhz: goal,
                applied_mhz: stepped,
            });
        }
        // Rail-sufficiency clamp (matters on the way up).
        if stepped > freq_rail_cap {
            notes.push(VfPlannerNote::SlewClampedFreqRailLimited {
                chip_addr: addr,
                rail_after_step_mv: rail_bound,
                applied_mhz: freq_rail_cap,
            });
            stepped = freq_rail_cap;
        }
        new_freqs.push((addr, current, stepped));
    }

    // Rail descent is additionally fenced by what the NEW frequencies
    // still require (never under-volt held chips).
    let rail_floor = new_freqs
        .iter()
        .map(|&(_, _, to)| required_rail_mv_for_freq(envelope, to))
        .max()
        .unwrap_or(envelope.rail_mv_min);
    let rail_final = if rail_after < rail_now {
        rail_after.max(rail_floor).max(envelope.rail_mv_min)
    } else {
        rail_after
    };

    // --- Ordering law: V before F up; F before V down ---------------------
    let mut steps: Vec<VfActuationStep> = Vec::new();
    let rail_step = (rail_now != rail_final).then_some(VfActuationStep::RailVoltage {
        from_mv: rail_now,
        to_mv: rail_final,
    });
    let rail_is_up = rail_final > rail_now;

    let uniform_broadcast = census.broadcast_admissible()
        && !new_freqs.is_empty()
        // A broadcast is emitted only when it CHANGES something — a
        // steady-state round must stay step-free (regression-pinned by
        // default_on_profile_climbs_to_stock_adjacent_point_conservatively).
        && new_freqs[0].1 != new_freqs[0].2
        && new_freqs
            .iter()
            .all(|&(_, from, to)| from == new_freqs[0].1 && to == new_freqs[0].2);
    let freq_steps: Vec<VfActuationStep> = if uniform_broadcast {
        notes.push(VfPlannerNote::BroadcastUsed {
            chip_count: new_freqs.len(),
        });
        vec![VfActuationStep::ChipFrequency {
            chip_addr: VF_BROADCAST_CHIP_ADDR,
            from_mhz: new_freqs[0].1,
            to_mhz: new_freqs[0].2,
        }]
    } else {
        if !census.broadcast_admissible() {
            if let Some(expected) = census.expected_chip_count {
                notes.push(VfPlannerNote::PartialCensusNoBroadcast {
                    census_chips: census.chip_addrs.len(),
                    expected_chips: expected,
                });
            }
        }
        new_freqs
            .iter()
            .filter(|&&(_, from, to)| from != to)
            .map(|&(addr, from, to)| VfActuationStep::ChipFrequency {
                chip_addr: addr,
                from_mhz: from,
                to_mhz: to,
            })
            .collect()
    };

    if rail_is_up {
        if let Some(step) = rail_step {
            steps.push(step);
        }
        steps.extend(freq_steps);
    } else {
        steps.extend(freq_steps);
        if let Some(step) = rail_step {
            steps.push(step);
        }
    }

    if steps.is_empty() {
        notes.push(VfPlannerNote::SteadyState);
    }

    Ok(VfPlannerOutput {
        plan: VfActuationPlan {
            chain_id: telemetry.chain_id,
            origin: VfPlanOrigin::OperatorTarget,
            steps,
            sequencing: VF_SEQUENCING_PROVENANCE,
        },
        notes,
    })
}

// ---------------------------------------------------------------------------
// Audit trail + engine
// ---------------------------------------------------------------------------

/// One audit record over an actuation decision (serde-serializable; the
/// in-memory trail mirrors the daemon's ledger/telemetry field style —
/// `chain_id`, typed decision, ascending `seq`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VfAuditRecord {
    pub seq: u64,
    pub chain_id: u8,
    pub chip_family: &'static str,
    pub decision: VfDecision,
}

/// What the engine decided (audit-facing).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VfDecision {
    /// A plan round was issued.
    PlanIssued {
        origin: VfPlanOrigin,
        step_count: usize,
        /// Rail the round ends at (mV).
        rail_to_mv: Option<u16>,
    },
    /// The default-on conservative profile resolved to this point.
    DefaultProfileResolved {
        freq_mhz: u16,
        rail_mv: u16,
        /// Envelope default row provenance note.
        profile: &'static str,
    },
    /// Passthrough chain: no-op by law (S9 first-hash).
    NoOpPassthrough,
    /// Default-on disabled by policy: no default actuation.
    DefaultOnDisabled,
    /// A refusal was returned (fail-closed path).
    Refused { reason: String },
    /// Planner annotations (slew clamps, broadcast decisions, steady state).
    Note(VfPlannerNote),
}

/// Stateful wrapper: bounded audit trail + the default-on profile.
#[derive(Debug)]
pub struct VfActuationEngine {
    policy: VfActuationPolicy,
    audit: VecDeque<VfAuditRecord>,
    next_seq: u64,
}

impl VfActuationEngine {
    pub fn new(policy: VfActuationPolicy) -> Self {
        Self {
            policy,
            audit: VecDeque::new(),
            next_seq: 0,
        }
    }

    /// The engine's policy (default: default-on conservative).
    pub fn policy(&self) -> &VfActuationPolicy {
        &self.policy
    }

    /// The bounded audit trail, oldest first (clone out — the ring keeps
    /// at most `audit_capacity` records).
    pub fn audit_trail(&self) -> Vec<VfAuditRecord> {
        self.audit.iter().cloned().collect()
    }

    /// JSON rendering of the trail (telemetry/ledger seam).
    pub fn audit_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(&self.audit)
    }

    fn record(&mut self, chain_id: u8, family: &'static str, decision: VfDecision) {
        let seq = self.next_seq;
        self.next_seq += 1;
        self.audit.push_back(VfAuditRecord {
            seq,
            chain_id,
            chip_family: family,
            decision,
        });
        while self.audit.len() > self.policy.audit_capacity {
            self.audit.pop_front();
        }
    }

    /// Resolve the family envelope for a census, auditing refusals.
    pub fn resolve_envelope(
        &mut self,
        census: &VfChainCensus,
    ) -> Result<&'static VfFamilyEnvelope, VfRefusal> {
        match vf_family_envelope(census.chip_id) {
            Ok(env) => Ok(env),
            Err(e) => {
                let refusal = VfRefusal::Envelope(e);
                self.record(
                    u8::MAX,
                    "unknown",
                    VfDecision::Refused {
                        reason: refusal.to_string(),
                    },
                );
                Err(refusal)
            }
        }
    }

    /// DEFAULT-ON chain init: when the operator has not configured
    /// anything, plan a slew-limited round toward the family's
    /// stock-adjacent default ladder point. With `default_on = false` the
    /// legacy no-actuation posture is restored (audited).
    pub fn chain_init_default_on(
        &mut self,
        envelope: &'static VfFamilyEnvelope,
        census: &VfChainCensus,
        telemetry: &VfChainTelemetry,
    ) -> Result<VfPlannerOutput, VfRefusal> {
        if !self.policy.default_on {
            self.record(
                telemetry.chain_id,
                envelope.chip_family,
                VfDecision::DefaultOnDisabled,
            );
            return Ok(VfPlannerOutput {
                plan: VfActuationPlan {
                    chain_id: telemetry.chain_id,
                    origin: VfPlanOrigin::OperatorTarget,
                    steps: Vec::new(),
                    sequencing: VF_SEQUENCING_PROVENANCE,
                },
                notes: Vec::new(),
            });
        }
        self.record(
            telemetry.chain_id,
            envelope.chip_family,
            VfDecision::DefaultProfileResolved {
                freq_mhz: envelope.default_freq_mhz,
                rail_mv: envelope.default_rail_mv,
                profile: "silicon-table default_step (stock-adjacent nameplate row)",
            },
        );
        let target = VfTarget {
            per_chip_freq_mhz: Some(
                census
                    .chip_addrs
                    .iter()
                    .map(|&addr| (addr, envelope.default_freq_mhz))
                    .collect(),
            ),
            rail_voltage_mv: Some(envelope.default_rail_mv),
        };
        self.actuate_inner(
            envelope,
            census,
            telemetry,
            &target,
            Some(VfPlanOrigin::ConservativeDefault),
        )
    }

    /// Operator-target actuation round (audited).
    pub fn actuate(
        &mut self,
        envelope: &'static VfFamilyEnvelope,
        census: &VfChainCensus,
        telemetry: &VfChainTelemetry,
        target: &VfTarget,
    ) -> Result<VfPlannerOutput, VfRefusal> {
        self.actuate_inner(envelope, census, telemetry, target, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn actuate_inner(
        &mut self,
        envelope: &'static VfFamilyEnvelope,
        census: &VfChainCensus,
        telemetry: &VfChainTelemetry,
        target: &VfTarget,
        forced_origin: Option<VfPlanOrigin>,
    ) -> Result<VfPlannerOutput, VfRefusal> {
        // Passthrough audit happens even though the plan is a no-op: the
        // decision "did not actuate because passthrough" is audit-worthy.
        let mut result = plan_actuation(envelope, census, telemetry, target);
        if let Ok(output) = &mut result {
            if let Some(origin) = forced_origin {
                // The default-on path never overrides a passthrough no-op.
                if output.plan.origin != VfPlanOrigin::NoOpPassthrough {
                    output.plan.origin = origin;
                }
            }
        }
        match result {
            Ok(output) => {
                if output.plan.origin == VfPlanOrigin::NoOpPassthrough {
                    self.record(
                        telemetry.chain_id,
                        envelope.chip_family,
                        VfDecision::NoOpPassthrough,
                    );
                } else {
                    let rail_to_mv = output
                        .plan
                        .steps
                        .iter()
                        .rev()
                        .find_map(|s| match *s {
                            VfActuationStep::RailVoltage { to_mv, .. } => Some(to_mv),
                            _ => None,
                        });
                    self.record(
                        telemetry.chain_id,
                        envelope.chip_family,
                        VfDecision::PlanIssued {
                            origin: output.plan.origin,
                            step_count: output.plan.steps.len(),
                            rail_to_mv,
                        },
                    );
                    for note in &output.notes {
                        self.record(
                            telemetry.chain_id,
                            envelope.chip_family,
                            VfDecision::Note(note.clone()),
                        );
                    }
                }
                Ok(output)
            }
            Err(refusal) => {
                self.record(
                    telemetry.chain_id,
                    envelope.chip_family,
                    VfDecision::Refused {
                        reason: refusal.to_string(),
                    },
                );
                Err(refusal)
            }
        }
    }
}

impl Default for VfActuationEngine {
    fn default() -> Self {
        Self::new(VfActuationPolicy::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ------------------------------------------------------------------
    // Mini emulated chain: pure state the tests advance by applying the
    // planner's own steps (the repo's emulated-chain test style — no HAL,
    // no I/O; the planner's outputs are the only thing that moves state).
    // ------------------------------------------------------------------
    struct EmuChain {
        envelope: &'static VfFamilyEnvelope,
        census: VfChainCensus,
        mode: VfChainMode,
        freqs: Vec<(u8, u16)>,
        rail_mv: u16,
    }

    impl EmuChain {
        /// BM1362 chain: 4 census chips at the 320 MHz / 12.45 V
        /// sweet-spot-adjacent row.
        fn bm1362_four_chip() -> Self {
            let envelope = vf_family_envelope(0x1362).expect("BM1362 envelope");
            EmuChain {
                envelope,
                census: VfChainCensus {
                    chip_id: 0x1362,
                    chip_addrs: vec![0x00, 0x04, 0x08, 0x0C],
                    expected_chip_count: Some(4),
                },
                mode: VfChainMode::Normal,
                freqs: vec![(0x00, 320), (0x04, 320), (0x08, 320), (0x0C, 320)],
                rail_mv: 12_450,
            }
        }

        fn telemetry(&self, chain_id: u8) -> VfChainTelemetry {
            VfChainTelemetry {
                chain_id,
                mode: self.mode,
                per_chip_freq_mhz: self.freqs.clone(),
                rail_voltage_mv: Some(self.rail_mv),
            }
        }

        /// Apply one plan round to the emulated state; assert the
        /// rail-sufficiency invariant on the POST state.
        fn apply(&mut self, plan: &VfActuationPlan) {
            for step in &plan.steps {
                match *step {
                    VfActuationStep::RailVoltage { to_mv, .. } => self.rail_mv = to_mv,
                    VfActuationStep::ChipFrequency {
                        chip_addr,
                        to_mhz,
                        ..
                    } => {
                        if chip_addr == VF_BROADCAST_CHIP_ADDR {
                            for (_, f) in self.freqs.iter_mut() {
                                *f = to_mhz;
                            }
                        } else if let Some(entry) =
                            self.freqs.iter_mut().find(|(a, _)| *a == chip_addr)
                        {
                            entry.1 = to_mhz;
                        } else {
                            panic!("plan targeted chip 0x{chip_addr:02X} not in emu chain");
                        }
                    }
                }
            }
            self.assert_invariants();
        }

        /// Law #2: rail >= documented requirement of the highest driven
        /// frequency; every frequency inside the envelope.
        fn assert_invariants(&self) {
            let max_freq = self.freqs.iter().map(|(_, f)| *f).max().unwrap_or(0);
            let required = required_rail_mv_for_freq(self.envelope, max_freq);
            assert!(
                self.rail_mv >= required,
                "rail-sufficiency violated: rail {} mV < required {} mV for {} MHz",
                self.rail_mv,
                required,
                max_freq
            );
            for &(addr, f) in &self.freqs {
                assert!(
                    f >= self.envelope.freq_min_mhz && f <= self.envelope.freq_max_mhz,
                    "chip 0x{addr:02X} freq {f} outside envelope"
                );
            }
            assert!(self.rail_mv >= self.envelope.rail_mv_min);
            assert!(self.rail_mv <= self.envelope.rail_mv_max);
        }
    }

    /// Ordering law assertion over one plan: any UP rail step precedes any
    /// UP frequency step; any DOWN frequency step precedes any DOWN rail
    /// step. (Mixed rounds: the rail is single, so a round is either
    /// rail-up or rail-down-or-flat; both orderings can be asserted.)
    fn assert_ordering_law(plan: &VfActuationPlan) {
        let rail_up = plan
            .steps
            .iter()
            .position(|s| matches!(s, VfActuationStep::RailVoltage { .. }) && s.is_up());
        let first_freq_up = plan
            .steps
            .iter()
            .position(|s| matches!(s, VfActuationStep::ChipFrequency { .. }) && s.is_up());
        let rail_down = plan
            .steps
            .iter()
            .rposition(|s| matches!(s, VfActuationStep::RailVoltage { .. }) && s.is_down());
        let last_freq_down = plan
            .steps
            .iter()
            .rposition(|s| matches!(s, VfActuationStep::ChipFrequency { .. }) && s.is_down());
        if let (Some(r), Some(f)) = (rail_up, first_freq_up) {
            assert!(r < f, "UP round must set rail before frequency: {:?}", plan.steps);
        }
        if let (Some(r), Some(f)) = (rail_down, last_freq_down) {
            assert!(f < r, "DOWN round must drop frequency before rail: {:?}", plan.steps);
        }
    }

    // ------------------------------------------------------------------
    // Default-on profile
    // ------------------------------------------------------------------

    #[test]
    fn default_policy_is_default_on_conservative() {
        let policy = VfActuationPolicy::default();
        assert!(policy.default_on, "row D2 default-on bit: engine defaults ON");
        assert!(policy.audit_capacity > 0);
    }

    /// The headline D2 test: operator config ABSENT at chain init ⇒ the
    /// engine resolves the stock-adjacent default (BM1362 nameplate
    /// 545 MHz / 13.80 V) and slew-climbs there over multiple rounds,
    /// V-before-F every round, invariant-holding every round, converging.
    #[test]
    fn default_on_profile_climbs_to_stock_adjacent_point_conservatively() {
        let mut emu = EmuChain::bm1362_four_chip();
        let mut engine = VfActuationEngine::default();
        let telemetry = emu.telemetry(7);

        let mut output = engine
            .chain_init_default_on(emu.envelope, &emu.census, &telemetry)
            .expect("default-on plan");
        assert_eq!(output.plan.origin, VfPlanOrigin::ConservativeDefault);
        assert_eq!(output.plan.sequencing, VF_SEQUENCING_PROVENANCE);

        let mut rounds = 0usize;
        loop {
            assert_ordering_law(&output.plan);
            emu.apply(&output.plan);
            rounds += 1;
            if output.plan.steps.is_empty() {
                break;
            }
            assert!(rounds < 200, "default-on climb must converge");
            let telemetry = emu.telemetry(7);
            output = engine
                .chain_init_default_on(emu.envelope, &emu.census, &telemetry)
                .expect("default-on plan round");
        }
        // Converged on the nameplate point, all chips uniform.
        assert_eq!(emu.freqs.iter().map(|(_, f)| *f).collect::<Vec<_>>(), vec![545; 4]);
        assert_eq!(emu.rail_mv, 13_800);
        // BM1362 cadence: (13800-12450)/150 rail + (545-320)/25 freq ⇒ the
        // binding axis is frequency (9 rounds); rail climbs faster (9
        // rounds too since required(545)=13800 couples them). Assert
        // bounded sanity, not an exact round count.
        assert!(rounds <= 12, "climb took {rounds} rounds");
        // Audit trail: default resolved once, plans issued each round.
        let trail = engine.audit_trail();
        assert!(trail
            .iter()
            .any(|r| matches!(r.decision, VfDecision::DefaultProfileResolved { freq_mhz: 545, rail_mv: 13_800, .. })));
        assert_eq!(trail[0].seq, 0);
        assert!(trail.windows(2).all(|w| w[0].seq + 1 == w[1].seq), "seq must be dense ascending");
    }

    #[test]
    fn default_on_disabled_restores_legacy_no_actuation() {
        let mut emu = EmuChain::bm1362_four_chip();
        let mut engine = VfActuationEngine::new(VfActuationPolicy {
            default_on: false,
            audit_capacity: 16,
        });
        let telemetry = emu.telemetry(7);
        let output = engine
            .chain_init_default_on(emu.envelope, &emu.census, &telemetry)
            .expect("plan");
        assert!(output.plan.steps.is_empty(), "default-off ⇒ no actuation");
        assert!(engine
            .audit_trail()
            .iter()
            .any(|r| matches!(r.decision, VfDecision::DefaultOnDisabled)));
        // State unchanged.
        assert_eq!(emu.rail_mv, 12_450);
    }

    #[test]
    fn default_on_refuses_family_without_envelope() {
        // BM1397 (S17): register-mapped, never driven live ⇒ the default-on
        // path must REFUSE (honest error), not invent a profile.
        let census = VfChainCensus {
            chip_id: 0x1397,
            chip_addrs: vec![0x00, 0x04],
            expected_chip_count: Some(2),
        };
        let mut engine = VfActuationEngine::default();
        let err = engine.resolve_envelope(&census).unwrap_err();
        assert!(matches!(
            err,
            VfRefusal::Envelope(VfEnvelopeRefusal::NotLiveConfirmedFamily { .. })
        ));
        assert!(engine
            .audit_trail()
            .iter()
            .any(|r| matches!(r.decision, VfDecision::Refused { .. })));
    }

    // ------------------------------------------------------------------
    // Passthrough preservation (S9 first-hash law)
    // ------------------------------------------------------------------

    #[test]
    fn passthrough_first_hash_chain_is_never_actuated() {
        let mut emu = EmuChain::bm1362_four_chip();
        emu.mode = VfChainMode::PassthroughFirstHash;
        let mut engine = VfActuationEngine::default();
        let telemetry = emu.telemetry(6);
        // Even with an aggressive operator target, passthrough ⇒ no-op.
        let target = VfTarget {
            per_chip_freq_mhz: Some(vec![(0x00, 645), (0x04, 645), (0x08, 645), (0x0C, 645)]),
            rail_voltage_mv: Some(14_400),
        };
        let envelope = engine.resolve_envelope(&emu.census).expect("envelope");
        let output = engine
            .actuate(envelope, &emu.census, &telemetry, &target)
            .expect("no-op plan");
        assert_eq!(output.plan.origin, VfPlanOrigin::NoOpPassthrough);
        assert!(output.plan.steps.is_empty());
        // And the default-on path also no-ops (never overrides passthrough).
        let output = engine
            .chain_init_default_on(envelope, &emu.census, &telemetry)
            .expect("no-op plan");
        assert_eq!(output.plan.origin, VfPlanOrigin::NoOpPassthrough);
        assert!(output.plan.steps.is_empty());
        assert!(engine
            .audit_trail()
            .iter()
            .filter(|r| r.chain_id == 6)
            .any(|r| matches!(r.decision, VfDecision::NoOpPassthrough)));
        // State untouched.
        assert_eq!(emu.rail_mv, 12_450);
        assert!(emu.freqs.iter().all(|&(_, f)| f == 320));
    }

    // ------------------------------------------------------------------
    // Refusals (fail-closed law #4)
    // ------------------------------------------------------------------

    #[test]
    fn missing_rail_telemetry_refuses() {
        let emu = EmuChain::bm1362_four_chip();
        let mut telemetry = emu.telemetry(7);
        telemetry.rail_voltage_mv = None;
        let err = plan_actuation(
            emu.envelope,
            &emu.census,
            &telemetry,
            &VfTarget::default(),
        )
        .unwrap_err();
        assert!(matches!(err, VfRefusal::MissingRailVoltageTelemetry { chain_id: 7 }));
    }

    #[test]
    fn missing_chip_frequency_telemetry_refuses() {
        let mut emu = EmuChain::bm1362_four_chip();
        emu.freqs.pop(); // chip 0x0C telemetry absent
        let err = plan_actuation(
            emu.envelope,
            &emu.census,
            &emu.telemetry(7),
            &VfTarget::default(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            VfRefusal::MissingChipFrequencyTelemetry { chip_addr: 0x0C, .. }
        ));
    }

    #[test]
    fn out_of_envelope_frequency_refuses() {
        let emu = EmuChain::bm1362_four_chip();
        let target = VfTarget {
            per_chip_freq_mhz: Some(vec![(0x00, 700)]), // ladder max 645
            rail_voltage_mv: None,
        };
        let err = plan_actuation(emu.envelope, &emu.census, &emu.telemetry(7), &target).unwrap_err();
        assert!(matches!(
            err,
            VfRefusal::FrequencyOutOfEnvelope { requested_mhz: 700, min_mhz: 145, max_mhz: 645, .. }
        ));
    }

    #[test]
    fn out_of_envelope_voltage_refuses() {
        let emu = EmuChain::bm1362_four_chip();
        let target = VfTarget {
            per_chip_freq_mhz: None,
            rail_voltage_mv: Some(14_500), // envelope max 14_400
        };
        let err = plan_actuation(emu.envelope, &emu.census, &emu.telemetry(7), &target).unwrap_err();
        assert!(matches!(
            err,
            VfRefusal::VoltageOutOfEnvelope { requested_mv: 14_500, min_mv: 11_880, max_mv: 14_400, .. }
        ));
    }

    #[test]
    fn rail_below_documented_requirement_refuses() {
        let emu = EmuChain::bm1362_four_chip();
        // 545 MHz documents 13.80 V; operator asks 12.60 V.
        let target = VfTarget {
            per_chip_freq_mhz: Some(vec![(0x00, 545)]),
            rail_voltage_mv: Some(12_600),
        };
        let err = plan_actuation(emu.envelope, &emu.census, &emu.telemetry(7), &target).unwrap_err();
        assert!(matches!(
            err,
            VfRefusal::RailBelowRequiredForFrequency {
                freq_mhz: 545,
                requested_mv: 12_600,
                required_mv: 13_800,
                ..
            }
        ));
    }

    #[test]
    fn target_chip_not_in_census_refuses() {
        let emu = EmuChain::bm1362_four_chip();
        let target = VfTarget {
            per_chip_freq_mhz: Some(vec![(0x42, 400)]),
            rail_voltage_mv: None,
        };
        let err = plan_actuation(emu.envelope, &emu.census, &emu.telemetry(7), &target).unwrap_err();
        assert!(matches!(err, VfRefusal::TargetChipNotInCensus { chip_addr: 0x42, .. }));
    }

    #[test]
    fn family_mismatch_refuses() {
        let emu = EmuChain::bm1362_four_chip();
        let mut census = emu.census.clone();
        census.chip_id = 0x1366; // census says BM1366, envelope is BM1362
        let err =
            plan_actuation(emu.envelope, &census, &emu.telemetry(7), &VfTarget::default())
                .unwrap_err();
        assert!(matches!(
            err,
            VfRefusal::FamilyMismatch { census_chip_id: 0x1366, envelope_chip_id: 0x1362 }
        ));
    }

    // ------------------------------------------------------------------
    // Slew + ordering
    // ------------------------------------------------------------------

    /// Up-transition with a target far beyond one slew step: clamps to the
    // cadence, rail first; the RAIL may also bound the frequency step.
    #[test]
    fn up_transition_slew_clamps_and_orders_rail_first() {
        let mut emu = EmuChain::bm1362_four_chip();
        // 320→420 MHz target: required(420) = 13.05 V; rail 12.45 V.
        let target = VfTarget {
            per_chip_freq_mhz: Some(vec![(0x00, 420)]),
            rail_voltage_mv: None,
        };
        let out =
            plan_actuation(emu.envelope, &emu.census, &emu.telemetry(7), &target).unwrap();
        assert_ordering_law(&out.plan);
        // Rail moved first, by at most the 150 mV cadence.
        match out.plan.steps[0] {
            VfActuationStep::RailVoltage { from_mv, to_mv } => {
                assert_eq!(from_mv, 12_450);
                assert_eq!(to_mv, 12_600); // +150 cap toward 13_050
            }
            other => panic!("first step must be the rail step, got {other:?}"),
        }
        // Frequency slew: 320 → 345 (25 MHz cap); rail-limited? required
        // (345) = 12.60 V == rail_after ⇒ exactly at the boundary, allowed.
        match out.plan.steps[1] {
            VfActuationStep::ChipFrequency { chip_addr, from_mhz, to_mhz } => {
                assert_eq!(chip_addr, 0x00);
                assert_eq!((from_mhz, to_mhz), (320, 345));
            }
            other => panic!("second step must be the chip step, got {other:?}"),
        }
        // Notes: rail slew-clamped (13_050 requested) + freq slew-clamped.
        assert!(out.notes.contains(&VfPlannerNote::SlewClampedRail {
            requested_mv: 13_050,
            applied_mv: 12_600,
        }));
        assert!(out.notes.contains(&VfPlannerNote::SlewClampedFreq {
            chip_addr: 0x00,
            requested_mhz: 420,
            applied_mhz: 345,
        }));
        emu.apply(&out.plan);
        // Hold chips untouched this round.
        assert_eq!(emu.freqs[1].1, 320);
    }

    /// Down-transition: frequency drops FIRST, rail follows but never
    /// below the documented requirement of the new frequency.
    #[test]
    fn down_transition_drops_frequency_first() {
        let mut emu = EmuChain::bm1362_four_chip();
        emu.freqs = vec![(0x00, 545), (0x04, 545), (0x08, 545), (0x0C, 545)];
        emu.rail_mv = 13_800;
        emu.assert_invariants();
        // Target: 400 MHz for all chips (uniform ⇒ broadcast), rail
        // follows the documented requirement of 400 MHz (the 420 row:
        // 13.05 V).
        let target = VfTarget {
            per_chip_freq_mhz: Some(vec![(0x00, 400), (0x04, 400), (0x08, 400), (0x0C, 400)]),
            rail_voltage_mv: None,
        };
        let out =
            plan_actuation(emu.envelope, &emu.census, &emu.telemetry(7), &target).unwrap();
        assert_ordering_law(&out.plan);
        match out.plan.steps[0] {
            VfActuationStep::ChipFrequency { chip_addr, from_mhz, to_mhz } => {
                assert_eq!(chip_addr, VF_BROADCAST_CHIP_ADDR, "uniform full census broadcasts");
                assert_eq!((from_mhz, to_mhz), (545, 520)); // 25 MHz down-cap
            }
            other => panic!("first step must be frequency on the way down, got {other:?}"),
        }
        match out.plan.steps[1] {
            VfActuationStep::RailVoltage { from_mv, to_mv } => {
                assert_eq!(from_mv, 13_800);
                // required(520) = 13.20 V; slew cap 150 mV ⇒ 13_650.
                assert_eq!(to_mv, 13_650);
            }
            other => panic!("second step must be the rail descent, got {other:?}"),
        }
        assert!(out.notes.contains(&VfPlannerNote::BroadcastUsed { chip_count: 4 }));
        emu.apply(&out.plan);
    }

    /// Mixed per-chip targets (one up, one down, two hold): per-chip
    /// steps, holds untouched, invariants maintained over the full climb.
    #[test]
    fn mixed_targets_actuate_per_chip_with_holds_untouched() {
        let mut emu = EmuChain::bm1362_four_chip();
        let target = VfTarget {
            per_chip_freq_mhz: Some(vec![(0x00, 645), (0x04, 145)]),
            rail_voltage_mv: None,
        };
        let mut engine = VfActuationEngine::default();
        let envelope = engine.resolve_envelope(&emu.census).expect("envelope");
        let mut rounds = 0usize;
        loop {
            let telemetry = emu.telemetry(7);
            let out = engine
                .actuate(envelope, &emu.census, &telemetry, &target)
                .expect("mixed round");
            assert_ordering_law(&out.plan);
            emu.apply(&out.plan);
            rounds += 1;
            if out.plan.steps.is_empty() {
                break;
            }
            assert!(rounds < 300, "mixed convergence");
        }
        assert_eq!(emu.freqs[0].1, 645);
        assert_eq!(emu.freqs[1].1, 145);
        assert_eq!(emu.freqs[2].1, 320, "hold chips stay held");
        assert_eq!(emu.freqs[3].1, 320);
        // Rail settles at the requirement of the highest final frequency.
        assert_eq!(emu.rail_mv, required_rail_mv_for_freq(emu.envelope, 645));
    }

    /// Rail-limited frequency (law #2 made visible): climbing BM1387 from
    /// the 350 MHz row, one rail slew step (300 mV, the ladder's max
    /// adjacent delta) lands at 8.9 V — short of the 9.1 V the 600 MHz
    /// row documents — so the first round's frequency step is rail-clamped
    /// and the note fires. On BM1362 (uniform 25 MHz / 150 mV cadence) the
    /// axes are coupled 1:1 and the rail never lags; BM1387 is the in-repo
    /// family where the defense-in-depth clamp actually binds.
    #[test]
    fn frequency_step_is_rail_limited_during_long_climb() {
        let envelope = vf_family_envelope(0x1387).expect("BM1387 envelope");
        let mut emu = EmuChain {
            envelope,
            census: VfChainCensus {
                chip_id: 0x1387,
                chip_addrs: vec![0x00, 0x04],
                expected_chip_count: Some(2),
            },
            mode: VfChainMode::Normal,
            freqs: vec![(0x00, 350), (0x04, 350)],
            rail_mv: 8_600,
        };
        emu.assert_invariants();
        let target = VfTarget {
            per_chip_freq_mhz: Some(vec![(0x00, 750), (0x04, 750)]),
            rail_voltage_mv: Some(9_400),
        };
        let mut engine = VfActuationEngine::default();
        let mut saw_rail_limited = false;
        for round in 0..60 {
            let telemetry = emu.telemetry(7);
            let out = engine
                .actuate(envelope, &emu.census, &telemetry, &target)
                .expect("climb round");
            assert_ordering_law(&out.plan);
            saw_rail_limited |= out
                .notes
                .iter()
                .any(|n| matches!(n, VfPlannerNote::SlewClampedFreqRailLimited { .. }));
            emu.apply(&out.plan);
            if out.plan.steps.is_empty() {
                break;
            }
            assert!(round < 59, "BM1387 climb must converge");
        }
        assert_eq!(emu.freqs[0].1, 750);
        assert_eq!(emu.freqs[1].1, 750);
        assert_eq!(emu.rail_mv, 9_400);
        assert!(
            saw_rail_limited,
            "the BM1387 8.6→8.9 V rail step is short of the 9.1 V the 600 MHz row documents — the rail-limited path MUST fire"
        );
    }

    // ------------------------------------------------------------------
    // Census completeness + broadcast policy
    // ------------------------------------------------------------------

    #[test]
    fn partial_census_never_broadcasts() {
        let mut emu = EmuChain::bm1362_four_chip();
        emu.census.expected_chip_count = Some(63); // 4 seen of 63
        let target = VfTarget {
            per_chip_freq_mhz: Some(vec![(0x00, 400), (0x04, 400), (0x08, 400), (0x0C, 400)]),
            rail_voltage_mv: None,
        };
        let out =
            plan_actuation(emu.envelope, &emu.census, &emu.telemetry(7), &target).unwrap();
        assert!(out
            .notes
            .contains(&VfPlannerNote::PartialCensusNoBroadcast { census_chips: 4, expected_chips: 63 }));
        assert!(out
            .plan
            .steps
            .iter()
            .all(|s| !matches!(s, VfActuationStep::ChipFrequency { chip_addr: VF_BROADCAST_CHIP_ADDR, .. })));
        assert_eq!(
            out.plan
                .steps
                .iter()
                .filter(|s| matches!(s, VfActuationStep::ChipFrequency { .. }))
                .count(),
            4,
            "per-chip steps for every census chip"
        );
    }

    // ------------------------------------------------------------------
    // Audit trail mechanics
    // ------------------------------------------------------------------

    #[test]
    fn audit_trail_is_bounded_dense_and_serializable() {
        let mut emu = EmuChain::bm1362_four_chip();
        let mut engine = VfActuationEngine::new(VfActuationPolicy {
            default_on: true,
            audit_capacity: 8,
        });
        let envelope = engine.resolve_envelope(&emu.census).expect("envelope");
        // Generate more records than capacity.
        for _ in 0..30 {
            let telemetry = emu.telemetry(7);
            let _ = engine.chain_init_default_on(envelope, &emu.census, &telemetry);
        }
        let trail = engine.audit_trail();
        assert!(trail.len() <= 8, "bounded trail, got {}", trail.len());
        assert!(trail.windows(2).all(|w| w[0].seq + 1 == w[1].seq));
        let json = engine.audit_json().expect("audit json");
        assert!(json.contains("\"chip_family\":\"BM1362\""));
        assert!(json.contains("plan_issued") || json.contains("default_profile_resolved"));
    }

    #[test]
    fn sequencing_provenance_is_marked_research_pending() {
        assert!(VF_SEQUENCING_PROVENANCE.contains("RE-SEARCH-PENDING"));
    }
}

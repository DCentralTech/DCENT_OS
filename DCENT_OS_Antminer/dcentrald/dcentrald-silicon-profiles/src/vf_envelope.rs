//!  vf-actuation lane: per-chip-family V/f actuation envelopes.
//!
//! These envelopes are the SAFETY BOUNDS + DEFAULT POINTS the chain-driver
//! V/f actuation planner (`dcentrald-asic/src/vf_actuation.rs`) admits
//! actuation against. Every number is DERIVED AT RUNTIME from the baked
//! [`crate::SiliconTable`] ladders in this crate — never hand-copied, so a
//! ladder fix flows into the envelope automatically and the unit tests that
//! pin envelope↔ladder agreement cannot drift.
//!
//! ## Admission law (fail-closed)
//!
//! A chip family gets an envelope ONLY when BOTH hold:
//!
//! 1. `SiliconTable::live_status == ChipStatus::LiveConfirmed` — the family
//!    has actually hashed on real hardware under DCENT_OS. The crate's own
//!    authority hierarchy (`ChipStatus` doc: "Consumers MUST refuse to mine
//!    on this chip family by default" for `RegisterMappedFromRE`) makes
//!    actuating V/f on never-driven silicon a refusal, not a feature.
//! 2. At least one ladder row carries a non-`Reconstructed`, non-`Datasheet`
//!    provenance (`LiveConfirmed` / `OperatorConfirmed` / `VendorExtracted`)
//!    AND every row has a real geometry (`freq_mhz > 0`, voltage > 0). A
//!    placeholder-only table (BM1360/BM1373 GAP rows, BM1391's 0 MHz/0.0 V
//!    row, BM1396's empty table) is documented-hole data — refusing it is
//!    the honest posture, per this crate's provenance discipline.
//!
//! Everything else — including the scrypt families (BM1485/BM1489/BM1491),
//! which are out of this SHA-256 V/f module's scope — returns a typed
//! refusal. NO invented numbers, ever: an envelope with a fabricated bound
//! is worse than no envelope.
//!
//! ## Voltage axis
//!
//! The baked ladders for the admitted families are CHAIN-RAIL volts (see
//! each family file header), the same axis `FreqCommand::SetVoltage` /
//! the VoltageRail adapters actuate. Envelope voltages are millivolts on
//! that axis. Chip-core-rail rows (sub-2 V `levels.json` convention) never
//! appear in the baked SHA-256 ladders and would fail the sanity band
//! check below.
//!
//! ## Slew caps
//!
//! `max_freq_step_mhz` / `max_rail_step_mv` are the largest ADJACENT step
//! deltas of the family's own ladder (the documented cadence the vendor /
//! live capture actually stepped through). One actuation may move at most
//! that far on each axis — sourced conservatism, not an invented rate. The
//! BM1362 ladder cadence (25 MHz / 150 mV per step) is live-LUXminer-
//! confirmed; its dsPIC DAC granularity (0.030 V) is documented at
//! [`crate::bm1362::BM1362_VOLTAGE_DAC_GRANULARITY_V`].

use crate::{ChipStatus, ProfileSource, SiliconTable};
use std::sync::OnceLock;

/// A per-chip-family V/f actuation envelope, derived from a baked
/// [`SiliconTable`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VfFamilyEnvelope {
    /// ASIC chip id the census reports (e.g. `0x1387`).
    pub chip_id: u16,
    /// Family name (mirrors `SiliconTable::chip_family`).
    pub chip_family: &'static str,
    /// Inclusive lowest ladder frequency (MHz).
    pub freq_min_mhz: u16,
    /// Inclusive highest ladder frequency (MHz).
    pub freq_max_mhz: u16,
    /// Inclusive lowest ladder chain-rail voltage (mV).
    pub rail_mv_min: u16,
    /// Inclusive highest ladder chain-rail voltage (mV).
    pub rail_mv_max: u16,
    /// Largest adjacent ladder frequency delta (MHz) — per-actuation slew cap.
    pub max_freq_step_mhz: u16,
    /// Largest adjacent ladder rail delta (mV) — per-actuation slew cap.
    pub max_rail_step_mv: u16,
    /// Stock-adjacent conservative default point: the ladder's
    /// `default_step` row (nameplate), used by the default-on profile.
    pub default_freq_mhz: u16,
    /// Rail voltage (mV) of the `default_step` row.
    pub default_rail_mv: u16,
    /// `(freq_mhz, rail_mv)` ladder points sorted by frequency ascending —
    /// the sourced V/F coupling used for `required_rail_mv_for_freq`.
    pub ladder: Vec<(u16, u16)>,
}

/// Typed, honest refusal for a family with no admissible envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VfEnvelopeRefusal {
    /// Chip id not in the catalog at all.
    #[error("unknown chip family 0x{chip_id:04X}: no V/f envelope (refuse-to-actuate)")]
    UnknownChipFamily { chip_id: u16 },
    /// Family known but never driven live by DCENT_OS
    /// (`ChipStatus::RegisterMappedFromRE` or lower) — refuse per the
    /// crate's authority law rather than actuate on unproven silicon.
    #[error(
        "chip family {chip_family} (0x{chip_id:04X}) is {status:?}: never live-confirmed \
         under DCENT_OS; V/f actuation refused (promote after a live unit hashes)"
    )]
    NotLiveConfirmedFamily {
        chip_id: u16,
        chip_family: &'static str,
        status: ChipStatus,
    },
    /// Table exists but every row is placeholder/Reconstructed GAP data.
    #[error(
        "chip family {chip_family} (0x{chip_id:04X}) has no sourced V/f rows \
         (placeholder/Reconstructed-only or zero-geometry): refuse-to-actuate, \
         no invented envelope"
    )]
    PlaceholderOnlyData {
        chip_id: u16,
        chip_family: &'static str,
    },
    /// Scrypt families are outside this SHA-256 V/f module's scope.
    #[error(
        "chip family {chip_family} (0x{chip_id:04X}) is scrypt/non-SHA256: outside \
         the SHA-256 V/f envelope scope (refuse-to-actuate)"
    )]
    NotSha256Scope {
        chip_id: u16,
        chip_family: &'static str,
    },
}

/// Chip-id → baked [`SiliconTable`] routing for the families this module
/// adjudicates. Unknown ids return `None` (→ [`VfEnvelopeRefusal::UnknownChipFamily`]).
/// The `experimental_chips`-gated scaffold tables (BM1360/BM1373) are only
/// routable in lab builds; default builds refuse those ids in
/// [`vf_family_envelope`] with the same never-live-confirmed reason either way.
fn table_for_chip(chip_id: u16) -> Option<&'static SiliconTable> {
    match chip_id {
        0x1387 => Some(&crate::bm1387::BM1387_TABLE),
        0x1391 => Some(&crate::bm1391::BM1391_TABLE),
        0x1396 => Some(&crate::bm1396::BM1396_TABLE),
        0x1397 => Some(&crate::bm1397::BM1397_TABLE),
        0x1398 => Some(&crate::bm1398::BM1398_TABLE),
        0x1362 => Some(&crate::bm1362::BM1362_TABLE),
        0x1366 => Some(&crate::bm1366::BM1366_TABLE),
        0x1368 => Some(&crate::bm1368::BM1368_TABLE),
        0x1370 => Some(&crate::bm1370::BM1370_TABLE),
        0x1385 => Some(&crate::bm1385::BM1385_TABLE),
        #[cfg(feature = "experimental_chips")]
        0x1360 => Some(&crate::bm1360::BM1360_TABLE),
        #[cfg(feature = "experimental_chips")]
        0x1372 | 0x1373 => Some(&crate::bm1373::BM1373_TABLE),
        0x1485 => Some(&crate::bm1485::BM1485_TABLE),
        0x1489 => Some(&crate::bm1489::BM1489_TABLE),
        #[cfg(feature = "experimental_chips")]
        0x1491 => Some(&crate::bm1491::BM1491_TABLE),
        _ => None,
    }
}

/// Family-name hints for scaffold families whose tables are
/// `experimental_chips`-gated — used only to keep the refusal reason
/// identical in default and lab builds (the name is a family identity
/// fact, never envelope data).
fn gated_scaffold_family_hint(chip_id: u16) -> Option<&'static str> {
    match chip_id {
        0x1360 => Some("BM1360"),
        0x1372 | 0x1373 => Some("BM1373"),
        // BM1491 (L9): lab-gated scaffold; scrypt scope regardless.
        0x1491 => Some("BM1491"),
        _ => None,
    }
}

/// Minimum row count an admissible ladder must have (>1 so a slew cap
/// exists at all).
const MIN_LADDER_ROWS: usize = 2;

/// Sanity band for chain-rail mV in the SHA-256 ladders (7.5–15.0 V,
/// the W7-D dual-envelope chain-rail band). A row outside the band fails
/// derivation loudly instead of poisoning the envelope.
const RAIL_MV_SANITY_MIN: u16 = 7_500;
const RAIL_MV_SANITY_MAX: u16 = 15_000;

fn rail_mv_of(profile: &crate::Profile) -> u16 {
    let mv = (profile.voltage_v * 1000.0).round() as i64;
    mv.clamp(0, u16::MAX as i64) as u16
}

/// Derive an envelope from a table, or `None` when the admission law
/// (module docs) fails. Pure: same table → same envelope.
fn derive_envelope(chip_id: u16, table: &'static SiliconTable) -> Option<VfFamilyEnvelope> {
    if table.profiles.len() < MIN_LADDER_ROWS {
        return None;
    }
    let has_sourced_row = table
        .profiles
        .iter()
        .any(|p| p.source.rank() >= ProfileSource::VendorExtracted.rank());
    if !has_sourced_row {
        return None;
    }
    // Zero-geometry rows (BM1391's 0 MHz / 0.0 V placeholder) disqualify.
    if table
        .profiles
        .iter()
        .any(|p| p.freq_mhz == 0 || p.voltage_v <= 0.0)
    {
        return None;
    }

    // Ladder points sorted by frequency ascending.
    let mut ladder: Vec<(u16, u16)> = table
        .profiles
        .iter()
        .map(|p| (p.freq_mhz as u16, rail_mv_of(p)))
        .collect();
    ladder.sort_by_key(|(f, _)| *f);

    let freq_min_mhz = ladder.first().map(|(f, _)| *f)?;
    let freq_max_mhz = ladder.last().map(|(f, _)| *f)?;
    let rail_mv_min = ladder.iter().map(|(_, v)| *v).min()?;
    let rail_mv_max = ladder.iter().map(|(_, v)| *v).max()?;
    if rail_mv_min < RAIL_MV_SANITY_MIN || rail_mv_max > RAIL_MV_SANITY_MAX {
        return None;
    }

    // Largest adjacent deltas = the family's own documented cadence.
    let mut max_freq_step_mhz = 0u16;
    let mut max_rail_step_mv = 0u16;
    for pair in ladder.windows(2) {
        let df = pair[1].0.saturating_sub(pair[0].0);
        let dv = pair[1].1.abs_diff(pair[0].1);
        max_freq_step_mhz = max_freq_step_mhz.max(df);
        max_rail_step_mv = max_rail_step_mv.max(dv);
    }
    // A flat axis (no delta) cannot support slew-limited actuation.
    if max_freq_step_mhz == 0 || max_rail_step_mv == 0 {
        return None;
    }

    // Default (stock-adjacent) point = the table's default_step row.
    let default_row = table.default_profile().or_else(|| table.profiles.first())?;
    let default_freq_mhz = default_row.freq_mhz as u16;
    let default_rail_mv = rail_mv_of(default_row);

    Some(VfFamilyEnvelope {
        chip_id,
        chip_family: table.chip_family,
        freq_min_mhz,
        freq_max_mhz,
        rail_mv_min,
        rail_mv_max,
        max_freq_step_mhz,
        max_rail_step_mv,
        default_freq_mhz,
        default_rail_mv,
        ladder,
    })
}

/// Cached envelopes keyed by chip id (derived once per process).
static ENVELOPES: OnceLock<Vec<(u16, VfFamilyEnvelope)>> = OnceLock::new();

fn envelopes() -> &'static [(u16, VfFamilyEnvelope)] {
    ENVELOPES.get_or_init(|| {
        [
            0x1387u16, 0x1391, 0x1396, 0x1397, 0x1398, 0x1362, 0x1366, 0x1368, 0x1370, 0x1360,
            0x1373,
        ]
        .iter()
        .filter_map(|&id| {
            let table = table_for_chip(id)?;
            // Gate 1: live-confirmed family.
            if table.live_status != ChipStatus::LiveConfirmed {
                return None;
            }
            // Gate 2: sourced, real-geometry ladder.
            derive_envelope(id, table).map(|env| (id, env))
        })
        .collect()
    })
}

/// The V/f actuation envelope for a chip family, or a typed refusal.
///
/// Fail-closed by construction: every family without an admissible,
/// in-repo-sourced ladder refuses here, and the planner turns any refusal
/// into a refuse-to-actuate with the same honest reason string.
pub fn vf_family_envelope(chip_id: u16) -> Result<&'static VfFamilyEnvelope, VfEnvelopeRefusal> {
    if let Some((_, env)) = envelopes().iter().find(|(id, _)| *id == chip_id) {
        return Ok(env);
    }
    // Scrypt families are out of scope with or without a routed table.
    let scrypt_name = match chip_id {
        0x1485 => Some("BM1485"),
        0x1489 => Some("BM1489"),
        0x1491 => Some("BM1491"),
        _ => None,
    };
    if let Some(family) = scrypt_name {
        return Err(VfEnvelopeRefusal::NotSha256Scope {
            chip_id,
            chip_family: family,
        });
    }
    // Scaffold families whose tables are lab-gated: refuse with the same
    // never-live-confirmed reason in every build configuration.
    if let Some(family) = gated_scaffold_family_hint(chip_id) {
        return Err(VfEnvelopeRefusal::NotLiveConfirmedFamily {
            chip_id,
            chip_family: family,
            status: ChipStatus::RegisterMappedFromRE,
        });
    }
    let table = match table_for_chip(chip_id) {
        None => {
            return Err(VfEnvelopeRefusal::UnknownChipFamily { chip_id });
        }
        Some(t) => t,
    };
    if table.live_status != ChipStatus::LiveConfirmed {
        return Err(VfEnvelopeRefusal::NotLiveConfirmedFamily {
            chip_id,
            chip_family: table.chip_family,
            status: table.live_status,
        });
    }
    Err(VfEnvelopeRefusal::PlaceholderOnlyData {
        chip_id,
        chip_family: table.chip_family,
    })
}

/// Minimum chain-rail mV the family ladder documents for operating at
/// `freq_mhz`: the rail voltage of the lowest ladder row whose frequency
/// is `>= freq_mhz` (rows above carry a rail the vendor/live capture
/// paired with at least this much frequency). Frequencies above the
/// ladder's max clamp to the top row's rail — callers must have already
/// refused out-of-envelope frequencies.
pub fn required_rail_mv_for_freq(envelope: &VfFamilyEnvelope, freq_mhz: u16) -> u16 {
    debug_assert!(!envelope.ladder.is_empty());
    envelope
        .ladder
        .iter()
        .find(|(f, _)| *f >= freq_mhz)
        .map(|(_, v)| *v)
        .unwrap_or(envelope.rail_mv_max)
}

/// Chip ids that resolved to an envelope this process (test/diagnostic
/// surface; the production path is [`vf_family_envelope`]).
pub fn envelope_chip_ids() -> &'static [u16] {
    static IDS: OnceLock<Vec<u16>> = OnceLock::new();
    IDS.get_or_init(|| envelopes().iter().map(|(id, _)| *id).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The five admitted families, pinned. If a family graduates to
    /// LiveConfirmed (BM1397/BM1370 after a live unit hashes), this test
    /// plus the refusal matrix below change TOGETHER, by intent.
    #[test]
    fn exactly_five_live_confirmed_families_get_envelopes() {
        let ids = envelope_chip_ids();
        assert_eq!(
            ids,
            &[0x1387, 0x1398, 0x1362, 0x1366, 0x1368],
            "admitted families must be exactly BM1387/BM1398/BM1362/BM1366/BM1368"
        );
    }

    #[test]
    fn envelope_derivation_never_panics_and_matches_source_tables() {
        for &(id, ref env) in envelopes().iter() {
            let env = vf_family_envelope(id).expect("admitted family resolves");
            let table = table_for_chip(id).expect("admitted family has a table");
            assert_eq!(env.chip_id, id);
            assert_eq!(env.chip_family, table.chip_family);
            assert!(env.freq_min_mhz < env.freq_max_mhz, "{:?}", env.chip_family);
            assert!(env.rail_mv_min < env.rail_mv_max, "{:?}", env.chip_family);
            // Envelope bounds equal the source ladder bounds (derivation,
            // not hand-copying).
            let freqs: Vec<u16> = table.profiles.iter().map(|p| p.freq_mhz as u16).collect();
            assert_eq!(env.freq_min_mhz, *freqs.iter().min().unwrap());
            assert_eq!(env.freq_max_mhz, *freqs.iter().max().unwrap());
            // Default point is the default_step row.
            let default_row = table.default_profile().expect("default row");
            assert_eq!(env.default_freq_mhz, default_row.freq_mhz as u16);
            assert_eq!(env.default_rail_mv, rail_mv_of(default_row));
            // Ladder is sorted ascending and monotone in rail voltage.
            let mut prev_f = 0u16;
            let mut prev_v = 0u16;
            for &(f, v) in &env.ladder {
                assert!(f > prev_f, "ladder freq must strictly ascend");
                assert!(v >= prev_v, "ladder rail must be non-decreasing");
                prev_f = f;
                prev_v = v;
            }
        }
    }

    /// BM1362: strongest provenance (12 LiveConfirmed rows from the live
    /// LUXminer capture). Pin the derived numbers to the table's documented
    /// cadence (25 MHz / 150 mV max adjacent steps; 145–645 MHz; default
    /// 545 MHz @ 13.8 V).
    #[test]
    fn bm1362_envelope_pins_live_ladder() {
        let env = vf_family_envelope(0x1362).expect("BM1362 envelope");
        assert_eq!(env.freq_min_mhz, 145);
        assert_eq!(env.freq_max_mhz, 645);
        assert_eq!(env.rail_mv_min, 11_880);
        assert_eq!(env.rail_mv_max, 14_400);
        assert_eq!(env.max_freq_step_mhz, 25, "live-confirmed BM1362 cadence");
        assert_eq!(env.max_rail_step_mv, 150);
        assert_eq!(env.default_freq_mhz, 545);
        assert_eq!(env.default_rail_mv, 13_800);
        assert_eq!(env.ladder.len(), 21);
    }

    /// BM1387 (S9): default-on lane must land on the nameplate row
    /// (600 MHz / 9.1 V), never the overclock tail.
    #[test]
    fn bm1387_envelope_default_is_nameplate() {
        let env = vf_family_envelope(0x1387).expect("BM1387 envelope");
        assert_eq!(env.freq_min_mhz, 250);
        assert_eq!(env.freq_max_mhz, 750);
        assert_eq!(env.default_freq_mhz, 600);
        assert_eq!(env.default_rail_mv, 9_100);
        // Ladder cadence: 250→350 is the largest documented step (100 MHz
        // is the 450→600 jump; 250→350 and 350→450 are 100 too) — derive,
        // then pin.
        let mut sorted: Vec<(u16, u16)> = crate::bm1387::BM1387_PROFILES
            .iter()
            .map(|p| (p.freq_mhz as u16, rail_mv_of(p)))
            .collect();
        sorted.sort_by_key(|(f, _)| *f);
        let max_df = sorted
            .windows(2)
            .map(|w| w[1].0 - w[0].0)
            .max()
            .unwrap();
        assert_eq!(env.max_freq_step_mhz, max_df);
        assert_eq!(env.max_freq_step_mhz, 150);
    }

    #[test]
    fn never_driven_families_refuse_with_honest_reason() {
        // BM1397 (S17) and BM1370 (S21 Pro): real tables, but
        // RegisterMappedFromRE — actuation refused until a live unit hashes.
        for id in [0x1397u16, 0x1370] {
            match vf_family_envelope(id) {
                Err(VfEnvelopeRefusal::NotLiveConfirmedFamily { chip_family, .. }) => {
                    assert!(!chip_family.is_empty());
                }
                other => panic!("family 0x{id:04X} must refuse NotLiveConfirmedFamily, got {other:?}"),
            }
        }
    }

    #[test]
    fn placeholder_gap_and_named_only_families_refuse() {
        // BM1360: GAP placeholders; BM1373 (both keys): Reconstructed-only;
        // BM1396: empty table; BM1391: 0/0.0 NamedOnly row.
        for id in [0x1360u16, 0x1372, 0x1373, 0x1396, 0x1391] {
            match vf_family_envelope(id) {
                Err(
                    VfEnvelopeRefusal::PlaceholderOnlyData { .. }
                    | VfEnvelopeRefusal::NotLiveConfirmedFamily { .. },
                ) => {}
                other => panic!("family 0x{id:04X} must refuse, got {other:?}"),
            }
        }
    }

    #[test]
    fn scrypt_families_are_out_of_scope() {
        for id in [0x1485u16, 0x1489, 0x1491] {
            assert!(matches!(
                vf_family_envelope(id),
                Err(VfEnvelopeRefusal::NotSha256Scope { .. })
            ));
        }
    }

    #[test]
    fn unknown_chip_family_refuses() {
        assert!(matches!(
            vf_family_envelope(0x9999),
            Err(VfEnvelopeRefusal::UnknownChipFamily { chip_id: 0x9999 })
        ));
    }

    #[test]
    fn required_rail_follows_ladder_coupling() {
        let env = vf_family_envelope(0x1362).expect("BM1362");
        // Below the lowest row → lowest row's rail (11.88 V floor).
        assert_eq!(required_rail_mv_for_freq(&env, 100), 11_880);
        // Between rows: the next row above carries the required rail
        // (e.g. 321 MHz → the 345 MHz row's 12.60 V, never the cheaper
        // 320 MHz row's 12.45 V — conservative).
        assert_eq!(required_rail_mv_for_freq(&env, 321), 12_600);
        // Exact row frequency → that row's rail.
        assert_eq!(required_rail_mv_for_freq(&env, 545), 13_800);
        // Above the ladder → top rail (callers refuse out-of-envelope first).
        assert_eq!(required_rail_mv_for_freq(&env, 700), 14_400);
    }
}

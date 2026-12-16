//! Chain-level guard for field-corrupted chips (A2 boundary item, 2026-10-11).
//!
//! Two failure signatures are PROVABLY INVISIBLE to the daemon without the
//! per-chip attribution channel:
//!
//! 1. **A dead / field-corrupted chip on a live chain.** The freq-only tuner
//!    consumes a chain-aggregate synthetic slot: 125 healthy chips mask one
//!    dead chip — the aggregate nonce count never shows it. The per-chip
//!    attribution view ([`crate::chip_stats::ChainAttributionView`]) exposes
//!    the zero-event chip directly.
//! 2. **Corrupted nonce fields.** A chip whose nonce/address bits corrupt on
//!    the wire decodes past the live chip count and lands in the
//!    `out_of_range` bin — a counter that, before this guard, existed only in
//!    a debug-level log line. A sustained out-of-range fraction is either
//!    field corruption or a WRONG runtime address interval (mis-threaded
//!    non-126 population); both need operator eyes.
//!
//! This module OBSERVES and REPORTS only. It never issues frequency, voltage,
//! or masking commands — the V/f actuation posture (default OFF) is unchanged.
//! The autotuner logs emitted events; the flagged-chip roster is queryable for
//! the API/telemetry surfaces.

use crate::chip_stats::{ChainAttributionView, ChipStatsSnapshot};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Conservative defaults: 5 consecutive windows (~5 tuner measurement
/// windows) of evidence before flagging, and a 20% out-of-range decode
/// fraction sustained over 3 windows for a storm.
pub const DEFAULT_ZERO_NONCE_WINDOWS_TRIGGER: u32 = 5;
pub const DEFAULT_ZERO_NONCE_MIN_WINDOW_NONCES: u64 = 100;
pub const DEFAULT_OUT_OF_RANGE_RATE_MAX: f64 = 0.20;
pub const DEFAULT_OUT_OF_RANGE_WINDOWS_TRIGGER: u32 = 3;

/// Tunable thresholds for the guard.
#[derive(Debug, Clone, PartialEq)]
pub struct ChainFieldGuardConfig {
    /// Consecutive zero-event windows (per chip) required to flag a chip.
    pub zero_nonce_windows_trigger: u32,
    /// Minimum ATTRIBUTED chain volume in a window before zero-event chips
    /// count toward the flag (prevents idle windows from flagging the whole
    /// chain).
    pub zero_nonce_min_window_nonces: u64,
    /// Out-of-range decode fraction (of decodable frames) above which a
    /// window counts toward a storm.
    pub out_of_range_rate_max: f64,
    /// Consecutive above-threshold windows required to declare a storm.
    pub out_of_range_windows_trigger: u32,
}

impl Default for ChainFieldGuardConfig {
    fn default() -> Self {
        Self {
            zero_nonce_windows_trigger: DEFAULT_ZERO_NONCE_WINDOWS_TRIGGER,
            zero_nonce_min_window_nonces: DEFAULT_ZERO_NONCE_MIN_WINDOW_NONCES,
            out_of_range_rate_max: DEFAULT_OUT_OF_RANGE_RATE_MAX,
            out_of_range_windows_trigger: DEFAULT_OUT_OF_RANGE_WINDOWS_TRIGGER,
        }
    }
}

/// One guard observation outcome. Report-only — the caller logs/publishes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum ChainFieldGuardEvent {
    /// A chip produced zero attributed events for
    /// `consecutive_windows` consecutive windows while the chain had
    /// sufficient volume — dead / field-corrupted chip candidate.
    ZeroNonceChipFlagged {
        chain_id: u8,
        chip_index: u8,
        consecutive_windows: u32,
        chain_window_events: u64,
    },
    /// A previously flagged chip produced events again.
    ZeroNonceChipCleared { chain_id: u8, chip_index: u8 },
    /// The out-of-range decode fraction exceeded the threshold for
    /// `consecutive_windows` consecutive windows — field corruption or a
    /// wrong runtime address interval.
    OutOfRangeStorm {
        chain_id: u8,
        rate_permille: u32,
        consecutive_windows: u32,
        addr_interval: u8,
        chip_count: u8,
    },
    /// A previously active storm subsided.
    OutOfRangeStormCleared { chain_id: u8 },
}

/// Serializable per-chain guard status for telemetry/API surfaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChainFieldGuardStatus {
    pub chain_id: u8,
    pub chip_count: u8,
    pub addr_interval: u8,
    /// Chips currently flagged as zero-event candidates.
    pub flagged_chips: Vec<u8>,
    /// Whether an out-of-range decode storm is active.
    pub out_of_range_storm: bool,
    /// Last observed out-of-range decode fraction (permille, rounded).
    pub last_out_of_range_rate_permille: u32,
    /// Total flagged events emitted for this chain since guard start.
    pub total_flag_events: u64,
}

#[derive(Debug, Default)]
struct ChainGuardState {
    chip_count: u8,
    addr_interval: u8,
    /// Per dense chip index: consecutive zero-event windows.
    zero_nonce_windows: Vec<u32>,
    flagged: BTreeSet<u8>,
    /// Consecutive windows above the out-of-range threshold.
    storm_windows: u32,
    storm_active: bool,
    last_rate_permille: u32,
    total_flag_events: u64,
}

/// The chain-level field-corruption guard. Feed it every
/// [`ChipStatsSnapshot`] that carries an attribution view; consume the
/// returned events (log/publish). Pure function of its inputs — no I/O, no
/// actuation, host-testable.
#[derive(Debug, Default)]
pub struct ChainFieldGuard {
    config: ChainFieldGuardConfig,
    per_chain: HashMap<u8, ChainGuardState>,
}

impl ChainFieldGuard {
    pub fn new(config: ChainFieldGuardConfig) -> Self {
        Self {
            config,
            per_chain: HashMap::new(),
        }
    }

    pub fn config(&self) -> &ChainFieldGuardConfig {
        &self.config
    }

    /// Observe one snapshot. Returns the events fired by THIS window
    /// (report-only; no actuation anywhere).
    pub fn observe(&mut self, snapshot: &ChipStatsSnapshot) -> Vec<ChainFieldGuardEvent> {
        let Some(view) = snapshot.attribution.as_ref() else {
            return Vec::new();
        };
        let mut events = Vec::new();
        let state = self.ensure_state(snapshot.chain_id, view);
        state.last_rate_permille = (view.out_of_range_rate() * 1000.0).round() as u32;
        self.observe_zero_event_chips(snapshot.chain_id, view, &mut events);
        self.observe_out_of_range(snapshot.chain_id, view, &mut events);
        events
    }

    fn ensure_state(&mut self, chain_id: u8, view: &ChainAttributionView) -> &mut ChainGuardState {
        let state = self
            .per_chain
            .entry(chain_id)
            .or_insert_with(ChainGuardState::default);
        // Re-bind on chip-count/interval change (mid-run re-enumeration):
        // prior per-chip streaks are stale against a new geometry.
        if state.chip_count != view.chip_count || state.addr_interval != view.addr_interval {
            *state = ChainGuardState {
                chip_count: view.chip_count,
                addr_interval: view.addr_interval,
                zero_nonce_windows: vec![0; view.chip_count as usize],
                ..ChainGuardState::default()
            };
        }
        state
    }

    fn observe_zero_event_chips(
        &mut self,
        chain_id: u8,
        view: &ChainAttributionView,
        events: &mut Vec<ChainFieldGuardEvent>,
    ) {
        // Volume gate: a window with too little attributed volume proves
        // nothing about individual chips.
        let sufficient = view.total_attributed() >= self.config.zero_nonce_min_window_nonces;
        let zero_chips = view.zero_event_chip_indexes();
        let trigger = self.config.zero_nonce_windows_trigger;
        let state = self.per_chain.get_mut(&chain_id).expect("state ensured");

        let mut newly_flagged: Vec<u8> = Vec::new();
        let mut cleared: Vec<u8> = Vec::new();

        for i in 0..state.zero_nonce_windows.len() {
            let idx = i as u8;
            if sufficient && zero_chips.contains(&idx) {
                state.zero_nonce_windows[i] = state.zero_nonce_windows[i].saturating_add(1);
                if state.zero_nonce_windows[i] >= trigger && state.flagged.insert(idx) {
                    newly_flagged.push(idx);
                }
            } else {
                state.zero_nonce_windows[i] = 0;
                if state.flagged.remove(&idx) {
                    cleared.push(idx);
                }
            }
        }

        for idx in newly_flagged {
            state.total_flag_events = state.total_flag_events.saturating_add(1);
            events.push(ChainFieldGuardEvent::ZeroNonceChipFlagged {
                chain_id,
                chip_index: idx,
                consecutive_windows: trigger,
                chain_window_events: view.total_attributed(),
            });
        }
        for idx in cleared {
            events.push(ChainFieldGuardEvent::ZeroNonceChipCleared {
                chain_id,
                chip_index: idx,
            });
        }
    }

    fn observe_out_of_range(
        &mut self,
        chain_id: u8,
        view: &ChainAttributionView,
        events: &mut Vec<ChainFieldGuardEvent>,
    ) {
        let above = view.out_of_range_rate() > self.config.out_of_range_rate_max;
        let trigger = self.config.out_of_range_windows_trigger;
        let state = self.per_chain.get_mut(&chain_id).expect("state ensured");
        if above {
            state.storm_windows = state.storm_windows.saturating_add(1);
            if state.storm_windows >= trigger && !state.storm_active {
                state.storm_active = true;
                events.push(ChainFieldGuardEvent::OutOfRangeStorm {
                    chain_id,
                    rate_permille: state.last_rate_permille,
                    consecutive_windows: state.storm_windows,
                    addr_interval: state.addr_interval,
                    chip_count: state.chip_count,
                });
            }
        } else {
            state.storm_windows = 0;
            if state.storm_active {
                state.storm_active = false;
                events.push(ChainFieldGuardEvent::OutOfRangeStormCleared { chain_id });
            }
        }
    }

    /// Currently flagged zero-event chips for a chain (dense indexes).
    pub fn flagged_chips(&self, chain_id: u8) -> Vec<u8> {
        self.per_chain
            .get(&chain_id)
            .map(|s| s.flagged.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Whether an out-of-range decode storm is active on a chain.
    pub fn out_of_range_storm_active(&self, chain_id: u8) -> bool {
        self.per_chain
            .get(&chain_id)
            .map(|s| s.storm_active)
            .unwrap_or(false)
    }

    /// Serializable status for one chain (None if never observed).
    pub fn chain_status(&self, chain_id: u8) -> Option<ChainFieldGuardStatus> {
        self.per_chain.get(&chain_id).map(|s| ChainFieldGuardStatus {
            chain_id,
            chip_count: s.chip_count,
            addr_interval: s.addr_interval,
            flagged_chips: s.flagged.iter().copied().collect(),
            out_of_range_storm: s.storm_active,
            last_out_of_range_rate_permille: s.last_rate_permille,
            total_flag_events: s.total_flag_events,
        })
    }

    /// Statuses for every observed chain, sorted by chain id.
    pub fn all_statuses(&self) -> Vec<ChainFieldGuardStatus> {
        let mut out: Vec<ChainFieldGuardStatus> = self
            .per_chain
            .keys()
            .copied()
            .filter_map(|id| self.chain_status(id))
            .collect();
        out.sort_by_key(|s| s.chain_id);
        out
    }

    /// Aggregate flagged count across chains (dashboard headline number).
    pub fn total_flagged_chips(&self) -> usize {
        self.per_chain
            .values()
            .map(|s| s.flagged.len())
            .sum::<usize>()
    }

    /// Map of chain -> flagged chips for quick API composition.
    pub fn flagged_by_chain(&self) -> BTreeMap<u8, Vec<u8>> {
        self.per_chain
            .iter()
            .filter(|(_, s)| !s.flagged.is_empty())
            .map(|(&id, s)| (id, s.flagged.iter().copied().collect()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn snapshot_with_attribution(chain_id: u8, view: ChainAttributionView) -> ChipStatsSnapshot {
        ChipStatsSnapshot {
            chain_id,
            measurement_epoch: 1,
            chip_nonces: vec![view.chip_nonces.iter().sum()],
            chip_errors: vec![0],
            window_duration_s: 10.0,
            timestamp: Instant::now(),
            board_temp_c: None,
            chip_hw_errors: None,
            chip_timeouts: None,
            chip_duplicates: None,
            current_difficulty: 256,
            chip_temps_c: None,
            psu_power_w: None,
            attribution: Some(view),
        }
    }

    fn healthy_view(chain_id_chip_count: u8) -> ChainAttributionView {
        ChainAttributionView {
            addr_interval: 2,
            chip_count: chain_id_chip_count,
            chip_nonces: vec![500; chain_id_chip_count as usize],
            chip_hw_errors: vec![0; chain_id_chip_count as usize],
            out_of_range: 0,
            unattributed: 0,
        }
    }

    /// A field-corrupted (dead) chip is INVISIBLE in the chain aggregate
    /// (all other chips produce nonces) but the guard flags it after the
    /// pinned number of consecutive windows — this is the exact invisibility
    /// the A2 boundary item calls out.
    #[test]
    fn dead_chip_invisible_in_aggregate_is_flagged_from_attribution() {
        let mut guard = ChainFieldGuard::default();
        let mut view = healthy_view(8);
        // Chip 3 is dead: zero events while the chain stays busy.
        view.chip_nonces[3] = 0;

        let mut all_events = Vec::new();
        for _ in 0..DEFAULT_ZERO_NONCE_WINDOWS_TRIGGER {
            all_events.extend(guard.observe(&snapshot_with_attribution(0, view.clone())));
        }

        assert_eq!(
            all_events,
            vec![ChainFieldGuardEvent::ZeroNonceChipFlagged {
                chain_id: 0,
                chip_index: 3,
                consecutive_windows: DEFAULT_ZERO_NONCE_WINDOWS_TRIGGER,
                // chain volume at flag time (8-1)*500 = 3500
                chain_window_events: 3500,
            }],
            "exactly one flag event, on the dead chip only"
        );
        assert_eq!(guard.flagged_chips(0), vec![3]);
        assert_eq!(guard.total_flagged_chips(), 1);
    }

    #[test]
    fn flagged_chip_recovers_and_clears() {
        let mut guard = ChainFieldGuard::default();
        let mut dead = healthy_view(8);
        dead.chip_nonces[3] = 0;
        for _ in 0..DEFAULT_ZERO_NONCE_WINDOWS_TRIGGER {
            let _ = guard.observe(&snapshot_with_attribution(0, dead.clone()));
        }
        assert_eq!(guard.flagged_chips(0), vec![3]);

        // One healthy window clears the flag.
        let events = guard.observe(&snapshot_with_attribution(0, healthy_view(8)));
        assert_eq!(
            events,
            vec![ChainFieldGuardEvent::ZeroNonceChipCleared {
                chain_id: 0,
                chip_index: 3
            }]
        );
        assert!(guard.flagged_chips(0).is_empty());
    }

    /// Idle windows (chain volume below the floor) must NOT accumulate
    /// zero-event streaks — the whole chain is quiet, not corrupted.
    #[test]
    fn low_volume_windows_do_not_flag() {
        let mut guard = ChainFieldGuard::default();
        let mut idle = healthy_view(4);
        idle.chip_nonces = vec![1, 1, 1, 1]; // 4 events < 100 floor
        for _ in 0..(DEFAULT_ZERO_NONCE_WINDOWS_TRIGGER * 3) {
            let events = guard.observe(&snapshot_with_attribution(0, idle.clone()));
            assert!(events.is_empty());
        }
        assert!(guard.flagged_chips(0).is_empty());
    }

    /// Sustained out-of-range decodes (corrupted nonce fields / wrong
    /// runtime interval) fire a storm event and the status carries the rate.
    #[test]
    fn out_of_range_storm_fires_and_clears() {
        let mut guard = ChainFieldGuard::default();
        let mut corrupt = healthy_view(8);
        // 30% of decodable frames out of range: 1200 out-of-range against
        // 2800 attributed => 1200/(2800+1200) = 30%.
        corrupt.out_of_range = 1200;
        for n in corrupt.chip_nonces.iter_mut() {
            *n = 350; // 8 * 350 = 2800 attributed
        }

        let mut events = Vec::new();
        for _ in 0..DEFAULT_OUT_OF_RANGE_WINDOWS_TRIGGER {
            events.extend(guard.observe(&snapshot_with_attribution(2, corrupt.clone())));
        }
        assert_eq!(
            events,
            vec![ChainFieldGuardEvent::OutOfRangeStorm {
                chain_id: 2,
                rate_permille: 300,
                consecutive_windows: DEFAULT_OUT_OF_RANGE_WINDOWS_TRIGGER,
                addr_interval: 2,
                chip_count: 8,
            }]
        );
        assert!(guard.out_of_range_storm_active(2));

        let events = guard.observe(&snapshot_with_attribution(2, healthy_view(8)));
        assert_eq!(
            events,
            vec![ChainFieldGuardEvent::OutOfRangeStormCleared { chain_id: 2 }]
        );
        assert!(!guard.out_of_range_storm_active(2));
    }

    #[test]
    fn snapshots_without_attribution_are_ignored() {
        let mut guard = ChainFieldGuard::default();
        let snapshot = ChipStatsSnapshot {
            chain_id: 0,
            measurement_epoch: 1,
            chip_nonces: vec![100],
            chip_errors: vec![0],
            window_duration_s: 10.0,
            timestamp: Instant::now(),
            board_temp_c: None,
            chip_hw_errors: None,
            chip_timeouts: None,
            chip_duplicates: None,
            current_difficulty: 256,
            chip_temps_c: None,
            psu_power_w: None,
            attribution: None,
        };
        assert!(guard.observe(&snapshot).is_empty());
        assert!(guard.all_statuses().is_empty());
    }

    /// Mid-run re-enumeration (chip count / interval change) resets streaks
    /// instead of carrying stale geometry forward.
    #[test]
    fn re_enumeration_resets_state() {
        let mut guard = ChainFieldGuard::new(ChainFieldGuardConfig {
            zero_nonce_windows_trigger: 2,
            ..ChainFieldGuardConfig::default()
        });
        let mut small = healthy_view(4);
        small.chip_nonces[0] = 0;
        let _ = guard.observe(&snapshot_with_attribution(0, small.clone()));
        // Re-enumerate to 8 chips with a different interval: streak resets.
        let mut big = healthy_view(8);
        big.addr_interval = 4;
        let events = guard.observe(&snapshot_with_attribution(0, big.clone()));
        assert!(events.is_empty());
        let status = guard.chain_status(0).expect("status");
        assert_eq!(status.chip_count, 8);
        assert_eq!(status.addr_interval, 4);
        assert!(status.flagged_chips.is_empty());
    }

    #[test]
    fn status_serializes_for_telemetry() {
        let mut guard = ChainFieldGuard::default();
        let mut view = healthy_view(4);
        view.chip_nonces[1] = 0;
        for _ in 0..DEFAULT_ZERO_NONCE_WINDOWS_TRIGGER {
            let _ = guard.observe(&snapshot_with_attribution(5, view.clone()));
        }
        let json = serde_json::to_string(&guard.chain_status(5).unwrap()).expect("serde");
        assert!(json.contains("\"flagged_chips\":[1]"), "json: {json}");
        assert!(json.contains("\"chain_id\":5"), "json: {json}");
    }
}

//! Durable operating-point history scoped to measured efficiency evidence.
//!
//! A matching record is a hint for fresh runtime verification. Storage has
//! no actuation capability, and the live owner must recheck hardware identity,
//! the applied settings and the current limits before using a saved point.

use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::PathBuf;
use std::sync::Mutex;

use dcentrald_asic::drivers::MinerProfile;
use dcentrald_common::atomic_file::{atomic_write, AtomicWriteOptions};
use serde::{Deserialize, Serialize};

use crate::state_persistence::AutotunerHardwareFingerprint;
use crate::{AutoTunerError, Result};

pub const VERIFIED_PROFILE_LADDER_FILE: &str = "verified-profile-ladder.json";
const VERSION: u32 = 1;
const MAX_RECORDS: usize = 32;
const MAX_FILE_BYTES: usize = 1024 * 1024;
const MAX_CHAINS: usize = 8;
const MAX_IDENTITY_BYTES: usize = 256;
const PPM: u32 = 1_000_000;

// The daemon is the sole cross-process owner. Keep the entire file update
// under one process-local transaction, including if its async caller exits.
static LADDER_WRITE_LOCK: Mutex<()> = Mutex::new(());

/// The SHA-256 fields identify the canonical context captured by the owner.
/// Each identity must come from a verified source before constructing a record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedProfileScope {
    pub hardware: AutotunerHardwareFingerprint,
    pub controller_sha256: [u8; 32],
    pub firmware_sha256: [u8; 32],
    /// Effective safety and measurement policy shared by the operating
    /// points. The requested target belongs in the selection limits.
    pub policy_sha256: [u8; 32],
    pub psu_sha256: [u8; 32],
    pub cooling_sha256: [u8; 32],
    pub meter_calibration_sha256: [u8; 32],
    pub accepted_work_contract_sha256: [u8; 32],
}

impl VerifiedProfileScope {
    fn is_complete(&self) -> bool {
        let chains = &self.hardware.chains;
        let digests = [
            self.controller_sha256,
            self.firmware_sha256,
            self.policy_sha256,
            self.psu_sha256,
            self.cooling_sha256,
            self.meter_calibration_sha256,
            self.accepted_work_contract_sha256,
        ];
        self.hardware
            .platform
            .as_deref()
            .is_some_and(valid_identity)
            && (1..=MAX_CHAINS).contains(&chains.len())
            && chains
                .windows(2)
                .all(|pair| pair[0].chain_id < pair[1].chain_id)
            && chains.iter().all(|chain| {
                chain.chip_count > 0
                    && chain
                        .eeprom_fingerprint
                        .as_deref()
                        .is_some_and(valid_identity)
                    && chain.eeprom_serial.as_deref().is_none_or(valid_identity)
            })
            && digests.iter().all(|digest| *digest != [0; 32])
    }
}

fn valid_identity(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= MAX_IDENTITY_BYTES
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedOperatingPoint {
    /// Exact observed applied plan in sorted slot order.
    pub chains: Vec<VerifiedChainPoint>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedChainPoint {
    pub chain_id: u8,
    /// Applied rail as read back through the qualified route.
    pub rail_mv: u16,
    /// Frequencies indexed by the chain's zero-based chip index.
    pub chip_frequencies_mhz: Vec<u16>,
}

impl VerifiedOperatingPoint {
    fn matches_hardware(&self, hardware: &AutotunerHardwareFingerprint) -> bool {
        self.chains.len() == hardware.chains.len()
            && self
                .chains
                .iter()
                .zip(&hardware.chains)
                .all(|(point, chain)| {
                    let pll = MinerProfile::pll_frequencies_for_chip(chain.chip_id);
                    point.chain_id == chain.chain_id
                        && point.rail_mv > 0
                        && point.chip_frequencies_mhz.len() == usize::from(chain.chip_count)
                        && point
                            .chip_frequencies_mhz
                            .iter()
                            .all(|mhz| *mhz > 0 && pll.contains(mhz))
                })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeasuredProfileSource {
    PhysicalWallMeterAndPoolReceipts,
    SyntheticReplay,
}

/// Owner-attested evidence from a single settled, uninterrupted operating
/// point. Receipt verification and measurement attribution precede storage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedProfileEvidence {
    pub source: MeasuredProfileSource,
    pub receipt_sha256: [u8; 32],
    pub verified_at_unix_s: u64,
    pub application_generation: u64,
    pub work_window_generation: u64,
    pub interval_s: u32,
    pub wall_energy_joules: u64,
    pub accepted_pool_terahashes: f64,
    pub accepted_shares: u64,
    /// Conservative fractional bounds in parts per million.
    pub wall_uncertainty_ppm: u32,
    pub work_uncertainty_ppm: u32,
    pub peak_wall_watts: u32,
    pub peak_temperature_c: f64,
    pub hardware_error_ppm: u32,
}

impl VerifiedProfileEvidence {
    pub fn accepted_ths_lower_bound(&self) -> f64 {
        self.accepted_pool_terahashes * (1.0 - fraction(self.work_uncertainty_ppm))
            / f64::from(self.interval_s)
    }

    pub fn joules_per_th_upper_bound(&self) -> f64 {
        self.wall_energy_joules as f64 * (1.0 + fraction(self.wall_uncertainty_ppm))
            / (self.accepted_pool_terahashes * (1.0 - fraction(self.work_uncertainty_ppm)))
    }

    fn peak_wall_watts_upper_bound(&self) -> f64 {
        f64::from(self.peak_wall_watts) * (1.0 + fraction(self.wall_uncertainty_ppm))
    }

    fn valid(&self) -> bool {
        self.source == MeasuredProfileSource::PhysicalWallMeterAndPoolReceipts
            && self.receipt_sha256 != [0; 32]
            && self.verified_at_unix_s >= u64::from(self.interval_s)
            && self.application_generation > 0
            && self.work_window_generation > 0
            && self.interval_s > 0
            && self.wall_energy_joules > 0
            && self.wall_energy_joules
                <= u64::from(self.peak_wall_watts) * u64::from(self.interval_s)
            && self.accepted_shares > 0
            && self.wall_uncertainty_ppm < PPM
            && self.work_uncertainty_ppm < PPM
            && self.hardware_error_ppm <= PPM
            && positive_finite(self.accepted_ths_lower_bound())
            && positive_finite(self.joules_per_th_upper_bound())
            && self.peak_temperature_c.is_finite()
    }
}

fn positive_finite(value: f64) -> bool {
    value.is_finite() && value > 0.0
}

fn fraction(ppm: u32) -> f64 {
    f64::from(ppm) / f64::from(PPM)
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedProfileRecord {
    pub scope: VerifiedProfileScope,
    pub point: VerifiedOperatingPoint,
    pub evidence: VerifiedProfileEvidence,
}

impl VerifiedProfileRecord {
    fn validate(&self) -> Result<()> {
        if !self.scope.is_complete() {
            return Err(invalid("profile scope is incomplete"));
        }
        if !self.point.matches_hardware(&self.scope.hardware) {
            return Err(invalid(
                "applied point does not cover the exact chains and PLLs",
            ));
        }
        if !self.evidence.valid() {
            return Err(invalid(
                "physical power and accepted-work evidence is invalid",
            ));
        }
        Ok(())
    }

    fn same_point(&self, other: &Self) -> bool {
        self.scope == other.scope && self.point == other.point
    }
}

/// Current owner policy for considering a stored hint. Temperature and error
/// limits require the margins appropriate to the active hardware route.
#[derive(Debug, Clone, Copy)]
pub struct VerifiedProfileLimits {
    pub minimum_accepted_ths: f64,
    pub minimum_interval_s: u32,
    pub minimum_accepted_shares: u64,
    pub maximum_wall_watts: f64,
    pub maximum_temperature_c: f64,
    pub maximum_hardware_error_ppm: u32,
    pub maximum_age_s: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedProfileLadder {
    version: u32,
    records: Vec<VerifiedProfileRecord>,
}

impl VerifiedProfileLadder {
    /// Synchronously load an on-disk verified profile ladder if present.
    /// Returns `Ok(None)` when the file does not exist yet; invalid or corrupt
    /// files return `Err` (never silently ignored).
    pub fn load(path: &std::path::Path) -> Result<Option<Self>> {
        if !path.exists() {
            return Ok(None);
        }
        Ok(Some(load_ladder(path)?))
    }

    /// Project verified ladder records matching `scope` into compact
    /// [`crate::VerifiedTargetAnchorRef`] descriptors persisted alongside State v2
    /// for multi-target (Night / Home / Normal / Curtailment) warm-start visibility.
    pub fn target_anchor_refs_for_scope(
        &self,
        scope: &VerifiedProfileScope,
    ) -> Vec<crate::VerifiedTargetAnchorRef> {
        let mut refs: Vec<crate::VerifiedTargetAnchorRef> = self
            .records
            .iter()
            .filter(|record| record.scope == *scope && record.validate().is_ok())
            .map(|record| {
                let mut hex = String::with_capacity(64);
                for byte in record.evidence.receipt_sha256 {
                    use std::fmt::Write as _;
                    let _ = write!(&mut hex, "{byte:02x}");
                }
                crate::VerifiedTargetAnchorRef {
                    target_watts: record.evidence.peak_wall_watts,
                    receipt_sha256_hex: hex,
                    verified_at_unix_s: record.evidence.verified_at_unix_s,
                }
            })
            .collect();
        refs.sort_by_key(|r| (r.target_watts, r.verified_at_unix_s));
        refs
    }

    /// Rank exact-scope hints by upper-bound J/TH subject to current worst-case
    /// power and accepted-work limits. A returned record has no apply authority.
    pub fn select_for_recheck(
        &self,
        scope: &VerifiedProfileScope,
        limits: VerifiedProfileLimits,
        now_unix_s: u64,
    ) -> Option<&VerifiedProfileRecord> {
        if self.version != VERSION
            || !positive_finite(limits.minimum_accepted_ths)
            || !positive_finite(limits.maximum_wall_watts)
            || limits.minimum_interval_s == 0
            || limits.minimum_accepted_shares == 0
            || !limits.maximum_temperature_c.is_finite()
            || limits.maximum_hardware_error_ppm > PPM
            || limits.maximum_age_s == 0
        {
            return None;
        }

        self.records
            .iter()
            .filter(|record| {
                let evidence = &record.evidence;
                record.scope == *scope
                    && record.validate().is_ok()
                    && now_unix_s
                        .checked_sub(evidence.verified_at_unix_s)
                        .is_some_and(|age| age <= limits.maximum_age_s)
                    && evidence.interval_s >= limits.minimum_interval_s
                    && evidence.accepted_shares >= limits.minimum_accepted_shares
                    && evidence.accepted_ths_lower_bound() >= limits.minimum_accepted_ths
                    && evidence.peak_wall_watts_upper_bound() <= limits.maximum_wall_watts
                    && evidence.peak_temperature_c <= limits.maximum_temperature_c
                    && evidence.hardware_error_ppm <= limits.maximum_hardware_error_ppm
            })
            .min_by(|a, b| {
                a.evidence
                    .joules_per_th_upper_bound()
                    .total_cmp(&b.evidence.joules_per_th_upper_bound())
                    .then_with(|| {
                        b.evidence
                            .verified_at_unix_s
                            .cmp(&a.evidence.verified_at_unix_s)
                    })
                    .then_with(|| a.evidence.receipt_sha256.cmp(&b.evidence.receipt_sha256))
            })
    }

    fn validate(&self) -> Result<()> {
        if self.version != VERSION || self.records.len() > MAX_RECORDS {
            return Err(invalid("unsupported ladder version or record count"));
        }
        for (index, record) in self.records.iter().enumerate() {
            record.validate()?;
            if self.records[..index].iter().any(|previous| {
                previous.same_point(record)
                    || previous.evidence.receipt_sha256 == record.evidence.receipt_sha256
            }) {
                return Err(invalid("duplicate profile point or receipt"));
            }
        }
        Ok(())
    }

    fn record(&mut self, record: VerifiedProfileRecord) -> Result<bool> {
        record.validate()?;
        if let Some(previous) = self
            .records
            .iter()
            .find(|previous| previous.evidence.receipt_sha256 == record.evidence.receipt_sha256)
        {
            return if previous == &record {
                Ok(false)
            } else {
                Err(invalid(
                    "receipt is already associated with different evidence",
                ))
            };
        }
        if let Some(previous) = self
            .records
            .iter_mut()
            .find(|previous| previous.same_point(&record))
        {
            if previous.evidence.verified_at_unix_s >= record.evidence.verified_at_unix_s {
                return Ok(false);
            }
            *previous = record;
        } else {
            if self.records.len() == MAX_RECORDS {
                let Some((index, oldest)) = self
                    .records
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, entry)| entry.evidence.verified_at_unix_s)
                else {
                    return Err(invalid("full ladder has no replaceable record"));
                };
                if oldest.evidence.verified_at_unix_s >= record.evidence.verified_at_unix_s {
                    return Ok(false);
                }
                self.records.remove(index);
            }
            self.records.push(record);
        }
        Ok(true)
    }
}

pub struct VerifiedProfileLadderStore {
    path: PathBuf,
}

impl VerifiedProfileLadderStore {
    /// Use the existing persistent autotuner profile directory.
    pub fn new(profile_dir: impl Into<PathBuf>) -> Self {
        Self {
            path: profile_dir.into().join(VERIFIED_PROFILE_LADDER_FILE),
        }
    }

    /// Missing state opens an empty ladder. Invalid state requires review
    /// before it can be updated, preserving the original bytes for diagnosis.
    pub async fn load(&self) -> Result<VerifiedProfileLadder> {
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || load_ladder(&path))
            .await
            .map_err(|error| invalid(&error.to_string()))?
    }

    /// Publish one owner-verified record. Returns false when the receipt is
    /// already stored or the ladder would retain fresher evidence.
    pub async fn record_verified(&self, record: VerifiedProfileRecord) -> Result<bool> {
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || {
            let _guard = LADDER_WRITE_LOCK
                .lock()
                .map_err(|_| invalid("ladder writer lock poisoned"))?;
            let mut ladder = load_ladder(&path)?;
            if !ladder.record(record)? {
                return Ok(false);
            }
            let bytes = serde_json::to_vec(&ladder)?;
            atomic_write(
                &path,
                &bytes,
                AtomicWriteOptions::state_file(MAX_FILE_BYTES),
            )
            .map_err(|error| invalid(&error.to_string()))?;
            Ok(true)
        })
        .await
        .map_err(|error| invalid(&error.to_string()))?
    }
}

fn load_ladder(path: &std::path::Path) -> Result<VerifiedProfileLadder> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Ok(VerifiedProfileLadder {
                version: VERSION,
                records: Vec::new(),
            });
        }
        Err(error) => return Err(error.into()),
    };
    if !metadata.is_file() || metadata.len() > MAX_FILE_BYTES as u64 {
        return Err(invalid(
            "ladder must be a regular file within the size limit",
        ));
    }
    let mut bytes = Vec::new();
    File::open(path)?
        .take((MAX_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_FILE_BYTES {
        return Err(invalid("ladder exceeds the size limit"));
    }
    let ladder: VerifiedProfileLadder = serde_json::from_slice(&bytes)?;
    ladder.validate()?;
    Ok(ladder)
}

fn invalid(reason: &str) -> AutoTunerError {
    AutoTunerError::Config(format!("verified profile ladder: {reason}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_persistence::ChainHardwareFingerprint;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn fixture(mhz: u16, shares: u64, peak_watts: u32, receipt: u8) -> VerifiedProfileRecord {
        VerifiedProfileRecord {
            scope: VerifiedProfileScope {
                hardware: AutotunerHardwareFingerprint {
                    platform: Some("fixture-s9".into()),
                    chains: vec![ChainHardwareFingerprint {
                        chain_id: 6,
                        chip_id: 0x1387,
                        chip_count: 2,
                        eeprom_serial: Some("test-board".into()),
                        eeprom_fingerprint: Some("test-eeprom".into()),
                        dspic_fw_byte: None,
                    }],
                },
                controller_sha256: [1; 32],
                firmware_sha256: [2; 32],
                policy_sha256: [3; 32],
                psu_sha256: [4; 32],
                cooling_sha256: [5; 32],
                meter_calibration_sha256: [6; 32],
                accepted_work_contract_sha256: [7; 32],
            },
            point: VerifiedOperatingPoint {
                chains: vec![VerifiedChainPoint {
                    chain_id: 6,
                    rail_mv: 9_100,
                    chip_frequencies_mhz: vec![mhz; 2],
                }],
            },
            evidence: VerifiedProfileEvidence {
                source: MeasuredProfileSource::PhysicalWallMeterAndPoolReceipts,
                receipt_sha256: [receipt; 32],
                verified_at_unix_s: 10_000,
                application_generation: 4,
                work_window_generation: 5,
                interval_s: 600,
                wall_energy_joules: u64::from(peak_watts) * 590,
                accepted_pool_terahashes: shares as f64 * 70.0,
                accepted_shares: shares,
                wall_uncertainty_ppm: 10_000,
                work_uncertainty_ppm: 25_000,
                peak_wall_watts: peak_watts,
                peak_temperature_c: 65.0,
                hardware_error_ppm: 100,
            },
        }
    }

    fn limits() -> VerifiedProfileLimits {
        VerifiedProfileLimits {
            minimum_accepted_ths: 8.0,
            minimum_interval_s: 300,
            minimum_accepted_shares: 50,
            maximum_wall_watts: 1_400.0,
            maximum_temperature_c: 70.0,
            maximum_hardware_error_ppm: 500,
            maximum_age_s: 600,
        }
    }

    fn empty() -> VerifiedProfileLadder {
        VerifiedProfileLadder {
            version: VERSION,
            records: Vec::new(),
        }
    }

    #[test]
    fn recheck_selection_respects_power_and_accepted_work_limits() {
        let quiet = fixture(500, 100, 700, 8);
        let normal = fixture(600, 125, 1_100, 9);
        let mut ladder = empty();
        assert!(ladder.record(quiet.clone()).unwrap());
        assert!(ladder.record(normal.clone()).unwrap());

        let selected = ladder
            .select_for_recheck(&quiet.scope, limits(), 10_060)
            .unwrap();
        assert_eq!(selected.point, quiet.point);

        let more_work = VerifiedProfileLimits {
            minimum_accepted_ths: 13.0,
            ..limits()
        };
        let selected = ladder
            .select_for_recheck(&quiet.scope, more_work, 10_060)
            .unwrap();
        assert_eq!(selected.point, normal.point);

        let too_low = VerifiedProfileLimits {
            maximum_wall_watts: 700.0,
            ..limits()
        };
        assert!(ladder
            .select_for_recheck(&quiet.scope, too_low, 10_060)
            .is_none());
    }

    #[test]
    fn malformed_or_synthetic_records_cannot_enter_ladder() {
        let measured = fixture(500, 100, 700, 8);
        let mut ladder = empty();

        let mut record = measured.clone();
        record.evidence.source = MeasuredProfileSource::SyntheticReplay;
        assert!(ladder.record(record).is_err());
        let mut record = measured.clone();
        record.evidence.accepted_pool_terahashes = f64::INFINITY;
        assert!(ladder.record(record).is_err());
        let mut record = measured.clone();
        record.evidence.work_window_generation = 0;
        assert!(ladder.record(record).is_err());
        let mut record = measured.clone();
        record.point.chains[0].chip_frequencies_mhz.pop();
        assert!(ladder.record(record).is_err());
        let mut record = measured;
        record.scope.hardware.chains[0].eeprom_fingerprint = None;
        assert!(ladder.record(record).is_err());
        assert!(ladder.records.is_empty());
    }

    #[test]
    fn recheck_requires_exact_scope_freshness_and_sufficient_work() {
        let record = fixture(500, 100, 700, 8);
        let mut ladder = empty();
        ladder.record(record.clone()).unwrap();

        let mut different = record.scope.clone();
        different.meter_calibration_sha256 = [19; 32];
        assert!(ladder
            .select_for_recheck(&different, limits(), 10_060)
            .is_none());
        different = record.scope.clone();
        different.hardware.chains[0].eeprom_fingerprint = Some("replacement".into());
        assert!(ladder
            .select_for_recheck(&different, limits(), 10_060)
            .is_none());
        assert!(ladder
            .select_for_recheck(&record.scope, limits(), 9_999)
            .is_none());
        assert!(ladder
            .select_for_recheck(&record.scope, limits(), 10_601)
            .is_none());

        let more_shares = VerifiedProfileLimits {
            minimum_accepted_shares: 101,
            ..limits()
        };
        assert!(ladder
            .select_for_recheck(&record.scope, more_shares, 10_060)
            .is_none());
        let cooler = VerifiedProfileLimits {
            maximum_temperature_c: 64.0,
            ..limits()
        };
        assert!(ladder
            .select_for_recheck(&record.scope, cooler, 10_060)
            .is_none());
    }

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            static ID: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "dcent-verified-ladder-test-{}-{}",
                std::process::id(),
                ID.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn concurrent_recorders_keep_both_points_after_reopening() {
        let dir = Scratch::new();
        let store = VerifiedProfileLadderStore::new(&dir.0);
        let quiet = fixture(500, 100, 700, 8);
        let normal = fixture(600, 125, 1_100, 9);
        let (left, right) = tokio::join!(
            store.record_verified(quiet.clone()),
            store.record_verified(normal.clone())
        );
        assert!(left.unwrap());
        assert!(right.unwrap());
        assert!(!store.record_verified(quiet.clone()).await.unwrap());

        let loaded = VerifiedProfileLadderStore::new(&dir.0)
            .load()
            .await
            .unwrap();
        assert_eq!(loaded.records.len(), 2);
        assert_eq!(
            loaded.select_for_recheck(&quiet.scope, limits(), 10_060),
            Some(&quiet)
        );
        let mut relabel = normal;
        relabel.evidence.receipt_sha256 = quiet.evidence.receipt_sha256;
        assert!(store.record_verified(relabel).await.is_err());
    }

    #[tokio::test]
    async fn invalid_persisted_versions_are_preserved() {
        let dir = Scratch::new();
        let path = dir.0.join(VERIFIED_PROFILE_LADDER_FILE);
        let unknown = b"{\"version\":2,\"records\":[]}";
        fs::write(&path, unknown).unwrap();
        let store = VerifiedProfileLadderStore::new(&dir.0);
        assert!(store.load().await.is_err());
        assert!(store
            .record_verified(fixture(500, 100, 700, 8))
            .await
            .is_err());
        assert_eq!(fs::read(path).unwrap(), unknown);
    }

    #[tokio::test]
    async fn multi_target_runtime_recall_switches_between_night_home_and_normal_anchors() {
        let dir = Scratch::new();
        let store = VerifiedProfileLadderStore::new(&dir.0);
        let curtail = fixture(425, 80, 500, 11);
        let night = fixture(500, 100, 700, 12);
        let home = fixture(550, 115, 1_000, 13);
        let normal = fixture(625, 130, 1_400, 14);
        for rec in [&curtail, &night, &home, &normal] {
            assert!(store.record_verified(rec.clone()).await.unwrap());
        }

        let ladder = VerifiedProfileLadder::load(&dir.0.join(VERIFIED_PROFILE_LADDER_FILE))
            .unwrap()
            .expect("ladder exists");
        let refs = ladder.target_anchor_refs_for_scope(&night.scope);
        assert_eq!(refs.len(), 4);
        assert_eq!(
            refs.iter().map(|r| r.target_watts).collect::<Vec<_>>(),
            vec![500, 700, 1_000, 1_400]
        );

        // Curtailment cap (550 W) recalls only the 500 W anchor.
        let mut lim = limits();
        lim.maximum_wall_watts = 550.0;
        assert_eq!(
            ladder.select_for_recheck(&night.scope, lim, 10_060),
            Some(&curtail)
        );
        // Night cap (750 W) recalls the 700 W anchor (or better efficiency <= 750 W).
        lim.maximum_wall_watts = 750.0;
        let night_pick = ladder.select_for_recheck(&night.scope, lim, 10_060).unwrap();
        assert!(night_pick.evidence.peak_wall_watts <= 750);

        // Mismatched PSU digest refuses recall.
        let mut wrong_psu_scope = night.scope.clone();
        wrong_psu_scope.psu_sha256 = [0xEE; 32];
        assert!(ladder.select_for_recheck(&wrong_psu_scope, lim, 10_060).is_none());
    }
}

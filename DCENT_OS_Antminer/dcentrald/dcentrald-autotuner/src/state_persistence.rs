//! Last-known-good autotuner state persistence.
//!
//! Profiles remain the authoritative per-chain tuning artifacts. This module
//! adds a small hardware-fingerprinted resume state so a reboot can prove that
//! the saved operating point belongs to the currently attached hashboards before
//! treating it as last-known-good.

use std::collections::HashMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::profile::TuningProfile;
use crate::ChainHardwareIdentity;

pub const AUTOTUNER_STATE_VERSION_V1: u32 = 1;
pub const AUTOTUNER_STATE_VERSION: u32 = 2;
const MAX_AUTOTUNER_STATE_BYTES: usize = 8 * 1024 * 1024;

/// Returns true iff `hex` is a 64-character ASCII hexadecimal SHA-256 digest
/// and not all zeroes.
pub fn is_valid_sha256_hex(hex: &str) -> bool {
    let trimmed = hex.trim();
    trimmed.len() == 64
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        && !trimmed.bytes().all(|b| b == b'0')
}

/// Cryptographic firmware/executable identity binding for Autotuner State v2 (WP-38).
///
/// Version strings alone are never sufficient proof of the running binary.
/// `daemon_elf_sha256` binds the state to the streamed SHA-256 of the running
/// `dcentrald` executable, paired with `active_image_sha256` when provided by
/// the OS image identity surface (WP-30).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutotunerFirmwareIdentity {
    /// Explicit identity scope (e.g. `"daemon_elf_sha256"` or `"daemon_elf_plus_image_sha256"`).
    pub scope: String,
    /// Streamed lowercase 64-hex SHA-256 digest of the running daemon executable.
    pub daemon_elf_sha256: String,
    /// Optional active OS image SHA-256 digest when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_image_sha256: Option<String>,
    /// Informational package version string (never sufficient proof alone).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_version: Option<String>,
}

impl AutotunerFirmwareIdentity {
    /// Build a daemon-ELF-scoped firmware identity.
    pub fn daemon_elf(
        daemon_elf_sha256: impl Into<String>,
        package_version: Option<String>,
    ) -> Self {
        Self {
            scope: "daemon_elf_sha256".to_string(),
            daemon_elf_sha256: daemon_elf_sha256.into().trim().to_ascii_lowercase(),
            active_image_sha256: None,
            package_version,
        }
    }

    /// Build a paired daemon-ELF + active-OS-image firmware identity.
    pub fn daemon_elf_with_image(
        daemon_elf_sha256: impl Into<String>,
        active_image_sha256: impl Into<String>,
        package_version: Option<String>,
    ) -> Self {
        Self {
            scope: "daemon_elf_plus_image_sha256".to_string(),
            daemon_elf_sha256: daemon_elf_sha256.into().trim().to_ascii_lowercase(),
            active_image_sha256: Some(active_image_sha256.into().trim().to_ascii_lowercase()),
            package_version,
        }
    }

    /// True iff required cryptographic identity fields are present and well-formed.
    pub fn is_valid(&self) -> bool {
        !self.scope.trim().is_empty()
            && is_valid_sha256_hex(&self.daemon_elf_sha256)
            && self
                .active_image_sha256
                .as_deref()
                .is_none_or(is_valid_sha256_hex)
    }

    /// Exact cryptographic equality against the running firmware identity.
    /// Package version differences alone do not alter cryptographic identity
    /// when digests match, while any scope or digest difference rejects warm resume.
    pub fn matches_running(&self, running: &Self) -> bool {
        self.is_valid()
            && running.is_valid()
            && self.scope == running.scope
            && self.daemon_elf_sha256.eq_ignore_ascii_case(&running.daemon_elf_sha256)
            && match (&self.active_image_sha256, &running.active_image_sha256) {
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                (None, None) => true,
                _ => false,
            }
    }
}

/// Optional reference to a verified multi-target ladder entry recorded alongside
/// State v2 for instant Night/Home/Normal/Curtailment target warm-recall.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedTargetAnchorRef {
    pub target_watts: u32,
    pub receipt_sha256_hex: String,
    pub verified_at_unix_s: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutotunerHardwareFingerprint {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    pub chains: Vec<ChainHardwareFingerprint>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainHardwareFingerprint {
    pub chain_id: u8,
    pub chip_id: u16,
    pub chip_count: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eeprom_serial: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eeprom_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dspic_fw_byte: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LastKnownGoodChipState {
    pub chip_index: u8,
    pub operating_mhz: u16,
    pub max_stable_mhz: u16,
    pub voltage_mv: u16,
    pub grade: crate::profile::ChipGrade,
    pub error_rate: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcr_curve: Option<crate::mcr_fit::QuadraticFunc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcr_rms_error_mhz: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LastKnownGoodChainState {
    pub chain_id: u8,
    pub chip_count: u8,
    pub voltage_mv: u16,
    pub avg_freq_mhz: f64,
    pub estimated_power_w: f64,
    pub estimated_efficiency_jth: f64,
    pub chips: Vec<LastKnownGoodChipState>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AutotunerResumeState {
    pub version: u32,
    pub saved_at_unix_s: u64,
    pub fingerprint: AutotunerHardwareFingerprint,
    pub chains: Vec<LastKnownGoodChainState>,
}

/// Autotuner State v2 persisted resume record (WP-38).
///
/// Binds last-known-good per-chain operating points to BOTH the running
/// firmware's cryptographic identity ([`AutotunerFirmwareIdentity`]) AND the
/// exact attached chain topology ([`AutotunerHardwareFingerprint`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AutotunerResumeStateV2 {
    pub version: u32,
    pub saved_at_unix_s: u64,
    pub firmware_identity: AutotunerFirmwareIdentity,
    pub fingerprint: AutotunerHardwareFingerprint,
    pub chains: Vec<LastKnownGoodChainState>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verified_targets: Vec<VerifiedTargetAnchorRef>,
}

/// Structured reason why an on-disk resume state file is ineligible for warm start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResumeStateRejectionReason {
    MissingFile,
    LegacyV1Ineligible,
    UnknownVersion(u32),
    MissingFirmwareIdentity,
    FirmwareMismatch,
    HardwareMismatch,
    Corrupt(String),
}

/// Result of version-first inspection and eligibility gating of `state.toml`.
#[derive(Debug, Clone, PartialEq)]
pub enum ResumeStateEvaluation {
    MatchedV2(AutotunerResumeStateV2),
    Ineligible {
        reason: ResumeStateRejectionReason,
        historical_version: Option<u32>,
        message: String,
    },
}

#[derive(Debug, Deserialize)]
struct StateVersionHeader {
    version: u32,
}

impl AutotunerHardwareFingerprint {
    pub fn from_profiles(profiles: &HashMap<u8, TuningProfile>, platform: Option<String>) -> Self {
        Self::from_profiles_with_identities(profiles, platform, &HashMap::new())
    }

    pub fn from_profiles_with_identities(
        profiles: &HashMap<u8, TuningProfile>,
        platform: Option<String>,
        identities: &HashMap<u8, ChainHardwareIdentity>,
    ) -> Self {
        let mut chain_ids: Vec<u8> = profiles.keys().copied().collect();
        chain_ids.sort_unstable();

        let chains = chain_ids
            .into_iter()
            .filter_map(|chain_id| {
                let profile = profiles.get(&chain_id)?;
                let identity = identities.get(&chain_id);
                Some(ChainHardwareFingerprint {
                    chain_id,
                    chip_id: crate::chip_id_from_type(&profile.chip_type).unwrap_or_default(),
                    chip_count: profile.chip_count,
                    eeprom_serial: identity.and_then(|identity| identity.eeprom_serial.clone()),
                    eeprom_fingerprint: identity
                        .and_then(|identity| identity.eeprom_fingerprint.clone()),
                    dspic_fw_byte: identity.and_then(|identity| identity.dspic_fw_byte),
                })
            })
            .collect();

        Self { platform, chains }
    }

    pub fn with_chain_identity(
        mut self,
        chain_id: u8,
        eeprom_serial: Option<String>,
        dspic_fw_byte: Option<u8>,
    ) -> Self {
        if let Some(chain) = self
            .chains
            .iter_mut()
            .find(|chain| chain.chain_id == chain_id)
        {
            chain.eeprom_serial = eeprom_serial;
            chain.dspic_fw_byte = dspic_fw_byte;
        }
        self
    }

    pub fn with_chain_eeprom_fingerprint(
        mut self,
        chain_id: u8,
        eeprom_fingerprint: Option<String>,
    ) -> Self {
        if let Some(chain) = self
            .chains
            .iter_mut()
            .find(|chain| chain.chain_id == chain_id)
        {
            chain.eeprom_fingerprint = eeprom_fingerprint;
        }
        self
    }
}

impl AutotunerResumeState {
    pub fn from_profiles(
        profiles: &HashMap<u8, TuningProfile>,
        fingerprint: AutotunerHardwareFingerprint,
    ) -> Self {
        let mut chain_ids: Vec<u8> = profiles.keys().copied().collect();
        chain_ids.sort_unstable();

        let chains = chain_ids
            .into_iter()
            .filter_map(|chain_id| {
                let profile = profiles.get(&chain_id)?;
                let voltage_mv = profile.optimal_voltage_mv.unwrap_or(profile.voltage_mv);
                let chips = profile
                    .chips
                    .iter()
                    .map(|chip| {
                        let mcr_fit = chip.fit_mcr_curve();
                        LastKnownGoodChipState {
                            chip_index: chip.chip_index,
                            operating_mhz: chip.operating_mhz,
                            max_stable_mhz: chip.max_stable_mhz,
                            voltage_mv,
                            grade: chip.grade,
                            error_rate: chip.error_rate,
                            mcr_curve: mcr_fit.as_ref().map(|fit| fit.curve),
                            mcr_rms_error_mhz: mcr_fit.as_ref().map(|fit| fit.rms_error_mhz),
                        }
                    })
                    .collect();

                Some(LastKnownGoodChainState {
                    chain_id,
                    chip_count: profile.chip_count,
                    voltage_mv,
                    avg_freq_mhz: profile.stats.avg_freq_mhz,
                    estimated_power_w: profile.estimated_power_w,
                    estimated_efficiency_jth: profile.estimated_efficiency_jth,
                    chips,
                })
            })
            .collect();

        Self {
            version: AUTOTUNER_STATE_VERSION,
            saved_at_unix_s: now_unix_s(),
            fingerprint,
            chains,
        }
    }

    pub fn hardware_matches(&self, fingerprint: &AutotunerHardwareFingerprint) -> bool {
        self.version == AUTOTUNER_STATE_VERSION && &self.fingerprint == fingerprint
    }

    pub fn load(path: impl AsRef<Path>) -> crate::Result<Self> {
        let toml = std::fs::read_to_string(path.as_ref())?;
        toml::from_str(&toml)
            .map_err(|err| crate::AutoTunerError::Config(format!("state parse error: {err}")))
    }

    pub fn load_if_hardware_matches(
        path: impl AsRef<Path>,
        fingerprint: &AutotunerHardwareFingerprint,
    ) -> crate::Result<Option<Self>> {
        let path = path.as_ref();
        if !path.exists() {
            return Ok(None);
        }

        let state = Self::load(path)?;
        if state.hardware_matches(fingerprint) {
            Ok(Some(state))
        } else {
            Ok(None)
        }
    }

    pub fn save_atomic(&self, path: impl AsRef<Path>) -> crate::Result<()> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            // The atomic-file contract starts after the parent exists. Image
            // provisioning should pre-create persistent state directories;
            // create_dir_all does not fsync newly created ancestors here.
            std::fs::create_dir_all(parent)?;
        }

        let toml = toml::to_string_pretty(self).map_err(|err| {
            crate::AutoTunerError::Config(format!("state serialize error: {err}"))
        })?;
        dcentrald_common::atomic_file::atomic_write(
            path,
            toml.as_bytes(),
            dcentrald_common::atomic_file::AtomicWriteOptions::state_file(
                MAX_AUTOTUNER_STATE_BYTES,
            ),
        )
        .map_err(dcentrald_common::atomic_file::AtomicWriteError::into_io_error)?;
        Ok(())
    }

    /// True only when this record carries the current v2 schema version.
    /// Legacy v1 manifests remain inspectable via REST diagnostics but have
    /// zero warm-start authority.
    pub fn is_v2_schema(&self) -> bool {
        self.version == AUTOTUNER_STATE_VERSION
    }
}

impl AutotunerResumeStateV2 {
    pub fn from_profiles(
        profiles: &HashMap<u8, TuningProfile>,
        firmware_identity: AutotunerFirmwareIdentity,
        fingerprint: AutotunerHardwareFingerprint,
    ) -> Self {
        let base = AutotunerResumeState::from_profiles(profiles, fingerprint);
        Self {
            version: AUTOTUNER_STATE_VERSION,
            saved_at_unix_s: base.saved_at_unix_s,
            firmware_identity,
            fingerprint: base.fingerprint,
            chains: base.chains,
            verified_targets: Vec::new(),
        }
    }

    pub fn with_verified_targets(mut self, targets: Vec<VerifiedTargetAnchorRef>) -> Self {
        self.verified_targets = targets;
        self
    }

    /// Project the v2 record into the shared summary view used by chain helpers
    /// and legacy REST summary projections.
    pub fn to_summary(&self) -> AutotunerResumeState {
        AutotunerResumeState {
            version: self.version,
            saved_at_unix_s: self.saved_at_unix_s,
            fingerprint: self.fingerprint.clone(),
            chains: self.chains.clone(),
        }
    }

    /// True iff this v2 state matches BOTH the running firmware identity and
    /// the attached chain hardware fingerprint.
    pub fn matches_firmware_and_hardware(
        &self,
        expected_firmware: &AutotunerFirmwareIdentity,
        expected_fingerprint: &AutotunerHardwareFingerprint,
    ) -> bool {
        self.version == AUTOTUNER_STATE_VERSION
            && self.firmware_identity.matches_running(expected_firmware)
            && &self.fingerprint == expected_fingerprint
    }

    pub fn save_atomic(&self, path: impl AsRef<Path>) -> crate::Result<()> {
        if !self.firmware_identity.is_valid() {
            return Err(crate::AutoTunerError::Config(
                "cannot persist AutotunerResumeStateV2 without a valid firmware identity"
                    .to_string(),
            ));
        }
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let toml = toml::to_string_pretty(self).map_err(|err| {
            crate::AutoTunerError::Config(format!("state v2 serialize error: {err}"))
        })?;
        dcentrald_common::atomic_file::atomic_write(
            path,
            toml.as_bytes(),
            dcentrald_common::atomic_file::AtomicWriteOptions::state_file(
                MAX_AUTOTUNER_STATE_BYTES,
            ),
        )
        .map_err(dcentrald_common::atomic_file::AtomicWriteError::into_io_error)?;
        Ok(())
    }

    /// Version-first inspection and eligibility evaluation of an on-disk
    /// `state.toml` file (WP-38).
    ///
    /// Reads `version` before requiring v2-only fields so a v1 file is cleanly
    /// classified as `LegacyV1Ineligible` (never silently reused, and never
    /// misclassified as missing or corrupt).
    pub fn inspect_and_evaluate(
        path: impl AsRef<Path>,
        expected_firmware: Option<&AutotunerFirmwareIdentity>,
        expected_fingerprint: &AutotunerHardwareFingerprint,
    ) -> ResumeStateEvaluation {
        let path = path.as_ref();
        if !path.exists() {
            return ResumeStateEvaluation::Ineligible {
                reason: ResumeStateRejectionReason::MissingFile,
                historical_version: None,
                message: "No autotuner resume-state file exists".to_string(),
            };
        }

        let contents = match std::fs::read_to_string(path) {
            Ok(raw) => raw,
            Err(err) => {
                return ResumeStateEvaluation::Ineligible {
                    reason: ResumeStateRejectionReason::Corrupt(err.to_string()),
                    historical_version: None,
                    message: format!("Resume state could not be read: {err}"),
                };
            }
        };

        Self::evaluate_toml_str(&contents, expected_firmware, expected_fingerprint)
    }

    /// Pure version-first evaluator over TOML text.
    pub fn evaluate_toml_str(
        contents: &str,
        expected_firmware: Option<&AutotunerFirmwareIdentity>,
        expected_fingerprint: &AutotunerHardwareFingerprint,
    ) -> ResumeStateEvaluation {
        let header: StateVersionHeader = match toml::from_str(contents) {
            Ok(h) => h,
            Err(err) => {
                return ResumeStateEvaluation::Ineligible {
                    reason: ResumeStateRejectionReason::Corrupt(err.to_string()),
                    historical_version: None,
                    message: format!("Resume state is corrupt or missing version header: {err}"),
                };
            }
        };

        if header.version == AUTOTUNER_STATE_VERSION_V1 {
            return ResumeStateEvaluation::Ineligible {
                reason: ResumeStateRejectionReason::LegacyV1Ineligible,
                historical_version: Some(AUTOTUNER_STATE_VERSION_V1),
                message: "Legacy v1 resume state is ineligible for warm start (missing firmware binding); cold-starting".to_string(),
            };
        }

        if header.version != AUTOTUNER_STATE_VERSION {
            return ResumeStateEvaluation::Ineligible {
                reason: ResumeStateRejectionReason::UnknownVersion(header.version),
                historical_version: Some(header.version),
                message: format!(
                    "Unsupported resume state version {} (expected {}); cold-starting",
                    header.version, AUTOTUNER_STATE_VERSION
                ),
            };
        }

        let state: Self = match toml::from_str(contents) {
            Ok(parsed) => parsed,
            Err(err) => {
                let err_str = err.to_string();
                let reason = if err_str.contains("firmware_identity") {
                    ResumeStateRejectionReason::MissingFirmwareIdentity
                } else {
                    ResumeStateRejectionReason::Corrupt(err_str.clone())
                };
                return ResumeStateEvaluation::Ineligible {
                    reason,
                    historical_version: Some(AUTOTUNER_STATE_VERSION),
                    message: format!("Resume state v2 could not be parsed: {err_str}"),
                };
            }
        };

        let Some(running_fw) = expected_firmware.filter(|fw| fw.is_valid()) else {
            return ResumeStateEvaluation::Ineligible {
                reason: ResumeStateRejectionReason::MissingFirmwareIdentity,
                historical_version: Some(state.version),
                message: "Running firmware identity is unavailable or invalid; refusing warm start"
                    .to_string(),
            };
        };

        if !state.firmware_identity.is_valid() {
            return ResumeStateEvaluation::Ineligible {
                reason: ResumeStateRejectionReason::MissingFirmwareIdentity,
                historical_version: Some(state.version),
                message: "Saved v2 resume state has missing or invalid firmware identity; cold-starting"
                    .to_string(),
            };
        }

        if !state.firmware_identity.matches_running(running_fw) {
            return ResumeStateEvaluation::Ineligible {
                reason: ResumeStateRejectionReason::FirmwareMismatch,
                historical_version: Some(state.version),
                message: "Saved v2 resume state firmware identity does not match running daemon; cold-starting"
                    .to_string(),
            };
        }

        if &state.fingerprint != expected_fingerprint {
            return ResumeStateEvaluation::Ineligible {
                reason: ResumeStateRejectionReason::HardwareMismatch,
                historical_version: Some(state.version),
                message: "Saved v2 resume state hardware fingerprint does not match attached chains; cold-starting"
                    .to_string(),
            };
        }

        ResumeStateEvaluation::MatchedV2(state)
    }
}

/// API-ready inspection helper separating readable historical manifest parsing
/// (`parse_ok`) from v2 runtime warm-start eligibility (`resume_eligible`).
/// Exposed for merge-time hookup in `dcentrald-api/src/rest/late.rs`.
pub fn inspect_resume_state_for_api(
    path: impl AsRef<Path>,
    expected_firmware: Option<&AutotunerFirmwareIdentity>,
    expected_fingerprint: Option<&AutotunerHardwareFingerprint>,
) -> serde_json::Value {
    let path = path.as_ref();
    let contents = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return serde_json::json!({
                "available": false,
                "resume_eligible": false,
                "present": false,
                "read_ok": false,
                "parse_ok": false,
                "reason": "No hardware-fingerprinted autotuner resume state exists yet."
            });
        }
        Err(err) => {
            return serde_json::json!({
                "available": false,
                "resume_eligible": false,
                "present": true,
                "read_ok": false,
                "parse_ok": false,
                "reason": format!("Autotuner resume state exists but could not be read: {err}")
            });
        }
    };

    let parsed_summary = toml::from_str::<AutotunerResumeState>(&contents).ok();
    let eval = if let Some(fp) = expected_fingerprint {
        Some(AutotunerResumeStateV2::evaluate_toml_str(
            &contents,
            expected_firmware,
            fp,
        ))
    } else {
        None
    };

    let (resume_eligible, eligibility_reason) = match &eval {
        Some(ResumeStateEvaluation::MatchedV2(_)) => (
            true,
            "State v2 matched running firmware identity and attached chain topology.".to_string(),
        ),
        Some(ResumeStateEvaluation::Ineligible { message, .. }) => (false, message.clone()),
        None => match &parsed_summary {
            Some(s) if s.version == AUTOTUNER_STATE_VERSION => (
                false,
                "State v2 manifest parsed; runtime eligibility requires live firmware and hardware gate evaluation.".to_string(),
            ),
            Some(s) => (
                false,
                format!(
                    "Historical v{} manifest is readable for inspection only and has no warm-start authority.",
                    s.version
                ),
            ),
            None => (
                false,
                "Autotuner resume state exists but could not be parsed.".to_string(),
            ),
        },
    };

    match parsed_summary {
        Some(summary) => serde_json::json!({
            "available": true,
            "resume_eligible": resume_eligible,
            "present": true,
            "read_ok": true,
            "parse_ok": true,
            "version": summary.version,
            "saved_at_unix_s": summary.saved_at_unix_s,
            "platform": summary.fingerprint.platform.as_deref(),
            "chain_count": summary.chains.len(),
            "fingerprint": summary.fingerprint,
            "reason": eligibility_reason,
        }),
        None => serde_json::json!({
            "available": false,
            "resume_eligible": false,
            "present": true,
            "read_ok": true,
            "parse_ok": false,
            "reason": eligibility_reason,
        }),
    }
}

fn now_unix_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dvfs::VfPoint;
    use crate::profile::{ChipGrade, ChipProfile, ProfileStats};

    fn make_profile(chain_id: u8, chip_count: u8) -> TuningProfile {
        let chips: Vec<ChipProfile> = (0..chip_count)
            .map(|chip_index| ChipProfile {
                chip_index,
                max_stable_mhz: 700,
                operating_mhz: 650,
                grade: ChipGrade::A,
                error_rate: 0.001,
                nonces_counted: 100,
                vf_curve: Some(vec![
                    VfPoint {
                        voltage_mv: 8800,
                        max_stable_mhz: 600,
                        estimated_power_w: 0.0,
                        estimated_hashrate_ghs: 0.0,
                        efficiency_jth: 0.0,
                    },
                    VfPoint {
                        voltage_mv: 9000,
                        max_stable_mhz: 650,
                        estimated_power_w: 0.0,
                        estimated_hashrate_ghs: 0.0,
                        efficiency_jth: 0.0,
                    },
                    VfPoint {
                        voltage_mv: 9200,
                        max_stable_mhz: 700,
                        estimated_power_w: 0.0,
                        estimated_hashrate_ghs: 0.0,
                        efficiency_jth: 0.0,
                    },
                ]),
                thermal_max_stable_mhz: None,
            })
            .collect();

        TuningProfile {
            version: TuningProfile::CURRENT_VERSION,
            chip_type: "BM1387".to_string(),
            chain_id,
            chip_count,
            voltage_mv: 9100,
            tuned_at: "0".to_string(),
            ambient_temp_c: Some(28.0),
            optimal_voltage_mv: Some(9000),
            estimated_power_w: 450.0,
            estimated_efficiency_jth: 32.0,
            equilibrium_temp_c: None,
            thermal_refinement_duration_s: None,
            calibrated_c_eff: None,
            chips,
            stats: ProfileStats {
                avg_freq_mhz: 650.0,
                min_freq_mhz: 650,
                max_freq_mhz: 650,
                grade_a: chip_count as u16,
                grade_b: 0,
                grade_c: 0,
                grade_d: 0,
                tuning_duration_s: 10.0,
                estimated_hashrate_ghs: 0.0,
                estimated_power_w: 450.0,
                estimated_efficiency_jth: 32.0,
            },
            // W13.C3: SKU + flag denormalisation. Test fixture default.
            hashboard_sku: None,
            hashboard_sku_flags: None,
        }
    }

    #[test]
    fn state_round_trip_preserves_fingerprint_and_mcr_fit() {
        let mut profiles = HashMap::new();
        profiles.insert(6, make_profile(6, 2));
        let fingerprint =
            AutotunerHardwareFingerprint::from_profiles(&profiles, Some("s9".to_string()))
                .with_chain_identity(6, Some("EEPROM123".to_string()), Some(0x03));
        let state = AutotunerResumeState::from_profiles(&profiles, fingerprint.clone());

        let dir = std::env::temp_dir().join("dcent_autotuner_state_roundtrip");
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("state.toml");

        let expected_bytes = toml::to_string_pretty(&state).expect("serialize expected state");
        state.save_atomic(&path).expect("save state");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read persisted bytes"),
            expected_bytes,
            "atomic migration must not change the serialized TOML"
        );
        let loaded = AutotunerResumeState::load_if_hardware_matches(&path, &fingerprint)
            .expect("load state")
            .expect("matching fingerprint");

        assert_eq!(loaded.fingerprint, fingerprint);
        assert_eq!(loaded.chains[0].chips.len(), 2);
        assert!(loaded.chains[0].chips[0].mcr_curve.is_some());
        assert!(loaded.chains[0].chips[0].mcr_rms_error_mhz.unwrap() < 0.01);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn state_invalidates_on_hardware_change() {
        let mut profiles = HashMap::new();
        profiles.insert(6, make_profile(6, 2));
        let fingerprint =
            AutotunerHardwareFingerprint::from_profiles(&profiles, Some("s9".to_string()));
        let state = AutotunerResumeState::from_profiles(&profiles, fingerprint.clone());

        let dir = std::env::temp_dir().join("dcent_autotuner_state_invalidate");
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("state.toml");
        state.save_atomic(&path).expect("save state");

        profiles.insert(6, make_profile(6, 3));
        let changed =
            AutotunerHardwareFingerprint::from_profiles(&profiles, Some("s9".to_string()));
        let loaded =
            AutotunerResumeState::load_if_hardware_matches(&path, &changed).expect("load state");
        assert!(loaded.is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fingerprint_includes_optional_chain_identity() {
        let mut profiles = HashMap::new();
        profiles.insert(6, make_profile(6, 2));

        let mut identities = HashMap::new();
        identities.insert(
            6,
            ChainHardwareIdentity {
                eeprom_serial: Some("BHB42-123".to_string()),
                eeprom_fingerprint: Some("i2c1-0x50:sha256:abcd".to_string()),
                dspic_fw_byte: Some(0x89),
            },
        );

        let fingerprint = AutotunerHardwareFingerprint::from_profiles_with_identities(
            &profiles,
            Some("s19j-am2".to_string()),
            &identities,
        );

        assert_eq!(
            fingerprint.chains[0].eeprom_serial.as_deref(),
            Some("BHB42-123")
        );
        assert_eq!(
            fingerprint.chains[0].eeprom_fingerprint.as_deref(),
            Some("i2c1-0x50:sha256:abcd")
        );
        assert_eq!(fingerprint.chains[0].dspic_fw_byte, Some(0x89));
    }

    #[test]
    fn wp38_state_v2_rejects_v1_and_firmware_or_hardware_drift() {
        let mut profiles = HashMap::new();
        profiles.insert(6, make_profile(6, 2));
        let fp = AutotunerHardwareFingerprint::from_profiles(&profiles, Some("s9".to_string()))
            .with_chain_identity(6, Some("EEPROM123".to_string()), Some(0x03));
        let fw_a = AutotunerFirmwareIdentity::daemon_elf("a".repeat(64), Some("0.11.0".into()));
        let fw_b = AutotunerFirmwareIdentity::daemon_elf("b".repeat(64), Some("0.11.0".into()));

        // Literal v1 TOML with identical hardware MUST evaluate as LegacyV1Ineligible.
        let v1_toml = toml::to_string_pretty(&AutotunerResumeState {
            version: AUTOTUNER_STATE_VERSION_V1,
            saved_at_unix_s: 1_700_000_000,
            fingerprint: fp.clone(),
            chains: AutotunerResumeState::from_profiles(&profiles, fp.clone()).chains,
        })
        .expect("serialize v1");
        match AutotunerResumeStateV2::evaluate_toml_str(&v1_toml, Some(&fw_a), &fp) {
            ResumeStateEvaluation::Ineligible {
                reason: ResumeStateRejectionReason::LegacyV1Ineligible,
                historical_version: Some(1),
                ..
            } => {}
            other => panic!("v1 must be LegacyV1Ineligible, got {other:?}"),
        }

        // Valid v2 matches identical firmware + hardware.
        let v2 = AutotunerResumeStateV2::from_profiles(&profiles, fw_a.clone(), fp.clone());
        let dir = std::env::temp_dir().join("dcent_autotuner_state_v2_wp38");
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("state.toml");
        v2.save_atomic(&path).expect("save v2");

        match AutotunerResumeStateV2::inspect_and_evaluate(&path, Some(&fw_a), &fp) {
            ResumeStateEvaluation::MatchedV2(loaded) => {
                assert_eq!(loaded.version, AUTOTUNER_STATE_VERSION);
                assert_eq!(loaded.firmware_identity, fw_a);
                assert_eq!(loaded.fingerprint, fp);
            }
            other => panic!("matching v2 must succeed, got {other:?}"),
        }

        // Firmware change with identical hardware MUST fail with FirmwareMismatch.
        match AutotunerResumeStateV2::inspect_and_evaluate(&path, Some(&fw_b), &fp) {
            ResumeStateEvaluation::Ineligible {
                reason: ResumeStateRejectionReason::FirmwareMismatch,
                ..
            } => {}
            other => panic!("firmware drift must reject with FirmwareMismatch, got {other:?}"),
        }

        // Missing running firmware identity MUST refuse warm start.
        match AutotunerResumeStateV2::inspect_and_evaluate(&path, None, &fp) {
            ResumeStateEvaluation::Ineligible {
                reason: ResumeStateRejectionReason::MissingFirmwareIdentity,
                ..
            } => {}
            other => panic!("missing firmware identity must reject, got {other:?}"),
        }

        // Hardware change with identical firmware MUST fail with HardwareMismatch.
        let mut changed_profiles = HashMap::new();
        changed_profiles.insert(6, make_profile(6, 3));
        let fp_changed =
            AutotunerHardwareFingerprint::from_profiles(&changed_profiles, Some("s9".to_string()));
        match AutotunerResumeStateV2::inspect_and_evaluate(&path, Some(&fw_a), &fp_changed) {
            ResumeStateEvaluation::Ineligible {
                reason: ResumeStateRejectionReason::HardwareMismatch,
                ..
            } => {}
            other => panic!("hardware drift must reject with HardwareMismatch, got {other:?}"),
        }

        // Unknown version and corrupt bytes get distinct reasons.
        match AutotunerResumeStateV2::evaluate_toml_str("version = 99\n", Some(&fw_a), &fp) {
            ResumeStateEvaluation::Ineligible {
                reason: ResumeStateRejectionReason::UnknownVersion(99),
                ..
            } => {}
            other => panic!("unknown version must reject, got {other:?}"),
        }
        match AutotunerResumeStateV2::evaluate_toml_str("not valid toml {{{", Some(&fw_a), &fp) {
            ResumeStateEvaluation::Ineligible {
                reason: ResumeStateRejectionReason::Corrupt(_),
                ..
            } => {}
            other => panic!("corrupt bytes must reject, got {other:?}"),
        }

        // API inspection reports parse_ok=true and resume_eligible=false for v1.
        let v1_path = dir.join("state-v1.toml");
        std::fs::write(&v1_path, &v1_toml).expect("write v1 fixture");
        let api_v1 = inspect_resume_state_for_api(&v1_path, Some(&fw_a), Some(&fp));
        assert_eq!(api_v1["parse_ok"], true);
        assert_eq!(api_v1["version"], 1);
        assert_eq!(api_v1["resume_eligible"], false);

        let api_v2 = inspect_resume_state_for_api(&path, Some(&fw_a), Some(&fp));
        assert_eq!(api_v2["parse_ok"], true);
        assert_eq!(api_v2["version"], 2);
        assert_eq!(api_v2["resume_eligible"], true);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

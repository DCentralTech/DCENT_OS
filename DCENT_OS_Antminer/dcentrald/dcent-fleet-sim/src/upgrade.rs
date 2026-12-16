//! Device-side staged upgrade surface (E4 §2.2, ): the sim's
//! port of the REAL daemon `select_update` refusal semantics
//! (`dcentrald-api/src/channel_feed.rs`) + a fake apply FSM with
//! `launch_pinned` sha discipline and a configurable go-dark fault for
//! halt-rule tests.
//!
//! REFUSAL IS FINAL: once a device refuses a route contract it stays
//! refused (the controller records the receipt and never re-dispatches —
//! E4 §2.2 law). `apply` is `launch_pinned`: the staged bytes must hash
//! to the pinned sha256 or the worker is NEVER scheduled.

use crate::error::SimError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Update contract profile (frozen).
pub const UPDATE_CONTRACT_PROFILE: &str = "dcentos.fleet-update-contract/v1";
/// Contract schema.
pub const UPDATE_CONTRACT_SCHEMA: u8 = 1;
/// In-device download bound (daemon `MAX_REMOTE_UPDATE_BYTES` parity).
pub const MAX_REMOTE_UPDATE_BYTES: u64 = 512 * 1024 * 1024;

/// Artifact kinds (dcent-schema parity — wire strings identical).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum ArtifactKind {
    #[serde(rename = "sysupgrade-tar")]
    SysupgradeTar,
    #[serde(rename = "native-sd-image")]
    NativeSdImage,
    #[serde(rename = "sd-payload-tar")]
    SdPayloadTar,
}

/// Install routes (dcent-schema parity — wire strings identical).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum InstallRoute {
    FirstInstallAndSelfUpdate,
    SelfUpdateOnly,
    SdTrialBootOnly,
    OperatorStaged,
}

/// The per-route contract the controller pins from the verified feed.
/// Strict: unknown/duplicate fields refused.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UpdateContract {
    pub profile: String,
    pub schema: u8,
    pub board_target: String,
    pub version: String,
    pub minimum_version: String,
    pub artifact_kind: ArtifactKind,
    pub install_route: InstallRoute,
    pub hardware_recipe: String,
    /// Pinned sha256 (64 lowercase hex) — the launch_pinned anchor.
    pub sha256: String,
    pub url: String,
    pub size: u64,
}

/// Apply FSM states.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum UpgradeState {
    Idle,
    Downloaded,
    Scheduled,
    Applied,
    Refused,
}

impl UpgradeState {
    pub fn as_str(self) -> &'static str {
        match self {
            UpgradeState::Idle => "idle",
            UpgradeState::Downloaded => "downloaded",
            UpgradeState::Scheduled => "scheduled",
            UpgradeState::Applied => "applied",
            UpgradeState::Refused => "refused",
        }
    }
}

/// Why a check refused (message TEXTS mirror the daemon's select_update
/// refusal strings so the rollout receipts read like the real surface).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckRefusal(pub String);

pub const REFUSAL_NO_RELEASE: &str =
    "This channel has no release for the exact installed board.";
pub const REFUSAL_RECIPE: &str =
    "The release does not match the installed hardware recipe.";
pub const REFUSAL_ROUTE: &str =
    "This release requires its external-media or operator install route.";
pub const REFUSAL_SIZE: &str =
    "The release exceeds the in-device download size limit.";
pub const REFUSAL_MINIMUM: &str =
    "The installed version is older than this release's minimum update version.";
pub const REFUSAL_NOT_NEWER: &str = "No newer release is available for this board.";

/// Minimal semver precedence (daemon parity via the `semver` crate's
/// precedence rules; simplified to the numeric triple + pre-release <
/// release, which covers every published DCENT release spelling — the
/// daemon remains the authority on real hardware).
fn version_triple(raw: &str) -> Result<(u64, u64, u64, bool), String> {
    let (core, pre) = match raw.split_once('-') {
        Some((c, _)) => (c, true),
        None => (raw, false),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 {
        return Err(format!("version {raw:?} is not x.y.z"));
    }
    let mut nums = [0u64; 3];
    for (i, p) in parts.iter().enumerate() {
        nums[i] = p
            .parse()
            .map_err(|_| format!("version {raw:?} has a non-numeric component"))?;
    }
    Ok((nums[0], nums[1], nums[2], pre))
}

/// Port of the daemon's `select_update` (channel_feed.rs:26-68): the
/// device's own verdict on a route contract. A refusal is FINAL.
pub fn select_update(
    contract: &UpdateContract,
    own_board_target: &str,
    current_version: &str,
    own_hardware_recipe: &str,
) -> Result<&'static str, &'static str> {
    if contract.profile != UPDATE_CONTRACT_PROFILE || contract.schema != UPDATE_CONTRACT_SCHEMA {
        return Err("unsupported update contract profile/schema");
    }
    if contract.board_target != own_board_target {
        return Err(REFUSAL_NO_RELEASE);
    }
    if contract.hardware_recipe != own_hardware_recipe {
        return Err(REFUSAL_RECIPE);
    }
    if contract.artifact_kind != ArtifactKind::SysupgradeTar
        || !matches!(
            contract.install_route,
            InstallRoute::FirstInstallAndSelfUpdate | InstallRoute::SelfUpdateOnly
        )
    {
        return Err(REFUSAL_ROUTE);
    }
    if contract.size > MAX_REMOTE_UPDATE_BYTES {
        return Err(REFUSAL_SIZE);
    }
    let Ok(current) = version_triple(current_version) else {
        return Err("installed version is not x.y.z");
    };
    let Ok(minimum) = version_triple(&contract.minimum_version) else {
        return Err("contract minimum_version is not x.y.z");
    };
    let Ok(target) = version_triple(&contract.version) else {
        return Err("contract version is not x.y.z");
    };
    if precedence(minimum) > precedence(current) {
        return Err(REFUSAL_MINIMUM);
    }
    if precedence(target) <= precedence(current) {
        return Err(REFUSAL_NOT_NEWER);
    }
    Ok("accepted")
}

/// Numeric precedence tuple (pre-release sorts BELOW its release).
fn precedence(v: (u64, u64, u64, bool)) -> (u64, u64, u64, u8) {
    (v.0, v.1, v.2, if v.3 { 0 } else { 1 })
}

/// The device-side upgrade machine.
#[derive(Debug, Clone)]
pub struct UpgradeMachine {
    pub own_board_target: String,
    pub current_version: String,
    pub own_hardware_recipe: String,
    pub state: UpgradeState,
    /// The accepted contract (pinned through staging → worker).
    accepted: Option<UpdateContract>,
    staged: Option<Vec<u8>>,
    pub refusal_reason: String,
    /// Version reported by /api/status after Applied.
    pub applied_version: String,
    /// E4 §2.2 fault injector: go dark (stop answering) after apply.
    pub go_dark_after_apply: bool,
    /// Refusals are FINAL: once refused, later identical checks refuse
    /// without re-evaluation (the controller never re-dispatches anyway).
    refused_contracts: std::collections::BTreeSet<String>,
}

impl UpgradeMachine {
    pub fn new(
        own_board_target: &str,
        current_version: &str,
        own_hardware_recipe: &str,
    ) -> Self {
        Self {
            own_board_target: own_board_target.to_string(),
            current_version: current_version.to_string(),
            own_hardware_recipe: own_hardware_recipe.to_string(),
            state: UpgradeState::Idle,
            accepted: None,
            staged: None,
            refusal_reason: String::new(),
            applied_version: current_version.to_string(),
            go_dark_after_apply: false,
            refused_contracts: std::collections::BTreeSet::new(),
        }
    }

    /// POST /api/system/update/check — the device's own verdict.
    pub fn check(&mut self, contract: &UpdateContract) -> Result<CheckOk, CheckRefusal> {
        if self.state == UpgradeState::Applied {
            return Err(CheckRefusal(REFUSAL_NOT_NEWER.to_string()));
        }
        let fingerprint =
            format!("{}|{}|{}", contract.board_target, contract.version, contract.sha256);
        if self.refused_contracts.contains(&fingerprint) {
            // Final: same contract, same stored refusal.
            return Err(CheckRefusal(self.refusal_reason.clone()));
        }
        match select_update(
            contract,
            &self.own_board_target,
            &self.current_version,
            &self.own_hardware_recipe,
        ) {
            Ok(_) => {
                self.accepted = Some(contract.clone());
                self.state = UpgradeState::Idle; // awaiting fetch
                Ok(CheckOk {
                    from_version: self.current_version.clone(),
                    to_version: contract.version.clone(),
                })
            }
            Err(reason) => {
                self.refused_contracts.insert(fingerprint);
                self.refusal_reason = reason.to_string();
                Err(CheckRefusal(reason.to_string()))
            }
        }
    }

    /// POST /api/system/update/fetch — stage bytes; digest MUST match the
    /// accepted contract's pinned sha256 or the staging is refused and
    /// nothing is stored (launch_pinned discipline).
    pub fn fetch(&mut self, bytes: &[u8]) -> Result<(), &'static str> {
        let Some(contract) = self.accepted.as_ref() else {
            return Err("no accepted update contract (check first)");
        };
        let digest = lower_hex(&Sha256::digest(bytes));
        if digest != contract.sha256 {
            return Err("staged bytes do not hash to the pinned sha256 — refusing to stage");
        }
        if bytes.len() as u64 != contract.size {
            return Err("staged size differs from the contract");
        }
        self.staged = Some(bytes.to_vec());
        self.state = UpgradeState::Downloaded;
        Ok(())
    }

    /// POST /api/system/update/apply — launch_pinned: the pinned sha
    /// rides the request; a staged-digest mismatch NEVER schedules the
    /// worker.
    pub fn apply(&mut self, pinned_sha256: &str) -> Result<(), &'static str> {
        let Some(contract) = self.accepted.as_ref() else {
            return Err("no accepted update contract");
        };
        if pinned_sha256 != contract.sha256 {
            return Err("apply pinned sha256 differs from the accepted contract");
        }
        let Some(staged) = self.staged.as_ref() else {
            return Err("nothing staged");
        };
        let digest = lower_hex(&Sha256::digest(staged));
        if digest != contract.sha256 {
            return Err("staged digest no longer matches the pin — worker NOT scheduled");
        }
        self.state = UpgradeState::Scheduled;
        // Fake worker completes synchronously in the sim.
        self.current_version = contract.version.clone();
        self.applied_version = contract.version.clone();
        self.state = UpgradeState::Applied;
        Ok(())
    }

    /// GET /api/system/update/operation.
    pub fn operation(&self) -> OperationStatus {
        OperationStatus {
            state: self.state,
            version: self.applied_version.clone(),
            reason: self.refusal_reason.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckOk {
    pub from_version: String,
    pub to_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OperationStatus {
    pub state: UpgradeState,
    pub version: String,
    pub reason: String,
}

pub(crate) fn lower_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Parse a route contract body (strict).
pub fn parse_contract(raw: &[u8]) -> Result<UpdateContract, SimError> {
    let contract: UpdateContract = serde_json::from_slice(raw)
        .map_err(|e| SimError::Config(format!("malformed update contract: {e}")))?;
    if contract.profile != UPDATE_CONTRACT_PROFILE {
        return Err(SimError::Config("unsupported update contract profile".into()));
    }
    if contract.sha256.len() != 64
        || !contract.sha256.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    {
        return Err(SimError::Config("contract sha256 must be 64 lowercase hex".into()));
    }
    Ok(contract)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contract() -> UpdateContract {
        UpdateContract {
            profile: UPDATE_CONTRACT_PROFILE.into(),
            schema: UPDATE_CONTRACT_SCHEMA,
            board_target: "am1-s9".into(),
            version: "1.0.0".into(),
            // Installed fixture is "0.9.0-sim" (a PRE-release per semver
            // precedence); a minimum of "0.9.0" would rank ABOVE it and
            // refuse as REFUSAL_MINIMUM — daemon-parity semantics the
            // fixtures must respect.
            minimum_version: "0.8.0".into(),
            artifact_kind: ArtifactKind::SysupgradeTar,
            install_route: InstallRoute::FirstInstallAndSelfUpdate,
            hardware_recipe: "board-default".into(),
            sha256: lower_hex(&Sha256::digest(b"artifact")),
            url: "https://mirror.local/am1-s9.tar".into(),
            size: 8,
        }
    }

    fn machine() -> UpgradeMachine {
        UpgradeMachine::new("am1-s9", "0.9.0-sim", "board-default")
    }

    #[test]
    fn accepted_contract_updates_state_and_version() {
        let mut m = machine();
        let ok = m.check(&contract()).expect("accepted");
        assert_eq!(ok.to_version, "1.0.0");
        m.fetch(b"artifact").expect("fetch");
        assert_eq!(m.state, UpgradeState::Downloaded);
        m.apply(&contract().sha256).expect("apply");
        assert_eq!(m.state, UpgradeState::Applied);
        assert_eq!(m.applied_version, "1.0.0");
        // A second identical check refuses (already applied / not newer).
        assert!(m.check(&contract()).is_err());
    }

    #[test]
    fn route_contract_refusals_mirror_the_daemon_texts() {
        // External-media route.
        let mut c = contract();
        c.install_route = InstallRoute::SdTrialBootOnly;
        assert_eq!(machine().check(&c).unwrap_err().0, REFUSAL_ROUTE);
        // Board mismatch.
        let mut c = contract();
        c.board_target = "am3-s21".into();
        assert_eq!(machine().check(&c).unwrap_err().0, REFUSAL_NO_RELEASE);
        // Recipe mismatch.
        let mut c = contract();
        c.hardware_recipe = "am2-s19j-xil-loki".into();
        assert_eq!(machine().check(&c).unwrap_err().0, REFUSAL_RECIPE);
        // Oversize.
        let mut c = contract();
        c.size = MAX_REMOTE_UPDATE_BYTES + 1;
        assert_eq!(machine().check(&c).unwrap_err().0, REFUSAL_SIZE);
        // minimum_version above installed.
        let mut c = contract();
        c.minimum_version = "2.0.0".into();
        assert_eq!(machine().check(&c).unwrap_err().0, REFUSAL_MINIMUM);
        // Not newer (equal precedence: pre-release ranks below its release,
        // so 0.9.0-rc1 vs installed 0.9.0-sim ties on the tuple).
        let mut c = contract();
        c.version = "0.9.0-rc1".into();
        assert_eq!(machine().check(&c).unwrap_err().0, REFUSAL_NOT_NEWER);
    }

    #[test]
    fn refusal_is_final_for_the_same_contract() {
        let mut m = machine();
        let mut c = contract();
        c.install_route = InstallRoute::OperatorStaged;
        assert!(m.check(&c).is_err());
        // Even if the operator fixes NOTHING and re-sends, refusal stands.
        assert!(m.check(&c).is_err());
        assert!(!m.refusal_reason.is_empty());
    }

    #[test]
    fn sha_pin_mismatch_never_stages_or_schedules() {
        let mut m = machine();
        m.check(&contract()).expect("check");
        // Wrong bytes at fetch → refused, nothing staged.
        assert!(m.fetch(b"tampered").is_err());
        assert_ne!(m.state, UpgradeState::Downloaded);
        // Stage correct bytes, then apply with a WRONG pin → no worker.
        m.fetch(b"artifact").expect("fetch");
        assert!(m.apply(&"f".repeat(64)).is_err());
        assert_ne!(m.state, UpgradeState::Applied);
        // Correct pin applies.
        m.apply(&contract().sha256).expect("apply");
        assert_eq!(m.state, UpgradeState::Applied);
    }

    #[test]
    fn contract_parse_is_strict() {
        let raw = serde_json::to_vec(&contract()).expect("ser");
        assert!(parse_contract(&raw).is_ok());
        let mut text = String::from_utf8(raw).expect("utf8");
        text = text.replacen("\"schema\"", "\"rogue\":1,\"schema\"", 1);
        assert!(parse_contract(text.as_bytes()).is_err());
    }

    #[test]
    fn version_precedence_covers_prerelease_installed() {
        // Installed "0.9.0-sim" vs contract "0.9.1": newer → accepted.
        let mut m = UpgradeMachine::new("am1-s9", "0.9.0-sim", "board-default");
        let mut c = contract();
        c.version = "0.9.1".into();
        assert!(m.check(&c).is_ok());
        // Installed "1.0.0" vs contract "1.0.0-rc1": not newer on the
        // triple → refused (daemon parity: build/pre cannot create an
        // update from otherwise equal versions).
        let mut m = UpgradeMachine::new("am1-s9", "1.0.0", "board-default");
        let mut c = contract();
        c.version = "1.0.0-rc1".into();
        c.minimum_version = "0.9.0".into();
        assert!(m.check(&c).is_err());
    }
}

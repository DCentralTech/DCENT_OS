//! Image capability for the Heating view. A pool connection, observed work and
//! the mutable mining configuration do not establish the running image target.

use super::BoardDesc;
use crate::{
    DeclaredIdentitySource, HardwareIdentityClaim, HardwareIdentityEvidenceSource, HardwareInfo,
};
use dcentrald_common::board_desc::canonical_board_target;
use serde::Serialize;

#[derive(Clone, Copy)]
pub(super) enum DeclaredTarget<'a> {
    Exact(&'a str),
    Absent,
    Conflict,
}

impl<'a> DeclaredTarget<'a> {
    pub(super) fn from_hardware(hw: &'a HardwareInfo) -> Self {
        let mut targets = hw
            .identification
            .evidence
            .iter()
            .filter(|e| {
                e.claim == HardwareIdentityClaim::AsicFamily
                    && e.source
                        == HardwareIdentityEvidenceSource::Declared(
                            DeclaredIdentitySource::BoardTarget,
                        )
            })
            .map(|e| e.source_value.trim())
            .filter(|target| !target.is_empty());
        match targets.next() {
            None => Self::Absent,
            Some(first) if targets.any(|other| first != other) => Self::Conflict,
            Some(first) => Self::Exact(first),
        }
    }

    pub(super) fn exact(self) -> Option<&'a str> {
        match self {
            Self::Exact(target) => Some(target),
            _ => None,
        }
    }

    fn board(self, marker: Option<&str>) -> Option<&'static BoardDesc> {
        let target = match self {
            Self::Absent => marker,
            _ => self.exact(),
        }?;
        BoardDesc::lookup(canonical_board_target(target))
    }
}

#[cfg(not(test))]
async fn image_marker() -> Option<String> {
    super::read_running_board_target_for_update().await.ok()
}

#[cfg(test)]
async fn image_marker() -> Option<String> {
    // Mirror /etc/dcentrald.toml and /etc/dcentos/board_target beneath the
    // isolated router fixture. Other unit tests have no declared image marker.
    let (_, baked) = super::CONFIG_TEST_PATHS.get()?;
    let path = std::path::Path::new(baked)
        .parent()?
        .join("dcentos/board_target");
    super::late::read_board_target_marker_at(&path).await.ok()
}

/// Read-only verdicts from the running activation owner. The owner must evaluate
/// its current device, revision, route, image and risk on each read. This API
/// has no operation that creates or persists a grant.
#[derive(Debug, Clone, Copy, Serialize)]
#[cfg_attr(test, derive(serde::Deserialize))]
#[serde(rename_all = "snake_case")]
pub enum RiskConsent {
    Unverified,
    Covered,
    CrashCutGapRequired,
    Ds4432uRiskRequired,
    CrashCutGapAcknowledged,
    Ds4432uRiskAcknowledged,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[cfg_attr(test, derive(serde::Deserialize))]
#[serde(rename_all = "snake_case")]
pub enum Interlock {
    Unverified,
    Clear,
    Tripped,
}

#[derive(Clone, Debug, Serialize)]
#[cfg_attr(test, derive(serde::Deserialize))]
pub struct MiningAdmission {
    pub board_target: String,
    pub observed_at_ms: u64,
    pub consent: RiskConsent,
    pub interlock: Interlock,
    pub owner_pool_configured: bool,
}

fn live_admission(board: &BoardDesc) -> Option<MiningAdmission> {
    // Only the in-process owner can publish. Ignore a dropped sender, a
    // stale/future observation, a proxy, or a verdict for another image target.
    let rx = crate::RUNTIME_HEALTH_RX.get()?;
    rx.has_changed().ok()?;
    let health = rx.borrow();
    if matches!(health.mode, crate::RuntimeHealthMode::Proxy) {
        return None;
    }
    let admission = health.mining_admission.as_ref()?;
    let age = super::unix_time_ms().checked_sub(admission.observed_at_ms)?;
    (admission.board_target == board.board_target && age <= 15_000).then(|| admission.clone())
}

// The approved native gap inventory and the five S9/C43 routes pending cut
// receipts. A verified owner may report Covered on a repaired image. An ESP
// publisher provides its exact revision verdict, never a native model guess.
fn unresolved_consent(target: &str) -> RiskConsent {
    match target {
        "am2-s17p" | "am2-s17plus" | "am2-t17" | "am2-t17plus" | "am2-s19pro" | "am2-s19"
        | "am2-t19" | "am2-s19a" | "am2-s19plus" | "am1-s9" | "am1-s9i" | "am1-s9j"
        | "am1-s9se" | "am1-s9k" => RiskConsent::CrashCutGapRequired,
        _ => RiskConsent::Unverified,
    }
}

pub(super) async fn extend_status(
    response: &mut serde_json::Value,
    hw: &HardwareInfo,
    miner: &crate::MinerState,
    state: &crate::AppState,
) {
    let declared = DeclaredTarget::from_hardware(hw);
    let marker = if matches!(declared, DeclaredTarget::Absent) {
        image_marker().await
    } else {
        None
    };
    let board = declared.board(marker.as_deref());
    let executable = board.filter(|board| board.runtime_status.permits_mining_lane());
    let admission = executable.and_then(live_admission);
    let (consent, mut interlock, pool_configured) = match admission {
        Some(a) => (a.consent, a.interlock, Some(a.owner_pool_configured)),
        None => {
            // A missing primary setting proves there is no configured owner pool.
            // Populated settings cannot prove owner intent or grant consent.
            let config = state.config_cache.snapshot();
            let pool_missing = ["url", "worker"].iter().any(|key| {
                config
                    .get("pool")
                    .and_then(|pool| pool.get(*key))
                    .and_then(|v| v.as_str())
                    .is_none_or(|value| value.trim().is_empty())
            });
            (
                executable.map_or(RiskConsent::Unverified, |b| {
                    unresolved_consent(b.board_target)
                }),
                Interlock::Unverified,
                pool_missing.then_some(false),
            )
        }
    };
    if crate::thermal_supervisor_snapshot()
        .and_then(|s| s.hydro)
        .is_some_and(|h| {
            matches!(
                h.gate_state,
                dcentrald_thermal::hydro_config::HydroGateSummary::Latched { .. }
            )
        })
    {
        interlock = Interlock::Tripped;
    }
    let work = miner.hashrate_5s_ghs;
    let hashing = if !work.is_finite() || work < 0.0 {
        None
    } else if work == 0.0 {
        Some(false)
    } else {
        state.state_rx.has_changed().ok().map(|_| true)
    };
    response["mining_capable"] = executable.is_some().into();
    response["mining_operation"] = serde_json::json!({
        "consent": consent,
        "interlock": interlock,
        "pool_configured": pool_configured,
        "hashing": hashing,
    });
}

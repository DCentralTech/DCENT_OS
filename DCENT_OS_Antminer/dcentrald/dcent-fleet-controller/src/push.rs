//! Batch signed config push — the composition gate + fan-out engine.
//!
//! Composition order is the C2-F1 safety story:
//! 1. structural validation of the payload (schema/product/targets/
//!    flat-scalar config);
//! 2. **denylist gate — BEFORE signing**: a push touching any forbidden
//!    safety field is refused loudly, nothing is signed, nothing is sent;
//! 3. sign (operator key), build the envelope;
//! 4. self-verify through the same verify gate the device uses;
//! 5. fan-out over guarded HTTP, one device at a time.

use crate::denylist::{deny_config, format_denials};
use crate::egress::{EgressGuard, EgressPurpose};
use crate::envelope::{
    verify_signed_push, ConfigPushPayload, PushSemantics, SignedConfigPush, CONFIG_PUSH_PROFILE,
};
use crate::error::FleetError;
use crate::httpc;
use crate::inventory::DeviceRecord;
use crate::sign::OperatorSigner;
use serde::Serialize;
use std::collections::BTreeMap;

/// Compose (validate → denylist-gate → sign → self-verify) a signed config
/// push. This is the ONLY sanctioned way to produce a push; the envelope
/// type itself is inert data.
pub fn compose_signed_push(
    payload: ConfigPushPayload,
    signer: &OperatorSigner,
) -> Result<SignedConfigPush, FleetError> {
    payload.validate_structure()?;
    // C2-F1 FIRST WALL: refuse to sign anything touching the denylist.
    let denials = deny_config(payload.config.keys().map(String::as_str));
    if !denials.is_empty() {
        let msg = format_denials(&denials);
        tracing::error!(target: "fleet_push", "{msg}");
        return Err(FleetError::ForbiddenSafetyFields(msg));
    }
    let payload_str = serde_json::to_string(&payload)
        .map_err(|e| FleetError::Verification(format!("payload serialization failed: {e}")))?;
    let envelope = SignedConfigPush {
        profile: CONFIG_PUSH_PROFILE.to_string(),
        signature: signer.sign_hex(payload_str.as_bytes()),
        payload: payload_str,
    };
    // Self-check: the envelope must survive the same verify gate a device
    // (and the fan-out engine) applies. Belt and suspenders — a signing
    // bug must never leave the controller.
    let raw = serde_json::to_vec(&envelope)
        .map_err(|e| FleetError::Verification(format!("envelope serialization failed: {e}")))?;
    verify_signed_push(&raw, &signer.verifier())?;
    Ok(envelope)
}

/// Per-device result of a fan-out.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct PushOutcome {
    pub device_id: String,
    pub addr: String,
    pub accepted: bool,
    /// HTTP status from the device (0 = transport error).
    pub status: u16,
    /// Device response body / error text.
    pub detail: String,
}

/// Deliver one signed push to one device over the guarded HTTP client.
pub fn push_to_device(
    guard: &EgressGuard,
    device: &DeviceRecord,
    envelope: &SignedConfigPush,
) -> PushOutcome {
    let body = serde_json::to_string(envelope).unwrap_or_default();
    match httpc::post_json(
        guard,
        &device.ip,
        device.api_port,
        "/api/config/apply",
        &body,
        EgressPurpose::DeviceApi,
    ) {
        Ok(resp) => {
            let detail = String::from_utf8_lossy(&resp.body).to_string();
            let accepted = resp.status == 200;
            if !accepted {
                tracing::warn!(target: "fleet_push", "device {} rejected push: {} {}", device.device_id, resp.status, detail);
            }
            PushOutcome {
                device_id: device.device_id.clone(),
                addr: device.rest_addr(),
                accepted,
                status: resp.status,
                detail,
            }
        }
        Err(e) => {
            tracing::warn!(target: "fleet_push", "device {} unreachable: {e}", device.device_id);
            PushOutcome {
                device_id: device.device_id.clone(),
                addr: device.rest_addr(),
                accepted: false,
                status: 0,
                detail: e.to_string(),
            }
        }
    }
}

/// Fan a signed push out to a set of devices (sequential in v0; the sim
/// fleet is loopback so parallelism buys nothing yet).
pub fn fan_out(
    guard: &EgressGuard,
    devices: &[DeviceRecord],
    envelope: &SignedConfigPush,
) -> Vec<PushOutcome> {
    devices
        .iter()
        .map(|d| push_to_device(guard, d, envelope))
        .collect()
}

/// Convenience: a safe-settings payload builder.
pub fn safe_payload(
    board_targets: &[&str],
    semantics: PushSemantics,
    config: BTreeMap<String, serde_json::Value>,
) -> ConfigPushPayload {
    ConfigPushPayload {
        schema: crate::envelope::CONFIG_PUSH_SCHEMA,
        product: "DCENT_OS".to_string(),
        board_targets: board_targets.iter().map(|s| s.to_string()).collect(),
        semantics,
        config,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign::OperatorSigner;

    fn signer() -> OperatorSigner {
        OperatorSigner::from_seed([21u8; 32])
    }

    fn forbidden(field: &str) -> Result<SignedConfigPush, FleetError> {
        let mut config = BTreeMap::new();
        config.insert(field.to_string(), serde_json::json!(true));
        let payload = safe_payload(&["am1-s9"], PushSemantics::Merge, config);
        compose_signed_push(payload, &signer())
    }

    #[test]
    fn compose_signs_and_selfverifies_a_safe_push() {
        let mut config = BTreeMap::new();
        config.insert(
            "pool_url".to_string(),
            serde_json::json!("stratum+tcp://t:3333"),
        );
        let payload = safe_payload(&["am1-s9", "am2-s19"], PushSemantics::Merge, config);
        let env = compose_signed_push(payload, &signer()).expect("composes");
        assert_eq!(env.profile, CONFIG_PUSH_PROFILE);
        assert_eq!(env.signature.len(), 128);
        // Self-verify already ran inside compose; re-verify explicitly.
        let raw = serde_json::to_vec(&env).expect("ser");
        assert!(verify_signed_push(&raw, &signer().verifier()).is_ok());
    }

    /// The exhaustive composition-gate sweep: EVERY denylist entry is
    /// refused BEFORE signing.
    #[test]
    fn compose_refuses_every_denylist_entry_with_loud_error() {
        for field in crate::denylist::SAFETY_DENYLIST {
            match forbidden(field) {
                Err(FleetError::ForbiddenSafetyFields(msg)) => {
                    assert!(msg.contains("C2-F1"), "{field}: {msg}");
                    assert!(msg.contains(*field), "error must name {field}");
                }
                other => panic!("denylist field {field} was composed: {other:?}"),
            }
        }
        // Family-rule variants too.
        for renamed in [
            "am2_immersion_profile",
            "core_voltage_offset",
            "hw_trust_bypass",
        ] {
            assert!(forbidden(renamed).is_err(), "{renamed} must be refused");
        }
    }

    #[test]
    fn compose_refuses_nested_values() {
        let mut config = BTreeMap::new();
        config.insert("x".to_string(), serde_json::json!({"a": 1}));
        let payload = safe_payload(&["am1-s9"], PushSemantics::Merge, config);
        assert!(matches!(
            compose_signed_push(payload, &signer()),
            Err(FleetError::Verification(_))
        ));
    }
}

//! `dcentos.signed-config-push/v1` — controller-side envelope types and
//! the verify gate.
//!
//! Mirrors the shape of the signed channel feed
//! (`projects/dcent-schema/src/update.rs`, `dcentos.signed-channel-feed/v1`):
//! an outer envelope `{profile, payload, signature}` where `payload` is the
//! exact UTF-8 string the Ed25519 signature covers and `signature` is 128
//! lowercase hex characters. Keeping the signed document as a string avoids
//! cross-language JSON reserialization differences. Phase B moves these
//! types into `dcent-schema` proper (schema-crate edits are not in D5's
//! file scope); the profile string and wire shape are frozen here.
//!
//! This wire type alone grants no config authority: `verify_signed_push`
//! enforces profile, signature, schema, product, target bounds, the v0
//! flat-scalar contract, AND the C2-F1 denylist (second wall on the
//! controller side — composition is the first).

use crate::denylist::{deny_config, format_denials};
use crate::error::FleetError;
use crate::sign::SignatureVerifier;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Wire profile identifier (frozen contract).
pub const CONFIG_PUSH_PROFILE: &str = "dcentos.signed-config-push/v1";
/// Payload schema version.
pub const CONFIG_PUSH_SCHEMA: u8 = 1;
/// Hard input bound — a config push is kilobytes, never megabytes.
pub const MAX_CONFIG_PUSH_BYTES: usize = 64 * 1024;
/// A push may address at most this many board targets.
pub const MAX_CONFIG_PUSH_TARGETS: usize = 64;

/// Outer signed envelope. Strict: unknown or duplicated fields are errors.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedConfigPush {
    pub profile: String,
    pub payload: String,
    /// Exactly 128 lowercase hex characters: the 64-byte Ed25519 signature
    /// over the exact UTF-8 bytes of `payload`.
    pub signature: String,
}

/// How a pushed fragment combines with the device's running config.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PushSemantics {
    Merge,
    Replace,
}

/// The signed payload. Strict struct: unknown/duplicate fields rejected.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConfigPushPayload {
    pub schema: u8,
    /// Must be `"DCENT_OS"`; foreign products are refused.
    pub product: String,
    /// Board targets this fragment addresses.
    pub board_targets: Vec<String>,
    pub semantics: PushSemantics,
    /// v0 contract: FLAT map of scalar settings only. Nested objects or
    /// arrays are refused — a denylisted key must not be hideable inside a
    /// nested value.
    pub config: BTreeMap<String, serde_json::Value>,
}

impl ConfigPushPayload {
    /// Structural validation WITHOUT the denylist (the denylist runs at
    /// composition AND in `verify_signed_push`; this helper exists so the
    /// composition path can validate before signing).
    pub fn validate_structure(&self) -> Result<(), FleetError> {
        if self.schema != CONFIG_PUSH_SCHEMA {
            return Err(FleetError::Verification(format!(
                "payload schema {} != {CONFIG_PUSH_SCHEMA}",
                self.schema
            )));
        }
        if self.product != "DCENT_OS" {
            return Err(FleetError::Verification(format!(
                "payload product {:?} is not DCENT_OS",
                self.product
            )));
        }
        if self.board_targets.is_empty() || self.board_targets.len() > MAX_CONFIG_PUSH_TARGETS {
            return Err(FleetError::Verification(format!(
                "payload must address 1..={MAX_CONFIG_PUSH_TARGETS} board targets"
            )));
        }
        if self.board_targets.iter().any(|t| t.trim().is_empty()) {
            return Err(FleetError::Verification(
                "board targets must be non-empty".to_string(),
            ));
        }
        for (key, value) in &self.config {
            if !value.is_string() && !value.is_number() && !value.is_boolean() {
                return Err(FleetError::Verification(format!(
                    "config value for {key:?} must be scalar (v0 flat-config contract; nested objects/arrays are refused)"
                )));
            }
            if key.trim().is_empty() {
                return Err(FleetError::Verification(
                    "config keys must be non-empty".to_string(),
                ));
            }
        }
        Ok(())
    }
}

/// Verify a raw signed push (the controller's verify gate — used on the
/// controller's own composed output as a self-check and on any push handed
/// to the fan-out engine from elsewhere). Order: bound → strict parse →
/// profile → signature → payload policy → C2-F1 denylist.
pub fn verify_signed_push(
    raw: &[u8],
    verifier: &dyn SignatureVerifier,
) -> Result<ConfigPushPayload, FleetError> {
    if raw.is_empty() || raw.len() > MAX_CONFIG_PUSH_BYTES {
        return Err(FleetError::Verification(format!(
            "config push body is {} bytes; bound is {}",
            raw.len(),
            MAX_CONFIG_PUSH_BYTES
        )));
    }
    let envelope: SignedConfigPush = serde_json::from_slice(raw).map_err(|e| {
        FleetError::Verification(format!(
            "malformed signed-config-push envelope (unknown/duplicate fields?): {e}"
        ))
    })?;
    if envelope.profile != CONFIG_PUSH_PROFILE {
        return Err(FleetError::Verification(format!(
            "unsupported profile {:?}; expected {CONFIG_PUSH_PROFILE}",
            envelope.profile
        )));
    }
    if envelope.payload.is_empty() || envelope.signature.len() != 128 {
        return Err(FleetError::Verification(
            "signature must be exactly 128 lowercase hex characters".to_string(),
        ));
    }
    verifier.verify_hex_signature(envelope.payload.as_bytes(), &envelope.signature)?;
    let payload: ConfigPushPayload = serde_json::from_str(&envelope.payload).map_err(|e| {
        FleetError::Verification(format!(
            "signed payload is malformed or has unknown/duplicate fields: {e}"
        ))
    })?;
    payload.validate_structure()?;
    // C2-F1 second wall (first is composition in `push.rs`).
    let denials = deny_config(payload.config.keys().map(String::as_str));
    if !denials.is_empty() {
        return Err(FleetError::ForbiddenSafetyFields(format_denials(&denials)));
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign::OperatorSigner;

    fn signer() -> OperatorSigner {
        OperatorSigner::from_seed([42u8; 32])
    }

    fn safe_payload() -> ConfigPushPayload {
        let mut config = BTreeMap::new();
        config.insert(
            "pool_url".to_string(),
            serde_json::json!("stratum+tcp://t:3333"),
        );
        config.insert("pool_user".to_string(), serde_json::json!("fleet-worker"));
        ConfigPushPayload {
            schema: CONFIG_PUSH_SCHEMA,
            product: "DCENT_OS".to_string(),
            board_targets: vec!["am1-s9".to_string()],
            semantics: PushSemantics::Merge,
            config,
        }
    }

    fn encode(envelope: &SignedConfigPush) -> Vec<u8> {
        serde_json::to_vec(envelope).expect("ser")
    }

    fn signed_envelope(payload: &ConfigPushPayload) -> SignedConfigPush {
        let signer = signer();
        let payload_str = serde_json::to_string(payload).expect("ser payload");
        SignedConfigPush {
            profile: CONFIG_PUSH_PROFILE.to_string(),
            signature: signer.sign_hex(payload_str.as_bytes()),
            payload: payload_str,
        }
    }

    #[test]
    fn valid_signed_push_verifies() {
        let env = signed_envelope(&safe_payload());
        let raw = encode(&env);
        let signer = signer();
        let out = verify_signed_push(&raw, &signer.verifier());
        assert!(out.is_ok());
    }

    #[test]
    fn unsigned_envelope_is_rejected() {
        let mut env = signed_envelope(&safe_payload());
        env.signature = "00".repeat(64);
        let signer = signer();
        assert!(matches!(
            verify_signed_push(&encode(&env), &signer.verifier()),
            Err(FleetError::Verification(_))
        ));
    }

    #[test]
    fn tampered_payload_is_rejected() {
        let signer = signer();
        let mut env = signed_envelope(&safe_payload());
        // Replace payload with different content, keep signature.
        let mut payload = safe_payload();
        payload
            .config
            .insert("pool_user".to_string(), serde_json::json!("evil-worker"));
        env.payload = serde_json::to_string(&payload).expect("ser");
        assert!(matches!(
            verify_signed_push(&encode(&env), &signer.verifier()),
            Err(FleetError::Verification(_))
        ));
    }

    #[test]
    fn foreign_key_signature_is_rejected() {
        let env = signed_envelope(&safe_payload());
        let stranger = OperatorSigner::from_seed([111u8; 32]);
        assert!(matches!(
            verify_signed_push(&encode(&env), &stranger.verifier()),
            Err(FleetError::Verification(_))
        ));
    }

    #[test]
    fn signed_but_forbidden_field_is_rejected_by_verify_gate_too() {
        let mut payload = safe_payload();
        payload
            .config
            .insert("voltage_actuation".to_string(), serde_json::json!(true));
        let env = signed_envelope(&payload);
        let signer = signer();
        match verify_signed_push(&encode(&env), &signer.verifier()) {
            Err(FleetError::ForbiddenSafetyFields(msg)) => {
                assert!(msg.contains("C2-F1"));
                assert!(msg.contains("voltage_actuation"));
            }
            other => panic!("expected ForbiddenSafetyFields, got {other:?}"),
        }
    }

    #[test]
    fn wrong_profile_is_rejected() {
        let signer = signer();
        let mut env = signed_envelope(&safe_payload());
        env.profile = "vendor.signed-config/v1".to_string();
        assert!(matches!(
            verify_signed_push(&encode(&env), &signer.verifier()),
            Err(FleetError::Verification(_))
        ));
    }

    #[test]
    fn duplicate_field_is_rejected_by_strict_parse() {
        let signer = signer();
        let env = signed_envelope(&safe_payload());
        let mut text = String::from_utf8(encode(&env)).expect("utf8");
        text = text.replacen("\"signature\"", "\"profile\":\"x\",\"signature\"", 1);
        assert!(matches!(
            verify_signed_push(text.as_bytes(), &signer.verifier()),
            Err(FleetError::Verification(_))
        ));
    }

    #[test]
    fn payload_structure_rejects_nested_values_and_bad_schema() {
        let mut p = safe_payload();
        p.schema = 2;
        assert!(p.validate_structure().is_err());
        let mut nested = safe_payload();
        nested
            .config
            .insert("profile_x".to_string(), serde_json::json!({"a": 1}));
        assert!(nested.validate_structure().is_err());
    }
}

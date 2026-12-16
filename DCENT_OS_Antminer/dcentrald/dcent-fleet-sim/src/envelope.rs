//! Device-side `dcentos.signed-config-push/v1` envelope: independent strict
//! parse + verify + denylist gate.
//!
//! Mirrors the wire shape of `dcent-schema`'s `dcentos.signed-channel-feed/v1`
//! (`projects/dcent-schema/src/update.rs`): an outer envelope
//! `{profile, payload, signature}` where `payload` is the exact UTF-8 string
//! the Ed25519 signature covers (`signature` = 128 lowercase hex chars).
//! Keeping the signed document as a string avoids cross-language JSON
//! reserialization differences. This wire type alone grants no config
//! authority: the signature must verify against the operator key pinned at
//! device construction (the v0 stand-in for the mTLS enrollment ceremony),
//! AND the payload must survive the C2-F1 denylist gate below.

use crate::denylist::{deny_config, format_denials};
use crate::error::SimError;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Wire profile identifier (mirrors the channel-feed profile convention).
pub const CONFIG_PUSH_PROFILE: &str = "dcentos.signed-config-push/v1";
/// Payload schema version.
pub const CONFIG_PUSH_SCHEMA: u8 = 1;
/// Hard input bound — a config push is kilobytes, never megabytes.
pub const MAX_CONFIG_PUSH_BYTES: usize = 64 * 1024;
/// A push may address at most this many board targets.
pub const MAX_CONFIG_PUSH_TARGETS: usize = 64;

/// Outer signed envelope. Strict: unknown or duplicated fields are errors
/// (authority must not be smuggled through extra fields).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedConfigPush {
    pub profile: String,
    pub payload: String,
    /// Exactly 128 lowercase hex characters: the 64-byte Ed25519 signature
    /// over the exact UTF-8 bytes of `payload`.
    pub signature: String,
}

/// How the pushed fragment combines with the running config.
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
    /// Board targets this fragment addresses (the device must be in it).
    pub board_targets: Vec<String>,
    pub semantics: PushSemantics,
    /// v0 contract: FLAT map of scalar settings only. Nested objects/arrays
    /// are refused — a denylisted key must not be hideable inside a nested
    /// value.
    pub config: BTreeMap<String, serde_json::Value>,
}

/// Why a device rejected a push (mapped to distinct HTTP statuses by the
/// REST handler).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyRejection {
    /// Malformed body / oversized / wrong profile / bad schema — HTTP 400.
    Malformed(String),
    /// Signature missing, not hex, or failing Ed25519 verification — HTTP 401.
    BadSignature(String),
    /// C2-F1: correctly signed but touching forbidden safety fields — HTTP 403.
    ForbiddenSafetyFields(String),
    /// Device's board_target not addressed — HTTP 409.
    NotAddressed(String),
}

impl std::fmt::Display for ApplyRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ApplyRejection::Malformed(m)
            | ApplyRejection::BadSignature(m)
            | ApplyRejection::ForbiddenSafetyFields(m)
            | ApplyRejection::NotAddressed(m) => f.write_str(m),
        }
    }
}

fn lower_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn decode_hex_fixed<const N: usize>(input: &str) -> Result<[u8; N], SimError> {
    if input.len() != N * 2 {
        return Err(SimError::OperatorKey(format!(
            "expected {} hex chars, got {}",
            N * 2,
            input.len()
        )));
    }
    let mut out = [0u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = (input.as_bytes().get(i * 2).copied().unwrap_or(0) as char).to_digit(16);
        let lo = (input.as_bytes().get(i * 2 + 1).copied().unwrap_or(0) as char).to_digit(16);
        match (hi, lo) {
            (Some(h), Some(l)) => *slot = ((h << 4) | l) as u8,
            _ => {
                return Err(SimError::OperatorKey(format!(
                    "invalid hex at char {}",
                    i * 2
                )))
            }
        }
    }
    Ok(out)
}

/// Parse the pinned operator public key (64 hex chars) for verification.
pub fn parse_operator_pubkey(hex: &str) -> Result<VerifyingKey, SimError> {
    let bytes = decode_hex_fixed::<32>(hex)?;
    VerifyingKey::from_bytes(&bytes).map_err(|e| SimError::OperatorKey(e.to_string()))
}

/// Full device-side gate for a raw push body: strict parse → profile →
/// signature → schema/product/targets → scalar-only values → C2-F1
/// denylist → board addressing.
///
/// Returns the accepted payload on success. Order matters for the negative
/// tests: denylist runs AFTER signature verification so that a
/// signed-but-forbidden push is distinguishable (403) from an unsigned
/// one (401) — an attacker must not learn denylist contents without a
/// valid signature, but the operator gets a precise loud error.
pub fn verify_signed_push(
    raw: &[u8],
    operator_key: &VerifyingKey,
    own_board_target: &str,
) -> Result<ConfigPushPayload, ApplyRejection> {
    if raw.is_empty() || raw.len() > MAX_CONFIG_PUSH_BYTES {
        return Err(ApplyRejection::Malformed(format!(
            "config push body is {} bytes; bound is {}",
            raw.len(),
            MAX_CONFIG_PUSH_BYTES
        )));
    }
    let envelope: SignedConfigPush = serde_json::from_slice(raw).map_err(|e| {
        ApplyRejection::Malformed(format!("malformed signed-config-push envelope: {e}"))
    })?;
    if envelope.profile != CONFIG_PUSH_PROFILE {
        return Err(ApplyRejection::Malformed(format!(
            "unsupported profile {:?}; expected {CONFIG_PUSH_PROFILE}",
            envelope.profile
        )));
    }
    if envelope.payload.is_empty() || envelope.signature.len() != 128 {
        return Err(ApplyRejection::BadSignature(
            "signature must be exactly 128 lowercase hex characters".to_string(),
        ));
    }
    let sig_bytes = decode_hex_fixed::<64>(&envelope.signature)
        .map_err(|e| ApplyRejection::BadSignature(format!("signature is not valid hex: {e}")))?;
    let signature = Signature::from_bytes(&sig_bytes);
    operator_key
        .verify(envelope.payload.as_bytes(), &signature)
        .map_err(|e| {
            ApplyRejection::BadSignature(format!("Ed25519 signature verification failed: {e}"))
        })?;
    // Signature is valid from here on — everything below is content policy.
    let payload: ConfigPushPayload = serde_json::from_str(&envelope.payload).map_err(|e| {
        ApplyRejection::Malformed(format!(
            "signed payload is malformed or has unknown/duplicate fields: {e}"
        ))
    })?;
    if payload.schema != CONFIG_PUSH_SCHEMA {
        return Err(ApplyRejection::Malformed(format!(
            "payload schema {} != {CONFIG_PUSH_SCHEMA}",
            payload.schema
        )));
    }
    if payload.product != "DCENT_OS" {
        return Err(ApplyRejection::Malformed(format!(
            "payload product {:?} is not DCENT_OS",
            payload.product
        )));
    }
    if payload.board_targets.is_empty() || payload.board_targets.len() > MAX_CONFIG_PUSH_TARGETS {
        return Err(ApplyRejection::Malformed(
            "payload must address 1..=64 board targets".to_string(),
        ));
    }
    // v0 scalar-only contract: denylist keys must not hide in nested values.
    for (key, value) in &payload.config {
        if !value.is_string() && !value.is_number() && !value.is_boolean() {
            return Err(ApplyRejection::Malformed(format!(
                "config value for {key:?} must be scalar (v0 flat-config contract; nested objects/arrays are refused)"
            )));
        }
        if key.trim().is_empty() {
            return Err(ApplyRejection::Malformed(
                "config keys must be non-empty".to_string(),
            ));
        }
    }
    // C2-F1: the independent device-side denylist wall. Runs on every
    // accepted-signature push; lists ALL offending keys.
    let denials = deny_config(payload.config.keys().map(String::as_str));
    if !denials.is_empty() {
        return Err(ApplyRejection::ForbiddenSafetyFields(format_denials(
            &denials,
        )));
    }
    if !payload.board_targets.iter().any(|t| t == own_board_target) {
        return Err(ApplyRejection::NotAddressed(format!(
            "push addresses {:?}; this device is {own_board_target:?}",
            payload.board_targets
        )));
    }
    Ok(payload)
}

/// Stable short fingerprint of an applied config (first 16 hex of sha256
/// over the canonical JSON encoding) — drift-report anchor.
pub fn config_fingerprint(config: &BTreeMap<String, serde_json::Value>) -> String {
    use sha2::{Digest, Sha256};
    let canonical = serde_json::to_string(config).unwrap_or_default();
    let digest = Sha256::digest(canonical.as_bytes());
    lower_hex(&digest.iter().take(8).copied().collect::<Vec<u8>>())
}

// ---------------------------------------------------------------------------
// Phase B (E4 §1.3): certificate PEM bodies + the CRL envelope, device side
// ---------------------------------------------------------------------------

/// Decode all PEM blocks with `label` from a PEM document (base64 via the
/// locked `base64` crate; no PEM dep).
pub fn pem_decode_all(label: &str, pem: &str) -> Result<Vec<Vec<u8>>, SimError> {
    use base64::Engine as _;
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut out = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find(&begin) {
        let after = &rest[start + begin.len()..];
        let Some(stop) = after.find(&end) else {
            return Err(SimError::Config(format!(
                "PEM block BEGIN {label} without END"
            )));
        };
        let body: String = after[..stop].chars().filter(|c| !c.is_whitespace()).collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(body.as_bytes())
            .map_err(|e| SimError::Config(format!("PEM body is not base64: {e}")))?;
        out.push(der);
        rest = &after[stop + end.len()..];
    }
    if out.is_empty() {
        return Err(SimError::Config(format!("no PEM {label} blocks found")));
    }
    Ok(out)
}

/// The device leaf certificate (single CERTIFICATE block, strict).
pub fn pem_decode_cert(pem: &str) -> Result<Vec<u8>, SimError> {
    let mut blocks = pem_decode_all("CERTIFICATE", pem)?;
    if blocks.len() != 1 {
        return Err(SimError::Config(
            "leaf cert_pem must carry exactly one CERTIFICATE block".to_string(),
        ));
    }
    Ok(blocks.remove(0))
}

/// The issuing chain (intermediate + root, exactly two, in order).
pub fn pem_decode_chain(pem: &str) -> Result<Vec<Vec<u8>>, SimError> {
    let blocks = pem_decode_all("CERTIFICATE", pem)?;
    if blocks.len() != 2 {
        return Err(SimError::Config(
            "chain_pem must carry exactly the intermediate + root".to_string(),
        ));
    }
    Ok(blocks)
}

/// Wire profile of the fleet CRL (frozen; mirrors the controller's crl.rs).
pub const CRL_PROFILE: &str = "dcentos.fleet-crl/v1";

/// The signed CRL envelope shape (strict; device-side copy).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedCrlEnvelope {
    pub profile: String,
    pub payload: String,
    pub signature: String,
}

/// The CRL payload shape (strict; device-side copy).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CrlPayloadShape {
    pub schema: u8,
    pub intermediate_id: String,
    pub revoked_serials: Vec<String>,
    pub counter: u64,
    pub issued_unix: u64,
}

/// Device-side CRL gate (E4 §1.3 step 5): strict envelope + payload shape,
/// profile/schema/canonical-serial checks, AND the Ed25519 signature under
/// the issuing INTERMEDIATE key (the device holds it from the verified
/// chain). Counter monotonicity against a previously accepted counter is
/// the caller's (single-source) state check.
pub fn verify_crl_shape(
    raw: &str,
    intermediate_pubkey: &VerifyingKey,
) -> Result<CrlPayloadShape, String> {
    if raw.len() > 64 * 1024 {
        return Err("CRL body exceeds bound".into());
    }
    let envelope: SignedCrlEnvelope =
        serde_json::from_str(raw).map_err(|e| format!("malformed CRL envelope: {e}"))?;
    if envelope.profile != CRL_PROFILE {
        return Err(format!("unsupported CRL profile {:?}", envelope.profile));
    }
    if envelope.payload.is_empty() || envelope.signature.len() != 128 {
        return Err("CRL signature must be 128 lowercase hex chars".into());
    }
    let mut sig_bytes = [0u8; 64];
    for (i, slot) in sig_bytes.iter_mut().enumerate() {
        let hi = (envelope.signature.as_bytes().get(i * 2).copied().unwrap_or(0) as char)
            .to_digit(16)
            .ok_or("CRL signature is not hex")?;
        let lo = (envelope.signature.as_bytes().get(i * 2 + 1).copied().unwrap_or(0) as char)
            .to_digit(16)
            .ok_or("CRL signature is not hex")?;
        *slot = ((hi << 4) | lo) as u8;
    }
    intermediate_pubkey
        .verify(
            envelope.payload.as_bytes(),
            &Signature::from_bytes(&sig_bytes),
        )
        .map_err(|_| "CRL signature invalid under the fleet intermediate key".to_string())?;
    let payload: CrlPayloadShape = serde_json::from_str(&envelope.payload)
        .map_err(|e| format!("signed CRL payload malformed: {e}"))?;
    if payload.schema != 1 {
        return Err("CRL payload schema mismatch".into());
    }
    if payload.intermediate_id.len() != 40
        || !payload
            .intermediate_id
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    {
        return Err("CRL intermediate_id must be 40 lowercase hex chars".into());
    }
    for s in &payload.revoked_serials {
        if s.is_empty()
            || s.len() > 26
            || !s.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        {
            return Err(format!("revoked serial {s:?} is not canonical lowercase hex"));
        }
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn operator() -> (SigningKey, VerifyingKey) {
        // Test-only key derived in-test; never printed, never committed.
        let seed: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(3));
        let sk = SigningKey::from_bytes(&seed);
        let vk = VerifyingKey::from(&sk);
        (sk, vk)
    }

    fn envelope_for(sk: &SigningKey, payload: &ConfigPushPayload) -> Vec<u8> {
        let payload_str = serde_json::to_string(payload).expect("payload serializes");
        let sig = sk.sign(payload_str.as_bytes());
        let env = SignedConfigPush {
            profile: CONFIG_PUSH_PROFILE.to_string(),
            payload: payload_str,
            signature: lower_hex(&sig.to_bytes()),
        };
        serde_json::to_vec(&env).expect("envelope serializes")
    }

    fn safe_payload() -> ConfigPushPayload {
        let mut config = BTreeMap::new();
        config.insert(
            "pool_url".to_string(),
            serde_json::json!("stratum+tcp://t.local:3333"),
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

    #[test]
    fn valid_signed_safe_push_is_accepted() {
        let (sk, vk) = operator();
        let raw = envelope_for(&sk, &safe_payload());
        let accepted = verify_signed_push(&raw, &vk, "am1-s9");
        assert!(accepted.is_ok());
    }

    #[test]
    fn tampered_payload_is_rejected_as_bad_signature() {
        let (sk, vk) = operator();
        let raw = envelope_for(&sk, &safe_payload());
        // Classic tamper: keep the original signature, swap the payload
        // string for different content. The signature covers the exact
        // payload bytes, so verification MUST fail.
        let mut envelope: SignedConfigPush = serde_json::from_slice(&raw).expect("envelope parses");
        let mut other = safe_payload();
        other
            .config
            .insert("pool_user".to_string(), serde_json::json!("evil-worker"));
        envelope.payload = serde_json::to_string(&other).expect("payload ser");
        let tampered = serde_json::to_vec(&envelope).expect("envelope ser");
        match verify_signed_push(&tampered, &vk, "am1-s9") {
            Err(ApplyRejection::BadSignature(_)) => {}
            other_rej => panic!("expected BadSignature, got {other_rej:?}"),
        }
    }

    #[test]
    fn wrong_operator_key_is_rejected_as_bad_signature() {
        let (sk, _) = operator();
        let (_, other_vk) = {
            let seed: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(13));
            let sk2 = SigningKey::from_bytes(&seed);
            let vk2 = VerifyingKey::from(&sk2);
            (sk2, vk2)
        };
        let raw = envelope_for(&sk, &safe_payload());
        assert!(matches!(
            verify_signed_push(&raw, &other_vk, "am1-s9"),
            Err(ApplyRejection::BadSignature(_))
        ));
    }

    #[test]
    fn signed_but_forbidden_field_is_rejected_with_loud_c2f1_error() {
        let (sk, vk) = operator();
        let mut payload = safe_payload();
        payload
            .config
            .insert("voltage_actuation".to_string(), serde_json::json!(true));
        let raw = envelope_for(&sk, &payload);
        match verify_signed_push(&raw, &vk, "am1-s9") {
            Err(ApplyRejection::ForbiddenSafetyFields(msg)) => {
                assert!(msg.contains("C2-F1"));
                assert!(msg.contains("voltage_actuation"));
            }
            other => panic!("expected ForbiddenSafetyFields, got {other:?}"),
        }
    }

    #[test]
    fn every_denylist_entry_alone_is_rejected_when_correctly_signed() {
        // The exhaustive device-side negative sweep (C2-F1 mandatory test,
        // executed over the WHOLE const, not samples).
        let (sk, vk) = operator();
        for field in crate::denylist::DEVICE_SAFETY_DENYLIST {
            let mut payload = safe_payload();
            payload
                .config
                .insert((*field).to_string(), serde_json::json!(true));
            let raw = envelope_for(&sk, &payload);
            match verify_signed_push(&raw, &vk, "am1-s9") {
                Err(ApplyRejection::ForbiddenSafetyFields(msg)) => {
                    assert!(msg.contains(*field), "{field} must be named in the error");
                }
                other => panic!("denylist field {field} was NOT rejected: {other:?}"),
            }
        }
    }

    #[test]
    fn nested_value_cannot_smuggle_a_forbidden_field() {
        let (sk, vk) = operator();
        let mut payload = safe_payload();
        payload.config.insert(
            "profile_x".to_string(),
            serde_json::json!({"voltage_actuation": true}),
        );
        let raw = envelope_for(&sk, &payload);
        assert!(matches!(
            verify_signed_push(&raw, &vk, "am1-s9"),
            Err(ApplyRejection::Malformed(_))
        ));
    }

    #[test]
    fn foreign_board_target_is_not_addressed() {
        let (sk, vk) = operator();
        let raw = envelope_for(&sk, &safe_payload());
        assert!(matches!(
            verify_signed_push(&raw, &vk, "am3-s21"),
            Err(ApplyRejection::NotAddressed(_))
        ));
    }

    #[test]
    fn duplicate_json_field_is_rejected_by_strict_parse() {
        let (sk, vk) = operator();
        let raw = envelope_for(&sk, &safe_payload());
        let mut text = String::from_utf8(raw).expect("utf8");
        // Inject a duplicate "profile" key into the envelope object.
        text = text.replacen("\"signature\"", "\"profile\":\"other\",\"signature\"", 1);
        let tampered = text.into_bytes();
        assert!(matches!(
            verify_signed_push(&tampered, &vk, "am1-s9"),
            Err(ApplyRejection::Malformed(_))
        ));
    }

    #[test]
    fn fingerprint_is_stable_and_input_sensitive() {
        let mut a = BTreeMap::new();
        a.insert("pool_url".to_string(), serde_json::json!("x"));
        let b = {
            let mut b = a.clone();
            b.insert("pool_url".to_string(), serde_json::json!("y"));
            b
        };
        assert_eq!(config_fingerprint(&a), config_fingerprint(&a.clone()));
        assert_ne!(config_fingerprint(&a), config_fingerprint(&b));
    }
}

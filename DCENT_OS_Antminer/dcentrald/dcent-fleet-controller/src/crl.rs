//! `dcentos.fleet-crl/v1` — fleet certificate revocation list.
//!
//! DESIGN DECISION (E4-D §1.4, frozen): rustls 0.23 has NO handshake-layer
//! CRL checking, so revocation is enforced at the APPLICATION layer — the
//! controller decision layer ([`crate::enroll::CertGate`], consulted before
//! every device op: push fan-out, upgrade dispatch, enrollment issuance)
//! and the device enroll/renew paths. This is documented, not hidden.
//!
//! Envelope shape (same signed-document philosophy as the config push and
//! the channel feed): `{profile, payload, signature}` where `payload` is
//! the exact UTF-8 string covered by the 128-hex Ed25519 signature of the
//! PER-FLEET INTERMEDIATE key (the CA that minted the leafs being revoked).
//!
//! Counter is monotonic per intermediate: a device or controller that has
//! seen counter N refuses counter <= N (replay/stale-CRL protection).

use crate::error::FleetError;
use crate::sign::{lower_hex, SignatureVerifier};
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Wire profile identifier (frozen contract).
pub const CRL_PROFILE: &str = "dcentos.fleet-crl/v1";
/// Payload schema version.
pub const CRL_SCHEMA: u8 = 1;
/// Hard input bound.
pub const MAX_CRL_BYTES: usize = 64 * 1024;

/// Outer signed envelope. Strict: unknown/duplicate fields refused.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedCrl {
    pub profile: String,
    pub payload: String,
    /// 128 lowercase hex chars: Ed25519 by the intermediate key.
    pub signature: String,
}

/// The signed CRL payload. Strict struct.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CrlPayload {
    pub schema: u8,
    /// SKI (hex) of the intermediate whose leafs are revoked — binds the
    /// CRL to exactly one issuing CA.
    pub intermediate_id: String,
    /// Revoked leaf serials (lowercase hex, canonical parse form).
    pub revoked_serials: Vec<String>,
    /// Monotonic per intermediate (replay protection).
    pub counter: u64,
    pub issued_unix: u64,
}

/// Compose + sign a CRL with the intermediate key (controller host op).
pub fn compose_crl(payload: CrlPayload, intermediate_key: &SigningKey) -> Result<SignedCrl, FleetError> {
    if payload.schema != CRL_SCHEMA {
        return Err(FleetError::Verification(format!(
            "CRL schema {} != {CRL_SCHEMA}",
            payload.schema
        )));
    }
    if payload.intermediate_id.len() != 40 || !payload.intermediate_id.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()) {
        return Err(FleetError::Verification(
            "intermediate_id must be 40 lowercase hex chars (SKI)".into(),
        ));
    }
    for s in &payload.revoked_serials {
        if s.is_empty() || s.len() > 26 || !s.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()) {
            return Err(FleetError::Verification(format!(
                "revoked serial {s:?} is not canonical lowercase hex"
            )));
        }
    }
    let payload_str = serde_json::to_string(&payload)
        .map_err(|e| FleetError::Verification(format!("CRL serialize: {e}")))?;
    let sig = intermediate_key.sign(payload_str.as_bytes());
    Ok(SignedCrl {
        profile: CRL_PROFILE.to_string(),
        payload: payload_str,
        signature: lower_hex(&sig.to_bytes()),
    })
}

/// Verify a raw CRL envelope against the intermediate's verifier and
/// enforce profile, schema, canonical serials and shape. Does NOT decide
/// monotonicity — pair with [`CrlState`] for that.
pub fn verify_crl(raw: &[u8], verifier: &dyn SignatureVerifier) -> Result<CrlPayload, FleetError> {
    if raw.is_empty() || raw.len() > MAX_CRL_BYTES {
        return Err(FleetError::Verification(format!(
            "CRL body is {} bytes; bound is {MAX_CRL_BYTES}",
            raw.len()
        )));
    }
    let envelope: SignedCrl = serde_json::from_slice(raw).map_err(|e| {
        FleetError::Verification(format!("malformed CRL envelope (unknown/duplicate fields?): {e}"))
    })?;
    if envelope.profile != CRL_PROFILE {
        return Err(FleetError::Verification(format!(
            "unsupported profile {:?}; expected {CRL_PROFILE}",
            envelope.profile
        )));
    }
    if envelope.payload.is_empty() || envelope.signature.len() != 128 {
        return Err(FleetError::Verification(
            "CRL signature must be exactly 128 lowercase hex characters".to_string(),
        ));
    }
    verifier.verify_hex_signature(envelope.payload.as_bytes(), &envelope.signature)?;
    let payload: CrlPayload = serde_json::from_str(&envelope.payload).map_err(|e| {
        FleetError::Verification(format!("signed CRL payload malformed: {e}"))
    })?;
    if payload.schema != CRL_SCHEMA {
        return Err(FleetError::Verification("CRL payload schema mismatch".into()));
    }
    if payload.intermediate_id.len() != 40 {
        return Err(FleetError::Verification("CRL intermediate_id malformed".into()));
    }
    Ok(payload)
}

/// Per-intermediate CRL acceptance state (monotonic counter tracking).
#[derive(Debug, Default, Clone)]
pub struct CrlState {
    last_counter: Option<u64>,
    last_issued_unix: u64,
    revoked: std::collections::BTreeSet<String>,
}

impl CrlState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Accept a verified payload: counter MUST strictly increase (regression
    /// or replay = refused, loud); issued_unix MUST NOT go backwards.
    pub fn accept(&mut self, payload: &CrlPayload) -> Result<(), FleetError> {
        if let Some(last) = self.last_counter {
            if payload.counter <= last {
                return Err(FleetError::Verification(format!(
                    "CRL counter regression refused: got {}, last accepted {}",
                    payload.counter, last
                )));
            }
        }
        if payload.issued_unix + 1 < self.last_issued_unix {
            return Err(FleetError::Verification(
                "CRL issued_unix went backwards".into(),
            ));
        }
        self.last_counter = Some(payload.counter);
        self.last_issued_unix = payload.issued_unix;
        self.revoked = payload.revoked_serials.iter().cloned().collect();
        Ok(())
    }

    pub fn is_revoked(&self, serial_hex: &str) -> bool {
        self.revoked.contains(serial_hex)
    }

    pub fn revoked_count(&self) -> usize {
        self.revoked.len()
    }

    pub fn last_counter(&self) -> Option<u64> {
        self.last_counter
    }
}

impl CrlPayload {
    /// Digest anchor for logs (safe: public data).
    pub fn sha256_hex(&self) -> String {
        let digest = Sha256::digest(self.revoked_serials.join(",").as_bytes());
        lower_hex(&digest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign::OperatorSigner;

    fn signer() -> OperatorSigner {
        OperatorSigner::from_seed([0x51; 32])
    }

    fn payload(counter: u64, serials: &[&str]) -> CrlPayload {
        CrlPayload {
            schema: CRL_SCHEMA,
            intermediate_id: "ab".repeat(20),
            revoked_serials: serials.iter().map(|s| s.to_string()).collect(),
            counter,
            issued_unix: 1_760_000_000,
        }
    }

    #[test]
    fn compose_verify_round_trip() {
        let signer = signer();
        let crl = compose_crl(payload(3, &["0a0b"]), signer.signing_key()).expect("compose");
        let raw = serde_json::to_vec(&crl).expect("ser");
        let out = verify_crl(&raw, &signer.verifier()).expect("verify");
        assert_eq!(out.counter, 3);
        assert_eq!(out.revoked_serials, vec!["0a0b".to_string()]);
    }

    #[test]
    fn tampered_crl_is_rejected() {
        let signer = signer();
        let mut crl = compose_crl(payload(1, &["0a"]), signer.signing_key()).expect("compose");
        crl.payload = crl.payload.replace("\"counter\":1", "\"counter\":2");
        let raw = serde_json::to_vec(&crl).expect("ser");
        assert!(verify_crl(&raw, &signer.verifier()).is_err());
    }

    #[test]
    fn foreign_key_crl_is_rejected() {
        let signer = signer();
        let other = OperatorSigner::from_seed([0x77; 32]);
        let crl = compose_crl(payload(1, &[]), signer.signing_key()).expect("compose");
        let raw = serde_json::to_vec(&crl).expect("ser");
        assert!(verify_crl(&raw, &other.verifier()).is_err());
    }

    #[test]
    fn counter_regression_is_refused() {
        let mut state = CrlState::new();
        state.accept(&payload(5, &["aa"])).expect("first accept");
        assert!(state.is_revoked("aa"));
        assert!(state.accept(&payload(5, &["aa"])).is_err(), "replay refused");
        assert!(state.accept(&payload(4, &[])).is_err(), "regression refused");
        state.accept(&payload(6, &[])).expect("advance accepted");
        // New CRL REPLACES the set (latest wins — CRLs are snapshots).
        assert!(!state.is_revoked("aa"));
    }

    #[test]
    fn uppercase_or_malformed_serials_are_refused_at_compose() {
        let signer = signer();
        assert!(compose_crl(payload(1, &["0A0B"]), signer.signing_key()).is_err());
        assert!(compose_crl(payload(1, &["zz"]), signer.signing_key()).is_err());
        let mut bad_id = payload(1, &[]);
        bad_id.intermediate_id = "XYZ".into();
        assert!(compose_crl(bad_id, signer.signing_key()).is_err());
    }

    #[test]
    fn strict_envelope_rejects_unknown_fields() {
        let signer = signer();
        let crl = compose_crl(payload(1, &[]), signer.signing_key()).expect("compose");
        let mut text = serde_json::to_string(&crl).expect("ser");
        text = text.replacen("\"signature\"", "\"extra\":1,\"signature\"", 1);
        assert!(verify_crl(text.as_bytes(), &signer.verifier()).is_err());
    }
}

//! Operator signing + signature verification for the signed-config-push
//! channel.
//!
//! Precedents reused (no new trust machinery invented):
//! - envelope signature layout: `dcent-schema`'s `dcentos.signed-channel-feed/v1`
//!   (`projects/dcent-schema/src/update.rs`) — Ed25519 over the exact UTF-8
//!   payload bytes, 128 lowercase hex chars;
//! - per-device/owner secrets hygiene: `dcentrald-bridge`'s HMAC `UnitSecret`
//!   (`dcentrald-bridge/src/crypto.rs`) — key material never printed,
//!   redacted `Debug`.
//!
//! The controller is the fleet push authority: it holds the OPERATOR
//! signing key (v0: supplied explicitly by the operator host; Phase B: a
//! proper key store + the mTLS enrollment ceremony from wave1/a4 §3.3).

use crate::error::FleetError;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

/// Abstraction over signature verification so tests (and future
/// alternative trust roots) can plug verifiers without touching the
/// envelope contract.
pub trait SignatureVerifier: Send + Sync {
    /// The verifier's public key as 64 lowercase hex chars (identity
    /// fingerprint anchor; safe to log).
    fn public_key_hex(&self) -> String;
    /// Verify `message` against a 128-hex-char Ed25519 signature.
    fn verify_hex_signature(&self, message: &[u8], signature_hex: &str) -> Result<(), FleetError>;
}

/// Ed25519 verifier over an operator public key (verify-only; no secret).
#[derive(Debug, Clone)]
pub struct Ed25519Verifier {
    verifying_key: VerifyingKey,
    public_key_hex: String,
}

impl Ed25519Verifier {
    /// Build from 64 lowercase/uppercase hex chars.
    pub fn from_public_key_hex(hex: &str) -> Result<Self, FleetError> {
        let bytes = decode_hex_32(hex)?;
        let verifying_key =
            VerifyingKey::from_bytes(&bytes).map_err(|e| FleetError::OperatorKey(e.to_string()))?;
        Ok(Self::from_verifying_key(verifying_key))
    }

    /// Build from an already-parsed key (infallible; used by the fleet-CA
    /// CRL verifier seam).
    pub(crate) fn from_verifying_key(verifying_key: VerifyingKey) -> Self {
        Self {
            public_key_hex: lower_hex(&verifying_key.to_bytes()),
            verifying_key,
        }
    }
}

impl SignatureVerifier for Ed25519Verifier {
    fn public_key_hex(&self) -> String {
        self.public_key_hex.clone()
    }

    fn verify_hex_signature(&self, message: &[u8], signature_hex: &str) -> Result<(), FleetError> {
        let sig = decode_hex_64(signature_hex).map_err(|e| {
            FleetError::Verification(format!("signature is not 128 hex chars: {e}"))
        })?;
        let signature = Signature::try_from(sig.as_slice())
            .map_err(|e| FleetError::Verification(format!("invalid signature bytes: {e}")))?;
        self.verifying_key
            .verify(message, &signature)
            .map_err(|e| FleetError::Verification(format!("Ed25519 verification failed: {e}")))
    }
}

/// The operator's push-signing key. Key material is never printed: the
/// `Debug` impl is redacted (bridge `UnitSecret` precedent).
pub struct OperatorSigner {
    signing_key: SigningKey,
    public_key_hex: String,
}

impl std::fmt::Debug for OperatorSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OperatorSigner(<redacted ed25519 key>)")
    }
}

impl OperatorSigner {
    /// Build from a 32-byte seed. The seed must come from the operator's
    /// protected store — this is the ONE place key material enters.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&seed);
        let public_key_hex = lower_hex(&VerifyingKey::from(&signing_key).to_bytes());
        Self {
            signing_key,
            public_key_hex,
        }
    }

    /// Public half as 64 lowercase hex chars (safe to log / fingerprint).
    pub fn public_key_hex(&self) -> &str {
        &self.public_key_hex
    }

    /// Crate-internal signing key access for this crate's own
    /// `#[cfg(test)]` users (CRL composition + fleet-CA leaf minting
    /// tests); never exposed outside it, never used by production code —
    /// runtime signing goes through [`OperatorSigner::sign_hex`].
    #[cfg(test)]
    pub(crate) fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    /// Sign `message`, returning the 128-lowercase-hex signature.
    pub fn sign_hex(&self, message: &[u8]) -> String {
        lower_hex(&self.signing_key.sign(message).to_bytes())
    }

    /// The matching verifier (for the controller's own verify-self-check).
    pub fn verifier(&self) -> Ed25519Verifier {
        Ed25519Verifier {
            verifying_key: VerifyingKey::from(&self.signing_key),
            public_key_hex: self.public_key_hex.clone(),
        }
    }
}

pub(crate) fn lower_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn decode_hex_bytes(input: &str, expected_len: usize) -> Result<Vec<u8>, String> {
    if input.len() != expected_len * 2 {
        return Err(format!(
            "expected {} hex chars for {} bytes, got {}",
            expected_len * 2,
            expected_len,
            input.len()
        ));
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(expected_len);
    for (i, pair) in bytes.chunks(2).enumerate() {
        let hi = pair.first().and_then(|b| (*b as char).to_digit(16));
        let lo = pair.get(1).and_then(|b| (*b as char).to_digit(16));
        match (hi, lo) {
            (Some(h), Some(l)) => out.push(((h << 4) | l) as u8),
            _ => return Err(format!("invalid hex at char {}", i * 2)),
        }
    }
    Ok(out)
}

fn decode_hex_32(input: &str) -> Result<[u8; 32], FleetError> {
    let v = decode_hex_bytes(input, 32).map_err(FleetError::OperatorKey)?;
    let arr: [u8; 32] = v
        .try_into()
        .map_err(|_| FleetError::OperatorKey("32-byte conversion".into()))?;
    Ok(arr)
}

fn decode_hex_64(input: &str) -> Result<Vec<u8>, String> {
    decode_hex_bytes(input, 64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signer_debug_never_leaks_key_material() {
        let signer = OperatorSigner::from_seed([7u8; 32]);
        let dbg = format!("{signer:?}");
        assert!(dbg.contains("redacted"));
        assert!(!dbg.contains("public"));
    }

    #[test]
    fn sign_then_verify_round_trips() {
        let signer = OperatorSigner::from_seed([9u8; 32]);
        let verifier = signer.verifier();
        let sig = signer.sign_hex(b"payload bytes");
        assert_eq!(sig.len(), 128);
        assert!(verifier
            .verify_hex_signature(b"payload bytes", &sig)
            .is_ok());
        assert!(verifier
            .verify_hex_signature(b"other payload bytes", &sig)
            .is_err());
    }

    #[test]
    fn verifier_rejects_wrong_length_hex() {
        let signer = OperatorSigner::from_seed([3u8; 32]);
        let verifier = signer.verifier();
        assert!(verifier
            .verify_hex_signature(b"m", &"0".repeat(126))
            .is_err());
        assert!(verifier
            .verify_hex_signature(b"m", &"z".repeat(128))
            .is_err());
    }

    #[test]
    fn public_key_hex_is_stable_and_fingerprintable() {
        let a = OperatorSigner::from_seed([1u8; 32]);
        let b = OperatorSigner::from_seed([2u8; 32]);
        assert_eq!(a.public_key_hex().len(), 64);
        assert_ne!(a.public_key_hex(), b.public_key_hex());
        let v = Ed25519Verifier::from_public_key_hex(a.public_key_hex()).expect("verifier");
        assert_eq!(v.public_key_hex(), a.public_key_hex());
    }
}

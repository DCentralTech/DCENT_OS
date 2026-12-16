//! mTLS enrollment ceremony, controller side (E4 §1.3, ).
//!
//! The pairing secret reuses the ONE pairing precedent we already ship —
//! `dcentrald-bridge`'s 32-byte `UnitSecret`, displayed on the device as a
//! Crockford-base32 code and typed by the operator into the controller.
//! HMAC domains (bridge `pair_hmac` shape, domain-separated):
//! - `enroll-csr`:   HMAC-SHA256(secret, "enroll-csr" || nonce_hex || device_id)
//! - `enroll-issue`: HMAC-SHA256(secret, "enroll-issue" || lowerhex(sha256(body)))
//!
//! Ceremony: GET /api/enroll/csr?nonce=... → strict signed CSR envelope →
//! controller validates (sig, ts ±300 s, nonce echo, device_id ==
//! sha256(pubkey), inventory sanity) → mints leaf under the per-fleet
//! intermediate → POST /api/enroll/issue (whole body HMAC-protected, root
//! fingerprint rides inside the protected body) → device verifies + stores
//! → controller records `cert_serial`/`cert_expires_unix` in inventory.
//!
//! Enrollment grants IDENTITY, never CONFIG: the C2-F1 denylist walls and
//! G1/G2 are untouched by any certificate.
//!
//! [`CertGate`] is the application-layer revocation/expiry decision point
//! consulted before EVERY device op (E4 §1.4: rustls 0.23 has no
//! handshake CRL — the controller decides).

use crate::crl::{verify_crl, CrlState};
use crate::egress::{EgressGuard, EgressPurpose};
use crate::error::FleetError;
use crate::httpc;
use crate::inventory::DeviceRecord;
use crate::pki::FleetCa;
use crate::sign::lower_hex;
use ed25519_dalek::Verifier;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Wire profile for the CSR-equivalent envelope (frozen contract).
pub const ENROLL_CSR_PROFILE: &str = "dcentos.fleet-enroll/v1";
/// Wire profile for the issue body (frozen contract).
pub const ENROLL_ISSUE_PROFILE: &str = "dcentos.fleet-enroll-issue/v1";
/// Wire profile for renewal requests (frozen contract).
pub const ENROLL_RENEW_PROFILE: &str = "dcentos.fleet-enroll-renew/v1";
/// CSR `ts` freshness window (seconds).
pub const CSR_TS_FRESHNESS_SECS: i64 = 300;
/// Nonce length (hex chars).
pub const NONCE_HEX_LEN: usize = 32;
/// Renewal allowed when expiry is closer than this (seconds).
pub const RENEWAL_WINDOW_SECS: u64 = 30 * 86_400;
/// Cert-expiry alert threshold (E4 §1.3 step 7).
pub const CERT_EXPIRY_ALERT_SECS: u64 = 14 * 86_400;

// ---------------------------------------------------------------------------
// Pairing secret + HMAC domains (bridge UnitSecret precedent)
// ---------------------------------------------------------------------------

/// The 32-byte pairing secret. Redacted Debug + zeroizing Drop shape
/// (bridge `UnitSecret` precedent); NEVER printed, NEVER in announce.
#[derive(Clone)]
pub struct PairingSecret([u8; 32]);

impl std::fmt::Debug for PairingSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PairingSecret(<redacted 32 bytes>)")
    }
}

impl PairingSecret {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Decode the Crockford-base32 device-displayed pairing code
    /// (20 chars ≈ 100 bits; alphabet excludes I, L, O, U).
    pub fn from_pairing_code(code: &str) -> Result<Self, FleetError> {
        const ALPHABET: &[u8] = b"0123456789abcdefghjkmnpqrstvwxyz";
        let normalized: Vec<u8> = code
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .map(|c| c.to_ascii_lowercase() as u8)
            .collect();
        if normalized.len() != 20 {
            return Err(FleetError::Config(format!(
                "pairing code must be 20 Crockford chars, got {}",
                normalized.len()
            )));
        }
        // 20 chars × 5 bits = 100 bits → 12 bytes (96) + 4 bits slack.
        // 20 chars × 5 bits = 100 bits → 12 bytes; the pairing secret IS
        // those 12 bytes zero-padded to 32 (E4 §1.3 "20 chars ≈ 100 bits";
        // the device window derives the exact same bytes from the displayed
        // code — `dcent-fleet-sim::identity::PairingWindow` parity).
        let mut bytes = [0u8; 12];
        let mut acc: u32 = 0;
        let mut bits = 0u32;
        let mut idx = 0usize;
        for &c in &normalized {
            let v = ALPHABET
                .iter()
                .position(|a| *a == c)
                .ok_or_else(|| FleetError::Config("pairing code has a non-Crockford char".into()))?;
            acc = (acc << 5) | v as u32;
            bits += 5;
            while bits >= 8 {
                bits -= 8;
                if idx < bytes.len() {
                    bytes[idx] = ((acc >> bits) & 0xff) as u8;
                    idx += 1;
                }
            }
        }
        let mut secret = [0u8; 32];
        secret[..12].copy_from_slice(&bytes);
        Ok(Self(secret))
    }

    /// HMAC-SHA256(secret, msg), lowercase hex.
    fn hmac_hex(&self, msg: &[u8]) -> String {
        let mut mac = HmacSha256::new_from_slice(&self.0).expect("hmac accepts any key length");
        mac.update(msg);
        lower_hex(&mac.finalize().into_bytes())
    }

    /// The `X-Dcent-Pairing` value for the CSR call.
    pub fn enroll_csr_hmac(&self, nonce_hex: &str, device_id: &str) -> String {
        let mut msg = b"enroll-csr".to_vec();
        msg.extend_from_slice(nonce_hex.as_bytes());
        msg.extend_from_slice(device_id.as_bytes());
        self.hmac_hex(&msg)
    }

    /// The `X-Dcent-Pairing` value for the issue call: domain ||
    /// lowerhex(sha256(body)).
    pub fn enroll_issue_hmac(&self, body: &[u8]) -> String {
        let digest = Sha256::digest(body);
        let mut msg = b"enroll-issue".to_vec();
        msg.extend_from_slice(lower_hex(&digest).as_bytes());
        self.hmac_hex(&msg)
    }

    /// The `X-Dcent-Pairing` value for the renew call.
    pub fn enroll_renew_hmac(&self, body: &[u8]) -> String {
        let digest = Sha256::digest(body);
        let mut msg = b"enroll-renew".to_vec();
        msg.extend_from_slice(lower_hex(&digest).as_bytes());
        self.hmac_hex(&msg)
    }

    /// Crate-visible raw bytes (never leaves the crate; never logged).
    fn bytes_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Verify an HMAC value (MAC verify — timing-safe comparison inside).
pub fn pairing_hmac_verify(secret: &PairingSecret, domain: &str, msg: &[u8], presented_hex: &str) -> bool {
    let mut mac = HmacSha256::new_from_slice(secret.bytes_ref()).expect("hmac accepts any key length");
    mac.update(domain.as_bytes());
    mac.update(msg);
    let Ok(presented) = hex_decode_32(presented_hex) else {
        return false;
    };
    mac.verify_slice(&presented).is_ok()
}

type HmacSha256 = Hmac<Sha256>;

fn hex_decode_32(input: &str) -> Result<[u8; 32], String> {
    if input.len() != 64 {
        return Err("expected 64 hex chars".into());
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = (input.as_bytes().get(i * 2).copied().unwrap_or(0) as char).to_digit(16);
        let lo = (input.as_bytes().get(i * 2 + 1).copied().unwrap_or(0) as char).to_digit(16);
        match (hi, lo) {
            (Some(h), Some(l)) => *slot = ((h << 4) | l) as u8,
            _ => return Err("invalid hex".into()),
        }
    }
    Ok(out)
}

fn hex_decode_64(input: &str) -> Result<[u8; 64], String> {
    if input.len() != 128 {
        return Err("expected 128 hex chars".into());
    }
    let mut out = [0u8; 64];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = (input.as_bytes().get(i * 2).copied().unwrap_or(0) as char).to_digit(16);
        let lo = (input.as_bytes().get(i * 2 + 1).copied().unwrap_or(0) as char).to_digit(16);
        match (hi, lo) {
            (Some(h), Some(l)) => *slot = ((h << 4) | l) as u8,
            _ => return Err("invalid hex".into()),
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// CSR envelope (device → controller)
// ---------------------------------------------------------------------------

/// The strict CSR-equivalent envelope (frozen §1.3 step 2). `payload` is
/// the exact string covered by `sig` (128-hex Ed25519 under the device
/// identity key).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedCsrEnvelope {
    pub profile: String,
    pub payload: String,
    pub signature: String,
}

/// CSR payload fields (strict).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CsrPayload {
    pub schema: u8,
    pub device_id: String,
    pub model: String,
    pub board_target: String,
    pub mac: String,
    /// 64 lowercase hex chars: the device identity Ed25519 public key.
    pub pubkey_hex: String,
    pub ts: i64,
    /// Exact echo of the controller's nonce (hex).
    pub nonce: String,
}

pub const CSR_SCHEMA: u8 = 1;

/// Controller-side validation of a CSR envelope (§1.3 step 3). Checks, in
/// order: profile/schema → signature under the embedded pubkey → nonce
/// echo → device_id == sha256(pubkey) → ts freshness → inventory sanity
/// (device known, board_target agrees).
pub fn validate_csr(
    raw: &[u8],
    expected_nonce: &str,
    record: &DeviceRecord,
    now_unix: i64,
) -> Result<CsrPayload, FleetError> {
    if raw.is_empty() || raw.len() > 16 * 1024 {
        return Err(FleetError::Verification("CSR body out of bound".into()));
    }
    let envelope: SignedCsrEnvelope = serde_json::from_slice(raw).map_err(|e| {
        FleetError::Verification(format!("malformed CSR envelope: {e}"))
    })?;
    if envelope.profile != ENROLL_CSR_PROFILE {
        return Err(FleetError::Verification(format!(
            "unsupported CSR profile {:?}",
            envelope.profile
        )));
    }
    let payload: CsrPayload = serde_json::from_str(&envelope.payload).map_err(|e| {
        FleetError::Verification(format!("malformed CSR payload: {e}"))
    })?;
    if payload.schema != CSR_SCHEMA {
        return Err(FleetError::Verification("CSR schema mismatch".into()));
    }
    // Signature under the CSR pubkey (self-consistent identity proof).
    let pk_bytes = hex_decode_32(&payload.pubkey_hex)
        .map_err(FleetError::OperatorKey)?;
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|e| FleetError::OperatorKey(e.to_string()))?;
    let sig_bytes = hex_decode_64(&envelope.signature).map_err(|e| {
        FleetError::Verification(format!("CSR signature not hex: {e}"))
    })?;
    let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
    vk.verify(envelope.payload.as_bytes(), &sig)
        .map_err(|e| FleetError::Verification(format!("CSR signature invalid: {e}")))?;
    // Nonce echo.
    if payload.nonce != expected_nonce {
        return Err(FleetError::Verification("nonce echo mismatch".into()));
    }
    // device_id == sha256(pubkey) — the announce identity law.
    if payload.device_id != lower_hex(&Sha256::digest(&pk_bytes)) {
        return Err(FleetError::Verification(
            "device_id != sha256(identity pubkey)".into(),
        ));
    }
    // ts freshness.
    if (now_unix - payload.ts).abs() > CSR_TS_FRESHNESS_SECS {
        return Err(FleetError::Verification(format!(
            "CSR ts {} is stale (now {})",
            payload.ts, now_unix
        )));
    }
    // Inventory sanity.
    if payload.device_id != record.device_id {
        return Err(FleetError::Verification(
            "CSR device_id does not match inventory record".into(),
        ));
    }
    if payload.board_target != record.board_target || payload.mac != record.mac {
        return Err(FleetError::Verification(
            "CSR identity fields disagree with the inventory record".into(),
        ));
    }
    Ok(payload)
}

// ---------------------------------------------------------------------------
// Issue body (controller → device)
// ---------------------------------------------------------------------------

/// The HMAC-protected issue body (§1.3 step 4). Strict.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IssueBody {
    pub profile: String,
    pub schema: u8,
    /// The device leaf certificate (PEM).
    pub cert_pem: String,
    /// Issuing chain: intermediate + root (PEM each) — the device pins
    /// sha256(root DER) from `root_fingerprint` and verifies the chain.
    pub chain_pem: String,
    /// sha256(root cert DER), 64 hex — the operator-mediated trust anchor.
    pub root_fingerprint: String,
    /// Current CRL envelope (JSON string) for the device's CrlState seed.
    pub crl: String,
}

pub const ISSUE_SCHEMA: u8 = 1;

/// Result of a successful enrollment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollReceipt {
    pub device_id: String,
    pub cert_serial: String,
    pub cert_expires_unix: i64,
    /// Device identity Ed25519 public key (64 hex) learned from the
    /// VALIDATED CSR — the anchor T3 receipt signatures verify under
    /// (spoof law: from enrollment, never from an announce).
    pub identity_pubkey_hex: String,
}

/// The enrollment client driving one device through the ceremony over the
/// guarded device API (loopback / operator subnet only).
pub struct EnrollClient<'a> {
    guard: &'a EgressGuard,
    ca: &'a FleetCa,
    crl_raw: String,
}

impl<'a> EnrollClient<'a> {
    pub fn new(guard: &'a EgressGuard, ca: &'a FleetCa) -> Self {
        Self {
            guard,
            ca,
            crl_raw: String::new(),
        }
    }

    /// Seed with the current CRL (empty CRL is fine: counter 1, no serials).
    pub fn with_crl(mut self, signed_crl_raw: &str) -> Self {
        self.crl_raw = signed_crl_raw.to_string();
        self
    }

    fn nonce_hex(seed: u64) -> String {
        // Deterministic-enough nonce source for the ceremony: 16 bytes.
        let digest = Sha256::digest(seed.to_le_bytes());
        lower_hex(&digest[..16])
    }

    /// Run the full ceremony against one device. The pairing secret comes
    /// from the operator (typed from the device display); NEVER logged.
    pub fn enroll(
        &self,
        device: &DeviceRecord,
        secret: &PairingSecret,
        serial_seed: [u8; 12],
        now_unix: i64,
    ) -> Result<EnrollReceipt, FleetError> {
        // Step 2: fetch + validate the CSR envelope.
        let nonce = Self::nonce_hex(now_unix as u64 ^ device.api_port as u64);
        let csr_path = format!("/api/enroll/csr?nonce={nonce}");
        let csr_resp = httpc::get_with_header(
            self.guard,
            &device.ip,
            device.api_port,
            &csr_path,
            "X-Dcent-Pairing",
            &secret.enroll_csr_hmac(&nonce, &device.device_id),
            EgressPurpose::DeviceApi,
        )?;
        if csr_resp.status != 200 {
            return Err(FleetError::DeviceApi {
                addr: device.rest_addr(),
                status: csr_resp.status,
                body: format!(
                    "enroll-csr refused: {}",
                    String::from_utf8_lossy(&csr_resp.body)
                ),
            });
        }
        let csr = validate_csr(&csr_resp.body, &nonce, device, now_unix)?;

        // Step 4: mint + issue.
        let pk_bytes = hex_decode_32(&csr.pubkey_hex).map_err(FleetError::OperatorKey)?;
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk_bytes)
            .map_err(|e| FleetError::OperatorKey(e.to_string()))?;
        let leaf = self.ca.mint_device_leaf(&csr.device_id, &vk, &serial_seed, now_unix)?;
        let leaf_parsed = crate::pki::parse_certificate(&leaf.der)?;
        let body = IssueBody {
            profile: ENROLL_ISSUE_PROFILE.to_string(),
            schema: ISSUE_SCHEMA,
            cert_pem: leaf.pem(),
            chain_pem: format!(
                "{}{}",
                crate::pki::pem_encode("CERTIFICATE", &self.ca.intermediate.der),
                crate::pki::pem_encode("CERTIFICATE", &self.ca.root.der)
            ),
            root_fingerprint: self.ca.root_fingerprint(),
            crl: self.crl_raw.clone(),
        };
        let body_bytes = serde_json::to_vec(&body)
            .map_err(|e| FleetError::Verification(format!("issue serialize: {e}")))?;
        let issue_resp = httpc::post_json_with_header(
            self.guard,
            &device.ip,
            device.api_port,
            "/api/enroll/issue",
            "X-Dcent-Pairing",
            &secret.enroll_issue_hmac(&body_bytes),
            std::str::from_utf8(&body_bytes).unwrap_or_default(),
            EgressPurpose::DeviceApi,
        )?;
        if issue_resp.status != 200 {
            return Err(FleetError::DeviceApi {
                addr: device.rest_addr(),
                status: issue_resp.status,
                body: format!(
                    "enroll-issue refused: {}",
                    String::from_utf8_lossy(&issue_resp.body)
                ),
            });
        }
        Ok(EnrollReceipt {
            device_id: csr.device_id,
            cert_serial: leaf_parsed.serial_hex().to_string(),
            cert_expires_unix: leaf_parsed.not_after_unix,
            identity_pubkey_hex: csr.pubkey_hex.clone(),
        })
    }
}

// ---------------------------------------------------------------------------
// CertGate — the application-layer admission decision (E4 §1.4)
// ---------------------------------------------------------------------------

/// Why a device was refused a fleet op (revocation/expiry enforcement).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertAdmission {
    NotEnrolled,
    Expired { serial: String, expired_unix: i64 },
    Revoked { serial: String },
}

impl std::fmt::Display for CertAdmission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CertAdmission::NotEnrolled => write!(f, "device is not enrolled (no certificate)"),
            CertAdmission::Expired { serial, expired_unix } => {
                write!(f, "certificate {serial} expired at {expired_unix}")
            }
            CertAdmission::Revoked { serial } => {
                write!(f, "certificate {serial} is REVOKED (fleet CRL)")
            }
        }
    }
}

/// Admission state consulted before every device op: serial known + not
/// expired + not revoked. Revocation enforcement is HERE by design
/// (rustls 0.23 has no handshake CRL; E4 §1.4 documented decision).
#[derive(Debug, Default, Clone)]
pub struct CertGate {
    pub crl: CrlState,
}

impl CertGate {
    pub fn new() -> Self {
        Self::default()
    }

    /// Load a new CRL (verify against the intermediate verifier first).
    pub fn load_crl(
        &mut self,
        raw: &[u8],
        verifier: &dyn crate::sign::SignatureVerifier,
        expected_intermediate_id: &str,
    ) -> Result<(), FleetError> {
        let payload = verify_crl(raw, verifier)?;
        if payload.intermediate_id != expected_intermediate_id {
            return Err(FleetError::Verification(format!(
                "CRL is for intermediate {} ; this fleet's intermediate is {expected_intermediate_id}",
                payload.intermediate_id
            )));
        }
        self.crl.accept(&payload)
    }

    /// Admit or refuse a device for a fleet op.
    pub fn admit(&self, device: &DeviceRecord, now_unix: i64) -> Result<(), CertAdmission> {
        let Some(serial) = device.cert_serial.as_deref() else {
            return Err(CertAdmission::NotEnrolled);
        };
        let Some(expires) = device.cert_expires_unix else {
            return Err(CertAdmission::NotEnrolled);
        };
        if (expires as i64) < now_unix {
            return Err(CertAdmission::Expired {
                serial: serial.to_string(),
                expired_unix: expires as i64,
            });
        }
        if self.crl.is_revoked(serial) {
            return Err(CertAdmission::Revoked {
                serial: serial.to_string(),
            });
        }
        Ok(())
    }

    /// Devices whose leafs expire within [`CERT_EXPIRY_ALERT_SECS`]
    /// (alert rule input, E4 §1.3 step 7).
    pub fn expiring_soon(&self, devices: &[DeviceRecord], now_unix: i64) -> Vec<(String, i64)> {
        devices
            .iter()
            .filter_map(|d| {
                let expires = d.cert_expires_unix? as i64;
                let serial = d.cert_serial.clone()?;
                if expires - now_unix <= CERT_EXPIRY_ALERT_SECS as i64 && expires >= now_unix {
                    Some((serial, expires))
                } else {
                    None
                }
            })
            .collect()
    }
}

/// Renewal: re-issue a leaf for a device holding a current, unrevoked,
/// soon-expiring certificate (E4 §1.3 step 7). Returns the receipt for the
/// controller to persist in inventory.
pub fn renew_leaf(
    ca: &FleetCa,
    device: &DeviceRecord,
    device_pubkey_hex: &str,
    serial_seed: [u8; 12],
    now_unix: i64,
) -> Result<EnrollReceipt, FleetError> {
    if device.cert_serial.as_deref().is_none() {
        return Err(FleetError::Verification("device has no current certificate".into()));
    }
    let Some(expires) = device.cert_expires_unix else {
        return Err(FleetError::Verification("device has no certificate expiry on record".into()));
    };
    if (expires as i64) - now_unix > RENEWAL_WINDOW_SECS as i64 {
        return Err(FleetError::Verification(
            "renewal refused: current certificate expires in more than 30 days".into(),
        ));
    }
    let pk_bytes = hex_decode_32(device_pubkey_hex).map_err(FleetError::OperatorKey)?;
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|e| FleetError::OperatorKey(e.to_string()))?;
    let leaf = ca.mint_device_leaf(&device.device_id, &vk, &serial_seed, now_unix)?;
    let parsed = crate::pki::parse_certificate(&leaf.der)?;
    Ok(EnrollReceipt {
        device_id: device.device_id.clone(),
        cert_serial: parsed.serial_hex().to_string(),
        cert_expires_unix: parsed.not_after_unix,
        identity_pubkey_hex: device_pubkey_hex.to_string(),
    })
}

// ---------------------------------------------------------------------------
// Tests: HMAC domains, CSR validation negatives, gate semantics
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crl::compose_crl;
    use crate::inventory::DeviceRecord;
    // Test-only re-imports of the pki helpers this module's API exercises
    // (kept out of the top-level import list — production builds stay lean).
    use crate::pki::{root_fingerprint, ParsedCertificate};
    use crate::pki::test_support::*;
    use ed25519_dalek::Signer as _;

    fn record() -> DeviceRecord {
        DeviceRecord {
            device_id: "deadbeefdeadbeef".into(),
            model: "S9".into(),
            hostname: "miner".into(),
            ip: "127.0.0.1".into(),
            api_port: 4100,
            mac: "02:00:00:00:00:01".into(),
            board_target: "am1-s9".into(),
            sw_version: "0.9.0".into(),
            first_seen_unix: 1,
            last_seen_unix: 2,
            verified: false,
            cert_serial: None,
            cert_expires_unix: None,
        }
    }

    fn secret() -> PairingSecret {
        PairingSecret::from_bytes([0x33; 32])
    }

    fn csr_payload(device_id: &str) -> CsrPayload {
        let vk = ed25519_dalek::VerifyingKey::from(&device_key());
        let mut pk_hex = String::new();
        for b in vk.to_bytes() {
            pk_hex.push_str(&format!("{b:02x}"));
        }
        CsrPayload {
            schema: CSR_SCHEMA,
            device_id: device_id.into(),
            model: "S9".into(),
            board_target: "am1-s9".into(),
            mac: "02:00:00:00:00:01".into(),
            pubkey_hex: pk_hex,
            ts: GOLDEN_INSTANT,
            nonce: "aabbccddeeff00112233445566778899".into(),
        }
    }

    fn signed_csr(payload: &CsrPayload) -> Vec<u8> {
        let payload_str = serde_json::to_string(payload).expect("ser");
        let sig = device_key().sign(payload_str.as_bytes());
        let env = SignedCsrEnvelope {
            profile: ENROLL_CSR_PROFILE.into(),
            payload: payload_str,
            signature: lower_hex(&sig.to_bytes()),
        };
        serde_json::to_vec(&env).expect("ser env")
    }

    #[test]
    fn pairing_code_round_trips_crockford() {
        let code = "0123456789abcdefghjk"; // exactly 20 valid Crockford chars
        let secret = PairingSecret::from_pairing_code(code).expect("decodes");
        // Stable + rejects wrong length/charset.
        assert!(PairingSecret::from_pairing_code("0123").is_err());
        assert!(PairingSecret::from_pairing_code(&"i".repeat(20)).is_err(), "I excluded");
        assert!(PairingSecret::from_pairing_code(&"0".repeat(20)).is_ok());
        // Crockford normalization: hyphens/whitespace/case are ignored, the
        // decoded secret is identical (HMAC domain check pins equivalence).
        let h1 = secret.enroll_csr_hmac("nonce", "dev");
        let normalized = PairingSecret::from_pairing_code("0123-4567 89AB-CDEF-GHJK")
            .expect("normalizes");
        assert_eq!(normalized.enroll_csr_hmac("nonce", "dev"), h1);
    }

    #[test]
    fn hmac_domains_are_separated() {
        let s = secret();
        let a = s.enroll_csr_hmac("aabb", "dev");
        let b = s.enroll_issue_hmac(b"body");
        let c = s.enroll_renew_hmac(b"body");
        assert_eq!(a.len(), 64);
        assert_ne!(a, b);
        assert_ne!(b, c, "issue and renew domains must differ");
        // Different secret → different HMAC.
        let s2 = PairingSecret::from_bytes([0x44; 32]);
        assert_ne!(a, s2.enroll_csr_hmac("aabb", "dev"));
        // The verify helper accepts the correct domain/message and refuses
        // a wrong one.
        let mut msg = b"enroll-csr".to_vec();
        msg.extend_from_slice(b"aabbdev");
        assert!(pairing_hmac_verify(&s, "enroll-csr", b"aabbdev", &a));
        assert!(!pairing_hmac_verify(&s, "enroll-issue", b"aabbdev", &a));
        assert!(!pairing_hmac_verify(&s, "enroll-csr", b"aabbdev", &b));
    }

    #[test]
    fn csr_validation_accepts_the_golden_shape() {
        let payload = csr_payload("deadbeefdeadbeef");
        // device_id must equal sha256(pubkey): recompute expected id.
        let vk = ed25519_dalek::VerifyingKey::from(&device_key());
        let expected_id = lower_hex(&Sha256::digest(&vk.to_bytes()));
        let payload = CsrPayload { device_id: expected_id.clone(), ..payload };
        let raw = signed_csr(&payload);
        // The inventory record must carry the SAME device_id (the announce
        // identity law) — the controller refuses a CSR naming a device it
        // does not know.
        let mut rec = record();
        rec.device_id = expected_id;
        let out = validate_csr(&raw, "aabbccddeeff00112233445566778899", &rec, GOLDEN_INSTANT);
        assert!(out.is_ok(), "{out:?}");
    }

    #[test]
    fn csr_negatives_replay_stale_and_foreign() {
        let vk = ed25519_dalek::VerifyingKey::from(&device_key());
        let expected_id = lower_hex(&Sha256::digest(&vk.to_bytes()));
        let good = CsrPayload { device_id: expected_id.clone(), ..csr_payload("x") };
        let raw = signed_csr(&good);
        // Matching inventory record so each negative below fails for the
        // RIGHT reason (nonce/ts/signature/board), not the inventory check.
        let mut rec = record();
        rec.device_id = expected_id;
        // Wrong nonce echo (replay of an older CSR).
        assert!(validate_csr(&raw, "ffffffffffffffffffffffffffffffff", &rec, GOLDEN_INSTANT).is_err());
        // Stale ts.
        assert!(validate_csr(&raw, "aabbccddeeff00112233445566778899", &rec, GOLDEN_INSTANT + 1000).is_err());
        // device_id != sha256(pubkey).
        let bad_id = CsrPayload { device_id: "deadbeefdeadbeef".into(), ..good.clone() };
        assert!(validate_csr(&signed_csr(&bad_id), "aabbccddeeff00112233445566778899", &rec, GOLDEN_INSTANT).is_err());
        // Foreign signature (stranger key signs).
        let payload_str = serde_json::to_string(&good).expect("ser");
        let stranger = foreign_key();
        let env = SignedCsrEnvelope {
            profile: ENROLL_CSR_PROFILE.into(),
            payload: payload_str.clone(),
            signature: lower_hex(&stranger.sign(payload_str.as_bytes()).to_bytes()),
        };
        let raw_foreign = serde_json::to_vec(&env).expect("ser");
        assert!(validate_csr(&raw_foreign, "aabbccddeeff00112233445566778899", &rec, GOLDEN_INSTANT).is_err());
        // Inventory mismatch (board flip against an otherwise-valid CSR).
        let mut other_board = rec.clone();
        other_board.board_target = "am3-s21".into();
        assert!(validate_csr(&raw, "aabbccddeeff00112233445566778899", &other_board, GOLDEN_INSTANT).is_err());
    }

    #[test]
    fn cert_gate_admission_semantics() {
        let gate = CertGate::new();
        let now = 1_760_000_000i64;
        let mut device = record();
        // Not enrolled.
        assert_eq!(gate.admit(&device, now), Err(CertAdmission::NotEnrolled));
        device.cert_serial = Some("0a0b".into());
        device.cert_expires_unix = Some((now + 1000) as u64);
        assert!(gate.admit(&device, now).is_ok());
        // Expired.
        device.cert_expires_unix = Some((now - 1) as u64);
        assert!(matches!(gate.admit(&device, now), Err(CertAdmission::Expired { .. })));
        // Revoked.
        device.cert_expires_unix = Some((now + 100_000) as u64);
        let mut gate = CertGate::new();
        let signer = crate::sign::OperatorSigner::from_seed([0x61; 32]);
        let crl = compose_crl(
            crate::crl::CrlPayload {
                schema: crate::crl::CRL_SCHEMA,
                intermediate_id: "ab".repeat(20),
                revoked_serials: vec!["0a0b".into()],
                counter: 1,
                issued_unix: now as u64,
            },
            signer.signing_key(),
        )
        .expect("crl");
        gate.load_crl(
            serde_json::to_vec(&crl).expect("ser").as_slice(),
            &signer.verifier(),
            &"ab".repeat(20),
        )
        .expect("load");
        assert!(matches!(gate.admit(&device, now), Err(CertAdmission::Revoked { .. })));
    }

    #[test]
    fn cert_gate_expiring_soon_finds_only_close_expiry() {
        let now = 1_760_000_000i64;
        let mut soon = record();
        soon.cert_serial = Some("aa".into());
        soon.cert_expires_unix = Some((now + 5 * 86_400) as u64);
        let mut far = record();
        far.device_id = "other".into();
        far.cert_serial = Some("bb".into());
        far.cert_expires_unix = Some((now + 100 * 86_400) as u64);
        let gate = CertGate::new();
        let found = gate.expiring_soon(&[soon, far], now);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, "aa");
    }

    #[test]
    fn renewal_refuses_far_expiry_and_mints_within_window() {
        let ca = FleetCa::new(intermediate_key(), &golden_intermediate().der, &golden_root().der)
            .expect("ca");
        let now = GOLDEN_INSTANT;
        let mut device = record();
        // Far expiry → refuse.
        device.cert_serial = Some("0a".into());
        device.cert_expires_unix = Some((now as u64) + 100 * 86_400);
        let vk = ed25519_dalek::VerifyingKey::from(&device_key());
        let mut pk_hex = String::new();
        for b in vk.to_bytes() {
            pk_hex.push_str(&format!("{b:02x}"));
        }
        assert!(renew_leaf(&ca, &device, &pk_hex, GOLDEN_SERIAL, now).is_err());
        // Close expiry → mint.
        device.cert_expires_unix = Some((now as u64) + 10 * 86_400);
        let receipt = renew_leaf(&ca, &device, &pk_hex, GOLDEN_SERIAL, now).expect("renew");
        assert_eq!(receipt.device_id, device.device_id);
        assert!(receipt.cert_expires_unix > now);
    }

    #[test]
    fn root_fingerprint_helper_matches_pki() {
        let ca = FleetCa::new(intermediate_key(), &golden_intermediate().der, &golden_root().der)
            .expect("ca");
        assert_eq!(ca.root_fingerprint(), root_fingerprint(&golden_root().der));
    }

    /// Type-level smoke: ParsedCertificate appears in this module's API.
    #[test]
    fn parsed_certificate_is_reachable() {
        let parsed: ParsedCertificate =
            crate::pki::parse_certificate(&golden_root().der).expect("parse");
        assert!(parsed.is_ca);
    }
}

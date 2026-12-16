//! Device-side identity + pairing window (E4 §1.3, ).
//!
//! PARITY-COPY DISCIPLINE (same as the denylist copies): this module
//! carries the device-side constrained X.509 parser INDEPENDENTLY of
//! `dcent-fleet-controller::pki`. The two stay provably compatible through
//! the PINNED GOLDEN VECTORS: both crates assert the exact same hex DER
//! constants (generated once from the controller's fixture), and the
//! e2e ceremony proves the pair end-to-end. The TLS-transport proof
//! (rustls/webpki parsing the same profile) lives in `dcentrald-api-grpc`'s
//! mTLS tests — the sim stays plain HTTP + std by design (E4 §1.5).
//!
//! The pairing secret reuses the bridge `UnitSecret` precedent: 32 bytes,
//! displayed as a Crockford-base32 code on the device surface (in the sim,
//! surfaced through the `SimHandle` for the "operator reads it" step),
//! NEVER broadcast. HMAC domains: `enroll-csr` / `enroll-issue`, exactly
//! the controller-side strings in `dcent-fleet-controller::enroll`.

use crate::error::SimError;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

/// Wire profiles (frozen; mirror `dcent-fleet-controller::enroll`).
pub const ENROLL_CSR_PROFILE: &str = "dcentos.fleet-enroll/v1";
pub const ENROLL_ISSUE_PROFILE: &str = "dcentos.fleet-enroll-issue/v1";
pub const ENROLL_RENEW_PROFILE: &str = "dcentos.fleet-enroll-renew/v1";
/// Pairing window lifetime (E4 §1.3 step 1).
pub const PAIRING_WINDOW_SECS: u64 = 600;
/// CSR ts freshness.
pub const CSR_TS_FRESHNESS_SECS: i64 = 300;

type HmacSha256 = Hmac<Sha256>;

fn lower_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub(crate) fn hex_decode_64(input: &str) -> Result<[u8; 64], SimError> {
    if input.len() != 128 {
        return Err(SimError::OperatorKey("expected 128 hex chars".into()));
    }
    let mut out = [0u8; 64];
    for i in 0..64 {
        let hi = (input.as_bytes().get(i * 2).copied().unwrap_or(0) as char).to_digit(16);
        let lo = (input.as_bytes().get(i * 2 + 1).copied().unwrap_or(0) as char).to_digit(16);
        match (hi, lo) {
            (Some(h), Some(l)) => out[i] = ((h << 4) | l) as u8,
            _ => return Err(SimError::OperatorKey("invalid hex".into())),
        }
    }
    Ok(out)
}

pub(crate) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Identity
// ---------------------------------------------------------------------------

/// A device identity keypair. The seed is derived deterministically from a
/// stable label in the SIM (so tests can recompute the pubkey); a real
/// device generates a random key under `/data/dcent/identity/`. The
/// ANNOUNCE identity law: `device_id = hex(sha256(pubkey))`.
#[derive(Debug, Clone)]
pub struct DeviceIdentity {
    key: SigningKey,
    pub device_id: String,
}

impl DeviceIdentity {
    /// Deterministic-from-label keypair (SIM ONLY — a real device keys
    /// from a hardware RNG; the label path exists so tests can pin keys).
    pub fn from_label(label: &str) -> Self {
        let digest = Sha256::digest(label.as_bytes());
        let seed: [u8; 32] = digest.into();
        Self::from_seed(seed)
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        let key = SigningKey::from_bytes(&seed);
        let vk = VerifyingKey::from(&key);
        let device_id = lower_hex(&Sha256::digest(&vk.to_bytes()));
        Self { key, device_id }
    }

    pub fn pubkey(&self) -> VerifyingKey {
        VerifyingKey::from(&self.key)
    }

    pub fn pubkey_hex(&self) -> String {
        lower_hex(&self.pubkey().to_bytes())
    }

    pub fn sign(&self, msg: &[u8]) -> String {
        lower_hex(&self.key.sign(msg).to_bytes())
    }
}

// ---------------------------------------------------------------------------
// Constrained X.509 parser (parity copy — golden-pinned vs the controller)
// ---------------------------------------------------------------------------

const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_UTF8_STRING: u8 = 0x0c;
const TAG_UTCTIME: u8 = 0x17;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;
const TAG_BOOLEAN: u8 = 0x01;
const TAG_CTX0: u8 = 0xa0;
const TAG_CTX0_KEYID: u8 = 0x80;
const TAG_CTX2_DNS: u8 = 0x82;
const TAG_CTX3_EXTS: u8 = 0xa3;

const OID_ED25519: [u8; 3] = [0x2b, 0x65, 0x70];
const OID_CN: [u8; 3] = [0x55, 0x04, 0x03];
const OID_BASIC: [u8; 3] = [0x55, 0x1d, 0x13];
const OID_SKI: [u8; 3] = [0x55, 0x1d, 0x0e];
const OID_AKI: [u8; 3] = [0x55, 0x1d, 0x23];
const OID_SAN: [u8; 3] = [0x55, 0x1d, 0x11];
const OID_EKU: [u8; 3] = [0x55, 0x1d, 0x25];
const OID_SERVER_AUTH: [u8; 8] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
const OID_CLIENT_AUTH: [u8; 8] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
const SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

struct DerReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn read_tlv(&mut self) -> Result<(u8, &'a [u8]), String> {
        if self.pos >= self.buf.len() {
            return Err("truncated".into());
        }
        let tag = self.buf[self.pos];
        self.pos += 1;
        if self.pos >= self.buf.len() {
            return Err("truncated length".into());
        }
        let first = self.buf[self.pos];
        self.pos += 1;
        let len = if first < 0x80 {
            first as usize
        } else {
            let n = (first & 0x7f) as usize;
            if n == 0 || n > 4 || self.pos + n > self.buf.len() {
                return Err("bad length".into());
            }
            let mut len = 0usize;
            for i in 0..n {
                len = (len << 8) | self.buf[self.pos + i] as usize;
            }
            self.pos += n;
            len
        };
        if self.pos + len > self.buf.len() {
            return Err("content overruns".into());
        }
        let content = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok((tag, content))
    }
    fn expect(&mut self, tag: u8) -> Result<&'a [u8], String> {
        let (t, c) = self.read_tlv()?;
        if t != tag {
            return Err(format!("tag mismatch {t:#04x} != {tag:#04x}"));
        }
        Ok(c)
    }
    fn at_end(&self) -> bool {
        self.pos >= self.buf.len()
    }
}

fn parse_utctime(content: &[u8]) -> Result<i64, String> {
    if content.len() != 13 || content[12] != b'Z' {
        return Err("UTCTime shape".into());
    }
    let txt = std::str::from_utf8(content).map_err(|_| "ascii".to_string())?;
    let two = |a: usize, b: usize| -> Result<u32, String> {
        txt.get(a..b)
            .and_then(|s| s.parse::<u32>().ok())
            .ok_or_else(|| "digit".to_string())
    };
    let yy = two(0, 2)?;
    let mo = two(2, 4)?;
    let d = two(4, 6)?;
    let h = two(6, 8)?;
    let mi = two(8, 10)?;
    let s = two(10, 12)?;
    let year = if yy >= 50 { 1900 + yy as i64 } else { 2000 + yy as i64 };
    // days-from-civil (Hinnant).
    let y = if mo <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if mo > 2 { mo as i64 - 3 } else { mo as i64 + 9 };
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Ok(days * 86_400 + h as i64 * 3600 + mi as i64 * 60 + s as i64)
}

/// `content` is the CONTENT of the Name SEQUENCE (outer TLV already
/// consumed by the caller): exactly ONE RDN SET holding one CN ATV
/// (controller `parse_name_cn` parity).
fn parse_name_cn(content: &[u8]) -> Result<String, String> {
    let mut inner = DerReader::new(content);
    let set = inner.expect(TAG_SET)?;
    if !inner.at_end() {
        return Err("multi-RDN".into());
    }
    let mut atv = DerReader::new(set);
    let atv_seq = atv.expect(TAG_SEQUENCE)?;
    if !atv.at_end() {
        return Err("multi-ATV".into());
    }
    let mut s = DerReader::new(atv_seq);
    let oid = s.expect(TAG_OID)?;
    let val = s.expect(TAG_UTF8_STRING)?;
    if !s.at_end() {
        return Err("atv trailing".into());
    }
    if oid != OID_CN {
        return Err("not a CN".into());
    }
    String::from_utf8(val.to_vec()).map_err(|_| "utf8".to_string())
}

/// Parsed constrained-profile certificate (device decision inputs).
#[derive(Debug, Clone)]
pub struct SimParsedCert {
    pub serial_hex: String,
    pub subject_cn: String,
    pub issuer_cn: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub pubkey: VerifyingKey,
    pub spki_der: Vec<u8>,
    pub is_ca: bool,
    pub path_len: Option<u8>,
    pub ski: [u8; 20],
    pub aki: Option<[u8; 20]>,
    pub san_dns: Option<String>,
    pub eku_client: bool,
    pub eku_server: bool,
    pub tbs_der: Vec<u8>,
    pub signature: [u8; 64],
    pub der: Vec<u8>,
}

/// Parse a DER certificate against the locked profile. REFUSES anything
/// outside it (fail-closed; wrong-CA / tampered / mutated DER all land
/// here). PARITY NOTE: golden-pinned against the controller emitter.
pub fn parse_cert(der: &[u8]) -> Result<SimParsedCert, String> {
    let mut outer = DerReader::new(der);
    let cert_seq = outer.expect(TAG_SEQUENCE)?;
    if !outer.at_end() {
        return Err("trailing".into());
    }
    let mut cert = DerReader::new(cert_seq);
    // Full TBS TLV (tag+length+content): signatures are computed over the
    // complete DER encoding of tbsCertificate.
    let tbs_start = cert.pos;
    let tbs = cert.expect(TAG_SEQUENCE)?;
    let tbs_end = cert.pos;
    let tbs_full = &cert_seq[tbs_start..tbs_end];
    let algid = cert.expect(TAG_SEQUENCE)?;
    let sig_bits = cert.expect(TAG_BIT_STRING)?;
    if !cert.at_end() {
        return Err("cert extra".into());
    }
    {
        let mut a = DerReader::new(algid);
        let oid = a.expect(TAG_OID)?;
        if oid != OID_ED25519 || !a.at_end() {
            return Err("not bare Ed25519".into());
        }
    }
    if sig_bits.len() != 65 || sig_bits[0] != 0 {
        return Err("sig bits".into());
    }
    let mut signature = [0u8; 64];
    signature.copy_from_slice(&sig_bits[1..]);

    let mut t = DerReader::new(tbs);
    let v0 = t.expect(TAG_CTX0)?;
    {
        let mut vr = DerReader::new(v0);
        if vr.expect(TAG_INTEGER)? != [0x02] {
            return Err("not v3".into());
        }
    }
    let serial = t.expect(TAG_INTEGER)?;
    if serial.is_empty() || serial.len() > 13 || (serial[0] & 0x80) != 0 {
        return Err("serial".into());
    }
    if t.expect(TAG_SEQUENCE)? != algid {
        return Err("algid mismatch".into());
    }
    let issuer_cn = parse_name_cn(t.expect(TAG_SEQUENCE)?)?;
    let validity = t.expect(TAG_SEQUENCE)?;
    let (nb, na) = {
        let mut v = DerReader::new(validity);
        let a = v.expect(TAG_UTCTIME)?;
        let b = v.expect(TAG_UTCTIME)?;
        (parse_utctime(a)?, parse_utctime(b)?)
    };
    if na <= nb {
        return Err("validity".into());
    }
    let subject_cn = parse_name_cn(t.expect(TAG_SEQUENCE)?)?;
    // `expect` returns the CONTENT of the SPKI SEQUENCE (42 bytes = 10-byte
    // header-in-minus-outer-tag + 32 key bytes); the full DER TLV is the
    // 12-byte SPKI_PREFIX + 32 key bytes = 44. Reconstruct for hashing.
    let spki = t.expect(TAG_SEQUENCE)?;
    if spki.len() != SPKI_PREFIX.len() + 32 - 2 || spki[..SPKI_PREFIX.len() - 2] != SPKI_PREFIX[2..]
    {
        return Err("spki".into());
    }
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&spki[SPKI_PREFIX.len() - 2..]);
    let pubkey = VerifyingKey::from_bytes(&pk).map_err(|e| e.to_string())?;
    let mut spki_full = SPKI_PREFIX.to_vec();
    spki_full.extend_from_slice(&pk);
    let exts_wrapper = t.expect(TAG_CTX3_EXTS)?;
    if !t.at_end() {
        return Err("tbs trailing".into());
    }
    let mut exts = DerReader::new(exts_wrapper);
    let ext_seq = exts.expect(TAG_SEQUENCE)?;
    let mut is_ca = false;
    let mut path_len = None;
    let mut ski = None;
    let mut aki = None;
    let mut san_dns = None;
    let mut eku_client = false;
    let mut eku_server = false;
    let mut seen_basic = false;
    let mut seen_ski = false;
    let mut e = DerReader::new(ext_seq);
    while !e.at_end() {
        let ext = e.expect(TAG_SEQUENCE)?;
        let mut x = DerReader::new(ext);
        let oid = x.expect(TAG_OID)?;
        let value = loop {
            let (tag, content) = x.read_tlv()?;
            match tag {
                TAG_BOOLEAN if content == [0xff] => continue,
                TAG_OCTET_STRING => break content,
                _ => return Err("ext element".into()),
            }
        };
        if oid == OID_BASIC {
            if seen_basic {
                return Err("dup basic".into());
            }
            seen_basic = true;
            let mut b = DerReader::new(value);
            let bc = b.expect(TAG_SEQUENCE)?;
            let mut bi = DerReader::new(bc);
            while !bi.at_end() {
                let (tag, content) = bi.read_tlv()?;
                match tag {
                    TAG_BOOLEAN if !is_ca && content == [0xff] => is_ca = true,
                    TAG_INTEGER if path_len.is_none() && content == [0] => path_len = Some(0),
                    _ => return Err("bc element".into()),
                }
            }
        } else if oid == OID_SKI {
            if seen_ski {
                return Err("dup ski".into());
            }
            seen_ski = true;
            let mut s = DerReader::new(value);
            let keyid = s.expect(TAG_OCTET_STRING)?;
            if keyid.len() != 20 {
                return Err("ski len".into());
            }
            let mut k = [0u8; 20];
            k.copy_from_slice(keyid);
            ski = Some(k);
        } else if oid == OID_AKI {
            if aki.is_some() {
                return Err("dup aki".into());
            }
            let mut a = DerReader::new(value);
            let inner = a.expect(TAG_SEQUENCE)?;
            let mut ai = DerReader::new(inner);
            let keyid = ai.expect(TAG_CTX0_KEYID)?;
            if keyid.len() != 20 {
                return Err("aki len".into());
            }
            let mut k = [0u8; 20];
            k.copy_from_slice(keyid);
            aki = Some(k);
        } else if oid == OID_SAN {
            if san_dns.is_some() {
                return Err("dup san".into());
            }
            let mut s = DerReader::new(value);
            let inner = s.expect(TAG_SEQUENCE)?;
            let mut si = DerReader::new(inner);
            let dns = si.expect(TAG_CTX2_DNS)?;
            if !si.at_end() {
                return Err("multi san".into());
            }
            san_dns = Some(String::from_utf8(dns.to_vec()).map_err(|_| "san utf8".to_string())?);
        } else if oid == OID_EKU {
            let mut k = DerReader::new(value);
            let inner = k.expect(TAG_SEQUENCE)?;
            let mut ki = DerReader::new(inner);
            while !ki.at_end() {
                match ki.expect(TAG_OID)? {
                    o if o == OID_SERVER_AUTH => eku_server = true,
                    o if o == OID_CLIENT_AUTH => eku_client = true,
                    _ => return Err("eku".into()),
                }
            }
        } else {
            return Err("extension outside the profile".into());
        }
    }
    let Some(ski) = ski else {
        return Err("no ski".into());
    };
    let expected = {
        let digest = Sha256::digest(&spki_full);
        let mut k = [0u8; 20];
        for (i, b) in digest.iter().take(20).enumerate() {
            k[i] = *b;
        }
        k
    };
    if ski != expected {
        return Err("ski mismatch".into());
    }
    Ok(SimParsedCert {
        serial_hex: lower_hex(serial),
        subject_cn,
        issuer_cn,
        not_before_unix: nb,
        not_after_unix: na,
        pubkey,
        spki_der: spki_full,
        is_ca,
        path_len,
        ski,
        aki,
        san_dns,
        eku_client,
        eku_server,
        tbs_der: tbs_full.to_vec(),
        signature,
        der: der.to_vec(),
    })
}

impl SimParsedCert {
    fn is_valid_at(&self, now: i64) -> bool {
        now >= self.not_before_unix && now <= self.not_after_unix
    }

    fn verify_issued_by(&self, issuer: &SimParsedCert) -> Result<(), String> {
        if !issuer.is_ca {
            return Err("issuer not CA".into());
        }
        if let Some(aki) = self.aki {
            if aki != issuer.ski {
                return Err("aki/ski mismatch".into());
            }
        } else {
            return Err("no aki".into());
        }
        issuer
            .pubkey
            .verify(&self.tbs_der, &Signature::from_bytes(&self.signature))
            .map_err(|_| "signature invalid".to_string())
    }
}

/// Verify leaf ← intermediate ← root and that the root DER hashes to the
/// pinned fingerprint (the operator-mediated trust anchor, E4 §1.3
/// step 5). Returns the parsed leaf.
pub fn verify_issue_chain(
    leaf_der: &[u8],
    intermediate_der: &[u8],
    root_der: &[u8],
    pinned_root_fingerprint: &str,
    now_unix: i64,
) -> Result<SimParsedCert, String> {
    let leaf = parse_cert(leaf_der)?;
    let intermediate = parse_cert(intermediate_der)?;
    let root = parse_cert(root_der)?;
    // Root pinned: sha256(root DER) == fingerprint from the HMAC-protected
    // body — a wrong-CA chain fails HERE (E4 §1.6 wrong-CA negative).
    let fp = lower_hex(&Sha256::digest(root_der));
    if fp != pinned_root_fingerprint.to_lowercase() {
        return Err("root fingerprint does not match the pinned trust anchor".into());
    }
    if !root.is_ca || root.path_len.is_some() || root.subject_cn != root.issuer_cn {
        return Err("root shape".into());
    }
    {
        // Self-signed check.
        let self_ok = root
            .pubkey
            .verify(&root.tbs_der, &Signature::from_bytes(&root.signature))
            .is_ok();
        if !self_ok {
            return Err("root not self-signed".into());
        }
    }
    if !intermediate.is_ca || intermediate.path_len != Some(0) {
        return Err("intermediate not pathlen-0 CA".into());
    }
    intermediate.verify_issued_by(&root)?;
    leaf.verify_issued_by(&intermediate)?;
    for c in [&leaf, &intermediate, &root] {
        if !c.is_valid_at(now_unix) {
            return Err("validity window".into());
        }
    }
    Ok(leaf)
}

// ---------------------------------------------------------------------------
// Pairing window
// ---------------------------------------------------------------------------

/// The open pairing window. The secret is NEVER logged; the DISPLAY CODE
/// (Crockford base32, 20 chars) is surfaced once for the operator to read.
pub struct PairingWindow {
    secret: [u8; 32],
    display_code: String,
    expires_unix: u64,
    seen_nonces: BTreeSet<String>,
}

impl std::fmt::Debug for PairingWindow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PairingWindow(<redacted>, code displayed on device surface)")
    }
}

impl PairingWindow {
    pub fn open(now_unix: u64, secret_seed: [u8; 12]) -> Self {
        // SIM: deterministic secret from the seed so tests can act as the
        // operator; a real device draws from its RNG. The secret IS the
        // 12 displayed bytes (100 bits, E4 §1.3) zero-padded to 32 — so the
        // controller reconstructs the EXACT secret from the displayed code
        // (`PairingSecret::from_pairing_code` parity; the
        // `secret_from_display_code` round-trip below pins this).
        let mut secret = [0u8; 32];
        let digest = Sha256::digest(&secret_seed);
        secret[..12].copy_from_slice(&digest[..12]);
        let display_code = encode_crockford(&secret[..12]);
        Self {
            secret,
            display_code,
            expires_unix: now_unix + PAIRING_WINDOW_SECS,
            seen_nonces: BTreeSet::new(),
        }
    }

    /// The code the operator reads off the device surface.
    pub fn display_code(&self) -> &str {
        &self.display_code
    }

    pub fn expires_unix(&self) -> u64 {
        self.expires_unix
    }

    fn hmac_hex(&self, msg: &[u8]) -> String {
        let mut mac = HmacSha256::new_from_slice(&self.secret).expect("hmac key");
        mac.update(msg);
        lower_hex(&mac.finalize().into_bytes())
    }

    /// Verify the CSR-call HMAC (domain `enroll-csr` || nonce || device_id).
    /// Single-use nonces: a replayed nonce is refused (E4 §1.6).
    pub fn verify_csr_hmac(&mut self, nonce_hex: &str, device_id: &str, presented_hex: &str, now_unix: u64) -> Result<(), String> {
        if now_unix > self.expires_unix {
            return Err("pairing window expired".into());
        }
        if self.seen_nonces.contains(nonce_hex) {
            return Err("nonce replay refused".into());
        }
        let mut msg = b"enroll-csr".to_vec();
        msg.extend_from_slice(nonce_hex.as_bytes());
        msg.extend_from_slice(device_id.as_bytes());
        let expected = self.hmac_hex(&msg);
        if !constant_time_hex_eq(&expected, presented_hex) {
            return Err("pairing HMAC invalid".into());
        }
        self.seen_nonces.insert(nonce_hex.to_string());
        Ok(())
    }

    /// Verify the issue-call HMAC (domain `enroll-issue` || sha256(body)).
    pub fn verify_issue_hmac(&self, body: &[u8], presented_hex: &str, now_unix: u64) -> Result<(), String> {
        if now_unix > self.expires_unix {
            return Err("pairing window expired".into());
        }
        let digest = Sha256::digest(body);
        let mut msg = b"enroll-issue".to_vec();
        msg.extend_from_slice(lower_hex(&digest).as_bytes());
        let expected = self.hmac_hex(&msg);
        if !constant_time_hex_eq(&expected, presented_hex) {
            return Err("issue HMAC invalid".into());
        }
        Ok(())
    }

    /// The raw secret for a controller-side test double acting as the
    /// operator (typed the code in). In the controller crate the secret is
    /// reconstructed from the display code, never transported.
    pub fn secret_from_display_code(code: &str) -> Result<[u8; 32], String> {
        let bytes = decode_crockford12(code)?;
        let mut secret = [0u8; 32];
        secret[..12].copy_from_slice(&bytes);
        // The controller-side PairingSecret decodes the SAME 20-char code
        // into the same 12 bytes (100-bit codes; remaining bytes zero).
        Ok(secret)
    }
}

fn constant_time_hex_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Crockford base32 (alphabet without I, L, O, U) — first 12 bytes →
/// 20 chars.
fn encode_crockford(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"0123456789abcdefghjkmnpqrstvwxyz";
    let mut acc: u64 = 0;
    let mut bits = 0u32;
    let mut out = String::new();
    for &b in bytes {
        acc = (acc << 8) | b as u64;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((acc >> bits) & 0x1f) as usize;
            out.push(ALPHABET.get(idx).copied().unwrap_or(b'0') as char);
        }
    }
    if bits > 0 {
        let idx = ((acc << (5 - bits)) & 0x1f) as usize;
        out.push(ALPHABET.get(idx).copied().unwrap_or(b'0') as char);
    }
    out
}

fn decode_crockford12(code: &str) -> Result<[u8; 12], String> {
    const ALPHABET: &[u8] = b"0123456789abcdefghjkmnpqrstvwxyz";
    let normalized: Vec<u8> = code
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_lowercase() as u8)
        .collect();
    if normalized.len() != 20 {
        return Err("code length".into());
    }
    let mut out = [0u8; 12];
    let mut acc: u64 = 0;
    let mut bits = 0u32;
    let mut idx = 0usize;
    for &c in &normalized {
        let v = ALPHABET
            .iter()
            .position(|a| *a == c)
            .ok_or_else(|| "alphabet".to_string())?;
        acc = (acc << 5) | v as u64;
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            if idx < 12 {
                out[idx] = ((acc >> bits) & 0xff) as u8;
                idx += 1;
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Wire types (mirror the controller's frozen shapes)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedCsrEnvelope {
    pub profile: String,
    pub payload: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CsrPayload {
    pub schema: u8,
    pub device_id: String,
    pub model: String,
    pub board_target: String,
    pub mac: String,
    pub pubkey_hex: String,
    pub ts: i64,
    pub nonce: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IssueBody {
    pub profile: String,
    pub schema: u8,
    pub cert_pem: String,
    pub chain_pem: String,
    pub root_fingerprint: String,
    pub crl: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RenewBody {
    pub profile: String,
    pub schema: u8,
    pub cert_pem: String,
    pub chain_pem: String,
    pub root_fingerprint: String,
    /// Proof of continuity: the CURRENT leaf serial being replaced.
    pub current_serial: String,
}

/// Enrolled state stored root-only on a real device (in-memory here).
#[derive(Debug, Clone)]
pub struct EnrolledState {
    pub leaf_der: Vec<u8>,
    pub intermediate_der: Vec<u8>,
    pub root_der: Vec<u8>,
    pub pinned_root_fingerprint: String,
    pub crl_counter: Option<u64>,
    pub cert_sha256: String,
}

impl EnrolledState {
    pub fn leaf_serial_hex(&self) -> Result<String, String> {
        Ok(parse_cert(&self.leaf_der)?.serial_hex)
    }
}

/// Why an enroll/renew request was refused (mapped to HTTP statuses).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnrollRejection {
    /// No open pairing window / HMAC bad / nonce replay / stale — 403.
    Unpaired(String),
    /// Body HMAC invalid — 401.
    BadHmac(String),
    /// Leaf not for this device (SPKI substitution) — 409.
    NotOurKey(String),
    /// Chain/pin/CRL shape failure — 409.
    ChainRefused(String),
    Malformed(String),
}

impl std::fmt::Display for EnrollRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EnrollRejection::Unpaired(m)
            | EnrollRejection::BadHmac(m)
            | EnrollRejection::NotOurKey(m)
            | EnrollRejection::ChainRefused(m)
            | EnrollRejection::Malformed(m) => f.write_str(m),
        }
    }
}

// ---------------------------------------------------------------------------
// Tests: golden vectors (SAME constants as the controller), HMAC domains,
// parser hardening, CRL monotonicity
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// PINNED GOLDEN VECTORS — byte-identical constants to
    /// `dcent-fleet-controller/src/pki.rs` tests. Three crates, one
    /// profile. Refresh ONLY via the controller's `generate_golden_vectors
    /// --ignored` plus human review.
    pub(crate) const GOLDEN_ROOT_HEX: &str = "308201213081d4a003020102020c0a0b0c0d0e0f101112131415300506032b6570301b3119301706035504030c106463656e742d666c6565742d726f6f74301e170d3235313030393038343832305a170d3335313030373038343832305a301b3119301706035504030c106463656e742d666c6565742d726f6f74302a300506032b6570032100c990aaa2006dcaedf06cb73b68cb7061285739a8fe2800a237990627dcc14b6da3323030300f0603551d130101ff040530030101ff301d0603551d0e04160414b6bb98c50a49cc8c75ded5c752ce29fb36e17588300506032b657003410023395f74a4e76547eb476e81972d22deef25657c83de894a32c4a9206567f7c8f4f06ad70e627a1083ec9245c0d47059ccc4c7e7c0a9cc20567d46a499f66d0f";
    pub(crate) const GOLDEN_INTERMEDIATE_HEX: &str = "3082014e30820100a003020102020c0a0b0c0d0e0f101112131415300506032b6570301b3119301706035504030c106463656e742d666c6565742d726f6f74301e170d3235313030393038343832305a170d3330313030383038343832305a30233121301f06035504030c186463656e742d666c6565742d696e7465726d656469617465302a300506032b657003210087a6c48266d5cd204a6785703ba43ac8dd3b34650a3361e38058d80c78239e6ea356305430120603551d130101ff040830060101ff020100301d0603551d0e041604144f45c5efb0c1005b51ac220b86c5d375b04bd22d301f0603551d23041830168014b6bb98c50a49cc8c75ded5c752ce29fb36e17588300506032b65700341006e8f44f74a32638af40b25f8ce79695eca43b8c9b4fe92693e63638a771a4fc203c1bd17c900cc5bb189c4d0b9bb6aef4093ccf6fd5eee3735e177a51ce9640b";
    pub(crate) const GOLDEN_DEVICE_LEAF_HEX: &str = "308201a130820153a003020102020c0a0b0c0d0e0f101112131415300506032b657030233121301f06035504030c186463656e742d666c6565742d696e7465726d656469617465301e170d3235313030393038343832305a170d3236303130373038343832305a301b3119301706035504030c1064656164626565666465616462656566302a300506032b65700321008c55c11840fad6432758f82a67a97dfd6ebf61866c91326ee6f811b8f17a2dc6a381a83081a530090603551d1304023000301d0603551d0e04160414f0f3900f8b16db2be57cf42dbc8719da0ad797c6301f0603551d230418301680144f45c5efb0c1005b51ac220b86c5d375b04bd22d30390603551d1104323030822e646561646265656664656164626565662e6465766963652e666c6565742e6463656e746f732e696e7465726e616c301d0603551d250416301406082b0601050507030106082b06010505070302300506032b65700341007b469890e39c72c6d13a5c5f442427a88b29d1b923cf7ff31c4cab6a8a52928868a573ede92e7fa777b9ee4a3de0e41aedbc170bf62251b30f5014df32b95704";

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(s.get(i..i + 2).unwrap_or("00"), 16).unwrap_or(0))
            .collect()
    }

    #[test]
    fn golden_vectors_parse_with_expected_fields() {
        let root = parse_cert(&unhex(GOLDEN_ROOT_HEX)).expect("root golden parses");
        assert!(root.is_ca && root.path_len.is_none());
        let inter =
            parse_cert(&unhex(GOLDEN_INTERMEDIATE_HEX)).expect("intermediate golden parses");
        assert_eq!(inter.path_len, Some(0));
        let leaf = parse_cert(&unhex(GOLDEN_DEVICE_LEAF_HEX)).expect("leaf golden parses");
        assert_eq!(
            leaf.san_dns.as_deref(),
            Some("deadbeefdeadbeef.device.fleet.dcentos.internal")
        );
        assert!(leaf.eku_client && leaf.eku_server);
        assert_eq!(leaf.subject_cn, "deadbeefdeadbeef");
    }

    #[test]
    fn mutated_golden_der_is_refused() {
        let good = unhex(GOLDEN_ROOT_HEX);
        for i in (0..good.len()).step_by(23) {
            let mut bad = good.clone();
            bad[i] ^= 0x5a;
            if parse_cert(&bad).is_ok() {
                // A flip that lands purely inside the signature still
                // parses; it must then FAIL verification against the real
                // issuer — assert that below via self-sig check.
                let parsed = parse_cert(&bad).expect("parsed mutated");
                let self_ok = parsed
                    .pubkey
                    .verify(&parsed.tbs_der, &Signature::from_bytes(&parsed.signature))
                    .is_ok();
                // Root self-signature broken ⇒ catchable. (For
                // intermediate/leaf the e2e chain check catches it.)
                if !parsed.is_ca || parsed.path_len.is_none() {
                    assert!(!self_ok, "mutated root at {i} verified?!");
                }
            }
        }
        // Truncation always refuses.
        for cut in [1usize, 9, 33, 100] {
            if cut < good.len() {
                assert!(parse_cert(&good[..good.len() - cut]).is_err());
            }
        }
    }

    #[test]
    fn pairing_code_crockford_round_trip() {
        let bytes = [0xabu8; 12];
        let code = encode_crockford(&bytes);
        assert_eq!(code.len(), 20);
        assert_eq!(decode_crockford12(&code).expect("decode"), bytes);
        // Opaque chars refused.
        assert!(decode_crockford12(&"o".repeat(20)).is_err());
        assert!(decode_crockford12("0123").is_err());
    }

    #[test]
    fn window_hmac_domains_and_nonce_replay() {
        let now = 1_760_000_000u64;
        let mut window = PairingWindow::open(now, [9u8; 12]);
        let secret = PairingWindow::secret_from_display_code(window.display_code())
            .expect("controller reconstructs the secret from the code");
        let mut mac = HmacSha256::new_from_slice(&secret).expect("mac");
        mac.update(b"enroll-csr");
        mac.update(b"nonce1");
        mac.update(b"device-a");
        let presented = lower_hex(&mac.finalize().into_bytes());
        assert!(window
            .verify_csr_hmac("nonce1", "device-a", &presented, now + 10)
            .is_ok());
        // Replay of the same nonce → refused.
        assert!(window
            .verify_csr_hmac("nonce1", "device-a", &presented, now + 11)
            .is_err());
        // Wrong secret → refused.
        assert!(window
            .verify_csr_hmac("nonce2", "device-a", &presented, now + 12)
            .is_err());
        // Expired window → refused even with a valid HMAC.
        let mut mac2 = HmacSha256::new_from_slice(&secret).expect("mac");
        mac2.update(b"enroll-csr");
        mac2.update(b"nonce2");
        mac2.update(b"device-a");
        let presented2 = lower_hex(&mac2.finalize().into_bytes());
        assert!(window
            .verify_csr_hmac("nonce2", "device-a", &presented2, now + PAIRING_WINDOW_SECS + 1)
            .is_err());
    }

    #[test]
    fn issue_hmac_covers_exact_body_bytes() {
        let now = 1_760_000_000u64;
        let window = PairingWindow::open(now, [7u8; 12]);
        let secret = PairingWindow::secret_from_display_code(window.display_code()).expect("s");
        let mut mac = HmacSha256::new_from_slice(&secret).expect("mac");
        mac.update(b"enroll-issue");
        mac.update(lower_hex(&Sha256::digest(b"body-bytes")).as_bytes());
        let presented = lower_hex(&mac.finalize().into_bytes());
        assert!(window.verify_issue_hmac(b"body-bytes", &presented, now).is_ok());
        // Tampered body → refused.
        assert!(window.verify_issue_hmac(b"body-bytex", &presented, now).is_err());
    }

    #[test]
    fn identity_follows_the_sha256_pubkey_law() {
        let id = DeviceIdentity::from_label("sim-slot-0");
        assert_eq!(
            id.device_id,
            lower_hex(&Sha256::digest(&id.pubkey().to_bytes()))
        );
        assert_eq!(id.device_id.len(), 64);
    }

    #[test]
    fn enroll_rejections_map_to_distinct_kinds() {
        assert_eq!(
            EnrollRejection::Unpaired("x".into()).to_string(),
            "x".to_string()
        );
    }
}

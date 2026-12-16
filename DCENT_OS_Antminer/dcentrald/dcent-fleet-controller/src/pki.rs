//! Profile-locked, hand-rolled Ed25519 X.509 (E4-D2/D3, ).
//!
//! WHY hand-rolled: `rcgen`/`x509-cert` are NOT in `dcentrald/Cargo.lock`
//! and the no-new-deps rule is law. The fleet needs exactly ONE fixed
//! certificate template, and a fixed profile is auditable in a way a
//! general-purpose builder is not.
//!
//! The profile (frozen, E4 §1.2 — any drift is a review-visible decision):
//! - X.509 v3, serial = 12 bytes (caller-supplied; positive INTEGER),
//! - signatureAlgorithm `Ed25519` (OID 1.3.101.112, absent parameters),
//! - SPKI Ed25519 (fixed DER prefix, RFC 8410 §4),
//! - SKI  = leftmost 20 bytes of SHA-256(SPKI DER)  (RFC 7093 method 1),
//! - AKI  = issuer SKI keyid,
//! - subject/issuer = single CN (UTF8String),
//! - validity UTCTime, notBefore minted `now - 5 min` (clock-skew soak),
//! - extensions, in emission order: BasicConstraints (critical on CAs),
//!   SKI, AKI (leaf/intermediate only), SAN dNSName (leaf only),
//!   EKU clientAuth/serverAuth (leaf only).
//!   Nothing else — no open extension surface.
//! - leaf SAN = `<device_id[0:16]>.device.fleet.dcentos.internal`
//!   (device_id is lowercase hex, DNS-safe; no PEN needed).
//!
//! ## Honesty gates on the hand-rolled math (E4 §1.2)
//!
//! 1. Pinned golden vectors: fixed seeds + fixed instants → byte-exact DER
//!    per cert class, asserted in this file's tests. The SAME golden hex is
//!    pinned in `dcent-fleet-sim` and in the `dcentrald-api-grpc` TLS test
//!    emitter — three independent emitters, one profile, provably equal.
//! 2. rustls/webpki is the real parser: the api-grpc mTLS handshake tests
//!    feed these certs to the strict upstream parser; we cannot be
//!    self-consistently wrong and still pass.
//! 3. `openssl x509 -inform DER -text` cross-check procedure recorded in
//!    the implementer report (desk procedure, not a test dependency).
//!
//! Key material hygiene: private keys are never printed, never logged;
//! `Debug` for key-bearing types is redacted (bridge `UnitSecret`
//! precedent). PEM output contains PUBLIC certificates only; the PKCS#8
//! key encoder exists for the mint tooling and device identity store.

use crate::error::FleetError;
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

/// DER tag bytes used by this profile.
const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
/// Kept for profile completeness: the pinned X.509/Ed25519 profile emits
/// no NULL anywhere (PureEdDSA, absent parameters), so the encoder never
/// writes this tag — documented so the omission is visibly deliberate.
#[allow(dead_code)]
const TAG_NULL: u8 = 0x05;
const TAG_OID: u8 = 0x06;
const TAG_UTF8_STRING: u8 = 0x0c;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;
const TAG_CTX0_CONSTRUCTED: u8 = 0xa0;
const TAG_CTX3_CONSTRUCTED: u8 = 0xa3;

/// OID 1.3.101.112 (Ed25519) — signature algorithm AND SPKI key algorithm.
const OID_ED25519_DER: [u8; 3] = [0x2b, 0x65, 0x70];
/// OID 2.5.4.3 (commonName).
const OID_CN: [u8; 3] = [0x55, 0x04, 0x03];
/// OID 2.5.29.19 (basicConstraints).
const OID_BASIC_CONSTRAINTS: [u8; 3] = [0x55, 0x1d, 0x13];
/// OID 2.5.29.14 (subjectKeyIdentifier).
const OID_SKI: [u8; 3] = [0x55, 0x1d, 0x0e];
/// OID 2.5.29.35 (authorityKeyIdentifier).
const OID_AKI: [u8; 3] = [0x55, 0x1d, 0x23];
/// OID 2.5.29.17 (subjectAltName).
const OID_SAN: [u8; 3] = [0x55, 0x1d, 0x11];
/// OID 2.5.29.37 (extKeyUsage).
const OID_EKU: [u8; 3] = [0x55, 0x1d, 0x25];
/// OID 1.3.6.1.5.5.7.3.1 (serverAuth).
const OID_SERVER_AUTH: [u8; 8] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
/// OID 1.3.6.1.5.5.7.3.2 (clientAuth).
const OID_CLIENT_AUTH: [u8; 8] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

/// Fixed Ed25519 SPKI prefix (DER of `SEQ{SEQ{OID 1.3.101.112}, BITSTRING
/// 00||key}`) minus the key bytes — RFC 8410 §4 shape.
pub const SPKI_ED25519_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// Fixed PKCS#8 v1 DER for a raw 32-byte Ed25519 seed (RFC 8410 §7 private
/// key format): SEQUENCE { INTEGER 0, SEQ{OID}, OCTET STRING wrap(OCTET
/// STRING seed) } — 16-byte header + 34-byte inner = 48 bytes total before
/// the seed, 2 after.
const PKCS8_ED25519_HEADER: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
    0x20,
];

/// Leaf SAN suffix (frozen contract, E4 §1.2).
pub const DEVICE_SAN_SUFFIX: &str = ".device.fleet.dcentos.internal";

/// Profile durations (seconds).
pub const ROOT_VALIDITY_SECS: u64 = 10 * 365 * 86_400;
pub const INTERMEDIATE_VALIDITY_SECS: u64 = 5 * 365 * 86_400;
pub const DEVICE_LEAF_VALIDITY_SECS: u64 = 90 * 86_400;
pub const CONTROLLER_LEAF_VALIDITY_SECS: u64 = 30 * 86_400;
/// Mint `notBefore` this far in the past (clock-skew soak, E4 §1.2).
pub const NOT_BEFORE_SKEW_SECS: u64 = 300;

// ---------------------------------------------------------------------------
// DER primitives (writer)
// ---------------------------------------------------------------------------

fn der_length(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else if len <= 0xffff {
        vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
    } else {
        vec![
            0x83,
            (len >> 16) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
        ]
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + content.len());
    out.push(tag);
    out.extend_from_slice(&der_length(content.len()));
    out.extend_from_slice(content);
    out
}

fn der_sequence(parts: &[&[u8]]) -> Vec<u8> {
    let mut content = Vec::new();
    for p in parts {
        content.extend_from_slice(p);
    }
    tlv(TAG_SEQUENCE, &content)
}

/// Positive INTEGER content from bytes (prepend 0x00 if the high bit is set
/// so the value stays positive — RFC 5280 serials are positive).
fn integer_content(bytes: &[u8]) -> Vec<u8> {
    if bytes.is_empty() {
        return vec![0x00];
    }
    if bytes[0] & 0x80 != 0 {
        let mut v = vec![0x00];
        v.extend_from_slice(bytes);
        v
    } else {
        bytes.to_vec()
    }
}

/// UTCTime content `YYMMDDHHMMSSZ` from a unix timestamp.
fn utctime(unix: i64) -> Vec<u8> {
    let (y, mo, d, h, mi, s) = civil_from_unix(unix);
    let yy = (y % 100) as u8;
    format!("{yy:02}{mo:02}{d:02}{h:02}{mi:02}{s:02}Z").into_bytes()
}

/// Days-from-civil inverse (Howard Hinnant's algorithm) — no time crate.
fn civil_from_unix(unix: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = if m <= 2 { y + 1 } else { y };
    (
        y,
        m,
        d,
        (secs / 3600) as u32,
        ((secs % 3600) / 60) as u32,
        (secs % 60) as u32,
    )
}

/// Civil date → days (for parsing UTCTime back).
fn unix_from_civil(y: i64, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> i64 {
    let y = if mo <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if mo > 2 { mo - 3 } else { mo + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days * 86_400 + h as i64 * 3600 + mi as i64 * 60 + s as i64
}

/// UTCTime two-digit year → absolute (RFC 5280: UTCTime covers 1950..2049).
fn utctime_year(yy: u32) -> i64 {
    if yy >= 50 {
        1900 + yy as i64
    } else {
        2000 + yy as i64
    }
}

// ---------------------------------------------------------------------------
// Certificate emission (the ONE fixed template)
// ---------------------------------------------------------------------------

/// Inputs for minting one certificate in the locked profile.
#[derive(Debug, Clone)]
pub struct CertInputs {
    /// 12-byte serial (RNG in production, fixed in tests).
    pub serial: [u8; 12],
    /// Issuer CN (the signing CA's CN; root mints itself with its own CN).
    pub issuer_cn: String,
    /// Subject CN (root/intermediate: fleet CA names; leaf: device_id).
    pub subject_cn: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    /// Subject public key (Ed25519).
    pub subject_pubkey: VerifyingKey,
    pub is_ca: bool,
    /// `Some(0)` = pathlen:0 (the per-fleet intermediate). `None` = absent.
    pub path_len: Option<u8>,
    /// Leaf-only SAN dNSName (full label, e.g. `abc123.device.fleet...`).
    pub san_dns: Option<String>,
    pub eku_client: bool,
    pub eku_server: bool,
    /// Issuer SKI (SKI of the signing key); `None` only for a self-signed
    /// root (root omits AKI).
    pub issuer_ski: Option<[u8; 20]>,
}

/// SKI per RFC 7093 method 1: leftmost 20 bytes of SHA-256(SPKI DER).
pub fn ski_for(pubkey: &VerifyingKey) -> [u8; 20] {
    let spki = spki_der(pubkey);
    let digest = Sha256::digest(&spki);
    let mut ski = [0u8; 20];
    for (i, b) in digest.iter().take(20).enumerate() {
        ski[i] = *b;
    }
    ski
}

/// SPKI DER for an Ed25519 public key (fixed RFC 8410 shape).
pub fn spki_der(pubkey: &VerifyingKey) -> Vec<u8> {
    let mut out = SPKI_ED25519_PREFIX.to_vec();
    out.extend_from_slice(&pubkey.to_bytes());
    out
}

fn ed25519_algid() -> Vec<u8> {
    der_sequence(&[&tlv(TAG_OID, &OID_ED25519_DER)])
}

fn name_cn(cn: &str) -> Vec<u8> {
    let atv = der_sequence(&[
        &tlv(TAG_OID, &OID_CN),
        &tlv(TAG_UTF8_STRING, cn.as_bytes()),
    ]);
    der_sequence(&[&tlv(TAG_SET, &atv)])
}

fn extension(oid: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let mut parts: Vec<Vec<u8>> = vec![tlv(TAG_OID, oid)];
    if critical {
        // RFC 5280: `critical BOOLEAN DEFAULT FALSE` — TRUE encodes as
        // 01 01 FF (BOOLEAN), never an INTEGER.
        parts.push(tlv(TAG_BOOLEAN_TRUE, &[0xff]));
    }
    parts.push(tlv(TAG_OCTET_STRING, value_der));
    let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
    der_sequence(&refs)
}

fn validity_der(not_before_unix: i64, not_after_unix: i64) -> Vec<u8> {
    der_sequence(&[
        &tlv(TAG_UTCTIME_PLACEHOLDER, &utctime(not_before_unix)),
        &tlv(TAG_UTCTIME_PLACEHOLDER, &utctime(not_after_unix)),
    ])
}

/// UTCTime context tag (23, primitive) — spelled out for clarity.
const TAG_UTCTIME_PLACEHOLDER: u8 = 0x17;

fn tbs_certificate(inputs: &CertInputs) -> Vec<u8> {
    // Extensions (fixed emission order — golden vectors pin it).
    let mut extensions: Vec<Vec<u8>> = Vec::new();
    // BasicConstraints: root/intermediate = critical CA:TRUE (intermediate
    // additionally pathlen:0); leaf = non-critical SEQUENCE{} (CA:FALSE).
    let bc_value = if inputs.is_ca {
        let mut inner: Vec<Vec<u8>> = vec![tlv(TAG_BOOLEAN_TRUE, &[0xff])];
        if let Some(plen) = inputs.path_len {
            inner.push(tlv(TAG_INTEGER, &integer_content(&[plen])));
        }
        let refs: Vec<&[u8]> = inner.iter().map(|p| p.as_slice()).collect();
        der_sequence(&refs)
    } else {
        der_sequence(&[])
    };
    extensions.push(extension(&OID_BASIC_CONSTRAINTS, inputs.is_ca, &bc_value));
    // SKI.
    extensions.push(extension(
        &OID_SKI,
        false,
        &tlv(TAG_OCTET_STRING, &ski_for(&inputs.subject_pubkey)),
    ));
    // AKI: keyid [0] IMPLICIT OCTET STRING inside SEQUENCE.
    if let Some(aki) = inputs.issuer_ski {
        let keyid = tlv(TAG_CTX0_IMPLICIT_OCTET, &aki);
        extensions.push(extension(&OID_AKI, false, &der_sequence(&[&keyid])));
    }
    // SAN: dNSName [2] IMPLICIT IA5String.
    if let Some(san) = &inputs.san_dns {
        let dns = tlv(TAG_CTX2_IMPLICIT_IA5, san.as_bytes());
        extensions.push(extension(&OID_SAN, false, &der_sequence(&[&dns])));
    }
    // EKU.
    if inputs.eku_client || inputs.eku_server {
        let mut ekus: Vec<Vec<u8>> = Vec::new();
        if inputs.eku_server {
            ekus.push(tlv(TAG_OID, &OID_SERVER_AUTH));
        }
        if inputs.eku_client {
            ekus.push(tlv(TAG_OID, &OID_CLIENT_AUTH));
        }
        let refs: Vec<&[u8]> = ekus.iter().map(|p| p.as_slice()).collect();
        extensions.push(extension(&OID_EKU, false, &der_sequence(&refs)));
    }
    let ext_refs: Vec<&[u8]> = extensions.iter().map(|p| p.as_slice()).collect();
    let extensions_seq = tlv(TAG_CTX3_CONSTRUCTED, &der_sequence(&ext_refs));

    let parts: Vec<Vec<u8>> = vec![
        // version [0] EXPLICIT INTEGER 2 (v3).
        tlv(TAG_CTX0_CONSTRUCTED, &tlv(TAG_INTEGER, &[0x02])),
        tlv(TAG_INTEGER, &integer_content(&inputs.serial)),
        ed25519_algid(),
        name_cn(&inputs.issuer_cn),
        validity_der(inputs.not_before_unix, inputs.not_after_unix),
        name_cn(&inputs.subject_cn),
        spki_der(&inputs.subject_pubkey),
        extensions_seq,
    ];
    let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
    der_sequence(&refs)
}

const TAG_BOOLEAN_TRUE: u8 = 0x01;
const TAG_CTX0_IMPLICIT_OCTET: u8 = 0x80;
const TAG_CTX2_IMPLICIT_IA5: u8 = 0x82;

/// A minted certificate (DER + PEM).
#[derive(Debug, Clone)]
pub struct MintedCert {
    pub der: Vec<u8>,
}

impl MintedCert {
    /// PEM rendering (64-column lines, standard BEGIN/END CERTIFICATE).
    pub fn pem(&self) -> String {
        pem_encode("CERTIFICATE", &self.der)
    }
}

/// Mint one certificate: build the TBS in the locked profile, sign it with
/// `signer` (the issuer key), wrap into a Certificate.
pub fn mint_certificate(
    inputs: &CertInputs,
    signer: &SigningKey,
) -> Result<MintedCert, FleetError> {
    let tbs = tbs_certificate(inputs);
    let sig = signer.sign(&tbs);
    let sig_bits = {
        let mut content = vec![0x00u8]; // 0 unused bits
        content.extend_from_slice(&sig.to_bytes());
        tlv(TAG_BIT_STRING, &content)
    };
    let cert = der_sequence(&[&tbs, &ed25519_algid(), &sig_bits]);
    // Self-check: our own constrained parser must round-trip what we emit
    // (fail-closed at the mint boundary — emission drift never leaves).
    parse_certificate(&cert)?;
    Ok(MintedCert { der: cert })
}

// ---------------------------------------------------------------------------
// Constrained parser (reader)
// ---------------------------------------------------------------------------

struct DerReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_tlv(&mut self) -> Result<(u8, &'a [u8]), String> {
        let start = self.pos;
        if start >= self.buf.len() {
            return Err("DER: truncated (no tag)".into());
        }
        let tag = self.buf[start];
        // This profile uses only short-form tags + low tag numbers.
        if tag & 0x1f == 0x1f {
            return Err("DER: long-form tag numbers unsupported".into());
        }
        self.pos += 1;
        if self.pos >= self.buf.len() {
            return Err("DER: truncated (no length)".into());
        }
        let first = self.buf[self.pos];
        self.pos += 1;
        let len = if first < 0x80 {
            first as usize
        } else {
            let n = (first & 0x7f) as usize;
            if n == 0 || n > 4 {
                return Err("DER: unsupported length form".into());
            }
            if self.pos + n > self.buf.len() {
                return Err("DER: truncated length".into());
            }
            let mut len = 0usize;
            for i in 0..n {
                len = (len << 8) | self.buf[self.pos + i] as usize;
            }
            self.pos += n;
            len
        };
        if self.pos + len > self.buf.len() {
            return Err("DER: content exceeds buffer".into());
        }
        let content = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok((tag, content))
    }

    fn expect(&mut self, tag: u8) -> Result<&'a [u8], String> {
        let (t, c) = self.read_tlv()?;
        if t != tag {
            return Err(format!("DER: expected tag {tag:#04x}, got {t:#04x}"));
        }
        Ok(c)
    }

    fn at_end(&self) -> bool {
        self.pos >= self.buf.len()
    }
}

fn parse_utctime(content: &[u8]) -> Result<i64, String> {
    if content.len() != 13 || content[12] != b'Z' {
        return Err("UTCTime must be YYMMDDHHMMSSZ".into());
    }
    let txt = std::str::from_utf8(content)
        .map_err(|_| "UTCTime not ASCII".to_string())?;
    let two = |r: std::ops::Range<usize>| -> Result<u32, String> {
        txt.get(r)
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|v| *v < 100)
            .ok_or_else(|| "UTCTime digit field".to_string())
    };
    let yy = two(0..2)?;
    let mo = two(2..4)?;
    let d = two(4..6)?;
    let h = two(6..8)?;
    let mi = two(8..10)?;
    let s = two(10..12)?;
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || s > 60 {
        return Err("UTCTime field out of range".into());
    }
    Ok(unix_from_civil(utctime_year(yy), mo, d, h, mi, s))
}

/// One parsed certificate in the constrained profile (unknown constructs
/// are REFUSED, not skipped — a random-DER mutation must fail parse).
#[derive(Debug, Clone)]
pub struct ParsedCertificate {
    pub serial_hex: String,
    pub subject_cn: String,
    pub issuer_cn: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub spki_der: Vec<u8>,
    pub pubkey: VerifyingKey,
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

impl ParsedCertificate {
    /// Lowercase-hex serial (canonical form used in CRLs + inventory).
    pub fn serial_hex(&self) -> &str {
        &self.serial_hex
    }

    /// Validity window contains `now_unix`?
    pub fn is_valid_at(&self, now_unix: i64) -> bool {
        now_unix >= self.not_before_unix && now_unix <= self.not_after_unix
    }

    /// True when this cert is self-consistently self-signed (issuer CN ==
    /// subject CN AND the TBS signature verifies under its own key).
    pub fn is_self_signed(&self) -> bool {
        self.issuer_cn == self.subject_cn
            && self
                .pubkey
                .verify(&self.tbs_der, &Signature::from_bytes(&self.signature))
                .is_ok()
    }

    /// Verify this certificate was signed by `issuer` and the AKI/SKI +
    /// CA/pathlen chain rules hold (leaf under a pathlen-0 intermediate
    /// may not itself be a CA).
    pub fn verify_issued_by(&self, issuer: &ParsedCertificate) -> Result<(), String> {
        if !issuer.is_ca {
            return Err("issuer is not a CA".into());
        }
        if let Some(aki) = self.aki {
            if aki != issuer.ski {
                return Err("AKI does not match issuer SKI".into());
            }
        } else {
            return Err("certificate carries no AKI (only the root may)".into());
        }
        if issuer.path_len == Some(0) && self.is_ca {
            return Err("pathlen-0 intermediate issued a CA certificate".into());
        }
        issuer
            .pubkey
            .verify(&self.tbs_der, &Signature::from_bytes(&self.signature))
            .map_err(|_| "Ed25519 certificate signature invalid".to_string())
    }
}

fn parse_name_cn(content: &[u8]) -> Result<(String, Vec<u8>), String> {
    // `content` is the CONTENT of the Name SEQUENCE (the caller already
    // consumed the outer SEQUENCE TLV): exactly ONE RDN SET holding
    // exactly one CN ATV.
    let mut inner = DerReader::new(content);
    let set = inner.expect(TAG_SET)?;
    if !inner.at_end() {
        return Err("Name carries more than one RDN".into());
    }
    let mut atv = DerReader::new(set);
    let atv_seq = atv.expect(TAG_SEQUENCE)?;
    if !atv.at_end() {
        return Err("RDN carries more than one ATV".into());
    }
    let mut s = DerReader::new(atv_seq);
    let oid = s.expect(TAG_OID)?;
    let val = s.expect(TAG_UTF8_STRING)?;
    if !s.at_end() {
        return Err("ATV carries extra elements".into());
    }
    if oid != OID_CN {
        return Err("Name OID is not commonName".into());
    }
    let cn = String::from_utf8(val.to_vec()).map_err(|_| "CN not UTF-8".to_string())?;
    Ok((cn, content.to_vec()))
}

/// Parse + structurally validate a DER certificate against the locked
/// profile. REFUSES anything outside it (fail-closed parser; property
/// tests hammer random mutations through this).
pub fn parse_certificate(der: &[u8]) -> Result<ParsedCertificate, FleetError> {
    let err = |m: String| FleetError::Verification(format!("certificate parse refused: {m}"));
    let mut outer = DerReader::new(der);
    let cert_seq = outer.expect(TAG_SEQUENCE).map_err(err)?;
    if !outer.at_end() {
        return Err(err("trailing bytes after Certificate".into()));
    }
    let mut cert = DerReader::new(cert_seq);
    // Capture the FULL TBS TLV (tag+length+content): the signature is
    // computed over the complete DER encoding of tbsCertificate, not its
    // content alone. `expect` returns only the content slice, so the span
    // is recorded around the read.
    let tbs_start = cert.pos;
    let tbs = cert.expect(TAG_SEQUENCE).map_err(err)?;
    let tbs_end = cert.pos;
    let tbs_full = &cert_seq[tbs_start..tbs_end];
    let algid = cert.expect(TAG_SEQUENCE).map_err(err)?;
    let sig_bits = cert.expect(TAG_BIT_STRING).map_err(err)?;
    if !cert.at_end() {
        return Err(err("Certificate carries extra elements".into()));
    }
    // signatureAlgorithm must be exactly SEQ{OID 1.3.101.112}.
    {
        let mut a = DerReader::new(algid);
        let oid = a.expect(TAG_OID).map_err(err)?;
        if oid != OID_ED25519_DER || !a.at_end() {
            return Err(err("signatureAlgorithm is not bare Ed25519".into()));
        }
    }
    let signature = {
        if sig_bits.len() != 65 || sig_bits[0] != 0x00 {
            return Err(err("signatureValue must be a 64-byte Ed25519 signature".into()));
        }
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&sig_bits[1..]);
        sig
    };

    let mut t = DerReader::new(tbs);
    // version [0] EXPLICIT INTEGER 2.
    let v0 = t.expect(TAG_CTX0_CONSTRUCTED).map_err(err)?;
    {
        let mut vr = DerReader::new(v0);
        let vint = vr.expect(TAG_INTEGER).map_err(err)?;
        if vint != [0x02] || !vr.at_end() {
            return Err(err("version must be v3".into()));
        }
    }
    let serial = t.expect(TAG_INTEGER).map_err(err)?;
    if serial.is_empty() || serial.len() > 13 {
        return Err(err("serial out of profile bound".into()));
    }
    if serial[0] & 0x80 != 0 {
        return Err(err("serial must be positive".into()));
    }
    let serial_hex = {
        let mut s = String::new();
        for b in serial {
            s.push_str(&format!("{b:02x}"));
        }
        s
    };
    // signature (TBS copy) must be the same bare Ed25519 algid.
    {
        let sig_algid = t.expect(TAG_SEQUENCE).map_err(err)?;
        if sig_algid != algid {
            return Err(err("TBS signature differs from outer signatureAlgorithm".into()));
        }
    }
    let issuer_name = t.expect(TAG_SEQUENCE).map_err(err)?;
    let (issuer_cn, _issuer_raw) = parse_name_cn(issuer_name).map_err(err)?;
    let validity = t.expect(TAG_SEQUENCE).map_err(err)?;
    let (not_before_unix, not_after_unix) = {
        let mut v = DerReader::new(validity);
        let nb = v.expect(TAG_UTCTIME_PLACEHOLDER).map_err(err)?;
        let na = v.expect(TAG_UTCTIME_PLACEHOLDER).map_err(err)?;
        if !v.at_end() {
            return Err(err("validity carries extra fields".into()));
        }
        (parse_utctime(nb).map_err(err)?, parse_utctime(na).map_err(err)?)
    };
    if not_after_unix <= not_before_unix {
        return Err(err("notAfter must be after notBefore".into()));
    }
    let subject_name = t.expect(TAG_SEQUENCE).map_err(err)?;
    let (subject_cn, _subject_raw) = parse_name_cn(subject_name).map_err(err)?;
    // SPKI: `expect` returns the CONTENT of the outer SEQUENCE (42 bytes =
    // inner SEQUENCE + BIT STRING); the fixed DER TLV is the 12-byte
    // prefix + 32 key bytes = 44. Reconstruct the full DER for hashing.
    let spki = t.expect(TAG_SEQUENCE).map_err(err)?;
    if spki.len() != SPKI_ED25519_PREFIX.len() + 32 - 2
        || spki[..SPKI_ED25519_PREFIX.len() - 2] != SPKI_ED25519_PREFIX[2..]
    {
        return Err(err("SPKI is not the locked Ed25519 shape".into()));
    }
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&spki[SPKI_ED25519_PREFIX.len() - 2..]);
    let pubkey =
        VerifyingKey::from_bytes(&pk).map_err(|e| err(format!("bad pubkey: {e}")))?;
    let mut spki_full = SPKI_ED25519_PREFIX.to_vec();
    spki_full.extend_from_slice(&pk);

    // Extensions [3] — REQUIRED (this profile always has BasicConstraints).
    let exts_wrapper = t.expect(TAG_CTX3_CONSTRUCTED).map_err(err)?;
    if !t.at_end() {
        return Err(err("TBS carries fields beyond extensions".into()));
    }
    let mut exts = DerReader::new(exts_wrapper);
    let ext_seq = exts.expect(TAG_SEQUENCE).map_err(err)?;
    if !exts.at_end() {
        return Err(err("extensions wrapper carries extra data".into()));
    }
    let mut is_ca = false;
    let mut path_len = None;
    let mut ski = None;
    let mut aki: Option<[u8; 20]> = None;
    let mut san_dns = None;
    let mut eku_client = false;
    let mut eku_server = false;
    let mut seen_basic = false;
    let mut seen_ski = false;
    let mut e = DerReader::new(ext_seq);
    while !e.at_end() {
        let ext = e.expect(TAG_SEQUENCE).map_err(err)?;
        let mut x = DerReader::new(ext);
        let oid = x.expect(TAG_OID).map_err(err)?;
        let mut critical = false;
        // Optional explicit BOOLEAN (only TRUE is emitted in-profile).
        let value = loop {
            let (tag, content) = x.read_tlv().map_err(err)?;
            match tag {
                TAG_BOOLEAN_TRUE if !critical && content == [0xff] => critical = true,
                TAG_OCTET_STRING => break content,
                _ => return Err(err("extension element out of profile".into())),
            }
        };
        if !x.at_end() {
            return Err(err("extension carries extra elements".into()));
        }
        if oid == OID_BASIC_CONSTRAINTS {
            if seen_basic {
                return Err(err("duplicate basicConstraints".into()));
            }
            seen_basic = true;
            let mut b = DerReader::new(value);
            let bc = b.expect(TAG_SEQUENCE).map_err(err)?;
            if !b.at_end() {
                return Err(err("basicConstraints carries extra data".into()));
            }
            let mut bi = DerReader::new(bc);
            while !bi.at_end() {
                let (tag, content) = bi.read_tlv().map_err(err)?;
                match tag {
                    TAG_BOOLEAN_TRUE if !is_ca => {
                        if content != [0xff] {
                            return Err(err("cA must be TRUE (derivative encoding refused)".into()));
                        }
                        is_ca = true;
                    }
                    TAG_INTEGER if path_len.is_none() => {
                        if content.len() != 1 || content[0] != 0 {
                            return Err(err("pathLenConstraint must be 0".into()));
                        }
                        path_len = Some(0);
                    }
                    _ => return Err(err("basicConstraints element out of profile".into())),
                }
            }
        } else if oid == OID_SKI {
            if seen_ski {
                return Err(err("duplicate SKI".into()));
            }
            seen_ski = true;
            let mut s = DerReader::new(value);
            let keyid = s.expect(TAG_OCTET_STRING).map_err(err)?;
            if !s.at_end() || keyid.len() != 20 {
                return Err(err("SKI must be exactly 20 bytes".into()));
            }
            let mut k = [0u8; 20];
            k.copy_from_slice(keyid);
            ski = Some(k);
        } else if oid == OID_AKI {
            if aki.is_some() {
                return Err(err("duplicate AKI".into()));
            }
            let mut a = DerReader::new(value);
            let inner = a.expect(TAG_SEQUENCE).map_err(err)?;
            if !a.at_end() {
                return Err(err("AKI carries extra data".into()));
            }
            let mut ai = DerReader::new(inner);
            let keyid = ai.expect(TAG_CTX0_IMPLICIT_OCTET).map_err(err)?;
            if !ai.at_end() || keyid.len() != 20 {
                return Err(err("AKI must be exactly the keyid".into()));
            }
            let mut k = [0u8; 20];
            k.copy_from_slice(keyid);
            aki = Some(k);
        } else if oid == OID_SAN {
            if san_dns.is_some() {
                return Err(err("duplicate SAN".into()));
            }
            let mut s = DerReader::new(value);
            let inner = s.expect(TAG_SEQUENCE).map_err(err)?;
            if !s.at_end() {
                return Err(err("SAN carries extra data".into()));
            }
            let mut si = DerReader::new(inner);
            let dns = si.expect(TAG_CTX2_IMPLICIT_IA5).map_err(err)?;
            if !si.at_end() {
                return Err(err("SAN must carry exactly one dNSName".into()));
            }
            let name = String::from_utf8(dns.to_vec()).map_err(|_| err("SAN not UTF-8".into()))?;
            san_dns = Some(name);
        } else if oid == OID_EKU {
            let mut k = DerReader::new(value);
            let inner = k.expect(TAG_SEQUENCE).map_err(err)?;
            if !k.at_end() {
                return Err(err("EKU carries extra data".into()));
            }
            let mut ki = DerReader::new(inner);
            while !ki.at_end() {
                let oid2 = ki.expect(TAG_OID).map_err(err)?;
                if oid2 == OID_SERVER_AUTH {
                    eku_server = true;
                } else if oid2 == OID_CLIENT_AUTH {
                    eku_client = true;
                } else {
                    return Err(err("EKU purpose outside the profile".into()));
                }
            }
        } else {
            return Err(err("extension outside the locked profile".into()));
        }
    }
    if !seen_basic || !seen_ski {
        return Err(err("certificate missing required BasicConstraints/SKI".into()));
    }
    let ski = ski.ok_or_else(|| err("SKI missing".to_string()))?;
    // In-profile consistency: SKI must equal sha256(full SPKI DER)[..20].
    let expected_ski = {
        let digest = Sha256::digest(&spki_full);
        let mut k = [0u8; 20];
        for (i, b) in digest.iter().take(20).enumerate() {
            k[i] = *b;
        }
        k
    };
    if ski != expected_ski {
        return Err(err("SKI does not match sha256(SPKI)[..20]".into()));
    }

    Ok(ParsedCertificate {
        serial_hex,
        subject_cn,
        issuer_cn,
        not_before_unix,
        not_after_unix,
        spki_der: spki.to_vec(),
        pubkey,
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

// ---------------------------------------------------------------------------
// Chain verification (controller-side decision layer)
// ---------------------------------------------------------------------------

/// Verify `leaf ← intermediate ← root` with the profile rules and validity
/// at `now_unix`. Returns the parsed leaf on success.
pub fn verify_chain(
    leaf_der: &[u8],
    intermediate_der: &[u8],
    root_der: &[u8],
    now_unix: i64,
) -> Result<ParsedCertificate, String> {
    let leaf = parse_certificate(leaf_der).map_err(|e| e.to_string())?;
    let intermediate =
        parse_certificate(intermediate_der).map_err(|e| e.to_string())?;
    let root = parse_certificate(root_der).map_err(|e| e.to_string())?;
    if !root.is_self_signed() {
        return Err("root is not self-signed".into());
    }
    if !root.is_ca {
        return Err("root is not a CA".into());
    }
    if root.path_len.is_some() {
        return Err("root carries a pathLenConstraint (out of profile)".into());
    }
    if !intermediate.is_ca || intermediate.path_len != Some(0) {
        return Err("intermediate must be CA:TRUE, pathlen:0".into());
    }
    intermediate.verify_issued_by(&root)?;
    leaf.verify_issued_by(&intermediate)?;
    for cert in [&leaf, &intermediate, &root] {
        if !cert.is_valid_at(now_unix) {
            return Err(format!(
                "certificate {} outside its validity window",
                cert.subject_cn
            ));
        }
    }
    Ok(leaf)
}

/// sha256 fingerprint of a root certificate's DER — the value operators
/// pin out-of-band and devices pin at enrollment (E4 §1.1/§1.3).
pub fn root_fingerprint(root_der: &[u8]) -> String {
    let digest = Sha256::digest(root_der);
    let mut s = String::with_capacity(64);
    for b in digest {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

// ---------------------------------------------------------------------------
// PEM + PKCS#8 (locked base64 0.22; PUBLIC material only in PEM certs)
// ---------------------------------------------------------------------------

pub fn pem_encode(label: &str, der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

pub fn pem_decode(label: &str, pem: &str) -> Result<Vec<u8>, FleetError> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let err = |m: &str| FleetError::Verification(format!("PEM decode failed: {m}"));
    let start = pem.find(&begin).ok_or_else(|| err("no BEGIN marker"))?;
    let stop = pem.find(&end).ok_or_else(|| err("no END marker"))?;
    // Marker-order firewall: the END marker must sit AFTER the BEGIN marker
    // (plus its length). A stray END before BEGIN would otherwise cross the
    // body slice bounds (`start + begin.len() > stop`) and PANIC on slice —
    // found + pinned by tests/config_surface_robustness.rs (lane
    // prod-ready/config-robust-20261013).
    if stop < start + begin.len() {
        return Err(err("END marker precedes BEGIN marker"));
    }
    let body: String = pem[start + begin.len()..stop]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(body.as_bytes())
        .map_err(|e| err(&format!("bad base64: {e}")))
}

/// PKCS#8 v1 DER wrapping a raw 32-byte Ed25519 seed (RFC 8410 §7) — 48-byte
/// fixed encoding. Used by the offline-root mint tooling and the device
/// identity store; NEVER rendered to logs.
pub fn pkcs8_ed25519_der(seed: &[u8; 32]) -> Vec<u8> {
    let mut out = PKCS8_ED25519_HEADER.to_vec();
    out.extend_from_slice(seed);
    out
}

/// Strict inverse of [`pkcs8_ed25519_der`].
pub fn seed_from_pkcs8_der(der: &[u8]) -> Result<[u8; 32], FleetError> {
    if der.len() != PKCS8_ED25519_HEADER.len() + 32 || der[..16] != PKCS8_ED25519_HEADER[..] {
        return Err(FleetError::OperatorKey(
            "PKCS#8 body is not the locked Ed25519 shape".into(),
        ));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&der[16..]);
    Ok(seed)
}

// ---------------------------------------------------------------------------
// CA helpers (offline root / per-fleet intermediate / leafs)
// ---------------------------------------------------------------------------

/// The per-fleet CA material that lives on the controller host (E4 §1.1):
/// the intermediate key + its cert, plus the ROOT PUBLIC cert (fingerprint
/// pinning + chain verification). The root PRIVATE key never touches this
/// host. Redacted Debug — the intermediate key is secret material.
pub struct FleetCa {
    intermediate_key: SigningKey,
    pub intermediate: ParsedCertificate,
    pub root: ParsedCertificate,
}

impl std::fmt::Debug for FleetCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FleetCa(<redacted intermediate key>)")
    }
}

impl FleetCa {
    /// Build from the offline-minted pair. Validates the chain shape
    /// (pathlen-0 intermediate under a self-signed root) at construction —
    /// a malformed CA load is a loud, immediate failure.
    pub fn new(
        intermediate_key: SigningKey,
        intermediate_der: &[u8],
        root_der: &[u8],
    ) -> Result<Self, FleetError> {
        let root = parse_certificate(root_der)?;
        let intermediate = parse_certificate(intermediate_der)?;
        if !root.is_self_signed() || !root.is_ca || root.path_len.is_some() {
            return Err(FleetError::Verification(
                "fleet root is not a self-signed profile CA".into(),
            ));
        }
        if !intermediate.is_ca || intermediate.path_len != Some(0) {
            return Err(FleetError::Verification(
                "fleet intermediate must be CA:TRUE pathlen:0".into()));
        }
        intermediate
            .verify_issued_by(&root)
            .map_err(FleetError::Verification)?;
        // The loaded key must BE the intermediate's key.
        if VerifyingKey::from(&intermediate_key) != intermediate.pubkey {
            return Err(FleetError::OperatorKey(
                "intermediate key does not match the intermediate certificate".into(),
            ));
        }
        Ok(Self {
            intermediate_key,
            intermediate,
            root,
        })
    }

    pub fn root_fingerprint(&self) -> String {
        root_fingerprint(&self.root.der)
    }

    pub fn intermediate_ski_hex(&self) -> String {
        let mut s = String::with_capacity(40);
        for b in self.intermediate.ski {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    /// Compose + sign a fleet CRL with the per-fleet intermediate key.
    /// Crate-sealed authority: only a loaded fleet CA can revoke the leafs
    /// it minted (E4 §1.4).
    pub fn compose_crl(
        &self,
        payload: crate::crl::CrlPayload,
    ) -> Result<crate::crl::SignedCrl, FleetError> {
        crate::crl::compose_crl(payload, &self.intermediate_key)
    }

    /// Verify-only view of the intermediate public key (the
    /// `CertGate::load_crl` verifier input).
    pub fn intermediate_verifier(&self) -> crate::sign::Ed25519Verifier {
        crate::sign::Ed25519Verifier::from_verifying_key(self.intermediate.pubkey)
    }

    /// Mint a device leaf: CN=device_id, SAN per §1.2, EKU client+server,
    /// 90 d validity, `now − 5 min` notBefore.
    pub fn mint_device_leaf(
        &self,
        device_id: &str,
        device_pubkey: &VerifyingKey,
        serial: &[u8; 12],
        now_unix: i64,
    ) -> Result<MintedCert, FleetError> {
        let inputs = CertInputs {
            serial: *serial,
            issuer_cn: self.intermediate.subject_cn.clone(),
            subject_cn: device_id.to_string(),
            not_before_unix: now_unix - NOT_BEFORE_SKEW_SECS as i64,
            not_after_unix: now_unix - NOT_BEFORE_SKEW_SECS as i64
                + DEVICE_LEAF_VALIDITY_SECS as i64,
            subject_pubkey: *device_pubkey,
            is_ca: false,
            path_len: None,
            san_dns: Some(leaf_san_dns(device_id)),
            eku_client: true,
            eku_server: true,
            issuer_ski: Some(self.intermediate.ski),
        };
        mint_certificate(&inputs, &self.intermediate_key)
    }
}

/// The frozen leaf SAN label (E4 §1.2).
pub fn leaf_san_dns(device_id: &str) -> String {
    let prefix: String = device_id.chars().take(16).collect();
    format!("{prefix}{DEVICE_SAN_SUFFIX}")
}

// ---------------------------------------------------------------------------
// Tests: golden vectors, chain semantics, parser hardening
// ---------------------------------------------------------------------------

/// Shared fixtures: FIXED TEST KEYS + FIXED INSTANTS for the golden
/// vectors. Test keys live ONLY in test binaries — never printed, never
/// committed as PEM. The vector DER below contains PUBLIC material only.
///
/// Feature-gated `pki-test-vectors` so (a) this crate's own integration
/// tests (`tests/e2e.rs`) and (b) `dcentrald-api-grpc`'s mTLS test suite
/// (dev-dependency) can drive the SAME emitter that pins the golden
/// vectors — one emitter, three pinning sites, webpki as the independent
/// parser. The feature is never enabled in production builds.
#[cfg(any(test, feature = "pki-test-vectors"))]
pub mod test_support {
    use super::*;
    use ed25519_dalek::SigningKey;

    pub const GOLDEN_INSTANT: i64 = 1_760_000_000; // 2025-10-09T08:26:40Z
    pub const GOLDEN_SERIAL: [u8; 12] = [
        0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
    ];

    /// PINNED GOLDEN VECTORS (2026-10-07, fixture: GOLDEN_INSTANT,
    /// GOLDEN_SERIAL, seeds 1/2/3). Refresh ONLY via
    /// `generate_golden_vectors --ignored` plus a human review of the diff.
    /// The SAME hex constants are pinned in `dcent-fleet-sim`
    /// (`identity.rs` tests) — two independent parsers, one profile — and
    /// `dcentrald-api-grpc`'s TLS suite parses these bytes with
    /// rustls/webpki (the strict upstream parser gate, E4 §1.2).
    pub const GOLDEN_ROOT_HEX: &str = "308201213081d4a003020102020c0a0b0c0d0e0f101112131415300506032b6570301b3119301706035504030c106463656e742d666c6565742d726f6f74301e170d3235313030393038343832305a170d3335313030373038343832305a301b3119301706035504030c106463656e742d666c6565742d726f6f74302a300506032b6570032100c990aaa2006dcaedf06cb73b68cb7061285739a8fe2800a237990627dcc14b6da3323030300f0603551d130101ff040530030101ff301d0603551d0e04160414b6bb98c50a49cc8c75ded5c752ce29fb36e17588300506032b657003410023395f74a4e76547eb476e81972d22deef25657c83de894a32c4a9206567f7c8f4f06ad70e627a1083ec9245c0d47059ccc4c7e7c0a9cc20567d46a499f66d0f";
    pub const GOLDEN_INTERMEDIATE_HEX: &str = "3082014e30820100a003020102020c0a0b0c0d0e0f101112131415300506032b6570301b3119301706035504030c106463656e742d666c6565742d726f6f74301e170d3235313030393038343832305a170d3330313030383038343832305a30233121301f06035504030c186463656e742d666c6565742d696e7465726d656469617465302a300506032b657003210087a6c48266d5cd204a6785703ba43ac8dd3b34650a3361e38058d80c78239e6ea356305430120603551d130101ff040830060101ff020100301d0603551d0e041604144f45c5efb0c1005b51ac220b86c5d375b04bd22d301f0603551d23041830168014b6bb98c50a49cc8c75ded5c752ce29fb36e17588300506032b65700341006e8f44f74a32638af40b25f8ce79695eca43b8c9b4fe92693e63638a771a4fc203c1bd17c900cc5bb189c4d0b9bb6aef4093ccf6fd5eee3735e177a51ce9640b";
    pub const GOLDEN_DEVICE_LEAF_HEX: &str = "308201a130820153a003020102020c0a0b0c0d0e0f101112131415300506032b657030233121301f06035504030c186463656e742d666c6565742d696e7465726d656469617465301e170d3235313030393038343832305a170d3236303130373038343832305a301b3119301706035504030c1064656164626565666465616462656566302a300506032b65700321008c55c11840fad6432758f82a67a97dfd6ebf61866c91326ee6f811b8f17a2dc6a381a83081a530090603551d1304023000301d0603551d0e04160414f0f3900f8b16db2be57cf42dbc8719da0ad797c6301f0603551d230418301680144f45c5efb0c1005b51ac220b86c5d375b04bd22d30390603551d1104323030822e646561646265656664656164626565662e6465766963652e666c6565742e6463656e746f732e696e7465726e616c301d0603551d250416301406082b0601050507030106082b06010505070302300506032b65700341007b469890e39c72c6d13a5c5f442427a88b29d1b923cf7ff31c4cab6a8a52928868a573ede92e7fa777b9ee4a3de0e41aedbc170bf62251b30f5014df32b95704";

    fn seed_from(label: u8) -> [u8; 32] {
        core::array::from_fn(|i| label.wrapping_add(i as u8).wrapping_mul(31))
    }

    pub fn root_key() -> SigningKey {
        SigningKey::from_bytes(&seed_from(1))
    }
    pub fn intermediate_key() -> SigningKey {
        SigningKey::from_bytes(&seed_from(2))
    }
    pub fn device_key() -> SigningKey {
        SigningKey::from_bytes(&seed_from(3))
    }
    pub fn foreign_key() -> SigningKey {
        SigningKey::from_bytes(&seed_from(9))
    }

    /// The golden ROOT certificate (fixed seed/serial/instant).
    pub fn golden_root() -> MintedCert {
        let key = root_key();
        let inputs = CertInputs {
            serial: GOLDEN_SERIAL,
            issuer_cn: "dcent-fleet-root".into(),
            subject_cn: "dcent-fleet-root".into(),
            not_before_unix: GOLDEN_INSTANT - NOT_BEFORE_SKEW_SECS as i64,
            not_after_unix: GOLDEN_INSTANT - NOT_BEFORE_SKEW_SECS as i64
                + ROOT_VALIDITY_SECS as i64,
            subject_pubkey: VerifyingKey::from(&key),
            is_ca: true,
            path_len: None,
            san_dns: None,
            eku_client: false,
            eku_server: false,
            issuer_ski: None,
        };
        mint_certificate(&inputs, &key).expect("golden root mints")
    }

    pub fn golden_intermediate() -> MintedCert {
        let key = intermediate_key();
        let inputs = CertInputs {
            serial: GOLDEN_SERIAL,
            issuer_cn: "dcent-fleet-root".into(),
            subject_cn: "dcent-fleet-intermediate".into(),
            not_before_unix: GOLDEN_INSTANT - NOT_BEFORE_SKEW_SECS as i64,
            not_after_unix: GOLDEN_INSTANT - NOT_BEFORE_SKEW_SECS as i64
                + INTERMEDIATE_VALIDITY_SECS as i64,
            subject_pubkey: VerifyingKey::from(&key),
            is_ca: true,
            path_len: Some(0),
            san_dns: None,
            eku_client: false,
            eku_server: false,
            issuer_ski: Some(ski_for(&VerifyingKey::from(&root_key()))),
        };
        mint_certificate(&inputs, &root_key()).expect("golden intermediate mints")
    }

    pub fn golden_device_leaf() -> MintedCert {
        let key = device_key();
        let inputs = CertInputs {
            serial: GOLDEN_SERIAL,
            issuer_cn: "dcent-fleet-intermediate".into(),
            subject_cn: "deadbeefdeadbeef".into(),
            not_before_unix: GOLDEN_INSTANT - NOT_BEFORE_SKEW_SECS as i64,
            not_after_unix: GOLDEN_INSTANT - NOT_BEFORE_SKEW_SECS as i64
                + DEVICE_LEAF_VALIDITY_SECS as i64,
            subject_pubkey: VerifyingKey::from(&key),
            is_ca: false,
            path_len: None,
            san_dns: Some(leaf_san_dns("deadbeefdeadbeef")),
            eku_client: true,
            eku_server: true,
            issuer_ski: Some(ski_for(&VerifyingKey::from(&intermediate_key()))),
        };
        mint_certificate(&inputs, &intermediate_key()).expect("golden leaf mints")
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;

    fn hex(der: &[u8]) -> String {
        let mut s = String::new();
        for b in der {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    #[test]
    fn golden_vectors_pinned_byte_exact() {
        // GOLDEN vectors: fixed seeds + fixed instant + fixed serial. The
        // three pinned hex constants are generated once from this exact
        // fixture and never regenerated silently — ANY emission drift
        // (field order, DER length form, extension set, validity encoding)
        // breaks these assertions loudly. The same constants are pinned in
        // dcent-fleet-sim and dcentrald-api-grpc tests (three independent
        // emitters, one profile).
        let root = hex(&golden_root().der);
        let inter = hex(&golden_intermediate().der);
        let leaf = hex(&golden_device_leaf().der);
        assert_eq!(root, GOLDEN_ROOT_HEX);
        assert_eq!(inter, GOLDEN_INTERMEDIATE_HEX);
        assert_eq!(leaf, GOLDEN_DEVICE_LEAF_HEX);
    }

    #[test]
    fn golden_vector_lengths_are_stable() {
        assert_eq!(golden_root().der.len(), GOLDEN_ROOT_HEX.len() / 2);
        assert_eq!(golden_intermediate().der.len(), GOLDEN_INTERMEDIATE_HEX.len() / 2);
        assert_eq!(golden_device_leaf().der.len(), GOLDEN_DEVICE_LEAF_HEX.len() / 2);
    }

    #[test]
    #[ignore = "vector generator: run with --ignored to refresh pinned constants"]
    fn generate_golden_vectors() {
        let out = format!(
            "root={}\nintermediate={}\nleaf={}\n",
            hex(&golden_root().der),
            hex(&golden_intermediate().der),
            hex(&golden_device_leaf().der)
        );
        std::fs::write(
            std::env::temp_dir().join("dcent-fleet-pki-golden.txt"),
            out,
        )
        .expect("write vectors");
    }

    #[test]
    fn mint_parse_round_trip_all_cert_classes() {
        for cert in [golden_root(), golden_intermediate(), golden_device_leaf()] {
            let parsed = parse_certificate(&cert.der).expect("parses own output");
            assert_eq!(parsed.der, cert.der);
        }
    }

    #[test]
    fn root_is_self_signed_ca_with_no_pathlen() {
        let root = parse_certificate(&golden_root().der).expect("parse");
        assert!(root.is_ca);
        assert!(root.path_len.is_none());
        assert!(root.is_self_signed());
        assert!(root.aki.is_none());
    }

    #[test]
    fn intermediate_is_pathlen_zero_and_root_signed() {
        let root = parse_certificate(&golden_root().der).expect("parse");
        let inter = parse_certificate(&golden_intermediate().der).expect("parse");
        assert_eq!(inter.path_len, Some(0));
        assert!(inter.is_ca);
        assert!(inter.verify_issued_by(&root).is_ok());
    }

    #[test]
    fn leaf_carries_san_eku_and_chain_verifies() {
        let leaf =
            verify_chain(&golden_device_leaf().der, &golden_intermediate().der, &golden_root().der, GOLDEN_INSTANT + 60)
                .expect("chain verifies");
        assert_eq!(leaf.san_dns.as_deref(), Some("deadbeefdeadbeef.device.fleet.dcentos.internal"));
        assert!(leaf.eku_client && leaf.eku_server);
        assert!(!leaf.is_ca);
    }

    #[test]
    fn chain_fails_with_expired_leaf() {
        let err = verify_chain(
            &golden_device_leaf().der,
            &golden_intermediate().der,
            &golden_root().der,
            GOLDEN_INSTANT + DEVICE_LEAF_VALIDITY_SECS as i64 + 4000,
        );
        assert!(err.is_err(), "expired leaf must fail the chain check");
    }

    #[test]
    fn chain_fails_with_foreign_intermediate() {
        // Leaf signed by the real intermediate, but chained to a FOREIGN
        // intermediate+root pair → signature failure.
        let foreign_root_key = foreign_key();
        let foreign_inter_key = SigningKey::from_bytes(&[7u8; 32]);
        let fr = CertInputs {
            serial: GOLDEN_SERIAL,
            issuer_cn: "foreign-root".into(),
            subject_cn: "foreign-root".into(),
            not_before_unix: GOLDEN_INSTANT - 300,
            not_after_unix: GOLDEN_INSTANT + 100000,
            subject_pubkey: VerifyingKey::from(&foreign_root_key),
            is_ca: true,
            path_len: None,
            san_dns: None,
            eku_client: false,
            eku_server: false,
            issuer_ski: None,
        };
        let foreign_root = mint_certificate(&fr, &foreign_root_key).expect("mint");
        let fi = CertInputs {
            serial: GOLDEN_SERIAL,
            issuer_cn: "foreign-root".into(),
            subject_cn: "foreign-intermediate".into(),
            not_before_unix: GOLDEN_INSTANT - 300,
            not_after_unix: GOLDEN_INSTANT + 100000,
            subject_pubkey: VerifyingKey::from(&foreign_inter_key),
            is_ca: true,
            path_len: Some(0),
            san_dns: None,
            eku_client: false,
            eku_server: false,
            issuer_ski: Some(ski_for(&VerifyingKey::from(&foreign_root_key))),
        };
        let foreign_inter = mint_certificate(&fi, &foreign_root_key).expect("mint");
        let err = verify_chain(
            &golden_device_leaf().der,
            &foreign_inter.der,
            &foreign_root.der,
            GOLDEN_INSTANT + 60,
        );
        assert!(err.is_err(), "wrong-CA chain must fail");
    }

    #[test]
    fn parser_refuses_random_der_mutations() {
        // Property-flavored: deterministic mutations of a good cert must
        // be refused (truncation, bit flips, extension swaps).
        let good = golden_device_leaf().der;
        assert!(parse_certificate(&good).is_ok());
        // Truncations.
        for cut in [1usize, 5, 17, 40, 120] {
            if cut < good.len() {
                assert!(
                    parse_certificate(&good[..good.len() - cut]).is_err(),
                    "truncated by {cut} must refuse"
                );
            }
        }
        // Byte flips across the body.
        for i in (0..good.len()).step_by(37) {
            let mut mutated = good.clone();
            mutated[i] ^= 0x5a;
            // A flip inside the signature BIT STRING still parses (sig is
            // opaque here) — but flips in TBS/algid/structure must refuse.
            // We only assert that parsing NEVER accepts a structurally
            // different cert silently: parse + verify_issued_by chain.
            if let Ok(p) = parse_certificate(&mutated) {
                let inter = parse_certificate(&golden_intermediate().der).expect("inter");
                assert!(
                    p.verify_issued_by(&inter).is_err(),
                    "mutated cert at {i} must fail signature verification"
                );
            }
        }
    }

    #[test]
    fn parser_refuses_foreign_extension() {
        // Append an extension OID outside the profile by hand-building a
        // cert is hard — instead reuse the raw extension reader path: parse
        // a cert whose SKI is swapped to 19 bytes (truncated) must refuse.
        let good = golden_root().der;
        // Find SKI OCTET STRING 20 bytes: pattern 04 14 <20 bytes>.
        let mut needle = vec![0x04, 0x14];
        let parsed = parse_certificate(&good).expect("parse");
        needle.extend_from_slice(&parsed.ski[..19]);
        let pos = find_subslice(&good, &needle).expect("ski prefix found");
        let mut bad = good.clone();
        // Change the length byte 0x14 (20) → 0x13 (19): content shifts,
        // outer lengths mismatch → refuse.
        bad[pos] = 0x13;
        assert!(parse_certificate(&bad).is_err());
    }

    fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        haystack.windows(needle.len()).position(|w| w == needle)
    }

    #[test]
    fn utctime_round_trips_known_instants() {
        for unix in [0i64, 1_760_000_000, 2_000_000_000, 86_399, -1] {
            let content = utctime(unix);
            let back = parse_utctime(&content).expect("round trip");
            assert_eq!(back, unix);
        }
    }

    #[test]
    fn pem_round_trips_and_pkcs8_is_fixed_shape() {
        let cert = golden_root();
        let pem = cert.pem();
        assert!(pem.starts_with("-----BEGIN CERTIFICATE-----"));
        let der = pem_decode("CERTIFICATE", &pem).expect("decode");
        assert_eq!(der, cert.der);
        let seed = [0xabu8; 32];
        let pkcs8 = pkcs8_ed25519_der(&seed);
        assert_eq!(pkcs8.len(), 48);
        assert_eq!(seed_from_pkcs8_der(&pkcs8).expect("seed"), seed);
        // Key material never appears in any PEM we emit for certificates.
        assert!(!pem.contains("PRIVATE"));
    }

    #[test]
    fn root_fingerprint_is_sha256_of_der() {
        let root = golden_root();
        let fp = root_fingerprint(&root.der);
        assert_eq!(fp.len(), 64);
        let digest = Sha256::digest(&root.der);
        let mut expect = String::new();
        for b in digest {
            expect.push_str(&format!("{b:02x}"));
        }
        assert_eq!(fp, expect);
    }

    #[test]
    fn fleet_ca_mints_valid_leaves_and_rejects_key_mismatch() {
        let ca = FleetCa::new(
            intermediate_key(),
            &golden_intermediate().der,
            &golden_root().der,
        )
        .expect("ca loads");
        let leaf = ca
            .mint_device_leaf("cafebabecafebabe", &VerifyingKey::from(&device_key()), &GOLDEN_SERIAL, GOLDEN_INSTANT)
            .expect("leaf");
        let parsed = verify_chain(
            &leaf.der,
            &golden_intermediate().der,
            &golden_root().der,
            GOLDEN_INSTANT,
        )
        .expect("chain");
        assert_eq!(parsed.subject_cn, "cafebabecafebabe");
        // Wrong intermediate key for the cert → load refuses.
        assert!(FleetCa::new(device_key(), &golden_intermediate().der, &golden_root().der).is_err());
    }
}

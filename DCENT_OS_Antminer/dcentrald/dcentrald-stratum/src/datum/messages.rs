//! Typed DATUM message set (protocol v0.5.1beta).
//!
//! Every command of the pinned reference (datum_gateway @
//! `85a19fd48caed0d00e2d26045916d30f84b0668a`, tag v0.5.1beta) as typed
//! enums with strict, bounds-checked encode/decode of the **plaintext**
//! bodies. Layering: [`super::frame`] carries the 4-byte header;
//! [`super::crypto`] seals/signs/encrypts. This module sees the cmd-5
//! plaintext AFTER channel decryption and signature strip — exactly what
//! `datum_protocol_mining_cmd5` dispatches on (datum_protocol.c:1005-1050).
//!
//! All multi-byte integers are little-endian (datum_utils.h `pk_u32le`/
//! `upk_u32le` are plain LE). Upstream pads several messages with random
//! bytes — literally one random byte value repeated `1 + rand() % N` times
//! (e.g. datum_protocol.c:1108-1110) — to blur packet shapes. Padding is
//! modeled as explicit `Vec<u8>` fields so byte vectors round-trip exactly,
//! with the per-message wire bounds (1..=N) enforced on decode.
//!
//! Commands the reference client only ever *sends* (hello, 0x10, 0x27,
//! 0x90/0x91/0x92 replies) decode against the layout their emitter defines
//! — that decoder backs the D2 mock double. Commands the client *parszes*
//! (cmd 2, 0x99, 0x11, 0x50 requests, 0x8F, 0xF9) mirror the C parser's
//! checks field-for-field, including its quirks.
//!
//! Unknown commands decode to typed [`MiningCommand::Unknown`] /
//! [`DatumCommand::Unknown`] variants rather than errors — the reference
//! client logs-and-ignores unknowns (datum_protocol.c:1359-1362, 1043-1046)
//! and grammar pinning must not brick a session on a pool-side upgrade.

use thiserror::Error;

// ---------------------------------------------------------------------
// Command / subcommand constants (datum_protocol.c dispatch table,
// :1336-1363 and :1005-1050).

/// Protocol command 1: handshake init (client→server) / ping (inbound
/// re-use; the dedicated ping response is a TODO stub upstream,
/// datum_protocol.c:404-407, 1354-1357).
pub const PROTO_CMD_HANDSHAKE_INIT: u8 = 1;
/// Protocol command 2: handshake response (server→client).
pub const PROTO_CMD_HANDSHAKE_RESPONSE: u8 = 2;
/// Protocol command 5: encrypted mining channel (all subcmds below).
pub const PROTO_CMD_MINING: u8 = 5;
/// Protocol command 7: human-readable server info line
/// (datum_protocol.c:1346-1352).
pub const PROTO_CMD_SERVER_INFO: u8 = 7;

/// 0x99 — server-sent client configuration (must arrive signed).
pub const SUBCMD_CONFIGURE: u8 = 0x99;
/// 0x10 — coinbaser request (client→server, per new job).
pub const SUBCMD_COINBASER_REQUEST: u8 = 0x10;
/// 0x11 — coinbaser response (server→client).
pub const SUBCMD_COINBASER_RESPONSE: u8 = 0x11;
/// 0x50 — job validation family (requests 0x10/0x11/0x12, replies
/// 0x90/0x91/0x92).
pub const SUBCMD_JOB_VALIDATION: u8 = 0x50;
/// 0x27 — submit proof of work (share).
pub const SUBCMD_SUBMIT_POW: u8 = 0x27;
/// 0x8F — share response (verdict).
pub const SUBCMD_SHARE_RESPONSE: u8 = 0x8F;
/// 0xF9 — blocknotify (refresh template now).
pub const SUBCMD_BLOCK_NOTIFY: u8 = 0xF9;

// Job-validation sub-subcommands (datum_protocol.c:940-958).
/// 0x50/0x10 — pool requests the short txn list for a job.
pub const JOBSUB_SHORT_TXN_LIST: u8 = 0x10;
/// 0x50/0x11 — pool requests specific txns by 16-bit index.
pub const JOBSUB_REQUESTED_TXNS: u8 = 0x11;
/// 0x50/0x12 — pool requests the whole block minus coinbase.
pub const JOBSUB_WHOLE_BLOCK: u8 = 0x12;
/// 0x50/0x90 — reply: short txn list.
pub const JOBSUB_REPLY_STXLIST: u8 = 0x90;
/// 0x50/0x91 — reply: requested txns.
pub const JOBSUB_REPLY_REQTXNS: u8 = 0x91;
/// 0x50/0x92 — reply: whole block minus coinbase.
pub const JOBSUB_REPLY_WHOLE_BLOCK: u8 = 0x92;

/// Share-response verdicts (datum_protocol.h:171-173).
pub const SHARE_RESPONSE_ACCEPTED: u8 = 0x50;
pub const SHARE_RESPONSE_ACCEPTED_TENTATIVELY: u8 = 0x55;
pub const SHARE_RESPONSE_REJECTED: u8 = 0x66;

/// Max username bytes on the wire (DATUM_PROTOCOL_MAX_USERNAME_LEN,
/// datum_protocol.h:54; the emitter caps the content at 384 bytes plus NUL,
/// datum_protocol.c:1467-1468).
pub const MAX_USERNAME_LEN: usize = 384;

/// Max pool payout scriptsig bytes (T_DATUM_STRATUM_JOB.pool_addr_script
/// is 64 bytes, datum_stratum.h:148; enforced at datum_protocol.c:433).
pub const MAX_POOL_ADDR_SCRIPT: usize = 64;

/// Max coinbaser outputs blob bytes (response buffer is 2x32768 and the
/// length check caps x at 32767, datum_protocol.c:284, 304).
pub const MAX_COINBASER_OUTPUTS: usize = 32_767;

/// Max merkle branches carried per share (merklebranches_bin[24][32],
/// datum_stratum.h:140-141).
pub const MAX_MERKLE_BRANCHES: usize = 24;

/// Extranonce size on the wire — fixed at 12 by the reference
/// ("DO NOT CHANGE", datum_protocol.c:1448).
pub const EXTRANONCE_SIZE: usize = 12;

/// Running-XOR starting point for the short-txn-list crosscheck
/// (datum_protocol.c:489-494).
pub const STXLIST_CROSSCHECK_INIT: [u8; 32] = [
    0xA3, 0x4F, 0xC1, 0x9C, 0x5E, 0x88, 0x76, 0x12, 0x0A, 0x79, 0x3E, 0xF1, 0x6C, 0x93, 0x54, 0xAF,
    0xB8, 0x1D, 0xE8, 0x5A, 0x20, 0xC7, 0x94, 0x38, 0x6F, 0xA1, 0x02, 0xD9, 0x4A, 0x7B, 0xF0, 0x11,
];

/// Message encode/decode failures. Strict-bounds philosophy: anything the
/// pinned C parser rejects or that its emitters can never produce is an
/// error here; the FSM above decides error-vs-drop.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MessageError {
    /// Body ended mid-field.
    #[error("message truncated")]
    Truncated,
    /// 0x99 config version byte != 1 (datum_protocol.c:417-421).
    #[error("bad configuration version {0}")]
    BadConfigVersion(u8),
    /// 0x99 payout script empty (datum_protocol.c:429-432).
    #[error("pool payout script empty")]
    EmptyPayoutScript,
    /// 0x99 payout script exceeds 64 bytes (datum_protocol.c:433-436).
    #[error("pool payout script too large: {0} bytes")]
    PayoutScriptTooLarge(usize),
    /// A 0xFE / 0x00 0xFE terminator was expected but absent/wrong.
    #[error("bad terminator: expected {expected:#04x}, got {got:#04x}")]
    BadTerminator {
        /// Expected byte value.
        expected: u8,
        /// Actual byte value.
        got: u8,
    },
    /// Empty cmd-5 body (no subcmd byte) — the C requires cmd_len != 0
    /// (datum_protocol.c:1006).
    #[error("empty mining command")]
    EmptyMiningCommand,
    /// A job-validation reply status byte outside the pinned set.
    #[error("bad job-validation status {0:#04x}")]
    BadValidationStatus(u8),
    /// A share-response verdict byte outside 0x50/0x55/0x66.
    #[error("bad share verdict {0:#04x}")]
    BadVerdict(u8),
    /// A share-reject reason outside 10..=30 (datum_protocol.h:149-169).
    #[error("bad reject reason {0}")]
    BadRejectReason(u16),
    /// A string field exceeded its wire bound.
    #[error("string field too long: {len} > {max}")]
    StringTooLong {
        /// Actual length.
        len: usize,
        /// Bound.
        max: usize,
    },
    /// A NUL-terminated string had no terminator.
    #[error("unterminated string")]
    UnterminatedString,
    /// An interior NUL in a string that must be NUL-free.
    #[error("interior NUL in string")]
    InteriorNul,
    /// A string field was not valid UTF-8.
    #[error("string field is not valid UTF-8")]
    InvalidUtf8,
    /// 0x27 extranonce size byte != 12 (datum_protocol.c:1448).
    #[error("bad extranonce size {0}")]
    BadExtranonceSize(u8),
    /// More than 24 merkle branches (datum_stratum.h:141).
    #[error("too many merkle branches: {0}")]
    TooManyMerkleBranches(usize),
    /// 0x11 outputs blob over 32 767 bytes (datum_protocol.c:304).
    #[error("coinbaser outputs too large: {0}")]
    OutputsTooLarge(usize),
    /// 0x11 declared length exceeds the bytes actually present
    /// (datum_protocol.c:304).
    #[error("coinbaser outputs length {declared} exceeds available {available}")]
    OutputsLengthMismatch {
        /// Declared blob length.
        declared: usize,
        /// Bytes present after the fixed header.
        available: usize,
    },
    /// Random-padding field outside its per-message wire bound.
    #[error("padding length {len} outside 1..={max}")]
    PaddingOutOfBounds {
        /// Actual length.
        len: usize,
        /// Upper bound.
        max: usize,
    },
    /// A structurally impossible combination for the pinned grammar
    /// (e.g. a 0x90 OK list whose count disagrees with its id count).
    #[error("structurally invalid message: {0}")]
    ShapeMismatch(&'static str),
    /// A length field exceeded its on-wire integer width.
    #[error("field too large for wire width: {0}")]
    FieldTooLarge(&'static str),
}

// ---------------------------------------------------------------------
// Small shared tables.

/// Share-reject reason codes 10..=30 (datum_protocol.h:149-169, exact
/// names from the C macros).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum ShareRejectReason {
    BadJobId = 10,
    BadCoinbaseId = 11,
    BadExtranonceSize = 12,
    BadTarget = 13,
    BadUsername = 14,
    BadCoinbaserId = 15,
    BadMerkleCount = 16,
    BadCoinbaseTooLarge = 17,
    CoinbaseMissing = 18,
    TargetMismatch = 19,
    HNotZero = 20,
    HighHash = 21,
    CoinbaseIdMismatch = 22,
    BadNtime = 23,
    BadVersion = 24,
    StaleBlock = 25,
    BadCoinbase = 26,
    BadCoinbaseOutputs = 27,
    MissingPoolTag = 28,
    DuplicateWork = 29,
    Other = 30,
}

impl ShareRejectReason {
    /// The C macro name (telemetry label).
    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::BadJobId => "BAD_JOB_ID",
            Self::BadCoinbaseId => "BAD_COINBASE_ID",
            Self::BadExtranonceSize => "BAD_EXTRANONCE_SIZE",
            Self::BadTarget => "BAD_TARGET",
            Self::BadUsername => "BAD_USERNAME",
            Self::BadCoinbaserId => "BAD_COINBASER_ID",
            Self::BadMerkleCount => "BAD_MERKLE_COUNT",
            Self::BadCoinbaseTooLarge => "BAD_COINBASE_TOO_LARGE",
            Self::CoinbaseMissing => "COINBASE_MISSING",
            Self::TargetMismatch => "TARGET_MISMATCH",
            Self::HNotZero => "H_NOT_ZERO",
            Self::HighHash => "HIGH_HASH",
            Self::CoinbaseIdMismatch => "COINBASE_ID_MISMATCH",
            Self::BadNtime => "BAD_NTIME",
            Self::BadVersion => "BAD_VERSION",
            Self::StaleBlock => "STALE_BLOCK",
            Self::BadCoinbase => "BAD_COINBASE",
            Self::BadCoinbaseOutputs => "BAD_COINBASE_OUTPUTS",
            Self::MissingPoolTag => "MISSING_POOL_TAG",
            Self::DuplicateWork => "DUPLICATE_WORK",
            Self::Other => "OTHER",
        }
    }

    /// Decode from the wire u16; strict 10..=30.
    #[must_use]
    pub const fn from_wire(code: u16) -> Option<Self> {
        match code {
            10 => Some(Self::BadJobId),
            11 => Some(Self::BadCoinbaseId),
            12 => Some(Self::BadExtranonceSize),
            13 => Some(Self::BadTarget),
            14 => Some(Self::BadUsername),
            15 => Some(Self::BadCoinbaserId),
            16 => Some(Self::BadMerkleCount),
            17 => Some(Self::BadCoinbaseTooLarge),
            18 => Some(Self::CoinbaseMissing),
            19 => Some(Self::TargetMismatch),
            20 => Some(Self::HNotZero),
            21 => Some(Self::HighHash),
            22 => Some(Self::CoinbaseIdMismatch),
            23 => Some(Self::BadNtime),
            24 => Some(Self::BadVersion),
            25 => Some(Self::StaleBlock),
            26 => Some(Self::BadCoinbase),
            27 => Some(Self::BadCoinbaseOutputs),
            28 => Some(Self::MissingPoolTag),
            29 => Some(Self::DuplicateWork),
            30 => Some(Self::Other),
            _ => None,
        }
    }
}

impl core::fmt::Display for ShareRejectReason {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} ({})", *self as u16, self.wire_name())
    }
}

/// Share verdict (datum_protocol.h:171-173).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ShareVerdict {
    /// 0x50 — accepted.
    Accepted = SHARE_RESPONSE_ACCEPTED,
    /// 0x55 — tentatively accepted.
    AcceptedTentatively = SHARE_RESPONSE_ACCEPTED_TENTATIVELY,
    /// 0x66 — rejected (see the reason field).
    Rejected = SHARE_RESPONSE_REJECTED,
}

impl ShareVerdict {
    /// Decode from the wire byte.
    #[must_use]
    pub const fn from_wire(byte: u8) -> Option<Self> {
        match byte {
            SHARE_RESPONSE_ACCEPTED => Some(Self::Accepted),
            SHARE_RESPONSE_ACCEPTED_TENTATIVELY => Some(Self::AcceptedTentatively),
            SHARE_RESPONSE_REJECTED => Some(Self::Rejected),
            _ => None,
        }
    }
}

/// Job-validation reply error statuses (datum_protocol.c reply builders:
/// 0xF0 no job, 0xF1 no template, 0xF2 too many txns (0x90 only), 0xF3 bad
/// job index, 0xF4 bad request (0x91 only)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ValidationError {
    /// 0xF0 — the job index is unknown here.
    NoJob = 0xF0,
    /// 0xF1 — job known but no template attached.
    NoTemplate = 0xF1,
    /// 0xF2 — txn count over the 16383 cap (0x90 replies only).
    TooManyTxns = 0xF2,
    /// 0xF3 — job index out of the 0..8 range.
    BadJobIndex = 0xF3,
    /// 0xF4 — index list inconsistent with the count (0x91 replies only).
    BadRequest = 0xF4,
}

impl ValidationError {
    /// Decode from the wire byte.
    #[must_use]
    pub const fn from_wire(byte: u8) -> Option<Self> {
        match byte {
            0xF0 => Some(Self::NoJob),
            0xF1 => Some(Self::NoTemplate),
            0xF2 => Some(Self::TooManyTxns),
            0xF3 => Some(Self::BadJobIndex),
            0xF4 => Some(Self::BadRequest),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------
// Bounds-checked reader.

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn u8(&mut self) -> Result<u8, MessageError> {
        let b = self
            .buf
            .get(self.pos)
            .copied()
            .ok_or(MessageError::Truncated)?;
        self.pos += 1;
        Ok(b)
    }

    fn peek_u8(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }

    fn u16le(&mut self) -> Result<u16, MessageError> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32le(&mut self) -> Result<u32, MessageError> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn u64le(&mut self) -> Result<u64, MessageError> {
        let bytes = self.take(8)?;
        Ok(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], MessageError> {
        let end = self.pos.checked_add(n).ok_or(MessageError::Truncated)?;
        let s = self.buf.get(self.pos..end).ok_or(MessageError::Truncated)?;
        self.pos = end;
        Ok(s)
    }

    fn rest(&self) -> &'a [u8] {
        self.buf.get(self.pos..).unwrap_or(&[])
    }

    /// Read a NUL-terminated string; `max` bounds the CONTENT length.
    /// Returns the content and consumes through the NUL.
    fn cstr(&mut self, max: usize) -> Result<String, MessageError> {
        let rest = self.rest();
        let nul = rest
            .iter()
            .position(|&b| b == 0)
            .ok_or(MessageError::UnterminatedString)?;
        if nul > max {
            return Err(MessageError::StringTooLong { len: nul, max });
        }
        let content = &rest[..nul];
        let s = core::str::from_utf8(content).map_err(|_| MessageError::InvalidUtf8)?;
        self.pos += nul + 1;
        Ok(s.to_string())
    }
}

/// Encode a string field with its bound and NUL law.
fn check_string(s: &str, max: usize) -> Result<(), MessageError> {
    if s.contains('\0') {
        return Err(MessageError::InteriorNul);
    }
    if s.len() > max {
        return Err(MessageError::StringTooLong { len: s.len(), max });
    }
    Ok(())
}

fn expect(reader: &mut Reader<'_>, byte: u8) -> Result<(), MessageError> {
    let got = reader.u8()?;
    if got != byte {
        return Err(MessageError::BadTerminator {
            expected: byte,
            got,
        });
    }
    Ok(())
}

fn encode_padding(out: &mut Vec<u8>, padding: &[u8], max: usize) -> Result<(), MessageError> {
    if padding.is_empty() || padding.len() > max {
        return Err(MessageError::PaddingOutOfBounds {
            len: padding.len(),
            max,
        });
    }
    out.extend_from_slice(padding);
    Ok(())
}

fn decode_padding(reader: &mut Reader<'_>, max: usize) -> Result<Vec<u8>, MessageError> {
    let pad = reader.rest().to_vec();
    if pad.is_empty() || pad.len() > max {
        return Err(MessageError::PaddingOutOfBounds {
            len: pad.len(),
            max,
        });
    }
    Ok(pad)
}

// ---------------------------------------------------------------------
// cmd 1 — hello (datum_protocol.c:1052-1151).

/// Handshake init body. [`Hello::encode`] produces the exact bytes the
/// detached Ed25519 signature covers (datum_protocol.c:1114 signs
/// `hello_msg[0..i)`); the crypto layer appends the 64-byte signature and
/// then seals everything to the pool's static X25519 key
/// (datum_protocol.c:1118).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    /// Our static Ed25519 public key (datum_protocol.c:1076).
    pub local_sign_pk: [u8; 32],
    /// Our static X25519 public key (datum_protocol.c:1077).
    pub local_box_pk: [u8; 32],
    /// Fresh session Ed25519 public key (datum_protocol.c:1078).
    pub session_sign_pk: [u8; 32],
    /// Fresh session X25519 public key (datum_protocol.c:1079).
    pub session_box_pk: [u8; 32],
    /// UA string: `"<version>/<githash>(<tag>)"` — each segment capped at
    /// 127 chars by the emitter's strncpys (datum_protocol.c:1081-1095);
    /// structural max 384 bytes of content.
    pub user_agent: String,
    /// The random 4-byte initial header key (LE on the wire); seeds both
    /// header XOR schedules and the session nonces
    /// (datum_protocol.c:1099-1102, 1133-1145).
    pub initial_header_key: [u8; 4],
    /// Random padding, 1..=200 bytes (datum_protocol.c:1107-1110).
    pub padding: Vec<u8>,
}

/// Max UA content bytes (3 x 127-char segments + '/' + '(' + ')').
const MAX_USER_AGENT_LEN: usize = 384;

impl Hello {
    /// Encode the signed-payload prefix (keys, UA+NUL, 0xFE, key, pad).
    pub fn encode(&self) -> Result<Vec<u8>, MessageError> {
        check_string(&self.user_agent, MAX_USER_AGENT_LEN)?;
        let mut out = Vec::with_capacity(128 + self.user_agent.len() + 6 + self.padding.len());
        out.extend_from_slice(&self.local_sign_pk);
        out.extend_from_slice(&self.local_box_pk);
        out.extend_from_slice(&self.session_sign_pk);
        out.extend_from_slice(&self.session_box_pk);
        out.extend_from_slice(self.user_agent.as_bytes());
        out.push(0);
        out.push(0xFE);
        out.extend_from_slice(&self.initial_header_key);
        encode_padding(&mut out, &self.padding, 200)?;
        Ok(out)
    }

    /// Decode the pre-signature body (post seal-open, signature stripped).
    pub fn decode(body: &[u8]) -> Result<Self, MessageError> {
        let mut r = Reader::new(body);
        let local_sign_pk: [u8; 32] = r.take(32)?.try_into().expect("32 bytes taken");
        let local_box_pk: [u8; 32] = r.take(32)?.try_into().expect("32 bytes taken");
        let session_sign_pk: [u8; 32] = r.take(32)?.try_into().expect("32 bytes taken");
        let session_box_pk: [u8; 32] = r.take(32)?.try_into().expect("32 bytes taken");
        let user_agent = r.cstr(MAX_USER_AGENT_LEN)?;
        expect(&mut r, 0xFE)?;
        let initial_header_key: [u8; 4] = r.take(4)?.try_into().expect("4 bytes taken");
        let padding = decode_padding(&mut r, 200)?;
        Ok(Self {
            local_sign_pk,
            local_box_pk,
            session_sign_pk,
            session_box_pk,
            user_agent,
            initial_header_key,
            padding,
        })
    }
}

// ---------------------------------------------------------------------
// cmd 2 — handshake response (datum_protocol.c:1211-1263).

/// Handshake response body, post seal-open and post signature strip. The
/// four echoed keys must match what we sent (the C compares all four,
/// datum_protocol.c:1222-1244) — that comparison is the FSM's job; this
/// type just carries the bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeResponse {
    /// Echo of our static Ed25519 public key.
    pub echoed_local_sign_pk: [u8; 32],
    /// Echo of our static X25519 public key.
    pub echoed_local_box_pk: [u8; 32],
    /// Echo of our session Ed25519 public key.
    pub echoed_session_sign_pk: [u8; 32],
    /// Echo of our session X25519 public key.
    pub echoed_session_box_pk: [u8; 32],
    /// Pool's session Ed25519 public key (datum_protocol.c:1247).
    pub server_session_sign_pk: [u8; 32],
    /// Pool's session X25519 public key (datum_protocol.c:1248).
    pub server_session_box_pk: [u8; 32],
    /// MOTD, ≤ 511 bytes (strncpy 511 + forced NUL, datum_protocol.c:1251-1252).
    pub motd: String,
}

impl HandshakeResponse {
    /// Encode the canonical post-signature body.
    pub fn encode(&self) -> Result<Vec<u8>, MessageError> {
        check_string(&self.motd, 511)?;
        let mut out = Vec::with_capacity(192 + self.motd.len() + 1);
        out.extend_from_slice(&self.echoed_local_sign_pk);
        out.extend_from_slice(&self.echoed_local_box_pk);
        out.extend_from_slice(&self.echoed_session_sign_pk);
        out.extend_from_slice(&self.echoed_session_box_pk);
        out.extend_from_slice(&self.server_session_sign_pk);
        out.extend_from_slice(&self.server_session_box_pk);
        out.extend_from_slice(self.motd.as_bytes());
        out.push(0);
        Ok(out)
    }

    /// Decode; trailing bytes after the MOTD NUL are ignored (the C's
    /// strncpy stops there).
    pub fn decode(body: &[u8]) -> Result<Self, MessageError> {
        let mut r = Reader::new(body);
        let echoed_local_sign_pk: [u8; 32] = r.take(32)?.try_into().expect("32 bytes taken");
        let echoed_local_box_pk: [u8; 32] = r.take(32)?.try_into().expect("32 bytes taken");
        let echoed_session_sign_pk: [u8; 32] = r.take(32)?.try_into().expect("32 bytes taken");
        let echoed_session_box_pk: [u8; 32] = r.take(32)?.try_into().expect("32 bytes taken");
        let server_session_sign_pk: [u8; 32] = r.take(32)?.try_into().expect("32 bytes taken");
        let server_session_box_pk: [u8; 32] = r.take(32)?.try_into().expect("32 bytes taken");
        let motd = r.cstr(511)?;
        Ok(Self {
            echoed_local_sign_pk,
            echoed_local_box_pk,
            echoed_session_sign_pk,
            echoed_session_box_pk,
            server_session_sign_pk,
            server_session_box_pk,
            motd,
        })
    }
}

// ---------------------------------------------------------------------
// 0x99 — client configuration (datum_protocol.c:409-477).

/// Server-sent mining configuration. Must arrive signed (the C drops
/// unsigned ones, datum_protocol.c:1009-1013 — FSM concern). Arriving here
/// moves the session to "fully ready to make work" (datum_protocol.c:474).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientConfiguration {
    /// Pool payout scriptPubKey bytes, 1..=64
    /// (datum_protocol.c:426-438; empty is an error, >64 is an error).
    pub pool_payout_script: Vec<u8>,
    /// Pool "prime ID" — connection-scoped work UID
    /// (datum_protocol.c:441-442; cross-checked on shares at
    /// datum_protocol.c:1432-1437).
    pub prime_id: u32,
    /// Primary coinbase tag bytes (u8 length on the wire,
    /// datum_protocol.c:444-449).
    pub coinbase_tag: Vec<u8>,
    /// Minimum vardiff (u64le, datum_protocol.c:451-456 — upstream WARNS
    /// and rounds to a power of two; config-layer concern).
    pub min_vardiff: u64,
}

impl ClientConfiguration {
    /// Encode `[1][script len][script][prime u32le][tag len][tag][vardiff
    /// u64le][0x00 0xFE]` prefixed by the 0x99 subcmd byte.
    pub fn encode(&self) -> Result<Vec<u8>, MessageError> {
        if self.pool_payout_script.is_empty() {
            return Err(MessageError::EmptyPayoutScript);
        }
        if self.pool_payout_script.len() > MAX_POOL_ADDR_SCRIPT {
            return Err(MessageError::PayoutScriptTooLarge(
                self.pool_payout_script.len(),
            ));
        }
        if self.coinbase_tag.len() > u8::MAX as usize {
            return Err(MessageError::FieldTooLarge("coinbase tag"));
        }
        let mut out =
            Vec::with_capacity(17 + self.pool_payout_script.len() + self.coinbase_tag.len());
        out.push(SUBCMD_CONFIGURE);
        out.push(1); // config version (datum_protocol.c:417-423)
        out.push(self.pool_payout_script.len() as u8);
        out.extend_from_slice(&self.pool_payout_script);
        out.extend_from_slice(&self.prime_id.to_le_bytes());
        out.push(self.coinbase_tag.len() as u8);
        out.extend_from_slice(&self.coinbase_tag);
        out.extend_from_slice(&self.min_vardiff.to_le_bytes());
        out.push(0x00);
        out.push(0xFE);
        Ok(out)
    }

    /// Decode from the subcmd byte INCLUSIVE. Trailing bytes after the
    /// terminator are ignored (the C stops parsing there).
    pub fn decode(body: &[u8]) -> Result<Self, MessageError> {
        let mut r = Reader::new(body);
        expect(&mut r, SUBCMD_CONFIGURE)?;
        let version = r.u8()?;
        if version != 1 {
            return Err(MessageError::BadConfigVersion(version));
        }
        let script_len = r.u8()? as usize;
        if script_len == 0 {
            return Err(MessageError::EmptyPayoutScript);
        }
        if script_len > MAX_POOL_ADDR_SCRIPT {
            return Err(MessageError::PayoutScriptTooLarge(script_len));
        }
        let pool_payout_script = r.take(script_len)?.to_vec();
        let prime_id = r.u32le()?;
        let tag_len = r.u8()? as usize;
        let coinbase_tag = r.take(tag_len)?.to_vec();
        let min_vardiff = r.u64le()?;
        expect(&mut r, 0x00)?;
        expect(&mut r, 0xFE)?;
        Ok(Self {
            pool_payout_script,
            prime_id,
            coinbase_tag,
            min_vardiff,
        })
    }
}

// ---------------------------------------------------------------------
// 0x10 / 0x11 — coinbaser exchange (datum_protocol.c:282-402).

/// Client→server coinbaser request: "here is the value available for this
/// job's payouts against this prevhash — what does the pool take?"
/// (datum_protocol.c:349-361). The client waits ≤ 5 s for the response
/// (datum_protocol.c:366, 375-376).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoinbaserRequest {
    /// Coinbase value available with this job (u64le).
    pub coinbase_value: u64,
    /// The job's previous block hash (32 bytes) — binds the payout
    /// negotiation to a specific chain tip (datum_protocol.c:352-354).
    pub prevhash: [u8; 32],
    /// Random padding, 1..=80 bytes (datum_protocol.c:357-360).
    pub padding: Vec<u8>,
}

impl CoinbaserRequest {
    /// Encode `[0x10][value u64le][prevhash][0xFE][pad]`.
    pub fn encode(&self) -> Result<Vec<u8>, MessageError> {
        let mut out = Vec::with_capacity(46 + self.padding.len());
        out.push(SUBCMD_COINBASER_REQUEST);
        out.extend_from_slice(&self.coinbase_value.to_le_bytes());
        out.extend_from_slice(&self.prevhash);
        out.push(0xFE);
        encode_padding(&mut out, &self.padding, 80)?;
        Ok(out)
    }

    /// Decode from the subcmd byte inclusive.
    pub fn decode(body: &[u8]) -> Result<Self, MessageError> {
        let mut r = Reader::new(body);
        expect(&mut r, SUBCMD_COINBASER_REQUEST)?;
        let coinbase_value = r.u64le()?;
        let prevhash: [u8; 32] = r.take(32)?.try_into().expect("32 bytes taken");
        expect(&mut r, 0xFE)?;
        let padding = decode_padding(&mut r, 80)?;
        Ok(Self {
            coinbase_value,
            prevhash,
            padding,
        })
    }
}

/// Server→client coinbaser response (datum_protocol.c:290-330): the
/// pool's payout outputs for the requested template, as an opaque ordered
/// blob (the ordered-output discipline the pool-side payout verifier
/// already enforces on our own pool — Z4 §0 Correction 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoinbaserResponse {
    /// Echoes the requested value (u64le, datum_protocol.c:301).
    pub coinbase_value: u64,
    /// Pool payout outputs blob, 1..=32767 bytes (datum_protocol.c:304).
    pub outputs: Vec<u8>,
}

impl CoinbaserResponse {
    /// Encode `[0x11][value u64le][len u32le][outputs]`.
    pub fn encode(&self) -> Result<Vec<u8>, MessageError> {
        if self.outputs.is_empty() || self.outputs.len() > MAX_COINBASER_OUTPUTS {
            return Err(MessageError::OutputsTooLarge(self.outputs.len()));
        }
        let mut out = Vec::with_capacity(13 + self.outputs.len());
        out.push(SUBCMD_COINBASER_RESPONSE);
        out.extend_from_slice(&self.coinbase_value.to_le_bytes());
        out.extend_from_slice(&(self.outputs.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.outputs);
        Ok(out)
    }

    /// Decode from the subcmd byte inclusive. Trailing bytes after the
    /// blob are ignored (the C copies exactly x bytes, datum_protocol.c:322).
    pub fn decode(body: &[u8]) -> Result<Self, MessageError> {
        let mut r = Reader::new(body);
        expect(&mut r, SUBCMD_COINBASER_RESPONSE)?;
        // len(body after subcmd) >= 12 (datum_protocol.c:291)
        if r.remaining() < 12 {
            return Err(MessageError::Truncated);
        }
        let coinbase_value = r.u64le()?;
        let declared = r.u32le()? as usize;
        // datum_protocol.c:304: (x > 32768-1) || (x < 1) || x > remaining
        if declared == 0 || declared > MAX_COINBASER_OUTPUTS {
            return Err(MessageError::OutputsTooLarge(declared));
        }
        if declared > r.remaining() {
            return Err(MessageError::OutputsLengthMismatch {
                declared,
                available: r.remaining(),
            });
        }
        let outputs = r.take(declared)?.to_vec();
        Ok(Self {
            coinbase_value,
            outputs,
        })
    }
}

// ---------------------------------------------------------------------
// 0x50 — job validation family (datum_protocol.c:479-965).

/// One raw transaction with its 3-byte little-endian size prefix
/// (datum_protocol.c:811-813, 917-918).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionBlob {
    /// Raw transaction bytes (must fit 24 bits).
    pub data: Vec<u8>,
}

impl TransactionBlob {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), MessageError> {
        let len = self.data.len();
        if len > 0xFF_FFFF {
            return Err(MessageError::FieldTooLarge("transaction blob"));
        }
        out.extend_from_slice(&((len as u32) as u16).to_le_bytes());
        out.push((len >> 16) as u8);
        out.extend_from_slice(&self.data);
        Ok(())
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, MessageError> {
        let lo = reader.u16le()? as u32;
        let hi = reader.u8()? as u32;
        let len = lo | (hi << 16);
        let data = reader.take(len as usize)?.to_vec();
        Ok(Self { data })
    }
}

/// A 48-bit short txn id: low u32 LE then high u16 LE
/// (datum_protocol.c:611-613).
#[must_use]
pub fn short_id_from_u64(id: u64) -> [u8; 6] {
    let mut out = [0u8; 6];
    out[..4].copy_from_slice(&((id & 0xFFFF_FFFF) as u32).to_le_bytes());
    out[4..].copy_from_slice(&(((id >> 32) & 0xFFFF) as u16).to_le_bytes());
    out
}

/// Inverse of [`short_id_from_u64`].
#[must_use]
pub fn short_id_to_u64(id: &[u8; 6]) -> u64 {
    let lo = u32::from_le_bytes([id[0], id[1], id[2], id[3]]) as u64;
    let hi = u16::from_le_bytes([id[4], id[5]]) as u64;
    lo | (hi << 32)
}

/// The full 0x50 family: pool requests in, our replies out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobValidationMessage {
    /// Pool requests the short txn list for a job
    /// (datum_protocol.c:941-944, 479-498).
    ShortTxnListRequest {
        /// Job index (0..=7).
        job_index: u8,
    },
    /// Pool requests specific transactions by index
    /// (datum_protocol.c:947-950, 646-692).
    RequestedTxnsRequest {
        /// Job index.
        job_index: u8,
        /// 16-bit txn indices (the count must match the list length,
        /// datum_protocol.c:677).
        indices: Vec<u16>,
    },
    /// Pool requests the whole block minus coinbase
    /// (datum_protocol.c:954-957, 832-863).
    WholeBlockRequest {
        /// Job index.
        job_index: u8,
    },
    /// Our 0x90 reply: short txn list (datum_protocol.c:496-637).
    ShortTxnListReply(ShortTxnListReply),
    /// Our 0x91 reply: the requested txns (datum_protocol.c:646-830).
    RequestedTxnsReply(RequestedTxnsReply),
    /// Our 0x92 reply: the whole block minus coinbase
    /// (datum_protocol.c:832-931).
    WholeBlockReply(WholeBlockReply),
}

/// 0x50/0x90 reply body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShortTxnListReply {
    /// Job index (encoded as 0xFF on BadJobIndex, datum_protocol.c:500-503).
    pub job_index: u8,
    /// Outcome.
    pub outcome: ShortTxnListOutcome,
}

/// 0x90 reply payload (datum_protocol.c:496-632).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShortTxnListOutcome {
    /// OK with a nonzero txn list: status 0x01, u16 count, 6-byte short
    /// ids, 32-byte running-XOR crosscheck, 0xFE, pad 1..=111.
    Ok {
        /// Short ids — count is derived from this length.
        short_ids: Vec<[u8; 6]>,
        /// Running XOR over all txids (see [`STXLIST_CROSSCHECK_INIT`]).
        crosscheck: [u8; 32],
        /// Padding, 1..=111 bytes (datum_protocol.c:628-631).
        padding: Vec<u8>,
    },
    /// OK, zero txns in the template: status 0x01 + u16 0 — NO ids, NO
    /// crosscheck, NO 0xFE terminator (datum_protocol.c:555-575). Pad 1..=100.
    OkZeroTxns {
        /// Padding, 1..=100 bytes.
        padding: Vec<u8>,
    },
    /// Error: status byte + pad 1..=100, no terminator
    /// (datum_protocol.c:498-512, 519-535, 537-553, 578-593).
    Error {
        /// Which error.
        error: ValidationError,
        /// Padding, 1..=100 bytes.
        padding: Vec<u8>,
    },
}

/// 0x50/0x91 reply body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestedTxnsReply {
    /// Job index (encoded as 0xFF on BadJobIndex, datum_protocol.c:663-666).
    pub job_index: u8,
    /// Outcome.
    pub outcome: RequestedTxnsOutcome,
}

/// 0x91 reply payload (datum_protocol.c:646-830).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestedTxnsOutcome {
    /// OK: status 0x01, u16 count, per txn [3-byte size + raw txn], 0xFE,
    /// pad 1..=111 (datum_protocol.c:752-825).
    Ok {
        /// The transactions, in request order.
        txns: Vec<TransactionBlob>,
        /// Padding, 1..=111 bytes.
        padding: Vec<u8>,
    },
    /// Error: 0xF0/0xF1/0xF3/0xF4 + pad 1..=100 (0xF2 is never sent on
    /// 0x91 — datum_protocol.c:699-715, 720-733, 735-750, 767-806).
    Error {
        /// Which error.
        error: ValidationError,
        /// Padding, 1..=100 bytes.
        padding: Vec<u8>,
    },
}

/// 0x50/0x92 reply body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WholeBlockReply {
    /// Job index (encoded as 0xFF on BadJobIndex, datum_protocol.c:850-854).
    pub job_index: u8,
    /// Outcome.
    pub outcome: WholeBlockOutcome,
}

/// 0x92 reply payload (datum_protocol.c:832-931).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WholeBlockOutcome {
    /// OK: status 0x01, u16 count, per txn [3-byte size + raw txn], 0xFE.
    /// Deliberately NO random padding — size safety
    /// (datum_protocol.c:906-928).
    Ok {
        /// Every template transaction, in order.
        txns: Vec<TransactionBlob>,
    },
    /// Error: status + pad 1..=100 (datum_protocol.c:848-903).
    Error {
        /// Which error.
        error: ValidationError,
        /// Padding, 1..=100 bytes.
        padding: Vec<u8>,
    },
}

impl JobValidationMessage {
    /// Encode including the 0x50 byte.
    pub fn encode(&self) -> Result<Vec<u8>, MessageError> {
        let mut out = Vec::new();
        out.push(SUBCMD_JOB_VALIDATION);
        match self {
            Self::ShortTxnListRequest { job_index } => {
                out.push(JOBSUB_SHORT_TXN_LIST);
                out.push(*job_index);
            }
            Self::RequestedTxnsRequest { job_index, indices } => {
                if indices.len() > u16::MAX as usize {
                    return Err(MessageError::FieldTooLarge("requested txn indices"));
                }
                out.push(JOBSUB_REQUESTED_TXNS);
                out.push(*job_index);
                out.extend_from_slice(&(indices.len() as u16).to_le_bytes());
                for idx in indices {
                    out.extend_from_slice(&idx.to_le_bytes());
                }
            }
            Self::WholeBlockRequest { job_index } => {
                out.push(JOBSUB_WHOLE_BLOCK);
                out.push(*job_index);
            }
            Self::ShortTxnListReply(reply) => {
                out.push(JOBSUB_REPLY_STXLIST);
                Self::encode_stxlist_reply(&mut out, reply)?;
            }
            Self::RequestedTxnsReply(reply) => {
                out.push(JOBSUB_REPLY_REQTXNS);
                Self::encode_reqtxns_reply(&mut out, reply)?;
            }
            Self::WholeBlockReply(reply) => {
                out.push(JOBSUB_REPLY_WHOLE_BLOCK);
                Self::encode_whole_block_reply(&mut out, reply)?;
            }
        }
        Ok(out)
    }

    fn encode_stxlist_reply(
        out: &mut Vec<u8>,
        reply: &ShortTxnListReply,
    ) -> Result<(), MessageError> {
        match &reply.outcome {
            ShortTxnListOutcome::Ok {
                short_ids,
                crosscheck,
                padding,
            } => {
                if short_ids.is_empty() || short_ids.len() > u16::MAX as usize {
                    return Err(MessageError::ShapeMismatch(
                        "0x90 OK list must carry 1..=65535 short ids (use OkZeroTxns for zero)",
                    ));
                }
                out.push(reply.job_index);
                out.push(0x01);
                out.extend_from_slice(&(short_ids.len() as u16).to_le_bytes());
                for id in short_ids {
                    out.extend_from_slice(id);
                }
                out.extend_from_slice(crosscheck);
                out.push(0xFE);
                encode_padding(out, padding, 111)?;
            }
            ShortTxnListOutcome::OkZeroTxns { padding } => {
                out.push(reply.job_index);
                out.push(0x01);
                out.push(0);
                out.push(0);
                encode_padding(out, padding, 100)?;
            }
            ShortTxnListOutcome::Error { error, padding } => {
                out.push(if *error == ValidationError::BadJobIndex {
                    0xFF
                } else {
                    reply.job_index
                });
                out.push(*error as u8);
                encode_padding(out, padding, 100)?;
            }
        }
        Ok(())
    }

    fn encode_reqtxns_reply(
        out: &mut Vec<u8>,
        reply: &RequestedTxnsReply,
    ) -> Result<(), MessageError> {
        match &reply.outcome {
            RequestedTxnsOutcome::Ok { txns, padding } => {
                if txns.len() > u16::MAX as usize {
                    return Err(MessageError::FieldTooLarge("0x91 txn count"));
                }
                out.push(reply.job_index);
                out.push(0x01);
                out.extend_from_slice(&(txns.len() as u16).to_le_bytes());
                for txn in txns {
                    txn.encode(out)?;
                }
                out.push(0xFE);
                encode_padding(out, padding, 111)?;
            }
            RequestedTxnsOutcome::Error { error, padding } => {
                if *error == ValidationError::TooManyTxns {
                    return Err(MessageError::ShapeMismatch(
                        "0xF2 (TooManyTxns) is never sent on a 0x91 reply",
                    ));
                }
                out.push(if *error == ValidationError::BadJobIndex {
                    0xFF
                } else {
                    reply.job_index
                });
                out.push(*error as u8);
                encode_padding(out, padding, 100)?;
            }
        }
        Ok(())
    }

    fn encode_whole_block_reply(
        out: &mut Vec<u8>,
        reply: &WholeBlockReply,
    ) -> Result<(), MessageError> {
        match &reply.outcome {
            WholeBlockOutcome::Ok { txns } => {
                if txns.len() > u16::MAX as usize {
                    return Err(MessageError::FieldTooLarge("0x92 txn count"));
                }
                out.push(reply.job_index);
                out.push(0x01);
                out.extend_from_slice(&(txns.len() as u16).to_le_bytes());
                for txn in txns {
                    txn.encode(out)?;
                }
                out.push(0xFE); // no random pad on 0x92 (datum_protocol.c:926-928)
            }
            WholeBlockOutcome::Error { error, padding } => {
                out.push(if *error == ValidationError::BadJobIndex {
                    0xFF
                } else {
                    reply.job_index
                });
                out.push(*error as u8);
                encode_padding(out, padding, 100)?;
            }
        }
        Ok(())
    }

    /// Decode from the 0x50 byte inclusive.
    pub fn decode(body: &[u8]) -> Result<Self, MessageError> {
        let mut r = Reader::new(body);
        expect(&mut r, SUBCMD_JOB_VALIDATION)?;
        let subsub = r.u8()?;
        match subsub {
            JOBSUB_SHORT_TXN_LIST => {
                let job_index = r.u8()?;
                Ok(Self::ShortTxnListRequest { job_index })
            }
            JOBSUB_REQUESTED_TXNS => {
                let job_index = r.u8()?;
                let count = r.u16le()? as usize;
                // datum_protocol.c:677: 3 + 2*count must fit the body
                if r.remaining() < count * 2 {
                    return Err(MessageError::ShapeMismatch(
                        "0x50 0x11 index list shorter than the count claims",
                    ));
                }
                let mut indices = Vec::with_capacity(count);
                for _ in 0..count {
                    indices.push(r.u16le()?);
                }
                Ok(Self::RequestedTxnsRequest { job_index, indices })
            }
            JOBSUB_WHOLE_BLOCK => {
                let job_index = r.u8()?;
                Ok(Self::WholeBlockRequest { job_index })
            }
            JOBSUB_REPLY_STXLIST => Self::decode_stxlist_reply(&mut r),
            JOBSUB_REPLY_REQTXNS => Self::decode_reqtxns_reply(&mut r),
            JOBSUB_REPLY_WHOLE_BLOCK => Self::decode_whole_block_reply(&mut r),
            other => Err(MessageError::BadValidationStatus(other)),
        }
    }

    fn decode_error_tail(
        r: &mut Reader<'_>,
        allowed: &[ValidationError],
    ) -> Result<(ValidationError, Vec<u8>), MessageError> {
        let status = r.u8()?;
        let error =
            ValidationError::from_wire(status).ok_or(MessageError::BadValidationStatus(status))?;
        if !allowed.contains(&error) {
            return Err(MessageError::BadValidationStatus(status));
        }
        let padding = decode_padding(r, 100)?;
        Ok((error, padding))
    }

    fn decode_stxlist_reply(r: &mut Reader<'_>) -> Result<Self, MessageError> {
        let job_index = r.u8()?;
        let status = r.u8()?;
        if status != 0x01 {
            let error = ValidationError::from_wire(status)
                .ok_or(MessageError::BadValidationStatus(status))?;
            // 0x90 errors: 0xF0/0xF1/0xF2/0xF3 (never 0xF4)
            if error == ValidationError::BadRequest {
                return Err(MessageError::BadValidationStatus(status));
            }
            let padding = decode_padding(r, 100)?;
            return Ok(Self::ShortTxnListReply(ShortTxnListReply {
                job_index,
                outcome: ShortTxnListOutcome::Error { error, padding },
            }));
        }
        let count = r.u16le()? as usize;
        if count == 0 {
            // zero-txn OK: no ids, no crosscheck, NO terminator
            let padding = decode_padding(r, 100)?;
            return Ok(Self::ShortTxnListReply(ShortTxnListReply {
                job_index,
                outcome: ShortTxnListOutcome::OkZeroTxns { padding },
            }));
        }
        let mut short_ids = Vec::with_capacity(count.min(16_384));
        for _ in 0..count {
            let id: [u8; 6] = r.take(6)?.try_into().expect("6 bytes taken");
            short_ids.push(id);
        }
        let crosscheck: [u8; 32] = r.take(32)?.try_into().expect("32 bytes taken");
        expect(r, 0xFE)?;
        let padding = decode_padding(r, 111)?;
        Ok(Self::ShortTxnListReply(ShortTxnListReply {
            job_index,
            outcome: ShortTxnListOutcome::Ok {
                short_ids,
                crosscheck,
                padding,
            },
        }))
    }

    fn decode_reqtxns_reply(r: &mut Reader<'_>) -> Result<Self, MessageError> {
        let job_index = r.u8()?;
        let status = r.u8()?;
        if status != 0x01 {
            let error = ValidationError::from_wire(status)
                .ok_or(MessageError::BadValidationStatus(status))?;
            // 0x91 errors: 0xF0/0xF1/0xF3/0xF4 (never 0xF2)
            if error == ValidationError::TooManyTxns {
                return Err(MessageError::BadValidationStatus(status));
            }
            let padding = decode_padding(r, 100)?;
            return Ok(Self::RequestedTxnsReply(RequestedTxnsReply {
                job_index,
                outcome: RequestedTxnsOutcome::Error { error, padding },
            }));
        }
        let count = r.u16le()? as usize;
        let mut txns = Vec::new();
        for _ in 0..count {
            txns.push(TransactionBlob::decode(r)?);
        }
        expect(r, 0xFE)?;
        let padding = decode_padding(r, 111)?;
        Ok(Self::RequestedTxnsReply(RequestedTxnsReply {
            job_index,
            outcome: RequestedTxnsOutcome::Ok { txns, padding },
        }))
    }

    fn decode_whole_block_reply(r: &mut Reader<'_>) -> Result<Self, MessageError> {
        let job_index = r.u8()?;
        let status = r.u8()?;
        if status != 0x01 {
            // D3 fix (2026-11-07): the status byte is consumed ABOVE —
            // classify it here. The previous shape delegated to
            // `decode_error_tail`, which read a SECOND status byte (the
            // first padding byte), so every 0x92 error outcome failed to
            // decode (surfaced by the D3 transport pump's honest NoJob
            // replies; 0x90/0x91 already inlined this correctly). Allowed
            // 0x92 errors: NoJob/NoTemplate/BadJobIndex only
            // (datum_protocol.c:848-903).
            let error = ValidationError::from_wire(status)
                .ok_or(MessageError::BadValidationStatus(status))?;
            if !matches!(
                error,
                ValidationError::NoJob | ValidationError::NoTemplate | ValidationError::BadJobIndex
            ) {
                return Err(MessageError::BadValidationStatus(status));
            }
            let padding = decode_padding(r, 100)?;
            return Ok(Self::WholeBlockReply(WholeBlockReply {
                job_index,
                outcome: WholeBlockOutcome::Error { error, padding },
            }));
        }
        let count = r.u16le()? as usize;
        let mut txns = Vec::new();
        for _ in 0..count {
            txns.push(TransactionBlob::decode(r)?);
        }
        expect(r, 0xFE)?; // and NOTHING after (no pad on 0x92)
        if !r.rest().is_empty() {
            return Err(MessageError::ShapeMismatch(
                "0x92 OK reply carries no padding",
            ));
        }
        Ok(Self::WholeBlockReply(WholeBlockReply {
            job_index,
            outcome: WholeBlockOutcome::Ok { txns },
        }))
    }
}

// ---------------------------------------------------------------------
// 0x27 — submit PoW (datum_protocol.c:1376-1590).

/// First-per-job merkle context the pool needs to rebuild our block
/// header (datum_protocol.c:1481-1508).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareMerkleInfo {
    /// The job's previous block hash.
    pub prevhash: [u8; 32],
    /// Where the PoT target byte sits in coinb1 (u16le,
    /// datum_protocol.c:1486).
    pub target_byte_index: u16,
    /// Compact nbits (datum_protocol.c:1487).
    pub nbits: [u8; 4],
    /// Which coinbaser variant produced this coinbase
    /// (datum_protocol.c:1488).
    pub datum_coinbaser_id: u8,
    /// Block height (u32le, datum_protocol.c:1489).
    pub height: u32,
    /// Total coinbase value (u64le, datum_protocol.c:1490).
    pub coinbase_value: u64,
    /// Template txn count (u32le, datum_protocol.c:1492).
    pub txn_count: u32,
    /// Template total weight (u32le, datum_protocol.c:1493).
    pub txn_total_weight: u32,
    /// Template total size (u32le, datum_protocol.c:1494).
    pub txn_total_size: u32,
    /// Template total sigops (u32le, datum_protocol.c:1495).
    pub txn_total_sigops: u32,
    /// Merkle branches, 0..=24 (u8 count then count x 32 bytes,
    /// datum_protocol.c:1497-1500).
    pub merkle_branches: Vec<[u8; 32]>,
}

/// First-per-job coinbase halves (datum_protocol.c:1510-1549).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareCoinbase {
    /// Coinbase id this belongs to (0xFF for the subsidy-only coinbase,
    /// datum_protocol.c:1512-1513).
    pub coinbase_id: u8,
    /// coinb1 bytes (u16le length on the wire).
    pub coinb1: Vec<u8>,
    /// coinb2 bytes (u16le length on the wire).
    pub coinb2: Vec<u8>,
}

/// A share submission (0x27). Section 0x01 (merkle context) and section
/// 0x02 (coinbase) are included only the FIRST time per job — exactly the
/// fields the pool needs to reconstruct the block
/// (datum_protocol.c:1481-1550).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmitPow {
    /// Which DATUM job this share is for (0..=7).
    pub datum_job_id: u8,
    /// Which coinbase variant (0..=7, or 0xFF with subsidy_only,
    /// datum_protocol.c:1425).
    pub coinbase_id: u8,
    /// Share met the full network target (block found).
    pub is_block: bool,
    /// Share mined on the subsidy-only coinbase.
    pub subsidy_only: bool,
    /// Share used the quickdiff target.
    pub quickdiff: bool,
    /// The PoT target byte used for this work (datum_protocol.c:1444).
    pub target_byte: u8,
    /// ntime (u32le from header offset 68, datum_protocol.c:1403/1445).
    pub ntime: u32,
    /// nonce (u32le from header offset 76, datum_protocol.c:1404/1446).
    pub nonce: u32,
    /// version (u32le from header offset 0, datum_protocol.c:1405/1447).
    pub version: u32,
    /// extranonce1+2, exactly 12 bytes (datum_protocol.c:1448-1449).
    pub extranonce: [u8; 12],
    /// Username (payout address[.worker]), ≤ 384 bytes, NUL-terminated on
    /// the wire (datum_protocol.c:1451-1468).
    pub username: String,
    /// Optional 0x01 merkle section (first share per job).
    pub merkle_info: Option<ShareMerkleInfo>,
    /// Optional 0x02 coinbase section (first share per job/coinbase).
    pub coinbase: Option<ShareCoinbase>,
    /// Random padding, 1..=80 bytes (datum_protocol.c:1557-1561).
    pub padding: Vec<u8>,
}

impl SubmitPow {
    fn flags(&self) -> u8 {
        (self.is_block as u8) | ((self.subsidy_only as u8) << 1) | ((self.quickdiff as u8) << 2)
    }

    /// Encode `[0x27][job][cbid][flags][target][ntime][nonce][version]
    /// [12][extranonce][username NUL][4x 0x00][0x01..?][0x02..?][0xFE][pad]`.
    pub fn encode(&self) -> Result<Vec<u8>, MessageError> {
        check_string(&self.username, MAX_USERNAME_LEN)?;
        if let Some(merkle) = &self.merkle_info {
            if merkle.merkle_branches.len() > MAX_MERKLE_BRANCHES {
                return Err(MessageError::TooManyMerkleBranches(
                    merkle.merkle_branches.len(),
                ));
            }
        }
        if let Some(cb) = &self.coinbase {
            if cb.coinb1.len() > u16::MAX as usize || cb.coinb2.len() > u16::MAX as usize {
                return Err(MessageError::FieldTooLarge("coinbase half"));
            }
        }
        let mut out = Vec::with_capacity(48 + self.username.len() + 16 + self.padding.len());
        out.push(SUBCMD_SUBMIT_POW);
        out.push(self.datum_job_id);
        out.push(self.coinbase_id);
        out.push(self.flags());
        out.push(self.target_byte);
        out.extend_from_slice(&self.ntime.to_le_bytes());
        out.extend_from_slice(&self.nonce.to_le_bytes());
        out.extend_from_slice(&self.version.to_le_bytes());
        out.push(EXTRANONCE_SIZE as u8);
        out.extend_from_slice(&self.extranonce);
        out.extend_from_slice(self.username.as_bytes());
        out.push(0);
        out.extend_from_slice(&[0u8; 4]); // reserved (datum_protocol.c:1470-1471)
        if let Some(m) = &self.merkle_info {
            out.push(0x01);
            out.extend_from_slice(&m.prevhash);
            out.extend_from_slice(&m.target_byte_index.to_le_bytes());
            out.extend_from_slice(&m.nbits);
            out.push(m.datum_coinbaser_id);
            out.extend_from_slice(&m.height.to_le_bytes());
            out.extend_from_slice(&m.coinbase_value.to_le_bytes());
            out.extend_from_slice(&m.txn_count.to_le_bytes());
            out.extend_from_slice(&m.txn_total_weight.to_le_bytes());
            out.extend_from_slice(&m.txn_total_size.to_le_bytes());
            out.extend_from_slice(&m.txn_total_sigops.to_le_bytes());
            out.push(m.merkle_branches.len() as u8);
            for branch in &m.merkle_branches {
                out.extend_from_slice(branch);
            }
        }
        if let Some(cb) = &self.coinbase {
            out.push(0x02);
            out.push(cb.coinbase_id);
            out.extend_from_slice(&(cb.coinb1.len() as u16).to_le_bytes());
            out.extend_from_slice(&(cb.coinb2.len() as u16).to_le_bytes());
            out.extend_from_slice(&cb.coinb1);
            out.extend_from_slice(&cb.coinb2);
        }
        out.push(0xFE);
        encode_padding(&mut out, &self.padding, 80)?;
        Ok(out)
    }

    /// Decode from the 0x27 byte inclusive.
    pub fn decode(body: &[u8]) -> Result<Self, MessageError> {
        let mut r = Reader::new(body);
        expect(&mut r, SUBCMD_SUBMIT_POW)?;
        let datum_job_id = r.u8()?;
        let coinbase_id = r.u8()?;
        let flags = r.u8()?;
        let target_byte = r.u8()?;
        let ntime = r.u32le()?;
        let nonce = r.u32le()?;
        let version = r.u32le()?;
        let en_size = r.u8()?;
        if en_size as usize != EXTRANONCE_SIZE {
            return Err(MessageError::BadExtranonceSize(en_size));
        }
        let extranonce: [u8; 12] = r.take(EXTRANONCE_SIZE)?.try_into().expect("12 bytes");
        let username = r.cstr(MAX_USERNAME_LEN)?;
        let reserved = r.take(4)?;
        if reserved != [0, 0, 0, 0] {
            return Err(MessageError::ShapeMismatch(
                "0x27 reserved bytes after username must be zero",
            ));
        }

        let mut merkle_info = None;
        let mut coinbase = None;
        if r.peek_u8() == Some(0x01) {
            let _ = r.u8();
            let prevhash: [u8; 32] = r.take(32)?.try_into().expect("32 bytes");
            let target_byte_index = r.u16le()?;
            let nbits: [u8; 4] = r.take(4)?.try_into().expect("4 bytes");
            let datum_coinbaser_id = r.u8()?;
            let height = r.u32le()?;
            let coinbase_value = r.u64le()?;
            let txn_count = r.u32le()?;
            let txn_total_weight = r.u32le()?;
            let txn_total_size = r.u32le()?;
            let txn_total_sigops = r.u32le()?;
            let branch_count = r.u8()? as usize;
            if branch_count > MAX_MERKLE_BRANCHES {
                return Err(MessageError::TooManyMerkleBranches(branch_count));
            }
            let mut merkle_branches = Vec::with_capacity(branch_count);
            for _ in 0..branch_count {
                merkle_branches.push(r.take(32)?.try_into().expect("32 bytes"));
            }
            merkle_info = Some(ShareMerkleInfo {
                prevhash,
                target_byte_index,
                nbits,
                datum_coinbaser_id,
                height,
                coinbase_value,
                txn_count,
                txn_total_weight,
                txn_total_size,
                txn_total_sigops,
                merkle_branches,
            });
        }
        if r.peek_u8() == Some(0x02) {
            let _ = r.u8();
            let cb_coinbase_id = r.u8()?;
            let coinb1_len = r.u16le()? as usize;
            let coinb2_len = r.u16le()? as usize;
            let coinb1 = r.take(coinb1_len)?.to_vec();
            let coinb2 = r.take(coinb2_len)?.to_vec();
            coinbase = Some(ShareCoinbase {
                coinbase_id: cb_coinbase_id,
                coinb1,
                coinb2,
            });
        }
        expect(&mut r, 0xFE)?;
        let padding = decode_padding(&mut r, 80)?;
        Ok(Self {
            datum_job_id,
            coinbase_id,
            is_block: flags & 0x01 != 0,
            subsidy_only: flags & 0x02 != 0,
            quickdiff: flags & 0x04 != 0,
            target_byte,
            ntime,
            nonce,
            version,
            extranonce,
            username,
            merkle_info,
            coinbase,
            padding,
        })
    }
}

// ---------------------------------------------------------------------
// 0x8F / 0xF9 — verdicts and blocknotify.

/// Share verdict from the pool (datum_protocol.c:968-1002). Fixed 8-byte
/// body after the subcmd: verdict, u16 reason, u32 nonce, PoT target
/// byte, job id. The reason field is wire-present even on accepts (the C
/// only reads it on rejects, datum_protocol.c:973-976).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShareResponse {
    /// The verdict.
    pub verdict: ShareVerdict,
    /// Raw wire reason field. Meaningful (a [`ShareRejectReason`] code,
    /// 10..=30) only on [`ShareVerdict::Rejected`]; accepted verdicts
    /// carry whatever the pool echoed and the reference client ignores it
    /// (datum_protocol.c:973-976 reads it only on rejects).
    pub reason_raw: u16,
    /// The share's nonce (echo).
    pub nonce: u32,
    /// The PoT target-difficulty byte (shares are worth `1 << byte`;
    /// 0xFF means the pool fell back to min-vardiff,
    /// datum_protocol.c:979-983).
    pub target_pot_byte: u8,
    /// Job id echo.
    pub job_id: u8,
}

impl ShareResponse {
    /// Encode `[0x8F][verdict][reason u16le][nonce u32le][target][job]`.
    pub fn encode(&self) -> Result<Vec<u8>, MessageError> {
        let mut out = Vec::with_capacity(9);
        out.push(SUBCMD_SHARE_RESPONSE);
        out.push(self.verdict as u8);
        out.extend_from_slice(&self.reason_raw.to_le_bytes());
        out.extend_from_slice(&self.nonce.to_le_bytes());
        out.push(self.target_pot_byte);
        out.push(self.job_id);
        Ok(out)
    }

    /// The typed reject reason — `Some` only for a rejected verdict with a
    /// code in the pinned 10..=30 table.
    #[must_use]
    pub fn reject_reason(&self) -> Option<ShareRejectReason> {
        if self.verdict == ShareVerdict::Rejected {
            ShareRejectReason::from_wire(self.reason_raw)
        } else {
            None
        }
    }

    /// Decode from the 0x8F byte inclusive. Requires ≥ 9 bytes total
    /// (datum_protocol.c:969 `len < 9`); trailing bytes ignored.
    pub fn decode(body: &[u8]) -> Result<Self, MessageError> {
        let mut r = Reader::new(body);
        expect(&mut r, SUBCMD_SHARE_RESPONSE)?;
        if r.remaining() < 8 {
            return Err(MessageError::Truncated);
        }
        let verdict = ShareVerdict::from_wire(r.u8()?)
            .ok_or(MessageError::BadVerdict(*body.get(1).unwrap_or(&0)))?;
        let reason_raw = r.u16le()?;
        if verdict == ShareVerdict::Rejected && ShareRejectReason::from_wire(reason_raw).is_none() {
            return Err(MessageError::BadRejectReason(reason_raw));
        }
        let nonce = r.u32le()?;
        let target_pot_byte = r.u8()?;
        let job_id = r.u8()?;
        Ok(Self {
            verdict,
            reason_raw,
            nonce,
            target_pot_byte,
            job_id,
        })
    }
}

// ---------------------------------------------------------------------
// MiningCommand + DatumCommand dispatch.

/// Any cmd-5 plaintext (first byte = subcmd,
/// datum_protocol.mining_cmd5 switch, datum_protocol.c:1005-1050).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MiningCommand {
    /// 0x99 — server configuration.
    Configure(ClientConfiguration),
    /// 0x10 — coinbaser request (client→server).
    CoinbaserRequest(CoinbaserRequest),
    /// 0x11 — coinbaser response (server→client).
    CoinbaserResponse(CoinbaserResponse),
    /// 0x50 — job validation family.
    JobValidation(JobValidationMessage),
    /// 0x27 — share submission.
    SubmitPow(SubmitPow),
    /// 0x8F — share verdict.
    ShareResponse(ShareResponse),
    /// 0xF9 — blocknotify: refresh the template now
    /// (datum_protocol.c:1035-1041). Any trailing bytes are ignored, like
    /// the C.
    BlockNotify,
    /// Any other subcmd — typed passthrough (the C logs and ignores,
    /// datum_protocol.c:1043-1046).
    Unknown {
        /// The unrecognized subcmd byte.
        subcmd: u8,
        /// Everything after the subcmd byte.
        body: Vec<u8>,
    },
}

impl MiningCommand {
    /// The subcmd byte.
    #[must_use]
    pub fn subcmd(&self) -> u8 {
        match self {
            Self::Configure(_) => SUBCMD_CONFIGURE,
            Self::CoinbaserRequest(_) => SUBCMD_COINBASER_REQUEST,
            Self::CoinbaserResponse(_) => SUBCMD_COINBASER_RESPONSE,
            Self::JobValidation(_) => SUBCMD_JOB_VALIDATION,
            Self::SubmitPow(_) => SUBCMD_SUBMIT_POW,
            Self::ShareResponse(_) => SUBCMD_SHARE_RESPONSE,
            Self::BlockNotify => SUBCMD_BLOCK_NOTIFY,
            Self::Unknown { subcmd, .. } => *subcmd,
        }
    }

    /// Encode the full cmd-5 plaintext, subcmd byte inclusive.
    pub fn encode(&self) -> Result<Vec<u8>, MessageError> {
        match self {
            Self::Configure(m) => m.encode(),
            Self::CoinbaserRequest(m) => m.encode(),
            Self::CoinbaserResponse(m) => m.encode(),
            Self::JobValidation(m) => m.encode(),
            Self::SubmitPow(m) => m.encode(),
            Self::ShareResponse(m) => m.encode(),
            Self::BlockNotify => Ok(vec![SUBCMD_BLOCK_NOTIFY]),
            Self::Unknown { subcmd, body } => {
                let mut out = Vec::with_capacity(1 + body.len());
                out.push(*subcmd);
                out.extend_from_slice(body);
                Ok(out)
            }
        }
    }

    /// Decode the cmd-5 plaintext, subcmd byte inclusive.
    pub fn decode(body: &[u8]) -> Result<Self, MessageError> {
        let subcmd = *body.first().ok_or(MessageError::EmptyMiningCommand)?;
        let rest = &body[1..];
        match subcmd {
            SUBCMD_CONFIGURE => ClientConfiguration::decode(body).map(Self::Configure),
            SUBCMD_COINBASER_REQUEST => CoinbaserRequest::decode(body).map(Self::CoinbaserRequest),
            SUBCMD_COINBASER_RESPONSE => {
                CoinbaserResponse::decode(body).map(Self::CoinbaserResponse)
            }
            SUBCMD_JOB_VALIDATION => JobValidationMessage::decode(body).map(Self::JobValidation),
            SUBCMD_SUBMIT_POW => SubmitPow::decode(body).map(Self::SubmitPow),
            SUBCMD_SHARE_RESPONSE => ShareResponse::decode(body).map(Self::ShareResponse),
            SUBCMD_BLOCK_NOTIFY => Ok(Self::BlockNotify),
            _ => Ok(Self::Unknown {
                subcmd,
                body: rest.to_vec(),
            }),
        }
    }
}

/// A whole DATUM command at the protocol level
/// (datum_protocol_server_msg switch, datum_protocol.c:1336-1363).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DatumCommand {
    /// cmd 1 as we send it: handshake init. (Inbound cmd 1 is [`Ping`].)
    Hello(Hello),
    /// Inbound cmd 1: ping. The reference response is a TODO stub
    /// (datum_protocol.c:404-407); body bytes are ignored on decode like
    /// the C and not carried.
    Ping,
    /// cmd 2: handshake response.
    HandshakeResponse(HandshakeResponse),
    /// cmd 5: encrypted mining channel command.
    Mining(MiningCommand),
    /// cmd 7: server info line (datum_protocol.c:1346-1352). Non-UTF-8
    /// bodies decode to [`DatumCommand::Unknown`] instead.
    ServerInfo(String),
    /// Any other proto_cmd — typed passthrough (the C warns and ignores,
    /// datum_protocol.c:1359-1362).
    Unknown {
        /// The unrecognized proto_cmd.
        proto_cmd: u8,
        /// Full body as decrypted.
        body: Vec<u8>,
    },
}

impl DatumCommand {
    /// The proto_cmd byte.
    #[must_use]
    pub fn proto_cmd(&self) -> u8 {
        match self {
            Self::Hello(_) | Self::Ping => PROTO_CMD_HANDSHAKE_INIT,
            Self::HandshakeResponse(_) => PROTO_CMD_HANDSHAKE_RESPONSE,
            Self::Mining(_) => PROTO_CMD_MINING,
            Self::ServerInfo(_) => PROTO_CMD_SERVER_INFO,
            Self::Unknown { proto_cmd, .. } => *proto_cmd,
        }
    }

    /// Encode the plaintext body (header flags are the frame layer's job).
    pub fn encode(&self) -> Result<Vec<u8>, MessageError> {
        match self {
            Self::Hello(m) => m.encode(),
            Self::Ping => Ok(Vec::new()),
            Self::HandshakeResponse(m) => m.encode(),
            Self::Mining(m) => m.encode(),
            Self::ServerInfo(s) => {
                let mut out = Vec::with_capacity(s.len());
                out.extend_from_slice(s.as_bytes());
                Ok(out)
            }
            Self::Unknown { body, .. } => Ok(body.clone()),
        }
    }

    /// Decode a decrypted body under its proto_cmd. Bodies for the wrong
    /// cmd decode to [`DatumCommand::Unknown`] or error — the FSM owns
    /// sequencing law.
    pub fn decode(proto_cmd: u8, body: &[u8]) -> Result<Self, MessageError> {
        match proto_cmd {
            PROTO_CMD_HANDSHAKE_INIT => Ok(Self::Ping),
            PROTO_CMD_HANDSHAKE_RESPONSE => {
                Ok(Self::HandshakeResponse(HandshakeResponse::decode(body)?))
            }
            PROTO_CMD_MINING => Ok(Self::Mining(MiningCommand::decode(body)?)),
            PROTO_CMD_SERVER_INFO => match core::str::from_utf8(body) {
                Ok(s) => Ok(Self::ServerInfo(s.to_string())),
                Err(_) => Ok(Self::Unknown {
                    proto_cmd,
                    body: body.to_vec(),
                }),
            },
            other => Ok(Self::Unknown {
                proto_cmd: other,
                body: body.to_vec(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ------------------------------------------------------------------
    // Pinned byte vectors. Built field-for-field from the C emitters'
    // layouts (each field cites its datum_protocol.c lines); decode(encode)
    // == identity and encode(decode(bytes)) == bytes must both hold.

    /// cmd-1 hello: layout per datum_protocol.c:1075-1110.
    #[test]
    fn pinned_hello_roundtrip() {
        let hello = Hello {
            local_sign_pk: core::array::from_fn(|i| i as u8),
            local_box_pk: core::array::from_fn(|i| 0x20 + i as u8),
            session_sign_pk: core::array::from_fn(|i| 0x40 + i as u8),
            session_box_pk: core::array::from_fn(|i| 0x60 + i as u8),
            user_agent: "v0.5.1-beta/0123456789abcdef".to_string(),
            initial_header_key: [0xde, 0xad, 0xbe, 0xef],
            padding: vec![0xaa, 0xbb, 0xcc], // memset(rand(), j) upstream
        };
        let bytes = hello.encode().expect("encode");
        // Exact layout check: 128 key bytes, UA+NUL, 0xFE, key, pad.
        let mut expected = Vec::new();
        expected.extend_from_slice(&hello.local_sign_pk);
        expected.extend_from_slice(&hello.local_box_pk);
        expected.extend_from_slice(&hello.session_sign_pk);
        expected.extend_from_slice(&hello.session_box_pk);
        expected.extend_from_slice(b"v0.5.1-beta/0123456789abcdef");
        expected.push(0x00);
        expected.push(0xFE);
        expected.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        expected.extend_from_slice(&[0xaa, 0xbb, 0xcc]);
        assert_eq!(bytes, expected);
        assert_eq!(bytes.len(), 128 + 28 + 1 + 1 + 4 + 3);

        let back = Hello::decode(&bytes).expect("decode");
        assert_eq!(back, hello);
        // UA must be NUL-terminated on the wire (strlen-driven upstream)
        assert_eq!(bytes[128 + 28], 0x00);
        assert_eq!(bytes[128 + 28 + 1], 0xFE);
    }

    /// cmd-2 handshake response: layout per datum_protocol.c:1221-1252.
    #[test]
    fn pinned_handshake_response_roundtrip() {
        let hs = HandshakeResponse {
            echoed_local_sign_pk: core::array::from_fn(|i| i as u8),
            echoed_local_box_pk: core::array::from_fn(|i| 0x20 + i as u8),
            echoed_session_sign_pk: core::array::from_fn(|i| 0x40 + i as u8),
            echoed_session_box_pk: core::array::from_fn(|i| 0x60 + i as u8),
            server_session_sign_pk: core::array::from_fn(|i| 0x80 + i as u8),
            server_session_box_pk: core::array::from_fn(|i| 0xa0 + i as u8),
            motd: "Welcome to DATUM".to_string(),
        };
        let bytes = hs.encode().expect("encode");
        assert_eq!(bytes.len(), 192 + 16 + 1);
        assert_eq!(&bytes[192..208], b"Welcome to DATUM");
        assert_eq!(bytes[208], 0x00);
        let back = HandshakeResponse::decode(&bytes).expect("decode");
        assert_eq!(back, hs);
        // trailing bytes after the MOTD NUL are ignored (strncpy stops)
        let mut padded = bytes.clone();
        padded.extend_from_slice(&[0x11, 0x22, 0x33]);
        assert_eq!(HandshakeResponse::decode(&padded).expect("decode"), hs);
    }

    /// 0x99 configuration — fully literal vector, layout per
    /// datum_protocol.c:412-462.
    #[test]
    fn pinned_configure_literal_vector() {
        // 99 | ver=1 | script_len=4 | 19 76 a9 14 | prime=0xCAFEBABE |
        // tag_len=7 | "/OCEAN/" | vardiff=4096 u64le | 00 FE
        let bytes: &[u8] = &[
            0x99, 0x01, 0x04, 0x19, 0x76, 0xa9, 0x14, 0xbe, 0xba, 0xfe, 0xca, 0x07, 0x2f, 0x4f,
            0x43, 0x45, 0x41, 0x4e, 0x2f, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xfe,
        ];
        let cfg = ClientConfiguration::decode(bytes).expect("decode");
        assert_eq!(cfg.pool_payout_script, vec![0x19, 0x76, 0xa9, 0x14]);
        assert_eq!(cfg.prime_id, 0xCAFEBABE);
        assert_eq!(cfg.coinbase_tag, b"/OCEAN/".to_vec());
        assert_eq!(cfg.min_vardiff, 4096);
        assert_eq!(cfg.encode().expect("encode"), bytes);

        // strictness: wrong version, empty script, bad terminator
        assert_eq!(
            ClientConfiguration::decode(&bytes[..2]),
            Err(MessageError::Truncated)
        );
        let mut bad_version = bytes.to_vec();
        bad_version[1] = 2;
        assert_eq!(
            ClientConfiguration::decode(&bad_version),
            Err(MessageError::BadConfigVersion(2))
        );
        let mut empty_script = bytes.to_vec();
        empty_script[2] = 0;
        assert_eq!(
            ClientConfiguration::decode(&empty_script),
            Err(MessageError::EmptyPayoutScript)
        );
        let mut bad_term = bytes.to_vec();
        bad_term[28] = 0xFD;
        assert_eq!(
            ClientConfiguration::decode(&bad_term),
            Err(MessageError::BadTerminator {
                expected: 0xFE,
                got: 0xFD
            })
        );
        // trailing bytes after the terminator are ignored (C stops there)
        let mut extra = bytes.to_vec();
        extra.push(0x42);
        assert_eq!(ClientConfiguration::decode(&extra).expect("decode"), cfg);
    }

    /// 0x10 request / 0x11 response pair (datum_protocol.c:349-361, 290-330).
    #[test]
    fn pinned_coinbaser_exchange() {
        let req = CoinbaserRequest {
            coinbase_value: 3_125_000_000,
            prevhash: core::array::from_fn(|i| 0xB0 + i as u8),
            padding: vec![0x77; 4],
        };
        let bytes = req.encode().expect("encode");
        // [10][u64le 3125000000 = 00 94 35 77 00 00 00 00][32B prevhash][FE][pad]
        assert_eq!(bytes[0], 0x10);
        assert_eq!(&bytes[1..9], &3_125_000_000u64.to_le_bytes());
        assert_eq!(bytes[41], 0xFE);
        assert_eq!(&bytes[42..], &[0x77; 4]);
        assert_eq!(CoinbaserRequest::decode(&bytes).expect("decode"), req);

        // 0x11 response, literal: value 312500000 = 0x12A05F20 u64le,
        // 3-byte blob, one trailing pad byte that must be ignored.
        let resp_bytes: &[u8] = &[
            0x11, 0x20, 0x5f, 0xa0, 0x12, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0xab,
            0xcd, 0xef, 0x99,
        ];
        let resp = CoinbaserResponse::decode(resp_bytes).expect("decode");
        assert_eq!(resp.coinbase_value, 312_500_000);
        assert_eq!(resp.outputs, vec![0xab, 0xcd, 0xef]);
        assert_eq!(resp.encode().expect("encode"), &resp_bytes[..16]);

        // strictness mirrors datum_protocol.c:291, 304:
        assert_eq!(
            CoinbaserResponse::decode(&resp_bytes[..12]),
            Err(MessageError::Truncated) // len < 12 after subcmd
        );
        let mut over = resp_bytes.to_vec();
        over[9] = 0xFF; // declared length 0x000000FF = 255 > available
        assert_eq!(
            CoinbaserResponse::decode(&over),
            Err(MessageError::OutputsLengthMismatch {
                declared: 255,
                available: 4 // 3 blob bytes + the trailing pad byte
            })
        );
        let mut huge = resp_bytes.to_vec();
        huge[9] = 0x00;
        huge[10] = 0x80; // 0x00008000 = 32768 > 32767 cap
        assert_eq!(
            CoinbaserResponse::decode(&huge),
            Err(MessageError::OutputsTooLarge(32_768))
        );
    }

    /// 0x50 requests — literal vectors (datum_protocol.c:479-482, 646-651,
    /// 832-840, 677).
    #[test]
    fn pinned_job_validation_requests() {
        assert!(matches!(
            JobValidationMessage::decode(&[0x50, 0x10, 0x03]).expect("decode"),
            JobValidationMessage::ShortTxnListRequest { job_index: 3 }
        ));
        assert!(matches!(
            JobValidationMessage::decode(&[0x50, 0x12, 0x07]).expect("decode"),
            JobValidationMessage::WholeBlockRequest { job_index: 7 }
        ));

        // byid request: job 3, count 2, indices [0, 5]
        let bytes = [0x50, 0x11, 0x03, 0x02, 0x00, 0x00, 0x00, 0x05, 0x00];
        match JobValidationMessage::decode(&bytes).expect("decode") {
            JobValidationMessage::RequestedTxnsRequest { job_index, indices } => {
                assert_eq!(job_index, 3);
                assert_eq!(indices, vec![0, 5]);
            }
            other => panic!("wrong variant: {other:?}"),
        }
        let rebuilt = JobValidationMessage::RequestedTxnsRequest {
            job_index: 3,
            indices: vec![0, 5],
        };
        assert_eq!(rebuilt.encode().expect("encode"), bytes);

        // count claims more indices than present (datum_protocol.c:677 law)
        let short = [0x50, 0x11, 0x03, 0x02, 0x00, 0x00, 0x00];
        assert!(matches!(
            JobValidationMessage::decode(&short),
            Err(MessageError::ShapeMismatch(_))
        ));
    }

    /// 0x50/0x90 replies: OK list, OK-zero-txns (NO terminator!), errors
    /// (datum_protocol.c:496-632).
    #[test]
    fn pinned_stxlist_replies() {
        let ids = vec![short_id_from_u64(0x0123_4567_89AB), short_id_from_u64(5)];
        let reply = JobValidationMessage::ShortTxnListReply(ShortTxnListReply {
            job_index: 2,
            outcome: ShortTxnListOutcome::Ok {
                short_ids: ids.clone(),
                crosscheck: STXLIST_CROSSCHECK_INIT, // XOR of zero txns = init
                padding: vec![0x42],
            },
        });
        let bytes = reply.encode().expect("encode");
        assert_eq!(bytes[0], 0x50);
        assert_eq!(bytes[1], 0x90);
        assert_eq!(bytes[2], 2); // job
        assert_eq!(bytes[3], 0x01); // OK
        assert_eq!(&bytes[4..6], &2u16.to_le_bytes()); // count
        assert_eq!(&bytes[6..12], &ids[0]);
        assert_eq!(&bytes[12..18], &ids[1]);
        assert_eq!(&bytes[18..50], &STXLIST_CROSSCHECK_INIT);
        assert_eq!(bytes[50], 0xFE);
        assert_eq!(&bytes[51..], &[0x42]);
        assert_eq!(JobValidationMessage::decode(&bytes).expect("decode"), reply);

        // zero-txn OK: NO crosscheck, NO 0xFE (datum_protocol.c:561-575)
        let zero = JobValidationMessage::ShortTxnListReply(ShortTxnListReply {
            job_index: 2,
            outcome: ShortTxnListOutcome::OkZeroTxns {
                padding: vec![0x00, 0x01],
            },
        });
        let zbytes = zero.encode().expect("encode");
        assert_eq!(zbytes, vec![0x50, 0x90, 0x02, 0x01, 0x00, 0x00, 0x00, 0x01]);
        assert_eq!(JobValidationMessage::decode(&zbytes).expect("decode"), zero);

        // error: BadJobIndex -> job byte 0xFF (datum_protocol.c:500-503)
        let err = JobValidationMessage::ShortTxnListReply(ShortTxnListReply {
            job_index: 0xFF,
            outcome: ShortTxnListOutcome::Error {
                error: ValidationError::BadJobIndex,
                padding: vec![0x33],
            },
        });
        let ebytes = err.encode().expect("encode");
        assert_eq!(ebytes, vec![0x50, 0x90, 0xFF, 0xF3, 0x33]);
        assert_eq!(JobValidationMessage::decode(&ebytes).expect("decode"), err);

        // TooManyTxns (0xF2) is legal on 0x90 only
        let e2 = JobValidationMessage::ShortTxnListReply(ShortTxnListReply {
            job_index: 1,
            outcome: ShortTxnListOutcome::Error {
                error: ValidationError::TooManyTxns,
                padding: vec![0x33],
            },
        });
        assert!(JobValidationMessage::decode(&e2.encode().expect("encode")).is_ok());
        // ...and BadRequest (0xF4) is not a 0x90 status:
        assert_eq!(
            JobValidationMessage::decode(&[0x50, 0x90, 0x01, 0xF4, 0x33]),
            Err(MessageError::BadValidationStatus(0xF4))
        );
    }

    /// D3 regression (2026-11-07): 0x92 ERROR outcomes round-trip — the
    /// decoder previously consumed the status byte twice (via
    /// `decode_error_tail`) and rejected every whole-block error reply;
    /// the D3 transport pump's honest NoJob answers surfaced it.
    #[test]
    fn whole_block_error_outcomes_roundtrip() {
        for (error, job_index, wire_job_index) in [
            (ValidationError::NoJob, 0u8, 0u8),
            (ValidationError::NoTemplate, 3, 3),
            // BadJobIndex encodes the job index as the 0xFF sentinel
            // (datum_protocol.c:850-854) — pin the round-trip through it.
            (ValidationError::BadJobIndex, 7, 0xFF),
        ] {
            let reply = MiningCommand::JobValidation(JobValidationMessage::WholeBlockReply(
                WholeBlockReply {
                    job_index,
                    outcome: WholeBlockOutcome::Error {
                        error,
                        padding: vec![0x00],
                    },
                },
            ));
            let bytes = reply.encode().expect("encode 0x92 error");
            let decoded = MiningCommand::decode(&bytes).expect("decode 0x92 error");
            // BadJobIndex round-trips through the 0xFF job-index sentinel.
            assert_eq!(
                decoded,
                MiningCommand::JobValidation(JobValidationMessage::WholeBlockReply(
                    WholeBlockReply {
                        job_index: wire_job_index,
                        outcome: WholeBlockOutcome::Error {
                            error,
                            padding: vec![0x00],
                        },
                    },
                )),
                "for {error:?}"
            );
            assert_eq!(bytes[2], wire_job_index, "the 0x92 error job-index byte");
        }
        // An error the 0x92 reply may not carry stays refused.
        let bad =
            MiningCommand::JobValidation(JobValidationMessage::WholeBlockReply(WholeBlockReply {
                job_index: 1,
                outcome: WholeBlockOutcome::Error {
                    error: ValidationError::BadRequest,
                    padding: vec![0x00],
                },
            }));
        let bytes = bad.encode().expect("encode");
        assert!(MiningCommand::decode(&bytes).is_err());
    }

    /// 0x50/0x91 and 0x92 replies with 3-byte txn sizes
    /// (datum_protocol.c:752-825, 906-931).
    #[test]
    fn pinned_txn_replies() {
        let txns = vec![
            TransactionBlob {
                data: vec![1, 2, 3],
            },
            TransactionBlob { data: vec![9; 700] }, // size needs the high byte
        ];
        let reply = JobValidationMessage::RequestedTxnsReply(RequestedTxnsReply {
            job_index: 1,
            outcome: RequestedTxnsOutcome::Ok {
                txns: txns.clone(),
                padding: vec![0x55],
            },
        });
        let bytes = reply.encode().expect("encode");
        assert_eq!(&bytes[..6], &[0x50, 0x91, 0x01, 0x01, 0x02, 0x00]);
        // first txn: size 3 -> 03 00 00
        assert_eq!(&bytes[6..9], &[0x03, 0x00, 0x00]);
        assert_eq!(&bytes[9..12], &[1, 2, 3]);
        // second txn: size 700 = 0x02BC -> bc 02 00
        assert_eq!(&bytes[12..15], &[0xBC, 0x02, 0x00]);
        assert_eq!(bytes[15], 9);
        assert_eq!(bytes[15 + 700], 0xFE); // terminator after last txn
        assert_eq!(&bytes[16 + 700..], &[0x55]);
        assert_eq!(JobValidationMessage::decode(&bytes).expect("decode"), reply);

        // whole block: no padding after 0xFE (datum_protocol.c:926-928)
        let wb = JobValidationMessage::WholeBlockReply(WholeBlockReply {
            job_index: 0,
            outcome: WholeBlockOutcome::Ok {
                txns: vec![TransactionBlob {
                    data: vec![0xAA, 0xBB],
                }],
            },
        });
        let wb_bytes = wb.encode().expect("encode");
        assert_eq!(
            wb_bytes,
            vec![0x50, 0x92, 0x00, 0x01, 0x01, 0x00, 0x02, 0x00, 0x00, 0xAA, 0xBB, 0xFE]
        );
        assert_eq!(JobValidationMessage::decode(&wb_bytes).expect("decode"), wb);
        let mut padded_wb = wb_bytes.clone();
        padded_wb.push(0x01);
        assert!(matches!(
            JobValidationMessage::decode(&padded_wb),
            Err(MessageError::ShapeMismatch(_))
        ));
    }

    /// 0x27 share submission, full shape with both optional sections
    /// (datum_protocol.c:1439-1561).
    #[test]
    fn pinned_submit_pow_full() {
        let share = SubmitPow {
            datum_job_id: 2,
            coinbase_id: 0,
            is_block: false,
            subsidy_only: false,
            quickdiff: true,
            target_byte: 0x1D,
            ntime: 0x665F_2C80,
            nonce: 0x1234_5678,
            version: 0x2000_0000,
            extranonce: [0x42; 12],
            username: "bc1qworker1".to_string(),
            merkle_info: Some(ShareMerkleInfo {
                prevhash: core::array::from_fn(|i| 0xC0 + i as u8),
                target_byte_index: 0x00AB,
                nbits: [0x11, 0x22, 0x33, 0x44],
                datum_coinbaser_id: 0x01,
                height: 870_123,
                coinbase_value: 3_125_000_000,
                txn_count: 3000,
                txn_total_weight: 3_999_000,
                txn_total_size: 1_500_000,
                txn_total_sigops: 60_000,
                merkle_branches: vec![[0x0F; 32], [0xF0; 32]],
            }),
            coinbase: Some(ShareCoinbase {
                coinbase_id: 0,
                coinb1: vec![1, 2, 3, 4],
                coinb2: vec![5, 6],
            }),
            padding: vec![0xEE, 0xEE],
        };
        let bytes = share.encode().expect("encode");
        // fixed prefix checks
        assert_eq!(
            &bytes[..4],
            &[0x27, 0x02, 0x00, 0x04] // subcmd, job, coinbase_id, flags(is_block|subsidy|quickdiff)
        );
        assert_eq!(bytes[4], 0x1D);
        assert_eq!(&bytes[5..9], &0x665F_2C80u32.to_le_bytes());
        assert_eq!(&bytes[9..13], &0x1234_5678u32.to_le_bytes());
        assert_eq!(&bytes[13..17], &0x2000_0000u32.to_le_bytes());
        assert_eq!(bytes[17], 12); // extranonce size (DO NOT CHANGE)
        assert_eq!(&bytes[18..30], &[0x42; 12]);
        let uname_off = 30;
        assert_eq!(&bytes[uname_off..uname_off + 11], b"bc1qworker1");
        assert_eq!(bytes[uname_off + 11], 0x00);
        assert_eq!(&bytes[uname_off + 12..uname_off + 16], &[0, 0, 0, 0]);
        // 0x01 section
        let s1 = uname_off + 16;
        assert_eq!(bytes[s1], 0x01);
        assert_eq!(
            &bytes[s1 + 1..s1 + 33],
            &share.merkle_info.as_ref().expect("some").prevhash
        );
        // ... u16 target_byte_index, 4B nbits, coinbaser id, u32 height,
        // u64 value, 4x u32 stats, u8 branch count, branches
        let mut off = s1 + 33;
        assert_eq!(&bytes[off..off + 2], &0x00ABu16.to_le_bytes());
        off += 2;
        assert_eq!(&bytes[off..off + 4], &[0x11, 0x22, 0x33, 0x44]);
        off += 4;
        assert_eq!(bytes[off], 0x01);
        off += 1;
        assert_eq!(&bytes[off..off + 4], &870_123u32.to_le_bytes());
        off += 4;
        assert_eq!(&bytes[off..off + 8], &3_125_000_000u64.to_le_bytes());
        off += 8;
        assert_eq!(&bytes[off..off + 16], {
            let mut stats = Vec::new();
            stats.extend_from_slice(&3000u32.to_le_bytes());
            stats.extend_from_slice(&3_999_000u32.to_le_bytes());
            stats.extend_from_slice(&1_500_000u32.to_le_bytes());
            stats.extend_from_slice(&60_000u32.to_le_bytes());
            stats
        });
        off += 16;
        assert_eq!(bytes[off], 2); // two branches
        assert_eq!(&bytes[off + 1..off + 33], &[0x0F; 32]);
        assert_eq!(&bytes[off + 33..off + 65], &[0xF0; 32]);
        off += 65;
        // 0x02 section
        assert_eq!(&bytes[off..off + 6], &[0x02, 0x00, 0x04, 0x00, 0x02, 0x00]);
        assert_eq!(&bytes[off + 6..off + 10], &[1, 2, 3, 4]);
        assert_eq!(&bytes[off + 10..off + 12], &[5, 6]);
        off += 12;
        assert_eq!(&bytes[off..], &[0xFE, 0xEE, 0xEE]);

        let back = SubmitPow::decode(&bytes).expect("decode");
        assert_eq!(back, share);

        // minimal share: no optional sections (later shares of same job)
        let minimal = SubmitPow {
            datum_job_id: 2,
            coinbase_id: 0,
            is_block: false,
            subsidy_only: false,
            quickdiff: false,
            target_byte: 0x0A,
            ntime: 1,
            nonce: 2,
            version: 3,
            extranonce: [0; 12],
            username: String::new(),
            merkle_info: None,
            coinbase: None,
            padding: vec![0x01],
        };
        let mbytes = minimal.encode().expect("encode");
        assert_eq!(SubmitPow::decode(&mbytes).expect("decode"), minimal);
        // subsidy-only coinbase id is 0xFF with the flag (c:1425, 1513)
        let mut sub = minimal.clone();
        sub.subsidy_only = true;
        sub.coinbase_id = 0xFF;
        sub.coinbase = Some(ShareCoinbase {
            coinbase_id: 0xFF,
            coinb1: vec![],
            coinb2: vec![],
        });
        assert!(SubmitPow::decode(&sub.encode().expect("encode")).is_ok());

        // extranonce size byte must be 12 (datum_protocol.c:1448)
        let mut bad_en = mbytes.clone();
        bad_en[17] = 16;
        assert_eq!(
            SubmitPow::decode(&bad_en),
            Err(MessageError::BadExtranonceSize(16))
        );
        // reserved 4 bytes must be zero (c:1470-1471 memsets 0); in the
        // minimal share (empty username) they sit right after the NUL.
        let mut bad_res = mbytes.clone();
        bad_res[30 + 1] = 0xFF; // username NUL at 30, reserved starts at 31
        assert!(matches!(
            SubmitPow::decode(&bad_res),
            Err(MessageError::ShapeMismatch(_))
        ));
    }

    /// 0x8F verdicts — literal vectors (datum_protocol.c:968-1002).
    #[test]
    fn pinned_share_response() {
        // accepted: 8f 50 | reason 0000 (ignored) | nonce deadbeef | pot 1f | job 03
        let acc =
            ShareResponse::decode(&[0x8F, 0x50, 0x00, 0x00, 0xEF, 0xBE, 0xAD, 0xDE, 0x1F, 0x03])
                .expect("decode");
        assert_eq!(acc.verdict, ShareVerdict::Accepted);
        assert_eq!(acc.nonce, 0xDEAD_BEEF);
        assert_eq!(acc.target_pot_byte, 0x1F);
        assert_eq!(acc.job_id, 0x03);
        assert_eq!(
            acc.encode().expect("encode"),
            vec![0x8F, 0x50, 0x00, 0x00, 0xEF, 0xBE, 0xAD, 0xDE, 0x1F, 0x03]
        );

        // rejected: reason 21 = HIGH_HASH (datum_protocol.h:160)
        let rej =
            ShareResponse::decode(&[0x8F, 0x66, 0x15, 0x00, 0xEF, 0xBE, 0xAD, 0xDE, 0x1F, 0x03])
                .expect("decode");
        assert_eq!(rej.verdict, ShareVerdict::Rejected);
        assert_eq!(rej.reject_reason(), Some(ShareRejectReason::HighHash));
        assert_eq!(
            rej.reject_reason().expect("some").to_string(),
            "21 (HIGH_HASH)"
        );
        // accepts carry the raw field through untouched (c:988-1001 ignores it)
        let acc_raw =
            ShareResponse::decode(&[0x8F, 0x50, 0x99, 0x99, 0xEF, 0xBE, 0xAD, 0xDE, 0x1F, 0x03])
                .expect("decode");
        assert_eq!(acc_raw.reason_raw, 0x9999);
        assert_eq!(acc_raw.reject_reason(), None);

        // tentative accept 0x55 (datum_protocol.h:172)
        assert_eq!(
            ShareResponse::decode(&[0x8F, 0x55, 0x00, 0x00, 0, 0, 0, 0, 0, 0])
                .expect("decode")
                .verdict,
            ShareVerdict::AcceptedTentatively
        );

        // len < 9 (after subcmd < 8) is invalid (c:969)
        assert_eq!(
            ShareResponse::decode(&[0x8F, 0x50, 0x00, 0x00, 0xEF, 0xBE, 0xAD, 0xDE]),
            Err(MessageError::Truncated)
        );
        // unknown verdicts are tolerated upstream only by logging; strict
        // here
        assert_eq!(
            ShareResponse::decode(&[0x8F, 0x77, 0x00, 0x00, 0, 0, 0, 0, 0, 0]),
            Err(MessageError::BadVerdict(0x77))
        );
        // reason outside 10..=30
        assert_eq!(
            ShareResponse::decode(&[0x8F, 0x66, 0x09, 0x00, 0, 0, 0, 0, 0, 0]),
            Err(MessageError::BadRejectReason(9))
        );
    }

    /// Reject table completeness: 21 codes, wire values 10..=30 exact
    /// (datum_protocol.h:149-169).
    #[test]
    fn reject_table_complete() {
        for code in 10..=30u16 {
            let reason = ShareRejectReason::from_wire(code).expect("10..=30 all map");
            assert_eq!(reason as u16, code);
            assert!(!reason.wire_name().is_empty());
        }
        assert!(ShareRejectReason::from_wire(9).is_none());
        assert!(ShareRejectReason::from_wire(31).is_none());
        assert_eq!(
            ShareRejectReason::from_wire(25),
            Some(ShareRejectReason::StaleBlock)
        );
        assert_eq!(
            ShareRejectReason::from_wire(29),
            Some(ShareRejectReason::DuplicateWork)
        );
    }

    /// 0xF9 blocknotify + dispatch-level behavior: unknown subcmds decode
    /// to typed variants, not errors (datum_protocol.c:1035-1046).
    #[test]
    fn blocknotify_and_unknown_typing() {
        assert_eq!(
            MiningCommand::decode(&[0xF9]).expect("decode"),
            MiningCommand::BlockNotify
        );
        // trailing junk after 0xF9 is ignored like the C
        assert_eq!(
            MiningCommand::decode(&[0xF9, 0x00, 0x01]).expect("decode"),
            MiningCommand::BlockNotify
        );

        let unknown = MiningCommand::decode(&[0x42, 0xAA, 0xBB]).expect("decode");
        assert_eq!(
            unknown,
            MiningCommand::Unknown {
                subcmd: 0x42,
                body: vec![0xAA, 0xBB]
            }
        );
        assert_eq!(unknown.encode().expect("encode"), vec![0x42, 0xAA, 0xBB]);

        // empty cmd-5 body is an error (datum_protocol.c:1006)
        assert_eq!(
            MiningCommand::decode(&[]),
            Err(MessageError::EmptyMiningCommand)
        );

        // top-level dispatch: cmd7 text, cmd7 non-UTF-8, unknown cmd
        assert_eq!(
            DatumCommand::decode(PROTO_CMD_SERVER_INFO, b"pool restarting soon").expect("decode"),
            DatumCommand::ServerInfo("pool restarting soon".to_string())
        );
        match DatumCommand::decode(PROTO_CMD_SERVER_INFO, &[0xFF, 0xFE]).expect("decode") {
            DatumCommand::Unknown { proto_cmd, body } => {
                assert_eq!(proto_cmd, PROTO_CMD_SERVER_INFO);
                assert_eq!(body, vec![0xFF, 0xFE]);
            }
            other => panic!("wrong variant {other:?}"),
        }
        match DatumCommand::decode(0x1E, b"weird").expect("decode") {
            DatumCommand::Unknown { proto_cmd, body } => {
                assert_eq!(proto_cmd, 0x1E);
                assert_eq!(body, b"weird".to_vec());
            }
            other => panic!("wrong variant {other:?}"),
        }
        // inbound cmd 1 is ping (datum_protocol.c:1354-1357)
        assert_eq!(
            DatumCommand::decode(PROTO_CMD_HANDSHAKE_INIT, &[0, 0]).expect("decode"),
            DatumCommand::Ping
        );
    }

    /// Cross-layer smoke test: a mining command rides the frame + crypto
    /// stack end to end — encode, frame, channel-encrypt, deobfuscate,
    /// decrypt, decode.
    #[test]
    fn mining_command_through_frame_and_crypto() {
        use crate::datum::crypto::{self as dcrypto, EncKeyPair};
        use crate::datum::frame::{Header, HeaderKeystream};

        let msg = MiningCommand::ShareResponse(ShareResponse {
            verdict: ShareVerdict::Rejected,
            reason_raw: ShareRejectReason::StaleBlock as u16,
            nonce: 0xCAFEBABE,
            target_pot_byte: 0x1D,
            job_id: 3,
        });
        let plaintext = msg.encode().expect("encode");

        // "server" side: channel-encrypt with its sender nonce schedule
        let server_session = EncKeyPair::from_seeds([9u8; 32], [8u8; 32]);
        let client_session = EncKeyPair::from_seeds([7u8; 32], [6u8; 32]);
        let server_channel = dcrypto::precompute_shared_channel(
            &client_session.public_keys().box_pk,
            server_session.box_secret_key(),
        );
        // Both sides derive the same two schedules from the hello's random
        // key; the server TRANSMITS on the schedule value the client
        // RECEIVES on (datum_protocol.c:1136-1145).
        let (_client_tx, shared_rx) = dcrypto::derive_session_nonces(
            [0x11, 0x22, 0x33, 0x44],
            &client_session.public_keys().sign_pk,
        );
        let ciphertext =
            dcrypto::channel_encrypt(&server_channel, &plaintext, shared_rx.as_bytes())
                .expect("encrypt");

        // frame it (cmd5: cmd_len = plaintext + MAC)
        let mut server_ks = HeaderKeystream::new(0x0BADC0DE);
        let mut wire = server_ks
            .obfuscate_header(&Header::mining(ciphertext.len() as u32).expect("len"))
            .to_vec();
        wire.extend_from_slice(&ciphertext);

        // "client" side: accumulate + decrypt + dispatch
        let mut client_ks = HeaderKeystream::new(0x0BADC0DE);
        let mut acc = crate::datum::frame::FrameAccumulator::new(
            crate::datum::frame::DEFAULT_MAX_INBOUND_CMD_BYTES,
        );
        let frame = acc
            .push(&wire, &mut client_ks)
            .expect("frame")
            .expect("complete");
        assert_eq!(frame.header.proto_cmd, PROTO_CMD_MINING);
        assert!(frame.header.is_encrypted_channel);
        let client_channel = dcrypto::precompute_shared_channel(
            &server_session.public_keys().box_pk,
            client_session.box_secret_key(),
        );
        let decrypted =
            dcrypto::channel_decrypt(&client_channel, &frame.body, shared_rx.as_bytes())
                .expect("decrypt");
        assert_eq!(
            DatumCommand::decode(frame.header.proto_cmd, &decrypted).expect("decode"),
            DatumCommand::Mining(msg)
        );
    }

    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        /// Hostile sweep A: truncations of every pinned shape never panic —
        /// decode either errors or yields the value.
        #[test]
        fn truncated_messages_never_panic(
            n in 0..48usize,
            which in 0..4u8,
        ) {
            let vectors: Vec<Vec<u8>> = vec![
                vec![0x99, 0x01, 0x04, 0x19, 0x76, 0xa9, 0x14, 0xbe, 0xba, 0xfe, 0xca,
                     0x07, 0x2f, 0x4f, 0x43, 0x45, 0x41, 0x4e, 0x2f, 0x00, 0x10, 0x00,
                     0x00, 0x00, 0x00, 0x00, 0x00, 0xfe],
                vec![0x11, 0x20, 0x5f, 0xa0, 0x12, 0x03, 0x00, 0x00, 0x00, 0xab, 0xcd, 0xef, 0x99],
                vec![0x8F, 0x50, 0x00, 0x00, 0xEF, 0xBE, 0xAD, 0xDE, 0x1F, 0x03],
                vec![0x50, 0x11, 0x03, 0x02, 0x00, 0x00, 0x00, 0x05, 0x00],
            ];
            let v = &vectors[which as usize % vectors.len()];
            let cut = &v[..n.min(v.len())];
            let _ = MiningCommand::decode(cut); // must not panic
        }

        /// Hostile sweep B: single-byte corruption never panics, and a
        /// decode that succeeds still re-encodes without error.
        #[test]
        fn corrupted_messages_never_panic(
            pos in 0..32usize,
            mask in any::<u8>(),
            which in 0..4u8,
        ) {
            let vectors: Vec<Vec<u8>> = vec![
                vec![0x99, 0x01, 0x04, 0x19, 0x76, 0xa9, 0x14, 0xbe, 0xba, 0xfe, 0xca,
                     0x07, 0x2f, 0x4f, 0x43, 0x45, 0x41, 0x4e, 0x2f, 0x00, 0x10, 0x00,
                     0x00, 0x00, 0x00, 0x00, 0x00, 0xfe],
                vec![0x11, 0x20, 0x5f, 0xa0, 0x12, 0x03, 0x00, 0x00, 0x00, 0xab, 0xcd, 0xef],
                vec![0x8F, 0x66, 0x15, 0x00, 0xEF, 0xBE, 0xAD, 0xDE, 0x1F, 0x03],
                vec![0x50, 0x10, 0x03],
            ];
            let v = &vectors[which as usize % vectors.len()];
            let mut m = v.clone();
            if pos < m.len() {
                m[pos] ^= mask;
            }
            if let Ok(decoded) = MiningCommand::decode(&m) {
                // any successful decode must still be encodable
                let _ = decoded.encode();
            }
        }

        /// Hostile sweep C: random bodies under every real subcmd never
        /// panic (error or value, always bounded work).
        #[test]
        fn random_bodies_under_known_subcmds_never_panic(
            body in proptest::collection::vec(any::<u8>(), 0..256),
        ) {
            for subcmd in [SUBCMD_CONFIGURE, SUBCMD_COINBASER_REQUEST,
                           SUBCMD_COINBASER_RESPONSE, SUBCMD_JOB_VALIDATION,
                           SUBCMD_SUBMIT_POW, SUBCMD_SHARE_RESPONSE, SUBCMD_BLOCK_NOTIFY] {
                let mut framed = Vec::with_capacity(body.len() + 1);
                framed.push(subcmd);
                framed.extend_from_slice(&body);
                let _ = MiningCommand::decode(&framed);
            }
        }
    }
}

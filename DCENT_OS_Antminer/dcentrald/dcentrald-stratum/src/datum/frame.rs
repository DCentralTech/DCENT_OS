//! DATUM 32-bit frame-header codec + XOR-feedback header obfuscation.
//!
//! Every DATUM command travels as: a 4-byte obfuscated header followed by
//! `cmd_len` body bytes. The header itself is only XOR-obfuscated with a
//! rotating 32-bit key (upstream is explicit that this is obfuscation, not
//! encryption — everything after the first header is `crypto_box` encrypted;
//! datum_protocol.h:58-61). After the handshake, the XOR key chains through
//! a feedback finalizer so each header uses a fresh key.
//!
//! Wire layout of the packed 32-bit header word, little-endian
//! (datum_protocol.h:63-70, GCC/ARM little-endian bitfield order —
//! cross-checked byte-for-byte against the reference C compiled natively,
//! see the pinned vectors in the tests):
//!
//! ```text
//! bits  0..=21  cmd_len               22 bits, max 2^22-1 (DATUM_PROTOCOL_MAX_CMD_DATA_SIZE)
//! bits 22..=23  reserved              2 bits, must be 0 (never set by v0.5.1beta)
//! bit  24       is_signed             detached Ed25519 signature appended
//! bit  25       is_encrypted_pubkey   body sealed to a static/session X25519 key
//! bit  26       is_encrypted_channel  body encrypted with the session channel key
//! bits 27..=31  proto_cmd             5 bits, 32 command slots
//! ```
//!
//! Strictness law (D1): `reserved != 0`, `is_encrypted_pubkey &&
//! is_encrypted_channel` (conflicting flags, datum_protocol.c:1270-1273) and
//! `cmd_len` above the inbound policy cap are all decode errors. Upstream's
//! parser ignores the reserved bits; we reject them because v0.5.1beta never
//! emits them and a grammar pin is the point of this module — loosen only
//! together with an upstream re-verification pass.

use thiserror::Error;

/// Protocol version string sent as UA in the hello (datum_protocol.h:49).
pub const DATUM_PROTOCOL_VERSION: &str = "v0.5.1-beta";

/// Wire limit on one command's body: 2^22 bytes (datum_protocol.h:52).
pub const MAX_CMD_DATA_SIZE: u32 = 4_194_304;

/// Maximum value the 22-bit `cmd_len` field can hold (`2^22 - 1`).
pub const MAX_CMD_LEN_FIELD: u32 = (1 << 22) - 1;

/// Header size in bytes (packed 32-bit word, datum_protocol.h:63).
pub const HEADER_SIZE: usize = 4;

/// Initial send-side header XOR key used for the very first (hello) header
/// of a connection, before the handshake installs the session-derived keys
/// (datum_protocol.c:98). A fixed constant — upstream acknowledges the hello
/// header is only trivially obfuscated (datum_protocol.h:58-61).
pub const PRE_HANDSHAKE_HEADER_KEY: u32 = 0xDC87_1829;

/// `crypto_box` MAC bytes (libsodium `crypto_box_MACBYTES`).
pub const BOX_MACBYTES: usize = 16;

/// `crypto_box_seal` overhead: ephemeral pubkey (32) + MAC (16)
/// (libsodium `crypto_box_SEALBYTES`).
pub const BOX_SEALBYTES: usize = 48;

/// `crypto_box` nonce bytes (libsodium `crypto_box_NONCEBYTES`).
pub const BOX_NONCEBYTES: usize = 24;

/// Detached Ed25519 signature bytes (libsodium `crypto_sign_BYTES`).
pub const SIGN_BYTES: usize = 64;

/// Default inbound command-size policy cap: 64 KiB.
///
/// The wire maximum is ~4 MiB, but that budget exists for CLIENT→SERVER
/// whole-block validation replies (0x50/0x92, which we send, not receive).
/// The largest inbound messages on the miner side are the coinbaser
/// response (outputs blob capped at 32 767 bytes + framing,
/// datum_protocol.c:304) and requested-txn index lists (~32 KiB at the
/// 16 383-txn cap). 64 KiB clears the largest realistic inbound command
/// with ~2x headroom while staying orders of magnitude below the 3x4 MiB
/// buffer the C client budgeted (datum_protocol.h:53) — the same
/// operational-cap-over-wire-max law as `sv2_max_inbound_frame_bytes` /
/// `v1_max_inbound_line_bytes` (types.rs). Raise only with a reason.
pub const DEFAULT_MAX_INBOUND_CMD_BYTES: usize = 65_536;

/// Frame-layer decode errors. All of them are connection-fatal upstream
/// (the C parser breaks the receive loop); none of them carry panic paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum FrameError {
    /// Fewer than 4 bytes buffered; not an error, expressed where needed.
    #[error("header not yet complete")]
    HeaderIncomplete,
    /// The 2 reserved bits are non-zero — off-spec for v0.5.1beta.
    #[error("reserved bits set in header: {0:#04x}")]
    ReservedBitsSet(u8),
    /// `cmd_len` exceeds the configured inbound policy cap.
    #[error("cmd_len {len} exceeds inbound policy cap {cap}")]
    CmdLenExceedsPolicy {
        /// Declared body length.
        len: u32,
        /// Configured policy maximum.
        cap: usize,
    },
    /// `is_encrypted_pubkey` and `is_encrypted_channel` both set
    /// (datum_protocol.c:1270-1273 rejects this as conflicting).
    #[error("conflicting encryption flags in header")]
    ConflictingEncryptionFlags,
    /// Internal buffer grew past the worst-case bound — hostile framing.
    #[error("frame accumulator buffer overrun")]
    BufferOverrun,
    /// `cmd_len` exceeds the 22-bit field maximum (only constructible by
    /// direct struct misuse, kept for API honesty).
    #[error("cmd_len {0} exceeds the 22-bit field maximum")]
    CmdLenOverflow(u32),
    /// `proto_cmd` exceeds the 5-bit field maximum (only constructible by
    /// direct struct misuse, kept for API honesty).
    #[error("proto_cmd {0} exceeds the 5-bit field maximum")]
    ProtoCmdOverflow(u8),
}

/// The 32-bit DATUM header, field-decoded (datum_protocol.h:63-70).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Body length in bytes (22 bits). For channel-encrypted commands this
    /// INCLUDES the 16-byte MAC (datum_protocol.c:241-244); for sealed
    /// commands it includes the 48 seal bytes (datum_protocol.c:1118-1121).
    pub cmd_len: u32,
    /// Detached Ed25519 signature appended to the decrypted body.
    pub is_signed: bool,
    /// Body is `crypto_box_seal`-ed to a public key (hello, handshake
    /// response).
    pub is_encrypted_pubkey: bool,
    /// Body is encrypted with the negotiated session channel key (cmd 5).
    pub is_encrypted_channel: bool,
    /// 5-bit protocol command (1 hello/ping, 2 handshake response, 5 mining
    /// channel, 7 server info; datum_protocol.c:1336-1363).
    pub proto_cmd: u8,
}

impl Header {
    /// Build a header, validating the field bounds.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cmd_len: u32,
        is_signed: bool,
        is_encrypted_pubkey: bool,
        is_encrypted_channel: bool,
        proto_cmd: u8,
    ) -> Result<Self, FrameError> {
        if cmd_len > MAX_CMD_LEN_FIELD {
            return Err(FrameError::CmdLenOverflow(cmd_len));
        }
        if proto_cmd > 0x1F {
            return Err(FrameError::ProtoCmdOverflow(proto_cmd));
        }
        Ok(Self {
            cmd_len,
            is_signed,
            is_encrypted_pubkey,
            is_encrypted_channel,
            proto_cmd,
        })
    }

    /// Header for the cmd-1 hello: signed + sealed to the pool's static
    /// X25519 key (datum_protocol.c:1060-1064).
    pub fn hello(sealed_len: u32) -> Result<Self, FrameError> {
        Self::new(sealed_len, true, true, false, 1)
    }

    /// Header for the cmd-2 handshake response: signed + sealed to the
    /// client's session X25519 key (datum_protocol.c:1153-1168 mirrors the
    /// client-side decrypt path).
    pub fn handshake_response(sealed_len: u32) -> Result<Self, FrameError> {
        Self::new(sealed_len, true, true, false, 2)
    }

    /// Header for a cmd-5 encrypted-channel mining command
    /// (datum_protocol.c:239-244): `cmd_len` = plaintext len + MAC.
    pub fn mining(encrypted_len: u32) -> Result<Self, FrameError> {
        Self::new(encrypted_len, false, false, true, 5)
    }

    /// Header for a signed cmd-5 command (the server's 0x99 configuration
    /// must be signed, datum_protocol.c:1009-1013).
    pub fn signed_mining(encrypted_len: u32) -> Result<Self, FrameError> {
        Self::new(encrypted_len, true, false, true, 5)
    }

    /// Decode the packed little-endian word. Strict on the reserved bits.
    pub fn from_le_word(word: u32) -> Result<Self, FrameError> {
        let reserved = ((word >> 22) & 0b11) as u8;
        if reserved != 0 {
            return Err(FrameError::ReservedBitsSet(reserved));
        }
        Ok(Self {
            cmd_len: word & MAX_CMD_LEN_FIELD,
            is_signed: (word >> 24) & 1 == 1,
            is_encrypted_pubkey: (word >> 25) & 1 == 1,
            is_encrypted_channel: (word >> 26) & 1 == 1,
            proto_cmd: ((word >> 27) & 0x1F) as u8,
        })
    }

    /// Encode the packed little-endian word.
    pub fn to_le_word(&self) -> u32 {
        (self.cmd_len & MAX_CMD_LEN_FIELD)
            | ((self.is_signed as u32) << 24)
            | ((self.is_encrypted_pubkey as u32) << 25)
            | ((self.is_encrypted_channel as u32) << 26)
            | ((self.proto_cmd as u32 & 0x1F) << 27)
    }

    /// Serialize as the 4 on-wire bytes (little-endian).
    pub fn to_le_bytes(&self) -> [u8; HEADER_SIZE] {
        self.to_le_word().to_le_bytes()
    }

    /// Reject the impossible flag combination
    /// (datum_protocol.c:1270-1273: both encryption flags set).
    pub fn encryption_flags_consistent(&self) -> bool {
        !(self.is_encrypted_pubkey && self.is_encrypted_channel)
    }
}

/// The header XOR-feedback finalizer (datum_protocol.c:163-180, copied
/// field-for-field). A MurmurHash3-style avalanche with seed `0xb10cfeed`
/// and one Murmur round mixed into the input.
///
/// Pinned outputs (generated by compiling the reference C natively,
/// 2026-11-05): `fb(0x00000000) = 0x74a55cf6`, `fb(0x0000002a) =
/// 0xd545aea2`, `fb(0xdeadbeef) = 0xb45a34d4`,
/// `fb(0xdc871829) = 0x88e1697d`.
#[must_use]
pub fn header_xor_feedback(input: u32) -> u32 {
    let mut h = 0xb10c_feedu32;
    let mut k = input.wrapping_mul(0xcc9e_2d51);
    k = k.rotate_left(15);
    k = k.wrapping_mul(0x1b87_3593);
    h ^= k;
    h = h.rotate_left(13);
    h = h.wrapping_mul(5).wrapping_add(0xe654_6b64);
    h ^= 4;
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^= h >> 16;
    h
}

/// A running header-obfuscation key schedule.
///
/// Each header is XORed with the current key; the key then advances through
/// [`header_xor_feedback`] (send side datum_protocol.c:266-267, receive side
/// datum_protocol.c:1919-1921). Both directions of a session run their own
/// schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderKeystream {
    key: u32,
}

impl HeaderKeystream {
    /// Start a schedule at an explicit key.
    pub const fn new(initial_key: u32) -> Self {
        Self { key: initial_key }
    }

    /// Current (not yet consumed) key.
    pub const fn current_key(&self) -> u32 {
        self.key
    }

    /// XOR a header word with the current key and advance the schedule.
    /// Returns the obfuscated word (datum_protocol.c:159-161, 266-267).
    pub fn obfuscate_word(&mut self, word: u32) -> u32 {
        let out = word ^ self.key;
        self.key = header_xor_feedback(self.key);
        out
    }

    /// Inverse of [`HeaderKeystream::obfuscate_word`] (same operation —
    /// XOR is symmetric; datum_protocol.c:1919-1921).
    pub fn deobfuscate_word(&mut self, word: u32) -> u32 {
        self.obfuscate_word(word)
    }

    /// Obfuscate a full header and advance (datum_protocol.c:266-267).
    pub fn obfuscate_header(&mut self, header: &Header) -> [u8; HEADER_SIZE] {
        self.obfuscate_word(header.to_le_word()).to_le_bytes()
    }
}

/// Derive the post-handshake header key schedules from the 4-byte initial
/// key the client placed in its hello (datum_protocol.c:1133-1134):
///
/// - sender schedule (client→server and the mirrored server→client
///   direction) starts at `feedback(nk)`,
/// - receiver schedule starts at `feedback(!nk)`.
///
/// The hello's own header used the constant
/// [`PRE_HANDSHAKE_HEADER_KEY`] instead.
#[must_use]
pub fn session_header_keystreams(initial_key: u32) -> (HeaderKeystream, HeaderKeystream) {
    (
        HeaderKeystream::new(header_xor_feedback(initial_key)),
        HeaderKeystream::new(header_xor_feedback(!initial_key)),
    )
}

/// One fully decoded wire frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedFrame {
    /// Deobfuscated header.
    pub header: Header,
    /// Raw body bytes (still encrypted/signed — layering is the crypto
    /// module's job). Exactly `header.cmd_len` bytes.
    pub body: Vec<u8>,
}

/// Incremental, bounds-enforcing frame decoder over a byte stream.
///
/// Mirrors the C receive state machine (datum_protocol.c:1868-1996) with the
/// D1 hardening law applied: the header key advances exactly once per
/// header (at parse time, like the C at datum_protocol.c:1919-1921), the
/// declared `cmd_len` is checked against the policy cap BEFORE any body is
/// buffered, and no input sequence can grow the internal buffer past
/// `HEADER_SIZE + cap + 3` bytes.
#[derive(Debug)]
pub struct FrameAccumulator {
    buf: Vec<u8>,
    max_cmd_bytes: usize,
    pending: Option<Header>,
}

impl FrameAccumulator {
    /// New accumulator with an explicit inbound `cmd_len` policy cap
    /// (bytes; `usize::MAX` would mean "wire max only" — don't).
    #[must_use]
    pub fn new(max_cmd_bytes: usize) -> Self {
        Self {
            buf: Vec::new(),
            max_cmd_bytes,
            pending: None,
        }
    }

    /// The configured policy cap.
    #[must_use]
    pub fn max_cmd_bytes(&self) -> usize {
        self.max_cmd_bytes
    }

    /// Bytes currently buffered awaiting frame completion.
    #[must_use]
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    /// Feed stream bytes in; returns one complete frame if the chunk (plus
    /// any previously buffered bytes) finished one, `None` if more bytes
    /// are needed. Errors are connection-fatal (off-spec or over-cap
    /// headers) — the caller drops the peer, exactly like the C mainloop's
    /// `break_again` paths.
    ///
    /// At most one frame is returned per call; call again (with an empty
    /// chunk) to drain further complete frames already buffered.
    pub fn push(
        &mut self,
        chunk: &[u8],
        keys: &mut HeaderKeystream,
    ) -> Result<Option<DecodedFrame>, FrameError> {
        self.buf.extend_from_slice(chunk);

        let frame = self.try_extract(keys)?;

        // Post-extraction bound: a hostile peer dribbling a partial frame
        // can never park more than one incomplete frame here (header +
        // cap-1 body bytes + a 3-byte next-header prefix).
        if self.buf.len() > HEADER_SIZE + self.max_cmd_bytes + 3 {
            return Err(FrameError::BufferOverrun);
        }
        Ok(frame)
    }

    fn try_extract(
        &mut self,
        keys: &mut HeaderKeystream,
    ) -> Result<Option<DecodedFrame>, FrameError> {
        // Parse a fresh header if none pending and enough bytes.
        if self.pending.is_none() {
            if self.buf.len() < HEADER_SIZE {
                return Ok(None);
            }
            let word = u32::from_le_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]);
            // Key advances at parse time (datum_protocol.c:1919-1921).
            let plain = keys.deobfuscate_word(word);
            let header = Header::from_le_word(plain)?;
            if !header.encryption_flags_consistent() {
                return Err(FrameError::ConflictingEncryptionFlags);
            }
            if header.cmd_len as usize > self.max_cmd_bytes {
                return Err(FrameError::CmdLenExceedsPolicy {
                    len: header.cmd_len,
                    cap: self.max_cmd_bytes,
                });
            }
            self.buf.drain(..HEADER_SIZE);
            self.pending = Some(header);
        }

        // Body completeness.
        let header = self.pending.expect("pending header set above");
        let need = header.cmd_len as usize;
        if self.buf.len() < need {
            return Ok(None);
        }
        let body: Vec<u8> = self.buf.drain(..need).collect();
        self.pending = None;
        Ok(Some(DecodedFrame { header, body }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ------------------------------------------------------------------
    // Pinned vectors — generated 2026-11-05 by compiling the reference C
    // (datum_gateway @ 85a19fd48caed0d00e2d26045916d30f84b0668a, tag
    // v0.5.1beta) natively with gcc -O2 and printing the packed struct /
    // feedback outputs. Dev-time evidence; the generator is not shipped.

    /// Packed header words for representative field combinations
    /// (datum_protocol.h:63-70 layout).
    #[test]
    fn pinned_header_word_layout() {
        // hello-shaped: len=222, signed, enc_pubkey, cmd=1
        //   C: de 00 00 0b
        let hello = Header::hello(222).expect("len in range");
        assert_eq!(hello.to_le_bytes(), [0xde, 0x00, 0x00, 0x0b]);

        // handshake response: len=1000, signed, enc_pubkey, cmd=2
        //   C: e8 03 00 13
        let hs = Header::handshake_response(1000).expect("len in range");
        assert_eq!(hs.to_le_bytes(), [0xe8, 0x03, 0x00, 0x13]);

        // mining channel: len=37, enc_channel, cmd=5
        //   C: 25 00 00 2c
        let m = Header::mining(37).expect("len in range");
        assert_eq!(m.to_le_bytes(), [0x25, 0x00, 0x00, 0x2c]);

        // signed cmd-5 without channel encryption (vecgen row): C: 64 00 00 29
        let signed_plain = Header::new(100, true, false, false, 5).expect("len in range");
        assert_eq!(signed_plain.to_le_bytes(), [0x64, 0x00, 0x00, 0x29]);

        // signed + channel-encrypted cmd-5 (the real 0x99 shape): +bit 26
        let sm = Header::signed_mining(100).expect("len in range");
        assert_eq!(sm.to_le_bytes(), [0x64, 0x00, 0x00, 0x2d]);

        // extreme: max 22-bit len, enc_channel, cmd=31
        //   C: ff ff 3f fc
        let max = Header::new(MAX_CMD_LEN_FIELD, false, false, true, 31).expect("len in range");
        assert_eq!(max.to_le_bytes(), [0xff, 0xff, 0x3f, 0xfc]);

        // minimal: len=1, cmd=1, no flags — C: 01 00 00 08
        let one = Header::new(1, false, false, false, 1).expect("len in range");
        assert_eq!(one.to_le_bytes(), [0x01, 0x00, 0x00, 0x08]);

        // round-trips through the word codec
        for h in [&hello, &hs, &m, &signed_plain, &sm, &max, &one] {
            let rt = Header::from_le_word(h.to_le_word()).expect("round-trip");
            assert_eq!(rt, *h);
        }
    }

    /// Reserved bits: set bits are a strict decode error (v0.5.1beta never
    /// emits them).
    #[test]
    fn reserved_bits_strict() {
        for word in [1u32 << 22, 2u32 << 22, 3u32 << 22, u32::MAX] {
            let err = Header::from_le_word(word).unwrap_err();
            assert!(matches!(err, FrameError::ReservedBitsSet(_)));
        }
        // u32::MAX with reserved bits masked off decodes fine otherwise
        // (max cmd_len + all flags + cmd 31) — covered by the layout test.
    }

    /// The pre-handshake XOR of the hello header
    /// (datum_protocol.c:98, 1127): raw word 0x0b0000de (len=222 signed
    /// sealed cmd=1) XOR 0xdc871829 → f7 18 87 d7.
    #[test]
    fn pinned_hello_header_obfuscation() {
        let hello = Header::hello(222).expect("len in range");
        let mut ks = HeaderKeystream::new(PRE_HANDSHAKE_HEADER_KEY);
        assert_eq!(ks.obfuscate_header(&hello), [0xf7, 0x18, 0x87, 0xd7]);
        // key advanced to fb(0xdc871829) = 0x88e1697d
        assert_eq!(ks.current_key(), 0x88e1_697d);
    }

    /// Feedback function pinned outputs (reference C, native compile).
    #[test]
    fn pinned_feedback_values() {
        assert_eq!(header_xor_feedback(0x0000_0000), 0x74a5_5cf6);
        assert_eq!(header_xor_feedback(!0x0000_0000), 0x8541_e231);
        assert_eq!(header_xor_feedback(0x0000_002a), 0xd545_aea2);
        assert_eq!(header_xor_feedback(!0x0000_002a), 0x97ae_2442);
        assert_eq!(header_xor_feedback(0xdead_beef), 0xb45a_34d4);
        assert_eq!(header_xor_feedback(!0xdead_beef), 0x6348_b479);
        assert_eq!(header_xor_feedback(0x0102_0304), 0xe49a_7c88);
        assert_eq!(header_xor_feedback(!0x0102_0304), 0xa17d_5456);
        // fb(0xffffffff) == fb(~0) symmetric pair sanity:
        assert_eq!(header_xor_feedback(0xffff_ffff), 0x8541_e231);
    }

    /// The chain from the documented initial send key 0xDC871829
    /// (datum_protocol.c:98): 88e1697d → bc5f1c78 → 65b1d1ec.
    #[test]
    fn pinned_feedback_chain_from_initial_key() {
        let mut ks = HeaderKeystream::new(PRE_HANDSHAKE_HEADER_KEY);
        assert_eq!(ks.current_key(), 0xdc87_1829);
        let _ = ks.obfuscate_word(0);
        assert_eq!(ks.current_key(), 0x88e1_697d);
        let _ = ks.obfuscate_word(0);
        assert_eq!(ks.current_key(), 0xbc5f_1c78);
        let _ = ks.obfuscate_word(0);
        assert_eq!(ks.current_key(), 0x65b1_d1ec);
    }

    /// Session keystream seeds (datum_protocol.c:1133-1134): send starts at
    /// fb(nk), receive at fb(!nk).
    #[test]
    fn pinned_session_keystream_seeds() {
        let (send, recv) = session_header_keystreams(0x0102_0304);
        assert_eq!(send.current_key(), 0xe49a_7c88);
        assert_eq!(recv.current_key(), 0xa17d_5456);
    }

    /// Streaming decode: split delivery, key advance per header, exact
    /// consumption — two frames pipelined in one stream. Pure framing here
    /// (`cmd_len` == body length); the +16/+48 size arithmetic belongs to
    /// the crypto layer that builds real bodies.
    #[test]
    fn accumulator_splits_and_pipelines_frames() {
        let payload_a = vec![0x99u8, 1, 2, 3];
        let payload_b = vec![7u8; 40];

        // sender and receiver each run their own copy of the schedule
        let mut wire_ks = HeaderKeystream::new(0xABCD_1234);
        let mut recv_ks = wire_ks;
        let mut wire = Vec::new();
        let header_a = Header::new(payload_a.len() as u32, false, false, true, 5).expect("len");
        wire.extend_from_slice(&wire_ks.obfuscate_header(&header_a));
        wire.extend_from_slice(&payload_a);
        let header_b = Header::new(payload_b.len() as u32, false, false, true, 5).expect("len");
        wire.extend_from_slice(&wire_ks.obfuscate_header(&header_b));
        wire.extend_from_slice(&payload_b);

        let mut acc = FrameAccumulator::new(DEFAULT_MAX_INBOUND_CMD_BYTES);

        // byte-at-a-time delivery: only completeness triggers extraction
        let mut got = Vec::new();
        for b in &wire {
            if let Some(f) = acc
                .push(std::slice::from_ref(b), &mut recv_ks)
                .expect("decode")
            {
                got.push(f);
            }
        }
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].header, header_a);
        assert_eq!(got[0].body, payload_a);
        assert_eq!(got[1].header, header_b);
        assert_eq!(got[1].body, payload_b);
        assert_eq!(acc.buffered(), 0);
        assert!(acc.pending.is_none());
    }

    /// Policy cap: an in-policy header is accepted, an over-cap one is
    /// fatal BEFORE any body is buffered.
    #[test]
    fn accumulator_enforces_policy_cap() {
        let mut ks = HeaderKeystream::new(0);
        let mut acc = FrameAccumulator::new(1024);

        // 999-byte body under a 1024 cap: accepted, incomplete.
        let mut recv = ks;
        let hdr_bytes = ks.obfuscate_header(&Header::mining(999).expect("len"));
        assert!(acc.push(&hdr_bytes, &mut recv).expect("decode").is_none());
        assert_eq!(acc.buffered(), 0); // body not yet started

        // 2000-byte body over cap: fatal, nothing buffered.
        let mut ks2 = HeaderKeystream::new(0);
        let mut recv2 = ks2;
        let mut acc2 = FrameAccumulator::new(1024);
        let hdr_bytes = ks2.obfuscate_header(&Header::mining(2000).expect("len"));
        match acc2.push(&hdr_bytes, &mut recv2) {
            Err(FrameError::CmdLenExceedsPolicy { len, cap }) => {
                assert_eq!(len, 2000);
                assert_eq!(cap, 1024);
            }
            other => panic!("expected policy rejection, got {other:?}"),
        }
        // The 4 header bytes stay buffered (the error fires at parse time,
        // before any body could be accepted) — the point is that a 2000-byte
        // body can never be parked by a 1024-cap decoder.
        assert_eq!(acc2.buffered(), HEADER_SIZE);
    }

    /// Conflicting encryption flags are fatal (datum_protocol.c:1270-1273).
    #[test]
    fn accumulator_rejects_conflicting_flags() {
        let mut ks = HeaderKeystream::new(7);
        let mut recv = ks;
        let mut acc = FrameAccumulator::new(64);
        let bad = Header::new(10, true, true, true, 5).expect("len");
        let bytes = ks.obfuscate_header(&bad);
        assert_eq!(
            acc.push(&bytes, &mut recv),
            Err(FrameError::ConflictingEncryptionFlags)
        );
    }

    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        /// Hostile-header sweep 1: EVERY possible 32-bit word either
        /// strictly decodes (reserved bits zero) and round-trips
        /// byte-exactly, or is a `ReservedBitsSet` error. No panics, no
        /// silent field loss.
        #[test]
        fn header_word_roundtrip_or_reject(word in any::<u32>()) {
            match Header::from_le_word(word) {
                Ok(h) => prop_assert_eq!(h.to_le_word(), word),
                Err(FrameError::ReservedBitsSet(r)) => prop_assert_ne!(r, 0),
                Err(e) => panic!("unexpected error {e:?}"),
            }
        }

        /// Hostile-header sweep 2: arbitrary chunks into the accumulator
        /// never panic, never exceed the memory bound, and a fatal error is
        /// always one of the strict classes. The keystream advances in
        /// lockstep so deobfuscation stays self-consistent.
        #[test]
        fn accumulator_never_panics_and_stays_bounded(
            chunks in proptest::collection::vec(any::<Vec<u8>>(), 0..8)
        ) {
            let mut ks = HeaderKeystream::new(0x5eed_1234);
            let mut acc = FrameAccumulator::new(300);
            for chunk in &chunks {
                if let Err(e) = acc.push(chunk, &mut ks) {
                    assert!(
                        matches!(
                            e,
                            FrameError::ReservedBitsSet(_)
                                | FrameError::CmdLenExceedsPolicy { .. }
                                | FrameError::ConflictingEncryptionFlags
                                | FrameError::BufferOverrun
                        ),
                        "unexpected error class: {e:?}"
                    );
                    return Ok(());
                }
                prop_assert!(acc.buffered() <= HEADER_SIZE + 300 + 3);
            }
        }

        /// Hostile-header sweep 3: truncation — a legal frame delivered one
        /// byte at a time produces no frame until complete, then exactly one.
        #[test]
        fn truncated_delivery_is_inert(body in proptest::collection::vec(any::<u8>(), 0..64)) {
            let mut send = HeaderKeystream::new(42);
            let mut wire = send
                .obfuscate_header(&Header::mining(body.len() as u32).expect("len"))
                .to_vec();
            wire.extend_from_slice(&body);
            let mut recv = HeaderKeystream::new(42);
            let mut acc = FrameAccumulator::new(DEFAULT_MAX_INBOUND_CMD_BYTES);
            let mut frames = 0;
            for i in 0..wire.len() {
                if acc.push(&wire[i..i + 1], &mut recv).expect("legal frame").is_some() {
                    frames += 1;
                }
            }
            prop_assert_eq!(frames, 1);
        }

        /// Oversized `cmd_len` (the 22-bit wire range above the policy cap)
        /// is rejected deterministically, never allocating for the body.
        #[test]
        fn oversized_cmd_len_rejected(len in 4097u32..=MAX_CMD_LEN_FIELD) {
            let mut ks = HeaderKeystream::new(9);
            let mut recv = ks; // decoder runs its own copy of the schedule
            let mut acc = FrameAccumulator::new(4096);
            let bytes = ks
                .obfuscate_header(&Header::mining(len).expect("len <= wire max"));
            assert!(matches!(
                acc.push(&bytes, &mut recv),
                Err(FrameError::CmdLenExceedsPolicy { .. })
            ));
        }
    }
}

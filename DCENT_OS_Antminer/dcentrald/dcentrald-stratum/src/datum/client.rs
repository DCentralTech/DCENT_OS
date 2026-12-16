//! DATUM client session state machine + wire session (Z4 lane D2).
//!
//! Lane D2 delivers the grammar-level session half of DATUM: handshake
//! establishment over the D1 [`frame`]/[`crypto`] stack, the nonce and
//! session-key laws, message send/receive round-trips, and the TYPED
//! failure-event vocabulary lane D3 will wire to the V1-backup switch.
//! It deliberately wires nothing: no socket dial (the session is generic
//! over any `AsyncRead + AsyncWrite` byte pipe — in-memory channels in
//! tests, `TcpStream` when D3 wraps it), no GBT/template engine, no
//! router/daemon/config surface. [`crate::types::DATUM_PROTOCOL_SUPPORTED`]
//! stays `false` and [`crate::types::refuse_datum_protocol`] keeps
//! refusing `datum*` (Z4-DATUM-DESIGN.md §2.5/§4).
//!
//! # Session law (pinned against datum_gateway, tag v0.5.1beta)
//!
//! Re-verified against `OCEAN-xyz/datum_gateway` src/datum_protocol.c
//! (commit `85a19fd48caed0d00e2d26045916d30f84b0668a`, fetched
//! 2026-11-05; D1's pinned sha256s cover the grammar files):
//!
//! - **Hello (cmd 1):** payload = [`messages::Hello`] bytes, detached-
//!   Ed25519-signed with the client's STATIC signing key, then the 64-byte
//!   signature appended and everything `crypto_box_seal`-ed to the pool's
//!   pinned static X25519 key. The header uses the constant pre-handshake
//!   XOR key; both session header schedules and both nonce schedules are
//!   installed from the hello's random 4-byte `nk` immediately after
//!   sending (C `datum_protocol_send_hello`: `sending_header_key =
//!   feedback(nk)`, `receiving_header_key = feedback(~nk)`).
//! - **Handshake response (cmd 2):** sealed to the client's SESSION X25519
//!   key; the trailing 64 bytes of the decrypted body are a detached
//!   signature over the preceding bytes, verified — pre-handshake —
//!   against the pool's STATIC Ed25519 key (C `datum_protocol_server_msg`:
//!   "if we're already handshaked, signatures are with the pool-side
//!   session key. if not, they're with the pool's key"). All four echoed
//!   client public keys must match what we sent (C: "Our public signing
//!   key echoed by the DATUM server did NOT match.").
//! - **Encrypted channel (cmd 5):** body = `crypto_box_easy_afternm` of
//!   the plaintext (the 64-byte signature appended INSIDE the ciphertext
//!   when the header `is_signed` bit is set) under the precomputed
//!   session channel; nonce = per-direction incrementing schedule,
//!   advanced after every send and after every successful receive (C
//!   `datum_protocol_mining_cmd` / `datum_protocol_decrypt_standard`).
//!   Client→server cmd 5 is never signed. Post-handshake, signed inbound
//!   messages (the mandatory-signed 0x99 configuration) verify against
//!   the pool's SESSION Ed25519 key delivered in cmd 2.
//! - **Fail closed:** every off-spec, off-sequence, or failed-crypto
//!   inbound event is a typed [`DatumFailure`] and kills the session —
//!   the C mainloop's `break_again` discipline, made explicit.

use std::collections::HashSet;
use std::time::Duration;

use crypto_box::aead::rand_core::CryptoRngCore;
use crypto_box::SalsaBox;
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::crypto::{self, EncKeyPair, SessionNonce};
use super::frame::{
    self, DecodedFrame, FrameAccumulator, Header, HeaderKeystream, BOX_MACBYTES, SIGN_BYTES,
};
use super::messages::{
    self, ClientConfiguration, CoinbaserRequest, CoinbaserResponse, DatumCommand,
    HandshakeResponse, Hello, MiningCommand, ShareResponse, PROTO_CMD_HANDSHAKE_INIT,
    PROTO_CMD_HANDSHAKE_RESPONSE, PROTO_CMD_MINING, PROTO_CMD_SERVER_INFO,
};

/// Default client UA (datum_protocol.c:1081-1095 shape `<id>/<version>(<tag>)`).
pub const DATUM_CLIENT_USER_AGENT: &str =
    concat!("DCENT_OS/", env!("CARGO_PKG_VERSION"), "(datum-d2)");

/// Read chunk for the streaming decoder — any size works; small keeps
/// backpressure tight and exercises the incremental path.
const READ_CHUNK: usize = 4096;

/// The pinned pool identity: the DATUM trust anchor (Z4 §1.2 — "the pool's
/// static X25519 key is the trust anchor (pinned pool identity)"). Sealing
/// the hello needs `static_box_pk`; verifying the cmd-2 response signature
/// needs the pool's static Ed25519 key (C verifies pre-handshake
/// signatures against `pool_keys.pk_ed25519`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DatumPoolIdentity {
    /// Pool static Ed25519 public key (verifies the cmd-2 signature).
    pub static_sign_pk: [u8; 32],
    /// Pool static X25519 public key (the hello is sealed to this).
    pub static_box_pk: [u8; 32],
}

/// Session timeout thresholds. Production defaults mirror the reference
/// posture: 30 s connect/no-data windows and the ≤5 s coinbaser bound
/// (datum_protocol.c:366, 375-376; the "no share-acceptance response for
/// >30 s" reconnect law, Z4 §1.4). D2's tests inject tiny values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DatumTimeouts {
    /// Hello → cmd-2 response bound.
    pub handshake: Duration,
    /// cmd-2 → 0x99 configuration bound.
    pub configuration: Duration,
    /// 0x10 coinbaser request → 0x11 response bound (≤5 s law).
    pub coinbaser: Duration,
    /// 0x27 share submit → 0x8F verdict bound (the >30 s stall law).
    pub share_response: Duration,
}

impl Default for DatumTimeouts {
    fn default() -> Self {
        Self {
            handshake: Duration::from_secs(30),
            configuration: Duration::from_secs(30),
            coinbaser: Duration::from_secs(5),
            share_response: Duration::from_secs(30),
        }
    }
}

/// Observable session state — the design's §2.2 FSM, D2 tier. `Mining` is
/// entered on the first outbound mining traffic; `Draining` and
/// `Disconnected` are vocabulary for the D3 ladder (D2 never constructs
/// them).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatumSessionState {
    /// Not connected (D3 backoff ladder = the existing V1 shape).
    Disconnected,
    /// cmd-1 hello sent; awaiting the cmd-2 response.
    HelloSent,
    /// cmd-2 verified: echo-match + pool-static signature ok.
    Encrypted,
    /// cmd-5/0x99 verified (session-signed): pool outputs + tag + prime id
    /// + vardiff floor known — "fully ready to make work".
    Configured,
    /// Mining traffic flowing (D3 owns the template engine).
    Mining,
    /// Retiring unsent shares before a switch (D3).
    Draining,
    /// Terminal: a [`DatumFailure`] fired; D3 routes to the V1 backup.
    Failed,
}

/// The typed DATUM failure vocabulary — lane D3's failover-ladder hooks.
///
/// Design §2.4: ANY DATUM-side failure (socket loss, handshake crypto,
/// share-response stall, coinbaser timeout, framing) switches to the V1
/// backup group through the existing failure ladder. D2 defines and
/// classifies the events; D3 wires them. Every variant is
/// connection-fatal — there is no recoverable DATUM error class in
/// v0.5.1beta (the reference tears the connection down on each of these).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DatumFailure {
    /// Byte-transport I/O failure (stringified `std::io::Error`).
    #[error("transport error: {0}")]
    Transport(String),
    /// The peer closed the byte stream (possibly mid-frame).
    #[error("connection closed by peer")]
    ConnectionClosed,
    /// Header decode / policy-cap / buffer-bound failure.
    #[error("frame error: {0}")]
    Frame(#[from] frame::FrameError),
    /// Sealed-box / channel open failure (wrong key, wrong nonce,
    /// corrupted ciphertext).
    #[error("crypto error: {0}")]
    Crypto(#[from] crypto::CryptoError),
    /// Post-decrypt message grammar failure.
    #[error("message error: {0}")]
    Message(#[from] messages::MessageError),
    /// cmd-2 signature failed against the pinned pool static Ed25519 key.
    #[error("handshake response signature invalid")]
    HandshakeSignatureInvalid,
    /// cmd-2 echoed a public key we did not send
    /// (datum_protocol.c:1222-1244 compares all four).
    #[error("handshake echo mismatch: {field}")]
    HandshakeEchoMismatch {
        /// Which echoed key differed.
        field: &'static str,
    },
    /// The cmd-2 sealed box would not open under our session X25519 key.
    #[error("handshake response failed to unseal")]
    HandshakeSealOpenFailed,
    /// A proto_cmd arrived that is illegal in the current state.
    #[error("unexpected command {proto_cmd:#04x} in state {state}")]
    UnexpectedCommand {
        /// Session state at arrival.
        state: &'static str,
        /// The wire proto_cmd byte.
        proto_cmd: u8,
    },
    /// A cmd-5 subcommand arrived that is illegal in the current state
    /// (e.g. mining traffic before the 0x99 configuration, or an
    /// unsolicited 0x11 with no outstanding 0x10).
    #[error("command out of sequence: {command} in state {state}")]
    CommandOutOfSequence {
        /// Session state at arrival.
        state: &'static str,
        /// What arrived.
        command: &'static str,
    },
    /// The 0x99 configuration arrived without the mandatory signature
    /// (datum_protocol.c:1009-1013 drops unsigned ones).
    #[error("client configuration arrived unsigned")]
    UnsignedConfiguration,
    /// A signed cmd-5 message failed verification against the pool
    /// session Ed25519 key (in the pinned grammar the only signed
    /// inbound cmd 5 is the 0x99 configuration).
    #[error("client configuration signature invalid")]
    ConfigurationSignatureInvalid,
    /// cmd-2 did not arrive within [`DatumTimeouts::handshake`].
    #[error("handshake timed out")]
    HandshakeTimeout,
    /// The 0x99 configuration did not arrive within
    /// [`DatumTimeouts::configuration`].
    #[error("client configuration timed out")]
    ConfigurationTimeout,
    /// 0x11 did not arrive within [`DatumTimeouts::coinbaser`] (≤5 s law).
    #[error("coinbaser response timed out")]
    CoinbaserTimeout,
    /// 0x8F did not arrive within [`DatumTimeouts::share_response`]
    /// (the >30 s stall reconnect law).
    #[error("share response stalled")]
    ShareResponseStall,
    /// No inbound data at all within the no-data window
    /// (datum_protocol.c keepalive posture; D3's stall detector).
    #[error("no-data timeout")]
    NoDataTimeout,
    /// An inbound channel ciphertext was byte-identical to one already
    /// consumed — a replay. The per-direction nonce schedule would already
    /// have moved (so a replay also fails its MAC); the digest ledger
    /// classifies it explicitly instead of surfacing a generic crypto
    /// failure.
    #[error("replayed inbound ciphertext detected")]
    ReplayDetected,
}

impl DatumFailure {
    /// Short stable label for the D3 ladder/telemetry — the vocabulary D3
    /// keys its V1-backup switch and dashboards on. Stable string law:
    /// append-only; never rename (telemetry compatibility).
    #[must_use]
    pub fn ladder_label(&self) -> &'static str {
        match self {
            Self::Transport(_) => "datum_transport",
            Self::ConnectionClosed => "datum_connection_closed",
            Self::Frame(_) => "datum_frame",
            Self::Crypto(_) => "datum_crypto",
            Self::Message(_) => "datum_message",
            Self::HandshakeSignatureInvalid => "datum_handshake_signature",
            Self::HandshakeEchoMismatch { .. } => "datum_handshake_echo",
            Self::HandshakeSealOpenFailed => "datum_handshake_seal",
            Self::UnexpectedCommand { .. } => "datum_unexpected_command",
            Self::CommandOutOfSequence { .. } => "datum_sequence",
            Self::UnsignedConfiguration => "datum_unsigned_config",
            Self::ConfigurationSignatureInvalid => "datum_config_signature",
            Self::HandshakeTimeout => "datum_handshake_timeout",
            Self::ConfigurationTimeout => "datum_config_timeout",
            Self::CoinbaserTimeout => "datum_coinbaser_timeout",
            Self::ShareResponseStall => "datum_share_stall",
            Self::NoDataTimeout => "datum_no_data_timeout",
            Self::ReplayDetected => "datum_replay",
        }
    }
}

/// Both directions of one DATUM wire session: header XOR schedules, nonce
/// schedules, the precomputed channel, and the streaming frame decoder.
///
/// Role-parameterized: the CLIENT keeps the derived `(send, receive)`
/// tuples as-is; the SERVER uses them swapped (the C derives
/// `sending = feedback(nk)` / `receiving = feedback(~nk)` on the client
/// and the mirrored assignment on the pool side). The D2 mock double
/// ([`super::double`]) builds its server-role `SessionWire` from this
/// same code, so both ends of a test session run one grammar
/// implementation.
pub struct SessionWire {
    send_keys: HeaderKeystream,
    recv_keys: HeaderKeystream,
    tx_nonce: SessionNonce,
    rx_nonce: SessionNonce,
    channel: Option<SalsaBox>,
    accumulator: FrameAccumulator,
    seen_inbound_digests: HashSet<[u8; 32]>,
}

impl core::fmt::Debug for SessionWire {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // `SalsaBox` has no Debug; never print channel material anyway.
        f.debug_struct("SessionWire")
            .field("channel_installed", &self.channel.is_some())
            .finish_non_exhaustive()
    }
}

impl SessionWire {
    /// Client-role schedules from the hello's 4-byte initial key and our
    /// session Ed25519 public key (datum_protocol.c:1133-1145).
    #[must_use]
    pub fn client_role(initial_key: [u8; 4], session_sign_pk: &[u8; 32]) -> Self {
        let (send_keys, recv_keys) =
            frame::session_header_keystreams(u32::from_le_bytes(initial_key));
        let (tx_nonce, rx_nonce) = crypto::derive_session_nonces(initial_key, session_sign_pk);
        Self::from_schedules(send_keys, recv_keys, tx_nonce, rx_nonce)
    }

    /// Server-role (mirrored) schedules from the same two inputs.
    #[must_use]
    pub fn server_role(initial_key: [u8; 4], client_session_sign_pk: &[u8; 32]) -> Self {
        let (ks_client_dir, ks_server_dir) =
            frame::session_header_keystreams(u32::from_le_bytes(initial_key));
        let (nonce_client_dir, nonce_server_dir) =
            crypto::derive_session_nonces(initial_key, client_session_sign_pk);
        Self::from_schedules(
            ks_server_dir,
            ks_client_dir,
            nonce_server_dir,
            nonce_client_dir,
        )
    }

    fn from_schedules(
        send_keys: HeaderKeystream,
        recv_keys: HeaderKeystream,
        tx_nonce: SessionNonce,
        rx_nonce: SessionNonce,
    ) -> Self {
        Self {
            send_keys,
            recv_keys,
            tx_nonce,
            rx_nonce,
            channel: None,
            accumulator: FrameAccumulator::new(frame::DEFAULT_MAX_INBOUND_CMD_BYTES),
            seen_inbound_digests: HashSet::new(),
        }
    }

    /// Override the inbound policy cap (testing / D3 config).
    #[must_use]
    pub fn with_max_inbound_cmd_bytes(mut self, cap: usize) -> Self {
        self.accumulator = FrameAccumulator::new(cap);
        self
    }

    /// Install the precomputed session channel once the peer's session
    /// X25519 public key is known (cmd-2 for the client, hello for the
    /// pool).
    #[must_use]
    pub fn with_channel(mut self, channel: SalsaBox) -> Self {
        self.channel = Some(channel);
        self
    }

    /// Current transmit-nonce schedule position (observability/tests).
    #[must_use]
    pub fn tx_nonce(&self) -> SessionNonce {
        self.tx_nonce
    }

    /// Current receive-nonce schedule position (observability/tests).
    #[must_use]
    pub fn rx_nonce(&self) -> SessionNonce {
        self.rx_nonce
    }

    fn channel(&self) -> Result<&SalsaBox, DatumFailure> {
        self.channel
            .as_ref()
            .ok_or(DatumFailure::Crypto(crypto::CryptoError::ChannelOpenFailed))
    }

    /// Feed stream bytes to the incremental decoder; returns one complete
    /// frame if the chunk (plus buffered bytes) finished one. Call with an
    /// empty chunk to drain further already-buffered frames.
    pub fn push_bytes(&mut self, chunk: &[u8]) -> Result<Option<DecodedFrame>, DatumFailure> {
        self.accumulator
            .push(chunk, &mut self.recv_keys)
            .map_err(DatumFailure::Frame)
    }

    /// Read one complete frame off the stream, deobfuscating its header
    /// with the receive schedule. Partial reads block; a 0-byte read with
    /// an incomplete buffer is [`DatumFailure::ConnectionClosed`].
    pub async fn read_frame<S>(&mut self, stream: &mut S) -> Result<DecodedFrame, DatumFailure>
    where
        S: AsyncRead + Unpin,
    {
        let mut chunk = [0u8; READ_CHUNK];
        loop {
            if let Some(f) = self.push_bytes(&[])? {
                return Ok(f);
            }
            let n = stream
                .read(&mut chunk)
                .await
                .map_err(|e| DatumFailure::Transport(e.to_string()))?;
            if n == 0 {
                return Err(DatumFailure::ConnectionClosed);
            }
            if let Some(f) = self.push_bytes(&chunk[..n])? {
                return Ok(f);
            }
        }
    }

    /// Write a raw header+body pair with the send-side header schedule
    /// (cmd-7 info lines, pings, and hostile-frame test injection).
    pub async fn write_frame<S>(
        &mut self,
        stream: &mut S,
        header: &Header,
        body: &[u8],
    ) -> Result<(), DatumFailure>
    where
        S: AsyncWrite + Unpin,
    {
        let header_bytes = self.send_keys.obfuscate_header(header);
        stream
            .write_all(&header_bytes)
            .await
            .map_err(|e| DatumFailure::Transport(e.to_string()))?;
        stream
            .write_all(body)
            .await
            .map_err(|e| DatumFailure::Transport(e.to_string()))?;
        stream
            .flush()
            .await
            .map_err(|e| DatumFailure::Transport(e.to_string()))?;
        Ok(())
    }

    /// Write one raw header WORD under the send schedule (advancing it
    /// exactly like a real header write) — hostile-header injection.
    pub async fn write_raw_header_word<S>(
        &mut self,
        stream: &mut S,
        word: u32,
    ) -> Result<(), DatumFailure>
    where
        S: AsyncWrite + Unpin,
    {
        let bytes = self.send_keys.obfuscate_word(word).to_le_bytes();
        stream
            .write_all(&bytes)
            .await
            .map_err(|e| DatumFailure::Transport(e.to_string()))?;
        stream
            .flush()
            .await
            .map_err(|e| DatumFailure::Transport(e.to_string()))?;
        Ok(())
    }

    /// Send a signed+sealed command (cmd-1 hello, cmd-2 response shape):
    /// `seal(payload || detached_sig, seal_to)`, header flags
    /// `signed | encrypted-pubkey`.
    pub async fn write_sealed_signed<S>(
        &mut self,
        stream: &mut S,
        rng: &mut impl CryptoRngCore,
        seal_to: &[u8; 32],
        proto_cmd: u8,
        payload: &[u8],
        signer: &SigningKey,
    ) -> Result<(), DatumFailure>
    where
        S: AsyncWrite + Unpin,
    {
        let mut body = payload.to_vec();
        body.extend_from_slice(&crypto::sign_detached(signer, payload));
        let sealed = crypto::sealed_box_to(rng, seal_to, &body)?;
        let header = Header::new(sealed.len() as u32, true, true, false, proto_cmd)
            .map_err(DatumFailure::Frame)?;
        self.write_frame(stream, &header, &sealed).await
    }

    /// Encrypt one cmd-5 command under the transmit nonce (advancing the
    /// schedule) and build its header. `signer = None` produces the
    /// unsigned shape (every client→server command, per the C's send
    /// path).
    pub fn encrypt_command(
        &mut self,
        payload: &[u8],
        signer: Option<&SigningKey>,
    ) -> Result<(Header, Vec<u8>), DatumFailure> {
        let channel = self.channel()?;
        let mut body = payload.to_vec();
        let header = match signer {
            Some(key) => {
                body.extend_from_slice(&crypto::sign_detached(key, payload));
                Header::signed_mining(body.len() as u32 + BOX_MACBYTES as u32)
            }
            None => Header::mining(body.len() as u32 + BOX_MACBYTES as u32),
        }
        .map_err(DatumFailure::Frame)?;
        let ciphertext = crypto::channel_encrypt(channel, &body, self.tx_nonce.as_bytes())?;
        self.tx_nonce.increment();
        Ok((header, ciphertext))
    }

    /// Send one cmd-5 command; returns the exact header + ciphertext body
    /// written (the D2 double keeps them to script replay hostility).
    pub async fn write_channel<S>(
        &mut self,
        stream: &mut S,
        payload: &[u8],
        signer: Option<&SigningKey>,
    ) -> Result<(Header, Vec<u8>), DatumFailure>
    where
        S: AsyncWrite + Unpin,
    {
        let (header, ciphertext) = self.encrypt_command(payload, signer)?;
        let header_bytes = self.send_keys.obfuscate_header(&header);
        let mut wire = Vec::with_capacity(header_bytes.len() + ciphertext.len());
        wire.extend_from_slice(&header_bytes);
        wire.extend_from_slice(&ciphertext);
        stream
            .write_all(&wire)
            .await
            .map_err(|e| DatumFailure::Transport(e.to_string()))?;
        stream
            .flush()
            .await
            .map_err(|e| DatumFailure::Transport(e.to_string()))?;
        Ok((header, ciphertext))
    }

    /// Open an inbound cmd-5 body: replay-check, decrypt under the receive
    /// nonce (advancing it), then — when the header is signed — strip and
    /// verify the trailing 64-byte signature. Returns the plaintext
    /// payload (signature removed).
    pub fn open_channel(
        &mut self,
        header: &Header,
        body: &[u8],
        verify_pk: Option<&[u8; 32]>,
    ) -> Result<Vec<u8>, DatumFailure> {
        let digest: [u8; 32] = Sha256::digest(body).into();
        if !self.seen_inbound_digests.insert(digest) {
            return Err(DatumFailure::ReplayDetected);
        }
        let channel = self.channel()?;
        let plaintext = crypto::channel_decrypt(channel, body, self.rx_nonce.as_bytes())?;
        self.rx_nonce.increment();
        if !header.is_signed {
            return Ok(plaintext);
        }
        if plaintext.len() < SIGN_BYTES {
            return Err(DatumFailure::Message(messages::MessageError::Truncated));
        }
        let (payload, sig) = plaintext.split_at(plaintext.len() - SIGN_BYTES);
        let sig: [u8; SIGN_BYTES] = sig.try_into().expect("split at SIGN_BYTES");
        let verify = verify_pk.ok_or(DatumFailure::CommandOutOfSequence {
            state: "Encrypted",
            command: "signed command before the pool session key is known",
        })?;
        if !crypto::verify_detached(verify, payload, &sig) {
            return Err(DatumFailure::ConfigurationSignatureInvalid);
        }
        Ok(payload.to_vec())
    }

    /// Open a sealed+signed pre-channel body (cmd-1/cmd-2 shape): unseal,
    /// split the trailing 64-byte signature, verify, return the payload.
    pub fn open_sealed_signed(
        &self,
        local_box_sk: &crypto_box::SecretKey,
        body: &[u8],
        verify_pk: &[u8; 32],
    ) -> Result<Vec<u8>, DatumFailure> {
        let opened = crypto::sealed_box_open(local_box_sk, body)?;
        if opened.len() <= SIGN_BYTES {
            return Err(DatumFailure::Message(messages::MessageError::Truncated));
        }
        let (payload, sig) = opened.split_at(opened.len() - SIGN_BYTES);
        let sig: [u8; SIGN_BYTES] = sig.try_into().expect("split at SIGN_BYTES");
        if !crypto::verify_detached(verify_pk, payload, &sig) {
            return Err(DatumFailure::HandshakeSignatureInvalid);
        }
        Ok(payload.to_vec())
    }
}

/// The client's four handshake keys: static + per-session, Ed25519 +
/// X25519 (the `DATUM_ENC_KEYS` shape, datum_protocol.h:72-82).
#[derive(Clone)]
pub struct DatumKeyMaterial {
    /// Long-lived identity pair (signs the hello; compared in cmd-2 echo).
    pub static_keys: EncKeyPair,
    /// Per-connection pair (seals the channel; echoed in cmd-2).
    pub session_keys: EncKeyPair,
}

impl DatumKeyMaterial {
    /// Fresh keypairs from a CSPRNG (`datum_encrypt_generate_keys`).
    pub fn generate(rng: &mut impl CryptoRngCore) -> Self {
        Self {
            static_keys: EncKeyPair::generate(rng),
            session_keys: EncKeyPair::generate(rng),
        }
    }

    /// Deterministic keypairs from seeds (the D2 double's discipline).
    #[must_use]
    pub fn from_seeds(
        static_sign: [u8; 32],
        static_box: [u8; 32],
        session_sign: [u8; 32],
        session_box: [u8; 32],
    ) -> Self {
        Self {
            static_keys: EncKeyPair::from_seeds(static_sign, static_box),
            session_keys: EncKeyPair::from_seeds(session_sign, session_box),
        }
    }
}

impl core::fmt::Debug for DatumKeyMaterial {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Never print secret material.
        f.debug_struct("DatumKeyMaterial").finish_non_exhaustive()
    }
}

/// One DATUM client session over a byte pipe `S`.
///
/// Constructed by [`DatumSession::handshake`]; D3 constructs it over a
/// `TcpStream` (or any transport) with the same code path the tests drive
/// over in-memory duplex pipes.
pub struct DatumSession<S> {
    stream: S,
    wire: SessionWire,
    state: DatumSessionState,
    keys: DatumKeyMaterial,
    pool_identity: DatumPoolIdentity,
    server_session_sign_pk: Option<[u8; 32]>,
    config: Option<ClientConfiguration>,
    motd: Option<String>,
    timeouts: DatumTimeouts,
    /// A 0x10 is outstanding (an 0x11 is legal inbound).
    coinbaser_pending: bool,
    /// Commands that arrived while a targeted receive was waiting for
    /// something else (e.g. a 0x8F inside the coinbaser window) — drained
    /// first by [`DatumSession::recv_command`] so nothing is lost.
    deferred_commands: std::collections::VecDeque<DatumCommand>,
}

impl<S> core::fmt::Debug for DatumSession<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // The stream/wire/keys are not printable; expose only observables
        // (and never secret material).
        f.debug_struct("DatumSession")
            .field("state", &self.state)
            .field("configured", &self.config.is_some())
            .field("motd", &self.motd)
            .field("timeouts", &self.timeouts)
            .field("coinbaser_pending", &self.coinbaser_pending)
            .finish_non_exhaustive()
    }
}

/// Random padding in the C's shape: one random byte value repeated
/// `1 + rand % max` times (datum_protocol.c:1107-1110).
fn random_padding(rng: &mut impl CryptoRngCore, max: usize) -> Vec<u8> {
    let len = 1 + (rng.next_u32() as usize) % max;
    let byte = (rng.next_u32() & 0xFF) as u8;
    vec![byte; len]
}

/// Wire name of a mining command (sequence-law error payloads).
fn mining_command_name(command: &MiningCommand) -> &'static str {
    match command {
        MiningCommand::Configure(_) => "0x99",
        MiningCommand::CoinbaserRequest(_) => "0x10",
        MiningCommand::CoinbaserResponse(_) => "0x11",
        MiningCommand::JobValidation(_) => "0x50",
        MiningCommand::SubmitPow(_) => "0x27",
        MiningCommand::ShareResponse(_) => "0x8F",
        MiningCommand::BlockNotify => "0xF9",
        MiningCommand::Unknown { .. } => "unknown",
    }
}

impl<S> DatumSession<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Perform the full handshake: hello → cmd-2 (verify + echo-check) →
    /// 0x99 configuration (session-signed). Returns the live session in
    /// [`DatumSessionState::Configured`] plus the pool configuration.
    /// cmd-7 info lines and pings arriving inside the windows are
    /// tolerated (the C handles cmd 7 in any state).
    pub async fn handshake(
        stream: S,
        keys: DatumKeyMaterial,
        pool_identity: &DatumPoolIdentity,
        user_agent: &str,
        rng: &mut impl CryptoRngCore,
        timeouts: DatumTimeouts,
    ) -> Result<(Self, ClientConfiguration), DatumFailure> {
        let pks = keys.static_keys.public_keys();
        let session_pks = keys.session_keys.public_keys();

        // --- cmd 1: hello, signed with our static key, sealed to the pool
        // static X25519 key, header XORed with the pre-handshake constant.
        let mut initial_header_key = [0u8; 4];
        rng.fill_bytes(&mut initial_header_key);
        let hello = Hello {
            local_sign_pk: pks.sign_pk,
            local_box_pk: pks.box_pk,
            session_sign_pk: session_pks.sign_pk,
            session_box_pk: session_pks.box_pk,
            user_agent: user_agent.to_string(),
            initial_header_key,
            padding: random_padding(rng, 200),
        };
        let payload = hello.encode()?;
        let mut pre_ks = HeaderKeystream::new(frame::PRE_HANDSHAKE_HEADER_KEY);
        let mut sealed_body = payload.clone();
        sealed_body.extend_from_slice(&crypto::sign_detached(
            keys.static_keys.signing_key(),
            &payload,
        ));
        let sealed = crypto::sealed_box_to(rng, &pool_identity.static_box_pk, &sealed_body)?;
        let header = Header::hello(sealed.len() as u32).map_err(DatumFailure::Frame)?;
        let mut stream = stream;
        let header_bytes = pre_ks.obfuscate_header(&header);
        stream
            .write_all(&header_bytes)
            .await
            .map_err(|e| DatumFailure::Transport(e.to_string()))?;
        stream
            .write_all(&sealed)
            .await
            .map_err(|e| DatumFailure::Transport(e.to_string()))?;
        stream
            .flush()
            .await
            .map_err(|e| DatumFailure::Transport(e.to_string()))?;

        // Install the session schedules (client keeps the derived tuples
        // — datum_protocol.c:1133-1145).
        let mut session = Self {
            stream,
            wire: SessionWire::client_role(initial_header_key, &session_pks.sign_pk),
            state: DatumSessionState::HelloSent,
            keys,
            pool_identity: *pool_identity,
            server_session_sign_pk: None,
            config: None,
            motd: None,
            timeouts,
            coinbaser_pending: false,
            deferred_commands: std::collections::VecDeque::new(),
        };

        // --- cmd 2: sealed to OUR session X25519 key, pool-static-signed.
        let handshake_window = session.timeouts.handshake;
        let response = match tokio::time::timeout(handshake_window, async {
            loop {
                let f = session.wire.read_frame(&mut session.stream).await?;
                if f.header.proto_cmd == PROTO_CMD_HANDSHAKE_RESPONSE {
                    break Ok(f);
                }
                if f.header.proto_cmd == PROTO_CMD_SERVER_INFO
                    || f.header.proto_cmd == PROTO_CMD_HANDSHAKE_INIT
                {
                    continue; // info banner / ping — tolerated pre-channel
                }
                return Err(DatumFailure::UnexpectedCommand {
                    state: "HelloSent",
                    proto_cmd: f.header.proto_cmd,
                });
            }
        })
        .await
        {
            Err(_) => return Err(session.fail(DatumFailure::HandshakeTimeout)),
            Ok(r) => r?,
        };

        if !response.header.is_encrypted_pubkey || !response.header.is_signed {
            return Err(session.fail(DatumFailure::UnexpectedCommand {
                state: "HelloSent",
                proto_cmd: PROTO_CMD_HANDSHAKE_RESPONSE,
            }));
        }
        let payload = match session.wire.open_sealed_signed(
            session.keys.session_keys.box_secret_key(),
            &response.body,
            &session.pool_identity.static_sign_pk,
        ) {
            Ok(p) => p,
            Err(DatumFailure::Crypto(crypto::CryptoError::SealedOpenFailed)) => {
                return Err(session.fail(DatumFailure::HandshakeSealOpenFailed))
            }
            Err(e) => return Err(session.fail(e)),
        };
        let hs = HandshakeResponse::decode(&payload)?;
        let echo_checks = [
            ("static_sign_pk", hs.echoed_local_sign_pk, pks.sign_pk),
            ("static_box_pk", hs.echoed_local_box_pk, pks.box_pk),
            (
                "session_sign_pk",
                hs.echoed_session_sign_pk,
                session_pks.sign_pk,
            ),
            (
                "session_box_pk",
                hs.echoed_session_box_pk,
                session_pks.box_pk,
            ),
        ];
        for (field, echoed, sent) in echo_checks {
            if echoed != sent {
                return Err(session.fail(DatumFailure::HandshakeEchoMismatch { field }));
            }
        }

        // Channel = our session X25519 secret x pool session X25519 pk.
        let channel = crypto::precompute_shared_channel(
            &hs.server_session_box_pk,
            session.keys.session_keys.box_secret_key(),
        );
        session.wire = session.wire.with_channel(channel);
        session.server_session_sign_pk = Some(hs.server_session_sign_pk);
        session.motd = Some(hs.motd);
        session.state = DatumSessionState::Encrypted;

        // --- cmd 5/0x99: mandatory-signed configuration.
        let configuration_window = session.timeouts.configuration;
        let config = match tokio::time::timeout(configuration_window, async {
            loop {
                let f = session.wire.read_frame(&mut session.stream).await?;
                if f.header.proto_cmd == PROTO_CMD_SERVER_INFO
                    || f.header.proto_cmd == PROTO_CMD_HANDSHAKE_INIT
                {
                    continue;
                }
                if f.header.proto_cmd != PROTO_CMD_MINING || !f.header.is_encrypted_channel {
                    return Err(DatumFailure::UnexpectedCommand {
                        state: "Encrypted",
                        proto_cmd: f.header.proto_cmd,
                    });
                }
                if !f.header.is_signed {
                    return Err(DatumFailure::UnsignedConfiguration);
                }
                let verify = session
                    .server_session_sign_pk
                    .expect("installed with the cmd-2 response above");
                let payload = session
                    .wire
                    .open_channel(&f.header, &f.body, Some(&verify))?;
                match MiningCommand::decode(&payload)? {
                    MiningCommand::Configure(cfg) => return Ok(cfg),
                    other => {
                        return Err(DatumFailure::CommandOutOfSequence {
                            state: "Encrypted",
                            command: mining_command_name(&other),
                        })
                    }
                }
            }
        })
        .await
        {
            Err(_) => return Err(session.fail(DatumFailure::ConfigurationTimeout)),
            Ok(r) => r?,
        };

        session.config = Some(config.clone());
        session.state = DatumSessionState::Configured;
        Ok((session, config))
    }

    /// Current observable state.
    #[must_use]
    pub fn state(&self) -> DatumSessionState {
        self.state
    }

    /// The pool MOTD from cmd-2 (telemetry).
    #[must_use]
    pub fn motd(&self) -> Option<&str> {
        self.motd.as_deref()
    }

    /// The verified 0x99 configuration, once [`DatumSessionState::Configured`].
    #[must_use]
    pub fn configuration(&self) -> Option<&ClientConfiguration> {
        self.config.as_ref()
    }

    /// Transmit-nonce schedule position (lockstep-law observability).
    #[must_use]
    pub fn tx_nonce(&self) -> SessionNonce {
        self.wire.tx_nonce()
    }

    /// Receive-nonce schedule position (lockstep-law observability).
    #[must_use]
    pub fn rx_nonce(&self) -> SessionNonce {
        self.wire.rx_nonce()
    }

    /// Send one cmd-5 mining command (unsigned — the client never signs
    /// cmd 5, per the C's send path).
    pub async fn send_mining(&mut self, command: &MiningCommand) -> Result<(), DatumFailure> {
        self.ensure_mining_legal("outbound mining command")?;
        let payload = command.encode()?;
        let result = self
            .wire
            .write_channel(&mut self.stream, &payload, None)
            .await;
        if result.is_ok() {
            if matches!(command, MiningCommand::CoinbaserRequest(_)) {
                self.coinbaser_pending = true;
            }
            if self.state == DatumSessionState::Configured {
                self.state = DatumSessionState::Mining;
            }
        }
        result.map(|_| ()).map_err(|e| self.fail(e))
    }

    /// Receive the next command, fully processing the frame + crypto
    /// layers (deferred commands drain first). Ping (cmd 1) and
    /// server-info (cmd 7) arrive as their typed variants; sequencing law
    /// above this layer belongs to the targeted receives.
    pub async fn recv_command(&mut self) -> Result<DatumCommand, DatumFailure> {
        if let Some(c) = self.deferred_commands.pop_front() {
            return Ok(c);
        }
        self.ensure_mining_legal("inbound mining command")?;
        let frame = self
            .wire
            .read_frame(&mut self.stream)
            .await
            .map_err(|e| self.fail(e))?;
        self.decode_frame(frame).await
    }

    /// Send a 0x10 coinbaser request and await the 0x11 response under
    /// the ≤5 s law (datum_protocol.c:366). Anything else that arrives
    /// inside the window is deferred, not dropped.
    pub async fn request_coinbaser(
        &mut self,
        coinbase_value: u64,
        prevhash: [u8; 32],
        rng: &mut impl CryptoRngCore,
    ) -> Result<CoinbaserResponse, DatumFailure> {
        let request = CoinbaserRequest {
            coinbase_value,
            prevhash,
            padding: random_padding(rng, 80),
        };
        self.send_mining(&MiningCommand::CoinbaserRequest(request))
            .await?;
        let window = self.timeouts.coinbaser;
        match tokio::time::timeout(window, async {
            loop {
                match self.recv_command().await {
                    Ok(DatumCommand::Mining(MiningCommand::CoinbaserResponse(r))) => return Ok(r),
                    Ok(other) => {
                        self.deferred_commands.push_back(other);
                    }
                    Err(e) => return Err(e),
                }
            }
        })
        .await
        {
            Err(_) => Err(self.fail(DatumFailure::CoinbaserTimeout)),
            Ok(r) => r.map_err(|e| self.fail(e)),
        }
    }

    /// Await the 0x8F verdict for a submitted share under the share-stall
    /// law (tolerating legal interleaves, deferring them). Errors
    /// [`DatumFailure::ShareResponseStall`] past the window.
    pub async fn recv_share_response(&mut self) -> Result<ShareResponse, DatumFailure> {
        let window = self.timeouts.share_response;
        match tokio::time::timeout(window, async {
            loop {
                match self.recv_command().await {
                    Ok(DatumCommand::Mining(MiningCommand::ShareResponse(v))) => return Ok(v),
                    Ok(other) => {
                        self.deferred_commands.push_back(other);
                    }
                    Err(e) => return Err(e),
                }
            }
        })
        .await
        {
            Err(_) => Err(self.fail(DatumFailure::ShareResponseStall)),
            Ok(r) => r.map_err(|e| self.fail(e)),
        }
    }

    /// Drain the session before a D3 ladder switch — vocabulary hook; the
    /// retire discipline itself is D3's (the `flush_only` law of v1).
    pub fn begin_drain(&mut self) {
        if self.state != DatumSessionState::Failed {
            self.state = DatumSessionState::Draining;
        }
    }

    // -- internals ------------------------------------------------------

    async fn decode_frame(&mut self, frame: DecodedFrame) -> Result<DatumCommand, DatumFailure> {
        let command = match frame.header.proto_cmd {
            PROTO_CMD_MINING => {
                if !frame.header.is_encrypted_channel {
                    return Err(self.fail(DatumFailure::UnexpectedCommand {
                        state: "Mining",
                        proto_cmd: PROTO_CMD_MINING,
                    }));
                }
                if frame.body.len() < BOX_MACBYTES {
                    return Err(self.fail(DatumFailure::Crypto(
                        crypto::CryptoError::CiphertextTooShort(frame.body.len()),
                    )));
                }
                let payload = self
                    .wire
                    .open_channel(
                        &frame.header,
                        &frame.body,
                        self.server_session_sign_pk.as_ref(),
                    )
                    .map_err(|e| self.fail(e))?;
                let command = MiningCommand::decode(&payload)
                    .map_err(DatumFailure::Message)
                    .map_err(|e| self.fail(e))?;
                match &command {
                    MiningCommand::CoinbaserResponse(_) if !self.coinbaser_pending => {
                        return Err(self.fail(DatumFailure::CommandOutOfSequence {
                            state: "Mining",
                            command: "0x11 without an outstanding 0x10",
                        }))
                    }
                    MiningCommand::CoinbaserResponse(_) => {
                        self.coinbaser_pending = false;
                    }
                    _ => {}
                }
                DatumCommand::Mining(command)
            }
            // Inbound cmd 1 is a ping re-use; the dedicated response is a
            // TODO stub upstream (datum_protocol.c:404-407) — typed
            // passthrough, no state change.
            PROTO_CMD_HANDSHAKE_INIT => DatumCommand::Ping,
            other => DatumCommand::decode(other, &frame.body)
                .map_err(|e| self.fail(DatumFailure::Message(e)))?,
        };
        Ok(command)
    }

    fn ensure_mining_legal(&self, what: &'static str) -> Result<(), DatumFailure> {
        match self.state {
            DatumSessionState::Configured
            | DatumSessionState::Mining
            | DatumSessionState::Draining => Ok(()),
            DatumSessionState::Failed => Err(DatumFailure::CommandOutOfSequence {
                state: "Failed",
                command: what,
            }),
            DatumSessionState::Disconnected
            | DatumSessionState::HelloSent
            | DatumSessionState::Encrypted => Err(DatumFailure::CommandOutOfSequence {
                state: "pre-configuration",
                command: what,
            }),
        }
    }

    fn fail(&mut self, error: DatumFailure) -> DatumFailure {
        self.state = DatumSessionState::Failed;
        error
    }
}

#[cfg(test)]
mod tests {
    //! Pinned handshake/session tests against the in-process double
    //! ([`super::super::double`]). Every message class D1 encoded
    //! round-trips the full frame+crypto stack here; hostile inputs fail
    //! closed with typed errors.

    use super::super::double::{
        MockDatumControl, MockDatumEvent, MockDatumFixture, MockDatumHostility, MockDatumPool,
    };
    use super::super::messages::{
        JobValidationMessage, RequestedTxnsOutcome, RequestedTxnsReply, ShareRejectReason,
        ShareVerdict, ShortTxnListOutcome, ShortTxnListReply, SubmitPow, TransactionBlob,
        WholeBlockOutcome, WholeBlockReply, STXLIST_CROSSCHECK_INIT,
    };
    use super::*;
    use crypto_box::aead::OsRng;

    /// Tiny windows keep the stall tests fast while exercising the real
    /// timeout hooks (production: 30 s / 30 s / 5 s / 30 s).
    fn fast_timeouts() -> DatumTimeouts {
        DatumTimeouts {
            handshake: Duration::from_millis(250),
            configuration: Duration::from_millis(250),
            coinbaser: Duration::from_millis(120),
            share_response: Duration::from_millis(120),
        }
    }

    /// Fixture scripts are FIFO queues on the double's side.
    fn script<T>(items: Vec<T>) -> std::collections::VecDeque<T> {
        std::collections::VecDeque::from(items)
    }

    async fn connect(
        fixture: MockDatumFixture,
    ) -> (
        DatumSession<tokio::io::DuplexStream>,
        MockDatumPool,
        ClientConfiguration,
    ) {
        let (pool, stream) = MockDatumPool::spawn(fixture);
        let keys = DatumKeyMaterial::from_seeds([0x11; 32], [0x22; 32], [0x33; 32], [0x44; 32]);
        let (session, config) = DatumSession::handshake(
            stream,
            keys,
            &pool.client_identity(),
            DATUM_CLIENT_USER_AGENT,
            &mut OsRng,
            fast_timeouts(),
        )
        .await
        .expect("handshake completes against the double");
        (session, pool, config)
    }

    async fn connect_default() -> (
        DatumSession<tokio::io::DuplexStream>,
        MockDatumPool,
        ClientConfiguration,
    ) {
        connect(MockDatumFixture::default()).await
    }

    /// The pinned happy path: hello → cmd-2 (pool-static signature + all
    /// four echo checks) → session-signed 0x99; state lands Configured
    /// with the fixture's exact configuration and MOTD, and the double
    /// observed the same handshake from its side.
    #[tokio::test]
    async fn handshake_completes_against_double() {
        let fixture = MockDatumFixture::default();
        let expected_motd = fixture.motd.clone();
        let expected_config = fixture.configuration.clone();
        let (session, mut pool, config) = connect(fixture).await;

        assert_eq!(session.state(), DatumSessionState::Configured);
        assert_eq!(config, expected_config);
        assert_eq!(session.configuration(), Some(&expected_config));
        assert_eq!(session.motd(), Some(expected_motd.as_str()));

        assert_eq!(
            pool.next_event().await,
            MockDatumEvent::HelloReceived {
                user_agent: DATUM_CLIENT_USER_AGENT.to_string(),
            }
        );
        assert_eq!(pool.next_event().await, MockDatumEvent::HandshakeCompleted);
        assert_eq!(pool.next_event().await, MockDatumEvent::ConfigurationSent);
    }

    /// Hostile: cmd-2 signed with the wrong key → typed
    /// [`DatumFailure::HandshakeSignatureInvalid`], session Failed.
    #[tokio::test]
    async fn handshake_rejects_wrong_pool_signature() {
        let (pool, stream) = MockDatumPool::spawn(MockDatumFixture {
            hostility: MockDatumHostility::SignHandshakeWithWrongKey,
            ..MockDatumFixture::default()
        });
        let keys = DatumKeyMaterial::from_seeds([1; 32], [2; 32], [3; 32], [4; 32]);
        let err = DatumSession::handshake(
            stream,
            keys,
            &pool.client_identity(),
            DATUM_CLIENT_USER_AGENT,
            &mut OsRng,
            fast_timeouts(),
        )
        .await
        .expect_err("wrong signature must fail closed");
        assert_eq!(err, DatumFailure::HandshakeSignatureInvalid);
        assert_eq!(err.ladder_label(), "datum_handshake_signature");
    }

    /// Hostile: cmd-2 echoes a key we never sent → typed
    /// [`DatumFailure::HandshakeEchoMismatch`] naming the field.
    #[tokio::test]
    async fn handshake_rejects_echo_mismatch() {
        let (pool, stream) = MockDatumPool::spawn(MockDatumFixture {
            hostility: MockDatumHostility::CorruptEchoedSessionSignKey,
            ..MockDatumFixture::default()
        });
        let keys = DatumKeyMaterial::from_seeds([5; 32], [6; 32], [7; 32], [8; 32]);
        match DatumSession::handshake(
            stream,
            keys,
            &pool.client_identity(),
            DATUM_CLIENT_USER_AGENT,
            &mut OsRng,
            fast_timeouts(),
        )
        .await
        {
            Err(DatumFailure::HandshakeEchoMismatch { field }) => {
                assert_eq!(field, "session_sign_pk");
            }
            other => panic!("expected echo mismatch, got {other:?}"),
        }
    }

    /// Hostile: cmd-2 sealed to the wrong key → typed
    /// [`DatumFailure::HandshakeSealOpenFailed`].
    #[tokio::test]
    async fn handshake_rejects_wrong_seal() {
        let (pool, stream) = MockDatumPool::spawn(MockDatumFixture {
            hostility: MockDatumHostility::SealHandshakeToWrongKey,
            ..MockDatumFixture::default()
        });
        let keys = DatumKeyMaterial::from_seeds([9; 32], [10; 32], [11; 32], [12; 32]);
        let err = DatumSession::handshake(
            stream,
            keys,
            &pool.client_identity(),
            DATUM_CLIENT_USER_AGENT,
            &mut OsRng,
            fast_timeouts(),
        )
        .await
        .expect_err("wrong seal must fail closed");
        assert_eq!(err, DatumFailure::HandshakeSealOpenFailed);
    }

    /// Hostile: 0x99 arrives unsigned → typed
    /// [`DatumFailure::UnsignedConfiguration`] (the C drops unsigned
    /// configuration, datum_protocol.c:1009-1013).
    #[tokio::test]
    async fn unsigned_configuration_refused() {
        let (pool, stream) = MockDatumPool::spawn(MockDatumFixture {
            hostility: MockDatumHostility::SendUnsignedConfiguration,
            ..MockDatumFixture::default()
        });
        let keys = DatumKeyMaterial::from_seeds([13; 32], [14; 32], [15; 32], [16; 32]);
        let err = DatumSession::handshake(
            stream,
            keys,
            &pool.client_identity(),
            DATUM_CLIENT_USER_AGENT,
            &mut OsRng,
            fast_timeouts(),
        )
        .await
        .expect_err("unsigned configuration must fail closed");
        assert_eq!(err, DatumFailure::UnsignedConfiguration);
    }

    /// Hostile: 0x99 signed with a key that is not the pool session key →
    /// typed [`DatumFailure::ConfigurationSignatureInvalid`].
    #[tokio::test]
    async fn wrong_configuration_signature_refused() {
        let (pool, stream) = MockDatumPool::spawn(MockDatumFixture {
            hostility: MockDatumHostility::SignConfigurationWithWrongKey,
            ..MockDatumFixture::default()
        });
        let keys = DatumKeyMaterial::from_seeds([17; 32], [18; 32], [19; 32], [20; 32]);
        let err = DatumSession::handshake(
            stream,
            keys,
            &pool.client_identity(),
            DATUM_CLIENT_USER_AGENT,
            &mut OsRng,
            fast_timeouts(),
        )
        .await
        .expect_err("wrong config signature must fail closed");
        assert_eq!(err, DatumFailure::ConfigurationSignatureInvalid);
    }

    /// A pool that never sends cmd-2 trips the handshake window → typed
    /// [`DatumFailure::HandshakeTimeout`].
    #[tokio::test]
    async fn handshake_timeout_fires_typed_event() {
        let (pool, stream) = MockDatumPool::spawn(MockDatumFixture {
            hostility: MockDatumHostility::SilenceHandshake,
            ..MockDatumFixture::default()
        });
        let keys = DatumKeyMaterial::from_seeds([21; 32], [22; 32], [23; 32], [24; 32]);
        let err = DatumSession::handshake(
            stream,
            keys,
            &pool.client_identity(),
            DATUM_CLIENT_USER_AGENT,
            &mut OsRng,
            fast_timeouts(),
        )
        .await
        .expect_err("silent pool must time out");
        assert_eq!(err, DatumFailure::HandshakeTimeout);
        assert_eq!(err.ladder_label(), "datum_handshake_timeout");
    }

    /// A pool that sends cmd-2 but never 0x99 trips the configuration
    /// window → typed [`DatumFailure::ConfigurationTimeout`] — nothing
    /// below Configured may mine.
    #[tokio::test]
    async fn missing_configuration_times_out() {
        let (pool, stream) = MockDatumPool::spawn(MockDatumFixture {
            hostility: MockDatumHostility::SkipConfiguration,
            ..MockDatumFixture::default()
        });
        let keys = DatumKeyMaterial::from_seeds([25; 32], [26; 32], [27; 32], [28; 32]);
        let err = DatumSession::handshake(
            stream,
            keys,
            &pool.client_identity(),
            DATUM_CLIENT_USER_AGENT,
            &mut OsRng,
            fast_timeouts(),
        )
        .await
        .expect_err("missing configuration must time out");
        assert_eq!(err, DatumFailure::ConfigurationTimeout);
        assert_eq!(err.ladder_label(), "datum_config_timeout");
    }

    /// A 0x11 arriving with no outstanding 0x10 is out of sequence →
    /// typed [`DatumFailure::CommandOutOfSequence`], session Failed.
    #[tokio::test]
    async fn unsolicited_coinbaser_response_refused() {
        let (mut session, mut pool, _cfg) = connect_default().await;
        pool.control_send(MockDatumControl::SendUnsolicitedCoinbaserResponse)
            .await;
        let err = session
            .recv_command()
            .await
            .expect_err("unsolicited 0x11 must fail closed");
        assert_eq!(
            err,
            DatumFailure::CommandOutOfSequence {
                state: "Mining",
                command: "0x11 without an outstanding 0x10",
            }
        );
        assert_eq!(session.state(), DatumSessionState::Failed);
    }

    /// The full steady-state exchange round-trips EVERY mining message
    /// class D1 encoded through the session: 0x10/0x11 coinbaser,
    /// 0x27/0x8F (accepted + tentative + rejected-with-reason), 0x50
    /// requests in / 0x90/0x91/0x92 replies out, 0xF9 blocknotify, cmd-7
    /// server info, inbound ping passthrough — with the double's FIFO
    /// event transcript matching the exchange.
    #[tokio::test]
    async fn session_roundtrips_every_mining_class() {
        let mut fixture = MockDatumFixture::default();
        let expected_outputs = fixture.coinbaser_outputs.clone();
        fixture.verdicts = script(vec![
            share_verdict(ShareVerdict::Accepted, 0x1111, 3),
            share_verdict(ShareVerdict::AcceptedTentatively, 0x2222, 3),
            share_verdict(ShareVerdict::Rejected, 0x3333, 3),
        ]);
        let (mut session, mut pool, cfg) = connect(fixture).await;
        assert!(!cfg.pool_payout_script.is_empty());

        assert_eq!(
            pool.next_event().await,
            MockDatumEvent::HelloReceived {
                user_agent: DATUM_CLIENT_USER_AGENT.to_string(),
            }
        );
        assert_eq!(pool.next_event().await, MockDatumEvent::HandshakeCompleted);
        assert_eq!(pool.next_event().await, MockDatumEvent::ConfigurationSent);

        // 0x10 → 0x11 from the default script.
        let resp = session
            .request_coinbaser(3_125_000_000, [0xB0; 32], &mut OsRng)
            .await
            .expect("coinbaser round-trip");
        assert_eq!(resp.coinbase_value, 3_125_000_000);
        assert_eq!(resp.outputs, expected_outputs);
        assert!(matches!(
            pool.next_event().await,
            MockDatumEvent::CoinbaserRequested { .. }
        ));

        // 0x27 → each scripted verdict class, in order.
        for expected in [
            ShareVerdict::Accepted,
            ShareVerdict::AcceptedTentatively,
            ShareVerdict::Rejected,
        ] {
            let mut share = sample_share(false);
            share.nonce = match expected {
                ShareVerdict::Accepted => 0x1111,
                ShareVerdict::AcceptedTentatively => 0x2222,
                ShareVerdict::Rejected => 0x3333,
            };
            session
                .send_mining(&MiningCommand::SubmitPow(share))
                .await
                .expect("share submit round-trip");
            let verdict = session
                .recv_share_response()
                .await
                .expect("verdict round-trip");
            assert_eq!(verdict.verdict, expected);
            assert!(matches!(
                pool.next_event().await,
                MockDatumEvent::ShareReceived(_)
            ));
        }

        // 0x50 requests in → 0x90 / 0x91 / 0x92 replies out.
        pool.control_send(MockDatumControl::SendJobValidationShortTxnList { job_index: 2 })
            .await;
        match session.recv_command().await.expect("0x50/0x10 arrives") {
            DatumCommand::Mining(MiningCommand::JobValidation(
                JobValidationMessage::ShortTxnListRequest { job_index },
            )) => assert_eq!(job_index, 2),
            other => panic!("wrong command {other:?}"),
        }
        session
            .send_mining(&MiningCommand::JobValidation(
                JobValidationMessage::ShortTxnListReply(ShortTxnListReply {
                    job_index: 2,
                    outcome: ShortTxnListOutcome::Ok {
                        short_ids: vec![[1; 6], [2; 6]],
                        crosscheck: STXLIST_CROSSCHECK_INIT,
                        padding: vec![0x42],
                    },
                }),
            ))
            .await
            .expect("0x90 reply accepted");

        pool.control_send(MockDatumControl::SendJobValidationRequestedTxns {
            job_index: 3,
            indices: vec![0, 5],
        })
        .await;
        match session.recv_command().await.expect("0x50/0x11 arrives") {
            DatumCommand::Mining(MiningCommand::JobValidation(
                JobValidationMessage::RequestedTxnsRequest { job_index, indices },
            )) => {
                assert_eq!(job_index, 3);
                assert_eq!(indices, vec![0, 5]);
            }
            other => panic!("wrong command {other:?}"),
        }
        session
            .send_mining(&MiningCommand::JobValidation(
                JobValidationMessage::RequestedTxnsReply(RequestedTxnsReply {
                    job_index: 3,
                    outcome: RequestedTxnsOutcome::Ok {
                        txns: vec![TransactionBlob {
                            data: vec![1, 2, 3],
                        }],
                        padding: vec![0x55],
                    },
                }),
            ))
            .await
            .expect("0x91 reply accepted");

        pool.control_send(MockDatumControl::SendJobValidationWholeBlock { job_index: 0 })
            .await;
        match session.recv_command().await.expect("0x50/0x12 arrives") {
            DatumCommand::Mining(MiningCommand::JobValidation(
                JobValidationMessage::WholeBlockRequest { job_index },
            )) => assert_eq!(job_index, 0),
            other => panic!("wrong command {other:?}"),
        }
        session
            .send_mining(&MiningCommand::JobValidation(
                JobValidationMessage::WholeBlockReply(WholeBlockReply {
                    job_index: 0,
                    outcome: WholeBlockOutcome::Ok {
                        txns: vec![TransactionBlob {
                            data: vec![0xAA, 0xBB],
                        }],
                    },
                }),
            ))
            .await
            .expect("0x92 reply accepted");

        // Every job-validation reply the pool received re-decodes equal.
        for expected_sub in ["0x90", "0x91", "0x92"] {
            assert_eq!(
                pool.next_event().await,
                MockDatumEvent::JobValidationReplyReceived { sub: expected_sub }
            );
        }

        // 0xF9 blocknotify on demand.
        pool.control_send(MockDatumControl::SendBlockNotify).await;
        match session.recv_command().await.expect("0xF9 arrives") {
            DatumCommand::Mining(MiningCommand::BlockNotify) => {}
            other => panic!("wrong command {other:?}"),
        }

        // cmd 7 server info + inbound ping passthrough.
        pool.control_send(MockDatumControl::SendServerInfo(
            "mock prime restarting".into(),
        ))
        .await;
        match session.recv_command().await.expect("cmd 7 arrives") {
            DatumCommand::ServerInfo(text) => assert_eq!(text, "mock prime restarting"),
            other => panic!("wrong command {other:?}"),
        }
        pool.control_send(MockDatumControl::SendPing).await;
        assert_eq!(
            session.recv_command().await.expect("ping arrives"),
            DatumCommand::Ping
        );

        // Nonce lockstep survived the whole exchange — every decrypt above
        // succeeded, so the schedules never desynced.
        assert_ne!(session.tx_nonce(), session.rx_nonce());
        assert_eq!(session.state(), DatumSessionState::Mining);
    }

    /// The scripted-coinbaser law: responses are consumed strictly FIFO
    /// and the script tail falls back to the default outputs blob.
    #[tokio::test]
    async fn scripted_coinbaser_responses_fifo() {
        let mut fixture = MockDatumFixture::default();
        fixture.coinbaser_script = script(vec![
            CoinbaserResponse {
                coinbase_value: 111,
                outputs: vec![0xAA],
            },
            CoinbaserResponse {
                coinbase_value: 222,
                outputs: vec![0xBB, 0xCC],
            },
        ]);
        let (mut session, _pool, _cfg) = connect(fixture).await;
        let first = session
            .request_coinbaser(111, [1; 32], &mut OsRng)
            .await
            .expect("first scripted response");
        assert_eq!(first.outputs, vec![0xAA]);
        let second = session
            .request_coinbaser(222, [2; 32], &mut OsRng)
            .await
            .expect("second scripted response");
        assert_eq!(second.outputs, vec![0xBB, 0xCC]);
        // Script exhausted → default blob with the echoed value.
        let fallback = session
            .request_coinbaser(333, [3; 32], &mut OsRng)
            .await
            .expect("fallback response");
        assert_eq!(fallback.coinbase_value, 333);
        assert_eq!(
            fallback.outputs,
            MockDatumFixture::default().coinbaser_outputs
        );
    }

    /// The nonce/session-key law under sustained traffic: 24 sequential
    /// share→verdict exchanges all decrypt — the increment discipline is
    /// exact on both directions, and only the first nonce word moved.
    #[tokio::test]
    async fn nonce_schedule_lockstep_across_many_messages() {
        let (mut session, _pool, _cfg) = connect_default().await;
        let first_tx = session.tx_nonce();
        let first_rx = session.rx_nonce();
        for i in 0..24u32 {
            let mut share = sample_share(false);
            share.nonce = i;
            session
                .send_mining(&MiningCommand::SubmitPow(share))
                .await
                .expect("share sends");
            let verdict = session
                .recv_share_response()
                .await
                .expect("verdict arrives");
            assert_eq!(verdict.nonce, i);
        }
        assert_ne!(session.tx_nonce(), first_tx);
        assert_ne!(session.rx_nonce(), first_rx);
        assert_eq!(session.tx_nonce().as_bytes()[4..], first_tx.as_bytes()[4..]);
        assert_eq!(session.rx_nonce().as_bytes()[4..], first_rx.as_bytes()[4..]);
    }

    /// Hostile: byte-identical replay of an earlier ciphertext frame →
    /// typed [`DatumFailure::ReplayDetected`] (the receive nonce schedule
    /// already moved; the digest ledger classifies it deterministically).
    #[tokio::test]
    async fn replayed_frame_fails_closed() {
        let (mut session, pool, _cfg) = connect_default().await;
        pool.control_send(MockDatumControl::SendBlockNotify).await;
        assert!(session.recv_command().await.is_ok());

        pool.control_send(MockDatumControl::ReplayLastFrame).await;
        let err = session
            .recv_command()
            .await
            .expect_err("replayed ciphertext must fail closed");
        assert_eq!(err, DatumFailure::ReplayDetected);
        assert_eq!(err.ladder_label(), "datum_replay");
        assert_eq!(session.state(), DatumSessionState::Failed);
    }

    /// Hostile: one flipped body byte (corrupted frame / wrong-key
    /// ciphertext) → Poly1305 rejection, typed
    /// [`DatumFailure::Crypto`], session Failed.
    #[tokio::test]
    async fn corrupted_ciphertext_fails_closed() {
        let (mut session, pool, _cfg) = connect_default().await;
        pool.control_send(MockDatumControl::SendCorruptedChannelFrame)
            .await;
        let err = session
            .recv_command()
            .await
            .expect_err("corrupted ciphertext must fail closed");
        assert_eq!(
            err,
            DatumFailure::Crypto(crypto::CryptoError::ChannelOpenFailed)
        );
        assert_eq!(session.state(), DatumSessionState::Failed);
    }

    /// Hostile: a header declaring a `cmd_len` over the inbound policy
    /// cap is fatal at parse time, before any body is buffered (the D1
    /// hardening law, exercised through a live session).
    #[tokio::test]
    async fn oversized_declared_cmd_fails_closed() {
        let (mut session, pool, _cfg) = connect_default().await;
        pool.control_send(MockDatumControl::SendOversizedCmdLen {
            declared: frame::DEFAULT_MAX_INBOUND_CMD_BYTES as u32 + 1,
        })
        .await;
        let err = session
            .recv_command()
            .await
            .expect_err("oversized cmd_len must fail closed");
        assert!(matches!(
            err,
            DatumFailure::Frame(frame::FrameError::CmdLenExceedsPolicy { .. })
        ));
    }

    /// Hostile: a deterministically malformed header word (reserved bits
    /// set) fails closed with a typed frame error — never a panic, never
    /// a silent accept.
    #[tokio::test]
    async fn garbage_header_word_fails_closed() {
        let (mut session, pool, _cfg) = connect_default().await;
        pool.control_send(MockDatumControl::SendHostileHeaderWord(1 << 22))
            .await;
        let err = session
            .recv_command()
            .await
            .expect_err("malformed header must fail closed");
        assert_eq!(
            err,
            DatumFailure::Frame(frame::FrameError::ReservedBitsSet(0b01))
        );
    }

    /// Stall law: a pool that goes silent after a share submit trips the
    /// share-response window → typed
    /// [`DatumFailure::ShareResponseStall`].
    #[tokio::test]
    async fn share_response_stall_fires_typed_event() {
        let (mut session, _pool, _cfg) = connect(MockDatumFixture {
            hostility: MockDatumHostility::SilenceVerdicts,
            ..MockDatumFixture::default()
        })
        .await;
        session
            .send_mining(&MiningCommand::SubmitPow(sample_share(false)))
            .await
            .expect("share sends");
        let err = session
            .recv_share_response()
            .await
            .expect_err("silent pool must stall");
        assert_eq!(err, DatumFailure::ShareResponseStall);
        assert_eq!(err.ladder_label(), "datum_share_stall");
    }

    /// Stall law: a pool that never answers 0x10 trips the ≤5 s coinbaser
    /// window → typed [`DatumFailure::CoinbaserTimeout`].
    #[tokio::test]
    async fn coinbaser_timeout_fires_typed_event() {
        let (mut session, _pool, _cfg) = connect(MockDatumFixture {
            hostility: MockDatumHostility::SilenceCoinbaser,
            ..MockDatumFixture::default()
        })
        .await;
        let err = session
            .request_coinbaser(1_000, [7; 32], &mut OsRng)
            .await
            .expect_err("silent coinbaser must stall");
        assert_eq!(err, DatumFailure::CoinbaserTimeout);
        assert_eq!(err.ladder_label(), "datum_coinbaser_timeout");
    }

    fn share_verdict(verdict: ShareVerdict, nonce: u32, job: u8) -> ShareResponse {
        ShareResponse {
            verdict,
            reason_raw: if verdict == ShareVerdict::Rejected {
                ShareRejectReason::StaleBlock as u16
            } else {
                0
            },
            nonce,
            target_pot_byte: 0x1D,
            job_id: job,
        }
    }

    fn sample_share(is_block: bool) -> SubmitPow {
        SubmitPow {
            datum_job_id: 3,
            coinbase_id: 0,
            is_block,
            subsidy_only: false,
            quickdiff: false,
            target_byte: 0x1D,
            ntime: 0x665F_2C80,
            nonce: 0x1234_5678,
            version: 0x2000_0000,
            extranonce: [0x42; 12],
            username: "bc1qtest.worker1".to_string(),
            merkle_info: None,
            coinbase: None,
            padding: vec![0x01],
        }
    }
}

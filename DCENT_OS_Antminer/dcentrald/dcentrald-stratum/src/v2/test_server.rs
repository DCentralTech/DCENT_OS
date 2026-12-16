//! Mock SV2 pool server for the W9.3 broad-pool harness.
//!
//! This module is compiled only when both `sv2` and `mock-pool` features
//! are enabled. The default DCENT_OS production sysupgrade tarball never
//! sets `mock-pool`, so none of these helpers ship to a real miner.
//!
//! # Why this exists
//!
//! Before W9.3, `StratumV2Client` was only end-to-end exercised against
//! a single real pool: Braiins Pool's SV2 endpoint (`v2.stratum.braiins.com`,
//! 2026-03-20). W5.3 then made V2 the auto-default protocol when an
//! `sv2_url` is configured, so a broken handshake against a non-Braiins
//! pool would silently disconnect every cold-boot retry until V1 fallback
//! kicks in 2 attempts later.
//!
//! This module ships two mock pool flavors that mimic the SV2 surface
//! the dcentrald client is expected to land on in 2026:
//!
//! - **OCEAN-style** ([`MockPoolStyle::Ocean`]): Standard mining channels
//!   (`OpenStandardMiningChannel`), pool-supplied merkle root, no
//!   version rolling required, deliberate `future_job=false +
//!   SetNewPrevHash already-known` ordering.
//! - **DEMAND/SRI-style** ([`MockPoolStyle::DemandSri`]): Extended mining
//!   channels (`OpenExtendedMiningChannel`), version-rolling allowed,
//!   coinbase-split + merkle-path job delivery, pool-driven extranonce
//!   prefix.
//!
//! Both flavors run the **real** Noise_NX_Secp256k1+EllSwift_ChaChaPoly_SHA256
//! handshake against the production [`super::noise::NoiseSession`] code,
//! so a broken initiator-side ECDH or HKDF derivation surfaces in CI on
//! every PR — not on the next operator who points dcentrald at a non-
//! Braiins pool.
//!
//! # NOT a security boundary
//!
//! `MockPool` is a deterministic test harness. It uses fixed RNG seeds
//! for reproducibility, accepts any client identity (no pool-side auth),
//! and returns a self-signed (TOFU-mode-friendly) SIGNATURE_NOISE_MESSAGE.
//! Never wire a real ASIC to a `MockPool` and expect mining credit.

use std::time::Duration;

use chacha20poly1305::aead::Payload;
use chacha20poly1305::{aead::Aead, ChaCha20Poly1305, KeyInit};
use secp256k1::ellswift::{ElligatorSwift, ElligatorSwiftParty};
use secp256k1::{Secp256k1, SecretKey};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use crate::v1::difficulty::difficulty_to_target;

use super::framing::{Sv2Frame, Sv2FrameHeader, FRAME_HEADER_SIZE};
use super::noise::NoiseSession;
use super::types::{common, job_declaration, mining, template_distribution, EXTENSION_TYPE_MINING};

fn mock_set_target_payload(channel_id: u32, difficulty: f64) -> Vec<u8> {
    let mut target_le = difficulty_to_target(difficulty);
    target_le.reverse();
    let mut payload = channel_id.to_le_bytes().to_vec();
    payload.extend_from_slice(&target_le);
    payload
}

/// Encrypted SV2 header size matching the production client.
const ENCRYPTED_HEADER_SIZE: usize = 6 + 16;

/// Protocol-name identical to `noise.rs` PROTOCOL_NAME — duplicated here
/// so the test harness tolerates a future refactor that makes the
/// production constant `pub(crate)`.
const PROTOCOL_NAME: &[u8] = b"Noise_NX_Secp256k1+EllSwift_ChaChaPoly_SHA256";

/// SIGNATURE_NOISE_MESSAGE size: version(2) + valid_from(4) +
/// not_valid_after(4) + signature(64) = 74 bytes.
const SIGNATURE_NOISE_MESSAGE_SIZE: usize = 74;

/// Which broad-pool style this mock pool emulates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MockPoolStyle {
    /// OCEAN-style: Standard mining channels, no version rolling, pool
    /// pushes pre-computed merkle root.
    Ocean,
    /// DEMAND/SRI-style: Extended mining channels with `version_rolling
    /// _allowed=true`, coinbase-split job delivery.
    DemandSri,
}

impl MockPoolStyle {
    /// Deterministic ephemeral secp256k1 keypair seed for this style.
    /// Pinning the seed keeps the test reproducible — the operator can
    /// re-run the test offline and get the exact same wire bytes.
    fn server_e_seed(self) -> [u8; 64] {
        match self {
            MockPoolStyle::Ocean => [0xCAu8; 64],
            MockPoolStyle::DemandSri => [0xD3u8; 64],
        }
    }

    /// Deterministic static secp256k1 keypair seed for this style.
    fn server_s_seed(self) -> [u8; 64] {
        match self {
            MockPoolStyle::Ocean => [0x71u8; 64],
            MockPoolStyle::DemandSri => [0x5Au8; 64],
        }
    }

    /// Human-readable label for log lines.
    pub fn label(self) -> &'static str {
        match self {
            MockPoolStyle::Ocean => "ocean-style",
            MockPoolStyle::DemandSri => "demand-sri-style",
        }
    }
}

/// Outcome a single mock-pool session reaches before disconnecting.
///
/// The integration test asserts on this so a regression that, e.g., gets
/// the handshake right but stalls before opening a channel is visible.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MockPoolOutcome {
    AccountingScript {
        shares_received: u32,
    },
    /// The client completed the Noise handshake but the first SV2 frame
    /// the mock pool received was NOT a `SetupConnection`. Surfaces a
    /// regression that breaks the post-handshake message sequence.
    HandshakeOnly,
    /// Channel opened; first job delivered to the client. This is the
    /// success state for the [`MockPoolBehavior::JobThenStop`] behavior.
    JobDelivered,
    /// Channel opened, first job delivered, AND the mock pool decrypted a
    /// well-formed `SubmitSharesStandard`/`SubmitSharesExtended` frame from
    /// the client and replied `SubmitSharesSuccess`. Reached only by the
    /// [`MockPoolBehavior::JobThenShare`] behavior.
    ///
    /// Carries the fields the pool decoded off the encrypted transport so
    /// the integration test can prove the exact share bytes survived the
    /// Noise round-trip (not just that *some* frame arrived).
    ShareAccepted {
        /// `0x1a` (`SUBMIT_SHARES_STANDARD`) or `0x1b` (`SUBMIT_SHARES_EXTENDED`).
        msg_type: u8,
        /// The channel_id the client echoed back — must equal the id the
        /// pool assigned in `Open*MiningChannelSuccess`.
        channel_id: u32,
        /// Monotonic per-channel submit sequence number from the client.
        sequence_number: u32,
        /// The 32-bit job id the share references.
        job_id: u32,
        /// The 32-bit nonce the client submitted.
        nonce: u32,
        /// The ntime the client submitted.
        ntime: u32,
        /// The full block-header version (post-BIP320-roll) the client submitted.
        version: u32,
    },
    /// Channel opened, first job delivered, and the mock pool rejected a
    /// well-formed `SubmitShares*` frame with `SubmitSharesError`.
    ShareRejected {
        /// `0x1a` (`SUBMIT_SHARES_STANDARD`) or `0x1b` (`SUBMIT_SHARES_EXTENDED`).
        msg_type: u8,
        /// The channel_id the client echoed back.
        channel_id: u32,
        /// Monotonic per-channel submit sequence number from the client.
        sequence_number: u32,
        /// The 32-bit job id the share references.
        job_id: u32,
        /// The 32-bit nonce the client submitted.
        nonce: u32,
        /// The ntime the client submitted.
        ntime: u32,
        /// The full block-header version the client submitted.
        version: u32,
        /// The rejection reason sent over `SubmitSharesError`.
        reason: String,
    },
    /// The mock pool replied `SetupConnectionError` and the client tore the
    /// session down WITHOUT opening a mining channel — the success state for
    /// the [`MockPoolBehavior::AuthReject`] behavior.
    AuthRejected,
    /// Multi-session reconnect scenario completed (S5/S7): the client
    /// survived an intermediate connection teardown (per-behavior: TCP
    /// reset / Noise-garbage MAC failure / pool `Reconnect` request),
    /// re-handshaked from scratch, re-opened the mining channel, mined the
    /// SECOND session's job, and a share on that job was accepted.
    ///
    /// `sessions` pins that the pool really accepted N distinct TCP
    /// connections — a client that silently gave up after the teardown can
    /// never produce this outcome.
    ReconnectRecovered {
        /// Distinct TCP connections the pool accepted (including the final).
        sessions: u32,
        /// `0x1a` (`SUBMIT_SHARES_STANDARD`) or `0x1b` (`SUBMIT_SHARES_EXTENDED`).
        msg_type: u8,
        /// channel_id echoed on the final session's accepted share.
        channel_id: u32,
        /// Sequence number of the final session's accepted share.
        sequence_number: u32,
        /// job_id of the final session's accepted share — deliberately NOT
        /// the first session's job id, proving the miner progressed past
        /// the teardown onto fresh work.
        job_id: u32,
        nonce: u32,
        ntime: u32,
        version: u32,
    },
    /// JD Coinbase-only negotiation completed on an extended channel
    /// (S9-lite): the client sent a well-formed `SetCustomMiningJob`
    /// carrying a `mining_job_token`, the pool answered
    /// `SetCustomMiningJobSuccess`, and one `SubmitSharesExtended` on the
    /// custom job was accepted.
    CustomJobNegotiated {
        /// `channel_id` from the `SetCustomMiningJob` frame.
        channel_id: u32,
        /// `request_id` from the `SetCustomMiningJob` frame.
        request_id: u32,
        /// job_id the pool assigned in `SetCustomMiningJobSuccess`.
        pool_job_id: u32,
        /// `mining_job_token` carried by the `SetCustomMiningJob` — assert
        /// this equals a token the mock JDS actually granted.
        mining_job_token: Vec<u8>,
        /// The accepted share's message type (must be 0x1b extended).
        share_msg_type: u8,
        /// job_id echoed by the accepted share (must equal `pool_job_id`).
        share_job_id: u32,
        share_nonce: u32,
        /// Length of the `SubmitSharesExtended` extranonce the client
        /// round-tripped for the custom job.
        share_extranonce_len: usize,
    },
}

/// How far through the lifecycle a single mock-pool session drives the
/// client, and where it deliberately diverges.
///
/// Split out from [`MockPoolStyle`] (which only selects the channel flavor)
/// so a test can pick `Ocean`/`DemandSri` *and* independently pick how the
/// session ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MockPoolBehavior {
    /// Stop after the first job is delivered. This is the legacy behavior
    /// the connect→first-job tests rely on (the pool never waits for a
    /// share, so a test that does not push one still reaches a terminal
    /// outcome instead of blocking).
    JobThenStop,
    /// Six actual sends, mixed valid/invalid batch replies, and an ordered
    /// SetTarget barrier for client-counter assertions over real Noise/TCP.
    JobThenAccountingScript,
    /// After the first job, read exactly one `SubmitShares*` frame from the
    /// client, validate it, and reply `SubmitSharesSuccess`. Drives the
    /// back half of the lifecycle the JobThenStop behavior stopped short of.
    JobThenShare,
    /// After the first job, send a mid-session `SetTarget`, then accept one
    /// submitted share. Pins target changes while the channel is already mining.
    JobThenSetTargetThenShare,
    /// After the first job, read one submitted share and reply
    /// `SubmitSharesError`. Pins rejected-share status handling e2e.
    JobThenShareReject,
    /// Reply `SetupConnectionError` instead of `SetupConnectionSuccess` and
    /// never open a channel — proves the client refuses to open a channel on
    /// an auth/setup rejection and exits cleanly.
    AuthReject,
    /// **S5a — mid-session TCP drop.** Conn 1: first job delivered, then the
    /// stream is killed with an RST-style teardown (`SO_LINGER=0`). Conn 2:
    /// fresh Noise handshake, channel reopen, second job, one accepted
    /// share → [`MockPoolOutcome::ReconnectRecovered`].
    JobThenDropReconnectShare,
    /// **S7-lite — Noise MAC failure mid-stream.** Conn 1: first job, then
    /// 22 bytes of raw garbage where the next encrypted header belongs. The
    /// client must fail the session into its reconnect loop (decrypt error,
    /// not a panic). Conn 2: job + accepted share.
    JobThenGarbleReconnectShare,
    /// **S5b — pool-initiated `Reconnect`.** Conn 1: first job, then the
    /// pool sends `Reconnect` (common 0x04) pointing back at this same mock
    /// endpoint. The client must end the session cleanly and reconnect.
    /// Conn 2: job + accepted share.
    JobThenReconnectRequestShare,
    /// **S9-lite — JD Coinbase-only negotiate.** Extended-style single
    /// session: first extended job + `SetTarget`, then the pool reads
    /// `SetCustomMiningJob`, replies `SetCustomMiningJobSuccess`, and
    /// accepts one `SubmitSharesExtended` on the custom job →
    /// [`MockPoolOutcome::CustomJobNegotiated`]. Pair with
    /// [`MockJdServer`] to drive the real token → candidate path.
    ExtendedCustomJobThenShare,
}

impl MockPoolBehavior {
    /// How many sequential TCP connections this behavior drives (the
    /// intermediate ones end in the teardown the behavior name describes;
    /// the final one ends in an accepted share).
    fn session_count(self) -> usize {
        match self {
            MockPoolBehavior::JobThenDropReconnectShare
            | MockPoolBehavior::JobThenGarbleReconnectShare
            | MockPoolBehavior::JobThenReconnectRequestShare => 2,
            _ => 1,
        }
    }
}

/// One run of a mock pool against a live `StratumV2Client` connection.
pub struct MockPool {
    style: MockPoolStyle,
    /// Local TCP address the client should connect to.
    pub addr: std::net::SocketAddr,
    /// Receives the session-end outcome.
    outcome_rx: mpsc::Receiver<Result<MockPoolOutcome, String>>,
}

impl MockPool {
    /// Bind a fresh mock pool on `127.0.0.1:0` and spawn the accept loop
    /// as a background tokio task.
    ///
    /// The accept loop only handles a single inbound connection — once
    /// the client connects, the server runs the chosen style's protocol
    /// state machine to first-job delivery, then closes the socket so
    /// the integration test can move on to its assertions.
    ///
    /// This is shorthand for `spawn_with_behavior(style,
    /// MockPoolBehavior::JobThenStop)` — the connect→first-job behavior the
    /// original W9.3 tests assert on.
    pub async fn spawn(style: MockPoolStyle) -> Result<Self, String> {
        Self::spawn_with_behavior(style, MockPoolBehavior::JobThenStop).await
    }

    /// Bind a fresh mock pool and run the chosen [`MockPoolBehavior`].
    ///
    /// Identical to [`spawn`](Self::spawn) except the caller selects how far
    /// through the lifecycle the session drives (and where it diverges):
    /// stop at first job, continue through a share submit, or reject the
    /// setup.
    pub async fn spawn_with_behavior(
        style: MockPoolStyle,
        behavior: MockPoolBehavior,
    ) -> Result<Self, String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("MockPool[{}]: bind failed: {}", style.label(), e))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("MockPool[{}]: local_addr failed: {}", style.label(), e))?;

        let (outcome_tx, outcome_rx) = mpsc::channel::<Result<MockPoolOutcome, String>>(1);

        tokio::spawn(async move {
            let result = Self::run_session(style, behavior, listener).await;
            let _ = outcome_tx.send(result).await;
        });

        Ok(MockPool {
            style,
            addr,
            outcome_rx,
        })
    }

    /// Wait up to `timeout` for the mock pool's session to terminate.
    pub async fn await_outcome(&mut self, timeout: Duration) -> Result<MockPoolOutcome, String> {
        match tokio::time::timeout(timeout, self.outcome_rx.recv()).await {
            Ok(Some(Ok(out))) => Ok(out),
            Ok(Some(Err(e))) => Err(e),
            Ok(None) => Err(format!(
                "MockPool[{}]: outcome channel closed without result",
                self.style.label()
            )),
            Err(_) => Err(format!(
                "MockPool[{}]: timed out after {:?} waiting for outcome",
                self.style.label(),
                timeout
            )),
        }
    }

    async fn run_session(
        style: MockPoolStyle,
        behavior: MockPoolBehavior,
        listener: TcpListener,
    ) -> Result<MockPoolOutcome, String> {
        let pool_port = listener
            .local_addr()
            .map(|a| a.port())
            .map_err(|e| format!("MockPool[{}]: local_addr failed: {}", style.label(), e))?;
        let total_sessions = behavior.session_count();

        for session_index in 0..total_sessions {
            let (mut stream, peer) = listener
                .accept()
                .await
                .map_err(|e| format!("MockPool[{}]: accept failed: {}", style.label(), e))?;
            tracing::info!(
                "MockPool[{}]: accepted connection {} of {} from {}",
                style.label(),
                session_index + 1,
                total_sessions,
                peer
            );

            let (server_recv_key, server_send_key) =
                server_noise_handshake(&mut stream, style.server_e_seed(), style.server_s_seed())
                    .await
                    .map_err(|e| format!("MockPool[{}]: {}", style.label(), e))?;

            // ── Post-handshake protocol — wire-encrypted SV2 frames on both
            // directions now. The chosen `behavior` selects how far through
            // the lifecycle this drives.
            let mut server = ServerSession {
                stream,
                send_key: server_send_key,
                recv_key: server_recv_key,
                send_nonce: 0,
                recv_nonce: 0,
                label: style.label(),
                style,
                session_index: session_index as u32,
            };

            let is_final_session = session_index + 1 == total_sessions;
            if !is_final_session {
                // Intermediate connection: drive to first job, then tear the
                // transport down the way this behavior specifies. The client
                // is expected to reconnect for the final session.
                match behavior {
                    MockPoolBehavior::JobThenDropReconnectShare => {
                        server.setup_and_deliver_first_job().await?;
                        server.hard_drop_mid_stream().await;
                    }
                    MockPoolBehavior::JobThenGarbleReconnectShare => {
                        server.setup_and_deliver_first_job().await?;
                        server.garble_then_drop().await?;
                    }
                    MockPoolBehavior::JobThenReconnectRequestShare => {
                        server.setup_and_deliver_first_job().await?;
                        server.send_reconnect_request(pool_port).await?;
                        // Give the client a moment to close its side, then
                        // end this server connection.
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                    _ => unreachable!("single-session behavior in a multi-session run"),
                }
                continue;
            }

            match behavior {
                MockPoolBehavior::AuthReject => return server.run_auth_reject().await,
                MockPoolBehavior::ExtendedCustomJobThenShare => {
                    return server.run_extended_custom_job_then_share().await
                }
                MockPoolBehavior::JobThenStop
                | MockPoolBehavior::JobThenShare
                | MockPoolBehavior::JobThenSetTargetThenShare
                | MockPoolBehavior::JobThenShareReject
                | MockPoolBehavior::JobThenAccountingScript => {
                    // Setup + channel-open + first-job is shared by the
                    // job-delivering behaviors. `None` ⇒ the client's first
                    // post-handshake frame was not a SetupConnection.
                    let channel_id = match server.setup_and_deliver_first_job().await? {
                        Some(id) => id,
                        None => return Ok(MockPoolOutcome::HandshakeOnly),
                    };
                    return match behavior {
                        MockPoolBehavior::JobThenStop => Ok(MockPoolOutcome::JobDelivered),
                        MockPoolBehavior::JobThenAccountingScript => {
                            server.run_accounting_script(channel_id).await
                        }
                        MockPoolBehavior::JobThenShare => {
                            server.read_submit_and_ack(channel_id).await
                        }
                        MockPoolBehavior::JobThenSetTargetThenShare => {
                            server.send_set_target(channel_id, 256.0).await?;
                            server.read_submit_and_ack(channel_id).await
                        }
                        MockPoolBehavior::JobThenShareReject => {
                            server
                                .read_submit_and_reject(channel_id, "mock-share-rejected")
                                .await
                        }
                        _ => unreachable!("handled above"),
                    };
                }
                MockPoolBehavior::JobThenDropReconnectShare
                | MockPoolBehavior::JobThenGarbleReconnectShare
                | MockPoolBehavior::JobThenReconnectRequestShare => {
                    let channel_id = match server.setup_and_deliver_first_job().await? {
                        Some(id) => id,
                        None => return Ok(MockPoolOutcome::HandshakeOnly),
                    };
                    let share = server.read_submit_fields(channel_id).await?;
                    server.ack_share(&share).await?;
                    tracing::info!(
                        "MockPool[{}]: reconnect scenario complete ({} sessions, final share job_id={})",
                        server.label,
                        total_sessions,
                        share.job_id
                    );
                    return Ok(MockPoolOutcome::ReconnectRecovered {
                        sessions: total_sessions as u32,
                        msg_type: share.msg_type,
                        channel_id: share.channel_id,
                        sequence_number: share.sequence_number,
                        job_id: share.job_id,
                        nonce: share.nonce,
                        ntime: share.ntime,
                        version: share.version,
                    });
                }
            }
        }
        unreachable!("session_count() >= 1 guarantees at least one iteration")
    }
}

/// Deterministic server-side Noise_NX handshake over an accepted TCP stream.
///
/// Extracted from the mining `MockPool` so the JDS mock
/// ([`MockJdServer`]) runs the identical server-side EllSwift + HKDF +
/// AEAD derivation against the production client handshake — one shared
/// implementation, no drift between the two harnesses.
///
/// Returns `(server_recv_key, server_send_key)` for the transport phase
/// (server receives with k1 — the initiator's sending key — and sends with
/// k2).
///
/// `pub` since the sv2-tier0 conformance harness (`tests/sv2_conformance.rs`)
/// drives its own strict counterparty scripts over the same transport
/// primitives instead of re-implementing the handshake (one implementation,
/// no drift). Still mock-pool-gated: never compiled into production builds.
pub async fn server_noise_handshake(
    stream: &mut TcpStream,
    e_seed: [u8; 64],
    s_seed: [u8; 64],
) -> Result<([u8; 32], [u8; 32]), String> {
    server_noise_handshake_inner(stream, e_seed, s_seed, None).await
}

/// Server-side Noise_NX handshake whose `SIGNATURE_NOISE_MESSAGE` carries a
/// real BIP340 Schnorr signature made with `authority_sk` (the pool
/// authority secret key), exactly the certificate shape the production
/// client verifies when the operator pinned an authority key in the SV2 URL
/// (`stratum2+tcp://host:port/<base58check(...)>`, SV2 spec §4.5.2).
///
/// The signed artifact mirrors `SignatureNoiseMessage::verify_schnorr`:
/// `SHA256( version_le || valid_from_le || not_valid_after_le ||
/// server_static_xonly_32 )`.
///
/// The conformance harness uses this for both the e2e positive control
/// (sign with the key the client pins → handshake proceeds) and the
/// MITM negative (sign with a DIFFERENT key → client must abort the
/// handshake and never send `SetupConnection`).
pub async fn server_noise_handshake_signed(
    stream: &mut TcpStream,
    e_seed: [u8; 64],
    s_seed: [u8; 64],
    authority_sk: [u8; 32],
) -> Result<([u8; 32], [u8; 32]), String> {
    server_noise_handshake_inner(stream, e_seed, s_seed, Some(authority_sk)).await
}

/// Deterministic pool-authority keypair for the conformance harness.
///
/// Returns `(secret_key, xonly_public_key32)`. The secret key is a valid
/// secp256k1 scalar (any 32-byte value in `[1, n-1]`; the repeated fill byte
/// qualifies) so the same call site can act as the honest authority (sign
/// with it, pin its pubkey in the client URL) or the MITM (sign with a
/// DIFFERENT seed's key while the URL pins the honest one).
pub fn mock_authority_keypair(fill: u8) -> ([u8; 32], [u8; 32]) {
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(&[fill; 32]).expect("repeated byte is a valid secp scalar");
    let xonly = secp256k1::PublicKey::from_secret_key(&secp, &sk)
        .x_only_public_key()
        .0
        .serialize();
    ([fill; 32], xonly)
}

/// Build the authority-pinned SV2 URL the production client parses
/// (mirror of `auth::parse_authority_key_from_sv2_url`):
///
/// ```text
/// stratum2+tcp://host:port/<base58check( [0x01,0x00] || authority_xonly_32 )>
/// ```
///
/// The Base58Check alphabet and checksum (`first4(sha256(sha256(payload)))`)
/// match `auth.rs` exactly — this encoder and the production decoder are
/// inverse operations, exercised end-to-end by the conformance harness's
/// pinned-key positive control.
pub fn authority_pinned_url(host: &str, port: u16, authority_xonly: &[u8; 32]) -> String {
    let mut payload = Vec::with_capacity(34);
    payload.extend_from_slice(&1u16.to_le_bytes()); // authority-key version 0x0001
    payload.extend_from_slice(authority_xonly);
    format!(
        "stratum2+tcp://{}:{}/{}",
        host,
        port,
        base58check_encode(&payload)
    )
}

/// Base58Check encode (inverse of the private `auth::base58check_decode`).
fn base58check_encode(payload: &[u8]) -> String {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let checksum = {
        let h1 = Sha256::digest(payload);
        let h2 = Sha256::digest(h1);
        [h2[0], h2[1], h2[2], h2[3]]
    };
    let mut data = payload.to_vec();
    data.extend_from_slice(&checksum);

    // Leading zero bytes encode as leading '1's (mirrors the decoder).
    let zeros = data.iter().take_while(|&&b| b == 0).count();

    // Base conversion, base 256 → base 58, digits least-significant first.
    let mut digits: Vec<u8> = Vec::new();
    for &byte in &data {
        let mut carry = byte as u32;
        for d in digits.iter_mut() {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }

    let mut out = String::new();
    for _ in 0..zeros {
        out.push('1');
    }
    for d in digits.iter().rev() {
        out.push(ALPHABET[*d as usize] as char);
    }
    out
}

async fn server_noise_handshake_inner(
    stream: &mut TcpStream,
    e_seed: [u8; 64],
    s_seed: [u8; 64],
    authority_sk: Option<[u8; 32]>,
) -> Result<([u8; 32], [u8; 32]), String> {
    // ── Step 1: read the client's `-> e` (64-byte EllSwift) ──
    let mut client_e = [0u8; 64];
    stream
        .read_exact(&mut client_e)
        .await
        .map_err(|e| format!("read client_e failed: {}", e))?;

    // Reproduce the client-side h evolution so we can derive the
    // same chaining key without sharing process memory.
    let mut h = sha256(PROTOCOL_NAME);
    let mut chaining_key = h;
    // mix_hash(prologue=""):
    h = sha256_concat(&h, b"");
    // mix_hash(client_e):
    h = sha256_concat(&h, &client_e);
    // EncryptAndHash(empty payload) with k=None ⇒ mix_hash("").
    h = sha256_concat(&h, b"");

    // ── Step 2: build the server response (re || enc_static || enc_cert) ──
    let secp = Secp256k1::new();

    // Server ephemeral keypair + EllSwift
    let re_sk = SecretKey::from_slice(&e_seed[..32]).map_err(|e| format!("bad re_sk: {}", e))?;
    let mut re_aux = [0u8; 32];
    re_aux.copy_from_slice(&e_seed[32..64]);
    let re_es = ElligatorSwift::from_seckey(&secp, re_sk, Some(re_aux));
    let re_pub_arr = re_es.to_array();

    // Server static keypair + EllSwift
    let rs_sk = SecretKey::from_slice(&s_seed[..32]).map_err(|e| format!("bad rs_sk: {}", e))?;
    let mut rs_aux = [0u8; 32];
    rs_aux.copy_from_slice(&s_seed[32..64]);
    let rs_es = ElligatorSwift::from_seckey(&secp, rs_sk, Some(rs_aux));
    let rs_pub_arr = rs_es.to_array();

    // mix_hash(re_pub):
    h = sha256_concat(&h, &re_pub_arr);

    // DH(ee): EllSwift ECDH (BIP324 tagged) — server is Party::B
    let client_es = ElligatorSwift::from_array(client_e);
    let ee_shared =
        ElligatorSwift::shared_secret(client_es, re_es, re_sk, ElligatorSwiftParty::B, None);
    let ee_bytes: [u8; 32] = ee_shared.to_secret_bytes();

    // MixKey(ee): (ck, k_ee) = HKDF(ck, ee)
    let (ck_after_ee, k_ee) = NoiseSession::hkdf_sha256(&chaining_key, &ee_bytes);
    chaining_key = ck_after_ee;

    // EncryptAndHash(rs_pub) under k_ee, nonce=0, AAD=current h
    let encrypted_static = aead_encrypt(&k_ee, 0, &h, &rs_pub_arr)
        .map_err(|e| format!("encrypt_static failed: {}", e))?;

    // mix_hash(encrypted_static):
    h = sha256_concat(&h, &encrypted_static);

    // DH(es): EllSwift ECDH (BIP324 tagged) — server is Party::B
    let es_shared =
        ElligatorSwift::shared_secret(client_es, rs_es, rs_sk, ElligatorSwiftParty::B, None);
    let es_bytes: [u8; 32] = es_shared.to_secret_bytes();

    // MixKey(es)
    let (ck_after_es, k_es) = NoiseSession::hkdf_sha256(&chaining_key, &es_bytes);
    chaining_key = ck_after_es;

    // EncryptAndHash(SIGNATURE_NOISE_MESSAGE) — fake but well-formed, or a
    // real BIP340 signature when the harness passes an authority secret key.
    let mut cert_payload = Vec::with_capacity(SIGNATURE_NOISE_MESSAGE_SIZE);
    cert_payload.extend_from_slice(&0u16.to_le_bytes()); // version
    cert_payload.extend_from_slice(&0u32.to_le_bytes()); // valid_from
    cert_payload.extend_from_slice(&u32::MAX.to_le_bytes()); // not_valid_after
    let signature: [u8; 64] = match authority_sk {
        None => [0xAAu8; 64], // dummy — TOFU-mode clients parse but don't verify
        Some(sk) => {
            // Mirror `SignatureNoiseMessage::verify_schnorr` EXACTLY:
            // the signed buffer commits to the SERVER STATIC key's 32-byte
            // x-only serialization — the same key whose 64-byte EllSwift
            // encoding is on the wire (the verifying side decodes EllSwift →
            // x-only before hashing, SV2 spec §4.3.1.1) — while the
            // SIGNATURE is made with the pool AUTHORITY key. Signing the
            // authority key's own x-only here (the killed-lane WIP bug)
            // would make every pinned-key positive control fail.
            use secp256k1::schnorr::Signature;
            use secp256k1::{Message, SecretKey as StaticSecret};
            let auth_sk =
                StaticSecret::from_slice(&sk).map_err(|e| format!("bad authority sk: {}", e))?;
            // `PublicKey::from_ellswift(rs_es)` (what the client verifies
            // against) and `from_secret_key(rs_sk)` decode to the same key.
            let server_static_xonly = secp256k1::PublicKey::from_secret_key(&secp, &rs_sk)
                .x_only_public_key()
                .0
                .serialize();
            let mut msg_data = Vec::with_capacity(2 + 4 + 4 + 32);
            msg_data.extend_from_slice(&0u16.to_le_bytes()); // cert version
            msg_data.extend_from_slice(&0u32.to_le_bytes()); // valid_from
            msg_data.extend_from_slice(&u32::MAX.to_le_bytes()); // not_valid_after
            msg_data.extend_from_slice(&server_static_xonly);
            let msg_hash = Sha256::digest(&msg_data);
            let message =
                Message::from_digest_slice(&msg_hash).map_err(|e| format!("hash: {}", e))?;
            let keypair = secp256k1::Keypair::from_secret_key(&secp, &auth_sk);
            let sig: Signature = secp.sign_schnorr_no_aux_rand(&message, &keypair);
            sig.serialize()
        }
    };
    cert_payload.extend_from_slice(&signature);

    let encrypted_cert = aead_encrypt(&k_es, 0, &h, &cert_payload)
        .map_err(|e| format!("encrypt_cert failed: {}", e))?;

    // The production client mixes encrypted_cert into its handshake
    // hash for channel-binding (see `noise.rs::initiator_handshake_finish`).
    // The mock server doesn't expose its own channel-binding hash so we
    // deliberately skip the final `mix_hash(encrypted_cert)` here —
    // every transport-phase frame uses `aad=b""` (matching the
    // client's `aead.encrypt`), so the hash isn't load-bearing past
    // this point.

    // Split: (k1, k2) = HKDF(ck, empty)
    let (k1, k2) = NoiseSession::hkdf_sha256(&chaining_key, &[]);
    // Initiator (client) sending=k1, receiving=k2.
    // Server is the mirror: server receives with k1, server sends with k2.
    let server_recv_key = k1;
    let server_send_key = k2;

    // Send the response: re_pub || encrypted_static || encrypted_cert
    let mut server_msg = Vec::with_capacity(64 + encrypted_static.len() + encrypted_cert.len());
    server_msg.extend_from_slice(&re_pub_arr);
    server_msg.extend_from_slice(&encrypted_static);
    server_msg.extend_from_slice(&encrypted_cert);
    stream
        .write_all(&server_msg)
        .await
        .map_err(|e| format!("write handshake failed: {}", e))?;

    tracing::info!("MockPool: Noise_NX handshake complete, transport active");

    Ok((server_recv_key, server_send_key))
}

/// Per-direction encrypted SV2 transport for the mock pool.
///
/// `pub` (within the mock-pool feature gate) so the conformance harness
/// (`tests/sv2_conformance.rs`) can drive strict scenario scripts over the
/// shared transport; the per-behavior helpers on it stay private where the
/// built-in mocks use them.
pub struct ServerSession {
    stream: TcpStream,
    send_key: [u8; 32],
    recv_key: [u8; 32],
    send_nonce: u64,
    recv_nonce: u64,
    /// Log label (mining style label or `"mock-jds"`).
    label: &'static str,
    /// Channel flavor this session negotiates (mining pools only; the JDS
    /// mock passes [`MockPoolStyle::DemandSri`] but never opens channels).
    style: MockPoolStyle,
    /// 0-based connection index within a multi-connection behavior.
    /// Distinguishes job ids across sessions so a reconnect scenario can
    /// prove the miner progressed onto FRESH work (job ids advance by 10
    /// per session: 101/111…, 202/212…).
    session_index: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DecodedShare {
    msg_type: u8,
    channel_id: u32,
    sequence_number: u32,
    job_id: u32,
    nonce: u32,
    ntime: u32,
    version: u32,
    /// Length of the `SubmitSharesExtended` extranonce (0 for standard).
    extranonce_len: usize,
}

impl ServerSession {
    /// Build a raw `ServerSession` over an already-handshaked stream.
    ///
    /// Used by the conformance harness (`tests/sv2_conformance.rs`), which
    /// runs its own strict scenario scripts but shares the Noise transport
    /// code so the handshake/AEAD derivation cannot drift between harnesses.
    /// `style`/`session_index` (only consumed by the built-in mock behaviors)
    /// get inert defaults.
    pub fn new(
        stream: TcpStream,
        send_key: [u8; 32],
        recv_key: [u8; 32],
        label: &'static str,
    ) -> Self {
        Self {
            stream,
            send_key,
            recv_key,
            send_nonce: 0,
            recv_nonce: 0,
            label,
            style: MockPoolStyle::DemandSri,
            session_index: 0,
        }
    }

    /// Read one decrypted SV2 frame (handles header + payload Noise blocks).
    pub async fn read_frame(&mut self) -> Result<Sv2Frame, String> {
        // Read encrypted header
        let mut header_cipher = [0u8; ENCRYPTED_HEADER_SIZE];
        self.stream
            .read_exact(&mut header_cipher)
            .await
            .map_err(|e| format!("read encrypted header: {}", e))?;
        let header_plain = aead_decrypt(&self.recv_key, self.recv_nonce, b"", &header_cipher)
            .map_err(|e| format!("decrypt header: {}", e))?;
        self.recv_nonce += 1;
        if header_plain.len() != FRAME_HEADER_SIZE {
            return Err(format!(
                "decrypted header wrong size: {}",
                header_plain.len()
            ));
        }
        let payload_len =
            u32::from_le_bytes([header_plain[3], header_plain[4], header_plain[5], 0]) as usize;
        let mut payload_cipher = vec![0u8; payload_len + 16];
        self.stream
            .read_exact(&mut payload_cipher)
            .await
            .map_err(|e| format!("read encrypted payload: {}", e))?;
        let payload_plain = aead_decrypt(&self.recv_key, self.recv_nonce, b"", &payload_cipher)
            .map_err(|e| format!("decrypt payload: {}", e))?;
        self.recv_nonce += 1;

        let mut header_arr = [0u8; FRAME_HEADER_SIZE];
        header_arr.copy_from_slice(&header_plain);
        let mut combined = Vec::with_capacity(FRAME_HEADER_SIZE + payload_plain.len());
        combined.extend_from_slice(&header_arr);
        combined.extend_from_slice(&payload_plain);
        let (frame, _) =
            Sv2Frame::from_bytes(&combined).map_err(|e| format!("parse decrypted frame: {}", e))?;
        Ok(frame)
    }

    /// Write one encrypted SV2 frame (header block + payload block).
    pub async fn write_frame(&mut self, msg_type: u8, payload: &[u8]) -> Result<(), String> {
        self.write_frame_with_extension(EXTENSION_TYPE_MINING, msg_type, payload)
            .await
    }

    /// Assert the peer closes the transport WITHOUT sending any more SV2
    /// frames, within `timeout`.
    ///
    /// Used by the conformance harness's negative scripts (handshake
    /// refusal, SetupConnectionError, OpenMiningChannelError, over-cap
    /// frame): the success signal is a clean EOF — any decrypted-or-not
    /// byte arriving first, or the connection staying open past the
    /// window, is the contract violation being tested for.
    pub async fn expect_closed_within(&mut self, timeout: Duration) -> Result<(), String> {
        let mut byte = [0u8; 1];
        match tokio::time::timeout(timeout, self.stream.read(&mut byte)).await {
            Err(_) => Err(format!(
                "peer still connected after {:?} (expected clean close)",
                timeout
            )),
            Ok(Err(e)) => Err(format!("transport error while awaiting close: {}", e)),
            Ok(Ok(0)) => Ok(()), // EOF — the expected outcome
            Ok(Ok(_)) => Err(format!(
                "peer sent an unexpected byte after the refusal (expected clean close, no further frames)"
            )),
        }
    }

    /// Write one encrypted SV2 frame with an explicit `extension_type`.
    ///
    /// The built-in mock behaviors always write `EXTENSION_TYPE_MINING`
    /// (0x0000); the conformance harness uses this to send spec-form
    /// channel-bound pool→client messages with the 0x8000 channel bit set,
    /// proving the client tolerates the extension-type bits SRI pools set.
    pub async fn write_frame_with_extension(
        &mut self,
        extension_type: u16,
        msg_type: u8,
        payload: &[u8],
    ) -> Result<(), String> {
        let frame = Sv2Frame::new(extension_type, msg_type, payload.to_vec());
        self.write_noise_blocks(&frame.to_bytes()).await
    }

    /// Write arbitrary SV2 bytes as validly-Noise-encrypted transport
    /// blocks (first 6 bytes = header block, remainder = payload block).
    ///
    /// The conformance harness uses this to inject SPEC-MALFORMED SV2
    /// content (unknown message types, truncated known-type payloads,
    /// over-cap announced lengths) behind a cryptographically valid
    /// transport — separating "Noise garbage" (already covered by the
    /// S7-lite behavior) from "valid encryption, invalid SV2 framing"
    /// robustness cases.
    pub async fn write_noise_blocks(&mut self, sv2_bytes: &[u8]) -> Result<(), String> {
        if sv2_bytes.len() < FRAME_HEADER_SIZE {
            return Err(format!(
                "write_noise_blocks: need >= {} bytes (header + payload), got {}",
                FRAME_HEADER_SIZE,
                sv2_bytes.len()
            ));
        }
        let (header, body) = sv2_bytes.split_at(FRAME_HEADER_SIZE);
        let enc_header = aead_encrypt(&self.send_key, self.send_nonce, b"", header)
            .map_err(|e| format!("encrypt header: {}", e))?;
        self.send_nonce += 1;
        let enc_body = aead_encrypt(&self.send_key, self.send_nonce, b"", body)
            .map_err(|e| format!("encrypt body: {}", e))?;
        self.send_nonce += 1;
        self.stream
            .write_all(&enc_header)
            .await
            .map_err(|e| format!("write enc_header: {}", e))?;
        self.stream
            .write_all(&enc_body)
            .await
            .map_err(|e| format!("write enc_body: {}", e))?;
        Ok(())
    }

    /// Run SetupConnection → SetupConnectionSuccess → Open*MiningChannel →
    /// first job. Shared by the JobThenStop and JobThenShare behaviors.
    ///
    /// Returns `Some(channel_id)` (the id the pool assigned in the
    /// `Open*MiningChannelSuccess`) on success, or `None` when the client's
    /// first post-handshake frame was not a `SetupConnection` (caller maps
    /// that to [`MockPoolOutcome::HandshakeOnly`]).
    async fn setup_and_deliver_first_job(&mut self) -> Result<Option<u32>, String> {
        // Read SetupConnection (we don't strictly validate its contents — the
        // Noise auth-tag check during the handshake is the real proof that the
        // client is wire-compatible with this pool style).
        let setup_frame = self
            .read_frame()
            .await
            .map_err(|e| format!("MockPool[{}]: read SetupConnection: {}", self.label, e))?;
        if setup_frame.header.msg_type != mining::SETUP_CONNECTION {
            return Ok(None);
        }

        // Reply with SetupConnectionSuccess (used_version + flags).
        let mut setup_success_payload = Vec::with_capacity(6);
        setup_success_payload.extend_from_slice(&2u16.to_le_bytes()); // used_version=2
        setup_success_payload.extend_from_slice(&0u32.to_le_bytes()); // flags=0
        self.write_frame(mining::SETUP_CONNECTION_SUCCESS, &setup_success_payload)
            .await
            .map_err(|e| {
                format!(
                    "MockPool[{}]: write SetupConnectionSuccess: {}",
                    self.label, e
                )
            })?;

        // Read OpenStandardMiningChannel or OpenExtendedMiningChannel.
        let open_frame = self
            .read_frame()
            .await
            .map_err(|e| format!("MockPool[{}]: read Open*: {}", self.label, e))?;

        // The channel_id the pool assigns in each `*Success` below. Returned so
        // the share-submit follow-up can assert the client echoes it back.
        let channel_id = match (self.style, open_frame.header.msg_type) {
            (MockPoolStyle::Ocean, mining::OPEN_STANDARD_MINING_CHANNEL) => {
                self.send_open_standard_success_and_first_job().await?;
                7
            }
            (MockPoolStyle::DemandSri, mining::OPEN_EXTENDED_MINING_CHANNEL) => {
                self.send_open_extended_success_and_first_job().await?;
                13
            }
            (style, mt) => {
                return Err(format!(
                    "MockPool[{}]: client sent unexpected open msg_type=0x{:02x}",
                    style.label(),
                    mt
                ));
            }
        };

        Ok(Some(channel_id))
    }

    /// Send a pool-driven `SetTarget` while the mining channel is already open.
    async fn send_set_target(&mut self, channel_id: u32, difficulty: f64) -> Result<(), String> {
        let payload = mock_set_target_payload(channel_id, difficulty);
        self.write_frame(mining::SET_TARGET, &payload)
            .await
            .map_err(|e| format!("MockPool[{}]: write SetTarget: {}", self.label, e))?;
        tracing::info!(
            "MockPool[{}]: SetTarget dispatched (channel_id={}, difficulty={})",
            self.label,
            channel_id,
            difficulty
        );
        Ok(())
    }

    /// Read and validate one submitted share without replying.
    async fn read_submit_fields(&mut self, channel_id: u32) -> Result<DecodedShare, String> {
        let submit = self
            .read_frame()
            .await
            .map_err(|e| format!("MockPool[{}]: read SubmitShares*: {}", self.label, e))?;

        let msg_type = submit.header.msg_type;
        if msg_type != mining::SUBMIT_SHARES_STANDARD && msg_type != mining::SUBMIT_SHARES_EXTENDED
        {
            return Err(format!(
                "MockPool[{}]: expected SubmitSharesStandard(0x1a)/Extended(0x1b), got 0x{:02x}",
                self.label, msg_type
            ));
        }

        let p = &submit.payload;
        if p.len() < 24 {
            return Err(format!(
                "MockPool[{}]: SubmitShares* payload too short ({} < 24)",
                self.label,
                p.len()
            ));
        }
        let got_channel_id = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
        let sequence_number = u32::from_le_bytes([p[4], p[5], p[6], p[7]]);
        let job_id = u32::from_le_bytes([p[8], p[9], p[10], p[11]]);
        let nonce = u32::from_le_bytes([p[12], p[13], p[14], p[15]]);
        let ntime = u32::from_le_bytes([p[16], p[17], p[18], p[19]]);
        let version = u32::from_le_bytes([p[20], p[21], p[22], p[23]]);

        if got_channel_id != channel_id {
            return Err(format!(
                "MockPool[{}]: SubmitShares* channel_id mismatch: got {} want {}",
                self.label, got_channel_id, channel_id
            ));
        }

        let mut extranonce_len = 0usize;
        if msg_type == mining::SUBMIT_SHARES_EXTENDED {
            extranonce_len = *p.get(24).unwrap_or(&0) as usize;
            if 25 + extranonce_len > p.len() {
                return Err(format!(
                    "MockPool[{}]: SubmitSharesExtended extranonce truncated (len byte {} but only {} payload bytes)",
                    self.label,
                    extranonce_len,
                    p.len()
                ));
            }
        }

        Ok(DecodedShare {
            msg_type,
            channel_id: got_channel_id,
            sequence_number,
            job_id,
            nonce,
            ntime,
            version,
            extranonce_len,
        })
    }

    async fn run_accounting_script(&mut self, channel_id: u32) -> Result<MockPoolOutcome, String> {
        let success = |channel: u32, endpoint: u32, count: u32, sum: u64| {
            let mut payload = channel.to_le_bytes().to_vec();
            payload.extend_from_slice(&endpoint.to_le_bytes());
            payload.extend_from_slice(&count.to_le_bytes());
            payload.extend_from_slice(&sum.to_le_bytes());
            payload
        };
        let error = |channel: u32, sequence: u32| {
            let mut payload = channel.to_le_bytes().to_vec();
            payload.extend_from_slice(&sequence.to_le_bytes());
            payload.push(8);
            payload.extend_from_slice(b"rejected");
            payload
        };
        for expected in 1..=6 {
            let share = self.read_submit_fields(channel_id).await?;
            if share.sequence_number != expected {
                return Err("accounting fixture saw nonconsecutive actual sequence".into());
            }
            let expected_kind = if self.style == MockPoolStyle::Ocean {
                mining::SUBMIT_SHARES_STANDARD
            } else {
                mining::SUBMIT_SHARES_EXTENDED
            };
            if share.msg_type != expected_kind {
                return Err("accounting fixture saw wrong negotiated submit kind".into());
            }
            if expected == 2 {
                // Exactly TWO actual sends, then malformed errors/successes.
                // No later sends are consumed before the ordered barrier.
                for reason in [&[1, 0xff][..], &[0, 0xff][..]] {
                    let mut malformed = channel_id.to_le_bytes().to_vec();
                    malformed.extend_from_slice(&1u32.to_le_bytes());
                    malformed.extend_from_slice(reason);
                    self.write_frame(mining::SUBMIT_SHARES_ERROR, &malformed)
                        .await?;
                }
                for trailing in [1, 4] {
                    let mut oversized = success(channel_id, 1, 1, 1);
                    oversized.resize(oversized.len() + trailing, 0);
                    self.write_frame(mining::SUBMIT_SHARES_SUCCESS, &oversized)
                        .await?;
                }
                self.send_set_target(channel_id, 128.0).await?;
            }
        }
        // Impossible endpoint1/count6 must not credit later submissions.
        self.write_frame(mining::SUBMIT_SHARES_SUCCESS, &success(channel_id, 1, 6, 6))
            .await?;
        self.send_set_target(channel_id, 256.0).await?;
        self.write_frame(
            mining::SUBMIT_SHARES_SUCCESS,
            &success(channel_id + 1, 1, 1, 1),
        )
        .await?;
        self.write_frame(mining::SUBMIT_SHARES_ERROR, &error(channel_id + 1, 1))
            .await?;
        self.write_frame(
            mining::SUBMIT_SHARES_SUCCESS,
            &success(channel_id, 99, 1, 1),
        )
        .await?;
        self.write_frame(mining::SUBMIT_SHARES_SUCCESS, &success(channel_id, 3, 0, 0))
            .await?;
        for len in 9..20 {
            self.write_frame(
                mining::SUBMIT_SHARES_SUCCESS,
                &success(channel_id, 3, 1, 1)[..len],
            )
            .await?;
        }
        // Two credits, but only endpoint4 has a known individual identity.
        self.write_frame(
            mining::SUBMIT_SHARES_SUCCESS,
            &success(channel_id, 4, 2, 64),
        )
        .await?;
        self.write_frame(
            mining::SUBMIT_SHARES_SUCCESS,
            &success(channel_id, 4, 2, 64),
        )
        .await?;
        self.write_frame(mining::SUBMIT_SHARES_ERROR, &error(channel_id, 2))
            .await?;
        self.write_frame(mining::SUBMIT_SHARES_ERROR, &error(channel_id, 2))
            .await?;
        self.write_frame(mining::SUBMIT_SHARES_ERROR, &error(channel_id, 4))
            .await?;
        self.write_frame(mining::SUBMIT_SHARES_SUCCESS, &success(channel_id, 1, 1, 4))
            .await?;
        self.write_frame(
            mining::SUBMIT_SHARES_SUCCESS,
            &success(channel_id, 6, 99, 99),
        )
        .await?;
        let legacy = success(channel_id, 5, 0, 0);
        self.write_frame(mining::SUBMIT_SHARES_SUCCESS, &legacy[..8])
            .await?;
        self.write_frame(mining::SUBMIT_SHARES_SUCCESS, &legacy[..8])
            .await?;
        self.write_frame(mining::SUBMIT_SHARES_SUCCESS, &success(channel_id, 6, 1, 8))
            .await?;
        self.write_frame(mining::SUBMIT_SHARES_SUCCESS, &success(channel_id, 6, 1, 8))
            .await?;
        self.write_frame(mining::SUBMIT_SHARES_ERROR, &error(channel_id, 6))
            .await?;
        // TCP/Noise ordering makes this a deterministic status-drain barrier.
        self.send_set_target(channel_id, 4096.0).await?;
        Ok(MockPoolOutcome::AccountingScript { shares_received: 6 })
    }

    /// Reply `SubmitSharesSuccess` for an already-decoded share.
    async fn ack_share(&mut self, share: &DecodedShare) -> Result<(), String> {
        // SubmitSharesSuccess wire format (20 bytes):
        //   channel_id u32 + last_sequence_number u32
        //   + new_submits_accepted_count u32 + new_shares_sum u64
        let mut ack = Vec::with_capacity(20);
        ack.extend_from_slice(&share.channel_id.to_le_bytes());
        ack.extend_from_slice(&share.sequence_number.to_le_bytes()); // last_sequence_number
        ack.extend_from_slice(&1u32.to_le_bytes()); // new_submits_accepted_count
        ack.extend_from_slice(&1u64.to_le_bytes()); // new_shares_sum
        self.write_frame(mining::SUBMIT_SHARES_SUCCESS, &ack)
            .await
            .map_err(|e| format!("MockPool[{}]: write SubmitSharesSuccess: {}", self.label, e))?;
        tracing::info!(
            "MockPool[{}]: SubmitShares* accepted (channel_id={}, seq={}, nonce=0x{:08x})",
            self.label,
            share.channel_id,
            share.sequence_number,
            share.nonce
        );
        Ok(())
    }

    /// Read one `SubmitSharesStandard`(0x1a)/`SubmitSharesExtended`(0x1b)
    /// frame, validate it, reply `SubmitSharesSuccess`(0x1c), and return the
    /// decoded share fields in [`MockPoolOutcome::ShareAccepted`].
    ///
    /// The decode runs on the *decrypted* plaintext, so a returned
    /// `ShareAccepted` proves the share bytes survived the Noise transport
    /// intact — the test asserts on `nonce`/`ntime`/`version` to make that an
    /// end-to-end fact rather than "some frame showed up".
    async fn read_submit_and_ack(&mut self, channel_id: u32) -> Result<MockPoolOutcome, String> {
        let share = self.read_submit_fields(channel_id).await?;
        self.ack_share(&share).await?;

        Ok(MockPoolOutcome::ShareAccepted {
            msg_type: share.msg_type,
            channel_id: share.channel_id,
            sequence_number: share.sequence_number,
            job_id: share.job_id,
            nonce: share.nonce,
            ntime: share.ntime,
            version: share.version,
        })
    }

    /// Read one submitted share and reply with `SubmitSharesError`.
    async fn read_submit_and_reject(
        &mut self,
        channel_id: u32,
        reason: &str,
    ) -> Result<MockPoolOutcome, String> {
        let share = self.read_submit_fields(channel_id).await?;

        // SubmitSharesError wire format:
        //   channel_id u32 + sequence_number u32 + error STR0_255
        let mut payload = Vec::new();
        payload.extend_from_slice(&channel_id.to_le_bytes());
        payload.extend_from_slice(&share.sequence_number.to_le_bytes());
        write_sv2_str(&mut payload, reason);
        self.write_frame(mining::SUBMIT_SHARES_ERROR, &payload)
            .await
            .map_err(|e| format!("MockPool[{}]: write SubmitSharesError: {}", self.label, e))?;

        tracing::info!(
            "MockPool[{}]: SubmitShares* rejected (channel_id={}, seq={}, nonce=0x{:08x})",
            self.label,
            share.channel_id,
            share.sequence_number,
            share.nonce
        );

        Ok(MockPoolOutcome::ShareRejected {
            msg_type: share.msg_type,
            channel_id: share.channel_id,
            sequence_number: share.sequence_number,
            job_id: share.job_id,
            nonce: share.nonce,
            ntime: share.ntime,
            version: share.version,
            reason: reason.to_string(),
        })
    }

    /// Reply `SetupConnectionError`(0x02) and assert the client tears the
    /// session down WITHOUT opening a mining channel.
    ///
    /// The client must, on a setup rejection, exit cleanly (its
    /// `reached_mining` stays false) rather than charge ahead and send an
    /// `Open*MiningChannel`. We prove that by reading one more frame after the
    /// error: a transport close (EOF) is the success signal; an actual
    /// `Open*MiningChannel` frame is a contract violation.
    async fn run_auth_reject(&mut self) -> Result<MockPoolOutcome, String> {
        let setup_frame = self.read_frame().await.map_err(|e| {
            format!(
                "MockPool[{}]: read SetupConnection (auth-reject): {}",
                self.label, e
            )
        })?;
        if setup_frame.header.msg_type != mining::SETUP_CONNECTION {
            return Ok(MockPoolOutcome::HandshakeOnly);
        }

        // SetupConnectionError payload: error_code STR0_255 + error_msg STR0_255.
        let mut payload = Vec::new();
        write_sv2_str(&mut payload, "unsupported-feature-flags");
        write_sv2_str(&mut payload, "mock pool rejected SetupConnection");
        self.write_frame(mining::SETUP_CONNECTION_ERROR, &payload)
            .await
            .map_err(|e| {
                format!(
                    "MockPool[{}]: write SetupConnectionError: {}",
                    self.label, e
                )
            })?;

        // Expect the client to drop the connection (read hits EOF). If it
        // instead sends an Open*MiningChannel — or any other frame — it ignored
        // the rejection, which is the bug this test guards against.
        match self.read_frame().await {
            Err(_eof) => Ok(MockPoolOutcome::AuthRejected),
            Ok(frame) => Err(format!(
                "MockPool[{}]: client sent frame 0x{:02x} after SetupConnectionError (expected clean disconnect, no channel open)",
                self.label,
                frame.header.msg_type
            )),
        }
    }

    /// **S5a teardown**: kill the stream with an immediate shutdown + close —
    /// the pool process "dies" mid-stream with no orderly SV2 goodbye. (An
    /// RST-style `SO_LINGER=0` cut needs a nightly std API or the socket2
    /// crate; the FIN teardown is sufficient here — the client must treat it
    /// as a session end and drive its reconnect/backoff loop.)
    async fn hard_drop_mid_stream(mut self) {
        let _ = self.stream.shutdown().await;
        drop(self.stream);
        tracing::info!("MockPool: mid-stream drop executed");
    }

    /// **S7-lite teardown**: write 22 bytes of raw garbage where the next
    /// encrypted header block belongs, then close. The client's Noise header
    /// decrypt must fail and tear the session down into its reconnect loop
    /// — never panic, never resync onto the garbage stream.
    async fn garble_then_drop(mut self) -> Result<(), String> {
        self.stream
            .write_all(&[0xAAu8; ENCRYPTED_HEADER_SIZE])
            .await
            .map_err(|e| format!("write garbage header: {}", e))?;
        tracing::info!("MockPool[{}]: wrote garbled Noise header block", self.label);
        Ok(())
    }

    /// **S5b teardown**: ask the client to reconnect via the common-channel
    /// `Reconnect` message (0x04), redirecting to this same mock endpoint.
    async fn send_reconnect_request(&mut self, port: u16) -> Result<(), String> {
        // Payload: new_host STR0_255 + new_port u16 (LE).
        let mut payload = Vec::with_capacity(9);
        payload.push(9); // "127.0.0.1".len()
        payload.extend_from_slice(b"127.0.0.1");
        payload.extend_from_slice(&port.to_le_bytes());
        self.write_frame(common::RECONNECT, &payload)
            .await
            .map_err(|e| format!("write Reconnect: {}", e))?;
        tracing::info!(
            "MockPool[{}]: Reconnect request sent (127.0.0.1:{})",
            self.label,
            port
        );
        Ok(())
    }

    /// **S9-lite**: full JD Coinbase-only negotiate on an extended channel —
    /// first extended job + SetTarget, read `SetCustomMiningJob`, reply
    /// `SetCustomMiningJobSuccess` with a pool job id, then accept one
    /// `SubmitSharesExtended` on that custom job.
    async fn run_extended_custom_job_then_share(&mut self) -> Result<MockPoolOutcome, String> {
        let channel_id = match self.setup_and_deliver_first_job().await? {
            Some(id) => id,
            None => return Ok(MockPoolOutcome::HandshakeOnly),
        };

        // A mid-session SetTarget both exercises the S3 path and gives the
        // client a second trigger (DifficultyChanged) to declare the JD
        // candidate on top of the watch-feed trigger.
        self.send_set_target(channel_id, 256.0).await?;

        // Read SetCustomMiningJob (0x22). The client may declare before or
        // after the SetTarget — either way the next frame the pool expects
        // is the declaration.
        let (scm_channel_id, request_id, token) = self.read_set_custom_mining_job().await?;

        const POOL_CUSTOM_JOB_ID: u32 = 301;
        self.send_custom_mining_job_success(scm_channel_id, request_id, POOL_CUSTOM_JOB_ID)
            .await?;

        // The client injects the accepted custom job into its pipeline; the
        // next submitted share must be a SubmitSharesExtended for
        // POOL_CUSTOM_JOB_ID carrying the fixed custom-job extranonce.
        let share = self.read_submit_fields(channel_id).await?;
        if share.msg_type != mining::SUBMIT_SHARES_EXTENDED {
            return Err(format!(
                "MockPool[{}]: custom-job share must be SubmitSharesExtended (0x1b), got 0x{:02x}",
                self.label, share.msg_type
            ));
        }
        if share.job_id != POOL_CUSTOM_JOB_ID {
            return Err(format!(
                "MockPool[{}]: custom-job share references job_id {} want {}",
                self.label, share.job_id, POOL_CUSTOM_JOB_ID
            ));
        }
        self.ack_share(&share).await?;

        tracing::info!(
            "MockPool[{}]: JD custom job negotiated (request_id={}, token_len={}, share extranonce_len={})",
            self.label,
            request_id,
            token.len(),
            share.extranonce_len
        );

        Ok(MockPoolOutcome::CustomJobNegotiated {
            channel_id: scm_channel_id,
            request_id,
            pool_job_id: POOL_CUSTOM_JOB_ID,
            mining_job_token: token,
            share_msg_type: share.msg_type,
            share_job_id: share.job_id,
            share_nonce: share.nonce,
            share_extranonce_len: share.extranonce_len,
        })
    }

    /// Read and minimally decode a `SetCustomMiningJob` (0x22): channel_id
    /// u32 + request_id u32 + mining_job_token B0_255.
    async fn read_set_custom_mining_job(&mut self) -> Result<(u32, u32, Vec<u8>), String> {
        let frame = self
            .read_frame()
            .await
            .map_err(|e| format!("MockPool[{}]: read SetCustomMiningJob: {}", self.label, e))?;
        if frame.header.msg_type != mining::SET_CUSTOM_MINING_JOB {
            return Err(format!(
                "MockPool[{}]: expected SetCustomMiningJob(0x22), got 0x{:02x}",
                self.label, frame.header.msg_type
            ));
        }
        let p = &frame.payload;
        if p.len() < 9 {
            return Err(format!(
                "MockPool[{}]: SetCustomMiningJob payload too short ({} < 9)",
                self.label,
                p.len()
            ));
        }
        let channel_id = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
        let request_id = u32::from_le_bytes([p[4], p[5], p[6], p[7]]);
        let token_len = p[8] as usize;
        if 9 + token_len > p.len() {
            return Err(format!(
                "MockPool[{}]: SetCustomMiningJob token truncated (len byte {} but {} payload bytes)",
                self.label,
                token_len,
                p.len()
            ));
        }
        let token = p[9..9 + token_len].to_vec();
        Ok((channel_id, request_id, token))
    }

    /// Reply `SetCustomMiningJobSuccess` (0x23):
    /// channel_id u32 + request_id u32 + job_id u32.
    async fn send_custom_mining_job_success(
        &mut self,
        channel_id: u32,
        request_id: u32,
        job_id: u32,
    ) -> Result<(), String> {
        let mut payload = Vec::with_capacity(12);
        payload.extend_from_slice(&channel_id.to_le_bytes());
        payload.extend_from_slice(&request_id.to_le_bytes());
        payload.extend_from_slice(&job_id.to_le_bytes());
        self.write_frame(mining::SET_CUSTOM_MINING_JOB_SUCCESS, &payload)
            .await
            .map_err(|e| {
                format!(
                    "MockPool[{}]: write SetCustomMiningJobSuccess: {}",
                    self.label, e
                )
            })?;
        Ok(())
    }

    async fn send_open_standard_success_and_first_job(&mut self) -> Result<(), String> {
        // OpenStandardMiningChannelSuccess wire format:
        //   request_id u32 + channel_id u32 + target [u8; 32]
        //   + extranonce_prefix B0_32 (1B len + bytes)
        //   + group_channel_id u32
        let mut payload = Vec::with_capacity(45);
        payload.extend_from_slice(&1u32.to_le_bytes()); // request_id
        payload.extend_from_slice(&7u32.to_le_bytes()); // channel_id
        payload.extend_from_slice(&[0xFFu8; 32]); // maximum U256 target
        payload.push(0); // extranonce_prefix length = 0
        payload.extend_from_slice(&0u32.to_le_bytes()); // group_channel_id = 0
        self.write_frame(mining::OPEN_STANDARD_MINING_CHANNEL_SUCCESS, &payload)
            .await?;

        // SetNewPrevHash first — channel.rs requires a prev_hash before it
        // can emit a NewJob from a non-future_job NewMiningJob. Per SV2
        // spec the standard ordering is NewMiningJob (future) +
        // SetNewPrevHash. We use future_job=false + prev_hash-first so
        // the NewJob event fires immediately on the NewMiningJob arrival.
        let mut prev_hash = Vec::with_capacity(44);
        prev_hash.extend_from_slice(&7u32.to_le_bytes()); // channel_id
        prev_hash.extend_from_slice(&0u32.to_le_bytes()); // job_id (matched at NewMiningJob)
        prev_hash.extend_from_slice(&[0x42u8; 32]); // prev_hash
        prev_hash.extend_from_slice(&1_730_000_000u32.to_le_bytes()); // min_ntime
        prev_hash.extend_from_slice(&0x1d00_ffffu32.to_le_bytes()); // nbits
        self.write_frame(mining::SET_NEW_PREV_HASH, &prev_hash)
            .await?;

        // NewMiningJob (standard channels): channel_id + job_id +
        // future_job(u8) + version(u32) + merkle_root(32).
        // Job id advances +10 per connection index so reconnect scenarios
        // can assert the miner moved onto FRESH work after the teardown.
        let session_job_id = 101 + 10 * self.session_index;
        let mut job = Vec::with_capacity(45);
        job.extend_from_slice(&7u32.to_le_bytes()); // channel_id
        job.extend_from_slice(&session_job_id.to_le_bytes()); // job_id
        job.push(0); // future_job=false
        job.extend_from_slice(&0x2000_0000u32.to_le_bytes()); // version
        job.extend_from_slice(&[0x55u8; 32]); // merkle_root
        self.write_frame(mining::NEW_MINING_JOB, &job).await?;

        tracing::info!("MockPool[{}]: first standard job dispatched", self.label);
        Ok(())
    }

    async fn send_open_extended_success_and_first_job(&mut self) -> Result<(), String> {
        // OpenExtendedMiningChannelSuccess wire format:
        //   request_id u32 + channel_id u32 + target [u8; 32]
        //   + extranonce_size u16 + extranonce_prefix B0_32 (1B len + bytes)
        //   + group_channel_id u32
        let mut payload = Vec::with_capacity(50);
        payload.extend_from_slice(&1u32.to_le_bytes()); // request_id
        payload.extend_from_slice(&13u32.to_le_bytes()); // channel_id
        payload.extend_from_slice(&[0xFFu8; 32]); // target
        payload.extend_from_slice(&4u16.to_le_bytes()); // extranonce_size = 4
        payload.push(2); // extranonce_prefix length = 2
        payload.extend_from_slice(&[0xDE, 0xAD]); // extranonce_prefix
        payload.extend_from_slice(&0u32.to_le_bytes()); // group_channel_id = 0
        self.write_frame(mining::OPEN_EXTENDED_MINING_CHANNEL_SUCCESS, &payload)
            .await?;

        // SetNewPrevHash first (same reason as standard path).
        let mut prev_hash = Vec::with_capacity(44);
        prev_hash.extend_from_slice(&13u32.to_le_bytes()); // channel_id
        prev_hash.extend_from_slice(&0u32.to_le_bytes()); // job_id
        prev_hash.extend_from_slice(&[0x99u8; 32]); // prev_hash
        prev_hash.extend_from_slice(&1_730_001_000u32.to_le_bytes()); // min_ntime
        prev_hash.extend_from_slice(&0x1d00_ffffu32.to_le_bytes()); // nbits
        self.write_frame(mining::SET_NEW_PREV_HASH, &prev_hash)
            .await?;

        // NewExtendedMiningJob wire format:
        //   channel_id u32 + job_id u32 + future_job u8 + version u32
        //   + version_rolling_allowed u8 + merkle_path_count u8 (count)
        //   + count*32 bytes merkle_path
        //   + coinbase_tx_prefix u16 len + bytes
        //   + coinbase_tx_suffix u16 len + bytes
        let mut job = Vec::with_capacity(64);
        job.extend_from_slice(&13u32.to_le_bytes()); // channel_id
        job.extend_from_slice(&(202 + 10 * self.session_index).to_le_bytes()); // job_id
        job.push(0); // future_job=false
        job.extend_from_slice(&0x2000_0000u32.to_le_bytes()); // version
        job.push(1); // version_rolling_allowed=true
        job.push(2); // merkle_path_count
        job.extend_from_slice(&[0x11u8; 32]); // merkle path[0]
        job.extend_from_slice(&[0x22u8; 32]); // merkle path[1]
                                              // coinbase_tx_prefix
        let cb_pre: [u8; 4] = [0xCA, 0xFE, 0xBA, 0xBE];
        job.extend_from_slice(&(cb_pre.len() as u16).to_le_bytes());
        job.extend_from_slice(&cb_pre);
        // coinbase_tx_suffix
        let cb_suf: [u8; 4] = [0xDE, 0xAD, 0xBE, 0xEF];
        job.extend_from_slice(&(cb_suf.len() as u16).to_le_bytes());
        job.extend_from_slice(&cb_suf);
        self.write_frame(mining::NEW_EXTENDED_MINING_JOB, &job)
            .await?;

        tracing::info!("MockPool[{}]: first extended job dispatched", self.label);
        Ok(())
    }
}

// ─── helpers (intentionally duplicated from noise.rs to keep the test
// harness independent of the production module's private surface) ───

/// Encode an SV2 `STR0_255` (u8 length prefix + UTF-8 bytes) into `buf`.
///
/// Mirrors the production `SetupConnection::write_sv2_str` (private), kept
/// local so the harness stays independent of the production module's
/// internals. Used to build the `SetupConnectionError` payload.
fn write_sv2_str(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let len = bytes.len().min(255);
    buf.push(len as u8);
    buf.extend_from_slice(&bytes[..len]);
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let out = hasher.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn sha256_concat(a: &[u8; 32], b: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(a);
    hasher.update(b);
    let out = hasher.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn make_nonce(counter: u64) -> chacha20poly1305::Nonce {
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[4..12].copy_from_slice(&counter.to_le_bytes());
    *chacha20poly1305::Nonce::from_slice(&nonce_bytes)
}

fn aead_encrypt(
    key: &[u8; 32],
    nonce_counter: u64,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|e| format!("key init: {}", e))?;
    let nonce = make_nonce(nonce_counter);
    cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|e| format!("AEAD encrypt: {}", e))
}

fn aead_decrypt(
    key: &[u8; 32],
    nonce_counter: u64,
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, String> {
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|e| format!("key init: {}", e))?;
    let nonce = make_nonce(nonce_counter);
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|e| format!("AEAD decrypt: {}", e))
}

// ─── JD mock endpoints (Template Provider + Job Declarator Server) ───
//
// Drives the REAL `JdClient::run_persistent_session` loop end-to-end on
// loopback: the TP is cleartext (the documented trusted-local-TP exception
// the production `JdConn` honors for loopback), the JDS runs the full
// server-side Noise_NX handshake via `server_noise_handshake` (JDS never
// gets cleartext in production, so the mock must not either).

/// Deterministic JDS server-side Noise seeds (distinct from both mining
/// styles so a cross-wired harness fails loudly instead of decrypting).
const JD_MOCK_E_SEED: [u8; 64] = [0xE7u8; 64];
const JD_MOCK_S_SEED: [u8; 64] = [0x7Eu8; 64];

/// Mock JD pair: a Template Provider + Job Declarator Server on loopback.
///
/// - TP: accepts `SetupConnection` + `CoinbaseOutputConstraints`, then
///   streams one deterministic `NewTemplate` + `SetNewPrevHash` pair and
///   parks (reads and discards further traffic until EOF).
/// - JDS: accepts `SetupConnection` (Noise-encrypted), then answers every
///   `AllocateMiningJobToken` with a deterministic distinct token plus a
///   well-formed 1-output `coinbase_tx_outputs` blob (CompactSize count +
///   value + OP_TRUE script), exactly the Coinbase-only grant shape — and,
///   since the production send site landed (jd-send-site lane), answers
///   every `DeclareMiningJob` with `DeclareMiningJobSuccess` echoing the
///   request id and an EMPTY `new_mining_job_token` (the client keeps the
///   granted token). The strict byte-level declaration layout is asserted
///   by the conformance D-series against scripted counterparties, not
///   here.
pub struct MockJdServer {
    /// Cleartext Template Provider endpoint.
    pub tp_addr: std::net::SocketAddr,
    /// Noise-encrypted Job Declarator endpoint.
    pub jds_addr: std::net::SocketAddr,
    /// `(request_id, mining_job_token)` for every token grant, in grant
    /// order — assert the client's `SetCustomMiningJob` carried a token the
    /// JDS actually granted.
    pub grants_rx: mpsc::Receiver<(u32, Vec<u8>)>,
    /// Every `PushSolution` (JDP 0x60) the JDS received, in arrival order
    /// (jd-blockfound lane): `(extranonce, prev_hash, nonce, ntime, nbits,
    /// version)`. Lets a harness prove the daemon-side block-found producer
    /// end-to-end: winning share → ingress channel → session → JDS frame.
    pub solutions_rx: mpsc::Receiver<JdMockPushSolution>,
}

/// Parsed `PushSolution` as received by [`MockJdServer`]'s JDS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JdMockPushSolution {
    pub extranonce: Vec<u8>,
    pub prev_hash: [u8; 32],
    pub nonce: u32,
    pub ntime: u32,
    pub nbits: u32,
    pub version: u32,
}

impl MockJdServer {
    pub async fn spawn() -> Result<Self, String> {
        Self::spawn_with_nbits(0x1d00_ffff).await
    }

    /// [`Self::spawn`] with a scripted `SetNewPrevHash.nbits` — the
    /// jd-blockfound harness uses an easy network target (e.g.
    /// `0x207f_ffff` ⇒ target ≈ 2^255) so a winning nonce is found in a
    /// handful of tries and the daemon-side block-found producer can be
    /// driven end-to-end on the real session.
    pub async fn spawn_with_nbits(nbits: u32) -> Result<Self, String> {
        let tp_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("MockJdServer: TP bind failed: {}", e))?;
        let tp_addr = tp_listener
            .local_addr()
            .map_err(|e| format!("MockJdServer: TP local_addr failed: {}", e))?;
        let jds_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("MockJdServer: JDS bind failed: {}", e))?;
        let jds_addr = jds_listener
            .local_addr()
            .map_err(|e| format!("MockJdServer: JDS local_addr failed: {}", e))?;

        let (grants_tx, grants_rx) = mpsc::channel::<(u32, Vec<u8>)>(16);
        let (solutions_tx, solutions_rx) = mpsc::channel::<JdMockPushSolution>(16);

        tokio::spawn(async move {
            if let Err(e) = Self::run_tp(tp_listener, nbits).await {
                tracing::warn!("MockJdServer TP session ended: {}", e);
            }
        });
        tokio::spawn(async move {
            if let Err(e) = Self::run_jds(jds_listener, grants_tx, solutions_tx).await {
                tracing::warn!("MockJdServer JDS session ended: {}", e);
            }
        });

        Ok(Self {
            tp_addr,
            jds_addr,
            grants_rx,
            solutions_rx,
        })
    }

    /// TP accept loop: cleartext SV2 frames (the production `JdConn` allows
    /// a trusted-local loopback TP without Noise by default).
    async fn run_tp(listener: TcpListener, nbits: u32) -> Result<(), String> {
        loop {
            let (mut stream, peer) = listener
                .accept()
                .await
                .map_err(|e| format!("TP accept failed: {}", e))?;
            tracing::info!("MockJdServer TP: accepted connection from {}", peer);

            // SetupConnection → SetupConnectionSuccess.
            let setup = read_plain_frame(&mut stream).await?;
            if setup.header.msg_type != common::SETUP_CONNECTION {
                return Err(format!(
                    "TP: first frame was 0x{:02x}, not SetupConnection",
                    setup.header.msg_type
                ));
            }
            let mut setup_ok = Vec::with_capacity(6);
            setup_ok.extend_from_slice(&2u16.to_le_bytes()); // used_version=2
            setup_ok.extend_from_slice(&0u32.to_le_bytes()); // flags=0
            write_plain_frame(&mut stream, common::SETUP_CONNECTION_SUCCESS, &setup_ok).await?;

            // CoinbaseOutputConstraints (0x70) — read and honor by ignoring
            // (the mock's fixed template is far under any realistic cap).
            let constraints = read_plain_frame(&mut stream).await?;
            if constraints.header.msg_type != template_distribution::COINBASE_OUTPUT_CONSTRAINTS {
                return Err(format!(
                    "TP: expected CoinbaseOutputConstraints(0x70), got 0x{:02x}",
                    constraints.header.msg_type
                ));
            }

            // Stream one deterministic template pair. template_id=7 must
            // match in both messages (`prev_hash_matches_template`).
            write_plain_frame(
                &mut stream,
                template_distribution::NEW_TEMPLATE,
                &mock_tp_new_template_payload(7),
            )
            .await?;
            write_plain_frame(
                &mut stream,
                template_distribution::SET_NEW_PREV_HASH,
                &mock_tp_prev_hash_payload_with_nbits(7, nbits),
            )
            .await?;
            tracing::info!("MockJdServer TP: template 7 + prev_hash dispatched");

            // Park: drain until the client disconnects.
            while read_plain_frame(&mut stream).await.is_ok() {}
        }
    }

    /// JDS accept loop: full server-side Noise handshake per connection,
    /// then SetupConnection + a token-grant loop.
    async fn run_jds(
        listener: TcpListener,
        grants_tx: mpsc::Sender<(u32, Vec<u8>)>,
        solutions_tx: mpsc::Sender<JdMockPushSolution>,
    ) -> Result<(), String> {
        let mut grant_index: u32 = 0;
        loop {
            let (mut stream, peer) = listener
                .accept()
                .await
                .map_err(|e| format!("JDS accept failed: {}", e))?;
            tracing::info!("MockJdServer JDS: accepted connection from {}", peer);

            let (recv_key, send_key) =
                server_noise_handshake(&mut stream, JD_MOCK_E_SEED, JD_MOCK_S_SEED).await?;
            let mut session = ServerSession {
                stream,
                send_key,
                recv_key,
                send_nonce: 0,
                recv_nonce: 0,
                label: "mock-jds",
                // The JDS never opens mining channels; the style field is
                // only consulted on the channel-open dispatch path.
                style: MockPoolStyle::DemandSri,
                session_index: 0,
            };

            // SetupConnection → SetupConnectionSuccess (common messages ride
            // the same extension type as mining on the wire).
            let setup = session.read_frame().await?;
            if setup.header.msg_type != common::SETUP_CONNECTION {
                return Err(format!(
                    "JDS: first frame was 0x{:02x}, not SetupConnection",
                    setup.header.msg_type
                ));
            }
            let mut setup_ok = Vec::with_capacity(6);
            setup_ok.extend_from_slice(&2u16.to_le_bytes()); // used_version=2
            setup_ok.extend_from_slice(&0u32.to_le_bytes()); // flags=0
            session
                .write_frame(common::SETUP_CONNECTION_SUCCESS, &setup_ok)
                .await?;

            // Token-grant loop until the client disconnects.
            loop {
                let frame = match session.read_frame().await {
                    Ok(frame) => frame,
                    Err(_) => break,
                };
                match frame.header.msg_type {
                    job_declaration::ALLOCATE_MINING_JOB_TOKEN => {
                        // Payload: user_identifier STR0_255 + request_id u32.
                        let p = &frame.payload;
                        if p.is_empty() {
                            return Err("JDS: AllocateMiningJobToken payload empty".to_string());
                        }
                        let user_len = p[0] as usize;
                        if 1 + user_len + 4 > p.len() {
                            return Err("JDS: AllocateMiningJobToken truncated".to_string());
                        }
                        let request_id = u32::from_le_bytes([
                            p[1 + user_len],
                            p[2 + user_len],
                            p[3 + user_len],
                            p[4 + user_len],
                        ]);

                        // Deterministic distinct token per grant.
                        let token = format!("mock-jds-token-{:04}", grant_index).into_bytes();

                        // Reply: request_id u32 + mining_job_token B0_255 +
                        // coinbase_tx_outputs B0_64K. The outputs blob is
                        // the spec's Coinbase-only grant shape: CompactSize
                        // output count + outputs (value u64 LE — the client
                        // rewrites output[0]'s value with
                        // coinbase_value_remaining — + script).
                        let mut outputs_blob = Vec::with_capacity(12);
                        outputs_blob.push(1); // CompactSize: 1 pool output
                        outputs_blob.extend_from_slice(&5_000_000_000u64.to_le_bytes()); // pool payout value
                        outputs_blob.push(1); // script len
                        outputs_blob.push(0x51); // OP_TRUE

                        let mut reply =
                            Vec::with_capacity(8 + 1 + token.len() + 2 + outputs_blob.len());
                        reply.extend_from_slice(&request_id.to_le_bytes());
                        reply.push(token.len() as u8);
                        reply.extend_from_slice(&token);
                        reply.extend_from_slice(&(outputs_blob.len() as u16).to_le_bytes());
                        reply.extend_from_slice(&outputs_blob);
                        session
                            .write_frame(job_declaration::ALLOCATE_MINING_JOB_TOKEN_SUCCESS, &reply)
                            .await?;
                        tracing::info!(
                            "MockJdServer JDS: granted token {} (request_id={})",
                            grant_index,
                            request_id
                        );
                        let _ = grants_tx.try_send((request_id, token));
                        grant_index += 1;
                    }
                    job_declaration::DECLARE_MINING_JOB => {
                        // Payload: request_id u32 + mining_job_token
                        // B0_255 + … (the production send site's
                        // declaration). Reply the way a spec-conformant
                        // accepting JDS does: request_id echo + EMPTY
                        // new_mining_job_token (keep the granted token).
                        let p = &frame.payload;
                        if p.len() < 4 {
                            return Err("JDS: DeclareMiningJob payload truncated".to_string());
                        }
                        let request_id = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
                        let mut reply = Vec::with_capacity(5);
                        reply.extend_from_slice(&request_id.to_le_bytes());
                        reply.push(0); // empty new_mining_job_token B0_255
                        session
                            .write_frame(job_declaration::DECLARE_MINING_JOB_SUCCESS, &reply)
                            .await?;
                        tracing::info!(
                            "MockJdServer JDS: declared mining job accepted (request_id={})",
                            request_id
                        );
                    }
                    job_declaration::PUSH_SOLUTION => {
                        // jd-blockfound lane: parse + record the JDC's
                        // PushSolution (0x60) — layout per the SV2 spec:
                        // extranonce B0_32, prev_hash U256, then U32 nonce,
                        // ntime, nbits, version (all LE). Truncation is an
                        // error so a malformed producer fails loudly here.
                        let p = &frame.payload;
                        let mut pos = 0usize;
                        let en_len = *p.first().ok_or("JDS: PushSolution empty")? as usize;
                        pos += 1;
                        if pos + en_len + 32 + 16 > p.len() {
                            return Err("JDS: PushSolution truncated".to_string());
                        }
                        let extranonce = p[pos..pos + en_len].to_vec();
                        pos += en_len;
                        let mut prev_hash = [0u8; 32];
                        prev_hash.copy_from_slice(&p[pos..pos + 32]);
                        pos += 32;
                        let le_u32 = |at: usize| -> u32 {
                            u32::from_le_bytes([p[at], p[at + 1], p[at + 2], p[at + 3]])
                        };
                        let nonce = le_u32(pos);
                        let ntime = le_u32(pos + 4);
                        let nbits = le_u32(pos + 8);
                        let version = le_u32(pos + 12);
                        let record = JdMockPushSolution {
                            extranonce,
                            prev_hash,
                            nonce,
                            ntime,
                            nbits,
                            version,
                        };
                        tracing::info!(
                            nonce = format_args!("0x{:08x}", record.nonce),
                            nbits = format_args!("0x{:08x}", record.nbits),
                            "MockJdServer JDS: PushSolution received"
                        );
                        let _ = solutions_tx.try_send(record);
                    }
                    other => {
                        // Unknown JDS traffic is tolerated (future extensions)
                        // but logged so a harness bug is visible.
                        tracing::debug!("MockJdServer JDS: ignored frame 0x{:02x}", other);
                    }
                }
            }
        }
    }
}

/// Deterministic `NewTemplate` payload (`template_id` per argument; all other
/// fields are fixed bytes matching the wire format read by
/// `NewTemplate::from_bytes`).
fn mock_tp_new_template_payload(template_id: u64) -> Vec<u8> {
    let mut p = Vec::with_capacity(128);
    p.extend_from_slice(&template_id.to_le_bytes()); // template_id u64
    p.push(0); // future_template=false
    p.extend_from_slice(&0x2000_0000u32.to_le_bytes()); // version
    p.extend_from_slice(&2u32.to_le_bytes()); // coinbase_tx_version
    let prefix: [u8; 8] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    p.push(prefix.len() as u8);
    p.extend_from_slice(&prefix); // coinbase_prefix B0_255
    p.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // coinbase_tx_input_sequence
    p.extend_from_slice(&3_125_000_000u64.to_le_bytes()); // coinbase_tx_value_remaining
    p.extend_from_slice(&1u32.to_le_bytes()); // coinbase_tx_outputs_count
    let template_outputs: [u8; 9] = [
        0, 0, 0, 0, 0, 0, 0, 0, // placeholder output value
        0, // empty script
    ];
    p.extend_from_slice(&(template_outputs.len() as u16).to_le_bytes());
    p.extend_from_slice(&template_outputs); // coinbase_tx_outputs B0_64K
    p.extend_from_slice(&0u32.to_le_bytes()); // coinbase_tx_locktime
    p.push(1); // merkle_path count
    p.extend_from_slice(&[0x33u8; 32]); // merkle_path[0]
    p
}

/// Deterministic Template-Distribution `SetNewPrevHash` payload; the
/// `template_id` MUST match the `NewTemplate` it follows.
/// Deterministic `SetNewPrevHash` payload with a caller-chosen compact
/// `nbits` (the template's network difficulty — what the daemon-side
/// block-found producer proves winning shares against).
fn mock_tp_prev_hash_payload_with_nbits(template_id: u64, nbits: u32) -> Vec<u8> {
    let mut p = Vec::with_capacity(80);
    p.extend_from_slice(&template_id.to_le_bytes()); // template_id u64
    p.extend_from_slice(&[0x77u8; 32]); // prev_hash
    p.extend_from_slice(&1_730_000_000u32.to_le_bytes()); // header_timestamp
    p.extend_from_slice(&nbits.to_le_bytes()); // nbits
    p.extend_from_slice(&[0xFFu8; 32]); // target (accept-all)
    p
}

/// Read one cleartext (un-Noise'd) SV2 frame — the TP transport.
///
/// Pub for the conformance harness's scripted strict Template Provider
/// (jd-coverage lane): same mock-pool gate as the rest of this module.
pub async fn read_plain_frame(stream: &mut TcpStream) -> Result<Sv2Frame, String> {
    let mut header_buf = [0u8; FRAME_HEADER_SIZE];
    stream
        .read_exact(&mut header_buf)
        .await
        .map_err(|e| format!("plain read header: {}", e))?;
    let header = Sv2FrameHeader::from_bytes(&header_buf)
        .map_err(|e| format!("plain parse header: {:?}", e))?;
    let mut payload = vec![0u8; header.payload_len as usize];
    if !payload.is_empty() {
        stream
            .read_exact(&mut payload)
            .await
            .map_err(|e| format!("plain read payload: {}", e))?;
    }
    Ok(Sv2Frame { header, payload })
}

#[cfg(test)]
mod conformance_helper_tests {
    use super::*;

    #[test]
    fn mock_target_reaches_real_channel_as_independent_integer_threshold() {
        use super::super::channel::{ChannelState, Sv2Event, Sv2MiningChannel};
        // (2^224 - 1) / 17 = 28 bytes of 0x0f, preceded by four zero
        // bytes as an internal BE integer. No encoder/decoder helper
        // supplies this expected target.
        let mut expected = [0x0f; 32];
        expected[..4].fill(0);
        let mut channel = Sv2MiningChannel::new("mock.target", 500.0);
        channel.state = ChannelState::Mining { channel_id: 7 };
        let payload = mock_set_target_payload(7, 17.0);
        let frame = Sv2Frame::new(EXTENSION_TYPE_MINING, mining::SET_TARGET, payload);
        let events = channel.feed_data(&frame.to_bytes());
        match events.as_slice() {
            [Sv2Event::TargetChanged { share_target }, Sv2Event::DifficultyChanged(diff)] => {
                assert_eq!(*share_target, expected);
                assert!((*diff - 17.0).abs() < 1e-10);
            }
            other => panic!("mock must deliver an exact numeric target: {other:?}"),
        }
    }

    /// The harness's base58check ENCODER must be the exact inverse of the
    /// production `auth::base58check_decode` — pinned end-to-end through
    /// the public URL parser (`parse_authority_key_from_sv2_url`), which is
    /// the code the real client runs on every connect.
    #[test]
    fn authority_url_encoding_roundtrips_through_production_parser() {
        let (sk, xonly) = mock_authority_keypair(0x5A);
        assert_ne!(sk, [0u8; 32]);
        let url = authority_pinned_url("127.0.0.1", 34254, &xonly);
        assert!(url.starts_with("stratum2+tcp://127.0.0.1:34254/"));
        let parsed = super::super::auth::parse_authority_key_from_sv2_url(&url)
            .expect("production parser must accept the harness-encoded URL");
        assert_eq!(*parsed.as_bytes(), xonly);
    }
}

/// Write one cleartext SV2 frame.
///
/// Pub for the conformance harness's scripted strict Template Provider
/// (jd-coverage lane).
pub async fn write_plain_frame(
    stream: &mut TcpStream,
    msg_type: u8,
    payload: &[u8],
) -> Result<(), String> {
    let frame = Sv2Frame::new(EXTENSION_TYPE_MINING, msg_type, payload.to_vec());
    stream
        .write_all(&frame.to_bytes())
        .await
        .map_err(|e| format!("plain write frame: {}", e))
}

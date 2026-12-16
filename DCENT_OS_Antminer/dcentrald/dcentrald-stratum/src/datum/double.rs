//! Mock DATUM Prime — the in-process pool-side test double (Z4 lane D2).
//!
//! The discipline model is [`crate::v2::test_server`] (the W9.3
//! `mock-pool` law): a deterministic test harness speaking the REAL
//! protocol stack against the production client code, so a broken
//! handshake, key schedule, or nonce increment surfaces in the test
//! suite instead of on the next operator. The double performs the actual
//! crypto (no bypass shims): it unseals and signature-verifies the
//! client's hello, derives the mirrored session schedules through the
//! same [`super::client::SessionWire`] the client uses, seals and signs
//! the cmd-2 response with its pool-static key, session-signs the 0x99
//! configuration, and answers coinbaser/share traffic from a scripted
//! fixture.
//!
//! # NOT a security boundary — never shipped
//!
//! The double uses deterministic seed keys, accepts any client identity,
//! and exposes deliberate hostility knobs (wrong signatures, corrupted
//! ciphertexts, replays, oversized headers). The `datum` feature itself
//! is default-OFF and absent from production tarballs (the staged-feature
//! law, Z4-DATUM-DESIGN.md §2.1); when D3 needs the double from an
//! integration test it splits behind a dedicated `mock-datum` feature in
//! exactly the `mock-pool` shape. Never wire a real ASIC to it and expect
//! mining credit.
//!
//! # Transport shape
//!
//! [`MockDatumPool::spawn`] hands back one end of an in-memory
//! `tokio::io::duplex` pipe; the actor owns the other end. No network is
//! involved — but the actor speaks and consumes real wire bytes, so a
//! TCP transport in D3 wraps the CLIENT unchanged and this double keeps
//! working for sim tiers. Mock-discipline limit: the actor assumes the
//! hello is the client's first write and that nothing is pipelined
//! behind it in the same chunk (tests never do; the C client cannot — it
//! waits for cmd 2 before anything else).

use std::collections::VecDeque;

use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use super::client::{DatumFailure, DatumPoolIdentity, SessionWire};
use super::crypto::{self, EncKeyPair};
use super::frame::{FrameAccumulator, Header, HeaderKeystream};
use super::messages::{
    ClientConfiguration, CoinbaserResponse, HandshakeResponse, Hello, MiningCommand, ShareResponse,
    ShareVerdict, SubmitPow, PROTO_CMD_HANDSHAKE_INIT, PROTO_CMD_MINING, PROTO_CMD_SERVER_INFO,
};

/// Deterministic pool key seeds (the reproducibility law of
/// `v2/test_server.rs`): the same fixture always yields the same pinned
/// identity, so a failing test replays byte-for-byte offline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MockDatumIdentity {
    /// Seed of the pool's static Ed25519 key.
    pub static_sign_seed: [u8; 32],
    /// Seed of the pool's static X25519 key (the pinned trust anchor).
    pub static_box_seed: [u8; 32],
    /// Seed of the pool's per-session Ed25519 key.
    pub session_sign_seed: [u8; 32],
    /// Seed of the pool's per-session X25519 key.
    pub session_box_seed: [u8; 32],
}

impl Default for MockDatumIdentity {
    fn default() -> Self {
        Self {
            static_sign_seed: [0x07; 32],
            static_box_seed: [0xD0; 32],
            session_sign_seed: [0x51; 32],
            session_box_seed: [0xEC; 32],
        }
    }
}

impl MockDatumIdentity {
    /// Deterministic keypairs from the seeds.
    #[must_use]
    pub fn keypairs(&self) -> (EncKeyPair, EncKeyPair) {
        (
            EncKeyPair::from_seeds(self.static_sign_seed, self.static_box_seed),
            EncKeyPair::from_seeds(self.session_sign_seed, self.session_box_seed),
        )
    }

    /// The pinned pool identity the client configures
    /// ([`DatumPoolIdentity`]) for these seeds.
    #[must_use]
    pub fn public_identity(&self) -> DatumPoolIdentity {
        let (static_keys, _) = self.keypairs();
        let pks = static_keys.public_keys();
        DatumPoolIdentity {
            static_sign_pk: pks.sign_pk,
            static_box_pk: pks.box_pk,
        }
    }
}

/// One deliberate protocol violation the double injects. Exactly one per
/// spawned double (adversarial batteries spawn one hostile double per
/// case); composition is a D3 concern if ever needed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MockDatumHostility {
    /// Well-behaved pool.
    #[default]
    None,
    /// Sign cmd-2 with the session key instead of the pool static key.
    SignHandshakeWithWrongKey,
    /// Echo a corrupted session-sign key back in cmd-2.
    CorruptEchoedSessionSignKey,
    /// Seal cmd-2 to the wrong recipient (not the client session key).
    SealHandshakeToWrongKey,
    /// Send the 0x99 without the mandatory signature.
    SendUnsignedConfiguration,
    /// Sign 0x99 with a key that is not the pool session key.
    SignConfigurationWithWrongKey,
    /// Send cmd-2, then nothing (configuration never arrives).
    SkipConfiguration,
    /// Send nothing at all after the hello — no cmd-2, no 0x99 (the
    /// client's handshake window is what fires).
    SilenceHandshake,
    /// Accept 0x10 requests but never answer them.
    SilenceCoinbaser,
    /// Accept 0x27 shares but never answer them.
    SilenceVerdicts,
}

/// On-demand server→client emissions and hostile-frame injections,
/// delivered through the control channel while a session is live.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MockDatumControl {
    /// Push a 0xF9 blocknotify.
    SendBlockNotify,
    /// Queue one scripted 0x8F verdict at the FRONT of the script (the
    /// S21-7 divergence-alarm proofs script rejections for shares whose
    /// nonces are only known after the job is dispatched).
    PushVerdict(Box<ShareResponse>),
    /// Push a 0x50/0x10 short-txn-list request.
    SendJobValidationShortTxnList { job_index: u8 },
    /// Push a 0x50/0x11 requested-txns request.
    SendJobValidationRequestedTxns { job_index: u8, indices: Vec<u16> },
    /// Push a 0x50/0x12 whole-block request.
    SendJobValidationWholeBlock { job_index: u8 },
    /// Push a cmd-7 human-readable info line.
    SendServerInfo(String),
    /// Push an inbound cmd-1 ping (post-handshake schedule).
    SendPing,
    /// Push an 0x11 with no outstanding 0x10 (sequence-law probe).
    SendUnsolicitedCoinbaserResponse,
    /// Re-send the last cmd-5 ciphertext byte-for-byte, re-framed under the
    /// CURRENT header schedule (replay probe — the framing survives the
    /// client's keystream position, so the replay surfaces through the
    /// ciphertext digest ledger, not as a random frame error).
    ReplayLastFrame,
    /// Send one cmd-5 frame with a corrupted ciphertext body.
    SendCorruptedChannelFrame,
    /// Send a cmd-5 header declaring an over-cap `cmd_len`, no body.
    SendOversizedCmdLen { declared: u32 },
    /// Send one raw (pre-obfuscation) header word — e.g. `1 << 22` for a
    /// reserved-bits violation. The schedule advances exactly once, like
    /// a real header.
    SendHostileHeaderWord(u32),
    /// Close the connection.
    Close,
}

/// What the double observed, in strict FIFO order (one channel — tests
/// drain in arrival order; there is no cherry-picking).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MockDatumEvent {
    /// A well-formed, signature-verified hello was accepted.
    HelloReceived { user_agent: String },
    /// The hello was rejected (and the connection dropped).
    HelloRejected { reason: MockHelloReject },
    /// cmd-2 was sent (echo checks pass unless a hostility corrupts them).
    HandshakeCompleted,
    /// The (signed) 0x99 configuration was sent.
    ConfigurationSent,
    /// A 0x10 coinbaser request arrived.
    CoinbaserRequested {
        coinbase_value: u64,
        prevhash: [u8; 32],
    },
    /// A 0x27 share submission arrived (post-decrypt, post-verify).
    ShareReceived(Box<SubmitPow>),
    /// A 0x50 reply (0x90/0x91/0x92) from the client arrived intact.
    JobValidationReplyReceived { sub: &'static str },
}

/// Why the double rejected a hello (its own fail-closed law, mirrored
/// from the client's handshake checks).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MockHelloReject {
    /// The detached signature did not verify under the declared static
    /// Ed25519 key.
    SignatureInvalid,
    /// The sealed body would not open under the pool's static X25519 key.
    SealOpenFailed,
    /// Wrong first command, wrong flags, or an undecodable payload.
    MalformedHello,
}

/// The scripted pool behavior.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockDatumFixture {
    /// Deterministic pool keys (identity law above).
    pub identity: MockDatumIdentity,
    /// cmd-2 MOTD.
    pub motd: String,
    /// The 0x99 configuration payload.
    pub configuration: ClientConfiguration,
    /// Default coinbaser outputs blob (used once the script is empty).
    pub coinbaser_outputs: Vec<u8>,
    /// Scripted 0x11 responses, consumed FIFO per 0x10 request.
    pub coinbaser_script: VecDeque<CoinbaserResponse>,
    /// Scripted 0x8F verdicts, consumed FIFO per 0x27 share; the default
    /// (script empty) verdict echoes the share's nonce/job as Accepted.
    pub verdicts: VecDeque<ShareResponse>,
    /// The one deliberate violation this double injects.
    pub hostility: MockDatumHostility,
}

impl Default for MockDatumFixture {
    fn default() -> Self {
        Self {
            identity: MockDatumIdentity::default(),
            motd: "mock DATUM prime (dcentrald datum-d2 double)".to_string(),
            // The D1 pinned 0x99 literal (messages.rs
            // `pinned_configure_literal_vector`) — script 19 76 a9 14,
            // prime 0xCAFEBABE, tag /OCEAN/, vardiff 4096.
            configuration: ClientConfiguration {
                pool_payout_script: vec![0x19, 0x76, 0xa9, 0x14],
                prime_id: 0xCAFEBABE,
                coinbase_tag: b"/OCEAN/".to_vec(),
                min_vardiff: 4096,
            },
            coinbaser_outputs: vec![0xAB, 0xCD, 0xEF],
            coinbaser_script: VecDeque::new(),
            verdicts: VecDeque::new(),
            hostility: MockDatumHostility::None,
        }
    }
}

/// Handle to the spawned double.
pub struct MockDatumPool {
    control: mpsc::UnboundedSender<MockDatumControl>,
    events: mpsc::UnboundedReceiver<MockDatumEvent>,
    identity: DatumPoolIdentity,
    task: Option<JoinHandle<()>>,
}

impl MockDatumPool {
    /// Spawn the double and get the client's end of the in-memory pipe.
    /// The returned stream is what a [`super::client::DatumSession`]
    /// handshakes over.
    pub fn spawn(fixture: MockDatumFixture) -> (Self, tokio::io::DuplexStream) {
        let (client_stream, pool_stream) = tokio::io::duplex(64 * 1024);
        let (control_tx, control_rx) = mpsc::unbounded_channel();
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let (static_keys, session_keys) = fixture.identity.keypairs();
        let identity = fixture.identity.public_identity();
        let task = tokio::spawn(run_pool(
            pool_stream,
            fixture,
            static_keys,
            session_keys,
            control_rx,
            event_tx,
        ));
        (
            Self {
                control: control_tx,
                events: event_rx,
                identity,
                task: Some(task),
            },
            client_stream,
        )
    }

    /// The pinned identity to configure a client with (deterministic per
    /// fixture seeds).
    #[must_use]
    pub fn client_identity(&self) -> DatumPoolIdentity {
        self.identity
    }

    /// Send an on-demand control command.
    pub async fn control_send(&self, command: MockDatumControl) {
        let _ = self.control.send(command);
    }

    /// Await the next observed event (strict FIFO).
    pub async fn next_event(&mut self) -> MockDatumEvent {
        self.events
            .recv()
            .await
            .expect("actor keeps the event sender alive until it exits")
    }
}

impl Drop for MockDatumPool {
    fn drop(&mut self) {
        // Dropping the control sender plus aborting the task tears the
        // pipe down even if a test forgot Close — no leaked actors.
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Why the actor stopped mid-protocol (internal; observed by the client
/// as a closed pipe).
type ActorResult = Result<(), DatumFailure>;

struct PoolActor {
    fixture: MockDatumFixture,
    static_keys: EncKeyPair,
    session_keys: EncKeyPair,
    /// Learned from the verified hello; None until then.
    client_hello: Option<Hello>,
    wire: Option<SessionWire>,
    /// The (header, ciphertext body) of the most recent cmd-5 send, for
    /// the replay probe (re-framed under the current schedule, ciphertext
    /// byte-identical).
    last_outbound: Option<(Header, Vec<u8>)>,
    rng: crypto_box::aead::OsRng,
}

impl PoolActor {
    fn emit(&self, event: MockDatumEvent, events: &mpsc::UnboundedSender<MockDatumEvent>) {
        let _ = events.send(event);
    }
}

async fn run_pool(
    stream: tokio::io::DuplexStream,
    fixture: MockDatumFixture,
    static_keys: EncKeyPair,
    session_keys: EncKeyPair,
    mut control: mpsc::UnboundedReceiver<MockDatumControl>,
    events: mpsc::UnboundedSender<MockDatumEvent>,
) {
    let (mut rd, wr) = tokio::io::split(stream);
    let mut actor = PoolActor {
        fixture,
        static_keys,
        session_keys,
        client_hello: None,
        wire: None,
        last_outbound: None,
        rng: crypto_box::aead::OsRng,
    };

    // ---- phase 1: the hello (pre-handshake header schedule) ----------
    // Every failure path drops the pipe and returns: fail closed, exactly
    // like the C server on a bad hello. (A test actor must NEVER take the
    // process down with it.)
    match read_hello(&mut rd).await {
        Ok(Some((header, body))) => match process_hello(&mut actor, &header, &body) {
            Ok(hello) => {
                actor.emit(
                    MockDatumEvent::HelloReceived {
                        user_agent: hello.user_agent.clone(),
                    },
                    &events,
                );
                actor.client_hello = Some(hello);
            }
            Err(reason) => {
                actor.emit(MockDatumEvent::HelloRejected { reason }, &events);
                return;
            }
        },
        Ok(None) | Err(()) => return,
    }

    // ---- phase 2: cmd-2 + 0x99, then the steady-state loop ------------
    let mut writer = wr;
    if actor.fixture.hostility != MockDatumHostility::SilenceHandshake {
        if send_handshake_response(&mut actor, &mut writer)
            .await
            .is_err()
        {
            return;
        }
        actor.emit(MockDatumEvent::HandshakeCompleted, &events);
        if actor.fixture.hostility != MockDatumHostility::SkipConfiguration {
            if send_configuration(&mut actor, &mut writer).await.is_err() {
                return;
            }
            actor.emit(MockDatumEvent::ConfigurationSent, &events);
        }
    }

    steady_state(&mut actor, &mut rd, writer, &mut control, &events).await;
}

/// Read the first frame using the pre-handshake header key. `Ok(None)`
/// means the peer closed before completing a frame; `Err(())` is a fatal
/// frame error (hostile hello framing) — both end the actor.
async fn read_hello(
    rd: &mut tokio::io::ReadHalf<tokio::io::DuplexStream>,
) -> Result<Option<(Header, Vec<u8>)>, ()> {
    let mut acc = FrameAccumulator::new(super::frame::DEFAULT_MAX_INBOUND_CMD_BYTES);
    let mut keys = HeaderKeystream::new(super::frame::PRE_HANDSHAKE_HEADER_KEY);
    let mut chunk = [0u8; 4096];
    loop {
        let n = rd.read(&mut chunk).await.map_err(|_| ())?;
        if n == 0 {
            return Ok(None);
        }
        match acc.push(&chunk[..n], &mut keys) {
            Ok(Some(frame)) => return Ok(Some((frame.header, frame.body))),
            Ok(None) => {}
            Err(_) => return Err(()),
        }
    }
}

/// Unseal + verify + decode the hello; install the server-role session
/// wire. `Ok` carries the decoded hello.
fn process_hello(
    actor: &mut PoolActor,
    header: &Header,
    body: &[u8],
) -> Result<Hello, MockHelloReject> {
    if header.proto_cmd != PROTO_CMD_HANDSHAKE_INIT
        || !header.is_signed
        || !header.is_encrypted_pubkey
    {
        return Err(MockHelloReject::MalformedHello);
    }
    let opened = crypto::sealed_box_open(actor.static_keys.box_secret_key(), body)
        .map_err(|_| MockHelloReject::SealOpenFailed)?;
    if opened.len() <= super::frame::SIGN_BYTES {
        return Err(MockHelloReject::MalformedHello);
    }
    let (payload, sig) = opened.split_at(opened.len() - super::frame::SIGN_BYTES);
    let sig: [u8; 64] = sig.try_into().expect("split at SIGN_BYTES");
    // The declared static sign key is the payload's first 32 bytes; the
    // signature must verify under it (possession proof).
    let declared_sign_pk: [u8; 32] = payload
        .get(..32)
        .and_then(|s| s.try_into().ok())
        .ok_or(MockHelloReject::MalformedHello)?;
    if !crypto::verify_detached(&declared_sign_pk, payload, &sig) {
        return Err(MockHelloReject::SignatureInvalid);
    }
    let hello = Hello::decode(payload).map_err(|_| MockHelloReject::MalformedHello)?;

    // Server-role schedules + channel, exactly mirrored from the client
    // (datum_protocol.c:1133-1145).
    let channel = crypto::precompute_shared_channel(
        &hello.session_box_pk,
        actor.session_keys.box_secret_key(),
    );
    actor.wire = Some(
        SessionWire::server_role(hello.initial_header_key, &hello.session_sign_pk)
            .with_channel(channel),
    );
    Ok(hello)
}

/// Build + send the cmd-2 response under the fixture's hostility.
async fn send_handshake_response(
    actor: &mut PoolActor,
    writer: &mut tokio::io::WriteHalf<tokio::io::DuplexStream>,
) -> ActorResult {
    let hello = actor
        .client_hello
        .as_ref()
        .expect("caller checked a hello exists")
        .clone();
    let mut response = HandshakeResponse {
        echoed_local_sign_pk: hello.local_sign_pk,
        echoed_local_box_pk: hello.local_box_pk,
        echoed_session_sign_pk: hello.session_sign_pk,
        echoed_session_box_pk: hello.session_box_pk,
        server_session_sign_pk: actor.session_keys.public_keys().sign_pk,
        server_session_box_pk: actor.session_keys.public_keys().box_pk,
        motd: actor.fixture.motd.clone(),
    };
    if actor.fixture.hostility == MockDatumHostility::CorruptEchoedSessionSignKey {
        response.echoed_session_sign_pk[0] ^= 0x01;
    }
    let signer = match actor.fixture.hostility {
        MockDatumHostility::SignHandshakeWithWrongKey => actor.session_keys.signing_key(),
        _ => actor.static_keys.signing_key(),
    };
    let seal_to = match actor.fixture.hostility {
        MockDatumHostility::SealHandshakeToWrongKey => actor.static_keys.public_keys().box_pk,
        _ => hello.session_box_pk,
    };
    let payload = response.encode().map_err(DatumFailure::Message)?;
    let wire = actor.wire.as_mut().expect("installed with the hello");
    wire.write_sealed_signed(
        writer,
        &mut actor.rng,
        &seal_to,
        super::messages::PROTO_CMD_HANDSHAKE_RESPONSE,
        &payload,
        signer,
    )
    .await
}

/// Build + send the 0x99 under the fixture's hostility. (Whether it is
/// sent at all — SkipConfiguration / SilenceHandshake — is run_pool's
/// phase-2 gating.)
async fn send_configuration(
    actor: &mut PoolActor,
    writer: &mut tokio::io::WriteHalf<tokio::io::DuplexStream>,
) -> ActorResult {
    let payload = actor
        .fixture
        .configuration
        .encode()
        .map_err(DatumFailure::Message)?;
    let signer = match actor.fixture.hostility {
        MockDatumHostility::SendUnsignedConfiguration => None,
        MockDatumHostility::SignConfigurationWithWrongKey => Some(actor.static_keys.signing_key()),
        _ => Some(actor.session_keys.signing_key()),
    };
    let wire = actor.wire.as_mut().expect("installed with the hello");
    let (header, ciphertext) = wire.write_channel(writer, &payload, signer).await?;
    actor.last_outbound = Some((header, ciphertext));
    Ok(())
}

/// The post-configuration loop: interleave client frames with on-demand
/// control commands.
async fn steady_state(
    actor: &mut PoolActor,
    rd: &mut tokio::io::ReadHalf<tokio::io::DuplexStream>,
    mut writer: tokio::io::WriteHalf<tokio::io::DuplexStream>,
    control: &mut mpsc::UnboundedReceiver<MockDatumControl>,
    events: &mpsc::UnboundedSender<MockDatumEvent>,
) {
    let mut chunk = [0u8; 4096];
    loop {
        tokio::select! {
            maybe = control.recv() => {
                match maybe {
                    None | Some(MockDatumControl::Close) => return,
                    Some(command) => {
                        if handle_control(actor, &mut writer, command, events).await.is_err() {
                            return;
                        }
                    }
                }
            }
            n = rd.read(&mut chunk) => {
                let n = match n {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                let mut rest = &chunk[..n];
                loop {
                    let frame = match actor
                        .wire
                        .as_mut()
                        .expect("steady state implies an installed wire")
                        .push_bytes(rest)
                    {
                        Ok(Some(frame)) => frame,
                        Ok(None) => break,
                        Err(_) => return, // client framing/crypto violation: drop
                    };
                    rest = &[];
                    if handle_client_frame(actor, &mut writer, frame, events)
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }
        }
    }
}

/// Dispatch one decrypted client mining command.
async fn handle_client_frame(
    actor: &mut PoolActor,
    writer: &mut tokio::io::WriteHalf<tokio::io::DuplexStream>,
    frame: super::frame::DecodedFrame,
    events: &mpsc::UnboundedSender<MockDatumEvent>,
) -> ActorResult {
    if frame.header.proto_cmd != PROTO_CMD_MINING {
        return Err(DatumFailure::UnexpectedCommand {
            state: "Running",
            proto_cmd: frame.header.proto_cmd,
        });
    }
    let client_session_sign_pk = actor
        .client_hello
        .as_ref()
        .expect("steady state implies a verified hello")
        .session_sign_pk;
    let wire = actor.wire.as_mut().expect("installed");
    let payload = wire.open_channel(&frame.header, &frame.body, Some(&client_session_sign_pk))?;
    let command = MiningCommand::decode(&payload).map_err(DatumFailure::Message)?;
    match command {
        MiningCommand::CoinbaserRequest(request) => {
            actor.emit(
                MockDatumEvent::CoinbaserRequested {
                    coinbase_value: request.coinbase_value,
                    prevhash: request.prevhash,
                },
                events,
            );
            if actor.fixture.hostility == MockDatumHostility::SilenceCoinbaser {
                return Ok(());
            }
            let response = actor
                .fixture
                .coinbaser_script
                .pop_front()
                .unwrap_or_else(|| CoinbaserResponse {
                    coinbase_value: request.coinbase_value,
                    outputs: actor.fixture.coinbaser_outputs.clone(),
                });
            let payload = response.encode().map_err(DatumFailure::Message)?;
            let wire = actor.wire.as_mut().expect("installed");
            let (header, ciphertext) = wire.write_channel(writer, &payload, None).await?;
            actor.last_outbound = Some((header, ciphertext));
            Ok(())
        }
        MiningCommand::SubmitPow(share) => {
            let nonce = share.nonce;
            let job = share.datum_job_id;
            let target_byte = share.target_byte;
            actor.emit(MockDatumEvent::ShareReceived(Box::new(share)), events);
            if actor.fixture.hostility == MockDatumHostility::SilenceVerdicts {
                return Ok(());
            }
            let verdict = actor.fixture.verdicts.pop_front().unwrap_or(ShareResponse {
                verdict: ShareVerdict::Accepted,
                reason_raw: 0,
                nonce,
                target_pot_byte: target_byte,
                job_id: job,
            });
            let payload = verdict.encode().map_err(DatumFailure::Message)?;
            let wire = actor.wire.as_mut().expect("installed");
            let (header, ciphertext) = wire.write_channel(writer, &payload, None).await?;
            actor.last_outbound = Some((header, ciphertext));
            Ok(())
        }
        MiningCommand::JobValidation(message) => match &message {
            super::messages::JobValidationMessage::ShortTxnListReply(_) => {
                actor.emit(
                    MockDatumEvent::JobValidationReplyReceived { sub: "0x90" },
                    events,
                );
                Ok(())
            }
            super::messages::JobValidationMessage::RequestedTxnsReply(_) => {
                actor.emit(
                    MockDatumEvent::JobValidationReplyReceived { sub: "0x91" },
                    events,
                );
                Ok(())
            }
            super::messages::JobValidationMessage::WholeBlockReply(_) => {
                actor.emit(
                    MockDatumEvent::JobValidationReplyReceived { sub: "0x92" },
                    events,
                );
                Ok(())
            }
            // A miner never sends 0x50 requests; treat as a violation.
            _ => Err(DatumFailure::CommandOutOfSequence {
                state: "Running",
                command: "0x50 request from a miner",
            }),
        },
        // The C logs-and-ignores unknown/unsolicited classes
        // (datum_protocol.c:1043-1046); so does the double.
        _ => Ok(()),
    }
}

/// Execute one control command.
async fn handle_control(
    actor: &mut PoolActor,
    writer: &mut tokio::io::WriteHalf<tokio::io::DuplexStream>,
    command: MockDatumControl,
    events: &mpsc::UnboundedSender<MockDatumEvent>,
) -> ActorResult {
    let wire = actor.wire.as_mut().expect("control implies a live session");
    match command {
        MockDatumControl::SendBlockNotify => {
            let (header, ciphertext) = wire
                .write_channel(writer, &[super::messages::SUBCMD_BLOCK_NOTIFY], None)
                .await?;
            actor.last_outbound = Some((header, ciphertext));
        }
        MockDatumControl::PushVerdict(verdict) => {
            actor.fixture.verdicts.push_front(*verdict);
        }
        MockDatumControl::SendJobValidationShortTxnList { job_index } => {
            let message = super::messages::JobValidationMessage::ShortTxnListRequest { job_index };
            let payload = message.encode().map_err(DatumFailure::Message)?;
            let (header, ciphertext) = wire.write_channel(writer, &payload, None).await?;
            actor.last_outbound = Some((header, ciphertext));
        }
        MockDatumControl::SendJobValidationRequestedTxns { job_index, indices } => {
            let message =
                super::messages::JobValidationMessage::RequestedTxnsRequest { job_index, indices };
            let payload = message.encode().map_err(DatumFailure::Message)?;
            let (header, ciphertext) = wire.write_channel(writer, &payload, None).await?;
            actor.last_outbound = Some((header, ciphertext));
        }
        MockDatumControl::SendJobValidationWholeBlock { job_index } => {
            let message = super::messages::JobValidationMessage::WholeBlockRequest { job_index };
            let payload = message.encode().map_err(DatumFailure::Message)?;
            let (header, ciphertext) = wire.write_channel(writer, &payload, None).await?;
            actor.last_outbound = Some((header, ciphertext));
        }
        MockDatumControl::SendServerInfo(text) => {
            let header = Header::new(
                text.len() as u32,
                false,
                false,
                false,
                PROTO_CMD_SERVER_INFO,
            )
            .map_err(DatumFailure::Frame)?;
            wire.write_frame(writer, &header, text.as_bytes()).await?;
        }
        MockDatumControl::SendPing => {
            let header = Header::new(0, false, false, false, PROTO_CMD_HANDSHAKE_INIT)
                .map_err(DatumFailure::Frame)?;
            wire.write_frame(writer, &header, &[]).await?;
        }
        MockDatumControl::SendUnsolicitedCoinbaserResponse => {
            let response = CoinbaserResponse {
                coinbase_value: 0,
                outputs: actor.fixture.coinbaser_outputs.clone(),
            };
            let payload = response.encode().map_err(DatumFailure::Message)?;
            let wire = actor.wire.as_mut().expect("live session");
            let (header, ciphertext) = wire.write_channel(writer, &payload, None).await?;
            actor.last_outbound = Some((header, ciphertext));
        }
        MockDatumControl::ReplayLastFrame => {
            if let Some((header, ciphertext)) = actor.last_outbound.clone() {
                // Byte-identical ciphertext body, re-framed under the
                // CURRENT header schedule: the framing legitimately
                // survives the client's keystream position, and the
                // replay surfaces through the digest ledger (the receive
                // nonce schedule has already moved past it) instead of as
                // an arbitrary frame error.
                wire.write_frame(writer, &header, &ciphertext).await?;
            }
        }
        MockDatumControl::SendCorruptedChannelFrame => {
            let (header, mut ciphertext) =
                wire.encrypt_command(&[super::messages::SUBCMD_BLOCK_NOTIFY], None)?;
            ciphertext[0] ^= 0x01;
            wire.write_frame(writer, &header, &ciphertext).await?;
        }
        MockDatumControl::SendOversizedCmdLen { declared } => {
            let header = Header::mining(declared).map_err(DatumFailure::Frame)?;
            wire.write_frame(writer, &header, &[]).await?;
        }
        MockDatumControl::SendHostileHeaderWord(word) => {
            wire.write_raw_header_word(writer, word).await?;
        }
        MockDatumControl::Close => return Err(DatumFailure::ConnectionClosed),
    }
    let _ = events;
    Ok(())
}

#[cfg(test)]
mod tests {
    //! The double's own laws: deterministic identity, the D1-pinned
    //! default configuration, and the server-side fail-closed hello
    //! battery (hostile clients get dropped with typed reject reasons).

    use super::super::client::{
        DatumKeyMaterial, DatumSession, DatumTimeouts, DATUM_CLIENT_USER_AGENT,
    };
    use super::super::crypto::EncKeyPair;
    use super::super::frame::{Header, HeaderKeystream, PRE_HANDSHAKE_HEADER_KEY};
    use super::super::messages::Hello;
    use super::*;
    use crypto_box::aead::OsRng;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;

    /// Same fixture seeds → same pinned identity; different seeds → a
    /// different identity (the offline-replay law of test_server.rs).
    #[test]
    fn identity_is_deterministic() {
        let a = MockDatumIdentity::default().public_identity();
        let b = MockDatumIdentity::default().public_identity();
        assert_eq!(a, b);
        let mut altered = MockDatumIdentity::default();
        // Bit 3, not bit 0: X25519 clamps the scalar's low three bits
        // away, so a bit-0 flip would map to the SAME public key.
        altered.static_box_seed[0] ^= 0x08;
        assert_ne!(altered.public_identity(), a);
    }

    /// The default fixture IS the D1 pinned 0x99 literal vector — the
    /// double speaks the exact grammar bytes D1 pinned.
    #[test]
    fn default_configuration_is_the_d1_pinned_vector() {
        let bytes = MockDatumFixture::default()
            .configuration
            .encode()
            .expect("encode");
        assert_eq!(
            bytes,
            vec![
                0x99, 0x01, 0x04, 0x19, 0x76, 0xa9, 0x14, 0xbe, 0xba, 0xfe, 0xca, 0x07, 0x2f, 0x4f,
                0x43, 0x45, 0x41, 0x4e, 0x2f, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0xfe,
            ]
        );
    }

    /// A full client↔double handshake over the raw pipe with
    /// randomly-generated (non-seeded) client keys — the double accepts
    /// any client identity, like the mock-pool law.
    #[tokio::test]
    async fn double_accepts_random_client_identity() {
        let (pool, stream) = MockDatumPool::spawn(MockDatumFixture::default());
        let keys = DatumKeyMaterial::generate(&mut OsRng);
        let (session, config) = DatumSession::handshake(
            stream,
            keys,
            &pool.client_identity(),
            DATUM_CLIENT_USER_AGENT,
            &mut OsRng,
            DatumTimeouts {
                handshake: Duration::from_secs(2),
                configuration: Duration::from_secs(2),
                ..DatumTimeouts::default()
            },
        )
        .await
        .expect("random-identity handshake");
        assert_eq!(config, MockDatumFixture::default().configuration);
        assert_eq!(
            session.state(),
            super::super::client::DatumSessionState::Configured
        );
    }

    /// Hostile client: hello signed by a key other than the declared
    /// static key → rejected with `SignatureInvalid`, connection dropped.
    #[tokio::test]
    async fn hostile_hello_wrong_signature_rejected() {
        let (pool, mut client) = MockDatumPool::spawn(MockDatumFixture::default());
        let declared = EncKeyPair::from_seeds([0xA1; 32], [0xA2; 32]);
        let signer = EncKeyPair::from_seeds([0xB1; 32], [0xB2; 32]);
        let identity = pool.client_identity();
        let wire = craft_hello(&declared, Some(&signer), identity.static_box_pk);
        client.write_all(&wire).await.expect("send hostile hello");
        drop(client);
        let mut pool = pool;
        assert_eq!(
            pool.next_event().await,
            MockDatumEvent::HelloRejected {
                reason: MockHelloReject::SignatureInvalid,
            }
        );
    }

    /// Hostile client: cmd-1-shaped frame whose body is not a sealed box
    /// under the pool's static key → rejected with `SealOpenFailed`.
    #[tokio::test]
    async fn hostile_hello_garbage_seal_rejected() {
        let (pool, mut client) = MockDatumPool::spawn(MockDatumFixture::default());
        let body = [0x42u8; 64];
        let header = Header::hello(body.len() as u32).expect("len");
        let mut keys = HeaderKeystream::new(PRE_HANDSHAKE_HEADER_KEY);
        let mut wire = keys.obfuscate_header(&header).to_vec();
        wire.extend_from_slice(&body);
        client.write_all(&wire).await.expect("send garbage seal");
        let mut pool = pool;
        assert_eq!(
            pool.next_event().await,
            MockDatumEvent::HelloRejected {
                reason: MockHelloReject::SealOpenFailed,
            }
        );
    }

    /// Hostile client: the first frame is not a cmd-1 hello at all →
    /// rejected with `MalformedHello`.
    #[tokio::test]
    async fn hostile_hello_wrong_first_command_rejected() {
        let (pool, mut client) = MockDatumPool::spawn(MockDatumFixture::default());
        let header = Header::new(2, false, false, false, PROTO_CMD_SERVER_INFO).expect("len");
        let mut keys = HeaderKeystream::new(PRE_HANDSHAKE_HEADER_KEY);
        let mut wire = keys.obfuscate_header(&header).to_vec();
        wire.extend_from_slice(b"hi");
        client.write_all(&wire).await.expect("send wrong first cmd");
        let mut pool = pool;
        assert_eq!(
            pool.next_event().await,
            MockDatumEvent::HelloRejected {
                reason: MockHelloReject::MalformedHello,
            }
        );
    }

    /// Build raw cmd-1 hello wire bytes: keys declared from `declared`,
    /// signed by `signer` (when different, the signature will not verify
    /// under the declared key — the hostile case).
    fn craft_hello(
        declared: &EncKeyPair,
        signer: Option<&EncKeyPair>,
        seal_to: [u8; 32],
    ) -> Vec<u8> {
        let session = EncKeyPair::from_seeds([0xC1; 32], [0xC2; 32]);
        let dpk = declared.public_keys();
        let spk = session.public_keys();
        let hello = Hello {
            local_sign_pk: dpk.sign_pk,
            local_box_pk: dpk.box_pk,
            session_sign_pk: spk.sign_pk,
            session_box_pk: spk.box_pk,
            user_agent: "hostile-client/1".to_string(),
            initial_header_key: [0x0A, 0x0B, 0x0C, 0x0D],
            padding: vec![0x5A, 0x5B],
        };
        let payload = hello.encode().expect("encode");
        let mut body = payload.clone();
        let signing = signer.unwrap_or(declared);
        body.extend_from_slice(&super::super::crypto::sign_detached(
            signing.signing_key(),
            &payload,
        ));
        let sealed =
            super::super::crypto::sealed_box_to(&mut OsRng, &seal_to, &body).expect("seal");
        let header = Header::hello(sealed.len() as u32).expect("len");
        let mut keys = HeaderKeystream::new(PRE_HANDSHAKE_HEADER_KEY);
        let mut wire = keys.obfuscate_header(&header).to_vec();
        wire.extend_from_slice(&sealed);
        wire
    }
}

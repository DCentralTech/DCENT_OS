//! SV2 Tier-0 — strict spec-conformance harness (loopback counterparty).
//!
//! # What this adds over `tests/sv2_multi_pool.rs`
//!
//! The W9.3 mock-pool harness proves the client WORKS against two
//! behavior-scripted pools. It deliberately does not check WHAT the client
//! puts on the wire beyond message types. This harness is the complementary
//! axis: a **strict counterparty that validates every client frame at the
//! byte level** against the SV2 wire spec, and drives pool-side frames the
//! built-in mocks never send (channel-bit extension types on inbound
//! messages, future-job ordering, full `SetCustomMiningJob` layout,
//! signed-authority Noise certificates, spec-malformed frames behind a
//! valid Noise transport).
//!
//! # Counterparty provenance (desk evidence only)
//!
//! No SRI code is held in  (checked 2026-10-11;
//! only `zynq-io-am1-s9-braiins` is vendored). The strict counterparty here
//! is therefore **spec-derived**: it reuses the mock-pool transport
//! primitives (`server_noise_handshake*`, `ServerSession` — the real
//! server-side Noise_NX/EllSwift/HKDF/AEAD derivation) and validates
//! layouts against:
//!
//! -
//!   01-stratum-v2-spec.md` (public-spec transcription, 2026-04-25;
//!   Setup phase §5, Mining Protocol §6, Difficulty §6.3) — message
//!   field orders, types, and flags below cite it as `bible §…`.
//! - The SV2 spec citations in `src/v2/noise.rs` (§4.5.2
//!   SIGNATURE_NOISE_MESSAGE) and `src/v2/auth.rs` (§4.1 authority-key
//!   URL) for the certificate/authority surface.
//!
//! This is interop-on-loopback + spec-conformance evidence, NOT a claim of
//! compatibility with any specific production pool. The deferred
//! SRI-container interop run (`tests/run_sri_interop.sh`) remains the
//! independent-counterparty step.
//!
//! # Layout law used by the strict parser
//!
//! All integers little-endian; strings `STR0_255` (u8 len + bytes); blobs
//! `B0_255` (u8 len), `B0_64K` (u16 len); every validated payload must be
//! fully consumed — trailing bytes are a layout violation, not padding.

#![cfg(all(feature = "sv2", feature = "mock-pool"))]

use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

use dcentrald_stratum::types::{
    DonationConfig, JobTemplate, PoolConfig, StratumConfig, StratumState, StratumStatus, ValidShare,
};
use dcentrald_stratum::v2::framing::Sv2Frame;
use dcentrald_stratum::v2::test_server::{
    authority_pinned_url, mock_authority_keypair, read_plain_frame, server_noise_handshake,
    server_noise_handshake_signed, write_plain_frame, MockJdServer, ServerSession,
};
use dcentrald_stratum::v2::types::{common, mining, EXTENSION_TYPE_CHANNEL_MSG};
#[cfg(feature = "jd")]
use dcentrald_stratum::v2::types::{
    job_declaration, template_distribution, DECLARE_TX_DATA, PROTOCOL_JOB_DECLARATION,
    PROTOCOL_TEMPLATE_DISTRIBUTION,
};
#[cfg(feature = "jd")]
use dcentrald_stratum::v2::jd::{
    DeclareMiningJob, DeclareMiningJobError, DeclareMiningJobSuccess, JdClient, JdConfig, JdMode,
    JdStatus, ProvideMissingTransactions, ProvideMissingTransactionsSuccess, PushSolution,
    RequestTransactionData, RequestTransactionDataSuccess, SubmitSolution,
};
use dcentrald_stratum::StratumV2Client;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};

/// Deterministic conformance-pool Noise seeds — deliberately distinct from
/// the mock-pool (0xCA/0x71, 0xD3/0x5A) and JDS (0xE7/0x7E) seeds so a
/// cross-wired harness fails loudly instead of decrypting.
const CONF_E_SEED: [u8; 64] = [0xC3u8; 64];
const CONF_S_SEED: [u8; 64] = [0x9Cu8; 64];

/// Scripted-JDS conformance seeds (jd-coverage lane) — distinct from the
/// conformance pool (0xC3/0x9C) and MockJdServer (0xE7/0x7E) so a
/// cross-wired harness fails loudly instead of decrypting.
#[cfg(feature = "jd")]
const CONF_JDS_E_SEED: [u8; 64] = [0xC1u8; 64];
#[cfg(feature = "jd")]
const CONF_JDS_S_SEED: [u8; 64] = [0x1Cu8; 64];

// ---------------------------------------------------------------------------
// Strict wire-format cursor
// ---------------------------------------------------------------------------

/// Bounds-checked cursor over a decrypted SV2 payload.
///
/// Every accessor names its offset in the error so a layout regression
/// says exactly WHICH field moved. `done()` enforces the no-trailing-bytes
/// law.
struct Cursor<'a> {
    what: &'static str,
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(what: &'static str, data: &'a [u8]) -> Self {
        Self {
            what,
            data,
            pos: 0,
        }
    }

    fn take(&mut self, n: usize, field: &str) -> Result<&'a [u8], String> {
        let end = self.pos + n;
        if end > self.data.len() {
            return Err(format!(
                "{}: {} truncated at offset {} (need {} bytes, have {})",
                self.what,
                field,
                self.pos,
                n,
                self.data.len() - self.pos
            ));
        }
        let out = &self.data[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn u8(&mut self, field: &str) -> Result<u8, String> {
        Ok(self.take(1, field)?[0])
    }

    fn u16le(&mut self, field: &str) -> Result<u16, String> {
        let b = self.take(2, field)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32le(&mut self, field: &str) -> Result<u32, String> {
        let b = self.take(4, field)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u24le(&mut self, field: &str) -> Result<usize, String> {
        let b = self.take(3, field)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], 0]) as usize)
    }

    fn u64le(&mut self, field: &str) -> Result<u64, String> {
        let b = self.take(8, field)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn f32le(&mut self, field: &str) -> Result<f32, String> {
        let b = self.take(4, field)?;
        Ok(f32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u256(&mut self, field: &str) -> Result<[u8; 32], String> {
        let b = self.take(32, field)?;
        let mut out = [0u8; 32];
        out.copy_from_slice(b);
        Ok(out)
    }

    fn str0_255(&mut self, field: &str) -> Result<String, String> {
        let len = self.u8(field)? as usize;
        let b = self.take(len, field)?;
        String::from_utf8(b.to_vec()).map_err(|e| format!("{}: {}: {}", self.what, field, e))
    }

    fn b0_255(&mut self, field: &str) -> Result<Vec<u8>, String> {
        let len = self.u8(field)? as usize;
        Ok(self.take(len, field)?.to_vec())
    }

    fn b0_64k(&mut self, field: &str) -> Result<Vec<u8>, String> {
        let len = self.u16le(field)? as usize;
        Ok(self.take(len, field)?.to_vec())
    }

    fn done(&self) -> Result<(), String> {
        if self.pos != self.data.len() {
            return Err(format!(
                "{}: {} trailing byte(s) after offset {} (payload {} bytes) — layout violation",
                self.what,
                self.data.len() - self.pos,
                self.pos,
                self.data.len()
            ));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Client-frame validators (the strict counterparty's assertions)
// ---------------------------------------------------------------------------

/// Expected `nominal_hash_rate`/`max_target` the client derives from the
/// test's 500 GH/s config, replicating `Sv2MiningChannel::new` +
/// `make_open_channel` arithmetic exactly (same ops, same precisions) so
/// the pin is byte-exact without duplicating parser internals.
fn expected_open_channel_fields() -> (f32, [u8; 32]) {
    let nominal: f32 = 500.0 * 1e9; // channel.rs: hashrate_ghs * 1e9 (f32)
    let target_diff = (nominal as f64 * 5.0) / (u32::MAX as f64);
    let diff = target_diff.clamp(256.0, 1_000_000.0);
    // Compare with the little-endian U256 bytes carried by the Open frame.
    let mut target_le = dcentrald_stratum::work::difficulty_to_target(diff);
    target_le.reverse();
    (nominal, target_le)
}

/// Validate a `SetupConnection` (bible §5: protocol u8, min/max_version
/// u16, flags u32, endpoint_host STR0_255, endpoint_port u16, vendor,
/// hardware_version, firmware, device_id — all strings STR0_255).
///
/// `expect_flags` pins the exact feature-flag set (5 = STANDARD_JOBS |
/// VERSION_ROLLING for standard channels; 6 = WORK_SELECTION |
/// VERSION_ROLLING for extended).
fn validate_setup_connection(
    frame: &Sv2Frame,
    pool_port: u16,
    expect_flags: u32,
) -> Result<(), String> {
    if frame.header.extension_type != 0x0000 {
        return Err(format!(
            "SetupConnection extension_type 0x{:04x} != 0x0000 (bible §5: setup rides the core extension)",
            frame.header.extension_type
        ));
    }
    if frame.header.msg_type != common::SETUP_CONNECTION {
        return Err(format!(
            "first frame msg_type 0x{:02x} != SetupConnection(0x00)",
            frame.header.msg_type
        ));
    }
    let mut c = Cursor::new("SetupConnection", &frame.payload);
    let protocol = c.u8("protocol")?;
    let min_version = c.u16le("min_version")?;
    let max_version = c.u16le("max_version")?;
    let flags = c.u32le("flags")?;
    let host = c.str0_255("endpoint_host")?;
    let port = c.u16le("endpoint_port")?;
    let vendor = c.str0_255("vendor")?;
    let hardware = c.str0_255("hardware_version")?;
    let firmware = c.str0_255("firmware")?;
    let device_id = c.str0_255("device_id")?;
    c.done()?;

    if protocol != 0 {
        return Err(format!("protocol {} != 0 (Mining)", protocol));
    }
    if min_version != 2 || max_version != 2 {
        return Err(format!(
            "version window [{}, {}] != [2, 2] (bible §5: currently both 2)",
            min_version, max_version
        ));
    }
    if flags != expect_flags {
        return Err(format!(
            "flags 0x{:08x} != 0x{:08x} (bit0 standard-jobs, bit1 work-selection, bit2 version-rolling)",
            flags, expect_flags
        ));
    }
    if host != "127.0.0.1" || port != pool_port {
        return Err(format!(
            "endpoint {}:{} != the connected 127.0.0.1:{}",
            host, port, pool_port
        ));
    }
    if vendor != "D-Central Technologies"
        || hardware != "DCENT_OS"
        || firmware != "dcentrald"
        || !device_id.is_empty()
    {
        return Err(format!(
            "identity strings [{}/{}/{}/{}] != [D-Central Technologies/DCENT_OS/dcentrald/\"\"]",
            vendor, hardware, firmware, device_id
        ));
    }
    Ok(())
}

/// Validate an `OpenStandardMiningChannel` (bible §5/§6: request_id u32,
/// user_identity STR0_255, nominal_hash_rate f32, max_target U256).
fn validate_open_standard(frame: &Sv2Frame) -> Result<(), String> {
    if frame.header.extension_type != 0x0000 {
        return Err(format!(
            "OpenStandardMiningChannel extension_type 0x{:04x} != 0x0000",
            frame.header.extension_type
        ));
    }
    if frame.header.msg_type != mining::OPEN_STANDARD_MINING_CHANNEL {
        return Err(format!(
            "open msg_type 0x{:02x} != OpenStandardMiningChannel(0x10)",
            frame.header.msg_type
        ));
    }
    let (want_rate, want_target) = expected_open_channel_fields();
    let mut c = Cursor::new("OpenStandardMiningChannel", &frame.payload);
    let request_id = c.u32le("request_id")?;
    let user = c.str0_255("user_identity")?;
    let rate = c.f32le("nominal_hash_rate")?;
    let target = c.u256("max_target")?;
    c.done()?;
    if request_id != 1 {
        return Err(format!("request_id {} != 1 (first request on the channel)", request_id));
    }
    if user != "test.miner" {
        return Err(format!("user_identity {:?} != \"test.miner\"", user));
    }
    if rate.to_bits() != want_rate.to_bits() {
        return Err(format!(
            "nominal_hash_rate {} != configured 500 GH/s -> {}",
            rate, want_rate
        ));
    }
    if target != want_target {
        return Err("max_target bytes != the client's documented 5s-share derivation".into());
    }
    Ok(())
}

/// Validate an `OpenExtendedMiningChannel` (bible §5/§6: standard layout +
/// min_extranonce_size u16 tail).
fn validate_open_extended(frame: &Sv2Frame, minimum: u16) -> Result<(), String> {
    if frame.header.extension_type != 0x0000 {
        return Err(format!(
            "OpenExtendedMiningChannel extension_type 0x{:04x} != 0x0000",
            frame.header.extension_type
        ));
    }
    if frame.header.msg_type != mining::OPEN_EXTENDED_MINING_CHANNEL {
        return Err(format!(
            "open msg_type 0x{:02x} != OpenExtendedMiningChannel(0x13)",
            frame.header.msg_type
        ));
    }
    let (want_rate, want_target) = expected_open_channel_fields();
    let mut c = Cursor::new("OpenExtendedMiningChannel", &frame.payload);
    let request_id = c.u32le("request_id")?;
    let user = c.str0_255("user_identity")?;
    let rate = c.f32le("nominal_hash_rate")?;
    let target = c.u256("max_target")?;
    let min_extranonce_size = c.u16le("min_extranonce_size")?;
    c.done()?;
    if request_id != 1 {
        return Err(format!("request_id {} != 1", request_id));
    }
    if user != "test.miner" {
        return Err(format!("user_identity {:?} != \"test.miner\"", user));
    }
    if rate.to_bits() != want_rate.to_bits() {
        return Err(format!("nominal_hash_rate {} != {}", rate, want_rate));
    }
    if target != want_target {
        return Err("max_target bytes != the client's documented derivation".into());
    }
    if min_extranonce_size != minimum {
        return Err(format!("min_extranonce_size {min_extranonce_size} != {minimum}"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Scripted pool (the strict counterparty chassis)
// ---------------------------------------------------------------------------

/// A one-shot scripted counterparty. The script owns the listener — it can
/// accept one connection, or several across a reconnect, and runs the real
/// server-side Noise handshake per connection. Its verdict (or error)
/// surfaces through `await_verdict` which panics the test on failure.
struct ScriptedPool {
    #[allow(dead_code)]
    addr: SocketAddr,
    verdict_rx: oneshot::Receiver<Result<String, String>>,
}

async fn spawn_scripted<F, Fut>(script: F) -> ScriptedPool
where
    F: FnOnce(TcpListener) -> Fut + Send + 'static,
    Fut: Future<Output = Result<String, String>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("scripted pool bind failed");
    let addr = listener
        .local_addr()
        .expect("scripted pool local_addr failed");
    let (verdict_tx, verdict_rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = verdict_tx.send(script(listener).await);
    });
    ScriptedPool { addr, verdict_rx }
}

impl ScriptedPool {
    /// Wait for the script's verdict; panic with its error on failure.
    async fn await_verdict(self, timeout: Duration, label: &str) -> String {
        match tokio::time::timeout(timeout, self.verdict_rx).await {
            Ok(Ok(Ok(summary))) => summary,
            Ok(Ok(Err(e))) => panic!("[{}] strict counterparty rejected the client: {}", label, e),
            Ok(Err(_)) => panic!("[{}] counterparty script dropped its verdict channel", label),
            Err(_) => panic!(
                "[{}] counterparty script did not finish within {:?}",
                label, timeout
            ),
        }
    }

    /// Non-blocking verdict probe — used to surface a counterparty-script
    /// error inside another wait's panic message (e.g. the custom-job
    /// injection wait) instead of masking it behind a generic timeout.
    fn try_verdict(&mut self) -> String {
        match self.verdict_rx.try_recv() {
            Ok(Ok(summary)) => format!("counterparty verdict: {}", summary),
            Ok(Err(e)) => format!("counterparty rejected the client: {}", e),
            Err(_) => "counterparty script still running (no verdict yet)".to_string(),
        }
    }
}

/// Accept one connection with a bound wait.
async fn accept_bounded(listener: &TcpListener, label: &str) -> TcpStream {
    match tokio::time::timeout(Duration::from_secs(15), listener.accept()).await {
        Ok(Ok((stream, _))) => stream,
        Ok(Err(e)) => panic!("[{}] accept failed: {}", label, e),
        Err(_) => panic!("[{}] client never connected within 15s", label),
    }
}

/// Accept + unsigned (TOFU) server-side Noise handshake + ServerSession.
async fn handshake_plain(listener: &TcpListener, label: &str) -> ServerSession {
    let mut stream = accept_bounded(listener, label).await;
    let (recv_key, send_key) = server_noise_handshake(&mut stream, CONF_E_SEED, CONF_S_SEED)
        .await
        .expect("server-side Noise handshake");
    ServerSession::new(stream, send_key, recv_key, "conformance")
}

/// Accept + signed server-side Noise handshake (cert signed with
/// `authority_sk`, committing to the server static key).
async fn handshake_signed(listener: &TcpListener, authority_sk: [u8; 32], label: &str) -> ServerSession {
    let mut stream = accept_bounded(listener, label).await;
    let (recv_key, send_key) =
        server_noise_handshake_signed(&mut stream, CONF_E_SEED, CONF_S_SEED, authority_sk)
            .await
            .expect("signed server-side Noise handshake");
    ServerSession::new(stream, send_key, recv_key, "conformance")
}

/// Read one frame with a bound; `Err` names what we were waiting for.
async fn read_bounded(session: &mut ServerSession, secs: u64, what: &str) -> Result<Sv2Frame, String> {
    match tokio::time::timeout(Duration::from_secs(secs), session.read_frame()).await {
        Ok(Ok(frame)) => Ok(frame),
        Ok(Err(e)) => Err(format!("read {}: {}", what, e)),
        Err(_) => Err(format!("timed out after {}s waiting for {}", secs, what)),
    }
}

/// Assert the client sends NOTHING within `ms` (no spontaneous frames).
async fn assert_quiet(session: &mut ServerSession, ms: u64, what: &str) -> Result<(), String> {
    match tokio::time::timeout(Duration::from_millis(ms), session.read_frame()).await {
        Ok(Ok(frame)) => Err(format!(
            "client sent unsolicited frame 0x{:02x} during {} quiet window",
            frame.header.msg_type, what
        )),
        Ok(Err(e)) => Err(format!("transport failed during {} quiet window: {}", what, e)),
        Err(_) => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// Pool-side reply builders (spec wire formats)
// ---------------------------------------------------------------------------

async fn reply_setup_success(session: &mut ServerSession) -> Result<(), String> {
    let mut p = Vec::with_capacity(6);
    p.extend_from_slice(&2u16.to_le_bytes()); // used_version
    p.extend_from_slice(&0u32.to_le_bytes()); // flags: server intersection
    session.write_frame(common::SETUP_CONNECTION_SUCCESS, &p).await
}

async fn reply_open_standard_success(session: &mut ServerSession) -> Result<(), String> {
    // request_id u32 + channel_id u32 + target U256 + extranonce_prefix
    // B0_32 + group_channel_id u32.
    let mut p = Vec::with_capacity(45);
    p.extend_from_slice(&1u32.to_le_bytes()); // echo request_id
    p.extend_from_slice(&7u32.to_le_bytes()); // assigned channel_id
    p.extend_from_slice(&[0xFFu8; 32]); // accept-all target (diff 1)
    p.push(0); // empty extranonce_prefix
    p.extend_from_slice(&0u32.to_le_bytes()); // group_channel_id
    session
        .write_frame(mining::OPEN_STANDARD_MINING_CHANNEL_SUCCESS, &p)
        .await
}

async fn reply_open_extended_success(session: &mut ServerSession) -> Result<(), String> {
    // request_id u32 + channel_id u32 + target U256 + extranonce_size u16
    // + extranonce_prefix B0_32 + group_channel_id u32.
    let mut p = Vec::with_capacity(50);
    p.extend_from_slice(&1u32.to_le_bytes());
    p.extend_from_slice(&13u32.to_le_bytes());
    p.extend_from_slice(&[0xFFu8; 32]);
    p.extend_from_slice(&4u16.to_le_bytes()); // extranonce_size = 4
    p.push(2); // extranonce_prefix len
    p.extend_from_slice(&[0xDE, 0xAD]);
    p.extend_from_slice(&0u32.to_le_bytes());
    session
        .write_frame(mining::OPEN_EXTENDED_MINING_CHANNEL_SUCCESS, &p)
        .await
}

async fn send_set_new_prev_hash(
    session: &mut ServerSession,
    channel_id: u32,
    job_id: u32,
    prev_hash: [u8; 32],
) -> Result<(), String> {
    // channel_id u32 + job_id u32 + prev_hash U256 + min_ntime u32 + nbits u32.
    let mut p = Vec::with_capacity(48);
    p.extend_from_slice(&channel_id.to_le_bytes());
    p.extend_from_slice(&job_id.to_le_bytes());
    p.extend_from_slice(&prev_hash);
    p.extend_from_slice(&1_730_000_000u32.to_le_bytes()); // min_ntime
    p.extend_from_slice(&0x1d00_ffffu32.to_le_bytes()); // nbits
    session.write_frame(mining::SET_NEW_PREV_HASH, &p).await
}

async fn send_new_mining_job(
    session: &mut ServerSession,
    channel_id: u32,
    job_id: u32,
    future_job: bool,
) -> Result<(), String> {
    // channel_id u32 + job_id u32 + future_job u8 + version u32 + merkle_root.
    let mut p = Vec::with_capacity(45);
    p.extend_from_slice(&channel_id.to_le_bytes());
    p.extend_from_slice(&job_id.to_le_bytes());
    p.push(u8::from(future_job));
    p.extend_from_slice(&0x2000_0000u32.to_le_bytes());
    p.extend_from_slice(&[0x55u8; 32]);
    session.write_frame(mining::NEW_MINING_JOB, &p).await
}

async fn send_new_extended_job(
    session: &mut ServerSession,
    channel_id: u32,
    job_id: u32,
    future_job: bool,
) -> Result<(), String> {
    // channel_id u32 + job_id u32 + future_job u8 + version u32 +
    // version_rolling_allowed u8 + merkle_path SEQ0_255[U256] +
    // coinbase_tx_prefix B0_64K + coinbase_tx_suffix B0_64K.
    let mut p = Vec::with_capacity(96);
    p.extend_from_slice(&channel_id.to_le_bytes());
    p.extend_from_slice(&job_id.to_le_bytes());
    p.push(u8::from(future_job));
    p.extend_from_slice(&0x2000_0000u32.to_le_bytes());
    p.push(1); // version_rolling_allowed
    p.push(2); // merkle_path count
    p.extend_from_slice(&[0x11u8; 32]);
    p.extend_from_slice(&[0x22u8; 32]);
    let prefix: [u8; 4] = [0xCA, 0xFE, 0xBA, 0xBE];
    let suffix: [u8; 4] = [0xDE, 0xAD, 0xBE, 0xEF];
    p.extend_from_slice(&(prefix.len() as u16).to_le_bytes());
    p.extend_from_slice(&prefix);
    p.extend_from_slice(&(suffix.len() as u16).to_le_bytes());
    p.extend_from_slice(&suffix);
    session.write_frame(mining::NEW_EXTENDED_MINING_JOB, &p).await
}

async fn send_set_target(
    session: &mut ServerSession,
    channel_id: u32,
    difficulty: f64,
) -> Result<(), String> {
    let mut target_le = dcentrald_stratum::work::difficulty_to_target(difficulty);
    target_le.reverse();
    let mut p = Vec::with_capacity(36);
    p.extend_from_slice(&channel_id.to_le_bytes());
    p.extend_from_slice(&target_le);
    session.write_frame(mining::SET_TARGET, &p).await
}

async fn reply_submit_success(
    session: &mut ServerSession,
    channel_id: u32,
    last_sequence_number: u32,
) -> Result<(), String> {
    // channel_id u32 + last_sequence_number u32 +
    // new_submits_accepted_count u32 + new_shares_sum u64.
    let mut p = Vec::with_capacity(20);
    p.extend_from_slice(&channel_id.to_le_bytes());
    p.extend_from_slice(&last_sequence_number.to_le_bytes());
    p.extend_from_slice(&1u32.to_le_bytes());
    p.extend_from_slice(&1u64.to_le_bytes());
    session.write_frame(mining::SUBMIT_SHARES_SUCCESS, &p).await
}

/// `SetExtranoncePrefix` (channel_id u32 + extranonce_prefix B0_32) on the
/// channel-bit extension — the SRI downstream form (bible §6).
async fn send_set_extranonce_prefix(
    session: &mut ServerSession,
    channel_id: u32,
    prefix: &[u8],
) -> Result<(), String> {
    let mut p = Vec::with_capacity(5 + prefix.len());
    p.extend_from_slice(&channel_id.to_le_bytes());
    p.push(prefix.len() as u8);
    p.extend_from_slice(prefix);
    session
        .write_frame_with_extension(EXTENSION_TYPE_CHANNEL_MSG, mining::SET_EXTRANONCE_PREFIX, &p)
        .await
}

/// `SetGroupChannel` (group_channel_id u32 + channel_ids SEQ0_255[U32],
/// u16 count on our wire per the SRI layout).
async fn send_set_group_channel(
    session: &mut ServerSession,
    group_channel_id: u32,
    channel_ids: &[u32],
) -> Result<(), String> {
    let mut p = Vec::with_capacity(6 + channel_ids.len() * 4);
    p.extend_from_slice(&group_channel_id.to_le_bytes());
    p.extend_from_slice(&(channel_ids.len() as u16).to_le_bytes());
    for id in channel_ids {
        p.extend_from_slice(&id.to_le_bytes());
    }
    session
        .write_frame_with_extension(EXTENSION_TYPE_CHANNEL_MSG, mining::SET_GROUP_CHANNEL, &p)
        .await
}

/// `CloseChannel` (channel_id u32 + reason_code STR0_255).
async fn send_close_channel(
    session: &mut ServerSession,
    channel_id: u32,
    reason_code: &str,
) -> Result<(), String> {
    let mut p = Vec::with_capacity(4 + 1 + reason_code.len());
    p.extend_from_slice(&channel_id.to_le_bytes());
    p.push(reason_code.len() as u8);
    p.extend_from_slice(reason_code.as_bytes());
    session
        .write_frame_with_extension(EXTENSION_TYPE_CHANNEL_MSG, mining::CLOSE_CHANNEL, &p)
        .await
}

/// `ChannelEndpointChanged` (channel_id u32) — common message on the
/// channel-bit extension.
async fn send_channel_endpoint_changed(
    session: &mut ServerSession,
    channel_id: u32,
) -> Result<(), String> {
    session
        .write_frame_with_extension(
            EXTENSION_TYPE_CHANNEL_MSG,
            common::CHANNEL_ENDPOINT_CHANGED,
            &channel_id.to_le_bytes(),
        )
        .await
}

/// `UpdateChannelError` (channel_id u32 + error_code STR0_255).
async fn send_update_channel_error(
    session: &mut ServerSession,
    channel_id: u32,
    error_code: &str,
) -> Result<(), String> {
    let mut p = Vec::with_capacity(4 + 1 + error_code.len());
    p.extend_from_slice(&channel_id.to_le_bytes());
    p.push(error_code.len() as u8);
    p.extend_from_slice(error_code.as_bytes());
    session
        .write_frame_with_extension(EXTENSION_TYPE_CHANNEL_MSG, mining::UPDATE_CHANNEL_ERROR, &p)
        .await
}

// ---------------------------------------------------------------------------
// Client-side harness (mirrors sv2_multi_pool.rs patterns)
// ---------------------------------------------------------------------------

fn build_sv2_config(sv2_addr: std::net::SocketAddr, extended: bool) -> StratumConfig {
    build_sv2_config_with_url(
        format!("stratum2+tcp://{}:{}", sv2_addr.ip(), sv2_addr.port()),
        extended,
    )
}

fn build_sv2_config_with_url(url: String, extended: bool) -> StratumConfig {
    StratumConfig {
        v1_policy: Default::default(),
        pool1: PoolConfig {
            url: url.clone(),
            worker: "test.miner".into(),
            password: "x".into(),
            sv2_url: Some(url),
            protocol: Some("sv2".into()),
            sv2_mining_dialect: Default::default(),
            split_bps: None,
            quota: None,
        },
        pool2: None,
        pool3: None,
        routing_mode: "failover".into(),
        split_cycle_duration_s: 1800,
        quota_rotation_min_interval_secs: 60,
        quota_dead_retry_secs: 120,
        quota_accounting: "accepted".to_string(),
        donation: DonationConfig {
            enabled: false,
            percent: 0.0,
            pool_url: String::new(),
            worker: String::new(),
            password: String::new(),
            fallback_enabled: false,
            fallback_pool_url: String::new(),
            fallback_worker: String::new(),
            fallback_password: String::new(),
            cycle_duration_s: 3600,
        },
        version_rolling: extended,
        version_rolling_mask: 0x1fff_e000,
        suggest_difficulty: None,
        hash_on_disconnect: false,
        experimental_sv2_ack: true,
        nominal_hashrate_ghs: 500.0,
        sv2_extended_channel: extended,
        protocol: Some("sv2".into()),
        // Mirrors the production defaults (same literal values as the
        // sv2_multi_pool fixture — none are exercised by these flows
        // except sv2_max_inbound_frame_bytes, which the over-cap negative
        // test relies on).
        primary_return_stability_secs: 900,
        no_notify_failover_secs: 300,
        reject_rate_failover_pct: 0,
        reject_rate_failover_min_samples: 100,
        smart_failover_enabled: false,
        smart_failover_drive: false,
        honor_fractional_difficulty: false,
        sv2_max_inbound_frame_bytes: 1_048_576,
        v1_max_inbound_line_bytes: 65_536,
    }
}

#[allow(clippy::type_complexity)]
fn spawn_client_capturing(
    config: StratumConfig,
) -> (
    mpsc::Receiver<JobTemplate>,
    mpsc::Sender<ValidShare>,
    mpsc::Receiver<StratumStatus>,
    tokio::task::JoinHandle<()>,
) {
    let (job_tx, job_rx) = mpsc::channel::<JobTemplate>(8);
    let (share_tx, share_rx) = mpsc::channel::<ValidShare>(8);
    let (status_tx, status_rx) = mpsc::channel::<StratumStatus>(256);
    let client = StratumV2Client::new(config, 500.0, job_tx, share_rx, status_tx);
    let handle = tokio::spawn(async move {
        client.run().await;
    });
    (job_rx, share_tx, status_rx, handle)
}

async fn await_status_matching<F>(
    status_rx: &mut mpsc::Receiver<StratumStatus>,
    timeout: Duration,
    label: &str,
    mut pred: F,
) -> StratumStatus
where
    F: FnMut(&StratumStatus) -> bool,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            panic!("[{}] timed out after {:?} waiting for matching status", label, timeout);
        }
        match tokio::time::timeout(remaining, status_rx.recv()).await {
            Ok(Some(status)) => {
                if pred(&status) {
                    return status;
                }
            }
            Ok(None) => panic!("[{}] status channel closed before matching status", label),
            Err(_) => panic!("[{}] timed out after {:?} waiting for matching status", label, timeout),
        }
    }
}

async fn assert_first_job(
    job_rx: &mut mpsc::Receiver<JobTemplate>,
    timeout: Duration,
    label: &str,
) -> JobTemplate {
    match tokio::time::timeout(timeout, job_rx.recv()).await {
        Ok(Some(job)) => job,
        Ok(None) => panic!("[{}] job channel closed before first JobTemplate", label),
        Err(_) => panic!("[{}] timed out after {:?} waiting for first JobTemplate", label, timeout),
    }
}

async fn assert_no_job(job_rx: &mut mpsc::Receiver<JobTemplate>, window: Duration, label: &str) {
    match tokio::time::timeout(window, job_rx.recv()).await {
        Ok(Some(_job)) => panic!("[{}] expected NO job but a JobTemplate was delivered", label),
        Ok(None) => { /* client task ended without a job — fine */ }
        Err(_) => { /* timed out with no job — the expected outcome */ }
    }
}

fn test_share(job: &JobTemplate, nonce_hex: &str) -> ValidShare {
    ValidShare {
        work_generation: job.work_generation,
        pool_target_difficulty: 1.0,
        worker_name: "test.miner".into(),
        job_id: job.job_id.clone(),
        extranonce2: "00".repeat(job.extranonce2_size as usize),
        ntime: "6710a000".into(),
        nonce: nonce_hex.into(),
        version_bits: None,
        version: 0x2000_0000,
        achieved_difficulty: None,
    }
}

// ===========================================================================
// A. Positive lifecycle — wire-level conformance
// ===========================================================================

/// **A1 — Standard-channel setup + open: exact wire layout (bible §5).**
///
/// The strict counterparty validates EVERY field of the client's
/// `SetupConnection` and `OpenStandardMiningChannel` at the byte level:
/// extension types, protocol/version window, exact feature flags, the
/// loopback endpoint pair, identity strings, request id, worker identity,
/// f32 hashrate and the 32-byte max_target — plus the no-trailing-bytes
/// law on both payloads. Then it completes the lifecycle to a JobTemplate
/// and asserts the channel stays quiet afterwards (no spontaneous frames).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conformance_standard_channel_setup_and_open_wire_layout() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let pool = spawn_scripted(|listener| async move {
        let mut s = handshake_plain(&listener, "A1").await;
        let port = listener.local_addr().map(|a| a.port()).map_err(|e| e.to_string())?;

        let setup = read_bounded(&mut s, 10, "SetupConnection").await?;
        validate_setup_connection(&setup, port, 0b001)?;
        reply_setup_success(&mut s).await?;

        let open = read_bounded(&mut s, 10, "OpenStandardMiningChannel").await?;
        validate_open_standard(&open)?;
        reply_open_standard_success(&mut s).await?;

        send_set_new_prev_hash(&mut s, 7, 101, [0x42u8; 32]).await?;
        send_new_mining_job(&mut s, 7, 101, false).await?;

        assert_quiet(&mut s, 600, "post-first-job").await?;
        Ok("A1: SetupConnection + OpenStandardMiningChannel layouts conform; job 101 delivered"
            .to_string())
    })
    .await;

    let config = build_sv2_config(pool.addr, false);
    let (mut job_rx, _share_tx, _status_rx, client) = spawn_client_capturing(config);

    let job = assert_first_job(&mut job_rx, Duration::from_secs(15), "A1").await;
    assert_eq!(job.job_id, "101", "A1: template must carry the pool job id");
    assert_eq!(job.version, 0x2000_0000, "A1: template version");

    pool.await_verdict(Duration::from_secs(20), "A1").await;
    client.abort();
}

/// **A2 — Extended-channel open layout + channel-bit inbound tolerance.**
///
/// Validates `OpenExtendedMiningChannel` (44-byte layout, flags 0b100,
/// `min_extranonce_size` tail). The pool then delivers `SetNewPrevHash` +
/// `NewExtendedMiningJob` with `extension_type = 0x8000` (the SV2
/// channel-message bit SRI pools set on channel-bound downstream frames)
/// — proving the client tolerates the bit, not just the bare 0x0000 form
/// the built-in mocks always send.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conformance_extended_channel_open_wire_layout_and_channel_bit_inbound() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let pool = spawn_scripted(|listener| async move {
        let mut s = handshake_plain(&listener, "A2").await;
        let port = listener.local_addr().map(|a| a.port()).map_err(|e| e.to_string())?;

        let setup = read_bounded(&mut s, 10, "SetupConnection").await?;
        validate_setup_connection(&setup, port, 0b100)?;
        reply_setup_success(&mut s).await?;

        let open = read_bounded(&mut s, 10, "OpenExtendedMiningChannel").await?;
        validate_open_extended(&open, 4)?;
        reply_open_extended_success(&mut s).await?;

        // Channel-bound downstream frames WITH the 0x8000 bit set.
        let mut ph = Vec::with_capacity(48);
        ph.extend_from_slice(&13u32.to_le_bytes());
        ph.extend_from_slice(&202u32.to_le_bytes());
        ph.extend_from_slice(&[0x99u8; 32]);
        ph.extend_from_slice(&1_730_001_000u32.to_le_bytes());
        ph.extend_from_slice(&0x1d00_ffffu32.to_le_bytes());
        s.write_frame_with_extension(EXTENSION_TYPE_CHANNEL_MSG, mining::SET_NEW_PREV_HASH, &ph)
            .await?;
        // NewExtendedMiningJob with the bit set, built inline.
        let mut job = Vec::with_capacity(96);
        job.extend_from_slice(&13u32.to_le_bytes());
        job.extend_from_slice(&202u32.to_le_bytes());
        job.push(0); // future_job = false
        job.extend_from_slice(&0x2000_0000u32.to_le_bytes());
        job.push(1); // version_rolling_allowed
        job.push(2); // merkle_path count
        job.extend_from_slice(&[0x11u8; 32]);
        job.extend_from_slice(&[0x22u8; 32]);
        let prefix: [u8; 4] = [0xCA, 0xFE, 0xBA, 0xBE];
        let suffix: [u8; 4] = [0xDE, 0xAD, 0xBE, 0xEF];
        job.extend_from_slice(&(prefix.len() as u16).to_le_bytes());
        job.extend_from_slice(&prefix);
        job.extend_from_slice(&(suffix.len() as u16).to_le_bytes());
        job.extend_from_slice(&suffix);
        s.write_frame_with_extension(EXTENSION_TYPE_CHANNEL_MSG, mining::NEW_EXTENDED_MINING_JOB, &job)
            .await?;

        assert_quiet(&mut s, 600, "post-first-job").await?;
        Ok("A2: OpenExtendedMiningChannel conforms; 0x8000-bit inbound frames accepted".to_string())
    })
    .await;

    let config = build_sv2_config(pool.addr, true);
    let (mut job_rx, _share_tx, _status_rx, client) = spawn_client_capturing(config);

    let job = assert_first_job(&mut job_rx, Duration::from_secs(15), "A2").await;
    assert_eq!(job.job_id, "202", "A2: extended job id");
    assert_eq!(job.version, 0x2000_0000, "A2: template version");

    pool.await_verdict(Duration::from_secs(20), "A2").await;
    client.abort();
}

/// **A3 — `future_job=true` is held until `SetNewPrevHash` (bible §6).**
///
/// Spec ordering: a future job is NOT mining work yet — it only becomes a
/// JobTemplate when its `SetNewPrevHash` lands (V2's clean-jobs
/// equivalent). The counterparty sends the future job first, waits 1200 ms,
/// then the prevhash. The test asserts NO template appears inside an 800 ms
/// window that ends before the prevhash, and that the eventual template
/// carries the matched job id.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conformance_future_job_held_until_set_new_prev_hash() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let pool = spawn_scripted(|listener| async move {
        let mut s = handshake_plain(&listener, "A3").await;
        let port = listener.local_addr().map(|a| a.port()).map_err(|e| e.to_string())?;

        let setup = read_bounded(&mut s, 10, "SetupConnection").await?;
        validate_setup_connection(&setup, port, 0b001)?;
        reply_setup_success(&mut s).await?;
        let open = read_bounded(&mut s, 10, "OpenStandardMiningChannel").await?;
        validate_open_standard(&open)?;
        reply_open_standard_success(&mut s).await?;

        // Future job FIRST — no prevhash yet.
        send_new_mining_job(&mut s, 7, 155, true).await?;
        // Hold the prevhash long enough that the test's no-job window
        // (800 ms, below) closes strictly before this fires.
        tokio::time::sleep(Duration::from_millis(1200)).await;
        send_set_new_prev_hash(&mut s, 7, 155, [0x42u8; 32]).await?;

        assert_quiet(&mut s, 600, "post-prevhash").await?;
        Ok("A3: future job held until SetNewPrevHash matched job_id 155".to_string())
    })
    .await;

    let config = build_sv2_config(pool.addr, false);
    let (mut job_rx, _share_tx, _status_rx, client) = spawn_client_capturing(config);

    // No template may exist while only the future job has arrived.
    assert_no_job(&mut job_rx, Duration::from_millis(800), "A3-pre-prevhash").await;
    let job = assert_first_job(&mut job_rx, Duration::from_secs(15), "A3").await;
    assert_eq!(job.job_id, "155", "A3: template must be the future job activated by prevhash");

    pool.await_verdict(Duration::from_secs(20), "A3").await;
    client.abort();
}

/// **A4 — `SubmitSharesStandard` exact layout + per-channel sequence
/// monotonicity (bible §6: "sequence numbers are per-channel monotonic").**
///
/// Two shares are pushed. The counterparty asserts both frames ride the
/// 0x8000 channel bit, are exactly 24 bytes, echo the assigned channel id,
/// reference job 101, carry the exact nonce/ntime/version submitted, and
/// that the sequence number advances 1 → 2. Both `SubmitSharesSuccess`
/// replies must surface as `ShareAccepted` client-side.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conformance_submit_shares_standard_layout_and_sequence_monotonicity() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let pool = spawn_scripted(|listener| async move {
        let mut s = handshake_plain(&listener, "A4").await;
        let port = listener.local_addr().map(|a| a.port()).map_err(|e| e.to_string())?;
        let setup = read_bounded(&mut s, 10, "SetupConnection").await?;
        validate_setup_connection(&setup, port, 0b001)?;
        reply_setup_success(&mut s).await?;
        let open = read_bounded(&mut s, 10, "OpenStandardMiningChannel").await?;
        validate_open_standard(&open)?;
        reply_open_standard_success(&mut s).await?;
        send_set_new_prev_hash(&mut s, 7, 101, [0x42u8; 32]).await?;
        send_new_mining_job(&mut s, 7, 101, false).await?;

        for (want_seq, want_nonce) in [(1u32, 0xDEAD_BEEFu32), (2u32, 0xC0DE_BABEu32)] {
            let share = read_bounded(&mut s, 10, "SubmitSharesStandard").await?;
            if share.header.extension_type != EXTENSION_TYPE_CHANNEL_MSG {
                return Err(format!(
                    "SubmitSharesStandard extension_type 0x{:04x} != 0x8000 (channel bit)",
                    share.header.extension_type
                ));
            }
            if share.header.msg_type != mining::SUBMIT_SHARES_STANDARD {
                return Err(format!(
                    "share msg_type 0x{:02x} != SubmitSharesStandard(0x1a)",
                    share.header.msg_type
                ));
            }
            let mut c = Cursor::new("SubmitSharesStandard", &share.payload);
            let channel_id = c.u32le("channel_id")?;
            let sequence_number = c.u32le("sequence_number")?;
            let job_id = c.u32le("job_id")?;
            let nonce = c.u32le("nonce")?;
            let ntime = c.u32le("ntime")?;
            let version = c.u32le("version")?;
            c.done()?;
            if channel_id != 7 {
                return Err(format!("channel_id {} != assigned 7", channel_id));
            }
            if sequence_number != want_seq {
                return Err(format!(
                    "sequence_number {} != {} (per-channel monotonic +1)",
                    sequence_number, want_seq
                ));
            }
            if job_id != 101 {
                return Err(format!("job_id {} != 101", job_id));
            }
            if nonce != want_nonce {
                return Err(format!("nonce 0x{:08x} != 0x{:08x}", nonce, want_nonce));
            }
            if ntime != 0x6710_a000 {
                return Err(format!("ntime 0x{:08x} != 0x6710a000", ntime));
            }
            if version != 0x2000_0000 {
                return Err(format!("version 0x{:08x} != 0x20000000", version));
            }
            reply_submit_success(&mut s, channel_id, sequence_number).await?;
        }
        Ok("A4: two SubmitSharesStandard frames conform; sequence 1→2 monotonic".to_string())
    })
    .await;

    let config = build_sv2_config(pool.addr, false);
    let (mut job_rx, share_tx, mut status_rx, client) = spawn_client_capturing(config);

    let job = assert_first_job(&mut job_rx, Duration::from_secs(15), "A4").await;
    assert_eq!(job.job_id, "101");

    share_tx.send(test_share(&job, "deadbeef")).await.expect("share 1 send");
    share_tx.send(test_share(&job, "c0debabe")).await.expect("share 2 send");

    for i in 0..2 {
        let accepted = await_status_matching(
            &mut status_rx,
            Duration::from_secs(10),
            "A4",
            |s| matches!(s, StratumStatus::ShareAccepted { .. }),
        )
        .await;
        assert!(
            matches!(accepted, StratumStatus::ShareAccepted { .. }),
            "A4: share {} must surface as ShareAccepted",
            i + 1
        );
    }

    pool.await_verdict(Duration::from_secs(20), "A4").await;
    client.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_status_consumer_does_not_accumulate_timeouts_per_ack_batch() {
    let (authority_sk, authority_pk) = mock_authority_keypair(0x5a);
    let (next_job_sent, next_job_written) = oneshot::channel();
    let pool = spawn_scripted(move |listener| async move {
        let mut session = handshake_signed(&listener, authority_sk, "ACK status budget").await;
        let port = listener
            .local_addr()
            .map_err(|error| error.to_string())?
            .port();
        validate_setup_connection(&read_bounded(&mut session, 10, "setup").await?, port, 0b001)?;
        reply_setup_success(&mut session).await?;
        validate_open_standard(&read_bounded(&mut session, 10, "open").await?)?;
        reply_open_standard_success(&mut session).await?;
        send_set_new_prev_hash(&mut session, 7, 101, [0x42; 32]).await?;
        send_new_mining_job(&mut session, 7, 101, false).await?;

        let mut next_job_sent = Some(next_job_sent);
        for sequence in 1u32..=4 {
            let share = read_bounded(&mut session, 12, "accepted submit").await?;
            assert_eq!(share.header.msg_type, mining::SUBMIT_SHARES_STANDARD);
            let mut fields = Cursor::new("accepted submit", &share.payload);
            assert_eq!(fields.u32le("channel_id")?, 7);
            assert_eq!(fields.u32le("sequence")?, sequence);
            assert_eq!(
                fields.u32le("job_id")?,
                if sequence == 4 { 102 } else { 101 }
            );
            assert_eq!(fields.u32le("nonce")?, sequence);
            fields.u32le("ntime")?;
            fields.u32le("version")?;
            fields.done()?;
            if sequence == 3 {
                let mut ack = Vec::with_capacity(20);
                ack.extend_from_slice(&7u32.to_le_bytes());
                ack.extend_from_slice(&sequence.to_le_bytes());
                ack.extend_from_slice(&3u32.to_le_bytes());
                ack.extend_from_slice(&3u64.to_le_bytes());
                session
                    .write_frame(mining::SUBMIT_SHARES_SUCCESS, &ack)
                    .await?;
                send_new_mining_job(&mut session, 7, 102, false).await?;
                next_job_sent
                    .take()
                    .unwrap()
                    .send(std::time::Instant::now())
                    .map_err(|_| "job timing receiver dropped".to_string())?;
            }
        }
        reply_submit_success(&mut session, 7, 4).await?;
        Ok("all four submissions completed on one authenticated session".into())
    })
    .await;

    let url = authority_pinned_url("127.0.0.1", pool.addr.port(), &authority_pk);
    let (jobs, mut job_rx) = mpsc::channel(8);
    let (shares, share_rx) = mpsc::channel(8);
    let (status, mut status_rx) = mpsc::channel(1);
    let reserved_status = status.clone();
    let client = StratumV2Client::new(
        build_sv2_config_with_url(url, false),
        500.0,
        jobs,
        share_rx,
        status,
    );
    let client_task = tokio::spawn(client.run());

    await_status_matching(
        &mut status_rx,
        Duration::from_secs(10),
        "initial Mining status",
        |event| matches!(event, StratumStatus::StateChanged(StratumState::Mining)),
    )
    .await;
    let first = assert_first_job(&mut job_rx, Duration::from_secs(5), "before pressure").await;
    assert_eq!(first.job_id, "101");
    let local_consumer_stalled =
        tokio::time::timeout(Duration::from_secs(2), reserved_status.reserve())
            .await
            .unwrap()
            .unwrap();
    for sequence in 1..=3 {
        shares
            .send(test_share(&first, &format!("{sequence:08x}")))
            .await
            .unwrap();
    }
    let job_written_at = tokio::time::timeout(Duration::from_secs(5), next_job_written)
        .await
        .unwrap()
        .unwrap();
    let next = assert_first_job(
        &mut job_rx,
        Duration::from_secs(7),
        "job behind accepted batch",
    )
    .await;
    eprintln!(
        "same-session JobTemplate 102 delivered {} ms after upstream write",
        job_written_at.elapsed().as_millis()
    );
    assert_eq!(next.job_id, "102");
    drop(local_consumer_stalled);
    shares.send(test_share(&next, "00000004")).await.unwrap();
    let accepted = await_status_matching(
        &mut status_rx,
        Duration::from_secs(5),
        "fourth acceptance",
        |event| matches!(event, StratumStatus::ShareAccepted { .. }),
    )
    .await;
    assert!(matches!(accepted, StratumStatus::ShareAccepted { job_id, .. } if job_id == "102"));
    let rolling = await_status_matching(
        &mut status_rx,
        Duration::from_secs(5),
        "whole rolling count",
        |event| matches!(event, StratumStatus::RollingAcceptanceUpdated { .. }),
    )
    .await;
    assert!(matches!(
        rolling,
        StratumStatus::RollingAcceptanceUpdated {
            accepted: 4,
            total: 4,
            ..
        }
    ));
    pool.await_verdict(Duration::from_secs(5), "ACK status budget")
        .await;
    client_task.abort();
    let _ = client_task.await;
}

/// **A5 — `SubmitSharesExtended` layout round-trips the extranonce.**
///
/// Extended channels submit `SubmitSharesExtended` (0x1b): the standard
/// 24-byte prefix + 1 length byte + extranonce bytes. With the pool's
/// `extranonce_size=4`, parallel logical consumers allocate distinct coinbases.
/// The second consumer's exact four bytes must be reflected on the wire.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conformance_submit_shares_extended_layout_roundtrips_extranonce() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let pool = spawn_scripted(|listener| async move {
        let mut s = handshake_plain(&listener, "A5").await;
        let port = listener.local_addr().map(|a| a.port()).map_err(|e| e.to_string())?;
        let setup = read_bounded(&mut s, 10, "SetupConnection").await?;
        validate_setup_connection(&setup, port, 0b100)?;
        reply_setup_success(&mut s).await?;
        let open = read_bounded(&mut s, 10, "OpenExtendedMiningChannel").await?;
        validate_open_extended(&open, 4)?;
        reply_open_extended_success(&mut s).await?;
        send_set_new_prev_hash(&mut s, 13, 202, [0x99u8; 32]).await?;
        send_new_extended_job(&mut s, 13, 202, false).await?;

        let share = read_bounded(&mut s, 10, "SubmitSharesExtended").await?;
        if share.header.extension_type != EXTENSION_TYPE_CHANNEL_MSG {
            return Err(format!(
                "SubmitSharesExtended extension_type 0x{:04x} != 0x8000",
                share.header.extension_type
            ));
        }
        if share.header.msg_type != mining::SUBMIT_SHARES_EXTENDED {
            return Err(format!(
                "share msg_type 0x{:02x} != SubmitSharesExtended(0x1b)",
                share.header.msg_type
            ));
        }
        let mut c = Cursor::new("SubmitSharesExtended", &share.payload);
        let channel_id = c.u32le("channel_id")?;
        let sequence_number = c.u32le("sequence_number")?;
        let job_id = c.u32le("job_id")?;
        let nonce = c.u32le("nonce")?;
        let _ntime = c.u32le("ntime")?;
        let _version = c.u32le("version")?;
        let extranonce = c.b0_255("extranonce")?;
        c.done()?;
        if channel_id != 13 {
            return Err(format!("channel_id {} != assigned 13", channel_id));
        }
        if sequence_number != 1 {
            return Err(format!("sequence_number {} != 1", sequence_number));
        }
        if job_id != 202 {
            return Err(format!("job_id {} != 202", job_id));
        }
        if nonce != 0xBAAD_F00D {
            return Err(format!("nonce 0x{:08x} != 0xbaadf00d", nonce));
        }
        if extranonce != [1, 0, 0, 0] {
            return Err(format!("wire extranonce {extranonce:02x?} differs from dispatched work"));
        }
        reply_submit_success(&mut s, channel_id, sequence_number).await?;
        Ok("A5: SubmitSharesExtended layout + extranonce round-trip conform".to_string())
    })
    .await;

    let config = build_sv2_config(pool.addr, true);
    let (mut job_rx, share_tx, mut status_rx, client) = spawn_client_capturing(config);

    let job = assert_first_job(&mut job_rx, Duration::from_secs(15), "A5").await;
    assert_eq!(job.job_id, "202");

    let first = dcentrald_stratum::work::WorkBuilder::new().next_work(&job).unwrap();
    let second = dcentrald_stratum::work::WorkBuilder::new().next_work(&job).unwrap();
    assert_ne!(first.merkle_root, second.merkle_root);
    assert_ne!(first.extranonce2, second.extranonce2);
    let mut share = test_share(&job, "baadf00d");
    share.extranonce2 = second.extranonce2;
    share_tx.send(share).await.expect("share send");

    let accepted = await_status_matching(
        &mut status_rx,
        Duration::from_secs(10),
        "A5",
        |s| matches!(s, StratumStatus::ShareAccepted { .. }),
    )
    .await;
    assert!(matches!(accepted, StratumStatus::ShareAccepted { .. }));

    pool.await_verdict(Duration::from_secs(20), "A5").await;
    client.abort();
}

/// **A6 — mid-session difficulty transition (`SetTarget`, bible §6.3).**
///
/// `SetTarget` carries the full 256-bit target (NOT a difficulty number).
/// While the channel is already mining, the pool lowers the difficulty to
/// 64; the client must surface `DifficultyChanged`, and a share submitted
/// under the new target must still be accepted — proving the transition
/// does not stall the share path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conformance_set_target_difficulty_transition_then_share_accepted() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let pool = spawn_scripted(|listener| async move {
        let mut s = handshake_plain(&listener, "A6").await;
        let port = listener.local_addr().map(|a| a.port()).map_err(|e| e.to_string())?;
        let setup = read_bounded(&mut s, 10, "SetupConnection").await?;
        validate_setup_connection(&setup, port, 0b001)?;
        reply_setup_success(&mut s).await?;
        let open = read_bounded(&mut s, 10, "OpenStandardMiningChannel").await?;
        validate_open_standard(&open)?;
        reply_open_standard_success(&mut s).await?;
        send_set_new_prev_hash(&mut s, 7, 101, [0x42u8; 32]).await?;
        send_new_mining_job(&mut s, 7, 101, false).await?;

        // Mid-session transition to difficulty 64 (target form on the wire).
        send_set_target(&mut s, 7, 64.0).await?;

        let share = read_bounded(&mut s, 10, "post-SetTarget share").await?;
        if share.header.msg_type != mining::SUBMIT_SHARES_STANDARD {
            return Err(format!(
                "post-SetTarget share msg_type 0x{:02x} != 0x1a",
                share.header.msg_type
            ));
        }
        let mut c = Cursor::new("SubmitSharesStandard(post-SetTarget)", &share.payload);
        let channel_id = c.u32le("channel_id")?;
        let seq = c.u32le("sequence_number")?;
        let job_id = c.u32le("job_id")?;
        let _nonce = c.u32le("nonce")?;
        let _ntime = c.u32le("ntime")?;
        let _version = c.u32le("version")?;
        c.done()?;
        if channel_id != 7 {
            return Err(format!("channel_id {} != 7", channel_id));
        }
        if job_id != 101 {
            return Err(format!("post-SetTarget share job_id {} != 101", job_id));
        }
        reply_submit_success(&mut s, channel_id, seq).await?;
        Ok("A6: SetTarget transition survived; post-transition share accepted".to_string())
    })
    .await;

    let config = build_sv2_config(pool.addr, false);
    let (mut job_rx, share_tx, mut status_rx, client) = spawn_client_capturing(config);

    let job = assert_first_job(&mut job_rx, Duration::from_secs(15), "A6").await;

    // The pool sends SetTarget immediately after the job; wait for the
    // client to surface the transition BEFORE pushing the share.
    let changed = await_status_matching(
        &mut status_rx,
        Duration::from_secs(10),
        "A6",
        |s| matches!(s, StratumStatus::DifficultyChanged(d) if (50.0..=80.0).contains(d)),
    )
    .await;
    match changed {
        StratumStatus::DifficultyChanged(d) => {
            assert!((50.0..=80.0).contains(&d), "A6: transitioned difficulty {} not ~64", d);
        }
        other => panic!("A6: expected DifficultyChanged, got {:?}", other),
    }

    share_tx.send(test_share(&job, "deadbeef")).await.expect("share send");

    // Counterparty verdict first — if the strict validation rejected the
    // submitted share, its error names the field, and the status await
    // below would otherwise mask it behind a generic timeout.
    pool.await_verdict(Duration::from_secs(20), "A6").await;

    let accepted = await_status_matching(
        &mut status_rx,
        Duration::from_secs(10),
        "A6",
        |s| matches!(s, StratumStatus::ShareAccepted { .. }),
    )
    .await;
    assert!(matches!(accepted, StratumStatus::ShareAccepted { .. }));

    client.abort();
}

/// **A7 — `SetCustomMiningJob` FULL wire layout (JD Coinbase-only).**
///
/// The built-in mock decodes only the first 9 bytes (channel/request/
/// token). The strict counterparty validates ALL THIRTEEN fields of the
/// layout emitted by `SetCustomMiningJob::to_bytes` — channel_id,
/// request_id, mining_job_token B0_255, version, prev_hash, min_ntime,
/// nbits, coinbase_tx_version, coinbase_prefix B0_255,
/// coinbase_tx_input_nsequence, coinbase_tx_outputs B0_64K, locktime,
/// merkle_path SEQ0_255[U256] — and cross-checks them against the mock
/// TP's template 7 (version/prev_hash/nbits/prefix/merkle) and the JDS
/// token grant set. Token membership is asserted by the test body against
/// the JDS grant log the script reports back.
#[cfg(feature = "jd")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conformance_set_custom_mining_job_full_wire_layout() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    // Mock TP + JDS (real persistent JD session drives the candidate).
    let mut jd = MockJdServer::spawn()
        .await
        .expect("mock JD endpoints failed to bind");

    let jd_config = dcentrald_stratum::v2::jd::JdConfig {
        enabled: true,
        mode: dcentrald_stratum::v2::jd::JdMode::CoinbaseOnly,
        template_provider_url: format!("sv2+tcp://{}", jd.tp_addr),
        job_declarator_url: format!("sv2+tcp://{}", jd.jds_addr),
        ..Default::default()
    };
    let (jd_status_tx, jd_status_rx) =
        tokio::sync::watch::channel(dcentrald_stratum::v2::jd::JdStatus::default());
    let jd_supervisor = tokio::spawn(async move {
        dcentrald_stratum::v2::jd::JdClient::new(jd_config)
            .run_persistent_session(jd_status_tx)
            .await;
    });
    let mut jd_ready_rx = jd_status_rx.clone();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        if tokio::time::Instant::now() >= deadline {
            panic!("[A7] JD persistent session never published a candidate");
        }
        if jd_ready_rx.borrow_and_update().custom_job_candidate_ready {
            break;
        }
        if jd_ready_rx.changed().await.is_err() {
            panic!("[A7] JD status watch closed before candidate ready");
        }
    }

    let mut pool = spawn_scripted(|listener| async move {
        let mut s = handshake_plain(&listener, "A7").await;
        let port = listener.local_addr().map(|a| a.port()).map_err(|e| e.to_string())?;
        let setup = read_bounded(&mut s, 10, "SetupConnection").await?;
        validate_setup_connection(&setup, port, 0b110)?;
        reply_setup_success(&mut s).await?;
        let open = read_bounded(&mut s, 10, "OpenExtendedMiningChannel").await?;
        validate_open_extended(&open, 0)?;
        reply_open_extended_success(&mut s).await?;
        send_set_new_prev_hash(&mut s, 13, 202, [0x99u8; 32]).await?;
        send_new_extended_job(&mut s, 13, 202, false).await?;
        // Second declaration trigger, mirroring the S9-lite flow.
        send_set_target(&mut s, 13, 256.0).await?;

        let scm = read_bounded(&mut s, 15, "SetCustomMiningJob").await?;
        if scm.header.msg_type != mining::SET_CUSTOM_MINING_JOB {
            return Err(format!(
                "expected SetCustomMiningJob(0x22), got 0x{:02x}",
                scm.header.msg_type
            ));
        }
        if scm.header.extension_type != EXTENSION_TYPE_CHANNEL_MSG {
            return Err(format!(
                "SetCustomMiningJob extension_type 0x{:04x} != 0x8000",
                scm.header.extension_type
            ));
        }
        let mut c = Cursor::new("SetCustomMiningJob", &scm.payload);
        let channel_id = c.u32le("channel_id")?;
        let request_id = c.u32le("request_id")?;
        let token = c.b0_255("mining_job_token")?;
        let version = c.u32le("version")?;
        let prev_hash = c.u256("prev_hash")?;
        let min_ntime = c.u32le("min_ntime")?;
        let nbits = c.u32le("nbits")?;
        let cb_version = c.u32le("coinbase_tx_version")?;
        let cb_prefix = c.b0_255("coinbase_prefix")?;
        let cb_nsequence = c.u32le("coinbase_tx_input_nsequence")?;
        let cb_outputs = c.b0_64k("coinbase_tx_outputs")?;
        let cb_locktime = c.u32le("coinbase_tx_locktime")?;
        let merkle_count = c.u8("merkle_path_count")?;
        let mut merkle_path = Vec::with_capacity(merkle_count as usize);
        for _ in 0..merkle_count {
            merkle_path.push(c.u256("merkle_path[i]")?);
        }
        c.done()?;

        // Structural + template-consistency assertions (TP template 7).
        if channel_id != 13 {
            return Err(format!("channel_id {} != extended channel 13", channel_id));
        }
        if request_id == 0 {
            return Err("request_id must be nonzero".to_string());
        }
        if version != 0x2000_0000 {
            return Err(format!("version 0x{:08x} != TP template 0x20000000", version));
        }
        if prev_hash != [0x77u8; 32] {
            return Err("prev_hash != TP SetNewPrevHash [0x77; 32]".to_string());
        }
        if nbits != 0x1d00_ffff {
            return Err(format!("nbits 0x{:08x} != TP 0x1d00ffff", nbits));
        }
        if min_ntime < 1_700_000_000 {
            return Err(format!("min_ntime {} implausibly old", min_ntime));
        }
        if cb_version != 2 {
            return Err(format!("coinbase_tx_version {} != TP 2", cb_version));
        }
        if cb_prefix != vec![0x02, 0, 0, 0, 0, 0, 0, 0] {
            return Err(format!(
                "coinbase_prefix {:02x?} != TP [02 00*7]",
                cb_prefix
            ));
        }
        if cb_nsequence != 0xFFFF_FFFF {
            return Err(format!("nsequence 0x{:08x} != 0xffffffff", cb_nsequence));
        }
        // JDS grant shape, Coinbase-only mode: CompactSize(2 outputs) —
        // output[0] is the JDS-granted pool payout with its value REWRITTEN
        // to the TP's coinbase_value_remaining (3_125_000_000) and the
        // granted len-1 OP_TRUE script; output[1] is the client-appended
        // zero-value placeholder for its own coinbase claim.
        if cb_outputs.len() != 20 || cb_outputs[0] != 2 {
            return Err(format!(
                "coinbase_tx_outputs {:02x?} != 2-output blob (count + out0[u64+01+51] + out1[u64+00])",
                cb_outputs
            ));
        }
        let value = u64::from_le_bytes([
            cb_outputs[1], cb_outputs[2], cb_outputs[3], cb_outputs[4],
            cb_outputs[5], cb_outputs[6], cb_outputs[7], cb_outputs[8],
        ]);
        if value != 3_125_000_000 {
            return Err(format!(
                "coinbase output[0] value {} != TP coinbase_value_remaining 3125000000",
                value
            ));
        }
        if cb_outputs[9] != 1 || cb_outputs[10] != 0x51 {
            return Err("coinbase output[0] script != len-1 OP_TRUE".to_string());
        }
        if cb_outputs[11..19] != [0u8; 8] || cb_outputs[19] != 0 {
            return Err("coinbase output[1] != zero-value empty-script placeholder".to_string());
        }
        if cb_locktime != 0 {
            return Err(format!("locktime {} != TP 0", cb_locktime));
        }
        if merkle_count != 1 || merkle_path[0] != [0x33u8; 32] {
            return Err("merkle_path != TP single [0x33; 32]".to_string());
        }

        // Accept as pool job 301.
        let mut ok = Vec::with_capacity(12);
        ok.extend_from_slice(&channel_id.to_le_bytes());
        ok.extend_from_slice(&request_id.to_le_bytes());
        ok.extend_from_slice(&301u32.to_le_bytes());
        s.write_frame(mining::SET_CUSTOM_MINING_JOB_SUCCESS, &ok)
            .await?;

        // The share on the custom job must be an extended submit for 301.
        let share = read_bounded(&mut s, 15, "custom-job share").await?;
        if share.header.msg_type != mining::SUBMIT_SHARES_EXTENDED {
            return Err(format!(
                "custom-job share msg_type 0x{:02x} != 0x1b",
                share.header.msg_type
            ));
        }
        let mut c2 = Cursor::new("SubmitSharesExtended(custom)", &share.payload);
        let sh_channel = c2.u32le("channel_id")?;
        let sh_seq = c2.u32le("sequence_number")?;
        let sh_job = c2.u32le("job_id")?;
        c2.u32le("nonce")?;
        c2.u32le("ntime")?;
        c2.u32le("version")?;
        let sh_extranonce = c2.b0_255("extranonce")?;
        c2.done()?;
        if sh_channel != 13 || sh_job != 301 {
            return Err(format!(
                "custom-job share (channel {}, job {}) != (13, 301)",
                sh_channel, sh_job
            ));
        }
        if sh_extranonce.len() != 4 {
            return Err(format!(
                "custom-job share extranonce len {} != 4 (channel extranonce_size)",
                sh_extranonce.len()
            ));
        }
        reply_submit_success(&mut s, sh_channel, sh_seq).await?;

        // Report the token so the test can assert JDS-grant membership.
        Ok(format!("TOKEN:{}", String::from_utf8_lossy(&token)))
    })
    .await;

    let config = build_sv2_config(pool.addr, true);
    let (job_tx, job_rx) = mpsc::channel::<JobTemplate>(8);
    let (share_tx, share_rx) = mpsc::channel::<ValidShare>(8);
    let (status_tx, mut status_rx) = mpsc::channel::<StratumStatus>(256);
    let client = StratumV2Client::new(config, 500.0, job_tx, share_rx, status_tx)
        .with_job_declaration_status_rx(jd_status_rx);
    let client_handle = tokio::spawn(async move {
        client.run().await;
    });
    let mut job_rx = job_rx;

    // First pool-issued job (202) then the injected custom job (301).
    let job1 = assert_first_job(&mut job_rx, Duration::from_secs(15), "A7").await;
    assert_eq!(job1.job_id, "202");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let custom_job = loop {
        if tokio::time::Instant::now() >= deadline {
            panic!(
                "[A7] custom job 301 never injected ({})",
                pool.try_verdict()
            );
        }
        match tokio::time::timeout(
            deadline.saturating_duration_since(tokio::time::Instant::now()),
            job_rx.recv(),
        )
        .await
        {
            Ok(Some(j)) if j.job_id == "301" => break j,
            Ok(Some(_)) => continue,
            Ok(None) => panic!("[A7] job channel closed before custom job injection ({})", pool.try_verdict()),
            Err(_) => panic!("[A7] timed out waiting for custom job 301 ({})", pool.try_verdict()),
        }
    };

    share_tx.send(test_share(&custom_job, "c0debabe")).await.expect("share send");

    let verdict = pool.await_verdict(Duration::from_secs(30), "A7").await;

    // Token provenance: the wire token must be one the mock JDS granted.
    let wire_token = verdict
        .strip_prefix("TOKEN:")
        .unwrap_or_else(|| panic!("[A7] counterparty verdict missing token: {}", verdict))
        .to_string();
    let mut granted = Vec::new();
    while let Ok((_, token)) = jd.grants_rx.try_recv() {
        granted.push(String::from_utf8_lossy(&token).to_string());
    }
    assert!(
        granted.contains(&wire_token),
        "[A7] SetCustomMiningJob token {:?} was never granted by the JDS (grants: {:?})",
        wire_token,
        granted
    );

    let accepted = await_status_matching(
        &mut status_rx,
        Duration::from_secs(10),
        "A7",
        |s| matches!(s, StratumStatus::ShareAccepted { .. }),
    )
    .await;
    assert!(matches!(accepted, StratumStatus::ShareAccepted { .. }));

    client_handle.abort();
    jd_supervisor.abort();
}

// ===========================================================================
// B. Authority-key pinning — signed certificates (SV2 spec §4.5.2)
// ===========================================================================

/// **B1 — pinned-authority positive control (BIP340-signed certificate).**
///
/// The SV2 URL pins authority key A (base58check path, spec §4.1); the
/// counterparty's `SIGNATURE_NOISE_MESSAGE` is really signed with A and
/// commits to the server static key. The client MUST accept the
/// certificate, complete the handshake, and mine — proving refusal in B2
/// is caused by the WRONG KEY, not by a broken signed-cert path.
///
/// This is also the regression test for the killed-lane WIP bug where the
/// server signed the authority key's own x-only instead of the server
/// static key's x-only (which would fail every pinned-key session).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conformance_pinned_authority_positive_control_signed_handshake() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let (authority_sk, authority_pk) = mock_authority_keypair(0x5A);

    let pool = spawn_scripted(move |listener| async move {
        let mut s = handshake_signed(&listener, authority_sk, "B1").await;
        let port = listener.local_addr().map(|a| a.port()).map_err(|e| e.to_string())?;
        let setup = read_bounded(&mut s, 10, "SetupConnection after signed handshake").await?;
        validate_setup_connection(&setup, port, 0b001)?;
        reply_setup_success(&mut s).await?;
        let open = read_bounded(&mut s, 10, "OpenStandardMiningChannel").await?;
        validate_open_standard(&open)?;
        reply_open_standard_success(&mut s).await?;
        send_set_new_prev_hash(&mut s, 7, 101, [0x42u8; 32]).await?;
        send_new_mining_job(&mut s, 7, 101, false).await?;
        assert_quiet(&mut s, 600, "post-first-job").await?;
        Ok("B1: pinned-key signed certificate accepted; lifecycle completed".to_string())
    })
    .await;

    let url = authority_pinned_url("127.0.0.1", pool.addr.port(), &authority_pk);
    let config = build_sv2_config_with_url(url, false);
    let (mut job_rx, _share_tx, _status_rx, client) = spawn_client_capturing(config);

    let job = assert_first_job(&mut job_rx, Duration::from_secs(15), "B1").await;
    assert_eq!(job.job_id, "101");

    pool.await_verdict(Duration::from_secs(20), "B1").await;
    client.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authenticated_redirect_reuses_the_configured_authority_in_both_modes() {
    let (authority_sk, authority_pk) = mock_authority_keypair(0x5a);
    let (different_sk, _) = mock_authority_keypair(0x37);
    for (auto, same_authority) in [(false, true), (true, true), (false, false), (true, false)] {
        let replacement = spawn_scripted(move |listener| async move {
            let signer = if same_authority { authority_sk } else { different_sk };
            let mut s = handshake_signed(&listener, signer, "redirect destination").await;
            if !same_authority {
                s.expect_closed_within(Duration::from_secs(5)).await?;
                return Ok("destination with different authority refused".into());
            }
            let port = listener.local_addr().map_err(|e| e.to_string())?.port();
            let setup = read_bounded(&mut s, 10, "redirected SetupConnection").await?;
            validate_setup_connection(&setup, port, 0b001)?;
            reply_setup_success(&mut s).await?;
            validate_open_standard(&read_bounded(&mut s, 10, "redirected open").await?)?;
            reply_open_standard_success(&mut s).await?;
            send_set_new_prev_hash(&mut s, 7, 303, [0x35; 32]).await?;
            send_new_mining_job(&mut s, 7, 303, false).await?;
            Ok("redirect destination received the original identity and delivered work".into())
        })
        .await;
        let replacement_port = replacement.addr.port();
        let primary = spawn_scripted(move |listener| async move {
            let mut s = handshake_signed(&listener, authority_sk, "redirect source").await;
            let port = listener.local_addr().map_err(|e| e.to_string())?.port();
            validate_setup_connection(
                &read_bounded(&mut s, 10, "original SetupConnection").await?,
                port,
                0b001,
            )?;
            reply_setup_success(&mut s).await?;
            validate_open_standard(&read_bounded(&mut s, 10, "original open").await?)?;
            reply_open_standard_success(&mut s).await?;
            let mut reconnect = vec![0]; // Retain the configured host.
            reconnect.extend_from_slice(&replacement_port.to_le_bytes());
            s.write_frame(common::RECONNECT, &reconnect).await?;
            Ok("redirect to a different listener on the same host".into())
        })
        .await;
        let url = authority_pinned_url("127.0.0.1", primary.addr.port(), &authority_pk);
        let config = build_sv2_config_with_url(url, false);
        let (jobs, mut jobs_rx) = mpsc::channel(8);
        let (_shares, shares_rx) = mpsc::channel(8);
        let (status, mut status_rx) = mpsc::channel(64);
        let client = StratumV2Client::new(config, 500.0, jobs, shares_rx, status);
        let client = tokio::spawn(async move {
            if auto {
                client.run_auto_with_v1_fallback().await;
            } else {
                client.run().await;
            }
        });
        await_status_matching(
            &mut status_rx,
            Duration::from_secs(10),
            "redirect endpoint",
            |status| matches!(status, StratumStatus::ReconnectRequested { host, port, .. }
                if host == "127.0.0.1" && *port == replacement_port),
        ).await;
        primary.await_verdict(Duration::from_secs(10), "redirect source").await;
        replacement.await_verdict(Duration::from_secs(10), "redirect destination").await;
        if same_authority {
            let job = assert_first_job(&mut jobs_rx, Duration::from_secs(5), "redirected job").await;
            assert_eq!(job.job_id, "303");
        } else {
            assert_no_job(&mut jobs_rx, Duration::from_millis(300), "unauthorized redirect").await;
        }
        client.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_short_open_waits_for_the_assigned_channel_target() {
    let (staged_tx, staged_rx) = oneshot::channel();
    let (resume_tx, resume_rx) = oneshot::channel();
    let pool = spawn_scripted(move |listener| async move {
        let mut s = handshake_plain(&listener, "legacy short open").await;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        validate_setup_connection(&read_bounded(&mut s, 10, "SetupConnection").await?, port, 0b001)?;
        reply_setup_success(&mut s).await?;
        validate_open_standard(&read_bounded(&mut s, 10, "OpenStandardMiningChannel").await?)?;
        let mut open = 1u32.to_le_bytes().to_vec();
        open.extend_from_slice(&7u32.to_le_bytes());
        s.write_frame(mining::OPEN_STANDARD_MINING_CHANNEL_SUCCESS, &open).await?;
        send_set_new_prev_hash(&mut s, 7, 101, [0x42; 32]).await?;
        send_new_mining_job(&mut s, 7, 101, false).await?;
        send_set_target(&mut s, 9, 128.0).await?;
        staged_tx.send(()).map_err(|_| "listener stopped".to_string())?;
        resume_rx.await.map_err(|_| "listener stopped".to_string())?;
        send_set_target(&mut s, 7, 64.0).await?;
        assert_quiet(&mut s, 250, "assigned target").await?;
        Ok("only the assigned channel target unlocked queued work".into())
    }).await;

    let config = build_sv2_config(pool.addr, false);
    let (mut jobs, _shares, mut statuses, client) = spawn_client_capturing(config);
    tokio::time::timeout(Duration::from_secs(10), staged_rx).await.unwrap().unwrap();
    assert_no_job(&mut jobs, Duration::from_millis(200), "short open without target").await;
    while let Ok(status) = statuses.try_recv() {
        assert!(!matches!(status, StratumStatus::StateChanged(StratumState::Mining)));
    }
    resume_tx.send(()).unwrap();
    let job = assert_first_job(&mut jobs, Duration::from_secs(5), "correlated target").await;
    assert_eq!(job.job_id, "101");
    assert_eq!(job.share_target, dcentrald_stratum::work::difficulty_to_target(64.0));
    pool.await_verdict(Duration::from_secs(10), "legacy short open").await;
    client.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_falls_back_when_reconnecting_delivers_only_one_job_per_session() {
    let pool = spawn_scripted(move |listener| async move {
        for index in 0..2 {
            let mut s = handshake_plain(&listener, "freshness deadline").await;
            let port = listener.local_addr().map_err(|e| e.to_string())?.port();
            validate_setup_connection(&read_bounded(&mut s, 10, "SetupConnection").await?, port, 0b001)?;
            reply_setup_success(&mut s).await?;
            validate_open_standard(&read_bounded(&mut s, 10, "OpenStandardMiningChannel").await?)?;
            reply_open_standard_success(&mut s).await?;
            let job_id = 101 + index;
            send_set_new_prev_hash(&mut s, 7, job_id, [0x42; 32]).await?;
            send_new_mining_job(&mut s, 7, job_id, false).await?;
            // A healthy Noise connection and valid SetTarget events must
            // not extend the unique productive job's deadline.
            let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
            loop {
                if tokio::time::Instant::now() >= deadline {
                    return Err("SV2 work freshness deadline was postponed by non-job messages".into());
                }
                if send_set_target(&mut s, 7, 64.0).await.is_err() {
                    break;
                }
                match tokio::time::timeout(Duration::from_millis(200), s.read_frame()).await {
                    Ok(Err(_)) => break,
                    Ok(Ok(frame)) => return Err(format!("unexpected message {} while awaiting expiry", frame.header.msg_type)),
                    Err(_) => {}
                }
            }
        }
        Ok("the connection expired despite authenticated non-job messages in two sessions".into())
    }).await;

    let mut config = build_sv2_config(pool.addr, false);
    config.no_notify_failover_secs = 1;
    let (jobs, mut jobs_rx) = mpsc::channel(8);
    let (_shares, shares_rx) = mpsc::channel(8);
    let (status, mut status_rx) = mpsc::channel(64);
    let client = StratumV2Client::new(config, 500.0, jobs, shares_rx, status);
    let client = tokio::spawn(client.run_auto_with_v1_fallback());
    let first = assert_first_job(&mut jobs_rx, Duration::from_secs(15), "initial job").await;
    let second = assert_first_job(&mut jobs_rx, Duration::from_secs(15), "job after reconnect").await;
    assert_ne!(first.work_generation.session, second.work_generation.session);
    pool.await_verdict(Duration::from_secs(15), "freshness").await;
    await_status_matching(&mut status_rx, Duration::from_secs(5), "auto fallback", |status|
        matches!(status, StratumStatus::AutoFallbackStateChanged { active: true, .. })
    ).await;
    client.abort();
}

/// **B2 — MITM negative: certificate signed by the WRONG authority.**
///
/// The URL pins authority A but the counterparty signs its certificate
/// with authority B. The client MUST abort the handshake: close the TCP
/// connection without EVER sending `SetupConnection` (any post-handshake
/// byte would leak protocol behavior to an unauthenticated peer), and
/// never deliver mining work.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conformance_wrong_authority_key_aborts_handshake_before_setup() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let (honest_sk, honest_pk) = mock_authority_keypair(0x5A);
    let (mitm_sk, _) = mock_authority_keypair(0x77);
    assert_ne!(honest_sk, mitm_sk, "MITM key must differ from pinned key");

    let pool = spawn_scripted(move |listener| async move {
        // Sign with the MITM key while the client pins the honest one.
        let mut s = handshake_signed(&listener, mitm_sk, "B2").await;
        // The client must abort: EOF with NO further bytes within 5s.
        s.expect_closed_within(Duration::from_secs(5))
            .await
            .map_err(|e| format!("client did not cleanly refuse the forged certificate: {}", e))?;
        Ok("B2: forged-authority certificate refused before any SV2 frame".to_string())
    })
    .await;

    let url = authority_pinned_url("127.0.0.1", pool.addr.port(), &honest_pk);
    let config = build_sv2_config_with_url(url, false);
    let (mut job_rx, _share_tx, _status_rx, client) = spawn_client_capturing(config);

    assert_no_job(&mut job_rx, Duration::from_secs(5), "B2").await;
    pool.await_verdict(Duration::from_secs(15), "B2").await;
    client.abort();
}

// ===========================================================================
// C. Negative / robustness — valid Noise, hostile or malformed SV2
// ===========================================================================

/// **C1 — unassigned `msg_type` mid-stream is tolerated (forward
/// compatibility).**
///
/// Behind a cryptographically valid transport the pool sends msg_type
/// 0x7E (unassigned) with a small payload, then a perfectly valid
/// job. The client must ignore the unknown frame, stay connected, and
/// mine the real job — never panic, never disconnect.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conformance_unknown_message_type_tolerated_midstream() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let pool = spawn_scripted(|listener| async move {
        let mut s = handshake_plain(&listener, "C1").await;
        let port = listener.local_addr().map(|a| a.port()).map_err(|e| e.to_string())?;
        let setup = read_bounded(&mut s, 10, "SetupConnection").await?;
        validate_setup_connection(&setup, port, 0b001)?;
        reply_setup_success(&mut s).await?;
        let open = read_bounded(&mut s, 10, "OpenStandardMiningChannel").await?;
        validate_open_standard(&open)?;
        reply_open_standard_success(&mut s).await?;
        send_set_new_prev_hash(&mut s, 7, 101, [0x42u8; 32]).await?;
        send_new_mining_job(&mut s, 7, 101, false).await?;

        // Unassigned message type behind a valid Noise transport.
        s.write_frame(0x7E, &[0xABu8; 8]).await?;

        // A fresh, valid job must still get through afterwards.
        send_set_new_prev_hash(&mut s, 7, 108, [0x43u8; 32]).await?;
        send_new_mining_job(&mut s, 7, 108, false).await?;

        assert_quiet(&mut s, 600, "post-unknown-frame").await?;
        Ok("C1: unknown msg_type 0x7E ignored; subsequent job mined".to_string())
    })
    .await;

    let config = build_sv2_config(pool.addr, false);
    let (mut job_rx, _share_tx, _status_rx, client) = spawn_client_capturing(config);

    let job = assert_first_job(&mut job_rx, Duration::from_secs(15), "C1").await;
    assert_eq!(job.job_id, "101", "C1: first job");
    let job2 = assert_first_job(&mut job_rx, Duration::from_secs(15), "C1-second").await;
    assert_eq!(job2.job_id, "108", "C1: job after the unknown frame must still be mined");

    pool.await_verdict(Duration::from_secs(20), "C1").await;
    client.abort();
}

/// **C2 — truncated KNOWN payload: clean rejection, session survives.**
///
/// A `NewMiningJob` (needs ≥ 45 bytes) arrives with a 10-byte payload.
/// The client must reject the malformed job (warn, no JobTemplate for it),
/// NOT panic, and keep the channel alive — proven by a valid job 110
/// delivered right after, which must produce the first template.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conformance_truncated_known_payload_rejected_session_survives() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let pool = spawn_scripted(|listener| async move {
        let mut s = handshake_plain(&listener, "C2").await;
        let port = listener.local_addr().map(|a| a.port()).map_err(|e| e.to_string())?;
        let setup = read_bounded(&mut s, 10, "SetupConnection").await?;
        validate_setup_connection(&setup, port, 0b001)?;
        reply_setup_success(&mut s).await?;
        let open = read_bounded(&mut s, 10, "OpenStandardMiningChannel").await?;
        validate_open_standard(&open)?;
        reply_open_standard_success(&mut s).await?;

        // Truncated NewMiningJob: 6-byte header announcing a 10-byte
        // payload, then only 10 bytes of "payload". Valid Noise framing,
        // invalid SV2 content.
        let mut raw = Vec::with_capacity(16);
        raw.extend_from_slice(&0x0000u16.to_le_bytes()); // extension_type
        raw.push(mining::NEW_MINING_JOB); // msg_type
        raw.extend_from_slice(&10u32.to_le_bytes()[..3]); // payload_len = 10
        raw.extend_from_slice(&[0u8; 10]); // the truncated payload
        s.write_noise_blocks(&raw).await?;

        // Give the client time to (mis-)process it, then a fully valid pair.
        tokio::time::sleep(Duration::from_millis(700)).await;
        send_set_new_prev_hash(&mut s, 7, 110, [0x44u8; 32]).await?;
        send_new_mining_job(&mut s, 7, 110, false).await?;

        assert_quiet(&mut s, 600, "post-truncated-frame").await?;
        Ok("C2: truncated NewMiningJob rejected cleanly; session survived".to_string())
    })
    .await;

    let config = build_sv2_config(pool.addr, false);
    let (mut job_rx, _share_tx, _status_rx, client) = spawn_client_capturing(config);

    // The FIRST template the client can ever emit must be job 110 —
    // the truncated job produced nothing and killed nothing.
    let job = assert_first_job(&mut job_rx, Duration::from_secs(15), "C2").await;
    assert_eq!(job.job_id, "110", "C2: only the valid job may become a template");

    pool.await_verdict(Duration::from_secs(20), "C2").await;
    client.abort();
}

/// **C3 — over-cap announced frame length: fail CLOSED into reconnect.**
///
/// The frame header announces payload_len = 0xFFFFFF (16 MiB - 1, the
/// 24-bit wire max) — far above the 1 MiB operational inbound cap. The
/// client must refuse the frame WITHOUT allocating for it, tear the
/// session down (not panic, not hang), and recover on a fresh connection:
/// session 2 delivers valid work that is mined normally.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conformance_oversized_announced_frame_fails_closed_into_reconnect() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let pool = spawn_scripted(|listener| async move {
        // ── Session 1: full setup, then the hostile header. ──
        {
            let mut s = handshake_plain(&listener, "C3-s1").await;
            let port = listener.local_addr().map(|a| a.port()).map_err(|e| e.to_string())?;
            let setup = read_bounded(&mut s, 10, "SetupConnection").await?;
            validate_setup_connection(&setup, port, 0b001)?;
            reply_setup_success(&mut s).await?;
            let open = read_bounded(&mut s, 10, "OpenStandardMiningChannel").await?;
            validate_open_standard(&open)?;
            reply_open_standard_success(&mut s).await?;

            // 6-byte SV2 header announcing a 16 MiB-1 payload; body block
            // is the empty-payload MAC. The client must fail after reading
            // just the header block — never fetch the announced bytes.
            let mut raw = Vec::with_capacity(6);
            raw.extend_from_slice(&0x0000u16.to_le_bytes());
            raw.push(mining::NEW_MINING_JOB);
            raw.extend_from_slice(&[0xFF, 0xFF, 0xFF]);
            s.write_noise_blocks(&raw).await?;

            s.expect_closed_within(Duration::from_secs(5))
                .await
                .map_err(|e| format!("session 1 did not fail closed after over-cap frame: {}", e))?;
        }

        // ── Session 2: the client must reconnect and mine normally. ──
        {
            let mut s = handshake_plain(&listener, "C3-s2").await;
            let port = listener.local_addr().map(|a| a.port()).map_err(|e| e.to_string())?;
            let setup = read_bounded(&mut s, 10, "SetupConnection (session 2)").await?;
            validate_setup_connection(&setup, port, 0b001)?;
            reply_setup_success(&mut s).await?;
            let open = read_bounded(&mut s, 10, "OpenStandardMiningChannel (session 2)").await?;
            validate_open_standard(&open)?;
            reply_open_standard_success(&mut s).await?;
            send_set_new_prev_hash(&mut s, 7, 303, [0x45u8; 32]).await?;
            send_new_mining_job(&mut s, 7, 303, false).await?;
            assert_quiet(&mut s, 600, "post-reconnect-job").await?;
        }
        Ok("C3: over-cap frame failed closed; session 2 mined job 303".to_string())
    })
    .await;

    let config = build_sv2_config(pool.addr, false);
    let (mut job_rx, _share_tx, _status_rx, client) = spawn_client_capturing(config);

    // Generous window: the client reconnects with backoff after the
    // fail-closed teardown (the multi-pool reconnect scenarios budget
    // 15-20s for the same pattern).
    let job = assert_first_job(&mut job_rx, Duration::from_secs(25), "C3").await;
    assert_eq!(job.job_id, "303", "C3: reconnect session must mine fresh work");

    pool.await_verdict(Duration::from_secs(40), "C3").await;
    client.abort();
}

/// **C4 — `SetupConnectionError` stops the lifecycle before any channel
/// open (bible §5).**
///
/// The pool rejects setup with error_code `"unsupported-feature-flags"`.
/// The client must close the connection WITHOUT sending
/// `Open*MiningChannel` (or any frame), and never deliver work. The
/// bible's minimal payload shape (a single `error_code` STR0_255) is used;
/// our parser additionally tolerates an optional second message string.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conformance_setup_connection_error_stops_before_channel_open() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let pool = spawn_scripted(|listener| async move {
        let mut s = handshake_plain(&listener, "C4").await;
        let port = listener.local_addr().map(|a| a.port()).map_err(|e| e.to_string())?;
        let setup = read_bounded(&mut s, 10, "SetupConnection").await?;
        validate_setup_connection(&setup, port, 0b001)?;

        // SetupConnectionError: error_code STR0_255 (bible §5 shape).
        let mut p = Vec::with_capacity(32);
        let code = b"unsupported-feature-flags";
        p.push(code.len() as u8);
        p.extend_from_slice(code);
        s.write_frame(common::SETUP_CONNECTION_ERROR, &p).await?;

        // The client must close — NOT send an Open*MiningChannel.
        s.expect_closed_within(Duration::from_secs(5))
            .await
            .map_err(|e| format!("client did not tear down after SetupConnectionError: {}", e))?;
        Ok("C4: SetupConnectionError refused; no channel open attempted".to_string())
    })
    .await;

    let config = build_sv2_config(pool.addr, false);
    let (mut job_rx, _share_tx, _status_rx, client) = spawn_client_capturing(config);

    assert_no_job(&mut job_rx, Duration::from_secs(5), "C4").await;
    pool.await_verdict(Duration::from_secs(15), "C4").await;
    client.abort();
}

/// **C5 — `OpenMiningChannelError`: clean teardown, no work.**
///
/// The pool refuses the channel open (request_id echo + error_code). The
/// client must emit no JobTemplate, close the connection, and end up in
/// its reconnect loop — never retrying the open on the dead session or
/// mining against a channel that was never granted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conformance_open_mining_channel_error_clean_teardown() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let pool = spawn_scripted(|listener| async move {
        let mut s = handshake_plain(&listener, "C5").await;
        let port = listener.local_addr().map(|a| a.port()).map_err(|e| e.to_string())?;
        let setup = read_bounded(&mut s, 10, "SetupConnection").await?;
        validate_setup_connection(&setup, port, 0b001)?;
        reply_setup_success(&mut s).await?;
        let open = read_bounded(&mut s, 10, "OpenStandardMiningChannel").await?;
        validate_open_standard(&open)?;

        // OpenMiningChannelError: request_id u32 + error_code STR0_255.
        let mut p = Vec::with_capacity(36);
        p.extend_from_slice(&1u32.to_le_bytes()); // echoed request_id
        let code = b"invalid-mining-nonce-space";
        p.push(code.len() as u8);
        p.extend_from_slice(code);
        s.write_frame(mining::OPEN_MINING_CHANNEL_ERROR, &p)
            .await?;

        s.expect_closed_within(Duration::from_secs(5))
            .await
            .map_err(|e| format!("client did not tear down after OpenMiningChannelError: {}", e))?;
        Ok("C5: OpenMiningChannelError torn down cleanly; no work delivered".to_string())
    })
    .await;

    let config = build_sv2_config(pool.addr, false);
    let (mut job_rx, _share_tx, _status_rx, client) = spawn_client_capturing(config);

    assert_no_job(&mut job_rx, Duration::from_secs(5), "C5").await;
    pool.await_verdict(Duration::from_secs(15), "C5").await;
    client.abort();
}

/// Assert NO status matching `pred` arrives within `window` — the negative
/// twin of `await_status_matching` (E-series: a message that must be IGNORED
/// must not surface any client-visible state change).
async fn assert_no_status_matching<F>(
    status_rx: &mut mpsc::Receiver<StratumStatus>,
    window: Duration,
    label: &str,
    mut pred: F,
) where
    F: FnMut(&StratumStatus) -> bool,
{
    let deadline = tokio::time::Instant::now() + window;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return;
        }
        match tokio::time::timeout(remaining, status_rx.recv()).await {
            Ok(Some(status)) => {
                if pred(&status) {
                    panic!(
                        "[{}] unexpected status {:?} arrived inside the {} ms ignore window",
                        label,
                        status,
                        window.as_millis()
                    );
                }
            }
            Ok(None) => return,
            Err(_) => return,
        }
    }
}

// ===========================================================================
// E. Channel-update lifecycle — SetExtranoncePrefix, SetGroupChannel,
//    CloseChannel, ChannelEndpointChanged, UpdateChannelError (positive +
//    negative per the strict-cursor style)
// ===========================================================================

/// **E1 — `SetExtranoncePrefix` accepted; channel keeps mining (bible §6).**
///
/// On an extended channel the pool re-keys the extranonce prefix
/// mid-session (channel_id u32 + B0_32 prefix on the channel-bit
/// extension). The client must accept it WITHOUT sending any frame (SV2 has
/// no acknowledgement for this message — the quiet window pins that), and a
/// subsequent job must still be mined: job 203 lands, its
/// `SubmitSharesExtended` echoes channel 13 + job 203 with a 4-byte
/// extranonce, and the share is accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conformance_set_extranonce_prefix_accepted_channel_continues() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let pool = spawn_scripted(|listener| async move {
        let mut s = handshake_plain(&listener, "E1").await;
        let port = listener.local_addr().map(|a| a.port()).map_err(|e| e.to_string())?;
        let setup = read_bounded(&mut s, 10, "SetupConnection").await?;
        validate_setup_connection(&setup, port, 0b100)?;
        reply_setup_success(&mut s).await?;
        let open = read_bounded(&mut s, 10, "OpenExtendedMiningChannel").await?;
        validate_open_extended(&open, 4)?;
        reply_open_extended_success(&mut s).await?;
        send_set_new_prev_hash(&mut s, 13, 202, [0x99u8; 32]).await?;
        send_new_extended_job(&mut s, 13, 202, false).await?;

        // Mid-session prefix re-key targeting OUR channel.
        send_set_extranonce_prefix(&mut s, 13, &[0xBE, 0xEF, 0xCA, 0xFE]).await?;
        // No SV2 acknowledgement exists — any frame here is a violation.
        assert_quiet(&mut s, 600, "post-SetExtranoncePrefix").await?;

        // Fresh work on the re-keyed channel.
        send_set_new_prev_hash(&mut s, 13, 203, [0x9Au8; 32]).await?;
        send_new_extended_job(&mut s, 13, 203, false).await?;

        let share = read_bounded(&mut s, 10, "SubmitSharesExtended (job 203)").await?;
        if share.header.msg_type != mining::SUBMIT_SHARES_EXTENDED {
            return Err(format!(
                "share msg_type 0x{:02x} != SubmitSharesExtended(0x1b)",
                share.header.msg_type
            ));
        }
        let mut c = Cursor::new("SubmitSharesExtended(E1)", &share.payload);
        let channel_id = c.u32le("channel_id")?;
        let seq = c.u32le("sequence_number")?;
        let job_id = c.u32le("job_id")?;
        c.u32le("nonce")?;
        c.u32le("ntime")?;
        c.u32le("version")?;
        let extranonce = c.b0_255("extranonce")?;
        c.done()?;
        if channel_id != 13 || job_id != 203 {
            return Err(format!(
                "post-prefix share (channel {}, job {}) != (13, 203)",
                channel_id, job_id
            ));
        }
        if extranonce.len() != 4 {
            return Err(format!(
                "extranonce len {} != 4 (channel extranonce_size)",
                extranonce.len()
            ));
        }
        reply_submit_success(&mut s, channel_id, seq).await?;
        Ok("E1: SetExtranoncePrefix accepted silently; job 203 mined and share accepted".to_string())
    })
    .await;

    let config = build_sv2_config(pool.addr, true);
    let (mut job_rx, share_tx, mut status_rx, client) = spawn_client_capturing(config);

    let job1 = assert_first_job(&mut job_rx, Duration::from_secs(15), "E1").await;
    assert_eq!(job1.job_id, "202");
    let job2 = assert_first_job(&mut job_rx, Duration::from_secs(15), "E1-second").await;
    assert_eq!(job2.job_id, "203", "E1: job after the prefix re-key must be mined");

    share_tx.send(test_share(&job2, "feedface")).await.expect("share send");
    let accepted = await_status_matching(
        &mut status_rx,
        Duration::from_secs(10),
        "E1",
        |s| matches!(s, StratumStatus::ShareAccepted { .. }),
    )
    .await;
    assert!(matches!(accepted, StratumStatus::ShareAccepted { .. }));

    pool.await_verdict(Duration::from_secs(20), "E1").await;
    client.abort();
}

/// **E2 — malformed `SetExtranoncePrefix` variants are ignored; session
/// survives (negative).**
///
/// Three hostile forms: (a) `prefix_len = 40` — violates the B0_32 bound;
/// (b) `prefix_len = 8` with only 3 bytes present — truncated; (c) a
/// well-formed re-key for an UNRELATED channel 999. All three must be
/// dropped without a teardown, without any client frame, and without
/// disturbing the channel: the next valid job 204 becomes the FIRST
/// template and a share on it is accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conformance_set_extranonce_prefix_malformed_variants_ignored() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let pool = spawn_scripted(|listener| async move {
        let mut s = handshake_plain(&listener, "E2").await;
        let port = listener.local_addr().map(|a| a.port()).map_err(|e| e.to_string())?;
        let setup = read_bounded(&mut s, 10, "SetupConnection").await?;
        validate_setup_connection(&setup, port, 0b100)?;
        reply_setup_success(&mut s).await?;
        let open = read_bounded(&mut s, 10, "OpenExtendedMiningChannel").await?;
        validate_open_extended(&open, 4)?;
        reply_open_extended_success(&mut s).await?;

        // (a) over-long prefix: len byte 40 exceeds the B0_32 bound.
        let mut overlong = Vec::with_capacity(5);
        overlong.extend_from_slice(&13u32.to_le_bytes());
        overlong.push(40);
        s.write_frame_with_extension(EXTENSION_TYPE_CHANNEL_MSG, mining::SET_EXTRANONCE_PREFIX, &overlong)
            .await?;
        // (b) truncated: announces 8 bytes, delivers 3.
        let mut truncated = Vec::with_capacity(8);
        truncated.extend_from_slice(&13u32.to_le_bytes());
        truncated.push(8);
        truncated.extend_from_slice(&[0xAA, 0xBB, 0xCC]);
        s.write_frame_with_extension(EXTENSION_TYPE_CHANNEL_MSG, mining::SET_EXTRANONCE_PREFIX, &truncated)
            .await?;
        // (c) well-formed, but for a channel that is not ours.
        send_set_extranonce_prefix(&mut s, 999, &[0x11, 0x22, 0x33, 0x44]).await?;

        // Give the client time to (mis-)handle all three, then prove life.
        tokio::time::sleep(Duration::from_millis(700)).await;
        send_set_new_prev_hash(&mut s, 13, 204, [0x9Bu8; 32]).await?;
        send_new_extended_job(&mut s, 13, 204, false).await?;

        let share = read_bounded(&mut s, 10, "SubmitSharesExtended (job 204)").await?;
        let mut c = Cursor::new("SubmitSharesExtended(E2)", &share.payload);
        let channel_id = c.u32le("channel_id")?;
        let seq = c.u32le("sequence_number")?;
        let job_id = c.u32le("job_id")?;
        c.u32le("nonce")?;
        c.u32le("ntime")?;
        c.u32le("version")?;
        c.b0_255("extranonce")?;
        c.done()?;
        if channel_id != 13 || job_id != 204 {
            return Err(format!(
                "post-malformed share (channel {}, job {}) != (13, 204)",
                channel_id, job_id
            ));
        }
        reply_submit_success(&mut s, channel_id, seq).await?;
        assert_quiet(&mut s, 600, "post-malformed-prefix").await?;
        Ok("E2: overlong/truncated/unrelated SetExtranoncePrefix all ignored; session survived"
            .to_string())
    })
    .await;

    let config = build_sv2_config(pool.addr, true);
    let (mut job_rx, share_tx, mut status_rx, client) = spawn_client_capturing(config);

    // The FIRST template must be job 204 — the malformed frames produced
    // nothing and killed nothing.
    let job = assert_first_job(&mut job_rx, Duration::from_secs(15), "E2").await;
    assert_eq!(job.job_id, "204");

    share_tx.send(test_share(&job, "deadbeef")).await.expect("share send");
    let accepted = await_status_matching(
        &mut status_rx,
        Duration::from_secs(10),
        "E2",
        |s| matches!(s, StratumStatus::ShareAccepted { .. }),
    )
    .await;
    assert!(matches!(accepted, StratumStatus::ShareAccepted { .. }));

    pool.await_verdict(Duration::from_secs(20), "E2").await;
    client.abort();
}

/// **E3 — `SetGroupChannel` membership routes group-scoped `SetTarget`
/// (bible §6).**
///
/// The pool assigns group 99 = {our channel 7, channel 21}. A subsequent
/// `SetTarget` addressed to the GROUP id (not our channel id) must now be
/// honored — `DifficultyChanged` surfaces and a share under the new target
/// is accepted. This pins the actual semantic effect of the group
/// assignment, not just its acceptance.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conformance_set_group_channel_routes_group_scoped_set_target() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let pool = spawn_scripted(|listener| async move {
        let mut s = handshake_plain(&listener, "E3").await;
        let port = listener.local_addr().map(|a| a.port()).map_err(|e| e.to_string())?;
        let setup = read_bounded(&mut s, 10, "SetupConnection").await?;
        validate_setup_connection(&setup, port, 0b001)?;
        reply_setup_success(&mut s).await?;
        let open = read_bounded(&mut s, 10, "OpenStandardMiningChannel").await?;
        validate_open_standard(&open)?;
        reply_open_standard_success(&mut s).await?;
        send_set_new_prev_hash(&mut s, 7, 101, [0x42u8; 32]).await?;
        send_new_mining_job(&mut s, 7, 101, false).await?;

        // Group assignment: group 99 = { 7, 21 } — we ARE a member.
        send_set_group_channel(&mut s, 99, &[7, 21]).await?;
        tokio::time::sleep(Duration::from_millis(300)).await;

        // Group-scoped difficulty change must be honored after membership.
        send_set_target(&mut s, 99, 128.0).await?;

        let share = read_bounded(&mut s, 10, "SubmitSharesStandard (group target)").await?;
        let mut c = Cursor::new("SubmitSharesStandard(E3)", &share.payload);
        let channel_id = c.u32le("channel_id")?;
        let seq = c.u32le("sequence_number")?;
        let job_id = c.u32le("job_id")?;
        c.u32le("nonce")?;
        c.u32le("ntime")?;
        c.u32le("version")?;
        c.done()?;
        if channel_id != 7 || job_id != 101 {
            return Err(format!("share (channel {}, job {}) != (7, 101)", channel_id, job_id));
        }
        reply_submit_success(&mut s, channel_id, seq).await?;
        assert_quiet(&mut s, 600, "post-group-share").await?;
        Ok("E3: group 99 membership routed SetTarget(99); share accepted".to_string())
    })
    .await;

    let config = build_sv2_config(pool.addr, false);
    let (mut job_rx, share_tx, mut status_rx, client) = spawn_client_capturing(config);

    let job = assert_first_job(&mut job_rx, Duration::from_secs(15), "E3").await;

    let changed = await_status_matching(
        &mut status_rx,
        Duration::from_secs(10),
        "E3",
        |s| matches!(s, StratumStatus::DifficultyChanged(d) if (100.0..=160.0).contains(d)),
    )
    .await;
    match changed {
        StratumStatus::DifficultyChanged(d) => {
            assert!((100.0..=160.0).contains(&d), "E3: group difficulty {} not ~128", d);
        }
        other => panic!("E3: expected DifficultyChanged from group-scoped SetTarget, got {:?}", other),
    }

    share_tx.send(test_share(&job, "deadbeef")).await.expect("share send");
    pool.await_verdict(Duration::from_secs(20), "E3").await;
    let accepted = await_status_matching(
        &mut status_rx,
        Duration::from_secs(10),
        "E3",
        |s| matches!(s, StratumStatus::ShareAccepted { .. }),
    )
    .await;
    assert!(matches!(accepted, StratumStatus::ShareAccepted { .. }));

    client.abort();
}

/// **E4 — `SetGroupChannel` without our membership does NOT route; malformed
/// payload ignored (negative).**
///
/// Group 88 = { 21, 22 } — we are NOT a member, so a `SetTarget` addressed
/// to group 88 must produce NO `DifficultyChanged`. A truncated
/// `SetGroupChannel` (3 bytes — cannot even carry the group id + count)
/// must be ignored. Afterwards a DIRECT `SetTarget(7)` must still work —
/// proving the ignores are precise, not a dead difficulty path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conformance_set_group_channel_unrelated_membership_and_malformed_ignored() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let pool = spawn_scripted(|listener| async move {
        let mut s = handshake_plain(&listener, "E4").await;
        let port = listener.local_addr().map(|a| a.port()).map_err(|e| e.to_string())?;
        let setup = read_bounded(&mut s, 10, "SetupConnection").await?;
        validate_setup_connection(&setup, port, 0b001)?;
        reply_setup_success(&mut s).await?;
        let open = read_bounded(&mut s, 10, "OpenStandardMiningChannel").await?;
        validate_open_standard(&open)?;
        reply_open_standard_success(&mut s).await?;
        send_set_new_prev_hash(&mut s, 7, 101, [0x42u8; 32]).await?;
        send_new_mining_job(&mut s, 7, 101, false).await?;

        // Group we are NOT a member of.
        send_set_group_channel(&mut s, 88, &[21, 22]).await?;
        tokio::time::sleep(Duration::from_millis(200)).await;
        // Group-scoped target for the unrelated group — must be ignored.
        send_set_target(&mut s, 88, 512.0).await?;
        tokio::time::sleep(Duration::from_millis(900)).await;

        // Malformed SetGroupChannel: 3 bytes cannot hold id + u16 count.
        s.write_frame_with_extension(
            EXTENSION_TYPE_CHANNEL_MSG,
            mining::SET_GROUP_CHANNEL,
            &[0x58, 0x00, 0x00],
        )
        .await?;
        tokio::time::sleep(Duration::from_millis(400)).await;

        // Direct channel target still honored — the ignore was precise.
        send_set_target(&mut s, 7, 96.0).await?;

        let share = read_bounded(&mut s, 10, "SubmitSharesStandard (direct target)").await?;
        let mut c = Cursor::new("SubmitSharesStandard(E4)", &share.payload);
        let channel_id = c.u32le("channel_id")?;
        let seq = c.u32le("sequence_number")?;
        c.u32le("job_id")?;
        c.u32le("nonce")?;
        c.u32le("ntime")?;
        c.u32le("version")?;
        c.done()?;
        if channel_id != 7 {
            return Err(format!("channel_id {} != 7", channel_id));
        }
        reply_submit_success(&mut s, channel_id, seq).await?;
        Ok("E4: non-member group + malformed SetGroupChannel ignored; direct SetTarget honored"
            .to_string())
    })
    .await;

    let config = build_sv2_config(pool.addr, false);
    let (mut job_rx, share_tx, mut status_rx, client) = spawn_client_capturing(config);

    let job = assert_first_job(&mut job_rx, Duration::from_secs(15), "E4").await;

    // Window covering the unrelated-group SetTarget(88) + malformed frame:
    // NO real difficulty transition may surface (the initial accept-all
    // open target surfaces as DifficultyChanged(≈1.0) and is excluded; a
    // leaked group target would be ≈512). The script's direct SetTarget(7)
    // lands only after this window closes — its sleeps sum to ~1.5 s.
    assert_no_status_matching(
        &mut status_rx,
        Duration::from_millis(1200),
        "E4-ignore-window",
        |s| matches!(s, StratumStatus::DifficultyChanged(d) if *d > 10.0),
    )
    .await;

    let changed = await_status_matching(
        &mut status_rx,
        Duration::from_secs(10),
        "E4",
        |s| matches!(s, StratumStatus::DifficultyChanged(d) if (75.0..=120.0).contains(d)),
    )
    .await;
    match changed {
        StratumStatus::DifficultyChanged(d) => {
            assert!((75.0..=120.0).contains(&d), "E4: direct difficulty {} not ~96", d);
        }
        other => panic!("E4: expected DifficultyChanged from direct SetTarget(7), got {:?}", other),
    }

    share_tx.send(test_share(&job, "c0debabe")).await.expect("share send");
    pool.await_verdict(Duration::from_secs(20), "E4").await;
    client.abort();
}

/// **E5 — `CloseChannel` for OUR channel tears down into a reconnect;
/// for an unrelated channel it is ignored.**
///
/// Session 1: after job 101 the pool closes channel 7
/// ("bandwidth-limit-exceeded"). The client must drop the connection (EOF,
/// no frames). Session 2: full setup + open again (request_id restarted at
/// 1 — pinned by `validate_open_standard`), job 303 mined. An unrelated
/// `CloseChannel(999)` must NOT tear the new session down — job 404 still
/// lands and its share is accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conformance_close_channel_current_reconnects_unrelated_ignored() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let pool = spawn_scripted(|listener| async move {
        // ── Session 1: our channel gets closed. ──
        {
            let mut s = handshake_plain(&listener, "E5-s1").await;
            let port = listener.local_addr().map(|a| a.port()).map_err(|e| e.to_string())?;
            let setup = read_bounded(&mut s, 10, "SetupConnection").await?;
            validate_setup_connection(&setup, port, 0b001)?;
            reply_setup_success(&mut s).await?;
            let open = read_bounded(&mut s, 10, "OpenStandardMiningChannel").await?;
            validate_open_standard(&open)?;
            reply_open_standard_success(&mut s).await?;
            send_set_new_prev_hash(&mut s, 7, 101, [0x42u8; 32]).await?;
            send_new_mining_job(&mut s, 7, 101, false).await?;

            send_close_channel(&mut s, 7, "bandwidth-limit-exceeded").await?;
            s.expect_closed_within(Duration::from_secs(5))
                .await
                .map_err(|e| format!("client did not tear down after CloseChannel(7): {}", e))?;
        }

        // ── Session 2: reconnect, unrelated close must be a no-op. ──
        {
            let mut s = handshake_plain(&listener, "E5-s2").await;
            let port = listener.local_addr().map(|a| a.port()).map_err(|e| e.to_string())?;
            let setup = read_bounded(&mut s, 10, "SetupConnection (session 2)").await?;
            validate_setup_connection(&setup, port, 0b001)?;
            reply_setup_success(&mut s).await?;
            let open = read_bounded(&mut s, 10, "OpenStandardMiningChannel (session 2)").await?;
            validate_open_standard(&open)?;
            reply_open_standard_success(&mut s).await?;
            send_set_new_prev_hash(&mut s, 7, 303, [0x45u8; 32]).await?;
            send_new_mining_job(&mut s, 7, 303, false).await?;

            // Unrelated channel close — the session must stay up.
            send_close_channel(&mut s, 999, "unrelated-channel").await?;
            tokio::time::sleep(Duration::from_millis(700)).await;

            // Proof of life: fresh work still flows and is mined.
            send_set_new_prev_hash(&mut s, 7, 404, [0x46u8; 32]).await?;
            send_new_mining_job(&mut s, 7, 404, false).await?;

            let share = read_bounded(&mut s, 15, "SubmitSharesStandard (job 404)").await?;
            let mut c = Cursor::new("SubmitSharesStandard(E5)", &share.payload);
            let channel_id = c.u32le("channel_id")?;
            let seq = c.u32le("sequence_number")?;
            let job_id = c.u32le("job_id")?;
            c.u32le("nonce")?;
            c.u32le("ntime")?;
            c.u32le("version")?;
            c.done()?;
            if channel_id != 7 || job_id != 404 {
                return Err(format!(
                    "post-unrelated-close share (channel {}, job {}) != (7, 404)",
                    channel_id, job_id
                ));
            }
            reply_submit_success(&mut s, channel_id, seq).await?;
            assert_quiet(&mut s, 600, "post-unrelated-close").await?;
        }
        Ok("E5: CloseChannel(7) reconnected; CloseChannel(999) ignored; job 404 mined".to_string())
    })
    .await;

    let config = build_sv2_config(pool.addr, false);
    let (mut job_rx, share_tx, mut status_rx, client) = spawn_client_capturing(config);

    let job1 = assert_first_job(&mut job_rx, Duration::from_secs(15), "E5").await;
    assert_eq!(job1.job_id, "101");

    // Reconnect with backoff — same budget as C3.
    let job2 = assert_first_job(&mut job_rx, Duration::from_secs(25), "E5-reconnect").await;
    assert_eq!(job2.job_id, "303", "E5: session 2 must mine fresh work");
    let job3 = assert_first_job(&mut job_rx, Duration::from_secs(15), "E5-post-close").await;
    assert_eq!(job3.job_id, "404", "E5: unrelated CloseChannel must not kill the session");

    share_tx.send(test_share(&job3, "c0ffee")).await.expect("share send");
    pool.await_verdict(Duration::from_secs(40), "E5").await;
    let accepted = await_status_matching(
        &mut status_rx,
        Duration::from_secs(10),
        "E5",
        |s| matches!(s, StratumStatus::ShareAccepted { .. }),
    )
    .await;
    assert!(matches!(accepted, StratumStatus::ShareAccepted { .. }));

    client.abort();
}

/// **E6 — `ChannelEndpointChanged` and `UpdateChannelError` are tolerated
/// without any client frame or teardown.**
///
/// `ChannelEndpointChanged(7)` (topology note — SV2 keeps the TCP session
/// valid) and `UpdateChannelError(7, …)` (we never send `UpdateChannel`, so
/// this is unexpected-but-harmless) must both be absorbed: no frame in
/// reply, no disconnect, and job 102 still mined afterwards. A truncated
/// 2-byte `ChannelEndpointChanged` is likewise ignored. The quiet window is
/// also the negative-space pin that DCENT_OS never sends `UpdateChannel`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conformance_channel_endpoint_changed_and_update_channel_error_tolerated() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let pool = spawn_scripted(|listener| async move {
        let mut s = handshake_plain(&listener, "E6").await;
        let port = listener.local_addr().map(|a| a.port()).map_err(|e| e.to_string())?;
        let setup = read_bounded(&mut s, 10, "SetupConnection").await?;
        validate_setup_connection(&setup, port, 0b001)?;
        reply_setup_success(&mut s).await?;
        let open = read_bounded(&mut s, 10, "OpenStandardMiningChannel").await?;
        validate_open_standard(&open)?;
        reply_open_standard_success(&mut s).await?;
        send_set_new_prev_hash(&mut s, 7, 101, [0x42u8; 32]).await?;
        send_new_mining_job(&mut s, 7, 101, false).await?;

        // Topology change + an error for an update we never sent: no reply
        // may exist for either.
        send_channel_endpoint_changed(&mut s, 7).await?;
        send_update_channel_error(&mut s, 7, "no-active-update-request").await?;
        assert_quiet(&mut s, 600, "post-endpoint-changed + update-error").await?;

        // Malformed ChannelEndpointChanged (2 bytes < channel_id u32).
        s.write_frame_with_extension(
            EXTENSION_TYPE_CHANNEL_MSG,
            common::CHANNEL_ENDPOINT_CHANGED,
            &[0x07, 0x00],
        )
        .await?;
        tokio::time::sleep(Duration::from_millis(300)).await;

        send_set_new_prev_hash(&mut s, 7, 102, [0x47u8; 32]).await?;
        send_new_mining_job(&mut s, 7, 102, false).await?;

        let share = read_bounded(&mut s, 10, "SubmitSharesStandard (job 102)").await?;
        let mut c = Cursor::new("SubmitSharesStandard(E6)", &share.payload);
        let channel_id = c.u32le("channel_id")?;
        let seq = c.u32le("sequence_number")?;
        let job_id = c.u32le("job_id")?;
        c.u32le("nonce")?;
        c.u32le("ntime")?;
        c.u32le("version")?;
        c.done()?;
        if channel_id != 7 || job_id != 102 {
            return Err(format!("share (channel {}, job {}) != (7, 102)", channel_id, job_id));
        }
        reply_submit_success(&mut s, channel_id, seq).await?;
        Ok("E6: ChannelEndpointChanged + UpdateChannelError tolerated; job 102 mined".to_string())
    })
    .await;

    let config = build_sv2_config(pool.addr, false);
    let (mut job_rx, share_tx, mut status_rx, client) = spawn_client_capturing(config);

    let job1 = assert_first_job(&mut job_rx, Duration::from_secs(15), "E6").await;
    assert_eq!(job1.job_id, "101");
    let job2 = assert_first_job(&mut job_rx, Duration::from_secs(15), "E6-second").await;
    assert_eq!(job2.job_id, "102", "E6: session must keep mining after both frames");

    share_tx.send(test_share(&job2, "badc0de")).await.expect("share send");
    pool.await_verdict(Duration::from_secs(20), "E6").await;
    let accepted = await_status_matching(
        &mut status_rx,
        Duration::from_secs(10),
        "E6",
        |s| matches!(s, StratumStatus::ShareAccepted { .. }),
    )
    .await;
    assert!(matches!(accepted, StratumStatus::ShareAccepted { .. }));

    client.abort();
}

// ===========================================================================
// D. Job Declaration — negotiation + the production send-site exchange
// (jd feature)
//
// HONEST SCOPE (jd-send-site lane, 2026-10-13): the `JdClient` persistent
// session now DRIVES the full Job Declaration exchange from a production
// send site (`maybe_publish_candidate` in `src/v2/jd.rs`): `DeclareMiningJob`
// is sent per fresh token+template (CoinbaseOnly declares an empty txid
// list; FullTemplate fetches the template transactions over TDP
// `RequestTransactionData` and declares their double-SHA256 wtxids),
// `DeclareMiningJobSuccess` publishes the candidate with the JDS's
// possibly-rotated token, `DeclareMiningJobError` is job-level (template
// abandoned, session survives) unless it answers a token request (D5),
// `ProvideMissingTransactions` demands are answered from the fetched
// transaction data, and `PushSolution` frames are forwarded from the
// solution ingress channel. Coverage: negotiation + full exchange e2e
// against strict scripted TP + JDS counterparties (D1/D2/D5/D6/D7) and
// strict byte-layout conformance of every JD/TDP codec in both directions
// (D3/D4) — layouts per the SV2 JDP/TDP message definitions the codecs
// implement (types.rs ids; `src/v2/jd.rs` field orders).
// ===========================================================================

/// Strict validator for a JD-endpoint `SetupConnection` (TP protocol 2 or
/// JDS protocol 1): same layout law as `validate_setup_connection`, but the
/// JD client identifies itself as device `dcentos-jdc` and carries
/// protocol-specific flags.
#[cfg(feature = "jd")]
fn validate_jd_setup_connection(
    frame: &Sv2Frame,
    port: u16,
    protocol: u8,
    expect_flags: u32,
) -> Result<(), String> {
    let what = if protocol == PROTOCOL_TEMPLATE_DISTRIBUTION {
        "SetupConnection(TP)"
    } else {
        "SetupConnection(JDS)"
    };
    if frame.header.extension_type != 0x0000 {
        return Err(format!("{} extension_type 0x{:04x} != 0x0000", what, frame.header.extension_type));
    }
    if frame.header.msg_type != common::SETUP_CONNECTION {
        return Err(format!("{} msg_type 0x{:02x} != 0x00", what, frame.header.msg_type));
    }
    let mut c = Cursor::new(what, &frame.payload);
    let got_protocol = c.u8("protocol")?;
    let min_version = c.u16le("min_version")?;
    let max_version = c.u16le("max_version")?;
    let flags = c.u32le("flags")?;
    let host = c.str0_255("endpoint_host")?;
    let endpoint_port = c.u16le("endpoint_port")?;
    let vendor = c.str0_255("vendor")?;
    let hardware = c.str0_255("hardware_version")?;
    let firmware = c.str0_255("firmware")?;
    let device_id = c.str0_255("device_id")?;
    c.done()?;
    if got_protocol != protocol {
        return Err(format!("{} protocol {} != {}", what, got_protocol, protocol));
    }
    if min_version != 2 || max_version != 2 {
        return Err(format!("{} version window [{}, {}] != [2, 2]", what, min_version, max_version));
    }
    if flags != expect_flags {
        return Err(format!("{} flags 0x{:08x} != 0x{:08x}", what, flags, expect_flags));
    }
    if host != "127.0.0.1" || endpoint_port != port {
        return Err(format!("{} endpoint {}:{} != connected pair", what, host, endpoint_port));
    }
    if vendor != "D-Central Technologies"
        || hardware != "DCENT_OS"
        || firmware != "dcentrald"
        || device_id != "dcentos-jdc"
    {
        return Err(format!(
            "{} identity [{}/{}/{}/{}] != [D-Central Technologies/DCENT_OS/dcentrald/dcentos-jdc]",
            what, vendor, hardware, firmware, device_id
        ));
    }
    Ok(())
}

/// Strict-parse an `AllocateMiningJobToken` (user_identifier STR0_255 +
/// request_id u32 — no trailing bytes).
#[cfg(feature = "jd")]
fn parse_allocate_token(frame: &Sv2Frame) -> Result<(String, u32), String> {
    if frame.header.extension_type != 0x0000 {
        return Err(format!(
            "AllocateMiningJobToken extension_type 0x{:04x} != 0x0000",
            frame.header.extension_type
        ));
    }
    let mut c = Cursor::new("AllocateMiningJobToken", &frame.payload);
    let user = c.str0_255("user_identifier")?;
    let request_id = c.u32le("request_id")?;
    c.done()?;
    Ok((user, request_id))
}

/// Grant a token exactly the way a spec-conformant JDS does
/// (request_id echo + mining_job_token B0_255 + coinbase_tx_outputs
/// B0_64K, Coinbase-only 1-output grant shape).
#[cfg(feature = "jd")]
async fn reply_token_grant(
    session: &mut ServerSession,
    request_id: u32,
    index: u32,
) -> Result<(), String> {
    let token = format!("conf-jds-token-{:04}", index).into_bytes();
    let mut outputs_blob = Vec::with_capacity(12);
    outputs_blob.push(1); // CompactSize: 1 pool output
    outputs_blob.extend_from_slice(&5_000_000_000u64.to_le_bytes());
    outputs_blob.push(1); // script len
    outputs_blob.push(0x51); // OP_TRUE
    let mut p = Vec::with_capacity(8 + 1 + token.len() + 2 + outputs_blob.len());
    p.extend_from_slice(&request_id.to_le_bytes());
    p.push(token.len() as u8);
    p.extend_from_slice(&token);
    p.extend_from_slice(&(outputs_blob.len() as u16).to_le_bytes());
    p.extend_from_slice(&outputs_blob);
    session
        .write_frame(job_declaration::ALLOCATE_MINING_JOB_TOKEN_SUCCESS, &p)
        .await
}

/// One full strict Template Provider connection: validates SetupConnection
/// (protocol 2, flags 0) and CoinbaseOutputConstraints (u32 size + u16
/// sigops, JdConfig defaults 512/0) at the byte level, then streams the
/// deterministic template-7 pair and parks until the client disconnects.
///
/// While parked it also serves `RequestTransactionData` for template 7 with
/// the deterministic two-transaction fixture ([`conf_tp_txs`]) — the
/// full-template declaration path (jd-send-site lane) fetches these before
/// declaring their wtxids.
#[cfg(feature = "jd")]
async fn jd_tp_connection(listener: &TcpListener, label: &'static str) -> Result<(), String> {
    let (mut stream, _) = listener
        .accept()
        .await
        .map_err(|e| format!("{} TP accept failed: {}", label, e))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("{} TP local_addr failed: {}", label, e))?
        .port();

    let setup = tokio::time::timeout(Duration::from_secs(15), read_plain_frame(&mut stream))
        .await
        .map_err(|_| format!("{} TP SetupConnection timed out", label))?
        .map_err(|e| format!("{} TP setup read failed: {}", label, e))?;
    validate_jd_setup_connection(&setup, port, PROTOCOL_TEMPLATE_DISTRIBUTION, 0)?;
    let mut ok = Vec::with_capacity(6);
    ok.extend_from_slice(&2u16.to_le_bytes());
    ok.extend_from_slice(&0u32.to_le_bytes());
    write_plain_frame(&mut stream, common::SETUP_CONNECTION_SUCCESS, &ok)
        .await
        .map_err(|e| format!("{} TP setup reply failed: {}", label, e))?;

    let constraints = tokio::time::timeout(Duration::from_secs(15), read_plain_frame(&mut stream))
        .await
        .map_err(|_| format!("{} TP CoinbaseOutputConstraints timed out", label))?
        .map_err(|e| format!("{} TP constraints read failed: {}", label, e))?;
    if constraints.header.msg_type != template_distribution::COINBASE_OUTPUT_CONSTRAINTS {
        return Err(format!(
            "{} TP expected CoinbaseOutputConstraints(0x70), got 0x{:02x}",
            label, constraints.header.msg_type
        ));
    }
    let mut c = Cursor::new("CoinbaseOutputConstraints", &constraints.payload);
    let max_size = c.u32le("max_additional_size")?;
    let max_sigops = c.u16le("max_additional_sigops")?;
    c.done()?;
    if max_size != 512 || max_sigops != 0 {
        return Err(format!(
            "{} TP constraints ({}, {}) != JdConfig defaults (512, 0)",
            label, max_size, max_sigops
        ));
    }

    // Deterministic template 7 (mirrors the MockJdServer fixture values).
    let mut t = Vec::with_capacity(128);
    t.extend_from_slice(&7u64.to_le_bytes()); // template_id
    t.push(0); // future_template = false
    t.extend_from_slice(&0x2000_0000u32.to_le_bytes()); // version
    t.extend_from_slice(&2u32.to_le_bytes()); // coinbase_tx_version
    let prefix: [u8; 8] = [0x02, 0, 0, 0, 0, 0, 0, 0];
    t.push(prefix.len() as u8);
    t.extend_from_slice(&prefix);
    t.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // input sequence
    t.extend_from_slice(&3_125_000_000u64.to_le_bytes()); // value remaining
    t.extend_from_slice(&1u32.to_le_bytes()); // outputs count
    t.extend_from_slice(&9u16.to_le_bytes()); // outputs blob len (B0_64K)
    t.extend_from_slice(&[0u8; 9]); // placeholder output
    t.extend_from_slice(&0u32.to_le_bytes()); // locktime
    t.push(1); // merkle count
    t.extend_from_slice(&[0x33u8; 32]);
    write_plain_frame(&mut stream, template_distribution::NEW_TEMPLATE, &t)
        .await
        .map_err(|e| format!("{} TP NewTemplate send failed: {}", label, e))?;

    let mut ph = Vec::with_capacity(80);
    ph.extend_from_slice(&7u64.to_le_bytes());
    ph.extend_from_slice(&[0x77u8; 32]);
    ph.extend_from_slice(&1_730_000_000u32.to_le_bytes());
    ph.extend_from_slice(&0x1d00_ffffu32.to_le_bytes());
    ph.extend_from_slice(&[0xFFu8; 32]);
    write_plain_frame(&mut stream, template_distribution::SET_NEW_PREV_HASH, &ph)
        .await
        .map_err(|e| format!("{} TP SetNewPrevHash send failed: {}", label, e))?;

    // Park until the client disconnects (bounded so a stuck client cannot
    // hang the verdict). While parked, serve RequestTransactionData for
    // template 7 with the deterministic fixture (the full-template send
    // site fetches it before declaring wtxids).
    loop {
        match tokio::time::timeout(Duration::from_secs(30), read_plain_frame(&mut stream)).await {
            Ok(Ok(frame)) => {
                if frame.header.msg_type == template_distribution::REQUEST_TRANSACTION_DATA {
                    let mut c = Cursor::new("RequestTransactionData", &frame.payload);
                    let template_id = c.u64le("template_id")?;
                    c.done()?;
                    if template_id != 7 {
                        return Err(format!(
                            "{} TP RequestTransactionData for template {} — only 7 was streamed",
                            label, template_id
                        ));
                    }
                    write_plain_frame(
                        &mut stream,
                        template_distribution::REQUEST_TRANSACTION_DATA_SUCCESS,
                        &conf_rtd_success_payload(7),
                    )
                    .await
                    .map_err(|e| format!("{} TP RTD reply failed: {}", label, e))?;
                }
                continue;
            }
            _ => return Ok(()),
        }
    }
}

/// Deterministic serialized-transaction fixtures the scripted TP serves via
/// `RequestTransactionDataSuccess`. Opaque byte blobs by design: the surface
/// under test is the ORDER and the double-SHA256 wtxid derivation over the
/// exact bytes, not consensus validity of the transactions themselves.
#[cfg(feature = "jd")]
fn conf_tp_txs() -> Vec<Vec<u8>> {
    vec![
        vec![
            0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x02,
            0x00, 0xca, 0x9a, 0x3b, 0x00, 0x00, 0x00, 0x00, 0x19, 0x76, 0xa9, 0x14, 0xaa,
        ],
        vec![
            0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x03,
            0x00, 0xe1, 0xf5, 0x05, 0x2a, 0x01, 0x00, 0x00, 0x00, 0x17, 0xa9, 0x14, 0xbb,
        ],
    ]
}

/// wtxid (double-SHA256) of a serialized transaction — the strict script
/// recomputes what the client must have declared from the exact bytes the
/// TP served.
#[cfg(feature = "jd")]
fn conf_wtxid(tx: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    let mid = sha2::Sha256::digest(tx);
    let out = sha2::Sha256::digest(mid);
    let mut w = [0u8; 32];
    w.copy_from_slice(&out);
    w
}

/// `RequestTransactionDataSuccess` payload (template_id + excess_data
/// B0_64K + transaction_list SEQ0_64K[B0_16M]) for the fixture transactions.
#[cfg(feature = "jd")]
fn conf_rtd_success_payload(template_id: u64) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&template_id.to_le_bytes());
    p.extend_from_slice(&0u16.to_le_bytes()); // excess_data B0_64K: empty
    let txs = conf_tp_txs();
    p.extend_from_slice(&(txs.len() as u16).to_le_bytes());
    for tx in txs {
        let len = tx.len() as u32;
        p.extend_from_slice(&len.to_le_bytes()[..3]); // u24 length
        p.extend_from_slice(&tx);
    }
    p
}

/// Strict-parse a `DeclareMiningJob` (0x57) sent by the production send
/// site: header law + payload field order request_id u32, mining_job_token
/// B0_255, version u32, coinbase_tx_prefix B0_64K, coinbase_tx_suffix
/// B0_64K, wtxid_list SEQ0_64K[U256], excess_data B0_64K — fully consumed.
#[cfg(feature = "jd")]
fn parse_declare_mining_job(
    frame: &Sv2Frame,
) -> Result<
    (
        u32,
        Vec<u8>,
        u32,
        Vec<u8>,
        Vec<u8>,
        Vec<[u8; 32]>,
        Vec<u8>,
    ),
    String,
> {
    if frame.header.extension_type != 0x0000 {
        return Err(format!(
            "DeclareMiningJob extension_type 0x{:04x} != 0x0000",
            frame.header.extension_type
        ));
    }
    if frame.header.msg_type != job_declaration::DECLARE_MINING_JOB {
        return Err(format!(
            "expected DeclareMiningJob(0x57), got 0x{:02x}",
            frame.header.msg_type
        ));
    }
    let mut p = Cursor::new("DeclareMiningJob(payload)", &frame.payload);
    let request_id = p.u32le("request_id")?;
    let token = p.b0_255("mining_job_token")?;
    let version = p.u32le("version")?;
    let prefix = p.b0_64k("coinbase_tx_prefix")?;
    let suffix = p.b0_64k("coinbase_tx_suffix")?;
    let count = p.u16le("wtxid_count")?;
    let mut wtxids = Vec::with_capacity(count as usize);
    for i in 0..count {
        wtxids.push(p.u256(&format!("wtxid[{}]", i))?);
    }
    let excess = p.b0_64k("excess_data")?;
    p.done()?;
    Ok((request_id, token, version, prefix, suffix, wtxids, excess))
}

/// The `coinbase_tx_suffix` the send site must declare for template 7 with
/// the mock JDS grant: input nSequence (template: 0xffff_ffff) || merged
/// outputs blob (CompactSize count 2 = JDS pool output with its value
/// REWRITTEN to the template's coinbase-value-remaining + template's
/// placeholder output) || locktime (0). Mirrors
/// `build_custom_coinbase_outputs` + `declare_coinbase_suffix` on the
/// client side — built here INDEPENDENTLY from the fixture constants.
#[cfg(feature = "jd")]
fn conf_expected_declare_suffix() -> Vec<u8> {
    let mut pool_output = Vec::with_capacity(11);
    pool_output.extend_from_slice(&3_125_000_000u64.to_le_bytes()); // value rewritten
    pool_output.push(1); // script len
    pool_output.push(0x51); // OP_TRUE
    let mut suffix = Vec::new();
    suffix.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // nsequence
    suffix.push(2); // CompactSize total output count (1 pool + 1 template)
    suffix.extend_from_slice(&pool_output);
    suffix.extend_from_slice(&[0u8; 9]); // template placeholder output
    suffix.extend_from_slice(&0u32.to_le_bytes()); // locktime
    suffix
}

/// Validate a strictly-parsed declaration against the template-7 + grant
/// fixtures. `expect_wtxids` is `None` for CoinbaseOnly (empty list) or the
/// recomputed fixture wtxids for FullTemplate.
#[cfg(feature = "jd")]
fn validate_declare_payload(
    parsed: (u32, Vec<u8>, u32, Vec<u8>, Vec<u8>, Vec<[u8; 32]>, Vec<u8>),
    expect_request_id: u32,
    expect_token: &[u8],
    expect_wtxids: Option<&[[u8; 32]]>,
) -> Result<(), String> {
    let (request_id, token, version, prefix, suffix, wtxids, excess) = parsed;
    if request_id != expect_request_id {
        return Err(format!(
            "DeclareMiningJob request_id {} != {} (per-session monotonic id space)",
            request_id, expect_request_id
        ));
    }
    if token != expect_token {
        return Err(format!(
            "DeclareMiningJob token {:?} != the granted {:?} (single-use token discipline)",
            String::from_utf8_lossy(&token),
            String::from_utf8_lossy(expect_token)
        ));
    }
    if version != 0x2000_0000 {
        return Err(format!("DeclareMiningJob version 0x{:08x} != 0x2000_0000", version));
    }
    let expect_prefix: Vec<u8> = vec![0x02, 0, 0, 0, 0, 0, 0, 0];
    if prefix != expect_prefix {
        return Err(format!(
            "DeclareMiningJob coinbase_tx_prefix {:?} != template 7 prefix {:?}",
            prefix, expect_prefix
        ));
    }
    let expect_suffix = conf_expected_declare_suffix();
    if suffix != expect_suffix {
        return Err(format!(
            "DeclareMiningJob coinbase_tx_suffix {:?} != expected {:?} \
             (nsequence || merged outputs || locktime)",
            suffix, expect_suffix
        ));
    }
    match expect_wtxids {
        None => {
            if !wtxids.is_empty() {
                return Err(format!(
                    "CoinbaseOnly declaration carries {} wtxids — must be empty",
                    wtxids.len()
                ));
            }
        }
        Some(expected) => {
            if wtxids != expected {
                return Err(format!(
                    "FullTemplate declaration wtxid list {:02x?} != double-SHA256 of the \
                     served transactions {:02x?}",
                    wtxids, expected
                ));
            }
        }
    }
    if !excess.is_empty() {
        return Err(format!("DeclareMiningJob excess_data {:?} != empty", excess));
    }
    Ok(())
}

/// Accept + Noise handshake + strict SetupConnection validation + success
/// reply on a scripted JDS listener.
#[cfg(feature = "jd")]
async fn jd_jds_accept_and_setup(
    listener: &TcpListener,
    expect_flags: u32,
    label: &'static str,
) -> Result<ServerSession, String> {
    let mut stream = accept_bounded(listener, label).await;
    let (recv_key, send_key) =
        server_noise_handshake(&mut stream, CONF_JDS_E_SEED, CONF_JDS_S_SEED)
            .await
            .map_err(|e| format!("{} JDS handshake failed: {}", label, e))?;
    let mut s = ServerSession::new(stream, send_key, recv_key, label);
    let port = listener
        .local_addr()
        .map_err(|e| format!("{} JDS local_addr failed: {}", label, e))?
        .port();
    let setup = read_bounded(&mut s, 10, "JDS SetupConnection").await?;
    validate_jd_setup_connection(&setup, port, PROTOCOL_JOB_DECLARATION, expect_flags)?;
    reply_setup_success(&mut s).await?;
    Ok(s)
}

/// Scripted JDS grant+declare session: every `AllocateMiningJobToken` is
/// strict-validated (user identity + monotonic request ids from 1) and
/// granted, then the production send site's `DeclareMiningJob` (next
/// monotonic id) is strict-validated against the template-7 + grant
/// fixtures and answered with `DeclareMiningJobSuccess` — echoing the
/// request id and either an EMPTY `new_mining_job_token` (`rotate_token =
/// false`) or a fresh rotated token (`rotate_token = true`, exercising the
/// client's swap-to-declared-token path). Ends with a verdict once the
/// client disconnects after the full token → declare exchange.
#[cfg(feature = "jd")]
async fn jd_jds_grant_session(
    listener: &TcpListener,
    expect_flags: u32,
    rotate_token: bool,
    label: &'static str,
) -> Result<String, String> {
    let mut s = jd_jds_accept_and_setup(listener, expect_flags, label).await?;
    let mut request_ids: Vec<u32> = Vec::new();
    let full_template = expect_flags & DECLARE_TX_DATA != 0;
    let expect_wtxids: Option<Vec<[u8; 32]>> = if full_template {
        Some(conf_tp_txs().iter().map(|tx| conf_wtxid(tx)).collect())
    } else {
        None
    };
    let mut declared: Option<u32> = None;
    let mut rotated_token_sent = false;
    loop {
        let frame = match s.read_frame().await {
            Ok(frame) => frame,
            Err(_) => {
                if declared.is_some() {
                    return Ok(format!(
                        "FLAGS:{} REQIDS:{:?} DECLARED:{} ROTATED:{}",
                        expect_flags,
                        request_ids,
                        declared.unwrap_or(0),
                        rotated_token_sent
                    ));
                }
                if request_ids.len() >= 2 {
                    return Ok(format!(
                        "FLAGS:{} REQIDS:{:?} DECLARED:none",
                        expect_flags, request_ids
                    ));
                }
                return Err(format!(
                    "connection ended after {} token request(s) — expected the ring \
                     replacement + the declaration from the production send site",
                    request_ids.len()
                ));
            }
        };
        match frame.header.msg_type {
            job_declaration::ALLOCATE_MINING_JOB_TOKEN => {
                let (user, request_id) = parse_allocate_token(&frame)?;
                if user != "dcentos-jdc" {
                    return Err(format!(
                        "user_identifier {:?} != the default JD identity \"dcentos-jdc\"",
                        user
                    ));
                }
                let expected = request_ids.len() as u32 + 1;
                if request_id != expected {
                    return Err(format!(
                        "request_id {} != {} (per-session monotonic from 1; seen {:?})",
                        request_id, expected, request_ids
                    ));
                }
                request_ids.push(request_id);
                // A failed grant write after the ring-replacement request
                // means the test observed candidate-ready and aborted the
                // client mid-reply — the disconnect IS the expected end.
                if reply_token_grant(&mut s, request_id, request_id)
                    .await
                    .is_err()
                {
                    if request_ids.len() >= 2 {
                        return Ok(format!(
                            "FLAGS:{} REQIDS:{:?} DECLARED:none",
                            expect_flags, request_ids
                        ));
                    }
                    return Err(format!(
                        "grant write failed after {} request(s) — client vanished before the \
                         ring-replacement request completed",
                        request_ids.len()
                    ));
                }
            }
            job_declaration::DECLARE_MINING_JOB => {
                if declared.is_some() {
                    return Err("a second DeclareMiningJob arrived — one per template".to_string());
                }
                let parsed = parse_declare_mining_job(&frame)?;
                // The consumed token is the FIRST grant (request 1): the
                // candidate consumed it before the ring-replacement request.
                let expect_token = format!("conf-jds-token-{:04}", 1).into_bytes();
                validate_declare_payload(
                    parsed,
                    3,
                    &expect_token,
                    expect_wtxids.as_deref(),
                )?;
                declared = Some(3);
                // DeclareMiningJobSuccess: request_id echo + new token.
                let new_token = if rotate_token {
                    rotated_token_sent = true;
                    format!("conf-jds-declared-{:04}", 3).into_bytes()
                } else {
                    Vec::new() // empty ⇒ client keeps the granted token
                };
                let mut p = Vec::with_capacity(8);
                p.extend_from_slice(&3u32.to_le_bytes());
                p.push(new_token.len() as u8);
                p.extend_from_slice(&new_token);
                s.write_frame(job_declaration::DECLARE_MINING_JOB_SUCCESS, &p)
                    .await?;
            }
            other => {
                return Err(format!(
                    "unexpected JDS message 0x{:02x} — only token allocation and the \
                     job-declaration exchange may appear on this connection",
                    other
                ));
            }
        }
    }
}

/// Two-listener scripted chassis for JD endpoint pairs (TP + JDS).
#[cfg(feature = "jd")]
struct ScriptedJdPair {
    tp_addr: SocketAddr,
    jds_addr: SocketAddr,
    verdict_rx: oneshot::Receiver<Result<String, String>>,
}

#[cfg(feature = "jd")]
async fn spawn_jd_pair<F, Fut>(script: F) -> ScriptedJdPair
where
    F: FnOnce(TcpListener, TcpListener) -> Fut + Send + 'static,
    Fut: Future<Output = Result<String, String>> + Send + 'static,
{
    let tp_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("scripted TP bind failed");
    let jds_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("scripted JDS bind failed");
    let tp_addr = tp_listener
        .local_addr()
        .expect("scripted TP local_addr failed");
    let jds_addr = jds_listener
        .local_addr()
        .expect("scripted JDS local_addr failed");
    let (verdict_tx, verdict_rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = verdict_tx.send(script(tp_listener, jds_listener).await);
    });
    ScriptedJdPair {
        tp_addr,
        jds_addr,
        verdict_rx,
    }
}

#[cfg(feature = "jd")]
impl ScriptedJdPair {
    async fn await_verdict(self, timeout: Duration, label: &str) -> String {
        match tokio::time::timeout(timeout, self.verdict_rx).await {
            Ok(Ok(Ok(summary))) => summary,
            Ok(Ok(Err(e))) => panic!("[{}] strict JD counterparty rejected the client: {}", label, e),
            Ok(Err(_)) => panic!("[{}] JD counterparty script dropped its verdict channel", label),
            Err(_) => panic!("[{}] JD counterparty script did not finish within {:?}", label, timeout),
        }
    }
}

/// Spawn `JdClient::run_persistent_session` (the production session loop)
/// against a config pointing at the given loopback TP/JDS pair — no
/// solution ingress attached (the default production shape today).
#[cfg(feature = "jd")]
fn spawn_jd_client(
    config: JdConfig,
) -> (
    tokio::sync::watch::Receiver<JdStatus>,
    tokio::task::JoinHandle<()>,
) {
    spawn_jd_client_opt(config, None)
}

/// Spawn the production session loop with an OPTIONAL solution ingress
/// (`Some(rx)` attaches the `PushSolution` send-site channel).
#[cfg(feature = "jd")]
fn spawn_jd_client_opt(
    config: JdConfig,
    solution_rx: Option<mpsc::Receiver<PushSolution>>,
) -> (
    tokio::sync::watch::Receiver<JdStatus>,
    tokio::task::JoinHandle<()>,
) {
    let (status_tx, status_rx) = tokio::sync::watch::channel(JdStatus::default());
    let handle = tokio::spawn(async move {
        let mut client = JdClient::new(config);
        if let Some(rx) = solution_rx {
            client = client.with_solution_rx(rx);
        }
        client.run_persistent_session(status_tx).await;
    });
    (status_rx, handle)
}

#[cfg(feature = "jd")]
fn jd_config_for(mode: JdMode, tp_addr: SocketAddr, jds_addr: SocketAddr) -> JdConfig {
    JdConfig {
        enabled: true,
        mode,
        template_provider_url: format!("sv2+tcp://{}", tp_addr),
        job_declarator_url: format!("sv2+tcp://{}", jds_addr),
        ..Default::default()
    }
}

/// **D1 — `FullTemplate` mode: DECLARE_TX_DATA negotiation + the full
/// production send-site declaration, e2e.**
///
/// Drives the REAL `JdClient::run_persistent_session` against a strict
/// scripted TP + JDS. Byte-level assertions: TP `SetupConnection` (protocol
/// 2, flags 0, identity `dcentos-jdc`), `CoinbaseOutputConstraints`
/// (u32 512 + u16 0, no trailing bytes), JDS `SetupConnection` with
/// **flags == 0x1** (`DECLARE_TX_DATA` — the full-tx mode bit), the
/// `AllocateMiningJobToken` layout (identity + request_id), and the
/// per-session request-id discipline 1 → 2 (initial allocation + the
/// ring-replacement request fired by the declaration step). The send
/// site's `DeclareMiningJob` (request_id 3) is strict-validated: token ==
/// the FIRST grant, version/prefix from template 7, suffix = nsequence ||
/// merged outputs || locktime, and the wtxid list == double-SHA256 of the
/// exact transactions the TP served via `RequestTransactionData`. The JDS
/// replies with a ROTATED token and the client must publish the candidate
/// carrying it (watch-side assertion).
#[cfg(feature = "jd")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conformance_jd_full_template_negotiates_declare_tx_data_flag() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let jd = spawn_jd_pair(|tp_listener, jds_listener| async move {
        let (tp_res, jds_res) = tokio::join!(
            jd_tp_connection(&tp_listener, "D1-tp"),
            jd_jds_grant_session(&jds_listener, DECLARE_TX_DATA, true, "D1-jds"),
        );
        tp_res?;
        jds_res
    })
    .await;

    let (mut jd_status_rx, jd_supervisor) =
        spawn_jd_client(jd_config_for(JdMode::FullTemplate, jd.tp_addr, jd.jds_addr));

    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let candidate_token = loop {
        let status = jd_status_rx.borrow_and_update().clone();
        if status.custom_job_candidate_ready {
            let candidate = status.custom_job_candidate.expect("ready ⇒ candidate");
            assert_eq!(candidate.template_id, 7, "D1: declared template");
            assert_eq!(status.last_declared_job_id, Some(3), "D1: declare request id");
            break candidate.mining_job_token;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("[D1] JD persistent session never declared + published a candidate");
        }
        if jd_status_rx.changed().await.is_err() {
            panic!("[D1] JD status watch closed before candidate ready");
        }
    };
    assert_eq!(
        candidate_token,
        format!("conf-jds-declared-{:04}", 3).into_bytes(),
        "D1: candidate must carry the JDS's ROTATED token from DeclareMiningJobSuccess"
    );

    jd_supervisor.abort();
    let verdict = jd.await_verdict(Duration::from_secs(20), "D1").await;
    assert!(
        verdict.starts_with("FLAGS:1 REQIDS:[1, 2] DECLARED:3 ROTATED:true"),
        "D1: verdict {:?} != FLAGS:1 REQIDS:[1, 2] DECLARED:3 ROTATED:true \
         (DECLARE_TX_DATA negotiated, send-site declaration validated, token rotated)",
        verdict
    );
}

/// **D2 — `CoinbaseOnly` mode: zero flags + an EMPTY wtxid declaration
/// (negative counterpart of D1).**
///
/// Identical chassis with `JdMode::CoinbaseOnly`: the JDS `SetupConnection`
/// must carry **flags == 0** — the privacy-preserving default must NOT
/// declare transaction data — and the send site's `DeclareMiningJob` must
/// carry an EMPTY wtxid list (the pool sees the coinbase commitment, not
/// the transaction set). The JDS keeps the token (no rotation) and the
/// candidate publishes with the ORIGINAL granted token.
#[cfg(feature = "jd")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conformance_jd_coinbase_only_negotiates_zero_flags() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let jd = spawn_jd_pair(|tp_listener, jds_listener| async move {
        let (tp_res, jds_res) = tokio::join!(
            jd_tp_connection(&tp_listener, "D2-tp"),
            jd_jds_grant_session(&jds_listener, 0, false, "D2-jds"),
        );
        tp_res?;
        jds_res
    })
    .await;

    let (mut jd_status_rx, jd_supervisor) =
        spawn_jd_client(jd_config_for(JdMode::CoinbaseOnly, jd.tp_addr, jd.jds_addr));

    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let candidate_token = loop {
        let status = jd_status_rx.borrow_and_update().clone();
        if status.custom_job_candidate_ready {
            let candidate = status.custom_job_candidate.expect("ready ⇒ candidate");
            assert_eq!(candidate.template_id, 7, "D2: declared template");
            break candidate.mining_job_token;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("[D2] JD persistent session never declared + published a candidate");
        }
        if jd_status_rx.changed().await.is_err() {
            panic!("[D2] JD status watch closed before candidate ready");
        }
    };
    assert_eq!(
        candidate_token,
        format!("conf-jds-token-{:04}", 1).into_bytes(),
        "D2: empty new_mining_job_token ⇒ candidate keeps the ORIGINAL granted token"
    );

    jd_supervisor.abort();
    let verdict = jd.await_verdict(Duration::from_secs(20), "D2").await;
    assert!(
        verdict.starts_with("FLAGS:0 REQIDS:[1, 2] DECLARED:3 ROTATED:false"),
        "D2: verdict {:?} != FLAGS:0 REQIDS:[1, 2] DECLARED:3 ROTATED:false \
         (CoinbaseOnly: no DECLARE_TX_DATA, empty wtxid declaration)",
        verdict
    );
}

/// **D3 — full-tx declaration codecs: strict layouts both directions.**
///
/// `DeclareMiningJob::to_frame` (0x57): header law (ext 0x0000, msg 0x57,
/// u24 payload length) + payload field order request_id u32, mining_job_token
/// B0_255, version u32, coinbase_tx_prefix B0_64K, coinbase_tx_suffix
/// B0_64K, wtxid_list SEQ0_64K[U256] (u16 count), excess_data B0_64K — fully
/// consumed, then decoded back equal. `DeclareMiningJobSuccess` and
/// `DeclareMiningJobError` decode their spec shapes; a truncated error is
/// rejected. `ProvideMissingTransactions` decodes request_id +
/// SEQ0_64K[U16] positions exactly; a truncated list is rejected.
/// `ProvideMissingTransactionsSuccess::to_bytes` encodes request_id +
/// SEQ0_64K[B0_16M] (u16 count, u24-length elements) exactly.
#[cfg(feature = "jd")]
#[test]
fn conformance_jd_fulltx_declare_and_missing_tx_codec_layouts() {
    // ── DeclareMiningJob: full wire frame, byte for byte. ──
    let msg = DeclareMiningJob {
        request_id: 42,
        mining_job_token: b"jds-token-0007".to_vec(),
        version: 0x2000_0000,
        coinbase_tx_prefix: vec![0x02, 0, 0, 0, 0, 0, 0, 0],
        coinbase_tx_suffix: vec![0xFF, 0xFE, 0xFD, 0xFC],
        wtxid_list: vec![[0x11u8; 32], [0x22u8; 32], [0x33u8; 32]],
        excess_data: vec![0xAB, 0xCD],
    };
    let frame = msg.to_frame().expect("DeclareMiningJob::to_frame");
    let mut c = Cursor::new("DeclareMiningJob(frame)", &frame);
    let ext = c.u16le("extension_type").expect("ext");
    let msg_type = c.u8("msg_type").expect("msg_type");
    let payload_len = c.u24le("payload_len").expect("payload_len");
    assert_eq!(ext, 0x0000, "D3: DeclareMiningJob rides the core extension");
    assert_eq!(msg_type, job_declaration::DECLARE_MINING_JOB, "D3: msg_type 0x57");
    let payload = &frame[6..];
    assert_eq!(payload_len, payload.len(), "D3: header u24 length must match the payload");

    let mut p = Cursor::new("DeclareMiningJob(payload)", payload);
    assert_eq!(p.u32le("request_id").unwrap(), 42);
    assert_eq!(p.b0_255("mining_job_token").unwrap(), b"jds-token-0007".to_vec());
    assert_eq!(p.u32le("version").unwrap(), 0x2000_0000);
    assert_eq!(p.b0_64k("coinbase_tx_prefix").unwrap(), vec![0x02, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(p.b0_64k("coinbase_tx_suffix").unwrap(), vec![0xFF, 0xFE, 0xFD, 0xFC]);
    let wtxid_count = p.u16le("wtxid_count").unwrap();
    assert_eq!(wtxid_count, 3, "D3: wtxid_list is SEQ0_64K (u16 count)");
    assert_eq!(p.u256("wtxid[0]").unwrap(), [0x11u8; 32]);
    assert_eq!(p.u256("wtxid[1]").unwrap(), [0x22u8; 32]);
    assert_eq!(p.u256("wtxid[2]").unwrap(), [0x33u8; 32]);
    assert_eq!(p.b0_64k("excess_data").unwrap(), vec![0xAB, 0xCD]);
    p.done().expect("D3: DeclareMiningJob payload must be fully consumed");

    let decoded = DeclareMiningJob::from_bytes(payload).expect("roundtrip decode");
    assert_eq!(decoded, msg, "D3: DeclareMiningJob roundtrips");

    // ── DeclareMiningJobSuccess / DeclareMiningJobError (JDS → JDC). ──
    let mut ok = Vec::new();
    ok.extend_from_slice(&42u32.to_le_bytes());
    ok.push(5);
    ok.extend_from_slice(b"token");
    let success =
        DeclareMiningJobSuccess::from_bytes(&ok).expect("DeclareMiningJobSuccess decode");
    assert_eq!(success.request_id, 42);
    assert_eq!(success.new_mining_job_token, b"token".to_vec());

    let mut err = Vec::new();
    err.extend_from_slice(&7u32.to_le_bytes());
    err.push(b"invalid-job-path".len() as u8);
    err.extend_from_slice(b"invalid-job-path");
    err.extend_from_slice(&0u16.to_le_bytes()); // empty error_details B0_64K
    let error = DeclareMiningJobError::from_bytes(&err).expect("DeclareMiningJobError decode");
    assert_eq!(error.request_id, 7);
    assert_eq!(error.error_code, "invalid-job-path");
    assert!(error.error_details.is_empty());
    // Truncated error (no error_code at all) must be rejected, not guessed.
    assert!(
        DeclareMiningJobError::from_bytes(&7u32.to_le_bytes()).is_err(),
        "D3: truncated DeclareMiningJobError must fail to decode"
    );

    // ── ProvideMissingTransactions (JDS → JDC): exact positions. ──
    let mut pmt = Vec::new();
    pmt.extend_from_slice(&0x2Au32.to_le_bytes());
    pmt.extend_from_slice(&3u16.to_le_bytes());
    pmt.extend_from_slice(&0u16.to_le_bytes());
    pmt.extend_from_slice(&2u16.to_le_bytes());
    pmt.extend_from_slice(&5u16.to_le_bytes());
    let missing = ProvideMissingTransactions::from_bytes(&pmt)
        .expect("ProvideMissingTransactions decode");
    assert_eq!(missing.request_id, 0x2A);
    assert_eq!(missing.unknown_tx_position_list, vec![0u16, 2, 5]);
    // Truncated position list (count 2, one entry) must be rejected.
    let mut pmt_bad = Vec::new();
    pmt_bad.extend_from_slice(&1u32.to_le_bytes());
    pmt_bad.extend_from_slice(&2u16.to_le_bytes());
    pmt_bad.extend_from_slice(&0u16.to_le_bytes());
    assert!(
        ProvideMissingTransactions::from_bytes(&pmt_bad).is_err(),
        "D3: truncated unknown_tx_position_list must fail to decode"
    );

    // ── ProvideMissingTransactionsSuccess (JRC → JDS): SEQ0_64K[B0_16M]. ──
    let reply = ProvideMissingTransactionsSuccess {
        request_id: 0x2A,
        transaction_list: vec![vec![0xAA, 0xAA, 0xAA], vec![0xBB; 5]],
    };
    let bytes = reply.to_bytes().expect("ProvideMissingTransactionsSuccess::to_bytes");
    let mut c = Cursor::new("ProvideMissingTransactionsSuccess", &bytes);
    assert_eq!(c.u32le("request_id").unwrap(), 0x2A);
    let tx_count = c.u16le("tx_count").unwrap();
    assert_eq!(tx_count, 2, "D3: transaction_list is SEQ0_64K (u16 count)");
    let tx0_len = c.u24le("tx[0] len").unwrap();
    assert_eq!(tx0_len, 3, "D3: elements are B0_16M (u24 length)");
    assert_eq!(c.take(3, "tx[0]").unwrap(), &[0xAA, 0xAA, 0xAA]);
    let tx1_len = c.u24le("tx[1] len").unwrap();
    assert_eq!(tx1_len, 5);
    assert_eq!(c.take(5, "tx[1]").unwrap(), &[0xBB; 5]);
    c.done().expect("D3: ProvideMissingTransactionsSuccess must be fully consumed");
}

/// **D4 — `PushSolution` and TDP solution codecs: strict layouts.**
///
/// `PushSolution::to_bytes` (0x60 payload): extranonce B0_32, prev_hash
/// U256, nonce/ntime/nbits/version u32 each — byte-exact. TDP
/// `RequestTransactionData::to_bytes` (u64 LE template id) and
/// `RequestTransactionDataSuccess::from_bytes` (template_id + excess_data
/// B0_64K + transaction_list SEQ0_64K[B0_16M]), and
/// `SubmitSolution::to_bytes` (template_id u64, version/header_timestamp/
/// header_nonce u32, coinbase_tx B0_64K).
#[cfg(feature = "jd")]
#[test]
fn conformance_jd_push_solution_and_tdp_solution_codec_layouts() {
    // ── PushSolution (JRC → JDS on a found block). ──
    let push = PushSolution {
        extranonce: vec![0xDE, 0xAD, 0xBE, 0xEF],
        prev_hash: [0x77u8; 32],
        nonce: 0x1122_3344,
        ntime: 0x6710_a000,
        nbits: 0x1d00_ffff,
        version: 0x2000_0000,
    };
    let bytes = push.to_bytes().expect("PushSolution::to_bytes");
    let mut c = Cursor::new("PushSolution", &bytes);
    let en_len = c.u8("extranonce len").unwrap();
    assert_eq!(en_len, 4, "D4: extranonce is B0_32 (len byte + bytes)");
    assert_eq!(c.take(4, "extranonce").unwrap(), &[0xDE, 0xAD, 0xBE, 0xEF]);
    assert_eq!(c.u256("prev_hash").unwrap(), [0x77u8; 32]);
    assert_eq!(c.u32le("nonce").unwrap(), 0x1122_3344);
    assert_eq!(c.u32le("ntime").unwrap(), 0x6710_a000);
    assert_eq!(c.u32le("nbits").unwrap(), 0x1d00_ffff);
    assert_eq!(c.u32le("version").unwrap(), 0x2000_0000);
    c.done().expect("D4: PushSolution must be fully consumed");

    // ── TDP RequestTransactionData: bare u64 LE. ──
    let req = RequestTransactionData { template_id: 7 };
    assert_eq!(
        req.to_bytes(),
        7u64.to_le_bytes().to_vec(),
        "D4: RequestTransactionData is exactly the u64 template_id"
    );

    // ── TDP RequestTransactionDataSuccess: decode + shape. ──
    let mut rtds = Vec::new();
    rtds.extend_from_slice(&7u64.to_le_bytes());
    rtds.extend_from_slice(&2u16.to_le_bytes());
    rtds.extend_from_slice(&[0x00, 0x01]); // excess_data
    rtds.extend_from_slice(&2u16.to_le_bytes()); // tx count
    rtds.extend_from_slice(&4u32.to_le_bytes()[..3]); // tx[0] len (u24)
    rtds.extend_from_slice(&[0xCA; 4]);
    rtds.extend_from_slice(&2u32.to_le_bytes()[..3]); // tx[1] len
    rtds.extend_from_slice(&[0xFE, 0xFE]);
    let data = RequestTransactionDataSuccess::from_bytes(&rtds)
        .expect("RequestTransactionDataSuccess decode");
    assert_eq!(data.template_id, 7);
    assert_eq!(data.excess_data, vec![0x00, 0x01]);
    assert_eq!(data.transaction_list, vec![vec![0xCA; 4], vec![0xFE, 0xFE]]);

    // ── TDP SubmitSolution: full header + coinbase blob. ──
    let solution = SubmitSolution {
        template_id: 7,
        version: 0x2000_0000,
        header_timestamp: 1_730_000_000,
        header_nonce: 0x5566_7788,
        coinbase_tx: vec![0x02; 10],
    };
    let bytes = solution.to_bytes().expect("SubmitSolution::to_bytes");
    let mut c = Cursor::new("SubmitSolution", &bytes);
    assert_eq!(c.u64le("template_id").unwrap(), 7);
    assert_eq!(c.u32le("version").unwrap(), 0x2000_0000);
    assert_eq!(c.u32le("header_timestamp").unwrap(), 1_730_000_000);
    assert_eq!(c.u32le("header_nonce").unwrap(), 0x5566_7788);
    assert_eq!(c.b0_64k("coinbase_tx").unwrap(), vec![0x02; 10]);
    c.done().expect("D4: SubmitSolution must be fully consumed");
}

/// **D5 — `DeclareMiningJobError` on the token path: session teardown, then
/// a reconnect with a FRESH request-id space (negative, e2e).**
///
/// Session 1: the JDS answers the first `AllocateMiningJobToken` with
/// `DeclareMiningJobError` (request_id echo + error_code STR0_255 +
/// error_details B0_64K). The client must tear the JDS connection down
/// (EOF, no further frames) and surface the error state. Session 2 (after
/// the jittered backoff): a full fresh negotiation — and the first token
/// request must AGAIN carry request_id 1 (per-session id discipline; a
/// fresh Noise session has no resumption). The candidate then publishes
/// normally from session 2.
#[cfg(feature = "jd")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conformance_jd_declaration_error_tears_down_and_reconnects_fresh() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let jd = spawn_jd_pair(|tp_listener, jds_listener| async move {
        let tp = async {
            // Session 1 parks until the declaration error tears it down;
            // session 2 re-streams the template pair.
            jd_tp_connection(&tp_listener, "D5-tp-s1").await?;
            jd_tp_connection(&tp_listener, "D5-tp-s2").await
        };
        let jds = async {
            // ── Session 1: refuse the first allocation. ──
            let mut s1 = jd_jds_accept_and_setup(&jds_listener, 0, "D5-jds-s1").await?;
            let frame =
                read_bounded(&mut s1, 10, "session-1 AllocateMiningJobToken").await?;
            if frame.header.msg_type != job_declaration::ALLOCATE_MINING_JOB_TOKEN {
                return Err(format!(
                    "session 1 expected AllocateMiningJobToken(0x50), got 0x{:02x}",
                    frame.header.msg_type
                ));
            }
            let (user, request_id) = parse_allocate_token(&frame)?;
            if user != "dcentos-jdc" || request_id != 1 {
                return Err(format!(
                    "session 1 token request (user {:?}, request_id {}) != (\"dcentos-jdc\", 1)",
                    user, request_id
                ));
            }
            // DeclareMiningJobError: request_id u32 + error_code STR0_255 +
            // error_details B0_64K.
            let mut p = Vec::with_capacity(32);
            p.extend_from_slice(&request_id.to_le_bytes());
            let code = b"invalid-job-path";
            p.push(code.len() as u8);
            p.extend_from_slice(code);
            p.extend_from_slice(&0u16.to_le_bytes());
            s1.write_frame(job_declaration::DECLARE_MINING_JOB_ERROR, &p)
                .await?;
            s1.expect_closed_within(Duration::from_secs(5))
                .await
                .map_err(|e| {
                    format!("session 1 not torn down after DeclareMiningJobError: {}", e)
                })?;

            // ── Session 2: fresh handshake, request ids restart at 1. ──
            let mut s2 = jd_jds_accept_and_setup(&jds_listener, 0, "D5-jds-s2").await?;
            let frame2 =
                read_bounded(&mut s2, 15, "session-2 AllocateMiningJobToken").await?;
            if frame2.header.msg_type != job_declaration::ALLOCATE_MINING_JOB_TOKEN {
                return Err(format!(
                    "session 2 expected AllocateMiningJobToken(0x50), got 0x{:02x}",
                    frame2.header.msg_type
                ));
            }
            let (user2, request_id2) = parse_allocate_token(&frame2)?;
            if request_id2 != 1 {
                return Err(format!(
                    "session 2 request_id {} != 1 — a fresh Noise session must restart the \
                     per-session request-id space (no SV2 session resumption)",
                    request_id2
                ));
            }
            if user2 != "dcentos-jdc" {
                return Err(format!("session 2 user {:?} != \"dcentos-jdc\"", user2));
            }
            reply_token_grant(&mut s2, request_id2, 100).await?;
            // The production send site now DECLARES the template-7 job after
            // the ring-replacement request; answer it so the candidate
            // publishes, then park until the test aborts the client.
            loop {
                let frame = match s2.read_frame().await {
                    Ok(frame) => frame,
                    Err(_) => break,
                };
                match frame.header.msg_type {
                    job_declaration::ALLOCATE_MINING_JOB_TOKEN => {
                        let (_, rid) = parse_allocate_token(&frame)?;
                        reply_token_grant(&mut s2, rid, 100 + rid).await?;
                    }
                    job_declaration::DECLARE_MINING_JOB => {
                        let parsed = parse_declare_mining_job(&frame)?;
                        let expect_token = format!("conf-jds-token-{:04}", 100).into_bytes();
                        validate_declare_payload(parsed, 3, &expect_token, None)?;
                        let mut p = Vec::with_capacity(9);
                        p.extend_from_slice(&3u32.to_le_bytes());
                        p.push(0); // empty new_mining_job_token
                        s2.write_frame(job_declaration::DECLARE_MINING_JOB_SUCCESS, &p)
                            .await?;
                    }
                    other => {
                        return Err(format!(
                            "session 2 unexpected JDS message 0x{:02x}",
                            other
                        ));
                    }
                }
            }
            Ok::<String, String>("RID-RESTART-CONFIRMED".to_string())
        };
        let (tp_res, jds_res) = tokio::join!(tp, jds);
        tp_res?;
        jds_res
    })
    .await;

    let (mut jd_status_rx, jd_supervisor) =
        spawn_jd_client(jd_config_for(JdMode::CoinbaseOnly, jd.tp_addr, jd.jds_addr));

    // Observe, in order: the error/reconnecting state (with the wire error
    // code surfaced), then session 2 publishing a candidate.
    let mut saw_error_state = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let ready = {
            let st = jd_status_rx.borrow_and_update();
            if !st.custom_job_candidate_ready
                && st.runtime_state == "persistent_session_reconnecting"
                && st.last_error
                    .as_deref()
                    .is_some_and(|e| e.contains("invalid-job-path"))
            {
                saw_error_state = true;
            }
            st.custom_job_candidate_ready
        };
        if ready {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!(
                "[D5] JD session never recovered to a candidate (error state observed: {})",
                saw_error_state
            );
        }
        if jd_status_rx.changed().await.is_err() {
            panic!("[D5] JD status watch closed before recovery");
        }
    }
    assert!(
        saw_error_state,
        "D5: the DeclareMiningJobError must surface as persistent_session_reconnecting with the wire error code"
    );

    jd_supervisor.abort();
    let verdict = jd.await_verdict(Duration::from_secs(30), "D5").await;
    assert_eq!(verdict, "RID-RESTART-CONFIRMED", "D5: verdict");
}

/// **D6 — the FULL job-declaration exchange e2e: declare → missing-tx
/// demand → solution push (FullTemplate, jd-send-site lane).**
///
/// The counterparty script drives the complete spec exchange against the
/// REAL production send site:
///
/// 1. tokens (request ids 1 → 2, strict layout as in D1),
/// 2. the client fetches the template transactions over TDP
///    (`RequestTransactionData` strict-validated; served fixture txs),
/// 3. `DeclareMiningJob` (request_id 3): token/version/prefix/suffix/wtxid
///    layout strict-validated — the wtxids must equal double-SHA256 of the
///    served transactions,
/// 4. the JDS DEMANDS `ProvideMissingTransactions` for positions [1, 0]
///    (reverse order on purpose — positions index the declared list) and
///    strict-validates the client's `ProvideMissingTransactionsSuccess`:
///    request_id echo, u16 count, and the EXACT transaction bytes at the
///    demanded positions (tx[1] then tx[0]),
/// 5. `DeclareMiningJobSuccess` with a ROTATED token — the published
///    candidate must carry it (watch-side),
/// 6. the test pushes a solution through the production ingress channel
///    (`with_solution_rx`) and the JDS strict-validates the arriving
///    `PushSolution` frame (extranonce B0_32, prev_hash U256 from the
///    declared template, nonce/ntime/nbits/version u32 — byte-exact).
#[cfg(feature = "jd")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conformance_jd_full_exchange_missing_tx_demand_and_push_solution_e2e() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let jd = spawn_jd_pair(|tp_listener, jds_listener| async move {
        let tp = jd_tp_connection(&tp_listener, "D6-tp");
        let jds = async {
            let mut s =
                jd_jds_accept_and_setup(&jds_listener, DECLARE_TX_DATA, "D6-jds").await?;
            // 1. Token allocations: ids 1 → 2.
            for expected_rid in [1u32, 2u32] {
                let frame = read_bounded(&mut s, 10, "D6 token request").await?;
                if frame.header.msg_type != job_declaration::ALLOCATE_MINING_JOB_TOKEN {
                    return Err(format!(
                        "expected AllocateMiningJobToken(0x50) id {}, got 0x{:02x}",
                        expected_rid, frame.header.msg_type
                    ));
                }
                let (user, rid) = parse_allocate_token(&frame)?;
                if rid != expected_rid {
                    return Err(format!("token request_id {} != {}", rid, expected_rid));
                }
                if user != "dcentos-jdc" {
                    return Err(format!("user {:?} != \"dcentos-jdc\"", user));
                }
                reply_token_grant(&mut s, rid, rid).await?;
            }
            // 2-3. The declaration (request_id 3): strict layout + wtxids.
            let frame = read_bounded(&mut s, 10, "D6 DeclareMiningJob").await?;
            let parsed = parse_declare_mining_job(&frame)?;
            let expect_token = format!("conf-jds-token-{:04}", 1).into_bytes();
            let expect_wtxids: Vec<[u8; 32]> =
                conf_tp_txs().iter().map(|tx| conf_wtxid(tx)).collect();
            validate_declare_payload(parsed, 3, &expect_token, Some(&expect_wtxids))?;

            // 4. Demand the transactions back, REVERSED positions.
            let mut pmt = Vec::with_capacity(10);
            pmt.extend_from_slice(&3u32.to_le_bytes());
            pmt.extend_from_slice(&2u16.to_le_bytes()); // 2 positions
            pmt.extend_from_slice(&1u16.to_le_bytes()); // position 1
            pmt.extend_from_slice(&0u16.to_le_bytes()); // position 0
            s.write_frame(job_declaration::PROVIDE_MISSING_TRANSACTIONS, &pmt)
                .await?;

            let reply = read_bounded(&mut s, 10, "D6 ProvideMissingTransactionsSuccess").await?;
            if reply.header.msg_type
                != job_declaration::PROVIDE_MISSING_TRANSACTIONS_SUCCESS
            {
                return Err(format!(
                    "expected ProvideMissingTransactionsSuccess(0x56), got 0x{:02x}",
                    reply.header.msg_type
                ));
            }
            let txs = conf_tp_txs();
            let mut c = Cursor::new("ProvideMissingTransactionsSuccess", &reply.payload);
            if c.u32le("request_id")? != 3 {
                return Err("missing-tx reply request_id != 3 (demand echo)".to_string());
            }
            if c.u16le("tx_count")? != 2 {
                return Err("missing-tx reply count != 2 demanded positions".to_string());
            }
            let len0 = c.u24le("tx[0] len")? as usize;
            let got0 = c.take(len0, "tx[0]")?.to_vec();
            let len1 = c.u24le("tx[1] len")? as usize;
            let got1 = c.take(len1, "tx[1]")?.to_vec();
            c.done()?;
            if got0 != txs[1] || got1 != txs[0] {
                return Err(format!(
                    "missing-tx reply [{:?}…, {:?}…] != the transactions at demanded \
                     positions [1, 0] = [{:?}…, {:?}…]",
                    &got0[..4.min(got0.len())],
                    &got1[..4.min(got1.len())],
                    &txs[1][..4],
                    &txs[0][..4]
                ));
            }

            // 5. Accept with a ROTATED token.
            let rotated = format!("conf-jds-declared-{:04}", 3).into_bytes();
            let mut ok = Vec::with_capacity(8 + rotated.len());
            ok.extend_from_slice(&3u32.to_le_bytes());
            ok.push(rotated.len() as u8);
            ok.extend_from_slice(&rotated);
            s.write_frame(job_declaration::DECLARE_MINING_JOB_SUCCESS, &ok)
                .await?;

            // 6. The pushed solution (production ingress channel).
            let push = read_bounded(&mut s, 10, "D6 PushSolution").await?;
            if push.header.msg_type != job_declaration::PUSH_SOLUTION {
                return Err(format!(
                    "expected PushSolution(0x60), got 0x{:02x}",
                    push.header.msg_type
                ));
            }
            if push.header.extension_type != 0x0000 {
                return Err(format!(
                    "PushSolution extension_type 0x{:04x} != 0x0000",
                    push.header.extension_type
                ));
            }
            let mut c = Cursor::new("PushSolution", &push.payload);
            let en_len = c.u8("extranonce len")? as usize;
            let extranonce = c.take(en_len, "extranonce")?.to_vec();
            let prev_hash = c.u256("prev_hash")?;
            let nonce = c.u32le("nonce")?;
            let ntime = c.u32le("ntime")?;
            let nbits = c.u32le("nbits")?;
            let version = c.u32le("version")?;
            c.done()?;
            if extranonce != vec![0xde, 0xad, 0xbe, 0xef] {
                return Err(format!("extranonce {:02x?} != the pushed solution's", extranonce));
            }
            if prev_hash != [0x77u8; 32] {
                return Err("prev_hash != the declared template 7 prev_hash".to_string());
            }
            if nonce != 0x2aad_beef || ntime != 0x6710_a000 || nbits != 0x1d00_ffff {
                return Err(format!(
                    "solution fields ({:08x},{:08x},{:08x}) != the pushed solution's",
                    nonce, ntime, nbits
                ));
            }
            if version != 0x2000_0000 {
                return Err(format!("version {:08x} != 0x2000_0000", version));
            }

            // Verdict lands immediately: the exchange is complete.
            Ok::<String, String>("EXCHANGE-COMPLETE".to_string())
        };
        let (tp_res, jds_res) = tokio::join!(tp, jds);
        tp_res?;
        jds_res
    })
    .await;

    // Solution ingress: the production PushSolution send-site channel.
    let (solution_tx, solution_rx) = mpsc::channel::<PushSolution>(4);
    let (mut jd_status_rx, jd_supervisor) = spawn_jd_client_opt(
        jd_config_for(JdMode::FullTemplate, jd.tp_addr, jd.jds_addr),
        Some(solution_rx),
    );

    // Wait for the DECLARED candidate (post-rotation token).
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let status = jd_status_rx.borrow_and_update().clone();
        if status.custom_job_candidate_ready {
            let candidate = status.custom_job_candidate.expect("ready ⇒ candidate");
            assert_eq!(candidate.template_id, 7, "D6: declared template");
            assert_eq!(
                candidate.mining_job_token,
                format!("conf-jds-declared-{:04}", 3).into_bytes(),
                "D6: candidate must carry the ROTATED token"
            );
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("[D6] the declaration exchange never produced a candidate");
        }
        if jd_status_rx.changed().await.is_err() {
            panic!("[D6] JD status watch closed before candidate ready");
        }
    }

    // Push a solution through the ingress — the JDS validates its frame.
    solution_tx
        .send(PushSolution {
            extranonce: vec![0xde, 0xad, 0xbe, 0xef],
            prev_hash: [0x77u8; 32],
            nonce: 0x2aad_beef,
            ntime: 0x6710_a000,
            nbits: 0x1d00_ffff,
            version: 0x2000_0000,
        })
        .await
        .expect("solution ingress send");

    // The verdict arrives the moment the JDS has validated the
    // PushSolution frame — only then may the session be torn down
    // (aborting earlier would race the frame onto a dead socket).
    drop(solution_tx);
    let verdict = jd.await_verdict(Duration::from_secs(20), "D6").await;
    jd_supervisor.abort();
    assert_eq!(verdict, "EXCHANGE-COMPLETE", "D6: verdict");
}

/// **D7 — `DeclareMiningJobError` on the DECLARE path is JOB-LEVEL: the
/// template is abandoned, the session SURVIVES, and the next template
/// declares fresh (e2e, jd-send-site lane).**
///
/// Counterpart of D5 (error on the TOKEN path ⇒ teardown): here the JDS
/// ACCEPTS both token allocations, strict-validates the template-7
/// declaration (request_id 3), and REFUSES it with `DeclareMiningJobError`
/// (`invalid-job-path`). The client must (a) NOT publish a candidate for
/// template 7 — surfaced as the `declare_rejected` runtime state with the
/// wire error code in `last_error` — and (b) keep the session alive: when
/// the TP streams template 8, the client allocates a fresh replacement
/// token (request_id 4) and declares template 8 (request_id 5, carrying
/// the SECOND grant's token — the ring discipline survived the refusal),
/// which the JDS accepts; the candidate publishes for template 8.
#[cfg(feature = "jd")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conformance_jd_declare_error_is_job_level_next_template_recovers() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    let jd = spawn_jd_pair(|tp_listener, jds_listener| async move {
        // Sequence template 8 AFTER the template-7 refusal: streaming both
        // pairs back-to-back races the token grant (the client honestly
        // declares the latest COMPLETE template when a token is available —
        // it would skip 7 entirely), so the TP streams template 8 only when
        // the JDS half signals that the refusal has been sent.
        let (refused_tx, refused_rx) = oneshot::channel::<()>();
        let tp = async {
            // Template 7 (refused) then template 8 (accepted) on ONE
            // connection — same setup/constraints law as the chassis.
            let (mut stream, _) = tp_listener
                .accept()
                .await
                .map_err(|e| format!("D7 TP accept failed: {}", e))?;
            let port = tp_listener
                .local_addr()
                .map_err(|e| format!("D7 TP local_addr failed: {}", e))?
                .port();
            let setup =
                tokio::time::timeout(Duration::from_secs(15), read_plain_frame(&mut stream))
                    .await
                    .map_err(|_| "D7 TP SetupConnection timed out".to_string())?
                    .map_err(|e| format!("D7 TP setup read failed: {}", e))?;
            validate_jd_setup_connection(&setup, port, PROTOCOL_TEMPLATE_DISTRIBUTION, 0)?;
            let mut ok = Vec::with_capacity(6);
            ok.extend_from_slice(&2u16.to_le_bytes());
            ok.extend_from_slice(&0u32.to_le_bytes());
            write_plain_frame(&mut stream, common::SETUP_CONNECTION_SUCCESS, &ok).await?;
            let constraints =
                tokio::time::timeout(Duration::from_secs(15), read_plain_frame(&mut stream))
                    .await
                    .map_err(|_| "D7 TP constraints timed out".to_string())?
                    .map_err(|e| format!("D7 TP constraints read failed: {}", e))?;
            if constraints.header.msg_type
                != template_distribution::COINBASE_OUTPUT_CONSTRAINTS
            {
                return Err("D7 TP: expected CoinbaseOutputConstraints".to_string());
            }
            let mut stream_template = |template_id: u64, stream: &mut TcpStream| {
                let mut t = Vec::with_capacity(128);
                t.extend_from_slice(&template_id.to_le_bytes());
                t.push(0); // future_template
                t.extend_from_slice(&0x2000_0000u32.to_le_bytes());
                t.extend_from_slice(&2u32.to_le_bytes());
                t.push(8);
                t.extend_from_slice(&[0x02, 0, 0, 0, 0, 0, 0, 0]);
                t.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
                t.extend_from_slice(&3_125_000_000u64.to_le_bytes());
                t.extend_from_slice(&1u32.to_le_bytes());
                t.extend_from_slice(&9u16.to_le_bytes());
                t.extend_from_slice(&[0u8; 9]);
                t.extend_from_slice(&0u32.to_le_bytes());
                t.push(1);
                t.extend_from_slice(&[0x33u8; 32]);
                let mut ph = Vec::with_capacity(80);
                ph.extend_from_slice(&template_id.to_le_bytes());
                ph.extend_from_slice(&[0x77u8; 32]);
                ph.extend_from_slice(&1_730_000_000u32.to_le_bytes());
                ph.extend_from_slice(&0x1d00_ffffu32.to_le_bytes());
                ph.extend_from_slice(&[0xFFu8; 32]);
                (t, ph)
            };
            // Template 7 immediately…
            let (t7, ph7) = stream_template(7, &mut stream);
            write_plain_frame(&mut stream, template_distribution::NEW_TEMPLATE, &t7)
                .await
                .map_err(|e| format!("D7 TP NewTemplate(7) send failed: {}", e))?;
            write_plain_frame(&mut stream, template_distribution::SET_NEW_PREV_HASH, &ph7)
                .await
                .map_err(|e| format!("D7 TP SetNewPrevHash(7) send failed: {}", e))?;
            // …template 8 only after the JDS half refused template 7.
            let _ = tokio::time::timeout(Duration::from_secs(30), refused_rx).await;
            let (t8, ph8) = stream_template(8, &mut stream);
            write_plain_frame(&mut stream, template_distribution::NEW_TEMPLATE, &t8)
                .await
                .map_err(|e| format!("D7 TP NewTemplate(8) send failed: {}", e))?;
            write_plain_frame(&mut stream, template_distribution::SET_NEW_PREV_HASH, &ph8)
                .await
                .map_err(|e| format!("D7 TP SetNewPrevHash(8) send failed: {}", e))?;
            // Park until the client disconnects.
            loop {
                match tokio::time::timeout(
                    Duration::from_secs(30),
                    read_plain_frame(&mut stream),
                )
                .await
                {
                    Ok(Ok(_)) => continue,
                    _ => return Ok(()),
                }
            }
        };
        let jds = async {
            let mut s = jd_jds_accept_and_setup(&jds_listener, 0, "D7-jds").await?;
            // Token ids 1 → 2.
            for expected_rid in [1u32, 2u32] {
                let frame = read_bounded(&mut s, 10, "D7 token request").await?;
                if frame.header.msg_type != job_declaration::ALLOCATE_MINING_JOB_TOKEN {
                    return Err(format!(
                        "expected token 0x50 id {}, got 0x{:02x}",
                        expected_rid, frame.header.msg_type
                    ));
                }
                let (user, rid) = parse_allocate_token(&frame)?;
                if rid != expected_rid || user != "dcentos-jdc" {
                    return Err(format!(
                        "token ({:?}, {}) != (\"dcentos-jdc\", {})",
                        user, rid, expected_rid
                    ));
                }
                reply_token_grant(&mut s, rid, rid).await?;
            }
            // Template-7 declaration (id 3) → REFUSED, job-level.
            let frame = read_bounded(&mut s, 10, "D7 template-7 declare").await?;
            let parsed = parse_declare_mining_job(&frame)?;
            let expect_token = format!("conf-jds-token-{:04}", 1).into_bytes();
            validate_declare_payload(parsed, 3, &expect_token, None)?;
            let mut err = Vec::with_capacity(32);
            err.extend_from_slice(&3u32.to_le_bytes());
            let code = b"invalid-job-path";
            err.push(code.len() as u8);
            err.extend_from_slice(code);
            err.extend_from_slice(&0u16.to_le_bytes());
            s.write_frame(job_declaration::DECLARE_MINING_JOB_ERROR, &err)
                .await?;
            // Hold template 8 back briefly so the test's watch reader is
            // guaranteed to observe the `declare_rejected` intermediate
            // state before it is overwritten by the declaring/ready states
            // for template 8 (a watch channel keeps only the latest value).
            tokio::time::sleep(Duration::from_millis(400)).await;
            // Template 8 may stream now — the refusal is on the wire.
            let _ = refused_tx.send(());

            // Session must SURVIVE: ring-replacement token (id 4), then the
            // template-8 declaration (id 5) carrying the SECOND grant.
            let frame = read_bounded(&mut s, 15, "D7 session-alive token").await?;
            if frame.header.msg_type != job_declaration::ALLOCATE_MINING_JOB_TOKEN {
                return Err(format!(
                    "after a job-level declare refusal the session must continue — expected \
                     token 0x50, got 0x{:02x}",
                    frame.header.msg_type
                ));
            }
            let (_, rid4) = parse_allocate_token(&frame)?;
            if rid4 != 4 {
                return Err(format!("ring-replacement request_id {} != 4", rid4));
            }
            reply_token_grant(&mut s, rid4, rid4).await?;

            let frame = read_bounded(&mut s, 10, "D7 template-8 declare").await?;
            let parsed = parse_declare_mining_job(&frame)?;
            let expect_token8 = format!("conf-jds-token-{:04}", 2).into_bytes();
            validate_declare_payload(parsed, 5, &expect_token8, None)?;
            let mut ok = Vec::with_capacity(9);
            ok.extend_from_slice(&5u32.to_le_bytes());
            ok.push(0); // empty new token ⇒ keep
            s.write_frame(job_declaration::DECLARE_MINING_JOB_SUCCESS, &ok)
                .await?;

            // Park until the test aborts the client.
            let _ = s.read_frame().await;
            Ok::<String, String>("RECOVERED-TEMPLATE-8".to_string())
        };
        let (tp_res, jds_res) = tokio::join!(tp, jds);
        tp_res?;
        jds_res
    })
    .await;

    let (mut jd_status_rx, jd_supervisor) =
        spawn_jd_client(jd_config_for(JdMode::CoinbaseOnly, jd.tp_addr, jd.jds_addr));

    // Observe: the refusal (no candidate, error surfaced) THEN recovery
    // (candidate for template 8).
    let mut saw_rejection = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let status = jd_status_rx.borrow_and_update().clone();
        if !saw_rejection
            && !status.custom_job_candidate_ready
            && status.runtime_state == "declare_rejected"
            && status
                .last_error
                .as_deref()
                .is_some_and(|e| e.contains("invalid-job-path"))
        {
            saw_rejection = true;
        }
        if status.custom_job_candidate_ready {
            let candidate = status.custom_job_candidate.expect("ready ⇒ candidate");
            assert_eq!(candidate.template_id, 8, "D7: recovered on template 8");
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!(
                "[D7] never recovered to a template-8 candidate (refusal observed: {})",
                saw_rejection
            );
        }
        if jd_status_rx.changed().await.is_err() {
            panic!("[D7] JD status watch closed before recovery");
        }
    }
    assert!(
        saw_rejection,
        "D7: the DeclareMiningJobError must surface as declare_rejected with the wire error code"
    );

    jd_supervisor.abort();
    let verdict = jd.await_verdict(Duration::from_secs(30), "D7").await;
    assert_eq!(verdict, "RECOVERED-TEMPLATE-8", "D7: verdict");
}

/// **D8 — the daemon-side block-found producer drives the PushSolution
/// ingress, e2e with wire-level negatives (jd-blockfound lane).**
///
/// The counterpart of D6 (which hand-fed a `PushSolution` to the ingress):
/// here the PRODUCER (`v2::jd_block_found`) is the component under test,
/// run exactly where the daemon runs it — against the block context of a
/// DECLARED custom job (built through the production
/// `adapter::custom_job_solution_context` from the candidate the strict JDS
/// accepted). The scripted TP serves an easy network target
/// (`nbits = 0x207f_ffff` ⇒ target ≈ 2^255) so a winning nonce is found in
/// a few tries.
///
/// Wire sequence the strict JDS asserts:
///
/// 1. CoinbaseOnly token negotiation (ids 1 → 2) + strict-validated
///    declaration (request_id 3, EMPTY wtxid list) → accepted,
/// 2. NEGATIVE pin: after the declaration the JDS must see NO frame for a
///    bounded window (the producer evaluated a SUB-TARGET nonce and
///    correctly produced nothing — no `PushSolution`, no junk),
/// 3. the winning solution: producer output → ingress channel → session →
///    strict-validated `PushSolution` frame (byte-exact fields incl. the
///    full `prefix || fixed` extranonce),
/// 4. NEGATIVE pin: the DUPLICATE replay of the same solution must produce
///    no second frame (exactly-once),
/// 5. verdict.
#[cfg(feature = "jd")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conformance_jd_block_found_producer_feeds_push_solution_ingress() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,dcentrald_stratum=debug")
        .with_test_writer()
        .try_init();

    const EASY_NBITS: u32 = 0x207f_ffff;

    // TP variant streaming the SAME deterministic template 7 shape but with
    // the easy network target (CoinbaseOnly: no RequestTransactionData).
    async fn easy_tp(listener: TcpListener) -> Result<(), String> {
        let (mut stream, _) = listener
            .accept()
            .await
            .map_err(|e| format!("D8 TP accept failed: {}", e))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("D8 TP local_addr failed: {}", e))?
            .port();
        let setup =
            tokio::time::timeout(Duration::from_secs(15), read_plain_frame(&mut stream))
                .await
                .map_err(|_| "D8 TP SetupConnection timed out".to_string())?
                .map_err(|e| format!("D8 TP setup read failed: {}", e))?;
        validate_jd_setup_connection(&setup, port, PROTOCOL_TEMPLATE_DISTRIBUTION, 0)?;
        let mut ok = Vec::with_capacity(6);
        ok.extend_from_slice(&2u16.to_le_bytes());
        ok.extend_from_slice(&0u32.to_le_bytes());
        write_plain_frame(&mut stream, common::SETUP_CONNECTION_SUCCESS, &ok).await?;
        let constraints =
            tokio::time::timeout(Duration::from_secs(15), read_plain_frame(&mut stream))
                .await
                .map_err(|_| "D8 TP CoinbaseOutputConstraints timed out".to_string())?
                .map_err(|e| format!("D8 TP constraints read failed: {}", e))?;
        if constraints.header.msg_type != template_distribution::COINBASE_OUTPUT_CONSTRAINTS {
            return Err("D8 TP: expected CoinbaseOutputConstraints".to_string());
        }
        // Template 7 (identical bytes to the chassis fixture)…
        let mut t = Vec::with_capacity(128);
        t.extend_from_slice(&7u64.to_le_bytes());
        t.push(0);
        t.extend_from_slice(&0x2000_0000u32.to_le_bytes());
        t.extend_from_slice(&2u32.to_le_bytes());
        let prefix: [u8; 8] = [0x02, 0, 0, 0, 0, 0, 0, 0];
        t.push(prefix.len() as u8);
        t.extend_from_slice(&prefix);
        t.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        t.extend_from_slice(&3_125_000_000u64.to_le_bytes());
        t.extend_from_slice(&1u32.to_le_bytes());
        t.extend_from_slice(&9u16.to_le_bytes());
        t.extend_from_slice(&[0u8; 9]);
        t.extend_from_slice(&0u32.to_le_bytes());
        t.push(1);
        t.extend_from_slice(&[0x33u8; 32]);
        write_plain_frame(&mut stream, template_distribution::NEW_TEMPLATE, &t).await?;
        // …but SetNewPrevHash carries the easy network target.
        let mut ph = Vec::with_capacity(80);
        ph.extend_from_slice(&7u64.to_le_bytes());
        ph.extend_from_slice(&[0x77u8; 32]);
        ph.extend_from_slice(&1_730_000_000u32.to_le_bytes());
        ph.extend_from_slice(&EASY_NBITS.to_le_bytes());
        ph.extend_from_slice(&[0xFFu8; 32]);
        write_plain_frame(&mut stream, template_distribution::SET_NEW_PREV_HASH, &ph).await?;
        loop {
            match tokio::time::timeout(Duration::from_secs(30), read_plain_frame(&mut stream))
                .await
            {
                Ok(Ok(_)) => continue,
                _ => return Ok(()),
            }
        }
    }

    // Coordination, two phases: (1) the negative window opens ONLY after the
    // test evaluated the sub-target solution, and (2) the winner is fed ONLY
    // after the window closed — so the window proves the LOSER produced no
    // traffic while the winner's frame can never race inside it.
    let (loser_evaluated_tx, mut loser_evaluated_rx) = mpsc::channel::<()>(1);
    let (negative_window_done_tx, mut negative_window_done_rx) = mpsc::channel::<()>(1);

    let jd = spawn_jd_pair(|tp_listener, jds_listener| async move {
        let tp = easy_tp(tp_listener);
        let jds = async {
            let mut s = jd_jds_accept_and_setup(&jds_listener, 0, "D8-jds").await?;
            // Token ids 1 → 2.
            for expected_rid in [1u32, 2u32] {
                let frame = read_bounded(&mut s, 10, "D8 token request").await?;
                if frame.header.msg_type != job_declaration::ALLOCATE_MINING_JOB_TOKEN {
                    return Err(format!(
                        "expected AllocateMiningJobToken(0x50) id {}, got 0x{:02x}",
                        expected_rid, frame.header.msg_type
                    ));
                }
                let (user, rid) = parse_allocate_token(&frame)?;
                if rid != expected_rid || user != "dcentos-jdc" {
                    return Err(format!(
                        "token request ({user:?}, {rid}) != (\"dcentos-jdc\", {expected_rid})"
                    ));
                }
                reply_token_grant(&mut s, rid, rid).await?;
            }
            // CoinbaseOnly declaration (request_id 3, EMPTY wtxid list).
            let frame = read_bounded(&mut s, 10, "D8 DeclareMiningJob").await?;
            let parsed = parse_declare_mining_job(&frame)?;
            let expect_token = format!("conf-jds-token-{:04}", 1).into_bytes();
            validate_declare_payload(parsed, 3, &expect_token, None)?;
            let mut ok = Vec::with_capacity(5);
            ok.extend_from_slice(&3u32.to_le_bytes());
            ok.push(0); // empty rotated token
            s.write_frame(job_declaration::DECLARE_MINING_JOB_SUCCESS, &ok)
                .await?;

            // NEGATIVE pin (sub-target): after the caller signals that the
            // losing solution was evaluated, no frame may arrive for 1 s.
            match tokio::time::timeout(Duration::from_secs(15), loser_evaluated_rx.recv()).await {
                Ok(Some(())) => {}
                _ => return Err("D8: the caller never evaluated the sub-target solution".to_string()),
            }
            match tokio::time::timeout(Duration::from_secs(1), s.read_frame()).await {
                Err(_) => {}
                Ok(Ok(frame)) => {
                    return Err(format!(
                        "sub-target solution produced wire traffic: 0x{:02x}",
                        frame.header.msg_type
                    ));
                }
                Ok(Err(e)) => return Err(format!("D8 negative-read error: {}", e)),
            }
            let _ = negative_window_done_tx.send(()).await;

            // The winning solution: strict byte-level validation.
            let push = read_bounded(&mut s, 10, "D8 PushSolution").await?;
            if push.header.msg_type != job_declaration::PUSH_SOLUTION {
                return Err(format!(
                    "expected PushSolution(0x60), got 0x{:02x}",
                    push.header.msg_type
                ));
            }
            let mut c = Cursor::new("PushSolution", &push.payload);
            let en_len = c.u8("extranonce len")? as usize;
            let extranonce = c.take(en_len, "extranonce")?.to_vec();
            let prev_hash = c.u256("prev_hash")?;
            let nonce = c.u32le("nonce")?;
            let ntime = c.u32le("ntime")?;
            let nbits = c.u32le("nbits")?;
            let version = c.u32le("version")?;
            c.done()?;
            if extranonce != vec![0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0] {
                return Err(format!(
                    "extranonce {extranonce:02x?} != the full prefix||fixed span"
                ));
            }
            if prev_hash != [0x77u8; 32] {
                return Err("prev_hash != the declared template 7 prev_hash".to_string());
            }
            if nbits != EASY_NBITS {
                return Err(format!("nbits {nbits:08x} != the scripted easy target"));
            }
            if version != 0x2000_0000 {
                return Err(format!("version {version:08x} != 0x2000_0000"));
            }
            // (nonce, ntime) are validated by the caller-side expectations —
            // the verdict carries them so the test can compare exactly.
            Ok::<String, String>(format!("BLOCK-FOUND-PUSHED:{nonce:08x}:{ntime:08x}"))
        };
        let (tp_res, jds_res) = tokio::join!(tp, jds);
        tp_res?;
        jds_res
    })
    .await;

    // Solution ingress + production session.
    let (solution_tx, solution_rx) = mpsc::channel::<PushSolution>(4);
    let (mut jd_status_rx, jd_supervisor) = spawn_jd_client_opt(
        jd_config_for(JdMode::CoinbaseOnly, jd.tp_addr, jd.jds_addr),
        Some(solution_rx),
    );

    // Wait for the declared candidate.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let candidate = loop {
        let status = jd_status_rx.borrow_and_update().clone();
        if status.custom_job_candidate_ready {
            break status.custom_job_candidate.expect("ready ⇒ candidate");
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("[D8] the declaration never produced a candidate");
        }
        if jd_status_rx.changed().await.is_err() {
            panic!("[D8] JD status watch closed before candidate ready");
        }
    };
    assert_eq!(candidate.nbits, EASY_NBITS);
    assert_eq!(candidate.prev_hash, [0x77u8; 32]);

    // The producer, driven exactly like the daemon drives it: block context
    // built through the production adapter from the declared candidate.
    use dcentrald_stratum::v2::jd_block_found::JdBlockFoundProducer;
    let ctx = dcentrald_stratum::v2::adapter::custom_job_solution_context(
        &candidate,
        /* job_id */ 301,
        /* channel_id */ 0x2a,
        /* extranonce_prefix */ &[0xde, 0xad, 0xbe, 0xef],
        /* fixed extranonce */ &[0, 0, 0, 0],
    );
    let mut producer = JdBlockFoundProducer::new();

    const NTIME: u32 = 0x6710_a000;
    let mut losing_nonce = None;
    let mut winning_nonce = None;
    let mut expected_block_hash = None;
    for nonce in 0u32..100_000 {
        let header = ctx.assemble_header(nonce, NTIME, 0x2000_0000);
        let mut hash = dcentrald_stratum::work::double_sha256(&header);
        hash.reverse();
        let target = dcentrald_stratum::v1::difficulty::nbits_to_target(EASY_NBITS);
        let won = dcentrald_stratum::v1::difficulty::meets_target(&hash, &target);
        if won && winning_nonce.is_none() {
            winning_nonce = Some(nonce);
            expected_block_hash = Some(hash);
        }
        if !won && losing_nonce.is_none() {
            losing_nonce = Some(nonce);
        }
        if winning_nonce.is_some() && losing_nonce.is_some() {
            break;
        }
    }
    let winning_nonce = winning_nonce.expect("a winning nonce within 100k tries");
    let losing_nonce = losing_nonce.expect("a losing nonce within 100k tries");

    // Negative: the sub-target solution produces NOTHING (no event, and so
    // nothing is fed to the ingress — pinned on the wire by the script's
    // 1 s no-frame window).
    assert!(
        producer
            .evaluate_solution(&ctx, losing_nonce, NTIME, 0x2000_0000)
            .is_none(),
        "a sub-target share must not be a block"
    );
    // The strict JDS opens its no-frame window now (see the script): the
    // loser produced nothing, and the winner has not been fed yet.
    let _ = loser_evaluated_tx.send(()).await;
    // Wait until the window has CLOSED before feeding the winner.
    match tokio::time::timeout(Duration::from_secs(15), negative_window_done_rx.recv()).await {
        Ok(Some(())) => {}
        _ => panic!("[D8] the strict JDS never closed its negative window"),
    }

    // Positive: exactly one event with the exact block hash, and the
    // SV2-standard downstream signal fed through the ingress.
    let event = producer
        .evaluate_solution(&ctx, winning_nonce, NTIME, 0x2000_0000)
        .expect("the winning solution must produce a block-found event");
    assert_eq!(event.job_id, 301);
    assert_eq!(event.channel_id, 0x2a);
    assert_eq!(event.nbits, EASY_NBITS);
    assert_eq!(event.extranonce, vec![0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0]);
    {
        let mut display = event.block_hash;
        display.reverse();
        assert_eq!(display, expected_block_hash.expect("hash computed above"));
    }

    // Duplicate: the replay of the same solution must produce NO second
    // event (and so no second wire frame — pinned by the script's ordering:
    // the JDS reads exactly ONE PushSolution before its verdict).
    assert!(
        producer
            .evaluate_solution(&ctx, winning_nonce, NTIME, 0x2000_0000)
            .is_none(),
        "a duplicate winning solution must be suppressed"
    );

    // Feed the producer's PushSolution through the production ingress — the
    // session forwards it to the strict JDS.
    solution_tx
        .send(event.to_push_solution())
        .await
        .expect("solution ingress send");
    drop(solution_tx);

    let verdict = jd.await_verdict(Duration::from_secs(20), "D8").await;
    jd_supervisor.abort();
    assert_eq!(
        verdict,
        format!("BLOCK-FOUND-PUSHED:{winning_nonce:08x}:{NTIME:08x}"),
        "D8: verdict"
    );
}

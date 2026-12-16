//! The DATUM mining loop — Z4 lane D4's session driver.
//!
//! D3's transport pump ends every healthy session in a `NoDataTimeout`
//! with shares dropped and pool `0x50` requests answered `NoJob`,
//! because D3 had no template store. This module REPLACES that posture
//! for the production path: it is the full mining loop the Z4 design
//! §1.4 step 4 describes —
//!
//! ```text
//! GBT template (local node, [`super::template`])
//!   → 0x10/0x11 coinbaser exchange (≤5 s law)
//!   → coinbase assembly (pool outputs VERBATIM, exact order)
//!   → JobTemplate on job_tx (the shared dispatcher channel — the
//!     daemon's work dispatcher feeds the ASICs; DCENT_OS needs no SV1
//!     downstream socket, design §1.7)
//!   → ValidShare on share_rx
//!   → LOCAL validation (share math cross-checked against the assembled
//!     header — the `share_pipeline` discipline)
//!   → 0x27 submit (merkle + coinbase sections on the first share per
//!     job) → 0x8F verdict → accounting
//!   → block-found: assemble the full block, submit to the LOCAL node
//!     (the pool cannot broadcast — design §1.5), keep mining
//!   → 0xF9 blocknotify + the poller cadence refresh the template
//! ```
//!
//! # Failure law (Z4 §2.4, the safety line)
//!
//! Every failure class — template RPC down, coinbaser timeout, share
//! stall, socket loss, malformed pool blob — ends the session as a typed
//! [`DatumFailure`] and the EXISTING V1 ladder
//! ([`super::ladder::DatumFallbackClient`]) takes the same channels to
//! the configured ordinary backups. Template-construction failure must
//! NOT brick mining (`COMPETITIVE-PARITY-MATRIX.md:730`).
//!
//! # Telemetry law (Z4 §2.2)
//!
//! Local and pool share counts are kept SIDE BY SIDE in
//! [`DatumShareAccounting`] (dual-validation divergence is expected,
//! design §1.5): a locally-valid share is `local_accepted` the moment
//! its hash meets the job target; the pool's verdict is counted
//! separately when the `0x8F` arrives.
//!
//! [`crate::types::DATUM_PROTOCOL_SUPPORTED`]: sim tier after this lane
//! (regtest-loop-proven); the live ocean.xyz round-trip remains D5.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crypto_box::aead::rand_core::RngCore;
use crypto_box::aead::OsRng;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

#[cfg(test)]
use super::client::DatumTimeouts;
use super::client::{DatumFailure, DatumSession, DatumSessionState};
use super::messages::{
    ClientConfiguration, MiningCommand, RequestedTxnsOutcome, RequestedTxnsReply, ShareCoinbase,
    ShareMerkleInfo, ShareResponse, ShareVerdict, ShortTxnListOutcome, ShortTxnListReply,
    SubmitPow, TransactionBlob, ValidationError, WholeBlockOutcome, WholeBlockReply,
    STXLIST_CROSSCHECK_INIT,
};
use super::template::{
    assemble_block_header, assemble_coinbase, compact_target, hash_meets_target, header_hash_be,
    merkle_root_with_branches, serialize_block, serialize_coinbase_with_witness, AssembledCoinbase,
    DatumTemplateError, DatumTemplateSource, GbtTemplate, DATUM_EXTRANONCE1_SIZE,
    DATUM_EXTRANONCE2_SIZE,
};
use super::transport::{
    connect_and_handshake, DatumConnector, DatumSessionReport, DatumTransportParams,
};
use crate::types::{JobTemplate, StratumState, StratumStatus, ValidShare};
use crate::work::double_sha256;
use crate::work_domain::{V1WorkControl, V1WorkDomain, WorkGeneration};

/// Default template refresh cadence (the `notify_fallback` poller — the
/// node's own blocknotify reaches the operator's gateway setup; inside
/// the daemon the poll is the refresh authority, with pool `0xF9` as the
/// push signal on top).
pub const DATUM_TEMPLATE_POLL_INTERVAL: Duration = Duration::from_secs(30);

/// The protocol's concurrent-job slot space: 0x27 `datum_job_id` is
/// 3 bits (0..=7, Z4 §1.2).
const DATUM_JOB_SLOTS: usize = 8;

/// How many recent jobs stay in the store for late shares and pool
/// `0x50` requests. MUST NOT exceed [`DATUM_JOB_SLOTS`] (S21-4): the
/// store outliving the slot space made `id % 8` collide — two live jobs
/// sharing one 0x50 slot answered pool requests nondeterministically
/// (HashMap order) and mis-validated late shares pool-side.
const JOB_STORE_CAPACITY: usize = DATUM_JOB_SLOTS;

/// Minimum submitted shares before a TOTAL pool-rejection divergence is
/// treated as an alarm rather than small-sample noise (S21-7).
const DIVERGENCE_ALARM_MIN_SHARES: u64 = 3;

/// Global monotonic DATUM session sequence — keeps `WorkGeneration`
/// sessions distinct across DATUM reconnects (the v1 client's
/// `session_generation` role).
static DATUM_SESSION_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// The mining-loop knobs (transport windows come from
/// [`DatumTransportParams`]).
#[derive(Debug, Clone)]
pub struct DatumMiningConfig {
    /// Username for `0x27` submits — the payout address[.worker] shape
    /// (payout address goes to the daemon wiring lane; the sim default
    /// is a plain label).
    pub username: String,
    /// scriptPubKey for the miner's remainder coinbase output. Default
    /// `OP_TRUE` is the SIM placeholder (burns the remainder — regtest
    /// law, same as the JD harness's `sample_txout`); the daemon wiring
    /// lane owns the operator's real payout script (derived from the
    /// `[datum]` `pool_address` seam). Running the burn default without
    /// explicit sim consent is REFUSED — see [`Self::validate`] (S21-13).
    pub miner_payout_script: Vec<u8>,
    /// Explicit SIM/regtest consent for the `OP_TRUE` burn default
    /// ([`Self::miner_payout_script`]). Default `false`: a production
    /// caller that forgot to wire the real payout script fails the
    /// session up front (ladder to the V1 backups) instead of silently
    /// burning the miner's entire remainder on every coinbase.
    pub allow_default_payout_script: bool,
    /// Template refresh cadence (default [`DATUM_TEMPLATE_POLL_INTERVAL`]).
    pub poll_interval: Duration,
    /// Share-difficulty override — the SIM seam. `None` (production)
    /// uses the pool's `0x99` `min_vardiff` floor (≥1.0); tests inject
    /// small fractional values so shares are findable in-process (the
    /// `honor_fractional_difficulty` policy, spec-correct Stratum V1).
    pub difficulty_override: Option<f64>,
    /// How long one job dispatch may block on a full dispatcher channel
    /// before the template is dropped (backpressure arm of
    /// [`refresh_and_emit`]; default 5 s).
    pub job_send_timeout: Duration,
}

impl Default for DatumMiningConfig {
    fn default() -> Self {
        Self {
            username: "dcent-os.datum".to_string(),
            miner_payout_script: vec![0x51],
            allow_default_payout_script: false,
            poll_interval: DATUM_TEMPLATE_POLL_INTERVAL,
            difficulty_override: None,
            job_send_timeout: Duration::from_secs(5),
        }
    }
}

impl DatumMiningConfig {
    /// The S21-13 production guard: the `OP_TRUE` default payout script
    /// BURNS the miner's entire coinbase remainder; only a caller that
    /// explicitly opted into the sim placeholder may run it.
    ///
    /// # Errors
    /// `Err` naming the payout seam when the burn default is configured
    /// without [`Self::allow_default_payout_script`] — the session
    /// refuses to start (the ladder serves the V1 backups; no silent
    /// burn).
    pub fn validate(&self) -> Result<(), String> {
        const OP_TRUE: &[u8] = &[0x51];
        if self.miner_payout_script.as_slice() == OP_TRUE && !self.allow_default_payout_script {
            return Err(
                "miner_payout_script is the SIM OP_TRUE burn default; set the operator's real \
                 payout scriptPubKey (the daemon wiring derives it from datum pool_address) or \
                 explicitly set allow_default_payout_script for sim/regtest"
                    .to_string(),
            );
        }
        Ok(())
    }
}

/// What the mining loop needs besides the transport: the dispatcher's
/// job channel and the template source.
#[derive(Clone)]
pub struct DatumMiningChannels {
    /// The shared job dispatch channel (the router's `job_tx`).
    pub job_tx: mpsc::Sender<JobTemplate>,
    /// Where templates come from and blocks go.
    pub source: Arc<dyn DatumTemplateSource>,
}

/// Local-vs-pool share accounting, kept side by side (the §2.2 telemetry
/// law — dual validation means these MAY diverge, by design).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DatumShareAccounting {
    /// Shares whose header hash met the job's share target locally.
    pub local_accepted: u64,
    /// `0x27` submissions sent.
    pub submitted: u64,
    /// Pool verdicts: accepted.
    pub pool_accepted: u64,
    /// Pool verdicts: tentatively accepted.
    pub pool_tentative: u64,
    /// Pool verdicts: rejected.
    pub pool_rejected: u64,
    /// Shares whose hash also met the network target.
    pub blocks_found: u64,
    /// Blocks the local node accepted via `submitblock`.
    pub blocks_submitted: u64,
}

impl DatumShareAccounting {
    /// One-line telemetry (logs + the ladder's session summary).
    #[must_use]
    pub fn summary(&self) -> String {
        format!(
            "local={} submitted={} pool_acc={} pool_tent={} pool_rej={} blocks={} submitted_blocks={}",
            self.local_accepted,
            self.submitted,
            self.pool_accepted,
            self.pool_tentative,
            self.pool_rejected,
            self.blocks_found,
            self.blocks_submitted
        )
    }
}

/// A typed local-vs-pool divergence alarm (S21-7) — escalation for the
/// revenue events (found blocks) and payment events (pool verdicts)
/// silently disagreeing. Surfaced live on the status bus, carried on
/// [`DatumMiningReport`] for the ladder's session-close accounting, and
/// logged at WARN — never just a per-share status line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DatumDivergenceAlarm {
    /// A locally-found block was refused by the node
    /// (`blocks_found > blocks_submitted` at close) — the exact
    /// state a consensus-class template defect (S21-1/S21-2 class)
    /// leaves every found block in; it must be loud.
    BlockRefusedByNode {
        /// The node's last refusal text of the session.
        detail: String,
    },
    /// The pool rejected EVERY submitted share while local validation
    /// accepted them all — full-pay mining at zero pool credit (wrong
    /// pool-side coinbase expectation, short-id model, or the S21-4
    /// slot-confusion class).
    PoolRejectedAllShares {
        /// Shares submitted in the session.
        submitted: u64,
        /// Shares the pool rejected (== submitted for this alarm).
        rejected: u64,
    },
}

// ---------------------------------------------------------------------------
// Production DATUM Hardening (#7 P1-7):
// 1. Work-to-share attribution ledger (job_id -> template & payout ownership)
// 2. Coinbase / payout address ownership verification
// ---------------------------------------------------------------------------

/// Default bounded capacity of the in-flight DATUM work-to-share attribution
/// ledger (prevents unbounded growth over multi-week uptimes).
pub const DATUM_ATTRIBUTION_LEDGER_CAPACITY: usize = 128;

/// Per-job attribution record tying dispatched DATUM work to its originating
/// template ID, target difficulty, payout script hash, and share verdicts.
#[derive(Debug, Clone, PartialEq)]
pub struct DatumWorkAttributionRecord {
    pub job_id: String,
    pub template_id: u64,
    pub pool_target_difficulty: f64,
    pub payout_script_hash: [u8; 32],
    pub submitted_shares: u64,
    pub accepted_shares: u64,
    pub rejected_shares: u64,
}

/// Bounded FIFO work-to-share attribution ledger for production DATUM mining.
///
/// Guarantees every share submitted to a DATUM gateway is attributed back to a
/// verified local template and operator payout script, and refuses unattributed
/// or stale shares cleanly rather than silently miscrediting work.
#[derive(Debug, Clone, Default)]
pub struct DatumWorkAttributionLedger {
    order: std::collections::VecDeque<String>,
    records: HashMap<String, DatumWorkAttributionRecord>,
    unattributed_shares: u64,
}

impl DatumWorkAttributionLedger {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a newly constructed DATUM job after its coinbase payout
    /// ownership has been verified.
    pub fn register_work(
        &mut self,
        job_id: impl Into<String>,
        template_id: u64,
        pool_target_difficulty: f64,
        payout_script: &[u8],
    ) {
        let job_id = job_id.into();
        let payout_script_hash = double_sha256(payout_script);
        if !self.records.contains_key(&job_id) {
            self.order.push_back(job_id.clone());
        }
        self.records.insert(
            job_id.clone(),
            DatumWorkAttributionRecord {
                job_id,
                template_id,
                pool_target_difficulty,
                payout_script_hash,
                submitted_shares: 0,
                accepted_shares: 0,
                rejected_shares: 0,
            },
        );
        while self.order.len() > DATUM_ATTRIBUTION_LEDGER_CAPACITY {
            if let Some(evicted) = self.order.pop_front() {
                self.records.remove(&evicted);
            }
        }
    }

    /// Attribute a submitted share to its originating DATUM work unit.
    /// Returns `Err` if the job is unknown/evicted (and increments the
    /// unattributed counter for telemetry/fallback escalation).
    pub fn attribute_submission(&mut self, job_id: &str) -> Result<u64, String> {
        if let Some(rec) = self.records.get_mut(job_id) {
            rec.submitted_shares = rec.submitted_shares.saturating_add(1);
            Ok(rec.template_id)
        } else {
            self.unattributed_shares = self.unattributed_shares.saturating_add(1);
            Err(format!("unattributed DATUM share for unknown job '{job_id}'"))
        }
    }

    /// Record a gateway verdict (`accepted == true` vs rejected) against the
    /// attributed DATUM job.
    pub fn record_verdict(&mut self, job_id: &str, accepted: bool) -> bool {
        let Some(rec) = self.records.get_mut(job_id) else {
            return false;
        };
        if accepted {
            rec.accepted_shares = rec.accepted_shares.saturating_add(1);
        } else {
            rec.rejected_shares = rec.rejected_shares.saturating_add(1);
        }
        true
    }

    pub fn record_for(&self, job_id: &str) -> Option<&DatumWorkAttributionRecord> {
        self.records.get(job_id)
    }

    pub fn unattributed_shares(&self) -> u64 {
        self.unattributed_shares
    }

    pub fn tracked_jobs(&self) -> usize {
        self.records.len()
    }
}

/// Verify that an assembled DATUM coinbase transaction actually commits to the
/// operator's expected payout `scriptPubKey` and does NOT ship the sim-only
/// `OP_TRUE` burn default (`[0x51]`) in production (#7 P1-7).
pub fn verify_coinbase_payout_ownership(
    coinbase_tx: &[u8],
    expected_payout_script: &[u8],
    allow_default_script: bool,
) -> Result<(), String> {
    const OP_TRUE: &[u8] = &[0x51];
    if expected_payout_script.is_empty() {
        return Err("DATUM coinbase payout script is empty".to_string());
    }
    if expected_payout_script == OP_TRUE && !allow_default_script {
        return Err(
            "DATUM coinbase payout script is the sim-only OP_TRUE burn default".to_string(),
        );
    }
    if coinbase_tx.len() < expected_payout_script.len() + 1 {
        return Err("assembled DATUM coinbase is shorter than expected payout output".to_string());
    }
    // Check that `[varint_len(script), script...]` appears verbatim inside the
    // serialized coinbase outputs.
    let len_prefix = u8::try_from(expected_payout_script.len())
        .map_err(|_| "DATUM payout script exceeds standard single-byte scriptPubKey length".to_string())?;
    let mut needle = Vec::with_capacity(1 + expected_payout_script.len());
    needle.push(len_prefix);
    needle.extend_from_slice(expected_payout_script);
    if coinbase_tx
        .windows(needle.len())
        .any(|window| window == needle.as_slice())
    {
        Ok(())
    } else {
        Err("assembled DATUM coinbase missing operator payout scriptPubKey".to_string())
    }
}

#[cfg(test)]
mod datum_hardening_tests {
    use super::*;

    #[test]
    fn datum_work_attribution_tracks_shares_and_rejects_unknown_jobs() {
        let mut ledger = DatumWorkAttributionLedger::new();
        let p2wpkh = [0x00, 0x14, 0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        ledger.register_work("dt-job-1", 42, 1024.0, &p2wpkh);

        assert_eq!(ledger.attribute_submission("dt-job-1").unwrap(), 42);
        assert!(ledger.record_verdict("dt-job-1", true));
        assert!(ledger.record_verdict("dt-job-1", false));

        let rec = ledger.record_for("dt-job-1").unwrap();
        assert_eq!(rec.template_id, 42);
        assert_eq!(rec.submitted_shares, 1);
        assert_eq!(rec.accepted_shares, 1);
        assert_eq!(rec.rejected_shares, 1);

        assert!(ledger.attribute_submission("dt-stale-job").is_err());
        assert_eq!(ledger.unattributed_shares(), 1);
    }

    #[test]
    fn coinbase_payout_ownership_verifies_operator_script_and_rejects_burn_default() {
        let operator_script = [0x00u8, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20];
        let mut coinbase = vec![0x01, 0x00, 0x00, 0x00, 0x01];
        coinbase.push(operator_script.len() as u8);
        coinbase.extend_from_slice(&operator_script);
        coinbase.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);

        assert!(verify_coinbase_payout_ownership(&coinbase, &operator_script, false).is_ok());

        let wrong_script = [0x00u8, 0x14, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9];
        assert!(verify_coinbase_payout_ownership(&coinbase, &wrong_script, false).is_err());
        assert!(verify_coinbase_payout_ownership(&[0x01, 0x51], &[0x51], false).is_err());
        assert!(verify_coinbase_payout_ownership(&[0x01, 0x51], &[0x51], true).is_ok());
    }
}

impl DatumDivergenceAlarm {
    /// One-line operator text (status bus + logs).
    #[must_use]
    pub fn summary(&self) -> String {
        match self {
            Self::BlockRefusedByNode { detail } => {
                format!("node refused a locally-found block: {detail}")
            }
            Self::PoolRejectedAllShares {
                submitted,
                rejected,
            } => format!(
                "pool rejected ALL {rejected}/{submitted} locally-valid shares \
                 (total divergence — pool-side mis-validation?)"
            ),
        }
    }
}

/// The session-close divergence triple (S21-7): pure accounting law.
fn divergence_alarms(
    accounting: &DatumShareAccounting,
    last_block_refusal: Option<&str>,
) -> Vec<DatumDivergenceAlarm> {
    let mut alarms = Vec::new();
    if accounting.blocks_found > accounting.blocks_submitted {
        alarms.push(DatumDivergenceAlarm::BlockRefusedByNode {
            detail: last_block_refusal
                .unwrap_or("no refusal detail recorded")
                .to_string(),
        });
    }
    if accounting.submitted >= DIVERGENCE_ALARM_MIN_SHARES
        && accounting.pool_accepted + accounting.pool_tentative == 0
        && accounting.pool_rejected == accounting.submitted
    {
        alarms.push(DatumDivergenceAlarm::PoolRejectedAllShares {
            submitted: accounting.submitted,
            rejected: accounting.pool_rejected,
        });
    }
    alarms
}

/// The session report plus the mining-loop accounting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatumMiningReport {
    /// The transport-level report (state reached + connection-fatal
    /// failure — the ladder reason).
    pub session: DatumSessionReport,
    /// Share accounting for the session.
    pub accounting: DatumShareAccounting,
    /// Typed divergence alarms raised by the session (S21-7) — empty on
    /// a healthy session.
    pub alarms: Vec<DatumDivergenceAlarm>,
}

/// One dispatched DATUM job's context — everything the share path and
/// the pool `0x50` answers need.
#[derive(Clone)]
struct DatumJobContext {
    /// The 0x27 job slot (0..=7, rotating).
    datum_job_id: u8,
    /// The originating template (txn data included for 0x50/0x91/0x92
    /// answers and whole-block assembly).
    template: GbtTemplate,
    /// The assembled coinbase (pool outputs verbatim).
    assembled: AssembledCoinbase,
    /// PoT byte value written into `coinb1`.
    pot_byte: u8,
    /// Share difficulty this job was dispatched at.
    difficulty: f64,
    /// Share target for this job (BE comparison order).
    share_target: [u8; 32],
    /// True once a share carried the 0x01 merkle section (first per job).
    merkle_section_sent: bool,
    /// True once a share carried the 0x02 coinbase section (first per
    /// job/coinbase).
    coinbase_section_sent: bool,
}

/// One in-flight share awaiting its 0x8F verdict.
struct InFlightShare {
    datum_job_id: u8,
    nonce: u32,
    /// Dispatcher-visible job id (status correlation).
    job_id: String,
    pool_target_difficulty: f64,
    achieved_difficulty: Option<f64>,
    sent_at: Instant,
}

/// The per-session mining state.
struct MiningState {
    session: DatumSession<super::transport::DatumStream>,
    /// The verified 0x99 configuration (pool tag, min vardiff).
    pool_config: ClientConfiguration,
    jobs: HashMap<String, DatumJobContext>,
    /// Insertion-ordered job ids for capacity eviction.
    job_order: Vec<String>,
    next_job_counter: u64,
    extranonce1: [u8; DATUM_EXTRANONCE1_SIZE],
    work_session: u64,
    work_job: u64,
    domain: Arc<V1WorkDomain>,
    work_control: (
        mpsc::UnboundedSender<V1WorkControl>,
        mpsc::UnboundedReceiver<V1WorkControl>,
    ),
    current_difficulty: f64,
    current_share_target: [u8; 32],
    in_flight: std::collections::VecDeque<InFlightShare>,
    accounting: DatumShareAccounting,
    /// The node's most recent found-block refusal text (S21-7 alarm
    /// detail; the accounting delta is the trigger).
    last_block_refusal: Option<String>,
    last_inbound: Instant,
    rng: OsRng,
}

/// Run ONE full DATUM mining session: dial + handshake (via the shared
/// transport path), first template → first job on `job_tx`, then the
/// steady loop (shares → 0x27 → 0x8F, pool 0x50 answers from the job
/// store, 0xF9 + poll refreshes, block-found → local node submission)
/// until a connection-fatal [`DatumFailure`].
///
/// The caller (the ladder) owns the retry/stint policy; this function
/// always terminates in a typed failure or a dispatcher shutdown.
pub async fn run_datum_mining_session(
    params: &DatumTransportParams,
    connector: &mut DatumConnector,
    share_rx: &mut mpsc::Receiver<ValidShare>,
    status_tx: &mpsc::Sender<StratumStatus>,
    channels: &DatumMiningChannels,
    mining_config: &DatumMiningConfig,
) -> DatumMiningReport {
    let mut state_reached = DatumSessionState::Disconnected;

    // The S21-13 production guard runs BEFORE anything touches the
    // network: the OP_TRUE burn default without explicit sim consent is
    // a wiring bug, and it must fail the session into the ladder —
    // never silently burn the miner's coinbase remainder.
    if let Err(reason) = mining_config.validate() {
        warn!(%reason, "DATUM mining config refused");
        return DatumMiningReport {
            session: DatumSessionReport {
                state_reached,
                failure: DatumFailure::Transport(format!("mining config refused: {reason}")),
            },
            accounting: DatumShareAccounting::default(),
            alarms: Vec::new(),
        };
    }

    let (session, pool_config) = match connect_and_handshake(params, connector, status_tx).await {
        Ok(established) => established,
        Err(report) => {
            return DatumMiningReport {
                session: report,
                accounting: DatumShareAccounting::default(),
                alarms: Vec::new(),
            };
        }
    };
    state_reached = DatumSessionState::Configured;

    let mut state = MiningState {
        session,
        pool_config,
        jobs: HashMap::new(),
        job_order: Vec::new(),
        next_job_counter: 0,
        extranonce1: [0u8; DATUM_EXTRANONCE1_SIZE],
        work_session: DATUM_SESSION_SEQUENCE.fetch_add(1, Ordering::Relaxed),
        work_job: 0,
        domain: unreachable_domain_placeholder(),
        work_control: mpsc::unbounded_channel(),
        current_difficulty: 0.0,
        current_share_target: [0u8; 32],
        in_flight: std::collections::VecDeque::new(),
        accounting: DatumShareAccounting::default(),
        last_block_refusal: None,
        last_inbound: Instant::now(),
        rng: OsRng,
    };

    // The failure that ended the session (set by the pump paths below).
    let failure: DatumFailure = 'session: {
        // Fresh session extranonce1 (the 8-byte gateway half of the
        // 12-byte DATUM reserve).
        state.rng.fill_bytes(&mut state.extranonce1);
        // Difficulty: the sim override, else the pool's 0x99 floor
        // (≥1.0 — the reference rounds to powers of two upstream; we
        // take the value as the contract).
        let difficulty = mining_config
            .difficulty_override
            .unwrap_or_else(|| (state.pool_config.min_vardiff.max(1) as f64).max(1.0));
        state.current_difficulty = difficulty;
        state.current_share_target =
            crate::work::difficulty_to_target_with_policy(difficulty, true);

        // Seed the work domain (extranonce2 width 4, this session's
        // generation namespace).
        let generation = WorkGeneration {
            session: state.work_session,
            job: 1,
        };
        match V1WorkDomain::new(
            generation,
            DATUM_EXTRANONCE2_SIZE,
            state.work_control.0.clone(),
        ) {
            Ok(domain) => {
                state.domain = domain;
                state.work_job = 1;
            }
            Err(error) => {
                warn!(?error, "DATUM work-domain construction failed");
                break 'session DatumFailure::Transport(format!(
                    "work domain construction failed: {error}"
                ));
            }
        }

        // --- the first template --------------------------------------
        match refresh_and_emit(&mut state, channels, mining_config).await {
            Ok(true) => {
                state_reached = DatumSessionState::Mining;
                let _ = status_tx
                    .send(StratumStatus::StateChanged(StratumState::Mining))
                    .await;
            }
            Ok(false) => {} // dispatcher gone; see below
            Err(failure) => break 'session failure,
        }

        // --- the steady loop -----------------------------------------
        // Resolve-first, process-after (the D3 pump discipline): the
        // receive future borrows `state.session`; all processing that
        // needs `&mut state` happens once the event is in hand.
        let mut poll = tokio::time::interval(mining_config.poll_interval);
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        poll.reset(); // the first template already ran above
        loop {
            // Share-stall law: the oldest unanswered 0x27 past the
            // share-response window fails the session (the >30 s
            // reconnect law, datum_protocol.c:375-376 class).
            if let Some(oldest) = state.in_flight.front() {
                if oldest.sent_at.elapsed() > params.timeouts.share_response {
                    warn!(
                        in_flight = state.in_flight.len(),
                        "DATUM share-response stall fired the ladder"
                    );
                    break 'session DatumFailure::ShareResponseStall;
                }
            }
            if share_rx.is_closed() {
                debug!("share pipeline closed; DATUM mining session stopping");
                break 'session DatumFailure::ConnectionClosed;
            }

            enum LoopEvent {
                Share(Option<ValidShare>),
                Command(Result<super::messages::DatumCommand, DatumFailure>),
                PollTick,
                WorkControl,
            }

            let event = {
                let recv = state.session.recv_command();
                tokio::pin!(recv);
                let no_data_remaining = params
                    .no_data_window
                    .saturating_sub(state.last_inbound.elapsed());
                tokio::select! {
                    biased;
                    maybe_share = share_rx.recv() => LoopEvent::Share(maybe_share),
                    resolved = &mut recv => LoopEvent::Command(resolved),
                    _ = poll.tick() => LoopEvent::PollTick,
                    _ = tokio::time::sleep(no_data_remaining) => {
                        LoopEvent::Command(Err(DatumFailure::NoDataTimeout))
                    }
                    control = state.work_control.1.recv() => {
                        // A closed control channel cannot happen (the
                        // sender is held by the domain in `state`), but a
                        // `None` must not busy-spin: treat as a tick.
                        if control.is_some() {
                            LoopEvent::WorkControl
                        } else {
                            LoopEvent::PollTick
                        }
                    }
                }
            };

            match event {
                LoopEvent::Share(None) => {
                    debug!("share_rx closed (dispatcher shutdown); ending DATUM session");
                    break 'session DatumFailure::ConnectionClosed;
                }
                LoopEvent::Share(Some(share)) => {
                    if let Err(failure) =
                        submit_share(&mut state, channels, mining_config, status_tx, share).await
                    {
                        break 'session failure;
                    }
                }
                LoopEvent::Command(Err(failure)) => break 'session failure,
                LoopEvent::Command(Ok(command)) => {
                    state.last_inbound = Instant::now();
                    match handle_inbound(&mut state, status_tx, command).await {
                        Ok(Refresh::Now) => {
                            // A pool 0xF9: refresh the template now.
                            if let Err(failure) =
                                refresh_and_emit(&mut state, channels, mining_config).await
                            {
                                break 'session failure;
                            }
                        }
                        Ok(Refresh::NotNow) => {}
                        Err(failure) => break 'session failure,
                    }
                }
                LoopEvent::PollTick => {
                    // The notify_fallback cadence: poll for a new tip.
                    if let Err(failure) =
                        refresh_and_emit(&mut state, channels, mining_config).await
                    {
                        break 'session failure;
                    }
                }
                LoopEvent::WorkControl => {
                    // Extranonce2 exhaustion: the DATUM pool never owned
                    // our EN2 space (WE are the template authority), so
                    // unlike the V1 law (resubscribe) we mint a fresh
                    // local domain and re-emit the current template as a
                    // clean job — cursor uniqueness restored, the session
                    // stays up.
                    warn!("DATUM extranonce2 domain exhausted; minting a fresh local domain");
                    state.work_session = DATUM_SESSION_SEQUENCE.fetch_add(1, Ordering::Relaxed);
                    state.work_job = 0;
                    let generation = WorkGeneration {
                        session: state.work_session,
                        job: 0,
                    };
                    if let Ok(domain) = V1WorkDomain::new(
                        generation,
                        DATUM_EXTRANONCE2_SIZE,
                        state.work_control.0.clone(),
                    ) {
                        state.domain = domain;
                        if let Err(failure) =
                            refresh_and_emit(&mut state, channels, mining_config).await
                        {
                            break 'session failure;
                        }
                    }
                }
            }
        }
    };

    // High-water mark (the transport's law: `Failed` is not a reach).
    match state.session.state() {
        DatumSessionState::Failed => {}
        reached => state_reached = reached,
    }
    let _ = status_tx
        .send(StratumStatus::StateChanged(StratumState::Disconnected))
        .await;
    let accounting = state.accounting;
    // The S21-7 divergence alarm, session-close reconciliation: found vs
    // submitted blocks and local vs pool share verdicts must never
    // silently diverge. Each alarm escalates on the status bus AND rides
    // the report for the ladder — a warn log alone loses the operator.
    let alarms = divergence_alarms(&accounting, state.last_block_refusal.as_deref());
    for alarm in &alarms {
        warn!(alarm = %alarm.summary(), "DATUM DIVERGENCE ALARM");
        let _ = status_tx
            .send(StratumStatus::PoolMessage(format!(
                "datum DIVERGENCE ALARM: {}",
                alarm.summary()
            )))
            .await;
    }
    info!(
        accounting = %accounting.summary(),
        failure = ?failure,
        "DATUM mining session ended"
    );
    DatumMiningReport {
        session: DatumSessionReport {
            state_reached,
            failure,
        },
        accounting,
        alarms,
    }
}

/// Placeholder for the pre-seed domain (replaced before any use; the
/// seed path is fallible and constructs its own).
fn unreachable_domain_placeholder() -> Arc<V1WorkDomain> {
    let (tx, _rx) = mpsc::unbounded_channel();
    V1WorkDomain::new(WorkGeneration::UNTRACKED, DATUM_EXTRANONCE2_SIZE, tx)
        .expect("width 4 is a valid V1 extranonce2 width")
}

/// Whether an inbound command asks for an immediate template refresh.
enum Refresh {
    /// A 0xF9 (or other refresh signal) arrived.
    Now,
    /// No refresh needed.
    NotNow,
}

/// Fetch a template, run the coinbaser exchange, assemble, dispatch.
/// `Ok(false)` means the dispatcher's job channel is gone (session
/// should wind down); `Err` is ladder-worthy.
async fn refresh_and_emit(
    state: &mut MiningState,
    channels: &DatumMiningChannels,
    mining_config: &DatumMiningConfig,
) -> Result<bool, DatumFailure> {
    let template = channels
        .source
        .fetch_template()
        .await
        .map_err(|error| template_failure("fetch", error))?;

    // Only emit on a REAL change: new tip, new txn set, changed version
    // or bits (a curtime-only drift is not a new job).
    let changed = state.jobs.is_empty()
        || state
            .job_order
            .last()
            .and_then(|job_id| state.jobs.get(job_id))
            .map(|context| {
                context.template.prev_hash != template.prev_hash
                    || context.template.height != template.height
                    || context.template.txn_count() != template.txn_count()
                    || context.template.version != template.version
                    || context.template.nbits != template.nbits
            })
            .unwrap_or(true);
    if !changed {
        return Ok(true);
    }

    // --- the coinbaser exchange (≤5 s law, the client's own bound) ----
    let response = state
        .session
        .request_coinbaser(template.coinbase_value, template.prev_hash, &mut state.rng)
        .await?;
    if response.coinbase_value != template.coinbase_value {
        // The pool must echo the requested value (datum_protocol.c:301
        // echoes); a mismatch means the pool is negotiating against a
        // different template — fail the session rather than build a
        // mis-valued coinbase.
        return Err(DatumFailure::Message(
            super::messages::MessageError::ShapeMismatch(
                "0x11 coinbase_value echo does not match the 0x10 request",
            ),
        ));
    }

    // --- coinbase assembly (fail-closed on a malformed blob) ---------
    let mut assembled = assemble_coinbase(
        &template,
        &state.pool_config.coinbase_tag,
        &response.outputs,
        &mining_config.miner_payout_script,
        &state.extranonce1,
    )
    .map_err(|error| template_failure("coinbase", error))?;
    // Write the PoT byte (the claimed share-difficulty exponent — the
    // byte the pool reads from the coinbase; SIM-tier encoding, D5
    // re-verifies against the live pool).
    let pot_byte = pot_byte_for_difficulty(state.current_difficulty);
    assembled.coinb1[assembled.target_byte_index as usize] = pot_byte;

    // --- dispatch (work generation + shared domain) -------------------
    state.next_job_counter += 1;
    let internal_id = state.next_job_counter;
    let job_id = format!("dt{internal_id}");
    let datum_job_id = (internal_id % DATUM_JOB_SLOTS as u64) as u8;
    // S21-4 collision-free slot law: before this job takes its 0x27 slot,
    // any context still holding the slot is evicted (oldest insertion
    // first — deterministic). With `internal_id` consecutive and the
    // store capped at the slot count this never fires twice over, but it
    // makes the invariant structural: a pool 0x50 for a slot can only
    // ever resolve to ONE job context, and a late share's job id can
    // never fold against another job's merkle sections pool-side.
    evict_slot_occupants(&mut state.jobs, &mut state.job_order, datum_job_id);
    let generation = WorkGeneration {
        session: state.work_session,
        job: state.work_job + internal_id,
    };
    if let Err(error) = state.domain.rotate_generation_preserving_cursor(generation) {
        // Rotation should never fail (monotonic within the session);
        // if it somehow does, fail honestly rather than dispatch a job
        // whose shares would alias an old generation.
        return Err(DatumFailure::Transport(format!(
            "work-generation rotation failed: {error}"
        )));
    }

    let template_prev_internal = template.prev_hash;
    let template_height = template.height;
    // The v1 job byte-order law: JobTemplate.prev_block_hash is the
    // word-swapped pool form; the work builder word-reverses it back
    // into the header (work.rs next_work).
    let mut prev_pool_order = template_prev_internal;
    crate::work::reverse_endianness_per_word_pub(&mut prev_pool_order);

    let job = JobTemplate {
        work_generation: generation,
        v1_work_domain: Some(Arc::clone(&state.domain)),
        job_id: job_id.clone(),
        prev_block_hash: prev_pool_order,
        coinbase1: assembled.coinb1.clone(),
        coinbase2: assembled.coinb2.clone(),
        merkle_branches: assembled.merkle_branches.clone(),
        version: template.version,
        nbits: template.nbits,
        ntime: template.curtime,
        clean_jobs: true,
        share_target: state.current_share_target,
        extranonce1: state.extranonce1.to_vec(),
        extranonce2_size: DATUM_EXTRANONCE2_SIZE,
        version_mask: 0,
        merkle_root: [0u8; 32], // V1-shape: computed by the work builder
        pool_difficulty: state.current_difficulty,
    };

    // Send with the v1 bounded-dispatch discipline: a full/closed job
    // channel warns (dispatcher backpressure), it must not wedge the
    // session. A CLOSED channel means the dispatcher is gone.
    let dispatched =
        tokio::time::timeout(mining_config.job_send_timeout, channels.job_tx.send(job)).await;
    match dispatched {
        Ok(Ok(())) => {}
        Ok(Err(_send_error)) => {
            warn!("job channel closed (dispatcher shutdown); ending DATUM session");
            return Ok(false);
        }
        Err(_) => {
            warn!(
                timeout_ms = mining_config.job_send_timeout.as_millis(),
                "job channel full; dropping this template (dispatcher backpressure)"
            );
            // S21-5: a DROPPED template must not be recorded below as
            // the newest dispatched job — the change-detection compares
            // the next fetch against `job_order.last()`, and a phantom
            // entry would suppress every re-emit of this same tip (the
            // ASICs would hash a stale job at full power). Return now:
            // the template was never dispatched, the next poll re-attempts.
            return Ok(true);
        }
    }

    // --- remember the job (capacity-bounded) --------------------------
    state.job_order.push(job_id.clone());
    state.jobs.insert(
        job_id.clone(),
        DatumJobContext {
            datum_job_id,
            template,
            assembled,
            pot_byte,
            difficulty: state.current_difficulty,
            share_target: state.current_share_target,
            merkle_section_sent: false,
            coinbase_section_sent: false,
        },
    );
    while state.job_order.len() > JOB_STORE_CAPACITY {
        let evicted = state.job_order.remove(0);
        state.jobs.remove(&evicted);
    }
    debug!(
        job = %job_id,
        datum_job_id,
        height = template_height,
        "DATUM job dispatched"
    );
    Ok(true)
}

/// Map a template-engine error onto the ladder-worthy failure class.
fn template_failure(stage: &str, error: DatumTemplateError) -> DatumFailure {
    DatumFailure::Transport(format!("template {stage}: {error}"))
}

/// The PoT target-byte encoding for a job's share difficulty. `0xFF` is
/// the min-vardiff fallback marker (the 0x8F response semantics,
/// datum_protocol.c:979-983); otherwise the log2 exponent of the
/// difficulty. SIM-tier pin — the exact upstream reading is unpublished;
/// D5 re-verifies against the live pool.
fn pot_byte_for_difficulty(difficulty: f64) -> u8 {
    if difficulty >= 1.0 && difficulty.is_finite() {
        difficulty.log2().floor().min(254.0) as u8
    } else {
        0xFF
    }
}

/// Handle one inbound decrypted command. `Err` is connection-fatal.
async fn handle_inbound(
    state: &mut MiningState,
    status_tx: &mpsc::Sender<StratumStatus>,
    command: super::messages::DatumCommand,
) -> Result<Refresh, DatumFailure> {
    match command {
        super::messages::DatumCommand::Mining(mining) => match mining {
            MiningCommand::BlockNotify => {
                debug!("DATUM 0xF9 blocknotify: refreshing template");
                Ok(Refresh::Now)
            }
            MiningCommand::ShareResponse(verdict) => {
                account_verdict(state, status_tx, verdict).await;
                Ok(Refresh::NotNow)
            }
            MiningCommand::JobValidation(request) => answer_job_validation(state, request).await,
            // Unsolicited classes tolerated (the C logs-and-ignores).
            other => {
                debug!(command = ?other, "DATUM inbound mining command tolerated");
                Ok(Refresh::NotNow)
            }
        },
        super::messages::DatumCommand::Ping => Ok(Refresh::NotNow),
        super::messages::DatumCommand::ServerInfo(text) => {
            let _ = status_tx.send(StratumStatus::PoolMessage(text)).await;
            Ok(Refresh::NotNow)
        }
        super::messages::DatumCommand::Unknown { proto_cmd, .. } => {
            debug!(proto_cmd, "DATUM unknown command tolerated");
            Ok(Refresh::NotNow)
        }
        other => {
            debug!(command = ?other, "DATUM command tolerated");
            Ok(Refresh::NotNow)
        }
    }
}

/// Count one 0x8F verdict against its in-flight share (matched on the
/// nonce+job echo) and surface the status event.
async fn account_verdict(
    state: &mut MiningState,
    status_tx: &mpsc::Sender<StratumStatus>,
    verdict: ShareResponse,
) {
    let position = state
        .in_flight
        .iter()
        .position(|share| share.datum_job_id == verdict.job_id && share.nonce == verdict.nonce)
        .or_else(|| {
            // The job slot may have rotated past the echo; fall back to
            // the nonce alone (the pool's echo pair is advisory).
            state
                .in_flight
                .iter()
                .position(|share| share.nonce == verdict.nonce)
        });
    let Some(position) = position else {
        debug!(
            verdict = ?verdict.verdict,
            nonce = verdict.nonce,
            "DATUM 0x8F with no matching in-flight share (tolerated)"
        );
        return;
    };
    let share = state.in_flight.remove(position).expect("position checked");
    let meta = None;
    match verdict.verdict {
        ShareVerdict::Accepted => {
            state.accounting.pool_accepted += 1;
            let _ = status_tx
                .send(StratumStatus::ShareAccepted {
                    job_id: share.job_id.clone(),
                    pool_target_difficulty: share.pool_target_difficulty,
                    achieved_difficulty: share.achieved_difficulty,
                    meta,
                })
                .await;
        }
        ShareVerdict::AcceptedTentatively => {
            state.accounting.pool_tentative += 1;
            let _ = status_tx
                .send(StratumStatus::PoolMessage(format!(
                    "datum share tentatively accepted (nonce={}, job={})",
                    verdict.nonce, share.job_id
                )))
                .await;
            let _ = status_tx
                .send(StratumStatus::ShareAccepted {
                    job_id: share.job_id.clone(),
                    pool_target_difficulty: share.pool_target_difficulty,
                    achieved_difficulty: share.achieved_difficulty,
                    meta,
                })
                .await;
        }
        ShareVerdict::Rejected => {
            state.accounting.pool_rejected += 1;
            let reason = verdict
                .reject_reason()
                .map(super::messages::ShareRejectReason::wire_name)
                .unwrap_or("unknown");
            let _ = status_tx
                .send(StratumStatus::ShareRejected {
                    job_id: share.job_id.clone(),
                    error_code: i64::from(verdict.reason_raw),
                    error_msg: format!("datum reject: {reason}"),
                    meta,
                })
                .await;
        }
    }
}

/// Answer a pool 0x50 request from the job store (the D3 `NoJob`
/// placeholder is gone: we hold the templates). Unknown job slots get
/// the typed `NoJob` error; out-of-range indices get `BadJobIndex` (the
/// pinned 0xF3 law) — encoded by the reply encoder's `BadJobIndex`
/// special-case, so the check happens up front.
async fn answer_job_validation(
    state: &mut MiningState,
    request: super::messages::JobValidationMessage,
) -> Result<Refresh, DatumFailure> {
    use super::messages::JobValidationMessage as J;
    // Index law: 0xF3 for anything outside 0..=7 (0xFF job-index encode
    // handled by the encoder for the error replies).
    if let J::ShortTxnListRequest { job_index }
    | J::RequestedTxnsRequest { job_index, .. }
    | J::WholeBlockRequest { job_index } = &request
    {
        if *job_index > 7 {
            let reply = match &request {
                J::ShortTxnListRequest { job_index } => {
                    MiningCommand::JobValidation(J::ShortTxnListReply(ShortTxnListReply {
                        job_index: *job_index,
                        outcome: ShortTxnListOutcome::Error {
                            error: ValidationError::BadJobIndex,
                            padding: vec![0x00],
                        },
                    }))
                }
                J::RequestedTxnsRequest { job_index, .. } => {
                    MiningCommand::JobValidation(J::RequestedTxnsReply(RequestedTxnsReply {
                        job_index: *job_index,
                        outcome: RequestedTxnsOutcome::Error {
                            error: ValidationError::BadJobIndex,
                            padding: vec![0x00],
                        },
                    }))
                }
                J::WholeBlockRequest { job_index } => {
                    MiningCommand::JobValidation(J::WholeBlockReply(WholeBlockReply {
                        job_index: *job_index,
                        outcome: WholeBlockOutcome::Error {
                            error: ValidationError::BadJobIndex,
                            padding: vec![0x00],
                        },
                    }))
                }
                other => unreachable!("the outer pattern pinned the request shape: {other:?}"),
            };
            state.session.send_mining(&reply).await?;
            return Ok(Refresh::NotNow);
        }
    }

    let reply = match request {
        J::ShortTxnListRequest { job_index } => match context_for_slot(state, job_index) {
            None => MiningCommand::JobValidation(J::ShortTxnListReply(ShortTxnListReply {
                job_index,
                outcome: ShortTxnListOutcome::Error {
                    error: ValidationError::NoJob,
                    padding: vec![0x00],
                },
            })),
            Some(context) if context.template.txns.is_empty() => {
                MiningCommand::JobValidation(J::ShortTxnListReply(ShortTxnListReply {
                    job_index,
                    outcome: ShortTxnListOutcome::OkZeroTxns {
                        padding: vec![0x00],
                    },
                }))
            }
            Some(context) => {
                // Short ids: SIM-PROVISIONAL derivation (txid low 6
                // bytes LE); crosscheck: running XOR over the txids from
                // the pinned initial value. D5 re-verifies against the
                // live pool's expectation.
                let mut crosscheck = STXLIST_CROSSCHECK_INIT;
                let short_ids = context
                    .template
                    .txns
                    .iter()
                    .map(|txn| {
                        crosscheck
                            .iter_mut()
                            .zip(txn.txid.iter())
                            .for_each(|(acc, byte)| *acc ^= byte);
                        let mut id = [0u8; 6];
                        id.copy_from_slice(&txn.txid[..6]);
                        id
                    })
                    .collect();
                MiningCommand::JobValidation(J::ShortTxnListReply(ShortTxnListReply {
                    job_index,
                    outcome: ShortTxnListOutcome::Ok {
                        short_ids,
                        crosscheck,
                        padding: vec![0x00],
                    },
                }))
            }
        },
        J::RequestedTxnsRequest { job_index, indices } => {
            match context_for_slot(state, job_index) {
                None => MiningCommand::JobValidation(J::RequestedTxnsReply(RequestedTxnsReply {
                    job_index,
                    outcome: RequestedTxnsOutcome::Error {
                        error: ValidationError::NoJob,
                        padding: vec![0x00],
                    },
                })),
                Some(context) => {
                    // Index 1 is the first TEMPLATE txn (the coinbase is
                    // not in the pool's index space). Empty lists and
                    // out-of-range indices are BadRequest (0xF4).
                    let resolved: Option<Vec<TransactionBlob>> = if indices.is_empty() {
                        None
                    } else {
                        indices
                            .iter()
                            .map(|index| {
                                usize::checked_sub(usize::from(*index), 1)
                                    .and_then(|i| context.template.txns.get(i))
                                    .map(|txn| TransactionBlob {
                                        data: txn.data.clone(),
                                    })
                            })
                            .collect()
                    };
                    match resolved {
                        Some(txns) => MiningCommand::JobValidation(J::RequestedTxnsReply(
                            RequestedTxnsReply {
                                job_index,
                                outcome: RequestedTxnsOutcome::Ok {
                                    txns,
                                    padding: vec![0x00],
                                },
                            },
                        )),
                        None => MiningCommand::JobValidation(J::RequestedTxnsReply(
                            RequestedTxnsReply {
                                job_index,
                                outcome: RequestedTxnsOutcome::Error {
                                    error: ValidationError::BadRequest,
                                    padding: vec![0x00],
                                },
                            },
                        )),
                    }
                }
            }
        }
        J::WholeBlockRequest { job_index } => match context_for_slot(state, job_index) {
            None => MiningCommand::JobValidation(J::WholeBlockReply(WholeBlockReply {
                job_index,
                outcome: WholeBlockOutcome::Error {
                    error: ValidationError::NoJob,
                    padding: vec![0x00],
                },
            })),
            Some(context) => MiningCommand::JobValidation(J::WholeBlockReply(WholeBlockReply {
                job_index,
                outcome: WholeBlockOutcome::Ok {
                    txns: context
                        .template
                        .txns
                        .iter()
                        .map(|txn| TransactionBlob {
                            data: txn.data.clone(),
                        })
                        .collect(),
                },
            })),
        },
        // Replies echoed back (our own 0x90/0x91/0x92) — ignore.
        other => {
            debug!(command = ?other, "0x50 reply echoed back; ignored");
            return Ok(Refresh::NotNow);
        }
    };
    state.session.send_mining(&reply).await?;
    Ok(Refresh::NotNow)
}

/// Deterministically evict every job context holding `slot`, oldest
/// insertion first (S21-4): after this returns, at most one context —
/// the one about to be (re)assigned — maps to the slot, so pool `0x50`
/// requests and late shares can never resolve against the wrong job.
fn evict_slot_occupants(
    jobs: &mut HashMap<String, DatumJobContext>,
    job_order: &mut Vec<String>,
    slot: u8,
) {
    // `job_order` IS the insertion order — walking it makes the eviction
    // deterministic regardless of HashMap iteration order.
    let occupants: Vec<String> = job_order
        .iter()
        .filter(|job_id| {
            jobs.get(*job_id)
                .is_some_and(|context| context.datum_job_id == slot)
        })
        .cloned()
        .collect();
    for job_id in occupants {
        debug!(job = %job_id, slot, "evicting slot occupant (S21-4 collision-free law)");
        jobs.remove(&job_id);
        job_order.retain(|id| *id != job_id);
    }
}

/// The job context occupying a 0..=7 slot (0x27 job ids rotate mod 8);
/// `None` for an unknown/evicted slot. Unique by construction — see
/// [`evict_slot_occupants`].
fn context_for_slot(state: &MiningState, job_index: u8) -> Option<&DatumJobContext> {
    if job_index > 7 {
        return None;
    }
    state
        .jobs
        .values()
        .find(|context| context.datum_job_id == job_index)
}

/// Validate one dispatcher share locally, submit it as a 0x27, and —
/// when the hash meets the NETWORK target — assemble and submit the
/// full block to the local node.
async fn submit_share(
    state: &mut MiningState,
    channels: &DatumMiningChannels,
    mining_config: &DatumMiningConfig,
    status_tx: &mpsc::Sender<StratumStatus>,
    share: ValidShare,
) -> Result<(), DatumFailure> {
    let Some(context) = state.jobs.get(&share.job_id).cloned() else {
        // A share against an unknown/evicted/V1-backup job: the
        // dispatcher flushes on every pool switch, so this is the rare
        // tail — drop with a warning (the v1 disconnected-drop law), the
        // channel never fills behind the session.
        warn!(
            job = %share.job_id,
            nonce = %share.nonce,
            "Dropping share with no matching DATUM job (stale/V1-backup tail)"
        );
        return Ok(());
    };

    // Reconstruct the header exactly as the engines hashed it. S21-8:
    // malformed share internals (bad hex) fail the SHARE, not the
    // session — a dispatcher-side formatting bug must not become a
    // Transport failure that fires the ladder into a pool-switch storm
    // (the unknown-job arm one screen up is the precedent).
    let (extranonce2, ntime, nonce) = match (
        hex::decode(&share.extranonce2),
        u32::from_str_radix(&share.ntime, 16),
        u32::from_str_radix(&share.nonce, 16),
    ) {
        (Ok(extranonce2), Ok(ntime), Ok(nonce)) => (extranonce2, ntime, nonce),
        (extranonce2, ntime, nonce) => {
            let reason = match (&extranonce2, &ntime, &nonce) {
                (Err(_), _, _) => "extranonce2 hex",
                (_, Err(_), _) => "ntime hex",
                _ => "nonce hex",
            };
            warn!(
                job = %share.job_id,
                nonce = %share.nonce,
                reason,
                "malformed share internals; failing the share, not the session"
            );
            let _ = status_tx
                .send(StratumStatus::ShareRejected {
                    job_id: share.job_id.clone(),
                    error_code: -1,
                    error_msg: format!("datum malformed share internals ({reason})"),
                    meta: None,
                })
                .await;
            return Ok(());
        }
    };
    let mut coinbase = context.assembled.coinb1.clone();
    coinbase.extend_from_slice(&state.extranonce1);
    coinbase.extend_from_slice(&extranonce2);
    coinbase.extend_from_slice(&context.assembled.coinb2);
    let coinbase_txid = double_sha256(&coinbase);
    let merkle_root = merkle_root_with_branches(coinbase_txid, &context.assembled.merkle_branches);
    let header = assemble_block_header(
        share.version,
        &context.template.prev_hash,
        &merkle_root,
        ntime,
        context.template.nbits,
        nonce,
    );
    let hash = header_hash_be(&header);

    // LOCAL validation (the dual-validation law: local first, then the
    // pool). A hash missing the job's share target is a local reject —
    // counted, surfaced, dropped (never sent to the pool).
    if !hash_meets_target(&hash, &context.share_target) {
        warn!(
            job = %share.job_id,
            nonce = %share.nonce,
            "DATUM share failed LOCAL validation (hash above job target); not submitted"
        );
        let _ = status_tx
            .send(StratumStatus::ShareRejected {
                job_id: share.job_id.clone(),
                error_code: -1,
                error_msg: "datum local validation: hash above job share target".to_string(),
                meta: None,
            })
            .await;
        return Ok(());
    }
    state.accounting.local_accepted += 1;
    let achieved = crate::v1::difficulty::hash_to_difficulty(&hash);

    // Block-found check against the NETWORK target.
    let network_target = compact_target(context.template.nbits);
    let is_block = hash_meets_target(&hash, &network_target);
    if is_block {
        state.accounting.blocks_found += 1;
    }

    // --- block-found: assemble + submit to the LOCAL node FIRST (S21-3) -
    //
    // The local submission is the revenue event: the pool cannot
    // broadcast (Z4 §1.5), so a transport failure on the 0x27 send below
    // must never be able to drop the only submission path. The pool's
    // `is_block` notification is nice-to-have and follows after.
    if is_block {
        let coinbase_with_witness = if context.template.segwit {
            serialize_coinbase_with_witness(&coinbase, &context.assembled.witness_reserved)
        } else {
            coinbase.clone()
        };
        let txn_datas: Vec<&[u8]> = context
            .template
            .txns
            .iter()
            .map(|txn| txn.data.as_slice())
            .collect();
        let block = serialize_block(&header, &coinbase_with_witness, &txn_datas);
        let block_hex = hex::encode(&block);
        info!(
            job = %share.job_id,
            nonce = %share.nonce,
            bytes = block.len(),
            "DATUM block found; submitting to the local node"
        );
        match channels.source.submit_block(&block_hex).await {
            Ok(()) => {
                state.accounting.blocks_submitted += 1;
                let _ = status_tx
                    .send(StratumStatus::PoolMessage(format!(
                        "datum block found and submitted locally (job {}, nonce {nonce})",
                        share.job_id
                    )))
                    .await;
            }
            Err(error) => {
                // A node rejection is serious but NOT session-fatal:
                // the V1 ladder cannot fix a bad block, and mining must
                // continue. Record the refusal for the session-close
                // DIVERGENCE ALARM (S21-7) — a found block the node
                // refuses is the loudest signal this loop can emit.
                state.last_block_refusal = Some(error.to_string());
                warn!(
                    error = %error,
                    job = %share.job_id,
                    "DATUM block submission REFUSED by the local node"
                );
                let _ = status_tx
                    .send(StratumStatus::PoolMessage(format!(
                        "datum block submission refused by node: {error}"
                    )))
                    .await;
            }
        }
    }

    // Build the 0x27 (merkle + coinbase sections on the first share for
    // this job — datum_protocol.c:1481-1550).
    let merkle_info = if context.merkle_section_sent {
        None
    } else {
        Some(ShareMerkleInfo {
            prevhash: context.template.prev_hash,
            target_byte_index: context.assembled.target_byte_index,
            nbits: context.template.nbits.to_le_bytes(),
            datum_coinbaser_id: 0,
            height: context.template.height,
            coinbase_value: context.template.coinbase_value,
            txn_count: context.template.txn_count(),
            txn_total_weight: context.template.txn_total_weight(),
            txn_total_size: context.template.txn_total_size(),
            txn_total_sigops: context.template.txn_total_sigops(),
            merkle_branches: context.assembled.merkle_branches.clone(),
        })
    };
    let coinbase_section = if context.coinbase_section_sent {
        None
    } else {
        Some(ShareCoinbase {
            coinbase_id: 0,
            coinb1: context.assembled.coinb1.clone(),
            coinb2: context.assembled.coinb2.clone(),
        })
    };
    let mut extranonce = [0u8; 12];
    extranonce[..DATUM_EXTRANONCE1_SIZE].copy_from_slice(&state.extranonce1);
    extranonce[DATUM_EXTRANONCE1_SIZE..].copy_from_slice(&extranonce2);
    let submit = SubmitPow {
        datum_job_id: context.datum_job_id,
        coinbase_id: 0,
        is_block,
        subsidy_only: false,
        quickdiff: false,
        target_byte: context.pot_byte,
        ntime,
        nonce,
        version: share.version,
        extranonce,
        username: mining_config.username.clone(),
        merkle_info,
        coinbase: coinbase_section,
        padding: vec![0x00],
    };
    // Mark the first-per-job sections sent BEFORE the await (a second
    // share racing this one must not duplicate them).
    if let Some(context) = state.jobs.get_mut(&share.job_id) {
        if !context.merkle_section_sent {
            debug!(job = %share.job_id, "0x27 carried the first-per-job merkle+coinbase sections");
        }
        context.merkle_section_sent = true;
        context.coinbase_section_sent = true;
    }
    // The 0x27 submit runs AFTER the local block submission: a transport
    // failure here ends the SESSION (`?` — reconnect law), but the block
    // is already on its way through the local node (S21-3).
    state
        .session
        .send_mining(&MiningCommand::SubmitPow(submit))
        .await?;
    state.accounting.submitted += 1;
    state.in_flight.push_back(InFlightShare {
        datum_job_id: context.datum_job_id,
        nonce,
        job_id: share.job_id.clone(),
        pool_target_difficulty: context.difficulty,
        achieved_difficulty: Some(achieved),
        sent_at: Instant::now(),
    });
    Ok(())
}

/// Times used by the tests to keep sessions fast.
#[cfg(test)]
pub(super) fn fast_windows() -> (DatumTimeouts, Duration) {
    (
        DatumTimeouts {
            handshake: Duration::from_millis(250),
            configuration: Duration::from_millis(250),
            coinbaser: Duration::from_millis(250),
            share_response: Duration::from_millis(250),
        },
        super::transport::DATUM_NO_DATA_WINDOW,
    )
}

/// A scriptable deterministic in-process GBT source — the sim template
/// side for the D4 tests (mining-loop laws here + the ladder e2e in
/// `super::ladder`): one current template (bumpable for 0xF9/poll
/// refresh proofs), a fetch counter, and every submitted block hex.
/// Never compiled outside `cfg(test)`.
#[cfg(test)]
pub(crate) struct MockDatumTemplateSource {
    state: std::sync::Mutex<MockDatumTemplateState>,
}

#[cfg(test)]
struct MockDatumTemplateState {
    template: GbtTemplate,
    fetches: u64,
    submitted: Vec<String>,
    /// When set, submit_block refuses everything (the S21-7 node-refused
    /// alarm proof).
    refuse_blocks: bool,
}

#[cfg(test)]
impl MockDatumTemplateSource {
    /// New source around one template.
    pub(crate) fn new(template: GbtTemplate) -> Arc<Self> {
        Arc::new(Self {
            state: std::sync::Mutex::new(MockDatumTemplateState {
                template,
                fetches: 0,
                submitted: Vec::new(),
                refuse_blocks: false,
            }),
        })
    }

    /// Advance the tip (new height + prevhash + value) — the "new block
    /// landed" proof hook.
    pub(crate) fn bump_tip(&self, height: u32) {
        let mut state = self.state.lock().expect("mock source lock");
        state.template.height = height;
        for byte in state.template.prev_hash.iter_mut() {
            *byte = byte.wrapping_add(1);
        }
        state.template.coinbase_value += 1;
    }

    /// Make every later submit_block fail with a node refusal.
    pub(crate) fn refuse_blocks(&self) {
        self.state.lock().expect("mock source lock").refuse_blocks = true;
    }

    /// How many fetch_template calls the loop made.
    pub(crate) fn fetches(&self) -> u64 {
        self.state.lock().expect("mock source lock").fetches
    }

    /// Every block hex submitted through submit_block.
    pub(crate) fn submitted_blocks(&self) -> Vec<String> {
        self.state
            .lock()
            .expect("mock source lock")
            .submitted
            .clone()
    }
}

#[cfg(test)]
impl super::template::DatumTemplateSource for MockDatumTemplateSource {
    fn fetch_template(&self) -> super::template::TemplateFetchFuture<'_> {
        Box::pin(async move {
            let mut state = self.state.lock().expect("mock source lock");
            state.fetches += 1;
            Ok(state.template.clone())
        })
    }

    fn submit_block<'a>(&'a self, block_hex: &'a str) -> super::template::BlockSubmitFuture<'a> {
        Box::pin(async move {
            let mut state = self.state.lock().expect("mock source lock");
            if state.refuse_blocks {
                return Err(super::template::DatumTemplateError::Node(
                    "refused-by-mock (invalid witness commitment?)".into(),
                ));
            }
            state.submitted.push(block_hex.to_string());
            Ok(())
        })
    }
}

/// Shared fixtures for the D4 tests in this module and the ladder e2e
/// in `super::ladder` (cfg(test) only).
#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::Arc;
    use std::time::Duration;

    use super::super::template::DatumTemplateSource;
    use super::super::template::{
        assemble_block_header, compact_target, hash_meets_target, header_hash_be,
        merkle_root_with_branches, GbtTemplate,
    };
    use super::DatumMiningConfig;
    use crate::types::{JobTemplate, ValidShare};
    use crate::work::double_sha256;

    /// The default sim template: regtest-shaped, no txns, segwit, with a
    /// HARD network target (0x1b040000 ~ 2^210) so a sim share at a wide
    /// share target is never accidentally a block.
    pub(crate) fn sim_template() -> GbtTemplate {
        GbtTemplate {
            height: 102,
            version: 0x2000_0000,
            prev_hash: [0x7A; 32],
            coinbase_value: 5_000_000_000,
            curtime: 1_779_000_000,
            nbits: 0x1B04_0000,
            txns: vec![],
            segwit: true,
        }
    }

    /// Fast sim knobs: 200 ms poll, wide fractional share difficulty
    /// (shares findable in a few hundred brute hashes). The SIM payout
    /// consent (S21-13) is explicit: these configs run the OP_TRUE burn
    /// placeholder on regtest/sim templates by design.
    pub(crate) fn sim_mining_config() -> DatumMiningConfig {
        DatumMiningConfig {
            poll_interval: Duration::from_millis(200),
            difficulty_override: Some(2f64.powi(-24)),
            allow_default_payout_script: true,
            ..DatumMiningConfig::default()
        }
    }

    /// A D2-double fixture whose 0x11 blob is one well-formed pool
    /// payout TXOUT (value 1000, OP_TRUE) — the exact-order blob.
    pub(crate) fn double_fixture() -> super::super::double::MockDatumFixture {
        let mut fixture = super::super::double::MockDatumFixture::default();
        let mut txout = Vec::new();
        txout.extend_from_slice(&1_000u64.to_le_bytes());
        txout.push(1);
        txout.push(0x51);
        fixture.coinbaser_outputs = txout;
        fixture
    }

    /// Reconstruct the 80-byte header for one (job, extranonce2, nonce)
    /// exactly as the engines would hash it.
    pub(crate) fn sim_header(
        job: &JobTemplate,
        extranonce2: &[u8],
        nonce: u32,
        ntime: u32,
    ) -> [u8; 80] {
        let mut coinbase = job.coinbase1.clone();
        coinbase.extend_from_slice(&job.extranonce1);
        coinbase.extend_from_slice(extranonce2);
        coinbase.extend_from_slice(&job.coinbase2);
        let txid = double_sha256(&coinbase);
        let root = merkle_root_with_branches(txid, &job.merkle_branches);
        let mut prev = job.prev_block_hash;
        crate::work::reverse_endianness_per_word_pub(&mut prev);
        assemble_block_header(job.version, &prev, &root, ntime, job.nbits, nonce)
    }

    /// Brute-force a nonce meeting `target` (BE order) on this job.
    pub(crate) fn find_nonce(
        job: &JobTemplate,
        extranonce2: &[u8],
        target: &[u8; 32],
    ) -> (u32, [u8; 32]) {
        for nonce in 0..5_000_000u32 {
            let header = sim_header(job, extranonce2, nonce, job.ntime);
            let hash = header_hash_be(&header);
            if hash_meets_target(&hash, target) {
                return (nonce, hash);
            }
        }
        panic!("no nonce found in 5M tries (sim target too tight?)");
    }

    /// A ValidShare for a found nonce on this job (the dispatcher's
    /// submit shape).
    pub(crate) fn valid_share_for(job: &JobTemplate, nonce: u32) -> ValidShare {
        valid_share_for_en2(job, nonce, "00000000")
    }

    /// [`valid_share_for`] with an explicit extranonce2 hex (multiple
    /// distinct shares per job).
    pub(crate) fn valid_share_for_en2(job: &JobTemplate, nonce: u32, en2_hex: &str) -> ValidShare {
        ValidShare {
            work_generation: job.work_generation,
            pool_target_difficulty: job.pool_difficulty,
            worker_name: "sim.worker".into(),
            job_id: job.job_id.clone(),
            extranonce2: en2_hex.into(),
            ntime: format!("{:08x}", job.ntime),
            nonce: format!("{nonce:08x}"),
            version_bits: None,
            version: job.version,
            achieved_difficulty: None,
        }
    }

    /// The network target for a job's nbits (block-found checks).
    pub(crate) fn network_target(job: &JobTemplate) -> [u8; 32] {
        compact_target(job.nbits)
    }

    /// A fresh mock template source around [`sim_template`].
    pub(crate) fn sim_source() -> std::sync::Arc<super::MockDatumTemplateSource> {
        super::MockDatumTemplateSource::new(sim_template())
    }
}

#[cfg(test)]
mod tests {
    //! The mining-loop laws, all in-process: the deterministic GBT
    //! source + the D2 double over the connector seam + the shared
    //! dispatcher channels — no live network anywhere (the env-gated
    //! real-regtest proof below is the one exception, explicitly
    //! operator-selected like the JD harness).

    use std::collections::VecDeque;
    use std::sync::Mutex as StdMutex;

    use super::super::client::DATUM_CLIENT_USER_AGENT;
    use super::super::double::{MockDatumControl, MockDatumEvent, MockDatumPool};
    use super::super::template::{
        BlockSubmitFuture, DatumTemplateSource, HttpGbtSource, TemplateFetchFuture,
    };
    use super::super::transport::DatumStream;
    use super::test_support::*;
    use super::*;
    use crate::types::ValidShare;

    fn dyn_source(source: &Arc<MockDatumTemplateSource>) -> Arc<dyn DatumTemplateSource> {
        Arc::<MockDatumTemplateSource>::clone(source)
    }

    fn channels(
        source: Arc<dyn DatumTemplateSource>,
    ) -> (
        DatumMiningChannels,
        mpsc::Receiver<JobTemplate>,
        mpsc::Sender<ValidShare>,
        mpsc::Receiver<ValidShare>,
        mpsc::Sender<StratumStatus>,
        mpsc::Receiver<StratumStatus>,
    ) {
        let (job_tx, job_rx) = mpsc::channel(16);
        let (share_tx, share_rx) = mpsc::channel(8);
        let (status_tx, status_rx) = mpsc::channel(256);
        (
            DatumMiningChannels { job_tx, source },
            job_rx,
            share_tx,
            share_rx,
            status_tx,
            status_rx,
        )
    }

    #[derive(Clone, Default)]
    struct StreamQueue {
        pending: Arc<StdMutex<VecDeque<tokio::io::DuplexStream>>>,
    }

    impl StreamQueue {
        fn push(&self, stream: tokio::io::DuplexStream) {
            self.pending.lock().expect("queue lock").push_back(stream);
        }

        fn connector(&self) -> DatumConnector {
            let pending = Arc::clone(&self.pending);
            DatumConnector::in_memory(move || {
                DatumStream::InMemory(
                    pending
                        .lock()
                        .expect("queue lock")
                        .pop_front()
                        .expect("enough pre-spawned doubles"),
                )
            })
        }
    }

    async fn await_status(
        status_rx: &mut mpsc::Receiver<StratumStatus>,
        what: &str,
        pred: impl Fn(&StratumStatus) -> bool,
    ) -> StratumStatus {
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            assert!(
                Instant::now() < deadline,
                "status timeout waiting for {what}"
            );
            match tokio::time::timeout(Duration::from_millis(200), status_rx.recv()).await {
                Ok(Some(status)) => {
                    if pred(&status) {
                        return status;
                    }
                }
                Ok(None) => panic!("status channel closed waiting for {what}"),
                Err(_) => continue,
            }
        }
    }

    // ------------------------------------------------------------------
    // The laws.
    // ------------------------------------------------------------------

    /// THE loop, in-process: template → 0x10/0x11 → coinbase (pool
    /// output verbatim + tag) → JobTemplate on the dispatcher channel →
    /// sim share → LOCAL validation → 0x27 with the first-per-job
    /// merkle+coinbase sections → 0x8F accepted → accounting. The pool
    /// side of the exchange is observed from the double's event stream.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_full_mining_loop_round_trips_through_the_double() {
        let source = MockDatumTemplateSource::new(sim_template());
        let (mining, mut job_rx, share_tx, mut share_rx, status_tx, mut status_rx) =
            channels(dyn_source(&source));
        let (mut pool, stream) = MockDatumPool::spawn(double_fixture());
        let queue = StreamQueue::default();
        queue.push(stream);
        let mut connector = queue.connector();
        let mut params = super::super::transport::DatumTransportParams::new(
            super::super::transport::DatumEndpoint::new("double.invalid".into(), 28915),
            pool.client_identity(),
        );
        let (timeouts, _) = fast_windows();
        params.timeouts = timeouts;
        params.no_data_window = Duration::from_secs(3600);

        // Drive the double's transcript in parallel (it must outlive the
        // session; std::mem::forget keeps the actor alive past the
        // relay).
        let (relay_tx, mut relay_rx) = mpsc::unbounded_channel::<MockDatumEvent>();
        let driver = tokio::spawn(async move {
            assert_eq!(
                pool.next_event().await,
                MockDatumEvent::HelloReceived {
                    user_agent: DATUM_CLIENT_USER_AGENT.to_string()
                }
            );
            assert_eq!(pool.next_event().await, MockDatumEvent::HandshakeCompleted);
            assert_eq!(pool.next_event().await, MockDatumEvent::ConfigurationSent);
            // Forward everything else to the test.
            loop {
                let event = pool.next_event().await;
                let _ = relay_tx.send(event);
            }
        });

        let config = sim_mining_config();
        let session = tokio::spawn(async move {
            run_datum_mining_session(
                &params,
                &mut connector,
                &mut share_rx,
                &status_tx,
                &mining,
                &config,
            )
            .await
        });

        // 1. A DATUM job reached the dispatcher with the template's
        //    consensus data and the pool's coinbase constraints.
        let job = tokio::time::timeout(Duration::from_secs(5), job_rx.recv())
            .await
            .expect("first job timeout")
            .expect("job channel open");
        assert!(
            job.job_id.starts_with("dt"),
            "{job_id}",
            job_id = job.job_id
        );
        assert_eq!(job.nbits, 0x1B04_0000);
        assert_eq!(job.ntime, 1_779_000_000);
        assert_eq!(job.extranonce1.len(), DATUM_EXTRANONCE1_SIZE);
        assert_eq!(job.extranonce2_size, DATUM_EXTRANONCE2_SIZE);
        assert_eq!(job.version_mask, 0);
        assert!(job.clean_jobs);
        // The tag is in the coinbase scriptSig; the pool's txout (value
        // 1000, OP_TRUE) is in coinb2 VERBATIM, first output.
        let tag_position = job
            .coinbase1
            .windows(7)
            .position(|window| window == b"/OCEAN/")
            .expect("pool coinbase tag in coinb1");
        assert!(tag_position > 0);
        let mut pool_txout = Vec::new();
        pool_txout.extend_from_slice(&1_000u64.to_le_bytes());
        pool_txout.push(1);
        pool_txout.push(0x51);
        assert!(
            job.coinbase2
                .windows(pool_txout.len())
                .any(|window| window == pool_txout),
            "pool payout output must appear verbatim in coinbase2"
        );

        // 2. The pool saw the 0x10 for THIS template (value + prevhash).
        let coinbaser = tokio::time::timeout(Duration::from_secs(5), relay_rx.recv())
            .await
            .expect("coinbaser event")
            .expect("relay open");
        assert_eq!(
            coinbaser,
            MockDatumEvent::CoinbaserRequested {
                coinbase_value: 5_000_000_000,
                prevhash: [0x7A; 32],
            }
        );

        // 3. Mining state announced.
        await_status(&mut status_rx, "mining", |s| {
            matches!(s, StratumStatus::StateChanged(StratumState::Mining))
        })
        .await;

        // 4. A sim share (the hash engines' place): find a nonce meeting
        //    the job's share target, submit as a ValidShare.
        let (nonce, hash) = find_nonce(&job, &[0u8; 4], &job.share_target);
        assert!(
            hash_meets_target(&hash, &job.share_target),
            "brute-forced share must meet the target"
        );
        // The hard network target means this is NOT a block.
        assert!(!hash_meets_target(&hash, &compact_target(job.nbits)));
        share_tx
            .send(valid_share_for(&job, nonce))
            .await
            .expect("share send");

        // 5. The pool received the 0x27 with the first-per-job merkle +
        //    coinbase sections, the PoT byte, and the 12-byte extranonce.
        let share_event = tokio::time::timeout(Duration::from_secs(5), relay_rx.recv())
            .await
            .expect("share event")
            .expect("relay open");
        let MockDatumEvent::ShareReceived(submit) = share_event else {
            panic!("expected ShareReceived, got {share_event:?}");
        };
        assert_eq!(submit.nonce, nonce);
        assert_eq!(submit.ntime, job.ntime);
        assert!(!submit.is_block);
        assert_eq!(
            submit.target_byte, 0xFF,
            "sub-1.0 sim difficulty encodes the min-vardiff marker"
        );
        assert_eq!(submit.username, "dcent-os.datum");
        assert_eq!(&submit.extranonce[..8], &job.extranonce1[..]);
        let merkle = submit
            .merkle_info
            .as_ref()
            .expect("first share carries the merkle section");
        assert_eq!(merkle.height, 102);
        assert_eq!(merkle.coinbase_value, 5_000_000_000);
        assert_eq!(merkle.nbits, 0x1B04_0000u32.to_le_bytes());
        assert_eq!(merkle.target_byte_index as usize, job.coinbase1.len() - 1);
        let coinbase = submit
            .coinbase
            .as_ref()
            .expect("first share carries the coinbase section");
        assert_eq!(coinbase.coinb1, job.coinbase1);
        assert_eq!(coinbase.coinb2, job.coinbase2);

        // 6. The 0x8F verdict came back: ShareAccepted on the status bus.
        await_status(&mut status_rx, "share accepted", |s| {
            matches!(
                s,
                StratumStatus::ShareAccepted { job_id, .. } if *job_id == job.job_id
            )
        })
        .await;

        // 7. No block was submitted (hard network target).
        assert!(source.submitted_blocks().is_empty());
        // The poller did NOT re-emit the unchanged template (the
        // change-law: same tip = no new job).
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(50), job_rx.recv())
                .await
                .is_err(),
            "unchanged template must not churn jobs"
        );
        assert!(source.fetches() >= 2, "the poll cadence kept fetching");

        drop(share_tx);
        let report = tokio::time::timeout(Duration::from_secs(5), session)
            .await
            .expect("session ends on dispatcher shutdown")
            .expect("session task");
        assert_eq!(report.session.failure, DatumFailure::ConnectionClosed);
        assert_eq!(report.accounting.local_accepted, 1);
        assert_eq!(report.accounting.submitted, 1);
        assert_eq!(report.accounting.pool_accepted, 1);
        assert_eq!(report.accounting.blocks_found, 0);
        driver.abort();
        let _ = driver.await;
    }

    /// The 0xF9 law: a pool blocknotify refreshes the template and a
    /// CHANGED tip dispatches a fresh clean job.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn blocknotify_refreshes_the_template_and_dispatches_a_new_job() {
        let source = MockDatumTemplateSource::new(sim_template());
        let (mining, mut job_rx, share_tx, mut share_rx, status_tx, _status_rx) =
            channels(dyn_source(&source));
        let (mut pool, stream) = MockDatumPool::spawn(double_fixture());
        let queue = StreamQueue::default();
        queue.push(stream);
        let mut connector = queue.connector();
        let mut params = super::super::transport::DatumTransportParams::new(
            super::super::transport::DatumEndpoint::new("double.invalid".into(), 28915),
            pool.client_identity(),
        );
        let (timeouts, _) = fast_windows();
        params.timeouts = timeouts;
        params.no_data_window = Duration::from_secs(3600);

        let config = sim_mining_config();
        let session = tokio::spawn(async move {
            run_datum_mining_session(
                &params,
                &mut connector,
                &mut share_rx,
                &status_tx,
                &mining,
                &config,
            )
            .await
        });

        let first = tokio::time::timeout(Duration::from_secs(5), job_rx.recv())
            .await
            .expect("first job")
            .expect("job channel open");
        // Drain the pool transcript (hello/handshake/config/coinbaser).
        let mut pool_events = Vec::new();
        for _ in 0..4 {
            pool_events.push(pool.next_event().await);
        }

        // New tip on the source + 0xF9 from the pool.
        source.bump_tip(103);
        pool.control_send(MockDatumControl::SendBlockNotify).await;

        let second = tokio::time::timeout(Duration::from_secs(5), job_rx.recv())
            .await
            .expect("second job after 0xF9")
            .expect("job channel open");
        assert_ne!(second.job_id, first.job_id);
        assert!(second.clean_jobs);
        assert_ne!(second.prev_block_hash, first.prev_block_hash);
        // Same session domain, monotonic generation.
        assert_eq!(
            second.work_generation.session,
            first.work_generation.session
        );
        assert!(second.work_generation.job > first.work_generation.job);

        drop(share_tx);
        let _report = tokio::time::timeout(Duration::from_secs(5), session)
            .await
            .expect("session ends")
            .expect("session task");
    }

    /// The block-found law: when the network target is met, the full
    /// block (header + segwit coinbase + template txns) goes to the
    /// local node via the source, accounting counts it, and the 0x27
    /// carries `is_block`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn block_found_submits_the_full_block_to_the_local_node() {
        // Regtest-easy network target: every share-width hash is also a
        // block.
        let mut template = sim_template();
        template.nbits = 0x207F_FFFF;
        let source = MockDatumTemplateSource::new(template);
        let (mining, mut job_rx, share_tx, mut share_rx, status_tx, mut status_rx) =
            channels(dyn_source(&source));
        let (mut pool, stream) = MockDatumPool::spawn(double_fixture());
        let queue = StreamQueue::default();
        queue.push(stream);
        let mut connector = queue.connector();
        let mut params = super::super::transport::DatumTransportParams::new(
            super::super::transport::DatumEndpoint::new("double.invalid".into(), 28915),
            pool.client_identity(),
        );
        let (timeouts, _) = fast_windows();
        params.timeouts = timeouts;
        params.no_data_window = Duration::from_secs(3600);

        let config = sim_mining_config();
        let session = tokio::spawn(async move {
            run_datum_mining_session(
                &params,
                &mut connector,
                &mut share_rx,
                &status_tx,
                &mining,
                &config,
            )
            .await
        });

        let job = tokio::time::timeout(Duration::from_secs(5), job_rx.recv())
            .await
            .expect("job")
            .expect("job channel open");
        // Drain the transcript.
        for _ in 0..4 {
            let _ = pool.next_event().await;
        }

        // Find a share-meeting nonce: on regtest-easy nbits the network
        // target (~2^255) is far wider than the sim share target (~2^248
        // at the 2^-24 override), so every valid share is automatically
        // a block — exactly what this proof wants.
        let network_target = compact_target(job.nbits);
        assert!(
            super::super::template::hash_meets_target(&job.share_target, &network_target),
            "precondition: sim share target must sit inside the regtest network target"
        );
        let (nonce, hash) = find_nonce(&job, &[0u8; 4], &job.share_target);
        assert!(hash_meets_target(&hash, &network_target));
        share_tx
            .send(valid_share_for(&job, nonce))
            .await
            .expect("share send");

        // The submitted block: 80-byte header + segwit coinbase.
        let deadline = Instant::now() + Duration::from_secs(5);
        let blocks = loop {
            let blocks = source.submitted_blocks();
            if !blocks.is_empty() {
                break blocks;
            }
            assert!(Instant::now() < deadline, "block never submitted");
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        assert_eq!(blocks.len(), 1);
        let bytes = hex::decode(&blocks[0]).expect("block hex");
        assert!(bytes.len() > 80, "header + coinbase at least");
        // The first 80 bytes ARE the header this nonce hashed.
        let mut header = [0u8; 80];
        header.copy_from_slice(&bytes[..80]);
        let hash_check = header_hash_be(&header);
        assert!(hash_meets_target(&hash_check, &network_target));
        // Then the VARINT transaction count (1: just the coinbase — the
        // empty sim template), then the segwit coinbase serialization
        // (marker+flag right after the coinbase version field).
        assert_eq!(bytes[80], 1, "txn count varint (coinbase only)");
        assert_eq!(
            &bytes[81 + 4..81 + 6],
            &[0x00, 0x01],
            "segwit marker+flag after count+version"
        );

        // Accounting + status surfaced the block.
        await_status(&mut status_rx, "block submitted", |s| {
            matches!(s, StratumStatus::PoolMessage(text) if text.contains("block found and submitted"))
        })
        .await;
        // And the 0x27 carried is_block (the double echoed the verdict).
        await_status(&mut status_rx, "share accepted", |s| {
            matches!(s, StratumStatus::ShareAccepted { .. })
        })
        .await;

        drop(share_tx);
        let report = tokio::time::timeout(Duration::from_secs(5), session)
            .await
            .expect("session ends")
            .expect("session task");
        assert_eq!(report.accounting.blocks_found, 1);
        assert_eq!(report.accounting.blocks_submitted, 1);

        // Block parse law: the coinbase inside the block carries the
        // pool's payout output verbatim (the exact-order discipline on
        // the wire, not just in the job).
        let coinbase_start = 80;
        let _ = coinbase_start;
        let mut pool_txout = Vec::new();
        pool_txout.extend_from_slice(&1_000u64.to_le_bytes());
        pool_txout.push(1);
        pool_txout.push(0x51);
        assert!(
            bytes
                .windows(pool_txout.len())
                .any(|window| window == pool_txout),
            "the pool's payout output must be in the submitted block's coinbase"
        );
    }

    /// The share-stall law: a pool that takes 0x27 shares and never
    /// answers fails the session into the ladder with the typed
    /// ShareResponseStall.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn silent_verdicts_fire_the_share_response_stall() {
        let source = MockDatumTemplateSource::new(sim_template());
        let (mining, mut job_rx, share_tx, mut share_rx, status_tx, _status_rx) =
            channels(dyn_source(&source));
        let mut fixture = double_fixture();
        fixture.hostility = super::super::double::MockDatumHostility::SilenceVerdicts;
        let (pool, stream) = MockDatumPool::spawn(fixture);
        let queue = StreamQueue::default();
        queue.push(stream);
        let mut connector = queue.connector();
        let mut params = super::super::transport::DatumTransportParams::new(
            super::super::transport::DatumEndpoint::new("double.invalid".into(), 28915),
            pool.client_identity(),
        );
        let (timeouts, _) = fast_windows();
        params.timeouts = timeouts;
        params.no_data_window = Duration::from_secs(3600);

        let config = sim_mining_config();
        let session = tokio::spawn(async move {
            run_datum_mining_session(
                &params,
                &mut connector,
                &mut share_rx,
                &status_tx,
                &mining,
                &config,
            )
            .await
        });

        let job = tokio::time::timeout(Duration::from_secs(5), job_rx.recv())
            .await
            .expect("job")
            .expect("job channel open");
        let (nonce, _) = find_nonce(&job, &[0u8; 4], &job.share_target);
        share_tx
            .send(valid_share_for(&job, nonce))
            .await
            .expect("share send");

        let report = tokio::time::timeout(Duration::from_secs(8), session)
            .await
            .expect("session ends by the stall law")
            .expect("session task");
        assert_eq!(report.session.failure, DatumFailure::ShareResponseStall);
        assert_eq!(report.accounting.submitted, 1);
        assert_eq!(report.accounting.pool_accepted, 0);
    }

    /// A malformed 0x11 blob (not whole TXOUTs) refuses the session
    /// fail-closed — a garbage payout blob never becomes a coinbase.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn malformed_pool_outputs_blob_fails_the_session_not_the_coinbase() {
        let source = MockDatumTemplateSource::new(sim_template());
        let (mining, mut job_rx, _share_tx, mut share_rx, status_tx, _status_rx) =
            channels(dyn_source(&source));
        let mut fixture = double_fixture();
        fixture.coinbaser_outputs = vec![0xAB, 0xCD, 0xEF]; // not TXOUTs
        let (pool, stream) = MockDatumPool::spawn(fixture);
        let queue = StreamQueue::default();
        queue.push(stream);
        let mut connector = queue.connector();
        let mut params = super::super::transport::DatumTransportParams::new(
            super::super::transport::DatumEndpoint::new("double.invalid".into(), 28915),
            pool.client_identity(),
        );
        let (timeouts, _) = fast_windows();
        params.timeouts = timeouts;
        params.no_data_window = Duration::from_secs(3600);

        let config = sim_mining_config();
        let session = tokio::spawn(async move {
            run_datum_mining_session(
                &params,
                &mut connector,
                &mut share_rx,
                &status_tx,
                &mining,
                &config,
            )
            .await
        });
        let report = tokio::time::timeout(Duration::from_secs(5), session)
            .await
            .expect("session ends")
            .expect("session task");
        assert!(
            report
                .session
                .failure
                .to_string()
                .contains("template coinbase"),
            "{:?}",
            report.session.failure
        );
        // And no job was ever dispatched (fail-closed, not degraded).
        assert!(job_rx.try_recv().is_err());
    }

    /// A share for an unknown job id (the V1-backup tail) drops with a
    /// warning and the session lives on — the channel never fills.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unknown_job_shares_drop_without_stalling_the_session() {
        let source = MockDatumTemplateSource::new(sim_template());
        let (mining, mut job_rx, share_tx, mut share_rx, status_tx, mut status_rx) =
            channels(dyn_source(&source));
        let (pool, stream) = MockDatumPool::spawn(double_fixture());
        let queue = StreamQueue::default();
        queue.push(stream);
        let mut connector = queue.connector();
        let mut params = super::super::transport::DatumTransportParams::new(
            super::super::transport::DatumEndpoint::new("double.invalid".into(), 28915),
            pool.client_identity(),
        );
        let (timeouts, _) = fast_windows();
        params.timeouts = timeouts;
        params.no_data_window = Duration::from_secs(3600);

        let config = sim_mining_config();
        let session = tokio::spawn(async move {
            run_datum_mining_session(
                &params,
                &mut connector,
                &mut share_rx,
                &status_tx,
                &mining,
                &config,
            )
            .await
        });

        let job = tokio::time::timeout(Duration::from_secs(5), job_rx.recv())
            .await
            .expect("job")
            .expect("job channel open");

        // A share against a V1-backup-style job id.
        let mut foreign = valid_share_for(&job, 1);
        foreign.job_id = "v1-backup-job".into();
        share_tx.send(foreign).await.expect("foreign share send");

        // The session keeps mining: a REAL share on the real job still
        // round-trips to acceptance (the foreign share did not stall
        // anything).
        let (nonce, _) = find_nonce(&job, &[0u8; 4], &job.share_target);
        share_tx
            .send(valid_share_for(&job, nonce))
            .await
            .expect("real share send");
        await_status(&mut status_rx, "share accepted", |s| {
            matches!(s, StratumStatus::ShareAccepted { .. })
        })
        .await;
        drop(share_tx);
        let report = tokio::time::timeout(Duration::from_secs(5), session)
            .await
            .expect("session ends")
            .expect("session task");
        assert_eq!(report.accounting.submitted, 1);
        assert_eq!(report.accounting.pool_accepted, 1);
    }

    /// The PoT byte encoding law (pure).
    #[test]
    fn pot_byte_encodes_the_difficulty_exponent() {
        assert_eq!(pot_byte_for_difficulty(1.0), 0);
        assert_eq!(pot_byte_for_difficulty(2.0), 1);
        assert_eq!(pot_byte_for_difficulty(4096.0), 12);
        assert_eq!(pot_byte_for_difficulty(1e12), 39);
        // Sub-1.0 sim difficulty: the min-vardiff fallback marker.
        assert_eq!(pot_byte_for_difficulty(0.5), 0xFF);
        assert_eq!(pot_byte_for_difficulty(2f64.powi(-24)), 0xFF);
    }

    /// The accounting summary carries both sides (the §2.2 telemetry
    /// law, pure).
    #[test]
    fn accounting_summary_carries_local_and_pool_sides() {
        let accounting = DatumShareAccounting {
            local_accepted: 3,
            submitted: 2,
            pool_accepted: 1,
            pool_tentative: 1,
            pool_rejected: 0,
            blocks_found: 1,
            blocks_submitted: 1,
        };
        let summary = accounting.summary();
        assert!(summary.contains("local=3"));
        assert!(summary.contains("pool_acc=1"));
        assert!(summary.contains("pool_tent=1"));
        assert!(summary.contains("submitted_blocks=1"));
    }

    // ------------------------------------------------------------------
    // The S21 fixes' laws.
    // ------------------------------------------------------------------

    /// S21-8: a share with malformed internals (bad hex) fails the SHARE
    /// — ShareRejected on the status bus — and the session LIVES; the
    /// next healthy share still round-trips to acceptance. (The old `?`
    /// here fired the ladder: a dispatcher formatting bug became a
    /// pool-switch storm.)
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn malformed_share_hex_fails_the_share_not_the_session() {
        let source = MockDatumTemplateSource::new(sim_template());
        let (mining, mut job_rx, share_tx, mut share_rx, status_tx, mut status_rx) =
            channels(dyn_source(&source));
        let (mut pool, stream) = MockDatumPool::spawn(double_fixture());
        let queue = StreamQueue::default();
        queue.push(stream);
        let mut connector = queue.connector();
        let mut params = super::super::transport::DatumTransportParams::new(
            super::super::transport::DatumEndpoint::new("double.invalid".into(), 28915),
            pool.client_identity(),
        );
        let (timeouts, _) = fast_windows();
        params.timeouts = timeouts;
        params.no_data_window = Duration::from_secs(3600);

        let config = sim_mining_config();
        let session = tokio::spawn(async move {
            run_datum_mining_session(
                &params,
                &mut connector,
                &mut share_rx,
                &status_tx,
                &mining,
                &config,
            )
            .await
        });

        let job = tokio::time::timeout(Duration::from_secs(5), job_rx.recv())
            .await
            .expect("job")
            .expect("job channel open");
        for _ in 0..4 {
            let _ = pool.next_event().await;
        }

        // The malformed share: nonce is not hex.
        let mut malformed = valid_share_for(&job, 1);
        malformed.nonce = "zzzzzzzz".into();
        share_tx
            .send(malformed)
            .await
            .expect("malformed share send");
        await_status(&mut status_rx, "malformed share rejected", |s| {
            matches!(s, StratumStatus::ShareRejected { error_msg, .. } if error_msg.contains("malformed share internals"))
        })
        .await;

        // A second malformed shape (extranonce2 not hex) — same law.
        let mut malformed = valid_share_for(&job, 2);
        malformed.extranonce2 = "nothex".into();
        share_tx
            .send(malformed)
            .await
            .expect("malformed share send 2");
        await_status(&mut status_rx, "malformed en2 rejected", |s| {
            matches!(s, StratumStatus::ShareRejected { error_msg, .. } if error_msg.contains("malformed share internals"))
        })
        .await;

        // The session survived: a real share on the same job round-trips.
        let (nonce, _) = find_nonce(&job, &[0u8; 4], &job.share_target);
        share_tx
            .send(valid_share_for(&job, nonce))
            .await
            .expect("real share send");
        await_status(&mut status_rx, "share accepted after malformed", |s| {
            matches!(s, StratumStatus::ShareAccepted { .. })
        })
        .await;

        drop(share_tx);
        let report = tokio::time::timeout(Duration::from_secs(5), session)
            .await
            .expect("session ends")
            .expect("session task");
        // Only the ONE healthy share was submitted.
        assert_eq!(report.accounting.submitted, 1);
        assert_eq!(report.accounting.pool_accepted, 1);
    }

    /// S21-3: the found block reaches the LOCAL node even when the pool
    /// socket dies at exactly the share-send moment — a transport
    /// failure on the 0x27 must never be able to drop the only block
    /// submission path (the old order ran submission downstream of the
    /// session-fatal `?`). The local submission is deliberately SLOW
    /// (a node busy with a full mempool) so the disconnect lands while
    /// it is in flight; the share is queued before the session can
    /// observe the close (both events pending → the biased select takes
    /// the share first), so the 0x27 write happens on a dead socket —
    /// after the block is already with the node.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn block_submission_survives_a_dead_pool_socket() {
        let mut template = sim_template();
        template.nbits = 0x207F_FFFF; // regtest-easy: every share is a block
        let source = MockDatumTemplateSource::new(template);
        let slow: Arc<dyn DatumTemplateSource> = Arc::new(SlowSubmitSource {
            inner: dyn_source(&source),
            delay: Duration::from_millis(300),
        });
        let (mining, mut job_rx, share_tx, mut share_rx, status_tx, mut status_rx) = channels(slow);
        let (mut pool, stream) = MockDatumPool::spawn(double_fixture());
        let queue = StreamQueue::default();
        queue.push(stream);
        let mut connector = queue.connector();
        let mut params = super::super::transport::DatumTransportParams::new(
            super::super::transport::DatumEndpoint::new("double.invalid".into(), 28915),
            pool.client_identity(),
        );
        let (timeouts, _) = fast_windows();
        params.timeouts = timeouts;
        params.no_data_window = Duration::from_secs(3600);

        let config = sim_mining_config();
        let session = tokio::spawn(async move {
            run_datum_mining_session(
                &params,
                &mut connector,
                &mut share_rx,
                &status_tx,
                &mining,
                &config,
            )
            .await
        });

        let job = tokio::time::timeout(Duration::from_secs(5), job_rx.recv())
            .await
            .expect("job")
            .expect("job channel open");
        for _ in 0..4 {
            let _ = pool.next_event().await;
        }

        // Queue the block-winning share, THEN kill the pool socket —
        // both without yielding, so the session sees them together and
        // the biased select takes the share first.
        let (nonce, hash) = find_nonce(&job, &[0u8; 4], &job.share_target);
        assert!(hash_meets_target(&hash, &compact_target(job.nbits)));
        share_tx
            .send(valid_share_for(&job, nonce))
            .await
            .expect("share send");
        pool.control_send(MockDatumControl::Close).await;

        // The revenue event: the block IS with the local node — even
        // though the socket died while the submission was in flight.
        let deadline = Instant::now() + Duration::from_secs(5);
        let blocks = loop {
            let blocks = source.submitted_blocks();
            if !blocks.is_empty() {
                break blocks;
            }
            assert!(
                Instant::now() < deadline,
                "the found block was lost with the pool socket (S21-3)"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        assert_eq!(blocks.len(), 1);
        await_status(&mut status_rx, "block submitted", |s| {
            matches!(s, StratumStatus::PoolMessage(text) if text.contains("block found and submitted"))
        })
        .await;

        // The session DOES end — the 0x27 write on the dead socket is
        // still session-fatal (the reconnect law) — but only AFTER the
        // local submission, and with honest accounting.
        let report = tokio::time::timeout(Duration::from_secs(8), session)
            .await
            .expect("session ends on the dead socket")
            .expect("session task");
        assert_eq!(report.accounting.blocks_found, 1);
        assert_eq!(report.accounting.blocks_submitted, 1);
        // The 0x27 write failed on the closed socket (the injection
        // landed), NOT a clean shutdown.
        assert!(
            matches!(report.session.failure, DatumFailure::Transport(_)),
            "expected the dead-socket write failure, got {:?}",
            report.session.failure
        );
        // No divergence alarm: the node accepted the block.
        assert!(report.alarms.is_empty(), "{:?}", report.alarms);
    }

    /// S21-4 pure law: slot eviction is deterministic (oldest insertion
    /// first, independent of HashMap order) and leaves at most one
    /// occupant per slot.
    #[test]
    fn evict_slot_occupants_resolves_the_colliding_pair_deterministically() {
        fn context(slot: u8) -> DatumJobContext {
            let template = sim_template();
            let assembled = assemble_coinbase(&template, b"/OCEAN/", &[], &[0x51], &[0x00; 8])
                .expect("assemble");
            DatumJobContext {
                datum_job_id: slot,
                template,
                assembled,
                pot_byte: 0,
                difficulty: 1.0,
                share_target: [0xFF; 32],
                merkle_section_sent: false,
                coinbase_section_sent: false,
            }
        }
        // The colliding pair the finding names: dt1 and dt9 both map to
        // slot 1 (id % 8), dt2 holds slot 2.
        let mut jobs = HashMap::new();
        let mut order = Vec::new();
        for (id, slot) in [("dt1", 1u8), ("dt2", 2), ("dt9", 1)] {
            jobs.insert(id.to_string(), context(slot));
            order.push(id.to_string());
        }
        evict_slot_occupants(&mut jobs, &mut order, 1);
        // Every slot-1 occupant is gone (the incoming job takes the
        // slot); the untouched slot survives.
        assert!(!jobs.contains_key("dt1"));
        assert!(!jobs.contains_key("dt9"));
        assert!(jobs.contains_key("dt2"));
        assert_eq!(order, vec!["dt2".to_string()]);
        // And the store can never outlive the slot space.
        const _: () = assert!(JOB_STORE_CAPACITY <= DATUM_JOB_SLOTS);
    }

    /// S21-4 loop law: nine consecutive tips fill every 0x27 slot; the
    /// oldest job (dt1, whose slot dt9 re-takes) is evicted — its share
    /// drops as unknown — and the surviving eight shares carry EIGHT
    /// DISTINCT datum_job_ids (0..=7 exactly once). With the old
    /// capacity-10 store, dt1 and dt9 were both live in one slot and the
    /// pool could fold a late dt1 share against dt9's merkle sections.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn job_slots_stay_collision_free_across_nine_templates() {
        let source = MockDatumTemplateSource::new(sim_template());
        let (mining, mut job_rx, share_tx, mut share_rx, status_tx, mut status_rx) =
            channels(dyn_source(&source));
        let (mut pool, stream) = MockDatumPool::spawn(double_fixture());
        let queue = StreamQueue::default();
        queue.push(stream);
        let mut connector = queue.connector();
        let mut params = super::super::transport::DatumTransportParams::new(
            super::super::transport::DatumEndpoint::new("double.invalid".into(), 28915),
            pool.client_identity(),
        );
        let (timeouts, _) = fast_windows();
        params.timeouts = timeouts;
        params.no_data_window = Duration::from_secs(3600);

        let config = sim_mining_config();
        let session = tokio::spawn(async move {
            run_datum_mining_session(
                &params,
                &mut connector,
                &mut share_rx,
                &status_tx,
                &mining,
                &config,
            )
            .await
        });

        // Drive NINE distinct tips via 0xF9 refreshes (dt1..dt9).
        let mut jobs = Vec::new();
        for index in 0..9u32 {
            if index > 0 {
                source.bump_tip(102 + index);
                pool.control_send(MockDatumControl::SendBlockNotify).await;
            }
            let job = tokio::time::timeout(Duration::from_secs(5), job_rx.recv())
                .await
                .expect("job")
                .expect("job channel open");
            jobs.push(job);
        }
        assert_eq!(jobs.len(), 9);

        // A share for the EVICTED dt1 (its slot was re-taken by dt9):
        // dropped as an unknown job, never submitted with dt9's slot id.
        let (nonce, _) = find_nonce(&jobs[0], &[0u8; 4], &jobs[0].share_target);
        let mut stale = valid_share_for(&jobs[0], nonce);
        stale.job_id = "dt1".into();
        share_tx.send(stale).await.expect("stale share send");

        // Shares on every surviving job: each must reach the pool under
        // its own collision-free slot.
        let (relay_tx, mut relay_rx) = mpsc::unbounded_channel::<MockDatumEvent>();
        let driver = tokio::spawn(async move {
            loop {
                let _ = relay_tx.send(pool.next_event().await);
            }
        });
        let mut seen_slots = std::collections::BTreeSet::new();
        for job in &jobs[1..] {
            let (nonce, _) = find_nonce(job, &[0u8; 4], &job.share_target);
            share_tx
                .send(valid_share_for(job, nonce))
                .await
                .expect("share send");
            // Await THIS share's 0x27 (interleaved events skipped).
            let submit = loop {
                let event = tokio::time::timeout(Duration::from_secs(5), relay_rx.recv())
                    .await
                    .expect("relay event")
                    .expect("relay open");
                if let MockDatumEvent::ShareReceived(submit) = event {
                    break submit;
                }
            };
            seen_slots.insert(submit.datum_job_id);
            // ...and its 0x8F verdict (all eight accepted before close).
            await_status(&mut status_rx, "share accepted", |s| {
                matches!(s, StratumStatus::ShareAccepted { .. })
            })
            .await;
        }
        assert_eq!(
            seen_slots,
            (0u8..=7).collect::<std::collections::BTreeSet<_>>(),
            "eight live jobs must occupy the eight 0x27 slots exactly once"
        );

        drop(share_tx);
        let report = tokio::time::timeout(Duration::from_secs(8), session)
            .await
            .expect("session ends")
            .expect("session task");
        // The stale dt1 share was NOT submitted; the eight healthy ones
        // were, and every verdict came back accepted.
        assert_eq!(report.accounting.submitted, 8);
        assert_eq!(report.accounting.pool_accepted, 8);
        driver.abort();
        let _ = driver.await;
    }

    /// S21-5: a template dropped by dispatcher backpressure must NOT be
    /// recorded as dispatched — the next poll re-attempts the SAME tip.
    /// The job channel is capacity-1 and PRE-FILLED, so the session's
    /// first emit deterministically times out (backpressure drop). The
    /// law: after the drain, the re-attempted job still arrives — the
    /// old phantom entry made the change-detection compare the next
    /// fetch against a job that never reached the ASICs, suppressing
    /// every re-emit of the same tip.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn backpressure_drop_is_not_recorded_as_dispatched() {
        let source = MockDatumTemplateSource::new(sim_template());
        let (job_tx, mut job_rx) = mpsc::channel(1);
        // Pre-fill the buffer: the session's first dispatch finds the
        // channel full with no receiver in sight.
        job_tx
            .send(dummy_job_template("prefill"))
            .await
            .expect("prefill");
        let (share_tx, mut share_rx) = mpsc::channel(8);
        let (status_tx, _status_rx) = mpsc::channel(256);
        let mining = DatumMiningChannels {
            job_tx,
            source: dyn_source(&source),
        };
        let (mut pool, stream) = MockDatumPool::spawn(double_fixture());
        let queue = StreamQueue::default();
        queue.push(stream);
        let mut connector = queue.connector();
        let mut params = super::super::transport::DatumTransportParams::new(
            super::super::transport::DatumEndpoint::new("double.invalid".into(), 28915),
            pool.client_identity(),
        );
        let (timeouts, _) = fast_windows();
        params.timeouts = timeouts;
        params.no_data_window = Duration::from_secs(3600);

        let mut config = sim_mining_config();
        config.poll_interval = Duration::from_millis(100);
        config.job_send_timeout = Duration::from_millis(150);
        let session = tokio::spawn(async move {
            run_datum_mining_session(
                &params,
                &mut connector,
                &mut share_rx,
                &status_tx,
                &mining,
                &config,
            )
            .await
        });

        // The first emit deterministically times out: the buffer stays
        // full for the first 400 ms (well past the 150 ms send timeout),
        // so the template IS dropped by the backpressure arm. Per the
        // fix it is NOT recorded; the next polls keep re-fetching the
        // SAME (unchanged) tip against an EMPTY store and re-attempt.
        // Draining the pre-fill lets the pending re-attempt through.
        tokio::time::sleep(Duration::from_millis(400)).await;
        let prefill = tokio::time::timeout(Duration::from_secs(1), job_rx.recv())
            .await
            .expect("prefill job")
            .expect("job channel open");
        assert_eq!(prefill.job_id, "prefill");
        let job = tokio::time::timeout(Duration::from_secs(5), job_rx.recv())
            .await
            .expect("the dropped template must be re-attempted on the next poll")
            .expect("job channel open");
        assert!(job.job_id.starts_with("dt"), "{}", job.job_id);

        drop(share_tx);
        let report = tokio::time::timeout(Duration::from_secs(5), session)
            .await
            .expect("session ends")
            .expect("session task");
        assert_eq!(report.accounting.submitted, 0);
    }

    /// A minimal JobTemplate for channel plumbing (never dispatched to
    /// engines in these tests — content-free by design).
    fn dummy_job_template(job_id: &str) -> JobTemplate {
        JobTemplate {
            work_generation: WorkGeneration::UNTRACKED,
            v1_work_domain: None,
            job_id: job_id.to_string(),
            prev_block_hash: [0u8; 32],
            coinbase1: Vec::new(),
            coinbase2: Vec::new(),
            merkle_branches: Vec::new(),
            version: 0x2000_0000,
            nbits: 0x207F_FFFF,
            ntime: 0,
            clean_jobs: true,
            share_target: [0xFF; 32],
            extranonce1: vec![0u8; 8],
            extranonce2_size: DATUM_EXTRANONCE2_SIZE,
            version_mask: 0,
            merkle_root: [0u8; 32],
            pool_difficulty: 1.0,
        }
    }

    /// A template source whose `submit_block` takes a fixed delay before
    /// delegating (a busy node) — lets the S21-3 test land a socket kill
    /// mid-submission, deterministically.
    struct SlowSubmitSource {
        inner: Arc<dyn DatumTemplateSource>,
        delay: Duration,
    }

    impl DatumTemplateSource for SlowSubmitSource {
        fn fetch_template(&self) -> TemplateFetchFuture<'_> {
            self.inner.fetch_template()
        }

        fn submit_block<'a>(&'a self, block_hex: &'a str) -> BlockSubmitFuture<'a> {
            Box::pin(async move {
                tokio::time::sleep(self.delay).await;
                self.inner.submit_block(block_hex).await
            })
        }
    }

    /// S21-7 (node arm): a found block the local node REFUSES escalates
    /// into the typed [`DatumDivergenceAlarm::BlockRefusedByNode`] —
    /// live on the status bus AND in the session report — while the
    /// session itself survives (a bad block is not ladder-fixable; the
    /// old code only warned).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn node_refused_block_raises_the_divergence_alarm() {
        let mut template = sim_template();
        template.nbits = 0x207F_FFFF; // every share is a block
        let source = MockDatumTemplateSource::new(template);
        let (mining, mut job_rx, share_tx, mut share_rx, status_tx, mut status_rx) =
            channels(dyn_source(&source));
        let (mut pool, stream) = MockDatumPool::spawn(double_fixture());
        let queue = StreamQueue::default();
        queue.push(stream);
        let mut connector = queue.connector();
        let mut params = super::super::transport::DatumTransportParams::new(
            super::super::transport::DatumEndpoint::new("double.invalid".into(), 28915),
            pool.client_identity(),
        );
        let (timeouts, _) = fast_windows();
        params.timeouts = timeouts;
        params.no_data_window = Duration::from_secs(3600);

        let config = sim_mining_config();
        let session = tokio::spawn(async move {
            run_datum_mining_session(
                &params,
                &mut connector,
                &mut share_rx,
                &status_tx,
                &mining,
                &config,
            )
            .await
        });

        let job = tokio::time::timeout(Duration::from_secs(5), job_rx.recv())
            .await
            .expect("job")
            .expect("job channel open");
        for _ in 0..4 {
            let _ = pool.next_event().await;
        }
        source.refuse_blocks();

        let (nonce, _) = find_nonce(&job, &[0u8; 4], &job.share_target);
        share_tx
            .send(valid_share_for(&job, nonce))
            .await
            .expect("share send");
        // The live refusal surfaces; the session keeps going (the share
        // itself is still pool-valid — 0x8F accepted arrives too).
        await_status(
            &mut status_rx,
            "node refusal surfaced",
            |s| matches!(s, StratumStatus::PoolMessage(text) if text.contains("refused by node")),
        )
        .await;
        await_status(&mut status_rx, "share accepted after refusal", |s| {
            matches!(s, StratumStatus::ShareAccepted { .. })
        })
        .await;

        drop(share_tx);
        let report = tokio::time::timeout(Duration::from_secs(5), session)
            .await
            .expect("session ends on dispatcher shutdown (NOT the refusal)")
            .expect("session task");
        assert_eq!(report.accounting.blocks_found, 1);
        assert_eq!(report.accounting.blocks_submitted, 0);
        // The typed alarm — not a warn line.
        assert_eq!(
            report.alarms,
            vec![DatumDivergenceAlarm::BlockRefusedByNode {
                detail: "node rejected block: refused-by-mock (invalid witness commitment?)"
                    .to_string(),
            }]
        );
        await_status(
            &mut status_rx,
            "alarm event",
            |s| matches!(s, StratumStatus::PoolMessage(text) if text.contains("DIVERGENCE ALARM")),
        )
        .await;
    }

    /// S21-7 (pool arm): a pool that rejects EVERY locally-valid share
    /// escalates into [`DatumDivergenceAlarm::PoolRejectedAllShares`] —
    /// full-pay mining at 0% pool credit must be loud, not a per-share
    /// reject line.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pool_rejecting_every_share_raises_the_divergence_alarm() {
        let source = MockDatumTemplateSource::new(sim_template());
        let (mining, mut job_rx, share_tx, mut share_rx, status_tx, mut status_rx) =
            channels(dyn_source(&source));
        let (mut pool, stream) = MockDatumPool::spawn(double_fixture());
        let queue = StreamQueue::default();
        queue.push(stream);
        let mut connector = queue.connector();
        let mut params = super::super::transport::DatumTransportParams::new(
            super::super::transport::DatumEndpoint::new("double.invalid".into(), 28915),
            pool.client_identity(),
        );
        let (timeouts, _) = fast_windows();
        params.timeouts = timeouts;
        params.no_data_window = Duration::from_secs(3600);

        let config = sim_mining_config();
        let session = tokio::spawn(async move {
            run_datum_mining_session(
                &params,
                &mut connector,
                &mut share_rx,
                &status_tx,
                &mining,
                &config,
            )
            .await
        });

        let job = tokio::time::timeout(Duration::from_secs(5), job_rx.recv())
            .await
            .expect("job")
            .expect("job channel open");
        for _ in 0..4 {
            let _ = pool.next_event().await;
        }

        // Three shares (distinct extranonce2 values), each answered by a
        // scripted REJECTED verdict carrying the share's own nonce/slot.
        const EN2S: [&str; 3] = ["00000000", "00000001", "00000002"];
        for en2_hex in EN2S {
            let en2 = hex::decode(en2_hex).expect("en2 hex");
            let (nonce, _) = find_nonce(&job, &en2, &job.share_target);
            pool.control_send(MockDatumControl::PushVerdict(Box::new(
                super::ShareResponse {
                    verdict: super::ShareVerdict::Rejected,
                    reason_raw: 21, // HighHash
                    nonce,
                    target_pot_byte: 0xFF,
                    job_id: 1, // dt1's slot
                },
            )))
            .await;
            share_tx
                .send(valid_share_for_en2(&job, nonce, en2_hex))
                .await
                .expect("share send");
            await_status(&mut status_rx, "pool reject", |s| {
                matches!(s, StratumStatus::ShareRejected { error_msg, .. } if error_msg.contains("datum reject"))
            })
            .await;
        }

        drop(share_tx);
        let report = tokio::time::timeout(Duration::from_secs(5), session)
            .await
            .expect("session ends")
            .expect("session task");
        assert_eq!(report.accounting.submitted, 3);
        assert_eq!(report.accounting.local_accepted, 3);
        assert_eq!(report.accounting.pool_rejected, 3);
        assert_eq!(report.accounting.pool_accepted, 0);
        assert_eq!(
            report.alarms,
            vec![DatumDivergenceAlarm::PoolRejectedAllShares {
                submitted: 3,
                rejected: 3,
            }],
            "total pool rejection of locally-valid shares must alarm"
        );
    }

    /// S21-13: the OP_TRUE burn default refuses to run without explicit
    /// sim consent — as a pure config law AND at the session gate (the
    /// failure names the payout seam and never dials the pool).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn default_payout_script_is_refused_without_sim_consent() {
        // Pure law.
        let error = DatumMiningConfig::default()
            .validate()
            .expect_err("burn default must refuse");
        assert!(error.contains("miner_payout_script"), "{error}");
        assert!(error.contains("allow_default_payout_script"), "{error}");
        let mut sim = DatumMiningConfig::default();
        sim.allow_default_payout_script = true;
        sim.validate()
            .expect("explicit sim consent runs the default");
        let mut production = DatumMiningConfig::default();
        production.miner_payout_script = vec![0x19, 0x76, 0xA9, 0x14, 0xAB];
        production
            .validate()
            .expect("a real payout script never needs consent");

        // Session gate: the refusal happens BEFORE any connect (the
        // connector factory is never invoked — an empty queue would
        // panic if it were).
        let source = MockDatumTemplateSource::new(sim_template());
        let (mining, _job_rx, share_tx, mut share_rx, status_tx, _status_rx) =
            channels(dyn_source(&source));
        let (pool, _stream) = MockDatumPool::spawn(double_fixture());
        let queue = StreamQueue::default(); // deliberately NO stream pushed
        let mut connector = queue.connector();
        let mut params = super::super::transport::DatumTransportParams::new(
            super::super::transport::DatumEndpoint::new("double.invalid".into(), 28915),
            pool.client_identity(),
        );
        let (timeouts, _) = fast_windows();
        params.timeouts = timeouts;

        let config = DatumMiningConfig::default(); // burn default, no consent
        drop(share_tx);
        let report = run_datum_mining_session(
            &params,
            &mut connector,
            &mut share_rx,
            &status_tx,
            &mining,
            &config,
        )
        .await;
        let failure = report.session.failure.to_string();
        assert!(failure.contains("mining config refused"), "{failure}");
        assert!(failure.contains("allow_default_payout_script"), "{failure}");
        assert_eq!(
            report.session.state_reached,
            DatumSessionState::Disconnected
        );
    }

    // ------------------------------------------------------------------
    // The REAL regtest proof (operator-gated, the `v2/jd.rs:3940`
    // harness law): with an explicitly selected bitcoind (env
    // DCENT_DATUM_REGTEST_BITCOIND=/path/to/bitcoind), the ENTIRE D4
    // loop runs against a genuine node — real GBT → real coinbase (BIP34
    // minimal push, witness commitment, pool outputs verbatim) → real
    // share → a block the REAL NODE ACCEPTS via submitblock → the pool
    // double's 0x8F. Without the env var the test skips (the
    // deterministic tests above carry the sim tier; merely having
    // Bitcoin Core installed must never make an ordinary test run spawn
    // a node).
    // ------------------------------------------------------------------

    fn find_bitcoind() -> Option<(std::path::PathBuf, std::path::PathBuf)> {
        let d = std::path::PathBuf::from(std::env::var("DCENT_DATUM_REGTEST_BITCOIND").ok()?);
        let s = std::path::PathBuf::from(
            d.to_string_lossy()
                .replace("bitcoind.exe", "bitcoin-cli.exe")
                .replace("bitcoind", "bitcoin-cli"),
        );
        if d.is_file() && s.is_file() {
            Some((d, s))
        } else {
            None
        }
    }

    /// Real-node end-to-end: mine one block through the DATUM loop and
    /// prove the node accepted it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn real_regtest_node_accepts_the_datum_mined_block_when_env_gated() {
        let Some((bitcoind, cli)) = find_bitcoind() else {
            eprintln!(
                "DATUM-D4: no DCENT_DATUM_REGTEST_BITCOIND set — real-regtest \
                 proof skipped (deterministic sim tests carry the lane)"
            );
            return;
        };

        // --- spawn the node (the JD harness shape) -----------------------
        let dir = std::env::temp_dir().join(format!(
            "dcent_datum_rt_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir regtest datadir");
        let rpc_port = 19_531u16;
        let p2p_port = 19_532u16;
        let mut child = std::process::Command::new(&bitcoind)
            .arg("-regtest")
            .arg(format!("-datadir={}", dir.display()))
            .arg("-fallbackfee=0.0002")
            .arg("-rpcuser=dcentdatum")
            .arg("-rpcpassword=datumproof")
            .arg(format!("-rpcport={rpc_port}"))
            .arg(format!("-port={p2p_port}"))
            .arg("-listen=0")
            .arg("-server")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn bitcoind");

        let source = Arc::new(
            HttpGbtSource::new("127.0.0.1", rpc_port, "dcentdatum", "datumproof")
                .expect("rpc endpoint"),
        );
        // Wait for RPC readiness (up to ~25 s, cold-start on a busy box).
        let mut ready = false;
        for _ in 0..50 {
            if source.rpc("getblockchaininfo", "[]").await.is_ok() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        assert!(ready, "regtest bitcoind RPC never came up");

        let run_cli = |args: &[&str]| {
            std::process::Command::new(&cli)
                .arg("-regtest")
                .arg(format!("-datadir={}", dir.display()))
                .arg(format!("-rpcport={rpc_port}"))
                .arg("-rpcuser=dcentdatum")
                .arg("-rpcpassword=datumproof")
                .args(args)
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_default()
        };
        let _ = run_cli(&["createwallet", "datumproof"]);
        let addr = run_cli(&["getnewaddress"]);
        assert!(!addr.is_empty(), "regtest getnewaddress failed");
        let _ = run_cli(&["generatetoaddress", "101", &addr]);
        let start_height: u64 = run_cli(&["getblockcount"]).parse().expect("height");

        // --- S21-1 class fixture: a funded SEGWIT mempool txn -----------
        // An empty mempool cannot catch a witness commitment computed
        // over txid leaves (wtxid == txid for every legacy txn and the
        // empty-template commitment is vacuously right). Spend to a
        // bech32 address: the mempool carries a REAL witness txn whose
        // wtxid != txid, the exact template shape every mainnet block
        // has. The mined block below is only acceptable if the
        // commitment is over WTXIDS.
        let segwit_addr = run_cli(&["getnewaddress", "segwit", "bech32"]);
        assert!(!segwit_addr.is_empty(), "regtest bech32 address failed");
        let segwit_txid = run_cli(&["sendtoaddress", &segwit_addr, "1.0"]);
        assert!(!segwit_txid.is_empty(), "regtest segwit funding failed");
        let raw_verbose = run_cli(&["getrawtransaction", &segwit_txid, "1"]);
        let raw: serde_json::Value =
            serde_json::from_str(&raw_verbose).expect("getrawtransaction json");
        assert_eq!(raw["txid"].as_str(), Some(segwit_txid.as_str()));
        let segwit_wtxid = raw["hash"].as_str().expect("wtxid (hash) field");
        assert_ne!(
            segwit_wtxid, segwit_txid,
            "precondition: the mempool txn must have wtxid != txid (a real witness txn)"
        );

        // --- the DATUM session over the double, templates from the node --
        let (mut pool, stream) = MockDatumPool::spawn(test_support::double_fixture());
        let queue = StreamQueue::default();
        queue.push(stream);
        let mut connector = queue.connector();
        let mut params = super::super::transport::DatumTransportParams::new(
            super::super::transport::DatumEndpoint::new("double.invalid".into(), 28915),
            pool.client_identity(),
        );
        let (timeouts, _) = fast_windows();
        params.timeouts = timeouts;
        params.no_data_window = Duration::from_secs(3600);

        let recording: Arc<dyn DatumTemplateSource> = Arc::new(RecordingSource::new(source));
        let (mining, mut job_rx, share_tx, mut share_rx, status_tx, mut status_rx) =
            channels(recording);
        let mut config = test_support::sim_mining_config();
        // The real regtest network target (~2^255) is FAR wider than the
        // 2^-24 share target, so every valid share is also a real block.
        config.poll_interval = Duration::from_millis(400);

        let session = tokio::spawn(async move {
            run_datum_mining_session(
                &params,
                &mut connector,
                &mut share_rx,
                &status_tx,
                &mining,
                &config,
            )
            .await
        });

        // 1. A REAL template reached the dispatcher — carrying the
        //    segwit mempool txn (one merkle branch for one template txn;
        //    an empty template would have none and could not catch the
        //    S21-1 class).
        let job = match tokio::time::timeout(Duration::from_secs(10), job_rx.recv()).await {
            Ok(Some(job)) => job,
            _ => {
                // Diagnose instead of a bare timeout: surface the typed
                // failure that ended the session before dispatch.
                let report = session.await.expect("session task");
                panic!(
                    "no real-template job reached the dispatcher; session failure: {:?}",
                    report.session.failure
                );
            }
        };
        assert_eq!(job.nbits, 0x207F_FFFF, "regtest bits");
        assert_eq!(
            job.merkle_branches.len(),
            1,
            "the template must carry the funded segwit txn"
        );
        // Drain the double transcript to the coinbaser exchange.
        let mut saw_coinbaser = false;
        for _ in 0..4 {
            match pool.next_event().await {
                MockDatumEvent::CoinbaserRequested { coinbase_value, .. } => {
                    // Regtest subsidy at h<150 is node-generation
                    // dependent (50 BTC on old cores, 6.25 BTC on Core
                    // 31), plus the segwit txn's fee — assert the
                    // substance: a real, fee-carrying value.
                    assert!(
                        coinbase_value >= 625_000_000,
                        "regtest subsidy+fee at h<150: {coinbase_value}"
                    );
                    saw_coinbaser = true;
                }
                _ => {}
            }
        }
        assert!(saw_coinbaser, "the 0x10/0x11 exchange ran on real values");

        // 2. Find a share on the REAL template (a real block by the
        //    regtest-target law above).
        let (nonce, hash) = test_support::find_nonce(&job, &[0u8; 4], &job.share_target);
        assert!(
            hash_meets_target(&hash, &compact_target(job.nbits)),
            "regtest precondition: share hash must meet the network target"
        );
        share_tx
            .send(test_support::valid_share_for(&job, nonce))
            .await
            .expect("share send");

        // 3. The node ACCEPTED the block (height advanced by exactly our
        //    block) — the real proof of BIP34 push, witness commitment,
        //    value conservation, and merkle math, all at once. With a
        //    segwit txn in the template this is precisely the S21-1
        //    class catcher: a commitment over txid leaves is rejected
        //    here (witness-merkle-match) and the height never advances.
        let deadline = Instant::now() + Duration::from_secs(15);
        let end_height = loop {
            let height: u64 = run_cli(&["getblockcount"]).parse().unwrap_or(0);
            if height == start_height + 1 {
                break height;
            }
            assert!(
                Instant::now() < deadline,
                "the DATUM-mined block never landed (start {start_height}, now {height}) — \
                 node refusal on the status bus: {:?}",
                std::iter::from_fn(|| status_rx.try_recv().ok()).collect::<Vec<_>>()
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        assert_eq!(end_height, start_height + 1);
        // And the accepted block REALLY contains the witness txn (coinbase
        // + the segwit spend; a node does not accept witness-txn blocks
        // with a wrong commitment, so this pins the wtxid-leaf law).
        let best_hash = run_cli(&["getbestblockhash"]);
        let block_json = run_cli(&["getblock", &best_hash, "1"]);
        let block: serde_json::Value = serde_json::from_str(&block_json).expect("getblock json");
        let txids: Vec<&str> = block["tx"]
            .as_array()
            .expect("tx array")
            .iter()
            .filter_map(|tx| tx.as_str())
            .collect();
        assert_eq!(txids.len(), 2, "coinbase + the segwit mempool txn");
        assert!(
            txids.contains(&segwit_txid.as_str()),
            "the accepted block must include the funded segwit txn"
        );
        eprintln!(
            "DATUM-D4: REAL regtest block {end_height} mined through the DATUM loop and \
             accepted by the node WITH a segwit txn (wtxid != txid) in the template — \
             the BIP141 wtxid-leaf commitment proof (S21-1)"
        );

        // 4. The 0x8F verdict and accounting came back.
        await_status(&mut status_rx, "verdict", |s| {
            matches!(s, StratumStatus::ShareAccepted { .. })
        })
        .await;

        // 5. The poll cadence notices OUR OWN block as the new tip and
        //    dispatches a fresh template (the refresh cycle).
        let refreshed = tokio::time::timeout(Duration::from_secs(10), job_rx.recv())
            .await
            .expect("post-block template refresh")
            .expect("job channel open");
        assert_ne!(refreshed.prev_block_hash, job.prev_block_hash);

        // --- clean shutdown of the node ---------------------------------
        drop(share_tx);
        let _ = run_cli(&["stop"]);
        tokio::time::sleep(Duration::from_millis(500)).await;
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Thin wrapper recording submitted blocks (the HttpGbtSource does
    /// the real submission; this keeps the count observable).
    struct RecordingSource {
        inner: Arc<HttpGbtSource>,
        submitted: std::sync::atomic::AtomicU64,
    }

    impl RecordingSource {
        fn new(inner: Arc<HttpGbtSource>) -> Self {
            Self {
                inner,
                submitted: std::sync::atomic::AtomicU64::new(0),
            }
        }
    }

    impl DatumTemplateSource for RecordingSource {
        fn fetch_template(&self) -> TemplateFetchFuture<'_> {
            self.inner.fetch_template()
        }

        fn submit_block<'a>(&'a self, block_hex: &'a str) -> BlockSubmitFuture<'a> {
            Box::pin(async move {
                self.inner.submit_block(block_hex).await?;
                self.submitted
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            })
        }
    }
}

//! JD daemon-side block-found producer for `PushSolution` ingress
//! (jd-blockfound lane, 2026-10-13).
//!
//! # What this closes
//!
//! The JD persistent session already owns the production `PushSolution` send
//! site ([`crate::v2::jd::JdClient::with_solution_rx`] → JDP 0x60 on the live
//! JDS Noise connection), but nothing ever FED that channel: winning shares
//! arrived from the mining engines as [`crate::types::ValidShare`] on
//! `share_rx`, were routed to `SubmitSharesExtended`, and the block-found
//! trail went cold. This module is the missing producer: when a share on a
//! JD-declared custom job meets the NETWORK target, it produces exactly one
//! internal [`JdBlockFound`] event plus the standard SV2 downstream signal
//! ([`PushSolution`], JDP 0x60 — the message the SV2 spec defines for a
//! found block on the Job Declaration flow) for the session to forward.
//!
//! # Proof model (fail-closed)
//!
//! The producer does NOT trust the engine-reported
//! [`ValidShare::achieved_difficulty`] (coarse, optional). It retains the
//! per-job block context ([`JdJobSolutionContext`]: `prev_hash`, `nbits`,
//! the exact `merkle_root` the engines hashed, the coinbase txid, and the
//! full extranonce) at `SetCustomMiningJob.Success` time, then re-assembles
//! the exact 80-byte header for the submitted `(nonce, ntime, version)` and
//! runs the definitive on-submit check:
//!
//! ```text
//! meets_target(double_sha256(header), nbits_to_target(ctx.nbits))
//! ```
//!
//! A malformed `nbits` decodes to the zero target ([`nbits_to_target`
//! fail-closed]) so it can NEVER claim a block. A duplicate solution (same
//! job + nonce + ntime + version + extranonce) is suppressed by a bounded
//! dedup ring — one winning solution produces EXACTLY ONE event, garbage
//! produces none.
//!
//! # Event contract + how consumers subscribe
//!
//! [`JdBlockFound`] carries what downstream consumers need:
//!
//! | Field | Meaning |
//! |-------|---------|
//! | `job_id` | the pool's `SetCustomMiningJob` job id the share was against |
//! | `template_id` | the TDP template the declared custom job was built from |
//! | `channel_id` | the SV2 extended channel the custom job rides |
//! | `block_hash` | SHA-256d of the 80-byte header (internal order; `*_hex()` renders display order) |
//! | `coinbase_txid` | generation-transaction id of the reconstructed coinbase |
//! | `prev_hash` / `nonce` / `ntime` / `version` / `nbits` | the exact winning header fields |
//! | `extranonce` | the full coinbase extranonce (`prefix \|\| fixed`) the JDS needs to rebuild the coinbase |
//! | `network_difficulty` / `achieved_difficulty` | context for dashboards |
//! | `found_at_unix_ms` | daemon-local wall clock of the detection |
//!
//! Subscription (no new bus — the existing event surfaces carry it):
//!
//! 1. **Daemon status bus:** the SV2 client emits
//!    `StratumStatus::Sv2JdBlockFound { .. }` on the same `status_tx` mpsc
//!    every other stratum event uses; the daemon's status handler fans out.
//! 2. **Dashboard / firmware:** the daemon handler broadcasts a
//!    `mining_sync` websocket message with event kind `block_found`
//!    (`WsMiningSyncEventKind::BlockFound`) and latches
//!    `pool.sv2_jd_block_found` in the API `PoolState` (served by the
//!    status API) — the same surfaces that carry share accept/reject today.
//! 3. **Pool-side (the SV2-standard signal):** the client pushes
//!    `event.to_push_solution()` into the JD session's solution ingress
//!    channel; the persistent session forwards it to the Job Declarator as
//!    `PushSolution` (JDP 0x60), which is how the pool-side learns of and
//!    submits the block.
//! 4. **Log:** one parseable `tracing` line (`target: "jd_block_found"`)
//!    with every event field, emitted at the producer call site.
//!
//! # Honesty
//!
//! Mock-pool/conformance proven (loopback only; see the conformance
//! D-series block-found tests). Live SV2 accepted shares remain
//! **BENCH_HOLD**; this producer is the daemon-side block-found path for
//! the JD flow, not live-block proof. TDP `SubmitSolution` (0x76) to the
//! Template Provider (the second arrow of the spec's block-found flow) is a
//! separate follow-up — the JDS is the block submitter in this deployment
//! shape.

use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::v1::difficulty::{hash_to_difficulty, meets_target, nbits_to_target};
use crate::v2::jd::PushSolution;
use crate::work::double_sha256;

/// How many distinct winning solutions the dedup ring remembers. Real
/// block finds are astronomically rare — the ring exists so a replayed /
/// re-submitted duplicate of the SAME solution (engine retry, duplicate
/// dispatch) can never produce a second event, while a genuinely new
/// winner on a fresh job is never suppressed. Bounded like every other
/// seen-share structure in this codebase.
pub const SOLUTION_DEDUP_RING_CAP: usize = 32;

/// Per-active-custom-job block context retained at `SetCustomMiningJob.Success`
/// so a winning share can be proven without re-deriving anything.
///
/// Built once from the declared [`crate::v2::jd::CustomJobCandidate`] + the
/// channel's extranonce assignment (see
/// [`crate::v2::adapter::custom_job_solution_context`]); every field is
/// byte-identical to what the work dispatcher hashed (`merkle_root`,
/// `prev_hash`, `nbits`) or what the JDS needs to rebuild the coinbase
/// (`extranonce` = `extranonce_prefix || fixed_extranonce`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JdJobSolutionContext {
    /// TDP `NewTemplate.template_id` the declared job was built from.
    pub template_id: u64,
    /// The pool's `SetCustomMiningJob` job id (share `job_id` space).
    pub job_id: u32,
    /// The SV2 extended channel the custom job rides.
    pub channel_id: u32,
    /// Previous block hash in internal (header) byte order — verbatim from
    /// the TDP `SetNewPrevHash`.
    pub prev_hash: [u8; 32],
    /// Compact network difficulty of the template.
    pub nbits: u32,
    /// The exact merkle root the engines hashed (computed from the
    /// coinbase txid + the template merkle path at accept time).
    pub merkle_root: [u8; 32],
    /// double-SHA256 of the reconstructed full coinbase (generation txid,
    /// internal order).
    pub coinbase_txid: [u8; 32],
    /// Pool-assigned extended-channel extranonce prefix.
    pub extranonce_prefix: Vec<u8>,
    /// The fixed miner-side extranonce chosen for this custom job.
    pub extranonce: Vec<u8>,
}

impl JdJobSolutionContext {
    /// The full coinbase extranonce the JDS needs: the declared coinbase is
    /// `coinbase_tx_prefix || extranonce_prefix || fixed_extranonce ||
    /// coinbase_tx_suffix`, and `PushSolution.extranonce` must be exactly
    /// the bytes between the declared prefix and suffix
    /// (`prefix || fixed`).
    pub fn full_extranonce(&self) -> Vec<u8> {
        let mut full = Vec::with_capacity(self.extranonce_prefix.len() + self.extranonce.len());
        full.extend_from_slice(&self.extranonce_prefix);
        full.extend_from_slice(&self.extranonce);
        full
    }

    /// Assemble the exact 80-byte block header the engines hashed for
    /// `(nonce, ntime, version)`: `version || prev_hash || merkle_root ||
    /// ntime || nbits || nonce`, integers little-endian, hashes in internal
    /// (raw block) byte order.
    pub fn assemble_header(&self, nonce: u32, ntime: u32, version: u32) -> [u8; 80] {
        let mut header = [0u8; 80];
        header[0..4].copy_from_slice(&version.to_le_bytes());
        header[4..36].copy_from_slice(&self.prev_hash);
        header[36..68].copy_from_slice(&self.merkle_root);
        header[68..72].copy_from_slice(&ntime.to_le_bytes());
        header[72..76].copy_from_slice(&self.nbits.to_le_bytes());
        header[76..80].copy_from_slice(&nonce.to_le_bytes());
        header
    }
}

/// Identity of one block solution, for exactly-once suppression.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct JdSolutionKey {
    job_id: u32,
    nonce: u32,
    ntime: u32,
    version: u32,
    /// Full extranonce (`prefix || fixed`) — two jobs sharing a job_id but
    /// different extranonce are different solutions.
    extranonce: Vec<u8>,
}

/// Internal daemon-side block-found event produced when a share on a
/// JD-declared custom job meets the network target. See the module docs for
/// the full contract and subscription surfaces.
#[derive(Debug, Clone, PartialEq)]
pub struct JdBlockFound {
    /// Pool `SetCustomMiningJob` job id the winning share was against.
    pub job_id: u32,
    /// TDP template id the declared job was built from.
    pub template_id: u64,
    /// SV2 extended channel id.
    pub channel_id: u32,
    /// SHA-256d of the 80-byte header, SHA-256 output (internal) order.
    pub block_hash: [u8; 32],
    /// Generation-transaction id of the reconstructed coinbase (internal order).
    pub coinbase_txid: [u8; 32],
    /// Previous block hash (internal order).
    pub prev_hash: [u8; 32],
    /// Winning header nonce.
    pub nonce: u32,
    /// Winning header timestamp.
    pub ntime: u32,
    /// Full rolled header version.
    pub version: u32,
    /// Compact network difficulty the hash meets.
    pub nbits: u32,
    /// Full coinbase extranonce (`prefix || fixed`).
    pub extranonce: Vec<u8>,
    /// Network difficulty implied by `nbits` (pdiff convention).
    pub network_difficulty: f64,
    /// Achieved difficulty of the winning hash (pdiff convention).
    pub achieved_difficulty: f64,
    /// Daemon-local wall clock of the detection (unix epoch, milliseconds).
    pub found_at_unix_ms: u64,
}

impl JdBlockFound {
    /// Block hash in Bitcoin DISPLAY order (internal order byte-reversed) —
    /// the byte order explorers and dashboards use.
    pub fn block_hash_hex(&self) -> String {
        let mut display = self.block_hash;
        display.reverse();
        hex::encode(display)
    }

    /// Coinbase txid in Bitcoin DISPLAY order (internal order byte-reversed).
    pub fn coinbase_txid_hex(&self) -> String {
        let mut display = self.coinbase_txid;
        display.reverse();
        hex::encode(display)
    }

    /// The SV2-standard downstream signal for the JD flow: `PushSolution`
    /// (JDP 0x60, JDC → JDS on a found block). Field semantics per the
    /// public spec transcription
    /// (
    /// §Job Declaration): `extranonce` B0_32 (the full coinbase extranonce),
    /// `prev_hash` U256, `nonce`/`ntime`/`nbits`/`version` U32.
    pub fn to_push_solution(&self) -> PushSolution {
        PushSolution {
            extranonce: self.extranonce.clone(),
            prev_hash: self.prev_hash,
            nonce: self.nonce,
            ntime: self.ntime,
            nbits: self.nbits,
            version: self.version,
        }
    }
}

/// The daemon-side block-found producer: exactly-once conversion of a
/// proven winning custom-job share into an internal event + SV2
/// `PushSolution`.
///
/// Pure decision state (no I/O): the caller — the SV2 client's share
/// branch — owns the status bus emission, the structured log line, and the
/// ingress-channel write, so the producer stays unit-testable.
pub struct JdBlockFoundProducer {
    seen: VecDeque<JdSolutionKey>,
}

impl Default for JdBlockFoundProducer {
    fn default() -> Self {
        Self::new()
    }
}

impl JdBlockFoundProducer {
    pub fn new() -> Self {
        Self {
            seen: VecDeque::with_capacity(SOLUTION_DEDUP_RING_CAP),
        }
    }

    /// Evaluate one submitted `(nonce, ntime, version)` against a JD custom
    /// job's block context.
    ///
    /// Returns `Some(event)` exactly once per unique winning solution:
    ///
    /// - duplicate key (already-emitted winner) → `None`, no re-proof;
    /// - header hash above the `nbits` network target → `None` (the normal
    ///   case — an ordinary share, not a block);
    /// - malformed `nbits` (zero target) → `None` — fail-closed, never a
    ///   false block-found;
    /// - otherwise the winner is remembered (bounded ring) and returned.
    pub fn evaluate_solution(
        &mut self,
        ctx: &JdJobSolutionContext,
        nonce: u32,
        ntime: u32,
        version: u32,
    ) -> Option<JdBlockFound> {
        let key = JdSolutionKey {
            job_id: ctx.job_id,
            nonce,
            ntime,
            version,
            extranonce: ctx.full_extranonce(),
        };
        // Exactly-once: a replayed winner is suppressed before any work.
        if self.seen.contains(&key) {
            return None;
        }
        let header = ctx.assemble_header(nonce, ntime, version);
        let hash = double_sha256(&header);
        // Reverse to big-endian for the target compare — the exact
        // `validate_full_header` discipline (work.rs): SHA-256 output is
        // little-endian in Bitcoin convention, targets are big-endian.
        let mut hash_be = hash;
        hash_be.reverse();
        let target = nbits_to_target(ctx.nbits);
        // Zero target (malformed nbits) fails closed inside meets_target:
        // hash > [0;32] byte-wise, so this can never claim a block.
        if !meets_target(&hash_be, &target) {
            return None;
        }
        if self.seen.len() >= SOLUTION_DEDUP_RING_CAP {
            self.seen.pop_front();
        }
        self.seen.push_back(key);
        Some(JdBlockFound {
            job_id: ctx.job_id,
            template_id: ctx.template_id,
            channel_id: ctx.channel_id,
            block_hash: hash,
            coinbase_txid: ctx.coinbase_txid,
            prev_hash: ctx.prev_hash,
            nonce,
            ntime,
            version,
            nbits: ctx.nbits,
            extranonce: ctx.full_extranonce(),
            network_difficulty: hash_to_difficulty(&nbits_to_target(ctx.nbits)),
            // hash_to_difficulty reads its argument big-endian (same
            // convention as the network-difficulty side), so feed the
            // reversed/display-order hash.
            achieved_difficulty: hash_to_difficulty(&hash_be),
            found_at_unix_ms: unix_now_ms(),
        })
    }

    /// Number of distinct solutions currently remembered (test surface).
    pub fn remembered(&self) -> usize {
        self.seen.len()
    }
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Real genesis-block vector (same bytes as work.rs's
    // test_validate_share_genesis_block): version 1, zero prev_hash, the
    // genesis merkle root, ntime 0x495FAB29, nbits 0x1D00FFFF, nonce
    // 0x7C2BAC1D ⇒ SHA-256d (internal order)
    // 6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000,
    // display 000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f.
    fn genesis_context() -> JdJobSolutionContext {
        JdJobSolutionContext {
            template_id: 7,
            job_id: 3,
            channel_id: 0x21,
            prev_hash: [0u8; 32],
            nbits: 0x1d00ffff,
            merkle_root: {
                let mut root = [0u8; 32];
                root.copy_from_slice(
                    &hex::decode("3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a")
                        .unwrap(),
                );
                root
            },
            coinbase_txid: [0x42u8; 32],
            extranonce_prefix: vec![0xaa, 0xbb],
            extranonce: vec![0x00, 0x00, 0x00, 0x00],
        }
    }

    #[test]
    fn genesis_winning_solution_produces_exactly_one_event() {
        let mut producer = JdBlockFoundProducer::new();
        let ctx = genesis_context();

        let first = producer
            .evaluate_solution(&ctx, 0x7c2bac1d, 0x495fab29, 1)
            .expect("genesis header must be a block at its own nbits");
        assert_eq!(
            hex::encode(first.block_hash),
            "6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000"
        );
        assert_eq!(
            first.block_hash_hex(),
            "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
        );
        assert_eq!(first.job_id, 3);
        assert_eq!(first.template_id, 7);
        assert_eq!(first.channel_id, 0x21);
        assert_eq!(first.nonce, 0x7c2bac1d);
        assert_eq!(first.ntime, 0x495fab29);
        assert_eq!(first.version, 1);
        assert_eq!(first.nbits, 0x1d00ffff);
        assert_eq!(first.extranonce, vec![0xaa, 0xbb, 0, 0, 0, 0]);
        assert!(first.network_difficulty > 0.99 && first.network_difficulty < 1.01);
        assert!(first.achieved_difficulty >= first.network_difficulty);
        assert!(first.found_at_unix_ms > 1_700_000_000_000);

        // Duplicate (exact replay) must NOT produce a second event.
        assert!(producer
            .evaluate_solution(&ctx, 0x7c2bac1d, 0x495fab29, 1)
            .is_none());
        assert_eq!(producer.remembered(), 1);
    }

    #[test]
    fn sub_target_share_produces_nothing() {
        let mut producer = JdBlockFoundProducer::new();
        let ctx = genesis_context();
        // Same header shape, wrong nonce: hash lands above the genesis
        // target (the genesis nonce is unique at ~difficulty 1).
        let mut losers = 0;
        for nonce in [0u32, 1, 2, 0xdeadbeef, 0x7c2bac1c] {
            if producer
                .evaluate_solution(&ctx, nonce, 0x495fab29, 1)
                .is_some()
            {
                panic!("nonce {nonce:#x} is not a genesis-difficulty block");
            }
            losers += 1;
        }
        assert_eq!(losers, 5);
        assert_eq!(producer.remembered(), 0, "losing shares are not retained");
    }

    #[test]
    fn modern_difficulty_share_is_not_a_block() {
        let mut producer = JdBlockFoundProducer::new();
        // A realistic modern nbits (network difficulty ~1e14): even the
        // astronomically lucky-looking genesis hash is NOT a block.
        let mut ctx = genesis_context();
        ctx.nbits = 0x17034219;
        ctx.merkle_root = [0x33u8; 32];
        assert!(producer
            .evaluate_solution(&ctx, 0x7c2bac1d, 0x495fab29, 1)
            .is_none());
        assert_eq!(producer.remembered(), 0);
    }

    #[test]
    fn malformed_nbits_fail_closed() {
        let mut producer = JdBlockFoundProducer::new();
        for nbits in [0x0000_0000u32, 0x1d80_0000, 0xff00_ffff] {
            let mut ctx = genesis_context();
            ctx.nbits = nbits;
            assert!(
                producer
                    .evaluate_solution(&ctx, 0x7c2bac1d, 0x495fab29, 1)
                    .is_none(),
                "nbits {nbits:#010x} must never claim a block"
            );
        }
        assert_eq!(producer.remembered(), 0);
    }

    #[test]
    fn representable_high_exponent_reaches_solution_producer() {
        // Exercise the production header/hash/target path, not just decoding.
        // These synthetic targets check numeric interoperability; accepting a
        // target here does not establish the chain's separate PoW-limit rule.
        for compact in [0x2100_ffff, 0x2200_00ff] {
            let mut producer = JdBlockFoundProducer::new();
            let mut ctx = genesis_context();
            ctx.nbits = compact;
            let event = producer
                .evaluate_solution(&ctx, 0x7c2bac1d, 0x495fab29, 1)
                .expect("synthetic header hash meets the representable target");
            assert_eq!(event.nbits, compact);
            assert!(event.achieved_difficulty >= event.network_difficulty);
            assert!(producer
                .evaluate_solution(&ctx, 0x7c2bac1d, 0x495fab29, 1)
                .is_none());
        }
        for compact in [0x2101_0000, 0x2200_0100, 0x2300_0001] {
            let mut producer = JdBlockFoundProducer::new();
            let mut ctx = genesis_context();
            ctx.nbits = compact;
            assert!(producer
                .evaluate_solution(&ctx, 0x7c2bac1d, 0x495fab29, 1)
                .is_none());
            assert_eq!(producer.remembered(), 0);
        }
    }

    #[test]
    fn distinct_winning_solutions_all_emit_and_ring_is_bounded() {
        let mut producer = JdBlockFoundProducer::new();
        // nbits with a huge target (exp=0x20, mantissa 0x7fffff ⇒ target
        // ~2^255): nearly every nonce wins, letting us mint many distinct
        // winners cheaply.
        let mut ctx = genesis_context();
        ctx.nbits = 0x207f_ffff;
        let mut emitted = 0usize;
        let mut nonce = 0u32;
        while emitted < SOLUTION_DEDUP_RING_CAP + 8 {
            if producer
                .evaluate_solution(&ctx, nonce, 0x495fab29, 1)
                .is_some()
            {
                emitted += 1;
            }
            nonce += 1;
        }
        // The ring is capped: memory cannot grow with event count.
        assert!(producer.remembered() <= SOLUTION_DEDUP_RING_CAP);
    }

    #[test]
    fn duplicate_after_ring_eviction_is_still_suppressed_while_remembered() {
        let mut producer = JdBlockFoundProducer::new();
        let ctx = genesis_context();
        // Same winner twice with an unrelated loser between: still exactly one.
        assert!(producer
            .evaluate_solution(&ctx, 0x7c2bac1d, 0x495fab29, 1)
            .is_some());
        assert!(producer.evaluate_solution(&ctx, 1, 0x495fab29, 1).is_none());
        assert!(producer
            .evaluate_solution(&ctx, 0x7c2bac1d, 0x495fab29, 1)
            .is_none());
    }

    #[test]
    fn different_job_or_extranonce_is_a_distinct_solution() {
        let mut producer = JdBlockFoundProducer::new();
        let ctx = genesis_context();
        assert!(producer
            .evaluate_solution(&ctx, 0x7c2bac1d, 0x495fab29, 1)
            .is_some());
        // Same nonce under a different job id: a different solution key —
        // evaluated on its own merits (still a winner here ⇒ a new event).
        let mut other_job = ctx.clone();
        other_job.job_id = 4;
        assert!(producer
            .evaluate_solution(&other_job, 0x7c2bac1d, 0x495fab29, 1)
            .is_some());
        // Different extranonce: distinct key as well.
        let mut other_en = ctx.clone();
        other_en.extranonce = vec![0x01, 0x02, 0x03, 0x04];
        assert!(producer
            .evaluate_solution(&other_en, 0x7c2bac1d, 0x495fab29, 1)
            .is_some());
        assert_eq!(producer.remembered(), 3);
    }

    #[test]
    fn push_solution_carries_the_winning_header_fields() {
        let mut producer = JdBlockFoundProducer::new();
        let ctx = genesis_context();
        let event = producer
            .evaluate_solution(&ctx, 0x7c2bac1d, 0x495fab29, 1)
            .unwrap();
        let solution = event.to_push_solution();
        assert_eq!(solution.extranonce, ctx.full_extranonce());
        assert_eq!(solution.prev_hash, ctx.prev_hash);
        assert_eq!(solution.nonce, 0x7c2bac1d);
        assert_eq!(solution.ntime, 0x495fab29);
        assert_eq!(solution.nbits, ctx.nbits);
        assert_eq!(solution.version, 1);
        // Wire layout (JDP 0x60): B0_32 extranonce || U256 prev_hash ||
        // U32 nonce || U32 ntime || U32 nbits || U32 version, all LE.
        let bytes = solution.to_bytes().expect("PushSolution::to_bytes");
        let mut expected = Vec::new();
        expected.push(ctx.full_extranonce().len() as u8);
        expected.extend_from_slice(&ctx.full_extranonce());
        expected.extend_from_slice(&ctx.prev_hash);
        expected.extend_from_slice(&0x7c2bac1du32.to_le_bytes());
        expected.extend_from_slice(&0x495fab29u32.to_le_bytes());
        expected.extend_from_slice(&ctx.nbits.to_le_bytes());
        expected.extend_from_slice(&1u32.to_le_bytes());
        assert_eq!(bytes, expected);
    }

    #[test]
    fn assembled_header_layout_is_the_raw_block_format() {
        let ctx = genesis_context();
        let header = ctx.assemble_header(0x7c2bac1d, 0x495fab29, 1);
        assert_eq!(
            hex::encode(header),
            concat!(
                "01000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a",
                "29ab5f49",
                "ffff001d",
                "1dac2b7c",
            )
        );
    }
}

//! JD block-found producer hot path (bench-finale lane, 2026-10-13).
//!
//! DESK CODE-PATH MICROBENCHMARK — no hardware-efficiency claim.
//!
//! 's jd-blockfound lane added the daemon-side producer
//! (`dcentrald-stratum/src/v2/jd_block_found.rs`) that converts a share
//! submitted on a JD-declared custom job into at most one `JdBlockFound`
//! event plus the SV2-standard `PushSolution` (JDP 0x60). Every submitted
//! share on a JD custom job pays the evaluate path:
//!
//! ```text
//! dedup key build (full_extranonce alloc) -> ring scan ->
//! 80-byte header assembly -> double-SHA256 -> network-target compare
//! ```
//!
//! and winners additionally pay the event build (second extranonce alloc,
//! difficulty conversions, wall clock). This bench pins both arms and the
//! emission conversion, using the producer's own unit-test vectors:
//!
//! - the real Bitcoin genesis header (nbits `0x1d00ffff`, nonce
//!   `0x7c2bac1d` at ntime `0x495fab29` version 1 WINS; any other nonce at
//!   that nbits is an ordinary sub-target share) — the ready-made fixture
//!   from `jd_block_found.rs` `genesis_context()`;
//! - the huge-target nbits `0x207f_ffff` context (target ~2^255) that
//!   mints a distinct winner per nonce for the emit-path row (same trick
//!   as the producer's ring-bounding unit test).
//!
//! Rows:
//! - `sub_target_lose` — the per-share steady state (empty ring, ordinary
//!   share): full proof, no event. THE production row: every JD custom-job
//!   share pays this on top of normal share validation.
//! - `win_emit_distinct_incl_rejects` — one emitted DISTINCT winner per
//!   timed op. The decoder's largest admitted compact target (nbits
//!   `0x207f_ffff` = exp 32 / mantissa 0x7fffff ≈ 2^255) accepts only ~50%
//!   of nonces, so each op also amortizes ~1 sub-target reject in front
//!   of the winner (that reject path is pinned separately by the two rows
//!   below; subtract to isolate the pure winner build if needed).
//! - `replayed_winner_full_ring` — a duplicate of the newest ring entry:
//!   scans all 32 keys, suppresses before any hashing (the dedup-check
//!   cost in isolation).
//! - `emission/push_solution_to_bytes` — event -> `PushSolution` -> wire
//!   bytes (JDP 0x60 payload).

use criterion::{criterion_group, criterion_main, Criterion};
use dcentrald_stratum::v2::jd_block_found::{
    JdBlockFoundProducer, JdJobSolutionContext, SOLUTION_DEDUP_RING_CAP,
};

const GENESIS_NONCE: u32 = 0x7c2bac1d;
const GENESIS_NTIME: u32 = 0x495fab29;
/// Internal-order SHA-256d of the genesis header (producer unit-test pin).
const GENESIS_BLOCK_HASH_INTERNAL: [u8; 32] = [
    0x6f, 0xe2, 0x8c, 0x0a, 0xb6, 0xf1, 0xb3, 0x72, 0xc1, 0xa6, 0xa2, 0x46, 0xae, 0x63, 0xf7,
    0x4f, 0x93, 0x1e, 0x83, 0x65, 0xe1, 0x5a, 0x08, 0x9c, 0x68, 0xd6, 0x19, 0x00, 0x00, 0x00,
    0x00, 0x00,
];

/// Byte-identical twin of the producer unit test's `genesis_context()`.
fn genesis_context() -> JdJobSolutionContext {
    let mut merkle_root = [0u8; 32];
    merkle_root.copy_from_slice(&[
        0x3b, 0xa3, 0xed, 0xfd, 0x7a, 0x7b, 0x12, 0xb2, 0x7a, 0xc7, 0x2c, 0x3e, 0x67, 0x76, 0x8f,
        0x61, 0x7f, 0xc8, 0x1b, 0xc3, 0x88, 0x8a, 0x51, 0x32, 0x3a, 0x9f, 0xb8, 0xaa, 0x4b, 0x1e,
        0x5e, 0x4a,
    ]);
    JdJobSolutionContext {
        template_id: 7,
        job_id: 3,
        channel_id: 0x21,
        prev_hash: [0u8; 32],
        nbits: 0x1d00ffff,
        merkle_root,
        coinbase_txid: [0x42u8; 32],
        extranonce_prefix: vec![0xaa, 0xbb],
        extranonce: vec![0x00, 0x00, 0x00, 0x00],
    }
}

/// Huge-target context (nbits `0x207f_ffff`, target ~2^255): nearly every
/// nonce is a distinct winner — the producer's own ring-bounding test
/// trick — so the emit path can be exercised with a fresh solution per
/// iteration.
fn huge_target_context() -> JdJobSolutionContext {
    let mut ctx = genesis_context();
    ctx.nbits = 0x207f_ffff;
    ctx
}

/// Fixture-drift guard (not timed): the genesis vector must still emit
/// exactly one event with the pinned internal-order block hash, and the
/// replay must be suppressed.
fn assert_genesis_fixture_still_wins() {
    let mut producer = JdBlockFoundProducer::new();
    let ctx = genesis_context();
    let event = producer
        .evaluate_solution(&ctx, GENESIS_NONCE, GENESIS_NTIME, 1)
        .expect("genesis vector must win at its own nbits");
    assert_eq!(event.block_hash, GENESIS_BLOCK_HASH_INTERNAL);
    assert!(producer
        .evaluate_solution(&ctx, GENESIS_NONCE, GENESIS_NTIME, 1)
        .is_none());
}

fn bench_sub_target_lose(c: &mut Criterion) {
    assert_genesis_fixture_still_wins();
    let mut producer = JdBlockFoundProducer::new();
    let ctx = genesis_context();
    c.bench_function("jd_block_found/evaluate/sub_target_lose", |b| {
        b.iter(|| {
            // Ordinary share: the genesis header shape at a nonce that does
            // not meet the genesis target. Losers never enter the dedup
            // ring, so the steady state is a permanently empty ring.
            producer
                .evaluate_solution(&ctx, 1, GENESIS_NTIME, 1)
                .is_none()
        })
    });
}

fn bench_win_emit_distinct(c: &mut Criterion) {
    let mut producer = JdBlockFoundProducer::new();
    let ctx = huge_target_context();
    let mut nonce = 0u32;
    c.bench_function("jd_block_found/evaluate/win_emit_distinct_incl_rejects", |b| {
        b.iter(|| {
            // Mint exactly one DISTINCT winner per op. At nbits 0x207f_ffff
            // (the decoder's ceiling, ~2^255) ~50% of nonces lose first;
            // those rejects are amortized into this row and pinned
            // separately by sub_target_lose / replayed_winner_full_ring.
            loop {
                nonce = nonce.wrapping_add(1);
                if let Some(event) = producer.evaluate_solution(&ctx, nonce, GENESIS_NTIME, 1) {
                    break std::hint::black_box(event.block_hash);
                }
            }
        })
    });
    // After criterion's warmup + samples the ring must sit at its cap with
    // only winners remembered (the steady state this row measures).
    assert_eq!(producer.remembered(), SOLUTION_DEDUP_RING_CAP);
}

fn bench_replayed_winner_full_ring(c: &mut Criterion) {
    let mut producer = JdBlockFoundProducer::new();
    let ctx = huge_target_context();
    // Fill the ring with distinct winners; the TARGET (minted last) sits at
    // the back, so every replay scans all 32 keys before the hit. At nbits
    // 0x207f_ffff only ~50% of nonces win, so winners are minted by scan,
    // not by consecutive nonce.
    let mut nonce = 0u32;
    let mut target_nonce = 0u32;
    while producer.remembered() < SOLUTION_DEDUP_RING_CAP {
        nonce += 1;
        if producer
            .evaluate_solution(&ctx, nonce, GENESIS_NTIME, 1)
            .is_some()
        {
            target_nonce = nonce;
        }
    }
    assert_eq!(producer.remembered(), SOLUTION_DEDUP_RING_CAP);
    c.bench_function("jd_block_found/evaluate/replayed_winner_full_ring", |b| {
        b.iter(|| {
            producer
                .evaluate_solution(&ctx, target_nonce, GENESIS_NTIME, 1)
                .is_none()
        })
    });
}

fn bench_push_solution_to_bytes(c: &mut Criterion) {
    let mut producer = JdBlockFoundProducer::new();
    let ctx = genesis_context();
    let event = producer
        .evaluate_solution(&ctx, GENESIS_NONCE, GENESIS_NTIME, 1)
        .expect("genesis vector must win at its own nbits");
    c.bench_function("jd_block_found/emission/push_solution_to_bytes", |b| {
        b.iter(|| {
            let solution = event.to_push_solution();
            std::hint::black_box(solution.to_bytes().expect("to_bytes"))
        })
    });
}

criterion_group!(
    benches,
    bench_sub_target_lose,
    bench_win_emit_distinct,
    bench_replayed_winner_full_ring,
    bench_push_solution_to_bytes
);
criterion_main!(benches);

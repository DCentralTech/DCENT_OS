//! Share-pipeline validation steps (pure, unit-testable per ADR-0009):
//! midstate computation, the per-share validate path (one SHA-256
//! compression + target compare), full-header validation (double SHA-256),
//! and the dedup key policy helpers.
//!
//! DESK CODE-PATH MICROBENCHMARK — no hardware-efficiency claim.
//!
//! Inputs: a fixed 80-byte header / 64-byte coinbase prefix derived from
//! [`Rng::DEFAULT_SEED`] (deterministic bytes; the arithmetic is
//! value-independent), 4096 nonces per iteration from the same stream.

mod support;

use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use dcentrald_stratum::share_pipeline::{
    compute_midstate_from_prefix, double_sha256, validate_full_header, validate_share,
};
use support::Rng;

const NONCES: usize = 4096;

fn fixed_header() -> [u8; 80] {
    let mut rng = Rng::new(Rng::DEFAULT_SEED ^ 0x80);
    let mut h = [0u8; 80];
    for chunk in h.chunks_mut(8) {
        chunk.copy_from_slice(&rng.next_u64().to_le_bytes()[..chunk.len()]);
    }
    h
}

fn bench_midstate(c: &mut Criterion) {
    let header = fixed_header();
    let mut prefix = [0u8; 64];
    prefix.copy_from_slice(&header[..64]);
    let mut group = c.benchmark_group("share_validation");
    group.throughput(Throughput::Elements(1u64));
    group.bench_function("compute_midstate_from_prefix_64b", |b| {
        b.iter(|| compute_midstate_from_prefix(black_box(&prefix)))
    });
    group.bench_function("double_sha256_80b_header", |b| {
        b.iter(|| double_sha256(black_box(&header)))
    });
    group.finish();
}

fn bench_validate_share(c: &mut Criterion) {
    let header = fixed_header();
    let mut midstate = [0u8; 32];
    midstate.copy_from_slice(&compute_midstate_from_prefix(&header[..64].try_into().unwrap()));
    let header_tail: [u8; 12] = header[68..80].try_into().unwrap();
    // Easy target accepts everything (branch-taken hit path); tight target
    // rejects (the reject path pools see for stale/missed shares).
    let easy_target = [0xffu8; 32];
    let tight_target = [0x00u8; 32];
    let nonces: Vec<u32> = {
        let mut rng = Rng::new(Rng::DEFAULT_SEED ^ 0x50_1CE);
        (0..NONCES).map(|_| rng.next_u32()).collect()
    };

    let mut group = c.benchmark_group("share_validation");
    group.throughput(Throughput::Elements(NONCES as u64));
    group.bench_function("validate_share_hit_easy_target", |b| {
        b.iter(|| {
            let mut hits = 0u64;
            for &n in &nonces {
                hits += u64::from(validate_share(
                    black_box(&midstate),
                    black_box(&header_tail),
                    black_box(n),
                    black_box(&easy_target),
                ));
            }
            hits
        })
    });
    group.bench_function("validate_share_reject_tight_target", |b| {
        b.iter(|| {
            let mut hits = 0u64;
            for &n in &nonces {
                hits += u64::from(validate_share(
                    black_box(&midstate),
                    black_box(&header_tail),
                    black_box(n),
                    black_box(&tight_target),
                ));
            }
            hits
        })
    });
    group.finish();
}

fn bench_validate_full_header(c: &mut Criterion) {
    let header = fixed_header();
    let mut group = c.benchmark_group("share_validation");
    group.throughput(Throughput::Elements(1u64));
    group.bench_function("validate_full_header_80b", |b| {
        let target = [0xffu8; 32];
        b.iter(|| validate_full_header(black_box(&header), black_box(&target)))
    });
    group.finish();
}

fn bench_dedup_keys(c: &mut Criterion) {
    use dcentrald_stratum::share_pipeline::{
        dispatcher_share_dedup_key, serial_share_dedup_key,
    };
    let mut group = c.benchmark_group("share_validation");
    group.throughput(Throughput::Elements(NONCES as u64));
    group.bench_function("dedup_keys_serial_and_dispatcher", |b| {
        b.iter(|| {
            let mut sink = 0u64;
            for i in 0..NONCES as u32 {
                let sk = serial_share_dedup_key(8, n_mix(i), 0x1ff);
                let dk = dispatcher_share_dedup_key(42, n_mix(i), (i & 3) as u8);
                sink = sink.wrapping_add(sk.1 as u64 + dk.1 as u64);
                let _ = (sk.0, dk.0);
            }
            sink
        })
    });
    group.finish();
}

fn n_mix(i: u32) -> u32 {
    i.wrapping_mul(0x9E37_79B9).rotate_left(13) ^ i
}

fn black_box<T>(x: T) -> T {
    std::hint::black_box(x)
}

criterion_group!(
    benches,
    bench_midstate,
    bench_validate_share,
    bench_validate_full_header,
    bench_dedup_keys
);
criterion_main!(benches);

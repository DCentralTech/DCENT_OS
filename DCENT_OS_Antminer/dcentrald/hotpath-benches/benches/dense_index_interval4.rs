//! Interval-4 `dense_index` cost probe (bench-finale lane, 2026-10-13).
//!
//! DESK CODE-PATH MICROBENCHMARK — no hardware-efficiency claim.
//!
//! Answers the bench-harness lane's open item (2026-10-13 baseline doc
//! "Open items"): the 63-chip interval-4 `dense_index` row measured a
//! stable ~1.5x the stride-2 / interval-1 populations (13.7 vs 9.1-9.6 ns
//! per address, every run). This probe separates the two candidate causes:
//!
//! 1. **Input branch mix** — the baseline stream is 3/4 even / 1/4 odd, so
//!    the `is_multiple_of` early-exit branch is ~62.5% taken for interval 4
//!    (near-random → mispredicts) but only ~25% for interval 2 and never
//!    taken for interval 1 (whose mix moves to the range check instead).
//! 2. **Division codegen / data-dependence** — hardware `div` latency and
//!    the remainder-check + quotient shape the compiler emits for a
//!    runtime (non-constant) divisor.
//!
//! Three streams, byte-stable from `Rng::DEFAULT_SEED`:
//! - `skewed` — byte-identical to `interval_ssot::gen_addresses()` for
//!   direct comparability with the baseline `interval_ssot/dense_index`
//!   rows (3/4 `& 0xFE`, 1/4 `| 0x01`);
//! - `on4` — random multiples of 4 (uniform pass at the multiple check for
//!   interval 4 AND interval 2);
//! - `odd` — random odd addresses (uniform fail at the multiple check for
//!   interval 4 AND interval 2).
//!
//! Three plans — one representative per interval class: 63 chips
//! (interval 4, the S9-class composition), 126 (interval 2, BM1362
//! default), 180 (interval 1, hydro). The SAME stream bytes feed every
//! plan: the plan is the only variable. Note for interpretation: on `on4`
//! the 180-chip plan still fails the final range check for addresses
//! >= 180 (~29% of the stream), so its range branch carries the mix there.
//!
//! `mod_check` / `div_quotient` micro-ops: the bare `(addr % interval) == 0`
//! and `addr / interval` scans for interval 1/2/4 on the skewed stream,
//! isolating the division itself from the branch structure around it.

mod support;

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use dcentrald_api_types::asic_command::LinearAddressPlan;
use support::Rng;

const ADDRESSES: usize = 4096;

/// Byte-identical twin of `interval_ssot::gen_addresses()` (same seed
/// constant, same masking) so the `skewed` rows are directly comparable
/// with the baseline `interval_ssot/dense_index` rows.
fn gen_skewed() -> Vec<u8> {
    let mut rng = Rng::new(Rng::DEFAULT_SEED ^ 0xA_DD);
    (0..ADDRESSES)
        .map(|i| {
            let raw = rng.next_u8();
            if i % 4 == 3 {
                raw | 0x01
            } else {
                raw & 0xFE
            }
        })
        .collect()
}

/// Random multiples of 4 (uniform pass at the multiple check for the
/// interval-4 and interval-2 plans).
fn gen_on4() -> Vec<u8> {
    let mut rng = Rng::new(Rng::DEFAULT_SEED ^ 0x0B_04);
    (0..ADDRESSES).map(|_| rng.next_u8() & 0xFC).collect()
}

/// Random odd addresses (uniform fail at the multiple check for the
/// interval-4 and interval-2 plans).
fn gen_odd() -> Vec<u8> {
    let mut rng = Rng::new(Rng::DEFAULT_SEED ^ 0x0D_D1);
    (0..ADDRESSES).map(|_| rng.next_u8() | 0x01).collect()
}

fn bench_dense_index_probe(c: &mut Criterion) {
    let skewed = gen_skewed();
    let on4 = gen_on4();
    let odd = gen_odd();
    let streams: [(&str, &Vec<u8>); 3] = [
        ("skewed", &skewed),
        ("on4", &on4),
        ("odd", &odd),
    ];

    let mut group = c.benchmark_group("interval4_probe/dense_index");
    group.throughput(Throughput::Elements(ADDRESSES as u64));

    for (chips, expected_interval) in [(63u16, 4u8), (126u16, 2u8), (180u16, 1u8)] {
        let plan = LinearAddressPlan::from_truncated_byte_space(chips)
            .unwrap_or_else(|e| panic!("population {chips} must build a plan: {e:?}"));
        assert_eq!(
            plan.address_interval(),
            expected_interval,
            "population {chips} must sit in interval class {expected_interval}"
        );
        for (stream_name, stream) in streams {
            group.bench_with_input(
                BenchmarkId::new(format!("chips={chips}_interval={expected_interval}"), stream_name),
                stream,
                |b, addrs| {
                    b.iter(|| {
                        let mut sink = 0u64;
                        for &addr in addrs {
                            if let Some(idx) = plan.dense_index(addr) {
                                sink += idx as u64;
                            }
                        }
                        sink
                    })
                },
            );
        }
    }
    group.finish();
}

/// The bare remainder scan (`is_multiple_of` lowered) — one division-class
/// op per element, no early-exit branch mix beyond the taken/not-taken of
/// the comparison itself.
fn bench_mod_check(c: &mut Criterion) {
    let skewed = gen_skewed();
    let mut group = c.benchmark_group("interval4_probe/mod_check");
    group.throughput(Throughput::Elements(ADDRESSES as u64));
    for interval in [1u8, 2, 4] {
        group.bench_with_input(BenchmarkId::new("interval", interval), &interval, |b, &i| {
            let interval = std::hint::black_box(i);
            b.iter(|| {
                let mut sink = 0u64;
                for &addr in &skewed {
                    if addr % interval == 0 {
                        sink += 1;
                    }
                }
                sink
            })
        });
    }
    group.finish();
}

/// The bare quotient scan — the second division-class op `dense_index`
/// runs for addresses that pass the multiple check.
fn bench_div_quotient(c: &mut Criterion) {
    let skewed = gen_skewed();
    let mut group = c.benchmark_group("interval4_probe/div_quotient");
    group.throughput(Throughput::Elements(ADDRESSES as u64));
    for interval in [1u8, 2, 4] {
        group.bench_with_input(BenchmarkId::new("interval", interval), &interval, |b, &i| {
            let interval = std::hint::black_box(i);
            b.iter(|| {
                let mut sink = 0u64;
                for &addr in &skewed {
                    sink += (addr / interval) as u64;
                }
                sink
            })
        });
    }
    group.finish();
}

criterion_group!(benches, bench_dense_index_probe, bench_mod_check, bench_div_quotient);
criterion_main!(benches);

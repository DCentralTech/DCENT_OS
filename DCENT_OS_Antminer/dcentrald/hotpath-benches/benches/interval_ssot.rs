//! SSOT address-interval division: `LinearAddressPlan` construction and the
//! `dense_index` division the dispatcher/attribution paths run per decoded
//! nonce, across the live chip populations.
//!
//! DESK CODE-PATH MICROBENCHMARK — no hardware-efficiency claim.
//!
//! Populations (grounding in the code that threads them):
//! - 63   — S9-class BM1387 composition (`am1-s9`)
//! - 88   — S19j Pro 2-domain BM1362 population (stride 2)
//! - 110  — XIL upper enumerated bound (28..110)
//! - 126  — BM1362 family default
//! - 204  — hydro fleet rows (`dcentrald-silicon-profiles/src/hydro_fleet.rs`)
//! - 180  — hydro BM1362 with stock `asic_addr_interval: 1` (interval-1 class)
//! - 160/216 — the interval-1 hydro population bounds
//! - 1    — one-chip edge (interval 1, not the historical wrap-to-0)
//!
//! Inputs: 4096 raw 8-bit hardware addresses from [`Rng::DEFAULT_SEED`],
//! skewed so ~3/4 are on-ladder (even multiples of the stride) and ~1/4 are
//! odd/unassigned or out-of-range — matching the guard the normalize path
//! applies (`dense_index` returns `None` for those).

mod support;

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use dcentrald_api_types::asic_command::LinearAddressPlan;
use dcentrald_common::bm1397plus_addr_interval;
use support::Rng;

const ADDRESSES: usize = 4096;
const POPULATIONS: [u16; 9] = [1, 63, 88, 110, 126, 160, 180, 204, 216];

fn gen_addresses() -> Vec<u8> {
    let mut rng = Rng::new(Rng::DEFAULT_SEED ^ 0xA_DD);
    (0..ADDRESSES)
        .map(|i| {
            let raw = rng.next_u8();
            // Keep 3/4 of the stream byte-plausible: bias toward values the
            // ladders actually assign (even addresses for stride-2 plans).
            if i % 4 == 3 {
                raw | 0x01 // odd → off-ladder for stride-2, in-ladder for interval-1
            } else {
                raw & 0xFE
            }
        })
        .collect()
}

fn bench_dense_index(c: &mut Criterion) {
    let addresses = gen_addresses();
    let mut group = c.benchmark_group("interval_ssot/dense_index");
    group.throughput(Throughput::Elements(ADDRESSES as u64));

    for chips in POPULATIONS {
        let plan = LinearAddressPlan::from_truncated_byte_space(chips)
            .unwrap_or_else(|e| panic!("population {chips} must build a plan: {e:?}"));
        group.bench_with_input(
            BenchmarkId::new("chips", chips),
            &plan,
            |b, plan| {
                b.iter(|| {
                    let mut sink = 0u64;
                    for &addr in &addresses {
                        if let Some(idx) = plan.dense_index(addr) {
                            sink += idx as u64;
                        }
                    }
                    sink
                })
            },
        );
    }
    group.finish();
}

/// The per-population `floor(256/N)` stride helper the serial enumeration
/// ladder and attribution decode share (`bm1397plus_addr_interval`) across
/// its whole domain.
fn bench_stride_helper(c: &mut Criterion) {
    let mut group = c.benchmark_group("interval_ssot");
    group.throughput(Throughput::Elements(255u64));
    group.bench_function("bm1397plus_addr_interval_1_to_255", |b| {
        b.iter(|| {
            let mut sink = 0u32;
            for n in 1u8..=255 {
                sink += bm1397plus_addr_interval(n) as u32;
            }
            sink
        })
    });
    group.bench_function("from_truncated_byte_space_all_populations", |b| {
        b.iter(|| {
            let mut sink = 0u32;
            for &chips in &POPULATIONS {
                if let Ok(plan) = LinearAddressPlan::from_truncated_byte_space(chips) {
                    sink += plan.address_interval() as u32;
                }
            }
            sink
        })
    });
    group.finish();
}

/// Inverse direction (dense → hardware address), used by the enumeration
/// ladder when (re)assigning addresses.
fn bench_hardware_address(c: &mut Criterion) {
    let indexes: Vec<u16> = (0..ADDRESSES).map(|i| (i as u16) % 216).collect();
    let mut group = c.benchmark_group("interval_ssot/hardware_address");
    group.throughput(Throughput::Elements(ADDRESSES as u64));
    for chips in [63u16, 126, 204] {
        let plan = LinearAddressPlan::from_truncated_byte_space(chips).unwrap();
        group.bench_with_input(BenchmarkId::new("chips", chips), &plan, |b, plan| {
            b.iter(|| {
                let mut sink = 0u64;
                for &idx in &indexes {
                    if let Some(addr) = plan.hardware_address(idx) {
                        sink += addr as u64;
                    }
                }
                sink
            })
        });
    }
    group.finish();
}

criterion_group!(
    benches,
    bench_dense_index,
    bench_stride_helper,
    bench_hardware_address
);
criterion_main!(benches);

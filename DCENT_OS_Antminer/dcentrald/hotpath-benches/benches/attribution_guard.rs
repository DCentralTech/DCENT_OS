//! Attribution machinery consumers: the per-chip HW-error EWMA
//! (`HwErrTracker`, shared by the FPGA step-up gate and the serial
//! attribution view), the `ChainAttributionView` aggregation helpers, and
//! `ChainFieldGuard::observe` evaluation over realistic snapshot streams.
//!
//! DESK CODE-PATH MICROBENCHMARK — no hardware-efficiency claim.
//!
//! The producer half (`Am2SerialAttribution::record_decoded` /
//! `take_window` / `Am2SerialChainStats::take_snapshot`) is private to the
//! daemon binary crate and is benched by the in-crate timed tests in
//! `dcentrald/src/s19j_hotpath_bench_tests.rs` (same lane); this file
//! benches the pub consumer surfaces here plus a snapshot-accumulation
//! stand-in that reproduces the exact allocation pattern
//! `Am2SerialChainStats::take_snapshot` performs (Vec reuse + fresh
//! attribution view per window).
//!
//! Window stream shapes (fixed seed [`Rng::DEFAULT_SEED`], 126-chip chain):
//! - `steady`    — every chip produces events, ~2% HW errors, no out-of-range
//! - `dead_chip` — 5 chips stay at zero events (guard flags them)
//! - `storm`     — 25% of decoded frames out of range (storm arm)

mod support;

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use dcentrald_asic::HwErrTracker;
use dcentrald_autotuner::{ChainAttributionView, ChainFieldGuard, ChainFieldGuardConfig,
                          ChipStatsSnapshot};
use support::Rng;

const CHIPS: usize = 126;
const EVENTS: usize = 4096;
const WINDOWS: usize = 32;

fn attribution_view(kind: &str, seed: u64) -> ChipStatsSnapshot {
    let mut rng = Rng::new(seed);
    let mut nonces = vec![0u64; CHIPS];
    let mut errors = vec![0u64; CHIPS];
    let dead: Vec<usize> = match kind {
        "dead_chip" => (0..5).map(|_| (rng.next_u64() as usize) % CHIPS).collect(),
        _ => Vec::new(),
    };
    let mut out_of_range = 0u64;
    for i in 0..EVENTS {
        let idx = (rng.next_u64() as usize) % CHIPS;
        if dead.contains(&idx) {
            continue;
        }
        if kind == "storm" && i % 4 == 0 {
            out_of_range += 1;
            continue;
        }
        if rng.next_bool() && rng.next_bool() && rng.next_bool() {
            errors[idx] += 1; // ~12.5% error rate
        } else {
            nonces[idx] += 1;
        }
    }
    ChipStatsSnapshot {
        chain_id: 0,
        measurement_epoch: 1,
        chip_nonces: vec![nonces.iter().sum()],
        chip_errors: vec![errors.iter().sum()],
        window_duration_s: 10.0,
        timestamp: std::time::Instant::now(),
        board_temp_c: Some(55.0),
        chip_hw_errors: Some(errors.clone()),
        chip_timeouts: Some(vec![0]),
        chip_duplicates: Some(vec![0]),
        current_difficulty: 256,
        chip_temps_c: Some(vec![55.0; CHIPS]),
        psu_power_w: None,
        attribution: Some(ChainAttributionView {
            addr_interval: 2,
            chip_count: CHIPS as u8,
            chip_nonces: nonces,
            chip_hw_errors: errors,
            out_of_range,
            unattributed: 0,
        }),
    }
}

fn bench_hw_err_tracker(c: &mut Criterion) {
    let mut rng = Rng::new(Rng::DEFAULT_SEED ^ 0xE_00);
    let events: Vec<(u8, bool)> = (0..EVENTS)
        .map(|_| {
            (
                (rng.next_u64() as usize % CHIPS) as u8,
                rng.next_bool() && rng.next_bool() && rng.next_bool(),
            )
        })
        .collect();
    let mut group = c.benchmark_group("attribution/hw_err_ewma");
    group.throughput(Throughput::Elements(EVENTS as u64));
    group.bench_function("record_126chips", |b| {
        b.iter_batched(
            HwErrTracker::new,
            |mut tracker| {
                let mut sink = 0u64;
                for &(chip, was_error) in &events {
                    tracker.record(chip, was_error);
                    sink += chip as u64;
                }
                sink
            },
            criterion::BatchSize::SmallInput,
        )
    });
    group.finish();
}

fn bench_guard_observe(c: &mut Criterion) {
    let mut group = c.benchmark_group("attribution/chain_field_guard");
    group.throughput(Throughput::Elements(WINDOWS as u64));
    for kind in ["steady", "dead_chip", "storm"] {
        // Same window repeated: steady-state per-window evaluation cost
        // (state accumulation is the guard's own concern; the repeated
        // window keeps the input constant across iterations).
        let snapshot = attribution_view(kind, Rng::DEFAULT_SEED ^ (0xC_0DE + kind.len() as u64));
        group.bench_function(BenchmarkId::new("observe_126chips", kind), |b| {
            b.iter_batched(
                || ChainFieldGuard::new(ChainFieldGuardConfig::default()),
                |mut guard| {
                    let mut sink = 0usize;
                    for _ in 0..WINDOWS {
                        sink += guard.observe(&snapshot).len();
                    }
                    sink
                },
                criterion::BatchSize::SmallInput,
            )
        });
    }
    group.finish();
}

/// The per-window snapshot accumulation pattern the serial path performs:
/// drain the attribution counters into a fresh `ChainAttributionView` and
/// re-bind the cleared per-chip vecs (allocation + copy cost per window).
fn bench_snapshot_accumulation(c: &mut Criterion) {
    let mut rng = Rng::new(Rng::DEFAULT_SEED ^ 0xACC);
    let mut nonces = vec![0u64; CHIPS];
    let mut errors = vec![0u64; CHIPS];
    for _ in 0..EVENTS {
        let idx = (rng.next_u64() as usize) % CHIPS;
        if rng.next_bool() && rng.next_bool() {
            errors[idx] += 1;
        } else {
            nonces[idx] += 1;
        }
    }
    let mut group = c.benchmark_group("attribution/snapshot_window");
    group.throughput(Throughput::Elements(1u64));
    group.bench_function("take_window_126chips", |b| {
        b.iter(|| {
            // Same shape as Am2SerialAttribution::take_window + the
            // snapshot vec fields take_snapshot assembles.
            let view = ChainAttributionView {
                addr_interval: 2,
                chip_count: CHIPS as u8,
                chip_nonces: std::mem::take(&mut { nonces.clone() }),
                chip_hw_errors: std::mem::take(&mut { errors.clone() }),
                out_of_range: 3,
                unattributed: 1,
            };
            let snapshot = ChipStatsSnapshot {
                chain_id: 0,
                measurement_epoch: 1,
                chip_nonces: vec![view.total_attributed()],
                chip_errors: vec![7],
                window_duration_s: 10.0,
                timestamp: std::time::Instant::now(),
                board_temp_c: None,
                chip_hw_errors: Some(vec![7]),
                chip_timeouts: Some(vec![0]),
                chip_duplicates: Some(vec![0]),
                current_difficulty: 256,
                chip_temps_c: None,
                psu_power_w: None,
                attribution: Some(view),
            };
            snapshot.attribution.as_ref().map(|v| v.total_attributed()).unwrap_or(0)
        })
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_hw_err_tracker,
    bench_guard_observe,
    bench_snapshot_accumulation
);
criterion_main!(benches);

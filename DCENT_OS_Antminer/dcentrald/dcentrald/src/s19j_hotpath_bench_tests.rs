//! Desk code-path microbenchmarks for the daemon-crate-private am2 serial
//! attribution machinery (lane `prod-ready/bench-harness-20261013`).
//!
//! These are `#[ignore]`d timed tests, NOT criterion: `Am2SerialAttribution`
//! and `Am2SerialChainStats` are private to this binary crate, which has no
//! lib target a bench harness could link. The timing loop is the same
//! fixed-seed discipline as the criterion suite in `hotpath-benches/`:
//! xorshift64* with a constant seed, fixed iteration counts, `Instant`
//! wall-clock around a release-mode loop, results printed via `--nocapture`.
//!
//! Run (the `bench_hotpaths.sh` orchestrator does exactly this):
//! ```text
//! cargo test --release -p dcentrald --bin dcentrald hotpath_bench -- --ignored --nocapture
//! ```
//!
//! DESK MEASUREMENT OF OUR CODE PATHS ONLY — no hardware-efficiency claim;
//! the J/TH axis stays operator-benched. Benchmarks are deliberately NOT in
//! the blocking battery (too slow/noisy for the commit gate); this file is
//! `#[ignore]`d so the standard `cargo test` battery never runs it.

use std::time::Instant;

use super::{reconcile_am2_broadcast_pll_target, Am2SerialAttribution, Am2SerialChainStats};

/// xorshift64* — same stream as `hotpath-benches/benches/support/mod.rs`.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        let mut s = seed ^ 0x9E37_79B9_7F4A_7C15;
        if s == 0 {
            s = 0x9E37_79B9_7F4A_7C15;
        }
        Self(s)
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn next_u8(&mut self) -> u8 {
        (self.next_u64() >> 56) as u8
    }
    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }
}

const SEED: u64 = 0x00BE_4DC0_C0DE_0001;
const EVENTS: usize = 65_536;
const REPS: usize = 21; // timing reps: report median + min/max spread

fn report(name: &str, muts: Vec<f64>, ops_per_rep: f64) -> (f64, f64) {
    let mut sorted = muts;
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median = sorted[sorted.len() / 2];
    let min = sorted[0];
    let max = sorted[sorted.len() - 1];
    let ns_per_op = median / ops_per_rep * 1e6; // median is ms/op count total in ms
    println!(
        "[hotpath-bench] {name}: median {ns_per_op:.2} ns/op \
         (rep spread {min:.3}..{max:.3} ms over {ops_per_rep:.0} ops, {} reps)",
        sorted.len()
    );
    (ns_per_op, (max - min) / median)
}

/// `record_decoded` on a configured 126-chip view: the per-decoded-nonce
/// cost of the runtime-interval division + binning + shared EWMA record.
#[test]
#[ignore = "desk code-path microbenchmark — run via bench_hotpaths.sh, not the blocking battery"]
fn hotpath_bench_attribution_record_126() {
    let mut rng = Rng::new(SEED ^ 1);
    let events: Vec<(u8, bool)> = (0..EVENTS)
        .map(|_| {
            // On-ladder raw addresses (stride 2) with occasional garbage.
            let addr = if rng.next_u8() % 8 == 0 {
                rng.next_u8() // ~12% off-ladder/out-of-range
            } else {
                (rng.next_u8() & 0x7E) * 2 // even, in 0..=252
            };
            (addr, rng.next_bool() && rng.next_bool() && rng.next_bool())
        })
        .collect();

    let mut per_op = Vec::with_capacity(REPS);
    for _ in 0..REPS {
        let mut attr = Am2SerialAttribution::new(126);
        let t0 = Instant::now();
        for &(addr, valid) in &events {
            std::hint::black_box(attr.record_decoded(std::hint::black_box(addr), 0, valid));
        }
        per_op.push(t0.elapsed().as_secs_f64() * 1e3);
        std::hint::black_box(&attr);
    }
    let (ns, spread) = report("attribution/record_decoded_126chips", per_op, EVENTS as f64);
    assert!(ns < 500.0, "record_decoded contract: < 500 ns/op, got {ns}");
    let _ = spread;
}

/// WP-38 (G10): verify the hybrid broadcast-PLL chain-wide bound keeps
/// unknown-rail chip suggestions monotonically bounded without raising.
#[test]
fn wp38_hybrid_broadcast_bound_never_raises_above_lowest_chip() {
    let bound = reconcile_am2_broadcast_pll_target(&[470, 420, 520], Some(445))
        .expect("conservative chain bound");
    assert_eq!(bound, 420);
    // Re-evaluating with a later higher suggestion cannot raise above the bound.
    let later = reconcile_am2_broadcast_pll_target(&[545], Some(bound))
        .expect("monotone bound");
    assert!(later <= bound);
}

/// Same stream against an interval-1 hydro population (180 chips): the
/// division degenerates to identity binning — the 2026-10-12 threading fix
/// made this population decode at all.
#[test]
#[ignore = "desk code-path microbenchmark — run via bench_hotpaths.sh, not the blocking battery"]
fn hotpath_bench_attribution_record_180_interval1() {
    let mut rng = Rng::new(SEED ^ 2);
    let events: Vec<(u8, bool)> = (0..EVENTS)
        .map(|_| (rng.next_u8(), rng.next_bool()))
        .collect();
    let mut per_op = Vec::with_capacity(REPS);
    for _ in 0..REPS {
        let mut attr = Am2SerialAttribution::new(180);
        let t0 = Instant::now();
        for &(addr, valid) in &events {
            std::hint::black_box(attr.record_decoded(std::hint::black_box(addr), 0, valid));
        }
        per_op.push(t0.elapsed().as_secs_f64() * 1e3);
    }
    let (ns, _) = report("attribution/record_decoded_180chips_interval1", per_op, EVENTS as f64);
    assert!(ns < 500.0, "record_decoded contract: < 500 ns/op, got {ns}");
}

/// Unconfigured view (chip_count 0): every event takes the fail-safe
/// `unattributed` branch.
#[test]
#[ignore = "desk code-path microbenchmark — run via bench_hotpaths.sh, not the blocking battery"]
fn hotpath_bench_attribution_record_unconfigured() {
    let mut rng = Rng::new(SEED ^ 3);
    let events: Vec<(u8, bool)> = (0..EVENTS).map(|_| (rng.next_u8(), rng.next_bool())).collect();
    let mut per_op = Vec::with_capacity(REPS);
    for _ in 0..REPS {
        let mut attr = Am2SerialAttribution::default();
        let t0 = Instant::now();
        for &(addr, valid) in &events {
            std::hint::black_box(attr.record_decoded(std::hint::black_box(addr), 0, valid));
        }
        per_op.push(t0.elapsed().as_secs_f64() * 1e3);
        assert_eq!(attr.unattributed_count(), EVENTS as u64);
    }
    let (ns, _) = report("attribution/record_decoded_unconfigured", per_op, EVENTS as f64);
    assert!(ns < 500.0, "record_decoded contract: < 500 ns/op, got {ns}");
}

/// `take_window` drain + re-bind (per-tuner-window cost) and the full
/// `Am2SerialChainStats::take_snapshot` accumulation it feeds.
#[test]
#[ignore = "desk code-path microbenchmark — run via bench_hotpaths.sh, not the blocking battery"]
fn hotpath_bench_attribution_drain_and_snapshot() {
    const WINDOWS: usize = 2048;
    let mut rng = Rng::new(SEED ^ 4);
    let mut per_op_drain = Vec::with_capacity(REPS);
    let mut per_op_snapshot = Vec::with_capacity(REPS);

    for _ in 0..REPS {
        let mut stats = Am2SerialChainStats::new(0);
        stats.configure_attribution(126);
        // Load one realistic window of events first (outside the timer).
        for _ in 0..4096 {
            let addr = (rng.next_u8() & 0x7E) * 2;
            let valid = !(rng.next_bool() && rng.next_bool() && rng.next_bool());
            stats.record_attributed(addr, 0, valid);
            if valid {
                stats.record_nonce();
            } else {
                stats.record_error();
            }
        }
        let mut attr = Am2SerialAttribution::new(126);
        for _ in 0..4096 {
            let addr = (rng.next_u8() & 0x7E) * 2;
            let _ = attr.record_decoded(addr, 0, rng.next_bool());
        }
        let t0 = Instant::now();
        for _ in 0..WINDOWS {
            std::hint::black_box(attr.take_window());
        }
        per_op_drain.push(t0.elapsed().as_secs_f64() * 1e3);

        let t1 = Instant::now();
        for _ in 0..WINDOWS {
            std::hint::black_box(stats.take_snapshot(None));
        }
        per_op_snapshot.push(t1.elapsed().as_secs_f64() * 1e3);
    }
    let (ns, _) = report("attribution/take_window_126chips", per_op_drain, WINDOWS as f64);
    assert!(ns < 10_000.0, "take_window contract: < 10 us/op, got {ns}");
    let (ns, _) = report("attribution/take_snapshot_126chips", per_op_snapshot, WINDOWS as f64);
    assert!(ns < 25_000.0, "take_snapshot contract: < 25 us/op, got {ns}");
}

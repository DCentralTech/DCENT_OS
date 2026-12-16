//! Desk code-path microbenchmark for the work-dispatcher normalize path
//! (lane `prod-ready/bench-harness-20261013`).
//!
//! `WorkDispatcher::normalize_tracker_chip_index` is private to this
//! binary crate, so — like `s19j_hotpath_bench_tests.rs` — it is benched
//! by an `#[ignore]`d timed test instead of criterion. Same fixed-seed
//! xorshift64* discipline; run via:
//!
//! ```text
//! cargo test --release -p dcentrald --bin dcentrald hotpath_bench -- --ignored --nocapture
//! ```
//!
//! DESK MEASUREMENT OF OUR CODE PATHS ONLY — no hardware-efficiency claim.
//! NOT part of the blocking battery.

use std::time::Instant;

use dcentrald_api_types::asic_command::LinearAddressPlan;

use super::WorkDispatcher;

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
}

const SEED: u64 = 0x00BE_4DC0_C0DE_0001;
const CALLS: usize = 65_536;
const REPS: usize = 21;

fn report(name: &str, muts: Vec<f64>, ops: f64) -> f64 {
    let mut sorted = muts;
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median = sorted[sorted.len() / 2];
    let ns = median / ops * 1e6; // median is total ms; result is ns/op
    println!(
        "[hotpath-bench] {name}: median {ns:.3} ns/op (rep spread {:.3}..{:.3} ms, {} reps)",
        sorted[0],
        sorted[sorted.len() - 1],
        sorted.len()
    );
    ns
}

/// The strided-division arm (`0x1397 | 0x1398 | 0x1362 | 0x1366 | 0x1368`)
/// across the live populations — the path every decoded FPGA nonce takes
/// before landing in a tracker bin. Raw addresses: 3/4 on-ladder, 1/4 odd.
#[test]
#[ignore = "desk code-path microbenchmark — run via bench_hotpaths.sh, not the blocking battery"]
fn hotpath_bench_normalize_strided_populations() {
    let mut rng = Rng::new(SEED ^ 0xD_15);
    let raws: Vec<u8> = (0..CALLS)
        .map(|i| if i % 4 == 3 { rng.next_u8() | 0x01 } else { rng.next_u8() & 0xFE })
        .collect();

    for (chip_id, chips) in [
        (0x1362u16, 126u8), // BM1362 family default
        (0x1362, 88),       // S19j Pro 2-domain
        (0x1362, 180),      // hydro interval-1
        (0x1366, 110),      // BM1366 XP-class ladder
        (0x1366, 204),      // hydro fleet row
        (0x1397, 63),       // S9-class strided arm
    ] {
        let plan = LinearAddressPlan::from_truncated_byte_space(u16::from(chips))
            .unwrap_or_else(|e| panic!("plan for {chips} chips: {e:?}"));
        let mut per_rep = Vec::with_capacity(REPS);
        for _ in 0..REPS {
            let t0 = Instant::now();
            let mut sink = 0u64;
            for &raw in &raws {
                if let Some(idx) = WorkDispatcher::normalize_tracker_chip_index(
                    std::hint::black_box(chip_id),
                    std::hint::black_box(chips),
                    Some(plan),
                    std::hint::black_box(raw),
                ) {
                    sink += u64::from(idx);
                }
            }
            std::hint::black_box(sink);
            per_rep.push(t0.elapsed().as_secs_f64() * 1e3);
        }
        let name = format!("dispatcher/normalize_0x{chip_id:04x}_{chips}chips");
        let ns = report(&name, per_rep, CALLS as f64);
        assert!(ns < 100.0, "normalize contract: < 100 ns/op, got {ns}");
    }
}

/// The counter arms: BM1370 (constant `None`-ish witness path) and BM1387
/// (raw passthrough) — the cheap arms the mixed-fleet dispatcher hits.
#[test]
#[ignore = "desk code-path microbenchmark — run via bench_hotpaths.sh, not the blocking battery"]
fn hotpath_bench_normalize_counter_arms() {
    let mut rng = Rng::new(SEED ^ 0xC_0DE);
    let raws: Vec<u8> = (0..CALLS).map(|_| rng.next_u8()).collect();
    let plan = LinearAddressPlan::from_truncated_byte_space(65).unwrap();

    let mut per_rep_1370 = Vec::with_capacity(REPS);
    let mut per_rep_1387 = Vec::with_capacity(REPS);
    for _ in 0..REPS {
        let t0 = Instant::now();
        let mut sink = 0u64;
        for &raw in &raws {
            if let Some(idx) = WorkDispatcher::normalize_tracker_chip_index(
                std::hint::black_box(0x1370),
                std::hint::black_box(65),
                Some(plan),
                std::hint::black_box(raw),
            ) {
                sink += u64::from(idx);
            }
        }
        std::hint::black_box(sink);
        per_rep_1370.push(t0.elapsed().as_secs_f64() * 1e3);

        let t1 = Instant::now();
        let mut sink = 0u64;
        for &raw in &raws {
            if let Some(idx) = WorkDispatcher::normalize_tracker_chip_index(
                std::hint::black_box(0x1387),
                std::hint::black_box(63),
                None,
                std::hint::black_box(raw),
            ) {
                sink += u64::from(idx);
            }
        }
        std::hint::black_box(sink);
        per_rep_1387.push(t1.elapsed().as_secs_f64() * 1e3);
    }
    let ns = report("dispatcher/normalize_0x1370_counter_arm", per_rep_1370, CALLS as f64);
    assert!(ns < 100.0, "normalize contract: < 100 ns/op, got {ns}");
    let ns = report("dispatcher/normalize_0x1387_passthrough", per_rep_1387, CALLS as f64);
    assert!(ns < 100.0, "normalize contract: < 100 ns/op, got {ns}");
}

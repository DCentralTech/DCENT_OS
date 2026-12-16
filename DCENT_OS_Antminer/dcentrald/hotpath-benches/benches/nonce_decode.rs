//! Nonce decode paths: BM1362/BM1366/BM1370 FPGA FIFO `decode_nonce` and
//! the am2 serial 11-byte frame parser.
//!
//! DESK CODE-PATH MICROBENCHMARK — measures our decode arithmetic on the
//! host CPU only; no hardware-efficiency claim.
//!
//! Inputs: xorshift64* seed [`Rng::DEFAULT_SEED`], 4096 pre-generated
//! word-pairs (the same buffer for every iteration so the measured work is
//! the decode, not the generator). "valid-shape" inputs constrain the nonce
//! to plausible wire values (chip address bits [24:17] kept, high core bits
//! set) so branch behavior matches production traffic; "arbitrary" inputs
//! exercise the garbage-frame path (drivers are panic-free per their
//! proptest pins).

mod support;

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use dcentrald_asic::drivers::{bm1362::Bm1362Driver, bm1366::Bm1366Driver, bm1370::Bm1370Driver,
                              ChipDriver};
use support::Rng;

const FRAMES: usize = 4096;

/// FPGA FIFO word pairs as production would feed them.
fn gen_pairs(valid_shape: bool) -> Vec<[u32; 2]> {
    let mut rng = Rng::new(Rng::DEFAULT_SEED ^ if valid_shape { 1 } else { 2 });
    (0..FRAMES)
        .map(|i| {
            let nonce = if valid_shape {
                // Bits [31:25] core, [24:17] chip address, [16:0] nonce
                // sweep: keep the family shape, randomize within it.
                (rng.next_u32() & 0xFE00_0000) | ((rng.next_u32() as u32) & 0x01FF_FFFF)
            } else {
                rng.next_u32()
            };
            let w1 = if valid_shape {
                // extended work id in [8:24), solution index low byte.
                ((i as u32 & 0xFFFF) << 8) | (rng.next_u8() as u32)
            } else {
                rng.next_u32()
            };
            [nonce, w1]
        })
        .collect()
}

fn bench_one_driver<D: ChipDriver>(
    c: &mut Criterion,
    driver_name: &str,
    driver: &D,
) {
    for (shape, pairs) in [("valid_shape", gen_pairs(true)), ("arbitrary", gen_pairs(false))] {
        let mut group = c.benchmark_group("nonce_decode/fpga");
        group.throughput(Throughput::Elements(FRAMES as u64));
        group.bench_with_input(
            BenchmarkId::new(driver_name, shape),
            &pairs,
            |b, pairs| {
                b.iter(|| {
                    let mut sink = 0u64;
                    for raw in pairs {
                        let nr = driver
                            .decode_nonce(raw)
                            .expect("decode is total over word pairs");
                        sink = sink.wrapping_add(nr.nonce as u64 + nr.chip_index as u64);
                    }
                    sink
                })
            },
        );
        group.finish();
    }
}

fn bench_decode_nonce(c: &mut Criterion) {
    bench_one_driver(c, "bm1362", &Bm1362Driver::new());
    bench_one_driver(c, "bm1366", &Bm1366Driver::new());
    bench_one_driver(c, "bm1370", &Bm1370Driver::new());
}

/// am2 serial path: 11-byte frame parse (preamble + body + flags).
fn bench_serial_parse(c: &mut Criterion) {
    use dcentrald_asic::bm1362::uart_transport::parse_bm1362_serial_nonce;

    let mut rng = Rng::new(Rng::DEFAULT_SEED ^ 0x5EED);
    let valid: Vec<[u8; 11]> = (0..FRAMES)
        .map(|i| {
            let mut f = [0u8; 11];
            f[0] = 0xAA;
            f[1] = 0x55;
            f[2..6].copy_from_slice(&rng.next_u32().to_le_bytes());
            f[6] = rng.next_u8(); // midstate idx
            f[7] = ((rng.next_u8() << 1) & 0xF0) | (rng.next_u8() & 0x0F);
            f[8..10].copy_from_slice(&rng.next_u32().to_be_bytes()[..2]);
            f[10] = if i % 4 == 0 { 0x00 } else { 0x80 }; // 3/4 job responses
            f
        })
        .collect();
    let mut bad_preamble = valid.clone();
    for (i, f) in bad_preamble.iter_mut().enumerate() {
        if i % 2 == 0 {
            f[0] = 0x55; // not 0xAA
        }
    }

    let mut group = c.benchmark_group("nonce_decode/serial11");
    group.throughput(Throughput::Elements(FRAMES as u64));
    group.bench_function("valid_frames", |b| {
        b.iter(|| {
            let mut sink = 0u64;
            for f in &valid {
                if let Some(nr) = parse_bm1362_serial_nonce(f) {
                    sink += nr.chip_addr as u64 + nr.attribution_word() as u64;
                }
            }
            sink
        })
    });
    group.bench_function("mixed_bad_preamble", |b| {
        b.iter(|| {
            let mut sink = 0u64;
            for f in &bad_preamble {
                if let Some(nr) = parse_bm1362_serial_nonce(f) {
                    sink += nr.chip_addr as u64;
                }
            }
            sink
        })
    });
    group.finish();
}

criterion_group!(benches, bench_decode_nonce, bench_serial_parse);
criterion_main!(benches);

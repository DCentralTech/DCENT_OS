//! Shared deterministic input stream for the hot-path benches.
//!
//! xorshift64* with the fixed seed below; every bench documents any
//! additional constants inline. No `rand` dependency: the stream is ~10
//! lines, auditable, and byte-stable across hosts and releases.

/// Deterministic u64 stream (xorshift64*, seed 0x00BENCH_DCEN_0001).
pub struct Rng(u64);

impl Rng {
    pub const DEFAULT_SEED: u64 = 0x00BE_4DC0_C0DE_0001;

    pub fn new(seed: u64) -> Self {
        // xorshift64* state must be non-zero; fold the seed once.
        let mut s = seed ^ 0x9E37_79B9_7F4A_7C15;
        if s == 0 {
            s = 0x9E37_79B9_7F4A_7C15;
        }
        Self(s)
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    pub fn next_u8(&mut self) -> u8 {
        (self.next_u64() >> 56) as u8
    }

    pub fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }
}

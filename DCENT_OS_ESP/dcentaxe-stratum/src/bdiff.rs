//! Bitcoin pool targets. The binary64 difficulty is divided exactly, including
//! its fractional mantissa. All bytes are big-endian as in the share checker.
pub fn meets_target(hash_be: &[u8; 32], target_be: &[u8; 32]) -> bool {
    hash_be <= target_be
}

pub fn target(difficulty: f64) -> [u8; 32] {
    let mut target = [0; 32];
    if !difficulty.is_finite() || difficulty <= 0.0 {
        return target;
    }
    let bits = difficulty.max(1.0).to_bits();
    let exponent = ((bits >> 52) & 0x7ff) as i32 - 1023;
    // floor((0xffff << 208) / (mantissa * 2^(exponent-52))).
    // For exponents >=224 the quotient is strictly less than one.
    if exponent >= 224 {
        return target;
    }
    let mantissa = (1_u64 << 52) | (bits & ((1_u64 << 52) - 1));
    let shift = (260 - exponent) as usize;
    let mut remainder = 0_u64;
    for pos in (0..shift + 16).rev() {
        remainder = (remainder << 1) | u64::from(pos >= shift);
        if remainder >= mantissa {
            remainder -= mantissa;
            target[31 - pos / 8] |= 1 << (pos % 8);
        }
    }
    target
}

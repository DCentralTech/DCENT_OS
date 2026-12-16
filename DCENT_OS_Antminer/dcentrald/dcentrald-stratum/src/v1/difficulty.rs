//! Difficulty target conversions for Stratum V1.
//!
//! Stratum pools communicate difficulty as a floating-point number.
//! Internally, difficulty maps to a 256-bit target value. A share is valid
//! if SHA256d(block_header) <= target.
//!
//! There are TWO different "difficulty 1" definitions in Bitcoin:
//!
//!   1. **bdiff** (block difficulty): used in Bitcoin Core and the nbits field.
//!      bdiff_1_target = 0x00000000FFFF0000...00 (only 16 significant bits)
//!
//!   2. **pdiff** (pool difficulty): historical Stratum V1 difficulty-1 basis.
//!      pdiff_1_target = 0x00000000FFFFFFFF...FF (full 224 bits of precision)
//!
//! Shipped DCENT_OS firmware Stratum V1 routes use **bdiff** (`bdiff_1_target`
//! = `0xFFFF * 2^208`, D13 / WP-22) via [`bdiff_difficulty_to_target_with_policy`]
//! and [`difficulty_to_target_for_basis`], so hashes in the pdiff-only band
//! `(BDIFF1_TARGET, PDIFF1_TARGET]` are rejected locally instead of being
//! submitted to bdiff pools as guaranteed low-difficulty rejects. The historical
//! pdiff helpers ([`difficulty_to_target`], [`difficulty_to_target_with_policy`])
//! are preserved verbatim for backward compatibility and oracle vectors.
//!
//! Conversions:
//!   - bdiff difficulty 1 corresponds to `BDIFF1_TARGET` (`0xFFFF * 2^208`)
//!   - pdiff difficulty 1 corresponds to `PDIFF1_TARGET` (`2^224 - 1`)
//!   - target = floor(basis_1_target / difficulty)
//!   - Higher difficulty = lower (harder) target

/// The "pool difficulty 1" target as a 256-bit big-endian number.
///
/// pdiff_1 = 0x00000000FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF
///         = 2^224 - 1
///
/// This differs from bdiff_1 (0x00000000FFFF0000...00) used in Bitcoin Core.
/// All Stratum pools use pdiff.
pub const PDIFF1_TARGET: [u8; 32] = [
    0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
];

/// The bdiff "difficulty 1" target (`0xFFFF * 2^208`, used for Bitcoin Core
/// nbits and shipped DCENT_OS Stratum V1 share admission under D13 / WP-22).
///
/// bdiff_1 = 0x00000000FFFF0000000000000000000000000000000000000000000000000000
pub const BDIFF1_TARGET: [u8; 32] = [
    0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Difficulty-1 target basis for Stratum V1 share admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DifficultyTargetBasis {
    /// Historical pool-difficulty-1 basis (`2^224 - 1`).
    Pdiff1,
    /// Block-difficulty-1 basis (`0xFFFF * 2^208`, D13 / WP-22 firmware default).
    Bdiff1,
}

/// Convert a pool difficulty to a 256-bit share target under the exact
/// `BDIFF1_TARGET` (`0xFFFF * 2^208`) basis with the default sub-1.0 clamp.
pub fn bdiff_difficulty_to_target(difficulty: f64) -> [u8; 32] {
    bdiff_difficulty_to_target_with_policy(difficulty, false)
}

/// Policy variant of [`bdiff_difficulty_to_target`].
///
/// Computes `floor((0xFFFF * 2^208) / difficulty)` in exact integer arithmetic
/// against the exact binary rational represented by the IEEE-754 `f64` input.
/// Preserves finiteness fail-closed (`[0; 32]`), finite non-positive accept-all
/// sentinel (`[0xFF; 32]`), and the default sub-1.0 clamp (`BDIFF1_TARGET`)
/// versus `honor_fractional_difficulty = true` widening (saturating to
/// `[0xFF; 32]` once the exact quotient reaches `2^256`).
pub fn bdiff_difficulty_to_target_with_policy(
    difficulty: f64,
    honor_fractional_difficulty: bool,
) -> [u8; 32] {
    if !difficulty.is_finite() {
        return [0u8; 32];
    }

    if difficulty <= 0.0 {
        return [0xFF; 32];
    }

    if difficulty <= 1.0 {
        if honor_fractional_difficulty && difficulty < 1.0 {
            return divide_bdiff1_by_f64_exact(difficulty);
        }
        return BDIFF1_TARGET;
    }

    divide_bdiff1_by_f64_exact(difficulty)
}

/// Basis-aware difficulty-to-target conversion.
pub fn difficulty_to_target_for_basis(
    difficulty: f64,
    honor_fractional_difficulty: bool,
    basis: DifficultyTargetBasis,
) -> [u8; 32] {
    match basis {
        DifficultyTargetBasis::Pdiff1 => {
            difficulty_to_target_with_policy(difficulty, honor_fractional_difficulty)
        }
        DifficultyTargetBasis::Bdiff1 => {
            bdiff_difficulty_to_target_with_policy(difficulty, honor_fractional_difficulty)
        }
    }
}

/// Exact `floor((0xFFFF * 2^208) / difficulty)` for any finite positive `f64`.
///
/// Every normal positive `f64` equals `mantissa * 2^(ieee_exp - 52)` with
/// `mantissa` in `[2^52, 2^53)`, so:
///
///   (0xFFFF * 2^208) / difficulty = (0xFFFF * 2^(260 - ieee_exp)) / mantissa.
///
/// Using a 10-word (320-bit) big-endian numerator and `u128` schoolbook
/// remainders computes the exact floor across the entire positive range:
/// integer, fractional (e.g. `683.515`), `> 2^32`, and sub-unit difficulties.
fn divide_bdiff1_by_f64_exact(difficulty: f64) -> [u8; 32] {
    debug_assert!(difficulty.is_finite() && difficulty > 0.0);

    let bits = difficulty.to_bits();
    let biased_exp = ((bits >> 52) & 0x7FF) as i32;
    if biased_exp == 0 {
        // Subnormal positive f64 (< 2^-1022): quotient vastly exceeds 2^256.
        return [0xFF; 32];
    }
    let ieee_exp = biased_exp - 1023;
    let mantissa = (bits & 0x000F_FFFF_FFFF_FFFF) | 0x0010_0000_0000_0000;

    // For ieee_exp >= 224, difficulty >= 2^224 > 0xFFFF * 2^208, so floor == 0.
    if ieee_exp >= 224 {
        return [0u8; 32];
    }
    // For ieee_exp <= -34, k = 260 - ieee_exp >= 294, so
    // (0xFFFF * 2^294) / (2^53 - 1) > 2^256 (provably saturates).
    if ieee_exp <= -34 {
        return [0xFF; 32];
    }

    // -33 <= ieee_exp <= 223 => k in 37..=293.
    let k = (260 - ieee_exp) as usize;
    let word_from_lsb = k / 32;
    let bit_shift = k % 32;
    let dst = 9 - word_from_lsb;
    let mut words = [0u32; 10];
    let shifted = 0xFFFFu64 << bit_shift;
    words[dst] = (shifted & 0xFFFF_FFFF) as u32;
    let high = (shifted >> 32) as u32;
    if high != 0 && dst > 0 {
        words[dst - 1] = high;
    }

    let mut remainder: u128 = 0;
    let mut result = [0u32; 10];
    let divisor = mantissa as u128;
    for i in 0..10 {
        let dividend = (remainder << 32) | (words[i] as u128);
        result[i] = (dividend / divisor) as u32;
        remainder = dividend % divisor;
    }

    if result[0] != 0 || result[1] != 0 {
        return [0xFF; 32];
    }

    let mut target = [0u8; 32];
    for i in 0..8 {
        target[i * 4..(i + 1) * 4].copy_from_slice(&result[i + 2].to_be_bytes());
    }
    target
}

/// Convert a pool difficulty (pdiff) to a 256-bit share target.
///
/// target = pdiff_1_target / difficulty
///        = (2^224 - 1) / difficulty
///
/// Returns a 32-byte big-endian target. A share is valid if its hash
/// (treated as a big-endian 256-bit number) is less than or equal to this target.
///
/// Integer difficulties use exact long division — exact across the ENTIRE
/// u64 divisor range since the 2026-10-14 >2^32 truncation fix (see
/// [`divide_pdiff1_by_u64`]). Fractional difficulties use
/// f64 placement of target = 2^224 / difficulty, preserving Stratum pools that
/// send values such as 1.5 instead of truncating them to 1.
///
/// **Sub-1.0 clamp (default, frozen):** a difficulty in (0, 1] clamps to
/// `PDIFF1_TARGET` — difficulty 1.0 is the widest share target this function
/// will ever produce.
/// for the history and the opt-out (`difficulty_to_target_with_policy` with
/// `honor_fractional_difficulty = true`, wired to
/// `[pool].honor_fractional_difficulty` in `dcentrald.toml`).
pub fn difficulty_to_target(difficulty: f64) -> [u8; 32] {
    difficulty_to_target_with_policy(difficulty, false)
}

/// Policy variant of [`difficulty_to_target`].
///
/// `honor_fractional_difficulty = false` (the shipped default) is
/// **byte-identical** to [`difficulty_to_target`] for every input — the
/// sub-1.0 clamp stays in force and today's wire behavior is frozen.
///
/// `honor_fractional_difficulty = true` additionally honors a pool difficulty
/// in the open interval (0, 1): the target becomes the TRUE fractional target
/// `floor(pdiff_1_target / difficulty)` — a 256-bit value WIDER than pdiff_1,
/// computed with exact integer arithmetic in [`sub_unit_difficulty_to_target`].
/// This is spec-correct Stratum V1 (target = pool-difficulty-1 / difficulty
/// holds for any positive difficulty; solo/lottery pools such as public-pool.io
/// genuinely send 0.1-class share difficulties to low-hashrate miners).
/// `difficulty == 1.0` still yields exactly `PDIFF1_TARGET` in both modes, and
/// every other branch (finiteness fail-closed, non-positive accept-all
/// sentinel, integer/fractional paths above 1.0) is unchanged.
pub fn difficulty_to_target_with_policy(
    difficulty: f64,
    honor_fractional_difficulty: bool,
) -> [u8; 32] {
    // Finiteness FIRST: NaN and BOTH infinities are malformed pool input and
    // must fail closed. NEG_INFINITY is numerically <= 0.0, so if the accept-all
    // branch ran first it would treat -inf as "accept everything" (fail-OPEN —
    // every nonce would validate as a share). Order matters: check is_finite()
    // before the <= 0.0 "easiest" sentinel.
    if !difficulty.is_finite() {
        return [0u8; 32]; // Fail closed for NaN / ±Infinity from malformed pool input
    }

    if difficulty <= 0.0 {
        return [0xFF; 32]; // Accept everything (finite non-positive = "easiest" sentinel)
    }

    if difficulty <= 1.0 {
        // Default: the frozen sub-1.0 clamp (0 < d <= 1 -> pdiff_1 target).
        // Honoring mode: only a STRICTLY sub-1.0 difficulty widens the target;
        // d == 1.0 stays exactly pdiff_1 so the two modes agree at the seam.
        if honor_fractional_difficulty && difficulty < 1.0 {
            return sub_unit_difficulty_to_target(difficulty);
        }
        return PDIFF1_TARGET;
    }

    if difficulty.fract() != 0.0 || difficulty > u64::MAX as f64 {
        return fractional_difficulty_to_target(difficulty);
    }

    divide_pdiff1_by_u64(difficulty as u64)
}

/// Exact fractional target for a sub-1.0 pool difficulty (honoring mode only).
///
/// target = floor(pdiff_1_target / difficulty), which for 0 < difficulty < 1
/// is WIDER than pdiff_1 and may reach 2^256. The f64 difficulty decomposes
/// EXACTLY as `difficulty = mantissa * 2^(ieee_exp - 52)` with a 53-bit
/// integer mantissa, so
///
///   pdiff_1 / difficulty = pdiff_1 * 2^(52 - ieee_exp) / mantissa
///
/// is computed with the same schoolbook long division as
/// [`divide_pdiff1_by_u64`] (a u64 divisor), extended to a 10-word (320-bit)
/// numerator because the shift can add up to 84 bits on top of pdiff_1's 224.
/// The result is exact for the exact f64 the pool sent — no f64 rounding of
/// the target itself (unlike the >1.0 fractional path, which places a 53-bit
/// mantissa; the default >1.0 behavior is frozen there).
///
/// **Saturation:** for `difficulty < pdiff_1 / 2^256` (~2^-32) the true target
/// does not fit in 256 bits — every possible SHA-256d hash meets it — so the
/// target saturates to the all-`0xFF` accept-everything sentinel. The shift
/// cutoff is exact: `52 - ieee_exp >= 85` provably saturates (quotient > 2^256
/// for every mantissa in [2^52, 2^53)), and `<= 84` provably never does
/// (quotient <= 2^256 - 2^52), so the 10-word numerator is always sufficient.
fn sub_unit_difficulty_to_target(difficulty: f64) -> [u8; 32] {
    debug_assert!((0.0..1.0).contains(&difficulty));

    let bits = difficulty.to_bits();
    let ieee_exp = ((bits >> 52) & 0x7FF) as i32 - 1023;
    let mantissa = (bits & 0x000F_FFFF_FFFF_FFFF) | 0x0010_0000_0000_0000;

    // difficulty = mantissa * 2^(ieee_exp - 52)  =>  1/difficulty = 2^shift / mantissa
    // (shift >= 53 for every difficulty < 1.0, so the multiply is always a
    // left-shift of pdiff_1, never a right-shift.)
    let shift = 52 - ieee_exp;

    if shift >= 85 {
        return [0xFF; 32]; // true target >= 2^256: every possible hash meets it
    }

    // numerator = pdiff_1 << shift as big-endian u32 words (10 words cover
    // 224 + 84 bits). Word placement: pdiff word i (bits 32(i-1)..32i-1 of
    // pdiff_1, i = 1..=7) lands, after the shift, at 10-word-array index
    // 10 - i - word_shift (the high half of the shifted pair going one index
    // LOWER — both arrays are big-endian MSD-first but different lengths).
    // 10 - 7 - 2 = 1 >= 1, so every index stays in range by the shift <= 84
    // cutoff.
    let pdiff_words: [u32; 8] = [
        0x0000_0000,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
    ];
    let word_shift = (shift / 32) as usize;
    let bit_shift = shift % 32;
    let mut words = [0u32; 10];
    for i in 1..8 {
        let v = (pdiff_words[i] as u64) << bit_shift;
        let dst = 10 - i - word_shift;
        words[dst] |= v as u32;
        if bit_shift > 0 {
            words[dst - 1] |= (v >> 32) as u32;
        }
    }

    // Schoolbook long division of the 10-word numerator by the u64 mantissa.
    // u128 intermediates: the running remainder is < mantissa < 2^53, so
    // (remainder << 32) | word < 2^85 — the same u128-intermediate fix that
    // made `divide_pdiff1_by_u64` exact for divisors > 2^32 (2026-10-14);
    // this fresh path never had that bound.
    let mut remainder: u128 = 0;
    let mut result = [0u32; 10];
    for i in 0..10 {
        let dividend = (remainder << 32) | words[i] as u128;
        result[i] = (dividend / mantissa as u128) as u32;
        remainder = dividend % mantissa as u128;
    }
    // At shift <= 84 the quotient is < 2^256 by construction, so the two most
    // significant words must be zero (pinned by test; debug_assert would also
    // fire in test builds).
    debug_assert_eq!(result[0], 0, "sub-1.0 quotient exceeded 256 bits");
    debug_assert_eq!(result[1], 0, "sub-1.0 quotient exceeded 256 bits");

    let mut target = [0u8; 32];
    for i in 0..8 {
        target[i * 4..(i + 1) * 4].copy_from_slice(&result[i + 2].to_be_bytes());
    }
    target
}

/// Exact for the FULL u64 divisor range (fixed 2026-10-14, wave-12 DIFF-U32
/// lane — decision note below). Divides pdiff_1 = 2^224 - 1 by `d` using
/// schoolbook long division over 32-bit digits with **u128 intermediates**
/// (the same machinery as [`sub_unit_difficulty_to_target`]; no bignum
/// dependency needed).
///
/// **The >2^32 truncation bug and its resolution (frozen-behavior decision,
/// 2026-10-14).** Through wave 11 this function kept the running remainder
/// in a u64 and formed each digit's dividend as `remainder << 32`. The
/// remainder is always < d, so once the divisor exceeded 2^32 the remainder
/// could reach 2^32 or more, and the u64 shift **silently dropped those
/// high bits** — every following quotient word was corrupted and integer
/// difficulties above 2^32 (~4.3e9) produced approximately-correct but
/// wrong targets (repeating-word artifacts such as the `7fffffff`-period
/// target at difficulty 2^33 instead of the exact `2^191 - 1`). The error
/// direction was always TIGHTER-than-exact (fail-closed: locally rejected
/// genuine shares, never accepted invalid ones), and real single-miner
/// vardiff stays far below 2^32 — which is why it could ride as a
/// documented adjacent finding until now.
///
/// Decision verdict: **pure-correctness bug — fixed outright, NO feature
/// flag.** For every divisor d <= 2^32 the running remainder is provably
/// <= 2^32 - 1, so the old u64 shift NEVER wrapped; the u128 version
/// executes the identical digit sequence and is therefore **byte-identical
/// for every difficulty <= 2^32** (boundary-provable; pinned by the frozen
/// `<= 2^32` snapshots and the untouched pre-fix goldens in the test
/// module). Only the >2^32 zone changes, from wrong bytes to exact
/// `floor((2^224 - 1) / d)` bytes. That meets the wave-12 bar for pure
/// correctness — contrast the sub-1.0 clamp, which DID change <= 1.0
/// behavior and therefore shipped behind the default-off
/// `honor_fractional_difficulty` flag (2026-10-13 decision memo).
///
/// Known adjacent quirk (unchanged, documented): the routing condition in
/// [`difficulty_to_target_with_policy`] sends integer-valued f64s up to
/// `u64::MAX as f64` here; d == 2^64 exactly saturates the `as u64` cast
/// to u64::MAX = 2^64 - 1, a ~2^-64 relative divisor error — far below the
/// sending f64's own precision, deliberately left as-is.
fn divide_pdiff1_by_u64(d: u64) -> [u8; 32] {
    if d == 0 {
        return PDIFF1_TARGET;
    }

    // pdiff_1 = 2^224 - 1, represented as 8 big-endian u32 words:
    //   [0x00000000, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
    //    0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF]
    //
    // Schoolbook long division: divide the 256-bit numerator by the u64
    // divisor, one 32-bit "digit" at a time. u128 intermediates are REQUIRED
    // for exactness across the full divisor range: the running remainder is
    // < d <= u64::MAX, so `(remainder << 32) | word` needs up to 96 bits.
    // (The wave-11-and-earlier u64 form silently truncated those high bits
    // for divisors > 2^32 — see the decision note in the doc comment.)
    // Each quotient digit still fits a u32: dividend <= (d-1)*2^32 + 2^32-1
    // = d*2^32 - 1, so dividend / d <= 2^32 - 1/d < 2^32.
    let words: [u32; 8] = [
        0x0000_0000,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
    ];

    let mut result = [0u32; 8];
    let mut remainder: u128 = 0;

    for i in 0..8 {
        let dividend = (remainder << 32) | (words[i] as u128);
        result[i] = (dividend / d as u128) as u32;
        remainder = dividend % d as u128;
    }

    // Convert result words to big-endian bytes
    let mut target = [0u8; 32];
    for i in 0..8 {
        target[i * 4..(i + 1) * 4].copy_from_slice(&result[i].to_be_bytes());
    }
    target
}

fn fractional_difficulty_to_target(difficulty: f64) -> [u8; 32] {
    let mut target = [0u8; 32];
    let value_f64 = (2.0_f64).powi(224) / difficulty;
    if !value_f64.is_finite() || value_f64 <= 0.0 {
        return target;
    }

    let bits = value_f64.to_bits();
    let ieee_exp = ((bits >> 52) & 0x7FF) as i32 - 1023;
    let ieee_mantissa = (bits & 0x000F_FFFF_FFFF_FFFF) | 0x0010_0000_0000_0000;
    let lsb_bit_pos = ieee_exp - 52;

    if lsb_bit_pos < -7 {
        return target;
    }

    let byte_offset = if lsb_bit_pos >= 0 {
        lsb_bit_pos / 8
    } else {
        (lsb_bit_pos - 7) / 8
    };
    let bit_shift = (lsb_bit_pos - byte_offset * 8) as u32;

    for i in 0..8 {
        let src_byte = ((ieee_mantissa >> (i * 8)) & 0xFF) as u8;
        let target_byte_idx = 31i32 - (byte_offset + i);
        if !(0..32).contains(&target_byte_idx) {
            continue;
        }

        let shifted_lo = (src_byte as u16) << bit_shift;
        target[target_byte_idx as usize] |= (shifted_lo & 0xFF) as u8;

        if bit_shift > 0 {
            let carry = (shifted_lo >> 8) as u8;
            if carry != 0 && target_byte_idx > 0 {
                target[(target_byte_idx - 1) as usize] |= carry;
            }
        }
    }

    target
}

/// Convert a 256-bit hash (big-endian) to its approximate pool difficulty (pdiff).
///
/// difficulty = pdiff_1_target / hash_value
///            = (2^224 - 1) / hash_value
///
/// Returns 0.0 if the hash is all zeros (undefined difficulty).
/// Returns f64::INFINITY if the hash is all zeros except the first few bytes.
pub fn hash_to_difficulty(hash: &[u8; 32]) -> f64 {
    // Find the first non-zero byte
    let leading_zeros = hash.iter().take_while(|&&b| b == 0).count();

    if leading_zeros >= 32 {
        return f64::INFINITY; // Hash is zero -> infinite difficulty
    }

    // Extract the top ~8 bytes of the hash value starting from the first non-zero byte
    // to get a representative f64 value.
    let mut hash_top: u64 = 0;
    let bytes_to_read = 8.min(32 - leading_zeros);
    for i in 0..bytes_to_read {
        hash_top = (hash_top << 8) | hash[leading_zeros + i] as u64;
    }

    // Pad if we read fewer than 8 bytes (hash is very large, only last few bytes non-zero)
    if bytes_to_read < 8 {
        hash_top <<= (8 - bytes_to_read) * 8;
    }

    // The hash value as f64:
    // hash_value = hash_top * 2^((32 - leading_zeros - 8) * 8)
    //            = hash_top * 2^((24 - leading_zeros) * 8)    [if leading_zeros <= 24]
    let hash_shift = (32 - leading_zeros as i32 - 8) * 8;
    let hash_f64 = (hash_top as f64) * (2.0_f64).powi(hash_shift);

    if hash_f64 == 0.0 {
        return f64::INFINITY;
    }

    // difficulty = 2^224 / hash_value (using pdiff_1 ~ 2^224)
    (2.0_f64).powi(224) / hash_f64
}

/// Convert compact difficulty (nbits) to a 256-bit target.
///
/// nbits encoding (Bitcoin compact format):
///   - Byte 0 (MSB): exponent
///   - Bytes 1-3: mantissa (3 bytes)
///   - target = mantissa * 2^(8 * (exponent - 3))
///
/// Special cases:
///   - If mantissa MSB is set, the target is negative (invalid, returns zeros)
///   - Exponents <= 3 right-shift the mantissa by 8 * (3 - exponent)
///   - Exponents 33/34 can fit when leading mantissa bytes are zero
///   - Negative, zero and overflowing targets return zeros
///
/// Uses Bitcoin Core `arith_uint256::SetCompact` overflow semantics. This
/// decodes the number only; the caller must enforce the chain's PoW limit.
pub fn nbits_to_target(nbits: u32) -> [u8; 32] {
    let mut target = [0u8; 32];

    let exp = ((nbits >> 24) & 0xFF) as usize;
    let mantissa = nbits & 0x007FFFFF; // 23 bits (MSB is sign bit in Bitcoin)

    // Check for negative flag (bit 23 of the 24-bit mantissa field)
    if nbits & 0x00800000 != 0 {
        // Negative target — invalid for mining, return zeros
        return target;
    }

    if mantissa == 0 {
        return target; // Zero mantissa means target is 0
    }

    if exp == 0 {
        return target; // Exponent 0 with non-zero mantissa: effectively 0
    }

    // The exponent includes leading zero mantissa bytes, so exp > 32 alone
    // does not imply overflow. Core's exact bounds retain every target that
    // fits into 256 bits without admitting a truncated overflowing target.
    // https://github.com/bitcoin/bitcoin/blob/master/src/arith_uint256.cpp
    if exp > 34 || (exp > 33 && mantissa > 0xff) || (exp > 32 && mantissa > 0xffff) {
        return target; // Overflow
    }

    // Signed positions preserve both small-exponent right truncation and
    // high-exponent leading zeros. Overflow was rejected before placement.
    let start = 32i32 - exp as i32;
    for (offset, byte) in mantissa.to_be_bytes()[1..].iter().enumerate() {
        let index = start + offset as i32;
        if (0..32).contains(&index) {
            target[index as usize] = *byte;
        }
    }

    target
}

/// Check if a hash meets a given share target.
///
/// Returns true if hash <= target (both treated as big-endian 256-bit unsigned integers).
/// This is the core share validation check — the ASIC hardware does this in silicon,
/// but we also validate in software for hardware error detection.
pub fn meets_target(hash: &[u8; 32], target: &[u8; 32]) -> bool {
    // Compare byte-by-byte from MSB to LSB (big-endian comparison)
    for i in 0..32 {
        if hash[i] < target[i] {
            return true;
        }
        if hash[i] > target[i] {
            return false;
        }
    }
    true // Equal — hash exactly meets the target
}

/// Convert a pool difficulty to the hardware TicketMask value for ASIC chips.
///
/// The TicketMask tells the ASIC to only report nonces that meet at least
/// this difficulty, reducing USB/UART bandwidth. For BM1387, the default
/// TicketMask is 0xFF (difficulty 256).
///
/// ticket_mask = (difficulty * 2 - 1), clamped to valid range.
/// The ASIC uses: nonce_meets_diff >= (ticket_mask + 1) / 2
pub fn difficulty_to_ticket_mask(difficulty: u32) -> u32 {
    if difficulty == 0 {
        return 0;
    }
    // TicketMask = difficulty * 2 - 1 for the standard Bitmain encoding
    // BM1387: 8-bit field (0x00 = diff 1, 0xFF = diff 256)
    // BM1366+: 16-bit field
    (difficulty.saturating_mul(2)).saturating_sub(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn difficulty_target_math_is_fail_closed_and_monotone() {
        // Property pins for the accept/reject decision boundary (priority 1/6 — a
        // bug here either accepts invalid shares [pool rejects, wasted work] or
        // rejects valid ones [lost work], and a fail-OPEN target would validate
        // every nonce). These invariants hold EXACTLY (no approximation):
        //   (A) malformed pool difficulty (NaN / +inf / -inf) -> the HARDEST target
        //       [0;32] (fail-CLOSED). -inf is the documented fail-open trap.
        //   (B) a finite non-positive difficulty is the accept-all sentinel [0xFF;32].
        //   (C) meets_target is EXACTLY the big-endian hash <= target compare (incl.
        //       the equal boundary).
        //   (D) the fail-closed target rejects every non-zero hash; the accept-all
        //       target accepts every hash.
        //   (E) difficulty_to_target is MONOTONE: raising the difficulty never yields
        //       an EASIER (larger) target.
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(
                difficulty_to_target(bad),
                [0u8; 32],
                "non-finite diff {bad} not fail-closed"
            );
        }
        for z in [0.0f64, -1.0, -1e300] {
            assert_eq!(
                difficulty_to_target(z),
                [0xFFu8; 32],
                "finite non-positive {z} not accept-all"
            );
        }

        let mut lcg: u64 = 0xB16B_00B5_1234_9876;
        let mut next = || {
            lcg = lcg
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            lcg
        };
        for _ in 0..4000 {
            let mut hash = [0u8; 32];
            let mut targ = [0u8; 32];
            for b in hash.iter_mut() {
                *b = (next() & 0xFF) as u8;
            }
            for b in targ.iter_mut() {
                *b = (next() & 0xFF) as u8;
            }
            // (C) [u8] Ord is lexicographic MSB-first == the big-endian target compare.
            assert_eq!(
                meets_target(&hash, &targ),
                hash.as_slice() <= targ.as_slice(),
                "meets_target disagrees with big-endian <= for {hash:?} vs {targ:?}"
            );
            // (D)
            if hash.iter().any(|&b| b != 0) {
                assert!(
                    !meets_target(&hash, &[0u8; 32]),
                    "fail-closed target accepted a nonzero hash"
                );
            }
            assert!(
                meets_target(&hash, &[0xFFu8; 32]),
                "accept-all target rejected a hash"
            );
        }
        let t = [0x12u8; 32];
        assert!(meets_target(&t, &t), "equal hash/target must meet");

        // (E) monotone across the integer + fractional difficulty paths.
        let diffs = [1.0f64, 2.0, 16.0, 256.0, 65536.0, 1e6, 1e9, 1e12, 1e15];
        let mut prev = difficulty_to_target(diffs[0]);
        for &d in &diffs[1..] {
            let cur = difficulty_to_target(d);
            assert!(
                cur.as_slice() <= prev.as_slice(),
                "difficulty {d} produced an EASIER target than a lower difficulty (fail-open)"
            );
            prev = cur;
        }
    }

    #[test]
    fn test_difficulty_1_target() {
        let target = difficulty_to_target(1.0);
        // At pdiff 1, target should be 0x00000000FFFFFFFF...FF
        assert_eq!(target[0], 0x00);
        assert_eq!(target[1], 0x00);
        assert_eq!(target[2], 0x00);
        assert_eq!(target[3], 0x00);
        assert_eq!(target, PDIFF1_TARGET);
    }

    #[test]
    fn test_difficulty_256_target() {
        let target = difficulty_to_target(256.0);
        // pdiff 256: target = 2^224 / 256 = 2^216
        // = 0x000000000000FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF... wait
        // Actually: pdiff_1 / 256 = 0x00000000_00FFFFFF_FF...FF
        // Byte 4 should be ~0x00, byte 5 should be ~0xFF
        // More precisely: 2^224 / 256 = 2^216
        // 2^216 in big-endian 32 bytes: bytes 0-4 = 0, byte 5 = 0x01, rest 0
        // Wait: 2^216 means bit 216 is set.
        // Byte index = 31 - 216/8 = 31 - 27 = 4. So byte 4, bit 0.
        // target[4] should have bit 0 set = 0x01
        // But pdiff_1 is 2^224 - 1, not exactly 2^224.
        // (2^224 - 1) / 256 = 2^216 - 1/256, which truncates to
        // 0x00000000_00FFFFFF_FFFFFFFF_FFFFFFFF_FFFFFFFF_FFFFFFFF_FFFFFFFF_FFFFFFFF
        // bytes[0..4] = 0, byte[4] = 0x00, byte[5] = 0xFF
        // Actually let's think more carefully:
        // pdiff_1 = 0x00000000_FFFFFFFF_FFFFFFFF_FFFFFFFF_FFFFFFFF_FFFFFFFF_FFFFFFFF_FFFFFFFF
        // pdiff_1 / 256: shift right by 8 bits
        // = 0x00000000_00FFFFFF_FFFFFFFF_FFFFFFFF_FFFFFFFF_FFFFFFFF_FFFFFFFF_FFFFFFFF
        // So: target[4] = 0x00, target[5] = 0xFF
        assert_eq!(target[0], 0x00);
        assert_eq!(target[1], 0x00);
        assert_eq!(target[2], 0x00);
        assert_eq!(target[3], 0x00);
        assert_eq!(target[4], 0x00);
        // target[5] should be close to 0xFF (allowing for f64 rounding)
        assert!(
            target[5] >= 0xFE,
            "target[5] = 0x{:02X}, expected ~0xFF",
            target[5]
        );
    }

    #[test]
    fn test_difficulty_65536_target() {
        let target = difficulty_to_target(65536.0);
        // pdiff_1 / 65536 = pdiff_1 >> 16
        // bytes 0..5 = 0, byte 6 should be ~0xFF
        assert_eq!(target[0], 0x00);
        assert_eq!(target[1], 0x00);
        assert_eq!(target[2], 0x00);
        assert_eq!(target[3], 0x00);
        assert_eq!(target[4], 0x00);
        assert_eq!(target[5], 0x00);
        assert!(
            target[6] >= 0xFE,
            "target[6] = 0x{:02X}, expected ~0xFF",
            target[6]
        );
    }

    #[test]
    fn test_fractional_difficulty_is_not_truncated() {
        let diff_1 = difficulty_to_target(1.0);
        let diff_1_5 = difficulty_to_target(1.5);
        let diff_2 = difficulty_to_target(2.0);

        assert_ne!(diff_1_5, diff_1);
        assert!(target_less_than(&diff_1_5, &diff_1));
        assert!(target_less_than(&diff_2, &diff_1_5));
        assert_eq!(difficulty_to_target(0.5), PDIFF1_TARGET);
    }

    fn target_less_than(lhs: &[u8; 32], rhs: &[u8; 32]) -> bool {
        for i in 0..32 {
            if lhs[i] < rhs[i] {
                return true;
            }
            if lhs[i] > rhs[i] {
                return false;
            }
        }
        false
    }

    #[test]
    fn test_difficulty_roundtrip() {
        // Convert difficulty -> target -> difficulty should be approximately round-trip
        for &diff in &[1.0, 16.0, 256.0, 4096.0, 65536.0, 1_000_000.0] {
            let target = difficulty_to_target(diff);
            let mut target_arr = [0u8; 32];
            target_arr.copy_from_slice(&target);
            let recovered = hash_to_difficulty(&target_arr);
            let ratio = recovered / diff;
            assert!(
                (0.9..1.1).contains(&ratio),
                "diff={}, recovered={}, ratio={}",
                diff,
                recovered,
                ratio
            );
        }
    }

    #[test]
    fn test_meets_target() {
        let target = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];

        // Hash below target -> meets
        let hash_below = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0xAA, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert!(meets_target(&hash_below, &target));

        // Hash equal to target -> meets
        assert!(meets_target(&target, &target));

        // Hash above target -> does not meet
        let hash_above = [
            0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert!(!meets_target(&hash_above, &target));
    }

    #[test]
    fn test_nbits_to_target() {
        // Bitcoin genesis block nbits = 0x1d00ffff
        let target = nbits_to_target(0x1d00ffff);
        // exp = 0x1d = 29, mantissa = 0x00ffff
        // target = 0x00ffff * 2^(8*(29-3)) = 0x00ffff * 2^208
        // In big-endian bytes: byte (32-29) = byte 3 has MSB of mantissa
        assert_eq!(target[3], 0x00);
        assert_eq!(target[4], 0xFF);
        assert_eq!(target[5], 0xFF);
        // Everything after should be 0 (mantissa is only 3 bytes)
        assert_eq!(target[6], 0x00);
    }

    #[test]
    fn test_nbits_modern_block() {
        // A modern-era nbits like 0x170b3ce9
        let target = nbits_to_target(0x170b3ce9);
        // exp = 0x17 = 23, mantissa = 0x0b3ce9
        // byte position: 32 - 23 = 9
        assert_eq!(target[9], 0x0b);
        assert_eq!(target[10], 0x3c);
        assert_eq!(target[11], 0xe9);
    }

    #[test]
    fn nbits_to_target_accepts_representable_high_exponents() {
        // Bitcoin Core arith_uint256::SetCompact permits exponent 33 with
        // a <=16-bit mantissa and exponent 34 with a <=8-bit mantissa.
        // Leading zero mantissa bytes do not count toward target overflow.
        let mut expected = [0u8; 32];
        expected[..2].copy_from_slice(&[0xff, 0xff]);
        assert_eq!(nbits_to_target(0x2100_ffff), expected);
        expected[1] = 0;
        assert_eq!(nbits_to_target(0x2200_00ff), expected);
        assert_eq!(nbits_to_target(0x2100_ff00), expected);
    }

    #[test]
    fn nbits_to_target_rejects_overflow_at_each_boundary() {
        for compact in [0x2101_0000, 0x2200_0100, 0x2300_0001, 0xff00_0001] {
            assert_eq!(nbits_to_target(compact), [0; 32], "{compact:#010x}");
        }
        for compact in [0x2180_ffff, 0x2280_00ff] {
            assert_eq!(nbits_to_target(compact), [0; 32], "{compact:#010x}");
        }
    }

    #[test]
    fn nbits_to_target_small_exponents_truncate_fractional_bytes() {
        for (compact, value) in [
            (0x0012_3456, 0),
            (0x0112_3456, 0x12),
            (0x0200_8000, 0x80),
            (0x0212_3456, 0x1234),
            (0x0312_3456, 0x123456),
            (0x0412_3456, 0x12345600),
        ] {
            let mut expected = [0u8; 32];
            expected[28..].copy_from_slice(&u32::to_be_bytes(value));
            assert_eq!(nbits_to_target(compact), expected, "{compact:#010x}");
        }
    }

    #[test]
    fn test_difficulty_to_ticket_mask() {
        assert_eq!(difficulty_to_ticket_mask(1), 1); // diff 1 -> mask 1
        assert_eq!(difficulty_to_ticket_mask(128), 255); // diff 128 -> mask 0xFF
        assert_eq!(difficulty_to_ticket_mask(256), 511); // diff 256 -> mask 0x1FF
    }

    // -----------------------------------------------------------------------
    // Fail-closed edge-case contracts.
    //
    // These tests pin the explicit defensive branches in `difficulty_to_target`
    // and `nbits_to_target`. Each branch already exists in the implementation
    // but had no test, so a future refactor that changed the fall-through
    // behavior could silently break the share-acceptance gate without
    // tripping any existing test.
    // -----------------------------------------------------------------------

    #[test]
    fn difficulty_to_target_zero_returns_accept_all() {
        // Defensive: a malformed pool message reaching difficulty_to_target
        // with diff=0 must produce the all-FF target so the dispatcher
        // doesn't divide-by-zero. "Accept all" is intentionally the safe
        // direction here — the V1 client's `parse_set_difficulty` already
        // rejects zero at the wire layer (), so this is the inner
        // belt-and-suspenders contract.
        assert_eq!(difficulty_to_target(0.0), [0xFF; 32]);
    }

    #[test]
    fn difficulty_to_target_negative_returns_accept_all() {
        assert_eq!(difficulty_to_target(-1.0), [0xFF; 32]);
        assert_eq!(difficulty_to_target(f64::MIN), [0xFF; 32]);
    }

    #[test]
    fn difficulty_to_target_nan_fails_closed_to_zero_target() {
        // NaN must produce all-zero target so NO share can satisfy it
        // (`hash <= target` with target=[0; 32] is false for any non-zero
        // hash). Fail-closed for malformed pool input — never silently
        // accept everything when the difficulty is undefined.
        assert_eq!(difficulty_to_target(f64::NAN), [0u8; 32]);
    }

    #[test]
    fn difficulty_to_target_infinity_fails_closed_to_zero_target() {
        // BOTH infinities fail closed (all-zero target → no share can satisfy
        // it). NEG_INFINITY is numerically <= 0.0, so finiteness MUST be checked
        // before the <= 0.0 accept-all sentinel — otherwise -inf would fail OPEN
        // (accept everything). Pin both directions fail-closed so the ordering
        // can never silently regress.
        assert_eq!(difficulty_to_target(f64::INFINITY), [0u8; 32]);
        assert_eq!(difficulty_to_target(f64::NEG_INFINITY), [0u8; 32]);
    }

    #[test]
    fn difficulty_to_target_below_one_clamps_to_pdiff_1() {
        // Pool difficulty below 1 is functionally "easiest possible" — the
        // implementation clamps to PDIFF1_TARGET so a buggy 0.001 doesn't
        // silently produce a target larger than pdiff_1.
        assert_eq!(difficulty_to_target(0.001), PDIFF1_TARGET);
        assert_eq!(difficulty_to_target(0.999), PDIFF1_TARGET);
    }

    #[test]
    fn difficulty_to_target_huge_value_uses_fractional_path() {
        // Beyond u64::MAX, the integer division path overflows so the
        // implementation falls through to the fractional path. The result
        // must still be a non-zero target (otherwise share acceptance
        // would silently fail-closed at unreachable difficulties).
        let huge = u64::MAX as f64 * 2.0;
        let target = difficulty_to_target(huge);
        assert_ne!(
            target, [0u8; 32],
            "huge difficulty must not produce zero target"
        );
        assert_ne!(
            target, PDIFF1_TARGET,
            "huge difficulty must be tighter than pdiff_1"
        );
    }

    #[test]
    fn nbits_to_target_zero_mantissa_returns_zero_target() {
        // Per Bitcoin spec, an nbits with mantissa=0 yields a zero target.
        // No share can satisfy it. Pin this explicitly.
        let target = nbits_to_target(0x1d000000);
        assert_eq!(target, [0u8; 32]);
    }

    #[test]
    fn nbits_to_target_negative_flag_returns_zero_target() {
        // The 24th bit of the mantissa field is the negative flag in
        // Bitcoin's compact format. A negative target is invalid for
        // mining; the implementation must return zeros so no share can
        // ever match.
        let target = nbits_to_target(0x1d800000);
        assert_eq!(target, [0u8; 32], "negative nbits must produce zero target");
    }

    #[test]
    fn nbits_to_target_oversize_exponent_returns_zero_target() {
        // An exponent of 0xFF with nonzero mantissa cannot fit 256 bits
        // and must NOT produce a giant accept-all target.
        let target = nbits_to_target(0xff00ffff);
        assert_eq!(target, [0u8; 32], "overflow must produce zero target");
    }

    #[test]
    fn nbits_to_target_zero_exponent_returns_zero_target() {
        // exp=0 with non-zero mantissa: the implementation returns zeros
        // (mantissa is conceptually below the byte 31 boundary).
        let target = nbits_to_target(0x0000ffff);
        assert_eq!(target, [0u8; 32]);
    }

    #[test]
    fn hash_to_difficulty_zero_hash_returns_infinity() {
        // A zero hash means the share has infinite difficulty. The
        // implementation must surface that explicitly (not return 0.0
        // which would imply zero work).
        assert!(hash_to_difficulty(&[0u8; 32]).is_infinite());
    }

    #[test]
    fn hash_to_difficulty_one_hash_returns_high_difficulty() {
        // Hash with only the lowest byte set is enormously high-difficulty
        // (close to 2^248 worth of work). Must produce a finite huge value,
        // not infinity (would conflict with the zero-hash sentinel).
        let mut hash = [0u8; 32];
        hash[31] = 1;
        let diff = hash_to_difficulty(&hash);
        assert!(diff.is_finite(), "single-byte hash must yield finite diff");
        assert!(
            diff > 1e60,
            "single-byte hash diff = {} (expected > 1e60)",
            diff
        );
    }

    #[test]
    fn hash_to_difficulty_max_hash_returns_low_difficulty() {
        // All-FF hash is the easiest possible — difficulty must be very small.
        let diff = hash_to_difficulty(&[0xFF; 32]);
        assert!(diff.is_finite(), "all-FF hash must yield finite diff");
        assert!(diff < 1.0, "all-FF hash diff = {} (expected < 1.0)", diff);
    }

    // -----------------------------------------------------------------------
    // honor_fractional_difficulty (opt-in sub-1.0 difficulty honoring).
    //
    // Contract pins (decision memo 2026-10-13, ):
    //   (F1) DEFAULT FROZEN: policy(d, false) == difficulty_to_target(d) for
    //        EVERY f64 — byte-identical to the pre-flag daemon.
    //   (F2) golden bytes: the default mode's outputs for a curated grid match
    //        the pre-flag implementation's outputs (mirrored independently in
    //        Python, IEEE f64 + the shipped word arithmetic).
    //   (F3) honoring mode: for 0 < d < 1 the target is the EXACT
    //        floor(pdiff_1 / d) — goldens computed with exact rational
    //        arithmetic (Python fractions.Fraction over the f64's exact value),
    //        a genuinely independent computation.
    //   (F4) seam + saturation: d == 1.0 → exactly PDIFF1 in both modes; the
    //        widest non-saturated target is d = 2^-32 → 2^256 - 2^32; any
    //        d <= 2^-33 saturates to the all-FF accept-everything sentinel.
    //   (F5) monotone + never-harder: honoring targets are non-increasing in d
    //        and never tighter than PDIFF1 (a genuine diff-1 share still meets
    //        every honoring sub-1.0 target — enabling the flag can only ACCEPT
    //        more, never reject what the clamp accepted).
    // -----------------------------------------------------------------------

    fn hex_target(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        hex::decode_to_slice(s, &mut out).expect("golden hex must be 32 bytes");
        out
    }

    #[test]
    fn honoring_policy_false_is_byte_identical_to_the_frozen_default() {
        // (F1) across every branch: sentinels, the clamp band, the seam,
        // fractional > 1, integer, the > 2^32 truncation zone, and beyond u64.
        let grid = [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            0.0,
            -1.0,
            -1e300,
            f64::MIN,
            5e-324,           // smallest subnormal
            1e-12,            // deep sub-1
            2.0f64.powi(-33), // saturation band
            2.0f64.powi(-32),
            0.001,
            0.1,
            0.128,
            0.5,
            0.9,
            0.999,
            1.0, // the seam
            1.0000001,
            1.5,
            2.0,
            16.0,
            2048.5,
            4096.0,
            8192.0,
            65536.0,
            244112.0,
            1e6,
            (u64::MAX as f64) / 2.0,
            u64::MAX as f64,
            (u64::MAX as f64) * 2.0, // beyond u64 -> fractional path
            1e15,
            1e18,
            f64::MAX / 2.0,
        ];
        for &d in &grid {
            assert_eq!(
                difficulty_to_target_with_policy(d, false),
                difficulty_to_target(d),
                "default policy diverged from the frozen clamp at d={d}"
            );
        }
    }

    #[test]
    fn default_mode_golden_bytes_pin_the_pre_flag_outputs() {
        // (F2) Golden bytes captured from the pre-flag implementation (mirrored
        // independently in Python: exact bignum long division for integer
        // difficulties <= 2^32, IEEE f64 mantissa placement for fractional
        // ones, and the shipped word arithmetic for the two large-integer
        // rows — now the exact division bytes after the 2026-10-14 wave-12
        // DIFF-U32 fix; the pre-fix truncated bytes live on as the
        // LEGACY_TRUNCATED_* snapshots).
        assert_eq!(difficulty_to_target(0.001), PDIFF1_TARGET);
        assert_eq!(difficulty_to_target(0.5), PDIFF1_TARGET);
        assert_eq!(difficulty_to_target(0.999), PDIFF1_TARGET);
        assert_eq!(difficulty_to_target(1.0), PDIFF1_TARGET);
        assert_eq!(
            difficulty_to_target(1.5),
            hex_target("00000000aaaaaaaaaaaaa8000000000000000000000000000000000000000000")
        );
        assert_eq!(
            difficulty_to_target(2.0),
            hex_target("000000007fffffffffffffffffffffffffffffffffffffffffffffffffffffff")
        );
        assert_eq!(
            difficulty_to_target(8192.0),
            hex_target("000000000007ffffffffffffffffffffffffffffffffffffffffffffffffffff")
        );
        assert_eq!(
            difficulty_to_target(65536.0),
            hex_target("000000000000ffffffffffffffffffffffffffffffffffffffffffffffffffff")
        );
        assert_eq!(
            difficulty_to_target(244112.0),
            hex_target("00000000000044ba3fba32d746e45d5c00112e8fee8cb5d1b9175700044ba3fb")
        );
        // > 2^32 integers: EXACT bytes since the wave-12 DIFF-U32 fix
        // (2026-10-14). Until then these rows carried the u64-truncation
        // artifacts, preserved as `LEGACY_TRUNCATED_*` snapshots in
        // `gt_2p32_zone_moved_off_the_legacy_truncated_bytes` below.
        assert_eq!(
            difficulty_to_target(8589934592.0), // 2^33
            hex_target("00000000000000007fffffffffffffffffffffffffffffffffffffffffffffff"),
        );
        assert_eq!(
            difficulty_to_target(1e15),
            hex_target("00000000000000000000480ebe7b9d58566c87ce9b80a5fb05082bd371c8651c"),
        );
        assert_eq!(difficulty_to_target(f64::NAN), [0u8; 32]);
        assert_eq!(difficulty_to_target(0.0), [0xFF; 32]);
    }

    #[test]
    fn honoring_mode_sub_unit_targets_match_independent_exact_math() {
        // (F3) floor(pdiff_1 / d) for the exact f64 value of d, computed with
        // exact rational arithmetic (fractions.Fraction) in an independent
        // Python script — not by this crate's code paths.
        assert_eq!(
            difficulty_to_target_with_policy(0.001, true),
            hex_target("000003e7fffffffffffa24000000000008c9fffffffffff2d100000000000fde")
        );
        assert_eq!(
            difficulty_to_target_with_policy(0.128, true),
            hex_target("00000007cffffffffffff44800000000001193ffffffffffe5a200000000001f")
        );
        assert_eq!(
            difficulty_to_target_with_policy(0.999, true),
            hex_target("0000000100419a02900419b093b4ca1816d030369052a60f4ca1f7b531a08c61")
        );
        // Hand-derivable anchor: d = 0.5 exactly halves the difficulty, so the
        // target is exactly 2*pdiff_1 - 2 = 2^225 - 2.
        assert_eq!(
            difficulty_to_target_with_policy(0.5, true),
            hex_target("00000001fffffffffffffffffffffffffffffffffffffffffffffffffffffffe")
        );
        assert_eq!(
            difficulty_to_target_with_policy(0.1, true),
            hex_target("00000009ffffffffffffd80000000000009ffffffffffffd80000000000009f5")
        );
        // The above-1.0 behavior is NOT affected by the flag:
        for &d in &[1.5f64, 2.0, 8192.0, 244112.0] {
            assert_eq!(
                difficulty_to_target_with_policy(d, true),
                difficulty_to_target(d),
                "honoring flag must not change any d > 1.0 target ({d})"
            );
        }
    }

    #[test]
    fn honoring_mode_seam_and_saturation_boundaries() {
        // (F4) d == 1.0: exactly PDIFF1 in BOTH modes (the modes agree at the
        // seam — no one-count f64 jitter).
        assert_eq!(difficulty_to_target_with_policy(1.0, true), PDIFF1_TARGET);

        // d = 2^-32: the widest target that still fits in 256 bits:
        // (2^224 - 1) * 2^32 = 2^256 - 2^32 — 28 x 0xFF then 4 zero bytes.
        assert_eq!(
            difficulty_to_target_with_policy(2.0f64.powi(-32), true),
            hex_target("ffffffffffffffffffffffffffffffffffffffffffffffffffffffff00000000")
        );

        // d = 2^-33 and smaller (down to the smallest subnormal): the true
        // target exceeds 2^256 — every possible hash meets it — saturate to
        // the accept-everything sentinel.
        for &d in &[
            2.0f64.powi(-33),
            1e-12,
            f64::MIN_POSITIVE,
            5e-324,
        ] {
            assert_eq!(
                difficulty_to_target_with_policy(d, true),
                [0xFF; 32],
                "d={d} must saturate to the accept-all sentinel"
            );
        }
    }

    #[test]
    fn honoring_mode_is_monotone_and_never_harder_than_pdiff1() {
        // (F5) raising the difficulty never yields an easier (wider) target,
        // across the whole honoring band up through the seam into the frozen
        // > 1.0 region.
        let diffs = [
            5e-324f64,
            1e-12,
            2.0f64.powi(-32),
            0.0001,
            0.001,
            0.01,
            0.1,
            0.128,
            0.25,
            0.5,
            0.9,
            0.999,
            1.0,
            1.5,
            2.0,
            8192.0,
        ];
        let mut prev = difficulty_to_target_with_policy(diffs[0], true);
        for &d in &diffs[1..] {
            let cur = difficulty_to_target_with_policy(d, true);
            assert!(
                cur.as_slice() <= prev.as_slice(),
                "honoring difficulty {d} produced an EASIER target than a lower difficulty"
            );
            prev = cur;
        }
        // Every honoring sub-1.0 target is >= PDIFF1 (wider or equal): the
        // flag can only accept MORE shares, never reject a share the clamp
        // accepted.
        for &d in &[0.001f64, 0.1, 0.128, 0.5, 0.9, 0.999] {
            let t = difficulty_to_target_with_policy(d, true);
            assert!(
                t.as_slice() >= PDIFF1_TARGET.as_slice(),
                "honoring target at d={d} is tighter than pdiff-1 (fail-closed drift)"
            );
        }
    }

    // -----------------------------------------------------------------------
    // Integer difficulty > 2^32 exactness (wave-12 DIFF-U32 lane).
    //
    // `divide_pdiff1_by_u64` runs schoolbook long division with a u64
    // `remainder << 32` step. The running remainder is < d, so once the
    // divisor exceeds 2^32 the remainder can be >= 2^32 and the u64 shift
    // SILENTLY DROPS its high bits (bit-drop on shift is not a checked op
    // in either profile), corrupting every following quotient word. These
    // goldens are the EXACT targets, computed INDEPENDENTLY with Python
    // bignum arithmetic as floor((2^224 - 1) / d) for the exact integer
    // divisor — several are hand-derivable anchors (2^33 -> 2^191 - 1,
    // 2^40 -> 2^184 - 1, 2^53 -> 2^171 - 1, 2^60 -> 2^164 - 1).
    // On the pre-fix implementation this test FAILS at the first
    // >2^32 row; that failure IS the frozen-behavior demonstration for
    // this lane (commit precedes the fix; the fix makes it pass).
    // -----------------------------------------------------------------------

    #[test]
    fn integer_difficulty_above_2p32_matches_exact_long_division() {
        let goldens: &[(&str, f64, &str)] = &[
            // 2^33 = 8589934592: floor((2^224-1)/2^33) = 2^191 - 1
            (
                "2^33",
                8_589_934_592.0,
                "00000000000000007fffffffffffffffffffffffffffffffffffffffffffffff",
            ),
            // 2^40: floor((2^224-1)/2^40) = 2^184 - 1
            (
                "2^40",
                1_099_511_627_776.0,
                "000000000000000000ffffffffffffffffffffffffffffffffffffffffffffff",
            ),
            // 2^53: floor((2^224-1)/2^53) = 2^171 - 1
            (
                "2^53",
                9_007_199_254_740_992.0,
                "0000000000000000000007ffffffffffffffffffffffffffffffffffffffffff",
            ),
            // 2^60: floor((2^224-1)/2^60) = 2^164 - 1
            (
                "2^60",
                1_152_921_504_606_846_976.0,
                "00000000000000000000000fffffffffffffffffffffffffffffffffffffffff",
            ),
            // Non-power anchors (exact decimal divisors, all < 2^53):
            (
                "1e12",
                1e12,
                "00000000000000000119799812dea11197f27f0f6e885c8ba7eb31f476caf741",
            ),
            (
                "1e15",
                1e15,
                "00000000000000000000480ebe7b9d58566c87ce9b80a5fb05082bd371c8651c",
            ),
        ];
        for &(name, d, want) in goldens {
            assert_eq!(
                difficulty_to_target(d),
                hex_target(want),
                "{name}: target is not the exact floor((2^224-1)/{d})"
            );
        }
    }

    #[test]
    fn integer_difficulty_zone_boundary_and_lucky_rows_stay_exact() {
        // The truncation boundary is jagged: for d <= 2^32 the u64 remainder
        // PROVABLY never reaches 2^32 (remainder <= d-1 <= 2^32-1), and even
        // some d > 2^32 (2^32+1, u64::MAX) happen to keep every intermediate
        // remainder below 2^32 and so are accidentally exact today. Pin their
        // exact goldens so the fix preserves them byte-for-byte too.
        assert_eq!(
            difficulty_to_target(4_294_967_295.0), // 2^32 - 1
            hex_target("0000000000000001000000010000000100000001000000010000000100000001")
        );
        assert_eq!(
            difficulty_to_target(4_294_967_296.0), // 2^32 (the boundary itself)
            hex_target("0000000000000000ffffffffffffffffffffffffffffffffffffffffffffffff")
        );
        assert_eq!(
            difficulty_to_target(4_294_967_297.0), // 2^32 + 1 (lucky-exact row)
            hex_target("0000000000000000ffffffff00000000ffffffff00000000ffffffff00000000")
        );
        assert_eq!(
            difficulty_to_target(u64::MAX as f64), // 2^64-as-f64 -> saturating cast divides by 2^64-1
            hex_target("0000000000000000000000010000000000000001000000000000000100000000")
        );
    }

    #[test]
    fn integer_difficulty_le_2p32_boundary_bytes_are_frozen_snapshots() {
        // PRE-FIX byte snapshots (captured 2026-10-14 against main 00b5d2eff,
        // independently mirrored in Python with the shipped word arithmetic)
        // for integer difficulties at and below the 2^32 boundary. Whatever
        // the fix does above 2^32, every one of these must stay byte-identical
        // — for d <= 2^32 the u64 `remainder << 32` provably never wraps, so
        // u128 intermediates execute the identical digit sequence.
        let frozen: &[(&str, f64, &str)] = &[
            (
                "2^31",
                2_147_483_648.0,
                "0000000000000001ffffffffffffffffffffffffffffffffffffffffffffffff",
            ),
            (
                "1e6",
                1e6,
                "00000000000010c6f7a0b5ed8d36b4c7f34938583621fafc8b0079a2834d26fa",
            ),
            (
                "2^32-1",
                4_294_967_295.0,
                "0000000000000001000000010000000100000001000000010000000100000001",
            ),
            (
                "2^32",
                4_294_967_296.0,
                "0000000000000000ffffffffffffffffffffffffffffffffffffffffffffffff",
            ),
        ];
        for &(name, d, want) in frozen {
            assert_eq!(
                difficulty_to_target(d),
                hex_target(want),
                "{name}: <=2^32 boundary bytes drifted (must be byte-identical)"
            );
        }
    }

    #[test]
    fn integer_difficulty_above_2p32_roundtrips_through_hash_to_difficulty() {
        // Post-fix guard (passes pre-fix too within the coarse 10% band —
        // the truncated pre-fix targets are only ~2^-32 relative off at 2^33;
        // the byte-exact demonstration is the goldens test above).
        for &d in &[
            4_294_967_296.0f64, // 2^32
            8_589_934_592.0,    // 2^33
            1e12,
            1e15,
            u64::MAX as f64, // 2^64-as-f64 (saturating-cast divisor quirk documented in-file)
        ] {
            let target = difficulty_to_target(d);
            let recovered = hash_to_difficulty(&target);
            let ratio = recovered / d;
            assert!(
                (0.9..1.1).contains(&ratio),
                "diff={d}, recovered={recovered}, ratio={ratio}"
            );
        }
    }

    /// Legacy (pre-2026-10-14) TRUNCATED outputs for the >2^32 integer zone,
    /// snapshotted from the u64-intermediate implementation before the
    /// wave-12 DIFF-U32 fix. Kept as constants so the fix is provably a
    /// change in EXACTLY that zone — and so the error direction of the old
    /// bug stays on record: every legacy target was TIGHTER (smaller) than
    /// the exact one, i.e. the truncation only ever failed closed.
    const LEGACY_TRUNCATED_2P33: &str =
        "00000000000000007fffffff7fffffff7fffffff7fffffff7fffffff7fffffff";
    const LEGACY_TRUNCATED_1E15: &str =
        "00000000000000000000480e00000b9400000f20000037a40000393b00003b9a";

    #[test]
    fn gt_2p32_zone_moved_off_the_legacy_truncated_bytes() {
        let exact_2p33 = difficulty_to_target(8_589_934_592.0);
        let legacy_2p33 = hex_target(LEGACY_TRUNCATED_2P33);
        assert_ne!(exact_2p33, legacy_2p33, "2^33 still produces legacy bytes");
        assert!(
            exact_2p33.as_slice() > legacy_2p33.as_slice(),
            "legacy truncated target was not tighter-than-exact (fail-closed drift)"
        );

        let exact_1e15 = difficulty_to_target(1e15);
        let legacy_1e15 = hex_target(LEGACY_TRUNCATED_1E15);
        assert_ne!(exact_1e15, legacy_1e15, "1e15 still produces legacy bytes");
        assert!(
            exact_1e15.as_slice() > legacy_1e15.as_slice(),
            "legacy truncated target was not tighter-than-exact (fail-closed drift)"
        );
    }

    #[test]
    fn honoring_mode_accept_reject_at_the_exact_fractional_boundary() {
        // The share-acceptance decision at a fractional target, at the exact
        // boundary: hash == target meets, hash one count above rejects, one
        // count below meets. d = 0.5 -> target = 2^225 - 2.
        let target = difficulty_to_target_with_policy(0.5, true);

        let meets_exact = target; // hash == target
        assert!(meets_target(&meets_exact, &target));

        let mut above = target;
        above[31] += 1; // one count above the target
        assert!(
            !meets_target(&above, &target),
            "a hash one count above the fractional target must reject"
        );

        let mut below = target;
        below[31] -= 1; // one count below the target
        assert!(meets_target(&below, &target));

        // A genuine pdiff-1 share (hash == PDIFF1, the widest the clamp ever
        // accepted) still meets every honoring sub-1.0 target — enabling the
        // flag never invalidates previously-valid shares.
        let mut pdiff1_hash = PDIFF1_TARGET;
        assert!(meets_target(&pdiff1_hash, &difficulty_to_target_with_policy(0.001, true)));
        pdiff1_hash[31] = 0x00; // well inside pdiff-1
        assert!(meets_target(&pdiff1_hash, &difficulty_to_target_with_policy(0.999, true)));

        // And the inverse (why an operator would want the flag): a hash that
        // is a genuine difficulty-0.5 share — just inside the 2^225-2 target —
        // REJECTS under the default clamp but ACCEPTS with the flag on.
        let mut fractional_share = target;
        fractional_share[31] = 0x00; // comfortably below 2^225 - 2, far above PDIFF1
        assert!(fractional_share.as_slice() > PDIFF1_TARGET.as_slice());
        assert!(
            !meets_target(&fractional_share, &difficulty_to_target(0.5)),
            "default clamp must reject the sub-pdiff-1 share (frozen behavior)"
        );
        assert!(
            meets_target(&fractional_share, &difficulty_to_target_with_policy(0.5, true)),
            "honoring mode must accept the genuine difficulty-0.5 share"
        );
    }

    #[test]
    fn bdiff_exact_vectors_and_pdiff_only_band_rejection() {
        assert_eq!(bdiff_difficulty_to_target(1.0), BDIFF1_TARGET);
        assert_eq!(
            difficulty_to_target_for_basis(1.0, false, DifficultyTargetBasis::Bdiff1),
            BDIFF1_TARGET
        );
        assert_eq!(
            difficulty_to_target_for_basis(1.0, false, DifficultyTargetBasis::Pdiff1),
            PDIFF1_TARGET
        );

        // d = 2 -> exact floor((0xFFFF * 2^208) / 2) = 0x000000007fff8000...
        assert_eq!(
            bdiff_difficulty_to_target(2.0),
            hex_target("000000007fff8000000000000000000000000000000000000000000000000000")
        );
        // Independent exact rational vector for d = 683.515 (WP-22 / GAPS:265-269)
        assert_eq!(
            bdiff_difficulty_to_target(683.515),
            hex_target("00000000005fe11f95271c5c2844cea134b744a4f316745a6a80a58fc6ea593f")
        );
        // Sub-unit clamp vs honoring mode
        assert_eq!(bdiff_difficulty_to_target_with_policy(0.5, false), BDIFF1_TARGET);
        assert_eq!(
            bdiff_difficulty_to_target_with_policy(0.5, true),
            hex_target("00000001fffe0000000000000000000000000000000000000000000000000000")
        );
        assert_eq!(
            bdiff_difficulty_to_target_with_policy(0.001, true),
            hex_target("000003e7fc17fffffffa2405dc00000008c9f735fffffff2d10d2f00000013c6")
        );

        // Sentinels and extreme bounds
        assert_eq!(bdiff_difficulty_to_target(f64::NAN), [0u8; 32]);
        assert_eq!(bdiff_difficulty_to_target(f64::INFINITY), [0u8; 32]);
        assert_eq!(bdiff_difficulty_to_target(f64::NEG_INFINITY), [0u8; 32]);
        assert_eq!(bdiff_difficulty_to_target(0.0), [0xFF; 32]);
        assert_eq!(bdiff_difficulty_to_target(-1.0), [0xFF; 32]);
        assert_eq!(bdiff_difficulty_to_target_with_policy(1e-20, true), [0xFF; 32]);

        // Pdiff-only band: BDIFF1 + 1 passes pdiff1 but MUST be rejected by bdiff1
        let mut bdiff1_plus_one = BDIFF1_TARGET;
        bdiff1_plus_one[31] = 0x01;
        assert!(meets_target(&BDIFF1_TARGET, &bdiff_difficulty_to_target(1.0)));
        assert!(!meets_target(&bdiff1_plus_one, &bdiff_difficulty_to_target(1.0)));
        assert!(meets_target(&bdiff1_plus_one, &difficulty_to_target(1.0)));
        assert!(!meets_target(&PDIFF1_TARGET, &bdiff_difficulty_to_target(1.0)));
    }
}

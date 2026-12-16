// SPDX-License-Identifier: GPL-3.0-or-later
//
// A3197S PLL CPM word machinery (adjudication §P2-4: compute from the
// bitfield model; NEVER transcribe any table).
//
// H-B-PLL WORKING HYPOTHESIS (bench falsification target, 2026-08-29
// adjudication §A11 — same-origin-class evidence, never an unlock): a CPM
// word packs
//
//   REFDIV      = bits [6:1]   (6 bits, must be >= 1)
//   FBDIV       = bits [16:7]  (9 bits, must be >= 1)
//   POSTDIV_EXP = bits [19:17] (3 bits; POSTDIV = 2^EXP)
//   Fout(MHz)   = reference_mhz * FBDIV / (2 * REFDIV * 2^POSTDIV_EXP)
//
// with reference_mhz = 24 for the home 3S. Bits outside these fields
// (including any high "top" pattern) are carried through untouched by
// encode/decode round-trips and are deliberately NOT interpreted here.
//
// RECORDED DISCREPANCY (2026-08-29 desk check): the INDUSTRIAL A3197
// 293-row toast.c table ported in our own knowledge base
// (AVALON_ASIC_PROTOCOL.md §6.4) does NOT fit this packing — e.g. its
// {150 MHz, 0x22488447} and {175 MHz, 0x1A268447} rows share the low 16
// bits (0x8447) while the stated frequency varies in bits 31..16, the
// inverse of this layout. The fork's 293-row table is plausibly a different
// (home A3197S) encoding of the same nominal "293 steps" size. Consequence:
// never reuse an industrial-table row for the 3S or vice versa; only the
// bench capture (BENCH_CAPTURE_PLAN.md P1-2/P1-10) decides the real
// per-target packing, and `PLL_ENCODING_PARAMS` in bringup.rs stays gated
// until then.

use crate::bench_confirm::{BenchConfirm, PLL_ENCODING};

/// Reference input clock of the H-B-PLL model (24 MHz for the home 3S).
/// Hypothesis value — the capture may show a different reference or the
/// 24-vs-25 MHz drift TNA described.
pub const H_B_PLL_REFERENCE_MHZ: f64 = 24.0;

/// PLL CPM word encoding parameters — WITHHELD (B-PLL). Production frequency
/// programming fails closed until the capture confirms the model.
pub const PLL_MODEL: BenchConfirm<PllModel> = BenchConfirm::unset(PLL_ENCODING);

/// Reference clock + field packing model for CPM word computation.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PllModel {
    pub reference_mhz: f64,
}

impl PllModel {
    /// The H-B-PLL hypothesis model (24 MHz reference).
    pub fn hypothesis() -> Self {
        Self {
            reference_mhz: H_B_PLL_REFERENCE_MHZ,
        }
    }
}

/// Decoded PLL CPM fields. Field widths are part of the machinery; whether
/// these are the REAL silicon fields is the gated hypothesis above.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpmFields {
    pub refdiv: u8,
    pub fbdiv: u16,
    pub postdiv_exp: u8,
}

impl CpmFields {
    /// Extract the packed fields. `None` when a divider field is zero (the
    /// word cannot describe a physical PLL configuration).
    pub fn from_word(word: u32) -> Option<Self> {
        let refdiv = ((word >> 1) & 0x3F) as u8;
        let fbdiv = ((word >> 7) & 0x1FF) as u16;
        let postdiv_exp = ((word >> 17) & 0x7) as u8;
        if refdiv == 0 || fbdiv == 0 {
            return None;
        }
        Some(Self {
            refdiv,
            fbdiv,
            postdiv_exp,
        })
    }

    /// OR the fields into a word, preserving every bit outside the three
    /// field windows taken from `template` (unknown/top bits round-trip).
    pub fn into_word(self, template: u32) -> u32 {
        let mut word = template & !((0x3F << 1) | (0x1FF << 7) | (0x7 << 17));
        word |= u32::from(self.refdiv) << 1;
        word |= u32::from(self.fbdiv) << 7;
        word |= u32::from(self.postdiv_exp) << 17;
        word
    }

    /// Output frequency under the given model, in MHz.
    pub fn fout_mhz(self, model: PllModel) -> f64 {
        model.reference_mhz * f64::from(self.fbdiv)
            / (2.0 * f64::from(self.refdiv) * f64::from(1u32 << self.postdiv_exp))
    }
}

/// Best-effort field search for a target frequency: iterate every legal
/// (refdiv, postdiv_exp), solve the integer FBDIV that comes closest, keep
/// the smallest absolute error. Deterministic tie-break: smaller error, then
/// smaller refdiv, then smaller postdiv_exp. Returns the fields, the word
/// (preserving `template`'s out-of-field bits), and the achieved frequency.
/// This is a pure computation from the model — no table is consulted.
pub fn encode_for_target(
    model: PllModel,
    target_mhz: f64,
    template: u32,
) -> Option<(CpmFields, u32, f64)> {
    if !target_mhz.is_finite() || target_mhz <= 0.0 || model.reference_mhz <= 0.0 {
        return None;
    }
    let mut best: Option<(f64, CpmFields, f64)> = None;
    for refdiv in 1u8..=63 {
        for postdiv_exp in 0u8..=7 {
            let denominator = 2.0 * f64::from(refdiv) * f64::from(1u32 << postdiv_exp);
            let fbdiv_exact = target_mhz * denominator / model.reference_mhz;
            if !(1.0..=511.0).contains(&fbdiv_exact) {
                continue;
            }
            let fbdiv = fbdiv_exact.round();
            if !(1.0..=511.0).contains(&fbdiv) {
                continue;
            }
            let fields = CpmFields {
                refdiv,
                fbdiv: fbdiv as u16,
                postdiv_exp,
            };
            let achieved = fields.fout_mhz(model);
            let error = (achieved - target_mhz).abs();
            let better = match best {
                None => true,
                Some((best_error, best_fields, _)) => {
                    error < best_error
                        || (error == best_error
                            && (refdiv, postdiv_exp)
                                < (best_fields.refdiv, best_fields.postdiv_exp))
                }
            };
            if better {
                best = Some((error, fields, achieved));
            }
        }
    }
    best.map(|(_, fields, achieved)| (fields, fields.into_word(template), achieved))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MODEL: PllModel = PllModel {
        reference_mhz: H_B_PLL_REFERENCE_MHZ,
    };

    #[test]
    fn fields_round_trip_and_preserve_out_of_field_bits() {
        let word = 0xA5F0_9002u32; // arbitrary high bits incl. a top pattern
        let fields = CpmFields::from_word(word).expect("nonzero dividers");
        let rebuilt = fields.into_word(word);
        // The three field windows decode/encode identically...
        assert_eq!(CpmFields::from_word(rebuilt), Some(fields));
        // ...and every bit outside them is preserved untouched.
        let outside = !((0x3Fu32 << 1) | (0x1FF << 7) | (0x7 << 17));
        assert_eq!(rebuilt & outside, word & outside);
    }

    #[test]
    fn zero_divider_words_are_rejected_not_divided() {
        // refdiv occupies bits [6:1]; clearing bits 6..1 zeroes it.
        assert_eq!(CpmFields::from_word(0x9000_0000), None);
        // fbdiv occupies bits [16:7]; a word with those clear is refused.
        assert_eq!(CpmFields::from_word(0x0002_0000), None);
    }

    #[test]
    fn fout_matches_the_formula() {
        // 24 MHz * 8 / (2 * 1 * 1) = 96 MHz.
        let fields = CpmFields {
            refdiv: 1,
            fbdiv: 8,
            postdiv_exp: 0,
        };
        assert!((fields.fout_mhz(MODEL) - 96.0).abs() < 1e-9);
        // Doubling REFDIV halves Fout; +1 POSTDIV_EXP halves it again.
        let halved = CpmFields {
            refdiv: 2,
            fbdiv: 8,
            postdiv_exp: 1,
        };
        assert!((halved.fout_mhz(MODEL) - 24.0).abs() < 1e-9);
    }

    #[test]
    fn target_search_hits_exact_frequencies_and_stays_deterministic() {
        for target in [96.0f64, 150.0, 210.0, 240.0, 280.0] {
            let (fields, word, achieved) = encode_for_target(MODEL, target, 0x9000_0000)
                .expect("a legal configuration must exist");
            assert!(
                (achieved - target).abs() < 0.5,
                "target {target} achieved {achieved}"
            );
            assert_eq!(CpmFields::from_word(word), Some(fields));
            assert_eq!(word & 0xFFF0_0000, 0x9000_0000, "template bits preserved");
            // Deterministic: the same inputs give the same answer.
            let again = encode_for_target(MODEL, target, 0x9000_0000).unwrap();
            assert_eq!((fields, achieved), (again.0, again.2));
        }
    }

    #[test]
    fn target_search_refuses_nonpositive_and_nonfinite_targets() {
        assert!(encode_for_target(MODEL, 0.0, 0).is_none());
        assert!(encode_for_target(MODEL, -5.0, 0).is_none());
        assert!(encode_for_target(MODEL, f64::NAN, 0).is_none());
        // Unreachable targets (field arithmetic cannot express them) fail
        // closed rather than clamping.
        assert!(encode_for_target(MODEL, 1.0e9, 0).is_none());
    }

    /// H-B-PLL labeled falsification target (NOT an unlock): the doc's
    /// default word 0x90084302 decodes to REFDIV=1, FBDIV=134, POSTDIV=16
    /// -> 100.5 MHz under the 24 MHz hypothesis model. If the capture
    /// decodes this word differently, the model — not the capture — loses.
    #[test]
    fn hypothesis_decode_of_the_documented_default_word() {
        let fields = CpmFields::from_word(0x9008_4302).expect("nonzero dividers");
        assert_eq!(
            (fields.refdiv, fields.fbdiv, fields.postdiv_exp),
            (1, 134, 4)
        );
        assert!((fields.fout_mhz(MODEL) - 100.5).abs() < 1e-9);
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later
//
// A3197S frame codec — the 5-byte-preamble / 5-byte command word / CRC-8 /
// 32-bit-word wire format.
//
//   [preamble     : 5 bytes]                                  <- B5 (withheld)
//   [command word : 5 bytes]                                     field set + bit-packing
//   [payload      : N x (4 LE bytes + CRC-8)]                    per-word CRC = B3 model
//
// Command word layout (2026-08-29 structural refactor per the adjudicated
// layout in
// §A5 — replaces our earlier 3-byte-header structural guess, which the
// adjudication ruled WRONG; see P0-4. The LAYOUT is machinery; the VALUES —
// preamble bytes (B5), CRC model params (B3), register addresses (B4), the
// broadcast sentinel (B4) — stay fail-closed until OUR bench captures land):
//
//   b0 = chip[7:0]
//   b1 = reg[5:2] << 4 | mode[1:0] << 2 | chip[9:8]
//   b2 = reg[13:6]
//   b3 = word count
//   b4 = CRC-8 over b0..b3
//
// The register field carries a WORD address (reg[1:0] is dropped on the wire;
// every register is 4-byte aligned). Mode INIT replaces the whole command word
// with a fixed FF FF FF FF pattern + CRC (chain broadcast/reset class frames).
//
// The `crc8()` routine and the encode/decode MACHINERY are fully testable
// because round-trip correctness (`decode(encode(x)) == x`, CRC catches
// corruption) is a PROPERTY that holds for ANY self-consistent (preamble, poly)
// pair. The withheld REAL values live in `A3197S_CRC8` / `A3197S_PREAMBLE` and
// gate `FrameCodec::production()`. A test / capture-replay harness injects a
// clearly-synthetic codec to exercise the machinery; real captured params drop
// into the same seam when B3/B5 land.

use crate::bench_confirm::{BenchConfirm, BenchPending, B3, B4, B5};

/// Number of preamble bytes (structure disclosed; the bytes are B5).
pub const PREAMBLE_LEN: usize = 5;

/// Fixed command-word byte count { b0..b3 fields, CRC }.
pub const COMMAND_LEN: usize = 5;

/// Largest on-wire chip id (10-bit field: b1[1:0] << 8 | b0).
pub const MAX_CHIP_ID: u16 = 0x3FF;

/// Largest register address the 14-bit wire field can carry (word-aligned).
pub const MAX_REGISTER: u16 = 0x3F_FC;

// ── CRC-8 ───────────────────────────────────────────────────────────────────

/// Parameters for a CRC-8 (Rocksoft-style model plus a byte-order switch).
/// The A3197S poly/init/reflect/xor are withheld (B3); the model also supports
/// the reverse-byte-order application the adjudicated evidence describes (§A7 —
/// bytes fed to the CRC engine last-to-first), so a captured model drops in
/// whole. This struct lets the machinery run against a KNOWN model for
/// self-checks and against captured params once B3 is recovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Crc8Params {
    pub poly: u8,
    pub init: u8,
    pub reflect_in: bool,
    pub reflect_out: bool,
    pub xor_out: u8,
    /// Feed the bytes to the CRC engine in reverse order (last byte first).
    /// Part of the application model, not the Rocksoft parameters proper.
    pub reverse_bytes: bool,
}

impl Crc8Params {
    /// CRC-8/SMBUS (poly 0x07, init 0x00, no reflection, forward byte order).
    /// Check("123456789")=0xF4. Used ONLY as a known-answer self-check of the
    /// `crc8()` routine — this is NOT claimed to be the A3197S poly (B3).
    pub const SMBUS: Crc8Params = Crc8Params {
        poly: 0x07,
        init: 0x00,
        reflect_in: false,
        reflect_out: false,
        xor_out: 0x00,
        reverse_bytes: false,
    };

    /// CRC-8/MAXIM-DOW (poly 0x31, init 0x00, reflected in+out, forward byte
    /// order). Check=0xA1. A second known model that exercises the reflection
    /// path.
    pub const MAXIM: Crc8Params = Crc8Params {
        poly: 0x31,
        init: 0x00,
        reflect_in: true,
        reflect_out: true,
        xor_out: 0x00,
        reverse_bytes: false,
    };

    /// The SMBUS model with the reverse-byte-order application switched on —
    /// exercises the reverse path against a re-computable known model.
    pub const SMBUS_REVERSED: Crc8Params = Crc8Params {
        reverse_bytes: true,
        ..Crc8Params::SMBUS
    };
}

#[inline]
fn reflect8(mut b: u8) -> u8 {
    let mut r = 0u8;
    for _ in 0..8 {
        r = (r << 1) | (b & 1);
        b >>= 1;
    }
    r
}

fn crc8_forward(params: &Crc8Params, data: &[u8]) -> u8 {
    let mut crc = params.init;
    for &byte in data {
        let b = if params.reflect_in {
            reflect8(byte)
        } else {
            byte
        };
        crc ^= b;
        for _ in 0..8 {
            if crc & 0x80 != 0 {
                crc = (crc << 1) ^ params.poly;
            } else {
                crc <<= 1;
            }
        }
    }
    if params.reflect_out {
        crc = reflect8(crc);
    }
    crc ^ params.xor_out
}

/// Compute a CRC-8 over `data` for the given model. Pure and total — correct
/// for any `Crc8Params`, which is exactly why the framing machinery is testable
/// without knowing the withheld A3197S polynomial. Honors the model's
/// `reverse_bytes` application order.
pub fn crc8(params: &Crc8Params, data: &[u8]) -> u8 {
    if params.reverse_bytes {
        let mut rev = data.to_vec();
        rev.reverse();
        crc8_forward(params, &rev)
    } else {
        crc8_forward(params, data)
    }
}

// ── Withheld framing values ─────────────────────────────────────────────────

/// The 5 preamble bytes — WITHHELD (B5).
pub const A3197S_PREAMBLE: BenchConfirm<[u8; PREAMBLE_LEN]> = BenchConfirm::unset(B5);

/// CRC-8 model (poly/init/reflect/xor + application byte order) — BLANKED in
/// the report (B3).
pub const A3197S_CRC8: BenchConfirm<Crc8Params> = BenchConfirm::unset(B3);

/// Broadcast chip-id sentinel — part of the withheld addressing map (B4).
pub const BROADCAST_ADDR: BenchConfirm<u16> = BenchConfirm::unset(B4);

// ── Command word ────────────────────────────────────────────────────────────

/// Command mode carried in b1[3:2]. Wire discriminants are part of the
/// adjudicated structural layout (§A5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Mode {
    Read = 0,
    Write = 1,
    /// Speed-change handshake frame (divisor rides the register field).
    Baud = 2,
    /// Chain broadcast/reset class — fixed FF FF FF FF command word.
    Init = 3,
}

impl Mode {
    fn from_b1(b1: u8) -> Self {
        match (b1 >> 2) & 0x3 {
            0 => Mode::Read,
            1 => Mode::Write,
            2 => Mode::Baud,
            _ => Mode::Init,
        }
    }
}

/// Frame target: a specific chip (0..=11 on Nano 3S / 0..=159 on Q) or
/// broadcast. Resolving `Broadcast` to the wire id needs the B4 sentinel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Address {
    Chip(u16),
    Broadcast,
}

impl Address {
    /// Resolve to the on-wire 10-bit chip id. `Broadcast` needs the withheld
    /// B4 sentinel and fails closed until it is confirmed.
    pub fn to_chip_id(self) -> Result<u16, BenchPending> {
        match self {
            Address::Chip(n) => Ok(n),
            Address::Broadcast => BROADCAST_ADDR.get(),
        }
    }
}

/// The fixed INIT-mode command-word body: an unaddressed FF pattern.
const INIT_COMMAND_BODY: [u8; 4] = [0xFF, 0xFF, 0xFF, 0xFF];

/// A decoded frame body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedFrame {
    pub chip: u16,
    pub register: u16,
    pub mode: Mode,
    pub words: Vec<u32>,
}

/// Errors from the frame codec (distinct from a BENCH_CONFIRM gate).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    #[error("frame too short: need at least {need} bytes, got {got}")]
    TooShort { need: usize, got: usize },
    #[error("preamble mismatch")]
    PreambleMismatch,
    #[error("command-word CRC-8 mismatch (got 0x{got:02X}, want 0x{want:02X})")]
    CommandCrc { got: u8, want: u8 },
    #[error("payload word {index} CRC-8 mismatch (got 0x{got:02X}, want 0x{want:02X})")]
    WordCrc { index: usize, got: u8, want: u8 },
    #[error("truncated payload: command declares {declared} words, only {present} present")]
    TruncatedPayload { declared: usize, present: usize },
    #[error("word count {0} exceeds the 8-bit command field")]
    WordCountOverflow(usize),
    #[error("chip id 0x{0:X} exceeds the 10-bit wire field")]
    ChipIdOverflow(u16),
    #[error("register 0x{0:X} is not 4-byte aligned (wire field drops reg[1:0])")]
    UnalignedRegister(u16),
    #[error("register 0x{0:X} exceeds the 14-bit wire field")]
    RegisterOverflow(u16),
    #[error("{0}")]
    BenchPending(#[from] BenchPending),
}

/// A resolved frame codec: the concrete preamble + CRC model to serialize with.
///
/// `production()` resolves the WITHHELD B3/B5 values and therefore fails closed
/// today. `synthetic()` is the TEST / CAPTURE-REPLAY seam: hand it captured (or
/// clearly-synthetic) params to exercise / validate the wire machinery.
#[derive(Debug, Clone, Copy)]
pub struct FrameCodec {
    preamble: [u8; PREAMBLE_LEN],
    crc: Crc8Params,
}

impl FrameCodec {
    /// Build the real codec from the bench-confirmed framing values. Returns a
    /// loud `BenchPending` (B5 or B3) until they are recovered.
    pub fn production() -> Result<Self, BenchPending> {
        Ok(Self {
            preamble: A3197S_PREAMBLE.get()?,
            crc: A3197S_CRC8.get()?,
        })
    }

    /// TEST / CAPTURE-REPLAY ONLY. Construct a codec from explicit params —
    /// either a clearly-synthetic pair (to test the machinery) or the bytes/poly
    /// recovered from a real logic-analyzer capture (to validate against a
    /// golden trace). This is the exact drop-in point for captured framing
    /// constants.
    pub const fn synthetic(preamble: [u8; PREAMBLE_LEN], crc: Crc8Params) -> Self {
        Self { preamble, crc }
    }

    pub const fn preamble(&self) -> [u8; PREAMBLE_LEN] {
        self.preamble
    }
    pub const fn crc_params(&self) -> Crc8Params {
        self.crc
    }

    /// Build the 5-byte command word (b0..b4) for the given fields via the
    /// general builder (all modes, including addressed mode-3 forms such as
    /// chip-last signaling where the value rides `reg << 13`).
    fn command_word(&self, chip: u16, mode: Mode, register: u16, word_count: u8) -> [u8; 5] {
        let mut word = [0u8; 5];
        word[0] = (chip & 0xFF) as u8;
        word[1] = (((register & 0x3C) << 2) | ((mode as u16) << 2) | ((chip >> 8) & 0x3)) as u8;
        word[2] = (register >> 6) as u8;
        word[3] = word_count;
        word[4] = crc8(&self.crc, &word[..4]);
        word
    }

    /// Encode a chain-broadcast reset-class frame: the fixed `FF FF FF FF`
    /// command body + CRC replaces the addressed encoding entirely.
    ///
    /// Bus-layer pacing note (capture-gated hypothesis, §A5): broadcast frames
    /// are observed to go out prefix-first with a short gap before the payload
    /// words; a real bus driver may split this buffer at `PREAMBLE_LEN +
    /// COMMAND_LEN` and insert that delay. The codec itself emits one
    /// contiguous buffer.
    pub fn encode_broadcast_init(&self, words: &[u32]) -> Result<Vec<u8>, FrameError> {
        if words.len() > u8::MAX as usize {
            return Err(FrameError::WordCountOverflow(words.len()));
        }
        let mut word = [0u8; 5];
        word[..4].copy_from_slice(&INIT_COMMAND_BODY);
        word[4] = crc8(&self.crc, &word[..4]);

        let mut out = Vec::with_capacity(PREAMBLE_LEN + COMMAND_LEN + words.len() * (4 + 1));
        out.extend_from_slice(&self.preamble);
        out.extend_from_slice(&word);
        for w in words {
            let wb = w.to_le_bytes();
            out.extend_from_slice(&wb);
            out.push(crc8(&self.crc, &wb));
        }
        Ok(out)
    }

    /// Encode a frame: preamble, 5-byte command word, then each 32-bit payload
    /// word (little-endian) followed by its own CRC-8. `words` are already in
    /// their on-wire values (the work module applies B1/B2 orders before
    /// calling this). For the unaddressed broadcast/reset form use
    /// [`FrameCodec::encode_broadcast_init`].
    pub fn encode(
        &self,
        addr: Address,
        register: u16,
        mode: Mode,
        words: &[u32],
    ) -> Result<Vec<u8>, FrameError> {
        if words.len() > u8::MAX as usize {
            return Err(FrameError::WordCountOverflow(words.len()));
        }
        let chip = match addr {
            Address::Chip(n) => {
                if n > MAX_CHIP_ID {
                    return Err(FrameError::ChipIdOverflow(n));
                }
                n
            }
            Address::Broadcast => BROADCAST_ADDR.get().map_err(FrameError::from)?,
        };
        // The register field carries reg[13:2] only — values must be word
        // aligned and inside the field. (The speed-change frame rides its
        // divisor as an aligned `m << 6` value, so Baud frames satisfy this.)
        if register & 0x3 != 0 {
            return Err(FrameError::UnalignedRegister(register));
        }
        if register > MAX_REGISTER {
            return Err(FrameError::RegisterOverflow(register));
        }

        let command = self.command_word(chip, mode, register, words.len() as u8);
        let mut out = Vec::with_capacity(PREAMBLE_LEN + COMMAND_LEN + words.len() * (4 + 1));
        out.extend_from_slice(&self.preamble);
        out.extend_from_slice(&command);
        for w in words {
            let wb = w.to_le_bytes();
            out.extend_from_slice(&wb);
            out.push(crc8(&self.crc, &wb));
        }
        Ok(out)
    }

    /// Decode a frame produced by `encode` (or a real capture using the same
    /// codec). Verifies the preamble, the command-word CRC-8, and every
    /// per-word CRC-8. For Mode::Init frames the decoded chip/register fields
    /// carry the fixed-pattern reconstruction and are not meaningful.
    pub fn decode(&self, bytes: &[u8]) -> Result<DecodedFrame, FrameError> {
        let min = PREAMBLE_LEN + COMMAND_LEN;
        if bytes.len() < min {
            return Err(FrameError::TooShort {
                need: min,
                got: bytes.len(),
            });
        }
        if bytes[..PREAMBLE_LEN] != self.preamble {
            return Err(FrameError::PreambleMismatch);
        }
        let command = &bytes[PREAMBLE_LEN..PREAMBLE_LEN + 4];
        let cmd_crc = bytes[PREAMBLE_LEN + 4];
        let want = crc8(&self.crc, command);
        if cmd_crc != want {
            return Err(FrameError::CommandCrc { got: cmd_crc, want });
        }

        let is_init = *command == INIT_COMMAND_BODY;
        let (chip, register, mode, declared) = if is_init {
            // The fixed INIT body's b3 byte (0xFF) is part of the pattern, not
            // a word count; the payload extent carries the count instead.
            let declared = (bytes.len() - min) / (4 + 1);
            (MAX_CHIP_ID, 0, Mode::Init, declared)
        } else {
            let chip = (((command[1] & 0x3) as u16) << 8) | command[0] as u16;
            let register =
                ((((command[1] as u16) >> 4) << 2) | ((command[2] as u16) << 6)) & MAX_REGISTER;
            (
                chip,
                register,
                Mode::from_b1(command[1]),
                command[3] as usize,
            )
        };

        let mut words = Vec::with_capacity(declared);
        let mut pos = min;
        for index in 0..declared {
            if pos + 4 + 1 > bytes.len() {
                return Err(FrameError::TruncatedPayload {
                    declared,
                    present: index,
                });
            }
            let wb = [bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]];
            let got = bytes[pos + 4];
            let want = crc8(&self.crc, &wb);
            if got != want {
                return Err(FrameError::WordCrc { index, got, want });
            }
            words.push(u32::from_le_bytes(wb));
            pos += 5;
        }
        Ok(DecodedFrame {
            chip,
            register,
            mode,
            words,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── crc8 known-answer self-checks (independent of the withheld B3 poly) ──

    #[test]
    fn crc8_smbus_known_answer() {
        // The canonical CRC-8/SMBUS check vector.
        assert_eq!(crc8(&Crc8Params::SMBUS, b"123456789"), 0xF4);
    }

    #[test]
    fn crc8_maxim_known_answer_exercises_reflection() {
        assert_eq!(crc8(&Crc8Params::MAXIM, b"123456789"), 0xA1);
    }

    #[test]
    fn crc8_reverse_byte_order_changes_and_is_self_consistent() {
        let data = [0xDE, 0xAD, 0xBE, 0xEF];
        let fwd = crc8(&Crc8Params::SMBUS, &data);
        let rev = crc8(&Crc8Params::SMBUS_REVERSED, &data);
        assert_ne!(fwd, rev, "application order must matter for 4+ byte inputs");
        // The reversed application equals the forward CRC of the reversed data.
        let mut flipped = data;
        flipped.reverse();
        assert_eq!(rev, crc8(&Crc8Params::SMBUS, &flipped));
    }

    #[test]
    fn crc8_detects_single_bit_flips() {
        let a = crc8(&Crc8Params::SMBUS, &[0xDE, 0xAD, 0xBE, 0xEF]);
        let b = crc8(&Crc8Params::SMBUS, &[0xDE, 0xAD, 0xBE, 0xEE]);
        assert_ne!(a, b);
    }

    #[test]
    fn reflect8_is_an_involution() {
        for b in 0u8..=255 {
            assert_eq!(reflect8(reflect8(b)), b);
        }
    }

    // ── command-word bit layout (structural pin, §A5 layout) ──

    #[test]
    fn command_word_bits_pin_the_adjudicated_layout() {
        // chip 0x123 (10-bit), Write, reg 0xABC (word-aligned), 2 words:
        //   b0 = 0x23
        //   b1 = (0xABC & 0x3C)<<2 | Write<<2 | (0x123>>8)&3 = 0xF0|0x04|0x01
        //   b2 = 0xABC >> 6 = 0x2A
        //   b3 = 2
        let codec = synth_codec();
        let frame = codec
            .encode(Address::Chip(0x123), 0x0ABC, Mode::Write, &[1, 2])
            .unwrap();
        assert_eq!(frame[PREAMBLE_LEN], 0x23, "b0 = chip[7:0]");
        assert_eq!(
            frame[PREAMBLE_LEN + 1],
            0xF5,
            "b1 = reg[5:2]<<4|mode<<2|chip[9:8]"
        );
        assert_eq!(frame[PREAMBLE_LEN + 2], 0x2A, "b2 = reg[13:6]");
        assert_eq!(frame[PREAMBLE_LEN + 3], 2, "b3 = word count");
        // b4 is the CRC over b0..b3 with the codec model (forward order here).
        assert_eq!(
            frame[PREAMBLE_LEN + 4],
            crc8(&codec.crc_params(), &[0x23, 0xF5, 0x2A, 0x02])
        );
    }

    #[test]
    fn init_mode_uses_the_fixed_broadcast_body() {
        let codec = synth_codec();
        let frame = codec.encode_broadcast_init(&[0xA5A5_A5A5]).unwrap();
        assert_eq!(&frame[PREAMBLE_LEN..PREAMBLE_LEN + 4], &[0xFF; 4]);
        assert_eq!(
            frame[PREAMBLE_LEN + 4],
            crc8(&codec.crc_params(), &[0xFF, 0xFF, 0xFF, 0xFF])
        );
        let decoded = codec.decode(&frame).unwrap();
        assert_eq!(decoded.mode, Mode::Init);
        assert_eq!(decoded.words, vec![0xA5A5_A5A5]);
    }

    #[test]
    fn addressed_init_form_carries_value_shifted_into_the_register_field() {
        // Chip-last signaling (§A5 layout note): mode 3 via the GENERAL builder
        // with the value riding `reg = value << 13` — distinct from the fixed
        // broadcast body. The exact value encoding is capture-gated; the
        // structural round-trip is exercised here.
        let codec = synth_codec();
        let frame = codec
            .encode(Address::Chip(0), 1u16 << 13, Mode::Init, &[])
            .unwrap();
        // reg bits [5:2] of 0x2000 are 0, mode 3 -> b1 = 0x0C, b2 = 0x2000>>6.
        assert_eq!(
            &frame[PREAMBLE_LEN..PREAMBLE_LEN + 4],
            &[0x00, 0x0C, 0x80, 0x00]
        );
        let decoded = codec.decode(&frame).unwrap();
        assert_eq!(decoded.mode, Mode::Init);
        assert_eq!(decoded.register, 1 << 13);
    }

    #[test]
    fn unaligned_or_oversized_fields_are_refused() {
        let codec = synth_codec();
        assert!(matches!(
            codec.encode(Address::Chip(1), 0x021, Mode::Write, &[]),
            Err(FrameError::UnalignedRegister(0x021))
        ));
        assert!(matches!(
            codec.encode(Address::Chip(0x400), 0x20, Mode::Write, &[]),
            Err(FrameError::ChipIdOverflow(0x400))
        ));
        assert!(matches!(
            codec.encode(Address::Chip(1), 0x4000, Mode::Write, &[]),
            Err(FrameError::RegisterOverflow(0x4000))
        ));
    }

    // ── framing machinery round-trip (synthetic codec) ──

    fn synth_codec() -> FrameCodec {
        // Clearly-synthetic preamble + a KNOWN crc model. NOT the real A3197S
        // values (B3/B5 remain withheld) — just enough to test the machinery.
        FrameCodec::synthetic([0xA5, 0x3C, 0x96, 0x69, 0x5A], Crc8Params::SMBUS)
    }

    #[test]
    fn round_trip_preserves_command_and_words() {
        let codec = synth_codec();
        let words = [0x0102_0304u32, 0xDEAD_BEEF, 0x0000_0001];
        let frame = codec
            .encode(Address::Chip(0x07), 0x0230, Mode::Write, &words)
            .unwrap();
        let decoded = codec.decode(&frame).unwrap();
        assert_eq!(decoded.chip, 0x07);
        assert_eq!(decoded.register, 0x0230);
        assert_eq!(decoded.mode, Mode::Write);
        assert_eq!(decoded.words, words);
    }

    #[test]
    fn round_trip_ten_bit_chip_ids_at_the_rail() {
        let codec = synth_codec();
        for chip in [0u16, 1, 0x1FF, MAX_CHIP_ID] {
            let frame = codec
                .encode(Address::Chip(chip), 0x0210, Mode::Read, &[])
                .unwrap();
            assert_eq!(codec.decode(&frame).unwrap().chip, chip);
        }
    }

    #[test]
    fn round_trip_baud_mode_carries_the_divisor_as_an_aligned_shift() {
        // The speed-change frame rides its divisor in the register field as an
        // aligned `m << 6` value (§A2 layout hypothesis — B10-capture-gated),
        // e.g. m = 209 (the init-speed divisor) -> 0x3440, which b2 carries
        // directly as `reg >> 6`.
        let codec = synth_codec();
        let m: u16 = 209;
        let frame = codec
            .encode(Address::Chip(0), m << 6, Mode::Baud, &[])
            .unwrap();
        assert_eq!(frame[PREAMBLE_LEN + 2], m as u8, "b2 carries the divisor");
        let decoded = codec.decode(&frame).unwrap();
        assert_eq!(decoded.mode, Mode::Baud);
        assert_eq!(decoded.register, m << 6);
    }

    #[test]
    fn round_trip_with_reverse_order_crc_model() {
        // The machinery is property-correct under the reverse-application model
        // the adjudicated evidence describes (§A7).
        let codec =
            FrameCodec::synthetic([0x5C, 0xA5, 0x3C, 0x96, 0x69], Crc8Params::SMBUS_REVERSED);
        let frame = codec
            .encode(Address::Chip(4), 0x0220, Mode::Write, &[0x1122_3344])
            .unwrap();
        let decoded = codec.decode(&frame).unwrap();
        assert_eq!(decoded.words, vec![0x1122_3344]);
    }

    #[test]
    fn decode_rejects_wrong_preamble() {
        let codec = synth_codec();
        let mut frame = codec
            .encode(Address::Chip(1), 0x0220, Mode::Write, &[0x11])
            .unwrap();
        frame[0] ^= 0xFF;
        assert_eq!(codec.decode(&frame), Err(FrameError::PreambleMismatch));
    }

    #[test]
    fn decode_catches_corrupted_payload_word_via_crc() {
        let codec = synth_codec();
        let mut frame = codec
            .encode(Address::Chip(2), 0x0220, Mode::Write, &[0xCAFE_F00D])
            .unwrap();
        // Corrupt a payload byte (after preamble+command word).
        let word0 = PREAMBLE_LEN + COMMAND_LEN;
        frame[word0] ^= 0x01;
        match codec.decode(&frame) {
            Err(FrameError::WordCrc { index: 0, .. }) => {}
            other => panic!("expected WordCrc, got {other:?}"),
        }
    }

    #[test]
    fn decode_catches_corrupted_command_via_crc() {
        let codec = synth_codec();
        let mut frame = codec
            .encode(Address::Chip(3), 0x0220, Mode::Write, &[0x1])
            .unwrap();
        frame[PREAMBLE_LEN + 1] ^= 0x01; // flip inside the command word
        match codec.decode(&frame) {
            Err(FrameError::CommandCrc { .. }) => {}
            other => panic!("expected CommandCrc, got {other:?}"),
        }
    }

    // ── the withheld values fail closed ──

    #[test]
    fn production_codec_fails_closed_on_withheld_preamble_or_poly() {
        let err = FrameCodec::production().expect_err("must fail closed");
        // B5 (preamble) is resolved first.
        assert_eq!(err.id(), "B5");
    }

    #[test]
    fn broadcast_address_fails_closed() {
        let err = Address::Broadcast
            .to_chip_id()
            .expect_err("sentinel withheld");
        assert_eq!(err.id(), "B4");
        // A concrete chip address does not need any withheld value.
        assert_eq!(Address::Chip(9).to_chip_id().unwrap(), 9);
    }

    #[test]
    fn broadcast_encode_fails_closed_without_the_sentinel() {
        let codec = synth_codec();
        let err = codec
            .encode(Address::Broadcast, 0x0220, Mode::Write, &[])
            .expect_err("broadcast needs the B4 sentinel");
        match err {
            FrameError::BenchPending(p) => assert_eq!(p.id(), "B4"),
            other => panic!("expected B4 BenchPending, got {other:?}"),
        }
    }
}

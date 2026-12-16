// SPDX-License-Identifier: GPL-3.0-only
//! Read-only S23e U2H FR-1.8 FPGA observations, separate from the S9 owner.
//!
//! Grounded in cminer SHA256 d334bd6c6307fa83121571c02c64c99eff29590e6c8de1945a5d77470c7beff1:
//! table 0x27bdb0, presence 0x518d8, nonce count 0x52298, pump 0x51e88,
//! chip-ID formatting 0x51898, and field descriptors 0x27c688..0x27c6c8.
//! This module supplies no device opener, MMIO adapter, write operation,
//! runtime admission or electrical permission. A caller must explicitly select
//! this ABI; matching version bytes or aperture length cannot identify it.
//!
//! In particular, S23e offset 0x80 is RESET_CHAIN. The classic S9 owner's
//! queued-work meaning at that offset must not cross into this owner.
//! Captured words are observations, not coherent/fresh physical attestations.
//! Do not acquire a capture by bulk-reading live MMIO: its nonce FIFO ports
//! have separate semantics and are absent from this diagnostic query set.

#![forbid(unsafe_code)]

use std::convert::Infallible;
use std::fmt;

pub const ABI_ID: &str = "s23e-u2h-fr1.8-260921";
pub const REGISTER_APERTURE_BYTES: usize = 0x1200;
pub const RESET_CHAIN_OFFSET: u32 = 0x80;

/// Only observation registers; no FIFO pop port, reset, flush or work control.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticRegister {
    HardwareVersion,
    HashOnPlug,
    WorkFifoState,
    NonceNumberInFifo,
    PumpStatus,
    ChipIdLow,
    ChipIdHigh,
    CrcErrorCount,
}

impl DiagnosticRegister {
    pub const ALL: [Self; 8] = [
        Self::HardwareVersion,
        Self::HashOnPlug,
        Self::WorkFifoState,
        Self::NonceNumberInFifo,
        Self::PumpStatus,
        Self::ChipIdLow,
        Self::ChipIdHigh,
        Self::CrcErrorCount,
    ];

    pub const fn offset(self) -> u32 {
        match self {
            Self::HardwareVersion => 0x00,
            Self::HashOnPlug => 0x08,
            Self::WorkFifoState => 0x0c,
            Self::NonceNumberInFifo => 0x18,
            Self::PumpStatus => 0xd0,
            Self::ChipIdLow => 0xf0,
            Self::ChipIdHigh => 0xf4,
            Self::CrcErrorCount => 0xf8,
        }
    }

    pub fn from_offset(offset: u32) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|register| register.offset() == offset)
    }
}

/// An explicitly supplied S23e word reader. No stock S9 adapter is provided.
pub trait ReadWords {
    type Error;
    fn read_word(&mut self, register: DiagnosticRegister) -> Result<u32, Self::Error>;
}

#[derive(Debug, PartialEq, Eq)]
pub struct ReadFailure<E> {
    pub register: DiagnosticRegister,
    pub source: E,
}

impl<E: fmt::Display> fmt::Display for ReadFailure<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "S23e U2H {:?} read failed: {}",
            self.register, self.source
        )
    }
}

/// A successfully obtained word, not a signed transport-error sentinel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresenceObservation {
    pub raw: u32,
}

impl PresenceObservation {
    /// Stock enumerates exactly bits 0..15, ascending. These are selector IDs,
    /// not an assertion that sixteen physical hashboards can be populated.
    pub fn selectors(self) -> Vec<u8> {
        (0..16)
            .filter(|bit| self.raw & (1u32 << bit) != 0)
            .collect()
    }

    pub const fn uninterpreted_upper_bits(self) -> u32 {
        self.raw & 0xffff_0000
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardwareVersionObservation {
    pub raw: u32,
    pub revision: u16,
    pub engine_bypass: bool,
    pub header_enable: bool,
    pub uninterpreted_bits: u32,
}

impl HardwareVersionObservation {
    pub const fn decode(raw: u32) -> Self {
        Self {
            raw,
            revision: raw as u16,
            engine_bypass: raw & (1 << 29) != 0,
            header_enable: raw & (1 << 30) != 0,
            uninterpreted_bits: raw & 0x9fff_0000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NonceFifoObservation {
    pub raw: u32,
    /// The masked 13-bit counter. A unit's physical size is not established.
    pub counter_units: u16,
    /// Stock's shifted count controls a loop consuming four-word replies.
    pub complete_replies: u16,
    /// One counter unit remains after that integer division by two.
    pub odd_counter_remainder: bool,
    pub uninterpreted_bits: u32,
}

impl NonceFifoObservation {
    pub const fn decode(raw: u32) -> Self {
        let counter_units = (raw & 0x1fff) as u16;
        Self {
            raw,
            counter_units,
            complete_replies: counter_units >> 1,
            odd_counter_remainder: counter_units & 1 != 0,
            uninterpreted_bits: raw & !0x1fff,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PumpStatusObservation {
    pub raw: u32,
    /// Exact low byte copied to stock's auxiliary output.
    pub stock_raw_byte: u8,
    /// Stock returns this three-bit value. It does not establish water flow,
    /// pump health, sensor freshness or a cooling permit.
    pub stock_status: u8,
}

impl PumpStatusObservation {
    pub const fn decode(raw: u32) -> Self {
        Self {
            raw,
            stock_raw_byte: raw as u8,
            stock_status: (raw & 7) as u8,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Diagnostics {
    pub hardware_version: HardwareVersionObservation,
    pub presence: PresenceObservation,
    pub work_fifo_state_raw: u32,
    pub nonce_fifo: NonceFifoObservation,
    pub pump: PumpStatusObservation,
    pub chip_id_low: u32,
    pub chip_id_high: u32,
    pub crc_error_word_raw: u32,
}

impl Diagnostics {
    pub fn chip_id_text(self) -> String {
        format!("{:08x}{:08x}", self.chip_id_high, self.chip_id_low)
    }
}

/// Own the supplied reader under this ABI. Construction grants no device lease.
pub struct ReadOnlyS23eU2h<R> {
    reader: R,
}

impl<R: ReadWords> ReadOnlyS23eU2h<R> {
    pub fn new(reader: R) -> Self {
        Self { reader }
    }

    fn read(&mut self, register: DiagnosticRegister) -> Result<u32, ReadFailure<R::Error>> {
        self.reader
            .read_word(register)
            .map_err(|source| ReadFailure { register, source })
    }

    pub fn presence(&mut self) -> Result<PresenceObservation, ReadFailure<R::Error>> {
        self.read(DiagnosticRegister::HashOnPlug)
            .map(|raw| PresenceObservation { raw })
    }

    pub fn diagnostics(&mut self) -> Result<Diagnostics, ReadFailure<R::Error>> {
        let hardware_version =
            HardwareVersionObservation::decode(self.read(DiagnosticRegister::HardwareVersion)?);
        let presence = self.presence()?;
        let work_fifo_state_raw = self.read(DiagnosticRegister::WorkFifoState)?;
        let nonce_fifo =
            NonceFifoObservation::decode(self.read(DiagnosticRegister::NonceNumberInFifo)?);
        let pump = PumpStatusObservation::decode(self.read(DiagnosticRegister::PumpStatus)?);
        let chip_id_low = self.read(DiagnosticRegister::ChipIdLow)?;
        let chip_id_high = self.read(DiagnosticRegister::ChipIdHigh)?;
        let crc_error_word_raw = self.read(DiagnosticRegister::CrcErrorCount)?;
        Ok(Diagnostics {
            hardware_version,
            presence,
            work_fifo_state_raw,
            nonce_fifo,
            pump,
            chip_id_low,
            chip_id_high,
            crc_error_word_raw,
        })
    }

    pub fn into_inner(self) -> R {
        self.reader
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureSizeError {
    pub actual: usize,
}

impl fmt::Display for CaptureSizeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "expected {REGISTER_APERTURE_BYTES} captured S23e register bytes, got {}",
            self.actual
        )
    }
}

/// Immutable, already captured bytes. This adapter never opens or maps a device.
pub struct CapturedRegisters<'a> {
    bytes: &'a [u8],
}

impl<'a> CapturedRegisters<'a> {
    pub fn from_le_bytes(bytes: &'a [u8]) -> Result<Self, CaptureSizeError> {
        if bytes.len() != REGISTER_APERTURE_BYTES {
            return Err(CaptureSizeError {
                actual: bytes.len(),
            });
        }
        Ok(Self { bytes })
    }
}

impl ReadWords for CapturedRegisters<'_> {
    type Error = Infallible;

    fn read_word(&mut self, register: DiagnosticRegister) -> Result<u32, Self::Error> {
        let at = register.offset() as usize;
        // The closed enum's highest offset is 0xf8, inside the checked 0x1200 bytes.
        Ok(u32::from_le_bytes([
            self.bytes[at],
            self.bytes[at + 1],
            self.bytes[at + 2],
            self.bytes[at + 3],
        ]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq, Eq)]
    enum FakeError {
        Unavailable,
    }

    #[derive(Default)]
    struct FakeReader {
        reads: Vec<DiagnosticRegister>,
        fail_at: Option<DiagnosticRegister>,
    }

    impl ReadWords for FakeReader {
        type Error = FakeError;
        fn read_word(&mut self, register: DiagnosticRegister) -> Result<u32, Self::Error> {
            self.reads.push(register);
            if self.fail_at == Some(register) {
                Err(FakeError::Unavailable)
            } else {
                Ok(0x8000_8421)
            }
        }
    }

    #[test]
    fn unsigned_presence_matches_native_sixteen_bit_loop_without_s9_sentinel() {
        for raw in [0x0000_8421, 0x8000_8421, 0xffff_8421] {
            let seen = PresenceObservation { raw };
            assert_eq!(seen.selectors(), [0, 5, 10, 15]);
            assert_eq!(seen.uninterpreted_upper_bits(), raw & 0xffff_0000);
        }
        assert!(PresenceObservation { raw: 0xffff_0000 }
            .selectors()
            .is_empty());
        assert_eq!(
            PresenceObservation { raw: u32::MAX }.selectors(),
            (0..16).collect::<Vec<_>>()
        );
        assert!(PresenceObservation { raw: 0 }.selectors().is_empty());
    }

    #[test]
    fn transport_error_remains_typed_and_does_not_manufacture_empty_presence() {
        let reader = FakeReader {
            fail_at: Some(DiagnosticRegister::HashOnPlug),
            ..Default::default()
        };
        let mut owner = ReadOnlyS23eU2h::new(reader);
        assert_eq!(
            owner.presence(),
            Err(ReadFailure {
                register: DiagnosticRegister::HashOnPlug,
                source: FakeError::Unavailable
            })
        );
        assert_eq!(owner.into_inner().reads, [DiagnosticRegister::HashOnPlug]);
    }

    #[test]
    fn diagnostic_plan_never_reads_reset_controls_or_destructive_fifo_ports() {
        let mut owner = ReadOnlyS23eU2h::new(FakeReader::default());
        assert_eq!(
            owner.diagnostics().unwrap().presence.selectors(),
            [0, 5, 10, 15]
        );
        let reads = owner.into_inner().reads;
        assert_eq!(reads, DiagnosticRegister::ALL);
        assert_eq!(
            reads.iter().map(|r| r.offset()).collect::<Vec<_>>(),
            [0, 8, 12, 24, 208, 240, 244, 248]
        );
        for control in [0x10, 0x14, 0x1c, 0x30, 0x34, 0x80, 0x84, 0xd4, 0x100] {
            assert!(
                DiagnosticRegister::from_offset(control).is_none(),
                "{control:#x}"
            );
        }
        assert_eq!(RESET_CHAIN_OFFSET, 0x80);
    }

    #[test]
    fn failing_each_diagnostic_read_stops_at_the_exact_failed_register() {
        for (index, register) in DiagnosticRegister::ALL.into_iter().enumerate() {
            let mut owner = ReadOnlyS23eU2h::new(FakeReader {
                fail_at: Some(register),
                ..Default::default()
            });
            assert_eq!(
                owner.diagnostics(),
                Err(ReadFailure {
                    register,
                    source: FakeError::Unavailable
                })
            );
            assert_eq!(owner.into_inner().reads, DiagnosticRegister::ALL[..=index]);
        }
    }

    #[test]
    fn nonce_counter_is_thirteen_bits_and_shift_counts_four_word_replies() {
        for (raw, units, replies, remainder) in [
            (0, 0, 0, false),
            (1, 1, 0, true),
            (2, 2, 1, false),
            (0x400, 1024, 512, false),
            (0x1fff, 8191, 4095, true),
            (0xffff_f003, 4099, 2049, true),
        ] {
            let value = NonceFifoObservation::decode(raw);
            assert_eq!(
                (
                    value.counter_units,
                    value.complete_replies,
                    value.odd_counter_remainder
                ),
                (units, replies, remainder)
            );
            assert_eq!(
                value.uninterpreted_bits | u32::from(value.counter_units),
                raw
            );
        }
    }

    #[test]
    fn pump_keeps_raw_byte_and_three_bit_stock_value_without_health_inference() {
        let seen = PumpStatusObservation::decode(0x8123_454d);
        assert_eq!(seen.stock_raw_byte, 0x4d);
        assert_eq!(seen.stock_status, 5);
        assert_eq!(seen.raw, 0x8123_454d);
    }

    #[test]
    fn hardware_version_preserves_uninterpreted_bits_and_observes_control_fields() {
        let seen = HardwareVersionObservation::decode(0xe001_c51e);
        assert_eq!(seen.revision, 0xc51e);
        assert!(seen.engine_bypass && seen.header_enable);
        assert_eq!(seen.uninterpreted_bits, 0x8001_0000);
    }

    #[test]
    fn nonuniform_literal_capture_uses_le_words_and_stock_hi_then_low_id() {
        let mut image = [0u8; REGISTER_APERTURE_BYTES];
        for (at, bytes) in [
            (0, [0x1e, 0xc5, 0x01, 0xe0]),
            (8, [0x21, 0x84, 0, 0x80]),
            (12, [0x78, 0x56, 0x34, 0x12]),
            (24, [3, 0x10, 0, 0xf0]),
            (208, [0x4d, 0x45, 0x23, 0x81]),
            (240, [0xef, 0xcd, 0xab, 0x89]),
            (244, [0x67, 0x45, 0x23, 0x01]),
            (248, [0xde, 0xc0, 0, 0xa0]),
        ] {
            image[at..at + 4].copy_from_slice(&bytes);
        }
        let before = image;
        let mut owner = ReadOnlyS23eU2h::new(CapturedRegisters::from_le_bytes(&image).unwrap());
        let seen = owner.diagnostics().unwrap();
        assert_eq!(seen.presence.selectors(), [0, 5, 10, 15]);
        assert_eq!(seen.work_fifo_state_raw, 0x1234_5678);
        assert_eq!(seen.nonce_fifo.complete_replies, 2049);
        assert_eq!(seen.chip_id_text(), "0123456789abcdef");
        assert_eq!(seen.crc_error_word_raw, 0xa000_c0de);
        assert_eq!(image, before);
    }

    #[test]
    fn capture_length_is_exact_and_classic_s9_aperture_does_not_select_this_abi() {
        for size in [0, 0x160, 0x11ff, 0x1201, 0x2400] {
            let bytes = vec![0u8; size];
            assert!(
                matches!(CapturedRegisters::from_le_bytes(&bytes), Err(CaptureSizeError { actual }) if actual == size)
            );
        }
        assert_eq!(ABI_ID, "s23e-u2h-fr1.8-260921");
    }
}

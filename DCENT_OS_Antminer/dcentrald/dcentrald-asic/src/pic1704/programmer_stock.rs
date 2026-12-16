//! PIC1704 stock bmminer reflash protocol — framed `55 AA` envelope (W15.B,
//! corrected 2026-10-11 by lane E7).
//!
//! Implements the wire format decoded from the stock bmminer PIC1704 reflash
//! sequence. This research module is retained alongside [`super::programmer_v2`]
//! (W14.C V2 theoretical/inferred REG_CMD 0x10-0x15 framed protocol); host
//! tests compare their routing through [`super::reflash::route_by_seek_ack`].
//!
//! ## Source of truth
//!
//! Corrected envelope, erase model and geometry per the multi-artifact RE
//!
//! (lane E7): five S21-family jig decompiles + instruction-level disassembly
//! of the stock S19j Pro CVCtrl `bmminer` + three independently verified jig
//! seek frames. Supersedes the W15.B zero-padded envelope decoded from the
//! older Ghidra handoff dumps (`Handoffs/DCENT_OS_GHIDRA_OUTPUTS/
//! _bitmain_pic_{seek,erase,write}_1704.c`, `_update_pic_app_program_1704.c`)
//! — same opcode numbers and checksum arithmetic, but bytes 1-3 of every
//! frame were mis-read as zero padding.
//!
//! ## Wire format vs W14.C V2
//!
//! | Aspect            | W14.C V2 (programmer_v2)        | Stock (programmer_stock)        |
//! |-------------------|---------------------------------|---------------------------------|
//! | Magic             | none (REG_CMD prefix only)      | `55 AA` sync pair               |
//! | Envelope          | none                             | `55 AA LEN CMD payload CK16-BE` |
//! | Address layout    | 24-bit LE (3 bytes after 0x10)  | 16-bit BE words in SEEK payload |
//! | Erase             | REG_CMD 0x11, per page           | CMD 0x04, single-shot bulk      |
//! | Write phases      | single phase (`0x12 + count + data`) | TWO phases (data + commit) |
//! | Checksum          | CRC-ITU-T V.41 (poly 0x1021)    | Additive 16-bit BE sum over LEN+CMD+payload |
//! | Inter-phase delay | 5 ms                            | **300 ms** (NOT 300 µs)         |
//! | Write batch       | up to 16 words (3 bytes each)   | 16 BYTES at a time              |
//! | ACK signature     | 2 bytes pattern-specific        | `[cmd_echo, 0x01]`              |
//!
//! ## Critical constraints
//!
//! 1. `LEN` counts every byte from the LEN byte itself through the trailing
//!    checksum: `LEN = 1 (LEN) + 1 (CMD) + payload + 2 (CK)`. A payloadless
//!    frame therefore has LEN=4; a SEEK has LEN=6; a 16-byte WRITE has
//!    LEN=0x14.
//! 2. `CK` is the 16-bit BIG-ENDIAN additive sum of (LEN + CMD + payload):
//!    wrapping add, no XOR-out, no CRC.
//! 3. Every ACK is `[cmd_echo, status]` with status `0x01` = OK, read after
//!    a delay. A read that returns fewer than 2 bytes is an error (stock
//!    checks this; do not imitate stock's log-and-continue on ACK mismatch —
//!    fail closed instead).
//! 4. `usleep(300000)` is **300 milliseconds** after every TX and before every
//!    read, NOT 300 microseconds. RESET adds a trailing 500 ms.
//! 5. WRITE phase 1 transfers **16 BYTES** (not 16 words); each 16-bit
//!    firmware word is packed **MSB-first** as 2 bytes.
//! 6. ERASE (`55 AA 04 04 00 08`) is single-shot and bulk-erases the whole
//!    app region. There is no per-page iteration in the S19/S21 stock
//!    sequence (the S9-era unframed dialect looped 100 pages — different
//!    generation, not modeled here).
//! 7. App region geometry: **0x0600..=0x0F7F words = 2432 words = 4864
//!    bytes = 304 16-byte blocks** (`pic_flash_length = 2432` in stock
//!    `upgrade_pic`; CV computes `0xF7F - 0x600 + 1`).
//!
//! ## Stock master sequence
//!
//! `reset(0x07) → erase(0x04, single) → seek(0x01, 0x0600) → 304 ×
//! [write(0x02, 16 bytes) ; commit(0x05)] → reset(0x07)` — modeled by
//! [`stock_reflash_sequence`].
//!
//! ## Dead-path note
//!
//! The pre-2026-10-11 zero-padded envelope could never draw the `[01, 01]`
//! SEEK ACK, so [`super::reflash::route_by_seek_ack`] always fell through to
//! V2: the stock path was dead on arrival, and this fix strictly repairs that
//! dead path. It grants no new authority (see below).
//!
//! ## Research-only boundary
//!
//! 1. Module wrapped in `#![cfg(feature = "recovery-tool")]`.
//! 2. No shipped package enables `recovery-tool`; the diagnostic-only
//!    `pic-recovery` package is not a consumer.
//! 3. The historical CLI gates are not deployment authority. Any future
//!    executor requires the separate controller-recovery authority contract,
//!    and MUST pre-read the version register and gate by mode before sending
//!    anything mutating (same byte values mean different commands in
//!    bootloader vs app mode: `0x04` is ERASE here but GET-VERSION in the
//!    S9-stock app dialect).
//!
//! ## REG_VOLTAGE_L collision guard
//!
//! Stock SEEK leading byte `0x55` does NOT collide with REG_VOLTAGE_L
//! (`0x10`) — but the W14.C V2 collision guard contract still applies
//! for any future authority layer. Re-export
//! [`super::programmer_v2::collision_guard`] so research callers can validate
//! REG_VERSION before constructing a framed transaction.

#![cfg(feature = "recovery-tool")]

use std::path::Path;

// === Frame sync + opcode constants ===

/// Stock-protocol frame sync bytes (first two bytes of EVERY frame).
pub const STOCK_FRAME_SYNC: [u8; 2] = [0x55, 0xAA];

/// Stock-protocol magic byte (first byte of every packet).
pub const STOCK_MAGIC: u8 = 0x55;

/// Stock-protocol magic byte (second byte of every packet).
pub const STOCK_MAGIC2: u8 = 0xAA;

/// SEEK / set app-flash pointer (word address) opcode.
pub const STOCK_CMD_SEEK: u8 = 0x01;

/// WRITE phase 1 (16 raw data bytes) opcode.
pub const STOCK_CMD_WRITE_PHASE1: u8 = 0x02;

/// ERASE app region (single-shot bulk) opcode.
pub const STOCK_CMD_ERASE: u8 = 0x04;

/// WRITE phase 2 commit opcode.
pub const STOCK_CMD_COMMIT: u8 = 0x05;

/// RESET / re-enter from common opcode. Its response is a 5-byte frame
/// whose first three bytes stock checks as [`RESET_RESPONSE_PREFIX`].
pub const STOCK_CMD_RESET: u8 = 0x07;

/// ACK status byte meaning OK.
pub const ACK_STATUS_OK: u8 = 0x01;

/// Inter-phase wait after every TX and before every read.
///
/// **CRITICAL**: this is 300 milliseconds, NOT 300 microseconds.
/// Source: every `usleep(300000)` call across SEEK / ERASE / WRITE / COMMIT
/// in the stock bmminer 1704 reflash sequence (E7 doc, confirmed in both the
/// S21 jig decompiles and the S19j Pro CV disassembly).
pub const STOCK_INTER_PHASE_MS: u64 = 300;

/// WRITE phase 1 batch size in **BYTES** (NOT words). Each phase 1
/// packet carries 16 raw bytes.
pub const STOCK_WRITE_BATCH_BYTES: usize = 16;

/// Words per WRITE phase 1 batch (16 bytes / 2 bytes per word, MSB-first).
pub const STOCK_WRITE_BATCH_WORDS: usize = 8;

/// WRITE phase 1 packet total length in bytes.
pub const STOCK_WRITE_PHASE1_BYTES: usize = 22;

/// WRITE phase 2 (commit) packet total length in bytes.
pub const STOCK_WRITE_PHASE2_BYTES: usize = 6;

/// SEEK packet total length in bytes.
pub const STOCK_SEEK_BYTES: usize = 8;

/// ERASE packet total length in bytes.
pub const STOCK_ERASE_BYTES: usize = 6;

/// RESET packet total length in bytes.
pub const STOCK_RESET_BYTES: usize = 6;

// === Geometry (S19/S21 stock app region) ===

/// Application start address (in WORDS, per stock SEEK semantics).
/// `_update_pic_app_program_1704` sends `local_2c = 0x600`.
pub const STOCK_APP_START_WORDS: u32 = 0x0600;

/// Application end address (in WORDS, inclusive). Stock CV computes the
/// image length as `0xF7F - 0x600 + 1`.
pub const STOCK_APP_END_WORDS: u32 = 0x0F7F;

/// Application region word count: 2432 words = 4864 bytes.
///
/// The pre-E7 module carried a 1536-word cap — half the real S19/S21 image
/// (provenance of that number unknown; superseded).
pub const STOCK_APP_WORDS: usize = 2432;

/// Number of 16-byte WRITE blocks in the stock sequence (4864 / 16).
pub const STOCK_APP_BLOCK_COUNT: usize = 304;

/// Maximum word value the stock SEEK can accept (16-bit unsigned cap).
/// The stock packet only carries 16 bits of address.
pub const STOCK_SEEK_MAX_WORDS: u32 = 0xFFFF;

// === ACK signatures ===
//
// Every ACK is `[cmd_echo, 0x01]` (E7 doc §1/§2, confirmed at the ACK
// compare sites in both the S21 jig decompiles and the CV disassembly).

/// Expected SEEK ACK.
pub const ACK_SEEK: [u8; 2] = [STOCK_CMD_SEEK, ACK_STATUS_OK];

/// Expected ERASE ACK.
pub const ACK_ERASE: [u8; 2] = [STOCK_CMD_ERASE, ACK_STATUS_OK];

/// Expected WRITE phase 1 ACK.
pub const ACK_WRITE_PHASE1: [u8; 2] = [STOCK_CMD_WRITE_PHASE1, ACK_STATUS_OK];

/// Expected WRITE phase 2 (commit) ACK.
pub const ACK_WRITE_PHASE2: [u8; 2] = [STOCK_CMD_COMMIT, ACK_STATUS_OK];

/// Expected first three bytes of the 5-byte RESET response (`05 07 FE`).
///
/// Stock checks only these three; bytes [3..4] are never checked (presumably
/// the checksum). CONFIRMED_STATIC (S21xp decompile + CV strings only).
pub const RESET_RESPONSE_PREFIX: [u8; 3] = [0x05, 0x07, 0xFE];

/// Parse a 2-byte ACK: OK iff it is `[cmd_echo, 0x01]`.
///
/// A read that returns fewer than 2 bytes is an error, not a mismatch —
/// the caller's transport must treat short reads as failure.
pub const fn stock_ack_ok(cmd: u8, ack: [u8; 2]) -> bool {
    ack[0] == cmd && ack[1] == ACK_STATUS_OK
}

// === Errors ===

/// Errors emitted by host-side wire-format helpers in this module.
///
/// This enum covers pre-wire validation only. A future authorized transport
/// layer must surface I²C failures separately and fail closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StockError {
    /// SEEK address exceeds the 16-bit address envelope the stock
    /// packet can carry.
    SeekAddressOutOfRange,
    /// WRITE batch is not exactly 16 bytes long.
    WriteBatchWrongSize,
    /// Bootloader version pre-check returned a non-bootloader byte.
    /// Mirrors [`super::programmer_v2::FpError::NotInBootloader`] so a future
    /// authority layer can use a unified error path.
    NotInBootloader,
    /// Hex application file failed to parse.
    HexParseError,
    /// Hex application file exceeded the app-region word count
    /// (`STOCK_APP_WORDS` = 2432).
    HexTooLarge,
    /// Hex application file word count is not a multiple of
    /// `STOCK_WRITE_BATCH_WORDS` (8) — the wire only carries whole
    /// 16-byte blocks.
    HexNotBlockAligned,
}

// === Wire-format helpers ===

/// Build one stock frame: `55 AA | LEN | CMD | payload | CK_HI CK_LO`.
///
/// - `LEN` counts every byte from LEN itself through the trailing checksum:
///   `payload.len() + 4`.
/// - `CK` is the 16-bit big-endian additive sum of `LEN + CMD + payload`
///   (wrapping add, no XOR-out).
///
/// Canonical frames (all re-derivable from the E7 doc §1 worked examples):
///
/// ```text
/// build_stock_frame(0x01, &[0x06, 0x00]) -> 55 AA 06 01 06 00 00 0D  (SEEK 0x600)
/// build_stock_frame(0x04, &[])           -> 55 AA 04 04 00 08        (ERASE)
/// build_stock_frame(0x02, &data16)       -> 55 AA 14 02 ..data.. CK  (WRITE p1)
/// build_stock_frame(0x05, &[])           -> 55 AA 04 05 00 09        (COMMIT)
/// build_stock_frame(0x07, &[])           -> 55 AA 04 07 00 0B        (RESET)
/// ```
pub fn build_stock_frame(cmd: u8, payload: &[u8]) -> Vec<u8> {
    let len: u8 = (payload.len() + 4) as u8;
    let mut ck: u16 = (len as u16).wrapping_add(cmd as u16);
    for &b in payload {
        ck = ck.wrapping_add(b as u16);
    }
    let mut frame = Vec::with_capacity(payload.len() + 6);
    frame.extend_from_slice(&STOCK_FRAME_SYNC);
    frame.push(len);
    frame.push(cmd);
    frame.extend_from_slice(payload);
    frame.push((ck >> 8) as u8);
    frame.push((ck & 0xFF) as u8);
    frame
}

/// SEEK command bytes (8 bytes total): `55 AA 06 01 addr_hi addr_lo CK`.
///
/// The payload is the word address, **big-endian**. Canonical stock seek to
/// the app base: `55 AA 06 01 06 00 00 0D` (LEN=6, CMD=01, payload `06 00`
/// = 0x0600 words, CK=0x000D = 6+1+6+0+0). ACK: [`ACK_SEEK`] = `01 01`.
pub fn seek_steps_stock(address: u32) -> Result<Vec<u8>, StockError> {
    if address > STOCK_SEEK_MAX_WORDS {
        return Err(StockError::SeekAddressOutOfRange);
    }
    let payload = [(address >> 8) as u8, (address & 0xFF) as u8];
    Ok(build_stock_frame(STOCK_CMD_SEEK, &payload))
}

/// ERASE command bytes (6 bytes, constant): `55 AA 04 04 00 08`.
///
/// Single-shot bulk erase of the whole app region — stock sends this frame
/// exactly once (no per-page iteration; LEN is the constant 4, and
/// CK = 4 + 4 = 8). ACK: [`ACK_ERASE`] = `04 01`.
pub fn erase_steps_stock() -> Vec<u8> {
    build_stock_frame(STOCK_CMD_ERASE, &[])
}

/// WRITE phase 1 command bytes (22 bytes total):
/// `55 AA 14 02 <16 data bytes> CK`.
///
/// LEN=0x14=20 (1+1+16+2); CK = 0x16 + Σdata, where 0x16 = LEN+CMD = 22.
/// ACK: [`ACK_WRITE_PHASE1`] = `02 01`.
pub fn write_phase1_steps_stock(data: &[u8; STOCK_WRITE_BATCH_BYTES]) -> Result<Vec<u8>, StockError> {
    if data.len() != STOCK_WRITE_BATCH_BYTES {
        // Compile-time guarantee from `&[u8; 16]`, but defensive in
        // case caller has a mutable view.
        return Err(StockError::WriteBatchWrongSize);
    }
    Ok(build_stock_frame(STOCK_CMD_WRITE_PHASE1, data))
}

/// WRITE phase 2 commit bytes (6 bytes, constant): `55 AA 04 05 00 09`.
///
/// LEN=4, CMD=05, CK = 4 + 5 = 0x09 (the pre-E7 module misread 0x09 as a
/// raw trailer byte; it is the additive checksum of LEN+CMD).
/// ACK: [`ACK_WRITE_PHASE2`] = `05 01`.
pub fn write_phase2_steps_stock() -> Vec<u8> {
    build_stock_frame(STOCK_CMD_COMMIT, &[])
}

/// RESET command bytes (6 bytes, constant): `55 AA 04 07 00 0B`.
///
/// Response is a 5-byte frame whose first three bytes must equal
/// [`RESET_RESPONSE_PREFIX`] (`05 07 FE`); stock never checks the tail.
/// Stock adds a trailing 500 ms wait after RESET. CK = 4 + 7 = 0x0B.
pub fn reset_steps_stock() -> Vec<u8> {
    build_stock_frame(STOCK_CMD_RESET, &[])
}

/// Compute the additive-sum checksum used by every stock frame.
///
/// `initial` is the per-frame `LEN + CMD` sum; each payload byte is then
/// wrapping-added. Returns the 16-bit additive sum (no XOR-out). The high
/// byte goes into the frame's `CK_HI` slot, low byte into `CK_LO`.
pub fn compute_checksum_stock(payload: &[u8], initial: u16) -> u16 {
    let mut ck = initial;
    for &b in payload {
        ck = ck.wrapping_add(b as u16);
    }
    ck
}

/// One step of the stock master reflash sequence
/// (`_update_pic_app_program_1704`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StockSequenceStep {
    /// RESET (`0x07`) — first and last step of the master sequence.
    Reset,
    /// Single-shot bulk ERASE (`0x04`).
    Erase,
    /// SEEK (`0x01`) to the app-region base word address
    /// ([`STOCK_APP_START_WORDS`]).
    Seek(u32),
    /// WRITE phase 1 (`0x02`) — one 16-byte block.
    WritePhase1([u8; STOCK_WRITE_BATCH_BYTES]),
    /// WRITE phase 2 commit (`0x05`).
    Commit,
}

impl StockSequenceStep {
    /// Wire bytes for this step (same output as the corresponding
    /// `*_steps_stock` builder).
    pub fn wire_bytes(&self) -> Vec<u8> {
        match self {
            StockSequenceStep::Reset => reset_steps_stock(),
            StockSequenceStep::Erase => erase_steps_stock(),
            StockSequenceStep::Seek(address) => {
                // Sequence steps always seek inside the 16-bit envelope.
                seek_steps_stock(*address).expect("sequence seek address is 16-bit")
            }
            StockSequenceStep::WritePhase1(data) => write_phase1_steps_stock(data)
                .expect("sequence write block is exactly 16 bytes by construction"),
            StockSequenceStep::Commit => write_phase2_steps_stock(),
        }
    }
}

/// Build the stock master reflash sequence for an app image:
///
/// ```text
/// reset → erase (single) → seek(0x0600) → N × [write ; commit] → reset
/// ```
///
/// `words` must be at most [`STOCK_APP_WORDS`] (2432) and a multiple of
/// [`STOCK_WRITE_BATCH_WORDS`] (8) — the wire only carries whole 16-byte
/// blocks. A full stock image (2432 words) yields exactly
/// [`STOCK_APP_BLOCK_COUNT`] (304) write/commit pairs. Every TX is followed
/// by (and every read preceded by) [`STOCK_INTER_PHASE_MS`]; RESET adds a
/// trailing 500 ms. Host-side plan only — no transport consumes it.
pub fn stock_reflash_sequence(words: &[u16]) -> Result<Vec<StockSequenceStep>, StockError> {
    if words.len() > STOCK_APP_WORDS {
        return Err(StockError::HexTooLarge);
    }
    if words.len() % STOCK_WRITE_BATCH_WORDS != 0 {
        return Err(StockError::HexNotBlockAligned);
    }
    let mut steps = Vec::with_capacity(3 + 2 * (words.len() / STOCK_WRITE_BATCH_WORDS));
    steps.push(StockSequenceStep::Reset);
    steps.push(StockSequenceStep::Erase);
    steps.push(StockSequenceStep::Seek(STOCK_APP_START_WORDS));
    let packed = pack_words_msb_first(words);
    for block in packed.chunks_exact(STOCK_WRITE_BATCH_BYTES) {
        let mut data = [0u8; STOCK_WRITE_BATCH_BYTES];
        data.copy_from_slice(block);
        steps.push(StockSequenceStep::WritePhase1(data));
        steps.push(StockSequenceStep::Commit);
    }
    steps.push(StockSequenceStep::Reset);
    Ok(steps)
}

/// Pack a slice of 16-bit firmware words into a byte vector,
/// MSB-first per word.
///
/// Each 16-bit word `0xABCD` becomes the two bytes `[0xAB, 0xCD]` (stock
/// reads one hex word per text line via `fgets` + `strtoul(…,16)` and packs
/// hi byte then lo byte). Returns a vector of length `2 * words.len()` bytes.
pub fn pack_words_msb_first(words: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 * words.len());
    for &w in words {
        out.push(((w >> 8) & 0xFF) as u8);
        out.push((w & 0xFF) as u8);
    }
    out
}

/// Parse a stock-format hex application file (one 16-bit hex word per
/// line, blank and comment lines skipped). Retained as a host-side parser for
/// protocol tests; no shipped controller-recovery CLI consumes it.
///
/// Returns the raw 16-bit words in order, refusing any file larger than the
/// S19/S21 app region ([`STOCK_APP_WORDS`] = 2432 words) with
/// [`StockError::HexTooLarge`]. Caller is responsible for block alignment
/// (checked by [`stock_reflash_sequence`]) and `pack_words_msb_first` to
/// convert to wire bytes.
pub fn parse_hex_app_file(path: &Path) -> Result<Vec<u16>, StockError> {
    let text = std::fs::read_to_string(path).map_err(|_| StockError::HexParseError)?;
    let mut words = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        let body = line.trim_start_matches(':');
        let hex4: String = body
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .take(4)
            .collect();
        if hex4.len() != 4 {
            return Err(StockError::HexParseError);
        }
        let w = u16::from_str_radix(&hex4, 16).map_err(|_| StockError::HexParseError)?;
        words.push(w);
    }
    if words.len() > STOCK_APP_WORDS {
        return Err(StockError::HexTooLarge);
    }
    Ok(words)
}

/// Re-export the W14.C V2 collision guard for host tests and future authorized
/// callers. The guard refuses any framed transaction unless REG_VERSION reads
/// as bootloader (0x86).
pub use super::programmer_v2::collision_guard;

// === Tests (host-safe, no I²C bus required) ===

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    // --- Magic + framing constants ---

    #[test]
    fn stock_frame_sync_pinned() {
        assert_eq!(STOCK_MAGIC, 0x55);
        assert_eq!(STOCK_MAGIC2, 0xAA);
        assert_eq!(STOCK_FRAME_SYNC, [0x55, 0xAA]);
    }

    #[test]
    fn inter_phase_delay_is_milliseconds_not_microseconds() {
        // `usleep(300000)` is 300 ms, NOT 300 µs. Future refactor that
        // changes this to a Duration::from_micros call would silently
        // accelerate the protocol 1000×.
        assert_eq!(STOCK_INTER_PHASE_MS, 300);
        assert!(STOCK_INTER_PHASE_MS >= 100, "must be at least 100 ms");
    }

    #[test]
    fn write_batch_size_is_16_bytes_not_words() {
        // Stock uses 16 BYTES per WRITE phase 1 packet, not 16 WORDS like
        // the W14.C V2 framed protocol (8 words = 16 bytes MSB-first).
        assert_eq!(STOCK_WRITE_BATCH_BYTES, 16);
        assert_eq!(STOCK_WRITE_BATCH_WORDS, 8);
    }

    // --- Envelope builder ---

    #[test]
    fn build_stock_frame_len_counts_itself_through_the_checksum() {
        // Payloadless frame: LEN = 1 (LEN) + 1 (CMD) + 0 + 2 (CK) = 4.
        let f = build_stock_frame(0x04, &[]);
        assert_eq!(&f[..3], &[0x55, 0xAA, 0x04]);
        assert_eq!(f.len(), 6);
        // 2-byte payload: LEN = 6 (SEEK shape).
        let f = build_stock_frame(0x01, &[0x06, 0x00]);
        assert_eq!(f[2], 0x06);
        assert_eq!(f.len(), 8);
        // 16-byte payload: LEN = 0x14 (WRITE phase 1 shape).
        let f = build_stock_frame(0x02, &[0u8; 16]);
        assert_eq!(f[2], 0x14);
        assert_eq!(f.len(), 22);
    }

    #[test]
    fn build_stock_frame_checksum_is_be_additive_sum_of_len_cmd_payload() {
        // Payload with a byte-sum that exceeds 0xFF proves the 16-bit width
        // and the big-endian store: LEN=7 (3 payload + 4), CMD=0x3B,
        // payload 0xFF*3 -> ck = 7 + 0x3B + 0x2FD = 0x33F -> CK_HI=0x03,
        // CK_LO=0x3F (trailing two bytes of the 9-byte frame).
        let f = build_stock_frame(0x3B, &[0xFF, 0xFF, 0xFF]);
        assert_eq!(f.len(), 9);
        let ck = ((f[7] as u16) << 8) | f[8] as u16;
        assert_eq!(ck, 0x07 + 0x3B + 0xFF + 0xFF + 0xFF);
        assert_eq!((f[7], f[8]), (0x03, 0x3F));
    }

    // --- SEEK ---

    #[test]
    fn seek_steps_stock_for_0x600_is_byte_exact() {
        // Canonical stock seek to the app base (E7 doc worked example):
        //   55 AA 06 01 06 00 00 0D
        // LEN=6 (1+1+2+2), CMD=01, payload 06 00 = 0x0600 words (BE),
        // CK=0x000D = 6+1+6+0+0.
        let bytes = seek_steps_stock(0x0600).expect("0x600 in range");
        assert_eq!(bytes, vec![0x55, 0xAA, 0x06, 0x01, 0x06, 0x00, 0x00, 0x0D]);
        assert_eq!(bytes.len(), STOCK_SEEK_BYTES);
    }

    #[test]
    fn seek_steps_stock_envelope_bytes_are_sync_len_cmd() {
        // The pre-E7 builder emitted zero padding in bytes 1-3
        // (`55 00 00 00 ..`); those bytes are the sync pair + LEN + CMD.
        // That dead envelope could never draw the `01 01` SEEK ACK, so
        // route_by_seek_ack always fell through to V2.
        let bytes = seek_steps_stock(0x1234).unwrap();
        assert_eq!(bytes[0], 0x55);
        assert_eq!(bytes[1], 0xAA);
        assert_eq!(bytes[2], 0x06, "LEN");
        assert_eq!(bytes[3], 0x01, "CMD");
        assert_eq!(bytes[4], 0x12, "addr_hi");
        assert_eq!(bytes[5], 0x34, "addr_lo");
        // ck = 6 + 1 + 0x12 + 0x34 = 0x4D.
        assert_eq!((bytes[6], bytes[7]), (0x00, 0x4D));
    }

    #[test]
    fn seek_steps_stock_address_is_big_endian_words() {
        let bytes = seek_steps_stock(0xBEEF).unwrap();
        assert_eq!((bytes[4], bytes[5]), (0xBE, 0xEF));
    }

    #[test]
    fn seek_steps_stock_refuses_above_16bit() {
        // 0x10000 is one above the 16-bit max — stock packet only carries
        // 16 bits of address envelope.
        assert_eq!(
            seek_steps_stock(0x1_0000),
            Err(StockError::SeekAddressOutOfRange)
        );
    }

    // --- ERASE ---

    #[test]
    fn erase_steps_stock_is_single_shot_constant_frame() {
        // E7 doc: ERASE is `55 AA 04 04 00 08` sent ONCE (LEN is the
        // constant 4, not a per-iteration counter; CK = 4 + 4 = 8).
        // The pre-E7 model treated byte 2 as `4 + 4*iteration`.
        let bytes = erase_steps_stock();
        assert_eq!(bytes, vec![0x55, 0xAA, 0x04, 0x04, 0x00, 0x08]);
        assert_eq!(bytes.len(), STOCK_ERASE_BYTES);
    }

    // --- WRITE phase 1 ---

    #[test]
    fn write_phase1_steps_stock_22_bytes() {
        let data = [0u8; 16];
        let bytes = write_phase1_steps_stock(&data).unwrap();
        assert_eq!(bytes.len(), STOCK_WRITE_PHASE1_BYTES);
        assert_eq!(bytes.len(), 22);
    }

    #[test]
    fn write_phase1_steps_stock_byte_layout() {
        // Data = [0x10, 0x11, ..., 0x1F]:
        //   byte 0-1: 55 AA sync
        //   byte 2: LEN = 0x14
        //   byte 3: CMD = 0x02
        //   bytes 4-19: data verbatim
        //   bytes 20-21: ck = 0x16 (LEN+CMD) + Σdata
        let data: [u8; 16] = [
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D,
            0x1E, 0x1F,
        ];
        let bytes = write_phase1_steps_stock(&data).unwrap();
        assert_eq!(bytes[0], 0x55);
        assert_eq!(bytes[1], 0xAA);
        assert_eq!(bytes[2], 0x14);
        assert_eq!(bytes[3], 0x02);
        assert_eq!(&bytes[4..20], &data[..]);
        // Sum of 0x10..=0x1F = 0x178; ck = 0x178 + 0x16 = 0x18E.
        let expected_ck: u16 = data.iter().map(|&b| b as u16).sum::<u16>() + 0x16;
        assert_eq!(expected_ck, 0x018E);
        assert_eq!((bytes[20], bytes[21]), (0x01, 0x8E));
    }

    #[test]
    fn write_phase1_steps_stock_checksum_is_len_plus_cmd_plus_data() {
        // All-zero data → ck = LEN(0x14) + CMD(0x02) = 0x16.
        let data = [0u8; 16];
        let bytes = write_phase1_steps_stock(&data).unwrap();
        assert_eq!((bytes[20], bytes[21]), (0x00, 0x16));
        // Single-bit data difference must shift ck by exactly 1.
        let mut data1 = data;
        data1[7] = 1;
        let bytes1 = write_phase1_steps_stock(&data1).unwrap();
        let zero_ck = ((bytes[20] as u16) << 8) | bytes[21] as u16;
        let one_ck = ((bytes1[20] as u16) << 8) | bytes1[21] as u16;
        assert_eq!(one_ck.wrapping_sub(zero_ck), 1);
    }

    // --- WRITE phase 2 (commit) ---

    #[test]
    fn write_phase2_steps_stock_is_byte_exact_commit_frame() {
        // `55 AA 04 05 00 09` — LEN=4, CMD=05, CK = 4 + 5 = 0x09.
        // The pre-E7 builder emitted `55 00 00 00 00 09`, misreading the
        // trailing 0x09 as a raw trailer byte instead of the checksum.
        let bytes = write_phase2_steps_stock();
        assert_eq!(bytes, vec![0x55, 0xAA, 0x04, 0x05, 0x00, 0x09]);
        assert_eq!(bytes.len(), STOCK_WRITE_PHASE2_BYTES);
    }

    // --- RESET ---

    #[test]
    fn reset_steps_stock_is_byte_exact_reset_frame() {
        // `55 AA 04 07 00 0B` — CK = 4 + 7 = 0x0B. Response is a 5-byte
        // frame whose first three bytes stock checks as `05 07 FE`.
        let bytes = reset_steps_stock();
        assert_eq!(bytes, vec![0x55, 0xAA, 0x04, 0x07, 0x00, 0x0B]);
        assert_eq!(bytes.len(), STOCK_RESET_BYTES);
        assert_eq!(RESET_RESPONSE_PREFIX, [0x05, 0x07, 0xFE]);
    }

    // --- ACK parsing ---

    #[test]
    fn ack_signatures_are_cmd_echo_plus_ok_status() {
        assert_eq!(ACK_SEEK, [0x01, 0x01]);
        assert_eq!(ACK_ERASE, [0x04, 0x01]);
        assert_eq!(ACK_WRITE_PHASE1, [0x02, 0x01]);
        assert_eq!(ACK_WRITE_PHASE2, [0x05, 0x01]);
        for (cmd, ack) in [
            (STOCK_CMD_SEEK, ACK_SEEK),
            (STOCK_CMD_ERASE, ACK_ERASE),
            (STOCK_CMD_WRITE_PHASE1, ACK_WRITE_PHASE1),
            (STOCK_CMD_COMMIT, ACK_WRITE_PHASE2),
        ] {
            assert_eq!(ack, [cmd, ACK_STATUS_OK]);
            assert!(stock_ack_ok(cmd, ack));
        }
    }

    #[test]
    fn stock_ack_ok_rejects_mismatches() {
        // Wrong echo, wrong status, swapped bytes, garbage — all refuse.
        assert!(!stock_ack_ok(STOCK_CMD_SEEK, [0x01, 0x00]));
        assert!(!stock_ack_ok(STOCK_CMD_SEEK, [0x02, 0x01]));
        assert!(!stock_ack_ok(STOCK_CMD_SEEK, [0x01, 0x01 + 1]));
        assert!(!stock_ack_ok(STOCK_CMD_ERASE, [0x01, 0x01]));
        assert!(!stock_ack_ok(STOCK_CMD_COMMIT, [0xFF, 0xFF]));
        // Cross-phase ACK against the wrong probe must fail closed —
        // mirrors route_by_seek_ack's V2 fallback rationale.
        assert!(!stock_ack_ok(STOCK_CMD_SEEK, ACK_ERASE));
        assert!(!stock_ack_ok(STOCK_CMD_SEEK, ACK_WRITE_PHASE1));
    }

    // --- Geometry ---

    #[test]
    fn app_region_is_2432_words_304_blocks() {
        // E7 doc: app region 0x600..=0xF7F = 2432 words = 4864 bytes =
        // 304 16-byte blocks. The pre-E7 cap of 1536 words was half the
        // real S19/S21 image.
        assert_eq!(STOCK_APP_START_WORDS, 0x0600);
        assert_eq!(STOCK_APP_END_WORDS, 0x0F7F);
        assert_eq!(
            STOCK_APP_WORDS,
            (STOCK_APP_END_WORDS - STOCK_APP_START_WORDS + 1) as usize
        );
        assert_eq!(STOCK_APP_WORDS, 2432);
        assert_eq!(STOCK_APP_WORDS * 2, 4864);
        assert_eq!(STOCK_APP_WORDS * 2 / STOCK_WRITE_BATCH_BYTES, 304);
        assert_eq!(STOCK_APP_BLOCK_COUNT, 304);
        assert!(STOCK_APP_START_WORDS <= STOCK_SEEK_MAX_WORDS);
    }

    #[test]
    fn parse_hex_app_file_accepts_2432_words_and_refuses_one_more() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("e7_stock_hex_cap_{}.txt", std::process::id()));
        let mut f = std::fs::File::create(&path).expect("create temp hex");
        for _ in 0..STOCK_APP_WORDS {
            writeln!(f, "ABCD").unwrap();
        }
        drop(f);
        let words = parse_hex_app_file(&path).expect("2432 words fits the app region");
        assert_eq!(words.len(), STOCK_APP_WORDS);
        let _ = std::fs::remove_file(&path);

        let path_over = dir.join(format!("e7_stock_hex_over_{}.txt", std::process::id()));
        let mut f = std::fs::File::create(&path_over).expect("create temp hex");
        for _ in 0..(STOCK_APP_WORDS + 1) {
            writeln!(f, "0000").unwrap();
        }
        drop(f);
        assert_eq!(
            parse_hex_app_file(&path_over),
            Err(StockError::HexTooLarge)
        );
        let _ = std::fs::remove_file(&path_over);
    }

    // --- Stock master sequence ---

    #[test]
    fn stock_reflash_sequence_order_matches_stock_master_sequence() {
        // reset → erase (single) → seek(0x600) → N × [write ; commit] → reset.
        let words = [0x1234u16; 8]; // one 16-byte block
        let steps = stock_reflash_sequence(&words).unwrap();
        assert_eq!(
            steps,
            vec![
                StockSequenceStep::Reset,
                StockSequenceStep::Erase,
                StockSequenceStep::Seek(STOCK_APP_START_WORDS),
                StockSequenceStep::WritePhase1([0x12, 0x34, 0x12, 0x34, 0x12, 0x34, 0x12, 0x34, 0x12, 0x34, 0x12, 0x34, 0x12, 0x34, 0x12, 0x34]),
                StockSequenceStep::Commit,
                StockSequenceStep::Reset,
            ]
        );
    }

    #[test]
    fn stock_reflash_sequence_full_image_is_304_write_commit_pairs() {
        let words = vec![0x00AAu16; STOCK_APP_WORDS];
        let steps = stock_reflash_sequence(&words).unwrap();
        // reset + erase + seek + 304×2 + reset = 612 steps.
        assert_eq!(steps.len(), 3 + 2 * STOCK_APP_BLOCK_COUNT + 1);
        assert_eq!(steps.len(), 612);
        assert_eq!(steps[0], StockSequenceStep::Reset);
        assert_eq!(steps[1], StockSequenceStep::Erase);
        assert_eq!(steps[2], StockSequenceStep::Seek(0x0600));
        // Write/commit strictly alternate through the body.
        let body = &steps[3..3 + 2 * STOCK_APP_BLOCK_COUNT];
        for (i, pair) in body.chunks_exact(2).enumerate() {
            assert!(
                matches!(pair[0], StockSequenceStep::WritePhase1(_)),
                "step {} must be a write",
                3 + 2 * i
            );
            assert_eq!(pair[1], StockSequenceStep::Commit);
        }
        assert_eq!(*steps.last().unwrap(), StockSequenceStep::Reset);
        // Exactly one erase in the whole sequence (single-shot model).
        assert_eq!(
            steps
                .iter()
                .filter(|s| **s == StockSequenceStep::Erase)
                .count(),
            1
        );
    }

    #[test]
    fn stock_reflash_sequence_step_wire_bytes_match_builders() {
        let words = [0xBEEFu16, 0x0000, 0x1234, 0x5678, 0x9ABC, 0x0DEF, 0x1111, 0x2222];
        let steps = stock_reflash_sequence(&words).unwrap();
        assert_eq!(steps[0].wire_bytes(), reset_steps_stock());
        assert_eq!(steps[1].wire_bytes(), erase_steps_stock());
        assert_eq!(
            steps[2].wire_bytes(),
            seek_steps_stock(STOCK_APP_START_WORDS).unwrap()
        );
        let expected_block: [u8; 16] = [
            0xBE, 0xEF, 0x00, 0x00, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0x0D, 0xEF, 0x11, 0x11,
            0x22, 0x22,
        ];
        assert_eq!(
            steps[3].wire_bytes(),
            write_phase1_steps_stock(&expected_block).unwrap()
        );
        assert_eq!(steps[4].wire_bytes(), write_phase2_steps_stock());
        assert_eq!(steps[5].wire_bytes(), reset_steps_stock());
    }

    #[test]
    fn stock_reflash_sequence_enforces_cap_and_block_alignment() {
        assert_eq!(
            stock_reflash_sequence(&vec![0u16; STOCK_APP_WORDS + 8]),
            Err(StockError::HexTooLarge)
        );
        // 9 words is not a multiple of 8 (16-byte block).
        assert_eq!(
            stock_reflash_sequence(&[0u16; 9]),
            Err(StockError::HexNotBlockAligned)
        );
    }

    // --- compute_checksum_stock ---

    #[test]
    fn compute_checksum_additive_sum_pinned() {
        // [1, 2, 3] with initial 7 → 1 + 2 + 3 + 7 = 13.
        assert_eq!(compute_checksum_stock(&[1, 2, 3], 7), 13);
        // Empty payload returns the initial value.
        assert_eq!(compute_checksum_stock(&[], 22), 22);
        // Wrapping behaviour: 0xFFFF + 1 wraps to 0.
        assert_eq!(compute_checksum_stock(&[1], 0xFFFF), 0);
    }

    // --- pack_words_msb_first ---

    #[test]
    fn pack_words_msb_first_byte_order() {
        // 0x1234 → [0x12, 0x34] (MSB first — stock packs hi then lo byte).
        assert_eq!(pack_words_msb_first(&[0x1234]), vec![0x12, 0x34]);
        assert_eq!(
            pack_words_msb_first(&[0xABCD, 0xEF01]),
            vec![0xAB, 0xCD, 0xEF, 0x01]
        );
        assert_eq!(pack_words_msb_first(&[]), Vec::<u8>::new());
    }

    #[test]
    fn pack_words_msb_first_length_is_2x() {
        // Pin the 2-byte stride: 16-bit words, NOT 24-bit / 3 bytes per
        // word like the W14.C V2 framed protocol.
        let words = vec![0u16; 1024];
        assert_eq!(pack_words_msb_first(&words).len(), 2048);
    }

    // --- parse_hex_app_file (fixture-driven) ---

    #[test]
    fn parse_hex_app_file_basic() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("e7_stock_hex_basic_{}.txt", std::process::id()));
        let mut f = std::fs::File::create(&path).expect("create temp hex");
        writeln!(f, "1234").unwrap();
        writeln!(f, "ABCD").unwrap();
        writeln!(f, "# comment line").unwrap();
        writeln!(f).unwrap(); // blank line
        writeln!(f, "0001").unwrap();
        drop(f);
        let words = parse_hex_app_file(&path).expect("parse ok");
        assert_eq!(words, vec![0x1234, 0xABCD, 0x0001]);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn parse_hex_app_file_rejects_invalid() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("e7_stock_hex_invalid_{}.txt", std::process::id()));
        let mut f = std::fs::File::create(&path).expect("create temp hex");
        writeln!(f, "ZZZZ").unwrap();
        drop(f);
        let r = parse_hex_app_file(&path);
        assert_eq!(r, Err(StockError::HexParseError));
        let _ = std::fs::remove_file(&path);
    }

    // --- collision_guard re-export ---

    #[test]
    fn collision_guard_re_export_works() {
        // Same contract as super::programmer_v2: refuse non-bootloader.
        // VERSION_BOOTLOADER (0x86) accepted, app versions refused.
        use super::super::programmer_v2::{VERSION_APP_88, VERSION_APP_89, VERSION_BOOTLOADER};
        assert!(collision_guard(VERSION_BOOTLOADER).is_ok());
        assert!(collision_guard(VERSION_APP_88).is_err());
        assert!(collision_guard(VERSION_APP_89).is_err());
    }

    // --- Cross-checks ---

    #[test]
    fn packet_lengths_consistent_with_constants() {
        assert_eq!(seek_steps_stock(0).unwrap().len(), STOCK_SEEK_BYTES);
        assert_eq!(erase_steps_stock().len(), STOCK_ERASE_BYTES);
        assert_eq!(
            write_phase1_steps_stock(&[0u8; 16]).unwrap().len(),
            STOCK_WRITE_PHASE1_BYTES
        );
        assert_eq!(write_phase2_steps_stock().len(), STOCK_WRITE_PHASE2_BYTES);
        assert_eq!(reset_steps_stock().len(), STOCK_RESET_BYTES);
    }

    #[test]
    fn stock_protocol_distinct_from_w14c_v2() {
        // Sanity guard: if a future refactor merges the two modules,
        // these constants would silently collide. Pin both.
        use super::super::programmer_v2::{FP_SEEK, FP_WRITE_WORDS};
        assert_ne!(
            STOCK_MAGIC, FP_SEEK,
            "STOCK_MAGIC (0x55) must differ from V2 FP_SEEK (0x10)"
        );
        assert_ne!(
            STOCK_MAGIC, FP_WRITE_WORDS,
            "STOCK_MAGIC (0x55) must differ from V2 FP_WRITE_WORDS (0x12)"
        );
    }
}

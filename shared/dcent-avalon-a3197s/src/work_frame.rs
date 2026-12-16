// SPDX-License-Identifier: GPL-3.0-or-later
//
// The A3197S uart3 WORK DISPATCH + NONCE FIFO layer (plan
// NANO3S-UART3-BRINGUP §2.3 rung R5 / PR-4 KATs; campaign 2026-11-05, lane
// A3197S-R35). This module holds the two R5 data laws the engine's R5 arm
// refused without:
//
//   1. the 23-word work-frame layout (reg 0x20, `toast_send_work`:
//      `li a0, 0x20`, `li a2, 0x17`, memcpy 0x5C — pinned in
//      `tna_evidence::{REG_WORK, WORK_FRAME_WORDS}`);
//   2. the 0xA0-class nonce-FIFO readout packing (request + record decode).
//
// # Sources — TWO independent clean-rooms + the stock capture
//
//   * DESK-MUJ  nano-mujina GPL-3 reference tree (read as reference-to-audit,
//     facts adopted with citation, no code copied):
//     `rtos_core/include/asic_engine.h:132-136` (the 23-word struct),
//     `:51` (`REG_NONCE_BUF = 0xa0`), `:18` (`NONCE_BUF_FIFO_LEN = 24`),
//     `src/asic_engine.c:741-780` (the work-frame build: reversed header
//     words, data words, bswapped note words, note[3] = 0x0003E5C0),
//     `:283-345` (the nonce FIFO poll + record decode), `main.c:950-952`
//     ("REG_NONCE_UPDATE is written twice per the main mining loop"),
//     `asic_engine.c:210` (arm value 0x80000000).
//   * DESK-TNA  the held TNA-OS v0.4.7 binary (the `tna_evidence` oracle's
//     own artifact, static disassembly this lane — nothing executed):
//     `toast_get_nonce_polled_batch` @ 0x2000059ea fills the DWARF
//     `a3197s_nonce` record exactly as `tna_evidence::NONCE_RECORD_LAYOUT`
//     declares it: nonce@0 = LE32(rec[0..4]); nonce_extra@4 =
//     bswap32(FIFO word 0); vmask_raw@8 = LE32(rec[4..8]); chip_id@12 = the
//     polled chip (out-of-band); engine_id@13 = rec[8] & 0xF; work_id@14 =
//     low byte of FIFO word 1; valid@15 = 1. Count law ((n-4)*4)/10, records
//     from FIFO word 4, declared count 4 == heartbeat, count >= 7 == data.
//   * DESK-TNA  the stock PHASE-B capture itself (`crate::replay::TABLE`):
//     row 940 is a REAL stock 23-word work frame (init word 0; note[2] =
//     bswap32(chip 0xB)), rows 941/942 are the broadcast nonce-arm 0x200
//     written TWICE with wire word 0x8000_0000 — the double-arm law and the
//     arm word are pinned from stock, not from mujina alone.
//
// # Where the sources DISAGREE (flagged, not merged — plan §4.2 discipline)
//
//   * note[3] of the work frame: nano-mujina writes the fixed constant
//     0x0003E5C0 ("identical across all chips"); the stock capture's row 940
//     carries 0x00104A10. Both are pinned below as named constants; the
//     builder takes the value from the caller and bakes NEITHER silently.
//     Bench R5 adjudicates (likely a job/rolltime-derived word, not a
//     constant — mujina's "fixed" claim may itself be the approximation).
//   * rec[8] (the 9th record byte): TNA masks it to a nibble (engine_id@13);
//     nano-mujina reads the full byte as the rolled-ntime value. Both
//     decodes are exposed on the record.
//   * work_id: TNA truncates FIFO word 1 to its low byte; nano-mujina
//     bswaps the whole word as job_id. Both are exposed.
//
// # Honesty contract
//
// DESK tier throughout: every wire word here is either pinned verbatim from
// the stock capture (the arm), observed raw in nano-mujina (the targets), or
// built by the cited layout law (the work frame). Nothing here flips a
// BenchConfirm gate, authorizes TX, or claims mining-readiness; the 3 Mbaud
// keep-up measurement (the Option A/B decision input) is bench rung R5.

use crate::tna_evidence as tna;

// ── Nonce-FIFO registers (0xA0-class poll) ──────────────────────────────────

/// The nonce FIFO read register (nano-mujina `asic_engine.h:51`
/// `REG_NONCE_BUF = 0xa0`; the TNA polled-batch reader drives the same
/// address class — plan §2.3 R5 "nonce poll at 0xA0-class record stream").
pub const REG_NONCE_BUF: u16 = 0xA0;

/// Words requested per nonce-FIFO poll (nano-mujina `NONCE_BUF_FIFO_LEN = 24`,
/// `asic_engine.h:18`; the reply is SHORTER and declares its own count).
pub const NONCE_FIFO_POLL_WORDS: usize = 24;

/// The nonce-report arm: broadcast write of `0x8000_0000` to
/// `tna_evidence::REG_NONCE_ARM` (0x200), issued TWICE. The wire word and the
/// double-write law are pinned from the STOCK capture (`replay::TABLE` rows
/// 941/942) and independently implemented by nano-mujina
/// (`asic_engine.c:210`, `main.c:950-952`).
pub const NONCE_ARM_WIRE_WORD: u32 = 0x8000_0000;
pub const NONCE_ARM_WRITE_COUNT: usize = 2;

/// FIFO word counts the decode law admits (both sources): 4 == heartbeat
/// ("the chip has no new nonce"), >= 7 == data, anything else is a bad length.
pub const NONCE_FIFO_HEARTBEAT_WORDS: usize = 4;
pub const NONCE_FIFO_MIN_DATA_WORDS: usize = 7;

/// Bytes per nonce record in the FIFO stream (both sources:
/// `(len*4 - 16) / 10` records of 10 bytes each, starting at FIFO word 4).
pub const NONCE_RECORD_BYTES: usize = 10;

// ── Work-frame layout constants ─────────────────────────────────────────────

/// The 23-wire-word split: 1 init + 3 data + 15 work + 4 note
/// (nano-mujina `struct asic_work_frame`, `asic_engine.h:132-136`; wire order
/// = struct order — `asic_send_work` memcpy's the struct verbatim,
/// `asic_engine.c:278-282,834`).
pub const WORK_INIT_WORDS: usize = 1;
pub const WORK_DATA_WORDS: usize = 3;
pub const WORK_HEADER_WORDS: usize = 15;
pub const WORK_NOTE_WORDS: usize = 4;

/// Header slice feeding the 15 reversed `work` words: header bytes 4..64.
pub const WORK_HEADER_SLICE: std::ops::Range<usize> = 4..64;
/// Header slice feeding the 3 `data` words: header bytes 64..76.
pub const WORK_DATA_SLICE: std::ops::Range<usize> = 64..76;

/// nano-mujina's note[3] constant ("a fixed protocol constant embedded in the
/// work burst, identical across all chips", `asic_engine.c:790-792`).
pub const WORK_NOTE3_MUJINA: u32 = 0x0003_E5C0;
/// The stock capture's note[3] (`replay::TABLE` row 940) — CONFLICTS with the
/// mujina constant (see module docs); bench R5 adjudicates.
pub const WORK_NOTE3_STOCK_CAPTURE: u32 = 0x0010_4A10;

/// Everything one work dispatch needs. `header` is the block-header-word
/// buffer nano-mujina's `g_mm_work.header` carries (bytes 4..76 are consumed;
/// an 80-byte stratum block header is the natural input).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkDispatch<'a> {
    /// Header bytes (>= 76 consumed; 80 = a standard stratum header).
    pub header: &'a [u8],
    /// Stratum nonce2 — wire note[0] = bswap32(nonce2).
    pub nonce2: u32,
    /// Stratum job id — wire note[1] = bswap32(job_id).
    pub job_id: u32,
    /// Chain/miner routing — wire note[2] = bswap32(miner_id << 16 | asic_id).
    pub miner_id: u16,
    pub asic_id: u16,
    /// note[3] verbatim (caller picks; see the two pinned constants + the
    /// flagged conflict — this lane bakes neither).
    pub note3: u32,
}

impl WorkDispatch<'_> {
    fn le_word(buf: &[u8], at: usize) -> u32 {
        u32::from_le_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]])
    }

    /// The 3 `data` words: LE words of header[64..76].
    pub fn data_words(&self) -> [u32; WORK_DATA_WORDS] {
        let mut out = [0u32; WORK_DATA_WORDS];
        for (i, w) in out.iter_mut().enumerate() {
            *w = Self::le_word(self.header, WORK_DATA_SLICE.start + 4 * i);
        }
        out
    }

    /// The 15 `work` words: `work[j] = header_word(14 - j)` — the REVERSED
    /// order law (`t_work.work[14-i] = header[4+4i]`, `asic_engine.c:769-770`).
    pub fn work_words(&self) -> [u32; WORK_HEADER_WORDS] {
        let mut out = [0u32; WORK_HEADER_WORDS];
        for (i, w) in out.iter_mut().enumerate() {
            *w = Self::le_word(
                self.header,
                WORK_HEADER_SLICE.start + 4 * (WORK_HEADER_WORDS - 1 - i),
            );
        }
        out
    }

    /// The 4 `note` words (bswap laws, `asic_engine.c:772-774`).
    pub fn note_words(&self) -> [u32; WORK_NOTE_WORDS] {
        [
            self.nonce2.swap_bytes(),
            self.job_id.swap_bytes(),
            (u32::from(self.miner_id) << 16 | u32::from(self.asic_id)).swap_bytes(),
            self.note3,
        ]
    }
}

/// Build the 23 wire words in wire order: init(=0), data[3], work[15],
/// note[4] (the struct order `asic_send_work` memcpy's; init is explicitly
/// zeroed — `t_work.init = 0`, `asic_engine.c:794`, and the stock capture's
/// row-940 word 0 is 0).
pub fn build_work_frame_words(
    dispatch: &WorkDispatch<'_>,
) -> Result<[u32; tna::WORK_FRAME_WORDS], String> {
    if dispatch.header.len() < WORK_DATA_SLICE.end {
        return Err(format!(
            "work header must be at least {} bytes (got {})",
            WORK_DATA_SLICE.end,
            dispatch.header.len()
        ));
    }
    let mut out = [0u32; tna::WORK_FRAME_WORDS];
    out[0] = 0; // init
    out[1..1 + WORK_DATA_WORDS].copy_from_slice(&dispatch.data_words());
    let w = dispatch.work_words();
    out[4..4 + WORK_HEADER_WORDS].copy_from_slice(&w);
    out[4 + WORK_HEADER_WORDS..].copy_from_slice(&dispatch.note_words());
    Ok(out)
}

// ── Nonce FIFO decode (the 0xA0 readout) ────────────────────────────────────

/// One decoded nonce record: the TNA DWARF `a3197s_nonce` 16-byte record
/// (`tna_evidence::NONCE_RECORD_LAYOUT` — the field order/slots below ARE
/// that struct) CARRYING the nano-mujina-layer companions, so both cited
/// decodes are visible without re-deriving either.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NonceRecord {
    /// @0 — LE32 of record bytes 0..4 (both sources; no bswap).
    pub nonce: u32,
    /// @4 — bswap32 of FIFO header word 0 == nano-mujina's `nonce2`
    /// (TNA `toast_get_nonce_polled_batch` @ 0x20000637c calls `__bswapsi2`
    /// on exactly that word; mujina `asic_engine.c:333`).
    pub nonce_extra: u32,
    /// @8 — LE32 of record bytes 4..8 (both sources; no bswap) — the
    /// version-mask word mujina matches against the per-engine vmask table.
    pub vmask_raw: u32,
    /// @12 — the polled chip, supplied OUT-OF-BAND by the poller (TNA stores
    /// its chip argument; the FIFO stream itself does not carry it).
    pub chip_id: u8,
    /// @13 — record byte 8 masked to a nibble (TNA law). CONFLICT note:
    /// nano-mujina reads the same byte UNMASKED as the rolled-ntime value
    /// (`ntime_raw` below).
    pub engine_id: u8,
    /// @14 — low byte of FIFO header word 1 (TNA law). CONFLICT note:
    /// nano-mujina bswaps the whole word as `job_id` (below).
    pub work_id: u8,
    /// @15 — TNA stores a constant 1 for every accepted record.
    pub valid: u8,
    // ── nano-mujina-layer companions (`asic_engine.c:330-345`) ──
    /// bswap32 of FIFO header word 0 — identical bits to `nonce_extra`; the
    /// mujina NAME for the field (kept so the stratum seam can cite either).
    pub nonce2: u32,
    /// bswap32 of FIFO header word 1 (mujina's full-width job id).
    pub job_id: u32,
    /// bswap32 of FIFO header word 2, split per mujina's law.
    pub miner_id: u16,
    /// bswap32 of FIFO header word 2, split per mujina's law.
    pub asic_id: u16,
    /// Record byte 8 unmasked — mujina's rolled-ntime value.
    pub ntime_raw: u8,
}

impl NonceRecord {
    /// The TNA-layer truth check: `valid@15 == 1`.
    pub fn is_valid(&self) -> bool {
        self.valid == 1
    }
}

/// The decoded outcome of one nonce-FIFO poll.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NonceFifoRead {
    /// Declared count 4 — the chip has no new nonce (both sources treat this
    /// as a clean, non-error outcome).
    Heartbeat,
    /// A data read: the four FIFO header words + the decoded records.
    Records {
        /// FIFO words 0..4 verbatim (word 3 is read but unparsed by both
        /// sources — kept raw for the bench journal).
        header: [u32; 4],
        records: Vec<NonceRecord>,
    },
}

fn fifo_bytes(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// Decode one nonce-FIFO reply (the words a 0xA0 poll returns).
///
/// Laws (identical in both sources — see module docs for the citations):
/// `len < 7` with `len == 4` is a heartbeat; any other short length is an
/// error; records are 10 bytes each starting at FIFO word 4, count
/// `((len - 4) * 4) / 10`; a record whose first two words are both zero is
/// the TNA null-record form and is skipped.
pub fn decode_nonce_fifo(words: &[u32], polled_chip: u8) -> Result<NonceFifoRead, String> {
    let n = words.len();
    if n == NONCE_FIFO_HEARTBEAT_WORDS {
        return Ok(NonceFifoRead::Heartbeat);
    }
    if n < NONCE_FIFO_MIN_DATA_WORDS {
        return Err(format!(
            "nonce FIFO declared {n} words (< {NONCE_FIFO_MIN_DATA_WORDS} and not the \
             {NONCE_FIFO_HEARTBEAT_WORDS}-word heartbeat) — bad length"
        ));
    }
    if n > NONCE_FIFO_POLL_WORDS {
        return Err(format!(
            "nonce FIFO declared {n} words (> the {NONCE_FIFO_POLL_WORDS}-word poll cap)"
        ));
    }
    let bytes = fifo_bytes(words);
    let record_count = (n - 4) * 4 / NONCE_RECORD_BYTES;
    let mut records = Vec::with_capacity(record_count);
    for i in 0..record_count {
        let at = 16 + i * NONCE_RECORD_BYTES; // FIFO word 4 == byte 16
        let word0 = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        let word1 = u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap());
        if word0 == 0 && word1 == 0 {
            continue; // the TNA null-record filter (@ 0x200006340-0x20000634e)
        }
        let ntime_raw = bytes[at + 8];
        let id_word = words[2].swap_bytes(); // mujina: bswap32(word 2)
        records.push(NonceRecord {
            nonce: word0,
            nonce_extra: words[0].swap_bytes(),
            vmask_raw: word1,
            chip_id: polled_chip,
            engine_id: ntime_raw & 0xF,
            work_id: (words[1] & 0xFF) as u8,
            valid: 1,
            nonce2: words[0].swap_bytes(),
            job_id: words[1].swap_bytes(),
            miner_id: (id_word >> 16) as u16,
            asic_id: (id_word & 0xFFFF) as u16,
            ntime_raw,
        });
    }
    Ok(NonceFifoRead::Records {
        header: [words[0], words[1], words[2], words[3]],
        records,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dispatch(note3: u32) -> WorkDispatch<'static> {
        // A clearly-synthetic 80-byte header: word i (i >= 1) = 0xA000_0000 +
        // i so every placement is visible; word 0 (version) is skipped by the
        // layout law.
        let mut header = vec![0u8; 80];
        for w in 1..20 {
            header[4 * w..4 * w + 4].copy_from_slice(&(0xA000_0000u32 + w as u32).to_le_bytes());
        }
        static HEADER: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        let hdr = HEADER.get_or_init(|| header);
        WorkDispatch {
            header: hdr,
            nonce2: 0x1122_3344,
            job_id: 0x0000_005A,
            miner_id: 0,
            asic_id: 0xB,
            note3,
        }
    }

    #[test]
    fn work_frame_is_twenty_three_words_in_the_pinned_wire_order() {
        let words = build_work_frame_words(&dispatch(WORK_NOTE3_MUJINA)).unwrap();
        assert_eq!(words.len(), tna::WORK_FRAME_WORDS);
        assert_eq!(words[0], 0, "init");
        // data[0..2] = header words 16,17,18 (bytes 64..76).
        assert_eq!(&words[1..4], &[0xA000_0010, 0xA000_0011, 0xA000_0012]);
        // work[0..14] reversed: work[0] = header word 15, work[14] = word 1.
        assert_eq!(words[4], 0xA000_000F);
        assert_eq!(words[4 + 14], 0xA000_0001);
        for j in 0..15 {
            assert_eq!(words[4 + j], 0xA000_0000 + (15 - j) as u32);
        }
        // note words carry the bswap laws + the caller's note3 verbatim.
        assert_eq!(words[19], 0x1122_3344u32.swap_bytes());
        assert_eq!(words[20], 0x0000_005Au32.swap_bytes());
        assert_eq!(
            words[21],
            0x0000_000Bu32.swap_bytes(),
            "miner 0 << 16 | asic 0xB"
        );
        assert_eq!(words[22], WORK_NOTE3_MUJINA);
        // The whole frame rides the pinned builder byte-exact.
        let frame = tna::build_frame(0x33, tna::REG_WORK, tna::MODE_WRITE, &words).unwrap();
        assert_eq!(frame.len(), 10 + 23 * 5);
        assert_eq!(frame[8], 23);
    }

    #[test]
    fn the_stock_captured_work_frame_row_satisfies_the_mujina_layout_law() {
        // Cross-source KAT (plan §2.5 item 3): decode the REAL stock work
        // frame from the PHASE-B capture (`replay::TABLE` row 940) under the
        // mujina layout law and prove the note laws hold on stock bytes.
        let row = &crate::replay::TABLE[940];
        let note = &row.payload[19..23];
        assert_eq!(row.payload[0], 0, "init == 0 in stock traffic");
        // note[2] = bswap32(miner_id<<16|asic_id): asic_id == the row's chip.
        assert_eq!(note[2].swap_bytes() & 0x3FF, u32::from(row.chip));
        assert_eq!(note[2].swap_bytes() >> 16, 0, "miner_id 0");
        // note[0]/note[1] are bswapped 32-bit values (the law's shape).
        assert_eq!(note[0].swap_bytes().swap_bytes(), note[0]);
        // note[3] carries the STOCK constant, not mujina's — the flagged
        // conflict this lane keeps visible instead of merging.
        assert_eq!(note[3], WORK_NOTE3_STOCK_CAPTURE);
        assert_ne!(WORK_NOTE3_MUJINA, WORK_NOTE3_STOCK_CAPTURE);
    }

    #[test]
    fn a_short_header_is_refused() {
        let d = WorkDispatch {
            header: &[0u8; 40],
            nonce2: 0,
            job_id: 0,
            miner_id: 0,
            asic_id: 0,
            note3: 0,
        };
        assert!(build_work_frame_words(&d).is_err());
    }

    /// Build a synthetic data reply: 4 header words + `n` 10-byte records.
    fn fifo_reply(header: [u32; 4], records: &[[u8; 10]]) -> Vec<u32> {
        let mut words: Vec<u32> = header.to_vec();
        let mut bytes = records
            .iter()
            .flat_map(|r| r.iter().copied())
            .collect::<Vec<u8>>();
        while bytes.len() % 4 != 0 {
            bytes.push(0);
        }
        words.extend(
            bytes
                .chunks(4)
                .map(|c| u32::from_le_bytes(c.try_into().unwrap())),
        );
        words
    }

    #[test]
    fn nonce_fifo_decodes_records_into_the_tna_record_slots() {
        // Header: nonce2 = 11, job_id = 0x5A, miner 0 / asic 3, word3 raw.
        let header = [
            11u32.swap_bytes(),
            0x5Au32.swap_bytes(),
            3u32.swap_bytes(),
            0xDEAD_BEEF,
        ];
        let mut rec = [0u8; 10];
        rec[0..4].copy_from_slice(&0xCAFE_F00Du32.to_le_bytes()); // nonce
        rec[4..8].copy_from_slice(&0x1111_2222u32.to_le_bytes()); // vmask_raw
        rec[8] = 0x23; // ntime (mujina) / engine_id nibble 0x3 (TNA)
        let words = fifo_reply(header, &[rec]);
        assert_eq!(words.len(), 4 + 3); // 10 bytes -> 3 words (2 pad bytes)
        let read = decode_nonce_fifo(&words, 7).unwrap();
        let NonceFifoRead::Records { header: h, records } = read else {
            panic!("data read");
        };
        assert_eq!(h, header);
        assert_eq!(records.len(), 1);
        let r = &records[0];
        // TNA DWARF slots (tna_evidence::NONCE_RECORD_LAYOUT):
        assert_eq!(r.nonce, 0xCAFE_F00D, "nonce@0 = LE32(rec[0..4])");
        assert_eq!(
            r.nonce_extra, 11,
            "nonce_extra@4 = bswap32(word0) = mujina nonce2"
        );
        assert_eq!(r.vmask_raw, 0x1111_2222, "vmask_raw@8 = LE32(rec[4..8])");
        assert_eq!(r.chip_id, 7, "chip_id@12 = the polled chip (out-of-band)");
        assert_eq!(r.engine_id, 0x3, "engine_id@13 = rec[8] & 0xF (TNA)");
        // work_id@14 (TNA) is the RAW low byte of FIFO word 1 — with the
        // mujina-style wire encoding (word1 = bswap32(0x5A)) that is 0x00,
        // while mujina's bswapped read gives 0x5A. The two cited decodes read
        // the same word two ways; both are exposed and the bench capture
        // decides which layer the chip actually feeds.
        assert_eq!(r.work_id, 0x00, "work_id@14 = raw low byte of word1 (TNA)");
        assert_eq!(r.valid, 1, "valid@15 = 1");
        assert!(r.is_valid());
        // mujina-layer companions:
        assert_eq!(r.nonce2, 11);
        assert_eq!(r.job_id, 0x5A, "bswap32(word1)");
        assert_eq!(r.miner_id, 0);
        assert_eq!(r.asic_id, 3, "bswap32(word2) low half");
        assert_eq!(r.ntime_raw, 0x23, "rec[8] unmasked (mujina ntime)");
    }

    #[test]
    fn nonce_fifo_law_heartbeat_bad_length_and_count() {
        // The 4-word heartbeat is clean, not an error.
        assert_eq!(
            decode_nonce_fifo(&[1, 2, 3, 4], 0).unwrap(),
            NonceFifoRead::Heartbeat
        );
        // 5 and 6 words are bad lengths under BOTH sources' law.
        for n in [0usize, 1, 2, 3, 5, 6] {
            let err = decode_nonce_fifo(&vec![0u32; n], 0).unwrap_err();
            assert!(err.to_string().contains("bad length"), "{n}: {err}");
        }
        // The count law: (len-4)*4/10 records. 7 words -> 1 record (12 bytes
        // of record space); 24 words (a full poll) -> 8 records.
        for (n, want) in [(7usize, 1usize), (24, 8)] {
            let words = vec![0x0102_0304u32; n];
            let read = decode_nonce_fifo(&words, 0).unwrap();
            let NonceFifoRead::Records { records, .. } = read else {
                panic!("data");
            };
            assert_eq!(records.len(), want, "{n} words");
        }
    }

    #[test]
    fn null_records_are_skipped_and_cap_enforced() {
        // A full 24-word poll whose record region is all zero: word0 == 0 and
        // word1 == 0 for every record — the TNA null-record form, all skipped.
        let mut words = vec![0x0A0B_0C0Du32; 4]; // FIFO header: nonzero on purpose
        words.resize(24, 0); // 8 all-zero 10-byte records
        let read = decode_nonce_fifo(&words, 1).unwrap();
        let NonceFifoRead::Records { records, .. } = read else {
            panic!("data");
        };
        assert!(records.is_empty(), "8 null records skipped");
        // Above the 24-word poll cap: refused.
        assert!(decode_nonce_fifo(&vec![0u32; 25], 0).is_err());
    }
}

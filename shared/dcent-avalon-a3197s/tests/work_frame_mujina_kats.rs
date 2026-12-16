// SPDX-License-Identifier: GPL-3.0-or-later
//
// Integration KATs for the 23-word work frame + the 0xA0 nonce-FIFO record
// (plan NANO3S-UART3-BRINGUP §2.2 `tests/work_frame_mujina_kats.rs` / PR-4,
// lane A3197S-R35). The layout facts are nano-mujina's (GPL-3 reference,
// adopted with citation); the cross-checks are against the TNA DWARF record
// (`tna_evidence::NONCE_RECORD_LAYOUT`) and the STOCK capture
// (`replay::TABLE` row 940) — the plan §2.5 item 4 rule: "the two sources
// describe different layers (FIFO words vs decoded struct); the KAT asserts
// the decode mapping between them."

use dcent_avalon_a3197s::tna_evidence as tna;
use dcent_avalon_a3197s::work_frame::{
    build_work_frame_words, decode_nonce_fifo, NonceFifoRead, WorkDispatch, WORK_NOTE3_MUJINA,
    WORK_NOTE3_STOCK_CAPTURE,
};

/// A deterministic synthetic 80-byte header: word i (i >= 1) carries a unique
/// marker so every layout placement is visible. Word 0 (bytes 0..4) is
/// deliberately NOT consumed by the layout law (mujina reads header[4..76]).
fn synthetic_header() -> Vec<u8> {
    let mut h = vec![0xED; 80];
    for w in 0..20 {
        let word = 0x5500_0000u32 + (w as u32) * 0x0001_0101;
        h[4 * w..4 * w + 4].copy_from_slice(&word.to_le_bytes());
    }
    h
}

fn dispatch<'a>(header: &'a [u8], note3: u32) -> WorkDispatch<'a> {
    WorkDispatch {
        header,
        nonce2: 0x0B00_0011,
        job_id: 0x21,
        miner_id: 0x02,
        asic_id: 0x17,
        note3,
    }
}

#[test]
fn the_23_word_frame_is_the_mujina_layout_byte_for_byte() {
    // mujina `task_send_work` (asic_engine.c:766-794): work[14-i] takes
    // header[4+4i]; data[i] takes header[64+4i]; note[0..2] are bswapped
    // {nonce2, job_id, miner<<16|asic}; init = 0. Wire order = struct order
    // (init, data[3], work[15], note[4]) — `asic_send_work` memcpy's the
    // struct (`asic_engine.c:278-282,834`).
    let header = synthetic_header();
    let d = dispatch(&header, WORK_NOTE3_MUJINA);
    let words = build_work_frame_words(&d).unwrap();
    assert_eq!(words.len(), tna::WORK_FRAME_WORDS);

    let hw = |i: usize| u32::from_le_bytes(header[4 * i..4 * i + 4].try_into().unwrap());
    assert_eq!(
        words[0], 0,
        "init = 0 (mujina assigns; stock row 940 agrees)"
    );
    assert_eq!(words[1], hw(16), "data[0] = header word 16 (bytes 64..68)");
    assert_eq!(words[2], hw(17), "data[1]");
    assert_eq!(words[3], hw(18), "data[2] (bytes 72..76)");
    for j in 0..15 {
        assert_eq!(
            words[4 + j],
            hw(15 - j),
            "work[{j}] = header word {} (REVERSED)",
            15 - j
        );
    }
    assert_eq!(
        words[19],
        0x0B00_0011u32.swap_bytes(),
        "note[0] = bswap32(nonce2)"
    );
    assert_eq!(words[20], 0x21u32.swap_bytes(), "note[1] = bswap32(job_id)");
    assert_eq!(
        words[21],
        ((0x02u32 << 16) | 0x17).swap_bytes(),
        "note[2] = bswap32(miner_id<<16 | asic_id)"
    );
    assert_eq!(
        words[22], WORK_NOTE3_MUJINA,
        "note[3] = the caller's word, verbatim"
    );
}

#[test]
fn the_frame_rides_the_pinned_builder_at_reg_0x20() {
    let header = synthetic_header();
    let words = build_work_frame_words(&dispatch(&header, WORK_NOTE3_STOCK_CAPTURE)).unwrap();
    let frame = tna::build_frame(0x2AA, tna::REG_WORK, tna::MODE_WRITE, &words).unwrap();
    // `toast_send_work` pins: reg 0x20, 23 words, memcpy of 0x5C bytes.
    assert_eq!(frame.len(), 10 + 23 * 5);
    assert_eq!(frame[8], 23);
    assert_eq!(u16::from(frame[7]), tna::REG_WORK >> 6);
    // Every payload word's CRC rides the stock per-word law.
    for w in 0..23 {
        let off = 10 + w * 5;
        let wb = [frame[off], frame[off + 1], frame[off + 2], frame[off + 3]];
        assert_eq!(tna::crc8(&wb), frame[off + 4]);
        assert_eq!(u32::from_le_bytes(wb), words[w]);
    }
}

#[test]
fn the_stock_captured_frame_agrees_with_the_layout_and_flags_note3() {
    // Decode the REAL stock work frame (replay::TABLE row 940) under the
    // mujina law: the init word, the note bswap laws, and the asic_id echo
    // all hold — and note[3] is the STOCK constant, not mujina's. The
    // disagreement is kept visible (flagged, bench R5 adjudicates).
    let row = &dcent_avalon_a3197s::replay::TABLE[940];
    assert_eq!(row.pn as usize, tna::WORK_FRAME_WORDS);
    assert_eq!(row.reg, tna::REG_WORK);
    assert_eq!(row.payload[0], 0, "init");
    let note = &row.payload[19..23];
    let id = note[2].swap_bytes();
    assert_eq!(id >> 16, 0, "miner_id 0 in the stock capture");
    assert_eq!(
        id & 0xFFFF,
        u32::from(row.chip),
        "asic_id == the row's chip"
    );
    assert_eq!(note[3], WORK_NOTE3_STOCK_CAPTURE);
    assert_ne!(
        note[3], WORK_NOTE3_MUJINA,
        "the conflict is real and pinned"
    );
}

/// Assemble a nonce-FIFO reply from a header + 10-byte records (the wire
/// form both sources decode: 4 header words, records from word 4).
fn fifo_words(header: [u32; 4], records: &[[u8; 10]]) -> Vec<u32> {
    let mut words = header.to_vec();
    let mut bytes: Vec<u8> = records.iter().flat_map(|r| r.iter().copied()).collect();
    while bytes.len() % 4 != 0 {
        bytes.push(0xAA); // pad bytes land in the last partial word
    }
    words.extend(
        bytes
            .chunks(4)
            .map(|c| u32::from_le_bytes(c.try_into().unwrap())),
    );
    words
}

#[test]
fn the_nonce_fifo_packing_maps_both_source_layers() {
    // The wire words (what the chip sends up after a 0xA0 poll).
    let header = [
        0x0102_0304u32, // word 0: bswapped nonce2
        0x0506_0708u32, // word 1: bswapped job_id
        0x0900_0A00u32, // word 2: bswapped (miner 0x0A << 16 | asic 9)
        0x7777_7777u32, // word 3: read, unparsed by both sources
    ];
    let mut rec = [0u8; 10];
    rec[0..4].copy_from_slice(&0x2468_ACE0u32.to_le_bytes());
    rec[4..8].copy_from_slice(&0x1357_9BDFu32.to_le_bytes());
    rec[8] = 0xC1;
    let words = fifo_words(header, &[rec]);
    assert_eq!(words.len(), 7, "4 header + 1 record (10 B + 2 pad)");

    let read = decode_nonce_fifo(&words, 4).unwrap();
    let NonceFifoRead::Records { header: h, records } = read else {
        panic!("data read");
    };
    assert_eq!(h, header, "the 4 header words ride the receipt verbatim");
    assert_eq!(records.len(), 1);
    let r = &records[0];

    // ── TNA DWARF layer (tna_evidence::NONCE_RECORD_LAYOUT) ──
    // {nonce@0, nonce_extra@4, vmask_raw@8, chip_id@12, engine_id@13,
    //  work_id@14, valid@15} — filled by `toast_get_nonce_polled_batch`:
    assert_eq!(r.nonce, 0x2468_ACE0, "nonce@0 = LE32(rec[0..4])");
    assert_eq!(
        r.nonce_extra,
        0x0102_0304u32.swap_bytes(),
        "nonce_extra@4 = bswap32(FIFO word 0)"
    );
    assert_eq!(r.vmask_raw, 0x1357_9BDF, "vmask_raw@8 = LE32(rec[4..8])");
    assert_eq!(r.chip_id, 4, "chip_id@12 = the polled chip (out-of-band)");
    assert_eq!(r.engine_id, 0x1, "engine_id@13 = rec[8] & 0xF");
    assert_eq!(r.work_id, 0x08, "work_id@14 = raw low byte of FIFO word 1");
    assert_eq!(r.valid, 1, "valid@15 = 1");
    assert!(r.is_valid());

    // ── nano-mujina layer (asic_engine.c:330-345) ──
    assert_eq!(r.nonce2, 0x0102_0304u32.swap_bytes(), "bswap32(word 0)");
    assert_eq!(r.job_id, 0x0506_0708u32.swap_bytes(), "bswap32(word 1)");
    assert_eq!(r.miner_id, 0x0A, "bswap32(word 2) high half");
    assert_eq!(r.asic_id, 9, "bswap32(word 2) low half");
    assert_eq!(r.ntime_raw, 0xC1, "rec[8] unmasked = the rolled ntime");
}

#[test]
fn the_fifo_length_law_is_identical_in_both_sources() {
    // Heartbeat: declared 4 words, clean.
    assert_eq!(
        decode_nonce_fifo(&[9, 9, 9, 9], 0).unwrap(),
        NonceFifoRead::Heartbeat
    );
    // Bad lengths: anything below 7 that is not 4 (TNA recovers the chip;
    // mujina counts g_nonce_bad_len — both refuse the data).
    for n in [0usize, 1, 2, 3, 5, 6] {
        assert!(decode_nonce_fifo(&vec![1u32; n], 0).is_err(), "{n} words");
    }
    // The record-count law ((len-4)*4/10): 7 words -> 1 record; a full
    // 24-word poll -> 8 records.
    let mk = |n: usize| vec![0x1000_0001u32; n];
    let read = decode_nonce_fifo(&mk(7), 0).unwrap();
    assert!(matches!(&read, NonceFifoRead::Records { records, .. } if records.len() == 1));
    let read = decode_nonce_fifo(&mk(24), 0).unwrap();
    assert!(matches!(&read, NonceFifoRead::Records { records, .. } if records.len() == 8));
    // The TNA null-record filter: word0 == word1 == 0 records are skipped.
    let mut nulls = vec![0x2000_0001u32; 4];
    nulls.resize(24, 0);
    let read = decode_nonce_fifo(&nulls, 0).unwrap();
    assert!(matches!(&read, NonceFifoRead::Records { records, .. } if records.is_empty()));
    // Above the 24-word poll cap: refused before decode.
    assert!(decode_nonce_fifo(&vec![0u32; 25], 0).is_err());
}

#[test]
fn the_arm_and_poll_registers_are_the_pinned_ones() {
    use dcent_avalon_a3197s::work_frame::{
        NONCE_ARM_WIRE_WORD, NONCE_FIFO_POLL_WORDS, REG_NONCE_BUF,
    };
    // nano-mujina asic_engine.h:51 REG_NONCE_BUF = 0xa0; :18 FIFO len 24.
    assert_eq!(REG_NONCE_BUF, 0xA0);
    assert_eq!(NONCE_FIFO_POLL_WORDS, 24);
    // The arm wire word is STOCK-verbatim (replay rows 941/942) and
    // mujina-implemented (asic_engine.c:210).
    assert_eq!(NONCE_ARM_WIRE_WORD, 0x8000_0000);
    assert_eq!(tna::REG_NONCE_ARM, 0x200);
    // The request form the engine's poll loop emits is the pinned builder.
    let req = tna::build_read_request(0, REG_NONCE_BUF, NONCE_FIFO_POLL_WORDS as u8).unwrap();
    assert_eq!(req.len(), 10, "a read request carries no payload");
    assert_eq!(req[8], 24, "declares the 24-word poll cap");
}

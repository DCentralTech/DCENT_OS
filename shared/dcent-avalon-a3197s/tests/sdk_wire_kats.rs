// SPDX-License-Identifier: GPL-3.0-or-later

use dcent_avalon_a3197s::frame::{crc8, Address, Crc8Params, FrameCodec, Mode};
use dcent_avalon_a3197s::tna_evidence as tna;
use dcent_avalon_a3197s::work_frame::{
    build_work_frame_words, WorkDispatch, NONCE_FIFO_POLL_WORDS, REG_NONCE_BUF,
};

// Synthetic outputs captured into a host pipe from Canaan SDK 07fe73fae805007c8d84a268dfbbcb6ed669658f.
// Sources: apps/miner/miner_core/{avalon_gen.c,driver_avalon.c},
// apps/miner/app/asic_miner_main.c and apps/miner/hal/asic/a3197s/uart_pro.c.
// Header bytes 0..79 are incremental. No UART device is opened.
const CHIP: u16 = 0x12a;
const SDK_CRC: Crc8Params = Crc8Params {
    poly: tna::CRC8_POLY,
    ..Crc8Params::SMBUS_REVERSED
};
const WORK: &str = concat!(
    "5a5a5a5a5a2a850017de",
    "000000000043424140be47464544de4b4a49487e",
    "3f3e3d3c603b3a39380037363534a033323130c02f2e2d2c352b2a29285527262524f5",
    "23222120951f1e1d1cca1b1a1918aa171615140a131211106a0f0e0d0c9f0b0a0908ff070605045f",
    "785634120befbeaddea55678012a7b0000000000",
);

#[test]
fn pinned_sdk_work_agrees_with_the_codec_after_explicit_word_conversion() {
    let raw_header: [u8; 80] = std::array::from_fn(|index| index as u8);
    let mut sdk_header = raw_header;
    // The SDK swaps each block-header word after reading it as little-endian.
    // WorkDispatch takes the header words already in the byte order it emits.
    for word in sdk_header[4..76].chunks_exact_mut(4) {
        word.reverse();
    }
    let dispatch = WorkDispatch {
        header: &sdk_header,
        // The SDK copies these two notes directly. WorkDispatch swaps them.
        nonce2: 0x1234_5678u32.swap_bytes(),
        job_id: 0xdead_beefu32.swap_bytes(),
        miner_id: 0x5678,
        asic_id: CHIP,
        note3: 0,
    };
    let words = build_work_frame_words(&dispatch).unwrap();
    let sdk_frame = hex::decode(WORK).unwrap();
    let codec = FrameCodec::synthetic(tna::PREAMBLE_BYTES, SDK_CRC);
    assert_eq!(
        codec
            .encode(Address::Chip(CHIP), tna::REG_WORK, Mode::Write, &words)
            .unwrap(),
        sdk_frame,
    );
    let decoded = codec.decode(&sdk_frame).unwrap();
    assert_eq!(decoded.chip, CHIP);
    assert_eq!(decoded.register, tna::REG_WORK);
    assert_eq!(decoded.mode, Mode::Write);
    assert_eq!(decoded.words, words);
}

#[test]
fn pinned_sdk_nonce_poll_matches_the_command_fields_and_reverses_crc_input() {
    let tna_poll =
        tna::build_read_request(CHIP, REG_NONCE_BUF, NONCE_FIFO_POLL_WORDS as u8).unwrap();
    let sdk_poll = hex::decode("5a5a5a5a5a2a81021878").unwrap();
    assert_eq!(&tna_poll[..9], &sdk_poll[..9]);
    assert_eq!(sdk_poll.len(), 10);
    // uart_get_crc8 takes a pointer to the last byte and walks backward.
    // The TNA-derived call path uses forward input with the same table.
    assert_eq!(crc8(&SDK_CRC, &sdk_poll[5..9]), sdk_poll[9]);
    assert_eq!(tna_poll[9], 0x72);
    assert_ne!(tna_poll[9], sdk_poll[9]);
}

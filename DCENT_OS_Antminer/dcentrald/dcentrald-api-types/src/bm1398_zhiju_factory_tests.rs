use super::*;
use crate::deployed_eeprom::{key_words, LIVE_PROVEN_BM1398_GENERATION_SLOT1_KEY};

// Exact66-byte ciphertext spans from the existing September2 NBP1901 capture
// in hashboard_eeprom::nbp1901_factory_runtime_tests. Unused page bytes are
// test padding. No held S19 Hydro EEPROM page is claimed by these tests.
const HELD_PREFIXES: [&str; 2] = [
    concat!(
        "11422213c85248cf1657052522c82540d466dda751d68d4d5cfe15d56138b98f",
        "8cd7565a7b393d3894ec7f42e1beeef92aeb6b75955ed63d80be85f6a8131757ade4"
    ),
    concat!(
        "1142fe6b91b8ec624ae7e16b905fa3281759f33497fec9efd0c14460646f9c88",
        "b2a0fafeeb1ec7fa7b470e52b5636dbe928f3bab3eb86b048dd0e4aa985e62215d91"
    ),
];
fn held_page(index: usize) -> [u8; 256] {
    let mut raw = [0xff; 256];
    for (i, pair) in HELD_PREFIXES[index].as_bytes().chunks_exact(2).enumerate() {
        raw[i] = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    }
    raw
}

#[test]
fn actual_held_ciphertext_spans_match_existing_legacy_decoder() {
    for i in 0..2 {
        let raw = held_page(i);
        let old = crate::hashboard_eeprom::decode_nbp1901_factory_page(&raw).unwrap();
        let page = Bm1398ZhijuFactoryPage::decode(&raw).unwrap();
        assert_eq!(page.raw(), &raw);
        assert_eq!(page.declared_length(), 0x42);
        assert_eq!(page.format(), old.zhiju_information_format_version);
        assert_eq!(
            page.tuple().serial.as_deref(),
            Some(old.hashboard_sn.as_str())
        );
        assert_eq!(
            page.tuple().chip_die.as_deref(),
            Some(old.chip_die.as_str())
        );
        assert_eq!(
            page.tuple().chip_marking.as_deref(),
            Some(old.chip_marking.as_str())
        );
        assert_eq!(page.tuple().factory_voltage_cv, old.voltage_mv);
        assert_eq!(page.tuple().factory_frequency_mhz, old.frequency_mhz);
        assert_eq!(page.tuple().asic_sensor_addresses, old.asic_sensor_addr);
        assert_eq!(page.tuple().pic_sensor_code, old.pic_sensor);
        assert_eq!(
            page.tuple().pcb_version,
            [old.pcb_version_v1, old.pcb_version_v2]
        );
    }
}

// Constructed wire-contract data, not a captured page or an independent vendor
// oracle. The held-prefix test above anchors the cipher generation/legacy join;
// these exercise the separately recovered FMT3/4 offset/length contract.
fn plaintext(format: u8) -> Vec<u8> {
    let (length, ft_len, asic_sensor, addresses) = match format {
        1 | 2 => (66, 4, 40, 4),
        3 => (74, 9, 45, 4),
        4 => (74, 9, 45, 6),
        _ => panic!("test fixture format"),
    };
    let mut data = vec![0; length];
    data[0] = 0x11;
    data[1] = length as u8;
    data[2] = format;
    data[3..20].copy_from_slice(b"CONSTRUCTED000001");
    data[20..22].copy_from_slice(b"ED");
    data[22..30].copy_from_slice(b"TESTMARK");
    data[35] = 0x12;
    for i in 0..ft_len {
        data[36 + i] = (i + 1) as u8;
    }
    data[asic_sensor] = 0x83;
    for i in 0..addresses {
        data[asic_sensor + 1 + i] = 0x90 + i as u8;
    }
    let pic = asic_sensor + 1 + addresses;
    data[pic] = 0x82;
    data[pic + 1] = 0x48;
    data[pic + 2..pic + 8].copy_from_slice(&[1, 2, 3, 4, b'2', b'8']);
    data[pic + 8..pic + 10].copy_from_slice(&1420u16.to_be_bytes());
    data[pic + 10..pic + 12].copy_from_slice(&500u16.to_be_bytes());
    data[pic + 12..pic + 14].copy_from_slice(&9876u16.to_be_bytes());
    data[pic + 14..pic + 18].copy_from_slice(&[31, 42, 5, 6]);
    data[length - 1] = bitmain_crc5(&data, (length - 1) * 8);
    data
}
fn encode(data: &[u8]) -> [u8; 256] {
    // Reference corrected-block TEA encryption exists only in the fixture
    // builder. Production uses the already shipped decryption primitive.
    let payload = (data.len() + 5) & !7;
    let mut bytes = data[2..].to_vec();
    bytes.resize(payload, 0);
    let mut words: Vec<u32> = bytes
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .collect();
    let key = key_words(&LIVE_PROVEN_BM1398_GENERATION_SLOT1_KEY);
    let n = words.len();
    let mut sum = 0u32;
    let mut z = words[n - 1];
    for _ in 0..6 + 52 / n {
        sum = sum.wrapping_add(0x9e3779b9);
        let e = (sum >> 2) & 3;
        for p in 0..n {
            let y = words[(p + 1) % n];
            let mx = ((z >> 5) ^ (y << 2)).wrapping_add((y >> 3) ^ (z << 4))
                ^ (sum ^ y).wrapping_add(key[(p & 3) ^ (e as usize)] ^ z);
            words[p] = words[p].wrapping_add(mx);
            z = words[p];
        }
    }
    let mut raw = [0xff; 256];
    raw[..2].copy_from_slice(&data[..2]);
    for (i, word) in words.iter().enumerate() {
        raw[2 + i * 4..6 + i * 4].copy_from_slice(&word.to_le_bytes());
    }
    raw
}

#[test]
fn constructed_all_four_formats_keep_exact_field_boundaries_and_raw_calibration() {
    for format in 1..=4 {
        let raw = encode(&plaintext(format));
        let page = Bm1398ZhijuFactoryPage::decode(&raw).unwrap();
        assert_eq!(page.format(), format);
        assert_eq!(
            page.tuple().ft_program.len(),
            if format < 3 { 4 } else { 9 }
        );
        assert_eq!(
            page.tuple().asic_sensor_addresses,
            if format == 4 {
                vec![0x90, 0x91, 0x92, 0x93, 0x94, 0x95]
            } else {
                vec![0x90, 0x91, 0x92, 0x93]
            }
        );
        assert_eq!(page.tuple().pic_sensor_code, 0x82);
        assert_eq!(page.tuple().pic_sensor_address, 0x48);
        assert_eq!(page.tuple().pcb_version, [1, 2]);
        assert_eq!(page.tuple().bom_version, [3, 4]);
        assert_eq!(page.tuple().factory_voltage_cv, 1420);
        assert_eq!(page.tuple().factory_frequency_mhz, 500);
        assert_eq!(page.tuple().factory_nonce_rate_hundredths, 9876);
        assert_eq!(
            (
                page.tuple().pcb_temperature_in,
                page.tuple().pcb_temperature_out
            ),
            (31, 42)
        );
        assert_eq!(
            (page.tuple().test_version, page.tuple().test_standard),
            (5, 6)
        );
    }
}

#[test]
fn calibration_crc_corruption_and_foreign_or_incomplete_pages_do_not_decode() {
    for format in [1, 3, 4] {
        let mut data = plaintext(format);
        data[57] ^= 1;
        assert!(matches!(
            Bm1398ZhijuFactoryPage::decode(&encode(&data)),
            Err(Bm1398FactoryDecodeError::Crc { .. })
        ));
    }
    let raw = held_page(0);
    assert_eq!(
        Bm1398ZhijuFactoryPage::decode(&raw[..66]),
        Err(Bm1398FactoryDecodeError::PageLength)
    );
    let mut foreign = raw;
    foreign[0] = 0x04;
    assert_eq!(
        Bm1398ZhijuFactoryPage::decode(&foreign),
        Err(Bm1398FactoryDecodeError::AlgorithmAndKey)
    );
    let mut data = plaintext(4);
    data[2] = 5;
    assert_eq!(
        Bm1398ZhijuFactoryPage::decode(&encode(&data)),
        Err(Bm1398FactoryDecodeError::Format(5))
    );
}

// Constructed protocol-valid pages, not physical captures or a field-loader
// execution oracle. Native1a1cc's fixed copies/CRC contract supports these
// byte-preservation cases; no metadata display becomes identity authority.
#[test]
fn valid_crc_empty_and_binary_metadata_preserve_exact_raw_fields() {
    for format in 1..=4 {
        for binary in [false, true] {
            let mut data = plaintext(format);
            data[3..35].fill(0);
            if binary {
                data[3] = 0xff;
                data[20] = 1;
                data[22] = b'A';
                // A non-ASCII suffix after a NUL remains present in raw data;
                // the C-compatible display prefix is only the actual A.
                data[24] = 0xfe;
            }
            let crc = data.len() - 1;
            data[crc] = bitmain_crc5(&data, crc * 8);
            let raw = encode(&data);
            let page = Bm1398ZhijuFactoryPage::decode(&raw).unwrap();
            let tuple = page.tuple();
            assert_eq!(page.raw(), &raw);
            assert_eq!(tuple.serial_raw.as_slice(), &data[3..20]);
            assert_eq!(tuple.chip_die_raw.as_slice(), &data[20..22]);
            assert_eq!(tuple.chip_marking_raw.as_slice(), &data[22..35]);
            assert_eq!(tuple.serial, None);
            assert_eq!(tuple.chip_die, None);
            assert_eq!(tuple.chip_marking.as_deref(), binary.then_some("A"));
            assert_eq!(tuple.factory_voltage_cv, 1420);
            assert_eq!(tuple.factory_frequency_mhz, 500);
            // No new parsing fallback: the very same metadata with a damaged
            // calibration CRC remains rejected under every recovered format.
            data[crc] ^= 1;
            assert!(matches!(
                Bm1398ZhijuFactoryPage::decode(&encode(&data)),
                Err(Bm1398FactoryDecodeError::Crc { .. })
            ));
        }
    }
}

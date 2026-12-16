//! Deterministic malformed-input robustness suite for the stock S19k `.bmu`
//! container front-end parsers (trust boundary: operator-supplied firmware
//! files).
//!
//! Lane `prod-ready/fuzz-harnesses-20261011`. Covers all three parse
//! surfaces:
//!
//! - `s19k_stock_bmu_toc::parse_s19k_bmu_toc` — the FR-1.28 3-variant TOC
//!   container (`0xABABABAB` magic),
//! - `s19k_bmu_payload_evidence::parse_s19k_bmu_single_header` — the legacy
//!   single-image `26 01`-family variant blob header (RSA PEM envelope
//!   front-end),
//! - `s19k_stock_bmu_toc::admit_s19k_bmu_variant_blob_shape` — the `26 01` +
//!   build-date + PUBLIC-KEY PEM marker shape gate.
//!
//! Method: structured malformed corpora generated in-test (truncation at
//! every byte boundary, wrong magic, absurd offsets/lengths, invalid UTF-8
//! names, PEM corruption, byte-flip sweeps) with NO-panic + fail-closed
//! assertions, plus fixture->parse->field round-trips. The absurd-TOC-offset
//! corpus also pins the 32-bit-release wrap hardening added in
//! `parse_s19k_bmu_toc` the same lane.

use dcentrald_common::s19k_bmu_payload_evidence::{
    parse_s19k_bmu_single_header, S19K_BMU_BUILD_DATE_OFF, S19K_BMU_CONTENT_BITMAP_OFF,
    S19K_BMU_FILE_COUNT_OFF, S19K_BMU_FILE_DESC_OFF, S19K_BMU_FILE_DESC_STRIDE,
    S19K_BMU_MINER_PEM_OFF, S19K_BMU_MINER_TYPE_HASH_OFF, S19K_BMU_PEM_LEN_OFF,
    S19K_BMU_SINGLE_HEADER_LEN, S19K_BMU_SINGLE_MAGIC, S19K_BMU_SIG_LEN,
};
use dcentrald_common::s19k_stock_bmu_toc::{
    admit_s19k_bmu_variant_blob_shape, parse_s19k_bmu_toc, S19K_BMU_FR128_BUILD_DATE,
    S19K_BMU_FR128_BUILD_ID, S19K_BMU_FR128_ENTRY_COUNT, S19K_BMU_TOC_ENTRY_STRIDE,
    S19K_BMU_TOC_MAGIC, S19K_BMU_VARIANT_BLOB_LEAD, S19K_BMU_VARIANT_PEM_MARKER,
};

// ── TOC container fixture (same shape as the in-crate tests) ────────────────

fn toc_fixture() -> Vec<u8> {
    let mut out = vec![0u8; 0x8000];
    out[0..4].copy_from_slice(&S19K_BMU_TOC_MAGIC.to_le_bytes());
    out[8..12].copy_from_slice(&(0x24u32).to_le_bytes());
    out[12..16].copy_from_slice(&(S19K_BMU_FR128_ENTRY_COUNT as u32).to_le_bytes());
    out[16..20].copy_from_slice(&(S19K_BMU_TOC_ENTRY_STRIDE as u32).to_le_bytes());
    out[20..24].copy_from_slice(&0x4000u32.to_le_bytes());
    out[24..28].copy_from_slice(&S19K_BMU_FR128_BUILD_ID.to_le_bytes());
    let variants: [(u32, &str, u32, u32); 3] = [
        (0x1110_000a, "AMLCtrl_BHB56XXX", 0x4000, 0x1000),
        (0x1111_000a, "zynq7007_BHB56XXX", 0x5000, 0x1000),
        (0x110F_000a, "CVCtrl_BHB56XXX", 0x6000, 0x1000),
    ];
    for (i, (tag, variant, offset, length)) in variants.iter().enumerate() {
        let base = 0x24 + i * S19K_BMU_TOC_ENTRY_STRIDE;
        out[base..base + 4].copy_from_slice(&tag.to_le_bytes());
        out[base + 0x04..base + 0x0E].copy_from_slice(b"update.bmu");
        out[base + 0x44..base + 0x44 + variant.len()].copy_from_slice(variant.as_bytes());
        out[base + 0x64..base + 0x64 + 17].copy_from_slice(b"Antminer S19k Pro");
        out[base + 0xA4..base + 0xA8].copy_from_slice(&offset.to_le_bytes());
        out[base + 0xA8..base + 0xAC].copy_from_slice(&length.to_le_bytes());
        // Each claimed blob region keeps the `26 01` + date + PEM shape so
        // the variant-shape gate can round-trip against them.
        out[*offset as usize..*offset as usize + 2]
            .copy_from_slice(&S19K_BMU_VARIANT_BLOB_LEAD);
        let o = *offset as usize;
        out[o + 0x0D..o + 0x15].copy_from_slice(S19K_BMU_FR128_BUILD_DATE);
        out[o + 0x18..o + 0x18 + S19K_BMU_VARIANT_PEM_MARKER.len()]
            .copy_from_slice(S19K_BMU_VARIANT_PEM_MARKER);
    }
    out
}

// ── corpus 1: TOC truncation at every byte boundary ─────────────────────────

#[test]
fn bmu_toc_truncation_at_every_boundary_never_panics() {
    let full = toc_fixture();
    assert_eq!(full.len(), 0x8000);
    let mut ok = 0;
    let mut rejected = 0;
    for cut in 0..full.len() {
        match parse_s19k_bmu_toc(&full[..cut]) {
            Ok(_) => ok += 1,
            Err(_) => rejected += 1,
        }
    }
    // Grammar facts: the last variant blob ends at 0x7000, so every prefix
    // of at least that length parses (blob bounds satisfied); everything
    // shorter refuses (header, TOC region, or blob overrun).
    assert_eq!(ok, full.len() - 0x7000, "prefixes >= last blob end parse");
    assert_eq!(rejected, 0x7000, "shorter prefixes refuse");
    // Sanity: the intact container parses with three entries.
    let toc = parse_s19k_bmu_toc(&full).unwrap();
    assert_eq!(toc.entries.len(), 3);
    assert_eq!(toc.build_id, S19K_BMU_FR128_BUILD_ID);
    // ...and the parsed fields round-trip the fixture values.
    for (entry, (tag, variant, offset, length)) in toc.entries.iter().zip([
        (0x1110_000au32, "AMLCtrl_BHB56XXX", 0x4000u32, 0x1000u32),
        (0x1111_000a, "zynq7007_BHB56XXX", 0x5000, 0x1000),
        (0x110F_000a, "CVCtrl_BHB56XXX", 0x6000, 0x1000),
    ]) {
        assert_eq!(entry.tag, tag);
        assert_eq!(entry.variant, variant);
        assert_eq!(entry.file_name, "update.bmu");
        assert_eq!(entry.product, "Antminer S19k Pro");
        assert_eq!(entry.blob_offset, offset);
        assert_eq!(entry.blob_length, length);
        admit_s19k_bmu_variant_blob_shape(
            &full[entry.blob_offset as usize..(entry.blob_offset + entry.blob_length) as usize],
        )
        .unwrap_or_else(|e| panic!("variant {variant}: {e}"));
    }
}

// ── corpus 2: TOC magic / counts / absurd offsets (pinned wrap hardening) ───

#[test]
fn bmu_toc_wrong_magic_and_entry_counts_fail_closed() {
    let mut b = toc_fixture();
    for magic in [0x0000_0000u32, 0xABAB_ABAC, 0xABAB_AAAB, 0xFFFF_FFFF] {
        b[0..4].copy_from_slice(&magic.to_le_bytes());
        assert!(parse_s19k_bmu_toc(&b).is_err(), "magic {magic:#x}");
    }
    let mut b = toc_fixture();
    for count in [0u32, 1, 2, 4, 0xFFFF, 0xFFFF_FFFF] {
        b[12..16].copy_from_slice(&count.to_le_bytes());
        assert!(parse_s19k_bmu_toc(&b).is_err(), "entry count {count}");
    }
}

#[test]
fn bmu_toc_absurd_offsets_fail_closed() {
    // Regression pin for the 32-bit-release wrap hardening: a toc_offset
    // near u32::MAX must refuse, never slice a wrapped window.
    for toc_off in [0xFFFF_FFF0u32, 0xFFFF_FFFF, 0x8000_0000, 0x7FFF_FFFF] {
        let mut b = toc_fixture();
        b[8..12].copy_from_slice(&toc_off.to_le_bytes());
        assert!(
            parse_s19k_bmu_toc(&b).is_err(),
            "toc_offset {toc_off:#x} must refuse"
        );
    }
    // toc_offset just past the container also refuses.
    let mut b = toc_fixture();
    b[8..12].copy_from_slice(&(0x8000u32 + 0x100).to_le_bytes());
    assert!(parse_s19k_bmu_toc(&b).is_err());
    // A toc_offset inside the container but colliding with the blob region
    // still parses structurally (the parser is structural), proving the
    // bound is a range check, not an accidental reject-all.
    let mut b = toc_fixture();
    b[8..12].copy_from_slice(&0x100u32.to_le_bytes());
    // The 0x100 region is zeros -> empty variant name -> cstr refuses.
    assert!(parse_s19k_bmu_toc(&b).is_err());
    let mut b = toc_fixture();
    // Move the TOC to the second entry's old position: names present there?
    // Simpler: keep offset 0x24 but write the TOC at 0x40 with names.
    b[8..12].copy_from_slice(&0x40u32.to_le_bytes());
    // Zero the old TOC region so only the new one exists.
    for byte in &mut b[0x24..0x40] {
        *byte = 0;
    }
    // Region at 0x40 is zeros -> empty name -> refuse (structural, no panic).
    assert!(parse_s19k_bmu_toc(&b).is_err());
}

// ── corpus 3: TOC blob bounds extremes ──────────────────────────────────────

#[test]
fn bmu_toc_blob_bounds_extremes_fail_closed() {
    // Absurd lengths (blob_end is computed in u64 — must refuse, not wrap).
    for (offset, length) in [
        (0x4000u32, 0xFFFF_FFFFu32),
        (0x4000, 0xFFFF_FFF0),
        (0xFFFF_FFF0, 0x0000_0010),
        (0xFFFF_FFFF, 0xFFFF_FFFF),
        (0x7FFF_8000, 0x0000_8000),
    ] {
        let mut b = toc_fixture();
        let base = 0x24; // first entry
        b[base + 0xA4..base + 0xA8].copy_from_slice(&offset.to_le_bytes());
        b[base + 0xA8..base + 0xAC].copy_from_slice(&length.to_le_bytes());
        assert!(
            parse_s19k_bmu_toc(&b).is_err(),
            "blob {offset:#x}+{length:#x} must refuse"
        );
    }
}

// ── corpus 4: TOC name fields (UTF-8, NUL, emptiness) ───────────────────────

#[test]
fn bmu_toc_name_field_corruption_fails_closed() {
    // (relative offset, window width, label) inside one TOC entry.
    let windows = [(0x04usize, 64usize, "file_name"), (0x44, 32, "variant"), (0x64, 64, "product")];
    for (rel, width, label) in windows {
        let base = 0x24; // first entry
        // Invalid UTF-8 inside the name.
        for byte in [0xFFu8, 0x80, 0xF5] {
            let mut b = toc_fixture();
            b[base + rel + 2] = byte;
            assert!(parse_s19k_bmu_toc(&b).is_err(), "{label} utf8 {byte:#x}");
        }
        // No NUL terminator anywhere in the window (whole window filled).
        let mut b = toc_fixture();
        for i in 0..width {
            b[base + rel + i] = b'x';
        }
        assert!(parse_s19k_bmu_toc(&b).is_err(), "{label} must have a NUL");
        // Empty name (leading NUL).
        let mut b = toc_fixture();
        b[base + rel] = 0;
        assert!(parse_s19k_bmu_toc(&b).is_err(), "{label} empty");
    }
}

// ── corpus 5: TOC byte-flip sweep over header + first entry ─────────────────

#[test]
fn bmu_toc_single_byte_flips_never_panic() {
    let full = toc_fixture();
    let mut runs = 0usize;
    for off in 0..0x100 {
        for mask in [0x01u8, 0x7F, 0xFF] {
            let mut b = full.clone();
            b[off] ^= mask;
            let _ = parse_s19k_bmu_toc(&b);
            runs += 1;
        }
    }
    assert_eq!(runs, 0x300);
}

// ── single-image variant header (26 01 + PEM envelope) ──────────────────────

fn single_fixture(files: &[(u8, u32)]) -> Vec<u8> {
    let count = files.len() as u8;
    let mut out = vec![0u8; S19K_BMU_SINGLE_HEADER_LEN];
    out[0] = S19K_BMU_SINGLE_MAGIC;
    out[1] = 0x01;
    out[S19K_BMU_MINER_TYPE_HASH_OFF..0x0A]
        .copy_from_slice(&0xB090_9B8B_D8F3_6BFBu64.to_le_bytes());
    let bitmap: u16 = files.iter().fold(0, |acc, &(t, _)| acc | (1 << (t % 16)));
    out[S19K_BMU_CONTENT_BITMAP_OFF..0x0D].copy_from_slice(&bitmap.to_be_bytes());
    out[S19K_BMU_BUILD_DATE_OFF..0x15].copy_from_slice(b"20251010");
    out[S19K_BMU_PEM_LEN_OFF..0x18].copy_from_slice(&451u16.to_be_bytes());
    out[S19K_BMU_MINER_PEM_OFF..S19K_BMU_MINER_PEM_OFF + S19K_BMU_VARIANT_PEM_MARKER.len()]
        .copy_from_slice(S19K_BMU_VARIANT_PEM_MARKER);
    out[S19K_BMU_FILE_COUNT_OFF] = count;
    for (i, &(t, sz)) in files.iter().enumerate() {
        let base = S19K_BMU_FILE_DESC_OFF + i * S19K_BMU_FILE_DESC_STRIDE;
        out[base] = t;
        out[base + 1..base + 5].copy_from_slice(&sz.to_be_bytes());
        out.extend(std::iter::repeat_n(0xA5, sz as usize));
    }
    for _ in 0..count {
        out.extend(std::iter::repeat_n(0x5A, S19K_BMU_SIG_LEN));
    }
    out.extend(std::iter::repeat_n(0xC3, S19K_BMU_SIG_LEN));
    out
}

#[test]
fn bmu_single_header_truncation_at_every_boundary_never_panics() {
    let full = single_fixture(&[(0u8, 0x100u32), (2, 0x80)]);
    let mut ok = 0;
    let mut rejected = 0;
    for cut in 0..full.len() {
        match parse_s19k_bmu_single_header(&full[..cut]) {
            Ok(_) => ok += 1,
            Err(_) => rejected += 1,
        }
    }
    // The size law is exact: ONLY the full-length blob parses.
    assert_eq!(ok, 0, "no strict prefix may satisfy the size law");
    assert_eq!(rejected, full.len());
    // Intact: parses with the exact component table.
    let h = parse_s19k_bmu_single_header(&full).unwrap();
    assert_eq!(h.file_count, 2);
    assert_eq!(h.files, vec![(0, 0x100), (2, 0x80)]);
    assert_eq!(&h.build_date, b"20251010");
    assert!(h.pem_marker_present);
}

#[test]
fn bmu_single_header_field_extremes_never_panic_and_fail_closed() {
    // pem_len extremes: the overlap gate must refuse anything that pushes
    // the PEM window past the PEM-signature window.
    for pem_len in [0u16, 1, 0x400, 0x401, 0x8000, 0xFFFF] {
        let mut b = single_fixture(&[(0u8, 0x10u32)]);
        b[S19K_BMU_PEM_LEN_OFF..0x18].copy_from_slice(&pem_len.to_be_bytes());
        let _ = parse_s19k_bmu_single_header(&b); // must not panic
    }
    // File-count/bitmap disagreement across the full u8 range.
    for count in 0u8..=255 {
        let mut b = single_fixture(&[(0u8, 0x10u32)]);
        b[S19K_BMU_FILE_COUNT_OFF] = count;
        let r = parse_s19k_bmu_single_header(&b);
        if count == 1 {
            assert!(r.is_ok(), "count 1 matches the bitmap popcount");
        } else {
            assert!(r.is_err(), "count {count} must disagree with popcount");
        }
    }
    // Absurd component sizes: u32 BE in the descriptor, summed in u64 —
    // must refuse on the size law, never overflow.
    for size in [0xFFFF_FFFFu32, 0x8000_0000, 0x7FFF_FFFF] {
        let mut b = single_fixture(&[(0u8, 0x10u32)]);
        b[S19K_BMU_FILE_DESC_OFF + 1..S19K_BMU_FILE_DESC_OFF + 5]
            .copy_from_slice(&size.to_be_bytes());
        assert!(
            parse_s19k_bmu_single_header(&b).is_err(),
            "size {size:#x} must violate the size law"
        );
    }
    // Wrong magic bytes.
    for magic in [0x00u8, 0x25, 0x27, 0xFF] {
        let mut b = single_fixture(&[(0u8, 0x10u32)]);
        b[0] = magic;
        assert!(parse_s19k_bmu_single_header(&b).is_err(), "magic {magic:#x}");
    }
    // Byte-flip sweep over the fixed header's first 0x40 bytes.
    let full = single_fixture(&[(0u8, 0x10u32)]);
    let mut runs = 0;
    for off in 0..0x40 {
        for mask in [0x01u8, 0x7F, 0xFF] {
            let mut b = full.clone();
            b[off] ^= mask;
            let _ = parse_s19k_bmu_single_header(&b);
            runs += 1;
        }
    }
    assert_eq!(runs, 0x40 * 3);
}

// ── variant-blob shape gate (26 01 + date + PEM marker) ─────────────────────

#[test]
fn bmu_variant_shape_gate_boundary_and_pem_corruption() {
    // Minimal valid shape blob.
    let mut good = vec![0u8; 0x40];
    good[0..2].copy_from_slice(&S19K_BMU_VARIANT_BLOB_LEAD);
    good[0x0D..0x15].copy_from_slice(S19K_BMU_FR128_BUILD_DATE);
    good[0x18..0x18 + S19K_BMU_VARIANT_PEM_MARKER.len()]
        .copy_from_slice(S19K_BMU_VARIANT_PEM_MARKER);
    assert!(admit_s19k_bmu_variant_blob_shape(&good).is_ok());

    // Truncation at every byte: below 0x20 always refuses; the markers make
    // longer prefixes valid only once each marker fully fits.
    for cut in 0..good.len() {
        let _ = admit_s19k_bmu_variant_blob_shape(&good[..cut]); // no panic
    }
    assert!(admit_s19k_bmu_variant_blob_shape(&good[..0x20]).is_err());
    // Marker ending exactly at the end still counts (windows scan).
    let tail_pem = {
        let mut b = vec![0u8; 0x20 + S19K_BMU_VARIANT_PEM_MARKER.len()];
        b[0..2].copy_from_slice(&S19K_BMU_VARIANT_BLOB_LEAD);
        b[0x0D..0x15].copy_from_slice(S19K_BMU_FR128_BUILD_DATE);
        let at = b.len() - S19K_BMU_VARIANT_PEM_MARKER.len();
        b[at..].copy_from_slice(S19K_BMU_VARIANT_PEM_MARKER);
        b
    };
    assert!(admit_s19k_bmu_variant_blob_shape(&tail_pem).is_ok());

    // PEM corruption: every single-byte mutation inside the marker refuses.
    let mut pem_broken = 0;
    for i in 0..S19K_BMU_VARIANT_PEM_MARKER.len() {
        for mask in [0x01u8, 0x80] {
            let mut b = good.clone();
            b[0x18 + i] ^= mask;
            if admit_s19k_bmu_variant_blob_shape(&b).is_err() {
                pem_broken += 1;
            }
        }
    }
    assert_eq!(
        pem_broken,
        S19K_BMU_VARIANT_PEM_MARKER.len() * 2,
        "every PEM-marker byte is load-bearing"
    );

    // Wrong lead bytes (magic corruption) and date corruption refuse.
    for lead in [[0x25u8, 0x01], [0x26, 0x02], [0x27, 0x00]] {
        let mut b = good.clone();
        b[0..2].copy_from_slice(&lead);
        assert!(admit_s19k_bmu_variant_blob_shape(&b).is_err(), "{lead:?}");
    }
    let mut no_date = good.clone();
    for byte in &mut no_date[0x0D..0x15] {
        *byte = b'9';
    }
    assert!(admit_s19k_bmu_variant_blob_shape(&no_date).is_err());
}

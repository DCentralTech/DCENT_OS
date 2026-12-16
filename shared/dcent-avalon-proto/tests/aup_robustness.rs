//! Deterministic malformed-input robustness suite for the K230 AUP
//! (stock OTA/Udisk update-package) trust-boundary parsers in
//! `dcent_avalon_proto::k230_install`.
//!
//! Lane `prod-ready/fuzz-harnesses-20261011`. Method: structured malformed
//! corpora generated in-test (truncations at every boundary, field overflow,
//! invalid UTF-8, wrong magic, absurd record lengths) run through
//! `K230OtaAupPackage::parse` + `verify` + `plan_write_from_aup` and
//! `DeviceIdentity::parse_version_tail`, asserting NO panic and sane,
//! fail-closed errors; plus builder->parse round-trip checks over the
//! registry maps where valid inputs exist.
//!
//! This file pins the 2026-10-11 finding: `verify` computed
//! `data_offset + data_size` in u32 arithmetic and PANICKED ("attempt to add
//! with overflow") on hostile record lengths (fixed in src the same lane —
//! `verify_absurd_item_lengths_fail_closed_without_panicking` is the
//! regression pin; it fails as a panic on the pre-fix source).

#![cfg(feature = "k230-capsule")]

use dcent_avalon_proto::k230_install::{
    plan_write_from_aup, DeviceIdentity, K230InstallError, K230OtaAupPackage, K230_MODEL_MAPS,
};
use sha2::{Digest, Sha256};

// ── synthetic package builder (valid shape; mirrors the grammar exactly) ────
//
// The recorded record fields (`data_offset`/`data_size`/nand geometry) are
// fully independent of the PHYSICAL payload laid out from 0x800, so hostile
// records can claim absurd windows over a small ordinary buffer.

const HDR: usize = 0xB8;
const ITEM: usize = 0x48;
const BASE: usize = 0x800;

struct ItemSpec {
    name: &'static str,
    data_offset: u32,
    data_size: u32,
    nand_off_a: u32,
    nand_size_a: u32,
    nand_off_b: u32,
    nand_size_b: u32,
}

fn synth_package(hw_tag: &str, items: &[ItemSpec], payload_lens: &[u32]) -> Vec<u8> {
    assert_eq!(items.len(), payload_lens.len());
    let total_payload: usize = payload_lens.iter().map(|&l| l as usize).sum();
    let mut buf = vec![0u8; BASE + total_payload];
    fn put_str(buf: &mut [u8], off: usize, s: &str) {
        let b = s.as_bytes();
        buf[off..off + b.len()].copy_from_slice(b);
    }
    buf[0..4].copy_from_slice(&0x10u32.to_be_bytes());
    put_str(&mut buf, 0x04, "canaan");
    put_str(&mut buf, 0x0C, "Nano3s");
    put_str(&mut buf, 0x1C, "k230");
    put_str(&mut buf, 0x2C, "2026-01-01 00:00:00");
    put_str(&mut buf, 0x48, "synthetic");
    put_str(&mut buf, 0x88, hw_tag);
    put_str(&mut buf, 0x98, "MM319");
    put_str(&mut buf, 0xA8, "OTA");
    let mut cursor = BASE;
    for (i, item) in items.iter().enumerate() {
        let base = HDR + i * ITEM;
        put_str(&mut buf, base, item.name);
        let vals = base + 16;
        buf[vals..vals + 4].copy_from_slice(&item.data_offset.to_be_bytes());
        buf[vals + 4..vals + 8].copy_from_slice(&item.data_size.to_be_bytes());
        buf[vals + 8..vals + 12].copy_from_slice(&item.nand_off_a.to_be_bytes());
        buf[vals + 12..vals + 16].copy_from_slice(&item.nand_size_a.to_be_bytes());
        buf[vals + 16..vals + 20].copy_from_slice(&item.nand_off_b.to_be_bytes());
        buf[vals + 20..vals + 24].copy_from_slice(&item.nand_size_b.to_be_bytes());
        let plen = payload_lens[i] as usize;
        let digest: [u8; 32] = Sha256::digest(&buf[cursor..cursor + plen]).into();
        buf[vals + 24..vals + 56].copy_from_slice(&digest);
        cursor += plen;
    }
    buf
}

/// The full stock-shaped six-record package used as the mutation base
/// (physical payloads: 4 bytes each, SHA-verified).
fn stock_items() -> Vec<ItemSpec> {
    vec![
        ItemSpec {
            name: "uboot",
            data_offset: BASE as u32,
            data_size: 4,
            nand_off_a: 0x100000,
            nand_size_a: 0x200000,
            nand_off_b: 0x300000,
            nand_size_b: 0x200000,
        },
        ItemSpec {
            name: "uboot_env",
            data_offset: (BASE + 4) as u32,
            data_size: 4,
            nand_off_a: 0x500000,
            nand_size_a: 0x80000,
            nand_off_b: 0x580000,
            nand_size_b: 0x80000,
        },
        ItemSpec {
            name: "rtt",
            data_offset: (BASE + 8) as u32,
            data_size: 4,
            nand_off_a: 0x600000,
            nand_size_a: 0x400000,
            nand_off_b: 0x600000,
            nand_size_b: 0x400000,
        },
        ItemSpec {
            name: "linux",
            data_offset: (BASE + 12) as u32,
            data_size: 4,
            nand_off_a: 0xA00000,
            nand_size_a: 0x800000,
            nand_off_b: 0xA00000,
            nand_size_b: 0x800000,
        },
        ItemSpec {
            name: "rootfs",
            data_offset: (BASE + 16) as u32,
            data_size: 4,
            nand_off_a: 0x1200000,
            nand_size_a: 0x3000000,
            nand_off_b: 0x1200000,
            nand_size_b: 0x3000000,
        },
        ItemSpec {
            name: "app",
            data_offset: (BASE + 20) as u32,
            data_size: 4,
            nand_off_a: 0x4200000,
            nand_size_a: 0xC00000,
            nand_off_b: 0x4200000,
            nand_size_b: 0xC00000,
        },
    ]
}

const STOCK_PAYLOADS: [u32; 6] = [4, 4, 4, 4, 4, 4];

/// Run every parser stage over one candidate input. A panic here fails the
/// test (that is the assertion); the returned flags classify the outcome.
fn exercise_package(buf: &[u8]) -> (bool, bool, bool) {
    let parsed = K230OtaAupPackage::parse(buf);
    let mut verified = false;
    let mut planned = false;
    if let Ok(pkg) = &parsed {
        verified = pkg.verify(buf).is_ok();
        for map in K230_MODEL_MAPS {
            if plan_write_from_aup(pkg, map).is_ok() {
                planned = true;
            }
        }
    }
    (parsed.is_ok(), verified, planned)
}

// ── corpus 1: truncation at EVERY byte boundary ──────────────────────────────

#[test]
fn aup_truncation_at_every_boundary_never_panics() {
    let full = synth_package("N_MM1v1_X1", &stock_items(), &STOCK_PAYLOADS);
    assert_eq!(full.len(), BASE + 24);
    let mut ok = 0;
    let mut rejected = 0;
    // Every strict prefix length 0..len.
    for cut in 0..full.len() {
        let (parsed, _, _) = exercise_package(&full[..cut]);
        if parsed {
            ok += 1;
        } else {
            rejected += 1;
        }
    }
    // Grammar facts: everything shorter than the 0x800 payload base is
    // Truncated; the 24 payload-byte prefixes still parse (the header and
    // records are complete) but can never VERIFY (payloads are cut).
    assert_eq!(rejected, BASE, "all sub-header prefixes refuse");
    assert_eq!(ok, 24, "only payload-truncated prefixes still parse");
    for cut in BASE..full.len() {
        let b = &full[..cut];
        if let Ok(pkg) = K230OtaAupPackage::parse(b) {
            assert!(pkg.verify(b).is_err(), "cut at {cut} must not verify");
        }
    }
    // The intact file parses, verifies, and plans against the matching map.
    let (parsed, verified, planned) = exercise_package(&full);
    assert!(parsed && verified && planned);
}

// ── corpus 2: wrong magic / non-k230 SoC ─────────────────────────────────────

#[test]
fn aup_wrong_magic_and_foreign_soc_fail_closed() {
    let mut full = synth_package("N_MM1v1_X1", &stock_items(), &STOCK_PAYLOADS);
    for magic in [
        0x0000_0000u32,
        0x0000_000F,
        0x0000_0011,
        0x7FFF_FFFF,
        0xFFFF_FFFF,
    ] {
        full[0..4].copy_from_slice(&magic.to_be_bytes());
        assert!(
            matches!(
                K230OtaAupPackage::parse(&full),
                Err(K230InstallError::BadMagic)
            ),
            "magic {magic:#x} must be BadMagic"
        );
    }
    for soc in ["k210", "K230", "k240", "x230"] {
        let mut b = synth_package("N_MM1v1_X1", &stock_items(), &STOCK_PAYLOADS);
        let bytes = soc.as_bytes();
        b[0x1C..0x1C + bytes.len()].copy_from_slice(bytes);
        assert!(
            matches!(
                K230OtaAupPackage::parse(&b),
                Err(K230InstallError::NotK230 { .. })
            ),
            "soc {soc:?} must be NotK230"
        );
    }
}

// ── corpus 3: invalid UTF-8 in every string field ────────────────────────────

#[test]
fn aup_invalid_utf8_fields_fail_closed() {
    // Break the SECOND byte of each fixed string window (always inside the
    // non-empty base strings) plus the item-name windows: cstr() must
    // reject as NotAscii, never panic.
    let windows = [
        (0x04usize, "vendor"),
        (0x0C, "product"),
        (0x1C, "soc"),
        (0x2C, "build_time"),
        (0x48, "firmware_name"),
        (0x88, "hw_tag"),
        (0x98, "sw_tag"),
        (0xA8, "update_type"),
        (HDR, "item0_name"),
        (HDR + ITEM * 5, "item5_name"),
    ];
    let mut cases = 0;
    for (off, label) in windows {
        for byte in [0xFFu8, 0x80, 0xC0, 0xF5] {
            let mut b = synth_package("N_MM1v1_X1", &stock_items(), &STOCK_PAYLOADS);
            b[off + 1] = byte;
            match K230OtaAupPackage::parse(&b) {
                Err(K230InstallError::NotAscii) => cases += 1,
                other => panic!("{label} byte {byte:#x} must be NotAscii, got {other:?}"),
            }
        }
    }
    assert_eq!(cases, windows.len() * 4);
}

// ── corpus 4: field overflow / absurd lengths (THE PINNED BUG CLASS) ─────────

#[test]
fn verify_absurd_item_lengths_fail_closed_without_panicking() {
    // Regression pin (2026-10-11 finding): data_offset + data_size taken in
    // u32 arithmetic overflowed and panicked debug builds. These exact
    // shapes MUST return PayloadOutOfRange now.
    for (off, size) in [
        (0xFFFF_FFF0u32, 0x20u32),
        (0xFFFF_FFFF, 0xFFFF_FFFF),
        (0x8000_0000, 0x8000_0000),
        (0x7FFF_FFFF, 0x7FFF_FFFF),
        (0xFFFF_FFFE, 0x0000_0003),
        (0x0000_0000, 0xFFFF_FFFF),
    ] {
        let mut items = stock_items();
        items[0].data_offset = off;
        items[0].data_size = size;
        // Physical payload stays 4 bytes: the RECORD claims the absurd
        // window over an ordinary buffer.
        let b = synth_package("N_MM1v1_X1", &items, &STOCK_PAYLOADS);
        let pkg = K230OtaAupPackage::parse(&b)
            .unwrap_or_else(|e| panic!("parse must survive off={off:#x} size={size:#x}: {e}"));
        match pkg.verify(&b) {
            Err(K230InstallError::PayloadOutOfRange { .. }) => {}
            other => panic!(
                "absurd window off={off:#x} size={size:#x} must be PayloadOutOfRange, got {other:?}"
            ),
        }
    }
}

#[test]
fn plan_absurd_slot_geometry_never_panics_and_fails_closed() {
    // Same overflow class on the plan path: nand_off_x + nand_size_x taken
    // from hostile records. Every combination must error (foreign target,
    // preserved-region touch), never panic.
    for (off, size) in [
        (0xFFFF_FFF0u32, 0x20u32),
        (0xFFFF_FFFF, 0xFFFF_FFFF),
        (0x8000_0000, 0x8000_0000),
        (0x7FFF_FFFF, 0x7FFF_FFFF),
        (0x0000_0000, 0xFFFF_FFFF),
    ] {
        let mut items = stock_items();
        items[0].nand_off_a = off;
        items[0].nand_size_a = size;
        items[0].nand_off_b = off;
        items[0].nand_size_b = size;
        let b = synth_package("N_MM1v1_X1", &items, &STOCK_PAYLOADS);
        let pkg = K230OtaAupPackage::parse(&b)
            .unwrap_or_else(|e| panic!("parse must survive off={off:#x} size={size:#x}: {e}"));
        for map in K230_MODEL_MAPS {
            let _ = plan_write_from_aup(&pkg, map); // must not panic
        }
        // Against the matching map the plan must REFUSE, not resolve.
        let nano3s = K230_MODEL_MAPS.iter().find(|m| m.key == "nano3s").unwrap();
        assert!(
            plan_write_from_aup(&pkg, nano3s).is_err(),
            "hostile uboot slot {off:#x}+{size:#x} must not plan"
        );
    }
}

#[test]
fn aup_all_numeric_field_extremes_never_panic() {
    // Cross-product sweep of extreme values across all six numeric item
    // fields of item 0 (729 packages): parse + verify + plan over every map.
    const EXTREMES: [u32; 3] = [0, 0x7FFF_FFFF, 0xFFFF_FFFF];
    let mut cases = 0usize;
    for a in EXTREMES {
        for b_ in EXTREMES {
            for c in EXTREMES {
                for d in EXTREMES {
                    for e in EXTREMES {
                        for f in EXTREMES {
                            let mut items = stock_items();
                            items[0].data_offset = a;
                            items[0].data_size = b_;
                            items[0].nand_off_a = c;
                            items[0].nand_size_a = d;
                            items[0].nand_off_b = e;
                            items[0].nand_size_b = f;
                            let buf = synth_package("N_MM1v1_X1", &items, &STOCK_PAYLOADS);
                            let _ = exercise_package(&buf);
                            cases += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(cases, 729);
}

// ── round-trip: valid packages over every registry map ───────────────────────

/// Derive the six canonical AUP record targets for a map from its slot
/// table: each family (`uboot`, `uboot_env`, `rtt`, `linux`, `rootfs`,
/// `app`) maps to the `<fam>_a`/`<fam>_b` slots, or a single bare `<fam>`
/// slot carried in both A and B fields (stock shared-target semantics),
/// or `(0, 0)` when the model has no such partition (non-S Nano 3 rtt).
fn stock_records_for_map(map: &dcent_avalon_proto::k230_install::K230ModelMap) -> Vec<ItemSpec> {
    const FAMILIES: [&str; 6] = ["uboot", "uboot_env", "rtt", "linux", "rootfs", "app"];
    FAMILIES
        .iter()
        .map(|fam| {
            let slot_a = map
                .slots
                .iter()
                .find(|s| s.name == format!("{fam}_a") || s.name == *fam);
            let slot_b = map.slots.iter().find(|s| s.name == format!("{fam}_b"));
            let a = slot_a.map(|s| (s.offset, s.size)).unwrap_or((0, 0));
            let b = slot_b.map(|s| (s.offset, s.size)).unwrap_or(a);
            ItemSpec {
                name: "comp",
                data_offset: 0, // fixed per build below
                data_size: 4,
                nand_off_a: a.0,
                nand_size_a: a.1,
                nand_off_b: b.0,
                nand_size_b: b.1,
            }
        })
        .collect()
}

#[test]
fn valid_packages_round_trip_through_every_map() {
    for map in K230_MODEL_MAPS {
        let mut items = stock_records_for_map(map);
        let mut cursor = BASE as u32;
        for item in &mut items {
            item.data_offset = cursor;
            cursor += 4;
        }
        let payloads: Vec<u32> = items.iter().map(|_| 4).collect();
        let tag = match map.hw_tags.first() {
            Some(t) => *t,
            // nano3 has no held stock package: exercise the no-tag row with
            // a neutral tag and assert it can never match or plan.
            None => {
                let buf = synth_package("UNKNOWN_TAG", &items, &payloads);
                let pkg = K230OtaAupPackage::parse(&buf).unwrap();
                pkg.verify(&buf).unwrap();
                assert!(!pkg.matches_model(map), "tagless map must never match");
                assert!(plan_write_from_aup(&pkg, map).is_err());
                continue;
            }
        };
        let buf = synth_package(tag, &items, &payloads);
        let pkg =
            K230OtaAupPackage::parse(&buf).unwrap_or_else(|e| panic!("{}: parse: {e}", map.key));
        assert_eq!(pkg.hw_tag, tag, "{}", map.key);
        assert_eq!(pkg.vendor, "canaan", "{}", map.key);
        assert_eq!(pkg.soc, "k230", "{}", map.key);
        assert_eq!(pkg.items.len(), 6, "{}: grammar is six records", map.key);
        // Every non-(0,0) record target equals the map slot it came from.
        for item in &pkg.items {
            for (off, size) in [
                (item.nand_off_a, item.nand_size_a),
                (item.nand_off_b, item.nand_size_b),
            ] {
                if off == 0 && size == 0 {
                    continue;
                }
                assert!(
                    map.slots.iter().any(|s| s.offset == off && s.size == size),
                    "{}: target {off:#x}+{size:#x} must be a map slot",
                    map.key
                );
            }
        }
        pkg.verify(&buf)
            .unwrap_or_else(|e| panic!("{}: verify: {e}", map.key));
        assert!(pkg.matches_model(map), "{}", map.key);
        // Slot-exact targets must plan cleanly against their own map, never
        // touch the preserve-set, and plan exactly one write per slot.
        let plan =
            plan_write_from_aup(&pkg, map).unwrap_or_else(|e| panic!("{}: plan: {e}", map.key));
        assert!(!plan.authority);
        assert_eq!(plan.writes.len(), map.slots.len(), "{}", map.key);
    }
}

// ── corpus 5: CGMiner version-tail preflight ────────────────────────────────

#[test]
fn version_tail_corpus_never_panics_and_fails_closed() {
    let held = "CGMiner=4.11.1,API=3.7,PROD=Avalon Nano3s,MODEL=Nano3s,HWTYPE=N_MM1v1_X1,SWTYPE=MM319,LVERSION=25061101_97e23a6,DNA=02010000b9d4c620,MAC=e0e1a93cecb4,UPAPI=2|";
    let id = DeviceIdentity::parse_version_tail(held).unwrap();
    assert_eq!(id.resolved_map, Some("nano3s"));

    let corpus: &[&str] = &[
        "",                                                              // empty -> refuse
        ",",                                                             // bare separator -> refuse
        "=",                                                             // keyless value -> refuse
        "PROD=x,MODEL=y,HWTYPE=z,SWTYPE=w", // valid shape, unknown hwtype
        "PROD=,MODEL=y,HWTYPE=z,SWTYPE=w",  // empty PROD -> refuse
        "PROD=x,MODEL=,HWTYPE=z,SWTYPE=w",  // empty MODEL -> refuse
        "PROD=x,MODEL=y,HWTYPE=,SWTYPE=w",  // empty HWTYPE -> refuse
        "PROD=x,MODEL=y,HWTYPE=z,SWTYPE=",  // empty SWTYPE -> refuse
        "PROD=x,MODEL=y,HWTYPE=z",          // missing SWTYPE -> refuse
        "MODEL=y,HWTYPE=z,SWTYPE=w",        // missing PROD -> refuse
        "PROD=x,HWTYPE=z,SWTYPE=w",         // missing MODEL -> refuse
        "PROD,MODEL,HWTYPE,SWTYPE",         // no '=' at all -> refuse
        "====",                             // degenerate equals run -> refuse
        "PROD=x,PROD=y,MODEL=y,HWTYPE=N_MM1v1_X1,SWTYPE=MM319", // dup key, valid
        ",,,,,,,,,,,,,,,,,,,,,,,,,,,,,,",   // comma storm -> refuse
        "a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,", // non-pairs -> refuse
        "PROD=\u{2603},MODEL=\u{2603},HWTYPE=N_MM1v1_X1,SWTYPE=MM319", // unicode values, valid
        "PROD=x,MODEL=y,HWTYPE=N_MM1v1_X1,SWTYPE=MM319,EXTRA=\u{0}", // extra pairs, valid
        " PROD = x , MODEL = y , HWTYPE = N_MM1v1_X1 , SWTYPE = MM319 ", // whitespace, valid
        "PROD=x,MODEL=y,HWTYPE=MM999_unknown,SWTYPE=MM319", // manage-only class, valid
        "PROD=x,MODEL=y,HWTYPE=zzz,SWTYPE=w", // unresolved non-MM, valid
    ];
    let mut refusals = 0;
    let mut accepted = 0;
    for case in corpus {
        match DeviceIdentity::parse_version_tail(case) {
            Ok(id) => {
                accepted += 1;
                // Any acceptance must carry a non-empty hwtype, and unknown
                // hwtypes never resolve to a map nor claim manage-only
                // unless MM-prefixed (fail-closed identity).
                assert!(!id.hwtype.is_empty(), "{case:?}");
                if id.hwtype != "N_MM1v1_X1" {
                    assert_eq!(id.resolved_map, None, "{case:?}");
                    assert_eq!(id.manage_only, id.hwtype.starts_with("MM"), "{case:?}");
                } else {
                    assert_eq!(id.resolved_map, Some("nano3s"), "{case:?}");
                }
            }
            Err(_) => refusals += 1,
        }
    }
    assert_eq!(accepted, 7, "valid shapes: {accepted}");
    assert_eq!(refusals, corpus.len() - 7, "refusals: {refusals}");

    // Very long tail: 64 KiB of junk pairs before the real fields.
    let mut long = String::with_capacity(1 << 20);
    for i in 0..65_536usize {
        long.push_str("K");
        long.push_str(&i.to_string());
        long.push_str("=v,");
    }
    long.push_str("PROD=x,MODEL=y,HWTYPE=N_MM1v1_X1,SWTYPE=MM319");
    let id = DeviceIdentity::parse_version_tail(&long).unwrap();
    assert_eq!(id.resolved_map, Some("nano3s"));
}

// ── corpus 6: byte-flip sweep over the header + first item record ───────────

#[test]
fn aup_single_byte_flips_never_panic() {
    let full = synth_package("N_MM1v1_X1", &stock_items(), &STOCK_PAYLOADS);
    // Flip every byte of the 0x100-byte grammar region (header + first item
    // record) through three masks; 768 runs of parse+verify+plan.
    let mut runs = 0usize;
    for off in 0..0x100 {
        for mask in [0x01u8, 0x7F, 0xFF] {
            let mut b = full.clone();
            b[off] ^= mask;
            let _ = exercise_package(&b);
            runs += 1;
        }
    }
    assert_eq!(runs, 0x300);
}

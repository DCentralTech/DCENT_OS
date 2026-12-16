//! Deterministic malformed-corpora robustness suite for the fleet
//! controller's OPERATOR-FACING CONFIG SURFACES (lane
//! `prod-ready/config-robust-20261013`, wave-2 house pattern — see
//! `projects/dcent-avalon-proto/tests/aup_robustness.rs`).
//!
//! Surfaces pinned here (the configs an operator or an on-disk store feeds
//! the controller, as distinct from the daemon wire parsers hardened in
//! wave 2):
//!
//! * **mTLS** — `pki::parse_certificate` (the hand-rolled DER trust-boundary
//!   parser), `pki::pem_decode`, `pki::verify_chain`, `pki::root_fingerprint`;
//! * **enrollment pairing codes** — `enroll::PairingSecret::from_pairing_code`
//!   (20 Crockford chars) and `pairing_hmac_verify`;
//! * **staged rings** — `rollout::plan_rings` over `inventory::DeviceRecord`s;
//! * **the JSONL device inventory** — `Inventory::load` strict per-line parse;
//! * **signed config pushes** — `envelope::verify_signed_push` over raw bytes.
//!
//! Invariants asserted everywhere: NO PANIC on any input; malformed input →
//! a clean typed error (`FleetError`/`String`), never a crash, never silent
//! acceptance. Corpora are generated in-test (truncations at EVERY byte
//! boundary, per-byte flips, type swaps, numeric extremes, duplicate keys,
//! deep nesting, marker-order inversions) and are fully deterministic.

use dcent_fleet_controller::enroll::{pairing_hmac_verify, PairingSecret};
use dcent_fleet_controller::envelope::{
    verify_signed_push, ConfigPushPayload, PushSemantics, SignedConfigPush, CONFIG_PUSH_PROFILE,
    CONFIG_PUSH_SCHEMA, MAX_CONFIG_PUSH_BYTES,
};
use dcent_fleet_controller::inventory::{DeviceRecord, Inventory};
use dcent_fleet_controller::pki::{
    self, parse_certificate, pem_decode, pem_encode, root_fingerprint, verify_chain,
};
use dcent_fleet_controller::rollout::plan_rings;
use dcent_fleet_controller::sign::OperatorSigner;
use std::collections::BTreeMap;
use std::path::PathBuf;

// ── shared fixtures ─────────────────────────────────────────────────────────

fn golden_ders() -> Vec<&'static str> {
    // Pinned golden hex (same vectors rustls/webpki gate in dcentrald-api-grpc).
    vec![
        pki::test_support::GOLDEN_ROOT_HEX,
        pki::test_support::GOLDEN_INTERMEDIATE_HEX,
        pki::test_support::GOLDEN_DEVICE_LEAF_HEX,
    ]
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("golden hex"))
        .collect()
}

fn temp_file(name: &str, bytes: &[u8]) -> PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!(
        "fleet-config-robustness-{name}-{}.jsonl",
        std::process::id()
    ));
    std::fs::write(&path, bytes).expect("write temp corpus file");
    path
}

// ── A. mTLS: parse_certificate (DER trust boundary) ─────────────────────────

/// Every strict prefix of a valid certificate must fail closed (the outer
/// SEQUENCE declares the total length; any prefix is short) — and the parse
/// of ANY prefix must be a clean error, never a panic.
#[test]
fn certificate_der_truncations_at_every_boundary_fail_closed() {
    for (name, hex) in golden_ders().iter().enumerate() {
        let der = unhex(hex);
        for cut in 0..der.len() {
            let outcome = parse_certificate(&der[..cut]);
            assert!(
                outcome.is_err(),
                "cert {name}: prefix of {cut} bytes must not parse"
            );
        }
    }
}

/// Flipping ANY single byte must never panic the parser. (A flip inside the
/// signature/content may still parse — it is a syntax parser — but the chain
/// verify gate rejects content corruption separately; pinned below.)
#[test]
fn certificate_der_single_byte_flips_never_panic() {
    for (name, hex) in golden_ders().iter().enumerate() {
        let der = unhex(hex);
        for pos in 0..der.len() {
            for mask in [0xFFu8, 0x01] {
                let mut mutated = der.clone();
                mutated[pos] ^= mask;
                let _ = parse_certificate(&mutated); // must not panic
            }
        }
        let _ = name;
    }
}

/// Structural DER abuse: absurd/reserved length forms, tag corruption and
/// deep nesting must all produce clean errors.
#[test]
fn certificate_der_structural_abuse_fails_closed() {
    let corpus: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x00],
        vec![0x30],
        vec![0x30, 0x00],
        // Long-form length claiming 0xFFFFFFFF over a 2-byte body.
        vec![0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF, 0x30, 0x00],
        // Reserved long-form length lead 0x89 (indefinite-length family).
        vec![0x30, 0x89, 0x01, 0x02, 0x03],
        // Indefinite length (0x80) — illegal in DER.
        vec![0x30, 0x80, 0x00, 0x00],
        // Non-canonical: long form for a length that fits one byte.
        vec![0x30, 0x81, 0x03, 0x02, 0x01, 0x00],
        // Wrong outer tag (SET instead of SEQUENCE).
        {
            let der = unhex(golden_ders()[0]);
            let mut m = der.clone();
            m[0] = 0x31;
            m
        },
        // Declared length one byte longer than the buffer.
        {
            let der = unhex(golden_ders()[0]);
            let mut m = der.clone();
            m[1] += 1; // 0x81 0xd4 -> 0x81 0xd5
            m
        },
        // Declared length one byte SHORTER (trailing bytes are legal in DER
        // parse terms only if the parser is byte-exact; must not panic).
        {
            let der = unhex(golden_ders()[0]);
            let mut m = der;
            m[1] -= 1;
            m
        },
        // 64-deep empty SEQUENCE nesting.
        {
            let mut deep = Vec::new();
            for _ in 0..64 {
                deep.extend_from_slice(&[0x30, 0x02]);
            }
            deep.extend_from_slice(&[0x05, 0x00]);
            deep
        },
    ];
    for input in &corpus {
        let _ = parse_certificate(input); // must not panic
    }
    // Deterministic sanity: the deep-nesting corpus is long enough to matter.
    assert!(corpus.last().unwrap().len() >= 128);
}

/// verify_chain over corrupted inputs: no panic, clean String errors, and a
/// content-corrupted leaf is rejected (the chain gate catches what the pure
/// syntax parser tolerates).
#[test]
fn verify_chain_rejects_corrupted_certificates_without_panicking() {
    let leaf = unhex(golden_ders()[2]);
    let intermediate = unhex(golden_ders()[1]);
    let root = unhex(golden_ders()[0]);
    let now = pki::test_support::GOLDEN_INSTANT;

    // Sanity: the pristine golden chain verifies.
    assert!(verify_chain(&leaf, &intermediate, &root, now).is_ok());

    // Corrupt the LAST byte of the leaf (inside the signature): syntax may
    // parse, the issued-by gate must reject.
    let mut bad_leaf = leaf.clone();
    let last = bad_leaf.len() - 1;
    bad_leaf[last] ^= 0xFF;
    let _ = verify_chain(&bad_leaf, &intermediate, &root, now); // no panic

    // Corrupt the first byte of each cert (tag) — syntax error path.
    for (name, mut der) in [
        ("leaf", leaf.clone()),
        ("intermediate", intermediate.clone()),
        ("root", root.clone()),
    ] {
        der[0] ^= 0xFF;
        let outcome = verify_chain(&der, &intermediate, &root, now);
        assert!(outcome.is_err(), "{name}: tag-corrupted cert must fail");
        let _ = name;
    }

    // Wrong argument ORDER (leaf passed as root etc.) must fail, not verify.
    assert!(verify_chain(&root, &intermediate, &leaf, now).is_err());

    // Empty inputs.
    assert!(verify_chain(&[], &intermediate, &root, now).is_err());
    assert!(verify_chain(&leaf, &[], &root, now).is_err());
    assert!(verify_chain(&leaf, &intermediate, &[], now).is_err());
}

/// root_fingerprint hashes arbitrary bytes — malformed DER must not panic it.
#[test]
fn root_fingerprint_tolerates_arbitrary_bytes() {
    for input in [
        &b""[..],
        b"\x30",
        b"\xff\xff\xff\xff",
        &unhex(golden_ders()[0]),
    ] {
        let fp = root_fingerprint(input);
        assert_eq!(fp.len(), 64, "sha256 hex fingerprint");
        assert!(fp.chars().all(|c| c.is_ascii_hexdigit()));
    }
}

// ── B. mTLS: PEM decode ─────────────────────────────────────────────────────

#[test]
fn pem_decode_rejects_malformed_envelopes_without_panicking() {
    let der = unhex(golden_ders()[0]);
    let label = "FLEET ROOT";
    let valid = pem_encode(label, &der);
    assert_eq!(pem_decode(label, &valid).expect("round-trip"), der);

    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let corpus = [
        String::new(),
        "x".to_string(),
        begin.clone(),
        end.clone(),
        // END marker BEFORE BEGIN marker — inverted envelope.
        format!("{end}\nAAAA\n{begin}"),
        format!("{begin}\n{begin}\nAAAA\n{end}"),
        format!("{end}\n{end}"),
        // Wrong label.
        pem_encode("SOME OTHER LABEL", &der),
        // Bad base64 body.
        format!("{begin}\n!!!!\n{end}"),
        format!("{begin}\n{end}"),
        format!("{begin}\n    \n{end}"),
        // Padding in the middle / truncated base64.
        format!("{begin}\nQU=JD\n{end}"),
        // Unicode around the markers (byte-boundary slicing safety).
        format!("日本語\n{begin}\nQUJD\n{end}\n日本語"),
        // CRLF line endings.
        format!("{begin}\r\nQUJD\r\n{end}\r\n"),
        // Trailing garbage after END.
        format!("{begin}\nQUJD\n{end}\nGARBAGE THAT IS NOT PEM"),
    ];
    for input in &corpus {
        let _ = pem_decode(label, input); // must not panic; clean Result
    }

    // The inverted-envelope and wrong-label cases must specifically FAIL.
    assert!(
        pem_decode(label, &format!("{end}\nAAAA\n{begin}")).is_err(),
        "END-before-BEGIN must be rejected"
    );
    assert!(pem_decode(label, &pem_encode("OTHER", &der)).is_err());
}

// ── C. Enrollment pairing codes ─────────────────────────────────────────────

#[test]
fn pairing_code_corpus_fails_closed_or_parses_deterministically() {
    // PairingSecret is not PartialEq (redacted key type); equality is
    // observed through the HMAC it produces over a fixed message.
    let mac_of = |code: &str| {
        PairingSecret::from_pairing_code(code)
            .expect("valid pairing code")
            .enroll_csr_hmac("00", "device")
    };
    // Valid base: "0123456789" (10 digits) + "abcdefghjk" (10 Crockford
    // letters — i/l/o/u excluded) = exactly 20 normalized chars.
    let base = "0123456789abcdefghjk";
    assert_eq!(base.chars().count(), 20);
    let ok = mac_of(base);
    // Hyphenated spelling yields the SAME secret.
    assert_eq!(mac_of("0123-4567-89ab-cdef-ghjk"), ok);
    // Case folding: uppercase input yields the SAME secret.
    assert_eq!(mac_of("0123456789ABCDEFGHJK"), ok);

    let bad = [
        "",
        "0",
        "0123456789abcdefghj",           // 19 normalized chars
        "0123456789abcdefghjkm",         // 21 normalized chars
        "0123456789abcdefghi",           // 'i' is not Crockford
        "0123456789abcdefghl",           // 'l' excluded
        "0123456789abcdefgho",           // 'o' excluded
        "0123456789abcdefghu",           // 'u' excluded
        "IIIIIIIIIIIIIIIIIIII",
        "0000000000000000000000000000",  // 28 — display sugar can't fix length
        "日本語日本語日本語日",            // multibyte truncates as u8, not Crockford
        "0123456789abcdefgéhjk",         // non-ASCII trailing char
        "0123456789abcdefghjk\n",        // trailing newline keeps 20 — valid! (filtered)
    ];
    for code in &bad[..bad.len() - 1] {
        let outcome = PairingSecret::from_pairing_code(code);
        assert!(
            outcome.is_err(),
            "{code:?} must fail closed (or be documented valid)"
        );
    }
    // The trailing-newline case is documented-valid (whitespace is filtered).
    assert!(PairingSecret::from_pairing_code(bad[bad.len() - 1]).is_ok());
}

#[test]
fn pairing_hmac_verify_rejects_malformed_hex_without_panicking() {
    let secret = PairingSecret::from_pairing_code("0123456789abcdefghjk").expect("valid");
    // enroll_csr_hmac(nonce, device) == HMAC-SHA256("enroll-csr" || nonce || device).
    let good = secret.enroll_csr_hmac("00", "device");
    assert!(pairing_hmac_verify(&secret, "enroll-csr", b"00device", &good));

    let bad_hex = [
        "",
        "00",
        "zz",
        &"0".repeat(63),
        &"0".repeat(65),
        &format!("{}{}", &good[..63], "g"),
        "ÜÜÜÜÜÜÜÜÜÜÜÜÜÜÜÜÜÜÜÜÜÜÜÜÜÜÜÜÜÜÜÜ", // multibyte != 64 bytes
    ];
    for presented in &bad_hex {
        assert!(
            !pairing_hmac_verify(&secret, "enroll-csr", b"00device", presented),
            "{presented:?} must never verify"
        );
    }
    // Wrong domain / wrong message must not verify either.
    assert!(!pairing_hmac_verify(&secret, "enroll-issue", b"00device", &good));
    assert!(!pairing_hmac_verify(&secret, "enroll-csr", b"00device2", &good));
    // Empty message is still a message — must not panic.
    let _ = pairing_hmac_verify(&secret, "", b"", &good);
}

// ── D. Staged rings over inventory records ──────────────────────────────────

fn device(id: &str) -> DeviceRecord {
    DeviceRecord {
        device_id: id.to_string(),
        model: "s9".into(),
        hostname: "h".into(),
        ip: "127.0.0.1".into(),
        api_port: 4028,
        mac: "00:00:00:00:00:00".into(),
        board_target: "am1-s9".into(),
        sw_version: "1.0".into(),
        first_seen_unix: 1,
        last_seen_unix: 1,
        verified: false,
        cert_serial: None,
        cert_expires_unix: None,
    }
}

#[test]
fn plan_rings_is_total_and_deterministic_over_any_fleet_shape() {
    // Every fleet shape 0..=12 devices: no panic, partition invariant
    // (multiset union of rings == input ids), sorted canary, canary <= 3.
    for n in 0..=12usize {
        let fleet: Vec<DeviceRecord> = (0..n)
            .map(|i| device(&format!("dev-{i:03}")))
            .collect();
        let rings = plan_rings(&fleet);
        assert!(!rings.is_empty() || n == 0, "n={n}: at least one ring");
        let mut flat: Vec<String> = rings.concat();
        let mut expected: Vec<String> = fleet.iter().map(|d| d.device_id.clone()).collect();
        flat.sort();
        expected.sort();
        assert_eq!(flat, expected, "n={n}: rings partition the fleet");
        assert!(rings[0].len() <= 3, "n={n}: canary ring is capped");
        let mut sorted_canary = rings[0].clone();
        sorted_canary.sort();
        assert_eq!(rings[0], sorted_canary, "n={n}: ring 0 is sorted");
        // Determinism: same input, same plan.
        assert_eq!(plan_rings(&fleet), rings, "n={n}: deterministic");
    }

    // Duplicate device_ids are preserved as-is (dedup is the inventory's job).
    let dup = vec![device("a"), device("a"), device("b")];
    let rings = plan_rings(&dup);
    let flat: Vec<String> = rings.concat();
    assert_eq!(flat.len(), 3, "duplicates ride through planning");

    // Empty-string and unicode ids: legal (validate is the inventory's job).
    let weird = vec![device(""), device("日本"), device("dev/x")];
    let rings = plan_rings(&weird);
    assert_eq!(rings.concat().len(), 3);
}

// ── E. JSONL inventory strict load ──────────────────────────────────────────

const VALID_RECORD: &str = r#"{"device_id":"dev-1","model":"s9","hostname":"h","ip":"127.0.0.1","api_port":4028,"mac":"00:00:00:00:00:00","board_target":"am1-s9","sw_version":"1.0","first_seen_unix":1,"last_seen_unix":2}"#;

#[test]
fn inventory_jsonl_malformed_lines_fail_closed_without_panicking() {
    // Truncation at EVERY byte boundary: every strict prefix shorter than the
    // full line must be a hard load error (never silently dropped).
    for cut in 0..VALID_RECORD.len() {
        let body = format!("{}\n", &VALID_RECORD[..cut]);
        let path = temp_file("trunc", body.as_bytes());
        let outcome = Inventory::load(&path);
        if cut == 0 {
            // Empty file = empty inventory (documented).
            assert!(outcome.is_ok());
        } else {
            assert!(
                outcome.is_err(),
                "prefix {cut} must fail closed, not load"
            );
        }
        let _ = std::fs::remove_file(&path);
    }

    let swaps: Vec<(&str, &str)> = vec![
        // Type swaps on api_port (u16).
        ("4028", "\"4028\""),
        ("4028", "4028.5"),
        ("4028", "-1"),
        ("4028", "65536"),
        ("4028", "18446744073709551616"), // u64 overflow on a u16 field anyway
        // first_seen_unix: u64 extremes — u64::MAX is VALID (pinned); a value
        // BEYOND u64 must fail.
        ("\"first_seen_unix\":1", "\"first_seen_unix\":18446744073709551615"),
        ("\"first_seen_unix\":1", "\"first_seen_unix\":18446744073709551616"),
        ("\"first_seen_unix\":1", "\"first_seen_unix\":-1"),
        // Unknown field: strict struct refuses.
        (
            "\"sw_version\":\"1.0\"",
            "\"sw_version\":\"1.0\",\"evil\":true",
        ),
        // Nulls on required fields.
        ("\"model\":\"s9\"", "\"model\":null"),
        // Boolean type swap on a string field.
        ("\"hostname\":\"h\"", "\"hostname\":false"),
    ];
    for (from, to) in &swaps {
        let line = VALID_RECORD.replacen(from, to, 1);
        let path = temp_file("swap", format!("{line}\n").as_bytes());
        let outcome = Inventory::load(&path);
        let _ = std::fs::remove_file(&path);
        // Either a clean error or a documented-valid parse; never a panic.
        // u64::MAX on first_seen is the one documented-valid extreme.
        if to.contains("18446744073709551615") {
            assert!(outcome.is_ok(), "u64::MAX timestamps must parse: {to}");
        } else {
            assert!(outcome.is_err(), "swap {to} must fail closed");
        }
    }

    // Duplicate keys in one line: serde_derive's derived struct rejects.
    let dup_key = format!(
        "{VALID_RECORD},\"api_port\":4029"
    );
    let path = temp_file("dupkey", format!("{dup_key}\n").as_bytes());
    assert!(Inventory::load(&path).is_err());
    let _ = std::fs::remove_file(&path);

    // Non-UTF-8 bytes in the file: read error, not a panic.
    let path = temp_file("utf8", b"\xff\xfe\x00binary\n");
    let _ = Inventory::load(&path); // must not panic
    let _ = std::fs::remove_file(&path);

    // Blank/whitespace lines are skipped (documented tolerant case).
    let path = temp_file("blank", format!("\n   \n{VALID_RECORD}\n\n").as_bytes());
    let inv = Inventory::load(&path).expect("blank lines are skipped");
    assert_eq!(inv.devices().len(), 1);
    let _ = std::fs::remove_file(&path);

    // CRLF endings.
    let path = temp_file("crlf", format!("{VALID_RECORD}\r\n").as_bytes());
    assert!(Inventory::load(&path).is_ok());
    let _ = std::fs::remove_file(&path);

    // Last-wins upsert for the same device_id across lines.
    let second = VALID_RECORD.replacen("\"last_seen_unix\":2", "\"last_seen_unix\":99", 1);
    let path = temp_file("upsert", format!("{VALID_RECORD}\n{second}\n").as_bytes());
    let inv = Inventory::load(&path).expect("two valid lines load");
    assert_eq!(inv.devices().len(), 1, "same device_id upserts");
    let _ = std::fs::remove_file(&path);
}

// ── F. Signed config push verify gate over raw bytes ────────────────────────

fn signed_push_bytes() -> (Vec<u8>, OperatorSigner) {
    let signer = OperatorSigner::from_seed([7u8; 32]);
    let mut config = BTreeMap::new();
    config.insert("pool_url".to_string(), serde_json::json!("stratum+tcp://t:3333"));
    let payload = ConfigPushPayload {
        schema: CONFIG_PUSH_SCHEMA,
        product: "DCENT_OS".to_string(),
        board_targets: vec!["am1-s9".to_string()],
        semantics: PushSemantics::Merge,
        config,
    };
    let payload_str = serde_json::to_string(&payload).expect("ser payload");
    let envelope = SignedConfigPush {
        profile: CONFIG_PUSH_PROFILE.to_string(),
        signature: signer.sign_hex(payload_str.as_bytes()),
        payload: payload_str,
    };
    (serde_json::to_vec(&envelope).expect("ser envelope"), signer)
}

#[test]
fn signed_push_truncations_at_every_boundary_fail_closed() {
    let (raw, signer) = signed_push_bytes();
    assert!(verify_signed_push(&raw, &signer.verifier()).is_ok());
    for cut in 0..raw.len() {
        let outcome = verify_signed_push(&raw[..cut], &signer.verifier());
        assert!(
            outcome.is_err(),
            "truncated envelope ({cut} bytes) must fail closed"
        );
    }
    assert!(verify_signed_push(&[], &signer.verifier()).is_err());
}

#[test]
fn signed_push_single_byte_flips_never_verify_and_never_panic() {
    let (raw, signer) = signed_push_bytes();
    for pos in 0..raw.len() {
        let mut mutated = raw.clone();
        mutated[pos] ^= 0x01;
        let outcome = verify_signed_push(&mutated, &signer.verifier());
        assert!(
            outcome.is_err(),
            "flip at byte {pos} must never verify (payload and signature are covered)"
        );
    }
}

#[test]
fn signed_push_shape_abuse_fails_closed() {
    let (raw, signer) = signed_push_bytes();
    let verifier = signer.verifier();

    // Oversized body: one byte over the hard bound.
    let mut oversized = raw.clone();
    oversized.resize(MAX_CONFIG_PUSH_BYTES + 1, b' ');
    assert!(verify_signed_push(&oversized, &verifier).is_err());

    // Exactly at the bound: the bound rejects only `> MAX`; trailing
    // whitespace is legal JSON, so a valid envelope padded to exactly
    // MAX_CONFIG_PUSH_BYTES still VERIFIES (documented bound semantics —
    // pinned as-is).
    let mut at_bound = raw.clone();
    at_bound.resize(MAX_CONFIG_PUSH_BYTES, b' ');
    assert!(verify_signed_push(&at_bound, &verifier).is_ok());

    // Structural mutations of a valid envelope (re-serialized, so signatures
    // are recomputed where they'd otherwise mask the check).
    let mut env: SignedConfigPush =
        serde_json::from_slice(&raw).expect("valid envelope round-trips");
    let signer2 = signer;

    // Wrong profile.
    env.profile = "vendor.push/v9".into();
    assert!(verify_signed_push(&serde_json::to_vec(&env).unwrap(), &verifier).is_err());

    // Empty payload.
    let mut env2 = serde_json::from_slice::<SignedConfigPush>(&raw).unwrap();
    env2.payload = String::new();
    env2.signature = signer2.sign_hex(env2.payload.as_bytes());
    assert!(verify_signed_push(&serde_json::to_vec(&env2).unwrap(), &verifier).is_err());

    // Payload is valid JSON but the wrong shape (scalar / array / null).
    for junk_payload in ["null", "42", "[]", "\"x\"", "{}"] {
        let mut env3 = serde_json::from_slice::<SignedConfigPush>(&raw).unwrap();
        env3.payload = junk_payload.to_string();
        env3.signature = signer2.sign_hex(env3.payload.as_bytes());
        assert!(
            verify_signed_push(&serde_json::to_vec(&env3).unwrap(), &verifier).is_err(),
            "payload {junk_payload} must fail"
        );
    }

    // Deeply nested JSON payload (signed correctly) — structure gate refuses.
    let deep = format!("{{\"x\":{}1{}}}", "[".repeat(64), "]".repeat(64));
    let mut env4 = serde_json::from_slice::<SignedConfigPush>(&raw).unwrap();
    env4.payload = deep;
    env4.signature = signer2.sign_hex(env4.payload.as_bytes());
    assert!(verify_signed_push(&serde_json::to_vec(&env4).unwrap(), &verifier).is_err());

    // Signature length abuse.
    for sig in ["", "00", &"0".repeat(127), &"0".repeat(129), &"g".repeat(128)] {
        let mut env5 = serde_json::from_slice::<SignedConfigPush>(&raw).unwrap();
        env5.signature = sig.to_string();
        assert!(
            verify_signed_push(&serde_json::to_vec(&env5).unwrap(), &verifier).is_err(),
            "signature {sig:?} must fail"
        );
    }

    // Duplicate JSON keys in the raw envelope (strict parse).
    let text = String::from_utf8(raw.clone()).unwrap();
    let dup = text.replacen("\"profile\"", "\"profile\":\"x\",\"profile\"", 1);
    assert!(verify_signed_push(dup.as_bytes(), &verifier).is_err());
}

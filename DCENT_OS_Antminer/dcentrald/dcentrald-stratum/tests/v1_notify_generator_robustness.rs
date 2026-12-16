//! Generator-driven robustness + round-trip suite for the Stratum V1
//! job/notification parsing trust boundary (pool -> miner TCP line).
//!
//! Lane `prod-ready/fuzz-harnesses-20261011`. Complements the pinned
//! replay corpus (`tests/v1_parser_corpus/`, 20 cases) and the
//! `v1_pool_message_parser` cargo-fuzz target with deterministic
//! AT-SCALE generation:
//!
//! - seeded-generator valid `mining.notify` round-trips (512 cases: exact
//!   field equality through the JSON layer),
//! - per-field structured mutations (type swaps, missing/empty fields,
//!   wrong-typed `clean_jobs`, non-string merkle elements, param-count
//!   drift) asserting fail-closed `Unknown`, never silent coercion,
//! - truncation at every byte of a serialized notification,
//! - difficulty/extranonce/version-mask/reconnect hostility (extremes,
//!   out-of-range ports, non-numeric values),
//! - `LineCodec` hostile byte streams: byte-by-byte fragmentation,
//!   invalid UTF-8, delimiter storms, oversized lines.

use dcentrald_stratum::v1::codec::{LineCodec, MAX_LINE_LENGTH};
use dcentrald_stratum::v1::messages::{parse_pool_message, PoolMessage};

// ── deterministic generator (xorshift64*) ────────────────────────────────────

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn hex(&mut self, len: usize) -> String {
        (0..len)
            .map(|_| format!("{:x}", self.next_u64() % 16))
            .collect()
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[(self.next_u64() as usize) % items.len()]
    }
}

struct NotifySpec {
    job_id: String,
    prev_hash: String,
    coinbase1: String,
    coinbase2: String,
    merkle_branches: Vec<String>,
    version: String,
    nbits: String,
    ntime: String,
    clean_jobs: bool,
}

impl NotifySpec {
    fn gen(rng: &mut Rng) -> Self {
        let branch_count = (rng.next_u64() % 9) as usize; // 0..=8
        let job_len = 2 + (rng.next_u64() % 8) as usize;
        let cb1_len = (rng.next_u64() % 41) as usize;
        let cb2_len = (rng.next_u64() % 41) as usize;
        let clean = rng.next_u64() % 2 == 0;
        NotifySpec {
            job_id: rng.hex(job_len),
            prev_hash: rng.hex(64),
            coinbase1: rng.hex(cb1_len),
            coinbase2: rng.hex(cb2_len),
            merkle_branches: (0..branch_count).map(|_| rng.hex(64)).collect(),
            version: format!("{:08x}", rng.next_u64() as u32),
            nbits: format!("{:08x}", rng.next_u64() as u32),
            ntime: format!("{:08x}", rng.next_u64() as u32),
            clean_jobs: clean,
        }
    }
    fn to_wire(&self) -> String {
        serde_json::json!({
            "id": null,
            "method": "mining.notify",
            "params": [
                self.job_id,
                self.prev_hash,
                self.coinbase1,
                self.coinbase2,
                self.merkle_branches,
                self.version,
                self.nbits,
                self.ntime,
                self.clean_jobs
            ]
        })
        .to_string()
    }
}

// ── 1: valid generator round-trips ──────────────────────────────────────────

#[test]
fn generated_valid_notify_messages_round_trip_exactly() {
    let mut rng = Rng::new(0x5EED_1234_ABCD_0001);
    let mut notified = 0;
    for _ in 0..512 {
        let spec = NotifySpec::gen(&mut rng);
        match parse_pool_message(&spec.to_wire()).unwrap() {
            PoolMessage::Notify {
                job_id,
                prev_hash,
                coinbase1,
                coinbase2,
                merkle_branches,
                version,
                nbits,
                ntime,
                clean_jobs,
            } => {
                assert_eq!(job_id, spec.job_id);
                assert_eq!(prev_hash, spec.prev_hash);
                assert_eq!(coinbase1, spec.coinbase1);
                assert_eq!(coinbase2, spec.coinbase2);
                assert_eq!(merkle_branches, spec.merkle_branches);
                assert_eq!(version, spec.version);
                assert_eq!(nbits, spec.nbits);
                assert_eq!(ntime, spec.ntime);
                assert_eq!(clean_jobs, spec.clean_jobs);
                notified += 1;
            }
            other => panic!("valid notify parsed to {other:?}"),
        }
    }
    assert_eq!(notified, 512);
}

// ── 2: per-field structured mutations fail closed ───────────────────────────

#[test]
fn notify_field_mutations_fail_closed_as_unknown() {
    let spec = NotifySpec {
        job_id: "j1".into(),
        prev_hash: "a".repeat(64),
        coinbase1: "bb".into(),
        coinbase2: "cc".into(),
        merkle_branches: vec!["d".repeat(64)],
        version: "20000000".into(),
        nbits: "1b0408cb".into(),
        ntime: "67123456".into(),
        clean_jobs: true,
    };
    // (JSON pointer into the wire doc, replacement value, must-be-Unknown)
    let mutations: &[(&str, serde_json::Value, &str)] = &[
        ("/params/0", serde_json::json!(123), "job_id numeric"),
        ("/params/0", serde_json::json!(null), "job_id null"),
        ("/params/0", serde_json::json!(""), "job_id empty"),
        ("/params/1", serde_json::json!(null), "prev_hash null"),
        ("/params/2", serde_json::json!(false), "coinbase1 bool"),
        ("/params/3", serde_json::json!({"x": 1}), "coinbase2 object"),
        ("/params/4", serde_json::json!(null), "merkle null"),
        ("/params/4", serde_json::json!("notanarray"), "merkle string"),
        ("/params/4/0", serde_json::json!(64), "merkle element numeric"),
        ("/params/4/0", serde_json::json!(null), "merkle element null"),
        ("/params/5", serde_json::json!(""), "version empty"),
        ("/params/6", serde_json::json!(true), "nbits bool"),
        ("/params/7", serde_json::json!([]), "ntime array"),
        ("/params/8", serde_json::json!("true"), "clean_jobs string"),
        ("/params/8", serde_json::json!(1), "clean_jobs numeric"),
        ("/params/8", serde_json::json!(null), "clean_jobs null"),
        ("/method", serde_json::json!("mining.notify "), "method padded"),
    ];
    let mut unknown = 0;
    for (path, value, label) in mutations {
        let mut doc: serde_json::Value =
            serde_json::from_str(&spec.to_wire()).unwrap();
        *doc.pointer_mut(path).unwrap() = value.clone();
        let wire = doc.to_string();
        match parse_pool_message(&wire).unwrap() {
            PoolMessage::Unknown(_) => unknown += 1,
            PoolMessage::Notify { .. } => panic!("{label} must NOT parse as Notify"),
            other => panic!("{label} parsed to unexpected {other:?}"),
        }
    }
    assert_eq!(unknown, mutations.len());

    // Missing required fields (remove params[i]).
    for i in 0..9 {
        let mut doc: serde_json::Value = serde_json::from_str(&spec.to_wire()).unwrap();
        doc.pointer_mut("/params").unwrap().as_array_mut().unwrap().remove(i);
        match parse_pool_message(&doc.to_string()).unwrap() {
            PoolMessage::Unknown(_) => {}
            other => panic!("notify minus param {i} parsed to {other:?}"),
        }
    }
    // Params not an array / wrong arity.
    for params in [
        serde_json::json!(null),
        serde_json::json!("x"),
        serde_json::json!([]),
        serde_json::json!([0, 1, 2, 3, 4, 5, 6, 7]),
    ] {
        let mut doc: serde_json::Value = serde_json::from_str(&spec.to_wire()).unwrap();
        *doc.pointer_mut("/params").unwrap() = params;
        match parse_pool_message(&doc.to_string()).unwrap() {
            PoolMessage::Unknown(_) => {}
            other => panic!("arity/type drift parsed to {other:?}"),
        }
    }
}

// ── 3: truncation at every byte ─────────────────────────────────────────────

#[test]
fn notify_truncation_at_every_boundary_never_yields_a_notify() {
    let spec = NotifySpec {
        job_id: "j1".into(),
        prev_hash: "a".repeat(64),
        coinbase1: "bb".into(),
        coinbase2: "cc".into(),
        merkle_branches: vec![],
        version: "20000000".into(),
        nbits: "1b0408cb".into(),
        ntime: "67123456".into(),
        clean_jobs: false,
    };
    let wire = spec.to_wire();
    let mut errors = 0;
    let mut unknowns = 0;
    for cut in 0..wire.len() {
        match parse_pool_message(&wire[..cut]) {
            Err(_) => errors += 1,
            Ok(PoolMessage::Notify { .. }) => panic!("prefix {cut} completed a Notify"),
            Ok(_) => unknowns += 1,
        }
    }
    // All strict prefixes of a JSON object are either invalid JSON or
    // (empty string) Unknown — never a completed notification.
    assert_eq!(errors + unknowns, wire.len());
    assert!(matches!(
        parse_pool_message(&wire).unwrap(),
        PoolMessage::Notify { .. }
    ));
}

// ── 4: difficulty / extranonce / mask / reconnect hostility ─────────────────

#[test]
fn scalar_notification_extremes_fail_closed() {
    let parse = |wire: &str| parse_pool_message(wire).unwrap();
    // Difficulty: finite positives parse; zero/negative/huge-but-inf refuse.
    for (value, expect_ok) in [
        ("0.000001", true),
        ("1", true),
        ("1e308", true),
        ("0", false),
        ("-1", false),
        ("-0", false),
        ("1e-400", false), // underflows to exactly 0.0 -> refused
    ] {
        let msg = parse(&format!(
            "{{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[{value}]}}"
        ));
        assert_eq!(
            matches!(msg, PoolMessage::SetDifficulty(_)),
            expect_ok,
            "difficulty {value}"
        );
    }
    // Difficulty params type drift. ("[1,2]" takes the first element —
    // arity surplus is tolerated by design.)
    for params in [
        r#""text""#.to_string(),
        "null".to_string(),
        "true".to_string(),
        "[]".to_string(),
    ] {
        let msg = parse(&format!(
            "{{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":{params}}}"
        ));
        assert!(matches!(msg, PoolMessage::Unknown(_)), "{params}");
    }
    let msg = parse(
        "{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[1,2]}",
    );
    assert!(matches!(msg, PoolMessage::SetDifficulty(d) if d == 1.0));
    // Reconnect: ports must be 1..=65535; wait_seconds clamps to 300s.
    for (port, wait, expect_ok) in [
        ("3333", "0", true),
        ("1", "0", true),
        ("65535", "0", true),
        ("0", "0", false),
        ("65536", "0", false),
        ("-1", "0", false),
        ("99999", "0", false),
        ("3333", "4294967295", true),   // clamped to 300 by the parser
        ("3333", "4294967296", true),   // clamped to 300 by the parser
        ("3333", "99999999999999999999", true), // treated as absent (wait=0)
        // A negative wait is also treated as absent (wait=0): documented
        // optional-field leniency — reconnects immediately, never parks.
        ("3333", "-1", true),
    ] {
        let msg = parse(&format!(
            "{{\"id\":null,\"method\":\"client.reconnect\",\"params\":[\"host\",{port},{wait}]}}"
        ));
        assert_eq!(
            matches!(msg, PoolMessage::Reconnect { .. }),
            expect_ok,
            "reconnect port={port} wait={wait}"
        );
    }
    // Version mask: any non-empty string parses (format validated later).
    for (mask, expect_ok) in [("1fffe000", true), ("", false)] {
        let msg = parse(&format!(
            "{{\"id\":null,\"method\":\"mining.set_version_mask\",\"params\":[\"{mask}\"]}}"
        ));
        assert_eq!(
            matches!(msg, PoolMessage::SetVersionMask(_)),
            expect_ok,
            "mask {mask}"
        );
    }
}

// ── 5: LineCodec hostile byte streams ───────────────────────────────────────

#[test]
fn line_codec_fragmentation_and_hostile_streams() {
    // Byte-by-byte fragmentation of one valid + one junk line.
    let msg = NotifySpec {
        job_id: "j1".into(),
        prev_hash: "a".repeat(64),
        coinbase1: "bb".into(),
        coinbase2: "cc".into(),
        merkle_branches: vec![],
        version: "20000000".into(),
        nbits: "1b0408cb".into(),
        ntime: "67123456".into(),
        clean_jobs: false,
    }
    .to_wire();
    let stream = format!("{msg}\ngarbage that is not json\n");
    let mut codec = LineCodec::new();
    let mut assembled = Vec::new();
    for byte in stream.bytes() {
        assembled.extend(codec.feed(&[byte]));
    }
    assert_eq!(assembled.len(), 2, "both lines assemble under fragmentation");
    assert_eq!(assembled[0], msg);
    assert_eq!(assembled[1], "garbage that is not json");
    // The assembled line parses to the exact notification.
    assert!(matches!(
        parse_pool_message(&assembled[0]).unwrap(),
        PoolMessage::Notify { .. }
    ));

    // Invalid UTF-8 with newlines: broken lines are dropped, later valid
    // lines still arrive, never a panic.
    let mut codec = LineCodec::new();
    let mut hostile: Vec<u8> = vec![0xFF, 0xFE, b'\n', 0x80, b'\n'];
    hostile.extend_from_slice(b"{\"id\":null}\n");
    let lines = codec.feed(&hostile);
    assert_eq!(lines, vec!["{\"id\":null}".to_string()]);

    // Delimiter storm: 4096 bare newlines produce no lines.
    let mut codec = LineCodec::new();
    assert!(codec.feed(&vec![b'\n'; 4096]).is_empty());

    // Oversized unterminated line: buffer bounded, no panic, codec resets
    // (observable: a following valid line assembles cleanly).
    let mut codec = LineCodec::new();
    let _ = codec.feed(&vec![b'x'; MAX_LINE_LENGTH + 1]);
    let lines = codec.feed(format!("{msg}\n").as_bytes());
    assert_eq!(lines.len(), 1);

    // CRLF lines: the \r is trimmed as whitespace by the codec.
    let mut codec = LineCodec::new();
    let lines = codec.feed(format!("{msg}\r\n").as_bytes());
    assert_eq!(lines, vec![msg]);
}

// ── 6: deep/large params through the parser ────────────────────────────────

#[test]
fn large_merkle_branch_lists_parse_without_distress() {
    let mut branches = String::from("[");
    for i in 0..10_000 {
        if i > 0 {
            branches.push(',');
        }
        branches.push_str(&format!("\"{:064x}\"", i));
    }
    branches.push(']');
    let wire = format!(
        "{{\"id\":null,\"method\":\"mining.notify\",\"params\":[\"j\",\"{}\",\"bb\",\"cc\",{branches},\"20000000\",\"1b0408cb\",\"67123456\",true]}}",
        "a".repeat(64)
    );
    match parse_pool_message(&wire).unwrap() {
        PoolMessage::Notify { merkle_branches, .. } => {
            assert_eq!(merkle_branches.len(), 10_000);
            assert_eq!(merkle_branches[9999], format!("{:064x}", 9_999));
        }
        other => panic!("large notify parsed to {other:?}"),
    }
}

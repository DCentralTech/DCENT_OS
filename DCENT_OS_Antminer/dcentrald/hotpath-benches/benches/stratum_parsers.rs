//! Stratum V1/V2 parser hot frames.
//!
//! DESK CODE-PATH MICROBENCHMARK — no hardware-efficiency claim.
//!
//! V1 inputs reuse the persistent robustness corpus's valid shapes
//! (`dcentrald-stratum/tests/v1_parser_corpus/valid_messages.json`, all 10
//! cases) plus one heavy synthesized `mining.notify` (32 merkle branches,
//! the corpus generator's upper shape) — same seed discipline as the
//! robustness test (`0x5EED_1234_ABCD_0001` flavor, documented below).
//! V2 exercises the framing layer (`FrameHeader` + `Sv2Frame` round-trips
//! through the byte-stream decoder) and the three hot inbound message
//! decoders (`SetNewPrevHash`, `NewMiningJob`, `NewExtendedMiningJob`) plus
//! the outbound per-share encoder (`SubmitSharesStandard`).

mod support;

use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use dcentrald_stratum::v1::codec::{decode as v1_decode, encode as v1_encode, LineCodec};
use dcentrald_stratum::v1::messages::parse_pool_message;
use dcentrald_stratum::v2::framing::{FrameDecoder, Sv2Frame};
use dcentrald_stratum::v2::types::{
    NewExtendedMiningJob, NewMiningJob, SetNewPrevHash, SubmitSharesStandard,
};
use support::Rng;

// ─── V1 ─────────────────────────────────────────────────────────────────────

/// The valid cases of the persistent robustness corpus, loaded at bench
/// time from `dcentrald-stratum/tests/v1_parser_corpus/valid_messages.json`
/// (same fixture the corpus replay test consumes — byte-identical inputs).
fn v1_valid_lines() -> Vec<String> {
    let corpus = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../dcentrald-stratum/tests/v1_parser_corpus/valid_messages.json");
    let raw = std::fs::read_to_string(&corpus).unwrap_or_else(|e| {
        panic!(
            "cannot read robustness corpus {}: {e}",
            corpus.display()
        )
    });
    let cases: Vec<serde_json_cases::Case> = serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("corpus decode failed: {e}"));
    assert_eq!(cases.len(), 10, "the 10 valid corpus shapes");
    cases.into_iter().map(|c| c.input).collect()
}

/// Minimal local mirror of the corpus JSON schema (name/input/expect).
#[allow(dead_code)]
mod serde_json_cases {
    use serde::Deserialize;
    #[derive(Deserialize)]
    pub struct Case {
        #[allow(dead_code)]
        pub name: String,
        pub input: String,
    }
}

/// Heavy notify shape: same grammar as above but with merkle branches
/// generated from the fixed seed (64-char hex each).
fn v1_heavy_notify() -> String {
    let mut rng = Rng::new(0x5EED_1234_ABCD_0001);
    let branches: Vec<String> = (0..32)
        .map(|_| {
            (0..32)
                .map(|_| format!("{:02x}", rng.next_u8()))
                .collect::<String>()
        })
        .collect();
    format!(
        concat!(
            r#"{{"id":null,"method":"mining.notify","params":["bf","#,
            r#""00000000000000000003afdd4a10080000000000000000000000000000000000000000000000000000000000802000000000000000000000000000000000000000000000000000000000","#,
            r#""01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff4f","#,
            r#""03a6bc0c04f2f8b366086000000083790000000d2f6e6f64654e6f64652f00000000","#,
            r#""20000000","170cb817","b3956c96","00000002","#,
            r#"[{branches}],"00000000",false]}}"#
        ),
        branches = branches
            .iter()
            .map(|b| format!("\"{b}\""))
            .collect::<Vec<_>>()
            .join(",")
    )
}

fn bench_v1_parse(c: &mut Criterion) {
    let lines = v1_valid_lines();
    assert_eq!(lines.len(), 10, "the 10 valid corpus shapes");
    let heavy = v1_heavy_notify();
    assert!(
        parse_pool_message(&heavy).is_ok(),
        "heavy notify must parse (generator grammar)"
    );

    let mut group = c.benchmark_group("stratum_v1");
    group.throughput(Throughput::Elements(lines.len() as u64));
    group.bench_function("parse_pool_message_corpus_valid_10", |b| {
        b.iter(|| {
            let mut sink = 0usize;
            for line in &lines {
                if parse_pool_message(line).is_ok() {
                    sink += 1;
                }
            }
            sink
        })
    });
    group.throughput(Throughput::Elements(1u64));
    group.bench_function("parse_pool_message_heavy_notify_32branches", |b| {
        b.iter(|| parse_pool_message(&heavy).is_ok())
    });
    group.finish();
}

fn bench_v1_codec(c: &mut Criterion) {
    let lines = v1_valid_lines();
    let wire: Vec<u8> = {
        let mut buf = Vec::new();
        for line in &lines {
            let value = v1_decode(line).expect("corpus line is valid JSON");
            buf.extend_from_slice(v1_encode(&value).as_bytes());
        }
        buf
    };
    let mut group = c.benchmark_group("stratum_v1/line_codec");
    group.throughput(Throughput::Elements(lines.len() as u64));
    group.bench_function("feed_and_extract_10_lines", |b| {
        b.iter(|| {
            let mut codec = LineCodec::new();
            let mut sink = 0usize;
            for line in codec.feed(&wire) {
                sink += line.len();
            }
            sink
        })
    });
    group.finish();
}

// ─── V2 ─────────────────────────────────────────────────────────────────────

fn prevhash_payload() -> Vec<u8> {
    let mut rng = Rng::new(Rng::DEFAULT_SEED ^ 0x2_2);
    let mut p = Vec::with_capacity(48);
    p.extend_from_slice(&1u32.to_le_bytes());
    p.extend_from_slice(&7u32.to_le_bytes());
    p.extend_from_slice(&rng.next_u64().to_le_bytes());
    p.extend_from_slice(&rng.next_u64().to_le_bytes());
    p.extend_from_slice(&rng.next_u64().to_le_bytes());
    p.extend_from_slice(&rng.next_u64().to_le_bytes());
    p.extend_from_slice(&0x6740_2b1fu32.to_le_bytes()); // min_ntime
    p.extend_from_slice(&0x170c_b817u32.to_le_bytes()); // nbits
    p
}

fn new_job_payload() -> Vec<u8> {
    let mut rng = Rng::new(Rng::DEFAULT_SEED ^ 0x3_3);
    let mut p = Vec::with_capacity(45);
    p.extend_from_slice(&1u32.to_le_bytes());
    p.extend_from_slice(&7u32.to_le_bytes());
    p.push(0); // future_job
    p.extend_from_slice(&0x2000_0000u32.to_le_bytes());
    p.extend_from_slice(&rng.next_u64().to_le_bytes());
    p.extend_from_slice(&rng.next_u64().to_le_bytes());
    p.extend_from_slice(&rng.next_u64().to_le_bytes());
    p.extend_from_slice(&rng.next_u64().to_le_bytes());
    p
}

fn extended_job_payload() -> Vec<u8> {
    let mut rng = Rng::new(Rng::DEFAULT_SEED ^ 0x4_4);
    let mut p = Vec::new();
    p.extend_from_slice(&1u32.to_le_bytes()); // channel id
    p.extend_from_slice(&7u32.to_le_bytes()); // job id
    p.push(1); // future job
    p.extend_from_slice(&0x2000_0000u32.to_le_bytes()); // version
    p.push(1); // version rolling allowed
    let merkle: Vec<u8> = (0..8)
        .flat_map(|_| rng.next_u64().to_le_bytes())
        .collect();
    p.push(8); // merkle path count
    p.extend_from_slice(&merkle);
    p.extend_from_slice(&16u32.to_le_bytes()); // coinbase tx prefix len... payload tail bytes
    p.extend_from_slice(&[0u8; 16]);
    p.extend_from_slice(&16u32.to_le_bytes());
    p.extend_from_slice(&[0u8; 16]);
    p
}

fn submit_shares() -> SubmitSharesStandard {
    let mut rng = Rng::new(Rng::DEFAULT_SEED ^ 0x5_5);
    SubmitSharesStandard {
        channel_id: 1,
        sequence_number: rng.next_u32(),
        job_id: 7,
        nonce: rng.next_u32(),
        ntime: 0x6740_2b1f,
        version: 0x2000_0000,
    }
}

fn bench_v2(c: &mut Criterion) {
    let ph = prevhash_payload();
    let nj = new_job_payload();
    let xj = extended_job_payload();
    let ss = submit_shares();

    let mut group = c.benchmark_group("stratum_v2");
    group.throughput(Throughput::Elements(1u64));
    group.bench_function("SetNewPrevHash_from_bytes", |b| {
        b.iter(|| SetNewPrevHash::from_bytes(black_box(&ph)).is_ok())
    });
    group.bench_function("NewMiningJob_from_bytes", |b| {
        b.iter(|| NewMiningJob::from_bytes(black_box(&nj)).is_ok())
    });
    group.bench_function("NewExtendedMiningJob_from_bytes", |b| {
        b.iter(|| NewExtendedMiningJob::from_bytes(black_box(&xj)).is_ok())
    });
    group.bench_function("SubmitSharesStandard_to_bytes", |b| {
        b.iter(|| black_box(&ss).to_bytes().len())
    });
    group.finish();

    // Framing: one Sv2Frame round-trip through the stream decoder
    // (header + payload copy) — the per-frame cost of the noise-less path.
    let frame = Sv2Frame::new(0x1F, 0x1D, ph.clone());
    let bytes = frame.to_bytes();
    let mut group = c.benchmark_group("stratum_v2/framing");
    group.throughput(Throughput::Elements(1u64));
    group.bench_function("frame_roundtrip_48b", |b| {
        b.iter(|| {
            let mut dec = FrameDecoder::new();
            dec.feed(&bytes);
            matches!(dec.next_frame(), Ok(Some(_)))
        })
    });
    group.finish();
}

fn black_box<T>(x: T) -> T {
    std::hint::black_box(x)
}

criterion_group!(benches, bench_v1_parse, bench_v1_codec, bench_v2);
criterion_main!(benches);

// The same work component the serial-mining owner registers on composition.
// Integration tests exercise its public boundary without a live transport.
#[path = "../src/serial_mining/cv1835.rs"]
mod cv1835;
#[path = "../src/serial_mining/cv1835_enumeration.rs"]
mod cv1835_enumeration;
use cv1835::{CvWorkWindow, WorkFormat::*};
use cv1835::{WorkEndpoint, WorkFormat};
use cv1835_enumeration::ReceiveWindow;
use dcentrald_common::{s19k_bm1366_uart_rx as rx, s19k_braiins_job as k};
use dcentrald_stratum::{work::MiningWork, WorkGeneration};
use serde_json::Value;
use std::io;
use std::num::NonZeroU64;

#[path = "fixtures/cv1835_work_data.rs"]
mod work_data;
use work_data::{bytes, work, GEN, KAT};

fn endpoint(format: WorkFormat, slot: u8) -> WorkEndpoint<'static> {
    WorkEndpoint {
        format,
        target: "codec-test",
        window: ReceiveWindow {
            slot,
            epoch: NonZeroU64::new(9).unwrap(),
        },
    }
}

#[test]
fn three_work_items_reconstruct_submissions_and_fence_invalid_returns() {
    let data: Value = serde_json::from_str(KAT).unwrap();
    for (fmt, label) in [
        (Bm1362Local, "j"),
        (Bm1362Factory, "j"),
        (Bm1366K, "k"),
        (Bm1366Xp, "xp"),
    ] {
        let mut chain = CvWorkWindow::unchecked_for_test(endpoint(fmt, 1), GEN).unwrap();
        for row in data["rows"].as_array().unwrap() {
            let job = work(&data, row);
            let id = chain
                .dispatch(endpoint(fmt, 1), job.clone(), |frame| {
                    assert_eq!(&frame[..3], &[0x55, 0xaa, 0x21]);
                    assert_eq!(frame[3], if fmt == Bm1362Local { 0x56 } else { 0x36 });
                    Ok(())
                })
                .unwrap();
            let n = row["extra"].as_str().unwrap().parse::<u8>().unwrap();
            assert_eq!(id, if fmt == Bm1366K { n } else { 24 * n });
            assert!(chain
                .dispatch(endpoint(fmt, 1), job.clone(), |_| panic!("duplicate sent"))
                .is_err());
            let raw = bytes::<11>(row["rx"][label].as_str().unwrap());
            let mut wrong_crc = raw;
            wrong_crc[10] ^= 1;
            assert!(chain
                .receive(endpoint(fmt, 1), GEN, &wrong_crc, "fixture")
                .is_none());
            assert!(chain
                .receive(endpoint(fmt, 0), GEN, &raw, "fixture")
                .is_none());
            assert!(chain
                .receive(
                    endpoint(fmt, 1),
                    WorkGeneration { session: 8, ..GEN },
                    &raw,
                    "fixture"
                )
                .is_none());
            if fmt == Bm1362Local {
                let wrong = bytes::<11>(row["wrong_target_rx"].as_str().unwrap());
                assert!(chain
                    .receive(endpoint(fmt, 1), GEN, &wrong, "fixture")
                    .is_none());
            }
            let share = chain
                .receive(endpoint(fmt, 1), GEN, &raw, "fixture")
                .unwrap();
            assert_eq!(
                share.nonce,
                format!("{:08x}", row["nonce"].as_u64().unwrap())
            );
            assert_eq!(
                share.version_bits,
                Some(format!("{:08x}", row["bits"].as_u64().unwrap() << 13))
            );
            assert_eq!(share.ntime, "6553f100");
            assert_eq!(share.job_id, "cv-fixture");
            assert_eq!(share.extranonce2, row["extra"].as_str().unwrap());
            assert_eq!(share.work_generation, GEN);
            assert!(chain
                .receive(endpoint(fmt, 1), GEN, &raw, "fixture")
                .is_none());
        }
        chain.stop();
        assert!(chain
            .dispatch(endpoint(fmt, 1), work(&data, &data["rows"][0]), |_| panic!(
                "stopped send"
            ))
            .is_err());
        let rx = bytes::<11>(data["rows"][0]["rx"][label].as_str().unwrap());
        assert!(chain
            .receive(endpoint(fmt, 1), GEN, &rx, "fixture")
            .is_none());
    }
}

#[test]
fn rejected_version_partial_write_and_exhaustion() {
    let data: Value = serde_json::from_str(KAT).unwrap();
    let mut chain = CvWorkWindow::unchecked_for_test(endpoint(Bm1366K, 0), GEN).unwrap();
    assert!(CvWorkWindow::unchecked_for_test(endpoint(Bm1362Local, 4), GEN).is_none());
    let template = work(&data, &data["rows"][0]);
    for i in 0..=255 {
        let mut job = template.clone();
        job.ntime += i;
        assert_eq!(
            chain
                .dispatch(endpoint(Bm1366K, 0), job, |_| Ok(()))
                .unwrap(),
            i as u8
        );
    }
    let mut extra = template.clone();
    extra.ntime += 256;
    assert!(chain
        .dispatch(endpoint(Bm1366K, 0), extra, |_| panic!("reused slot"))
        .is_err());
    let mut chain = CvWorkWindow::unchecked_for_test(endpoint(Bm1366K, 0), GEN).unwrap();
    chain
        .dispatch(endpoint(Bm1366K, 0), template.clone(), |_| Ok(()))
        .unwrap();
    let mut second = work(&data, &data["rows"][1]);
    second.version_mask = 0;
    chain
        .dispatch(endpoint(Bm1366K, 0), second, |_| Ok(()))
        .unwrap();
    let rx = bytes::<11>(data["rows"][1]["rx"]["k"].as_str().unwrap());
    assert!(chain
        .receive(endpoint(Bm1366K, 0), GEN, &rx, "fixture")
        .is_none());
    assert!(chain
        .dispatch(
            endpoint(Bm1366K, 0),
            work(&data, &data["rows"][2]),
            |_| Err(io::Error::other("partial TX"))
        )
        .is_err());
    assert!(chain
        .dispatch(endpoint(Bm1366K, 0), template, |_| panic!(
            "retry on partial TX"
        ))
        .is_err());
    let old = bytes::<11>(data["rows"][0]["rx"]["k"].as_str().unwrap());
    assert!(chain
        .receive(endpoint(Bm1366K, 0), GEN, &old, "fixture")
        .is_none());
}

#[test]
fn capture_derived_work_envelopes_and_distinct_rx() {
    let data: Value = serde_json::from_str(KAT).unwrap();
    let mut w = work(&data, &data["rows"][0]);
    let frame_from_wire = |w: &mut MiningWork, wire: &[u8; 88]| {
        let u32_at = |i| u32::from_le_bytes(wire[i..i + 4].try_into().unwrap());
        let reverse_words = |p: &[u8]| -> [u8; 32] {
            p.chunks_exact(4)
                .rev()
                .flatten()
                .copied()
                .collect::<Vec<_>>()
                .try_into()
                .unwrap()
        };
        w.nbits = u32_at(10);
        w.ntime = u32_at(14);
        w.version = u32_at(82);
        w.merkle_root = reverse_words(&wire[18..50]);
        w.prev_block_hash = reverse_words(&wire[50..82]);
    };
    let frames = include_str!("../src/serial_mining/fixtures/cv1835-xp-wire.txt");
    assert_eq!(frames.lines().count(), 38);
    for line in frames.lines() {
        let wire = bytes::<88>(line);
        frame_from_wire(&mut w, &wire);
        assert_eq!(Bm1366Xp.frame(wire[4], &w), wire);
    }
    let factory = bytes::<88>("55aa2136000100000000267702176e49b66790523e5b37df504ae0a13fc0f2cb93b94a6b42224f7521631476b5d6dc20cc270000000000000000dd4100007df8a587a31dd9ffe1cc3aad8b1f17eefa0284080000002062b9");
    frame_from_wire(&mut w, &factory);
    assert_eq!(Bm1362Factory.frame(0, &w), factory);
    let local = Bm1362Local.frame(0, &w);
    assert_eq!(&local[4..86], &factory[4..86]);
    assert_ne!(local[3], factory[3]);
    let k_tx = bytes::<88>("55aa21360001000000003d350217b057826a76f5ef1d69b7b28e1ba6bc50ca98f06c939628a68f1233dde7924a008562e9030000000000000000b4800100fb21bedb9ee1b35d1b456fa03433f6969e841b980000002064c2");
    let fields = k::unpack_s19k_braiins_ghidra_job_wire(&k_tx).unwrap();
    w.nbits = fields.nbits;
    w.ntime = fields.ntime;
    w.version = fields.packed_ver0;
    w.merkle_root = fields.merkle_root;
    w.prev_block_hash = fields.prev_block_hash;
    assert_eq!(Bm1366K.frame(0, &w), k_tx);
    let mut chain = CvWorkWindow::unchecked_for_test(endpoint(Bm1366K, 0), GEN).unwrap();
    chain.dispatch(endpoint(Bm1366K, 0), w, |_| Ok(())).unwrap();
    for rx in [
        rx::S19K_LIVE88_S1_LEFTOVER_JOB_NONCE,
        rx::S19K_LIVE88_S2_LEFTOVER_JOB_NONCE,
    ] {
        assert!(matches!(
            rx::classify_bm1366_uart_rx_checked(&rx),
            Ok(rx::S19kUartRxKind::JobNonce { .. })
        ));
        assert!(chain
            .receive(endpoint(Bm1366K, 0), GEN, &rx, "fixture")
            .is_none());
    }
}

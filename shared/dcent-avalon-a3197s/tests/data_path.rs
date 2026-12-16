// SPDX-License-Identifier: GPL-3.0-or-later
//
// Data-path integration test: proves the native A3197sDriver composes with the
// REAL shared Stratum/mining stack the daemon uses — work in -> frame out ->
// nonce in -> share — with the chip-facing values left as BENCH_CONFIRM
// (exercised here via clearly-synthetic params on a MockBus).
//
//   dcentaxe_stratum::MiningWork   (a pool mining.notify job)          [work in]
//     -> bridge to dcentaxe_asic::MiningJob (word-reversed, full-header)
//     -> A3197sDriver::send_work -> build_work_frame -> MockBus         [frame out]
//     -> synthetic nonce batch on the bus
//     -> A3197sDriver::read_responses -> dcentaxe_asic::AsicResult      [nonce in]
//     -> the (job_id, nonce, rolled_version, asic_nr) tuple the
//        dcentaxe_mining dispatcher submits as a share                  [share]

use dcent_avalon_a3197s::bus::MockBus;
use dcent_avalon_a3197s::params::A3197sParams;
use dcent_avalon_a3197s::A3197sDriver;

use dcentaxe_asic::common::{AsicResult, MiningJob};
use dcentaxe_asic::AsicDriver;
use dcentaxe_mining::dispatcher::DispatcherConfig;
use dcentaxe_stratum::MiningWork;

mod shared_bridge {
    include!("../../../shared/dcent-avalon-proto/shared/avalon_bridge.rs");
}

/// Mirror of the daemon's `avalon_work_to_job` bridge (word-reverse prev/merkle,
/// full-header form). Kept local so the test documents the exact seam.
fn work_to_job(work: &MiningWork, job_id: u8) -> MiningJob {
    MiningJob::new_full(
        job_id,
        work.version,
        reverse_32bit_words(&work.prev_block_hash),
        reverse_32bit_words(&work.merkle_root),
        work.ntime,
        work.nbits,
        0,
    )
}

fn reverse_32bit_words(src: &[u8; 32]) -> [u8; 32] {
    let mut dest = [0u8; 32];
    for i in 0..8 {
        let j = 7 - i;
        dest[i * 4..i * 4 + 4].copy_from_slice(&src[j * 4..j * 4 + 4]);
    }
    dest
}

fn sample_mining_work() -> MiningWork {
    let mut prev = [0u8; 32];
    for (i, b) in prev.iter_mut().enumerate() {
        *b = i as u8;
    }
    let mut merkle = [0u8; 32];
    merkle[0..4].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
    MiningWork {
        v1_work_epoch: None,
        midstates: Vec::new(),
        merkle4: [0xAA, 0xBB, 0xCC, 0xDD],
        ntime: 0x6651_1234,
        nbits: 0x1703_2E1D,
        version: 0x2000_0000,
        version_mask: 0x1FFF_E000,
        prev_block_hash: prev,
        merkle_root: merkle,
        job_id: "bf".to_string(),
        extranonce2: "00000000".to_string(),
        share_target: [0u8; 32],
        coinbase: Vec::new(),
        merkle_branches: Vec::new(),
        nonce2_offset: 0,
        nonce2_size: 0,
        algorithm: dcentaxe_stratum::PowAlgorithm::Sha256d,
    }
}

#[test]
fn full_data_path_work_to_frame_to_nonce_to_share() {
    // The dispatcher config the daemon builds for Avalon (proves the shared
    // mining crate + asic-avalon feature compose in this build).
    let _dispatch_cfg = DispatcherConfig::for_avalon(300.0, 12);

    // Synthetic chip-facing params (production ones are BENCH_CONFIRM / fail
    // closed) on a loopback bus.
    let mut driver = A3197sDriver::with_params(MockBus::new(), A3197sParams::synthetic());
    let chips = driver
        .init(300.0, 12, 256.0)
        .expect("init on synthetic params");
    assert_eq!(chips, 12);
    driver.set_version_mask(0x1FFF_E000).unwrap();

    // ── work in -> frame out ──
    let work = sample_mining_work();
    let job = work_to_job(&work, 0x40);
    let shared_job = shared_bridge::avalon_work_to_job(&work, 0x40);
    assert_eq!(shared_job.prev_block_hash, job.prev_block_hash);
    assert_eq!(shared_job.merkle_root, job.merkle_root);
    assert_eq!(shared_job.version, job.version);
    assert_eq!(shared_job.ntime, job.ntime);
    assert_eq!(shared_job.nbits, job.nbits);
    driver
        .send_work(&shared_job)
        .expect("send_work builds + writes a frame");

    // A real SET_JOB frame went out on the bus and is structurally valid.
    let params = A3197sParams::synthetic();
    let written = driver
        .bus()
        .last_written()
        .expect("a work frame was written")
        .to_vec();
    let decoded = params
        .codec
        .decode(&written)
        .expect("the written frame decodes (preamble + all CRCs valid)");
    assert_eq!(decoded.register, params.work.set_job_register);

    // ── nonce in -> share ──
    // Craft a synthetic nonce batch matching A3197sParams::synthetic()'s layout
    // (8-byte record: [chip][nonce LE x4][job][ntimeΔ][vidx]).
    let batch = [0x03u8, 0x78, 0x56, 0x34, 0x12, 0x40, 0x00, 0x00];
    driver.bus_mut().push_rx(&batch);
    let results = driver.read_responses(10).expect("read nonces");
    assert_eq!(results.len(), 1, "one nonce record decoded");

    // The AsicResult the dcentaxe_mining dispatcher consumes and submits as a
    // share (its process_work closure yields exactly this tuple).
    match &results[0] {
        AsicResult::Nonce {
            job_id,
            nonce,
            rolled_version,
            asic_nr,
            ..
        } => {
            let share_tuple = (*job_id, *nonce, *rolled_version, *asic_nr);
            assert_eq!(share_tuple.0, 0x40, "job id echoed");
            assert_eq!(share_tuple.1, 0x1234_5678, "nonce (LE-decoded)");
            // vidx 0 + base version 0x20000000 under BIP320 mask -> unchanged.
            assert_eq!(share_tuple.2, 0x2000_0000, "reconstructed rolled version");
            assert_eq!(share_tuple.3, 3, "which chip found it");
        }
        other => panic!("expected a nonce result, got {other:?}"),
    }

    // Exercise the real shared nonce adapter consumed by both Avalon daemons.
    // A3197sDriver reconstructs rolled_ntime = base_ntime + ntime_raw (0x6651_1234 + 0).
    let adapted = shared_bridge::avalon_nonce_for_dispatcher(results[0].clone())
        .expect("shared bridge must forward nonce result");
    assert_eq!(adapted, (0x40, 0x1234_5678, 0x2000_0000, 0x6651_1234, 3));
}

#[test]
fn production_driver_refuses_the_data_path_until_bench_confirmed() {
    // The same path on a PRODUCTION driver cannot even start: the driver refuses
    // to construct on unverified chip-facing values, loudly and with a risk id.
    let err = A3197sDriver::new(MockBus::new()).expect_err("must fail closed");
    let msg = format!("{err}");
    assert!(msg.contains("BENCH_CONFIRM PENDING"), "{msg}");
}

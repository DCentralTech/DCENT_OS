// SPDX-License-Identifier: GPL-3.0-or-later

//! In-memory Stratum V1 replay through the shared dispatcher and fake UART.

use std::cell::RefCell;
use std::sync::mpsc;

use dcent_avalon_a3197s::bus::MockBus;
use dcent_avalon_a3197s::params::A3197sParams;
use dcent_avalon_a3197s::A3197sDriver;
use dcentaxe_asic::AsicDriver;
use dcentaxe_mining::dispatcher::{DispatcherConfig, MiningDispatcher};
use dcentaxe_stratum::client::parse_message;
use dcentaxe_stratum::{MiningEvent, ShareSubmission, StratumEvent, StratumMessage};
use serde_json::json;
use sha2::{Digest, Sha256};

mod bridge {
    include!("../../../shared/dcent-avalon-proto/shared/avalon_bridge.rs");
}

// Bitcoin Core's genesis coinbase, split within the all-zero previous output
// hash to carry four bytes of extranonce1 and four of extranonce2. The replay's
// pool sends ntime three seconds early for the synthetic ASIC to roll.
const COINBASE1: &str = "0100000001";
const COINBASE2: &str = concat!(
    "000000000000000000000000000000000000000000000000ffffffff4d",
    "04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f",
    "72206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73",
    "ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909",
    "a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf",
    "11d5fac00000000",
);
const GENESIS_HASH: &str = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";
const GENESIS_NONCE: u32 = 0x7c2b_ac1d;
const MASK: u32 = 0x1fff_e000;

fn nonce_record(chip: u8, nonce: u32, job: u8, version_slot: u8) -> [u8; 8] {
    let [n0, n1, n2, n3] = nonce.to_le_bytes();
    [chip, n0, n1, n2, n3, job, 3, version_slot]
}

fn pool_hash(share: &ShareSubmission) -> [u8; 32] {
    let coinbase = hex::decode(format!(
        "{COINBASE1}00000000{}{COINBASE2}",
        share.extranonce2
    ))
    .unwrap();
    let merkle = Sha256::digest(Sha256::digest(coinbase));
    // BIP310 masked replacement fixture: the Avalon dispatcher explicitly binds
    // `VersionSubmitEncoding::Bip310Replacement` when `MASK != 0`, so the 6th
    // `mining.submit` parameter carries replacement bits for `MASK` (including
    // explicit `"00000000"` to clear masked bits present in the job's base version).
    let rolled_bits = u32::from_str_radix(share.version_bits.as_deref().unwrap(), 16).unwrap();
    let version = (0x0000_2001 & !MASK) | (rolled_bits & MASK);
    let ntime = u32::from_str_radix(&share.ntime, 16).unwrap();
    let nonce = u32::from_str_radix(&share.nonce, 16).unwrap();
    let mut header = [0u8; 80];
    header[..4].copy_from_slice(&version.to_le_bytes());
    header[36..68].copy_from_slice(&merkle);
    header[68..72].copy_from_slice(&ntime.to_le_bytes());
    header[72..76].copy_from_slice(&0x1d00_ffffu32.to_le_bytes());
    header[76..80].copy_from_slice(&nonce.to_le_bytes());
    let mut hash: [u8; 32] = Sha256::digest(Sha256::digest(header)).into();
    hash.reverse();
    hash
}

fn replay_share(chain_len: u8) {
    let notify = json!({"method": "mining.notify", "params": [
        "genesis-replay", "00".repeat(32), COINBASE1, COINBASE2, [],
        "00002001", "1d00ffff", "495fab26", true
    ]});
    let StratumMessage::Notify(job) = parse_message(&notify.to_string()) else {
        panic!("Stratum parser rejected the replay job");
    };
    let StratumMessage::SetDifficulty(diff) =
        parse_message(r#"{"method":"mining.set_difficulty","params":[1]}"#)
    else {
        panic!("Stratum parser rejected the replay difficulty");
    };

    let params = A3197sParams::synthetic();
    let mut driver = A3197sDriver::with_params(MockBus::new(), params);
    assert_eq!(driver.init(300.0, chain_len, 1.0).unwrap(), chain_len);
    let driver = RefCell::new(driver);
    let (event_tx, event_rx) = mpsc::channel();
    let (share_tx, share_rx) = mpsc::channel();
    let mut dispatcher = MiningDispatcher::new(
        event_rx,
        share_tx,
        DispatcherConfig::for_avalon(300.0, chain_len),
    );

    for event in [
        StratumEvent::ExtranonceChanged {
            extranonce1: "00000000".into(),
            extranonce2_size: 4,
        },
        StratumEvent::DifficultyChanged(diff),
        StratumEvent::VersionMaskChanged(MASK),
        StratumEvent::Reconnected,
        StratumEvent::NewJob(job),
    ] {
        event_tx.send(event).unwrap();
    }

    let mut send_work = |work: &dcentaxe_stratum::MiningWork, job_id| {
        driver
            .borrow_mut()
            .send_work(&bridge::avalon_work_to_job(work, job_id))
            .map_err(|e| e.to_string())
    };
    let mut receive_work = || {
        driver
            .borrow_mut()
            .read_responses(0)
            .unwrap()
            .into_iter()
            .filter_map(bridge::avalon_nonce_for_dispatcher)
            .collect()
    };
    let mut apply_hardware = |difficulty, mask| {
        if let Some(difficulty) = difficulty {
            driver.borrow_mut().set_difficulty(difficulty).unwrap();
        }
        if let Some(mask) = mask {
            driver.borrow_mut().set_version_mask(mask).unwrap();
        }
    };

    dispatcher.run_once(&mut send_work, &mut receive_work, &mut apply_hardware);
    let job_id = dispatcher
        .active_jobs()
        .iter()
        .flatten()
        .next()
        .unwrap()
        .asic_job_id;
    let chip = chain_len - 1;
    {
        let mut driver = driver.borrow_mut();
        assert_eq!(driver.bus().written.len(), usize::from(chain_len));
        let merkle =
            hex::decode("3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a")
                .unwrap();
        for (index, frame) in driver.bus().written.iter().enumerate() {
            let decoded = params
                .codec
                .decode(frame)
                .expect("valid command and payload CRCs");
            assert_eq!(usize::from(decoded.chip), index);
            assert_eq!(decoded.register, params.work.set_job_register);
            assert_eq!(decoded.words[1], 0x0000_2001);
            assert_eq!(decoded.words[2..10], [0; 8]);
            // Both the shared bridge and the synthetic frame codec reverse
            // the Merkle word order, so the transmitted words match the header.
            let frame_merkle: Vec<u8> = decoded.words[10..18]
                .iter()
                .flat_map(|word| word.to_le_bytes())
                .collect();
            assert_eq!(frame_merkle, merkle);
            assert_eq!(decoded.words[18..], [0x495f_ab26, 0x1d00_ffff]);
        }
        for record in [
            nonce_record(chip, GENESIS_NONCE, job_id, 0xff),
            nonce_record(chip, GENESIS_NONCE ^ 1, job_id, 0),
            nonce_record(chip, GENESIS_NONCE, job_id, 0),
            nonce_record(chip, GENESIS_NONCE, job_id, 0),
        ] {
            driver.bus_mut().push_rx(&record);
        }
    }

    dispatcher.run_once(&mut send_work, &mut receive_work, &mut apply_hardware);
    let MiningEvent::SubmitShare(share) = share_rx
        .try_recv()
        .expect("valid share reached the pool channel");
    assert!(matches!(
        share_rx.try_recv(),
        Err(mpsc::TryRecvError::Empty)
    ));
    assert_eq!(
        dispatcher.stats.nonces_found, 3,
        "out-of-range version slot was discarded by the driver"
    );
    assert_eq!(
        dispatcher.stats.rejected, 1,
        "wrong nonce failed the host target"
    );
    assert_eq!(dispatcher.stats.duplicate_shares_dropped, 1);
    assert_eq!(share.job_id, "genesis-replay");
    assert_eq!(share.extranonce2, "00000000");
    assert_eq!(share.version, 1);
    assert_eq!(share.ntime, "495fab29");
    let share_hash = pool_hash(&share);
    assert_eq!(hex::encode(share_hash), GENESIS_HASH);

    // Independent Bitcoin bdiff-1 comparison (exact 0x00000000ffff0000... target;
    // B8 cross-lane intake) and a simulated RPC response passed through the actual
    // wire parser, with no TCP or miner involved.
    let target =
        hex::decode("00000000ffff0000000000000000000000000000000000000000000000000000").unwrap();
    // A header just above Bitcoin bdiff-1 is outside the pool target.
    let mut above = target.clone();
    above[31] = 1;
    assert!(above.as_slice() > target.as_slice());
    assert_eq!(&target[..6], &[0, 0, 0, 0, 0xff, 0xff]);
    assert!(target[6..].iter().all(|byte| *byte == 0));
    let accepted = share_hash.as_slice() <= target.as_slice();
    assert!(accepted);
    let response = json!({"id": 4, "result": accepted, "error": null});
    assert!(
        matches!(parse_message(&response.to_string()), StratumMessage::Response {
        id: 4, result: Some(result), ..
    } if result.as_bool() == Some(true))
    );

    let mut unrolled = share;
    unrolled.ntime = "495fab26".into();
    assert!(pool_hash(&unrolled).as_slice() > target.as_slice());
}

#[test]
fn nano3s_stratum_replay() {
    replay_share(12);
}

#[test]
fn mini3_stratum_replay() {
    replay_share(66);
}

#[test]
fn avalon_q_stratum_replay() {
    replay_share(160);
}

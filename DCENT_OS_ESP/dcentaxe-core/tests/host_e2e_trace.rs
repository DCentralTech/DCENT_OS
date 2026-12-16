#![cfg(all(feature = "host-recording", not(target_os = "espidf")))]
extern crate self as esp_idf_hal;
extern crate self as esp_idf_svc;
pub use dcentaxe_hal::{
    board, cml_escalation, ds4432u_guard, ds4432u_rail, power_convert, safety, tmp1075_convert, tps546_guard,
};
#[path = "../../dcentaxe-hal/src/power.rs"]
mod power;
#[path = "../../dcentaxe-hal/src/i2c.rs"]
mod production;
#[path = "../../dcentaxe-hal/tests/support/recording_i2c.rs"]
mod recording_i2c;
pub use recording_i2c::{i2c, units};
#[path = "support/recording_gpio.rs"]
mod recording_gpio;
pub mod gpio {
    pub use super::recording_gpio::gpio::*;
    pub trait InputPin {}
    impl InputPin for i32 {}
}
pub mod sys {
    pub use super::recording_gpio::sys::*;
    pub use super::recording_i2c::sys::*;
}
use recording_gpio::{Event, GpioController, EVENTS};
#[path = "../../dcentaxe/src/bridge.rs"]
mod bridge;
#[path = "../../dcentaxe/src/mining_admission.rs"]
mod mining_admission;
#[path = "../../dcentaxe/src/mining_io.rs"]
mod mining_io;
#[path = "../../dcentaxe/src/rail_consent.rs"]
mod rail_consent;

use dcentaxe_asic::{AsicModel, SerialPort};
use dcentaxe_mining::dispatcher::{DispatcherConfig, MiningDispatcher};
use dcentaxe_stratum::{StratumClient, StratumConfig};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    cell::RefCell,
    sync::{mpsc, Mutex},
};

#[derive(Copy, Clone, PartialEq)]
enum Outcome {
    Accepted,
    Stale,
    Withdrawn,
    InvalidNonce,
}

fn replay(model: AsicModel, outcome: Outcome) {
    let f: Value = serde_json::from_str(include_str!("data/genesis.json")).unwrap();
    let (events, rx) = mpsc::channel();
    let (shares, submit_rx) = mpsc::channel();
    let config = StratumConfig {
        url: "owner.invalid".into(),
        port: 3333,
        worker_name: "owner.worker".into(),
        version_rolling: false,
        ..Default::default()
    };
    let owner_pool = mining_admission::owner_pool_ready(
        true,
        dcentaxe_core::config::validate_pool_endpoint(&config.url, config.port).is_ok(),
        &config.worker_name,
    );
    let ds = matches!(model, AsicModel::BM1366 | AsicModel::BM1397);
    use dcentaxe_hal::board::{BoardConfig, BoardVersionProfile};
    use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
    let revision = match model {
        AsicModel::BM1397 => "2.2",
        AsicModel::BM1366 => "205",
        AsicModel::BM1368 => "402",
        AsicModel::BM1370 => "601",
        _ => unreachable!(),
    };
    let board = BoardConfig::for_profile(BoardVersionProfile::find(revision).unwrap());
    EVENTS.with_borrow_mut(Vec::clear);
    mining_admission::hold_boot_reset(board.asic_reset_pin, |reset| unsafe {
        assert_eq!(sys::gpio_set_level(reset, 0), 0)
    }, |reset| EVENTS.with_borrow_mut(|events| events.push(Event::Output(reset))));
    let mut pins = GpioController::new(
        board.asic_reset_pin,
        board.buck_enable_pin,
        board.led_pin,
        board.buck_enable_active_low,
        true,
    )
    .unwrap();
    let events_at_entry = EVENTS.with_borrow(Clone::clone);
    assert_eq!(
        &events_at_entry[..2],
        &[
            Event::Preload(board.asic_reset_pin, false),
            Event::Output(board.asic_reset_pin)
        ]
    );
    assert!(pins.commanded_inhibited());
    let gpio = AtomicI32::new(-1);
    let low = AtomicBool::new(false);
    mining_admission::arm_discrete_cut(
        &gpio,
        &low,
        board.buck_enable_pin,
        board.buck_enable_active_low,
        || {
            assert_eq!(gpio.load(Ordering::Acquire), -1);
        },
    );
    let armed = gpio.load(Ordering::Acquire);
    assert!(armed >= 0, "fixture needs a verified discrete GPIO");
    assert_eq!(
        (armed, low.load(Ordering::Acquire)),
        (board.buck_enable_pin, board.buck_enable_active_low)
    );
    let scope = format!(
        "ds-mining-v1@02:00:00:00:00:01@{}@{revision}@esp-pool-single@{}",
        board.model.board_target(),
        hex::encode(Sha256::digest(include_bytes!("data/genesis.json")))
    );
    let admission = mining_admission::BootAdmission {
        owner_pool,
        revision_verified: true,
        ds_requires_consent: ds,
        safe_mode: false,
        scoped_consent: rail_consent::matches_request(
            Some(&scope),
            "session-challenge",
            rail_consent::ACCEPT,
            Some(&scope),
            Some(revision),
            Some("session-challenge"),
        ),
    };
    if ds {
        assert!(mining_admission::discrete_rail_ready(
            board.buck_enable_pin,
            board.buck_enable_active_low,
            armed,
            low.load(Ordering::Acquire)
        ));
        assert!(admission.scoped_consent);
    }
    assert!(admission.allows_work());
    let mut bus = production::I2cBus::new_default((), 8, 9).unwrap();
    // Give each simulated board the same guard type as the device singleton.
    // Its lifetime covers the complete recording-transport instance.
    let rail: &'static ds4432u_guard::RailGuard = Box::leak(Box::new(ds4432u_guard::RailGuard::new()));
    let vcore_mv = if ds {
        recording_i2c::seed_ina260_identity();
        recording_i2c::ABSENT.set(Some(power::TPS546_ADDR));
        let network =
            ds4432u_rail::Network::for_board(board.model.board_target(), revision).unwrap();
        let mut manager = power::PowerManager::acknowledged_ds4432u(
            &mut bus,
            &board,
            network,
            Box::new(|| Some(1_200_000)),
            rail,
        )
        .unwrap();
        rail.admit_at_boot();
        manager.preload_ds4432u(&mut bus, 1200).unwrap();
        assert!(pins.commanded_inhibited());
        pins.permit_acknowledged_rail();
        pins.enable_buck(true).unwrap();
        manager.set_voltage(&mut bus, 1200).unwrap();
        manager.check_fault(&mut bus).unwrap();
        manager.get_voltage_mv(&mut bus).unwrap()
    } else {
        let addr = power::TPS546_ADDR;
        recording_i2c::ABSENT.set(Some(0x48));
        recording_i2c::REGS.with_borrow_mut(|regs| {
            regs.insert((addr, 0xad), vec![6, 0x54, 0x49, 0x54, 0x6d, 0x24, 0x41]);
            regs.insert((addr, 0x20), vec![0x17]); // ULINEAR16 exponent -9.
            regs.insert((addr, 0x88), 12_u16.to_le_bytes().to_vec());
        });
        assert!(!power::PowerManager::requires_ds4432u_ack(&mut bus, &board));
        let regulator =
            power::Tps546::new_default(&mut bus, &power::Tps546Config::single_asic(), 1, false)
                .unwrap();
        pins.permit_acknowledged_rail();
        pins.enable_buck(true).unwrap();
        regulator.set_voltage_mv(&mut bus, 1250).unwrap();
        recording_i2c::REGS
            .with_borrow_mut(|regs| regs.insert((addr, 0x8b), 640_u16.to_le_bytes().to_vec()));
        regulator.enable(&mut bus).unwrap();
        regulator.get_voltage_mv(&mut bus).unwrap()
    };
    assert_eq!(vcore_mv, if ds { 1200.0 } else { 1250.0 });
    pins.reset_asic().unwrap();
    assert!(!pins.commanded_inhibited());
    let mut client = StratumClient::new(config, events, submit_rx);
    client.set_pool_version_policy(Vec::new());
    client
        .start_recording(vec![
            json!({"id":2,"result":[[],"00000000",4],"error":null}).to_string(),
            json!({"id":3,"result":true,"error":null}).to_string(),
        ])
        .unwrap();
    client.recorded_message(&f["notify"].to_string()).unwrap();
    let config = match model {
        AsicModel::BM1397 => DispatcherConfig::for_bm1397(425.0, 1),
        AsicModel::BM1366 => DispatcherConfig::for_bm1366(425.0, 1),
        AsicModel::BM1368 => DispatcherConfig::for_bm1368(425.0, 1),
        AsicModel::BM1370 => DispatcherConfig::for_bm1370(425.0, 1),
        _ => unreachable!(),
    };
    let mut dispatcher = MiningDispatcher::new(rx, shares, config);
    dispatcher.use_bitcoin_pool_targets();
    let (port, uart) = SerialPort::recording();
    let driver = RefCell::new(dcentaxe_asic::create_driver(model, port));
    let permit = Mutex::new(mining_io::DispatchPermit::admitted(admission.allows_work()));
    client.set_submit_gate(permit.lock().unwrap().submit_gate());
    let mut send = |work: &dcentaxe_stratum::MiningWork, id| {
        mining_io::send(&permit, ds, driver.borrow_mut().as_mut(), model, work, id,
            |write| rail.while_permitted(write))
    };
    let mut receive = || mining_io::responses(driver.borrow_mut().as_mut(), 0);
    let mut configure = |diff: Option<f64>, mask: Option<u32>| {
        if let Some(diff) = diff {
            driver.borrow_mut().set_difficulty(diff).unwrap();
        }
        if let Some(mask) = mask {
            driver.borrow_mut().set_version_mask(mask).unwrap();
        }
    };
    dispatcher.run_once(&mut send, &mut receive, &mut configure);
    assert!(permit.lock().unwrap().dispatched());
    let midstate = model == AsicModel::BM1397;
    let expected = f[if midstate { "bm1397_tx" } else { "full_tx" }]
        .as_str()
        .unwrap();
    assert_eq!(
        hex::encode(uart.lock().unwrap().tx.last().unwrap()),
        expected
    );
    let corrupt: Value = serde_json::from_str(include_str!("data/genesis-corrupt.json")).unwrap();
    let vector = if outcome == Outcome::InvalidNonce { &corrupt } else { &f };
    let reply = vector[if midstate { "bm1397_rx" } else { "full_rx" }]
        .as_str()
        .unwrap();
    uart.lock().unwrap().rx.extend(hex::decode(reply).unwrap());
    dispatcher.run_once(&mut send, &mut receive, &mut configure);
    assert_eq!(dispatcher.stats.nonces_found, 1);
    if outcome == Outcome::Stale {
        client.recorded_message(&f["notify"].to_string()).unwrap();
    }
    if outcome == Outcome::Withdrawn {
        permit.lock().unwrap().revoke();
        rail.request_cut();
        assert!(rail.while_permitted(|| panic!("late output")).is_none());
        assert!(!permit.lock().unwrap().allowed());
    }
    client.drain_pending_shares().unwrap();
    let submits: Vec<Value> = client
        .recorded_output()
        .iter()
        .map(|s| serde_json::from_str::<Value>(s).unwrap())
        .filter(|req| req["method"] == "mining.submit")
        .collect();
    if outcome == Outcome::Stale {
        assert!(submits.is_empty());
        return;
    }
    if outcome == Outcome::Withdrawn {
        assert!(rail.start_fault_cut());
        recording_gpio::FAIL_WRITE.set(Some((board.asic_reset_pin, false)));
        rail.finish_cut(pins.inhibit_rail().is_ok());
        assert!(!rail.wait_for_cut(std::time::Duration::ZERO));
        assert!(rail.while_permitted(|| panic!("write during failed cut")).is_none());
        recording_gpio::FAIL_WRITE.set(None);
        pins.inhibit_rail().unwrap();
        pins.enable_buck(false).unwrap();
        assert!(pins.commanded_inhibited());
        assert!(pins.enable_buck(true).is_err());
        rail.finish_cut(true);
        assert!(rail.wait_for_cut(std::time::Duration::ZERO));
        assert!(submits.is_empty());
        return;
    }
    if outcome == Outcome::InvalidNonce {
        let mut header = hex::decode(f["header"].as_str().unwrap()).unwrap();
        let frame = hex::decode(reply).unwrap();
        header[76..80].copy_from_slice(&frame[2..6]);
        assert_eq!(hex::encode(&header), corrupt["header"]);
        let mut hash = Sha256::digest(Sha256::digest(header));
        hash.reverse();
        assert_eq!(hex::encode(hash), corrupt["hash"]);
        let mut target = [0u8; 32];
        target[4..6].fill(0xff);
        assert!(hash.as_slice() > &target[..]);
        assert!(submits.is_empty());
        return;
    }
    assert_eq!(submits.len(), 1);
    let p = &submits[0]["params"];
    assert_eq!(
        *p,
        json!([
            "owner.worker",
            "genesis-b7",
            "00000000",
            "495fab29",
            "7c2bac1d"
        ])
    );
    let job = &f["notify"]["params"];
    let coinbase = format!(
        "{}00000000{}{}",
        job[2].as_str().unwrap(),
        p[2].as_str().unwrap(),
        job[3].as_str().unwrap()
    );
    let merkle = Sha256::digest(Sha256::digest(hex::decode(coinbase).unwrap()));
    let le = |v: &Value| {
        u32::from_str_radix(v.as_str().unwrap(), 16)
            .unwrap()
            .to_le_bytes()
    };
    let mut header = le(&job[5]).to_vec();
    header.extend(hex::decode(job[1].as_str().unwrap()).unwrap());
    header.extend(merkle);
    header.extend(le(&p[3]));
    header.extend(le(&job[6]));
    header.extend(le(&p[4]));
    let trace_header = hex::encode(&header);
    assert_eq!(hex::encode(&header), f["header"].as_str().unwrap());
    let mut hash = Sha256::digest(Sha256::digest(header));
    hash.reverse();
    assert_eq!(hex::encode(hash), f["hash"].as_str().unwrap());
    let mut target = [0u8; 32];
    target[4..6].fill(0xff);
    assert!(hash.as_slice() <= &target[..]);
    client
        .recorded_message(&json!({"id":submits[0]["id"],"result":true,"error":null}).to_string())
        .unwrap();
    let transactions = recording_i2c::TX.with_borrow(|rows| {
        rows.iter()
            .map(|(addr, bytes)| json!({"address":addr,"hex":hex::encode(bytes)}))
            .collect::<Vec<_>>()
    });
    let gpio_events = EVENTS.with_borrow(|events| {
        events
            .iter()
            .map(|evt| format!("{evt:?}"))
            .collect::<Vec<_>>()
    });
    println!(
        "B7_WORK_SHARE {}",
        json!({"revision":revision,"asic":format!("{model:?}"),"scope":scope,
        "gpio":gpio_events,"i2c":transactions,"sample_mv":vcore_mv,"work_tx":expected,"synthetic_rx":reply,
        "submit":submits[0],"header":trace_header,"oracle":"accepted","source":"native synthetic record"})
    );
}

#[test]
fn bm1397_matched_share() {
    replay(AsicModel::BM1397, Outcome::Accepted);
}
#[test]
fn bm1366_matched_share() {
    replay(AsicModel::BM1366, Outcome::Accepted);
}
#[test]
fn bm1368_matched_share() {
    replay(AsicModel::BM1368, Outcome::Accepted);
}
#[test]
fn bm1370_matched_share() {
    replay(AsicModel::BM1370, Outcome::Accepted);
}
#[test]
fn stale_epoch() {
    replay(AsicModel::BM1397, Outcome::Stale);
}

#[test]
fn withdrawal_blocks_already_queued_share() {
    replay(AsicModel::BM1366, Outcome::Withdrawn);
}

#[test]
fn owner_reset_cannot_reopen_dispatch_or_forget_an_outstanding_cut() {
    use std::sync::atomic::Ordering;

    for admitted in [false, true] {
        let mut permit = mining_io::DispatchPermit::admitted(admitted);
        let queued_submit = permit.submit_gate();
        permit.pause();
        assert_eq!(permit.begin_owner_change(), admitted);
        permit.revoke();
        permit.finish_pause();
        assert_eq!(permit.begin_owner_change(), admitted);
        assert!(permit.owner_change_pending());
        assert!(!permit.restart_for_resume());
        assert!(!permit.allowed());
        assert!(!queued_submit.load(Ordering::Acquire));
    }
}

#[test]
fn hardware_fault_cannot_be_resumed_as_a_user_pause() {
    let mut permit = mining_io::DispatchPermit::admitted(true);
    permit.pause();
    assert!(permit.pause_pending());
    assert!(!permit.restart_for_resume());
    assert!(!permit.allowed());
    permit.revoke();
    permit.finish_pause();
    assert!(!permit.restart_for_resume());
    assert!(!permit.dispatched());
    let mut manual = mining_io::DispatchPermit::admitted(true);
    manual.pause();
    manual.finish_pause();
    assert!(manual.restart_for_resume());
    assert!(!manual.allowed());
}

#[test]
fn crc_valid_return_with_an_invalid_nonce_never_reaches_the_pool() {
    for model in [AsicModel::BM1397, AsicModel::BM1366, AsicModel::BM1368, AsicModel::BM1370] {
        replay(model, Outcome::InvalidNonce);
    }
}

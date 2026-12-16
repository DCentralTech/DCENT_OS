#![cfg(feature = "sim-hal")]

use dcentrald_asic::pic::{Pic16EndpointSession, PicController, PicFirmware};
use dcentrald_hal::i2c::I2cMutationLabel;
use dcentrald_hal::platform::sim::{
    SimModel, SimPic16Fault, SimPic16Operation, SimPlatform, TraceEvent,
};
use dcentrald_hal::platform::Platform;

fn production_runtime_trace(firmware: PicFirmware) -> Vec<u8> {
    let platform = SimPlatform::new(SimModel::S9);
    let mut bus = platform.open_i2c(0).expect("open simulated S9 I2C bus");
    let mut pic = PicController::new_with_firmware(&mut bus, 0x55, firmware);

    pic.set_voltage(100).expect("set PIC16 voltage");
    pic.enable_voltage().expect("enable PIC16 voltage");
    pic.send_heartbeat().expect("send PIC16 heartbeat");
    pic.disable_voltage().expect("disable PIC16 voltage");
    drop(pic);

    platform
        .drain_i2c_trace()
        .expect("drain simulated I2C trace")
        .into_iter()
        .filter_map(|event| match event {
            TraceEvent::I2cWrite {
                bus: 0,
                addr: 0x55,
                bytes,
            } => Some(bytes),
            _ => None,
        })
        .flatten()
        .collect()
}

#[test]
fn stock_and_braiins_pic_controllers_share_the_documented_runtime_grammar() {
    let expected = [
        0x55, 0xAA, 0x10, 100, // SET_VOLTAGE
        0x55, 0xAA, 0x15, 0x01, // ENABLE_VOLTAGE
        0x55, 0xAA, 0x16, // HEARTBEAT
        0x55, 0xAA, 0x15, 0x00, // DISABLE_VOLTAGE
    ];

    assert_eq!(production_runtime_trace(PicFirmware::Stock(0x5A)), expected);
    assert_eq!(production_runtime_trace(PicFirmware::BraiinsOs), expected);
}

#[test]
fn service_cold_boot_requires_five_heartbeats_before_one_set_and_enable() {
    let platform = SimPlatform::new(SimModel::S9);
    let service = platform
        .open_i2c_service(0)
        .expect("open simulated serialized I2C service");
    let endpoint = platform
        .pic16_endpoint(0, 0x55)
        .expect("issue simulated PIC16 endpoint");
    let session = Pic16EndpointSession::new(service, endpoint).expect("bind endpoint session");
    let mut pic = session.service();

    pic.cold_boot_init(100)
        .expect("admit simulated app-mode PIC16");

    let wire: Vec<u8> = platform
        .drain_i2c_trace()
        .expect("drain cold-boot trace")
        .into_iter()
        .filter_map(|event| match event {
            TraceEvent::I2cWrite {
                bus: 0,
                addr: 0x55,
                bytes,
            } => Some(bytes),
            _ => None,
        })
        .flatten()
        .collect();

    let mut expected = Vec::new();
    for _ in 0..5 {
        expected.extend_from_slice(&[0x55, 0xAA, 0x16]);
    }
    expected.extend_from_slice(&[0x55, 0xAA, 0x10, 100]);
    expected.extend_from_slice(&[0x55, 0xAA, 0x15, 0x01]);
    expected.extend_from_slice(&[0x55, 0xAA, 0x16]);

    assert_eq!(wire, expected);
    assert!(platform
        .i2c_voltage_enabled()
        .expect("simulated rail state"));
}

#[test]
fn service_cold_boot_cannot_activate_after_the_fifth_heartbeat_fails() {
    let platform = SimPlatform::new(SimModel::S9);
    platform
        .schedule_pic16_fault(
            0,
            0x55,
            SimPic16Operation::Heartbeat,
            4,
            SimPic16Fault::TransportError,
        )
        .expect("schedule fifth heartbeat fault");
    platform
        .schedule_pic16_fault(
            0,
            0x55,
            SimPic16Operation::Heartbeat,
            0,
            SimPic16Fault::TransportError,
        )
        .expect("schedule retry fault");
    let service = platform
        .open_i2c_service(0)
        .expect("open simulated serialized I2C service");
    let endpoint = platform
        .pic16_endpoint(0, 0x55)
        .expect("issue simulated PIC16 endpoint");
    let session = Pic16EndpointSession::new(service, endpoint).expect("bind endpoint session");
    let mut pic = session.service();

    assert!(pic.cold_boot_init(100).is_err());
    let snapshot = platform
        .pic16_snapshot(0, 0x55)
        .expect("failed endpoint snapshot");
    assert!(!snapshot.voltage_enabled());
    assert_eq!(snapshot.voltage_pic(), None);
    assert_eq!(snapshot.heartbeat_count(), 4);

    let accepted = platform
        .drain_i2c_trace()
        .expect("accepted operation trace");
    assert_eq!(
        accepted
            .iter()
            .filter(|event| matches!(
                event,
                TraceEvent::Pic16OperationAccepted {
                    operation: SimPic16Operation::Heartbeat,
                    ..
                }
            ))
            .count(),
        4
    );
    assert!(!accepted.iter().any(|event| matches!(
        event,
        TraceEvent::Pic16OperationAccepted {
            operation: SimPic16Operation::SetVoltage | SimPic16Operation::EnableVoltage,
            ..
        }
    )));
}

#[test]
fn service_cold_boot_rejects_unknown_raw_state_without_mutation() {
    let platform = SimPlatform::new(SimModel::S9);
    platform
        .configure_pic16_raw_state(0, 0x55, 0x42)
        .expect("configure unknown raw state");
    let service = platform
        .open_i2c_service(0)
        .expect("open simulated serialized I2C service");
    let endpoint = platform
        .pic16_endpoint(0, 0x55)
        .expect("issue simulated PIC16 endpoint");
    let session = Pic16EndpointSession::new(service, endpoint).expect("bind endpoint session");
    let mut pic = session.service();

    assert!(pic.cold_boot_init(100).is_err());
    let snapshot = platform
        .pic16_snapshot(0, 0x55)
        .expect("rejected endpoint snapshot");
    assert_eq!(snapshot.raw_state(), 0x42);
    assert!(!snapshot.voltage_enabled());
    assert_eq!(snapshot.voltage_pic(), None);
    assert_eq!(snapshot.heartbeat_count(), 0);
    assert!(!platform
        .drain_i2c_trace()
        .expect("operation trace")
        .into_iter()
        .any(|event| matches!(
            event,
            TraceEvent::Pic16OperationAccepted {
                operation: SimPic16Operation::JumpFromLoader
                    | SimPic16Operation::Heartbeat
                    | SimPic16Operation::SetVoltage
                    | SimPic16Operation::EnableVoltage,
                ..
            }
        )));
}

#[test]
fn service_stale_voltage_reply_cannot_identify_firmware() {
    let platform = SimPlatform::new(SimModel::S9);
    let address = 0x55;
    let service = platform.open_i2c_service(0).unwrap();
    let endpoint = platform.pic16_endpoint(0, address).unwrap();
    let session = Pic16EndpointSession::new(service.clone(), endpoint).unwrap();
    let mut pic = session.service();
    let dac = 0x56;
    pic.cold_boot_init(dac).unwrap();

    // Leave a real GET_VOLTAGE reply pending for the service's raw read.
    let query = [0x55, 0xAA, 0x18];
    service
        .write_byte_by_byte_mutating(I2cMutationLabel::QueryPrelude, address, &query)
        .unwrap();
    platform.drain_i2c_trace().unwrap();
    assert_eq!(pic.detect_firmware().unwrap(), PicFirmware::Unknown);
    assert_eq!(pic.firmware(), PicFirmware::Unknown);
    assert_eq!(pic.read_voltage().unwrap(), dac);

    let wire: Vec<_> = platform
        .drain_i2c_trace()
        .unwrap()
        .into_iter()
        .filter(|event| {
            matches!(
                event,
                TraceEvent::I2cWrite { .. }
                    | TraceEvent::I2cRead { .. }
                    | TraceEvent::I2cWriteRead { .. }
            )
        })
        .collect();
    let read = TraceEvent::I2cRead {
        bus: 0,
        addr: address,
        bytes: vec![dac],
    };
    let mut expected = vec![read.clone()];
    expected.extend(query.map(|byte| TraceEvent::I2cWrite {
        bus: 0,
        addr: address,
        bytes: vec![byte],
    }));
    expected.push(read);
    assert_eq!(wire, expected);

    platform
        .schedule_pic16_fault(
            0,
            address,
            SimPic16Operation::ReadVoltage,
            0,
            SimPic16Fault::ShortRead,
        )
        .unwrap();
    assert!(
        pic.read_voltage().is_err(),
        "empty GET reply supplied a DAC value"
    );
    assert!(platform
        .drain_i2c_trace()
        .unwrap()
        .contains(&TraceEvent::I2cRead {
            bus: 0,
            addr: address,
            bytes: Vec::new(),
        }));
    assert_eq!(pic.read_voltage().unwrap(), dac);

    for raw_state in [0x03, 0x56, 0x5A, 0x5E, 0x60] {
        platform
            .configure_pic16_raw_state(0, address, raw_state)
            .unwrap();
        assert_eq!(pic.read_raw().unwrap(), raw_state);
        assert_eq!(pic.detect_firmware().unwrap(), PicFirmware::Unknown);
    }
}

#[test]
fn post_enable_final_heartbeat_failure_latches_safe_off_and_refuses_reenable() {
    let platform = SimPlatform::new(SimModel::S9);
    let address = 0x55;
    let service = platform.open_i2c_service(0).unwrap();
    let endpoint = platform.pic16_endpoint(0, address).unwrap();
    let session = Pic16EndpointSession::new(service.clone(), endpoint).unwrap();
    let mut pic = session.service();
    // Fault the 6th heartbeat (0-indexed 5): the final heartbeat after ENABLE.
    platform
        .schedule_pic16_fault(
            0,
            address,
            SimPic16Operation::Heartbeat,
            5,
            SimPic16Fault::TransportError,
        )
        .unwrap();
    let err = pic
        .cold_boot_init(100)
        .expect_err("post-ENABLE final heartbeat failure must abort startup");
    assert!(err.to_string().contains("final post-enable heartbeat failed"));
    assert!(service.terminal_safe_off_is_latched());
    assert!(
        service
            .set_voltage(address, dcentrald_hal::i2c::I2cPicFirmware::Unknown, 100)
            .is_err(),
        "energizing requests must be refused after post-ENABLE heartbeat fault"
    );
}

#[test]
fn service_disable_voltage_with_status_reports_honest_write_completed_on_sim_pic16() {
    let platform = SimPlatform::new(SimModel::S9);
    let address = 0x55;
    let service = platform.open_i2c_service(0).unwrap();
    let endpoint = platform.pic16_endpoint(0, address).unwrap();
    let session = Pic16EndpointSession::new(service, endpoint).unwrap();
    let mut pic = session.service();
    pic.cold_boot_init(100)
        .expect("admit simulated app-mode PIC16");
    let _ = platform.drain_i2c_trace().unwrap();
    let status = pic
        .disable_voltage_with_status()
        .expect("serialized PIC16 disable_voltage_with_status should succeed");
    // Without independent post-write electrical power-down readback, S9 PIC16
    // wire disable must honestly report WriteCompleted (never overclaim Disabled).
    assert_eq!(
        status,
        dcentrald_hal::i2c::Pic16CompensationStatus::WriteCompleted
    );
    let wire: Vec<u8> = platform
        .drain_i2c_trace()
        .unwrap()
        .into_iter()
        .filter_map(|event| match event {
            TraceEvent::I2cWrite {
                bus: 0,
                addr: 0x55,
                bytes,
            } => Some(bytes),
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(wire, [0x55, 0xAA, 0x15, 0x00]);
}

//! Class-S BM1362 cold voltage admission and service-boundary observations.
use super::{require_am2_cold_voltage_firmware, Pic0x89Service};
use dcentrald_hal::platform::sim::{SimModel, SimPlatform, TraceEvent};

#[test]
fn b2_xil_dspic_refuses_observed_fw86_before_voltage_writes() {
    const ADDRESS: u8 = 0x20;
    for firmware in [0x86, 0x89] {
        let platform = SimPlatform::new(SimModel::S19jPro);
        platform.set_dspic_firmware(firmware).unwrap();
        let service = platform.open_i2c_service(0).unwrap();
        let mut pic = Pic0x89Service::new(service, ADDRESS);
        let observed = pic.get_version().expect("serialized GET_VERSION");
        assert_eq!(observed, firmware);
        let observation = platform.drain_i2c_trace().unwrap();
        assert!(
            observation.iter().any(|event| matches!(event,
                TraceEvent::I2cRead { bus: 0, addr: ADDRESS, bytes } if bytes.contains(&firmware)
            )),
            "missing firmware byte on downstream read: {observation:?}"
        );

        let admission = require_am2_cold_voltage_firmware(ADDRESS, observed);
        if firmware == 0x86 {
            assert!(admission
                .unwrap_err()
                .to_string()
                .contains("refused for fw=0x86"));
            // Probe both service methods independently of the earlier daemon gate.
            assert!(pic
                .set_voltage(13_500)
                .unwrap_err()
                .to_string()
                .contains("fw=0x86"));
            assert!(pic
                .enable_voltage()
                .unwrap_err()
                .to_string()
                .contains("fw=0x86"));
            assert!(platform.drain_i2c_trace().unwrap().is_empty());
            assert!(!platform.i2c_voltage_enabled().unwrap());
        } else {
            admission.expect("healthy dsPIC admitted by the cold gate");
            pic.set_voltage(13_500)
                .expect("allowed voltage programming");
            pic.enable_voltage()
                .expect("allowed voltage enable and ACK");
            let trace = platform.drain_i2c_trace().unwrap();
            let writes: Vec<u8> = trace
                .iter()
                .filter_map(|event| match event {
                    TraceEvent::I2cWrite {
                        bus: 0,
                        addr: ADDRESS,
                        bytes,
                    } => Some(bytes.as_slice()),
                    TraceEvent::I2cWriteRead {
                        bus: 0,
                        addr: ADDRESS,
                        write,
                        ..
                    } => Some(write.as_slice()),
                    _ => None,
                })
                .flatten()
                .copied()
                .collect();
            let opcodes: Vec<u8> = writes
                .windows(4)
                .filter(|window| window.starts_with(&[0x55, 0xaa]))
                .map(|window| window[3])
                .collect();
            assert_eq!(opcodes, [0x10, 0x15], "unexpected transfers: {trace:?}");
            assert!(platform.i2c_voltage_enabled().unwrap());
        }
    }
}

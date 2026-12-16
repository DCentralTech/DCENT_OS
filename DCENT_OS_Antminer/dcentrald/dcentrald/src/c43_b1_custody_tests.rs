//! Exercise a failed SoC health sample in the actual pre-power custody owner.
use super::*;
use dcentrald_common::s9se_fpga as reg;
use std::collections::{BTreeMap, VecDeque};

include!("c43_bm1393_native_register_fixture.rs");

struct Registers(Mutex<NativeRegisters>);

impl C43Registers for Registers {
    fn read(&self, offset: u32) -> Result<u32, String> {
        self.0.lock().unwrap().read(offset)
    }

    fn write(&self, offset: u32, word: u32) -> Result<(), String> {
        // A transient ON is a failure even if later teardown restores OFF.
        let mut model = self.0.lock().unwrap();
        model.write(offset, word)?;
        assert!(!model.enabled.iter().any(|on| *on), "source enabled before healthy XADC");
        Ok(())
    }
}

fn bad_xadc() -> dcentrald_hal::Result<dcentrald_hal::xadc::XadcReadings> {
    Ok(dcentrald_hal::xadc::XadcReadings { die_temp_c: 34.0, vccint_v: 0.0, vccaux_v: 1.8 })
}

#[tokio::test]
async fn unhealthy_rail_refuses_custody_before_source_enable() {
    let registers = Arc::new(Registers(Mutex::new(NativeRegisters::new(vec![0], NativeFault::None))));
    let transport = C43Transport::new(registers.clone(), vec![0]).unwrap();
    let custody = Custody {
        transport: transport.clone(),
        read_xadc: bad_xadc,
        snapshot: Arc::new(Mutex::new(HealthSnapshot::default())),
        require_all_sensors: Arc::new(AtomicBool::new(false)),
        cancellation: CancellationToken::new(),
        task: Mutex::new(None),
        liveness: SafetyLiveness::default(),
        pwm: 30,
        cutoff: 75.0,
    };
    let error = custody.start(transport).await.unwrap_err();
    assert!(error.contains("fresh XADC"), "{error}");
    assert!(custody.task.lock().unwrap().is_none());
    let wire = registers.0.lock().unwrap();
    assert_eq!(wire.registers[&0x34] & 1, 1);
    assert_eq!(wire.registers[&reg::FAN_CONTROL.byte_offset], 0x000f_0023);
    assert!(wire.work.is_empty());
    assert_eq!(wire.dummy_count, [0; 3]);
}

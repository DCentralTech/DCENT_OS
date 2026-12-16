//! Observe factory-bounded PIC/PLL/timeout programming at the baked operating
//! point with the retained C43 adapter. The outer health owner is a fixture.
use dcentrald_common::bm1393_native::{Bm1393Runtime, Bm1393State};
use dcentrald_common::{s9se_fpga as reg, s9se_nonce::S9SeFifoRecord};
use dcentrald_hal::platform::c43_bm1393::{
    transport::{C43Registers, C43Transport}, C43Bm1393Adapter, C43Custody,
};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

include!("../../dcentrald/src/c43_bm1393_native_register_fixture.rs");

struct Observation {
    native: NativeRegisters,
    voltage: Vec<u8>,
    pll: Vec<(u8, u32)>,
}

struct Registers(Mutex<Observation>);

impl C43Registers for Registers {
    fn read(&self, offset: u32) -> Result<u32, String> {
        self.0.lock().unwrap().native.read(offset)
    }

    fn write(&self, offset: u32, word: u32) -> Result<(), String> {
        let mut obs = self.0.lock().unwrap();
        if offset == 0x30 && word & reg::IIC_READ_BIT == 0 &&
            obs.native.pic_frame.len() == 4 && obs.native.pic_frame[3] == 0x10 {
            obs.voltage.push(word as u8);
        }
        if offset == 0xc0 && word >> 31 == 1 {
            let first = obs.native.registers[&0xc4].to_be_bytes();
            if first[0] == 0x51 && first[1] == 9 {
                let data = obs.native.registers[&0xc8];
                obs.pll.push((first[3], data));
            }
        }
        obs.native.write(offset, word)
    }
}

struct ModelHealth(Arc<C43Transport<Registers>>);

impl C43Custody<Registers> for ModelHealth {
    async fn start(&self, transport: Arc<C43Transport<Registers>>) -> Result<(), String> {
        assert!(Arc::ptr_eq(&self.0, &transport));
        self.check_health().await
    }

    async fn check_health(&self) -> Result<(), String> {
        let fans = self.0.fan(30).await?;
        if fans.len() != 2 || fans.iter().any(|(_, rpm)| *rpm == 0) {
            return Err("model lost a fan".into());
        }
        Ok(())
    }

    async fn stop(&self) -> Result<(), String> {
        let cut = self.0.terminal_cut().await;
        if !cut.completed() {
            return Err(format!("cut incomplete: {:?}", cut.errors()));
        }
        Ok(())
    }
}

async fn operating_point(model: &str, raw: &str) {
    let config: toml::Table = toml::from_str(raw).unwrap();
    let mining = &config["mining"];
    assert_eq!(mining["model"].as_str(), Some(model));
    assert_eq!(mining["version_rolling"].as_bool(), Some(true));
    let frequency = u16::try_from(mining["frequency_mhz"].as_integer().unwrap()).unwrap();
    let voltage = u16::try_from(mining["voltage_mv"].as_integer().unwrap()).unwrap();
    assert_eq!((frequency, voltage), (100, 8500));
    let registers = Arc::new(Registers(Mutex::new(Observation {
        native: NativeRegisters::new(vec![0], NativeFault::None),
        voltage: Vec::new(), pll: Vec::new(),
    })));
    let transport = C43Transport::new(registers.clone(), vec![0]).unwrap();
    let health = Arc::new(ModelHealth(transport.clone()));
    let io = C43Bm1393Adapter::new(transport.clone(), health);
    let mut runtime = Bm1393Runtime::new(io, vec![0], frequency, voltage).unwrap();
    tokio::time::timeout(Duration::from_secs(120), runtime.start()).await.unwrap().unwrap();
    assert_eq!(runtime.state(), Bm1393State::Running);
    {
        let obs = registers.0.lock().unwrap();
        assert_eq!(obs.voltage, [100]); // 8.50 V, factory minor 4, primary transfer function
        assert_eq!(obs.pll.iter().filter(|(reg, data)| *reg == 8 && *data == 0x0078_0211).count(), 2);
        assert_eq!(obs.native.registers[&reg::TIME_OUT_CONTROL.byte_offset], 0x8000_051e);
        assert_eq!(obs.native.registers[&reg::FAN_CONTROL.byte_offset], 0x000f_0023);
        assert_eq!(obs.native.factory_reads[0], 256);
        assert!(obs.native.heartbeats[0] >= 5);
        assert_eq!(obs.native.dummy_count[0], 65);
        assert!(obs.native.work.is_empty());
    }
    transport.flush_returns().await.unwrap();
    let mut frame = [0u32; 13];
    frame[0] = 0x0180_0000;
    frame[1] = 19;
    frame[2..].copy_from_slice(&C43_GENESIS_WORDS);
    assert_eq!(runtime.submit_batch(vec![(0, frame)]).await.unwrap(), [true]);
    assert!(matches!(runtime.poll_returns().await.unwrap().as_slice(),
        [S9SeFifoRecord::Nonce { chain: 0, work_id: 19, nonce3: 0x1dac2b7c }]));
    runtime.shutdown().await.unwrap();
    assert_eq!(runtime.state(), Bm1393State::Terminal);
    assert!(runtime.submit_batch(vec![(0, frame)]).await.is_err());
    let obs = registers.0.lock().unwrap();
    assert_eq!(obs.native.work, [frame]);
    assert!(!obs.native.enabled[0]);
    assert_eq!(obs.native.registers[&0x34] & 1, 1);
}

#[tokio::test]
async fn s9se_baked_clock_and_factory_rail_reach_registers() {
    operating_point("s9se", include_str!("../../configs/beta/am1-s9se-baked-default.toml")).await;
}

#[tokio::test]
async fn s9k_baked_clock_and_factory_rail_reach_registers() {
    operating_point("s9k", include_str!("../../configs/beta/am1-s9k-baked-default.toml")).await;
}

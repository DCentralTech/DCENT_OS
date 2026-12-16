// SPDX-License-Identifier: GPL-3.0-or-later
// D-Central Technologies — Avalon Q K230 multi-chain / mux / PSU4100-G3 / 4-fan scaffolds
//
// Architectural seam for Canaan Avalon Q (K230, 160×A3197S across 4 chains ×
// 40 chips, 4-fan aux-MCU, TCA9546A I2C mux at 0x70, PSU4100-G3 at 0x2C).
//
// HONESTY & SAFETY CONTRACT:
//   Every actuator path is strictly FAIL-CLOSED on the `dcent-avalon-a3197s`
//   `BenchConfirm` gates until physical unit captures land:
//     * B14 (`Q_CHAIN_RESET_LINE`) — 4-chain reset / work-mode GPIO lines
//     * B15 (`Q_PSU_COMMANDS`)     — PSU4100-G3 mains hard-kill + voltage setpoints
//     * B16 (`Q_AUX_MCU_INIT`)     — 4-fan aux-MCU PWM-init + RPM readout sequence
//
// Read-only telemetry helpers (TCA9546A board-temp decode, PSU RO telemetry)
// compose the existing pure maps (`hashboard_mux`, `psu`, `chain_io`) over
// injectable traits so everything is host-testable without hardware contact.

use dcent_avalon_a3197s::bench_confirm::BenchPending;
use dcent_avalon_a3197s::platform::{Q_AUX_MCU_INIT, Q_CHAIN_RESET_LINE, Q_PSU_COMMANDS};

use crate::chain_io;
use crate::hashboard_mux;
use crate::psu;

/// Number of A3197S chains on Avalon Q (4 hashboards / 4 chain UARTs).
pub const AVALON_Q_CHAIN_COUNT: usize = 4;
/// Derived ASIC count per chain on Avalon Q (40×A3197S × 4 = 160 total).
pub const AVALON_Q_ASICS_PER_CHAIN: usize = 40;
/// Total derived A3197S ASIC count on Avalon Q.
pub const AVALON_Q_TOTAL_ASICS: usize = AVALON_Q_CHAIN_COUNT * AVALON_Q_ASICS_PER_CHAIN;
/// Number of chassis cooling fans managed by the Avalon Q aux-MCU.
pub const AVALON_Q_FAN_COUNT: usize = 4;
/// Linux alias device nodes corresponding to K230 chain UARTs (`uart1..uart4`).
pub const AVALON_Q_CHAIN_UARTS: [&str; AVALON_Q_CHAIN_COUNT] = [
    "/dev/ttyS1",
    "/dev/ttyS2",
    "/dev/ttyS3",
    "/dev/ttyS4",
];

#[derive(Debug, thiserror::Error)]
pub enum AvalonQError {
    #[error("{0}")]
    BenchPending(#[from] BenchPending),
    #[error("chain index {chain} out of range (Avalon Q has {AVALON_Q_CHAIN_COUNT} chains)")]
    InvalidChainIndex { chain: u8 },
    #[error("fan index {fan} out of range (Avalon Q has {AVALON_Q_FAN_COUNT} fans)")]
    InvalidFanIndex { fan: u8 },
    #[error("fan duty {duty_pct}% exceeds 100%")]
    InvalidFanDuty { duty_pct: u8 },
    #[error("Avalon Q transport I/O error: {0}")]
    Io(String),
}

// ── 1. Multi-chain 4-UART controller scaffold (gated on B14) ────────────────

/// Injectable transport for the 4 K230 chain UARTs + per-chain reset GPIOs.
pub trait MultiChainUartTransport {
    fn set_chain_baud(&mut self, chain: u8, baud: u32) -> Result<(), String>;
    fn write_chain(&mut self, chain: u8, bytes: &[u8]) -> Result<(), String>;
    fn read_chain(&mut self, chain: u8, buf: &mut [u8], timeout_us: u64) -> Result<usize, String>;
    fn pulse_reset_gpio(&mut self, gpio_line: u16, assert_ms: u32) -> Result<(), String>;
}

/// 4-chain controller scaffold for Avalon Q. Chain reset / energize paths fail
/// closed on `B14` (`Q_CHAIN_RESET_LINE`) before touching any GPIO.
#[derive(Debug)]
pub struct AvalonQChainController<T: MultiChainUartTransport> {
    transport: T,
}

impl<T: MultiChainUartTransport> AvalonQChainController<T> {
    pub fn new(transport: T) -> Self {
        Self { transport }
    }

    pub fn into_inner(self) -> T {
        self.transport
    }

    /// Return the Linux UART node for `chain` (0..4).
    pub fn chain_uart_path(chain: u8) -> Result<&'static str, AvalonQError> {
        AVALON_Q_CHAIN_UARTS
            .get(usize::from(chain))
            .copied()
            .ok_or(AvalonQError::InvalidChainIndex { chain })
    }

    /// Return the open-source K230 RO GPIO number for `chain` (0..4) as metadata.
    pub fn reference_ro_gpio(chain: u8) -> Result<u32, AvalonQError> {
        chain_io::ro_gpio(chain).ok_or(AvalonQError::InvalidChainIndex { chain })
    }

    /// Assert chain reset GPIO — STRICTLY FAIL-CLOSED on `B14` until bench capture
    /// verifies the exact Avalon Q reset line polarity and mapping.
    pub fn reset_chain(&mut self, chain: u8, assert_ms: u32) -> Result<(), AvalonQError> {
        if usize::from(chain) >= AVALON_Q_CHAIN_COUNT {
            return Err(AvalonQError::InvalidChainIndex { chain });
        }
        let base_reset_line = Q_CHAIN_RESET_LINE.get()?;
        let line = base_reset_line.saturating_add(u16::from(chain));
        self.transport
            .pulse_reset_gpio(line, assert_ms)
            .map_err(AvalonQError::Io)
    }

    /// Configure chain baud rate (enumeration 115200 or post-enum high baud).
    pub fn configure_chain_baud(&mut self, chain: u8, baud: u32) -> Result<(), AvalonQError> {
        if usize::from(chain) >= AVALON_Q_CHAIN_COUNT {
            return Err(AvalonQError::InvalidChainIndex { chain });
        }
        if baud == 0 || baud > chain_io::UART_HIGH_BAUD {
            return Err(AvalonQError::Io(format!(
                "baud {baud} outside 1..={} envelope",
                chain_io::UART_HIGH_BAUD
            )));
        }
        self.transport
            .set_chain_baud(chain, baud)
            .map_err(AvalonQError::Io)
    }
}

// ── 2. TCA9546A I2C Mux controller (read-only telemetry + safe deselect) ────

/// Injectable I2C mux transport for TCA9546A (`0x70`) + hashboard MCUs (`0x10`).
pub trait Tca9546aTransport {
    fn write_mux_control(&mut self, mux_addr: u8, control_byte: u8) -> Result<(), String>;
    fn read_mcu_u16(&mut self, mcu_addr: u8, reg: u8) -> Result<u16, String>;
}

/// Decoded inlet/outlet board temperatures for one Avalon Q hashboard.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HashboardTempReading {
    pub chain: u8,
    pub inlet_c: f32,
    pub outlet_c: f32,
}

/// Safe TCA9546A mux wrapper: validates channel 0..4, writes exact `1 << chain`
/// control byte, reads MCU inlet/outlet registers, and ALWAYS writes
/// `DISABLE_ALL_CHANNELS` (`0x00`) afterward — even on read error.
#[derive(Debug)]
pub struct AvalonQMuxController<T: Tca9546aTransport> {
    transport: T,
}

impl<T: Tca9546aTransport> AvalonQMuxController<T> {
    pub fn new(transport: T) -> Self {
        Self { transport }
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }

    pub fn read_hashboard_temps(&mut self, chain: u8) -> Result<HashboardTempReading, AvalonQError> {
        let Some(ctrl) = hashboard_mux::channel_select_byte(chain) else {
            return Err(AvalonQError::InvalidChainIndex { chain });
        };
        self.transport
            .write_mux_control(hashboard_mux::TCA9546A_ADDR, ctrl)
            .map_err(AvalonQError::Io)?;

        let read_res = (|| -> Result<(u16, u16), String> {
            let raw_in = self
                .transport
                .read_mcu_u16(hashboard_mux::HASH_MCU_ADDR, hashboard_mux::REG_TMP_BOARD_IN)?;
            let raw_out = self
                .transport
                .read_mcu_u16(hashboard_mux::HASH_MCU_ADDR, hashboard_mux::REG_TMP_BOARD_OUT)?;
            Ok((raw_in, raw_out))
        })();

        // Always disable downstream mux channels after the transaction.
        let _ = self.transport.write_mux_control(
            hashboard_mux::TCA9546A_ADDR,
            hashboard_mux::DISABLE_ALL_CHANNELS,
        );

        let (raw_in, raw_out) = read_res.map_err(AvalonQError::Io)?;
        Ok(HashboardTempReading {
            chain,
            inlet_c: hashboard_mux::decode_board_temp_c(raw_in),
            outlet_c: hashboard_mux::decode_board_temp_c(raw_out),
        })
    }
}

// ── 3. PSU4100-G3 I2C controller scaffold (writes strictly gated on B15) ────

/// Injectable I2C transport for PSU4100-G3 (`0x2C`).
pub trait Psu4100G3Transport {
    fn read_psu_u16(&mut self, addr: u8, cmd: u8) -> Result<u16, String>;
    fn write_psu_u16(&mut self, addr: u8, cmd: u8, value: u16) -> Result<(), String>;
}

/// Read-only PSU4100-G3 telemetry snapshot (raw register words).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Psu4100G3Telemetry {
    pub version_raw: u16,
    pub errcode_raw: u16,
    pub vout_raw: u16,
    pub iout_raw: u16,
    pub pout_raw: u16,
}

/// PSU4100-G3 controller scaffold. Read-only telemetry uses the documented RO
/// commands; EVERY write/control method (hard-kill, voltage setpoint, overload
/// ceiling) fails closed on `B15` (`Q_PSU_COMMANDS`) before touching I2C.
#[derive(Debug)]
pub struct AvalonQPsuController<T: Psu4100G3Transport> {
    transport: T,
}

impl<T: Psu4100G3Transport> AvalonQPsuController<T> {
    pub fn new(transport: T) -> Self {
        Self { transport }
    }

    /// Read-only PSU telemetry query (never writes to the PSU).
    pub fn read_telemetry(&mut self) -> Result<Psu4100G3Telemetry, AvalonQError> {
        let addr = psu::POWER_I2C_ADDR;
        let version_raw = self
            .transport
            .read_psu_u16(addr, psu::PCMD_RO1_VERSION)
            .map_err(AvalonQError::Io)?;
        let errcode_raw = self
            .transport
            .read_psu_u16(addr, psu::PCMD_RO2_ERRCODE)
            .map_err(AvalonQError::Io)?;
        let vout_raw = self
            .transport
            .read_psu_u16(addr, psu::PCMD_RO2_VOUT)
            .map_err(AvalonQError::Io)?;
        let iout_raw = self
            .transport
            .read_psu_u16(addr, psu::PCMD_RO2_IOUT)
            .map_err(AvalonQError::Io)?;
        let pout_raw = self
            .transport
            .read_psu_u16(addr, psu::PCMD_RO2_POUT)
            .map_err(AvalonQError::Io)?;
        Ok(Psu4100G3Telemetry {
            version_raw,
            errcode_raw,
            vout_raw,
            iout_raw,
            pout_raw,
        })
    }

    /// Mains hard-kill rail de-energize — STRICTLY FAIL-CLOSED on `B15` until
    /// DMM-verified on a physical Avalon Q PSU4100-G3.
    pub fn hard_kill_rail(&mut self) -> Result<(), AvalonQError> {
        let cmds = Q_PSU_COMMANDS.get()?;
        self.transport
            .write_psu_u16(cmds.i2c_addr, cmds.hard_kill_reg, 0)
            .map_err(AvalonQError::Io)
    }

    /// Program string rail voltage setpoint — STRICTLY FAIL-CLOSED on `B15`.
    pub fn set_string_voltage_raw(&mut self, encoded_value: u16) -> Result<(), AvalonQError> {
        let cmds = Q_PSU_COMMANDS.get()?;
        self.transport
            .write_psu_u16(cmds.i2c_addr, cmds.string_voltage_reg, encoded_value)
            .map_err(AvalonQError::Io)
    }

    /// Program overload ceiling — STRICTLY FAIL-CLOSED on `B15`.
    pub fn set_overload_ceiling_raw(&mut self, ceiling_raw: u16) -> Result<(), AvalonQError> {
        let cmds = Q_PSU_COMMANDS.get()?;
        self.transport
            .write_psu_u16(cmds.i2c_addr, cmds.overload_ceiling_reg, ceiling_raw)
            .map_err(AvalonQError::Io)
    }
}

// ── 4. 4-Fan Aux-MCU controller scaffold (strictly gated on B16) ────────────

/// Injectable transport for the Avalon Q 4-fan auxiliary MCU.
pub trait AuxFanMcuTransport {
    fn init_pwm_controller(&mut self, fan_mcu_addr: u8) -> Result<(), String>;
    fn set_fan_duty(&mut self, fan_mcu_addr: u8, fan_index: u8, duty_pct: u8)
        -> Result<(), String>;
    fn read_fan_rpm(&mut self, fan_mcu_addr: u8, fan_index: u8) -> Result<u32, String>;
}

/// 4-fan aux-MCU controller scaffold. Every method fails closed on `B16`
/// (`Q_AUX_MCU_INIT`) until bench capture confirms the fan-MCU address and
/// PWM-init-before-RPM handshake.
#[derive(Debug)]
pub struct AvalonQAuxFanController<T: AuxFanMcuTransport> {
    transport: T,
    pwm_initialized: bool,
}

impl<T: AuxFanMcuTransport> AvalonQAuxFanController<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            pwm_initialized: false,
        }
    }

    pub fn is_pwm_initialized(&self) -> bool {
        self.pwm_initialized
    }

    pub fn init_fan_pwm(&mut self) -> Result<(), AvalonQError> {
        let cfg = Q_AUX_MCU_INIT.get()?;
        self.transport
            .init_pwm_controller(cfg.fan_mcu_addr)
            .map_err(AvalonQError::Io)?;
        self.pwm_initialized = true;
        Ok(())
    }

    pub fn set_fan_duty_pct(&mut self, fan: u8, duty_pct: u8) -> Result<(), AvalonQError> {
        if usize::from(fan) >= AVALON_Q_FAN_COUNT {
            return Err(AvalonQError::InvalidFanIndex { fan });
        }
        if duty_pct > 100 {
            return Err(AvalonQError::InvalidFanDuty { duty_pct });
        }
        let cfg = Q_AUX_MCU_INIT.get()?;
        if cfg.pwm_init_before_rpm && !self.pwm_initialized {
            self.transport
                .init_pwm_controller(cfg.fan_mcu_addr)
                .map_err(AvalonQError::Io)?;
            self.pwm_initialized = true;
        }
        self.transport
            .set_fan_duty(cfg.fan_mcu_addr, fan, duty_pct)
            .map_err(AvalonQError::Io)
    }

    pub fn read_fan_rpm(&mut self, fan: u8) -> Result<u32, AvalonQError> {
        if usize::from(fan) >= AVALON_Q_FAN_COUNT {
            return Err(AvalonQError::InvalidFanIndex { fan });
        }
        let cfg = Q_AUX_MCU_INIT.get()?;
        if cfg.pwm_init_before_rpm && !self.pwm_initialized {
            return Err(AvalonQError::Io(
                "fan aux-MCU PWM must be initialized before reading RPM".into(),
            ));
        }
        self.transport
            .read_fan_rpm(cfg.fan_mcu_addr, fan)
            .map_err(AvalonQError::Io)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct MockChainTransport {
        resets: usize,
        bauds: Vec<(u8, u32)>,
    }
    impl MultiChainUartTransport for MockChainTransport {
        fn set_chain_baud(&mut self, chain: u8, baud: u32) -> Result<(), String> {
            self.bauds.push((chain, baud));
            Ok(())
        }
        fn write_chain(&mut self, _chain: u8, _bytes: &[u8]) -> Result<(), String> {
            Ok(())
        }
        fn read_chain(
            &mut self,
            _chain: u8,
            _buf: &mut [u8],
            _timeout_us: u64,
        ) -> Result<usize, String> {
            Ok(0)
        }
        fn pulse_reset_gpio(&mut self, _gpio_line: u16, _assert_ms: u32) -> Result<(), String> {
            self.resets += 1;
            Ok(())
        }
    }

    #[derive(Default)]
    struct MockMuxTransport {
        writes: Vec<(u8, u8)>,
    }
    impl Tca9546aTransport for MockMuxTransport {
        fn write_mux_control(&mut self, mux_addr: u8, control_byte: u8) -> Result<(), String> {
            self.writes.push((mux_addr, control_byte));
            Ok(())
        }
        fn read_mcu_u16(&mut self, _mcu_addr: u8, reg: u8) -> Result<u16, String> {
            // 0x0280 * 0.0625 = 40.0°C inlet, 0x0410 * 0.0625 = 65.0°C outlet
            match reg {
                hashboard_mux::REG_TMP_BOARD_IN => Ok(0x0280),
                hashboard_mux::REG_TMP_BOARD_OUT => Ok(0x0410),
                _ => Err("unexpected reg".into()),
            }
        }
    }

    #[derive(Default)]
    struct MockPsuTransport {
        writes: usize,
    }
    impl Psu4100G3Transport for MockPsuTransport {
        fn read_psu_u16(&mut self, _addr: u8, cmd: u8) -> Result<u16, String> {
            Ok(u16::from(cmd) * 10)
        }
        fn write_psu_u16(&mut self, _addr: u8, _cmd: u8, _value: u16) -> Result<(), String> {
            self.writes += 1;
            Ok(())
        }
    }

    #[derive(Default)]
    struct MockFanTransport {
        calls: usize,
    }
    impl AuxFanMcuTransport for MockFanTransport {
        fn init_pwm_controller(&mut self, _fan_mcu_addr: u8) -> Result<(), String> {
            self.calls += 1;
            Ok(())
        }
        fn set_fan_duty(
            &mut self,
            _fan_mcu_addr: u8,
            _fan_index: u8,
            _duty_pct: u8,
        ) -> Result<(), String> {
            self.calls += 1;
            Ok(())
        }
        fn read_fan_rpm(&mut self, _fan_mcu_addr: u8, _fan_index: u8) -> Result<u32, String> {
            self.calls += 1;
            Ok(3200)
        }
    }

    #[test]
    fn avalon_q_actuators_strictly_fail_closed_on_b14_b15_b16() {
        // B14: chain reset refuses before pulsing GPIO.
        let mut chains = AvalonQChainController::new(MockChainTransport::default());
        assert_eq!(
            AvalonQChainController::<MockChainTransport>::chain_uart_path(3).unwrap(),
            "/dev/ttyS4"
        );
        assert!(AvalonQChainController::<MockChainTransport>::chain_uart_path(4).is_err());
        let b14 = chains.reset_chain(0, 50).expect_err("B14 must fail closed");
        assert!(b14.to_string().contains("B14"), "{b14}");
        assert_eq!(chains.into_inner().resets, 0);

        // B15: PSU hard-kill & setpoints refuse before any I2C write; RO telemetry works.
        let mut psu_ctl = AvalonQPsuController::new(MockPsuTransport::default());
        let tel = psu_ctl.read_telemetry().expect("RO telemetry permitted");
        assert_eq!(tel.vout_raw, u16::from(psu::PCMD_RO2_VOUT) * 10);
        let b15_kill = psu_ctl.hard_kill_rail().expect_err("B15 hard-kill closed");
        assert!(b15_kill.to_string().contains("B15"), "{b15_kill}");
        let b15_volt = psu_ctl
            .set_string_voltage_raw(1200)
            .expect_err("B15 volt closed");
        assert!(b15_volt.to_string().contains("B15"), "{b15_volt}");
        assert_eq!(psu_ctl.transport.writes, 0);

        // B16: 4-fan aux-MCU refuses before any I2C write.
        let mut fan_ctl = AvalonQAuxFanController::new(MockFanTransport::default());
        let b16_init = fan_ctl.init_fan_pwm().expect_err("B16 init closed");
        assert!(b16_init.to_string().contains("B16"), "{b16_init}");
        let b16_duty = fan_ctl
            .set_fan_duty_pct(2, 50)
            .expect_err("B16 duty closed");
        assert!(b16_duty.to_string().contains("B16"), "{b16_duty}");
        assert!(matches!(
            fan_ctl.set_fan_duty_pct(4, 50),
            Err(AvalonQError::InvalidFanIndex { fan: 4 })
        ));
        assert!(matches!(
            fan_ctl.set_fan_duty_pct(0, 101),
            Err(AvalonQError::InvalidFanDuty { duty_pct: 101 })
        ));
        assert_eq!(fan_ctl.transport.calls, 0);
    }

    #[test]
    fn tca9546a_mux_selects_channel_decodes_temps_and_always_disables_all() {
        let mut mux = AvalonQMuxController::new(MockMuxTransport::default());
        let reading = mux.read_hashboard_temps(2).expect("channel 2 temp read");
        assert_eq!(reading.chain, 2);
        assert!((reading.inlet_c - 40.0).abs() < 1e-4);
        assert!((reading.outlet_c - 65.0).abs() < 1e-4);
        assert_eq!(
            mux.transport().writes,
            vec![
                (hashboard_mux::TCA9546A_ADDR, 1 << 2),
                (hashboard_mux::TCA9546A_ADDR, hashboard_mux::DISABLE_ALL_CHANNELS),
            ]
        );
        assert!(matches!(
            mux.read_hashboard_temps(4),
            Err(AvalonQError::InvalidChainIndex { chain: 4 })
        ));
    }
}

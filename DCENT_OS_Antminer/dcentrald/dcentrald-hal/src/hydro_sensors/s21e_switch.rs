//! Exact FR-1.42 S21e Hydro Zynq sensor sweep over a caller-owned transport.
//!
//! The signed stock topology and the conditional monitor order are separate
//! inputs. This module opens no device and returns raw register bytes.
//!

use crate::i2c::{spawn_i2c_service_no_register_touch_with_denylist, I2cServiceHandle};
use serde::{Deserialize, Serialize};

pub mod fpga_completion;
pub mod freshness;

pub const BOARD_TARGET: &str = "am2-s21e-hydro";
/// PCA9548A / TCA9548A 7-bit base address (`0x70 + chain` for chain 0..=2).
pub const SWITCH_MUX_BASE_ADDR: u8 = 0x70;
const EEPROM_DENY_FIRST: u8 = 0x50;
const EEPROM_DENY_LAST: u8 = 0x57;
const HASHBOARDS: [&str; 2] = ["H6HB70801", "H6HB70802"];
const CHAIN_SLOTS: u8 = 3;

/// True iff `addr` falls inside the write-protected AT24C hashboard EEPROM range
/// `0x50..=0x57`. Every bus-switch write and register pointer write refuses this range.
pub const fn is_eeprom_write_denied(addr: u8) -> bool {
    addr >= EEPROM_DENY_FIRST && addr <= EEPROM_DENY_LAST
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SweepOrder {
    /// Index order from the FR-1.42 signed topology.
    SignedTopology,
    /// Channel order and local/remote distinction from a conditional branch
    /// in the FR-1.42 monitor. This does not establish when the branch runs.
    MonitorBranch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TemperatureRegister {
    Lm75a,
    Tmp451Local,
    Tmp451Remote,
}

impl TemperatureRegister {
    /// Exact temperature register pointer. The TMP451 pointers were replayed
    /// against the FR-1.42 ARM helper in QEMU.
    pub const fn pointer(self) -> u8 {
        match self {
            Self::Lm75a => super::LM75A_TEMP_REGISTER,
            Self::Tmp451Local => super::TMP451_LOCAL_TEMP_REGISTER,
            Self::Tmp451Remote => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SensorSlot {
    pub channel: u8,
    pub i2c_address: u8,
    pub register: TemperatureRegister,
}

impl SensorSlot {
    fn select_mask(self) -> u8 {
        1 << self.channel
    }
}

// FR-1.42 /etc/topol.conf, independently corroborated by ePIC 1.24.0 for
// H6HB70801. The addresses are the signed table's logical sensor addresses.
// Physical per-chain address translation belongs to the transport owner.
const FIRST_LM75A: SensorSlot = SensorSlot {
    channel: 5,
    i2c_address: 0x4c,
    register: TemperatureRegister::Lm75a,
};
const SECOND_LM75A: SensorSlot = SensorSlot {
    channel: 6,
    i2c_address: 0x48,
    register: TemperatureRegister::Lm75a,
};

const fn tmp451_local(channel: u8) -> SensorSlot {
    SensorSlot {
        channel,
        i2c_address: 0x4c,
        register: TemperatureRegister::Tmp451Local,
    }
}

const SIGNED_TOPOLOGY: [SensorSlot; 7] = [
    FIRST_LM75A,
    SECOND_LM75A,
    tmp451_local(1),
    tmp451_local(3),
    tmp451_local(2),
    tmp451_local(0),
    tmp451_local(4),
];
const MONITOR_BRANCH: [SensorSlot; 8] = [
    FIRST_LM75A,
    SECOND_LM75A,
    tmp451_local(0),
    tmp451_local(1),
    tmp451_local(2),
    tmp451_local(3),
    tmp451_local(4),
    SensorSlot {
        channel: 1,
        i2c_address: 0x4c,
        register: TemperatureRegister::Tmp451Remote,
    },
];

/// An exclusive, chain-scoped transaction context. The owner must keep the
/// mux, sensor access and selection readback under the same bus lease.
pub trait SwitchTransport {
    type Error;

    /// Complete a select transfer and return its one-byte mux readback.
    fn select(&mut self, chain: u8, mask: u8) -> Result<u8, Self::Error>;
    /// Read the temperature register's high byte. The stock LM75A helper
    /// and the TMP451 helper each read one byte. Return an error for a
    /// short transfer. A successful byte may have any value, including FF.
    fn read_register(&mut self, chain: u8, slot: SensorSlot) -> Result<u8, Self::Error>;
    /// Read the active select mask following the sensor transfer.
    fn read_selection(&mut self, chain: u8) -> Result<u8, Self::Error>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "stage", rename_all = "snake_case")]
pub enum SensorFault<E> {
    SelectTransfer { error: E },
    SelectReadback { expected: u8, observed: u8 },
    SensorRead { error: E },
    ConfirmTransfer { error: E },
    ConfirmReadback { expected: u8, observed: u8 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SlotResult<E> {
    pub slot: SensorSlot,
    pub outcome: Result<u8, SensorFault<E>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SweepIdentityError {
    #[error("expected the exact am2-s21e-hydro controller target")]
    BoardTarget,
    #[error("expected the exact H6HB70801 or H6HB70802 hashboard")]
    Hashboard,
    #[error("S21e Hydro chain slot must be 0, 1, or 2")]
    ChainSlot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct S21eSweep {
    chain: u8,
    order: SweepOrder,
}

impl S21eSweep {
    pub fn new(
        board_target: &str,
        hashboard: &str,
        chain: u8,
        order: SweepOrder,
    ) -> Result<Self, SweepIdentityError> {
        if board_target != BOARD_TARGET {
            return Err(SweepIdentityError::BoardTarget);
        }
        if !HASHBOARDS.contains(&hashboard) {
            return Err(SweepIdentityError::Hashboard);
        }
        if chain >= CHAIN_SLOTS {
            return Err(SweepIdentityError::ChainSlot);
        }
        Ok(Self { chain, order })
    }

    pub fn slots(&self) -> &'static [SensorSlot] {
        match self.order {
            SweepOrder::SignedTopology => &SIGNED_TOPOLOGY,
            SweepOrder::MonitorBranch => &MONITOR_BRANCH,
        }
    }

    /// Return one outcome for each slot. An independent select precedes each
    /// read, including when local and remote registers share a channel.
    pub fn acquire<T: SwitchTransport>(&self, bus: &mut T) -> Vec<SlotResult<T::Error>> {
        self.slots()
            .iter()
            .copied()
            .map(|slot| SlotResult {
                slot,
                outcome: self.read_slot(bus, slot),
            })
            .collect()
    }

    fn read_slot<T: SwitchTransport>(
        &self,
        bus: &mut T,
        slot: SensorSlot,
    ) -> Result<u8, SensorFault<T::Error>> {
        let expected = slot.select_mask();
        let observed = bus
            .select(self.chain, expected)
            .map_err(|error| SensorFault::SelectTransfer { error })?;
        if observed != expected {
            return Err(SensorFault::SelectReadback { expected, observed });
        }
        let value = bus
            .read_register(self.chain, slot)
            .map_err(|error| SensorFault::SensorRead { error })?;
        let observed = bus
            .read_selection(self.chain)
            .map_err(|error| SensorFault::ConfirmTransfer { error })?;
        if observed != expected {
            return Err(SensorFault::ConfirmReadback { expected, observed });
        }
        Ok(value)
    }
}

/// Low-level I2C wire operations underneath [`LinuxI2cSwitchTransport`].
pub trait SwitchI2cWire: Send {
    fn write_mux_mask(&mut self, mux_addr: u8, mask: u8) -> Result<(), String>;
    fn read_mux_mask(&mut self, mux_addr: u8) -> Result<u8, String>;
    fn read_sensor_reg_byte(&mut self, sensor_addr: u8, reg_ptr: u8) -> Result<u8, String>;
}

/// Live Linux `/dev/i2c-N` bus-switch wire backed by the serialized HAL
/// [`I2cServiceHandle`] with EEPROM `0x50..=0x57` write-deny permanently armed.
pub struct LinuxI2cSwitchWire {
    service: I2cServiceHandle,
    bus: u8,
}

impl LinuxI2cSwitchWire {
    /// Open `/dev/i2c-{bus}` through the single-owner I2C service with the
    /// `0x50..=0x57` AT24C EEPROM write-denylist enforced.
    pub fn open(bus: u8) -> Result<Self, String> {
        let denylist: Vec<u8> = (EEPROM_DENY_FIRST..=EEPROM_DENY_LAST).collect();
        let service = spawn_i2c_service_no_register_touch_with_denylist(bus, denylist)
            .map_err(|e| format!("open /dev/i2c-{bus} switch service: {e}"))?;
        Ok(Self { service, bus })
    }

    pub fn from_service(service: I2cServiceHandle) -> Self {
        let bus = service.bus();
        Self { service, bus }
    }

    pub fn bus(&self) -> u8 {
        self.bus
    }
}

impl SwitchI2cWire for LinuxI2cSwitchWire {
    fn write_mux_mask(&mut self, mux_addr: u8, mask: u8) -> Result<(), String> {
        if is_eeprom_write_denied(mux_addr) {
            return Err(format!(
                "refusing mux write to EEPROM-protected address 0x{mux_addr:02X}"
            ));
        }
        if !(0x70..=0x77).contains(&mux_addr) {
            return Err(format!(
                "refusing mux write to non-switch address 0x{mux_addr:02X}"
            ));
        }
        self.service
            .write_bytes(mux_addr, &[mask])
            .map_err(|e| format!("i2c-{} mux 0x{mux_addr:02X} write: {e}", self.bus))
    }

    fn read_mux_mask(&mut self, mux_addr: u8) -> Result<u8, String> {
        if !(0x70..=0x77).contains(&mux_addr) {
            return Err(format!(
                "refusing mux read from non-switch address 0x{mux_addr:02X}"
            ));
        }
        let bytes = self
            .service
            .read_bytes(mux_addr, 1)
            .map_err(|e| format!("i2c-{} mux 0x{mux_addr:02X} read: {e}", self.bus))?;
        bytes
            .first()
            .copied()
            .ok_or_else(|| format!("i2c-{} mux 0x{mux_addr:02X} short read", self.bus))
    }

    fn read_sensor_reg_byte(&mut self, sensor_addr: u8, reg_ptr: u8) -> Result<u8, String> {
        if is_eeprom_write_denied(sensor_addr) {
            return Err(format!(
                "refusing sensor pointer write to EEPROM-protected address 0x{sensor_addr:02X}"
            ));
        }
        if !(0x48..=0x4F).contains(&sensor_addr) {
            return Err(format!(
                "refusing sensor read from non-thermal address 0x{sensor_addr:02X}"
            ));
        }
        let bytes = self
            .service
            .write_read(sensor_addr, &[reg_ptr], 1)
            .map_err(|e| format!("i2c-{} sensor 0x{sensor_addr:02X} read: {e}", self.bus))?;
        bytes
            .first()
            .copied()
            .ok_or_else(|| format!("i2c-{} sensor 0x{sensor_addr:02X} short read", self.bus))
    }
}

/// Exclusive Class-C Linux I2C bus-switch transport implementing [`SwitchTransport`].
///
/// Enforces EEPROM `0x50..=0x57` write-deny on both mux addresses and sensor
/// addresses, writes the 1-byte channel mask to `mux_base + chain`, verifies
/// readback, reads the temperature register byte, and confirms selection readback.
pub struct LinuxI2cSwitchTransport<W: SwitchI2cWire = LinuxI2cSwitchWire> {
    wire: W,
    mux_base: u8,
}

impl LinuxI2cSwitchTransport<LinuxI2cSwitchWire> {
    /// Open a live Linux `/dev/i2c-{bus}` bus-switch transport with EEPROM
    /// `0x50..=0x57` write-deny armed.
    pub fn open_linux_i2c(bus: u8) -> Result<Self, String> {
        let wire = LinuxI2cSwitchWire::open(bus)?;
        Self::from_wire(wire, SWITCH_MUX_BASE_ADDR)
    }
}

impl<W: SwitchI2cWire> LinuxI2cSwitchTransport<W> {
    pub fn from_wire(wire: W, mux_base: u8) -> Result<Self, String> {
        for offset in 0..CHAIN_SLOTS {
            let addr = mux_base
                .checked_add(offset)
                .ok_or_else(|| "mux_base overflow".to_string())?;
            if is_eeprom_write_denied(addr) {
                return Err(format!(
                    "mux address 0x{addr:02X} overlaps EEPROM write-deny range 0x50..=0x57"
                ));
            }
            if !(0x70..=0x77).contains(&addr) {
                return Err(format!(
                    "mux address 0x{addr:02X} outside PCA9548A 0x70..=0x77 range"
                ));
            }
        }
        Ok(Self { wire, mux_base })
    }

    fn mux_addr(&self, chain: u8) -> Result<u8, String> {
        if chain >= CHAIN_SLOTS {
            return Err(format!("bus-switch chain {chain} out of range 0..{CHAIN_SLOTS}"));
        }
        let addr = self.mux_base + chain;
        if is_eeprom_write_denied(addr) {
            return Err(format!("mux address 0x{addr:02X} is EEPROM write-denied"));
        }
        Ok(addr)
    }
}

impl<W: SwitchI2cWire> SwitchTransport for LinuxI2cSwitchTransport<W> {
    type Error = String;

    fn select(&mut self, chain: u8, mask: u8) -> Result<u8, Self::Error> {
        let mux = self.mux_addr(chain)?;
        self.wire.write_mux_mask(mux, mask)?;
        self.wire.read_mux_mask(mux)
    }

    fn read_register(&mut self, chain: u8, slot: SensorSlot) -> Result<u8, Self::Error> {
        let _ = self.mux_addr(chain)?;
        if is_eeprom_write_denied(slot.i2c_address) {
            return Err(format!(
                "refusing sensor access to EEPROM write-denied address 0x{:02X}",
                slot.i2c_address
            ));
        }
        self.wire
            .read_sensor_reg_byte(slot.i2c_address, slot.register.pointer())
    }

    fn read_selection(&mut self, chain: u8) -> Result<u8, Self::Error> {
        let mux = self.mux_addr(chain)?;
        self.wire.read_mux_mask(mux)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_two_orders_preserve_exact_slot_and_register_identity() {
        let signed =
            S21eSweep::new(BOARD_TARGET, "H6HB70801", 0, SweepOrder::SignedTopology).unwrap();
        let monitor =
            S21eSweep::new(BOARD_TARGET, "H6HB70802", 2, SweepOrder::MonitorBranch).unwrap();
        let signature = |sweep: S21eSweep| {
            sweep
                .slots()
                .iter()
                .map(|slot| (slot.channel, slot.i2c_address, slot.register.pointer()))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            signature(signed),
            [
                (5, 0x4c, 0),
                (6, 0x48, 0),
                (1, 0x4c, 0),
                (3, 0x4c, 0),
                (2, 0x4c, 0),
                (0, 0x4c, 0),
                (4, 0x4c, 0),
            ]
        );
        assert_eq!(
            signature(monitor),
            [
                (5, 0x4c, 0),
                (6, 0x48, 0),
                (0, 0x4c, 0),
                (1, 0x4c, 0),
                (2, 0x4c, 0),
                (3, 0x4c, 0),
                (4, 0x4c, 0),
                (1, 0x4c, 1),
            ]
        );
        assert_eq!(
            S21eSweep::new(
                "amlogic-s21ehydro",
                "H6HB70801",
                0,
                SweepOrder::SignedTopology
            ),
            Err(SweepIdentityError::BoardTarget)
        );
        assert_eq!(
            S21eSweep::new(BOARD_TARGET, "H6HB70701", 0, SweepOrder::SignedTopology),
            Err(SweepIdentityError::Hashboard)
        );
        assert_eq!(
            S21eSweep::new(BOARD_TARGET, "H6HB70801", 3, SweepOrder::SignedTopology),
            Err(SweepIdentityError::ChainSlot)
        );
    }

    struct FaultSequence {
        slot: usize,
        mask: u8,
        reads: Vec<(u8, TemperatureRegister)>,
        confirmations: usize,
    }

    impl SwitchTransport for FaultSequence {
        type Error = &'static str;

        fn select(&mut self, chain: u8, mask: u8) -> Result<u8, Self::Error> {
            assert_eq!(chain, 1);
            self.slot += 1;
            self.mask = mask;
            match self.slot {
                1 => Err("select timeout"),
                2 => Ok(mask | 0x80),
                _ => Ok(mask),
            }
        }

        fn read_register(&mut self, chain: u8, slot: SensorSlot) -> Result<u8, Self::Error> {
            assert_eq!(chain, 1);
            self.reads.push((slot.channel, slot.register));
            match self.slot {
                3 => Err("short sensor read"),
                7 => Ok(0xff),
                8 => Ok(67),
                _ => Ok(41),
            }
        }

        fn read_selection(&mut self, chain: u8) -> Result<u8, Self::Error> {
            assert_eq!(chain, 1);
            self.confirmations += 1;
            match self.slot {
                4 => Err("confirm timeout"),
                5 => Ok(0),
                _ => Ok(self.mask),
            }
        }
    }

    #[test]
    fn transfer_faults_and_readback_mismatches_never_publish_a_byte() {
        let sweep =
            S21eSweep::new(BOARD_TARGET, "H6HB70802", 1, SweepOrder::MonitorBranch).unwrap();
        let mut bus = FaultSequence {
            slot: 0,
            mask: 0,
            reads: Vec::new(),
            confirmations: 0,
        };
        let results: Vec<_> = sweep
            .acquire(&mut bus)
            .into_iter()
            .map(|slot| slot.outcome)
            .collect();
        assert_eq!(
            results,
            [
                Err(SensorFault::SelectTransfer {
                    error: "select timeout"
                }),
                Err(SensorFault::SelectReadback {
                    expected: 64,
                    observed: 192
                }),
                Err(SensorFault::SensorRead {
                    error: "short sensor read"
                }),
                Err(SensorFault::ConfirmTransfer {
                    error: "confirm timeout"
                }),
                Err(SensorFault::ConfirmReadback {
                    expected: 4,
                    observed: 0
                }),
                Ok(41),
                Ok(0xff),
                Ok(67),
            ]
        );
        assert_eq!(
            bus.reads,
            [
                (0, TemperatureRegister::Tmp451Local),
                (1, TemperatureRegister::Tmp451Local),
                (2, TemperatureRegister::Tmp451Local),
                (3, TemperatureRegister::Tmp451Local),
                (4, TemperatureRegister::Tmp451Local),
                (1, TemperatureRegister::Tmp451Remote),
            ]
        );
        assert_eq!(bus.confirmations, 5);
    }

    struct MockSwitchWire {
        active_mux: [u8; 3],
        readings: std::collections::HashMap<(u8, u8, u8), u8>,
        corrupt_readback_channel: Option<u8>,
        fail_sensor_addr: Option<u8>,
    }

    impl MockSwitchWire {
        fn new() -> Self {
            Self {
                active_mux: [0; 3],
                readings: std::collections::HashMap::new(),
                corrupt_readback_channel: None,
                fail_sensor_addr: None,
            }
        }
    }

    impl SwitchI2cWire for MockSwitchWire {
        fn write_mux_mask(&mut self, mux_addr: u8, mask: u8) -> Result<(), String> {
            let chain = usize::from(mux_addr - SWITCH_MUX_BASE_ADDR);
            self.active_mux[chain] = mask;
            Ok(())
        }

        fn read_mux_mask(&mut self, mux_addr: u8) -> Result<u8, String> {
            let chain = usize::from(mux_addr - SWITCH_MUX_BASE_ADDR);
            let mask = self.active_mux[chain];
            if self.corrupt_readback_channel == Some(mask) {
                return Ok(mask ^ 0x80);
            }
            Ok(mask)
        }

        fn read_sensor_reg_byte(&mut self, sensor_addr: u8, reg_ptr: u8) -> Result<u8, String> {
            if self.fail_sensor_addr == Some(sensor_addr) {
                return Err("mock sensor NAK".into());
            }
            let key = (self.active_mux[0], sensor_addr, reg_ptr);
            self.readings
                .get(&key)
                .copied()
                .ok_or_else(|| format!("missing reading for {key:?}"))
        }
    }

    #[test]
    fn linux_switch_transport_enforces_eeprom_write_deny_and_completes_signed_sweep() {
        // EEPROM 0x50..=0x57 must always be denied as mux_base or sensor address.
        for addr in 0x50u8..=0x57 {
            assert!(is_eeprom_write_denied(addr));
            assert!(LinuxI2cSwitchTransport::from_wire(MockSwitchWire::new(), addr).is_err());
        }
        let mut transport =
            LinuxI2cSwitchTransport::from_wire(MockSwitchWire::new(), SWITCH_MUX_BASE_ADDR)
                .unwrap();
        for eeprom_addr in 0x50u8..=0x57 {
            let bad_slot = SensorSlot {
                channel: 0,
                i2c_address: eeprom_addr,
                register: TemperatureRegister::Lm75a,
            };
            let err = transport.read_register(0, bad_slot).unwrap_err();
            assert!(err.contains("EEPROM write-denied"));
        }

        // Full signed topology sweep succeeds over LinuxI2cSwitchTransport.
        let mut wire = MockSwitchWire::new();
        for (i, slot) in SIGNED_TOPOLOGY.iter().enumerate() {
            wire.readings.insert(
                (1 << slot.channel, slot.i2c_address, slot.register.pointer()),
                30 + i as u8,
            );
        }
        let mut transport =
            LinuxI2cSwitchTransport::from_wire(wire, SWITCH_MUX_BASE_ADDR).unwrap();
        let sweep =
            S21eSweep::new(BOARD_TARGET, "H6HB70801", 0, SweepOrder::SignedTopology).unwrap();
        let outcomes: Vec<_> = sweep
            .acquire(&mut transport)
            .into_iter()
            .map(|r| r.outcome.unwrap())
            .collect();
        assert_eq!(outcomes, vec![30, 31, 32, 33, 34, 35, 36]);

        // Corrupt mux readback fails closed without publishing a byte.
        let mut wire = MockSwitchWire::new();
        wire.corrupt_readback_channel = Some(1 << 5);
        wire.fail_sensor_addr = Some(0x48);
        let mut transport =
            LinuxI2cSwitchTransport::from_wire(wire, SWITCH_MUX_BASE_ADDR).unwrap();
        let results = sweep.acquire(&mut transport);
        assert!(matches!(
            results[0].outcome,
            Err(SensorFault::SelectReadback {
                expected: 32,
                observed: 160
            })
        ));
        assert!(matches!(
            results[1].outcome,
            Err(SensorFault::SensorRead { .. })
        ));
    }
}

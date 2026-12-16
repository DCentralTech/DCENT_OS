//! The daemon-side hydro wiring — the §4.1 construction sites of the
//! hydro/immersion cooling-custody platform (round-5 lane L-O, wave 3,
//!  §4).
//!
//! This module owns every daemon-side decision of the owner lane as PURE,
//! host-testable pieces; `daemon.rs` only calls them at the four sites the
//! design names:
//!
//! 1. **config capture** — `[thermal.hydro]` + the registry medium +
//!    the wire-identity scan, captured before the thermal task spawn
//!    ([`plan_hydro_owner`], [`scan_wire_identity`]);
//! 2. **owner construction** — inside the thermal task, next to
//!    `ThermalController::new`: [`construct_owner`] runs the three-key
//!    admission and constructs `HydroCoolingOwner` — the FIRST runtime
//!    construction site of `LiquidCooling` and `CoolingSupervisor`;
//! 3. **tick feed** — `owner.tick()` at the thermal cadence; the published
//!    snapshot feeds `ThermalTick.hydro_inlet_c/hydro_outlet_c`
//!    (measured-or-None) and the ladder escalation
//!    ([`hydro_ladder_escalates`]) routes cuts into the EXISTING terminal
//!    thermal custody chain (cut-hash-then-rail; never a fan action);
//! 4. **readiness arm + work-dispatch join** — on a Hydro-admitted unit
//!    the chassis-fan tach is NOT the cooling-readiness proof (the loop's
//!    radiator/dry-cooler fans are external elements the miner never
//!    owns, `bitmain-fan-ctrl=false` in every held hydro factory conf);
//!    work admission additionally requires the owner's water permit
//!    ([`HydroWaterPermit`], fail-closed until the first granted
//!    evaluation).
//!
//! # Acquisition honesty (why the default transport refuses)
//!
//! The generic daemon source is not a production hydro transport. The
//! exact S19 stock-FPGA worker and [`StockS19HydroCooling`] composition now
//! provide a retained-owner PIC/EEPROM path and timestamp-preserving
//! mailbox. The full bootstrap/mining route, encoded wire identity and
//! ASIC/NCT acquisition still need their own joins. Other PIC generations
//! and bus-switch protocols remain unadmitted. The default daemon constructs the owner over
//! [`RefusingHydroBus`]: every acquisition honestly returns absent, the
//! permit refuses, and a Hydro-admitted unit can never run unobserved —
//! exactly the fail-closed posture. The I²C service exposes a bounded
//! direct LM75 read; it is separate from the stock-FPGA PIC route.
//!
//! # Wire identity (key 2)
//!
//! [`hydro_wire_identity_from_eeprom_page`] scans a raw hashboard EEPROM
//! page for an EXACT roster name as contiguous printable ASCII — no
//! format law is assumed (the zynq hydro AT24C02D name offset/format is
//! not joined here). In the exact S19 stock binary, the EEPROM payload is
//! encoded and CRC-checked, while the HHB machine label comes from
//! topol.conf. This ASCII helper does not reconstruct that format or prove
//! that HHB must occur on the wire. The stock bootstrap needs its actual
//! decoded physical tuple/profile join; configuration metadata cannot stand
//! in for that observation. The S9 law-only row keeps its `None` contract.

use dcentrald_common::cooling_medium::CoolingMedium;
use dcentrald_common::hydro_cooling_feedback::{
    hydro_census_row, liquid_board_row, HydroSensorAccess, HydroSensorCensus, LiquidBoardRow,
    OperatorResetToken, WaterTempSample,
};
use dcentrald_common::hydro_immersion_profiles::HydroFeedbackGeneration;
use dcentrald_hal::hydro_sensors::s21e_switch::{LinuxI2cSwitchTransport, SwitchTransport};
use dcentrald_hal::hydro_sensors::{
    BusSwitchHydroSource, DirectLm75Source, HydroRawSample, HydroSourceClass, HydroSourceError,
    HydroTempRegisterBus, I2cHydroTempBus, I2cServiceHydroTempBus, I2cServicePic1704Relay,
    LiveBusSwitchHydroSource, LivePicHydroSensorSource, NoSensorLawSource, Pic1704RelayTransport,
    PicHydroSensorSource,
};
use dcentrald_thermal::hydro_config::HydroCoolingConfig;
use dcentrald_thermal::hydro_owner::{
    decide_hydro_admission, HydroAdmissionDecision, HydroBusErrors, HydroCoolingOwner,
    HydroOwnerAction, HydroSensorReadings, HydroSensorSource,
};
use dcentrald_thermal::liquid::ChainCooling;
use std::any::TypeId;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Instant;

#[path = "thermal_hydro_stock_s19.rs"]
mod stock_s19;
pub use stock_s19::{StockS19HydroCooling, StockS19HydroSource};

pub(crate) use crate::zynq_hydro_mining;

/// The existing control-board direct-pair roles: 0x48 front = inlet,
/// 0x4C back = outlet. S19 Hydro Gen1 has its own held PIC pair at
/// 0x48/0x49; [`hydro_water_pair_addresses`] selects that exact census.
/// The operator `[thermal.hydro].inlet_role_hint` may re-label (validated
/// against the roster, never invent).
pub const DEFAULT_INLET_WATER_ADDR: u8 = 0x48;
pub const DEFAULT_OUTLET_WATER_ADDR: u8 = 0x4C;

/// The (inlet, outlet) water-pair addresses for one unit: the operator
/// hint when valid, else the directional pin.
pub fn hydro_water_pair_addresses(
    census: &HydroSensorCensus,
    config: &HydroCoolingConfig,
) -> (u8, u8) {
    match config.inlet_role_hint {
        Some(hint) => (hint.inlet_water_addr, hint.outlet_water_addr),
        None if census.row == "am2-s19-hydro"
            && census.generation == Some(HydroFeedbackGeneration::Gen1PicTempMinOnly) =>
        {
            // Exact HHB28601 stock topol PIC pair, also retained in the
            // Gen1 directional evidence (HYDRO-PLATFORM-DESIGN §1.4-3).
            // This maps an acquired pass; it grants no PIC transport.
            let addresses = dcentrald_common::hydro_cooling_feedback::S19_HYDRO_LM75A_ADDRESSES;
            (addresses[0], addresses[1])
        }
        None => (DEFAULT_INLET_WATER_ADDR, DEFAULT_OUTLET_WATER_ADDR),
    }
}

/// Exact-roster-name scan of one raw hashboard EEPROM page (see the
/// module docs: no format law assumed; the exact name must appear as
/// contiguous printable ASCII). Returns the matched roster name.
pub fn hydro_wire_identity_from_eeprom_page<'a>(
    page: &[u8],
    row: &'a LiquidBoardRow,
) -> Option<&'a str> {
    row.board_names.iter().find_map(|name| {
        let bytes = name.as_bytes();
        // An exact contiguous match inside printable-ASCII surroundings.
        page.windows(bytes.len())
            .any(|window| {
                window == bytes
                    && page
                        .iter()
                        .all(|b| !b.is_ascii_control() || *b == 0x00 || *b == 0xFF)
            })
            .then_some(*name)
    })
}

/// Read one hashboard EEPROM slot's raw page through the same read-only
/// sysfs path the bootstrap fingerprint reader uses (buses [1, 0], slot
/// address 0x50+slot). Best-effort: absent nodes return `None`.
fn read_hashboard_eeprom_page_for_slot(slot: usize) -> Option<Vec<u8>> {
    let addr = 0x50u8.checked_add(u8::try_from(slot).ok()?)?;
    for bus in [1u8, 0] {
        let path = format!("/sys/bus/i2c/devices/{bus}-{:04x}/eeprom", addr);
        let Ok(data) = std::fs::read(&path) else {
            continue;
        };
        if data.is_empty() || data.iter().all(|&b| b == 0x00 || b == 0xFF) {
            continue;
        }
        return Some(data);
    }
    None
}

/// Scan the populated hashboard EEPROM slots for a wire identity the
/// row's roster admits (key 2 of the three-key admission). First exact
/// roster-name hit wins; `None` when nothing matched (the owner then
/// refuses construction on every sensing row — fail-closed).
pub fn scan_wire_identity(board_target: &str) -> Option<String> {
    let row = liquid_board_row(board_target)?;
    // The S9 law-only row carries no roster names — its admission
    // contract is a `None` identity, never a scanned one.
    if row.board_names.is_empty() {
        return None;
    }
    const EEPROM_SLOT_CAPACITY: usize = 8;
    for slot in 0..EEPROM_SLOT_CAPACITY {
        if let Some(page) = read_hashboard_eeprom_page_for_slot(slot) {
            if let Some(name) = hydro_wire_identity_from_eeprom_page(&page, row) {
                return Some(name.to_string());
            }
        }
    }
    None
}

/// The default daemon acquisition transport: REFUSES every read (see the
/// module docs — no production hydro sensor transport is admitted yet).
/// Every refusal is an honest per-address bus error, so the custody side
/// sees absent channels and the permit fail-closes.
#[derive(Debug, Clone, Copy, Default)]
pub struct RefusingHydroBus;

impl HydroTempRegisterBus for RefusingHydroBus {
    fn read_temperature_register(
        &mut self,
        _chip: dcentrald_common::hydro_cooling_feedback::HydroSensorChip,
        i2c_addr: u8,
    ) -> Result<i16, HydroSourceError> {
        Err(HydroSourceError::Bus {
            addr: i2c_addr,
            detail: "no admitted production hydro sensor transport yet (bench-pinned; absent)",
        })
    }
}

/// Which §2.3 acquisition class the daemon constructs for an admitted
/// census row (diagnostics + the honest refusal labels).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonHydroSourceClass {
    Pic,
    DirectLm75,
    BusSwitch,
    LawOnly,
}

impl DaemonHydroSourceClass {
    /// From the census row's declared access (law-only rows have `None`).
    pub fn for_census(census: &HydroSensorCensus) -> Self {
        match census.access {
            Some(HydroSensorAccess::ViaPic) => Self::Pic,
            Some(HydroSensorAccess::DirectI2c) => Self::DirectLm75,
            Some(HydroSensorAccess::ViaBusSwitch) => Self::BusSwitch,
            None => Self::LawOnly,
        }
    }

    /// The hal class label (log surface).
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pic => "A: pic-relay + ctrlboard direct pair",
            Self::DirectLm75 => "B: control-board direct LM75A",
            Self::BusSwitch => "C: bus-switch segments",
            Self::LawOnly => "D: law-only",
        }
    }
}

/// The daemon-side source: wraps one hal source class over an injected
/// bus and maps its pass into the owner's readings by water-pair role.
/// Per-chain via-PIC channels stay empty at this boundary while the PIC
/// framing is ◆ bench-pinned (the hal class refuses them per pass; the
/// monitor's per-chain coverage law fail-closes on the empty roster).
pub struct DaemonHydroSource<B: HydroTempRegisterBus> {
    pic: Option<PicHydroSensorSource<B>>,
    direct: Option<DirectLm75Source<B>>,
    bus_switch: Option<BusSwitchHydroSource>,
    law_only: Option<NoSensorLawSource>,
    census: &'static HydroSensorCensus,
    inlet_addr: u8,
    outlet_addr: u8,
}

impl<B: HydroTempRegisterBus> DaemonHydroSource<B> {
    /// Construct the census-admitted class over `bus` (the daemon passes
    /// [`RefusingHydroBus`] today; a bench-pinned transport swaps in).
    pub fn new(bus: B, census: &'static HydroSensorCensus, config: &HydroCoolingConfig) -> Self {
        let (inlet_addr, outlet_addr) = hydro_water_pair_addresses(census, config);
        let mut source = Self {
            pic: None,
            direct: None,
            bus_switch: None,
            law_only: None,
            census,
            inlet_addr,
            outlet_addr,
        };
        match DaemonHydroSourceClass::for_census(census) {
            DaemonHydroSourceClass::Pic => {
                // The ctrlboard direct pair is served where the row
                // carries one; per-chain reads refuse Unproven (hal law).
                source.pic = PicHydroSensorSource::new(
                    (!census.ctrlboard.is_empty()).then_some(bus),
                    census,
                )
                .ok();
            }
            DaemonHydroSourceClass::DirectLm75 => {
                source.direct = DirectLm75Source::new(bus, census).ok();
            }
            DaemonHydroSourceClass::BusSwitch => {
                source.bus_switch = BusSwitchHydroSource::new(census).ok();
            }
            DaemonHydroSourceClass::LawOnly => {
                source.law_only = NoSensorLawSource::new(census).ok();
            }
        }
        source
    }

    fn readings_from_pass(
        &self,
        pass: dcentrald_hal::hydro_sensors::HydroSourcePass,
        tick: u64,
    ) -> HydroSensorReadings {
        let sample = |addr: u8| -> Option<WaterTempSample> {
            pass.samples
                .iter()
                .find(|s| s.i2c_addr == addr)
                .map(|s| WaterTempSample {
                    tick,
                    temp_c: s.temp_c,
                })
        };
        HydroSensorReadings {
            inlet_water: sample(self.inlet_addr),
            outlet_water: sample(self.outlet_addr),
            // The G4 four-channel board-role mapping is §1.4-3's
            // bench-direction probe (C2); the daemon boundary does not
            // guess it — absent until the bench pins the mapping.
            inlet_board: None,
            outlet_board: None,
            per_chain: Vec::new(),
            flow: None, // no held row has a flow meter (§1.4-1)
            s9_average: None,
            errors: dcentrald_thermal::hydro_owner::HydroBusErrors {
                per_address: pass
                    .errors
                    .iter()
                    .filter_map(|e| match e {
                        HydroSourceError::Bus { addr, .. } => Some((*addr, 1)),
                        HydroSourceError::Unproven { .. } => None,
                    })
                    .collect(),
                timeouts: 0,
            },
        }
    }
}

impl<B: HydroTempRegisterBus + Send> HydroSensorSource for DaemonHydroSource<B> {
    fn acquire(&mut self, tick: u64) -> HydroSensorReadings {
        let pass = if let Some(ref mut source) = self.pic {
            source.acquire()
        } else if let Some(ref mut source) = self.direct {
            source.acquire()
        } else if let Some(ref mut source) = self.bus_switch {
            source.acquire()
        } else if let Some(ref mut source) = self.law_only {
            source.acquire()
        } else {
            // No class admitted construction: an honest empty pass with
            // one refusal entry (never a defaulted sample).
            dcentrald_hal::hydro_sensors::HydroSourcePass {
                samples: Vec::new(),
                errors: vec![HydroSourceError::Unproven {
                    class: HydroSourceClass::LawOnly,
                    what: "no acquisition class constructed for this census row",
                }],
            }
        };
        self.readings_from_pass(pass, tick)
    }

    fn declares(&self) -> &'static HydroSensorCensus {
        self.census
    }
}

/// Live Class-A daemon sensor source bridging [`LivePicHydroSensorSource`]
/// (verified PIC1704 `0x3B`/`0x3C` relay + optional direct ctrlboard pair)
/// into [`HydroSensorReadings`]. Any failed sensor read surfaces honestly as
/// bus errors + absent channels (fail closed).
pub struct LivePicDaemonHydroSource<B: HydroTempRegisterBus + Send, R: Pic1704RelayTransport + Send>
{
    inner: LivePicHydroSensorSource<B, R>,
    census: &'static HydroSensorCensus,
    chains: Vec<u8>,
    inlet_addr: u8,
    outlet_addr: u8,
}

impl<B: HydroTempRegisterBus + Send, R: Pic1704RelayTransport + Send>
    LivePicDaemonHydroSource<B, R>
{
    pub fn new(
        ctrlboard_bus: Option<B>,
        relay: R,
        chains: &[u8],
        census: &'static HydroSensorCensus,
        config: &HydroCoolingConfig,
    ) -> Result<Self, HydroSourceError> {
        let (inlet_addr, outlet_addr) = hydro_water_pair_addresses(census, config);
        let inner = LivePicHydroSensorSource::new(ctrlboard_bus, relay, chains.to_vec(), census)?;
        Ok(Self {
            inner,
            census,
            chains: chains.to_vec(),
            inlet_addr,
            outlet_addr,
        })
    }
}

impl<B: HydroTempRegisterBus + Send, R: Pic1704RelayTransport + Send> HydroSensorSource
    for LivePicDaemonHydroSource<B, R>
{
    fn acquire(&mut self, tick: u64) -> HydroSensorReadings {
        let (ctrl_samples, chain_pic_samples, pass_errors) = self.inner.acquire_detailed();
        let find_sample = |addr: u8| -> Option<WaterTempSample> {
            ctrl_samples
                .iter()
                .chain(chain_pic_samples.iter().flat_map(|(_, s)| s.iter()))
                .find(|s| s.i2c_addr == addr)
                .map(|s| WaterTempSample {
                    tick,
                    temp_c: s.temp_c,
                })
        };
        let inlet_water = find_sample(self.inlet_addr);
        let outlet_water = find_sample(self.outlet_addr);
        let per_chain: Vec<ChainCooling> = chain_pic_samples
            .into_iter()
            .filter(|(_, samples)| !samples.is_empty())
            .map(|(chain, samples)| ChainCooling {
                chain,
                chip_max: None,
                board_c: Vec::new(),
                pic_c: samples
                    .into_iter()
                    .map(|s| WaterTempSample {
                        tick,
                        temp_c: s.temp_c,
                    })
                    .collect(),
            })
            .collect();
        HydroSensorReadings {
            inlet_water,
            outlet_water,
            inlet_board: None,
            outlet_board: None,
            per_chain,
            flow: None,
            s9_average: None,
            errors: HydroBusErrors {
                per_address: pass_errors
                    .iter()
                    .filter_map(|e| match e {
                        HydroSourceError::Bus { addr, .. } => Some((*addr, 1)),
                        HydroSourceError::Unproven { .. } => None,
                    })
                    .collect(),
                timeouts: 0,
            },
        }
    }

    fn declares(&self) -> &'static HydroSensorCensus {
        self.census
    }
}

/// Live Class-C daemon sensor source bridging [`LiveBusSwitchHydroSource`]
/// (exclusive bus-switch mux sweep with EEPROM `0x50..=0x57` write-deny) into
/// [`HydroSensorReadings`]. Fails closed on any mux/read fault.
pub struct LiveBusSwitchDaemonHydroSource<T: SwitchTransport + Send> {
    inner: LiveBusSwitchHydroSource<T>,
    census: &'static HydroSensorCensus,
    chains: Vec<u8>,
    inlet_addr: u8,
    outlet_addr: u8,
}

impl<T: SwitchTransport + Send> LiveBusSwitchDaemonHydroSource<T> {
    pub fn new(
        census: &'static HydroSensorCensus,
        chains: &[u8],
        config: &HydroCoolingConfig,
        transport: T,
    ) -> Result<Self, HydroSourceError> {
        let (inlet_addr, outlet_addr) = hydro_water_pair_addresses(census, config);
        let inner = LiveBusSwitchHydroSource::new(census, chains.to_vec(), transport)?;
        Ok(Self {
            inner,
            census,
            chains: chains.to_vec(),
            inlet_addr,
            outlet_addr,
        })
    }
}

impl<T: SwitchTransport + Send> HydroSensorSource for LiveBusSwitchDaemonHydroSource<T> {
    fn acquire(&mut self, tick: u64) -> HydroSensorReadings {
        let pass = self.inner.acquire();
        let errors = HydroBusErrors {
            per_address: pass
                .errors
                .iter()
                .filter_map(|e| match e {
                    HydroSourceError::Bus { addr, .. } => Some((*addr, 1)),
                    HydroSourceError::Unproven { .. } => None,
                })
                .collect(),
            timeouts: 0,
        };
        if !pass.errors.is_empty() || pass.samples.is_empty() {
            return HydroSensorReadings {
                errors,
                ..HydroSensorReadings::default()
            };
        }
        let by_addr = |addr: u8| -> Option<WaterTempSample> {
            pass.samples
                .iter()
                .find(|s| s.i2c_addr == addr)
                .map(|s| WaterTempSample {
                    tick,
                    temp_c: s.temp_c,
                })
        };
        let (inlet_water, outlet_water) =
            if let (Some(i), Some(o)) = (by_addr(self.inlet_addr), by_addr(self.outlet_addr)) {
                (Some(i), Some(o))
            } else {
                // Bus-switch rosters where all channels share 0x4C (e.g. S21+ Hydro / S21e XP Hydro):
                // pair declared "front" (inlet) and "back" (outlet) placements without inventing channels.
                let front_min = self
                    .census
                    .per_chain_board
                    .iter()
                    .zip(pass.samples.iter())
                    .filter(|(slot, _)| slot.placement.contains("front"))
                    .map(|(_, s)| s.temp_c)
                    .min()
                    .map(|temp_c| WaterTempSample { tick, temp_c });
                let back_max = self
                    .census
                    .per_chain_board
                    .iter()
                    .zip(pass.samples.iter())
                    .filter(|(slot, _)| slot.placement.contains("back"))
                    .map(|(_, s)| s.temp_c)
                    .max()
                    .map(|temp_c| WaterTempSample { tick, temp_c });
                (front_min, back_max)
            };
        let slots_per_chain = self.census.per_chain_board.len().min(8);
        let mut per_chain = Vec::new();
        if slots_per_chain > 0 {
            for (idx, &chain) in self.chains.iter().enumerate() {
                let start = idx * slots_per_chain;
                let end = (start + slots_per_chain).min(pass.samples.len());
                if start < end {
                    per_chain.push(ChainCooling {
                        chain,
                        chip_max: None,
                        board_c: pass.samples[start..end]
                            .iter()
                            .map(|s| WaterTempSample {
                                tick,
                                temp_c: s.temp_c,
                            })
                            .collect(),
                        pic_c: Vec::new(),
                    });
                }
            }
        }
        HydroSensorReadings {
            inlet_water,
            outlet_water,
            inlet_board: None,
            outlet_board: None,
            per_chain,
            flow: None,
            s9_average: None,
            errors,
        }
    }

    fn declares(&self) -> &'static HydroSensorCensus {
        self.census
    }
}

/// True ONLY on real Zynq / Amlogic Linux miner hardware (confirmed via
/// `/proc/device-tree/compatible`), preventing x86_64 host CI / workstations
/// from accidentally probing unrelated desktop `/dev/i2c-*` adapters.
fn is_linux_miner_hardware() -> bool {
    let Ok(bytes) = std::fs::read("/proc/device-tree/compatible") else {
        return false;
    };
    let text = String::from_utf8_lossy(&bytes);
    text.contains("xlnx,zynq") || text.contains("amlogic")
}

/// Attempt to bind a live Linux `/dev/i2c-*` sensor transport for `census`.
///
/// - Class B (`DirectI2c`): opens `I2cServiceHydroTempBus` (EEPROM `0x50..=0x57` write-deny).
/// - Class A (`ViaPic`): opens `I2cServicePic1704Relay` (+ optional ctrlboard `I2cServiceHydroTempBus`).
/// - Class C (`ViaBusSwitch`): opens `LinuxI2cSwitchTransport` (EEPROM `0x50..=0x57` write-deny).
/// - Class D (`LawOnly`): returns `DaemonHydroSource` (`NoSensorLawSource`).
///
/// Returns `None` whenever Linux miner DT or `/dev/i2c-*` nodes are absent so
/// callers cleanly fall back fail-closed to [`RefusingHydroBus`].
pub fn resolve_live_linux_source(
    census: &'static HydroSensorCensus,
    chains: &[u8],
    config: &HydroCoolingConfig,
) -> Option<Box<dyn HydroSensorSource>> {
    if !is_linux_miner_hardware() {
        return None;
    }
    let probe_buses = [0u8, 1u8];
    match DaemonHydroSourceClass::for_census(census) {
        DaemonHydroSourceClass::DirectLm75 => {
            for bus in probe_buses {
                if !Path::new(&format!("/dev/i2c-{bus}")).exists() {
                    continue;
                }
                if let Ok(i2c) = I2cServiceHydroTempBus::open_linux_i2c(bus) {
                    return Some(Box::new(DaemonHydroSource::new(i2c, census, config)));
                }
            }
            None
        }
        DaemonHydroSourceClass::Pic => {
            for bus in probe_buses {
                if !Path::new(&format!("/dev/i2c-{bus}")).exists() {
                    continue;
                }
                let denylist: Vec<u8> = (0x50..=0x57).collect();
                let Ok(service) =
                    dcentrald_hal::i2c::spawn_i2c_service_no_register_touch_with_denylist(
                        bus, denylist,
                    )
                else {
                    continue;
                };
                let Ok(relay) = I2cServicePic1704Relay::from_service(service.clone(), 0x20) else {
                    continue;
                };
                let ctrl = (!census.ctrlboard.is_empty())
                    .then(|| I2cServiceHydroTempBus::from_service(service));
                if let Ok(source) =
                    LivePicDaemonHydroSource::new(ctrl, relay, chains, census, config)
                {
                    return Some(Box::new(source));
                }
            }
            None
        }
        DaemonHydroSourceClass::BusSwitch => {
            for bus in probe_buses {
                if !Path::new(&format!("/dev/i2c-{bus}")).exists() {
                    continue;
                }
                if let Ok(transport) = LinuxI2cSwitchTransport::open_linux_i2c(bus) {
                    if let Ok(source) =
                        LiveBusSwitchDaemonHydroSource::new(census, chains, config, transport)
                    {
                        return Some(Box::new(source));
                    }
                }
            }
            None
        }
        DaemonHydroSourceClass::LawOnly => Some(Box::new(DaemonHydroSource::new(
            RefusingHydroBus,
            census,
            config,
        ))),
    }
}

/// The daemon-side construction plan, computed PURE from config + registry
/// + wire identity so both the thermal task (construction) and the P0
/// preflight (readiness arm) evaluate the same decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HydroOwnerPlan {
    /// `[thermal.hydro].enabled = false` — byte-identical daemon; not an
    /// error, nothing is logged loudly.
    OperatorGateDisabled,
    /// The three-key admission held: construct the owner (class named).
    Admitted {
        board_target: &'static str,
        census_row: &'static str,
        class: DaemonHydroSourceClass,
    },
    /// Construction refused (fail-closed, loud — the daemon logs the
    /// reason at the construction site).
    Refused {
        board_target: String,
        reason: String,
    },
}

/// Evaluate the three-key admission + source class (pure; §2.5).
pub fn plan_hydro_owner(
    declared_medium: Option<CoolingMedium>,
    board_target: &str,
    wire_identity: Option<&str>,
    config: &HydroCoolingConfig,
) -> HydroOwnerPlan {
    match decide_hydro_admission(declared_medium, board_target, wire_identity, config) {
        HydroAdmissionDecision::Admitted(unit) => HydroOwnerPlan::Admitted {
            board_target: unit.row.board_target,
            census_row: unit.census.row,
            class: DaemonHydroSourceClass::for_census(unit.census),
        },
        HydroAdmissionDecision::OperatorGateDisabled => HydroOwnerPlan::OperatorGateDisabled,
        HydroAdmissionDecision::Refused(refusal) => HydroOwnerPlan::Refused {
            board_target: board_target.to_string(),
            reason: format!("{refusal:?}"),
        },
    }
}

impl HydroOwnerPlan {
    /// True iff the thermal task should construct the owner.
    pub const fn is_admitted(&self) -> bool {
        matches!(self, HydroOwnerPlan::Admitted { .. })
    }
}

/// Construct the owner per the plan (thermal-task site, next to
/// `ThermalController::new`). Logs the decision loudly on admission and
/// refusal; returns `None` for every non-admitted plan.
///
/// When called with the default [`RefusingHydroBus`] placeholder on live
/// Zynq/Amlogic hardware, this automatically attempts to bind the live Linux
/// sensor transport for the row's class (Class A PIC1704 relay, Class B direct
/// LM75A, Class C bus-switch mux, all with EEPROM `0x50..=0x57` write-deny)
/// and falls back fail-closed to [`RefusingHydroBus`] if Linux I2C/FPGA nodes
/// are absent.
pub fn construct_owner<B: HydroTempRegisterBus + Send + 'static>(
    declared_medium: Option<CoolingMedium>,
    board_target: &str,
    wire_identity: Option<&str>,
    config: &HydroCoolingConfig,
    chains: &[u8],
    bus: B,
) -> Option<HydroCoolingOwner> {
    let plan = plan_hydro_owner(declared_medium, board_target, wire_identity, config);
    match plan {
        HydroOwnerPlan::OperatorGateDisabled => None,
        HydroOwnerPlan::Refused {
            board_target,
            reason,
        } => {
            tracing::warn!(
                board_target = %board_target,
                reason = %reason,
                "hydro cooling owner construction REFUSED (fail-closed; three-key admission, \
                 HYDRO-PLATFORM-DESIGN §2.5) — the supervisor hydro feeds stay None and the \
                 hydro rungs fail closed under [thermal.supervisor].hydro_configured"
            );
            None
        }
        HydroOwnerPlan::Admitted {
            census_row, class, ..
        } => {
            let census = hydro_census_row(census_row)?;
            let mut live_bound = false;
            let source: Box<dyn HydroSensorSource> =
                if TypeId::of::<B>() == TypeId::of::<RefusingHydroBus>() {
                    if let Some(live) = resolve_live_linux_source(census, chains, config) {
                        live_bound = true;
                        live
                    } else {
                        Box::new(DaemonHydroSource::new(bus, census, config))
                    }
                } else {
                    Box::new(DaemonHydroSource::new(bus, census, config))
                };
            construct_owner_with_source(
                declared_medium,
                board_target,
                wire_identity,
                config,
                chains,
                source,
                live_bound,
                class,
            )
        }
    }
}

/// Construct a [`HydroCoolingOwner`] with an explicitly supplied live or
/// test-injected [`HydroSensorSource`] under the full 3-key admission contract.
pub fn construct_owner_with_source(
    declared_medium: Option<CoolingMedium>,
    board_target: &str,
    wire_identity: Option<&str>,
    config: &HydroCoolingConfig,
    chains: &[u8],
    source: Box<dyn HydroSensorSource>,
    live_bound: bool,
    class: DaemonHydroSourceClass,
) -> Option<HydroCoolingOwner> {
    let admitted =
        decide_hydro_admission(declared_medium, board_target, wire_identity, config).admitted()?;
    let census_row = admitted.census.row;
    match HydroCoolingOwner::new(admitted, chains, config.clone(), source) {
        Ok(owner) => {
            tracing::info!(
                board_target,
                census_row,
                source_class = class.label(),
                live_transport = live_bound,
                chains = ?chains,
                "hydro cooling owner CONSTRUCTED (3-key admission satisfied)"
            );
            Some(owner)
        }
        Err(error) => {
            tracing::warn!(
                board_target,
                error = ?error,
                "hydro cooling owner construction failed (fail-closed)"
            );
            None
        }
    }
}

/// Pure ladder-escalation decision (the THERMAL-7/8 pattern): a hydro
/// `CutHashPower`/`SafeStop` emission escalates the reconciled thermal
/// action to `EmergencyShutdown` unless a terminal response was already
/// chosen — never the reverse (an advisory `Hold` never cuts).
pub fn hydro_ladder_escalates(
    hydro_action: Option<HydroOwnerAction>,
    action_already_terminal: bool,
) -> Option<HydroOwnerAction> {
    match hydro_action {
        Some(
            action @ (HydroOwnerAction::CutHashPower { .. } | HydroOwnerAction::SafeStop { .. }),
        ) if !action_already_terminal => Some(action),
        _ => None,
    }
}

/// Read-only dispatch access to the actual thermal owner and its monotonic
/// clock. A missing, busy or retired owner cannot authorize a commit.
/// The thermal task alone owns the strong handle and the reset operation.
#[derive(Debug)]
pub struct HydroWaterPermit {
    epoch: Instant,
    owner: OnceLock<Weak<Mutex<HydroCoolingOwner>>>,
}

impl HydroWaterPermit {
    pub fn new(epoch: Instant) -> Arc<Self> {
        Arc::new(Self {
            epoch,
            owner: OnceLock::new(),
        })
    }

    pub fn bind_owner(&self, owner: HydroCoolingOwner) -> Option<Arc<Mutex<HydroCoolingOwner>>> {
        let owner = Arc::new(Mutex::new(owner));
        self.owner.set(Arc::downgrade(&owner)).ok()?;
        Some(owner)
    }

    pub fn allows_work_commit(&self) -> bool {
        self.with_work_commit(|| ()).is_some()
    }

    /// Check inside the hardware execution fence, immediately before a send.
    /// A reset takes the same owner lock, so it cannot acknowledge while a
    /// send admitted before it is in progress. Acquisition is never waited
    /// on from the dispatcher.
    pub fn gate_work_commit<T, E>(
        permit: Option<&Self>,
        commit: impl FnOnce() -> Result<T, E>,
    ) -> Result<Option<T>, E> {
        match permit {
            Some(permit) => permit.with_work_commit(commit).transpose(),
            None => commit().map(Some),
        }
    }

    fn with_work_commit<T>(&self, commit: impl FnOnce() -> T) -> Option<T> {
        self.with_work_commit_at(|| self.epoch.elapsed().as_secs(), commit)
    }

    fn with_work_commit_at<T>(
        &self,
        now_s: impl FnOnce() -> u64,
        commit: impl FnOnce() -> T,
    ) -> Option<T> {
        let owner = self.owner.get()?.upgrade()?;
        let owner = owner.try_lock().ok()?;
        owner.mining().permits_work(now_s()).then(commit)
    }
}

/// Handle one operator reset request at the thermal-task site: mint the
/// token through the §4.2 operator surface, clear BOTH gates, audit the
/// act. Returns the human result string for the REST ack.
pub fn operator_reset_after_physical_verification(
    owner: &mut HydroCoolingOwner,
    now_s: u64,
) -> String {
    let token: OperatorResetToken =
        dcentrald_common::hydro_cooling_feedback::operator_reset_token_for_operator_surface();
    let row = owner.row().board_target;
    owner.operator_reset(token, now_s);
    tracing::info!(
        board_target = row,
        "hydro operator reset: gates re-armed CLOSED after acknowledged physical verification \
         (work resumes only after a fresh passing evaluation)"
    );
    format!("hydro owner {row} re-armed (closed); fresh passing evaluation required before work")
}

// Keep the real adapter name referenced: the production transport for the
// direct pair rides the hal `I2cHydroTempBus` once the serialized I²C
// service exposes a read-only sensor operation (bench-gated).
const _: fn(dcentrald_hal::i2c::I2cBus) -> I2cHydroTempBus = I2cHydroTempBus::new;

#[cfg(test)]
mod tests {
    use super::*;
    use dcentrald_hal::hydro_sensors::HydroSourcePass;

    fn enabled_config() -> HydroCoolingConfig {
        HydroCoolingConfig {
            enabled: true,
            ..HydroCoolingConfig::default()
        }
    }

    #[test]
    fn wire_identity_scan_requires_an_exact_roster_name() {
        let row = liquid_board_row("am2-s21-hydro").unwrap();
        let mut page = vec![0u8; 256];
        // Foreign/garbage page: no admission.
        assert_eq!(hydro_wire_identity_from_eeprom_page(&page, row), None);
        page[10..18].copy_from_slice(b"HHB68501");
        assert_eq!(
            hydro_wire_identity_from_eeprom_page(&page, row),
            Some("HHB68501")
        );
        // A NEAR miss never admits (exact contiguous match only).
        let mut near = vec![0u8; 256];
        near[4..12].copy_from_slice(b"HHB6850X");
        assert_eq!(hydro_wire_identity_from_eeprom_page(&near, row), None);
        // An all-0xFF page is an absent board, not an identity.
        let blank = vec![0xFF; 256];
        assert_eq!(hydro_wire_identity_from_eeprom_page(&blank, row), None);
        // The S9 law-only roster has no names to scan.
        let s9 = liquid_board_row("am1-s9-hydro").unwrap();
        assert!(s9.board_names.is_empty());
    }

    #[test]
    fn plan_matrix_gates_off_and_refuses_loudly_and_admits_with_all_three_keys() {
        // Gate off: byte-identical daemon, never an error.
        let disabled = HydroCoolingConfig::default();
        assert_eq!(
            plan_hydro_owner(
                Some(CoolingMedium::Hydro),
                "am2-s21-hydro",
                Some("HHB68601"),
                &disabled
            ),
            HydroOwnerPlan::OperatorGateDisabled
        );
        // Air-declared registry on a hydro row: refused unless acknowledged.
        assert!(matches!(
            plan_hydro_owner(None, "am2-s21-hydro", Some("HHB68601"), &enabled_config()),
            HydroOwnerPlan::Refused { .. }
        ));
        let acknowledged = HydroCoolingConfig {
            acknowledge_air_cooled_override: true,
            ..enabled_config()
        };
        assert!(matches!(
            plan_hydro_owner(None, "am2-s21-hydro", Some("HHB68601"), &acknowledged),
            HydroOwnerPlan::Admitted { .. }
        ));
        // Foreign wire identity: refused.
        assert!(matches!(
            plan_hydro_owner(
                Some(CoolingMedium::Hydro),
                "am2-s21-hydro",
                Some("BHB68603"),
                &enabled_config()
            ),
            HydroOwnerPlan::Refused { .. }
        ));
        // All three keys: admitted with the census class (row #10 = A).
        let plan = plan_hydro_owner(
            Some(CoolingMedium::Hydro),
            "am2-s21-hydro",
            Some("HHB68601"),
            &enabled_config(),
        );
        assert_eq!(
            plan,
            HydroOwnerPlan::Admitted {
                board_target: "am2-s21-hydro",
                census_row: "am2-s21-hydro",
                class: DaemonHydroSourceClass::Pic,
            }
        );
        // Row #14 = B; row #13 = C; row #1 = D.
        assert_eq!(
            DaemonHydroSourceClass::for_census(hydro_census_row("am2-s19xp-plus-hydro").unwrap()),
            DaemonHydroSourceClass::DirectLm75
        );
        assert_eq!(
            DaemonHydroSourceClass::for_census(hydro_census_row("am2-s21e-xp-hydro").unwrap()),
            DaemonHydroSourceClass::BusSwitch
        );
        assert_eq!(
            DaemonHydroSourceClass::for_census(hydro_census_row("am1-s9-hydro").unwrap()),
            DaemonHydroSourceClass::LawOnly
        );
    }

    #[test]
    fn shared_board_names_admit_under_their_declared_row() {
        // The wave-3 adjudication: HHB68701 under BOTH row #10 (stock) and
        // row #14 (VNish); H6HB70601 under BOTH #11 and #13. The
        // operator-declared row picks the roster; the differing censuses
        // are the bench discriminator.
        for (target, name, census_row) in [
            ("am2-s21-hydro", "HHB68701", "am2-s21-hydro"),
            ("am2-s19xp-plus-hydro", "HHB68701", "am2-s19xp-plus-hydro"),
            ("am2-s21xp-hydro", "H6HB70601", "am2-s21xp-hydro"),
            ("am2-s21e-xp-hydro", "H6HB70601", "am2-s21e-xp-hydro"),
        ] {
            let plan = plan_hydro_owner(
                Some(CoolingMedium::Hydro),
                target,
                Some(name),
                &enabled_config(),
            );
            let HydroOwnerPlan::Admitted {
                census_row: got, ..
            } = plan
            else {
                panic!("{target} / {name} must admit");
            };
            assert_eq!(got, census_row);
        }
    }

    /// A scripted bus double: per-(chip, addr) values (test injection for
    /// the future transport; the default daemon bus is the refuser).
    #[derive(Default, Clone)]
    struct ScriptedBus {
        values: std::collections::HashMap<
            (
                dcentrald_common::hydro_cooling_feedback::HydroSensorChip,
                u8,
            ),
            i16,
        >,
    }

    impl HydroTempRegisterBus for ScriptedBus {
        fn read_temperature_register(
            &mut self,
            chip: dcentrald_common::hydro_cooling_feedback::HydroSensorChip,
            i2c_addr: u8,
        ) -> Result<i16, HydroSourceError> {
            self.values
                .get(&(chip, i2c_addr))
                .copied()
                .ok_or(HydroSourceError::Bus {
                    addr: i2c_addr,
                    detail: "scripted absent",
                })
        }
    }

    #[test]
    fn exact_s19_gen1_pass_maps_the_held_pic_pair_and_keeps_missing_channels_absent() {
        use dcentrald_common::hydro_cooling_feedback::HydroSensorChip;
        let census = hydro_census_row("am2-s19-hydro").unwrap();
        let config = HydroCoolingConfig::default();
        assert_eq!(hydro_water_pair_addresses(census, &config), (0x48, 0x49));
        assert!(census
            .per_chain_pic
            .iter()
            .any(|slot| slot.i2c_addr == 0x48));
        assert!(census
            .per_chain_pic
            .iter()
            .any(|slot| slot.i2c_addr == 0x49));
        let mut source = DaemonHydroSource::new(RefusingHydroBus, census, &config);
        // An explicitly injected acquired pass is mapped by the production
        // adapter. This does not claim that a PIC transport acquired it.
        let pass = HydroSourcePass {
            samples: vec![
                HydroRawSample {
                    chip: HydroSensorChip::Lm75a,
                    i2c_addr: 0x48,
                    temp_c: 30,
                },
                HydroRawSample {
                    chip: HydroSensorChip::Lm75a,
                    i2c_addr: 0x49,
                    temp_c: 34,
                },
            ],
            errors: Vec::new(),
        };
        let readings = source.readings_from_pass(pass.clone(), 7);
        assert_eq!(
            readings.inlet_water,
            Some(WaterTempSample {
                tick: 7,
                temp_c: 30
            })
        );
        assert_eq!(
            readings.outlet_water,
            Some(WaterTempSample {
                tick: 7,
                temp_c: 34
            })
        );
        assert!(readings.per_chain.is_empty());
        assert!(readings.flow.is_none());

        let hinted = HydroCoolingConfig {
            inlet_role_hint: Some(dcentrald_thermal::hydro_config::HydroChannelMap {
                inlet_water_addr: 0x49,
                outlet_water_addr: 0x48,
            }),
            ..config
        };
        assert_eq!(hinted.validate_inlet_role_hint(census), Ok(()));
        let reversed = DaemonHydroSource::new(RefusingHydroBus, census, &hinted);
        let readings = reversed.readings_from_pass(pass, 8);
        assert_eq!(
            readings.inlet_water,
            Some(WaterTempSample {
                tick: 8,
                temp_c: 34
            })
        );
        assert_eq!(
            readings.outlet_water,
            Some(WaterTempSample {
                tick: 8,
                temp_c: 30
            })
        );

        let missing_outlet = HydroSourcePass {
            samples: vec![
                HydroRawSample {
                    chip: HydroSensorChip::Lm75a,
                    i2c_addr: 0x48,
                    temp_c: 30,
                },
                // A different generation's address cannot fill the hole.
                HydroRawSample {
                    chip: HydroSensorChip::Lm75a,
                    i2c_addr: 0x4C,
                    temp_c: 31,
                },
            ],
            errors: vec![HydroSourceError::Bus {
                addr: 0x49,
                detail: "injected NAK",
            }],
        };
        let readings = source.readings_from_pass(missing_outlet, 9);
        assert_eq!(
            readings.inlet_water,
            Some(WaterTempSample {
                tick: 9,
                temp_c: 30
            })
        );
        assert_eq!(readings.outlet_water, None);
        assert_eq!(readings.errors.per_address, vec![(0x49, 1)]);

        // The production source remains unqualified: changing role mapping
        // cannot turn absent hardware acquisition into a measured reading.
        let readings = source.acquire(10);
        assert!(readings.inlet_water.is_none() && readings.outlet_water.is_none());
        assert!(readings.per_chain.is_empty());
    }

    #[test]
    fn s19_pair_correction_does_not_change_other_census_defaults() {
        for census in dcentrald_common::hydro_cooling_feedback::HYDRO_SENSOR_CENSUS {
            if census.row != "am2-s19-hydro" {
                assert_eq!(
                    hydro_water_pair_addresses(census, &HydroCoolingConfig::default()),
                    (DEFAULT_INLET_WATER_ADDR, DEFAULT_OUTLET_WATER_ADDR),
                    "{} retains its separate integration policy",
                    census.row,
                );
            }
        }
    }

    #[test]
    fn daemon_source_maps_the_direct_pair_by_role_and_refuses_honestly() {
        use dcentrald_common::hydro_cooling_feedback::HydroSensorChip;
        // Row #14 (direct pair): the pair maps to the water roles by the
        // directional pin (0x48 inlet / 0x4C outlet).
        let census = hydro_census_row("am2-s19xp-plus-hydro").unwrap();
        let mut bus = ScriptedBus::default();
        bus.values.insert((HydroSensorChip::Lm75a, 0x48), 30);
        bus.values.insert((HydroSensorChip::Lm75a, 0x4C), 34);
        let mut source =
            DaemonHydroSource::new(bus.clone(), census, &HydroCoolingConfig::default());
        let readings = source.acquire(7);
        assert_eq!(
            readings.inlet_water,
            Some(WaterTempSample {
                tick: 7,
                temp_c: 30
            })
        );
        assert_eq!(
            readings.outlet_water,
            Some(WaterTempSample {
                tick: 7,
                temp_c: 34
            })
        );
        assert_eq!(
            readings.per_chain.len(),
            0,
            "no via-PIC transport at this boundary"
        );
        assert_eq!(readings.errors.per_address, Vec::new());

        // The operator role hint re-labels the SAME roster addresses.
        let hinted = HydroCoolingConfig {
            inlet_role_hint: Some(dcentrald_thermal::hydro_config::HydroChannelMap {
                inlet_water_addr: 0x4C,
                outlet_water_addr: 0x48,
            }),
            ..HydroCoolingConfig::default()
        };
        let mut source = DaemonHydroSource::new(
            ScriptedBus {
                values: bus.values.clone(),
            },
            census,
            &hinted,
        );
        let readings = source.acquire(9);
        assert_eq!(readings.inlet_water.map(|s| s.temp_c), Some(34));
        assert_eq!(readings.outlet_water.map(|s| s.temp_c), Some(30));

        // The refuser: everything absent, honest per-address errors.
        let mut source =
            DaemonHydroSource::new(RefusingHydroBus, census, &HydroCoolingConfig::default());
        let readings = source.acquire(11);
        assert_eq!(readings.inlet_water, None);
        assert_eq!(readings.outlet_water, None);
        assert_eq!(
            readings.errors.per_address.len(),
            2,
            "one error per roster address"
        );
    }

    #[test]
    fn refusing_transport_constructs_an_owner_that_fails_closed() {
        // The wave-3 default: the owner constructs over the refuser and
        // its first tick refuses everything (permit refused, gate latched
        // MonitorLost) — a Hydro-admitted unit can never run unobserved.
        let owner = construct_owner(
            Some(CoolingMedium::Hydro),
            "am2-s19xp-plus-hydro",
            Some("HHB68701"),
            &enabled_config(),
            &[0, 1, 2],
            RefusingHydroBus,
        )
        .expect("construction succeeds over the refusing transport");
        let mut owner = owner;
        let action = owner.tick(1);
        assert_eq!(
            action,
            HydroOwnerAction::CutHashPower {
                cause: dcentrald_common::hydro_cooling_feedback::CutoffCause::MonitorLost
            }
        );
        assert!(!owner.permits_work(1), "fail-closed water permit");
        assert_eq!(owner.snapshot().hydro_inlet_c, None);
    }

    #[test]
    fn ladder_escalation_only_ever_escalates() {
        use dcentrald_common::hydro_cooling_feedback::CutoffCause;
        let hold = hydro_ladder_escalates(Some(HydroOwnerAction::Hold), false);
        assert_eq!(hold, None, "an advisory Hold never escalates");
        let none = hydro_ladder_escalates(None, false);
        assert_eq!(none, None);
        let cut = HydroOwnerAction::CutHashPower {
            cause: CutoffCause::FlowLost,
        };
        assert_eq!(hydro_ladder_escalates(Some(cut), false), Some(cut));
        assert_eq!(
            hydro_ladder_escalates(Some(cut), true),
            None,
            "never weakens an already-terminal response"
        );
    }

    struct S19PermitSource {
        inlet_c: i16,
        outlet_c: i16,
        chip_age_s: u64,
    }

    impl HydroSensorSource for S19PermitSource {
        fn acquire(&mut self, tick: u64) -> HydroSensorReadings {
            use dcentrald_common::hydro_cooling_feedback::{
                FlowObservation, S19_HYDRO_NCT218_ASIC_INDICES,
            };
            use dcentrald_thermal::liquid::{ChainCooling, FlowSample};

            let sample = |temp_c| WaterTempSample { tick, temp_c };
            HydroSensorReadings {
                inlet_water: Some(sample(self.inlet_c + (tick % 2) as i16)),
                outlet_water: Some(sample(self.outlet_c + (tick % 2) as i16)),
                per_chain: vec![ChainCooling {
                    chain: 0,
                    chip_max: Some(WaterTempSample {
                        tick: tick.saturating_sub(self.chip_age_s),
                        temp_c: 40,
                    }),
                    board_c: vec![sample(40); S19_HYDRO_NCT218_ASIC_INDICES.len()],
                    pic_c: vec![sample(30); 2],
                }],
                flow: Some(FlowSample {
                    tick,
                    observation: FlowObservation::Flowing,
                }),
                ..HydroSensorReadings::default()
            }
        }

        fn declares(&self) -> &'static HydroSensorCensus {
            hydro_census_row("am2-s19-hydro").unwrap()
        }
    }

    fn s19_permit_owner(source: S19PermitSource) -> HydroCoolingOwner {
        let config = enabled_config();
        let unit = decide_hydro_admission(
            Some(CoolingMedium::Hydro),
            "am2-s19-hydro",
            Some("HHB28601"),
            &config,
        )
        .admitted()
        .unwrap();
        HydroCoolingOwner::new(unit, &[0], config, Box::new(source)).unwrap()
    }

    #[test]
    fn water_permit_expires_at_s19_fuse_without_another_thermal_poll() {
        use dcentrald_common::hydro_cooling_feedback::CutoffCause;

        let permit = HydroWaterPermit::new(Instant::now());
        let owner = permit
            .bind_owner(s19_permit_owner(S19PermitSource {
                inlet_c: 40,
                outlet_c: 43,
                chip_age_s: 0,
            }))
            .unwrap();
        for tick in (0..=95).step_by(5) {
            assert_eq!(owner.lock().unwrap().tick(tick), HydroOwnerAction::Hold);
        }
        assert_eq!(permit.with_work_commit_at(|| 99, || 7), Some(7));
        assert_eq!(permit.with_work_commit_at(|| 100, || unreachable!()), None::<()>);
        assert_eq!(
            owner.lock().unwrap().tick(101),
            HydroOwnerAction::CutHashPower { cause: CutoffCause::FlowLost }
        );
    }

    #[test]
    fn water_permit_expires_with_the_oldest_required_sample() {
        use dcentrald_common::hydro_cooling_feedback::CutoffCause;

        let permit = HydroWaterPermit::new(Instant::now());
        let owner = permit
            .bind_owner(s19_permit_owner(S19PermitSource {
                inlet_c: 30,
                outlet_c: 32,
                chip_age_s: 3,
            }))
            .unwrap();
        assert_eq!(owner.lock().unwrap().tick(30), HydroOwnerAction::Hold);
        assert_eq!(permit.with_work_commit_at(|| 37, || 7), Some(7));
        assert_eq!(permit.with_work_commit_at(|| 38, || unreachable!()), None::<()>);
        assert_eq!(
            owner.lock().unwrap().tick(39),
            HydroOwnerAction::CutHashPower { cause: CutoffCause::MonitorLost }
        );
    }

    #[test]
    fn water_permit_denies_missing_busy_reset_and_retired_owner() {
        let permit = HydroWaterPermit::new(Instant::now());
        assert!(!permit.allows_work_commit());
        let mut owner = s19_permit_owner(S19PermitSource {
            inlet_c: 30,
            outlet_c: 32,
            chip_age_s: 0,
        });
        let source = owner.bind_live_source();
        let owner = permit.bind_owner(owner).unwrap();
        assert!(!permit.allows_work_commit());
        assert_eq!(owner.lock().unwrap().tick(0), HydroOwnerAction::Hold);
        assert_eq!(
            HydroWaterPermit::gate_work_commit(Some(&permit), || Ok::<_, ()>(7)),
            Ok(Some(7))
        );
        assert!(source.revoke());
        assert_eq!(permit.with_work_commit_at(|| 1, || unreachable!()), None::<()>);

        {
            let mut owner = owner.lock().unwrap();
            assert_eq!(owner.tick(1), HydroOwnerAction::Hold);
            assert_eq!(permit.with_work_commit_at(|| 1, || unreachable!()), None::<()>);
            let _ = operator_reset_after_physical_verification(&mut owner, 1);
        }
        assert_eq!(permit.with_work_commit_at(|| 1, || unreachable!()), None::<()>);
        assert_eq!(owner.lock().unwrap().tick(2), HydroOwnerAction::Hold);
        let guarded = permit.with_work_commit_at(|| 2, || {
            assert!(matches!(owner.try_lock(), Err(std::sync::TryLockError::WouldBlock)));
            7
        });
        assert_eq!(guarded, Some(7));
        drop(owner);
        assert_eq!(permit.with_work_commit_at(|| 2, || unreachable!()), None::<()>);

        assert_eq!(
            HydroWaterPermit::gate_work_commit(None, || Ok::<_, ()>(7)),
            Ok(Some(7))
        );
    }

    #[test]
    fn operator_reset_rearms_closed_through_the_public_surface() {
        let mut owner = construct_owner(
            Some(CoolingMedium::Hydro),
            "am2-s19xp-plus-hydro",
            Some("HHB68701"),
            &enabled_config(),
            &[0, 1, 2],
            RefusingHydroBus,
        )
        .unwrap();
        let _ = owner.tick(1);
        assert!(matches!(
            owner.state(),
            dcentrald_thermal::hydro_owner::HydroOwnerState::Latched { .. }
        ));
        let _ = operator_reset_after_physical_verification(&mut owner, 60);
        assert_eq!(
            owner.state(),
            dcentrald_thermal::hydro_owner::HydroOwnerState::Starting,
            "re-armed CLOSED: Starting, not Observing — a fresh passing evaluation is required"
        );
    }

    #[test]
    fn pass_shape_of_the_default_transport_is_all_absent() {
        // The refuser surfaces per-address bus errors only (never a
        // defaulted sample) on every sensing class — row #10's class-A
        // ctrlboard pair included.
        for row in ["am2-s21-hydro", "am2-s19xp-plus-hydro", "am2-s21e-xp-hydro"] {
            let census = hydro_census_row(row).unwrap();
            let mut source =
                DaemonHydroSource::new(RefusingHydroBus, census, &HydroCoolingConfig::default());
            let readings = source.acquire(3);
            assert!(readings.inlet_water.is_none(), "{row}");
            assert!(readings.outlet_water.is_none(), "{row}");
            assert!(readings.per_chain.is_empty(), "{row}");
            assert!(!readings.errors.per_address.is_empty() || row == "am2-s21e-xp-hydro");
        }
    }

    #[test]
    fn live_class_a_and_class_c_daemon_sources_feed_owner_and_fail_closed_on_faults() {
        use dcentrald_common::hydro_cooling_feedback::CutoffCause;
        use dcentrald_hal::hydro_sensors::s21e_switch::{SensorSlot, SwitchTransport};

        // Host without Zynq/Amlogic DT cleanly falls back to None (fail-closed).
        let s21plus = hydro_census_row("am2-s21plus-hydro").unwrap();
        assert!(resolve_live_linux_source(s21plus, &[0, 1, 2], &enabled_config()).is_none());

        // Live Class A PIC1704 relay transport feeds inlet/outlet & triggers SafeStop on reverse flow (>3C).
        struct ScriptedPicRelay {
            t48: i16,
            t49: i16,
            fail: bool,
        }
        impl Pic1704RelayTransport for ScriptedPicRelay {
            fn exchange_pic_frames(
                &mut self,
                _chain: u8,
                tx: &[u8],
                rx_len: usize,
            ) -> Result<Vec<u8>, HydroSourceError> {
                if self.fail {
                    return Err(HydroSourceError::Bus {
                        addr: 0x48,
                        detail: "injected PIC fault",
                    });
                }
                if rx_len == 2 && tx[3] == 0x3B {
                    Ok(vec![0x3B, 0x01])
                } else if rx_len == 7 && tx[3] == 0x3C {
                    let temp = if tx[4] == 0x48 { self.t48 } else { self.t49 } as u8;
                    let sum: u16 = [0x07u8, 0x3C, 0x01, temp, 0]
                        .iter()
                        .map(|&b| u16::from(b))
                        .sum();
                    Ok(vec![0x07, 0x3C, 0x01, temp, 0, (sum >> 8) as u8, sum as u8])
                } else {
                    Err(HydroSourceError::Bus {
                        addr: 0x20,
                        detail: "unexpected PIC command",
                    })
                }
            }
        }
        let s19 = hydro_census_row("am2-s19-hydro").unwrap();
        let mut pic_src = LivePicDaemonHydroSource::<RefusingHydroBus, _>::new(
            None,
            ScriptedPicRelay {
                t48: 31,
                t49: 34,
                fail: false,
            },
            &[0],
            s19,
            &enabled_config(),
        )
        .unwrap();
        let r = pic_src.acquire(1);
        assert_eq!(r.inlet_water.map(|s| s.temp_c), Some(31));
        assert_eq!(r.outlet_water.map(|s| s.temp_c), Some(34));
        assert_eq!(r.per_chain.len(), 1);
        assert_eq!(r.per_chain[0].pic_c.len(), 2);

        // Class A LivePicDaemonHydroSource on Gen4 am2-s21-hydro publishes measured
        // inlet/outlet (38C / 34C, delta -4C) while keeping chip_max honestly None
        // (fail-closed CutHashPower(MonitorLost) until chip telemetry joins).
        let s21 = hydro_census_row("am2-s21-hydro").unwrap();
        let mut rev_ctrl = ScriptedBus::default();
        rev_ctrl
            .values
            .insert((dcentrald_common::hydro_cooling_feedback::HydroSensorChip::Lm75a, 0x48), 38);
        rev_ctrl
            .values
            .insert((dcentrald_common::hydro_cooling_feedback::HydroSensorChip::Lm75a, 0x4C), 34);
        let rev_src = LivePicDaemonHydroSource::new(
            Some(rev_ctrl),
            ScriptedPicRelay {
                t48: 38,
                t49: 34,
                fail: false,
            },
            &[0],
            s21,
            &enabled_config(),
        )
        .unwrap();
        let mut owner = construct_owner_with_source(
            Some(CoolingMedium::Hydro),
            "am2-s21-hydro",
            Some("HHB68601"),
            &enabled_config(),
            &[0],
            Box::new(rev_src),
            true,
            DaemonHydroSourceClass::Pic,
        )
        .unwrap();
        assert_eq!(
            owner.tick(1),
            HydroOwnerAction::CutHashPower {
                cause: CutoffCause::MonitorLost
            }
        );
        assert!(!owner.permits_work(1));
        assert_eq!(owner.snapshot().hydro_inlet_c, Some(38.0));
        assert_eq!(owner.snapshot().hydro_outlet_c, Some(34.0));
        assert_eq!(owner.snapshot().delta_c, Some(-4.0));

        // With complete per-chain chip telemetry attached, reverse flow (inlet 38 > outlet 34
        // by 4C > 3C) triggers immediate SafeStop { cause: WaterFlowReverse }.
        struct CompleteS21PicSource<B: HydroTempRegisterBus + Send, R: Pic1704RelayTransport + Send>
        {
            inner: LivePicDaemonHydroSource<B, R>,
        }
        impl<B: HydroTempRegisterBus + Send, R: Pic1704RelayTransport + Send> HydroSensorSource
            for CompleteS21PicSource<B, R>
        {
            fn acquire(&mut self, tick: u64) -> HydroSensorReadings {
                let mut r = self.inner.acquire(tick);
                r.inlet_board = Some(WaterTempSample { tick, temp_c: 42 });
                r.outlet_board = Some(WaterTempSample { tick, temp_c: 38 });
                for chain in &mut r.per_chain {
                    chain.chip_max = Some(WaterTempSample { tick, temp_c: 50 });
                    chain.board_c = vec![WaterTempSample { tick, temp_c: 40 }; 2];
                }
                r
            }
            fn declares(&self) -> &'static HydroSensorCensus {
                self.inner.declares()
            }
        }
        let mut rev_ctrl2 = ScriptedBus::default();
        rev_ctrl2
            .values
            .insert((dcentrald_common::hydro_cooling_feedback::HydroSensorChip::Lm75a, 0x48), 38);
        rev_ctrl2
            .values
            .insert((dcentrald_common::hydro_cooling_feedback::HydroSensorChip::Lm75a, 0x4C), 34);
        let full_rev_src = CompleteS21PicSource {
            inner: LivePicDaemonHydroSource::new(
                Some(rev_ctrl2),
                ScriptedPicRelay {
                    t48: 38,
                    t49: 34,
                    fail: false,
                },
                &[0],
                s21,
                &enabled_config(),
            )
            .unwrap(),
        };
        let mut rev_owner = construct_owner_with_source(
            Some(CoolingMedium::Hydro),
            "am2-s21-hydro",
            Some("HHB68601"),
            &enabled_config(),
            &[0],
            Box::new(full_rev_src),
            true,
            DaemonHydroSourceClass::Pic,
        )
        .unwrap();
        assert_eq!(
            rev_owner.tick(1),
            HydroOwnerAction::SafeStop {
                cause: CutoffCause::WaterFlowReverse
            }
        );

        // Live Class C bus-switch transport feeds readings and fails closed on mux mismatch.
        struct ScriptedSwitch {
            mask: u8,
            corrupt: bool,
        }
        impl SwitchTransport for ScriptedSwitch {
            type Error = String;
            fn select(&mut self, _chain: u8, mask: u8) -> Result<u8, Self::Error> {
                self.mask = mask;
                Ok(if self.corrupt { 0 } else { mask })
            }
            fn read_register(&mut self, _chain: u8, slot: SensorSlot) -> Result<u8, Self::Error> {
                Ok(28 + slot.channel * 2)
            }
            fn read_selection(&mut self, _chain: u8) -> Result<u8, Self::Error> {
                Ok(self.mask)
            }
        }
        let mut ok_sw = LiveBusSwitchDaemonHydroSource::new(
            s21plus,
            &[0],
            &enabled_config(),
            ScriptedSwitch {
                mask: 0,
                corrupt: false,
            },
        )
        .unwrap();
        let sw_r = ok_sw.acquire(5);
        assert_eq!(sw_r.inlet_water.map(|s| s.temp_c), Some(28));
        assert_eq!(sw_r.outlet_water.map(|s| s.temp_c), Some(34));
        assert_eq!(sw_r.per_chain.len(), 1);
        assert!(sw_r.errors.per_address.is_empty());

        let mut bad_sw = LiveBusSwitchDaemonHydroSource::new(
            s21plus,
            &[0],
            &enabled_config(),
            ScriptedSwitch {
                mask: 0,
                corrupt: true,
            },
        )
        .unwrap();
        let bad_r = bad_sw.acquire(6);
        assert_eq!(bad_r.inlet_water, None);
        assert_eq!(bad_r.outlet_water, None);
        assert!(!bad_r.errors.per_address.is_empty());
    }
}

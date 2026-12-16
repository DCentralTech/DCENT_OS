//! Sim hydro board — clock-injected sensor schedules + failure knobs for
//! the hydro/immersion cooling-custody platform (round-5 lane L-O,
//! HYDRO-PLATFORM-DESIGN §5.2). `sim-hal` only; host-only; never a
//! hardware claim.
//!
//! `SimHydroBoard` emulates the LM75A / NCT218 / TMP451 temperature
//! REGISTERS of one §1.5 census row: each roster slot carries a
//! clock-injected schedule (`set_schedule`) that drives BOTH the value
//! and (through the reader's clock) the freshness paths, plus the §5.2
//! failure-scenario knobs:
//!
//! - `freeze_channel` — frozen feed (the value stops following the
//!   schedule; the owner's TR-6 watchdog sees a present-but-frozen
//!   channel),
//! - `drop_channel` — absent channel (bus NAK),
//! - `reverse_pair` — inlet/outlet swap (→ reverse-flow trip),
//! - `overheat_ramp` — ladder walk,
//! - `select_segment` — the class-C bus-switch segment-select register
//!   emulation (only the selected 0x4C segment answers).
//!
//! `stale_tick`/monitor-loss is covered by NOT advancing the board clock
//! while the caller's tick moves (clock injection), and `interlock_trip`
//! is the OWNER's external-trip API (`hydro_owner::external_trip`),
//! tested at the thermal layer — neither is a sensor-register knob.
//!
//! The replay test re-verifies the census rosters + law constants against
//! the ORACLE-CLASS fixture `emu-twin/corpus/stock_immersion_hydro_policy.json`
//! (test oracle only, per the fixture's own banner law — vendor-derived
//! values never become shipped DCENT_OS defaults; here they only pin that
//! the shipped constants still match what the vendor bytes say).

use dcentrald_common::hydro_cooling_feedback::{
    HydroSensorAccess, HydroSensorCensus, HydroSensorChip,
};

use crate::hydro_sensors::{
    HydroSourceError, HydroTempRegisterBus, LM75A_TEMP_REGISTER, TMP451_LOCAL_TEMP_REGISTER,
};

/// One roster slot of the simulated board.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HydroSimSlot {
    /// `per_chain_pic[index]` (topol `pic.sensor[]`).
    PicChain(usize),
    /// `per_chain_board[index]` (topol `chain.sensor[]`).
    BoardChain(usize),
    /// `ctrlboard[index]` (topol `ctrlboardsensor[]`).
    Ctrlboard(usize),
}

#[derive(Debug, Clone)]
struct SimSlotState {
    chip: HydroSensorChip,
    addr: u8,
    access: HydroSensorAccess,
    /// Clock-injected schedule: sorted `(tick, temp_c)` steps; the value
    /// is the last step at-or-before the board clock and HOLDS after.
    schedule: Vec<(u64, i16)>,
    frozen: bool,
    dropped: bool,
    /// Class-C segment index (bus-switch rows: every slot shares 0x4C).
    segment: u8,
}

/// Simulated hydro sensor board for one census row (§5.2). Implements
/// [`HydroTempRegisterBus`], so the real §2.3 source classes run against
/// it unchanged on the host.
#[derive(Debug, Clone)]
pub struct SimHydroBoard {
    census: &'static HydroSensorCensus,
    clock_tick: u64,
    slots: Vec<SimSlotState>,
    selected_segment: u8,
}

/// Default idle temperature every slot's implicit schedule starts at.
const SIM_DEFAULT_TEMP_C: i16 = 25;

impl SimHydroBoard {
    /// Build the board for one census row (law-only rows build an empty
    /// board — no sensors to emulate, honestly).
    pub fn new(census: &'static HydroSensorCensus) -> Self {
        let mut slots = Vec::new();
        for (index, sensor) in census.per_chain_pic.iter().enumerate() {
            let chip = match sensor.stock_type {
                "TMP451" => HydroSensorChip::Tmp451,
                _ => HydroSensorChip::Lm75a,
            };
            slots.push(SimSlotState {
                chip,
                addr: sensor.i2c_addr,
                access: HydroSensorAccess::ViaPic,
                schedule: Vec::new(),
                frozen: false,
                dropped: false,
                segment: 0,
            });
        }
        for (index, slot) in census.per_chain_board.iter().enumerate() {
            slots.push(SimSlotState {
                chip: slot.chip,
                addr: slot.i2c_addr,
                access: slot.access,
                schedule: Vec::new(),
                frozen: false,
                dropped: false,
                segment: index as u8,
            });
        }
        for (index, slot) in census.ctrlboard.iter().enumerate() {
            slots.push(SimSlotState {
                chip: slot.chip,
                addr: slot.i2c_addr,
                access: slot.access,
                schedule: Vec::new(),
                frozen: false,
                dropped: false,
                segment: index as u8,
            });
        }
        Self { census, clock_tick: 0, slots, selected_segment: 0 }
    }

    /// The census row this board emulates.
    pub const fn census(&self) -> &'static HydroSensorCensus {
        self.census
    }

    /// The injected clock (the reader stamps its samples; NOT advancing
    /// the board while the caller's tick moves is the stale-feed path).
    pub const fn clock_tick(&self) -> u64 {
        self.clock_tick
    }

    /// Advance the injected clock (monotonic; a lower value is ignored).
    pub fn advance(&mut self, to_tick: u64) {
        self.clock_tick = self.clock_tick.max(to_tick);
    }

    fn slot_index(&self, slot: HydroSimSlot) -> Option<usize> {
        let pic_len = self.census.per_chain_pic.len();
        let board_len = self.census.per_chain_board.len();
        let index = match slot {
            HydroSimSlot::PicChain(i) if i < pic_len => i,
            HydroSimSlot::BoardChain(i) if i < board_len => pic_len + i,
            HydroSimSlot::Ctrlboard(i) if i < self.census.ctrlboard.len() => pic_len + board_len + i,
            _ => return None,
        };
        Some(index)
    }

    /// Program a clock-injected schedule for one slot
    /// (`[(t0, 30), (t1, 31.5-as-i16 …)]` — integer °C steps; the value
    /// holds after the last step). Steps are stored sorted by tick.
    pub fn set_schedule(&mut self, slot: HydroSimSlot, mut steps: Vec<(u64, i16)>) {
        steps.sort_by_key(|(tick, _)| *tick);
        if let Some(index) = self.slot_index(slot) {
            self.slots[index].schedule = steps;
        }
    }

    /// Freeze one channel: the value stops following the schedule at the
    /// CURRENT reading (a present-but-frozen feed — the TR-6 case).
    pub fn freeze_channel(&mut self, slot: HydroSimSlot) {
        if let Some(index) = self.slot_index(slot) {
            let clock = self.clock_tick;
            let value = self.slot_value(&self.slots[index], clock);
            self.slots[index].frozen = true;
            self.slots[index].schedule = vec![(0, value)];
        }
    }

    /// Drop one channel: the address NAKs (absent — honest-None at the
    /// acquisition boundary).
    pub fn drop_channel(&mut self, slot: HydroSimSlot) {
        if let Some(index) = self.slot_index(slot) {
            self.slots[index].dropped = true;
        }
    }

    /// Reverse the inlet/outlet pair: swaps the two slots' schedules —
    /// the ctrlboard pair where the census carries one (the pinned G4
    /// direct pair 0x48/0x4C), else the first two PIC slots (the G1
    /// pinned 0x48/0x49 pair). Returns whether a pair existed to swap.
    pub fn reverse_pair(&mut self) -> bool {
        let pair: [usize; 2] = if self.census.ctrlboard.len() >= 2 {
            let base = self.census.per_chain_pic.len() + self.census.per_chain_board.len();
            [base, base + 1]
        } else if self.census.per_chain_pic.len() >= 2 {
            [0, 1]
        } else {
            return false;
        };
        // Swap the CHANNELS' values only (the pipes are reversed — the
        // sensor at the inlet position now measures outlet water); the
        // sensor identities (chip/address/access/segment) stay put.
        let (a, b) = self.slots.split_at_mut(pair[1]);
        std::mem::swap(&mut a[pair[0]].schedule, &mut b[0].schedule);
        std::mem::swap(&mut a[pair[0]].frozen, &mut b[0].frozen);
        std::mem::swap(&mut a[pair[0]].dropped, &mut b[0].dropped);
        true
    }

    /// Program a +`per_tick_c` °C/tick ramp from `start_c` on the water
    /// pair (ctrlboard pair where carried, else the first two PIC slots)
    /// — the §5.2 ladder-walk knob (bench card C7 replay).
    pub fn overheat_ramp(&mut self, start_c: i16, per_tick_c: i16) {
        let step = per_tick_c.max(1);
        let pair: [(HydroSimSlot, i16); 2] = if self.census.ctrlboard.len() >= 2 {
            [(HydroSimSlot::Ctrlboard(0), start_c), (HydroSimSlot::Ctrlboard(1), start_c + 4)]
        } else if self.census.per_chain_pic.len() >= 2 {
            [(HydroSimSlot::PicChain(0), start_c), (HydroSimSlot::PicChain(1), start_c + 4)]
        } else {
            return;
        };
        // Ramp both channels to 100 °C (the ceiling any law must have cut
        // at long before); the +4 offset keeps a healthy delta signature
        // while the absolute temperature walks the ladder.
        for (slot, base) in pair {
            let steps = (0..=((100 - start_c).max(0) as u64 / step as u64))
                .map(|tick| (tick * 5, base + step * tick as i16))
                .collect();
            self.set_schedule(slot, steps);
        }
    }

    /// Class-C segment select (the switch's select-register emulation):
    /// only the selected 0x4C segment answers afterwards.
    pub fn select_segment(&mut self, segment: u8) {
        self.selected_segment = segment;
    }

    fn slot_value(&self, slot: &SimSlotState, clock: u64) -> i16 {
        slot.schedule
            .iter()
            .take_while(|(tick, _)| *tick <= clock)
            .last()
            .map(|(_, temp)| *temp)
            .unwrap_or(SIM_DEFAULT_TEMP_C)
    }

    /// The register the chip answers on (diagnostics/tests).
    pub const fn temp_register(chip: HydroSensorChip) -> u8 {
        match chip {
            HydroSensorChip::Tmp451 => TMP451_LOCAL_TEMP_REGISTER,
            HydroSensorChip::Lm75a | HydroSensorChip::Nct218 => LM75A_TEMP_REGISTER,
        }
    }
}

impl HydroTempRegisterBus for SimHydroBoard {
    fn read_temperature_register(
        &mut self,
        chip: HydroSensorChip,
        i2c_addr: u8,
    ) -> Result<i16, HydroSourceError> {
        // Candidates: matching chip+address roster slots. DUPLICATE
        // addresses across groups (s21 rows carry 0x48/0x49 as BOTH a
        // via-PIC quadrant and the ctrlboard direct pair) resolve to the
        // DIRECT slot: the direct register surface cannot see behind the
        // PIC relay (a physically separate bus), and the class-A pic path
        // is Unproven anyway. Bus-switch rows answer only the SELECTED
        // segment; unselected 0x4C segments NAK (the switch's entire job).
        const DIRECT: u8 = 0;
        const SWITCH: u8 = 1;
        const PIC: u8 = 2;
        let priority = |slot: &SimSlotState| match slot.access {
            HydroSensorAccess::DirectI2c => DIRECT,
            HydroSensorAccess::ViaBusSwitch => SWITCH,
            HydroSensorAccess::ViaPic => PIC,
        };
        let clock = self.clock_tick;
        let selected = self.selected_segment;
        let mut best: Option<(u8, usize)> = None;
        for (index, slot) in self.slots.iter().enumerate() {
            if slot.chip != chip || slot.addr != i2c_addr {
                continue;
            }
            if slot.access == HydroSensorAccess::ViaBusSwitch && slot.segment != selected {
                continue;
            }
            let rank = priority(slot);
            if best.map_or(true, |(current, _)| rank < current) {
                best = Some((rank, index));
            }
        }
        let Some((_, index)) = best else {
            return Err(HydroSourceError::Bus { addr: i2c_addr, detail: "no roster slot at this address" });
        };
        let slot = &self.slots[index];
        if slot.dropped {
            return Err(HydroSourceError::Bus { addr: i2c_addr, detail: "channel dropped (NAK)" });
        }
        Ok(self.slot_value(slot, clock))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hydro_sensors::{DirectLm75Source, HydroRawSample};
    use dcentrald_common::hydro_cooling_feedback::{
        hydro_census_row, HydroCensusProvenance, S9_HYDRO_MIN_PWM_PERCENT, WaterPermitBounds,
    };

    fn s21_census() -> &'static HydroSensorCensus {
        hydro_census_row("am2-s21-hydro").unwrap()
    }

    #[test]
    fn schedules_drive_values_and_the_class_b_source_reads_the_pair() {
        let mut board = SimHydroBoard::new(s21_census());
        // Program the ctrlboard direct pair: inlet 30, outlet ramping 34→38.
        board.set_schedule(HydroSimSlot::Ctrlboard(0), vec![(0, 30)]);
        board.set_schedule(HydroSimSlot::Ctrlboard(1), vec![(0, 34), (10, 36), (20, 38)]);
        board.advance(0);
        assert_eq!(
            board.read_temperature_register(HydroSensorChip::Lm75a, 0x48),
            Ok(30)
        );
        assert_eq!(
            board.read_temperature_register(HydroSensorChip::Lm75a, 0x4C),
            Ok(34)
        );
        // Clock injection moves the value (value path)…
        board.advance(20);
        assert_eq!(
            board.read_temperature_register(HydroSensorChip::Lm75a, 0x4C),
            Ok(38)
        );
        // …and the clock NOT advancing is the stale path (the reader's
        // tick moves while the board's does not — covered by the caller).
        assert_eq!(board.clock_tick(), 20);

        // The REAL class-B source reads the same pair off this board.
        let mut source = DirectLm75Source::new(board, s21_census()).expect("direct pair");
        let pass = source.acquire();
        assert_eq!(
            pass.samples,
            vec![
                HydroRawSample { chip: HydroSensorChip::Lm75a, i2c_addr: 0x48, temp_c: 30 },
                HydroRawSample { chip: HydroSensorChip::Lm75a, i2c_addr: 0x4C, temp_c: 38 },
            ]
        );
        assert!(pass.errors.is_empty());
    }

    #[test]
    fn freeze_and_drop_knobs_fail_the_channel_not_the_board() {
        let mut board = SimHydroBoard::new(s21_census());
        board.set_schedule(HydroSimSlot::Ctrlboard(0), vec![(0, 30), (5, 31), (10, 32)]);
        board.set_schedule(HydroSimSlot::Ctrlboard(1), vec![(0, 34), (5, 35), (10, 36)]);

        // Frozen: the value stops following the schedule at freeze time.
        board.advance(5);
        board.freeze_channel(HydroSimSlot::Ctrlboard(0));
        board.advance(10);
        assert_eq!(
            board.read_temperature_register(HydroSensorChip::Lm75a, 0x48),
            Ok(31),
            "frozen channel holds its value while the clock moves"
        );
        assert_eq!(board.read_temperature_register(HydroSensorChip::Lm75a, 0x4C), Ok(36));

        // Dropped: the address NAKs while the rest of the board answers.
        board.drop_channel(HydroSimSlot::Ctrlboard(1));
        assert_eq!(
            board.read_temperature_register(HydroSensorChip::Lm75a, 0x4C),
            Err(HydroSourceError::Bus { addr: 0x4C, detail: "channel dropped (NAK)" })
        );
        assert_eq!(board.read_temperature_register(HydroSensorChip::Lm75a, 0x48), Ok(31));
    }

    #[test]
    fn reverse_pair_swaps_the_pinned_direct_pair() {
        let mut board = SimHydroBoard::new(s21_census());
        board.set_schedule(HydroSimSlot::Ctrlboard(0), vec![(0, 30)]); // inlet (cold)
        board.set_schedule(HydroSimSlot::Ctrlboard(1), vec![(0, 34)]); // outlet (warm)
        assert!(board.reverse_pair());
        assert_eq!(board.read_temperature_register(HydroSensorChip::Lm75a, 0x48), Ok(34));
        assert_eq!(board.read_temperature_register(HydroSensorChip::Lm75a, 0x4C), Ok(30));

        // A via-PIC row swaps its first two pic slots (the G1 pinned
        // 0x48/0x49 pair).
        let mut s19 = SimHydroBoard::new(hydro_census_row("am2-s19-hydro").unwrap());
        s19.set_schedule(HydroSimSlot::PicChain(0), vec![(0, 30)]);
        s19.set_schedule(HydroSimSlot::PicChain(1), vec![(0, 33)]);
        assert!(s19.reverse_pair());
        assert_eq!(s19.read_temperature_register(HydroSensorChip::Lm75a, 0x48), Ok(33));
        assert_eq!(s19.read_temperature_register(HydroSensorChip::Lm75a, 0x49), Ok(30));
        // A law-only row has no pair to swap.
        assert!(!SimHydroBoard::new(hydro_census_row("am1-s9-hydro").unwrap()).reverse_pair());
    }

    #[test]
    fn overheat_ramp_walks_the_water_pair() {
        let mut board = SimHydroBoard::new(s21_census());
        board.overheat_ramp(40, 2);
        for (tick, expected_inlet) in [(0u64, 40i16), (25, 50), (50, 60)] {
            board.advance(tick);
            assert_eq!(
                board.read_temperature_register(HydroSensorChip::Lm75a, 0x48),
                Ok(expected_inlet),
                "t={tick}"
            );
            // The pair keeps a healthy (outlet-warmer) delta signature.
            let outlet = board.read_temperature_register(HydroSensorChip::Lm75a, 0x4C).unwrap();
            assert!(outlet > expected_inlet);
        }
    }

    #[test]
    fn bus_switch_rows_answer_only_the_selected_segment() {
        // Class C (s21e-xp row): every slot is 0x4C behind the switch.
        let census = hydro_census_row("am2-s21e-xp-hydro").unwrap();
        assert_eq!(census.access, Some(HydroSensorAccess::ViaBusSwitch));
        assert_eq!(census.per_chain_board.len(), 8);
        let mut board = SimHydroBoard::new(census);
        for (index, temp) in [(0usize, 30i16), (1, 31), (2, 32)] {
            board.set_schedule(HydroSimSlot::BoardChain(index), vec![(0, temp)]);
        }
        // Segment 0 answers; unselected segments do not exist on the bus.
        assert_eq!(board.read_temperature_register(HydroSensorChip::Lm75a, 0x4C), Ok(30));
        board.select_segment(2);
        assert_eq!(board.read_temperature_register(HydroSensorChip::Lm75a, 0x4C), Ok(32));
        board.select_segment(1);
        assert_eq!(board.read_temperature_register(HydroSensorChip::Lm75a, 0x4C), Ok(31));
    }

    #[test]
    fn un_rostered_addresses_nak_and_law_only_rows_are_empty() {
        let mut board = SimHydroBoard::new(s21_census());
        assert!(board
            .read_temperature_register(HydroSensorChip::Lm75a, 0x4D)
            .is_err());
        // The HHB42 TMP451 slot emulates through its own chip selector.
        let mut pro = SimHydroBoard::new(hydro_census_row("am2-s19pro-hydro").unwrap());
        pro.set_schedule(HydroSimSlot::PicChain(3), vec![(0, 44)]);
        assert_eq!(pro.read_temperature_register(HydroSensorChip::Tmp451, 0x4C), Ok(44));
        // Law-only rows carry nothing at all.
        let mut s9 = SimHydroBoard::new(hydro_census_row("am1-s9-hydro").unwrap());
        for addr in [0x48u8, 0x49, 0x4C, 0x98] {
            assert!(s9.read_temperature_register(HydroSensorChip::Lm75a, addr).is_err());
        }
    }

    // -------------------------------------------------------------------
    // §5.2 oracle-fixture replay (ORACLE-CLASS: test oracle only — the
    // fixture's own banner law; vendor values pin our constants, they
    // never become defaults).
    // -------------------------------------------------------------------

    #[test]
    fn census_rosters_replay_against_the_stock_oracle_fixture() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../emu-twin/corpus/stock_immersion_hydro_policy.json"
        );
        let fixture: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(path).expect("oracle fixture is a tracked repo file"),
        )
        .expect("oracle fixture parses");

        // Row → fixture model (held stock trees only).
        let joins = [
            ("am2-s19-hydro", "s19-hydro"),
            ("am2-t19-hydro", "t19-hydro"),
            ("am2-s19pro-hydro", "s19pro-hydro"),
            ("am2-s19pro-plus-hydro", "s19pro-plus-hydro"),
            ("am2-s19xp-hydro", "s19-xp-hydro"),
            ("am2-s19exp-hydro", "s19e-xp-hydro"),
            ("am2-t19pro-hydro", "t19-pro-hydro"),
            ("am2-s21-hydro", "s21-hydro"),
            ("am2-s21xp-hydro", "s21-xp-hydro"),
        ];
        for (row_name, model_name) in joins {
            let census = hydro_census_row(row_name).unwrap();
            assert_eq!(
                census.provenance,
                HydroCensusProvenance::StockTopolAndHeldElf,
                "{row_name} must be a held-stock row to replay"
            );
            let model = fixture["models"]
                .as_array()
                .expect("models array")
                .iter()
                .find(|m| m["model"].as_str() == Some(model_name))
                .unwrap_or_else(|| panic!("fixture model {model_name}"));
            let boards = model["boards"].as_array().expect("boards");
            assert!(!boards.is_empty());
            for board in boards {
                let sensors = board["hashboard_sensors"].as_array().expect("hashboard_sensors");
                // The census pic roster replays EXACTLY (device, address,
                // x/y placement, topol order) for every board of the model.
                assert_eq!(
                    sensors.len(),
                    census.per_chain_pic.len(),
                    "{row_name}/{} pic roster length",
                    board["board_id"].as_str().unwrap()
                );
                for (sensor, slot) in sensors.iter().zip(census.per_chain_pic.iter()) {
                    assert_eq!(sensor["device"].as_str().unwrap(), slot.stock_type);
                    assert_eq!(sensor["i2c_addr"].as_u64().unwrap() as u8, slot.i2c_addr);
                    assert_eq!(sensor["x"].as_str().unwrap(), slot.x);
                    assert_eq!(sensor["y"].as_str().unwrap(), slot.y);
                }
                // Honest negative: the fixture carries NO ctrlboard
                // rosters (the s21 pair lives only in the topol
                // transcription — see per_model_differences_summary).
                assert!(board["ctrlboard_sensors"].as_array().unwrap().is_empty());
            }
        }

        // Law-constant replay (direction + equality only — oracle class):
        // the S9 strong-liquid PWM floor…
        let symbols = fixture["symbol_constants_verbatim"].as_array().unwrap();
        let pwm = symbols
            .iter()
            .find(|s| s["name"].as_str() == Some("s9_hydro_strong_liquid_cooling_min_pwm_percent"))
            .unwrap();
        assert_eq!(pwm["value"].as_u64().unwrap() as u8, S9_HYDRO_MIN_PWM_PERCENT);
        // …and the G4 delta bound the composition ships equals the
        // conservative default (20 — the jig "over 20" ⇒ refuse at >19).
        assert_eq!(WaterPermitBounds::conservative_default().max_inlet_outlet_delta_c, 20);
        // The held 2024 four-channel + delta + reverse strings corroborate
        // the G4+ generation pinning (presence only).
        let strings = fixture["hydro_protection_states_strings"]["s21-hydro-20240519 bmminer (2024)"]
            .as_array()
            .unwrap();
        for held in [
            "inlet_board_temp=%d,outlet_board_temp=%d,inlet_water_temp=%d,outlet_water_temp=%d",
            "difference between inlet and outlet is too large:%d  inlet_temp:%d,outlet_temp:%d",
            "water flow is reverse",
            "ERROR_WATER_REVERSE",
            "/get_water_permit",
        ] {
            assert!(
                strings.iter().any(|s| s.as_str() == Some(held)),
                "held string missing from fixture: {held}"
            );
        }
    }
}

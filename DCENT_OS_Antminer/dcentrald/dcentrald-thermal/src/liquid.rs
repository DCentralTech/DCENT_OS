//! Liquid cooling policy over monotonic seconds and monitored inputs.
//!
//! The hardware owner retains this monitor for its entire lifetime, including
//! Stop/Start, reconnect, profile changes and work restarts. Mining receives
//! only `MiningCooling`, which cannot reconstruct or reset the cutoff gate.
//! Execute `CutHashPower` through the owner's SafeOff/voltage-cut path before
//! any further work. No pump, GPIO polarity or fan-blast actuator exists here.
//!
//! Evidence: hydro_s19_s9_triage.md (2026-09-15), sections 2.2, 2.5, 3.1,
//! 3.3-3.5. Stock flow-watch pseudocode is authoritative over its contradictory
//! prose summary. Later families use the conservative 90 C chip / 80 C board
//! ceilings in vnish_thermal_matrix_1_2_7.json, with no immersion offset.

use dcentrald_common::hydro_cooling_feedback::{
    liquid_board_row, s19_hydro_fused_water_healthy, CutoffCause, CutoffState, ExternalCutoffGate, FlowObservation,
    LiquidBoardRow, LiquidFamily, OperatorResetToken, WaterPermitBounds, WaterTempSample,
    S19_HYDRO_NCT218_ASIC_INDICES, S9_HYDRO_MIN_PWM_PERCENT,
};

/// Existing held S19 Hydro fused-flow fault interval (monotonic seconds).
/// Both the actual monitor and read-only observation expiry use this value.
pub use dcentrald_common::hydro_cooling_feedback::S19_HYDRO_FLOW_FUSE_S;

/// A timestamped external contact or pump-running observation. Ready means
/// the monitor observed the asserted healthy contact, never merely no error.
#[derive(Debug, Clone, Copy)]
pub struct LoopStatus {
    pub tick: u64,
    pub ready: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct FlowSample {
    pub tick: u64,
    pub observation: FlowObservation,
}

/// Complete temperature coverage for one populated chain. For S19 Hydro,
/// `board_c` is the six NCT218 readings in S19_HYDRO_NCT218_ASIC_INDICES order;
/// `pic_c` is the two LM75A readings in address order (0x48, 0x49). Other
/// families supply their entire per-board sensor roster, even when accessed
/// through a PIC or bus switch; the row enforces its minimum channel count.
/// The adapter must reduce ALL populated chip sensors, not choose a cool one.
#[derive(Debug, Clone)]
pub struct ChainCooling {
    pub chain: u8,
    pub chip_max: Option<WaterTempSample>,
    pub board_c: Vec<WaterTempSample>,
    pub pic_c: Vec<WaterTempSample>,
}

/// No pump control is assumed. External sensors/contacts are mandatory when
/// the stock binary has no pump telemetry. S19 Hydro may use the temperature
/// watch instead of a physical flow contact; this never substitutes for the
/// external pump/interlock health observation.
#[derive(Debug, Clone)]
pub struct LiquidSnapshot {
    pub inlet: Option<WaterTempSample>,
    pub outlet: Option<WaterTempSample>,
    pub pump: Option<LoopStatus>,
    pub interlock: Option<LoopStatus>,
    pub flow: Option<FlowSample>,
    pub chains: Vec<ChainCooling>,
    /// S9 cooling-law average, separate from the worst-chip cutoff input.
    pub s9_average: Option<WaterTempSample>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiquidAction {
    /// Cooling is healthy; this is NOT an owner Start command.
    Hold,
    /// Voltage cut, latched before this action is returned. Never fan blast.
    CutHashPower(CutoffCause),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiquidConfigError {
    UnknownBoardTarget,
    MissingOrMismatchedBoardIdentity,
    EmptyOrDuplicateChainPopulation,
}

/// Private state: no reset/rearm, enable switch, or mutable threshold access.
pub struct LiquidCooling {
    row: &'static LiquidBoardRow,
    board_sensor_count: usize,
    chains: Vec<u8>,
    bounds: WaterPermitBounds,
    gate: ExternalCutoffGate,
    valid_window: Option<(u64, u64)>,
    flow_unhealthy_since: Option<u64>,
}

impl LiquidCooling {
    /// The hardware owner supplies its observed populated chain IDs. This
    /// cooling constructor does not replace EEPROM/SKU/population admission.
    /// `decoded_board_name` is mandatory except on the S9 cooling-only
    /// generation profile, which accepts None without asserting a wire SKU.
    pub fn new(board_target: &str, decoded_board_name: Option<&str>, chains: &[u8], bounds: WaterPermitBounds) -> Result<Self, LiquidConfigError> {
        let row = liquid_board_row(board_target).ok_or(LiquidConfigError::UnknownBoardTarget)?;
        let board_sensor_count = row.board_sensor_count(decoded_board_name)
            .ok_or(LiquidConfigError::MissingOrMismatchedBoardIdentity)?;
        if chains.is_empty() || chains.iter().enumerate().any(|(i, c)| chains[..i].contains(c)) {
            return Err(LiquidConfigError::EmptyOrDuplicateChainPopulation);
        }
        let bounds = bounds.tightened();
        Ok(Self {
            row, board_sensor_count, chains: chains.to_vec(), bounds,
            gate: ExternalCutoffGate::armed(bounds.freshness),
            valid_window: None, flow_unhealthy_since: None,
        })
    }

    pub fn mining(&self) -> MiningCooling<'_> {
        MiningCooling { monitor: self }
    }

    pub fn state(&self) -> CutoffState { self.gate.state() }

    /// Read-only deadline of the actual monitor's existing S19 flow fuse.
    /// Source-reported flow may bypass the owner's separate permit proxy;
    /// it cannot erase or extend this monitor-owned deadline.
    pub(crate) fn flow_fuse_expires_at(&self) -> Option<u64> {
        self.flow_unhealthy_since.and_then(|since| since.checked_add(S19_HYDRO_FLOW_FUSE_S))
    }

    /// External interlock interrupt. First cause survives all later faults.
    pub fn external_trip(&self, now_s: u64) {
        self.gate.trip(CutoffCause::ExternalTrip, now_s);
    }

    /// Operator reset (round-5 lane L-O): clears this monitor's gate
    /// latch and the S19 fused flow timer. Requires the operator-minted
    /// token — it is UNCONSTRUCTABLE outside `hydro_cooling_feedback`'s
    /// operator surface, so neither this monitor's mining view nor any
    /// caller below that surface can clear a latch. Re-arms CLOSED: work
    /// resumes only after a fresh passing `observe` sets a new valid
    /// window (`permits_work` refuses until then).
    pub fn operator_reset(&mut self, token: OperatorResetToken, now_s: u64) {
        self.gate.operator_reset(token, now_s);
        self.valid_window = None;
        self.flow_unhealthy_since = None;
    }

    /// Poll even while the owner has mining stopped. An idle/starting fault
    /// latches too, so a new Start cannot discard cooling failure history.
    pub fn observe(&mut self, now_s: u64, snapshot: &LiquidSnapshot) -> LiquidAction {
        self.gate.monitor_tick(now_s);
        if let CutoffState::Latched { cause } = self.gate.state() {
            return LiquidAction::CutHashPower(cause);
        }
        if let Err(cause) = self.check(now_s, snapshot) {
            self.gate.trip(cause, now_s);
            return LiquidAction::CutHashPower(cause);
        }
        // A poll cannot extend a sensor's lifetime by restamping old data.
        let oldest = snapshot.chains.iter().flat_map(|c| {
            c.chip_max.iter().chain(c.board_c.iter()).chain(c.pic_c.iter()).map(|s| s.tick)
        }).chain(snapshot.inlet.iter().chain(snapshot.outlet.iter()).map(|s| s.tick))
            .chain(snapshot.pump.iter().chain(snapshot.interlock.iter()).map(|s| s.tick))
            .chain(snapshot.flow.iter().map(|s| s.tick))
            .chain(snapshot.s9_average.iter().map(|s| s.tick))
            .min().unwrap_or(now_s);
        self.valid_window = Some((now_s, oldest.saturating_add(self.bounds.freshness.max_age_ticks)));
        LiquidAction::Hold
    }

    fn fresh_temp(&self, now: u64, sample: Option<WaterTempSample>) -> Result<i16, CutoffCause> {
        sample.filter(|s| s.is_fresh(now, self.bounds.freshness))
            .map(|s| s.temp_c).ok_or(CutoffCause::MonitorLost)
    }

    fn check(&mut self, now: u64, s: &LiquidSnapshot) -> Result<(), CutoffCause> {
        // Contacts, sensor freshness, and every populated chain must pass.
        for (status, fault) in [(s.interlock, CutoffCause::ExternalTrip), (s.pump, CutoffCause::FlowLost)] {
            let status = status.ok_or(CutoffCause::MonitorLost)?;
            if !(WaterTempSample { tick: status.tick, temp_c: 0 }).is_fresh(now, self.bounds.freshness) {
                return Err(CutoffCause::MonitorLost);
            }
            if !status.ready { return Err(fault); }
        }
        let inlet = self.fresh_temp(now, s.inlet)?;
        let outlet = self.fresh_temp(now, s.outlet)?;
        for t in [inlet, outlet] {
            if t < self.bounds.min_water_c || t > self.bounds.max_water_c {
                return Err(CutoffCause::WaterTempOutOfRange);
            }
        }
        if inlet.abs_diff(outlet) > self.bounds.max_inlet_outlet_delta_c as u16 {
            return Err(CutoffCause::InletOutletDelta);
        }
        if s.chains.len() != self.chains.len() { return Err(CutoffCause::MonitorLost); }
        for chain_id in &self.chains {
            let mut matches = s.chains.iter().filter(|c| c.chain == *chain_id);
            let c = matches.next().ok_or(CutoffCause::MonitorLost)?;
            if matches.next().is_some() { return Err(CutoffCause::MonitorLost); }
            let chip = self.fresh_temp(now, c.chip_max)?;
            // Low chip/board readings cannot authorize cold-core startup or
            // turn a negative error sentinel into an apparently cool miner.
            if chip >= self.row.chip_cutoff_c() || chip < self.bounds.min_water_c {
                return Err(CutoffCause::WaterTempOutOfRange);
            }
            if self.row.family == LiquidFamily::S19Hydro {
                if c.board_c.len() != S19_HYDRO_NCT218_ASIC_INDICES.len() || c.pic_c.len() != 2 {
                    return Err(CutoffCause::MonitorLost);
                }
            } else if c.board_c.len() < self.board_sensor_count {
                return Err(CutoffCause::MonitorLost);
            }
            for reading in c.board_c.iter().chain(c.pic_c.iter()) {
                let t = self.fresh_temp(now, Some(*reading))?;
                if t >= 80 || t < self.bounds.min_water_c { return Err(CutoffCause::WaterTempOutOfRange); }
            }
        }
        if let Some(flow) = s.flow {
            if !(WaterTempSample { tick: flow.tick, temp_c: 0 }).is_fresh(now, self.bounds.freshness) {
                return Err(CutoffCause::MonitorLost);
            }
            match flow.observation {
                FlowObservation::Reverse => return Err(CutoffCause::WaterFlowReverse),
                FlowObservation::NotFlowing => return Err(CutoffCause::FlowLost),
                FlowObservation::Flowing => (),
            }
        } else if self.row.family != LiquidFamily::S19Hydro {
            return Err(CutoffCause::MonitorLost);
        }
        if self.row.family == LiquidFamily::S19Hydro {
            // Stock: (a <= 55 && a-b <= 2) || (a <= 38 && a-b <= 4).
            // Getter orientation is unresolved. Requiring BOTH orientations
            // to pass is conservative and avoids inventing inlet/outlet order.
            let healthy = s19_hydro_fused_water_healthy(inlet, outlet);
            if healthy {
                self.flow_unhealthy_since = None;
            } else {
                let since = *self.flow_unhealthy_since.get_or_insert(now);
                if now - since >= S19_HYDRO_FLOW_FUSE_S { return Err(CutoffCause::FlowLost); }
            }
        }
        if self.row.family == LiquidFamily::S9Hydro {
            let avg = self.fresh_temp(now, s.s9_average)?;
            // Never copy stock's sensor-dead / overheat 100% fan response.
            if avg < self.bounds.min_water_c || s9_stock_pwm(avg) > 30 {
                return Err(CutoffCause::WaterTempOutOfRange);
            }
        }
        Ok(())
    }
}

/// Borrowed mining view. Stop/Start, profile and reconnect paths can only
/// re-check this view; none can mint/reset/replace its gate or update sensors.
#[derive(Clone, Copy)]
pub struct MiningCooling<'a> { monitor: &'a LiquidCooling }

impl MiningCooling<'_> {
    /// Call before EVERY dispatch. A lost monitor latches, including if the
    /// next thing to happen is a healthy monitor reconnect or a new Start.
    pub fn permits_work(&self, now_s: u64) -> bool {
        self.evaluate_permission(now_s, true)
    }

    /// Assess the same cached monitor window for telemetry without latching.
    pub(crate) fn has_current_permission(&self, now_s: u64) -> bool {
        self.evaluate_permission(now_s, false)
    }

    fn evaluate_permission(&self, now_s: u64, latch: bool) -> bool {
        if self.monitor.gate.state() != CutoffState::Armed { return false; }
        let Some((evaluated_at, expires_at)) = self.monitor.valid_window else { return false; };
        if now_s < evaluated_at || now_s > expires_at {
            if latch {
                self.monitor.gate.trip(CutoffCause::MonitorLost, now_s);
            }
            return false;
        }
        // A cached passing poll cannot extend the S19 fused-flow interval.
        // Enforce the actual monitor's deadline even if no later acquisition
        // or generic-supervisor evaluation runs before the next dispatch.
        if self.monitor.flow_fuse_expires_at().is_some_and(|deadline| now_s >= deadline) {
            if latch {
                self.monitor.gate.trip(CutoffCause::FlowLost, now_s);
            }
            return false;
        }
        true
    }
}

/// Stock STRONG liquid mode, including its <=43 C branch. Diagnostic demand
/// only; never send this uncapped value to a fan. Preheat/low-level 20% modes
/// cannot lower the DCENT 25% floor. Faults cut hash instead of stock's 100%.
pub fn s9_stock_pwm(temp_c: i16) -> u8 {
    if temp_c == 0 || temp_c > 74 { return 100; }
    if temp_c <= 43 { return S9_HYDRO_MIN_PWM_PERCENT; }
    (2 * (i32::from(temp_c) - 35) + 20).clamp(i32::from(S9_HYDRO_MIN_PWM_PERCENT), 100) as u8
}

/// Home radiator setting after the owner has applied any hash cut. No fan
/// action is emitted by the policy; a separately bound S9 radiator adapter
/// can consume this bounded value. Fanless products have no such setting.
pub fn s9_home_radiator_pwm(temp_c: i16) -> u8 { s9_stock_pwm(temp_c).min(30) }

#[cfg(test)]
#[path = "liquid_tests.rs"]
mod tests;

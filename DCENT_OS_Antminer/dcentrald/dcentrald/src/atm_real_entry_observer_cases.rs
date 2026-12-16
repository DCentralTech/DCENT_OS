//! Test-only argument adapter; Subject logic lives in actual production entries.
use super::*;
use dcentrald_autotuner::FreqCommand;

#[derive(Default)]
struct Producer {
    ceiling: Option<u16>,
    last: Option<Instant>,
    outbox: AtmStepOutbox,
}
impl Producer {
    fn step(&mut self, request: &mut Option<dcentrald_thermal::supervisor::SupervisorAction>, state: &watch::Sender<dcentrald_api::MinerState>, chains: &[u8], tx: &mpsc::Sender<FreqCommand>) {
        thermal_atm_profile_step_tick(request, &ThermalAction::SetFanPwm(20), &mut self.ceiling, &mut self.last, Duration::from_secs(30), state, chains, 600, 50, 200, tx, &mut self.outbox);
    }
    fn reset(&mut self, chains: &[u8], tx: &mpsc::Sender<FreqCommand>) {
        thermal_atm_profile_reset_tick(&mut self.ceiling, chains, tx, &mut self.outbox);
    }
    fn flush(&mut self, tx: &mpsc::Sender<FreqCommand>) {
        self.outbox.flush(tx, &ThermalAction::SetFanPwm(20));
    }
    fn mature_timestamp(&mut self) {
        self.last=Instant::now().checked_sub(Duration::from_secs(31));
    }
}
include!("atm_real_entry_observer_shared.rs");

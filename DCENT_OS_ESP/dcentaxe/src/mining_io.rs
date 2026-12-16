//! The job TX boundary shared by the mining task and the host UART replay.
use dcentaxe_asic::{AsicDriver, AsicModel, AsicResult};
use dcentaxe_stratum::MiningWork;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};

#[derive(Default)]
pub struct DispatchPermit {
    mode: Mode,
    admitted_at_boot: bool,
    submit_gate: Arc<AtomicBool>,
    sent: bool,
}

#[derive(Default, PartialEq, Eq)]
enum Mode {
    #[default]
    Inhibited,
    Active,
    PausePending,
    Paused,
    OwnerChange,
}

impl DispatchPermit {
    pub fn admitted(allowed: bool) -> Self {
        Self {
            mode: if allowed {
                Mode::Active
            } else {
                Mode::Inhibited
            },
            admitted_at_boot: allowed,
            submit_gate: Arc::new(AtomicBool::new(allowed)),
            sent: false,
        }
    }

    pub fn revoke(&mut self) {
        self.submit_gate.store(false, Ordering::Release);
        if !self.owner_change_pending() {
            self.mode = Mode::Inhibited;
        }
        self.sent = false;
    }

    /// Repeated reset requests must wait for the same cutoff, including when
    /// the previous request already stopped dispatch or a user paused mining.
    pub fn begin_owner_change(&mut self) -> bool {
        self.revoke();
        self.mode = Mode::OwnerChange;
        self.admitted_at_boot
    }

    pub fn owner_change_pending(&self) -> bool {
        self.mode == Mode::OwnerChange
    }

    pub fn pause(&mut self) {
        if self.allowed() {
            self.submit_gate.store(false, Ordering::Release);
            self.mode = Mode::PausePending;
            self.sent = false;
        }
    }

    pub fn pause_pending(&self) -> bool {
        self.mode == Mode::PausePending
    }

    pub fn finish_pause(&mut self) {
        if self.pause_pending() {
            self.mode = Mode::Paused;
        }
    }

    pub fn restart_for_resume(&self) -> bool {
        self.mode == Mode::Paused
    }

    pub fn dispatched(&self) -> bool {
        self.allowed() && self.sent
    }

    pub fn submit_gate(&self) -> Arc<AtomicBool> {
        self.submit_gate.clone()
    }

    pub fn allowed(&self) -> bool {
        self.mode == Mode::Active
    }
}

type TxResult = Result<(), dcentaxe_asic::AsicError>;

/// Hold the dispatch permit across the last hardware gate and UART write.
pub fn send(
    permit: &Mutex<DispatchPermit>,
    ds_rail: bool,
    driver: &mut dyn AsicDriver,
    model: AsicModel,
    work: &MiningWork,
    id: u8,
    write_if_permitted: impl FnOnce(&mut dyn FnMut() -> TxResult) -> Option<TxResult>,
) -> Result<(), String> {
    let mut current = permit.lock().map_err(|_| "dispatch fence unavailable")?;
    if !current.allowed() {
        return Err("mining inhibited".into());
    }
    let job = crate::bridge::mining_work_to_job(work, id, model);
    let mut write = || driver.send_work(&job);
    let tx = if ds_rail {
        write_if_permitted(&mut write).ok_or("rail permission withdrawn")?
    } else {
        write()
    };
    tx.map_err(|err| err.to_string())?;
    current.sent = true;
    Ok(())
}

pub fn responses(driver: &mut dyn AsicDriver, timeout_ms: u16) -> Vec<(u8, u32, u32, u32, u8)> {
    driver
        .read_responses(timeout_ms)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|r| match r {
            AsicResult::Nonce {
                job_id,
                nonce,
                rolled_version,
                rolled_ntime,
                asic_nr,
                ..
            } => Some((job_id, nonce, rolled_version, rolled_ntime, asic_nr)),
            _ => None,
        })
        .collect()
}

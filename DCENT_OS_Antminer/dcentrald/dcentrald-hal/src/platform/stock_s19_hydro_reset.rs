//! Finite reset-register operation while the same independent GPIO owner is OFF.
//!
//! Original4b29c/4b2e4 read logical0xd, ORR/BIC exactly1<<chain, then write.
//! FlatV9 maps logical0xd to physical0x34, distinct from its IIC portal0x30.
//! This is not the powered37218 bootstrap/census sequence or a power permit.

use super::*;
use std::sync::{MutexGuard, TryLockError};
use std::time::Duration;

pub(in super::super) fn lock_reset(
    owner: &StockHydroPicOwner,
    deadline: Instant,
) -> Result<MutexGuard<'_, ()>, String> {
    loop {
        if Instant::now() >= deadline {
            return Err("Hydro reset lane deadline elapsed".into());
        }
        match owner.reset_lane.try_lock() {
            Ok(lane) => return Ok(lane),
            Err(TryLockError::Poisoned(_)) => return Err("Hydro reset lane poisoned".into()),
            Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(1)),
        }
    }
}

/// Actual same-owner read/modify/write/readback and a new GPIO HIGH/readback.
/// Readback is software evidence, not physical reset polarity or rail voltage.
#[derive(Clone, Debug)]
pub struct StockHydroResetObservation {
    issuer: Arc<()>,
    chain: u8,
    asserted: bool,
    before: u32,
    after: u32,
    started_at: Instant,
    completed_at: Instant,
    off: StockHydroGpioOffReceipt,
}
impl StockHydroResetObservation {
    pub fn chain(&self) -> u8 {
        self.chain
    }
    pub fn asserted(&self) -> bool {
        self.asserted
    }
    pub fn before(&self) -> u32 {
        self.before
    }
    pub fn after(&self) -> u32 {
        self.after
    }
    pub fn started_at(&self) -> Instant {
        self.started_at
    }
    pub fn completed_at(&self) -> Instant {
        self.completed_at
    }
    pub fn gpio_off(&self) -> &StockHydroGpioOffReceipt {
        &self.off
    }
    pub fn same_owner(&self, owner: &JoinedStockHydroStopOwner) -> bool {
        Arc::ptr_eq(&self.issuer, &owner.management.identity) && self.off.belongs_to(&owner.stop)
    }
}

impl JoinedStockHydroStopOwner {
    /// Change only one observed populated chain's reset bit with GPIO907 HIGH.
    /// No factory/ASIC census is needed before this unpowered reset primitive.
    /// A separate future powered bootstrap must own its PSU/voltage lifecycle.
    pub async fn set_chain_reset_while_off(
        &self,
        chain: u8,
        asserted: bool,
        deadline: Instant,
    ) -> Result<StockHydroResetObservation, String> {
        let mut cancellation = super::super::Cancellation {
            owner: self.management.clone(),
            complete: false,
        };
        let joined = self.clone();
        let result =
            tokio::task::spawn_blocking(move || joined.reset_while_off(chain, asserted, deadline))
                .await
                .map_err(|e| format!("Hydro reset worker: {e}"))?;
        cancellation.complete = true;
        result
    }

    fn reset_while_off(
        &self,
        chain: u8,
        asserted: bool,
        deadline: Instant,
    ) -> Result<StockHydroResetObservation, String> {
        let owner = &self.management;
        owner.active(deadline)?;
        if chain > 3 || !owner.observation.chains.contains(&chain) {
            return Err("Hydro reset requires an observed populated chain0..3".into());
        }
        let _lane = lock_reset(owner, deadline)?;
        // No IIC/RX lane is needed: they use disjoint physical registers.
        // The GPIO mutex is held only for this finite non-sleeping operation;
        // terminal_stop latches before acquiring it and never needs reset_lane.
        let mut gpio = loop {
            owner.active(deadline)?;
            if self.stop.terminal() {
                return Err("Hydro independent STOP is terminal".into());
            }
            match self.stop.gpio.try_lock() {
                Ok(gpio) => break gpio,
                Err(TryLockError::Poisoned(_)) => return Err("Hydro GPIO lane poisoned".into()),
                Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(1)),
            }
        };
        if let Err(error) = gpio.high_and_readback() {
            owner.latch_terminal();
            return Err(error);
        }
        let off = StockHydroGpioOffReceipt {
            issuer: self.stop.identity.clone(),
            acquired_at: Instant::now(),
            terminal: self.stop.terminal(),
        };
        let result = (|| {
            owner.active(deadline)?;
            if off.is_terminal() || controller(owner.registers.as_ref())? != owner.observation {
                return Err("Hydro reset retained controller/population changed or stopped".into());
            }
            let started_at = Instant::now();
            let before = owner.registers.read(0x34)?;
            let mask = 1_u32 << chain;
            let after = if asserted {
                before | mask
            } else {
                before & !mask
            };
            owner.active(deadline)?;
            owner.registers.write(0x34, after)?;
            // Once written, finish this one readback even if cancellation
            // latches in between; never report a synthetic completed write.
            let actual = owner.registers.read(0x34)?;
            if actual != after {
                return Err("Hydro chain reset register readback differs".into());
            }
            owner.active(deadline)?;
            Ok(StockHydroResetObservation {
                issuer: owner.identity.clone(),
                chain,
                asserted,
                before,
                after,
                started_at,
                completed_at: Instant::now(),
                off,
            })
        })();
        if result.is_err() {
            owner.latch_terminal();
        }
        result
    }
}

#[cfg(test)]
#[path = "stock_s19_hydro_reset_tests.rs"]
mod tests;

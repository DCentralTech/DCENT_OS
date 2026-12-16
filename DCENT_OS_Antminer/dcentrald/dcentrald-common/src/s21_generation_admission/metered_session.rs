// SPDX-License-Identifier: GPL-3.0-only
//! In-memory binding for readings supplied by the electrical witness owner.
//! Each energization attempt requires a fresh session. Raw sample values
//! must come from the independent instrument; this module cannot acquire them.
use super::{verify_power_polarity, ElectricalTarget, PolarityEvidenceError, RailSample};
use std::num::NonZeroU128;

/// The instrument owner and daemon must independently resolve the same opaque
/// unit identity. Raw identifiers stay out of logs and release receipts.
pub struct MeteredSession<'a> {
    target: ElectricalTarget<'a>,
    unit: NonZeroU128,
}

pub struct MeteredSample<'a> {
    acquired_in: &'a MeteredSession<'a>,
    instrument_unit: NonZeroU128,
    rail: RailSample<'a>,
}

/// Single-use, session-local measured OFF. It has no public constructor,
/// deserializer or clone. A matching measurement grants no controller authority.
pub struct PairedSafeOff<'a> {
    acquired_in: &'a MeteredSession<'a>,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum WitnessError {
    ForeignUnit,
    StaleSession,
    TargetMismatch,
    Rail(PolarityEvidenceError),
}

impl<'a> MeteredSession<'a> {
    pub fn new(target: ElectricalTarget<'a>, unit: NonZeroU128) -> Self {
        Self { target, unit }
    }

    pub fn record(
        &'a self,
        instrument_unit: NonZeroU128,
        rail: RailSample<'a>,
    ) -> MeteredSample<'a> {
        MeteredSample {
            acquired_in: self,
            instrument_unit,
            rail,
        }
    }

    pub fn pair(
        &'a self,
        energized: MeteredSample<'a>,
        safeoff: MeteredSample<'a>,
    ) -> Result<PairedSafeOff<'a>, WitnessError> {
        for sample in [&energized, &safeoff] {
            if sample.instrument_unit != self.unit || sample.acquired_in.unit != self.unit {
                return Err(WitnessError::ForeignUnit);
            }
            if !std::ptr::eq(sample.acquired_in, self) {
                return Err(WitnessError::StaleSession);
            }
            if sample.rail.target != self.target {
                return Err(WitnessError::TargetMismatch);
            }
        }
        verify_power_polarity(energized.rail, safeoff.rail).map_err(WitnessError::Rail)?;
        Ok(PairedSafeOff { acquired_in: self })
    }

    /// The current owner checks the measurement immediately before reporting
    /// a verified shutdown. Distinct owner sessions compare by object identity.
    pub fn consume(&self, proof: PairedSafeOff<'_>) -> Result<(), WitnessError> {
        if proof.acquired_in.unit != self.unit {
            return Err(WitnessError::ForeignUnit);
        }
        if !std::ptr::eq(proof.acquired_in, self) {
            return Err(WitnessError::StaleSession);
        }
        Ok(())
    }
}

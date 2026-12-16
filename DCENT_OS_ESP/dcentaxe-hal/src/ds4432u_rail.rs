//! Nominal transfer for the two traced TPS40305/DS4432U drawings.
//! The caller supplies the board limits, owner consent and ADC calibration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    MaxDrawing2,
    Ultra205,
}

impl Network {
    pub fn for_board(target: &str, revision: &str) -> Option<Self> {
        match (target, revision) {
            ("bitaxe-max", "2.2") => Some(Self::MaxDrawing2),
            ("bitaxe-ultra", "205") => Some(Self::Ultra205),
            _ => None,
        }
    }

    pub const fn rfs_ohm(self) -> u32 {
        match self {
            Self::MaxDrawing2 => 80_000,
            Self::Ultra205 => 80_600,
        }
    }

    /// Uniform current steps about the feedback divider's nominal voltage.
    /// The tolerance is checked again against an independent physical sample.
    pub fn out0(self, mv: u16, ceiling_mv: u16) -> Option<u8> {
        if mv == 0 || mv > ceiling_mv {
            return None;
        }
        let rfs = i64::from(self.rfs_ohm());
        // Express the signed difference and DAC step as exact rational mV.
        let error = 600_i64 * (3320 + 4990) - i64::from(mv) * 3320;
        let numerator = error.abs() * 16 * rfs;
        let denominator = 997_i64 * 4990 * 3320;
        #[cfg(not(any(feature = "upstream-math", feature = "ds4432u-upstream-math")))]
        let steps = (numerator + denominator / 2) / denominator;
        #[cfg(any(feature = "upstream-math", feature = "ds4432u-upstream-math"))]
        let steps = {
            // Independent diagnostic selection. Include one unrepresentable
            // step to distinguish saturation from the full-scale endpoint.
            // On exact ties the normal encoder rounds away from zero.
            (0..=128_i64)
                .min_by_key(|&code| ((numerator - code * denominator).abs(), 128 - code))?
        };
        if steps > 127 {
            return None;
        }
        let signed_steps = steps * error.signum();
        let predicted = 600_i64 * (3320 + 4990) * 16 * rfs - signed_steps * denominator;
        if predicted > i64::from(ceiling_mv) * 3320 * 16 * rfs {
            return None;
        }
        Some(steps as u8 | if error > 0 { 0x80 } else { 0 })
    }
}

/// The ADC adapter samples synchronously. No previous value survives an error.
pub fn measured_uv(request_mv: u16, sample_uv: Option<u32>) -> Result<u32, &'static str> {
    let uv = sample_uv.ok_or("fresh calibrated VCORE unavailable")?;
    if uv.abs_diff(u32::from(request_mv) * 1000) > 50_000 {
        return Err("measured VCORE outside 50 mV");
    }
    Ok(uv)
}

pub fn write_address_allowed(address: u8) -> bool {
    address < 0x80 && !(0x50..=0x57).contains(&address)
}

/// The firmware calls this same OUT0 transaction for startup preload and
/// subsequent commands. A failed bus write or feedback sample latches the rail.
#[derive(Default)]
pub struct RailState {
    command: core::cell::Cell<Option<u16>>,
    tripped: core::cell::Cell<bool>,
}

impl RailState {
    pub fn program(
        &self,
        network: Option<Network>,
        admitted: bool,
        address: u8,
        mv: u16,
        ceiling: u16,
        write: impl FnOnce(u8, &[u8]) -> bool,
    ) -> Result<(), &'static str> {
        if !admitted || self.tripped.get() || address != 0x48 {
            return Err("DS4432U OUT0 inhibited");
        }
        let code = network
            .and_then(|net| net.out0(mv, ceiling))
            .ok_or("unqualified DS4432U setpoint")?;
        self.command.set(None);
        if !write(address, &[0xf8, code]) {
            self.tripped.set(true);
            return Err("DS4432U OUT0 write failed");
        }
        self.command.set(Some(mv));
        Ok(())
    }

    pub fn sample(&self, read: impl FnOnce() -> Option<u32>) -> Result<u32, &'static str> {
        if self.tripped.get() {
            return Err("DS4432U trip latched");
        }
        let mv = self
            .command
            .get()
            .ok_or("DS4432U has no programmed setpoint")?;
        measured_uv(mv, read()).inspect_err(|_| self.tripped.set(true))
    }
}

/// Raw abort-path writes cannot acquire the normal I²C controller. A zero
/// destination leaves the corresponding hook unarmed.
pub fn panic_destination(addr: u8) -> u8 {
    if write_address_allowed(addr) {
        addr
    } else {
        0
    }
}

pub const DIAGNOSTIC_ENCODER: bool =
    cfg!(any(feature = "upstream-math", feature = "ds4432u-upstream-math"));

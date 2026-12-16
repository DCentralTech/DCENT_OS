// SPDX-License-Identifier: GPL-3.0-or-later
//
// Crate error type, and its mapping into `dcentaxe_asic::common::AsicError` so
// the native driver drops into the shared `AsicDriver` seam. A BENCH_CONFIRM
// gate is preserved as a LOUD `AsicError::InitFailed` message carrying the risk
// id — the daemon sees exactly why a chip-facing op refused to run.

use dcentaxe_asic::common::AsicError;

use crate::bench_confirm::BenchPending;
use crate::bus::BusError;
use crate::frame::FrameError;

/// Errors from the A3197S native driver.
#[derive(Debug)]
pub enum A3197sError {
    /// A withheld/unverified value was used — fail closed (see PLAN-B §5).
    BenchPending(BenchPending),
    /// Frame codec error (bad preamble / CRC / truncation).
    Frame(FrameError),
    /// Physical bus error.
    Bus(BusError),
    /// Bring-up sequencing error.
    Bringup(String),
}

impl std::fmt::Display for A3197sError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            A3197sError::BenchPending(p) => write!(f, "{p}"),
            A3197sError::Frame(e) => write!(f, "frame: {e}"),
            A3197sError::Bus(e) => write!(f, "bus: {e}"),
            A3197sError::Bringup(s) => write!(f, "bringup: {s}"),
        }
    }
}

impl std::error::Error for A3197sError {}

impl From<BenchPending> for A3197sError {
    fn from(p: BenchPending) -> Self {
        A3197sError::BenchPending(p)
    }
}
impl From<FrameError> for A3197sError {
    fn from(e: FrameError) -> Self {
        A3197sError::Frame(e)
    }
}
impl From<BusError> for A3197sError {
    fn from(e: BusError) -> Self {
        A3197sError::Bus(e)
    }
}

impl From<A3197sError> for AsicError {
    fn from(e: A3197sError) -> Self {
        match e {
            // A BENCH_CONFIRM gate is an init-time refusal, loud and explicit.
            A3197sError::BenchPending(p) => AsicError::InitFailed(p.to_string()),
            A3197sError::Bringup(s) => AsicError::InitFailed(s),
            A3197sError::Frame(e) => AsicError::InvalidResponse(format!("a3197s frame: {e}")),
            A3197sError::Bus(e) => AsicError::Serial(format!("a3197s bus: {e}")),
        }
    }
}

impl From<BenchPending> for AsicError {
    fn from(p: BenchPending) -> Self {
        AsicError::InitFailed(p.to_string())
    }
}

// SPDX-License-Identifier: GPL-3.0-only
//! Passive DMA/FIFO capture reconciliation for rooted HHB56XXX 20240923.
//!
//! The stock launcher and bmminer 0x5bfd8 use different memory thresholds.
//! bmminer 0x5d124 and 0x5d0c0 program distinct logical history and job
//! pointers. Captured plug evidence selects the physical register table.
//! All inputs here are previously sampled data. The readback can identify a
//! coherent capture envelope without proving a FIFO drain or slot retirement.

#![forbid(unsafe_code)]

use crate::s19_xp_hydro_work::{captured_fifo_layout, JobEnvelope, StockTable};

const EXACT_BOARD_TARGET: &str = "am2-s19xp-hydro";
const STOCK_DDR_END: u32 = 0x1000_0000;
const DMA_BYTES: u32 = 0x0100_0000;
const HISTORY_BYTES: usize = 0x0020_0000;
const HISTORY_ROW_BYTES: usize = 64;
const JOB_BANKS: [u32; 2] = [0x0020_0000, 0x0021_0000];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StockDmaCandidates {
    pub launcher: u32,
    pub daemon: u32,
}

/// Reproduce the exact launcher and daemon address decisions independently.
/// Stock bmminer compares the raw ARM sysinfo value at 0x5c038 and does not
/// multiply by mem_unit. The launcher takes the KiB number from MemTotal.
pub fn stock_dma_candidates(memtotal_kib: u32, sysinfo_totalram_raw: u32) -> StockDmaCandidates {
    let launcher = match memtotal_kib {
        1_000_001.. => 0x3f00_0000,
        400_001..=999_999 => 0x1f00_0000,
        _ => 0x0f00_0000,
    };
    let daemon = match sysinfo_totalram_raw {
        1_000_000_001.. => 0x3f00_0000,
        500_000_001..=1_000_000_000 => 0x1f00_0000,
        200_000_001..=500_000_000 => 0x0f00_0000,
        _ => 0x0700_0000,
    };
    StockDmaCandidates { launcher, daemon }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysicalSpan {
    pub start: u32,
    /// Exclusive end.
    pub end: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegisterSample {
    pub offset: u32,
    pub value: u32,
}

/// One independently retained view of the stock monitor fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmaRegisterSample {
    pub boot_id: [u8; 16],
    pub plug_word: u32,
    /// Captured kernel module parameter. A matching value does not establish
    /// that any process actually owns a corresponding mapping.
    pub module_dma_base: u32,
    pub history_base: RegisterSample,
    pub active_job_base: RegisterSample,
    pub active_job_length: RegisterSample,
    pub active_job_id: RegisterSample,
}

pub struct MemoryCapture<'a> {
    pub boot_id: [u8; 16],
    pub memtotal_kib: u32,
    pub sysinfo_totalram_raw: u32,
    pub sysinfo_mem_unit: u32,
    pub ddr: PhysicalSpan,
    pub dma_reservation: Option<PhysicalSpan>,
    /// Observed ranges in ascending physical order.
    pub system_ram: &'a [PhysicalSpan],
}

pub struct HistoryDump<'a> {
    pub boot_id: [u8; 16],
    pub bytes: &'a [u8],
}

/// Ordinary-file bytes attributed to the captured active job-bank address.
pub struct JobBankDump<'a> {
    pub boot_id: [u8; 16],
    pub base: u32,
    pub bytes: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureError {
    WrongBoard,
    WrongBoot,
    ChangedRegisters,
    MissingPlugWord,
    WrongRegisterLayout,
    ConflictingMemoryTotals,
    StockDmaCandidatesDisagree(StockDmaCandidates),
    WrongDdrGeometry,
    UnexpectedDmaBase,
    UnexpectedJobBank,
    MissingDmaReservation,
    InvalidSystemRam,
    DmaOverlapsSystemRam,
    WrongHistoryExtent,
    WrongJobBankAddress,
    WrongActiveJobId,
    WrongActiveJobLength,
    JobBankPayloadMismatch,
}

/// Structurally reconciled ordinary-file history bytes. The acquisition
/// ordering and live ownership of those bytes remain external evidence.
#[derive(Debug)]
pub struct HistoryView<'a> {
    bytes: &'a [u8],
    table: StockTable,
    registers: DmaRegisterSample,
}

impl<'a> HistoryView<'a> {
    pub fn table(&self) -> StockTable {
        self.table
    }

    pub fn boot_id(&self) -> [u8; 16] {
        self.registers.boot_id
    }

    /// Check the active bank from the same observed boot against the decoded
    /// stock envelope. Exact readback is evidence for the capture only.
    pub fn verify_active_job(
        &self,
        bank: JobBankDump<'_>,
        envelope: &JobEnvelope<'_>,
    ) -> Result<(), CaptureError> {
        if bank.boot_id != self.boot_id() {
            return Err(CaptureError::WrongBoot);
        }
        if bank.base != self.registers.active_job_base.value {
            return Err(CaptureError::WrongJobBankAddress);
        }
        if envelope.fields.job_id != self.registers.active_job_id.value {
            return Err(CaptureError::WrongActiveJobId);
        }
        let expected = envelope.dma_payload();
        if self.registers.active_job_length.value as usize != expected.bytes.len()
            || bank.bytes.len() != expected.bytes.len()
        {
            return Err(CaptureError::WrongActiveJobLength);
        }
        if bank.bytes != expected.bytes {
            return Err(CaptureError::JobBankPayloadMismatch);
        }
        Ok(())
    }

    /// Read only the exact 64-byte row at the supplied stock 15-bit slot.
    /// A larger supplied index is refused without aliasing another row.
    pub fn row(&self, index: u16) -> Option<&'a [u8; HISTORY_ROW_BYTES]> {
        let start = usize::from(index) * HISTORY_ROW_BYTES;
        self.bytes
            .get(start..start + HISTORY_ROW_BYTES)?
            .try_into()
            .ok()
    }
}

/// Reconcile the exact held 256 MiB DDR route. The caller supplies bounded
/// readback from before and after the captured ordinary-file history bytes.
pub fn reconcile_history<'a>(
    board_target: &str,
    current_boot_id: [u8; 16],
    before: DmaRegisterSample,
    after: DmaRegisterSample,
    memory: &MemoryCapture<'_>,
    history: HistoryDump<'a>,
) -> Result<HistoryView<'a>, CaptureError> {
    if board_target != EXACT_BOARD_TARGET {
        return Err(CaptureError::WrongBoard);
    }
    if current_boot_id == [0; 16]
        || before.boot_id != current_boot_id
        || after.boot_id != current_boot_id
        || memory.boot_id != current_boot_id
        || history.boot_id != current_boot_id
    {
        return Err(CaptureError::WrongBoot);
    }
    if before != after {
        return Err(CaptureError::ChangedRegisters);
    }
    let table = captured_fifo_layout(before.plug_word)
        .ok_or(CaptureError::MissingPlugWord)?
        .table;
    // Logical 0x27/0x29/0x2a/0x2c in the exact file-backed stock tables.
    let (history_offset, job_offset, length_offset, id_offset) = match table {
        StockTable::V9 => (0x110, 0x118, 0x11c, 0x124),
        StockTable::T9 => (0x12c, 0x134, 0x138, 0x180),
    };
    if before.history_base.offset != history_offset
        || before.active_job_base.offset != job_offset
        || before.active_job_length.offset != length_offset
        || before.active_job_id.offset != id_offset
    {
        return Err(CaptureError::WrongRegisterLayout);
    }
    let reported_bytes =
        u64::from(memory.sysinfo_totalram_raw) * u64::from(memory.sysinfo_mem_unit);
    if reported_bytes == 0 || reported_bytes / 1024 != u64::from(memory.memtotal_kib) {
        return Err(CaptureError::ConflictingMemoryTotals);
    }
    let candidates = stock_dma_candidates(memory.memtotal_kib, memory.sysinfo_totalram_raw);
    if candidates.launcher != candidates.daemon {
        return Err(CaptureError::StockDmaCandidatesDisagree(candidates));
    }
    if memory.ddr
        != (PhysicalSpan {
            start: 0,
            end: STOCK_DDR_END,
        })
    {
        return Err(CaptureError::WrongDdrGeometry);
    }
    let dma_start = STOCK_DDR_END - DMA_BYTES;
    if candidates.daemon != dma_start
        || before.module_dma_base != dma_start
        || before.history_base.value != dma_start
    {
        return Err(CaptureError::UnexpectedDmaBase);
    }
    if !JOB_BANKS
        .iter()
        .any(|offset| dma_start + offset == before.active_job_base.value)
    {
        return Err(CaptureError::UnexpectedJobBank);
    }
    let reservation = PhysicalSpan {
        start: dma_start,
        end: STOCK_DDR_END,
    };
    if memory.dma_reservation != Some(reservation) {
        return Err(CaptureError::MissingDmaReservation);
    }
    if memory.system_ram.is_empty()
        || memory
            .system_ram
            .iter()
            .any(|range| range.start >= range.end || range.end > STOCK_DDR_END)
    {
        return Err(CaptureError::InvalidSystemRam);
    }
    if memory.system_ram.iter().any(|range| range.end > dma_start) {
        return Err(CaptureError::DmaOverlapsSystemRam);
    }
    if memory
        .system_ram
        .windows(2)
        .any(|pair| pair[0].end > pair[1].start)
        || memory
            .system_ram
            .iter()
            .map(|range| u64::from(range.end - range.start))
            .sum::<u64>()
            < reported_bytes
    {
        return Err(CaptureError::InvalidSystemRam);
    }
    if history.bytes.len() != HISTORY_BYTES {
        return Err(CaptureError::WrongHistoryExtent);
    }
    Ok(HistoryView {
        bytes: history.bytes,
        table,
        registers: before,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FifoDepth {
    pub complete_records: u16,
    pub trailing_count_unit: bool,
}

/// Project exactly the masked count at stock 0x5d2fc and the shift at
/// 0x34470. A zero or lone count unit is a sampled queue condition. Neither
/// confirms retirement of work already issued to the ASIC.
pub fn captured_fifo_depth(raw_count: u32) -> FifoDepth {
    let units = (raw_count & 0x7fff) as u16;
    FifoDepth {
        complete_records: units >> 1,
        trailing_count_unit: units & 1 != 0,
    }
}

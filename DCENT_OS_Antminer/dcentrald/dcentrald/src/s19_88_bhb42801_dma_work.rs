// SPDX-License-Identifier: GPL-3.0-only
//! Verify an ordered, offline BHB42801 work bank publication recording.

#![forbid(unsafe_code)]

use dcentrald_hal::{
    s19_88_bhb42801_work::StockRegisterTable,
    s19_xp_hydro_work::{decode_job, WorkError},
};
use dcentrald_stratum::types::JobTemplate;

use crate::{
    s19_88_bhb42801_rolled_work::{
        BoundRolledWork, ProgrammedRolledWork, RegisterValue, RolledWorkError,
    },
    s19_88_bhb42801_work_association::CaptureBinding,
};

const BANK0: u32 = 0x20_0000;
const BANK1: u32 = 0x21_0000;
const WINDOW_BYTES: u32 = 0x22_0000;
const RUN: u32 = 0x40;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Observation<'capture> {
    RegisterRead(RegisterValue),
    RegisterWrite(RegisterValue),
    BankWrite(u32, &'capture [u8]),
    BankReadback(u32, &'capture [u8]),
    DelayMicros(u32),
}

pub(crate) struct DmaWindow {
    pub(crate) physical_base: u32,
    pub(crate) reserved_bytes: u32,
}

pub(crate) struct Replacement<'job, 'capture> {
    pub(crate) job: &'job JobTemplate,
    pub(crate) packet: &'capture [u8],
    pub(crate) binding: CaptureBinding,
    pub(crate) assigned_nonce2: &'capture [u8],
    /// Independently captured input to the stock logical-20 setter.
    pub(crate) register20_parameter: u32,
}

pub(crate) struct PublishedDmaWork<'job> {
    pub(crate) bank_offset: u32,
    pub(crate) work: ProgrammedRolledWork<'job>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DmaWorkError {
    JobFormat(WorkError),
    Rolling(RolledWorkError),
    Reservation,
    MissingPlugTable,
    ActiveBank,
    BankWrite,
    BankReadback,
    UnexpectedObservation,
    RegisterReadback,
    WorkStillRunning,
    AlternateWorkMode,
}

struct WorkRegisters {
    return_control: usize,
    parameter: usize,
    control: usize,
    coinbase_layout: usize,
    seed: [usize; 2],
    merkle_count: usize,
    bank: usize,
    payload_bytes: usize,
    job_id: usize,
    time: usize,
    bits: usize,
    previous_hash: usize,
}

impl WorkRegisters {
    fn for_table(table: StockRegisterTable) -> Self {
        match table {
            StockRegisterTable::ZeroBranch => Self {
                return_control: 0x1c,
                parameter: 0x88,
                control: 0x100,
                coinbase_layout: 0x104,
                seed: [0x108, 0x10c],
                merkle_count: 0x114,
                bank: 0x118,
                payload_bytes: 0x11c,
                job_id: 0x124,
                time: 0x134,
                bits: 0x138,
                previous_hash: 0x140,
            },
            StockRegisterTable::NonzeroBranch => Self {
                return_control: 0x20,
                parameter: 0x8c,
                control: 0x118,
                coinbase_layout: 0x11c,
                seed: [0x120, 0x124],
                merkle_count: 0x130,
                bank: 0x134,
                payload_bytes: 0x138,
                job_id: 0x180,
                time: 0x18c,
                bits: 0x190,
                previous_hash: 0x194,
            },
        }
    }
}

/// Qualify one captured publication under an independently reserved DMA window.
/// A clear RUN observation is a register boundary. Producer and CPU quiescence
/// still require their own observations before physical slot reuse.
pub(crate) fn verify_publication<'job>(
    window: DmaWindow,
    next: Replacement<'job, '_>,
    record: &[Observation<'_>],
) -> Result<PublishedDmaWork<'job>, DmaWorkError> {
    let base = window.physical_base;
    if window.reserved_bytes < WINDOW_BYTES || base.checked_add(window.reserved_bytes).is_none() {
        return Err(DmaWorkError::Reservation);
    }
    let envelope = decode_job(next.packet).map_err(DmaWorkError::JobFormat)?;
    let prepared = BoundRolledWork::bind(next.job, next.packet, next.binding, next.assigned_nonce2)
        .map_err(DmaWorkError::Rolling)?;
    let count = envelope
        .fields
        .rolling
        .ok_or(DmaWorkError::Rolling(RolledWorkError::RollingCount))?
        .count;
    let payload = envelope.dma_payload();
    let size = u16::try_from(payload.bytes.len()).map_err(|_| DmaWorkError::Reservation)?;
    let mut trace = record.iter().copied();
    let plug = read(&mut trace, 0x08)?;
    let table =
        StockRegisterTable::from_captured_plug_word(plug).ok_or(DmaWorkError::MissingPlugTable)?;
    let registers = WorkRegisters::for_table(table);

    let active = read(&mut trace, registers.bank)?;
    let bank_offset = match active.checked_sub(base) {
        Some(BANK0) => BANK1,
        Some(BANK1) => BANK0,
        _ => return Err(DmaWorkError::ActiveBank),
    };
    if trace.next() != Some(Observation::BankWrite(bank_offset, &payload.bytes)) {
        return Err(DmaWorkError::BankWrite);
    }
    if trace.next() != Some(Observation::BankReadback(bank_offset, &payload.bytes)) {
        return Err(DmaWorkError::BankReadback);
    }
    if read(&mut trace, registers.control)? & RUN != 0 {
        return Err(DmaWorkError::WorkStillRunning);
    }
    if read(&mut trace, registers.bank)? != active {
        return Err(DmaWorkError::ActiveBank);
    }

    write_and_read(&mut trace, registers.bank, base + bank_offset)?;
    write_and_read(&mut trace, registers.job_id, envelope.fields.job_id)?;
    let mut version_writes = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let Some(Observation::RegisterWrite(word)) = trace.next() else {
            return Err(DmaWorkError::UnexpectedObservation);
        };
        version_writes.push(word);
    }
    for (i, chunk) in envelope
        .fields
        .pool_previous_hash
        .chunks_exact(4)
        .enumerate()
    {
        let value = u32::from_be_bytes(chunk.try_into().unwrap());
        write(&mut trace, registers.previous_hash + i * 4, value)?;
    }
    write_and_read(
        &mut trace,
        registers.time,
        envelope.fields.ntime.swap_bytes(),
    )?;
    write_and_read(
        &mut trace,
        registers.bits,
        envelope.fields.nbits.swap_bytes(),
    )?;
    write_and_read(
        &mut trace,
        registers.coinbase_layout,
        payload.coinbase_layout,
    )?;
    let first = u32::from_le_bytes(payload.nonce2_seed_word[..4].try_into().unwrap());
    let second = u32::from_le_bytes(payload.nonce2_seed_word[4..].try_into().unwrap());
    write(&mut trace, registers.seed[0], first)?;
    write(&mut trace, registers.seed[1], second)?;
    equivalent_readback(&mut trace, registers.seed[0], first)?;
    equivalent_readback(&mut trace, registers.seed[1], second)?;
    write_and_read(
        &mut trace,
        registers.merkle_count,
        u32::from(payload.merkle_branch_count),
    )?;
    write_and_read(&mut trace, registers.payload_bytes, u32::from(size))?;
    expect(&mut trace, Observation::DelayMicros(1_000))?;
    let register20 = next.register20_parameter.min(0x1ffff) | 0x8000_0000;
    write(&mut trace, registers.parameter, register20)?;
    // Stock discards the contents of this readback after setting bit 31.
    read(&mut trace, registers.parameter)?;
    let changed = if envelope.fields.job_id_changed {
        let before = read(&mut trace, registers.return_control)?;
        write(&mut trace, registers.return_control, before | 0x1_0000)?;
        read(&mut trace, registers.return_control)?;
        0x80
    } else {
        0
    };
    let stopped = read(&mut trace, registers.control)?;
    if stopped & RUN != 0 {
        return Err(DmaWorkError::WorkStillRunning);
    }
    if stopped & 0x4000 != 0 {
        return Err(DmaWorkError::AlternateWorkMode);
    }
    let rearm = (stopped & !0x0f40) | (count << 8) | 0x8060 | changed;
    write(&mut trace, registers.control, rearm)?;
    let observed = read(&mut trace, registers.control)?;
    if trace.next().is_some() {
        return Err(DmaWorkError::UnexpectedObservation);
    }
    let work = prepared
        .confirm_programming(
            plug,
            &version_writes,
            RegisterValue(registers.control, observed),
        )
        .map_err(DmaWorkError::Rolling)?;
    Ok(PublishedDmaWork { bank_offset, work })
}

fn read<'capture>(
    trace: &mut impl Iterator<Item = Observation<'capture>>,
    offset: usize,
) -> Result<u32, DmaWorkError> {
    match trace.next() {
        Some(Observation::RegisterRead(RegisterValue(observed, value))) if observed == offset => {
            Ok(value)
        }
        _ => Err(DmaWorkError::UnexpectedObservation),
    }
}

fn expect<'capture>(
    trace: &mut impl Iterator<Item = Observation<'capture>>,
    expected: Observation<'capture>,
) -> Result<(), DmaWorkError> {
    if trace.next() == Some(expected) {
        Ok(())
    } else {
        Err(DmaWorkError::UnexpectedObservation)
    }
}

fn write<'capture>(
    trace: &mut impl Iterator<Item = Observation<'capture>>,
    offset: usize,
    value: u32,
) -> Result<(), DmaWorkError> {
    expect(
        trace,
        Observation::RegisterWrite(RegisterValue(offset, value)),
    )
}

fn equivalent_readback<'capture>(
    trace: &mut impl Iterator<Item = Observation<'capture>>,
    offset: usize,
    value: u32,
) -> Result<(), DmaWorkError> {
    if read(trace, offset)? == value {
        Ok(())
    } else {
        Err(DmaWorkError::RegisterReadback)
    }
}

fn write_and_read<'capture>(
    trace: &mut impl Iterator<Item = Observation<'capture>>,
    offset: usize,
    value: u32,
) -> Result<(), DmaWorkError> {
    write(trace, offset, value)?;
    equivalent_readback(trace, offset, value)
}

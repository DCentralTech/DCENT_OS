// SPDX-License-Identifier: GPL-3.0-only
//! Profile-specific BHB42801 work transition over an ordered offline recording.

#![forbid(unsafe_code)]

use dcentrald_hal::{
    s19_88_bhb42801_work::StockRegisterTable,
    s19_xp_hydro_work::{decode_job, WorkError},
};
use dcentrald_stratum::types::JobTemplate;

use crate::s19_88_bhb42801_work_association::{AssociationError, DispatchHistory, WorkAssociation};

const PLUG_OFFSET: usize = 0x08;
const WORK_RUN: u32 = 0x40;
const ALTERNATE_WORK_MODE: u32 = 0x4000;
const WORK_COUNT_FIELD: u32 = 0x0f00;
const STOP_POLL_LIMIT: usize = 10;
const STOP_POLL_MICROS: u32 = 1_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Observation {
    Read(usize, u32),
    Write(usize, u32),
    DelayMicros(u32),
    ModeledProducerQuiesced,
    HostOutstanding(usize),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum TransitionError {
    MissingPlugTable,
    UnexpectedObservation,
    StopUnconfirmed,
    UnsupportedControlMode,
    RearmUnconfirmed,
    JobFormat(WorkError),
    Association(AssociationError),
}

impl From<AssociationError> for TransitionError {
    fn from(error: AssociationError) -> Self {
        Self::Association(error)
    }
}

pub(crate) struct Replacement<'job, 'capture> {
    pub(crate) job: &'job JobTemplate,
    pub(crate) packet: &'capture [u8],
    pub(crate) chain: u8,
    pub(crate) slot: u16,
    pub(crate) assigned_nonce2: &'capture [u8],
}

/// Validate a modeled stop, retirement and re-arm before exposing new ownership.
///
/// The producer and outstanding-work events come from the isolated model.
/// Register state supplies neither the producer's final emission boundary nor
/// evidence about queued or in-flight CPU work.
pub(crate) fn verify_replacement<'job>(
    mut history: DispatchHistory<'job>,
    next: Replacement<'job, '_>,
    recording: &[Observation],
) -> Result<DispatchHistory<'job>, TransitionError> {
    let mut trace = recording.iter().copied();
    let plug = read(&mut trace, PLUG_OFFSET)?;
    let table = StockRegisterTable::from_captured_plug_word(plug)
        .ok_or(TransitionError::MissingPlugTable)?;
    let (control, return_control) = match table {
        StockRegisterTable::ZeroBranch => (0x100, 0x1c),
        StockRegisterTable::NonzeroBranch => (0x118, 0x20),
    };
    let envelope = decode_job(next.packet).map_err(TransitionError::JobFormat)?;
    let ownership = WorkAssociation::bind(next.job, next.packet, next.chain, next.slot)?;

    history.begin_retirement()?;
    confirm_stop(&mut trace, control)?;
    let fifo = table.return_count_offset();
    loop {
        match trace.next() {
            Some(Observation::ModeledProducerQuiesced) => {
                history.observe_modeled_producer_quiescence()?;
            }
            Some(Observation::Read(offset, raw)) if offset == fifo => {
                history.observe_return_fifo_count(Some(raw))?;
            }
            Some(Observation::HostOutstanding(count)) => match history.finish_retirement(count) {
                Ok(()) => break,
                Err(AssociationError::HostWorkPending) => {}
                Err(error) => return Err(error.into()),
            },
            _ => return Err(TransitionError::UnexpectedObservation),
        }
    }

    // At 0x52a98 the changed-job branch uses logical register 7.
    if envelope.fields.job_id_changed {
        let observed = read(&mut trace, return_control)?;
        expect(
            &mut trace,
            Observation::Write(return_control, observed | 0x10000),
        )?;
        // The stock register-7 setter performs a readback that it discards.
        read(&mut trace, return_control)?;
    }
    let stopped = read(&mut trace, control)?;
    if stopped & WORK_RUN != 0 {
        return Err(TransitionError::StopUnconfirmed);
    }
    if stopped & ALTERNATE_WORK_MODE != 0 {
        return Err(TransitionError::UnsupportedControlMode);
    }
    // The fixed unrolled arm at 0x52a10 clears the count field and RUN,
    // then adds the new count, mode bits and optional changed-job flag.
    let rearm = (stopped & !(WORK_COUNT_FIELD | WORK_RUN))
        | 0x8160
        | if envelope.fields.job_id_changed {
            0x80
        } else {
            0
        };
    expect(&mut trace, Observation::Write(control, rearm))?;
    let stable = WORK_COUNT_FIELD | ALTERNATE_WORK_MODE | WORK_RUN;
    if read(&mut trace, control)? & stable != rearm & stable {
        return Err(TransitionError::RearmUnconfirmed);
    }
    if trace.next().is_some() {
        return Err(TransitionError::UnexpectedObservation);
    }
    history.publish(ownership, next.assigned_nonce2)?;
    Ok(history)
}

fn confirm_stop(
    trace: &mut impl Iterator<Item = Observation>,
    control: usize,
) -> Result<(), TransitionError> {
    // 0x52af8 requests a RUN clear, then sleeps before each poll. A busy poll
    // leads to a fresh read and masked write, so unrelated bits are preserved.
    let first = read(trace, control)?;
    expect(trace, Observation::Write(control, first & !WORK_RUN))?;
    for _ in 0..STOP_POLL_LIMIT {
        expect(trace, Observation::DelayMicros(STOP_POLL_MICROS))?;
        if read(trace, control)? & WORK_RUN == 0 {
            return Ok(());
        }
        let retry = read(trace, control)?;
        expect(trace, Observation::Write(control, retry & !WORK_RUN))?;
    }
    Err(TransitionError::StopUnconfirmed)
}

fn read(
    trace: &mut impl Iterator<Item = Observation>,
    offset: usize,
) -> Result<u32, TransitionError> {
    match trace.next() {
        Some(Observation::Read(recorded, value)) if recorded == offset => Ok(value),
        _ => Err(TransitionError::UnexpectedObservation),
    }
}

fn expect(
    trace: &mut impl Iterator<Item = Observation>,
    expected: Observation,
) -> Result<(), TransitionError> {
    if trace.next() == Some(expected) {
        Ok(())
    } else {
        Err(TransitionError::UnexpectedObservation)
    }
}

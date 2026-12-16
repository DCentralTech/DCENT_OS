//! Exact stock8f584fa9 RX:2922c/4a6a4/4a6fc/303a0/171b4/2fa34.
//!
//! FlatV9 table8819c maps logical4/5/6 to physical10/14/18. One complete
//! response is FOUR words, read10/14/10/14, and count is (word18 &7fff)>>1.
//! This differs from the S9 two-word StockFpgaWork format. There is no FIFO
//! flush, command execution, power grant or query-freshness assertion here.
//! Host-read times bound collection, not the age of a buffered ASIC result.

use super::{controller, Cancellation, Query, StockHydroPicOwner};
use std::sync::atomic::Ordering;
use std::sync::{Arc, MutexGuard, TryLockError};
use std::time::{Duration, Instant};

// Software scheduling bound, not an inferred hardware FIFO capacity.
const MAX_RECORDS: usize = 64;
const DATA_PORTS: [u32; 4] = [0x10, 0x14, 0x10, 0x14];

/// Register header/data after the stock hardware-CRC-error flag is absent.
/// CRC5 is retained from the header; this does not perform a software CRC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StockRegisterResponse {
    pub chain: u8,
    pub chip_address: u8,
    pub register: u8,
    pub crc5: u8,
    pub value: u32,
}

/// Pure decoded reg44 fields. No calibration, discovery position, timestamp,
/// physical measurement qualification or monitor authority is created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StockAutomaticTemperatureFields {
    pub chip_index: u16,
    pub chip_temperature_c: i16,
    pub pcb_temperature_c: i16,
}

impl StockRegisterResponse {
    /// Exact171b4 field projection. The caller must obtain the real interval
    /// and discovered position mapping before using a result as telemetry.
    pub fn automatic_temperature_fields(
        self,
        address_interval: u8,
    ) -> Result<StockAutomaticTemperatureFields, String> {
        if self.register != 0x44
            || address_interval == 0
            || self.chip_address % address_interval != 0
            || self.value & 0xff00_ff00 != 0x0000_0100
        {
            return Err(
                "stock reg44 needs aligned chip address and local0/remote1 wire fields".into(),
            );
        }
        Ok(StockAutomaticTemperatureFields {
            chip_index: u16::from(self.chip_address / address_interval),
            chip_temperature_c: i16::from(self.value as u8) - 64,
            pcb_temperature_c: i16::from((self.value >> 16) as u8) - 64,
        })
    }
}

/// Every route preserves its original16B in the enclosing record. Nonce and
/// unsupported/error routes are returned to the sole consumer, never stolen
/// by an independent temperature reader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StockResponsePayload {
    Nonce,
    Register(StockRegisterResponse),
    AutomaticTemperature(StockRegisterResponse),
    HardwareCrcError { nonce_route: bool },
    InvalidNonceHeader,
    UnsupportedRegisterType { kind_bits: u8 },
}

/// Pure exact-size wire classifier, without owner/population/query authority.
pub fn decode_stock_response(bytes: &[u8]) -> Result<StockResponsePayload, String> {
    let bytes: &[u8; 16] = bytes
        .try_into()
        .map_err(|_| "stock Hydro response must contain exactly16 bytes".to_string())?;
    let nonce = bytes[3] & 0x80 != 0;
    if nonce {
        // 2ffb0 rejects an invalid nonce header BEFORE checking its CRC flag.
        return Ok(if bytes[0] & 0x80 == 0 {
            StockResponsePayload::InvalidNonceHeader
        } else if bytes[0] & 0x40 != 0 {
            StockResponsePayload::HardwareCrcError { nonce_route: true }
        } else {
            StockResponsePayload::Nonce
        });
    }
    if bytes[0] & 0x40 != 0 {
        return Ok(StockResponsePayload::HardwareCrcError { nonce_route: false });
    }
    let response = StockRegisterResponse {
        chain: bytes[0] & 0x0f,
        register: bytes[1],
        chip_address: bytes[2],
        crc5: bytes[3] & 0x1f,
        value: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
    };
    // Exact Hydro303a0 dispatches reg44 BEFORE the ordinary type-bit test.
    if response.register == 0x44 {
        return Ok(StockResponsePayload::AutomaticTemperature(response));
    }
    let kind_bits = bytes[3] & 0x60;
    Ok(if kind_bits == 0 {
        StockResponsePayload::Register(response)
    } else {
        StockResponsePayload::UnsupportedRegisterType { kind_bits }
    })
}

#[derive(Clone, Debug)]
pub struct StockResponseRecord {
    bytes: [u8; 16],
    payload: StockResponsePayload,
    populated_chain: bool,
    read_started_at: Instant,
    read_completed_at: Instant,
}
impl StockResponseRecord {
    pub fn bytes(&self) -> &[u8; 16] {
        &self.bytes
    }
    pub fn payload(&self) -> StockResponsePayload {
        self.payload
    }
    /// Actual plug population on the same retained owner, not ASIC census.
    pub fn populated_chain(&self) -> bool {
        self.populated_chain
    }
    pub fn read_started_at(&self) -> Instant {
        self.read_started_at
    }
    pub fn read_completed_at(&self) -> Instant {
        self.read_completed_at
    }
}

#[derive(Debug)]
pub struct StockResponseBatch {
    issuer: Arc<()>,
    count_word: u32,
    count_observed_at: Instant,
    records: Vec<StockResponseRecord>,
    error: Option<String>,
    partial_words: Vec<u32>,
    partial_read_started_at: Option<Instant>,
}
impl StockResponseBatch {
    pub fn belongs_to(&self, owner: &StockHydroPicOwner) -> bool {
        Arc::ptr_eq(&self.issuer, &owner.identity)
    }
    pub fn records(&self) -> &[StockResponseRecord] {
        &self.records
    }
    pub fn count_word(&self) -> u32 {
        self.count_word
    }
    pub fn count_observed_at(&self) -> Instant {
        self.count_observed_at
    }
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
    /// A failed frame's actual prefix; never parsed or promoted to a sample.
    pub fn partial_words(&self) -> &[u32] {
        &self.partial_words
    }
    pub fn partial_read_started_at(&self) -> Option<Instant> {
        self.partial_read_started_at
    }
    /// Snapshot scheduling hint only. FIFO arrivals after this observation
    /// are unknown; an odd remaining half-record is not consumed.
    pub fn announced_records_not_collected(&self) -> usize {
        ((self.count_word & 0x7fff) >> 1) as usize - self.records.len()
    }
}

/// Single-consumer response handle, movable into the matching future mining
/// driver alongside its existing owner. Never opens a second raw portal.
pub struct StockResponseReceiver {
    owner: Arc<StockHydroPicOwner>,
}
impl Drop for StockResponseReceiver {
    fn drop(&mut self) {
        self.owner.response_claimed.store(false, Ordering::SeqCst);
    }
}

impl StockHydroPicOwner {
    pub fn claim_response_receiver(self: &Arc<Self>) -> Result<StockResponseReceiver, String> {
        if self.terminal()
            || self
                .response_claimed
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
        {
            return Err("stock Hydro response receiver is terminal or already owned".into());
        }
        Ok(StockResponseReceiver {
            owner: self.clone(),
        })
    }

    pub(super) fn lock_responses(&self, deadline: Instant) -> Result<MutexGuard<'_, ()>, String> {
        loop {
            if Instant::now() >= deadline {
                return Err("stock Hydro RX lane deadline elapsed".into());
            }
            match self.response_lane.try_lock() {
                Ok(lane) => return Ok(lane),
                Err(TryLockError::Poisoned(_)) => return Err("stock Hydro RX lane poisoned".into()),
                Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(1)),
            }
        }
    }
}

impl StockResponseReceiver {
    /// Collect a bounded snapshot from the retained owner in an async worker.
    /// No request association or measured ASIC acquisition time is inferred.
    pub async fn collect(
        &mut self,
        limit: usize,
        deadline: Instant,
    ) -> Result<StockResponseBatch, String> {
        if !(1..=MAX_RECORDS).contains(&limit) {
            return Err("stock Hydro RX pass limit must be1..64".into());
        }
        let owner = self.owner.clone();
        let mut cancellation = Cancellation {
            owner: owner.clone(),
            complete: false,
        };
        let result = tokio::task::spawn_blocking(move || {
            let _lane = owner.lock_responses(deadline)?;
            owner.active(deadline)?;
            if controller(owner.registers.as_ref())? != owner.observation {
                owner.latch_terminal();
                return Err("stock Hydro RX ABI/plug cohort changed".into());
            }
            let count_word = owner.registers.read(0x18)?;
            let count_observed_at = Instant::now();
            let count = (((count_word & 0x7fff) >> 1) as usize).min(limit);
            let mut batch = StockResponseBatch {
                issuer: owner.identity.clone(),
                count_word,
                count_observed_at,
                records: Vec::with_capacity(count),
                error: None,
                partial_words: Vec::new(),
                partial_read_started_at: None,
            };
            'records: for _ in 0..count {
                if let Err(error) = owner.active(deadline) {
                    owner.latch_terminal();
                    batch.error = Some(error);
                    break;
                }
                let mut record = Query {
                    owner: owner.clone(),
                    complete: false,
                };
                let read_started_at = Instant::now();
                let mut bytes = [0; 16];
                // Once started, finish the fixed four-read record even if the
                // awaiting task is cancelled. A failed/partial read quarantines
                // this SAME owner/lease; no guessed flush or reopen follows.
                for (index, port) in DATA_PORTS.into_iter().enumerate() {
                    let word = match owner.registers.read(port) {
                        Ok(word) => word,
                        Err(error) => {
                            batch.error = Some(error);
                            batch.partial_read_started_at = Some(read_started_at);
                            batch.partial_words = bytes[..index * 4]
                                .chunks_exact(4)
                                .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                                .collect();
                            break 'records;
                        }
                    };
                    bytes[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
                }
                let read_completed_at = Instant::now();
                record.complete = true;
                batch.records.push(StockResponseRecord {
                    payload: decode_stock_response(&bytes)?,
                    populated_chain: owner.observation.chains.contains(&(bytes[0] & 0x0f)),
                    bytes,
                    read_started_at,
                    read_completed_at,
                });
            }
            Ok(batch)
        })
        .await
        .map_err(|e| format!("stock Hydro RX worker: {e}"))?;
        cancellation.complete = true;
        result
    }
}

#[cfg(test)]
#[path = "stock_s19_hydro_responses_tests.rs"]
mod tests;

//! Fixed read-only PSU calibration acquisition on the retained owner.
//!
//! Original8f584 4f1d4/4e110/4e2c4: PSU command06, descriptor20/bus1,
//! not the PIC JUMP opcode06 on the distinct hashboard PIC route. Native
//! cacf6688 byte join pins requests,39/40-byte frames, raw32, CRC tables and
//! fields. Inner calibration status is separate from an outer parser boundary.
//! This exposes raw data only; no voltage/ON or physical identity grant.

use super::*;

fn calibration_dialect(version: u16) -> StockPsuChecksumDialect {
    // 4f27c/280/284: CMP(raw,62); CMPNE(raw-64,2); MOVLS selects V2.
    // Winning version-probe dialect is not this selector.
    if matches!(version, 0x62 | 0x64..=0x66) {
        StockPsuChecksumDialect::LittleEndianWordSum
    } else {
        StockPsuChecksumDialect::ByteSum
    }
}
fn calibration_request(dialect: StockPsuChecksumDialect) -> &'static [u8] {
    match dialect {
        StockPsuChecksumDialect::ByteSum => &[0x55, 0xaa, 6, 6, 0x40, 0x20, 0x6c, 0],
        StockPsuChecksumDialect::LittleEndianWordSum => &[0x55, 0xaa, 8, 6, 0, 0, 0x20, 0, 0x28, 6],
    }
}
fn calibration_shape(dialect: StockPsuChecksumDialect) -> (usize, usize, u8) {
    match dialect {
        StockPsuChecksumDialect::ByteSum => (39, 5, 3),
        StockPsuChecksumDialect::LittleEndianWordSum => (40, 6, 4),
    }
}
/// ReflectedA001/initFFFF, independently joined to all256 original table
/// words at727f8/728f8. Stored inner CRC is big-endian.
fn calibration_crc(bytes: &[u8]) -> u16 {
    let mut crc = 0xffff_u16;
    for &byte in bytes {
        crc ^= u16::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ if crc & 1 == 1 { 0xa001 } else { 0 };
        }
    }
    crc
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StockPsuCalibrationCrcError {
    pub stored: u16,
    pub calculated: u16,
}
/// Raw CRC-checked data; not PSU/model or power-admission identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StockPsuCalibrationPayload {
    raw: [u8; 32],
}
impl StockPsuCalibrationPayload {
    pub fn raw(&self) -> &[u8; 32] {
        &self.raw
    }
    pub fn primary_encoded_serial(&self) -> [u8; 8] {
        std::array::from_fn(|i| self.raw[i])
    }
    pub fn secondary_encoded_serial(&self) -> [u8; 4] {
        std::array::from_fn(|i| self.raw[8 + i])
    }
    pub fn offset_millivolts(&self) -> i16 {
        i16::from_be_bytes([self.raw[12], self.raw[13]])
    }
    pub fn raw_deltas(&self) -> [i8; 14] {
        std::array::from_fn(|i| self.raw[14 + i] as i8)
    }
    pub fn encoded_date(&self) -> [u8; 2] {
        [self.raw[28], self.raw[29]]
    }
    pub fn point_count(&self) -> usize {
        self.raw[14..28]
            .iter()
            .position(|&b| b == 0x80)
            .map_or(15, |p| p + 1)
    }
}
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StockPsuCalibrationPoint {
    pub nominal_volts: f64,
    pub reported_volts: f64,
}
/// A validated complete outer frame. Prefix bytes stay uninterpreted; inner
/// CRC failure is data status rather than an unfinished transaction.
#[derive(Clone, Debug)]
pub struct StockPsuCalibrationFrame {
    raw_version: u16,
    dialect: StockPsuChecksumDialect,
    raw_reply: Vec<u8>,
    raw_payload: [u8; 32],
}
impl StockPsuCalibrationFrame {
    pub fn dialect(&self) -> StockPsuChecksumDialect {
        self.dialect
    }
    pub fn raw_reply(&self) -> &[u8] {
        &self.raw_reply
    }
    pub fn uninterpreted_prefix(&self) -> &[u8] {
        let (_, start, _) = calibration_shape(self.dialect);
        &self.raw_reply[4..start]
    }
    pub fn raw_payload(&self) -> &[u8; 32] {
        &self.raw_payload
    }
    pub fn payload(&self) -> Result<StockPsuCalibrationPayload, StockPsuCalibrationCrcError> {
        let stored = u16::from_be_bytes([self.raw_payload[30], self.raw_payload[31]]);
        let calculated = calibration_crc(&self.raw_payload[..30]);
        if stored != calculated {
            return Err(StockPsuCalibrationCrcError { stored, calculated });
        }
        Ok(StockPsuCalibrationPayload {
            raw: self.raw_payload,
        })
    }
    /// Pure V2 projection only. Legacy V1 has a different native DAC curve;
    /// absence never rejects the raw observation or grants nominal power.
    pub fn word_sum_points(&self) -> Option<Vec<StockPsuCalibrationPoint>> {
        if self.dialect != StockPsuChecksumDialect::LittleEndianWordSum {
            return None;
        }
        let body = self.payload().ok()?;
        let count = body.point_count();
        if count <= 1 {
            return None;
        } // Native4f504/508: uncalibrated fallback.
          // Actual span literal4f858 is4.600000000000001, not literal4.6.
        let span = f64::from_bits(0x4012_6666_6666_6668);
        let high = f64::from_bits(0x4035_9999_9999_999a);
        let step = span / (count - 1) as f64;
        let mut correction = i32::from(body.offset_millivolts());
        let mut points = Vec::with_capacity(count);
        for index in 0..count {
            if index != 0 {
                correction += i32::from(body.raw[13 + index] as i8);
            }
            // Native VMLS is non-fused: do not replace with mul_add.
            let nominal = high - (index as f64 * step);
            points.push(StockPsuCalibrationPoint {
                nominal_volts: nominal,
                reported_volts: nominal + f64::from(correction) / 1000.0,
            });
        }
        Some(points)
    }
}
/// Pure supplied bytes/version grant no endpoint authority. The worker below
/// binds observations to the actual existing same-owner version transaction.
pub fn decode_stock_psu_calibration(
    raw_version: u16,
    response: &[u8],
) -> Result<StockPsuCalibrationFrame, String> {
    let dialect = calibration_dialect(raw_version);
    let (length, start, _) = calibration_shape(dialect);
    if response.len() != length || response[..4] != [0x55, 0xaa, (length - 2) as u8, 6] {
        return Err("stock PSU calibration outer length/header is invalid".into());
    }
    let tail = length - 2;
    let checksum = match dialect {
        StockPsuChecksumDialect::ByteSum => response[2..tail]
            .iter()
            .fold(0_u16, |s, &b| s.wrapping_add(u16::from(b))),
        StockPsuChecksumDialect::LittleEndianWordSum => {
            response[2..tail].chunks_exact(2).fold(0_u16, |s, w| {
                s.wrapping_add(u16::from_le_bytes([w[0], w[1]]))
            })
        }
    };
    if response[tail..] != checksum.to_le_bytes() {
        return Err("stock PSU calibration outer checksum is invalid".into());
    }
    let raw_payload = response[start..start + 32]
        .try_into()
        .map_err(|_| "stock PSU calibration payload lost its fixed length")?;
    Ok(StockPsuCalibrationFrame {
        raw_version,
        dialect,
        raw_reply: response.to_vec(),
        raw_payload,
    })
}
#[derive(Clone, Debug)]
pub struct StockPsuCalibrationAttempt {
    retry: u8,
    completed_tx_bytes: usize,
    read_started_at: Option<Instant>,
    raw_reply: Vec<u8>,
    error: Option<String>,
}
impl StockPsuCalibrationAttempt {
    pub fn retry(&self) -> u8 {
        self.retry
    }
    pub fn completed_tx_bytes(&self) -> usize {
        self.completed_tx_bytes
    }
    pub fn read_started_at(&self) -> Option<Instant> {
        self.read_started_at
    }
    pub fn raw_reply(&self) -> &[u8] {
        &self.raw_reply
    }
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
}
#[derive(Clone, Debug)]
pub struct StockPsuCalibrationObservation {
    issuer: Arc<()>,
    raw_version: u16,
    read_started_at: Instant,
    completed_at: Instant,
    frame: StockPsuCalibrationFrame,
}
impl StockPsuCalibrationObservation {
    pub fn same_owner(&self, owner: &StockHydroPicOwner) -> bool {
        Arc::ptr_eq(&self.issuer, &owner.identity)
    }
    pub fn raw_version(&self) -> u16 {
        self.raw_version
    }
    pub fn read_started_at(&self) -> Instant {
        self.read_started_at
    }
    pub fn completed_at(&self) -> Instant {
        self.completed_at
    }
    pub fn frame(&self) -> &StockPsuCalibrationFrame {
        &self.frame
    }
}
#[derive(Clone, Debug)]
pub struct StockPsuCalibrationPass {
    issuer: Arc<()>,
    attempts: Vec<StockPsuCalibrationAttempt>,
    observation: Option<StockPsuCalibrationObservation>,
    error: Option<String>,
}
impl StockPsuCalibrationPass {
    pub fn same_owner(&self, owner: &StockHydroPicOwner) -> bool {
        Arc::ptr_eq(&self.issuer, &owner.identity)
    }
    pub fn attempts(&self) -> &[StockPsuCalibrationAttempt] {
        &self.attempts
    }
    pub fn observation(&self) -> Option<&StockPsuCalibrationObservation> {
        self.observation.as_ref()
    }
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
}
enum CalibrationFailure {
    Io(String),
    Protocol(String),
}
impl StockHydroPicOwner {
    fn calibration_attempt(
        &self,
        raw_version: u16,
        attempt: &mut StockPsuCalibrationAttempt,
        deadline: Instant,
    ) -> Result<StockPsuCalibrationFrame, CalibrationFailure> {
        let dialect = calibration_dialect(raw_version);
        for &byte in calibration_request(dialect) {
            self.command(
                super::psu_worker::fixed_psu_word(dialect, Some(byte)),
                deadline,
            )
            .map_err(CalibrationFailure::Io)?;
            attempt.completed_tx_bytes += 1;
            self.pause(10, deadline).map_err(CalibrationFailure::Io)?;
        }
        self.pause(
            match dialect {
                StockPsuChecksumDialect::ByteSum => 400,
                StockPsuChecksumDialect::LittleEndianWordSum => 500,
            },
            deadline,
        )
        .map_err(CalibrationFailure::Io)?;
        attempt.read_started_at = Some(Instant::now());
        for _ in 0..calibration_shape(dialect).0 {
            attempt.raw_reply.push(
                self.command(super::psu_worker::fixed_psu_word(dialect, None), deadline)
                    .map_err(CalibrationFailure::Io)?,
            );
            self.pause(10, deadline).map_err(CalibrationFailure::Io)?;
        }
        self.pause(100, deadline).map_err(CalibrationFailure::Io)?;
        decode_stock_psu_calibration(raw_version, &attempt.raw_reply)
            .map_err(CalibrationFailure::Protocol)
    }
    fn calibration(
        self: &Arc<Self>,
        version: StockPsuVersionObservation,
        deadline: Instant,
    ) -> Result<StockPsuCalibrationPass, String> {
        if !version.same_owner(self) {
            return Err("foreign owner PSU version cannot select calibration wire dialect".into());
        }
        let _lane = self.lock(deadline)?;
        self.active(deadline)?;
        let observed = controller(self.registers.as_ref()).map_err(|error| {
            self.latch_terminal();
            error
        })?;
        if observed != self.observation {
            self.latch_terminal();
            return Err("Hydro calibration controller/population changed".into());
        }
        let mut query = Query {
            owner: self.clone(),
            complete: false,
        };
        let mut pass = StockPsuCalibrationPass {
            issuer: self.identity.clone(),
            attempts: Vec::new(),
            observation: None,
            error: None,
        };
        for retry in 1..=calibration_shape(calibration_dialect(version.raw_version())).2 {
            if let Err(error) = self.active(deadline) {
                // A stop before the first admitted attempt has no wire tail.
                // Prior malformed attempts retain the unresolved boundary.
                query.complete = pass.attempts.is_empty();
                pass.error = Some(error);
                return Ok(pass);
            }
            let mut attempt = StockPsuCalibrationAttempt {
                retry,
                completed_tx_bytes: 0,
                read_started_at: None,
                raw_reply: Vec::new(),
                error: None,
            };
            match self.calibration_attempt(version.raw_version(), &mut attempt, deadline) {
                Ok(frame) => {
                    // Complete outer header/checksum establishes boundary.
                    // Bad inner CRC/no curve is data status, not bus poisoning.
                    let read_started_at = attempt
                        .read_started_at
                        .ok_or("calibration lacks actual read interval")?;
                    query.complete = true;
                    pass.observation = Some(StockPsuCalibrationObservation {
                        issuer: self.identity.clone(),
                        raw_version: version.raw_version(),
                        read_started_at,
                        completed_at: Instant::now(),
                        frame,
                    });
                    pass.attempts.push(attempt);
                    return Ok(pass);
                }
                Err(CalibrationFailure::Protocol(error)) => {
                    attempt.error = Some(error);
                    pass.attempts.push(attempt);
                }
                Err(CalibrationFailure::Io(error)) => {
                    attempt.error = Some(error.clone());
                    pass.error = Some(error);
                    pass.attempts.push(attempt);
                    return Ok(pass);
                }
            }
        }
        pass.error = Some("stock PSU calibration fixed attempts exhausted".into());
        Ok(pass)
    }
    /// Real read-only calibration after real same-owner version acquisition.
    /// No factory/ASIC census or power permit is required or produced.
    pub async fn acquire_psu_calibration(
        self: &Arc<Self>,
        version: &StockPsuVersionObservation,
        deadline: Instant,
    ) -> Result<StockPsuCalibrationPass, String> {
        if !version.same_owner(self) {
            return Err("foreign owner PSU version cannot select calibration wire dialect".into());
        }
        let mut cancellation = Cancellation {
            owner: self.clone(),
            complete: false,
        };
        let owner = self.clone();
        let version = version.clone();
        let result = tokio::task::spawn_blocking(move || owner.calibration(version, deadline))
            .await
            .map_err(|error| format!("Hydro PSU calibration worker: {error}"))?;
        cancellation.complete = true;
        result
    }
}
#[cfg(test)]
#[path = "stock_s19_hydro_psu_calibration_tests.rs"]
mod tests;

#[path = "stock_s19_hydro_psu_legacy_curve.rs"]
mod legacy_curve;
pub use legacy_curve::{stock_psu_legacy_nominal_volts, StockPsuLegacyCalibrationPoint};

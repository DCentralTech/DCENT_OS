//! Fixed stock PSU version transaction on the retained management owner.
//! Read-only raw metadata; no power, voltage or physical identity grant.
//!
//! Original4f034→4e110/4e2c4 performs3 V1 then4 V2 attempts. Each outer byte
//! uses a separate count1 helper (not one8-byte515b0 transfer). Bus1 and packed
//! descriptor0x20 select7-bit slave0x10 through the SAME flat IIC portal0x30.

use super::*;

fn version_word(dialect: StockPsuChecksumDialect, data: Option<u8>) -> u32 {
    let route = 0x0420_0000;
    let register_zero_prefix = match dialect {
        StockPsuChecksumDialect::ByteSum => 0x0100_0000,
        StockPsuChecksumDialect::LittleEndianWordSum => 0,
    };
    route | register_zero_prefix | data.map(u32::from).unwrap_or(0x0208_0000)
}

// Same exact private PSU byte packing for the fixed calibration read.
// This pure helper adds neither another mapping nor an external raw API.
pub(super) fn fixed_psu_word(dialect: StockPsuChecksumDialect, data: Option<u8>) -> u32 {
    version_word(dialect, data)
}

#[derive(Clone, Debug)]
pub struct StockPsuVersionAttempt {
    dialect: StockPsuChecksumDialect,
    retry: u8,
    started_at: Instant,
    completed_tx_bytes: usize,
    read_started_at: Option<Instant>,
    reply: Vec<u8>,
    error: Option<String>,
}
impl StockPsuVersionAttempt {
    pub fn dialect(&self) -> StockPsuChecksumDialect {
        self.dialect
    }
    pub fn retry(&self) -> u8 {
        self.retry
    }
    pub fn started_at(&self) -> Instant {
        self.started_at
    }
    pub fn request_template(&self) -> [u8; 6] {
        self.dialect.version_request()
    }
    /// Confirmed port completions, not an assertion about a failed write.
    pub fn completed_tx_bytes(&self) -> usize {
        self.completed_tx_bytes
    }
    pub fn read_started_at(&self) -> Option<Instant> {
        self.read_started_at
    }
    pub fn raw_reply(&self) -> &[u8] {
        &self.reply
    }
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
}

/// Validated actual response bytes; not a family/calibration or power permit.
#[derive(Clone, Debug)]
pub struct StockPsuVersionObservation {
    issuer: Arc<()>,
    dialect: StockPsuChecksumDialect,
    raw_version: u16,
    raw_reply: [u8; 8],
    read_started_at: Instant,
    completed_at: Instant,
}
impl StockPsuVersionObservation {
    pub fn same_owner(&self, owner: &StockHydroPicOwner) -> bool {
        Arc::ptr_eq(&self.issuer, &owner.identity)
    }
    pub fn dialect(&self) -> StockPsuChecksumDialect {
        self.dialect
    }
    pub fn raw_version(&self) -> u16 {
        self.raw_version
    }
    pub fn raw_reply(&self) -> &[u8; 8] {
        &self.raw_reply
    }
    pub fn read_started_at(&self) -> Instant {
        self.read_started_at
    }
    pub fn completed_at(&self) -> Instant {
        self.completed_at
    }
}

#[derive(Clone, Debug)]
pub struct StockPsuVersionPass {
    issuer: Arc<()>,
    attempts: Vec<StockPsuVersionAttempt>,
    observation: Option<StockPsuVersionObservation>,
    error: Option<String>,
}
impl StockPsuVersionPass {
    pub fn same_owner(&self, owner: &StockHydroPicOwner) -> bool {
        Arc::ptr_eq(&self.issuer, &owner.identity)
    }
    pub fn attempts(&self) -> &[StockPsuVersionAttempt] {
        &self.attempts
    }
    pub fn observation(&self) -> Option<&StockPsuVersionObservation> {
        self.observation.as_ref()
    }
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
}

enum VersionFailure {
    Io(String),
    Protocol(String),
}

impl StockHydroPicOwner {
    fn psu_version_attempt(
        &self,
        attempt: &mut StockPsuVersionAttempt,
        deadline: Instant,
    ) -> Result<u16, VersionFailure> {
        for byte in attempt.dialect.version_request() {
            self.command(version_word(attempt.dialect, Some(byte)), deadline)
                .map_err(VersionFailure::Io)?;
            attempt.completed_tx_bytes += 1;
            self.pause(10, deadline).map_err(VersionFailure::Io)?;
        }
        let turnaround = match attempt.dialect {
            StockPsuChecksumDialect::ByteSum => 400,
            StockPsuChecksumDialect::LittleEndianWordSum => 500,
        };
        self.pause(turnaround, deadline)
            .map_err(VersionFailure::Io)?;
        attempt.read_started_at = Some(Instant::now());
        for _ in 0..8 {
            // Preserve every actually observed byte even if a following
            // helper pause/deadline fails; do not fill holes or restamp data.
            attempt.reply.push(
                self.command(version_word(attempt.dialect, None), deadline)
                    .map_err(VersionFailure::Io)?,
            );
            self.pause(10, deadline).map_err(VersionFailure::Io)?;
        }
        self.pause(100, deadline).map_err(VersionFailure::Io)?;
        decode_stock_psu_version(attempt.dialect, &attempt.reply).map_err(VersionFailure::Protocol)
    }

    fn psu_version(self: &Arc<Self>, deadline: Instant) -> Result<StockPsuVersionPass, String> {
        let _lane = self.lock(deadline)?;
        self.active(deadline)?;
        let observed = controller(self.registers.as_ref()).map_err(|error| {
            self.latch_terminal();
            error
        })?;
        if observed != self.observation {
            self.latch_terminal();
            return Err("Hydro PSU probe retained controller/population changed".into());
        }
        let mut query = Query {
            owner: self.clone(),
            complete: false,
        };
        let mut pass = StockPsuVersionPass {
            issuer: self.identity.clone(),
            attempts: Vec::new(),
            observation: None,
            error: None,
        };
        // The one retained transaction covers this exact observed native
        // read-only retry/fallback sequence. Invalid full intermediate frames
        // never release the lease or claim a clean parser/new observation.
        for (dialect, retries) in [
            (StockPsuChecksumDialect::ByteSum, 3),
            (StockPsuChecksumDialect::LittleEndianWordSum, 4),
        ] {
            for retry in 1..=retries {
                if let Err(error) = self.active(deadline) {
                    // No attempt means no raw command was admitted. Keep the
                    // known clean boundary when a preflight stop wins here.
                    // Any prior malformed attempt still retains quarantine.
                    query.complete = pass.attempts.is_empty();
                    pass.error = Some(error);
                    return Ok(pass);
                }
                let mut attempt = StockPsuVersionAttempt {
                    dialect,
                    retry,
                    started_at: Instant::now(),
                    completed_tx_bytes: 0,
                    read_started_at: None,
                    reply: Vec::new(),
                    error: None,
                };
                match self.psu_version_attempt(&mut attempt, deadline) {
                    Ok(raw_version) => {
                        let raw_reply: [u8; 8] =
                            attempt.reply.as_slice().try_into().map_err(|_| {
                                "validated PSU response lost its exact8-byte length"
                            })?;
                        let read_started_at = attempt
                            .read_started_at
                            .ok_or("validated PSU response lacks original read interval")?;
                        pass.observation = Some(StockPsuVersionObservation {
                            issuer: self.identity.clone(),
                            dialect,
                            raw_version,
                            raw_reply,
                            read_started_at,
                            completed_at: Instant::now(),
                        });
                        pass.attempts.push(attempt);
                        query.complete = true;
                        return Ok(pass);
                    }
                    Err(VersionFailure::Protocol(error)) => {
                        attempt.error = Some(error);
                        pass.attempts.push(attempt);
                    }
                    Err(VersionFailure::Io(error)) => {
                        attempt.error = Some(error.clone());
                        pass.error = Some(error);
                        pass.attempts.push(attempt);
                        // Raw command/timeout failures have unknown outcomes;
                        // unlike the native ignored return, no retry follows.
                        return Ok(pass);
                    }
                }
            }
        }
        pass.error = Some("stock PSU version V1/V2 fixed attempts exhausted".into());
        Ok(pass)
    }

    /// Actual fixed version query only; no physical model label or voltage/ON.
    pub async fn acquire_psu_version(
        self: &Arc<Self>,
        deadline: Instant,
    ) -> Result<StockPsuVersionPass, String> {
        let mut cancellation = Cancellation {
            owner: self.clone(),
            complete: false,
        };
        let owner = self.clone();
        let result = tokio::task::spawn_blocking(move || owner.psu_version(deadline))
            .await
            .map_err(|error| format!("Hydro PSU version worker: {error}"))?;
        cancellation.complete = true;
        result
    }
}

#[cfg(test)]
#[path = "stock_s19_hydro_psu_worker_tests.rs"]
mod tests;

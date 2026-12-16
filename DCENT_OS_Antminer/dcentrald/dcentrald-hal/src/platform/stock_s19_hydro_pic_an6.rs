//! Fixed PIC AN6 read on the retained exact stock Hydro management owner.
//!
//! Original8f584 1c978 ->4ca78(mode1) ->50d00/50c78. Only command3a,
//! six TX/seven RX bytes, same observed chain descriptor and IIC lane.
//! The timestamp is the worker's actual read interval, not an ADC conversion
//! clock. Native scaling is a pure projection, not calibrated rail isolation,
//! PSU identity or a power permission. No setter or alternate ADC command.
use super::*;

const AN6_REQUEST: [u8; 6] = [0x55, 0xaa, 4, 0x3a, 0, 0x3e];

fn decode_an6(reply: &[u8]) -> Result<u16, String> {
    if reply.len() != 7 || reply[..3] != [7, 0x3a, 1] {
        return Err("stock PIC AN6 response length/header is invalid".into());
    }
    let sum: u16 = reply[..5].iter().map(|&byte| u16::from(byte)).sum();
    if reply[5..] != sum.to_be_bytes() {
        return Err("stock PIC AN6 response checksum is invalid".into());
    }
    // Original retains all16bits; no undocumented10bit mask or synthetic hole.
    Ok(u16::from_be_bytes([reply[3], reply[4]]))
}

#[derive(Clone, Debug)]
pub struct StockPicAn6Observation {
    issuer: Arc<()>,
    chain: u8,
    raw_adc: u16,
    raw_reply: [u8; 7],
    read_started_at: Instant,
    completed_at: Instant,
}
impl StockPicAn6Observation {
    pub fn same_owner(&self, owner: &StockHydroPicOwner) -> bool {
        Arc::ptr_eq(&self.issuer, &owner.identity)
    }
    pub fn chain(&self) -> u8 {
        self.chain
    }
    pub fn raw_adc(&self) -> u16 {
        self.raw_adc
    }
    pub fn raw_reply(&self) -> &[u8; 7] {
        &self.raw_reply
    }
    pub fn read_started_at(&self) -> Instant {
        self.read_started_at
    }
    pub fn completed_at(&self) -> Instant {
        self.completed_at
    }
    /// Original1c978's separate binary64 multiply sequence. This does not
    /// assert physical calibration or supply a power-admission capability.
    pub fn native_scaled_volts(&self) -> f64 {
        ((f64::from(self.raw_adc) * 3.3) * 0.000_976_562_5) * 7.6
    }
}

#[derive(Clone, Debug)]
pub struct StockPicAn6Attempt {
    chain: u8,
    completed_tx_bytes: usize,
    read_started_at: Option<Instant>,
    raw_reply: Vec<u8>,
    observation: Option<StockPicAn6Observation>,
    error: Option<String>,
}
impl StockPicAn6Attempt {
    pub fn chain(&self) -> u8 {
        self.chain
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
    pub fn observation(&self) -> Option<&StockPicAn6Observation> {
        self.observation.as_ref()
    }
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
}

#[derive(Clone, Debug)]
pub struct StockPicAn6Pass {
    issuer: Arc<()>,
    attempts: Vec<StockPicAn6Attempt>,
    error: Option<String>,
}
#[derive(Clone, Copy, Debug)]
pub struct StockPicAn6Minimum {
    pub native_scaled_volts: f64,
    pub oldest_read_started_at: Instant,
}
impl StockPicAn6Pass {
    pub fn same_owner(&self, owner: &StockHydroPicOwner) -> bool {
        Arc::ptr_eq(&self.issuer, &owner.identity)
    }
    pub fn attempts(&self) -> &[StockPicAn6Attempt] {
        &self.attempts
    }
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
    /// Complete actual observed-chain reduction only; missing/failed reads do
    /// not become a zero voltage or a partial-population minimum.
    pub fn minimum(
        &self,
        owner: &StockHydroPicOwner,
        now: Instant,
        max_age: Duration,
    ) -> Result<StockPicAn6Minimum, String> {
        if owner.terminal()
            || !self.same_owner(owner)
            || self.error.is_some()
            || self.attempts.len() != owner.observation.chains.len()
        {
            return Err("PIC AN6 pass belongs to another owner or incomplete population".into());
        }
        let mut minimum: Option<StockPicAn6Minimum> = None;
        for &chain in &owner.observation.chains {
            let mut matching = self.attempts.iter().filter(|a| a.chain == chain);
            let attempt = matching.next().ok_or("PIC AN6 chain is missing")?;
            if matching.next().is_some()
                || attempt.completed_tx_bytes != 6
                || attempt.error.is_some()
            {
                return Err("PIC AN6 chain is duplicate or failed".into());
            }
            let value = attempt
                .observation
                .as_ref()
                .ok_or("PIC AN6 chain has no observation")?;
            if !value.same_owner(owner)
                || value.chain != chain
                || value.read_started_at > value.completed_at
                || value.completed_at > now
                || now.duration_since(value.read_started_at) > max_age
            {
                return Err("PIC AN6 original read interval is foreign, future or expired".into());
            }
            let volts = value.native_scaled_volts();
            minimum = Some(match minimum {
                Some(previous) => StockPicAn6Minimum {
                    native_scaled_volts: previous.native_scaled_volts.min(volts),
                    oldest_read_started_at: previous
                        .oldest_read_started_at
                        .min(value.read_started_at),
                },
                None => StockPicAn6Minimum {
                    native_scaled_volts: volts,
                    oldest_read_started_at: value.read_started_at,
                },
            });
        }
        minimum.ok_or_else(|| "PIC AN6 population is empty".into())
    }
}

impl StockHydroPicOwner {
    fn an6_query(
        self: &Arc<Self>,
        attempt: &mut StockPicAn6Attempt,
        deadline: Instant,
    ) -> Result<(), String> {
        self.active(deadline)?;
        // Once this fixed transaction starts, finish it within its original
        // deadline despite awaiting-task cancellation. No next chain starts.
        let mut query = Query {
            owner: self.clone(),
            complete: false,
        };
        let mut attempted_write = false;
        let result = (|| -> Result<StockPicAn6Observation, String> {
            for byte in AN6_REQUEST {
                self.command_tracked(
                    portal_word(attempt.chain, Some(byte)),
                    deadline,
                    &mut attempted_write,
                )?;
                attempt.completed_tx_bytes += 1;
            }
            self.pause(10, deadline)?; // Existing50d00 helper completion.
            self.pause(10, deadline)?; // Actual4cb1c/4cb20 turnaround.
            attempt.read_started_at = Some(Instant::now());
            for _ in 0..7 {
                attempt.raw_reply.push(self.command_tracked(
                    portal_word(attempt.chain, None),
                    deadline,
                    &mut attempted_write,
                )?);
            }
            self.pause(10, deadline)?; // Existing50c78 helper completion.
            let raw_adc = decode_an6(&attempt.raw_reply)?;
            let raw_reply = attempt
                .raw_reply
                .as_slice()
                .try_into()
                .map_err(|_| "validated PIC AN6 response lost fixed length")?;
            Ok(StockPicAn6Observation {
                issuer: self.identity.clone(),
                chain: attempt.chain,
                raw_adc,
                raw_reply,
                read_started_at: attempt
                    .read_started_at
                    .ok_or("PIC AN6 read interval absent")?,
                completed_at: Instant::now(),
            })
        })();
        match result {
            Ok(observation) => {
                attempt.observation = Some(observation);
                query.complete = true;
                Ok(())
            }
            Err(error) => {
                // A definite zero-attempt readiness read/deadline error did
                // not touch the PIC parser. Any attempted backend write,
                // including Err before acknowledgement, retains quarantine.
                query.complete = !attempted_write;
                Err(error)
            }
        }
    }

    fn pic_an6(self: &Arc<Self>, deadline: Instant) -> Result<StockPicAn6Pass, String> {
        let _lane = self.lock(deadline)?;
        self.active(deadline)?;
        let observed = controller(self.registers.as_ref()).map_err(|error| {
            self.latch_terminal();
            error
        })?;
        if observed != self.observation {
            self.latch_terminal();
            return Err("PIC AN6 retained controller/population changed".into());
        }
        let mut pass = StockPicAn6Pass {
            issuer: self.identity.clone(),
            error: None,
            attempts: self
                .observation
                .chains
                .iter()
                .map(|&chain| StockPicAn6Attempt {
                    chain,
                    completed_tx_bytes: 0,
                    read_started_at: None,
                    raw_reply: Vec::new(),
                    observation: None,
                    error: None,
                })
                .collect(),
        };
        for attempt in &mut pass.attempts {
            if let Err(error) = self.an6_query(attempt, deadline) {
                attempt.error = Some(error.clone());
                pass.error = Some(error);
                self.latch_terminal();
                break;
            }
        }
        Ok(pass)
    }
    /// Fixed AN6 reads on all observed chains of this existing map/lease.
    /// No second mapping, factory/census prerequisite, voltage setter or ON.
    pub async fn acquire_pic_an6(
        self: &Arc<Self>,
        deadline: Instant,
    ) -> Result<StockPicAn6Pass, String> {
        let mut cancellation = Cancellation {
            owner: self.clone(),
            complete: false,
        };
        let owner = self.clone();
        let result = tokio::task::spawn_blocking(move || owner.pic_an6(deadline))
            .await
            .map_err(|error| format!("PIC AN6 read worker: {error}"))?;
        cancellation.complete = true;
        result
    }
}

#[cfg(test)]
#[path = "stock_s19_hydro_pic_an6_tests.rs"]
mod tests;

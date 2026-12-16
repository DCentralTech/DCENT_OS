//! Read-only consumers of the retained stock management owner.
//!
//! Whole real PIC passes share one publication epoch. A pending bounded
//! refresh retains only the previous pass's original age; failed/cancelled
//! refreshes revoke it, including already-copied observation leases.
//! EEPROM read/decode behavior below is unchanged by this publication seam.

use super::*;
use dcentrald_api_types::bm1398_zhiju_factory::Bm1398ZhijuFactoryPage;
use dcentrald_common::hydro_cooling_feedback::CoolingSourceRevoker;

#[derive(Debug)]
struct PicMailbox {
    generation: u64,
    latest: Option<PicPass>,
    source_revokers: Vec<CoolingSourceRevoker>,
}
impl PicMailbox {
    fn revoke_consumers(&mut self) {
        // Fixed deny-only handles perform atomic invalidation, never arbitrary
        // callbacks or IIC/GPIO work while the publication mutex is held.
        self.source_revokers.retain(CoolingSourceRevoker::revoke);
    }
}

/// Immutable historical read data plus a same-feed revocation generation.
#[derive(Clone, Debug)]
pub struct PicObservation {
    pass: PicPass,
    extrema: PicExtrema,
    publication: Arc<Mutex<PicMailbox>>,
    generation: u64,
}
impl PicObservation {
    /// Historical data only; this does not claim the lease remains current.
    pub fn extrema(&self) -> PicExtrema {
        self.extrema
    }
    pub fn samples(&self) -> impl Iterator<Item = &PicSample> {
        self.pass.attempts.iter().filter_map(|a| a.sample.as_ref())
    }
    /// Recheck at consumption against the actual same feed, active owner and
    /// original acquisition age. Copied data cannot outlive its revocation.
    /// This is read evidence, never a power or full-policy permission token.
    pub fn current_for(
        &self,
        feed: &PicFeed,
        now: Instant,
        max_age: Duration,
    ) -> Result<PicExtrema, String> {
        if !Arc::ptr_eq(&self.publication, &feed.latest) {
            return Err("S19 Hydro PIC observation belongs to another publication epoch".into());
        }
        let mailbox = self
            .publication
            .lock()
            .map_err(|_| "S19 Hydro mailbox poisoned")?;
        if self.generation == u64::MAX
            || mailbox.generation != self.generation
            || mailbox.latest.is_none()
        {
            return Err("S19 Hydro PIC observation was revoked or replaced".into());
        }
        let extrema = self.pass.extrema(&feed.owner, now, max_age)?;
        if extrema.acquired_at < feed.epoch {
            return Err("S19 Hydro acquisition precedes its publication epoch".into());
        }
        Ok(extrema)
    }
}

pub struct PicFeed {
    owner: Arc<StockHydroPicOwner>,
    epoch: Instant,
    refresh_lane: tokio::sync::Mutex<()>,
    latest: Arc<Mutex<PicMailbox>>,
}
struct PicRefresh<'a> {
    feed: &'a PicFeed,
    complete: bool,
}
impl Drop for PicRefresh<'_> {
    fn drop(&mut self) {
        if !self.complete {
            self.feed.revoke();
        }
    }
}
impl PicFeed {
    pub fn new(owner: Arc<StockHydroPicOwner>) -> Arc<Self> {
        Arc::new(Self {
            owner,
            epoch: Instant::now(),
            refresh_lane: tokio::sync::Mutex::new(()),
            latest: Arc::new(Mutex::new(PicMailbox {
                generation: 0,
                latest: None,
                source_revokers: Vec::new(),
            })),
        })
    }
    pub fn epoch(&self) -> Instant {
        self.epoch
    }
    pub fn owner(&self) -> &Arc<StockHydroPicOwner> {
        &self.owner
    }
    /// Bind the actual evaluator's creator-issued deny-only handle to this
    /// existing feed. This neither creates another mapper nor issues a permit.
    /// Registration invalidates any prior evaluation before returning.
    pub fn bind_source_revoker(&self, revoker: CoolingSourceRevoker) -> Result<(), String> {
        // The mapping's direct terminal choke must revoke copied evaluations
        // even when no feed tick/revoke follows. Release its lifecycle lock
        // before taking the publication mutex: there is no nested lock order.
        self.owner.bind_source_revoker(revoker.clone())?;
        let mut mailbox = self.latest.lock().map_err(|_| "S19 Hydro mailbox poisoned")?;
        if !revoker.revoke() {
            return Err("S19 Hydro cooling evaluator already dropped".into());
        }
        mailbox.source_revokers.retain(CoolingSourceRevoker::is_live);
        if !mailbox.source_revokers.iter().any(|bound| bound.same_source(&revoker)) {
            mailbox.source_revokers.push(revoker);
        }
        Ok(())
    }
    /// Monotonic revocation only. A concurrent in-flight refresh cannot later
    /// publish into this changed generation. Saturation permanently closes it.
    pub fn revoke(&self) {
        let mut mailbox = self.latest.lock().unwrap_or_else(|p| p.into_inner());
        mailbox.latest = None;
        mailbox.generation = mailbox.generation.saturating_add(1);
        mailbox.revoke_consumers();
    }
    pub async fn refresh(&self, deadline: Instant) -> Result<(), String> {
        let _refresh = tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline),
            self.refresh_lane.lock(),
        )
        .await
        .map_err(|_| "S19 Hydro publication lane deadline elapsed".to_string())?;
        // Cancelling a not-started wait above must not revoke another active
        // publisher. Once this transaction starts, every failure/drop revokes.
        let mut transaction = PicRefresh {
            feed: self,
            complete: false,
        };
        let generation = self
            .latest
            .lock()
            .map_err(|_| "S19 Hydro mailbox poisoned")?
            .generation;
        if generation == u64::MAX {
            return Err("S19 Hydro publication generation saturated".into());
        }
        let pass = self.owner.acquire(deadline).await?;
        pass.extrema(&self.owner, Instant::now(), Duration::MAX)?;
        let mut mailbox = self
            .latest
            .lock()
            .map_err(|_| "S19 Hydro mailbox poisoned")?;
        if mailbox.generation != generation {
            return Err("S19 Hydro refresh was revoked while in flight".into());
        }
        let next = generation
            .checked_add(1)
            .filter(|&g| g != u64::MAX)
            .ok_or("S19 Hydro publication generation exhausted")?;
        mailbox.revoke_consumers();
        mailbox.latest = Some(pass);
        mailbox.generation = next;
        transaction.complete = true;
        Ok(())
    }
    pub fn observe(&self, now: Instant, max_age: Duration) -> Result<PicObservation, String> {
        let mailbox = self
            .latest
            .lock()
            .map_err(|_| "S19 Hydro mailbox poisoned")?;
        let pass = mailbox
            .latest
            .clone()
            .ok_or("S19 Hydro has no complete published PIC pass")?;
        let extrema = pass.extrema(&self.owner, now, max_age)?;
        if mailbox.generation == u64::MAX || extrema.acquired_at < self.epoch {
            return Err("S19 Hydro publication epoch is invalid".into());
        }
        Ok(PicObservation {
            pass,
            extrema,
            publication: self.latest.clone(),
            generation: mailbox.generation,
        })
    }
    pub async fn drain(&self, deadline: Instant) -> Result<(), String> {
        self.owner.latch_terminal();
        self.revoke();
        self.owner.drain(deadline).await
    }
}
impl Drop for PicFeed {
    fn drop(&mut self) {
        self.owner.latch_terminal();
        self.revoke();
    }
}

/// Raw encoded EEPROM bytes from one actual chain and acquisition worker.
/// A partial/error page remains evidence, not an admitted board identity.
#[derive(Clone, Debug)]
pub struct EepromAttempt {
    chain: u8,
    bytes: Vec<u8>,
    started_at: Option<Instant>,
    completed_at: Option<Instant>,
    error: Option<String>,
}
impl EepromAttempt {
    pub fn chain(&self) -> u8 {
        self.chain
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn started_at(&self) -> Option<Instant> {
        self.started_at
    }
    pub fn completed_at(&self) -> Option<Instant> {
        self.completed_at
    }
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
}

#[derive(Clone, Debug)]
pub struct EepromPass {
    issuer: Arc<()>,
    attempts: Vec<EepromAttempt>,
}
impl EepromPass {
    pub fn attempts(&self) -> &[EepromAttempt] {
        &self.attempts
    }
    pub fn same_owner(&self, owner: &StockHydroPicOwner) -> bool {
        Arc::ptr_eq(&self.issuer, &owner.identity)
    }
    /// Completeness is a raw transport property, never an HHB/SKU decision.
    pub fn complete_for(&self, owner: &StockHydroPicOwner) -> bool {
        self.same_owner(owner)
            && !owner.terminal()
            && self.attempts.len() == owner.observation.chains.len()
            && self
                .attempts
                .iter()
                .zip(&owner.observation.chains)
                .all(|(a, &chain)| {
                    a.chain == chain
                        && a.bytes.len() == 256
                        && a.completed_at.is_some()
                        && a.error.is_none()
                })
    }

    /// Decode only this owner's complete actual worker pages. No caller DTO,
    /// configured machine string or independent raw handle can mint this pass.
    /// The result still carries no model, chip census or power authority.
    pub fn decode_factory(&self, owner: &StockHydroPicOwner) -> Result<FactoryPass, String> {
        if !self.complete_for(owner) {
            return Err(
                "S19 stock factory decode needs its same active complete EEPROM owner".into(),
            );
        }
        let pages = self
            .attempts
            .iter()
            .map(|attempt| {
                Ok(FactoryPageObservation {
                    chain: attempt.chain,
                    page: Bm1398ZhijuFactoryPage::decode(&attempt.bytes)
                        .map_err(|e| e.to_string())?,
                    started_at: attempt.started_at.ok_or("missing actual EEPROM start")?,
                    acquired_at: attempt
                        .completed_at
                        .ok_or("missing actual EEPROM completion")?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(FactoryPass {
            issuer: self.issuer.clone(),
            pages,
        })
    }
}

/// Decoded data with the exact EEPROM worker's observed chain and times.
#[derive(Clone, Debug)]
pub struct FactoryPageObservation {
    chain: u8,
    page: Bm1398ZhijuFactoryPage,
    started_at: Instant,
    acquired_at: Instant,
}
impl FactoryPageObservation {
    pub fn chain(&self) -> u8 {
        self.chain
    }
    pub fn page(&self) -> &Bm1398ZhijuFactoryPage {
        &self.page
    }
    pub fn started_at(&self) -> Instant {
        self.started_at
    }
    pub fn acquired_at(&self) -> Instant {
        self.acquired_at
    }
}

/// A factory tuple pass privately bound to the original acquisition owner.
/// It describes the population at that acquisition, not a new plug read or
/// proof that chips have been enumerated. Later admission must reobserve its
/// required live topology and independently settle the exact model contract.
#[derive(Clone, Debug)]
pub struct FactoryPass {
    issuer: Arc<()>,
    pages: Vec<FactoryPageObservation>,
}
impl FactoryPass {
    pub fn pages(&self) -> &[FactoryPageObservation] {
        &self.pages
    }
    pub fn belongs_to_active_owner(&self, owner: &StockHydroPicOwner) -> bool {
        !owner.terminal() && Arc::ptr_eq(&self.issuer, &owner.identity)
    }
}

impl StockHydroPicOwner {
    fn eeprom_page(
        self: &Arc<Self>,
        attempt: &mut EepromAttempt,
        deadline: Instant,
    ) -> Result<(), String> {
        self.active(deadline)?;
        attempt.started_at = Some(Instant::now());
        let descriptor = 0xa0 | (u32::from(attempt.chain) << 1);
        let route = ((descriptor >> 4) << 20) | ((descriptor & 0x0e) << 15);
        for offset in 0..=255_u32 {
            self.active(deadline)?;
            let mut query = Query {
                owner: self.clone(),
                complete: false,
            };
            // Inline register-read request. This is NOT an EEPROM write or a
            // PIC 3b/3c byte frame; no arbitrary address/command API is exposed.
            let byte = self.command(route | 0x0308_0000 | (offset << 8), deadline)?;
            query.complete = true; // exactly one hardware reply byte; no tail
            attempt.bytes.push(byte);
            self.pause(10, deadline)?;
        }
        self.pause(500, deadline)?;
        attempt.completed_at = Some(Instant::now());
        Ok(())
    }

    /// Obtain all current populated chains' fixed 256-byte EEPROM pages before
    /// cooling/power admission, using the exact same retained map and lane.
    /// The stock payload requires a separate format/decode/CRC/model join.
    pub async fn acquire_eeprom(self: &Arc<Self>, deadline: Instant) -> Result<EepromPass, String> {
        let mut cancellation = Cancellation {
            owner: self.clone(),
            complete: false,
        };
        let owner = self.clone();
        let result = tokio::task::spawn_blocking(move || {
            let _lane = owner.lock(deadline)?;
            owner.active(deadline)?;
            let observed = controller(owner.registers.as_ref()).map_err(|error| {
                owner.latch_terminal();
                error
            })?;
            if observed != owner.observation {
                owner.latch_terminal();
                return Err("S19 Hydro EEPROM ABI/plug cohort changed".into());
            }
            let mut pass = EepromPass {
                issuer: owner.identity.clone(),
                attempts: owner
                    .observation
                    .chains
                    .iter()
                    .map(|&chain| EepromAttempt {
                        chain,
                        bytes: Vec::new(),
                        started_at: None,
                        completed_at: None,
                        error: None,
                    })
                    .collect(),
            };
            for attempt in &mut pass.attempts {
                if let Err(error) = owner.eeprom_page(attempt, deadline) {
                    attempt.error = Some(error);
                    owner.latch_terminal();
                    break;
                }
            }
            Ok(pass)
        })
        .await
        .map_err(|e| format!("S19 Hydro EEPROM worker: {e}"))?;
        cancellation.complete = true;
        result
    }
}

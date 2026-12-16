//! Native NBP1901 adapter for the staged BM1398 executor.
//!
//! The daemon transfers its existing I2C worker, chain transports and FIFO
//! handles here. This module never opens a second I2C endpoint. Stock framed
//! PIC1704 app 0x89 is distinct from the short-form PIC1704 register dialect.
//! The held modern bosminer proves VERSION+0, CTRL+8 and WORK_TIME+0x14
//! for its bm13xx FPGA ABI. The loaded version/build are verified before use;
//! neither the carrier name nor BM1398 identity selects those registers.

#[path = "am2_bm1398_fpga.rs"]
pub mod fpga;

#[cfg(feature = "sim-hal")]
#[path = "am2_bm1398_simulation.rs"]
pub mod simulation;

use crate::chain_backend::Bm1397PlusChainBackend;
use crate::fpga_chain::FpgaChain;
use crate::i2c::{I2cMutationLabel, I2cServiceHandle, I2cTransactionStep};
use dcentrald_api_types::hashboard_eeprom::{
    decode_bm1398_factory_page, observed_protocol_from_bm1398_factory_page,
};
use dcentrald_common::s19_bm1398_runtime::{executor::*, Bm1398FpgaMidstateMode};
use dcentrald_common::TransportOp;
use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// The existing daemon safety owner, not a second fan/controller manager.
///
/// `start` must acquire cooling and independent thermal/power-cut custody and
/// verify that the already-owned command/FIFO handles match the loaded fabric
/// ABI before any chain command is issued.
/// `check_health` must reject stale/missing sensors and failed cooling, enforce
/// the configured fan ceiling, and remain usable while controller I/O waits.
/// `hash_power(false)` cuts the exact NBP1901 GPIO907 active-low gate during
/// prepared startup; `true` verifies its ON readback. `terminal_power_off`
/// cuts it permanently and fences late queued energization for this owner.
/// `chain_reset` operates the discovered slot's hash reset, never PIC RESET.
/// `stop` may release custody only after verified power-off. No defaults exist.
pub trait Am2Bm1398Custody: Send + Sync + 'static {
    fn start(&self, chains: &[u8]) -> impl Future<Output = Result<(), String>> + Send;
    fn check_health(&self) -> impl Future<Output = Result<(), String>> + Send;
    fn hash_power(&self, enabled: bool) -> impl Future<Output = Result<(), String>> + Send;
    fn terminal_power_off(&self) -> impl Future<Output = Result<(), String>> + Send;
    fn chain_reset(
        &self,
        chain: u8,
        asserted: bool,
    ) -> impl Future<Output = Result<(), String>> + Send;
    fn stop(&self) -> impl Future<Output = Result<(), String>> + Send;
}

// ---------------------------------------------------------------------------
// HP-01 (2026-11-03, adversarial round 2, lane FIX-HP): graded health ladder
//
// Pre-HP-01 law: the 1 Hz health watcher latched `health_fault` and executed
// `terminal_power_off` on the FIRST failed observation (one I2C NACK, one
// flapping tach sample, one PIC heartbeat miss powered the unit OFF), and
// `poll_nonce` ran the same fatal check before every FIFO read. Stock
// evidence (the `Bitmain_SOC` engine in the exact S19 binaries,
// ):
// - its temp/fan protection loop runs at 1 Hz (`sleep(1)`, :7601) and only
//   cuts hash power after the SAME protection condition holds for THREE
//   consecutive iterations (`fatal_error_counter >= 3`, :7486-7513), the
//   counter resetting the moment the condition clears;
// - its softest fatal condition (no pool job) is only logged fatal after
//   `diff.tv_sec > 120` (:7456-7466);
// - sensor transport errors are retried forever, never fatal.
//
// SAFETY LAW (unchanged by this ladder): a MEASURED thermal cutoff cuts on
// the first observation — stricter than stock's own three-strike counter for
// the identical condition. Only transport/telemetry uncertainty and
// single-observation cooling drift become non-fatal, and only until the
// sustained window below elapses without a successful observation from that check.
// ---------------------------------------------------------------------------

/// Grading of one failed BM1398 health observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bm1398HealthFailureClass {
    /// A decoded temperature at or above the configured cutoff, or an
    /// already-terminal power fence. A real measurement of danger, not
    /// transport uncertainty: cut on the FIRST observation (stock parity
    /// would allow three; the pre-HP-01 behavior is retained here).
    Immediate,
    /// Cooling/custody drift: fan tach stopped, PWM readback changed,
    /// board-control mode changed, fabric clock changed. Danger class —
    /// cut after the stock three-consecutive-observation ladder
    /// (`BM1398_HEALTH_DANGER_WINDOW` = 2 s from the first failure at the
    /// 1 Hz watcher cadence, `fatal_error_counter >= 3` parity).
    CoolingCustodyDrift,
    /// Transport/telemetry uncertainty: I2C NACK, PIC heartbeat miss,
    /// temperature decode or lock failures. No single observation proves
    /// danger; stock never cuts on sensor transport errors at all. Our
    /// fail-safe posture still cuts once the failure is SUSTAINED
    /// (`BM1398_HEALTH_UNCERTAINTY_WINDOW` = 20 s: the same-platform
    /// AM2 BM1362 heartbeat law of twenty consecutive 1 Hz terminal
    /// failures, `AM2_BM1362_PIC_HEARTBEAT_MAX_FAILURES`, and 6x stricter
    /// than stock's 120 s no-job fatal bar).
    TelemetryUncertainty,
}

impl Bm1398HealthFailureClass {
    /// Fail-safe class merge across a failure streak: the class with the
    /// shortest window dominates, so a streak that began as uncertainty and
    /// later observes cooling drift escalates immediately.
    fn merge(self, other: Self) -> Self {
        use Bm1398HealthFailureClass as C;
        match (self, other) {
            (C::Immediate, _) | (_, C::Immediate) => C::Immediate,
            (C::CoolingCustodyDrift, _) | (_, C::CoolingCustodyDrift) => C::CoolingCustodyDrift,
            (C::TelemetryUncertainty, C::TelemetryUncertainty) => C::TelemetryUncertainty,
        }
    }
    fn sustained_window(self) -> Option<Duration> {
        match self {
            Self::Immediate => None,
            Self::CoolingCustodyDrift => Some(BM1398_HEALTH_DANGER_WINDOW),
            Self::TelemetryUncertainty => Some(BM1398_HEALTH_UNCERTAINTY_WINDOW),
        }
    }
}

/// Stock three-strike parity for the danger ladder: the third consecutive
/// failing 1 Hz observation (`fatal_error_counter >= 3`,
/// driver-btm-soc.c:7492) lands 2 s after the first.
pub const BM1398_HEALTH_DANGER_WINDOW: Duration = Duration::from_secs(2);
/// Sustained-failure window for telemetry uncertainty. Same-platform family
/// law: twenty consecutive 1 Hz PIC-heartbeat failures are terminal
/// (`AM2_BM1362_PIC_HEARTBEAT_MAX_FAILURES` = 20, serial_mining.rs); stock's
/// softest fatal bar is 120 s (`driver-btm-soc.c:7456-7466`) — 20 s is 6x
/// stricter. A single NACK, heartbeat miss or decode failure NEVER reaches
/// this window (a success from the same check resets the streak).
pub const BM1398_HEALTH_UNCERTAINTY_WINDOW: Duration = Duration::from_secs(20);
/// A streak requires a confirming second observation before any sustained
/// window may fire, so one stale observation followed by checker silence
/// cannot cut alone (a hung checker is the safety watchdog's failure to
/// own, not the health ladder's).
pub const BM1398_HEALTH_MIN_CONFIRMING_STRIKES: u32 = 2;
/// Inline supervision budget on the nonce/work hot path: full custody
/// samples run at most every 250 ms from `poll_nonce` and the runtime work
/// actions (the 1 Hz watcher remains the primary supervisor; the
/// latched-fault fast path still runs on every call). The pre-HP-01 code
/// re-ran the full custody check before every FIFO read — up to ~64,000x/s
/// in drain bursts (HP-01 evidence, s19_bm1398_native_mining.rs:1715-1718).
pub const BM1398_HEALTH_INLINE_MIN_INTERVAL: Duration = Duration::from_millis(250);

/// Classify a BM1398 health error message against its producer's stable
/// needle. The producers live in `s19_bm1398_native_mining.rs`
/// (`Custody::sample_health` ensure!/map_err strings) and this file's
/// watcher (`"periodic PIC heartbeat failed"`); the mapping is pinned by
/// unit test on both sides.
pub fn classify_bm1398_health_error(message: &str) -> Bm1398HealthFailureClass {
    // "thermal cutoff" — Custody: "{label} slot {slot} thermal cutoff: ..."
    // "terminal" — Custody: "{label} terminal power cut" (the fence is
    // already asserted; power is already off and checks must keep failing).
    if message.contains("thermal cutoff") || message.contains("terminal") {
        Bm1398HealthFailureClass::Immediate
    } else if message.contains("fan stopped")
        || message.contains("PWM readback")
        || message.contains("board mode")
        || message.contains("FCLK0")
    {
        Bm1398HealthFailureClass::CoolingCustodyDrift
    } else {
        Bm1398HealthFailureClass::TelemetryUncertainty
    }
}

/// Verdict of one ladder observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bm1398HealthVerdict {
    /// Healthy (or streak just reset by a success).
    Healthy,
    /// Failure streak active, still inside the sustained window: log +
    /// count, never cut (HP-01: single transients are non-fatal).
    Sustaining,
    /// Sustained (or immediate-class) failure: cut power.
    Cut,
}

/// Pure, clock-injected consecutive-failure state machine (HP-01). The
/// ladder is wall-clock window based, NOT strike-count based, so it is
/// frequency-independent. Observations of one health check feed its own
/// streak without accelerating the cut by observing faster. A successful
/// observation of that check clears the streak. A `Cut` verdict is terminal
/// for the owning run regardless of which check reached it.
#[derive(Debug, Default)]
pub struct Bm1398HealthLadder {
    strikes: u32,
    first_failure: Option<Instant>,
    class: Option<Bm1398HealthFailureClass>,
}

impl Bm1398HealthLadder {
    pub const fn new() -> Self {
        Self {
            strikes: 0,
            first_failure: None,
            class: None,
        }
    }

    pub fn strikes(&self) -> u32 {
        self.strikes
    }

    /// Hysteresis: one successful observation dissolves the whole streak.
    pub fn observe_success(&mut self) {
        self.strikes = 0;
        self.first_failure = None;
        self.class = None;
    }

    pub fn observe_failure(
        &mut self,
        class: Bm1398HealthFailureClass,
        now: Instant,
    ) -> Bm1398HealthVerdict {
        self.class = Some(match self.class {
            Some(existing) => existing.merge(class),
            None => class,
        });
        if self.first_failure.is_none() {
            self.first_failure = Some(now);
        }
        self.strikes = self.strikes.saturating_add(1);
        self.verdict(now)
    }

    /// Current verdict for the recorded streak at `now` (windows are
    /// evaluated against the streak's first failure, so elapsed wall time
    /// with no successful observation counts even if observations pause).
    pub fn verdict(&self, now: Instant) -> Bm1398HealthVerdict {
        let Some(class) = self.class else {
            return Bm1398HealthVerdict::Healthy;
        };
        let Some(first) = self.first_failure else {
            return Bm1398HealthVerdict::Healthy;
        };
        match class {
            Bm1398HealthFailureClass::Immediate => Bm1398HealthVerdict::Cut,
            _ => {
                if self.strikes < BM1398_HEALTH_MIN_CONFIRMING_STRIKES {
                    return Bm1398HealthVerdict::Sustaining;
                }
                match now.saturating_duration_since(first) >= class.sustained_window().expect(
                    "only the Immediate class has no sustained window and it returns early",
                ) {
                    true => Bm1398HealthVerdict::Cut,
                    false => Bm1398HealthVerdict::Sustaining,
                }
            }
        }
    }
}

/// Record a failure in its check's ladder and latch the first terminal fault.
fn bm1398_health_record_failure(
    ladder: &Mutex<Bm1398HealthLadder>,
    fault: &Mutex<Option<String>>,
    error: &str,
    now: Instant,
) -> Bm1398HealthVerdict {
    let mut ladder = ladder.lock().unwrap_or_else(|e| e.into_inner());
    let class = classify_bm1398_health_error(error);
    let verdict = ladder.observe_failure(class, now);
    let strikes = ladder.strikes();
    match verdict {
        Bm1398HealthVerdict::Cut => {
            let mut fault = fault.lock().unwrap_or_else(|e| e.into_inner());
            if fault.is_none() {
                *fault = Some(error.to_owned());
            }
            tracing::error!(
                %error, ?class, strikes,
                "BM1398 health ladder CUT: sustained failure (or immediate-class danger) executes the checked terminal power cut"
            );
        }
        Bm1398HealthVerdict::Sustaining => {
            if strikes <= 1 {
                tracing::warn!(
                    %error, ?class,
                    "BM1398 health observation failed; graded transient — logged and counted, NOT cut (HP-01 ladder)"
                );
            } else {
                tracing::debug!(
                    %error, ?class, strikes,
                    "BM1398 health failure streak sustaining inside its window"
                );
            }
        }
        Bm1398HealthVerdict::Healthy => {}
    }
    verdict
}

/// Record one successful health observation (hysteresis reset).
fn bm1398_health_record_success(ladder: &Mutex<Bm1398HealthLadder>) {
    ladder
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .observe_success();
}

#[derive(Clone, Copy)]
enum Bm1398HealthCheck {
    Custody,
    PeriodicPic,
}

#[derive(Default)]
struct Bm1398HealthLadders {
    custody: Mutex<Bm1398HealthLadder>,
    periodic_pic: Mutex<Bm1398HealthLadder>,
}

impl Bm1398HealthLadders {
    fn observe(
        &self,
        check: Bm1398HealthCheck,
        fault: &Mutex<Option<String>>,
        result: &Result<(), String>,
        now: Instant,
    ) -> Bm1398HealthVerdict {
        let ladder = match check {
            Bm1398HealthCheck::Custody => &self.custody,
            Bm1398HealthCheck::PeriodicPic => &self.periodic_pic,
        };
        match result {
            Ok(()) => {
                bm1398_health_record_success(ladder);
                Bm1398HealthVerdict::Healthy
            }
            Err(error) => bm1398_health_record_failure(ladder, fault, error, now),
        }
    }
}

/// Claim one inline full-custody sample slot for the nonce/work hot path;
/// false while the last claim is younger than
/// [`BM1398_HEALTH_INLINE_MIN_INTERVAL`].
fn bm1398_claim_inline_health_sample(last_sample: &Mutex<Option<Instant>>) -> bool {
    let mut last = last_sample.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    if last.is_some_and(|at| now.duration_since(at) < BM1398_HEALTH_INLINE_MIN_INTERVAL) {
        false
    } else {
        *last = Some(now);
        true
    }
}

/// One framed PIC heartbeat per registered chain in the 1 Hz watcher.
async fn bm1398_watcher_heartbeat_tick(
    i2c: &I2cServiceHandle,
    pic: &Nbp1901PicService,
    chains: &[u8],
) -> std::result::Result<(), String> {
    for chain in chains {
        let reply = execute_framed(
            i2c,
            pic,
            &Bm1398FramedExchange {
                endpoint: Bm1398FramedEndpoint::Pic { chain: *chain },
                request: vec![0x55, 0xaa, 4, 0x16, 0, 0x1a],
                response_bytes: 6,
            },
        )
        .await?;
        if reply[1] != 0x16 || reply[2] != 1 {
            return Err("periodic PIC heartbeat failed".into());
        }
    }
    Ok(())
}

/// Custody-sample half of the watcher tick (HP-01 test seam: drivable in
/// default-feature unit tests without the framed-PIC sim fixtures; the
/// daemon's sim-hal adapter-pool suite exercises the full tick including
/// the per-chain heartbeats).
async fn bm1398_watcher_custody_tick<C: Am2Bm1398Custody>(
    custody: &C,
) -> std::result::Result<(), String> {
    custody.check_health().await
}

pub struct Am2Bm1398ChainIo {
    pub commands: Arc<dyn Bm1397PlusChainBackend>,
    /// Must be the existing owner's handle opened for the observed fabric ABI.
    pub fifo: Arc<FpgaChain>,
}

/// Per-bin carrier facts the adapter joins on: the stock topol.conf `machine`
/// name returned as factory identity, the board_target marker this adapter
/// requires, and the population cap for the chip-address window. Counts are
/// the first-party stock topol.conf `chain.chain_asic_num` rows (NBP1901 114
/// at interval 2; NBS1902/NBT1903 76 at interval 3, Phase A §3.7 rows 7/9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Am2Bm1398BoardKind {
    Nbp1901,
    Nbs1902,
    Nbt1903,
    Bhb28611,
    Bhb28701,
    Bhb28501,
}

impl Am2Bm1398BoardKind {
    pub fn from_board_target(board_target: &str) -> Result<Self, String> {
        match board_target {
            "am2-s19pro" => Ok(Self::Nbp1901),
            "am2-s19" => Ok(Self::Nbs1902),
            "am2-t19" => Ok(Self::Nbt1903),
            "am2-s19a" => Ok(Self::Bhb28611),
            "am2-s19plus" => Ok(Self::Bhb28701),
            "am2-s19apro" => Ok(Self::Bhb28501),
            other => Err(format!(
                "board target {other:?} has no BM1398 native family carrier"
            )),
        }
    }

    pub const fn board_target(self) -> &'static str {
        match self {
            Self::Nbp1901 => "am2-s19pro",
            Self::Nbs1902 => "am2-s19",
            Self::Nbt1903 => "am2-t19",
            Self::Bhb28611 => "am2-s19a",
            Self::Bhb28701 => "am2-s19plus",
            Self::Bhb28501 => "am2-s19apro",
        }
    }

    pub const fn stock_board_name(self) -> &'static str {
        match self {
            Self::Nbp1901 => "NBP1901",
            Self::Nbs1902 => "NBS1902",
            Self::Nbt1903 => "NBT1903",
            Self::Bhb28611 => "BHB28611",
            Self::Bhb28701 => "BHB28701",
            Self::Bhb28501 => "BHB28501",
        }
    }

    pub const fn chips_per_chain(self) -> u16 {
        match self {
            Self::Nbp1901 => 114,
            Self::Nbs1902 | Self::Nbt1903 => 76,
            Self::Bhb28611 => 72,
            Self::Bhb28701 => 80,
            Self::Bhb28501 => 100,
        }
    }
}

/// One retained PIC command lane shared by startup, heartbeat and temperature
/// reads. A blocking operation retains the lock through its failure flush even
/// when the awaiting Tokio task is cancelled. APW and EEPROM never use it.
#[derive(Clone)]
pub struct Nbp1901PicService {
    i2c: I2cServiceHandle,
    lane: Arc<Mutex<()>>,
}

impl Nbp1901PicService {
    pub fn new(i2c: I2cServiceHandle) -> Result<Self, String> {
        if i2c.bus() != 0 {
            return Err("NBP1901 PIC owner requires the retained bus-0 worker".into());
        }
        Ok(Self {
            i2c,
            lane: Arc::new(Mutex::new(())),
        })
    }

    async fn transaction(
        &self,
        chain: u8,
        label: I2cMutationLabel,
        steps: Vec<I2cTransactionStep>,
        terminal_disable: bool,
    ) -> Result<Vec<Vec<u8>>, String> {
        if chain > 2 {
            return Err("NBP1901 PIC slot is outside 0..2".into());
        }
        let owner = self.clone();
        tokio::task::spawn_blocking(move || {
            let _lane = owner.lane.lock().map_err(|_| "NBP1901 PIC lane poisoned")?;
            let address = 0x20 + chain;
            if terminal_disable && owner.i2c.terminal_safe_off_is_latched() {
                owner.i2c.disable_nbp1901_pic89_voltage(address).map_err(|e| e.to_string())?;
                return Ok(vec![vec![0x15], vec![1]]); // fixed worker verified the actual ACK
            }
            match owner.i2c.transaction_mutating(label, address, steps) {
                Ok(reads) => Ok(reads),
                Err(error) => {
                    if matches!(&error, crate::HalError::I2c { .. }) {
                        // Canonical PIC MSSP recovery: sixteen separate zero
                        // bytes after a NACK, before this lane can send another
                        // command. This never chooses a protected EEPROM.
                        if let Err(flush_error) = owner.i2c.transaction_mutating(
                            I2cMutationLabel::QueryPrelude,
                            address,
                            vec![I2cTransactionStep::WriteByteByByte(vec![0; 16])],
                        ) {
                            tracing::warn!(address, %flush_error, "NBP1901 PIC parser flush failed; original operation remains failed");
                        }
                    }
                    Err(error.to_string())
                }
            }
        })
        .await
        .map_err(|e| format!("NBP1901 PIC worker did not complete: {e}"))?
    }

    async fn exchange(&self, exchange: &Bm1398FramedExchange) -> Result<Vec<Vec<u8>>, String> {
        let Bm1398FramedEndpoint::Pic { chain } = exchange.endpoint else {
            return Err("NBP1901 PIC owner cannot execute an APW command".into());
        };
        let (label, _, steps) = stock_framed_transaction(exchange)?;
        let terminal_disable = exchange.request == [0x55, 0xaa, 5, 0x15, 0, 0, 0x1a];
        self.transaction(chain, label, steps, terminal_disable)
            .await
    }

    pub async fn read_version(&self, chain: u8) -> Result<Vec<u8>, String> {
        let reads = self
            .exchange(&Bm1398FramedExchange {
                endpoint: Bm1398FramedEndpoint::Pic { chain },
                request: vec![0x55, 0xaa, 4, 0x17, 0, 0x1b],
                response_bytes: 5,
            })
            .await?;
        Ok(reads.into_iter().flatten().collect())
    }

    pub async fn read_temperature(&self, chain: u8, sensor: u8) -> Result<Vec<u8>, String> {
        let reads = self
            .transaction(
                chain,
                I2cMutationLabel::QueryPrelude,
                nbp1901_temperature_steps(sensor)?,
                false,
            )
            .await?;
        Ok(reads.into_iter().flatten().collect())
    }
}

/// Stock 0x46ca0/0x48110 PIC-mediated LM75 pointer/write then two-byte read.
/// The fixed sensor range cannot select a factory EEPROM or PIC flash command.
pub fn nbp1901_temperature_steps(sensor: u8) -> Result<Vec<I2cTransactionStep>, String> {
    if !(0x48..=0x4b).contains(&sensor) {
        return Err("NBP1901 LM75 endpoint out of range".into());
    }
    let select_sum = 6_u16 + 0x3b + u16::from(sensor);
    let read_sum = 6_u16 + 0x3c + u16::from(sensor) + 2;
    let mut steps = vec![
        I2cTransactionStep::WriteByteByByte(vec![
            0x55,
            0xaa,
            6,
            0x3b,
            sensor,
            0,
            (select_sum >> 8) as u8,
            select_sum as u8,
        ]),
        I2cTransactionStep::SleepMs(10),
        I2cTransactionStep::Read(1),
        I2cTransactionStep::Read(1),
        I2cTransactionStep::SleepMs(10),
        I2cTransactionStep::WriteByteByByte(vec![
            0x55,
            0xaa,
            6,
            0x3c,
            sensor,
            2,
            (read_sum >> 8) as u8,
            read_sum as u8,
        ]),
        I2cTransactionStep::SleepMs(10),
    ];
    steps.extend((0..7).map(|_| I2cTransactionStep::Read(1)));
    Ok(steps)
}

pub struct Am2Bm1398Io<C: Am2Bm1398Custody> {
    i2c: I2cServiceHandle,
    pic: Nbp1901PicService,
    chains: BTreeMap<u8, Am2Bm1398ChainIo>,
    custody: Arc<C>,
    board: Am2Bm1398BoardKind,
    heartbeat_chains: Arc<Mutex<Vec<u8>>>,
    health_fault: Arc<Mutex<Option<String>>>,
    /// Custody samples share one ladder. Periodic PIC keeps its own streak
    /// because inline custody never checks the heartbeat acknowledgment.
    health_ladders: Arc<Bm1398HealthLadders>,
    /// HP-01: timestamp of the last full inline custody sample claimed by
    /// the nonce/work hot path (`BM1398_HEALTH_INLINE_MIN_INTERVAL`).
    health_last_sample: Arc<Mutex<Option<Instant>>>,
    cancel: CancellationToken,
    watcher: Option<JoinHandle<Result<(), String>>>,
    configured: BTreeMap<u8, usize>,
    factory_pages: BTreeMap<u8, Vec<u8>>,
}

impl<C: Am2Bm1398Custody> Am2Bm1398Io<C> {
    /// System image identity is read here, never accepted from an API model
    /// string. Physical factory identity and controller replies are checked by
    /// the startup executor before work is available. Retained NBP1901 form.
    pub async fn from_system(
        pic: Nbp1901PicService,
        chains: BTreeMap<u8, Am2Bm1398ChainIo>,
        custody: Arc<C>,
    ) -> Result<Self, String> {
        Self::from_system_for_board(pic, chains, custody, Am2Bm1398BoardKind::Nbp1901).await
    }

    /// The same carrier admission for the whole BM1398 native family. The
    /// system image identity is still read from `/etc/dcentos/board_target`
    /// here; the board kind only selects which exact marker is required and
    /// which factory name/population the identity joins pin.
    pub async fn from_system_for_board(
        pic: Nbp1901PicService,
        chains: BTreeMap<u8, Am2Bm1398ChainIo>,
        custody: Arc<C>,
        board: Am2Bm1398BoardKind,
    ) -> Result<Self, String> {
        let marker =
            tokio::task::spawn_blocking(|| std::fs::read_to_string("/etc/dcentos/board_target"))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
        Self::from_observed_marker(pic, chains, custody, board, &marker)
    }

    // Shared exact checks. The only injected-marker caller is the sim-hal
    // fixture that owns the I2C worker and verifies every command/FIFO backing.
    fn from_observed_marker(
        pic: Nbp1901PicService,
        chains: BTreeMap<u8, Am2Bm1398ChainIo>,
        custody: Arc<C>,
        board: Am2Bm1398BoardKind,
        marker: &str,
    ) -> Result<Self, String> {
        let i2c = pic.i2c.clone();
        if marker.trim() != board.board_target()
            || i2c.bus() != 0
            || chains.is_empty()
            || chains.len() > 3
            || chains.iter().any(|(&slot, io)| {
                slot > 2 || io.commands.chain_id() != slot || io.fifo.chain_id != slot
            })
        {
            return Err(
                "BM1398 native family requires exact system image, bus 0 and unique physical slots 0..2"
                    .into(),
            );
        }
        for io in chains.values() {
            fpga::validate_fabric(&io.fifo)?;
        }
        Ok(Self {
            i2c,
            pic,
            chains,
            custody,
            board,
            heartbeat_chains: Arc::new(Mutex::new(vec![])),
            health_fault: Arc::new(Mutex::new(None)),
            health_ladders: Arc::new(Bm1398HealthLadders::default()),
            health_last_sample: Arc::new(Mutex::new(None)),
            cancel: CancellationToken::new(),
            watcher: None,
            configured: BTreeMap::new(),
            factory_pages: BTreeMap::new(),
        })
    }

    fn chain(&self, chain: u8) -> Result<&Am2Bm1398ChainIo, String> {
        self.chains
            .get(&chain)
            .ok_or_else(|| format!("chain slot {chain} is not owned"))
    }

    /// HP-01 graded health gate. Latched terminal faults re-throw immediately
    /// (fast path, every call). A full custody sample runs at most every
    /// [`BM1398_HEALTH_INLINE_MIN_INTERVAL`] on this path; between samples
    /// the last graded verdict stands. A failing sample feeds the shared custody
    /// ladder: single/short transient observations log + count and return
    /// `Ok(())` (never fatal — HP-01), while a ladder `Cut` (immediate-class
    /// danger, or failure sustained past its window) returns `Err` so the
    /// caller's existing law (executor `cut_power_and_stop`, mining-loop
    /// teardown with the checked terminal power cut) fires unchanged.
    async fn check_health(&self) -> Result<(), String> {
        self.graded_health_sample(false).await
    }

    /// Unthrottled graded health observation for the 2 s publish tick
    /// (HP-01): same ladder, no inline budget.
    pub async fn supervised_health_check(&self) -> Result<(), String> {
        self.graded_health_sample(true).await
    }

    async fn graded_health_sample(&self, fresh: bool) -> Result<(), String> {
        // Latched terminal fault: re-throw unchanged (fast path, every call).
        if let Some(fault) = self
            .health_fault
            .lock()
            .map_err(|_| "health lock poisoned".to_string())?
            .clone()
        {
            return Err(fault);
        }
        if !fresh && !self.claim_inline_health_sample() {
            return Ok(());
        }
        let result = self.custody.check_health().await;
        match self.health_ladders.observe(
            Bm1398HealthCheck::Custody,
            &self.health_fault,
            &result,
            Instant::now(),
        ) {
            Bm1398HealthVerdict::Cut => result,
            _ => Ok(()),
        }
    }

    /// Claim one inline full-custody sample slot; false when the last
    /// inline sample is younger than [`BM1398_HEALTH_INLINE_MIN_INTERVAL`].
    fn claim_inline_health_sample(&self) -> bool {
        bm1398_claim_inline_health_sample(&self.health_last_sample)
    }

    fn start_watcher(&mut self) {
        let i2c = self.i2c.clone();
        let pic = self.pic.clone();
        let custody = self.custody.clone();
        let chains = self.heartbeat_chains.clone();
        let fault = self.health_fault.clone();
        let ladders = self.health_ladders.clone();
        let cancel = self.cancel.clone();
        self.watcher = Some(tokio::spawn(async move {
            // Each check uses its own consecutive-failure window. Either
            // terminal verdict reaches the checked power cut below.
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_secs(1)) => {},
                }
                let current = match chains.lock() {
                    Ok(current) => current.clone(),
                    Err(_) => {
                        if ladders.observe(
                            Bm1398HealthCheck::PeriodicPic,
                            &fault,
                            &Err("PIC schedule lock poisoned".into()),
                            Instant::now(),
                        ) == Bm1398HealthVerdict::Cut
                        {
                            break;
                        }
                        continue;
                    }
                };
                let custody_sample = bm1398_watcher_custody_tick(custody.as_ref()).await;
                match ladders.observe(
                    Bm1398HealthCheck::Custody,
                    &fault,
                    &custody_sample,
                    Instant::now(),
                ) {
                    Bm1398HealthVerdict::Cut => break,
                    Bm1398HealthVerdict::Sustaining | Bm1398HealthVerdict::Healthy => {}
                }
                let heartbeat = bm1398_watcher_heartbeat_tick(&i2c, &pic, &current).await;
                if ladders.observe(
                    Bm1398HealthCheck::PeriodicPic,
                    &fault,
                    &heartbeat,
                    Instant::now(),
                ) == Bm1398HealthVerdict::Cut
                {
                    break;
                }
            }
            // This independent task retains custody even if startup/work is
            // cancelled or the adapter is dropped. Power goes first.
            custody.terminal_power_off().await?;
            custody.stop().await
        }));
    }

    /// Poll the very same owned WORK_RX FIFO used for dispatch. The caller's
    /// BM1398 dispatcher validates work-id/midstate attribution and shares.
    /// HP-01: the pre-read health gate is graded and throttled to
    /// [`BM1398_HEALTH_INLINE_MIN_INTERVAL`] — one transient observation no
    /// longer kills the loop, and the hot path no longer re-samples custody
    /// before every read; only a latched or ladder-Cut fault errors.
    pub async fn poll_nonce(&self, chain: u8) -> Result<Option<(u32, u32)>, String> {
        if !self.configured.contains_key(&chain) {
            return Err("chain work codec is not configured".into());
        }
        self.check_health().await?;
        Ok(self.chain(chain)?.fifo.read_nonce())
    }
}

impl<C: Am2Bm1398Custody> Drop for Am2Bm1398Io<C> {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

/// Fixed request grammar. No caller can use this route to send PIC reset,
/// jump/flash bytes or an arbitrary APW command.
pub fn stock_framed_transaction(
    exchange: &Bm1398FramedExchange,
) -> Result<(I2cMutationLabel, u8, Vec<I2cTransactionStep>), String> {
    let (label, address, mut steps) = match exchange.endpoint {
        Bm1398FramedEndpoint::Pic { chain } if chain < 3 => {
            let label = match exchange.request.as_slice() {
                [0x55, 0xaa, 4, 0x17, 0, 0x1b] if exchange.response_bytes == 5 => {
                    I2cMutationLabel::QueryPrelude
                }
                [0x55, 0xaa, 4, 0x16, 0, 0x1a] if exchange.response_bytes == 6 => {
                    I2cMutationLabel::KeepAlive
                }
                [0x55, 0xaa, 5, 0x15, 0, 0, 0x1a] if exchange.response_bytes == 2 => {
                    I2cMutationLabel::NeutralControl
                }
                [0x55, 0xaa, 5, 0x15, 1, 0, 0x1b] if exchange.response_bytes == 2 => {
                    I2cMutationLabel::Energize
                }
                _ => return Err("unsupported stock PIC request".into()),
            };
            (
                label,
                0x20 + chain,
                vec![
                    I2cTransactionStep::WriteByteByByte(exchange.request.clone()),
                    I2cTransactionStep::SleepMs(300),
                ],
            )
        }
        Bm1398FramedEndpoint::Apw12 => {
            if exchange.response_bytes != 8 {
                return Err("APW response must contain eight bytes".into());
            }
            let label = match exchange.request.as_slice() {
                [0x55, 0xaa, 4, 2, 6, 0] => I2cMutationLabel::QueryPrelude,
                [0x55, 0xaa, 6, 0x83, code, 0, lo, hi]
                    if u16::from_le_bytes([*lo, *hi]) == u16::from(*code) + 0x89
                        // Union of the held NBP1901/NBS1902/NBT1903 stock
                        // levels.json rail levels; the per-bin (frequency,
                        // rail) pair is bounded by the executor config.
                        && [
                            1240, 1250, 1260, 1270, 1280, 1290, 1300, 1310,
                            1320, 1330, 1340, 1350, 1360, 1380, 1400, 1420, 1440,
                        ]
                        .iter()
                        .any(|&v| apw12_stock71_rail_code(v).ok() == Some(*code)) =>
                {
                    I2cMutationLabel::Energize
                }
                _ => return Err("unsupported stock APW request".into()),
            };
            let mut steps: Vec<_> = exchange
                .request
                .iter()
                .map(|&byte| I2cTransactionStep::Write(vec![0x11, byte]))
                .collect();
            steps.push(I2cTransactionStep::SleepMs(400));
            (label, 0x10, steps)
        }
        _ => return Err("unknown stock controller endpoint".into()),
    };
    for _ in 0..exchange.response_bytes {
        steps.push(match exchange.endpoint {
            Bm1398FramedEndpoint::Pic { .. } => I2cTransactionStep::Read(1),
            Bm1398FramedEndpoint::Apw12 => I2cTransactionStep::WriteRead {
                write_data: vec![0x11],
                read_len: 1,
            },
        });
    }
    if exchange.endpoint == Bm1398FramedEndpoint::Apw12 {
        steps.push(I2cTransactionStep::SleepMs(100));
    }
    Ok((label, address, steps))
}

async fn execute_framed(
    i2c: &I2cServiceHandle,
    pic: &Nbp1901PicService,
    exchange: &Bm1398FramedExchange,
) -> Result<Vec<u8>, String> {
    let (label, address, steps) = stock_framed_transaction(exchange)?;
    let reads = match exchange.endpoint {
        Bm1398FramedEndpoint::Pic { .. } => pic.exchange(exchange).await?,
        Bm1398FramedEndpoint::Apw12 => i2c
            .async_handle()
            .transaction_mutating(label, address, steps)
            .await
            .map_err(|e| e.to_string())?,
    };
    if reads.len() != exchange.response_bytes || reads.iter().any(|r| r.len() != 1) {
        return Err("controller exchange returned a partial byte stream".into());
    }
    Ok(reads.into_iter().flatten().collect())
}

fn assigned_chip_address(body: &[u8]) -> Result<(u8, u16), String> {
    // ChipAddress word is big-endian 0x139818AA; register echo is zero.
    // The same command-response CRC5 is independently pinned by the locked
    // BM1398 unassigned body 13 98 18 00 00 00 04.
    if body.len() != 7
        || body[..3] != [0x13, 0x98, 0x18]
        || body[5] != 0
        || body[6] & 0xe0 != 0
        || dcentrald_common::s19k_bm1366_uart_rx::command_response_crc5(&body[..6]) != body[6]
    {
        return Err("invalid BM1398 register-zero reply".into());
    }
    Ok((body[3], 0x1398))
}

fn misc_control_reply(body: &[u8]) -> Result<u32, String> {
    if body.len() != 7
        || body[4] != 0
        || body[5] != 0x18
        || body[6] & 0xe0 != 0
        || dcentrald_common::s19k_bm1366_uart_rx::command_response_crc5(&body[..6]) != body[6]
    {
        return Err("invalid BM1398 address-zero MiscControl reply".into());
    }
    Ok(u32::from_be_bytes(body[..4].try_into().unwrap()))
}

impl<C: Am2Bm1398Custody> Bm1398RuntimeIo for Am2Bm1398Io<C> {
    async fn execute(
        &mut self,
        action: &Bm1398RuntimeAction,
    ) -> Result<Bm1398RuntimeReply, String> {
        use Bm1398RuntimeAction as A;
        match action {
            A::VerifyFactoryIdentity { chain } => {
                self.chain(*chain)?;
                let service = self.i2c.clone();
                let address = 0x50 + *chain;
                let raw = tokio::task::spawn_blocking(move || {
                    service.read_hashboard_eeprom_page_at(
                        address,
                        Instant::now() + Duration::from_secs(2),
                    )
                })
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
                let identity = decode_bm1398_factory_page(&raw).map_err(str::to_owned)?;
                self.factory_pages.insert(*chain, raw);
                return Ok(Bm1398RuntimeReply::FactoryIdentity {
                    stock_board_name: identity.board_name().map(str::to_owned),
                    serial: identity.serial().to_owned(),
                });
            }
            A::StartCustody { chains } => {
                if self.watcher.is_some() || self.cancel.is_cancelled() {
                    return Err("custody already used".into());
                }
                if chains.len() != self.chains.len()
                    || chains.iter().any(|c| !self.chains.contains_key(c))
                {
                    return Err("custody chain population disagrees with owned transports".into());
                }
                self.custody.start(chains).await?;
                self.start_watcher();
                for io in self.chains.values() {
                    let config = fpga::Bm1398FpgaWorkConfig::new(
                        Bm1398FpgaMidstateMode::Four,
                        Duration::from_millis(50),
                    )?;
                    config.apply(&io.fifo)?;
                    io.fifo.reset_fifos();
                }
            }
            A::MaintainPicHeartbeat { chain } => {
                self.chain(*chain)?;
                let mut chains = self
                    .heartbeat_chains
                    .lock()
                    .map_err(|_| "PIC schedule lock poisoned")?;
                if !chains.contains(chain) {
                    chains.push(*chain);
                }
            }
            A::WaitPsuReady => {
                let mut ready = false;
                for _ in 0..10 {
                    let reads = self
                        .i2c
                        .async_handle()
                        .transaction_mutating(
                            I2cMutationLabel::QueryPrelude,
                            0x10,
                            vec![I2cTransactionStep::WriteRead {
                                write_data: vec![0],
                                read_len: 1,
                            }],
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                    if reads == vec![vec![0xf5]] {
                        ready = true;
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                if !ready {
                    return Err("APW12 register-zero ready byte timed out".into());
                }
            }
            A::CheckHealth => self.check_health().await?,
            A::HashPower { enabled } => self.custody.hash_power(*enabled).await?,
            A::TerminalPowerOff => self.custody.terminal_power_off().await?,
            A::ChainReset { chain, asserted } => {
                self.chain(*chain)?;
                self.custody.chain_reset(*chain, *asserted).await?;
            }
            A::I2c(exchange) => {
                return execute_framed(&self.i2c, &self.pic, exchange)
                    .await
                    .map(Bm1398RuntimeReply::Bytes)
            }
            A::Asic { chain, operation } => {
                let commands = self.chain(*chain)?.commands.clone();
                let operation = operation.clone();
                tokio::task::spawn_blocking(move || execute_asic(commands.as_ref(), operation))
                    .await
                    .map_err(|e| e.to_string())??;
            }
            A::ReadMiscControl { chain } => {
                self.check_health().await?;
                let commands = self.chain(*chain)?.commands.clone();
                let value = tokio::task::spawn_blocking(move || {
                    commands
                        .send_read_reg_bm1397plus(0, 0x18)
                        .map_err(|e| e.to_string())?;
                    let mut body = [0_u8; 7];
                    let length = commands
                        .read_response_frame(&mut body, 1000)
                        .map_err(|e| e.to_string())?;
                    let body = body
                        .get(..length)
                        .ok_or("oversized BM1398 register reply")?;
                    misc_control_reply(body)
                })
                .await
                .map_err(|e| e.to_string())??;
                return Ok(Bm1398RuntimeReply::RegisterValue(value));
            }
            A::ReadChipAddresses { chain, timeout_ms } => {
                let commands = self.chain(*chain)?.commands.clone();
                let population_cap = usize::from(self.board.chips_per_chain());
                let timeout = u64::from((*timeout_ms).min(30_000));
                let (replies, chip_zero) = tokio::task::spawn_blocking(move || {
                    let deadline = Instant::now() + Duration::from_millis(timeout);
                    let mut replies = Vec::new();
                    let mut chip_zero = None;
                    while Instant::now() < deadline {
                        let mut body = [0u8; 7];
                        let remaining = deadline
                            .saturating_duration_since(Instant::now())
                            .as_millis() as u64;
                        let n = commands
                            .read_response_frame(&mut body, remaining.max(1))
                            .map_err(|e| e.to_string())?;
                        if n == 0 {
                            break;
                        }
                        if replies.len() >= population_cap {
                            return Err(format!(
                                "more than {population_cap} BM1398 replies"
                            ));
                        }
                        let reply = assigned_chip_address(&body[..n])?;
                        if reply.0 == 0 {
                            chip_zero = dcentrald_api_types::bm1398_get_address::parse_bm1398_get_address_body(&body[..n]).ok();
                        }
                        replies.push(reply);
                    }
                    Ok::<_, String>((replies, chip_zero))
                })
                .await
                .map_err(|e| e.to_string())??;
                let raw = self
                    .factory_pages
                    .get(chain)
                    .ok_or("factory page was not observed on this chain")?;
                if observed_protocol_from_bm1398_factory_page(
                    raw,
                    self.board.stock_board_name(),
                    chip_zero,
                ) != Some(dcentrald_common::AsicProtocolIdentity::Bm1398)
                {
                    return Err("factory page and actual BM1398 chip response did not join".into());
                }
                return Ok(Bm1398RuntimeReply::ChipAddresses(replies));
            }
            A::ConfigureWork {
                chain,
                mode,
                work_interval,
                ..
            } => {
                self.check_health().await?;
                let config = fpga::Bm1398FpgaWorkConfig::new(*mode, *work_interval)?;
                config.apply(&self.chain(*chain)?.fifo)?;
                self.configured.insert(*chain, config.word_count());
            }
            A::Work { chain, words } => {
                if self.configured.get(chain).copied() != Some(words.len()) {
                    return Err("FIFO width not configured".into());
                }
                self.check_health().await?;
                let fifo = &self.chain(*chain)?.fifo;
                if !fpga::whole_frame_capacity(fifo, words.len())? {
                    return Err("BM1398 work FIFO has no complete packet capacity".into());
                }
                fifo.write_work(words);
            }
            A::StopWork => {
                self.configured.clear(); /* rail is already off; never zero CTRL */
            }
            A::StopCustody => {
                self.cancel.cancel();
                if let Some(watcher) = self.watcher.take() {
                    watcher.await.map_err(|e| e.to_string())??;
                }
            }
            A::DelayMs(ms) => tokio::time::sleep(Duration::from_millis(u64::from(*ms))).await,
        }
        Ok(Bm1398RuntimeReply::Complete)
    }
}

fn execute_asic(backend: &dyn Bm1397PlusChainBackend, op: TransportOp) -> Result<(), String> {
    let result = match op {
        TransportOp::SetBaudRate { baud } => backend.set_baud_rate(baud),
        TransportOp::SetResponseBodyLen { body_len } => backend.set_response_body_len(body_len),
        TransportOp::SendGetAddressBm1397Plus => backend.send_get_address_bm1397plus(),
        TransportOp::SendChainInactiveBm1397Plus => backend.send_chain_inactive_bm1397plus(),
        TransportOp::SendSetAddressBm1397Plus { addr } => backend.send_set_address_bm1397plus(addr),
        TransportOp::SendWriteRegBroadcastBm1397Plus { reg, value } => {
            backend.send_write_reg_broadcast_bm1397plus(reg, value)
        }
        TransportOp::SendWriteRegBm1397Plus {
            chip_addr,
            reg,
            value,
        } => backend.send_write_reg_bm1397plus(chip_addr, reg, value),
        TransportOp::SendReadRegBm1397Plus { chip_addr, reg } => {
            backend.send_read_reg_bm1397plus(chip_addr, reg)
        }
        TransportOp::SendWorkFrame { .. } => {
            return Err("BM1398 work must use the configured FIFO route".into())
        }
        TransportOp::DelayMs { ms } => {
            std::thread::sleep(Duration::from_millis(u64::from(ms)));
            Ok(())
        }
    };
    result.map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn misc_control_read_requires_complete_crc_checked_exact_register_reply() {
        let mut body = [0, 0, 0x7a, 0x31, 0, 0x18, 0];
        body[6] = dcentrald_common::s19k_bm1366_uart_rx::command_response_crc5(&body[..6]);
        assert_eq!(misc_control_reply(&body).unwrap(), 0x0000_7a31);
        for size in 0..7 {
            assert!(misc_control_reply(&body[..size]).is_err());
        }
        for offset in 0..7 {
            let mut corrupt = body;
            corrupt[offset] ^= 1;
            assert!(misc_control_reply(&corrupt).is_err());
        }
        for (address, reg) in [(3, 0x18), (0, 0), (0, 0x68)] {
            let mut wrong = body;
            wrong[4] = address;
            wrong[5] = reg;
            wrong[6] = dcentrald_common::s19k_bm1366_uart_rx::command_response_crc5(&wrong[..6]);
            assert!(misc_control_reply(&wrong).is_err());
        }
    }

    #[cfg(feature = "sim-hal")]
    mod parser_flush {
        use super::*;
        use crate::i2c::{spawn_sim_i2c_service, I2cSimBackend};
        use std::collections::VecDeque;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct NackBackend {
            id: usize,
            writes: Mutex<Vec<(u8, u8)>>,
            replies: Mutex<VecDeque<u8>>,
            nack: tokio::sync::Notify,
        }
        impl NackBackend {
            fn new(replies: &[u8]) -> Arc<Self> {
                static NEXT: AtomicUsize = AtomicUsize::new(0x1398_0000);
                Arc::new(Self {
                    id: NEXT.fetch_add(1, Ordering::Relaxed),
                    writes: Mutex::new(Vec::new()),
                    replies: Mutex::new(replies.iter().copied().collect()),
                    nack: tokio::sync::Notify::new(),
                })
            }
        }
        impl I2cSimBackend for NackBackend {
            fn write(&self, bus: u8, addr: u8, data: &[u8]) -> crate::Result<usize> {
                assert_eq!(data.len(), 1, "PIC parser bytes need separate I2C writes");
                assert!(
                    (0x20..=0x22).contains(&addr),
                    "PIC recovery touched another endpoint"
                );
                let failed = {
                    let mut writes = self.writes.lock().unwrap();
                    writes.push((addr, data[0]));
                    writes.len() == 3
                };
                if failed {
                    self.nack.notify_one();
                    // Let another caller queue while the first wire operation
                    // is incomplete. The PIC lane must retain its flush order.
                    std::thread::sleep(Duration::from_millis(50));
                    return Err(crate::HalError::I2c {
                        bus,
                        addr,
                        detail: "injected PIC NACK".into(),
                    });
                }
                Ok(1)
            }
            fn read(&self, _: u8, _: u8, buf: &mut [u8]) -> crate::Result<usize> {
                assert_eq!(buf.len(), 1);
                buf[0] = self
                    .replies
                    .lock()
                    .unwrap()
                    .pop_front()
                    .expect("unexpected PIC read");
                Ok(1)
            }
            fn write_read(&self, _: u8, _: u8, _: &[u8], _: &mut [u8]) -> crate::Result<()> {
                panic!("PIC recovery used an EEPROM/APW transaction")
            }
            fn service_identity(&self) -> Option<usize> {
                Some(self.id)
            }
        }

        #[tokio::test]
        async fn pic_nack_flushes_before_waiting_thermal_request_and_preserves_failure() {
            let thermal_reply = [0x3b, 1, 7, 0x3c, 1, 50, 0x80, 0, 0xf6];
            let backend = NackBackend::new(&thermal_reply);
            let worker =
                spawn_sim_i2c_service(0, backend.clone(), (0x50..=0x57).collect()).unwrap();
            let pic = Nbp1901PicService::new(worker.clone()).unwrap();
            let first = pic.clone();
            let failed = tokio::spawn(async move { first.read_version(0).await });
            backend.nack.notified().await;
            let next = pic.clone();
            let thermal = tokio::spawn(async move { next.read_temperature(1, 0x48).await });
            assert!(failed
                .await
                .unwrap()
                .unwrap_err()
                .contains("injected PIC NACK"));
            assert_eq!(thermal.await.unwrap().unwrap(), thermal_reply);
            let mut expected: Vec<_> = [0x55, 0xaa, 4].into_iter().map(|b| (0x20, b)).collect();
            expected.extend(std::iter::repeat_n((0x20, 0), 16));
            expected.extend(
                [
                    0x55, 0xaa, 6, 0x3b, 0x48, 0, 0, 0x89, 0x55, 0xaa, 6, 0x3c, 0x48, 2, 0, 0x8c,
                ]
                .into_iter()
                .map(|b| (0x21, b)),
            );
            assert_eq!(*backend.writes.lock().unwrap(), expected);
            assert!(pic.read_version(3).await.is_err());
            assert!(pic.read_temperature(1, 0x50).await.is_err());
            assert!(worker
                .transaction_mutating(
                    I2cMutationLabel::QueryPrelude,
                    0x50,
                    vec![I2cTransactionStep::Write(vec![0])]
                )
                .is_err());
            assert_eq!(*backend.writes.lock().unwrap(), expected);
        }

        #[tokio::test]
        async fn cancelled_pic_caller_retains_parser_flush_before_next_command() {
            let backend = NackBackend::new(&[5, 0x17, 0x89, 0, 0xa5]);
            let worker =
                spawn_sim_i2c_service(0, backend.clone(), (0x50..=0x57).collect()).unwrap();
            let pic = Nbp1901PicService::new(worker).unwrap();
            let first = pic.clone();
            let cancelled = tokio::spawn(async move { first.read_version(0).await });
            backend.nack.notified().await;
            cancelled.abort();
            assert!(cancelled.await.unwrap_err().is_cancelled());
            assert_eq!(pic.read_version(1).await.unwrap(), [5, 0x17, 0x89, 0, 0xa5]);
            let writes = backend.writes.lock().unwrap();
            assert_eq!(writes.len(), 3 + 16 + 6);
            assert_eq!(&writes[3..19], &[(0x20, 0); 16]);
            assert!(writes[19..].iter().all(|(address, _)| *address == 0x21));
        }
    }

    #[test]
    fn stock_pic_and_apw_use_distinct_atomic_worker_dialects() {
        let (label, addr, steps) = stock_framed_transaction(&Bm1398FramedExchange {
            endpoint: Bm1398FramedEndpoint::Pic { chain: 2 },
            request: vec![0x55, 0xaa, 4, 0x17, 0, 0x1b],
            response_bytes: 5,
        })
        .unwrap();
        assert_eq!(label, I2cMutationLabel::QueryPrelude);
        assert_eq!(addr, 0x22);
        assert!(
            matches!(&steps[0], I2cTransactionStep::WriteByteByByte(v) if v == &[0x55, 0xaa, 4, 0x17, 0, 0x1b])
        );
        assert!(matches!(steps[1], I2cTransactionStep::SleepMs(300)));
        assert_eq!(steps.len(), 7);
        let (_, addr, steps) = stock_framed_transaction(&Bm1398FramedExchange {
            endpoint: Bm1398FramedEndpoint::Apw12,
            request: vec![0x55, 0xaa, 4, 2, 6, 0],
            response_bytes: 8,
        })
        .unwrap();
        assert_eq!(addr, 0x10);
        assert!(matches!(&steps[0], I2cTransactionStep::Write(v) if v == &[0x11, 0x55]));
        assert!(
            matches!(&steps[7], I2cTransactionStep::WriteRead { write_data, read_len: 1 } if write_data == &[0x11])
        );
        assert!(matches!(
            steps.last(),
            Some(I2cTransactionStep::SleepMs(100))
        ));
    }

    #[test]
    fn assigned_reply_uses_register_value_and_rejects_nonce_crc_or_wrong_family() {
        assert_eq!(
            assigned_chip_address(&[0x13, 0x98, 0x18, 0, 0, 0, 4]).unwrap(),
            (0, 0x1398)
        );
        for addr in (2..=226).step_by(2) {
            let mut body = [0x13, 0x98, 0x18, addr, addr, 0, 0];
            body[6] = dcentrald_common::s19k_bm1366_uart_rx::command_response_crc5(&body[..6]);
            assert_eq!(assigned_chip_address(&body).unwrap(), (addr, 0x1398));
            body[6] |= 0x80;
            assert!(assigned_chip_address(&body).is_err());
        }
        assert!(assigned_chip_address(&[0x13, 0x97, 0x18, 0, 0, 0, 6]).is_err());
    }

    // -----------------------------------------------------------------
    // HP-01 (2026-11-03): graded health ladder policy + wiring pins.
    // -----------------------------------------------------------------

    fn hz_failures(
        ladder: &mut Bm1398HealthLadder,
        class: Bm1398HealthFailureClass,
        seconds: u64,
    ) -> Vec<Bm1398HealthVerdict> {
        let start = Instant::now();
        (0..seconds)
            .map(|tick| {
                ladder.observe_failure(class, start + Duration::from_secs(tick))
            })
            .collect()
    }

    #[test]
    fn hp01_ladder_single_transient_and_alternating_failures_never_cut() {
        // One failed observation of every graded class is non-fatal, and a
        // failure interleaved with successes can never accumulate a streak.
        let mut ladder = Bm1398HealthLadder::new();
        let now = Instant::now();
        for class in [
            Bm1398HealthFailureClass::CoolingCustodyDrift,
            Bm1398HealthFailureClass::TelemetryUncertainty,
        ] {
            assert_eq!(
                ladder.observe_failure(class, now),
                Bm1398HealthVerdict::Sustaining
            );
            ladder.observe_success();
            assert_eq!(ladder.strikes(), 0);
        }
        for _ in 0..120 {
            assert_eq!(
                ladder.observe_failure(Bm1398HealthFailureClass::TelemetryUncertainty, now),
                Bm1398HealthVerdict::Sustaining
            );
            ladder.observe_success();
        }
        assert_eq!(ladder.verdict(now), Bm1398HealthVerdict::Healthy);
    }

    #[test]
    fn hp01_ladder_measured_danger_cuts_on_first_observation() {
        // SAFETY LAW: a measured thermal cutoff (and an already-asserted
        // terminal power fence) keeps the pre-HP-01 single-strike cut.
        let mut ladder = Bm1398HealthLadder::new();
        assert_eq!(
            ladder.observe_failure(Bm1398HealthFailureClass::Immediate, Instant::now()),
            Bm1398HealthVerdict::Cut
        );
    }

    #[test]
    fn hp01_ladder_cooling_drift_cuts_at_stock_three_strike_parity() {
        // Stock evidence: fatal_error_counter >= 3 in the 1 Hz protection
        // loop (driver-btm-soc.c:7486-7513, sleep(1) at :7601) — the third
        // consecutive failing observation cuts, 2 s after the first.
        let mut ladder = Bm1398HealthLadder::new();
        let verdicts =
            hz_failures(&mut ladder, Bm1398HealthFailureClass::CoolingCustodyDrift, 3);
        assert_eq!(
            verdicts,
            vec![
                Bm1398HealthVerdict::Sustaining,
                Bm1398HealthVerdict::Sustaining,
                Bm1398HealthVerdict::Cut,
            ]
        );
    }

    #[test]
    fn hp01_ladder_uncertainty_cuts_only_after_the_sustained_window() {
        // 1 Hz telemetry failures (I2C NACK / heartbeat miss class): no cut
        // through 19 s of sustained failure; the observation whose streak
        // age reaches BM1398_HEALTH_UNCERTAINTY_WINDOW (20 s) cuts.
        let mut ladder = Bm1398HealthLadder::new();
        let verdicts =
            hz_failures(&mut ladder, Bm1398HealthFailureClass::TelemetryUncertainty, 21);
        assert!(verdicts[..20].iter().all(|v| *v == Bm1398HealthVerdict::Sustaining));
        assert_eq!(verdicts[20], Bm1398HealthVerdict::Cut);
    }

    #[test]
    fn hp01_ladder_is_wall_clock_not_strike_count() {
        // Frequency independence + fail-safe elapsed-time semantics: two
        // observations 25 s apart with no success between them already
        // prove 25 s of unsupervised operation — the second observation
        // cuts. Conversely a fast feeder cannot outrun the window.
        let mut ladder = Bm1398HealthLadder::new();
        let start = Instant::now();
        assert_eq!(
            ladder.observe_failure(Bm1398HealthFailureClass::TelemetryUncertainty, start),
            Bm1398HealthVerdict::Sustaining
        );
        for millis in [50, 100, 150, 200, 250] {
            assert_eq!(
                ladder.observe_failure(
                    Bm1398HealthFailureClass::TelemetryUncertainty,
                    start + Duration::from_millis(millis)
                ),
                Bm1398HealthVerdict::Sustaining,
                "a 250 ms inline feeder must not accelerate the 20 s window"
            );
        }
        assert_eq!(
            ladder.observe_failure(
                Bm1398HealthFailureClass::TelemetryUncertainty,
                start + Duration::from_secs(25)
            ),
            Bm1398HealthVerdict::Cut
        );
    }

    #[test]
    fn hp01_ladder_escalates_when_a_streak_drifts_to_a_severer_class() {
        // A streak graded as uncertainty that later observes cooling drift
        // escalates immediately under the drift's shorter (stock 3-strike)
        // window — the severest class of the streak dominates.
        let mut ladder = Bm1398HealthLadder::new();
        let start = Instant::now();
        for tick in 0..4 {
            ladder.observe_failure(
                Bm1398HealthFailureClass::TelemetryUncertainty,
                start + Duration::from_secs(tick),
            );
        }
        assert_eq!(
            ladder.observe_failure(
                Bm1398HealthFailureClass::CoolingCustodyDrift,
                start + Duration::from_secs(4) + Duration::from_millis(500)
            ),
            Bm1398HealthVerdict::Cut
        );
    }

    #[test]
    fn hp01_classifier_maps_every_custody_producer_message() {
        use Bm1398HealthFailureClass as C;
        // Exact producer strings from Custody::sample_health
        // (s19_bm1398_native_mining.rs) and this file's watcher.
        let immediate = [
            "NBP1901 slot 2 thermal cutoff: 91.5 C",
            "NBP1901 terminal power cut",
            "outer fixture terminal",
        ];
        let cooling = [
            "NBP1901 fan stopped",
            "NBP1901 PWM readback changed",
            "NBP1901 stock board mode or two-PWM fan selection changed",
            "BM1398 FCLK0 changed during custody",
        ];
        let uncertainty = [
            "injected PIC NACK",
            "periodic PIC heartbeat failed",
            "fabric observation lock poisoned",
            "power lock poisoned",
            "NBP1901 shutdown requested",
        ];
        for message in immediate {
            assert_eq!(classify_bm1398_health_error(message), C::Immediate, "{message}");
        }
        for message in cooling {
            assert_eq!(
                classify_bm1398_health_error(message),
                C::CoolingCustodyDrift,
                "{message}"
            );
        }
        for message in uncertainty {
            assert_eq!(
                classify_bm1398_health_error(message),
                C::TelemetryUncertainty,
                "{message}"
            );
        }
    }

    #[test]
    fn hp01_inline_sample_budget_throttles_the_hot_path() {
        let last_sample = Mutex::new(None);
        assert!(bm1398_claim_inline_health_sample(&last_sample));
        for _ in 0..64 {
            // The nonce/work hot path re-checks at most every
            // BM1398_HEALTH_INLINE_MIN_INTERVAL; bursts inside the budget
            // reuse the last graded verdict.
            assert!(!bm1398_claim_inline_health_sample(&last_sample));
        }
        // Expire the budget by back-dating the last claim.
        *last_sample.lock().unwrap() = Instant::now()
            .checked_sub(BM1398_HEALTH_INLINE_MIN_INTERVAL + Duration::from_millis(1))
            .or_else(|| Instant::now().checked_sub(Duration::from_secs(1)));
        assert!(bm1398_claim_inline_health_sample(&last_sample));
    }

    /// Programmable custody fixture for watcher-tick drives: fails exactly
    /// once (the HP-01 single transient) at observation `fail_once_at`
    /// (1-based), healthy on every other observation.
    struct WatcherCustodyFixture {
        observations: std::sync::atomic::AtomicUsize,
        fail_once_at: usize,
        error: String,
    }
    impl WatcherCustodyFixture {
        fn failing_once_at(observation: usize, error: &str) -> Self {
            Self {
                observations: std::sync::atomic::AtomicUsize::new(0),
                fail_once_at: observation,
                error: error.to_owned(),
            }
        }
    }
    impl Am2Bm1398Custody for WatcherCustodyFixture {
        async fn start(&self, _: &[u8]) -> std::result::Result<(), String> {
            Ok(())
        }
        async fn check_health(&self) -> std::result::Result<(), String> {
            let seen = self
                .observations
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                + 1;
            if seen == self.fail_once_at {
                Err(self.error.clone())
            } else {
                Ok(())
            }
        }
        async fn hash_power(&self, _: bool) -> std::result::Result<(), String> {
            Ok(())
        }
        async fn terminal_power_off(&self) -> std::result::Result<(), String> {
            Ok(())
        }
        async fn chain_reset(&self, _: u8, _: bool) -> std::result::Result<(), String> {
            Ok(())
        }
        async fn stop(&self) -> std::result::Result<(), String> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn hp01_watcher_tick_single_transient_never_latches_or_cuts() {
        // One failed observation (the exact HP-01 transient: a single I2C
        // NACK inside the 12-sensor temperature round) is logged + counted
        // and dissolved by the next success: no latch, no power cut.
        let custody = WatcherCustodyFixture::failing_once_at(1, "injected PIC NACK");
        let ladder = Mutex::new(Bm1398HealthLadder::new());
        let fault = Mutex::new(None);
        let tick = bm1398_watcher_custody_tick(&custody).await;
        assert!(tick.is_err(), "the failing observation is still an error");
        assert_eq!(
            bm1398_health_record_failure(&ladder, &fault, "injected PIC NACK", Instant::now()),
            Bm1398HealthVerdict::Sustaining
        );
        assert!(fault.lock().unwrap().is_none(), "no latch on a transient");
        // Next tick is healthy (fixture fails only once): streak resets.
        bm1398_watcher_custody_tick(&custody).await.unwrap();
        bm1398_health_record_success(&ladder);
        assert_eq!(ladder.lock().unwrap().strikes(), 0);
    }

    #[tokio::test]
    async fn hp01_watcher_tick_sustained_failure_latches_and_cuts() {
        // Pre-seeded 25 s uncertainty streak (the in-family
        // twenty-consecutive-failure law): the next failed observation
        // latches the fault and returns Cut — the watcher then executes the
        // unchanged terminal_power_off path.
        let old = Instant::now()
            .checked_sub(Duration::from_secs(25))
            .expect("monotonic clock is older than 25 s");
        let mut seeded = Bm1398HealthLadder::new();
        for tick in 0..25 {
            seeded.observe_failure(Bm1398HealthFailureClass::TelemetryUncertainty, old + Duration::from_secs(tick));
        }
        let ladder = Mutex::new(seeded);
        let fault = Mutex::new(None);
        assert_eq!(
            bm1398_health_record_failure(&ladder, &fault, "injected PIC NACK", Instant::now()),
            Bm1398HealthVerdict::Cut
        );
        assert_eq!(
            fault.lock().unwrap().as_deref(),
            Some("injected PIC NACK"),
            "the ladder cut latches the triggering error for every checker"
        );
        // A latched fault then re-throws through the record path forever.
        assert_eq!(
            bm1398_health_record_failure(&ladder, &fault, "injected PIC NACK", Instant::now()),
            Bm1398HealthVerdict::Cut
        );
    }

    #[tokio::test]
    async fn hp01_watcher_tick_sustained_cooling_drift_cuts_at_stock_parity() {
        // Pre-seeded 3 s cooling-drift streak (fan stopped): cuts — the
        // stock fatal_error_counter >= 3 ladder is not weakened.
        let old = Instant::now()
            .checked_sub(Duration::from_secs(3))
            .expect("monotonic clock is older than 3 s");
        let mut seeded = Bm1398HealthLadder::new();
        seeded.observe_failure(Bm1398HealthFailureClass::CoolingCustodyDrift, old);
        seeded.observe_failure(Bm1398HealthFailureClass::CoolingCustodyDrift, old + Duration::from_secs(1));
        let ladder = Mutex::new(seeded);
        let fault = Mutex::new(None);
        assert_eq!(
            bm1398_health_record_failure(&ladder, &fault, "NBP1901 fan stopped", Instant::now()),
            Bm1398HealthVerdict::Cut
        );
    }

    #[tokio::test]
    async fn hp01_watcher_tick_measured_thermal_cutoff_cuts_immediately() {
        let ladder = Mutex::new(Bm1398HealthLadder::new());
        let fault = Mutex::new(None);
        assert_eq!(
            bm1398_health_record_failure(
                &ladder,
                &fault,
                "NBP1901 slot 0 thermal cutoff: 95 C",
                Instant::now(),
            ),
            Bm1398HealthVerdict::Cut
        );
        assert!(fault.lock().unwrap().is_some());
    }

    #[test]
    fn sustained_periodic_pic_failure_survives_healthy_inline_custody() {
        let started = Instant::now();
        let ladders = Bm1398HealthLadders::default();
        let fault = Mutex::new(None);
        let missing = Err("periodic PIC heartbeat failed".into());
        for elapsed in 0..20 {
            let tick = started + Duration::from_secs(elapsed);
            assert_eq!(
                ladders.observe(Bm1398HealthCheck::PeriodicPic, &fault, &missing, tick),
                Bm1398HealthVerdict::Sustaining,
            );
            for quarter in 1..=3 {
                assert_eq!(
                    ladders.observe(
                        Bm1398HealthCheck::Custody,
                        &fault,
                        &Ok(()),
                        tick + Duration::from_millis(quarter * 250),
                    ),
                    Bm1398HealthVerdict::Healthy,
                );
            }
            assert!(fault.lock().unwrap().is_none());
        }
        assert_eq!(
            ladders.observe(
                Bm1398HealthCheck::PeriodicPic,
                &fault,
                &missing,
                started + Duration::from_secs(20),
            ),
            Bm1398HealthVerdict::Cut,
        );
        assert_eq!(
            fault.lock().unwrap().as_deref(),
            Some("periodic PIC heartbeat failed"),
        );
    }

    #[test]
    fn recovery_resets_only_the_check_that_recovered() {
        let started = Instant::now();
        let ladders = Bm1398HealthLadders::default();
        let fault = Mutex::new(None);
        let missing = Err("periodic PIC heartbeat failed".into());
        let fan_stopped = Err("NBP1901 fan stopped".into());
        for (check, sample) in [
            (Bm1398HealthCheck::PeriodicPic, &missing),
            (Bm1398HealthCheck::Custody, &fan_stopped),
        ] {
            assert_eq!(
                ladders.observe(check, &fault, sample, started),
                Bm1398HealthVerdict::Sustaining,
            );
        }
        assert_eq!(
            ladders.observe(
                Bm1398HealthCheck::PeriodicPic,
                &fault,
                &Ok(()),
                started + Duration::from_secs(1),
            ),
            Bm1398HealthVerdict::Healthy,
        );
        assert_eq!(
            ladders.observe(
                Bm1398HealthCheck::PeriodicPic,
                &fault,
                &missing,
                started + Duration::from_secs(20),
            ),
            Bm1398HealthVerdict::Sustaining,
        );
        assert_eq!(
            ladders.observe(
                Bm1398HealthCheck::Custody,
                &fault,
                &fan_stopped,
                started + Duration::from_secs(20),
            ),
            Bm1398HealthVerdict::Cut,
        );
        assert_eq!(
            fault.lock().unwrap().as_deref(),
            Some("NBP1901 fan stopped"),
        );
    }

    #[test]
    fn hp01_source_contract_graded_watcher_replaces_single_strike_latch() {
        // Source-contract pin (wave-11 self-match law: needles are
        // concatenated at runtime so this test's own literals can never
        // satisfy the include_str! scan).
        let source = include_str!("am2_bm1398.rs");
        let inline_start = ["async fn graded_health_sample", "("].concat();
        let watcher_start = ["fn start_watcher", "(&mut self)"].concat();
        let (_, tracker) = source.split_once(&inline_start).unwrap();
        let (inline, watcher) = tracker.split_once(&watcher_start).unwrap();
        let watcher = watcher.split_once("pub async fn poll_nonce").unwrap().0;
        assert!(inline.contains("Bm1398HealthCheck::Custody"));
        assert!(!inline.contains("Bm1398HealthCheck::PeriodicPic"));
        assert!(
            watcher.contains("bm1398_watcher_custody_tick")
                && watcher.contains("bm1398_watcher_heartbeat_tick")
                && watcher.contains("Bm1398HealthCheck::Custody")
                && watcher.contains("Bm1398HealthCheck::PeriodicPic"),
            "the 1 Hz watcher must grade both actual health checks"
        );
        assert!(
            watcher.contains("Bm1398HealthVerdict::Cut")
                && watcher.contains("custody.terminal_power_off().await?"),
            "a terminal watcher verdict must reach the checked power cut"
        );
        let graded_inline = ["Bm1398HealthVerdict::Cut => ", "result"].concat();
        assert!(
            inline.contains(&graded_inline),
            "the inline graded sample must propagate only ladder-Cut failures"
        );
        // Negative pin: the pre-HP-01 single-strike watcher latched the
        // fault lock directly inside its result-Err arm (any indentation).
        // The only sanctioned latch left is the ladder-Cut path inside
        // `bm1398_health_record_failure`.
        let single_strike = ["if let Ok(mut state) = fault.lock", "() {"].concat();
        assert!(
            !source.contains(&single_strike),
            "the single-strike health_fault latch is back"
        );
        assert!(
            source.contains("BM1398_HEALTH_UNCERTAINTY_WINDOW: Duration = Duration::from_secs(20)"),
            "the uncertainty window constant must stay pinned with its justification"
        );
        assert!(
            source.contains("BM1398_HEALTH_DANGER_WINDOW: Duration = Duration::from_secs(2)"),
            "the stock three-strike danger window constant must stay pinned"
        );
    }
}

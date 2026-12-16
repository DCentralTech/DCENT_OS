//! Persistent rolling reset window and WP-28 OTA rollback / safe-mode policy.
//! Unknown time can add a fault but cannot expire one.
#![allow(dead_code)]
use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Copy, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct FaultWindow {
    pub count: u8,
    // Most recent two fault times, oldest first. Zero means time was unavailable.
    times: [u64; 2],
}

impl FaultWindow {
    pub fn legacy(count: u8) -> Self {
        Self {
            count: count.min(3),
            times: [0; 2],
        }
    }

    pub fn latched(&self) -> bool {
        self.count >= 3
    }

    pub fn record(&mut self, now: Option<u64>) {
        if self.latched() {
            return;
        }
        let now = now.unwrap_or_default();
        let mut next = Self::default();
        for &t in &self.times[..self.count as usize] {
            if t == 0 || now == 0 || now < t || now - t <= 300_000 {
                next.times[next.count as usize] = t;
                next.count += 1;
            }
        }
        if next.count < 2 {
            next.times[next.count as usize] = now;
        }
        next.count += 1;
        *self = next;
    }
}

#[derive(Default)]
pub struct TrialHealth {
    healthy_since: Option<u64>,
}

impl TrialHealth {
    /// Samples use monotonic uptime. Only consecutive healthy observations qualify.
    pub fn ready(&mut self, elapsed_s: u64, healthy: bool) -> bool {
        if !healthy {
            self.healthy_since = None;
            return false;
        }
        let start = self.healthy_since.get_or_insert(elapsed_s);
        elapsed_s.saturating_sub(*start) >= 120
    }
}

/// Reserve the verified update while the caller holds its slot-selection lock.
/// A retry after rollback has to name the same signed payload and target.
pub fn reserve_floor(
    running: &str,
    candidate: &str,
    intent: &str,
    floor: Result<Option<String>, String>,
    previous_intent: Option<&str>,
    persist_intent: impl FnOnce(&str) -> bool,
    persist_floor: impl FnOnce(&str) -> bool,
) -> bool {
    let Ok(stored) = floor else {
        return false;
    };
    let current = stored.as_deref().unwrap_or(running);
    let newer = crate::ota_signature::version_is_newer(candidate, current);
    let retry = current == candidate && previous_intent == Some(intent);
    crate::ota_signature::version_is_newer(candidate, running)
        && (newer || retry)
        && persist_intent(intent)
        && persist_floor(candidate)
}

// ── WP-28 Bootloader OTA Rollback & Safe-Mode Policy ────────────────────────

/// Monotonic uptime threshold (seconds) of healthy local Wi-Fi + ASIC operation
/// required before a `PENDING_VERIFY` OTA image may cancel bootloader rollback.
pub const TRIAL_CONFIRM_HEALTHY_SECS: u64 = 120;

/// Rolling crash-counting window (milliseconds) for safe-mode escalation.
pub const CRASH_WINDOW_MS: u64 = 300_000;

/// Qualifying crash-reset threshold within [`CRASH_WINDOW_MS`] that latches safe mode.
pub const SAFE_MODE_THRESHOLD: u8 = 3;

/// Host-pure classification of ESP-IDF `esp_reset_reason_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResetCause {
    PowerOn,
    Software,
    Panic,
    IntWdt,
    TaskWdt,
    OtherWdt,
    DeepSleep,
    Brownout,
    Sdio,
    Unknown,
}

impl ResetCause {
    /// True iff this reset cause qualifies toward the 300 s safe-mode crash counter.
    /// Per WP-28: `TASK_WDT | INT_WDT | PANIC | BROWNOUT` qualify; normal power-on
    /// and deliberate software reboots do not.
    pub const fn qualifies_for_safe_mode(self) -> bool {
        matches!(
            self,
            Self::TaskWdt | Self::IntWdt | Self::Panic | Self::Brownout
        )
    }

    pub const fn is_clean_boot(self) -> bool {
        matches!(self, Self::PowerOn | Self::Software)
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::PowerOn => "Power-on",
            Self::Software => "Software",
            Self::Panic => "Panic",
            Self::IntWdt => "Interrupt watchdog",
            Self::TaskWdt => "Task watchdog",
            Self::OtherWdt => "Other watchdog",
            Self::DeepSleep => "Deep sleep",
            Self::Brownout => "Brownout",
            Self::Sdio => "SDIO",
            Self::Unknown => "Unknown",
        }
    }

    pub const fn short_code(self) -> &'static str {
        match self {
            Self::Panic => "PANIC",
            Self::Brownout => "BROWNOUT",
            Self::IntWdt => "INT_WDT",
            Self::TaskWdt => "TASK_WDT",
            Self::OtherWdt => "WDT",
            Self::PowerOn => "POWERON",
            Self::Software => "SW",
            Self::DeepSleep => "DEEPSLEEP",
            Self::Sdio => "SDIO",
            Self::Unknown => "UNKNOWN",
        }
    }
}

/// Map raw ESP-IDF `esp_reset_reason_t` integer codes to [`ResetCause`].
pub const fn classify_reset_cause(raw_code: u32) -> ResetCause {
    match raw_code {
        1 => ResetCause::PowerOn,
        3 => ResetCause::Software,
        4 => ResetCause::Panic,
        5 => ResetCause::IntWdt,
        6 => ResetCause::TaskWdt,
        7 => ResetCause::OtherWdt,
        8 => ResetCause::DeepSleep,
        9 => ResetCause::Brownout,
        10 => ResetCause::Sdio,
        _ => ResetCause::Unknown,
    }
}

/// Host-pure mirror of ESP-IDF `esp_ota_img_states_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OtaImgState {
    New,
    PendingVerify,
    Valid,
    Invalid,
    Aborted,
    Undefined,
}

impl OtaImgState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::PendingVerify => "pending-verify",
            Self::Valid => "valid",
            Self::Invalid => "invalid",
            Self::Aborted => "aborted",
            Self::Undefined => "unknown",
        }
    }

    pub const fn requires_confirmation(self) -> bool {
        matches!(self, Self::PendingVerify)
    }
}

/// Action the main supervisor must take on a running OTA image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootTrialDecision {
    /// Image is already confirmed valid or not under OTA rollback verification.
    AlreadyConfirmed,
    /// Image is `PENDING_VERIFY` and has not yet accumulated 120s of healthy local boot.
    ContinueTrial,
    /// Image proved 120s of consecutive healthy Wi-Fi + ASIC operation: call
    /// `esp_ota_mark_app_valid_cancel_rollback()` once, then bump anti-rollback floor.
    ConfirmValid,
    /// Hard safety fault or fatal bring-up failure while `PENDING_VERIFY`: execute
    /// `fail_closed_power_off()` and call `esp_ota_mark_app_invalid_rollback_and_reboot()`.
    RollbackImmediate,
}

/// Pure WP-28 OTA trial state-machine transition.
pub fn evaluate_boot_trial(
    img_state: OtaImgState,
    already_confirmed: bool,
    trial_health: &mut TrialHealth,
    monotonic_uptime_s: u64,
    local_wifi_and_asic_healthy: bool,
    hard_fault_or_bringup_failed: bool,
) -> BootTrialDecision {
    if already_confirmed || !img_state.requires_confirmation() {
        return BootTrialDecision::AlreadyConfirmed;
    }
    if hard_fault_or_bringup_failed {
        return BootTrialDecision::RollbackImmediate;
    }
    if trial_health.ready(monotonic_uptime_s, local_wifi_and_asic_healthy) {
        BootTrialDecision::ConfirmValid
    } else {
        BootTrialDecision::ContinueTrial
    }
}

/// Deterministic CRC-32 (IEEE 802.3) used to detect torn/corrupt crash records.
pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

/// Versioned, CRC-checked persisted recovery record (extends `FaultWindow` with
/// last observed qualifying reset cause and clock confidence).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionedCrashRecord {
    pub version: u8,
    pub window: FaultWindow,
    pub last_cause: Option<ResetCause>,
    pub clock_known: bool,
    pub crc32: u32,
}

impl VersionedCrashRecord {
    pub const SCHEMA_VERSION: u8 = 1;

    pub fn new(window: FaultWindow, last_cause: Option<ResetCause>, clock_known: bool) -> Self {
        let mut rec = Self {
            version: Self::SCHEMA_VERSION,
            window,
            last_cause,
            clock_known,
            crc32: 0,
        };
        rec.crc32 = rec.compute_crc();
        rec
    }

    pub fn from_legacy(wdt_count: u8) -> Self {
        let window = FaultWindow::legacy(wdt_count);
        let cause = (window.count > 0).then_some(ResetCause::TaskWdt);
        Self::new(window, cause, false)
    }

    fn compute_crc(&self) -> u32 {
        let mut payload = [0u8; 24];
        payload[0] = self.version;
        payload[1] = self.window.count;
        payload[2..10].copy_from_slice(&self.window.times[0].to_le_bytes());
        payload[10..18].copy_from_slice(&self.window.times[1].to_le_bytes());
        payload[18] = self.last_cause.map(|c| c as u8).unwrap_or(0xFF);
        payload[19] = u8::from(self.clock_known);
        crc32_ieee(&payload[..20])
    }

    pub fn verify(&self) -> bool {
        self.version == Self::SCHEMA_VERSION && self.crc32 == self.compute_crc()
    }

    pub fn is_safe_mode(&self) -> bool {
        self.window.latched()
    }

    pub fn record_reset(&mut self, cause: ResetCause, now_ms: Option<u64>) {
        if cause.qualifies_for_safe_mode() {
            self.window.record(now_ms);
            self.last_cause = Some(cause);
            self.clock_known = now_ms.is_some();
            self.crc32 = self.compute_crc();
        }
    }

    pub fn clear(&mut self) {
        self.window = FaultWindow::default();
        self.last_cause = None;
        self.clock_known = false;
        self.crc32 = self.compute_crc();
    }
}

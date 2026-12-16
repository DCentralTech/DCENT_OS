// SPDX-License-Identifier: GPL-3.0-or-later
//
// Tuning PERSISTENCE for the A3197S engine — adopt-candidate 1 from the
// Mujina R2 adversarial pass (campaign 2026-11-05, lane avalon-adopt).
//
// # RE evidence (every adopted shape below cites it)
//
//   *  §1.2
//     (census correction row), finding R2-01 and §5.2 item 1 — all
//     **public-claim tier, NOT held bytes**: the held nano-mujina tree
//     (`edd4d8b`, 2026-08-11) predates all four released alphas, so their
//     tuning code exists only as release notes fetched 2026-11-05.
//   * Adopted capability facts (alpha-v3 2026-09-15 / alpha-v4 2026-09-17
//     release notes, `github.com/aadhi1014/nano-mujina/releases`):
//     - "Live Tuning" PLL temp-target throttle with **per-mode defaults
//       80/85/90 °C** read from the calibration file;
//     - user-editable **outlet-temp→duty fan curve** with live preview, a
//       **0 % duty floor**, and **chip-temp escalation to 100 %**;
//     - alpha-v4: hashrate autotune + fan PID + tuning page;
//     - post-release fix 2026-09-16: **tuning persistence →
//       `/data/userconfig/tuning.conf`** — tuning state survives reboot as
//       a file under the data partition.
//   * R2-01 disposition (a) is exactly this module's charter: adopt their
//     per-mode throttle defaults (80/85/90 °C), the curve-with-escalation
//     shape, and the 0 %-floor choice as *competitor-shipped reference
//     values*, "cited to the release, tier: public-claim-not-held-bytes".
//
// # EVIDENCE GAP (documented, never papered over)
//
// The **on-disk format** of their `tuning.conf` (syntax, keys, units,
// checksums) is UNKNOWN — the file shipped inside alphas we do not hold.
// NOTHING in this module claims to be their format or to interoperate with
// it. What is adopted is the *capability shape*: a typed tuning state that
// (a) is persisted across reboots, (b) is (re)written when the operator or
// the engine's speed/tuning stages change it, and (c) round-trips through a
// fail-closed self-describing byte block. The block format below (magic +
// version + fields + CRC-32) is **OUR OWN D-Central format**; a future held
// copy of their `tuning.conf` may justify a second codec, not a mutation of
// this one.
//
// # Wiring posture (honest)
//
// Pure host-side module: encode/decode/validate only. The engine's
// speed-change seam (`engine::A3197sChainEngine::stage_r4_pll_slew`) is a
// CHAIN-BUS (ASIC UART) seam, not a storage seam — the A3197S serial bus
// exposes no NV area, so per the adopt lane's rule this module is NOT wired
// to the bus. The intended consumer is the future 3S daemon config layer:
// persist `TuningState` wherever `/data`-class user config lives on OUR
// image, re-encoding on every tuning change (their 2026-09-16 post-release
// fix is the cautionary tale for forgetting exactly that).
//
// Support D-Central's open-source mining work: https://d-central.tech/fund/

use crate::pll::{self, PllModel};
use crate::tna_evidence as tna;
use crate::updater::crc32_ieee;

// ── The persisted block (OUR format — see evidence gap above) ────────────────

/// Magic opening every persisted tuning block. Ours, deliberately NOT a
/// nano-mujina string: their `tuning.conf` syntax is unknown (public-claim
/// tier) and this block must never be mistaken for a transcription of it.
pub const TUNING_BLOCK_MAGIC: [u8; 8] = *b"DCA3TUN1";

/// Format version of the persisted block. Bump on any layout change;
/// decode refuses every other value (refuse-on-unknown).
pub const TUNING_BLOCK_VERSION: u16 = 1;

/// Fixed capacity of the persisted fan-curve table (curve points beyond this
/// are a format change, not a silent truncation).
pub const FAN_CURVE_MAX_POINTS: usize = 8;

/// Reference value adopted from the competitor record (R2-01/§5.2): their
/// per-mode PLL temp-target throttle defaults, °C, one per mode. The record
/// gives three ordered modes and no mode NAMES — indices are theirs, any
/// quiet/balanced/performance labeling is ours and NOT pinned.
pub const COMPETITOR_TEMP_TARGET_C: [u16; 3] = [80, 85, 90];

/// Structural sanity bounds (OURS — the record pins no envelope; these only
/// keep a decoded block physically plausible, they are not a thermal policy):
/// temp fields admit 0..=150 °C, duty fields admit 0..=100 %.
pub const TEMP_C_MIN: u16 = 0;
pub const TEMP_C_MAX: u16 = 150;
pub const DUTY_MAX: u16 = 100;

// ── Tuning state ─────────────────────────────────────────────────────────────

/// PLL temp-target throttle: the per-mode °C a "Live Tuning"-class policy
/// slews down toward. Defaults adopted from the competitor record
/// (`COMPETITOR_TEMP_TARGET_C`, public-claim tier).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TempTargetThrottle {
    /// One °C target per mode (three modes per the record; index semantics
    /// unpinned — see module header).
    pub temp_target_c: [u16; 3],
}

impl Default for TempTargetThrottle {
    fn default() -> Self {
        Self {
            temp_target_c: COMPETITOR_TEMP_TARGET_C,
        }
    }
}

/// One point of the outlet-temp→duty fan curve: at `outlet_temp_c` °C the
/// baseline duty is `duty_percent` %. Duty floor is 0 (their choice, adopted
/// with citation — R2-01/§5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FanCurvePoint {
    pub outlet_temp_c: u16,
    pub duty_percent: u16,
}

/// The user-editable outlet-temp→duty baseline curve plus the chip-temp
/// escalation override (their shape: curve first, chip-temp escalation to
/// 100 % on top — R2-01/§5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FanCurve {
    /// Baseline points, strictly increasing in `outlet_temp_c` (validated).
    pub points: [FanCurvePoint; FAN_CURVE_MAX_POINTS],
    /// How many `points` slots are live (0 == no curve / policy-decided).
    pub len: usize,
    /// Chip temperature (°C) at or above which the escalation duty applies.
    pub chip_temp_escalation_c: u16,
    /// Escalation duty; the record's value is 100 % (alpha-v3).
    pub escalation_duty_percent: u16,
}

impl Default for FanCurve {
    /// Escalation shape adopted from the record (chip-temp → 100 %); the
    /// baseline curve is left EMPTY (len 0) — the record documents it as
    /// user-editable with live preview but publishes no default points, and
    /// we do not invent them. The 90 °C escalation THRESHOLD is likewise
    /// OUR placeholder (the record publishes none); only the escalation
    /// DUTY (100 %) is theirs.
    fn default() -> Self {
        Self {
            points: [FanCurvePoint {
                outlet_temp_c: 0,
                duty_percent: 0,
            }; FAN_CURVE_MAX_POINTS],
            len: 0,
            chip_temp_escalation_c: 90,
            escalation_duty_percent: 100,
        }
    }
}

impl FanCurve {
    /// Baseline duty for an outlet temp: the highest point at or below it
    /// (piecewise-step interpolation, matching an editable point table); 0 %
    /// below the first point — the 0 % floor is the record's adopted choice.
    /// Escalation is layered by the caller (chip temp), not by this lookup.
    pub fn baseline_duty_percent(&self, outlet_temp_c: u16) -> u16 {
        let mut duty = 0;
        for p in &self.points[..self.len] {
            if p.outlet_temp_c <= outlet_temp_c {
                duty = p.duty_percent;
            } else {
                break;
            }
        }
        duty
    }
}

/// Fan PID gains. alpha-v4 ships a fan PID (public claim) but publishes NO
/// gains — so the persisted state carries an OPTIONAL gains block that
/// defaults to `None` and is never guessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FanPid {
    pub kp: u16,
    pub ki: u16,
    pub kd: u16,
}

/// Hashrate-autotune enable (alpha-v4 ships hashrate autotune; its policy is
/// not published — this persists only the on/off the record establishes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Autotune {
    pub enabled: bool,
}

impl Default for Autotune {
    fn default() -> Self {
        // Off: OUR conservative default (their default is unknown); the
        // adopted fact is that the SETTING exists, not that it is on.
        Self { enabled: false }
    }
}

/// The complete persisted tuning state — the typed equivalent of their
/// `/data/userconfig/tuning.conf` capability (see module header for the
/// evidence gap: capability adopted, format ours).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TuningState {
    pub throttle: TempTargetThrottle,
    pub fan: FanCurve,
    /// `None` unless a bench/operator supplies measured gains (never guessed).
    pub fan_pid: Option<FanPid>,
    pub autotune: Autotune,
}

// ── Validation ───────────────────────────────────────────────────────────────

/// Structural validation failures. These are OUR sanity bounds (see
/// `TEMP_C_MIN`/`TEMP_C_MAX`/`DUTY_MAX`) plus curve monotonicity — they keep
/// a decoded block physically plausible; they are NOT an adopted thermal
/// policy and flip no BenchConfirm gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TuningError {
    #[error("temp field {field} = {value} °C outside sanity bounds [{TEMP_C_MIN}, {TEMP_C_MAX}] (ours, structural)")]
    TempOutOfRange { field: &'static str, value: u16 },
    #[error("duty field {field} = {value} % outside [0, {DUTY_MAX}]")]
    DutyOutOfRange { field: &'static str, value: u16 },
    #[error("fan curve has {len} live points, max {FAN_CURVE_MAX_POINTS}")]
    TooManyPoints { len: usize },
    #[error(
        "fan curve point {index} not strictly increasing in outlet temp ({prev} -> {next} °C)"
    )]
    CurveNotMonotone { index: usize, prev: u16, next: u16 },
}

impl TuningState {
    /// Structural validation (see `TuningError` — bounds are ours).
    pub fn validate(&self) -> Result<(), TuningError> {
        for &t in self.throttle.temp_target_c.iter() {
            if !(TEMP_C_MIN..=TEMP_C_MAX).contains(&t) {
                return Err(TuningError::TempOutOfRange {
                    field: "throttle.temp_target_c",
                    value: t,
                });
            }
        }
        if self.fan.len > FAN_CURVE_MAX_POINTS {
            return Err(TuningError::TooManyPoints { len: self.fan.len });
        }
        for &p in &self.fan.points[..self.fan.len] {
            if !(TEMP_C_MIN..=TEMP_C_MAX).contains(&p.outlet_temp_c) {
                return Err(TuningError::TempOutOfRange {
                    field: "fan point outlet_temp_c",
                    value: p.outlet_temp_c,
                });
            }
            if p.duty_percent > DUTY_MAX {
                return Err(TuningError::DutyOutOfRange {
                    field: "fan point duty_percent",
                    value: p.duty_percent,
                });
            }
        }
        for i in 1..self.fan.len {
            let prev = self.fan.points[i - 1].outlet_temp_c;
            let next = self.fan.points[i].outlet_temp_c;
            if prev >= next {
                return Err(TuningError::CurveNotMonotone {
                    index: i,
                    prev,
                    next,
                });
            }
        }
        if !(TEMP_C_MIN..=TEMP_C_MAX).contains(&self.fan.chip_temp_escalation_c) {
            return Err(TuningError::TempOutOfRange {
                field: "fan.chip_temp_escalation_c",
                value: self.fan.chip_temp_escalation_c,
            });
        }
        if self.fan.escalation_duty_percent > DUTY_MAX {
            return Err(TuningError::DutyOutOfRange {
                field: "fan.escalation_duty_percent",
                value: self.fan.escalation_duty_percent,
            });
        }
        Ok(())
    }
}

// ── Encode / decode (deterministic, fail-closed) ─────────────────────────────

/// Decode failures — every one refuses the WHOLE block (fail-closed, no
/// partial state), mirroring the crate's honesty contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TuningDecodeError {
    #[error("block too small ({len} bytes) for even the fixed header")]
    TooSmall { len: usize },
    #[error("bad magic {magic:?} — not a DCA3TUN block")]
    BadMagic { magic: [u8; 8] },
    #[error(
        "unknown block version {version} (this codec reads version {TUNING_BLOCK_VERSION} only)"
    )]
    UnknownVersion { version: u16 },
    #[error("block truncated: need {needed} bytes, have {len}")]
    Truncated { needed: usize, len: usize },
    #[error("CRC-32 mismatch: stored {stored:#010x}, computed {computed:#010x} — block corrupt")]
    BadCrc { stored: u32, computed: u32 },
    #[error("block malformed: {reason} (not a format this codec wrote — refuse)")]
    Malformed { reason: &'static str },
    #[error("structurally invalid contents: {0}")]
    Invalid(#[from] TuningError),
}

/// Fixed encoded size: header (magic 8 + version 2 + live-points 1 + flags 1)
/// + throttle 6 + curve 8*4 + escalation 4 + autotune 1 + fan-PID 7 + CRC 4.
pub const TUNING_BLOCK_LEN: usize = 8 + 2 + 1 + 1 + 6 + FAN_CURVE_MAX_POINTS * 4 + 4 + 1 + 7 + 4;

impl TuningState {
    /// Encode into the deterministic DCA3TUN block (see module header: OUR
    /// format; their tuning.conf syntax is unknown). Refuses to encode a
    /// state that fails structural validation.
    pub fn encode(&self) -> Result<Vec<u8>, TuningError> {
        self.validate()?;
        let mut b = Vec::with_capacity(TUNING_BLOCK_LEN);
        b.extend_from_slice(&TUNING_BLOCK_MAGIC);
        b.extend_from_slice(&TUNING_BLOCK_VERSION.to_le_bytes());
        b.push(self.fan.len as u8);
        // flags bit0: fan-PID block present.
        b.push(u8::from(self.fan_pid.is_some()));
        for t in self.throttle.temp_target_c {
            b.extend_from_slice(&t.to_le_bytes());
        }
        for p in &self.fan.points {
            b.extend_from_slice(&p.outlet_temp_c.to_le_bytes());
            b.extend_from_slice(&p.duty_percent.to_le_bytes());
        }
        b.extend_from_slice(&self.fan.chip_temp_escalation_c.to_le_bytes());
        b.extend_from_slice(&self.fan.escalation_duty_percent.to_le_bytes());
        b.push(u8::from(self.autotune.enabled));
        // Fixed 7-byte fan-PID block: present flag + three u16 gains (zeroed
        // when absent) — the block size never depends on the contents.
        match self.fan_pid {
            None => b.extend_from_slice(&[0u8; 7]),
            Some(pid) => {
                b.push(1);
                b.extend_from_slice(&pid.kp.to_le_bytes());
                b.extend_from_slice(&pid.ki.to_le_bytes());
                b.extend_from_slice(&pid.kd.to_le_bytes());
            }
        }
        let crc = crc32_ieee(&b);
        b.extend_from_slice(&crc.to_le_bytes());
        debug_assert_eq!(b.len(), TUNING_BLOCK_LEN);
        Ok(b)
    }

    /// Decode a DCA3TUN block. Fail-closed on unknown magic, unknown
    /// version, truncation, CRC mismatch, or structurally invalid contents
    /// (refuse-on-unknown: this codec never "upgrades" a block it does not
    /// fully understand).
    pub fn decode(bytes: &[u8]) -> Result<Self, TuningDecodeError> {
        if bytes.len() < 16 {
            return Err(TuningDecodeError::TooSmall { len: bytes.len() });
        }
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&bytes[..8]);
        if magic != TUNING_BLOCK_MAGIC {
            return Err(TuningDecodeError::BadMagic { magic });
        }
        let version = u16::from_le_bytes([bytes[8], bytes[9]]);
        if version != TUNING_BLOCK_VERSION {
            return Err(TuningDecodeError::UnknownVersion { version });
        }
        if bytes.len() != TUNING_BLOCK_LEN {
            return Err(TuningDecodeError::Truncated {
                needed: TUNING_BLOCK_LEN,
                len: bytes.len(),
            });
        }
        let (body, crc_bytes) = bytes.split_at(TUNING_BLOCK_LEN - 4);
        let stored = u32::from_le_bytes(crc_bytes.try_into().expect("4 crc bytes"));
        let computed = crc32_ieee(body);
        if stored != computed {
            return Err(TuningDecodeError::BadCrc { stored, computed });
        }

        let mut s = TuningState::default();
        s.fan.len = usize::from(bytes[10]);
        if s.fan.len > FAN_CURVE_MAX_POINTS {
            return Err(TuningDecodeError::Invalid(TuningError::TooManyPoints {
                len: s.fan.len,
            }));
        }
        let pid_present = bytes[11] & 1 == 1;
        let mut o = 12;
        for t in s.throttle.temp_target_c.iter_mut() {
            *t = u16::from_le_bytes([bytes[o], bytes[o + 1]]);
            o += 2;
        }
        for p in s.fan.points.iter_mut() {
            p.outlet_temp_c = u16::from_le_bytes([bytes[o], bytes[o + 1]]);
            p.duty_percent = u16::from_le_bytes([bytes[o + 2], bytes[o + 3]]);
            o += 4;
        }
        s.fan.chip_temp_escalation_c = u16::from_le_bytes([bytes[o], bytes[o + 1]]);
        s.fan.escalation_duty_percent = u16::from_le_bytes([bytes[o + 2], bytes[o + 3]]);
        o += 4;
        s.autotune.enabled = bytes[o] != 0;
        o += 1;
        // Fixed 7-byte fan-PID block (present flag + three u16 gains). The
        // header flag and the in-block flag must AGREE — a block where they
        // disagree is not a format we wrote or understand: refuse.
        let pid_block_present = bytes[o] == 1;
        if pid_block_present != pid_present || bytes[o] > 1 {
            return Err(TuningDecodeError::Malformed {
                reason: "fan-PID presence flags disagree",
            });
        }
        if pid_block_present {
            s.fan_pid = Some(FanPid {
                kp: u16::from_le_bytes([bytes[o + 1], bytes[o + 2]]),
                ki: u16::from_le_bytes([bytes[o + 3], bytes[o + 4]]),
                kd: u16::from_le_bytes([bytes[o + 5], bytes[o + 6]]),
            });
        }
        s.validate()?;
        Ok(s)
    }
}

// ── Stage-2 Series-String ChipTuner + SearchMemory Warm-Boot Persistence ────
//
// Surpasses IxTech Mujina v5.3.1 (`nano3s_chip_tuner.rs` / `nano3s_tuner_core.rs`):
//   * 1-chip-at-a-time probing aware of 12-chip series-stack Vdd coupling:
//       - `chip_margin`  = 1.5% (candidate chip yield vs expected gain)
//       - `board_guard`  = 1.0% (non-target sibling chips aggregate drop)
//       - `total_guard`  = 2.0% (total board effective hashrate guard)
//       - `< 295 mV`     droop guard on every chip in the series string
//       - pre-emptive `(temp_cap - 3°C)` backoff before hard thermal throttle
//   * Voltage-first V/F ramp on frequency/voltage increases (frequency-first on
//     decreases), encoding every frequency step onto our superior 450-row CPM
//     model (`crate::pll::encode_for_target` + `tna::CPM_TEMPLATE_BITS`,
//     100.5..=1200 MHz — strictly wider & more precise than IxTech's 349-entry
//     generated table).
//   * `SearchMemory` warm-boot persistence persisting ONLY `committed_offsets()`
//     — NEVER unjudged in-flight trials — in a CRC-32-verified DCA3SMM1 block.
//   * Pure host-testable policy & state machine: flips NO `BenchConfirm` gate
//     and authorizes NO unverified electrical write.

/// Candidate chip yield margin (1.5%).
pub const DEFAULT_CHIP_MARGIN_PCT: f64 = 1.5;
/// Non-target sibling chips aggregate hashrate guard (1.0%).
pub const DEFAULT_BOARD_GUARD_PCT: f64 = 1.0;
/// Total board effective hashrate guard (2.0%).
pub const DEFAULT_TOTAL_GUARD_PCT: f64 = 2.0;
/// Series-string per-chip voltage droop guard: strictly `< 295 mV` rejects.
pub const DEFAULT_DROOP_GUARD_MV: u16 = 295;
/// Pre-emptive thermal backoff margin: trigger at `temp_cap - 3.0 °C`.
pub const DEFAULT_PREEMPTIVE_THERMAL_MARGIN_C: f64 = 3.0;

/// Magic for persisted `SearchMemory` warm-boot blocks (OUR format).
pub const SEARCH_MEMORY_MAGIC: [u8; 8] = *b"DCA3SMM1";
/// Format version for `SearchMemory`; decode refuses any other version.
pub const SEARCH_MEMORY_VERSION: u16 = 1;
/// Minimum/maximum frequency envelope covered by the 450-row stock CPM table.
pub const CPM_MIN_MHZ: f64 = (tna::CPM_TABLE_FIRST.0 as f64) / 2.0; // 100.5 MHz
pub const CPM_MAX_MHZ: f64 = (tna::CPM_TABLE_LAST.0 as f64) / 2.0; // 1200.0 MHz
/// Fixed encoded byte length of `SearchMemory`:
/// magic(8) + version(2) + base_mhz_x2(2) + rail_mv(2) + temp_cap_c(2)
/// + 12 * i16(24) + crc32(4) = 44 bytes.
pub const SEARCH_MEMORY_LEN: usize = 8 + 2 + 2 + 2 + 2 + (tna::NANO3S_CHIP_COUNT * 2) + 4;

/// Errors while planning a V/F transition against the 450-row CPM envelope.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum TunerPlanError {
    #[error("target frequency {target_mhz} MHz outside 450-row CPM envelope [{CPM_MIN_MHZ}, {CPM_MAX_MHZ}]")]
    FrequencyOutOfEnvelope { target_mhz: f64 },
    #[error("PLL model could not encode {target_mhz} MHz")]
    PllUnreachable { target_mhz: f64 },
}

/// One ordered actuator step in a V/F transition plan.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum VfStep {
    /// Set core rail voltage in millivolts (caller routes through bench-gated PSU/DAC).
    SetVoltageMv(u16),
    /// Program PLL frequency using our 450-row CPM bitfield model.
    SetFrequencyMhz {
        mhz: f64,
        cpm_word: u32,
        achieved_mhz: f64,
    },
}

/// Ordered voltage/frequency transition plan enforcing voltage-first ramp-up
/// and frequency-first ramp-down.
#[derive(Debug, Clone, PartialEq)]
pub struct VfTransitionPlan {
    pub steps: Vec<VfStep>,
    /// True when voltage is applied before frequency (upward ramp); false on
    /// downward ramp or when voltage does not increase.
    pub voltage_first: bool,
}

/// Build an ordered V/F transition plan using our 450-row CPM PLL model:
/// - Upward (`target_mv > current_mv` or `target_mhz > current_mhz`):
///   voltage FIRST, then frequency.
/// - Downward (`target_mhz < current_mhz` or `target_mv < current_mv`):
///   frequency FIRST, then voltage.
pub fn plan_vf_transition(
    current_mv: u16,
    target_mv: u16,
    current_mhz: f64,
    target_mhz: f64,
) -> Result<VfTransitionPlan, TunerPlanError> {
    if !target_mhz.is_finite() || !(CPM_MIN_MHZ..=CPM_MAX_MHZ).contains(&target_mhz) {
        return Err(TunerPlanError::FrequencyOutOfEnvelope { target_mhz });
    }
    let (_fields, cpm_word, achieved_mhz) =
        pll::encode_for_target(PllModel::hypothesis(), target_mhz, tna::CPM_TEMPLATE_BITS)
            .ok_or(TunerPlanError::PllUnreachable { target_mhz })?;

    let mv_changed = target_mv != current_mv;
    let mhz_changed = (target_mhz - current_mhz).abs() > 1e-6;
    let ramp_up = target_mv > current_mv || (target_mv == current_mv && target_mhz > current_mhz);

    let freq_step = VfStep::SetFrequencyMhz {
        mhz: target_mhz,
        cpm_word,
        achieved_mhz,
    };
    let volt_step = VfStep::SetVoltageMv(target_mv);

    let mut steps = Vec::with_capacity(2);
    if ramp_up {
        if mv_changed {
            steps.push(volt_step);
        }
        if mhz_changed || !mv_changed {
            steps.push(freq_step);
        }
        Ok(VfTransitionPlan {
            steps,
            voltage_first: true,
        })
    } else {
        if mhz_changed || !mv_changed {
            steps.push(freq_step);
        }
        if mv_changed {
            steps.push(volt_step);
        }
        Ok(VfTransitionPlan {
            steps,
            voltage_first: false,
        })
    }
}

/// Configuration for the Stage-2 1-chip-at-a-time series-string `ChipTuner`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ChipTunerConfig {
    /// Base chain frequency in MHz (default: stock balanced mode 340 MHz).
    pub base_mhz: f64,
    /// Target string rail voltage in mV (default: 3600 mV desk reference).
    pub rail_mv: u16,
    /// Hard thermal ceiling in °C; pre-emptive backoff triggers at `temp_cap_c - preemptive_thermal_margin_c`.
    pub temp_cap_c: f64,
    /// Candidate chip margin in % (default: 1.5%).
    pub chip_margin_pct: f64,
    /// Non-target sibling chips aggregate guard in % (default: 1.0%).
    pub board_guard_pct: f64,
    /// Total board effective hashrate guard in % (default: 2.0%).
    pub total_guard_pct: f64,
    /// Per-chip Vdd droop guard in mV; strictly `< droop_guard_mv` rejects (default: 295 mV).
    pub droop_guard_mv: u16,
    /// Pre-emptive thermal backoff margin below `temp_cap_c` (default: 3.0 °C).
    pub preemptive_thermal_margin_c: f64,
    /// Probe / backoff frequency step in MHz (positive integer).
    pub step_mhz: i16,
    /// Minimum per-chip offset in MHz relative to `base_mhz`.
    pub min_offset_mhz: i16,
    /// Maximum per-chip offset in MHz relative to `base_mhz`.
    pub max_offset_mhz: i16,
}

impl Default for ChipTunerConfig {
    fn default() -> Self {
        Self {
            base_mhz: f64::from(tna::MODE_TO_PLL_MHZ[1]), // 340 MHz
            rail_mv: 3600,
            temp_cap_c: f64::from(COMPETITOR_TEMP_TARGET_C[1]), // 85 °C
            chip_margin_pct: DEFAULT_CHIP_MARGIN_PCT,
            board_guard_pct: DEFAULT_BOARD_GUARD_PCT,
            total_guard_pct: DEFAULT_TOTAL_GUARD_PCT,
            droop_guard_mv: DEFAULT_DROOP_GUARD_MV,
            preemptive_thermal_margin_c: DEFAULT_PREEMPTIVE_THERMAL_MARGIN_C,
            step_mhz: 10,
            min_offset_mhz: -100,
            max_offset_mhz: 150,
        }
    }
}

/// Snapshot of per-chip telemetry across all 12 series-stacked A3197S chips.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ChainTelemetry {
    /// Measured effective hashrate per chip (GH/s).
    pub chip_ghs: [f64; tna::NANO3S_CHIP_COUNT],
    /// Measured chip die temperature (°C).
    pub chip_temp_c: [f64; tna::NANO3S_CHIP_COUNT],
    /// Measured per-chip core voltage across the series string (mV).
    pub chip_vdd_mv: [u16; tna::NANO3S_CHIP_COUNT],
    /// Measured total string rail voltage (mV).
    pub rail_mv: u16,
}

impl ChainTelemetry {
    pub fn total_ghs(&self) -> f64 {
        self.chip_ghs.iter().sum()
    }

    pub fn others_ghs(&self, chip: usize) -> f64 {
        self.chip_ghs
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != chip)
            .map(|(_, &g)| g)
            .sum()
    }

    pub fn hottest_chip(&self) -> (usize, f64) {
        let mut best_idx = 0;
        let mut best_t = self.chip_temp_c[0];
        for (i, &t) in self.chip_temp_c.iter().enumerate().skip(1) {
            if t > best_t {
                best_idx = i;
                best_t = t;
            }
        }
        (best_idx, best_t)
    }

    pub fn lowest_vdd_chip(&self) -> (usize, u16) {
        let mut min_idx = 0;
        let mut min_v = self.chip_vdd_mv[0];
        for (i, &v) in self.chip_vdd_mv.iter().enumerate().skip(1) {
            if v < min_v {
                min_idx = i;
                min_v = v;
            }
        }
        (min_idx, min_v)
    }
}

/// An unjudged single-chip trial currently under evaluation. NEVER persisted
/// into `SearchMemory` until `evaluate_trial` commits it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ActiveTrial {
    pub chip: usize,
    pub previous_offset_mhz: i16,
    pub trial_offset_mhz: i16,
    pub baseline_chip_ghs: f64,
    pub baseline_others_ghs: f64,
    pub baseline_total_ghs: f64,
}

/// Why a Stage-2 single-chip trial was rejected and rolled back.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TrialRejectReason {
    /// Any chip in the series string drooped strictly below `droop_guard_mv` (295 mV).
    VoltageDroop { chip: usize, vdd_mv: u16, guard_mv: u16 },
    /// Hottest chip reached or exceeded `temp_cap_c - 3°C`.
    PreemptiveThermal { max_temp_c: f64, threshold_c: f64 },
    /// Candidate chip did not achieve expected yield within `chip_margin` (1.5%).
    ChipMargin {
        measured_ghs: f64,
        min_required_ghs: f64,
    },
    /// Sibling chips on the series string lost more than `board_guard` (1.0%).
    BoardGuard {
        measured_others_ghs: f64,
        min_required_ghs: f64,
    },
    /// Total board effective hashrate dropped beyond `total_guard` (2.0%).
    TotalGuard {
        measured_total_ghs: f64,
        min_required_ghs: f64,
    },
}

/// Verdict returned when an active single-chip trial is judged.
#[derive(Debug, Clone, PartialEq)]
pub enum TrialVerdict {
    /// No active trial was pending.
    NoActiveTrial,
    /// Trial passed all guards and was committed to `committed_offsets[chip]`.
    Committed { chip: usize, offset_mhz: i16 },
    /// Trial failed a guard; `committed_offsets[chip]` stays at `rollback_offset_mhz`.
    Rejected {
        chip: usize,
        rollback_offset_mhz: i16,
        rollback_plan: VfTransitionPlan,
        reason: TrialRejectReason,
    },
}

/// Action emitted by `ChipTuner::propose_next_step`.
#[derive(Debug, Clone, PartialEq)]
pub enum TunerAction {
    /// A trial is already in flight — judge it before probing another chip.
    HoldTrialPending { chip: usize },
    /// Pre-emptive thermal `(temp_cap - 3°C)` or `<295 mV` droop backoff:
    /// step down the target chip frequency-first (never probes upward).
    Backoff {
        chip: usize,
        new_offset_mhz: i16,
        plan: VfTransitionPlan,
        reason: TrialRejectReason,
    },
    /// Probe one chip upward by `step_mhz` using a voltage-first V/F plan.
    ApplyTrial {
        chip: usize,
        trial_offset_mhz: i16,
        plan: VfTransitionPlan,
    },
    /// All 12 chips are converged/pinned within thermal and droop envelopes.
    Converged,
}

/// Stage-2 1-chip-at-a-time series-string per-chip autotuner for the 12-chip
/// A3197S Nano 3S chain.
#[derive(Debug, Clone)]
pub struct ChipTuner {
    cfg: ChipTunerConfig,
    /// ONLY judged, passing per-chip MHz offsets — never unjudged trials.
    committed_offsets: [i16; tna::NANO3S_CHIP_COUNT],
    /// Currently running unjudged single-chip trial, if any.
    active_trial: Option<ActiveTrial>,
    /// Chips that have hit their ceiling/guard and stopped upward probing.
    pinned: [bool; tna::NANO3S_CHIP_COUNT],
    /// Round-robin chip cursor (0..12).
    cursor: usize,
}

impl ChipTuner {
    pub fn new(cfg: ChipTunerConfig) -> Self {
        Self {
            cfg,
            committed_offsets: [0; tna::NANO3S_CHIP_COUNT],
            active_trial: None,
            pinned: [false; tna::NANO3S_CHIP_COUNT],
            cursor: 0,
        }
    }

    pub fn config(&self) -> ChipTunerConfig {
        self.cfg
    }

    /// Return ONLY the committed, judged-passing per-chip offsets. Unjudged
    /// in-flight trials are strictly excluded so warm-boot persistence can
    /// never save an unstable trial.
    pub fn committed_offsets(&self) -> &[i16; tna::NANO3S_CHIP_COUNT] {
        &self.committed_offsets
    }

    /// Currently active unjudged trial, if one is in flight.
    pub fn active_trial(&self) -> Option<ActiveTrial> {
        self.active_trial
    }

    /// Committed frequency for `chip` in MHz.
    pub fn committed_mhz(&self, chip: usize) -> f64 {
        self.cfg.base_mhz + f64::from(self.committed_offsets[chip])
    }

    /// Effective frequency for `chip` in MHz (including an active trial on that chip).
    pub fn effective_mhz(&self, chip: usize) -> f64 {
        if let Some(trial) = self.active_trial {
            if trial.chip == chip {
                return self.cfg.base_mhz + f64::from(trial.trial_offset_mhz);
            }
        }
        self.committed_mhz(chip)
    }

    /// Pre-emptive thermal backoff threshold (`temp_cap_c - 3.0 °C` by default).
    pub fn preemptive_temp_threshold_c(&self) -> f64 {
        self.cfg.temp_cap_c - self.cfg.preemptive_thermal_margin_c
    }

    /// Propose the next single-chip action given live chain telemetry.
    /// Enforces `<295 mV` droop guard and `(temp_cap - 3°C)` pre-emptive
    /// backoff BEFORE any upward probe, and strictly enforces 1-chip-at-a-time.
    ///
    /// If an unjudged trial is already active when a droop or thermal guard
    /// fires, the active trial's chip is ALWAYS rolled back FIRST (and pinned)
    /// so hardware can never be left stranded at an unjudged overclocked offset.
    pub fn propose_next_step(
        &mut self,
        telemetry: &ChainTelemetry,
    ) -> Result<TunerAction, TunerPlanError> {
        // 1. Series-string voltage droop guard (<295 mV on ANY chip) overrides everything.
        let (droop_chip, min_vdd) = telemetry.lowest_vdd_chip();
        if min_vdd < self.cfg.droop_guard_mv {
            let reason = TrialRejectReason::VoltageDroop {
                chip: droop_chip,
                vdd_mv: min_vdd,
                guard_mv: self.cfg.droop_guard_mv,
            };
            if let Some(trial) = self.active_trial.take() {
                return self.rollback_active_trial(trial, telemetry.rail_mv, reason);
            }
            let target_chip = self.highest_committed_offset_chip();
            return self.backoff_chip(target_chip, telemetry.rail_mv, reason);
        }

        // 2. Pre-emptive thermal backoff at (temp_cap - 3°C).
        let (hot_chip, max_temp) = telemetry.hottest_chip();
        let temp_threshold = self.preemptive_temp_threshold_c();
        if max_temp >= temp_threshold {
            let reason = TrialRejectReason::PreemptiveThermal {
                max_temp_c: max_temp,
                threshold_c: temp_threshold,
            };
            if let Some(trial) = self.active_trial.take() {
                return self.rollback_active_trial(trial, telemetry.rail_mv, reason);
            }
            return self.backoff_chip(hot_chip, telemetry.rail_mv, reason);
        }

        // 3. Strictly 1-chip-at-a-time: do not start a second trial while one is unjudged.
        if let Some(trial) = self.active_trial {
            return Ok(TunerAction::HoldTrialPending { chip: trial.chip });
        }

        // 4. Find the next unpinned chip below max_offset_mhz.
        for offset in 0..tna::NANO3S_CHIP_COUNT {
            let chip = (self.cursor + offset) % tna::NANO3S_CHIP_COUNT;
            if self.pinned[chip] {
                continue;
            }
            let current_off = self.committed_offsets[chip];
            let step = self.cfg.step_mhz.max(1);
            let next_off = current_off.saturating_add(step).min(self.cfg.max_offset_mhz);
            if next_off <= current_off {
                self.pinned[chip] = true;
                continue;
            }
            let current_mhz = self.cfg.base_mhz + f64::from(current_off);
            let target_mhz = self.cfg.base_mhz + f64::from(next_off);
            let plan = plan_vf_transition(telemetry.rail_mv, self.cfg.rail_mv, current_mhz, target_mhz)?;
            self.active_trial = Some(ActiveTrial {
                chip,
                previous_offset_mhz: current_off,
                trial_offset_mhz: next_off,
                baseline_chip_ghs: telemetry.chip_ghs[chip],
                baseline_others_ghs: telemetry.others_ghs(chip),
                baseline_total_ghs: telemetry.total_ghs(),
            });
            self.cursor = (chip + 1) % tna::NANO3S_CHIP_COUNT;
            return Ok(TunerAction::ApplyTrial {
                chip,
                trial_offset_mhz: next_off,
                plan,
            });
        }

        Ok(TunerAction::Converged)
    }

    fn highest_committed_offset_chip(&self) -> usize {
        let mut best_chip = 0;
        let mut best_off = self.committed_offsets[0];
        for (i, &off) in self.committed_offsets.iter().enumerate().skip(1) {
            if off > best_off {
                best_chip = i;
                best_off = off;
            }
        }
        best_chip
    }

    fn rollback_active_trial(
        &mut self,
        trial: ActiveTrial,
        current_mv: u16,
        reason: TrialRejectReason,
    ) -> Result<TunerAction, TunerPlanError> {
        let trial_mhz = self.cfg.base_mhz + f64::from(trial.trial_offset_mhz);
        let prev_mhz = self.cfg.base_mhz + f64::from(trial.previous_offset_mhz);
        let plan = plan_vf_transition(
            current_mv,
            self.cfg.rail_mv.min(current_mv),
            trial_mhz,
            prev_mhz,
        )?;
        self.committed_offsets[trial.chip] = trial.previous_offset_mhz;
        self.pinned[trial.chip] = true;
        Ok(TunerAction::Backoff {
            chip: trial.chip,
            new_offset_mhz: trial.previous_offset_mhz,
            plan,
            reason,
        })
    }

    fn backoff_chip(
        &mut self,
        chip: usize,
        current_mv: u16,
        reason: TrialRejectReason,
    ) -> Result<TunerAction, TunerPlanError> {
        let current_off = self.committed_offsets[chip];
        let step = self.cfg.step_mhz.max(1);
        let new_off = current_off.saturating_sub(step).max(self.cfg.min_offset_mhz);
        let current_mhz = self.cfg.base_mhz + f64::from(current_off);
        let target_mhz = self.cfg.base_mhz + f64::from(new_off);
        let plan = plan_vf_transition(current_mv, self.cfg.rail_mv.min(current_mv), current_mhz, target_mhz)?;
        self.committed_offsets[chip] = new_off;
        self.pinned[chip] = true;
        Ok(TunerAction::Backoff {
            chip,
            new_offset_mhz: new_off,
            plan,
            reason,
        })
    }

    /// Evaluate the active single-chip trial against droop, thermal, chip-margin
    /// (1.5%), board-guard (1.0%), and total-guard (2.0%) thresholds.
    pub fn evaluate_trial(
        &mut self,
        telemetry: &ChainTelemetry,
    ) -> Result<TrialVerdict, TunerPlanError> {
        let Some(trial) = self.active_trial.take() else {
            return Ok(TrialVerdict::NoActiveTrial);
        };

        let reject = |reason: TrialRejectReason,
                      pinned: &mut [bool; tna::NANO3S_CHIP_COUNT],
                      cfg: &ChipTunerConfig|
         -> Result<TrialVerdict, TunerPlanError> {
            pinned[trial.chip] = true;
            let from_mhz = cfg.base_mhz + f64::from(trial.trial_offset_mhz);
            let to_mhz = cfg.base_mhz + f64::from(trial.previous_offset_mhz);
            let rollback_plan = plan_vf_transition(
                telemetry.rail_mv,
                cfg.rail_mv.min(telemetry.rail_mv),
                from_mhz,
                to_mhz,
            )?;
            Ok(TrialVerdict::Rejected {
                chip: trial.chip,
                rollback_offset_mhz: trial.previous_offset_mhz,
                rollback_plan,
                reason,
            })
        };

        // Guard 1: <295 mV series-string voltage droop on ANY chip.
        let (droop_chip, min_vdd) = telemetry.lowest_vdd_chip();
        if min_vdd < self.cfg.droop_guard_mv {
            return reject(
                TrialRejectReason::VoltageDroop {
                    chip: droop_chip,
                    vdd_mv: min_vdd,
                    guard_mv: self.cfg.droop_guard_mv,
                },
                &mut self.pinned,
                &self.cfg,
            );
        }

        // Guard 2: pre-emptive thermal cap (temp_cap - 3°C).
        let (_hot_chip, max_temp) = telemetry.hottest_chip();
        let temp_threshold = self.preemptive_temp_threshold_c();
        if max_temp >= temp_threshold {
            return reject(
                TrialRejectReason::PreemptiveThermal {
                    max_temp_c: max_temp,
                    threshold_c: temp_threshold,
                },
                &mut self.pinned,
                &self.cfg,
            );
        }

        // Guard 3: chip_margin (1.5%) — candidate chip must scale with MHz within margin.
        let prev_mhz = (self.cfg.base_mhz + f64::from(trial.previous_offset_mhz)).max(1.0);
        let trial_mhz = (self.cfg.base_mhz + f64::from(trial.trial_offset_mhz)).max(1.0);
        let expected_chip_ghs = trial.baseline_chip_ghs * (trial_mhz / prev_mhz);
        let min_chip_ghs = expected_chip_ghs * (1.0 - self.cfg.chip_margin_pct / 100.0);
        let measured_chip_ghs = telemetry.chip_ghs[trial.chip];
        if measured_chip_ghs < min_chip_ghs {
            return reject(
                TrialRejectReason::ChipMargin {
                    measured_ghs: measured_chip_ghs,
                    min_required_ghs: min_chip_ghs,
                },
                &mut self.pinned,
                &self.cfg,
            );
        }

        // Guard 4: board_guard (1.0%) — non-target sibling chips must not drop > 1%.
        let min_others_ghs = trial.baseline_others_ghs * (1.0 - self.cfg.board_guard_pct / 100.0);
        let measured_others_ghs = telemetry.others_ghs(trial.chip);
        if measured_others_ghs < min_others_ghs {
            return reject(
                TrialRejectReason::BoardGuard {
                    measured_others_ghs,
                    min_required_ghs: min_others_ghs,
                },
                &mut self.pinned,
                &self.cfg,
            );
        }

        // Guard 5: total_guard (2.0%) — total board effective hashrate must hold within 2%.
        let min_total_ghs = trial.baseline_total_ghs * (1.0 - self.cfg.total_guard_pct / 100.0);
        let measured_total_ghs = telemetry.total_ghs();
        if measured_total_ghs < min_total_ghs {
            return reject(
                TrialRejectReason::TotalGuard {
                    measured_total_ghs,
                    min_required_ghs: min_total_ghs,
                },
                &mut self.pinned,
                &self.cfg,
            );
        }

        // All five guards passed: commit!
        self.committed_offsets[trial.chip] = trial.trial_offset_mhz;
        Ok(TrialVerdict::Committed {
            chip: trial.chip,
            offset_mhz: trial.trial_offset_mhz,
        })
    }

    /// Snapshot warm-boot `SearchMemory` containing ONLY `committed_offsets()`.
    /// Any unjudged `active_trial` is strictly excluded.
    pub fn snapshot_search_memory(&self) -> SearchMemory {
        SearchMemory {
            base_mhz_x2: (self.cfg.base_mhz * 2.0).round().clamp(0.0, f64::from(u16::MAX)) as u16,
            rail_mv: self.cfg.rail_mv,
            temp_cap_c: self.cfg.temp_cap_c.round().clamp(0.0, f64::from(u16::MAX)) as u16,
            committed_offsets: *self.committed_offsets(),
        }
    }

    /// Warm-boot restore from a validated `SearchMemory` snapshot.
    /// Clears any unjudged trial, restores `committed_offsets`, and returns a
    /// voltage-first V/F plan to ramp from `(current_mv, current_mhz)` to the
    /// restored chain average frequency at `mem.rail_mv`.
    pub fn restore_from_memory(
        &mut self,
        mem: &SearchMemory,
        current_mv: u16,
        current_mhz: f64,
    ) -> Result<VfTransitionPlan, SearchMemoryError> {
        mem.validate()?;
        for &off in &mem.committed_offsets {
            if off < self.cfg.min_offset_mhz || off > self.cfg.max_offset_mhz {
                return Err(SearchMemoryError::OffsetOutOfBounds {
                    offset_mhz: off,
                    min: self.cfg.min_offset_mhz,
                    max: self.cfg.max_offset_mhz,
                });
            }
        }
        let target_base = f64::from(mem.base_mhz_x2) / 2.0;
        let avg_offset: f64 = mem
            .committed_offsets
            .iter()
            .map(|&o| f64::from(o))
            .sum::<f64>()
            / (tna::NANO3S_CHIP_COUNT as f64);
        let target_mhz = target_base + avg_offset;
        let plan = plan_vf_transition(current_mv, mem.rail_mv, current_mhz, target_mhz)
            .map_err(|_| SearchMemoryError::FrequencyOutOfEnvelope { target_mhz })?;

        self.active_trial = None;
        self.committed_offsets = mem.committed_offsets;
        self.pinned = [false; tna::NANO3S_CHIP_COUNT];
        self.cursor = 0;
        Ok(plan)
    }
}

/// Errors from encoding, decoding, or restoring `SearchMemory`.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum SearchMemoryError {
    #[error("search memory truncated: need {needed} bytes, have {len}")]
    Truncated { needed: usize, len: usize },
    #[error("bad search memory magic {magic:?}")]
    BadMagic { magic: [u8; 8] },
    #[error("unknown search memory version {version} (supported: {SEARCH_MEMORY_VERSION})")]
    UnknownVersion { version: u16 },
    #[error("search memory CRC-32 mismatch: stored {stored:#010x}, computed {computed:#010x}")]
    BadCrc { stored: u32, computed: u32 },
    #[error("search memory temp_cap_c {temp_cap_c} outside sanity bounds [{TEMP_C_MIN}, {TEMP_C_MAX}]")]
    TempOutOfRange { temp_cap_c: u16 },
    #[error("search memory frequency {target_mhz} MHz outside CPM envelope")]
    FrequencyOutOfEnvelope { target_mhz: f64 },
    #[error("search memory offset {offset_mhz} MHz outside tuner bounds [{min}, {max}]")]
    OffsetOutOfBounds { offset_mhz: i16, min: i16, max: i16 },
}

/// Warm-boot persistence snapshot for `ChipTuner`. Strictly stores ONLY
/// `committed_offsets` (never unjudged trials) with deterministic IEEE CRC-32.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SearchMemory {
    /// Base frequency in half-MHz units (matches the 450-row CPM table's `threshold_x2`).
    pub base_mhz_x2: u16,
    /// Target string rail voltage in mV.
    pub rail_mv: u16,
    /// Thermal ceiling in °C.
    pub temp_cap_c: u16,
    /// Committed per-chip frequency offsets (MHz relative to base).
    pub committed_offsets: [i16; tna::NANO3S_CHIP_COUNT],
}

impl SearchMemory {
    pub fn validate(&self) -> Result<(), SearchMemoryError> {
        let base_mhz = f64::from(self.base_mhz_x2) / 2.0;
        if !(CPM_MIN_MHZ..=CPM_MAX_MHZ).contains(&base_mhz) {
            return Err(SearchMemoryError::FrequencyOutOfEnvelope {
                target_mhz: base_mhz,
            });
        }
        if !(TEMP_C_MIN..=TEMP_C_MAX).contains(&self.temp_cap_c) {
            return Err(SearchMemoryError::TempOutOfRange {
                temp_cap_c: self.temp_cap_c,
            });
        }
        for &off in &self.committed_offsets {
            let chip_mhz = base_mhz + f64::from(off);
            if !(CPM_MIN_MHZ..=CPM_MAX_MHZ).contains(&chip_mhz) {
                return Err(SearchMemoryError::FrequencyOutOfEnvelope {
                    target_mhz: chip_mhz,
                });
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, SearchMemoryError> {
        self.validate()?;
        let mut out = Vec::with_capacity(SEARCH_MEMORY_LEN);
        out.extend_from_slice(&SEARCH_MEMORY_MAGIC);
        out.extend_from_slice(&SEARCH_MEMORY_VERSION.to_le_bytes());
        out.extend_from_slice(&self.base_mhz_x2.to_le_bytes());
        out.extend_from_slice(&self.rail_mv.to_le_bytes());
        out.extend_from_slice(&self.temp_cap_c.to_le_bytes());
        for off in self.committed_offsets {
            out.extend_from_slice(&off.to_le_bytes());
        }
        let crc = crc32_ieee(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        debug_assert_eq!(out.len(), SEARCH_MEMORY_LEN);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, SearchMemoryError> {
        if bytes.len() != SEARCH_MEMORY_LEN {
            return Err(SearchMemoryError::Truncated {
                needed: SEARCH_MEMORY_LEN,
                len: bytes.len(),
            });
        }
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&bytes[..8]);
        if magic != SEARCH_MEMORY_MAGIC {
            return Err(SearchMemoryError::BadMagic { magic });
        }
        let version = u16::from_le_bytes([bytes[8], bytes[9]]);
        if version != SEARCH_MEMORY_VERSION {
            return Err(SearchMemoryError::UnknownVersion { version });
        }
        let (body, crc_bytes) = bytes.split_at(SEARCH_MEMORY_LEN - 4);
        let stored = u32::from_le_bytes(crc_bytes.try_into().expect("4 crc bytes"));
        let computed = crc32_ieee(body);
        if stored != computed {
            return Err(SearchMemoryError::BadCrc { stored, computed });
        }
        let base_mhz_x2 = u16::from_le_bytes([bytes[10], bytes[11]]);
        let rail_mv = u16::from_le_bytes([bytes[12], bytes[13]]);
        let temp_cap_c = u16::from_le_bytes([bytes[14], bytes[15]]);
        let mut committed_offsets = [0i16; tna::NANO3S_CHIP_COUNT];
        for (i, slot) in committed_offsets.iter_mut().enumerate() {
            let off = 16 + i * 2;
            *slot = i16::from_le_bytes([bytes[off], bytes[off + 1]]);
        }
        let mem = Self {
            base_mhz_x2,
            rail_mv,
            temp_cap_c,
            committed_offsets,
        };
        mem.validate()?;
        Ok(mem)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A populated, valid state exercising every optional field.
    fn sample_state() -> TuningState {
        let mut s = TuningState {
            fan_pid: Some(FanPid {
                kp: 12,
                ki: 3,
                kd: 1,
            }),
            autotune: Autotune { enabled: true },
            ..TuningState::default()
        };
        s.fan.points = [
            FanCurvePoint {
                outlet_temp_c: 30,
                duty_percent: 0,
            },
            FanCurvePoint {
                outlet_temp_c: 40,
                duty_percent: 25,
            },
            FanCurvePoint {
                outlet_temp_c: 50,
                duty_percent: 50,
            },
            FanCurvePoint {
                outlet_temp_c: 60,
                duty_percent: 75,
            },
            FanCurvePoint {
                outlet_temp_c: 70,
                duty_percent: 90,
            },
            FanCurvePoint {
                outlet_temp_c: 0,
                duty_percent: 0,
            },
            FanCurvePoint {
                outlet_temp_c: 0,
                duty_percent: 0,
            },
            FanCurvePoint {
                outlet_temp_c: 0,
                duty_percent: 0,
            },
        ];
        s.fan.len = 5;
        s
    }

    #[test]
    fn round_trips_the_default_state() {
        let block = TuningState::default().encode().expect("default valid");
        assert_eq!(block.len(), TUNING_BLOCK_LEN);
        let back = TuningState::decode(&block).expect("decode");
        assert_eq!(back, TuningState::default());
    }

    #[test]
    fn round_trips_a_fully_populated_state() {
        let s = sample_state();
        let back = TuningState::decode(&s.encode().unwrap()).unwrap();
        assert_eq!(back, s);
    }

    #[test]
    fn the_default_carries_the_competitor_reference_values_with_citation() {
        // R2-01 disposition (a): their per-mode throttle defaults (80/85/90 °C),
        // the escalation-to-100 % shape, and the 0 % duty floor are carried as
        // competitor-shipped reference values (public-claim tier).
        assert_eq!(TuningState::default().throttle.temp_target_c, [80, 85, 90]);
        assert_eq!(TuningState::default().fan.escalation_duty_percent, 100);
        assert_eq!(
            TuningState::default().fan.baseline_duty_percent(u16::MAX),
            0,
            "empty curve keeps the 0 % floor"
        );
        // The PID block is NOT guessed (no gains published by the record).
        assert!(TuningState::default().fan_pid.is_none());
    }

    #[test]
    fn refuses_unknown_magic_and_version() {
        let mut block = TuningState::default().encode().unwrap();
        block[0] = b'X';
        assert!(matches!(
            TuningState::decode(&block),
            Err(TuningDecodeError::BadMagic { .. })
        ));
        let mut block = TuningState::default().encode().unwrap();
        block[8] = 2; // a future version
        assert!(matches!(
            TuningState::decode(&block),
            Err(TuningDecodeError::UnknownVersion { version: 2 })
        ));
    }

    #[test]
    fn refuses_every_truncation_and_any_crc_corruption() {
        let block = sample_state().encode().unwrap();
        for cut in 0..block.len() {
            assert!(
                TuningState::decode(&block[..cut]).is_err(),
                "prefix of {cut} bytes must not decode"
            );
        }
        for i in 0..block.len() {
            let mut corrupt = block.clone();
            corrupt[i] ^= 0x40;
            // A flip inside the CRC word itself also fails (stored != computed
            // or body mismatch) — either way: refuse.
            assert!(
                TuningState::decode(&corrupt).is_err(),
                "byte {i} corrupted must not decode"
            );
        }
    }

    #[test]
    fn refuses_structurally_invalid_state_on_both_sides() {
        // Duty over 100 %: refused at encode...
        let mut s = sample_state();
        s.fan.points[0].duty_percent = 101;
        assert!(matches!(
            s.encode(),
            Err(TuningError::DutyOutOfRange { value: 101, .. })
        ));
        // ...and (reached via a hand-built block, since encode refuses to
        // make one) at decode.
        let mut block = sample_state().encode().unwrap();
        let duty_off = 8 + 2 + 1 + 1 + 6 + 2; // first point's duty byte
        block[duty_off] = 255;
        let crc = crc32_ieee(&block[..block.len() - 4]);
        let at = block.len() - 4;
        block[at..].copy_from_slice(&crc.to_le_bytes());
        assert!(matches!(
            TuningState::decode(&block),
            Err(TuningDecodeError::Invalid(
                TuningError::DutyOutOfRange { .. }
            ))
        ));

        // Non-monotone curve: refused.
        let mut s = sample_state();
        s.fan.points[1].outlet_temp_c = s.fan.points[0].outlet_temp_c;
        assert!(matches!(
            s.encode(),
            Err(TuningError::CurveNotMonotone { .. })
        ));

        // Temp target beyond the sanity bound: refused.
        let mut s = sample_state();
        s.throttle.temp_target_c[2] = TEMP_C_MAX + 1;
        assert!(matches!(
            s.encode(),
            Err(TuningError::TempOutOfRange { .. })
        ));
    }

    #[test]
    fn baseline_duty_is_a_step_function_with_the_zero_floor() {
        let s = sample_state();
        assert_eq!(s.fan.baseline_duty_percent(20), 0, "below first point");
        assert_eq!(s.fan.baseline_duty_percent(30), 0);
        assert_eq!(
            s.fan.baseline_duty_percent(39),
            0,
            "still under the 40 °C point"
        );
        assert_eq!(
            s.fan.baseline_duty_percent(40),
            25,
            "the 40 °C point holds from 40"
        );
        assert_eq!(s.fan.baseline_duty_percent(55), 50);
        assert_eq!(s.fan.baseline_duty_percent(200), 90, "holds last point");
    }

    fn nominal_telemetry() -> ChainTelemetry {
        ChainTelemetry {
            chip_ghs: [500.0; tna::NANO3S_CHIP_COUNT],
            chip_temp_c: [65.0; tna::NANO3S_CHIP_COUNT],
            chip_vdd_mv: [305; tna::NANO3S_CHIP_COUNT],
            rail_mv: 3660,
        }
    }

    #[test]
    fn vf_transition_is_voltage_first_up_and_frequency_first_down() {
        // Raising V and F: voltage MUST precede frequency.
        let up = plan_vf_transition(3500, 3660, 340.0, 452.0).expect("up plan");
        assert!(up.voltage_first);
        assert_eq!(up.steps.len(), 2);
        assert!(matches!(up.steps[0], VfStep::SetVoltageMv(3660)));
        assert!(matches!(up.steps[1], VfStep::SetFrequencyMhz { mhz, .. } if (mhz - 452.0).abs() < 1e-6));

        // Lowering F and V: frequency MUST precede voltage.
        let down = plan_vf_transition(3660, 3500, 452.0, 340.0).expect("down plan");
        assert!(!down.voltage_first);
        assert_eq!(down.steps.len(), 2);
        assert!(matches!(down.steps[0], VfStep::SetFrequencyMhz { mhz, .. } if (mhz - 340.0).abs() < 1e-6));
        assert!(matches!(down.steps[1], VfStep::SetVoltageMv(3500)));

        // Out-of-450-row-CPM-envelope frequency fails closed.
        assert!(matches!(
            plan_vf_transition(3600, 3600, 340.0, 1500.0),
            Err(TunerPlanError::FrequencyOutOfEnvelope { .. })
        ));
    }

    #[test]
    fn chip_tuner_probes_one_chip_at_a_time_and_never_persists_unjudged_trials() {
        let mut tuner = ChipTuner::new(ChipTunerConfig::default());
        let base_tel = nominal_telemetry();
        let action = tuner.propose_next_step(&base_tel).expect("trial 0");
        assert!(matches!(
            action,
            TunerAction::ApplyTrial {
                chip: 0,
                trial_offset_mhz: 10,
                ..
            }
        ));
        // Second call before judging holds the single in-flight trial.
        assert_eq!(
            tuner.propose_next_step(&base_tel).unwrap(),
            TunerAction::HoldTrialPending { chip: 0 }
        );
        // Critical invariant: committed_offsets() and SearchMemory MUST NOT include unjudged trial!
        assert_eq!(tuner.committed_offsets()[0], 0);
        assert!((tuner.effective_mhz(0) - 350.0).abs() < 1e-6);
        let mem_during_trial = tuner.snapshot_search_memory();
        assert_eq!(mem_during_trial.committed_offsets, [0; tna::NANO3S_CHIP_COUNT]);

        // Passing telemetry commits chip 0's +10 MHz offset.
        let mut after_tel = base_tel;
        after_tel.chip_ghs[0] = 500.0 * (350.0 / 340.0); // scales cleanly
        let verdict = tuner.evaluate_trial(&after_tel).expect("evaluate");
        assert_eq!(
            verdict,
            TrialVerdict::Committed {
                chip: 0,
                offset_mhz: 10
            }
        );
        assert_eq!(tuner.committed_offsets()[0], 10);
        let mem_after = tuner.snapshot_search_memory();
        assert_eq!(mem_after.committed_offsets[0], 10);
        let encoded = mem_after.encode().expect("encode search memory");
        let decoded = SearchMemory::decode(&encoded).expect("decode search memory");
        assert_eq!(decoded, mem_after);
    }

    #[test]
    fn chip_tuner_enforces_droop_thermal_margin_board_and_total_guards() {
        // 1. <295 mV droop guard rejects trial and pins chip.
        let mut tuner = ChipTuner::new(ChipTunerConfig::default());
        let base_tel = nominal_telemetry();
        assert!(matches!(
            tuner.propose_next_step(&base_tel).unwrap(),
            TunerAction::ApplyTrial { chip: 0, .. }
        ));
        let mut droop_tel = base_tel;
        droop_tel.chip_ghs[0] = 515.0;
        droop_tel.chip_vdd_mv[7] = 294; // strictly < 295 mV on sibling chip 7
        assert!(matches!(
            tuner.evaluate_trial(&droop_tel).unwrap(),
            TrialVerdict::Rejected {
                chip: 0,
                rollback_offset_mhz: 0,
                reason: TrialRejectReason::VoltageDroop {
                    chip: 7,
                    vdd_mv: 294,
                    guard_mv: 295
                },
                ..
            }
        ));
        assert_eq!(tuner.committed_offsets()[0], 0);

        // 2. Pre-emptive (temp_cap - 3°C) backoff triggers at 82°C when cap = 85°C.
        let mut hot_tel = base_tel;
        hot_tel.chip_temp_c[3] = 82.0;
        assert!(matches!(
            tuner.propose_next_step(&hot_tel).unwrap(),
            TunerAction::Backoff {
                chip: 3,
                new_offset_mhz: -10,
                reason: TrialRejectReason::PreemptiveThermal { .. },
                ..
            }
        ));

        // 3. chip_margin (1.5%): flat hashrate on +10 MHz (+2.94% expected) fails margin.
        let mut tuner2 = ChipTuner::new(ChipTunerConfig::default());
        assert!(matches!(
            tuner2.propose_next_step(&base_tel).unwrap(),
            TunerAction::ApplyTrial { chip: 0, .. }
        ));
        assert!(matches!(
            tuner2.evaluate_trial(&base_tel).unwrap(),
            TrialVerdict::Rejected {
                reason: TrialRejectReason::ChipMargin { .. },
                ..
            }
        ));

        // 4. board_guard (1.0%): candidate scales well, but siblings drop >1.0%.
        let mut tuner3 = ChipTuner::new(ChipTunerConfig::default());
        assert!(matches!(
            tuner3.propose_next_step(&base_tel).unwrap(),
            TunerAction::ApplyTrial { chip: 0, .. }
        ));
        let mut sibling_drop = base_tel;
        sibling_drop.chip_ghs[0] = 520.0;
        for g in sibling_drop.chip_ghs.iter_mut().skip(1) {
            *g = 494.0; // -1.2% sibling drop > 1.0% board_guard
        }
        assert!(matches!(
            tuner3.evaluate_trial(&sibling_drop).unwrap(),
            TrialVerdict::Rejected {
                reason: TrialRejectReason::BoardGuard { .. },
                ..
            }
        ));

        // 5. total_guard (2.0%): verify custom loose board_guard lets total_guard catch >2% total drop.
        let cfg = ChipTunerConfig {
            board_guard_pct: 5.0,
            total_guard_pct: 2.0,
            ..ChipTunerConfig::default()
        };
        let mut tuner4 = ChipTuner::new(cfg);
        assert!(matches!(
            tuner4.propose_next_step(&base_tel).unwrap(),
            TunerAction::ApplyTrial { chip: 0, .. }
        ));
        let mut total_drop = base_tel;
        total_drop.chip_ghs[0] = 520.0;
        for g in total_drop.chip_ghs.iter_mut().skip(1) {
            *g = 485.0; // -3% on siblings -> total drops ~2.4% > 2.0% total_guard
        }
        assert!(matches!(
            tuner4.evaluate_trial(&total_drop).unwrap(),
            TrialVerdict::Rejected {
                reason: TrialRejectReason::TotalGuard { .. },
                ..
            }
        ));
    }

    #[test]
    fn search_memory_warm_boot_restore_and_crc_refusal() {
        let mut tuner = ChipTuner::new(ChipTunerConfig::default());
        let base_tel = nominal_telemetry();
        tuner.propose_next_step(&base_tel).unwrap();
        let mut good_tel = base_tel;
        good_tel.chip_ghs[0] = 500.0 * (350.0 / 340.0);
        tuner.evaluate_trial(&good_tel).unwrap();
        let saved = tuner.snapshot_search_memory().encode().unwrap();

        // Corrupt CRC -> fail closed.
        let mut bad = saved.clone();
        bad[SEARCH_MEMORY_LEN - 1] ^= 0x55;
        assert!(matches!(
            SearchMemory::decode(&bad),
            Err(SearchMemoryError::BadCrc { .. })
        ));

        // Warm-boot into fresh tuner restores committed_offsets with voltage-first ramp.
        let decoded = SearchMemory::decode(&saved).unwrap();
        let mut fresh = ChipTuner::new(ChipTunerConfig::default());
        let plan = fresh
            .restore_from_memory(&decoded, 3400, 234.0)
            .expect("warm boot restore");
        assert!(plan.voltage_first);
        assert_eq!(fresh.committed_offsets()[0], 10);
        assert!(fresh.active_trial().is_none());
    }

    #[test]
    fn propose_next_step_rolls_back_active_trial_chip_before_backoff_on_droop_or_thermal() {
        let mut tuner = ChipTuner::new(ChipTunerConfig::default());
        let base_tel = nominal_telemetry();

        // Commit +10 MHz on chip 0 so chip 0 is the highest committed chip.
        assert!(matches!(
            tuner.propose_next_step(&base_tel).unwrap(),
            TunerAction::ApplyTrial { chip: 0, .. }
        ));
        let mut good0 = base_tel;
        good0.chip_ghs[0] = 500.0 * (350.0 / 340.0);
        assert!(matches!(
            tuner.evaluate_trial(&good0).unwrap(),
            TrialVerdict::Committed {
                chip: 0,
                offset_mhz: 10
            }
        ));

        // Now start an active trial on chip 1 (+10 MHz).
        assert!(matches!(
            tuner.propose_next_step(&good0).unwrap(),
            TunerAction::ApplyTrial {
                chip: 1,
                trial_offset_mhz: 10,
                ..
            }
        ));
        assert!(tuner.active_trial().is_some());

        // Droop (<295 mV on chip 9) arrives while chip 1 has an unjudged trial.
        // Chip 1 MUST be rolled back first (never orphaned overclocked while backing off chip 0).
        let mut droop_tel = good0;
        droop_tel.chip_vdd_mv[9] = 290;
        match tuner.propose_next_step(&droop_tel).unwrap() {
            TunerAction::Backoff {
                chip,
                new_offset_mhz,
                plan,
                reason:
                    TrialRejectReason::VoltageDroop {
                        chip: 9,
                        vdd_mv: 290,
                        guard_mv: 295,
                    },
            } => {
                assert_eq!(chip, 1, "active trial chip must be rolled back first");
                assert_eq!(new_offset_mhz, 0);
                assert!(!plan.voltage_first, "rollback must be frequency-first");
            }
            other => panic!("expected trial rollback backoff, got {other:?}"),
        }
        assert!(tuner.active_trial().is_none());
        assert_eq!(tuner.committed_offsets()[1], 0);

        // If droop persists on the next tick, NOW highest committed chip (chip 0) steps down.
        assert!(matches!(
            tuner.propose_next_step(&droop_tel).unwrap(),
            TunerAction::Backoff {
                chip: 0,
                new_offset_mhz: 0,
                reason: TrialRejectReason::VoltageDroop { .. },
                ..
            }
        ));

        // Same invariant for pre-emptive thermal backoff while a trial is active on chip 2.
        let mut tuner2 = ChipTuner::new(ChipTunerConfig::default());
        assert!(matches!(
            tuner2.propose_next_step(&base_tel).unwrap(),
            TunerAction::ApplyTrial {
                chip: 0,
                trial_offset_mhz: 10,
                ..
            }
        ));
        let mut hot_tel = base_tel;
        hot_tel.chip_temp_c[5] = 83.0; // >= 82.0 threshold on sibling chip 5
        match tuner2.propose_next_step(&hot_tel).unwrap() {
            TunerAction::Backoff {
                chip,
                new_offset_mhz,
                plan,
                reason: TrialRejectReason::PreemptiveThermal { .. },
            } => {
                assert_eq!(chip, 0, "active trial chip must be rolled back before hot sibling");
                assert_eq!(new_offset_mhz, 0);
                assert!(!plan.voltage_first);
            }
            other => panic!("expected trial rollback on thermal, got {other:?}"),
        }
        assert!(tuner2.active_trial().is_none());
        assert_eq!(tuner2.committed_offsets()[0], 0);
        // Next tick with still-hot chip 5 backs off chip 5.
        assert!(matches!(
            tuner2.propose_next_step(&hot_tel).unwrap(),
            TunerAction::Backoff {
                chip: 5,
                new_offset_mhz: -10,
                reason: TrialRejectReason::PreemptiveThermal { .. },
                ..
            }
        ));
    }
}

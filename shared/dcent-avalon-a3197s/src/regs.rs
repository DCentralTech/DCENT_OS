// SPDX-License-Identifier: GPL-3.0-or-later
//
// A3197S register classes (PLAN-B §4 "Register classes"). One typed submodule
// per class; a `RegClass` discriminant; the indirect addr+data helper for the
// core/nonce config block; and the SAFETY-critical core-voltage encoding.
//
// EVERY register address is WITHHELD (B4) — the whole map is absent from the
// report. They are represented here as a single `RegMap` of `BenchConfirm`-gated
// addresses so that any attempt to address a register fails closed with B4 until
// the map is recovered (static-RE of the decrypted asic_miner + LA of stock
// config writes). Core-voltage encoding (B7) is single-source AND safety-
// critical AND write-only (no read-back), so it is gated even though the report
// asserts tentative numbers — we must never ship an unverified voltage.

use crate::bench_confirm::{BenchConfirm, BenchPending, B4, B7};

/// The eight A3197S register classes disclosed by the RE report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegClass {
    /// Enumeration / chain (wake magic, per-chip identity + enable).
    EnumChain,
    /// PLL (4 clock domains + stage/commit + lock status).
    Pll,
    /// Engine config (version-roll search space).
    EngineConfig,
    /// Core / nonce config (indirect addr+data; per-engine nonce-partition width).
    CoreNonce,
    /// Report-target (2-reg, 256-bit target MSW).
    ReportTarget,
    /// Efuse calibration (control/data handshake).
    EfuseCal,
    /// Telemetry (PVT die-temp + Vcore + ECC/work counters).
    Telemetry,
    /// Housekeeping.
    Housekeeping,
}

/// The (withheld) register-address map. All fields are `BenchConfirm<u16>` unset
/// under B4. (2026-08-29: widened u8 -> u16 — the adjudicated command-word layout
/// §A5 carries a 14-bit word-address register field, so 8-bit fields cannot
/// represent the real map.)
#[derive(Debug, Clone, Copy)]
pub struct RegMap {
    // enum/chain
    pub enum_wake_magic: u16,
    pub chip_identity: u16,
    pub chip_enable: u16,
    // pll (staging + commit + lock, one representative each)
    pub pll_stage: u16,
    pub pll_commit: u16,
    pub pll_lock_status: u16,
    // engine config (version-roll space)
    pub engine_version_roll: u16,
    // core / nonce config (indirect addr + data pair)
    pub core_nonce_addr: u16,
    pub core_nonce_data: u16,
    // report-target (2 registers holding the 256-bit target MSW)
    pub report_target_hi: u16,
    pub report_target_lo: u16,
    // efuse cal (control + data handshake pair)
    pub efuse_ctrl: u16,
    pub efuse_data: u16,
    // telemetry
    pub telemetry_temp: u16,
    pub telemetry_vcore: u16,
    // housekeeping
    pub housekeeping: u16,
    // the SET_JOB target register (work-frame write)
    pub job_frame: u16,
}

impl RegMap {
    /// A clearly-synthetic register map for host tests / capture replay. NOT the
    /// real addresses (those are B4, withheld) — just self-consistent, distinct,
    /// word-aligned values so the addressing machinery can be exercised.
    pub const fn synthetic_for_tests() -> Self {
        Self {
            enum_wake_magic: 0x000,
            chip_identity: 0x004,
            chip_enable: 0x008,
            pll_stage: 0x010,
            pll_commit: 0x014,
            pll_lock_status: 0x018,
            engine_version_roll: 0x020,
            core_nonce_addr: 0x030,
            core_nonce_data: 0x034,
            report_target_hi: 0x040,
            report_target_lo: 0x044,
            efuse_ctrl: 0x050,
            efuse_data: 0x054,
            telemetry_temp: 0x060,
            telemetry_vcore: 0x064,
            housekeeping: 0x070,
            job_frame: 0x074,
        }
    }
}

/// The whole register map, WITHHELD (B4). Resolving it fails closed until the
/// map is recovered.
pub const REG_MAP: BenchConfirm<RegMap> = BenchConfirm::unset(B4);

/// A resolved register address handle. Every accessor goes through here so an
/// unresolved map cannot be silently bypassed.
#[derive(Debug, Clone, Copy)]
pub struct Registers {
    map: RegMap,
}

impl Registers {
    /// Resolve the real (bench-confirmed) register map. Fails closed (B4) today.
    pub fn production() -> Result<Self, BenchPending> {
        Ok(Self {
            map: REG_MAP.get()?,
        })
    }

    /// TEST / CAPTURE-REPLAY ONLY — inject a captured or clearly-synthetic map.
    pub const fn from_map(map: RegMap) -> Self {
        Self { map }
    }

    /// TEST / CAPTURE-REPLAY ONLY — a synthetic map handle.
    pub const fn synthetic_for_tests() -> Self {
        Self {
            map: RegMap::synthetic_for_tests(),
        }
    }

    pub const fn map(&self) -> RegMap {
        self.map
    }
}

/// Indirect addr+data access for the core/nonce config block (per-engine
/// nonce-partition width lives behind this indirection). Returns the two writes
/// `(addr_reg=index, data_reg=value)` that a real access decomposes into. The
/// register numbers themselves come from the (withheld) `RegMap`.
pub fn indirect_write(regs: &Registers, index: u8, value: u32) -> [(u16, u32); 2] {
    [
        (regs.map.core_nonce_addr, index as u32),
        (regs.map.core_nonce_data, value),
    ]
}

// ── Report-target / on-chip difficulty (vardiff) ────────────────────────────

/// Pack a pool difficulty into the two report-target registers (the 256-bit
/// target MSW). The register numbers are withheld (B4); the *target math* is
/// standard and testable. Returns `(hi_reg, hi_word, lo_reg, lo_word)`.
///
/// The exact word packing (which 32-bit slice of the 256-bit target lands in
/// which register, and its byte-order) is part of the withheld map — so this
/// returns the two most-significant words of a difficulty-1 / difficulty scaled
/// target as a STRUCTURAL default and must be validated against a capture.
pub fn difficulty_to_report_target(
    regs: &Registers,
    pool_difficulty: f64,
) -> ((u16, u32), (u16, u32)) {
    // difficulty-1 target MSW is 0x0000_FFFF (Bitcoin's compact 0x1d00ffff).
    // Higher difficulty shrinks the target; we approximate the top 64 bits.
    let d = pool_difficulty.max(1.0);
    let top64 = ((0x0000_FFFFu64 << 32) as f64 / d) as u64;
    let hi = (top64 >> 32) as u32;
    let lo = (top64 & 0xFFFF_FFFF) as u32;
    (
        (regs.map.report_target_hi, hi),
        (regs.map.report_target_lo, lo),
    )
}

// ── Core-voltage encoding (B7, SAFETY-critical, write-only) ─────────────────

/// The (single-source, unverified) core-voltage encoding model: a signed step
/// offset from a base millivolt at a fixed mV/step. WRITE-ONLY on the chip, so
/// there is no read-back sanity — which is exactly why it must be DMM-verified
/// on the bench before it is ever trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoltageEncoding {
    pub base_mv: u16,
    pub mv_per_step: u16,
    pub min_mv: u16,
    pub max_mv: u16,
}

/// Core-voltage encoding — WITHHELD/unverified (B7). Even though the report
/// asserts base 3600 mV / 26 mV-per-step, it is single-source, write-only, and
/// safety-critical, so it is gated: a guessed voltage is never shipped.
pub const CORE_VOLTAGE_ENCODING: BenchConfirm<VoltageEncoding> = BenchConfirm::unset(B7);

/// Convert a target millivolt to the signed step code the voltage register
/// expects. Fails closed (B7) until the encoding is DMM-verified. Even with the
/// encoding present, out-of-range targets are refused.
pub fn encode_core_voltage_mv(target_mv: u16) -> Result<i16, VoltageError> {
    let enc = CORE_VOLTAGE_ENCODING.get()?;
    if target_mv < enc.min_mv || target_mv > enc.max_mv {
        return Err(VoltageError::OutOfRange {
            target_mv,
            min_mv: enc.min_mv,
            max_mv: enc.max_mv,
        });
    }
    let delta = target_mv as i32 - enc.base_mv as i32;
    let step = enc.mv_per_step.max(1) as i32;
    // Round to nearest step.
    let code = (delta + delta.signum() * (step / 2)) / step;
    Ok(code as i16)
}

/// Errors from voltage encoding (a gate error, or an out-of-envelope request).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VoltageError {
    #[error("{0}")]
    BenchPending(#[from] BenchPending),
    #[error("target {target_mv} mV outside safe envelope [{min_mv}, {max_mv}] mV")]
    OutOfRange {
        target_mv: u16,
        min_mv: u16,
        max_mv: u16,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_map_is_withheld_and_fails_closed() {
        let err = Registers::production().expect_err("map withheld");
        assert_eq!(err.id(), "B4");
    }

    #[test]
    fn core_voltage_is_gated_by_b7_safety() {
        // No guessed voltage encoding is baked in — using it fails closed.
        let err = encode_core_voltage_mv(3600).expect_err("B7 gated");
        match err {
            VoltageError::BenchPending(p) => assert_eq!(p.id(), "B7"),
            other => panic!("expected B7 BenchPending, got {other:?}"),
        }
    }

    #[test]
    fn indirect_write_uses_the_addr_data_pair_from_a_captured_map() {
        // Demonstrate the machinery with a clearly-synthetic map (capture-replay
        // seam) — production `Registers::production()` still fails closed.
        let regs = Registers::synthetic_for_tests();
        let writes = indirect_write(&regs, 3, 0xDEAD_BEEF);
        assert_eq!(writes[0], (0x030, 3));
        assert_eq!(writes[1], (0x034, 0xDEAD_BEEF));

        // Difficulty target math is standard and monotonic in difficulty.
        let (hi_easy, _) = difficulty_to_report_target(&regs, 1.0);
        let (hi_hard, _) = difficulty_to_report_target(&regs, 65536.0);
        assert_eq!(hi_easy.0, 0x40, "uses report_target_hi register");
        assert!(
            hi_hard.1 <= hi_easy.1,
            "higher difficulty -> smaller target"
        );
    }
}

// ── Named-register aliases on the tna-evidence pinned addresses ─────────────
//
// Plan PR-2 (NANO3S-UART3-BRINGUP §2.2/§4.1): the nano-mujina GPL reference
// (`rtos_core/include/asic_engine.h:49-130`) names nearly the whole address
// space our TNA RE pins. These aliases are CITATIONS ONLY — they point at the
// same `tna_evidence` constants the engine uses and change no behavior. Where
// the two maps disagree, the conflict is flagged here (plan §4.2) and stays a
// bench adjudication item; nothing here flips a BenchConfirm gate.

pub mod named {
    /// 0x000-0x01C: `VMASK_TABLE` — 8 engine slots at +4*i (per-engine
    /// version-roll masks; nano-mujina `asic_engine.h`). Our map:
    /// `tna_evidence::ENGINE_SETUP_DEFAULTS`.
    pub const REG_VMASK_TABLE: u16 = 0x000;

    /// 0x200: `REG_NONCE_UPDATE` (nano-mujina default 0x80000000 explains the
    /// "nonce-arm" value). Same address as our `tna_evidence::REG_NONCE_ARM`.
    pub const REG_NONCE_UPDATE: u16 = 0x200;

    /// 0x204: `ASIC_CFG` (nano-mujina).
    pub const REG_ASIC_CFG: u16 = 0x204;

    /// 0x208: `REG_TARGET_LO` per nano-mujina; `REG_TARGET_HI` per our TNA
    /// RE (`tna_evidence::REG_TARGET_HI`). OPEN CONFLICT (plan §4.2) — bench
    /// R5 writes a known target and observes share difficulty.
    pub const REG_TARGET_0X208_CONFLICT_LO_VS_HI: u16 = 0x208;

    /// 0x20C: the other target half — same open conflict as 0x208.
    pub const REG_TARGET_0X20C_CONFLICT_HI_VS_LO: u16 = 0x20C;

    /// 0x210/0x214: `TBASE/ROLLTIME` (nano-mujina `asic_engine.h`; plan §4.1
    /// fact table). Adopt-candidate 3 remainder (MUJINA-ADVERSARIAL-R2
    /// §5.1/§4.1): our map already pins these addresses in the 42-row
    /// static-init table (`tna_evidence::INIT_REGS`).
    pub const REG_TBASE: u16 = 0x210;
    pub const REG_ROLLTIME: u16 = 0x214;

    /// 0x218: `CG_EN` (nano-mujina; plan §4.1). Static-init row 0x218 in our
    /// map.
    pub const REG_CG_EN: u16 = 0x218;

    /// 0x21C: `SPD_SYNC_CFG` (nano-mujina; plan §4.1). Static-init row 0x21C
    /// in our map.
    pub const REG_SPD_SYNC_CFG: u16 = 0x21C;

    /// 0x238/0x23C: `CHKDROP/NONCE_CNT_MODE` (nano-mujina; plan §4.1).
    /// 0x238 is both a static-init row AND a top replay target in our map
    /// (52 mode-0 reads, `tna_evidence::REPLAY_TOP_REGS`).
    pub const REG_CHKDROP: u16 = 0x238;
    pub const REG_NONCE_CNT_MODE: u16 = 0x23C;

    /// 0x400: `SS_CTRL` — SmartSpeed control (nano-mujina).
    pub const REG_SS_CTRL: u16 = 0x400;

    /// 0x404-0x414: `SS_THRESH0..4` — SmartSpeed thresholds, NOT "chain
    /// calibration" (semantic correction adopted, plan §4.2). Same addresses
    /// as our `tna_evidence::CHAIN_CAL_DEFAULTS`.
    pub const REG_SS_THRESH0: u16 = 0x404;
    pub const REG_SS_THRESH1: u16 = 0x408;
    pub const REG_SS_THRESH2: u16 = 0x40C;
    pub const REG_SS_THRESH3: u16 = 0x410;
    pub const REG_SS_THRESH4: u16 = 0x414;

    /// 0x418: `PLL_TABLE_SEL` (nano-mujina).
    pub const REG_PLL_TABLE_SEL: u16 = 0x418;

    /// 0x420: `SS_CORE_DIST` (nano-mujina; a top replay target, 71 rows).
    pub const REG_SS_CORE_DIST: u16 = 0x420;

    /// 0x428/0x42C/0x430: `SS_LOG_TIMER/PASS/FAIL` (nano-mujina; replay
    /// targets, 48 rows each).
    pub const REG_SS_LOG_TIMER: u16 = 0x428;
    pub const REG_SS_LOG_PASS: u16 = 0x42C;
    pub const REG_SS_LOG_FAIL: u16 = 0x430;

    /// 0x444: `SS_LOG_RESET` — SmartSpeed log reset, NOT a "cal apply
    /// trigger" (semantic correction adopted). Our map:
    /// `tna_evidence::REG_CHAIN_CAL_APPLY` — the stock write (0x444 = 1
    /// before the chain-cal broadcast) is unchanged either way.
    pub const REG_SS_LOG_RESET: u16 = 0x444;

    /// 0x3000: `PLL_COMMON_CFG` (nano-mujina).
    pub const REG_PLL_COMMON_CFG: u16 = 0x3000;

    /// 0x303C: `PLL_COMMIT` per nano-mujina — an ADDITIONAL commit word
    /// besides our 0x3F00 handshake (`tna_evidence::REG_PLL_COMMIT`).
    /// Conflict-flagged, pending bench (plan §4.2).
    pub const REG_PLL_COMMIT_ALT: u16 = 0x303C;

    /// 0x3060: `DIVCNT_CTRL` (nano-mujina).
    pub const REG_DIVCNT_CTRL: u16 = 0x3060;

    /// 0x3400/0x3480: `EFUSE_CTRL/EFUSE_FIFO` (16-word FIFO read — the B9
    /// handshake target). READ/known-sequence only until B9 is
    /// bench-adjudicated (plan §5.2 never-write list).
    pub const REG_EFUSE_CTRL: u16 = 0x3400;
    pub const REG_EFUSE_FIFO: u16 = 0x3480;

    /// 0x3CA0/0x3CA4: `UART_STATUS/UART_ERR_BLOCK` — the 0x3CA4..0x3CBC
    /// range is a 7-word W1C burst; the replay's 120 writes to 0x3CA4 are
    /// UART error clears, NOT "PLL slew" (semantic correction adopted).
    /// Same addresses as our `tna_evidence::REG_PLL_SLEW`.
    pub const REG_UART_STATUS: u16 = 0x3CA0;
    pub const REG_UART_ERR_BLOCK: u16 = 0x3CA4;

    /// 0x3F00/0x3F04/0x3F08: `RI_WRITE_EN/RI_ENABLE/CORE_RST` per
    /// nano-mujina; commit/status/handshake per our TNA RE. The write
    /// SEQUENCE (0x3F00 commit-then-clear, init rows 37/39) is
    /// stock-verbatim either way — conflict-flagged, pending bench.
    pub const REG_RI_WRITE_EN: u16 = 0x3F00;
    pub const REG_RI_ENABLE: u16 = 0x3F04;
    pub const REG_CORE_RST: u16 = 0x3F08;
}

#[cfg(test)]
mod named_tests {
    use super::named;
    use crate::tna_evidence as tna;

    /// The aliases point at exactly the tna-evidence pinned addresses — they
    /// are citations, not a second map.
    #[test]
    fn named_aliases_agree_with_the_tna_evidence_addresses() {
        assert_eq!(named::REG_NONCE_UPDATE, tna::REG_NONCE_ARM);
        assert_eq!(named::REG_SS_LOG_RESET, tna::REG_CHAIN_CAL_APPLY);
        assert_eq!(named::REG_SS_THRESH0, tna::CHAIN_CAL_DEFAULTS[0].0);
        assert_eq!(named::REG_SS_THRESH4, tna::CHAIN_CAL_DEFAULTS[4].0);
        assert_eq!(named::REG_UART_ERR_BLOCK, tna::REG_PLL_SLEW[1]);
        assert_eq!(named::REG_RI_WRITE_EN, tna::REG_PLL_COMMIT);
        assert_eq!(named::REG_RI_ENABLE, tna::REG_PLL_STATUS);
        assert_eq!(named::REG_CORE_RST, tna::REG_PLL_HANDSHAKE);
        assert_eq!(
            named::REG_TARGET_0X208_CONFLICT_LO_VS_HI,
            tna::REG_TARGET_HI
        );
        assert_eq!(
            named::REG_TARGET_0X20C_CONFLICT_HI_VS_LO,
            tna::REG_TARGET_LO
        );
        assert_eq!(named::REG_PLL_COMMIT_ALT, 0x303C);
        // The static-init table seeds the PLL domains via the same plane the
        // engine's ShiftedHigh16 hypothesis mirrors.
        assert!(tna::INIT_REGS.contains(&(0x300C, 0x4302_0000)));
    }

    /// Adopt-candidate 3 remainder (MUJINA-ADVERSARIAL-R2 §5.1 → plan §4.1
    /// fact table): the six 0x2xx-plane names the first EXTEND pass missed
    /// (`TBASE/ROLLTIME/CG_EN/SPD_SYNC_CFG/CHKDROP/NONCE_CNT_MODE`) are
    /// citations onto addresses our own map already pins.
    #[test]
    fn the_2xx_plane_aliases_cite_pinned_tna_addresses() {
        let init_addrs: Vec<u16> = tna::INIT_REGS.iter().map(|&(a, _)| a).collect();
        for a in [
            named::REG_TBASE,
            named::REG_ROLLTIME,
            named::REG_CG_EN,
            named::REG_SPD_SYNC_CFG,
            named::REG_CHKDROP,
            named::REG_NONCE_CNT_MODE,
        ] {
            assert!(
                init_addrs.contains(&a),
                "alias 0x{a:X} must cite a static-init row"
            );
        }
        // 0x238 is additionally a characterized replay target (52 mode-0
        // reads) — the alias cites a two-source address.
        assert!(tna::REPLAY_TOP_REGS.contains(&(named::REG_CHKDROP, 52)));
        // And the values the static-init table carries at the aliased rows are
        // the stock-verbatim ones (REG_TBASE row below), not invented.
        assert!(tna::INIT_REGS.contains(&(named::REG_TBASE, 0x0000_0000)));
        assert!(tna::INIT_REGS.contains(&(named::REG_ROLLTIME, 0x4E20_0000)));
    }
}

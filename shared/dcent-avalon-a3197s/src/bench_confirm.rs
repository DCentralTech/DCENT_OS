// SPDX-License-Identifier: GPL-3.0-or-later
//
// BENCH_CONFIRM — the load-bearing honesty primitive for the A3197S native driver.
//
// The TNA A3197S reverse-engineering report (PLAN-B primary intel) gives us the
// entire protocol SHAPE but "intentionally withholds the reproducible low-level
// reverse-engineering specifics" — the CRC-8 polynomial is blanked, register
// addresses are absent, and the two decisive byte-orders are withheld. Several
// other facts are single-source `[R]` (unverified) and SAFETY-critical (core
// voltage, the Avalon Q mains hard-kill).
//
// This turns the native driver from a *discovery* problem into a *capture*
// problem. Until each withheld value is recovered on the bench (logic-analyzer
// capture and/or decrypted-blob RE) AND proven by pool-accepted shares, it MUST
// NOT be baked in as if it were real. Encoding a guessed baud / voltage / PLL /
// byte-order would silently strand engines, hash the wrong header, brick the
// bus, or (voltage / hard-kill) create a safety hazard.
//
// A `BenchConfirm<T>` is therefore a value that is `unset` until confirmed. Any
// production code path that tries to `get()` an unset value receives a loud
// `BenchPending` error carrying the risk id (e.g. B1), severity gate, and the
// exact bench procedure. The whole driver fails closed on unverified
// chip-facing values rather than mining garbage.
//
// The 17 rows below are the PLAN-B §5 "BENCH-CONFIRM-FIRST" table, verbatim.

use core::fmt;

/// Severity gate for a withheld value — mirrors the PLAN-B §5 "Gate" column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    /// Blocks any useful hashrate / correctness; or a safety hazard.
    Critical,
    /// Blocks the frame path or is safety-significant.
    High,
    /// Degrades yield / stability; not a hard blocker.
    Medium,
    /// Nice-to-have / cosmetic / low blast radius.
    Low,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Severity::Critical => "CRITICAL",
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
        };
        f.write_str(s)
    }
}

/// Immutable metadata for one BENCH-CONFIRM table row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BenchMeta {
    /// Risk id from the PLAN-B table, e.g. `"B1"`.
    pub id: &'static str,
    /// What the value is + why it matters (the risk).
    pub what: &'static str,
    /// Severity gate.
    pub gate: Severity,
    /// How to confirm it on the bench.
    pub how: &'static str,
}

/// A value withheld / unverified by the RE report. `unset` until bench-recovered.
///
/// Constructing a `confirmed` value is only legitimate once the value has been
/// captured on the bench AND proven by pool-accepted shares. Do NOT flip one of
/// these to `confirmed(...)` with a guessed value to "make it compile" — that is
/// exactly the failure mode this type exists to prevent.
#[derive(Debug, Clone, Copy)]
pub struct BenchConfirm<T> {
    meta: BenchMeta,
    value: Option<T>,
}

impl<T: Copy> BenchConfirm<T> {
    /// A withheld value. Any `get()` fails loudly until it is bench-confirmed.
    pub const fn unset(meta: BenchMeta) -> Self {
        Self { meta, value: None }
    }

    /// A value that has been captured on the bench AND proven by accepted shares.
    /// (Currently unused for every chip-facing value — see the module docs.)
    pub const fn confirmed(meta: BenchMeta, value: T) -> Self {
        Self {
            meta,
            value: Some(value),
        }
    }

    /// The table metadata (id / what / gate / how).
    pub const fn meta(&self) -> BenchMeta {
        self.meta
    }

    /// Whether this value has been bench-confirmed.
    pub const fn is_set(&self) -> bool {
        self.value.is_some()
    }

    /// Resolve the value, or fail loudly with a `BenchPending` carrying the risk
    /// id. This is the fail-closed gate: production code MUST propagate the error.
    pub fn get(&self) -> Result<T, BenchPending> {
        match self.value {
            Some(v) => Ok(v),
            None => Err(BenchPending { meta: self.meta }),
        }
    }
}

/// Error returned when an unset BENCH_CONFIRM value is used. Prints loudly with
/// the risk id, severity, description, and bench procedure so it can never be
/// mistaken for a normal runtime error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BenchPending {
    pub meta: BenchMeta,
}

impl BenchPending {
    /// The risk id, e.g. `"B1"`.
    pub const fn id(&self) -> &'static str {
        self.meta.id
    }
    pub const fn gate(&self) -> Severity {
        self.meta.gate
    }
}

impl fmt::Display for BenchPending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "BENCH_CONFIRM PENDING [{} / {}]: {} — bench-recover before use, then prove by \
             pool-accepted shares (PLAN-B §5 BENCH-CONFIRM table). How: {}",
            self.meta.id, self.meta.gate, self.meta.what, self.meta.how
        )
    }
}

impl std::error::Error for BenchPending {}

// ── The 17-row PLAN-B §5 BENCH-CONFIRM-FIRST table ──────────────────────────
// Each row is a `BenchMeta`; the typed `BenchConfirm<T>` placeholders in the
// frame / work / regs / bringup / bus / platform modules reference these so the
// loud error message always carries the correct risk id.

pub const B1: BenchMeta = BenchMeta {
    id: "B1",
    what: "chip-identity word byte-order (-> engine nonce-slicing); wrong order silently strands \
           most engines -> a few % of rate at every frequency (single most expensive bug class)",
    gate: Severity::Critical,
    how: "LA-capture stock work frames per chip; diff engine nonce distribution",
};

pub const B2: BenchMeta = BenchMeta {
    id: "B2",
    what: "header word byte-order (chip byte-swaps to canonical SHA-256 internally); wrong order \
           -> chip hashes the wrong header -> 0 valid shares",
    gate: Severity::Critical,
    how: "LA-capture stock SET_JOB -> compare to a known block header",
};

pub const B3: BenchMeta = BenchMeta {
    id: "B3",
    what: "CRC-8 polynomial (+ init/reflect/xor) — BLANKED in report; every header and every \
           32-bit payload word is CRC-8'd, wrong poly -> chip rejects all frames",
    gate: Severity::High,
    how: "Brute-force 256 polys x params against captured frames (offline)",
};

pub const B4: BenchMeta = BenchMeta {
    id: "B4",
    what: "register addresses (all 8 classes) + broadcast sentinel — WITHHELD; nothing is \
           addressable without them",
    gate: Severity::High,
    how: "Static-RE decrypted asic_miner; corroborate with LA of stock config writes",
};

pub const B5: BenchMeta = BenchMeta {
    id: "B5",
    what: "the 5 preamble bytes — WITHHELD (structure only); frame delimiter, wrong -> desync",
    gate: Severity::High,
    how: "LA capture (first 5 bytes of every frame)",
};

pub const B6: BenchMeta = BenchMeta {
    id: "B6",
    what: "partition-mask 'real work' constant — WITHHELD; selects real-work mode, wrong -> \
           no/garbage work",
    gate: Severity::High,
    how: "LA capture of a stock work frame",
};

pub const B7: BenchMeta = BenchMeta {
    id: "B7",
    what: "core-voltage encoding (signed offset, base 3600 mV, 26 mV/step, WRITE-ONLY) — \
           single-source [R]; voltage is a SAFETY parameter and the reg has no read-back",
    gate: Severity::High,
    how: "Bench: sweep small steps, measure the rail with DMM/INA226 before trusting; never \
          ship unverified. HAZARD HYPOTHESIS (2026-08-29 adjudication §A13): a rail set \
          exactly AT the 3600 mV base was reported by a third-party implementation to \
          trigger a core-domain collapse — the DMM sweep MUST probe just below / at / \
          just above the base and treat any instability there as an immediate stop \
          condition, not a data point to average",
};

pub const B8: BenchMeta = BenchMeta {
    id: "B8",
    what: "frequency envelope — CONFLICTING sources (API 100-600 default 300; report 'to 300 MHz+'; \
           mm_miner.h ladder 525..1195); over-clock without a proven envelope risks instability/thermal",
    gate: Severity::Medium,
    how: "Bench freq sweep + wattmeter + accepted-share stability",
};

pub const B9: BenchMeta = BenchMeta {
    id: "B9",
    what: "efuse-cal handshake sequence — WITHHELD; skipping cal -> unstable clocks / low yield",
    gate: Severity::Medium,
    how: "Static-RE the blob + LA of the boot cal reads",
};

pub const B10: BenchMeta = BenchMeta {
    id: "B10",
    what: "baud divisors + baud-change command — single-source [R] (24/5 vs 25/5 asserted); wrong \
           -> bus desync at the speed change",
    gate: Severity::Medium,
    how: "LA-capture the negotiated speed change",
};

pub const B11: BenchMeta = BenchMeta {
    id: "B11",
    what:
        "I2C map (INA226@0x40, HUSB238A@0x42, DC-DC@0x48, EEPROM@0x50 on i2c-2/3) — single-source \
           [R]; HAL power/telemetry correctness (HAL-owned, not the chip bus)",
    gate: Severity::Low,
    how: "i2cdetect / i2cdump on a jailbroken lab unit",
};

pub const B12: BenchMeta = BenchMeta {
    id: "B12",
    what: "IPC model on live stock — mm_pkg/msgq (open repo) vs rings+port201 (TNA on 25061101); \
           determines the host<->RT transport we build",
    gate: Severity::Medium,
    how: "Inspect a running 25061101-class unit (shm/msgq) before committing",
};

pub const B13: BenchMeta = BenchMeta {
    id: "B13",
    what:
        "Nano 3 vs 3S part # — 3S = 12x A3197S [R]; Nano 3 = 10x A3198 (unconfirmed); Mini 3 TBD; \
           drives model routing / chip count",
    gate: Severity::Low,
    how: "Teardown photos (FCC 2BGFRANANO) + enum read-back",
};

pub const B14: BenchMeta = BenchMeta {
    id: "B14",
    what: "Avalon Q chain-reset line (differs from Nano) — WITHHELD; identifying it = \
           software-reliable 160/160 enum vs power-cycle-only",
    gate: Severity::High,
    how: "Static-RE Q stock RT firmware + LA",
};

pub const B15: BenchMeta = BenchMeta {
    id: "B15",
    what:
        "Avalon Q PSU4100-G3 I2C command set — rail on/off HARD-KILL reg, string-voltage setpoint, \
           overload ceiling; the hard-kill IS the Q's thermal-safety action, must be exactly right",
    gate: Severity::High,
    how: "LA the stock PSU control bus; bench-verify de-energise",
};

pub const B16: BenchMeta = BenchMeta {
    id: "B16",
    what:
        "Avalon Q aux-MCU handshakes + fan-controller PWM-init-before-RPM sequence — WITHHELD; no \
           fan RPM / board-thermal without it",
    gate: Severity::Medium,
    how: "LA the stock I2C init on the two MCUs",
};

pub const B17: BenchMeta = BenchMeta {
    id: "B17",
    what: "RT-core mining-app load mechanism (how a non-stock app loads without the OTP-AES key) — \
           UNKNOWN (not in report); decides whether the native Path B is even loadable as TNA does it",
    gate: Severity::High,
    how: "RE the RT-OS image / boot handoff; test on the bench",
};

/// The full 17-row BENCH-CONFIRM table, for reporting / auditing / self-tests.
pub const REGISTRY: [BenchMeta; 17] = [
    B1, B2, B3, B4, B5, B6, B7, B8, B9, B10, B11, B12, B13, B14, B15, B16, B17,
];

/// Additional §4 nonce-report withheld structure (batch frame layout +
/// rolled-time/version field packing). Unnumbered in the §5 table but withheld
/// per §4, so it gets its own loud placeholder gate rather than a silent guess.
pub const NONCE_BATCH: BenchMeta = BenchMeta {
    id: "B-NB",
    what: "nonce-report batch frame layout + rolled ntime/version field packing — WITHHELD (§4); \
           must reconstruct rolled ntime+version BEFORE share verify (the key correctness fix)",
    gate: Severity::High,
    how: "LA-capture the stock nonce report channel; correlate with submitted shares",
};

/// Additional §4 PLL bring-up withheld structure (MHz -> divider/multiplier
/// encoding + lock-poll timing). B8 covers the frequency ENVELOPE; this covers
/// the ENCODING itself, which is separately withheld.
pub const PLL_ENCODING: BenchMeta = BenchMeta {
    id: "B-PLL",
    what: "PLL register encoding (MHz -> divider/multiplier) + lock-poll timing — WITHHELD (§4); \
           4 clock domains, staging -> commit, lock-status poll",
    gate: Severity::Medium,
    how: "Static-RE the decrypted asic_miner; corroborate with LA of stock PLL writes",
};

/// Chain-enumeration procedure + reply layout (2026-08-29: promoted from a B10
/// mis-gate to its own row). The adjudicated procedure SHAPE is fully specified
/// — a broadcast reset-class write, a settle delay, a one-word chip-count read,
/// then per-chip identity verify — but every VALUE (settle timing, the count /
/// identity register addresses and their word layouts) stays capture-gated.
pub const ENUMERATION: BenchMeta = BenchMeta {
    id: "B-ENUM",
    what: "enumeration procedure + reply word layout — broadcast reset-class write, settle \
           delay, chip-count read, per-chip identity verify; wrong layout -> wrong chip \
           count / stranded engines",
    gate: Severity::High,
    how: "LA-capture stock enumeration at power-on; verify the chip-count word and the \
          per-chip identity read-back on our unit before trusting either",
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_is_exactly_the_17_table_rows() {
        assert_eq!(REGISTRY.len(), 17, "PLAN-B §5 table has 17 rows");
    }

    #[test]
    fn every_risk_id_is_unique_and_well_formed() {
        for (i, m) in REGISTRY.iter().enumerate() {
            assert_eq!(m.id, format!("B{}", i + 1), "rows must be B1..B17 in order");
            assert!(!m.what.is_empty());
            assert!(!m.how.is_empty());
        }
    }

    #[test]
    fn unset_get_fails_loudly_with_the_risk_id() {
        let bc: BenchConfirm<u8> = BenchConfirm::unset(B1);
        let err = bc.get().expect_err("unset must fail closed");
        let msg = err.to_string();
        assert!(msg.contains("BENCH_CONFIRM PENDING"));
        assert!(msg.contains("B1"));
        assert!(msg.contains("CRITICAL"));
        assert!(msg.contains("engine nonce-slicing"));
    }

    #[test]
    fn confirmed_get_returns_the_value() {
        let bc: BenchConfirm<u8> = BenchConfirm::confirmed(B5, 0xA5);
        assert_eq!(bc.get().unwrap(), 0xA5);
        assert!(bc.is_set());
    }

    #[test]
    fn the_two_critical_byte_orders_are_flagged_critical() {
        assert_eq!(B1.gate, Severity::Critical);
        assert_eq!(B2.gate, Severity::Critical);
    }
}

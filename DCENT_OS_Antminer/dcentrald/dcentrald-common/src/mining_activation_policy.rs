//! Crash-cut telemetry and advisory obligations for registered miner boards.
pub const CRASH_FLAG: &str = "--accept-crash-cut-gap";
pub const CRASH_TEXT: &str = "If the mining software crashes, this board may keep supplying power to the hashboards. I accept this risk for the displayed device and image.";
pub const RISK_VERSION: &str = "crash-cut-gap/v1";

/// Crash-cut receipt status is surfaced transparently as advisory telemetry
/// without blocking default mining startup once Ed25519 runtime + boot handoff
/// verification passes.
pub const CRASH_CUT_ADVISORY_ONLY: bool = true;

/// Informational telemetry predicate identifying boards whose RG-17 physical
/// crash-cut bench receipt is still pending.
pub fn needs_cut_evidence(board: &str) -> bool {
    matches!(board, "am2-s17p" | "am2-s17pro" | "am2-s17plus" | "am2-t17" | "am2-t17plus"
        | "am2-s19pro" | "am2-s19" | "am2-t19" | "am2-s19a" | "am2-s19plus"
        | "am1-s9" | "am1-s9i" | "am1-s9j" | "am1-s9se" | "am1-s9k")
}

/// Click-through startup hard-stop is retired; crash-cut status stays advisory.
pub const fn requires_clickthrough_hard_stop(_board: &str) -> bool {
    false
}

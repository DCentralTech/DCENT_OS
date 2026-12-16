use super::*;
use crate::runtime::safety_watchdog::is_watchdog_reset_pending;

#[test]
fn b2_reset_disposition_preserves_both_the_closeout_and_worker_errors() {
    for cause in ["source is not observed low", "temperature reached cutoff", "ASIC FIFO read failure"] {
        let worker = anyhow!(cause).context("BM1396 actual ASIC worker");
        let error = reset_pending_after_work("watchdog disarm timed out", Err(worker));
        assert!(is_watchdog_reset_pending(&error));
        let reason = error.to_string();
        assert!(reason.contains("watchdog disarm timed out"));
        assert!(reason.contains("BM1396 actual ASIC worker"));
        assert!(reason.contains(cause));
    }

    let closeout_only = reset_pending_after_work("terminal OFF unproved", Ok(()));
    assert!(is_watchdog_reset_pending(&closeout_only));
    assert!(closeout_only.to_string().contains("terminal OFF unproved"));
    assert!(!closeout_only.to_string().contains("Initiating BM1396 fault"));
}

// SPDX-License-Identifier: GPL-3.0-or-later
//! Both original owners must preserve transient Full, then independently time
//! out a stalled router even when status messages win every scheduler turn.
const S17: &str = include_str!("../src/s17_native_runtime.rs");
const BM1398: &str = include_str!("../src/s19_bm1398_native_mining.rs");

#[test]
fn native_router_stall_bounds_share_and_template_handoffs() {
    let wire = include_str!("../src/s17_wire.rs");
    // Release base treats a transient Full as fatal. Integration retains the
    // share, but never wakes a terminal branch if the router remains stuck.
    assert!(wire.contains("Err(TrySendError::Full(share)) => return Ok(Some(share))"));
    assert!(BM1398.contains("TrySendError::Full(share)"));
    for (owner, budget, handoff) in [
        (S17, "60", "awaiting_template"),
        (BM1398, "BM1398_TICKET_UNIT_FATAL_S", "work_handoff_pending"),
    ] {
        let mining = owner
            .split_once("async fn mining_loop(")
            .unwrap()
            .1
            .split_once("\n}")
            .unwrap()
            .0;
        let code: String = mining
            .lines()
            .map(str::trim)
            .filter(|s| !s.starts_with("//"))
            .collect::<String>()
            .split_whitespace()
            .collect();
        assert!(code.contains(&format!("RouterStall::new(Duration::from_secs({budget}))")));
        assert!(code.contains(&format!(
            "stall.observe(pending_share.is_some(),{handoff},tokio::time::Instant::now()"
        )));
        assert!(code.contains("tokio::select!{biased;_=stall.expired()=>bail!("));
        assert!(code.contains("share_tx.reserve(),ifpending_share.is_some()=>"));
    }
}

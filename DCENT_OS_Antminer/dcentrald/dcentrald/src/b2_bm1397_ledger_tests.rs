//! R05 integration coverage for delayed nonce returns across actual FIFO slot reuse.
use super::{
    display_hash_meets_target, genesis_header80, genesis_work, rx_words, BlockHeader, ReplayChain,
    WorkLedger, DIFF1_TARGET, GENESIS_DISPLAY, GENESIS_NONCE, GENESIS_NTIME,
};

#[test]
fn b2_bm1397_delayed_returns_across_full_host_slot_reuse() {
    let mut ledger = WorkLedger::new();
    let mut chain = ReplayChain::default();
    let original = genesis_work();
    let raw = rx_words(GENESIS_NONCE, 0, 0);

    for slot in 0..16_384 {
        assert_eq!(ledger.next, slot);
        assert!(ledger.dispatch(&mut chain, original.clone()).unwrap());
    }
    assert_eq!(chain.writes.len(), 16_384);
    assert_eq!(chain.writes.last().unwrap()[0], 0xfffc);
    assert_eq!(ledger.next, 0);
    let share = ledger
        .validate(raw, "r05")
        .unwrap()
        .expect("slot 0 is still live");
    assert_eq!(share.job_id, original.job_id);

    let mut header = genesis_header80();
    header[76..80].copy_from_slice(&GENESIS_NONCE.to_le_bytes());
    assert_eq!(
        BlockHeader::from_wire(&header).unwrap().display_hash(),
        GENESIS_DISPLAY
    );
    let mut replacement = original.clone();
    replacement.ntime = GENESIS_NTIME + 1;
    replacement.job_id = "new-slot-zero".into();
    header[68..72].copy_from_slice(&replacement.ntime.to_le_bytes());
    let hash = BlockHeader::from_wire(&header).unwrap().display_hash();
    assert!(!display_hash_meets_target(&hash, &DIFF1_TARGET));

    // Move the old reply through the *reused* work ID. Its header fails the
    // pool target and therefore the tighter ticket target as well.
    assert!(ledger.dispatch(&mut chain, replacement).unwrap());
    assert_eq!(chain.writes.last().unwrap()[0], 0);
    assert!(ledger.validate(raw, "r05").unwrap().is_none());
    assert_eq!(ledger.valid_tickets(), 1);

    let adjacent = rx_words(GENESIS_NONCE, 2, 0);
    assert!(ledger.validate(adjacent, "r05").unwrap().is_some());
    ledger.invalidate();
    assert!(ledger
        .validate(rx_words(GENESIS_NONCE, 3, 0), "r05")
        .unwrap()
        .is_none());
    assert_eq!(ledger.valid_tickets(), 2);
}

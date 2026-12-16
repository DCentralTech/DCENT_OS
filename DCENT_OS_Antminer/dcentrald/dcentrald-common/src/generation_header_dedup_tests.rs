use super::*;

#[test]
fn effective_versions_keep_all_32_bits_and_exact_repeats_are_duplicates() {
    let mut engine = SerialMiningEngineBookkeeping::serial_mining(24);
    let ticket = engine.take_dispatch();
    for version in [0x2000_2000, 0x2000_4000, 0x3000_2000, 0x0000_2000] {
        assert!(engine.admit_share_header_version(ticket.generation, 0x1234_5678, version));
        assert!(!engine.admit_share_header_version(ticket.generation, 0x1234_5678, version));
    }
    assert_eq!(engine.seen.len(), 4);
}

#[test]
fn header_versions_and_legacy_midstates_have_separate_identity_domains() {
    let mut engine = SerialMiningEngineBookkeeping::serial_mining(24);
    assert!(engine.admit_share(0, 7, 1));
    assert!(engine.admit_share_header_version(0, 7, 1));
    assert!(!engine.admit_share(0, 7, 1));
    assert!(!engine.admit_share_header_version(0, 7, 1));
    assert!(engine.seen.contains(0, 7, 1));
    assert!(engine.admit_share(0, 7, 2));
    assert_eq!(engine.seen.len(), 3);
}

#[test]
fn header_admission_retains_recent_generations_and_prunes_only_old_ones() {
    let mut seen = GenerationSeenShareSet::new(2, 2);
    assert!(seen.insert_header_version(0, 9, 0x2000_2000, 0));
    assert!(seen.insert_header_version(4, 9, 0x2000_2000, 4));
    assert!(seen.insert_header_version(5, 9, 0x2000_2000, 5));
    assert_eq!(seen.len(), 2);
    assert!(!seen.insert_header_version(4, 9, 0x2000_2000, 5));
    // The historical policy may re-admit a key only after its old generation
    // has left the retain window. Header admission uses that same policy.
    assert!(seen.insert_header_version(0, 9, 0x2000_2000, 5));
    assert_eq!(seen.len(), 2);
    assert!(seen.insert_header_version(5, 10, 0x2000_2000, 5));
    assert!(!seen.insert_header_version(5, 10, 0x2000_2000, 5));
}

#[test]
fn clean_jobs_clears_header_and_legacy_domains_without_resetting_dispatch() {
    let mut engine = SerialMiningEngineBookkeeping::serial_mining(24);
    engine.take_dispatch();
    assert!(engine.admit_share_header_version(0, 1, 0x2000_2000));
    assert!(engine.admit_share(0, 1, 3));
    engine.on_clean_jobs();
    assert!(engine.seen.is_empty());
    assert_eq!(engine.dispatch_generation(), 1);
    assert!(engine.admit_share_header_version(0, 1, 0x2000_2000));
    assert!(engine.admit_share(0, 1, 3));
}

#[test]
fn legacy_midstate_api_keeps_nonce_generation_and_slot_discrimination() {
    let mut engine = SerialMiningEngineBookkeeping::work_dispatcher();
    assert!(engine.admit_share(1, 2, 3));
    assert!(!engine.admit_share(1, 2, 3));
    assert!(engine.admit_share(1, 2, 4));
    assert!(engine.admit_share(1, 3, 3));
    assert!(engine.admit_share(2, 2, 3));
    assert_eq!(engine.seen.len(), 4);
}

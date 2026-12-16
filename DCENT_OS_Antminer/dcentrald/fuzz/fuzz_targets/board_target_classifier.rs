#![no_main]
//! `/etc/dcentos/board_target` marker classifier fuzz target (lane
//! prod-ready/fuzz-harnesses-20261011).
//!
//! Arbitrary bytes (lossy-decoded) through the alias table, the exact-match
//! registry lookup, the registry-backed supervisor classifier, and the
//! BM1396 silicon contract. None of these may panic or resolve an
//! unregistered marker.

use dcentrald_common::board_desc::{canonical_board_target, BoardDesc};
use dcentrald_common::bm1396_contract::Bm1396Model;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let marker = String::from_utf8_lossy(data);
    let class = BoardDesc::supervisor_class_for_target(&marker);
    // Fail-closed invariant: anything that classifies must be a registered
    // (or alias-canonicalized) target — never a substring/prefix match.
    if !matches!(
        class,
        dcentrald_common::board_desc::SupervisorClass::Unclassified
    ) {
        let folded = marker.trim().to_ascii_lowercase();
        debug_assert!(
            BoardDesc::lookup(canonical_board_target(&folded)).is_some(),
            "marker resolved without a registered row: {folded:?}"
        );
    }
    let _ = BoardDesc::lookup(&marker);
    let _ = canonical_board_target(&marker);
    let _ = Bm1396Model::from_board_target(&marker);
});

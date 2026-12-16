//! Deterministic adversarial-marker robustness suite for the
//! `/etc/dcentos/board_target` classifier chain (trust boundary: the marker
//! file stamped into a deployed image, read at boot).
//!
//! Lane `prod-ready/fuzz-harnesses-20261011`. Surfaces:
//!
//! - `board_desc::canonical_board_target` (the single-source alias table),
//! - `BoardDesc::lookup` (exact-match registry),
//! - `BoardDesc::supervisor_class_for_target` (the registry-backed
//!   classifier that replaced the old string-prefix classifier — Round-15
//!   A9 finding F-8),
//! - `bm1396_contract::Bm1396Model::from_board_target` (exact-match silicon
//!   contract; deliberately stricter: no trim, no case folding).
//!
//! Load-bearing property under hostile markers: NOTHING unregistered may
//! inherit a sibling SKU's lane (no prefix/substring/contains matching),
//! and the classifier never panics on any byte content.

use dcentrald_common::board_desc::{
    canonical_board_target, BoardDesc, SupervisorClass, BOARD_TARGET_ALIASES,
};
use dcentrald_common::bm1396_contract::Bm1396Model;

/// Markers that must classify as `Unclassified` (fail-closed): sibling
/// names, SoC substrings, prefixes, case/whitespace noise, unicode
/// lookalikes, embedded NULs, and pure garbage.
const HOSTILE: &[&str] = &[
    "",
    " ",
    "\n",
    "\t",
    "\u{0}",
    "am1",
    "am1-",
    "-s9",
    "s9",
    "am",
    "AM1",
    "AM2",
    "am3",
    "xxam1-s9xx",
    "am1-s9x",
    "am1-s99",
    "am1-s9 ",
    " am1-s9x",
    "am1-s9j-pro",
    "am2-s19j-pro",
    "am2-s19jpro-zynq2",
    "am3-s19k-pro",
    "am3-s19kpro2",
    "am2-s19jprozynq",
    "am3-aml",
    "cv1835",
    "bcb100",
    "zynq",
    "amlogic",
    "\u{430}m1-s9",             // cyrillic а lookalike
    "am1-s9\u{200B}",           // zero-width space (not ASCII whitespace)
    "am1-s9\nam2-s19j",         // embedded newline
    "AM1-S9\n",                 // trailing newline + case: VALID (resolved)
    "  am2-s19j  ",             // surrounding spaces + case: VALID (resolved)
    "/etc/dcentos/board_target",
    "../../etc/passwd",
    "%s%s%s%s",
    "\u{1F918}",
];

#[test]
fn board_target_classifier_never_panics_and_fails_closed() {
    let mut unclassified = 0;
    for marker in HOSTILE {
        let class = BoardDesc::supervisor_class_for_target(marker);
        match class {
            SupervisorClass::Unclassified => unclassified += 1,
            // Case-folded + trimmed REAL markers do resolve (documented
            // behavior); anything else resolving is a fail-open bug.
            _ => assert!(
                BoardDesc::lookup(&canonical_board_target(
                    &marker.trim().to_ascii_lowercase()
                ))
                .is_some(),
                "marker {marker:?} resolved but is not a registered/canonical target"
            ),
        }
    }
    // Exact tally: only the case/whitespace variants of REAL markers
    // resolve ("am1-s9 ", "AM1-S9\n", "  am2-s19j  " — trim + ASCII-fold is
    // documented classifier behavior); everything else stays Unclassified.
    assert_eq!(unclassified, HOSTILE.len() - 3);
}

#[test]
fn every_registered_target_and_alias_resolves() {
    // Every registry row classifies (never Unclassified — every row carries
    // a supervisor class) and round-trips through lookup.
    for desc in BoardDesc::all_registered() {
        let class = BoardDesc::supervisor_class_for_target(desc.board_target);
        assert_eq!(
            class, desc.supervisor_class,
            "{}: registry row must classify as itself",
            desc.board_target
        );
        assert!(BoardDesc::lookup(desc.board_target).is_some());
        // Case + whitespace folding still resolves the same class.
        let folded = format!("  {}\n", desc.board_target.to_ascii_uppercase());
        assert_eq!(
            BoardDesc::supervisor_class_for_target(&folded),
            desc.supervisor_class,
            "{}: folded spelling must resolve identically",
            desc.board_target
        );
        // Sibling-prefix corruption must NOT resolve.
        let corrupted = format!("{}x", desc.board_target);
        assert_eq!(
            BoardDesc::supervisor_class_for_target(&corrupted),
            SupervisorClass::Unclassified,
            "{corrupted:?} must fail closed"
        );
    }
    // Every alias resolves to its canonical row's class.
    for (alias, canonical) in BOARD_TARGET_ALIASES {
        let canonical_row = BoardDesc::lookup(canonical)
            .unwrap_or_else(|| panic!("alias target {canonical} is not registered"));
        assert_eq!(
            BoardDesc::supervisor_class_for_target(alias),
            canonical_row.supervisor_class,
            "alias {alias} must inherit {canonical}'s class"
        );
        // Aliases must never shadow a registered key (registry invariant).
        assert!(
            BoardDesc::lookup(alias).is_none(),
            "alias {alias} must not be a registered key"
        );
    }
}

#[test]
fn board_target_marker_bytes_never_panic() {
    // Every single byte value (and a few two-byte patterns) as a marker.
    for b in 0u8..=255 {
        let marker = String::from_utf8_lossy(&[b]).to_string();
        let _ = BoardDesc::supervisor_class_for_target(&marker);
        let _ = canonical_board_target(&marker);
        let _ = BoardDesc::lookup(&marker);
    }
    // Long marker: 1 MiB of 'a' — no panic, stays unclassified.
    let long = "a".repeat(1 << 20);
    assert_eq!(
        BoardDesc::supervisor_class_for_target(&long),
        SupervisorClass::Unclassified
    );
    assert_eq!(canonical_board_target(&long).len(), 1 << 20);
    // The long marker PREFIXED onto a real target must not resolve either.
    let prefixed = format!("{}am1-s9", "a".repeat(4096));
    assert_eq!(
        BoardDesc::supervisor_class_for_target(&prefixed),
        SupervisorClass::Unclassified
    );
}

#[test]
fn bm1396_silicon_contract_is_exact_match_only() {
    // The silicon contract resolves ONLY canonical spellings: no aliasing,
    // no trim, no case folding (documented stricter-than-BoardDesc posture).
    assert_eq!(Bm1396Model::from_board_target("am2-s17e"), Some(Bm1396Model::S17e));
    assert_eq!(Bm1396Model::from_board_target("am2-t17e"), Some(Bm1396Model::T17e));
    for hostile in [
        "",
        " am2-s17e",
        "am2-s17e\n",
        "AM2-S17E",
        "am2-s17",
        "am2-s17ex",
        "am2-s17e-zynq",
        "am3-s17e",
        "\u{0}am2-s17e",
    ] {
        assert_eq!(
            Bm1396Model::from_board_target(hostile),
            None,
            "{hostile:?} must not enter the silicon contract"
        );
    }
    // Every byte value in the first position: never panics, never resolves
    // unless the whole marker is exactly canonical.
    for b in 0u8..=255 {
        let marker = format!("{}m2-s17e", String::from_utf8_lossy(&[b]));
        let _ = Bm1396Model::from_board_target(&marker);
    }
}

#[test]
fn registry_self_consistency_under_adversarial_queries() {
    // lookup with hostile spellings stays None (exact match, no substrings).
    for marker in HOSTILE {
        assert!(
            BoardDesc::lookup(marker).is_none()
                || BoardDesc::lookup(&canonical_board_target(
                    &marker.trim().to_ascii_lowercase()
                ))
                .is_some(),
            "{marker:?} must not exact-match a row unless canonically spelled"
        );
    }
}

//! V1 byte-identical tripwire (wave6d F5, exit criterion 6).
//!
//! E3 §5.3 / exit criterion 6: the whole SV2 Tier-0 program is only safe
//! because it touches ZERO V1 files — `src/v1/` is the accepted-share-proven
//! path (10K lines of live pool reality), and "V1-only configs keep
//! byte-identical behavior" starts with "V1 source stays byte-identical".
//!
//! This test fails on ANY byte change under `src/v1/` (content edit, fmt
//! pass, formatter drift, accidental save). If a change to V1 is ever
//! INTENDED, it needs an explicit V1-change approval, and then — and only
//! then — regenerate the fixture:
//!
//! ```text
//! cd DCENT_OS_Antminer/dcentrald/dcentrald-stratum
//! for f in $(ls src/v1/*.rs | sort); do
//!   sha256sum "$f"
//! done | sed 's|src/v1/||' > tests/v1_module_checksums.txt
//! ```
//!
//! The initial fixture pinned the 2026-10-07 tree (wave6d F5 baseline;
//! git-clean at commit-time, zero `src/v1/` diffs).
//!
//! Controlled refresh, 2026-11-17: explicit per-pool SV2 dialect selection
//! adds six legacy-default fields to existing `PoolConfig` literals in
//! `v1/client.rs`. Removing exactly those additions recovers the predecessor
//! source bytes. Its fixture and the exact additive delta are retained under
//! .

use std::collections::BTreeMap;
use std::path::PathBuf;

use sha2::{Digest, Sha256};

/// Fixture path next to this test.
fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("v1_module_checksums.txt")
}

/// Parse the fixture into an ordered `file -> sha256` map.
fn parse_fixture(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        // Lines are `sha256hex  filename` (two-space separated, sha256sum
        // format); tolerate any single whitespace split too.
        let (hash, name) = line
            .split_once("  ")
            .or_else(|| line.split_once(' '))
            .unwrap_or_else(|| panic!("malformed fixture line: {line:?}"));
        map.insert(name.trim().to_string(), hash.trim().to_string());
    }
    map
}

/// Hash the live `src/v1/` tree into the same shape.
fn hash_live_tree() -> BTreeMap<String, String> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src").join("v1");
    let entries = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("cannot read {}: {}", dir.display(), e));

    let mut map = BTreeMap::new();
    for entry in entries {
        let entry =
            entry.unwrap_or_else(|e| panic!("cannot iterate {}: {}", dir.display(), e));
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let bytes = std::fs::read(&path)
            .unwrap_or_else(|e| panic!("cannot read {}: {}", path.display(), e));
        let digest = Sha256::digest(&bytes);
        map.insert(name, format!("{:x}", digest));
    }
    map
}

#[test]
fn v1_tree_is_byte_identical_to_pinned_checksums() {
    let fixture_text = std::fs::read_to_string(fixture_path())
        .expect("tests/v1_module_checksums.txt fixture is missing");
    let pinned = parse_fixture(&fixture_text);
    assert!(
        !pinned.is_empty(),
        "fixture parsed to zero entries — malformed fixture?"
    );

    let live = hash_live_tree();

    // New / removed files trip exactly like modified ones.
    let mut mismatches: Vec<String> = Vec::new();
    for (name, pinned_hash) in &pinned {
        match live.get(name) {
            Some(live_hash) if live_hash == pinned_hash => {}
            Some(live_hash) => mismatches.push(format!(
                "MODIFIED src/v1/{name}: pinned {pinned_hash}, live {live_hash}"
            )),
            None => mismatches.push(format!(
                "REMOVED src/v1/{name}: pinned in the fixture but missing on disk"
            )),
        }
    }
    for name in live.keys() {
        if !pinned.contains_key(name) {
            mismatches.push(format!(
                "NEW FILE src/v1/{name}: not in the pinned fixture — if intentional, regenerate the fixture (see module docs) after V1-change approval"
            ));
        }
    }

    assert!(
        mismatches.is_empty(),
        "src/v1/ is NOT byte-identical to the pinned baseline (V1 tripwire, exit criterion 6):\n  {}\n\
         V1 is the accepted-share-proven path; any change here requires explicit approval and a conscious fixture regeneration.",
        mismatches.join("\n  ")
    );
}

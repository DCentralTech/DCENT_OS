//! Drift gate for the generated public support matrix (supremacy master plan
//! lane C2, 2026-10-11).
//!
//! `DCENT_OS_Antminer/docs/SUPPORT_MATRIX_GENERATED.md` is a pure projection of
//! `BoardDesc::all_registered()` (rendered by
//! `examples/export_support_matrix.rs` through the shared renderer in
//! `tests/support_matrix_common/mod.rs`). This test re-renders from the
//! registry and fails on any divergence, so the public page can never again
//! lag the registry the way the hand-curated matrices did (beta-army README
//! §1.6 / G5: stale `SUPPORT_MATRIX.md` rows contradicting `board_desc.rs`).
//!
//! This mirrors the established `install_matrix.tsv` pin
//! (`committed_install_matrix_tsv_matches_generator` in
//! `dcentrald-common/src/install_matrix.rs`) — same machinery, extended to the
//! public support matrix.

mod support_matrix_common;

/// Committed copy, pinned at compile time so a missing file is a build error,
/// not a skipped gate.
const COMMITTED: &str = include_str!("../../../docs/SUPPORT_MATRIX_GENERATED.md");

#[test]
fn committed_support_matrix_matches_generator() {
    let generated = support_matrix_common::render_support_matrix_markdown();
    let norm = |text: &str| {
        text.replace("\r\n", "\n")
            .trim_end()
            .lines()
            .map(str::trim_end)
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert_eq!(
        norm(COMMITTED),
        norm(&generated),
        "SUPPORT_MATRIX_GENERATED.md drifted from the BoardDesc registry — re-run \
         `cargo run -p dcentrald-common --example export_support_matrix -- --write` \
         from the dcentrald/ workspace root"
    );
}

//! Drift gate for the generated public support-tiers page (supremacy master
//! plan lane P4, 2026-10-12).
//!
//! `SUPPORT_TIERS.md` at the repository root is a pure projection of
//! `BoardDesc::all_registered()` (rendered by
//! `examples/export_support_tiers.rs` through the shared renderer in
//! `tests/support_matrix_common/mod.rs`). This test re-renders from the
//! registry and fails on any divergence, so the public tier vocabulary and
//! the registry counts it prints can never lag the registry.
//!
//! This mirrors the support-matrix drift gate
//! (`tests/support_matrix_generated.rs`) — same machinery, second page.

mod support_matrix_common;

/// Committed copy at the repository root (five levels above this test
/// file's directory), pinned at compile time so a missing file is a build
/// error, not a skipped gate.
const COMMITTED: &str = include_str!("../../../../../SUPPORT_TIERS.md");

#[test]
fn committed_support_tiers_matches_generator() {
    let generated = support_matrix_common::render_support_tiers_markdown();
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
        "SUPPORT_TIERS.md drifted from the BoardDesc registry — re-run \
         `cargo run -p dcentrald-common --example export_support_tiers -- --write` \
         from the dcentrald/ workspace root"
    );
}

#[test]
fn generated_tiers_page_carries_the_fund_link() {
    // The fund/donation link on every DCENT_ open-source surface is a hard
    // rule (root , 2026-07-10). The generated page is a public
    // surface, so the renderer must keep carrying it — this pins the
    // renderer, not just the committed copy.
    assert!(
        support_matrix_common::render_support_tiers_markdown()
            .contains("https://d-central.tech/fund/"),
        "generated SUPPORT_TIERS.md lost the fund link (hard rule)"
    );
}

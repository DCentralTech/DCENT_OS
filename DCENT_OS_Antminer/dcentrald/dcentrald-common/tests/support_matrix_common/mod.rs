//! Shared renderer for the generated public support matrix (supremacy master
//! plan lane C2, 2026-10-11).
//!
//! This module is the single home of the markdown shape so its two consumers
//! can never diverge:
//!
//! - `examples/export_support_matrix.rs` — the generator binary
//!   (`cargo run -p dcentrald-common --example export_support_matrix` to print,
//!   `--write` to atomically rewrite the committed file);
//! - `tests/support_matrix_generated.rs` — the drift gate that pins the
//!   committed `DCENT_OS_Antminer/docs/SUPPORT_MATRIX_GENERATED.md` against
//!   `BoardDesc::all_registered()`.
//!
//! Rows are projected through the real registry code — this module never
//! parses `board_desc.rs` text — so the committed page can only be as stale as
//! the registry itself. That is the property that kills the stale-matrix
//! defect class (beta-army README G5: `SUPPORT_MATRIX.md` / `SUPPORTED_HARDWARE.md`
//! rows contradicting `board_desc.rs`).
//!
//! The file is included from `examples/` via a `#[path]` attribute, so not
//! every consumer uses every item here.
#![allow(dead_code)]

use dcentrald_common::ReleaseChannel;
use dcentrald_common::board_desc::{AsicProtocolIdentity, BoardDesc};

/// Committed output path, relative to the `DCENT_OS_Antminer/` tree root (two
/// levels above the `dcentrald-common` manifest dir).
pub const GENERATED_FILE_RELATIVE: &str = "docs/SUPPORT_MATRIX_GENERATED.md";

/// Committed output path of the generated public support-tiers page, relative
/// to the `dcentrald-common` manifest dir (four levels up reaches the
/// repository root, where the public `SUPPORT_TIERS.md` lives).
pub const SUPPORT_TIERS_FILE_RELATIVE: &str = "../../../../SUPPORT_TIERS.md";

/// The honest public support label for one registry row.
///
/// Mapping (supremacy plan lane C2):
///
/// - `INSTALLABLE` — `first_install_supported`: a product first-install route
///   from another OS is implemented for this exact target.
/// - `ENGINE-BETA` — `ReleaseChannel::Beta`: the work engine is on a
///   publishable channel, but no first-install product route exists yet.
/// - `NO-PUBLISHED-ROUTE` — `ReleaseChannel::Unsupported`: not publishable;
///   management / diagnostic / evidence surface only.
///
/// A future `ReleaseChannel::Stable` row without a first-install route keeps
/// the channel in its own column and prints `STABLE` here rather than being
/// silently folded into one of the three states above. No row hits it today;
/// when one does, the drift gate forces a deliberate regeneration.
pub fn support_label(desc: &BoardDesc) -> &'static str {
    if desc.release_channel.is_trial() {
        return if matches!(desc.release_channel, ReleaseChannel::Experimental) { "EXPERIMENTAL" } else { "LAB-PREVIEW" };
    }
    if desc.first_install_supported {
        "INSTALLABLE"
    } else {
        match desc.release_channel {
            ReleaseChannel::Experimental => "EXPERIMENTAL",
            ReleaseChannel::LabPreview => "LAB-PREVIEW",
            ReleaseChannel::Beta => "ENGINE-BETA",
            ReleaseChannel::Unsupported => "NO-PUBLISHED-ROUTE",
            ReleaseChannel::Stable => "STABLE",
        }
    }
}

/// Public ASIC family label (`Bm1387` Debug spelling -> `BM1387`).
///
/// `RuntimeDiscovered` is deliberately spelled out in prose: it is a real
/// registry fact (the marker alone cannot select a protocol), not a chip name,
/// and must not be mangled into something that looks like one.
fn asic_label(identity: AsicProtocolIdentity) -> String {
    let debug = format!("{identity:?}");
    match debug.strip_prefix("Bm") {
        Some(rest) => format!("BM{rest}"),
        None => match identity {
            AsicProtocolIdentity::RuntimeDiscovered => "runtime-discovered".to_owned(),
            _ => debug,
        },
    }
}

/// Render the whole generated page. Deterministic: same registry in, same
/// bytes out (no timestamps, no host paths).
pub fn render_support_matrix_markdown() -> String {
    let rows = BoardDesc::all_registered();

    let mut installable_count = 0usize;
    let mut trial_count = 0usize;
    let mut beta_count = 0usize;
    let mut no_route_count = 0usize;
    let mut installable_targets: Vec<&str> = Vec::new();
    for row in rows {
        match support_label(row) {
            "INSTALLABLE" => {
                installable_count += 1;
                installable_targets.push(row.board_target);
            }
            "EXPERIMENTAL" | "LAB-PREVIEW" => trial_count += 1,
            "ENGINE-BETA" => beta_count += 1,
            "NO-PUBLISHED-ROUTE" => no_route_count += 1,
            _ => {}
        }
    }

    let mut out = String::new();
    out.push_str("# DCENT_OS Board Support Matrix (generated)\n\n");
    out.push_str("<!-- GENERATED FILE — DO NOT HAND-EDIT.\n");
    out.push_str(
        "Source of truth: DCENT_OS_Antminer/dcentrald/dcentrald-common/src/board_desc.rs\n\
         (BoardDesc::all_registered()).\n\
         Regenerate: cargo run -p dcentrald-common --example export_support_matrix -- --write\n\
         Drift gate:  cargo test -p dcentrald-common --test support_matrix_generated -->\n\n",
    );
    out.push_str(
        "Every control-board target registered in \
         `DCENT_OS_Antminer/dcentrald/dcentrald-common/src/board_desc.rs`, projected through \
         the real code with the reviewed release vocabulary. This page cannot say \
         anything the registry does not: it is regenerated after every registry change and a \
         CI drift gate fails if the committed copy diverges.\n\n",
    );
    out.push_str(&format!(
        "Currently {} registered rows: {} INSTALLABLE, {} ENGINE-BETA, {} trial, {} NO-PUBLISHED-ROUTE. \
         A first-install product route exists for: {}.\n\n",
        rows.len(),
        installable_count,
        beta_count,
        trial_count,
        no_route_count,
        if installable_targets.is_empty() {
            "no target".to_owned()
        } else {
            installable_targets.join(", ")
        },
    ));

    out.push_str("## Support vocabulary\n\n");
    out.push_str("- **INSTALLABLE** — `first_install_supported`: an implemented product route\n");
    out.push_str("  installs DCENT_OS onto this exact target from another OS.\n");
    out.push_str("- **ENGINE-BETA** — `ReleaseChannel::Beta`: the work engine for this target is\n");
    out.push_str("  on a publishable beta channel; first install from another OS is not a\n");
    out.push_str("  product route yet (self-update and lab routes are separate facets).\n");
    out.push_str("- **EXPERIMENTAL** and **LAB-PREVIEW** retain the signed trial evidence class.\n");
    out.push_str("- **NO-PUBLISHED-ROUTE** — `ReleaseChannel::Unsupported`: nothing is publishable;\n");
    out.push_str("  the target exposes management, diagnostic, or retained-evidence surface only.\n\n");
    out.push_str("`channel` is the registry release channel verbatim; `install route` is the\n");
    out.push_str("enablement facet's `install_authorization` (denied / lab_only / public_beta /\n");
    out.push_str("production); `runtime status` is why the row does or does not run. The\n");
    out.push_str("evidence narrative behind each row lives in `SUPPORTED_HARDWARE.md` and the root\n");
    out.push_str("`SUPPORT_MATRIX.md`; those pages must never claim more than this table.\n\n");

    out.push_str("## Matrix\n\n");
    out.push_str(
        "| Support | Board target | ASIC | Platform | Channel | Install route | Update mechanism | Runtime status |\n",
    );
    out.push_str("|---|---|---|---|---|---|---|---|\n");
    for row in rows {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} |\n",
            support_label(row),
            row.board_target,
            asic_label(row.asic_protocol),
            row.family.as_str(),
            row.release_channel.as_str(),
            row.enablement.install_authorization.as_str(),
            row.enablement.update_mechanism.as_str(),
            row.runtime_status.as_str(),
        ));
    }
    out.push('\n');
    // The fund/donation link on every DCENT_ open-source surface is a hard
    // rule (root , 2026-07-10); this is a public generated page.
    out.push_str("**Fund / support DCENT_:** https://d-central.tech/fund/\n");
    out
}

/// Render the generated public support-tiers page (`SUPPORT_TIERS.md` at the
/// repository root, supremacy master plan lane P4). Deterministic: same
/// registry in, same bytes out (no timestamps, no host paths).
///
/// The page deliberately does NOT auto-map registry rows onto the five
/// public tier tokens: those tokens are evidence vocabulary (mining-proven,
/// install-proven, witnessed recovery) the registry cannot see. What the
/// registry CAN prove — release channel, first-install route, per-target
/// support state — is rendered verbatim, and the page states the ordering
/// rule: a public tier assignment may never claim more than the projection.
pub fn render_support_tiers_markdown() -> String {
    let rows = BoardDesc::all_registered();

    let mut installable: Vec<&str> = Vec::new();
    let mut trials = Vec::new();
    let mut engine_beta: Vec<&str> = Vec::new();
    let mut no_route: Vec<&str> = Vec::new();
    let mut stable_channel: Vec<&str> = Vec::new();
    for row in rows {
        match support_label(row) {
            "INSTALLABLE" => installable.push(row.board_target),
            "EXPERIMENTAL" | "LAB-PREVIEW" => trials.push((row.board_target, support_label(row))),
            "ENGINE-BETA" => engine_beta.push(row.board_target),
            "NO-PUBLISHED-ROUTE" => no_route.push(row.board_target),
            _ => {}
        }
        if matches!(row.release_channel, ReleaseChannel::Stable) {
            stable_channel.push(row.board_target);
        }
    }

    let mut out = String::new();
    out.push_str("# DCENT_OS Support Tiers (generated)\n\n");
    out.push_str("<!-- GENERATED FILE — DO NOT HAND-EDIT.\n");
    out.push_str(
        "Source of truth: DCENT_OS_Antminer/dcentrald/dcentrald-common/src/board_desc.rs\n\
         (BoardDesc::all_registered()).\n\
         Regenerate: cargo run -p dcentrald-common --example export_support_tiers -- --write\n\
         Drift gate:  cargo test -p dcentrald-common --test support_tiers_generated -->\n\n",
    );
    out.push_str(
        "These are the only public support-tier tokens used by DCENT_OS customer-facing\n\
         docs, generated matrices, CLI/TUI install surfaces, and capability descriptors.\n\
         The registry projection below is regenerated from the daemon's real board\n\
         registry after every change; a CI drift gate fails if this page diverges.\n\n",
    );
    out.push_str("| Tier | Meaning |\n|---|---|\n");
    out.push_str("| `stable` | Mining-proven and install-proven. No SKU qualifies today. |\n");
    out.push_str("| `beta` | Mining-proven on real hardware; install remains operator-gated. |\n");
    out.push_str(
        "| `experimental` | Code and host validation exist, but live proof is partial or absent. |\n",
    );
    out.push_str(
        "| `unsupported` | Not installable or not functional for customers; research-preview work may exist. |\n",
    );
    out.push_str(
        "| `unknown` | Insufficient evidence to place above `unsupported`. |\n\n",
    );
    out.push_str(
        "`release_state` is an internal implementation-maturity note. It is not a\n\
         support tier and must not be rendered as one.\n\n",
    );
    out.push_str("## Current registry projection\n\n");
    out.push_str(&format!(
        "Currently {} registered rows: {} INSTALLABLE, {} ENGINE-BETA, {} trial, {} NO-PUBLISHED-ROUTE. \
         A first-install product route exists for: {}.\n\n",
        rows.len(),
        installable.len(),
        engine_beta.len(),
        trials.len(),
        no_route.len(),
        if installable.is_empty() {
            "no target".to_owned()
        } else {
            installable.join(", ")
        },
    ));
    out.push_str(
        "- **INSTALLABLE** — an implemented product route installs DCENT_OS onto this\n\
         exact target from another OS.\n\
         - **ENGINE-BETA** — the work engine is on a publishable beta channel; first\n\
         install from another OS is not a product route yet.\n\
         - **NO-PUBLISHED-ROUTE** — nothing is publishable; management, diagnostic, or\n\
         retained-evidence surface only.\n\n",
    );
    out.push_str("### INSTALLABLE targets\n\n");
    if installable.is_empty() {
        out.push_str("- (none)\n");
    } else {
        for target in &installable {
            out.push_str(&format!("- `{target}`\n"));
        }
    }
    out.push_str("\n### ENGINE-BETA targets\n\n");
    if engine_beta.is_empty() {
        out.push_str("- (none)\n");
    } else {
        for target in &engine_beta {
            out.push_str(&format!("- `{target}`\n"));
        }
    }
    out.push_str("\n### Experimental and Lab preview targets\n\n");
    if trials.is_empty() { out.push_str("- (none)\n"); }
    for (target, channel) in trials { out.push_str(&format!("- `{target}` ({channel})\n")); }
    out.push_str("\n### NO-PUBLISHED-ROUTE targets\n\n");
    if no_route.is_empty() {
        out.push_str("- (none)\n");
    } else {
        for target in &no_route {
            out.push_str(&format!("- `{target}`\n"));
        }
    }
    if !stable_channel.is_empty() {
        out.push_str("\n### Stable-channel targets\n\n");
        for target in &stable_channel {
            out.push_str(&format!("- `{target}`\n"));
        }
    }
    out.push_str(
        "\n## Relationship to the tier vocabulary (the ordering rule)\n\n\
         The five tier tokens above are EVIDENCE vocabulary (accepted shares on real\n\
         hardware, witnessed installs and recovery); the registry projection is what\n\
         the daemon's own admission code can prove. A per-SKU tier assignment published\n\
         anywhere (SUPPORT_MATRIX.md, SUPPORTED_HARDWARE.md, dashboards, CLI) may never\n\
         claim more than this projection, and no row is promoted without a named\n\
         evidence artifact. The full per-row detail lives in the generated matrix\n\
         (DCENT_OS_Antminer/docs/SUPPORT_MATRIX_GENERATED.md) and the evidence narrative\n\
         (DCENT_OS_Antminer/docs/SUPPORTED_HARDWARE.md).\n\n",
    );
    out.push_str(
        "**Fund / support DCENT_:** https://d-central.tech/fund/\n",
    );
    out
}

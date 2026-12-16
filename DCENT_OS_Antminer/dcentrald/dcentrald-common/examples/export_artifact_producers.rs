//! Print the canonical artifact-producer manifest JSON (schema 2) to
//! stdout. The committed `docs/architecture/artifact_producers.json` MUST
//! be byte-identical to this output (pinned by
//! `committed_manifest_matches_typed_inventory`). Regenerate after any
//! PRIMARY/REMINT producer table change:
//! `cargo run -q -p dcentrald-common --example export_artifact_producers \
//!    > docs/architecture/artifact_producers.json`
fn main() {
    print!("{}", dcentrald_common::artifact_producer::artifact_producer_manifest_json());
}

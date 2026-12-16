//! Chain-observability lane (wave 12) — §9.6 chain-tag ledger readout.
//!
//! Read-only public-info endpoint exposing the cumulative chain-tag
//! accounting ledger (`dcentrald_common::chain_nonce_space::ChainTagLedger`)
//! mirrored from the live mining runtime: per-producer-path derivation
//! counters (how work bodies were tagged, degraded, or refused), the
//! per-chip-family retag counts, and the consumer cross-check verdicts
//! (matched / cross-chain mismatch / impossible chain).
//!
//! Honesty law (load-bearing, mirrors the SSOT module docs): the mismatch
//! counter is a HW-error-class ACCOUNTING observable — diagnostics, never
//! a share gate. Full-header validation stays the sole share gate, and
//! nothing in this payload influences share handling. `ledger` /
//! `ledger_source` / `ledger_line` are `null` until the first mining-loop
//! publish (an unbound Track-1 passthrough, a single-UART legacy runtime,
//! or a management-only boot) — honest absence, never a fabricated zero,
//! exactly the posture `pool.donation_metrics` established in wave 11.
//!
//! Routes:
//!   - `GET /api/chains/info` — law descriptor + live ledger readout
//!
//! Spec: wave-12 CHAIN-LEDGER lane; sibling of `routes/donation.rs` and
//! `docs/CHAIN_OBSERVABILITY.md` (the operator guide).

use std::sync::Arc;

use axum::extract::State;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};

use crate::{AppState, ChainTagLedgerSnapshot};

/// The law this readout describes (E15 §9.6: the RESULT nonce nibble is
/// the SOURCE CHAIN INDEX). Stable descriptor value, pinned by tests.
pub const CHAIN_TAG_LAW: &str = "e15_9_6_source_chain_index_nibble";

/// The mismatch disposition, stated up-front so no consumer of this
/// payload can misread the mismatch counter as a share verdict.
pub const CHAIN_TAG_MISMATCH_POLICY: &str = "hw_error_class_accounting_never_share_gate";

/// The sole share gate (full-header validation) — surfaced so the payload
/// is self-describing about what these counters do NOT influence.
pub const CHAIN_TAG_SHARE_GATE: &str = "full_header_validation_only";

/// Build the `/api/chains/info` payload. Pure + unit-testable: the shape
/// is PINNED by `chain_info_payload_shape_is_pinned` (wave 12).
///
/// `ledger` is the live runtime snapshot from
/// `MinerState::chain_tag_ledger` (`None` until the first mining-loop
/// publish — rendered as `null`, never fabricated).
fn chain_info_payload(
    ledger: Option<(&ChainTagLedgerSnapshot, &str)>,
) -> serde_json::Value {
    serde_json::json!({
        // ---- law descriptor (static; the SSOT module docs are canonical) ----
        "law": CHAIN_TAG_LAW,
        "runtime_slots": dcentrald_common::chain_nonce_space::RUNTIME_CHAIN_SLOTS,
        "share_gate": CHAIN_TAG_SHARE_GATE,
        "mismatch_policy": CHAIN_TAG_MISMATCH_POLICY,
        "supported_generations": dcentrald_common::chain_nonce_space::SerialChainGeneration::ALL
            .iter()
            .map(|gen| gen.label())
            .collect::<Vec<_>>(),
        // ---- live runtime ledger (null before the first publish) ----
        "ledger": ledger.map(|(snapshot, _)| serde_json::to_value(snapshot).unwrap_or(serde_json::Value::Null)),
        "ledger_source": ledger.map(|(_, source)| source),
        "ledger_line": ledger.map(|(snapshot, _)| snapshot.ledger_line()),
    })
}

/// `GET /api/chains/info` — §9.6 chain-tag law descriptor + live ledger
/// readout.
///
/// Read-only. No auth required (pure counters; no URLs, workers, or pool
/// identities). Reads the live snapshot from the watched `MinerState`
/// (mirrored by the mining runtimes; one borrow, no await inside).
async fn get_chains_info(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let borrowed = state.state_rx.borrow();
    let ledger = borrowed
        .chain_tag_ledger
        .as_ref()
        .zip(borrowed.chain_tag_ledger_source.as_deref());
    Json(chain_info_payload(ledger))
}

/// Build the chains sub-router. Merged into the top-level router by
/// `rest::build_router()`.
pub fn router() -> Router<Arc<AppState>> {
    Router::new().route("/api/chains/info", get(get_chains_info))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ledger() -> dcentrald_common::chain_nonce_space::ChainTagLedger {
        use dcentrald_common::chain_nonce_space::{
            ChainTagProducerPath, SerialChainGeneration,
        };
        let mut ledger = dcentrald_common::chain_nonce_space::ChainTagLedger::default();
        // Native-multi (S21-class BM1368) split across slots 0/1/2, one
        // control body degraded, one cross-chain mismatch, one match.
        ledger.note_retag(ChainTagProducerPath::NativeMultiUart, SerialChainGeneration::Bm1368, 0);
        ledger.note_retag(ChainTagProducerPath::NativeMultiUart, SerialChainGeneration::Bm1368, 1);
        ledger.note_retag(ChainTagProducerPath::NativeMultiUart, SerialChainGeneration::Bm1368, 2);
        ledger.note_not_taggable(ChainTagProducerPath::NativeMultiUart);
        ledger.check(0x0000_0001, 1); // match
        ledger.check(0x0000_0002, 1); // cross-chain mismatch
        ledger
    }

    #[test]
    fn chain_info_payload_shape_is_pinned() {
        // SHAPE PIN — the operator readout. Every key below is a contract
        // for the dashboard + operator doc; change it only in the same
        // commit as the pin.
        let snapshot = ChainTagLedgerSnapshot::from(&sample_ledger());
        let payload = chain_info_payload(Some((&snapshot, "serial_mining.amlogic_multi_uart")));

        // Law descriptor block.
        assert_eq!(payload["law"], "e15_9_6_source_chain_index_nibble");
        assert_eq!(payload["runtime_slots"], 4);
        assert_eq!(payload["share_gate"], "full_header_validation_only");
        assert_eq!(
            payload["mismatch_policy"],
            "hw_error_class_accounting_never_share_gate"
        );
        assert_eq!(
            payload["supported_generations"],
            serde_json::json!(["BM1362", "BM1366", "BM1368", "BM1370"])
        );

        // Live ledger object carries the snapshot verbatim.
        let ledger = &payload["ledger"];
        assert_eq!(ledger["checks"], 2);
        assert_eq!(ledger["matched"], 1);
        assert_eq!(ledger["mismatched"], 1);
        assert_eq!(ledger["out_of_range"], 0);
        let native = &ledger["paths"][0];
        assert_eq!(native["path"], "native_multi_uart");
        assert_eq!(native["tagged"], 3);
        assert_eq!(native["tagged_by_slot"], serde_json::json!([1, 1, 1, 0]));
        assert_eq!(native["slot0_degenerate"], 1);
        assert_eq!(native["not_taggable"], 1);
        assert_eq!(native["refused"], 0);
        let am2 = &ledger["paths"][1];
        assert_eq!(am2["path"], "am2_dual_chain");
        assert_eq!(am2["tagged"], 0);
        assert_eq!(
            ledger["retag_by_generation"],
            serde_json::json!([
                {"generation": "BM1362", "tagged": 0},
                {"generation": "BM1366", "tagged": 0},
                {"generation": "BM1368", "tagged": 3},
                {"generation": "BM1370", "tagged": 0},
            ])
        );

        // Provenance + one-line readout.
        assert_eq!(payload["ledger_source"], "serial_mining.amlogic_multi_uart");
        assert_eq!(
            payload["ledger_line"],
            "chain-tags tagged=3(slot0=1 not_taggable=1 refused=0) checks=2 matched=1 mismatch=1 oor=0"
        );
    }

    #[test]
    fn chain_info_payload_before_first_publish_is_honest_null() {
        // No mining-loop publish yet (unbound Track-1 passthrough,
        // single-UART legacy, management-only boot): ledger + provenance +
        // one-liner are JSON null, the law descriptor still renders.
        let payload = chain_info_payload(None);
        assert!(payload["ledger"].is_null());
        assert!(payload["ledger_source"].is_null());
        assert!(payload["ledger_line"].is_null());
        assert_eq!(payload["law"], "e15_9_6_source_chain_index_nibble");
        assert_eq!(payload["runtime_slots"], 4);
    }
}

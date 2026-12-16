//! Genuine production rate projection tests. No dispatcher actor or MMIO starts.
use super::{project_mining_chain_hashrate, publish_mining_chain_hashrates};
use dcentrald_api::ChainState;

fn row(id: u8, old_hashrate: f64) -> ChainState {
    ChainState {
        id, chips: 63, frequency_mhz: 550, voltage_mv: 12000,
        temp_c: 60.25, temp_source: Some("board_sensor".to_string()),
        hashrate_ghs: old_hashrate, errors: 17, status: format!("row-{id}"),
    }
}

fn unrelated(row: &ChainState) -> (u8, u8, u16, u16, u32, Option<String>, u32, String) {
    (row.id, row.chips, row.frequency_mhz, row.voltage_mv, row.temp_c.to_bits(),
        row.temp_source.clone(), row.errors, row.status.clone())
}

fn verify(
    case: &str,
    rows: &mut [ChainState],
    raw_to_mining: &[Option<usize>],
    mining_hashrates: &[f64],
    expected: &[f64],
) {
    let chain_ids: Vec<u8> = rows.iter().map(|row| row.id).collect();
    let before: Vec<f64> = rows.iter().map(|row| row.hashrate_ghs).collect();
    let before_unrelated: Vec<_> = rows.iter().map(unrelated).collect();
    // This exact helper is also called by the real MinerState publication arm.
    publish_mining_chain_hashrates(rows, raw_to_mining, mining_hashrates);
    let after: Vec<f64> = rows.iter().map(|row| row.hashrate_ghs).collect();
    let scalar: Vec<f64> = (0..rows.len()).map(|raw_index|
        project_mining_chain_hashrate(raw_index, raw_to_mining, mining_hashrates)).collect();
    let preserved = before_unrelated == rows.iter().map(unrelated).collect::<Vec<_>>();
    println!("HASHRATE_PROJECTION_OBSERVATION {}", serde_json::json!({
        "case": case,
        "chain_ids": chain_ids,
        "raw_to_mining": raw_to_mining,
        "before_hashrates_ghs": before,
        "after_hashrates_ghs": after,
        "scalar_hashrates_ghs": scalar,
        "unrelated_fields_preserved": preserved,
        "production_publication_used": true,
        "physical_hashing_proven": false,
    }));
    assert!(preserved, "rate publication must preserve identity, CRC and thermal fields");
    assert_eq!(after, expected,
        "per-chain publication must follow the mining-only tracker map and clear unavailable samples");
    assert_eq!(scalar, expected, "debug rate projection must match the publication");
}

#[test]
fn leading_inactive_chain_preserves_active_rate_identity() {
    verify("leading-inactive", &mut [row(3, 91.0), row(19, 92.0)],
        &[None, Some(0)], &[12000.0], &[0.0, 12000.0]);
}

#[test]
fn interleaved_inactive_chain_preserves_active_rate_identity() {
    verify("interleaved-inactive", &mut [row(3, 91.0), row(19, 92.0), row(255, 93.0)],
        &[Some(0), None, Some(1)], &[10000.0, 20000.0], &[10000.0, 0.0, 20000.0]);
}

#[test]
fn trailing_inactive_chain_clears_its_previous_rate() {
    verify("trailing-inactive", &mut [row(3, 91.0), row(19, 92.0), row(255, 93.0)],
        &[Some(0), Some(1), None], &[10000.0, 20000.0], &[10000.0, 20000.0, 0.0]);
}

#[test]
fn sparse_physical_ids_are_labels_not_vector_indexes() {
    verify("sparse-ids", &mut [row(255, 91.0), row(3, 92.0), row(19, 93.0)],
        &[Some(0), Some(1), Some(2)], &[10000.0, 20000.0, 30000.0],
        &[10000.0, 20000.0, 30000.0]);
}

#[test]
fn all_active_chain_rows_keep_the_existing_rates() {
    verify("all-active", &mut [row(6, 91.0), row(7, 92.0), row(8, 93.0)],
        &[Some(0), Some(1), Some(2)], &[10000.0, 20000.0, 30000.0],
        &[10000.0, 20000.0, 30000.0]);
}

#[test]
fn no_mining_chains_clear_all_previous_rates() {
    verify("none-mining", &mut [row(3, 91.0), row(19, 92.0)],
        &[None, None], &[], &[0.0, 0.0]);
}

#[test]
fn missing_tracker_sample_clears_its_previous_rate() {
    verify("missing-sample", &mut [row(3, 91.0), row(19, 92.0)],
        &[Some(0), Some(1)], &[10000.0], &[10000.0, 0.0]);
}

#[test]
fn missing_mapping_row_clears_unavailable_api_rates() {
    verify("missing-map", &mut [row(3, 91.0), row(19, 92.0), row(255, 93.0)],
        &[Some(0)], &[10000.0], &[10000.0, 0.0, 0.0]);
}

#[test]
fn empty_chain_publication_is_a_noop() {
    verify("empty", &mut [], &[], &[], &[]);
}

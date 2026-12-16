#![no_main]
//! Stock S19k `.bmu` container front-end fuzz target (lane
//! prod-ready/fuzz-harnesses-20261011).
//!
//! Exercises the FR-1.28 3-variant TOC parse (+ per-entry variant-blob
//! shape gate over the claimed regions), the legacy single-image `26 01`
//! variant header parse, and the variant-blob shape gate over the raw
//! input. Blob bounds are pre-validated by the TOC parse (u64 end <= len),
//! so the entry slices below cannot go out of range.

use dcentrald_common::s19k_bmu_payload_evidence::parse_s19k_bmu_single_header;
use dcentrald_common::s19k_stock_bmu_toc::{
    admit_s19k_bmu_variant_blob_shape, parse_s19k_bmu_toc,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(toc) = parse_s19k_bmu_toc(data) {
        for entry in &toc.entries {
            let start = entry.blob_offset as usize;
            let end = u64::from(entry.blob_offset) + u64::from(entry.blob_length);
            if let Some(end) = usize::try_from(end).ok() {
                if let Some(blob) = data.get(start..end) {
                    let _ = admit_s19k_bmu_variant_blob_shape(blob);
                }
            }
        }
    }
    let _ = parse_s19k_bmu_single_header(data);
    let _ = admit_s19k_bmu_variant_blob_shape(data);
});

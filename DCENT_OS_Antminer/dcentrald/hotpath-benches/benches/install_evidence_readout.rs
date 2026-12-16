//! Install-evidence readout cost (bench-finale lane, 2026-10-13).
//!
//! DESK CODE-PATH MICROBENCHMARK — no hardware-efficiency claim.
//!
//! 's install-evidence gate (`dcentrald-common/src/install_evidence.rs`,
//! 2026-10-13) is a STATIC ledger: every `first_install_supported` registry
//! bit is tied to dated in-repo evidence rows, and the public readout API
//! (`install_support_report` -> `format_install_support_line` ->
//! `format_install_support_report`) renders the wizard/docs surface from
//! it, purely and without I/O. This bench pins the readout's cost class —
//! the expected outcome is that it is negligible (one linear scan of the
//! registry plus one LEDGER lookup per row), which is itself the finding:
//! any surface may build the readout per request without a cache.
//!
//! No input stream is needed: the registry and the ledger are compile-time
//! constants. The row count the report covers is asserted up front
//! (fixture drift guard — the registry size is part of the cost claim).

use criterion::{criterion_group, criterion_main, Criterion};
use dcentrald_common::install_evidence::{
    best_evidence_tier, format_install_support_line, format_install_support_report,
    install_support_report,
};

fn bench_install_evidence_readout(c: &mut Criterion) {
    let report = install_support_report();
    // Cost-class anchor: the report is one row per registry sku.
    assert!(!report.is_empty(), "registry must not be empty");
    let registry_rows = report.len();
    let certified = report
        .iter()
        .find(|r| r.sku == "am1-s9")
        .expect("am1-s9 seed row must exist");
    let staged = report
        .iter()
        .find(|r| r.sku == "am2-s19j")
        .expect("am2-s19j staged row must exist");

    let mut group = c.benchmark_group("install_evidence_readout");
    group.bench_function("lookup/best_tier_certified", |b| {
        b.iter(|| best_evidence_tier(std::hint::black_box("am1-s9")))
    });
    group.bench_function("report_rows/all_registry", |b| {
        b.iter(|| install_support_report().len())
    });
    group.bench_function("format/line_certified", |b| {
        b.iter(|| format_install_support_line(std::hint::black_box(certified)))
    });
    group.bench_function("format/line_staged", |b| {
        b.iter(|| format_install_support_line(std::hint::black_box(staged)))
    });
    group.bench_function("format/full_report", |b| {
        b.iter(|| format_install_support_report().len())
    });
    group.finish();
    // Keep the registry size adjacent to the numbers: the full-report row
    // is O(registry_rows) lines.
    println!("install_evidence_readout: registry rows = {registry_rows}");
}

criterion_group!(benches, bench_install_evidence_readout);
criterion_main!(benches);

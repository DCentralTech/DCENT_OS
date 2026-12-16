//! Desk code-path microbenchmarks for the dcentrald hot paths.
//!
//! This crate exists only to carry criterion `[[bench]]` targets. It is NOT
//! part of the production dcentrald workspace (see `Cargo.toml` for why),
//! ships no code, and makes **no hardware-efficiency claim**: every number
//! these benches produce is a host-side code-path cost (desk measurement of
//! our code only). The J/TH axis stays operator-benched on live hardware.
//!
//! Reproducibility contract (lane `prod-ready/bench-harness-20261013`):
//! every bench derives its inputs from a fixed-seed xorshift64* stream
//! documented inline, criterion sample counts are left at the library
//! default (100 samples), and the baseline table lives in
//! `DCENT_OS_Antminer/.

// No library surface: benches-only crate. This lib target exists because a
// package needs at least one non-bench target for `cargo bench` plumbing.

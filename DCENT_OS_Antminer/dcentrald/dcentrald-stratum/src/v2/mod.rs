//! Stratum V2 protocol support.
//!
//! Native SV2 Mining Device client with Noise_NX encryption.
//! Ported from the proven DCENT_axe (ESP32) implementation.
//!
//! # Honesty (DESK_NOW rank 12)
//!
//! This client is **opt-in** (`protocol = "sv2"` / `"v2"`, or Auto with a
//! pool `sv2_url`). Host mock-pool and independent SRI-library interoperability harnesses exist. **Live accepted shares
//! are BENCH_HOLD** — not a production SV2 mining path and **not
//! Braiins-parity** Job Declaration.  hardened the session lifecycle
//! (persistent JD sessions w/ single-use tokens, disconnect/reconnect +
//! hash-on-disconnect parity, stale-share guard — mock-proven in
//! `tests/sv2_multi_pool.rs`); the JD daemon supervisor still polls via
//! `probe_once` until the daemon-side wiring adopts the persistent session.
//! OCEAN DATUM is not SV2 and lives elsewhere: the sim-proven DATUM client
//! is `src/datum/` (opt-in `datum` cargo feature, Z4 D4 flag flip — see
//! `crate::types::DATUM_PROTOCOL_SUPPORTED`; the live ocean.xyz round-trip
//! stays D5/operator-gated).

#[cfg(feature = "sv2")]
pub mod adapter;
#[cfg(feature = "sv2")]
pub mod auth;
#[cfg(feature = "sv2")]
pub mod channel;
#[cfg(feature = "sv2")]
pub mod client;
#[cfg(feature = "sv2")]
pub mod difficulty_autotune;
#[cfg(feature = "sv2")]
pub mod framing;
#[cfg(feature = "sv2")]
pub mod noise;
#[cfg(feature = "sv2")]
pub mod types;

#[cfg(feature = "jd")]
pub mod jd;
// jd-blockfound lane (2026-10-13): the daemon-side block-found producer —
// converts a proven winning custom-job share into the internal
// `JdBlockFound` event + the SV2-standard `PushSolution` (JDP 0x60) for the
// JD session ingress. See the module docs for the event contract.
#[cfg(feature = "jd")]
pub mod jd_block_found;

// W9.3 — mock SV2 pool harness (OCEAN + DEMAND/SRI styles). Compiled
// only when `mock-pool` feature is on, which is exclusively turned on
// by the `tests/sv2_multi_pool.rs` integration test and the
// `cross-compile-matrix.yml` `sv2-mock-pool-tests` CI cell. Never
// enabled in production sysupgrade tarballs.
#[cfg(all(feature = "sv2", feature = "mock-pool"))]
pub mod test_server;

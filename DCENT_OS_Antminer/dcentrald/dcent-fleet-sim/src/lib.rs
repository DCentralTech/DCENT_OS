//! # dcent-fleet-sim — no-cloud fleet device simulator (v0 scaffold)
//!
//! Spawns N simulated DCENT_OS miners on `127.0.0.1` so
//! [`dcent-fleet-controller`] can be developed and tested end-to-end with
//! **zero live hardware** (campaign 2026-10-05, wave1/a4 architecture).
//!
//! Each simulated device:
//! - serves a minimal documented REST envelope over `std::net::TcpListener`:
//!   `GET /api/status` (model / board_target / hashrate / watts / temps /
//!   version), `GET /metrics` (Prometheus text), and
//!   `POST /api/config/apply` which **validates everything it accepts**;
//! - announces itself mDNS-*style*: a compact JSON datagram unicast to the
//!   controller's UDP intake port (real 224.0.0.251:5353 multicast is a
//!   later feature-gated module — deliberately not fought on Windows host
//!   networking; the packet format is the durable contract).
//!
//! ## Safety posture (C2-F1, CRITICAL)
//!
//! The device side of the signed-config-push contract carries its OWN
//! safety denylist ([`DEVICE_SAFETY_DENYLIST`]) and rejects
//! signed-but-forbidden configs independently of the controller — defense
//! in depth. A valid Ed25519 signature from the operator key unlocks
//! ordinary fleet settings only; it can NEVER unlock voltage actuation,
//! immersion/supervisor enables, degraded-hardware/trust overrides,
//! mining-on defaults, or thermal-ceiling changes.
//! "A fleet-wide rail-move must not be one push away."
//!
//! ## No-cloud / no-telemetry posture (C2-F3)
//!
//! The simulator opens exactly two kinds of sockets: listening TCP on
//! loopback and an outbound UDP announce socket to the controller intake
//! (loopback in tests, operator-LAN in production). It makes no other
//! outbound connection, phones nothing, and defaults to inert.
//!
//! Status: **v0 scaffold** — see README.md for what is real and what is
//! deferred (real mDNS multicast, mTLS enrollment, upgrade apply).

pub mod announce;
pub mod curtailment;
pub mod denylist;
pub mod device;
pub mod envelope;
pub mod error;
pub mod httpd;
pub mod identity;
/// Real-shape mDNS announcer (daemon wire parity) — cargo feature `mdns`,
/// DEFAULT OFF (loopback unicast JSON stays the default fleet path).
#[cfg(feature = "mdns")]
pub mod mdns_announcer;
/// T3 qualification receipts (wave 8 / P4, R6 design): two-step opt-in
/// consent, strict envelope schema, bounded rings + spool, the read-only
/// pull route shape and the human-exported evidence pack.
pub mod telemetry;
pub mod upgrade;

pub use announce::{AnnouncePacket, ANNOUNCE_PROFILE, ANNOUNCE_SCHEMA};
pub use curtailment::{
    CurtailModel, CurtailSpec, CurtailState, FLEET_CURTAIL_KEY, CUT_BUDGET_S, SLEEP_WATTS,
    WAKE_RAMP_S,
};
pub use device::{SimDeviceConfig, SimFleet, SimFleetSpec, SimHandle};
pub use envelope::{
    ConfigPushPayload, PushSemantics, SignedConfigPush, CONFIG_PUSH_PROFILE, CONFIG_PUSH_SCHEMA,
    MAX_CONFIG_PUSH_BYTES,
};
pub use error::SimError;
pub use identity::{DeviceIdentity, PairingWindow};
pub use telemetry::{
    EvidencePack, EvidencePackPayload, ImageLeg, ReceiptEnvelope, SimTelemetry, TelemetryConsent,
    EVIDENCE_PACK_PROFILE, RECEIPT_PROFILE, RECEIPT_SCHEMA,
};
pub use upgrade::{UpdateContract, UpgradeMachine, UpgradeState};

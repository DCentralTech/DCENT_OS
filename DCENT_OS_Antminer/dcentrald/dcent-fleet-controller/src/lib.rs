//! # dcent-fleet-controller — the no-cloud fleet stack's host brain (v0 scaffold)
//!
//! Campaign 2026-10-05 (wave1/a4 architecture, wave4 D5 implementation):
//! competitors' fleet tools are cloud-tethered; this controller runs on the
//! operator's LAN and talks only to devices (and to alert sinks the
//! operator configures). Everything is developed and tested against
//! [`dcent-fleet-sim`] — zero live hardware.
//!
//! v0 components:
//! - [`discovery`] — UDP intake for `dcentos.fleet-announce/v1` packets
//!   (mDNS-style; real multicast is a later feature-gated module);
//! - [`inventory`] — device inventory with JSONL file persistence (no new
//!   external deps; SQLite is Phase B);
//! - [`envelope`] + [`sign`] — the signed config-push artifact
//!   `dcentos.signed-config-push/v1`, mirroring the
//!   `dcentos.signed-channel-feed/v1` envelope shape (payload + profile +
//!   signature over the exact payload bytes);
//! - [`denylist`] — **the C2-F1 safety denylist**: experimental and
//!   safety-bearing fields are rejected at push-COMPOSITION time with a
//!   loud error, before anything is signed or sent;
//! - [`push`] — batch fan-out of verified signed pushes over HTTP;
//! - [`alerts`] — threshold rules on hashrate/watts/temps → operator
//!   webhook, ported from the toolbox's fail-soft semantics;
//! - [`egress`] — the no-egress guard: EVERY outbound connection the
//!   controller makes goes through it, it refuses anything that is not a
//!   loopback device API or the operator-configured webhook, and it counts
//!   everything (the C2-F3 falsification hook);
//! - [`controller`] — the [`FleetController`] orchestrator wiring it all.
//!
//! ## Safety posture (C2-F1, CRITICAL)
//!
//! The denylist in [`denylist`] is a `const`, exhaustively listed, and
//! enforced TWICE on the controller side (composition gate + verify gate)
//! and ONCE MORE independently on the device side (`dcent-fleet-sim`
//! carries its own copy). A fleet-wide rail-move must not be one push away.
//!
//! ## Telemetry governance (C2-F3 → wave 8 / P4 implementation)
//!
//! The T3 qualification receipts program landed (R6 design): the
//! two-step opt-in model — collect-consent and transmit-consent as
//! separate flags, both default OFF — is implemented device-side, and
//! THIS crate is the controller-PULL collector: it GETs the device's
//! read-only receipts route through the [`egress`] guard (DeviceApi
//! purpose only) and exports SIGNED evidence packs by explicit operator
//! action. The egress guard remains the enforcement point for the
//! no-egress falsification test: with telemetry fully ON the controller
//! still phones nothing but the fleet ([`telemetry`] for the intake,
//! the diversity gates and the packager).
//!
//! Status: **v0 scaffold + T3 telemetry** — see README.md for what Phase
//! B remains.

pub mod alerts;
pub mod controller;
pub mod crl;
pub mod denylist;
pub mod discovery;
pub mod egress;
pub mod enroll;
pub mod envelope;
pub mod error;
pub mod feed_mirror;
pub mod history;
pub mod httpc;
pub mod httpd;
pub mod inventory;
/// Real-mDNS wire decoder + fleet-announce translator (PURE: no sockets;
/// always compiled and unit-tested). The socket listener that feeds it is
/// [`mdns_listener`], behind the default-off `mdns` cargo feature.
pub mod mdns;
/// Real mDNS multicast listener (socket2, SO_REUSEADDR) — cargo feature
/// `mdns`, DEFAULT OFF (E4 §6 gate; the loopback unicast JSON intake
/// stays the CI default path).
#[cfg(feature = "mdns")]
pub mod mdns_listener;
pub mod pki;
pub mod push;
pub mod push_once;
pub mod rollout;
pub mod sign;
/// T3 qualification telemetry (wave 8 / P4): strict intake with replay
/// defense, the EgressGuard-gated pull collector, diversity gates +
/// promotion-ELIGIBILITY rollups (never authority), and the signed
/// evidence-pack export.
pub mod telemetry;

pub use alerts::{AlertEngine, AlertEvent, AlertRule, Comparator, Metric, WebhookSink};
pub use controller::{ControllerConfig, FleetController};
pub use discovery::{Announce, DiscoveryListener, ANNOUNCE_PROFILE, ANNOUNCE_SCHEMA};
pub use egress::{EgressGuard, EgressPurpose};
pub use envelope::{
    ConfigPushPayload, PushSemantics, SignedConfigPush, CONFIG_PUSH_PROFILE, CONFIG_PUSH_SCHEMA,
    MAX_CONFIG_PUSH_BYTES,
};
pub use error::FleetError;
pub use inventory::{DeviceRecord, Inventory};
pub use mdns::{
    decode_dcent_announce, is_provisional_device_id, provisional_device_id, MdnsDecodeError,
    DCENT_SERVICE_NAME, MAX_MDNS_PACKET_BYTES, MDNS_GROUP_ADDR, MDNS_PORT, PROVISIONAL_KEY_PREFIX,
};
pub use push::{compose_signed_push, PushOutcome};
pub use sign::{Ed25519Verifier, OperatorSigner, SignatureVerifier};
pub use telemetry::{
    canonical_json, EvidencePack, EvidencePackPayload, IntakeRejection, PullResponse, PullSkip,
    ReceiptEnvelope, SkuTelemetryRollup, TelemetryIntake, EVIDENCE_PACK_PROFILE, RECEIPT_PROFILE,
    RECEIPT_SCHEMA, T3_MIN_DISTINCT_IMAGE_VERSIONS, T3_MIN_DISTINCT_PIDS, T3_MIN_HEALTHY_BOOTS,
};

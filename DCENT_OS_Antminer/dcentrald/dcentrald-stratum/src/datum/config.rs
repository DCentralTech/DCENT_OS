//! The `[datum]` config surface — Z4 lane D3 (transport + ladder) slice.
//!
//! The minimal typed config a DATUM pool needs (Z4-DATUM-DESIGN.md §2.3,
//! narrowed to the D3 scope): the pool endpoint, the **pinned pool
//! identity** (the trust anchor — DATUM has no certificates; the pool's
//! static X25519 key seals the hello and its static Ed25519 key verifies
//! the cmd-2 signature), and the V1-fallback stint window. The fallback
//! backups themselves are NOT reconfigured here: the ordinary V1 pool
//! list (`pool1`/`pool2`/`pool3` in [`crate::types::StratumConfig`]) IS
//! the backup group the existing failure ladder serves — a datum primary
//! requires ≥1 ordinary V1 backup there
//! ([`crate::router::validate_datum_contract`]).
//!
//! # Additive-only law
//!
//! `StratumConfig` gains no field (its struct-literal construction sites
//! span every consumer crate); a datum pool is configured by HANDING a
//! `DatumConfig` to the router
//! ([`crate::router::StratumRouter::with_datum_config`]). Absent section =
//! no datum pool anywhere — the feature stays default-OFF and
//! [`crate::types::DATUM_PROTOCOL_SUPPORTED`] stays `false` (the flip is
//! D4's atomic exit, Z4 §2.5).
//!
//! # Fail-closed defaults
//!
//! Every field defaults to `None`; an empty/absent section configures
//! nothing. A PARTIALLY configured section is refused by
//! [`DatumConfig::validate`] (host without port, one key without the
//! other) — a half-configured trust anchor must never reach the wire.

use serde::{Deserialize, Serialize};

use super::client::DatumPoolIdentity;
use super::transport::DatumEndpoint;

/// The live OCEAN DATUM beta reference endpoint (Z4 §1.1,
/// datum_gateway doc/INSTALL.md, fetched 2026-11-05).
///
/// DOCUMENTATION ANCHOR ONLY: [`DatumConfig`] never defaults to it
/// (fail-closed law above) and no test in this crate ever dials it — the
/// live round-trip is the D5 operator ceremony, desk tests use the D2
/// in-process double plus loopback listeners only. Kept as pinned
/// constants so config examples, logs, and the D5 ceremony agree on one
/// spelling of the endpoint.
pub const OCEAN_DATUM_BETA_HOST: &str = "datum-beta1.mine.ocean.xyz";
/// See [`OCEAN_DATUM_BETA_HOST`].
pub const OCEAN_DATUM_BETA_PORT: u16 = 28915;

/// The pinned live-reference endpoint as a [`DatumEndpoint`] (see
/// [`OCEAN_DATUM_BETA_HOST`] for the anchor-only law).
#[must_use]
pub fn ocean_datum_beta_endpoint() -> DatumEndpoint {
    DatumEndpoint::new(OCEAN_DATUM_BETA_HOST.to_string(), OCEAN_DATUM_BETA_PORT)
}

/// The `[datum]` section — all-`None` defaults, fail-closed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DatumConfig {
    /// DATUM pool hostname or IP (e.g. `datum-beta1.mine.ocean.xyz`).
    pub pool_host: Option<String>,
    /// DATUM pool TCP port (e.g. `28915`).
    pub pool_port: Option<u16>,
    /// Pool STATIC Ed25519 public key, 32 bytes hex — verifies the cmd-2
    /// handshake signature (the pinned-identity trust anchor; OCEAN's
    /// real key is staged by the D5 operator ceremony, not shipped).
    pub pool_static_sign_pk: Option<String>,
    /// Pool STATIC X25519 public key, 32 bytes hex — the hello is sealed
    /// to this key.
    pub pool_static_box_pk: Option<String>,
    /// Override for the datum→V1 fallback stint window (seconds). Default
    /// (`None`) reuses `StratumConfig::primary_return_stability_secs`
    /// (the design §5 default proposal: the 15-min anti-flap window, 0 =
    /// immediate retry, same semantics as the V1 knob).
    pub fallback_stint_secs: Option<u64>,
}

impl DatumConfig {
    /// True when ANY field is set — the router's "a datum pool is
    /// configured" test. An all-`None` section is inert (no datum path).
    #[must_use]
    pub fn is_configured(&self) -> bool {
        self.pool_host.is_some()
            || self.pool_port.is_some()
            || self.pool_static_sign_pk.is_some()
            || self.pool_static_box_pk.is_some()
            || self.fallback_stint_secs.is_some()
    }

    /// Fail-closed completeness check: once anything is configured, the
    /// endpoint AND both pinned identity keys must be present. Mirrors
    /// the V2Only contract's shape (refuse, never silently ignore).
    pub fn validate(&self) -> Result<(), String> {
        if !self.is_configured() {
            return Ok(());
        }
        let host = self.pool_host.as_deref().unwrap_or_default().trim();
        if host.is_empty() {
            return Err(
                "datum.pool_host is required when a [datum] section is configured (e.g. \
                 datum-beta1.mine.ocean.xyz)"
                    .to_string(),
            );
        }
        if self.pool_port.is_none() {
            return Err(
                "datum.pool_port is required when a [datum] section is configured (e.g. 28915)"
                    .to_string(),
            );
        }
        if self.pool_static_sign_pk.is_none() {
            return Err(
                "datum.pool_static_sign_pk is required when a [datum] section is configured — \
                 the pinned pool identity (trust anchor) must not be optional"
                    .to_string(),
            );
        }
        if self.pool_static_box_pk.is_none() {
            return Err(
                "datum.pool_static_box_pk is required when a [datum] section is configured — \
                 the pinned pool identity (trust anchor) must not be optional"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// The configured endpoint (complete after [`DatumConfig::validate`]).
    ///
    /// # Errors
    /// `Err` naming the missing field when the section is incomplete —
    /// callers run [`DatumConfig::validate`] first; this is the
    /// fail-closed backstop.
    pub fn endpoint(&self) -> Result<DatumEndpoint, String> {
        match (self.pool_host.as_deref(), self.pool_port) {
            (Some(host), Some(port)) => Ok(DatumEndpoint::new(host.trim().to_string(), port)),
            _ => Err(
                "datum endpoint incomplete: pool_host and pool_port are both required".to_string(),
            ),
        }
    }

    /// The pinned pool identity parsed from the two hex keys.
    ///
    /// # Errors
    /// `Err` naming the malformed field (wrong length or non-hex) — a
    /// wrong-length key is refused, never truncated or padded.
    pub fn pool_identity(&self) -> Result<DatumPoolIdentity, String> {
        let sign_pk = parse_key_hex(
            self.pool_static_sign_pk.as_deref(),
            "datum.pool_static_sign_pk",
        )?;
        let box_pk = parse_key_hex(
            self.pool_static_box_pk.as_deref(),
            "datum.pool_static_box_pk",
        )?;
        Ok(DatumPoolIdentity {
            static_sign_pk: sign_pk,
            static_box_pk: box_pk,
        })
    }
}

/// Decode one 32-byte hex key field (fail-closed: exact length, no padding).
fn parse_key_hex(value: Option<&str>, field: &str) -> Result<[u8; 32], String> {
    let raw = value.unwrap_or_default().trim();
    let bytes = hex::decode(raw).map_err(|e| format!("{field}: invalid hex ({e})"))?;
    bytes.try_into().map_err(|_| {
        format!(
            "{field}: expected 64 hex chars (32 bytes), got {}",
            raw.len()
        )
    })
}

#[cfg(test)]
mod tests {
    //! The config-surface laws: inert defaults, fail-closed partial
    //! sections, exact pinned-key parsing, and the pinned OCEAN endpoint
    //! anchor (never dialed by any test — see the constant's doc).

    use super::*;

    fn complete_config() -> DatumConfig {
        DatumConfig {
            pool_host: Some("datum-beta1.mine.ocean.xyz".into()),
            pool_port: Some(28915),
            pool_static_sign_pk: Some("07".repeat(32)),
            pool_static_box_pk: Some("d0".repeat(32)),
            fallback_stint_secs: None,
        }
    }

    #[test]
    fn absent_section_is_inert_and_valid() {
        let config = DatumConfig::default();
        assert!(!config.is_configured());
        config.validate().expect("empty section configures nothing");
    }

    #[test]
    fn complete_section_parses_endpoint_and_identity() {
        let config = complete_config();
        config.validate().expect("complete section");
        let endpoint = config.endpoint().expect("endpoint");
        assert_eq!(endpoint.host, "datum-beta1.mine.ocean.xyz");
        assert_eq!(endpoint.port, 28915);
        let identity = config.pool_identity().expect("identity");
        assert_eq!(identity.static_sign_pk, [0x07; 32]);
        assert_eq!(identity.static_box_pk, [0xD0; 32]);
    }

    #[test]
    fn partial_sections_are_refused_not_silently_ignored() {
        // Host without port.
        let mut config = complete_config();
        config.pool_port = None;
        let err = config
            .validate()
            .expect_err("host without port must refuse");
        assert!(err.contains("pool_port"), "{err}");

        // Port without host.
        let mut config = complete_config();
        config.pool_host = None;
        let err = config
            .validate()
            .expect_err("port without host must refuse");
        assert!(err.contains("pool_host"), "{err}");

        // Endpoint without the pinned sign key.
        let mut config = complete_config();
        config.pool_static_sign_pk = None;
        let err = config
            .validate()
            .expect_err("missing pinned sign key must refuse");
        assert!(err.contains("pool_static_sign_pk"), "{err}");
        assert!(err.contains("trust anchor"), "{err}");

        // Endpoint without the pinned box key.
        let mut config = complete_config();
        config.pool_static_box_pk = None;
        let err = config
            .validate()
            .expect_err("missing pinned box key must refuse");
        assert!(err.contains("pool_static_box_pk"), "{err}");
    }

    #[test]
    fn malformed_identity_keys_are_refused_fail_closed() {
        // Not hex.
        let mut config = complete_config();
        config.pool_static_sign_pk = Some("zz".repeat(32));
        let err = config.pool_identity().expect_err("non-hex key must refuse");
        assert!(err.contains("invalid hex"), "{err}");

        // Hex but wrong length (never truncated or padded).
        let mut config = complete_config();
        config.pool_static_box_pk = Some("ab".repeat(31));
        let err = config.pool_identity().expect_err("short key must refuse");
        assert!(err.contains("expected 64 hex chars"), "{err}");
    }

    #[test]
    fn serde_round_trips_and_unknown_keys_are_refused() {
        let config = complete_config();
        let text = serde_json::to_string(&config).expect("serialize");
        let parsed: DatumConfig = serde_json::from_str(&text).expect("deserialize");
        assert_eq!(parsed, config);

        let injected = format!(
            "{},\"pool_secret_key\":\"00\"}}",
            text.strip_suffix('}').expect("object tail")
        );
        let err = serde_json::from_str::<DatumConfig>(&injected)
            .expect_err("unknown key must refuse (deny_unknown_fields)");
        assert!(err.to_string().contains("unknown field"), "{err}");
    }

    #[test]
    fn ocean_beta_endpoint_anchor_is_pinned_and_never_a_default() {
        // The pinned live-reference anchor (D5 ceremony target): exact
        // spelling, never a default (fail-closed law), never dialed by
        // tests in this crate.
        assert_eq!(OCEAN_DATUM_BETA_HOST, "datum-beta1.mine.ocean.xyz");
        assert_eq!(OCEAN_DATUM_BETA_PORT, 28915);
        let endpoint = ocean_datum_beta_endpoint();
        assert_eq!(endpoint.host, "datum-beta1.mine.ocean.xyz");
        assert_eq!(endpoint.port, 28915);
        assert!(
            !DatumConfig::default().is_configured(),
            "defaults must configure no endpoint at all"
        );
    }
}

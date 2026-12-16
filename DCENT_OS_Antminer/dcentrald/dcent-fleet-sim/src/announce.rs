//! mDNS-style announce packet format.
//!
//! The REAL device-side mDNS announcer already exists in the daemon
//! (`dcentrald/src/bin/dcentos_discovery.rs`, 224.0.0.251:5353, DCENT port
//! 14237). This module defines the v0 host-side stand-in transport: the
//! SAME identity fields as a compact UTF-8 JSON datagram unicast to the
//! controller's UDP intake port. Real multicast joins are a later
//! feature-gated controller module (see README); the packet SCHEMA here is
//! the durable contract — when real mDNS arrives its TXT records carry
//! these exact fields (plus the future `device_id` key fingerprint).

use serde::{Deserialize, Serialize};

/// Announce packet profile identifier.
pub const ANNOUNCE_PROFILE: &str = "dcentos.fleet-announce/v1";
/// Announce packet schema version.
pub const ANNOUNCE_SCHEMA: u8 = 1;
/// Hard bound on an announce datagram.
pub const MAX_ANNOUNCE_BYTES: usize = 1024;

/// One device's identity announcement.
///
/// Phase B (E4 §1.3): the two enrollment visibility fields are ADDITIVE
/// OPTIONAL (serde-default) — pre-Phase-B announcers omit them. The
/// pairing secret is NEVER in an announce packet (announce is a LAN
/// broadcast); `enrolled`/`cert_sha256` are UNAUTHENTICATED hints — the
/// enrollment truth is the controller's inventory.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AnnouncePacket {
    pub profile: String,
    pub schema: u8,
    pub device_id: String,
    pub model: String,
    pub hostname: String,
    pub ip: String,
    pub api_port: u16,
    pub mac: String,
    pub board_target: String,
    pub sw_version: String,
    /// Enrollment visibility hint (default false; unauthenticated).
    #[serde(default)]
    pub enrolled: bool,
    /// sha256 of the enrolled leaf DER (hex; "" until enrolled).
    #[serde(default)]
    pub cert_sha256: String,
}

impl AnnouncePacket {
    /// Validate a parsed packet (profile, schema, non-empty identity).
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.profile != ANNOUNCE_PROFILE {
            return Err("unsupported announce profile");
        }
        if self.schema != ANNOUNCE_SCHEMA {
            return Err("unsupported announce schema");
        }
        if self.device_id.trim().is_empty()
            || self.model.trim().is_empty()
            || self.board_target.trim().is_empty()
            || self.api_port == 0
        {
            return Err("announce identity fields must be non-empty");
        }
        Ok(())
    }

    /// Encode to the wire datagram (bounded).
    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        let raw = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        if raw.len() > MAX_ANNOUNCE_BYTES {
            return Err(format!(
                "announce packet is {} bytes; bound is {MAX_ANNOUNCE_BYTES}",
                raw.len()
            ));
        }
        Ok(raw)
    }

    /// Decode + validate a wire datagram.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, String> {
        if raw.len() > MAX_ANNOUNCE_BYTES {
            return Err("announce packet exceeds bound".to_string());
        }
        let pkt: AnnouncePacket =
            serde_json::from_slice(raw).map_err(|e| format!("malformed announce packet: {e}"))?;
        pkt.validate().map_err(str::to_string)?;
        Ok(pkt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> AnnouncePacket {
        AnnouncePacket {
            profile: ANNOUNCE_PROFILE.to_string(),
            schema: ANNOUNCE_SCHEMA,
            device_id: "sim-am1-s9-01".to_string(),
            model: "S9".to_string(),
            hostname: "miner-sim-01".to_string(),
            ip: "127.0.0.1".to_string(),
            api_port: 41234,
            mac: "02:00:00:00:00:01".to_string(),
            board_target: "am1-s9".to_string(),
            sw_version: "0.9.0-sim".to_string(),
            enrolled: false,
            cert_sha256: String::new(),
        }
    }

    #[test]
    fn announce_round_trips_through_datagram_bytes() {
        let pkt = sample();
        let raw = pkt.to_bytes().expect("encodes");
        let back = AnnouncePacket::from_bytes(&raw).expect("decodes");
        assert_eq!(pkt, back);
    }

    #[test]
    fn additive_enroll_fields_parse_and_old_packets_stay_compatible() {
        // New-style packet with enrollment hints.
        let mut pkt = sample();
        pkt.enrolled = true;
        pkt.cert_sha256 = "ab".repeat(32);
        let back = AnnouncePacket::from_bytes(&pkt.to_bytes().expect("encodes")).expect("decodes");
        assert!(back.enrolled && back.cert_sha256.len() == 64);
        // Old-style packet WITHOUT the fields still parses (serde-default).
        let old = br#"{"profile":"dcentos.fleet-announce/v1","schema":1,"device_id":"d","model":"S9","hostname":"h","ip":"127.0.0.1","api_port":4100,"mac":"02:00:00:00:00:00","board_target":"am1-s9","sw_version":"0.9.0"}"#;
        let parsed = AnnouncePacket::from_bytes(old).expect("old packet parses");
        assert!(!parsed.enrolled && parsed.cert_sha256.is_empty());
        // Unknown fields are still refused.
        let mut text = String::from_utf8(old.to_vec()).expect("utf8");
        text = text.replace('}', ",\"rogue\":1}");
        assert!(AnnouncePacket::from_bytes(text.as_bytes()).is_err());
    }

    #[test]
    fn wrong_profile_is_refused() {
        let mut pkt = sample();
        pkt.profile = "vendor.discovery/v9".to_string();
        assert!(AnnouncePacket::from_bytes(&pkt.to_bytes().expect("encodes")).is_err());
    }

    #[test]
    fn oversized_datagram_is_refused_without_allocating_trust() {
        let mut pkt = sample();
        pkt.hostname = "h".repeat(2000);
        let err = pkt.to_bytes();
        assert!(err.is_err(), "oversized packet must fail to encode");
    }
}

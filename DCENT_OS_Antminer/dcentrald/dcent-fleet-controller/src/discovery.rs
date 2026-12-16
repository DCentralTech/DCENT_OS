//! mDNS-style discovery intake.
//!
//! Real host-side mDNS (subscribe 224.0.0.251:5353 / DCENT port 14237, the
//! announcer already exists in `dcentrald/src/bin/dcentos_discovery.rs`)
//! is a Phase B feature-gated module — deliberately not fought on Windows
//! host networking during scaffold development. The DURABLE contract is
//! the announce packet schema, carried here over plain UDP unicast to the
//! controller's intake port: when the multicast listener arrives it feeds
//! the same [`Announce`] struct into the same inventory path.

use crate::error::FleetError;
use serde::{Deserialize, Serialize};
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;

/// Announce packet profile identifier (must match `dcent-fleet-sim`).
pub const ANNOUNCE_PROFILE: &str = "dcentos.fleet-announce/v1";
/// Announce packet schema version.
pub const ANNOUNCE_SCHEMA: u8 = 1;
/// Hard bound on an announce datagram.
pub const MAX_ANNOUNCE_BYTES: usize = 1024;

/// One device's identity announcement, as ingested by the controller.
/// Strict struct: unknown/duplicate fields refused. The two enrollment
/// fields are ADDITIVE OPTIONAL (serde-default, E4 §1.3): pre-Phase-B
/// announcers omit them; the pairing secret is NEVER in an announce
/// packet (announce is a LAN broadcast).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Announce {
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
    /// Enrollment visibility hint. UNAUTHENTICATED — enrollment truth is
    /// the controller's inventory (`cert_serial`), never the announce.
    #[serde(default)]
    pub enrolled: bool,
    /// sha256 of the enrolled leaf certificate DER (hex) — "" until
    /// enrolled. Same honesty rule as `enrolled`.
    #[serde(default)]
    pub cert_sha256: String,
}

impl Announce {
    /// Parse + validate a datagram.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, FleetError> {
        if raw.len() > MAX_ANNOUNCE_BYTES {
            return Err(FleetError::Config("announce packet exceeds bound".into()));
        }
        let pkt: Announce = serde_json::from_slice(raw)
            .map_err(|e| FleetError::Config(format!("malformed announce packet: {e}")))?;
        if pkt.profile != ANNOUNCE_PROFILE {
            return Err(FleetError::Config("unsupported announce profile".into()));
        }
        if pkt.schema != ANNOUNCE_SCHEMA {
            return Err(FleetError::Config("unsupported announce schema".into()));
        }
        if pkt.device_id.trim().is_empty()
            || pkt.model.trim().is_empty()
            || pkt.board_target.trim().is_empty()
            || pkt.api_port == 0
        {
            return Err(FleetError::Config(
                "announce identity fields must be non-empty".into(),
            ));
        }
        Ok(pkt)
    }
}

/// Bound UDP intake that parses announce packets and forwards valid ones
/// to a channel. One background thread; stop by dropping or `stop()`.
pub struct DiscoveryListener {
    /// The bound intake address (hand to devices/simulators).
    pub local_addr: std::net::SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl DiscoveryListener {
    /// Bind on loopback (ephemeral port when `port == 0`).
    pub fn bind_loopback(port: u16, tx: Sender<Announce>) -> Result<Self, FleetError> {
        let sock = UdpSocket::bind(("127.0.0.1", port))?;
        sock.set_read_timeout(Some(std::time::Duration::from_millis(100)))?;
        let local_addr = sock.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let thread = std::thread::Builder::new()
            .name("fleet-discovery-intake".to_string())
            .spawn(move || {
                let mut buf = [0u8; MAX_ANNOUNCE_BYTES];
                loop {
                    if thread_stop.load(Ordering::Relaxed) {
                        break;
                    }
                    match sock.recv_from(&mut buf) {
                        Ok((n, _peer)) => {
                            match buf.get(..n).map(Announce::from_bytes) {
                                Some(Ok(a)) => {
                                    if tx.send(a).is_err() {
                                        break; // receiver gone
                                    }
                                }
                                Some(Err(e)) => {
                                    tracing::debug!(target: "fleet_discovery", "ignored announce: {e}");
                                }
                                None => {
                                    tracing::debug!(target: "fleet_discovery", "ignored truncated announce");
                                }
                            }
                        }
                        Err(ref e)
                            if e.kind() == std::io::ErrorKind::WouldBlock
                                || e.kind() == std::io::ErrorKind::TimedOut =>
                        {
                            // poll loop
                        }
                        Err(e) => {
                            tracing::warn!(target: "fleet_discovery", "intake recv error: {e}");
                            break;
                        }
                    }
                }
            })?;
        Ok(Self {
            local_addr,
            stop,
            thread: Some(thread),
        })
    }

    /// Signal the intake thread to stop (idempotent).
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for DiscoveryListener {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    fn sample_announce() -> Announce {
        Announce {
            profile: ANNOUNCE_PROFILE.to_string(),
            schema: ANNOUNCE_SCHEMA,
            device_id: "sim-am1-s9-00".to_string(),
            model: "S9".to_string(),
            hostname: "miner-sim-00".to_string(),
            ip: "127.0.0.1".to_string(),
            api_port: 41000,
            mac: "02:00:00:00:00:00".to_string(),
            board_target: "am1-s9".to_string(),
            sw_version: "0.9.0-sim".to_string(),
            enrolled: false,
            cert_sha256: String::new(),
        }
    }

    #[test]
    fn announce_accepts_additive_enroll_fields_and_old_packets() {
        // New-style packet with enrollment hint fields parses.
        let mut a = sample_announce();
        a.enrolled = true;
        a.cert_sha256 = "ab".repeat(32);
        let raw = serde_json::to_vec(&a).expect("ser");
        assert!(Announce::from_bytes(&raw).is_ok());
        // Old-style packet WITHOUT the fields still parses (serde-default).
        let old = br#"{"profile":"dcentos.fleet-announce/v1","schema":1,"device_id":"d","model":"S9","hostname":"h","ip":"127.0.0.1","api_port":4100,"mac":"02:00:00:00:00:00","board_target":"am1-s9","sw_version":"0.9.0"}"#;
        let parsed = Announce::from_bytes(old).expect("old packet parses");
        assert!(!parsed.enrolled && parsed.cert_sha256.is_empty());
        // Unknown field still refused.
        let mut text = String::from_utf8(old.to_vec()).expect("utf8");
        text = text.replace('}', ",\"rogue\":1}");
        assert!(Announce::from_bytes(text.as_bytes()).is_err());
    }

    #[test]
    fn announce_round_trips_and_validates() {
        let a = sample_announce();
        let raw = serde_json::to_vec(&a).expect("ser");
        let back = Announce::from_bytes(&raw).expect("valid");
        assert_eq!(a, back);
    }

    #[test]
    fn wrong_profile_is_refused() {
        let mut a = sample_announce();
        a.profile = "vendor.discovery/v1".to_string();
        let raw = serde_json::to_vec(&a).expect("ser");
        assert!(Announce::from_bytes(&raw).is_err());
    }

    #[test]
    fn listener_receives_a_local_announce_datagram() {
        let (tx, rx) = mpsc::channel();
        let mut listener = DiscoveryListener::bind_loopback(0, tx).expect("bind");
        let sock = UdpSocket::bind(("127.0.0.1", 0)).expect("client bind");
        let pkt = serde_json::to_vec(&sample_announce()).expect("ser");
        sock.send_to(&pkt, listener.local_addr).expect("send");

        let got = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("announce arrives");
        assert_eq!(got.device_id, "sim-am1-s9-00");
        assert_eq!(got.board_target, "am1-s9");
        listener.stop();
    }

    #[test]
    fn listener_ignores_garbage_and_keeps_listening() {
        let (tx, rx) = mpsc::channel();
        let mut listener = DiscoveryListener::bind_loopback(0, tx).expect("bind");
        let sock = UdpSocket::bind(("127.0.0.1", 0)).expect("client bind");
        sock.send_to(b"not json at all", listener.local_addr)
            .expect("send garbage");
        assert!(rx
            .recv_timeout(std::time::Duration::from_millis(300))
            .is_err());
        let pkt = serde_json::to_vec(&sample_announce()).expect("ser");
        sock.send_to(&pkt, listener.local_addr).expect("send good");
        assert!(rx.recv_timeout(std::time::Duration::from_secs(5)).is_ok());
        listener.stop();
    }
}

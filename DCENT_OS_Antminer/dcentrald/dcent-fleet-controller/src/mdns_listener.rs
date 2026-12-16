//! Real mDNS multicast listener ( / R3 §1.3) — cargo feature
//! `mdns`, DEFAULT OFF.
//!
//! Joins 224.0.0.251:5353 and feeds every decoded DCENT announce into the
//! SAME `mpsc<Announce>` channel the loopback JSON intake uses → one
//! `ingest_loop` → one [`crate::inventory::Inventory`]. The pure wire
//! decoder lives in [`crate::mdns`] (always compiled, unit-tested without
//! sockets); this module is only the socket plumbing.
//!
//! Why feature-gated (E4 §6 honored): binding 5353 without SO_REUSEADDR
//! collides with Bonjour/mDNSResponder on Windows hosts, and same-host
//! multicast loopback delivery is OS/adapter-dependent — the loopback
//! unicast JSON path stays the CI default. `socket2` is needed for
//! `SO_REUSEADDR` (std `UdpSocket` has no `set_reuse_address`); it is
//! ALREADY in the workspace lock (0.6.5, transitive) — this feature adds
//! a dep-list row only, ZERO new `[[package]]` entries (C1-F5 law; if the
//! lock ever churns beyond the controller's own edge, STOP and report).
//!
//! Egress posture (C2-F3): RECEIVE-ONLY. This listener never dials the
//! announced address — it holds no [`crate::egress::EgressGuard`] and can
//! create no outbound connection. Auto-probe on announce is forbidden by
//! design; status collection stays on the operator-configured poll loop.
//!
//! Security posture: announcements are UNAUTHENTICATED metadata. They can
//! only grow the "seen, unverified" inventory (verified=false until
//! enrollment); burst-collapse coalescing and the strict decoder bound the
//! spoof surface; a re-addressed ENROLLED device raises a
//! `device_readdressed` alert in the ingest path for operator adjudication.

use crate::discovery::Announce;
use crate::error::FleetError;
use crate::mdns::{decode_dcent_announce, MdnsDecodeError};
use socket2::{Domain, Protocol, Type};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::time::Duration;

/// Read timeout for the poll loop (identical in shape to
/// `DiscoveryListener` — stop-flag + join).
const READ_TIMEOUT: Duration = Duration::from_millis(100);

/// Bind/interface configuration. Defaults: the mDNS group on port 5353,
/// interface INADDR_ANY (operator-pinnable via [`MdnsConfig::with_interface`]).
#[derive(Debug, Clone)]
pub struct MdnsConfig {
    pub group: Ipv4Addr,
    pub port: u16,
    pub interface: Ipv4Addr,
}

impl Default for MdnsConfig {
    fn default() -> Self {
        Self {
            group: crate::mdns::MDNS_GROUP_ADDR,
            port: crate::mdns::MDNS_PORT,
            interface: Ipv4Addr::UNSPECIFIED,
        }
    }
}

impl MdnsConfig {
    /// Pin the multicast interface (default INADDR_ANY).
    pub fn with_interface(mut self, interface: Ipv4Addr) -> Self {
        self.interface = interface;
        self
    }

    fn bind_addr(&self) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, self.port)
    }
}

/// Observability counters (feature-gated module health; rendered by tests
/// and tracing, not by /metrics — the listener is transport, not fleet
/// state).
#[derive(Debug, Default)]
pub struct MdnsStats {
    pub datagrams: AtomicU64,
    pub ignored: AtomicU64,
    pub announced: AtomicU64,
}

/// A running multicast listener. One background thread; stop by dropping
/// or `stop()`.
pub struct MdnsListener {
    /// The bound address (0.0.0.0:5353 unless configured otherwise).
    pub local_addr: SocketAddr,
    /// Health counters.
    pub stats: Arc<MdnsStats>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl MdnsListener {
    /// Join the default group (224.0.0.251:5353, INADDR_ANY).
    pub fn bind(tx: Sender<Announce>) -> Result<Self, FleetError> {
        Self::bind_with(&MdnsConfig::default(), tx)
    }

    /// socket2 setup: SO_REUSEADDR (required on Windows where Bonjour
    /// holds 5353; harmless on Linux) → bind → convert to std UdpSocket →
    /// join group + loopback delivery + TTL 1.
    pub fn bind_with(config: &MdnsConfig, tx: Sender<Announce>) -> Result<Self, FleetError> {
        let socket = socket2::Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_reuse_address(true)?;
        socket.bind(&config.bind_addr().into())?;
        let sock: UdpSocket = socket.into();
        sock.join_multicast_v4(&config.group, &config.interface)?;
        // Same-host sim delivery (loopback) + single-hop scope.
        sock.set_multicast_loop_v4(true)?;
        sock.set_multicast_ttl_v4(1)?;
        sock.set_read_timeout(Some(READ_TIMEOUT))?;
        let local_addr = sock.local_addr()?;

        let stop = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(MdnsStats::default());
        let thread_stop = Arc::clone(&stop);
        let thread_stats = Arc::clone(&stats);
        let thread = std::thread::Builder::new()
            .name("fleet-mdns-listener".to_string())
            .spawn(move || {
                let mut buf = [0u8; crate::mdns::MAX_MDNS_PACKET_BYTES];
                loop {
                    if thread_stop.load(Ordering::Relaxed) {
                        break;
                    }
                    match sock.recv_from(&mut buf) {
                        Ok((n, _peer)) => {
                            if let Some(raw) = buf.get(..n) {
                                thread_stats.datagrams.fetch_add(1, Ordering::Relaxed);
                                match process_datagram(raw) {
                                    Some(announce) => {
                                        thread_stats.announced.fetch_add(1, Ordering::Relaxed);
                                        if tx.send(announce).is_err() {
                                            break; // receiver gone
                                        }
                                    }
                                    None => {
                                        thread_stats.ignored.fetch_add(1, Ordering::Relaxed);
                                    }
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
                            tracing::warn!(target: "fleet_mdns", "recv error: {e}");
                            break;
                        }
                    }
                }
            })?;
        Ok(Self {
            local_addr,
            stats,
            stop,
            thread: Some(thread),
        })
    }

    /// Signal the listener thread to stop (idempotent).
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for MdnsListener {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Datagram → [`Announce`] translation through the pure decoder; `None`
/// means ignored (foreign/malformed) — logged at debug, never fatal.
/// Shared by the socket loop and the socketless tests.
pub fn process_datagram(raw: &[u8]) -> Option<Announce> {
    match decode_dcent_announce(raw) {
        Ok(announce) => Some(announce),
        Err(MdnsDecodeError::ForeignService) => {
            tracing::debug!(target: "fleet_mdns", "skipped foreign mDNS service");
            None
        }
        Err(e) => {
            tracing::debug!(target: "fleet_mdns", "ignored mDNS datagram: {e}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// GOLDEN vector (same hex as `crate::mdns` tests / the daemon / the
    /// sim emitter — three producers, one profile).
    const GOLDEN_MDNS_PACKET_HEX: &str = "000084000000000400000000085f6463656e746f73045f756470056c6f63616c00000c00010000007800200a6463656e746f732d6262085f6463656e746f73045f756470056c6f63616c000a6463656e746f732d6262085f6463656e746f73045f756470056c6f63616c0000218001000000780018000000001f900a6463656e746f732d6262056c6f63616c000a6463656e746f732d6262085f6463656e746f73045f756470056c6f63616c00001080010000007800e3176d6f64656c3d416e746d696e6572205331396a2050726f0f706c6174666f726d3d616d332d62620d69703d3139322e302e322e3739156d61633d41413a42423a43433a44443a45453a46460d6170695f706f72743d383038300f6463656e7472616c643d616c69766508736368656d613d3113626f6172645f7461726765743d616d332d62621073775f76657273696f6e3d302e392e304a6465766963655f69643d356632623863316430653361343766363930386162633132333435363738393064656164626565666330666665653031323334353637383961626364656630310a6463656e746f732d6262056c6f63616c0000018001000000780004c000024f";

    fn hex_decode(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(s.get(i..i + 2).unwrap_or(""), 16).expect("hex"))
            .collect()
    }

    #[test]
    fn process_datagram_passes_golden_and_ignores_noise() {
        let golden = hex_decode(GOLDEN_MDNS_PACKET_HEX);
        let announce = process_datagram(&golden).expect("golden translates");
        assert_eq!(announce.board_target, "am3-bb");
        // Garbage and foreign traffic are ignored (None), never fatal.
        assert!(process_datagram(b"not dns at all").is_none());
        assert!(process_datagram(&[0u8; 12]).is_none());
    }

    /// Default config law: the documented group/port, interface any.
    #[test]
    fn default_config_is_the_documented_group_and_port() {
        let config = MdnsConfig::default();
        assert_eq!(config.group, crate::mdns::MDNS_GROUP_ADDR);
        assert_eq!(config.port, 5353);
        assert_eq!(config.interface, Ipv4Addr::UNSPECIFIED);
        let pinned = MdnsConfig::default().with_interface(Ipv4Addr::new(192, 168, 1, 10));
        assert_eq!(pinned.interface, Ipv4Addr::new(192, 168, 1, 10));
        assert_eq!(pinned.bind_addr().port(), 5353);
    }

    /// OPT-IN live join/loopback IT (env `DCENT_FLEET_MDNS_IT=1`): binds
    /// the real group with SO_REUSEADDR and receives a same-host looped
    /// multicast sent from an ephemeral socket. Not part of the default
    /// suite — same-host multicast delivery is OS/adapter-dependent (the
    /// documented Windows-host gap); run it on a dev bench or WSL.
    #[test]
    #[ignore = "opt-in: same-host multicast loopback is OS/adapter-dependent (set DCENT_FLEET_MDNS_IT=1)"]
    fn live_multicast_join_and_loopback_delivery() {
        if std::env::var("DCENT_FLEET_MDNS_IT").ok().as_deref() != Some("1") {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let mut listener = MdnsListener::bind(tx).expect("join group");
        let sender = UdpSocket::bind(("0.0.0.0", 0)).expect("ephemeral sender");
        sender.set_multicast_loop_v4(true).expect("loop");
        sender
            .set_multicast_ttl_v4(1)
            .expect("ttl");
        let golden = hex_decode(GOLDEN_MDNS_PACKET_HEX);
        let mut sent = 0;
        for _ in 0..5 {
            if sender
                .send_to(
                    &golden,
                    SocketAddrV4::new(crate::mdns::MDNS_GROUP_ADDR, crate::mdns::MDNS_PORT),
                )
                .is_ok()
            {
                sent += 1;
            }
        }
        let got = rx.recv_timeout(Duration::from_secs(10));
        listener.stop();
        let announce = got.expect("looped multicast reaches the listener");
        assert_eq!(announce.board_target, "am3-bb");
        assert!(sent > 0);
    }
}

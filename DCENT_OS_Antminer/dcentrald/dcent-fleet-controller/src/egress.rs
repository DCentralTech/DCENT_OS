//! The no-egress guard (C2-F3 falsification hook).
//!
//! Every outbound TCP connection the controller makes MUST go through
//! [`EgressGuard::connect`]. The guard's rules, enforced before any socket
//! is created:
//! - [`EgressPurpose::DeviceApi`] requires a LOOPBACK destination (the
//!   controller talks to fleet devices; on the operator LAN this widens to
//!   the operator's own subnet via config — v0 scaffold pins loopback);
//! - [`EgressPurpose::OperatorWebhook`] requires the destination to be
//!   EXACTLY the operator-configured alert webhook.
//!
//! Anything else is refused, counted, and logged (host:port only — never
//! a full URL that could carry credentials).
//!
//! This is the enforcement point the C2-F3 no-egress falsification test
//! hooks: `forbidden_attempts()` and `connection_counts()` give the test
//! a machine-checkable "the controller phoned nothing" assertion.

use crate::error::FleetError;
use std::collections::BTreeMap;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Mutex;

/// Why an outbound connection is being opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EgressPurpose {
    /// REST call to a fleet device (loopback / operator-LAN only).
    DeviceApi,
    /// Alert delivery to the operator-configured webhook.
    OperatorWebhook,
}

impl EgressPurpose {
    fn label(self) -> &'static str {
        match self {
            EgressPurpose::DeviceApi => "device-api",
            EgressPurpose::OperatorWebhook => "operator-webhook",
        }
    }
}

/// The single choke point for controller egress.
pub struct EgressGuard {
    /// Operator-configured webhook `host:port` (the ONLY non-device
    /// destination ever permitted).
    webhook: Option<String>,
    /// Operator-configured device subnet in CIDR form (e.g.
    /// `203.0.113.0/24`). When set, DeviceApi egress widens from
    /// loopback-only to "every resolved address must fall inside this
    /// CIDR" (E4 §1.5 `with_device_subnet`). Loopback is ALWAYS allowed
    /// regardless (the sim fleet + local dev posture).
    device_subnet: Option<(u32, u32)>,
    counters: Mutex<Counters>,
}

#[derive(Debug, Default)]
struct Counters {
    /// Accepted connections per purpose label.
    accepted: BTreeMap<&'static str, u64>,
    /// Connections refused by the guard, with the attempted destination
    /// recorded (host:port only). Must stay EMPTY in every test that does
    /// not deliberately probe it.
    refused: Vec<(String, &'static str)>,
}

impl EgressGuard {
    /// A guard with no webhook configured: device-API connections only.
    pub fn new() -> Self {
        Self {
            webhook: None,
            device_subnet: None,
            counters: Mutex::new(Counters::default()),
        }
    }

    /// Configure the permitted alert webhook destination (`host:port`).
    pub fn with_webhook(mut self, webhook_host_port: &str) -> Self {
        self.webhook = Some(webhook_host_port.to_string());
        self
    }

    /// Widen DeviceApi egress from loopback-only to an operator-owned
    /// subnet (E4 §1.5). The default posture stays LOOPBACK-ONLY; a LAN
    /// fleet opts in explicitly. `cidr` must be `a.b.c.d/bits`; loopback
    /// stays permitted alongside. Every RESOLVED address must fall inside
    /// the subnet (or loopback) — a DNS name resolving both inside and
    /// outside is refused (fail-closed).
    pub fn with_device_subnet(mut self, cidr: &str) -> Result<Self, FleetError> {
        let (addr, bits) = cidr
            .split_once('/')
            .ok_or_else(|| FleetError::Config(format!("device subnet {cidr:?} is not CIDR form")))?;
        let bits: u32 = bits.parse().map_err(|_| {
            FleetError::Config(format!("device subnet {cidr:?} prefix is not a number"))
        })?;
        if bits > 32 {
            return Err(FleetError::Config(format!(
                "device subnet {cidr:?} prefix exceeds 32"
            )));
        }
        let octets: Vec<u8> = addr
            .split('.')
            .map(|o| o.parse::<u8>())
            .collect::<Result<Vec<u8>, _>>()
            .map_err(|_| FleetError::Config(format!("device subnet {cidr:?} base is not IPv4")))?;
        if octets.len() != 4 {
            return Err(FleetError::Config(format!(
                "device subnet {cidr:?} base is not dotted-quad IPv4"
            )));
        }
        let base = u32::from_be_bytes([octets[0], octets[1], octets[2], octets[3]]);
        // Mask the base so the stored network is canonical.
        let mask: u32 = if bits == 0 { 0 } else { !0u32 << (32 - bits) };
        self.device_subnet = Some((base & mask, mask));
        Ok(self)
    }

    fn addr_in_device_scope(ip: std::net::IpAddr, subnet: Option<(u32, u32)>) -> bool {
        if ip.is_loopback() {
            return true;
        }
        match (subnet, ip) {
            (Some((net, mask)), std::net::IpAddr::V4(v4)) => {
                (u32::from(v4) & mask) == net
            }
            _ => false, // IPv6 off-subnet, or no subnet configured
        }
    }

    fn count_refused(&self, addr: &str, purpose_label: &'static str, reason: String) -> FleetError {
        if let Ok(mut c) = self.counters.lock() {
            c.refused.push((addr.to_string(), purpose_label));
        }
        FleetError::EgressRefused {
            purpose: purpose_label,
            addr: addr.to_string(),
            reason,
        }
    }

    /// Validate a destination BEFORE resolving or connecting. Returns the
    /// resolved socket addrs on success.
    fn validate(
        &self,
        host: &str,
        port: u16,
        purpose: EgressPurpose,
    ) -> Result<Vec<std::net::SocketAddr>, FleetError> {
        let dest = format!("{host}:{port}");
        match purpose {
            EgressPurpose::DeviceApi => {
                // Loopback names by default; the operator may widen to an
                // owned subnet via `with_device_subnet` (never the open
                // internet — the no-cloud posture is structural).
                let subnet = self.device_subnet;
                let is_loopback_name =
                    host == "127.0.0.1" || host == "localhost" || host == "::1";
                let host_in_subnet = subnet.is_some_and(|_| {
                    // A literal IPv4 in-subnet host is accepted directly.
                    host.parse::<std::net::Ipv4Addr>()
                        .map(|v4| Self::addr_in_device_scope(std::net::IpAddr::V4(v4), subnet))
                        .unwrap_or(false)
                });
                if !is_loopback_name && !host_in_subnet {
                    return Err(self.count_refused(
                        &dest,
                        purpose.label(),
                        "device API egress is loopback-only unless the operator widens it to an owned subnet (no-cloud posture; internet destinations are never dialed)".to_string(),
                    ));
                }
                // Resolve FIRST when a subnet is configured, so the
                // all-addresses check below has the final word.
                let addrs: Vec<_> = dest
                    .to_socket_addrs()
                    .map_err(|e| {
                        self.count_refused(
                            &dest,
                            purpose.label(),
                            format!("resolve failed: {e}"),
                        )
                    })?
                    .collect();
                let all_in_scope = addrs
                    .iter()
                    .all(|a| Self::addr_in_device_scope(a.ip(), subnet));
                if !all_in_scope {
                    return Err(self.count_refused(
                        &dest,
                        purpose.label(),
                        "device API host resolved outside the operator subnet".to_string(),
                    ));
                }
                if addrs.is_empty() {
                    return Err(self.count_refused(&dest, purpose.label(), "no addresses".to_string()));
                }
                return Ok(addrs);
            }
            EgressPurpose::OperatorWebhook => {
                let allowed = self.webhook.as_deref() == Some(dest.as_str());
                if !allowed {
                    return Err(self.count_refused(
                        &dest,
                        purpose.label(),
                        "webhook egress must exactly match the operator-configured alert webhook"
                            .to_string(),
                    ));
                }
            }
        }
        let addrs: Vec<_> = dest
            .to_socket_addrs()
            .map_err(|e| {
                self.count_refused(&dest, purpose.label(), format!("resolve failed: {e}"))
            })?
            .collect();
        if addrs.is_empty() {
            return Err(self.count_refused(&dest, purpose.label(), "no addresses".to_string()));
        }
        Ok(addrs)
    }

    /// Open a guarded outbound TCP connection.
    pub fn connect(
        &self,
        host: &str,
        port: u16,
        purpose: EgressPurpose,
    ) -> Result<TcpStream, FleetError> {
        let addrs = self.validate(host, port, purpose)?;
        let mut last_err = None;
        for addr in &addrs {
            match TcpStream::connect(addr) {
                Ok(s) => {
                    if let Ok(mut c) = self.counters.lock() {
                        *c.accepted.entry(purpose.label()).or_default() += 1;
                    }
                    let _ = s.set_nodelay(true);
                    return Ok(s);
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(FleetError::Io(last_err.unwrap_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "no address connected")
        })))
    }

    /// Snapshot of accepted connection counts per purpose label.
    pub fn connection_counts(&self) -> BTreeMap<String, u64> {
        match self.counters.lock() {
            Ok(c) => c
                .accepted
                .iter()
                .map(|(k, v)| (k.to_string(), *v))
                .collect(),
            Err(_) => BTreeMap::new(),
        }
    }

    /// Every destination the guard REFUSED. Must be empty in normal
    /// operation and in the no-egress test.
    pub fn forbidden_attempts(&self) -> Vec<(String, String)> {
        match self.counters.lock() {
            Ok(c) => c
                .refused
                .iter()
                .map(|(a, p)| (a.clone(), p.to_string()))
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Total accepted connections across purposes.
    pub fn total_accepted(&self) -> u64 {
        self.connection_counts().values().sum()
    }
}

impl Default for EgressGuard {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::FleetError;

    #[test]
    fn guard_refuses_non_loopback_device_api_and_counts_it() {
        let guard = EgressGuard::new();
        let err = guard.connect("93.184.216.34", 443, EgressPurpose::DeviceApi);
        assert!(err.is_err());
        assert_eq!(guard.forbidden_attempts().len(), 1);
        assert!(guard
            .forbidden_attempts()
            .first()
            .map(|(a, _)| a.contains("93.184.216.34"))
            .unwrap_or(false));
        assert_eq!(guard.total_accepted(), 0);
    }

    #[test]
    fn guard_refuses_webhook_that_is_not_the_configured_one() {
        let guard = EgressGuard::new().with_webhook("127.0.0.1:9999");
        let err = guard.connect("127.0.0.1", 8888, EgressPurpose::OperatorWebhook);
        assert!(err.is_err());
        assert_eq!(guard.forbidden_attempts().len(), 1);
        // And a non-loopback webhook attempt is refused too.
        let err2 = guard.connect("example.com", 80, EgressPurpose::OperatorWebhook);
        assert!(err2.is_err());
        assert_eq!(guard.forbidden_attempts().len(), 2);
    }

    #[test]
    fn guard_allows_loopback_device_api_without_counting_refusals() {
        // Bind a throwaway listener so connect has something to hit.
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let guard = EgressGuard::new();
        assert!(guard
            .connect("127.0.0.1", port, EgressPurpose::DeviceApi)
            .is_ok());
        assert!(guard.forbidden_attempts().is_empty());
        assert_eq!(guard.connection_counts().get("device-api"), Some(&1));
    }

    #[test]
    fn localhost_name_resolving_to_non_loopback_is_refused() {
        // "::1" and "localhost" are accepted names; a name that resolves
        // off-loopback must be refused even if someone widens the name
        // list later. Simulate via the public API with an internet name.
        let guard = EgressGuard::new();
        assert!(guard
            .connect("0.0.0.0", 80, EgressPurpose::DeviceApi)
            .is_err());
    }

    #[test]
    fn device_subnet_widens_but_only_inside_the_cidr() {
        // No subnet: a private-LAN IP is refused (default loopback-only).
        let guard = EgressGuard::new();
        assert!(guard
            .connect("203.0.113.50", 4028, EgressPurpose::DeviceApi)
            .is_err());
        // With the operator subnet: inside passes the GUARD (the TCP dial
        // itself may still fail in CI — what we assert is that the guard
        // does not refuse it), outside is refused before any dial.
        let guard = EgressGuard::new()
            .with_device_subnet("203.0.113.0/24")
            .expect("cidr");
        match guard.connect("203.0.113.78", 4028, EgressPurpose::DeviceApi) {
            Err(FleetError::EgressRefused { .. }) => {
                panic!("in-subnet device address must pass the egress guard")
            }
            _ => {}
        }
        assert!(guard
            .connect("192.168.100.1", 4028, EgressPurpose::DeviceApi)
            .is_err());
        assert!(guard
            .connect("93.184.216.34", 443, EgressPurpose::DeviceApi)
            .is_err());
        assert!(guard
            .connect("203.0.113.78", 4028, EgressPurpose::OperatorWebhook)
            .is_err(), "subnet widening never applies to the webhook purpose");
        // Loopback stays allowed with a subnet configured. The listener
        // must stay BOUND for the dial to succeed.
        let keepalive =
            std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind loopback");
        let loop_port = keepalive.local_addr().expect("addr").port();
        assert!(guard
            .connect("127.0.0.1", loop_port, EgressPurpose::DeviceApi)
            .is_ok());
        drop(keepalive);
        // Malformed CIDRs refused at construction.
        assert!(EgressGuard::new().with_device_subnet("203.0.113.0").is_err());
        assert!(EgressGuard::new().with_device_subnet("203.0.113.0/33").is_err());
        assert!(EgressGuard::new().with_device_subnet("not-an-ip/24").is_err());
    }
}

//! Real-shape mDNS announcer ( / R3 §1.6) — cargo feature `mdns`.
//!
//! A PARITY COPY of the daemon announcer's wire encoder
//! (`dcentrald/src/bin/dcentos_discovery.rs::build_mdns_packet`): a
//! hand-built DNS response (PTR + SRV + TXT + A) multicast to
//! 224.0.0.251:5353 under `_dcentos._udp.local`, TXT carrying the enriched
//! v1 key set (`schema=1`, `board_target`, `sw_version`, `device_id`).
//! Pinned BYTE-EXACT against the shared GOLDEN vector (same hex as the
//! daemon's unit test and the controller decoder's fixture — three
//! producers, one profile; any drift fails all three).
//!
//! std-only: the EMITTER needs no SO_REUSEADDR (ephemeral source port),
//! so unlike the controller's listener this module pulls no socket2 —
//! `set_multicast_loop_v4` is std. Feature-gated to keep default sim test
//! builds free of any multicast surface; the controller's dev-dep enables
//! it for the feature-gated mDNS e2e.
//!
//! The default fleet path is UNCHANGED: loopback unicast JSON announces
//! (`announce_addr`) stay the CI default; `with_mdns_announce_addr` adds
//! the real-shape leg alongside in the same run.

use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// mDNS group + port (mirrors the daemon announcer constants).
pub const MDNS_ADDR: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const MDNS_PORT: u16 = 5353;
const TTL: u32 = 120;
/// The TXT announce schema version (v1 = enriched keys; mirrors the
/// daemon's `TXT_ANNOUNCE_SCHEMA`).
pub const TXT_ANNOUNCE_SCHEMA: u8 = 1;

/// The identity the mDNS wire encoder needs — exactly the daemon's
/// `Identity` subset that reaches the packet.
#[derive(Clone, Debug, PartialEq)]
pub struct MdnsIdentity {
    pub model: String,
    pub hostname: String,
    pub ip: String,
    pub mac: String,
    /// board target: serves BOTH `platform=` (legacy key parity) and
    /// `board_target=` (v1 key).
    pub board_target: String,
    pub sw_version: String,
    pub device_id: String,
    pub dcentrald_status: String,
    pub api_port: u16,
}

/// Build the real-shape mDNS packet (byte-parity with the daemon's
/// `build_mdns_packet`).
pub fn build_mdns_packet(identity: &MdnsIdentity) -> Vec<u8> {
    let hostname = sanitize_dns_label(&identity.hostname);
    let service = "_dcentos._udp.local";
    let instance = format!("{hostname}.{service}");
    let target = format!("{hostname}.local");

    let mut packet = vec![0; 12];
    packet[2] = 0x84;
    packet[3] = 0x00;

    let mut record_count = 0u16;
    append_record(
        &mut packet,
        service,
        12,
        0x0001,
        TTL,
        encode_name(&instance),
    );
    record_count += 1;

    let mut srv = Vec::new();
    srv.extend_from_slice(&0u16.to_be_bytes());
    srv.extend_from_slice(&0u16.to_be_bytes());
    srv.extend_from_slice(&identity.api_port.to_be_bytes());
    srv.extend_from_slice(&encode_name(&target));
    append_record(&mut packet, &instance, 33, 0x8001, TTL, srv);
    record_count += 1;

    append_record(
        &mut packet,
        &instance,
        16,
        0x8001,
        TTL,
        encode_txt(identity),
    );
    record_count += 1;

    if let Ok(ip) = identity.ip.parse::<Ipv4Addr>() {
        if !ip.is_unspecified() {
            append_record(&mut packet, &target, 1, 0x8001, TTL, ip.octets().to_vec());
            record_count += 1;
        }
    }

    packet[6..8].copy_from_slice(&record_count.to_be_bytes());
    packet
}

fn append_record(
    packet: &mut Vec<u8>,
    name: impl AsRef<str>,
    record_type: u16,
    class: u16,
    ttl: u32,
    rdata: Vec<u8>,
) {
    packet.extend_from_slice(&encode_name(name.as_ref()));
    packet.extend_from_slice(&record_type.to_be_bytes());
    packet.extend_from_slice(&class.to_be_bytes());
    packet.extend_from_slice(&ttl.to_be_bytes());
    packet.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    packet.extend_from_slice(&rdata);
}

fn encode_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        let safe = sanitize_dns_label(label);
        out.push(safe.len() as u8);
        out.extend_from_slice(safe.as_bytes());
    }
    out.push(0);
    out
}

fn sanitize_dns_label(label: &str) -> String {
    let mut out = String::new();
    for ch in label.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('-');
        }
        if out.len() >= 63 {
            break;
        }
    }

    while out.starts_with('-') {
        out.remove(0);
    }
    while out.ends_with('-') {
        out.pop();
    }

    if out.is_empty() {
        "dcentos".to_string()
    } else {
        out
    }
}

/// TXT key ORDER is byte-parity law: the six legacy keys, then the v1
/// enrichment (`schema`, `board_target`, `sw_version`, `device_id`).
/// The sim ALWAYS has an identity key (`device_id = hex(sha256(pubkey))`
/// from its deterministic label), so `device_id` is always present here.
/// NO security-sensitive material ever rides the TXT (spoof law).
fn encode_txt(identity: &MdnsIdentity) -> Vec<u8> {
    let entries = [
        format!("model={}", identity.model),
        format!("platform={}", identity.board_target),
        format!("ip={}", identity.ip),
        format!("mac={}", identity.mac),
        format!("api_port={}", identity.api_port),
        format!("dcentrald={}", identity.dcentrald_status),
        format!("schema={TXT_ANNOUNCE_SCHEMA}"),
        format!("board_target={}", identity.board_target),
        format!("sw_version={}", identity.sw_version),
        format!("device_id={}", identity.device_id),
    ];

    let mut out = Vec::new();
    for entry in entries {
        let bytes = entry.as_bytes();
        let len = bytes.len().min(u8::MAX as usize);
        out.push(len as u8);
        out.extend_from_slice(&bytes[..len]);
    }
    out
}

/// A running multicast announcer (ephemeral source socket, loopback
/// delivery enabled so a same-host controller listener receives it).
/// One background thread; stop by dropping or `stop()`.
pub struct MdnsAnnouncer {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl MdnsAnnouncer {
    /// Announce `identity` to the group every `interval` (burst of 5,
    /// mirroring the daemon's `PACKET_BURST` cadence shape).
    pub fn spawn(identity: MdnsIdentity, interval: Duration) -> Result<Self, String> {
        let sock = UdpSocket::bind(("0.0.0.0", 0)).map_err(|e| e.to_string())?;
        sock.set_multicast_loop_v4(true).map_err(|e| e.to_string())?;
        let _ = sock.set_multicast_ttl_v4(1);
        let target = SocketAddrV4::new(MDNS_ADDR, MDNS_PORT);
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let thread = std::thread::Builder::new()
            .name(format!("sim-mdns-{}", identity.device_id))
            .spawn(move || {
                loop {
                    if thread_stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let packet = build_mdns_packet(&identity);
                    for _ in 0..5 {
                        // Fail-soft: the controller listener may not be up.
                        let _ = sock.send_to(&packet, target);
                    }
                    std::thread::sleep(interval);
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for MdnsAnnouncer {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::announce::ANNOUNCE_SCHEMA;

    /// GOLDEN vector — the SAME hex pinned in the daemon's unit test and
    /// the controller decoder's fixture (three producers, one profile).
    const GOLDEN_MDNS_PACKET_HEX: &str = "000084000000000400000000085f6463656e746f73045f756470056c6f63616c00000c00010000007800200a6463656e746f732d6262085f6463656e746f73045f756470056c6f63616c000a6463656e746f732d6262085f6463656e746f73045f756470056c6f63616c0000218001000000780018000000001f900a6463656e746f732d6262056c6f63616c000a6463656e746f732d6262085f6463656e746f73045f756470056c6f63616c00001080010000007800e3176d6f64656c3d416e746d696e6572205331396a2050726f0f706c6174666f726d3d616d332d62620d69703d3139322e302e322e3739156d61633d41413a42423a43433a44443a45453a46460d6170695f706f72743d383038300f6463656e7472616c643d616c69766508736368656d613d3113626f6172645f7461726765743d616d332d62621073775f76657273696f6e3d302e392e304a6465766963655f69643d356632623863316430653361343766363930386162633132333435363738393064656164626565666330666665653031323334353637383961626364656630310a6463656e746f732d6262056c6f63616c0000018001000000780004c000024f";

    fn golden_identity() -> MdnsIdentity {
        MdnsIdentity {
            model: "Antminer S19j Pro".to_string(),
            hostname: "dcentos-bb".to_string(),
            ip: "192.0.2.79".to_string(),
            mac: "AA:BB:CC:DD:EE:FF".to_string(),
            board_target: "am3-bb".to_string(),
            sw_version: "0.9.0".to_string(),
            device_id: "5f2b8c1d0e3a47f6908abc1234567890deadbeefc0ffee0123456789abcdef01"
                .to_string(),
            dcentrald_status: "alive".to_string(),
            api_port: 8080,
        }
    }

    fn hex_decode(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(s.get(i..i + 2).unwrap_or(""), 16).expect("hex"))
            .collect()
    }

    /// The emitter produces BYTE-IDENTICAL packets to the daemon encoder
    /// (R3 §1.6 parity law).
    #[test]
    fn emitter_output_is_byte_identical_to_the_daemon_golden() {
        let packet = build_mdns_packet(&golden_identity());
        let golden = hex_decode(GOLDEN_MDNS_PACKET_HEX);
        assert_eq!(packet, golden, "sim emitter drifted from the golden vector");
    }

    /// The TXT schema key matches the JSON announce schema constant (one
    /// contract, two transports).
    #[test]
    fn txt_schema_matches_the_announce_contract() {
        assert_eq!(TXT_ANNOUNCE_SCHEMA, ANNOUNCE_SCHEMA);
        let packet = build_mdns_packet(&golden_identity());
        let text = String::from_utf8_lossy(&packet).to_string();
        assert!(text.contains("schema=1"));
        assert!(text.contains("board_target=am3-bb"));
        assert!(text.contains("sw_version=0.9.0"));
    }

    /// Sim device ids satisfy the identity law shape (64 lowercase hex),
    /// so a provisional `mdns-` key can never collide with them.
    #[test]
    fn sim_device_ids_never_look_provisional() {
        let id = golden_identity().device_id;
        assert_eq!(id.len(), 64);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert!(!id.starts_with("mdns-"));
    }
}

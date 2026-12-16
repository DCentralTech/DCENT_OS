//! Real-mDNS wire decoder + fleet-announce translator ( / R3 §1.3).
//!
//! PURE module — no sockets, no I/O, always compiled (the socket listener
//! that feeds it lives in [`crate::mdns_listener`], feature-gated `mdns`).
//! The device announcer (`dcentrald/src/bin/dcentos_discovery.rs`)
//! multicasts hand-built DNS responses (PTR + SRV + TXT + A) to
//! 224.0.0.251:5353 under `_dcentos._udp.local`; this module parses that
//! exact wire form and translates it into the SAME
//! [`crate::discovery::Announce`] the loopback JSON intake uses, so both
//! transports feed one inventory.
//!
//! Contract laws pinned here:
//! - **Tolerant decoder, strict fields.** Foreign mDNS traffic WILL appear
//!   on 5353 (avahi, Bonjour, other services): unknown services are
//!   skipped, compressed names are decoded (never emitted by our announcer
//!   but common on the LAN), malformed packets are counted and dropped —
//!   the caller never sees a panic.
//! - **TXT is forward-tolerant.** Unknown TXT keys are ignored by design
//!   (unlike the JSON path's `deny_unknown_fields`): TXT is the extensible
//!   mDNS surface, and old/new firmware must coexist mid-rollout.
//! - **`schema` versioning.** v0 (legacy TXT, no `schema` key) and v1
//!   (`schema=1` carrying `board_target`/`sw_version`/`device_id`) are both
//!   accepted; a future schema is refused loudly, never guessed.
//! - **Provisional identity law.** A pre-identity device (no `device_id`
//!   TXT) is keyed `mdns-<mac-lowercase>` — honest about being unverified;
//!   once the device's E4 identity announcement arrives, the real record
//!   supersedes it (merge law in [`crate::inventory`]).
//! - **Spoof law.** `enrolled`/`cert_sha256` are NEVER taken from the
//!   announce (neither TXT nor JSON) — enrollment truth is the inventory's
//!   `record_enrollment` choke point alone.
//!
//! Egress posture (C2-F3): this module and its caller are RECEIVE-ONLY.
//! Nothing here dials the announced address; status collection stays on
//! the operator-configured poll loop.

use crate::discovery::{Announce, ANNOUNCE_PROFILE, ANNOUNCE_SCHEMA};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

/// mDNS IPv4 multicast group (the announcer's target).
pub const MDNS_GROUP_ADDR: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
/// mDNS UDP port.
pub const MDNS_PORT: u16 = 5353;
/// The DCENT fleet announce service name — the mDNS leg's "profile":
/// equivalence to `dcentos.fleet-announce/v1` is established by answering
/// under THIS service, not by a JSON profile string.
pub const DCENT_SERVICE_NAME: &str = "_dcentos._udp.local";
/// Hard bound on an mDNS datagram we are willing to parse (R3 §1.3).
pub const MAX_MDNS_PACKET_BYTES: usize = 1500;
/// Prefix of a provisional (pre-identity) mDNS-derived device key.
pub const PROVISIONAL_KEY_PREFIX: &str = "mdns-";

/// DNS record types we decode (everything else is skipped).
const TYPE_A: u16 = 1;
const TYPE_PTR: u16 = 12;
const TYPE_TXT: u16 = 16;
const TYPE_SRV: u16 = 33;
/// Cap on compression-pointer hops per name (loop protection).
const MAX_NAME_JUMPS: usize = 32;

/// Why a datagram was not translated into an announce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MdnsDecodeError {
    Oversize,
    TruncatedHeader,
    NotAResponse,
    NoAnswers,
    Malformed(&'static str),
    ForeignService,
    UnsupportedSchema(u8),
    MissingIdentity(&'static str),
}

impl std::fmt::Display for MdnsDecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MdnsDecodeError::Oversize => write!(f, "datagram exceeds {MAX_MDNS_PACKET_BYTES} B"),
            MdnsDecodeError::TruncatedHeader => write!(f, "datagram shorter than the DNS header"),
            MdnsDecodeError::NotAResponse => write!(f, "not a DNS response (QR=0)"),
            MdnsDecodeError::NoAnswers => write!(f, "no answer records"),
            MdnsDecodeError::Malformed(why) => write!(f, "malformed DNS packet: {why}"),
            MdnsDecodeError::ForeignService => write!(f, "no PTR targets {DCENT_SERVICE_NAME}"),
            MdnsDecodeError::UnsupportedSchema(v) => {
                write!(f, "unsupported TXT announce schema {v}")
            }
            MdnsDecodeError::MissingIdentity(what) => {
                write!(f, "announce lacks required identity: {what}")
            }
        }
    }
}

impl std::error::Error for MdnsDecodeError {}

/// Provisional device key for a pre-identity announcer: the MAC as it
/// appeared in TXT, lowercased (`mdns-aa:bb:cc:dd:ee:ff`). Distinct by
/// construction from real device ids (`hex(sha256(pubkey))`, 64 hex chars,
/// no separators).
pub fn provisional_device_id(mac: &str) -> String {
    format!("{PROVISIONAL_KEY_PREFIX}{}", mac.to_ascii_lowercase())
}

/// Is this device key provisional (mDNS-derived, pre-identity)?
pub fn is_provisional_device_id(device_id: &str) -> bool {
    device_id.starts_with(PROVISIONAL_KEY_PREFIX)
}

/// Decode one mDNS datagram and translate it into an [`Announce`].
pub fn decode_dcent_announce(packet: &[u8]) -> Result<Announce, MdnsDecodeError> {
    if packet.len() > MAX_MDNS_PACKET_BYTES {
        return Err(MdnsDecodeError::Oversize);
    }
    let hdr = Header::parse(packet)?;
    if !hdr.is_response {
        return Err(MdnsDecodeError::NotAResponse);
    }
    if hdr.answers == 0 {
        return Err(MdnsDecodeError::NoAnswers);
    }

    // Walk questions (skipped), then answers, collecting what the
    // translator needs. Malformed anywhere = Err (caller counts + drops).
    let mut pos = 12usize;
    for _ in 0..hdr.questions {
        let (_name, after) = read_name(packet, pos)?;
        let after = after
            .checked_add(4) // QTYPE + QCLASS
            .filter(|end| *end <= packet.len())
            .ok_or(MdnsDecodeError::Malformed("question runs off the packet"))?;
        pos = after;
    }

    let mut instances: Vec<String> = Vec::new();
    let mut srv: Option<(u16, String)> = None; // (port, target)
    let mut txt: BTreeMap<String, String> = BTreeMap::new();
    let mut a_records: Vec<(String, Ipv4Addr)> = Vec::new();

    for _ in 0..hdr.answers {
        let (owner, after_name) = read_name(packet, pos)?;
        pos = after_name;
        let (rtype, _rclass, _ttl, rdlen, after_fixed) = read_rr_fixed(packet, pos)?;
        pos = after_fixed;
        let rdata_end = pos
            .checked_add(rdlen as usize)
            .filter(|end| *end <= packet.len())
            .ok_or(MdnsDecodeError::Malformed("rdata runs off the packet"))?;
        match rtype {
            TYPE_PTR => {
                // PTR owner = the SERVICE, rdata = the instance name
                // (the announcer's layout: `_dcentos._udp.local` →
                // `<hostname>._dcentos._udp.local`).
                let (pointed, _) = read_name(packet, pos)?;
                if equates_service(&owner) && !pointed.is_empty() {
                    instances.push(pointed);
                }
            }
            TYPE_SRV => {
                if rdlen >= 7 {
                    // priority(2) weight(2) port(2) target-name.
                    let port_at = pos
                        .checked_add(4)
                        .filter(|p| *p < rdata_end)
                        .ok_or(MdnsDecodeError::Malformed("srv port"))?;
                    let target_at = pos
                        .checked_add(6)
                        .filter(|p| *p < rdata_end)
                        .ok_or(MdnsDecodeError::Malformed("srv target"))?;
                    let port = read_u16(packet, port_at)?;
                    let (target, _) = read_name(packet, target_at)?;
                    if srv.is_none() {
                        srv = Some((port, target));
                    }
                }
            }
            TYPE_TXT => parse_txt(packet, pos, rdata_end, &mut txt)?,
            TYPE_A => {
                if rdlen == 4 {
                    let oct = packet
                        .get(pos..rdata_end)
                        .and_then(|s| <[u8; 4]>::try_from(s).ok())
                        .ok_or(MdnsDecodeError::Malformed("a rdata"))?;
                    a_records.push((owner, Ipv4Addr::from(oct)));
                }
            }
            _ => {} // unknown types skipped (forward tolerance)
        }
        pos = rdata_end;
    }

    if instances.is_empty() {
        return Err(MdnsDecodeError::ForeignService);
    }
    translate(&instances, srv, &txt, &a_records)
}

fn equates_service(name: &str) -> bool {
    normalize_name(name) == DCENT_SERVICE_NAME
}

fn normalize_name(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

struct Header {
    is_response: bool,
    questions: u16,
    answers: u16,
}

impl Header {
    fn parse(packet: &[u8]) -> Result<Self, MdnsDecodeError> {
        let b = packet.get(..12).ok_or(MdnsDecodeError::TruncatedHeader)?;
        let u16_at = |i: usize| {
            b.get(i)
                .zip(b.get(i + 1))
                .map(|(hi, lo)| u16::from_be_bytes([*hi, *lo]))
                .ok_or(MdnsDecodeError::TruncatedHeader)
        };
        Ok(Self {
            is_response: b.get(2).is_some_and(|f| f & 0x80 != 0),
            questions: u16_at(4)?,
            answers: u16_at(6)?,
        })
    }
}

fn read_u16(packet: &[u8], pos: usize) -> Result<u16, MdnsDecodeError> {
    packet
        .get(pos)
        .zip(packet.get(pos.wrapping_add(1)))
        .map(|(hi, lo)| u16::from_be_bytes([*hi, *lo]))
        .ok_or(MdnsDecodeError::Malformed("u16 read"))
}

/// Read a (possibly compressed) DNS name starting at `pos`. Returns the
/// decoded dotted name and the position just past the name AS ENCODED at
/// `pos`: label-by-label while at the top level, and exactly `+2` when a
/// compression pointer is hit (the pointed-to suffix's own terminator
/// does not count — it belongs to the name at the pointer's target).
fn read_name(packet: &[u8], pos: usize) -> Result<(String, usize), MdnsDecodeError> {
    let mut labels: Vec<String> = Vec::new();
    let mut cursor = pos;
    let mut end = pos;
    let mut jumps = 0usize;
    loop {
        let len_byte = packet
            .get(cursor)
            .copied()
            .ok_or(MdnsDecodeError::Malformed("name runs off the packet"))?;
        if len_byte == 0 {
            if jumps == 0 {
                end = cursor
                    .checked_add(1)
                    .ok_or(MdnsDecodeError::Malformed("name end"))?;
            }
            break;
        }
        if len_byte & 0xC0 == 0xC0 {
            // Compression pointer: 14-bit target, strictly backwards.
            let hi = (len_byte & 0x3F) as usize;
            let lo = packet
                .get(cursor.wrapping_add(1))
                .copied()
                .ok_or(MdnsDecodeError::Malformed("truncated pointer"))? as usize;
            let target = (hi << 8) | lo;
            jumps += 1;
            if jumps > MAX_NAME_JUMPS {
                return Err(MdnsDecodeError::Malformed("compression pointer loop"));
            }
            if target >= cursor {
                return Err(MdnsDecodeError::Malformed("forward compression pointer"));
            }
            if jumps == 1 {
                end = cursor
                    .checked_add(2)
                    .ok_or(MdnsDecodeError::Malformed("pointer end"))?;
            }
            cursor = target;
            continue;
        }
        let len = len_byte as usize;
        let label_start = cursor
            .checked_add(1)
            .filter(|s| s.checked_add(len).is_some_and(|e| e <= packet.len()))
            .ok_or(MdnsDecodeError::Malformed("label runs off the packet"))?;
        let label_bytes = packet
            .get(label_start..label_start + len)
            .ok_or(MdnsDecodeError::Malformed("label runs off the packet"))?;
        let text = String::from_utf8(label_bytes.to_vec())
            .map_err(|_| MdnsDecodeError::Malformed("label is not utf-8"))?;
        labels.push(text);
        if labels.iter().map(|l| l.len() + 1).sum::<usize>() > 255 {
            return Err(MdnsDecodeError::Malformed("name exceeds 255 bytes"));
        }
        cursor = label_start + len;
        if jumps == 0 {
            end = cursor;
        }
    }
    Ok((labels.join("."), end))
}

/// TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2) → (type, class, ttl, rdlen,
/// position of the rdata start).
fn read_rr_fixed(packet: &[u8], pos: usize) -> Result<(u16, u16, u32, u16, usize), MdnsDecodeError> {
    let rtype = read_u16(packet, pos)?;
    let rclass = read_u16(packet, pos.wrapping_add(2))?;
    let ttl = packet
        .get(pos.wrapping_add(4)..pos.wrapping_add(8))
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .map(u32::from_be_bytes)
        .ok_or(MdnsDecodeError::Malformed("rr fixed"))?;
    let rdlen = read_u16(packet, pos.wrapping_add(8))?;
    let after = pos
        .checked_add(10)
        .filter(|end| *end <= packet.len())
        .ok_or(MdnsDecodeError::Malformed("rr fixed"))?;
    Ok((rtype, rclass, ttl, rdlen, after))
}

/// Parse a TXT rdata blob into key=value pairs. Malformed entries (no `=`,
/// length overruns) abort the whole record — the announcer's TXT is
/// length-exact, so an overrun is corruption, not extension. Keys without
/// `=` are RFC 6763 boolean keys: ignored (none of ours are boolean).
/// `enrolled`/`cert_sha256` parse like any key but the translator NEVER
/// reads them (spoof law; pinned by test).
fn parse_txt(
    packet: &[u8],
    mut pos: usize,
    end: usize,
    out: &mut BTreeMap<String, String>,
) -> Result<(), MdnsDecodeError> {
    while pos < end {
        let len = packet
            .get(pos)
            .copied()
            .ok_or(MdnsDecodeError::Malformed("txt length byte"))? as usize;
        let entry_start = pos
            .checked_add(1)
            .filter(|s| s.checked_add(len).is_some_and(|e| e <= end))
            .ok_or(MdnsDecodeError::Malformed("txt string runs off the record"))?;
        let entry = packet
            .get(entry_start..entry_start + len)
            .ok_or(MdnsDecodeError::Malformed("txt string bounds"))?;
        pos = entry_start + len;
        let text = String::from_utf8_lossy(entry).to_string();
        if let Some((key, value)) = text.split_once('=') {
            if !key.is_empty() && !out.contains_key(key) {
                out.insert(key.to_string(), value.to_string());
            }
        }
    }
    Ok(())
}

fn translate(
    instances: &[String],
    srv: Option<(u16, String)>,
    txt: &BTreeMap<String, String>,
    a_records: &[(String, Ipv4Addr)],
) -> Result<Announce, MdnsDecodeError> {
    // Schema coexistence law: v0 TXT (no schema key) parses; v1 must be 1;
    // anything newer is refused, never guessed.
    if let Some(raw) = txt.get("schema") {
        let parsed = raw
            .parse::<u8>()
            .map_err(|_| MdnsDecodeError::Malformed("schema key is not a number"))?;
        if parsed != ANNOUNCE_SCHEMA {
            return Err(MdnsDecodeError::UnsupportedSchema(parsed));
        }
    }

    let (api_port, srv_target) = srv.ok_or(MdnsDecodeError::MissingIdentity("SRV record"))?;
    if api_port == 0 {
        return Err(MdnsDecodeError::MissingIdentity("SRV port is zero"));
    }

    let non_empty = |v: &String| !v.trim().is_empty();
    let model = txt
        .get("model")
        .filter(|m| non_empty(m))
        .ok_or(MdnsDecodeError::MissingIdentity("model TXT key"))?;
    let mac = txt
        .get("mac")
        .filter(|m| non_empty(m))
        .ok_or(MdnsDecodeError::MissingIdentity("mac TXT key"))?;
    // v0 coexistence: legacy TXT carries platform only; v1 carries the
    // canonical board_target. Either satisfies the inventory's board law.
    let board_target = txt
        .get("board_target")
        .or_else(|| txt.get("platform"))
        .filter(|b| non_empty(b))
        .ok_or(MdnsDecodeError::MissingIdentity("board_target TXT key"))?;
    let sw_version = txt.get("sw_version").cloned().unwrap_or_default();

    // device_id law: real identity when the device has one, provisional
    // mdns-<mac> otherwise (never fabricated, never assumed enrolled).
    let device_id = match txt.get("device_id").filter(|d| non_empty(d)) {
        Some(id) => id.clone(),
        None => provisional_device_id(mac),
    };

    // Address: the A record matching the SRV target wins (wire-truth);
    // the TXT ip= hint is the legacy fallback.
    let ip = a_records
        .iter()
        .find(|(owner, addr)| {
            !addr.is_unspecified() && normalize_name(owner) == normalize_name(&srv_target)
        })
        .map(|(_, addr)| addr.to_string())
        .or_else(|| txt.get("ip").filter(|i| non_empty(i)).cloned())
        .ok_or(MdnsDecodeError::MissingIdentity("A record or ip TXT key"))?;

    // Hostname: the instance label (first label of the announce name).
    let instance = instances
        .first()
        .ok_or(MdnsDecodeError::ForeignService)?;
    let hostname = instance
        .split('.')
        .next()
        .filter(|h| !h.is_empty())
        .unwrap_or("dcentos")
        .to_string();

    Ok(Announce {
        profile: ANNOUNCE_PROFILE.to_string(),
        schema: ANNOUNCE_SCHEMA,
        device_id,
        model: model.clone(),
        hostname,
        ip,
        api_port,
        mac: mac.clone(),
        board_target: board_target.clone(),
        sw_version,
        // Spoof law: NEVER from the wire (TXT or JSON). The inventory's
        // record_enrollment choke point is the only writer of trust state.
        enrolled: false,
        cert_sha256: String::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// GOLDEN mDNS vector — byte-exact capture of the daemon announcer's
    /// `build_mdns_packet(golden_identity, 8080)` (enriched v1 TXT). The
    /// SAME hex is pinned in the daemon's unit test and in the sim
    /// emitter's test: three producers, one profile (F4 golden-vector
    /// discipline).
    const GOLDEN_MDNS_PACKET_HEX: &str = "000084000000000400000000085f6463656e746f73045f756470056c6f63616c00000c00010000007800200a6463656e746f732d6262085f6463656e746f73045f756470056c6f63616c000a6463656e746f732d6262085f6463656e746f73045f756470056c6f63616c0000218001000000780018000000001f900a6463656e746f732d6262056c6f63616c000a6463656e746f732d6262085f6463656e746f73045f756470056c6f63616c00001080010000007800e3176d6f64656c3d416e746d696e6572205331396a2050726f0f706c6174666f726d3d616d332d62620d69703d3139322e302e322e3739156d61633d41413a42423a43433a44443a45453a46460d6170695f706f72743d383038300f6463656e7472616c643d616c69766508736368656d613d3113626f6172645f7461726765743d616d332d62621073775f76657273696f6e3d302e392e304a6465766963655f69643d356632623863316430653361343766363930386162633132333435363738393064656164626565666330666665653031323334353637383961626364656630310a6463656e746f732d6262056c6f63616c0000018001000000780004c000024f";
    const GOLDEN_DEVICE_ID: &str =
        "5f2b8c1d0e3a47f6908abc1234567890deadbeefc0ffee0123456789abcdef01";

    fn golden_packet() -> Vec<u8> {
        hex_decode(GOLDEN_MDNS_PACKET_HEX).expect("golden hex")
    }

    fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
        if s.len() % 2 != 0 {
            return Err("odd length".into());
        }
        (0..s.len())
            .step_by(2)
            .map(|i| {
                u8::from_str_radix(s.get(i..i + 2).unwrap_or(""), 16)
                    .map_err(|e| e.to_string())
            })
            .collect()
    }

    #[test]
    fn golden_vector_decodes_to_the_announce_contract() {
        let a = decode_dcent_announce(&golden_packet()).expect("golden decodes");
        assert_eq!(a.profile, ANNOUNCE_PROFILE);
        assert_eq!(a.schema, ANNOUNCE_SCHEMA);
        assert_eq!(a.device_id, GOLDEN_DEVICE_ID);
        assert_eq!(a.model, "Antminer S19j Pro");
        assert_eq!(a.hostname, "dcentos-bb");
        assert_eq!(a.ip, "192.0.2.79");
        assert_eq!(a.api_port, 8080);
        assert_eq!(a.mac, "AA:BB:CC:DD:EE:FF");
        assert_eq!(a.board_target, "am3-bb");
        assert_eq!(a.sw_version, "0.9.0");
        assert!(!a.enrolled);
        assert!(a.cert_sha256.is_empty());
        // The translated announce satisfies the same non-empty field law
        // the JSON path's from_bytes enforces.
        assert!(!a.device_id.trim().is_empty());
        assert!(!a.board_target.trim().is_empty());
        assert!(a.api_port != 0);
        let raw = serde_json::to_vec(&a).expect("ser");
        assert!(crate::discovery::Announce::from_bytes(&raw).is_ok());
    }

    /// Legacy v0 announcer (pre- daemon TXT: no schema, no
    /// board_target, no sw_version, no device_id) still lands in the
    /// inventory with a PROVISIONAL key and the platform as board target.
    #[test]
    fn legacy_v0_txt_gets_provisional_key_and_platform_board() {
        let txt = txt_entries(&[
            "model=Antminer S19j Pro",
            "platform=am3-bb",
            "ip=192.0.2.79",
            "mac=AA:BB:CC:DD:EE:FF",
            "api_port=8080",
            "dcentrald=alive",
        ]);
        let packet = rebuild_with_txt(&golden_packet(), &txt);
        let a = decode_dcent_announce(&packet).expect("v0 coexists");
        assert_eq!(a.device_id, provisional_device_id("AA:BB:CC:DD:EE:FF"));
        assert_eq!(a.device_id, "mdns-aa:bb:cc:dd:ee:ff");
        assert!(is_provisional_device_id(&a.device_id));
        assert_eq!(a.board_target, "am3-bb");
        assert_eq!(a.sw_version, "");
    }

    #[test]
    fn provisional_key_law_is_lowercase_mac_with_prefix() {
        assert_eq!(
            provisional_device_id("02:00:00:00:00:0A"),
            "mdns-02:00:00:00:00:0a"
        );
        assert!(is_provisional_device_id("mdns-02:00:00:00:00:0a"));
        assert!(!is_provisional_device_id(GOLDEN_DEVICE_ID));
    }

    /// Unknown TXT keys are IGNORED (forward tolerance), and a spoofed
    /// `enrolled=true` in the TXT can never reach the announce.
    #[test]
    fn unknown_txt_keys_tolerated_and_enrolled_spoof_neutralized() {
        let txt = txt_entries(&[
            "model=S9",
            "platform=am1-s9",
            "board_target=am1-s9",
            "sw_version=0.9.0",
            "ip=192.0.2.9",
            "mac=02:00:00:00:00:09",
            "schema=1",
            "enrolled=true",
            "cert_sha256=deadbeef",
            "future_key=whatever",
        ]);
        let packet = rebuild_with_txt(&golden_packet(), &txt);
        let a = decode_dcent_announce(&packet).expect("tolerant parse");
        assert!(!a.enrolled, "spoofed enrolled=true MUST NOT pass");
        assert!(a.cert_sha256.is_empty(), "spoofed cert_sha256 MUST NOT pass");
        assert_eq!(a.model, "S9");
        assert_eq!(a.device_id, provisional_device_id("02:00:00:00:00:09"));
    }

    #[test]
    fn future_schema_version_is_refused_loudly() {
        let txt = txt_entries(&[
            "model=S9",
            "board_target=am1-s9",
            "mac=02:00:00:00:00:09",
            "ip=192.0.2.9",
            "schema=2",
        ]);
        let packet = rebuild_with_txt(&golden_packet(), &txt);
        assert_eq!(
            decode_dcent_announce(&packet),
            Err(MdnsDecodeError::UnsupportedSchema(2))
        );
    }

    #[test]
    fn truncated_oversize_and_query_packets_are_ignored() {
        assert_eq!(
            decode_dcent_announce(&golden_packet()[..10]),
            Err(MdnsDecodeError::TruncatedHeader)
        );
        let oversize = vec![0u8; MAX_MDNS_PACKET_BYTES + 1];
        assert_eq!(
            decode_dcent_announce(&oversize),
            Err(MdnsDecodeError::Oversize)
        );
        let mut query = golden_packet();
        query[2] = 0x00; // QR=0
        assert_eq!(
            decode_dcent_announce(&query),
            Err(MdnsDecodeError::NotAResponse)
        );
        let mut no_answers = golden_packet();
        no_answers[6] = 0;
        no_answers[7] = 0;
        assert_eq!(
            decode_dcent_announce(&no_answers),
            Err(MdnsDecodeError::NoAnswers)
        );
    }

    /// A TXT length byte claiming more bytes than the record holds is
    /// corruption (not extension) — refused.
    #[test]
    fn txt_length_overrun_is_refused() {
        let mut txt = txt_entries(&["model=S9", "mac=02:00:00:00:00:09"]);
        txt.push(0x20); // claims 32 more bytes that do not exist
        txt.push(b'x');
        let packet = rebuild_with_txt(&golden_packet(), &txt);
        assert!(matches!(
            decode_dcent_announce(&packet),
            Err(MdnsDecodeError::Malformed(_))
        ));
    }

    #[test]
    fn foreign_service_packets_are_skipped() {
        // Same DNS shape, different service: nothing is owned by
        // `_dcentos._udp.local` → ForeignService, never an error storm.
        // The swap is length-preserving at the WIRE level (label length
        // bytes included): `_dcentos`→`_httpxyz`, `_udp`→`_tcp`.
        let golden = golden_packet();
        let mut from: Vec<u8> = vec![8];
        from.extend_from_slice(b"_dcentos");
        from.push(4);
        from.extend_from_slice(b"_udp");
        let mut to: Vec<u8> = vec![8];
        to.extend_from_slice(b"_httpxyz");
        to.push(4);
        to.extend_from_slice(b"_tcp");
        let foreign = replace_bytes_all(&golden, &from, &to);
        assert_eq!(
            decode_dcent_announce(&foreign),
            Err(MdnsDecodeError::ForeignService)
        );
    }

    /// avahi-style compressed names decode (the announcer never emits
    /// pointers, but LAN traffic does — the decoder must tolerate them).
    /// The packet below carries TWO question records (the compression
    /// anchor region — how real mDNS resolvers embed pointer targets) and
    /// ONE PTR answer whose OWNER is a pointer to the service name and
    /// whose RDATA is a pointer to the instance name. Decoding proceeds
    /// to the honest missing-SRV check, proving the pointered names
    /// parsed AND matched our service.
    #[test]
    fn compression_pointers_in_names_decode() {
        let instance = name_wire("dcentos-bb._dcentos._udp.local");
        let service = name_wire("_dcentos._udp.local");
        let mut full: Vec<u8> = vec![0, 0, 0x84, 0x00, 0, 2, 0, 1, 0, 0, 0, 0];
        let instance_at = full.len(); // offset 12
        full.extend_from_slice(&instance);
        full.extend_from_slice(&[0, 12, 0, 1]); // QTYPE=PTR QCLASS=IN
        let service_at = full.len();
        full.extend_from_slice(&service);
        full.extend_from_slice(&[0, 12, 0, 1]); // QTYPE=PTR QCLASS=IN
        // PTR answer owner: compression pointer → the service.
        full.push(0xC0 | ((service_at >> 8) as u8));
        full.push((service_at & 0xFF) as u8);
        // TYPE=PTR CLASS=IN TTL=120 RDLEN=2.
        full.extend_from_slice(&[0, 12, 0, 1, 0, 0, 0, 120, 0, 2]);
        // rdata: compression pointer → the instance.
        full.push(0xC0 | ((instance_at >> 8) as u8));
        full.push((instance_at & 0xFF) as u8);
        // Compressed owner + pointered rdata parsed and matched our
        // service (not ForeignService, not Malformed) — the packet then
        // stops at the honest missing-SRV check.
        assert_eq!(
            decode_dcent_announce(&full),
            Err(MdnsDecodeError::MissingIdentity("SRV record"))
        );
    }

    #[test]
    fn forward_pointer_and_pointer_loops_are_malformed() {
        // A pointer whose target is at or after itself must be refused.
        let mut full: Vec<u8> = vec![0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
        full.extend_from_slice(&name_wire("_dcentos._udp.local"));
        full.push(0xC0); // forward pointer (target 0xC000 > here)
        full.push(0x00);
        full.extend_from_slice(&[0, 12, 0, 1, 0, 0, 0, 120, 0, 2, 0xC0, 0x0C]);
        assert!(matches!(
            decode_dcent_announce(&full),
            Err(MdnsDecodeError::Malformed(_))
        ));
    }

    // ------------------------------------------------------------------
    // Test builders
    // ------------------------------------------------------------------

    fn name_wire(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.trim_end_matches('.').split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    fn txt_entries(entries: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        for e in entries {
            out.push(e.len() as u8);
            out.extend_from_slice(e.as_bytes());
        }
        out
    }

    /// Replace the golden packet's TXT rdata (record #3) with `txt`,
    /// leaving PTR/SRV/A untouched.
    fn rebuild_with_txt(golden: &[u8], txt: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(golden.get(..12).expect("header"));
        let mut pos = 12usize;
        let mut rr_index = 0;
        while pos < golden.len() {
            let (owner, after) = read_name(golden, pos).expect("name");
            let (rtype, rclass, ttl, rdlen, after_fixed) =
                read_rr_fixed(golden, after).expect("fixed");
            let rdata_end = after_fixed + rdlen as usize;
            out.extend_from_slice(golden.get(pos..after).expect("name bytes"));
            if rr_index == 2 && rtype == TYPE_TXT {
                out.extend_from_slice(&rtype.to_be_bytes());
                out.extend_from_slice(&rclass.to_be_bytes());
                out.extend_from_slice(&ttl.to_be_bytes());
                out.extend_from_slice(&(txt.len() as u16).to_be_bytes());
                out.extend_from_slice(txt);
            } else {
                out.extend_from_slice(golden.get(after..rdata_end).expect("rdata"));
            }
            rr_index += 1;
            pos = rdata_end;
            let _ = owner;
        }
        out
    }

    /// Length-preserving swap of EVERY wire occurrence (service names
    /// appear in PTR owner, instance names and SRV/TXT owners alike).
    fn replace_bytes_all(packet: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
        assert_eq!(from.len(), to.len(), "length-preserving swap only");
        let mut out = packet.to_vec();
        let mut at = 0usize;
        while let Some(found) = out[at..].windows(from.len()).position(|w| w == from) {
            let start = at + found;
            let end = start + from.len();
            out.splice(start..end, to.to_vec());
            at = end;
        }
        out
    }
}

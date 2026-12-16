//! `dcent-chain-discover` — Track-1 tty→chain discovery evidence tool
//! (wave 12, 2026-10-14, lane `prod-ready/track1-discover-20261014`).
//!
//! # Mission
//!
//! The §9.6 chain-tag law (`dcentrald_common::chain_nonce_space`) is LIVE on
//! the S19k native-multi and modern-AML per-UART transports, but Track-1 —
//! WHICH tty maps to WHICH board/chain — is deliberately unbound for live
//! hardware (the map is RE-derived from stock/VNish firmware, not proven
//! per-unit). This tool produces the DISCOVERY EVIDENCE that can bind it:
//! a bounded, read-class-only chip-address scan over a UART device set that
//! reports, per tty, the chip census (family + unique responder addresses),
//! correlates it against the controller route tables
//! (`S19K_NATIVE_LOGICAL_CHAIN_ROUTES` / `S21_UARTS`) and the read-only plug
//! GPIO observation, and emits a structured evidence record (JSON + human
//! summary).
//!
//! # Safety law (LIVE-HARDWARE SAFETY — binding)
//!
//! * NO live-contact by default. The tool refuses every real-miner device
//!   path (`/dev/ttyS*`, `/dev/ttyPS*`, `/dev/ttyUSB*`, `/dev/ttyAMA*`, …)
//!   unless the exact authorization token
//!   [`LiveAuthorization::TOKEN`] (`--live-chain-scan-authorized`) is
//!   supplied by a human operator. Twin/emulated paths (pty, virtio vport)
//!   run freely.
//! * STRICT TX ALLOWLIST ([`scan_tx_allowed`]): the ONLY frame this tool may
//!   ever put on a wire is the GetAddress broadcast
//!   `55 AA 52 05 00 00 0A` ([`GET_ADDRESS_UART`]) — a read-register
//!   command. NO SetAddress (stateful), NO chain-inactive, NO set-config /
//!   register writes, NO frequency/voltage/fan writes, NO reboots, NO
//!   persistent writes of any kind. The write is re-checked against the
//!   allowlist immediately before every transmission.
//! * The tty itself opens O_RDWR (a query must be transmitted; the file
//!   layer is the HAL `SerialChain` exclusive raw open) — "read-only" here
//!   is the PROTOCOL discipline above, and the record says so explicitly.
//! * Plug GPIO observation is OBSERVE-ONLY: pre-exported
//!   `/sys/class/gpio/gpioN/value` files are read; the tool NEVER exports a
//!   GPIO line (export is a sysfs write).
//! * Bounded runtime ([`ScanBudget`]): per-attempt RX window, bounded
//!   attempts, hard overall deadline. Clean exit guaranteed.
//!
//! # Live binding honesty
//!
//! A twin/emulated run is TWIN truth: it proves the tool and the correlation
//! mechanics, and whatever map the twin encodes (the twin's own UART wiring
//! descends from the same RE-derived route tables — disclosed per record).
//! Binding the LIVE map requires this same utility on authorized hardware
//! under the operator-gated runbook
//!, citing the Live-Hardware
//! Safety rule. An honest negative (silence where a map expected an answer)
//! is bankable evidence, never a failure exit.
//!
//! # Exit codes
//!
//! `0` scan completed (including honest-negative results) · `2` usage
//! error · `3` authorization refusal (no device touched) · `4` device/IO
//! error.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dcentrald_asic::bm1362::{
    unassigned_address::{validate_unassigned_address_window, UNASSIGNED_ADDRESS_BODY_BYTES},
    SERIAL_RESP_PREAMBLE,
};
use dcentrald_common::chain_nonce_space::{
    ChainNonceSpace, SerialChainGeneration, RUNTIME_CHAIN_SLOTS,
};
use dcentrald_common::s19k_bm1366_uart_rx::{
    observe_bm1366_uart_rx, S19kUartRxKind, S19kUartRxObservation, GET_ADDRESS_UART,
};
use dcentrald_common::s19k_bm1366_wire_b::{
    CMD_CHAIN_INACTIVE, CMD_GET_ADDRESS, CMD_SET_ADDRESS, CMD_SET_CONFIG_BCAST,
    CMD_SET_CONFIG_UNICAST,
};
use dcentrald_hal::platform::amlogic::{S19K_NATIVE_LOGICAL_CHAIN_ROUTES, S21_UARTS};
use dcentrald_hal::serial::SerialChain;
use serde::Serialize;

// ---------------------------------------------------------------------------
// Authorization gate (the `--confirm-bricked` literal-token pattern)
// ---------------------------------------------------------------------------

/// Explicit operator authorization for touching a REAL miner device path.
///
/// The token is a single exact literal (never abbreviated, never env-passed —
/// a shell history / process-table visible deliberate act, mirroring the
/// `pic-recovery --confirm-bricked` law).
pub struct LiveAuthorization {
    _private: (),
}

impl LiveAuthorization {
    /// The exact CLI token. Any other value is refused.
    pub const TOKEN: &'static str = "--live-chain-scan-authorized";

    /// Admit only the exact literal.
    pub fn authorize(token: &str) -> Result<Self, &'static str> {
        if token != Self::TOKEN {
            return Err("live chain scan requires the exact authorization token (see --help)");
        }
        Ok(Self { _private: () })
    }
}

/// How a requested device path is classified for authorization purposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoverPathKind {
    /// Emulated/twin seam: a pty (`/dev/pts/N`) or virtio-serial vport
    /// (`/dev/vport*`). Scanned freely — no physical miner can be behind it.
    TwinEmulated,
    /// A real-miner-class UART path (`/dev/ttyS*`, `/dev/ttyPS*`,
    /// `/dev/ttyUSB*`, `/dev/ttyAMA*`, `/dev/ttyACM*`, `/dev/ttyMI*`).
    /// Requires [`LiveAuthorization`].
    LiveMinerClass,
    /// Not a plausible serial device path at all (or the console).
    /// Refused outright.
    Refused,
}

/// Classify one device path. `/dev/ttyS0` is ALWAYS refused (console — the
/// `s19k_braiins_chain_discover` T8 law).
pub fn classify_discover_path(path: &str) -> DiscoverPathKind {
    if path.starts_with("/dev/pts/") || path.starts_with("/dev/vport") {
        return DiscoverPathKind::TwinEmulated;
    }
    if path == "/dev/ttyS0" {
        return DiscoverPathKind::Refused;
    }
    for prefix in [
        "/dev/ttyS",
        "/dev/ttyPS",
        "/dev/ttyUSB",
        "/dev/ttyAMA",
        "/dev/ttyACM",
        "/dev/ttyMI",
    ] {
        if path.starts_with(prefix) {
            return DiscoverPathKind::LiveMinerClass;
        }
    }
    DiscoverPathKind::Refused
}

// ---------------------------------------------------------------------------
// Strict TX allowlist — ReadChipAddresses-class ONLY
// ---------------------------------------------------------------------------

/// The complete set of frames this tool may transmit: exactly one — the
/// GetAddress broadcast (read register 0x00, `55 AA 52 05 00 00 0A`).
pub fn scan_tx_allowlist() -> Vec<Vec<u8>> {
    vec![GET_ADDRESS_UART.to_vec()]
}

/// Allowlist enforcement: is `frame` one of the admitted read-class frames?
///
/// Admits ONLY the exact 7-byte GetAddress broadcast form (preamble, command
/// `0x52`, length `0x05`, broadcast address `0x00`, register `0x00`, CRC5).
/// Everything else — SetAddress, chain-inactive, any set-config write, work
/// bodies, foreign lengths, corrupted CRCs — is refused.
pub fn scan_tx_allowed(frame: &[u8]) -> bool {
    frame == GET_ADDRESS_UART.as_slice()
}

/// Human-facing proof that a refused frame class stays refused (used by the
/// pre-write double-check failure log and the unit tests). Accepts both the
/// full UART form (`55 AA cmd …`) and a bare command body (`cmd …`).
pub fn describe_tx_refusal(frame: &[u8]) -> String {
    if frame.len() < 4 {
        return format!("frame too short ({} bytes)", frame.len());
    }
    let command = if frame[0] == 0x55 && frame[1] == 0xAA {
        frame[2]
    } else {
        frame[0]
    };
    match command {
        CMD_SET_ADDRESS => "SetAddress (stateful) refused".to_string(),
        CMD_CHAIN_INACTIVE => "chain-inactive (stateful) refused".to_string(),
        CMD_SET_CONFIG_BCAST | CMD_SET_CONFIG_UNICAST => {
            "set-config register WRITE refused".to_string()
        }
        CMD_GET_ADDRESS if frame != GET_ADDRESS_UART.as_slice() => {
            "read-register form outside the GetAddress broadcast template refused".to_string()
        }
        other => format!("command 0x{other:02X} outside the read-class allowlist refused"),
    }
}

// ---------------------------------------------------------------------------
// Bounded scan budget
// ---------------------------------------------------------------------------

/// Bounded scan parameters. Defaults are sized for a 77-chip BM1366 chain
/// answering GetAddress at enumeration baud (the native runtime's own
/// 115200 open; `serial_mining.rs` `SerialChainBackend::open(.., 115_200)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ScanBudget {
    /// GetAddress attempts per tty (bounded retries for noisy first answers).
    pub attempts: u8,
    /// RX collection window after each attempt.
    pub rx_window_ms: u32,
    /// Pause between attempts.
    pub inter_attempt_ms: u32,
    /// HARD overall deadline for the whole scan (all ttys included).
    pub total_deadline_ms: u32,
}

impl Default for ScanBudget {
    fn default() -> Self {
        Self {
            attempts: 3,
            rx_window_ms: 400,
            inter_attempt_ms: 50,
            total_deadline_ms: 15_000,
        }
    }
}

impl ScanBudget {
    /// Enforce the bounds. Bounds exist so a hostile/typo'd CLI can never
    /// turn the discovery scan into an unbounded or abusive loop.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.attempts == 0 || self.attempts > 8 {
            return Err("scan budget attempts must be 1..=8");
        }
        if self.rx_window_ms < 50 || self.rx_window_ms > 2_000 {
            return Err("scan budget rx_window_ms must be 50..=2000");
        }
        if self.inter_attempt_ms > 1_000 {
            return Err("scan budget inter_attempt_ms must be <= 1000");
        }
        if self.total_deadline_ms == 0 || self.total_deadline_ms > 120_000 {
            return Err("scan budget total_deadline_ms must be 1..=120000");
        }
        Ok(())
    }

    /// Worst-case wall time this budget permits for ONE tty (the bounded
    /// per-tty scan bound the runtime enforces).
    pub fn worst_case_per_tty(&self) -> Duration {
        let per = u64::from(self.rx_window_ms) + u64::from(self.inter_attempt_ms);
        Duration::from_millis(per.saturating_mul(u64::from(self.attempts)))
    }
}

// ---------------------------------------------------------------------------
// Route tables (passed in from the HAL constants; kept as data here so the
// correlation logic is unit-testable without a device)
// ---------------------------------------------------------------------------

/// One controller-facing route row (a data view of
/// `dcentrald_hal::platform::amlogic::S19kNativeLogicalChainRoute` /
/// `S21_UARTS` + `resolve_plug_gpio_global`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RouteRow {
    /// The chain slot the controller firmware names for this route
    /// (0..=3; the `runtime_chain[4]` bound).
    pub chain_index: u8,
    /// Controller-facing board address where the platform has one
    /// (S19k logical routes carry 1/2/3; S21 physical slots have none).
    pub board_address: Option<u8>,
    /// The UART device path this route claims.
    pub uart: String,
    /// Plug-detect GPIO line (sysfs observe-only).
    pub plug_gpio: u32,
    /// Where this table came from (provenance is part of the evidence).
    pub source: &'static str,
}

/// The S19k native-multi route table, data-copied from
/// `S19K_NATIVE_LOGICAL_CHAIN_ROUTES` (stock + VNish S19k firmware
/// RE-provenance — see the HAL constant docs; NOT independent live proof).
pub fn s19k_route_rows() -> Vec<RouteRow> {
    S19K_NATIVE_LOGICAL_CHAIN_ROUTES
        .iter()
        .map(|route| RouteRow {
            chain_index: route.logical_chain,
            board_address: Some(route.logical_board_address),
            uart: route.uart.to_string(),
            plug_gpio: route.plug_gpio,
            source: "S19K_NATIVE_LOGICAL_CHAIN_ROUTES (stock+VNish firmware RE)",
        })
        .collect()
}

/// The modern-AML S21 family route table (physical slots 0..2 from
/// `S21_UARTS`; plug GPIOs are CH0..2_PLUG, legacy base 439+slot).
pub fn s21_route_rows() -> Vec<RouteRow> {
    (0..S21_UARTS.len())
        .map(|slot| RouteRow {
            chain_index: slot as u8,
            board_address: None,
            uart: S21_UARTS[slot].to_string(),
            plug_gpio: (439 + slot) as u32,
            source: "S21_UARTS + CH0..2_PLUG (modern-AML physical slots)",
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Census
// ---------------------------------------------------------------------------

/// One tty's chip census distilled from the CRC-admitted GetAddress
/// responses (family-generic: reads the register-0 reply rows whatever the
/// chip family id, unlike the S19k-specific `ChipAddress` classifier).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ChipCensus {
    /// Total CRC-admitted register-0 replies observed.
    pub frames: usize,
    /// Chip family id from the reply value word (`value_be >> 16`), when at
    /// least one reply carried one.
    pub chip_id: Option<u16>,
    /// Human family label via the `chain_nonce_space` generation table.
    pub family: Option<&'static str>,
    /// Unique responder addresses, sorted ascending.
    pub unique_addresses: Vec<u8>,
    /// Replies whose responder address repeated (noise/CRC-luck guard).
    pub duplicate_frames: usize,
    /// Addresses NOT on the `addr_interval_for_chips(count)` ladder —
    /// evidence-grade geometry check (SSOT arithmetic).
    pub off_ladder_addresses: Vec<u8>,
}

/// `chip_id` → `chain_nonce_space::SerialChainGeneration` label (the §9.6
/// supported-family table; additive helper, no SSOT edit).
pub fn generation_for_chip_id(chip_id: u16) -> Option<SerialChainGeneration> {
    SerialChainGeneration::ALL
        .into_iter()
        .find(|generation| generation.chip_id() == chip_id)
}

/// Distill a census from one tty's accumulated RX bytes.
///
/// Reuses `observe_bm1366_uart_rx` for preamble hunting + CRC admission,
/// then walks the admitted frames for register-0 replies (GetAddress
/// answers surface as `ChipAddress` on BM1366 or `CommandReply` with
/// `register_address == 0` on other families).
pub fn census_from_rx(bytes: &[u8], window_ms: u32) -> ChipCensus {
    let mut census = ChipCensus::default();
    if bytes.is_empty() {
        return census;
    }
    let frames = match observe_bm1366_uart_rx(bytes, window_ms) {
        S19kUartRxObservation::Frames { frames, .. } => frames,
        _ => return census,
    };
    let mut seen: Vec<u8> = Vec::new();
    for frame in &frames {
        let (chip_id, responder) = match frame {
            S19kUartRxKind::ChipAddress {
                chip_id,
                responder_address,
                ..
            } => (*chip_id, *responder_address),
            S19kUartRxKind::CommandReply {
                value_be,
                asic_address,
                register_address: 0,
            } => ((value_be >> 16) as u16, *asic_address),
            _ => continue,
        };
        census.frames += 1;
        census.chip_id = Some(census.chip_id.unwrap_or(chip_id));
        if seen.contains(&responder) {
            census.duplicate_frames += 1;
        } else {
            seen.push(responder);
        }
    }
    seen.sort_unstable();
    census.unique_addresses = seen;
    if let Some(chip_id) = census.chip_id {
        census.family = generation_for_chip_id(chip_id).map(|generation| match generation {
            SerialChainGeneration::Bm1362 => "BM1362",
            SerialChainGeneration::Bm1366 => "BM1366",
            SerialChainGeneration::Bm1368 => "BM1368",
            SerialChainGeneration::Bm1370 => "BM1370",
        });
    }
    if !census.unique_addresses.is_empty() {
        let interval = SerialChainGeneration::Bm1366
            .addr_interval_for_chips(census.unique_addresses.len().min(u8::MAX as usize) as u8);
        census.off_ladder_addresses = census
            .unique_addresses
            .iter()
            .copied()
            .filter(|address| interval != 0 && address % interval != 0)
            .collect();
    }
    census
}

// ---------------------------------------------------------------------------
// Plug GPIO observation (observe-only)
// ---------------------------------------------------------------------------

/// Read one pre-exported plug GPIO line. NEVER exports (export is a write).
pub fn observe_plug_gpio(gpio: u32) -> Option<bool> {
    let path = format!("/sys/class/gpio/gpio{gpio}/value");
    std::fs::read_to_string(path)
        .ok()
        .map(|value| value.trim() == "1")
}

// ---------------------------------------------------------------------------
// Correlation — the discovery verdict per tty
// ---------------------------------------------------------------------------

/// The per-tty Track-1 verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainVerdict {
    /// The tty answered GetAddress and the route table names this tty for
    /// exactly one chain slot. `plug_consistent` records whether the
    /// observe-only plug line agrees (None = no pre-exported line).
    Bound {
        chain: u8,
        board_address: Option<u8>,
        plug_consistent: Option<bool>,
    },
    /// The tty stayed silent AND the plug line is deasserted/absent — a
    /// consistent unpopulated slot (bankable absence evidence).
    ConsistentAbsent { chain: u8 },
    /// Silence, but the route table + plug line say the slot is populated —
    /// an honest negative FINDING (wrong baud, dead board, or the map is
    /// wrong for this unit; the record never guesses which).
    SilentButPlugAsserted { chain: u8 },
    /// Silence with no plug evidence either way.
    SilentNoPlugEvidence { chain: u8 },
    /// The tty answered but the plug line says the slot is absent —
    /// a contradiction FINDING (cross-talk / echo / map mismatch).
    AnsweredButPlugAbsent { chain: u8 },
    /// The tty is not named by the selected route table (census only, no
    /// chain identity claimed).
    OffRoute,
}

/// Correlate one tty's census + plug observation against the route table.
pub fn correlate_tty(
    path: &str,
    census: &ChipCensus,
    plug: Option<bool>,
    routes: &[RouteRow],
) -> ChainVerdict {
    let Some(route) = routes.iter().find(|route| route.uart == path) else {
        return ChainVerdict::OffRoute;
    };
    let chain = route.chain_index;
    // SSOT bound: a route naming an impossible chain cannot be Bound.
    if ChainNonceSpace::new(chain).is_none() || usize::from(chain) >= RUNTIME_CHAIN_SLOTS {
        return ChainVerdict::OffRoute;
    }
    let answered = !census.unique_addresses.is_empty();
    match (answered, plug) {
        (true, Some(true)) => ChainVerdict::Bound {
            chain,
            board_address: route.board_address,
            plug_consistent: Some(true),
        },
        (true, Some(false)) => ChainVerdict::AnsweredButPlugAbsent { chain },
        (true, None) => ChainVerdict::Bound {
            chain,
            board_address: route.board_address,
            plug_consistent: None,
        },
        (false, Some(false)) => ChainVerdict::ConsistentAbsent { chain },
        (false, Some(true)) => ChainVerdict::SilentButPlugAsserted { chain },
        (false, None) => ChainVerdict::SilentNoPlugEvidence { chain },
    }
}

// ---------------------------------------------------------------------------
// Evidence record
// ---------------------------------------------------------------------------

/// One tty's evidence row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TtyEvidence {
    pub path: String,
    pub path_kind: DiscoverPathKind,
    /// TWIN WIRING: the route-table tty this path was declared to play
    /// (`--twin-equate`; twin scope only). Correlation runs on the ROLE.
    pub twin_role: Option<String>,
    /// Exact TX frames sent (allowlist-verified; hex).
    pub tx_frames_hex: Vec<String>,
    pub attempts: u8,
    pub rx_bytes: usize,
    pub rx_hex_preview: String,
    pub census: ChipCensus,
    pub plug_gpio: Option<u32>,
    pub plug_present: Option<bool>,
    /// True when plug_present came from a `--twin-plug` declaration rather
    /// than a sysfs observation (kept distinct so the record never inflates
    /// a declaration into an observation).
    pub plug_declared: bool,
    pub verdict: ChainVerdict,
    /// Fatal device error on this tty (open failure etc.) — recorded
    /// honestly instead of aborting the whole scan.
    pub error: Option<String>,
}

/// Whole-run evidence record (serialized as the JSON artifact).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChainDiscoverEvidence {
    pub schema: &'static str,
    pub created_unix_s: u64,
    /// `twin` (no live-class path) or `live_authorized` (token supplied).
    pub scope: &'static str,
    pub platform: String,
    pub baud: u32,
    pub budget: ScanBudget,
    pub routes_source: &'static str,
    /// TWIN WIRING DECLARATIONS (`--twin-equate actual=role`), recorded
    /// verbatim — the operator-declared seam "this pty plays that ttyS".
    pub twin_equates: Vec<(String, String)>,
    /// TWIN PLUG DECLARATIONS (`--twin-plug role=0|1`) standing in for the
    /// unobservable gpio-mockup plug lines on a host run.
    pub twin_plugs: Vec<(String, bool)>,
    pub per_tty: Vec<TtyEvidence>,
    pub honesty: &'static str,
}

/// The honesty statement every record carries verbatim.
pub const HONESTY_STATEMENT: &str = "TWIN-SCOPE HONESTY: a twin/emulated run proves the tool \
and the correlation mechanics; the route tables it correlates against are RE-derived from \
stock/VNish firmware (S19K_NATIVE_LOGICAL_CHAIN_ROUTES / S21_UARTS provenance), not independent \
live proof, and an emulated twin's UART wiring descends from those same tables. Binding the LIVE \
tty-to-chain map requires this same utility on authorized hardware under the operator-gated \
runbook (Live-Hardware Safety rule). This scan transmitted ONLY the GetAddress broadcast \
(read-register 0x00); no SetAddress, no register writes, no frequency/voltage/fan commands, no \
reboots, no persistent writes.";

impl ChainDiscoverEvidence {
    pub fn schema() -> &'static str {
        "dcentos.track1-chain-discover/v1"
    }

    /// Human summary (stdout form).
    pub fn human_summary(&self) -> String {
        let mut out = String::new();
        out.push_str("=== dcent-chain-discover — Track-1 tty-to-chain evidence ===\n");
        out.push_str(&format!(
            "schema={} scope={} platform={} baud={} routes={}\n",
            self.schema, self.scope, self.platform, self.baud, self.routes_source
        ));
        out.push_str(&format!(
            "budget: attempts={} rx_window={}ms deadline={}ms\n",
            self.budget.attempts, self.budget.rx_window_ms, self.budget.total_deadline_ms
        ));
        out.push_str("---- per-tty ----\n");
        for tty in &self.per_tty {
            let census = if let Some(chip_id) = tty.census.chip_id {
                format!(
                    "chips={} unique={} family={} chip_id=0x{:04X} dup={} off_ladder={}",
                    tty.census.frames,
                    tty.census.unique_addresses.len(),
                    tty.census.family.unwrap_or("?"),
                    chip_id,
                    tty.census.duplicate_frames,
                    tty.census.off_ladder_addresses.len()
                )
            } else {
                format!(
                    "chips={} (silent; rx_bytes={})",
                    tty.census.frames, tty.rx_bytes
                )
            };
            out.push_str(&format!(
                "{} [{:?}] {} plug={:?}{} -> {:?}\n",
                tty.path,
                tty.path_kind,
                census,
                tty.plug_present,
                if tty.plug_declared { " (declared)" } else { "" },
                tty.verdict
            ));
            if let Some(role) = &tty.twin_role {
                out.push_str(&format!("    twin wiring: plays {role}\n"));
            }
            if let Some(error) = &tty.error {
                out.push_str(&format!("    ERROR: {error}\n"));
            }
        }
        out.push_str("---- verdict digest ----\n");
        for tty in &self.per_tty {
            let chain = match &tty.verdict {
                ChainVerdict::Bound { chain, .. }
                | ChainVerdict::ConsistentAbsent { chain }
                | ChainVerdict::SilentButPlugAsserted { chain }
                | ChainVerdict::SilentNoPlugEvidence { chain }
                | ChainVerdict::AnsweredButPlugAbsent { chain } => Some(*chain),
                ChainVerdict::OffRoute => None,
            };
            out.push_str(&format!(
                "{}: chain={} {:?}\n",
                tty.path,
                chain
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "off-route".into()),
                tty.verdict
            ));
        }
        if !self.twin_equates.is_empty() {
            out.push_str("---- twin wiring declarations ----\n");
            for (actual, role) in &self.twin_equates {
                out.push_str(&format!("{actual} plays {role}\n"));
            }
        }
        if !self.twin_plugs.is_empty() {
            out.push_str("---- twin plug declarations ----\n");
            for (role, present) in &self.twin_plugs {
                out.push_str(&format!("{role} plug={present}\n"));
            }
        }
        out.push_str("---- honesty ----\n");
        out.push_str(self.honesty);
        out.push('\n');
        out
    }
}

// ---------------------------------------------------------------------------
// The bounded per-tty scan
// ---------------------------------------------------------------------------

/// Outcome of one tty's bounded scan.
pub struct TtyScanOutcome {
    pub rx_bytes: Vec<u8>,
    pub attempts_used: u8,
}

/// Run the bounded GetAddress scan against one OPEN serial port.
///
/// Before EVERY write the frame is re-verified against the strict allowlist
/// ([`scan_tx_allowed`]); a refusal aborts the scan with an error rather
/// than transmitting anything unadmitted. The caller's overall deadline is
/// honored on top of the per-tty budget.
pub fn run_bounded_scan(
    port: &mut SerialChain,
    budget: &ScanBudget,
    overall_deadline: Instant,
) -> Result<TtyScanOutcome, String> {
    budget
        .validate()
        .map_err(|error| format!("budget invalid: {error}"))?;
    port.set_nonblocking()
        .map_err(|e| format!("nonblocking: {e}"))?;
    let mut rx_bytes = Vec::new();
    let mut attempts_used = 0u8;
    let tty_deadline = std::cmp::min(
        overall_deadline,
        Instant::now()
            .checked_add(budget.worst_case_per_tty())
            .unwrap_or(overall_deadline),
    );
    for attempt in 0..budget.attempts {
        if Instant::now() >= tty_deadline {
            break;
        }
        // Defense in depth: re-verify the allowlist at the write boundary.
        if !scan_tx_allowed(&GET_ADDRESS_UART) {
            return Err(format!(
                "internal safety gate refused TX at attempt {}: {}",
                attempt,
                describe_tx_refusal(&GET_ADDRESS_UART)
            ));
        }
        port.write_bytes(&GET_ADDRESS_UART)
            .map_err(|e| format!("write: {e}"))?;
        attempts_used += 1;
        let window_end = std::cmp::min(
            tty_deadline,
            Instant::now() + Duration::from_millis(u64::from(budget.rx_window_ms)),
        );
        let mut scratch = [0u8; 4096];
        while Instant::now() < window_end {
            let n = port
                .read_bytes(&mut scratch)
                .map_err(|e| format!("read: {e}"))?;
            if n > 0 {
                rx_bytes.extend_from_slice(&scratch[..n]);
            } else {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        if Instant::now() >= tty_deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(u64::from(budget.inter_attempt_ms)));
    }
    Ok(TtyScanOutcome {
        rx_bytes,
        attempts_used,
    })
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct Cli {
    paths: Vec<String>,
    platform: Platform,
    baud: u32,
    budget: ScanBudget,
    live_authorized: bool,
    json_path: Option<String>,
    observe_only: bool,
    /// `--twin-equate actual=role` declarations (twin scope only).
    twin_equates: Vec<(String, String)>,
    /// `--twin-plug role=0|1` declarations (twin scope only).
    twin_plugs: Vec<(String, bool)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Platform {
    S19k,
    S21,
}

impl Default for Cli {
    fn default() -> Self {
        Self {
            paths: s19k_route_rows()
                .iter()
                .map(|route| route.uart.clone())
                .collect(),
            platform: Platform::S19k,
            baud: 115_200,
            budget: ScanBudget::default(),
            live_authorized: false,
            json_path: None,
            observe_only: false,
            twin_equates: Vec::new(),
            twin_plugs: Vec::new(),
        }
    }
}

enum ParseOutcome {
    Run(Cli),
    Help,
}

fn usage() -> &'static str {
    "dcent-chain-discover — Track-1 tty-to-chain discovery evidence (read-class scan)\n\
     \n\
     USAGE:\n\
       dcent-chain-discover [OPTIONS] [PATH ...]\n\
       dcent-chain-discover --bmm101-capture FILE\n\
       The BMM 101 mode decodes an ordinary file of BM1362 reset replies without opening a UART.\n\
     \n\
     PATH defaults to the S19k native route set (/dev/ttyS3 /dev/ttyS2 /dev/ttyS1).\n\
     Accepts up to 4 paths. Twin/emulated paths (/dev/pts/*, /dev/vport*) scan freely;\n\
     real-miner paths require --live-chain-scan-authorized and are REFUSED otherwise.\n\
     /dev/ttyS0 (console) is always refused.\n\
     \n\
     OPTIONS:\n\
       --platform s19k|s21     Route table for correlation (default s19k).\n\
       --baud HZ               UART baud (default 115200, the native enumeration rate).\n\
       --attempts N            GetAddress attempts per tty (1..=8, default 3).\n\
       --rx-window-ms MS       RX window per attempt (50..=2000, default 400).\n\
       --timeout-ms MS         Hard overall deadline (1..=120000, default 15000).\n\
       --observe-only          Open + listen ONLY; transmit nothing at all.\n\
       --json PATH|'-'         Write the structured evidence record as JSON.\n\
       --twin-equate ACTUAL=ROLE\n\
                               TWIN WIRING declaration: path ACTUAL (a pty/vport)\n\
                               plays route-table tty ROLE (e.g. /dev/pts/5=/dev/ttyS3).\n\
                               Recorded verbatim; correlation runs on the ROLE.\n\
       --twin-plug ROLE=0|1    TWIN PLUG declaration for ROLE's plug GPIO\n\
                               (host runs have no gpio-mockup; declared, not observed).\n\
       --live-chain-scan-authorized\n\
                               EXACT operator token authorizing live-miner-class\n\
                               paths (the only writes are GetAddress broadcasts).\n\
       --help, -h              This help.\n\
     \n\
     SAFETY: the only frame this tool can transmit is the GetAddress broadcast\n\
     55 AA 52 05 00 00 0A (read-register 0x00). No SetAddress, no register\n\
     writes, no frequency/voltage/fan commands, no reboots, no persistent\n\
     writes. Plug GPIOs are observed read-only (never exported).\n\
     \n\
     EXIT: 0 scan completed (honest negatives included) · 2 usage · 3 refusal\n\
     4 device error.\n"
}

fn parse_args_from<I, S>(args: I) -> Result<ParseOutcome, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut cli = Cli::default();
    let mut explicit_paths: Vec<String> = Vec::new();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_ref() {
            "--help" | "-h" => return Ok(ParseOutcome::Help),
            "--platform" => {
                let value = take_value(&mut args, "--platform")?;
                cli.platform = match value.as_str() {
                    "s19k" => Platform::S19k,
                    "s21" => Platform::S21,
                    other => return Err(format!("--platform must be s19k or s21 (got {other})")),
                };
            }
            "--baud" => {
                let value = take_value(&mut args, "--baud")?;
                cli.baud = parse_u64_range(&value, "--baud", 1_200, 6_000_000)? as u32;
            }
            "--attempts" => {
                let value = take_value(&mut args, "--attempts")?;
                cli.budget.attempts = parse_u64_range(&value, "--attempts", 1, 8)? as u8;
            }
            "--rx-window-ms" => {
                let value = take_value(&mut args, "--rx-window-ms")?;
                cli.budget.rx_window_ms =
                    parse_u64_range(&value, "--rx-window-ms", 50, 2_000)? as u32;
            }
            "--timeout-ms" => {
                let value = take_value(&mut args, "--timeout-ms")?;
                cli.budget.total_deadline_ms =
                    parse_u64_range(&value, "--timeout-ms", 1, 120_000)? as u32;
            }
            "--json" => {
                let value = take_value(&mut args, "--json")?;
                cli.json_path = Some(value);
            }
            "--observe-only" => cli.observe_only = true,
            "--twin-equate" => {
                let value = take_value(&mut args, "--twin-equate")?;
                let (actual, role) = value
                    .split_once('=')
                    .ok_or("--twin-equate needs ACTUAL=ROLE (e.g. /dev/pts/5=/dev/ttyS3)")?;
                let (actual, role) = (actual.trim().to_string(), role.trim().to_string());
                if classify_discover_path(&actual) != DiscoverPathKind::TwinEmulated {
                    return Err(format!(
                        "--twin-equate ACTUAL must be a twin path (/dev/pts/* or /dev/vport*): {actual}"
                    ));
                }
                if !role.starts_with("/dev/ttyS") || role == "/dev/ttyS0" {
                    return Err(format!(
                        "--twin-equate ROLE must be a hash UART (/dev/ttyS1..S3): {role}"
                    ));
                }
                cli.twin_equates.push((actual, role));
            }
            "--twin-plug" => {
                let value = take_value(&mut args, "--twin-plug")?;
                let (role, state) = value
                    .split_once('=')
                    .ok_or("--twin-plug needs ROLE=0|1 (e.g. /dev/ttyS3=0)")?;
                let role = role.trim().to_string();
                let present = match state.trim() {
                    "0" => false,
                    "1" => true,
                    other => return Err(format!("--twin-plug state must be 0 or 1 (got {other})")),
                };
                if !role.starts_with("/dev/ttyS") || role == "/dev/ttyS0" {
                    return Err(format!(
                        "--twin-plug ROLE must be a hash UART (/dev/ttyS1..S3): {role}"
                    ));
                }
                cli.twin_plugs.push((role, present));
            }
            LiveAuthorization::TOKEN => cli.live_authorized = true,
            other if other.starts_with('-') => return Err(format!("unknown argument: {other}")),
            other => explicit_paths.push(other.to_string()),
        }
    }
    // Explicit paths (any CLI position) beat the platform default set.
    if !explicit_paths.is_empty() {
        cli.paths = explicit_paths;
    }
    cli.budget
        .validate()
        .map_err(|error| format!("scan budget: {error}"))?;
    if cli.paths.is_empty() || cli.paths.len() > 4 {
        return Err("provide 1..=4 device paths (or none for the platform route set)".into());
    }
    let mut seen = BTreeSet::new();
    for path in &cli.paths {
        if !seen.insert(path.clone()) {
            return Err(format!("duplicate device path: {path}"));
        }
    }
    // Twin declarations are twin-scope-only and must name route-table roles.
    let route_uarts: Vec<String> = route_rows_for(cli.platform)
        .into_iter()
        .map(|route| route.uart)
        .collect();
    for (actual, role) in &cli.twin_equates {
        if cli.live_authorized
            || cli
                .paths
                .iter()
                .any(|path| classify_discover_path(path) == DiscoverPathKind::LiveMinerClass)
        {
            return Err(format!(
                "--twin-equate {actual}={role} is twin-scope only (live scan observes the real {role})"
            ));
        }
        if !cli.paths.contains(actual) {
            return Err(format!(
                "--twin-equate ACTUAL {actual} is not in the scan set"
            ));
        }
        if !route_uarts.contains(role) {
            return Err(format!(
                "--twin-equate ROLE {role} is not a {} route-table UART",
                match cli.platform {
                    Platform::S19k => "s19k",
                    Platform::S21 => "s21",
                }
            ));
        }
    }
    for (role, _) in &cli.twin_plugs {
        if !route_uarts.contains(role) {
            return Err(format!(
                "--twin-plug ROLE {role} is not a route-table UART for the selected platform"
            ));
        }
    }
    Ok(ParseOutcome::Run(cli))
}

fn take_value<I, S>(args: &mut I, flag: &str) -> Result<String, String>
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    args.next()
        .map(|value| value.as_ref().to_string())
        .ok_or_else(|| format!("{flag} requires a value"))
}

fn parse_u64_range(value: &str, flag: &str, min: u64, max: u64) -> Result<u64, String> {
    let parsed: u64 = value
        .parse()
        .map_err(|_| format!("{flag} must be an integer"))?;
    if parsed < min || parsed > max {
        return Err(format!("{flag} must be {min}..={max}"));
    }
    Ok(parsed)
}

fn route_rows_for(platform: Platform) -> Vec<RouteRow> {
    match platform {
        Platform::S19k => s19k_route_rows(),
        Platform::S21 => s21_route_rows(),
    }
}

const BMM101_RESET_FRAME_BYTES: usize = SERIAL_RESP_PREAMBLE.len() + UNASSIGNED_ADDRESS_BODY_BYTES;
const BMM101_CAPTURE_LIMIT: usize = u8::MAX as usize * BMM101_RESET_FRAME_BYTES;

#[derive(Debug, PartialEq, Eq, Serialize)]
struct Bmm101CaptureEvidence {
    schema: &'static str,
    compatible: &'static str,
    device: &'static str,
    of_node: &'static str,
    expected_chip_count: u8,
    reset_reply_frames: u8,
    observation: &'static str,
    device_contact: bool,
}

fn bmm101_capture_evidence(bytes: &[u8]) -> Result<Bmm101CaptureEvidence, String> {
    if bytes.len() > BMM101_CAPTURE_LIMIT || bytes.len() % BMM101_RESET_FRAME_BYTES != 0 {
        return Err("capture must contain complete nine-byte BM1362 reset replies".into());
    }
    let mut bodies = Vec::new();
    for frame in bytes.chunks_exact(BMM101_RESET_FRAME_BYTES) {
        let body = frame.strip_prefix(&SERIAL_RESP_PREAMBLE).ok_or_else(|| {
            format!("reply {} is missing the AA 55 preamble", bodies.len() + 1)
        })?;
        bodies.push(body);
    }
    let (reset_reply_frames, observation) = if bodies.is_empty() {
        (0, "empty_capture")
    } else {
        let window = validate_unassigned_address_window(bodies)
            .map_err(|error| format!("invalid BM1362 reset reply window: {error:?}"))?;
        (window.observed_frames().get(), "valid_reset_replies")
    };
    // Held Braiins 26.04 maps ii2 enum 7 to the one-chain formatter.
    // Linux maps its permitted index 1 to the serial1 OF alias.
    Ok(Bmm101CaptureEvidence {
        schema: "dcentos.bmm101-offline-capture/v1",
        compatible: "braiins,stm32mp157c-ii2-bmm1",
        device: "/dev/ttySTM1",
        of_node: "/soc/serial@4000f000",
        expected_chip_count: 4,
        reset_reply_frames,
        observation,
        device_contact: false,
    })
}

fn read_bmm101_capture(path: &Path) -> Result<Bmm101CaptureEvidence, String> {
    // Check before and after opening. A capture is an ordinary file, never a
    // tty, FIFO, or symlink to a device.
    let regular = path
        .symlink_metadata()
        .map_err(|error| error.to_string())?
        .is_file();
    if !regular {
        return Err("capture path must be a regular file".into());
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| error.to_string())?;
    if !file.metadata().map_err(|error| error.to_string())?.is_file() {
        return Err("capture path must be a regular file".into());
    }
    let mut bytes = Vec::new();
    file.take(BMM101_CAPTURE_LIMIT as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    bmm101_capture_evidence(&bytes)
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

fn main() -> ExitCode {
    let mut raw_args = std::env::args_os().skip(1);
    if raw_args.next().is_some_and(|arg| arg == "--bmm101-capture") {
        let (Some(path), None) = (raw_args.next(), raw_args.next()) else {
            eprintln!("usage: dcent-chain-discover --bmm101-capture FILE");
            return ExitCode::from(2);
        };
        let result = read_bmm101_capture(Path::new(&path)).and_then(|evidence| {
            let mut out = std::io::stdout().lock();
            serde_json::to_writer(&mut out, &evidence).map_err(|error| error.to_string())?;
            writeln!(out).map_err(|error| error.to_string())
        });
        return match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("dcent-chain-discover: BMM 101 capture: {error}");
                ExitCode::from(4)
            }
        };
    }
    let cli = match parse_args_from(std::env::args().skip(1)) {
        Ok(ParseOutcome::Run(cli)) => cli,
        Ok(ParseOutcome::Help) => {
            let _ = std::io::stdout().write_all(usage().as_bytes());
            return ExitCode::SUCCESS;
        }
        Err(error) => {
            eprintln!("dcent-chain-discover: {error}");
            eprint!("{}", usage());
            return ExitCode::from(2);
        }
    };

    // ---- Authorization gate: BEFORE any device is touched. ----
    let mut kinds = Vec::with_capacity(cli.paths.len());
    for path in &cli.paths {
        let kind = classify_discover_path(path);
        if kind == DiscoverPathKind::Refused {
            eprintln!(
                "dcent-chain-discover: refusing path {path} (console or not a serial device; \
                 twin paths are /dev/pts/* or /dev/vport*)"
            );
            return ExitCode::from(3);
        }
        kinds.push(kind);
    }
    let live_requested = kinds
        .iter()
        .any(|kind| *kind == DiscoverPathKind::LiveMinerClass);
    let mixed = live_requested
        && kinds
            .iter()
            .any(|kind| *kind == DiscoverPathKind::TwinEmulated);
    if mixed {
        eprintln!(
            "dcent-chain-discover: refusing a MIXED live+twin path set — run one scope per \
             record (evidence scope stays unambiguous)"
        );
        return ExitCode::from(3);
    }
    let authorization = if live_requested {
        if !cli.live_authorized {
            eprintln!(
                "dcent-chain-discover: {path_set:?} are live-miner-class device paths. \
                 Live-Hardware Safety: NO live contact without explicit operator \
                 authorization. Re-run with the exact token {token} (and the operator \
                 runbook) to authorize a live scan. Nothing was opened.",
                path_set = cli.paths,
                token = LiveAuthorization::TOKEN,
            );
            return ExitCode::from(3);
        }
        // The token was an exact CLI literal (parse_args_from admits only
        // that exact string) — the parse IS the authorization proof.
        match LiveAuthorization::authorize(LiveAuthorization::TOKEN) {
            Ok(auth) => Some(auth),
            Err(error) => {
                eprintln!("dcent-chain-discover: {error}");
                return ExitCode::from(3);
            }
        }
    } else {
        None
    };
    let scope: &'static str = if authorization.is_some() {
        "live_authorized"
    } else {
        "twin"
    };

    // ---- Route table + budget. ----
    let routes = route_rows_for(cli.platform);
    let routes_source: &'static str = routes.first().map(|route| route.source).unwrap_or("");
    let overall_deadline =
        Instant::now() + Duration::from_millis(u64::from(cli.budget.total_deadline_ms));

    // ---- Scan each tty (bounded, sequenced; one failure never aborts the set).
    let mut per_tty = Vec::with_capacity(cli.paths.len());
    let mut any_device_error = false;
    for (path, kind) in cli.paths.iter().zip(kinds) {
        // TWIN WIRING: correlation runs on the declared ROLE when present.
        let role = cli
            .twin_equates
            .iter()
            .find(|(actual, _)| actual == path)
            .map(|(_, role)| role.clone());
        let correlate_path = role.clone().unwrap_or_else(|| path.clone());
        let route = routes.iter().find(|route| route.uart == correlate_path);
        let plug_gpio = route.map(|route| route.plug_gpio);
        // Plug evidence: a twin DECLARATION wins over an (absent) sysfs
        // observation, and the record marks it declared, never observed.
        let declared_plug = cli
            .twin_plugs
            .iter()
            .find(|(plug_role, _)| *plug_role == correlate_path)
            .map(|(_, present)| *present);
        let plug_present = declared_plug.or_else(|| plug_gpio.and_then(observe_plug_gpio));
        let plug_declared = declared_plug.is_some();
        let mut evidence = TtyEvidence {
            path: path.clone(),
            path_kind: kind,
            twin_role: role,
            tx_frames_hex: Vec::new(),
            attempts: 0,
            rx_bytes: 0,
            rx_hex_preview: String::new(),
            census: ChipCensus::default(),
            plug_gpio,
            plug_present,
            plug_declared,
            verdict: ChainVerdict::OffRoute,
            error: None,
        };
        let open_result: Result<TtyScanOutcome, String> = if cli.observe_only {
            // Literal read-only mode: open + one RX window, ZERO TX.
            match SerialChain::open(path, cli.baud) {
                Ok(mut port) => run_observe_window(&mut port, &cli.budget, overall_deadline),
                Err(error) => Err(format!("open: {error}")),
            }
        } else {
            match SerialChain::open(path, cli.baud) {
                Ok(mut port) => run_bounded_scan(&mut port, &cli.budget, overall_deadline),
                Err(error) => Err(format!("open: {error}")),
            }
        };
        match open_result {
            Ok(outcome) => {
                if !cli.observe_only {
                    evidence.tx_frames_hex = vec![hex_string(&GET_ADDRESS_UART)];
                    evidence.attempts = outcome.attempts_used;
                }
                evidence.rx_bytes = outcome.rx_bytes.len();
                evidence.rx_hex_preview = hex_preview(&outcome.rx_bytes, 48);
                evidence.census = census_from_rx(&outcome.rx_bytes, cli.budget.rx_window_ms);
            }
            Err(error) => {
                evidence.error = Some(error);
                any_device_error = true;
            }
        }
        evidence.verdict = correlate_tty(
            &correlate_path,
            &evidence.census,
            evidence.plug_present,
            &routes,
        );
        per_tty.push(evidence);
        if Instant::now() >= overall_deadline {
            break;
        }
    }

    let evidence = ChainDiscoverEvidence {
        schema: ChainDiscoverEvidence::schema(),
        created_unix_s: unix_now_s(),
        scope,
        platform: match cli.platform {
            Platform::S19k => "am3-aml-s19k",
            Platform::S21 => "modern-aml-s21",
        }
        .to_string(),
        baud: cli.baud,
        budget: cli.budget,
        routes_source,
        twin_equates: cli.twin_equates.clone(),
        twin_plugs: cli.twin_plugs.clone(),
        per_tty,
        honesty: HONESTY_STATEMENT,
    };

    print!("{}", evidence.human_summary());
    match &cli.json_path {
        Some(target) if target != "-" => {
            let json = serde_json::to_string_pretty(&evidence).unwrap_or_else(|_| "{}".into());
            if let Err(error) = std::fs::write(target, format!("{json}\n")) {
                eprintln!("dcent-chain-discover: JSON write to {target} failed: {error}");
                return ExitCode::from(4);
            }
            eprintln!("dcent-chain-discover: evidence JSON -> {target}");
        }
        Some(_) => {
            let json = serde_json::to_string_pretty(&evidence).unwrap_or_else(|_| "{}".into());
            println!("{json}");
        }
        None => {}
    }

    if any_device_error {
        ExitCode::from(4)
    } else {
        ExitCode::SUCCESS
    }
}

/// Pure-listen mode: open, drain ONE RX window, close. Zero TX — the
/// literally-read-only variant for evidence collection on an unknown tty.
fn run_observe_window(
    port: &mut SerialChain,
    budget: &ScanBudget,
    overall_deadline: Instant,
) -> Result<TtyScanOutcome, String> {
    port.set_nonblocking()
        .map_err(|e| format!("nonblocking: {e}"))?;
    let window_end = std::cmp::min(
        overall_deadline,
        Instant::now() + Duration::from_millis(u64::from(budget.rx_window_ms)),
    );
    let mut rx_bytes = Vec::new();
    let mut scratch = [0u8; 4096];
    while Instant::now() < window_end {
        let n = port
            .read_bytes(&mut scratch)
            .map_err(|e| format!("read: {e}"))?;
        if n > 0 {
            rx_bytes.extend_from_slice(&scratch[..n]);
        } else {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    Ok(TtyScanOutcome {
        rx_bytes,
        attempts_used: 0,
    })
}

fn unix_now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn hex_string(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

fn hex_preview(bytes: &[u8], max: usize) -> String {
    let cut = bytes.len().min(max);
    let mut out = hex_string(&bytes[..cut]);
    if bytes.len() > cut {
        out.push_str("..");
    }
    out
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use dcentrald_common::s19k_bm1366_uart_rx::UART_RESP_PREAMBLE;
    use dcentrald_common::s19k_bm1366_wire_b::{
        cmd_chain_inactive_bcast, cmd_get_address_bcast, cmd_set_address, cmd_set_config,
        pack_read_register_bcast_uart,
    };

    const BMM101_RESET_REPLY: [u8; BMM101_RESET_FRAME_BYTES] =
        [0xaa, 0x55, 0x13, 0x62, 0x03, 0, 0, 0, 0x0d];

    #[test]
    fn bmm101_capture_keeps_frames_separate_from_expected_chips() {
        let observed = bmm101_capture_evidence(&BMM101_RESET_REPLY.repeat(2)).unwrap();
        assert_eq!(observed.device, "/dev/ttySTM1");
        assert_eq!(observed.of_node, "/soc/serial@4000f000");
        assert_eq!(observed.expected_chip_count, 4);
        assert_eq!(observed.reset_reply_frames, 2);
        assert_eq!(observed.observation, "valid_reset_replies");
        assert!(!observed.device_contact);

        let empty = bmm101_capture_evidence(&[]).unwrap();
        assert_eq!(empty.observation, "empty_capture");
        assert_eq!(empty.reset_reply_frames, 0);
        assert!(!empty.device_contact);
    }

    #[test]
    fn bmm101_capture_rejects_wrong_preamble_crc_and_partial_reply() {
        let mut frame = BMM101_RESET_REPLY;
        frame[0] ^= 1;
        assert!(bmm101_capture_evidence(&frame).unwrap_err().contains("AA 55"));
        frame[0] ^= 1;
        frame[8] ^= 1;
        assert!(bmm101_capture_evidence(&frame).unwrap_err().contains("CrcMismatch"));
        assert!(bmm101_capture_evidence(&frame[..8]).is_err());
    }

    // ---- Authorization gate -------------------------------------------------

    #[test]
    fn authorization_admits_only_the_exact_literal() {
        assert!(LiveAuthorization::authorize(LiveAuthorization::TOKEN).is_ok());
        for wrong in ["", "--authorize", "--live", "--live-chain-scan", "yes"] {
            assert!(
                LiveAuthorization::authorize(wrong).is_err(),
                "{wrong:?} must be refused"
            );
        }
    }

    #[test]
    fn live_paths_are_refused_without_the_token_flow() {
        // The gate the CLI enforces, at the classifier level: every real
        // miner path class is LiveMinerClass (needs authorization), twin
        // seams are free, consoles/garbage are refused.
        assert_eq!(
            classify_discover_path("/dev/ttyS3"),
            DiscoverPathKind::LiveMinerClass
        );
        assert_eq!(
            classify_discover_path("/dev/ttyS1"),
            DiscoverPathKind::LiveMinerClass
        );
        assert_eq!(
            classify_discover_path("/dev/ttyPS1"),
            DiscoverPathKind::LiveMinerClass
        );
        assert_eq!(
            classify_discover_path("/dev/ttyUSB0"),
            DiscoverPathKind::LiveMinerClass
        );
        assert_eq!(
            classify_discover_path("/dev/pts/7"),
            DiscoverPathKind::TwinEmulated
        );
        assert_eq!(
            classify_discover_path("/dev/vport0p2"),
            DiscoverPathKind::TwinEmulated
        );
        assert_eq!(
            classify_discover_path("/dev/ttyS0"),
            DiscoverPathKind::Refused
        );
        assert_eq!(classify_discover_path("/home/x"), DiscoverPathKind::Refused);
        assert_eq!(
            classify_discover_path("/dev/mem"),
            DiscoverPathKind::Refused
        );
    }

    #[test]
    fn cli_refuses_live_paths_without_the_token() {
        // Parse admits the paths, but the gate in main() refuses: simulate
        // the exact predicate main() applies.
        let cli = parse_args_from(["/dev/ttyS3", "/dev/ttyS2", "/dev/ttyS1"])
            .ok()
            .and_then(|outcome| match outcome {
                ParseOutcome::Run(cli) => Some(cli),
                ParseOutcome::Help => None,
            })
            .expect("parse");
        assert!(!cli.live_authorized);
        let any_live = cli
            .paths
            .iter()
            .any(|path| classify_discover_path(path) == DiscoverPathKind::LiveMinerClass);
        assert!(any_live, "S19k route set is live-class without a token");
    }

    #[test]
    fn cli_authorization_token_parses() {
        let cli = parse_args_from([
            LiveAuthorization::TOKEN,
            "--json",
            "-",
            "/dev/pts/3",
            "/dev/pts/4",
        ])
        .ok()
        .and_then(|outcome| match outcome {
            ParseOutcome::Run(cli) => Some(cli),
            ParseOutcome::Help => None,
        })
        .expect("parse");
        assert!(cli.live_authorized);
        assert_eq!(cli.json_path.as_deref(), Some("-"));
    }

    // ---- Strict TX allowlist -------------------------------------------------

    #[test]
    fn allowlist_admits_exactly_the_get_address_broadcast() {
        let allowlist = scan_tx_allowlist();
        assert_eq!(allowlist.len(), 1, "one admitted frame only");
        assert_eq!(allowlist[0], GET_ADDRESS_UART.to_vec());
        assert!(scan_tx_allowed(&GET_ADDRESS_UART));
        assert!(scan_tx_allowed(&pack_read_register_bcast_uart(0x00)));
        // The body after the 55 AA preamble is the SSOT GetAddress command.
        assert_eq!(&GET_ADDRESS_UART[2..], &cmd_get_address_bcast());
    }

    #[test]
    fn allowlist_refuses_every_stateful_or_write_class_frame() {
        // SetAddress (stateful address assignment).
        let set_address = cmd_set_address(0x10);
        assert!(!scan_tx_allowed(&[
            0x55,
            0xAA,
            set_address[0],
            set_address[1],
            set_address[2],
            set_address[3],
            set_address[4]
        ]));
        // Chain-inactive (stateful).
        let inactive = cmd_chain_inactive_bcast();
        assert!(!scan_tx_allowed(&[
            0x55,
            0xAA,
            inactive[0],
            inactive[1],
            inactive[2],
            inactive[3],
            inactive[4]
        ]));
        // Broadcast and unicast register WRITES (the frequency/voltage/fan
        // class — reg 0x08 PLL, 0x14 ticket, 0x28 FastUART).
        for (broadcast, reg) in [(true, 0x08u8), (true, 0x14), (true, 0x28), (false, 0x08)] {
            let cfg = cmd_set_config(broadcast, 0x00, reg, 0x1130_0200);
            assert!(
                !scan_tx_allowed(&cfg),
                "set_config bcast={broadcast} reg={reg}"
            );
        }
        // Work bodies (0x21 class) — never admitted here.
        let mut work = [0u8; 84];
        work[0] = 0x21;
        work[1] = 0x56;
        work[3] = 0x01;
        assert!(!scan_tx_allowed(&work));
        // Read-register of a NON-zero register (diagnostic class, still
        // outside the declared GetAddress-only allowlist).
        let reg28 = pack_read_register_bcast_uart(0x28);
        assert!(
            !scan_tx_allowed(&reg28),
            "reg-0x28 read is outside the declared allowlist"
        );
        // Corrupted CRC on the admitted template.
        let mut corrupt = GET_ADDRESS_UART;
        corrupt[6] ^= 0x01;
        assert!(!scan_tx_allowed(&corrupt));
        // Truncated / extended forms.
        assert!(!scan_tx_allowed(&GET_ADDRESS_UART[..6]));
        let mut long = GET_ADDRESS_UART.to_vec();
        long.push(0);
        assert!(!scan_tx_allowed(&long));
    }

    #[test]
    fn tx_refusal_description_names_the_class() {
        let cfg = cmd_set_config(true, 0, 0x08, 1);
        assert!(describe_tx_refusal(&cfg).contains("WRITE"));
        assert!(describe_tx_refusal(&cmd_set_address(4)).contains("SetAddress"));
        assert!(describe_tx_refusal(&[0x55, 0xAA, 0x21, 0x56, 0x00]).contains("0x21"));
    }

    // ---- Bounded scan ---------------------------------------------------------

    #[test]
    fn budget_bounds_are_enforced() {
        assert!(ScanBudget::default().validate().is_ok());
        for bad in [
            ScanBudget {
                attempts: 0,
                ..ScanBudget::default()
            },
            ScanBudget {
                attempts: 9,
                ..ScanBudget::default()
            },
            ScanBudget {
                rx_window_ms: 49,
                ..ScanBudget::default()
            },
            ScanBudget {
                rx_window_ms: 2_001,
                ..ScanBudget::default()
            },
            ScanBudget {
                inter_attempt_ms: 1_001,
                ..ScanBudget::default()
            },
            ScanBudget {
                total_deadline_ms: 0,
                ..ScanBudget::default()
            },
            ScanBudget {
                total_deadline_ms: 120_001,
                ..ScanBudget::default()
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?} must be refused");
        }
        // Worst-case arithmetic bounds the per-tty loop.
        let budget = ScanBudget::default();
        assert_eq!(
            budget.worst_case_per_tty(),
            Duration::from_millis(3 * (400 + 50))
        );
        // And a full 4-tty run still fits the default overall deadline law.
        assert!(
            budget.worst_case_per_tty().saturating_mul(4)
                <= Duration::from_millis(u64::from(budget.total_deadline_ms))
        );
    }

    #[test]
    fn cli_rejects_out_of_bounds_budget() {
        assert!(parse_args_from(["--attempts", "9"]).is_err());
        assert!(parse_args_from(["--rx-window-ms", "10"]).is_err());
        assert!(parse_args_from(["--timeout-ms", "999999"]).is_err());
        assert!(parse_args_from(["--baud", "0"]).is_err());
    }

    // ---- Census ----------------------------------------------------------------

    /// Build a GetAddress reply frame for a chip (the responder layout
    /// `command_reply_from_frame` decodes: value BE(4) with chip_id in the
    /// high half, responder addr, reg 0, 00 00, trailer CRC5).
    fn chip_reply_frame(chip_id: u16, responder: u8) -> [u8; 11] {
        let value = ((chip_id as u32) << 16) | u32::from(responder);
        let payload = [
            (value >> 24) as u8,
            (value >> 16) as u8,
            (value >> 8) as u8,
            value as u8,
            responder,
            0x00,
            0x00,
            0x00,
        ];
        let mut frame = [0u8; 11];
        frame[0..2].copy_from_slice(&UART_RESP_PREAMBLE);
        frame[2..10].copy_from_slice(&payload);
        // Trailer: response CRC5 over the payload (init 0x03) in bits 4:0.
        let crc = dcentrald_common::s19k_bm1366_uart_rx::command_response_crc5(&payload);
        frame[10] = crc & 0x1F;
        frame
    }

    fn s19k_census_bytes(count: usize, interval: u8) -> Vec<u8> {
        let mut bytes = Vec::new();
        for i in 0..count {
            let responder = (i as u16 * interval as u16) as u8;
            bytes.extend_from_slice(&chip_reply_frame(0x1366, responder));
        }
        bytes
    }

    #[test]
    fn census_counts_a_full_77_chip_bm1366_chain_on_the_stride_ladder() {
        // S19k truth: 77 chips, interval 3 (the SSOT arithmetic:
        // addr_interval_for_chips(77) == 3 — pinned in chain_nonce_space).
        let bytes = s19k_census_bytes(77, 3);
        let census = census_from_rx(&bytes, 400);
        assert_eq!(census.frames, 77);
        assert_eq!(census.chip_id, Some(0x1366));
        assert_eq!(census.family, Some("BM1366"));
        assert_eq!(census.unique_addresses.len(), 77);
        assert_eq!(census.unique_addresses.first(), Some(&0));
        assert_eq!(
            census.unique_addresses.last(),
            Some(&((77u16 * 3 - 3) as u8))
        );
        assert!(census.duplicate_frames == 0);
        assert!(census.off_ladder_addresses.is_empty());
    }

    #[test]
    fn census_flags_off_ladder_addresses() {
        // A 77-chip census (interval 3) plus one phantom responder at 5:
        // observed count 78 keeps the SSOT stride at floor(256/78) = 3, and
        // 5 % 3 != 0 — recorded as off-ladder, never silently accepted.
        let mut bytes = s19k_census_bytes(77, 3);
        bytes.extend_from_slice(&chip_reply_frame(0x1366, 0x05));
        let census = census_from_rx(&bytes, 400);
        assert_eq!(census.unique_addresses.len(), 78);
        assert_eq!(
            SerialChainGeneration::Bm1366.addr_interval_for_chips(78),
            3,
            "78 observed chips keep the stride at 3"
        );
        assert_eq!(census.off_ladder_addresses, vec![0x05]);
    }

    #[test]
    fn census_reads_non_1366_families_from_the_register0_replies() {
        // S21-class BM1368 census (ChipAddress classifier is 0x1366-only;
        // the census reads the generic register-0 reply rows).
        let mut bytes = Vec::new();
        for i in 0..3u16 {
            bytes.extend_from_slice(&chip_reply_frame(0x1368, (i * 2) as u8));
        }
        let census = census_from_rx(&bytes, 400);
        assert_eq!(census.chip_id, Some(0x1368));
        assert_eq!(census.family, Some("BM1368"));
        assert_eq!(census.unique_addresses, vec![0, 2, 4]);
    }

    #[test]
    fn census_is_silent_on_silence_noise_and_crc_corrupt_frames() {
        assert_eq!(census_from_rx(&[], 400).frames, 0);
        // Noise without a preamble.
        assert_eq!(
            census_from_rx(&[0x00, 0x00, 0xAA, 0x01, 0x02], 400).frames,
            0
        );
        // CRC-corrupted replies never count (the observe layer drops them).
        let mut corrupt = chip_reply_frame(0x1366, 0);
        corrupt[4] ^= 0x80;
        assert_eq!(census_from_rx(&corrupt, 400).frames, 0);
    }

    #[test]
    fn generation_table_covers_the_serial_chain_families() {
        for (chip_id, family) in [
            (0x1362u16, "BM1362"),
            (0x1366, "BM1366"),
            (0x1368, "BM1368"),
            (0x1370, "BM1370"),
        ] {
            assert_eq!(
                generation_for_chip_id(chip_id).map(|_| family),
                Some(family)
            );
        }
        assert!(generation_for_chip_id(0x1398).is_none());
    }

    // ---- Route correlation -----------------------------------------------------

    #[test]
    fn s19k_route_rows_mirror_the_hal_table() {
        let rows = s19k_route_rows();
        assert_eq!(rows.len(), 3);
        // The wave-11 native route law: ttyS3->chain0(board1), ttyS2->1(2),
        // ttyS1->2(3); plugs 439/440/441.
        let expected = [
            (0u8, Some(1u8), "/dev/ttyS3", 439u32),
            (1, Some(2), "/dev/ttyS2", 440),
            (2, Some(3), "/dev/ttyS1", 441),
        ];
        for (row, (chain, board, uart, plug)) in rows.iter().zip(expected) {
            assert_eq!(row.chain_index, chain);
            assert_eq!(row.board_address, board);
            assert_eq!(row.uart, uart);
            assert_eq!(row.plug_gpio, plug);
        }
        // Cross-pin against the HAL source of truth (types stay in lockstep).
        assert_eq!(rows.len(), S19K_NATIVE_LOGICAL_CHAIN_ROUTES.len());
        for (row, route) in rows.iter().zip(S19K_NATIVE_LOGICAL_CHAIN_ROUTES.iter()) {
            assert_eq!(row.uart, route.uart);
            assert_eq!(row.plug_gpio, route.plug_gpio);
        }
    }

    #[test]
    fn s21_route_rows_mirror_the_s21_uarts() {
        let rows = s21_route_rows();
        assert_eq!(rows.len(), 3);
        for (slot, row) in rows.iter().enumerate() {
            assert_eq!(row.chain_index as usize, slot);
            assert_eq!(row.uart, S21_UARTS[slot]);
            assert_eq!(row.plug_gpio, 439 + slot as u32);
            assert!(row.board_address.is_none());
        }
    }

    #[test]
    fn correlation_binds_an_answered_route_with_plug_evidence() {
        let routes = s19k_route_rows();
        let census = census_from_rx(&s19k_census_bytes(77, 3), 400);
        let verdict = correlate_tty("/dev/ttyS3", &census, Some(true), &routes);
        assert_eq!(
            verdict,
            ChainVerdict::Bound {
                chain: 0,
                board_address: Some(1),
                plug_consistent: Some(true),
            }
        );
        // Without plug evidence the bind still holds (plug_consistent=None).
        assert_eq!(
            correlate_tty("/dev/ttyS2", &census, None, &routes),
            ChainVerdict::Bound {
                chain: 1,
                board_address: Some(2),
                plug_consistent: None,
            }
        );
    }

    #[test]
    fn correlation_books_silence_and_contradictions_as_findings() {
        let routes = s19k_route_rows();
        let silent = ChipCensus::default();
        // Silence + plug deasserted = consistent absence (the .88 twin law:
        // plug 439=0 => chain0/ttyS3 absent).
        assert_eq!(
            correlate_tty("/dev/ttyS3", &silent, Some(false), &routes),
            ChainVerdict::ConsistentAbsent { chain: 0 }
        );
        // Silence + plug asserted = FINDING.
        assert_eq!(
            correlate_tty("/dev/ttyS1", &silent, Some(true), &routes),
            ChainVerdict::SilentButPlugAsserted { chain: 2 }
        );
        // Silence, no plug evidence.
        assert_eq!(
            correlate_tty("/dev/ttyS2", &silent, None, &routes),
            ChainVerdict::SilentNoPlugEvidence { chain: 1 }
        );
        // Answered but plug says absent = contradiction FINDING.
        let answered = census_from_rx(&s19k_census_bytes(2, 3), 400);
        assert_eq!(
            correlate_tty("/dev/ttyS1", &answered, Some(false), &routes),
            ChainVerdict::AnsweredButPlugAbsent { chain: 2 }
        );
    }

    #[test]
    fn correlation_leaves_off_route_tty_chain_free() {
        let routes = s19k_route_rows();
        let answered = census_from_rx(&s19k_census_bytes(2, 3), 400);
        assert_eq!(
            correlate_tty("/dev/pts/9", &answered, None, &routes),
            ChainVerdict::OffRoute
        );
    }

    #[test]
    fn route_chain_slots_respect_the_runtime_chain_bound() {
        // Every chain a route can bind must be a legal §9.6 slot (SSOT).
        for rows in [s19k_route_rows(), s21_route_rows()] {
            for row in &rows {
                assert!(ChainNonceSpace::new(row.chain_index).is_some());
                assert!(usize::from(row.chain_index) < RUNTIME_CHAIN_SLOTS);
            }
        }
    }

    // ---- Evidence-record shape ---------------------------------------------------

    fn sample_evidence() -> ChainDiscoverEvidence {
        let routes = s19k_route_rows();
        let answered = census_from_rx(&s19k_census_bytes(77, 3), 400);
        let silent = ChipCensus::default();
        ChainDiscoverEvidence {
            schema: ChainDiscoverEvidence::schema(),
            created_unix_s: 1_800_000_000,
            scope: "twin",
            platform: "am3-aml-s19k".into(),
            baud: 115_200,
            budget: ScanBudget::default(),
            routes_source: routes[0].source,
            twin_equates: vec![
                ("/dev/pts/5".into(), "/dev/ttyS3".into()),
                ("/dev/pts/6".into(), "/dev/ttyS1".into()),
            ],
            twin_plugs: vec![("/dev/ttyS3".into(), false), ("/dev/ttyS1".into(), true)],
            per_tty: vec![
                TtyEvidence {
                    path: "/dev/pts/5".into(),
                    path_kind: DiscoverPathKind::TwinEmulated,
                    twin_role: Some("/dev/ttyS3".into()),
                    tx_frames_hex: vec![hex_string(&GET_ADDRESS_UART)],
                    attempts: 3,
                    rx_bytes: 0,
                    rx_hex_preview: String::new(),
                    census: silent,
                    plug_gpio: Some(439),
                    plug_present: Some(false),
                    plug_declared: true,
                    verdict: ChainVerdict::ConsistentAbsent { chain: 0 },
                    error: None,
                },
                TtyEvidence {
                    path: "/dev/pts/6".into(),
                    path_kind: DiscoverPathKind::TwinEmulated,
                    twin_role: Some("/dev/ttyS1".into()),
                    tx_frames_hex: vec![hex_string(&GET_ADDRESS_UART)],
                    attempts: 3,
                    rx_bytes: 77 * 11,
                    rx_hex_preview: "AA55..".into(),
                    census: answered,
                    plug_gpio: Some(441),
                    plug_present: Some(true),
                    plug_declared: true,
                    verdict: ChainVerdict::Bound {
                        chain: 2,
                        board_address: Some(3),
                        plug_consistent: Some(true),
                    },
                    error: None,
                },
            ],
            honesty: HONESTY_STATEMENT,
        }
    }

    #[test]
    fn evidence_record_serializes_with_the_pinned_schema() {
        let evidence = sample_evidence();
        let json = serde_json::to_value(&evidence).expect("serialize");
        assert_eq!(json["schema"], "dcentos.track1-chain-discover/v1");
        assert_eq!(json["scope"], "twin");
        assert_eq!(json["platform"], "am3-aml-s19k");
        assert_eq!(json["per_tty"].as_array().map(Vec::len), Some(2));
        assert_eq!(
            json["per_tty"][0]["verdict"]["consistent_absent"]["chain"],
            0
        );
        assert_eq!(json["per_tty"][1]["verdict"]["bound"]["chain"], 2);
        assert_eq!(
            json["per_tty"][1]["census"]["chip_id"],
            serde_json::json!(0x1366)
        );
        assert_eq!(
            json["per_tty"][1]["census"]["unique_addresses"]
                .as_array()
                .map(Vec::len),
            Some(77)
        );
        // Twin wiring + plug declarations ride the record, marked declared.
        assert_eq!(json["per_tty"][0]["path"], "/dev/pts/5");
        assert_eq!(json["per_tty"][0]["twin_role"], "/dev/ttyS3");
        assert_eq!(json["per_tty"][0]["plug_declared"], true);
        assert_eq!(json["twin_equates"][0][0], "/dev/pts/5");
        assert_eq!(json["twin_equates"][0][1], "/dev/ttyS3");
        assert_eq!(json["twin_plugs"][0][0], "/dev/ttyS3");
        assert_eq!(json["twin_plugs"][0][1], false);
        // The honesty statement rides every record, verbatim.
        assert_eq!(json["honesty"], HONESTY_STATEMENT);
        // The artifact is one-way Serialize by design (records are never
        // deserialized back into domain types); stability = the text parses
        // into the same structure (Value equality ignores key order).
        let text = serde_json::to_string(&evidence).expect("string");
        let reparsed: serde_json::Value = serde_json::from_str(&text).expect("parse");
        assert_eq!(
            reparsed,
            serde_json::to_value(&evidence).expect("revalue"),
            "JSON artifact must parse back to the same structure"
        );
    }

    #[test]
    fn human_summary_names_every_tty_and_the_scope() {
        let summary = sample_evidence().human_summary();
        assert!(summary.contains("scope=twin"));
        assert!(summary.contains("/dev/pts/5"));
        assert!(summary.contains("/dev/ttyS3"));
        assert!(summary.contains("family=BM1366"));
        assert!(summary.contains("chain=2"));
        assert!(summary.contains("plays /dev/ttyS3"));
        assert!(summary.contains("(declared)"));
        assert!(summary.contains("twin wiring declarations"));
        assert!(summary.contains("TWIN-SCOPE HONESTY"));
    }

    #[test]
    fn allowlisted_tx_hex_is_the_exact_get_address_frame() {
        // 55 AA 52 05 00 00 0A — the one admitted frame, byte-exact.
        assert_eq!(hex_string(&GET_ADDRESS_UART), "55AA520500000A");
        assert_eq!(hex_preview(&GET_ADDRESS_UART, 48), "55AA520500000A");
        assert_eq!(hex_preview(b"0123456789ABCDEF", 8), "3031323334353637..");
    }

    // ---- CLI surface ---------------------------------------------------------------

    #[test]
    fn cli_defaults_to_the_s19k_route_set_in_route_order() {
        let cli = parse_args_from(Vec::<String>::new())
            .ok()
            .and_then(|outcome| match outcome {
                ParseOutcome::Run(cli) => Some(cli),
                ParseOutcome::Help => None,
            })
            .expect("parse");
        assert_eq!(cli.paths, vec!["/dev/ttyS3", "/dev/ttyS2", "/dev/ttyS1"]);
        assert_eq!(cli.baud, 115_200);
        assert!(!cli.live_authorized);
    }

    #[test]
    fn cli_platform_s21_swaps_the_route_set() {
        let cli = parse_args_from(["--platform", "s21"])
            .ok()
            .and_then(|outcome| match outcome {
                ParseOutcome::Run(cli) => Some(cli),
                ParseOutcome::Help => None,
            })
            .expect("parse");
        assert_eq!(cli.paths, vec!["/dev/ttyS3", "/dev/ttyS2", "/dev/ttyS1"]);
    }

    #[test]
    fn cli_rejects_duplicates_garbage_and_wrong_arity() {
        assert!(parse_args_from(["/dev/pts/3", "/dev/pts/3"]).is_err());
        assert!(parse_args_from(["--platform", "am2"]).is_err());
        assert!(parse_args_from(["--nonsense"]).is_err());
        for count in 1..=4 {
            let args: Vec<String> = (0..count).map(|i| format!("/dev/pts/{i}")).collect();
            assert!(parse_args_from(args).is_ok(), "{count} paths must parse");
        }
        let five: Vec<String> = (0..5).map(|i| format!("/dev/pts/{i}")).collect();
        assert!(parse_args_from(five).is_err());
    }

    #[test]
    fn cli_observe_only_never_lists_tx_frames_in_the_record() {
        // The observe-only path builds its evidence with an empty
        // tx_frames_hex and attempts=0 (zero transmissions — pinned here at
        // the shape level; the runtime path is a device test).
        let mut evidence = sample_evidence();
        evidence.per_tty[0].tx_frames_hex.clear();
        evidence.per_tty[0].attempts = 0;
        let json = serde_json::to_value(&evidence).expect("serialize");
        assert_eq!(
            json["per_tty"][0]["tx_frames_hex"].as_array().map(Vec::len),
            Some(0)
        );
        assert_eq!(json["per_tty"][0]["attempts"], 0);
    }

    #[test]
    fn twin_equate_parses_and_rejects_bad_declarations() {
        let cli = parse_args_from([
            "--twin-equate",
            "/dev/pts/5=/dev/ttyS3",
            "--twin-plug",
            "/dev/ttyS3=0",
            "/dev/pts/5",
        ])
        .ok()
        .and_then(|outcome| match outcome {
            ParseOutcome::Run(cli) => Some(cli),
            ParseOutcome::Help => None,
        })
        .expect("parse");
        assert_eq!(
            cli.twin_equates,
            vec![("/dev/pts/5".to_string(), "/dev/ttyS3".to_string())]
        );
        assert_eq!(cli.twin_plugs, vec![("/dev/ttyS3".to_string(), false)]);
        // ACTUAL must be a twin path.
        assert!(parse_args_from(["--twin-equate", "/dev/ttyS3=/dev/ttyS1", "/dev/ttyS3"]).is_err());
        // ROLE must be a hash UART, never the console.
        assert!(parse_args_from(["--twin-equate", "/dev/pts/5=/dev/ttyS0", "/dev/pts/5"]).is_err());
        assert!(parse_args_from(["--twin-equate", "/dev/pts/5=/dev/pts/6", "/dev/pts/5"]).is_err());
        // ROLE must be in the selected platform's route table (ttyS4 is S21
        // drift, not S19k).
        assert!(parse_args_from(["--twin-equate", "/dev/pts/5=/dev/ttyS4", "/dev/pts/5"]).is_err());
        // Twin declarations are refused in a live-authorized run.
        assert!(parse_args_from([
            "--twin-equate",
            "/dev/pts/5=/dev/ttyS3",
            LiveAuthorization::TOKEN,
            "/dev/pts/5"
        ])
        .is_err());
        // Plug state must be 0|1.
        assert!(parse_args_from(["--twin-plug", "/dev/ttyS3=maybe"]).is_err());
        // ACTUAL must be in the scan set.
        assert!(parse_args_from(["--twin-equate", "/dev/pts/5=/dev/ttyS3", "/dev/pts/9"]).is_err());
    }
}

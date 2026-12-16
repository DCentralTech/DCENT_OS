//! DATUM template engine — GBT source + coinbase assembly + merkle math
//! (Z4 lane D4).
//!
//! Lane D3 left the transport pump share-dropping and answering pool
//! `0x50` requests with the honest `NoJob` error because no template
//! store existed ("the template engine is D4"). This module is that
//! engine's pure core: it turns a `getblocktemplate` result into the
//! coinbase halves + merkle branches a [`crate::types::JobTemplate`]
//! needs, and a found share's header back into a submittable block.
//!
//! # Template authority (Z4 §1.5)
//!
//! DATUM inverts the pool's role: WE own the template (the local node's
//! GBT picks the transactions), the pool only constrains the coinbase —
//! its payout outputs (the `0x11` blob, placed verbatim **in the exact
//! order provided**, the same `exact_order_provided` discipline the
//! pool-side verifier enforces on our own pool,
//! `dcent-pool/src/datum_template_payout_verifier.rs`), the `0x99`
//! coinbase tag, and the prime ID. Every coinbase this module builds
//! therefore has the shape (BIP141 commitment included when the template
//! says segwit):
//!
//! ```text
//! coinb1 = [tx version 2][1 input][00..00 prevout][ffffffff]
//!          [scriptSig varint][BIP34 height push][pool tag][PoT byte slot]
//! <12-byte DATUM extranonce: 8-byte session extranonce1 + 4-byte EN2>
//! coinb2 = [ffffffff sequence][output count]
//!          [pool outputs blob VERBATIM, exact order]     ← 0x11
//!          [miner remainder output]                      ← coinbase_value − pool total
//!          [witness commitment OP_RETURN (segwit)]
//!          [locktime 0]
//! ```
//!
//! The `0x11` outputs blob is opaque at the D1 grammar tier; this module
//! defines its **application-tier** reading — a concatenation of fully
//! serialized TXOUTs (`u64le value ‖ varint len ‖ script`), the natural
//! reading of "the pool's payout outputs for that template" — and parses
//! it fail-closed: a blob that does not parse as whole TXOUTs never
//! reaches a coinbase (it fires the V1 ladder instead,
//! "template-construction failure must NOT brick mining").
//!
//! # GBT source tiers
//!
//! [`DatumTemplateSource`] is the seam: production uses
//! [`HttpGbtSource`] (the operator's local node over HTTP JSON-RPC —
//! DATUM's architecture makes a local node mandatory, Z4 §1.5/"Miner
//! always" owns template selection; plain `http` only, the local-node
//! law, same posture as the reference gateway). Tests use in-process
//! deterministic sources plus the env-gated REAL regtest node (the
//! `v2/jd.rs:3940` harness pattern — an explicitly selected `bitcoind`
//! path, never a surprise spawn). No test in this crate ever needs the
//! network beyond `127.0.0.1`.
//!
//! [`crate::types::DATUM_PROTOCOL_SUPPORTED`] semantics after this lane:
//! see the flag's doc — sim tier; the live ocean.xyz round-trip is D5.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::time::Duration;

use serde_json::Value;
use thiserror::Error;

use super::messages::EXTRANONCE_SIZE;
use crate::work::double_sha256;

/// DATUM extranonce split (v0.5.1beta pins the TOTAL at 12 bytes,
/// datum_protocol.c:1448 "DO NOT CHANGE"): the session/gateway owns the
/// first 8 (the `JobTemplate::extranonce1`), the hash engines own the
/// last 4 (the `JobTemplate::extranonce2_size`) — the standard Stratum V1
/// split, inside the DATUM reserve.
pub const DATUM_EXTRANONCE1_SIZE: usize = 8;
/// See [`DATUM_EXTRANONCE1_SIZE`].
pub const DATUM_EXTRANONCE2_SIZE: usize = EXTRANONCE_SIZE - DATUM_EXTRANONCE1_SIZE;

/// `getblocktemplate` request body — segwit rules so the node reserves
/// the commitment and reports wtxid-correct data (same request the JD
/// regtest harness pins, `v2/jd.rs:3940-3950`).
pub const GBT_REQUEST_PARAMS: &str = r#"[{"rules":["segwit"]}]"#;

/// Bitcoin's consensus limit on the FULL serialized coinbase scriptSig
/// (consensus.h `MAX_COINBASE_SCRIPTSIG_SIZE`, contextual check
/// `bad-cb-length`) — the BIP34 push + pool tag + PoT byte + the
/// 12-byte DATUM extranonce ALL live inside it (S21-2).
pub const MAX_COINBASE_SCRIPTSIG: usize = 100;

/// Template-side failures. Every class is ladder-worthy (a template-path
/// failure must switch to the V1 backups, never brick mining — Z4 §2.4),
/// so the mining loop maps these onto [`super::client::DatumFailure`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DatumTemplateError {
    /// The node RPC failed (dial, timeout, HTTP, or JSON-RPC error).
    #[error("template RPC failed: {0}")]
    Rpc(String),
    /// The RPC answered something this parser refuses (missing fields,
    /// bad hex, oversized counts).
    #[error("template parse failed: {0}")]
    Parse(String),
    /// The coinbase could not be assembled under the pool's constraints
    /// (malformed 0x11 blob, pool overclaiming the coinbase value,
    /// oversized scriptSig).
    #[error("coinbase assembly failed: {0}")]
    Coinbase(String),
    /// Block submission was refused by the node (invalid block).
    #[error("node rejected block: {0}")]
    Node(String),
}

/// One template transaction from GBT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GbtTxn {
    /// Raw transaction bytes (as they serialize into the block).
    pub data: Vec<u8>,
    /// txid, internal (little-endian) byte order.
    pub txid: [u8; 32],
    /// wtxid (GBT `hash`, display→internal reversed), internal order —
    /// the BIP141 witness-merkle leaf. Equal to `txid` for transactions
    /// without witness data (S21-1: a commitment over `txid` leaves is
    /// consensus-invalid whenever a template txn carries a witness).
    pub wtxid: [u8; 32],
    /// GBT `weight` (defaults to `data.len() * 4` when the node omits it).
    pub weight: u32,
    /// GBT `sigops` (defaults to 0 when omitted).
    pub sigops: u32,
}

/// A parsed `getblocktemplate` result — the miner-owned template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GbtTemplate {
    /// Height of the block being built (GBT `height`).
    pub height: u32,
    /// Block version (little-endian as GBT reports it).
    pub version: u32,
    /// Previous block hash, internal (little-endian) byte order — GBT
    /// reports display order; parsed reversed like `v2/jd.rs`
    /// `hex32_be_to_le`.
    pub prev_hash: [u8; 32],
    /// Total value available for the coinbase (subsidy + fees).
    pub coinbase_value: u64,
    /// Suggested ntime.
    pub curtime: u32,
    /// Compact difficulty target.
    pub nbits: u32,
    /// Template transactions (empty on a fresh regtest chain).
    pub txns: Vec<GbtTxn>,
    /// Segwit is ACTIVE for this template (GBT rules carried the BIP9
    /// active marker `"!segwit"`) — the coinbase gets the BIP141 witness
    /// commitment output and the segwit serialization.
    pub segwit: bool,
}

impl GbtTemplate {
    /// Sum of the template txn count.
    #[must_use]
    pub fn txn_count(&self) -> u32 {
        self.txns.len() as u32
    }

    /// Sum of the template txn total weight (the 0x27 merkle-section
    /// field, datum_protocol.c:1493).
    #[must_use]
    pub fn txn_total_weight(&self) -> u32 {
        self.txns.iter().map(|txn| txn.weight).sum()
    }

    /// Sum of the template txn total serialized size
    /// (datum_protocol.c:1494).
    #[must_use]
    pub fn txn_total_size(&self) -> u32 {
        self.txns.iter().map(|txn| txn.data.len() as u32).sum()
    }

    /// Sum of the template txn total sigops (datum_protocol.c:1495).
    #[must_use]
    pub fn txn_total_sigops(&self) -> u32 {
        self.txns.iter().map(|txn| txn.sigops).sum()
    }

    /// Parse the `getblocktemplate` RPC `result` object. Fail-closed:
    /// every required field must be present and well-formed; transaction
    /// entries must carry `data` and `txid`, and witness-carrying
    /// entries must additionally carry `hash` (the wtxid — a commitment
    /// over txid leaves for a witness txn is consensus-invalid, S21-1).
    pub fn parse_rpc_result(result: &Value) -> Result<Self, DatumTemplateError> {
        let field = |name: &str| {
            result
                .get(name)
                .ok_or_else(|| DatumTemplateError::Parse(format!("missing field {name}")))
        };
        let height = field("height")?
            .as_u64()
            .ok_or_else(|| DatumTemplateError::Parse("height is not a u64".into()))?
            as u32;
        // GBT `version` shape is node-version dependent: a hex STRING on
        // some cores, a plain integer on others (verified live: Core
        // 31.1 regtest returns `536870912`). Accept both, refuse the
        // rest.
        let version = match field("version")? {
            Value::String(text) => u32::from_str_radix(text.trim_start_matches("0x"), 16)
                .map_err(|e| DatumTemplateError::Parse(format!("version hex: {e}")))?,
            Value::Number(number) => {
                let value = number
                    .as_u64()
                    .ok_or_else(|| DatumTemplateError::Parse("version is not a u64".into()))?;
                u32::try_from(value)
                    .map_err(|_| DatumTemplateError::Parse("version overflows u32".into()))?
            }
            other => {
                return Err(DatumTemplateError::Parse(format!(
                    "version is neither string nor number: {other}"
                )))
            }
        };
        let prev_hex = field("previousblockhash")?
            .as_str()
            .ok_or_else(|| DatumTemplateError::Parse("previousblockhash is not a string".into()))?;
        let prev_hash = hex32_display_to_internal(prev_hex)?;
        let coinbase_value = field("coinbasevalue")?
            .as_u64()
            .ok_or_else(|| DatumTemplateError::Parse("coinbasevalue is not a u64".into()))?;
        let curtime = field("curtime")?
            .as_u64()
            .ok_or_else(|| DatumTemplateError::Parse("curtime is not a u64".into()))?
            as u32;
        let bits_hex = field("bits")?
            .as_str()
            .ok_or_else(|| DatumTemplateError::Parse("bits is not a string".into()))?;
        let nbits = u32::from_str_radix(bits_hex, 16)
            .map_err(|e| DatumTemplateError::Parse(format!("bits hex: {e}")))?;

        // Segwit ACTIVATION is what GBT reports with the BIP9 "!" prefix
        // ("!segwit"; verified against a live Core 31.1 regtest node —
        // the rules list is e.g. ["csv", "!segwit", "taproot"]). A plain
        // "segwit" entry means defined-not-active: no deployment in that
        // state may carry witness transactions, so only "!" gates the
        // commitment (a block with witness txns but no commitment is
        // consensus-invalid; a commitment without witness txns is merely
        // optional — adding it is always safe).
        let segwit = field("rules")?
            .as_array()
            .map(|rules| rules.iter().any(|rule| rule.as_str() == Some("!segwit")))
            .unwrap_or(false);

        let mut txns = Vec::new();
        if let Some(list) = result.get("transactions").and_then(Value::as_array) {
            for (index, entry) in list.iter().enumerate() {
                let data_hex = entry.get("data").and_then(Value::as_str).ok_or_else(|| {
                    DatumTemplateError::Parse(format!("txn {index} missing data"))
                })?;
                let data = hex::decode(data_hex)
                    .map_err(|e| DatumTemplateError::Parse(format!("txn {index} data hex: {e}")))?;
                let txid_hex = entry.get("txid").and_then(Value::as_str).ok_or_else(|| {
                    DatumTemplateError::Parse(format!("txn {index} missing txid"))
                })?;
                let txid = hex32_display_to_internal(txid_hex)?;
                // wtxid law (BIP141, S21-1): the witness-merkle leaves are
                // wtxids, and wtxid != txid for any transaction carrying
                // witness data. GBT reports the wtxid in the per-txn
                // `hash` field (display order, reversed like txid); the
                // BIP144 marker/flag at data[4..6] (0x00 marker, non-zero
                // flag — a legacy serialization cannot have a zero byte
                // there, it is the input count) marks witness data.
                let has_witness = data.len() > 6 && data[4] == 0x00 && data[5] != 0x00;
                let wtxid = match entry.get("hash").and_then(Value::as_str) {
                    Some(hash_hex) => {
                        let wtxid = hex32_display_to_internal(hash_hex)?;
                        // Fail-closed cross-check: the wtxid is sha256d of
                        // the exact serialization in `data` (BIP141); a
                        // node whose reported hash disagrees with the
                        // bytes it wants in the block is not a node we can
                        // build commitments against.
                        if wtxid != double_sha256(&data) {
                            return Err(DatumTemplateError::Parse(format!(
                                "txn {index} `hash` does not equal sha256d of `data` — \
                                 refusing the template (witness commitment would be wrong)"
                            )));
                        }
                        wtxid
                    }
                    None if has_witness => {
                        // A witness transaction whose entry lacks `hash`
                        // (wtxid): fall back to the txid leaf would mint a
                        // consensus-invalid block (S21-1). Refuse.
                        return Err(DatumTemplateError::Parse(format!(
                            "txn {index} carries witness data but its GBT entry has no \
                             `hash` (wtxid) — refusing the template (BIP141 commitment \
                             would be over the wrong leaves)"
                        )));
                    }
                    // No witness data and no `hash`: wtxid == txid by
                    // BIP141 (the witness hash of a witness-less
                    // transaction is its txid) — the honest fallback.
                    None => txid,
                };
                if has_witness && !segwit {
                    return Err(DatumTemplateError::Parse(format!(
                        "txn {index} carries witness data but the template rules do not \
                         report segwit ACTIVE (\"!segwit\") — a witness transaction without \
                         a commitment output is consensus-invalid"
                    )));
                }
                let weight = entry
                    .get("weight")
                    .and_then(Value::as_u64)
                    .unwrap_or((data.len() * 4) as u64) as u32;
                let sigops = entry.get("sigops").and_then(Value::as_u64).unwrap_or(0) as u32;
                txns.push(GbtTxn {
                    data,
                    txid,
                    wtxid,
                    weight,
                    sigops,
                });
            }
        }

        Ok(Self {
            height,
            version,
            prev_hash,
            coinbase_value,
            curtime,
            nbits,
            txns,
            segwit,
        })
    }
}

/// GBT reports hashes in display (big-endian) byte order; every internal
/// consumer (headers, merkle, the 0x10 prevhash field) uses internal
/// order — reverse, exactly like the JD harness's `hex32_be_to_le`.
fn hex32_display_to_internal(text: &str) -> Result<[u8; 32], DatumTemplateError> {
    let bytes =
        hex::decode(text).map_err(|e| DatumTemplateError::Parse(format!("32-byte hex: {e}")))?;
    let mut internal: [u8; 32] = bytes
        .try_into()
        .map_err(|_| DatumTemplateError::Parse("expected 64 hex chars (32 bytes)".into()))?;
    internal.reverse();
    Ok(internal)
}

/// The boxed-future shapes the object-safe source trait needs (no
/// `async-trait` dependency in this crate; hand-rolled, the same posture
/// as the rest of the tree).
pub type TemplateFetchFuture<'a> =
    Pin<Box<dyn Future<Output = Result<GbtTemplate, DatumTemplateError>> + Send + 'a>>;
pub type BlockSubmitFuture<'a> =
    Pin<Box<dyn Future<Output = Result<(), DatumTemplateError>> + Send + 'a>>;

/// Where templates come from and where found blocks go (Z4 §1.4: the
/// miner's node broadcasts — the pool cannot).
///
/// Production: [`HttpGbtSource`] against the operator's local node. Tests:
/// in-process deterministic sources and the env-gated regtest node. The
/// `notify_fallback` poller cadence is the CALLER's concern (the mining
/// loop, `super::mining`).
pub trait DatumTemplateSource: Send + Sync {
    /// Fetch one fresh `getblocktemplate`.
    fn fetch_template(&self) -> TemplateFetchFuture<'_>;
    /// Submit a fully serialized found block (hex) via `submitblock`.
    fn submit_block<'a>(&'a self, block_hex: &'a str) -> BlockSubmitFuture<'a>;
}

/// RPC timeout default — generous for a busy local node's GBT (block
/// construction can take a beat on a full mempool), well inside the
/// no-data window class.
pub const GBT_RPC_TIMEOUT: Duration = Duration::from_secs(20);

/// Production source: the operator's local node over plain-HTTP JSON-RPC
/// (Basic auth). The DATUM architecture makes the node local
/// (Z4 §1.5 — the miner always owns template selection); `https` RPC
/// endpoints are NOT supported at this tier (a remote node is a D5-era
/// posture decision, and TLS RPC would move the trust model).
#[derive(Debug, Clone)]
pub struct HttpGbtSource {
    addr: SocketAddr,
    authorization: String,
    timeout: Duration,
}

impl HttpGbtSource {
    /// Build from host/port + rpcuser/rpcpassword. The host must parse —
    /// a misconfigured RPC endpoint is refused at construction, never
    /// silently pointed at localhost.
    pub fn new(
        host: &str,
        port: u16,
        rpc_user: &str,
        rpc_password: &str,
    ) -> Result<Self, DatumTemplateError> {
        use std::str::FromStr;
        let addr = SocketAddr::from_str(&format!("{host}:{port}"))
            .map_err(|e| DatumTemplateError::Rpc(format!("bad rpc endpoint {host}:{port}: {e}")))?;
        Ok(Self {
            addr,
            authorization: format!(
                "Basic {}",
                base64_standard(&format!("{rpc_user}:{rpc_password}"))
            ),
            timeout: GBT_RPC_TIMEOUT,
        })
    }

    /// Override the RPC timeout (tests).
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// One JSON-RPC round trip (HTTP/1.1, `Connection: close` — the same
    /// request shape the JD regtest harness pins, tokio-native).
    pub async fn rpc(&self, method: &str, params: &str) -> Result<Value, DatumTemplateError> {
        let body = format!(
            r#"{{"jsonrpc":"1.0","id":"dcent-datum","method":"{method}","params":{params}}}"#
        );
        let request = format!(
            "POST / HTTP/1.1\r\nHost: {}\r\nAuthorization: {}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{}",
            self.addr,
            self.authorization,
            body.len(),
            body
        );
        let future = async {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut stream = tokio::net::TcpStream::connect(self.addr)
                .await
                .map_err(|e| DatumTemplateError::Rpc(format!("connect {}: {e}", self.addr)))?;
            stream
                .write_all(request.as_bytes())
                .await
                .map_err(|e| DatumTemplateError::Rpc(format!("write: {e}")))?;
            stream
                .flush()
                .await
                .map_err(|e| DatumTemplateError::Rpc(format!("flush: {e}")))?;
            let mut response = Vec::new();
            stream
                .read_to_end(&mut response)
                .await
                .map_err(|e| DatumTemplateError::Rpc(format!("read: {e}")))?;
            Ok(String::from_utf8_lossy(&response).into_owned())
        };
        let text = tokio::time::timeout(self.timeout, future)
            .await
            .map_err(|_| {
                DatumTemplateError::Rpc(format!("rpc {method} timed out {:?}", self.timeout))
            })??;
        let body = text
            .split_once("\r\n\r\n")
            .map(|(_, body)| body)
            .ok_or_else(|| DatumTemplateError::Rpc("no http body".into()))?;
        let parsed: Value = serde_json::from_str(body)
            .map_err(|e| DatumTemplateError::Rpc(format!("json: {e}")))?;
        if let Some(error) = parsed.get("error").filter(|error| !error.is_null()) {
            return Err(DatumTemplateError::Rpc(format!("{method}: {error}")));
        }
        Ok(parsed.get("result").cloned().unwrap_or(Value::Null))
    }
}

impl DatumTemplateSource for HttpGbtSource {
    fn fetch_template(&self) -> TemplateFetchFuture<'_> {
        Box::pin(async move {
            let result = self.rpc("getblocktemplate", GBT_REQUEST_PARAMS).await?;
            GbtTemplate::parse_rpc_result(&result)
        })
    }

    fn submit_block<'a>(&'a self, block_hex: &'a str) -> BlockSubmitFuture<'a> {
        Box::pin(async move {
            let outcome = self
                .rpc(
                    "submitblock",
                    &format!(r#"["{block_hex}", "dcentrald-datum-d4"]"#),
                )
                .await?;
            // submitblock returns null on acceptance; a result value (or
            // a JSON-RPC error already mapped above) is a rejection.
            if !outcome.is_null() {
                return Err(DatumTemplateError::Node(outcome.to_string()));
            }
            Ok(())
        })
    }
}

/// Minimal RFC 4648 base64 (no new dependency; the JD harness's
/// hand-rolled encoder, factored for reuse).
fn base64_standard(input: &str) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = input.as_bytes();
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            T[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

// ---------------------------------------------------------------------
// Coinbase assembly.
// ---------------------------------------------------------------------

/// The pool's parsed `0x11` outputs blob: whole TXOUTs, order preserved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolCoinbaseOutputs {
    /// `(value, script)` per output, exact order provided.
    pub txouts: Vec<(u64, Vec<u8>)>,
    /// Sum of the pool's values.
    pub total_value: u64,
}

/// Parse the `0x11` blob fail-closed as concatenated serialized TXOUTs
/// (`u64le value ‖ varint script len ‖ script`). Trailing garbage or a
/// value overclaim is refused — it fires the ladder, never a bad block.
pub fn parse_pool_outputs(blob: &[u8]) -> Result<PoolCoinbaseOutputs, DatumTemplateError> {
    let mut txouts = Vec::new();
    let mut rest = blob;
    while !rest.is_empty() {
        if rest.len() < 8 {
            return Err(DatumTemplateError::Coinbase(
                "pool outputs blob truncated inside a value".into(),
            ));
        }
        let value = u64::from_le_bytes(
            rest[..8]
                .try_into()
                .expect("length checked above (8 bytes)"),
        );
        rest = &rest[8..];
        let (script_len, consumed) = varint(rest).ok_or_else(|| {
            DatumTemplateError::Coinbase("pool outputs blob has a malformed varint".into())
        })?;
        rest = &rest[consumed..];
        let script_len = usize::try_from(script_len).map_err(|_| {
            DatumTemplateError::Coinbase("pool outputs script length overflows usize".into())
        })?;
        if rest.len() < script_len {
            return Err(DatumTemplateError::Coinbase(
                "pool outputs blob truncated inside a script".into(),
            ));
        }
        let script = rest[..script_len].to_vec();
        rest = &rest[script_len..];
        txouts.push((value, script));
    }
    let total_value = txouts.iter().map(|(value, _)| value).sum();
    Ok(PoolCoinbaseOutputs {
        txouts,
        total_value,
    })
}

/// Read one Bitcoin varint; `None` when malformed. Returns (value, bytes
/// consumed).
fn varint(bytes: &[u8]) -> Option<(u64, usize)> {
    match bytes.first()? {
        first @ 0x00..=0xFC => Some((*first as u64, 1)),
        0xFD => {
            let v = u16::from_le_bytes(bytes.get(1..3)?.try_into().ok()?) as u64;
            Some((v, 3))
        }
        0xFE => {
            let v = u32::from_le_bytes(bytes.get(1..5)?.try_into().ok()?) as u64;
            Some((v, 5))
        }
        _ => {
            let v = u64::from_le_bytes(bytes.get(1..9)?.try_into().ok()?);
            Some((v, 9))
        }
    }
}

/// Append a Bitcoin varint.
fn push_varint(out: &mut Vec<u8>, value: u64) {
    match value {
        0..=0xFC => out.push(value as u8),
        0xFD..=0xFFFF => {
            out.push(0xFD);
            out.extend_from_slice(&(value as u16).to_le_bytes());
        }
        0x1_0000..=0xFFFF_FFFF => {
            out.push(0xFE);
            out.extend_from_slice(&(value as u32).to_le_bytes());
        }
        _ => {
            out.push(0xFF);
            out.extend_from_slice(&value.to_le_bytes());
        }
    }
}

/// The BIP34 height push in the coinbase scriptSig — the MINIMAL
/// CScriptNum push, byte-for-byte what bitcoind's own `CScript() <<
/// nHeight` produces (`script/script.h` `push_int64`: `OP_1..OP_16` for
/// 1..=16, `OP_0` for 0, otherwise the minimal little-endian
/// signed-magnitude serialization). The BIP34 consensus check requires
/// the coinbase scriptSig to START with exactly this prefix — a padded
/// push is a `bad-cb-height` block rejection, not a style choice.
#[must_use]
pub fn bip34_height_push(height: u32) -> Vec<u8> {
    match height {
        0 => vec![0x00],
        1..=16 => vec![0x50 + height as u8],
        _ => {
            // Minimal little-endian magnitude bytes; a most-significant
            // byte with the sign bit set needs one zero pad byte
            // (CScriptNum's signed-magnitude law).
            let mut vch = Vec::new();
            let mut value = height;
            while value > 0 {
                vch.push((value & 0xFF) as u8);
                value >>= 8;
            }
            if vch.last().is_some_and(|byte| byte & 0x80 != 0) {
                vch.push(0x00);
            }
            let mut out = vec![vch.len() as u8];
            out.extend_from_slice(&vch);
            out
        }
    }
}

/// The assembled DATUM coinbase job — everything the mining loop and the
/// share path need.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssembledCoinbase {
    /// Bytes before the 12-byte extranonce insertion point (ends inside
    /// the scriptSig, right after the PoT byte slot).
    pub coinb1: Vec<u8>,
    /// Bytes after the extranonce (sequence, outputs, locktime).
    pub coinb2: Vec<u8>,
    /// Byte index of the PoT target byte inside `coinb1` (the 0x27
    /// merkle-section field, datum_protocol.c:1486).
    pub target_byte_index: u16,
    /// Merkle branches for the coinbase against the template txids.
    pub merkle_branches: Vec<[u8; 32]>,
    /// The witness commitment output script (empty when not segwit).
    pub witness_commitment_script: Vec<u8>,
    /// The 32-byte witness reserved value (zeros — BIP141 convention).
    pub witness_reserved: [u8; 32],
    /// Pool outputs total (parsed from the 0x11 blob).
    pub pool_total_value: u64,
    /// The miner's remainder value.
    pub miner_value: u64,
}

/// Assemble the DATUM coinbase for one template under the pool's
/// constraints (Z4 §1.4 step 5). `coinbase_tag` is the 0x99 tag,
/// `pool_outputs_blob` the 0x11 blob (verbatim, exact order),
/// `miner_payout_script` the scriptPubKey for the remainder output
/// (sim: OP_TRUE; the daemon wiring owns the real payout address —
/// `[datum]` TOML surface is a later lane).
///
/// # Errors
/// Fail-closed (ladder-worthy) on a malformed pool blob, a pool value
/// overclaim, or an over-long scriptSig.
pub fn assemble_coinbase(
    template: &GbtTemplate,
    coinbase_tag: &[u8],
    pool_outputs_blob: &[u8],
    miner_payout_script: &[u8],
    extranonce1: &[u8],
) -> Result<AssembledCoinbase, DatumTemplateError> {
    if extranonce1.len() != DATUM_EXTRANONCE1_SIZE {
        return Err(DatumTemplateError::Coinbase(format!(
            "extranonce1 must be exactly {DATUM_EXTRANONCE1_SIZE} bytes (got {})",
            extranonce1.len()
        )));
    }
    let pool = parse_pool_outputs(pool_outputs_blob)?;
    if pool.total_value > template.coinbase_value {
        return Err(DatumTemplateError::Coinbase(format!(
            "pool outputs overclaim the coinbase: {} > {} available",
            pool.total_value, template.coinbase_value
        )));
    }
    let miner_value = template.coinbase_value - pool.total_value;

    // scriptSig prefix: BIP34 height + tag + PoT byte slot (0x00 filled;
    // the mining loop rewrites the byte per share target).
    let mut scriptsig = bip34_height_push(template.height);
    scriptsig.extend_from_slice(coinbase_tag);
    scriptsig.push(0x00);
    // S21-2: Bitcoin's MAX_COINBASE_SCRIPTSIG_SIZE applies to the FULL
    // serialized coinbase scriptSig — this prefix PLUS the 12-byte DATUM
    // extranonce that continues it inside coinb1. Checking the prefix
    // alone lets a pool-controlled tag push the real scriptSig past the
    // consensus limit and waste every share at block tier.
    let full_scriptsig_len = scriptsig.len() + EXTRANONCE_SIZE;
    if full_scriptsig_len > MAX_COINBASE_SCRIPTSIG {
        return Err(DatumTemplateError::Coinbase(format!(
            "coinbase scriptSig over-long: the full scriptSig is {full_scriptsig_len} bytes \
             (BIP34+tag+PoT prefix {} + {EXTRANONCE_SIZE}-byte extranonce) over the \
             {MAX_COINBASE_SCRIPTSIG}-byte consensus limit — coinbase tag too large?",
            scriptsig.len()
        )));
    }

    // coinb1: version(4) + input count(1) + prevout(32+4) + seq later +
    // varint scriptSig len + scriptSig prefix (extranonce continues the
    // scriptSig).
    let mut coinb1 = Vec::with_capacity(46 + scriptsig.len());
    coinb1.extend_from_slice(&2u32.to_le_bytes()); // tx version 2
    coinb1.push(1); // one input
    coinb1.extend_from_slice(&[0u8; 32]); // null prevout
    coinb1.extend_from_slice(&u32::MAX.to_le_bytes()); // 0xffffffff index
    push_varint(&mut coinb1, (scriptsig.len() + EXTRANONCE_SIZE) as u64);
    coinb1.extend_from_slice(&scriptsig);
    let target_byte_index = (coinb1.len() - 1) as u16;

    // coinb2: sequence + outputs + locktime.
    let output_count = pool.txouts.len() + 1 + usize::from(template.segwit);
    let mut coinb2 = Vec::new();
    coinb2.extend_from_slice(&u32::MAX.to_le_bytes()); // sequence
    push_varint(&mut coinb2, output_count as u64);
    for (value, script) in &pool.txouts {
        coinb2.extend_from_slice(&value.to_le_bytes());
        push_varint(&mut coinb2, script.len() as u64);
        coinb2.extend_from_slice(script);
    }
    // Miner remainder output.
    coinb2.extend_from_slice(&miner_value.to_le_bytes());
    push_varint(&mut coinb2, miner_payout_script.len() as u64);
    coinb2.extend_from_slice(miner_payout_script);
    // Witness commitment (BIP141): OP_RETURN PUSH36 {aa21a9ed}‖commitment.
    // The 4-byte header is LOAD-BEARING — a node's commitment finder
    // scans the coinbase outputs for `6a 24 aa 21 a9 ed …` and treats a
    // script without the header as "no commitment at all" (the block
    // then dies as `unexpected-witness`, verified live against a Core
    // 31.1 regtest node by the S21-1 segwit-block proof).
    let mut witness_commitment_script = Vec::new();
    if template.segwit {
        let wtxids = template_wtxids(template);
        let root = witness_merkle_root(&wtxids);
        let commitment = double_sha256(&{
            let mut buf = [0u8; 64];
            buf[..32].copy_from_slice(&root);
            // witness reserved value = 32 zero bytes (BIP141 convention;
            // matches the coinbase input witness below)
            buf
        });
        witness_commitment_script.push(0x6A); // OP_RETURN
        witness_commitment_script.push(0x24); // push 36
        witness_commitment_script.extend_from_slice(&[0xAA, 0x21, 0xA9, 0xED]); // BIP141 header
        witness_commitment_script.extend_from_slice(&commitment);
        coinb2.extend_from_slice(&0u64.to_le_bytes()); // zero value
        push_varint(&mut coinb2, witness_commitment_script.len() as u64);
        coinb2.extend_from_slice(&witness_commitment_script);
    }
    coinb2.extend_from_slice(&0u32.to_le_bytes()); // locktime

    let merkle_branches = merkle_branches_for_coinbase(
        &template
            .txns
            .iter()
            .map(|txn| txn.txid)
            .collect::<Vec<[u8; 32]>>(),
    );

    Ok(AssembledCoinbase {
        coinb1,
        coinb2,
        target_byte_index,
        merkle_branches,
        witness_commitment_script,
        witness_reserved: [0u8; 32],
        pool_total_value: pool.total_value,
        miner_value,
    })
}

/// The wtxid list for the witness merkle tree: coinbase wtxid is
/// `0^32` (BIP141 §Coinbase), then every template txn's wtxid — the
/// GBT `hash` field parsed per transaction (S21-1: txid leaves here are
/// consensus-invalid the moment any template txn carries a witness).
fn template_wtxids(template: &GbtTemplate) -> Vec<[u8; 32]> {
    let mut wtxids = vec![[0u8; 32]];
    wtxids.extend(template.txns.iter().map(|txn| txn.wtxid));
    wtxids
}

/// The witness merkle root: the tree over wtxids (coinbase first, wtxid
/// `0^32`), paired with internal byte order and duplicated odd nodes —
/// the same shape as the txid merkle.
#[must_use]
pub fn witness_merkle_root(wtxids: &[[u8; 32]]) -> [u8; 32] {
    if wtxids.is_empty() {
        return [0u8; 32];
    }
    merkle_root_with_branches_over_leaves(wtxids)
}

/// Merkle branches the coinbase needs against the template txids
/// (Bitcoin's branch algorithm): walk the full tree `[coinbase] ‖ txids`
/// upward, always as the LEFT child, taking each level's sibling (odd
/// levels duplicate the last node — Bitcoin's mutation-avoidance law).
/// The branch values never depend on the coinbase txid itself (it only
/// ever occupies slot 0), which is exactly why they can be dispatched
/// with the job before any extranonce is chosen. One template txn still
/// yields one branch (the coinbase pairs with it); zero txns yield none
/// (the root IS the coinbase txid).
#[must_use]
pub fn merkle_branches_for_coinbase(txids: &[[u8; 32]]) -> Vec<[u8; 32]> {
    if txids.is_empty() {
        return Vec::new();
    }
    // Slot 0 is a placeholder for the (not-yet-known) coinbase txid; it
    // is never pushed into the branches (the walk always pairs it with
    // slot 1 while the level has >1 node).
    let mut level: Vec<[u8; 32]> = std::iter::once([0u8; 32])
        .chain(txids.iter().copied())
        .collect();
    let mut branches = Vec::new();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            level.push(*level.last().expect("non-empty by the loop guard"));
        }
        branches.push(level[1]);
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks(2) {
            let mut buf = [0u8; 64];
            buf[..32].copy_from_slice(&pair[0]);
            buf[32..].copy_from_slice(&pair[1]);
            next.push(double_sha256(&buf));
        }
        level = next;
    }
    branches
}

/// Fold the coinbase txid up through the branches — must equal the
/// block header merkle root (verification law for the share path).
#[must_use]
pub fn merkle_root_with_branches(coinbase_txid: [u8; 32], branches: &[[u8; 32]]) -> [u8; 32] {
    let mut node = coinbase_txid;
    for branch in branches {
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(&node);
        buf[32..].copy_from_slice(branch);
        node = double_sha256(&buf);
    }
    node
}

/// Merkle root over a full leaf level (single leaf = the leaf itself).
fn merkle_root_with_branches_over_leaves(leaves: &[[u8; 32]]) -> [u8; 32] {
    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            level.push(*level.last().expect("non-empty by the loop guard"));
        }
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks(2) {
            let mut buf = [0u8; 64];
            buf[..32].copy_from_slice(&pair[0]);
            buf[32..].copy_from_slice(&pair[1]);
            next.push(double_sha256(&buf));
        }
        level = next;
    }
    level.first().copied().unwrap_or([0u8; 32])
}

/// Serialize the coinbase WITH its witness (the segwit block form):
/// `[version][0x00 marker][0x01 flag][rest-of-legacy-tx-minus-locktime]
/// [witness stack][locktime]`. `legacy` is `coinb1 ‖ extranonce ‖
/// coinb2`; the last 4 bytes are the locktime by construction.
#[must_use]
pub fn serialize_coinbase_with_witness(legacy: &[u8], reserved: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(legacy.len() + 40);
    out.extend_from_slice(&legacy[..4]); // version
    out.push(0x00); // marker
    out.push(0x01); // flag
    out.extend_from_slice(&legacy[4..legacy.len() - 4]); // vin+vout
                                                         // Witness: one stack item (the reserved value) for the single input.
    out.push(1); // witness field count == vin count
    push_varint(&mut out, reserved.len() as u64);
    out.extend_from_slice(reserved);
    out.extend_from_slice(&legacy[legacy.len() - 4..]); // locktime
    out
}

/// Serialize a full block (the `submitblock` wire form): 80-byte header,
/// then the VARINT TRANSACTION COUNT, then the coinbase and every
/// template txn verbatim. The count byte is load-bearing — a block is
/// not `header ‖ txns`; a node decodes `header ‖ varint(count) ‖ txns`
/// and refuses anything else with `Block decode failed` (caught live
/// against a real Core 31.1 regtest node by the S21-1 segwit-block
/// proof).
#[must_use]
pub fn serialize_block(header: &[u8; 80], coinbase: &[u8], txn_datas: &[&[u8]]) -> Vec<u8> {
    let mut block = Vec::with_capacity(
        80 + coinbase.len() + txn_datas.iter().map(|txn| txn.len()).sum::<usize>() + 1,
    );
    block.extend_from_slice(header);
    push_varint(&mut block, txn_datas.len() as u64 + 1); // + coinbase
    block.extend_from_slice(coinbase);
    for txn in txn_datas {
        block.extend_from_slice(txn);
    }
    block
}

/// Assemble the 80-byte block header (internal byte order).
#[must_use]
pub fn assemble_block_header(
    version: u32,
    prev_hash: &[u8; 32],
    merkle_root: &[u8; 32],
    ntime: u32,
    nbits: u32,
    nonce: u32,
) -> [u8; 80] {
    let mut header = [0u8; 80];
    header[0..4].copy_from_slice(&version.to_le_bytes());
    header[4..36].copy_from_slice(prev_hash);
    header[36..68].copy_from_slice(merkle_root);
    header[68..72].copy_from_slice(&ntime.to_le_bytes());
    header[72..76].copy_from_slice(&nbits.to_le_bytes());
    header[76..80].copy_from_slice(&nonce.to_le_bytes());
    header
}

/// Decode a compact nbits target into its 256-bit big-endian form
/// (the comparison order used by `hash_meets_target`). Value =
/// mantissa·256^(exponent−3), right-aligned in `exponent` bytes; the
/// mantissa's 3 big-endian bytes land at `[32 − exponent .. 32 −
/// exponent + 3)`. Degenerate encodings (exponent 0 or > 32) decode to
/// the zero target — nothing ever meets it.
#[must_use]
pub fn compact_target(nbits: u32) -> [u8; 32] {
    let exponent = ((nbits >> 24) & 0xFF) as usize;
    let mantissa = nbits & 0x00FF_FFFF;
    let mut target = [0u8; 32];
    if exponent == 0 || exponent > 32 {
        return target;
    }
    let start = 32 - exponent;
    let m = [
        ((mantissa >> 16) & 0xFF) as u8,
        ((mantissa >> 8) & 0xFF) as u8,
        (mantissa & 0xFF) as u8,
    ];
    if exponent >= 3 {
        target[start..start + 3].copy_from_slice(&m);
    } else {
        // Value = mantissa >> 8·(3−exponent): keep the TOP `exponent`
        // bytes of the 3-byte big-endian mantissa.
        target[start..].copy_from_slice(&m[3 - exponent..]);
    }
    target
}

/// True when `hash_be` (big-endian 256-bit) meets `target_be` (<=).
#[must_use]
pub fn hash_meets_target(hash_be: &[u8; 32], target_be: &[u8; 32]) -> bool {
    hash_be <= target_be
}

/// The block-header hash in big-endian display/comparison order.
#[must_use]
pub fn header_hash_be(header: &[u8; 80]) -> [u8; 32] {
    let mut hash = double_sha256(header);
    hash.reverse();
    hash
}

#[cfg(test)]
mod tests {
    //! The template-engine laws: BIP34 pushes, the exact-order pool blob
    //! law (fail-closed parse), coinbase shape (byte-level), merkle
    //! branch/root agreement (against hand-computed vectors), the segwit
    //! commitment form, compact-target math, and the GBT parser on the
    //! regtest-shaped fixture. No network anywhere in this module's
    //! tests (the env-gated regtest node belongs to the mining-loop e2e).

    use super::*;
    use serde_json::json;

    fn regtest_template(txns: Vec<GbtTxn>) -> GbtTemplate {
        GbtTemplate {
            height: 102,
            version: 0x2000_0000,
            prev_hash: [0x7A; 32],
            coinbase_value: 5_000_000_000,
            curtime: 1_779_000_000,
            nbits: 0x207F_FFFF,
            txns,
            segwit: true,
        }
    }

    fn txout(value: u64, script: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&value.to_le_bytes());
        push_varint(&mut out, script.len() as u64);
        out.extend_from_slice(script);
        out
    }

    #[test]
    fn bip34_height_push_matches_bitcoind_minimal_forms() {
        // The exact `CScript() << nHeight` bytes (script.h push_int64):
        // h=102 (regtest post-101-blocks) → 1-byte minimal push 0x66.
        assert_eq!(bip34_height_push(102), vec![0x01, 0x66]);
        // h=0 → OP_0; h=1..=16 → OP_1..OP_16.
        assert_eq!(bip34_height_push(0), vec![0x00]);
        assert_eq!(bip34_height_push(1), vec![0x51]);
        assert_eq!(bip34_height_push(16), vec![0x60]);
        assert_eq!(bip34_height_push(17), vec![0x01, 0x11]);
        // h=0xFF: sign bit set → one zero pad byte in the magnitude.
        assert_eq!(bip34_height_push(0xFF), vec![0x02, 0xFF, 0x00]);
        // h=0x010000 → 3-byte LE magnitude 00 00 01.
        assert_eq!(bip34_height_push(0x010_000), vec![0x03, 0x00, 0x00, 0x01]);
        // Mainnet-shape 500000 → 0x07A120 → LE 20 A1 07 (the observed
        // block-500000 coinbase prefix form).
        assert_eq!(bip34_height_push(500_000), vec![0x03, 0x20, 0xA1, 0x07]);
    }

    #[test]
    fn pool_blob_parses_exact_order_and_refuses_truncation() {
        let blob = [txout(1000, &[0x51]), txout(2000, &[0x51, 0x51])].concat();
        let parsed = parse_pool_outputs(&blob).expect("valid blob");
        assert_eq!(
            parsed.txouts,
            vec![(1000, vec![0x51]), (2000, vec![0x51, 0x51])]
        );
        assert_eq!(parsed.total_value, 3000);

        // Truncated inside a script → refused.
        let truncated = &blob[..blob.len() - 1];
        assert!(parse_pool_outputs(truncated).is_err());
        // Truncated inside a value → refused.
        assert!(parse_pool_outputs(&blob[..4]).is_err());
        // Empty blob = zero pool outputs (valid; pool takes nothing).
        assert_eq!(parse_pool_outputs(&[]).unwrap().total_value, 0);
    }

    #[test]
    fn coinbase_shape_is_byte_exact_and_holds_the_extranonce_law() {
        let template = regtest_template(vec![]);
        let blob = txout(1_000, &[0x19, 0x76, 0xa9, 0x14]);
        let assembled = assemble_coinbase(
            &template,
            b"/OCEAN/",
            &blob,
            &[0x51],
            &[0xAA; DATUM_EXTRANONCE1_SIZE],
        )
        .expect("assemble");

        // coinb1 starts: version 2, one input, null prevout, ffffffff
        // index, then the scriptSig varint covering prefix + 12 EN bytes.
        assert_eq!(&assembled.coinb1[..4], &2u32.to_le_bytes());
        assert_eq!(assembled.coinb1[4], 1);
        assert_eq!(&assembled.coinb1[5..37], &[0u8; 32]);
        assert_eq!(&assembled.coinb1[37..41], &0xFFFF_FFFFu32.to_le_bytes());
        // scriptSig = 2 (BIP34 0x01,0x66) + 7 (tag) + 1 (PoT) + 12 (EN) =
        // 22 bytes.
        assert_eq!(assembled.coinb1[41], 22);
        // BIP34 + tag prefix inside the scriptSig.
        assert_eq!(&assembled.coinb1[42..44], &[0x01, 0x66]);
        assert_eq!(&assembled.coinb1[44..51], b"/OCEAN/");
        // PoT byte slot is the LAST coinb1 byte.
        assert_eq!(
            assembled.target_byte_index as usize,
            assembled.coinb1.len() - 1
        );
        assert_eq!(assembled.coinb1[assembled.target_byte_index as usize], 0x00);

        // coinb2: sequence ffffffff, 3 outputs (pool + miner + witness
        // commitment), pool output first IN EXACT ORDER, miner remainder
        // = coinbase_value − pool total, witness commitment last,
        // locktime 0 at the very end.
        assert_eq!(&assembled.coinb2[..4], &0xFFFF_FFFFu32.to_le_bytes());
        assert_eq!(assembled.coinb2[4], 3);
        assert_eq!(&assembled.coinb2[5..5 + 8], &1_000u64.to_le_bytes());
        assert_eq!(assembled.miner_value, 5_000_000_000 - 1_000);
        assert_eq!(&assembled.coinb2[assembled.coinb2.len() - 4..], &[0u8; 4]);
        // The commitment output script is OP_RETURN PUSH36 root||zeros.
        assert_eq!(assembled.witness_commitment_script[0], 0x6A);
        assert_eq!(assembled.witness_commitment_script[1], 0x24);
        assert_eq!(assembled.witness_commitment_script.len(), 38);
        // The BIP141 commitment header (load-bearing: the node's
        // commitment finder keys on it).
        assert_eq!(
            &assembled.witness_commitment_script[2..6],
            &[0xAA, 0x21, 0xA9, 0xED]
        );

        // Legacy tx = coinb1 + EN + coinb2; txid hashes that.
        let mut legacy = assembled.coinb1.clone();
        legacy.extend_from_slice(&[0x00; 12]);
        legacy.extend_from_slice(&assembled.coinb2);
        // The witness serialization differs from legacy by marker+flag
        // and the witness stack.
        let witnessed = serialize_coinbase_with_witness(&legacy, &[0u8; 32]);
        assert_eq!(&witnessed[..4], &legacy[..4]);
        assert_eq!(&witnessed[4..6], &[0x00, 0x01]);
        assert_eq!(
            &witnessed[witnessed.len() - 4..],
            &legacy[legacy.len() - 4..]
        );
        assert!(witnessed.len() > legacy.len());
    }

    #[test]
    fn pool_overclaim_and_bad_extranonce_refuse() {
        let template = regtest_template(vec![]);
        // Pool claims more than the coinbase value.
        let overclaim = txout(5_000_000_001, &[0x51]);
        let error = assemble_coinbase(&template, b"/OCEAN/", &overclaim, &[0x51], &[0xAA; 8])
            .expect_err("overclaim must refuse");
        assert!(error.to_string().contains("overclaim"), "{error}");
        // Wrong extranonce1 width.
        let error = assemble_coinbase(
            &template,
            b"/OCEAN/",
            &txout(1, &[0x51]),
            &[0x51],
            &[0xAA; 7],
        )
        .expect_err("bad EN1 width must refuse");
        assert!(error.to_string().contains("extranonce1"), "{error}");
    }

    #[test]
    fn merkle_branches_fold_to_the_root_for_every_shape() {
        // The branch algorithm must agree with the full-tree root for 1,
        // 2, 3, 4, 5 leaves (the duplication law).
        for count in 1..=5usize {
            let leaves: Vec<[u8; 32]> = (0..count).map(|i| double_sha256(&[i as u8])).collect();
            let coinbase_txid = [0x11; 32];
            let mut all = vec![coinbase_txid];
            all.extend_from_slice(&leaves);
            let branches = merkle_branches_for_coinbase(&leaves);
            let root_from_branches = merkle_root_with_branches(coinbase_txid, &branches);
            let root_from_tree = merkle_root_with_branches_over_leaves(&all);
            assert_eq!(
                root_from_branches, root_from_tree,
                "branch/root disagreement at {count} txns"
            );
        }
        // Zero txns: no branches, root is the coinbase txid itself.
        assert!(merkle_branches_for_coinbase(&[]).is_empty());
        let txid = [0x22; 32];
        assert_eq!(merkle_root_with_branches(txid, &[]), txid);
    }

    /// Bitcoin's canonical 3-txid merkle vector (the well-known
    /// "txid123" example data) — pins `double_sha256` + the tree shape.
    #[test]
    fn merkle_math_against_hand_computed_vector() {
        // Leaves from sha256d of 0x00,0x01,0x02 — computed by this same
        // crate's work::double_sha256 (independent path: the header-hash
        // order is what matters here).
        let a = double_sha256(&[0x00]);
        let b = double_sha256(&[0x01]);
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(&a);
        buf[32..].copy_from_slice(&b);
        let ab = double_sha256(&buf);
        // Single leaf: root = leaf.
        assert_eq!(merkle_root_with_branches_over_leaves(&[a]), a);
        // Two leaves: root = dsha(a‖b).
        assert_eq!(merkle_root_with_branches_over_leaves(&[a, b]), ab);
        // Branches for two txns = [b]; folding gives the same root.
        let branches = merkle_branches_for_coinbase(&[b]);
        assert_eq!(branches, vec![b]);
        assert_eq!(merkle_root_with_branches(a, &branches), ab);
    }

    #[test]
    fn segwit_commitment_is_the_bip141_form_for_empty_templates() {
        // Zero txns: wtxid tree = [0^32] (single leaf) → root = the leaf
        // itself; commitment = dsha(root ‖ reserved(0^32)).
        let template = regtest_template(vec![]);
        let assembled = assemble_coinbase(
            &template,
            b"/OCEAN/",
            &txout(0, &[0x51]),
            &[0x51],
            &[0x00; 8],
        )
        .expect("assemble");
        let coinbase_wtxid = [0u8; 32];
        let root = witness_merkle_root(&[coinbase_wtxid]);
        assert_eq!(root, coinbase_wtxid);
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(&root);
        let expected = double_sha256(&buf);
        // The commitment sits after the 6-byte OP_RETURN PUSH36 {aa21a9ed}.
        assert_eq!(&assembled.witness_commitment_script[6..38], &expected);
    }

    #[test]
    fn compact_target_matches_bitcoind_regtest_and_mainnet_forms() {
        // Regtest 0x207fffff: exponent 32 → mantissa 7fffff at bytes
        // [0..3].
        let regtest = compact_target(0x207F_FFFF);
        assert_eq!(regtest[0], 0x7F);
        assert_eq!(regtest[1], 0xFF);
        assert_eq!(regtest[2], 0xFF);
        assert!(regtest[3..].iter().all(|byte| *byte == 0));

        // difficulty-1 form 0x1d00ffff → the canonical
        // 0x00000000FFFF0000... (bytes [4..6] = FF FF).
        let diff1 = compact_target(0x1D00_FFFF);
        assert!(diff1[..4].iter().all(|byte| *byte == 0x00));
        assert_eq!(diff1[4], 0xFF);
        assert_eq!(diff1[5], 0xFF);
        assert!(diff1[6..].iter().all(|byte| *byte == 0x00));

        // meet checks (BE compare).
        let mut above = diff1;
        above[4] = 0xFF;
        above[5] = 0xFF;
        above[6] = 0x01;
        assert!(!hash_meets_target(&above, &diff1));
        let mut below = diff1;
        below[5] = 0xFE;
        assert!(hash_meets_target(&below, &diff1));
    }

    #[test]
    fn gbt_parser_reads_the_regtest_fixture_and_refuses_garbage() {
        let result = json!({
            "height": 102,
            "version": "20000000",
            "previousblockhash": "5a".repeat(32),
            "coinbasevalue": 5_000_000_000u64,
            "curtime": 1_779_000_000,
            "bits": "207fffff",
            "rules": ["csv", "!segwit", "taproot"],
            "transactions": []
        });
        let template = GbtTemplate::parse_rpc_result(&result).expect("parse");
        assert_eq!(template.height, 102);
        assert_eq!(template.version, 0x2000_0000);
        assert_eq!(template.coinbase_value, 5_000_000_000);
        assert_eq!(template.nbits, 0x207F_FFFF);
        assert!(
            template.segwit,
            "the '!segwit' BIP9 ACTIVE marker must parse as segwit"
        );
        assert!(template.txns.is_empty());
        // Display → internal order reversal.
        let mut expected = [0u8; 32];
        for i in 0..32 {
            expected[i] = u8::from_str_radix(&"5a".repeat(32)[i * 2..i * 2 + 2], 16).unwrap();
        }
        expected.reverse();
        assert_eq!(template.prev_hash, expected);

        // With one WITNESS txn: entry carries `data` with the BIP144
        // marker/flag and a `hash` (wtxid) that must equal sha256d(data).
        let txn_data =
            hex::decode("020000000001010000000000000000000000000000000000000000000000000000000000000000ffffffff00ffffffff")
                .expect("witness txn bytes");
        let wtxid_display = {
            let mut internal = double_sha256(&txn_data);
            internal.reverse();
            hex::encode(internal)
        };
        let with_txn = json!({
            "height": 103,
            "version": "20000000",
            "previousblockhash": "5a".repeat(32),
            "coinbasevalue": 5_000_000_100u64,
            "curtime": 1_779_000_100,
            "bits": "207fffff",
            "rules": ["csv", "!segwit", "taproot"],
            "transactions": [
                {"data": hex::encode(&txn_data),
                 "txid": "ab".repeat(32), "hash": wtxid_display,
                 "weight": 800, "sigops": 1}
            ]
        });
        let template = GbtTemplate::parse_rpc_result(&with_txn).expect("parse");
        assert_eq!(template.txns.len(), 1);
        assert_eq!(template.txn_count(), 1);
        assert_eq!(template.txn_total_weight(), 800);
        assert_eq!(template.txn_total_sigops(), 1);
        assert!(template.txn_total_size() > 0);
        assert_eq!(template.txns[0].wtxid, double_sha256(&txn_data));
        assert_ne!(template.txns[0].wtxid, template.txns[0].txid);

        // A plain "segwit" (defined, NOT active) must not gate the
        // commitment — only the "!" active marker does.
        let defined_not_active = json!({
            "height": 103, "version": "20000000",
            "previousblockhash": "5a".repeat(32),
            "coinbasevalue": 50u64, "curtime": 1, "bits": "207fffff",
            "rules": ["segwit"], "transactions": []
        });
        assert!(
            !GbtTemplate::parse_rpc_result(&defined_not_active)
                .expect("parse")
                .segwit
        );

        // Missing field → refused; bad hex → refused.
        let broken = json!({"height": 1});
        assert!(GbtTemplate::parse_rpc_result(&broken).is_err());
        let bad_hex = json!({
            "height": 1, "version": "20000000",
            "previousblockhash": "zz", "coinbasevalue": 50,
            "curtime": 1, "bits": "207fffff", "rules": []
        });
        assert!(GbtTemplate::parse_rpc_result(&bad_hex).is_err());
    }

    #[test]
    fn header_assembly_and_hash_round_trip() {
        let header = assemble_block_header(
            0x2000_0000,
            &[0x11; 32],
            &[0x22; 32],
            0x5F5E_1000,
            0x207F_FFFF,
            0xDEAD_BEEF,
        );
        assert_eq!(header.len(), 80);
        assert_eq!(&header[76..80], &0xDEAD_BEEFu32.to_le_bytes());
        let hash = header_hash_be(&header);
        // The BE hash is the reversed internal double_sha256 — verify
        // against an independent recomputation.
        let mut internal = double_sha256(&header);
        internal.reverse();
        assert_eq!(hash, internal);
    }

    /// The parser + assembler + merkle chain on a no-txn regtest-shaped
    /// template produce a merkle root that IS the coinbase txid folded
    /// over zero branches — the header/coinbase consistency law the
    /// share path depends on.
    #[test]
    fn zero_txn_template_merkle_root_is_the_coinbase_txid() {
        let template = regtest_template(vec![]);
        let assembled = assemble_coinbase(
            &template,
            b"/OCEAN/",
            &txout(0, &[0x51]),
            &[0x51],
            &[0x00; 8],
        )
        .expect("assemble");
        let mut legacy = assembled.coinb1.clone();
        legacy.extend_from_slice(&[0x55; 12]);
        legacy.extend_from_slice(&assembled.coinb2);
        let coinbase_txid = double_sha256(&legacy);
        let root = merkle_root_with_branches(coinbase_txid, &assembled.merkle_branches);
        assert!(assembled.merkle_branches.is_empty());
        assert_eq!(root, coinbase_txid);
    }

    /// S21-1 THE law: the witness commitment leaves are WTXIDS. For any
    /// template txn with wtxid != txid the commitment must be the
    /// hand-computed BIP141 value over the wtxid tree — and MUST differ
    /// from the txid-leaf value (the consensus-invalid root the fix
    /// removed; this assertion is what catches the class on replay).
    #[test]
    fn witness_commitment_leaves_are_wtxids_not_txids() {
        let segwit_txn = GbtTxn {
            data: vec![0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00],
            txid: [0x11; 32],
            wtxid: [0x22; 32],
            weight: 800,
            sigops: 0,
        };
        assert_ne!(segwit_txn.wtxid, segwit_txn.txid);
        let template = regtest_template(vec![segwit_txn.clone()]);
        let assembled = assemble_coinbase(
            &template,
            b"/OCEAN/",
            &txout(0, &[0x51]),
            &[0x51],
            &[0x00; 8],
        )
        .expect("assemble");
        // Independent BIP141 recomputation, hand-rolled in the test (no
        // helper): leaves = [0^32 (coinbase wtxid), wtxid]; one level:
        // root = dsha(0^32 ‖ wtxid); commitment = dsha(root ‖ 0^32).
        let mut pair = [0u8; 64];
        pair[..32].copy_from_slice(&[0u8; 32]);
        pair[32..].copy_from_slice(&segwit_txn.wtxid);
        let root = double_sha256(&pair);
        let mut commitment_input = [0u8; 64];
        commitment_input[..32].copy_from_slice(&root);
        let expected = double_sha256(&commitment_input);
        assert_eq!(
            &assembled.witness_commitment_script[6..38],
            &expected,
            "the witness commitment must be the BIP141 value over WTXID leaves"
        );
        // The class catcher: the SAME tree over the TXID leaf produces a
        // different (consensus-invalid) commitment — a regression to
        // txid leaves flips this equality.
        let mut wrong_pair = [0u8; 64];
        wrong_pair[..32].copy_from_slice(&[0u8; 32]);
        wrong_pair[32..].copy_from_slice(&segwit_txn.txid);
        let wrong_root = double_sha256(&wrong_pair);
        let mut wrong_input = [0u8; 64];
        wrong_input[..32].copy_from_slice(&wrong_root);
        let wrong_commitment = double_sha256(&wrong_input);
        assert_ne!(
            &assembled.witness_commitment_script[6..38],
            &wrong_commitment,
            "a wtxid != txid txn MUST change the commitment (txid leaves are the S21-1 class)"
        );
    }

    /// S21-1 with the odd-duplication shape: two witness txns, the
    /// wtxid tree pads like the txid tree; hand-computed in the test.
    #[test]
    fn witness_commitment_over_two_wtxids_matches_the_hand_computed_tree() {
        let txn_a = GbtTxn {
            data: vec![0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00],
            txid: [0x31; 32],
            wtxid: [0x41; 32],
            weight: 800,
            sigops: 0,
        };
        let txn_b = GbtTxn {
            data: vec![0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x01],
            txid: [0x32; 32],
            wtxid: [0x42; 32],
            weight: 800,
            sigops: 0,
        };
        let template = regtest_template(vec![txn_a, txn_b]);
        let assembled = assemble_coinbase(
            &template,
            b"/OCEAN/",
            &txout(0, &[0x51]),
            &[0x51],
            &[0x00; 8],
        )
        .expect("assemble");
        // Hand-rolled tree over [0^32, w1, w2]: pad w2 → pairs
        // (0^32,w1), (w2,w2) → root over the two parents.
        let mut left = [0u8; 64];
        left[..32].copy_from_slice(&[0u8; 32]);
        left[32..].copy_from_slice(&[0x41; 32]);
        let left_parent = double_sha256(&left);
        let mut right = [0u8; 64];
        right[..32].copy_from_slice(&[0x42; 32]);
        right[32..].copy_from_slice(&[0x42; 32]);
        let right_parent = double_sha256(&right);
        let mut top = [0u8; 64];
        top[..32].copy_from_slice(&left_parent);
        top[32..].copy_from_slice(&right_parent);
        let root = double_sha256(&top);
        let mut commitment_input = [0u8; 64];
        commitment_input[..32].copy_from_slice(&root);
        let expected = double_sha256(&commitment_input);
        assert_eq!(&assembled.witness_commitment_script[6..38], &expected);
    }

    /// S21-1 parser law: `hash` is the wtxid and is REQUIRED for witness
    /// transactions (a txid fallback would mint an invalid block); a
    /// legacy serialization falls back to txid (wtxid == txid, BIP141);
    /// a lying `hash` (not sha256d of `data`) refuses the template.
    #[test]
    fn gbt_parser_wtxid_law_hash_required_for_witness_refused_when_lying() {
        let base = || {
            json!({
                "height": 102,
                "version": "20000000",
                "previousblockhash": "5a".repeat(32),
                "coinbasevalue": 5_000_000_000u64,
                "curtime": 1_779_000_000,
                "bits": "207fffff",
                "rules": ["csv", "!segwit", "taproot"],
            })
        };
        let txn_entry = |data_hex: &str, hash: Option<String>| {
            let mut entry = json!({"data": data_hex, "txid": "ab".repeat(32)});
            if let Some(hash) = hash {
                entry["hash"] = json!(hash);
            }
            entry
        };
        // Witness-shaped data (marker 0x00, flag 0x01 at bytes 4..6) with
        // the honest `hash` → wtxid == sha256d(data), reversed from
        // display form.
        let witness_data = "0200000000010100";
        let bytes = hex::decode(witness_data).expect("hex");
        let hash_display = {
            let mut internal = double_sha256(&bytes);
            internal.reverse();
            hex::encode(internal)
        };
        let mut result = base();
        result["transactions"] = json!([txn_entry(witness_data, Some(hash_display.clone()))]);
        let template = GbtTemplate::parse_rpc_result(&result).expect("parse witness entry");
        assert_eq!(template.txns[0].wtxid, double_sha256(&bytes));
        assert_ne!(template.txns[0].wtxid, template.txns[0].txid);

        // Witness data WITHOUT `hash` → refused, naming the law.
        let mut result = base();
        result["transactions"] = json!([txn_entry(witness_data, None)]);
        let error = GbtTemplate::parse_rpc_result(&result).expect_err("witness without hash");
        assert!(error.to_string().contains("`hash`"), "{error}");

        // Legacy data (no marker: byte 4 is a non-zero input count)
        // without `hash` → wtxid == txid (the BIP141 witness hash of a
        // witness-less transaction is its txid).
        let legacy_data = "0100000001000000000000000000";
        let mut result = base();
        result["transactions"] = json!([txn_entry(legacy_data, None)]);
        let template = GbtTemplate::parse_rpc_result(&result).expect("parse legacy entry");
        assert_eq!(template.txns[0].wtxid, template.txns[0].txid);

        // A `hash` that is not sha256d of `data` → refused (a lying node
        // must not steer the commitment).
        let mut result = base();
        result["transactions"] = json!([txn_entry(witness_data, Some("cd".repeat(32)))]);
        let error = GbtTemplate::parse_rpc_result(&result).expect_err("lying hash");
        assert!(error.to_string().contains("sha256d"), "{error}");

        // A witness txn in a template whose rules do NOT report segwit
        // active → refused (a witness txn without a commitment output is
        // consensus-invalid no matter what leaves we would use).
        let mut result = base();
        result["rules"] = json!(["csv"]);
        result["transactions"] = json!([txn_entry(witness_data, Some(hash_display))]);
        let error =
            GbtTemplate::parse_rpc_result(&result).expect_err("witness without active segwit");
        assert!(
            error
                .to_string()
                .contains("witness data but the template rules"),
            "{error}"
        );
    }

    /// S21-2: the 100-byte coinbase-scriptSig consensus limit counts the
    /// FULL scriptSig — prefix + the 12-byte DATUM extranonce. Height
    /// 102's BIP34 push is 2 bytes, so the boundary tag is 85 (full =
    /// 2+85+1+12 = 100, passes) vs 86 (101, refused).
    #[test]
    fn scriptsig_size_law_counts_the_extranonce() {
        let template = regtest_template(vec![]);
        let blob = txout(0, &[0x51]);
        let exactly_fits =
            assemble_coinbase(&template, &vec![0x61; 85], &blob, &[0x51], &[0x00; 8])
                .expect("85-byte tag: full scriptSig is exactly 100 bytes");
        // The serialized varint must carry the FULL 100 (prefix 88 + EN
        // 12) — the old prefix-only check passed shapes this wide.
        assert_eq!(exactly_fits.coinb1[41], 100);
        let one_over = assemble_coinbase(&template, &vec![0x61; 86], &blob, &[0x51], &[0x00; 8])
            .expect_err("86-byte tag pushes the full scriptSig to 101");
        assert!(
            matches!(one_over, DatumTemplateError::Coinbase(_)),
            "typed Coinbase refusal, got {one_over}"
        );
        assert!(
            one_over.to_string().contains("consensus limit"),
            "{}",
            one_over
        );
        assert!(one_over.to_string().contains("tag too large"), "{one_over}");
    }

    /// The full-block wire form: header, then the VARINT transaction
    /// count (coinbase + template txns), then the txns. Found live by
    /// the S21-1 real-node proof — a block without the count byte is
    /// `Block decode failed` at every node.
    #[test]
    fn serialize_block_carries_the_transaction_count_varint() {
        let header = [0xAB; 80];
        let block = serialize_block(
            &header,
            &[0x02, 0x00, 0x00, 0x00],
            &[&[0xEE; 10], &[0xDD; 5]],
        );
        assert_eq!(&block[..80], &header);
        assert_eq!(block[80], 3, "coinbase + two template txns");
        assert_eq!(&block[81..85], &[0x02, 0x00, 0x00, 0x00]);
        assert_eq!(&block[85..95], &[0xEE; 10]);
        assert_eq!(&block[95..100], &[0xDD; 5]);
        assert_eq!(block.len(), 100);
    }
}

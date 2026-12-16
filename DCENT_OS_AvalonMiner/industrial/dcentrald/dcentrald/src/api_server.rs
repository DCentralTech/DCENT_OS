// SPDX-License-Identifier: GPL-3.0-or-later
// D-Central Technologies — dcentrald-avalon HTTP OTA/status & CGMiner 4028 API
//
// Exposes two lightweight, zero-extra-framework TCP servers over Tokio:
//   1. HTTP/1.1 status + OTA endpoint:
//      - `GET /health` & `GET /api/v1/status` -> honest JSON runtime status
//      - `POST /api/v1/ota/upload` -> streaming locked RT-app OTA pipeline
//        (`OtaUploadLock` 409 Conflict, ELF header/symbol validation, Ed25519
//        signature verification hook, atomic UBIFS staging sink)
//   2. CGMiner-compatible port 4028 TCP API:
//      - Supports JSON (`{"command":"summary"}`) and plain/pipe (`version`,
//        `summary`, `estats`, `pools`, `devs`) queries.
//
// HONESTY CONTRACT: Neither API can bypass `BenchConfirm` or energize rails.
// Status surfaces report `native_tx_authorized: false` and `is_energizable: false`
// truthfully until physical bench qualification completes.

#![allow(dead_code)] // served via --api-status-only or [api] bind config

use std::sync::{Arc, Mutex};

use anyhow::Result;
use dcent_avalon_a3197s::updater::{
    Ed25519SignatureEnvelope, FailClosedSignatureVerifier, SignatureVerifier,
    ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN,
};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::{info, warn};

use crate::a3197s_runtime::{stage_ota_upload_locked, A3197sRuntime};

/// Maximum single HTTP request size accepted by the lightweight OTA endpoint
/// (32 MiB payload + 64 KiB header headroom).
const MAX_HTTP_REQUEST_BYTES: usize = 32 * 1024 * 1024 + 64 * 1024;
/// Maximum CGMiner port 4028 command frame size.
const MAX_CGMINER_CMD_BYTES: usize = 4096;

/// Parsed HTTP response ready to serialize over TCP or inspect in unit tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub reason: &'static str,
    pub body: String,
}

impl HttpResponse {
    pub fn json(status: u16, body: serde_json::Value) -> Self {
        let reason = match status {
            200 => "OK",
            400 => "Bad Request",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            409 => "Conflict",
            413 => "Payload Too Large",
            422 => "Unprocessable Entity",
            507 => "Insufficient Storage",
            _ => "Internal Server Error",
        };
        Self {
            status,
            reason,
            body: body.to_string(),
        }
    }

    pub fn to_wire_bytes(&self) -> Vec<u8> {
        format!(
            "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.status,
            self.reason,
            self.body.len(),
            self.body
        )
        .into_bytes()
    }
}

fn decode_hex_fixed<const N: usize>(hex_str: &str) -> Result<[u8; N], String> {
    let s = hex_str.trim();
    if s.len() != N * 2 {
        return Err(format!("expected {} hex chars, got {}", N * 2, s.len()));
    }
    let mut out = [0u8; N];
    let bytes = s.as_bytes();
    for (slot, pair) in out.iter_mut().zip(bytes.chunks_exact(2)) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex byte 0x{b:02x}")),
    }
}

fn parse_signature_headers(
    headers: &[(String, String)],
) -> Result<Option<Ed25519SignatureEnvelope>, String> {
    let find = |name: &str| -> Option<&str> {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim())
    };
    let key_id = find("x-dcent-key-id");
    let pubkey_hex = find("x-dcent-pubkey-hex");
    let sig_hex = find("x-dcent-sig-hex");

    match (key_id, pubkey_hex, sig_hex) {
        (None, None, None) => Ok(None),
        (Some(k), Some(pk), Some(sig)) => Ok(Some(Ed25519SignatureEnvelope {
            key_id: k.to_string(),
            public_key: decode_hex_fixed::<ED25519_PUBLIC_KEY_LEN>(pk)?,
            signature: decode_hex_fixed::<ED25519_SIGNATURE_LEN>(sig)?,
        })),
        _ => Err(
            "incomplete Ed25519 signature headers (require X-DCENT-Key-Id, X-DCENT-PubKey-Hex, X-DCENT-Sig-Hex)"
                .into(),
        ),
    }
}

/// Pure HTTP/1.1 request dispatcher (shared by live TCP server and host tests).
pub fn handle_http_request(
    raw: &[u8],
    runtime: &Arc<Mutex<A3197sRuntime>>,
    verifier: &dyn SignatureVerifier,
) -> HttpResponse {
    let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return HttpResponse::json(400, json!({"error": "malformed HTTP request"}));
    };
    let head = String::from_utf8_lossy(&raw[..hdr_end]);
    let body = &raw[hdr_end + 4..];

    let mut lines = head.split("\r\n");
    let Some(request_line) = lines.next() else {
        return HttpResponse::json(400, json!({"error": "empty request line"}));
    };
    let mut parts = request_line.split_whitespace();
    let Some(method) = parts.next() else {
        return HttpResponse::json(400, json!({"error": "missing HTTP method"}));
    };
    let Some(path) = parts.next() else {
        return HttpResponse::json(400, json!({"error": "missing HTTP path"}));
    };

    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }

    match (method, path) {
        ("GET", "/health") | ("GET", "/api/v1/status") => {
            let snap = match runtime.lock() {
                Ok(rt) => rt.status_snapshot(),
                Err(_) => {
                    return HttpResponse::json(500, json!({"error": "runtime mutex poisoned"}));
                }
            };
            HttpResponse::json(
                200,
                json!({
                    "status": "ok",
                    "version": env!("CARGO_PKG_VERSION"),
                    "model": snap.model,
                    "pool": {
                        "url": snap.pool_url,
                        "port": snap.pool_port,
                        "worker": snap.worker_name,
                    },
                    "native_tx_authorized": snap.native_tx_authorized,
                    "is_energizable": snap.is_energizable,
                    "bench_confirm_gate": snap.bench_confirm_gate,
                    "cooling_profile": snap.cooling_profile,
                    "max_fan_pct": snap.max_fan_pct,
                    "watchdog": {
                        "reboots_triggered": snap.watchdog_reboots,
                        "last_reboot_us": snap.watchdog_last_reboot_us,
                    },
                    "tuner": {
                        "committed_offsets_mhz": snap.committed_offsets_mhz,
                        "active_trial_chip": snap.active_trial_chip,
                    },
                    "ota_upload_locked": snap.ota_upload_locked,
                    "ladder_stage": snap.ladder_stage,
                }),
            )
        }
        ("POST", "/api/v1/ota/upload") => {
            let envelope = match parse_signature_headers(&headers) {
                Ok(env) => env,
                Err(reason) => {
                    return HttpResponse::json(400, json!({"error": reason}));
                }
            };
            let (ota_lock, stage_dir) = match runtime.lock() {
                Ok(rt) => (rt.ota_lock(), rt.ota_stage_dir()),
                Err(_) => {
                    return HttpResponse::json(500, json!({"error": "runtime mutex poisoned"}));
                }
            };
            // Stream in 16 KiB slices so chunk-boundary fail-fast validation runs
            // without holding the runtime status mutex.
            match stage_ota_upload_locked(
                &ota_lock,
                &stage_dir,
                body.chunks(16 * 1024),
                envelope.as_ref(),
                verifier,
            ) {
                Ok(receipt) => {
                    let sha_hex: String = receipt
                        .sha256
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect();
                    HttpResponse::json(
                        200,
                        json!({
                            "status": "staged",
                            "bytes_staged": receipt.bytes_staged,
                            "sha256": sha_hex,
                            "defined_symbols": receipt.defined_symbols,
                            "target_path": receipt.target_path.to_string_lossy(),
                        }),
                    )
                }
                Err(err) => HttpResponse::json(
                    err.http_status(),
                    json!({
                        "error": err.to_string(),
                        "http_status": err.http_status(),
                    }),
                ),
            }
        }
        (_, "/api/v1/ota/upload") | (_, "/api/v1/status") | (_, "/health") => {
            HttpResponse::json(405, json!({"error": "method not allowed"}))
        }
        _ => HttpResponse::json(404, json!({"error": "not found"})),
    }
}

/// Extract command token from either JSON (`{"command":"summary"}`) or
/// plain/pipe (`summary|...`) CGMiner 4028 payloads.
fn parse_cgminer_command(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('\0');
    if trimmed.starts_with('{') {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if let Some(cmd) = v.get("command").and_then(|c| c.as_str()) {
                return cmd.trim().to_ascii_lowercase();
            }
        }
    }
    trimmed
        .split('|')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

/// Pure CGMiner port 4028 JSON command dispatcher (supports `version`,
/// `summary`, `estats`, `pools`, `devs`).
pub fn handle_cgminer_command(raw: &str, runtime: &Arc<Mutex<A3197sRuntime>>) -> String {
    let cmd = parse_cgminer_command(raw);
    let snap = match runtime.lock() {
        Ok(rt) => rt.status_snapshot(),
        Err(_) => {
            return json!({
                "STATUS": [{"STATUS": "E", "Code": 14, "Msg": "runtime mutex poisoned"}],
                "id": 1
            })
            .to_string();
        }
    };

    let resp = match cmd.as_str() {
        "version" => json!({
            "STATUS": [{"STATUS": "S", "Code": 22, "Msg": "DCENT_OS Avalon versions"}],
            "VERSION": [{
                "CGMiner": "4.11.1-dcent-compat",
                "API": "3.7",
                "Miner": env!("CARGO_PKG_VERSION"),
                "Model": snap.model,
                "NativeTxAuthorized": snap.native_tx_authorized,
            }],
            "id": 1
        }),
        "summary" => json!({
            "STATUS": [{"STATUS": "S", "Code": 11, "Msg": "Summary"}],
            "SUMMARY": [{
                "GHS 5s": 0.0,
                "GHS av": 0.0,
                "Accepted": 0,
                "Rejected": 0,
                "Hardware Errors": 0,
                "NativeTxAuthorized": snap.native_tx_authorized,
                "IsEnergizable": snap.is_energizable,
                "CoolingProfile": snap.cooling_profile,
                "MaxFanPct": snap.max_fan_pct,
                "WatchdogReboots": snap.watchdog_reboots,
                "LadderStage": snap.ladder_stage,
            }],
            "id": 1
        }),
        "estats" | "stats" => json!({
            "STATUS": [{"STATUS": "S", "Code": 70, "Msg": "DCENT_OS Avalon stats"}],
            "STATS": [{
                "STATS": 0,
                "ID": snap.model,
                "MM ID0": format!(
                    "VER[dcent-{}] MODEL[{}] TXAUTH[{}] ENERGIZABLE[{}] FAN_CAP[{}] WDT_REBOOTS[{}] STAGE[{}]",
                    env!("CARGO_PKG_VERSION"),
                    snap.model,
                    snap.native_tx_authorized,
                    snap.is_energizable,
                    snap.max_fan_pct,
                    snap.watchdog_reboots,
                    snap.ladder_stage,
                ),
                "BenchConfirmGate": snap.bench_confirm_gate,
                "CommittedOffsetsMhz": snap.committed_offsets_mhz,
                "OtaUploadLocked": snap.ota_upload_locked,
            }],
            "id": 1
        }),
        "pools" => json!({
            "STATUS": [{"STATUS": "S", "Code": 7, "Msg": "1 Pool(s)"}],
            "POOLS": [{
                "POOL": 0,
                "URL": format!("stratum+tcp://{}:{}", snap.pool_url, snap.pool_port),
                "User": snap.worker_name,
                "Status": if snap.native_tx_authorized { "Alive" } else { "BenchGateClosed" },
                "Accepted": 0,
                "Rejected": 0,
            }],
            "id": 1
        }),
        "devs" => json!({
            "STATUS": [{"STATUS": "S", "Code": 9, "Msg": "1 ASC(s)"}],
            "DEVS": [{
                "ASC": 0,
                "Name": "AVA",
                "ID": 0,
                "Enabled": if snap.is_energizable { "Y" } else { "N" },
                "Status": if snap.is_energizable { "Alive" } else { "FailClosed" },
                "Model": snap.model,
            }],
            "id": 1
        }),
        _ => json!({
            "STATUS": [{"STATUS": "E", "Code": 14, "Msg": format!("Invalid command '{cmd}'")}],
            "id": 1
        }),
    };
    resp.to_string()
}

/// Parse and bound `Content-Length` from an HTTP header block before reading
/// the body, preventing debug integer-overflow panics and release wrap-around.
pub fn parse_content_length_header(head: &str) -> Result<Option<usize>, HttpResponse> {
    for line in head.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                let raw = v.trim();
                if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(HttpResponse::json(
                        400,
                        json!({"error": "malformed Content-Length header"}),
                    ));
                }
                let parsed = match raw.parse::<usize>() {
                    Ok(n) if n <= MAX_HTTP_REQUEST_BYTES => n,
                    _ => {
                        return Err(HttpResponse::json(
                            413,
                            json!({"error": "Content-Length exceeds 32 MiB OTA limit"}),
                        ));
                    }
                };
                return Ok(Some(parsed));
            }
        }
    }
    Ok(None)
}

/// Bind and serve the HTTP status + OTA API over `bind_addr`.
pub async fn serve_http_api(
    bind_addr: String,
    runtime: Arc<Mutex<A3197sRuntime>>,
) -> Result<()> {
    let listener = TcpListener::bind(&bind_addr).await?;
    info!(bind = %bind_addr, "HTTP status/OTA server listening");
    loop {
        let (mut stream, peer) = listener.accept().await?;
        let rt = Arc::clone(&runtime);
        tokio::spawn(async move {
            let mut buf = Vec::with_capacity(4096);
            let mut tmp = [0u8; 4096];
            let mut content_len: Option<usize> = None;
            let mut hdr_end: Option<usize> = None;

            loop {
                match stream.read(&mut tmp).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if buf.len().saturating_add(n) > MAX_HTTP_REQUEST_BYTES {
                            let resp = HttpResponse::json(
                                413,
                                json!({"error": "request exceeds 32 MiB OTA limit"}),
                            );
                            let _ = stream.write_all(&resp.to_wire_bytes()).await;
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if hdr_end.is_none() {
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                hdr_end = Some(pos);
                                let head = String::from_utf8_lossy(&buf[..pos]);
                                match parse_content_length_header(&head) {
                                    Ok(len) => content_len = len,
                                    Err(resp) => {
                                        let _ = stream.write_all(&resp.to_wire_bytes()).await;
                                        return;
                                    }
                                }
                            }
                        }
                        if let Some(pos) = hdr_end {
                            let want_body = content_len.unwrap_or(0);
                            let total_needed = pos.saturating_add(4).saturating_add(want_body);
                            if total_needed > MAX_HTTP_REQUEST_BYTES {
                                let resp = HttpResponse::json(
                                    413,
                                    json!({"error": "request exceeds 32 MiB OTA limit"}),
                                );
                                let _ = stream.write_all(&resp.to_wire_bytes()).await;
                                return;
                            }
                            if buf.len() >= total_needed {
                                break;
                            }
                        }
                    }
                    Err(e) => {
                        warn!(%peer, error = %e, "HTTP read failed");
                        return;
                    }
                }
            }

            let resp = handle_http_request(&buf, &rt, &FailClosedSignatureVerifier);
            let _ = stream.write_all(&resp.to_wire_bytes()).await;
        });
    }
}

/// Bind and serve the CGMiner port 4028 TCP API over `bind_addr`.
pub async fn serve_cgminer_api(
    bind_addr: String,
    runtime: Arc<Mutex<A3197sRuntime>>,
) -> Result<()> {
    let listener = TcpListener::bind(&bind_addr).await?;
    info!(bind = %bind_addr, "CGMiner 4028 API server listening");
    loop {
        let (mut stream, peer) = listener.accept().await?;
        let rt = Arc::clone(&runtime);
        tokio::spawn(async move {
            let mut buf = [0u8; MAX_CGMINER_CMD_BYTES];
            match stream.read(&mut buf).await {
                Ok(0) => {}
                Ok(n) => {
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let mut reply = handle_cgminer_command(&req, &rt);
                    reply.push('\0');
                    let _ = stream.write_all(reply.as_bytes()).await;
                }
                Err(e) => {
                    warn!(%peer, error = %e, "CGMiner 4028 read failed");
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use sha2::{Digest, Sha256};

    fn test_runtime(tmp: &std::path::Path) -> Arc<Mutex<A3197sRuntime>> {
        let mut cfg = Config::default_for_avalon();
        cfg.miner.model = Some("nano3s".to_string());
        cfg.miner.frequency_mhz = 340.0;
        cfg.api.ota_stage_dir = tmp.join("ota");
        cfg.api.watchdog_state_path = tmp.join("wd.state");
        let target = cfg.resolve_target().unwrap();
        Arc::new(Mutex::new(A3197sRuntime::from_config(&cfg, target, 0)))
    }

    fn minimal_sectionless_riscv_elf() -> Vec<u8> {
        let mut b = vec![0u8; 64];
        b[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
        b[4] = 2; // ELFCLASS64
        b[5] = 1; // ELFDATA2LSB
        b[6] = 1; // EI_VERSION
        b[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        b[18..20].copy_from_slice(&243u16.to_le_bytes()); // EM_RISCV
        b
    }

    #[test]
    fn http_status_and_ota_endpoints_enforce_409_lock_signature_and_honesty() {
        struct DigestEchoVerifier;
        impl SignatureVerifier for DigestEchoVerifier {
            fn verify_ed25519(
                &self,
                payload_sha256: &[u8; 32],
                envelope: &Ed25519SignatureEnvelope,
            ) -> Result<(), String> {
                if &envelope.signature[..32] == payload_sha256 {
                    Ok(())
                } else {
                    Err("digest mismatch".into())
                }
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let rt = test_runtime(tmp.path());

        // 1. GET /api/v1/status reports fail-closed admission honestly.
        let status_resp = handle_http_request(
            b"GET /api/v1/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
            &rt,
            &FailClosedSignatureVerifier,
        );
        assert_eq!(status_resp.status, 200);
        let parsed: serde_json::Value = serde_json::from_str(&status_resp.body).unwrap();
        assert_eq!(parsed["model"], "nano3s");
        assert_eq!(parsed["native_tx_authorized"], false);
        assert_eq!(parsed["is_energizable"], false);
        assert_eq!(parsed["max_fan_pct"], 30);

        // 2. POST /api/v1/ota/upload with non-ELF returns 422.
        let bad_resp = handle_http_request(
            b"POST /api/v1/ota/upload HTTP/1.1\r\nContent-Length: 8\r\n\r\nNOTANELF",
            &rt,
            &FailClosedSignatureVerifier,
        );
        assert_eq!(bad_resp.status, 422);

        // 3. POST /api/v1/ota/upload with valid ELF + FailClosedSignatureVerifier returns 403.
        let elf = minimal_sectionless_riscv_elf();
        let mut req_no_sig = format!(
            "POST /api/v1/ota/upload HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            elf.len()
        )
        .into_bytes();
        req_no_sig.extend_from_slice(&elf);
        let resp_403 = handle_http_request(&req_no_sig, &rt, &FailClosedSignatureVerifier);
        assert_eq!(resp_403.status, 403);

        // 4. POST /api/v1/ota/upload while lock held returns 409 Conflict.
        let lock = rt.lock().unwrap().ota_lock();
        {
            let _held = lock.try_acquire().unwrap();
            let resp_409 = handle_http_request(&req_no_sig, &rt, &DigestEchoVerifier);
            assert_eq!(resp_409.status, 409);
        }

        // 5. POST /api/v1/ota/upload with valid Ed25519 signature headers succeeds (200).
        let digest: [u8; 32] = Sha256::digest(&elf).into();
        let mut sig = [0u8; ED25519_SIGNATURE_LEN];
        sig[..32].copy_from_slice(&digest);
        let pk_hex = "11".repeat(ED25519_PUBLIC_KEY_LEN);
        let sig_hex: String = sig.iter().map(|b| format!("{b:02x}")).collect();
        let mut req_signed = format!(
            "POST /api/v1/ota/upload HTTP/1.1\r\n\
             X-DCENT-Key-Id: test-key\r\n\
             X-DCENT-PubKey-Hex: {pk_hex}\r\n\
             X-DCENT-Sig-Hex: {sig_hex}\r\n\
             Content-Length: {}\r\n\r\n",
            elf.len()
        )
        .into_bytes();
        req_signed.extend_from_slice(&elf);
        let resp_200 = handle_http_request(&req_signed, &rt, &DigestEchoVerifier);
        assert_eq!(resp_200.status, 200, "{}", resp_200.body);
    }

    #[test]
    fn cgminer_4028_handles_version_summary_estats_pools_and_invalid_commands() {
        let tmp = tempfile::tempdir().unwrap();
        let rt = test_runtime(tmp.path());

        let ver: serde_json::Value =
            serde_json::from_str(&handle_cgminer_command(r#"{"command":"version"}"#, &rt)).unwrap();
        assert_eq!(ver["STATUS"][0]["STATUS"], "S");
        assert_eq!(ver["VERSION"][0]["Model"], "nano3s");
        assert_eq!(ver["VERSION"][0]["NativeTxAuthorized"], false);

        let estats: serde_json::Value =
            serde_json::from_str(&handle_cgminer_command("estats", &rt)).unwrap();
        assert_eq!(estats["STATUS"][0]["STATUS"], "S");
        assert!(estats["STATS"][0]["MM ID0"]
            .as_str()
            .unwrap()
            .contains("FAN_CAP[30]"));

        let pools: serde_json::Value =
            serde_json::from_str(&handle_cgminer_command("pools", &rt)).unwrap();
        assert_eq!(pools["POOLS"][0]["Status"], "BenchGateClosed");

        let bad: serde_json::Value =
            serde_json::from_str(&handle_cgminer_command("reboot_now", &rt)).unwrap();
        assert_eq!(bad["STATUS"][0]["STATUS"], "E");
    }

    #[test]
    fn content_length_header_rejects_overflow_oversize_and_non_numeric() {
        let huge = format!(
            "POST /api/v1/ota/upload HTTP/1.1\r\nContent-Length: {}",
            u64::MAX
        );
        let err_huge = parse_content_length_header(&huge).expect_err("u64::MAX must 413");
        assert_eq!(err_huge.status, 413);

        let over = format!(
            "POST /api/v1/ota/upload HTTP/1.1\r\nContent-Length: {}",
            MAX_HTTP_REQUEST_BYTES + 1
        );
        let err_over = parse_content_length_header(&over).expect_err("oversize must 413");
        assert_eq!(err_over.status, 413);

        let mal = "POST /api/v1/ota/upload HTTP/1.1\r\nContent-Length: -1";
        let err_mal = parse_content_length_header(mal).expect_err("malformed must 400");
        assert_eq!(err_mal.status, 400);

        let ok = "POST /api/v1/ota/upload HTTP/1.1\r\nContent-Length: 1024";
        assert_eq!(parse_content_length_header(ok).unwrap(), Some(1024));
    }
}

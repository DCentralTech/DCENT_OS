//! Minimal HTTP/1.1 client for guarded device/webhook calls.
//!
//! Hand-rolled on `std::net` (mission scope: no HTTP framework, no async
//! runtime). All connections are opened by the caller THROUGH the
//! [`EgressGuard`] — this module never dials sockets itself, so the guard
//! remains the single egress choke point.

use crate::egress::{EgressGuard, EgressPurpose};
use crate::error::FleetError;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

const MAX_RESPONSE_BYTES: usize = 256 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// A parsed response.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// `GET path HTTP/1.1` against `host:port` (guarded).
pub fn get(
    guard: &EgressGuard,
    host: &str,
    port: u16,
    path: &str,
    purpose: EgressPurpose,
) -> Result<HttpResponse, FleetError> {
    let mut stream = guard.connect(host, port, purpose)?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    write_and_read(&mut stream, req.as_bytes())
}

/// `GET path` with one extra header (pairing-window HMAC carriage, E4 §1.3).
pub fn get_with_header(
    guard: &EgressGuard,
    host: &str,
    port: u16,
    path: &str,
    header_name: &str,
    header_value: &str,
    purpose: EgressPurpose,
) -> Result<HttpResponse, FleetError> {
    let mut stream = guard.connect(host, port, purpose)?;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\n{header_name}: {header_value}\r\nConnection: close\r\n\r\n"
    );
    write_and_read(&mut stream, req.as_bytes())
}

/// `POST path` with a JSON body against `host:port` (guarded).
pub fn post_json(
    guard: &EgressGuard,
    host: &str,
    port: u16,
    path: &str,
    body: &str,
    purpose: EgressPurpose,
) -> Result<HttpResponse, FleetError> {
    let mut stream = guard.connect(host, port, purpose)?;
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    write_and_read(&mut stream, req.as_bytes())
}

/// `POST path` with one extra header (HMAC-protected issue body, E4 §1.3).
pub fn post_json_with_header(
    guard: &EgressGuard,
    host: &str,
    port: u16,
    path: &str,
    header_name: &str,
    header_value: &str,
    body: &str,
    purpose: EgressPurpose,
) -> Result<HttpResponse, FleetError> {
    let mut stream = guard.connect(host, port, purpose)?;
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\n{header_name}: {header_value}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    write_and_read(&mut stream, req.as_bytes())
}

/// `POST path` with a raw octet-stream body (upgrade artifact staging).
pub fn post_octet_stream(
    guard: &EgressGuard,
    host: &str,
    port: u16,
    path: &str,
    body: &[u8],
    purpose: EgressPurpose,
) -> Result<HttpResponse, FleetError> {
    let mut stream = guard.connect(host, port, purpose)?;
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut req = head.into_bytes();
    req.extend_from_slice(body);
    write_and_read(&mut stream, &req)
}

fn write_and_read(stream: &mut TcpStream, req: &[u8]) -> Result<HttpResponse, FleetError> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    stream.write_all(req)?;
    stream.flush()?;
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    loop {
        if buf.len() > MAX_RESPONSE_BYTES {
            return Err(FleetError::DeviceApi {
                addr: "response".into(),
                status: 0,
                body: format!("response exceeds {MAX_RESPONSE_BYTES} bytes"),
            });
        }
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        if let Some(part) = chunk.get(..n) {
            buf.extend_from_slice(part);
        }
        // Connection: close — but stop as soon as a complete head+body
        // with matching Content-Length has arrived.
        if let Some(resp) = try_parse_response(&buf) {
            return Ok(resp);
        }
    }
    try_parse_response(&buf).ok_or_else(|| FleetError::DeviceApi {
        addr: "response".into(),
        status: 0,
        body: "incomplete HTTP response".into(),
    })
}

/// Parse status + body once Content-Length is satisfied.
fn try_parse_response(buf: &[u8]) -> Option<HttpResponse> {
    let text_end = find_subslice(buf, b"\r\n\r\n")? + 4;
    let head = std::str::from_utf8(buf.get(..text_end)?).ok()?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next()?;
    let status: u16 = status_line.split_whitespace().nth(1)?.parse().ok()?;
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().ok();
            }
        }
    }
    let body_start = text_end;
    let body_len = content_length?;
    if buf.len() < body_start + body_len {
        return None;
    }
    Some(HttpResponse {
        status,
        body: buf.get(body_start..body_start + body_len)?.to_vec(),
    })
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subslice_finder_locates_header_boundary() {
        assert_eq!(find_subslice(b"abc\r\n\r\nxyz", b"\r\n\r\n"), Some(3));
        assert_eq!(find_subslice(b"abcxyz", b"\r\n\r\n"), None);
    }

    #[test]
    fn response_parser_requires_complete_body() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab";
        assert!(try_parse_response(raw).is_none());
        let raw2 = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabcd";
        let resp = try_parse_response(raw2).expect("complete");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"abcd");
    }
}

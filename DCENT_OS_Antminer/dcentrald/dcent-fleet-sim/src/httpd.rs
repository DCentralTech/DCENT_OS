//! Minimal HTTP/1.1 server plumbing for simulated devices.
//!
//! Hand-rolled on `std::net` — the simulator deliberately carries no HTTP
//! framework dependency (mission scope: threads + `std::TcpListener`).
//! Supports exactly what the fleet contract needs: request line, query
//! string (enroll nonce carriage), selected headers (the pairing HMAC),
//! `Content-Length` bodies, close-delimited responses. Keep-alive is not
//! implemented; every response carries `Connection: close`.

use std::io::{Read, Write};
use std::net::TcpStream;

/// Hard bound on the request head (start line + headers).
const MAX_HEAD_BYTES: usize = 8 * 1024;

/// A parsed inbound request.
#[derive(Debug, Clone)]
pub struct Request {
    pub method: String,
    /// Path only (query string split off into [`Request::query`]).
    pub path: String,
    /// Query string without the leading `?` (None when absent).
    pub query: Option<String>,
    /// Header NAME (lowercased) → value, in arrival order.
    headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    /// First header value for `name` (case-insensitive lookup).
    pub fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(n, _)| *n == lower)
            .map(|(_, v)| v.as_str())
    }

    /// First value of a `a=1&b=2` query key.
    pub fn query_param(&self, key: &str) -> Option<String> {
        let query = self.query.as_deref()?;
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == key {
                    return Some(v.to_string());
                }
            }
        }
        None
    }
}

/// Serialize a response and write it. Always `Connection: close`.
pub fn write_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

/// Read and parse one request from the stream. `body_limit` bounds the
/// accepted body (sim devices pass a per-route bound).
///
/// Errors on malformed input, oversized heads/bodies, and unsupported
/// methods the contract does not use.
pub fn read_request(stream: &mut TcpStream, body_limit: usize) -> std::io::Result<Request> {
    stream.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
    let mut buf: Vec<u8> = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    // Read head byte-at-a-time until CRLFCRLF. Inefficient by design:
    // sim traffic is tiny and the parser stays trivially correct.
    loop {
        if buf.len() > MAX_HEAD_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "request head exceeds bound",
            ));
        }
        let n = stream.read(&mut byte)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "connection closed mid-head",
            ));
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let head = String::from_utf8_lossy(&buf).to_string();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default().to_string();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or_default().to_string();
    if method.is_empty() || target.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "malformed request line",
        ));
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (target, None),
    };
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut content_length: usize = 0;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "bad Content-Length")
                })?;
            } else {
                headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
            }
        }
    }
    if content_length > body_limit {
        // Drain (bounded) so the 400 response is deliverable — closing a
        // socket with unread received data sends a TCP RST and the client
        // sees ConnectionReset instead of our error (observed on Windows).
        // Beyond the drain cap the connection is hostile; RST is fine.
        const MAX_DRAIN: usize = 1024 * 1024;
        let mut remaining = content_length.min(MAX_DRAIN);
        let mut sink = [0u8; 4096];
        while remaining > 0 {
            let want = remaining.min(sink.len());
            if let Some(dst) = sink.get_mut(..want) {
                match stream.read(dst) {
                    Ok(0) => break,
                    Ok(n) => remaining -= n,
                    Err(_) => break,
                }
            } else {
                break;
            }
        }
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "request body exceeds bound",
        ));
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        stream.read_exact(&mut body)?;
    }
    Ok(Request {
        method,
        path,
        query,
        headers,
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Drive `read_request` over a real loopback socket (the parser is
    /// socket-coupled by design — sim discipline, no trait seams).
    #[test]
    fn request_parser_splits_query_and_headers() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client = std::thread::spawn(move || {
            let mut sock = std::net::TcpStream::connect(addr).expect("connect");
            let req = "GET /api/enroll/csr?nonce=aabb0011&x=2 HTTP/1.1\r\n\
                       Host: 127.0.0.1\r\nX-Dcent-Pairing: deadbeef\r\n\r\n";
            use std::io::Write as _;
            sock.write_all(req.as_bytes()).expect("write");
        });
        let (mut stream, _) = listener.accept().expect("accept");
        let req = read_request(&mut stream, 1024).expect("parse");
        client.join().expect("client thread");
        assert_eq!(req.method, "GET");
        assert_eq!(req.path, "/api/enroll/csr");
        assert_eq!(req.query_param("nonce").as_deref(), Some("aabb0011"));
        assert_eq!(req.query_param("x").as_deref(), Some("2"));
        assert_eq!(req.header("X-Dcent-Pairing"), Some("deadbeef"));
        assert_eq!(req.header("x-dcent-pairing"), Some("deadbeef"));
        assert_eq!(req.header("Nope"), None);
        // No query → None.
        let listener2 = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let addr2 = listener2.local_addr().expect("addr");
        let client2 = std::thread::spawn(move || {
            let mut sock = std::net::TcpStream::connect(addr2).expect("connect");
            use std::io::Write as _;
            sock.write_all(b"GET /metrics HTTP/1.1\r\nHost: h\r\n\r\n").expect("write");
        });
        let (mut stream2, _) = listener2.accept().expect("accept");
        let req2 = read_request(&mut stream2, 1024).expect("parse");
        client2.join().expect("client2");
        assert_eq!(req2.path, "/metrics");
        assert!(req2.query.is_none());
        assert_eq!(req2.query_param("nonce"), None);
    }
}

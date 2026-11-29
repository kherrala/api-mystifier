//! High-Performance Clean HTTP/1.1 Upstream Client.
//!
//! Forwards de-mystified, standard RFC 8259 UTF-8 JSON requests to the innocent backend API
//! and returns the raw HTTP status and body for re-mystification.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct UpstreamResponse {
    pub status_code: u16,
    pub content_type: String,
    pub body: Vec<u8>,
}

/// Forward a clean HTTP/1.1 request to `upstream_addr` (`host:port`).
pub fn forward_to_upstream(
    upstream_addr: &str,
    method: &str,
    path: &str,
    json_body: Option<&str>,
    correlation_id: &str,
    timeout_secs: u64,
) -> Result<UpstreamResponse, String> {
    let mut stream = TcpStream::connect(upstream_addr)
        .map_err(|e| format!("Failed to connect to upstream '{}': {}", upstream_addr, e))?;
    let timeout = Some(Duration::from_secs(timeout_secs));
    let _ = stream.set_read_timeout(timeout);
    let _ = stream.set_write_timeout(timeout);

    let body_bytes = match method {
        "GET" | "HEAD" => b"".as_slice(),
        _ => json_body.map(str::as_bytes).unwrap_or(b""),
    };

    let mut req = String::with_capacity(256 + body_bytes.len());
    req.push_str(&format!("{} {} HTTP/1.1\r\n", method, path));
    req.push_str(&format!("Host: {}\r\n", upstream_addr));
    req.push_str("Accept: application/json\r\n");
    req.push_str(&format!("X-Correlation-Id: {}\r\n", correlation_id));
    req.push_str("Connection: close\r\n");
    if !body_bytes.is_empty() {
        req.push_str("Content-Type: application/json; charset=utf-8\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("Upstream write header error: {}", e))?;
    if !body_bytes.is_empty() {
        stream
            .write_all(body_bytes)
            .map_err(|e| format!("Upstream write body error: {}", e))?;
    }
    stream
        .flush()
        .map_err(|e| format!("Upstream flush error: {}", e))?;

    let mut raw = Vec::with_capacity(4096);
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("Upstream read error: {}", e))?;

    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| {
            "Malformed HTTP response from upstream (no header terminator)".to_string()
        })?;

    let head = String::from_utf8_lossy(&raw[..header_end]);
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "Missing upstream HTTP status line".to_string())?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("Invalid upstream status line '{}'", status_line))?;

    let mut content_type = String::new();
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("Content-Type") {
                content_type = v.trim().to_string();
            } else if k.trim().eq_ignore_ascii_case("Transfer-Encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    let raw_body = &raw[header_end + 4..];
    let body = if is_chunked {
        decode_chunked_body(raw_body)?
    } else {
        raw_body.to_vec()
    };

    Ok(UpstreamResponse {
        status_code,
        content_type,
        body,
    })
}

fn decode_chunked_body(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let rel_crlf = data[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| "Malformed chunked encoding: missing chunk size CRLF".to_string())?;
        let size_line = std::str::from_utf8(&data[pos..pos + rel_crlf])
            .map_err(|_| "Non-UTF8 chunk size".to_string())?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| format!("Invalid hex chunk size '{}'", size_hex))?;
        pos += rel_crlf + 2;
        if chunk_size == 0 {
            break;
        }
        if pos + chunk_size > data.len() {
            return Err("Truncated chunked body from upstream".to_string());
        }
        out.extend_from_slice(&data[pos..pos + chunk_size]);
        pos += chunk_size;
        if data[pos..].starts_with(b"\r\n") {
            pos += 2;
        }
    }
    Ok(out)
}

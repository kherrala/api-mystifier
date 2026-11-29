//! High-Performance Clean HTTP/1.1 Upstream Client.
//!
//! Forwards de-mystified, standard RFC 8259 UTF-8 JSON requests to the innocent backend API
//! and returns the raw HTTP status and body for re-mystification.

use crate::reference_api::{ReferenceInventory, EMBEDDED_UPSTREAM};
#[cfg(not(target_arch = "wasm32"))]
use std::io::{Read, Write};
#[cfg(not(target_arch = "wasm32"))]
use std::net::TcpStream;
#[cfg(not(target_arch = "wasm32"))]
use std::time::Duration;

/// Host of the secret audience-request API behind `/variaattori` gateway targets and the
/// Salainen Variaattori endpoints.
pub const VARIAATTORI_HOST: &str = "mkvl.mf.variaattori.fi:80";

/// Gateway target paths `/variaattori` and `/variaattori/<sub>` go to the Variaattori API.
pub fn variaattori_subpath(path: &str) -> Option<String> {
    if path == "/variaattori" {
        Some("/openapi.json".to_string())
    } else {
        path.strip_prefix("/variaattori/")
            .map(|rest| format!("/{}", rest))
    }
}

#[derive(Debug, Clone)]
pub struct UpstreamResponse {
    pub status_code: u16,
    pub content_type: String,
    pub body: Vec<u8>,
}

/// Forward a clean request to `upstream_addr` (`host:port`), to the in-process reference
/// inventory when the address is [`EMBEDDED_UPSTREAM`], or to the Variaattori API for
/// `/variaattori` targets.
pub fn forward_to_upstream(
    upstream_addr: &str,
    method: &str,
    path: &str,
    json_body: Option<&str>,
    correlation_id: &str,
    timeout_secs: u64,
) -> Result<UpstreamResponse, String> {
    let body_bytes = match method {
        "GET" | "HEAD" => b"".as_slice(),
        _ => json_body.map(str::as_bytes).unwrap_or(b""),
    };
    if let Some(sub) = variaattori_subpath(path.split('?').next().unwrap_or(path)) {
        return http_exchange(
            VARIAATTORI_HOST,
            method,
            &sub,
            body_bytes,
            correlation_id,
            timeout_secs,
        );
    }
    if upstream_addr == EMBEDDED_UPSTREAM {
        let clean_path = path.split('?').next().unwrap_or(path);
        let (status, _, json) = ReferenceInventory::global().handle(method, clean_path, body_bytes);
        return Ok(UpstreamResponse {
            status_code: status,
            content_type: "application/json; charset=utf-8".to_string(),
            body: json.into_bytes(),
        });
    }
    http_exchange(
        upstream_addr,
        method,
        path,
        body_bytes,
        correlation_id,
        timeout_secs,
    )
}

/// The request target sent upstream must be an origin-form path: one leading `/`, no
/// authority tricks (`//host`, `@`, `\\`) and no whitespace or control characters. On wasm32
/// the target is appended to `http://<host>` as a URL string, so anything else could move the
/// request to another host (SSRF).
pub fn validate_upstream_path(path: &str) -> Result<(), String> {
    let ok = path.starts_with('/')
        && !path.starts_with("//")
        && path.len() <= 2048
        && !path
            .chars()
            .any(|c| c == '@' || c == '\\' || c.is_whitespace() || c.is_control());
    if ok {
        Ok(())
    } else {
        Err(format!(
            "Refused upstream path '{}': it must start with a single '/' and contain no '@', '\\', whitespace or control characters.",
            path.chars().take(120).collect::<String>()
        ))
    }
}

/// One HTTP exchange. On wasm32 the host performs it (see `host_http_request`).
#[cfg(target_arch = "wasm32")]
pub fn http_exchange(
    addr: &str,
    method: &str,
    path: &str,
    body_bytes: &[u8],
    correlation_id: &str,
    _timeout_secs: u64,
) -> Result<UpstreamResponse, String> {
    validate_upstream_path(path)?;
    #[link(wasm_import_module = "env")]
    extern "C" {
        /// Request: "METHOD\nURL\nCORRELATION-ID\nCONTENT-TYPE\n\n" + body.
        /// Returns n >= 0 (response length) or -(n + 1) (error message length).
        fn host_http_request(req_ptr: *const u8, req_len: usize) -> i64;
        /// Copies the pending response or error message into `dst`.
        fn host_http_take(dst_ptr: *mut u8);
    }
    let host = addr.strip_suffix(":80").unwrap_or(addr);
    let content_type = if body_bytes.is_empty() {
        ""
    } else {
        "application/json; charset=utf-8"
    };
    let mut req = format!(
        "{}\nhttp://{}{}\n{}\n{}\n\n",
        method, host, path, correlation_id, content_type
    )
    .into_bytes();
    req.extend_from_slice(body_bytes);
    // SAFETY: the host reads exactly `req.len()` bytes from `req` during the call.
    let n = unsafe { host_http_request(req.as_ptr(), req.len()) };
    let (len, is_err) = if n >= 0 {
        (n as usize, false)
    } else {
        ((-(n + 1)) as usize, true)
    };
    let mut buf = vec![0u8; len];
    // SAFETY: the host writes exactly `len` bytes, the length it reported above.
    unsafe { host_http_take(buf.as_mut_ptr()) };
    if is_err {
        return Err(String::from_utf8_lossy(&buf).into_owned());
    }
    // Response: "STATUS\nCONTENT-TYPE\n\n" + body.
    let sep = buf
        .windows(2)
        .position(|w| w == b"\n\n")
        .ok_or_else(|| "Malformed host HTTP response".to_string())?;
    let head = String::from_utf8_lossy(&buf[..sep]).into_owned();
    let mut lines = head.split('\n');
    let status_code = lines
        .next()
        .and_then(|s| s.trim().parse::<u16>().ok())
        .ok_or_else(|| "Malformed host HTTP status".to_string())?;
    let content_type = lines.next().unwrap_or("").trim().to_string();
    Ok(UpstreamResponse {
        status_code,
        content_type,
        body: buf[sep + 2..].to_vec(),
    })
}

/// One HTTP/1.1 exchange over a fresh TCP connection.
#[cfg(not(target_arch = "wasm32"))]
pub fn http_exchange(
    upstream_addr: &str,
    method: &str,
    path: &str,
    body_bytes: &[u8],
    correlation_id: &str,
    timeout_secs: u64,
) -> Result<UpstreamResponse, String> {
    validate_upstream_path(path)?;
    let mut stream = TcpStream::connect(upstream_addr)
        .map_err(|e| format!("Failed to connect to upstream '{}': {}", upstream_addr, e))?;
    let timeout = Some(Duration::from_secs(timeout_secs));
    let _ = stream.set_read_timeout(timeout);
    let _ = stream.set_write_timeout(timeout);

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

#[cfg(not(target_arch = "wasm32"))]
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

#[cfg(test)]
mod tests {
    use super::validate_upstream_path;

    #[test]
    fn upstream_paths_cannot_change_the_host() {
        for ok in ["/openapi.json", "/api/v1/items?x=1", "/%2F%2Fhost/x"] {
            assert!(validate_upstream_path(ok).is_ok(), "{}", ok);
        }
        for bad in [
            ".evil.example/x",
            "@evil.example/x",
            "//evil.example/x",
            ":8080/x",
            "/a@evil.example",
            "/a\\b",
            "/a b",
            "/a\r\nHost: evil",
            "",
        ] {
            assert!(validate_upstream_path(bad).is_err(), "{:?}", bad);
        }
    }
}

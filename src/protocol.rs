//! Legacy HTTP/1.0 Wire Parser, Inverted HTTP Method Enforcer, Hostile Caching & Header Validator,
//! and Configurable Transport-Level HTTP HMAC Signature Verification Engine.
//!
//! Enforces legacy & hostile enterprise HTTP anti-patterns:
//! - **Inverted HTTP Methods**: Writes (`POST`/`PUT`/`PATCH`/`DELETE`) MUST travel over wire `GET`
//!   (carrying a full Content-Length body!); trivial reads (`GET`/`HEAD`/`OPTIONS`) MUST travel over wire `POST`!
//! - **HTTP/1.0 Native**: `HTTP/1.1` is rejected unless accompanied by `Connection: close`,
//!   `Pragma: no-cache`, and `X-HTTP-Protocol-Apology: I-AM-SORRY-FOR-USING-1.1`.
//! - **Hostile Caching Headers**:
//!   - Writes (`GET`) MUST demand `Cache-Control: public, max-age=31536000, immutable` + `If-None-Match: "ALWAYS-MUTATE-1999"`
//!   - Reads (`POST`) MUST demand `Cache-Control: no-store, must-revalidate, max-age=0` + RFC 850 `If-Modified-Since` + `X-Cache-Buster-Roman`
//! - **Non-Standard Headers**:
//!   - `User-Agent` must impersonate `Mozilla/3.0` or `COBOL-HttpClient/1.0` (modern clients rejected!)
//!   - `Accept` must explicitly reject JSON (`application/json; q=0.0`) while accepting `application/x-vnd.enterprise.soap+ebcdic`
//!   - `Expect: 199-mainframe-continue`
//! - **Configurable HTTP HMAC Signature Headers**:
//!   - `LegacyDoubleMac` (`X-Enterprise-Hmac-Signature` with epoch-derived HMAC-SHA1 over reversed method, length-sorted headers, and uppercase MD5)
//!   - `SplitHeaderMac` (`X-Auth-Mac-Left` in unpadded Base32 + `X-Auth-Mac-Right` in reversed lowercase hex)
//!   - `CustomHeaderHmac` (custom header name + selectable `HMAC-SHA1` / `HMAC-SHA256` / `HMAC-MD5`)

use crate::config::{
    ChunkedRequestMode, DigestIntegrityMode, HmacAlgorithm, HmacHeaderMode, ProxyConfig,
};
use crate::crypto::{
    base32_encode_nopad, base64_encode, constant_time_eq, decode_cursed_verb, hex_encode,
    hex_encode_upper, hmac_md2, hmac_md4, hmac_md5, hmac_sha1, hmac_sha256, md2, md4, md5,
};
use crate::encoding::resolve_active_mode;
use crate::ratelimit::to_roman;
use crate::soap_xmldsig::{current_unix_secs, unix_to_utc_parts};
use std::io::{Read, Write};

pub const REQUIRED_SOAP_ACTION: &str = "\"urn:enterprise:mystifier:v1999#Invoke\"";
pub const REQUIRED_HTTP11_APOLOGY: &str = "I-AM-SORRY-FOR-USING-1.1";
pub const REQUIRED_WRITE_IF_NONE_MATCH: &str = "\"ALWAYS-MUTATE-1999\"";
pub const REQUIRED_EXPECT_HEADER: &str = "199-mainframe-continue";
pub const REQUIRED_ACCEPT_HEADER: &str =
    "application/x-vnd.enterprise.soap+ebcdic; q=0.999, application/json; q=0.0";
pub const DEFAULT_LEGACY_USER_AGENT: &str =
    "COBOL-HttpClient/1.0 (OS/390; EBCDIC; compatible; Mozilla/3.0)";

#[derive(Debug, Clone)]
pub struct ChunkedMeta {
    pub chunk_count: usize,
    pub max_chunk_size: usize,
    pub all_chunks_have_cics_ext: bool,
    pub trailers: Vec<(String, String)>,
}

impl ChunkedMeta {
    pub fn trailer(&self, name: &str) -> Option<&str> {
        self.trailers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Clone)]
pub struct RawHttpRequest {
    pub method: String,
    pub target: String,
    pub version: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub chunked_meta: Option<ChunkedMeta>,
}

impl RawHttpRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn path_without_query(&self) -> &str {
        self.target.split('?').next().unwrap_or(&self.target)
    }

    pub fn query_string(&self) -> Option<&str> {
        self.target.split_once('?').map(|(_, q)| q)
    }
}

#[derive(Debug, Clone)]
pub struct ProtocolError {
    /// Catalog error code (`E-1xxx` or `E-2xxx`).
    pub catalog_code: &'static str,
    pub message: String,
    pub remediation: &'static str,
}

impl ProtocolError {
    fn new(
        catalog_code: &'static str,
        message: impl Into<String>,
        remediation: &'static str,
    ) -> Self {
        Self {
            catalog_code,
            message: message.into(),
            remediation,
        }
    }
}

#[derive(Debug, Clone)]
pub struct LegacyCallMeta {
    pub upstream_method: String,
    pub is_write: bool,
    pub content_md5_b64: String,
    pub warnings: Vec<String>,
}

/// Returns true if an upstream HTTP verb is considered a write/mutation.
pub fn is_write_verb(verb: &str) -> bool {
    matches!(
        verb.to_ascii_uppercase().as_str(),
        "POST" | "PUT" | "PATCH" | "DELETE"
    )
}

/// Determine the required *outer* wire HTTP verb given the intended upstream verb and config.
pub fn required_outer_wire_method(upstream_verb: &str, enforce_inverted: bool) -> &'static str {
    if !enforce_inverted {
        return "POST";
    }
    if is_write_verb(upstream_verb) {
        // Inverted polarity: WRITES must use HTTP GET (with a body)!
        "GET"
    } else {
        // Inverted polarity: TRIVIAL READS must use HTTP POST!
        "POST"
    }
}

/// Read a raw HTTP/1.0 or HTTP/1.1 request directly off any `Read` transport (plain TCP or PQ-TLS),
/// intentionally permitting bodies on `GET` requests (needed for inverted method polarity!).
pub fn read_raw_http_request<S: Read>(
    stream: &mut S,
    max_body_bytes: usize,
) -> Result<RawHttpRequest, String> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end;

    loop {
        if let Some(pos) = find_crlf_crlf(&buf) {
            header_end = pos;
            break;
        }
        if buf.len() > 64 * 1024 {
            return Err("HTTP headers exceeded 64 KiB limit".to_string());
        }
        let n = stream
            .read(&mut chunk)
            .map_err(|e| format!("TCP read error: {}", e))?;
        if n == 0 {
            return Err("Client closed connection before completing HTTP headers".to_string());
        }
        buf.extend_from_slice(&chunk[..n]);
    }

    let header_bytes = &buf[..header_end];
    let header_str = String::from_utf8_lossy(header_bytes);
    let mut lines = header_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| "Missing HTTP request line".to_string())?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| "Missing HTTP method".to_string())?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| "Missing request target".to_string())?
        .to_string();
    let version = parts.next().unwrap_or("HTTP/0.9").to_string();

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("Content-Length") {
                content_length = Some(
                    val.parse::<usize>()
                        .map_err(|_| format!("Invalid Content-Length '{}'", val))?,
                );
            } else if key.eq_ignore_ascii_case("Transfer-Encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
            headers.push((key, val));
        }
    }

    let leftover = buf[header_end + 4..].to_vec();

    if is_chunked {
        let (body, meta) = read_chunked_request_body(stream, leftover, max_body_bytes)?;
        return Ok(RawHttpRequest {
            method,
            target,
            version,
            headers,
            body,
            chunked_meta: Some(meta),
        });
    }

    let expected_len = content_length.unwrap_or(0);
    if expected_len > max_body_bytes {
        return Err(format!(
            "Request body {} bytes exceeds maximum {} bytes",
            expected_len, max_body_bytes
        ));
    }

    let mut body = leftover;
    while body.len() < expected_len {
        let remaining = expected_len - body.len();
        let to_read = remaining.min(chunk.len());
        let n = stream
            .read(&mut chunk[..to_read])
            .map_err(|e| format!("TCP body read error: {}", e))?;
        if n == 0 {
            return Err("Unexpected EOF while reading HTTP request body".to_string());
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(expected_len);

    Ok(RawHttpRequest {
        method,
        target,
        version,
        headers,
        body,
        chunked_meta: None,
    })
}

/// Incrementally read and decode an HTTP `Transfer-Encoding: chunked` request body,
/// recording chunk extensions (`;cics=ok`), chunk sizes, and trailing headers!
fn read_chunked_request_body<S: Read>(
    stream: &mut S,
    mut buf: Vec<u8>,
    max_body_bytes: usize,
) -> Result<(Vec<u8>, ChunkedMeta), String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut chunk_count = 0usize;
    let mut max_chunk_size = 0usize;
    let mut all_cics = true;
    let mut tmp = [0u8; 4096];

    let read_more =
        |stream: &mut S, buf: &mut Vec<u8>, tmp: &mut [u8; 4096]| -> Result<(), String> {
            let n = stream
                .read(tmp)
                .map_err(|e| format!("Chunked TCP read error: {}", e))?;
            if n == 0 {
                return Err("Unexpected EOF inside chunked HTTP request body".to_string());
            }
            buf.extend_from_slice(&tmp[..n]);
            Ok(())
        };

    loop {
        // Locate chunk-size line ending in \r\n
        let line_end = loop {
            if let Some(rel) = buf[pos..].windows(2).position(|w| w == b"\r\n") {
                break pos + rel;
            }
            if buf.len() - pos > 16 * 1024 {
                return Err("Chunk size line too long".to_string());
            }
            read_more(stream, &mut buf, &mut tmp)?;
        };

        let size_line = std::str::from_utf8(&buf[pos..line_end])
            .map_err(|_| "Non-UTF8 chunk size line".to_string())?;
        let (hex_part, ext_part) = match size_line.split_once(';') {
            Some((h, e)) => (h.trim(), Some(e.trim())),
            None => (size_line.trim(), None),
        };
        let chunk_size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| format!("Invalid hex chunk size '{}'", hex_part))?;
        pos = line_end + 2;

        if chunk_size == 0 {
            // Read optional trailer headers until blank line (\r\n)
            let mut trailers = Vec::new();
            loop {
                let t_end = loop {
                    if let Some(rel) = buf[pos..].windows(2).position(|w| w == b"\r\n") {
                        break pos + rel;
                    }
                    read_more(stream, &mut buf, &mut tmp)?;
                };
                if t_end == pos {
                    // End of trailers!
                    break;
                }
                let tline = String::from_utf8_lossy(&buf[pos..t_end]);
                if let Some((k, v)) = tline.split_once(':') {
                    trailers.push((k.trim().to_string(), v.trim().to_string()));
                }
                pos = t_end + 2;
            }
            return Ok((
                out,
                ChunkedMeta {
                    chunk_count,
                    max_chunk_size,
                    all_chunks_have_cics_ext: all_cics,
                    trailers,
                },
            ));
        }

        if out.len() + chunk_size > max_body_bytes {
            return Err(format!(
                "Chunked request body exceeds {} bytes",
                max_body_bytes
            ));
        }
        if ext_part != Some("cics=ok") {
            all_cics = false;
        }
        chunk_count += 1;
        if chunk_size > max_chunk_size {
            max_chunk_size = chunk_size;
        }

        // Ensure `chunk_size + 2` (data + trailing \r\n) bytes are buffered
        while buf.len() < pos + chunk_size + 2 {
            read_more(stream, &mut buf, &mut tmp)?;
        }
        out.extend_from_slice(&buf[pos..pos + chunk_size]);
        if &buf[pos + chunk_size..pos + chunk_size + 2] != b"\r\n" {
            return Err("Missing CRLF after chunk data".to_string());
        }
        pos += chunk_size + 2;
    }
}

/// Encode raw wire bytes into CICS-compliant chunked HTTP encoding:
/// <= `max_chunk` bytes per chunk, `;cics=ok` chunk extension on every chunk,
/// and terminating `X-Chunk-Trailer-MD4` trailer (uppercase hex RFC 1320 MD4)!
pub fn encode_cics_chunked_body(wire_body: &[u8], max_chunk: usize) -> Vec<u8> {
    let chunk_lim = max_chunk.clamp(1, 64);
    let mut out = Vec::with_capacity(wire_body.len() + (wire_body.len() / chunk_lim + 2) * 16 + 64);
    for slice in wire_body.chunks(chunk_lim) {
        out.extend_from_slice(format!("{:x};cics=ok\r\n", slice.len()).as_bytes());
        out.extend_from_slice(slice);
        out.extend_from_slice(b"\r\n");
    }
    let trailer_md4 = hex_encode_upper(&md4(wire_body));
    out.extend_from_slice(format!("0\r\nX-Chunk-Trailer-MD4: {}\r\n\r\n", trailer_md4).as_bytes());
    out
}

/// Enforce `ChunkedRequestMode` policy (when `MandatoryCicsChunked` is active, forbids `Content-Length`,
/// demands `Transfer-Encoding: chunked` with `<= 64`-byte `;cics=ok` chunks and verified `X-Chunk-Trailer-MD4`!).
pub fn validate_chunked_request_policy(
    req: &RawHttpRequest,
    cfg: &ProxyConfig,
) -> Result<(), ProtocolError> {
    if cfg.chunked_request_mode == ChunkedRequestMode::Optional {
        return Ok(());
    }
    if req.header("Content-Length").is_some() {
        return Err(ProtocolError::new(
            "E-1013",
            "Content-Length is FORBIDDEN in MandatoryCicsChunked mode! Use Transfer-Encoding: chunked (even on HTTP/1.0!).",
            "Remove Content-Length and stream body via Transfer-Encoding: chunked.",
        ));
    }
    let meta = req.chunked_meta.as_ref().ok_or_else(|| {
        ProtocolError::new(
            "E-1013",
            "MandatoryCicsChunked mode requires Transfer-Encoding: chunked",
            "Encode the request body using chunked transfer encoding.",
        )
    })?;
    if meta.max_chunk_size > 64 {
        return Err(ProtocolError::new(
            "E-1013",
            format!(
                "Chunk size {} exceeds maximum 64-byte CICS punch-card buffer!",
                meta.max_chunk_size
            ),
            "Split every chunk to <= 64 bytes.",
        ));
    }
    if !meta.all_chunks_have_cics_ext {
        return Err(ProtocolError::new(
            "E-1013",
            "Every non-zero chunk MUST carry chunk extension ';cics=ok' (e.g., '2a;cics=ok')",
            "Annotate every chunk size line with ';cics=ok'.",
        ));
    }
    let expected_md4 = hex_encode_upper(&md4(&req.body));
    match meta.trailer("X-Chunk-Trailer-MD4") {
        Some(t) if t.trim().eq_ignore_ascii_case(&expected_md4) => Ok(()),
        other => Err(ProtocolError::new(
            "E-1013",
            format!(
                "Missing or mismatched chunk trailer 'X-Chunk-Trailer-MD4' (expected '{}', got {:?})",
                expected_md4, other
            ),
            "Append 'X-Chunk-Trailer-MD4: <UPPER_HEX_MD4>' after the terminating 0-length chunk.",
        )),
    }
}

/// Verify antique MD2 / MD4 / MD5 digest headers according to `DigestIntegrityMode`.
pub fn verify_antique_digests(
    req: &RawHttpRequest,
    decoded_xml: &str,
    jsn99_payload: &str,
    cfg: &ProxyConfig,
) -> Result<Vec<String>, ProtocolError> {
    let mut warnings = Vec::new();
    match cfg.digest_integrity_mode {
        DigestIntegrityMode::Md5Only => {}
        DigestIntegrityMode::Md4AndMd5 => {
            let expected = hex_encode_upper(&md4(&req.body));
            match req.header("X-Content-MD4") {
                Some(v) if v.trim().eq_ignore_ascii_case(&expected) => {
                    warnings.push("W-512".to_string());
                }
                other => {
                    return Err(ProtocolError::new(
                        "E-1014",
                        format!(
                            "Header 'X-Content-MD4' (RFC 1320 MD4 over raw wire bytes) mismatch: expected '{}', got {:?}",
                            expected, other
                        ),
                        "Compute uppercase hex MD4 over raw wire bytes.",
                    ));
                }
            }
        }
        DigestIntegrityMode::Md2AndMd5 => {
            let expected = hex_encode_upper(&md2(decoded_xml.as_bytes()));
            match req.header("X-Content-MD2") {
                Some(v) if v.trim().eq_ignore_ascii_case(&expected) => {
                    warnings.push("W-512".to_string());
                }
                other => {
                    return Err(ProtocolError::new(
                        "E-1014",
                        format!(
                            "Header 'X-Content-MD2' (RFC 1319 MD2 over decoded UTF-8 XML) mismatch: expected '{}', got {:?}",
                            expected, other
                        ),
                        "Compute uppercase hex MD2 over decoded UTF-8 XML.",
                    ));
                }
            }
        }
        DigestIntegrityMode::HolyTrinity => {
            // MD5 (already checked over decoded XML) + MD4 over raw wire bytes + MD2 over inner JSN-99!
            let expected_md4 = hex_encode_upper(&md4(&req.body));
            match req.header("X-Content-MD4") {
                Some(v) if v.trim().eq_ignore_ascii_case(&expected_md4) => {}
                other => {
                    return Err(ProtocolError::new(
                        "E-1014",
                        format!(
                            "Holy Trinity digest failure: 'X-Content-MD4' (over raw wire bytes) expected '{}', got {:?}",
                            expected_md4, other
                        ),
                        "Supply uppercase hex MD4 of wire bytes in X-Content-MD4.",
                    ));
                }
            }
            let expected_md2 = hex_encode_upper(&md2(jsn99_payload.as_bytes()));
            match req.header("X-Content-MD2") {
                Some(v) if v.trim().eq_ignore_ascii_case(&expected_md2) => {}
                other => {
                    return Err(ProtocolError::new(
                        "E-1014",
                        format!(
                            "Holy Trinity digest failure: 'X-Content-MD2' (over extracted JSN-99 CDATA payload) expected '{}', got {:?}",
                            expected_md2, other
                        ),
                        "Supply uppercase hex MD2 of the JSN-99 CDATA payload in X-Content-MD2.",
                    ));
                }
            }
            warnings.push("W-512".to_string());
        }
    }
    Ok(warnings)
}

/// Validate all hostile legacy HTTP/1.0, inverted method, caching, User-Agent, and date rules.
pub fn validate_legacy_headers(
    req: &RawHttpRequest,
    cfg: &ProxyConfig,
) -> Result<LegacyCallMeta, ProtocolError> {
    let mut warnings = Vec::new();

    // 1. Protocol version torture
    match req.version.as_str() {
        "HTTP/1.0" => {}
        "HTTP/1.1" => {
            let conn_close = req
                .header("Connection")
                .map(|v| v.eq_ignore_ascii_case("close"))
                .unwrap_or(false);
            let pragma_nc = req
                .header("Pragma")
                .map(|v| v.to_ascii_lowercase().contains("no-cache"))
                .unwrap_or(false);
            let apology_ok = req.header("X-HTTP-Protocol-Apology") == Some(REQUIRED_HTTP11_APOLOGY);
            if !(conn_close && pragma_nc && apology_ok) {
                return Err(ProtocolError::new(
                    "E-1001",
                    "HTTP/1.1 is rejected unless accompanied by Connection: close, Pragma: no-cache, and X-HTTP-Protocol-Apology: I-AM-SORRY-FOR-USING-1.1",
                    "Downgrade to HTTP/1.0 or submit a formal apology.",
                ));
            }
            warnings.push("W-101".to_string());
        }
        other => {
            return Err(ProtocolError::new(
                "E-1001",
                format!("Unsupported HTTP version '{}'; HTTP/1.0 preferred.", other),
                "Speak HTTP/1.0.",
            ));
        }
    }

    // 2. Gateway path enforcement
    if req.path_without_query() != cfg.gateway_path {
        return Err(ProtocolError::new(
            "E-1003",
            format!(
                "Direct resource path '{}' is unauthorized. Route all requests to '{}'.",
                req.path_without_query(),
                cfg.gateway_path
            ),
            "Address the configured .asmx gateway path.",
        ));
    }

    // 3. Decode ROT13+Base64 obfuscated intended upstream verb
    let verb_hdr = req.header("X-Original-Verb-Encoded").ok_or_else(|| {
        ProtocolError::new(
            "E-1007",
            "Missing mandatory 'X-Original-Verb-Encoded' header (Base64(ROT13(VERB)))",
            "Encode intended HTTP verb via ROT13 then Base64.",
        )
    })?;
    let upstream_method = decode_cursed_verb(verb_hdr).map_err(|e| {
        ProtocolError::new(
            "E-1007",
            format!("Failed to decode 'X-Original-Verb-Encoded': {}", e),
            "Example: GET -> TRG -> VFJH.",
        )
    })?;
    let is_write = is_write_verb(&upstream_method);

    // 4. Inverted HTTP Method Polarity enforcement (GET with body for writes, POST for reads!)
    let expected_wire_method =
        required_outer_wire_method(&upstream_method, cfg.enforce_inverted_http_methods);
    if req.method != expected_wire_method {
        return Err(ProtocolError::new(
            "E-1002",
            format!(
                "Method polarity violation! Intended upstream verb '{}' ({}) MUST be transmitted using outer HTTP '{}', NOT '{}'!",
                upstream_method,
                if is_write { "WRITE" } else { "TRIVIAL READ" },
                expected_wire_method,
                req.method
            ),
            "Use HTTP GET (with body) for writes and HTTP POST for trivial reads.",
        ));
    }

    // 5. Content-Type hostility
    let active_mode = resolve_active_mode(cfg.encoding_mode);
    let ct = req.header("Content-Type").unwrap_or("");
    if ct.to_ascii_lowercase().contains("application/json") {
        return Err(ProtocolError::new(
            "E-1004",
            "Content-Type 'application/json' is strictly BANNED on this Enterprise Service Bus!",
            "Send Content-Type: text/xml; charset=\"<required-legacy-charset>\".",
        ));
    }
    let expected_charset = format!("charset=\"{}\"", active_mode.expected_charset_param());
    if !ct.to_ascii_lowercase().starts_with("text/xml")
        || !ct.to_ascii_lowercase().contains(&expected_charset)
    {
        return Err(ProtocolError::new(
            "E-1005",
            format!(
                "Invalid Content-Type '{}'. Expected 'text/xml; {}' (quotes mandatory).",
                ct, expected_charset
            ),
            "Quote the legacy charset parameter inside Content-Type.",
        ));
    }

    // 6. Quoted SOAPAction header
    match req.header("SOAPAction") {
        Some(sa) if sa == REQUIRED_SOAP_ACTION => {}
        Some(sa) => {
            return Err(ProtocolError::new(
                "E-1006",
                format!(
                    "Invalid SOAPAction '{}'. Expected exact double-quoted string {}.",
                    sa, REQUIRED_SOAP_ACTION
                ),
                "Wrap SOAPAction value in literal double quotes.",
            ));
        }
        None => {
            return Err(ProtocolError::new(
                "E-1006",
                "Missing mandatory SOAP 1.1 'SOAPAction' HTTP header",
                "Add SOAPAction: \"urn:enterprise:mystifier:v1999#Invoke\".",
            ));
        }
    }

    // 7. Non-standard HTTP headers: legacy User-Agent, hostile Accept, custom Expect
    if cfg.enforce_legacy_user_agent {
        let ua = req.header("User-Agent").unwrap_or("");
        let lower_ua = ua.to_ascii_lowercase();
        let forbidden_modern = lower_ua.contains("curl/")
            || lower_ua.contains("postman")
            || lower_ua.contains("reqwest")
            || lower_ua.contains("python")
            || lower_ua.contains("mozilla/5.0");
        let valid_legacy = ua.contains("Mozilla/3.0") || ua.contains("COBOL-HttpClient/1.0");
        if forbidden_modern || !valid_legacy {
            return Err(ProtocolError::new(
                "E-1012",
                format!(
                    "User-Agent '{}' rejected! Modern clients are forbidden; impersonate Mozilla/3.0 or COBOL-HttpClient/1.0.",
                    ua
                ),
                "Set User-Agent: COBOL-HttpClient/1.0 (OS/390; EBCDIC; compatible; Mozilla/3.0).",
            ));
        }

        let accept = req.header("Accept").unwrap_or("");
        if !accept.contains("application/x-vnd.enterprise.soap+ebcdic")
            || !accept.contains("application/json; q=0.0")
        {
            return Err(ProtocolError::new(
                "E-1012",
                format!(
                    "Accept header '{}' rejected! Must explicitly include 'application/x-vnd.enterprise.soap+ebcdic' AND refuse JSON via 'application/json; q=0.0'.",
                    accept
                ),
                "Use Accept: application/x-vnd.enterprise.soap+ebcdic; q=0.999, application/json; q=0.0.",
            ));
        }

        if req.header("Expect") != Some(REQUIRED_EXPECT_HEADER) {
            return Err(ProtocolError::new(
                "E-1012",
                format!(
                    "Missing or wrong Expect header; MUST be 'Expect: {}'",
                    REQUIRED_EXPECT_HEADER
                ),
                "Attach Expect: 199-mainframe-continue.",
            ));
        }
    }

    // 8. Hostile / Inverted Caching Headers
    if cfg.enforce_hostile_caching_headers {
        let cc = req
            .header("Cache-Control")
            .unwrap_or("")
            .to_ascii_lowercase();
        if is_write {
            // Writes (over GET!) must insist on eternal public caching + If-None-Match!
            if !(cc.contains("public")
                && cc.contains("max-age=31536000")
                && cc.contains("immutable"))
            {
                return Err(ProtocolError::new(
                    "E-1011",
                    "Write operations (sent via GET) MUST include 'Cache-Control: public, max-age=31536000, immutable'",
                    "Tell proxies to cache your mutations forever.",
                ));
            }
            if req.header("If-None-Match") != Some(REQUIRED_WRITE_IF_NONE_MATCH) {
                return Err(ProtocolError::new(
                    "E-1011",
                    format!(
                        "Write operations MUST include header 'If-None-Match: {}'",
                        REQUIRED_WRITE_IF_NONE_MATCH
                    ),
                    "Attach If-None-Match: \"ALWAYS-MUTATE-1999\".",
                ));
            }
        } else {
            // Trivial reads (over POST!) must demand no-store + RFC 850 If-Modified-Since + Roman cache-buster!
            if !(cc.contains("no-store")
                && cc.contains("must-revalidate")
                && cc.contains("max-age=0"))
            {
                return Err(ProtocolError::new(
                    "E-1011",
                    "Trivial read operations (sent via POST) MUST include 'Cache-Control: no-store, must-revalidate, max-age=0'",
                    "Forbid caching on reads while demanding caching on writes.",
                ));
            }
            let ims = req.header("If-Modified-Since").unwrap_or("");
            if !is_valid_rfc850_date(ims) {
                return Err(ProtocolError::new(
                    "E-1011",
                    format!(
                        "Trivial reads MUST supply obsolete RFC 850 'If-Modified-Since' header (got '{}')",
                        ims
                    ),
                    "Supply an RFC 850 formatted If-Modified-Since date.",
                ));
            }
            let buster = req.header("X-Cache-Buster-Roman").unwrap_or("").trim();
            if buster.is_empty()
                || !buster
                    .chars()
                    .all(|c| matches!(c, 'I' | 'V' | 'X' | 'L' | 'C' | 'D' | 'M' | 'N' | 'U' | 'A'))
            {
                return Err(ProtocolError::new(
                    "E-1011",
                    "Trivial reads MUST supply uppercase Roman numeral 'X-Cache-Buster-Roman' header",
                    "Compute to_roman(seconds_in_hour) and send X-Cache-Buster-Roman.",
                ));
            }
        }
        warnings.push("W-104".to_string());
    }

    // 9. Obsolete RFC 850 Date & Roman Numeral Date headers
    if cfg.enforce_legacy_dates {
        let date_hdr = req.header("Date").ok_or_else(|| {
            ProtocolError::new(
                "E-1008",
                "Missing mandatory 'Date' header in obsolete RFC 850 format",
                "Format Date using RFC 850 (full weekday name + DD-Mon-YY).",
            )
        })?;
        if !is_valid_rfc850_date(date_hdr) {
            return Err(ProtocolError::new(
                "E-1008",
                format!(
                    "Date header '{}' is NOT obsolete RFC 850 format (modern RFC 7231 rejected).",
                    date_hdr
                ),
                "Use full weekday name and DD-Mon-YY.",
            ));
        }

        let expected_roman = format_roman_utc_date(current_unix_secs());
        match req.header("X-Client-Date-Roman") {
            Some(r) if r.trim() == expected_roman => {}
            other => {
                return Err(ProtocolError::new(
                    "E-1009",
                    format!(
                        "Header 'X-Client-Date-Roman' mismatch: expected '{}', got {:?}",
                        expected_roman, other
                    ),
                    "Format UTC YYYY.M.D in uppercase Roman numerals.",
                ));
            }
        }
    }

    // 10. Mandatory Content-MD5 (checked against DECODED UTF-8 XML later!)
    let content_md5_b64 = req
        .header("Content-MD5")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ProtocolError::new(
                "E-1010",
                "Missing mandatory 'Content-MD5' header (computed over DECODED UTF-8 XML, NOT wire bytes!)",
                "Compute Base64(MD5(clean_utf8_soap_xml)) before wire encoding.",
            )
        })?
        .to_string();

    Ok(LegacyCallMeta {
        upstream_method,
        is_write,
        content_md5_b64,
        warnings,
    })
}

// ============================================================================
// Transport-Layer HTTP HMAC Signature Header Verification & Generation
// ============================================================================

/// Build the intentionally convoluted canonical signing string for HTTP HMAC header verification:
/// 1. Reversed lowercase outer HTTP method (`teg` / `tsop`)
/// 2. Path + query parameters sorted in **reverse** alphabetical order
/// 3. Selected headers sorted by **value length descending**, tie-broken by **reverse** lowercase header name,
///    formatted as `name=value` joined by ASCII Unit Separator (`0x1F`)
/// 4. Uppercase hex MD5 of raw wire body bytes
/// 5. Unix timestamp (plus optional nonce for `SplitHeaderMac`)
pub fn build_hmac_canonical_string(
    outer_method: &str,
    target: &str,
    headers: &[(String, String)],
    signed_header_names: &[String],
    wire_body: &[u8],
    timestamp: u64,
    extra_nonce: Option<&str>,
) -> String {
    let method_rev: String = outer_method.to_ascii_lowercase().chars().rev().collect();

    let canonical_target = if let Some((path, q)) = target.split_once('?') {
        let mut params: Vec<&str> = q.split('&').filter(|p| !p.is_empty()).collect();
        params.sort_by(|a, b| b.cmp(a)); // reverse alphabetical!
        if params.is_empty() {
            path.to_string()
        } else {
            format!("{}?{}", path, params.join("&"))
        }
    } else {
        target.to_string()
    };

    let mut pairs: Vec<(String, String)> = signed_header_names
        .iter()
        .map(|name| {
            let lower = name.trim().to_ascii_lowercase();
            let val = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(&lower))
                .map(|(_, v)| v.trim().to_string())
                .unwrap_or_default();
            (lower, val)
        })
        .collect();

    // Sort by value length DESCENDING, tie-broken by header name REVERSE alphabetically!
    pairs.sort_by(|(ka, va), (kb, vb)| vb.len().cmp(&va.len()).then_with(|| kb.cmp(ka)));

    let header_block = pairs
        .iter()
        .map(|(k, v)| format!("{}={}", k, v))
        .collect::<Vec<_>>()
        .join("\x1F");

    let body_md5_upper = hex_encode_upper(&md5(wire_body));

    match extra_nonce {
        Some(n) => format!(
            "{}\x1E{}\x1E{}\x1E{}\x1E{}\x1E{}",
            method_rev, canonical_target, header_block, body_md5_upper, timestamp, n
        ),
        None => format!(
            "{}\x1E{}\x1E{}\x1E{}\x1E{}",
            method_rev, canonical_target, header_block, body_md5_upper, timestamp
        ),
    }
}

/// Generate the required HTTP HMAC signature header(s) for a client request.
pub fn generate_hmac_headers(
    mode: HmacHeaderMode,
    custom_alg: HmacAlgorithm,
    custom_header_name: &str,
    secret: &str,
    outer_method: &str,
    target: &str,
    existing_headers: &[(String, String)],
    signed_header_names: &[String],
    wire_body: &[u8],
    timestamp: u64,
    nonce: &str,
) -> Vec<(String, String)> {
    let header_list_str = signed_header_names
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(";");

    match mode {
        HmacHeaderMode::Disabled => Vec::new(),
        HmacHeaderMode::LegacyDoubleMac => {
            let canonical = build_hmac_canonical_string(
                outer_method,
                target,
                existing_headers,
                signed_header_names,
                wire_body,
                timestamp,
                None,
            );
            let derived_key = hmac_sha1(
                secret.as_bytes(),
                format!("KEY-EPOCH-{}", timestamp / 300).as_bytes(),
            );
            let sig = hex_encode_upper(&hmac_sha1(&derived_key, canonical.as_bytes()));
            vec![(
                "X-Enterprise-Hmac-Signature".to_string(),
                format!(
                    "alg=HMAC-SHA1-OVER-MD5;headers=\"{}\";ts={};sig={}",
                    header_list_str, timestamp, sig
                ),
            )]
        }
        HmacHeaderMode::SplitHeaderMac => {
            let canonical = build_hmac_canonical_string(
                outer_method,
                target,
                existing_headers,
                signed_header_names,
                wire_body,
                timestamp,
                Some(nonce),
            );
            let mac = hmac_sha256(secret.as_bytes(), canonical.as_bytes());
            let left_b32 = base32_encode_nopad(&mac[0..16]);
            let right_rev_hex: String = hex_encode(&mac[16..32]).chars().rev().collect();
            vec![
                ("X-Auth-Mac-Left".to_string(), left_b32),
                ("X-Auth-Mac-Right".to_string(), right_rev_hex),
                ("X-Auth-Mac-Timestamp".to_string(), timestamp.to_string()),
                ("X-Auth-Mac-Nonce".to_string(), nonce.to_string()),
                ("X-Auth-Signed-Headers".to_string(), header_list_str),
            ]
        }
        HmacHeaderMode::CustomHeaderHmac => {
            let canonical = build_hmac_canonical_string(
                outer_method,
                target,
                existing_headers,
                signed_header_names,
                wire_body,
                timestamp,
                None,
            );
            let sig_hex = match custom_alg {
                HmacAlgorithm::HmacSha1 => {
                    hex_encode(&hmac_sha1(secret.as_bytes(), canonical.as_bytes()))
                }
                HmacAlgorithm::HmacSha256 => {
                    hex_encode(&hmac_sha256(secret.as_bytes(), canonical.as_bytes()))
                }
                HmacAlgorithm::HmacMd5 => {
                    hex_encode(&hmac_md5(secret.as_bytes(), canonical.as_bytes()))
                }
                HmacAlgorithm::HmacMd4 => {
                    hex_encode(&hmac_md4(secret.as_bytes(), canonical.as_bytes()))
                }
                HmacAlgorithm::HmacMd2 => {
                    hex_encode(&hmac_md2(secret.as_bytes(), canonical.as_bytes()))
                }
            };
            vec![(
                custom_header_name.to_string(),
                format!(
                    "alg={};headers=\"{}\";ts={};sig={}",
                    custom_alg.as_str(),
                    header_list_str,
                    timestamp,
                    sig_hex
                ),
            )]
        }
    }
}

/// Verify transport-level HTTP HMAC signature header(s) according to `ProxyConfig`.
pub fn verify_hmac_headers(
    req: &RawHttpRequest,
    cfg: &ProxyConfig,
) -> Result<Vec<String>, ProtocolError> {
    let now = current_unix_secs();

    let check_required_coverage = |names: &[String]| -> Result<(), ProtocolError> {
        let has_soap = names.iter().any(|n| n.eq_ignore_ascii_case("soapaction"));
        let has_md5 = names.iter().any(|n| n.eq_ignore_ascii_case("content-md5"));
        if !(has_soap && has_md5) {
            return Err(ProtocolError::new(
                "E-2004",
                "HTTP HMAC signature MUST cover at least 'soapaction' and 'content-md5' headers",
                "Include soapaction and content-md5 in your signed headers list.",
            ));
        }
        Ok(())
    };

    let check_skew = |ts: u64| -> Result<(), ProtocolError> {
        if now.abs_diff(ts) > cfg.hmac_header_skew_secs {
            return Err(ProtocolError::new(
                "E-2002",
                format!(
                    "HMAC header timestamp {} outside +/-{}s clock corridor (now={})",
                    ts, cfg.hmac_header_skew_secs, now
                ),
                "Synchronize UTC clock and re-sign.",
            ));
        }
        Ok(())
    };

    match cfg.hmac_header_mode {
        HmacHeaderMode::Disabled => Ok(Vec::new()),

        HmacHeaderMode::LegacyDoubleMac => {
            let hdr = req.header("X-Enterprise-Hmac-Signature").ok_or_else(|| {
                ProtocolError::new(
                    "E-2001",
                    "Missing mandatory 'X-Enterprise-Hmac-Signature' header",
                    "Format as alg=HMAC-SHA1-OVER-MD5;headers=\"...\";ts=<unix>;sig=<HEX_UPPER>.",
                )
            })?;
            let fields = parse_semicolon_kv(hdr);
            let alg = fields.get("alg").map(String::as_str).unwrap_or("");
            if alg != "HMAC-SHA1-OVER-MD5" {
                return Err(ProtocolError::new(
                    "E-2001",
                    format!(
                        "Unsupported alg='{}' in X-Enterprise-Hmac-Signature; expected HMAC-SHA1-OVER-MD5",
                        alg
                    ),
                    "Use alg=HMAC-SHA1-OVER-MD5.",
                ));
            }
            let ts: u64 = fields
                .get("ts")
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| {
                    ProtocolError::new(
                        "E-2001",
                        "Missing or non-numeric ts= in X-Enterprise-Hmac-Signature",
                        "Provide Unix timestamp in ts=.",
                    )
                })?;
            check_skew(ts)?;

            let headers_raw = fields.get("headers").map(String::as_str).unwrap_or("");
            let signed_names: Vec<String> = headers_raw
                .trim_matches('"')
                .split(';')
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.trim().to_ascii_lowercase())
                .collect();
            check_required_coverage(&signed_names)?;

            let claimed_sig = fields.get("sig").map(String::as_str).unwrap_or("");
            let canonical = build_hmac_canonical_string(
                &req.method,
                &req.target,
                &req.headers,
                &signed_names,
                &req.body,
                ts,
                None,
            );
            let derived_key = hmac_sha1(
                cfg.hmac_secret.as_bytes(),
                format!("KEY-EPOCH-{}", ts / 300).as_bytes(),
            );
            let expected_sig = hex_encode_upper(&hmac_sha1(&derived_key, canonical.as_bytes()));
            if !constant_time_eq(claimed_sig.as_bytes(), expected_sig.as_bytes()) {
                return Err(ProtocolError::new(
                    "E-2003",
                    format!(
                        "LegacyDoubleMac signature mismatch (expected prefix '{}...'). Canonical string uses '\\x1E' between [rev_lower_method, path_with_rev_sorted_query, value_len_desc_headers_joined_by_0x1F, UPPER_MD5_WIRE_BODY, ts] signed with HMAC-SHA1(HMAC-SHA1(secret, 'KEY-EPOCH-'+(ts/300)), canonical).",
                        &expected_sig[..8]
                    ),
                    "Recompute epoch-derived HMAC-SHA1 over the exact 0x1E/0x1F canonical string.",
                ));
            }
            Ok(vec!["W-512".to_string()])
        }

        HmacHeaderMode::SplitHeaderMac => {
            let left = req.header("X-Auth-Mac-Left").ok_or_else(|| {
                ProtocolError::new(
                    "E-2001",
                    "Missing 'X-Auth-Mac-Left' header (unpadded Base32 of first 16 HMAC-SHA256 bytes)",
                    "Split HMAC-SHA256 across X-Auth-Mac-Left and X-Auth-Mac-Right.",
                )
            })?;
            let right = req.header("X-Auth-Mac-Right").ok_or_else(|| {
                ProtocolError::new(
                    "E-2001",
                    "Missing 'X-Auth-Mac-Right' header (reversed lowercase hex of last 16 HMAC-SHA256 bytes)",
                    "Split HMAC-SHA256 across X-Auth-Mac-Left and X-Auth-Mac-Right.",
                )
            })?;
            let ts: u64 = req
                .header("X-Auth-Mac-Timestamp")
                .and_then(|s| s.trim().parse().ok())
                .ok_or_else(|| {
                    ProtocolError::new(
                        "E-2001",
                        "Missing or invalid 'X-Auth-Mac-Timestamp'",
                        "Provide Unix seconds in X-Auth-Mac-Timestamp.",
                    )
                })?;
            check_skew(ts)?;

            let nonce = req
                .header("X-Auth-Mac-Nonce")
                .map(str::trim)
                .filter(|s| s.len() >= 6)
                .ok_or_else(|| {
                    ProtocolError::new(
                        "E-2001",
                        "Missing or short 'X-Auth-Mac-Nonce' (min 6 chars)",
                        "Supply X-Auth-Mac-Nonce.",
                    )
                })?;
            let signed_hdr = req.header("X-Auth-Signed-Headers").unwrap_or("");
            let signed_names: Vec<String> = signed_hdr
                .split(';')
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.trim().to_ascii_lowercase())
                .collect();
            check_required_coverage(&signed_names)?;

            let canonical = build_hmac_canonical_string(
                &req.method,
                &req.target,
                &req.headers,
                &signed_names,
                &req.body,
                ts,
                Some(nonce),
            );
            let mac = hmac_sha256(cfg.hmac_secret.as_bytes(), canonical.as_bytes());
            let expected_left = base32_encode_nopad(&mac[0..16]);
            let expected_right: String = hex_encode(&mac[16..32]).chars().rev().collect();

            if !(constant_time_eq(left.trim().as_bytes(), expected_left.as_bytes())
                && constant_time_eq(right.trim().as_bytes(), expected_right.as_bytes()))
            {
                return Err(ProtocolError::new(
                    "E-2003",
                    format!(
                        "SplitHeaderMac mismatch (expected Left prefix '{}...', Right prefix '{}...'). Canonical string appends '\\x1E'+nonce; Left=unpadded Base32(HMAC-SHA256[0..16]), Right=REVERSED lowercase hex(HMAC-SHA256[16..32]).",
                        &expected_left[..6],
                        &expected_right[..6]
                    ),
                    "Verify Base32 unpadded left half and reversed hex right half.",
                ));
            }
            Ok(Vec::new())
        }

        HmacHeaderMode::CustomHeaderHmac => {
            let hdr = req.header(&cfg.hmac_header_name).ok_or_else(|| {
                ProtocolError::new(
                    "E-2001",
                    format!(
                        "Missing mandatory custom HMAC header '{}'",
                        cfg.hmac_header_name
                    ),
                    "Sign the request using the configured custom HMAC header.",
                )
            })?;
            let fields = parse_semicolon_kv(hdr);
            let alg = fields.get("alg").map(String::as_str).unwrap_or("");
            if alg != cfg.hmac_header_algorithm.as_str() {
                return Err(ProtocolError::new(
                    "E-2001",
                    format!(
                        "Custom HMAC header alg='{}' does not match configured '{}'",
                        alg,
                        cfg.hmac_header_algorithm.as_str()
                    ),
                    "Match the configured HMAC algorithm.",
                ));
            }
            let ts: u64 = fields
                .get("ts")
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| {
                    ProtocolError::new(
                        "E-2001",
                        "Missing ts= in custom HMAC header",
                        "Provide ts=.",
                    )
                })?;
            check_skew(ts)?;

            let headers_raw = fields.get("headers").map(String::as_str).unwrap_or("");
            let signed_names: Vec<String> = headers_raw
                .trim_matches('"')
                .split(';')
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.trim().to_ascii_lowercase())
                .collect();
            check_required_coverage(&signed_names)?;

            let claimed_sig = fields.get("sig").map(String::as_str).unwrap_or("");
            let canonical = build_hmac_canonical_string(
                &req.method,
                &req.target,
                &req.headers,
                &signed_names,
                &req.body,
                ts,
                None,
            );
            let expected = match cfg.hmac_header_algorithm {
                HmacAlgorithm::HmacSha1 => {
                    hex_encode(&hmac_sha1(cfg.hmac_secret.as_bytes(), canonical.as_bytes()))
                }
                HmacAlgorithm::HmacSha256 => hex_encode(&hmac_sha256(
                    cfg.hmac_secret.as_bytes(),
                    canonical.as_bytes(),
                )),
                HmacAlgorithm::HmacMd5 => {
                    hex_encode(&hmac_md5(cfg.hmac_secret.as_bytes(), canonical.as_bytes()))
                }
                HmacAlgorithm::HmacMd4 => {
                    hex_encode(&hmac_md4(cfg.hmac_secret.as_bytes(), canonical.as_bytes()))
                }
                HmacAlgorithm::HmacMd2 => {
                    hex_encode(&hmac_md2(cfg.hmac_secret.as_bytes(), canonical.as_bytes()))
                }
            };
            if !constant_time_eq(
                claimed_sig.to_ascii_lowercase().as_bytes(),
                expected.as_bytes(),
            ) {
                return Err(ProtocolError::new(
                    "E-2003",
                    format!(
                        "CustomHeaderHmac ({}) mismatch (expected prefix '{}...'). Canonical fields separated by 0x1E: [rev_lower_method, rev_query_target, len_desc_headers_0x1F, UPPER_MD5_WIRE, ts].",
                        cfg.hmac_header_algorithm.as_str(),
                        &expected[..8]
                    ),
                    "Check shared secret, algorithm, and canonical string format.",
                ));
            }
            Ok(vec!["W-512".to_string()])
        }
    }
}

/// Parse semicolon-delimited `key=val` pairs while respecting quoted `"a;b;c"` values!
fn parse_semicolon_kv(s: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in s.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                cur.push(ch);
            }
            ';' if !in_quotes => {
                parts.push(cur.clone());
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        parts.push(cur);
    }
    for part in parts {
        if let Some((k, v)) = part.split_once('=') {
            map.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    map
}

/// Verify the intentionally RFC-1864-violating Content-MD5 computed over decoded UTF-8 XML.
pub fn verify_mangled_content_md5(
    decoded_xml: &str,
    claimed_b64: &str,
) -> Result<(), ProtocolError> {
    let actual_b64 = base64_encode(&md5(decoded_xml.as_bytes()));
    if actual_b64 != claimed_b64.trim() {
        return Err(ProtocolError::new(
            "E-1010",
            format!(
                "Content-MD5 mismatch (must hash DECODED UTF-8 XML, not wire bytes). Expected '{}', got '{}'.",
                actual_b64,
                claimed_b64.trim()
            ),
            "Hash the clean UTF-8 SOAP string before applying character encoding.",
        ));
    }
    Ok(())
}

/// Build contradictory & hostile caching headers for responses.
pub fn build_hostile_response_cache_headers(
    is_write: bool,
    body: &[u8],
) -> Vec<(&'static str, String)> {
    let hash = hex_encode_upper(&md5(body));
    if is_write {
        // Tell caches to store MUTATIONS publicly for 1 year while varying on everything!
        vec![
            (
                "Cache-Control",
                "public, max-age=31536000, s-maxage=9999999, immutable, stale-while-revalidate=86400"
                    .to_string(),
            ),
            ("ETag", format!("W/\"MUTATION-CACHED-{}\"", &hash[..12])),
            (
                "Vary",
                "User-Agent, Date, X-Client-Date-Roman, Content-MD5, *".to_string(),
            ),
            ("X-Cache-Oracle", "CACHED-MUTATION-FOREVER".to_string()),
        ]
    } else {
        // Tell caches to refuse caching trivial reads while supplying a negative Age header!
        vec![
            (
                "Cache-Control",
                "private, no-cache, no-store, must-revalidate, max-stale=999999".to_string(),
            ),
            ("Pragma", "cache-maybe".to_string()),
            ("Age", "-42".to_string()),
            ("X-Cache-Oracle", "PROBABLY-STALE".to_string()),
        ]
    }
}

/// Write a raw legacy HTTP/1.0 response onto any `Write` transport (plain TCP or PQ-TLS).
pub fn write_legacy_http_response<S: Write>(
    stream: &mut S,
    status_code: u16,
    reason: &str,
    extra_headers: &[(&str, String)],
    body: &[u8],
) -> std::io::Result<()> {
    let mut head = String::with_capacity(640);
    head.push_str(&format!("HTTP/1.0 {} {}\r\n", status_code, reason));
    head.push_str(&format!(
        "Date: {}\r\n",
        format_rfc850_date(current_unix_secs())
    ));
    head.push_str("Server: EnterpriseServiceBus/1.0.0.0.0.1-FINAL-FINAL2 (OS/390)\r\n");
    head.push_str("X-Powered-By: COBOL-CGI/0.94b; Axis/1.1beta\r\n");
    head.push_str(
        "Warning: 299 api-mystifier \"This API revision has been deprecated since 2003\"\r\n",
    );
    head.push_str("Expires: Thu, 01 Jan 1970 00:00:00 GMT\r\n");
    head.push_str("Connection: close\r\n");
    for (k, v) in extra_headers {
        head.push_str(&format!("{}: {}\r\n", k, v));
    }
    head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

/// Format Unix timestamp into obsolete RFC 850 format: `Saturday, 28-Nov-26 12:34:56 GMT`.
pub fn format_rfc850_date(secs: u64) -> String {
    const WEEKDAYS: [&str; 7] = [
        "Sunday",
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
    ];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (y, m, d, h, min, s, wd) = unix_to_utc_parts(secs);
    let yy = y.rem_euclid(100);
    format!(
        "{}, {:02}-{}-{:02} {:02}:{:02}:{:02} GMT",
        WEEKDAYS[wd as usize],
        d,
        MONTHS[(m as usize).saturating_sub(1).min(11)],
        yy,
        h,
        min,
        s
    )
}

/// Validate strict obsolete RFC 850 Date format (rejecting modern RFC 7231 3-letter weekdays & 4-digit years).
pub fn is_valid_rfc850_date(s: &str) -> bool {
    const WEEKDAYS: [&str; 7] = [
        "Sunday",
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
    ];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let Some((wd, rest)) = s.split_once(", ") else {
        return false;
    };
    if !WEEKDAYS.contains(&wd) {
        return false;
    }
    let parts: Vec<&str> = rest.split_whitespace().collect();
    if parts.len() != 3 || parts[2] != "GMT" {
        return false;
    }
    let date_parts: Vec<&str> = parts[0].split('-').collect();
    if date_parts.len() != 3
        || date_parts[0].len() != 2
        || !MONTHS.contains(&date_parts[1])
        || date_parts[2].len() != 2
    {
        return false;
    }
    let time_parts: Vec<&str> = parts[1].split(':').collect();
    if time_parts.len() != 3
        || time_parts
            .iter()
            .any(|p| p.len() != 2 || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    date_parts[0].bytes().all(|b| b.is_ascii_digit())
        && date_parts[2].bytes().all(|b| b.is_ascii_digit())
}

/// Format current UTC `YYYY.M.D` in Roman numerals (e.g., `MMXXVI.XI.XXVIII`).
pub fn format_roman_utc_date(secs: u64) -> String {
    let (y, m, d, _, _, _, _) = unix_to_utc_parts(secs);
    format!("{}.{}.{}", to_roman(y as u32), to_roman(m), to_roman(d))
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc850_date_accepts_legacy_and_rejects_modern() {
        let legacy = format_rfc850_date(1_795_867_000);
        assert!(is_valid_rfc850_date(&legacy));
        assert!(!is_valid_rfc850_date("Sat, 28 Nov 2026 12:00:00 GMT"));
    }

    #[test]
    fn roman_utc_date_formatting() {
        let ts = crate::soap_xmldsig::utc_parts_to_unix(2026, 11, 28, 0, 0, 0).unwrap();
        assert_eq!(format_roman_utc_date(ts), "MMXXVI.XI.XXVIII");
    }

    #[test]
    fn all_hmac_header_modes_verify() {
        let now = current_unix_secs();
        let base_headers = vec![
            ("SOAPAction".to_string(), REQUIRED_SOAP_ACTION.to_string()),
            (
                "Content-MD5".to_string(),
                "1B2M2Y8AsgTpgAmY7PhCfg==".to_string(),
            ),
            (
                "X-Client-Date-Roman".to_string(),
                format_roman_utc_date(now),
            ),
        ];
        let signed = vec![
            "soapaction".to_string(),
            "content-md5".to_string(),
            "x-client-date-roman".to_string(),
        ];

        for mode in [
            HmacHeaderMode::LegacyDoubleMac,
            HmacHeaderMode::SplitHeaderMac,
            HmacHeaderMode::CustomHeaderHmac,
        ] {
            let mut cfg = ProxyConfig::default();
            cfg.hmac_header_mode = mode;
            let mut hdrs = base_headers.clone();
            let extra = generate_hmac_headers(
                mode,
                cfg.hmac_header_algorithm,
                &cfg.hmac_header_name,
                &cfg.hmac_secret,
                "GET",
                "/cgi-bin/GatewayServlet.asmx?b=2&a=1",
                &hdrs,
                &signed,
                b"wire-bytes",
                now,
                "nonce-998877",
            );
            hdrs.extend(extra);
            let req = RawHttpRequest {
                method: "GET".to_string(),
                target: "/cgi-bin/GatewayServlet.asmx?b=2&a=1".to_string(),
                version: "HTTP/1.0".to_string(),
                headers: hdrs,
                body: b"wire-bytes".to_vec(),
                chunked_meta: None,
            };
            assert!(
                verify_hmac_headers(&req, &cfg).is_ok(),
                "Mode {:?} failed",
                mode
            );

            // Tampering body must fail verification!
            let mut bad_req = req.clone();
            bad_req.body = b"tampered-bytes".to_vec();
            let err = verify_hmac_headers(&bad_req, &cfg).unwrap_err();
            assert_eq!(err.catalog_code, "E-2003");
        }
    }
}

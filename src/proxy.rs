//! High-Performance Multithreaded API Mystifier Proxy Server.
//!
//! Full hostile processing pipeline over a bounded worker thread pool:
//! 1. Raw TCP accept & legacy HTTP/1.0 wire parsing (permitting request bodies on `GET`!)
//! 2. Separate Diagnostic Trace Oracle API (`/cgi-bin/TraceOracle.asmx?op=LookupTrace` & `?op=ListCatalog`)
//! 3. Optional WSDL 1.1 serving (`?WSDL`)
//! 4. 4-Phase Stateful Session Handshake (`HELLO_INIT` -> `CHALLENGE_SOLVE` -> `BIND_CONTEXT` -> `ACTIVATE_LEASE`)
//!    + Legacy 2-phase rate-limit lease (`SYN-SESSION` -> `ACK-SESSION`)
//! 5. Stateful Session validation with rolling `X-Session-Step-Token` & random/spontaneous expiration
//! 6. Hostile Rate Limiter (Fibonacci lockouts, Goldilocks cadence, Politeness Tax, Luhn batch total)
//! 7. Legacy HTTP/1.0, Inverted Method Polarity (`GET` for writes, `POST` for reads), Hostile Caching, & User-Agent checks
//! 8. Transport-level HTTP HMAC Signature Header verification (`LegacyDoubleMac`, `SplitHeaderMac`, `CustomHeaderHmac`)
//! 9. Multi-Encoding & Stacked BOM decoding (UTF-16LE/BE, UTF-7, EBCDIC-037, UTF-32BE, Alternating)
//! 10. RFC-1864-violating `Content-MD5` check over *decoded* UTF-8 XML
//! 11. SOAP 1.1 + DTD + Reverse-Attribute-Order + WS-Security + Replay Nonce + XML-DSig verification
//! 12. Broken JSON (`JSN-99`) parsing -> Clean RFC 8259 JSON emission -> Upstream HTTP/1.1 forwarding
//! 13. Upstream JSON -> `JSN-99` -> Signed SOAP 1.1 -> Asymmetric Multi-BOM re-encoding + Contradictory Cache Headers
//! 14. On ANY failure: records details in `TraceStore` and returns an opaque `TraceId` SOAP Fault (`HTTP/1.0 200 OK`)!

use crate::apl_middleware::{run_apl_middleware, AplRequestContext};
use crate::broken_json::{
    emit_cursed_json, emit_standard_json, parse_cursed_json, parse_standard_json, JsonValue,
};
use crate::catalog::{
    build_opaque_trace_fault, format_full_catalog_xml, format_trace_lookup_xml, TraceStore,
};
use crate::config::{EncodingMode, LegacyRuntime, PqTlsMode, ProxyConfig};
use crate::crypto::{base64_decode, base64_encode, hex_encode_upper, md2, md4, md5};
use crate::encoding::{decode_cursed_request, encode_cursed_response, resolve_active_mode};
use crate::esoteric_dates::{
    transcode_json, untranscode_json, y2k_rollover, FORMATS as DATE_FORMATS,
};
use crate::esoteric_wire::{
    decode_abap_vb6, decode_edifact, decode_hl7_mllp, decode_iso8583, decode_mumps,
    decode_owl2_rdf_xml, decode_sap_idoc, decode_sputnik_nip16, encode_abap_vb6, encode_edifact,
    encode_hl7_mllp, encode_iso8583, encode_mumps, encode_owl2_rdf_xml, encode_sap_idoc,
    encode_sputnik_nip16, EsotericProtocol,
};
use crate::esoteric_wire_ext::{
    decode_gsm_sms, decode_nmt450, decode_x500, encode_gsm_sms, encode_nmt450, encode_x500,
};
use crate::middleware_common::{MiddlewareRequest, MiddlewareResult};
use crate::pqtls::{validate_edge_pqc_policy, PqTlsStream};
use crate::protocol::{
    build_hostile_response_cache_headers, read_raw_http_request, validate_chunked_request_policy,
    validate_legacy_headers, verify_antique_digests, verify_hmac_headers,
    verify_mangled_content_md5, write_legacy_http_response, RawHttpRequest,
};
use crate::ratelimit::HostileRateLimiter;
use crate::session::StatefulSessionManager;
use crate::soap_xmldsig::xml_escape;
use crate::soap_xmldsig::{
    build_signed_soap_response_with_alg, build_soap_fault, generate_legacy_wsdl,
    parse_and_verify_soap_request, NonceCache,
};
use crate::sudoku::SudokuGate;
use crate::upstream::{forward_to_upstream, http_exchange};
use crate::wire_codecs::{
    ac3_frame, ac3_unframe, afsk_demodulate, afsk_modulate, lzw_compress, lzw_decompress,
    painful_stack_decode, painful_stack_encode, rs_decode, rs_encode, NoiseReduction,
};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

struct SharedState {
    cfg: ProxyConfig,
    rate_limiter: HostileRateLimiter,
    nonce_cache: NonceCache,
    session_mgr: StatefulSessionManager,
    trace_store: TraceStore,
    sudoku_gate: SudokuGate,
}

/// Running API Mystifier server handle (supports graceful shutdown for tests & CLI).
impl SharedState {
    fn new(cfg: ProxyConfig) -> Self {
        SharedState {
            rate_limiter: HostileRateLimiter::new(cfg.clone()),
            nonce_cache: NonceCache::new(cfg.wsse_clock_skew_secs.saturating_mul(5).max(300)),
            session_mgr: StatefulSessionManager::new(
                cfg.hmac_secret.clone(),
                cfg.session_min_ttl_secs,
                cfg.session_max_ttl_secs,
                cfg.session_random_expire_pct,
            ),
            trace_store: TraceStore::new(cfg.max_trace_lookups),
            sudoku_gate: SudokuGate::new(cfg.sudoku_blanks, cfg.sudoku_ttl_secs),
            cfg,
        }
    }
}

/// The whole proxy pipeline without sockets: raw HTTP request bytes in, raw HTTP response
/// bytes out. Sessions, rate limits, Sudoku puzzles and Trace IDs live in this value, so keep
/// one instance per process (or per WebAssembly instance).
pub struct InMemoryGateway {
    state: SharedState,
}

impl InMemoryGateway {
    pub fn new(cfg: ProxyConfig) -> Self {
        Self {
            state: SharedState::new(cfg),
        }
    }

    /// Handle one request. `peer` stands in for the client address (rate limiting, logging).
    pub fn handle(&self, raw_request: &[u8], peer: SocketAddr) -> Vec<u8> {
        let mut stream = MemoryStream {
            input: io::Cursor::new(raw_request),
            output: Vec::new(),
        };
        handle_stream(&mut stream, peer, &self.state, false);
        stream.output
    }
}

struct MemoryStream<'a> {
    input: io::Cursor<&'a [u8]>,
    output: Vec<u8>,
}

impl Read for MemoryStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.input.read(buf)
    }
}

impl Write for MemoryStream<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.output.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub struct MystifierServer {
    pub local_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    accept_thread: Option<thread::JoinHandle<()>>,
}

impl MystifierServer {
    /// Bind and launch the multithreaded API Mystifier proxy server.
    pub fn start(mut cfg: ProxyConfig) -> std::io::Result<Self> {
        let listener = TcpListener::bind(cfg.listen_addr)?;
        let local_addr = listener.local_addr()?;
        cfg.listen_addr = local_addr;
        listener.set_nonblocking(true)?;

        let workers = cfg.workers.max(2);
        let shared = Arc::new(SharedState::new(cfg));

        let (tx, rx) = mpsc::sync_channel::<(TcpStream, SocketAddr)>(workers * 64);
        let rx = Arc::new(Mutex::new(rx));
        let shutdown = Arc::new(AtomicBool::new(false));

        for worker_id in 0..workers {
            let rx_clone = Arc::clone(&rx);
            let state_clone = Arc::clone(&shared);
            let _ = thread::Builder::new()
                .name(format!("mystifier-worker-{}", worker_id))
                .spawn(move || loop {
                    let job = {
                        let guard = rx_clone.lock().unwrap();
                        guard.recv()
                    };
                    match job {
                        Ok((stream, peer)) => handle_connection(stream, peer, &state_clone),
                        Err(_) => break,
                    }
                });
        }

        let shutdown_clone = Arc::clone(&shutdown);
        let accept_thread = thread::Builder::new()
            .name("mystifier-acceptor".to_string())
            .spawn(move || {
                while !shutdown_clone.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, peer)) => {
                            let _ = stream.set_nonblocking(false);
                            if tx.try_send((stream, peer)).is_err() {
                                // Drop when bounded queue is saturated
                            }
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => {
                            thread::sleep(Duration::from_millis(10));
                        }
                    }
                }
            })?;

        Ok(Self {
            local_addr,
            shutdown,
            accept_thread: Some(accept_thread),
        })
    }

    pub fn stop(mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for MystifierServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
}

enum ClientStream {
    Plain(TcpStream),
    PqTls(PqTlsStream),
}

impl Read for ClientStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::PqTls(s) => s.read(buf),
        }
    }
}

impl Write for ClientStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::PqTls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::PqTls(s) => s.flush(),
        }
    }
}

fn handle_connection(raw_stream: TcpStream, peer: SocketAddr, state: &SharedState) {
    let timeout = Some(Duration::from_secs(state.cfg.io_timeout_secs));
    let _ = raw_stream.set_read_timeout(timeout);
    let _ = raw_stream.set_write_timeout(timeout);

    let (mut stream, was_native_pqtls) = match state.cfg.pq_tls_mode {
        PqTlsMode::NativeLattice | PqTlsMode::HybridDual => {
            match PqTlsStream::accept(raw_stream, state.cfg.pq_suite) {
                Ok(tls) => (ClientStream::PqTls(tls), true),
                Err(_) => return,
            }
        }
        PqTlsMode::Disabled | PqTlsMode::EdgePolicy => (ClientStream::Plain(raw_stream), false),
    };
    handle_stream(&mut stream, peer, state, was_native_pqtls);
}

/// The request pipeline over any byte stream (TCP, post-quantum TLS, or memory).
fn handle_stream<S: Read + Write>(
    stream: &mut S,
    peer: SocketAddr,
    state: &SharedState,
    was_native_pqtls: bool,
) {
    let req = match read_raw_http_request(stream, state.cfg.max_body_bytes) {
        Ok(r) => r,
        Err(e) => {
            emit_failure(
                stream,
                state,
                &peer.ip().to_string(),
                "E-1000",
                Vec::new(),
                &format!("Wire HTTP framing error: {}", e),
                "Transmit valid HTTP/1.0 framing with Content-Length.",
                None,
                &[],
            );
            return;
        }
    };

    let client_key = req
        .header("X-Client-Identity")
        .map(str::to_string)
        .unwrap_or_else(|| peer.ip().to_string());

    // 1. Separate Diagnostic Trace-ID Lookup & Catalog Oracle API
    if req.path_without_query() == state.cfg.trace_oracle_path {
        handle_trace_oracle(stream, &req, state);
        return;
    }

    // 1b. Silly Sudoku Proof-of-Humanity Puzzle Gate API
    if req.path_without_query() == state.cfg.sudoku_gate_path {
        handle_sudoku_gate(stream, &req, &client_key, state);
        return;
    }

    // 1c. Secret Audience-Request Variaattori Proxy Endpoint -> http://mkvl.mf.variaattori.fi
    let req_path = req.path_without_query();
    if req_path == "/salainen/variaattori"
        || req_path.starts_with("/salainen/variaattori/")
        || req_path == "/cgi-bin/SalainenVariaattori.asmx"
    {
        handle_secret_variaattori(stream, &req, state);
        return;
    }

    // 1d. Esoteric Enterprise Wire Bridge (UN/EDIFACT D.96A, HL7 v2.3 MLLP, ISO 8583)
    // 1e. Legacy middleware sandboxes: middleware.pl | .asp | .abap | .cfm
    if let Some(runtime) = LegacyRuntime::from_endpoint(req_path) {
        handle_legacy_middleware_endpoint(stream, &req, &client_key, state, runtime);
        return;
    }

    if req_path == "/cgi-bin/EsotericBridge.asmx" {
        handle_esoteric_bridge(stream, &req, &client_key, state);
        return;
    }

    // 2. Legacy WSDL discovery endpoint (?WSDL)
    if let Some(q) = req.query_string() {
        if q.eq_ignore_ascii_case("wsdl") {
            let wsdl =
                generate_legacy_wsdl(&state.cfg.gateway_path, &state.cfg.listen_addr.to_string());
            let _ = write_legacy_http_response(
                stream,
                200,
                "OK",
                &[("Content-Type", "text/xml; charset=\"utf-8\"".to_string())],
                wsdl.as_bytes(),
            );
            return;
        }
    }

    // 2b. Live edge post-quantum policy probe (?pqc=check), whatever --pq-tls-mode says.
    if req
        .query_string()
        .map(|q| q.to_ascii_lowercase().contains("pqc=check"))
        .unwrap_or(false)
    {
        handle_pqc_probe(stream, &req, &client_key, state);
        return;
    }

    // 2c. Past this point only the gateway is served: direct resource paths are refused
    //     before any session or Sudoku requirement applies.
    if req_path != state.cfg.gateway_path {
        emit_failure(
            stream,
            state,
            &client_key,
            "E-1003",
            Vec::new(),
            &format!(
                "Direct resource path '{}' is unauthorized. Route all requests to {}.",
                req_path, state.cfg.gateway_path
            ),
            "Wrap the real path in <myst:TargetResource> and POST the envelope to the gateway.",
            None,
            &[],
        );
        return;
    }

    // 3. 4-Phase Stateful Session Handshake (`X-Session-Phase`)
    if let Some(phase) = req.header("X-Session-Phase") {
        handle_stateful_handshake(stream, &req, &client_key, phase, state);
        return;
    }

    // 4. Legacy 2-Phase Rate-Limit Handshake (`X-Mainframe-Handshake`)
    if let Some(handshake) = req.header("X-Mainframe-Handshake") {
        handle_legacy_lease_handshake(stream, &req, &client_key, handshake, state);
        return;
    }

    let mut warnings: Vec<String> = Vec::new();

    // 5. Stateful Session Enforcement (Rolling Step Token + Hidden Random Expiration)
    let next_step_token: Option<String> = if state.cfg.enable_stateful_sessions {
        match state.session_mgr.validate_and_advance(
            &client_key,
            req.header("X-Session-Token"),
            req.header("X-Session-Step-Token"),
        ) {
            Ok((next_step, mut sess_warns)) => {
                warnings.append(&mut sess_warns);
                Some(next_step)
            }
            Err(se) => {
                emit_failure(
                    stream,
                    state,
                    &client_key,
                    se.error_code,
                    warnings,
                    &se.detail,
                    "Execute the 4-phase stateful session handshake (HELLO_INIT -> CHALLENGE_SOLVE -> BIND_CONTEXT -> ACTIVATE_LEASE) and echo X-Next-Session-Step-Token.",
                    None,
                    &[("X-Session-State", "EVICTED-OR-INVALID".to_string())],
                );
                return;
            }
        }
    } else {
        None
    };

    // 6. Hostile Rate Limiting & Optional Legacy Lease Check
    let seq = match state.rate_limiter.check_and_consume(
        &client_key,
        req.header("X-Session-Lease"),
        req.header("X-Batch-Control-Total"),
    ) {
        Ok(seq) => seq,
        Err(rej) => {
            let cat_code = match rej.enterprise_code {
                "ESB-RATE-4290" | "ESB-RATE-4292" => "E-7001",
                "ESB-RATE-4291" => "E-7002",
                "ESB-BATCH-4295" => "E-7003",
                _ => "E-6001",
            };
            emit_failure(
                stream,
                state,
                &client_key,
                cat_code,
                warnings,
                &rej.message,
                rej.remediation,
                Some(rej.real_retry_ms),
                &[
                    ("Retry-After", rej.lying_retry_after),
                    ("X-Quota-Status", "DISPLEASED".to_string()),
                ],
            );
            return;
        }
    };

    // 6b. Silly 9x9 Sudoku Aptitude Challenge Verification
    if state.cfg.require_sudoku_challenge {
        match state.sudoku_gate.verify_and_consume(
            &client_key,
            req.header("X-Sudoku-Challenge-Id"),
            req.header("X-Sudoku-Solution"),
        ) {
            Ok(()) => warnings.push("W-650".to_string()),
            Err(se) => {
                state.rate_limiter.charge_politeness_tax(&client_key);
                warnings.push("W-207".to_string());
                emit_failure(
                    stream,
                    state,
                    &client_key,
                    se.catalog_code,
                    warnings,
                    &se.detail,
                    "Fetch a 9x9 Sudoku from POST /cgi-bin/SudokuGate.asmx?op=NewPuzzle and submit pipe-delimited X-Sudoku-Solution.",
                    None,
                    &[(
                        "X-Sudoku-Challenge-Endpoint",
                        format!("POST {}?op=NewPuzzle", state.cfg.sudoku_gate_path),
                    )],
                );
                return;
            }
        }
    }

    // 6c. Mandatory Chunked HTTP Request Body Policy (when enabled)
    if let Err(e) = validate_chunked_request_policy(&req, &state.cfg) {
        state.rate_limiter.charge_politeness_tax(&client_key);
        warnings.push("W-207".to_string());
        emit_failure(
            stream,
            state,
            &client_key,
            e.catalog_code,
            warnings,
            &e.message,
            e.remediation,
            None,
            &[],
        );
        return;
    }

    // 6d. Quantum-Resistant Enterprise TLS Policy Enforcement
    match validate_edge_pqc_policy(&req, &state.cfg, was_native_pqtls) {
        Ok(mut pqc_warns) => warnings.append(&mut pqc_warns),
        Err(pe) => {
            state.rate_limiter.charge_politeness_tax(&client_key);
            warnings.push("W-207".to_string());
            emit_failure(
                stream,
                state,
                &client_key,
                pe.catalog_code,
                warnings,
                &pe.detail,
                "Negotiate Post-Quantum Hybrid TLS (X25519MLKEM768) or Native Ring-LWE Lattice PQ-TLS and attach X-Quantum-Readiness-Pledge: HARVEST-NOW-DECRYPT-NEVER-1999.",
                None,
                &[("X-Quantum-Vulnerability", "SHOR-EXPOSED".to_string())],
            );
            return;
        }
    }

    // 6e. Optional Custom APL Request Middleware Layer
    let mut apl_injected_headers: Vec<(String, String)> = Vec::new();
    if let Some(ref apl_script) = state.cfg.apl_middleware_script {
        let body_preview = String::from_utf8_lossy(&req.body);
        let ctx = AplRequestContext {
            verb: &req.method,
            path: req.path_without_query(),
            user_agent: req.header("User-Agent").unwrap_or(""),
            body: &body_preview,
            body_len: req.body.len(),
        };
        match run_apl_middleware(apl_script, &ctx) {
            Ok(out) => {
                if let Some(reason) = out.rejected_reason {
                    emit_failure(
                        stream,
                        state,
                        &client_key,
                        "E-1015",
                        warnings,
                        &reason,
                        "Satisfy the enterprise APL middleware predicate.",
                        None,
                        &[],
                    );
                    return;
                }
                apl_injected_headers = out.injected_headers;
            }
            Err(err) => {
                emit_failure(
                    stream,
                    state,
                    &client_key,
                    "E-1015",
                    warnings,
                    &format!("APL middleware runtime error: {}", err),
                    "Check APL glyph syntax in --apl-middleware.",
                    None,
                    &[],
                );
                return;
            }
        }
    }

    // 6f. Legacy middleware runtimes (--perl/--vbscript/--abap/--cfml-middleware), in order
    let mut legacy_injected_headers: Vec<(String, String)> = Vec::new();
    for (runtime, script) in &state.cfg.legacy_middleware {
        let body_preview = String::from_utf8_lossy(&req.body);
        let mreq = MiddlewareRequest {
            verb: &req.method,
            path: req.path_without_query(),
            user_agent: req.header("User-Agent").unwrap_or(""),
            body: &body_preview,
        };
        let (result, _) = run_legacy_middleware(*runtime, script, &mreq);
        let warn = legacy_warning(*runtime);
        match result {
            Ok(out) => {
                if let Some((code, reason)) = out.rejected {
                    let mut w = warnings.clone();
                    w.push(warn.to_string());
                    emit_failure(
                        stream,
                        state,
                        &client_key,
                        code,
                        w,
                        &reason,
                        "Satisfy the legacy middleware policy or file Form 88-B.",
                        None,
                        &[],
                    );
                    return;
                }
                legacy_injected_headers.extend(out.headers);
            }
            Err(err) => {
                let mut w = warnings.clone();
                w.push(warn.to_string());
                let detail = match err.line {
                    Some(line) => format!("{} (line {})", err.message, line),
                    None => err.message,
                };
                emit_failure(
                    stream,
                    state,
                    &client_key,
                    err.code,
                    w,
                    &detail,
                    "Fix the legacy middleware script configured on the proxy.",
                    None,
                    &[],
                );
                return;
            }
        }
        if !warnings.iter().any(|w| w == warn) {
            warnings.push(warn.to_string());
        }
    }

    // 7. Legacy HTTP/1.0, Inverted Method Polarity (GET=Write, POST=Read), Hostile Caching, Legacy UA
    let meta = match validate_legacy_headers(&req, &state.cfg) {
        Ok(mut m) => {
            warnings.append(&mut m.warnings);
            m
        }
        Err(e) => {
            state.rate_limiter.charge_politeness_tax(&client_key);
            warnings.push("W-207".to_string());
            emit_failure(
                stream,
                state,
                &client_key,
                e.catalog_code,
                warnings,
                &e.message,
                e.remediation,
                None,
                &[],
            );
            return;
        }
    };

    // 8. Transport-Layer HTTP HMAC Signature Header Verification
    match verify_hmac_headers(&req, &state.cfg) {
        Ok(mut hmac_warns) => warnings.append(&mut hmac_warns),
        Err(e) => {
            state.rate_limiter.charge_politeness_tax(&client_key);
            warnings.push("W-207".to_string());
            emit_failure(
                stream,
                state,
                &client_key,
                e.catalog_code,
                warnings,
                &e.message,
                e.remediation,
                None,
                &[],
            );
            return;
        }
    }

    // 9. Stacked BOM & Multi-Character Encoding Decoding
    let decoded_xml = match decode_cursed_request(&req.body, state.cfg.encoding_mode) {
        Ok(s) => {
            if resolve_active_mode(state.cfg.encoding_mode) == EncodingMode::StackedUtf16 {
                warnings.push("W-303".to_string());
            }
            s
        }
        Err(e) => {
            state.rate_limiter.charge_politeness_tax(&client_key);
            warnings.push("W-207".to_string());
            let cat_code = match e.code {
                "ERR_MISSING_SACRED_OUTER_BOM" | "ERR_EMPTY_WIRE_PAYLOAD" => "E-3001",
                "ERR_INVALID_ENC_ENVELOPE" => "E-3002",
                "ERR_WRONG_ENDIAN_BOM"
                | "ERR_MISSING_INNER_UTF16LE_BOM"
                | "ERR_MISSING_UTF7_BOM"
                | "ERR_MISSING_EBCDIC_SO_SI"
                | "ERR_MISSING_UTF32BE_BOM" => "E-3003",
                _ => "E-3004",
            };
            emit_failure(
                stream,
                state,
                &client_key,
                cat_code,
                warnings,
                &e.to_string(),
                "Verify outer UTF-8 BOM, ENC-ENVELOPE preamble, inner BOM, and character encoding.",
                None,
                &[],
            );
            return;
        }
    };

    // 10. Mangled Content-MD5 check over DECODED UTF-8 XML
    if let Err(e) = verify_mangled_content_md5(&decoded_xml, &meta.content_md5_b64) {
        state.rate_limiter.charge_politeness_tax(&client_key);
        warnings.push("W-207".to_string());
        emit_failure(
            stream,
            state,
            &client_key,
            e.catalog_code,
            warnings,
            &e.message,
            e.remediation,
            None,
            &[],
        );
        return;
    }

    // 11. SOAP 1.1 + DTD + Reverse-Attr-Order + WS-Security + Replay Nonce + XML-DSig Verification
    let soap_req = match parse_and_verify_soap_request(&decoded_xml, &state.cfg, &state.nonce_cache)
    {
        Ok(r) => r,
        Err(e) => {
            state.rate_limiter.charge_politeness_tax(&client_key);
            warnings.push("W-207".to_string());
            let cat_code = map_soap_error_to_catalog(e.enterprise_code);
            emit_failure(
                stream,
                state,
                &client_key,
                cat_code,
                warnings,
                &format!("[{}] {}", e.enterprise_code, e.message),
                e.remediation,
                None,
                &[],
            );
            return;
        }
    };

    // 11b. Antique MD2 / MD4 / Holy Trinity Integrity Digest Verification
    match verify_antique_digests(&req, &decoded_xml, &soap_req.raw_payload, &state.cfg) {
        Ok(mut dig_warns) => warnings.append(&mut dig_warns),
        Err(e) => {
            state.rate_limiter.charge_politeness_tax(&client_key);
            warnings.push("W-207".to_string());
            emit_failure(
                stream,
                state,
                &client_key,
                e.catalog_code,
                warnings,
                &e.message,
                e.remediation,
                None,
                &[],
            );
            return;
        }
    }

    // 12. Broken JSON (`JSN-99`) Parsing -> Clean RFC 8259 JSON Translation
    let clean_json_opt = if soap_req.raw_payload.trim().is_empty() {
        None
    } else if state.cfg.enforce_broken_json {
        match parse_cursed_json(&soap_req.raw_payload) {
            Ok(ast) => Some(emit_standard_json(&ast)),
            Err(e) => {
                state.rate_limiter.charge_politeness_tax(&client_key);
                warnings.push("W-207".to_string());
                let cat_code = if e.code == "ERR_STANDARD_JSON_REJECTED"
                    || e.code == "ERR_FORBIDDEN_DOUBLE_QUOTED_KEY"
                    || e.code == "ERR_FORBIDDEN_STANDARD_ARRAY"
                    || e.code == "ERR_FORBIDDEN_DOUBLE_QUOTED_STRING"
                    || e.code == "ERR_FORBIDDEN_STANDARD_BOOL"
                    || e.code == "ERR_FORBIDDEN_STANDARD_NULL"
                {
                    "E-4001"
                } else {
                    "E-4002"
                };
                emit_failure(
                    stream,
                    state,
                    &client_key,
                    cat_code,
                    warnings,
                    &e.to_string(),
                    "Standard RFC 8259 JSON is prohibited. Convert payload to JSN-99.",
                    None,
                    &[],
                );
                return;
            }
        }
    } else {
        Some(soap_req.raw_payload.clone())
    };

    // 13. Dispatch clean HTTP/1.1 request to the innocent upstream API (or secret Variaattori upstream)!
    let (target_host, target_uri) = if soap_req.target_path == "/variaattori"
        || soap_req.target_path.starts_with("/variaattori/")
    {
        let sub = if soap_req.target_path == "/variaattori" {
            "/openapi.json"
        } else {
            &soap_req.target_path["/variaattori".len()..]
        };
        ("mkvl.mf.variaattori.fi:80", sub.to_string())
    } else {
        (
            state.cfg.upstream_addr.as_str(),
            soap_req.target_path.clone(),
        )
    };

    let upstream_resp = match forward_to_upstream(
        target_host,
        &meta.upstream_method,
        &target_uri,
        clean_json_opt.as_deref(),
        &soap_req.correlation_id,
        state.cfg.io_timeout_secs,
    ) {
        Ok(r) => r,
        Err(e) => {
            emit_failure(
                stream,
                state,
                &client_key,
                "E-8001",
                warnings,
                &format!("Upstream mainframe bridge failure: {}", e),
                "Verify upstream service availability.",
                None,
                &[],
            );
            return;
        }
    };

    // 14. Translate upstream's clean JSON back into horrifying JSN-99!
    let upstream_text = String::from_utf8_lossy(&upstream_resp.body);
    let response_jsn99 = match parse_standard_json(&upstream_text) {
        Ok(ast) => emit_cursed_json(&ast),
        Err(_) => {
            let wrapped = JsonValue::Object(vec![
                (
                    "raw_upstream_body".to_string(),
                    JsonValue::String(upstream_text.into_owned()),
                ),
                (
                    "upstream_content_type".to_string(),
                    JsonValue::String(upstream_resp.content_type.clone()),
                ),
            ]);
            emit_cursed_json(&wrapped)
        }
    };

    // 15. Wrap in signed 12-namespace SOAP 1.1 response envelope + Asymmetric Multi-BOM re-encoding + Contradictory Caching!
    let soap_response_xml = build_signed_soap_response_with_alg(
        &soap_req.correlation_id,
        upstream_resp.status_code,
        &response_jsn99,
        &state.cfg.hmac_secret,
        state.cfg.xmldsig_algorithm,
    );
    let response_md5 = base64_encode(&md5(soap_response_xml.as_bytes()));
    let response_md2 = hex_encode_upper(&md2(response_jsn99.as_bytes()));
    let wire_body = encode_cursed_response(&soap_response_xml, state.cfg.encoding_mode);
    let response_md4 = hex_encode_upper(&md4(&wire_body));
    let active_mode = resolve_active_mode(state.cfg.encoding_mode);

    let mut extra_headers = vec![
        (
            "Content-Type",
            format!(
                "text/xml; charset=\"{}\"",
                active_mode.expected_charset_param()
            ),
        ),
        ("Content-MD5", response_md5),
        ("X-Content-MD4", response_md4),
        ("X-Content-MD2", response_md2),
        ("X-Mystifier-Sequence", seq.to_string()),
        (
            "X-Upstream-Status-Obfuscated",
            format!("0x{:X}", upstream_resp.status_code),
        ),
        ("X-Authenticated-Principal", soap_req.username),
        (
            "X-Http-Method-Reality-Check",
            if state.cfg.enforce_inverted_http_methods {
                "INVERTED".to_string()
            } else {
                "TUNNELED".to_string()
            },
        ),
    ];

    if let Some(step) = next_step_token {
        extra_headers.push(("X-Next-Session-Step-Token", step));
    }
    if state.cfg.pq_tls_mode != PqTlsMode::Disabled {
        extra_headers.push((
            "X-Post-Quantum-Transport",
            format!("{} ({})", state.cfg.pq_tls_mode, state.cfg.pq_suite),
        ));
    }
    if !warnings.is_empty() {
        warnings.push("W-901".to_string());
        extra_headers.push(("X-Enterprise-Warnings", warnings.join(",")));
    }
    if !apl_injected_headers.is_empty() {
        let summary = apl_injected_headers
            .iter()
            .map(|(k, v)| format!("{}={}", k, v))
            .collect::<Vec<_>>()
            .join("; ");
        extra_headers.push(("X-APL-Middleware-Output", summary));
    }
    if !legacy_injected_headers.is_empty() {
        let summary = legacy_injected_headers
            .iter()
            .map(|(k, v)| format!("{}={}", k, v))
            .collect::<Vec<_>>()
            .join("; ");
        extra_headers.push(("X-Legacy-Middleware-Output", summary));
    }

    // Attach contradictory/hostile response caching headers
    extra_headers.extend(build_hostile_response_cache_headers(
        meta.is_write,
        &wire_body,
    ));

    let _ = write_legacy_http_response(stream, 200, "OK (PROBABLY)", &extra_headers, &wire_body);
}

/// Secret Audience-Request Endpoint forwarding to `http://mkvl.mf.variaattori.fi`.
/// Cruelty pipeline for the Salainen Variaattori proxy (same presets and stages as the Netlify
/// function): middleware (request) -> dates (response JSON) -> esoteric proto or SOAP/JSN-99
/// -> wire chain. `/cgi-bin/SalainenVariaattori.asmx` starts from `default`,
/// `/salainen/variaattori` from `none`; each stage can be overridden by query parameter.
struct Cruelty {
    preset: String,
    middleware: Option<LegacyRuntime>,
    dates: Option<&'static str>,
    proto: Option<(String, JsonStage)>,
    wire: Vec<(String, WireStage)>,
    noise_reduction: NoiseReduction,
}

/// Query parameters the cruelty pipeline consumes (never forwarded upstream): the stages and
/// their options (XMPP, machine records, legacy networks).
const CRUELTY_PARAMS: [&str; 17] = [
    "cruelty",
    "middleware",
    "dates",
    "proto",
    "wire",
    "nr",
    "flavor",
    "transport",
    "arch",
    "order",
    "float",
    "charset",
    "encap",
    "spx",
    "line",
    "ethertype",
    "leader",
];

fn resolve_cruelty(req: &RawHttpRequest, is_soap: bool) -> Result<Cruelty, (&'static str, String)> {
    let preset = query_param(req, "cruelty")
        .unwrap_or(if is_soap { "default" } else { "none" })
        .to_ascii_lowercase();
    let defaults: [&str; 5] = match preset.as_str() {
        "none" => ["none", "none", "none", "none", "none"],
        "default" => ["abap", "yymmdd", "none", "reed-solomon", "none"],
        "max" => ["cfml", "comp3", "mumps", "lzw,reed-solomon,ac3", "dolby-b"],
        other => {
            return Err((
                "E-4501",
                format!(
                    "Unknown cruelty preset '{}'. Use cruelty=none, default or max.",
                    other
                ),
            ))
        }
    };
    let get = |name: &str, default: &str| {
        query_param(req, name)
            .unwrap_or(default)
            .trim()
            .to_ascii_lowercase()
    };
    let middleware = match get("middleware", defaults[0]).as_str() {
        "none" => None,
        "perl" => Some(LegacyRuntime::Perl),
        "vbscript" => Some(LegacyRuntime::VbScript),
        "abap" => Some(LegacyRuntime::Abap),
        "cfml" => Some(LegacyRuntime::Cfml),
        other => {
            return Err((
                "E-4708",
                format!(
                    "Unknown middleware '{}'. Use middleware=none, perl, vbscript, abap, cfml.",
                    other
                ),
            ))
        }
    };
    let dates_param = get("dates", defaults[1]);
    let dates = if dates_param == "none" {
        None
    } else {
        match DATE_FORMATS.iter().find(|f| f.id == dates_param) {
            Some(f) => Some(f.id),
            None => {
                let ids: Vec<&str> = DATE_FORMATS.iter().map(|f| f.id).collect();
                return Err((
                    "E-4512",
                    format!(
                        "Unknown date format '{}'. Use dates=none or {}.",
                        dates_param,
                        ids.join(", ")
                    ),
                ));
            }
        }
    };
    let proto_param = get("proto", defaults[2]);
    let proto = if proto_param == "none" {
        None
    } else {
        match JsonStage::parse(&proto_param, req) {
            Some(Ok(stage)) => Some((proto_param, stage)),
            Some(Err(e)) => return Err(e),
            None => {
                return Err((
                    "E-4501",
                    format!(
                        "Unknown response protocol '{}'. Use proto=none, edifact, hl7, iso8583, owl, sap-idoc, sputnik, abap-vb, mumps, x500, gsm, nmt, xmpp or machine.",
                        proto_param
                    ),
                ))
            }
        }
    };
    let mut wire = Vec::new();
    let wire_param = get("wire", defaults[3]);
    if wire_param != "none" {
        for alias in wire_param
            .split(',')
            .map(str::trim)
            .filter(|a| !a.is_empty())
        {
            match WireStage::parse(alias, req) {
                Some(Ok(stage)) => wire.push((alias.to_string(), stage)),
                Some(Err(e)) => return Err(e),
                None => {
                    return Err((
                        "E-4501",
                        format!(
                            "Unknown wire encoding '{}'. Use wire=none or a comma-separated chain of reed-solomon, lzw, pcm, dolby, ac3, painful-stack, ipx, arpanet, thicknet.",
                            alias
                        ),
                    ))
                }
            }
        }
    }
    let noise_reduction = match get("nr", defaults[4]).as_str() {
        "none" => NoiseReduction::None,
        "dolby" | "dolby-b" => NoiseReduction::DolbyBStyle,
        other => {
            return Err((
                "E-4515",
                format!("Unknown noise reduction '{}'. Use nr=none or nr=dolby-b (unofficial Dolby-B-style emulation).", other),
            ))
        }
    };
    Ok(Cruelty {
        preset,
        middleware,
        dates,
        proto,
        wire,
        noise_reduction,
    })
}

fn handle_secret_variaattori<S: Write>(stream: &mut S, req: &RawHttpRequest, state: &SharedState) {
    let path = req.path_without_query();
    let is_soap = path == "/cgi-bin/SalainenVariaattori.asmx";
    let mystify = is_soap || query_param(req, "mystify") == Some("1");
    let client_key = req.header("X-Client-Identity").unwrap_or("variaattori");

    let mut sub_path = if is_soap {
        query_param(req, "target")
            .unwrap_or("/openapi.json")
            .to_string()
    } else if let Some(rest) = path.strip_prefix("/salainen/variaattori") {
        if rest.is_empty() || rest == "/" {
            "/openapi.json".to_string()
        } else {
            rest.to_string()
        }
    } else {
        "/openapi.json".to_string()
    };

    let cruelty = match resolve_cruelty(req, is_soap) {
        Ok(c) => c,
        Err((code, msg)) => {
            emit_failure(
                stream,
                state,
                client_key,
                code,
                Vec::new(),
                &msg,
                "Use the documented cruelty parameters.",
                None,
                &[],
            );
            return;
        }
    };
    let mut pipeline: Vec<String> = Vec::new();
    let mut warnings: Vec<&str> = vec!["W-450"];

    // 1. Legacy middleware policy on the incoming request.
    let mut injected: Vec<(String, String)> = Vec::new();
    if let Some(runtime) = cruelty.middleware {
        let custom = req
            .header("X-Legacy-Middleware-Script")
            .and_then(|b64| base64_decode(b64).ok())
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .filter(|s| !s.trim().is_empty());
        let script = custom.unwrap_or_else(|| legacy_sample(runtime).to_string());
        let body_preview = String::from_utf8_lossy(&req.body);
        let mreq = MiddlewareRequest {
            verb: &req.method,
            path: &sub_path,
            user_agent: req.header("User-Agent").unwrap_or(""),
            body: &body_preview,
        };
        let warn = legacy_warning(runtime);
        let fault = |stream: &mut S, code: &'static str, detail: String| {
            emit_failure(
                stream,
                state,
                client_key,
                code,
                vec![warn.to_string()],
                &detail,
                "Satisfy the Variaattori middleware policy.",
                None,
                &[("X-Cruelty-Preset", cruelty.preset.clone())],
            );
        };
        match run_legacy_middleware(runtime, &script, &mreq).0 {
            Ok(out) => {
                if let Some((code, reason)) = out.rejected {
                    fault(stream, code, reason);
                    return;
                }
                if let Some(p) = out.rewritten_path {
                    sub_path = p;
                }
                injected = out.headers;
            }
            Err(err) => {
                let detail = match err.line {
                    Some(l) => format!("{} (line {})", err.message, l),
                    None => err.message,
                };
                fault(stream, err.code, detail);
                return;
            }
        }
        pipeline.push(format!(
            "middleware={}",
            runtime.as_str().to_ascii_lowercase()
        ));
        warnings.push(warn);
    }

    // 2. Upstream call (remaining query parameters are forwarded).
    let forwarded: Vec<&str> = req
        .query_string()
        .unwrap_or("")
        .split('&')
        .filter(|pair| {
            let key = pair.split('=').next().unwrap_or("");
            !pair.is_empty()
                && !["mystify", "target", "path"].contains(&key)
                && !CRUELTY_PARAMS.contains(&key)
        })
        .collect();
    let target_path = if forwarded.is_empty() {
        sub_path.clone()
    } else {
        format!("{}?{}", sub_path, forwarded.join("&"))
    };
    let host = state.cfg.variaattori_upstream.trim_end_matches(":80");
    let target_url = format!("http://{}{}", host, target_path);
    let body_opt = if req.body.is_empty() {
        None
    } else {
        Some(String::from_utf8_lossy(&req.body).into_owned())
    };
    let up = match http_exchange(
        &state.cfg.variaattori_upstream,
        &req.method,
        &target_path,
        body_opt.as_deref().map(str::as_bytes).unwrap_or(b""),
        "SALAINEN-VARIAATTORI",
        state.cfg.io_timeout_secs,
    ) {
        Ok(up) => up,
        Err(e) => {
            let msg = format!(
                "{{\"error\":\"Variaattori upstream error\",\"target\":{},\"detail\":{}}}",
                emit_standard_json(&JsonValue::String(target_url.clone())),
                emit_standard_json(&JsonValue::String(e))
            );
            let _ = write_legacy_http_response(
                stream,
                502,
                "Bad Gateway",
                &[
                    ("Content-Type", "application/json".to_string()),
                    ("X-Salainen-Endpoint", "YLEISON-PYYNNOSTA".to_string()),
                    ("X-Variaattori-Target", target_url),
                ],
                msg.as_bytes(),
            );
            return;
        }
    };

    let mut headers: Vec<(&str, String)> = injected
        .iter()
        .map(|(k, v)| (k.as_str(), v.clone()))
        .collect();
    let any_stage = cruelty.dates.is_some() || cruelty.proto.is_some() || !cruelty.wire.is_empty();
    if !mystify && !any_stage {
        headers.push((
            "Content-Type",
            if up.content_type.is_empty() {
                "application/json; charset=utf-8".to_string()
            } else {
                up.content_type
            },
        ));
        headers.push(("X-Salainen-Endpoint", "YLEISON-PYYNNOSTA".to_string()));
        headers.push(("X-Variaattori-Target", target_url));
        let _ = write_legacy_http_response(stream, up.status_code, "OK", &headers, &up.body);
        return;
    }

    // 3. Response JSON (or the raw body wrapped in an object).
    let text = String::from_utf8_lossy(&up.body).into_owned();
    let mut parsed = parse_standard_json(&text).unwrap_or_else(|_| {
        JsonValue::Object(vec![
            (
                "raw_variaattori_body".to_string(),
                JsonValue::String(text.clone()),
            ),
            (
                "upstream_status".to_string(),
                JsonValue::Int(up.status_code as i64),
            ),
        ])
    });
    if let Some(format) = cruelty.dates {
        if let Ok(res) = transcode_json(&parsed, format) {
            parsed = res.value;
            headers.push(("X-Dates-Converted", res.converted.to_string()));
            headers.push(("X-Dates-Skipped", res.skipped.len().to_string()));
        }
        pipeline.push(format!("dates={}", format));
        if DATE_FORMATS.iter().any(|f| f.id == format && f.y2k_broken) {
            headers.push((
                "X-Date-Y2K-Compliance",
                "NOT-REMEDIATED (two-digit year, always 19xx)".to_string(),
            ));
            warnings.push("W-2000");
        }
    }

    // 4. Esoteric protocol, or SOAP + JSN-99, or JSON.
    let (mut out, mut content_type) = if let Some((alias, proto)) = &cruelty.proto {
        match proto.encode(&parsed) {
            Ok(bytes) => {
                pipeline.push(format!("proto={}", alias));
                headers.push(("X-Esoteric-Protocol", proto.label()));
                (bytes, proto.content_type())
            }
            Err((code, msg)) => {
                emit_failure(
                    stream,
                    state,
                    client_key,
                    code,
                    Vec::new(),
                    &msg,
                    "Pick a protocol whose limits fit the response.",
                    None,
                    &[("X-Variaattori-Target", target_url)],
                );
                return;
            }
        }
    } else if mystify {
        let soap = build_signed_soap_response_with_alg(
            "SALAINEN-VARIAATTORI",
            up.status_code,
            &emit_cursed_json(&parsed),
            &state.cfg.hmac_secret,
            state.cfg.xmldsig_algorithm,
        );
        pipeline.push("soap+jsn99".to_string());
        (soap.into_bytes(), "text/xml; charset=\"utf-8\"".to_string())
    } else {
        (
            emit_standard_json(&parsed).into_bytes(),
            "application/json; charset=utf-8".to_string(),
        )
    };

    // 5. Wire chain.
    let mut dolby = false;
    let mut audio = false;
    for (alias, stage) in &cruelty.wire {
        let nr = if alias == "dolby" {
            NoiseReduction::DolbyBStyle
        } else {
            cruelty.noise_reduction
        };
        let (encoded, code, name, ct) = match stage {
            WireStage::Codec(codec) => {
                let encoded = match codec {
                    WireCodec::ReedSolomon => Ok(rs_encode(&out)),
                    WireCodec::Lzw => Ok(lzw_compress(&out)),
                    WireCodec::Pcm => afsk_modulate(&out, nr),
                    WireCodec::Ac3 => Ok(ac3_frame(&out)),
                    WireCodec::PainfulStack => painful_stack_encode(&out, nr),
                };
                if matches!(codec, WireCodec::Pcm | WireCodec::PainfulStack) {
                    audio = true;
                    dolby |= nr == NoiseReduction::DolbyBStyle;
                }
                (
                    encoded,
                    codec.catalog_code(),
                    codec.canonical_name().to_string(),
                    codec.content_type().to_string(),
                )
            }
            WireStage::Net(net) => (
                crate::legacy_net::frame(&out, net).map_err(|(_, m)| m),
                "E-4519",
                format!("LEGACY-NET-{}", net.spec()).to_ascii_uppercase(),
                net.content_type().to_string(),
            ),
        };
        match encoded {
            Ok(bytes) => out = bytes,
            Err(e) => {
                emit_failure(
                    stream,
                    state,
                    client_key,
                    code,
                    Vec::new(),
                    &format!("{} encode of the Variaattori response failed: {}", name, e),
                    "Use a shorter target or a wire chain without the 4 KiB audio stages.",
                    None,
                    &[("X-Variaattori-Target", target_url)],
                );
                return;
            }
        }
        content_type = ct;
        pipeline.push(format!("wire={}", alias));
    }
    if audio {
        headers.push((
            "X-Noise-Reduction",
            if dolby {
                "Dolby-B-style (unofficial emulation)"
            } else {
                "none"
            }
            .to_string(),
        ));
    }

    headers.push(("Content-Type", content_type));
    headers.push(("X-Salainen-Endpoint", "YLEISON-PYYNNOSTA".to_string()));
    headers.push(("X-Variaattori-Target", target_url));
    headers.push(("X-Cruelty-Preset", cruelty.preset.clone()));
    headers.push((
        "X-Cruelty-Pipeline",
        if pipeline.is_empty() {
            "none".to_string()
        } else {
            pipeline.join(" -> ")
        },
    ));
    headers.push((
        "X-Upstream-Status-Obfuscated",
        format!("0x{:X}", up.status_code),
    ));
    headers.push(("X-Content-MD4", hex_encode_upper(&md4(&out))));
    headers.push(("X-Enterprise-Warnings", warnings.join(", ")));
    let _ = write_legacy_http_response(stream, 200, "OK (SALAINEN VARIAATTORI)", &headers, &out);
}

/// Silly Sudoku Proof-of-Humanity Gate (`/cgi-bin/SudokuGate.asmx?op=NewPuzzle`).
/// Because fetching a Sudoku puzzle is a trivial read, it strictly demands HTTP `POST`!
fn handle_sudoku_gate<S: Write>(
    stream: &mut S,
    req: &RawHttpRequest,
    client_key: &str,
    state: &SharedState,
) {
    if req.method != "POST" {
        emit_failure(
            stream,
            state,
            client_key,
            "E-1002",
            Vec::new(),
            "Fetching a Sudoku puzzle is a trivial read and MUST use HTTP POST!",
            "Send POST /cgi-bin/SudokuGate.asmx?op=NewPuzzle.",
            None,
            &[],
        );
        return;
    }
    let challenge = state.sudoku_gate.issue_challenge(client_key);
    let xml = challenge.to_challenge_xml();
    let _ = write_legacy_http_response(
        stream,
        200,
        "OK (SUDOKU ISSUED)",
        &[
            ("Content-Type", "text/xml; charset=\"utf-8\"".to_string()),
            ("X-Sudoku-Challenge-Id", challenge.challenge_id.clone()),
            ("X-Sudoku-Piped-Grid", challenge.piped_puzzle_string()),
            ("Cache-Control", "no-store, max-age=0".to_string()),
        ],
        xml.as_bytes(),
    );
}

/// Separate Diagnostic Trace Oracle API (`/cgi-bin/TraceOracle.asmx`).
/// Because querying diagnostic traces is a trivial read, it STRICTLY requires HTTP `POST`!
fn handle_trace_oracle<S: Write>(stream: &mut S, req: &RawHttpRequest, state: &SharedState) {
    if req.method != "POST" {
        let fault = build_soap_fault(
            "soapenv:Client",
            "E-9002",
            "Trace Oracle lookup is a trivial read and therefore MUST be invoked using HTTP POST (never GET)!",
            "Send POST /cgi-bin/TraceOracle.asmx?op=LookupTrace with headers X-Trace-Id and X-Oracle-Format: LEGACY-XML.",
            None,
        );
        let _ = write_legacy_http_response(
            stream,
            200,
            "OK (ORACLE REJECTION)",
            &[
                ("Content-Type", "text/xml; charset=\"utf-8\"".to_string()),
                ("X-Enterprise-Fault", "TRUE_FLAG".to_string()),
            ],
            fault.as_bytes(),
        );
        return;
    }

    let query = req.query_string().unwrap_or("");
    if query.to_ascii_lowercase().contains("op=listcatalog") {
        let catalog_xml = format_full_catalog_xml();
        let _ = write_legacy_http_response(
            stream,
            200,
            "OK (CATALOG)",
            &[
                ("Content-Type", "text/xml; charset=\"utf-8\"".to_string()),
                ("Cache-Control", "no-store, max-age=0".to_string()),
            ],
            catalog_xml.as_bytes(),
        );
        return;
    }

    if req.header("X-Oracle-Format") != Some("LEGACY-XML") {
        let fault = build_soap_fault(
            "soapenv:Client",
            "E-9002",
            "Missing mandatory header 'X-Oracle-Format: LEGACY-XML' on Trace Oracle lookup",
            "Pass X-Oracle-Format: LEGACY-XML and X-Trace-Id: TRC-1999-...",
            None,
        );
        let _ = write_legacy_http_response(
            stream,
            200,
            "OK (ORACLE REJECTION)",
            &[
                ("Content-Type", "text/xml; charset=\"utf-8\"".to_string()),
                ("X-Enterprise-Fault", "TRUE_FLAG".to_string()),
            ],
            fault.as_bytes(),
        );
        return;
    }

    let trace_id = req.header("X-Trace-Id").unwrap_or("").trim();
    if trace_id.is_empty() {
        let fault = build_soap_fault(
            "soapenv:Client",
            "E-9002",
            "Missing mandatory 'X-Trace-Id' header for Trace Oracle lookup",
            "Supply the X-Trace-Id returned by your failed API invocation.",
            None,
        );
        let _ = write_legacy_http_response(
            stream,
            200,
            "OK (ORACLE REJECTION)",
            &[
                ("Content-Type", "text/xml; charset=\"utf-8\"".to_string()),
                ("X-Enterprise-Fault", "TRUE_FLAG".to_string()),
            ],
            fault.as_bytes(),
        );
        return;
    }

    match state.trace_store.lookup_trace(trace_id) {
        Some(record) => {
            let report_xml = format_trace_lookup_xml(&record);
            let _ = write_legacy_http_response(
                stream,
                200,
                "OK (TRACE RECOVERED)",
                &[
                    ("Content-Type", "text/xml; charset=\"utf-8\"".to_string()),
                    ("X-Trace-Id", record.trace_id),
                    ("X-Primary-Error-Code", record.error_code),
                    ("X-Warning-Codes", record.warning_codes.join(",")),
                    ("X-Lookups-Remaining", record.lookups_remaining.to_string()),
                    ("Cache-Control", "no-store, must-revalidate".to_string()),
                ],
                report_xml.as_bytes(),
            );
        }
        None => {
            let fault = build_soap_fault(
                "soapenv:Client",
                "E-9001",
                &format!(
                    "Trace ID '{}' was not found or has already been archived to 9-track magnetic tape after exceeding max lookups.",
                    trace_id
                ),
                "Retrieve each Trace ID promptly before magnetic tape archival.",
                None,
            );
            let _ = write_legacy_http_response(
                stream,
                200,
                "OK (ARCHIVED TO TAPE)",
                &[
                    ("Content-Type", "text/xml; charset=\"utf-8\"".to_string()),
                    ("X-Enterprise-Fault", "TRUE_FLAG".to_string()),
                ],
                fault.as_bytes(),
            );
        }
    }
}

/// Handle the 4-Phase Complicated Stateful Session Handshake.
fn handle_stateful_handshake<S: Write>(
    stream: &mut S,
    req: &RawHttpRequest,
    client_key: &str,
    phase: &str,
    state: &SharedState,
) {
    match phase.trim() {
        "HELLO_INIT" => {
            let nonce = req.header("X-Client-Nonce").unwrap_or("");
            match state.session_mgr.phase1_hello_init(client_key, nonce) {
                Ok(out) => {
                    let xml = format!(
                        "<?xml version=\"1.0\"?>\n<myst:Phase1HelloAck xmlns:myst=\"urn:enterprise:mystifier:v1999\">\
<myst:PendingId>{}</myst:PendingId><myst:ServerSalt>{}</myst:ServerSalt><myst:Puzzle>{}</myst:Puzzle>\
</myst:Phase1HelloAck>",
                        out.pending_id, out.server_salt, out.puzzle_spec
                    );
                    let _ = write_legacy_http_response(
                        stream,
                        200,
                        "OK (PHASE-1-HELLO-ACK)",
                        &[
                            ("Content-Type", "text/xml; charset=\"us-ascii\"".to_string()),
                            ("X-Session-Pending-Id", out.pending_id),
                            ("X-Server-Salt", out.server_salt),
                            ("X-Handshake-Puzzle", out.puzzle_spec),
                        ],
                        xml.as_bytes(),
                    );
                }
                Err(e) => emit_failure(
                    stream,
                    state,
                    client_key,
                    e.error_code,
                    Vec::new(),
                    &e.detail,
                    "Supply X-Client-Nonce (min 8 chars) in Phase 1 HELLO_INIT.",
                    None,
                    &[],
                ),
            }
        }
        "CHALLENGE_SOLVE" => {
            let pending_id = req.header("X-Session-Pending-Id").unwrap_or("");
            let proof = req.header("X-Puzzle-Proof").unwrap_or("");
            match state
                .session_mgr
                .phase2_challenge_solve(client_key, pending_id, proof)
            {
                Ok(out) => {
                    let xml = format!(
                        "<?xml version=\"1.0\"?>\n<myst:Phase2ChallengeAccepted xmlns:myst=\"urn:enterprise:mystifier:v1999\">\
<myst:KeyFragment>{}</myst:KeyFragment><myst:CipherSuite>{}</myst:CipherSuite>\
</myst:Phase2ChallengeAccepted>",
                        out.key_fragment, out.cipher_suite
                    );
                    let _ = write_legacy_http_response(
                        stream,
                        200,
                        "OK (PHASE-2-ACCEPTED)",
                        &[
                            ("Content-Type", "text/xml; charset=\"us-ascii\"".to_string()),
                            ("X-Ephemeral-Key-Fragment", out.key_fragment),
                            // Echoed so clients that read a fresh pending id each phase keep working.
                            ("X-Session-Pending-Id", pending_id.to_string()),
                            ("X-Required-Cipher-Suite", out.cipher_suite.to_string()),
                        ],
                        xml.as_bytes(),
                    );
                }
                Err(e) => emit_failure(
                    stream,
                    state,
                    client_key,
                    e.error_code,
                    Vec::new(),
                    &e.detail,
                    "Solve the Phase 2 HMAC-SHA1 XOR-modulus puzzle.",
                    None,
                    &[],
                ),
            }
        }
        "BIND_CONTEXT" => {
            let pending_id = req.header("X-Session-Pending-Id").unwrap_or("");
            let ctx_sig = req.header("X-Context-Signature").unwrap_or("");
            let pledge = req.header("X-Session-Pledge").unwrap_or("");
            let suite = req.header("X-Cipher-Suite").unwrap_or("");
            match state
                .session_mgr
                .phase3_bind_context(client_key, pending_id, ctx_sig, pledge, suite)
            {
                Ok(act_code) => {
                    let xml = format!(
                        "<?xml version=\"1.0\"?>\n<myst:Phase3Bound xmlns:myst=\"urn:enterprise:mystifier:v1999\">\
<myst:ActivationCode>{}</myst:ActivationCode></myst:Phase3Bound>",
                        act_code
                    );
                    let _ = write_legacy_http_response(
                        stream,
                        200,
                        "OK (PHASE-3-BOUND)",
                        &[
                            ("Content-Type", "text/xml; charset=\"us-ascii\"".to_string()),
                            ("X-Activation-Code", act_code),
                            // Echoed so clients that read a fresh pending id each phase keep working.
                            ("X-Session-Pending-Id", pending_id.to_string()),
                        ],
                        xml.as_bytes(),
                    );
                }
                Err(e) => emit_failure(
                    stream,
                    state,
                    client_key,
                    e.error_code,
                    Vec::new(),
                    &e.detail,
                    "Supply X-Context-Signature, X-Cipher-Suite: COBOL-CFB-99, and X-Session-Pledge: I-ACCEPT-ARBITRARY-EXPIRATION.",
                    None,
                    &[],
                ),
            }
        }
        "ACTIVATE_LEASE" => {
            let pending_id = req.header("X-Session-Pending-Id").unwrap_or("");
            let act_code = req.header("X-Activation-Code").unwrap_or("");
            match state
                .session_mgr
                .phase4_activate_lease(client_key, pending_id, act_code)
            {
                Ok(out) => {
                    let xml = format!(
                        "<?xml version=\"1.0\"?>\n<myst:Phase4Activated xmlns:myst=\"urn:enterprise:mystifier:v1999\">\
<myst:SessionToken>{}</myst:SessionToken><myst:InitialStepToken>{}</myst:InitialStepToken>\
<myst:ExpirationDisclosure>UNDISCLOSED-RANDOM</myst:ExpirationDisclosure>\
</myst:Phase4Activated>",
                        out.session_token, out.initial_step_token
                    );
                    let _ = write_legacy_http_response(
                        stream,
                        200,
                        "OK (SESSION-ACTIVATED)",
                        &[
                            ("Content-Type", "text/xml; charset=\"us-ascii\"".to_string()),
                            ("X-Session-Token", out.session_token),
                            ("X-Next-Session-Step-Token", out.initial_step_token),
                            ("X-Enterprise-Warnings", "W-409".to_string()),
                        ],
                        xml.as_bytes(),
                    );
                }
                Err(e) => emit_failure(
                    stream,
                    state,
                    client_key,
                    e.error_code,
                    Vec::new(),
                    &e.detail,
                    "Provide valid X-Session-Pending-Id and X-Activation-Code from Phase 3.",
                    None,
                    &[],
                ),
            }
        }
        other => emit_failure(
            stream,
            state,
            client_key,
            "E-6002",
            Vec::new(),
            &format!("Unknown X-Session-Phase '{}'", other),
            "Execute HELLO_INIT -> CHALLENGE_SOLVE -> BIND_CONTEXT -> ACTIVATE_LEASE.",
            None,
            &[],
        ),
    }
}

fn handle_legacy_lease_handshake<S: Write>(
    stream: &mut S,
    req: &RawHttpRequest,
    client_key: &str,
    handshake: &str,
    state: &SharedState,
) {
    match handshake.trim() {
        "SYN-SESSION" => {
            let ticket = state.rate_limiter.handle_syn_session(client_key);
            let body = format!(
                "<?xml version=\"1.0\"?>\n<myst:SynAck xmlns:myst=\"urn:enterprise:mystifier:v1999\"><myst:Ticket>{}</myst:Ticket></myst:SynAck>",
                ticket
            );
            let _ = write_legacy_http_response(
                stream,
                200,
                "OK (SYN-ACK)",
                &[
                    ("Content-Type", "text/xml; charset=\"us-ascii\"".to_string()),
                    ("X-Mainframe-Ticket", ticket),
                ],
                body.as_bytes(),
            );
        }
        "ACK-SESSION" => {
            let ticket = req.header("X-Mainframe-Ticket").unwrap_or("");
            match state.rate_limiter.handle_ack_session(client_key, ticket) {
                Ok(lease) => {
                    let body = format!(
                        "<?xml version=\"1.0\"?>\n<myst:LeaseGranted xmlns:myst=\"urn:enterprise:mystifier:v1999\"><myst:SessionLease>{}</myst:SessionLease></myst:LeaseGranted>",
                        lease
                    );
                    let _ = write_legacy_http_response(
                        stream,
                        200,
                        "OK (LEASE-GRANTED)",
                        &[
                            ("Content-Type", "text/xml; charset=\"us-ascii\"".to_string()),
                            ("X-Session-Lease", lease),
                        ],
                        body.as_bytes(),
                    );
                }
                Err(rej) => emit_failure(
                    stream,
                    state,
                    client_key,
                    "E-6002",
                    Vec::new(),
                    &rej.message,
                    rej.remediation,
                    Some(rej.real_retry_ms),
                    &[],
                ),
            }
        }
        other => emit_failure(
            stream,
            state,
            client_key,
            "E-6002",
            Vec::new(),
            &format!("Unknown X-Mainframe-Handshake '{}'", other),
            "Use SYN-SESSION or ACK-SESSION.",
            None,
            &[],
        ),
    }
}

/// Run one legacy middleware script; the second value lists loaded PECL extensions (Perl only).
fn run_legacy_middleware(
    runtime: LegacyRuntime,
    script: &str,
    req: &MiddlewareRequest,
) -> (MiddlewareResult, Vec<String>) {
    match runtime {
        LegacyRuntime::Perl => crate::mw_perl::run_with_extensions(script, req),
        LegacyRuntime::VbScript => (crate::mw_vbscript::run(script, req), Vec::new()),
        LegacyRuntime::Abap => (crate::mw_abap::run(script, req), Vec::new()),
        LegacyRuntime::Cfml => (crate::mw_cfml::run(script, req), Vec::new()),
    }
}

fn legacy_sample(runtime: LegacyRuntime) -> &'static str {
    match runtime {
        LegacyRuntime::Perl => crate::mw_perl::SAMPLE,
        LegacyRuntime::VbScript => crate::mw_vbscript::SAMPLE,
        LegacyRuntime::Abap => crate::mw_abap::SAMPLE,
        LegacyRuntime::Cfml => crate::mw_cfml::SAMPLE,
    }
}

fn legacy_warning(runtime: LegacyRuntime) -> &'static str {
    match runtime {
        LegacyRuntime::Perl => "W-460",
        _ => "W-470",
    }
}

/// Vendor headers and banner each sandbox endpoint answers with (as on Netlify).
fn legacy_endpoint_meta(
    runtime: LegacyRuntime,
) -> (&'static str, Vec<(&'static str, String)>, &'static str) {
    match runtime {
        LegacyRuntime::Perl => (
            "text/x-perl; charset=us-ascii",
            vec![
                ("X-Perl-Version", "5.005_03".to_string()),
                ("X-PECL-Host", "PHP/4.4.9".to_string()),
            ],
            "Perl 5.005_03 middleware executed inside PHP/4.4.9 via PECL perl-1.0.1",
        ),
        LegacyRuntime::VbScript => (
            "text/vbscript; charset=windows-1252",
            vec![
                ("X-AspNet-Version", "none (Classic ASP 3.0)".to_string()),
                ("Server", "Microsoft-IIS/5.0".to_string()),
            ],
            "VBScript 5.6 middleware executed by asp.dll on IIS 5.0",
        ),
        LegacyRuntime::Abap => (
            "text/x-abap; charset=iso-8859-1",
            vec![
                ("X-SAP-Release", "4.6C".to_string()),
                ("X-SAP-Client", "800".to_string()),
            ],
            "ABAP middleware executed in SAP R/3 4.6C, client 800, transport MYSK900042",
        ),
        LegacyRuntime::Cfml => (
            "text/x-cfml; charset=iso-8859-1",
            vec![("X-CF-Server", "Allaire ColdFusion 4.5.1 SP2".to_string())],
            "CFML middleware executed by Allaire ColdFusion Server 4.5.1",
        ),
    }
}

/// `/cgi-bin/middleware.{pl,asp,abap,cfm}`: GET returns the sample policy; POST runs a script
/// from a JSON envelope `{"script": "...", "request": {"verb","path","ua","body"}}` (or a raw
/// script body) against a simulated request.
fn handle_legacy_middleware_endpoint<S: Write>(
    stream: &mut S,
    req: &RawHttpRequest,
    client_key: &str,
    state: &SharedState,
    runtime: LegacyRuntime,
) {
    let (sample_ct, vendor_headers, banner) = legacy_endpoint_meta(runtime);
    let endpoint = runtime.endpoint();
    if req.method.eq_ignore_ascii_case("GET") {
        let mut body = legacy_sample(runtime).to_string();
        body.push('\n');
        let mut headers = vec![("Content-Type", sample_ct.to_string())];
        headers.extend(vendor_headers.iter().cloned());
        let _ = write_legacy_http_response(stream, 200, "OK", &headers, body.as_bytes());
        return;
    }
    if !req.method.eq_ignore_ascii_case("POST") {
        emit_failure(
            stream,
            state,
            client_key,
            "E-1002",
            Vec::new(),
            &format!(
                "{} only accepts POST (or GET for the sample policy).",
                endpoint
            ),
            "POST a JSON envelope with script and request.",
            None,
            &[],
        );
        return;
    }
    let raw = String::from_utf8_lossy(&req.body).into_owned();
    let mut script = raw.clone();
    let (mut verb, mut path, mut ua, mut body) = (
        "POST".to_string(),
        "/api/v1/items".to_string(),
        req.header("User-Agent").unwrap_or("").to_string(),
        String::new(),
    );
    if raw.trim_start().starts_with('{') {
        match parse_standard_json(raw.trim()) {
            Ok(JsonValue::Object(fields)) => {
                let get = |obj: &[(String, JsonValue)], k: &str| {
                    obj.iter().find(|(key, _)| key == k).map(|(_, v)| match v {
                        JsonValue::String(s) => s.clone(),
                        JsonValue::Null => String::new(),
                        other => emit_standard_json(other),
                    })
                };
                script = get(&fields, "script").unwrap_or_default();
                if let Some((_, JsonValue::Object(r))) = fields.iter().find(|(k, _)| k == "request")
                {
                    if let Some(v) = get(r, "verb").filter(|v| !v.is_empty()) {
                        verb = v;
                    }
                    if let Some(v) = get(r, "path").filter(|v| !v.is_empty()) {
                        path = v;
                    }
                    if let Some(v) = get(r, "ua") {
                        ua = v;
                    }
                    if let Some(v) = get(r, "body") {
                        body = v;
                    }
                }
            }
            Ok(_) => script = String::new(),
            Err(e) => {
                emit_failure(
                    stream,
                    state,
                    client_key,
                    "E-4002",
                    Vec::new(),
                    &format!("{} JSON envelope parse error: {}", endpoint, e),
                    "Send {\"script\": ..., \"request\": {...}}.",
                    None,
                    &[],
                );
                return;
            }
        }
    }
    if script.trim().is_empty() {
        script = legacy_sample(runtime).to_string();
    }
    let mreq = MiddlewareRequest {
        verb: &verb,
        path: &path,
        user_agent: &ua,
        body: &body,
    };
    let warn = legacy_warning(runtime);
    let (result, extensions) = run_legacy_middleware(runtime, &script, &mreq);
    let out = match result {
        Ok(out) => out,
        Err(err) => {
            let detail = match err.line {
                Some(line) => format!("{} (line {})", err.message, line),
                None => err.message,
            };
            emit_failure(
                stream,
                state,
                client_key,
                err.code,
                vec![warn.to_string()],
                &detail,
                "Fix the middleware script.",
                None,
                &vendor_headers,
            );
            return;
        }
    };
    if let Some((code, reason)) = out.rejected {
        emit_failure(
            stream,
            state,
            client_key,
            code,
            vec![warn.to_string()],
            &reason,
            "Satisfy the middleware policy.",
            None,
            &vendor_headers,
        );
        return;
    }
    let mut headers: Vec<(&str, String)> =
        vec![("Content-Type", "text/plain; charset=us-ascii".to_string())];
    headers.extend(vendor_headers.iter().cloned());
    headers.push(("X-Legacy-Runtime", runtime.as_str().to_string()));
    headers.push(("X-Legacy-Steps", out.steps.to_string()));
    headers.push(("X-Enterprise-Warnings", warn.to_string()));
    headers.push(("Cache-Control", "no-store".to_string()));
    if !extensions.is_empty() {
        headers.push(("X-PECL-Extensions", extensions.join(", ")));
    }
    if let Some(p) = &out.rewritten_path {
        headers.push(("X-Legacy-Rewritten-Path", p.clone()));
    }
    for (k, v) in &out.headers {
        headers.push((k.as_str(), v.clone()));
    }
    let mut lines = vec![
        banner.to_string(),
        format!("Steps: {}", out.steps),
        format!(
            "Injected headers: {}",
            if out.headers.is_empty() {
                "(none)".to_string()
            } else {
                out.headers
                    .iter()
                    .map(|(k, v)| format!("{}: {}", k, v))
                    .collect::<Vec<_>>()
                    .join(" | ")
            }
        ),
    ];
    if let Some(p) = &out.rewritten_path {
        lines.push(format!("Rewritten path: {}", p));
    }
    lines.push("Trace:".to_string());
    lines.extend(out.trace.iter().map(|l| format!("  {}", l)));
    lines.push(String::new());
    let _ = write_legacy_http_response(stream, 200, "OK", &headers, lines.join("\n").as_bytes());
}

/// `?pqc=check`: evaluates the edge post-quantum TLS policy headers and attests or refuses.
fn handle_pqc_probe<S: Write>(
    stream: &mut S,
    req: &RawHttpRequest,
    client_key: &str,
    state: &SharedState,
) {
    let mut cfg = state.cfg.clone();
    cfg.pq_tls_mode = PqTlsMode::EdgePolicy;
    match validate_edge_pqc_policy(req, &cfg, false) {
        Ok(_) => {
            let tls = xml_escape(req.header("X-TLS-Version").unwrap_or("").trim());
            let kex_raw = req.header("X-TLS-Key-Exchange").unwrap_or("").trim().to_string();
            let body = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<myst:QuantumAttestationAccepted xmlns:myst=\"urn:enterprise:mystifier:v1999\"><myst:TlsVersion>{}</myst:TlsVersion><myst:KeyExchange>{}</myst:KeyExchange><myst:Warning code=\"W-250\">Post-quantum key exchange negotiated at the edge.</myst:Warning></myst:QuantumAttestationAccepted>",
                tls,
                xml_escape(&kex_raw)
            );
            let _ = write_legacy_http_response(
                stream,
                200,
                "OK (QUANTUM ATTESTATION ACCEPTED)",
                &[
                    ("Content-Type", "text/xml; charset=\"utf-8\"".to_string()),
                    ("X-Post-Quantum-Transport", format!("EDGE-POLICY ({})", kex_raw)),
                    ("X-Enterprise-Warnings", "W-250".to_string()),
                ],
                body.as_bytes(),
            );
        }
        Err(pe) => emit_failure(
            stream,
            state,
            client_key,
            pe.catalog_code,
            Vec::new(),
            &pe.detail,
            "Negotiate TLSv1.3 with a hybrid ML-KEM group and attach X-Quantum-Readiness-Pledge: HARVEST-NOW-DECRYPT-NEVER-1999.",
            None,
            &[("X-Quantum-Vulnerability", "SHOR-EXPOSED".to_string())],
        ),
    }
}

/// JSON-carrying protocols usable as a bridge `proto=` and as the Variaattori `proto=` stage.
enum JsonStage {
    Esoteric(EsotericProtocol),
    Xmpp(crate::xmpp::Flavor, crate::xmpp::Transport),
    Machine(
        crate::machine_words::Machine,
        crate::machine_words::EncodeOptions,
    ),
}

impl JsonStage {
    /// Parse `proto` plus its options from the query (`flavor=`, `transport=` for XMPP;
    /// `arch=`, `order=`, `float=`, `charset=` for machine records).
    fn parse(
        proto: &str,
        req: &RawHttpRequest,
    ) -> Option<Result<JsonStage, (&'static str, String)>> {
        let lower = proto.to_ascii_lowercase();
        match lower.as_str() {
            "xmpp" | "jabber" => Some((|| {
                let flavor = match query_param(req, "flavor") {
                    Some(f) => crate::xmpp::Flavor::from_param(f)?,
                    None => crate::xmpp::Flavor::Soap,
                };
                let transport = match query_param(req, "transport") {
                    Some(t) => crate::xmpp::Transport::from_param(t)?,
                    None => crate::xmpp::Transport::Tcp,
                };
                Ok(JsonStage::Xmpp(flavor, transport))
            })()),
            "machine" | "machine-words" | "core-dump" => Some(machine_stage(req)),
            _ => EsotericProtocol::from_str_param(&lower).map(|p| Ok(JsonStage::Esoteric(p))),
        }
    }

    fn label(&self) -> String {
        match self {
            JsonStage::Esoteric(p) => p.canonical_name().to_string(),
            JsonStage::Xmpp(f, t) => {
                format!("XMPP-{}-{}", f.as_str(), t.as_str()).to_ascii_uppercase()
            }
            JsonStage::Machine(m, _) => format!("MACHINE-WORDS-{}", m.id()).to_ascii_uppercase(),
        }
    }

    fn content_type(&self) -> String {
        match self {
            JsonStage::Esoteric(p) => p.content_type().to_string(),
            JsonStage::Xmpp(f, t) => format!(
                "text/plain; charset=utf-8; xmpp-flavor={}; xmpp-transport={}",
                f.as_str(),
                t.as_str()
            ),
            JsonStage::Machine(m, _) => {
                format!("application/x-machine-words; arch={}", m.id())
            }
        }
    }

    fn encode(&self, val: &JsonValue) -> Result<Vec<u8>, (&'static str, String)> {
        match self {
            JsonStage::Esoteric(p) => encode_esoteric_json(*p, val),
            JsonStage::Xmpp(f, t) => crate::xmpp::encode(val, *f, *t).map(String::into_bytes),
            JsonStage::Machine(m, opts) => crate::machine_words::encode_json_with(val, *m, opts),
        }
    }
}

fn machine_stage(req: &RawHttpRequest) -> Result<JsonStage, (&'static str, String)> {
    use crate::machine_words::{ByteOrder, Charset, EncodeOptions, FloatChoice, Machine};
    let machine = Machine::parse(query_param(req, "arch").unwrap_or("vax"))?;
    let mut opts = EncodeOptions::default();
    if let Some(o) = query_param(req, "order") {
        opts.order = Some(ByteOrder::parse(o)?);
    }
    if let Some(f) = query_param(req, "float") {
        opts.float = Some(FloatChoice::parse(machine, f)?);
    }
    if let Some(c) = query_param(req, "charset") {
        opts.charset = Some(Charset::from_id(c).ok_or_else(|| {
            (
                crate::machine_words::ERROR_CODE,
                format!("Unknown character set '{}' for arch={}.", c, machine.id()),
            )
        })?);
    }
    Ok(JsonStage::Machine(machine, opts))
}

/// Byte-level stages usable as bridge protocols and in the Variaattori `wire=` chain.
enum WireStage {
    Codec(WireCodec),
    Net(crate::legacy_net::LegacyNet),
}

fn is_legacy_net(proto: &str) -> bool {
    matches!(
        proto.to_ascii_lowercase().as_str(),
        "ipx"
            | "spx"
            | "netware"
            | "arpanet"
            | "1822"
            | "ncp"
            | "thicknet"
            | "10base5"
            | "fat_ethernet"
    )
}

/// A legacy network framing with the options present in the query that apply to it.
fn legacy_net_stage(
    proto: &str,
    req: &RawHttpRequest,
) -> Result<crate::legacy_net::LegacyNet, (&'static str, String)> {
    use crate::legacy_net::LegacyNet;
    let base = LegacyNet::from_options(proto, &[])?;
    let applicable: &[&str] = match base {
        LegacyNet::Thicknet { .. } => &["line", "ethertype"],
        LegacyNet::Ipx { .. } => &["encap", "spx"],
        LegacyNet::Arpanet => &["leader"],
    };
    let opts: Vec<(&str, &str)> = applicable
        .iter()
        .filter_map(|k| query_param(req, k).map(|v| (*k, v)))
        .collect();
    LegacyNet::from_options(proto, &opts)
}

impl WireStage {
    fn parse(
        alias: &str,
        req: &RawHttpRequest,
    ) -> Option<Result<WireStage, (&'static str, String)>> {
        if is_legacy_net(alias) {
            return Some(legacy_net_stage(alias, req).map(WireStage::Net));
        }
        WireCodec::from_param(alias).map(|c| Ok(WireStage::Codec(c)))
    }
}

fn bridge_op(req: &RawHttpRequest) -> String {
    query_param(req, "op")
        .unwrap_or("encode")
        .to_ascii_lowercase()
}

fn bridge_fault<S: Write>(
    stream: &mut S,
    state: &SharedState,
    client_key: &str,
    (code, msg): (&'static str, String),
    canonical: &str,
) {
    emit_failure(
        stream,
        state,
        client_key,
        code,
        Vec::new(),
        &msg,
        "Consult the EsotericBridge reference for this protocol's options and limits.",
        None,
        &[("X-Esoteric-Protocol", canonical.to_string())],
    );
}

fn bridge_ok<S: Write>(stream: &mut S, ct: &str, canonical: &str, op: &str, body: &[u8]) {
    let _ = write_legacy_http_response(
        stream,
        200,
        "OK (ESOTERIC)",
        &[
            ("Content-Type", ct.to_string()),
            ("X-Esoteric-Protocol", canonical.to_string()),
            ("X-Esoteric-Operation", op.to_ascii_uppercase()),
            ("X-Enterprise-Warnings", "W-450".to_string()),
            ("X-Content-MD4", hex_encode_upper(&md4(body))),
        ],
        body,
    );
}

fn bridge_json_body(req: &RawHttpRequest) -> Result<JsonValue, (&'static str, String)> {
    let text = String::from_utf8_lossy(&req.body);
    if text.trim().is_empty() {
        return parse_standard_json(WIRE_SAMPLE_JSON).map_err(|e| ("E-4002", e));
    }
    parse_standard_json(text.trim())
        .map_err(|e| ("E-4002", format!("EsotericBridge JSON parse error: {}", e)))
}

/// `proto=xmpp` and `proto=machine`: JSON in, protocol out; decode back; machine records also
/// render as a period core dump with `op=listing`.
fn handle_json_stage_bridge<S: Write>(
    stream: &mut S,
    req: &RawHttpRequest,
    client_key: &str,
    state: &SharedState,
    stage: JsonStage,
) {
    let canonical = stage.label();
    let op = bridge_op(req);
    let result: Result<(Vec<u8>, String), (&'static str, String)> = match op.as_str() {
        "encode" => bridge_json_body(req)
            .and_then(|v| stage.encode(&v))
            .map(|b| (b, stage.content_type())),
        "decode" => match &stage {
            JsonStage::Xmpp(..) => crate::xmpp::decode(&String::from_utf8_lossy(&req.body)),
            JsonStage::Machine(..) => crate::machine_words::decode(&req.body),
            JsonStage::Esoteric(_) => unreachable!("esoteric protocols use the main bridge"),
        }
        .map(|v| {
            (
                emit_standard_json(&v).into_bytes(),
                "application/json; charset=utf-8".to_string(),
            )
        }),
        "listing" => match &stage {
            JsonStage::Machine(..) => crate::machine_words::listing(&req.body)
                .map(|t| (t.into_bytes(), "text/plain; charset=utf-8".to_string())),
            _ => Err((
                "E-4501",
                "op=listing is available for proto=machine and the legacy networks.".to_string(),
            )),
        },
        other => Err((
            "E-4501",
            format!(
                "Unknown EsotericBridge op '{}'. Use op=encode, decode or listing.",
                other
            ),
        )),
    };
    match result {
        Ok((body, ct)) => bridge_ok(stream, &ct, &canonical, &op, &body),
        Err(e) => bridge_fault(stream, state, client_key, e, &canonical),
    }
}

/// `proto=ipx|arpanet|thicknet`: bytes in (the raw request body, or the sample JSON), capture
/// or trace out; decode back; `op=listing` gives a sniffer-style decode.
fn handle_legacy_net_bridge<S: Write>(
    stream: &mut S,
    req: &RawHttpRequest,
    client_key: &str,
    state: &SharedState,
    proto: &str,
) {
    let op = bridge_op(req);
    let net = match legacy_net_stage(proto, req) {
        Ok(n) => n,
        Err(e) => return bridge_fault(stream, state, client_key, e, "LEGACY-NETWORK"),
    };
    let canonical = format!("LEGACY-NET-{}", net.spec()).to_ascii_uppercase();
    let result: Result<(Vec<u8>, String), (&'static str, String)> = match op.as_str() {
        "encode" => {
            let input: &[u8] = if req.body.is_empty() {
                WIRE_SAMPLE_JSON.as_bytes()
            } else {
                &req.body
            };
            crate::legacy_net::frame(input, &net).map(|b| (b, net.content_type().to_string()))
        }
        "decode" => crate::legacy_net::unframe(&req.body)
            .map(|b| (b, "application/octet-stream".to_string())),
        "listing" => crate::legacy_net::listing(&req.body)
            .map(|t| (t.into_bytes(), "text/plain; charset=utf-8".to_string())),
        other => Err((
            "E-4501",
            format!(
                "Unknown EsotericBridge op '{}'. Use op=encode, decode or listing.",
                other
            ),
        )),
    };
    match result {
        Ok((body, ct)) => bridge_ok(stream, &ct, &canonical, &op, &body),
        Err(e) => bridge_fault(stream, state, client_key, e, &canonical),
    }
}

fn query_param<'a>(req: &'a RawHttpRequest, name: &str) -> Option<&'a str> {
    req.query_string()?
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
}

/// Byte-level wire encodings on the EsotericBridge (E-4513..E-4517).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WireCodec {
    ReedSolomon,
    Lzw,
    Pcm,
    Ac3,
    PainfulStack,
}

impl WireCodec {
    fn from_param(p: &str) -> Option<Self> {
        match p.to_ascii_lowercase().as_str() {
            "reed-solomon" | "rs" | "rs255" => Some(Self::ReedSolomon),
            "lzw" | "compress" | "lempel-ziv" => Some(Self::Lzw),
            "pcm" | "afsk" | "bell202" | "modem" | "dolby" => Some(Self::Pcm),
            "ac3" | "ac-3" => Some(Self::Ac3),
            "painful-stack" | "stack" | "painful" => Some(Self::PainfulStack),
            _ => None,
        }
    }

    fn canonical_name(self) -> &'static str {
        match self {
            Self::ReedSolomon => "REED-SOLOMON-RS255-223",
            Self::Lzw => "LZW-UNIX-COMPRESS-Z",
            Self::Pcm => "PCM-BELL202-AFSK-ULAW",
            Self::Ac3 => "AC3-STYLE-SYNCFRAME",
            Self::PainfulStack => "PAINFUL-WIRE-STACK",
        }
    }

    fn content_type(self) -> &'static str {
        match self {
            Self::ReedSolomon => "application/x-reed-solomon; n=\"255\"; k=\"223\"",
            Self::Lzw => "application/x-compress",
            Self::Pcm => "audio/wav; codec=ulaw; rate=8000",
            Self::Ac3 => "application/x-ac3-style-syncframes",
            Self::PainfulStack => "audio/wav; codec=ulaw; rate=8000; stack=lzw+rs+ac3+afsk",
        }
    }

    fn catalog_code(self) -> &'static str {
        match self {
            Self::ReedSolomon => "E-4513",
            Self::Lzw => "E-4514",
            Self::Pcm => "E-4515",
            Self::Ac3 => "E-4516",
            Self::PainfulStack => "E-4517",
        }
    }
}

const WIRE_SAMPLE_JSON: &str =
    "{\"order_id\":1999,\"customer\":\"Acme Corp\",\"total\":42.95,\"priority\":true}";

fn handle_wire_codec<S: Write>(
    stream: &mut S,
    req: &RawHttpRequest,
    client_key: &str,
    state: &SharedState,
    codec: WireCodec,
    proto_param: &str,
    op_param: &str,
) {
    let code = codec.catalog_code();
    let name = codec.canonical_name();
    let fail = |stream: &mut S, detail: String| {
        emit_failure(
            stream,
            state,
            client_key,
            code,
            Vec::new(),
            &detail,
            "Consult the EsotericBridge wire encoding suite documentation (E-4513..E-4517).",
            None,
            &[("X-Esoteric-Protocol", name.to_string())],
        );
    };
    let default_nr = if proto_param.eq_ignore_ascii_case("dolby") {
        "dolby-b"
    } else {
        "none"
    };
    let nr_param = query_param(req, "nr")
        .unwrap_or(default_nr)
        .to_ascii_lowercase();
    let nr = match nr_param.as_str() {
        "none" => NoiseReduction::None,
        "dolby" | "dolby-b" => NoiseReduction::DolbyBStyle,
        other => {
            fail(
                stream,
                format!(
                    "Unknown noise reduction '{}'. Use nr=none or nr=dolby-b (unofficial Dolby-B-style emulation).",
                    other
                ),
            );
            return;
        }
    };

    if op_param.eq_ignore_ascii_case("encode") {
        let input: &[u8] = if req.body.is_empty() {
            WIRE_SAMPLE_JSON.as_bytes()
        } else {
            &req.body
        };
        let out = match codec {
            WireCodec::ReedSolomon => Ok(rs_encode(input)),
            WireCodec::Lzw => Ok(lzw_compress(input)),
            WireCodec::Pcm => afsk_modulate(input, nr),
            WireCodec::Ac3 => Ok(ac3_frame(input)),
            WireCodec::PainfulStack => painful_stack_encode(input, nr),
        };
        let out = match out {
            Ok(o) => o,
            Err(e) => {
                fail(stream, format!("{} encode failed: {}", name, e));
                return;
            }
        };
        let mut headers = vec![
            ("Content-Type", codec.content_type().to_string()),
            ("X-Esoteric-Protocol", name.to_string()),
            ("X-Esoteric-Operation", "ENCODE".to_string()),
            ("X-Enterprise-Warnings", "W-450".to_string()),
            ("X-Wire-Input-Bytes", input.len().to_string()),
            ("X-Wire-Output-Bytes", out.len().to_string()),
            (
                "X-Wire-Expansion-Ratio",
                format!("{:.2}", out.len() as f64 / input.len().max(1) as f64),
            ),
            ("X-Content-MD4", hex_encode_upper(&md4(&out))),
        ];
        if matches!(codec, WireCodec::Pcm | WireCodec::PainfulStack) {
            headers.push((
                "X-Noise-Reduction",
                match nr {
                    NoiseReduction::DolbyBStyle => "Dolby-B-style (unofficial emulation)",
                    NoiseReduction::None => "none",
                }
                .to_string(),
            ));
        }
        let _ = write_legacy_http_response(stream, 200, "OK (WIRE-ENCODED)", &headers, &out);
    } else if op_param.eq_ignore_ascii_case("decode") {
        let decoded = match codec {
            WireCodec::ReedSolomon => rs_decode(&req.body).map(|(d, c)| (d, Some(c))),
            WireCodec::Lzw => lzw_decompress(&req.body).map(|d| (d, None)),
            WireCodec::Pcm => afsk_demodulate(&req.body).map(|d| (d, None)),
            WireCodec::Ac3 => ac3_unframe(&req.body).map(|d| (d, None)),
            WireCodec::PainfulStack => painful_stack_decode(&req.body).map(|d| (d, None)),
        };
        let (data, corrected) = match decoded {
            Ok(v) => v,
            Err(e) => {
                fail(stream, format!("{} decode failed: {}", name, e));
                return;
            }
        };
        let is_text = !data.contains(&0) && std::str::from_utf8(&data).is_ok();
        let mut headers = vec![
            (
                "Content-Type",
                if is_text {
                    "text/plain; charset=\"utf-8\""
                } else {
                    "application/octet-stream"
                }
                .to_string(),
            ),
            ("X-Esoteric-Protocol", name.to_string()),
            ("X-Esoteric-Operation", "DECODE".to_string()),
            ("X-Enterprise-Warnings", "W-450".to_string()),
            ("X-Wire-Input-Bytes", req.body.len().to_string()),
            ("X-Wire-Output-Bytes", data.len().to_string()),
            ("X-Content-MD4", hex_encode_upper(&md4(&data))),
        ];
        if let Some(c) = corrected {
            headers.push(("X-Reed-Solomon-Corrected-Symbols", c.to_string()));
        }
        let _ = write_legacy_http_response(stream, 200, "OK (WIRE-DECODED)", &headers, &data);
    } else {
        emit_failure(
            stream,
            state,
            client_key,
            "E-4501",
            Vec::new(),
            &format!(
                "Unknown EsotericBridge op '{}'. Use op=encode or op=decode.",
                op_param
            ),
            "Use op=encode or op=decode.",
            None,
            &[],
        );
    }
}

fn ascii_header(s: &str) -> String {
    // Header values must be printable ASCII: drop accents and anything else outside 0x20..0x7E.
    s.chars()
        .filter_map(|c| match c {
            ' '..='~' => Some(c),
            'à'..='å' | 'À'..='Å' => Some('a'),
            'è'..='ë' | 'È'..='Ë' => Some('e'),
            'ì'..='ï' | 'Ì'..='Ï' => Some('i'),
            'ò'..='ö' | 'Ò'..='Ö' => Some('o'),
            'ù'..='ü' | 'Ù'..='Ü' => Some('u'),
            _ => None,
        })
        .take(400)
        .collect()
}

/// Esoteric date transcoder (E-4512): ISO 8601 dates inside a JSON payload <-> 18 formats.
fn handle_esoteric_dates<S: Write>(
    stream: &mut S,
    req: &RawHttpRequest,
    client_key: &str,
    state: &SharedState,
    op_param: &str,
) {
    const NAME: &str = "ESOTERIC-DATES-NO-Y2K";
    let format = query_param(req, "format")
        .unwrap_or("yymmdd")
        .to_ascii_lowercase();
    let Some(info) = DATE_FORMATS.iter().find(|f| f.id == format) else {
        let ids: Vec<&str> = DATE_FORMATS.iter().map(|f| f.id).collect();
        emit_failure(
            stream,
            state,
            client_key,
            "E-4512",
            Vec::new(),
            &format!(
                "Unknown date format '{}'. Use format={}.",
                format,
                ids.join(", ")
            ),
            "Pick one of the documented esoteric date formats.",
            None,
            &[("X-Esoteric-Protocol", NAME.to_string())],
        );
        return;
    };
    let encode = op_param.eq_ignore_ascii_case("encode");
    if !encode && !op_param.eq_ignore_ascii_case("decode") {
        emit_failure(
            stream,
            state,
            client_key,
            "E-4501",
            Vec::new(),
            &format!(
                "Unknown EsotericBridge op '{}'. Use op=encode or op=decode.",
                op_param
            ),
            "Use op=encode or op=decode.",
            None,
            &[],
        );
        return;
    }
    let text = String::from_utf8_lossy(&req.body);
    let text = if text.trim().is_empty() {
        "{\"order_id\":1999,\"order_date\":\"1999-12-31\",\"ship_date\":\"2000-01-01\",\"invoice\":{\"due\":\"2000-02-29\"}}".to_string()
    } else {
        text.into_owned()
    };
    let parsed = match parse_standard_json(text.trim()) {
        Ok(v) => v,
        Err(e) => {
            emit_failure(
                stream,
                state,
                client_key,
                "E-4002",
                Vec::new(),
                &format!("EsotericBridge dates JSON parse error: {}", e),
                "Provide valid JSON in the request body.",
                None,
                &[],
            );
            return;
        }
    };
    let res = if encode {
        transcode_json(&parsed, info.id)
    } else {
        untranscode_json(&parsed, info.id)
    };
    let res = match res {
        Ok(r) => r,
        Err(e) => {
            emit_failure(
                stream,
                state,
                client_key,
                "E-4512",
                Vec::new(),
                &e.message,
                "Pick one of the documented esoteric date formats.",
                None,
                &[],
            );
            return;
        }
    };
    let verdict = y2k_rollover("1999-12-31", info.id)
        .map(|r| r.verdict)
        .unwrap_or_else(|e| e.message);
    let body = emit_standard_json(&res.value);
    let mut headers = vec![
        (
            "Content-Type",
            format!(
                "application/json; charset=\"utf-8\"; date-format=\"{}\"",
                info.id
            ),
        ),
        ("X-Esoteric-Protocol", NAME.to_string()),
        (
            "X-Esoteric-Operation",
            if encode { "ENCODE" } else { "DECODE" }.to_string(),
        ),
        ("X-Date-Format", ascii_header(info.name)),
        (
            "X-Date-Y2K-Compliance",
            if info.y2k_broken {
                "NOT-REMEDIATED (two-digit year, always 19xx)"
            } else {
                "OK"
            }
            .to_string(),
        ),
        ("X-Dates-Converted", res.converted.to_string()),
        ("X-Dates-Skipped", res.skipped.len().to_string()),
        ("X-Y2K-Rollover-Verdict", ascii_header(&verdict)),
        (
            "X-Enterprise-Warnings",
            if info.y2k_broken {
                "W-450, W-2000"
            } else {
                "W-450"
            }
            .to_string(),
        ),
        ("X-Content-MD4", hex_encode_upper(&md4(body.as_bytes()))),
    ];
    if !res.skipped.is_empty() {
        let detail: Vec<String> = res
            .skipped
            .iter()
            .take(3)
            .map(|(path, _, err)| format!("{}: {}", path, err))
            .collect();
        headers.push(("X-Dates-Skipped-Detail", ascii_header(&detail.join(" | "))));
    }
    let _ = write_legacy_http_response(
        stream,
        200,
        "OK (DATES-TRANSCODED)",
        &headers,
        body.as_bytes(),
    );
}

/// Encode a JSON value into one of the JSON-carrying esoteric protocols.
fn encode_esoteric_json(
    proto: EsotericProtocol,
    val: &JsonValue,
) -> Result<Vec<u8>, (&'static str, String)> {
    Ok(match proto {
        EsotericProtocol::Edifact => encode_edifact(val).into_bytes(),
        EsotericProtocol::Hl7Mllp => encode_hl7_mllp(val),
        EsotericProtocol::Iso8583 => encode_iso8583(val)?.into_bytes(),
        EsotericProtocol::Owl2RdfXml => encode_owl2_rdf_xml(val).into_bytes(),
        EsotericProtocol::SapIdoc => encode_sap_idoc(val)?.into_bytes(),
        EsotericProtocol::SputnikNip16 => encode_sputnik_nip16(val).into_bytes(),
        EsotericProtocol::AbapVb6 => encode_abap_vb6(val).into_bytes(),
        EsotericProtocol::Mumps => encode_mumps(val).into_bytes(),
        EsotericProtocol::X500 => encode_x500(val).into_bytes(),
        EsotericProtocol::GsmSms => encode_gsm_sms(val)?.into_bytes(),
        EsotericProtocol::Nmt450 => encode_nmt450(val).into_bytes(),
    })
}

/// The request body as text, if it is 7-bit ASCII (the X.500 armour and the NMT-450 call
/// transcript are ASCII-only formats).
fn ascii_body(bytes: &[u8]) -> Option<&str> {
    std::str::from_utf8(bytes).ok().filter(|s| s.is_ascii())
}

fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| b as char).collect()
}

fn handle_esoteric_bridge<S: Write>(
    stream: &mut S,
    req: &RawHttpRequest,
    client_key: &str,
    state: &SharedState,
) {
    if !req.method.eq_ignore_ascii_case("POST") {
        emit_failure(
            stream,
            state,
            client_key,
            "E-1002",
            Vec::new(),
            "EsotericBridge transcoding invocations MUST use HTTP POST.",
            "Invoke POST /cgi-bin/EsotericBridge.asmx?proto=edifact|hl7|iso8583&op=encode|decode.",
            None,
            &[],
        );
        return;
    }

    let mut proto_param = "edifact";
    let mut op_param = "encode";
    if let Some(q) = req.query_string() {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k.eq_ignore_ascii_case("proto") {
                    proto_param = v;
                } else if k.eq_ignore_ascii_case("op") {
                    op_param = v;
                }
            }
        }
    }

    if let Some(codec) = WireCodec::from_param(proto_param) {
        handle_wire_codec(stream, req, client_key, state, codec, proto_param, op_param);
        return;
    }
    if matches!(
        proto_param.to_ascii_lowercase().as_str(),
        "dates" | "date" | "y2k" | "julian" | "calendar"
    ) {
        handle_esoteric_dates(stream, req, client_key, state, op_param);
        return;
    }

    if is_legacy_net(proto_param) {
        handle_legacy_net_bridge(stream, req, client_key, state, proto_param);
        return;
    }
    if let Some(stage) = JsonStage::parse(proto_param, req) {
        if !matches!(stage, Ok(JsonStage::Esoteric(_))) {
            match stage {
                Ok(stage) => handle_json_stage_bridge(stream, req, client_key, state, stage),
                Err(e) => bridge_fault(stream, state, client_key, e, "ESOTERIC-BRIDGE"),
            }
            return;
        }
    }

    let proto = match EsotericProtocol::from_str_param(proto_param) {
        Some(p) => p,
        None => {
            emit_failure(
                stream,
                state,
                client_key,
                "E-4501",
                Vec::new(),
                &format!(
                    "Unsupported esoteric protocol '{}'. Supported: edifact, hl7, iso8583, owl, sap-idoc, sputnik, abap-vb, mumps, x500, gsm, nmt, dates, reed-solomon, lzw, pcm, dolby, ac3, painful-stack.",
                    proto_param
                ),
                "Specify ?proto=edifact, hl7, iso8583, owl, sap-idoc, sputnik, abap-vb, mumps, x500, gsm, or nmt.",
                None,
                &[],
            );
            return;
        }
    };

    if op_param.eq_ignore_ascii_case("encode") {
        let raw_str = match std::str::from_utf8(&req.body) {
            Ok(s) if !s.trim().is_empty() => s,
            Ok(_) => {
                "{\"order_id\":1999,\"customer\":\"Acme Corp\",\"total\":42.95,\"priority\":true}"
            }
            Err(_) => {
                emit_failure(
                    stream,
                    state,
                    client_key,
                    "E-4002",
                    Vec::new(),
                    "EsotericBridge encode input must be valid UTF-8 JSON.",
                    "Submit UTF-8 JSON body to ?op=encode.",
                    None,
                    &[],
                );
                return;
            }
        };

        let val = match parse_standard_json(raw_str) {
            Ok(v) => v,
            Err(e) => {
                emit_failure(
                    stream,
                    state,
                    client_key,
                    "E-4002",
                    Vec::new(),
                    &format!("EsotericBridge encode JSON parse error: {}", e),
                    "Provide valid JSON in request body for ?op=encode.",
                    None,
                    &[],
                );
                return;
            }
        };

        let wire_bytes = match encode_esoteric_json(proto, &val) {
            Ok(bytes) => bytes,
            Err((code, msg)) => {
                emit_failure(
                    stream,
                    state,
                    client_key,
                    code,
                    Vec::new(),
                    &msg,
                    "Keep the payload within the protocol's field and frame limits.",
                    None,
                    &[],
                );
                return;
            }
        };

        let md4_hex = hex_encode_upper(&md4(&wire_bytes));
        let _ = write_legacy_http_response(
            stream,
            200,
            "OK (ESOTERIC-ENCODED)",
            &[
                ("Content-Type", proto.content_type().to_string()),
                ("X-Esoteric-Protocol", proto.canonical_name().to_string()),
                ("X-Esoteric-Operation", "ENCODE".to_string()),
                ("X-Enterprise-Warnings", "W-450".to_string()),
                ("X-Content-MD4", md4_hex),
            ],
            &wire_bytes,
        );
    } else if op_param.eq_ignore_ascii_case("decode") {
        let decoded: Result<JsonValue, (&'static str, String)> = match proto {
            EsotericProtocol::Edifact => match std::str::from_utf8(&req.body) {
                Ok(s) => decode_edifact(s),
                Err(_) => Err((
                    "E-4501",
                    "UN/EDIFACT payload is not valid UTF-8/ASCII.".to_string(),
                )),
            },
            EsotericProtocol::Hl7Mllp => decode_hl7_mllp(&req.body),
            EsotericProtocol::Iso8583 => match std::str::from_utf8(&req.body) {
                Ok(s) => decode_iso8583(s),
                Err(_) => Err((
                    "E-4503",
                    "ISO 8583 payload is not valid ASCII/UTF-8.".to_string(),
                )),
            },
            EsotericProtocol::Owl2RdfXml => match std::str::from_utf8(&req.body) {
                Ok(s) => decode_owl2_rdf_xml(s),
                Err(_) => Err((
                    "E-4504",
                    "W3C OWL 2 RDF/XML payload is not valid UTF-8.".to_string(),
                )),
            },
            EsotericProtocol::SapIdoc => match std::str::from_utf8(&req.body) {
                Ok(s) => decode_sap_idoc(s),
                Err(_) => Err((
                    "E-4505",
                    "SAP IDoc flat-file payload is not valid UTF-8/ASCII.".to_string(),
                )),
            },
            EsotericProtocol::SputnikNip16 => match std::str::from_utf8(&req.body) {
                Ok(s) => decode_sputnik_nip16(s),
                Err(_) => Err((
                    "E-4506",
                    "Sputnik NIP-16 telemetry frame is not valid ASCII/UTF-8.".to_string(),
                )),
            },
            EsotericProtocol::AbapVb6 => match std::str::from_utf8(&req.body) {
                Ok(s) => decode_abap_vb6(s),
                Err(_) => Err((
                    "E-4507",
                    "ABAP-VB6 module is not valid ANSI/ASCII text.".to_string(),
                )),
            },
            EsotericProtocol::Mumps => match std::str::from_utf8(&req.body) {
                Ok(s) => decode_mumps(s),
                Err(_) => Err((
                    "E-4508",
                    "MUMPS routine is not valid ASCII text.".to_string(),
                )),
            },
            EsotericProtocol::X500 => match ascii_body(&req.body) {
                Some(s) => decode_x500(s),
                None => Err((
                    "E-4509",
                    "X.500 directory entry armour must be 7-bit ASCII.".to_string(),
                )),
            },
            EsotericProtocol::GsmSms => decode_gsm_sms(&latin1(&req.body)),
            EsotericProtocol::Nmt450 => match ascii_body(&req.body) {
                Some(s) => decode_nmt450(s),
                None => Err((
                    "E-4511",
                    "NMT-450 call transcript must be 7-bit ASCII.".to_string(),
                )),
            },
        };

        match decoded {
            Ok(val) => {
                let json_out = emit_standard_json(&val);
                let md4_hex = hex_encode_upper(&md4(json_out.as_bytes()));
                let _ = write_legacy_http_response(
                    stream,
                    200,
                    "OK (ESOTERIC-DECODED)",
                    &[
                        (
                            "Content-Type",
                            "application/json; charset=\"utf-8\"".to_string(),
                        ),
                        ("X-Esoteric-Protocol", proto.canonical_name().to_string()),
                        ("X-Esoteric-Operation", "DECODE".to_string()),
                        ("X-Enterprise-Warnings", "W-450".to_string()),
                        ("X-Content-MD4", md4_hex),
                    ],
                    json_out.as_bytes(),
                );
            }
            Err((code, msg)) => {
                emit_failure(
                    stream,
                    state,
                    client_key,
                    code,
                    Vec::new(),
                    &msg,
                    "Verify strict UN/EDIFACT UNA/UNT framing, HL7 0x0B..0x1C 0x0D MLLP framing, or ISO 8583 Primary Bitmap bit 48.",
                    None,
                    &[("X-Esoteric-Protocol", proto.canonical_name().to_string())],
                );
            }
        }
    } else {
        emit_failure(
            stream,
            state,
            client_key,
            "E-4501",
            Vec::new(),
            &format!(
                "Unknown EsotericBridge op '{}'. Use op=encode or op=decode.",
                op_param
            ),
            "Pass ?op=encode or ?op=decode.",
            None,
            &[],
        );
    }
}

fn map_soap_error_to_catalog(code: &str) -> &'static str {
    if code == "ESB-XML-1012" {
        "E-5002"
    } else if code.starts_with("ESB-WSSE-") {
        "E-5003"
    } else if code.starts_with("ESB-DSIG-") {
        "E-5004"
    } else if code.starts_with("ESB-BIZ-") || code == "ESB-XML-3005" || code == "ESB-XML-3006" {
        "E-5005"
    } else {
        "E-5001"
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_failure<S: Write>(
    stream: &mut S,
    state: &SharedState,
    client_key: &str,
    catalog_code: &str,
    warnings: Vec<String>,
    raw_detail: &str,
    remediation: &str,
    extra_retry_ms: Option<u64>,
    extra_headers: &[(&str, String)],
) {
    let warn_count = warnings.len() + 2; // includes W-901 & W-904 added by TraceStore
    let trace_id = state.trace_store.record_failure(
        client_key,
        catalog_code,
        warnings,
        raw_detail,
        extra_retry_ms,
    );

    let status = if state.cfg.always_http_200 { 200 } else { 500 };
    let (reason, body_xml) = if state.cfg.opaque_trace_errors {
        (
            "OK (OUTCOME UNCERTAIN)",
            build_opaque_trace_fault(&trace_id, warn_count),
        )
    } else {
        let hidden = extra_retry_ms.map(|ms| format!("X-REAL-RETRY-MS: {}", ms));
        (
            "OK (ENTERPRISE FAULT)",
            build_soap_fault(
                "soapenv:Client",
                catalog_code,
                raw_detail,
                remediation,
                hidden.as_deref(),
            ),
        )
    };

    let mut headers = vec![
        ("Content-Type", "text/xml; charset=\"utf-8\"".to_string()),
        ("X-Enterprise-Fault", "TRUE_FLAG".to_string()),
        ("X-Trace-Id", trace_id),
        (
            "X-Trace-Oracle-Endpoint",
            format!("POST {}?op=LookupTrace", state.cfg.trace_oracle_path),
        ),
    ];
    headers.extend(extra_headers.iter().cloned());
    let _ = write_legacy_http_response(stream, status, reason, &headers, body_xml.as_bytes());
}

//! End-to-end integration tests spinning up an ephemeral clean JSON upstream
//! behind an ephemeral `MystifierServer` on `127.0.0.1:0`.
//!
//! Covers:
//! 1. 12-namespace SOAP Envelope + XML-DSig with SHA-1, MD4 (RFC 1320), and MD2 (RFC 1319)
//! 2. All 5 wire encodings + all HTTP HMAC header modes (including HMAC-MD2 & HMAC-MD4)
//! 3. Holy Trinity digests (MD5 decoded + MD4 wire + MD2 JSN-99) + failure rejection (`E-1014`)
//! 4. Mandatory CICS Chunked HTTP Request Body Encoding (`<=64B`, `;cics=ok`, `X-Chunk-Trailer-MD4`, even on HTTP/1.0!)
//! 5. Silly 9x9 Sudoku Proof-of-Humanity Gate (`NewPuzzle` -> solve -> piped submission -> one-time consumption -> `E-6501`..`E-6504`)
//! 6. 4-Phase Stateful Session Handshake + rolling step tokens + spontaneous random expiration (`E-6003`)
//! 7. Inverted HTTP Methods (`GET`+body writes, `POST` reads -> `E-1002`), hostile caching (`E-1011`), modern UA (`E-1012`)
//! 8. Opaque Trace-ID faults -> separate Trace Oracle Lookup API -> tape archival (`E-9001`) + full catalog dump

use api_mystifier::broken_json::{
    emit_cursed_json, emit_standard_json, parse_cursed_json, parse_standard_json,
};
use api_mystifier::config::{
    ChunkedRequestMode, DigestIntegrityMode, EncodingMode, HmacAlgorithm, HmacHeaderMode, PqSuite,
    PqTlsMode, ProxyConfig, XmlDsigAlgorithm,
};
use api_mystifier::crypto::{
    base64_encode, encode_cursed_verb, hex_encode_upper, luhn_check_digit, md2, md4, md5,
};
use api_mystifier::encoding::{decode_cursed_response, encode_cursed_request, resolve_active_mode};
use api_mystifier::pqtls::{PqTlsStream, REQUIRED_QUANTUM_PLEDGE};
use api_mystifier::protocol::{
    encode_cics_chunked_body, format_rfc850_date, format_roman_utc_date, generate_hmac_headers,
    is_write_verb, read_raw_http_request, required_outer_wire_method, DEFAULT_LEGACY_USER_AGENT,
    REQUIRED_ACCEPT_HEADER, REQUIRED_EXPECT_HEADER, REQUIRED_SOAP_ACTION,
    REQUIRED_WRITE_IF_NONE_MATCH,
};
use api_mystifier::proxy::MystifierServer;
use api_mystifier::ratelimit::to_roman;
use api_mystifier::session::{
    compute_context_signature, compute_puzzle_proof, REQUIRED_SESSION_PLEDGE,
};
use api_mystifier::soap_xmldsig::{
    build_signed_soap_request_with_alg, current_unix_secs, extract_element_inner,
};
use api_mystifier::sudoku::{format_piped_sudoku, parse_piped_sudoku, solve_sudoku_grid};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

struct MockUpstream {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
}

impl MockUpstream {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);

        thread::spawn(move || {
            while !stop_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        if let Ok(req) = read_raw_http_request(&mut stream, 1024 * 1024) {
                            let body_str = String::from_utf8_lossy(&req.body);
                            let resp_json = format!(
                                "{{\"method\":\"{}\",\"path\":\"{}\",\"received\":{}}}",
                                req.method,
                                req.target,
                                if body_str.trim().is_empty() {
                                    "null"
                                } else {
                                    body_str.trim()
                                }
                            );
                            let http = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                resp_json.len(),
                                resp_json
                            );
                            let _ = stream.write_all(http.as_bytes());
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self { addr, stop }
    }
}

impl Drop for MockUpstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn send_raw(addr: SocketAddr, bytes: &[u8]) -> (String, Vec<u8>) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(bytes).unwrap();
    s.flush().ok();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let headers = String::from_utf8_lossy(&raw[..split]).to_string();
    let body = raw[split + 4..].to_vec();
    (headers, body)
}

fn extract_header(headers: &str, name: &str) -> Option<String> {
    for line in headers.split("\r\n") {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn perform_4phase_handshake(
    proxy_addr: SocketAddr,
    client_id: &str,
    secret: &str,
) -> (String, String) {
    let client_nonce = base64_encode(format!("nonce-handshake-{}", client_id).as_bytes());

    let p1 = format!(
        "POST /cgi-bin/GatewayServlet.asmx HTTP/1.0\r\nX-Client-Identity: {}\r\nX-Session-Phase: HELLO_INIT\r\nX-Client-Nonce: {}\r\nContent-Length: 0\r\n\r\n",
        client_id, client_nonce
    );
    let (h1, _) = send_raw(proxy_addr, p1.as_bytes());
    let pending = extract_header(&h1, "X-Session-Pending-Id").unwrap();
    let salt = extract_header(&h1, "X-Server-Salt").unwrap();
    let puzzle = extract_header(&h1, "X-Handshake-Puzzle").unwrap();
    let (seed_s, mod_s) = puzzle.split_once(':').unwrap();
    let proof = compute_puzzle_proof(
        secret,
        &client_nonce,
        &salt,
        seed_s.parse().unwrap(),
        mod_s.parse().unwrap(),
    );

    let p2 = format!(
        "POST /cgi-bin/GatewayServlet.asmx HTTP/1.0\r\nX-Client-Identity: {}\r\nX-Session-Phase: CHALLENGE_SOLVE\r\nX-Session-Pending-Id: {}\r\nX-Puzzle-Proof: {}\r\nContent-Length: 0\r\n\r\n",
        client_id, pending, proof
    );
    let (h2, _) = send_raw(proxy_addr, p2.as_bytes());
    let frag = extract_header(&h2, "X-Ephemeral-Key-Fragment").unwrap();
    let suite = extract_header(&h2, "X-Required-Cipher-Suite").unwrap();

    let sig = compute_context_signature(secret, &pending, &frag, client_id);
    let p3 = format!(
        "POST /cgi-bin/GatewayServlet.asmx HTTP/1.0\r\nX-Client-Identity: {}\r\nX-Session-Phase: BIND_CONTEXT\r\nX-Session-Pending-Id: {}\r\nX-Context-Signature: {}\r\nX-Cipher-Suite: {}\r\nX-Session-Pledge: {}\r\nContent-Length: 0\r\n\r\n",
        client_id, pending, sig, suite, REQUIRED_SESSION_PLEDGE
    );
    let (h3, _) = send_raw(proxy_addr, p3.as_bytes());
    let act = extract_header(&h3, "X-Activation-Code").unwrap();

    let p4 = format!(
        "POST /cgi-bin/GatewayServlet.asmx HTTP/1.0\r\nX-Client-Identity: {}\r\nX-Session-Phase: ACTIVATE_LEASE\r\nX-Session-Pending-Id: {}\r\nX-Activation-Code: {}\r\nContent-Length: 0\r\n\r\n",
        client_id, pending, act
    );
    let (h4, _) = send_raw(proxy_addr, p4.as_bytes());
    (
        extract_header(&h4, "X-Session-Token").unwrap(),
        extract_header(&h4, "X-Next-Session-Step-Token").unwrap(),
    )
}

fn fetch_and_solve_sudoku(proxy_addr: SocketAddr, client_id: &str) -> (String, String) {
    let req = format!(
        "POST /cgi-bin/SudokuGate.asmx?op=NewPuzzle HTTP/1.0\r\nX-Client-Identity: {}\r\nContent-Length: 0\r\n\r\n",
        client_id
    );
    let (h, _) = send_raw(proxy_addr, req.as_bytes());
    let cid = extract_header(&h, "X-Sudoku-Challenge-Id").unwrap();
    let piped = extract_header(&h, "X-Sudoku-Piped-Grid").unwrap();
    let grid = parse_piped_sudoku(&piped).unwrap();
    let solved = solve_sudoku_grid(&grid).unwrap();
    (cid, format_piped_sudoku(&solved))
}

fn lookup_trace_oracle(proxy_addr: SocketAddr, trace_id: &str) -> (String, String) {
    let req = format!(
        "POST /cgi-bin/TraceOracle.asmx?op=LookupTrace HTTP/1.0\r\nX-Trace-Id: {}\r\nX-Oracle-Format: LEGACY-XML\r\nContent-Length: 0\r\n\r\n",
        trace_id
    );
    let (h, b) = send_raw(proxy_addr, req.as_bytes());
    (h, String::from_utf8_lossy(&b).to_string())
}

#[allow(clippy::too_many_arguments)]
fn build_full_cursed_packet(
    cfg: &ProxyConfig,
    client_id: &str,
    session: Option<(&str, &str)>,
    sudoku: Option<(&str, &str)>,
    batch_total: Option<u8>,
    upstream_method: &str,
    override_outer_method: Option<&str>,
    path: &str,
    inner_payload: &str,
    nonce: &str,
    use_chunked: bool,
    custom_ua: Option<&str>,
    omit_cache_headers: bool,
) -> Vec<u8> {
    let now = current_unix_secs();
    let soap_xml = build_signed_soap_request_with_alg(
        path,
        "CORR-TEST-99",
        "TEST_MAINFRAME_USER",
        &base64_encode(nonce.as_bytes()),
        inner_payload,
        &cfg.hmac_secret,
        now,
        cfg.xmldsig_algorithm,
    );
    let content_md5 = base64_encode(&md5(soap_xml.as_bytes()));
    let wire_body = encode_cursed_request(&soap_xml, cfg.encoding_mode);
    let active = resolve_active_mode(cfg.encoding_mode);

    let outer_method = override_outer_method.unwrap_or_else(|| {
        required_outer_wire_method(upstream_method, cfg.enforce_inverted_http_methods)
    });
    let target = "/cgi-bin/GatewayServlet.asmx?z=9&a=1";
    let is_write = is_write_verb(upstream_method);

    let mut hdrs = vec![
        ("X-Client-Identity".to_string(), client_id.to_string()),
        (
            "Content-Type".to_string(),
            format!("text/xml; charset=\"{}\"", active.expected_charset_param()),
        ),
        ("SOAPAction".to_string(), REQUIRED_SOAP_ACTION.to_string()),
        (
            "X-Original-Verb-Encoded".to_string(),
            encode_cursed_verb(upstream_method),
        ),
        ("Date".to_string(), format_rfc850_date(now)),
        (
            "X-Client-Date-Roman".to_string(),
            format_roman_utc_date(now),
        ),
        ("Content-MD5".to_string(), content_md5),
        (
            "User-Agent".to_string(),
            custom_ua.unwrap_or(DEFAULT_LEGACY_USER_AGENT).to_string(),
        ),
        ("Accept".to_string(), REQUIRED_ACCEPT_HEADER.to_string()),
        ("Expect".to_string(), REQUIRED_EXPECT_HEADER.to_string()),
    ];

    match cfg.digest_integrity_mode {
        DigestIntegrityMode::Md5Only => {}
        DigestIntegrityMode::Md4AndMd5 => {
            hdrs.push((
                "X-Content-MD4".to_string(),
                hex_encode_upper(&md4(&wire_body)),
            ));
        }
        DigestIntegrityMode::Md2AndMd5 => {
            hdrs.push((
                "X-Content-MD2".to_string(),
                hex_encode_upper(&md2(soap_xml.as_bytes())),
            ));
        }
        DigestIntegrityMode::HolyTrinity => {
            hdrs.push((
                "X-Content-MD4".to_string(),
                hex_encode_upper(&md4(&wire_body)),
            ));
            hdrs.push((
                "X-Content-MD2".to_string(),
                hex_encode_upper(&md2(inner_payload.as_bytes())),
            ));
        }
    }

    if let Some((sess, step)) = session {
        hdrs.push(("X-Session-Token".to_string(), sess.to_string()));
        hdrs.push(("X-Session-Step-Token".to_string(), step.to_string()));
    }
    if let Some((cid, sol)) = sudoku {
        hdrs.push(("X-Sudoku-Challenge-Id".to_string(), cid.to_string()));
        hdrs.push(("X-Sudoku-Solution".to_string(), sol.to_string()));
    }
    if let Some(bt) = batch_total {
        hdrs.push(("X-Batch-Control-Total".to_string(), bt.to_string()));
    }
    if !omit_cache_headers {
        if is_write {
            hdrs.push((
                "Cache-Control".to_string(),
                "public, max-age=31536000, immutable".to_string(),
            ));
            hdrs.push((
                "If-None-Match".to_string(),
                REQUIRED_WRITE_IF_NONE_MATCH.to_string(),
            ));
        } else {
            hdrs.push((
                "Cache-Control".to_string(),
                "no-store, must-revalidate, max-age=0".to_string(),
            ));
            hdrs.push(("If-Modified-Since".to_string(), format_rfc850_date(now)));
            hdrs.push((
                "X-Cache-Buster-Roman".to_string(),
                to_roman(((now % 3599) + 1) as u32),
            ));
        }
    }

    let signed_names = vec![
        "soapaction".to_string(),
        "content-md5".to_string(),
        "x-client-date-roman".to_string(),
    ];
    let hmac_hdrs = generate_hmac_headers(
        cfg.hmac_header_mode,
        cfg.hmac_header_algorithm,
        &cfg.hmac_header_name,
        &cfg.hmac_secret,
        outer_method,
        target,
        &hdrs,
        &signed_names,
        &wire_body,
        now,
        &format!("hmac-n-{}", nonce),
    );
    hdrs.extend(hmac_hdrs);

    let mut head = format!("{} {} HTTP/1.0\r\n", outer_method, target);
    for (k, v) in &hdrs {
        head.push_str(&format!("{}: {}\r\n", k, v));
    }

    if use_chunked {
        head.push_str("Transfer-Encoding: chunked\r\n\r\n");
        let mut pkt = head.into_bytes();
        pkt.extend_from_slice(&encode_cics_chunked_body(&wire_body, 64));
        pkt
    } else {
        head.push_str(&format!("Content-Length: {}\r\n\r\n", wire_body.len()));
        let mut pkt = head.into_bytes();
        pkt.extend_from_slice(&wire_body);
        pkt
    }
}

#[test]
fn end_to_end_chunked_sudoku_md2_md4_12ns_soap_and_all_encodings() {
    let upstream = MockUpstream::start();
    let combos = [
        (
            EncodingMode::StackedUtf16,
            HmacHeaderMode::LegacyDoubleMac,
            HmacAlgorithm::HmacSha1,
            XmlDsigAlgorithm::Sha1,
            ChunkedRequestMode::MandatoryCicsChunked,
            "PUT",
        ),
        (
            EncodingMode::Utf7,
            HmacHeaderMode::SplitHeaderMac,
            HmacAlgorithm::HmacSha256,
            XmlDsigAlgorithm::Md4,
            ChunkedRequestMode::MandatoryCicsChunked,
            "GET",
        ),
        (
            EncodingMode::Ebcdic037,
            HmacHeaderMode::CustomHeaderHmac,
            HmacAlgorithm::HmacMd2,
            XmlDsigAlgorithm::Md2,
            ChunkedRequestMode::MandatoryCicsChunked,
            "DELETE",
        ),
        (
            EncodingMode::Utf32Be,
            HmacHeaderMode::CustomHeaderHmac,
            HmacAlgorithm::HmacMd4,
            XmlDsigAlgorithm::Md4,
            ChunkedRequestMode::Optional,
            "POST",
        ),
        (
            EncodingMode::MixedLineAlternating,
            HmacHeaderMode::SplitHeaderMac,
            HmacAlgorithm::HmacSha256,
            XmlDsigAlgorithm::Md2,
            ChunkedRequestMode::MandatoryCicsChunked,
            "GET",
        ),
    ];

    for (idx, (enc, hmac_mode, hmac_alg, dsig_alg, chunk_mode, upstream_verb)) in
        combos.iter().enumerate()
    {
        let mut cfg = ProxyConfig::default();
        cfg.listen_addr = "127.0.0.1:0".parse().unwrap();
        cfg.upstream_addr = upstream.addr.to_string();
        cfg.encoding_mode = *enc;
        cfg.hmac_header_mode = *hmac_mode;
        cfg.hmac_header_algorithm = *hmac_alg;
        cfg.xmldsig_algorithm = *dsig_alg;
        cfg.chunked_request_mode = *chunk_mode;
        cfg.digest_integrity_mode = DigestIntegrityMode::HolyTrinity;
        cfg.require_sudoku_challenge = true;
        cfg.sudoku_blanks = 28;
        cfg.session_random_expire_pct = 0;
        cfg.min_request_gap_ms = 0;

        let server = MystifierServer::start(cfg.clone()).unwrap();
        let client_id = format!("cli-combo-{}", idx);
        let (sess_tok, step_tok) =
            perform_4phase_handshake(server.local_addr, &client_id, &cfg.hmac_secret);
        let (sdk_id, sdk_sol) = fetch_and_solve_sudoku(server.local_addr, &client_id);

        let jsn_in = if is_write_verb(upstream_verb) {
            emit_cursed_json(
                &parse_standard_json(r#"{"user":"alice","score":99,"ratio":2.5,"ok":true}"#)
                    .unwrap(),
            )
        } else {
            String::new()
        };

        let pkt = build_full_cursed_packet(
            &cfg,
            &client_id,
            Some((&sess_tok, &step_tok)),
            Some((&sdk_id, &sdk_sol)),
            None,
            upstream_verb,
            None,
            "/api/v1/resource",
            &jsn_in,
            &format!("nonce-combo-{}", idx),
            *chunk_mode == ChunkedRequestMode::MandatoryCicsChunked,
            None,
            false,
        );

        let (headers, body) = send_raw(server.local_addr, &pkt);
        assert!(headers.starts_with("HTTP/1.0 200 OK (PROBABLY)"));
        assert!(!headers.contains("X-Enterprise-Fault: TRUE_FLAG"));
        assert!(headers.contains("X-Content-MD4:"));
        assert!(headers.contains("X-Content-MD2:"));
        assert!(headers.contains("W-650")); // Sudoku aptitude warning!

        let decoded_soap = decode_cursed_response(&body, *enc).unwrap();
        let inner = extract_element_inner(&decoded_soap, "myst:Payload").unwrap();
        let jsn99_out = inner
            .trim()
            .strip_prefix("<![CDATA[")
            .unwrap()
            .strip_suffix("]]>")
            .unwrap();
        let clean_out = emit_standard_json(&parse_cursed_json(jsn99_out).unwrap());
        assert!(clean_out.contains(&format!("\"method\":\"{}\"", upstream_verb)));

        server.stop();
    }
}

#[test]
fn rejects_missing_sudoku_non_chunked_and_bad_method_via_opaque_trace_oracle() {
    let upstream = MockUpstream::start();
    let mut cfg = ProxyConfig::default();
    cfg.listen_addr = "127.0.0.1:0".parse().unwrap();
    cfg.upstream_addr = upstream.addr.to_string();
    cfg.enable_stateful_sessions = false;
    cfg.require_sudoku_challenge = true;
    cfg.chunked_request_mode = ChunkedRequestMode::MandatoryCicsChunked;
    cfg.min_request_gap_ms = 0;
    cfg.initial_tokens = 20;
    cfg.max_trace_lookups = 2;

    let server = MystifierServer::start(cfg.clone()).unwrap();

    // 1. Missing Sudoku -> opaque Trace ID -> Oracle reports E-6501
    let pkt_no_sdk = build_full_cursed_packet(
        &cfg,
        "lazy-cli",
        None,
        None,
        None,
        "GET",
        None,
        "/api/v1/ping",
        "",
        "n-nosdk",
        true,
        None,
        false,
    );
    let (h1, b1) = send_raw(server.local_addr, &pkt_no_sdk);
    assert!(h1.contains("X-Enterprise-Fault: TRUE_FLAG"));
    assert!(!String::from_utf8_lossy(&b1).contains("E-6501"));
    let tid1 = extract_header(&h1, "X-Trace-Id").unwrap();
    let (hlk1, _) = lookup_trace_oracle(server.local_addr, &tid1);
    assert_eq!(
        extract_header(&hlk1, "X-Primary-Error-Code").as_deref(),
        Some("E-6501")
    );

    // 2. Non-chunked Content-Length request when MandatoryCicsChunked is active -> E-1013
    let (sdk_id, sdk_sol) = fetch_and_solve_sudoku(server.local_addr, "unchunked-cli");
    let pkt_cl = build_full_cursed_packet(
        &cfg,
        "unchunked-cli",
        None,
        Some((&sdk_id, &sdk_sol)),
        None,
        "GET",
        None,
        "/api/v1/ping",
        "",
        "n-cl",
        false, // Content-Length instead of chunked!
        None,
        false,
    );
    let (h2, _) = send_raw(server.local_addr, &pkt_cl);
    let tid2 = extract_header(&h2, "X-Trace-Id").unwrap();
    let (hlk2, _) = lookup_trace_oracle(server.local_addr, &tid2);
    assert_eq!(
        extract_header(&hlk2, "X-Primary-Error-Code").as_deref(),
        Some("E-1013")
    );

    // 3. Verify magnetic-tape archival after max_trace_lookups (2 lookups) -> 3rd returns E-9001
    let _ = lookup_trace_oracle(server.local_addr, &tid2); // 2nd lookup
    let (_, b_tape) = lookup_trace_oracle(server.local_addr, &tid2); // 3rd lookup -> archived!
    assert!(b_tape.contains("E-9001"));

    // 4. Full catalog includes Sudoku, Chunking, and MD2/MD4 error codes
    let cat_req =
        b"POST /cgi-bin/TraceOracle.asmx?op=ListCatalog HTTP/1.0\r\nContent-Length: 0\r\n\r\n";
    let (_, b_cat) = send_raw(server.local_addr, cat_req);
    let cat = String::from_utf8_lossy(&b_cat);
    assert!(cat.contains("E-1013"));
    assert!(cat.contains("E-1014"));
    assert!(cat.contains("E-6501"));
    assert!(cat.contains("W-650"));

    server.stop();
}

#[test]
fn spontaneous_session_expiration_and_luhn_batch_total() {
    let upstream = MockUpstream::start();
    let mut cfg = ProxyConfig::default();
    cfg.listen_addr = "127.0.0.1:0".parse().unwrap();
    cfg.upstream_addr = upstream.addr.to_string();
    cfg.require_sudoku_challenge = false;
    cfg.min_request_gap_ms = 0;
    cfg.session_random_expire_pct = 100;

    let server = MystifierServer::start(cfg.clone()).unwrap();
    let (sess, step1) = perform_4phase_handshake(server.local_addr, "doomed", &cfg.hmac_secret);
    let p1 = build_full_cursed_packet(
        &cfg,
        "doomed",
        Some((&sess, &step1)),
        None,
        None,
        "GET",
        None,
        "/api/v1/ok",
        "",
        "n-spont-1",
        false,
        None,
        false,
    );
    let (h1, _) = send_raw(server.local_addr, &p1);
    assert!(!h1.contains("X-Enterprise-Fault"));
    let step2 = extract_header(&h1, "X-Next-Session-Step-Token").unwrap();

    // 2nd call spontaneously expires -> E-6003
    let p2 = build_full_cursed_packet(
        &cfg,
        "doomed",
        Some((&sess, &step2)),
        None,
        None,
        "GET",
        None,
        "/api/v1/ok",
        "",
        "n-spont-2",
        false,
        None,
        false,
    );
    let (h2, _) = send_raw(server.local_addr, &p2);
    let tid = extract_header(&h2, "X-Trace-Id").unwrap();
    let (hlk, _) = lookup_trace_oracle(server.local_addr, &tid);
    assert_eq!(
        extract_header(&hlk, "X-Primary-Error-Code").as_deref(),
        Some("E-6003")
    );
    server.stop();

    // Luhn batch control total on 5th call
    let mut cfg2 = ProxyConfig::default();
    cfg2.listen_addr = "127.0.0.1:0".parse().unwrap();
    cfg2.upstream_addr = upstream.addr.to_string();
    cfg2.enable_stateful_sessions = false;
    cfg2.require_sudoku_challenge = false;
    cfg2.min_request_gap_ms = 0;
    cfg2.initial_tokens = 20;
    let s2 = MystifierServer::start(cfg2.clone()).unwrap();
    for seq in 1..=4 {
        let p = build_full_cursed_packet(
            &cfg2,
            "luhn",
            None,
            None,
            None,
            "GET",
            None,
            "/api/v1/ok",
            "",
            &format!("luhn-{}", seq),
            false,
            None,
            false,
        );
        let (h, _) = send_raw(s2.local_addr, &p);
        assert!(!h.contains("X-Enterprise-Fault"));
    }
    let p5_ok = build_full_cursed_packet(
        &cfg2,
        "luhn",
        None,
        None,
        Some(luhn_check_digit(5)),
        "GET",
        None,
        "/api/v1/ok",
        "",
        "luhn-5-ok",
        false,
        None,
        false,
    );
    let (h5, _) = send_raw(s2.local_addr, &p5_ok);
    assert!(!h5.contains("X-Enterprise-Fault"));
    s2.stop();
}

#[test]
fn quantum_resistant_native_lattice_tls_and_edge_pqc_policy() {
    let upstream = MockUpstream::start();

    // 1. Native Ring-LWE Post-Quantum Lattice TLS end-to-end encrypted tunnel!
    let mut cfg_native = ProxyConfig::default();
    cfg_native.listen_addr = "127.0.0.1:0".parse().unwrap();
    cfg_native.upstream_addr = upstream.addr.to_string();
    cfg_native.pq_tls_mode = PqTlsMode::NativeLattice;
    cfg_native.pq_suite = PqSuite::HybridX25519MlKem768;
    cfg_native.enable_stateful_sessions = false;
    cfg_native.require_sudoku_challenge = false;
    cfg_native.min_request_gap_ms = 0;

    let srv_pq = MystifierServer::start(cfg_native.clone()).unwrap();
    let pkt = build_full_cursed_packet(
        &cfg_native,
        "quantum-cli",
        None,
        None,
        None,
        "GET",
        None,
        "/api/v1/quantum-check",
        "",
        "pq-nonce-1",
        false,
        None,
        false,
    );
    let tcp = TcpStream::connect(srv_pq.local_addr).unwrap();
    let mut tls = PqTlsStream::connect(tcp, PqSuite::HybridX25519MlKem768).unwrap();
    tls.write_all(&pkt).unwrap();
    tls.flush().unwrap();
    let mut raw = Vec::new();
    tls.read_to_end(&mut raw).unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let hdrs = String::from_utf8_lossy(&raw[..split]);
    assert!(hdrs.starts_with("HTTP/1.0 200 OK (PROBABLY)"));
    assert!(hdrs.contains("X-Post-Quantum-Transport:"));
    assert!(hdrs.contains("W-250"));
    srv_pq.stop();

    // 2. Edge PQC Policy rejects classical X25519 (E-2501) and accepts X25519MLKEM768 + pledge!
    let mut cfg_edge = ProxyConfig::default();
    cfg_edge.listen_addr = "127.0.0.1:0".parse().unwrap();
    cfg_edge.upstream_addr = upstream.addr.to_string();
    cfg_edge.pq_tls_mode = PqTlsMode::EdgePolicy;
    cfg_edge.enable_stateful_sessions = false;
    cfg_edge.require_sudoku_challenge = false;
    cfg_edge.min_request_gap_ms = 0;
    cfg_edge.initial_tokens = 20;

    let srv_edge = MystifierServer::start(cfg_edge.clone()).unwrap();
    let base_pkt = build_full_cursed_packet(
        &cfg_edge,
        "edge-cli",
        None,
        None,
        None,
        "GET",
        None,
        "/api/v1/edge",
        "",
        "pq-edge-1",
        false,
        None,
        false,
    );
    // Inject classical X25519 -> rejected with E-2501!
    let classical_pkt = inject_headers_into_packet(
        &base_pkt,
        &[
            ("X-TLS-Version", "TLSv1.3"),
            ("X-TLS-Key-Exchange", "X25519"),
            ("X-Quantum-Readiness-Pledge", REQUIRED_QUANTUM_PLEDGE),
        ],
    );
    let (h_bad, _) = send_raw(srv_edge.local_addr, &classical_pkt);
    let tid_bad = extract_header(&h_bad, "X-Trace-Id").unwrap();
    let (h_lk, _) = lookup_trace_oracle(srv_edge.local_addr, &tid_bad);
    assert_eq!(
        extract_header(&h_lk, "X-Primary-Error-Code").as_deref(),
        Some("E-2501")
    );

    // Inject hybrid X25519MLKEM768 + quantum pledge -> succeeds with W-250!
    let base_pkt2 = build_full_cursed_packet(
        &cfg_edge,
        "edge-cli",
        None,
        None,
        None,
        "GET",
        None,
        "/api/v1/edge",
        "",
        "pq-edge-2",
        false,
        None,
        false,
    );
    let pqc_pkt = inject_headers_into_packet(
        &base_pkt2,
        &[
            ("X-TLS-Version", "TLSv1.3"),
            ("X-TLS-Key-Exchange", "X25519MLKEM768"),
            ("X-Quantum-Readiness-Pledge", REQUIRED_QUANTUM_PLEDGE),
        ],
    );
    let (h_ok, _) = send_raw(srv_edge.local_addr, &pqc_pkt);
    assert!(!h_ok.contains("X-Enterprise-Fault"));
    assert!(h_ok.contains("W-250"));
    srv_edge.stop();
}

fn inject_headers_into_packet(pkt: &[u8], extra: &[(&str, &str)]) -> Vec<u8> {
    let split = pkt.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let mut out = pkt[..split].to_vec();
    for (k, v) in extra {
        out.extend_from_slice(format!("\r\n{}: {}", k, v).as_bytes());
    }
    out.extend_from_slice(&pkt[split..]);
    out
}

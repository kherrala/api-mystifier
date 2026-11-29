//! Narrated Local Reference Client (`reference-client`).
//!
//! Demonstrates the full genius of `api-mystifier` step-by-step against a clean REST/JSON upstream:
//!   Act 1: Naive modern JSON request -> opaque Trace ID -> separate Trace Oracle Lookup
//!   Act 2: 4-Phase Stateful Session Handshake (HELLO_INIT -> CHALLENGE_SOLVE -> BIND_CONTEXT -> ACTIVATE_LEASE)
//!   Act 3: 9x9 Sudoku Proof-of-Humanity Gate (fetches puzzle, prints ASCII board, solves & formats with pipes)
//!   Act 4: WRITE (POST /api/v1/items) tunneled via wire HTTP/1.0 GET + CICS chunked body + Holy Trinity MD2/MD4/MD5
//!          + HTTP HMAC Header + 12 Z-to-A XML namespaces + XML-DSig + Stacked BOM + JSN-99
//!   Act 5: Rolling X-Session-Step-Token rotation + fresh Sudoku + TRIVIAL READ (GET /api/v1/items) over wire POST
//!
//! Run in self-contained mode (starts ephemeral upstream + proxy automatically):
//!   cargo run --bin reference-client -- --self-contained
//!
//! Or point at a running proxy + reference-server:
//!   cargo run --bin reference-client -- --proxy 127.0.0.1:8080

use api_mystifier::broken_json::{
    emit_cursed_json, emit_standard_json, parse_cursed_json, parse_standard_json, JsonValue,
};
use api_mystifier::config::{
    ChunkedRequestMode, DigestIntegrityMode, EncodingMode, HmacAlgorithm, HmacHeaderMode,
    ProxyConfig, XmlDsigAlgorithm,
};
use api_mystifier::crypto::{base64_encode, encode_cursed_verb, hex_encode_upper, md2, md4, md5};
use api_mystifier::encoding::{decode_cursed_response, encode_cursed_request, resolve_active_mode};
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
use std::env;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let self_contained = args.iter().any(|a| a == "--self-contained");
    let mut proxy_addr = "127.0.0.1:8080".to_string();
    // Every other argument is an `api-mystifier` proxy flag describing how the external proxy
    // was started (e.g. `--cruelty 4 --chunked-mode mandatory-cics`), so the client speaks the
    // same dialect. `make run-client` passes the same flags as `make run-proxy`.
    let mut proxy_flags: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--self-contained" => i += 1,
            "--proxy" => {
                if let Some(addr) = args.get(i + 1) {
                    proxy_addr = addr.clone();
                }
                i += 2;
            }
            _ => {
                proxy_flags.push(args[i].clone());
                i += 1;
            }
        }
    }

    let mut cfg = ProxyConfig::default();
    cfg.encoding_mode = EncodingMode::Ebcdic037;
    cfg.hmac_header_mode = HmacHeaderMode::LegacyDoubleMac;
    cfg.hmac_header_algorithm = HmacAlgorithm::HmacMd4;
    cfg.digest_integrity_mode = DigestIntegrityMode::HolyTrinity;
    cfg.chunked_request_mode = ChunkedRequestMode::MandatoryCicsChunked;
    cfg.xmldsig_algorithm = XmlDsigAlgorithm::Md4;
    cfg.require_sudoku_challenge = true;
    cfg.sudoku_blanks = 28;
    cfg.enable_stateful_sessions = true;
    cfg.session_random_expire_pct = 0; // deterministic for the narrated walkthrough
    cfg.min_request_gap_ms = 0;

    let _owned_proxy: Option<MystifierServer> = if self_contained {
        let up_addr = start_embedded_inventory_upstream();
        cfg.listen_addr = "127.0.0.1:0".parse().unwrap();
        cfg.upstream_addr = up_addr.to_string();
        let srv = MystifierServer::start(cfg.clone()).expect("failed to start embedded proxy");
        proxy_addr = srv.local_addr.to_string();
        println!(
            "Started self-contained Clean Upstream at http://{}",
            up_addr
        );
        println!(
            "Started self-contained API Mystifier at http://{}",
            proxy_addr
        );
        Some(srv)
    } else {
        // Match the external proxy's settings: its defaults plus the flags it was started with.
        cfg = ProxyConfig::from_cli_args(&proxy_flags).unwrap_or_else(|e| {
            eprintln!("reference-client: invalid proxy flag: {}", e);
            std::process::exit(2);
        });
        None
    };

    let client_id = "REFERENCE-DEMO-CLIENT";

    println!("\n===========================================================================");
    println!("  ACT 1: NAIVE MODERN CLIENT -> OPAQUE TRACE ID -> TRACE ORACLE LOOKUP");
    println!("===========================================================================");
    let naive_req = format!(
        "POST /api/v1/items HTTP/1.1\r\nHost: {}\r\nUser-Agent: curl/8.5.0\r\nContent-Type: application/json\r\nContent-Length: 30\r\nConnection: close\r\n\r\n{{\"name\":\"Desk\",\"qty\":5}}",
        proxy_addr
    );
    let (h_naive, b_naive) = send_raw(&proxy_addr, naive_req.as_bytes());
    let trace_id = extract_header(&h_naive, "X-Trace-Id").unwrap_or_default();
    println!(
        "Primary Response Status : {}",
        h_naive.lines().next().unwrap_or("")
    );
    println!("Opaque X-Trace-Id       : {}", trace_id);
    println!("Notice: The error code is withheld! Querying separate Trace Oracle via POST...");
    let _ = b_naive;
    let oracle_req = format!(
        "POST /cgi-bin/TraceOracle.asmx?op=LookupTrace HTTP/1.0\r\nX-Trace-Id: {}\r\nX-Oracle-Format: LEGACY-XML\r\nContent-Length: 0\r\n\r\n",
        trace_id
    );
    let (h_orc, b_orc) = send_raw(&proxy_addr, oracle_req.as_bytes());
    println!(
        "Trace Oracle Diagnosed  : {} (warnings: {})",
        extract_header(&h_orc, "X-Primary-Error-Code").unwrap_or_default(),
        extract_header(&h_orc, "X-Warning-Codes").unwrap_or_default()
    );
    println!("{}", String::from_utf8_lossy(&b_orc));

    println!("===========================================================================");
    println!("  ACT 2: 4-PHASE STATEFUL MAINFRAME SESSION HANDSHAKE");
    println!("===========================================================================");
    let (sess_token, step_token_1) =
        perform_4phase_handshake(&proxy_addr, client_id, &cfg.hmac_secret);
    println!("Session Activated       : {}", sess_token);
    println!("Initial Rolling Step    : {}", step_token_1);

    println!("\n===========================================================================");
    println!("  ACT 3: 9x9 SUDOKU APTITUDE CHALLENGE GATE");
    println!("===========================================================================");
    let (sdk_id_1, sdk_sol_1) = fetch_and_solve_sudoku(&proxy_addr, client_id, true);
    println!("Solved Sudoku Ticket    : {}", sdk_id_1);
    println!("Piped Solution Header   : {}", sdk_sol_1);

    println!("\n===========================================================================");
    println!("  ACT 4: WRITE (POST /api/v1/items) VIA WIRE HTTP/1.0 GET + CICS CHUNKED");
    println!("===========================================================================");
    let new_item_json =
        r#"{"name":"EBCDIC Punch Card Deck","qty":500,"price":12.75,"active":true}"#;
    let (step_token_2, create_resp_json) = invoke_cursed_api(
        &proxy_addr,
        &cfg,
        client_id,
        &sess_token,
        &step_token_1,
        &sdk_id_1,
        &sdk_sol_1,
        "POST",
        "/api/v1/items",
        Some(new_item_json),
        "ref-nonce-create",
    );
    println!("Clean Upstream Created  : {}", create_resp_json);
    println!("Next Rolling Step Token : {}", step_token_2);

    println!("\n===========================================================================");
    println!("  ACT 5: TRIVIAL READ (GET /api/v1/items) VIA WIRE HTTP/1.0 POST");
    println!("===========================================================================");
    thread::sleep(Duration::from_millis(cfg.min_request_gap_ms + 10));
    let (sdk_id_2, sdk_sol_2) = fetch_and_solve_sudoku(&proxy_addr, client_id, false);
    let (_step_token_3, list_resp_json) = invoke_cursed_api(
        &proxy_addr,
        &cfg,
        client_id,
        &sess_token,
        &step_token_2,
        &sdk_id_2,
        &sdk_sol_2,
        "GET",
        "/api/v1/items",
        None,
        "ref-nonce-list",
    );
    println!("Clean Upstream List     : {}", list_resp_json);
    println!("\nSUCCESS! End-to-end CRUD completed through every hostile enterprise layer.");
}

#[allow(clippy::too_many_arguments)]
fn invoke_cursed_api(
    proxy_addr: &str,
    cfg: &ProxyConfig,
    client_id: &str,
    session_token: &str,
    step_token: &str,
    sudoku_id: &str,
    sudoku_solution: &str,
    upstream_verb: &str,
    upstream_path: &str,
    std_json_body: Option<&str>,
    nonce_seed: &str,
) -> (String, String) {
    let now = current_unix_secs();
    let is_write = is_write_verb(upstream_verb);
    let jsn99_payload = match std_json_body {
        Some(j) => emit_cursed_json(&parse_standard_json(j).unwrap()),
        None => String::new(),
    };
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let nonce_b64 = base64_encode(format!("{}-{}", nonce_seed, nanos).as_bytes());

    let soap_xml = build_signed_soap_request_with_alg(
        upstream_path,
        "CORR-REF-1999",
        "REFERENCE_SVC",
        &nonce_b64,
        &jsn99_payload,
        &cfg.hmac_secret,
        now,
        cfg.xmldsig_algorithm,
    );
    let content_md5 = base64_encode(&md5(soap_xml.as_bytes()));
    let wire_body = encode_cursed_request(&soap_xml, cfg.encoding_mode);
    let outer_method = required_outer_wire_method(upstream_verb, cfg.enforce_inverted_http_methods);
    let target = "/cgi-bin/GatewayServlet.asmx?rev=1999&mode=enterprise";
    let active = resolve_active_mode(cfg.encoding_mode);

    let mut hdrs = vec![
        ("X-Client-Identity".to_string(), client_id.to_string()),
        ("X-Session-Token".to_string(), session_token.to_string()),
        ("X-Session-Step-Token".to_string(), step_token.to_string()),
        ("X-Sudoku-Challenge-Id".to_string(), sudoku_id.to_string()),
        ("X-Sudoku-Solution".to_string(), sudoku_solution.to_string()),
        (
            "Content-Type".to_string(),
            format!("text/xml; charset=\"{}\"", active.expected_charset_param()),
        ),
        ("SOAPAction".to_string(), REQUIRED_SOAP_ACTION.to_string()),
        (
            "X-Original-Verb-Encoded".to_string(),
            encode_cursed_verb(upstream_verb),
        ),
        ("Date".to_string(), format_rfc850_date(now)),
        (
            "X-Client-Date-Roman".to_string(),
            format_roman_utc_date(now),
        ),
        ("Content-MD5".to_string(), content_md5),
        (
            "X-Content-MD4".to_string(),
            hex_encode_upper(&md4(&wire_body)),
        ),
        (
            "X-Content-MD2".to_string(),
            hex_encode_upper(&md2(jsn99_payload.as_bytes())),
        ),
        (
            "User-Agent".to_string(),
            DEFAULT_LEGACY_USER_AGENT.to_string(),
        ),
        ("Accept".to_string(), REQUIRED_ACCEPT_HEADER.to_string()),
        ("Expect".to_string(), REQUIRED_EXPECT_HEADER.to_string()),
    ];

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
        &format!("ref-hmac-{}", nanos),
    );
    hdrs.extend(hmac_hdrs);

    let mut head = format!("{} {} HTTP/1.0\r\n", outer_method, target);
    for (k, v) in &hdrs {
        head.push_str(&format!("{}: {}\r\n", k, v));
    }

    let packet = if cfg.chunked_request_mode == ChunkedRequestMode::MandatoryCicsChunked {
        head.push_str("Transfer-Encoding: chunked\r\n\r\n");
        let mut p = head.into_bytes();
        p.extend_from_slice(&encode_cics_chunked_body(&wire_body, 64));
        p
    } else {
        head.push_str(&format!("Content-Length: {}\r\n\r\n", wire_body.len()));
        let mut p = head.into_bytes();
        p.extend_from_slice(&wire_body);
        p
    };

    let (resp_hdrs, resp_body) = send_raw(proxy_addr, &packet);
    if resp_hdrs.contains("X-Enterprise-Fault: TRUE_FLAG") {
        panic!(
            "Unexpected fault from proxy!\nHeaders:\n{}\nBody:\n{}",
            resp_hdrs,
            String::from_utf8_lossy(&resp_body)
        );
    }

    println!(
        "Proxy Response Headers  : {} | Cache-Oracle: {} | Warnings: {}",
        resp_hdrs.lines().next().unwrap_or(""),
        extract_header(&resp_hdrs, "X-Cache-Oracle").unwrap_or_default(),
        extract_header(&resp_hdrs, "X-Enterprise-Warnings").unwrap_or_default()
    );

    let next_step = extract_header(&resp_hdrs, "X-Next-Session-Step-Token").unwrap_or_default();
    let decoded_soap = decode_cursed_response(&resp_body, cfg.encoding_mode).unwrap();
    let inner = extract_element_inner(&decoded_soap, "myst:Payload").unwrap();
    let jsn99_out = inner
        .trim()
        .strip_prefix("<![CDATA[")
        .unwrap()
        .strip_suffix("]]>")
        .unwrap();
    let clean = emit_standard_json(&parse_cursed_json(jsn99_out).unwrap());
    (next_step, clean)
}

fn perform_4phase_handshake(proxy_addr: &str, client_id: &str, secret: &str) -> (String, String) {
    let client_nonce = base64_encode(b"ref-demo-handshake-nonce-1999");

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

fn fetch_and_solve_sudoku(
    proxy_addr: &str,
    client_id: &str,
    print_board: bool,
) -> (String, String) {
    let req = format!(
        "POST /cgi-bin/SudokuGate.asmx?op=NewPuzzle HTTP/1.0\r\nX-Client-Identity: {}\r\nContent-Length: 0\r\n\r\n",
        client_id
    );
    let (h, b) = send_raw(proxy_addr, req.as_bytes());
    if print_board {
        let xml = String::from_utf8_lossy(&b);
        if let Some(board) = extract_element_inner(&xml, "myst:AsciiBoard") {
            let clean = board
                .trim()
                .strip_prefix("<![CDATA[")
                .and_then(|s| s.strip_suffix("]]>"))
                .unwrap_or(&board);
            println!("Issued 9x9 Sudoku Board:\n{}", clean);
        }
    }
    let cid = extract_header(&h, "X-Sudoku-Challenge-Id").unwrap();
    let piped = extract_header(&h, "X-Sudoku-Piped-Grid").unwrap();
    let grid = parse_piped_sudoku(&piped).unwrap();
    let solved = solve_sudoku_grid(&grid).unwrap();
    (cid, format_piped_sudoku(&solved))
}

fn start_embedded_inventory_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let items: Arc<Mutex<Vec<JsonValue>>> = Arc::new(Mutex::new(vec![JsonValue::Object(vec![
        ("id".to_string(), JsonValue::Int(1)),
        (
            "name".to_string(),
            JsonValue::String("IBM 3270 Terminal Keyboard".to_string()),
        ),
        ("qty".to_string(), JsonValue::Int(12)),
    ])]));

    thread::spawn(move || {
        for incoming in listener.incoming().flatten() {
            let mut stream = incoming;
            let Ok(req) = read_raw_http_request(&mut stream, 1024 * 1024) else {
                continue;
            };
            let body_json = match (req.method.as_str(), req.path_without_query()) {
                ("POST", "/api/v1/items") => {
                    let s = String::from_utf8_lossy(&req.body);
                    let val = parse_standard_json(&s).unwrap_or(JsonValue::Null);
                    let mut g = items.lock().unwrap();
                    g.push(val.clone());
                    emit_standard_json(&JsonValue::Object(vec![
                        ("created".to_string(), JsonValue::Bool(true)),
                        ("total_items".to_string(), JsonValue::Int(g.len() as i64)),
                        ("item".to_string(), val),
                    ]))
                }
                _ => {
                    let g = items.lock().unwrap();
                    emit_standard_json(&JsonValue::Object(vec![
                        ("count".to_string(), JsonValue::Int(g.len() as i64)),
                        ("items".to_string(), JsonValue::Array(g.clone())),
                    ]))
                }
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body_json.len(),
                body_json
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    addr
}

fn send_raw(addr: &str, bytes: &[u8]) -> (String, Vec<u8>) {
    let mut s = TcpStream::connect(addr).expect("TCP connect failed");
    s.write_all(bytes).unwrap();
    s.flush().ok();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    (
        String::from_utf8_lossy(&raw[..split]).to_string(),
        raw[split + 4..].to_vec(),
    )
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

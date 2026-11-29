//! The Penitent Client (`mystifier-client`), Sudoku Puzzle Tool, Trace Oracle Tool,
//! and Built-In Clean JSON Mock Upstream Server.

use api_mystifier::broken_json::{
    emit_cursed_json, emit_standard_json, parse_cursed_json, parse_standard_json,
};
use api_mystifier::config::{
    DigestIntegrityMode, EncodingMode, HmacAlgorithm, HmacHeaderMode, PqSuite, PqTlsMode,
    XmlDsigAlgorithm,
};
use api_mystifier::crypto::{base64_encode, encode_cursed_verb, hex_encode_upper, md2, md4, md5};
use api_mystifier::encoding::{decode_cursed_response, encode_cursed_request, resolve_active_mode};
use api_mystifier::pqtls::{PqTlsStream, REQUIRED_QUANTUM_PLEDGE};
use api_mystifier::protocol::{
    encode_cics_chunked_body, format_rfc850_date, format_roman_utc_date, generate_hmac_headers,
    is_write_verb, read_raw_http_request, required_outer_wire_method, DEFAULT_LEGACY_USER_AGENT,
    REQUIRED_ACCEPT_HEADER, REQUIRED_EXPECT_HEADER, REQUIRED_SOAP_ACTION,
    REQUIRED_WRITE_IF_NONE_MATCH,
};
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
use std::net::{TcpListener, TcpStream};
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};

fn print_usage() {
    eprintln!(
        r#"mystifier-client — Penitent Client, Sudoku Gate Tool, Trace Oracle & Mock Upstream

SUBCOMMANDS:
    mock-upstream [--listen 127.0.0.1:9000]
        Starts a clean REST/JSON echo upstream server.

    send [OPTIONS]
        Executes the full hostile gauntlet (4-phase handshake, 9x9 Sudoku aptitude challenge,
        inverted GET/POST, hostile caching, HTTP HMAC header signing, optional CICS chunked
        request streaming, MD2/MD4/MD5 digests, Stacked BOM, 12-namespace SOAP + XML-DSig, JSN-99).

    new-sudoku --proxy <HOST:PORT>
        Fetches and prints a fresh 9x9 Sudoku puzzle from POST /cgi-bin/SudokuGate.asmx?op=NewPuzzle.

    lookup-trace --proxy <HOST:PORT> --trace-id <TRC-...>
        Queries the separate Diagnostic Trace Oracle API via POST to uncover why a request failed.

    catalog --proxy <HOST:PORT>
        Dumps the complete Enterprise Error & Warning Code Catalog via POST.

SEND OPTIONS:
    --proxy <HOST:PORT>         Proxy address (default: 127.0.0.1:8080)
    --method <VERB>             Real upstream verb (default: POST; write -> outer GET, read -> outer POST)
    --path <PATH>               Real upstream API path (default: /api/v1/echo)
    --json <JSON>               Clean standard JSON body to transcode into JSN-99
    --encoding <MODE>           stacked-utf16 | utf7 | ebcdic-037 | utf32be | mixed-line | temporal
    --hmac-header-mode <MODE>   disabled | legacy-double-mac | split-header-mac | custom-header-hmac
    --hmac-algorithm <ALG>      hmac-md2 | hmac-md4 | hmac-md5 | hmac-sha1 | hmac-sha256
    --hmac-header-name <NAME>   Custom HMAC header name (default: X-Custom-Enterprise-Hmac)
    --digest-mode <MODE>        md5 | md4 | md2 | holy-trinity (default: holy-trinity)
    --xmldsig-alg <ALG>         sha1 | md4 | md2 (default: sha1)
    --pq-tls-mode <MODE>        disabled | edge-policy | native-lattice | hybrid-dual
    --pq-suite <SUITE>          mlkem-rlwe-256 | hybrid-x25519-mlkem768 | mlkem1024-slhdsa
    --chunked                   Stream request body via CICS chunked encoding (<=64B, ;cics=ok, MD4 trailer)
    --secret <KEY>              Shared secret (default: ENTERPRISE-1999-DO-NOT-ROTATE-EVER)
    --no-stateful-session       Skip 4-phase stateful session handshake
    --no-sudoku                 Skip fetching/solving the 9x9 Sudoku challenge
    --sabotage <KIND>           Trigger an opaque Trace ID fault:
                                  standard-json | missing-bom | bad-sig | modern-http |
                                  bad-attr-order | wrong-method-polarity | bad-hmac-header |
                                  modern-user-agent | bad-cache-headers | bad-sudoku |
                                  unpiped-sudoku | missing-namespace | bad-md2
"#
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_usage();
        return;
    }

    match args[0].as_str() {
        "mock-upstream" => run_mock_upstream(&args[1..]),
        "send" => run_penitent_send(&args[1..]),
        "new-sudoku" => run_new_sudoku(&args[1..]),
        "lookup-trace" => run_lookup_trace(&args[1..]),
        "catalog" => run_catalog(&args[1..]),
        other => {
            eprintln!("Unknown subcommand '{}'", other);
            print_usage();
            process::exit(2);
        }
    }
}

fn run_mock_upstream(args: &[String]) {
    let mut listen = "127.0.0.1:9000".to_string();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--listen" {
            listen = args.get(i + 1).expect("missing --listen value").clone();
            i += 2;
        } else {
            i += 1;
        }
    }
    let listener = TcpListener::bind(&listen).expect("failed to bind mock upstream");
    println!("Clean JSON Mock Upstream listening on http://{}", listen);
    for incoming in listener.incoming().flatten() {
        let mut stream = incoming;
        if let Ok(req) = read_raw_http_request(&mut stream, 4 * 1024 * 1024) {
            let received_json = String::from_utf8_lossy(&req.body);
            let resp_body = format!(
                "{{\"status\":\"ok\",\"upstream_received_method\":\"{}\",\"upstream_received_path\":\"{}\",\"echo\":{}}}",
                req.method,
                req.target,
                if received_json.trim().is_empty() {
                    "null"
                } else {
                    received_json.trim()
                }
            );
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            let _ = stream.write_all(http.as_bytes());
        }
    }
}

fn run_new_sudoku(args: &[String]) {
    let mut proxy = "127.0.0.1:8080".to_string();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--proxy" {
            proxy = args[i + 1].clone();
            i += 2;
        } else {
            i += 1;
        }
    }
    let req = "POST /cgi-bin/SudokuGate.asmx?op=NewPuzzle HTTP/1.0\r\nX-Client-Identity: PENITENT-CLI-01\r\nContent-Length: 0\r\n\r\n";
    let resp = send_raw_tcp(&proxy, req.as_bytes());
    println!("{}", String::from_utf8_lossy(&resp));
}

fn run_lookup_trace(args: &[String]) {
    let mut proxy = "127.0.0.1:8080".to_string();
    let mut trace_id = String::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--proxy" => {
                proxy = args[i + 1].clone();
                i += 2;
            }
            "--trace-id" => {
                trace_id = args[i + 1].clone();
                i += 2;
            }
            _ => i += 1,
        }
    }
    if trace_id.is_empty() {
        eprintln!("Missing required --trace-id TRC-1999-...");
        process::exit(2);
    }
    let req = format!(
        "POST /cgi-bin/TraceOracle.asmx?op=LookupTrace HTTP/1.0\r\n\
X-Trace-Id: {}\r\n\
X-Oracle-Format: LEGACY-XML\r\n\
Content-Length: 0\r\n\r\n",
        trace_id
    );
    let resp = send_raw_tcp(&proxy, req.as_bytes());
    println!("{}", String::from_utf8_lossy(&resp));
}

fn run_catalog(args: &[String]) {
    let mut proxy = "127.0.0.1:8080".to_string();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--proxy" {
            proxy = args[i + 1].clone();
            i += 2;
        } else {
            i += 1;
        }
    }
    let req = "POST /cgi-bin/TraceOracle.asmx?op=ListCatalog HTTP/1.0\r\nContent-Length: 0\r\n\r\n";
    let resp = send_raw_tcp(&proxy, req.as_bytes());
    println!("{}", String::from_utf8_lossy(&resp));
}

fn run_penitent_send(args: &[String]) {
    let mut proxy = "127.0.0.1:8080".to_string();
    let mut method = "POST".to_string();
    let mut path = "/api/v1/echo".to_string();
    let mut std_json = Some(
        r#"{"greeting":"hello mainframe","count":42,"pi":3.14,"ok":true,"items":["a","b"]}"#
            .to_string(),
    );
    let mut encoding = EncodingMode::StackedUtf16;
    let mut hmac_mode = HmacHeaderMode::LegacyDoubleMac;
    let mut hmac_alg = HmacAlgorithm::HmacMd4;
    let mut hmac_header_name = "X-Custom-Enterprise-Hmac".to_string();
    let mut digest_mode = DigestIntegrityMode::HolyTrinity;
    let mut xmldsig_alg = XmlDsigAlgorithm::Sha1;
    let mut pq_tls_mode = PqTlsMode::Disabled;
    let mut pq_suite = PqSuite::HybridX25519MlKem768;
    let mut use_chunked = false;
    let mut secret = "ENTERPRISE-1999-DO-NOT-ROTATE-EVER".to_string();
    let mut do_stateful = true;
    let mut do_sudoku = true;
    let mut sabotage: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--proxy" => {
                proxy = args[i + 1].clone();
                i += 2;
            }
            "--method" => {
                method = args[i + 1].to_ascii_uppercase();
                i += 2;
            }
            "--path" => {
                path = args[i + 1].clone();
                i += 2;
            }
            "--json" => {
                std_json = Some(args[i + 1].clone());
                i += 2;
            }
            "--encoding" => {
                encoding = EncodingMode::parse(&args[i + 1]).expect("bad --encoding");
                i += 2;
            }
            "--hmac-header-mode" => {
                hmac_mode = HmacHeaderMode::parse(&args[i + 1]).expect("bad --hmac-header-mode");
                i += 2;
            }
            "--hmac-algorithm" => {
                hmac_alg = HmacAlgorithm::parse(&args[i + 1]).expect("bad --hmac-algorithm");
                i += 2;
            }
            "--hmac-header-name" => {
                hmac_header_name = args[i + 1].clone();
                i += 2;
            }
            "--digest-mode" => {
                digest_mode = DigestIntegrityMode::parse(&args[i + 1]).expect("bad --digest-mode");
                i += 2;
            }
            "--xmldsig-alg" => {
                xmldsig_alg = XmlDsigAlgorithm::parse(&args[i + 1]).expect("bad --xmldsig-alg");
                i += 2;
            }
            "--pq-tls-mode" => {
                pq_tls_mode = PqTlsMode::parse(&args[i + 1]).expect("bad --pq-tls-mode");
                i += 2;
            }
            "--pq-suite" => {
                pq_suite = PqSuite::parse(&args[i + 1]).expect("bad --pq-suite");
                i += 2;
            }
            "--chunked" => {
                use_chunked = true;
                i += 1;
            }
            "--secret" => {
                secret = args[i + 1].clone();
                i += 2;
            }
            "--no-stateful-session" => {
                do_stateful = false;
                i += 1;
            }
            "--no-sudoku" => {
                do_sudoku = false;
                i += 1;
            }
            "--sabotage" => {
                sabotage = Some(args[i + 1].clone());
                i += 2;
            }
            other => {
                eprintln!("Unknown flag '{}'", other);
                process::exit(2);
            }
        }
    }

    let client_id = "PENITENT-CLI-01";
    let mut session_tokens: Option<(String, String)> = None;

    let use_native_pq = matches!(
        pq_tls_mode,
        PqTlsMode::NativeLattice | PqTlsMode::HybridDual
    );
    let send_wire = |bytes: &[u8]| -> Vec<u8> {
        if use_native_pq {
            send_pqtls_tcp(&proxy, pq_suite, bytes)
        } else {
            send_raw_tcp(&proxy, bytes)
        }
    };

    // 1. 4-Phase Complicated Stateful Session Handshake
    if do_stateful && sabotage.as_deref() != Some("modern-http") {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let client_nonce = base64_encode(format!("cli-nonce-{}", nanos).as_bytes());

        let p1_req = format!(
            "POST /cgi-bin/GatewayServlet.asmx HTTP/1.0\r\nX-Client-Identity: {}\r\nX-Session-Phase: HELLO_INIT\r\nX-Client-Nonce: {}\r\nContent-Length: 0\r\n\r\n",
            client_id, client_nonce
        );
        let p1_resp = String::from_utf8_lossy(&send_wire(p1_req.as_bytes())).to_string();
        let pending_id =
            extract_header(&p1_resp, "X-Session-Pending-Id").expect("missing Pending-Id");
        let server_salt = extract_header(&p1_resp, "X-Server-Salt").expect("missing Server-Salt");
        let puzzle = extract_header(&p1_resp, "X-Handshake-Puzzle").expect("missing Puzzle");
        let (seed_s, mod_s) = puzzle.split_once(':').expect("bad puzzle spec");
        println!(
            "[Phase 1/4] HELLO_INIT      -> pending={}, puzzle={}",
            pending_id, puzzle
        );

        let proof = compute_puzzle_proof(
            &secret,
            &client_nonce,
            &server_salt,
            seed_s.parse().unwrap(),
            mod_s.parse().unwrap(),
        );
        let p2_req = format!(
            "POST /cgi-bin/GatewayServlet.asmx HTTP/1.0\r\nX-Client-Identity: {}\r\nX-Session-Phase: CHALLENGE_SOLVE\r\nX-Session-Pending-Id: {}\r\nX-Puzzle-Proof: {}\r\nContent-Length: 0\r\n\r\n",
            client_id, pending_id, proof
        );
        let p2_resp = String::from_utf8_lossy(&send_wire(p2_req.as_bytes())).to_string();
        let key_frag =
            extract_header(&p2_resp, "X-Ephemeral-Key-Fragment").expect("missing Key-Fragment");
        let suite =
            extract_header(&p2_resp, "X-Required-Cipher-Suite").expect("missing Cipher-Suite");
        println!(
            "[Phase 2/4] CHALLENGE_SOLVE -> key_frag={}, suite={}",
            key_frag, suite
        );

        let ctx_sig = compute_context_signature(&secret, &pending_id, &key_frag, client_id);
        let p3_req = format!(
            "POST /cgi-bin/GatewayServlet.asmx HTTP/1.0\r\nX-Client-Identity: {}\r\nX-Session-Phase: BIND_CONTEXT\r\nX-Session-Pending-Id: {}\r\nX-Context-Signature: {}\r\nX-Cipher-Suite: {}\r\nX-Session-Pledge: {}\r\nContent-Length: 0\r\n\r\n",
            client_id, pending_id, ctx_sig, suite, REQUIRED_SESSION_PLEDGE
        );
        let p3_resp = String::from_utf8_lossy(&send_wire(p3_req.as_bytes())).to_string();
        let act_code =
            extract_header(&p3_resp, "X-Activation-Code").expect("missing Activation-Code");
        println!(
            "[Phase 3/4] BIND_CONTEXT    -> activation_code={}",
            act_code
        );

        let p4_req = format!(
            "POST /cgi-bin/GatewayServlet.asmx HTTP/1.0\r\nX-Client-Identity: {}\r\nX-Session-Phase: ACTIVATE_LEASE\r\nX-Session-Pending-Id: {}\r\nX-Activation-Code: {}\r\nContent-Length: 0\r\n\r\n",
            client_id, pending_id, act_code
        );
        let p4_resp = String::from_utf8_lossy(&send_wire(p4_req.as_bytes())).to_string();
        let sess_tok = extract_header(&p4_resp, "X-Session-Token").expect("missing Session-Token");
        let step_tok =
            extract_header(&p4_resp, "X-Next-Session-Step-Token").expect("missing Step-Token");
        println!(
            "[Phase 4/4] ACTIVATE_LEASE  -> session={}, step={}",
            sess_tok, step_tok
        );
        session_tokens = Some((sess_tok, step_tok));
    }

    // 2. Fetch & solve 9x9 Sudoku Aptitude Challenge
    let mut sudoku_headers: Option<(String, String)> = None;
    if do_sudoku && sabotage.as_deref() != Some("modern-http") {
        let s_req = format!(
            "POST /cgi-bin/SudokuGate.asmx?op=NewPuzzle HTTP/1.0\r\nX-Client-Identity: {}\r\nContent-Length: 0\r\n\r\n",
            client_id
        );
        let s_resp = String::from_utf8_lossy(&send_wire(s_req.as_bytes())).to_string();
        let cid =
            extract_header(&s_resp, "X-Sudoku-Challenge-Id").expect("missing Sudoku Challenge-Id");
        let piped =
            extract_header(&s_resp, "X-Sudoku-Piped-Grid").expect("missing Sudoku Piped-Grid");
        let grid = parse_piped_sudoku(&piped).expect("invalid server Sudoku grid");
        let mut solved = solve_sudoku_grid(&grid).expect("server Sudoku unsolvable");
        if sabotage.as_deref() == Some("bad-sudoku") {
            solved[0] = (solved[0] % 9) + 1; // corrupt cell (1,1)!
        }
        let mut sol_str = format_piped_sudoku(&solved);
        if sabotage.as_deref() == Some("unpiped-sudoku") {
            sol_str = sol_str.replace('|', "");
        }
        println!("[Sudoku Gate] Solved 9x9 challenge {}", cid);
        sudoku_headers = Some((cid, sol_str));
    }

    if sabotage.as_deref() == Some("modern-http") {
        let body = std_json.unwrap_or_default();
        let modern = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: curl/8.4.0\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            path,
            proxy,
            body.len(),
            body
        );
        let resp = send_raw_tcp(&proxy, modern.as_bytes());
        print_fault_and_hint(&proxy, &resp);
        return;
    }

    let is_write = is_write_verb(&method);
    let inner_payload = if !is_write {
        String::new()
    } else if sabotage.as_deref() == Some("standard-json") {
        std_json.unwrap_or_else(|| "{}".to_string())
    } else {
        let j = std_json.unwrap_or_else(|| "{}".to_string());
        let ast = parse_standard_json(&j).expect("Input --json must be valid JSON");
        emit_cursed_json(&ast)
    };

    let now = current_unix_secs();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let nonce_b64 = base64_encode(format!("nonce-{}", nanos).as_bytes());

    let mut soap_xml = build_signed_soap_request_with_alg(
        &path,
        "CORR-CLI-1999",
        "MAINFRAME_CLI_USER",
        &nonce_b64,
        &inner_payload,
        &secret,
        now,
        xmldsig_alg,
    );

    if sabotage.as_deref() == Some("bad-sig") {
        soap_xml = soap_xml.replace("CORR-CLI-1999", "CORR-TAMPERED");
    }
    if sabotage.as_deref() == Some("bad-attr-order") {
        soap_xml = soap_xml.replace(
            "xmlns:wsu=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd\" xmlns:wsse=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd\"",
            "xmlns:wsse=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd\" xmlns:wsu=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd\"",
        );
    }
    if sabotage.as_deref() == Some("missing-namespace") {
        soap_xml = soap_xml.replace(" xmlns:aud=\"urn:audit:microfiche:archival:tape9\"", "");
    }

    let content_md5 = base64_encode(&md5(soap_xml.as_bytes()));
    let wire_body = if sabotage.as_deref() == Some("missing-bom") {
        soap_xml.as_bytes().to_vec()
    } else {
        encode_cursed_request(&soap_xml, encoding)
    };

    let mut outer_method = required_outer_wire_method(&method, true);
    if sabotage.as_deref() == Some("wrong-method-polarity") {
        outer_method = if outer_method == "GET" { "POST" } else { "GET" };
    }

    let target = "/cgi-bin/GatewayServlet.asmx?legacy=1&rev=1999";
    let active_mode = resolve_active_mode(encoding);
    let mut hdrs: Vec<(String, String)> = vec![
        ("X-Client-Identity".to_string(), client_id.to_string()),
        (
            "Content-Type".to_string(),
            format!(
                "text/xml; charset=\"{}\"",
                active_mode.expected_charset_param()
            ),
        ),
        ("SOAPAction".to_string(), REQUIRED_SOAP_ACTION.to_string()),
        (
            "X-Original-Verb-Encoded".to_string(),
            encode_cursed_verb(&method),
        ),
        ("Date".to_string(), format_rfc850_date(now)),
        (
            "X-Client-Date-Roman".to_string(),
            format_roman_utc_date(now),
        ),
        ("Content-MD5".to_string(), content_md5),
    ];

    // Antique MD4 & MD2 Integrity Digests
    match digest_mode {
        DigestIntegrityMode::Md5Only => {}
        DigestIntegrityMode::Md4AndMd5 => {
            hdrs.push((
                "X-Content-MD4".to_string(),
                hex_encode_upper(&md4(&wire_body)),
            ));
        }
        DigestIntegrityMode::Md2AndMd5 => {
            let mut m2 = hex_encode_upper(&md2(soap_xml.as_bytes()));
            if sabotage.as_deref() == Some("bad-md2") {
                m2 = "00000000000000000000000000000000".to_string();
            }
            hdrs.push(("X-Content-MD2".to_string(), m2));
        }
        DigestIntegrityMode::HolyTrinity => {
            hdrs.push((
                "X-Content-MD4".to_string(),
                hex_encode_upper(&md4(&wire_body)),
            ));
            let mut m2 = hex_encode_upper(&md2(inner_payload.as_bytes()));
            if sabotage.as_deref() == Some("bad-md2") {
                m2 = "00000000000000000000000000000000".to_string();
            }
            hdrs.push(("X-Content-MD2".to_string(), m2));
        }
    }

    if let Some((sess, step)) = session_tokens {
        hdrs.push(("X-Session-Token".to_string(), sess));
        hdrs.push(("X-Session-Step-Token".to_string(), step));
    }
    if let Some((cid, sol)) = sudoku_headers {
        hdrs.push(("X-Sudoku-Challenge-Id".to_string(), cid));
        hdrs.push(("X-Sudoku-Solution".to_string(), sol));
    }
    if matches!(pq_tls_mode, PqTlsMode::EdgePolicy | PqTlsMode::HybridDual) {
        hdrs.push(("X-TLS-Version".to_string(), "TLSv1.3".to_string()));
        hdrs.push((
            "X-TLS-Key-Exchange".to_string(),
            if sabotage.as_deref() == Some("classical-tls") {
                "X25519".to_string()
            } else {
                "X25519MLKEM768".to_string()
            },
        ));
        hdrs.push((
            "X-Quantum-Readiness-Pledge".to_string(),
            REQUIRED_QUANTUM_PLEDGE.to_string(),
        ));
    }

    if sabotage.as_deref() == Some("modern-user-agent") {
        hdrs.push(("User-Agent".to_string(), "curl/8.5.0".to_string()));
        hdrs.push(("Accept".to_string(), "application/json".to_string()));
    } else {
        hdrs.push((
            "User-Agent".to_string(),
            DEFAULT_LEGACY_USER_AGENT.to_string(),
        ));
        hdrs.push(("Accept".to_string(), REQUIRED_ACCEPT_HEADER.to_string()));
        hdrs.push(("Expect".to_string(), REQUIRED_EXPECT_HEADER.to_string()));
    }

    if sabotage.as_deref() != Some("bad-cache-headers") {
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
    let mut hmac_hdrs = generate_hmac_headers(
        hmac_mode,
        hmac_alg,
        &hmac_header_name,
        &secret,
        outer_method,
        target,
        &hdrs,
        &signed_names,
        &wire_body,
        now,
        &format!("mnonce-{}", now),
    );
    if sabotage.as_deref() == Some("bad-hmac-header") {
        for (_, v) in &mut hmac_hdrs {
            v.push_str("CORRUPT");
        }
    }
    hdrs.extend(hmac_hdrs);

    let mut http_head = format!("{} {} HTTP/1.0\r\n", outer_method, target);
    for (k, v) in &hdrs {
        http_head.push_str(&format!("{}: {}\r\n", k, v));
    }

    let mut packet = if use_chunked {
        http_head.push_str("Transfer-Encoding: chunked\r\n\r\n");
        let mut p = http_head.into_bytes();
        p.extend_from_slice(&encode_cics_chunked_body(&wire_body, 64));
        p
    } else {
        http_head.push_str(&format!("Content-Length: {}\r\n\r\n", wire_body.len()));
        let mut p = http_head.into_bytes();
        p.extend_from_slice(&wire_body);
        p
    };
    let _ = &mut packet;

    println!(
        "[Invoke] Sending outer HTTP {} ({} raw wire bytes, chunked={}, {}, intended {} {}) -> {}",
        outer_method,
        wire_body.len(),
        use_chunked,
        active_mode,
        method,
        path,
        proxy
    );
    let raw_resp = send_wire(&packet);

    let split = raw_resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("Malformed response");
    let resp_headers = String::from_utf8_lossy(&raw_resp[..split]);
    let resp_body = &raw_resp[split + 4..];

    if resp_headers.contains("X-Enterprise-Fault: TRUE_FLAG") {
        print_fault_and_hint(&proxy, &raw_resp);
        return;
    }

    println!("\n=== RAW HTTP RESPONSE HEADERS ===\n{}", resp_headers);
    let decoded_soap = decode_cursed_response(resp_body, encoding)
        .expect("Failed to decode asymmetric cursed response");
    println!("\n=== DECODED SOAP RESPONSE XML ===\n{}", decoded_soap);

    if let Some(payload_inner) = extract_element_inner(&decoded_soap, "myst:Payload") {
        let jsn99 = payload_inner
            .trim()
            .strip_prefix("<![CDATA[")
            .and_then(|s| s.strip_suffix("]]>"))
            .unwrap_or(&payload_inner);
        println!("\n=== EXTRACTED JSN-99 PAYLOAD ===\n{}", jsn99);
        if let Ok(ast) = parse_cursed_json(jsn99) {
            println!(
                "\n=== CLEAN TRANSLATED JSON ===\n{}",
                emit_standard_json(&ast)
            );
        }
    }
}

fn print_fault_and_hint(proxy: &str, raw_resp: &[u8]) {
    let text = String::from_utf8_lossy(raw_resp);
    println!("\n=== OPAQUE PROXY FAULT RESPONSE ===\n{}", text);
    if let Some(tid) = extract_header(&text, "X-Trace-Id") {
        println!(
            "\n>>> To uncover the cryptic error code & warnings, query the Trace Oracle:\n    mystifier-client lookup-trace --proxy {} --trace-id {}",
            proxy, tid
        );
    }
}

fn send_raw_tcp(addr: &str, bytes: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(addr).expect("Failed to connect to proxy");
    stream.write_all(bytes).expect("Failed to write to proxy");
    stream.flush().ok();
    let mut out = Vec::new();
    stream
        .read_to_end(&mut out)
        .expect("Failed to read from proxy");
    out
}

fn send_pqtls_tcp(addr: &str, suite: PqSuite, bytes: &[u8]) -> Vec<u8> {
    let tcp = TcpStream::connect(addr).expect("Failed to connect to PQ-TLS proxy");
    let mut tls = PqTlsStream::connect(tcp, suite).expect("PQ-TLS Ring-LWE handshake failed");
    tls.write_all(bytes).expect("PQ-TLS write failed");
    tls.flush().ok();
    let mut out = Vec::new();
    tls.read_to_end(&mut out).expect("PQ-TLS read failed");
    out
}

fn extract_header(http: &str, name: &str) -> Option<String> {
    for line in http.split("\r\n") {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

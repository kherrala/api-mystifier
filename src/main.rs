use api_mystifier::config::{
    ChunkedRequestMode, DigestIntegrityMode, EncodingMode, HmacAlgorithm, HmacHeaderMode, PqSuite,
    PqTlsMode, ProxyConfig, XmlDsigAlgorithm,
};
use api_mystifier::proxy::MystifierServer;
use std::env;
use std::process;
use std::thread;
use std::time::Duration;

fn print_usage() {
    eprintln!(
        r#"api-mystifier v1.999.0 — Enterprise API Hostility Reverse Proxy

USAGE:
    api-mystifier [OPTIONS]

OPTIONS:
    --listen <ADDR>                 Listen address (default: 127.0.0.1:8080)
    --upstream <HOST:PORT>          Clean backend REST/JSON API address (default: 127.0.0.1:9000)
    --cruelty <1..5>                Preset cruelty level (1=Bureaucratic .. 5=Mainframe Despair)
    --encoding <MODE>               Wire encoding mode:
                                      stacked-utf16 | utf7 | ebcdic-037 | utf32be | mixed-line | temporal
    --hmac-header-mode <MODE>       HTTP HMAC signature header mode:
                                      disabled | legacy-double-mac | split-header-mac | custom-header-hmac
    --hmac-algorithm <ALG>          Algorithm for custom-header-hmac:
                                      hmac-md2 | hmac-md4 | hmac-md5 | hmac-sha1 | hmac-sha256
    --hmac-header-name <NAME>       Header name for custom-header-hmac (default: X-Custom-Enterprise-Hmac)
    --digest-mode <MODE>            Content digest check: md5 | md4 | md2 | holy-trinity (default: holy-trinity)
    --xmldsig-alg <ALG>             XML-DSig digest & HMAC algorithm: sha1 | md4 | md2 (default: sha1)
    --chunked-mode <MODE>           Chunked request policy: optional | mandatory-cics (default: optional)
    --pq-tls-mode <MODE>            Quantum-Resistant TLS: disabled | edge-policy | native-lattice | hybrid-dual
    --pq-suite <SUITE>              PQ-TLS suite: mlkem-rlwe-256 | hybrid-x25519-mlkem768 | mlkem1024-slhdsa
    --apl-middleware <SCRIPT>       Inline APL request middleware script (e.g. "⎕TAG 'X-Rev' ⌽⎕VERB")
    --no-sudoku                     Disable 9x9 Sudoku proof-of-humanity gate
    --sudoku-blanks <1..52>         Number of blank squares in generated 9x9 Sudoku (default: 32)
    --secret <KEY>                  Shared secret for HMAC headers, XML-DSig, and 4-phase sessions
    --stateful-sessions             Enable 4-phase stateful sessions with rolling step tokens & random expiry
    --no-stateful-sessions          Disable stateful sessions
    --session-min-ttl <SECS>        Minimum random session TTL in seconds (default: 15)
    --session-max-ttl <SECS>        Maximum random session TTL in seconds (default: 90)
    --session-random-expire <PCT>   Chance (0..100) of spontaneous mid-session expiration (default: 10)
    --no-inverted-methods           Disable GET-for-writes / POST-for-reads method inversion
    --no-hostile-caching            Disable contradictory Cache-Control / conditional header checks
    --no-legacy-ua                  Allow modern User-Agents & normal Accept/Expect headers
    --verbose-errors                Return error details inline instead of opaque Trace-ID-only faults
    --max-trace-lookups <N>         Lookups allowed per Trace ID before tape archival (default: 3)
    --workers <N>                   Worker thread pool size (default: 16)
    --no-rate-limit                 Disable hostile Fibonacci/Goldilocks rate limiter
    --min-gap-ms <MS>               Minimum milliseconds required between consecutive requests
    -h, --help                      Print this help message
"#
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut cfg = ProxyConfig::default();

    let mut i = 0;
    while i < args.len() {
        if args[i] == "-h" || args[i] == "--help" {
            print_usage();
            return;
        }
        if args[i] == "--cruelty" {
            let val = args.get(i + 1).unwrap_or_else(|| {
                eprintln!("Missing value for --cruelty");
                process::exit(2);
            });
            let level: u8 = val.parse().unwrap_or_else(|_| {
                eprintln!("Invalid cruelty level '{}'; expected 1..=5", val);
                process::exit(2);
            });
            cfg = ProxyConfig::from_cruelty_level(level);
            i += 2;
            continue;
        }
        i += 1;
    }

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--cruelty" => i += 2,
            "--listen" => {
                let v = args.get(i + 1).expect("missing --listen value");
                cfg.listen_addr = v.parse().unwrap_or_else(|e| {
                    eprintln!("Invalid --listen '{}': {}", v, e);
                    process::exit(2);
                });
                i += 2;
            }
            "--upstream" => {
                cfg.upstream_addr = args.get(i + 1).expect("missing --upstream value").clone();
                i += 2;
            }
            "--encoding" => {
                let v = args.get(i + 1).expect("missing --encoding value");
                cfg.encoding_mode = EncodingMode::parse(v).unwrap_or_else(|e| {
                    eprintln!("{}", e);
                    process::exit(2);
                });
                i += 2;
            }
            "--hmac-header-mode" => {
                let v = args.get(i + 1).expect("missing --hmac-header-mode value");
                cfg.hmac_header_mode = HmacHeaderMode::parse(v).unwrap_or_else(|e| {
                    eprintln!("{}", e);
                    process::exit(2);
                });
                i += 2;
            }
            "--hmac-algorithm" => {
                let v = args.get(i + 1).expect("missing --hmac-algorithm value");
                cfg.hmac_header_algorithm = HmacAlgorithm::parse(v).unwrap_or_else(|e| {
                    eprintln!("{}", e);
                    process::exit(2);
                });
                i += 2;
            }
            "--hmac-header-name" => {
                cfg.hmac_header_name = args.get(i + 1).expect("missing --hmac-header-name").clone();
                i += 2;
            }
            "--digest-mode" => {
                let v = args.get(i + 1).expect("missing --digest-mode value");
                cfg.digest_integrity_mode = DigestIntegrityMode::parse(v).unwrap_or_else(|e| {
                    eprintln!("{}", e);
                    process::exit(2);
                });
                i += 2;
            }
            "--xmldsig-alg" => {
                let v = args.get(i + 1).expect("missing --xmldsig-alg value");
                cfg.xmldsig_algorithm = XmlDsigAlgorithm::parse(v).unwrap_or_else(|e| {
                    eprintln!("{}", e);
                    process::exit(2);
                });
                i += 2;
            }
            "--chunked-mode" => {
                let v = args.get(i + 1).expect("missing --chunked-mode value");
                cfg.chunked_request_mode = ChunkedRequestMode::parse(v).unwrap_or_else(|e| {
                    eprintln!("{}", e);
                    process::exit(2);
                });
                i += 2;
            }
            "--pq-tls-mode" => {
                let v = args.get(i + 1).expect("missing --pq-tls-mode value");
                cfg.pq_tls_mode = PqTlsMode::parse(v).unwrap_or_else(|e| {
                    eprintln!("{}", e);
                    process::exit(2);
                });
                i += 2;
            }
            "--pq-suite" => {
                let v = args.get(i + 1).expect("missing --pq-suite value");
                cfg.pq_suite = PqSuite::parse(v).unwrap_or_else(|e| {
                    eprintln!("{}", e);
                    process::exit(2);
                });
                i += 2;
            }
            "--apl-middleware" => {
                cfg.apl_middleware_script = Some(
                    args.get(i + 1)
                        .expect("missing --apl-middleware script")
                        .clone(),
                );
                i += 2;
            }
            "--no-sudoku" => {
                cfg.require_sudoku_challenge = false;
                i += 1;
            }
            "--sudoku-blanks" => {
                cfg.sudoku_blanks = args[i + 1].parse().expect("invalid --sudoku-blanks");
                i += 2;
            }
            "--secret" => {
                cfg.hmac_secret = args.get(i + 1).expect("missing --secret value").clone();
                i += 2;
            }
            "--stateful-sessions" => {
                cfg.enable_stateful_sessions = true;
                i += 1;
            }
            "--no-stateful-sessions" => {
                cfg.enable_stateful_sessions = false;
                i += 1;
            }
            "--session-min-ttl" => {
                cfg.session_min_ttl_secs = args[i + 1].parse().expect("invalid --session-min-ttl");
                i += 2;
            }
            "--session-max-ttl" => {
                cfg.session_max_ttl_secs = args[i + 1].parse().expect("invalid --session-max-ttl");
                i += 2;
            }
            "--session-random-expire" => {
                cfg.session_random_expire_pct = args[i + 1]
                    .parse()
                    .expect("invalid --session-random-expire");
                i += 2;
            }
            "--no-inverted-methods" => {
                cfg.enforce_inverted_http_methods = false;
                i += 1;
            }
            "--no-hostile-caching" => {
                cfg.enforce_hostile_caching_headers = false;
                i += 1;
            }
            "--no-legacy-ua" => {
                cfg.enforce_legacy_user_agent = false;
                i += 1;
            }
            "--verbose-errors" => {
                cfg.opaque_trace_errors = false;
                i += 1;
            }
            "--max-trace-lookups" => {
                cfg.max_trace_lookups = args[i + 1].parse().expect("invalid --max-trace-lookups");
                i += 2;
            }
            "--workers" => {
                cfg.workers = args[i + 1].parse().expect("invalid --workers integer");
                i += 2;
            }
            "--min-gap-ms" => {
                cfg.min_request_gap_ms = args[i + 1].parse().expect("invalid --min-gap-ms integer");
                i += 2;
            }
            "--no-rate-limit" => {
                cfg.enable_rate_limiting = false;
                i += 1;
            }
            other => {
                eprintln!("Unknown argument: {}", other);
                print_usage();
                process::exit(2);
            }
        }
    }

    let server = MystifierServer::start(cfg.clone()).unwrap_or_else(|e| {
        eprintln!(
            "Failed to start API Mystifier on {}: {}",
            cfg.listen_addr, e
        );
        process::exit(1);
    });

    println!("=============================================================================");
    println!("  API MYSTIFIER v1.999.0 — ENTERPRISE HOSTILITY GATEWAY ACTIVE");
    println!("=============================================================================");
    println!(
        "  Gateway Endpoint    : http://{}{}",
        server.local_addr, cfg.gateway_path
    );
    println!(
        "  WSDL 1.1 Contract   : http://{}{}?WSDL",
        server.local_addr, cfg.gateway_path
    );
    println!(
        "  Sudoku Puzzle Gate  : POST http://{}{}?op=NewPuzzle",
        server.local_addr, cfg.sudoku_gate_path
    );
    println!(
        "  Trace Oracle Lookup : POST http://{}{}?op=LookupTrace",
        server.local_addr, cfg.trace_oracle_path
    );
    println!(
        "  Error Catalog Dump  : POST http://{}{}?op=ListCatalog",
        server.local_addr, cfg.trace_oracle_path
    );
    println!("  Upstream API        : http://{}", cfg.upstream_addr);
    println!("  Worker Pool         : {} threads", cfg.workers);
    println!("  Wire Encoding       : {}", cfg.encoding_mode);
    println!(
        "  Quantum-Safe TLS    : {} [{}]",
        cfg.pq_tls_mode, cfg.pq_suite
    );
    println!("  Chunked Requests    : {}", cfg.chunked_request_mode);
    println!("  Integrity Digests   : {}", cfg.digest_integrity_mode);
    println!(
        "  HTTP HMAC Header    : {} ({})",
        cfg.hmac_header_mode,
        cfg.hmac_header_algorithm.as_str()
    );
    println!(
        "  SOAP / XML-DSig     : 12 Z-to-A namespaces | {}",
        cfg.xmldsig_algorithm
    );
    println!(
        "  Sudoku Aptitude Gate: {} (9x9 grid, {} blanks, {}s TTL)",
        cfg.require_sudoku_challenge, cfg.sudoku_blanks, cfg.sudoku_ttl_secs
    );
    println!("  Stateful Sessions   : {} (4-phase handshake, random TTL {}..{}s, {}% spontaneous expiry)",
        cfg.enable_stateful_sessions,
        cfg.session_min_ttl_secs,
        cfg.session_max_ttl_secs,
        cfg.session_random_expire_pct
    );
    println!(
        "  Inverted Methods    : {} (GET+body writes, POST reads) | Hostile Cache: {}",
        cfg.enforce_inverted_http_methods, cfg.enforce_hostile_caching_headers
    );
    println!(
        "  Opaque Trace Errors : {} (max {} lookups before tape archival)",
        cfg.opaque_trace_errors, cfg.max_trace_lookups
    );
    println!("=============================================================================");
    println!("Press Ctrl+C to shut down the mainframe bridge.");

    loop {
        thread::sleep(Duration::from_secs(3600));
    }
}

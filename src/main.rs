use api_mystifier::config::ProxyConfig;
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
    --variaattori-upstream <HOST:PORT> Salainen Variaattori API (default: mkvl.mf.variaattori.fi:80)
    --perl-middleware <SCRIPT|@FILE>     Perl 5.005 middleware run inside PHP 4.4.9 via PECL (E-46xx)
    --vbscript-middleware <SCRIPT|@FILE> VBScript / Classic ASP 3.0 middleware (E-4710)
    --abap-middleware <SCRIPT|@FILE>     ABAP R/3 4.6C middleware (E-4720)
    --cfml-middleware <SCRIPT|@FILE>     Allaire ColdFusion 4.5 CFML middleware (E-4730)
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
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print_usage();
        return;
    }
    let cfg = ProxyConfig::from_cli_args(&args).unwrap_or_else(|e| {
        eprintln!("{}", e);
        print_usage();
        process::exit(2);
    });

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

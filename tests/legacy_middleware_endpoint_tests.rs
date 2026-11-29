//! End-to-end tests for the legacy middleware runtimes: the `/cgi-bin/middleware.*` sandboxes
//! and the gateway hook configured with `--vbscript-middleware` and friends.

use api_mystifier::config::{LegacyRuntime, ProxyConfig};
use api_mystifier::proxy::MystifierServer;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};

fn start(cfg_mut: impl FnOnce(&mut ProxyConfig)) -> MystifierServer {
    let mut cfg = ProxyConfig::default();
    cfg.listen_addr = "127.0.0.1:0".parse().unwrap();
    cfg.upstream_addr = "embedded".to_string();
    cfg.min_request_gap_ms = 0;
    cfg_mut(&mut cfg);
    MystifierServer::start(cfg).unwrap()
}

fn send(
    addr: SocketAddr,
    method: &str,
    target: &str,
    headers: &str,
    body: &[u8],
) -> (String, Vec<u8>) {
    let mut s = TcpStream::connect(addr).unwrap();
    let head = format!(
        "{} {} HTTP/1.0\r\n{}Content-Length: {}\r\n\r\n",
        method,
        target,
        headers,
        body.len()
    );
    s.write_all(head.as_bytes()).unwrap();
    s.write_all(body).unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    (
        String::from_utf8_lossy(&raw[..split]).to_string(),
        raw[split + 4..].to_vec(),
    )
}

fn header(headers: &str, name: &str) -> Option<String> {
    headers.split("\r\n").find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().to_string())
    })
}

fn oracle_code(addr: SocketAddr, tid: &str) -> String {
    let (h, _) = send(
        addr,
        "POST",
        "/cgi-bin/TraceOracle.asmx?op=LookupTrace",
        &format!("X-Trace-Id: {}\r\nX-Oracle-Format: LEGACY-XML\r\n", tid),
        b"",
    );
    header(&h, "X-Primary-Error-Code").unwrap_or_default()
}

fn envelope(ua: &str) -> String {
    format!(
        r#"{{"script":"","request":{{"verb":"POST","path":"/api/v1/items","ua":"{}","body":"{{\"order_id\":1999}}"}}}}"#,
        ua
    )
}

#[test]
fn sandboxes_run_samples_and_reject_tools() {
    let server = start(|_| {});
    for (runtime, rejection) in [
        (LegacyRuntime::Perl, "E-4605"),
        (LegacyRuntime::VbScript, "E-4710"),
        (LegacyRuntime::Abap, "E-4720"),
        (LegacyRuntime::Cfml, "E-4730"),
    ] {
        let ep = runtime.endpoint();
        let (h, sample) = send(server.local_addr, "GET", ep, "", b"");
        assert!(sample.len() > 100, "{} sample", ep);
        assert!(header(&h, "Content-Type").is_some());

        let (h, body) = send(
            server.local_addr,
            "POST",
            ep,
            "",
            envelope("Mozilla/4.0 (compatible; MSIE 5.5)").as_bytes(),
        );
        assert!(header(&h, "X-Trace-Id").is_none(), "{} faulted: {}", ep, h);
        assert!(String::from_utf8_lossy(&body).contains("Trace:"), "{}", ep);

        // The Perl sample rejects Postman; the others reject curl.
        let tool = if runtime == LegacyRuntime::Perl {
            "PostmanRuntime/7.36"
        } else {
            "curl/8.5.0"
        };
        let (h, _) = send(server.local_addr, "POST", ep, "", envelope(tool).as_bytes());
        let tid =
            header(&h, "X-Trace-Id").unwrap_or_else(|| panic!("{} did not reject {}", ep, tool));
        assert_eq!(oracle_code(server.local_addr, &tid), rejection, "{}", ep);
    }
    // Syntax errors report a compile fault.
    let bad = r#"{"script":"If 1 Then\nx = 1","request":{}}"#;
    let (h, _) = send(
        server.local_addr,
        "POST",
        "/cgi-bin/middleware.asp",
        "",
        bad.as_bytes(),
    );
    let tid = header(&h, "X-Trace-Id").expect("syntax error should fault");
    assert_eq!(oracle_code(server.local_addr, &tid), "E-4702");
    server.stop();
}

#[test]
fn gateway_hook_rejects_with_configured_policy() {
    let script = "Response.Status = \"403 Forbidden\"".to_string();
    let server = start(move |cfg| {
        cfg.require_sudoku_challenge = false;
        cfg.enable_stateful_sessions = false;
        cfg.enable_rate_limiting = false;
        cfg.legacy_middleware
            .push((LegacyRuntime::VbScript, script));
    });
    let (h, _) = send(
        server.local_addr,
        "POST",
        "/cgi-bin/GatewayServlet.asmx",
        "User-Agent: Mozilla/4.0\r\n",
        b"<x/>",
    );
    let tid = header(&h, "X-Trace-Id").expect("gateway should fault");
    assert_eq!(oracle_code(server.local_addr, &tid), "E-4710");
    server.stop();
}

#[test]
fn cli_flags_configure_legacy_middleware() {
    let args: Vec<String> = ["--abap-middleware", "REPORT z.", "--upstream", "embedded"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let cfg = ProxyConfig::from_cli_args(&args).unwrap();
    assert_eq!(
        cfg.legacy_middleware,
        vec![(LegacyRuntime::Abap, "REPORT z.".to_string())]
    );
    assert_eq!(cfg.upstream_addr, "embedded");
    assert!(ProxyConfig::from_cli_args(&["--bogus".to_string()]).is_err());
}

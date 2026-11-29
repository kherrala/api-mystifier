//! Salainen Variaattori cruelty pipeline, against a local mock of the Variaattori API.

use api_mystifier::config::ProxyConfig;
use api_mystifier::proxy::MystifierServer;
use api_mystifier::wire_codecs::{ac3_unframe, lzw_decompress, rs_decode};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;

const UPSTREAM_JSON: &str = r#"{"openapi":"3.0.0","info":{"title":"Variaattori","released":"2000-01-01"},"paths":{"/x":{"created":"1999-12-31"}}}"#;

/// Answers every request with UPSTREAM_JSON and reports the request lines it saw.
fn mock_variaattori() -> (SocketAddr, mpsc::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            let mut buf = [0u8; 8192];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let _ = tx.send(req.lines().next().unwrap_or("").to_string());
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                UPSTREAM_JSON.len(),
                UPSTREAM_JSON
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    (addr, rx)
}

fn start() -> (MystifierServer, mpsc::Receiver<String>) {
    let (upstream, rx) = mock_variaattori();
    let mut cfg = ProxyConfig::default();
    cfg.listen_addr = "127.0.0.1:0".parse().unwrap();
    cfg.upstream_addr = "embedded".to_string();
    cfg.variaattori_upstream = upstream.to_string();
    cfg.min_request_gap_ms = 0;
    (MystifierServer::start(cfg).unwrap(), rx)
}

fn get(addr: SocketAddr, target: &str, ua: &str) -> (String, Vec<u8>) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(format!("GET {} HTTP/1.0\r\nUser-Agent: {}\r\n\r\n", target, ua).as_bytes())
        .unwrap();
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

const MSIE: &str = "Mozilla/4.0 (compatible; MSIE 5.5)";

#[test]
fn asmx_is_cruel_by_default() {
    let (server, seen) = start();
    let (h, body) = get(
        server.local_addr,
        "/cgi-bin/SalainenVariaattori.asmx?lang=fi",
        MSIE,
    );
    assert_eq!(
        header(&h, "X-Cruelty-Pipeline").as_deref(),
        Some("middleware=abap -> dates=yymmdd -> soap+jsn99 -> wire=reed-solomon"),
        "{}",
        h
    );
    let soap = String::from_utf8_lossy(&rs_decode(&body).unwrap().0).to_string();
    assert!(
        soap.contains("Envelope") && soap.contains("000101") && soap.contains("991231"),
        "{}",
        soap
    );
    assert!(header(&h, "X-ABAP-Client-Verb").is_some());
    let line = seen.recv().unwrap();
    assert_eq!(
        line, "GET /openapi.json?lang=fi HTTP/1.1",
        "cruelty params must not be forwarded"
    );

    // curl is rejected by the default ABAP policy before anything is forwarded.
    let (h, _) = get(
        server.local_addr,
        "/cgi-bin/SalainenVariaattori.asmx",
        "curl/8.5.0",
    );
    assert!(header(&h, "X-Trace-Id").is_some());
    server.stop();
}

#[test]
fn max_preset_and_overrides() {
    let (server, _seen) = start();
    let (h, body) = get(
        server.local_addr,
        "/cgi-bin/SalainenVariaattori.asmx?cruelty=max",
        MSIE,
    );
    assert!(
        header(&h, "X-Cruelty-Pipeline")
            .unwrap()
            .ends_with("dates=comp3 -> proto=mumps -> wire=lzw -> wire=reed-solomon -> wire=ac3"),
        "{}",
        h
    );
    let mumps = lzw_decompress(&rs_decode(&ac3_unframe(&body).unwrap()).unwrap().0).unwrap();
    assert!(String::from_utf8_lossy(&mumps).contains("^MYST"));

    // The plain path stays a pass-through unless asked.
    let (_, body) = get(
        server.local_addr,
        "/salainen/variaattori/openapi.json",
        MSIE,
    );
    assert_eq!(body, UPSTREAM_JSON.as_bytes());
    let (h, body) = get(
        server.local_addr,
        "/salainen/variaattori/openapi.json?dates=julian&wire=lzw",
        MSIE,
    );
    assert!(
        String::from_utf8_lossy(&lzw_decompress(&body).unwrap()).contains("JULIAN 1999-12-19"),
        "{}",
        h
    );

    let (h, _) = get(
        server.local_addr,
        "/cgi-bin/SalainenVariaattori.asmx?middleware=cobol",
        MSIE,
    );
    assert!(header(&h, "X-Trace-Id").is_some());
    let (h, _) = get(server.local_addr, "/cgi-bin/SalainenVariaattori.asmx?middleware=vbscript&wire=dolby&proto=hl7&dates=excel1900", MSIE);
    assert_eq!(
        header(&h, "X-Noise-Reduction").as_deref(),
        Some("Dolby-B-style (unofficial emulation)"),
        "{}",
        h
    );
    server.stop();
}

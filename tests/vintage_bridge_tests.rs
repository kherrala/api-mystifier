//! End-to-end tests for the vintage bridge protocols: machine words (E-4518), legacy networks
//! (E-4519) and XMPP (E-4520), and their use in the Salainen Variaattori pipeline.

use api_mystifier::config::ProxyConfig;
use api_mystifier::proxy::MystifierServer;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::thread;

const SAMPLE: &str = r#"{"order_id":1999,"customer":"ACME CORP","total":42.5,"priority":true,"tags":["TAPE","FAX"]}"#;

fn start(variaattori: Option<SocketAddr>) -> MystifierServer {
    let mut cfg = ProxyConfig::default();
    cfg.listen_addr = "127.0.0.1:0".parse().unwrap();
    cfg.upstream_addr = "embedded".to_string();
    cfg.min_request_gap_ms = 0;
    if let Some(v) = variaattori {
        cfg.variaattori_upstream = v.to_string();
    }
    MystifierServer::start(cfg).unwrap()
}

fn send(addr: SocketAddr, method: &str, target: &str, ua: &str, body: &[u8]) -> (String, Vec<u8>) {
    let mut s = TcpStream::connect(addr).unwrap();
    let head = format!(
        "{} {} HTTP/1.0\r\nUser-Agent: {}\r\nContent-Length: {}\r\n\r\n",
        method,
        target,
        ua,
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

fn bridge(addr: SocketAddr, query: &str, body: &[u8]) -> (String, Vec<u8>) {
    send(
        addr,
        "POST",
        &format!("/cgi-bin/EsotericBridge.asmx?{}", query),
        "Mozilla/4.0",
        body,
    )
}

fn assert_ok(h: &str, what: &str) {
    assert!(header(h, "X-Trace-Id").is_none(), "{} faulted: {}", what, h);
}

#[test]
fn machine_words_round_trip_and_listing() {
    let server = start(None);
    for q in [
        "arch=vax",
        "arch=vax&order=mystery",
        "arch=pdp11",
        "arch=pdp10",
        "arch=ibm360",
        "arch=cdc6600",
        "arch=univac1108",
        "arch=m68k",
    ] {
        let (h, record) = bridge(
            server.local_addr,
            &format!("proto=machine&{}&op=encode", q),
            SAMPLE.as_bytes(),
        );
        assert_ok(&h, q);
        assert!(header(&h, "Content-Type")
            .unwrap()
            .starts_with("application/x-machine-words"));
        let (h, json) = bridge(server.local_addr, "proto=machine&op=decode", &record);
        assert_ok(&h, q);
        let text = String::from_utf8(json).unwrap();
        assert!(
            text.contains("\"order_id\":1999") && text.contains("ACME CORP"),
            "{}: {}",
            q,
            text
        );
        let (h, listing) = bridge(server.local_addr, "proto=machine&op=listing", &record);
        assert_ok(&h, q);
        assert!(!listing.is_empty());
    }
    // A PDP-8 word holds 12 bits: 1999 fits, 99999 does not.
    let (h, _) = bridge(
        server.local_addr,
        "proto=machine&arch=pdp8&op=encode",
        br#"{"n":99999}"#,
    );
    assert!(header(&h, "X-Trace-Id").is_some());
    // Word-addressed machines have no byte order.
    let (h, _) = bridge(
        server.local_addr,
        "proto=machine&arch=pdp10&order=little&op=encode",
        SAMPLE.as_bytes(),
    );
    assert!(header(&h, "X-Trace-Id").is_some());
    server.stop();
}

#[test]
fn legacy_networks_round_trip() {
    let server = start(None);
    for q in [
        "proto=thicknet",
        "proto=thicknet&line=manchester",
        "proto=ipx",
        "proto=ipx&encap=raw_8023",
        "proto=ipx&encap=llc&spx=on",
        "proto=ipx&encap=snap",
        "proto=arpanet",
    ] {
        let (h, capture) = bridge(
            server.local_addr,
            &format!("{}&op=encode", q),
            SAMPLE.as_bytes(),
        );
        assert_ok(&h, q);
        let (h, back) = bridge(server.local_addr, "proto=ipx&op=decode", &capture);
        assert_ok(&h, q);
        assert_eq!(back, SAMPLE.as_bytes(), "{}", q);
        let (h, listing) = bridge(server.local_addr, "proto=arpanet&op=listing", &capture);
        assert_ok(&h, q);
        assert!(!listing.is_empty());
    }
    // A flipped bit breaks the Ethernet FCS.
    let (_, mut capture) = bridge(
        server.local_addr,
        "proto=thicknet&op=encode",
        SAMPLE.as_bytes(),
    );
    let last = capture.len() - 10;
    capture[last] ^= 0x01;
    let (h, _) = bridge(server.local_addr, "proto=thicknet&op=decode", &capture);
    assert!(header(&h, "X-Trace-Id").is_some());
    server.stop();
}

#[test]
fn xmpp_round_trip_all_flavors_and_transports() {
    let server = start(None);
    for flavor in ["soap", "jabber-rpc", "ibb", "pubsub", "forms"] {
        for transport in ["tcp", "bosh", "component"] {
            let q = format!("proto=xmpp&flavor={}&transport={}", flavor, transport);
            let (h, transcript) = bridge(
                server.local_addr,
                &format!("{}&op=encode", q),
                SAMPLE.as_bytes(),
            );
            assert_ok(&h, &q);
            let (h, json) = bridge(server.local_addr, "proto=xmpp&op=decode", &transcript);
            assert_ok(&h, &q);
            let text = String::from_utf8(json).unwrap();
            assert!(
                text.contains("1999") && text.contains("ACME CORP"),
                "{}: {}",
                q,
                text
            );
        }
    }
    let (h, _) = bridge(
        server.local_addr,
        "proto=xmpp&flavor=telepathy&op=encode",
        SAMPLE.as_bytes(),
    );
    assert!(header(&h, "X-Trace-Id").is_some());
    server.stop();
}

#[test]
fn variaattori_accepts_vintage_stages() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream = listener.local_addr().unwrap();
    thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let body = r#"{"openapi":"3.0.0","info":{"title":"VARIAATTORI"}}"#;
            let _ = s.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
                .as_bytes(),
            );
        }
    });
    let server = start(Some(upstream));
    let ua = "Mozilla/4.0 (compatible; MSIE 5.5)";
    let (h, body) = send(
        server.local_addr,
        "GET",
        "/cgi-bin/SalainenVariaattori.asmx?cruelty=none&proto=xmpp&flavor=ibb&transport=bosh&wire=ipx",
        ua,
        b"",
    );
    assert_eq!(
        header(&h, "X-Cruelty-Pipeline").as_deref(),
        Some("proto=xmpp -> wire=ipx"),
        "{}",
        h
    );
    let (h2, transcript) = bridge(server.local_addr, "proto=ipx&op=decode", &body);
    assert_ok(&h2, "unframe");
    let (h3, json) = bridge(server.local_addr, "proto=xmpp&op=decode", &transcript);
    assert_ok(&h3, "xmpp decode");
    assert!(String::from_utf8(json).unwrap().contains("VARIAATTORI"));

    let (h, _) = send(
        server.local_addr,
        "GET",
        "/cgi-bin/SalainenVariaattori.asmx?cruelty=none&proto=machine&arch=pdp10&wire=arpanet",
        ua,
        b"",
    );
    assert_eq!(
        header(&h, "X-Cruelty-Pipeline").as_deref(),
        Some("proto=machine -> wire=arpanet"),
        "{}",
        h
    );
    server.stop();
}

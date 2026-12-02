//! End-to-end tests for the EsotericBridge protocols:
//! X.500, GSM SMS, NMT-450, the wire encoding suite and the esoteric date transcoder.

use api_mystifier::config::ProxyConfig;
use api_mystifier::proxy::MystifierServer;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};

const SAMPLE: &str = r#"{"order_id":1999,"shipped":"2000-01-01","nested":{"due":"1999-12-31"},"note":"Hyvää päivää"}"#;

fn start() -> MystifierServer {
    let cfg = ProxyConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        upstream_addr: "127.0.0.1:9".to_string(), // the bridge never calls the upstream
        min_request_gap_ms: 0,
        ..ProxyConfig::default()
    };
    MystifierServer::start(cfg).unwrap()
}

fn post(addr: SocketAddr, target: &str, body: &[u8]) -> (String, Vec<u8>) {
    let mut s = TcpStream::connect(addr).unwrap();
    let head = format!(
        "POST {} HTTP/1.0\r\nContent-Length: {}\r\n\r\n",
        target,
        body.len()
    );
    s.write_all(head.as_bytes()).unwrap();
    s.write_all(body).unwrap();
    s.flush().ok();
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

fn bridge(addr: SocketAddr, query: &str, op: &str, body: &[u8]) -> (String, Vec<u8>) {
    post(
        addr,
        &format!("/cgi-bin/EsotericBridge.asmx?{}&op={}", query, op),
        body,
    )
}

#[test]
fn x500_gsm_nmt_round_trip() {
    let server = start();
    for (proto, canonical) in [
        ("x500", "X500-DAP-DIRECTORY-ENTRY"),
        ("gsm", "GSM-03.40-SMS-PDU"),
        ("nmt", "NMT-450-DTMF-DATACALL"),
    ] {
        let (h, wire) = bridge(
            server.local_addr,
            &format!("proto={}", proto),
            "encode",
            SAMPLE.as_bytes(),
        );
        assert_eq!(
            header(&h, "X-Esoteric-Protocol").as_deref(),
            Some(canonical),
            "{}",
            proto
        );
        assert!(
            header(&h, "X-Trace-Id").is_none(),
            "{} encode faulted: {}",
            proto,
            h
        );
        let (h2, json) = bridge(
            server.local_addr,
            &format!("proto={}", proto),
            "decode",
            &wire,
        );
        assert!(
            header(&h2, "X-Trace-Id").is_none(),
            "{} decode faulted: {}",
            proto,
            h2
        );
        let text = String::from_utf8(json).unwrap();
        assert!(
            text.contains("\"order_id\":1999") && text.contains("Hyvää päivää"),
            "{}: {}",
            proto,
            text
        );
    }
    server.stop();
}

#[test]
fn wire_codecs_round_trip_and_rs_correction() {
    let server = start();
    for proto in [
        "reed-solomon",
        "lzw",
        "pcm",
        "dolby",
        "ac3",
        "painful-stack",
    ] {
        let (h, wire) = bridge(
            server.local_addr,
            &format!("proto={}", proto),
            "encode",
            SAMPLE.as_bytes(),
        );
        assert!(
            header(&h, "X-Trace-Id").is_none(),
            "{} encode faulted: {}",
            proto,
            h
        );
        if proto == "dolby" {
            assert_eq!(
                header(&h, "X-Noise-Reduction").as_deref(),
                Some("Dolby-B-style (unofficial emulation)")
            );
        }
        let (h2, back) = bridge(
            server.local_addr,
            &format!("proto={}", proto),
            "decode",
            &wire,
        );
        assert!(
            header(&h2, "X-Trace-Id").is_none(),
            "{} decode faulted: {}",
            proto,
            h2
        );
        assert_eq!(back, SAMPLE.as_bytes(), "{} round trip", proto);
    }

    // Reed-Solomon repairs corrupted bytes.
    let (_, mut wire) = bridge(server.local_addr, "proto=rs", "encode", SAMPLE.as_bytes());
    for i in [12, 20, 30, 40, 50] {
        wire[i] ^= 0x5A;
    }
    let (h, back) = bridge(server.local_addr, "proto=rs", "decode", &wire);
    assert_eq!(back, SAMPLE.as_bytes());
    assert_eq!(
        header(&h, "X-Reed-Solomon-Corrected-Symbols").as_deref(),
        Some("5")
    );

    // Garbage audio and unknown noise reduction become opaque faults.
    let (h, _) = bridge(server.local_addr, "proto=pcm", "decode", b"not a wav");
    assert!(header(&h, "X-Trace-Id").is_some());
    let (h, _) = bridge(
        server.local_addr,
        "proto=pcm&nr=dts",
        "encode",
        SAMPLE.as_bytes(),
    );
    assert!(header(&h, "X-Trace-Id").is_some());
    server.stop();
}

#[test]
fn esoteric_dates_without_y2k() {
    let server = start();
    let (h, body) = bridge(
        server.local_addr,
        "proto=dates&format=yymmdd",
        "encode",
        SAMPLE.as_bytes(),
    );
    let encoded = String::from_utf8(body).unwrap();
    assert!(
        encoded.contains("\"shipped\":\"000101\"") && encoded.contains("\"due\":\"991231\""),
        "{}",
        encoded
    );
    assert_eq!(header(&h, "X-Dates-Converted").as_deref(), Some("2"));
    assert!(header(&h, "X-Enterprise-Warnings")
        .unwrap()
        .contains("W-2000"));
    assert!(header(&h, "X-Y2K-Rollover-Verdict")
        .unwrap()
        .contains("1900-01-01"));

    // No Y2K window: 2000-01-01 comes back as 1900-01-01.
    let (_, back) = bridge(
        server.local_addr,
        "proto=y2k&format=yymmdd",
        "decode",
        encoded.as_bytes(),
    );
    assert!(String::from_utf8(back)
        .unwrap()
        .contains("\"shipped\":\"1900-01-01\""));

    let (_, julian) = bridge(
        server.local_addr,
        "proto=julian&format=julian",
        "encode",
        SAMPLE.as_bytes(),
    );
    assert!(String::from_utf8(julian)
        .unwrap()
        .contains("JULIAN 1999-12-19"));

    let (h, _) = bridge(
        server.local_addr,
        "proto=dates&format=stardate",
        "encode",
        SAMPLE.as_bytes(),
    );
    assert!(header(&h, "X-Trace-Id").is_some());
    server.stop();
}

#[test]
fn x500_and_nmt_reject_non_ascii_transcripts() {
    let server = start();
    for proto in ["x500", "nmt"] {
        let (_, wire) = bridge(
            server.local_addr,
            &format!("proto={}", proto),
            "encode",
            SAMPLE.as_bytes(),
        );
        // A high-bit byte used to be masked to 7 bits; now the transcript is refused.
        let mut tainted = wire.clone();
        tainted.insert(0, 0xC3);
        tainted.insert(1, 0xA9);
        let (h, _) = bridge(
            server.local_addr,
            &format!("proto={}", proto),
            "decode",
            &tainted,
        );
        assert!(
            header(&h, "X-Trace-Id").is_some(),
            "{} accepted a non-ASCII transcript: {}",
            proto,
            h
        );
    }
    server.stop();
}

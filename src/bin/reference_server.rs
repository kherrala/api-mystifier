//! Reference Clean Upstream REST/JSON Server (`reference-server`).
//!
//! A spotless, completely normal modern HTTP/1.1 REST/JSON inventory service
//! designed to sit behind `api-mystifier` so you can see real CRUD API traffic
//! survive the entire hostile enterprise gauntlet. The API itself lives in
//! `api_mystifier::reference_api`; this binary only serves it over TCP.
//!
//! Endpoints:
//!   GET    /api/v1/health
//!   GET    /api/v1/items
//!   POST   /api/v1/items          (creates a new item from JSON body)
//!   PUT    /api/v1/items/<id>     (updates an item)
//!   DELETE /api/v1/items/<id>     (deletes an item)

use api_mystifier::protocol::read_raw_http_request;
use api_mystifier::reference_api::ReferenceInventory;
use std::env;
use std::io::Write;
use std::net::TcpListener;
use std::sync::Arc;
use std::thread;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut listen = "127.0.0.1:9000".to_string();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--listen" {
            listen = args[i + 1].clone();
            i += 2;
        } else {
            i += 1;
        }
    }

    let api = Arc::new(ReferenceInventory::new());
    let listener = TcpListener::bind(&listen).expect("Failed to bind reference-server");

    println!("==================================================================");
    println!("  ACME CLEAN REST/JSON REFERENCE UPSTREAM SERVER");
    println!("  Listening on http://{}", listen);
    println!(
        "  Endpoints: GET /api/v1/health | GET/POST /api/v1/items | PUT/DELETE /api/v1/items/<id>"
    );
    println!("==================================================================");

    for incoming in listener.incoming().flatten() {
        let api = Arc::clone(&api);
        thread::spawn(move || {
            let mut stream = incoming;
            let Ok(req) = read_raw_http_request(&mut stream, 2 * 1024 * 1024) else {
                return;
            };
            let path = req.path_without_query();
            let corr = req.header("X-Correlation-Id").unwrap_or("-");
            println!(
                "[reference-server] {} {} (corr={}, {} body bytes)",
                req.method,
                path,
                corr,
                req.body.len()
            );
            let (status, reason, json) = api.handle(&req.method, path, &req.body);
            let resp = format!(
                "HTTP/1.1 {} {}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status,
                reason,
                json.len(),
                json
            );
            let _ = stream.write_all(resp.as_bytes());
        });
    }
}

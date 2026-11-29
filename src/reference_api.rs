//! Clean REST/JSON reference inventory API (the "innocent upstream").
//!
//! Used by the `reference-server` binary over TCP, and in-process when the proxy's upstream is
//! [`EMBEDDED_UPSTREAM`] (e.g. in the WebAssembly build that runs on Netlify).
//!
//! Endpoints: GET /api/v1/health · GET/POST /api/v1/items · PUT/DELETE /api/v1/items/<id>

use crate::broken_json::{emit_standard_json, parse_standard_json, JsonValue};
use std::sync::{Mutex, OnceLock};

/// Upstream address that routes to the in-process reference inventory instead of TCP.
pub const EMBEDDED_UPSTREAM: &str = "embedded";

#[derive(Debug, Clone)]
struct InventoryItem {
    id: u64,
    name: String,
    qty: i64,
    price: f64,
    active: bool,
}

impl InventoryItem {
    fn to_json(&self) -> JsonValue {
        JsonValue::Object(vec![
            ("id".to_string(), JsonValue::Int(self.id as i64)),
            ("name".to_string(), JsonValue::String(self.name.clone())),
            ("qty".to_string(), JsonValue::Int(self.qty)),
            ("price".to_string(), JsonValue::Float(self.price)),
            ("active".to_string(), JsonValue::Bool(self.active)),
        ])
    }
}

struct Store {
    next_id: u64,
    items: Vec<InventoryItem>,
}

impl Store {
    fn seeded() -> Self {
        Self {
            next_id: 3,
            items: vec![
                InventoryItem {
                    id: 1,
                    name: "IBM 3270 Terminal Keyboard".to_string(),
                    qty: 12,
                    price: 499.95,
                    active: true,
                },
                InventoryItem {
                    id: 2,
                    name: "9-Track Archival Magnetic Tape".to_string(),
                    qty: 99,
                    price: 19.5,
                    active: true,
                },
            ],
        }
    }
}

pub struct ReferenceInventory {
    store: Mutex<Store>,
}

impl Default for ReferenceInventory {
    fn default() -> Self {
        Self::new()
    }
}

impl ReferenceInventory {
    pub fn new() -> Self {
        Self {
            store: Mutex::new(Store::seeded()),
        }
    }

    /// The process-wide instance used by the embedded upstream.
    pub fn global() -> &'static ReferenceInventory {
        static GLOBAL: OnceLock<ReferenceInventory> = OnceLock::new();
        GLOBAL.get_or_init(ReferenceInventory::new)
    }

    /// Handle one REST call; returns (status, reason, JSON body text).
    pub fn handle(&self, method: &str, path: &str, body: &[u8]) -> (u16, &'static str, String) {
        let (status, reason, payload) = match (method, path) {
            ("GET", "/api/v1/health") => (
                200,
                "OK",
                JsonValue::Object(vec![
                    (
                        "service".to_string(),
                        JsonValue::String("acme-inventory-api".to_string()),
                    ),
                    (
                        "status".to_string(),
                        JsonValue::String("healthy".to_string()),
                    ),
                    ("rest_compliant".to_string(), JsonValue::Bool(true)),
                ]),
            ),
            ("GET", "/api/v1/items") => {
                let guard = self.store.lock().unwrap_or_else(|e| e.into_inner());
                let list = guard.items.iter().map(InventoryItem::to_json).collect();
                (
                    200,
                    "OK",
                    JsonValue::Object(vec![
                        (
                            "count".to_string(),
                            JsonValue::Int(guard.items.len() as i64),
                        ),
                        ("items".to_string(), JsonValue::Array(list)),
                    ]),
                )
            }
            ("POST", "/api/v1/items") => {
                let body_str = String::from_utf8_lossy(body);
                match parse_standard_json(&body_str) {
                    Ok(JsonValue::Object(fields)) => {
                        let name = find_str(&fields, "name")
                            .unwrap_or_else(|| "Unnamed Widget".to_string());
                        let qty = find_int(&fields, "qty").unwrap_or(1);
                        let price = find_float(&fields, "price").unwrap_or(9.99);
                        let active = find_bool(&fields, "active").unwrap_or(true);
                        let mut guard = self.store.lock().unwrap_or_else(|e| e.into_inner());
                        let id = guard.next_id;
                        guard.next_id += 1;
                        let item = InventoryItem {
                            id,
                            name,
                            qty,
                            price,
                            active,
                        };
                        guard.items.push(item.clone());
                        (
                            201,
                            "Created",
                            JsonValue::Object(vec![
                                ("created".to_string(), JsonValue::Bool(true)),
                                ("item".to_string(), item.to_json()),
                            ]),
                        )
                    }
                    _ => (
                        400,
                        "Bad Request",
                        JsonValue::Object(vec![(
                            "error".to_string(),
                            JsonValue::String("Expected JSON object".to_string()),
                        )]),
                    ),
                }
            }
            ("PUT", p) if p.starts_with("/api/v1/items/") => {
                let id = p
                    .trim_start_matches("/api/v1/items/")
                    .parse::<u64>()
                    .unwrap_or(0);
                let body_str = String::from_utf8_lossy(body);
                if let Ok(JsonValue::Object(fields)) = parse_standard_json(&body_str) {
                    let mut guard = self.store.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(item) = guard.items.iter_mut().find(|x| x.id == id) {
                        if let Some(n) = find_str(&fields, "name") {
                            item.name = n;
                        }
                        if let Some(q) = find_int(&fields, "qty") {
                            item.qty = q;
                        }
                        if let Some(pr) = find_float(&fields, "price") {
                            item.price = pr;
                        }
                        if let Some(a) = find_bool(&fields, "active") {
                            item.active = a;
                        }
                        (200, "OK", item.to_json())
                    } else {
                        (
                            404,
                            "Not Found",
                            JsonValue::Object(vec![(
                                "error".to_string(),
                                JsonValue::String("Item not found".to_string()),
                            )]),
                        )
                    }
                } else {
                    (
                        400,
                        "Bad Request",
                        JsonValue::Object(vec![(
                            "error".to_string(),
                            JsonValue::String("Invalid JSON".to_string()),
                        )]),
                    )
                }
            }
            ("DELETE", p) if p.starts_with("/api/v1/items/") => {
                let id = p
                    .trim_start_matches("/api/v1/items/")
                    .parse::<u64>()
                    .unwrap_or(0);
                let mut guard = self.store.lock().unwrap_or_else(|e| e.into_inner());
                let before = guard.items.len();
                guard.items.retain(|x| x.id != id);
                (
                    200,
                    "OK",
                    JsonValue::Object(vec![
                        (
                            "deleted".to_string(),
                            JsonValue::Bool(guard.items.len() < before),
                        ),
                        ("id".to_string(), JsonValue::Int(id as i64)),
                    ]),
                )
            }
            _ => (
                404,
                "Not Found",
                JsonValue::Object(vec![(
                    "error".to_string(),
                    JsonValue::String(format!("Unknown endpoint {} {}", method, path)),
                )]),
            ),
        };

        (status, reason, emit_standard_json(&payload))
    }
}

fn find_str(fields: &[(String, JsonValue)], key: &str) -> Option<String> {
    fields.iter().find_map(|(k, v)| match (k.as_str(), v) {
        (kk, JsonValue::String(s)) if kk == key => Some(s.clone()),
        _ => None,
    })
}

fn find_int(fields: &[(String, JsonValue)], key: &str) -> Option<i64> {
    fields.iter().find_map(|(k, v)| match (k.as_str(), v) {
        (kk, JsonValue::Int(n)) if kk == key => Some(*n),
        _ => None,
    })
}

fn find_float(fields: &[(String, JsonValue)], key: &str) -> Option<f64> {
    fields.iter().find_map(|(k, v)| match (k.as_str(), v) {
        (kk, JsonValue::Float(f)) if kk == key => Some(*f),
        (kk, JsonValue::Int(n)) if kk == key => Some(*n as f64),
        _ => None,
    })
}

fn find_bool(fields: &[(String, JsonValue)], key: &str) -> Option<bool> {
    fields.iter().find_map(|(k, v)| match (k.as_str(), v) {
        (kk, JsonValue::Bool(b)) if kk == key => Some(*b),
        _ => None,
    })
}

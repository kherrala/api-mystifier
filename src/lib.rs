//! **API Mystifier** — A high-performance Rust reverse proxy engineered to turn any clean,
//! modern REST/JSON API into an intolerable 1999 enterprise integration nightmare.

pub mod apl_middleware;
pub mod broken_json;
pub mod catalog;
pub mod config;
pub mod crypto;
pub mod encoding;
pub mod esoteric_dates;
pub mod esoteric_wire;
pub mod esoteric_wire_ext;
pub mod legacy_net;
pub mod machine_words;
pub mod middleware_common;
pub mod mw_abap;
pub mod mw_cfml;
pub mod mw_perl;
pub mod mw_vbscript;
pub mod platform;
pub mod pqtls;
pub mod protocol;
pub mod proxy;
pub mod ratelimit;
pub mod reference_api;
pub mod session;
pub mod soap_xmldsig;
pub mod sudoku;
pub mod upstream;
#[cfg(target_arch = "wasm32")]
pub mod wasm_api;
pub mod wire_codecs;
pub mod xmpp;

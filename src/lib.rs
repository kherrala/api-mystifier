//! **API Mystifier** — A high-performance Rust reverse proxy engineered to turn any clean,
//! modern REST/JSON API into an intolerable 1999 enterprise integration nightmare.

pub mod apl_middleware;
pub mod broken_json;
pub mod catalog;
pub mod config;
pub mod crypto;
pub mod encoding;
pub mod esoteric_wire;
pub mod pqtls;
pub mod protocol;
pub mod proxy;
pub mod ratelimit;
pub mod session;
pub mod soap_xmldsig;
pub mod sudoku;
pub mod upstream;

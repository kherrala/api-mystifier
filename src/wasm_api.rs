//! WebAssembly interface: the whole proxy as a pure function from raw HTTP request bytes to raw
//! HTTP response bytes, for the Netlify Function shim (`netlify/functions/mystifier.mjs`).
//!
//! Plain C ABI, no wasm-bindgen (the crate has zero dependencies). Exports:
//!
//! - `mystifier_alloc(len) -> ptr` / `mystifier_free(ptr, len)`: guest memory for the host.
//! - `mystifier_init(args_ptr, args_len) -> i32`: NUL-separated `api-mystifier` CLI flags.
//!   Returns 0, or the length of an error message readable via `mystifier_take_error`.
//! - `mystifier_handle(req_ptr, req_len, peer_ptr, peer_len) -> u64`: one request. Returns
//!   `(ptr << 32) | len` of a response buffer the host must release with `mystifier_free`.
//!
//! Imports (module `env`): the clock and entropy functions in `crate::platform`, and
//! `host_http_request` / `host_http_take` in `crate::upstream`.

use crate::config::ProxyConfig;
use crate::proxy::InMemoryGateway;
use std::net::SocketAddr;
use std::sync::{Mutex, OnceLock};

static GATEWAY: OnceLock<InMemoryGateway> = OnceLock::new();
static LAST_ERROR: Mutex<Vec<u8>> = Mutex::new(Vec::new());

fn leak(mut bytes: Vec<u8>) -> (*mut u8, usize) {
    bytes.shrink_to_fit();
    let len = bytes.len();
    let ptr = bytes.as_mut_ptr();
    std::mem::forget(bytes);
    (ptr, len)
}

#[no_mangle]
pub extern "C" fn mystifier_alloc(len: usize) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(len.max(1));
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

/// # Safety
/// `ptr`/`len` must come from `mystifier_alloc(len)` or a `mystifier_handle` result.
#[no_mangle]
pub unsafe extern "C" fn mystifier_free(ptr: *mut u8, len: usize) {
    if !ptr.is_null() {
        drop(Vec::from_raw_parts(ptr, 0, len.max(1)));
    }
}

/// # Safety
/// `args_ptr` must point to `args_len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn mystifier_init(args_ptr: *const u8, args_len: usize) -> i32 {
    let raw = std::slice::from_raw_parts(args_ptr, args_len);
    let args: Vec<String> = String::from_utf8_lossy(raw)
        .split('\0')
        .filter(|a| !a.is_empty())
        .map(str::to_string)
        .collect();
    match ProxyConfig::from_cli_args(&args) {
        Ok(cfg) => {
            // A second init keeps the first gateway (and its sessions and traces).
            let _ = GATEWAY.set(InMemoryGateway::new(cfg));
            0
        }
        Err(e) => {
            let mut last = LAST_ERROR.lock().unwrap_or_else(|p| p.into_inner());
            *last = e.into_bytes();
            last.len().max(1) as i32
        }
    }
}

/// # Safety
/// `dst` must have room for the length `mystifier_init` returned.
#[no_mangle]
pub unsafe extern "C" fn mystifier_take_error(dst: *mut u8) {
    let last = LAST_ERROR.lock().unwrap_or_else(|p| p.into_inner());
    std::ptr::copy_nonoverlapping(last.as_ptr(), dst, last.len());
}

/// # Safety
/// `req_ptr`/`peer_ptr` must point to `req_len`/`peer_len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn mystifier_handle(
    req_ptr: *const u8,
    req_len: usize,
    peer_ptr: *const u8,
    peer_len: usize,
) -> u64 {
    let gateway = GATEWAY.get_or_init(|| InMemoryGateway::new(ProxyConfig::default()));
    let raw = std::slice::from_raw_parts(req_ptr, req_len);
    let peer_text = String::from_utf8_lossy(std::slice::from_raw_parts(peer_ptr, peer_len));
    let peer: SocketAddr = peer_text
        .parse()
        .or_else(|_| format!("{}:0", peer_text).parse())
        .unwrap_or_else(|_| SocketAddr::from(([203, 0, 113, 1], 0)));
    let (ptr, len) = leak(gateway.handle(raw, peer));
    ((ptr as u64) << 32) | (len as u64)
}

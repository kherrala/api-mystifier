//! ABAP (SAP R/3 4.6C subset) request-middleware interpreter.
//!
//! A faithful Rust port of `runAbapMiddleware` from `netlify/lib/legacy_middleware.mjs`.
//! The interpreter is hand-written and sandboxed:
//!
//! - no regular expressions anywhere; `CP`/`NP` wildcards use a linear two-pointer matcher,
//! - script <= 8 KiB and <= 200 lines, <= 10,000 evaluation steps (every statement, loop
//!   iteration, expression node and condition node costs one step),
//! - string values are capped at 4096 UTF-16 code units, nesting at 64 levels,
//! - header names must match `X-[A-Za-z0-9-]{1,60}`, values are reduced to <= 256
//!   printable ASCII characters, at most 16 headers,
//! - script problems never panic: every entry point returns a [`MiddlewareResult`].
//!
//! Strings are handled as UTF-16 code units and numbers as IEEE doubles, exactly like the
//! JavaScript reference, so lengths, truncation, rounding and number formatting agree.

use std::collections::HashMap;

use crate::middleware_common::{
    MiddlewareError, MiddlewareOutcome, MiddlewareRequest, MiddlewareResult,
};

use self::js::{u, U16};

/// The sample policy served by `GET /cgi-bin/middleware.abap` (identical to the JS `ABAP_SAMPLE`).
pub const SAMPLE: &str = r#"REPORT zmystifier_request_policy.
* Transport MYSK900042 -- approved by the CAB on 31.12.1999, client 800
DATA: lv_agent TYPE string,
      lv_verb  TYPE c LENGTH 4,     " OPTIONS becomes OPTI, by design
      lv_path  TYPE string,
      lv_len   TYPE i,
      lv_tag   TYPE string.
lv_agent = request-agent.
TRANSLATE lv_agent TO LOWER CASE.
IF lv_agent CP 'curl/*'.
  MESSAGE 'Command-line clients require SAP GUI 4.6C' TYPE 'E'.
ENDIF.
MOVE request-method TO lv_verb.
lv_path = request-path.
REPLACE ALL OCCURRENCES OF '/api' IN lv_path WITH '/sap/bc/bsp'.
lv_len = STRLEN( request-body ).
CONCATENATE 'MANDT-800' lv_verb INTO lv_tag SEPARATED BY '/'.
CALL METHOD response->set_header_field
  EXPORTING name = 'X-ABAP-Client-Verb' value = lv_tag.
response->set_header_field( name = 'X-ABAP-BSP-Path' value = lv_path ).
IF request-body NS 'SCHEMA-REV'.
  WRITE: / 'Body lacks SCHEMA-REV marker; tolerated until Q3/2000'.
ENDIF.
WRITE: / 'Payload bytes:', lv_len."#;

/// Shared limits of the legacy middleware runtimes (JS `LEGACY_LIMITS`).
pub mod limits {
    pub const SCRIPT_BYTES: usize = 8192;
    pub const LINES: usize = 200;
    pub const STEPS: u32 = 10000;
    pub const VALUE: usize = 4096;
    pub const HEADERS: usize = 16;
    pub const HEADER_VALUE: usize = 256;
    pub const REWRITE_PATH: usize = 256;
    pub const REJECTION: usize = 512;
    pub const TRACE_ENTRIES: usize = 200;
    pub const TRACE_CHARS: usize = 65536;
    pub const NESTING: usize = 64;
}
use self::limits as lim;

/// Error-code catalogue of the legacy middleware runtimes (JS `LEGACY_ERROR_CODES`).
pub const ERROR_CODES: &[(&str, &str)] = &[
    ("E-4701", "Middleware script exceeds the mainframe allocation (8 KiB / 200 lines)"),
    ("E-4702", "Middleware script failed compilation (syntax error)"),
    ("E-4703", "Variable used without declaration (Option Explicit / DATA) or undefined"),
    ("E-4704", "Evaluation step budget exhausted (10,000 steps)"),
    ("E-4705", "Response header refused (name must match X-[A-Za-z0-9-]{1,60}; at most 16 headers)"),
    ("E-4706", "Runtime error (type mismatch, overflow, division by zero, invalid argument)"),
    ("E-4707", "Unknown function, object, member, method or class"),
    ("E-4708", "Statement, type or tag not approved for the supported language subset"),
    ("E-4709", "Path rewrite refused (must start with '/', printable ASCII without spaces, <= 256 chars)"),
    ("E-4710", "Request rejected by VBScript middleware (Err.Raise / Response.Status >= 400)"),
    ("E-4720", "Request rejected by ABAP middleware (MESSAGE TYPE E/A/X / RAISE EXCEPTION)"),
    ("E-4730", "Request rejected by CFML middleware (cfthrow / cfabort showerror / cfheader statuscode >= 400)"),
    ("E-4799", "Internal interpreter fault"),
];

/// Run an ABAP middleware report against a request.
pub fn run(script: &str, req: &MiddlewareRequest) -> MiddlewareResult {
    run_detailed(script, req).result
}

/// Full result of a run, including the trace and step count that the JS reference also
/// reports for failed runs (the shared [`MiddlewareError`] has no room for them).
#[derive(Debug, Clone)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct Detailed {
    pub result: MiddlewareResult,
    pub trace: Vec<String>,
    pub steps: u32,
}

type R<T> = Result<T, MiddlewareError>;

fn lerr(code: &'static str, message: String, line: Option<usize>) -> MiddlewareError {
    MiddlewareError {
        code,
        message,
        line,
    }
}
fn syn(msg: String, line: usize) -> MiddlewareError {
    lerr(
        "E-4702",
        format!("Syntax error in program ZMYSTIFIER: {msg}"),
        Some(line),
    )
}

// ============================================================================
// JavaScript string / number semantics
// ============================================================================

/// Helpers that reproduce ECMAScript string (UTF-16) and number semantics.
pub(crate) mod js {
    pub(crate) type U16 = Vec<u16>;

    pub(crate) fn u(s: &str) -> U16 {
        s.encode_utf16().collect()
    }
    pub(crate) fn st(v: &[u16]) -> String {
        String::from_utf16_lossy(v)
    }
    /// ECMAScript WhiteSpace + LineTerminator (what `trim()` and `\s` use).
    pub(crate) fn is_ws(c: u16) -> bool {
        matches!(
            c,
            0x09..=0x0D | 0x20 | 0xA0 | 0x1680 | 0x2000..=0x200A | 0x2028 | 0x2029 | 0x202F | 0x205F | 0x3000 | 0xFEFF
        )
    }
    /// Characters a regex `.` does not match.
    pub(crate) fn is_lt(c: u16) -> bool {
        matches!(c, 0x0A | 0x0D | 0x2028 | 0x2029)
    }
    pub(crate) fn is_word(c: u16) -> bool {
        matches!(c, 0x30..=0x39 | 0x41..=0x5A | 0x61..=0x7A | 0x5F)
    }
    pub(crate) fn trim(v: &[u16]) -> &[u16] {
        let mut b = 0;
        let mut e = v.len();
        while b < e && is_ws(v[b]) {
            b += 1;
        }
        while e > b && is_ws(v[e - 1]) {
            e -= 1;
        }
        &v[b..e]
    }
    pub(crate) fn trim_start(v: &[u16]) -> &[u16] {
        let mut b = 0;
        while b < v.len() && is_ws(v[b]) {
            b += 1;
        }
        &v[b..]
    }
    pub(crate) fn eq_ascii(v: &[u16], s: &str) -> bool {
        v.len() == s.len() && v.iter().zip(s.bytes()).all(|(a, b)| *a == b as u16)
    }
    pub(crate) fn starts_ascii(v: &[u16], at: usize, s: &str) -> bool {
        at <= v.len()
            && v.len() - at >= s.len()
            && v[at..].iter().zip(s.bytes()).all(|(a, b)| *a == b as u16)
    }
    pub(crate) fn at(v: &[u16], i: usize) -> Option<u16> {
        v.get(i).copied()
    }
    /// `String.prototype.indexOf`.
    pub(crate) fn index_of(hay: &[u16], needle: &[u16], from: usize) -> Option<usize> {
        let from = from.min(hay.len());
        if needle.is_empty() {
            return Some(from);
        }
        if needle.len() > hay.len() {
            return None;
        }
        (from..=hay.len() - needle.len()).find(|&k| &hay[k..k + needle.len()] == needle)
    }
    /// `s.slice(0, n)` when longer.
    pub(crate) fn cap(mut v: U16, n: usize) -> U16 {
        v.truncate(n);
        v
    }
    pub(crate) fn concat(parts: &[&[u16]]) -> U16 {
        let mut out = Vec::with_capacity(parts.iter().map(|p| p.len()).sum());
        for p in parts {
            out.extend_from_slice(p);
        }
        out
    }

    /// `toUpperCase()` / `toLowerCase()` (lone surrogates are left untouched).
    pub(crate) fn map_case(v: &[u16], upper: bool) -> U16 {
        if v.iter().all(|&c| c < 0x80) {
            return v
                .iter()
                .map(|&c| {
                    let b = c as u8;
                    (if upper {
                        b.to_ascii_uppercase()
                    } else {
                        b.to_ascii_lowercase()
                    }) as u16
                })
                .collect();
        }
        let mut out = Vec::with_capacity(v.len());
        let mut run = String::new();
        let flush = |run: &mut String, out: &mut U16| {
            if !run.is_empty() {
                let m = if upper {
                    run.to_uppercase()
                } else {
                    run.to_lowercase()
                };
                out.extend(m.encode_utf16());
                run.clear();
            }
        };
        for r in char::decode_utf16(v.iter().copied()) {
            match r {
                Ok(c) => run.push(c),
                Err(e) => {
                    flush(&mut run, &mut out);
                    out.push(e.unpaired_surrogate());
                }
            }
        }
        flush(&mut run, &mut out);
        out
    }
    pub(crate) fn lower(v: &[u16]) -> U16 {
        map_case(v, false)
    }
    pub(crate) fn upper(v: &[u16]) -> U16 {
        map_case(v, true)
    }

    /// Code-point items of a string (`[...s]`): each item is one BMP unit, a surrogate pair
    /// or a lone surrogate.
    pub(crate) fn code_points(v: &[u16]) -> Vec<&[u16]> {
        let mut out = Vec::with_capacity(v.len());
        let mut i = 0;
        while i < v.len() {
            let c = v[i];
            let pair = (0xD800..0xDC00).contains(&c)
                && i + 1 < v.len()
                && (0xDC00..0xE000).contains(&v[i + 1]);
            let n = if pair { 2 } else { 1 };
            out.push(&v[i..i + n]);
            i += n;
        }
        out
    }

    // ---- numbers ----------------------------------------------------------

    /// `String(x)` / `Number.prototype.toString()`.
    pub(crate) fn num_to_string(x: f64) -> String {
        if x.is_nan() {
            return "NaN".into();
        }
        if x == 0.0 {
            return "0".into();
        }
        if x.is_infinite() {
            return if x > 0.0 {
                "Infinity".into()
            } else {
                "-Infinity".into()
            };
        }
        let e = format!("{:e}", x.abs());
        let (m, ex) = e.split_once('e').unwrap_or((e.as_str(), "0"));
        let exp: i64 = ex.parse().unwrap_or(0);
        let digits: String = m.chars().filter(|c| *c != '.').collect();
        let k = digits.len() as i64;
        let n = exp + 1;
        let body = if k <= n && n <= 21 {
            let mut s = digits.clone();
            s.push_str(&"0".repeat((n - k) as usize));
            s
        } else if 0 < n && n <= 21 {
            format!("{}.{}", &digits[..n as usize], &digits[n as usize..])
        } else if -6 < n && n <= 0 {
            format!("0.{}{}", "0".repeat((-n) as usize), digits)
        } else {
            let e1 = n - 1;
            let sign = if e1 >= 0 { '+' } else { '-' };
            let mant = if k == 1 {
                digits.clone()
            } else {
                format!("{}.{}", &digits[..1], &digits[1..])
            };
            format!("{mant}e{sign}{}", e1.abs())
        };
        if x < 0.0 {
            format!("-{body}")
        } else {
            body
        }
    }

    /// Adds one to a decimal digit string (returns true when it grew by a digit).
    fn incr_digits(d: &mut Vec<u8>) -> bool {
        for k in (0..d.len()).rev() {
            if d[k] == b'9' {
                d[k] = b'0';
            } else {
                d[k] += 1;
                return false;
            }
        }
        d.insert(0, b'1');
        true
    }

    /// `Number.prototype.toFixed(f)` (exact, ties rounded up like ECMAScript).
    pub(crate) fn to_fixed(x: f64, f: usize) -> String {
        if !x.is_finite() || x.abs() >= 1e21 {
            return num_to_string(x);
        }
        let neg = x < 0.0;
        let a = x.abs();
        let s = format!("{:.1100}", a);
        let (ip, fp) = s.split_once('.').unwrap_or((s.as_str(), ""));
        let fpb = fp.as_bytes();
        let mut digits: Vec<u8> = ip.bytes().collect();
        for k in 0..f {
            digits.push(*fpb.get(k).unwrap_or(&b'0'));
        }
        if fpb.get(f).copied().unwrap_or(b'0') >= b'5' {
            incr_digits(&mut digits);
        }
        let mut txt = String::from_utf8_lossy(&digits).into_owned();
        if f > 0 {
            while txt.len() < f + 1 {
                txt.insert(0, '0');
            }
            txt.insert(txt.len() - f, '.');
        }
        // strip redundant leading zeros of the integer part
        while txt.len() > 1 && txt.starts_with('0') && !txt[1..].starts_with('.') {
            txt.remove(0);
        }
        if neg {
            format!("-{txt}")
        } else {
            txt
        }
    }

    /// `Number(x.toPrecision(p))` for finite x.
    pub(crate) fn round_precision(x: f64, p: usize) -> f64 {
        if !x.is_finite() || x == 0.0 || p == 0 {
            return x;
        }
        let s = format!("{:.1100e}", x.abs());
        let (m, ex) = s.split_once('e').unwrap_or((s.as_str(), "0"));
        let mut exp: i64 = ex.parse().unwrap_or(0);
        let all: Vec<u8> = m.bytes().filter(|c| *c != b'.').collect();
        let mut d: Vec<u8> = all.iter().take(p).copied().collect();
        while d.len() < p {
            d.push(b'0');
        }
        if all.get(p).copied().unwrap_or(b'0') >= b'5' && incr_digits(&mut d) {
            d.pop();
            exp += 1;
        }
        let txt = format!("{}e{}", String::from_utf8_lossy(&d), exp - (p as i64 - 1));
        let v: f64 = txt.parse().unwrap_or(x.abs());
        if x < 0.0 {
            -v
        } else {
            v
        }
    }

    /// ECMAScript `StringToNumber` (what `Number(str)` does).
    pub(crate) fn string_to_number(v: &[u16]) -> f64 {
        let t = trim(v);
        if t.is_empty() {
            return 0.0;
        }
        if t.iter().any(|&c| c >= 0x80) {
            return f64::NAN;
        }
        let s: String = t.iter().map(|&c| c as u8 as char).collect();
        let b = s.as_bytes();
        if b.len() > 2 && b[0] == b'0' {
            let radix = match b[1] {
                b'x' | b'X' => 16,
                b'o' | b'O' => 8,
                b'b' | b'B' => 2,
                _ => 0,
            };
            if radix != 0 {
                let mut acc = 0f64;
                for &c in &b[2..] {
                    match (c as char).to_digit(radix) {
                        Some(dg) => acc = acc * radix as f64 + dg as f64,
                        None => return f64::NAN,
                    }
                }
                if b.len() - 2 <= 26 {
                    // exact for radix 16 up to 104 bits: recompute via u128 for correct rounding
                    if let Ok(n) = u128::from_str_radix(&s[2..], radix) {
                        return n as f64;
                    }
                }
                return acc;
            }
        }
        let body = s.strip_prefix(['+', '-']).unwrap_or(&s);
        if body == "Infinity" {
            return if s.starts_with('-') {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            };
        }
        // StrUnsignedDecimalLiteral
        let bb = body.as_bytes();
        let mut i = 0;
        let int_start = i;
        while i < bb.len() && bb[i].is_ascii_digit() {
            i += 1;
        }
        let int_digits = i - int_start;
        let mut frac_digits = 0;
        if i < bb.len() && bb[i] == b'.' {
            i += 1;
            let fs = i;
            while i < bb.len() && bb[i].is_ascii_digit() {
                i += 1;
            }
            frac_digits = i - fs;
        }
        if int_digits == 0 && frac_digits == 0 {
            return f64::NAN;
        }
        if i < bb.len() && (bb[i] == b'e' || bb[i] == b'E') {
            i += 1;
            if i < bb.len() && (bb[i] == b'+' || bb[i] == b'-') {
                i += 1;
            }
            let es = i;
            while i < bb.len() && bb[i].is_ascii_digit() {
                i += 1;
            }
            if i == es {
                return f64::NAN;
            }
        }
        if i != bb.len() {
            return f64::NAN;
        }
        let mut txt = body.to_string();
        if txt.starts_with('.') {
            txt.insert(0, '0');
        }
        let v: f64 = txt.parse().unwrap_or(f64::NAN);
        if s.starts_with('-') {
            -v
        } else {
            v
        }
    }

    /// ECMAScript `ToIntegerOrInfinity` of an already numeric value.
    pub(crate) fn to_integer(x: f64) -> f64 {
        if x.is_nan() {
            0.0
        } else {
            x.trunc() + 0.0
        }
    }

    /// `String.prototype.substr(start, length)`.
    pub(crate) fn substr(v: &[u16], start: f64, length: Option<f64>) -> U16 {
        let size = v.len() as f64;
        let mut s = to_integer(start);
        if s == f64::NEG_INFINITY {
            s = 0.0;
        } else if s < 0.0 {
            s = (size + s).max(0.0);
        } else {
            s = s.min(size);
        }
        let l = match length {
            None => size,
            Some(l) => to_integer(l).clamp(0.0, size),
        };
        let e = (s + l).min(size);
        if s >= e {
            return Vec::new();
        }
        v[s as usize..e as usize].to_vec()
    }

    // ---- Math.pow: V8's port of fdlibm __ieee754_pow (src/base/ieee754.cc) ------------

    fn hi(x: f64) -> i32 {
        (x.to_bits() >> 32) as u32 as i32
    }
    fn lo(x: f64) -> u32 {
        x.to_bits() as u32
    }
    fn with_lo(x: f64, l: u32) -> f64 {
        f64::from_bits((x.to_bits() & 0xFFFF_FFFF_0000_0000) | l as u64)
    }
    fn with_hi(x: f64, h: i32) -> f64 {
        f64::from_bits(((h as u32 as u64) << 32) | (x.to_bits() & 0xFFFF_FFFF))
    }

    #[allow(clippy::excessive_precision)]
    fn scalbn(mut x: f64, n: i32) -> f64 {
        const TWO54: f64 = 1.80143985094819840000e+16;
        const TWOM54: f64 = 5.55111512312578270212e-17;
        const HUGE: f64 = 1.0e+300;
        const TINY: f64 = 1.0e-300;
        let mut hx = hi(x);
        let lx = lo(x);
        let mut k = (hx & 0x7ff00000) >> 20;
        if k == 0 {
            if (lx | (hx & 0x7fffffff) as u32) == 0 {
                return x;
            }
            x *= TWO54;
            hx = hi(x);
            k = ((hx & 0x7ff00000) >> 20) - 54;
            if n < -50000 {
                return TINY * x;
            }
        }
        if k == 0x7ff {
            return x + x;
        }
        let k = k.wrapping_add(n);
        if k > 0x7fe {
            return HUGE * HUGE.copysign(x);
        }
        if k > 0 {
            return with_hi(x, (hx & 0x800fffffu32 as i32) | (k << 20));
        }
        if k <= -54 {
            if n > 50000 {
                return HUGE * HUGE.copysign(x);
            }
            return TINY * TINY.copysign(x);
        }
        let k = k + 54;
        with_hi(x, (hx & 0x800fffffu32 as i32) | (k << 20)) * TWOM54
    }

    #[allow(
        clippy::excessive_precision,
        clippy::approx_constant,
        clippy::eq_op,
        clippy::many_single_char_names
    )]
    pub(crate) fn pow(x: f64, y: f64) -> f64 {
        const BP: [f64; 2] = [1.0, 1.5];
        const DP_H: [f64; 2] = [0.0, 5.84962487220764160156e-01];
        const DP_L: [f64; 2] = [0.0, 1.35003920212974897128e-08];
        const TWO53: f64 = 9007199254740992.0;
        const HUGE: f64 = 1.0e300;
        const TINY: f64 = 1.0e-300;
        const L1: f64 = 5.99999999999994648725e-01;
        const L2: f64 = 4.28571428578550184252e-01;
        const L3: f64 = 3.33333329818377432918e-01;
        const L4: f64 = 2.72728123808534006489e-01;
        const L5: f64 = 2.30660745775561754067e-01;
        const L6: f64 = 2.06975017800338417784e-01;
        const P1: f64 = 1.66666666666666019037e-01;
        const P2: f64 = -2.77777777770155933842e-03;
        const P3: f64 = 6.61375632143793436117e-05;
        const P4: f64 = -1.65339022054652515390e-06;
        const P5: f64 = 4.13813679705723846039e-08;
        const LG2: f64 = 6.93147180559945286227e-01;
        const LG2_H: f64 = 6.93147182464599609375e-01;
        const LG2_L: f64 = -1.90465429995776804525e-09;
        const OVT: f64 = 8.0085662595372944372e-17;
        const CP: f64 = 9.61796693925975554329e-01;
        const CP_H: f64 = 9.61796700954437255859e-01;
        const CP_L: f64 = -7.02846165095275826516e-09;
        const IVLN2: f64 = 1.44269504088896338700e+00;
        const IVLN2_H: f64 = 1.44269502162933349609e+00;
        const IVLN2_L: f64 = 1.92596299112661746887e-08;

        let hx = hi(x);
        let lx = lo(x);
        let hy = hi(y);
        let ly = lo(y);
        let mut ix = hx & 0x7fffffff;
        let iy = hy & 0x7fffffff;

        if (iy as u32 | ly) == 0 {
            return 1.0;
        }
        if ix > 0x7ff00000
            || (ix == 0x7ff00000 && lx != 0)
            || iy > 0x7ff00000
            || (iy == 0x7ff00000 && ly != 0)
        {
            return x + y;
        }
        let mut yisint = 0;
        if hx < 0 {
            if iy >= 0x43400000 {
                yisint = 2;
            } else if iy >= 0x3ff00000 {
                let k = (iy >> 20) - 0x3ff;
                if k > 20 {
                    let j = ly.wrapping_shr((52 - k) as u32);
                    if j.wrapping_shl((52 - k) as u32) == ly {
                        yisint = 2 - (j & 1) as i32;
                    }
                } else if ly == 0 {
                    let j = iy.wrapping_shr((20 - k) as u32);
                    if j.wrapping_shl((20 - k) as u32) == iy {
                        yisint = 2 - (j & 1);
                    }
                }
            }
        }
        if ly == 0 {
            if iy == 0x7ff00000 {
                if ((ix - 0x3ff00000) as u32 | lx) == 0 {
                    return y - y;
                } else if ix >= 0x3ff00000 {
                    return if hy >= 0 { y } else { 0.0 };
                } else {
                    return if hy < 0 { -y } else { 0.0 };
                }
            }
            if iy == 0x3ff00000 {
                return if hy < 0 { 1.0 / x } else { x };
            }
            if hy == 0x40000000 {
                return x * x;
            }
            if hy == 0x3fe00000 && hx >= 0 {
                return x.sqrt();
            }
        }
        let mut ax = x.abs();
        if lx == 0 && (ix == 0x7ff00000 || ix == 0 || ix == 0x3ff00000) {
            let mut z = ax;
            if hy < 0 {
                z = 1.0 / z;
            }
            if hx < 0 {
                if ((ix - 0x3ff00000) | yisint) == 0 {
                    z = (z - z) / (z - z);
                } else if yisint == 1 {
                    z = -z;
                }
            }
            return z;
        }
        // C: n = (hx>>31)+1 with an arithmetic shift: 0 for negative x, 1 otherwise.
        let n: i32 = if hx < 0 { 0 } else { 1 };
        if (n | yisint) == 0 {
            return (x - x) / (x - x);
        }
        let mut s = 1.0;
        if (n | (yisint - 1)) == 0 {
            s = -1.0;
        }
        let t1: f64;
        let t2: f64;
        if iy > 0x41e00000 {
            if iy > 0x43f00000 {
                if ix <= 0x3fefffff {
                    return if hy < 0 { HUGE * HUGE } else { TINY * TINY };
                }
                if ix >= 0x3ff00000 {
                    return if hy > 0 { HUGE * HUGE } else { TINY * TINY };
                }
            }
            if ix < 0x3fefffff {
                return if hy < 0 {
                    s * HUGE * HUGE
                } else {
                    s * TINY * TINY
                };
            }
            if ix > 0x3ff00000 {
                return if hy > 0 {
                    s * HUGE * HUGE
                } else {
                    s * TINY * TINY
                };
            }
            let t = ax - 1.0;
            let w = (t * t) * (0.5 - t * (0.3333333333333333333333 - t * 0.25));
            let u = IVLN2_H * t;
            let v = t * IVLN2_L - w * IVLN2;
            let tt1 = with_lo(u + v, 0);
            t1 = tt1;
            t2 = v - (tt1 - u);
        } else {
            let mut nn: i32 = 0;
            if ix < 0x00100000 {
                ax *= TWO53;
                nn -= 53;
                ix = hi(ax);
            }
            nn += (ix >> 20) - 0x3ff;
            let j = ix & 0x000fffff;
            ix = j | 0x3ff00000;
            let k: usize;
            if j <= 0x3988E {
                k = 0;
            } else if j < 0xBB67A {
                k = 1;
            } else {
                k = 0;
                nn += 1;
                ix -= 0x00100000;
            }
            ax = with_hi(ax, ix);
            let u = ax - BP[k];
            let v = 1.0 / (ax + BP[k]);
            let ss = u * v;
            let s_h = with_lo(ss, 0);
            let t_h = with_hi(
                0.0,
                ((ix >> 1) | 0x20000000) + 0x00080000 + ((k as i32) << 18),
            );
            let t_l = ax - (t_h - BP[k]);
            let s_l = v * ((u - s_h * t_h) - s_h * t_l);
            let mut s2 = ss * ss;
            let mut r = s2 * s2 * (L1 + s2 * (L2 + s2 * (L3 + s2 * (L4 + s2 * (L5 + s2 * L6)))));
            r += s_l * (s_h + ss);
            s2 = s_h * s_h;
            let t_h = with_lo(3.0 + s2 + r, 0);
            let t_l = r - ((t_h - 3.0) - s2);
            let u = s_h * t_h;
            let v = s_l * t_h + t_l * ss;
            let p_h = with_lo(u + v, 0);
            let p_l = v - (p_h - u);
            let z_h = CP_H * p_h;
            let z_l = CP_L * p_h + p_l * CP + DP_L[k];
            let t = nn as f64;
            let tt1 = with_lo(((z_h + z_l) + DP_H[k]) + t, 0);
            t1 = tt1;
            t2 = z_l - (((tt1 - t) - DP_H[k]) - z_h);
        }
        let y1 = with_lo(y, 0);
        let p_l = (y - y1) * t1 + y * t2;
        let mut p_h = y1 * t1;
        let mut z = p_l + p_h;
        let mut j = hi(z);
        let i = lo(z) as i32;
        if j >= 0x40900000 {
            if ((j - 0x40900000) | i) != 0 || p_l + OVT > z - p_h {
                return s * HUGE * HUGE;
            }
        } else if (j & 0x7fffffff) >= 0x4090cc00
            && (((j.wrapping_sub(0xc090cc00u32 as i32)) | i) != 0 || p_l <= z - p_h)
        {
            return s * TINY * TINY;
        }
        let i = j & 0x7fffffff;
        let mut k = (i >> 20) - 0x3ff;
        let mut n: i32 = 0;
        if i > 0x3fe00000 {
            n = j.wrapping_add(0x00100000i32.wrapping_shr((k + 1) as u32));
            k = ((n & 0x7fffffff) >> 20) - 0x3ff;
            let t = with_hi(0.0, n & !0x000fffffi32.wrapping_shr(k as u32));
            n = ((n & 0x000fffff) | 0x00100000).wrapping_shr((20 - k) as u32);
            if j < 0 {
                n = -n;
            }
            p_h -= t;
        }
        let t = with_lo(p_l + p_h, 0);
        let u = t * LG2_H;
        let v = (p_l - (t - p_h)) * LG2 + t * LG2_L;
        z = u + v;
        let w = v - (z - u);
        let t = z * z;
        let t1 = z - t * (P1 + t * (P2 + t * (P3 + t * (P4 + t * P5))));
        // V8 (src/base/ieee754.cc) divides by the whole difference, unlike classic fdlibm
        // `(z*t1)/(t1-two)-(w+z*w)`; reproduced verbatim so `**` matches Node bit for bit.
        let r = (z * t1) / ((t1 - 2.0) - (w + z * w));
        z = 1.0 - (r - z);
        j = hi(z);
        j = j.wrapping_add(n.wrapping_shl(20));
        if (j >> 20) <= 0 {
            z = scalbn(z, n);
        } else {
            z = with_hi(z, hi(z).wrapping_add(n.wrapping_shl(20)));
        }
        s * z
    }
}

// ============================================================================
// Runtime (JS createRuntime / execute)
// ============================================================================

fn printable(s: &[u16], max: usize) -> U16 {
    let mut out = Vec::new();
    for &c in s {
        if out.len() >= max {
            break;
        }
        out.push(if c == 9 || c == 10 || c == 13 {
            32
        } else if (0x20..=0x7e).contains(&c) {
            c
        } else {
            b'?' as u16
        });
    }
    out
}
fn clip(s: &[u16]) -> String {
    js::st(&printable(s, 60))
}
fn rtrim_spaces(s: &[u16]) -> &[u16] {
    let mut e = s.len();
    while e > 0 && s[e - 1] == 32 {
        e -= 1;
    }
    &s[..e]
}
fn trim_spaces(s: &[u16]) -> &[u16] {
    let mut b = 0;
    while b < s.len() && s[b] == 32 {
        b += 1;
    }
    rtrim_spaces(&s[b..])
}
fn cap_str(v: U16) -> U16 {
    js::cap(v, lim::VALUE)
}

/// Literal (never regex) search-and-replace; `max < 0` replaces all occurrences.
fn literal_replace(s: &[u16], find: &[u16], rep: &[u16], max: i64) -> (U16, i64) {
    if find.is_empty() {
        return (s.to_vec(), 0);
    }
    let mut out = Vec::new();
    let mut i = 0;
    let mut n = 0;
    while max < 0 || n < max {
        let Some(j) = js::index_of(s, find, i) else {
            break;
        };
        out.extend_from_slice(&s[i..j]);
        out.extend_from_slice(rep);
        i = j + find.len();
        n += 1;
        if out.len() > lim::VALUE {
            break;
        }
    }
    out.extend_from_slice(&s[i..]);
    (cap_str(out), n)
}

struct Rt {
    verb: U16,
    path: U16,
    ua: U16,
    body: U16,
    steps: u32,
    line: Option<usize>,
    headers: Vec<(U16, U16)>,
    trace: Vec<U16>,
    rejected: Option<U16>,
    rejection_code: Option<&'static str>,
    rewritten: Option<U16>,
    trace_chars: usize,
    truncated: bool,
}

impl Rt {
    fn new(req: &MiddlewareRequest) -> Self {
        Rt {
            verb: cap_str(u(req.verb)),
            path: cap_str(u(req.path)),
            ua: cap_str(u(req.user_agent)),
            body: cap_str(u(req.body)),
            steps: 0,
            line: None,
            headers: Vec::new(),
            trace: Vec::new(),
            rejected: None,
            rejection_code: None,
            rewritten: None,
            trace_chars: 0,
            truncated: false,
        }
    }
    fn push_trace(&mut self, text: &[u16]) {
        if self.truncated {
            return;
        }
        let s = cap_str(text.to_vec());
        if self.trace.len() >= lim::TRACE_ENTRIES || self.trace_chars + s.len() > lim::TRACE_CHARS {
            self.truncated = true;
            self.trace
                .push(u("... trace truncated by the Records Retention Committee"));
            return;
        }
        self.trace_chars += s.len();
        self.trace.push(s);
    }
    fn log(&mut self, text: &[u16]) {
        self.push_trace(text);
    }
    fn tick(&mut self) -> R<()> {
        self.steps += 1;
        if self.steps > lim::STEPS {
            return Err(lerr(
                "E-4704",
                format!("Evaluation step budget of {} steps exhausted; the overnight batch window has closed.", lim::STEPS),
                self.line,
            ));
        }
        Ok(())
    }
    fn add_header(&mut self, name: &[u16], value: &[u16]) -> R<()> {
        let ok = name.len() >= 3
            && name.len() <= 62
            && name[0] == b'X' as u16
            && name[1] == b'-' as u16
            && name[2..]
                .iter()
                .all(|&c| c < 0x80 && ((c as u8).is_ascii_alphanumeric() || c == b'-' as u16));
        if !ok {
            return Err(lerr(
                "E-4705",
                format!(
                    "Header name '{}' refused: it must match X-[A-Za-z0-9-]{{1,60}}.",
                    clip(name)
                ),
                self.line,
            ));
        }
        if self.headers.len() >= lim::HEADERS {
            return Err(lerr(
                "E-4705",
                format!("At most {} headers per request.", lim::HEADERS),
                self.line,
            ));
        }
        self.headers
            .push((name.to_vec(), printable(value, lim::HEADER_VALUE)));
        Ok(())
    }
    fn rewrite(&mut self, p: &[u16]) -> R<()> {
        let ok = !p.is_empty()
            && p[0] == b'/' as u16
            && p.len() <= lim::REWRITE_PATH
            && p[1..].iter().all(|&c| (0x21..=0x7e).contains(&c));
        if !ok {
            return Err(lerr(
                "E-4709",
                format!(
                    "Rewrite target '{}' refused: it must be a site-relative path such as /api/v1/items.",
                    clip(p)
                ),
                self.line,
            ));
        }
        self.rewritten = Some(p.to_vec());
        Ok(())
    }
    fn reject(&mut self, message: &[u16], code: &'static str) {
        let p = printable(message, lim::REJECTION);
        self.rejected = Some(if p.is_empty() { u("Rejected") } else { p });
        self.rejection_code = Some(code);
    }
}

pub(crate) fn run_detailed(script: &str, req: &MiddlewareRequest) -> Detailed {
    let mut rt = Rt::new(req);
    let res = execute(script, &mut rt);
    let trace: Vec<String> = rt.trace.iter().map(|t| js::st(t)).collect();
    let result = res.map(|()| MiddlewareOutcome {
        headers: rt
            .headers
            .iter()
            .map(|(k, v)| (js::st(k), js::st(v)))
            .collect(),
        trace: trace.clone(),
        rejected: rt
            .rejection_code
            .map(|c| (c, rt.rejected.as_deref().map(js::st).unwrap_or_default())),
        rewritten_path: rt.rewritten.as_deref().map(js::st),
        steps: rt.steps,
    });
    Detailed {
        result,
        trace,
        steps: rt.steps,
    }
}

fn execute(script: &str, rt: &mut Rt) -> R<()> {
    let src = script.replace("\r\n", "\n").replace('\r', "\n");
    let units = u(&src);
    let bytes = if units.len() > lim::SCRIPT_BYTES {
        units.len()
    } else {
        src.len()
    };
    if bytes > lim::SCRIPT_BYTES {
        return Err(lerr(
            "E-4701",
            format!(
                "Script is {bytes} bytes; the mainframe partition holds {}.",
                lim::SCRIPT_BYTES
            ),
            None,
        ));
    }
    let lines = units.iter().filter(|&&c| c == 10).count() + 1;
    if lines > lim::LINES {
        return Err(lerr(
            "E-4701",
            format!(
                "Script has {lines} lines; the punch-card tray holds {}.",
                lim::LINES
            ),
            Some(lim::LINES + 1),
        ));
    }
    run_abap(&units, rt)
}

// ============================================================================
// Tokenizer and statement splitter
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TT {
    CStr,
    SStr,
    Num,
    Id,
    Fn,
    Op,
    Dot,
    End,
}

#[derive(Debug, Clone)]
struct Tok {
    t: TT,
    /// Source text (for `num` the JS `String(number)` form, for `end` "end of statement").
    v: U16,
    /// Lower-cased identifier / function name, or the operator text.
    k: String,
    num: f64,
    line: usize,
}

impl Tok {
    fn is_op(&self, op: &str) -> bool {
        self.t == TT::Op && self.k == op
    }
}

fn id_start(c: Option<u16>) -> bool {
    matches!(c, Some(c) if (0x41..=0x5a).contains(&c) || (0x61..=0x7a).contains(&c) || c == 0x5f)
}
fn id_char(c: Option<u16>) -> bool {
    id_start(c) || matches!(c, Some(c) if (0x30..=0x39).contains(&c))
}
fn is_digit(c: Option<u16>) -> bool {
    matches!(c, Some(c) if (0x30..=0x39).contains(&c))
}

fn tokenize(src: &[u16]) -> R<Vec<Tok>> {
    let mut toks = Vec::new();
    for (n, s) in src.split(|&c| c == 10).enumerate() {
        let line = n + 1;
        if js::trim_start(s).first() == Some(&(b'*' as u16)) {
            continue;
        }
        let mut i = 0;
        while i < s.len() {
            let c = s[i];
            if c == 32 || c == 9 {
                i += 1;
                continue;
            }
            if c == b'"' as u16 {
                break;
            }
            if c == b'\'' as u16 || c == b'`' as u16 {
                let mut j = i + 1;
                let mut out = Vec::new();
                loop {
                    if j >= s.len() {
                        let q = js::st(&[c]);
                        return Err(syn(
                            format!(
                                "Literal {q}...{q} is not closed (literals may not span lines)."
                            ),
                            line,
                        ));
                    }
                    if s[j] == c {
                        if js::at(s, j + 1) == Some(c) {
                            out.push(c);
                            j += 2;
                            continue;
                        }
                        break;
                    }
                    out.push(s[j]);
                    j += 1;
                }
                toks.push(Tok {
                    t: if c == b'\'' as u16 {
                        TT::CStr
                    } else {
                        TT::SStr
                    },
                    v: cap_str(out),
                    k: String::new(),
                    num: 0.0,
                    line,
                });
                i = j + 1;
                continue;
            }
            if c == b'|' as u16 {
                return Err(lerr(
                    "E-4708",
                    "String templates |...| arrive with release 7.02; this kernel runs 4.6C."
                        .into(),
                    Some(line),
                ));
            }
            if is_digit(Some(c)) {
                let mut j = i;
                while j < s.len() && is_digit(Some(s[j])) {
                    j += 1;
                }
                if j - i > 31 {
                    return Err(syn("Numeric literal longer than 31 digits.".into(), line));
                }
                if id_start(js::at(s, j)) {
                    return Err(syn(
                        format!("\"{}\" is not a valid literal.", clip(&s[i..j + 1])),
                        line,
                    ));
                }
                let num: f64 = js::st(&s[i..j]).parse().unwrap_or(0.0);
                toks.push(Tok {
                    t: TT::Num,
                    v: u(&js::num_to_string(num)),
                    k: String::new(),
                    num,
                    line,
                });
                i = j;
                continue;
            }
            if id_start(Some(c)) {
                let mut j = i + 1;
                while j < s.len() && id_char(Some(s[j])) {
                    j += 1;
                }
                loop {
                    if js::at(s, j) == Some(b'-' as u16) && id_char(js::at(s, j + 1)) {
                        j += 1;
                    } else if (js::starts_ascii(s, j, "->") || js::starts_ascii(s, j, "=>"))
                        && id_start(js::at(s, j + 2))
                    {
                        j += 2;
                    } else {
                        break;
                    }
                    while j < s.len() && id_char(Some(s[j])) {
                        j += 1;
                    }
                }
                let v = s[i..j].to_vec();
                let k = js::st(&v).to_ascii_lowercase();
                if js::at(s, j) == Some(b'(' as u16) {
                    toks.push(Tok {
                        t: TT::Fn,
                        v,
                        k,
                        num: 0.0,
                        line,
                    });
                    i = j + 1;
                } else {
                    toks.push(Tok {
                        t: TT::Id,
                        v,
                        k,
                        num: 0.0,
                        line,
                    });
                    i = j;
                }
                continue;
            }
            let two = &s[i..(i + 2).min(s.len())];
            if let Some(op) = ["**", "<>", "<=", ">="]
                .iter()
                .find(|o| js::eq_ascii(two, o))
            {
                toks.push(Tok {
                    t: TT::Op,
                    v: u(op),
                    k: (*op).to_string(),
                    num: 0.0,
                    line,
                });
                i += 2;
                continue;
            }
            if c == b'.' as u16 {
                toks.push(Tok {
                    t: TT::Dot,
                    v: u("."),
                    k: String::new(),
                    num: 0.0,
                    line,
                });
                i += 1;
                continue;
            }
            if c < 0x80 && "=<>+-*/(),:".contains(c as u8 as char) {
                let k = (c as u8 as char).to_string();
                toks.push(Tok {
                    t: TT::Op,
                    v: vec![c],
                    k,
                    num: 0.0,
                    line,
                });
                i += 1;
                continue;
            }
            return Err(syn(format!("Invalid character '{}'.", clip(&[c])), line));
        }
    }
    Ok(toks)
}

struct RawStmt {
    toks: Vec<Tok>,
    line: usize,
}

fn opens(t: &Tok) -> bool {
    t.t == TT::Fn || t.is_op("(")
}

fn statements(toks: Vec<Tok>) -> R<Vec<RawStmt>> {
    let mut stmts = Vec::new();
    let mut cur: Vec<Tok> = Vec::new();
    let expand = |ts: Vec<Tok>, stmts: &mut Vec<RawStmt>| -> R<()> {
        let mut colons = Vec::new();
        let mut depth: i64 = 0;
        for (k, t) in ts.iter().enumerate() {
            if opens(t) {
                depth += 1;
            } else if t.is_op(")") {
                depth -= 1;
            } else if t.is_op(":") {
                colons.push(k);
            } else if t.is_op(",") && depth == 0 && colons.is_empty() {
                return Err(syn(
                    format!(
                        "Comma without preceding colon (after {} ?).",
                        clip(&ts[0].v).to_ascii_uppercase()
                    ),
                    t.line,
                ));
            }
        }
        if colons.is_empty() {
            let line = ts[0].line;
            stmts.push(RawStmt { toks: ts, line });
            return Ok(());
        }
        if colons.len() > 1 {
            return Err(syn(
                "Only one colon is allowed per chained statement.".into(),
                ts[colons[1]].line,
            ));
        }
        let prefix = &ts[..colons[0]];
        let mut part: Vec<Tok> = Vec::new();
        let flush = |part: &mut Vec<Tok>, line: usize, stmts: &mut Vec<RawStmt>| -> R<()> {
            if part.is_empty() {
                return Err(syn(
                    "Incorrect chained statement: empty part between commas.".into(),
                    line,
                ));
            }
            let pline = part[0].line;
            let mut all = prefix.to_vec();
            all.append(part);
            stmts.push(RawStmt {
                toks: all,
                line: pline,
            });
            Ok(())
        };
        depth = 0;
        for t in &ts[colons[0] + 1..] {
            if opens(t) {
                depth += 1;
            } else if t.is_op(")") {
                depth -= 1;
            }
            if t.is_op(",") && depth == 0 {
                flush(&mut part, t.line, stmts)?;
            } else {
                part.push(t.clone());
            }
        }
        let last_line = ts[ts.len() - 1].line;
        flush(&mut part, last_line, stmts)
    };
    for t in toks {
        if t.t == TT::Dot {
            if !cur.is_empty() {
                expand(std::mem::take(&mut cur), &mut stmts)?;
            }
        } else {
            cur.push(t);
        }
    }
    if let Some(last) = cur.last() {
        return Err(syn(
            "The last statement is not concluded by a period.".into(),
            last.line,
        ));
    }
    Ok(stmts)
}

// ============================================================================
// AST
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ty {
    Str,
    I,
    C,
    P,
}

#[derive(Debug, Clone)]
enum Val {
    I(f64),
    /// value, decimals (`None` = unconstrained arithmetic result)
    P(f64, Option<u32>),
    C(U16),
    S(U16),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    IDiv,
    Mod,
    Pow,
}

#[derive(Debug)]
enum Expr {
    Lit(Val),
    Var(String),
    Strlen(Box<Expr>),
    Neg(Box<Expr>, usize),
    /// A left-associative chain of binary nodes: `((first op1 e1) op2 e2) ...`.
    /// Each element is one JS `bin` node (one step).
    Chain(Box<Expr>, Vec<(BinOp, Expr, usize)>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CmpOp {
    Eq,
    Ne,
    Lt,
    Gt,
    Le,
    Ge,
    Co,
    Cn,
    Ca,
    Na,
    Cs,
    Ns,
    Cp,
    Np,
}

#[derive(Debug)]
enum Cond {
    /// n operands = n-1 JS `or` nodes
    Or(Vec<Cond>),
    And(Vec<Cond>),
    Not(Box<Cond>),
    Initial(Expr, bool),
    Cmp(CmpOp, Expr, Expr, usize),
}

#[derive(Debug)]
enum St {
    Nop,
    Assign(String, Expr),
    Clear(String),
    Concat {
        parts: Vec<Expr>,
        target: String,
        sep: Option<Expr>,
    },
    Condense(String, bool),
    Translate(String, bool),
    Replace {
        all: bool,
        pat: Expr,
        rep: Expr,
        target: String,
    },
    If {
        branches: Vec<(Cond, Vec<Stmt>)>,
        else_body: Option<Vec<Stmt>>,
    },
    Case {
        subject: Expr,
        whens: Vec<(Vec<Expr>, Vec<Stmt>)>,
        others: Option<Vec<Stmt>>,
    },
    Do {
        times: Option<Expr>,
        body: Vec<Stmt>,
    },
    Check(Cond),
    Exit,
    Write {
        nl: bool,
        e: Option<Expr>,
    },
    Message(Expr, Expr),
    Raise(String),
    Header(Expr, Expr),
}

#[derive(Debug)]
struct Stmt {
    line: usize,
    k: St,
}

#[derive(Debug, Clone)]
struct Meta {
    ty: Ty,
    len: usize,
    dec: u32,
    ro: bool,
    init: Option<Val>,
    line: usize,
}

const PREDEF: &[(&str, Ty, usize, bool)] = &[
    ("request-method", Ty::Str, 0, false),
    ("request-path", Ty::Str, 0, false),
    ("request-agent", Ty::Str, 0, false),
    ("request-body", Ty::Str, 0, false),
    ("sy-subrc", Ty::I, 0, false),
    ("sy-index", Ty::I, 0, false),
    ("sy-fdpos", Ty::I, 0, false),
    ("sy-datum", Ty::C, 8, true),
    ("sy-uzeit", Ty::C, 6, true),
    ("sy-uname", Ty::C, 12, true),
    ("sy-sysid", Ty::C, 8, true),
    ("sy-mandt", Ty::C, 3, true),
    ("space", Ty::C, 1, true),
];

fn cmp_of(t: &Tok) -> Option<CmpOp> {
    let key = match t.t {
        TT::Op | TT::Id => t.k.as_str(),
        _ => return None,
    };
    if t.t == TT::Op {
        return match key {
            "=" => Some(CmpOp::Eq),
            "<>" => Some(CmpOp::Ne),
            "<" => Some(CmpOp::Lt),
            ">" => Some(CmpOp::Gt),
            "<=" => Some(CmpOp::Le),
            ">=" => Some(CmpOp::Ge),
            _ => None,
        };
    }
    Some(match key {
        "eq" => CmpOp::Eq,
        "ne" => CmpOp::Ne,
        "lt" => CmpOp::Lt,
        "gt" => CmpOp::Gt,
        "le" => CmpOp::Le,
        "ge" => CmpOp::Ge,
        "co" => CmpOp::Co,
        "cn" => CmpOp::Cn,
        "ca" => CmpOp::Ca,
        "na" => CmpOp::Na,
        "cs" => CmpOp::Cs,
        "ns" => CmpOp::Ns,
        "cp" => CmpOp::Cp,
        "np" => CmpOp::Np,
        _ => return None,
    })
}

// ============================================================================
// Parser
// ============================================================================

struct Cur {
    t: Vec<Tok>,
    i: usize,
    line: usize,
    end: Tok,
}

impl Cur {
    fn new(t: Vec<Tok>, line: usize) -> Self {
        let end = Tok {
            t: TT::End,
            v: u("end of statement"),
            k: String::new(),
            num: 0.0,
            line,
        };
        Cur { t, i: 0, line, end }
    }
    fn peek(&self, o: usize) -> &Tok {
        self.t.get(self.i + o).unwrap_or(&self.end)
    }
    fn next(&mut self) -> Tok {
        let t = self.peek(0).clone();
        self.i += 1;
        t
    }
    fn is_kw(&self, k: &str) -> bool {
        let t = self.peek(0);
        t.t == TT::Id && t.k == k
    }
    fn is_op(&self, v: &str) -> bool {
        self.peek(0).is_op(v)
    }
    fn is_op_at(&self, v: &str, o: usize) -> bool {
        self.peek(o).is_op(v)
    }
    fn at_end(&self) -> bool {
        self.i >= self.t.len()
    }
    fn expect_kw(&mut self, k: &str) -> R<Tok> {
        if !self.is_kw(k) {
            let p = self.peek(0);
            return Err(syn(
                format!(
                    "\"{}\" expected, not \"{}\".",
                    k.to_ascii_uppercase(),
                    clip(&p.v)
                ),
                p.line,
            ));
        }
        Ok(self.next())
    }
    fn expect_op(&mut self, v: &str) -> R<Tok> {
        if !self.is_op(v) {
            let p = self.peek(0);
            return Err(syn(
                format!("\"{v}\" expected, not \"{}\".", clip(&p.v)),
                p.line,
            ));
        }
        Ok(self.next())
    }
    fn end(&self) -> R<()> {
        if !self.at_end() {
            let p = self.peek(0);
            return Err(syn(
                format!("\"{}\" is unexpected here.", clip(&p.v)),
                p.line,
            ));
        }
        Ok(())
    }
}

struct Parser {
    stmts: Vec<RawStmt>,
    si: usize,
    declared: HashMap<String, Meta>,
    decls: Vec<(String, Meta)>,
    depth: usize,
}

fn head_kw(st: &RawStmt) -> Option<&str> {
    let t0 = &st.toks[0];
    if t0.t != TT::Id || st.toks.get(1).is_some_and(|t1| t1.is_op("=")) {
        return None;
    }
    Some(t0.k.as_str())
}

impl Parser {
    fn nest<T>(&mut self, line: usize, f: impl FnOnce(&mut Self) -> R<T>) -> R<T> {
        self.depth += 1;
        if self.depth > lim::NESTING {
            self.depth = 0;
            return Err(syn(
                format!(
                    "Nesting deeper than {} levels exceeds the stack segment.",
                    lim::NESTING
                ),
                line,
            ));
        }
        let r = f(self);
        if self.depth > 0 {
            self.depth -= 1;
        }
        r
    }

    fn var_ref(&self, t: &Tok) -> R<String> {
        if t.t != TT::Id {
            return Err(syn(
                format!("\"{}\" is not a data object.", clip(&t.v)),
                t.line,
            ));
        }
        if !self.declared.contains_key(&t.k) {
            return Err(lerr(
                "E-4703",
                format!(
                    "Field \"{}\" is unknown. It is neither in one of the specified tables nor defined by a \"DATA\" statement.",
                    clip(&t.v).to_ascii_uppercase()
                ),
                Some(t.line),
            ));
        }
        Ok(t.k.clone())
    }
    fn target(&self, c: &mut Cur) -> R<String> {
        let t = c.next();
        let name = self.var_ref(&t)?;
        if self.declared.get(&name).is_some_and(|m| m.ro) {
            return Err(syn(
                format!(
                    "The field \"{}\" cannot be changed.",
                    clip(&t.v).to_ascii_uppercase()
                ),
                t.line,
            ));
        }
        Ok(name)
    }
    fn char_target(&self, c: &mut Cur) -> R<String> {
        let t = c.peek(0).clone();
        let name = self.target(c)?;
        let ty = self.declared.get(&name).map(|m| m.ty);
        if !matches!(ty, Some(Ty::C) | Some(Ty::Str)) {
            return Err(syn(
                format!(
                    "\"{}\" must be a character-like data object (type C or STRING).",
                    clip(&t.v).to_ascii_uppercase()
                ),
                t.line,
            ));
        }
        Ok(name)
    }

    // ---- arithmetic -------------------------------------------------------
    fn arith(&mut self, c: &mut Cur) -> R<Expr> {
        let line = c.peek(0).line;
        self.nest(line, |p| p.add_e(c))
    }
    fn add_e(&mut self, c: &mut Cur) -> R<Expr> {
        let a = self.mul_e(c)?;
        let mut rest = Vec::new();
        while c.is_op("+") || c.is_op("-") {
            let t = c.next();
            let op = if t.k == "+" { BinOp::Add } else { BinOp::Sub };
            rest.push((op, self.mul_e(c)?, t.line));
        }
        Ok(chain(a, rest))
    }
    fn mul_e(&mut self, c: &mut Cur) -> R<Expr> {
        let a = self.pow_e(c)?;
        let mut rest = Vec::new();
        while c.is_op("*") || c.is_op("/") || c.is_kw("div") || c.is_kw("mod") {
            let t = c.next();
            let op = match t.k.as_str() {
                "*" => BinOp::Mul,
                "/" => BinOp::Div,
                "div" => BinOp::IDiv,
                _ => BinOp::Mod,
            };
            rest.push((op, self.pow_e(c)?, t.line));
        }
        Ok(chain(a, rest))
    }
    fn pow_e(&mut self, c: &mut Cur) -> R<Expr> {
        let a = self.un_e(c)?;
        if c.is_op("**") {
            let t = c.next();
            let b = self.nest(t.line, |p| p.pow_e(c))?;
            return Ok(Expr::Chain(Box::new(a), vec![(BinOp::Pow, b, t.line)]));
        }
        Ok(a)
    }
    fn un_e(&mut self, c: &mut Cur) -> R<Expr> {
        if c.is_op("-") {
            let t = c.next();
            return self.nest(t.line, |p| Ok(Expr::Neg(Box::new(p.un_e(c)?), t.line)));
        }
        if c.is_op("+") {
            let t = c.next();
            return self.nest(t.line, |p| p.un_e(c));
        }
        self.primary(c)
    }
    fn primary(&mut self, c: &mut Cur) -> R<Expr> {
        let t = c.next();
        match t.t {
            TT::Num => {
                return Ok(Expr::Lit(if t.num > 2147483647.0 {
                    Val::P(t.num, Some(0))
                } else {
                    Val::I(t.num)
                }));
            }
            TT::CStr => return Ok(Expr::Lit(Val::C(if t.v.is_empty() { u(" ") } else { t.v }))),
            TT::SStr => return Ok(Expr::Lit(Val::S(t.v))),
            TT::Id => return Ok(Expr::Var(self.var_ref(&t)?)),
            TT::Fn => {
                if t.k != "strlen" {
                    return Err(lerr(
                        "E-4707",
                        format!(
                            "\"{}( )\" is not a built-in function of release 4.6C (approved: STRLEN( )).",
                            clip(&t.v).to_ascii_uppercase()
                        ),
                        Some(t.line),
                    ));
                }
                let a = self.arith(c)?;
                c.expect_op(")")?;
                return Ok(Expr::Strlen(Box::new(a)));
            }
            TT::Op if t.k == "(" => {
                let e = self.arith(c)?;
                c.expect_op(")")?;
                return Ok(e);
            }
            _ => {}
        }
        Err(syn(
            format!("\"{}\" is unexpected here.", clip(&t.v)),
            t.line,
        ))
    }

    // ---- conditions ---------------------------------------------------------
    fn cond(&mut self, c: &mut Cur) -> R<Cond> {
        let line = c.peek(0).line;
        self.nest(line, |p| p.or_c(c))
    }
    fn or_c(&mut self, c: &mut Cur) -> R<Cond> {
        let mut items = vec![self.and_c(c)?];
        while c.is_kw("or") {
            c.next();
            items.push(self.and_c(c)?);
        }
        Ok(if items.len() == 1 {
            items.pop().unwrap_or(Cond::Or(Vec::new()))
        } else {
            Cond::Or(items)
        })
    }
    fn and_c(&mut self, c: &mut Cur) -> R<Cond> {
        let mut items = vec![self.not_c(c)?];
        while c.is_kw("and") {
            c.next();
            items.push(self.not_c(c)?);
        }
        Ok(if items.len() == 1 {
            items.pop().unwrap_or(Cond::And(Vec::new()))
        } else {
            Cond::And(items)
        })
    }
    fn not_c(&mut self, c: &mut Cur) -> R<Cond> {
        if c.is_kw("not") {
            let t = c.next();
            return self.nest(t.line, |p| Ok(Cond::Not(Box::new(p.not_c(c)?))));
        }
        self.rel_c(c)
    }
    fn paren_is_condition(c: &Cur) -> bool {
        let mut d: i64 = 0;
        for t in &c.t[c.i.min(c.t.len())..] {
            if opens(t) {
                d += 1;
            } else if t.is_op(")") {
                d -= 1;
                if d == 0 {
                    return false;
                }
            } else if d == 1
                && (cmp_of(t).is_some()
                    || (t.t == TT::Id && matches!(t.k.as_str(), "and" | "or" | "not" | "is")))
            {
                return true;
            }
        }
        false
    }
    fn rel_c(&mut self, c: &mut Cur) -> R<Cond> {
        if c.is_op("(") && Self::paren_is_condition(c) {
            c.next();
            let inner = self.cond(c)?;
            c.expect_op(")")?;
            return Ok(inner);
        }
        let a = self.arith(c)?;
        if c.is_kw("is") {
            c.next();
            let mut neg = false;
            if c.is_kw("not") {
                c.next();
                neg = true;
            }
            c.expect_kw("initial")?;
            return Ok(Cond::Initial(a, neg));
        }
        let t = c.peek(0).clone();
        let Some(op) = cmp_of(&t) else {
            return Err(syn(
                format!("Relational operator expected, not \"{}\".", clip(&t.v)),
                t.line,
            ));
        };
        c.next();
        let b = self.arith(c)?;
        Ok(Cond::Cmp(op, a, b, t.line))
    }

    // ---- statements -----------------------------------------------------------
    fn block(&mut self, enders: Option<&[&str]>) -> R<Vec<Stmt>> {
        let mut out = Vec::new();
        while self.si < self.stmts.len() {
            let st = &self.stmts[self.si];
            if let Some(en) = enders {
                if head_kw(st).is_some_and(|k| en.contains(&k)) {
                    return Ok(out);
                }
            }
            let line = st.line;
            out.push(self.nest(line, |p| p.statement())?);
        }
        if let Some(en) = enders {
            let last = self.stmts.last().map(|s| s.line).unwrap_or(1);
            let e = en.last().copied().unwrap_or("");
            return Err(syn(
                format!("\"{}\" is missing.", e.to_ascii_uppercase()),
                last,
            ));
        }
        Ok(out)
    }
    /// Consumes the next statement (an ender such as ENDIF) and returns its cursor + keyword.
    fn closer(&mut self) -> (usize, Cur, Option<String>) {
        let st = &self.stmts[self.si.min(self.stmts.len().saturating_sub(1))];
        self.si += 1;
        let k = head_kw(st).map(str::to_string);
        let mut c = Cur::new(st.toks.clone(), st.line);
        c.next();
        (st.line, c, k)
    }
    fn int_lit(c: &mut Cur, what: &str) -> R<f64> {
        let t = c.next();
        if t.t != TT::Num {
            return Err(syn(
                format!("{what} expects a numeric literal, not \"{}\".", clip(&t.v)),
                t.line,
            ));
        }
        Ok(t.num)
    }
    fn value_lit(c: &mut Cur) -> R<Option<Val>> {
        if c.is_kw("is") {
            c.next();
            c.expect_kw("initial")?;
            return Ok(None);
        }
        let mut neg = false;
        if c.is_op("-") {
            c.next();
            neg = true;
        }
        let t = c.next();
        match t.t {
            TT::Num => return Ok(Some(Val::I(if neg { -t.num } else { t.num }))),
            TT::CStr if !neg => return Ok(Some(Val::C(if t.v.is_empty() { u(" ") } else { t.v }))),
            TT::SStr if !neg => return Ok(Some(Val::S(t.v))),
            _ => {}
        }
        Err(syn(
            format!("VALUE expects a literal, not \"{}\".", clip(&t.v)),
            t.line,
        ))
    }
    fn data_decl(&mut self, c: &mut Cur, line: usize) -> R<St> {
        let n = c.next();
        if n.t != TT::Id || n.k.contains('-') || n.k.contains('>') {
            return Err(syn(
                format!("Data object name expected, not \"{}\".", clip(&n.v)),
                line,
            ));
        }
        if self.declared.contains_key(&n.k) {
            return Err(syn(
                format!(
                    "\"{}\" has already been declared.",
                    clip(&n.v).to_ascii_uppercase()
                ),
                line,
            ));
        }
        c.expect_kw("type")?;
        let ty = c.next();
        if ty.t != TT::Id {
            return Err(syn("Type expected after TYPE.".into(), line));
        }
        let mut len: Option<f64> = None;
        let mut dec: Option<f64> = None;
        let mut init: Option<Val> = None;
        loop {
            if c.is_kw("length") {
                c.next();
                len = Some(Self::int_lit(c, "LENGTH")?);
            } else if c.is_kw("decimals") {
                c.next();
                dec = Some(Self::int_lit(c, "DECIMALS")?);
            } else if c.is_kw("value") {
                c.next();
                init = Self::value_lit(c)?;
            } else {
                break;
            }
        }
        c.end()?;
        let (t, l, d) = match ty.k.as_str() {
            "string" | "i" => {
                if len.is_some() || dec.is_some() {
                    return Err(syn(
                        format!(
                            "LENGTH/DECIMALS are not allowed for type {}.",
                            ty.k.to_ascii_uppercase()
                        ),
                        line,
                    ));
                }
                (if ty.k == "i" { Ty::I } else { Ty::Str }, 0, 0)
            }
            "c" => {
                if dec.is_some() {
                    return Err(syn("DECIMALS is only allowed for type P.".into(), line));
                }
                let l = len.unwrap_or(1.0);
                if l < 1.0 || l > lim::VALUE as f64 {
                    return Err(syn(
                        format!("Length of type C must be between 1 and {}.", lim::VALUE),
                        line,
                    ));
                }
                (Ty::C, l as usize, 0)
            }
            "p" => {
                let l = len.unwrap_or(8.0);
                let d = dec.unwrap_or(0.0);
                if !(1.0..=16.0).contains(&l) {
                    return Err(syn(
                        "Length of type P must be between 1 and 16 bytes.".into(),
                        line,
                    ));
                }
                if d > 14.0 || d > 2.0 * l - 1.0 {
                    return Err(syn(
                        "Too many DECIMALS for this packed number.".into(),
                        line,
                    ));
                }
                (Ty::P, l as usize, d as u32)
            }
            "n" | "d" | "t" | "f" | "x" | "xstring" | "int8" | "decfloat16" | "decfloat34" => {
                return Err(lerr(
                    "E-4708",
                    format!(
                        "Type {} is not approved by the Data Dictionary steering committee (approved: STRING, I, C, P).",
                        ty.k.to_ascii_uppercase()
                    ),
                    Some(line),
                ));
            }
            _ => {
                return Err(syn(
                    format!(
                        "The type \"{}\" is unknown.",
                        clip(&ty.v).to_ascii_uppercase()
                    ),
                    line,
                ));
            }
        };
        let meta = Meta {
            ty: t,
            len: l,
            dec: d,
            ro: false,
            init,
            line,
        };
        self.declared.insert(n.k.clone(), meta.clone());
        self.decls.push((n.k, meta));
        Ok(St::Nop)
    }
    fn header_params(&mut self, c: &mut Cur, close_paren: bool) -> R<St> {
        let mut name: Option<Expr> = None;
        let mut value: Option<Expr> = None;
        while !c.at_end() && !(close_paren && c.is_op(")")) {
            let n = c.next();
            if n.t != TT::Id || (n.k != "name" && n.k != "value") {
                return Err(syn(
                    format!(
                        "Formal parameter \"{}\" does not exist.",
                        clip(&n.v).to_ascii_uppercase()
                    ),
                    n.line,
                ));
            }
            let slot_taken = if n.k == "name" {
                name.is_some()
            } else {
                value.is_some()
            };
            if slot_taken {
                return Err(syn(
                    format!(
                        "Formal parameter \"{}\" was supplied twice.",
                        n.k.to_ascii_uppercase()
                    ),
                    n.line,
                ));
            }
            c.expect_op("=")?;
            let e = self.arith(c)?;
            if n.k == "name" {
                name = Some(e);
            } else {
                value = Some(e);
            }
        }
        let Some(name) = name else {
            return Err(syn(
                "Obligatory parameter \"NAME\" was not supplied.".into(),
                c.line,
            ));
        };
        let Some(value) = value else {
            return Err(syn(
                "Obligatory parameter \"VALUE\" was not supplied.".into(),
                c.line,
            ));
        };
        Ok(St::Header(name, value))
    }
    fn check_method(m: &Tok) -> R<()> {
        if m.k != "response->set_header_field" {
            return Err(lerr(
                "E-4707",
                format!(
                    "Method \"{}\" is unknown or PROTECTED or PRIVATE.",
                    clip(&m.v).to_ascii_uppercase()
                ),
                Some(m.line),
            ));
        }
        Ok(())
    }
    fn functional_call(&mut self, c: &mut Cur) -> R<St> {
        let m = c.next();
        Self::check_method(&m)?;
        if c.is_kw("exporting") {
            c.next();
        }
        let ps = self.header_params(c, true)?;
        c.expect_op(")")?;
        c.end()?;
        Ok(ps)
    }

    fn statement(&mut self) -> R<Stmt> {
        let st = &self.stmts[self.si];
        self.si += 1;
        let first = self.si == 1;
        let line = st.line;
        let mut c = Cur::new(st.toks.clone(), line);
        let k = self.statement_kind(&mut c, line, first)?;
        Ok(Stmt { line, k })
    }

    fn statement_kind(&mut self, c: &mut Cur, line: usize, first: bool) -> R<St> {
        // Block statements recurse through `block`; keep their frames separate and small.
        let t0 = c.peek(0);
        if t0.t == TT::Id && !c.is_op_at("=", 1) {
            match t0.k.as_str() {
                "if" => {
                    c.next();
                    return self.parse_if(c);
                }
                "case" => {
                    c.next();
                    return self.parse_case(c, line);
                }
                "do" => {
                    c.next();
                    return self.parse_do(c);
                }
                _ => {}
            }
        }
        self.statement_other(c, line, first)
    }

    #[inline(never)]
    fn parse_if(&mut self, c: &mut Cur) -> R<St> {
        const ENDERS: &[&str] = &["elseif", "else", "endif"];
        let c0 = self.cond(c)?;
        c.end()?;
        let b0 = self.block(Some(ENDERS))?;
        let mut branches = vec![(c0, b0)];
        let mut else_body: Option<Vec<Stmt>> = None;
        loop {
            let (l2, mut c2, k) = self.closer();
            let k = k.unwrap_or_default();
            if k == "endif" {
                c2.end()?;
                break;
            }
            if else_body.is_some() {
                return Err(syn(
                    format!(
                        "\"{}\" after \"ELSE\" is not allowed.",
                        k.to_ascii_uppercase()
                    ),
                    l2,
                ));
            }
            if k == "elseif" {
                let cc = self.cond(&mut c2)?;
                c2.end()?;
                let b = self.block(Some(ENDERS))?;
                branches.push((cc, b));
            } else {
                c2.end()?;
                else_body = Some(self.block(Some(ENDERS))?);
            }
        }
        Ok(St::If {
            branches,
            else_body,
        })
    }

    #[inline(never)]
    fn parse_case(&mut self, c: &mut Cur, line: usize) -> R<St> {
        let subject = self.arith(c)?;
        c.end()?;
        let mut whens = Vec::new();
        let mut others: Option<Vec<Stmt>> = None;
        loop {
            if self.si >= self.stmts.len() {
                return Err(syn("\"ENDCASE\" is missing.".into(), line));
            }
            let (l2, mut c2, k) = self.closer();
            if k.as_deref() == Some("endcase") {
                c2.end()?;
                break;
            }
            if k.as_deref() != Some("when") {
                return Err(syn(
                    "Only \"WHEN\" may directly follow \"CASE\".".into(),
                    l2,
                ));
            }
            if others.is_some() {
                return Err(syn("\"WHEN OTHERS\" must be the last WHEN.".into(), l2));
            }
            if c2.is_kw("others") {
                c2.next();
                c2.end()?;
                others = Some(self.block(Some(&["when", "endcase"]))?);
                continue;
            }
            let mut vals = vec![self.arith(&mut c2)?];
            while c2.is_kw("or") {
                c2.next();
                vals.push(self.arith(&mut c2)?);
            }
            c2.end()?;
            let body = self.block(Some(&["when", "endcase"]))?;
            whens.push((vals, body));
        }
        Ok(St::Case {
            subject,
            whens,
            others,
        })
    }

    #[inline(never)]
    fn parse_do(&mut self, c: &mut Cur) -> R<St> {
        let mut times = None;
        if !c.at_end() {
            times = Some(self.arith(c)?);
            c.expect_kw("times")?;
        }
        c.end()?;
        let body = self.block(Some(&["enddo"]))?;
        self.closer().1.end()?;
        Ok(St::Do { times, body })
    }

    #[inline(never)]
    fn statement_other(&mut self, c: &mut Cur, line: usize, first: bool) -> R<St> {
        let t0 = c.peek(0).clone();
        if t0.t == TT::Id && c.is_op_at("=", 1) {
            let tgt = self.target(c)?;
            c.next();
            let e = self.arith(c)?;
            c.end()?;
            return Ok(St::Assign(tgt, e));
        }
        if t0.t == TT::Fn {
            return self.functional_call(c);
        }
        if t0.t != TT::Id {
            return Err(syn(
                format!("\"{}\" is not an ABAP statement.", clip(&t0.v)),
                line,
            ));
        }
        c.next();
        match t0.k.as_str() {
            "report" | "program" => {
                if !first {
                    return Err(syn(format!("{} must be the first statement of the program.", t0.k.to_ascii_uppercase()), line));
                }
                if c.next().t != TT::Id {
                    return Err(syn("Program name expected.".into(), line));
                }
                c.end()?;
                Ok(St::Nop)
            }
            "data" => self.data_decl(c, line),
            "move" => {
                let e = self.arith(c)?;
                c.expect_kw("to")?;
                let tgt = self.target(c)?;
                c.end()?;
                Ok(St::Assign(tgt, e))
            }
            "clear" => {
                let tgt = self.target(c)?;
                c.end()?;
                Ok(St::Clear(tgt))
            }
            "concatenate" => {
                let mut parts = Vec::new();
                while !c.at_end() && !c.is_kw("into") {
                    parts.push(self.primary(c)?);
                }
                if parts.is_empty() {
                    return Err(syn("CONCATENATE needs at least one operand.".into(), line));
                }
                c.expect_kw("into")?;
                let target = self.char_target(c)?;
                let mut sep = None;
                if c.is_kw("separated") {
                    c.next();
                    c.expect_kw("by")?;
                    sep = Some(self.primary(c)?);
                }
                c.end()?;
                Ok(St::Concat { parts, target, sep })
            }
            "condense" => {
                let tgt = self.char_target(c)?;
                let mut no_gaps = false;
                if c.is_kw("no-gaps") {
                    c.next();
                    no_gaps = true;
                }
                c.end()?;
                Ok(St::Condense(tgt, no_gaps))
            }
            "translate" => {
                let tgt = self.char_target(c)?;
                c.expect_kw("to")?;
                let dir = c.next();
                if dir.t != TT::Id || (dir.k != "upper" && dir.k != "lower") {
                    return Err(syn("\"UPPER CASE\" or \"LOWER CASE\" expected.".into(), line));
                }
                c.expect_kw("case")?;
                c.end()?;
                Ok(St::Translate(tgt, dir.k == "upper"))
            }
            "replace" => {
                let mut all = false;
                if c.is_kw("all") {
                    c.next();
                    c.expect_kw("occurrences")?;
                    c.expect_kw("of")?;
                    all = true;
                } else if c.is_kw("first") {
                    c.next();
                    c.expect_kw("occurrence")?;
                    c.expect_kw("of")?;
                }
                let pat = self.primary(c)?;
                let (target, rep);
                if c.is_kw("in") {
                    c.next();
                    target = self.char_target(c)?;
                    c.expect_kw("with")?;
                    rep = self.primary(c)?;
                } else {
                    c.expect_kw("with")?;
                    rep = self.primary(c)?;
                    c.expect_kw("into")?;
                    target = self.char_target(c)?;
                }
                c.end()?;
                Ok(St::Replace { all, pat, rep, target })
            }
            "check" => {
                let cc = self.cond(c)?;
                c.end()?;
                Ok(St::Check(cc))
            }
            "exit" => {
                c.end()?;
                Ok(St::Exit)
            }
            "write" => {
                let mut nl = false;
                if c.is_op("/") {
                    c.next();
                    nl = true;
                }
                let e = if c.at_end() { None } else { Some(self.primary(c)?) };
                c.end()?;
                Ok(St::Write { nl, e })
            }
            "message" => {
                let e = self.primary(c)?;
                c.expect_kw("type")?;
                let ty = self.primary(c)?;
                c.end()?;
                Ok(St::Message(e, ty))
            }
            "raise" => {
                c.expect_kw("exception")?;
                c.expect_kw("type")?;
                let cls = c.next();
                if cls.t != TT::Id {
                    return Err(syn("Exception class expected.".into(), line));
                }
                if !(cls.k.starts_with("cx_") || cls.k.starts_with("zcx_")) {
                    return Err(lerr(
                        "E-4707",
                        format!(
                            "Class \"{}\" is unknown (exception classes start with CX_).",
                            clip(&cls.v).to_ascii_uppercase()
                        ),
                        Some(line),
                    ));
                }
                c.end()?;
                Ok(St::Raise(js::st(&cls.v).to_ascii_uppercase()))
            }
            "call" => {
                c.expect_kw("method")?;
                if c.peek(0).t == TT::Fn {
                    return self.functional_call(c);
                }
                let m = c.next();
                if m.t != TT::Id {
                    return Err(syn("Method name expected.".into(), line));
                }
                Self::check_method(&m)?;
                c.expect_kw("exporting")?;
                self.header_params(c, false)
            }
            "elseif" | "else" | "endif" | "when" | "endcase" | "enddo" => Err(syn(
                format!("Incorrect nesting: \"{}\" has no opening statement.", t0.k.to_ascii_uppercase()),
                line,
            )),
            _ => Err(lerr(
                "E-4708",
                format!(
                    "Statement \"{}\" is not defined (or not approved on this 4.6C kernel). Check your spelling.",
                    clip(&t0.v).to_ascii_uppercase()
                ),
                Some(line),
            )),
        }
    }
}

fn chain(first: Expr, rest: Vec<(BinOp, Expr, usize)>) -> Expr {
    if rest.is_empty() {
        first
    } else {
        Expr::Chain(Box::new(first), rest)
    }
}

// ============================================================================
// Values and conversions
// ============================================================================

fn round_half_away(x: f64) -> f64 {
    if x.is_nan() {
        return f64::NAN;
    }
    // Math.sign(x) * Math.round(Math.abs(x)) + 0
    let r = x.abs().round();
    let s = if x > 0.0 {
        1.0
    } else if x < 0.0 {
        -1.0
    } else {
        x
    };
    s * r + 0.0
}
fn fmt_int(n: f64) -> String {
    if n < 0.0 {
        format!("{}-", js::num_to_string(-n))
    } else {
        js::num_to_string(n)
    }
}
fn fmt_p(n: f64, dec: Option<u32>) -> String {
    let a = n.abs();
    let s = match dec {
        None => js::num_to_string(js::round_precision(a, 15)),
        Some(d) => js::to_fixed(a, d as usize),
    };
    if n < 0.0 {
        format!("{s}-")
    } else {
        s
    }
}
fn chars(val: &Val) -> U16 {
    match val {
        Val::C(v) => rtrim_spaces(v).to_vec(),
        Val::S(v) => v.clone(),
        Val::I(n) => u(&fmt_int(*n)),
        Val::P(n, d) => u(&fmt_p(*n, *d)),
    }
}
fn raw(val: &Val) -> U16 {
    match val {
        Val::C(v) | Val::S(v) => v.clone(),
        _ => chars(val),
    }
}
fn to_num(val: &Val, line: usize) -> R<f64> {
    let v = match val {
        Val::I(n) | Val::P(n, _) => return Ok(*n),
        Val::C(v) | Val::S(v) => v,
    };
    let s = trim_spaces(v);
    if s.is_empty() {
        return Ok(0.0);
    }
    let (m, neg) = match s.last() {
        Some(&c) if c == b'-' as u16 => (&s[..s.len() - 1], true),
        _ => (s, false),
    };
    // /^[+-]?\d+(?:\.\d+)?$/
    let mut i = 0;
    if i < m.len() && (m[i] == b'+' as u16 || m[i] == b'-' as u16) {
        i += 1;
    }
    let ds = i;
    while i < m.len() && is_digit(Some(m[i])) {
        i += 1;
    }
    let mut ok = i > ds;
    if ok && i < m.len() && m[i] == b'.' as u16 {
        i += 1;
        let fs = i;
        while i < m.len() && is_digit(Some(m[i])) {
            i += 1;
        }
        ok = i > fs;
    }
    if ok && i == m.len() {
        let n: f64 = js::st(m).parse().unwrap_or(f64::NAN);
        return Ok(if neg { -n } else { n });
    }
    Err(lerr(
        "E-4706",
        format!(
            "Runtime error CONVT_NO_NUMBER (CX_SY_CONVERSION_NO_NUMBER): unable to interpret \"{}\" as a number.",
            clip(v)
        ),
        Some(line),
    ))
}
fn overflow(line: usize) -> MiddlewareError {
    lerr(
        "E-4706",
        "Runtime error BCD_OVERFLOW (CX_SY_ARITHMETIC_OVERFLOW): overflow during an arithmetic operation.".into(),
        Some(line),
    )
}
fn pow10(n: i64) -> f64 {
    js::pow(10.0, n as f64)
}

#[derive(Debug, Clone)]
struct Var {
    ty: Ty,
    len: usize,
    dec: u32,
    val: Val,
}

fn convert(ty: Ty, len: usize, dec: u32, val: &Val, line: usize) -> R<Val> {
    match ty {
        Ty::Str => Ok(Val::S(cap_str(chars(val)))),
        Ty::C => {
            if let Val::I(n) | Val::P(n, _) = val {
                let digits = match val {
                    Val::I(_) => js::num_to_string(n.abs()),
                    Val::P(_, d) => fmt_p(n.abs(), *d),
                    _ => String::new(),
                };
                let mut s = u(&digits);
                s.push(if *n < 0.0 { b'-' as u16 } else { 32 });
                if s.len() > len && *n >= 0.0 {
                    s.pop();
                }
                if s.len() > len {
                    let mut t = vec![b'*' as u16];
                    t.extend_from_slice(&s[s.len() - len + 1..]);
                    s = t;
                } else {
                    let mut t = vec![32u16; len - s.len()];
                    t.extend_from_slice(&s);
                    s = t;
                }
                s.truncate(len);
                return Ok(Val::C(s));
            }
            let mut s = match val {
                Val::C(v) | Val::S(v) => v.clone(),
                _ => Vec::new(),
            };
            if s.len() > len {
                s.truncate(len);
            } else {
                s.resize(len, 32);
            }
            Ok(Val::C(s))
        }
        Ty::I => {
            let r = round_half_away(to_num(val, line)?);
            if !r.is_finite() || !(-2147483648.0..=2147483647.0).contains(&r) {
                return Err(overflow(line));
            }
            Ok(Val::I(r))
        }
        Ty::P => {
            let x = to_num(val, line)?;
            let f = pow10(dec as i64);
            let r = round_half_away(x * f) / f;
            if !r.is_finite() || r.abs() >= pow10(2 * len as i64 - 1 - dec as i64) {
                return Err(overflow(line));
            }
            Ok(Val::P(r, Some(dec)))
        }
    }
}
fn initial(ty: Ty, len: usize, dec: u32) -> Val {
    match ty {
        Ty::C => Val::C(vec![32; len]),
        Ty::Str => Val::S(Vec::new()),
        Ty::I => Val::I(0.0),
        Ty::P => Val::P(0.0, Some(dec)),
    }
}

// ---- CP wildcard matcher ------------------------------------------------------

/// Lower-cased form of one UTF-16 unit (JS `c.toLowerCase()` may yield several units).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Lu([u16; 4], u8);

fn lower_unit(c: u16) -> Lu {
    if c < 0x80 {
        return Lu([(c as u8).to_ascii_lowercase() as u16, 0, 0, 0], 1);
    }
    let Some(ch) = char::from_u32(c as u32) else {
        return Lu([c, 0, 0, 0], 1);
    };
    let mut out = [0u16; 4];
    let mut n = 0usize;
    for lc in ch.to_lowercase() {
        let mut b = [0u16; 2];
        for &x in lc.encode_utf16(&mut b).iter() {
            if n < 4 {
                out[n] = x;
                n += 1;
            }
        }
    }
    Lu(out, n as u8)
}

#[derive(Debug, Clone, Copy)]
enum Cp {
    Lit(u16, bool, Lu),
    Star,
    One,
}

fn cp_compile(p: &[u16]) -> Vec<Cp> {
    let mut out: Vec<Cp> = Vec::new();
    let mut i = 0;
    while i < p.len() {
        let ch = p[i];
        if ch == b'#' as u16 && i + 1 < p.len() {
            i += 1;
            out.push(Cp::Lit(p[i], true, Lu([p[i], 0, 0, 0], 1)));
        } else if ch == b'*' as u16 {
            if !matches!(out.last(), Some(Cp::Star)) {
                out.push(Cp::Star);
            }
        } else if ch == b'+' as u16 {
            out.push(Cp::One);
        } else {
            out.push(Cp::Lit(ch, false, lower_unit(ch)));
        }
        i += 1;
    }
    out
}

/// Linear-memory, O(n*m) worst-case wildcard matcher (no regex, no exponential backtracking).
fn cp_match(s: &[u16], pat: &[Cp], rt: &mut Rt) -> R<bool> {
    let (mut i, mut j) = (0usize, 0usize);
    let mut star_j: Option<usize> = None;
    let mut star_i = 0usize;
    let mut work: u64 = 0;
    let eq = |c: u16, tok: &Cp| match tok {
        Cp::One => true,
        Cp::Lit(ch, true, _) => c == *ch,
        Cp::Lit(_, false, low) => lower_unit(c) == *low,
        Cp::Star => false,
    };
    while i < s.len() {
        work += 1;
        if work.is_multiple_of(1024) {
            rt.tick()?;
        }
        if j < pat.len() && !matches!(pat[j], Cp::Star) && eq(s[i], &pat[j]) {
            i += 1;
            j += 1;
        } else if j < pat.len() && matches!(pat[j], Cp::Star) {
            star_j = Some(j);
            j += 1;
            star_i = i;
        } else if let Some(sj) = star_j {
            j = sj + 1;
            star_i += 1;
            i = star_i;
        } else {
            return Ok(false);
        }
    }
    while j < pat.len() && matches!(pat[j], Cp::Star) {
        j += 1;
    }
    Ok(j == pat.len())
}

/// Units of `b` that a JS `Set(b)` (built from code points) would contain as single units.
fn unit_set(b: &[u16]) -> Vec<u16> {
    let mut out: Vec<u16> = js::code_points(b)
        .into_iter()
        .filter(|cp| cp.len() == 1)
        .map(|cp| cp[0])
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

// ============================================================================
// Interpreter
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flow {
    Normal,
    Halt,
    Exit,
    Check,
}

struct Interp<'r> {
    rt: &'r mut Rt,
    vars: HashMap<String, Var>,
    loop_depth: usize,
    force_p: bool,
    cur: Option<U16>,
}

fn run_abap(src: &[u16], rt: &mut Rt) -> R<()> {
    let toks = tokenize(src)?;
    let stmts = statements(toks)?;
    let mut declared = HashMap::new();
    for &(name, ty, len, ro) in PREDEF {
        declared.insert(
            name.to_string(),
            Meta {
                ty,
                len,
                dec: 0,
                ro,
                init: None,
                line: 0,
            },
        );
    }
    let mut p = Parser {
        stmts,
        si: 0,
        declared,
        decls: Vec::new(),
        depth: 0,
    };
    let body = p.block(None)?;

    let mut vars = HashMap::new();
    for &(name, ty, len, _ro) in PREDEF {
        let v: U16 = match name {
            "request-method" => rt.verb.clone(),
            "request-path" => rt.path.clone(),
            "request-agent" => rt.ua.clone(),
            "request-body" => rt.body.clone(),
            "sy-datum" => u("19991231"),
            "sy-uzeit" => u("235959"),
            "sy-uname" => u("DDIC"),
            "sy-sysid" => u("MYS"),
            "sy-mandt" => u("800"),
            "space" => u(" "),
            _ => Vec::new(),
        };
        let val = match ty {
            Ty::I => Val::I(0.0),
            Ty::C => {
                let mut v = v;
                if v.len() < len {
                    v.resize(len, 32);
                }
                Val::C(v)
            }
            _ => Val::S(v),
        };
        vars.insert(
            name.to_string(),
            Var {
                ty,
                len,
                dec: 0,
                val,
            },
        );
    }
    for (name, meta) in &p.decls {
        let mut val = initial(meta.ty, meta.len, meta.dec);
        if let Some(init) = &meta.init {
            rt.line = Some(meta.line);
            val = convert(meta.ty, meta.len, meta.dec, init, meta.line)?;
        }
        vars.insert(
            name.clone(),
            Var {
                ty: meta.ty,
                len: meta.len,
                dec: meta.dec,
                val,
            },
        );
    }
    let mut it = Interp {
        rt,
        vars,
        loop_depth: 0,
        force_p: false,
        cur: None,
    };
    let r = it.run(&body);
    it.flush_write();
    r.map(|_| ())
}

impl Interp<'_> {
    fn flush_write(&mut self) {
        if let Some(c) = self.cur.take() {
            self.rt.log(&c);
        }
    }
    fn get(&self, name: &str) -> Val {
        match self.vars.get(name) {
            Some(v) => match (&v.val, v.ty) {
                (Val::P(n, _), Ty::P) => Val::P(*n, Some(v.dec)),
                (val, _) => val.clone(),
            },
            None => Val::S(Vec::new()),
        }
    }
    fn var_meta(&self, name: &str) -> (Ty, usize, u32) {
        self.vars
            .get(name)
            .map(|v| (v.ty, v.len, v.dec))
            .unwrap_or((Ty::Str, 0, 0))
    }
    fn raw_val(&self, name: &str) -> U16 {
        match self.vars.get(name).map(|v| &v.val) {
            Some(Val::C(s)) | Some(Val::S(s)) => s.clone(),
            Some(other) => chars(other),
            None => Vec::new(),
        }
    }
    fn set_var(&mut self, name: &str, val: &Val, line: usize) -> R<()> {
        let (ty, len, dec) = self.var_meta(name);
        let nv = convert(ty, len, dec, val, line)?;
        let rewrite = if name == "request-path" {
            Some(chars(&nv))
        } else {
            None
        };
        if let Some(v) = self.vars.get_mut(name) {
            v.val = nv;
        }
        if let Some(p) = rewrite {
            self.rt.rewrite(&p)?;
        }
        Ok(())
    }
    fn set_sy(&mut self, name: &str, n: f64) {
        if let Some(v) = self.vars.get_mut(name) {
            v.val = Val::I(n);
        }
    }

    fn ev(&mut self, n: &Expr) -> R<Val> {
        match n {
            Expr::Chain(first, rest) => {
                for _ in 0..rest.len() {
                    self.rt.tick()?;
                }
                let mut acc = self.ev(first)?;
                for (op, b, line) in rest {
                    let bv = self.ev(b)?;
                    acc = self.arith(*op, &acc, &bv, *line)?;
                }
                Ok(acc)
            }
            _ => {
                self.rt.tick()?;
                match n {
                    Expr::Lit(v) => Ok(v.clone()),
                    Expr::Var(name) => Ok(self.get(name)),
                    Expr::Strlen(a) => {
                        let v = self.ev(a)?;
                        Ok(Val::I(chars(&v).len() as f64))
                    }
                    Expr::Neg(a, line) => {
                        let v = self.ev(a)?;
                        match v {
                            Val::I(x) => Ok(Val::I(-x + 0.0)),
                            Val::P(_, d) => Ok(Val::P(-to_num(&v, *line)?, d)),
                            _ => Ok(Val::P(-to_num(&v, *line)?, None)),
                        }
                    }
                    Expr::Chain(..) => Ok(Val::S(Vec::new())),
                }
            }
        }
    }

    fn arith(&mut self, op: BinOp, a: &Val, b: &Val, line: usize) -> R<Val> {
        let int_calc =
            !self.force_p && matches!(a, Val::I(_)) && matches!(b, Val::I(_)) && op != BinOp::Pow;
        let x = to_num(a, line)?;
        let y = to_num(b, line)?;
        let zero = || {
            lerr(
                "E-4706",
                "Runtime error COMPUTE_INT_ZERODIVIDE (CX_SY_ZERODIVIDE): division by zero.".into(),
                Some(line),
            )
        };
        let r = match op {
            BinOp::Add => x + y,
            BinOp::Sub => x - y,
            BinOp::Mul => x * y,
            BinOp::Div => {
                if y == 0.0 {
                    if x != 0.0 {
                        return Err(zero());
                    }
                    0.0
                } else if int_calc {
                    round_half_away(x / y)
                } else {
                    x / y
                }
            }
            BinOp::IDiv | BinOp::Mod => {
                if y == 0.0 {
                    if x != 0.0 {
                        return Err(zero());
                    }
                    0.0
                } else {
                    let ay = y.abs();
                    let m = ((x % ay) + ay) % ay;
                    if op == BinOp::Mod {
                        m
                    } else {
                        (x - m) / y
                    }
                }
            }
            BinOp::Pow => js::pow(x, y),
        };
        if !r.is_finite() {
            return Err(overflow(line));
        }
        if int_calc {
            if !(-2147483648.0..=2147483647.0).contains(&r) {
                return Err(overflow(line));
            }
            return Ok(Val::I(r + 0.0));
        }
        Ok(Val::P(r + 0.0, None))
    }

    fn cmp_vals(&self, a: &Val, b: &Val, line: usize) -> R<i32> {
        let num_a = matches!(a, Val::I(_) | Val::P(..));
        let num_b = matches!(b, Val::I(_) | Val::P(..));
        if num_a || num_b {
            let x = to_num(a, line)?;
            let y = to_num(b, line)?;
            return Ok(if x < y {
                -1
            } else if x > y {
                1
            } else {
                0
            });
        }
        let (x, y) = if let (Val::C(av), Val::C(bv)) = (a, b) {
            let len = av.len().max(bv.len());
            let mut x = av.clone();
            x.resize(len, 32);
            let mut y = bv.clone();
            y.resize(len, 32);
            (x, y)
        } else {
            (chars(a), chars(b))
        };
        Ok(match x.cmp(&y) {
            std::cmp::Ordering::Less => -1,
            std::cmp::Ordering::Greater => 1,
            std::cmp::Ordering::Equal => 0,
        })
    }

    fn test(&mut self, n: &Cond) -> R<bool> {
        match n {
            Cond::Or(items) | Cond::And(items) => {
                let is_or = matches!(n, Cond::Or(_));
                for _ in 1..items.len() {
                    self.rt.tick()?;
                }
                for it in items {
                    let r = self.test(it)?;
                    if r == is_or {
                        return Ok(is_or);
                    }
                }
                Ok(!is_or)
            }
            _ => {
                self.rt.tick()?;
                match n {
                    Cond::Not(a) => Ok(!self.test(a)?),
                    Cond::Initial(e, neg) => {
                        let v = self.ev(e)?;
                        let r = match &v {
                            Val::C(s) => trim_spaces(s).is_empty(),
                            Val::S(s) => s.is_empty(),
                            Val::I(x) | Val::P(x, _) => *x == 0.0,
                        };
                        Ok(if *neg { !r } else { r })
                    }
                    Cond::Cmp(op, a, b, line) => {
                        let av = self.ev(a)?;
                        let bv = self.ev(b)?;
                        self.compare(*op, &av, &bv, *line)
                    }
                    _ => Ok(false),
                }
            }
        }
    }

    fn compare(&mut self, op: CmpOp, a: &Val, b: &Val, line: usize) -> R<bool> {
        Ok(match op {
            CmpOp::Eq => self.cmp_vals(a, b, line)? == 0,
            CmpOp::Ne => self.cmp_vals(a, b, line)? != 0,
            CmpOp::Lt => self.cmp_vals(a, b, line)? < 0,
            CmpOp::Gt => self.cmp_vals(a, b, line)? > 0,
            CmpOp::Le => self.cmp_vals(a, b, line)? <= 0,
            CmpOp::Ge => self.cmp_vals(a, b, line)? >= 0,
            CmpOp::Co | CmpOp::Cn => {
                let s = raw(a);
                let set = unit_set(&raw(b));
                let mut k = 0;
                while k < s.len() && set.binary_search(&s[k]).is_ok() {
                    k += 1;
                }
                self.set_sy("sy-fdpos", k as f64);
                (k == s.len()) == (op == CmpOp::Co)
            }
            CmpOp::Ca | CmpOp::Na => {
                let s = raw(a);
                let set = unit_set(&raw(b));
                let mut k = 0;
                while k < s.len() && set.binary_search(&s[k]).is_err() {
                    k += 1;
                }
                self.set_sy("sy-fdpos", k as f64);
                (k < s.len()) == (op == CmpOp::Ca)
            }
            CmpOp::Cs | CmpOp::Ns => {
                let s = chars(a);
                let f = chars(b);
                let idx = if f.is_empty() {
                    Some(0)
                } else {
                    js::index_of(&js::lower(&s), &js::lower(&f), 0)
                };
                self.set_sy("sy-fdpos", idx.unwrap_or(s.len()) as f64);
                idx.is_some() == (op == CmpOp::Cs)
            }
            CmpOp::Cp | CmpOp::Np => {
                let pat = cp_compile(&chars(b));
                cp_match(&chars(a), &pat, self.rt)? == (op == CmpOp::Cp)
            }
        })
    }

    fn run(&mut self, list: &[Stmt]) -> R<Flow> {
        for s in list {
            let r = self.exec(s)?;
            if r != Flow::Normal {
                return Ok(r);
            }
        }
        Ok(Flow::Normal)
    }

    fn exec(&mut self, s: &Stmt) -> R<Flow> {
        self.rt.line = Some(s.line);
        self.rt.tick()?;
        let line = s.line;
        // Block statements recurse through `run`; keep their frames separate and small.
        match &s.k {
            St::If {
                branches,
                else_body,
            } => self.exec_if(branches, else_body),
            St::Case {
                subject,
                whens,
                others,
            } => self.exec_case(subject, whens, others, line),
            St::Do { times, body } => self.exec_do(times, body, line),
            _ => self.exec_simple(s, line),
        }
    }

    #[inline(never)]
    fn exec_if(
        &mut self,
        branches: &[(Cond, Vec<Stmt>)],
        else_body: &Option<Vec<Stmt>>,
    ) -> R<Flow> {
        for (c, body) in branches {
            if self.test(c)? {
                return self.run(body);
            }
        }
        if let Some(b) = else_body {
            return self.run(b);
        }
        Ok(Flow::Normal)
    }

    #[inline(never)]
    fn exec_case(
        &mut self,
        subject: &Expr,
        whens: &[(Vec<Expr>, Vec<Stmt>)],
        others: &Option<Vec<Stmt>>,
        line: usize,
    ) -> R<Flow> {
        let v = self.ev(subject)?;
        for (vals, body) in whens {
            for e in vals {
                let ev = self.ev(e)?;
                if self.cmp_vals(&v, &ev, line)? == 0 {
                    return self.run(body);
                }
            }
        }
        if let Some(b) = others {
            return self.run(b);
        }
        Ok(Flow::Normal)
    }

    #[inline(never)]
    fn exec_do(&mut self, times: &Option<Expr>, body: &[Stmt], line: usize) -> R<Flow> {
        let n = match times {
            Some(t) => {
                let v = self.ev(t)?;
                round_half_away(to_num(&v, line)?)
            }
            None => f64::INFINITY,
        };
        let saved = self.vars.get("sy-index").map(|v| v.val.clone());
        self.loop_depth += 1;
        let r = self.do_loop(n, body);
        self.loop_depth -= 1;
        if let (Some(v), Some(saved)) = (self.vars.get_mut("sy-index"), saved) {
            v.val = saved;
        }
        if r? == Flow::Halt {
            return Ok(Flow::Halt);
        }
        Ok(Flow::Normal)
    }

    #[inline(never)]
    fn exec_simple(&mut self, s: &Stmt, line: usize) -> R<Flow> {
        match &s.k {
            St::If { .. } | St::Case { .. } | St::Do { .. } => {}
            St::Nop => {}
            St::Assign(target, e) => {
                self.force_p = self.var_meta(target).0 == Ty::P;
                let r = self.ev(e).and_then(|v| self.set_var(target, &v, line));
                self.force_p = false;
                r?;
            }
            St::Clear(target) => {
                if let Some(v) = self.vars.get_mut(target) {
                    v.val = initial(v.ty, v.len, v.dec);
                }
            }
            St::Concat { parts, target, sep } => {
                let mut ps = Vec::with_capacity(parts.len());
                for e in parts {
                    let v = self.ev(e)?;
                    ps.push(chars(&v));
                }
                let mut sepv = Vec::new();
                if let Some(se) = sep {
                    let sv = self.ev(se)?;
                    sepv = match &sv {
                        Val::C(v) => v.clone(),
                        other => chars(other),
                    };
                }
                let mut out: U16 = Vec::new();
                for (k, p) in ps.iter().enumerate() {
                    if k > 0 {
                        out.extend_from_slice(&sepv);
                    }
                    out.extend_from_slice(p);
                }
                let mut rc = 0.0;
                if out.len() > lim::VALUE {
                    out.truncate(lim::VALUE);
                    rc = 4.0;
                }
                let (ty, len, _) = self.var_meta(target);
                if ty == Ty::C && out.len() > len {
                    rc = 4.0;
                }
                self.set_var(target, &Val::S(out), line)?;
                self.set_sy("sy-subrc", rc);
            }
            St::Condense(target, no_gaps) => {
                let src = self.raw_val(target);
                let mut out = Vec::new();
                let mut pending = false;
                for &ch in &src {
                    if ch == 32 {
                        pending = !out.is_empty();
                        continue;
                    }
                    if pending && !no_gaps {
                        out.push(32);
                    }
                    pending = false;
                    out.push(ch);
                }
                self.set_var(target, &Val::S(out), line)?;
            }
            St::Translate(target, up) => {
                let v = self.raw_val(target);
                let m = if *up { js::upper(&v) } else { js::lower(&v) };
                self.set_var(target, &Val::S(m), line)?;
            }
            St::Replace {
                all,
                pat,
                rep,
                target,
            } => {
                let pv = self.ev(pat)?;
                let p = chars(&pv);
                let rv = self.ev(rep)?;
                let r = chars(&rv);
                if p.is_empty() {
                    return Err(lerr(
                        "E-4706",
                        "Runtime error REPLACE_INFINITE_LOOP (CX_SY_REPLACE_INFINITE_LOOP): the search pattern is empty."
                            .into(),
                        Some(line),
                    ));
                }
                let cur = self.raw_val(target);
                let (out, n) = literal_replace(&cur, &p, &r, if *all { -1 } else { 1 });
                let mut rc = if n > 0 { 0.0 } else { 4.0 };
                let (ty, len, _) = self.var_meta(target);
                if ty == Ty::C && rtrim_spaces(&out).len() > len {
                    rc = 2.0;
                }
                self.set_var(target, &Val::S(out), line)?;
                self.set_sy("sy-subrc", rc);
            }
            St::Check(c) => {
                if !self.test(c)? {
                    return Ok(if self.loop_depth > 0 {
                        Flow::Check
                    } else {
                        Flow::Halt
                    });
                }
            }
            St::Exit => {
                return Ok(if self.loop_depth > 0 {
                    Flow::Exit
                } else {
                    Flow::Halt
                })
            }
            St::Write { nl, e } => {
                let text = match e {
                    Some(e) => {
                        let v = self.ev(e)?;
                        chars(&v)
                    }
                    None => Vec::new(),
                };
                match self.cur.take() {
                    Some(c) if !*nl => {
                        self.cur = Some(if c.is_empty() {
                            text
                        } else {
                            cap_str(js::concat(&[&c, &[32], &text]))
                        });
                    }
                    prev => {
                        if let Some(p) = prev {
                            self.rt.log(&p);
                        }
                        self.cur = Some(text);
                    }
                }
            }
            St::Message(e, ty) => {
                let ev = self.ev(e)?;
                let text = chars(&ev);
                let tv = self.ev(ty)?;
                let t = js::upper(trim_spaces(&chars(&tv)));
                self.flush_write();
                let ts = js::st(&t);
                match ts.as_str() {
                    "E" | "A" | "X" => {
                        self.rt.reject(&text, "E-4720");
                        return Ok(Flow::Halt);
                    }
                    "I" | "S" | "W" => {
                        let msg = js::concat(&[&t, &u(": "), &text]);
                        self.rt.log(&msg);
                    }
                    _ => {
                        return Err(lerr(
                            "E-4706",
                            format!(
                                "Runtime error MESSAGE_TYPE_UNKNOWN: message type \"{}\" is unknown (use I, S, W, E, A or X).",
                                clip(&t)
                            ),
                            Some(line),
                        ));
                    }
                }
            }
            St::Raise(cls) => {
                self.flush_write();
                let msg = format!(
                    "{cls}: An exception with the type {cls} occurred, but was neither handled locally nor declared in a RAISING clause"
                );
                self.rt.reject(&u(&msg), "E-4720");
                return Ok(Flow::Halt);
            }
            St::Header(name, value) => {
                let nv = self.ev(name)?;
                let n = chars(&nv);
                let vv = self.ev(value)?;
                let v = chars(&vv);
                self.rt.add_header(&n, &v)?;
                self.set_sy("sy-subrc", 0.0);
            }
        }
        Ok(Flow::Normal)
    }

    fn do_loop(&mut self, n: f64, body: &[Stmt]) -> R<Flow> {
        let mut k = 1.0;
        while k <= n {
            self.rt.tick()?;
            self.set_sy("sy-index", k);
            let r = self.run(body)?;
            if r == Flow::Exit {
                break;
            }
            if r == Flow::Halt {
                return Ok(Flow::Halt);
            }
            k += 1.0;
        }
        Ok(Flow::Normal)
    }
}

#[cfg(test)]
pub(crate) mod tests;

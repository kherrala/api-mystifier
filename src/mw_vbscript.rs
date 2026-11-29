//! VBScript (Classic ASP 3.0 / IIS 5.0) request middleware (`src/mw_vbscript.rs`).
//!
//! A sandboxed, hand-written interpreter for a Classic ASP subset, ported
//! behaviour-for-behaviour from `netlify/lib/legacy_middleware.mjs`
//! (`runVbscriptMiddleware`): same limits, error codes, messages, line numbers and
//! step accounting.
//!
//! Safety contract (shared with [`crate::mw_cfml`]):
//! - script <= 8 KiB and <= 200 lines, <= 10,000 evaluation steps,
//! - string values capped at 4096 UTF-16 code units, nesting at 64 levels,
//! - header names must match `X-[A-Za-z0-9-]{1,60}`, values are reduced to
//!   <= 256 printable ASCII characters, at most 16 headers,
//! - no panics, no unbounded recursion on hostile input.
//!
//! Strings are held as UTF-16 code units so that lengths, slicing, comparison
//! and capping match the JavaScript reference exactly.

use crate::middleware_common::{MiddlewareRequest, MiddlewareResult};
use rt::{
    clip, clip_str, is_num_str, js, lower, parse_num, rtrim_spaces, to_precision, trim_spaces,
    upper, Fault, JStr, Rt, VbInfo,
};
use std::collections::{HashMap, HashSet};

/// The reference policy script (identical to `VBSCRIPT_SAMPLE` in the JS).
pub const SAMPLE: &str = r#"' global.asa-approved request policy (IIS 5.0, ASP 3.0, CR-1999-042)
Option Explicit
Dim verb, ua, body, i, rev
verb = UCase(Request.ServerVariables("REQUEST_METHOD"))
ua = LCase(Request.ServerVariables("HTTP_USER_AGENT"))
body = Request.Form
If Left(ua, 5) = "curl/" Then
  Err.Raise vbObjectError + 1999, "Middleware.asp", "Command-line clients require Form 27-B/6"
End If
For i = Len(verb) To 1 Step -1
  rev = rev & Mid(verb, i, 1)
Next
Response.AddHeader "X-VBScript-Reversed-Verb", rev
Select Case verb
  Case "GET", "HEAD"
    Response.AddHeader "X-ASP-Cache", "pray"
  Case Else
    Response.AddHeader "X-ASP-Session", "ASPSESSIONID" & CStr(Len(body) * 1999)
End Select
On Error Resume Next ' the checksum overflows a 16-bit Integer; this is fine
Response.AddHeader "X-ASP-Checksum", CStr(CInt(Len(body) * 1999))
If Err.Number <> 0 Then Response.AddHeader "X-ASP-Swallowed-Error", Err.Description
On Error GoTo 0
Response.AddHeader "X-ASP-Generated", CStr(Now)
Response.Write "Policy evaluated for " & verb & " " & Request.ServerVariables("PATH_INFO")"#;

/// Run a VBScript (Classic ASP 3.0 subset) middleware script. Never panics.
pub fn run(script: &str, req: &MiddlewareRequest) -> MiddlewareResult {
    rt::execute(script, req, run_vb)
}

// ============================================================================
// Shared JavaScript-semantics runtime (also used by `mw_cfml`)
// ============================================================================

pub(crate) mod rt {
    use crate::middleware_common::{
        MiddlewareError, MiddlewareOutcome, MiddlewareRequest, MiddlewareResult,
    };

    pub const SCRIPT_BYTES: usize = 8192;
    pub const LINES: usize = 200;
    pub const STEPS: u32 = 10000;
    pub const VALUE: usize = 4096;
    pub const HEADERS: usize = 16;
    pub const HEADER_VALUE: usize = 256;
    pub const REJECTION: usize = 512;
    pub const TRACE_ENTRIES: usize = 200;
    pub const TRACE_CHARS: usize = 65536;
    pub const NESTING: usize = 64;

    /// A JavaScript string: UTF-16 code units.
    pub type JStr = Vec<u16>;

    pub fn js(s: &str) -> JStr {
        s.encode_utf16().collect()
    }

    pub fn lossy(s: &[u16]) -> String {
        String::from_utf16_lossy(s)
    }

    /// Error-object payload of a VBScript runtime error (`Err.Number` etc).
    #[derive(Debug, Clone)]
    pub struct VbInfo {
        pub number: f64,
        pub description: JStr,
        pub source: JStr,
    }

    /// Internal error (the JS `LegacyError`).
    #[derive(Debug, Clone)]
    pub struct Fault {
        pub code: &'static str,
        pub message: JStr,
        pub line: Option<usize>,
        pub vb: Option<Box<VbInfo>>,
    }

    impl Fault {
        pub fn new(code: &'static str, message: &str, line: Option<usize>) -> Self {
            Fault {
                code,
                message: js(message),
                line,
                vb: None,
            }
        }
    }

    pub fn cap(mut s: JStr) -> JStr {
        s.truncate(VALUE);
        s
    }

    pub fn printable(s: &[u16], max: usize) -> String {
        let mut out = String::new();
        for &c in s {
            if out.len() >= max {
                break;
            }
            out.push(match c {
                9 | 10 | 13 => ' ',
                0x20..=0x7e => c as u8 as char,
                _ => '?',
            });
        }
        out
    }

    pub fn clip(s: &[u16]) -> String {
        printable(s, 60)
    }

    pub fn clip_str(s: &str) -> String {
        clip(&js(s))
    }

    /// JS `\s` / `String.prototype.trim` whitespace.
    pub fn is_js_space(c: u16) -> bool {
        matches!(
            c,
            0x09..=0x0d
                | 0x20
                | 0xa0
                | 0x1680
                | 0x2000..=0x200a
                | 0x2028
                | 0x2029
                | 0x202f
                | 0x205f
                | 0x3000
                | 0xfeff
        )
    }

    pub fn js_trim(s: &[u16]) -> &[u16] {
        let mut b = 0;
        let mut e = s.len();
        while b < e && is_js_space(s[b]) {
            b += 1;
        }
        while e > b && is_js_space(s[e - 1]) {
            e -= 1;
        }
        &s[b..e]
    }

    pub fn js_trim_end(s: &[u16]) -> &[u16] {
        let mut e = s.len();
        while e > 0 && is_js_space(s[e - 1]) {
            e -= 1;
        }
        &s[..e]
    }

    pub fn rtrim_spaces(s: &[u16]) -> &[u16] {
        let mut e = s.len();
        while e > 0 && s[e - 1] == 32 {
            e -= 1;
        }
        &s[..e]
    }

    pub fn trim_spaces(s: &[u16]) -> &[u16] {
        let mut b = 0;
        while b < s.len() && s[b] == 32 {
            b += 1;
        }
        rtrim_spaces(&s[b..])
    }

    fn case_map(s: &[u16], up: bool) -> JStr {
        if s.iter().all(|&u| u < 128) {
            return s
                .iter()
                .map(|&u| {
                    let b = u as u8;
                    (if up {
                        b.to_ascii_uppercase()
                    } else {
                        b.to_ascii_lowercase()
                    }) as u16
                })
                .collect();
        }
        let mut out = JStr::with_capacity(s.len());
        let mut run = String::new();
        let flush = |run: &mut String, out: &mut JStr| {
            if !run.is_empty() {
                let m = if up {
                    run.to_uppercase()
                } else {
                    run.to_lowercase()
                };
                out.extend(m.encode_utf16());
                run.clear();
            }
        };
        for r in char::decode_utf16(s.iter().copied()) {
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

    pub fn lower(s: &[u16]) -> JStr {
        case_map(s, false)
    }

    pub fn upper(s: &[u16]) -> JStr {
        case_map(s, true)
    }

    /// Split into code points as JS `[...s]` does (lone surrogates stay single).
    pub fn code_points(s: &[u16]) -> Vec<&[u16]> {
        let mut out = Vec::with_capacity(s.len());
        let mut i = 0;
        while i < s.len() {
            let n = if (0xd800..0xdc00).contains(&s[i])
                && i + 1 < s.len()
                && (0xdc00..0xe000).contains(&s[i + 1])
            {
                2
            } else {
                1
            };
            out.push(&s[i..i + n]);
            i += n;
        }
        out
    }

    pub fn reverse_cp(s: &[u16]) -> JStr {
        let mut cps = code_points(s);
        cps.reverse();
        cps.concat()
    }

    /// JS `hay.indexOf(needle, from)` (linear time, KMP).
    pub fn index_of(hay: &[u16], needle: &[u16], from: usize) -> Option<usize> {
        let from = from.min(hay.len());
        if needle.is_empty() {
            return Some(from);
        }
        if needle.len() > hay.len() - from {
            return None;
        }
        let m = needle.len();
        let mut fail = vec![0usize; m];
        let mut k = 0;
        for i in 1..m {
            while k > 0 && needle[i] != needle[k] {
                k = fail[k - 1];
            }
            if needle[i] == needle[k] {
                k += 1;
            }
            fail[i] = k;
        }
        let mut q = 0;
        for (i, &c) in hay.iter().enumerate().skip(from) {
            while q > 0 && c != needle[q] {
                q = fail[q - 1];
            }
            if c == needle[q] {
                q += 1;
            }
            if q == m {
                return Some(i + 1 - m);
            }
        }
        None
    }

    /// Clamp a JS-ish non-negative number to a usize index.
    pub fn idx(n: f64) -> usize {
        if n.is_nan() || n <= 0.0 {
            0
        } else if n >= 1e15 {
            usize::MAX / 2
        } else {
            n as usize
        }
    }

    /// Literal (never regex) search-and-replace. `max < 0` replaces all occurrences.
    pub fn literal_replace(s: &[u16], find: &[u16], rep: &[u16], max: f64, ci: bool) -> JStr {
        if find.is_empty() {
            return s.to_vec();
        }
        let (hl, fl);
        let (hay, f): (&[u16], &[u16]) = if ci {
            hl = lower(s);
            fl = lower(find);
            if hl.len() == s.len() && fl.len() == find.len() {
                (&hl, &fl)
            } else {
                (s, find)
            }
        } else {
            (s, find)
        };
        let mut out = JStr::new();
        let mut i = 0;
        let mut n = 0.0;
        while max < 0.0 || n < max {
            let Some(j) = index_of(hay, f, i) else { break };
            out.extend_from_slice(&s[i..j]);
            out.extend_from_slice(rep);
            i = j + f.len();
            n += 1.0;
            if out.len() > VALUE {
                break;
            }
        }
        out.extend_from_slice(&s[i..]);
        cap(out)
    }

    /// `NUMERIC_RE.test(s.trim())`: `^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$`
    pub fn is_num_str(s: &[u16]) -> bool {
        let s = js_trim(s);
        let d = |c: u16| (b'0' as u16..=b'9' as u16).contains(&c);
        let mut i = 0;
        if i < s.len() && (s[i] == b'+' as u16 || s[i] == b'-' as u16) {
            i += 1;
        }
        let st = i;
        while i < s.len() && d(s[i]) {
            i += 1;
        }
        let int_digits = i - st;
        if int_digits > 0 {
            if i < s.len() && s[i] == b'.' as u16 {
                i += 1;
                while i < s.len() && d(s[i]) {
                    i += 1;
                }
            }
        } else {
            if i >= s.len() || s[i] != b'.' as u16 {
                return false;
            }
            i += 1;
            let fs = i;
            while i < s.len() && d(s[i]) {
                i += 1;
            }
            if i == fs {
                return false;
            }
        }
        if i < s.len() && (s[i] == b'e' as u16 || s[i] == b'E' as u16) {
            i += 1;
            if i < s.len() && (s[i] == b'+' as u16 || s[i] == b'-' as u16) {
                i += 1;
            }
            let es = i;
            while i < s.len() && d(s[i]) {
                i += 1;
            }
            if i == es {
                return false;
            }
        }
        i == s.len()
    }

    /// `Number(s.trim())` for a string accepted by [`is_num_str`] (or an ASCII literal).
    pub fn parse_num(s: &[u16]) -> f64 {
        let t: String = js_trim(s).iter().map(|&u| u as u8 as char).collect();
        t.parse::<f64>().unwrap_or(f64::NAN)
    }

    fn split_exp(s: &str) -> (Vec<u8>, i32) {
        let (m, e) = s.split_once('e').unwrap_or((s, "0"));
        let digits: Vec<u8> = m.bytes().filter(|b| b.is_ascii_digit()).collect();
        (digits, e.parse().unwrap_or(0))
    }

    /// JS `Number.prototype.toString()` (radix 10).
    pub fn num_to_js(x: f64) -> String {
        if x.is_nan() {
            return "NaN".into();
        }
        if x == 0.0 {
            return "0".into();
        }
        if x.is_infinite() {
            return if x > 0.0 { "Infinity" } else { "-Infinity" }.into();
        }
        let mut out = String::new();
        if x < 0.0 {
            out.push('-');
        }
        let (digits, exp) = split_exp(&format!("{:e}", x.abs()));
        let d = String::from_utf8(digits).unwrap_or_default();
        let k = d.len() as i32;
        let n = exp + 1;
        if k <= n && n <= 21 {
            out.push_str(&d);
            out.extend(std::iter::repeat_n('0', (n - k) as usize));
        } else if 0 < n && n <= 21 {
            out.push_str(&d[..n as usize]);
            out.push('.');
            out.push_str(&d[n as usize..]);
        } else if -6 < n && n <= 0 {
            out.push_str("0.");
            out.extend(std::iter::repeat_n('0', (-n) as usize));
            out.push_str(&d);
        } else {
            out.push_str(&d[..1]);
            if k > 1 {
                out.push('.');
                out.push_str(&d[1..]);
            }
            out.push('e');
            out.push(if n > 0 { '+' } else { '-' });
            out.push_str(&(n - 1).abs().to_string());
        }
        out
    }

    pub fn num_js(x: f64) -> JStr {
        js(&num_to_js(x))
    }

    pub fn is_integer(x: f64) -> bool {
        x.is_finite() && x.trunc() == x
    }

    /// `Number(x.toPrecision(p))` (JS rounds exact ties away from zero).
    pub fn to_precision(x: f64, p: usize) -> f64 {
        if !x.is_finite() || x == 0.0 || p == 0 {
            return x;
        }
        let a = x.abs();
        let (mut digits, mut exp) = split_exp(&format!("{:.*e}", p - 1, a));
        let (ld, _) = split_exp(&format!("{:.*e}", p + 24, a));
        if ld.len() > p && ld[p] == b'5' && ld[p + 1..].iter().all(|&c| c == b'0') {
            let (fd, fexp) = split_exp(&format!("{:.*e}", 1100, a));
            if fd.len() > p && fd[p] == b'5' && fd[p + 1..].iter().all(|&c| c == b'0') {
                let mut d = fd[..p].to_vec();
                let mut e = fexp;
                let mut i = p;
                loop {
                    if i == 0 {
                        d.insert(0, b'1');
                        d.pop();
                        e += 1;
                        break;
                    }
                    i -= 1;
                    if d[i] == b'9' {
                        d[i] = b'0';
                    } else {
                        d[i] += 1;
                        break;
                    }
                }
                digits = d;
                exp = e;
            }
        }
        let mut s = String::new();
        s.push(digits.first().copied().unwrap_or(b'0') as char);
        if digits.len() > 1 {
            s.push('.');
            s.extend(digits[1..].iter().map(|&b| b as char));
        }
        s.push('e');
        s.push_str(&exp.to_string());
        let v = s.parse::<f64>().unwrap_or(a);
        if x < 0.0 {
            -v
        } else {
            v
        }
    }

    /// JS `Math.pow`, bit-identical with V8 (the platform `powf` differs in the last
    /// ulp for some inputs).
    pub fn js_pow(x: f64, y: f64) -> f64 {
        fdlibm_pow(x, y)
    }

    fn hi(x: f64) -> i32 {
        (x.to_bits() >> 32) as i32
    }
    fn lo(x: f64) -> i32 {
        x.to_bits() as u32 as i32
    }
    fn with_lo(x: f64, l: i32) -> f64 {
        f64::from_bits((x.to_bits() & 0xffff_ffff_0000_0000) | (l as u32 as u64))
    }
    fn with_hi(x: f64, h: i32) -> f64 {
        f64::from_bits((x.to_bits() & 0x0000_0000_ffff_ffff) | ((h as u32 as u64) << 32))
    }

    /// musl `scalbn` (single rounding for subnormal results).
    fn scalbn(mut y: f64, mut n: i32) -> f64 {
        let p1023 = f64::from_bits(0x7fe0_0000_0000_0000);
        let m1022 = f64::from_bits(0x0010_0000_0000_0000);
        let p53 = 9007199254740992.0;
        if n > 1023 {
            y *= p1023;
            n -= 1023;
            if n > 1023 {
                y *= p1023;
                n -= 1023;
                n = n.min(1023);
            }
        } else if n < -1022 {
            y *= m1022 * p53;
            n += 1022 - 53;
            if n < -1022 {
                y *= m1022 * p53;
                n += 1022 - 53;
                n = n.max(-1022);
            }
        }
        y * f64::from_bits(((0x3ff + n) as u64) << 52)
    }

    /// Port of V8's `base::ieee754::pow` (`src/base/ieee754.cc`, V8 12.x), itself a
    /// fdlibm `__ieee754_pow` derivative with V8-specific deviations (e.g. the
    /// grouping of the final rational approximation), which `Math.pow` uses.
    #[allow(
        clippy::excessive_precision,
        clippy::many_single_char_names,
        clippy::approx_constant,
        clippy::eq_op
    )]
    fn fdlibm_pow(x: f64, y: f64) -> f64 {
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
        const OVT: f64 = 8.0085662595372944372e-0017;
        const CP: f64 = 9.61796693925975554329e-01;
        const CP_H: f64 = 9.61796700954437255859e-01;
        const CP_L: f64 = -7.02846165095275826516e-09;
        const IVLN2: f64 = 1.44269504088896338700e+00;
        const IVLN2_H: f64 = 1.44269502162933349609e+00;
        const IVLN2_L: f64 = 1.92596299112661746887e-08;

        let hx = hi(x);
        let lx = lo(x) as u32;
        let hy = hi(y);
        let ly = lo(y) as u32;
        let mut ix = hx & 0x7fff_ffff;
        let iy = hy & 0x7fff_ffff;

        if (iy as u32 | ly) == 0 {
            return 1.0;
        }
        if ix > 0x7ff0_0000
            || (ix == 0x7ff0_0000 && lx != 0)
            || iy > 0x7ff0_0000
            || (iy == 0x7ff0_0000 && ly != 0)
        {
            return x + y;
        }
        let mut yisint = 0;
        if hx < 0 {
            if iy >= 0x4340_0000 {
                yisint = 2;
            } else if iy >= 0x3ff0_0000 {
                let k = (iy >> 20) - 0x3ff;
                if k > 20 {
                    let j = ly >> (52 - k);
                    if (j << (52 - k)) == ly {
                        yisint = 2 - (j & 1) as i32;
                    }
                } else if ly == 0 {
                    let j = iy >> (20 - k);
                    if (j << (20 - k)) == iy {
                        yisint = 2 - (j & 1);
                    }
                }
            }
        }
        if ly == 0 {
            if iy == 0x7ff0_0000 {
                if (((ix - 0x3ff0_0000) as u32) | lx) == 0 {
                    return y - y;
                } else if ix >= 0x3ff0_0000 {
                    return if hy >= 0 { y } else { 0.0 };
                } else {
                    return if hy < 0 { -y } else { 0.0 };
                }
            }
            if iy == 0x3ff0_0000 {
                return if hy < 0 { 1.0 / x } else { x };
            }
            if hy == 0x4000_0000 {
                return x * x;
            }
            if hy == 0x3fe0_0000 && hx >= 0 {
                return x.sqrt();
            }
        }
        let mut ax = x.abs();
        if lx == 0 && (ix == 0x7ff0_0000 || ix == 0 || ix == 0x3ff0_0000) {
            let mut z = ax;
            if hy < 0 {
                z = 1.0 / z;
            }
            if hx < 0 {
                if ((ix - 0x3ff0_0000) | yisint) == 0 {
                    z = f64::NAN;
                } else if yisint == 1 {
                    z = -z;
                }
            }
            return z;
        }
        let mut n = (hx >> 31) + 1;
        if (n | yisint) == 0 {
            return f64::NAN;
        }
        let mut s = 1.0;
        if (n | (yisint - 1)) == 0 {
            s = -1.0;
        }
        let (t1, t2);
        if iy > 0x41e0_0000 {
            if iy > 0x43f0_0000 {
                if ix <= 0x3fef_ffff {
                    return if hy < 0 { HUGE * HUGE } else { TINY * TINY };
                }
                if ix >= 0x3ff0_0000 {
                    return if hy > 0 { HUGE * HUGE } else { TINY * TINY };
                }
            }
            if ix < 0x3fef_ffff {
                return if hy < 0 {
                    s * HUGE * HUGE
                } else {
                    s * TINY * TINY
                };
            }
            if ix > 0x3ff0_0000 {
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
            let a = with_lo(u + v, 0);
            t1 = a;
            t2 = v - (a - u);
        } else {
            n = 0;
            if ix < 0x0010_0000 {
                ax *= TWO53;
                n -= 53;
                ix = hi(ax);
            }
            n += (ix >> 20) - 0x3ff;
            let j = ix & 0x000f_ffff;
            ix = j | 0x3ff0_0000;
            let k: usize;
            if j <= 0x3988e {
                k = 0;
            } else if j < 0xbb67a {
                k = 1;
            } else {
                k = 0;
                n += 1;
                ix -= 0x0010_0000;
            }
            ax = with_hi(ax, ix);
            let u = ax - BP[k];
            let v = 1.0 / (ax + BP[k]);
            let ss = u * v;
            let s_h = with_lo(ss, 0);
            let t_h = with_hi(
                0.0,
                ((ix >> 1) | 0x2000_0000) + 0x0008_0000 + ((k as i32) << 18),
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
            let t = n as f64;
            let a = with_lo(((z_h + z_l) + DP_H[k]) + t, 0);
            t1 = a;
            t2 = z_l - (((a - t) - DP_H[k]) - z_h);
        }
        let y1 = with_lo(y, 0);
        let p_l = (y - y1) * t1 + y * t2;
        let mut p_h = y1 * t1;
        let mut z = p_l + p_h;
        let mut j = hi(z);
        let i = lo(z);
        if j >= 0x4090_0000 {
            if ((j - 0x4090_0000) | i) != 0 {
                return s * HUGE * HUGE;
            }
            if p_l + OVT > z - p_h {
                return s * HUGE * HUGE;
            }
        } else if (j & 0x7fff_ffff) >= 0x4090_cc00 {
            if (j.wrapping_sub(0xc090_cc00_u32 as i32) | i) != 0 {
                return s * TINY * TINY;
            }
            if p_l <= z - p_h {
                return s * TINY * TINY;
            }
        }
        let i = j & 0x7fff_ffff;
        let mut k = (i >> 20) - 0x3ff;
        let mut n = 0;
        if i > 0x3fe0_0000 {
            n = j + (0x0010_0000 >> (k + 1));
            k = ((n & 0x7fff_ffff) >> 20) - 0x3ff;
            let t = with_hi(0.0, n & !(0x000f_ffff >> k));
            n = ((n & 0x000f_ffff) | 0x0010_0000) >> (20 - k);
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
        let r = (z * t1) / ((t1 - 2.0) - (w + z * w));
        z = 1.0 - (r - z);
        j = hi(z);
        j = j.wrapping_add(((n as u32) << 20) as i32);
        if (j >> 20) <= 0 {
            z = scalbn(z, n);
        } else {
            z = with_hi(z, hi(z).wrapping_add(((n as u32) << 20) as i32));
        }
        s * z
    }

    /// Internal sentinel: the script nests deeper than is safe on the caller's
    /// stack; the run is restarted from scratch on a dedicated thread.
    pub const RESTART: &str = "E-RESTART";
    /// Nesting depth (and single-line `If` chain depth) handled on the caller's stack.
    pub const SOFT_NESTING: usize = 16;

    pub fn restart() -> Fault {
        Fault::new(RESTART, "", None)
    }

    /// Nesting counter (the JS `makeNester`), plus the soft limit that moves deep
    /// scripts onto a big stack.
    pub struct Nest {
        depth: usize,
        soft: usize,
    }

    impl Nest {
        /// `big_stack`: running on the dedicated thread (no soft limit).
        pub fn new(big_stack: bool) -> Self {
            Nest {
                depth: 0,
                soft: if big_stack { usize::MAX } else { SOFT_NESTING },
            }
        }

        pub fn soft_limit(&self) -> usize {
            self.soft
        }

        pub fn enter(&mut self, line: usize, syn: fn(&str, usize) -> Fault) -> Result<(), Fault> {
            self.depth += 1;
            if self.depth > NESTING {
                self.depth = 0;
                return Err(syn(
                    &format!("Nesting deeper than {NESTING} levels exceeds the stack segment."),
                    line,
                ));
            }
            if self.depth > self.soft {
                return Err(restart());
            }
            Ok(())
        }

        pub fn leave(&mut self) {
            if self.depth > 0 {
                self.depth -= 1;
            }
        }
    }

    /// Run `f` on a dedicated thread with a stack big enough for the deepest script
    /// the limits allow (64 nesting levels, ~800 chained single-line Ifs).
    pub fn on_big_stack<F>(f: F) -> Result<(), Fault>
    where
        F: FnOnce() -> Result<(), Fault> + Send,
    {
        // wasm32 has no threads; the WebAssembly build links with a 64 MB stack instead
        // (see .cargo/config.toml).
        #[cfg(target_arch = "wasm32")]
        {
            f()
        }
        #[cfg(not(target_arch = "wasm32"))]
        std::thread::scope(|scope| {
            match std::thread::Builder::new()
                .name("legacy-middleware".into())
                .stack_size(256 << 20)
                .spawn_scoped(scope, f)
            {
                Ok(h) => h.join().unwrap_or_else(|_| {
                    Err(Fault::new(
                        "E-4799",
                        "Internal interpreter fault: worker thread failed",
                        None,
                    ))
                }),
                Err(e) => Err(Fault::new(
                    "E-4799",
                    &format!("Internal interpreter fault: {}", clip_str(&e.to_string())),
                    None,
                )),
            }
        })
    }

    /// Per-run state (the JS `createRuntime`).
    pub struct Rt {
        pub verb: JStr,
        pub path: JStr,
        pub ua: JStr,
        pub body: JStr,
        pub steps: u32,
        pub line: Option<usize>,
        pub headers: Vec<(String, String)>,
        pub trace: Vec<JStr>,
        trace_chars: usize,
        truncated: bool,
        out_buf: JStr,
        pub rejected: Option<(&'static str, String)>,
        pub rewritten: Option<String>,
    }

    impl Rt {
        pub fn new(req: &MiddlewareRequest) -> Self {
            Rt {
                verb: cap(js(req.verb)),
                path: cap(js(req.path)),
                ua: cap(js(req.user_agent)),
                body: cap(js(req.body)),
                steps: 0,
                line: None,
                headers: Vec::new(),
                trace: Vec::new(),
                trace_chars: 0,
                truncated: false,
                out_buf: JStr::new(),
                rejected: None,
                rewritten: None,
            }
        }

        fn push_trace(&mut self, text: JStr) {
            if self.truncated {
                return;
            }
            let s = cap(text);
            if self.trace.len() >= TRACE_ENTRIES || self.trace_chars + s.len() > TRACE_CHARS {
                self.truncated = true;
                self.trace
                    .push(js("... trace truncated by the Records Retention Committee"));
                return;
            }
            self.trace_chars += s.len();
            self.trace.push(s);
        }

        pub fn flush(&mut self) {
            if self.out_buf.is_empty() {
                return;
            }
            let b = std::mem::take(&mut self.out_buf);
            // split on /\r?\n|<br\s*\/?>/i (a dangling \r is trimmed anyway)
            let lc = |c: u16, ch: u8| c == ch as u16 || c == ch.to_ascii_uppercase() as u16;
            let mut start = 0;
            let mut i = 0;
            let mut pieces: Vec<(usize, usize)> = Vec::new();
            while i < b.len() {
                if b[i] == b'\n' as u16 {
                    pieces.push((start, i));
                    i += 1;
                    start = i;
                    continue;
                }
                if b[i] == b'<' as u16
                    && i + 2 < b.len()
                    && lc(b[i + 1], b'b')
                    && lc(b[i + 2], b'r')
                {
                    let mut j = i + 3;
                    while j < b.len() && is_js_space(b[j]) {
                        j += 1;
                    }
                    if j < b.len() && b[j] == b'/' as u16 {
                        j += 1;
                    }
                    if j < b.len() && b[j] == b'>' as u16 {
                        pieces.push((start, i));
                        i = j + 1;
                        start = i;
                        continue;
                    }
                }
                i += 1;
            }
            pieces.push((start, b.len()));
            for (s, e) in pieces {
                let t = js_trim(&b[s..e]);
                if !t.is_empty() {
                    self.push_trace(t.to_vec());
                }
            }
        }

        pub fn out(&mut self, text: &[u16]) {
            self.out_buf.extend_from_slice(text);
            if self.out_buf.len() > VALUE {
                self.flush();
            }
        }

        pub fn log(&mut self, text: JStr) {
            self.flush();
            self.push_trace(text);
        }

        pub fn tick(&mut self) -> Result<(), Fault> {
            self.steps += 1;
            if self.steps > STEPS {
                return Err(Fault::new(
                    "E-4704",
                    &format!(
                        "Evaluation step budget of {STEPS} steps exhausted; the overnight batch window has closed."
                    ),
                    self.line,
                ));
            }
            Ok(())
        }

        pub fn add_header(&mut self, name: &[u16], value: &[u16]) -> Result<(), Fault> {
            let ok = name.len() >= 3
                && name.len() <= 62
                && name[0] == b'X' as u16
                && name[1] == b'-' as u16
                && name[2..]
                    .iter()
                    .all(|&c| c < 128 && ((c as u8).is_ascii_alphanumeric() || c == b'-' as u16));
            if !ok {
                return Err(Fault::new(
                    "E-4705",
                    &format!(
                        "Header name '{}' refused: it must match X-[A-Za-z0-9-]{{1,60}}.",
                        clip(name)
                    ),
                    self.line,
                ));
            }
            if self.headers.len() >= HEADERS {
                return Err(Fault::new(
                    "E-4705",
                    &format!("At most {HEADERS} headers per request."),
                    self.line,
                ));
            }
            self.headers
                .push((lossy(name), printable(value, HEADER_VALUE)));
            Ok(())
        }

        pub fn rewrite(&mut self, p: &[u16]) -> Result<(), Fault> {
            let ok = !p.is_empty()
                && p.len() <= 256
                && p[0] == b'/' as u16
                && p[1..].iter().all(|&c| (0x21..=0x7e).contains(&c));
            if !ok {
                return Err(Fault::new(
                    "E-4709",
                    &format!(
                        "Rewrite target '{}' refused: it must be a site-relative path such as /api/v1/items.",
                        clip(p)
                    ),
                    self.line,
                ));
            }
            self.rewritten = Some(lossy(p));
            Ok(())
        }

        pub fn reject(&mut self, message: &[u16], code: &'static str) {
            let mut m = printable(message, REJECTION);
            if m.is_empty() {
                m = "Rejected".into();
            }
            self.rejected = Some((code, m));
        }
    }

    /// The JS `execute`: normalise newlines, enforce size limits, run, collect.
    pub fn execute(
        script: &str,
        req: &MiddlewareRequest,
        run: fn(&[u16], &mut Rt) -> Result<(), Fault>,
    ) -> MiddlewareResult {
        let mut rt = Rt::new(req);
        let norm = script.replace("\r\n", "\n").replace('\r', "\n");
        let src = js(&norm);
        let result = (|| {
            let bytes = if src.len() > SCRIPT_BYTES {
                src.len()
            } else {
                norm.len()
            };
            if bytes > SCRIPT_BYTES {
                return Err(Fault::new(
                    "E-4701",
                    &format!(
                        "Script is {bytes} bytes; the mainframe partition holds {SCRIPT_BYTES}."
                    ),
                    None,
                ));
            }
            let lines = src.iter().filter(|&&c| c == b'\n' as u16).count() + 1;
            if lines > LINES {
                return Err(Fault::new(
                    "E-4701",
                    &format!("Script has {lines} lines; the punch-card tray holds {LINES}."),
                    Some(LINES + 1),
                ));
            }
            run(&src, &mut rt)
        })();
        rt.flush();
        match result {
            Ok(()) => Ok(MiddlewareOutcome {
                headers: rt.headers,
                trace: rt.trace.iter().map(|t| lossy(t)).collect(),
                rejected: rt.rejected,
                rewritten_path: rt.rewritten,
                steps: rt.steps,
            }),
            Err(e) => Err(MiddlewareError {
                code: e.code,
                message: lossy(&e.message),
                line: e.line,
            }),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn number_formatting_matches_js() {
            let cases: &[(f64, &str)] = &[
                (0.0, "0"),
                (-0.0, "0"),
                (1.0, "1"),
                (-2.5, "-2.5"),
                (1e21, "1e+21"),
                (1e20, "100000000000000000000"),
                (123.456, "123.456"),
                (1e-7, "1e-7"),
                (0.000001, "0.000001"),
                (1.5e-10, "1.5e-10"),
                (f64::INFINITY, "Infinity"),
                (f64::NEG_INFINITY, "-Infinity"),
                (0.1 + 0.2, "0.30000000000000004"),
                (5e-324, "5e-324"),
            ];
            for &(x, want) in cases {
                assert_eq!(num_to_js(x), want, "{x}");
            }
            assert_eq!(to_precision(2.5, 1), 3.0);
            assert_eq!(to_precision(123456789012.5, 12), 123456789013.0);
            assert_eq!(to_precision(0.125, 2), 0.13);
            assert_eq!(to_precision(0.1 + 0.2, 15), 0.3);
            assert_eq!(to_precision(-2.5, 1), -3.0);
        }

        #[test]
        fn numeric_strings() {
            for s in ["1", " 1.5 ", "+.5", "-1.", "1e5", "1.e-3", "\u{feff}7"] {
                assert!(is_num_str(&js(s)), "{s}");
            }
            for s in [
                "", ".", "e5", "1e", "1e+", "Infinity", "0x10", "1 2", "\u{85}1",
            ] {
                assert!(!is_num_str(&js(s)), "{s}");
            }
            assert_eq!(parse_num(&js(" 1.e2 ")), 100.0);
        }

        #[test]
        fn index_of_and_replace() {
            assert_eq!(index_of(&js("hello"), &js("l"), 0), Some(2));
            assert_eq!(index_of(&js("hello"), &js("l"), 3), Some(3));
            assert_eq!(index_of(&js("hello"), &js(""), 9), Some(5));
            assert_eq!(index_of(&js("aaab"), &js("aab"), 0), Some(1));
            let r = literal_replace(&js("aXbxc"), &js("x"), &js("-"), -1.0, true);
            assert_eq!(lossy(&r), "a-b-c");
        }
    }
}

// ============================================================================
// VBScript
// ============================================================================

const RESERVED: &[&str] = &[
    "and", "or", "not", "xor", "eqv", "imp", "mod", "is", "if", "then", "else", "elseif", "end",
    "for", "to", "step", "next", "each", "in", "do", "loop", "while", "until", "wend", "select",
    "case", "dim", "redim", "const", "option", "on", "resume", "goto", "call", "set", "exit",
    "sub", "function", "class", "with", "true", "false", "empty", "null", "nothing", "rem", "new",
];

fn is_reserved(k: &str) -> bool {
    RESERVED.contains(&k)
}

fn vb_const(k: &str) -> Option<Val> {
    Some(match k {
        "true" => Val::Bool(true),
        "false" => Val::Bool(false),
        "empty" => Val::Empty,
        "vbcrlf" => Val::Str(js("\r\n")),
        "vbcr" => Val::Str(js("\r")),
        "vblf" => Val::Str(js("\n")),
        "vbtab" => Val::Str(js("\t")),
        "vbnullstring" => Val::Str(JStr::new()),
        "vbobjecterror" => Val::Num(-2147221504.0),
        "vbbinarycompare" => Val::Num(0.0),
        "vbtextcompare" => Val::Num(1.0),
        _ => return None,
    })
}

fn is_const(k: &str) -> bool {
    vb_const(k).is_some()
}

fn vb_err_desc(num: f64) -> Option<&'static str> {
    Some(match num as i64 {
        _ if num.fract() != 0.0 => return None,
        5 => "Invalid procedure call or argument",
        6 => "Overflow",
        11 => "Division by zero",
        13 => "Type mismatch",
        424 => "Object required",
        438 => "Object doesn't support this property or method",
        450 => "Wrong number of arguments or invalid property assignment",
        500 => "Variable is undefined",
        _ => return None,
    })
}

const TRAPPABLE: &[&str] = &["E-4703", "E-4705", "E-4706", "E-4707", "E-4709", "E-4710"];
const VB_NOW: &str = "12/31/1999 11:59:59 PM";

/// `((n >= 0 && n < 65536 ? 0x800a0000 + n : n) >>> 0).toString(16).padStart(8, "0")`
fn vb_hex(n: f64) -> String {
    let v = if (0.0..65536.0).contains(&n) {
        2148139008.0 + n
    } else {
        n
    };
    // ToUint32
    let u = if v.is_finite() {
        let t = v.trunc().rem_euclid(4294967296.0);
        t as u32
    } else {
        0
    };
    format!("{u:08x}")
}

fn vb_syn(msg: &str, line: usize) -> Fault {
    Fault::new(
        "E-4702",
        &format!("Microsoft VBScript compilation error: {msg}"),
        Some(line),
    )
}

fn vb_err(num: f64, detail: Option<&str>, line: usize, code: Option<&'static str>) -> Fault {
    let desc = vb_err_desc(num).unwrap_or("Unknown runtime error");
    let full = match detail {
        Some(d) => format!("{desc}: '{}'", clip_str(d)),
        None => desc.to_string(),
    };
    let c = code.unwrap_or(if num == 500.0 {
        "E-4703"
    } else if num == 438.0 || num == 424.0 {
        "E-4707"
    } else {
        "E-4706"
    });
    let mut f = Fault::new(
        c,
        &format!("Microsoft VBScript runtime error '{}': {full}", vb_hex(num)),
        Some(line),
    );
    f.vb = Some(Box::new(VbInfo {
        number: num,
        description: js(&full),
        source: js("Microsoft VBScript runtime error"),
    }));
    f
}

// ---- tokens -------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Debug)]
enum TT {
    Str,
    Num,
    Id,
    Op,
    Eol,
    Eof,
}

#[derive(Clone, Debug)]
struct Tok {
    t: TT,
    s: JStr,
    v: String,
    k: String,
    op: &'static str,
    n: f64,
    line: usize,
}

impl Tok {
    fn new(t: TT, line: usize) -> Self {
        Tok {
            t,
            s: JStr::new(),
            v: String::new(),
            k: String::new(),
            op: "",
            n: 0.0,
            line,
        }
    }
}

const OPS1: &[(&str, u8)] = &[
    ("+", b'+'),
    ("-", b'-'),
    ("*", b'*'),
    ("/", b'/'),
    ("\\", b'\\'),
    ("^", b'^'),
    ("=", b'='),
    ("<", b'<'),
    (">", b'>'),
    ("(", b'('),
    (")", b')'),
    (",", b','),
    (".", b'.'),
    (":", b':'),
];

fn is_digit(c: u16) -> bool {
    (b'0' as u16..=b'9' as u16).contains(&c)
}
fn is_alpha(c: u16) -> bool {
    c < 128 && (c as u8).is_ascii_alphabetic()
}
fn is_hex(c: u16) -> bool {
    c < 128 && (c as u8).is_ascii_hexdigit()
}
fn at(s: &[u16], i: usize) -> u16 {
    s.get(i).copied().unwrap_or(0xffff)
}
fn starts_with(s: &[u16], p: &str) -> bool {
    let p = js(p);
    s.len() >= p.len() && s[..p.len()] == p[..]
}
fn ends_with(s: &[u16], p: &str) -> bool {
    let p = js(p);
    s.len() >= p.len() && s[s.len() - p.len()..] == p[..]
}

fn tokenize(src: &[u16]) -> Result<Vec<Tok>, Fault> {
    let lines: Vec<&[u16]> = src.split(|&c| c == b'\n' as u16).collect();
    let mut toks: Vec<Tok> = Vec::new();
    let mut stmt_start = true;
    let push = |toks: &mut Vec<Tok>, t: Tok, stmt_start: &mut bool| {
        *stmt_start = t.t == TT::Eol || (t.t == TT::Op && t.op == ":");
        toks.push(t);
    };
    for (n, s) in lines.iter().enumerate() {
        let line = n + 1;
        let s: &[u16] = s;
        let tr = rt::js_trim(s);
        if tr == js("<%").as_slice()
            || tr == js("%>").as_slice()
            || (starts_with(tr, "<%@") && ends_with(tr, "%>"))
        {
            push(&mut toks, Tok::new(TT::Eol, line), &mut stmt_start);
            continue;
        }
        let mut i = 0;
        let mut cont = false;
        while i < s.len() {
            let c = s[i];
            if c == b' ' as u16 || c == b'\t' as u16 {
                i += 1;
                continue;
            }
            if c == b'\'' as u16 {
                break;
            }
            if c == b'"' as u16 {
                let mut j = i + 1;
                let mut out = JStr::new();
                loop {
                    if j >= s.len() {
                        return Err(vb_syn("Unterminated string constant", line));
                    }
                    if s[j] == b'"' as u16 {
                        if at(s, j + 1) == b'"' as u16 {
                            out.push(b'"' as u16);
                            j += 2;
                            continue;
                        }
                        break;
                    }
                    out.push(s[j]);
                    j += 1;
                }
                let mut t = Tok::new(TT::Str, line);
                t.s = out;
                push(&mut toks, t, &mut stmt_start);
                i = j + 1;
                continue;
            }
            if is_digit(c) || (c == b'.' as u16 && is_digit(at(s, i + 1))) {
                let st = i;
                let mut j = i;
                if is_digit(c) {
                    while j < s.len() && is_digit(s[j]) {
                        j += 1;
                    }
                    if at(s, j) == b'.' as u16 {
                        j += 1;
                        while j < s.len() && is_digit(s[j]) {
                            j += 1;
                        }
                    }
                } else {
                    j += 1;
                    while j < s.len() && is_digit(s[j]) {
                        j += 1;
                    }
                }
                if at(s, j) == b'e' as u16 || at(s, j) == b'E' as u16 {
                    let mut k = j + 1;
                    if at(s, k) == b'+' as u16 || at(s, k) == b'-' as u16 {
                        k += 1;
                    }
                    if is_digit(at(s, k)) {
                        while k < s.len() && is_digit(s[k]) {
                            k += 1;
                        }
                        j = k;
                    }
                }
                let mut t = Tok::new(TT::Num, line);
                t.n = parse_num(&s[st..j]);
                push(&mut toks, t, &mut stmt_start);
                i = j;
                if i < s.len() && (is_alpha(s[i]) || s[i] == b'_' as u16) {
                    return Err(vb_syn("Expected end of statement", line));
                }
                continue;
            }
            if c == b'&' as u16 {
                if at(s, i + 1) == b'h' as u16 || at(s, i + 1) == b'H' as u16 {
                    let mut j = i + 2;
                    while j < s.len() && j < i + 10 && is_hex(s[j]) {
                        j += 1;
                    }
                    if j > i + 2 {
                        let hex: String = s[i + 2..j].iter().map(|&u| u as u8 as char).collect();
                        let mut v = i64::from_str_radix(&hex, 16).unwrap_or(0);
                        if v > 0x7fff_ffff {
                            v -= 0x1_0000_0000;
                        }
                        if at(s, j) == b'&' as u16 {
                            j += 1;
                        }
                        let mut t = Tok::new(TT::Num, line);
                        t.n = v as f64;
                        push(&mut toks, t, &mut stmt_start);
                        i = j;
                        continue;
                    }
                }
                let mut t = Tok::new(TT::Op, line);
                t.op = "&";
                push(&mut toks, t, &mut stmt_start);
                i += 1;
                continue;
            }
            if is_alpha(c) {
                let st = i;
                while i < s.len() && (is_alpha(s[i]) || is_digit(s[i]) || s[i] == b'_' as u16) {
                    i += 1;
                }
                let w: String = s[st..i].iter().map(|&u| u as u8 as char).collect();
                let k = w.to_ascii_lowercase();
                if k == "rem" && stmt_start {
                    break;
                }
                let mut t = Tok::new(TT::Id, line);
                t.v = w;
                t.k = k;
                push(&mut toks, t, &mut stmt_start);
                continue;
            }
            if c == b'_' as u16 {
                if rt::js_trim(&s[i + 1..]).is_empty()
                    && i > 0
                    && (s[i - 1] == b' ' as u16 || s[i - 1] == b'\t' as u16)
                {
                    cont = true;
                    break;
                }
                return Err(vb_syn("Invalid character '_'", line));
            }
            let c2 = at(s, i + 1);
            let two = if c == b'<' as u16 && c2 == b'>' as u16 {
                Some("<>")
            } else if c == b'<' as u16 && c2 == b'=' as u16 {
                Some("<=")
            } else if c == b'>' as u16 && c2 == b'=' as u16 {
                Some(">=")
            } else {
                None
            };
            if let Some(op) = two {
                let mut t = Tok::new(TT::Op, line);
                t.op = op;
                push(&mut toks, t, &mut stmt_start);
                i += 2;
                continue;
            }
            if let Some(&(op, _)) = OPS1.iter().find(|&&(_, b)| b as u16 == c) {
                let mut t = Tok::new(TT::Op, line);
                t.op = op;
                push(&mut toks, t, &mut stmt_start);
                i += 1;
                continue;
            }
            return Err(vb_syn(
                &format!("Invalid character '{}'", clip(&s[i..i + 1])),
                line,
            ));
        }
        if !cont {
            push(&mut toks, Tok::new(TT::Eol, line), &mut stmt_start);
        }
    }
    toks.push(Tok::new(TT::Eof, lines.len()));
    Ok(toks)
}

// ---- AST ----------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum Val {
    Empty,
    Bool(bool),
    Num(f64),
    Str(JStr),
}

#[derive(Debug)]
enum Ex {
    Lit(Val),
    Var {
        name: String,
        display: String,
        line: usize,
    },
    Call {
        name: String,
        display: String,
        args: Vec<Ex>,
        line: usize,
    },
    Member(Box<MemberRef>),
    Neg(Box<Ex>, usize),
    Not(Box<Ex>, usize),
    /// Left-associative operator chain, flattened (`a op1 b op2 c ...`).
    Chain(Box<Ex>, Vec<(&'static str, Ex, usize)>),
}

#[derive(Debug)]
struct MemberRef {
    obj: String,
    obj_name: String,
    prop: String,
    prop_name: String,
    args: Option<Vec<Ex>>,
    line: usize,
}

#[derive(Debug)]
enum St {
    Nop(usize),
    Const(Vec<(String, Ex)>, usize),
    Assign {
        name: String,
        display: String,
        e: Ex,
        line: usize,
    },
    PropSet {
        m: MemberRef,
        e: Ex,
    },
    Invoke(MemberRef),
    If {
        branches: Vec<(Ex, Vec<St>)>,
        else_body: Option<Vec<St>>,
        line: usize,
    },
    For {
        name: String,
        display: String,
        from: Ex,
        to: Ex,
        step: Option<Ex>,
        body: Vec<St>,
        line: usize,
    },
    Do {
        pre: Option<(bool, Ex)>,
        post: Option<(bool, Ex)>,
        body: Vec<St>,
        line: usize,
    },
    Select {
        subject: Ex,
        cases: Vec<(Vec<Ex>, Vec<St>)>,
        else_body: Option<Vec<St>>,
        line: usize,
    },
    Exit(bool, usize),
    OnError(bool, usize),
}

impl St {
    fn line(&self) -> usize {
        match self {
            St::Nop(l) | St::Const(_, l) | St::Exit(_, l) | St::OnError(_, l) => *l,
            St::Assign { line, .. }
            | St::If { line, .. }
            | St::For { line, .. }
            | St::Do { line, .. }
            | St::Select { line, .. } => *line,
            St::PropSet { m, .. } | St::Invoke(m) => m.line,
        }
    }
}

// ---- parser -------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum Ender {
    If,
    Sel,
    Next,
    Loop,
}

struct Parser<'a> {
    toks: &'a [Tok],
    p: usize,
    stmt_no: u32,
    explicit: bool,
    declared: HashMap<String, usize>,
    consts: HashSet<String>,
    loops: Vec<&'static str>,
    nest: rt::Nest,
    /// Depth of single-line `If` bodies (not covered by the 64-level guard).
    inline_depth: usize,
}

type PR<T> = Result<T, Fault>;

impl<'a> Parser<'a> {
    fn peek(&self, o: usize) -> &'a Tok {
        let t = self.toks;
        &t[(self.p + o).min(t.len() - 1)]
    }
    fn is_kw(t: &Tok, k: &str) -> bool {
        t.t == TT::Id && t.k == k
    }
    fn is_op(t: &Tok, v: &str) -> bool {
        t.t == TT::Op && t.op == v
    }
    fn is_term(t: &Tok) -> bool {
        t.t == TT::Eol || t.t == TT::Eof || Self::is_op(t, ":")
    }
    fn syn(&self, msg: &str) -> Fault {
        vb_syn(msg, self.peek(0).line)
    }
    fn expect_kw(&mut self, k: &str, label: &str) -> PR<&'a Tok> {
        if !Self::is_kw(self.peek(0), k) {
            return Err(self.syn(&format!("Expected '{label}'")));
        }
        let t = self.peek(0);
        self.p += 1;
        Ok(t)
    }
    fn expect_op(&mut self, v: &str) -> PR<&'a Tok> {
        if !Self::is_op(self.peek(0), v) {
            return Err(self.syn(&format!("Expected '{v}'")));
        }
        let t = self.peek(0);
        self.p += 1;
        Ok(t)
    }
    fn end_stmt(&self) -> PR<()> {
        if !Self::is_term(self.peek(0)) {
            return Err(self.syn("Expected end of statement"));
        }
        Ok(())
    }
    fn ident(&mut self) -> PR<&'a Tok> {
        let t = self.peek(0);
        if t.t != TT::Id || is_reserved(&t.k) || is_const(&t.k) {
            return Err(self.syn("Expected identifier"));
        }
        self.p += 1;
        Ok(t)
    }
    fn declare(&mut self, t: &Tok) -> PR<()> {
        if self.declared.contains_key(&t.k) {
            return Err(vb_syn(&format!("Name redefined: '{}'", t.v), t.line));
        }
        self.declared.insert(t.k.clone(), t.line);
        Ok(())
    }

    // ---- expressions --------------------------------------------------------
    fn bin_loop(&mut self, sub: fn(&mut Self) -> PR<Ex>, ops: &[&'static str]) -> PR<Ex> {
        let a = sub(self)?;
        let mut rest = Vec::new();
        loop {
            let t = self.peek(0);
            let op = match t.t {
                TT::Op => ops.iter().find(|&&o| o == t.op),
                TT::Id => ops.iter().find(|&&o| o == t.k),
                _ => None,
            };
            let Some(&op) = op else { break };
            self.p += 1;
            let b = sub(self)?;
            rest.push((op, b, t.line));
        }
        Ok(if rest.is_empty() {
            a
        } else {
            Ex::Chain(Box::new(a), rest)
        })
    }
    fn expr(&mut self) -> PR<Ex> {
        self.nest.enter(self.peek(0).line, vb_syn)?;
        let r = self.or_e();
        self.nest.leave();
        r
    }
    fn or_e(&mut self) -> PR<Ex> {
        self.bin_loop(Self::and_e, &["or", "xor"])
    }
    fn and_e(&mut self) -> PR<Ex> {
        self.bin_loop(Self::not_e, &["and"])
    }
    fn not_e(&mut self) -> PR<Ex> {
        let t = self.peek(0);
        if Self::is_kw(t, "not") {
            self.p += 1;
            self.nest.enter(t.line, vb_syn)?;
            let a = self.not_e();
            self.nest.leave();
            return Ok(Ex::Not(Box::new(a?), t.line));
        }
        self.cmp_e()
    }
    fn cmp_e(&mut self) -> PR<Ex> {
        self.bin_loop(Self::cat_e, &["=", "<>", "<", ">", "<=", ">="])
    }
    fn cat_e(&mut self) -> PR<Ex> {
        self.bin_loop(Self::add_e, &["&"])
    }
    fn add_e(&mut self) -> PR<Ex> {
        self.bin_loop(Self::mod_e, &["+", "-"])
    }
    fn mod_e(&mut self) -> PR<Ex> {
        self.bin_loop(Self::idiv_e, &["mod"])
    }
    fn idiv_e(&mut self) -> PR<Ex> {
        self.bin_loop(Self::mul_e, &["\\"])
    }
    fn mul_e(&mut self) -> PR<Ex> {
        self.bin_loop(Self::neg_e, &["*", "/"])
    }
    fn neg_e(&mut self) -> PR<Ex> {
        let t = self.peek(0);
        if Self::is_op(t, "-") {
            self.p += 1;
            self.nest.enter(t.line, vb_syn)?;
            let a = self.neg_e();
            self.nest.leave();
            return Ok(Ex::Neg(Box::new(a?), t.line));
        }
        if Self::is_op(t, "+") {
            self.p += 1;
            self.nest.enter(t.line, vb_syn)?;
            let a = self.neg_e();
            self.nest.leave();
            return a;
        }
        self.pow_e()
    }
    fn pow_rhs(&mut self) -> PR<Ex> {
        let t = self.peek(0);
        if Self::is_op(t, "-") {
            self.p += 1;
            self.nest.enter(t.line, vb_syn)?;
            let a = self.pow_rhs();
            self.nest.leave();
            return Ok(Ex::Neg(Box::new(a?), t.line));
        }
        self.primary()
    }
    fn pow_e(&mut self) -> PR<Ex> {
        let a = self.primary()?;
        let mut rest = Vec::new();
        while Self::is_op(self.peek(0), "^") {
            let t = self.peek(0);
            self.p += 1;
            let b = self.pow_rhs()?;
            rest.push(("^", b, t.line));
        }
        Ok(if rest.is_empty() {
            a
        } else {
            Ex::Chain(Box::new(a), rest)
        })
    }
    fn arg_list(&mut self) -> PR<Vec<Ex>> {
        self.expect_op("(")?;
        let mut args = Vec::new();
        if !Self::is_op(self.peek(0), ")") {
            loop {
                args.push(self.expr()?);
                if Self::is_op(self.peek(0), ",") {
                    self.p += 1;
                    continue;
                }
                break;
            }
        }
        self.expect_op(")")?;
        Ok(args)
    }
    fn primary(&mut self) -> PR<Ex> {
        let t = self.peek(0);
        match t.t {
            TT::Num => {
                self.p += 1;
                return Ok(Ex::Lit(Val::Num(t.n)));
            }
            TT::Str => {
                self.p += 1;
                return Ok(Ex::Lit(Val::Str(rt::cap(t.s.clone()))));
            }
            _ => {}
        }
        if Self::is_op(t, "(") {
            self.p += 1;
            let e = self.expr()?;
            self.expect_op(")")?;
            return Ok(e);
        }
        if t.t == TT::Id {
            if let Some(v) = vb_const(&t.k) {
                self.p += 1;
                return Ok(Ex::Lit(v));
            }
            if is_reserved(&t.k) {
                return Err(self.syn("Expected expression"));
            }
            self.p += 1;
            if Self::is_op(self.peek(0), ".") {
                self.p += 1;
                let prop = self.peek(0);
                if prop.t != TT::Id {
                    return Err(self.syn("Expected identifier"));
                }
                self.p += 1;
                let args = if Self::is_op(self.peek(0), "(") {
                    Some(self.arg_list()?)
                } else {
                    None
                };
                return Ok(Ex::Member(Box::new(MemberRef {
                    obj: t.k.clone(),
                    obj_name: t.v.clone(),
                    prop: prop.k.clone(),
                    prop_name: prop.v.clone(),
                    args,
                    line: t.line,
                })));
            }
            if Self::is_op(self.peek(0), "(") {
                let args = self.arg_list()?;
                return Ok(Ex::Call {
                    name: t.k.clone(),
                    display: t.v.clone(),
                    args,
                    line: t.line,
                });
            }
            return Ok(Ex::Var {
                name: t.k.clone(),
                display: t.v.clone(),
                line: t.line,
            });
        }
        Err(self.syn("Expected expression"))
    }

    // ---- statements -----------------------------------------------------------
    fn ender_test(&self, e: Ender, t: &Tok) -> bool {
        match e {
            Ender::If => {
                Self::is_kw(t, "elseif")
                    || Self::is_kw(t, "else")
                    || (Self::is_kw(t, "end") && Self::is_kw(self.peek(1), "if"))
            }
            Ender::Sel => {
                Self::is_kw(t, "case")
                    || (Self::is_kw(t, "end") && Self::is_kw(self.peek(1), "select"))
            }
            Ender::Next => Self::is_kw(t, "next"),
            Ender::Loop => Self::is_kw(t, "loop"),
        }
    }

    fn block(&mut self, ender: Option<Ender>) -> PR<Vec<St>> {
        let mut out = Vec::new();
        loop {
            while self.peek(0).t == TT::Eol || Self::is_op(self.peek(0), ":") {
                self.p += 1;
            }
            let t = self.peek(0);
            if t.t == TT::Eof {
                if let Some(e) = ender {
                    let msg = match e {
                        Ender::If => "Expected 'End If'",
                        Ender::Sel => "Expected 'End Select'",
                        Ender::Next => "Expected 'Next'",
                        Ender::Loop => "Expected 'Loop'",
                    };
                    return Err(vb_syn(msg, t.line));
                }
                return Ok(out);
            }
            if let Some(e) = ender {
                if self.ender_test(e, t) {
                    return Ok(out);
                }
            }
            self.nest.enter(t.line, vb_syn)?;
            let s = self.statement(true);
            self.nest.leave();
            out.push(s?);
            self.end_stmt()?;
        }
    }

    fn inline(&mut self, stop_at_else: bool) -> PR<Vec<St>> {
        self.inline_depth += 1;
        if self.inline_depth > self.nest.soft_limit() {
            return Err(rt::restart());
        }
        let r = self.inline_body(stop_at_else);
        self.inline_depth -= 1;
        r
    }

    fn inline_body(&mut self, stop_at_else: bool) -> PR<Vec<St>> {
        let mut out = Vec::new();
        loop {
            while Self::is_op(self.peek(0), ":") {
                self.p += 1;
            }
            let t = self.peek(0);
            if t.t == TT::Eol || t.t == TT::Eof || (stop_at_else && Self::is_kw(t, "else")) {
                return Ok(out);
            }
            out.push(self.statement(false)?);
            let u = self.peek(0);
            if Self::is_op(u, ":") {
                continue;
            }
            if u.t == TT::Eol || u.t == TT::Eof || (stop_at_else && Self::is_kw(u, "else")) {
                return Ok(out);
            }
            return Err(self.syn("Expected end of statement"));
        }
    }

    fn if_stmt(&mut self, allow_block: bool) -> PR<St> {
        let line = self.peek(0).line;
        self.p += 1;
        let cond = self.expr()?;
        self.expect_kw("then", "Then")?;
        if self.peek(0).t == TT::Eol || self.peek(0).t == TT::Eof {
            if !allow_block {
                return Err(self.syn("Block If is not allowed inside a single-line If"));
            }
            let first = self.block(Some(Ender::If))?;
            let mut branches = vec![(cond, first)];
            let mut else_body: Option<Vec<St>> = None;
            loop {
                let t = self.peek(0);
                if Self::is_kw(t, "end") {
                    self.p += 2;
                    break;
                }
                if else_body.is_some() {
                    return Err(self.syn("Expected 'End If'"));
                }
                self.p += 1;
                if Self::is_kw(t, "elseif") {
                    let c = self.expr()?;
                    self.expect_kw("then", "Then")?;
                    self.end_stmt()?;
                    let b = self.block(Some(Ender::If))?;
                    branches.push((c, b));
                } else {
                    self.end_stmt()?;
                    else_body = Some(self.block(Some(Ender::If))?);
                }
            }
            return Ok(St::If {
                branches,
                else_body,
                line,
            });
        }
        let then_body = self.inline(true)?;
        let mut else_body = None;
        if Self::is_kw(self.peek(0), "else") {
            self.p += 1;
            else_body = Some(self.inline(false)?);
        }
        Ok(St::If {
            branches: vec![(cond, then_body)],
            else_body,
            line,
        })
    }

    fn member_ref(&mut self, o: &Tok, args: Vec<Ex>, line: usize, prop: &Tok) -> MemberRef {
        MemberRef {
            obj: o.k.clone(),
            obj_name: o.v.clone(),
            prop: prop.k.clone(),
            prop_name: prop.v.clone(),
            args: Some(args),
            line,
        }
    }

    fn cond(&mut self) -> PR<(bool, Ex)> {
        let w = self.peek(0);
        self.p += 1;
        Ok((w.k == "until", self.expr()?))
    }

    fn statement(&mut self, allow_block: bool) -> PR<St> {
        let t = self.peek(0);
        let line = t.line;
        self.stmt_no += 1;
        if t.t != TT::Id {
            return Err(self.syn("Expected statement"));
        }
        let block_only = |s: &Self| -> PR<()> {
            if !allow_block {
                return Err(s.syn(&format!("'{}' is not allowed inside a single-line If", t.v)));
            }
            Ok(())
        };
        match t.k.as_str() {
            "option" => {
                self.p += 1;
                self.expect_kw("explicit", "Explicit")?;
                if self.stmt_no != 1 {
                    return Err(
                        self.syn("Option Explicit must be the first statement of the script")
                    );
                }
                self.explicit = true;
                return Ok(St::Nop(line));
            }
            "dim" => {
                self.p += 1;
                loop {
                    let id = self.ident()?;
                    if Self::is_op(self.peek(0), "(") {
                        return Err(Fault::new(
                            "E-4708",
                            "Arrays require a capital expenditure request; Dim x() is not supported.",
                            Some(id.line),
                        ));
                    }
                    self.declare(id)?;
                    if Self::is_op(self.peek(0), ",") {
                        self.p += 1;
                        continue;
                    }
                    break;
                }
                return Ok(St::Nop(line));
            }
            "const" => {
                self.p += 1;
                let mut items = Vec::new();
                loop {
                    let id = self.ident()?;
                    self.declare(id)?;
                    self.consts.insert(id.k.clone());
                    self.expect_op("=")?;
                    items.push((id.k.clone(), self.expr()?));
                    if Self::is_op(self.peek(0), ",") {
                        self.p += 1;
                        continue;
                    }
                    break;
                }
                return Ok(St::Const(items, line));
            }
            "if" => return self.if_stmt(allow_block),
            "for" => {
                block_only(self)?;
                self.p += 1;
                if Self::is_kw(self.peek(0), "each") {
                    return Err(Fault::new(
                        "E-4708",
                        "For Each requires a COM collection; none are licensed.",
                        Some(line),
                    ));
                }
                let v = self.ident()?;
                self.expect_op("=")?;
                let from = self.expr()?;
                self.expect_kw("to", "To")?;
                let to = self.expr()?;
                let mut step = None;
                if Self::is_kw(self.peek(0), "step") {
                    self.p += 1;
                    step = Some(self.expr()?);
                }
                self.end_stmt()?;
                self.loops.push("for");
                let body = self.block(Some(Ender::Next))?;
                self.loops.pop();
                self.p += 1;
                if self.peek(0).t == TT::Id && !Self::is_term(self.peek(0)) {
                    self.p += 1;
                }
                return Ok(St::For {
                    name: v.k.clone(),
                    display: v.v.clone(),
                    from,
                    to,
                    step,
                    body,
                    line,
                });
            }
            "do" => {
                block_only(self)?;
                self.p += 1;
                let pre =
                    if Self::is_kw(self.peek(0), "while") || Self::is_kw(self.peek(0), "until") {
                        Some(self.cond()?)
                    } else {
                        None
                    };
                self.end_stmt()?;
                self.loops.push("do");
                let body = self.block(Some(Ender::Loop))?;
                self.loops.pop();
                self.p += 1;
                let mut post = None;
                if Self::is_kw(self.peek(0), "while") || Self::is_kw(self.peek(0), "until") {
                    if pre.is_some() {
                        return Err(self.syn("Loop condition may appear only once"));
                    }
                    post = Some(self.cond()?);
                }
                return Ok(St::Do {
                    pre,
                    post,
                    body,
                    line,
                });
            }
            "select" => {
                block_only(self)?;
                self.p += 1;
                self.expect_kw("case", "Case")?;
                let subject = self.expr()?;
                self.end_stmt()?;
                let mut cases = Vec::new();
                let mut else_body: Option<Vec<St>> = None;
                loop {
                    while self.peek(0).t == TT::Eol || Self::is_op(self.peek(0), ":") {
                        self.p += 1;
                    }
                    let c = self.peek(0);
                    if Self::is_kw(c, "end") && Self::is_kw(self.peek(1), "select") {
                        self.p += 2;
                        break;
                    }
                    if !Self::is_kw(c, "case") || else_body.is_some() {
                        return Err(vb_syn("Expected 'End Select'", c.line));
                    }
                    self.p += 1;
                    if Self::is_kw(self.peek(0), "else") {
                        self.p += 1;
                        self.end_stmt()?;
                        else_body = Some(self.block(Some(Ender::Sel))?);
                        continue;
                    }
                    let mut tests = vec![self.expr()?];
                    while Self::is_op(self.peek(0), ",") {
                        self.p += 1;
                        tests.push(self.expr()?);
                    }
                    self.end_stmt()?;
                    let body = self.block(Some(Ender::Sel))?;
                    cases.push((tests, body));
                }
                return Ok(St::Select {
                    subject,
                    cases,
                    else_body,
                    line,
                });
            }
            "exit" => {
                self.p += 1;
                let w = self.peek(0);
                if Self::is_kw(w, "for") || Self::is_kw(w, "do") {
                    self.p += 1;
                    if !self.loops.iter().any(|&l| l == w.k) {
                        return Err(vb_syn("Invalid 'exit' statement", w.line));
                    }
                    return Ok(St::Exit(w.k == "for", line));
                }
                return Err(Fault::new(
                    "E-4708",
                    "Only Exit For and Exit Do are supported (no Subs, no Functions).",
                    Some(line),
                ));
            }
            "on" => {
                self.p += 1;
                self.expect_kw("error", "Error")?;
                if Self::is_kw(self.peek(0), "resume") {
                    self.p += 1;
                    self.expect_kw("next", "Next")?;
                    return Ok(St::OnError(true, line));
                }
                if Self::is_kw(self.peek(0), "goto")
                    && self.peek(1).t == TT::Num
                    && self.peek(1).n == 0.0
                {
                    self.p += 2;
                    return Ok(St::OnError(false, line));
                }
                return Err(self.syn("Expected 'Resume Next' or 'GoTo 0'"));
            }
            "call" => {
                self.p += 1;
                let o = self.ident()?;
                if !Self::is_op(self.peek(0), ".") {
                    return Err(Fault::new(
                        "E-4707",
                        &format!(
                            "Sub '{}' is not defined. User-defined Subs need a CAB ticket.",
                            o.v
                        ),
                        Some(line),
                    ));
                }
                self.p += 1;
                let prop = self.peek(0);
                if prop.t != TT::Id {
                    return Err(self.syn("Expected identifier"));
                }
                self.p += 1;
                let args = if Self::is_op(self.peek(0), "(") {
                    self.arg_list()?
                } else {
                    Vec::new()
                };
                return Ok(St::Invoke(self.member_ref(o, args, line, prop)));
            }
            "set" | "redim" | "sub" | "function" | "class" | "with" | "while" | "goto"
            | "randomize" | "erase" => {
                return Err(Fault::new(
                    "E-4708",
                    &format!(
                        "'{}' is not approved for request middleware (see Architecture Board memo 1999-12).",
                        t.v
                    ),
                    Some(line),
                ));
            }
            _ => {}
        }
        if is_reserved(&t.k) || is_const(&t.k) {
            return Err(self.syn(&format!("Unexpected '{}'", t.v)));
        }
        self.p += 1;
        if Self::is_op(self.peek(0), ".") {
            self.p += 1;
            let prop = self.peek(0);
            if prop.t != TT::Id {
                return Err(self.syn("Expected identifier"));
            }
            self.p += 1;
            if Self::is_op(self.peek(0), "=") {
                self.p += 1;
                let e = self.expr()?;
                let m = self.member_ref(t, Vec::new(), line, prop);
                return Ok(St::PropSet { m, e });
            }
            let mut args = Vec::new();
            if !Self::is_term(self.peek(0)) && !Self::is_kw(self.peek(0), "else") {
                args.push(self.expr()?);
                while Self::is_op(self.peek(0), ",") {
                    self.p += 1;
                    args.push(self.expr()?);
                }
            }
            return Ok(St::Invoke(self.member_ref(t, args, line, prop)));
        }
        if Self::is_op(self.peek(0), "=") {
            self.p += 1;
            if self.consts.contains(&t.k) {
                return Err(vb_syn(&format!("Illegal assignment: '{}'", t.v), t.line));
            }
            return Ok(St::Assign {
                name: t.k.clone(),
                display: t.v.clone(),
                e: self.expr()?,
                line,
            });
        }
        Err(Fault::new(
            "E-4707",
            &format!(
                "Sub '{}' is not defined. User-defined Subs need a CAB ticket.",
                t.v
            ),
            Some(line),
        ))
    }
}

struct Program {
    body: Vec<St>,
    explicit: bool,
    declared: Vec<String>,
}

fn parse(toks: &[Tok], big_stack: bool) -> PR<Program> {
    let mut p = Parser {
        toks,
        p: 0,
        stmt_no: 0,
        explicit: false,
        declared: HashMap::new(),
        consts: HashSet::new(),
        loops: Vec::new(),
        nest: rt::Nest::new(big_stack),
        inline_depth: 0,
    };
    let body = p.block(None)?;
    Ok(Program {
        body,
        explicit: p.explicit,
        declared: p.declared.into_keys().collect(),
    })
}

// ---- coercions ----------------------------------------------------------------

fn bankers(x: f64) -> f64 {
    let f = x.floor();
    let d = x - f;
    if d > 0.5 {
        return f + 1.0;
    }
    if d < 0.5 {
        return f;
    }
    if f % 2.0 == 0.0 {
        f
    } else {
        f + 1.0
    }
}

fn vb_str(v: &Val) -> JStr {
    match v {
        Val::Empty => JStr::new(),
        Val::Bool(true) => js("True"),
        Val::Bool(false) => js("False"),
        Val::Num(n) => {
            if rt::is_integer(*n) {
                rt::num_js(*n)
            } else {
                rt::num_js(to_precision(*n, 15))
            }
        }
        Val::Str(s) => s.clone(),
    }
}

fn mismatch(s: &[u16], line: usize) -> Fault {
    vb_err(
        13.0,
        Some(&format!("[string: \"{}\"]", clip(s))),
        line,
        None,
    )
}

fn vb_num(v: &Val, line: usize) -> PR<f64> {
    match v {
        Val::Num(n) => Ok(*n),
        Val::Bool(b) => Ok(if *b { -1.0 } else { 0.0 }),
        Val::Empty => Ok(0.0),
        Val::Str(s) => {
            if is_num_str(s) {
                Ok(parse_num(s))
            } else {
                Err(mismatch(s, line))
            }
        }
    }
}

fn vb_bool(v: &Val, line: usize) -> PR<bool> {
    match v {
        Val::Bool(b) => Ok(*b),
        Val::Num(n) => Ok(*n != 0.0),
        Val::Empty => Ok(false),
        Val::Str(s) => {
            let l = lower(rt::js_trim(s));
            if l == js("true") {
                return Ok(true);
            }
            if l == js("false") {
                return Ok(false);
            }
            if is_num_str(s) {
                return Ok(parse_num(s) != 0.0);
            }
            Err(mismatch(s, line))
        }
    }
}

fn vb_finite(x: f64, line: usize) -> PR<f64> {
    if !x.is_finite() {
        return Err(vb_err(6.0, None, line, None));
    }
    Ok(x)
}

fn vb_lng(v: &Val, line: usize) -> PR<f64> {
    let r = bankers(vb_num(v, line)?);
    if r < -2147483648.0 || r > 2147483647.0 {
        return Err(vb_err(6.0, None, line, None));
    }
    Ok(r)
}

fn vb_compare(a: &Val, b: &Val, line: usize) -> PR<i32> {
    let a2;
    let b2;
    let mut a = a;
    let mut b = b;
    if matches!(a, Val::Empty) && matches!(b, Val::Str(_)) {
        a2 = Val::Str(JStr::new());
        a = &a2;
    }
    if matches!(b, Val::Empty) && matches!(a, Val::Str(_)) {
        b2 = Val::Str(JStr::new());
        b = &b2;
    }
    match (a, b) {
        (Val::Str(x), Val::Str(y)) => return Ok(cmp_ord(x.cmp(y))),
        (Val::Str(s), _) if !is_num_str(s) => return Ok(1),
        (_, Val::Str(s)) if !is_num_str(s) => return Ok(-1),
        _ => {}
    }
    let x = vb_num(a, line)?;
    let y = vb_num(b, line)?;
    Ok(if x < y {
        -1
    } else if x > y {
        1
    } else {
        0
    })
}

fn cmp_ord(o: std::cmp::Ordering) -> i32 {
    match o {
        std::cmp::Ordering::Less => -1,
        std::cmp::Ordering::Equal => 0,
        std::cmp::Ordering::Greater => 1,
    }
}

fn substr(s: &[u16], start: usize, len: usize) -> JStr {
    let st = start.min(s.len());
    let en = st.saturating_add(len).min(s.len());
    s[st..en].to_vec()
}

/// JS `decodeURIComponent`; `None` where JS throws `URIError`.
fn decode_uri_component(s: &[u16]) -> Option<JStr> {
    let hexv = |c: u16| -> Option<u8> {
        if c < 128 {
            (c as u8 as char).to_digit(16).map(|d| d as u8)
        } else {
            None
        }
    };
    let byte_at = |k: usize| -> Option<u8> {
        if s.get(k).copied() != Some(b'%' as u16) {
            return None;
        }
        let h = hexv(*s.get(k + 1)?)?;
        let l = hexv(*s.get(k + 2)?)?;
        Some(h * 16 + l)
    };
    let mut out = JStr::with_capacity(s.len());
    let mut k = 0;
    while k < s.len() {
        if s[k] != b'%' as u16 {
            out.push(s[k]);
            k += 1;
            continue;
        }
        let b = byte_at(k)?;
        k += 3;
        if b & 0x80 == 0 {
            out.push(b as u16);
            continue;
        }
        let n = b.leading_ones() as usize;
        if n == 1 || n > 4 {
            return None;
        }
        let mut oct = vec![b];
        for _ in 1..n {
            let c = byte_at(k)?;
            if c & 0xc0 != 0x80 {
                return None;
            }
            oct.push(c);
            k += 3;
        }
        let st = std::str::from_utf8(&oct).ok()?;
        out.extend(st.encode_utf16());
    }
    Some(out)
}

fn plus_to_space(s: &[u16]) -> JStr {
    s.iter()
        .map(|&c| if c == b'+' as u16 { b' ' as u16 } else { c })
        .collect()
}

fn form_field(body: &[u16], key: &[u16]) -> JStr {
    let kl = lower(key);
    for pair in body.split(|&c| c == b'&' as u16) {
        let eq = pair.iter().position(|&c| c == b'=' as u16);
        let k = match eq {
            Some(e) => &pair[..e],
            None => pair,
        };
        let name = decode_uri_component(&plus_to_space(k)).unwrap_or_else(|| k.to_vec());
        if lower(&name) == kl {
            let v = match eq {
                Some(e) => plus_to_space(&pair[e + 1..]),
                None => JStr::new(),
            };
            return decode_uri_component(&v).unwrap_or(v);
        }
    }
    JStr::new()
}

// ---- built-in functions -----------------------------------------------------------

fn fn_arity(name: &str) -> Option<(usize, usize, bool)> {
    Some(match name {
        "len" | "ucase" | "lcase" | "trim" | "ltrim" | "rtrim" | "strreverse" | "cstr" | "cint"
        | "clng" | "cdbl" | "isnumeric" | "chr" | "asc" => (1, 1, false),
        "left" | "right" => (2, 2, false),
        "mid" => (2, 3, false),
        "instr" => (2, 4, false),
        "replace" => (3, 6, false),
        "now" | "date" | "time" => (0, 0, true),
        _ => return None,
    })
}

fn call_builtin(name: &str, a: &[Val], line: usize) -> PR<Val> {
    let s = |i: usize| vb_str(&a[i]);
    Ok(match name {
        "len" => Val::Num(if a[0] == Val::Empty {
            0.0
        } else {
            s(0).len() as f64
        }),
        "left" => {
            let k = vb_lng(&a[1], line)?;
            if k < 0.0 {
                return Err(vb_err(5.0, Some("Left"), line, None));
            }
            let st = s(0);
            Val::Str(st[..rt::idx(k).min(st.len())].to_vec())
        }
        "right" => {
            let k = vb_lng(&a[1], line)?;
            if k < 0.0 {
                return Err(vb_err(5.0, Some("Right"), line, None));
            }
            let st = s(0);
            if k == 0.0 {
                Val::Str(JStr::new())
            } else {
                let from = st.len().saturating_sub(rt::idx(k));
                Val::Str(st[from..].to_vec())
            }
        }
        "mid" => {
            let start = vb_lng(&a[1], line)?;
            if start < 1.0 {
                return Err(vb_err(5.0, Some("Mid"), line, None));
            }
            let st = s(0);
            let from = rt::idx(start - 1.0);
            if a.len() < 3 {
                Val::Str(st[from.min(st.len())..].to_vec())
            } else {
                let len = vb_lng(&a[2], line)?;
                if len < 0.0 {
                    return Err(vb_err(5.0, Some("Mid"), line, None));
                }
                Val::Str(substr(&st, from, rt::idx(len)))
            }
        }
        "ucase" => Val::Str(upper(&s(0))),
        "lcase" => Val::Str(lower(&s(0))),
        "trim" => Val::Str(trim_spaces(&s(0)).to_vec()),
        "ltrim" => {
            let st = s(0);
            let b = st.iter().take_while(|&&c| c == b' ' as u16).count();
            Val::Str(st[b..].to_vec())
        }
        "rtrim" => Val::Str(rtrim_spaces(&s(0)).to_vec()),
        "instr" => {
            let mut start = 1.0;
            let mut cmp = 0.0;
            let (s1, s2) = if a.len() == 2 {
                (0, 1)
            } else {
                start = vb_lng(&a[0], line)?;
                if a.len() == 4 {
                    cmp = vb_lng(&a[3], line)?;
                }
                (1, 2)
            };
            if start < 1.0 {
                return Err(vb_err(5.0, Some("InStr"), line, None));
            }
            let mut h = s(s1);
            let mut f = s(s2);
            if cmp == 1.0 {
                h = lower(&h);
                f = lower(&f);
            }
            if start > h.len() as f64 {
                return Ok(Val::Num(0.0));
            }
            if f.is_empty() {
                return Ok(Val::Num(start));
            }
            Val::Num(match rt::index_of(&h, &f, rt::idx(start - 1.0)) {
                Some(i) => i as f64 + 1.0,
                None => 0.0,
            })
        }
        "replace" => {
            let start = if a.len() > 3 {
                vb_lng(&a[3], line)?
            } else {
                1.0
            };
            let count = if a.len() > 4 {
                vb_lng(&a[4], line)?
            } else {
                -1.0
            };
            let cmp = if a.len() > 5 {
                vb_lng(&a[5], line)?
            } else {
                0.0
            };
            if start < 1.0 || count < -1.0 {
                return Err(vb_err(5.0, Some("Replace"), line, None));
            }
            let st = s(0);
            let from = rt::idx(start - 1.0).min(st.len());
            Val::Str(rt::literal_replace(
                &st[from..],
                &s(1),
                &s(2),
                count,
                cmp == 1.0,
            ))
        }
        "strreverse" => Val::Str(rt::reverse_cp(&s(0))),
        "cstr" => Val::Str(s(0)),
        "cint" => {
            let r = bankers(vb_num(&a[0], line)?);
            if r < -32768.0 || r > 32767.0 {
                return Err(vb_err(6.0, Some("CInt"), line, None));
            }
            Val::Num(r)
        }
        "clng" => Val::Num(vb_lng(&a[0], line)?),
        "cdbl" => Val::Num(vb_num(&a[0], line)?),
        "isnumeric" => Val::Bool(match &a[0] {
            Val::Str(st) => is_num_str(st),
            _ => true,
        }),
        "chr" => {
            let n = vb_lng(&a[0], line)?;
            if !(0.0..=255.0).contains(&n) {
                return Err(vb_err(5.0, Some("Chr"), line, None));
            }
            Val::Str(vec![n as u16])
        }
        "asc" => {
            let st = s(0);
            match st.first() {
                None => return Err(vb_err(5.0, Some("Asc"), line, None)),
                Some(&c) => Val::Num(c as f64),
            }
        }
        "now" => Val::Str(js(VB_NOW)),
        "date" => Val::Str(js("12/31/1999")),
        "time" => Val::Str(js("11:59:59 PM")),
        _ => return Err(Fault::new("E-4799", "unknown function", Some(line))),
    })
}

// ---- interpreter ------------------------------------------------------------------

const HALT: u8 = 1;
const EXIT_FOR: u8 = 2;
const EXIT_DO: u8 = 3;

struct Vm<'r> {
    rt: &'r mut Rt,
    vars: HashMap<String, Val>,
    explicit: bool,
    err_number: f64,
    err_desc: JStr,
    err_source: JStr,
    resume_next: bool,
    status: Option<JStr>,
}

fn cap_val(v: Val) -> Val {
    match v {
        Val::Str(s) => Val::Str(rt::cap(s)),
        o => o,
    }
}

impl Vm<'_> {
    fn set_var(&mut self, name: &str, display: &str, v: Val, line: usize) -> PR<()> {
        if !self.vars.contains_key(name) && self.explicit {
            return Err(vb_err(500.0, Some(display), line, None));
        }
        self.vars.insert(name.to_string(), cap_val(v));
        Ok(())
    }

    fn call_fn(&mut self, name: &str, display: &str, args: &[Val], line: usize) -> PR<Val> {
        let Some((min, max, _)) = fn_arity(name) else {
            return Err(vb_err(13.0, Some(display), line, Some("E-4707")));
        };
        if args.len() < min || args.len() > max {
            return Err(vb_err(450.0, Some(display), line, None));
        }
        Ok(cap_val(call_builtin(name, args, line)?))
    }

    fn member(&mut self, n: &MemberRef) -> PR<Val> {
        let name = format!("{}.{}", n.obj_name, n.prop_name);
        let no_args = |n: &MemberRef| -> PR<()> {
            if n.args.as_ref().is_some_and(|a| !a.is_empty()) {
                return Err(vb_err(
                    450.0,
                    Some(&format!("{}.{}", n.obj_name, n.prop_name)),
                    n.line,
                    None,
                ));
            }
            Ok(())
        };
        match n.obj.as_str() {
            "request" => {
                if n.prop == "servervariables" {
                    let Some(args) = n.args.as_ref().filter(|a| a.len() == 1) else {
                        return Err(vb_err(450.0, Some(&name), n.line, None));
                    };
                    let key = upper(&vb_str(&self.ev(&args[0])?));
                    let r = &self.rt;
                    let k = rt::lossy(&key);
                    return Ok(Val::Str(match k.as_str() {
                        "REQUEST_METHOD" => r.verb.clone(),
                        "PATH_INFO" | "URL" | "SCRIPT_NAME" => r.path.clone(),
                        "HTTP_USER_AGENT" => r.ua.clone(),
                        "CONTENT_LENGTH" => js(&r.body.len().to_string()),
                        "SERVER_SOFTWARE" => js("Microsoft-IIS/5.0"),
                        _ => JStr::new(),
                    }));
                }
                if n.prop == "form" {
                    let args = match n.args.as_ref() {
                        None => return Ok(Val::Str(self.rt.body.clone())),
                        Some(a) if a.is_empty() => return Ok(Val::Str(self.rt.body.clone())),
                        Some(a) => a,
                    };
                    if args.len() != 1 {
                        return Err(vb_err(450.0, Some(&name), n.line, None));
                    }
                    let key = vb_str(&self.ev(&args[0])?);
                    return Ok(Val::Str(form_field(&self.rt.body, &key)));
                }
                if n.prop == "totalbytes" {
                    no_args(n)?;
                    return Ok(Val::Num(self.rt.body.len() as f64));
                }
            }
            "err" => {
                no_args(n)?;
                match n.prop.as_str() {
                    "number" => return Ok(Val::Num(self.err_number)),
                    "description" => return Ok(Val::Str(self.err_desc.clone())),
                    "source" => return Ok(Val::Str(self.err_source.clone())),
                    _ => {}
                }
            }
            "response" => {
                no_args(n)?;
                if n.prop == "status" {
                    return Ok(Val::Str(
                        self.status.clone().unwrap_or_else(|| js("200 OK")),
                    ));
                }
            }
            _ => return Err(vb_err(424.0, Some(&n.obj_name), n.line, None)),
        }
        Err(vb_err(438.0, Some(&name), n.line, None))
    }

    fn ev(&mut self, n: &Ex) -> PR<Val> {
        if let Ex::Chain(first, rest) = n {
            for _ in rest {
                self.rt.tick()?;
            }
            let mut acc = self.ev(first)?;
            for (op, rhs, line) in rest {
                let b = self.ev(rhs)?;
                acc = binop(op, acc, b, *line)?;
            }
            return Ok(acc);
        }
        self.rt.tick()?;
        match n {
            Ex::Lit(v) => Ok(v.clone()),
            Ex::Var {
                name,
                display,
                line,
            } => {
                if let Some(v) = self.vars.get(name) {
                    return Ok(v.clone());
                }
                if fn_arity(name).is_some_and(|f| f.2) {
                    return self.call_fn(name, display, &[], *line);
                }
                if self.explicit {
                    return Err(vb_err(500.0, Some(display), *line, None));
                }
                Ok(Val::Empty)
            }
            Ex::Call {
                name,
                display,
                args,
                line,
            } => {
                if self.vars.contains_key(name) {
                    return Err(vb_err(13.0, Some(display), *line, None));
                }
                let mut vals = Vec::with_capacity(args.len());
                for a in args {
                    vals.push(self.ev(a)?);
                }
                self.call_fn(name, display, &vals, *line)
            }
            Ex::Member(m) => self.member(m),
            Ex::Neg(a, line) => {
                let v = self.ev(a)?;
                Ok(Val::Num(-vb_num(&v, *line)?))
            }
            Ex::Not(a, line) => {
                let v = self.ev(a)?;
                if let Val::Bool(b) = v {
                    return Ok(Val::Bool(!b));
                }
                Ok(Val::Num(!(vb_lng(&v, *line)? as i32) as f64))
            }
            Ex::Chain(..) => Err(Fault::new("E-4799", "unreachable", None)),
        }
    }

    fn eval_args(&mut self, args: &[Ex]) -> PR<Vec<Val>> {
        let mut out = Vec::with_capacity(args.len());
        for a in args {
            out.push(self.ev(a)?);
        }
        Ok(out)
    }

    fn invoke(&mut self, s: &MemberRef) -> PR<u8> {
        let name = format!("{}.{}", s.obj_name, s.prop_name);
        let args = self.eval_args(s.args.as_deref().unwrap_or(&[]))?;
        let arity = |n: usize| -> PR<()> {
            if args.len() != n {
                return Err(vb_err(450.0, Some(&name), s.line, None));
            }
            Ok(())
        };
        match s.obj.as_str() {
            "response" => match s.prop.as_str() {
                "addheader" => {
                    arity(2)?;
                    self.rt.add_header(&vb_str(&args[0]), &vb_str(&args[1]))?;
                    return Ok(0);
                }
                "write" => {
                    arity(1)?;
                    self.rt.out(&vb_str(&args[0]));
                    return Ok(0);
                }
                "appendtolog" => {
                    arity(1)?;
                    self.rt.log(vb_str(&args[0]));
                    return Ok(0);
                }
                "redirect" => {
                    arity(1)?;
                    self.rt.rewrite(&vb_str(&args[0]))?;
                    return Ok(HALT);
                }
                "end" => {
                    arity(0)?;
                    return Ok(HALT);
                }
                "flush" | "clear" => {
                    arity(0)?;
                    return Ok(0);
                }
                _ => {}
            },
            "err" => {
                if s.prop == "clear" {
                    arity(0)?;
                    self.err_number = 0.0;
                    self.err_desc.clear();
                    self.err_source.clear();
                    return Ok(0);
                }
                if s.prop == "raise" {
                    if args.is_empty() || args.len() > 3 {
                        return Err(vb_err(450.0, Some(&name), s.line, None));
                    }
                    let num = vb_lng(&args[0], s.line)?;
                    let source = if args.len() > 1 {
                        vb_str(&args[1])
                    } else {
                        js("Middleware.asp")
                    };
                    let desc = if args.len() > 2 {
                        vb_str(&args[2])
                    } else {
                        js(vb_err_desc(num).unwrap_or("Unknown runtime error"))
                    };
                    let mut msg = source.clone();
                    msg.extend(js(&format!(" error '{}': ", vb_hex(num))));
                    msg.extend_from_slice(&desc);
                    return Err(Fault {
                        code: "E-4710",
                        message: msg,
                        line: Some(s.line),
                        vb: Some(Box::new(VbInfo {
                            number: num,
                            description: desc,
                            source,
                        })),
                    });
                }
            }
            "request" => {}
            _ => return Err(vb_err(424.0, Some(&s.obj_name), s.line, None)),
        }
        Err(vb_err(438.0, Some(&name), s.line, None))
    }

    fn propset(&mut self, s: &MemberRef, e: &Ex) -> PR<u8> {
        let v = self.ev(e)?;
        match s.obj.as_str() {
            "response" => {
                if s.prop == "status" {
                    let st = vb_str(&v);
                    let ok = st.len() >= 3
                        && (b'1' as u16..=b'5' as u16).contains(&st[0])
                        && is_digit(st[1])
                        && is_digit(st[2])
                        && (st.len() == 3
                            || (st[3] == b' ' as u16
                                && st.len() <= 84
                                && st[4..].iter().all(|&c| (0x20..=0x7e).contains(&c))));
                    if !ok {
                        return Err(vb_err(
                            5.0,
                            Some(&format!("Response.Status = \"{}\"", clip(&st))),
                            s.line,
                            None,
                        ));
                    }
                    self.status = Some(st);
                    return Ok(0);
                }
                if matches!(
                    s.prop.as_str(),
                    "buffer" | "expires" | "contenttype" | "charset"
                ) {
                    return Ok(0);
                }
            }
            "err" | "request" => {}
            _ => return Err(vb_err(424.0, Some(&s.obj_name), s.line, None)),
        }
        Err(vb_err(
            438.0,
            Some(&format!("{}.{}", s.obj_name, s.prop_name)),
            s.line,
            None,
        ))
    }

    fn run(&mut self, list: &[St]) -> PR<u8> {
        for s in list {
            let r = self.exec(s)?;
            if r != 0 {
                return Ok(r);
            }
        }
        Ok(0)
    }

    fn exec(&mut self, s: &St) -> PR<u8> {
        self.rt.line = Some(s.line());
        self.rt.tick()?;
        match self.exec_inner(s) {
            Ok(r) => Ok(r),
            Err(e) if self.resume_next && TRAPPABLE.contains(&e.code) => {
                match e.vb {
                    Some(vb) => {
                        self.err_number = vb.number;
                        self.err_desc = vb.description;
                        self.err_source = vb.source;
                    }
                    None => {
                        self.err_number = 5.0;
                        self.err_desc = e.message;
                        self.err_source = js("Microsoft VBScript runtime error");
                    }
                }
                Ok(0)
            }
            Err(e) => Err(e),
        }
    }

    fn check(&mut self, c: &Option<(bool, Ex)>, line: usize) -> PR<bool> {
        let Some((until, cond)) = c else {
            return Ok(true);
        };
        let v = self.ev(cond)?;
        let b = vb_bool(&v, line)?;
        Ok(if *until { !b } else { b })
    }

    fn exec_inner(&mut self, s: &St) -> PR<u8> {
        match s {
            St::Nop(_) => Ok(0),
            St::Const(items, _) => {
                for (name, e) in items {
                    let v = self.ev(e)?;
                    self.vars.insert(name.clone(), v);
                }
                Ok(0)
            }
            St::Assign {
                name,
                display,
                e,
                line,
            } => {
                if !self.vars.contains_key(name) && self.explicit {
                    return Err(vb_err(500.0, Some(display), *line, None));
                }
                let v = self.ev(e)?;
                self.set_var(name, display, v, *line)?;
                Ok(0)
            }
            St::PropSet { m, e } => self.propset(m, e),
            St::Invoke(m) => self.invoke(m),
            St::If {
                branches,
                else_body,
                line,
            } => {
                for (cond, body) in branches {
                    let v = self.ev(cond)?;
                    if vb_bool(&v, *line)? {
                        return self.run(body);
                    }
                }
                match else_body {
                    Some(b) => self.run(b),
                    None => Ok(0),
                }
            }
            St::For {
                name,
                display,
                from,
                to,
                step,
                body,
                line,
            } => {
                let line = *line;
                let v = self.ev(from)?;
                let from = vb_num(&v, line)?;
                let v = self.ev(to)?;
                let to = vb_num(&v, line)?;
                let step = match step {
                    Some(e) => {
                        let v = self.ev(e)?;
                        vb_num(&v, line)?
                    }
                    None => 1.0,
                };
                self.set_var(name, display, Val::Num(from), line)?;
                loop {
                    let cur = vb_num(self.vars.get(name).unwrap_or(&Val::Empty), line)?;
                    if if step >= 0.0 { cur > to } else { cur < to } {
                        break;
                    }
                    self.rt.tick()?;
                    let r = self.run(body)?;
                    if r == EXIT_FOR {
                        break;
                    }
                    if r != 0 {
                        return Ok(r);
                    }
                    self.rt.line = Some(line);
                    let cur = vb_num(self.vars.get(name).unwrap_or(&Val::Empty), line)?;
                    let next = vb_finite(cur + step, line)?;
                    self.set_var(name, display, Val::Num(next), line)?;
                }
                Ok(0)
            }
            St::Do {
                pre,
                post,
                body,
                line,
            } => {
                loop {
                    if !self.check(pre, *line)? {
                        break;
                    }
                    self.rt.tick()?;
                    let r = self.run(body)?;
                    if r == EXIT_DO {
                        break;
                    }
                    if r != 0 {
                        return Ok(r);
                    }
                    self.rt.line = Some(*line);
                    if !self.check(post, *line)? {
                        break;
                    }
                }
                Ok(0)
            }
            St::Select {
                subject,
                cases,
                else_body,
                line,
            } => {
                let v = self.ev(subject)?;
                for (tests, body) in cases {
                    for t in tests {
                        let tv = self.ev(t)?;
                        if vb_compare(&v, &tv, *line)? == 0 {
                            return self.run(body);
                        }
                    }
                }
                match else_body {
                    Some(b) => self.run(b),
                    None => Ok(0),
                }
            }
            St::Exit(is_for, _) => Ok(if *is_for { EXIT_FOR } else { EXIT_DO }),
            St::OnError(resume, _) => {
                self.resume_next = *resume;
                self.err_number = 0.0;
                self.err_desc.clear();
                self.err_source.clear();
                Ok(0)
            }
        }
    }
}

fn binop(op: &str, a: Val, b: Val, line: usize) -> PR<Val> {
    let num = |x: f64| Ok(Val::Num(x));
    match op {
        "&" => {
            let mut s = vb_str(&a);
            s.extend(vb_str(&b));
            Ok(Val::Str(rt::cap(s)))
        }
        "+" => {
            let sa = matches!(a, Val::Str(_));
            let sb = matches!(b, Val::Str(_));
            if (sa || sb) && (sa || a == Val::Empty) && (sb || b == Val::Empty) {
                let mut s = vb_str(&a);
                s.extend(vb_str(&b));
                return Ok(Val::Str(rt::cap(s)));
            }
            let x = vb_num(&a, line)?;
            let y = vb_num(&b, line)?;
            num(vb_finite(x + y, line)?)
        }
        "-" => {
            let x = vb_num(&a, line)?;
            let y = vb_num(&b, line)?;
            num(vb_finite(x - y, line)?)
        }
        "*" => {
            let x = vb_num(&a, line)?;
            let y = vb_num(&b, line)?;
            num(vb_finite(x * y, line)?)
        }
        "/" => {
            let y = vb_num(&b, line)?;
            let x = vb_num(&a, line)?;
            if y == 0.0 {
                return Err(vb_err(11.0, None, line, None));
            }
            num(vb_finite(x / y, line)?)
        }
        "\\" | "mod" => {
            let x = vb_lng(&a, line)?;
            let y = vb_lng(&b, line)?;
            if y == 0.0 {
                return Err(vb_err(11.0, None, line, None));
            }
            num(if op == "mod" {
                (x % y) + 0.0
            } else {
                (x / y).trunc() + 0.0
            })
        }
        "^" => {
            let x = vb_num(&a, line)?;
            let y = vb_num(&b, line)?;
            num(vb_finite(rt::js_pow(x, y), line)?)
        }
        "=" => Ok(Val::Bool(vb_compare(&a, &b, line)? == 0)),
        "<>" => Ok(Val::Bool(vb_compare(&a, &b, line)? != 0)),
        "<" => Ok(Val::Bool(vb_compare(&a, &b, line)? < 0)),
        ">" => Ok(Val::Bool(vb_compare(&a, &b, line)? > 0)),
        "<=" => Ok(Val::Bool(vb_compare(&a, &b, line)? <= 0)),
        ">=" => Ok(Val::Bool(vb_compare(&a, &b, line)? >= 0)),
        "and" | "or" | "xor" => {
            if let (Val::Bool(x), Val::Bool(y)) = (&a, &b) {
                return Ok(Val::Bool(match op {
                    "and" => *x && *y,
                    "or" => *x || *y,
                    _ => x != y,
                }));
            }
            let x = vb_lng(&a, line)? as i32;
            let y = vb_lng(&b, line)? as i32;
            num(match op {
                "and" => x & y,
                "or" => x | y,
                _ => x ^ y,
            } as f64)
        }
        _ => Err(Fault::new(
            "E-4799",
            &format!("unknown operator {op}"),
            Some(line),
        )),
    }
}

fn execute_program(prog: Program, rt: &mut Rt) -> PR<()> {
    let mut vm = Vm {
        rt,
        vars: HashMap::new(),
        explicit: prog.explicit,
        err_number: 0.0,
        err_desc: JStr::new(),
        err_source: JStr::new(),
        resume_next: false,
        status: None,
    };
    for k in &prog.declared {
        vm.vars.insert(k.clone(), Val::Empty);
    }
    match vm.run(&prog.body) {
        Ok(_) => {}
        Err(e) if e.code == "E-4710" => {
            vm.rt.flush();
            vm.rt.reject(&e.message, "E-4710");
            return Ok(());
        }
        Err(e) => return Err(e),
    }
    if let Some(st) = &vm.status {
        if parse_num(&st[..3.min(st.len())]) >= 400.0 {
            let st = st.clone();
            vm.rt.reject(&st, "E-4710");
        }
    }
    Ok(())
}

fn run_vb(src: &[u16], rt: &mut Rt) -> PR<()> {
    let toks = tokenize(src)?;
    // Shallow scripts (the norm) run on the caller's stack. Deeply nested ones -- up
    // to the 64-level limit, or long chains of single-line Ifs, which the JS accepts
    // without a limit -- are re-parsed and run on a dedicated thread with a big stack.
    // Parsing has no side effects, so the restart is invisible.
    match parse(&toks, false) {
        Ok(prog) => execute_program(prog, rt),
        Err(e) if e.code == rt::RESTART => {
            let toks = &toks;
            rt::on_big_stack(move || execute_program(parse(toks, true)?, rt))
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::middleware_common::{MiddlewareError, MiddlewareOutcome};

    const UA: &str = "Mozilla/4.0 (compatible; MSIE 5.5; Windows NT 5.0)";
    const BODY: &str = r#"{"order_id":1999}"#;

    fn ctx() -> MiddlewareRequest<'static> {
        MiddlewareRequest {
            verb: "POST",
            path: "/api/v1/items",
            user_agent: UA,
            body: BODY,
        }
    }

    fn ok_with(src: &str, req: &MiddlewareRequest) -> MiddlewareOutcome {
        match run(src, req) {
            Ok(o) => o,
            Err(e) => panic!(
                "expected ok, got {}: {} (line {:?})",
                e.code, e.message, e.line
            ),
        }
    }

    fn ok(src: &str) -> MiddlewareOutcome {
        ok_with(src, &ctx())
    }

    fn fail(src: &str, code: &str) -> MiddlewareError {
        match run(src, &ctx()) {
            Ok(o) => panic!("expected failure {code}, got ok {o:?}"),
            Err(e) => {
                assert_eq!(
                    e.code, code,
                    "expected {code}, got {}: {}",
                    e.code, e.message
                );
                e
            }
        }
    }

    fn hdr<'a>(o: &'a MiddlewareOutcome, name: &str) -> Option<&'a str> {
        o.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    fn vb_eval(expr: &str) -> String {
        let o = ok(&format!("Response.Write \"[\" & ({expr}) & \"]\""));
        let t = &o.trace[0];
        t[1..t.len() - 1].to_string()
    }

    #[test]
    fn shared_default_ctx_and_empty_script() {
        let empty = ok("");
        assert!(empty.headers.is_empty());
        let o = ok(
            r#"Response.Write Request.ServerVariables("REQUEST_METHOD") & " " & Request.ServerVariables("PATH_INFO")"#,
        );
        assert_eq!(o.trace, vec!["POST /api/v1/items"]);
    }

    #[test]
    fn shared_script_size_and_line_limits() {
        let big = fail(&"x".repeat(9000), "E-4701");
        assert!(big.message.contains("8192"));
        fail(&"\n".repeat(200), "E-4701");
        // multi-byte characters count as bytes
        fail(&format!("' {}", "é".repeat(4100)), "E-4701");
        ok(&format!("' {}", "é".repeat(4094)));
    }

    #[test]
    fn shared_header_rules() {
        fail(r#"Response.AddHeader "Set-Cookie", "x""#, "E-4705");
        fail(r#"Response.AddHeader "X-Bad Name", "x""#, "E-4705");
        fail(r#"Response.AddHeader "X-" & String1, "x""#, "E-4705");
        fail(
            r#"Response.AddHeader "X-Evil" & vbCrLf & "Set-Cookie: a", "x""#,
            "E-4705",
        );
        fail(
            &format!(r#"Response.AddHeader "X-{}", "x""#, "A".repeat(61)),
            "E-4705",
        );
        let o = ok("Dim i, s
For i = 1 To 300
  s = s & \"v\"
Next
Response.AddHeader \"X-Long\", s
Response.AddHeader \"X-Crlf\", \"a\" & vbCrLf & \"b\" & Chr(7)");
        assert_eq!(hdr(&o, "X-Long").map(str::len), Some(256));
        assert_eq!(hdr(&o, "X-Crlf"), Some("a  b?"));
        let many: Vec<String> = (0..17)
            .map(|i| format!("Response.AddHeader \"X-H{i}\", \"v\""))
            .collect();
        fail(&many.join("\n"), "E-4705");
    }

    #[test]
    fn shared_prototype_ish_names_are_plain_variables() {
        let o = ok("Option Explicit
Dim constructor, prototype, hasOwnProperty, toString
constructor = \"c\" : prototype = 2 : hasOwnProperty = True : toString = constructor & prototype
Response.Write toString & hasOwnProperty");
        assert_eq!(o.trace, vec!["c2True"]);
        fail("__proto__ = 1", "E-4702");
    }

    #[test]
    fn shared_step_budget_exhaustion() {
        for src in [
            "Do While True\nLoop",
            "Dim i\nFor i = 1 To 1000000000\nNext",
            "Dim i\nFor i = 1 To 2 Step 0\nNext",
        ] {
            let t0 = std::time::Instant::now();
            let e = fail(src, "E-4704");
            assert!(t0.elapsed().as_millis() < 1500);
            assert!(e.line.is_some());
        }
    }

    #[test]
    fn shared_string_values_capped() {
        let o = ok("Dim s, i
s = \"x\"
For i = 1 To 20
  s = s & s
Next
Response.Write Len(s)");
        assert_eq!(o.trace, vec!["4096"]);
    }

    #[test]
    fn sample_passes_on_default_ctx() {
        let o = ok(SAMPLE);
        assert_eq!(o.rejected, None);
        assert_eq!(o.rewritten_path, None);
        assert_eq!(hdr(&o, "X-VBScript-Reversed-Verb"), Some("TSOP"));
        assert_eq!(hdr(&o, "X-ASP-Session"), Some("ASPSESSIONID33983"));
        assert_eq!(hdr(&o, "X-ASP-Checksum"), None);
        assert_eq!(hdr(&o, "X-ASP-Swallowed-Error"), Some("Overflow: 'CInt'"));
        assert_eq!(hdr(&o, "X-ASP-Generated"), Some("12/31/1999 11:59:59 PM"));
        assert_eq!(o.trace, vec!["Policy evaluated for POST /api/v1/items"]);
        assert!(o.steps > 0 && o.steps < 1000);
    }

    #[test]
    fn sample_rejects_curl() {
        let req = MiddlewareRequest {
            user_agent: "curl/8.4.0",
            ..ctx()
        };
        let o = ok_with(SAMPLE, &req);
        assert_eq!(
            o.rejected,
            Some((
                "E-4710",
                "Middleware.asp error '800407cf': Command-line clients require Form 27-B/6".into()
            ))
        );
        assert!(o.headers.is_empty());
    }

    #[test]
    fn built_in_functions() {
        let cases = [
            (r#"Len("abc")"#, "3"),
            ("Len(Empty)", "0"),
            (r#"Left("abcdef", 2)"#, "ab"),
            (r#"Right("abcdef", 2)"#, "ef"),
            (r#"Right("abc", 0)"#, ""),
            (r#"Mid("abcdef", 2, 3)"#, "bcd"),
            (r#"Mid("abcdef", 3)"#, "cdef"),
            (r#"UCase("abc")"#, "ABC"),
            (r#"LCase("ABC")"#, "abc"),
            (r#""<" & Trim("  a b  ") & ">""#, "<a b>"),
            (r#""<" & LTrim("  a ") & RTrim(" b  ") & ">""#, "<a  b>"),
            (r#"InStr("hello", "l")"#, "3"),
            (r#"InStr(4, "hello", "l")"#, "4"),
            (r#"InStr("hello", "z")"#, "0"),
            (r#"InStr(1, "HELLO", "l", 1)"#, "3"),
            (r#"Replace("a.b.c", ".", "-")"#, "a-b-c"),
            (r#"Replace("aXbxc", "x", "-", 1, -1, 1)"#, "a-b-c"),
            (r#"Replace("a.b.c", ".", "-", 1, 1)"#, "a-b.c"),
            (r#"Replace("(.*)+", ".*", "!")"#, "(!)+"),
            (r#"StrReverse("abc")"#, "cba"),
            ("CStr(42)", "42"),
            (r#"CInt("2.5")"#, "2"),
            ("CInt(3.5)", "4"),
            (r#"CLng("123456")"#, "123456"),
            (r#"IsNumeric("12.5")"#, "True"),
            (r#"IsNumeric("abc")"#, "False"),
            ("Chr(65)", "A"),
            (r#"Asc("A")"#, "65"),
            ("Now", "12/31/1999 11:59:59 PM"),
            ("Now()", "12/31/1999 11:59:59 PM"),
        ];
        for (expr, want) in cases {
            assert_eq!(vb_eval(expr), want, "{expr}");
        }
    }

    #[test]
    fn operators_precedence_and_coercion() {
        let cases = [
            ("1 + 2 * 3", "7"),
            ("(1 + 2) * 3", "9"),
            ("7 \\ 2", "3"),
            ("7 Mod 3", "1"),
            ("2 ^ 3", "8"),
            ("-2 ^ 2", "-4"),
            ("10 / 4", "2.5"),
            (r#""1" + 2"#, "3"),
            (r#""a" + "b""#, "ab"),
            (r#""a" & 1"#, "a1"),
            ("True And False", "False"),
            ("True Or False", "True"),
            ("True Xor True", "False"),
            ("Not False", "True"),
            ("6 And 3", "2"),
            ("3 > 2", "True"),
            ("3 <= 2", "False"),
            (r#""abc" < "abd""#, "True"),
            (r#""B" = "b""#, "False"),
            ("1 = 1 Or 1 = 2", "True"),
            ("2 <> 2", "False"),
            ("&HFF", "255"),
            ("Empty & \"x\"", "x"),
        ];
        for (expr, want) in cases {
            assert_eq!(vb_eval(expr), want, "{expr}");
        }
    }

    #[test]
    fn runtime_errors() {
        let e = fail("Response.Write CInt(40000)", "E-4706");
        assert!(e.message.contains("800a0006") && e.message.contains("Overflow"));
        fail("Response.Write Chr(300)", "E-4706");
        fail(r#"Response.Write Left("a", -1)"#, "E-4706");
        fail(r#"Response.Write Mid("a", 0)"#, "E-4706");
        assert!(fail(r#"Response.Write "a" * 2"#, "E-4706")
            .message
            .contains("Type mismatch"));
        fail("Response.Write 1 / 0", "E-4706");
        fail(r#"Response.Write Len("a", "b")"#, "E-4706");
        let unk = fail("Response.Write 1\nResponse.Write Foo(1)", "E-4707");
        assert_eq!(unk.line, Some(2));
        fail("Response.Fly 1", "E-4707");
        fail("Server.Transfer 1", "E-4707");
        fail("DoSomething 1, 2", "E-4707");
    }

    #[test]
    fn request_objects() {
        let o = ok(r#"Response.Write Request.ServerVariables("request_method")
Response.Write vbCrLf & Request.ServerVariables("PATH_INFO")
Response.Write vbCrLf & Request.ServerVariables("HTTP_USER_AGENT")
Response.Write vbCrLf & Request.ServerVariables("CONTENT_LENGTH")
Response.Write vbCrLf & "[" & Request.ServerVariables("NO_SUCH_VAR") & "]"
Response.Write vbCrLf & Request.Form
Response.Write vbCrLf & Request.TotalBytes"#);
        assert_eq!(
            o.trace,
            vec!["POST", "/api/v1/items", UA, "17", "[]", BODY, "17"]
        );
        let req = MiddlewareRequest {
            body: "name=Bill+Gates&x=%41",
            ..ctx()
        };
        let form = ok_with(
            r#"Response.Write Request.Form("name") & "|" & Request.Form("x")"#,
            &req,
        );
        assert_eq!(form.trace, vec!["Bill Gates|A"]);
    }

    #[test]
    fn option_explicit() {
        let e = fail("Option Explicit\nDim a\na = 1\nb = 2", "E-4703");
        assert_eq!(e.line, Some(4));
        assert!(e.message.contains("Variable is undefined: 'b'"));
        fail("Option Explicit\nResponse.Write zz", "E-4703");
        ok("Option Explicit\na = 1\nDim a");
        assert_eq!(
            ok("b = 2\nResponse.Write b & \"[\" & c & \"]\"").trace,
            vec!["2[]"]
        );
        assert_eq!(fail("Dim a\nOption Explicit", "E-4702").line, Some(2));
        fail("Dim a, a", "E-4702");
        fail("Const K = 1\nK = 2", "E-4702");
        assert_eq!(
            ok("Option Explicit\nConst K = \"k\", N = 2\nResponse.Write K & N").trace,
            vec!["k2"]
        );
    }

    #[test]
    fn on_error_resume_next() {
        let o = ok(r#"Dim x
On Error Resume Next
x = 1 / 0
Response.Write "after " & Err.Number & " " & Err.Description & vbCrLf
Err.Clear
Response.Write "cleared " & Err.Number & vbCrLf
x = Foo(1)
Response.Write "foo " & Err.Number & vbCrLf
Err.Raise 1234, "Policy", "custom"
Response.Write "raise " & Err.Number & " " & Err.Source & " " & Err.Description & vbCrLf
On Error GoTo 0
Response.Write "reset " & Err.Number"#);
        assert_eq!(
            o.trace,
            vec![
                "after 11 Division by zero",
                "cleared 0",
                "foo 13",
                "raise 1234 Policy custom",
                "reset 0"
            ]
        );
        assert_eq!(o.rejected, None);
        let after = fail(
            "On Error Resume Next\nOn Error GoTo 0\nResponse.Write 1 / 0",
            "E-4706",
        );
        assert_eq!(after.line, Some(3));
        let blk = ok(r#"On Error Resume Next
If True Then
  Response.Write CInt("x")
  Response.Write "still here"
End If"#);
        assert_eq!(blk.trace, vec!["still here"]);
        fail("On Error Resume Next\nDo\nLoop", "E-4704");
    }

    #[test]
    fn control_flow() {
        let o = ok(r#"Dim i, s, n
For i = 1 To 3
  If i = 1 Then
    s = s & "one,"
  ElseIf i = 2 Then
    s = s & "two,"
  Else
    s = s & "other,"
  End If
Next
For i = 10 To 1 Step -3: s = s & i & ",": Next
If s <> "" Then s = s & "Y" Else s = s & "N"
If s = "" Then s = s & "N" Else s = s & "Y"
Do While n < 5
  n = n + 1
  If n = 3 Then Exit Do
Loop
s = s & "|" & n
Do
  n = n + 10
Loop Until n > 40
s = s & "|" & n
For i = 1 To 100
  If i = 4 Then Exit For
Next
s = s & "|" & i
Select Case "HEAD"
  Case "GET", "HEAD"
    s = s & "|read"
  Case "POST"
    s = s & "|write"
  Case Else
    s = s & "|other"
End Select
Select Case 42
  Case 1
    s = s & "|one"
  Case Else
    s = s & "|else"
End Select
Response.Write s"#);
        assert_eq!(o.trace, vec!["one,two,other,10,7,4,1,YY|3|43|4|read|else"]);
    }

    #[test]
    fn case_insensitive_comments_rem_and_continuation() {
        let o = ok(r#"<%
OPTION EXPLICIT
dim MyVar ' trailing comment
REM a remark
myvar = "a" & _
        "b" & _
  "c"
IF MYVAR = "abc" THEN RESPONSE.WRITE "matched" : rem trailing remark
%>"#);
        assert_eq!(o.trace, vec!["matched"]);
    }

    #[test]
    fn response_effects() {
        let w = ok("Response.Write \"a\"\nResponse.Write \"b<br>c\"\nResponse.AppendToLog \"log line\"\nResponse.Write \"d\"");
        assert_eq!(w.trace, vec!["ab", "c", "log line", "d"]);
        let st = ok(
            "Response.Status = \"403 Forbidden\"\nResponse.AddHeader \"X-After\", \"still runs\"",
        );
        assert_eq!(st.rejected, Some(("E-4710", "403 Forbidden".into())));
        assert_eq!(hdr(&st, "X-After"), Some("still runs"));
        let o = ok("Response.Status = \"404 Not Found\"\nResponse.Status = \"200 OK\"\nResponse.Write Response.Status");
        assert_eq!(o.rejected, None);
        assert_eq!(o.trace, vec!["200 OK"]);
        fail("Response.Status = \"teapot\"", "E-4706");
        let red =
            ok("Response.Redirect \"/legacy/v0/items\"\nResponse.AddHeader \"X-Never\", \"x\"");
        assert_eq!(red.rewritten_path.as_deref(), Some("/legacy/v0/items"));
        assert_eq!(hdr(&red, "X-Never"), None);
        fail("Response.Redirect \"http://evil.example/\"", "E-4709");
        let end = ok("Response.Write \"x\"\nResponse.End\nResponse.Write \"y\"");
        assert_eq!(end.trace, vec!["x"]);
        let raise = ok("Err.Raise 5\nResponse.Write \"never\"");
        let (code, msg) = raise.rejected.unwrap();
        assert_eq!(code, "E-4710");
        assert!(msg.contains("800a0005") && msg.contains("Invalid procedure call"));
        assert!(raise.trace.is_empty());
        ok("Response.Buffer = True");
    }

    #[test]
    fn syntax_errors_report_lines() {
        assert!(fail("Dim x\nIf x = 1 Then\n  x = 2\n", "E-4702")
            .message
            .contains("End If"));
        assert_eq!(fail("Dim x\nx = (1 + ", "E-4702").line, Some(2));
        assert_eq!(fail("Dim x\n\nx = \"unterminated", "E-4702").line, Some(3));
        assert_eq!(fail("x = 1\nNext", "E-4702").line, Some(2));
        assert_eq!(fail("Exit For", "E-4702").line, Some(1));
        fail("x = 1 2", "E-4702");
        fail("x = 1 @ 2", "E-4702");
        fail(
            "Set x = Server.CreateObject(\"ADODB.Connection\")",
            "E-4708",
        );
        fail("Dim a(10)", "E-4708");
        fail(
            &format!("x = {}1{}", "(".repeat(80), ")".repeat(80)),
            "E-4702",
        );
    }

    /// Hostile shapes the 64-level guard does not cover must not blow a small stack.
    #[test]
    fn deep_shapes_on_a_small_stack() {
        let h = std::thread::Builder::new()
            .stack_size(1 << 20)
            .spawn(|| {
                let long_chain = format!("x = 1{}\nResponse.Write x", "+1".repeat(4000));
                assert_eq!(ok(&long_chain).trace, vec!["4001"]);
                let pow_chain = format!("x = 2{}\nResponse.Write x", "^1".repeat(3000));
                assert_eq!(ok(&pow_chain).trace, vec!["2"]);
                let ifs = format!("{}Response.Write \"deep\"", "If 1 Then ".repeat(815));
                assert_eq!(ok(&ifs).trace, vec!["deep"]);
                // statement + expression + 62 parentheses = 64 levels (the limit)
                let parens = format!("x = {}1{}", "(".repeat(62), ")".repeat(62));
                ok(&parens);
                let too_deep = format!("x = {}1{}", "(".repeat(63), ")".repeat(63));
                fail(&too_deep, "E-4702");
                let blocks = format!(
                    "{}Response.Write 1\n{}",
                    "If 1 Then\n".repeat(62),
                    "End If\n".repeat(62)
                );
                assert_eq!(ok(&blocks).trace, vec!["1"]);
                let mixed = format!(
                    "{}x = {}1{}\n{}",
                    "If 1 Then\n".repeat(31),
                    "(".repeat(31),
                    ")".repeat(31),
                    "End If\n".repeat(31)
                );
                ok(&mixed);
            })
            .unwrap();
        h.join().unwrap();
    }

    /// Cheap deterministic fuzz: random byte soup and token soup never panic.
    #[test]
    fn fuzz_never_panics() {
        let mut seed: u64 = 0x1999_1231;
        let mut rnd = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let words = [
            "If",
            "Then",
            "Else",
            "End",
            "For",
            "To",
            "Step",
            "Next",
            "Do",
            "Loop",
            "While",
            "Until",
            "Select",
            "Case",
            "Dim",
            "Const",
            "Option",
            "Explicit",
            "On",
            "Error",
            "Resume",
            "GoTo",
            "0",
            "1",
            "-1",
            "1e999",
            "\"x\"",
            "\"",
            "(",
            ")",
            ",",
            ".",
            ":",
            "&",
            "+",
            "-",
            "*",
            "/",
            "\\",
            "^",
            "=",
            "<>",
            "<",
            "Mod",
            "And",
            "Not",
            "x",
            "y",
            "Response",
            "Write",
            "AddHeader",
            "Request",
            "Form",
            "Err",
            "Raise",
            "Number",
            "Len",
            "Mid",
            "Replace",
            "\n",
            " ",
            "_",
            "'",
            "&H",
            "é",
            "😀",
            "Exit",
        ];
        for _ in 0..3000 {
            let n = (rnd() % 40) as usize;
            let mut s = String::new();
            for _ in 0..n {
                s.push_str(words[(rnd() % words.len() as u64) as usize]);
                if rnd() % 3 == 0 {
                    s.push(' ');
                }
            }
            let _ = run(&s, &ctx());
            let bytes: Vec<u8> = (0..(rnd() % 64)).map(|_| (rnd() % 128) as u8).collect();
            let _ = run(&String::from_utf8_lossy(&bytes), &ctx());
        }
    }
}

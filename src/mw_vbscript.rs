//! VBScript (Classic ASP 3.0 / IIS 5.0) request middleware (`src/mw_vbscript.rs`).
//!
//! A sandboxed, hand-written interpreter for a Classic ASP subset: `Option Explicit`,
//! `Dim`, `Const`, assignments, block and single-line `If`, `For ... Next`, `Do ... Loop`,
//! `Select Case`, `Exit For`/`Exit Do`, `On Error Resume Next`/`GoTo 0`, the `Request`,
//! `Response` and `Err` objects and a handful of string and conversion functions.
//!
//! Safety contract (shared with [`crate::mw_cfml`] through [`rt`]):
//! - script <= 8 KiB (UTF-8) and <= 200 lines, <= 10,000 evaluation steps,
//! - string values capped at 4096 characters,
//! - one nesting counter capped at 64 levels, covering blocks, single-line `If`
//!   chains and expression nesting (parentheses, unary operators, call arguments);
//!   every accepted script parses and runs with plain recursion on a 2 MiB stack,
//! - header names must match `X-[A-Za-z0-9-]{1,60}`, values are reduced to
//!   <= 256 printable ASCII characters, at most 16 headers,
//! - no panics on hostile input.
//!
//! Numbers follow VBScript's `CStr`: up to 15 significant digits, integers without a
//! decimal point, exponent form (`1E+20`, `1E-07`) outside `1E-06 ..< 1E+15`. Strings
//! convert to numbers like `CDbl` on a decimal literal with surrounding ASCII
//! whitespace. `Trim`/`LTrim`/`RTrim` strip spaces only, as in VBScript.

use crate::middleware_common::{MiddlewareRequest, MiddlewareResult};
use rt::{clip, Depth, Fault, Rt, VbInfo};
use std::collections::{HashMap, HashSet};

/// The reference policy script served by `GET /cgi-bin/middleware.asp`.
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
// Shared runtime (also used by `mw_cfml`)
// ============================================================================

pub(crate) mod rt {
    use crate::middleware_common::{
        MiddlewareError, MiddlewareOutcome, MiddlewareRequest, MiddlewareResult,
    };

    pub const SCRIPT_BYTES: usize = 8192;
    pub const LINES: usize = 200;
    pub const STEPS: u32 = 10000;
    /// Maximum length of any string value, in characters.
    pub const VALUE: usize = 4096;
    pub const HEADERS: usize = 16;
    pub const HEADER_VALUE: usize = 256;
    pub const REJECTION: usize = 512;
    pub const TRACE_ENTRIES: usize = 200;
    pub const TRACE_CHARS: usize = 65536;
    pub const NESTING: usize = 64;

    /// Error-object payload of a VBScript runtime error (`Err.Number` etc).
    #[derive(Debug, Clone)]
    pub struct VbInfo {
        pub number: f64,
        pub description: String,
        pub source: String,
    }

    /// A script fault (compile error, runtime error, limit) on its way out.
    #[derive(Debug, Clone)]
    pub struct Fault {
        pub code: &'static str,
        pub message: String,
        pub line: Option<usize>,
        pub vb: Option<Box<VbInfo>>,
    }

    impl Fault {
        pub fn new(code: &'static str, message: &str, line: Option<usize>) -> Self {
            Fault {
                code,
                message: message.to_string(),
                line,
                vb: None,
            }
        }
    }

    /// Truncate to [`VALUE`] characters.
    pub fn cap(mut s: String) -> String {
        if let Some((i, _)) = s.char_indices().nth(VALUE) {
            s.truncate(i);
        }
        s
    }

    /// Reduce to at most `max` printable ASCII characters (tabs and newlines become
    /// spaces, everything else outside `' '..='~'` becomes `?`).
    pub fn printable(s: &str, max: usize) -> String {
        s.chars()
            .take(max)
            .map(|c| match c {
                '\t' | '\n' | '\r' => ' ',
                ' '..='~' => c,
                _ => '?',
            })
            .collect()
    }

    /// A short printable excerpt for error messages.
    pub fn clip(s: &str) -> String {
        printable(s, 60)
    }

    /// Simple one-to-one case folding for case-insensitive searches, so that
    /// positions in the folded text are positions in the original.
    pub fn fold(s: &str) -> Vec<char> {
        s.chars()
            .map(|c| {
                let mut l = c.to_lowercase();
                match (l.next(), l.next()) {
                    (Some(one), None) => one,
                    _ => c,
                }
            })
            .collect()
    }

    /// First position of `needle` in `hay` at or after `from` (linear time, KMP).
    pub fn index_of<T: PartialEq>(hay: &[T], needle: &[T], from: usize) -> Option<usize> {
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
        for (i, c) in hay.iter().enumerate().skip(from) {
            while q > 0 && *c != needle[q] {
                q = fail[q - 1];
            }
            if *c == needle[q] {
                q += 1;
            }
            if q == m {
                return Some(i + 1 - m);
            }
        }
        None
    }

    /// Clamp a non-negative count or position to a `usize`.
    pub fn idx(n: f64) -> usize {
        if n.is_nan() || n <= 0.0 {
            0
        } else if n >= 1e15 {
            usize::MAX / 2
        } else {
            n as usize
        }
    }

    /// Literal (never pattern) search-and-replace of at most `max` occurrences
    /// (`None`: all), optionally case-insensitive. The result is capped.
    pub fn literal_replace(s: &str, find: &str, rep: &str, max: Option<usize>, ci: bool) -> String {
        if find.is_empty() {
            return s.to_string();
        }
        let src: Vec<char> = s.chars().collect();
        let (hay, f): (Vec<char>, Vec<char>) = if ci {
            (fold(s), fold(find))
        } else {
            (src.clone(), find.chars().collect())
        };
        let rep_len = rep.chars().count();
        let mut out = String::new();
        let mut out_len = 0;
        let mut i = 0;
        let mut n = 0;
        while max.is_none_or(|m| n < m) {
            let Some(j) = index_of(&hay, &f, i) else {
                break;
            };
            out.extend(&src[i..j]);
            out.push_str(rep);
            out_len += j - i + rep_len;
            i = j + f.len();
            n += 1;
            if out_len > VALUE {
                break;
            }
        }
        out.extend(&src[i..]);
        cap(out)
    }

    /// A decimal numeric literal: `[+-]? (digits [. digits*] | . digits) ([eE] [+-]? digits)?`
    /// (no surrounding whitespace, no hex, no `Infinity`). Non-finite results are refused.
    pub fn parse_decimal(s: &str) -> Option<f64> {
        let b = s.as_bytes();
        let digits = |mut i: usize| {
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            i
        };
        let mut i = usize::from(matches!(b.first(), Some(b'+' | b'-')));
        let int_end = digits(i);
        let mut has_digits = int_end > i;
        i = int_end;
        if b.get(i) == Some(&b'.') {
            let frac_end = digits(i + 1);
            has_digits |= frac_end > i + 1;
            i = frac_end;
        }
        if !has_digits {
            return None;
        }
        if matches!(b.get(i), Some(b'e' | b'E')) {
            let mut j = i + 1;
            if matches!(b.get(j), Some(b'+' | b'-')) {
                j += 1;
            }
            let exp_end = digits(j);
            if exp_end == j {
                return None;
            }
            i = exp_end;
        }
        if i != b.len() {
            return None;
        }
        s.parse::<f64>().ok().filter(|x| x.is_finite())
    }

    /// Format like VBScript's `CStr`: round to `sig` significant digits, drop trailing
    /// zeros, and use exponent form (`1.5E+20`, `1E-07`) when the decimal exponent is
    /// `>= exp_limit` or `< -6`. Infinities print as Windows does (`1.#INF`).
    pub fn format_number(x: f64, sig: usize, exp_limit: i32) -> String {
        if x.is_nan() {
            return "-1.#IND".into();
        }
        if x.is_infinite() {
            return if x > 0.0 { "1.#INF" } else { "-1.#INF" }.into();
        }
        if x == 0.0 {
            return "0".into();
        }
        let sci = format!("{:.*e}", sig.max(1) - 1, x.abs());
        let (mantissa, exp) = sci.split_once('e').unwrap_or((&sci, "0"));
        let exp: i32 = exp.parse().unwrap_or(0);
        let all: String = mantissa.chars().filter(char::is_ascii_digit).collect();
        let digits = all.trim_end_matches('0');
        let digits = if digits.is_empty() { "0" } else { digits };
        let mut out = String::new();
        if x < 0.0 {
            out.push('-');
        }
        if exp >= exp_limit || exp < -6 {
            out.push_str(&digits[..1]);
            if digits.len() > 1 {
                out.push('.');
                out.push_str(&digits[1..]);
            }
            out.push_str(&format!(
                "E{}{:02}",
                if exp < 0 { '-' } else { '+' },
                exp.abs()
            ));
        } else if exp >= 0 {
            let int_len = exp as usize + 1;
            if digits.len() <= int_len {
                out.push_str(digits);
                out.extend(std::iter::repeat_n('0', int_len - digits.len()));
            } else {
                out.push_str(&digits[..int_len]);
                out.push('.');
                out.push_str(&digits[int_len..]);
            }
        } else {
            out.push_str("0.");
            out.extend(std::iter::repeat_n('0', (-exp - 1) as usize));
            out.push_str(digits);
        }
        out
    }

    /// The single nesting counter: blocks, single-line constructs and expression
    /// nesting all enter it, and it refuses level [`NESTING`] + 1.
    #[derive(Default)]
    pub struct Depth(usize);

    impl Depth {
        pub fn enter(&mut self, line: usize, syn: fn(&str, usize) -> Fault) -> Result<(), Fault> {
            self.0 += 1;
            if self.0 > NESTING {
                return Err(syn(
                    &format!("Nesting deeper than {NESTING} levels exceeds the stack segment."),
                    line,
                ));
            }
            Ok(())
        }

        pub fn leave(&mut self) {
            self.0 = self.0.saturating_sub(1);
        }
    }

    /// One level of an operator-precedence climb: a left operand and the operators of a
    /// single precedence level that follow it, flattened into one left-associative chain.
    pub struct Climb<T> {
        /// Lowest precedence this level accepts.
        pub min: u8,
        lhs: Option<T>,
        level: u8,
        rest: Vec<(&'static str, T, usize)>,
        waiting: Option<(&'static str, u8, usize)>,
    }

    /// An expression node that operator chains can be built from.
    pub trait Chainable: Sized {
        fn chain(first: Self, rest: Vec<(&'static str, Self, usize)>) -> Self;
    }

    impl<T: Chainable> Climb<T> {
        pub fn new(min: u8, lhs: T) -> Self {
            Climb {
                min,
                lhs: Some(lhs),
                level: 0,
                rest: Vec::new(),
                waiting: None,
            }
        }

        /// Close the chain built so far into the left operand.
        fn wrap(&mut self) {
            if self.rest.is_empty() {
                return;
            }
            if let Some(lhs) = self.lhs.take() {
                self.lhs = Some(T::chain(lhs, std::mem::take(&mut self.rest)));
            }
        }

        /// Append `op rhs`; a change of precedence closes the chain built so far.
        pub fn push(&mut self, op: &'static str, prec: u8, rhs: T, line: usize) {
            if prec != self.level {
                self.wrap();
            }
            self.level = prec;
            self.rest.push((op, rhs, line));
        }

        /// Park `op` until its right operand has been parsed.
        pub fn wait(&mut self, op: &'static str, prec: u8, line: usize) {
            self.waiting = Some((op, prec, line));
        }

        /// Complete the parked operator with its right operand.
        pub fn resume(&mut self, rhs: T) {
            if let Some((op, prec, line)) = self.waiting.take() {
                self.push(op, prec, rhs, line);
            }
        }

        /// The finished expression (`None` only if `finish` were called twice).
        pub fn finish(mut self) -> Option<T> {
            self.wrap();
            self.lhs.take()
        }
    }

    /// Per-run state: the request, the step budget and everything the script emits.
    pub struct Rt {
        pub verb: String,
        pub path: String,
        pub ua: String,
        pub body: String,
        /// Length of the request body in bytes (`CONTENT_LENGTH`).
        pub body_bytes: usize,
        pub steps: u32,
        pub line: Option<usize>,
        pub headers: Vec<(String, String)>,
        pub trace: Vec<String>,
        trace_chars: usize,
        truncated: bool,
        out_buf: String,
        out_chars: usize,
        pub rejected: Option<(&'static str, String)>,
        pub rewritten: Option<String>,
    }

    impl Rt {
        pub fn new(req: &MiddlewareRequest) -> Self {
            Rt {
                verb: cap(req.verb.to_string()),
                path: cap(req.path.to_string()),
                ua: cap(req.user_agent.to_string()),
                body: cap(req.body.to_string()),
                body_bytes: req.body.len(),
                steps: 0,
                line: None,
                headers: Vec::new(),
                trace: Vec::new(),
                trace_chars: 0,
                truncated: false,
                out_buf: String::new(),
                out_chars: 0,
                rejected: None,
                rewritten: None,
            }
        }

        fn push_trace(&mut self, text: String) {
            if self.truncated {
                return;
            }
            let s = cap(text);
            let len = s.chars().count();
            if self.trace.len() >= TRACE_ENTRIES || self.trace_chars + len > TRACE_CHARS {
                self.truncated = true;
                self.trace
                    .push("... trace truncated by the Records Retention Committee".into());
                return;
            }
            self.trace_chars += len;
            self.trace.push(s);
        }

        /// Move buffered output into the trace, one entry per line (`\n` or `<br>`).
        pub fn flush(&mut self) {
            if self.out_buf.is_empty() {
                return;
            }
            let b: Vec<char> = std::mem::take(&mut self.out_buf).chars().collect();
            self.out_chars = 0;
            let mut start = 0;
            let mut i = 0;
            let mut pieces: Vec<(usize, usize)> = Vec::new();
            while i < b.len() {
                if b[i] == '\n' {
                    pieces.push((start, i));
                    i += 1;
                    start = i;
                    continue;
                }
                if b[i] == '<'
                    && i + 2 < b.len()
                    && b[i + 1].eq_ignore_ascii_case(&'b')
                    && b[i + 2].eq_ignore_ascii_case(&'r')
                {
                    let mut j = i + 3;
                    while j < b.len() && b[j].is_whitespace() {
                        j += 1;
                    }
                    if j < b.len() && b[j] == '/' {
                        j += 1;
                    }
                    if j < b.len() && b[j] == '>' {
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
                let piece: String = b[s..e].iter().collect();
                let t = piece.trim();
                if !t.is_empty() {
                    self.push_trace(t.to_string());
                }
            }
        }

        pub fn out(&mut self, text: &str) {
            self.out_buf.push_str(text);
            self.out_chars += text.chars().count();
            if self.out_chars > VALUE {
                self.flush();
            }
        }

        pub fn log(&mut self, text: String) {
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

        pub fn add_header(&mut self, name: &str, value: &str) -> Result<(), Fault> {
            let ok = (3..=62).contains(&name.len())
                && name.starts_with("X-")
                && name[2..]
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-');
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
                .push((name.to_string(), printable(value, HEADER_VALUE)));
            Ok(())
        }

        pub fn rewrite(&mut self, p: &str) -> Result<(), Fault> {
            let ok = p.len() <= 256
                && p.starts_with('/')
                && p[1..].chars().all(|c| ('!'..='~').contains(&c));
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
            self.rewritten = Some(p.to_string());
            Ok(())
        }

        pub fn reject(&mut self, message: &str, code: &'static str) {
            let mut m = printable(message, REJECTION);
            if m.is_empty() {
                m = "Rejected".into();
            }
            self.rejected = Some((code, m));
        }
    }

    fn check_size(src: &str) -> Result<(), Fault> {
        if src.len() > SCRIPT_BYTES {
            return Err(Fault::new(
                "E-4701",
                &format!(
                    "Script is {} bytes; the mainframe partition holds {SCRIPT_BYTES}.",
                    src.len()
                ),
                None,
            ));
        }
        let lines = src.matches('\n').count() + 1;
        if lines > LINES {
            return Err(Fault::new(
                "E-4701",
                &format!("Script has {lines} lines; the punch-card tray holds {LINES}."),
                Some(LINES + 1),
            ));
        }
        Ok(())
    }

    /// Normalise newlines, enforce the size limits, run, collect.
    pub fn execute(
        script: &str,
        req: &MiddlewareRequest,
        run: fn(&str, &mut Rt) -> Result<(), Fault>,
    ) -> MiddlewareResult {
        let mut rt = Rt::new(req);
        let src = script.replace("\r\n", "\n").replace('\r', "\n");
        let result = check_size(&src).and_then(|()| run(&src, &mut rt));
        rt.flush();
        match result {
            Ok(()) => Ok(MiddlewareOutcome {
                headers: rt.headers,
                trace: rt.trace,
                rejected: rt.rejected,
                rewritten_path: rt.rewritten,
                steps: rt.steps,
            }),
            Err(e) => Err(MiddlewareError {
                code: e.code,
                message: e.message,
                line: e.line,
            }),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn number_formatting_table() {
            let vb = |x: f64| format_number(x, 15, 15);
            let cases: &[(f64, &str)] = &[
                (0.0, "0"),
                (-0.0, "0"),
                (1.0, "1"),
                (-2.5, "-2.5"),
                (123.456, "123.456"),
                (0.1 + 0.2, "0.3"),
                (1.0 / 3.0, "0.333333333333333"),
                (2.0 / 3.0, "0.666666666666667"),
                (123456789012345.0, "123456789012345"),
                (999999999999999.0, "999999999999999"),
                (1e15, "1E+15"),
                (1e20, "1E+20"),
                (-1.5e20, "-1.5E+20"),
                (2147483647.0, "2147483647"),
                (-2147219505.0, "-2147219505"),
                (0.000001, "0.000001"),
                (0.0000015, "0.0000015"),
                (1e-7, "1E-07"),
                (1.25e-10, "1.25E-10"),
                (1e300, "1E+300"),
                (5e-324, "4.94065645841247E-324"),
                (f64::INFINITY, "1.#INF"),
                (f64::NEG_INFINITY, "-1.#INF"),
                (f64::NAN, "-1.#IND"),
            ];
            for &(x, want) in cases {
                assert_eq!(vb(x), want, "{x:e}");
            }
            let cf = |x: f64| format_number(x, 12, 12);
            assert_eq!(cf(1.0 / 3.0), "0.333333333333");
            // exact ties round half to even
            assert_eq!(cf(123456789012.5), "123456789012");
            assert_eq!(cf(123456789013.5), "123456789014");
            assert_eq!(cf(1234567890123.5), "1.23456789012E+12");
            assert_eq!(cf(1e23), "1E+23");
        }

        #[test]
        fn decimal_literals() {
            for (s, want) in [
                ("1", 1.0),
                ("1.5", 1.5),
                ("+.5", 0.5),
                ("-1.", -1.0),
                ("1e5", 1e5),
                ("1.E-3", 1e-3),
            ] {
                assert_eq!(parse_decimal(s), Some(want), "{s}");
            }
            for s in [
                "", ".", "e5", "1e", "1e+", "inf", "NaN", "Infinity", "0x10", "1 2", " 1", "1e999",
                "&HFF",
            ] {
                assert_eq!(parse_decimal(s), None, "{s}");
            }
        }

        #[test]
        fn search_replace_and_caps_count_chars() {
            assert_eq!(index_of(&['h', 'e', 'l', 'l', 'o'], &['l'], 3), Some(3));
            assert_eq!(
                index_of(&['a', 'a', 'a', 'b'], &['a', 'a', 'b'], 0),
                Some(1)
            );
            assert_eq!(index_of::<char>(&[], &[], 9), Some(0));
            assert_eq!(literal_replace("aXbxc", "x", "-", None, true), "a-b-c");
            assert_eq!(literal_replace("aXbxc", "x", "-", None, false), "aXb-c");
            assert_eq!(literal_replace("😀K😀", "k", "!", Some(1), true), "😀!😀");
            assert_eq!(cap("😀".repeat(5000)).chars().count(), VALUE);
            assert_eq!(printable("a\tb😀\u{7f}", 60), "a b??");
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
        "vbcrlf" => Val::Str("\r\n".into()),
        "vbcr" => Val::Str("\r".into()),
        "vblf" => Val::Str("\n".into()),
        "vbtab" => Val::Str("\t".into()),
        "vbnullstring" => Val::Str(String::new()),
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

/// The HRESULT of a VBScript error number as ASP prints it: runtime errors 0..65535
/// live in facility `0x800A`, anything else (e.g. `vbObjectError + n`) is shown as is.
fn vb_hex(n: f64) -> String {
    let n = n as i64;
    let v = if (0..65536).contains(&n) {
        0x800a_0000 + n
    } else {
        n
    };
    format!("{:08x}", v as u32)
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
        Some(d) => format!("{desc}: '{}'", clip(d)),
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
        description: full,
        source: "Microsoft VBScript runtime error".into(),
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
    s: String,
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
            s: String::new(),
            v: String::new(),
            k: String::new(),
            op: "",
            n: 0.0,
            line,
        }
    }
}

const OPS1: &[(&str, char)] = &[
    ("+", '+'),
    ("-", '-'),
    ("*", '*'),
    ("/", '/'),
    ("\\", '\\'),
    ("^", '^'),
    ("=", '='),
    ("<", '<'),
    (">", '>'),
    ("(", '('),
    (")", ')'),
    (",", ','),
    (".", '.'),
    (":", ':'),
];

fn at(s: &[char], i: usize) -> char {
    s.get(i).copied().unwrap_or('\0')
}

fn tokenize(src: &str) -> Result<Vec<Tok>, Fault> {
    let lines: Vec<&str> = src.split('\n').collect();
    let mut toks: Vec<Tok> = Vec::new();
    let mut stmt_start = true;
    let push = |toks: &mut Vec<Tok>, t: Tok, stmt_start: &mut bool| {
        *stmt_start = t.t == TT::Eol || (t.t == TT::Op && t.op == ":");
        toks.push(t);
    };
    for (n, text) in lines.iter().enumerate() {
        let line = n + 1;
        let tr = text.trim();
        if tr == "<%" || tr == "%>" || (tr.starts_with("<%@") && tr.ends_with("%>")) {
            push(&mut toks, Tok::new(TT::Eol, line), &mut stmt_start);
            continue;
        }
        let s: Vec<char> = text.chars().collect();
        let mut i = 0;
        let mut cont = false;
        while i < s.len() {
            let c = s[i];
            if c == ' ' || c == '\t' {
                i += 1;
                continue;
            }
            if c == '\'' {
                break;
            }
            if c == '"' {
                let mut j = i + 1;
                let mut out = String::new();
                loop {
                    if j >= s.len() {
                        return Err(vb_syn("Unterminated string constant", line));
                    }
                    if s[j] == '"' {
                        if at(&s, j + 1) == '"' {
                            out.push('"');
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
            if c.is_ascii_digit() || (c == '.' && at(&s, i + 1).is_ascii_digit()) {
                let st = i;
                let mut j = i;
                if c.is_ascii_digit() {
                    while j < s.len() && s[j].is_ascii_digit() {
                        j += 1;
                    }
                    if at(&s, j) == '.' {
                        j += 1;
                        while j < s.len() && s[j].is_ascii_digit() {
                            j += 1;
                        }
                    }
                } else {
                    j += 1;
                    while j < s.len() && s[j].is_ascii_digit() {
                        j += 1;
                    }
                }
                if matches!(at(&s, j), 'e' | 'E') {
                    let mut k = j + 1;
                    if matches!(at(&s, k), '+' | '-') {
                        k += 1;
                    }
                    if at(&s, k).is_ascii_digit() {
                        while k < s.len() && s[k].is_ascii_digit() {
                            k += 1;
                        }
                        j = k;
                    }
                }
                let literal: String = s[st..j].iter().collect();
                let Some(value) = rt::parse_decimal(&literal) else {
                    return Err(vb_err(6.0, Some(&literal), line, None));
                };
                let mut t = Tok::new(TT::Num, line);
                t.n = value;
                push(&mut toks, t, &mut stmt_start);
                i = j;
                if i < s.len() && (s[i].is_ascii_alphabetic() || s[i] == '_') {
                    return Err(vb_syn("Expected end of statement", line));
                }
                continue;
            }
            if c == '&' {
                if matches!(at(&s, i + 1), 'h' | 'H') {
                    let mut j = i + 2;
                    while j < s.len() && j < i + 10 && s[j].is_ascii_hexdigit() {
                        j += 1;
                    }
                    if j > i + 2 {
                        let hex: String = s[i + 2..j].iter().collect();
                        let mut v = i64::from_str_radix(&hex, 16).unwrap_or(0);
                        if v > 0x7fff_ffff {
                            v -= 0x1_0000_0000;
                        }
                        if at(&s, j) == '&' {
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
            if c.is_ascii_alphabetic() {
                let st = i;
                while i < s.len() && (s[i].is_ascii_alphanumeric() || s[i] == '_') {
                    i += 1;
                }
                let w: String = s[st..i].iter().collect();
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
            if c == '_' {
                let rest_blank = s[i + 1..].iter().all(|&c| c == ' ' || c == '\t');
                if rest_blank && i > 0 && (s[i - 1] == ' ' || s[i - 1] == '\t') {
                    cont = true;
                    break;
                }
                return Err(vb_syn("Invalid character '_'", line));
            }
            let two = match (c, at(&s, i + 1)) {
                ('<', '>') => Some("<>"),
                ('<', '=') => Some("<="),
                ('>', '=') => Some(">="),
                _ => None,
            };
            if let Some(op) = two {
                let mut t = Tok::new(TT::Op, line);
                t.op = op;
                push(&mut toks, t, &mut stmt_start);
                i += 2;
                continue;
            }
            if let Some(&(op, _)) = OPS1.iter().find(|&&(_, b)| b == c) {
                let mut t = Tok::new(TT::Op, line);
                t.op = op;
                push(&mut toks, t, &mut stmt_start);
                i += 1;
                continue;
            }
            return Err(vb_syn(
                &format!("Invalid character '{}'", clip(&c.to_string())),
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
    Str(String),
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

impl rt::Chainable for Ex {
    fn chain(first: Self, rest: Vec<(&'static str, Self, usize)>) -> Self {
        Ex::Chain(Box::new(first), rest)
    }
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
    depth: Depth,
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

    /// Run `f` one nesting level deeper.
    fn nested<T>(&mut self, line: usize, f: impl FnOnce(&mut Self) -> PR<T>) -> PR<T> {
        self.depth.enter(line, vb_syn)?;
        let r = f(self);
        self.depth.leave();
        r
    }

    // ---- expressions --------------------------------------------------------
    //
    // Precedence climbing over VBScript's operator table, loosest first: `Or`/`Xor`,
    // `And`, prefix `Not`, comparisons, `&`, `+`/`-`, `Mod`, `\`, `*`/`/`, prefix `-`,
    // `^`. A run of operators of one level becomes one flat, left-associative `Chain`,
    // so long chains cost neither recursion nor nesting levels.

    /// The binary operator at the cursor and its precedence.
    fn binop(&self) -> Option<(&'static str, u8)> {
        let t = self.peek(0);
        let key = match t.t {
            TT::Op => t.op,
            TT::Id => t.k.as_str(),
            _ => return None,
        };
        Some(match key {
            "or" => ("or", 1),
            "xor" => ("xor", 1),
            "and" => ("and", 2),
            "=" | "<>" | "<" | ">" | "<=" | ">=" => (t.op, 4),
            "&" => ("&", 5),
            "+" | "-" => (t.op, 6),
            "mod" => ("mod", 7),
            "\\" => ("\\", 8),
            "*" | "/" => (t.op, 9),
            "^" => ("^", 11),
            _ => return None,
        })
    }
    fn expr(&mut self) -> PR<Ex> {
        self.nested(self.peek(0).line, |p| p.binary(0))
    }
    /// An expression of operators with precedence `min` and above. The climb keeps
    /// its pending operators on an explicit stack instead of recursing per level.
    fn binary(&mut self, min: u8) -> PR<Ex> {
        let mut pending: Vec<rt::Climb<Ex>> = Vec::new();
        let mut cur = rt::Climb::new(min, self.operand(min)?);
        loop {
            if let Some((op, prec)) = self.binop().filter(|&(_, p)| p >= cur.min) {
                let line = self.peek(0).line;
                self.p += 1;
                if op == "^" {
                    let rhs = self.pow_rhs()?;
                    cur.push(op, prec, rhs, line);
                } else {
                    cur.wait(op, prec, line);
                    pending.push(cur);
                    cur = rt::Climb::new(prec + 1, self.operand(prec + 1)?);
                }
                continue;
            }
            let Some(done) = cur.finish() else {
                return Err(Fault::new("E-4799", "expression parser fault", None));
            };
            match pending.pop() {
                None => return Ok(done),
                Some(mut parent) => {
                    parent.resume(done);
                    cur = parent;
                }
            }
        }
    }
    /// An operand with the prefix operators allowed at precedence `min`.
    fn operand(&mut self, min: u8) -> PR<Ex> {
        let t = self.peek(0);
        if min <= 3 && Self::is_kw(t, "not") {
            self.p += 1;
            let a = self.nested(t.line, |p| p.binary(3))?;
            return Ok(Ex::Not(Box::new(a), t.line));
        }
        if Self::is_op(t, "-") {
            self.p += 1;
            let a = self.nested(t.line, |p| p.binary(10))?;
            return Ok(Ex::Neg(Box::new(a), t.line));
        }
        if Self::is_op(t, "+") {
            self.p += 1;
            return self.nested(t.line, |p| p.binary(10));
        }
        self.primary()
    }
    /// The right operand of `^`: optional negations, then a primary.
    fn pow_rhs(&mut self) -> PR<Ex> {
        let t = self.peek(0);
        if Self::is_op(t, "-") {
            self.p += 1;
            let a = self.nested(t.line, Self::pow_rhs)?;
            return Ok(Ex::Neg(Box::new(a), t.line));
        }
        self.primary()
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
            out.push(self.nested(t.line, |p| p.statement(true))?);
            self.end_stmt()?;
        }
    }

    /// The statements of a single-line `If` (one nesting level).
    fn inline(&mut self, stop_at_else: bool) -> PR<Vec<St>> {
        self.nested(self.peek(0).line, |p| p.inline_body(stop_at_else))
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

    fn member_ref(o: &Tok, args: Vec<Ex>, line: usize, prop: &Tok) -> MemberRef {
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

    fn for_stmt(&mut self, line: usize) -> PR<St> {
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
        Ok(St::For {
            name: v.k.clone(),
            display: v.v.clone(),
            from,
            to,
            step,
            body,
            line,
        })
    }

    fn do_stmt(&mut self, line: usize) -> PR<St> {
        self.p += 1;
        let pre = if Self::is_kw(self.peek(0), "while") || Self::is_kw(self.peek(0), "until") {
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
        Ok(St::Do {
            pre,
            post,
            body,
            line,
        })
    }

    fn select_stmt(&mut self, line: usize) -> PR<St> {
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
        Ok(St::Select {
            subject,
            cases,
            else_body,
            line,
        })
    }

    /// One statement. Each kind is parsed by its own small function so that the
    /// recursion through nested blocks stays cheap on the stack.
    fn statement(&mut self, allow_block: bool) -> PR<St> {
        let t = self.peek(0);
        let line = t.line;
        self.stmt_no += 1;
        if t.t != TT::Id {
            return Err(self.syn("Expected statement"));
        }
        let block_only = matches!(t.k.as_str(), "for" | "do" | "select");
        if block_only && !allow_block {
            return Err(self.syn(&format!("'{}' is not allowed inside a single-line If", t.v)));
        }
        match t.k.as_str() {
            "option" => self.option_stmt(line),
            "dim" => self.dim_stmt(line),
            "const" => self.const_stmt(line),
            "if" => self.if_stmt(allow_block),
            "for" => self.for_stmt(line),
            "do" => self.do_stmt(line),
            "select" => self.select_stmt(line),
            "exit" => self.exit_stmt(line),
            "on" => self.on_stmt(line),
            "call" => self.call_stmt(line),
            "set" | "redim" | "sub" | "function" | "class" | "with" | "while" | "goto"
            | "randomize" | "erase" => Err(Fault::new(
                "E-4708",
                &format!(
                    "'{}' is not approved for request middleware (see Architecture Board memo 1999-12).",
                    t.v
                ),
                Some(line),
            )),
            _ => self.simple_stmt(t),
        }
    }

    fn option_stmt(&mut self, line: usize) -> PR<St> {
        self.p += 1;
        self.expect_kw("explicit", "Explicit")?;
        if self.stmt_no != 1 {
            return Err(self.syn("Option Explicit must be the first statement of the script"));
        }
        self.explicit = true;
        Ok(St::Nop(line))
    }

    fn dim_stmt(&mut self, line: usize) -> PR<St> {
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
            if !Self::is_op(self.peek(0), ",") {
                return Ok(St::Nop(line));
            }
            self.p += 1;
        }
    }

    fn const_stmt(&mut self, line: usize) -> PR<St> {
        self.p += 1;
        let mut items = Vec::new();
        loop {
            let id = self.ident()?;
            self.declare(id)?;
            self.consts.insert(id.k.clone());
            self.expect_op("=")?;
            items.push((id.k.clone(), self.expr()?));
            if !Self::is_op(self.peek(0), ",") {
                return Ok(St::Const(items, line));
            }
            self.p += 1;
        }
    }

    fn exit_stmt(&mut self, line: usize) -> PR<St> {
        self.p += 1;
        let w = self.peek(0);
        if Self::is_kw(w, "for") || Self::is_kw(w, "do") {
            self.p += 1;
            if !self.loops.iter().any(|&l| l == w.k) {
                return Err(vb_syn("Invalid 'exit' statement", w.line));
            }
            return Ok(St::Exit(w.k == "for", line));
        }
        Err(Fault::new(
            "E-4708",
            "Only Exit For and Exit Do are supported (no Subs, no Functions).",
            Some(line),
        ))
    }

    fn on_stmt(&mut self, line: usize) -> PR<St> {
        self.p += 1;
        self.expect_kw("error", "Error")?;
        if Self::is_kw(self.peek(0), "resume") {
            self.p += 1;
            self.expect_kw("next", "Next")?;
            return Ok(St::OnError(true, line));
        }
        if Self::is_kw(self.peek(0), "goto") && self.peek(1).t == TT::Num && self.peek(1).n == 0.0 {
            self.p += 2;
            return Ok(St::OnError(false, line));
        }
        Err(self.syn("Expected 'Resume Next' or 'GoTo 0'"))
    }

    fn no_such_sub(name: &str, line: usize) -> Fault {
        Fault::new(
            "E-4707",
            &format!("Sub '{name}' is not defined. User-defined Subs need a CAB ticket."),
            Some(line),
        )
    }

    /// The property token after `obj.`.
    fn property(&mut self) -> PR<&'a Tok> {
        self.p += 1;
        let prop = self.peek(0);
        if prop.t != TT::Id {
            return Err(self.syn("Expected identifier"));
        }
        self.p += 1;
        Ok(prop)
    }

    fn call_stmt(&mut self, line: usize) -> PR<St> {
        self.p += 1;
        let o = self.ident()?;
        if !Self::is_op(self.peek(0), ".") {
            return Err(Self::no_such_sub(&o.v, line));
        }
        let prop = self.property()?;
        let args = if Self::is_op(self.peek(0), "(") {
            self.arg_list()?
        } else {
            Vec::new()
        };
        Ok(St::Invoke(Self::member_ref(o, args, line, prop)))
    }

    /// Assignment, property assignment or method call.
    fn simple_stmt(&mut self, t: &'a Tok) -> PR<St> {
        let line = t.line;
        if is_reserved(&t.k) || is_const(&t.k) {
            return Err(self.syn(&format!("Unexpected '{}'", t.v)));
        }
        self.p += 1;
        if Self::is_op(self.peek(0), ".") {
            let prop = self.property()?;
            if Self::is_op(self.peek(0), "=") {
                self.p += 1;
                let e = self.expr()?;
                let m = Self::member_ref(t, Vec::new(), line, prop);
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
            return Ok(St::Invoke(Self::member_ref(t, args, line, prop)));
        }
        if !Self::is_op(self.peek(0), "=") {
            return Err(Self::no_such_sub(&t.v, line));
        }
        self.p += 1;
        if self.consts.contains(&t.k) {
            return Err(vb_syn(&format!("Illegal assignment: '{}'", t.v), t.line));
        }
        Ok(St::Assign {
            name: t.k.clone(),
            display: t.v.clone(),
            e: self.expr()?,
            line,
        })
    }
}

struct Program {
    body: Vec<St>,
    explicit: bool,
    declared: Vec<String>,
}

fn parse(toks: &[Tok]) -> PR<Program> {
    let mut p = Parser {
        toks,
        p: 0,
        stmt_no: 0,
        explicit: false,
        declared: HashMap::new(),
        consts: HashSet::new(),
        loops: Vec::new(),
        depth: Depth::default(),
    };
    let body = p.block(None)?;
    Ok(Program {
        body,
        explicit: p.explicit,
        declared: p.declared.into_keys().collect(),
    })
}

// ---- coercions ----------------------------------------------------------------

/// Round half to even, as VBScript's `CInt`/`CLng` do.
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

/// `CStr`.
fn vb_str(v: &Val) -> String {
    match v {
        Val::Empty => String::new(),
        Val::Bool(true) => "True".into(),
        Val::Bool(false) => "False".into(),
        Val::Num(n) => rt::format_number(*n, 15, 15),
        Val::Str(s) => s.clone(),
    }
}

/// A string as `CDbl` reads it: a decimal literal with optional surrounding whitespace.
fn vb_parse(s: &str) -> Option<f64> {
    rt::parse_decimal(s.trim_matches(|c: char| c.is_ascii_whitespace()))
}

fn mismatch(s: &str, line: usize) -> Fault {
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
        Val::Str(s) => vb_parse(s).ok_or_else(|| mismatch(s, line)),
    }
}

fn vb_bool(v: &Val, line: usize) -> PR<bool> {
    match v {
        Val::Bool(b) => Ok(*b),
        Val::Num(n) => Ok(*n != 0.0),
        Val::Empty => Ok(false),
        Val::Str(s) => {
            let t = s.trim_matches(|c: char| c.is_ascii_whitespace());
            if t.eq_ignore_ascii_case("true") {
                return Ok(true);
            }
            if t.eq_ignore_ascii_case("false") {
                return Ok(false);
            }
            match vb_parse(s) {
                Some(n) => Ok(n != 0.0),
                None => Err(mismatch(s, line)),
            }
        }
    }
}

fn vb_finite(x: f64, line: usize) -> PR<f64> {
    if !x.is_finite() {
        return Err(vb_err(6.0, None, line, None));
    }
    Ok(x)
}

/// `CLng`: banker's rounding into the 32-bit range.
fn vb_lng(v: &Val, line: usize) -> PR<f64> {
    let r = bankers(vb_num(v, line)?);
    if !(-2147483648.0..=2147483647.0).contains(&r) {
        return Err(vb_err(6.0, None, line, None));
    }
    Ok(r)
}

/// Binary comparison: strings compare by character, a numeric and a non-numeric
/// string compare as "string is greater", everything else numerically.
fn vb_compare(a: &Val, b: &Val, line: usize) -> PR<std::cmp::Ordering> {
    let empty = Val::Str(String::new());
    let a = if *a == Val::Empty && matches!(b, Val::Str(_)) {
        &empty
    } else {
        a
    };
    let b = if *b == Val::Empty && matches!(a, Val::Str(_)) {
        &empty
    } else {
        b
    };
    match (a, b) {
        (Val::Str(x), Val::Str(y)) => return Ok(x.cmp(y)),
        (Val::Str(s), _) if vb_parse(s).is_none() => return Ok(std::cmp::Ordering::Greater),
        (_, Val::Str(s)) if vb_parse(s).is_none() => return Ok(std::cmp::Ordering::Less),
        _ => {}
    }
    let x = vb_num(a, line)?;
    let y = vb_num(b, line)?;
    Ok(x.partial_cmp(&y).unwrap_or(std::cmp::Ordering::Equal))
}

/// `%XX` decoding of a form field (UTF-8); `None` for malformed input.
fn url_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let hex = |c: Option<&u8>| (*c? as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            out.push(hex(b.get(i + 1))? * 16 + hex(b.get(i + 2))?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// `Request.Form(key)` on an `application/x-www-form-urlencoded` body.
fn form_field(body: &str, key: &str) -> String {
    let want = key.to_lowercase();
    for pair in body.split('&') {
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (pair, None),
        };
        let k = k.replace('+', " ");
        let name = url_decode(&k).unwrap_or(k);
        if name.to_lowercase() == want {
            let v = v.unwrap_or("").replace('+', " ");
            return url_decode(&v).unwrap_or(v);
        }
    }
    String::new()
}

// ---- built-in functions -----------------------------------------------------------

/// (min args, max args, callable without parentheses)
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
    let bad = |f: &str| vb_err(5.0, Some(f), line, None);
    Ok(match name {
        "len" => Val::Num(if a[0] == Val::Empty {
            0.0
        } else {
            s(0).chars().count() as f64
        }),
        "left" => {
            let k = vb_lng(&a[1], line)?;
            if k < 0.0 {
                return Err(bad("Left"));
            }
            Val::Str(s(0).chars().take(rt::idx(k)).collect())
        }
        "right" => {
            let k = vb_lng(&a[1], line)?;
            if k < 0.0 {
                return Err(bad("Right"));
            }
            let st = s(0);
            let skip = st.chars().count().saturating_sub(rt::idx(k));
            Val::Str(st.chars().skip(skip).collect())
        }
        "mid" => {
            let start = vb_lng(&a[1], line)?;
            if start < 1.0 {
                return Err(bad("Mid"));
            }
            let st = s(0);
            let tail = st.chars().skip(rt::idx(start - 1.0));
            if a.len() < 3 {
                Val::Str(tail.collect())
            } else {
                let len = vb_lng(&a[2], line)?;
                if len < 0.0 {
                    return Err(bad("Mid"));
                }
                Val::Str(tail.take(rt::idx(len)).collect())
            }
        }
        "ucase" => Val::Str(s(0).to_uppercase()),
        "lcase" => Val::Str(s(0).to_lowercase()),
        "trim" => Val::Str(s(0).trim_matches(' ').to_string()),
        "ltrim" => Val::Str(s(0).trim_start_matches(' ').to_string()),
        "rtrim" => Val::Str(s(0).trim_end_matches(' ').to_string()),
        "instr" => {
            let mut start = 1.0;
            let mut text_compare = false;
            let (s1, s2) = if a.len() == 2 {
                (0, 1)
            } else {
                start = vb_lng(&a[0], line)?;
                if a.len() == 4 {
                    text_compare = vb_lng(&a[3], line)? == 1.0;
                }
                (1, 2)
            };
            if start < 1.0 {
                return Err(bad("InStr"));
            }
            let (h, f): (Vec<char>, Vec<char>) = if text_compare {
                (rt::fold(&s(s1)), rt::fold(&s(s2)))
            } else {
                (s(s1).chars().collect(), s(s2).chars().collect())
            };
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
            let text_compare = a.len() > 5 && vb_lng(&a[5], line)? == 1.0;
            if start < 1.0 || count < -1.0 {
                return Err(bad("Replace"));
            }
            let tail: String = s(0).chars().skip(rt::idx(start - 1.0)).collect();
            let max = (count >= 0.0).then(|| rt::idx(count));
            Val::Str(rt::literal_replace(&tail, &s(1), &s(2), max, text_compare))
        }
        "strreverse" => Val::Str(s(0).chars().rev().collect()),
        "cstr" => Val::Str(s(0)),
        "cint" => {
            let r = bankers(vb_num(&a[0], line)?);
            if !(-32768.0..=32767.0).contains(&r) {
                return Err(vb_err(6.0, Some("CInt"), line, None));
            }
            Val::Num(r)
        }
        "clng" => Val::Num(vb_lng(&a[0], line)?),
        "cdbl" => Val::Num(vb_num(&a[0], line)?),
        "isnumeric" => Val::Bool(match &a[0] {
            Val::Str(st) => vb_parse(st).is_some(),
            _ => true,
        }),
        "chr" => {
            let n = vb_lng(&a[0], line)?;
            match char::from_u32(n as u32).filter(|_| (0.0..=255.0).contains(&n)) {
                Some(c) => Val::Str(c.to_string()),
                None => return Err(bad("Chr")),
            }
        }
        "asc" => match s(0).chars().next() {
            None => return Err(bad("Asc")),
            Some(c) => Val::Num(c as u32 as f64),
        },
        "now" => Val::Str(VB_NOW.into()),
        "date" => Val::Str("12/31/1999".into()),
        "time" => Val::Str("11:59:59 PM".into()),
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
    err_desc: String,
    err_source: String,
    resume_next: bool,
    status: Option<String>,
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

    fn clear_err(&mut self) {
        self.err_number = 0.0;
        self.err_desc.clear();
        self.err_source.clear();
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
                return Err(vb_err(450.0, Some(&name), n.line, None));
            }
            Ok(())
        };
        match n.obj.as_str() {
            "request" => match n.prop.as_str() {
                "servervariables" => {
                    let Some(args) = n.args.as_ref().filter(|a| a.len() == 1) else {
                        return Err(vb_err(450.0, Some(&name), n.line, None));
                    };
                    let key = vb_str(&self.ev(&args[0])?).to_uppercase();
                    let r = &self.rt;
                    return Ok(Val::Str(match key.as_str() {
                        "REQUEST_METHOD" => r.verb.clone(),
                        "PATH_INFO" | "URL" | "SCRIPT_NAME" => r.path.clone(),
                        "HTTP_USER_AGENT" => r.ua.clone(),
                        "CONTENT_LENGTH" => r.body_bytes.to_string(),
                        "SERVER_SOFTWARE" => "Microsoft-IIS/5.0".into(),
                        _ => String::new(),
                    }));
                }
                "form" => {
                    let args = match n.args.as_deref() {
                        None | Some([]) => return Ok(Val::Str(self.rt.body.clone())),
                        Some(a) => a,
                    };
                    if args.len() != 1 {
                        return Err(vb_err(450.0, Some(&name), n.line, None));
                    }
                    let key = vb_str(&self.ev(&args[0])?);
                    return Ok(Val::Str(form_field(&self.rt.body, &key)));
                }
                "totalbytes" => {
                    no_args(n)?;
                    return Ok(Val::Num(self.rt.body_bytes as f64));
                }
                _ => {}
            },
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
                        self.status.clone().unwrap_or_else(|| "200 OK".into()),
                    ));
                }
            }
            _ => return Err(vb_err(424.0, Some(&n.obj_name), n.line, None)),
        }
        Err(vb_err(438.0, Some(&name), n.line, None))
    }

    /// Evaluate an expression. The work is split over small functions so that deeply
    /// nested expressions stay cheap on the stack.
    fn ev(&mut self, n: &Ex) -> PR<Val> {
        match n {
            Ex::Chain(first, rest) => self.ev_chain(first, rest),
            _ => {
                self.rt.tick()?;
                self.ev_node(n)
            }
        }
    }

    fn ev_chain(&mut self, first: &Ex, rest: &[(&'static str, Ex, usize)]) -> PR<Val> {
        for _ in rest {
            self.rt.tick()?;
        }
        let mut acc = self.ev(first)?;
        for (op, rhs, line) in rest {
            let b = self.ev(rhs)?;
            acc = binop(op, acc, b, *line)?;
        }
        Ok(acc)
    }

    fn ev_node(&mut self, n: &Ex) -> PR<Val> {
        match n {
            Ex::Lit(v) => Ok(v.clone()),
            Ex::Var {
                name,
                display,
                line,
            } => self.ev_var(name, display, *line),
            Ex::Call {
                name,
                display,
                args,
                line,
            } => self.ev_call(name, display, args, *line),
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
            Ex::Chain(first, rest) => self.ev_chain(first, rest),
        }
    }

    fn ev_var(&mut self, name: &str, display: &str, line: usize) -> PR<Val> {
        if let Some(v) = self.vars.get(name) {
            return Ok(v.clone());
        }
        if fn_arity(name).is_some_and(|f| f.2) {
            return self.call_fn(name, display, &[], line);
        }
        if self.explicit {
            return Err(vb_err(500.0, Some(display), line, None));
        }
        Ok(Val::Empty)
    }

    fn ev_call(&mut self, name: &str, display: &str, args: &[Ex], line: usize) -> PR<Val> {
        if self.vars.contains_key(name) {
            return Err(vb_err(13.0, Some(display), line, None));
        }
        let vals = self.eval_args(args)?;
        self.call_fn(name, display, &vals, line)
    }

    fn eval_args(&mut self, args: &[Ex]) -> PR<Vec<Val>> {
        args.iter().map(|a| self.ev(a)).collect()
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
                    self.clear_err();
                    return Ok(0);
                }
                if s.prop == "raise" {
                    if args.is_empty() || args.len() > 3 {
                        return Err(vb_err(450.0, Some(&name), s.line, None));
                    }
                    let num = vb_lng(&args[0], s.line)?;
                    let source = match args.get(1) {
                        Some(v) => vb_str(v),
                        None => "Middleware.asp".into(),
                    };
                    let description = match args.get(2) {
                        Some(v) => vb_str(v),
                        None => vb_err_desc(num).unwrap_or("Unknown runtime error").into(),
                    };
                    return Err(Fault {
                        code: "E-4710",
                        message: format!("{source} error '{}': {description}", vb_hex(num)),
                        line: Some(s.line),
                        vb: Some(Box::new(VbInfo {
                            number: num,
                            description,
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
                    if !valid_status(&st) {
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
                        self.err_source = "Microsoft VBScript runtime error".into();
                    }
                }
                Ok(0)
            }
            r => r,
        }
    }

    fn check(&mut self, c: &Option<(bool, Ex)>, line: usize) -> PR<bool> {
        let Some((until, cond)) = c else {
            return Ok(true);
        };
        let v = self.ev(cond)?;
        Ok(vb_bool(&v, line)? != *until)
    }

    fn exec_for(
        &mut self,
        (name, display): (&str, &str),
        (from, to, step): (&Ex, &Ex, &Option<Ex>),
        body: &[St],
        line: usize,
    ) -> PR<u8> {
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
            } => self.exec_for((name, display), (from, to, step), body, *line),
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
                        if vb_compare(&v, &tv, *line)?.is_eq() {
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
                self.clear_err();
                Ok(0)
            }
        }
    }
}

/// `Response.Status`: "NNN" or "NNN Reason" (printable ASCII, at most 84 characters),
/// with a status code from 100 to 599.
fn valid_status(st: &str) -> bool {
    let b = st.as_bytes();
    b.len() >= 3
        && (b'1'..=b'5').contains(&b[0])
        && b[1].is_ascii_digit()
        && b[2].is_ascii_digit()
        && (b.len() == 3
            || (b[3] == b' ' && b.len() <= 84 && b[4..].iter().all(|c| (b' '..=b'~').contains(c))))
}

fn binop(op: &str, a: Val, b: Val, line: usize) -> PR<Val> {
    let num = |x: f64| Ok(Val::Num(x));
    let concat = |a: &Val, b: &Val| Ok(Val::Str(rt::cap(vb_str(a) + &vb_str(b))));
    match op {
        "&" => concat(&a, &b),
        "+" => {
            let sa = matches!(a, Val::Str(_));
            let sb = matches!(b, Val::Str(_));
            if (sa || sb) && (sa || a == Val::Empty) && (sb || b == Val::Empty) {
                return concat(&a, &b);
            }
            let x = vb_num(&a, line)?;
            let y = vb_num(&b, line)?;
            num(vb_finite(x + y, line)?)
        }
        "-" | "*" | "^" => {
            let x = vb_num(&a, line)?;
            let y = vb_num(&b, line)?;
            num(vb_finite(
                match op {
                    "-" => x - y,
                    "*" => x * y,
                    _ => x.powf(y),
                },
                line,
            )?)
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
        "=" => Ok(Val::Bool(vb_compare(&a, &b, line)?.is_eq())),
        "<>" => Ok(Val::Bool(vb_compare(&a, &b, line)?.is_ne())),
        "<" => Ok(Val::Bool(vb_compare(&a, &b, line)?.is_lt())),
        ">" => Ok(Val::Bool(vb_compare(&a, &b, line)?.is_gt())),
        "<=" => Ok(Val::Bool(vb_compare(&a, &b, line)?.is_le())),
        ">=" => Ok(Val::Bool(vb_compare(&a, &b, line)?.is_ge())),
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

fn run_vb(src: &str, rt: &mut Rt) -> PR<()> {
    let prog = parse(&tokenize(src)?)?;
    let mut vm = Vm {
        rt,
        vars: prog.declared.into_iter().map(|k| (k, Val::Empty)).collect(),
        explicit: prog.explicit,
        err_number: 0.0,
        err_desc: String::new(),
        err_source: String::new(),
        resume_next: false,
        status: None,
    };
    match vm.run(&prog.body) {
        Ok(_) => {}
        Err(e) if e.code == "E-4710" => {
            vm.rt.flush();
            vm.rt.reject(&e.message, "E-4710");
            return Ok(());
        }
        Err(e) => return Err(e),
    }
    if let Some(st) = vm.status.take() {
        if st.get(..3).and_then(|c| c.parse::<u16>().ok()) >= Some(400) {
            vm.rt.reject(&st, "E-4710");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::middleware_common::{MiddlewareError, MiddlewareOutcome};

    const UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Gecko/20100101 Firefox/128.0";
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
            Ok(o) => panic!("expected failure {code} for {src:?}, got ok {o:?}"),
            Err(e) => {
                assert_eq!(
                    e.code, code,
                    "expected {code} for {src:?}, got {}: {}",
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
    fn sample_passes_for_a_browser() {
        let o = ok(SAMPLE);
        assert_eq!(o.rejected, None);
        assert_eq!(o.rewritten_path, None);
        assert_eq!(hdr(&o, "X-VBScript-Reversed-Verb"), Some("TSOP"));
        assert_eq!(hdr(&o, "X-ASP-Session"), Some("ASPSESSIONID33983"));
        assert_eq!(hdr(&o, "X-ASP-Checksum"), None);
        assert_eq!(hdr(&o, "X-ASP-Swallowed-Error"), Some("Overflow: 'CInt'"));
        assert_eq!(hdr(&o, "X-ASP-Generated"), Some("12/31/1999 11:59:59 PM"));
        assert_eq!(o.trace, vec!["Policy evaluated for POST /api/v1/items"]);
        assert_eq!(o.steps, 102);
        let get = ok_with(
            SAMPLE,
            &MiddlewareRequest {
                verb: "GET",
                body: "",
                ..ctx()
            },
        );
        assert_eq!(hdr(&get, "X-ASP-Cache"), Some("pray"));
        assert_eq!(hdr(&get, "X-ASP-Checksum"), Some("0"));
        assert_eq!(get.steps, 84);
    }

    #[test]
    fn sample_rejects_curl() {
        let req = MiddlewareRequest {
            user_agent: "curl/8.0",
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
        assert_eq!(o.steps, 24);
    }

    #[test]
    fn empty_script_and_request_variables() {
        assert_eq!(ok(""), MiddlewareOutcome::default());
        let o = ok(r#"Response.Write Request.ServerVariables("request_method")
Response.Write vbCrLf & Request.ServerVariables("PATH_INFO") & "|" & Request.ServerVariables("URL")
Response.Write vbCrLf & Request.ServerVariables("HTTP_USER_AGENT")
Response.Write vbCrLf & Request.ServerVariables("CONTENT_LENGTH")
Response.Write vbCrLf & Request.ServerVariables("SERVER_SOFTWARE")
Response.Write vbCrLf & "[" & Request.ServerVariables("NO_SUCH_VAR") & "]"
Response.Write vbCrLf & Request.Form
Response.Write vbCrLf & Request.TotalBytes"#);
        assert_eq!(
            o.trace,
            vec![
                "POST",
                "/api/v1/items|/api/v1/items",
                UA,
                "17",
                "Microsoft-IIS/5.0",
                "[]",
                BODY,
                "17"
            ]
        );
        let req = MiddlewareRequest {
            body: "name=Bill+Gates&x=%41&utf=%C3%A9&bad=%zz&flag",
            ..ctx()
        };
        let form = ok_with(
            r#"Response.Write Request.Form("NAME") & "|" & Request.Form("x") & "|" & Request.Form("utf") & "|" & Request.Form("bad") & "|" & Request.Form("flag") & "|" & Request.Form("none")"#,
            &req,
        );
        assert_eq!(form.trace, vec!["Bill Gates|A|é|%zz||"]);
        // CONTENT_LENGTH and TotalBytes count bytes, Len counts characters.
        let utf = MiddlewareRequest {
            body: "é😀",
            ..ctx()
        };
        let o = ok_with(
            "Response.Write Request.TotalBytes & \" \" & Len(Request.Form)",
            &utf,
        );
        assert_eq!(o.trace, vec!["6 2"]);
    }

    #[test]
    fn built_in_functions() {
        let cases = [
            (r#"Len("abc")"#, "3"),
            ("Len(Empty)", "0"),
            ("Len(12.5)", "4"),
            (r#"Len("é😀")"#, "2"),
            (r#"Left("abcdef", 2)"#, "ab"),
            (r#"Left("ab", 9)"#, "ab"),
            (r#"Left("😀😀x", 2)"#, "😀😀"),
            (r#"Right("abcdef", 2)"#, "ef"),
            (r#"Right("abc", 0)"#, ""),
            (r#"Right("x😀", 1)"#, "😀"),
            (r#"Mid("abcdef", 2, 3)"#, "bcd"),
            (r#"Mid("abcdef", 3)"#, "cdef"),
            (r#"Mid("abc", 9)"#, ""),
            (r#"Mid("a😀b", 2, 1)"#, "😀"),
            (r#"UCase("abcé")"#, "ABCÉ"),
            (r#"LCase("ABCÉ")"#, "abcé"),
            (r#""<" & Trim("  a b  ") & ">""#, "<a b>"),
            (r#""<" & LTrim("  a ") & RTrim(" b  ") & ">""#, "<a  b>"),
            (r#""<" & Trim(vbTab & " a ") & ">""#, "<\t a>"),
            (r#"InStr("hello", "l")"#, "3"),
            (r#"InStr(4, "hello", "l")"#, "4"),
            (r#"InStr("hello", "z")"#, "0"),
            (r#"InStr(9, "hello", "l")"#, "0"),
            (r#"InStr(2, "hello", "")"#, "2"),
            (r#"InStr(1, "HELLO", "l", 1)"#, "3"),
            (r#"InStr(1, "HELLO", "l", 0)"#, "0"),
            (r#"InStr("😀x", "x")"#, "2"),
            (r#"InStr(1, "İx", "x", 1)"#, "2"),
            (r#"Replace("a.b.c", ".", "-")"#, "a-b-c"),
            (r#"Replace("aXbxc", "x", "-", 1, -1, 1)"#, "a-b-c"),
            (r#"Replace("a.b.c", ".", "-", 1, 1)"#, "a-b.c"),
            (r#"Replace("a.b.c", ".", "-", 3)"#, "b-c"),
            (r#"Replace("abc", "", "-")"#, "abc"),
            (r#"Replace("(.*)+", ".*", "!")"#, "(!)+"),
            (r#"StrReverse("abc😀")"#, "😀cba"),
            ("CStr(42)", "42"),
            ("CStr(True)", "True"),
            (r#"CInt("2.5")"#, "2"),
            ("CInt(3.5)", "4"),
            ("CInt(-2.5)", "-2"),
            (r#"CLng("123456")"#, "123456"),
            (r#"CDbl(" 1.5e3 ")"#, "1500"),
            (r#"IsNumeric("12.5")"#, "True"),
            (r#"IsNumeric(" 12 ")"#, "True"),
            (r#"IsNumeric("abc")"#, "False"),
            (r#"IsNumeric("1e999")"#, "False"),
            ("IsNumeric(Empty)", "True"),
            ("Chr(65)", "A"),
            ("Asc(Chr(233))", "233"),
            (r#"Asc("A")"#, "65"),
            (r#"Asc("😀")"#, "128512"),
            ("Now", "12/31/1999 11:59:59 PM"),
            ("Now()", "12/31/1999 11:59:59 PM"),
            ("Date", "12/31/1999"),
            ("Time", "11:59:59 PM"),
        ];
        for (expr, want) in cases {
            assert_eq!(vb_eval(expr), want, "{expr}");
        }
    }

    #[test]
    fn cstr_number_formatting() {
        let cases = [
            ("1 / 3", "0.333333333333333"),
            ("0.1 + 0.2", "0.3"),
            ("10 / 4", "2.5"),
            ("2 ^ 49", "562949953421312"),
            ("2 ^ 50", "1.12589990684262E+15"),
            ("1e15", "1E+15"),
            ("100000000000000000000 * 10", "1E+21"),
            ("-1.5e20", "-1.5E+20"),
            ("0.000001", "0.000001"),
            ("1e-7", "1E-07"),
            ("1.5e-7 * 1", "1.5E-07"),
            ("&HFF", "255"),
            ("&HFFFFFFFF", "-1"),
            ("&H7FFFFFFF&", "2147483647"),
            ("vbObjectError", "-2147221504"),
            ("-0", "0"),
            ("2 ^ 0.5", "1.4142135623731"),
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
            ("-7 \\ 2", "-3"),
            ("7 Mod 3", "1"),
            ("2 ^ 3", "8"),
            ("-2 ^ 2", "-4"),
            ("2 ^ -1", "0.5"),
            ("10 / 4", "2.5"),
            (r#""1" + 2"#, "3"),
            (r#""a" + "b""#, "ab"),
            (r#""a" + Empty"#, "a"),
            (r#""a" & 1"#, "a1"),
            ("True + 1", "0"),
            ("True And False", "False"),
            ("True Or False", "True"),
            ("True Xor True", "False"),
            ("Not False", "True"),
            ("Not 0", "-1"),
            ("6 And 3", "2"),
            ("6 Or 3", "7"),
            ("6 Xor 3", "5"),
            ("3 > 2", "True"),
            ("3 <= 2", "False"),
            ("3 >= 3", "True"),
            (r#""abc" < "abd""#, "True"),
            (r#""B" = "b""#, "False"),
            (r#""10" = 10"#, "True"),
            (r#""x" > 10"#, "True"),
            (r#"10 < "x""#, "True"),
            (r#"Empty = """#, "True"),
            ("Empty = 0", "True"),
            ("1 = 1 Or 1 = 2", "True"),
            ("2 <> 2", "False"),
            ("Empty & \"x\"", "x"),
        ];
        for (expr, want) in cases {
            assert_eq!(vb_eval(expr), want, "{expr}");
        }
        assert_eq!(ok("If \" true \" Then Response.Write 1").trace, vec!["1"]);
        assert!(ok("If \"0\" Then Response.Write 1").trace.is_empty());
    }

    #[test]
    fn limits_script_size_and_lines() {
        let big = fail(&"x".repeat(9000), "E-4701");
        assert!(big.message.contains("9000 bytes") && big.message.contains("8192"));
        // multi-byte characters count as bytes
        fail(&format!("' {}", "é".repeat(4096)), "E-4701");
        ok(&format!("' {}", "é".repeat(4095)));
        let lines = fail(&"\n".repeat(200), "E-4701");
        assert_eq!(lines.line, Some(201));
        ok(&"\n".repeat(199));
        ok(&"\r\n".repeat(199));
    }

    #[test]
    fn limits_step_budget() {
        for src in [
            "Do While True\nLoop",
            "Dim i\nFor i = 1 To 1000000000\nNext",
            "Dim i\nFor i = 1 To 2 Step 0\nNext",
            "On Error Resume Next\nDo\nLoop",
        ] {
            let e = fail(src, "E-4704");
            assert!(e.message.contains("10000"));
            assert!(e.line.is_some());
        }
        // A step per statement, per loop iteration and per expression node or operator.
        assert_eq!(ok("Dim i\nFor i = 1 To 3\nNext").steps, 7);
    }

    #[test]
    fn limits_string_values_capped_at_4096_chars() {
        let o = ok("Dim s, i
s = \"😀\"
For i = 1 To 20
  s = s & s
Next
Response.Write Len(s) & \" \" & Len(Replace(s, \"😀\", \"ab\")) & \" \" & Len(s + s)");
        assert_eq!(o.trace, vec!["4096 4096 4096"]);
        let long = format!("x = \"{}\"\nResponse.Write Len(x)", "y".repeat(5000));
        assert_eq!(ok(&long).trace, vec!["4096"]);
        let body = "é".repeat(5000);
        let req = MiddlewareRequest {
            body: &body,
            ..ctx()
        };
        let o = ok_with(
            "Response.Write Len(Request.Form) & \" \" & Request.TotalBytes",
            &req,
        );
        assert_eq!(o.trace, vec!["4096 10000"]);
    }

    #[test]
    fn limits_headers() {
        fail(r#"Response.AddHeader "Set-Cookie", "x""#, "E-4705");
        fail(r#"Response.AddHeader "X-Bad Name", "x""#, "E-4705");
        fail(r#"Response.AddHeader "X-", "x""#, "E-4705");
        fail(r#"Response.AddHeader "x-lower", "x""#, "E-4705");
        fail(r#"Response.AddHeader "X-é", "x""#, "E-4705");
        fail(
            r#"Response.AddHeader "X-Evil" & vbCrLf & "Set-Cookie: a", "x""#,
            "E-4705",
        );
        ok(&format!(
            r#"Response.AddHeader "X-{}", "x""#,
            "A".repeat(60)
        ));
        fail(
            &format!(r#"Response.AddHeader "X-{}", "x""#, "A".repeat(61)),
            "E-4705",
        );
        let o = ok("Dim i, s
For i = 1 To 300
  s = s & \"v\"
Next
Response.AddHeader \"X-Long\", s
Response.AddHeader \"X-Crlf\", \"a\" & vbCrLf & \"b\" & Chr(7) & \"é😀\"");
        assert_eq!(hdr(&o, "X-Long").map(str::len), Some(256));
        assert_eq!(hdr(&o, "X-Crlf"), Some("a  b???"));
        let many: Vec<String> = (0..16)
            .map(|i| format!("Response.AddHeader \"X-H{i}\", \"v\""))
            .collect();
        assert_eq!(ok(&many.join("\n")).headers.len(), 16);
        let e = fail(
            &format!("{}\nResponse.AddHeader \"X-H16\", \"v\"", many.join("\n")),
            "E-4705",
        );
        assert_eq!(e.line, Some(17));
        assert!(e.message.contains("At most 16"));
    }

    #[test]
    fn error_codes() {
        // E-4702 compile errors, with the line.
        assert!(fail("Dim x\nIf x = 1 Then\n  x = 2\n", "E-4702")
            .message
            .contains("Expected 'End If'"));
        assert_eq!(fail("Dim x\nx = (1 + ", "E-4702").line, Some(2));
        assert_eq!(fail("Dim x\n\nx = \"unterminated", "E-4702").line, Some(3));
        assert_eq!(fail("x = 1\nNext", "E-4702").line, Some(2));
        assert_eq!(fail("Exit For", "E-4702").line, Some(1));
        for src in [
            "x = 1 2",
            "x = 1 @ 2",
            "x = 1abc",
            "x = 1 _ 2",
            "Dim a, a",
            "Const K = 1\nK = 2",
            "Dim a\nOption Explicit",
            "If 1 Then For i = 1 To 2",
            "Do While 1\nLoop While 1",
            "On Error GoTo 1",
            "Select Case 1\nCase Else\nCase 2\nEnd Select",
        ] {
            fail(src, "E-4702");
        }
        // E-4703 Option Explicit.
        let e = fail("Option Explicit\nDim a\na = 1\nb = 2", "E-4703");
        assert_eq!(e.line, Some(4));
        assert_eq!(
            e.message,
            "Microsoft VBScript runtime error '800a01f4': Variable is undefined: 'b'"
        );
        fail("Option Explicit\nResponse.Write zz", "E-4703");
        // E-4706 runtime errors.
        let e = fail("Response.Write CInt(40000)", "E-4706");
        assert_eq!(
            e.message,
            "Microsoft VBScript runtime error '800a0006': Overflow: 'CInt'"
        );
        let e = fail(r#"Response.Write "a" * 2"#, "E-4706");
        assert_eq!(
            e.message,
            "Microsoft VBScript runtime error '800a000d': Type mismatch: '[string: \"a\"]'"
        );
        for src in [
            "Response.Write Chr(300)",
            r#"Response.Write Left("a", -1)"#,
            r#"Response.Write Right("a", -1)"#,
            r#"Response.Write Mid("a", 0)"#,
            r#"Response.Write Mid("a", 1, -1)"#,
            r#"Response.Write InStr(0, "a", "a")"#,
            r#"Response.Write Replace("a", "a", "b", 0)"#,
            r#"Response.Write Asc("")"#,
            "Response.Write 1 / 0",
            "Response.Write 1 \\ 0",
            "Response.Write 1 Mod 0",
            "Response.Write 10 ^ 400",
            "Response.Write 1e308 * 10",
            "Response.Write CLng(3e9)",
            r#"Response.Write Len("a", "b")"#,
            "Response.Write Now(1)",
            "Response.Write 1e999",
            r#"Response.Status = "teapot""#,
            r#"Response.Status = "600 Nope""#,
            r#"If "maybe" Then x = 1"#,
            "Response.Write Request.Form(1, 2)",
            "Response.Write Request.ServerVariables",
            "Response.Write Err.Number(1)",
            "Response.AddHeader \"X-A\"",
            "Err.Raise",
        ] {
            fail(src, "E-4706");
        }
        // E-4707 unknown functions and objects.
        let unk = fail("Response.Write 1\nResponse.Write Foo(1)", "E-4707");
        assert_eq!(unk.line, Some(2));
        for src in [
            "Response.Fly 1",
            "Server.Transfer 1",
            "DoSomething 1, 2",
            "Call Foo",
            "x = Server.MapPath",
            "x = Request.Cookies",
            "Response.Cookies = 1",
        ] {
            fail(src, "E-4707");
        }
        // Calling a variable is a type mismatch.
        fail("Dim x\nx = 1\nResponse.Write x(1)", "E-4706");
        // E-4708 outside the approved subset.
        for src in [
            "Set x = Server.CreateObject(\"ADODB.Connection\")",
            "Dim a(10)",
            "For Each x In y\nNext",
            "Exit Sub",
            "Function F()",
            "While True",
            "Randomize",
        ] {
            fail(src, "E-4708");
        }
        // E-4709 refused rewrites.
        fail("Response.Redirect \"http://evil.example/\"", "E-4709");
        fail("Response.Redirect \"/a b\"", "E-4709");
        fail("Response.Redirect \"/é\"", "E-4709");
        fail(
            &format!("Response.Redirect \"/{}\"", "a".repeat(256)),
            "E-4709",
        );
    }

    #[test]
    fn option_explicit_and_constants() {
        ok("Option Explicit\na = 1\nDim a");
        assert_eq!(
            ok("b = 2\nResponse.Write b & \"[\" & c & \"]\"").trace,
            vec!["2[]"]
        );
        assert_eq!(
            ok("Option Explicit\nConst K = \"k\", N = 2\nResponse.Write K & N").trace,
            vec!["k2"]
        );
    }

    #[test]
    fn prototype_like_names_are_ordinary_variables() {
        let o = ok("Option Explicit
Dim constructor, prototype, hasOwnProperty, toString, valueOf
constructor = \"c\" : prototype = 2 : hasOwnProperty = True : toString = constructor & prototype
Response.Write toString & hasOwnProperty & \"[\" & valueOf & \"]\"");
        assert_eq!(o.trace, vec!["c2True[]"]);
        let e = fail("Option Explicit\nResponse.Write constructor", "E-4703");
        assert!(e.message.contains("Variable is undefined: 'constructor'"));
        // VBScript identifiers cannot start with an underscore.
        fail("__proto__ = 1", "E-4702");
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
Response.AddHeader "Bad Header", "x"
Response.Write "header " & Err.Number & " " & Err.Source & vbCrLf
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
                "header 5 Microsoft VBScript runtime error",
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
Do Until n > 50
  n = n + 5
Loop
s = s & "|" & n
For i = 1 To 100
  If i = 4 Then Exit For
Next i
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
        assert_eq!(
            o.trace,
            vec!["one,two,other,10,7,4,1,YY|3|43|53|4|read|else"]
        );
    }

    #[test]
    fn case_insensitive_comments_rem_and_continuation() {
        let o = ok(r#"<%@ Language=VBScript %>
<%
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
        let w = ok("Response.Write \"a\"\nResponse.Write \"b<br>c<BR />d\"\nResponse.AppendToLog \"log line\"\nResponse.Write \"  e  \" & vbLf & vbLf");
        assert_eq!(w.trace, vec!["ab", "c", "d", "log line", "e"]);
        let st = ok(
            "Response.Status = \"403 Forbidden\"\nResponse.AddHeader \"X-After\", \"still runs\"",
        );
        assert_eq!(st.rejected, Some(("E-4710", "403 Forbidden".into())));
        assert_eq!(hdr(&st, "X-After"), Some("still runs"));
        let o = ok("Response.Status = \"404 Not Found\"\nResponse.Status = \"200 OK\"\nResponse.Write Response.Status");
        assert_eq!(o.rejected, None);
        assert_eq!(o.trace, vec!["200 OK"]);
        assert_eq!(
            ok("Response.Status = \"500\"").rejected,
            Some(("E-4710", "500".into()))
        );
        let red =
            ok("Response.Redirect \"/legacy/v0/items\"\nResponse.AddHeader \"X-Never\", \"x\"");
        assert_eq!(red.rewritten_path.as_deref(), Some("/legacy/v0/items"));
        assert_eq!(hdr(&red, "X-Never"), None);
        let end = ok("Response.Write \"x\"\nResponse.End\nResponse.Write \"y\"");
        assert_eq!(end.trace, vec!["x"]);
        let raise = ok("Response.Write \"before\"\nErr.Raise 5\nResponse.Write \"never\"");
        assert_eq!(
            raise.rejected,
            Some((
                "E-4710",
                "Middleware.asp error '800a0005': Invalid procedure call or argument".into()
            ))
        );
        assert_eq!(raise.trace, vec!["before"]);
        let call = ok(
            "Response.Buffer = True\nResponse.Flush\nResponse.Clear\nCall Response.Write(\"c\")",
        );
        assert_eq!(call.trace, vec!["c"]);
    }

    #[test]
    fn trace_limits() {
        let o = ok("Dim i\nFor i = 1 To 300\n  Response.AppendToLog i\nNext");
        assert_eq!(o.trace.len(), 201);
        assert_eq!(
            o.trace.last().map(String::as_str),
            Some("... trace truncated by the Records Retention Committee")
        );
    }

    fn deep_ok(src: &str) -> MiddlewareOutcome {
        match run(src, &ctx()) {
            Ok(o) => o,
            Err(e) => panic!("expected ok, got {}: {}", e.code, e.message),
        }
    }

    fn too_deep(src: &str) {
        let e = run(src, &ctx()).expect_err("expected the nesting limit");
        assert_eq!(e.code, "E-4702");
        assert!(e.message.contains("64 levels"), "{}", e.message);
    }

    /// The deepest accepted shapes, and one level more, on a 2 MiB thread stack (the
    /// proxy's worker threads use the default 2 MiB).
    #[test]
    fn deepest_shapes_fit_a_2_mib_stack() {
        std::thread::Builder::new()
            .stack_size(2 << 20)
            .spawn(|| {
                // statement (1) + expression (2) + 62 parentheses = 64 levels
                let parens = |n: usize| format!("x = {}1{}", "(".repeat(n), ")".repeat(n));
                deep_ok(&parens(62));
                too_deep(&parens(63));
                let nots = |n: usize| format!("x = {}0\nResponse.Write x", "Not ".repeat(n));
                assert_eq!(deep_ok(&nots(62)).trace, vec!["0"]);
                too_deep(&nots(63));
                let negs = |n: usize| format!("x = {}1\nResponse.Write x", "- ".repeat(n));
                assert_eq!(deep_ok(&negs(62)).trace, vec!["1"]);
                too_deep(&negs(63));
                let pows = |n: usize| format!("x = 2 ^ {}1", "- ".repeat(n));
                deep_ok(&pows(62));
                too_deep(&pows(63));
                let calls = |n: usize| format!("x = {}\"a\"{}", "UCase(".repeat(n), ")".repeat(n));
                deep_ok(&calls(62));
                too_deep(&calls(63));
                // every precedence level in front of each nesting level
                let ladder = |n: usize, open: &str| {
                    format!(
                        "x = {}1{}\nResponse.Write x",
                        format!("1 Or 1 And 1 = 1 & 1 + 1 Mod 1 \\ 1 * {open}").repeat(n),
                        ")".repeat(n)
                    )
                };
                assert_eq!(deep_ok(&ladder(62, "(")).trace, vec!["1"]);
                too_deep(&ladder(63, "("));
                deep_ok(&ladder(62, "CDbl("));
                too_deep(&ladder(63, "CDbl("));
                let ifs = |n: usize| {
                    format!(
                        "{}Response.Write \"deep\"\n{}",
                        "If 1 Then\n".repeat(n),
                        "End If\n".repeat(n)
                    )
                };
                assert_eq!(deep_ok(&ifs(62)).trace, vec!["deep"]);
                too_deep(&ifs(63));
                let inline =
                    |n: usize| format!("{}Response.Write \"deep\"", "If 1 Then ".repeat(n));
                assert_eq!(deep_ok(&inline(62)).trace, vec!["deep"]);
                too_deep(&inline(63));
                let else_chain =
                    |n: usize| format!("{}Response.Write \"e\"", "If 0 Then x = 1 Else ".repeat(n));
                assert_eq!(deep_ok(&else_chain(62)).trace, vec!["e"]);
                too_deep(&else_chain(63));
                let loops = |n: usize| {
                    format!(
                        "{}Response.Write \"l\"\n{}",
                        "For i = 1 To 1\nDo\nSelect Case 1\nCase 1\n".repeat(n),
                        "End Select\nExit Do\nLoop\nNext\n".repeat(n)
                    )
                };
                // three levels per repetition: For, Do, Select
                assert_eq!(deep_ok(&loops(20)).trace, vec!["l"]);
                too_deep(&loops(21));
                let mixed = format!(
                    "{}x = {}{}Len({}1{})\nResponse.Write x\n{}",
                    "If 1 Then\n".repeat(30),
                    "Not ".repeat(10),
                    "-".repeat(10),
                    "(".repeat(10),
                    ")".repeat(10),
                    "End If\n".repeat(30)
                );
                deep_ok(&mixed);
                // Long flat operator chains are iterative, not nested.
                let chain = format!("x = 1{}\nResponse.Write x", "+1".repeat(4000));
                assert_eq!(deep_ok(&chain).trace, vec!["4001"]);
                let pow_chain = format!("x = 2{}\nResponse.Write x", "^1".repeat(3000));
                assert_eq!(deep_ok(&pow_chain).trace, vec!["2"]);
            })
            .expect("spawn")
            .join()
            .expect("a deep shape failed or overflowed the 2 MiB stack");
    }

    /// Deterministic fuzz: mutated samples, token soup and byte soup never panic.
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
            "ElseIf",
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
            "Exit",
            "Call",
            "0",
            "1",
            "-1",
            "1e308",
            "&HFFFF",
            "\"x\"",
            "\"\"",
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
            "Status",
            "Redirect",
            "Request",
            "Form",
            "ServerVariables",
            "Err",
            "Raise",
            "Number",
            "Len",
            "Mid",
            "Left",
            "InStr",
            "Replace",
            "CInt",
            "Chr",
            "Asc",
            "\n",
            " ",
            "_",
            "'",
            "&H",
            "é",
            "😀",
            "\u{130}",
            "<br>",
            "%>",
        ];
        let requests = [
            ctx(),
            MiddlewareRequest {
                verb: "pöst",
                path: "/ä/€/😀",
                user_agent: "Ünïcödé ſ agent\u{a0}",
                body: "SCHEMA-REV:é:😀:%zz&a=%C3",
            },
        ];
        let sample: Vec<char> = SAMPLE.chars().collect();
        for round in 0..1500 {
            let req = &requests[round % 2];
            let n = (rnd() % 40) as usize;
            let mut s = String::new();
            for _ in 0..n {
                s.push_str(words[(rnd() % words.len() as u64) as usize]);
                if rnd() % 3 == 0 {
                    s.push(' ');
                }
            }
            let _ = run(&s, req);
            let bytes: Vec<u8> = (0..(rnd() % 64)).map(|_| rnd() as u8).collect();
            let _ = run(&String::from_utf8_lossy(&bytes), req);
            let mut m = sample.clone();
            for _ in 0..1 + rnd() % 4 {
                let at = (rnd() as usize) % m.len();
                match rnd() % 3 {
                    0 => {
                        m.remove(at);
                    }
                    1 => {
                        let w = words[(rnd() % words.len() as u64) as usize];
                        m.splice(at..at, w.chars());
                    }
                    _ => {
                        let other = (rnd() as usize) % m.len();
                        m.swap(at, other);
                    }
                }
            }
            let _ = run(&m.iter().collect::<String>(), req);
        }
    }
}

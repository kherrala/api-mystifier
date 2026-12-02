//! ABAP (SAP R/3 4.6C subset) request-middleware interpreter.
//!
//! The interpreter is hand-written and sandboxed:
//!
//! - no regular expressions anywhere; `CP`/`NP` wildcards use a linear two-pointer matcher,
//! - script <= 8 KiB (UTF-8 bytes) and <= 200 lines, <= 10,000 evaluation steps (every
//!   statement, loop iteration, expression node and condition node costs one step),
//! - character values are capped at 4096 characters,
//! - one depth counter covers statement blocks and expression/condition nesting and is capped
//!   at 64 levels, so every accepted program also runs on a 2 MiB thread stack,
//! - header names must match `X-[A-Za-z0-9-]{1,60}`, values are reduced to <= 256
//!   printable ASCII characters, at most 16 headers,
//! - script problems never panic: every entry point returns a [`MiddlewareResult`].
//!
//! # Data types and conversions (release 4.6C rules, as far as the subset needs them)
//!
//! - `TYPE i`: 32-bit integer. Assigning a decimal value rounds commercially (half away from
//!   zero); a value outside -2,147,483,648..2,147,483,647 raises `BCD_OVERFLOW`.
//! - `TYPE p LENGTH n DECIMALS d`: packed number of `2n-1` digits, `d` of them decimals.
//!   Assignment rounds commercially to `d` decimals and raises `BCD_OVERFLOW` if the digits
//!   do not fit.
//! - `TYPE c LENGTH n`: fixed-length text, truncated or padded with blanks on assignment
//!   (`OPTIONS` becomes `OPTI` in a `c LENGTH 4`). Trailing blanks are not significant.
//! - `TYPE string`: variable-length text.
//!
//! Arithmetic uses calculation type `i` when every operand is of type `i` and the target is
//! not of type `p` (`/` rounds commercially, `7 / 2 = 4`); otherwise calculation type `p`:
//! exact decimal intermediate results of at most 31 digits with at most 14 decimals (products
//! and quotients are rounded commercially to as many decimals as fit). `**` with a fractional exponent is evaluated in
//! binary floating point (type `f`) and rounded to 14 decimals. `DIV` and `MOD` follow ABAP:
//! the remainder is never negative. Dividing by zero raises `CX_SY_ZERODIVIDE`, except that a
//! zero dividend yields zero.
//!
//! Text to number: optional blanks around, an optional leading sign or a trailing minus
//! (`5-`), digits with an optional decimal point; anything else raises `CONVT_NO_NUMBER`.
//! Number to text: no thousands separators, a trailing minus for negative values (`5-`);
//! packed fields show their declared decimals, intermediate results drop trailing zero
//! decimals. Number to `c`: right-aligned with a trailing sign position; when the digits do
//! not fit, the leftmost position shows `*`.
//!
//! Case-insensitive operations (`CS`, `CP`, `TRANSLATE`) map each character to exactly one
//! character, as a fixed-length text field requires.

use std::cmp::Ordering;
use std::collections::HashMap;

use crate::middleware_common::{
    MiddlewareError, MiddlewareOutcome, MiddlewareRequest, MiddlewareResult,
};

/// The sample policy served by `GET /cgi-bin/middleware.abap`.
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

/// Limits of the ABAP runtime.
pub mod limits {
    pub const SCRIPT_BYTES: usize = 8192;
    pub const LINES: usize = 200;
    pub const STEPS: u32 = 10000;
    /// Characters per text value.
    pub const VALUE: usize = 4096;
    pub const HEADERS: usize = 16;
    pub const HEADER_VALUE: usize = 256;
    pub const REWRITE_PATH: usize = 256;
    pub const REJECTION: usize = 512;
    pub const TRACE_ENTRIES: usize = 200;
    pub const TRACE_CHARS: usize = 65536;
    /// Statement blocks plus expression and condition nesting.
    pub const NESTING: usize = 64;
}
use self::limits as lim;

/// Run an ABAP middleware report against a request.
pub fn run(script: &str, req: &MiddlewareRequest) -> MiddlewareResult {
    let mut rt = Rt::new(req);
    execute(script, &mut rt)?;
    Ok(MiddlewareOutcome {
        headers: rt.headers,
        trace: rt.trace,
        rejected: rt.rejected,
        rewritten_path: rt.rewritten,
        steps: rt.steps,
    })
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
// Text helpers
// ============================================================================

/// Printable ASCII only (tabs and line breaks become blanks), at most `max` characters.
fn printable(s: &str, max: usize) -> String {
    s.chars()
        .take(max)
        .map(|c| match c {
            '\t' | '\n' | '\r' => ' ',
            ' '..='~' => c,
            _ => '?',
        })
        .collect()
}
/// A short, printable excerpt for error messages.
fn clip(s: &str) -> String {
    printable(s, 60)
}
fn cap_str(mut s: String) -> String {
    if let Some((b, _)) = s.char_indices().nth(lim::VALUE) {
        s.truncate(b);
    }
    s
}
fn char_len(s: &str) -> usize {
    s.chars().count()
}
/// One-to-one case mapping (a character whose mapping is not a single character stays).
fn fold(c: char, upper: bool) -> char {
    if c.is_ascii() {
        return if upper {
            c.to_ascii_uppercase()
        } else {
            c.to_ascii_lowercase()
        };
    }
    fn single(mut it: impl Iterator<Item = char>, c: char) -> char {
        match (it.next(), it.next()) {
            (Some(m), None) => m,
            _ => c,
        }
    }
    if upper {
        single(c.to_uppercase(), c)
    } else {
        single(c.to_lowercase(), c)
    }
}
/// Compares two type c fields as if the shorter were padded with blanks.
fn cmp_padded(x: &str, y: &str) -> Ordering {
    let n = char_len(x).max(char_len(y));
    let pad = |s: &str| {
        s.chars()
            .chain(std::iter::repeat(' '))
            .take(n)
            .collect::<Vec<_>>()
    };
    pad(x).cmp(&pad(y))
}

/// Literal (never regex) search-and-replace of the first or of all occurrences.
fn literal_replace(s: &str, find: &str, rep: &str, all: bool) -> (String, usize) {
    let mut out = String::new();
    let mut i = 0;
    let mut n = 0;
    while let Some(j) = s[i..].find(find) {
        out.push_str(&s[i..i + j]);
        out.push_str(rep);
        i += j + find.len();
        n += 1;
        // more than 4 bytes per allowed character: the cap will cut here anyway
        if !all || out.len() > 4 * lim::VALUE {
            break;
        }
    }
    out.push_str(&s[i..]);
    (cap_str(out), n)
}

// ============================================================================
// Runtime state
// ============================================================================

struct Rt {
    verb: String,
    path: String,
    ua: String,
    body: String,
    steps: u32,
    line: Option<usize>,
    headers: Vec<(String, String)>,
    trace: Vec<String>,
    rejected: Option<(&'static str, String)>,
    rewritten: Option<String>,
    trace_chars: usize,
    truncated: bool,
}

impl Rt {
    fn new(req: &MiddlewareRequest) -> Self {
        Rt {
            verb: cap_str(req.verb.to_string()),
            path: cap_str(req.path.to_string()),
            ua: cap_str(req.user_agent.to_string()),
            body: cap_str(req.body.to_string()),
            steps: 0,
            line: None,
            headers: Vec::new(),
            trace: Vec::new(),
            rejected: None,
            rewritten: None,
            trace_chars: 0,
            truncated: false,
        }
    }
    fn log(&mut self, text: &str) {
        if self.truncated {
            return;
        }
        let s = cap_str(text.to_string());
        let n = char_len(&s);
        if self.trace.len() >= lim::TRACE_ENTRIES || self.trace_chars + n > lim::TRACE_CHARS {
            self.truncated = true;
            self.trace
                .push("... trace truncated by the Records Retention Committee".into());
            return;
        }
        self.trace_chars += n;
        self.trace.push(s);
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
    fn add_header(&mut self, name: &str, value: &str) -> R<()> {
        let ok = name.len() >= 3
            && name.len() <= 62
            && name.starts_with("X-")
            && name[2..]
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-');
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
            .push((name.to_string(), printable(value, lim::HEADER_VALUE)));
        Ok(())
    }
    fn rewrite(&mut self, p: &str) -> R<()> {
        let ok = p.starts_with('/')
            && p.len() <= lim::REWRITE_PATH
            && p[1..].bytes().all(|c| (0x21..=0x7e).contains(&c));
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
        self.rewritten = Some(p.to_string());
        Ok(())
    }
    fn reject(&mut self, message: &str, code: &'static str) {
        let p = printable(message, lim::REJECTION);
        let msg = if p.is_empty() { "Rejected".into() } else { p };
        self.rejected = Some((code, msg));
    }
}

fn execute(script: &str, rt: &mut Rt) -> R<()> {
    let src = script.replace("\r\n", "\n").replace('\r', "\n");
    if src.len() > lim::SCRIPT_BYTES {
        return Err(lerr(
            "E-4701",
            format!(
                "Script is {} bytes; the mainframe partition holds {}.",
                src.len(),
                lim::SCRIPT_BYTES
            ),
            None,
        ));
    }
    let lines = src.bytes().filter(|&c| c == b'\n').count() + 1;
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
    run_abap(&src, rt)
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
    /// Source text (for `End` the words "end of statement").
    v: String,
    /// Lower-cased identifier / function name, or the operator text.
    k: String,
    /// Value of a numeric literal (at most 31 digits).
    num: i128,
    line: usize,
}

impl Tok {
    fn new(t: TT, v: String, k: String, line: usize) -> Self {
        Tok {
            t,
            v,
            k,
            num: 0,
            line,
        }
    }
    fn is_op(&self, op: &str) -> bool {
        self.t == TT::Op && self.k == op
    }
}

fn id_start(c: Option<char>) -> bool {
    matches!(c, Some(c) if c.is_ascii_alphabetic() || c == '_')
}
fn id_char(c: Option<char>) -> bool {
    matches!(c, Some(c) if c.is_ascii_alphanumeric() || c == '_')
}

fn tokenize(src: &str) -> R<Vec<Tok>> {
    let mut toks = Vec::new();
    for (n, text) in src.split('\n').enumerate() {
        let line = n + 1;
        if text.trim_start_matches([' ', '\t']).starts_with('*') {
            continue;
        }
        let s: Vec<char> = text.chars().collect();
        let at = |k: usize| s.get(k).copied();
        let mut i = 0;
        while i < s.len() {
            let c = s[i];
            if c == ' ' || c == '\t' {
                i += 1;
                continue;
            }
            if c == '"' {
                break;
            }
            if c == '\'' || c == '`' {
                let mut j = i + 1;
                let mut out = String::new();
                loop {
                    if j >= s.len() {
                        return Err(syn(
                            format!(
                                "Literal {c}...{c} is not closed (literals may not span lines)."
                            ),
                            line,
                        ));
                    }
                    if s[j] == c {
                        if at(j + 1) == Some(c) {
                            out.push(c);
                            j += 2;
                            continue;
                        }
                        break;
                    }
                    out.push(s[j]);
                    j += 1;
                }
                let t = if c == '\'' { TT::CStr } else { TT::SStr };
                toks.push(Tok::new(t, cap_str(out), String::new(), line));
                i = j + 1;
                continue;
            }
            if c == '|' {
                return Err(lerr(
                    "E-4708",
                    "String templates |...| arrive with release 7.02; this kernel runs 4.6C."
                        .into(),
                    Some(line),
                ));
            }
            if c.is_ascii_digit() {
                let mut j = i;
                while j < s.len() && s[j].is_ascii_digit() {
                    j += 1;
                }
                if j - i > 31 {
                    return Err(syn("Numeric literal longer than 31 digits.".into(), line));
                }
                if id_start(at(j)) {
                    let bad: String = s[i..=j].iter().collect();
                    return Err(syn(
                        format!("\"{}\" is not a valid literal.", clip(&bad)),
                        line,
                    ));
                }
                let digits: String = s[i..j].iter().collect();
                let mut t = Tok::new(TT::Num, digits, String::new(), line);
                t.num = t.v.parse().unwrap_or(0);
                toks.push(t);
                i = j;
                continue;
            }
            if id_start(Some(c)) {
                let mut j = i + 1;
                while id_char(at(j)) {
                    j += 1;
                }
                loop {
                    if at(j) == Some('-') && id_char(at(j + 1)) {
                        j += 1;
                    } else if matches!((at(j), at(j + 1)), (Some('-' | '='), Some('>')))
                        && id_start(at(j + 2))
                    {
                        j += 2;
                    } else {
                        break;
                    }
                    while id_char(at(j)) {
                        j += 1;
                    }
                }
                let v: String = s[i..j].iter().collect();
                let k = v.to_ascii_lowercase();
                if at(j) == Some('(') {
                    toks.push(Tok::new(TT::Fn, v, k, line));
                    i = j + 1;
                } else {
                    toks.push(Tok::new(TT::Id, v, k, line));
                    i = j;
                }
                continue;
            }
            let two: String = s[i..(i + 2).min(s.len())].iter().collect();
            if ["**", "<>", "<=", ">="].contains(&two.as_str()) {
                toks.push(Tok::new(TT::Op, two.clone(), two, line));
                i += 2;
                continue;
            }
            if c == '.' {
                toks.push(Tok::new(TT::Dot, ".".into(), String::new(), line));
                i += 1;
                continue;
            }
            if "=<>+-*/(),:".contains(c) {
                toks.push(Tok::new(TT::Op, c.to_string(), c.to_string(), line));
                i += 1;
                continue;
            }
            return Err(syn(
                format!("Invalid character '{}'.", clip(&c.to_string())),
                line,
            ));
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

/// Splits the token stream at periods and expands chained statements (`WRITE: a, b.`).
fn statements(toks: Vec<Tok>) -> R<Vec<RawStmt>> {
    let mut stmts = Vec::new();
    let mut cur: Vec<Tok> = Vec::new();
    for t in toks {
        if t.t == TT::Dot {
            if !cur.is_empty() {
                expand_chain(std::mem::take(&mut cur), &mut stmts)?;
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

fn expand_chain(ts: Vec<Tok>, stmts: &mut Vec<RawStmt>) -> R<()> {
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
    let mut part: Vec<Tok> = Vec::new();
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
}

// ============================================================================
// Packed numbers
// ============================================================================

/// Digits of a packed intermediate result (16-byte BCD).
const P_DIGITS: u32 = 31;
/// Decimals of a packed intermediate result (the largest DECIMALS of type p).
const P_DECIMALS: u32 = 14;

/// A decimal number `m * 10^-s`.
#[derive(Debug, Clone, Copy)]
struct Dec {
    m: i128,
    s: u32,
}

fn pow10(n: u32) -> i128 {
    10i128.pow(n)
}
/// `n / d` rounded half away from zero (`d != 0`).
fn div_round(n: i128, d: i128) -> i128 {
    let (q, r) = (n / d, n % d);
    if r.unsigned_abs() >= d.unsigned_abs() - r.unsigned_abs() {
        if (n < 0) != (d < 0) {
            q - 1
        } else {
            q + 1
        }
    } else {
        q
    }
}
fn digit_count(n: u128) -> u32 {
    if n == 0 {
        0
    } else {
        n.ilog10() + 1
    }
}

impl Dec {
    fn int(m: i128) -> Self {
        Dec { m, s: 0 }
    }
    /// Commercial rounding to at most `s` decimals.
    fn round(self, s: u32) -> Dec {
        if self.s <= s {
            self
        } else {
            Dec {
                m: div_round(self.m, pow10(self.s - s)),
                s,
            }
        }
    }
    /// Exactly `s` decimals (`None` when the mantissa overflows).
    fn with_scale(self, s: u32) -> Option<Dec> {
        if s <= self.s {
            Some(self.round(s))
        } else {
            Some(Dec {
                m: self.m.checked_mul(pow10(s - self.s))?,
                s,
            })
        }
    }
    /// Fits a value into a packed intermediate result: at most 14 decimals, and fewer when
    /// the integer digits need the room; `None` when even the integer part does not fit.
    fn fit(self) -> Option<Dec> {
        let mut d = self.round(P_DECIMALS);
        while digit_count(d.m.unsigned_abs()) > P_DIGITS && d.s > 0 {
            d = d.round(d.s - 1);
        }
        (digit_count(d.m.unsigned_abs()) <= P_DIGITS).then_some(d)
    }
    fn is_zero(self) -> bool {
        self.m == 0
    }
    fn is_neg(self) -> bool {
        self.m < 0
    }
    fn cmp(self, o: Dec) -> Ordering {
        // integer parts first, then the fractions aligned to 14 decimals (both fit in i128)
        let split = |d: Dec| {
            let p = pow10(d.s);
            (d.m / p, (d.m % p) * pow10(P_DECIMALS.saturating_sub(d.s)))
        };
        split(self.round(P_DECIMALS)).cmp(&split(o.round(P_DECIMALS)))
    }
    /// Absolute value as text; `fixed` keeps every decimal, otherwise trailing zero
    /// decimals are dropped.
    fn abs_text(self, fixed: bool) -> String {
        let digits = self.m.unsigned_abs().to_string();
        if self.s == 0 {
            return digits;
        }
        let s = self.s as usize;
        let digits = format!("{digits:0>width$}", width = s + 1);
        let (ip, fp) = digits.split_at(digits.len() - s);
        let fp = if fixed { fp } else { fp.trim_end_matches('0') };
        if fp.is_empty() {
            ip.to_string()
        } else {
            format!("{ip}.{fp}")
        }
    }
    fn to_f64(self) -> f64 {
        format!("{}e-{}", self.m, self.s).parse().unwrap_or(0.0)
    }
    fn from_f64(x: f64) -> Option<Dec> {
        if !x.is_finite() {
            return None;
        }
        parse_decimal(&format!("{x:.14}")).ok()
    }
}

enum NumErr {
    NotNumber,
    Overflow,
}

/// Parses `[+|-]digits[.digits]` or `digits[.digits]-` (blanks around are ignored).
fn parse_decimal(text: &str) -> Result<Dec, NumErr> {
    let s = text.trim_matches(' ');
    if s.is_empty() {
        return Ok(Dec::int(0));
    }
    let (body, trailing_minus) = match s.strip_suffix('-') {
        Some(b) => (b, true),
        None => (s, false),
    };
    let (body, leading_minus) = match body.strip_prefix('-') {
        Some(b) => (b, true),
        None => (body.strip_prefix('+').unwrap_or(body), false),
    };
    let (ip, fp) = body.split_once('.').unwrap_or((body, ""));
    let all_digits = |t: &str| !t.is_empty() && t.bytes().all(|c| c.is_ascii_digit());
    if !all_digits(ip) || (body.contains('.') && !all_digits(fp)) {
        return Err(NumErr::NotNumber);
    }
    let ip = ip.trim_start_matches('0');
    let int_digits = ip.len() as u32;
    if int_digits > P_DIGITS {
        return Err(NumErr::Overflow);
    }
    // keep the decimals that can fit, plus one to round on
    let keep = fp
        .len()
        .min((P_DECIMALS.min(P_DIGITS - int_digits) + 1) as usize);
    let m: i128 = format!("0{ip}{}", &fp[..keep])
        .parse()
        .map_err(|_| NumErr::Overflow)?;
    let neg = trailing_minus != leading_minus;
    let d = Dec {
        m: if neg { -m } else { m },
        s: keep as u32,
    };
    d.fit().ok_or(NumErr::Overflow)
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
    /// Type i (always within the 32-bit range when stored).
    I(i64),
    /// Type p; `true` when the decimals are those of a declared field.
    P(Dec, bool),
    C(String),
    S(String),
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
    /// A left-associative chain `((first op1 e1) op2 e2) ...`; each link costs one step.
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
    /// n operands cost n-1 steps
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
    match t.t {
        TT::Op => match t.k.as_str() {
            "=" => Some(CmpOp::Eq),
            "<>" => Some(CmpOp::Ne),
            "<" => Some(CmpOp::Lt),
            ">" => Some(CmpOp::Gt),
            "<=" => Some(CmpOp::Le),
            ">=" => Some(CmpOp::Ge),
            _ => None,
        },
        TT::Id => Some(match t.k.as_str() {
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
        }),
        _ => None,
    }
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
        let end = Tok::new(TT::End, "end of statement".into(), String::new(), line);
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
    /// The single nesting counter: statements inside blocks, expressions and conditions.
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
        if self.depth >= lim::NESTING {
            return Err(syn(
                format!(
                    "Nesting deeper than {} levels exceeds the stack segment.",
                    lim::NESTING
                ),
                line,
            ));
        }
        self.depth += 1;
        let r = f(self);
        self.depth -= 1;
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
                return Ok(Expr::Lit(if t.num > i32::MAX as i128 {
                    Val::P(Dec::int(t.num), true)
                } else {
                    Val::I(t.num as i64)
                }));
            }
            TT::CStr => return Ok(Expr::Lit(c_literal(t.v))),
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
        Ok(match items.len() {
            1 => items.remove(0),
            _ => Cond::Or(items),
        })
    }
    fn and_c(&mut self, c: &mut Cur) -> R<Cond> {
        let mut items = vec![self.not_c(c)?];
        while c.is_kw("and") {
            c.next();
            items.push(self.not_c(c)?);
        }
        Ok(match items.len() {
            1 => items.remove(0),
            _ => Cond::And(items),
        })
    }
    fn not_c(&mut self, c: &mut Cur) -> R<Cond> {
        if c.is_kw("not") {
            let t = c.next();
            return self.nest(t.line, |p| Ok(Cond::Not(Box::new(p.not_c(c)?))));
        }
        self.rel_c(c)
    }
    /// Whether the parenthesis at the cursor encloses a condition (not an arithmetic term).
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
    fn int_lit(c: &mut Cur, what: &str) -> R<i128> {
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
            TT::Num => {
                let n = if neg { -t.num } else { t.num };
                return Ok(Some(Val::P(Dec::int(n), true)));
            }
            TT::CStr if !neg => return Ok(Some(c_literal(t.v))),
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
        let mut len: Option<i128> = None;
        let mut dec: Option<i128> = None;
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
                let l = len.unwrap_or(1);
                if !(1..=lim::VALUE as i128).contains(&l) {
                    return Err(syn(
                        format!("Length of type C must be between 1 and {}.", lim::VALUE),
                        line,
                    ));
                }
                (Ty::C, l as usize, 0)
            }
            "p" => {
                let l = len.unwrap_or(8);
                let d = dec.unwrap_or(0);
                if !(1..=16).contains(&l) {
                    return Err(syn(
                        "Length of type P must be between 1 and 16 bytes.".into(),
                        line,
                    ));
                }
                if d > P_DECIMALS as i128 || d > 2 * l - 1 {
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
            let slot = match (n.t, n.k.as_str()) {
                (TT::Id, "name") => &mut name,
                (TT::Id, "value") => &mut value,
                _ => {
                    return Err(syn(
                        format!(
                            "Formal parameter \"{}\" does not exist.",
                            clip(&n.v).to_ascii_uppercase()
                        ),
                        n.line,
                    ))
                }
            };
            if slot.is_some() {
                return Err(syn(
                    format!(
                        "Formal parameter \"{}\" was supplied twice.",
                        n.k.to_ascii_uppercase()
                    ),
                    n.line,
                ));
            }
            c.expect_op("=")?;
            *slot = Some(self.arith(c)?);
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
                Ok(St::Raise(cls.v.to_ascii_uppercase()))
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

/// A text literal `'...'` is of type c; the empty literal `''` is one blank.
fn c_literal(v: String) -> Val {
    Val::C(if v.is_empty() { " ".into() } else { v })
}

// ============================================================================
// Values and conversions
// ============================================================================

fn with_sign(abs: String, neg: bool) -> String {
    if neg {
        abs + "-"
    } else {
        abs
    }
}
/// Number to text without padding (`WRITE`, `CONCATENATE`, type string, ...).
fn chars(val: &Val) -> String {
    match val {
        Val::C(v) => v.trim_end_matches(' ').to_string(),
        Val::S(v) => v.clone(),
        Val::I(n) => with_sign(n.unsigned_abs().to_string(), *n < 0),
        Val::P(d, fixed) => with_sign(d.abs_text(*fixed), d.is_neg()),
    }
}
/// Text content including the trailing blanks of a type c value.
fn raw(val: &Val) -> String {
    match val {
        Val::C(v) | Val::S(v) => v.clone(),
        _ => chars(val),
    }
}
fn to_dec(val: &Val, line: usize) -> R<Dec> {
    let v = match val {
        Val::I(n) => return Ok(Dec::int(*n as i128)),
        Val::P(d, _) => return Ok(*d),
        Val::C(v) | Val::S(v) => v,
    };
    parse_decimal(v).map_err(|e| match e {
        NumErr::NotNumber => lerr(
            "E-4706",
            format!(
                "Runtime error CONVT_NO_NUMBER (CX_SY_CONVERSION_NO_NUMBER): unable to interpret \"{}\" as a number.",
                clip(v)
            ),
            Some(line),
        ),
        NumErr::Overflow => lerr(
            "E-4706",
            format!(
                "Runtime error CONVT_OVERFLOW (CX_SY_CONVERSION_OVERFLOW): \"{}\" does not fit a 31-digit packed number.",
                clip(v)
            ),
            Some(line),
        ),
    })
}
fn overflow(line: usize) -> MiddlewareError {
    lerr(
        "E-4706",
        "Runtime error BCD_OVERFLOW (CX_SY_ARITHMETIC_OVERFLOW): overflow during an arithmetic operation.".into(),
        Some(line),
    )
}
fn zero_divide(int_calc: bool, line: usize) -> MiddlewareError {
    let dump = if int_calc {
        "COMPUTE_INT_ZERODIVIDE"
    } else {
        "BCD_ZERODIVIDE"
    };
    lerr(
        "E-4706",
        format!("Runtime error {dump} (CX_SY_ZERODIVIDE): division by zero."),
        Some(line),
    )
}
fn in_i32(n: i128) -> bool {
    (i32::MIN as i128..=i32::MAX as i128).contains(&n)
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
            let s: String = match val {
                Val::C(v) | Val::S(v) => v.clone(),
                Val::I(_) | Val::P(..) => {
                    let (abs, neg) = match val {
                        Val::I(n) => (n.unsigned_abs().to_string(), *n < 0),
                        Val::P(d, fixed) => (d.abs_text(*fixed), d.is_neg()),
                        _ => (String::new(), false),
                    };
                    // right-aligned, with a sign position that a positive value may give up
                    let mut s: Vec<char> = abs.chars().collect();
                    s.push(if neg { '-' } else { ' ' });
                    if s.len() > len && !neg {
                        s.pop();
                    }
                    if s.len() > len {
                        let cut = s.len() - len + 1;
                        s.splice(..cut, ['*']);
                    }
                    format!("{:>len$}", s.into_iter().collect::<String>())
                }
            };
            let mut v: String = s.chars().take(len).collect();
            let n = char_len(&v);
            v.extend(std::iter::repeat_n(' ', len - n));
            Ok(Val::C(v))
        }
        Ty::I => {
            let d = to_dec(val, line)?.round(0);
            if !in_i32(d.m) {
                return Err(overflow(line));
            }
            Ok(Val::I(d.m as i64))
        }
        Ty::P => {
            let d = to_dec(val, line)?.round(dec);
            let d = d.with_scale(dec).ok_or_else(|| overflow(line))?;
            if digit_count(d.m.unsigned_abs()) > 2 * len as u32 - 1 {
                return Err(overflow(line));
            }
            Ok(Val::P(d, true))
        }
    }
}
fn initial(ty: Ty, len: usize, dec: u32) -> Val {
    match ty {
        Ty::C => Val::C(" ".repeat(len)),
        Ty::Str => Val::S(String::new()),
        Ty::I => Val::I(0),
        Ty::P => Val::P(Dec { m: 0, s: dec }, true),
    }
}

/// Calculation type i: both operands are 32-bit integers.
fn calc_i(op: BinOp, x: i64, y: i64, line: usize) -> R<Val> {
    let r = match op {
        BinOp::Add => x + y,
        BinOp::Sub => x - y,
        BinOp::Mul => x * y,
        BinOp::Div | BinOp::IDiv | BinOp::Mod if y == 0 => {
            if x != 0 {
                return Err(zero_divide(true, line));
            }
            0
        }
        BinOp::Div => div_round(x as i128, y as i128) as i64,
        BinOp::IDiv => (x - x.rem_euclid(y.abs())) / y,
        BinOp::Mod => x.rem_euclid(y.abs()),
        BinOp::Pow => return Err(overflow(line)),
    };
    if !in_i32(r as i128) {
        return Err(overflow(line));
    }
    Ok(Val::I(r))
}

/// Calculation type p: exact decimal arithmetic on 31-digit intermediate results.
fn calc_p(op: BinOp, x: Dec, y: Dec, line: usize) -> R<Dec> {
    let ovf = || overflow(line);
    if op == BinOp::Pow {
        return pow_p(x, y, line);
    }
    if op == BinOp::Mul {
        return mul_p(x, y).ok_or_else(ovf);
    }
    let s = x.s.max(y.s);
    let a = x.with_scale(s).ok_or_else(ovf)?.m;
    let b = y.with_scale(s).ok_or_else(ovf)?.m;
    let r = match op {
        BinOp::Add => a.checked_add(b).map(|m| Dec { m, s }),
        BinOp::Sub => a.checked_sub(b).map(|m| Dec { m, s }),
        _ if b == 0 => {
            if a != 0 {
                return Err(zero_divide(false, line));
            }
            Some(Dec::int(0))
        }
        BinOp::Div => div_p(a, b),
        BinOp::Mod => Some(Dec {
            m: a.rem_euclid(b.abs()),
            s,
        }),
        _ => Some(Dec::int((a - a.rem_euclid(b.abs())) / b)),
    };
    r.and_then(Dec::fit).ok_or_else(ovf)
}
fn mul_p(x: Dec, y: Dec) -> Option<Dec> {
    let s = x.s + y.s;
    if let Some(m) = x.m.checked_mul(y.m) {
        return Dec { m, s }.fit();
    }
    // the exact product needs more than 128 bits: round it from its decimal digits
    let digits = wide_product(x.m.unsigned_abs(), y.m.unsigned_abs());
    let digits = format!("{digits:0>width$}", width = s as usize + 1);
    let (ip, fp) = digits.split_at(digits.len() - s as usize);
    let d = parse_decimal(&format!("{ip}.{fp}")).ok()?;
    Some(if x.is_neg() != y.is_neg() {
        Dec { m: -d.m, s: d.s }
    } else {
        d
    })
}
/// Decimal digits of `a * b` (schoolbook multiplication on base-10^13 limbs).
fn wide_product(a: u128, b: u128) -> String {
    const BASE: u128 = 10_000_000_000_000;
    let limbs = |mut n: u128| {
        let mut v = Vec::new();
        while n > 0 {
            v.push(n % BASE);
            n /= BASE;
        }
        v
    };
    let (a, b) = (limbs(a), limbs(b));
    let mut r = vec![0u128; a.len() + b.len() + 1];
    for (i, x) in a.iter().enumerate() {
        for (j, y) in b.iter().enumerate() {
            r[i + j] += x * y;
        }
    }
    for k in 0..r.len() - 1 {
        r[k + 1] += r[k] / BASE;
        r[k] %= BASE;
    }
    while r.len() > 1 && r.last() == Some(&0) {
        r.pop();
    }
    let mut out = r.last().map(|d| d.to_string()).unwrap_or_default();
    for d in r.iter().rev().skip(1) {
        out.push_str(&format!("{d:013}"));
    }
    out
}
/// `a / b` for two values of the same scale, by long division with as many decimals as a
/// packed intermediate result can hold, rounded commercially.
fn div_p(a: i128, b: i128) -> Option<Dec> {
    let neg = (a < 0) != (b < 0);
    let (a, b) = (a.unsigned_abs(), b.unsigned_abs());
    let (mut q, mut r) = (a / b, a % b);
    let int_digits = digit_count(q);
    if int_digits > P_DIGITS {
        return None;
    }
    let s = P_DECIMALS.min(P_DIGITS - int_digits);
    for _ in 0..s {
        r = r.checked_mul(10)?;
        q = q * 10 + r / b;
        r %= b;
    }
    if r >= b - r {
        q += 1;
    }
    let m = q as i128;
    Some(Dec {
        m: if neg { -m } else { m },
        s,
    })
}
fn pow_p(x: Dec, y: Dec, line: usize) -> R<Dec> {
    let ovf = || overflow(line);
    let unit = pow10(y.s);
    if y.m % unit == 0 {
        // integral exponent: exact repeated squaring
        let n = y.m / unit;
        if n < 0 && x.is_zero() {
            return Err(zero_divide(false, line));
        }
        let mut e = n.unsigned_abs();
        let (mut acc, mut base) = (Dec::int(1), x);
        while e > 0 {
            if e & 1 == 1 {
                acc = mul_p(acc, base).ok_or_else(ovf)?;
            }
            e >>= 1;
            if e > 0 {
                base = mul_p(base, base).ok_or_else(ovf)?;
            }
        }
        if n < 0 {
            return calc_p(BinOp::Div, Dec::int(1), acc, line);
        }
        return Ok(acc);
    }
    // fractional exponent: type f
    if x.is_zero() && y.is_neg() {
        return Err(zero_divide(false, line));
    }
    let r = x.to_f64().powf(y.to_f64());
    if r.is_nan() {
        return Err(lerr(
            "E-4706",
            "Runtime error COMPUTE_POW_DOMAIN (CX_SY_ARG_OUT_OF_DOMAIN): a negative base needs an integral exponent.".into(),
            Some(line),
        ));
    }
    Dec::from_f64(r).ok_or_else(ovf)
}

// ---- CP wildcard matcher ------------------------------------------------------

#[derive(Debug, Clone, Copy)]
enum Cp {
    /// character, compared exactly (after `#`) or case-insensitively
    Lit(char, bool),
    Star,
    One,
}

fn cp_compile(p: &str) -> Vec<Cp> {
    let mut out: Vec<Cp> = Vec::new();
    let mut it = p.chars().peekable();
    while let Some(ch) = it.next() {
        match ch {
            '#' if it.peek().is_some() => out.push(Cp::Lit(it.next().unwrap_or('#'), true)),
            '*' => {
                if !matches!(out.last(), Some(Cp::Star)) {
                    out.push(Cp::Star);
                }
            }
            '+' => out.push(Cp::One),
            _ => out.push(Cp::Lit(fold(ch, false), false)),
        }
    }
    out
}

/// Linear-memory, O(n*m) worst-case wildcard matcher (no regex, no exponential backtracking).
fn cp_match(s: &[char], pat: &[Cp], rt: &mut Rt) -> R<bool> {
    let (mut i, mut j) = (0usize, 0usize);
    let mut star_j: Option<usize> = None;
    let mut star_i = 0usize;
    let mut work: u64 = 0;
    let eq = |c: char, tok: &Cp| match tok {
        Cp::One => true,
        Cp::Lit(ch, true) => c == *ch,
        Cp::Lit(low, false) => fold(c, false) == *low,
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

fn char_set(b: &str) -> Vec<char> {
    let mut out: Vec<char> = b.chars().collect();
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
    /// The assignment target is of type p, so arithmetic uses calculation type p.
    force_p: bool,
    /// The WRITE line being assembled.
    cur: Option<String>,
}

fn run_abap(src: &str, rt: &mut Rt) -> R<()> {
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
        let text = match name {
            "request-method" => rt.verb.clone(),
            "request-path" => rt.path.clone(),
            "request-agent" => rt.ua.clone(),
            "request-body" => rt.body.clone(),
            "sy-datum" => "19991231".into(),
            "sy-uzeit" => "235959".into(),
            "sy-uname" => "DDIC".into(),
            "sy-sysid" => "MYS".into(),
            "sy-mandt" => "800".into(),
            "space" => " ".into(),
            _ => String::new(),
        };
        let val = match ty {
            Ty::I => Val::I(0),
            Ty::C => Val::C(format!("{text:<len$}")),
            _ => Val::S(text),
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
        self.vars
            .get(name)
            .map(|v| v.val.clone())
            .unwrap_or(Val::S(String::new()))
    }
    fn var_meta(&self, name: &str) -> (Ty, usize, u32) {
        self.vars
            .get(name)
            .map(|v| (v.ty, v.len, v.dec))
            .unwrap_or((Ty::Str, 0, 0))
    }
    fn raw_val(&self, name: &str) -> String {
        self.vars.get(name).map(|v| raw(&v.val)).unwrap_or_default()
    }
    fn set_var(&mut self, name: &str, val: &Val, line: usize) -> R<()> {
        let (ty, len, dec) = self.var_meta(name);
        let nv = convert(ty, len, dec, val, line)?;
        let rewrite = (name == "request-path").then(|| chars(&nv));
        if let Some(v) = self.vars.get_mut(name) {
            v.val = nv;
        }
        if let Some(p) = rewrite {
            self.rt.rewrite(&p)?;
        }
        Ok(())
    }
    fn set_sy(&mut self, name: &str, n: i64) {
        if let Some(v) = self.vars.get_mut(name) {
            v.val = Val::I(n);
        }
    }

    fn ev(&mut self, n: &Expr) -> R<Val> {
        if let Expr::Chain(first, rest) = n {
            for _ in 0..rest.len() {
                self.rt.tick()?;
            }
            let mut acc = self.ev(first)?;
            for (op, b, line) in rest {
                let bv = self.ev(b)?;
                acc = self.arith(*op, &acc, &bv, *line)?;
            }
            return Ok(acc);
        }
        self.rt.tick()?;
        Ok(match n {
            Expr::Lit(v) => v.clone(),
            Expr::Var(name) => self.get(name),
            Expr::Strlen(a) => {
                let v = self.ev(a)?;
                Val::I(char_len(&chars(&v)) as i64)
            }
            Expr::Neg(a, line) => match self.ev(a)? {
                Val::I(x) => Val::I(-x),
                Val::P(d, fixed) => Val::P(Dec { m: -d.m, s: d.s }, fixed),
                v => {
                    let d = to_dec(&v, *line)?;
                    Val::P(Dec { m: -d.m, s: d.s }, false)
                }
            },
            Expr::Chain(..) => Val::S(String::new()),
        })
    }

    fn arith(&mut self, op: BinOp, a: &Val, b: &Val, line: usize) -> R<Val> {
        if let (Val::I(x), Val::I(y)) = (a, b) {
            if !self.force_p && op != BinOp::Pow {
                return calc_i(op, *x, *y, line);
            }
        }
        let x = to_dec(a, line)?;
        let y = to_dec(b, line)?;
        Ok(Val::P(calc_p(op, x, y, line)?, false))
    }

    fn cmp_vals(&self, a: &Val, b: &Val, line: usize) -> R<Ordering> {
        let numeric = |v: &Val| matches!(v, Val::I(_) | Val::P(..));
        if numeric(a) || numeric(b) {
            return Ok(to_dec(a, line)?.cmp(to_dec(b, line)?));
        }
        Ok(if let (Val::C(x), Val::C(y)) = (a, b) {
            cmp_padded(x, y)
        } else {
            chars(a).cmp(&chars(b))
        })
    }

    fn test(&mut self, n: &Cond) -> R<bool> {
        if let Cond::Or(items) | Cond::And(items) = n {
            let is_or = matches!(n, Cond::Or(_));
            for _ in 1..items.len() {
                self.rt.tick()?;
            }
            for it in items {
                if self.test(it)? == is_or {
                    return Ok(is_or);
                }
            }
            return Ok(!is_or);
        }
        self.rt.tick()?;
        match n {
            Cond::Not(a) => Ok(!self.test(a)?),
            Cond::Initial(e, neg) => {
                let r = match &self.ev(e)? {
                    Val::C(s) => s.trim_matches(' ').is_empty(),
                    Val::S(s) => s.is_empty(),
                    Val::I(x) => *x == 0,
                    Val::P(d, _) => d.is_zero(),
                };
                Ok(r != *neg)
            }
            Cond::Cmp(op, a, b, line) => {
                let av = self.ev(a)?;
                let bv = self.ev(b)?;
                self.compare(*op, &av, &bv, *line)
            }
            Cond::Or(_) | Cond::And(_) => Ok(false),
        }
    }

    fn compare(&mut self, op: CmpOp, a: &Val, b: &Val, line: usize) -> R<bool> {
        Ok(match op {
            CmpOp::Eq => self.cmp_vals(a, b, line)?.is_eq(),
            CmpOp::Ne => self.cmp_vals(a, b, line)?.is_ne(),
            CmpOp::Lt => self.cmp_vals(a, b, line)?.is_lt(),
            CmpOp::Gt => self.cmp_vals(a, b, line)?.is_gt(),
            CmpOp::Le => self.cmp_vals(a, b, line)?.is_le(),
            CmpOp::Ge => self.cmp_vals(a, b, line)?.is_ge(),
            CmpOp::Co | CmpOp::Cn | CmpOp::Ca | CmpOp::Na => {
                let s: Vec<char> = raw(a).chars().collect();
                let set = char_set(&raw(b));
                let contains_only = matches!(op, CmpOp::Co | CmpOp::Cn);
                // CO/CN: first character outside the set; CA/NA: first character inside it
                let k = s
                    .iter()
                    .position(|c| set.binary_search(c).is_ok() != contains_only)
                    .unwrap_or(s.len());
                self.set_sy("sy-fdpos", k as i64);
                match op {
                    CmpOp::Co => k == s.len(),
                    CmpOp::Cn => k < s.len(),
                    CmpOp::Ca => k < s.len(),
                    _ => k == s.len(),
                }
            }
            CmpOp::Cs | CmpOp::Ns => {
                let s: Vec<char> = chars(a).chars().map(|c| fold(c, false)).collect();
                let f: Vec<char> = chars(b).chars().map(|c| fold(c, false)).collect();
                let idx = if f.is_empty() {
                    Some(0)
                } else {
                    s.windows(f.len()).position(|w| w == f.as_slice())
                };
                self.set_sy("sy-fdpos", idx.unwrap_or(s.len()) as i64);
                idx.is_some() == (op == CmpOp::Cs)
            }
            CmpOp::Cp | CmpOp::Np => {
                let pat = cp_compile(&chars(b));
                let s: Vec<char> = chars(a).chars().collect();
                cp_match(&s, &pat, self.rt)? == (op == CmpOp::Cp)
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
        match else_body {
            Some(b) => self.run(b),
            None => Ok(Flow::Normal),
        }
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
                if self.cmp_vals(&v, &ev, line)?.is_eq() {
                    return self.run(body);
                }
            }
        }
        match others {
            Some(b) => self.run(b),
            None => Ok(Flow::Normal),
        }
    }

    #[inline(never)]
    fn exec_do(&mut self, times: &Option<Expr>, body: &[Stmt], line: usize) -> R<Flow> {
        let n = match times {
            Some(t) => {
                let v = self.ev(t)?;
                Some(to_dec(&v, line)?.round(0).m)
            }
            None => None,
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

    fn do_loop(&mut self, n: Option<i128>, body: &[Stmt]) -> R<Flow> {
        let mut k: i64 = 1;
        while n.is_none_or(|n| k as i128 <= n) {
            self.rt.tick()?;
            self.set_sy("sy-index", k);
            match self.run(body)? {
                Flow::Exit => break,
                Flow::Halt => return Ok(Flow::Halt),
                Flow::Normal | Flow::Check => {}
            }
            k += 1;
        }
        Ok(Flow::Normal)
    }

    #[inline(never)]
    fn exec_simple(&mut self, s: &Stmt, line: usize) -> R<Flow> {
        match &s.k {
            St::If { .. } | St::Case { .. } | St::Do { .. } | St::Nop => {}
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
                let sepv = match sep {
                    Some(se) => raw(&self.ev(se)?),
                    None => String::new(),
                };
                let out = ps.join(&sepv);
                let mut rc = 0;
                if char_len(&out) > lim::VALUE {
                    rc = 4;
                }
                let out = cap_str(out);
                let (ty, len, _) = self.var_meta(target);
                if ty == Ty::C && char_len(&out) > len {
                    rc = 4;
                }
                self.set_var(target, &Val::S(out), line)?;
                self.set_sy("sy-subrc", rc);
            }
            St::Condense(target, no_gaps) => {
                let src = self.raw_val(target);
                let words = src.split(' ').filter(|w| !w.is_empty());
                let out = words
                    .collect::<Vec<_>>()
                    .join(if *no_gaps { "" } else { " " });
                self.set_var(target, &Val::S(out), line)?;
            }
            St::Translate(target, up) => {
                let v: String = self.raw_val(target).chars().map(|c| fold(c, *up)).collect();
                self.set_var(target, &Val::S(v), line)?;
            }
            St::Replace {
                all,
                pat,
                rep,
                target,
            } => {
                let p = chars(&self.ev(pat)?);
                let r = chars(&self.ev(rep)?);
                if p.is_empty() {
                    return Err(lerr(
                        "E-4706",
                        "Runtime error REPLACE_INFINITE_LOOP (CX_SY_REPLACE_INFINITE_LOOP): the search pattern is empty."
                            .into(),
                        Some(line),
                    ));
                }
                let (out, n) = literal_replace(&self.raw_val(target), &p, &r, *all);
                let mut rc = if n > 0 { 0 } else { 4 };
                let (ty, len, _) = self.var_meta(target);
                if ty == Ty::C && char_len(out.trim_end_matches(' ')) > len {
                    rc = 2;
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
                    Some(e) => chars(&self.ev(e)?),
                    None => String::new(),
                };
                match self.cur.take() {
                    Some(c) if !*nl => {
                        self.cur = Some(if c.is_empty() {
                            text
                        } else {
                            cap_str(format!("{c} {text}"))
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
                let text = chars(&self.ev(e)?);
                let t = chars(&self.ev(ty)?).trim_matches(' ').to_uppercase();
                self.flush_write();
                match t.as_str() {
                    "E" | "A" | "X" => {
                        self.rt.reject(&text, "E-4720");
                        return Ok(Flow::Halt);
                    }
                    "I" | "S" | "W" => self.rt.log(&format!("{t}: {text}")),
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
                self.rt.reject(&msg, "E-4720");
                return Ok(Flow::Halt);
            }
            St::Header(name, value) => {
                let n = chars(&self.ev(name)?);
                let v = chars(&self.ev(value)?);
                self.rt.add_header(&n, &v)?;
                self.set_sy("sy-subrc", 0);
            }
        }
        Ok(Flow::Normal)
    }
}

#[cfg(test)]
mod tests;

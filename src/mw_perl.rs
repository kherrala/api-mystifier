//! Perl & PECL request-middleware interpreter (E-4601..E-4605).
//!
//! Request middleware written in a strict Perl 5.005 subset, executed "inside PHP" via the
//! PECL perl extension. No user-supplied regular expressions are ever compiled: `s///` and
//! `tr///` are literal-only, so scripts cannot trigger catastrophic backtracking.
//!
//! Error codes:
//! - `E-4601` syntax / limits / unsupported statement,
//! - `E-4602` `use strict` violation (undeclared variable),
//! - `E-4603` non-literal `s///` / `tr///`,
//! - `E-4604` PECL extension problems,
//! - `E-4605` `die` — a policy rejection (reported as [`MiddlewareOutcome::rejected`]).
//!
//! Values follow Perl's scalar rules as far as the subset needs them:
//! - lengths, offsets and limits count characters;
//! - numbers are doubles and print like Perl's `"%.15g"` (`3`, `0.1`, `1e+20`; overflowing
//!   literals print as `inf`);
//! - a string used as a number contributes its leading number (`"12abc"` is 12, `"abc"` is 0,
//!   leading whitespace is skipped, `inf`/`nan` are recognised like C's `atof`);
//! - `%ENV` keys other than VERB, PATH, UA and BODY are undef, i.e. the empty string;
//! - `\s` is Perl 5.005's `[ \t\n\r\f]`, `\w` is `[A-Za-z0-9_]`.
//!
//! The subset has no arithmetic operators, so no division (by zero) can occur.

use std::collections::HashMap;

use crate::middleware_common::{
    MiddlewareError, MiddlewareOutcome, MiddlewareRequest, MiddlewareResult,
};

/// The sample policy served by `GET /cgi-bin/middleware.pl`.
pub const SAMPLE: &str = r#"#!/usr/bin/perl -w
# Enterprise request policy, executed in PHP 4.4.9 via PECL perl 1.0.1
use strict;
use PECL::perl;
use PECL::apcu;
my $verb = uc($ENV{VERB});
my $ua = lc($ENV{UA});
my $path = $ENV{PATH};
$path =~ s/api/ESB-99/g;
$path =~ tr/a-z/A-Z/;
header('X-Perl-Rewritten-Path' => $path);
header('X-Perl-Reversed-Verb' => reverse($verb));
header('X-Perl-Body-Length' => length($ENV{BODY}));
print STDERR "Policy evaluated for $verb $path";
die "REST tooling detected" if index($ua, 'postman') >= 0;
1;"#;

/// Approved PECL extensions and their versions.
pub const PECL_EXTENSIONS: &[(&str, &str)] = &[
    ("perl", "1.0.1"),
    ("apcu", "5.1.0-1999"),
    ("xdebug", "2.0.0-beta"),
    ("mailparse", "2.1.6"),
];

/// Limits, in characters / statements.
pub mod limits {
    pub const SCRIPT: usize = 4096;
    pub const STATEMENTS: usize = 64;
    pub const VALUE: usize = 4096;
    pub const BODY: usize = 8192;
    pub const HEADERS: usize = 16;
    pub const HEADER_VALUE: usize = 512;
}
use self::limits as lim;

/// Run a Perl middleware script. `die` becomes `rejected = Some(("E-4605", msg))`.
pub fn run(script: &str, req: &MiddlewareRequest) -> MiddlewareResult {
    run_with_extensions(script, req).0
}

/// Like [`run`], also returning the loaded PECL extensions (`pecl/<name>-<version>`), which
/// are reported on success only (empty on `die` and on faults).
pub fn run_with_extensions(
    script: &str,
    req: &MiddlewareRequest,
) -> (MiddlewareResult, Vec<String>) {
    let mut trace = Vec::new();
    let mut steps = 0u32;
    match run_inner(script, req, &mut trace, &mut steps) {
        Ok(Outcome::Done(headers, extensions)) => (
            Ok(MiddlewareOutcome {
                headers,
                trace,
                rejected: None,
                rewritten_path: None,
                steps,
            }),
            extensions,
        ),
        Ok(Outcome::Died(msg)) => (
            Ok(MiddlewareOutcome {
                headers: Vec::new(),
                trace,
                rejected: Some(("E-4605", msg)),
                rewritten_path: None,
                steps,
            }),
            Vec::new(),
        ),
        Err(e) => (Err(e), Vec::new()),
    }
}

type R<T> = Result<T, MiddlewareError>;

fn perr(code: &'static str, message: String, line: Option<usize>) -> MiddlewareError {
    MiddlewareError {
        code,
        message,
        line,
    }
}
/// An error reported against a script line (`line N: ...`).
fn at_line(code: &'static str, line: usize, msg: &str) -> MiddlewareError {
    perr(code, format!("line {line}: {msg}"), Some(line))
}

// ---- scalars --------------------------------------------------------------------

#[derive(Debug, Clone)]
enum PV {
    N(f64),
    S(String),
}

/// Perl 5.005 `\s`.
fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0C')
}
/// Perl `\w` (no locale).
fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}
fn cap(mut s: String) -> String {
    if let Some((b, _)) = s.char_indices().nth(lim::VALUE) {
        s.truncate(b);
    }
    s
}

/// A number as Perl prints it: `"%.15g"`.
fn fmt_num(x: f64) -> String {
    if x.is_nan() {
        return "nan".into();
    }
    if x.is_infinite() {
        return if x > 0.0 { "inf" } else { "-inf" }.into();
    }
    if x == 0.0 {
        return "0".into();
    }
    fn trim_fraction(s: &str) -> &str {
        if s.contains('.') {
            s.trim_end_matches('0').trim_end_matches('.')
        } else {
            s
        }
    }
    let sci = format!("{x:.14e}");
    let (mant, exp) = sci.split_once('e').unwrap_or((sci.as_str(), "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    if (-4..15).contains(&exp) {
        trim_fraction(&format!("{x:.prec$}", prec = (14 - exp) as usize)).to_string()
    } else {
        let sign = if exp < 0 { '-' } else { '+' };
        format!("{}e{sign}{:02}", trim_fraction(mant), exp.abs())
    }
}

/// The numeric value of a string: its leading number, like C's `atof`.
fn str_num(s: &str) -> f64 {
    let t = s.trim_start_matches(is_space);
    let b = t.as_bytes();
    let mut i = 0;
    if matches!(b.first(), Some(b'+' | b'-')) {
        i = 1;
    }
    let digits_from = |mut k: usize| {
        while k < b.len() && b[k].is_ascii_digit() {
            k += 1;
        }
        k
    };
    let int_end = digits_from(i);
    let mut end = int_end;
    let mut mantissa = int_end > i;
    if b.get(end) == Some(&b'.') {
        let frac_end = digits_from(end + 1);
        if mantissa || frac_end > end + 1 {
            mantissa = true;
            end = frac_end;
        }
    }
    if !mantissa {
        let word = t[i..].to_ascii_lowercase();
        let neg = b.first() == Some(&b'-');
        let v = if word.starts_with("inf") {
            f64::INFINITY
        } else if word.starts_with("nan") {
            f64::NAN
        } else {
            return 0.0;
        };
        return if neg { -v } else { v };
    }
    if matches!(b.get(end), Some(b'e' | b'E')) {
        let mut k = end + 1;
        if matches!(b.get(k), Some(b'+' | b'-')) {
            k += 1;
        }
        let exp_end = digits_from(k);
        if exp_end > k {
            end = exp_end;
        }
    }
    t[..end].parse().unwrap_or(0.0)
}

fn pv_str(v: &PV) -> String {
    match v {
        PV::N(n) => fmt_num(*n),
        PV::S(s) => s.clone(),
    }
}
fn pv_num(v: &PV) -> f64 {
    match v {
        PV::N(n) => *n,
        PV::S(s) => str_num(s),
    }
}
/// Perl's `int()` of a scalar, clamped into `isize`.
fn pv_int(v: &PV) -> isize {
    let n = pv_num(v);
    if n.is_nan() {
        0
    } else {
        n.trunc().clamp(isize::MIN as f64, isize::MAX as f64) as isize
    }
}

struct Env {
    verb: String,
    path: String,
    ua: String,
    body: String,
}

impl Env {
    /// `$ENV{KEY}`: only the four documented keys exist (case-sensitive).
    fn get(&self, key: &str) -> Option<String> {
        match key {
            "VERB" => Some(self.verb.clone()),
            "PATH" => Some(self.path.clone()),
            "UA" => Some(self.ua.clone()),
            "BODY" => Some(self.body.clone()),
            _ => None,
        }
    }
}

fn pecl_version(ext: &str) -> Option<&'static str> {
    PECL_EXTENSIONS
        .iter()
        .find(|(n, _)| *n == ext)
        .map(|(_, v)| *v)
}

// ---- expressions: term ('.' term)* ------------------------------------------

/// Built-in functions with their (minimum, maximum) argument counts.
const FUNCS: [(&str, usize, usize); 7] = [
    ("length", 1, 1),
    ("uc", 1, 1),
    ("lc", 1, 1),
    ("reverse", 0, usize::MAX),
    ("index", 2, 3),
    ("substr", 2, 3),
    ("join", 1, usize::MAX),
];

struct Ep<'a> {
    t: &'a [char],
    i: usize,
    line: usize,
    vars: &'a HashMap<String, PV>,
    env: &'a Env,
}

fn word_end(t: &[char], mut i: usize) -> usize {
    while i < t.len() && is_word(t[i]) {
        i += 1;
    }
    i
}
fn starts_with(t: &[char], at: usize, s: &str) -> bool {
    at <= t.len() && t.len() - at >= s.len() && t[at..].iter().zip(s.chars()).all(|(a, b)| *a == b)
}

enum Start {
    V(PV),
    F(&'static str),
}

impl Ep<'_> {
    fn ch(&self, k: usize) -> Option<char> {
        self.t.get(k).copied()
    }
    fn ws(&mut self) {
        while self.i < self.t.len() && is_space(self.t[self.i]) {
            self.i += 1;
        }
    }
    fn fail(&self, m: &str) -> MiddlewareError {
        at_line("E-4601", self.line, m)
    }
    fn excerpt(&self, n: usize) -> String {
        self.t[self.i.min(self.t.len())..].iter().take(n).collect()
    }
    fn scalar(&self, name: &[char]) -> R<PV> {
        let name: String = name.iter().collect();
        match self.vars.get(&name) {
            Some(v) => Ok(v.clone()),
            None => Err(undeclared(self.line, &name)),
        }
    }
    /// `$ENV{KEY}` at `i` (the `$`): the value and the index after the `}`.
    /// Unknown keys are an E-4601 fault rather than a silent undef.
    fn env_at(&self, t: &[char], i: usize) -> R<Option<(String, usize)>> {
        if !starts_with(t, i + 1, "ENV{") {
            return Ok(None);
        }
        let ke = word_end(t, i + 5);
        if ke > i + 5 && t.get(ke) == Some(&'}') {
            let key: String = t[i + 5..ke].iter().collect();
            return match self.env.get(&key) {
                Some(v) => Ok(Some((v, ke + 1))),
                None => Err(self.fail(&format!("unknown %ENV key '{key}' (VERB, PATH, UA, BODY)"))),
            };
        }
        Ok(None)
    }
    /// Double-quote interpolation of `$ENV{KEY}` and `$name`.
    fn interpolate(&self, s: &[char]) -> R<String> {
        let mut out = String::with_capacity(s.len());
        let mut i = 0;
        while i < s.len() {
            if s[i] == '$' {
                if let Some((v, next)) = self.env_at(s, i)? {
                    out.push_str(&v);
                    i = next;
                    continue;
                }
                let ne = word_end(s, i + 1);
                if ne > i + 1 {
                    out.push_str(&pv_str(&self.scalar(&s[i + 1..ne])?));
                    i = ne;
                    continue;
                }
            }
            out.push(s[i]);
            i += 1;
        }
        Ok(out)
    }

    /// Parses one term; a function call only has its head consumed (`name(`).
    fn term(&mut self) -> R<Start> {
        self.ws();
        let c = self.ch(self.i);
        if let Some(q @ ('\'' | '"')) = c {
            let dq = q == '"';
            let mut out = Vec::new();
            self.i += 1;
            while self.i < self.t.len() && self.t[self.i] != q {
                if self.t[self.i] == '\\' && self.i + 1 < self.t.len() {
                    let n = self.t[self.i + 1];
                    if dq {
                        out.push(match n {
                            'n' => '\n',
                            't' => '\t',
                            other => other,
                        });
                    } else if n == '\'' || n == '\\' {
                        out.push(n);
                    } else {
                        out.push('\\');
                        out.push(n);
                    }
                    self.i += 2;
                } else {
                    out.push(self.t[self.i]);
                    self.i += 1;
                }
            }
            if self.ch(self.i) != Some(q) {
                return Err(self.fail("unterminated string literal"));
            }
            self.i += 1;
            let v = if dq {
                self.interpolate(&out)?
            } else {
                out.into_iter().collect()
            };
            return Ok(Start::V(PV::S(cap(v))));
        }
        if matches!(c, Some(c) if c.is_ascii_digit() || c == '-') {
            // -?\d+(\.\d+)?
            let digit = |k: usize| matches!(self.ch(k), Some(d) if d.is_ascii_digit());
            let mut j = self.i;
            if self.ch(j) == Some('-') {
                j += 1;
            }
            let ds = j;
            while digit(j) {
                j += 1;
            }
            if j == ds {
                return Err(self.fail("bad number"));
            }
            if self.ch(j) == Some('.') && digit(j + 1) {
                j += 1;
                while digit(j) {
                    j += 1;
                }
            }
            let text: String = self.t[self.i..j].iter().collect();
            self.i = j;
            return Ok(Start::V(PV::N(text.parse().unwrap_or(0.0))));
        }
        if c == Some('$') {
            let i = self.i;
            if let Some((v, next)) = self.env_at(self.t, i)? {
                self.i = next;
                return Ok(Start::V(PV::S(v)));
            }
            let ne = word_end(self.t, i + 1);
            if ne == i + 1 {
                return Err(self.fail("bad scalar"));
            }
            self.i = ne;
            return self.scalar(&self.t[i + 1..ne]).map(Start::V);
        }
        for (name, _, _) in FUNCS {
            if starts_with(self.t, self.i, name) {
                let mut j = self.i + name.len();
                while j < self.t.len() && is_space(self.t[j]) {
                    j += 1;
                }
                if self.ch(j) == Some('(') {
                    self.i = j + 1;
                    return Ok(Start::F(name));
                }
            }
        }
        Err(self.fail(&format!("unexpected '{}'", self.excerpt(12))))
    }

    /// Applies a built-in function once its closing ')' has been consumed.
    fn apply(&self, name: &str, args: &[PV]) -> R<PV> {
        let (min, max) = FUNCS
            .iter()
            .find(|f| f.0 == name)
            .map(|f| (f.1, f.2))
            .unwrap_or((0, usize::MAX));
        if args.len() < min {
            return Err(self.fail(&format!("Not enough arguments for {name}()")));
        }
        if args.len() > max {
            return Err(self.fail(&format!("Too many arguments for {name}()")));
        }
        let a: Vec<String> = args.iter().map(pv_str).collect();
        Ok(match name {
            "length" => PV::N(a[0].chars().count() as f64),
            "uc" => PV::S(cap(a[0].to_uppercase())),
            "lc" => PV::S(cap(a[0].to_lowercase())),
            "reverse" => PV::S(a.concat().chars().rev().collect()),
            "index" => PV::N(index(&a[0], &a[1], args.get(2).map(pv_int))),
            "substr" => PV::S(substr(&a[0], pv_int(&args[1]), args.get(2).map(pv_int))),
            _ => PV::S(cap(a[1..].join(&a[0]))),
        })
    }

    /// `expr := term ('.' term)*`, `term := literal | scalar | func '(' [expr (',' expr)*] ')'`.
    /// Evaluated with an explicit stack, so nesting depth never touches the native stack.
    fn expr(&mut self) -> R<PV> {
        enum Fr {
            /// an expression being concatenated (value so far)
            Expr(Option<PV>),
            /// a function call collecting its arguments
            Call(&'static str, Vec<PV>),
        }
        let mut stack: Vec<Fr> = vec![Fr::Expr(None)];
        let mut have: Option<PV> = None;
        loop {
            let v = match have.take() {
                Some(v) => v,
                None => match self.term()? {
                    Start::V(v) => v,
                    Start::F(name) => {
                        self.ws();
                        if self.ch(self.i) != Some(')') {
                            stack.push(Fr::Call(name, Vec::new()));
                            stack.push(Fr::Expr(None));
                            continue;
                        }
                        self.i += 1;
                        self.apply(name, &[])?
                    }
                },
            };
            // fold the term into the innermost expression
            let Some(Fr::Expr(acc)) = stack.last_mut() else {
                return Err(self.fail("unexpected ''"));
            };
            *acc = Some(match acc.take() {
                None => v,
                Some(a) => PV::S(cap(pv_str(&a) + &pv_str(&v))),
            });
            self.ws();
            if self.ch(self.i) == Some('.') && self.ch(self.i + 1) != Some('.') {
                self.i += 1;
                continue;
            }
            // the expression is complete
            let Some(Fr::Expr(Some(done))) = stack.pop() else {
                return Err(self.fail("unexpected ''"));
            };
            match stack.last_mut() {
                None => return Ok(done),
                Some(Fr::Call(name, args)) => {
                    let name = *name;
                    args.push(done);
                    self.ws();
                    if self.ch(self.i) == Some(',') {
                        self.i += 1;
                        stack.push(Fr::Expr(None));
                        continue;
                    }
                    if self.ch(self.i) != Some(')') {
                        return Err(self.fail(&format!("missing ')' after {name}(")));
                    }
                    self.i += 1;
                    let Some(Fr::Call(_, args)) = stack.pop() else {
                        return Err(self.fail("unexpected ''"));
                    };
                    have = Some(self.apply(name, &args)?);
                }
                Some(Fr::Expr(_)) => return Err(self.fail("unexpected ''")),
            }
        }
    }
}

/// `index STR, SUBSTR, POSITION`: character offset of the first match at or after
/// POSITION, or -1.
fn index(s: &str, needle: &str, pos: Option<isize>) -> f64 {
    let len = s.chars().count();
    let from = pos.unwrap_or(0).clamp(0, len as isize) as usize;
    let start = s
        .char_indices()
        .nth(from)
        .map(|(b, _)| b)
        .unwrap_or(s.len());
    match s[start..].find(needle) {
        Some(b) => (from + s[start..start + b].chars().count()) as f64,
        None => -1.0,
    }
}

/// `substr EXPR, OFFSET, LENGTH`: a negative OFFSET counts from the end, a negative LENGTH
/// leaves that many characters off the end; outside the string the result is undef ("").
fn substr(s: &str, off: isize, len: Option<isize>) -> String {
    let chars: Vec<char> = s.chars().collect();
    let n = chars.len() as isize;
    let start = if off < 0 { n + off } else { off };
    if start < 0 || start > n {
        return String::new();
    }
    let end = match len {
        None => n,
        Some(l) if l < 0 => n + l,
        Some(l) => start.saturating_add(l).min(n),
    };
    if end <= start {
        return String::new();
    }
    chars[start as usize..end as usize].iter().collect()
}

fn undeclared(line: usize, name: &str) -> MiddlewareError {
    at_line(
        "E-4602",
        line,
        &format!("Global symbol \"${name}\" requires explicit package name."),
    )
}

fn parse_expr(text: &str, line: usize, vars: &HashMap<String, PV>, env: &Env) -> R<PV> {
    let t: Vec<char> = text.chars().collect();
    let mut ep = Ep {
        t: &t,
        i: 0,
        line,
        vars,
        env,
    };
    let v = ep.expr()?;
    ep.ws();
    if ep.i != t.len() {
        return Err(ep.fail(&format!("trailing garbage '{}'", ep.excerpt(20))));
    }
    Ok(v)
}

/// Splits at the first `sep` that is not inside a quoted string.
fn split_top_level<'a>(text: &'a str, sep: &str) -> Option<(&'a str, &'a str)> {
    let b = text.as_bytes();
    let mut q: Option<u8> = None;
    let mut i = 0;
    while i + sep.len() <= b.len() {
        let c = b[i];
        if let Some(qq) = q {
            if c == b'\\' {
                i += 1;
            } else if c == qq {
                q = None;
            }
            i += 1;
            continue;
        }
        if c == b'\'' || c == b'"' {
            q = Some(c);
        } else if b[i..].starts_with(sep.as_bytes()) {
            return Some((&text[..i], &text[i + sep.len()..]));
        }
        i += 1;
    }
    None
}

fn eval_cond(text: &str, line: usize, vars: &HashMap<String, PV>, env: &Env) -> R<bool> {
    for op in [" eq ", " ne ", " >= ", " <= ", " == ", " != ", " > ", " < "] {
        let Some((l, r)) = split_top_level(text, op) else {
            continue;
        };
        let a = parse_expr(l.trim_matches(is_space), line, vars, env)?;
        let b = parse_expr(r.trim_matches(is_space), line, vars, env)?;
        return Ok(match op.trim() {
            "eq" => pv_str(&a) == pv_str(&b),
            "ne" => pv_str(&a) != pv_str(&b),
            "==" => pv_num(&a) == pv_num(&b),
            "!=" => pv_num(&a) != pv_num(&b),
            ">" => pv_num(&a) > pv_num(&b),
            "<" => pv_num(&a) < pv_num(&b),
            ">=" => pv_num(&a) >= pv_num(&b),
            _ => pv_num(&a) <= pv_num(&b),
        });
    }
    Err(at_line(
        "E-4601",
        line,
        "condition needs eq, ne, ==, !=, <, >, <= or >=",
    ))
}

// ---- tr/// lists ------------------------------------------------------------------

/// A transliteration list: characters and `a-z` ranges, in order.
struct TrList(Vec<(u32, u32)>);

impl TrList {
    fn parse(set: &str, line: usize) -> R<TrList> {
        let c: Vec<char> = set.chars().collect();
        let mut out = Vec::new();
        let mut i = 0;
        while i < c.len() {
            if i + 2 < c.len() && c[i + 1] == '-' {
                if c[i] > c[i + 2] {
                    return Err(at_line(
                        "E-4603",
                        line,
                        &format!(
                            "Invalid range \"{}-{}\" in transliteration operator.",
                            c[i],
                            c[i + 2]
                        ),
                    ));
                }
                out.push((c[i] as u32, c[i + 2] as u32));
                i += 3;
            } else {
                out.push((c[i] as u32, c[i] as u32));
                i += 1;
            }
        }
        Ok(TrList(out))
    }
    fn len(&self) -> usize {
        self.0.iter().map(|(a, b)| (b - a + 1) as usize).sum()
    }
    /// Position of the first occurrence of `c` in the expanded list.
    fn position(&self, c: char) -> Option<usize> {
        let c = c as u32;
        let mut base = 0;
        for &(a, b) in &self.0 {
            if (a..=b).contains(&c) {
                return Some(base + (c - a) as usize);
            }
            base += (b - a + 1) as usize;
        }
        None
    }
    fn nth(&self, mut k: usize) -> Option<char> {
        for &(a, b) in &self.0 {
            let n = (b - a + 1) as usize;
            if k < n {
                return char::from_u32(a + k as u32);
            }
            k -= n;
        }
        None
    }
}

// ---- statement patterns -------------------------------------------------------

fn skip_ws(t: &str, i: usize) -> usize {
    i + t[i..].len() - t[i..].trim_start_matches(is_space).len()
}
fn word_end_str(t: &str, i: usize) -> usize {
    i + t[i..].bytes().take_while(|&c| is_word(c as char)).count()
}
/// `\s*(.+)$`
fn rest_after_ws(rest: &str) -> Option<&str> {
    let t = rest.trim_start_matches(is_space);
    (!t.is_empty()).then_some(t)
}
/// `$name = EXPR` starting at byte `at` (the `$`).
fn match_assign(st: &str, at: usize) -> Option<(&str, &str)> {
    if st.as_bytes().get(at) != Some(&b'$') {
        return None;
    }
    let ne = word_end_str(st, at + 1);
    if ne == at + 1 {
        return None;
    }
    let j = skip_ws(st, ne);
    if st.as_bytes().get(j) != Some(&b'=') {
        return None;
    }
    Some((&st[at + 1..ne], rest_after_ws(&st[j + 1..])?))
}
/// `$name =~ s/...` or `$name =~ tr/...`: (name, operator, text after the first '/').
fn match_subst(st: &str) -> Option<(&str, &'static str, &str)> {
    if !st.starts_with('$') {
        return None;
    }
    let ne = word_end_str(st, 1);
    if ne == 1 {
        return None;
    }
    let j = skip_ws(st, ne);
    if !st[j..].starts_with("=~") {
        return None;
    }
    let j = skip_ws(st, j + 2);
    let (op, rest_at) = if st[j..].starts_with("s/") {
        ("s", j + 2)
    } else if st[j..].starts_with("tr/") {
        ("tr", j + 3)
    } else {
        return None;
    };
    Some((&st[1..ne], op, &st[rest_at..]))
}
/// `header('X-Name' => EXPR)` with a name of `X-` plus 1..40 of `[A-Za-z0-9-]`.
fn match_header(st: &str) -> Option<(&str, &str)> {
    let inner = st.strip_prefix("header(")?.strip_suffix(')')?;
    let j = skip_ws(inner, 0);
    let name_and_rest = inner[j..].strip_prefix('\'')?;
    let run = name_and_rest
        .bytes()
        .skip(2)
        .take_while(|c| c.is_ascii_alphanumeric() || *c == b'-')
        .count();
    if !name_and_rest.starts_with("X-") || !(1..=40).contains(&run) {
        return None;
    }
    let name = &name_and_rest[..2 + run];
    let rest = name_and_rest[2 + run..].strip_prefix('\'')?;
    let m = skip_ws(rest, 0);
    Some((name, rest_after_ws(rest[m..].strip_prefix("=>")?)?))
}

fn has_meta(v: &str) -> bool {
    v.chars().any(|c| "\\.*+?()[]{}|^$".contains(c))
}

// ---- runner -------------------------------------------------------------------

enum Outcome {
    Done(Vec<(String, String)>, Vec<String>),
    Died(String),
}

fn run_inner(
    script: &str,
    req: &MiddlewareRequest,
    trace: &mut Vec<String>,
    count: &mut u32,
) -> R<Outcome> {
    let chars = script.chars().count();
    if chars > lim::SCRIPT {
        return Err(perr(
            "E-4601",
            format!(
                "Script is {chars} chars; the mainframe allows {}.",
                lim::SCRIPT
            ),
            None,
        ));
    }
    let or_default = |v: &str, d: &str| if v.is_empty() { d } else { v }.to_string();
    let mut body = req.body.to_string();
    if let Some((b, _)) = body.char_indices().nth(lim::BODY) {
        body.truncate(b);
    }
    let env = Env {
        verb: or_default(req.verb, "POST"),
        path: or_default(req.path, "/api/v1/items"),
        ua: req.user_agent.to_string(),
        body,
    };
    let norm = script.replace("\r\n", "\n");
    let lines: Vec<&str> = norm.split('\n').collect();
    let first = lines[0];
    if !first.starts_with("#!/usr/bin/perl") {
        return Err(perr(
            "E-4601",
            format!("Line 1 must be the shebang #!/usr/bin/perl (found '{first}')."),
            None,
        ));
    }
    let mut vars: HashMap<String, PV> = HashMap::new();
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut loaded: Vec<String> = Vec::new();
    let mut strict = false;
    let mut last_stmt = "";

    for (n, raw_line) in lines.iter().enumerate().skip(1) {
        let ln = n + 1;
        let line = raw_line.trim_matches(is_space);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(st) = line.strip_suffix(';') else {
            return Err(at_line("E-4601", ln, "syntax error, missing ';'."));
        };
        *count += 1;
        if *count as usize > lim::STATEMENTS {
            return Err(perr(
                "E-4601",
                format!("More than {} statements.", lim::STATEMENTS),
                Some(ln),
            ));
        }
        let st = st.trim_matches(is_space);
        last_stmt = st;
        if loaded.iter().any(|x| x == "xdebug") {
            trace.push(format!("xdebug: line {ln}: {st}"));
        }
        let need_perl = |loaded: &[String]| -> R<()> {
            if !loaded.iter().any(|x| x == "perl") {
                return Err(at_line(
                    "E-4604",
                    ln,
                    "Perl statement before 'use PECL::perl;' — the PHP host has no Perl interpreter loaded.",
                ));
            }
            Ok(())
        };
        let pe = |text: &str, vars: &HashMap<String, PV>| parse_expr(text, ln, vars, &env);

        if st == "use strict" || st == "use warnings" {
            strict |= st == "use strict";
        } else if let Some(ext) = st
            .strip_prefix("use PECL::")
            .filter(|e| !e.is_empty() && e.chars().all(is_word))
        {
            let ext = ext.to_ascii_lowercase();
            if ext == "yaml" {
                return Err(at_line(
                    "E-4604",
                    ln,
                    "PECL::yaml refused: YAML is not XML.",
                ));
            }
            if pecl_version(&ext).is_none() {
                return Err(at_line(
                    "E-4604",
                    ln,
                    &format!("pecl install {ext} failed: package not on the approved Form 88-B extension list."),
                ));
            }
            if !loaded.contains(&ext) {
                loaded.push(ext);
            }
        } else if st == "1" {
            // module return value
        } else if !strict {
            return Err(at_line(
                "E-4601",
                ln,
                "'use strict;' must come before any statement.",
            ));
        } else if let Some((name, rhs)) = st.strip_prefix("my ").and_then(|_| match_assign(st, 3)) {
            need_perl(&loaded)?;
            let v = pe(rhs, &vars)?;
            vars.insert(name.to_string(), v);
        } else if let Some((name, op, rest)) = match_subst(st) {
            need_perl(&loaded)?;
            let Some(curv) = vars.get(name) else {
                return Err(undeclared(ln, name));
            };
            let parts: Vec<&str> = rest.split('/').collect();
            let [from, to, flags] = parts[..] else {
                return Err(at_line(
                    "E-4603",
                    ln,
                    &format!("{op}/// must be literal with exactly three '/' delimiters."),
                ));
            };
            if has_meta(from) || has_meta(to) {
                return Err(at_line(
                    "E-4603",
                    ln,
                    &format!("regex metacharacters in {op}/{from}/{to}/ (PCRE ticket required)."),
                ));
            }
            let cur = pv_str(curv);
            let newv = if op == "s" {
                if !(flags.is_empty() || flags == "g") {
                    return Err(at_line("E-4603", ln, "only the /g flag is approved."));
                }
                if from.is_empty() {
                    return Err(at_line("E-4603", ln, "empty pattern."));
                }
                let replaced = if flags == "g" {
                    cur.replace(from, to)
                } else {
                    cur.replacen(from, to, 1)
                };
                cap(replaced)
            } else {
                if !flags.is_empty() {
                    return Err(at_line("E-4603", ln, "tr/// flags are not approved."));
                }
                let f = TrList::parse(from, ln)?;
                let t = TrList::parse(to, ln)?;
                let last = t.len().saturating_sub(1);
                cur.chars()
                    .map(|c| match f.position(c) {
                        Some(k) if t.len() > 0 => t.nth(k.min(last)).unwrap_or(c),
                        _ => c,
                    })
                    .collect()
            };
            vars.insert(name.to_string(), PV::S(newv));
        } else if let Some((name, rhs)) = match_assign(st, 0) {
            need_perl(&loaded)?;
            if !vars.contains_key(name) {
                return Err(undeclared(ln, name));
            }
            let v = pe(rhs, &vars)?;
            vars.insert(name.to_string(), v);
        } else if let Some((hname, rhs)) = match_header(st) {
            need_perl(&loaded)?;
            if headers.len() >= lim::HEADERS {
                return Err(at_line("E-4601", ln, "at most 16 headers."));
            }
            let v = pv_str(&pe(rhs, &vars)?);
            // line breaks (runs of CR/LF) fold into one blank
            let mut out = String::with_capacity(v.len());
            let mut in_break = false;
            for c in v.chars() {
                if c == '\n' || c == '\r' {
                    if !in_break {
                        out.push(' ');
                    }
                    in_break = true;
                } else {
                    in_break = false;
                    out.push(c);
                }
            }
            headers.push((
                hname.to_string(),
                out.chars().take(lim::HEADER_VALUE).collect(),
            ));
        } else if let Some(rest) = st.strip_prefix("print STDERR ").filter(|r| !r.is_empty()) {
            need_perl(&loaded)?;
            trace.push(pv_str(&pe(rest, &vars)?));
        } else if let Some(rest) = st.strip_prefix("die ").filter(|r| !r.is_empty()) {
            need_perl(&loaded)?;
            let parts = split_top_level(rest, " if ");
            let msg_expr = parts.map(|p| p.0).unwrap_or(rest);
            let fire = match parts {
                None => true,
                Some((_, c)) => eval_cond(c.trim_matches(is_space), ln, &vars, &env)?,
            };
            if fire {
                let m = pv_str(&pe(msg_expr.trim_matches(is_space), &vars)?);
                return Ok(Outcome::Died(format!("{m} at middleware.pl line {ln}.")));
            }
        } else {
            let head: String = st.chars().take(40).collect();
            return Err(at_line(
                "E-4601",
                ln,
                &format!("unsupported statement '{head}'."),
            ));
        }
    }
    if !strict {
        return Err(perr(
            "E-4601",
            "Script never declared 'use strict;'.".into(),
            None,
        ));
    }
    if !loaded.iter().any(|x| x == "perl") {
        return Err(perr(
            "E-4604",
            "use PECL::perl; missing — pecl install perl.".into(),
            None,
        ));
    }
    if last_stmt != "1" {
        return Err(perr(
            "E-4601",
            "middleware.pl did not return a true value (last statement must be 1;).".into(),
            None,
        ));
    }
    let extensions = loaded
        .iter()
        .map(|x| format!("pecl/{x}-{}", pecl_version(x).unwrap_or_default()))
        .collect();
    if loaded.iter().any(|x| x == "apcu") {
        headers.push(("X-APCu-Cache".into(), "HIT (warm since 1999)".into()));
    }
    if loaded.iter().any(|x| x == "mailparse") {
        headers.push((
            "X-Mailparse".into(),
            "RFC 822 compliant (envelope faxed)".into(),
        ));
    }
    Ok(Outcome::Done(headers, extensions))
}

#[cfg(test)]
mod tests;

//! Perl & PECL request-middleware interpreter (E-4601..E-4605).
//!
//! A faithful Rust port of `runPerlPeclMiddleware` from `netlify/functions/mystifier.mjs`:
//! request middleware written in a strict Perl 5.005 subset, executed "inside PHP" via the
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
//! Strings are UTF-16 code units and numbers IEEE doubles, exactly like the JS reference.

use std::collections::HashMap;

use crate::middleware_common::{
    MiddlewareError, MiddlewareOutcome, MiddlewareRequest, MiddlewareResult,
};
use crate::mw_abap::js::{self, u, U16};

/// The sample policy served by `GET /cgi-bin/middleware.pl` (identical to the JS `PERL_PECL_SAMPLE`).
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

/// Limits (JS `PERL_LIMITS`), in UTF-16 code units / statements.
pub mod limits {
    pub const SCRIPT: usize = 4096;
    pub const STATEMENTS: usize = 64;
    pub const VALUE: usize = 4096;
    pub const BODY: usize = 8192;
}
use self::limits as lim;

/// Run a Perl middleware script. `die` becomes `rejected = Some(("E-4605", msg))`.
pub fn run(script: &str, req: &MiddlewareRequest) -> MiddlewareResult {
    run_with_extensions(script, req).0
}

/// Like [`run`], also returning the loaded PECL extensions (`pecl/<name>-<version>`), which
/// the JS reference reports on success only (empty on `die` and on faults).
pub fn run_with_extensions(
    script: &str,
    req: &MiddlewareRequest,
) -> (MiddlewareResult, Vec<String>) {
    let d = run_detailed(script, req);
    (d.result, d.extensions)
}

#[derive(Debug, Clone)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct Detailed {
    pub result: MiddlewareResult,
    pub extensions: Vec<String>,
    /// The trace the JS reference returns alongside a fault (`None` where it returns none).
    pub error_trace: Option<Vec<String>>,
}

#[derive(Debug)]
struct PErr {
    code: &'static str,
    msg: String,
    line: Option<usize>,
}
type R<T> = Result<T, PErr>;

fn perr(code: &'static str, msg: String, line: Option<usize>) -> PErr {
    PErr { code, msg, line }
}

#[derive(Debug, Clone)]
enum PV {
    N(f64),
    S(U16),
}

fn pv_str(v: &PV) -> U16 {
    match v {
        PV::N(n) => u(&js::num_to_string(*n)),
        PV::S(s) => s.clone(),
    }
}
fn pv_num(v: &PV) -> f64 {
    match v {
        PV::N(n) => *n,
        PV::S(s) => js::string_to_number(s),
    }
}
fn cap(v: U16) -> U16 {
    js::cap(v, lim::VALUE)
}

struct Env {
    verb: U16,
    path: U16,
    ua: U16,
    body: U16,
}

impl Env {
    /// `key in env ? env[key] : fail` — a plain JS object, so `Object.prototype` members
    /// (`constructor`, `toString`, ...) are found too; their string forms are reproduced.
    fn lookup(&self, key: &[u16]) -> Option<U16> {
        let k = js::st(key);
        Some(match k.as_str() {
            "VERB" => self.verb.clone(),
            "PATH" => self.path.clone(),
            "UA" => self.ua.clone(),
            "BODY" => self.body.clone(),
            "constructor" => u("function Object() { [native code] }"),
            "__proto__" => u("[object Object]"),
            "__defineGetter__"
            | "__defineSetter__"
            | "hasOwnProperty"
            | "__lookupGetter__"
            | "__lookupSetter__"
            | "isPrototypeOf"
            | "propertyIsEnumerable"
            | "toString"
            | "valueOf"
            | "toLocaleString" => u(&format!("function {k}() {{ [native code] }}")),
            _ => return None,
        })
    }
}

/// `PECL_EXTENSIONS[ext]` on a plain JS object (lower-cased names reach `Object.prototype`
/// only for `constructor` and `__proto__`).
fn pecl_version(ext: &str) -> Option<String> {
    if let Some((_, v)) = PECL_EXTENSIONS.iter().find(|(n, _)| *n == ext) {
        return Some((*v).to_string());
    }
    match ext {
        "constructor" => Some("function Object() { [native code] }".into()),
        "__proto__" => Some("[object Object]".into()),
        _ => None,
    }
}

// ---- expressions: term ('.' term)* ------------------------------------------

const FUNCS: [&str; 7] = ["length", "uc", "lc", "reverse", "index", "substr", "join"];

struct Ep<'a> {
    t: &'a [u16],
    i: usize,
    line: usize,
    vars: &'a HashMap<U16, PV>,
    env: &'a Env,
}

fn word_end(t: &[u16], mut i: usize) -> usize {
    while i < t.len() && js::is_word(t[i]) {
        i += 1;
    }
    i
}

impl Ep<'_> {
    fn ch(&self, k: usize) -> Option<u16> {
        self.t.get(k).copied()
    }
    fn ws(&mut self) {
        while self.i < self.t.len() && js::is_ws(self.t[self.i]) {
            self.i += 1;
        }
    }
    fn fail(&self, m: String) -> PErr {
        perr(
            "E-4601",
            format!("line {}: {m}", self.line),
            Some(self.line),
        )
    }
    fn slice(&self, n: usize) -> String {
        let e = (self.i + n).min(self.t.len());
        js::st(&self.t[self.i.min(e)..e])
    }
    fn scalar(&self, name: &[u16]) -> R<PV> {
        match self.vars.get(name) {
            Some(v) => Ok(v.clone()),
            None => Err(perr(
                "E-4602",
                format!(
                    "line {}: Global symbol \"${}\" requires explicit package name.",
                    self.line,
                    js::st(name)
                ),
                Some(self.line),
            )),
        }
    }
    fn env_var(&self, key: &[u16]) -> R<U16> {
        match self.env.lookup(key) {
            Some(v) => Ok(v),
            None => Err(self.fail(format!(
                "unknown %ENV key '{}' (VERB, PATH, UA, BODY)",
                js::st(key)
            ))),
        }
    }
    /// `str.replace(/\$ENV\{(\w+)\}|\$(\w+)/g, ...)`
    fn interpolate(&self, s: &[u16]) -> R<U16> {
        let mut out = Vec::with_capacity(s.len());
        let mut i = 0;
        while i < s.len() {
            if s[i] == b'$' as u16 {
                if js::starts_ascii(s, i + 1, "ENV{") {
                    let ke = word_end(s, i + 5);
                    if ke > i + 5 && s.get(ke) == Some(&(b'}' as u16)) {
                        out.extend(self.env_var(&s[i + 5..ke])?);
                        i = ke + 1;
                        continue;
                    }
                }
                let ne = word_end(s, i + 1);
                if ne > i + 1 {
                    out.extend(pv_str(&self.scalar(&s[i + 1..ne])?));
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
        if c == Some(b'\'' as u16) || c == Some(b'"' as u16) {
            let q = c.unwrap_or(0);
            let dq = q == b'"' as u16;
            let mut out = Vec::new();
            self.i += 1;
            while self.i < self.t.len() && self.t[self.i] != q {
                if self.t[self.i] == b'\\' as u16 && self.i + 1 < self.t.len() {
                    let n = self.t[self.i + 1];
                    if dq {
                        out.push(if n == b'n' as u16 {
                            10
                        } else if n == b't' as u16 {
                            9
                        } else {
                            n
                        });
                    } else if n == b'\'' as u16 || n == b'\\' as u16 {
                        out.push(n);
                    } else {
                        out.push(b'\\' as u16);
                        out.push(n);
                    }
                    self.i += 2;
                } else {
                    out.push(self.t[self.i]);
                    self.i += 1;
                }
            }
            if self.ch(self.i) != Some(q) {
                return Err(self.fail("unterminated string literal".into()));
            }
            self.i += 1;
            let v = if dq { self.interpolate(&out)? } else { out };
            return Ok(Start::V(PV::S(cap(v))));
        }
        if matches!(c, Some(c) if (0x30..=0x39).contains(&c) || c == b'-' as u16) {
            // /^-?\d+(\.\d+)?/
            let digit = |k: usize| matches!(self.ch(k), Some(d) if (0x30..=0x39).contains(&d));
            let mut j = self.i;
            if self.ch(j) == Some(b'-' as u16) {
                j += 1;
            }
            let ds = j;
            while digit(j) {
                j += 1;
            }
            if j == ds {
                return Err(self.fail("bad number".into()));
            }
            if self.ch(j) == Some(b'.' as u16) && digit(j + 1) {
                j += 1;
                while digit(j) {
                    j += 1;
                }
            }
            let n: f64 = js::st(&self.t[self.i..j]).parse().unwrap_or(f64::NAN);
            self.i = j;
            return Ok(Start::V(PV::N(n)));
        }
        if c == Some(b'$' as u16) {
            let i = self.i;
            if js::starts_ascii(self.t, i + 1, "ENV{") {
                let ke = word_end(self.t, i + 5);
                if ke > i + 5 && self.ch(ke) == Some(b'}' as u16) {
                    self.i = ke + 1;
                    return Ok(Start::V(PV::S(self.env_var(&self.t[i + 5..ke])?)));
                }
            }
            let ne = word_end(self.t, i + 1);
            if ne == i + 1 {
                return Err(self.fail("bad scalar".into()));
            }
            self.i = ne;
            return self.scalar(&self.t[i + 1..ne]).map(Start::V);
        }
        for name in FUNCS {
            if js::starts_ascii(self.t, self.i, name) {
                let mut j = self.i + name.len();
                while j < self.t.len() && js::is_ws(self.t[j]) {
                    j += 1;
                }
                if self.ch(j) == Some(b'(' as u16) {
                    self.i = j + 1;
                    return Ok(Start::F(name));
                }
            }
        }
        Err(self.fail(format!("unexpected '{}'", self.slice(12))))
    }

    /// Applies a built-in function once its closing ')' has been consumed.
    fn apply(&self, name: &str, args: &[PV]) -> R<PV> {
        let a: Vec<U16> = args.iter().map(pv_str).collect();
        // The JS reference throws a TypeError (uncaught) for these functions without arguments.
        if a.is_empty() && matches!(name, "length" | "uc" | "lc" | "index" | "substr") {
            return Err(self.fail(format!("Not enough arguments for {name}()")));
        }
        let first = a.first().cloned().unwrap_or_default();
        Ok(match name {
            "length" => PV::N(first.len() as f64),
            "uc" => PV::S(js::upper(&first)),
            "lc" => PV::S(js::lower(&first)),
            "reverse" => {
                let joined: U16 = a.concat();
                let mut out = Vec::with_capacity(joined.len());
                for cp in js::code_points(&joined).into_iter().rev() {
                    out.extend_from_slice(cp);
                }
                PV::S(out)
            }
            "index" => {
                let needle = a.get(1).cloned().unwrap_or_default();
                PV::N(
                    js::index_of(&first, &needle, 0)
                        .map(|k| k as f64)
                        .unwrap_or(-1.0),
                )
            }
            "substr" => {
                let start = args.get(1).map(pv_num).unwrap_or(f64::NAN);
                let start = if start.is_nan() || start == 0.0 {
                    0.0
                } else {
                    start
                };
                let len = args.get(2).map(pv_num);
                PV::S(js::substr(&first, start, len))
            }
            _ => {
                // join
                if a.is_empty() {
                    PV::S(Vec::new())
                } else {
                    let mut out: U16 = Vec::new();
                    for (k, p) in a[1..].iter().enumerate() {
                        if k > 0 {
                            out.extend_from_slice(&a[0]);
                        }
                        out.extend_from_slice(p);
                    }
                    PV::S(cap(out))
                }
            }
        })
    }

    /// `expr := term ('.' term)*`, `term := literal | scalar | func '(' [expr (',' expr)*] ')'`.
    /// Evaluated with an explicit stack so deeply nested calls cannot exhaust the native stack.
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
                        if self.ch(self.i) != Some(b')' as u16) {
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
            let acc = match stack.last_mut() {
                Some(Fr::Expr(acc)) => acc,
                _ => return Err(self.fail("unexpected ''".into())),
            };
            *acc = Some(match acc.take() {
                None => v,
                Some(a) => PV::S(cap(js::concat(&[&pv_str(&a), &pv_str(&v)]))),
            });
            self.ws();
            if self.ch(self.i) == Some(b'.' as u16) && self.ch(self.i + 1) != Some(b'.' as u16) {
                self.i += 1;
                continue;
            }
            // the expression is complete
            let done = match stack.pop() {
                Some(Fr::Expr(Some(v))) => v,
                _ => return Err(self.fail("unexpected ''".into())),
            };
            match stack.last_mut() {
                None => return Ok(done),
                Some(Fr::Call(name, args)) => {
                    let name = *name;
                    args.push(done);
                    self.ws();
                    if self.ch(self.i) == Some(b',' as u16) {
                        self.i += 1;
                        stack.push(Fr::Expr(None));
                        continue;
                    }
                    self.ws();
                    if self.ch(self.i) != Some(b')' as u16) {
                        return Err(self.fail(format!("missing ')' after {name}(")));
                    }
                    self.i += 1;
                    let Some(Fr::Call(_, args)) = stack.pop() else {
                        return Err(self.fail("unexpected ''".into()));
                    };
                    have = Some(self.apply(name, &args)?);
                }
                Some(Fr::Expr(_)) => return Err(self.fail("unexpected ''".into())),
            }
        }
    }
}

enum Start {
    V(PV),
    F(&'static str),
}

fn parse_expr(text: &[u16], line: usize, vars: &HashMap<U16, PV>, env: &Env) -> R<PV> {
    let mut ep = Ep {
        t: text,
        i: 0,
        line,
        vars,
        env,
    };
    let v = ep.expr()?;
    ep.ws();
    if ep.i != text.len() {
        return Err(ep.fail(format!("trailing garbage '{}'", ep.slice(20))));
    }
    Ok(v)
}

/// Splits on a separator that is not inside a quoted string.
fn split_top_level<'a>(text: &'a [u16], sep: &str) -> Option<(&'a [u16], &'a [u16])> {
    let sl = sep.len();
    let mut q: Option<u16> = None;
    let mut i = 0;
    while i + sl <= text.len() {
        let c = text[i];
        if let Some(qq) = q {
            if c == b'\\' as u16 {
                i += 1;
            } else if c == qq {
                q = None;
            }
            i += 1;
            continue;
        }
        if c == b'\'' as u16 || c == b'"' as u16 {
            q = Some(c);
            i += 1;
            continue;
        }
        if js::starts_ascii(text, i, sep) {
            return Some((&text[..i], &text[i + sl..]));
        }
        i += 1;
    }
    None
}

fn eval_cond(text: &[u16], line: usize, vars: &HashMap<U16, PV>, env: &Env) -> R<bool> {
    for op in [" eq ", " ne ", " >= ", " <= ", " == ", " != ", " > ", " < "] {
        let Some((l, r)) = split_top_level(text, op) else {
            continue;
        };
        let a = parse_expr(js::trim(l), line, vars, env)?;
        let b = parse_expr(js::trim(r), line, vars, env)?;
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
    Err(perr(
        "E-4601",
        format!("line {line}: condition needs eq, ne, ==, !=, <, >, <= or >="),
        Some(line),
    ))
}

/// `set.replace(/(.)-(.)/g, range)`
fn expand_tr(set: &[u16]) -> U16 {
    let mut out = Vec::new();
    let mut i = 0;
    while i < set.len() {
        if i + 2 < set.len()
            && set[i + 1] == b'-' as u16
            && !js::is_lt(set[i])
            && !js::is_lt(set[i + 2])
        {
            let (a, b) = (set[i] as u32, set[i + 2] as u32);
            let mut seg = 0usize;
            let mut c = a;
            while c <= b && seg < 256 {
                out.push(c as u16);
                seg += 1;
                c += 1;
            }
            i += 3;
        } else {
            out.push(set[i]);
            i += 1;
        }
    }
    out
}

// ---- statement patterns (hand-written equivalents of the JS regexes) ---------

/// `(.+)$`
fn dot_plus(rest: &[u16]) -> Option<&[u16]> {
    if rest.is_empty() || rest.iter().any(|&c| js::is_lt(c)) {
        None
    } else {
        Some(rest)
    }
}
/// `\s*(.+)$`
fn ws_dot_plus(rest: &[u16]) -> Option<&[u16]> {
    let k = rest.iter().take_while(|&&c| js::is_ws(c)).count();
    if k < rest.len() {
        return dot_plus(&rest[k..]);
    }
    if rest.is_empty() || js::is_lt(rest[rest.len() - 1]) {
        return None;
    }
    Some(&rest[rest.len() - 1..])
}
fn skip_ws(t: &[u16], mut i: usize) -> usize {
    while i < t.len() && js::is_ws(t[i]) {
        i += 1;
    }
    i
}
/// `^\$(\w+)\s*=\s*(.+)$` starting at `at` (the `$`).
fn match_assign(st: &[u16], at: usize) -> Option<(&[u16], &[u16])> {
    if st.get(at) != Some(&(b'$' as u16)) {
        return None;
    }
    let ne = word_end(st, at + 1);
    if ne == at + 1 {
        return None;
    }
    let j = skip_ws(st, ne);
    if st.get(j) != Some(&(b'=' as u16)) {
        return None;
    }
    Some((&st[at + 1..ne], ws_dot_plus(&st[j + 1..])?))
}
/// `^\$(\w+)\s*=~\s*(s|tr)\/(.*)$`
fn match_subst(st: &[u16]) -> Option<(&[u16], &'static str, &[u16])> {
    if st.first() != Some(&(b'$' as u16)) {
        return None;
    }
    let ne = word_end(st, 1);
    if ne == 1 {
        return None;
    }
    let j = skip_ws(st, ne);
    if !js::starts_ascii(st, j, "=~") {
        return None;
    }
    let j = skip_ws(st, j + 2);
    let (op, rest_at) = if js::starts_ascii(st, j, "s/") {
        ("s", j + 2)
    } else if js::starts_ascii(st, j, "tr/") {
        ("tr", j + 3)
    } else {
        return None;
    };
    let rest = &st[rest_at..];
    if rest.iter().any(|&c| js::is_lt(c)) {
        return None;
    }
    Some((&st[1..ne], op, rest))
}
/// `^header\(\s*'(X-[A-Za-z0-9-]{1,40})'\s*=>\s*(.+)\)$`
fn match_header(st: &[u16]) -> Option<(&[u16], &[u16])> {
    if !js::starts_ascii(st, 0, "header(") {
        return None;
    }
    let j = skip_ws(st, 7);
    if !js::starts_ascii(st, j, "'X-") {
        return None;
    }
    let ns = j + 1;
    let mut k = j + 3;
    while k < st.len()
        && st[k] < 0x80
        && ((st[k] as u8).is_ascii_alphanumeric() || st[k] == b'-' as u16)
    {
        k += 1;
    }
    let run = k - (j + 3);
    if !(1..=40).contains(&run) || st.get(k) != Some(&(b'\'' as u16)) {
        return None;
    }
    let name = &st[ns..k];
    let m = skip_ws(st, k + 1);
    if !js::starts_ascii(st, m, "=>") || st.last() != Some(&(b')' as u16)) || st.len() < m + 3 {
        return None;
    }
    let inner = &st[m + 2..st.len() - 1];
    Some((name, ws_dot_plus(inner)?))
}

fn has_meta(v: &[u16]) -> bool {
    v.iter()
        .any(|&c| c < 0x80 && b"\\.*+?()[]{}|^$".contains(&(c as u8)))
}

// ---- runner -------------------------------------------------------------------

pub(crate) fn run_detailed(script: &str, req: &MiddlewareRequest) -> Detailed {
    let mut trace: Vec<U16> = Vec::new();
    let mut extensions = Vec::new();
    let mut count = 0usize;
    let r = run_inner(script, req, &mut trace, &mut extensions, &mut count);
    let tr = || trace.iter().map(|t| js::st(t)).collect::<Vec<_>>();
    match r {
        Ok(Outcome::Done(headers)) => Detailed {
            result: Ok(MiddlewareOutcome {
                headers: headers
                    .iter()
                    .map(|(k, v)| (js::st(k), js::st(v)))
                    .collect(),
                trace: tr(),
                rejected: None,
                rewritten_path: None,
                steps: count as u32,
            }),
            extensions,
            error_trace: None,
        },
        Ok(Outcome::Died(msg)) => Detailed {
            result: Ok(MiddlewareOutcome {
                headers: Vec::new(),
                trace: tr(),
                rejected: Some(("E-4605", js::st(&msg))),
                rewritten_path: None,
                steps: count as u32,
            }),
            extensions: Vec::new(),
            error_trace: None,
        },
        Err((e, with_trace)) => Detailed {
            result: Err(MiddlewareError {
                code: e.code,
                message: e.msg,
                line: e.line,
            }),
            extensions: Vec::new(),
            error_trace: if with_trace { Some(tr()) } else { None },
        },
    }
}

enum Outcome {
    Done(Vec<(U16, U16)>),
    Died(U16),
}

fn run_inner(
    script: &str,
    req: &MiddlewareRequest,
    trace: &mut Vec<U16>,
    extensions: &mut Vec<String>,
    count: &mut usize,
) -> Result<Outcome, (PErr, bool)> {
    let src = u(script);
    if src.len() > lim::SCRIPT {
        return Err((
            perr(
                "E-4601",
                format!(
                    "Script is {} chars; the mainframe allows {}.",
                    src.len(),
                    lim::SCRIPT
                ),
                None,
            ),
            false,
        ));
    }
    let or_default = |v: &str, d: &str| u(if v.is_empty() { d } else { v });
    let env = Env {
        verb: or_default(req.verb, "POST"),
        path: or_default(req.path, "/api/v1/items"),
        ua: u(req.user_agent),
        body: js::cap(u(req.body), lim::BODY),
    };
    let norm = u(&script.replace("\r\n", "\n"));
    let lines: Vec<&[u16]> = norm.split(|&c| c == 10).collect();
    let first = lines.first().copied().unwrap_or(&[]);
    if first.is_empty() || !js::starts_ascii(first, 0, "#!/usr/bin/perl") {
        return Err((
            perr(
                "E-4601",
                format!(
                    "Line 1 must be the shebang #!/usr/bin/perl (found '{}').",
                    js::st(first)
                ),
                None,
            ),
            false,
        ));
    }
    let mut vars: HashMap<U16, PV> = HashMap::new();
    let mut headers: Vec<(U16, U16)> = Vec::new();
    let mut loaded: Vec<String> = Vec::new();
    let mut strict = false;
    let mut last_stmt: U16 = Vec::new();

    for (n, raw_line) in lines.iter().enumerate().skip(1) {
        let ln = n + 1;
        let e4601 = |m: String| (perr("E-4601", format!("line {ln}: {m}"), Some(ln)), true);
        let line = js::trim(raw_line);
        if line.is_empty() || line[0] == b'#' as u16 {
            continue;
        }
        if line[line.len() - 1] != b';' as u16 {
            return Err(e4601("syntax error, missing ';'.".into()));
        }
        *count += 1;
        if *count > lim::STATEMENTS {
            return Err((
                perr(
                    "E-4601",
                    format!("More than {} statements.", lim::STATEMENTS),
                    Some(ln),
                ),
                true,
            ));
        }
        let st = js::trim(&line[..line.len() - 1]);
        last_stmt = st.to_vec();
        if loaded.iter().any(|x| x == "xdebug") {
            trace.push(u(&format!("xdebug: line {ln}: {}", js::st(st))));
        }
        let need_perl = |loaded: &Vec<String>| -> Result<(), (PErr, bool)> {
            if !loaded.iter().any(|x| x == "perl") {
                return Err((
                    perr(
                        "E-4604",
                        format!("line {ln}: Perl statement before 'use PECL::perl;' — the PHP host has no Perl interpreter loaded."),
                        Some(ln),
                    ),
                    true,
                ));
            }
            Ok(())
        };
        let undeclared = |name: &[u16]| {
            (
                perr(
                    "E-4602",
                    format!(
                        "line {ln}: Global symbol \"${}\" requires explicit package name.",
                        js::st(name)
                    ),
                    Some(ln),
                ),
                true,
            )
        };
        let pe = |text: &[u16], vars: &HashMap<U16, PV>| {
            parse_expr(text, ln, vars, &env).map_err(|e| (e, true))
        };

        if js::eq_ascii(st, "use strict") || js::eq_ascii(st, "use warnings") {
            if js::eq_ascii(st, "use strict") {
                strict = true;
            }
        } else if js::starts_ascii(st, 0, "use PECL::")
            && st.len() > 10
            && word_end(st, 10) == st.len()
        {
            let ext = js::st(&st[10..]).to_ascii_lowercase();
            if ext == "yaml" {
                return Err((
                    perr(
                        "E-4604",
                        format!("line {ln}: PECL::yaml refused: YAML is not XML."),
                        Some(ln),
                    ),
                    true,
                ));
            }
            if pecl_version(&ext).is_none() {
                return Err((
                    perr(
                        "E-4604",
                        format!("line {ln}: pecl install {ext} failed: package not on the approved Form 88-B extension list."),
                        Some(ln),
                    ),
                    true,
                ));
            }
            if !loaded.contains(&ext) {
                loaded.push(ext);
            }
        } else if js::eq_ascii(st, "1") {
            // module return value
        } else if !strict {
            return Err(e4601(
                "'use strict;' must come before any statement.".into(),
            ));
        } else if let Some((name, rhs)) = js::starts_ascii(st, 0, "my ")
            .then(|| match_assign(st, 3))
            .flatten()
        {
            need_perl(&loaded)?;
            let v = pe(rhs, &vars)?;
            vars.insert(name.to_vec(), v);
        } else if let Some((name, op, rest)) = match_subst(st) {
            need_perl(&loaded)?;
            let Some(curv) = vars.get(name) else {
                return Err(undeclared(name));
            };
            let parts: Vec<&[u16]> = rest.split(|&c| c == b'/' as u16).collect();
            if parts.len() != 3 {
                return Err((
                    perr(
                        "E-4603",
                        format!(
                            "line {ln}: {op}/// must be literal with exactly three '/' delimiters."
                        ),
                        Some(ln),
                    ),
                    true,
                ));
            }
            let (from, to, flags) = (parts[0], parts[1], parts[2]);
            if has_meta(from) || has_meta(to) {
                return Err((
                    perr(
                        "E-4603",
                        format!(
                            "line {ln}: regex metacharacters in {op}/{}/{}/ (PCRE ticket required).",
                            js::st(from),
                            js::st(to)
                        ),
                        Some(ln),
                    ),
                    true,
                ));
            }
            let cur = pv_str(curv);
            let newv = if op == "s" {
                if !(flags.is_empty() || js::eq_ascii(flags, "g")) {
                    return Err((
                        perr(
                            "E-4603",
                            format!("line {ln}: only the /g flag is approved."),
                            Some(ln),
                        ),
                        true,
                    ));
                }
                if from.is_empty() {
                    return Err((
                        perr("E-4603", format!("line {ln}: empty pattern."), Some(ln)),
                        true,
                    ));
                }
                let mut out = Vec::with_capacity(cur.len());
                let mut i = 0;
                let mut done = false;
                while !done {
                    match js::index_of(&cur, from, i) {
                        Some(j) => {
                            out.extend_from_slice(&cur[i..j]);
                            out.extend_from_slice(to);
                            i = j + from.len();
                            done = flags.is_empty();
                        }
                        None => done = true,
                    }
                }
                out.extend_from_slice(&cur[i..]);
                cap(out)
            } else {
                if !flags.is_empty() {
                    return Err((
                        perr(
                            "E-4603",
                            format!("line {ln}: tr/// flags are not approved."),
                            Some(ln),
                        ),
                        true,
                    ));
                }
                let f = expand_tr(from);
                let tt = expand_tr(to);
                let mut out = Vec::with_capacity(cur.len());
                for cp in js::code_points(&cur) {
                    match js::index_of(&f, cp, 0) {
                        Some(k) if !tt.is_empty() => out.push(tt[k.min(tt.len() - 1)]),
                        _ => out.extend_from_slice(cp),
                    }
                }
                out
            };
            vars.insert(name.to_vec(), PV::S(newv));
        } else if let Some((name, rhs)) = match_assign(st, 0) {
            need_perl(&loaded)?;
            if !vars.contains_key(name) {
                return Err(undeclared(name));
            }
            let v = pe(rhs, &vars)?;
            vars.insert(name.to_vec(), v);
        } else if let Some((hname, rhs)) = match_header(st) {
            need_perl(&loaded)?;
            if headers.len() >= 16 {
                return Err(e4601("at most 16 headers.".into()));
            }
            let v = pv_str(&pe(rhs, &vars)?);
            let mut out = Vec::with_capacity(v.len());
            let mut in_run = false;
            for c in v {
                if c == 10 || c == 13 {
                    if !in_run {
                        out.push(32);
                    }
                    in_run = true;
                } else {
                    in_run = false;
                    out.push(c);
                }
            }
            out.truncate(512);
            headers.push((hname.to_vec(), out));
        } else if let Some(rest) = js::starts_ascii(st, 0, "print STDERR ")
            .then(|| dot_plus(&st[13..]))
            .flatten()
        {
            need_perl(&loaded)?;
            let v = pv_str(&pe(rest, &vars)?);
            trace.push(v);
        } else if let Some(rest) = js::starts_ascii(st, 0, "die ")
            .then(|| dot_plus(&st[4..]))
            .flatten()
        {
            need_perl(&loaded)?;
            let parts = split_top_level(rest, " if ");
            let msg_expr = parts.map(|p| p.0).unwrap_or(rest);
            let fire = match parts {
                None => true,
                Some((_, c)) => eval_cond(js::trim(c), ln, &vars, &env).map_err(|e| (e, true))?,
            };
            if fire {
                let m = pv_str(&pe(js::trim(msg_expr), &vars)?);
                let msg = js::concat(&[&m, &u(&format!(" at middleware.pl line {ln}."))]);
                return Ok(Outcome::Died(msg));
            }
        } else {
            let head = &st[..st.len().min(40)];
            return Err(e4601(format!("unsupported statement '{}'.", js::st(head))));
        }
    }
    if !strict {
        return Err((
            perr(
                "E-4601",
                "Script never declared 'use strict;'.".into(),
                None,
            ),
            false,
        ));
    }
    if !loaded.iter().any(|x| x == "perl") {
        return Err((
            perr(
                "E-4604",
                "use PECL::perl; missing — pecl install perl.".into(),
                None,
            ),
            false,
        ));
    }
    if !js::eq_ascii(&last_stmt, "1") {
        return Err((
            perr(
                "E-4601",
                "middleware.pl did not return a true value (last statement must be 1;).".into(),
                None,
            ),
            false,
        ));
    }
    *extensions = loaded
        .iter()
        .map(|x| format!("pecl/{x}-{}", pecl_version(x).unwrap_or_default()))
        .collect();
    if loaded.iter().any(|x| x == "apcu") {
        headers.push((u("X-APCu-Cache"), u("HIT (warm since 1999)")));
    }
    if loaded.iter().any(|x| x == "mailparse") {
        headers.push((u("X-Mailparse"), u("RFC 822 compliant (envelope faxed)")));
    }
    Ok(Outcome::Done(headers))
}

#[cfg(test)]
mod tests;

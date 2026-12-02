//! ColdFusion Markup Language (Allaire ColdFusion 4.5) request middleware (`src/mw_cfml.rs`).
//!
//! A sandboxed, hand-written interpreter for a CFML tag subset (`cfset`, `cfif`,
//! `cfloop`, `cfoutput`, `cfheader`, `cflocation`, `cfthrow`, `cfabort`, `cflog`,
//! `cfbreak`) with `#expr#` interpolation, `##` escapes, `YES`/`NO` booleans and a
//! deterministic `Now()` (`{ts '1999-12-31 23:59:59'}`). Limits, nesting and step
//! accounting are shared with the VBScript runtime ([`crate::mw_vbscript`]).
//!
//! Values are strings, numbers or booleans. A string is numeric when, after trimming
//! whitespace, it is a decimal literal (`12`, `-1.5`, `2E3`); `YES`/`NO`/`TRUE`/`FALSE`
//! convert to booleans and to 1/0. Numbers print as integers when integral and below
//! 10^15; anything else is rounded to 12 significant digits, with exponent form
//! (`1.5E+12`, `1E-07`) when the decimal exponent is `>= 12` or `< -6`. `Trim` strips
//! whitespace (`char::is_whitespace`).

use crate::middleware_common::{MiddlewareRequest, MiddlewareResult};
use crate::mw_vbscript::rt::{self, cap, clip, index_of, Chainable, Climb, Depth, Fault, Rt};
use std::collections::HashMap;

/// The reference policy template served by `GET /cgi-bin/middleware.cfm`.
pub const SAMPLE: &str = r##"<!--- Application.cfm request policy -- Allaire ColdFusion 4.5, Y2K compliant(ish) --->
<cfset ua = Trim(CGI.HTTP_USER_AGENT)>
<cfset verb = UCase(CGI.REQUEST_METHOD)>
<cfif Left(ua, 5) EQ "curl/">
  <cfthrow message="Command-line clients must be routed through the Allaire Spectra portal">
</cfif>
<cfset stamp = DateFormat(Now(), "mm/dd/yy") & " " & TimeFormat(Now(), "HH:mm:ss")>
<cfheader name="X-CF-Reversed-Verb" value="#Reverse(verb)#">
<cfheader name="X-CF-Timestamp" value="#stamp#">
<cfif FORM.body DOES NOT CONTAIN "SCHEMA-REV">
  <cflog text="Body lacks SCHEMA-REV; Y2K remediation deferred to 19100">
<cfelseif ListLen(FORM.body, ":") GT 2>
  <cfheader name="X-CF-Complexity" value="enterprise">
</cfif>
<cfset hops = 0>
<cfloop from="1" to="3" index="i">
  <cfset hops = hops + i>
</cfloop>
<cfheader name="X-CF-Hops" value="#hops#">
<cfoutput>Policy ##1999 evaluated for #verb# #CGI.PATH_INFO# on #stamp#</cfoutput>"##;

/// Run a ColdFusion 4.5 (CFML tag subset) middleware template. Never panics.
pub fn run(script: &str, req: &MiddlewareRequest) -> MiddlewareResult {
    rt::execute(script, req, run_cfml)
}

type PR<T> = Result<T, Fault>;

fn cf_syn(msg: &str, line: usize) -> Fault {
    Fault::new("E-4702", msg, Some(line))
}
fn cf_rt(msg: &str, line: Option<usize>) -> Fault {
    Fault::new("E-4706", msg, line)
}

const CF_TS: &str = "{ts '1999-12-31 23:59:59'}";
const CF_MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];
const CF_DAYS: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];
const CF_WORDS: &[&str] = &[
    "and", "or", "not", "xor", "eq", "neq", "gt", "lt", "gte", "lte", "ge", "le", "is", "contains",
    "does", "mod",
];

#[derive(Clone, Debug, PartialEq)]
enum CVal {
    Bool(bool),
    Num(f64),
    Str(String),
}

/// How ColdFusion prints a number (see the module documentation).
fn cf_fmt(n: f64) -> String {
    if n.fract() == 0.0 && n.abs() < 1e15 {
        format!("{}", n as i64)
    } else {
        rt::format_number(n, 12, 12)
    }
}

fn cf_str(v: &CVal) -> String {
    match v {
        CVal::Bool(true) => "YES".into(),
        CVal::Bool(false) => "NO".into(),
        CVal::Num(n) => cf_fmt(*n),
        CVal::Str(s) => s.clone(),
    }
}

fn cf_num_maybe(v: &CVal) -> Option<f64> {
    match v {
        CVal::Num(n) => Some(*n),
        CVal::Bool(_) => None,
        CVal::Str(s) => rt::parse_decimal(s.trim()),
    }
}

/// `YES`/`TRUE` and `NO`/`FALSE`, any case, surrounding whitespace ignored.
fn cf_bool_word(s: &str) -> Option<bool> {
    let t = s.trim();
    if t.eq_ignore_ascii_case("yes") || t.eq_ignore_ascii_case("true") {
        Some(true)
    } else if t.eq_ignore_ascii_case("no") || t.eq_ignore_ascii_case("false") {
        Some(false)
    } else {
        None
    }
}

fn cf_num(v: &CVal, line: Option<usize>) -> PR<f64> {
    if let CVal::Bool(b) = v {
        return Ok(if *b { 1.0 } else { 0.0 });
    }
    if let Some(n) = cf_num_maybe(v) {
        return Ok(n);
    }
    let s = cf_str(v);
    match cf_bool_word(&s) {
        Some(b) => Ok(if b { 1.0 } else { 0.0 }),
        None => Err(cf_rt(
            &format!(
                "The value \"{}\" cannot be converted to a number.",
                clip(&s)
            ),
            line,
        )),
    }
}

fn cf_bool(v: &CVal, line: Option<usize>) -> PR<bool> {
    match v {
        CVal::Bool(b) => Ok(*b),
        CVal::Num(n) => Ok(*n != 0.0),
        CVal::Str(s) => {
            if let Some(b) = cf_bool_word(s) {
                return Ok(b);
            }
            if let Some(n) = cf_num_maybe(v) {
                return Ok(n != 0.0);
            }
            Err(cf_rt(
                &format!(
                    "The value \"{}\" cannot be converted to a boolean.",
                    clip(s)
                ),
                line,
            ))
        }
    }
}

fn cf_int(v: &CVal, line: Option<usize>) -> PR<f64> {
    Ok(cf_num(v, line)?.trunc())
}

/// Numeric comparison when both sides are numeric (a boolean counts as 1/0 against a
/// number), otherwise case-insensitive string comparison.
fn cf_compare(a: &CVal, b: &CVal) -> std::cmp::Ordering {
    let as_num = |v: &CVal, other: Option<f64>| match (v, other) {
        (CVal::Bool(t), Some(_)) => Some(if *t { 1.0 } else { 0.0 }),
        _ => cf_num_maybe(v),
    };
    let x = as_num(a, cf_num_maybe(b));
    let y = as_num(b, cf_num_maybe(a));
    if let (Some(x), Some(y)) = (x, y) {
        return x.partial_cmp(&y).unwrap_or(std::cmp::Ordering::Equal);
    }
    cf_str(a).to_lowercase().cmp(&cf_str(b).to_lowercase())
}

/// The non-empty elements of a list; every character of `delims` is a delimiter.
fn cf_list(s: &str, delims: &str) -> Vec<String> {
    s.split(|c| delims.contains(c))
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect()
}

#[derive(Clone, Copy)]
struct Dt {
    y: i64,
    mo: i64,
    d: i64,
    h: i64,
    mi: i64,
    s: i64,
}

fn number_of(s: &str) -> Option<i64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// `{ts 'yyyy-mm-dd HH:MM:SS'}`
fn parse_ts(s: &str) -> Option<Dt> {
    let inner = s.strip_prefix("{ts '")?.strip_suffix("'}")?;
    let b = inner.as_bytes();
    if b.len() != 19 || b[4] != b'-' || b[7] != b'-' || b[10] != b' ' || b[13] != b':' {
        return None;
    }
    if b[16] != b':' {
        return None;
    }
    let f = |from: usize, to: usize| number_of(&inner[from..to]);
    Some(Dt {
        y: f(0, 4)?,
        mo: f(5, 7)?,
        d: f(8, 10)?,
        h: f(11, 13)?,
        mi: f(14, 16)?,
        s: f(17, 19)?,
    })
}

/// `m/d/yy` or `m/d/yyyy`; two-digit years below 30 are 20xx, the rest 19xx.
fn parse_mdy(s: &str) -> Option<Dt> {
    let parts: Vec<&str> = s.split('/').collect();
    let [m, d, y] = parts.as_slice() else {
        return None;
    };
    let ok_len = |p: &str, lens: &[usize]| lens.contains(&p.len());
    if !ok_len(m, &[1, 2]) || !ok_len(d, &[1, 2]) || !ok_len(y, &[2, 4]) {
        return None;
    }
    let mut year = number_of(y)?;
    if y.len() == 2 {
        year += if year < 30 { 2000 } else { 1900 };
    }
    Some(Dt {
        y: year,
        mo: number_of(m)?,
        d: number_of(d)?,
        h: 0,
        mi: 0,
        s: 0,
    })
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        4 | 6 | 9 | 11 => 30,
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        _ => 31,
    }
}

fn cf_date(v: &CVal, line: Option<usize>) -> PR<Dt> {
    let full = cf_str(v);
    let s = full.trim();
    match parse_ts(s).or_else(|| parse_mdy(s)) {
        Some(dt)
            if (1..=12).contains(&dt.mo)
                && (1..=days_in_month(dt.y, dt.mo)).contains(&dt.d)
                && dt.h <= 23
                && dt.mi <= 59
                && dt.s <= 59 =>
        {
            Ok(dt)
        }
        _ => Err(cf_rt(
            &format!(
                "The value \"{}\" could not be converted to a date.",
                clip(s)
            ),
            line,
        )),
    }
}

/// Days since 1970-01-01 of a proleptic Gregorian date (month 1-based).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Day of the week, 0 = Sunday.
fn weekday(dt: &Dt) -> usize {
    (days_from_civil(dt.y, dt.mo, dt.d) + 4).rem_euclid(7) as usize
}

/// Length of the run of `c` starting at `i`.
fn run_len(mask: &[char], i: usize, same: impl Fn(char) -> bool) -> usize {
    mask[i..].iter().take_while(|&&m| same(m)).count()
}

fn cf_date_format(dt: &Dt, mask: &str) -> String {
    let mask: Vec<char> = mask.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < mask.len() {
        let l = mask[i].to_ascii_lowercase();
        if !matches!(l, 'd' | 'm' | 'y') {
            out.push(mask[i]);
            i += 1;
            continue;
        }
        let n = run_len(&mask, i, |c| c.to_ascii_lowercase() == l);
        i += n;
        let piece = match l {
            'd' => {
                let day = CF_DAYS[weekday(dt)];
                match n {
                    1 => dt.d.to_string(),
                    2 => format!("{:02}", dt.d),
                    3 => day[..3].to_string(),
                    _ => day.to_string(),
                }
            }
            'm' => {
                let name = CF_MONTHS[(dt.mo - 1) as usize];
                match n {
                    1 => dt.mo.to_string(),
                    2 => format!("{:02}", dt.mo),
                    3 => name[..3].to_string(),
                    _ => name.to_string(),
                }
            }
            _ => match n {
                1 => (dt.y % 100).to_string(),
                2 => format!("{:02}", dt.y % 100),
                _ => dt.y.to_string(),
            },
        };
        out.push_str(&piece);
    }
    out
}

fn cf_time_format(dt: &Dt, mask: &str) -> String {
    let mask: Vec<char> = mask.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < mask.len() {
        let ch = mask[i];
        if !"hHmst".contains(ch) {
            out.push(ch);
            i += 1;
            continue;
        }
        let n = run_len(&mask, i, |c| c == ch);
        i += n;
        let h12 = if dt.h % 12 == 0 { 12 } else { dt.h % 12 };
        let val = match ch {
            'h' => Some(h12),
            'H' => Some(dt.h),
            'm' => Some(dt.mi),
            's' => Some(dt.s),
            _ => None,
        };
        let piece = match val {
            Some(v) if n >= 2 => format!("{v:02}"),
            Some(v) => v.to_string(),
            None => match (dt.h < 12, n >= 2) {
                (true, true) => "AM".into(),
                (false, true) => "PM".into(),
                (true, false) => "A".into(),
                (false, false) => "P".into(),
            },
        };
        out.push_str(&piece);
    }
    out
}

fn cf_pos_int(v: &CVal, f: &str, pos: u32, line: Option<usize>) -> PR<f64> {
    let n = cf_int(v, line)?;
    if n < 1.0 {
        return Err(cf_rt(
            &format!(
                "Parameter {pos} of function {f}, which is now {}, must be a positive integer.",
                cf_fmt(n)
            ),
            line,
        ));
    }
    Ok(n)
}

fn cf_fn_arity(k: &str) -> Option<(usize, usize)> {
    Some(match k {
        "len" | "ucase" | "lcase" | "trim" | "reverse" | "isnumeric" | "isdefined" => (1, 1),
        "left" | "right" => (2, 2),
        "mid" => (3, 3),
        "find" | "findnocase" => (2, 3),
        "replace" => (3, 4),
        "listlen" => (1, 2),
        "listgetat" => (2, 3),
        "now" => (0, 0),
        "dateformat" | "timeformat" => (1, 2),
        _ => return None,
    })
}

fn cf_find(a: &[CVal], line: Option<usize>, ci: bool, f: &str) -> PR<CVal> {
    let start = if a.len() > 2 {
        cf_pos_int(&a[2], f, 3, line)?
    } else {
        1.0
    };
    let (sub, s): (Vec<char>, Vec<char>) = if ci {
        (rt::fold(&cf_str(&a[0])), rt::fold(&cf_str(&a[1])))
    } else {
        (
            cf_str(&a[0]).chars().collect(),
            cf_str(&a[1]).chars().collect(),
        )
    };
    if sub.is_empty() {
        return Ok(CVal::Num(0.0));
    }
    Ok(CVal::Num(match index_of(&s, &sub, rt::idx(start - 1.0)) {
        Some(i) => i as f64 + 1.0,
        None => 0.0,
    }))
}

// ---- AST ----------------------------------------------------------------------

#[derive(Debug)]
enum Part {
    Text(String),
    Expr(CEx),
}

type Tpl = Vec<Part>;

#[derive(Debug)]
enum CEx {
    Lit(CVal),
    Tpl(Tpl),
    Var {
        name: String,
        display: String,
        line: usize,
    },
    Call {
        f: String,
        args: Vec<CEx>,
        line: usize,
    },
    Not(Box<CEx>, usize),
    Neg(Box<CEx>, usize),
    /// Left-associative operator chain, flattened (`a op1 b op2 c ...`).
    Chain(Box<CEx>, Vec<(&'static str, CEx, usize)>),
}

impl Chainable for CEx {
    fn chain(first: Self, rest: Vec<(&'static str, Self, usize)>) -> Self {
        CEx::Chain(Box::new(first), rest)
    }
}

#[derive(Debug)]
enum CSt {
    Nop(usize),
    Text(String, usize),
    OText(Tpl, usize),
    Block(Vec<CSt>, usize),
    Set(Option<String>, CEx, usize),
    If {
        branches: Vec<(CEx, Vec<CSt>)>,
        else_body: Option<Vec<CSt>>,
        line: usize,
    },
    For {
        index: String,
        from: Option<Tpl>,
        to: Option<Tpl>,
        step: Option<Tpl>,
        body: Vec<CSt>,
        line: usize,
    },
    While(CEx, Vec<CSt>, usize),
    Break(usize),
    Header(Option<Tpl>, Option<Tpl>, usize),
    Status(Option<Tpl>, Option<Tpl>, usize),
    Location(Option<Tpl>, usize),
    Throw(Option<Tpl>, Option<Tpl>, usize),
    Abort(Option<Tpl>, usize),
    Log(Option<Tpl>, usize),
}

impl CSt {
    fn line(&self) -> usize {
        match self {
            CSt::Nop(l)
            | CSt::Text(_, l)
            | CSt::OText(_, l)
            | CSt::Block(_, l)
            | CSt::Set(_, _, l)
            | CSt::While(_, _, l)
            | CSt::Break(l)
            | CSt::Header(_, _, l)
            | CSt::Status(_, _, l)
            | CSt::Location(_, l)
            | CSt::Throw(_, _, l)
            | CSt::Abort(_, l)
            | CSt::Log(_, l) => *l,
            CSt::If { line, .. } | CSt::For { line, .. } => *line,
        }
    }
}

// ---- expression tokenizer ------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Debug)]
enum CT {
    Str,
    Num,
    Id,
    Op,
    End,
}

#[derive(Clone, Debug)]
struct CTok {
    t: CT,
    /// Source text (string literals: their unescaped contents).
    v: String,
    k: String,
    n: f64,
    line: usize,
}

fn is_id_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}
fn is_id_char(c: char) -> bool {
    is_id_start(c) || c.is_ascii_digit()
}
fn at(s: &[char], i: usize) -> char {
    s.get(i).copied().unwrap_or('\0')
}

fn tokenize(s: &[char], line0: usize) -> PR<Vec<CTok>> {
    let mut toks = Vec::new();
    let mut i = 0;
    let mut line = line0;
    let tok = |t: CT, v: String, k: String, n: f64, line: usize| CTok { t, v, k, n, line };
    while i < s.len() {
        let c = s[i];
        if c == '\n' {
            line += 1;
            i += 1;
            continue;
        }
        if matches!(c, ' ' | '\t' | '\r') {
            i += 1;
            continue;
        }
        if c == '"' || c == '\'' {
            let mut j = i + 1;
            let mut out = String::new();
            let start_line = line;
            loop {
                if j >= s.len() {
                    return Err(cf_syn(
                        "Invalid CFML construct: unterminated string literal.",
                        start_line,
                    ));
                }
                if s[j] == c {
                    if at(s, j + 1) == c {
                        out.push(c);
                        j += 2;
                        continue;
                    }
                    break;
                }
                if s[j] == '\n' {
                    line += 1;
                }
                out.push(s[j]);
                j += 1;
            }
            toks.push(tok(CT::Str, out, String::new(), 0.0, start_line));
            i = j + 1;
            continue;
        }
        if c.is_ascii_digit() {
            let st = i;
            let mut j = i;
            while j < s.len() && s[j].is_ascii_digit() {
                j += 1;
            }
            if at(s, j) == '.' && at(s, j + 1).is_ascii_digit() {
                j += 1;
                while j < s.len() && s[j].is_ascii_digit() {
                    j += 1;
                }
            }
            let literal: String = s[st..j].iter().collect();
            let Some(n) = rt::parse_decimal(&literal) else {
                return Err(cf_syn(
                    &format!(
                        "Invalid CFML construct: the number {} is out of range.",
                        clip(&literal)
                    ),
                    line,
                ));
            };
            toks.push(tok(CT::Num, literal, String::new(), n, line));
            i = j;
            continue;
        }
        if is_id_start(c) {
            let st = i;
            let mut j = i;
            while j < s.len() && is_id_char(s[j]) {
                j += 1;
            }
            while at(s, j) == '.' && is_id_start(at(s, j + 1)) {
                j += 1;
                while j < s.len() && is_id_char(s[j]) {
                    j += 1;
                }
            }
            let w: String = s[st..j].iter().collect();
            let k = w.to_ascii_lowercase();
            toks.push(tok(CT::Id, w, k, 0.0, line));
            i = j;
            continue;
        }
        if "&+-*/\\^(),".contains(c) {
            toks.push(tok(CT::Op, c.to_string(), String::new(), 0.0, line));
            i += 1;
            continue;
        }
        if c == '=' {
            return Err(cf_syn(
                "Invalid CFML construct: '=' is not a comparison operator in ColdFusion 4.5; use EQ or IS.",
                line,
            ));
        }
        if matches!(c, '<' | '>' | '!') {
            return Err(cf_syn(
                &format!(
                    "Invalid CFML construct: '{c}' is not a CFML operator; use LT, GT, LTE, GTE or NEQ."
                ),
                line,
            ));
        }
        return Err(cf_syn(
            &format!(
                "Invalid CFML construct: unexpected character '{}'.",
                clip(&c.to_string())
            ),
            line,
        ));
    }
    Ok(toks)
}

struct Cursor {
    toks: Vec<CTok>,
    i: usize,
    end: CTok,
}

impl Cursor {
    fn new(toks: Vec<CTok>, line: usize) -> Self {
        Cursor {
            toks,
            i: 0,
            end: CTok {
                t: CT::End,
                v: "end of statement".into(),
                k: String::new(),
                n: 0.0,
                line,
            },
        }
    }
    fn peek(&self, o: usize) -> &CTok {
        self.toks.get(self.i + o).unwrap_or(&self.end)
    }
    fn next(&mut self) -> CTok {
        let t = self.peek(0).clone();
        self.i += 1;
        t
    }
    fn is_kw(&self, k: &str) -> bool {
        let t = self.peek(0);
        t.t == CT::Id && t.k == k
    }
    fn is_op(&self, v: char) -> bool {
        op_is(self.peek(0), &[v]).is_some()
    }
    fn at_end(&self) -> bool {
        self.i >= self.toks.len()
    }
    fn expect_op(&mut self, v: char) -> PR<CTok> {
        if !self.is_op(v) {
            let p = self.peek(0);
            return Err(cf_syn(
                &format!("\"{v}\" expected, not \"{}\".", clip(&p.v)),
                p.line,
            ));
        }
        Ok(self.next())
    }
}

/// The operator token `t` if it is one of `ops`, as a static operator name.
fn op_is(t: &CTok, ops: &[char]) -> Option<&'static str> {
    if t.t != CT::Op {
        return None;
    }
    let c = t.v.chars().next()?;
    if !ops.contains(&c) {
        return None;
    }
    Some(match c {
        '&' => "&",
        '+' => "+",
        '-' => "-",
        '*' => "*",
        '/' => "/",
        '\\' => "\\",
        '^' => "^",
        '(' => "(",
        ')' => ")",
        _ => ",",
    })
}

// ---- compiler ---------------------------------------------------------------------

enum Node {
    Text(Vec<char>, usize),
    Close(String, usize),
    Open {
        name: String,
        body: Vec<char>,
        self_close: bool,
        line: usize,
        body_line: usize,
    },
}

struct Compiler {
    depth: Depth,
    nodes: Vec<Node>,
    ni: usize,
}

struct OpenTag<'a> {
    name: &'a str,
    body: &'a [char],
    self_close: bool,
    line: usize,
    body_line: usize,
}

type Attrs = Vec<(String, Vec<char>)>;

fn attr<'a>(attrs: &'a Attrs, name: &str) -> Option<&'a [char]> {
    attrs
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_slice())
}

fn trim_chars(s: &[char]) -> &[char] {
    let b = s.iter().take_while(|c| c.is_whitespace()).count();
    let e = s.len()
        - s[b..]
            .iter()
            .rev()
            .take_while(|c| c.is_whitespace())
            .count();
    &s[b..e]
}

fn text(s: &[char]) -> String {
    s.iter().collect()
}

impl Compiler {
    /// Run `f` one nesting level deeper.
    fn nested<T>(&mut self, line: usize, f: impl FnOnce(&mut Self) -> PR<T>) -> PR<T> {
        self.depth.enter(line, cf_syn)?;
        let r = f(self);
        self.depth.leave();
        r
    }

    fn parse_expr(&mut self, src: &[char], line: usize) -> PR<CEx> {
        let mut c = Cursor::new(tokenize(src, line)?, line);
        if c.at_end() {
            return Err(cf_syn("Invalid CFML construct: empty expression.", line));
        }
        let e = self.expr(&mut c)?;
        if !c.at_end() {
            let p = c.peek(0);
            return Err(cf_syn(
                &format!("Invalid CFML construct found near \"{}\".", clip(&p.v)),
                p.line,
            ));
        }
        Ok(e)
    }

    fn expr(&mut self, c: &mut Cursor) -> PR<CEx> {
        self.nested(c.peek(0).line, |s| s.binary(c, 0))
    }

    /// The binary operator at the cursor: (operator, precedence, number of words).
    /// Loosest first: `OR`/`XOR`, `AND`, prefix `NOT`, comparisons, `&`, `+`/`-`,
    /// `MOD`, `\`, `*`/`/`, prefix `-`, `^`.
    fn binop(c: &Cursor) -> Option<(&'static str, u8, usize)> {
        let t = c.peek(0);
        if t.t == CT::Op {
            let op = op_is(t, &['&', '+', '-', '*', '/', '\\', '^'])?;
            let prec = match op {
                "&" => 5,
                "+" | "-" => 6,
                "\\" => 8,
                "*" | "/" => 9,
                _ => 11,
            };
            return Some((op, prec, 1));
        }
        let w = |o: usize| -> &str {
            let t = c.peek(o);
            if t.t == CT::Id {
                t.k.as_str()
            } else {
                ""
            }
        };
        let or_equal = |a: &'static str, b: &'static str| {
            if w(2) == "or" && w(3) == "equal" && w(4) == "to" {
                (a, 4, 5)
            } else {
                (b, 4, 2)
            }
        };
        Some(match w(0) {
            "or" => ("or", 1, 1),
            "xor" => ("xor", 1, 1),
            "and" => ("and", 2, 1),
            "mod" => ("mod", 7, 1),
            "eq" | "equal" => ("eq", 4, 1),
            "is" if w(1) == "not" => ("neq", 4, 2),
            "is" => ("eq", 4, 1),
            "neq" => ("neq", 4, 1),
            "not" if w(1) == "equal" => ("neq", 4, 2),
            "gt" => ("gt", 4, 1),
            "gte" | "ge" => ("gte", 4, 1),
            "lt" => ("lt", 4, 1),
            "lte" | "le" => ("lte", 4, 1),
            "greater" if w(1) == "than" => or_equal("gte", "gt"),
            "less" if w(1) == "than" => or_equal("lte", "lt"),
            "contains" => ("contains", 4, 1),
            "does" if w(1) == "not" && w(2) == "contain" => ("ncontains", 4, 3),
            _ => return None,
        })
    }

    /// An expression of operators with precedence `min` and above; a run of operators
    /// of one level becomes one flat, left-associative `Chain`.
    fn binary(&mut self, c: &mut Cursor, min: u8) -> PR<CEx> {
        let mut pending: Vec<Climb<CEx>> = Vec::new();
        let mut cur = Climb::new(min, self.operand(c, min)?);
        loop {
            if let Some((op, prec, words)) = Self::binop(c).filter(|&(_, p, _)| p >= cur.min) {
                let line = c.peek(0).line;
                c.i += words;
                if op == "^" {
                    let rhs = self.pow_rhs(c)?;
                    cur.push(op, prec, rhs, line);
                } else {
                    cur.wait(op, prec, line);
                    pending.push(cur);
                    cur = Climb::new(prec + 1, self.operand(c, prec + 1)?);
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
    fn operand(&mut self, c: &mut Cursor, min: u8) -> PR<CEx> {
        if min <= 3 && c.is_kw("not") {
            let t = c.next();
            let a = self.nested(t.line, |s| s.binary(c, 3))?;
            return Ok(CEx::Not(Box::new(a), t.line));
        }
        if c.is_op('-') {
            let t = c.next();
            let a = self.nested(t.line, |s| s.binary(c, 10))?;
            return Ok(CEx::Neg(Box::new(a), t.line));
        }
        if c.is_op('+') {
            let t = c.next();
            return self.nested(t.line, |s| s.binary(c, 10));
        }
        self.primary(c)
    }

    /// The right operand of `^`: optional negations, then a primary.
    fn pow_rhs(&mut self, c: &mut Cursor) -> PR<CEx> {
        if c.is_op('-') {
            let u = c.next();
            let a = self.nested(u.line, |s| s.pow_rhs(c))?;
            return Ok(CEx::Neg(Box::new(a), u.line));
        }
        self.primary(c)
    }

    fn call(&mut self, c: &mut Cursor, t: CTok) -> PR<CEx> {
        c.next();
        let mut args = Vec::new();
        if !c.is_op(')') {
            loop {
                args.push(self.expr(c)?);
                if c.is_op(',') {
                    c.next();
                    continue;
                }
                break;
            }
        }
        c.expect_op(')')?;
        let arity = if t.k.contains('.') {
            None
        } else {
            cf_fn_arity(&t.k)
        };
        let Some((min, max)) = arity else {
            return Err(Fault::new(
                "E-4707",
                &format!(
                    "Function {} is not supported by the ColdFusion 4.5 runtime.",
                    clip(&t.v)
                ),
                Some(t.line),
            ));
        };
        if args.len() < min || args.len() > max {
            let want = if min == max {
                format!("{min}")
            } else {
                format!("{min} to {max}")
            };
            return Err(cf_syn(
                &format!(
                    "Parameter validation error for function {}: the function takes {want} parameter(s).",
                    t.v.to_ascii_uppercase()
                ),
                t.line,
            ));
        }
        Ok(CEx::Call {
            f: t.k,
            args,
            line: t.line,
        })
    }

    fn primary(&mut self, c: &mut Cursor) -> PR<CEx> {
        let t = c.next();
        match t.t {
            CT::Num => return Ok(CEx::Lit(CVal::Num(t.n))),
            CT::Str => {
                return Ok(if t.v.contains('#') {
                    let chars: Vec<char> = t.v.chars().collect();
                    CEx::Tpl(self.parse_template(&chars, t.line)?)
                } else {
                    CEx::Lit(CVal::Str(cap(t.v)))
                });
            }
            CT::Op if t.v == "(" => {
                let e = self.expr(c)?;
                c.expect_op(')')?;
                return Ok(e);
            }
            CT::Id => {
                if c.is_op('(') {
                    return self.call(c, t);
                }
                if CF_WORDS.contains(&t.k.as_str()) {
                    return Err(cf_syn(
                        &format!(
                            "Invalid CFML construct: reserved word {} used as an operand.",
                            t.v.to_ascii_uppercase()
                        ),
                        t.line,
                    ));
                }
                return Ok(match t.k.as_str() {
                    "true" => CEx::Lit(CVal::Bool(true)),
                    "false" => CEx::Lit(CVal::Bool(false)),
                    _ => CEx::Var {
                        display: t.v.to_ascii_uppercase(),
                        name: t.k,
                        line: t.line,
                    },
                });
            }
            _ => {}
        }
        Err(cf_syn(
            &format!("Invalid CFML construct found near \"{}\".", clip(&t.v)),
            t.line,
        ))
    }

    /// `#expr#` interpolation; `##` is a literal '#'.
    fn parse_template(&mut self, s: &[char], line0: usize) -> PR<Tpl> {
        self.nested(line0, |c| c.parse_template_inner(s, line0))
    }

    fn parse_template_inner(&mut self, s: &[char], line0: usize) -> PR<Tpl> {
        let mut parts = Vec::new();
        let mut buf = String::new();
        let mut line = line0;
        let mut i = 0;
        while i < s.len() {
            let ch = s[i];
            if ch != '#' {
                if ch == '\n' {
                    line += 1;
                }
                buf.push(ch);
                i += 1;
                continue;
            }
            if at(s, i + 1) == '#' {
                buf.push('#');
                i += 2;
                continue;
            }
            let mut j = i + 1;
            let mut q: Option<char> = None;
            while j < s.len() {
                let d = s[j];
                if let Some(qq) = q {
                    if d == qq {
                        if at(s, j + 1) == qq {
                            j += 1;
                        } else {
                            q = None;
                        }
                    }
                } else if d == '"' || d == '\'' {
                    q = Some(d);
                } else if d == '#' {
                    break;
                }
                j += 1;
            }
            if j >= s.len() {
                return Err(cf_syn(
                    "Invalid CFML construct: an unmatched # was found. Use ## to output a literal #.",
                    line,
                ));
            }
            if !buf.is_empty() {
                parts.push(Part::Text(std::mem::take(&mut buf)));
            }
            let e = self.parse_expr(&s[i + 1..j], line)?;
            parts.push(Part::Expr(e));
            line += s[i..j].iter().filter(|&&c| c == '\n').count();
            i = j + 1;
        }
        if !buf.is_empty() {
            parts.push(Part::Text(buf));
        }
        Ok(parts)
    }

    fn parse_attrs(nd: &OpenTag) -> PR<Attrs> {
        let mut attrs: Attrs = Vec::new();
        let b = nd.body;
        let mut i = 0;
        let skip_ws = |i: &mut usize| {
            while *i < b.len() && b[*i].is_whitespace() {
                *i += 1;
            }
        };
        let invalid = |what: String| {
            cf_syn(
                &format!("Attribute validation error for tag <{}>: {what}", nd.name),
                nd.line,
            )
        };
        loop {
            skip_ws(&mut i);
            if i >= b.len() {
                break;
            }
            if !is_id_start(b[i]) {
                let e = (i + 20).min(b.len());
                return Err(invalid(format!(
                    "invalid syntax near \"{}\".",
                    clip(&text(&b[i..e]))
                )));
            }
            let st = i;
            while i < b.len() && (is_id_char(b[i]) || b[i] == '-') {
                i += 1;
            }
            let name = text(&b[st..i]).to_ascii_lowercase();
            skip_ws(&mut i);
            if at(b, i) != '=' {
                return Err(invalid(format!(
                    "attribute {} requires a value.",
                    name.to_ascii_uppercase()
                )));
            }
            i += 1;
            skip_ws(&mut i);
            let mut val = Vec::new();
            let q = at(b, i);
            if q == '"' || q == '\'' {
                let mut j = i + 1;
                loop {
                    if j >= b.len() {
                        return Err(invalid("unterminated value.".into()));
                    }
                    if b[j] == q {
                        if at(b, j + 1) == q {
                            val.push(q);
                            j += 2;
                            continue;
                        }
                        break;
                    }
                    val.push(b[j]);
                    j += 1;
                }
                i = j + 1;
            } else {
                while i < b.len() && !b[i].is_whitespace() {
                    val.push(b[i]);
                    i += 1;
                }
            }
            if attr(&attrs, &name).is_some() {
                return Err(invalid(format!(
                    "duplicate attribute {}.",
                    name.to_ascii_uppercase()
                )));
            }
            attrs.push((name, val));
        }
        Ok(attrs)
    }

    fn need(nd: &OpenTag, attrs: &Attrs, names: &[&str]) -> PR<()> {
        let missing: Vec<&str> = names
            .iter()
            .copied()
            .filter(|n| attr(attrs, n).is_none())
            .collect();
        if !missing.is_empty() {
            return Err(cf_syn(
                &format!(
                    "Attribute validation error for tag {}: the tag requires the attribute(s): {}.",
                    nd.name.to_ascii_uppercase(),
                    missing.join(",").to_ascii_uppercase()
                ),
                nd.line,
            ));
        }
        Ok(())
    }

    fn tpl_attr(&mut self, nd: &OpenTag, attrs: &Attrs, name: &str) -> PR<Option<Tpl>> {
        match attr(attrs, name) {
            Some(v) => Ok(Some(self.parse_template(v, nd.line)?)),
            None => Ok(None),
        }
    }

    fn seq(
        &mut self,
        ctx: Option<&str>,
        in_out: bool,
        loop_depth: usize,
        open_line: usize,
    ) -> PR<Vec<CSt>> {
        let mut out = Vec::new();
        while self.ni < self.nodes.len() {
            match &self.nodes[self.ni] {
                Node::Text(v, line) => {
                    let (v, line) = (v.clone(), *line);
                    self.ni += 1;
                    out.push(if in_out {
                        CSt::OText(self.parse_template(&v, line)?, line)
                    } else {
                        CSt::Text(text(&v), line)
                    });
                }
                Node::Close(name, line) => {
                    if Some(name.as_str()) == ctx {
                        return Ok(out);
                    }
                    return Err(cf_syn(
                        &format!(
                            "Context validation error for tag {}: the end tag </{name}> on line {line} has no matching start tag.",
                            name.to_ascii_uppercase()
                        ),
                        *line,
                    ));
                }
                Node::Open { name, line, .. } => {
                    if name == "cfelse" || name == "cfelseif" {
                        if ctx == Some("cfif") {
                            return Ok(out);
                        }
                        return Err(cf_syn(
                            &format!(
                                "Context validation error for tag {}: it must be nested directly inside <cfif>.",
                                name.to_ascii_uppercase()
                            ),
                            *line,
                        ));
                    }
                    let line = *line;
                    let idx = self.ni;
                    self.ni += 1;
                    out.push(self.nested(line, |c| c.tag(idx, in_out, loop_depth))?);
                }
            }
        }
        if let Some(ctx) = ctx {
            return Err(cf_syn(
                &format!(
                    "Context validation error for tag {}: the start tag on line {open_line} must have a matching end tag.",
                    ctx.to_ascii_uppercase()
                ),
                open_line,
            ));
        }
        Ok(out)
    }

    fn tag(&mut self, idx: usize, in_out: bool, loop_depth: usize) -> PR<CSt> {
        let Node::Open {
            name,
            body,
            self_close,
            line,
            body_line,
        } = &self.nodes[idx]
        else {
            return Err(Fault::new("E-4799", "unknown node", None));
        };
        let (name, body) = (name.clone(), body.clone());
        let nd = OpenTag {
            name: &name,
            body: &body,
            self_close: *self_close,
            line: *line,
            body_line: *body_line,
        };
        let line = nd.line;
        match name.as_str() {
            "cfset" => self.cfset(&nd),
            "cfif" => self.cfif(&nd, in_out, loop_depth),
            "cfloop" => self.cfloop(&nd, in_out, loop_depth),
            "cfoutput" => {
                if in_out {
                    return Err(cf_syn(
                        "Invalid tag nesting configuration: a nested <cfoutput> requires a GROUP attribute (and a query, and a reason).",
                        line,
                    ));
                }
                if nd.self_close {
                    return Ok(CSt::Nop(line));
                }
                let body = self.seq(Some("cfoutput"), true, loop_depth, line)?;
                self.ni += 1;
                Ok(CSt::Block(body, line))
            }
            "cfheader" | "cflocation" | "cfthrow" | "cfabort" | "cflog" => self.attr_tag(&nd),
            "cfbreak" => {
                if loop_depth < 1 {
                    return Err(cf_syn(
                        "Context validation error for tag CFBREAK: it must be inside a <cfloop>.",
                        line,
                    ));
                }
                Ok(CSt::Break(line))
            }
            _ => Err(Fault::new(
                "E-4708",
                &format!(
                    "Unknown tag <{name}>: it is not on the approved ColdFusion 4.5 tag list (cfset, cfif, cfloop, cfoutput, cfheader, cflocation, cfthrow, cfabort, cflog, cfbreak)."
                ),
                Some(line),
            )),
        }
    }

    /// The body-less tags whose attributes are templates.
    fn attr_tag(&mut self, nd: &OpenTag) -> PR<CSt> {
        let attrs = Self::parse_attrs(nd)?;
        let line = nd.line;
        let mut tpl = |name: &str| self.tpl_attr(nd, &attrs, name);
        Ok(match nd.name {
            "cfheader" if attr(&attrs, "statuscode").is_some() => {
                CSt::Status(tpl("statuscode")?, tpl("statustext")?, line)
            }
            "cfheader" => {
                Self::need(nd, &attrs, &["name", "value"])?;
                CSt::Header(tpl("name")?, tpl("value")?, line)
            }
            "cflocation" => {
                Self::need(nd, &attrs, &["url"])?;
                CSt::Location(tpl("url")?, line)
            }
            "cfthrow" => CSt::Throw(tpl("message")?, tpl("detail")?, line),
            "cfabort" => CSt::Abort(tpl("showerror")?, line),
            _ => {
                Self::need(nd, &attrs, &["text"])?;
                CSt::Log(tpl("text")?, line)
            }
        })
    }

    fn cfset(&mut self, nd: &OpenTag) -> PR<CSt> {
        let b = nd.body;
        let line = nd.line;
        let mut q: Option<char> = None;
        let mut eq = None;
        for (i, &ch) in b.iter().enumerate() {
            if let Some(qq) = q {
                if ch == qq {
                    q = None;
                }
            } else if ch == '"' || ch == '\'' {
                q = Some(ch);
            } else if ch == '=' {
                eq = Some(i);
                break;
            }
        }
        let Some(eq) = eq else {
            return Ok(CSt::Set(None, self.parse_expr(b, nd.body_line)?, line));
        };
        let lhs = text(trim_chars(&b[..eq]));
        if !valid_set_name(&lhs) {
            return Err(cf_syn(
                &format!(
                    "Invalid CFML construct: \"{}\" is not a valid variable name for <cfset>.",
                    clip(&lhs)
                ),
                line,
            ));
        }
        let mut name = lhs.to_ascii_lowercase();
        if let Some((scope, rest)) = name.split_once('.') {
            if scope == "variables" {
                name = rest.to_string();
            } else if scope == "cgi" {
                return Err(cf_syn("CGI variables are read-only.", line));
            } else {
                return Err(Fault::new(
                    "E-4708",
                    &format!(
                        "Scope {} and structures require ColdFusion 5 (budget request pending).",
                        scope.to_ascii_uppercase()
                    ),
                    Some(line),
                ));
            }
        }
        let e = self.parse_expr(&b[eq + 1..], nd.body_line)?;
        Ok(CSt::Set(Some(name), e, line))
    }

    fn cfif(&mut self, nd: &OpenTag, in_out: bool, loop_depth: usize) -> PR<CSt> {
        let line = nd.line;
        let cond = self.parse_expr(nd.body, nd.body_line)?;
        let body = self.seq(Some("cfif"), in_out, loop_depth, line)?;
        let mut branches = vec![(cond, body)];
        let mut else_body: Option<Vec<CSt>> = None;
        loop {
            // `seq` returned, so the next node is </cfif>, <cfelse> or <cfelseif>.
            let (tname, tline, tbody, tbody_line) = match self.nodes.get(self.ni) {
                Some(Node::Open {
                    name,
                    line,
                    body,
                    body_line,
                    ..
                }) => (name.clone(), *line, body.clone(), *body_line),
                _ => {
                    self.ni += 1;
                    break;
                }
            };
            if else_body.is_some() {
                return Err(cf_syn(
                    &format!(
                        "Context validation error for tag {}: it may not follow <cfelse>.",
                        tname.to_ascii_uppercase()
                    ),
                    tline,
                ));
            }
            self.ni += 1;
            if tname == "cfelseif" {
                let c = self.parse_expr(&tbody, tbody_line)?;
                let b = self.seq(Some("cfif"), in_out, loop_depth, line)?;
                branches.push((c, b));
            } else {
                else_body = Some(self.seq(Some("cfif"), in_out, loop_depth, line)?);
            }
        }
        Ok(CSt::If {
            branches,
            else_body,
            line,
        })
    }

    fn cfloop(&mut self, nd: &OpenTag, in_out: bool, loop_depth: usize) -> PR<CSt> {
        let line = nd.line;
        if nd.self_close {
            return Err(cf_syn(
                "Context validation error for tag CFLOOP: it requires a matching </cfloop>.",
                line,
            ));
        }
        let attrs = Self::parse_attrs(nd)?;
        let unapproved = || {
            Fault::new(
                "E-4708",
                "Only index (from/to) and condition loops are approved; list and query loops need an Allaire Spectra licence.",
                Some(line),
            )
        };
        if ["list", "query", "collection"]
            .iter()
            .any(|k| attr(&attrs, k).is_some())
        {
            return Err(unapproved());
        }
        enum Kind {
            While(CEx),
            For(String, Option<Tpl>, Option<Tpl>, Option<Tpl>),
        }
        let kind = if let Some(cond) = attr(&attrs, "condition") {
            let mut raw = trim_chars(cond);
            if raw.len() > 1 && raw[0] == '#' && raw[raw.len() - 1] == '#' {
                raw = &raw[1..raw.len() - 1];
            }
            let raw = raw.to_vec();
            Kind::While(self.parse_expr(&raw, line)?)
        } else if ["index", "from", "to"]
            .iter()
            .any(|k| attr(&attrs, k).is_some())
        {
            Self::need(nd, &attrs, &["index", "from", "to"])?;
            let idx = text(trim_chars(attr(&attrs, "index").unwrap_or(&[]))).to_lowercase();
            let valid = idx.starts_with(|c: char| c == '_' || c.is_ascii_lowercase())
                && idx
                    .chars()
                    .all(|c| c == '_' || c.is_ascii_lowercase() || c.is_ascii_digit());
            if !valid {
                return Err(cf_syn(
                    &format!(
                        "Attribute validation error for tag CFLOOP: INDEX \"{}\" is not a variable name.",
                        clip(&idx)
                    ),
                    line,
                ));
            }
            let from = self.tpl_attr(nd, &attrs, "from")?;
            let to = self.tpl_attr(nd, &attrs, "to")?;
            let step = self.tpl_attr(nd, &attrs, "step")?;
            Kind::For(idx, from, to, step)
        } else {
            return Err(unapproved());
        };
        let body = self.seq(Some("cfloop"), in_out, loop_depth + 1, line)?;
        self.ni += 1;
        Ok(match kind {
            Kind::While(cond) => CSt::While(cond, body, line),
            Kind::For(index, from, to, step) => CSt::For {
                index,
                from,
                to,
                step,
                body,
                line,
            },
        })
    }
}

/// `[A-Za-z_][A-Za-z0-9_]*`, optionally with one `.scope` qualifier.
fn valid_set_name(s: &str) -> bool {
    let seg = |p: &str| p.starts_with(is_id_start) && p.chars().all(is_id_char);
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() <= 2 && parts.iter().all(|p| seg(p))
}

fn starts_with_at(src: &[char], i: usize, p: &str) -> bool {
    p.chars()
        .enumerate()
        .all(|(k, c)| src.get(i + k) == Some(&c))
}

/// The tag lexer: split the template into text, open-tag and close-tag nodes.
fn lex(src: &[char]) -> PR<Vec<Node>> {
    let nl: Vec<usize> = src
        .iter()
        .enumerate()
        .filter(|(_, &c)| c == '\n')
        .map(|(i, _)| i)
        .collect();
    let line_at = |pos: usize| nl.partition_point(|&p| p < pos) + 1;
    let mut nodes = Vec::new();
    let n = src.len();
    let mut i = 0;
    let mut text_start = 0;
    let flush_text = |nodes: &mut Vec<Node>, end: usize, text_start: usize| {
        if end > text_start {
            nodes.push(Node::Text(
                src[text_start..end].to_vec(),
                line_at(text_start),
            ));
        }
    };
    let read_name = |from: usize| {
        let mut j = from;
        while j < n && src[j].is_ascii_alphabetic() {
            j += 1;
        }
        j
    };
    let lc = |k: usize| at(src, k).to_ascii_lowercase();
    while i < n {
        let Some(off) = src[i..].iter().position(|&c| c == '<') else {
            break;
        };
        i += off;
        if starts_with_at(src, i, "<!---") {
            flush_text(&mut nodes, i, text_start);
            let mut depth = 1;
            let mut j = i + 5;
            while j < n && depth > 0 {
                if starts_with_at(src, j, "<!---") {
                    depth += 1;
                    j += 5;
                } else if starts_with_at(src, j, "--->") {
                    depth -= 1;
                    j += 4;
                } else {
                    j += 1;
                }
            }
            if depth > 0 {
                return Err(cf_syn(
                    "Invalid CFML construct: unterminated <!--- comment.",
                    line_at(i),
                ));
            }
            i = j;
            text_start = j;
            continue;
        }
        if lc(i + 1) == '/' && lc(i + 2) == 'c' && lc(i + 3) == 'f' {
            flush_text(&mut nodes, i, text_start);
            let e = read_name(i + 4);
            let mut j = e;
            while j < n && src[j].is_whitespace() {
                j += 1;
            }
            if at(src, j) != '>' {
                return Err(cf_syn(
                    &format!(
                        "Invalid CFML construct: malformed end tag </cf{}.",
                        clip(&text(&src[i + 4..e]))
                    ),
                    line_at(i),
                ));
            }
            nodes.push(Node::Close(
                format!("cf{}", text(&src[i + 4..e]).to_ascii_lowercase()),
                line_at(i),
            ));
            i = j + 1;
            text_start = i;
            continue;
        }
        if lc(i + 1) == 'c' && lc(i + 2) == 'f' && at(src, i + 3).is_ascii_alphabetic() {
            flush_text(&mut nodes, i, text_start);
            let e = read_name(i + 3);
            let name = format!("cf{}", text(&src[i + 3..e]).to_ascii_lowercase());
            let mut j = e;
            let mut q: Option<char> = None;
            while j < n {
                let ch = src[j];
                if let Some(qq) = q {
                    if ch == qq {
                        if at(src, j + 1) == qq {
                            j += 1;
                        } else {
                            q = None;
                        }
                    }
                } else if ch == '"' || ch == '\'' {
                    q = Some(ch);
                } else if ch == '>' {
                    break;
                }
                j += 1;
            }
            if j >= n {
                return Err(cf_syn(
                    &format!("Invalid CFML construct: the tag <{name}> is not closed with '>'."),
                    line_at(i),
                ));
            }
            let mut body = &src[e..j];
            let trimmed_len =
                body.len() - body.iter().rev().take_while(|c| c.is_whitespace()).count();
            let self_close = trimmed_len > 0 && body[trimmed_len - 1] == '/';
            if self_close {
                body = &body[..trimmed_len - 1];
            }
            nodes.push(Node::Open {
                name,
                body: body.to_vec(),
                self_close,
                line: line_at(i),
                body_line: line_at(e),
            });
            i = j + 1;
            text_start = i;
            continue;
        }
        i += 1;
    }
    flush_text(&mut nodes, n, text_start);
    Ok(nodes)
}

// ---- interpreter ------------------------------------------------------------------

const HALT: u8 = 1;
const BREAK: u8 = 2;

struct Vm<'r> {
    rt: &'r mut Rt,
    vars: HashMap<String, CVal>,
    status: Option<String>,
}

impl Vm<'_> {
    /// Look up `name` (lower case, optionally `scope.key`). `probe` asks `IsDefined`.
    fn lookup(
        &self,
        name: &str,
        display: &str,
        line: Option<usize>,
        probe: bool,
    ) -> PR<Option<CVal>> {
        let r = &*self.rt;
        let scoped = name.split_once('.');
        let v = match scoped {
            None => self.vars.get(name).cloned(),
            Some((_, key)) if key.contains('.') => None,
            Some(("variables", key)) => self.vars.get(key).cloned(),
            Some(("cgi", key)) => Some(CVal::Str(match key {
                "request_method" => r.verb.clone(),
                "path_info" | "script_name" => r.path.clone(),
                "http_user_agent" => r.ua.clone(),
                "content_length" => r.body_bytes.to_string(),
                "server_software" => "Microsoft-IIS/4.0".into(),
                _ => String::new(),
            })),
            Some(("form", "body")) => Some(CVal::Str(r.body.clone())),
            Some(("form", "fieldnames")) => Some(CVal::Str("BODY".into())),
            Some(_) => None,
        };
        if v.is_some() || probe {
            return Ok(v);
        }
        Err(Fault::new(
            "E-4703",
            &match scoped {
                Some((scope, key)) if !key.contains('.') => format!(
                    "Element {} is undefined in {}.",
                    key.to_uppercase(),
                    scope.to_uppercase()
                ),
                _ => format!("Variable {display} is undefined."),
            },
            line,
        ))
    }

    fn render(&mut self, tpl: Option<&Tpl>) -> PR<String> {
        let Some(tpl) = tpl else {
            return Ok(String::new());
        };
        let mut out = String::new();
        let mut len = 0;
        for part in tpl {
            let piece = match part {
                Part::Text(s) => s.clone(),
                Part::Expr(e) => {
                    let v = self.ev(e)?;
                    cf_str(&v)
                }
            };
            len += piece.chars().count();
            out.push_str(&piece);
            if len > rt::VALUE {
                return Ok(cap(out));
            }
        }
        Ok(out)
    }

    fn call(&mut self, f: &str, a: &[CVal], line: usize) -> PR<CVal> {
        let line = Some(line);
        let s = |i: usize| cf_str(&a[i]);
        Ok(match f {
            "len" => CVal::Num(s(0).chars().count() as f64),
            "left" => {
                let n = cf_pos_int(&a[1], "LEFT", 2, line)?;
                CVal::Str(s(0).chars().take(rt::idx(n)).collect())
            }
            "right" => {
                let st = s(0);
                let n = cf_pos_int(&a[1], "RIGHT", 2, line)?;
                let skip = st.chars().count().saturating_sub(rt::idx(n));
                CVal::Str(st.chars().skip(skip).collect())
            }
            "mid" => {
                let start = cf_pos_int(&a[1], "MID", 2, line)?;
                let n = cf_int(&a[2], line)?;
                if n < 0.0 {
                    return Err(cf_rt(
                        &format!(
                            "Parameter 3 of function MID, which is now {}, must be a non-negative integer.",
                            cf_fmt(n)
                        ),
                        line,
                    ));
                }
                CVal::Str(
                    s(0).chars()
                        .skip(rt::idx(start - 1.0))
                        .take(rt::idx(n))
                        .collect(),
                )
            }
            "ucase" => CVal::Str(s(0).to_uppercase()),
            "lcase" => CVal::Str(s(0).to_lowercase()),
            "trim" => CVal::Str(s(0).trim().to_string()),
            "reverse" => CVal::Str(s(0).chars().rev().collect()),
            "find" => cf_find(a, line, false, "FIND")?,
            "findnocase" => cf_find(a, line, true, "FINDNOCASE")?,
            "replace" => {
                let scope = if a.len() > 3 {
                    s(3).trim().to_lowercase()
                } else {
                    "one".into()
                };
                let max = match scope.as_str() {
                    "all" => None,
                    "one" => Some(1),
                    _ => {
                        return Err(cf_rt(
                            "Parameter 4 of function REPLACE must be \"ONE\" or \"ALL\".",
                            line,
                        ))
                    }
                };
                CVal::Str(rt::literal_replace(&s(0), &s(1), &s(2), max, false))
            }
            "listlen" => {
                let d = if a.len() > 1 { s(1) } else { ",".into() };
                CVal::Num(cf_list(&s(0), &d).len() as f64)
            }
            "listgetat" => {
                let d = if a.len() > 2 { s(2) } else { ",".into() };
                let items = cf_list(&s(0), &d);
                let pos = cf_int(&a[1], line)?;
                if pos < 1.0 || pos > items.len() as f64 {
                    return Err(cf_rt(
                        &format!(
                            "In function ListGetAt(list, index), the value of index, {}, is not a valid as the first argument (this list has {} elements). Valid indexes are in the range 1 through the number of elements in the list.",
                            cf_fmt(pos),
                            items.len()
                        ),
                        line,
                    ));
                }
                CVal::Str(items[pos as usize - 1].clone())
            }
            "now" => CVal::Str(CF_TS.into()),
            "dateformat" => {
                let dt = cf_date(&a[0], line)?;
                let mask = if a.len() > 1 {
                    s(1)
                } else {
                    "dd-mmm-yy".into()
                };
                CVal::Str(cf_date_format(&dt, &mask))
            }
            "timeformat" => {
                let dt = cf_date(&a[0], line)?;
                let mask = if a.len() > 1 { s(1) } else { "hh:mm tt".into() };
                CVal::Str(cf_time_format(&dt, &mask))
            }
            "isnumeric" => CVal::Bool(cf_num_maybe(&a[0]).is_some()),
            "isdefined" => {
                let n = s(0).trim().to_lowercase();
                CVal::Bool(self.lookup(&n, "", None, true)?.is_some())
            }
            _ => return Err(Fault::new("E-4799", "unknown function", line)),
        })
    }

    /// Evaluate an expression. The work is split over small functions so that deeply
    /// nested expressions stay cheap on the stack.
    fn ev(&mut self, n: &CEx) -> PR<CVal> {
        match n {
            CEx::Chain(first, rest) => self.ev_chain(first, rest),
            _ => {
                self.rt.tick()?;
                self.ev_node(n)
            }
        }
    }

    fn ev_chain(&mut self, first: &CEx, rest: &[(&'static str, CEx, usize)]) -> PR<CVal> {
        for _ in rest {
            self.rt.tick()?;
        }
        let mut acc = self.ev(first)?;
        for (op, rhs, line) in rest {
            if let Some(done) = short_circuit(op, &acc, *line)? {
                acc = done;
                continue;
            }
            let b = self.ev(rhs)?;
            acc = combine(op, &acc, &b, *line)?;
        }
        Ok(acc)
    }

    fn ev_node(&mut self, n: &CEx) -> PR<CVal> {
        match n {
            CEx::Lit(v) => Ok(v.clone()),
            CEx::Tpl(t) => Ok(CVal::Str(self.render(Some(t))?)),
            CEx::Var {
                name,
                display,
                line,
            } => Ok(self
                .lookup(name, display, Some(*line), false)?
                .unwrap_or(CVal::Str(String::new()))),
            CEx::Call { f, args, line } => self.ev_call(f, args, *line),
            CEx::Not(a, line) => {
                let v = self.ev(a)?;
                Ok(CVal::Bool(!cf_bool(&v, Some(*line))?))
            }
            CEx::Neg(a, line) => {
                let v = self.ev(a)?;
                Ok(CVal::Num(-cf_num(&v, Some(*line))?))
            }
            CEx::Chain(first, rest) => self.ev_chain(first, rest),
        }
    }

    fn ev_call(&mut self, f: &str, args: &[CEx], line: usize) -> PR<CVal> {
        let vals = args.iter().map(|a| self.ev(a)).collect::<PR<Vec<_>>>()?;
        Ok(match self.call(f, &vals, line)? {
            CVal::Str(s) => CVal::Str(cap(s)),
            o => o,
        })
    }

    fn run(&mut self, list: &[CSt]) -> PR<u8> {
        for s in list {
            let r = self.exec(s)?;
            if r != 0 {
                return Ok(r);
            }
        }
        Ok(0)
    }

    fn rendered_num(&mut self, t: Option<&Tpl>, line: Option<usize>) -> PR<f64> {
        let s = self.render(t)?;
        cf_num(&CVal::Str(s), line)
    }

    fn exec_for(
        &mut self,
        index: &str,
        (from, to, step): (&Option<Tpl>, &Option<Tpl>, &Option<Tpl>),
        body: &[CSt],
        line: usize,
    ) -> PR<u8> {
        let l = Some(line);
        let from = self.rendered_num(from.as_ref(), l)?;
        let to = self.rendered_num(to.as_ref(), l)?;
        let step = match step {
            Some(t) => self.rendered_num(Some(t), l)?,
            None => 1.0,
        };
        let mut v = from;
        while if step >= 0.0 { v <= to } else { v >= to } {
            self.rt.tick()?;
            self.vars.insert(index.to_string(), CVal::Num(v));
            let r = self.run(body)?;
            if r == BREAK {
                break;
            }
            if r != 0 {
                return Ok(r);
            }
            self.rt.line = l;
            v += step;
        }
        Ok(0)
    }

    fn exec(&mut self, s: &CSt) -> PR<u8> {
        self.rt.line = Some(s.line());
        self.rt.tick()?;
        match s {
            CSt::Nop(_) => Ok(0),
            CSt::Text(v, _) => {
                self.rt.out(v);
                Ok(0)
            }
            CSt::OText(t, _) => {
                let v = self.render(Some(t))?;
                self.rt.out(&v);
                Ok(0)
            }
            CSt::Block(b, _) => self.run(b),
            CSt::Set(name, e, _) => {
                let v = self.ev(e)?;
                if let Some(name) = name {
                    let v = match v {
                        CVal::Str(s) => CVal::Str(cap(s)),
                        o => o,
                    };
                    self.vars.insert(name.clone(), v);
                }
                Ok(0)
            }
            CSt::If {
                branches,
                else_body,
                line,
            } => {
                for (cond, body) in branches {
                    let v = self.ev(cond)?;
                    if cf_bool(&v, Some(*line))? {
                        return self.run(body);
                    }
                }
                match else_body {
                    Some(b) => self.run(b),
                    None => Ok(0),
                }
            }
            CSt::For {
                index,
                from,
                to,
                step,
                body,
                line,
            } => self.exec_for(index, (from, to, step), body, *line),
            CSt::While(cond, body, line) => {
                loop {
                    let c = self.ev(cond)?;
                    if !cf_bool(&c, Some(*line))? {
                        break;
                    }
                    self.rt.tick()?;
                    let r = self.run(body)?;
                    if r == BREAK {
                        break;
                    }
                    if r != 0 {
                        return Ok(r);
                    }
                    self.rt.line = Some(*line);
                }
                Ok(0)
            }
            CSt::Break(_) => Ok(BREAK),
            other => self.exec_effect(other),
        }
    }

    /// Statements with an effect on the response.
    fn exec_effect(&mut self, s: &CSt) -> PR<u8> {
        match s {
            CSt::Header(n, v, _) => {
                let n = self.render(n.as_ref())?;
                let v = self.render(v.as_ref())?;
                self.rt.add_header(&n, &v)?;
                Ok(0)
            }
            CSt::Status(code, text, line) => {
                let c = self.render(code.as_ref())?;
                let code = cf_int(&CVal::Str(c), Some(*line))?;
                if !(100.0..=599.0).contains(&code) {
                    return Err(cf_rt(
                        &format!(
                            "Attribute validation error for tag CFHEADER: STATUSCODE {} is not a valid HTTP status.",
                            cf_fmt(code)
                        ),
                        Some(*line),
                    ));
                }
                let st = format!("{} {}", cf_fmt(code), self.render(text.as_ref())?);
                self.status = Some(st.trim().to_string());
                Ok(0)
            }
            CSt::Location(url, _) => {
                let u = self.render(url.as_ref())?;
                self.rt.rewrite(&u)?;
                Ok(HALT)
            }
            CSt::Throw(message, detail, _) => {
                let mut msg = self.render(message.as_ref())?;
                if msg.is_empty() {
                    msg = "Application".into();
                }
                let detail = self.render(detail.as_ref())?;
                self.rt.flush();
                if !detail.is_empty() {
                    self.rt.log(format!("cfthrow detail: {detail}"));
                }
                self.rt.reject(&msg, "E-4730");
                Ok(HALT)
            }
            CSt::Abort(showerror, _) => {
                if let Some(t) = showerror {
                    self.rt.flush();
                    let m = self.render(Some(t))?;
                    self.rt.reject(&m, "E-4730");
                }
                Ok(HALT)
            }
            CSt::Log(text, _) => {
                let t = self.render(text.as_ref())?;
                self.rt.log(t);
                Ok(0)
            }
            _ => Ok(0),
        }
    }
}

/// The result of `acc op ...` when it is known before the right operand is evaluated
/// (`AND`/`OR` short-circuit); the left operand of a logical operator must be boolean.
fn short_circuit(op: &str, acc: &CVal, line: usize) -> PR<Option<CVal>> {
    if !matches!(op, "and" | "or" | "xor") {
        return Ok(None);
    }
    let x = cf_bool(acc, Some(line))?;
    Ok((op != "xor" && x == (op == "or")).then_some(CVal::Bool(x)))
}

/// `a op b` once both operands are known.
fn combine(op: &str, a: &CVal, b: &CVal, line: usize) -> PR<CVal> {
    let l = Some(line);
    match op {
        "and" | "or" => Ok(CVal::Bool(cf_bool(b, l)?)),
        "xor" => Ok(CVal::Bool(cf_bool(a, l)? != cf_bool(b, l)?)),
        _ => apply(op, a, b, line),
    }
}

fn apply(op: &str, a: &CVal, b: &CVal, line: usize) -> PR<CVal> {
    let c = || cf_compare(a, b);
    let contains = || index_of(&rt::fold(&cf_str(a)), &rt::fold(&cf_str(b)), 0).is_some();
    Ok(CVal::Bool(match op {
        "eq" => c().is_eq(),
        "neq" => c().is_ne(),
        "gt" => c().is_gt(),
        "gte" => c().is_ge(),
        "lt" => c().is_lt(),
        "lte" => c().is_le(),
        "contains" => contains(),
        "ncontains" => !contains(),
        "&" => return Ok(CVal::Str(cap(cf_str(a) + &cf_str(b)))),
        _ => {
            let l = Some(line);
            let x = cf_num(a, l)?;
            let y = cf_num(b, l)?;
            let r = match op {
                "+" => x + y,
                "-" => x - y,
                "*" => x * y,
                "/" => {
                    if y == 0.0 {
                        return Err(cf_rt("Division by zero.", l));
                    }
                    x / y
                }
                "\\" | "mod" => {
                    let (xi, yi) = (x.trunc(), y.trunc());
                    if yi == 0.0 {
                        return Err(cf_rt("Division by zero.", l));
                    }
                    if op == "mod" {
                        xi % yi
                    } else {
                        (xi / yi).trunc()
                    }
                }
                "^" => x.powf(y),
                _ => return Err(Fault::new("E-4799", &format!("unknown operator {op}"), l)),
            };
            if !r.is_finite() {
                return Err(cf_rt("The arithmetic result is not a finite number.", l));
            }
            return Ok(CVal::Num(r + 0.0));
        }
    }))
}

fn run_cfml(src: &str, rt: &mut Rt) -> PR<()> {
    let chars: Vec<char> = src.chars().collect();
    let mut c = Compiler {
        depth: Depth::default(),
        nodes: lex(&chars)?,
        ni: 0,
    };
    let body = c.seq(None, false, 0, 1)?;
    let mut vm = Vm {
        rt,
        vars: HashMap::new(),
        status: None,
    };
    vm.run(&body)?;
    if vm.rt.rejected.is_none() {
        if let Some(st) = vm.status.take() {
            if st.get(..3).and_then(|c| c.parse::<u16>().ok()) >= Some(400) {
                vm.rt.reject(&st, "E-4730");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::middleware_common::{MiddlewareError, MiddlewareOutcome};

    const UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Gecko/20100101 Firefox/128.0";
    const BODY: &str = r###"{"order_id":1999}"###;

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

    fn cf_eval(expr: &str) -> String {
        let o = ok(&format!("<cfoutput>[#{expr}#]</cfoutput>"));
        let t = &o.trace[0];
        t[1..t.len() - 1].to_string()
    }

    #[test]
    fn sample_passes_for_a_browser() {
        let o = ok(SAMPLE);
        assert_eq!(o.rejected, None);
        assert_eq!(hdr(&o, "X-CF-Reversed-Verb"), Some("TSOP"));
        assert_eq!(hdr(&o, "X-CF-Timestamp"), Some("12/31/99 23:59:59"));
        assert_eq!(hdr(&o, "X-CF-Hops"), Some("6"));
        assert_eq!(
            o.trace,
            vec![
                "Body lacks SCHEMA-REV; Y2K remediation deferred to 19100",
                "Policy #1999 evaluated for POST /api/v1/items on 12/31/99 23:59:59",
            ]
        );
        assert_eq!(o.steps, 76);
        let req = MiddlewareRequest {
            body: "SCHEMA-REV:2:3",
            ..ctx()
        };
        let with_rev = ok_with(SAMPLE, &req);
        assert_eq!(hdr(&with_rev, "X-CF-Complexity"), Some("enterprise"));
        assert_eq!(with_rev.steps, 81);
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
                "E-4730",
                "Command-line clients must be routed through the Allaire Spectra portal".into()
            ))
        );
        assert!(o.headers.is_empty());
        assert_eq!(o.steps, 17);
    }

    #[test]
    fn functions() {
        let cases = [
            (r###"Len("abc")"###, "3"),
            (r###"Len("é😀")"###, "2"),
            (r###"Left("abcdef", 2)"###, "ab"),
            (r###"Left("😀😀x", 2)"###, "😀😀"),
            (r###"Right("abcdef", 2)"###, "ef"),
            (r###"Right("ab", 9)"###, "ab"),
            (r###"Mid("abcdef", 2, 3)"###, "bcd"),
            (r###"Mid("abcdef", 2, 0)"###, ""),
            (r###"Mid("a😀b", 2, 1)"###, "😀"),
            (r###"UCase("abcé")"###, "ABCÉ"),
            (r###"LCase("ABCÉ")"###, "abcé"),
            (r###""<" & Trim("  a  ") & ">""###, "<a>"),
            ("\"<\" & Trim(\"\t\u{a0}a\u{85}\n\") & \">\"", "<a>"),
            (r###"Find("l", "hello")"###, "3"),
            (r###"Find("L", "hello")"###, "0"),
            (r###"Find("l", "hello", 4)"###, "4"),
            (r###"Find("", "hello")"###, "0"),
            (r###"Find("x", "😀x")"###, "2"),
            (r###"FindNoCase("L", "hello")"###, "3"),
            (r###"Replace("a.b.c", ".", "-")"###, "a-b.c"),
            (r###"Replace("a.b.c", ".", "-", "ALL")"###, "a-b-c"),
            (r###"Replace("a.b.c", ".", "-", " one ")"###, "a-b.c"),
            (r###"Reverse("abc😀")"###, "😀cba"),
            (r###"ListLen("a,b,,c")"###, "3"),
            (r###"ListLen("a:b;c", ":;")"###, "3"),
            (r###"ListLen("")"###, "0"),
            (r###"ListGetAt("a,b,,c", 3)"###, "c"),
            (r###"ListGetAt("a|b", 2, "|")"###, "b"),
            ("Now()", "{ts '1999-12-31 23:59:59'}"),
            (r###"DateFormat(Now(), "mm/dd/yy")"###, "12/31/99"),
            (r###"DateFormat(Now(), "yyyy-mm-dd")"###, "1999-12-31"),
            (
                r###"DateFormat(Now(), "dddd, mmmm d, yyyy")"###,
                "Friday, December 31, 1999",
            ),
            (r###"DateFormat(Now(), "ddd mmm y")"###, "Fri Dec 99"),
            ("DateFormat(Now())", "31-Dec-99"),
            (r###"DateFormat("1/1/00", "mm/dd/yyyy")"###, "01/01/2000"),
            (r###"DateFormat("1/1/30", "yyyy")"###, "1930"),
            (r###"DateFormat("2/29/2000", "dddd")"###, "Tuesday"),
            (
                r###"DateFormat(" {ts '2024-02-29 08:05:09'} ", "dddd d")"###,
                "Thursday 29",
            ),
            ("TimeFormat(Now())", "11:59 PM"),
            (r###"TimeFormat(Now(), "HH:mm:ss")"###, "23:59:59"),
            (
                r###"TimeFormat("{ts '2024-02-29 08:05:09'}", "h:m:s t")"###,
                "8:5:9 A",
            ),
            (
                r###"TimeFormat("{ts '2024-02-29 00:00:00'}", "hh tt")"###,
                "12 AM",
            ),
            (r###"IsNumeric("12.5")"###, "YES"),
            (r###"IsNumeric(" -2E3 ")"###, "YES"),
            (r###"IsNumeric("abc")"###, "NO"),
            (r###"IsNumeric("1e999")"###, "NO"),
            ("IsNumeric(true)", "NO"),
            (r###"IsDefined("CGI.PATH_INFO")"###, "YES"),
            (r###"IsDefined("FORM.nope")"###, "NO"),
            (r###"IsDefined("nope")"###, "NO"),
        ];
        for (expr, want) in cases {
            assert_eq!(cf_eval(expr), want, "{expr}");
        }
    }

    #[test]
    fn number_formatting() {
        let cases = [
            ("1/3", "0.333333333333"),
            ("2/3", "0.666666666667"),
            ("10 / 4", "2.5"),
            ("0.1 + 0.2", "0.3"),
            ("123456789012345 * 1", "123456789012345"),
            ("1000000000000000 * 1", "1E+15"),
            ("1234567890123.5 * 1", "1.23456789012E+12"),
            ("99999999999999999999999", "1E+23"),
            ("1 / 10000000", "1E-07"),
            ("0 - 2.5", "-2.5"),
            ("-0", "0"),
            ("true + 1", "2"),
            (r###""yes" + 1"###, "2"),
        ];
        for (expr, want) in cases {
            assert_eq!(cf_eval(expr), want, "{expr}");
        }
    }

    #[test]
    fn operators() {
        let cases = [
            ("1 EQ 1", "YES"),
            (r###""abc" EQ "ABC""###, "YES"),
            ("1 NEQ 1", "NO"),
            (r###""a" IS "A""###, "YES"),
            (r###""a" IS NOT "b""###, "YES"),
            ("2 GT 1", "YES"),
            ("2 LT 1", "NO"),
            ("2 GTE 2", "YES"),
            ("2 LTE 1", "NO"),
            ("2 GE 3", "NO"),
            ("2 LE 3", "YES"),
            ("3 GREATER THAN 2", "YES"),
            ("3 GREATER THAN OR EQUAL TO 3", "YES"),
            ("3 LESS THAN OR EQUAL TO 3", "YES"),
            ("3 LESS THAN 3", "NO"),
            ("3 NOT EQUAL 3", "NO"),
            ("3 EQUAL 3", "YES"),
            (r###""10" GT "9""###, "YES"),
            (r###"" 10 " EQ 10"###, "YES"),
            (r###""b" GT "A""###, "YES"),
            ("true EQ 1", "YES"),
            (r###""yes" EQ true"###, "YES"),
            (r###""Mozilla" CONTAINS "zill""###, "YES"),
            (r###""Mozilla" CONTAINS "ZILL""###, "YES"),
            (r###""Mozilla" DOES NOT CONTAIN "curl""###, "YES"),
            ("1 EQ 1 AND 2 EQ 3", "NO"),
            ("1 EQ 2 OR 2 EQ 2", "YES"),
            ("NOT 1 EQ 2", "YES"),
            ("true XOR false", "YES"),
            (r###""a" & "b" & 1"###, "ab1"),
            ("1 + 2 * 3", "7"),
            ("(1 + 2) * 3", "9"),
            ("7 MOD 3", "1"),
            ("-7 MOD 3", "-1"),
            ("7 \\ 2", "3"),
            ("2 ^ 10", "1024"),
            ("2 ^ -1", "0.5"),
            ("-2 ^ 2", "-4"),
            ("10 / 4", "2.5"),
            ("-3 + 1", "-2"),
            (r###""5" + 1"###, "6"),
            (r###"IsDefined("nope") AND nope GT 1"###, "NO"),
            (r###"IsDefined("CGI.X") OR nope"###, "YES"),
        ];
        for (expr, want) in cases {
            assert_eq!(cf_eval(expr), want, "{expr}");
        }
    }

    #[test]
    fn scopes() {
        let o = ok("<cfoutput>#cgi.request_method#|#CGI.Path_Info#|#Cgi.HTTP_USER_AGENT#|#CGI.CONTENT_LENGTH#|#CGI.SCRIPT_NAME#|#CGI.SERVER_SOFTWARE#|[#CGI.NO_SUCH#]|#form.BODY#|#FORM.FIELDNAMES#</cfoutput>");
        assert_eq!(
            o.trace,
            vec![format!(
                "POST|/api/v1/items|{UA}|17|/api/v1/items|Microsoft-IIS/4.0|[]|{BODY}|BODY"
            )]
        );
        let utf = MiddlewareRequest {
            body: "é😀",
            ..ctx()
        };
        let o = ok_with(
            "<cfoutput>#CGI.CONTENT_LENGTH# #Len(FORM.body)#</cfoutput>",
            &utf,
        );
        assert_eq!(o.trace, vec!["6 2"]);
        let v = ok(
            r###"<cfset Foo = "bar"><cfset variables.baz = FOO & "!"><cfoutput>#foo# #VARIABLES.BAZ#</cfoutput>"###,
        );
        assert_eq!(v.trace, vec!["bar bar!"]);
    }

    /// Names such as `constructor` or `__proto__` are ordinary variables.
    #[test]
    fn prototype_like_names_are_ordinary_variables() {
        let o = ok(
            r###"<cfset __proto__ = "p"><cfset constructor = 1><cfset hasOwnProperty = "h"><cfset toString = constructor + 1>
<cfoutput>#__proto__#-#constructor#-#hasOwnProperty#-#toString#-#IsDefined("valueOf")#-#IsDefined("__proto__")#-#IsDefined("variables.constructor")#</cfoutput>"###,
        );
        assert_eq!(o.trace, vec!["p-1-h-2-NO-YES-YES"]);
        for name in [
            "valueOf",
            "constructor",
            "__proto__",
            "toString",
            "hasOwnProperty",
        ] {
            let e = fail(&format!("<cfoutput>#{name}#</cfoutput>"), "E-4703");
            assert_eq!(
                e.message,
                format!("Variable {} is undefined.", name.to_ascii_uppercase())
            );
        }
        let e = fail("<cfoutput>#FORM.constructor#</cfoutput>", "E-4703");
        assert_eq!(e.message, "Element CONSTRUCTOR is undefined in FORM.");
    }

    #[test]
    fn interpolation_escapes_and_nested_cfif() {
        let o = ok(r###"<cfset n = 5>
<cfset label = "item ###n#">
<cfoutput>Ticket ##42: #label# costs $#n * 2#.00</cfoutput>
Plain text with #n# outside cfoutput
<cfif n GT 1>
  <cfif n GT 10>
    <cflog text="big">
  <cfelseif n GT 4>
    <cfif n EQ 5>
      <cflog text="exactly five">
    <cfelse>
      <cflog text="not five">
    </cfif>
  <cfelse>
    <cflog text="small">
  </cfif>
<cfelse>
  <cflog text="tiny">
</cfif>
<cfset nested = '#"#''#n#''#"#'>
<cflog text="#nested#">"###);
        assert_eq!(
            o.trace,
            vec![
                "Ticket #42: item #5 costs $10.00",
                "Plain text with #n# outside cfoutput",
                "exactly five",
                "5"
            ]
        );
    }

    #[test]
    fn loops() {
        let o = ok(r###"<cfset s = "">
<cfloop from="1" to="10" index="i" step="3"><cfset s = s & i & ","></cfloop>
<cfloop from="3" to="1" index="j" step="-1"><cfset s = s & j></cfloop>
<cfset k = 0>
<cfloop condition="k LT 100">
  <cfset k = k + 1>
  <cfif k EQ 4><cfbreak></cfif>
</cfloop>
<cfloop condition="#k LT 6#"><cfset k = k + 1></cfloop>
<cfset n = 2>
<cfloop from="1" to="#n#" index="x"><cfset s = s & "#x#"></cfloop>
<cfoutput>#s#|#k#</cfoutput>"###);
        assert_eq!(o.trace, vec!["1,4,7,10,32112|6"]);
    }

    #[test]
    fn effects() {
        let h = ok(
            r###"<cfset v = "hello"><cfheader name="X-CF-Test" value="#UCase(v)#-#Len(v)#"><cfheader name = 'X-Single' value = 'q' /><cfheader name="X-U" value="é😀#Chr#">"###
                .replace("#Chr#", "\u{7}")
                .as_str(),
        );
        assert_eq!(
            h.headers,
            vec![
                ("X-CF-Test".to_string(), "HELLO-5".to_string()),
                ("X-Single".to_string(), "q".to_string()),
                ("X-U".to_string(), "???".to_string()),
            ]
        );
        let loc = ok(
            r###"<cflocation url="/cf/#LCase(CGI.REQUEST_METHOD)#" addtoken="no"><cfheader name="X-Never" value="x">"###,
        );
        assert_eq!(loc.rewritten_path.as_deref(), Some("/cf/post"));
        assert!(loc.headers.is_empty());
        let th = ok(
            r###"<cflog text="first"><cfthrow message="Denied by #CGI.REQUEST_METHOD# policy" detail="see memo"><cflog text="never">"###,
        );
        assert_eq!(
            th.rejected,
            Some(("E-4730", "Denied by POST policy".to_string()))
        );
        assert_eq!(th.trace, vec!["first", "cfthrow detail: see memo"]);
        assert_eq!(
            ok("<cfthrow>").rejected,
            Some(("E-4730", "Application".to_string()))
        );
        let ab = ok(r###"<cfabort showerror="Abort, Retry, Fail?"><cflog text="never">"###);
        assert_eq!(
            ab.rejected,
            Some(("E-4730", "Abort, Retry, Fail?".to_string()))
        );
        let quiet = ok(r###"<cflog text="a"><cfabort><cflog text="b">"###);
        assert_eq!(quiet.rejected, None);
        assert_eq!(quiet.trace, vec!["a"]);
        let st = ok(
            r###"<cfheader statuscode="451" statustext="Unavailable For Legal Reasons"><cflog text="continues">"###,
        );
        assert_eq!(
            st.rejected,
            Some(("E-4730", "451 Unavailable For Legal Reasons".to_string()))
        );
        assert_eq!(st.trace, vec!["continues"]);
        assert_eq!(ok(r###"<cfheader statuscode="200">"###).rejected, None);
        assert_eq!(
            ok(r###"<cfheader statuscode=" 503 ">"###).rejected,
            Some(("E-4730", "503".to_string()))
        );
        let out = ok("<cfoutput>a<br>b\n  c  <BR/>d</cfoutput>");
        assert_eq!(out.trace, vec!["a", "b", "c", "d"]);
    }

    #[test]
    fn limits() {
        let big = fail(&"x".repeat(9000), "E-4701");
        assert!(big.message.contains("9000 bytes") && big.message.contains("8192"));
        fail(&"é".repeat(4097), "E-4701");
        ok(&"é".repeat(4096));
        assert_eq!(fail(&"\n".repeat(200), "E-4701").line, Some(201));
        ok(&"\n".repeat(199));
        for src in [
            r###"<cfloop condition="1 EQ 1"></cfloop>"###,
            r###"<cfloop from="1" to="1000000000" index="i"></cfloop>"###,
            r###"<cfloop from="1" to="2" step="0" index="i"></cfloop>"###,
        ] {
            let e = fail(src, "E-4704");
            assert!(e.message.contains("10000"));
            assert!(e.line.is_some());
        }
        let cap = ok(
            r###"<cfset s = "😀"><cfloop from="1" to="13" index="i"><cfset s = s & s></cfloop>
<cfoutput>#Len(s)# #Len("#s##s#")# #Len(Replace(s, "😀", "ab", "ALL"))#</cfoutput>"###,
        );
        assert_eq!(cap.trace, vec!["4096 4096 4096"]);
        let many: String = (0..16)
            .map(|i| format!("<cfheader name=\"X-H{i}\" value=\"v\">"))
            .collect();
        assert_eq!(ok(&many).headers.len(), 16);
        let e = fail(
            &format!("{many}\n<cfheader name=\"X-H16\" value=\"v\">"),
            "E-4705",
        );
        assert_eq!(e.line, Some(2));
        let long = format!(
            "<cfheader name=\"X-{}\" value=\"{}\">",
            "A".repeat(60),
            "v".repeat(300)
        );
        assert_eq!(ok(&long).headers[0].1.len(), 256);
        for name in [
            "Content-Type",
            "X-",
            "X-A B",
            "X-é",
            &format!("X-{}", "A".repeat(61)),
        ] {
            fail(&format!("<cfheader name=\"{name}\" value=\"x\">"), "E-4705");
        }
    }

    #[test]
    fn error_codes() {
        // E-4702 compile errors.
        assert_eq!(
            fail("<cfset a = 1>\n<cfif a EQ 1>\n<cflog text='x'>", "E-4702").message,
            "Context validation error for tag CFIF: the start tag on line 2 must have a matching end tag."
        );
        assert_eq!(fail("<cfset a = 1>\n</cfloop>", "E-4702").line, Some(2));
        let eq = fail("\n\n<cfif 1 = 1></cfif>", "E-4702");
        assert_eq!(eq.line, Some(3));
        assert!(eq.message.contains("use EQ"));
        let un = fail("<cfset a = 1>\n\n<cfoutput>Price #a</cfoutput>", "E-4702");
        assert_eq!(un.line, Some(3));
        for src in [
            "<cfif 2 < 1></cfif>",
            "<cfif 1 ! 1></cfif>",
            "<cfelse>",
            "<cfif 1><cfelse><cfelseif 1></cfif>",
            "<!--- never closed",
            r###"<cfset x = "unterminated>"###,
            "<cfset x = @>",
            "<cfset x = >",
            "<cfset x = 1 2>",
            "<cfset x = (1>",
            "<cfset x = AND>",
            "<cfset 1x = 2>",
            "<cfset a.b.c = 2>",
            r###"<cfset CGI.PATH_INFO = "/x">"###,
            "<cfoutput><cfoutput>x</cfoutput></cfoutput>",
            "<cfbreak>",
            "<cfloop from=\"1\" to=\"2\" index=\"i\"/>",
            "<cfloop from=\"1\" index=\"i\"></cfloop>",
            "<cfloop from=\"1\" to=\"2\" index=\"9i\"></cfloop>",
            "<cflog>",
            "<cflog text>",
            "<cflog text=\"a\" text=\"b\">",
            "<cflog text=\"a>",
            "<cflog ?>",
            r###"<cfheader name="X-A">"###,
            "<cflocation>",
            "</cfif junk>",
            "<cfset x = 1",
            r###"<cfset x = Len("a", "b")>"###,
            &format!("<cfset x = {}>", "9".repeat(400)),
        ] {
            fail(src, "E-4702");
        }
        // E-4703 undefined variables.
        let u = fail("<cfset a = 1>\n<cfset b = missing + 1>", "E-4703");
        assert_eq!(u.line, Some(2));
        assert_eq!(u.message, "Variable MISSING is undefined.");
        assert_eq!(
            fail("<cfoutput>#FORM.nofield#</cfoutput>", "E-4703").message,
            "Element NOFIELD is undefined in FORM."
        );
        fail("<cfoutput>#session.user#</cfoutput>", "E-4703");
        // E-4706 runtime errors.
        for (src, msg) in [
            (r###"<cfset x = "a" + 1>"###, "The value \"a\" cannot be converted to a number."),
            ("<cfset x = 1 / 0>", "Division by zero."),
            ("<cfset x = 1 MOD 0>", "Division by zero."),
            ("<cfset x = 10 ^ 400>", "The arithmetic result is not a finite number."),
            (r###"<cfif "maybe"></cfif>"###, "The value \"maybe\" cannot be converted to a boolean."),
            (
                r###"<cfset x = Left("abc", 0)>"###,
                "Parameter 2 of function LEFT, which is now 0, must be a positive integer.",
            ),
            (
                r###"<cfset x = Mid("abc", 1, -1)>"###,
                "Parameter 3 of function MID, which is now -1, must be a non-negative integer.",
            ),
            (
                r###"<cfset x = DateFormat("2/29/1900")>"###,
                "The value \"2/29/1900\" could not be converted to a date.",
            ),
            (
                r###"<cfset x = Replace("a", "a", "b", "SOME")>"###,
                "Parameter 4 of function REPLACE must be \"ONE\" or \"ALL\".",
            ),
            (
                r###"<cfheader statuscode="99">"###,
                "Attribute validation error for tag CFHEADER: STATUSCODE 99 is not a valid HTTP status.",
            ),
        ] {
            assert_eq!(fail(src, "E-4706").message, msg, "{src}");
        }
        for src in [
            r###"<cfset x = ListGetAt("a,b", 3)>"###,
            r###"<cfset x = Find("a", "b", 0)>"###,
            r###"<cfset x = DateFormat("not a date")>"###,
            r###"<cfset x = DateFormat("{ts '2024-02-30 00:00:00'}")>"###,
            r###"<cfset x = TimeFormat("{ts '2024-01-01 24:00:00'}")>"###,
            r###"<cfset x = DateFormat("13/1/2000")>"###,
            r###"<cfloop from="a" to="2" index="i"></cfloop>"###,
        ] {
            fail(src, "E-4706");
        }
        // E-4707 unknown functions, E-4708 outside the subset, E-4709 rewrites.
        fail(r###"<cfset x = Evaluate("1+1")>"###, "E-4707");
        fail("<cfset x = CGI.Foo(1)>", "E-4707");
        for src in [
            r###"<cfquery datasource="prod">DROP TABLE users</cfquery>"###,
            r###"<cfset session.user = "x">"###,
            r###"<cfloop list="a,b" index="x"></cfloop>"###,
            "<cfloop></cfloop>",
        ] {
            fail(src, "E-4708");
        }
        fail(r###"<cflocation url="https://example.com/">"###, "E-4709");
        fail(r###"<cflocation url="/a b">"###, "E-4709");
    }

    #[test]
    fn comments_and_case() {
        let o = ok(
            r###"<!--- outer <!--- inner ---> still comment <cfthrow message="no"> --->
<CFSET X = 1><CFIF x eq 1><CFLOG TEXT="upper"></CFIF >"###,
        );
        assert_eq!(o.trace, vec!["upper"]);
        assert_eq!(
            ok("plain <b>html</b> text").trace,
            vec!["plain <b>html</b> text"]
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

    /// The deepest accepted shapes, and one level more, on a 2 MiB thread stack.
    #[test]
    fn deepest_shapes_fit_a_2_mib_stack() {
        std::thread::Builder::new()
            .stack_size(2 << 20)
            .spawn(|| {
                // tag (1) + expression (2) + 62 parentheses = 64 levels
                let parens = |n: usize| format!("<cfset x = {}1{}>", "(".repeat(n), ")".repeat(n));
                deep_ok(&parens(62));
                too_deep(&parens(63));
                let nots = |n: usize| format!("<cfset x = {}1>", "NOT ".repeat(n));
                deep_ok(&nots(62));
                too_deep(&nots(63));
                let negs = |n: usize| format!("<cfset x = {}1>", "- ".repeat(n));
                deep_ok(&negs(62));
                too_deep(&negs(63));
                let calls =
                    |n: usize| format!("<cfset x = {}\"a\"{}>", "UCase(".repeat(n), ")".repeat(n));
                deep_ok(&calls(62));
                too_deep(&calls(63));
                // every precedence level in front of each nesting level
                let ladder = |n: usize, divisor: u8, open: &str| {
                    format!(
                        "<cfset x = {}1{}><cfoutput>#x#</cfoutput>",
                        format!("0 OR 1 AND 1 EQ 0 & 1 + 1 MOD {divisor} \\ 1 * {open}").repeat(n),
                        ")".repeat(n)
                    )
                };
                assert_eq!(deep_ok(&ladder(62, 1, "(")).trace, vec!["YES"]);
                too_deep(&ladder(63, 1, "("));
                deep_ok(&ladder(62, 7, "Len("));
                too_deep(&ladder(63, 7, "Len("));
                // each cfif is a level; the cflog text template is one more
                let ifs = |n: usize| {
                    format!(
                        "{}<cflog text=\"deep\">{}",
                        "<cfif 1>".repeat(n),
                        "</cfif>".repeat(n)
                    )
                };
                assert_eq!(deep_ok(&ifs(62)).trace, vec!["deep"]);
                too_deep(&ifs(63));
                let loops = |n: usize| {
                    format!(
                        "{}<cflog text=\"l\">{}",
                        "<cfloop from=\"1\" to=\"1\" index=\"i\">".repeat(n),
                        "</cfloop>".repeat(n)
                    )
                };
                assert_eq!(deep_ok(&loops(62)).trace, vec!["l"]);
                too_deep(&loops(63));
                let output = format!(
                    "{}<cfoutput>#{}1{}#</cfoutput>{}",
                    "<cfif 1>".repeat(30),
                    "(".repeat(30),
                    ")".repeat(30),
                    "</cfif>".repeat(30)
                );
                assert_eq!(deep_ok(&output).trace, vec!["1"]);
                let chain = format!("<cfset x = 1{}><cfoutput>#x#</cfoutput>", "+1".repeat(3000));
                assert_eq!(deep_ok(&chain).trace, vec!["3001"]);
            })
            .expect("spawn")
            .join()
            .expect("a deep shape failed or overflowed the 2 MiB stack");
    }

    /// Deterministic fuzz: mutated samples, tag soup and byte soup never panic.
    #[test]
    fn fuzz_never_panics() {
        let mut seed: u64 = 0x4_5cf0;
        let mut rnd = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let words = [
            "<cfset ",
            "<cfif ",
            "</cfif>",
            "<cfelse>",
            "<cfelseif ",
            "<cfloop ",
            "</cfloop>",
            "<cfoutput>",
            "</cfoutput>",
            "<cfheader ",
            "<cflog ",
            "<cfthrow ",
            "<cfabort ",
            "<cfbreak>",
            "<cflocation ",
            "<!---",
            "--->",
            ">",
            "/>",
            "#",
            "##",
            "\"",
            "'",
            "=",
            " EQ ",
            " GT ",
            " AND ",
            " NOT ",
            " CONTAINS ",
            " DOES NOT CONTAIN ",
            " MOD ",
            "(",
            ")",
            ",",
            "+",
            "-",
            "^",
            "&",
            "\\",
            "x",
            "i",
            "1",
            "0",
            "1.5",
            "text=",
            "name=",
            "value=",
            "from=",
            "to=",
            "index=",
            "step=",
            "condition=",
            "statuscode=",
            "url=",
            "Len(",
            "Left(",
            "Mid(",
            "Find(",
            "ListGetAt(",
            "DateFormat(",
            "TimeFormat(",
            "Now()",
            "CGI.",
            "FORM.",
            "\n",
            " ",
            "é",
            "😀",
            "\u{130}",
            "</cf",
            "<cf",
        ];
        let requests = [
            ctx(),
            MiddlewareRequest {
                verb: "pöst",
                path: "/ä/€/😀",
                user_agent: "Ünïcödé ſ agent\u{a0}",
                body: "SCHEMA-REV:é:😀",
            },
        ];
        let sample: Vec<char> = SAMPLE.chars().collect();
        for round in 0..1500 {
            let req = &requests[round % 2];
            let n = (rnd() % 40) as usize;
            let mut s = String::new();
            for _ in 0..n {
                s.push_str(words[(rnd() % words.len() as u64) as usize]);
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

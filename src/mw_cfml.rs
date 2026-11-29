//! ColdFusion Markup Language (Allaire ColdFusion 4.5) request middleware (`src/mw_cfml.rs`).
//!
//! A sandboxed, hand-written interpreter for a CFML tag subset (`cfset`, `cfif`,
//! `cfloop`, `cfoutput`, `cfheader`, `cflocation`, `cfthrow`, `cfabort`, `cflog`,
//! `cfbreak`), ported behaviour-for-behaviour from `netlify/lib/legacy_middleware.mjs`
//! (`runCfmlMiddleware`): same limits, error codes, messages, line numbers and step
//! accounting. `#expr#` interpolation, `##` escapes, `YES`/`NO` booleans and the
//! deterministic `Now()` (`{ts '1999-12-31 23:59:59'}`) are supported.

use crate::middleware_common::{MiddlewareRequest, MiddlewareResult};
use crate::mw_vbscript::rt::{
    self, cap, clip, clip_str, index_of, is_js_space, is_num_str, js, js_trim, js_trim_end, lossy,
    lower, num_to_js, parse_num, to_precision, upper, Fault, JStr, Nest, Rt,
};
use std::collections::HashMap;

/// The reference policy template (identical to `CFML_SAMPLE` in the JS).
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
    Str(JStr),
}

fn cf_str(v: &CVal) -> JStr {
    match v {
        CVal::Bool(true) => js("YES"),
        CVal::Bool(false) => js("NO"),
        CVal::Num(n) => {
            if rt::is_integer(*n) {
                rt::num_js(*n)
            } else {
                rt::num_js(to_precision(*n, 12))
            }
        }
        CVal::Str(s) => s.clone(),
    }
}

fn cf_num_maybe(v: &CVal) -> Option<f64> {
    match v {
        CVal::Num(n) => Some(*n),
        CVal::Bool(_) => None,
        CVal::Str(s) => {
            if is_num_str(s) {
                Some(parse_num(s))
            } else {
                None
            }
        }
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
    let l = lower(js_trim(&s));
    if l == js("yes") || l == js("true") {
        return Ok(1.0);
    }
    if l == js("no") || l == js("false") {
        return Ok(0.0);
    }
    Err(cf_rt(
        &format!(
            "The value \"{}\" cannot be converted to a number.",
            clip(&s)
        ),
        line,
    ))
}

fn cf_bool(v: &CVal, line: Option<usize>) -> PR<bool> {
    match v {
        CVal::Bool(b) => Ok(*b),
        CVal::Num(n) => Ok(*n != 0.0),
        CVal::Str(s) => {
            let l = lower(js_trim(s));
            if l == js("yes") || l == js("true") {
                return Ok(true);
            }
            if l == js("no") || l == js("false") {
                return Ok(false);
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
    let n = cf_num(v, line)?;
    if !n.is_finite() {
        return Err(cf_rt(
            &format!("The value \"{}\" is not an integer.", clip(&cf_str(v))),
            line,
        ));
    }
    Ok(n.trunc())
}

fn cf_compare(a: &CVal, b: &CVal) -> i32 {
    let mut x = cf_num_maybe(a);
    let mut y = cf_num_maybe(b);
    if x.is_none() && y.is_some() {
        if let CVal::Bool(t) = a {
            x = Some(if *t { 1.0 } else { 0.0 });
        }
    }
    if y.is_none() && x.is_some() {
        if let CVal::Bool(t) = b {
            y = Some(if *t { 1.0 } else { 0.0 });
        }
    }
    if let (Some(x), Some(y)) = (x, y) {
        return if x < y {
            -1
        } else if x > y {
            1
        } else {
            0
        };
    }
    let sa = lower(&cf_str(a));
    let sb = lower(&cf_str(b));
    match sa.cmp(&sb) {
        std::cmp::Ordering::Less => -1,
        std::cmp::Ordering::Equal => 0,
        std::cmp::Ordering::Greater => 1,
    }
}

fn cf_list(s: &[u16], delims: &[u16]) -> Vec<JStr> {
    let set = rt::code_points(delims);
    let mut parts = Vec::new();
    let mut cur = JStr::new();
    for ch in rt::code_points(s) {
        if set.contains(&ch) {
            if !cur.is_empty() {
                parts.push(std::mem::take(&mut cur));
            }
        } else {
            cur.extend_from_slice(ch);
        }
    }
    if !cur.is_empty() {
        parts.push(cur);
    }
    parts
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

fn digits_at(s: &[u16], from: usize, n: usize) -> Option<i64> {
    let part = s.get(from..from + n)?;
    let mut v = 0i64;
    for &c in part {
        if !(b'0' as u16..=b'9' as u16).contains(&c) {
            return None;
        }
        v = v * 10 + (c - b'0' as u16) as i64;
    }
    Some(v)
}

fn parse_ts(s: &[u16]) -> Option<Dt> {
    // ^\{ts '(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2})'\}$
    let tpl = js("{ts '0000-00-00 00:00:00'}");
    if s.len() != tpl.len() {
        return None;
    }
    for (i, (&c, &t)) in s.iter().zip(tpl.iter()).enumerate() {
        if t == b'0' as u16 {
            if !(b'0' as u16..=b'9' as u16).contains(&c) {
                return None;
            }
        } else if c != t {
            let _ = i;
            return None;
        }
    }
    Some(Dt {
        y: digits_at(s, 5, 4)?,
        mo: digits_at(s, 10, 2)?,
        d: digits_at(s, 13, 2)?,
        h: digits_at(s, 16, 2)?,
        mi: digits_at(s, 19, 2)?,
        s: digits_at(s, 22, 2)?,
    })
}

fn parse_mdy(s: &[u16]) -> Option<Dt> {
    // ^(\d{1,2})\/(\d{1,2})\/(\d{2}|\d{4})$
    let parts: Vec<&[u16]> = s.split(|&c| c == b'/' as u16).collect();
    if parts.len() != 3 {
        return None;
    }
    let num = |p: &[u16], lens: &[usize]| -> Option<i64> {
        if !lens.contains(&p.len()) {
            return None;
        }
        digits_at(p, 0, p.len())
    };
    let mo = num(parts[0], &[1, 2])?;
    let d = num(parts[1], &[1, 2])?;
    let mut y = num(parts[2], &[2, 4])?;
    if parts[2].len() == 2 {
        y += if y < 30 { 2000 } else { 1900 };
    }
    Some(Dt {
        y,
        mo,
        d,
        h: 0,
        mi: 0,
        s: 0,
    })
}

fn cf_date(v: &CVal, line: Option<usize>) -> PR<Dt> {
    let full = cf_str(v);
    let s = js_trim(&full);
    let dt = parse_ts(s).or_else(|| parse_mdy(s));
    match dt {
        Some(dt)
            if (1..=12).contains(&dt.mo)
                && (1..=31).contains(&dt.d)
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

/// Days since 1970-01-01 of a proleptic Gregorian date (month 1-based; day may overflow).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// `new Date(Date.UTC(y, mo - 1, d)).getUTCDay()` (years 0..99 map to 1900..1999).
fn weekday(dt: &Dt) -> usize {
    let y = if (0..=99).contains(&dt.y) {
        1900 + dt.y
    } else {
        dt.y
    };
    let days = days_from_civil(y, dt.mo, 1) + dt.d - 1;
    (days + 4).rem_euclid(7) as usize
}

fn pad2(n: i64) -> String {
    format!("{n:02}")
}

fn cf_date_format(dt: &Dt, mask: &[u16]) -> JStr {
    let mut out = JStr::new();
    let wd = weekday(dt);
    let lc = |c: u16| -> u16 {
        if c < 128 {
            (c as u8).to_ascii_lowercase() as u16
        } else {
            c
        }
    };
    let mut i = 0;
    while i < mask.len() {
        let l = lc(mask[i]);
        if l != b'd' as u16 && l != b'm' as u16 && l != b'y' as u16 {
            out.push(mask[i]);
            i += 1;
            continue;
        }
        let mut j = i;
        while j < mask.len() && lc(mask[j]) == l {
            j += 1;
        }
        let n = j - i;
        i = j;
        let piece = if l == b'd' as u16 {
            match n {
                1 => dt.d.to_string(),
                2 => pad2(dt.d),
                3 => CF_DAYS[wd][..3].to_string(),
                _ => CF_DAYS[wd].to_string(),
            }
        } else if l == b'm' as u16 {
            let name = CF_MONTHS[(dt.mo - 1) as usize];
            match n {
                1 => dt.mo.to_string(),
                2 => pad2(dt.mo),
                3 => name[..3].to_string(),
                _ => name.to_string(),
            }
        } else {
            match n {
                1 => (dt.y % 100).to_string(),
                2 => pad2(dt.y % 100),
                _ => dt.y.to_string(),
            }
        };
        out.extend(piece.encode_utf16());
    }
    out
}

fn cf_time_format(dt: &Dt, mask: &[u16]) -> JStr {
    let mut out = JStr::new();
    let mut i = 0;
    while i < mask.len() {
        let ch = mask[i];
        if !js("hHmst").contains(&ch) {
            out.push(ch);
            i += 1;
            continue;
        }
        let mut j = i;
        while j < mask.len() && mask[j] == ch {
            j += 1;
        }
        let n = j - i;
        i = j;
        let h12 = if dt.h % 12 == 0 { 12 } else { dt.h % 12 };
        let val = match ch as u8 {
            b'h' => Some(h12),
            b'H' => Some(dt.h),
            b'm' => Some(dt.mi),
            b's' => Some(dt.s),
            _ => None,
        };
        let piece = match val {
            Some(v) => {
                if n >= 2 {
                    pad2(v)
                } else {
                    v.to_string()
                }
            }
            None => {
                if n >= 2 {
                    if dt.h < 12 { "AM" } else { "PM" }.to_string()
                } else {
                    if dt.h < 12 { "A" } else { "P" }.to_string()
                }
            }
        };
        out.extend(piece.encode_utf16());
    }
    out
}

fn cf_pos_int(v: &CVal, f: &str, pos: u32, line: Option<usize>) -> PR<f64> {
    let n = cf_int(v, line)?;
    if n < 1.0 {
        return Err(cf_rt(
            &format!(
                "Parameter {pos} of function {f}, which is now {}, must be a positive integer.",
                num_to_js(n)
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
    let mut sub = cf_str(&a[0]);
    let mut s = cf_str(&a[1]);
    let start = if a.len() > 2 {
        cf_pos_int(&a[2], f, 3, line)?
    } else {
        1.0
    };
    if ci {
        sub = lower(&sub);
        s = lower(&s);
    }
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
    Text(JStr),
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

#[derive(Debug)]
enum CSt {
    Nop(usize),
    Text(JStr, usize),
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
    /// Display value (`t.v` in the JS, stringified).
    v: JStr,
    k: String,
    n: f64,
    line: usize,
}

fn is_digit(c: u16) -> bool {
    (b'0' as u16..=b'9' as u16).contains(&c)
}
fn is_letter(c: u16) -> bool {
    c < 128 && (c as u8).is_ascii_alphabetic()
}
fn is_id_start(c: u16) -> bool {
    is_letter(c) || c == b'_' as u16
}
fn is_id_char(c: u16) -> bool {
    is_id_start(c) || is_digit(c)
}
fn at(s: &[u16], i: usize) -> u16 {
    s.get(i).copied().unwrap_or(0xffff)
}
fn ascii(s: &[u16]) -> String {
    s.iter().map(|&u| u as u8 as char).collect()
}

fn tokenize(s: &[u16], line0: usize) -> PR<Vec<CTok>> {
    let mut toks = Vec::new();
    let mut i = 0;
    let mut line = line0;
    let tok = |t: CT, v: JStr, k: String, n: f64, line: usize| CTok { t, v, k, n, line };
    while i < s.len() {
        let c = s[i];
        if c == b'\n' as u16 {
            line += 1;
            i += 1;
            continue;
        }
        if c == b' ' as u16 || c == b'\t' as u16 || c == b'\r' as u16 {
            i += 1;
            continue;
        }
        if c == b'"' as u16 || c == b'\'' as u16 {
            let mut j = i + 1;
            let mut out = JStr::new();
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
                if s[j] == b'\n' as u16 {
                    line += 1;
                }
                out.push(s[j]);
                j += 1;
            }
            toks.push(tok(CT::Str, out, String::new(), 0.0, start_line));
            i = j + 1;
            continue;
        }
        if is_digit(c) {
            let st = i;
            let mut j = i;
            while j < s.len() && is_digit(s[j]) {
                j += 1;
            }
            if at(s, j) == b'.' as u16 && is_digit(at(s, j + 1)) {
                j += 1;
                while j < s.len() && is_digit(s[j]) {
                    j += 1;
                }
            }
            let n = parse_num(&s[st..j]);
            toks.push(tok(CT::Num, rt::num_js(n), String::new(), n, line));
            i = j;
            continue;
        }
        if is_id_start(c) {
            let st = i;
            let mut j = i;
            while j < s.len() && is_id_char(s[j]) {
                j += 1;
            }
            while at(s, j) == b'.' as u16 && is_id_start(at(s, j + 1)) {
                j += 1;
                while j < s.len() && is_id_char(s[j]) {
                    j += 1;
                }
            }
            let w = ascii(&s[st..j]);
            let k = w.to_ascii_lowercase();
            toks.push(tok(CT::Id, js(&w), k, 0.0, line));
            i = j;
            continue;
        }
        if js("&+-*/\\^(),").contains(&c) {
            toks.push(tok(CT::Op, vec![c], String::new(), 0.0, line));
            i += 1;
            continue;
        }
        if c == b'=' as u16 {
            return Err(cf_syn(
                "Invalid CFML construct: '=' is not a comparison operator in ColdFusion 4.5; use EQ or IS.",
                line,
            ));
        }
        if c == b'<' as u16 || c == b'>' as u16 || c == b'!' as u16 {
            return Err(cf_syn(
                &format!(
                    "Invalid CFML construct: '{}' is not a CFML operator; use LT, GT, LTE, GTE or NEQ.",
                    c as u8 as char
                ),
                line,
            ));
        }
        return Err(cf_syn(
            &format!(
                "Invalid CFML construct: unexpected character '{}'.",
                clip(&s[i..i + 1])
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
                v: js("end of statement"),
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
    fn is_op(&self, v: u8) -> bool {
        let t = self.peek(0);
        t.t == CT::Op && t.v.len() == 1 && t.v[0] == v as u16
    }
    fn at_end(&self) -> bool {
        self.i >= self.toks.len()
    }
    fn expect_op(&mut self, v: u8) -> PR<CTok> {
        if !self.is_op(v) {
            let p = self.peek(0);
            return Err(cf_syn(
                &format!("\"{}\" expected, not \"{}\".", v as char, clip(&p.v)),
                p.line,
            ));
        }
        Ok(self.next())
    }
}

// ---- compiler ---------------------------------------------------------------------

enum Node {
    Text(JStr, usize),
    Close(String, usize),
    Open {
        name: String,
        body: JStr,
        self_close: bool,
        line: usize,
        body_line: usize,
    },
}

struct Compiler {
    nest: Nest,
    nodes: Vec<Node>,
    ni: usize,
}

struct OpenTag<'a> {
    name: &'a str,
    body: &'a [u16],
    self_close: bool,
    line: usize,
    body_line: usize,
}

type Attrs = Vec<(String, JStr)>;

fn attr<'a>(attrs: &'a Attrs, name: &str) -> Option<&'a JStr> {
    attrs.iter().find(|(k, _)| k == name).map(|(_, v)| v)
}

impl Compiler {
    fn nest_enter(&mut self, line: usize) -> PR<()> {
        self.nest.enter(line, cf_syn)
    }

    fn parse_expr(&mut self, text: &[u16], line: usize) -> PR<CEx> {
        let mut c = Cursor::new(tokenize(text, line)?, line);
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
        self.nest_enter(c.peek(0).line)?;
        let r = self.or_e(c);
        self.nest.leave();
        r
    }

    fn chain(a: CEx, rest: Vec<(&'static str, CEx, usize)>) -> CEx {
        if rest.is_empty() {
            a
        } else {
            CEx::Chain(Box::new(a), rest)
        }
    }

    fn or_e(&mut self, c: &mut Cursor) -> PR<CEx> {
        let a = self.and_e(c)?;
        let mut rest = Vec::new();
        while c.is_kw("or") || c.is_kw("xor") {
            let t = c.next();
            let op = if t.k == "or" { "or" } else { "xor" };
            rest.push((op, self.and_e(c)?, t.line));
        }
        Ok(Self::chain(a, rest))
    }

    fn and_e(&mut self, c: &mut Cursor) -> PR<CEx> {
        let a = self.not_e(c)?;
        let mut rest = Vec::new();
        while c.is_kw("and") {
            let t = c.next();
            rest.push(("and", self.not_e(c)?, t.line));
        }
        Ok(Self::chain(a, rest))
    }

    fn not_e(&mut self, c: &mut Cursor) -> PR<CEx> {
        if c.is_kw("not") {
            let t = c.next();
            self.nest_enter(t.line)?;
            let a = self.not_e(c);
            self.nest.leave();
            return Ok(CEx::Not(Box::new(a?), t.line));
        }
        self.cmp_e(c)
    }

    fn cmp_op(c: &Cursor) -> Option<(&'static str, usize)> {
        let w = |o: usize| -> &str {
            let t = c.peek(o);
            if t.t == CT::Id {
                t.k.as_str()
            } else {
                ""
            }
        };
        let six = |a: &'static str, b: &'static str| {
            if w(2) == "or" && w(3) == "equal" && w(4) == "to" {
                (a, 5)
            } else {
                (b, 2)
            }
        };
        Some(match w(0) {
            "eq" | "equal" => ("eq", 1),
            "is" => {
                if w(1) == "not" {
                    ("neq", 2)
                } else {
                    ("eq", 1)
                }
            }
            "neq" => ("neq", 1),
            "not" => {
                if w(1) == "equal" {
                    ("neq", 2)
                } else {
                    return None;
                }
            }
            "gt" => ("gt", 1),
            "gte" | "ge" => ("gte", 1),
            "lt" => ("lt", 1),
            "lte" | "le" => ("lte", 1),
            "greater" => {
                if w(1) != "than" {
                    return None;
                }
                six("gte", "gt")
            }
            "less" => {
                if w(1) != "than" {
                    return None;
                }
                six("lte", "lt")
            }
            "contains" => ("contains", 1),
            "does" if w(1) == "not" && w(2) == "contain" => ("ncontains", 3),
            _ => return None,
        })
    }

    fn cmp_e(&mut self, c: &mut Cursor) -> PR<CEx> {
        let a = self.cat_e(c)?;
        let mut rest = Vec::new();
        while let Some((op, n)) = Self::cmp_op(c) {
            let line = c.peek(0).line;
            c.i += n;
            rest.push((op, self.cat_e(c)?, line));
        }
        Ok(Self::chain(a, rest))
    }

    fn bin_loop(
        &mut self,
        c: &mut Cursor,
        sub: fn(&mut Self, &mut Cursor) -> PR<CEx>,
        test: fn(&CTok) -> Option<&'static str>,
    ) -> PR<CEx> {
        let a = sub(self, c)?;
        let mut rest = Vec::new();
        loop {
            let t = c.peek(0);
            let Some(op) = test(t) else { break };
            let line = t.line;
            c.next();
            rest.push((op, sub(self, c)?, line));
        }
        Ok(Self::chain(a, rest))
    }

    fn cat_e(&mut self, c: &mut Cursor) -> PR<CEx> {
        self.bin_loop(c, Self::add_e, |t| op_is(t, &["&"]))
    }
    fn add_e(&mut self, c: &mut Cursor) -> PR<CEx> {
        self.bin_loop(c, Self::mod_e, |t| op_is(t, &["+", "-"]))
    }
    fn mod_e(&mut self, c: &mut Cursor) -> PR<CEx> {
        self.bin_loop(c, Self::idiv_e, |t| {
            if t.t == CT::Id && t.k == "mod" {
                Some("mod")
            } else {
                None
            }
        })
    }
    fn idiv_e(&mut self, c: &mut Cursor) -> PR<CEx> {
        self.bin_loop(c, Self::mul_e, |t| op_is(t, &["\\"]))
    }
    fn mul_e(&mut self, c: &mut Cursor) -> PR<CEx> {
        self.bin_loop(c, Self::un_e, |t| op_is(t, &["*", "/"]))
    }

    fn un_e(&mut self, c: &mut Cursor) -> PR<CEx> {
        if c.is_op(b'-') {
            let t = c.next();
            self.nest_enter(t.line)?;
            let a = self.un_e(c);
            self.nest.leave();
            return Ok(CEx::Neg(Box::new(a?), t.line));
        }
        if c.is_op(b'+') {
            let t = c.next();
            self.nest_enter(t.line)?;
            let a = self.un_e(c);
            self.nest.leave();
            return a;
        }
        self.pow_e(c)
    }

    fn pow_rhs(&mut self, c: &mut Cursor) -> PR<CEx> {
        if c.is_op(b'-') {
            let u = c.next();
            self.nest_enter(u.line)?;
            let a = self.pow_rhs(c);
            self.nest.leave();
            return Ok(CEx::Neg(Box::new(a?), u.line));
        }
        self.primary(c)
    }

    fn pow_e(&mut self, c: &mut Cursor) -> PR<CEx> {
        let a = self.primary(c)?;
        let mut rest = Vec::new();
        while c.is_op(b'^') {
            let t = c.next();
            rest.push(("^", self.pow_rhs(c)?, t.line));
        }
        Ok(Self::chain(a, rest))
    }

    fn primary(&mut self, c: &mut Cursor) -> PR<CEx> {
        let t = c.next();
        match t.t {
            CT::Num => return Ok(CEx::Lit(CVal::Num(t.n))),
            CT::Str => {
                return Ok(if t.v.contains(&(b'#' as u16)) {
                    CEx::Tpl(self.parse_template(&t.v, t.line)?)
                } else {
                    CEx::Lit(CVal::Str(cap(t.v)))
                });
            }
            CT::Op if t.v == [b'(' as u16] => {
                let e = self.expr(c)?;
                c.expect_op(b')')?;
                return Ok(e);
            }
            CT::Id => {
                if c.is_op(b'(') {
                    c.next();
                    let mut args = Vec::new();
                    if !c.is_op(b')') {
                        loop {
                            args.push(self.expr(c)?);
                            if c.is_op(b',') {
                                c.next();
                                continue;
                            }
                            break;
                        }
                    }
                    c.expect_op(b')')?;
                    let shown = lossy(&t.v);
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
                                clip_str(&shown)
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
                                shown.to_ascii_uppercase()
                            ),
                            t.line,
                        ));
                    }
                    return Ok(CEx::Call {
                        f: t.k.clone(),
                        args,
                        line: t.line,
                    });
                }
                if CF_WORDS.contains(&t.k.as_str()) {
                    return Err(cf_syn(
                        &format!(
                            "Invalid CFML construct: reserved word {} used as an operand.",
                            lossy(&t.v).to_ascii_uppercase()
                        ),
                        t.line,
                    ));
                }
                if t.k == "true" {
                    return Ok(CEx::Lit(CVal::Bool(true)));
                }
                if t.k == "false" {
                    return Ok(CEx::Lit(CVal::Bool(false)));
                }
                return Ok(CEx::Var {
                    name: t.k.clone(),
                    display: lossy(&t.v).to_ascii_uppercase(),
                    line: t.line,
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
    fn parse_template(&mut self, s: &[u16], line0: usize) -> PR<Tpl> {
        self.nest_enter(line0)?;
        let r = self.parse_template_inner(s, line0);
        self.nest.leave();
        r
    }

    fn parse_template_inner(&mut self, s: &[u16], line0: usize) -> PR<Tpl> {
        let hash = b'#' as u16;
        let mut parts = Vec::new();
        let mut buf = JStr::new();
        let mut line = line0;
        let mut i = 0;
        while i < s.len() {
            let ch = s[i];
            if ch != hash {
                if ch == b'\n' as u16 {
                    line += 1;
                }
                buf.push(ch);
                i += 1;
                continue;
            }
            if at(s, i + 1) == hash {
                buf.push(hash);
                i += 2;
                continue;
            }
            let mut j = i + 1;
            let mut q: Option<u16> = None;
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
                } else if d == b'"' as u16 || d == b'\'' as u16 {
                    q = Some(d);
                } else if d == hash {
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
            line += s[i..j].iter().filter(|&&c| c == b'\n' as u16).count();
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
        let ws = |c: u16| is_js_space(c);
        loop {
            while i < b.len() && ws(b[i]) {
                i += 1;
            }
            if i >= b.len() {
                break;
            }
            if !is_id_start(b[i]) {
                let e = (i + 20).min(b.len());
                return Err(cf_syn(
                    &format!(
                        "Attribute validation error for tag <{}>: invalid syntax near \"{}\".",
                        nd.name,
                        clip(&b[i..e])
                    ),
                    nd.line,
                ));
            }
            let st = i;
            while i < b.len() && (is_id_char(b[i]) || b[i] == b'-' as u16) {
                i += 1;
            }
            let name = ascii(&b[st..i]).to_ascii_lowercase();
            while i < b.len() && ws(b[i]) {
                i += 1;
            }
            if at(b, i) != b'=' as u16 {
                return Err(cf_syn(
                    &format!(
                        "Attribute validation error for tag <{}>: attribute {} requires a value.",
                        nd.name,
                        name.to_ascii_uppercase()
                    ),
                    nd.line,
                ));
            }
            i += 1;
            while i < b.len() && ws(b[i]) {
                i += 1;
            }
            let mut val = JStr::new();
            let q = at(b, i);
            if q == b'"' as u16 || q == b'\'' as u16 {
                let mut j = i + 1;
                loop {
                    if j >= b.len() {
                        return Err(cf_syn(
                            &format!(
                                "Attribute validation error for tag <{}>: unterminated value.",
                                nd.name
                            ),
                            nd.line,
                        ));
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
                while i < b.len() && !ws(b[i]) {
                    val.push(b[i]);
                    i += 1;
                }
            }
            if attr(&attrs, &name).is_some() {
                return Err(cf_syn(
                    &format!(
                        "Attribute validation error for tag <{}>: duplicate attribute {}.",
                        nd.name,
                        name.to_ascii_uppercase()
                    ),
                    nd.line,
                ));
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
                        CSt::Text(v, line)
                    });
                    continue;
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
                    self.nest_enter(line)?;
                    let r = self.tag(idx, in_out, loop_depth);
                    self.nest.leave();
                    out.push(r?);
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
        let (name, body, self_close, line, body_line) = match &self.nodes[idx] {
            Node::Open {
                name,
                body,
                self_close,
                line,
                body_line,
            } => (name.clone(), body.clone(), *self_close, *line, *body_line),
            _ => return Err(Fault::new("E-4799", "unknown node", None)),
        };
        let nd = OpenTag {
            name: &name,
            body: &body,
            self_close,
            line,
            body_line,
        };
        match name.as_str() {
            "cfset" => {
                let b = nd.body;
                let mut q: Option<u16> = None;
                let mut eq = None;
                for (i, &ch) in b.iter().enumerate() {
                    if let Some(qq) = q {
                        if ch == qq {
                            q = None;
                        }
                    } else if ch == b'"' as u16 || ch == b'\'' as u16 {
                        q = Some(ch);
                    } else if ch == b'=' as u16 {
                        eq = Some(i);
                        break;
                    }
                }
                let Some(eq) = eq else {
                    return Ok(CSt::Set(None, self.parse_expr(b, nd.body_line)?, line));
                };
                let lhs = js_trim(&b[..eq]);
                if !valid_set_name(lhs) {
                    return Err(cf_syn(
                        &format!(
                            "Invalid CFML construct: \"{}\" is not a valid variable name for <cfset>.",
                            clip(lhs)
                        ),
                        line,
                    ));
                }
                let mut name = ascii(lhs).to_ascii_lowercase();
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
            "cfif" => {
                let cond = self.parse_expr(nd.body, nd.body_line)?;
                let body = self.seq(Some("cfif"), in_out, loop_depth, line)?;
                let mut branches = vec![(cond, body)];
                let mut else_body: Option<Vec<CSt>> = None;
                loop {
                    let (tname, tline, tbody, tbody_line, is_close) = match self.nodes.get(self.ni)
                    {
                        Some(Node::Close(n, l)) => (n.clone(), *l, JStr::new(), 0, true),
                        Some(Node::Open {
                            name,
                            line,
                            body,
                            body_line,
                            ..
                        }) => (name.clone(), *line, body.clone(), *body_line, false),
                        _ => return Err(Fault::new("E-4799", "unexpected node", None)),
                    };
                    if is_close {
                        self.ni += 1;
                        break;
                    }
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
            "cfloop" => {
                if nd.self_close {
                    return Err(cf_syn(
                        "Context validation error for tag CFLOOP: it requires a matching </cfloop>.",
                        line,
                    ));
                }
                let attrs = Self::parse_attrs(&nd)?;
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
                    let mut raw = js_trim(cond);
                    if raw.len() > 1 && raw[0] == b'#' as u16 && raw[raw.len() - 1] == b'#' as u16
                    {
                        raw = &raw[1..raw.len() - 1];
                    }
                    let raw = raw.to_vec();
                    Kind::While(self.parse_expr(&raw, line)?)
                } else if ["index", "from", "to"]
                    .iter()
                    .any(|k| attr(&attrs, k).is_some())
                {
                    Self::need(&nd, &attrs, &["index", "from", "to"])?;
                    let idx = lower(js_trim(attr(&attrs, "index").map(|v| v.as_slice()).unwrap_or(&[])));
                    let valid = !idx.is_empty()
                        && (idx[0] == b'_' as u16
                            || (b'a' as u16..=b'z' as u16).contains(&idx[0]))
                        && idx.iter().all(|&c| {
                            c == b'_' as u16
                                || (b'a' as u16..=b'z' as u16).contains(&c)
                                || is_digit(c)
                        });
                    if !valid {
                        return Err(cf_syn(
                            &format!(
                                "Attribute validation error for tag CFLOOP: INDEX \"{}\" is not a variable name.",
                                clip(&idx)
                            ),
                            line,
                        ));
                    }
                    let from = self.tpl_attr(&nd, &attrs, "from")?;
                    let to = self.tpl_attr(&nd, &attrs, "to")?;
                    let step = self.tpl_attr(&nd, &attrs, "step")?;
                    Kind::For(ascii(&idx), from, to, step)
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
            "cfheader" => {
                let attrs = Self::parse_attrs(&nd)?;
                if attr(&attrs, "statuscode").is_some() {
                    let code = self.tpl_attr(&nd, &attrs, "statuscode")?;
                    let text = self.tpl_attr(&nd, &attrs, "statustext")?;
                    return Ok(CSt::Status(code, text, line));
                }
                Self::need(&nd, &attrs, &["name", "value"])?;
                let n = self.tpl_attr(&nd, &attrs, "name")?;
                let v = self.tpl_attr(&nd, &attrs, "value")?;
                Ok(CSt::Header(n, v, line))
            }
            "cflocation" => {
                let attrs = Self::parse_attrs(&nd)?;
                Self::need(&nd, &attrs, &["url"])?;
                Ok(CSt::Location(self.tpl_attr(&nd, &attrs, "url")?, line))
            }
            "cfthrow" => {
                let attrs = Self::parse_attrs(&nd)?;
                let m = self.tpl_attr(&nd, &attrs, "message")?;
                let d = self.tpl_attr(&nd, &attrs, "detail")?;
                Ok(CSt::Throw(m, d, line))
            }
            "cfabort" => {
                let attrs = Self::parse_attrs(&nd)?;
                Ok(CSt::Abort(self.tpl_attr(&nd, &attrs, "showerror")?, line))
            }
            "cflog" => {
                let attrs = Self::parse_attrs(&nd)?;
                Self::need(&nd, &attrs, &["text"])?;
                Ok(CSt::Log(self.tpl_attr(&nd, &attrs, "text")?, line))
            }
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
}

fn op_is(t: &CTok, ops: &[&'static str]) -> Option<&'static str> {
    if t.t != CT::Op {
        return None;
    }
    ops.iter().copied().find(|o| js(o) == t.v)
}

/// `^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?$`
fn valid_set_name(s: &[u16]) -> bool {
    let seg = |p: &[u16]| !p.is_empty() && is_id_start(p[0]) && p.iter().all(|&c| is_id_char(c));
    let parts: Vec<&[u16]> = s.split(|&c| c == b'.' as u16).collect();
    parts.len() <= 2 && parts.iter().all(|p| seg(p))
}

fn starts_with_at(src: &[u16], i: usize, p: &str) -> bool {
    let p = js(p);
    src.len() >= i + p.len() && src[i..i + p.len()] == p[..]
}

/// The tag lexer: split the template into text, open-tag and close-tag nodes.
fn lex(src: &[u16]) -> PR<Vec<Node>> {
    let nl: Vec<usize> = src
        .iter()
        .enumerate()
        .filter(|(_, &c)| c == b'\n' as u16)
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
        while j < n && is_letter(src[j]) {
            j += 1;
        }
        j
    };
    while i < n {
        let Some(off) = src[i..].iter().position(|&c| c == b'<' as u16) else {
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
        let lc = |k: usize| -> u16 {
            let c = at(src, k);
            if c < 128 {
                (c as u8).to_ascii_lowercase() as u16
            } else {
                c
            }
        };
        let is_close =
            lc(i + 1) == b'/' as u16 && lc(i + 2) == b'c' as u16 && lc(i + 3) == b'f' as u16;
        if is_close {
            flush_text(&mut nodes, i, text_start);
            let e = read_name(i + 4);
            let mut j = e;
            while j < n && is_js_space(src[j]) {
                j += 1;
            }
            if at(src, j) != b'>' as u16 {
                return Err(cf_syn(
                    &format!(
                        "Invalid CFML construct: malformed end tag </cf{}.",
                        clip(&src[i + 4..e])
                    ),
                    line_at(i),
                ));
            }
            nodes.push(Node::Close(
                format!("cf{}", ascii(&src[i + 4..e]).to_ascii_lowercase()),
                line_at(i),
            ));
            i = j + 1;
            text_start = i;
            continue;
        }
        if lc(i + 1) == b'c' as u16 && lc(i + 2) == b'f' as u16 && is_letter(at(src, i + 3)) {
            flush_text(&mut nodes, i, text_start);
            let e = read_name(i + 3);
            let name = format!("cf{}", ascii(&src[i + 3..e]).to_ascii_lowercase());
            let mut j = e;
            let mut q: Option<u16> = None;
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
                } else if ch == b'"' as u16 || ch == b'\'' as u16 {
                    q = Some(ch);
                } else if ch == b'>' as u16 {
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
            let trimmed = js_trim_end(body);
            let self_close = trimmed.last() == Some(&(b'/' as u16));
            if self_close {
                body = &trimmed[..trimmed.len() - 1];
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
    status: Option<JStr>,
}

impl Vm<'_> {
    fn lookup(
        &self,
        name: &str,
        display: &str,
        line: Option<usize>,
        probe: bool,
    ) -> PR<Option<CVal>> {
        let parts: Vec<&str> = name.split('.').collect();
        let r = &*self.rt;
        let v = match parts.as_slice() {
            [one] => self.vars.get(*one).cloned(),
            [scope, key] => match *scope {
                "variables" => self.vars.get(*key).cloned(),
                "cgi" => Some(CVal::Str(match *key {
                    "request_method" => r.verb.clone(),
                    "path_info" | "script_name" => r.path.clone(),
                    "http_user_agent" => r.ua.clone(),
                    "content_length" => js(&r.body.len().to_string()),
                    "server_software" => js("Microsoft-IIS/4.0"),
                    _ => JStr::new(),
                })),
                "form" => match *key {
                    "body" => Some(CVal::Str(r.body.clone())),
                    "fieldnames" => Some(CVal::Str(js("BODY"))),
                    _ => None,
                },
                _ => None,
            },
            _ => None,
        };
        if v.is_some() || probe {
            return Ok(v);
        }
        if parts.len() == 2 {
            return Err(Fault::new(
                "E-4703",
                &format!(
                    "Element {} is undefined in {}.",
                    parts[1].to_uppercase(),
                    parts[0].to_uppercase()
                ),
                line,
            ));
        }
        Err(Fault::new(
            "E-4703",
            &format!("Variable {display} is undefined."),
            line,
        ))
    }

    fn render(&mut self, tpl: Option<&Tpl>) -> PR<JStr> {
        let Some(tpl) = tpl else {
            return Ok(JStr::new());
        };
        let mut out = JStr::new();
        for part in tpl {
            match part {
                Part::Text(s) => out.extend_from_slice(s),
                Part::Expr(e) => {
                    let v = self.ev(e)?;
                    out.extend(cf_str(&v));
                }
            }
            if out.len() > rt::VALUE {
                return Ok(cap(out));
            }
        }
        Ok(out)
    }

    fn call(&mut self, f: &str, a: &[CVal], line: usize) -> PR<CVal> {
        let line = Some(line);
        let s = |i: usize| cf_str(&a[i]);
        Ok(match f {
            "len" => CVal::Num(s(0).len() as f64),
            "left" => {
                let st = s(0);
                let n = cf_pos_int(&a[1], "LEFT", 2, line)?;
                CVal::Str(st[..rt::idx(n).min(st.len())].to_vec())
            }
            "right" => {
                let st = s(0);
                let n = cf_pos_int(&a[1], "RIGHT", 2, line)?;
                CVal::Str(st[st.len().saturating_sub(rt::idx(n))..].to_vec())
            }
            "mid" => {
                let stt = cf_pos_int(&a[1], "MID", 2, line)?;
                let n = cf_int(&a[2], line)?;
                if n < 0.0 {
                    return Err(cf_rt(
                        &format!(
                            "Parameter 3 of function MID, which is now {}, must be a non-negative integer.",
                            num_to_js(n)
                        ),
                        line,
                    ));
                }
                let st = s(0);
                let from = rt::idx(stt - 1.0).min(st.len());
                let to = from.saturating_add(rt::idx(n)).min(st.len());
                CVal::Str(st[from..to].to_vec())
            }
            "ucase" => CVal::Str(upper(&s(0))),
            "lcase" => CVal::Str(lower(&s(0))),
            "trim" => CVal::Str(js_trim(&s(0)).to_vec()),
            "reverse" => CVal::Str(rt::reverse_cp(&s(0))),
            "find" => cf_find(a, line, false, "FIND")?,
            "findnocase" => cf_find(a, line, true, "FINDNOCASE")?,
            "replace" => {
                let scope = if a.len() > 3 {
                    lower(js_trim(&s(3)))
                } else {
                    js("one")
                };
                let all = scope == js("all");
                if !all && scope != js("one") {
                    return Err(cf_rt(
                        "Parameter 4 of function REPLACE must be \"ONE\" or \"ALL\".",
                        line,
                    ));
                }
                CVal::Str(rt::literal_replace(
                    &s(0),
                    &s(1),
                    &s(2),
                    if all { -1.0 } else { 1.0 },
                    false,
                ))
            }
            "listlen" => {
                let d = if a.len() > 1 { s(1) } else { js(",") };
                CVal::Num(cf_list(&s(0), &d).len() as f64)
            }
            "listgetat" => {
                let d = if a.len() > 2 { s(2) } else { js(",") };
                let items = cf_list(&s(0), &d);
                let pos = cf_int(&a[1], line)?;
                if pos < 1.0 || pos > items.len() as f64 {
                    return Err(cf_rt(
                        &format!(
                            "In function ListGetAt(list, index), the value of index, {}, is not a valid as the first argument (this list has {} elements). Valid indexes are in the range 1 through the number of elements in the list.",
                            num_to_js(pos),
                            items.len()
                        ),
                        line,
                    ));
                }
                CVal::Str(items[pos as usize - 1].clone())
            }
            "now" => CVal::Str(js(CF_TS)),
            "dateformat" => {
                let dt = cf_date(&a[0], line)?;
                let mask = if a.len() > 1 { s(1) } else { js("dd-mmm-yy") };
                CVal::Str(cf_date_format(&dt, &mask))
            }
            "timeformat" => {
                let dt = cf_date(&a[0], line)?;
                let mask = if a.len() > 1 { s(1) } else { js("hh:mm tt") };
                CVal::Str(cf_time_format(&dt, &mask))
            }
            "isnumeric" => CVal::Bool(cf_num_maybe(&a[0]).is_some()),
            "isdefined" => {
                let n = lossy(&lower(js_trim(&s(0))));
                CVal::Bool(self.lookup(&n, "", None, true)?.is_some())
            }
            _ => return Err(Fault::new("E-4799", "unknown function", line)),
        })
    }

    fn ev(&mut self, n: &CEx) -> PR<CVal> {
        if let CEx::Chain(first, rest) = n {
            for _ in rest {
                self.rt.tick()?;
            }
            let mut acc = self.ev(first)?;
            for (op, rhs, line) in rest {
                let l = Some(*line);
                acc = match *op {
                    "and" => CVal::Bool(
                        cf_bool(&acc, l)? && {
                            let b = self.ev(rhs)?;
                            cf_bool(&b, l)?
                        },
                    ),
                    "or" => CVal::Bool(
                        cf_bool(&acc, l)? || {
                            let b = self.ev(rhs)?;
                            cf_bool(&b, l)?
                        },
                    ),
                    "xor" => {
                        let x = cf_bool(&acc, l)?;
                        let b = self.ev(rhs)?;
                        CVal::Bool(x != cf_bool(&b, l)?)
                    }
                    _ => {
                        let b = self.ev(rhs)?;
                        apply(op, &acc, &b, *line)?
                    }
                };
            }
            return Ok(acc);
        }
        self.rt.tick()?;
        match n {
            CEx::Lit(v) => Ok(v.clone()),
            CEx::Tpl(t) => Ok(CVal::Str(self.render(Some(t))?)),
            CEx::Var {
                name,
                display,
                line,
            } => Ok(self
                .lookup(name, display, Some(*line), false)?
                .unwrap_or(CVal::Str(JStr::new()))),
            CEx::Call { f, args, line } => {
                let mut vals = Vec::with_capacity(args.len());
                for a in args {
                    vals.push(self.ev(a)?);
                }
                Ok(match self.call(f, &vals, *line)? {
                    CVal::Str(s) => CVal::Str(cap(s)),
                    o => o,
                })
            }
            CEx::Not(a, line) => {
                let v = self.ev(a)?;
                Ok(CVal::Bool(!cf_bool(&v, Some(*line))?))
            }
            CEx::Neg(a, line) => {
                let v = self.ev(a)?;
                Ok(CVal::Num(-cf_num(&v, Some(*line))?))
            }
            CEx::Chain(..) => Err(Fault::new("E-4799", "unreachable", None)),
        }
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
            } => {
                let l = Some(*line);
                let from = cf_num(&CVal::Str(self.render(from.as_ref())?), l)?;
                let to = cf_num(&CVal::Str(self.render(to.as_ref())?), l)?;
                let step = match step {
                    Some(t) => cf_num(&CVal::Str(self.render(Some(t))?), l)?,
                    None => 1.0,
                };
                let mut v = from;
                while if step >= 0.0 { v <= to } else { v >= to } {
                    self.rt.tick()?;
                    self.vars.insert(index.clone(), CVal::Num(v));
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
                            num_to_js(code)
                        ),
                        Some(*line),
                    ));
                }
                let mut st = js(&num_to_js(code));
                st.push(b' ' as u16);
                st.extend(self.render(text.as_ref())?);
                self.status = Some(js_trim(&st).to_vec());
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
                    msg = js("Application");
                }
                let detail = self.render(detail.as_ref())?;
                self.rt.flush();
                if !detail.is_empty() {
                    let mut d = js("cfthrow detail: ");
                    d.extend(detail);
                    self.rt.log(d);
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
        }
    }
}

fn apply(op: &str, a: &CVal, b: &CVal, line: usize) -> PR<CVal> {
    let c = || cf_compare(a, b);
    let contains = || index_of(&lower(&cf_str(a)), &lower(&cf_str(b)), 0).is_some();
    Ok(CVal::Bool(match op {
        "eq" => c() == 0,
        "neq" => c() != 0,
        "gt" => c() > 0,
        "gte" => c() >= 0,
        "lt" => c() < 0,
        "lte" => c() <= 0,
        "contains" => contains(),
        "ncontains" => !contains(),
        "&" => {
            let mut s = cf_str(a);
            s.extend(cf_str(b));
            return Ok(CVal::Str(cap(s)));
        }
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
                    let xi = x.trunc();
                    let yi = y.trunc();
                    if yi == 0.0 {
                        return Err(cf_rt("Division by zero.", l));
                    }
                    if op == "mod" {
                        xi % yi
                    } else {
                        (xi / yi).trunc()
                    }
                }
                "^" => rt::js_pow(x, y),
                _ => return Err(Fault::new("E-4799", &format!("unknown operator {op}"), l)),
            };
            if !r.is_finite() {
                return Err(cf_rt("The arithmetic result is not a finite number.", l));
            }
            return Ok(CVal::Num(r + 0.0));
        }
    }))
}

fn compile(src: &[u16], big_stack: bool) -> PR<Vec<CSt>> {
    let nodes = lex(src)?;
    let mut c = Compiler {
        nest: Nest::new(big_stack),
        nodes,
        ni: 0,
    };
    c.seq(None, false, 0, 1)
}

fn run_cfml(src: &[u16], rt: &mut Rt) -> PR<()> {
    // Shallow templates run on the caller's stack; deeply nested ones are compiled
    // again and run on a dedicated big-stack thread (compiling has no side effects).
    match compile(src, false) {
        Ok(body) => execute_program(&body, rt),
        Err(e) if e.code == rt::RESTART => {
            rt::on_big_stack(move || execute_program(&compile(src, true)?, rt))
        }
        Err(e) => Err(e),
    }
}

fn execute_program(body: &[CSt], rt: &mut Rt) -> PR<()> {
    let mut vm = Vm {
        rt,
        vars: HashMap::new(),
        status: None,
    };
    vm.run(body)?;
    if vm.rt.rejected.is_none() {
        if let Some(st) = &vm.status {
            if parse_num(&st[..3.min(st.len())]) >= 400.0 {
                let st = st.clone();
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

    const UA: &str = "Mozilla/4.0 (compatible; MSIE 5.5; Windows NT 5.0)";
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

    fn cf_eval(expr: &str) -> String {
        let o = ok(&format!("<cfoutput>[#{expr}#]</cfoutput>"));
        let t = &o.trace[0];
        t[1..t.len() - 1].to_string()
    }

    #[test]
    fn shared_limits_headers_and_prototype_names() {
        assert!(fail(&"x".repeat(9000), "E-4701").message.contains("8192"));
        fail(&"\n".repeat(200), "E-4701");
        fail(r###"<cfheader name="Content-Type" value="x">"###, "E-4705");
        let o = ok(
            r###"<cfset __proto__ = "polluted"><cfset constructor = 1><cfset hasOwnProperty = "h">
<cfoutput>#__proto__#-#constructor#-#hasOwnProperty#-#IsDefined("toString")#-#IsDefined("__proto__")#</cfoutput>"###,
        );
        assert_eq!(o.trace, vec!["polluted-1-h-NO-YES"]);
        fail("<cfoutput>#valueOf#</cfoutput>", "E-4703");
    }

    #[test]
    fn shared_step_budget_exhaustion() {
        for src in [
            r###"<cfloop condition="1 EQ 1"></cfloop>"###,
            r###"<cfloop from="1" to="1000000000" index="i"></cfloop>"###,
        ] {
            let t0 = std::time::Instant::now();
            let e = fail(src, "E-4704");
            assert!(t0.elapsed().as_millis() < 1500);
            assert!(e.line.is_some());
        }
    }

    #[test]
    fn sample_passes_on_default_ctx() {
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
        let req = MiddlewareRequest {
            body: "SCHEMA-REV:2:3",
            ..ctx()
        };
        let with_rev = ok_with(SAMPLE, &req);
        assert_eq!(hdr(&with_rev, "X-CF-Complexity"), Some("enterprise"));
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
                "E-4730",
                "Command-line clients must be routed through the Allaire Spectra portal".into()
            ))
        );
        assert!(o.headers.is_empty());
    }

    #[test]
    fn functions() {
        let cases = [
            (r###"Len("abc")"###, "3"),
            (r###"Left("abcdef", 2)"###, "ab"),
            (r###"Right("abcdef", 2)"###, "ef"),
            (r###"Mid("abcdef", 2, 3)"###, "bcd"),
            (r###"UCase("abc")"###, "ABC"),
            (r###"LCase("ABC")"###, "abc"),
            (r###""<" & Trim("  a  ") & ">""###, "<a>"),
            (r###"Find("l", "hello")"###, "3"),
            (r###"Find("L", "hello")"###, "0"),
            (r###"Find("l", "hello", 4)"###, "4"),
            (r###"FindNoCase("L", "hello")"###, "3"),
            (r###"Replace("a.b.c", ".", "-")"###, "a-b.c"),
            (r###"Replace("a.b.c", ".", "-", "ALL")"###, "a-b-c"),
            (r###"Replace("a.b.c", ".", "-", "one")"###, "a-b.c"),
            (r###"Reverse("abc")"###, "cba"),
            (r###"ListLen("a,b,,c")"###, "3"),
            (r###"ListLen("a:b;c", ":;")"###, "3"),
            (r###"ListGetAt("a,b,,c", 3)"###, "c"),
            (r###"ListGetAt("a|b", 2, "|")"###, "b"),
            ("Now()", "{ts '1999-12-31 23:59:59'}"),
            (r###"DateFormat(Now(), "mm/dd/yy")"###, "12/31/99"),
            (r###"DateFormat(Now(), "yyyy-mm-dd")"###, "1999-12-31"),
            (
                r###"DateFormat(Now(), "dddd, mmmm d, yyyy")"###,
                "Friday, December 31, 1999",
            ),
            ("DateFormat(Now())", "31-Dec-99"),
            (r###"DateFormat("1/1/00", "mm/dd/yyyy")"###, "01/01/2000"),
            ("TimeFormat(Now())", "11:59 PM"),
            (r###"TimeFormat(Now(), "HH:mm:ss")"###, "23:59:59"),
            (r###"IsNumeric("12.5")"###, "YES"),
            (r###"IsNumeric("abc")"###, "NO"),
            (r###"IsDefined("CGI.PATH_INFO")"###, "YES"),
            (r###"IsDefined("nope")"###, "NO"),
        ];
        for (expr, want) in cases {
            assert_eq!(cf_eval(expr), want, "{expr}");
        }
        fail(r###"<cfset x = Left("abc", 0)>"###, "E-4706");
        fail(r###"<cfset x = ListGetAt("a,b", 3)>"###, "E-4706");
        fail(r###"<cfset x = DateFormat("not a date")>"###, "E-4706");
        fail(
            r###"<cfset x = Replace("a", "a", "b", "SOME")>"###,
            "E-4706",
        );
        fail(r###"<cfset x = Evaluate("1+1")>"###, "E-4707");
        fail(r###"<cfset x = Len("a", "b")>"###, "E-4702");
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
            ("3 LESS THAN OR EQUAL TO 3", "YES"),
            ("3 NOT EQUAL 3", "NO"),
            (r###""10" GT "9""###, "YES"),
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
            ("7 \\ 2", "3"),
            ("2 ^ 10", "1024"),
            ("10 / 4", "2.5"),
            ("-3 + 1", "-2"),
            (r###""5" + 1"###, "6"),
            (r###"IsDefined("nope") AND nope GT 1"###, "NO"),
        ];
        for (expr, want) in cases {
            assert_eq!(cf_eval(expr), want, "{expr}");
        }
        fail(r###"<cfset x = "a" + 1>"###, "E-4706");
        fail("<cfset x = 1 / 0>", "E-4706");
    }

    #[test]
    fn scopes() {
        let o = ok("<cfoutput>#cgi.request_method#|#CGI.Path_Info#|#Cgi.HTTP_USER_AGENT#|#CGI.CONTENT_LENGTH#|[#CGI.NO_SUCH#]|#form.BODY#</cfoutput>");
        assert_eq!(
            o.trace,
            vec![format!("POST|/api/v1/items|{UA}|17|[]|{BODY}")]
        );
        let v = ok(
            r###"<cfset Foo = "bar"><cfset variables.baz = FOO & "!"><cfoutput>#foo# #VARIABLES.BAZ#</cfoutput>"###,
        );
        assert_eq!(v.trace, vec!["bar bar!"]);
        let u = fail("<cfset a = 1>\n<cfset b = missing + 1>", "E-4703");
        assert_eq!(u.line, Some(2));
        assert!(u.message.contains("Variable MISSING is undefined"));
        fail("<cfoutput>#FORM.nofield#</cfoutput>", "E-4703");
        fail(r###"<cfset CGI.PATH_INFO = "/x">"###, "E-4702");
        fail(r###"<cfset session.user = "x">"###, "E-4708");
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
</cfif>"###);
        assert_eq!(
            o.trace,
            vec![
                "Ticket #42: item #5 costs $10.00",
                "Plain text with #n# outside cfoutput",
                "exactly five"
            ]
        );
        let un = fail("<cfset a = 1>\n\n<cfoutput>Price #a</cfoutput>", "E-4702");
        assert_eq!(un.line, Some(3));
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
<cfset n = 2>
<cfloop from="1" to="#n#" index="x"><cfset s = s & "#x#"></cfloop>
<cfoutput>#s#|#k#</cfoutput>"###);
        assert_eq!(o.trace, vec!["1,4,7,10,32112|4"]);
        fail(r###"<cfloop list="a,b" index="x"></cfloop>"###, "E-4708");
        fail("<cfbreak>", "E-4702");
    }

    #[test]
    fn effects() {
        let h = ok(
            r###"<cfset v = "hello"><cfheader name="X-CF-Test" value="#UCase(v)#-#Len(v)#"><cfheader name = 'X-Single' value = 'q' />"###,
        );
        assert_eq!(
            h.headers,
            vec![
                ("X-CF-Test".to_string(), "HELLO-5".to_string()),
                ("X-Single".to_string(), "q".to_string())
            ]
        );
        let loc = ok(
            r###"<cflocation url="/cf/#LCase(CGI.REQUEST_METHOD)#" addtoken="no"><cfheader name="X-Never" value="x">"###,
        );
        assert_eq!(loc.rewritten_path.as_deref(), Some("/cf/post"));
        assert!(loc.headers.is_empty());
        fail(r###"<cflocation url="https://example.com/">"###, "E-4709");
        let th = ok(
            r###"<cflog text="first"><cfthrow message="Denied by #CGI.REQUEST_METHOD# policy" detail="see memo"><cflog text="never">"###,
        );
        assert_eq!(
            th.rejected,
            Some(("E-4730", "Denied by POST policy".to_string()))
        );
        assert_eq!(th.trace, vec!["first", "cfthrow detail: see memo"]);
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
        fail(r###"<cfheader name="X-A">"###, "E-4702");
        fail("<cflog>", "E-4702");
    }

    #[test]
    fn comments_tags_and_syntax_errors() {
        let o = ok(
            r###"<!--- outer <!--- inner ---> still comment <cfthrow message="no"> --->
<CFSET X = 1><CFIF x eq 1><CFLOG TEXT="upper"></CFIF>"###,
        );
        assert_eq!(o.trace, vec!["upper"]);
        assert_eq!(
            fail("<cfset a = 1>\n<cfif a EQ 1>\n<cflog text='x'>", "E-4702").line,
            Some(2)
        );
        assert_eq!(fail("<cfset a = 1>\n</cfloop>", "E-4702").line, Some(2));
        let eq = fail("\n\n<cfif 1 = 1></cfif>", "E-4702");
        assert_eq!(eq.line, Some(3));
        assert!(eq.message.contains("use EQ"));
        fail("<cfif 2 < 1></cfif>", "E-4702");
        fail("<cfelse>", "E-4702");
        fail("<!--- never closed", "E-4702");
        fail(r###"<cfset x = "unterminated>"###, "E-4702");
        fail("<cfoutput><cfoutput>x</cfoutput></cfoutput>", "E-4702");
        fail(
            r###"<cfquery datasource="prod">DROP TABLE users</cfquery>"###,
            "E-4708",
        );
        fail(
            &format!("<cfset x = {}1{}>", "(".repeat(80), ")".repeat(80)),
            "E-4702",
        );
    }

    #[test]
    fn dates_and_numbers_match_js() {
        // 1900-02-29 does not exist: Date.UTC rolls over to Thursday 1900-03-01
        assert_eq!(
            cf_eval(r###"DateFormat("2/29/1900", "dddd ddd dd d")"###),
            "Thursday Thu 29 29"
        );
        // Date.UTC maps years 0..99 to 1900..1999 (1950-03-03 was a Friday)
        assert_eq!(
            cf_eval(r###"DateFormat("{ts '0050-02-31 00:00:00'}", "dddd mmmm d yyyy")"###),
            "Friday February 31 50"
        );
        assert_eq!(cf_eval("1/3"), "0.333333333333");
        assert_eq!(cf_eval("123456789012.5 * 1"), "123456789013");
        assert_eq!(cf_eval("99999999999999999999999"), "1e+23");
    }

    #[test]
    fn deep_templates_on_a_small_stack() {
        let h = std::thread::Builder::new()
            .stack_size(1 << 20)
            .spawn(|| {
                let parens = format!("<cfset x = {}1{}>", "(".repeat(62), ")".repeat(62));
                ok(&parens);
                let ifs = format!(
                    "{}<cflog text=\"deep\">{}",
                    "<cfif 1>".repeat(62),
                    "</cfif>".repeat(62)
                );
                assert_eq!(ok(&ifs).trace, vec!["deep"]);
                let chain = format!("<cfset x = 1{}><cfoutput>#x#</cfoutput>", "+1".repeat(3000));
                assert_eq!(ok(&chain).trace, vec!["3001"]);
            })
            .unwrap();
        h.join().unwrap();
    }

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
            "(",
            ")",
            ",",
            "+",
            "-",
            "^",
            "&",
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
            "condition=",
            "statuscode=",
            "Len(",
            "Left(",
            "DateFormat(",
            "Now()",
            "CGI.",
            "FORM.",
            "\n",
            " ",
            "é",
            "😀",
            "</cf",
            "<cf",
        ];
        for _ in 0..3000 {
            let n = (rnd() % 40) as usize;
            let mut s = String::new();
            for _ in 0..n {
                s.push_str(words[(rnd() % words.len() as u64) as usize]);
            }
            let _ = run(&s, &ctx());
            let bytes: Vec<u8> = (0..(rnd() % 64)).map(|_| (rnd() % 128) as u8).collect();
            let _ = run(&String::from_utf8_lossy(&bytes), &ctx());
        }
    }
}

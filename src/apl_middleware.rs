//! APL-Based Enterprise Request Middleware Interpreter (`src/apl_middleware.rs`).
//!
//! Allows enterprise architects to write cryptic single-line request middleware in APL
//! (using authentic Unicode APL glyphs: `←`, `⍴`, `⍳`, `⌽`, `≢`, `↑`, `↓`, `⍋`, `⍒`, `∊`,
//! `+/`, `×/`, `⌈/`, `⌊/`, `⎕`, `⍝`)!
//!
//! Built-in request quad-variables:
//! - `⎕VERB` — Outer HTTP method string (e.g. `"GET"` / `"POST"`)
//! - `⎕PATH` — Request path string
//! - `⎕BODY` — Decoded payload / raw body string
//! - `⎕UA`   — `User-Agent` header string
//! - `⎕LEN`  — Numeric body length in bytes
//!
//! Statements:
//! - `⍝ ...`                  — APL comment (ignored)
//! - `VAR ← expr`             — Assign scalar, numeric vector, or string variable
//! - `⎕TAG 'X-Hdr' expr`      — Inject a custom response header computed by an APL expression
//! - `⎕REJECT expr`           — Reject the request with catalog error `E-1015` if `expr` is truthy (non-zero / non-empty)
//! - `⎕← expr`                — Append expression output to middleware trace log

use std::collections::HashMap;
use std::fmt;

#[derive(Debug, Clone, PartialEq)]
pub enum AplValue {
    Num(f64),
    Vec(Vec<f64>),
    Str(String),
}

impl AplValue {
    pub fn is_truthy(&self) -> bool {
        match self {
            Self::Num(n) => *n != 0.0,
            Self::Vec(v) => v.iter().any(|&x| x != 0.0),
            Self::Str(s) => !s.is_empty(),
        }
    }
}

impl fmt::Display for AplValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Num(n) => {
                if n.fract() == 0.0 {
                    write!(f, "{}", *n as i64)
                } else {
                    write!(f, "{:.4}", n)
                }
            }
            Self::Vec(v) => {
                let parts: Vec<String> = v
                    .iter()
                    .map(|&n| {
                        if n.fract() == 0.0 {
                            format!("{}", n as i64)
                        } else {
                            format!("{:.2}", n)
                        }
                    })
                    .collect();
                write!(f, "{}", parts.join(" "))
            }
            Self::Str(s) => f.write_str(s),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AplRequestContext<'a> {
    pub verb: &'a str,
    pub path: &'a str,
    pub user_agent: &'a str,
    pub body: &'a str,
    pub body_len: usize,
}

#[derive(Debug, Clone)]
pub struct AplMiddlewareOutcome {
    pub injected_headers: Vec<(String, String)>,
    pub trace_log: Vec<String>,
    pub rejected_reason: Option<String>,
}

/// Evaluate an APL middleware script line-by-line against an incoming request context.
pub fn run_apl_middleware(
    script: &str,
    ctx: &AplRequestContext<'_>,
) -> Result<AplMiddlewareOutcome, String> {
    let mut env: HashMap<String, AplValue> = HashMap::new();
    env.insert("⎕VERB".to_string(), AplValue::Str(ctx.verb.to_string()));
    env.insert("⎕PATH".to_string(), AplValue::Str(ctx.path.to_string()));
    env.insert("⎕UA".to_string(), AplValue::Str(ctx.user_agent.to_string()));
    env.insert("⎕BODY".to_string(), AplValue::Str(ctx.body.to_string()));
    env.insert("⎕LEN".to_string(), AplValue::Num(ctx.body_len as f64));

    let mut outcome = AplMiddlewareOutcome {
        injected_headers: Vec::new(),
        trace_log: Vec::new(),
        rejected_reason: None,
    };

    for (line_no, raw_line) in script.lines().enumerate() {
        // Strip APL comment starting with `⍝` (outside single quotes)
        let line = strip_apl_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        if let Some(rest) = line.strip_prefix("⎕←") {
            let val = eval_apl_expr(rest.trim(), &env)
                .map_err(|e| format!("APL line {}: {}", line_no + 1, e))?;
            outcome.trace_log.push(val.to_string());
        } else if let Some(rest) = line.strip_prefix("⎕REJECT") {
            let val = eval_apl_expr(rest.trim(), &env)
                .map_err(|e| format!("APL line {}: {}", line_no + 1, e))?;
            if val.is_truthy() {
                outcome.rejected_reason = Some(format!(
                    "Rejected by APL middleware expression on line {} (value: {})",
                    line_no + 1,
                    val
                ));
                return Ok(outcome);
            }
        } else if let Some(rest) = line.strip_prefix("⎕TAG") {
            let trimmed = rest.trim();
            if !trimmed.starts_with('\'') {
                return Err(format!(
                    "APL line {}: ⎕TAG expects single-quoted header name first, e.g. ⎕TAG 'X-APL' ⌽⎕VERB",
                    line_no + 1
                ));
            }
            let after_open = &trimmed[1..];
            let close_q = after_open
                .find('\'')
                .ok_or_else(|| format!("APL line {}: unterminated header name", line_no + 1))?;
            let hdr_name = after_open[..close_q].to_string();
            let expr_str = after_open[close_q + 1..].trim();
            let val = eval_apl_expr(expr_str, &env)
                .map_err(|e| format!("APL line {}: {}", line_no + 1, e))?;
            outcome.injected_headers.push((hdr_name, val.to_string()));
        } else if let Some((lhs, rhs)) = split_assignment(line) {
            let val = eval_apl_expr(rhs.trim(), &env)
                .map_err(|e| format!("APL line {}: {}", line_no + 1, e))?;
            env.insert(lhs.trim().to_string(), val);
        } else {
            let val = eval_apl_expr(line, &env)
                .map_err(|e| format!("APL line {}: {}", line_no + 1, e))?;
            outcome.trace_log.push(val.to_string());
        }
    }

    Ok(outcome)
}

fn strip_apl_comment(line: &str) -> &str {
    let mut in_str = false;
    for (idx, ch) in line.char_indices() {
        if ch == '\'' {
            in_str = !in_str;
        } else if ch == '⍝' && !in_str {
            return &line[..idx];
        }
    }
    line
}

fn split_assignment(line: &str) -> Option<(&str, &str)> {
    let mut in_str = false;
    for (idx, ch) in line.char_indices() {
        if ch == '\'' {
            in_str = !in_str;
        } else if ch == '←' && !in_str {
            return Some((&line[..idx], &line[idx + ch.len_utf8()..]));
        }
    }
    None
}

/// Evaluate a right-to-left APL expression supporting monadic & dyadic APL glyphs.
pub fn eval_apl_expr(expr: &str, env: &HashMap<String, AplValue>) -> Result<AplValue, String> {
    let s = expr.trim();
    if s.is_empty() {
        return Err("Empty APL expression".to_string());
    }

    // Reduction operators (`+/`, `×/`, `⌈/`, `⌊/`)
    for (op, init_kind) in [("+/", "add"), ("×/", "mul"), ("⌈/", "max"), ("⌊/", "min")] {
        if let Some(rhs) = s.strip_prefix(op) {
            let v = eval_apl_expr(rhs, env)?;
            return apply_reduce(init_kind, v);
        }
    }

    // Monadic prefix glyphs
    for glyph in ['⌽', '⍴', '≢', '⍳', '⍋', '⍒', '∼', '⌈', '⌊'] {
        if let Some(rhs) = s.strip_prefix(glyph) {
            // Check it's not a dyadic expression with something before it (already handled since glyph is at index 0)
            let v = eval_apl_expr(rhs, env)?;
            return apply_monadic(glyph, v);
        }
    }

    // Check dyadic operators at top-level (leftmost split gives right-to-left evaluation!)
    if let Some((lhs_s, op, rhs_s)) = find_first_dyadic(s) {
        let lhs = eval_apl_atom(lhs_s.trim(), env)?;
        let rhs = eval_apl_expr(rhs_s.trim(), env)?;
        return apply_dyadic(op, lhs, rhs);
    }

    eval_apl_atom(s, env)
}

fn find_first_dyadic(s: &str) -> Option<(&str, char, &str)> {
    let dyadics = [
        '∊', '↑', '↓', ',', '+', '-', '×', '÷', '=', '≠', '≡', '∧', '∨', '>', '<', '≥', '≤',
    ];
    let mut in_str = false;
    let mut depth = 0usize;
    for (idx, ch) in s.char_indices() {
        if ch == '\'' {
            in_str = !in_str;
            continue;
        }
        if in_str {
            continue;
        }
        if ch == '(' {
            depth += 1;
            continue;
        }
        if ch == ')' {
            depth = depth.saturating_sub(1);
            continue;
        }
        if depth == 0 && idx > 0 && dyadics.contains(&ch) {
            // Avoid splitting a negative sign in a numeric vector like `¯5` (APL uses high minus `¯`)
            let lhs = &s[..idx];
            let rhs = &s[idx + ch.len_utf8()..];
            if !lhs.trim().is_empty() && !rhs.trim().is_empty() {
                return Some((lhs, ch, rhs));
            }
        }
    }
    None
}

fn eval_apl_atom(s: &str, env: &HashMap<String, AplValue>) -> Result<AplValue, String> {
    if s.starts_with('(') && s.ends_with(')') {
        return eval_apl_expr(&s[1..s.len() - 1], env);
    }
    if s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2 {
        return Ok(AplValue::Str(s[1..s.len() - 1].replace("''", "'")));
    }
    if let Some(v) = env.get(s) {
        return Ok(v.clone());
    }
    // Numeric scalar or space-separated APL numeric vector (supporting high-minus `¯`)
    let tokens: Vec<&str> = s.split_whitespace().collect();
    if !tokens.is_empty() {
        let mut nums = Vec::with_capacity(tokens.len());
        let mut all_ok = true;
        for tok in &tokens {
            let norm = tok.replace('¯', "-");
            if let Ok(n) = norm.parse::<f64>() {
                nums.push(n);
            } else {
                all_ok = false;
                break;
            }
        }
        if all_ok {
            return if nums.len() == 1 {
                Ok(AplValue::Num(nums[0]))
            } else {
                Ok(AplValue::Vec(nums))
            };
        }
    }
    Err(format!("Unknown APL symbol or literal '{}'", s))
}

fn apply_reduce(kind: &str, v: AplValue) -> Result<AplValue, String> {
    let nums = match v {
        AplValue::Num(n) => vec![n],
        AplValue::Vec(xs) => xs,
        AplValue::Str(s) => s.bytes().map(|b| b as f64).collect(),
    };
    if nums.is_empty() {
        return Ok(AplValue::Num(0.0));
    }
    let res = match kind {
        "add" => nums.iter().copied().sum(),
        "mul" => nums.iter().copied().product(),
        "max" => nums.iter().copied().fold(f64::NEG_INFINITY, f64::max),
        "min" => nums.iter().copied().fold(f64::INFINITY, f64::min),
        _ => 0.0,
    };
    Ok(AplValue::Num(res))
}

fn apply_monadic(op: char, v: AplValue) -> Result<AplValue, String> {
    match op {
        '⌽' => match v {
            AplValue::Str(s) => Ok(AplValue::Str(s.chars().rev().collect())),
            AplValue::Vec(mut xs) => {
                xs.reverse();
                Ok(AplValue::Vec(xs))
            }
            AplValue::Num(n) => Ok(AplValue::Num(n)),
        },
        '⍴' | '≢' => match v {
            AplValue::Str(s) => Ok(AplValue::Num(s.chars().count() as f64)),
            AplValue::Vec(xs) => Ok(AplValue::Num(xs.len() as f64)),
            AplValue::Num(_) => Ok(AplValue::Num(1.0)),
        },
        '⍳' => match v {
            AplValue::Num(n) => {
                let k = (n.max(0.0) as usize).min(256);
                Ok(AplValue::Vec((1..=k).map(|i| i as f64).collect()))
            }
            _ => Err("⍳ (iota) expects a non-negative integer".to_string()),
        },
        '⍋' => match v {
            AplValue::Str(s) => {
                let mut chars: Vec<char> = s.chars().collect();
                chars.sort();
                Ok(AplValue::Str(chars.into_iter().collect()))
            }
            AplValue::Vec(mut xs) => {
                xs.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
                Ok(AplValue::Vec(xs))
            }
            AplValue::Num(n) => Ok(AplValue::Num(n)),
        },
        '⍒' => match v {
            AplValue::Str(s) => {
                let mut chars: Vec<char> = s.chars().collect();
                chars.sort_by(|a, b| b.cmp(a));
                Ok(AplValue::Str(chars.into_iter().collect()))
            }
            AplValue::Vec(mut xs) => {
                xs.sort_by(|a, b| b.partial_cmp(a).unwrap_or(std::cmp::Ordering::Equal));
                Ok(AplValue::Vec(xs))
            }
            AplValue::Num(n) => Ok(AplValue::Num(n)),
        },
        '∼' => Ok(AplValue::Num(if v.is_truthy() { 0.0 } else { 1.0 })),
        '⌈' => match v {
            AplValue::Num(n) => Ok(AplValue::Num(n.ceil())),
            _ => Err("⌈ expects number".to_string()),
        },
        '⌊' => match v {
            AplValue::Num(n) => Ok(AplValue::Num(n.floor())),
            _ => Err("⌊ expects number".to_string()),
        },
        _ => Err(format!("Unsupported monadic APL op '{}'", op)),
    }
}

fn apply_dyadic(op: char, lhs: AplValue, rhs: AplValue) -> Result<AplValue, String> {
    match op {
        ',' => Ok(AplValue::Str(format!("{}{}", lhs, rhs))),
        '∊' => match (&lhs, &rhs) {
            (AplValue::Str(needle), AplValue::Str(hay)) => {
                Ok(AplValue::Num(if hay.contains(needle.as_str()) {
                    1.0
                } else {
                    0.0
                }))
            }
            (AplValue::Num(x), AplValue::Vec(xs)) => {
                Ok(AplValue::Num(if xs.contains(x) { 1.0 } else { 0.0 }))
            }
            _ => Ok(AplValue::Num(0.0)),
        },
        '↑' => match (lhs, rhs) {
            (AplValue::Num(n), AplValue::Str(s)) => {
                let k = n.max(0.0) as usize;
                Ok(AplValue::Str(s.chars().take(k).collect()))
            }
            (AplValue::Num(n), AplValue::Vec(xs)) => {
                let k = n.max(0.0) as usize;
                Ok(AplValue::Vec(xs.into_iter().take(k).collect()))
            }
            _ => Err("↑ (take) expects integer count on left".to_string()),
        },
        '↓' => match (lhs, rhs) {
            (AplValue::Num(n), AplValue::Str(s)) => {
                let k = n.max(0.0) as usize;
                Ok(AplValue::Str(s.chars().skip(k).collect()))
            }
            (AplValue::Num(n), AplValue::Vec(xs)) => {
                let k = n.max(0.0) as usize;
                Ok(AplValue::Vec(xs.into_iter().skip(k).collect()))
            }
            _ => Err("↓ (drop) expects integer count on left".to_string()),
        },
        '=' | '≡' => Ok(AplValue::Num(if lhs == rhs { 1.0 } else { 0.0 })),
        '≠' => Ok(AplValue::Num(if lhs != rhs { 1.0 } else { 0.0 })),
        '∧' => Ok(AplValue::Num(if lhs.is_truthy() && rhs.is_truthy() {
            1.0
        } else {
            0.0
        })),
        '∨' => Ok(AplValue::Num(if lhs.is_truthy() || rhs.is_truthy() {
            1.0
        } else {
            0.0
        })),
        '+' | '-' | '×' | '÷' | '>' | '<' | '≥' | '≤' => match (lhs, rhs) {
            (AplValue::Num(a), AplValue::Num(b)) => {
                let r = match op {
                    '+' => a + b,
                    '-' => a - b,
                    '×' => a * b,
                    '÷' => {
                        if b == 0.0 {
                            0.0
                        } else {
                            a / b
                        }
                    }
                    '>' => {
                        if a > b {
                            1.0
                        } else {
                            0.0
                        }
                    }
                    '<' => {
                        if a < b {
                            1.0
                        } else {
                            0.0
                        }
                    }
                    '≥' => {
                        if a >= b {
                            1.0
                        } else {
                            0.0
                        }
                    }
                    '≤' => {
                        if a <= b {
                            1.0
                        } else {
                            0.0
                        }
                    }
                    _ => 0.0,
                };
                Ok(AplValue::Num(r))
            }
            _ => Err(format!("Numeric dyadic '{}' requires scalar numbers", op)),
        },
        _ => Err(format!("Unsupported dyadic APL op '{}'", op)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apl_middleware_tags_and_rejects() {
        let script = r#"
⍝ Reverse verb, compute iota sum, and reject curl!
SUM ← +/⍳10
⎕TAG 'X-APL-Rev-Verb' ⌽⎕VERB
⎕TAG 'X-APL-Iota-Sum' SUM
⎕TAG 'X-APL-Path-Sorted' ⍒⎕PATH
⎕REJECT 'curl' ∊ ⎕UA
"#;
        let ok_ctx = AplRequestContext {
            verb: "POST",
            path: "/api/v1/items",
            user_agent: "COBOL-HttpClient/1.0",
            body: "",
            body_len: 0,
        };
        let res = run_apl_middleware(script, &ok_ctx).unwrap();
        assert!(res.rejected_reason.is_none());
        assert_eq!(
            res.injected_headers[0],
            ("X-APL-Rev-Verb".to_string(), "TSOP".to_string())
        );
        assert_eq!(
            res.injected_headers[1],
            ("X-APL-Iota-Sum".to_string(), "55".to_string())
        );

        let bad_ctx = AplRequestContext {
            verb: "GET",
            path: "/api",
            user_agent: "curl/8.5.0",
            body: "",
            body_len: 0,
        };
        let rej = run_apl_middleware(script, &bad_ctx).unwrap();
        assert!(rej.rejected_reason.is_some());
    }
}

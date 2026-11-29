//! Replays `tests/fixtures/mw_vbscript_cfml_golden.json` (recorded from the JavaScript
//! reference interpreters in `netlify/lib/legacy_middleware.mjs`) against the Rust
//! VBScript and CFML ports and asserts identical results, step counts included.
//!
//! Set `MW_GOLDEN_FILE=/path/to/extra.json` to replay an additional (e.g. fuzz) fixture
//! with the same format via the ignored `replay_extra_fixture` test.

use api_mystifier::middleware_common::{MiddlewareRequest, MiddlewareResult};
use api_mystifier::{mw_cfml, mw_vbscript};

// ---- minimal JSON reader (UTF-16 aware, lone surrogates become U+FFFD) ------------

#[derive(Debug, Clone, PartialEq)]
enum J {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

impl J {
    fn get(&self, k: &str) -> &J {
        match self {
            J::Obj(m) => m
                .iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v)
                .unwrap_or(&J::Null),
            _ => &J::Null,
        }
    }
    fn str(&self) -> Option<&str> {
        match self {
            J::Str(s) => Some(s),
            _ => None,
        }
    }
    fn arr(&self) -> &[J] {
        match self {
            J::Arr(a) => a,
            _ => &[],
        }
    }
}

struct Reader<'a> {
    b: &'a [u8],
    i: usize,
}

impl Reader<'_> {
    fn ws(&mut self) {
        while self.i < self.b.len() && (self.b[self.i] as char).is_ascii_whitespace() {
            self.i += 1;
        }
    }
    fn value(&mut self) -> J {
        self.ws();
        match self.b[self.i] {
            b'{' => {
                self.i += 1;
                let mut m = Vec::new();
                loop {
                    self.ws();
                    if self.b[self.i] == b'}' {
                        self.i += 1;
                        break;
                    }
                    let J::Str(k) = self.value() else {
                        panic!("key")
                    };
                    self.ws();
                    assert_eq!(self.b[self.i], b':');
                    self.i += 1;
                    let v = self.value();
                    m.push((k, v));
                    self.ws();
                    if self.b[self.i] == b',' {
                        self.i += 1;
                    }
                }
                J::Obj(m)
            }
            b'[' => {
                self.i += 1;
                let mut a = Vec::new();
                loop {
                    self.ws();
                    if self.b[self.i] == b']' {
                        self.i += 1;
                        break;
                    }
                    a.push(self.value());
                    self.ws();
                    if self.b[self.i] == b',' {
                        self.i += 1;
                    }
                }
                J::Arr(a)
            }
            b'"' => {
                self.i += 1;
                let mut units: Vec<u16> = Vec::new();
                loop {
                    let c = self.b[self.i];
                    if c == b'"' {
                        self.i += 1;
                        break;
                    }
                    if c == b'\\' {
                        let e = self.b[self.i + 1];
                        self.i += 2;
                        match e {
                            b'n' => units.push(10),
                            b'r' => units.push(13),
                            b't' => units.push(9),
                            b'b' => units.push(8),
                            b'f' => units.push(12),
                            b'u' => {
                                let h = std::str::from_utf8(&self.b[self.i..self.i + 4]).unwrap();
                                units.push(u16::from_str_radix(h, 16).unwrap());
                                self.i += 4;
                            }
                            other => units.push(other as u16),
                        }
                        continue;
                    }
                    // raw UTF-8 sequence
                    let len = match c {
                        0x00..=0x7f => 1,
                        0xc0..=0xdf => 2,
                        0xe0..=0xef => 3,
                        _ => 4,
                    };
                    let s = std::str::from_utf8(&self.b[self.i..self.i + len]).unwrap();
                    units.extend(s.encode_utf16());
                    self.i += len;
                }
                J::Str(String::from_utf16_lossy(&units))
            }
            b't' => {
                self.i += 4;
                J::Bool(true)
            }
            b'f' => {
                self.i += 5;
                J::Bool(false)
            }
            b'n' => {
                self.i += 4;
                J::Null
            }
            _ => {
                let st = self.i;
                while self.i < self.b.len() && b"+-0123456789.eE".contains(&self.b[self.i]) {
                    self.i += 1;
                }
                J::Num(
                    std::str::from_utf8(&self.b[st..self.i])
                        .unwrap()
                        .parse()
                        .unwrap(),
                )
            }
        }
    }
}

fn parse(text: &str) -> J {
    Reader {
        b: text.as_bytes(),
        i: 0,
    }
    .value()
}

// ---- replay -------------------------------------------------------------------------

fn expected_matches(got: &MiddlewareResult, want: &J) -> Result<(), String> {
    let ok = want.get("ok") == &J::Bool(true);
    match got {
        Ok(o) => {
            if !ok {
                return Err(format!(
                    "expected failure {:?} {:?} (line {:?}), got ok {o:?}",
                    want.get("code"),
                    want.get("message"),
                    want.get("line")
                ));
            }
            let headers: Vec<(String, String)> = want
                .get("headers")
                .arr()
                .iter()
                .map(|h| {
                    let a = h.arr();
                    (
                        a[0].str().unwrap().to_string(),
                        a[1].str().unwrap().to_string(),
                    )
                })
                .collect();
            let trace: Vec<String> = want
                .get("trace")
                .arr()
                .iter()
                .map(|t| t.str().unwrap().to_string())
                .collect();
            let rejected = want.get("rejected").str().map(|m| {
                (
                    want.get("rejectionCode").str().unwrap_or("").to_string(),
                    m.to_string(),
                )
            });
            let got_rej = o.rejected.as_ref().map(|(c, m)| (c.to_string(), m.clone()));
            let rewritten = want.get("rewrittenPath").str().map(str::to_string);
            let steps = match want.get("steps") {
                J::Num(n) => *n as u32,
                _ => u32::MAX,
            };
            let mut diffs = Vec::new();
            if o.headers != headers {
                diffs.push(format!("headers: got {:?} want {headers:?}", o.headers));
            }
            if o.trace != trace {
                let at = o
                    .trace
                    .iter()
                    .zip(trace.iter())
                    .position(|(a, b)| a != b)
                    .unwrap_or(o.trace.len().min(trace.len()));
                diffs.push(format!(
                    "trace (len {} vs {}) first difference at #{at}: got {:?} want {:?}",
                    o.trace.len(),
                    trace.len(),
                    o.trace.get(at),
                    trace.get(at)
                ));
            }
            if got_rej != rejected {
                diffs.push(format!("rejected: got {got_rej:?} want {rejected:?}"));
            }
            if o.rewritten_path != rewritten {
                diffs.push(format!(
                    "rewritten: got {:?} want {rewritten:?}",
                    o.rewritten_path
                ));
            }
            if o.steps != steps {
                diffs.push(format!("steps: got {} want {steps}", o.steps));
            }
            if diffs.is_empty() {
                Ok(())
            } else {
                Err(diffs.join("; "))
            }
        }
        Err(e) => {
            if ok {
                return Err(format!("expected ok, got {e:?}"));
            }
            let code = want.get("code").str().unwrap_or("");
            let msg = want.get("message").str().unwrap_or("");
            let line = match want.get("line") {
                J::Num(n) => Some(*n as usize),
                _ => None,
            };
            if e.code != code || e.message != msg || e.line != line {
                return Err(format!(
                    "error: got ({}, {:?}, {:?}) want ({code}, {msg:?}, {line:?})",
                    e.code, e.message, e.line
                ));
            }
            Ok(())
        }
    }
}

fn replay(text: &str) -> (usize, Vec<String>) {
    let doc = parse(text);
    let mut failures = Vec::new();
    let cases = doc.get("cases").arr();
    for (n, c) in cases.iter().enumerate() {
        let lang = c.get("lang").str().unwrap();
        let script = c.get("script").str().unwrap();
        let ctx = c.get("ctx");
        let req = MiddlewareRequest {
            verb: ctx.get("verb").str().unwrap(),
            path: ctx.get("path").str().unwrap(),
            user_agent: ctx.get("ua").str().unwrap(),
            body: ctx.get("body").str().unwrap(),
        };
        let got = match lang {
            "vbscript" => mw_vbscript::run(script, &req),
            _ => mw_cfml::run(script, &req),
        };
        if let Err(d) = expected_matches(&got, c.get("result")) {
            let shown: String = script.chars().take(160).collect();
            failures.push(format!(
                "#{n} [{lang}] ua={:?} script={shown:?}\n    {d}",
                req.user_agent
            ));
        }
    }
    (cases.len(), failures)
}

#[test]
fn golden_fixture_matches_js_reference() {
    let text = include_str!("fixtures/mw_vbscript_cfml_golden.json");
    let doc = parse(text);
    assert_eq!(
        doc.get("samples").get("vbscript").str(),
        Some(mw_vbscript::SAMPLE),
        "VBScript SAMPLE differs from VBSCRIPT_SAMPLE"
    );
    assert_eq!(
        doc.get("samples").get("cfml").str(),
        Some(mw_cfml::SAMPLE),
        "CFML SAMPLE differs from CFML_SAMPLE"
    );
    let (n, failures) = replay(text);
    assert!(n > 1000, "fixture has only {n} cases");
    assert!(
        failures.is_empty(),
        "{} of {n} golden cases differ:\n{}",
        failures.len(),
        failures
            .iter()
            .take(40)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
#[ignore = "set MW_GOLDEN_FILE to replay an extra (fuzz) fixture"]
fn replay_extra_fixture() {
    let Ok(path) = std::env::var("MW_GOLDEN_FILE") else {
        return;
    };
    let text = std::fs::read_to_string(path).unwrap();
    let (n, failures) = replay(&text);
    assert!(
        failures.is_empty(),
        "{} of {n} cases differ:\n{}",
        failures.len(),
        failures
            .iter()
            .take(40)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

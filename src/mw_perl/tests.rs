//! Perl & PECL middleware tests: a port of the Perl-middleware cases from
//! `tests/netlify_mystifier.test.mjs`, plus the JS golden replay.

use super::*;
use crate::mw_abap::tests::json::J;

const DEFAULT: MiddlewareRequest<'static> = MiddlewareRequest {
    verb: "",
    path: "",
    user_agent: "",
    body: "",
};

fn wrap(body: &str) -> String {
    format!("#!/usr/bin/perl\nuse strict;\nuse PECL::perl;\n{body}\n1;")
}
fn hdr<'a>(o: &'a MiddlewareOutcome, name: &str) -> Option<&'a str> {
    o.headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

#[test]
fn sample_runs_and_rewrites() {
    let req = MiddlewareRequest {
        verb: "post",
        path: "/api/v1/items",
        user_agent: "Mozilla",
        body: "abc",
    };
    let (r, ext) = run_with_extensions(SAMPLE, &req);
    let o = r.expect("sample must run");
    assert_eq!(o.rejected, None);
    assert_eq!(hdr(&o, "X-Perl-Rewritten-Path"), Some("/ESB-99/V1/ITEMS"));
    assert_eq!(hdr(&o, "X-Perl-Reversed-Verb"), Some("TSOP"));
    assert_eq!(hdr(&o, "X-Perl-Body-Length"), Some("3"));
    assert_eq!(hdr(&o, "X-APCu-Cache"), Some("HIT (warm since 1999)"));
    assert_eq!(o.trace, ["Policy evaluated for POST /ESB-99/V1/ITEMS"]);
    assert_eq!(ext, ["pecl/perl-1.0.1", "pecl/apcu-5.1.0-1999"]);
}

#[test]
fn sample_dies_for_postman() {
    let req = MiddlewareRequest {
        verb: "POST",
        path: "/api/v1/items",
        user_agent: "PostmanRuntime/7.39",
        body: "",
    };
    let (r, ext) = run_with_extensions(SAMPLE, &req);
    let o = r.expect("die is a rejection, not a fault");
    assert_eq!(
        o.rejected,
        Some((
            "E-4605",
            "REST tooling detected at middleware.pl line 15.".to_string()
        ))
    );
    assert!(o.headers.is_empty());
    assert!(ext.is_empty());
}

#[test]
fn rejects_unsafe_scripts_with_catalog_codes() {
    let cases = [
        (SAMPLE.replacen("use strict;\n", "", 1), "E-4601"),
        (
            SAMPLE.strip_suffix("\n1;").unwrap_or(SAMPLE).to_string(),
            "E-4601",
        ),
        (wrap("$x = 1;"), "E-4602"),
        (wrap("my $x = 'aaaa';\n$x =~ s/(a+)+$/b/;"), "E-4603"),
        (wrap("use PECL::yaml;"), "E-4604"),
        (wrap("system('rm -rf /');"), "E-4601"),
    ];
    for (script, code) in cases {
        let e = run(&script, &DEFAULT).expect_err("must fail");
        assert_eq!(e.code, code, "{script}: {}", e.message);
    }
}

#[test]
fn literal_substitution_and_transliteration() {
    let o = run(&wrap("my $x = 'abcabc';\n$x =~ s/b/XY/g;\nprint STDERR $x;\n$x =~ tr/a-c/A-C/;\nprint STDERR $x;"), &DEFAULT)
        .expect("ok");
    assert_eq!(o.trace, ["aXYcaXYc", "AXYCAXYC"]);
}

#[test]
fn deep_nesting_does_not_overflow_the_stack() {
    let h = std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(|| {
            let deep = "uc(".repeat(1000) + "'x'" + &")".repeat(1000);
            let s = format!("#!/usr/bin/perl\nuse strict;\nuse PECL::perl;\nmy $x = {deep};\n1;");
            run(&s, &DEFAULT)
        })
        .expect("spawn");
    let r = h.join().expect("no stack overflow");
    assert_eq!(
        r.expect("deep nesting evaluates").trace,
        Vec::<String>::new()
    );
}

#[test]
fn fuzz_no_panics() {
    let mut seed: u64 = 0x5eed_1999;
    let mut rnd = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let alphabet: Vec<char> = "abcxyz019 '\"./=~;(),${}\\\t\n\r#-éä€😀\u{2028}"
        .chars()
        .collect();
    let words = [
        "my $x = ",
        "$x =~ s/a/b/g;",
        "tr/a-z/A-Z/",
        "length(",
        "uc(",
        "substr(",
        "index(",
        "join(",
        "reverse(",
        " . ",
        " if ",
        " eq ",
        " == ",
        "die ",
        "header('X-A' => ",
        "print STDERR ",
        "use PECL::xdebug;",
        "$ENV{UA}",
        "\"$x\"",
    ];
    let iters: u64 = std::env::var("MW_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3000);
    for k in 0..iters {
        let mut s: String = if k % 3 != 0 {
            SAMPLE.to_string()
        } else {
            "#!/usr/bin/perl\n".to_string()
        };
        for _ in 0..(rnd() % 30) {
            let pos = (rnd() as usize) % (s.chars().count() + 1);
            let ins: String = if rnd() % 2 == 0 {
                alphabet[(rnd() as usize) % alphabet.len()].to_string()
            } else {
                words[(rnd() as usize) % words.len()].to_string()
            };
            let byte = s.char_indices().nth(pos).map(|(b, _)| b).unwrap_or(s.len());
            s.insert_str(byte, &ins);
        }
        let _ = run_with_extensions(&s, &DEFAULT);
    }
}

#[test]
fn golden_replay_matches_js_reference() {
    let g = crate::mw_abap::tests::golden();
    assert_eq!(
        g.get("samples").get("perl").s(),
        SAMPLE,
        "SAMPLE must equal the JS PERL_PECL_SAMPLE"
    );
    let cases = g.get("perl").arr();
    assert!(cases.len() >= 300, "golden has {} Perl cases", cases.len());
    let mut failures = Vec::new();
    let mut threw = 0;
    for (n, c) in cases.iter().enumerate() {
        let script = c.get("script").s();
        let ctx = c.get("ctx");
        let req = MiddlewareRequest {
            verb: ctx.get("verb").s(),
            path: ctx.get("path").s(),
            user_agent: ctx.get("ua").s(),
            body: ctx.get("body").s(),
        };
        let want = c.get("result");
        let d = run_detailed(script, &req);
        let mut diffs = Vec::new();
        if want.has("threw") {
            // JS throws an uncaught TypeError; the port reports E-4601 instead (documented deviation).
            threw += 1;
            match &d.result {
                Err(e) if e.code == "E-4601" && e.message.contains("Not enough arguments") => {}
                other => diffs.push(format!("expected E-4601 for JS TypeError, got {other:?}")),
            }
        } else if want.has("err") {
            let code = want.get("err").arr()[0].s();
            let msg = want.get("err").arr()[1].s();
            let jtrace = match want.get("trace") {
                J::Null => None,
                t => Some(t.strs()),
            };
            match &d.result {
                Ok(o) if code == "E-4605" => {
                    if o.rejected != Some(("E-4605", msg.to_string())) {
                        diffs.push(format!("rejected {:?} != {msg:?}", o.rejected));
                    }
                    if Some(o.trace.clone()) != jtrace {
                        diffs.push(format!("trace {:?} != {jtrace:?}", o.trace));
                    }
                    if !o.headers.is_empty() || !d.extensions.is_empty() {
                        diffs.push("die must not return headers/extensions".into());
                    }
                }
                Err(e) if code != "E-4605" => {
                    if e.code != code || e.message != msg {
                        diffs.push(format!("error {}: {} != {code}: {msg}", e.code, e.message));
                    }
                    if d.error_trace != jtrace {
                        diffs.push(format!("error trace {:?} != {jtrace:?}", d.error_trace));
                    }
                }
                other => diffs.push(format!("got {other:?}, want err {code}: {msg}")),
            }
        } else {
            match &d.result {
                Ok(o) if o.rejected.is_none() => {
                    if o.headers != want.get("headers").pairs() {
                        diffs.push(format!(
                            "headers {:?} != {:?}",
                            o.headers,
                            want.get("headers").pairs()
                        ));
                    }
                    if o.trace != want.get("trace").strs() {
                        diffs.push(format!(
                            "trace {:?} != {:?}",
                            o.trace,
                            want.get("trace").strs()
                        ));
                    }
                    if d.extensions != want.get("extensions").strs() {
                        diffs.push(format!(
                            "extensions {:?} != {:?}",
                            d.extensions,
                            want.get("extensions").strs()
                        ));
                    }
                }
                other => diffs.push(format!("got {other:?}, want success")),
            }
        }
        if !diffs.is_empty() {
            failures.push(format!(
                "case #{n} {:?}\n  {}",
                &script[..script.len().min(160)],
                diffs.join("\n  ")
            ));
        }
    }
    assert!(threw > 0);
    assert!(
        failures.is_empty(),
        "{} of {} Perl golden cases differ:\n{}",
        failures.len(),
        cases.len(),
        failures
            .iter()
            .take(15)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

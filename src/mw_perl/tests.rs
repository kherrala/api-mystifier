//! Perl & PECL middleware behaviour tests.

use super::*;

const BROWSER: MiddlewareRequest<'static> = MiddlewareRequest {
    verb: "POST",
    path: "/api/v1/items",
    user_agent: "Mozilla/5.0 (Windows NT 5.0; rv:1.0) Gecko/20020530",
    body: "abc",
};

fn wrap(body: &str) -> String {
    format!("#!/usr/bin/perl\nuse strict;\nuse PECL::perl;\n{body}\n1;")
}
fn ok(script: &str) -> MiddlewareOutcome {
    match run(script, &BROWSER) {
        Ok(o) => o,
        Err(e) => panic!("expected ok, got {}: {}\n{script}", e.code, e.message),
    }
}
/// Trace of `print STDERR EXPR;` for each expression.
fn printed(exprs: &[&str]) -> Vec<String> {
    let body: Vec<String> = exprs.iter().map(|e| format!("print STDERR {e};")).collect();
    ok(&wrap(&body.join("\n"))).trace
}
fn fail(script: &str, code: &str) -> MiddlewareError {
    match run(script, &BROWSER) {
        Ok(o) => panic!("expected {code}, got ok {o:?}\n{script}"),
        Err(e) => {
            assert_eq!(e.code, code, "{}\n{script}", e.message);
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

// ---- samples ----------------------------------------------------------------------

#[test]
fn sample_passes_for_a_browser() {
    let (r, ext) = run_with_extensions(SAMPLE, &BROWSER);
    let o = r.expect("sample must run");
    assert_eq!(o.rejected, None);
    assert_eq!(hdr(&o, "X-Perl-Rewritten-Path"), Some("/ESB-99/V1/ITEMS"));
    assert_eq!(hdr(&o, "X-Perl-Reversed-Verb"), Some("TSOP"));
    assert_eq!(hdr(&o, "X-Perl-Body-Length"), Some("3"));
    assert_eq!(hdr(&o, "X-APCu-Cache"), Some("HIT (warm since 1999)"));
    assert_eq!(o.trace, ["Policy evaluated for POST /ESB-99/V1/ITEMS"]);
    assert_eq!(o.steps, 14);
    assert_eq!(ext, ["pecl/perl-1.0.1", "pecl/apcu-5.1.0-1999"]);
}

#[test]
fn sample_dies_for_postman() {
    let req = MiddlewareRequest {
        user_agent: "PostmanRuntime/7.36.0",
        ..BROWSER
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
    assert_eq!(o.steps, 13);
}

#[test]
fn documented_policy_example() {
    // web/docs.html, "Perl/PECL Examples": Steps: 10, X-Perl-Shout: QUIET!0
    let policy = "#!/usr/bin/perl\nuse strict;\nuse PECL::perl;\nuse PECL::xdebug;\nmy $p = $ENV{PATH};\n$p =~ s/items/LEDGER/g;\n$p =~ tr/a-z/A-Z/;\nheader('X-Perl-Path' => $p);\nheader('X-Perl-Shout' => uc('quiet') . '!' . length($ENV{BODY}));\ndie \"Writes only on Tuesdays\" if $ENV{VERB} eq 'DELETE';\n1;";
    let get = MiddlewareRequest {
        verb: "GET",
        path: "/api/v1/items",
        user_agent: "",
        body: "",
    };
    let (r, ext) = run_with_extensions(policy, &get);
    let o = r.expect("ok");
    assert_eq!(o.steps, 10);
    assert_eq!(hdr(&o, "X-Perl-Path"), Some("/API/V1/LEDGER"));
    assert_eq!(hdr(&o, "X-Perl-Shout"), Some("QUIET!0"));
    assert_eq!(ext, ["pecl/perl-1.0.1", "pecl/xdebug-2.0.0-beta"]);
    assert_eq!(o.trace[0], "xdebug: line 5: my $p = $ENV{PATH}");
    assert_eq!(o.trace.len(), 7);
    let del = run(
        policy,
        &MiddlewareRequest {
            verb: "DELETE",
            ..get
        },
    )
    .expect("die");
    assert_eq!(
        del.rejected,
        Some((
            "E-4605",
            "Writes only on Tuesdays at middleware.pl line 10.".to_string()
        ))
    );
}

// ---- numbers -------------------------------------------------------------------------

#[test]
fn numbers_print_like_percent_15g() {
    let cases: [(f64, &str); 18] = [
        (0.0, "0"),
        (-0.0, "0"),
        (3.0, "3"),
        (-2.5, "-2.5"),
        (0.1, "0.1"),
        (0.1 + 0.2, "0.3"),
        (1.0 / 3.0, "0.333333333333333"),
        (1e14, "100000000000000"),
        (999999999999999.0, "999999999999999"),
        (1e15, "1e+15"),
        (1e20, "1e+20"),
        (123456789012345678.0, "1.23456789012346e+17"),
        (0.0001, "0.0001"),
        (0.00001, "1e-05"),
        (1.5e-300, "1.5e-300"),
        (f64::INFINITY, "inf"),
        (f64::NEG_INFINITY, "-inf"),
        (f64::NAN, "nan"),
    ];
    for (x, want) in cases {
        assert_eq!(fmt_num(x), want, "{x:?}");
    }
    assert_eq!(
        printed(&["007", "1.50", "-3", "123456789012345678", &"9".repeat(400)]),
        ["7", "1.5", "-3", "1.23456789012346e+17", "inf"]
    );
}

#[test]
fn strings_numify_by_their_leading_number() {
    let cases: [(&str, f64); 14] = [
        ("12abc", 12.0),
        ("abc", 0.0),
        ("", 0.0),
        ("  3.5x", 3.5),
        ("\t-1e3", -1000.0),
        ("1e", 1.0),
        ("1e+", 1.0),
        (".5", 0.5),
        ("5.", 5.0),
        ("-.", 0.0),
        ("0x10", 0.0),
        ("+7", 7.0),
        ("\u{a0}7", 0.0),
        ("Infinity", f64::INFINITY),
    ];
    for (s, want) in cases {
        assert_eq!(str_num(s), want, "{s:?}");
    }
    assert!(str_num("nan").is_nan());
    let o = ok(&wrap("my $a = 'abc';\ndie 'zero' if $a == 0;\n"));
    assert!(o.rejected.is_some());
    let o = ok(&wrap("my $a = '10 apples';\ndie 'ten' if $a == 10;"));
    assert_eq!(
        o.rejected.map(|r| r.1),
        Some("ten at middleware.pl line 5.".into())
    );
    let o = ok(&wrap(
        "my $a = '0x10';\ndie 'hex' if $a == 16;\nprint STDERR 'no';",
    ));
    assert_eq!(o.rejected, None);
}

#[test]
fn conditions() {
    let fires = |cond: &str| ok(&wrap(&format!("die 'x' if {cond};"))).rejected.is_some();
    let cases = [
        ("'a' eq 'a'", true),
        ("'a' eq 'b'", false),
        ("'a' ne 'b'", true),
        ("'10' == 10.0", true),
        ("'10' eq 10.0", true),
        ("'1.0' eq 1", false),
        ("2 != 3", true),
        ("2 > 10", false),
        ("'2' gt", false),
        ("'abc' < 1", true),
        ("3 >= 3", true),
        ("3 <= 2", false),
        ("'a eq b' eq 'x'", false),
        ("length($ENV{BODY}) == 3", true),
    ];
    for (cond, want) in cases {
        if cond.contains(" gt") {
            fail(&wrap(&format!("die 'x' if {cond};")), "E-4601");
            continue;
        }
        assert_eq!(fires(cond), want, "{cond}");
    }
}

// ---- builtins ---------------------------------------------------------------------------

#[test]
fn builtins() {
    let t = printed(&[
        "length('héllo😀')",
        "length(12.50)",
        "uc('straße')",
        "lc('ÄBC')",
        "reverse('ab', 'c😀')",
        "reverse()",
        "index('Hello World', 'World')",
        "index('Hello World', 'zzz')",
        "index('héllo héllo', 'llo', 3)",
        "index('abc', '', 9)",
        "index('abc', 'a', -5)",
        "join('-', 'a', 'b', 'c')",
        "join(', ')",
        "join('', 1, 2.5)",
        "'a' . 'b' . 3",
        "\"tab\\there\"",
        "'single \\' quote \\n kept'",
    ]);
    assert_eq!(
        t,
        [
            "6",
            "4",
            "STRASSE",
            "äbc",
            "😀cba",
            "",
            "6",
            "-1",
            "8",
            "3",
            "0",
            "a-b-c",
            "",
            "12.5",
            "ab3",
            "tab\there",
            "single ' quote \\n kept"
        ]
    );
}

#[test]
fn substr_follows_perl() {
    let s = "my $s = 'Hello World';";
    let cases = [
        ("substr($s, 6)", "World"),
        ("substr($s, -5, 3)", "Wor"),
        ("substr($s, 2, -1)", "llo Worl"),
        ("substr($s, 'abc', 2)", "He"),
        ("substr($s, 1, 'x')", ""),
        ("substr($s, 1.7, 2.9)", "el"),
        ("substr($s, 11)", ""),
        ("substr($s, 20)", ""),
        ("substr($s, -20)", ""),
        ("substr($s, 3, -20)", ""),
        ("substr('h😀llo', 1, 2)", "😀l"),
    ];
    for (expr, want) in cases {
        let o = ok(&wrap(&format!("{s}\nprint STDERR {expr};")));
        assert_eq!(o.trace, [want], "{expr}");
    }
}

#[test]
fn builtin_arity_is_checked() {
    for (expr, msg) in [
        ("length()", "Not enough arguments for length()"),
        ("uc()", "Not enough arguments for uc()"),
        ("index('a')", "Not enough arguments for index()"),
        ("substr('a')", "Not enough arguments for substr()"),
        ("join()", "Not enough arguments for join()"),
        ("lc('a', 'b')", "Too many arguments for lc()"),
        ("index('a', 'b', 1, 2)", "Too many arguments for index()"),
        ("substr('a', 1, 2, 'x')", "Too many arguments for substr()"),
    ] {
        let e = fail(&wrap(&format!("print STDERR {expr};")), "E-4601");
        assert_eq!(e.message, format!("line 4: {msg}"), "{expr}");
    }
}

#[test]
fn interpolation_and_env() {
    let o = ok(&wrap(
        "my $v = 'GET';\nprint STDERR \"$v $ENV{VERB} $ENV{PATH} [$ENV{BODY}] $ or $-\";",
    ));
    assert_eq!(o.trace, ["GET POST /api/v1/items [abc] $ or $-"]);
    // Unknown keys (prototype-looking names included) are ordinary unknown keys.
    for key in ["NOPE", "verb", "constructor", "__proto__", "toString"] {
        for stmt in [
            format!("print STDERR $ENV{{{key}}};"),
            format!("print STDERR \"[$ENV{{{key}}}]\";"),
        ] {
            let e = fail(&wrap(&stmt), "E-4601");
            assert_eq!(
                e.message,
                format!("line 4: unknown %ENV key '{key}' (VERB, PATH, UA, BODY)"),
                "{stmt}"
            );
        }
    }
    let defaults = run(
        &wrap("print STDERR $ENV{VERB} . ' ' . $ENV{PATH} . ' [' . $ENV{UA} . ']';"),
        &MiddlewareRequest {
            verb: "",
            path: "",
            user_agent: "",
            body: "",
        },
    )
    .expect("ok");
    assert_eq!(defaults.trace, ["POST /api/v1/items []"]);
    let body = "ä".repeat(9000);
    let o = run(
        &wrap("print STDERR length($ENV{BODY});"),
        &MiddlewareRequest {
            body: &body,
            ..BROWSER
        },
    )
    .expect("ok");
    assert_eq!(o.trace, ["8192"]);
    fail(&wrap("print STDERR \"$undeclared\";"), "E-4602");
}

// ---- statements ---------------------------------------------------------------------------

#[test]
fn substitution_and_transliteration() {
    let o = ok(&wrap(
        "my $x = 'abcabc';\n$x =~ s/b/XY/g;\nprint STDERR $x;\n$x =~ s/XY/-/;\nprint STDERR $x;\n$x =~ tr/a-c/A-C/;\nprint STDERR $x;\n$x =~ tr/A-Z/x/;\nprint STDERR $x;\n$x =~ tr/x//;\nprint STDERR $x;\nmy $n = 12;\n$n =~ s/2/3/;\nprint STDERR $n;\nmy $u = 'äöü';\n$u =~ tr/ä-ü/a/;\nprint STDERR $u;",
    ));
    assert_eq!(
        o.trace,
        ["aXYcaXYc", "a-caXYc", "A-CAXYC", "x-xxxxx", "x-xxxxx", "13", "aaa"]
    );
}

#[test]
fn substitution_errors_are_e4603() {
    for (stmt, msg) in [
        ("$x =~ s/(a+)+$/b/;", "regex metacharacters"),
        ("$x =~ s/a.b/c/;", "regex metacharacters in s/a.b/c/"),
        ("$x =~ s/a/b/i;", "only the /g flag"),
        ("$x =~ s//b/;", "empty pattern"),
        ("$x =~ s/a/b;", "exactly three '/' delimiters"),
        ("$x =~ s/a/b/g/;", "exactly three '/' delimiters"),
        ("$x =~ tr/a-z/A-Z/d;", "tr/// flags"),
        ("$x =~ tr/z-a/q/;", "Invalid range \"z-a\""),
        ("$x =~ tr/a/\\x/;", "regex metacharacters"),
    ] {
        let e = fail(&wrap(&format!("my $x = 'aaa';\n{stmt}")), "E-4603");
        assert!(e.message.contains(msg), "{stmt}: {}", e.message);
        assert_eq!(e.line, Some(5));
    }
    fail(&wrap("$y =~ s/a/b/;"), "E-4602");
}

#[test]
fn headers() {
    let o = ok(&wrap(
        "header('X-A' => 'one');\nheader( 'X-B-2'=>\"two\\nlines\\n\\nhere\" );\nheader('X-Long' => join('', 'v', 'w') . '-' . 'x');",
    ));
    assert_eq!(
        o.headers,
        [
            ("X-A".to_string(), "one".to_string()),
            ("X-B-2".to_string(), "two lines here".to_string()),
            ("X-Long".to_string(), "vw-x".to_string()),
        ]
    );
    let long = format!(
        "my $v = '{}';\nheader('X-Big' => $v . $v);",
        "y".repeat(400)
    );
    assert_eq!(hdr(&ok(&wrap(&long)), "X-Big").map(|v| v.len()), Some(512));
    let max_name = format!("X-{}", "N".repeat(40));
    assert!(ok(&wrap(&format!("header('{max_name}' => 1);")))
        .headers
        .iter()
        .any(|(k, _)| *k == max_name));
    for bad in [
        "header('X-' => 1);",
        "header('Y-Name' => 1);",
        "header('X-Under_score' => 1);",
        &format!("header('X-{}' => 1);", "N".repeat(41)),
        "header('X-A' => );",
        "header(\"X-A\" => 1);",
    ] {
        let e = fail(&wrap(bad), "E-4601");
        assert!(e.message.contains("unsupported statement"), "{bad}");
    }
    let sixteen = "header('X-H' => 1);\n".repeat(16);
    assert_eq!(ok(&wrap(&sixteen)).headers.len(), 16);
    let e = fail(&wrap(&format!("{sixteen}header('X-H' => 1);")), "E-4601");
    assert_eq!(e.message, "line 20: at most 16 headers.");
}

#[test]
fn pecl_extensions() {
    let all = "#!/usr/bin/perl\nuse PECL::xdebug;\nuse strict;\nuse PECL::Perl;\nuse PECL::mailparse;\nuse PECL::apcu;\nuse PECL::perl;\nuse warnings;\nmy $x = 1;\n1;";
    let (r, ext) = run_with_extensions(all, &BROWSER);
    let o = r.expect("ok");
    assert_eq!(
        ext,
        [
            "pecl/xdebug-2.0.0-beta",
            "pecl/perl-1.0.1",
            "pecl/mailparse-2.1.6",
            "pecl/apcu-5.1.0-1999"
        ]
    );
    assert_eq!(
        o.headers,
        [
            (
                "X-APCu-Cache".to_string(),
                "HIT (warm since 1999)".to_string()
            ),
            (
                "X-Mailparse".to_string(),
                "RFC 822 compliant (envelope faxed)".to_string()
            )
        ]
    );
    // xdebug traces every statement after it was loaded
    assert_eq!(
        o.trace.first().map(String::as_str),
        Some("xdebug: line 3: use strict")
    );
    assert_eq!(o.trace.len(), 8);

    let e = fail(&wrap("use PECL::yaml;"), "E-4604");
    assert_eq!(e.message, "line 4: PECL::yaml refused: YAML is not XML.");
    for name in ["imagick", "constructor", "__proto__", "toString"] {
        let e = fail(&wrap(&format!("use PECL::{name};")), "E-4604");
        assert!(
            e.message
                .contains("not on the approved Form 88-B extension list"),
            "{name}"
        );
    }
    let e = fail(
        "#!/usr/bin/perl\nuse strict;\nmy $x = 1;\nuse PECL::perl;\n1;",
        "E-4604",
    );
    assert_eq!(e.line, Some(3));
    let e = fail("#!/usr/bin/perl\nuse strict;\n1;", "E-4604");
    assert_eq!(e.message, "use PECL::perl; missing — pecl install perl.");
    // a fault or a die reports no extensions
    let (r, ext) = run_with_extensions(&wrap("die 'no';"), &BROWSER);
    assert!(r.expect("die").rejected.is_some());
    assert!(ext.is_empty());
    let (r, ext) = run_with_extensions(&wrap("bogus;"), &BROWSER);
    assert!(r.is_err());
    assert!(ext.is_empty());
}

#[test]
fn die_forms() {
    let o = ok(&wrap(
        "print STDERR 'before';\ndie 'Stop ' . 'here';\nprint STDERR 'after';",
    ));
    assert_eq!(o.trace, ["before"]);
    assert_eq!(
        o.rejected,
        Some(("E-4605", "Stop here at middleware.pl line 5.".to_string()))
    );
    let o = ok(&wrap(
        "die 'quoted if inside' if 1 == 2;\nprint STDERR 'went on';",
    ));
    assert_eq!(o.trace, ["went on"]);
    assert_eq!(o.rejected, None);
}

// ---- structure errors -----------------------------------------------------------------------

#[test]
fn structure_errors_are_e4601() {
    let cases: [(String, &str); 16] = [
        ("use strict;\n1;".into(), "Line 1 must be the shebang"),
        (
            SAMPLE.replacen("use strict;\n", "", 1),
            "'use strict;' must come before",
        ),
        (
            "#!/usr/bin/perl\nuse PECL::perl;\n1;".into(),
            "never declared 'use strict;'",
        ),
        (
            SAMPLE.strip_suffix("\n1;").unwrap_or(SAMPLE).into(),
            "did not return a true value",
        ),
        (wrap("my $x = 1"), "missing ';'"),
        (
            wrap("system('rm -rf /');"),
            "unsupported statement 'system('rm -rf /')'",
        ),
        (wrap("my $x = 'open;"), "unterminated string literal"),
        (wrap("my $x = 1 2;"), "trailing garbage '2'"),
        (wrap("my $x = uc('a';"), "missing ')' after uc("),
        (wrap("my $x = -;"), "bad number"),
        (wrap("my $x = $;"), "bad scalar"),
        (wrap("my $x = foo(1);"), "unexpected 'foo(1)'"),
        (wrap("die 'x' if 1;"), "condition needs"),
        (wrap("my $x = .;"), "unexpected"),
        (wrap(&"my $x = 1;\n".repeat(62)), "More than 64 statements."),
        (
            format!("#!/usr/bin/perl\n# {}", "x".repeat(4090)),
            "chars; the mainframe allows 4096.",
        ),
    ];
    for (script, msg) in cases {
        let e = fail(&script, "E-4601");
        assert!(e.message.contains(msg), "{msg}: {}", e.message);
    }
    let e = fail(&wrap("$x = 1;"), "E-4602");
    assert_eq!(
        e.message,
        "line 4: Global symbol \"$x\" requires explicit package name."
    );
}

#[test]
fn limits_count_characters() {
    assert_eq!(limits::SCRIPT, 4096);
    // 4096 characters of multi-byte text fit, 4097 do not
    let head = "#!/usr/bin/perl\nuse strict;\nuse PECL::perl;\n1;\n#";
    let pad = 4096 - head.chars().count();
    assert!(run(&format!("{head}{}", "é".repeat(pad)), &BROWSER).is_ok());
    fail(&format!("{head}{}", "é".repeat(pad + 1)), "E-4601");
    // values are capped at 4096 characters
    let o = ok(&wrap(&format!(
        "my $x = '{}';\nmy $y = $x . $x . $x;\nprint STDERR length($y);\n$y =~ s/ä/ää/g;\nprint STDERR length($y);",
        "ä".repeat(1500)
    )));
    assert_eq!(o.trace, ["4096", "4096"]);
    // whitespace is Perl's: a no-break space is not blank
    fail(&wrap("\u{a0}# not a comment"), "E-4601");
    assert_eq!(
        ok(&wrap("  print STDERR 'x'  ;\t\n\x0c# comment")).trace,
        ["x"]
    );
}

// ---- nesting and the native stack ----------------------------------------------------------

#[test]
fn deepest_nesting_runs_on_a_2_mib_stack() {
    // the evaluator keeps its own stack; the 4096-character script limit bounds nesting
    let script = |n: usize| wrap(&format!("my $x = {}'x'{};", "uc(".repeat(n), ")".repeat(n)));
    let fits = (4096 - wrap("my $x = 'x';").chars().count()) / 4;
    let h = std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(move || {
            (
                run(&script(fits), &BROWSER),
                run(&script(fits + 1), &BROWSER),
            )
        })
        .expect("spawn");
    let (deepest, too_big) = h.join().expect("no stack overflow on 2 MiB");
    assert!(deepest.is_ok(), "{deepest:?}");
    let e = too_big.expect_err("over the size limit");
    assert_eq!(e.code, "E-4601");
    assert!(e.message.contains("the mainframe allows 4096"));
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
    let alphabet: Vec<char> = "abcxyz019 '\"./=~;(),${}\\\t\n\r#-éä€😀\u{2028}\u{a0}"
        .chars()
        .collect();
    let words = [
        "my $x = ",
        "$x =~ s/a/b/g;",
        "tr/a-z/A-Z/",
        "tr/z-a/",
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
        "-1",
        "99999999999999999999",
        ", -3",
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
        let _ = run_with_extensions(&s, &BROWSER);
    }
}

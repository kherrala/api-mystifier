//! ABAP middleware tests: a port of the ABAP (and shared-contract) cases from
//! `tests/legacy_middleware.test.mjs`, plus the JS golden replay.

use super::*;

pub(crate) const CTX: MiddlewareRequest<'static> = MiddlewareRequest {
    verb: "POST",
    path: "/api/v1/items",
    user_agent: "Mozilla/4.0 (compatible; MSIE 5.5; Windows NT 5.0)",
    body: "{\"order_id\":1999}",
};
const CURL: MiddlewareRequest<'static> = MiddlewareRequest {
    user_agent: "curl/8.4.0",
    ..CTX
};

fn ok_run(src: &str, ctx: &MiddlewareRequest) -> MiddlewareOutcome {
    match run(src, ctx) {
        Ok(o) => o,
        Err(e) => panic!(
            "expected ok, got {}: {} (line {:?})\n{src}",
            e.code, e.message, e.line
        ),
    }
}
fn fail_run(src: &str, code: &str) -> MiddlewareError {
    match run(src, &CTX) {
        Ok(_) => panic!("expected failure {code}, got ok\n{src}"),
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
fn out(src: &str) -> Vec<String> {
    ok_run(src, &CTX).trace
}
fn hdr<'a>(o: &'a MiddlewareOutcome, name: &str) -> Option<&'a str> {
    o.headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

#[test]
fn shared_limits_and_catalogue() {
    assert_eq!(limits::STEPS, 10000);
    assert_eq!(limits::SCRIPT_BYTES, 8192);
    assert_eq!(limits::LINES, 200);
    for code in [
        "E-4701", "E-4702", "E-4703", "E-4704", "E-4705", "E-4706", "E-4707", "E-4708", "E-4709",
        "E-4710", "E-4720", "E-4730", "E-4799",
    ] {
        assert!(ERROR_CODES.iter().any(|(c, _)| *c == code), "{code}");
    }
    let n = SAMPLE.split('\n').count();
    assert!((10..=25).contains(&n), "sample has {n} lines");
}

#[test]
fn shared_script_size_and_line_limits() {
    let big = fail_run(&"x".repeat(9000), "E-4701");
    assert!(big.message.contains("8192"));
    fail_run(&"\n".repeat(200), "E-4701");
    // multi-byte characters count as bytes
    fail_run(&format!("* {}", "é".repeat(4100)), "E-4701");
}

#[test]
fn shared_header_refusal_and_prototype_names() {
    fail_run(
        "response->set_header_field( name = 'Location' value = 'x' ).",
        "E-4705",
    );
    let o = ok_run(
        "DATA: __proto__ TYPE string, constructor TYPE i, prototype TYPE c LENGTH 3.\n__proto__ = 'polluted'. constructor = 7. prototype = 'abc'.\nWRITE: / __proto__, constructor, prototype.",
        &CTX,
    );
    assert_eq!(o.trace, ["polluted 7 abc"]);
}

#[test]
fn shared_step_budget_exhaustion_returns_quickly() {
    for src in [
        "DO.\nENDDO.",
        "DATA n TYPE i.\nDO 2000000000 TIMES.\n  n = n + 1.\nENDDO.",
    ] {
        let t0 = std::time::Instant::now();
        let d = run_detailed(src, &CTX);
        let e = d.result.expect_err("must fail");
        assert_eq!(e.code, "E-4704");
        assert!(t0.elapsed().as_millis() < 1500);
        assert!(d.steps > limits::STEPS);
        assert!(e.line.is_some());
    }
}

#[test]
fn sample_passes_on_default_ctx() {
    let r = ok_run(SAMPLE, &CTX);
    assert_eq!(r.rejected, None);
    assert_eq!(hdr(&r, "X-ABAP-Client-Verb"), Some("MANDT-800/POST"));
    assert_eq!(hdr(&r, "X-ABAP-BSP-Path"), Some("/sap/bc/bsp/v1/items"));
    assert_eq!(
        r.trace,
        [
            "Body lacks SCHEMA-REV marker; tolerated until Q3/2000",
            "Payload bytes: 17"
        ]
    );
    let opts = ok_run(
        SAMPLE,
        &MiddlewareRequest {
            verb: "OPTIONS",
            body: "{\"SCHEMA-REV\":2}",
            ..CTX
        },
    );
    assert_eq!(hdr(&opts, "X-ABAP-Client-Verb"), Some("MANDT-800/OPTI"));
    assert_eq!(opts.trace, ["Payload bytes: 16"]);
}

#[test]
fn sample_rejects_curl() {
    let r = ok_run(SAMPLE, &CURL);
    assert_eq!(
        r.rejected,
        Some((
            "E-4720",
            "Command-line clients require SAP GUI 4.6C".to_string()
        ))
    );
    assert!(r.headers.is_empty());
}

#[test]
fn data_types_c_length_i_rounding_p_decimals() {
    assert_eq!(
        out("DATA: c3 TYPE c LENGTH 3, n TYPE i, s TYPE string.\nc3 = 'ABCDEF'.\nn = STRLEN( c3 ).\nWRITE: / c3, n.\nc3 = 'A'.\nn = STRLEN( c3 ).\nCONCATENATE '[' c3 ']' INTO s.\nWRITE: / s, n."),
        ["ABC 3", "[A] 1"]
    );
    assert_eq!(
        out("DATA: n TYPE i, p TYPE p DECIMALS 2, c TYPE c LENGTH 6, one TYPE c.\nn = 7 / 2.\nWRITE / n.\nn = '2.5'.\nWRITE / n.\nn = -5.\nWRITE / n.\np = 10 / 3.\nWRITE / p.\nc = 42.\nWRITE / c.\none = 'XYZ'.\nWRITE / one."),
        ["4", "3", "5-", "3.33", "   42", "X"]
    );
    assert_eq!(
        out("DATA: c TYPE c LENGTH 3, s TYPE string.\nc = 123456.\ns = c.\nWRITE / s."),
        ["*56"]
    );
    assert_eq!(
        out("DATA: n TYPE i VALUE 5, s TYPE string VALUE `hi`, c TYPE c LENGTH 2 VALUE 'xyz', z TYPE i VALUE IS INITIAL.\nWRITE: / n, s, c, z."),
        ["5 hi xy 0"]
    );
    fail_run("DATA n TYPE i.\nn = 'abc'.", "E-4706");
    fail_run("DATA n TYPE i.\nn = 2147483647 + 1.", "E-4706");
    fail_run("DATA n TYPE i.\nn = 1 / 0.", "E-4706");
    assert_eq!(out("DATA n TYPE i VALUE 9.\nn = 0 / 0.\nWRITE n."), ["0"]);
    assert_eq!(
        out("DATA n TYPE i.\nn = 7 DIV 2.\nWRITE n.\nn = -7 MOD 3.\nWRITE n.\nn = 2 ** 10.\nWRITE n.\nn = ( 1 + 2 ) * - 3.\nWRITE n."),
        ["3 2 1024 9-"]
    );
    fail_run("DATA d TYPE f.", "E-4708");
    fail_run("DATA d TYPE zzz.", "E-4702");
    fail_run("DATA d TYPE string.\nDATA d TYPE i.", "E-4702");
}

#[test]
fn move_clear_concatenate_condense_translate_replace_subrc() {
    let src = "DATA: a TYPE string, b TYPE string, c4 TYPE c LENGTH 4.
MOVE 'hello' TO a.
b = a.
CONCATENATE a 'world' INTO b SEPARATED BY space.
WRITE / b.
CONCATENATE 'abc' 'def' INTO c4.
WRITE: / c4, sy-subrc.
CONCATENATE 'ab' 'cd' INTO c4.
WRITE: / c4, sy-subrc.
a = '  too   many    blanks  '.
CONDENSE a.
CONCATENATE '[' a ']' INTO b.
WRITE / b.
a = ' n o  gaps '.
CONDENSE a NO-GAPS.
WRITE / a.
TRANSLATE a TO UPPER CASE.
WRITE / a.
TRANSLATE a TO LOWER CASE.
WRITE / a.
a = 'a.b.c'.
REPLACE ALL OCCURRENCES OF '.' IN a WITH '::'.
WRITE: / a, sy-subrc.
REPLACE FIRST OCCURRENCE OF '::' IN a WITH '-'.
WRITE / a.
REPLACE '::' WITH '+' INTO a.
WRITE / a.
REPLACE ALL OCCURRENCES OF 'zzz' IN a WITH 'q'.
WRITE / sy-subrc.
CLEAR a.
WRITE: / '[', a, ']'.";
    assert_eq!(
        out(src),
        [
            "hello world",
            "abcd 4",
            "abcd 0",
            "[too many blanks]",
            "nogaps",
            "NOGAPS",
            "nogaps",
            "a::b::c 0",
            "a-b::c",
            "a-b+c",
            "4",
            "[  ]"
        ]
    );
    fail_run(
        "DATA a TYPE string.\nREPLACE ALL OCCURRENCES OF '' IN a WITH 'x'.",
        "E-4706",
    );
    fail_run("DATA n TYPE i.\nTRANSLATE n TO UPPER CASE.", "E-4702");
    fail_run("sy-datum = '20000101'.", "E-4702");
}

#[test]
fn control_flow_if_case_do_exit_check() {
    let src = "DATA: n TYPE i, s TYPE string.
DO 4 TIMES.
  IF sy-index = 1.
    CONCATENATE s 'one' INTO s.
  ELSEIF sy-index EQ 2.
    CONCATENATE s 'two' INTO s.
  ELSE.
    CONCATENATE s 'many' INTO s.
  ENDIF.
ENDDO.
WRITE / s.
CASE request-method.
  WHEN 'GET' OR 'HEAD'.
    WRITE / 'read'.
  WHEN 'POST'.
    WRITE / 'write'.
  WHEN OTHERS.
    WRITE / 'other'.
ENDCASE.
CASE 'X'.
  WHEN 'Y'.
    WRITE / 'y'.
  WHEN OTHERS.
    WRITE / 'others'.
ENDCASE.
DO.
  n = n + 1.
  IF n >= 5.
    EXIT.
  ENDIF.
ENDDO.
WRITE / n.
CLEAR s.
DO 5 TIMES.
  CHECK sy-index <> 3.
  n = sy-index.
  CONCATENATE s 'x' INTO s.
ENDDO.
WRITE: / s, sy-index.
CHECK request-method = 'GET'.
WRITE / 'unreachable'.";
    assert_eq!(
        out(src),
        ["onetwomanymany", "write", "others", "5", "xxxx 0"]
    );
    assert_eq!(out("WRITE / 'a'.\nEXIT.\nWRITE / 'b'."), ["a"]);
}

#[test]
fn comparison_operators() {
    let check = |cond: &str| -> String {
        let t = out(&format!(
            "DATA: c10 TYPE c LENGTH 10, s TYPE string, n TYPE i.\nc10 = 'AB'.\nIF {cond}.\n  WRITE 'T'.\nELSE.\n  WRITE 'F'.\nENDIF."
        ));
        t[0].clone()
    };
    let cases = [
        ("1 EQ 1", "T"),
        ("1 NE 1", "F"),
        ("1 LT 2", "T"),
        ("2 GT 1", "T"),
        ("2 LE 2", "T"),
        ("1 GE 2", "F"),
        ("1 = 1", "T"),
        ("1 <> 1", "F"),
        ("1 < 2", "T"),
        ("1 > 2", "F"),
        ("2 <= 1", "F"),
        ("2 >= 2", "T"),
        ("'10' > 9", "T"),
        ("c10 = 'AB'", "T"),
        ("c10 = `AB`", "T"),
        ("'ABBA' CO 'AB'", "T"),
        ("'ABC' CO 'AB'", "F"),
        ("c10 CO 'AB'", "F"),
        ("'ABC' CN 'AB'", "T"),
        ("'xyz' CA 'az'", "T"),
        ("'xyz' NA 'ab'", "T"),
        ("'xyz' CA 'ab'", "F"),
        ("'Hello World' CS 'WORLD'", "T"),
        ("'Hello' NS 'bye'", "T"),
        ("'Hello' CS 'bye'", "F"),
        ("'Mozilla/4.0 (compatible)' CP 'mozilla/+.0*'", "T"),
        ("'abc' CP 'a*c'", "T"),
        ("'abc' CP 'a+'", "F"),
        ("'abc' CP '*'", "T"),
        ("'a*c' CP 'a#*c'", "T"),
        ("'abc' CP 'a#*c'", "F"),
        ("'abc' NP 'x*'", "T"),
        ("'' CP '*'", "T"),
        ("'ab' CP '++'", "T"),
        ("'ab' CP '+++'", "F"),
        ("s IS INITIAL", "T"),
        ("n IS NOT INITIAL", "F"),
        ("c10 IS INITIAL", "F"),
        ("NOT 1 = 2", "T"),
        ("1 = 1 AND 2 = 3", "F"),
        ("1 = 2 OR 2 = 2", "T"),
        ("( 1 = 2 OR 2 = 2 ) AND NOT ( 3 = 4 )", "T"),
        ("( 1 + 1 ) = 2", "T"),
    ];
    for (cond, want) in cases {
        assert_eq!(check(cond), want, "{cond}");
    }
    assert_eq!(
        out("IF 'Hello World' CS 'world'.\n  WRITE sy-fdpos.\nENDIF."),
        ["6"]
    );
}

#[test]
fn cp_does_not_blow_up_on_pathological_patterns() {
    let subject = "a".repeat(3000);
    let pattern = format!("{}b", "*a".repeat(30));
    let t0 = std::time::Instant::now();
    let r = run(
        &format!("IF '{subject}' CP '{pattern}'.\n  WRITE 'T'.\nELSE.\n  WRITE 'F'.\nENDIF."),
        &CTX,
    );
    assert!(t0.elapsed().as_millis() < 1500);
    match r {
        Ok(o) => assert_eq!(o.trace[0], "F"),
        Err(e) => assert_eq!(e.code, "E-4704"),
    }
}

#[test]
fn comments_chained_statements_case_insensitive_keywords() {
    let src = "* full-line comment
report zcase.
data: a type string, \" end-of-line comment
      b type i.
a = 'x'. b = 2. \" two statements on a line
Write: / a, b, / 'second line'.
   * indented full-line comment
WRITE 'appended'.";
    assert_eq!(out(src), ["x 2", "second line appended"]);
}

#[test]
fn request_structure_and_path_rewrite() {
    let r = ok_run(
        "WRITE: / request-method, / request-path, / request-agent, / request-body.\nrequest-path = '/sap/bc/gui/sap/its/webgui'.",
        &CTX,
    );
    assert_eq!(r.trace, ["POST", "/api/v1/items", CTX.user_agent, CTX.body]);
    assert_eq!(
        r.rewritten_path.as_deref(),
        Some("/sap/bc/gui/sap/its/webgui")
    );
    fail_run("request-path = 'not a path'.", "E-4709");
    assert_eq!(
        out("WRITE: / sy-datum, sy-uzeit, sy-mandt."),
        ["19991231 235959 800"]
    );
}

#[test]
fn effects_header_write_message_raise() {
    let h = ok_run(
        "DATA v TYPE string VALUE `val`.\nCALL METHOD response->set_header_field\n  EXPORTING\n    name  = 'X-Old-Style'\n    value = v.\nresponse->set_header_field( name = 'X-New-Style' value = 'functional' ).\nCALL METHOD response->set_header_field( value = v name = 'X-Mixed' ).",
        &CTX,
    );
    let want: Vec<(String, String)> = [
        ("X-Old-Style", "val"),
        ("X-New-Style", "functional"),
        ("X-Mixed", "val"),
    ]
    .iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect();
    assert_eq!(h.headers, want);
    fail_run(
        "CALL METHOD response->delete_everything EXPORTING name = 'X'.",
        "E-4707",
    );
    fail_run("response->set_header_field( name = 'X-A' ).", "E-4702");
    fail_run(
        "response->set_header_field( name = 'X-A' value = 'b' colour = 'c' ).",
        "E-4702",
    );
    let m = ok_run(
        "WRITE / 'before'.\nMESSAGE 'informational' TYPE 'I'.\nMESSAGE 'status' TYPE 'S'.\nMESSAGE 'warning' TYPE 'W'.\nMESSAGE 'Transport not released' TYPE 'E'.\nWRITE / 'unreachable'.",
        &CTX,
    );
    assert_eq!(
        m.trace,
        ["before", "I: informational", "S: status", "W: warning"]
    );
    assert_eq!(
        m.rejected,
        Some(("E-4720", "Transport not released".to_string()))
    );
    let x = ok_run(
        "RAISE EXCEPTION TYPE cx_mystifier_reject.\nWRITE / 'unreachable'.",
        &CTX,
    );
    let (code, msg) = x.rejected.expect("rejected");
    assert_eq!(code, "E-4720");
    assert!(msg.starts_with(
        "CX_MYSTIFIER_REJECT: An exception with the type CX_MYSTIFIER_REJECT occurred"
    ));
    fail_run("RAISE EXCEPTION TYPE lcl_whatever.", "E-4707");
    fail_run("MESSAGE 'x' TYPE 'Q'.", "E-4706");
}

#[test]
fn compile_errors_report_lines() {
    let u = fail_run("DATA a TYPE string.\na = lv_missing.", "E-4703");
    assert_eq!(u.line, Some(2));
    assert!(u.message.contains("LV_MISSING"));
    let p = fail_run("DATA a TYPE string.\na = 'x'", "E-4702");
    assert_eq!(p.line, Some(2));
    assert!(p.message.contains("period"));
    assert!(fail_run("DATA a TYPE string, b TYPE i.", "E-4702")
        .message
        .contains("colon"));
    assert_eq!(
        fail_run("IF 1 = 1.\n  WRITE 'x'.\n", "E-4702").line,
        Some(2)
    );
    assert_eq!(fail_run("WRITE 'a'.\nENDIF.", "E-4702").line, Some(2));
    fail_run("DATA a TYPE string.\nREPORT zlate.", "E-4702");
    fail_run("SELECT * FROM mara.", "E-4708");
    fail_run("DATA s TYPE string.\ns = |template|.", "E-4708");
    fail_run("DATA n TYPE i.\nn = to_upper( 'x' ).", "E-4707");
    assert_eq!(
        fail_run("WRITE 'a'.\nWRITE 'unterminated.", "E-4702").line,
        Some(2)
    );
    fail_run("DATA s TYPE string.\nIF s FOO 'x'.\nENDIF.", "E-4702");
}

#[test]
fn js_number_helpers() {
    assert_eq!(js::num_to_string(1e21), "1e+21");
    assert_eq!(js::num_to_string(1e20), "100000000000000000000");
    assert_eq!(js::num_to_string(1.5e-7), "1.5e-7");
    assert_eq!(js::num_to_string(0.000001), "0.000001");
    assert_eq!(js::num_to_string(-0.0), "0");
    assert_eq!(js::to_fixed(2.5, 0), "3");
    assert_eq!(js::to_fixed(0.125, 2), "0.13");
    assert_eq!(js::to_fixed(1.005, 2), "1.00");
    assert_eq!(
        js::num_to_string(js::round_precision(1000000000000005.0, 15)),
        "1000000000000010"
    );
    assert_eq!(
        js::num_to_string(js::pow(10.0, 26.0)),
        "9.999999999999999e+25"
    );
    assert_eq!(
        js::num_to_string(js::pow(10.0, -4.0)),
        "0.00009999999999999999"
    );
    assert_eq!(js::num_to_string(js::pow(7.0, -0.5)), "0.37796447300922725");
    assert_eq!(js::num_to_string(js::pow(2.0, 10.0)), "1024");
    assert!(js::pow(1.0, f64::INFINITY).is_nan());
    assert_eq!(js::string_to_number(&u(" 0x10 ")), 16.0);
    assert_eq!(js::string_to_number(&u("")), 0.0);
    assert!(js::string_to_number(&u("inf")).is_nan());
    assert_eq!(js::string_to_number(&u("-Infinity")), f64::NEG_INFINITY);
    assert_eq!(js::string_to_number(&u(".5e1")), 5.0);
}

#[test]
fn deep_chains_do_not_overflow_the_stack() {
    // run on a small (test-thread sized) stack in debug builds
    let h = std::thread::Builder::new()
        .stack_size(1 << 20)
        .spawn(|| {
            let src = format!(
                "DATA: s TYPE string.\ns = 1{}.\nWRITE s.",
                " + 1".repeat(2030)
            );
            let r = run(&src, &CTX);
            let cond = format!("IF 1 = 2{}.\nENDIF.", " OR 1 = 2".repeat(900));
            let r2 = run(&cond, &CTX);
            let nest = format!(
                "DATA n TYPE i.\nn = {}1{}.",
                "( ".repeat(63),
                " )".repeat(63)
            );
            let r3 = run(&nest, &CTX);
            (r, r2, r3)
        })
        .expect("spawn");
    let (r, r2, r3) = h.join().expect("no stack overflow");
    // deep legal statement + expression nesting, executed, on a 512 KiB stack
    let h2 = std::thread::Builder::new()
        .stack_size(512 << 10)
        .spawn(|| {
            let mut src = String::from("DATA n TYPE i.\n");
            for _ in 0..30 {
                src.push_str("DO 1 TIMES.\nIF 1 = 1.\n");
            }
            src.push_str(&format!(
                "n = {}1{}.\nWRITE n.\n",
                "( ".repeat(2),
                " )".repeat(2)
            ));
            for _ in 0..30 {
                src.push_str("ENDIF.\nENDDO.\n");
            }
            run(&src, &CTX)
        })
        .expect("spawn");
    assert_eq!(
        h2.join().expect("no stack overflow").expect("ok").trace,
        ["1"]
    );
    assert_eq!(r.expect("ok").trace, ["2031"]);
    assert!(r2.is_ok() || r2.unwrap_err().code == "E-4704");
    assert_eq!(r3.unwrap_err().code, "E-4702");
}

/// Quick no-panic fuzz: random byte soup and mutated samples.
#[test]
fn fuzz_no_panics() {
    let mut seed: u64 = 0x1999_c0de;
    let mut rnd = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let alphabet: Vec<char> = "abcxyzXYZ019 '\"`.,:;()*+-/=<>|#$@{}\t\n~éä€😀"
        .chars()
        .collect();
    let words = [
        "DATA",
        "TYPE",
        "c",
        "p",
        "i",
        "string",
        "LENGTH",
        "DECIMALS",
        "VALUE",
        "IF",
        "ENDIF",
        "DO",
        "ENDDO",
        "CASE",
        "WHEN",
        "ENDCASE",
        "WRITE",
        "CP",
        "CS",
        "**",
        "DIV",
        "MOD",
        "STRLEN(",
        "request-path",
        "sy-index",
        "CONCATENATE",
        "REPLACE",
        "TRANSLATE",
        "CONDENSE",
        "MESSAGE",
        "RAISE",
        "NOT",
        "AND",
        "OR",
        "(",
        ")",
        ".",
        ":",
        ",",
    ];
    let iters: u64 = std::env::var("MW_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3000);
    for k in 0..iters {
        let mut s: String = if k % 2 == 0 {
            SAMPLE.to_string()
        } else {
            String::new()
        };
        for _ in 0..(rnd() % 40) {
            let pos = (rnd() as usize) % (s.chars().count() + 1);
            let ins: String = if rnd() % 2 == 0 {
                alphabet[(rnd() as usize) % alphabet.len()].to_string()
            } else {
                format!(" {} ", words[(rnd() as usize) % words.len()])
            };
            let byte = s.char_indices().nth(pos).map(|(b, _)| b).unwrap_or(s.len());
            s.insert_str(byte, &ins);
        }
        let _ = run(&s, &CTX);
    }
}

// ============================================================================
// Golden replay against the JS reference
// ============================================================================

pub(crate) mod json {
    //! Minimal JSON reader for the golden fixture (no external crates).
    #[derive(Debug, Clone, PartialEq)]
    pub(crate) enum J {
        Null,
        Bool(bool),
        Num(f64),
        Str(String),
        Arr(Vec<J>),
        Obj(Vec<(String, J)>),
    }
    impl J {
        pub(crate) fn get(&self, k: &str) -> &J {
            match self {
                J::Obj(m) => m
                    .iter()
                    .find(|(n, _)| n == k)
                    .map(|(_, v)| v)
                    .unwrap_or(&J::Null),
                _ => &J::Null,
            }
        }
        pub(crate) fn has(&self, k: &str) -> bool {
            matches!(self, J::Obj(m) if m.iter().any(|(n, _)| n == k))
        }
        pub(crate) fn s(&self) -> &str {
            match self {
                J::Str(s) => s,
                _ => "",
            }
        }
        pub(crate) fn arr(&self) -> &[J] {
            match self {
                J::Arr(a) => a,
                _ => &[],
            }
        }
        pub(crate) fn strs(&self) -> Vec<String> {
            self.arr().iter().map(|x| x.s().to_string()).collect()
        }
        pub(crate) fn pairs(&self) -> Vec<(String, String)> {
            self.arr()
                .iter()
                .map(|p| (p.arr()[0].s().to_string(), p.arr()[1].s().to_string()))
                .collect()
        }
    }
    pub(crate) fn parse(src: &str) -> J {
        let b: Vec<char> = src.chars().collect();
        let mut i = 0;
        value(&b, &mut i)
    }
    fn ws(b: &[char], i: &mut usize) {
        while *i < b.len() && b[*i].is_whitespace() {
            *i += 1;
        }
    }
    fn value(b: &[char], i: &mut usize) -> J {
        ws(b, i);
        match b[*i] {
            '{' => {
                *i += 1;
                let mut m = Vec::new();
                loop {
                    ws(b, i);
                    if b[*i] == '}' {
                        *i += 1;
                        break;
                    }
                    let k = string(b, i);
                    ws(b, i);
                    assert_eq!(b[*i], ':');
                    *i += 1;
                    let v = value(b, i);
                    m.push((k, v));
                    ws(b, i);
                    if b[*i] == ',' {
                        *i += 1;
                    }
                }
                J::Obj(m)
            }
            '[' => {
                *i += 1;
                let mut a = Vec::new();
                loop {
                    ws(b, i);
                    if b[*i] == ']' {
                        *i += 1;
                        break;
                    }
                    a.push(value(b, i));
                    ws(b, i);
                    if b[*i] == ',' {
                        *i += 1;
                    }
                }
                J::Arr(a)
            }
            '"' => J::Str(string(b, i)),
            't' => {
                *i += 4;
                J::Bool(true)
            }
            'f' => {
                *i += 5;
                J::Bool(false)
            }
            'n' => {
                *i += 4;
                J::Null
            }
            _ => {
                let s = *i;
                while *i < b.len() && "+-0123456789.eE".contains(b[*i]) {
                    *i += 1;
                }
                J::Num(b[s..*i].iter().collect::<String>().parse().expect("number"))
            }
        }
    }
    fn string(b: &[char], i: &mut usize) -> String {
        assert_eq!(b[*i], '"');
        *i += 1;
        let mut units: Vec<u16> = Vec::new();
        loop {
            let c = b[*i];
            *i += 1;
            match c {
                '"' => break,
                '\\' => {
                    let e = b[*i];
                    *i += 1;
                    match e {
                        'n' => units.push(10),
                        't' => units.push(9),
                        'r' => units.push(13),
                        'b' => units.push(8),
                        'f' => units.push(12),
                        'u' => {
                            let h: String = b[*i..*i + 4].iter().collect();
                            *i += 4;
                            units.push(u16::from_str_radix(&h, 16).expect("hex"));
                        }
                        other => {
                            let mut buf = [0u16; 2];
                            units.extend_from_slice(other.encode_utf16(&mut buf));
                        }
                    }
                }
                other => {
                    let mut buf = [0u16; 2];
                    units.extend_from_slice(other.encode_utf16(&mut buf));
                }
            }
        }
        String::from_utf16_lossy(&units)
    }
}

pub(crate) fn golden() -> json::J {
    json::parse(include_str!(
        "../../tests/fixtures/mw_abap_perl_golden.json"
    ))
}

#[test]
fn golden_replay_matches_js_reference() {
    let g = golden();
    assert_eq!(
        g.get("samples").get("abap").s(),
        SAMPLE,
        "SAMPLE must equal the JS ABAP_SAMPLE"
    );
    let cases = g.get("abap").arr();
    assert!(cases.len() >= 300, "golden has {} ABAP cases", cases.len());
    let mut failures = Vec::new();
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
        let steps = match want.get("steps") {
            json::J::Num(n) => *n as u32,
            _ => u32::MAX,
        };
        let mut diffs = Vec::new();
        if d.steps != steps {
            diffs.push(format!("steps {} != {}", d.steps, steps));
        }
        if d.trace != want.get("trace").strs() {
            diffs.push(format!(
                "trace {:?} != {:?}",
                d.trace,
                want.get("trace").strs()
            ));
        }
        match (&d.result, want.get("ok")) {
            (Ok(o), json::J::Bool(true)) => {
                if o.headers != want.get("headers").pairs() {
                    diffs.push(format!(
                        "headers {:?} != {:?}",
                        o.headers,
                        want.get("headers").pairs()
                    ));
                }
                let rej = match want.get("rejectionCode") {
                    json::J::Str(code) => {
                        Some((code.clone(), want.get("rejected").s().to_string()))
                    }
                    _ => None,
                };
                if o.rejected.as_ref().map(|(c, m)| (c.to_string(), m.clone())) != rej {
                    diffs.push(format!("rejected {:?} != {:?}", o.rejected, rej));
                }
                let rw = match want.get("rewrittenPath") {
                    json::J::Str(s) => Some(s.clone()),
                    _ => None,
                };
                if o.rewritten_path != rw {
                    diffs.push(format!("rewritten {:?} != {:?}", o.rewritten_path, rw));
                }
            }
            (Err(e), json::J::Bool(false)) => {
                if e.code != want.get("code").s() || e.message != want.get("message").s() {
                    diffs.push(format!(
                        "error {}: {} != {}: {}",
                        e.code,
                        e.message,
                        want.get("code").s(),
                        want.get("message").s()
                    ));
                }
                let line = match want.get("line") {
                    json::J::Num(n) => Some(*n as usize),
                    _ => None,
                };
                if e.line != line {
                    diffs.push(format!("line {:?} != {:?}", e.line, line));
                }
            }
            (got, _) => diffs.push(format!("ok/err mismatch: got {got:?}, want {want:?}")),
        }
        if !diffs.is_empty() {
            let text = format!(
                "case #{n} {:?}\n  {}",
                &script[..script.len().min(160)],
                diffs.join("\n  ")
            );
            failures.push(text);
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} ABAP golden cases differ:\n{}",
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

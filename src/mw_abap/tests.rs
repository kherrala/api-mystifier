//! ABAP middleware behaviour tests.

use super::*;

const CTX: MiddlewareRequest<'static> = MiddlewareRequest {
    verb: "POST",
    path: "/api/v1/items",
    user_agent: "Mozilla/5.0 (Windows NT 5.0; rv:1.0) Gecko/20020530",
    body: "{\"order_id\":1999}",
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
                "expected {code}, got {}: {}\n{src}",
                e.code, e.message
            );
            e
        }
    }
}
fn out(src: &str) -> Vec<String> {
    ok_run(src, &CTX).trace
}
/// Writes one value (assigned to a field of the given declaration) and returns it.
fn shown(decl: &str, expr: &str) -> String {
    let t = out(&format!("DATA v TYPE {decl}.\nv = {expr}.\nWRITE v."));
    t[0].clone()
}
fn hdr<'a>(o: &'a MiddlewareOutcome, name: &str) -> Option<&'a str> {
    o.headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

// ---- samples --------------------------------------------------------------------

#[test]
fn sample_passes_for_a_browser() {
    let r = ok_run(SAMPLE, &CTX);
    assert_eq!(r.rejected, None);
    assert_eq!(
        r.headers,
        [
            (
                "X-ABAP-Client-Verb".to_string(),
                "MANDT-800/POST".to_string()
            ),
            (
                "X-ABAP-BSP-Path".to_string(),
                "/sap/bc/bsp/v1/items".to_string()
            )
        ]
    );
    assert_eq!(
        r.trace,
        [
            "Body lacks SCHEMA-REV marker; tolerated until Q3/2000",
            "Payload bytes: 17"
        ]
    );
    // web/docs.html shows "Steps: 43" for this request
    assert_eq!(r.steps, 43);
    assert_eq!(r.rewritten_path, None);
}

#[test]
fn sample_truncates_options_to_opti() {
    let r = ok_run(
        SAMPLE,
        &MiddlewareRequest {
            verb: "OPTIONS",
            body: "{\"SCHEMA-REV\":2}",
            ..CTX
        },
    );
    assert_eq!(hdr(&r, "X-ABAP-Client-Verb"), Some("MANDT-800/OPTI"));
    assert_eq!(r.trace, ["Payload bytes: 16"]);
}

#[test]
fn sample_rejects_curl() {
    let r = ok_run(
        SAMPLE,
        &MiddlewareRequest {
            user_agent: "curl/8.0",
            ..CTX
        },
    );
    assert_eq!(
        r.rejected,
        Some((
            "E-4720",
            "Command-line clients require SAP GUI 4.6C".to_string()
        ))
    );
    assert!(r.headers.is_empty());
    assert_eq!(r.steps, 16);
}

// ---- data types and number formatting ---------------------------------------------

#[test]
fn type_i_rounds_commercially_and_is_32_bit() {
    let cases = [
        ("7 / 2", "4"),
        ("-7 / 2", "4-"),
        ("5 / 3", "2"),
        ("'2.5'", "3"),
        ("'-2.5'", "3-"),
        ("'2.4999'", "2"),
        ("' 42 '", "42"),
        ("'17-'", "17-"),
        ("''", "0"),
        ("2147483647", "2147483647"),
        ("-2147483647 - 1", "2147483648-"),
        ("7 DIV 2", "3"),
        ("-7 DIV 2", "4-"),
        ("7 MOD -2", "1"),
        ("-7 MOD 3", "2"),
        ("2 ** 10", "1024"),
        ("2 ** -1", "1"),
        ("( 1 + 2 ) * - 3", "9-"),
        ("0 / 0", "0"),
        ("0 DIV 0", "0"),
        ("0 MOD 0", "0"),
        ("'1.5' * 3", "5"),
    ];
    for (expr, want) in cases {
        assert_eq!(shown("i", expr), want, "{expr}");
    }
    for expr in [
        "2147483647 + 1",
        "'2147483648'",
        "65536 * 65536",
        "2 ** 31",
        "3000000000",
    ] {
        let e = fail_run(&format!("DATA v TYPE i.\nv = {expr}."), "E-4706");
        assert!(e.message.contains("BCD_OVERFLOW"), "{expr}: {}", e.message);
    }
}

#[test]
fn type_p_is_exact_decimal() {
    let cases = [
        ("p DECIMALS 2", "10 / 3", "3.33"),
        ("p DECIMALS 2", "2 / 3", "0.67"),
        ("p DECIMALS 2", "'0.125'", "0.13"),
        ("p DECIMALS 2", "'1.005'", "1.01"),
        ("p DECIMALS 2", "'-1.005'", "1.01-"),
        ("p DECIMALS 2", "7", "7.00"),
        ("p DECIMALS 3", "'0.1' + '0.2'", "0.300"),
        ("p", "'2.5'", "3"),
        ("p LENGTH 16", "10 ** 26", "100000000000000000000000000"),
        ("p LENGTH 16 DECIMALS 14", "1 / 3", "0.33333333333333"),
        ("p LENGTH 3 DECIMALS 2", "'999.994'", "999.99"),
        ("p DECIMALS 1", "VALUE IS INITIAL", "0.0"),
    ];
    for (decl, expr, want) in cases {
        if expr.starts_with("VALUE") {
            let t = out(&format!("DATA v TYPE {decl} {expr}.\nWRITE v."));
            assert_eq!(t[0], want, "{decl} {expr}");
            continue;
        }
        assert_eq!(shown(decl, expr), want, "{decl} = {expr}");
    }
    for (decl, expr) in [
        ("p LENGTH 2", "1000"),
        ("p LENGTH 3 DECIMALS 2", "'999.995'"),
        ("p LENGTH 16", "10 ** 31"),
    ] {
        let e = fail_run(&format!("DATA v TYPE {decl}.\nv = {expr}."), "E-4706");
        assert!(e.message.contains("BCD_OVERFLOW"), "{expr}: {}", e.message);
    }
}

#[test]
fn intermediate_results_print_without_trailing_zero_decimals() {
    let cases = [
        ("1 / 3 + 0", "0"),
        ("'1' / 3", "0.33333333333333"),
        ("'10' / 4", "2.5"),
        ("'1.50' * 2", "3"),
        ("'0.1' + '0.2'", "0.3"),
        ("- '0.5'", "0.5-"),
        ("2 ** '0.5'", "1.4142135623731"),
        ("4 ** '0.5'", "2"),
        ("'2' ** -2", "0.25"),
        ("99999999999999999999", "99999999999999999999"),
        ("- 99999999999999999999", "99999999999999999999-"),
        (
            "'123456789012345678901234567890' / 7",
            "17636684144620811271604938270",
        ),
        (
            "'1234567.12345678901234' * '1234567.12345678901234'",
            "1524155982320.3705227738668",
        ),
    ];
    for (expr, want) in cases {
        assert_eq!(shown("string", expr), want, "{expr}");
    }
}

#[test]
fn numbers_into_type_c_are_right_aligned_with_a_sign_position() {
    let cases = [
        ("c LENGTH 6", "42", "   42"),
        ("c LENGTH 6", "-42", "   42-"),
        ("c LENGTH 3", "123", "123"),
        ("c LENGTH 3", "-123", "*3-"),
        ("c LENGTH 3", "123456", "*56"),
        ("c LENGTH 8", "'1.5' * 1", "    1.5"),
    ];
    for (decl, expr, want) in cases {
        let t = out(&format!(
            "DATA: v TYPE {decl}, s TYPE string.\nv = {expr}.\nCONCATENATE '[' v ']' INTO s.\nWRITE s."
        ));
        assert_eq!(t[0], format!("[{want}]"), "{decl} = {expr}");
    }
}

#[test]
fn type_c_truncates_and_pads_by_characters() {
    assert_eq!(
        out("DATA: c3 TYPE c LENGTH 3, n TYPE i, s TYPE string.\nc3 = 'ABCDEF'.\nn = STRLEN( c3 ).\nWRITE: / c3, n.\nc3 = 'A'.\nn = STRLEN( c3 ).\nCONCATENATE '[' c3 ']' INTO s.\nWRITE: / s, n.\nc3 = 'äöü€x'.\nWRITE / c3."),
        ["ABC 3", "[A] 1", "äöü"]
    );
    assert_eq!(
        out("DATA: one TYPE c, s TYPE string VALUE `hi`, c TYPE c LENGTH 2 VALUE 'xyz', z TYPE i VALUE IS INITIAL, n TYPE i VALUE -5.\none = 'XYZ'.\nWRITE: / one, s, c, z, n."),
        ["X hi xy 0 5-"]
    );
}

#[test]
fn text_that_is_not_a_number_is_a_runtime_error() {
    for text in ["abc", "1.", ".5", "1e3", "1,5", "--1", "0x10"] {
        let e = fail_run(&format!("DATA n TYPE i.\nn = '{text}'."), "E-4706");
        assert!(e.message.contains("CONVT_NO_NUMBER"), "{text}");
        assert_eq!(e.line, Some(2));
    }
    let big = "9".repeat(40);
    let e = fail_run(&format!("DATA n TYPE p.\nn = '{big}'."), "E-4706");
    assert!(e.message.contains("CONVT_OVERFLOW"), "{}", e.message);
}

#[test]
fn arithmetic_runtime_errors() {
    let cases = [
        ("DATA n TYPE i.\nn = 1 / 0.", "COMPUTE_INT_ZERODIVIDE"),
        ("DATA n TYPE i.\nn = 5 MOD 0.", "COMPUTE_INT_ZERODIVIDE"),
        ("DATA n TYPE p.\nn = 1 / 0.", "BCD_ZERODIVIDE"),
        ("DATA n TYPE p.\nn = 0 ** -1.", "BCD_ZERODIVIDE"),
        ("DATA n TYPE p.\nn = 0 ** '-0.5'.", "BCD_ZERODIVIDE"),
        ("DATA n TYPE p.\nn = -8 ** '0.5'.", "COMPUTE_POW_DOMAIN"),
        ("DATA n TYPE p.\nn = 10 ** 400.", "BCD_OVERFLOW"),
        ("DATA n TYPE p.\nn = '1.5' ** 1000.", "BCD_OVERFLOW"),
        (
            "DATA s TYPE string.\ns = 99999999999999999999 * 99999999999999999999.",
            "BCD_OVERFLOW",
        ),
    ];
    for (src, dump) in cases {
        let e = fail_run(src, "E-4706");
        assert!(e.message.contains(dump), "{src}: {}", e.message);
        assert!(e.message.contains("CX_SY_"), "{src}");
    }
    assert_eq!(shown("p DECIMALS 2", "'0.5' ** 1000"), "0.00");
}

// ---- statements ---------------------------------------------------------------------

#[test]
fn string_statements_and_subrc() {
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
c4 = 'ab'.
REPLACE 'b' WITH 'xyzw' INTO c4.
WRITE: / c4, sy-subrc.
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
            "axyz 2",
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
fn case_mapping_is_one_character_to_one_character() {
    assert_eq!(
        out("DATA s TYPE string VALUE `straße äÖ`.\nTRANSLATE s TO UPPER CASE.\nWRITE s.\nTRANSLATE s TO LOWER CASE.\nWRITE / s."),
        ["STRAßE ÄÖ", "straße äö"]
    );
    assert_eq!(
        out("IF 'ÄRGER' CS 'ärg'.\n  WRITE sy-fdpos.\nENDIF.\nIF 'xÄRGER' CP '+är*'.\n  WRITE 'cp'.\nENDIF."),
        ["0 cp"]
    );
}

#[test]
fn lengths_and_positions_count_characters() {
    let o = ok_run(
        "DATA s TYPE string.\ns = `emoji 😀 x`.\nWRITE: s, STRLEN( s ).\nIF s CA '😀'.\n  WRITE sy-fdpos.\nENDIF.\nIF s CP '*😀+x'.\n  WRITE 'cp'.\nENDIF.\nresponse->set_header_field( name = 'X-E' value = s ).",
        &CTX,
    );
    assert_eq!(o.trace, ["emoji 😀 x 9 6 cp"]);
    assert_eq!(hdr(&o, "X-E"), Some("emoji ? x"));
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
DO '2.5' TIMES.
  CONCATENATE s 'r' INTO s.
ENDDO.
WRITE / s.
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
        ["onetwomanymany", "write", "others", "5", "rrr", "xxxx 0"]
    );
    assert_eq!(out("WRITE / 'a'.\nEXIT.\nWRITE / 'b'."), ["a"]);
    assert_eq!(
        out("DO -3 TIMES.\n  WRITE 'x'.\nENDDO.\nWRITE 'done'."),
        ["done"]
    );
}

#[test]
fn comparison_operators() {
    let check = |cond: &str| -> String {
        let t = out(&format!(
            "DATA: c10 TYPE c LENGTH 10, c2 TYPE c LENGTH 2, s TYPE string, n TYPE i, p TYPE p DECIMALS 2.\nc10 = 'AB'.\nc2 = 'AB'.\np = '1.5'.\nIF {cond}.\n  WRITE 'T'.\nELSE.\n  WRITE 'F'.\nENDIF."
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
        ("p = '1.50'", "T"),
        ("p > '1.499'", "T"),
        ("p < 2", "T"),
        ("'-0.5' < 0", "T"),
        ("99999999999999999999 > 2147483647", "T"),
        ("c10 = 'AB'", "T"),
        ("c10 = c2", "T"),
        ("c10 = `AB`", "T"),
        ("'a' < 'b'", "T"),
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
        ("'Abc' CP '#abc'", "F"),
        ("'abc' NP 'x*'", "T"),
        ("'' CP '*'", "T"),
        ("'ab' CP '++'", "T"),
        ("'ab' CP '+++'", "F"),
        ("s IS INITIAL", "T"),
        ("n IS NOT INITIAL", "F"),
        ("c10 IS INITIAL", "F"),
        ("p IS INITIAL", "F"),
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
        out("IF 'Hello World' CS 'world'.\n  WRITE sy-fdpos.\nENDIF.\nIF 'abc' CO 'ab'.\nELSE.\n  WRITE sy-fdpos.\nENDIF.\nIF 'xyz' NA 'q'.\n  WRITE sy-fdpos.\nENDIF."),
        ["6 2 3"]
    );
    fail_run("IF 'abc' = 1.\nENDIF.", "E-4706");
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
WRITE 'appended'.
DATA: constructor TYPE string, tostring TYPE i.
constructor = 'plain name'. tostring = 7.
WRITE: / constructor, tostring.";
    assert_eq!(out(src), ["x 2", "second line appended", "plain name 7"]);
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
    for bad in ["not a path", "/with space", "/ümlaut"] {
        fail_run(&format!("request-path = '{bad}'."), "E-4709");
    }
    fail_run(&format!("request-path = '/{}'.", "a".repeat(256)), "E-4709");
    assert_eq!(
        out("WRITE: / sy-datum, sy-uzeit, sy-mandt, sy-uname, sy-sysid."),
        ["19991231 235959 800 DDIC MYS"]
    );
}

#[test]
fn headers_messages_and_exceptions() {
    let h = ok_run(
        "DATA v TYPE string VALUE `val`.\nCALL METHOD response->set_header_field\n  EXPORTING\n    name  = 'X-Old-Style'\n    value = v.\nresponse->set_header_field( name = 'X-New-Style' value = 'functional' ).\nCALL METHOD response->set_header_field( value = v name = 'X-Mixed' ).\nresponse->set_header_field( EXPORTING name = 'X-Num' value = 42 ).\nresponse->set_header_field( name = 'X-Ctl' value = `a\tb€` ).",
        &CTX,
    );
    let want: Vec<(String, String)> = [
        ("X-Old-Style", "val"),
        ("X-New-Style", "functional"),
        ("X-Mixed", "val"),
        ("X-Num", "42"),
        ("X-Ctl", "a b?"),
    ]
    .iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect();
    assert_eq!(h.headers, want);
    let long = ok_run(
        &format!(
            "response->set_header_field( name = 'X-Long' value = `{}` ).",
            "v".repeat(300)
        ),
        &CTX,
    );
    assert_eq!(hdr(&long, "X-Long").map(str::len), Some(256));
    fail_run(
        "CALL METHOD response->delete_everything EXPORTING name = 'X'.",
        "E-4707",
    );
    fail_run("response->set_header_field( name = 'X-A' ).", "E-4702");
    fail_run("response->set_header_field( value = 'X-A' ).", "E-4702");
    fail_run(
        "response->set_header_field( name = 'X-A' value = 'b' colour = 'c' ).",
        "E-4702",
    );
    fail_run(
        "response->set_header_field( name = 'X-A' name = 'X-B' value = 'c' ).",
        "E-4702",
    );
    let m = ok_run(
        "WRITE / 'before'.\nMESSAGE 'informational' TYPE 'I'.\nMESSAGE 'status' TYPE 's'.\nMESSAGE 'warning' TYPE 'W'.\nMESSAGE 'Transport not released' TYPE 'E'.\nWRITE / 'unreachable'.",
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
    for ty in ["A", "X"] {
        let r = ok_run(&format!("MESSAGE 'stop' TYPE '{ty}'."), &CTX);
        assert_eq!(r.rejected, Some(("E-4720", "stop".to_string())));
    }
    let empty = ok_run("MESSAGE `` TYPE 'E'.", &CTX);
    assert_eq!(empty.rejected, Some(("E-4720", "Rejected".to_string())));
    let x = ok_run(
        "RAISE EXCEPTION TYPE cx_mystifier_reject.\nWRITE / 'unreachable'.",
        &CTX,
    );
    let (code, msg) = x.rejected.expect("rejected");
    assert_eq!(code, "E-4720");
    assert!(msg.starts_with(
        "CX_MYSTIFIER_REJECT: An exception with the type CX_MYSTIFIER_REJECT occurred"
    ));
    assert!(ok_run("RAISE EXCEPTION TYPE zcx_local.", &CTX)
        .rejected
        .is_some());
    fail_run("RAISE EXCEPTION TYPE lcl_whatever.", "E-4707");
    fail_run("MESSAGE 'x' TYPE 'Q'.", "E-4706");
}

#[test]
fn header_name_rules_and_count() {
    for bad in [
        "Location",
        "X-",
        "x-lower-prefix",
        "X-Under_score",
        "X-Ümlaut",
        &format!("X-{}", "A".repeat(61)),
    ] {
        let e = fail_run(
            &format!("response->set_header_field( name = `{bad}` value = 'x' )."),
            "E-4705",
        );
        assert!(e.message.contains("X-[A-Za-z0-9-]{1,60}"), "{bad}");
    }
    let max = format!("X-{}", "A".repeat(60));
    assert!(
        ok_run(
            &format!("response->set_header_field( name = `{max}` value = 'x' )."),
            &CTX
        )
        .headers
        .len()
            == 1
    );
    let sixteen =
        "DO 16 TIMES.\n  response->set_header_field( name = 'X-Many' value = sy-index ).\nENDDO.";
    assert_eq!(ok_run(sixteen, &CTX).headers.len(), 16);
    let e = fail_run(&sixteen.replace("16", "17"), "E-4705");
    assert!(e.message.contains("At most 16"));
    assert_eq!(e.line, Some(2));
}

// ---- compile errors -------------------------------------------------------------------

#[test]
fn compile_errors_report_codes_and_lines() {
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
    assert_eq!(
        fail_run("WRITE 'a'.\nWRITE 'unterminated.", "E-4702").line,
        Some(2)
    );
    let e702 = [
        "DATA a TYPE string.\nREPORT zlate.",
        "DATA s TYPE string.\nIF s FOO 'x'.\nENDIF.",
        "DATA d TYPE zzz.",
        "DATA d TYPE string.\nDATA d TYPE i.",
        "DATA d TYPE c LENGTH 0.",
        "DATA d TYPE c LENGTH 4097.",
        "DATA d TYPE c DECIMALS 2.",
        "DATA d TYPE i LENGTH 4.",
        "DATA d TYPE p LENGTH 17.",
        "DATA d TYPE p LENGTH 2 DECIMALS 4.",
        "DATA d TYPE p LENGTH 16 DECIMALS 15.",
        "DATA d TYPE i VALUE x.",
        "DATA 1 TYPE i.",
        "WRITE: 'a',, 'b'.",
        "WRITE: 'a': 'b'.",
        "DATA n TYPE i.\nn = 12abc.",
        &format!("DATA n TYPE p.\nn = {}.", "1".repeat(32)),
        "WRITE 'a' ~ 'b'.",
        "IF 1 = 1.\nELSE.\nELSEIF 1 = 2.\nENDIF.",
        "CASE 1.\nWRITE 'x'.\nENDCASE.",
        "CASE 1.\nWHEN OTHERS.\nWHEN 1.\nENDCASE.",
        "CASE 1.",
        "DO 2.\nENDDO.",
        "WRITE 'a' 'b'.",
        "space = 'x'.",
        "( 1 ).",
    ];
    for src in e702 {
        let e = fail_run(src, "E-4702");
        assert!(e
            .message
            .starts_with("Syntax error in program ZMYSTIFIER: "));
    }
    fail_run("SELECT * FROM mara.", "E-4708");
    fail_run("DATA s TYPE string.\ns = |template|.", "E-4708");
    fail_run("DATA d TYPE f.", "E-4708");
    fail_run("DATA n TYPE i.\nn = to_upper( 'x' ).", "E-4707");
    let e = fail_run("WRITE 'a'.\nWRITE 'b'.\nFOO.", "E-4708");
    assert_eq!(
        e.message,
        "Statement \"FOO\" is not defined (or not approved on this 4.6C kernel). Check your spelling."
    );
    assert_eq!(e.line, Some(3));
}

// ---- limits ---------------------------------------------------------------------------

#[test]
fn script_size_and_line_limits() {
    let big = fail_run(&"x".repeat(9000), "E-4701");
    assert_eq!(
        big.message,
        "Script is 9000 bytes; the mainframe partition holds 8192."
    );
    // the limit counts UTF-8 bytes
    let multi = fail_run(&format!("* {}", "é".repeat(4100)), "E-4701");
    assert!(multi.message.contains("8202 bytes"));
    assert!(run(&format!("* {}", "x".repeat(8190)), &CTX).is_ok());
    let lines = fail_run(&"\n".repeat(200), "E-4701");
    assert_eq!(lines.line, Some(201));
    assert!(run(&"\n".repeat(199), &CTX).is_ok());
    // CRLF counts as one line break
    assert!(run(&"\r\n".repeat(199), &CTX).is_ok());
}

#[test]
fn step_budget_exhaustion_returns_quickly() {
    for src in [
        "DO.\nENDDO.",
        "DATA n TYPE i.\nDO 2000000000 TIMES.\n  n = n + 1.\nENDDO.",
    ] {
        let t0 = std::time::Instant::now();
        let e = fail_run(src, "E-4704");
        assert!(t0.elapsed().as_millis() < 1500);
        assert!(e.message.contains("10000 steps"));
        assert!(e.line.is_some());
    }
    // statements, loop passes, expression and condition nodes each cost one step
    assert_eq!(ok_run("WRITE 'a'.", &CTX).steps, 2);
    assert_eq!(ok_run("DATA n TYPE i.\nn = 1 + 2 + 3.", &CTX).steps, 7);
    assert_eq!(ok_run("IF 1 = 1 AND 2 = 2.\nENDIF.", &CTX).steps, 8);
    assert_eq!(ok_run("DO 3 TIMES.\nENDDO.", &CTX).steps, 5);
}

#[test]
fn values_are_capped_at_4096_characters() {
    let o = ok_run(
        "DATA s TYPE string.\nDO 5 TIMES.\n  CONCATENATE s request-agent INTO s.\nENDDO.\nWRITE: STRLEN( s ), sy-subrc.",
        &MiddlewareRequest {
            user_agent: &"ä".repeat(1000),
            ..CTX
        },
    );
    assert_eq!(o.trace, ["4096 4"]);
    let ua = "😀".repeat(5000);
    let o = ok_run(
        "DATA n TYPE i.\nn = STRLEN( request-agent ).\nWRITE n.",
        &MiddlewareRequest {
            user_agent: &ua,
            ..CTX
        },
    );
    assert_eq!(o.trace, ["4096"]);
    let o = ok_run(
        "DATA s TYPE string VALUE `aaaa`.\nDO 12 TIMES.\n  REPLACE ALL OCCURRENCES OF 'a' IN s WITH 'aa'.\nENDDO.\nWRITE STRLEN( s ).",
        &CTX,
    );
    assert_eq!(o.trace, ["4096"]);
    assert_eq!(limits::VALUE, 4096);
}

#[test]
fn trace_is_bounded() {
    let o = ok_run("DO 250 TIMES.\n  WRITE / sy-index.\nENDDO.", &CTX);
    assert_eq!(o.trace.len(), limits::TRACE_ENTRIES + 1);
    assert_eq!(
        o.trace.last().map(String::as_str),
        Some("... trace truncated by the Records Retention Committee")
    );
}

// ---- nesting and the native stack ---------------------------------------------------------

/// Statement and expression shapes nested `n` levels deep.
fn shape(kind: &str, n: usize) -> String {
    let rep = |s: &str| s.repeat(n);
    match kind {
        "parens" => format!("DATA v TYPE i.\nv = {}1{}.\nWRITE v.", rep("( "), rep(" )")),
        "neg" => format!("DATA v TYPE i.\nv = {}1.\nWRITE v.", rep("- ")),
        "pow" => format!("DATA v TYPE i.\nv = 1{}.\nWRITE v.", rep(" ** 1")),
        "strlen" => format!(
            "DATA v TYPE i.\nv = {}'x'{}.\nWRITE v.",
            rep("STRLEN( "),
            rep(" )")
        ),
        "not" => format!(
            "IF {}1 = 1.\n  WRITE 'T'.\nELSE.\n  WRITE 'F'.\nENDIF.",
            rep("NOT ")
        ),
        "cond" => format!(
            "IF {}1 = 1{}.\n  WRITE 'T'.\nENDIF.",
            rep("( 1 = 1 AND "),
            rep(" )")
        ),
        "if" => format!("{}WRITE 'T'.\n{}", rep("IF 1 = 1.\n"), rep("ENDIF.\n")),
        "do" => format!("{}WRITE 'T'.\n{}", rep("DO 1 TIMES.\n"), rep("ENDDO.\n")),
        "case" => format!(
            "{}WRITE 'T'.\n{}",
            rep("CASE 1.\nWHEN 1.\n"),
            rep("ENDCASE.\n")
        ),
        // blocks half way, then an expression for the rest
        _ => format!(
            "DATA v TYPE i.\n{}v = {}1{}.\nWRITE v.\n{}",
            "IF 1 = 1.\nDO 1 TIMES.\n".repeat(16),
            rep("( "),
            rep(" )"),
            "ENDDO.\nENDIF.\n".repeat(16)
        ),
    }
}

#[test]
fn nesting_limit_holds_on_a_2_mib_stack() {
    // (shape, deepest accepted n): one counter covers blocks, expressions and conditions
    const DEEPEST: [(&str, usize); 10] = [
        ("parens", 62),
        ("neg", 62),
        ("pow", 62),
        ("strlen", 62),
        ("not", 61),
        ("cond", 61),
        ("if", 62),
        ("do", 63),
        ("case", 63),
        ("mixed", 30),
    ];
    let h = std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(|| {
            let mut report = Vec::new();
            for (kind, n) in DEEPEST {
                let ok = run(&shape(kind, n), &CTX);
                let deeper = run(&shape(kind, n + 1), &CTX);
                report.push((kind, ok, deeper));
            }
            report
        })
        .expect("spawn");
    for (kind, ok, deeper) in h.join().expect("no stack overflow on 2 MiB") {
        let o = ok.unwrap_or_else(|e| panic!("{kind}: {e:?}"));
        assert_eq!(o.trace.len(), 1, "{kind}");
        let e = deeper.expect_err(kind);
        assert_eq!(e.code, "E-4702", "{kind}");
        assert!(
            e.message.contains("Nesting deeper than 64 levels"),
            "{kind}: {}",
            e.message
        );
    }
}

#[test]
fn long_flat_chains_are_not_nesting() {
    let src = format!(
        "DATA: s TYPE string.\ns = 1{}.\nWRITE s.",
        " + 1".repeat(2030)
    );
    assert_eq!(out(&src), ["2031"]);
    let cond = format!("IF 1 = 2{}.\nENDIF.", " OR 1 = 2".repeat(900));
    let r = run(&cond, &CTX);
    assert!(r.is_ok() || r.unwrap_err().code == "E-4704");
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
    let alphabet: Vec<char> = "abcxyzXYZ019 '\"`.,:;()*+-/=<>|#$@{}\t\n\r~éäß€😀\u{0}"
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
        "CA",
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
        "/",
        "99999999999999999999",
        "'0.5'",
        "'1.5-'",
        "-",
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

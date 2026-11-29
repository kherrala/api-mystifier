import test from "node:test";
import assert from "node:assert/strict";
import {
  runVbscriptMiddleware,
  runAbapMiddleware,
  runCfmlMiddleware,
  runLegacyMiddleware,
  VBSCRIPT_SAMPLE,
  ABAP_SAMPLE,
  CFML_SAMPLE,
  LEGACY_SAMPLES,
  LEGACY_LANGUAGES,
  LEGACY_LIMITS,
  LEGACY_ERROR_CODES,
} from "../netlify/lib/legacy_middleware.mjs";

const CTX = {
  verb: "POST",
  path: "/api/v1/items",
  ua: "Mozilla/4.0 (compatible; MSIE 5.5; Windows NT 5.0)",
  body: '{"order_id":1999}',
};
const CURL = { ...CTX, ua: "curl/8.4.0" };
const hdr = (r, name) => (r.headers.find(([k]) => k === name) || [])[1];
const okRun = (fn, src, ctx = CTX) => {
  const r = fn(src, ctx);
  assert.equal(r.ok, true, `expected ok, got ${r.code}: ${r.message} (line ${r.line})`);
  return r;
};
const failRun = (fn, src, code, ctx = CTX) => {
  const r = fn(src, ctx);
  assert.equal(r.ok, false, `expected failure ${code}, got ok`);
  assert.equal(r.code, code, `expected ${code}, got ${r.code}: ${r.message}`);
  return r;
};

// ============================================================================
// Shared contract
// ============================================================================

test("shared: exports, limits and error-code catalogue", () => {
  assert.deepEqual(LEGACY_LANGUAGES, ["vbscript", "abap", "cfml"]);
  assert.equal(LEGACY_SAMPLES.vbscript, VBSCRIPT_SAMPLE);
  assert.equal(LEGACY_LIMITS.steps, 10000);
  assert.equal(LEGACY_LIMITS.scriptBytes, 8192);
  assert.equal(LEGACY_LIMITS.lines, 200);
  for (const code of ["E-4701", "E-4702", "E-4703", "E-4704", "E-4705", "E-4706", "E-4707", "E-4708", "E-4709", "E-4710", "E-4720", "E-4730", "E-4799"]) {
    assert.ok(LEGACY_ERROR_CODES[code], code);
  }
  for (const s of Object.values(LEGACY_SAMPLES)) {
    const n = s.split("\n").length;
    assert.ok(n >= 10 && n <= 25, `sample has ${n} lines`);
  }
});

test("shared: dispatcher, unknown language, non-string script and default ctx", () => {
  assert.equal(runLegacyMiddleware("ABAP", ABAP_SAMPLE, CTX).ok, true);
  const bad = runLegacyMiddleware("cobol", "DISPLAY 'HI'.", CTX);
  assert.equal(bad.ok, false);
  assert.equal(bad.code, "E-4708");
  const empty = runVbscriptMiddleware(undefined);
  assert.equal(empty.ok, true);
  assert.deepEqual(empty.headers, []);
  const r = okRun(runVbscriptMiddleware, `Response.Write Request.ServerVariables("REQUEST_METHOD") & " " & Request.ServerVariables("PATH_INFO")`, undefined);
  assert.deepEqual(r.trace, ["POST /api/v1/items"]);
});

test("shared: script size and line limits", () => {
  for (const fn of [runVbscriptMiddleware, runAbapMiddleware, runCfmlMiddleware]) {
    const big = failRun(fn, "x".repeat(9000), "E-4701");
    assert.match(big.message, /8192/);
    failRun(fn, "\n".repeat(200), "E-4701");
  }
  // multi-byte characters count as bytes
  failRun(runVbscriptMiddleware, `' ${"é".repeat(4100)}`, "E-4701");
});

test("shared: header names are validated, values sanitised and capped", () => {
  failRun(runVbscriptMiddleware, `Response.AddHeader "Set-Cookie", "x"`, "E-4705");
  failRun(runVbscriptMiddleware, `Response.AddHeader "X-Bad Name", "x"`, "E-4705");
  failRun(runVbscriptMiddleware, `Response.AddHeader "X-" & String1, "x"`, "E-4705");
  failRun(runVbscriptMiddleware, `Response.AddHeader "X-Evil" & vbCrLf & "Set-Cookie: a", "x"`, "E-4705");
  failRun(runVbscriptMiddleware, `Response.AddHeader "X-${"A".repeat(61)}", "x"`, "E-4705");
  const r = okRun(runVbscriptMiddleware, `Dim i, s
For i = 1 To 300
  s = s & "v"
Next
Response.AddHeader "X-Long", s
Response.AddHeader "X-Crlf", "a" & vbCrLf & "b" & Chr(7)`);
  assert.equal(hdr(r, "X-Long").length, 256);
  assert.equal(hdr(r, "X-Crlf"), "a  b?");
  failRun(runAbapMiddleware, `response->set_header_field( name = 'Location' value = 'x' ).`, "E-4705");
  failRun(runCfmlMiddleware, `<cfheader name="Content-Type" value="x">`, "E-4705");
  const many = Array.from({ length: 17 }, (_, i) => `Response.AddHeader "X-H${i}", "v"`).join("\n");
  failRun(runVbscriptMiddleware, many, "E-4705");
});

test("shared: prototype-ish variable names are plain variables", () => {
  const vb = okRun(runVbscriptMiddleware, `Option Explicit
Dim constructor, prototype, hasOwnProperty, toString
constructor = "c" : prototype = 2 : hasOwnProperty = True : toString = constructor & prototype
Response.Write toString & hasOwnProperty`);
  assert.deepEqual(vb.trace, ["c2True"]);
  failRun(runVbscriptMiddleware, "__proto__ = 1", "E-4702");
  const abap = okRun(runAbapMiddleware, `DATA: __proto__ TYPE string, constructor TYPE i, prototype TYPE c LENGTH 3.
__proto__ = 'polluted'. constructor = 7. prototype = 'abc'.
WRITE: / __proto__, constructor, prototype.`);
  assert.deepEqual(abap.trace, ["polluted 7 abc"]);
  const cf = okRun(runCfmlMiddleware, `<cfset __proto__ = "polluted"><cfset constructor = 1><cfset hasOwnProperty = "h">
<cfoutput>#__proto__#-#constructor#-#hasOwnProperty#-#IsDefined("toString")#-#IsDefined("__proto__")#</cfoutput>`);
  assert.deepEqual(cf.trace, ["polluted-1-h-NO-YES"]);
  failRun(runCfmlMiddleware, `<cfoutput>#valueOf#</cfoutput>`, "E-4703");
  assert.equal({}.polluted, undefined);
  assert.equal(Object.prototype.polluted, undefined);
});

test("shared: step budget exhaustion returns quickly", () => {
  const cases = [
    [runVbscriptMiddleware, "Do While True\nLoop"],
    [runVbscriptMiddleware, "Dim i\nFor i = 1 To 1000000000\nNext"],
    [runVbscriptMiddleware, "Dim i\nFor i = 1 To 2 Step 0\nNext"],
    [runAbapMiddleware, "DO.\nENDDO."],
    [runAbapMiddleware, "DATA n TYPE i.\nDO 2000000000 TIMES.\n  n = n + 1.\nENDDO."],
    [runCfmlMiddleware, `<cfloop condition="1 EQ 1"></cfloop>`],
    [runCfmlMiddleware, `<cfloop from="1" to="1000000000" index="i"></cfloop>`],
  ];
  for (const [fn, src] of cases) {
    const t0 = Date.now();
    const r = failRun(fn, src, "E-4704");
    assert.ok(Date.now() - t0 < 1500, "step limit must trip quickly");
    assert.ok(r.steps > LEGACY_LIMITS.steps);
    assert.equal(typeof r.line, "number");
  }
});

test("shared: string values are capped at 4 KiB", () => {
  const r = okRun(runVbscriptMiddleware, `Dim s, i
s = "x"
For i = 1 To 20
  s = s & s
Next
Response.Write Len(s)`);
  assert.deepEqual(r.trace, ["4096"]);
});

// ============================================================================
// VBScript
// ============================================================================

test("vbscript: sample passes on default ctx", () => {
  const r = okRun(runVbscriptMiddleware, VBSCRIPT_SAMPLE);
  assert.equal(r.language, "vbscript");
  assert.equal(r.rejected, null);
  assert.equal(r.rewrittenPath, null);
  assert.equal(hdr(r, "X-VBScript-Reversed-Verb"), "TSOP");
  assert.equal(hdr(r, "X-ASP-Session"), "ASPSESSIONID33983");
  assert.equal(hdr(r, "X-ASP-Checksum"), undefined);
  assert.equal(hdr(r, "X-ASP-Swallowed-Error"), "Overflow: 'CInt'");
  assert.equal(hdr(r, "X-ASP-Generated"), "12/31/1999 11:59:59 PM");
  assert.deepEqual(r.trace, ["Policy evaluated for POST /api/v1/items"]);
  assert.ok(r.steps > 0 && r.steps < 1000);
});

test("vbscript: sample rejects curl", () => {
  const r = okRun(runVbscriptMiddleware, VBSCRIPT_SAMPLE, CURL);
  assert.equal(r.rejectionCode, "E-4710");
  assert.equal(r.rejected, "Middleware.asp error '800407cf': Command-line clients require Form 27-B/6");
  assert.deepEqual(r.headers, []);
});

const vbEval = (expr, ctx = CTX) => {
  const r = okRun(runVbscriptMiddleware, `Response.Write "[" & (${expr}) & "]"`, ctx);
  return r.trace[0].slice(1, -1);
};

test("vbscript: built-in functions", () => {
  const cases = [
    ['Len("abc")', "3"],
    ["Len(Empty)", "0"],
    ['Left("abcdef", 2)', "ab"],
    ['Right("abcdef", 2)', "ef"],
    ['Right("abc", 0)', ""],
    ['Mid("abcdef", 2, 3)', "bcd"],
    ['Mid("abcdef", 3)', "cdef"],
    ['UCase("abc")', "ABC"],
    ['LCase("ABC")', "abc"],
    ['"<" & Trim("  a b  ") & ">"', "<a b>"],
    ['"<" & LTrim("  a ") & RTrim(" b  ") & ">"', "<a  b>"],
    ['InStr("hello", "l")', "3"],
    ['InStr(4, "hello", "l")', "4"],
    ['InStr("hello", "z")', "0"],
    ['InStr(1, "HELLO", "l", 1)', "3"],
    ['Replace("a.b.c", ".", "-")', "a-b-c"],
    ['Replace("aXbxc", "x", "-", 1, -1, 1)', "a-b-c"],
    ['Replace("a.b.c", ".", "-", 1, 1)', "a-b.c"],
    ['Replace("(.*)+", ".*", "!")', "(!)+"],
    ['StrReverse("abc")', "cba"],
    ["CStr(42)", "42"],
    ['CInt("2.5")', "2"],
    ["CInt(3.5)", "4"],
    ['CLng("123456")', "123456"],
    ['IsNumeric("12.5")', "True"],
    ['IsNumeric("abc")', "False"],
    ["Chr(65)", "A"],
    ['Asc("A")', "65"],
    ["Now", "12/31/1999 11:59:59 PM"],
    ["Now()", "12/31/1999 11:59:59 PM"],
  ];
  for (const [expr, want] of cases) assert.equal(vbEval(expr), want, expr);
});

test("vbscript: operators, precedence and coercion", () => {
  const cases = [
    ["1 + 2 * 3", "7"],
    ["(1 + 2) * 3", "9"],
    ["7 \\ 2", "3"],
    ["7 Mod 3", "1"],
    ["2 ^ 3", "8"],
    ["-2 ^ 2", "-4"],
    ["10 / 4", "2.5"],
    ['"1" + 2', "3"],
    ['"a" + "b"', "ab"],
    ['"a" & 1', "a1"],
    ["True And False", "False"],
    ["True Or False", "True"],
    ["True Xor True", "False"],
    ["Not False", "True"],
    ["6 And 3", "2"],
    ["3 > 2", "True"],
    ["3 <= 2", "False"],
    ['"abc" < "abd"', "True"],
    ['"B" = "b"', "False"],
    ["1 = 1 Or 1 = 2", "True"],
    ["2 <> 2", "False"],
    ["&HFF", "255"],
    ["Empty & \"x\"", "x"],
  ];
  for (const [expr, want] of cases) assert.equal(vbEval(expr), want, expr);
});

test("vbscript: runtime errors", () => {
  assert.match(failRun(runVbscriptMiddleware, "Response.Write CInt(40000)", "E-4706").message, /800a0006.*Overflow/);
  failRun(runVbscriptMiddleware, "Response.Write Chr(300)", "E-4706");
  failRun(runVbscriptMiddleware, 'Response.Write Left("a", -1)', "E-4706");
  failRun(runVbscriptMiddleware, 'Response.Write Mid("a", 0)', "E-4706");
  assert.match(failRun(runVbscriptMiddleware, 'Response.Write "a" * 2', "E-4706").message, /Type mismatch/);
  failRun(runVbscriptMiddleware, "Response.Write 1 / 0", "E-4706");
  failRun(runVbscriptMiddleware, 'Response.Write Len("a", "b")', "E-4706");
  const unk = failRun(runVbscriptMiddleware, "Response.Write 1\nResponse.Write Foo(1)", "E-4707");
  assert.equal(unk.line, 2);
  failRun(runVbscriptMiddleware, "Response.Fly 1", "E-4707");
  failRun(runVbscriptMiddleware, "Server.Transfer 1", "E-4707");
  failRun(runVbscriptMiddleware, "DoSomething 1, 2", "E-4707");
});

test("vbscript: request objects", () => {
  const r = okRun(runVbscriptMiddleware, `Response.Write Request.ServerVariables("request_method")
Response.Write vbCrLf & Request.ServerVariables("PATH_INFO")
Response.Write vbCrLf & Request.ServerVariables("HTTP_USER_AGENT")
Response.Write vbCrLf & Request.ServerVariables("CONTENT_LENGTH")
Response.Write vbCrLf & "[" & Request.ServerVariables("NO_SUCH_VAR") & "]"
Response.Write vbCrLf & Request.Form
Response.Write vbCrLf & Request.TotalBytes`);
  assert.deepEqual(r.trace, ["POST", "/api/v1/items", CTX.ua, "17", "[]", CTX.body, "17"]);
  const form = okRun(runVbscriptMiddleware, `Response.Write Request.Form("name") & "|" & Request.Form("x")`, { ...CTX, body: "name=Bill+Gates&x=%41" });
  assert.deepEqual(form.trace, ["Bill Gates|A"]);
});

test("vbscript: Option Explicit enforcement", () => {
  const r = failRun(runVbscriptMiddleware, "Option Explicit\nDim a\na = 1\nb = 2", "E-4703");
  assert.equal(r.line, 4);
  assert.match(r.message, /Variable is undefined: 'b'/);
  failRun(runVbscriptMiddleware, "Option Explicit\nResponse.Write zz", "E-4703");
  // Dim is hoisted, as in real VBScript
  okRun(runVbscriptMiddleware, "Option Explicit\na = 1\nDim a");
  // without Option Explicit, variables spring into existence
  assert.deepEqual(okRun(runVbscriptMiddleware, 'b = 2\nResponse.Write b & "[" & c & "]"').trace, ["2[]"]);
  const late = failRun(runVbscriptMiddleware, "Dim a\nOption Explicit", "E-4702");
  assert.equal(late.line, 2);
  failRun(runVbscriptMiddleware, "Dim a, a", "E-4702");
  failRun(runVbscriptMiddleware, "Const K = 1\nK = 2", "E-4702");
  assert.deepEqual(okRun(runVbscriptMiddleware, 'Option Explicit\nConst K = "k", N = 2\nResponse.Write K & N').trace, ["k2"]);
});

test("vbscript: On Error Resume Next swallows errors and sets Err", () => {
  const r = okRun(runVbscriptMiddleware, `Dim x
On Error Resume Next
x = 1 / 0
Response.Write "after " & Err.Number & " " & Err.Description & vbCrLf
Err.Clear
Response.Write "cleared " & Err.Number & vbCrLf
x = Foo(1)
Response.Write "foo " & Err.Number & vbCrLf
Err.Raise 1234, "Policy", "custom"
Response.Write "raise " & Err.Number & " " & Err.Source & " " & Err.Description & vbCrLf
On Error GoTo 0
Response.Write "reset " & Err.Number`);
  assert.deepEqual(r.trace, ["after 11 Division by zero", "cleared 0", "foo 13", "raise 1234 Policy custom", "reset 0"]);
  assert.equal(r.rejected, null);
  const after = failRun(runVbscriptMiddleware, "On Error Resume Next\nOn Error GoTo 0\nResponse.Write 1 / 0", "E-4706");
  assert.equal(after.line, 3);
  // errors inside a block are trapped per statement
  const blk = okRun(runVbscriptMiddleware, `On Error Resume Next
If True Then
  Response.Write CInt("x")
  Response.Write "still here"
End If`);
  assert.deepEqual(blk.trace, ["still here"]);
  // the step budget is not trappable
  failRun(runVbscriptMiddleware, "On Error Resume Next\nDo\nLoop", "E-4704");
});

test("vbscript: control flow (If/ElseIf/Else, single-line If, For/Step, Do, Select Case, Exit)", () => {
  const r = okRun(runVbscriptMiddleware, `Dim i, s, n
For i = 1 To 3
  If i = 1 Then
    s = s & "one,"
  ElseIf i = 2 Then
    s = s & "two,"
  Else
    s = s & "other,"
  End If
Next
For i = 10 To 1 Step -3: s = s & i & ",": Next
If s <> "" Then s = s & "Y" Else s = s & "N"
If s = "" Then s = s & "N" Else s = s & "Y"
Do While n < 5
  n = n + 1
  If n = 3 Then Exit Do
Loop
s = s & "|" & n
Do
  n = n + 10
Loop Until n > 40
s = s & "|" & n
For i = 1 To 100
  If i = 4 Then Exit For
Next
s = s & "|" & i
Select Case "HEAD"
  Case "GET", "HEAD"
    s = s & "|read"
  Case "POST"
    s = s & "|write"
  Case Else
    s = s & "|other"
End Select
Select Case 42
  Case 1
    s = s & "|one"
  Case Else
    s = s & "|else"
End Select
Response.Write s`);
  assert.deepEqual(r.trace, ["one,two,other,10,7,4,1,YY|3|43|4|read|else"]);
});

test("vbscript: case-insensitive keywords, comments, Rem and line continuation", () => {
  const r = okRun(runVbscriptMiddleware, `<%
OPTION EXPLICIT
dim MyVar ' trailing comment
REM a remark
myvar = "a" & _
        "b" & _
  "c"
IF MYVAR = "abc" THEN RESPONSE.WRITE "matched" : rem trailing remark
%>`);
  assert.deepEqual(r.trace, ["matched"]);
});

test("vbscript: Response effects (Write, Status, Redirect, End, AppendToLog)", () => {
  const w = okRun(runVbscriptMiddleware, `Response.Write "a"\nResponse.Write "b<br>c"\nResponse.AppendToLog "log line"\nResponse.Write "d"`);
  assert.deepEqual(w.trace, ["ab", "c", "log line", "d"]);
  const st = okRun(runVbscriptMiddleware, 'Response.Status = "403 Forbidden"\nResponse.AddHeader "X-After", "still runs"');
  assert.equal(st.rejected, "403 Forbidden");
  assert.equal(st.rejectionCode, "E-4710");
  assert.equal(hdr(st, "X-After"), "still runs");
  const ok = okRun(runVbscriptMiddleware, 'Response.Status = "404 Not Found"\nResponse.Status = "200 OK"\nResponse.Write Response.Status');
  assert.equal(ok.rejected, null);
  assert.deepEqual(ok.trace, ["200 OK"]);
  failRun(runVbscriptMiddleware, 'Response.Status = "teapot"', "E-4706");
  const red = okRun(runVbscriptMiddleware, 'Response.Redirect "/legacy/v0/items"\nResponse.AddHeader "X-Never", "x"');
  assert.equal(red.rewrittenPath, "/legacy/v0/items");
  assert.equal(hdr(red, "X-Never"), undefined);
  failRun(runVbscriptMiddleware, 'Response.Redirect "http://evil.example/"', "E-4709");
  const end = okRun(runVbscriptMiddleware, 'Response.Write "x"\nResponse.End\nResponse.Write "y"');
  assert.deepEqual(end.trace, ["x"]);
  const raise = okRun(runVbscriptMiddleware, 'Err.Raise 5\nResponse.Write "never"');
  assert.match(raise.rejected, /800a0005.*Invalid procedure call/);
  assert.deepEqual(raise.trace, []);
  okRun(runVbscriptMiddleware, "Response.Buffer = True");
});

test("vbscript: syntax errors report line numbers", () => {
  assert.equal(failRun(runVbscriptMiddleware, 'Dim x\nIf x = 1 Then\n  x = 2\n', "E-4702").message.includes("End If"), true);
  assert.equal(failRun(runVbscriptMiddleware, "Dim x\nx = (1 + ", "E-4702").line, 2);
  assert.equal(failRun(runVbscriptMiddleware, 'Dim x\n\nx = "unterminated', "E-4702").line, 3);
  assert.equal(failRun(runVbscriptMiddleware, "x = 1\nNext", "E-4702").line, 2);
  assert.equal(failRun(runVbscriptMiddleware, "Exit For", "E-4702").line, 1);
  failRun(runVbscriptMiddleware, "x = 1 2", "E-4702");
  failRun(runVbscriptMiddleware, "x = 1 @ 2", "E-4702");
  failRun(runVbscriptMiddleware, "Set x = Server.CreateObject(\"ADODB.Connection\")", "E-4708");
  failRun(runVbscriptMiddleware, "Dim a(10)", "E-4708");
  failRun(runVbscriptMiddleware, `x = ${"(".repeat(80)}1${")".repeat(80)}`, "E-4702");
});

// ============================================================================
// ABAP
// ============================================================================

test("abap: sample passes on default ctx", () => {
  const r = okRun(runAbapMiddleware, ABAP_SAMPLE);
  assert.equal(r.language, "abap");
  assert.equal(r.rejected, null);
  assert.equal(hdr(r, "X-ABAP-Client-Verb"), "MANDT-800/POST");
  assert.equal(hdr(r, "X-ABAP-BSP-Path"), "/sap/bc/bsp/v1/items");
  assert.deepEqual(r.trace, ["Body lacks SCHEMA-REV marker; tolerated until Q3/2000", "Payload bytes: 17"]);
  const opts = okRun(runAbapMiddleware, ABAP_SAMPLE, { ...CTX, verb: "OPTIONS", body: '{"SCHEMA-REV":2}' });
  assert.equal(hdr(opts, "X-ABAP-Client-Verb"), "MANDT-800/OPTI");
  assert.deepEqual(opts.trace, ["Payload bytes: 16"]);
});

test("abap: sample rejects curl", () => {
  const r = okRun(runAbapMiddleware, ABAP_SAMPLE, CURL);
  assert.equal(r.rejectionCode, "E-4720");
  assert.equal(r.rejected, "Command-line clients require SAP GUI 4.6C");
  assert.deepEqual(r.headers, []);
});

const abapOut = (src, ctx = CTX) => okRun(runAbapMiddleware, src, ctx).trace;

test("abap: DATA types, C LENGTH truncation/padding, I rounding, P DECIMALS", () => {
  assert.deepEqual(abapOut(`DATA: c3 TYPE c LENGTH 3, n TYPE i, s TYPE string.
c3 = 'ABCDEF'.
n = STRLEN( c3 ).
WRITE: / c3, n.
c3 = 'A'.
n = STRLEN( c3 ).
CONCATENATE '[' c3 ']' INTO s.
WRITE: / s, n.`), ["ABC 3", "[A] 1"]);
  assert.deepEqual(abapOut(`DATA: n TYPE i, p TYPE p DECIMALS 2, c TYPE c LENGTH 6, one TYPE c.
n = 7 / 2.
WRITE / n.
n = '2.5'.
WRITE / n.
n = -5.
WRITE / n.
p = 10 / 3.
WRITE / p.
c = 42.
WRITE / c.
one = 'XYZ'.
WRITE / one.`), ["4", "3", "5-", "3.33", "   42", "X"]);
  assert.deepEqual(abapOut(`DATA: c TYPE c LENGTH 3, s TYPE string.
c = 123456.
s = c.
WRITE / s.`), ["*56"]);
  assert.deepEqual(abapOut(`DATA: n TYPE i VALUE 5, s TYPE string VALUE \`hi\`, c TYPE c LENGTH 2 VALUE 'xyz', z TYPE i VALUE IS INITIAL.
WRITE: / n, s, c, z.`), ["5 hi xy 0"]);
  failRun(runAbapMiddleware, "DATA n TYPE i.\nn = 'abc'.", "E-4706");
  failRun(runAbapMiddleware, "DATA n TYPE i.\nn = 2147483647 + 1.", "E-4706");
  failRun(runAbapMiddleware, "DATA n TYPE i.\nn = 1 / 0.", "E-4706");
  assert.deepEqual(abapOut("DATA n TYPE i VALUE 9.\nn = 0 / 0.\nWRITE n."), ["0"]);
  assert.deepEqual(abapOut("DATA n TYPE i.\nn = 7 DIV 2.\nWRITE n.\nn = -7 MOD 3.\nWRITE n.\nn = 2 ** 10.\nWRITE n.\nn = ( 1 + 2 ) * - 3.\nWRITE n."), ["3 2 1024 9-"]);
  failRun(runAbapMiddleware, "DATA d TYPE f.", "E-4708");
  failRun(runAbapMiddleware, "DATA d TYPE zzz.", "E-4702");
  failRun(runAbapMiddleware, "DATA d TYPE string.\nDATA d TYPE i.", "E-4702");
});

test("abap: MOVE, assignment, CLEAR, CONCATENATE, CONDENSE, TRANSLATE, REPLACE and sy-subrc", () => {
  assert.deepEqual(abapOut(`DATA: a TYPE string, b TYPE string, c4 TYPE c LENGTH 4.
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
WRITE: / '[', a, ']'.`), ["hello world", "abcd 4", "abcd 0", "[too many blanks]", "nogaps", "NOGAPS", "nogaps", "a::b::c 0", "a-b::c", "a-b+c", "4", "[  ]"]);
  failRun(runAbapMiddleware, "DATA a TYPE string.\nREPLACE ALL OCCURRENCES OF '' IN a WITH 'x'.", "E-4706");
  failRun(runAbapMiddleware, "DATA n TYPE i.\nTRANSLATE n TO UPPER CASE.", "E-4702");
  failRun(runAbapMiddleware, "sy-datum = '20000101'.", "E-4702");
});

test("abap: IF/ELSEIF/ELSE, CASE/WHEN, DO n TIMES, EXIT, CHECK", () => {
  assert.deepEqual(abapOut(`DATA: n TYPE i, s TYPE string.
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
WRITE / 'unreachable'.`), ["onetwomanymany", "write", "others", "5", "xxxx 0"]);
  assert.deepEqual(abapOut("WRITE / 'a'.\nEXIT.\nWRITE / 'b'."), ["a"]);
});

test("abap: comparison operators incl. CO CN CA NA CS NS CP NP and IS INITIAL", () => {
  const check = (cond) => {
    const t = abapOut(`DATA: c10 TYPE c LENGTH 10, s TYPE string, n TYPE i.\nc10 = 'AB'.\nIF ${cond}.\n  WRITE 'T'.\nELSE.\n  WRITE 'F'.\nENDIF.`);
    return t[0];
  };
  const cases = [
    ["1 EQ 1", "T"], ["1 NE 1", "F"], ["1 LT 2", "T"], ["2 GT 1", "T"], ["2 LE 2", "T"], ["1 GE 2", "F"],
    ["1 = 1", "T"], ["1 <> 1", "F"], ["1 < 2", "T"], ["1 > 2", "F"], ["2 <= 1", "F"], ["2 >= 2", "T"],
    ["'10' > 9", "T"], ["c10 = 'AB'", "T"], ["c10 = `AB`", "T"],
    ["'ABBA' CO 'AB'", "T"], ["'ABC' CO 'AB'", "F"], ["c10 CO 'AB'", "F"], ["'ABC' CN 'AB'", "T"],
    ["'xyz' CA 'az'", "T"], ["'xyz' NA 'ab'", "T"], ["'xyz' CA 'ab'", "F"],
    ["'Hello World' CS 'WORLD'", "T"], ["'Hello' NS 'bye'", "T"], ["'Hello' CS 'bye'", "F"],
    ["'Mozilla/4.0 (compatible)' CP 'mozilla/+.0*'", "T"], ["'abc' CP 'a*c'", "T"], ["'abc' CP 'a+'", "F"],
    ["'abc' CP '*'", "T"], ["'a*c' CP 'a#*c'", "T"], ["'abc' CP 'a#*c'", "F"], ["'abc' NP 'x*'", "T"],
    ["'' CP '*'", "T"], ["'ab' CP '++'", "T"], ["'ab' CP '+++'", "F"],
    ["s IS INITIAL", "T"], ["n IS NOT INITIAL", "F"], ["c10 IS INITIAL", "F"],
    ["NOT 1 = 2", "T"], ["1 = 1 AND 2 = 3", "F"], ["1 = 2 OR 2 = 2", "T"], ["( 1 = 2 OR 2 = 2 ) AND NOT ( 3 = 4 )", "T"],
    ["( 1 + 1 ) = 2", "T"],
  ];
  for (const [cond, want] of cases) assert.equal(check(cond), want, cond);
  assert.deepEqual(abapOut("IF 'Hello World' CS 'world'.\n  WRITE sy-fdpos.\nENDIF."), ["6"]);
});

test("abap: CP wildcard matching does not blow up on pathological patterns", () => {
  const subject = "a".repeat(3000);
  const pattern = "*a".repeat(30) + "b";
  const t0 = Date.now();
  const r = runAbapMiddleware(`IF '${subject}' CP '${pattern}'.\n  WRITE 'T'.\nELSE.\n  WRITE 'F'.\nENDIF.`, CTX);
  assert.ok(Date.now() - t0 < 1500);
  assert.ok(r.ok ? r.trace[0] === "F" : r.code === "E-4704", JSON.stringify(r).slice(0, 200));
});

test("abap: comments, chained statements and case-insensitive keywords", () => {
  assert.deepEqual(abapOut(`* full-line comment
report zcase.
data: a type string, " end-of-line comment
      b type i.
a = 'x'. b = 2. " two statements on a line
Write: / a, b, / 'second line'.
   * indented full-line comment
WRITE 'appended'.`), ["x 2", "second line appended"]);
});

test("abap: request structure and path rewrite", () => {
  const r = okRun(runAbapMiddleware, `WRITE: / request-method, / request-path, / request-agent, / request-body.
request-path = '/sap/bc/gui/sap/its/webgui'.`);
  assert.deepEqual(r.trace, ["POST", "/api/v1/items", CTX.ua, CTX.body]);
  assert.equal(r.rewrittenPath, "/sap/bc/gui/sap/its/webgui");
  failRun(runAbapMiddleware, "request-path = 'not a path'.", "E-4709");
  assert.deepEqual(abapOut("WRITE: / sy-datum, sy-uzeit, sy-mandt."), ["19991231 235959 800"]);
});

test("abap: effects (set_header_field both forms, WRITE, MESSAGE, RAISE EXCEPTION)", () => {
  const h = okRun(runAbapMiddleware, `DATA v TYPE string VALUE \`val\`.
CALL METHOD response->set_header_field
  EXPORTING
    name  = 'X-Old-Style'
    value = v.
response->set_header_field( name = 'X-New-Style' value = 'functional' ).
CALL METHOD response->set_header_field( value = v name = 'X-Mixed' ).`);
  assert.deepEqual(h.headers, [["X-Old-Style", "val"], ["X-New-Style", "functional"], ["X-Mixed", "val"]]);
  failRun(runAbapMiddleware, "CALL METHOD response->delete_everything EXPORTING name = 'X'.", "E-4707");
  failRun(runAbapMiddleware, "response->set_header_field( name = 'X-A' ).", "E-4702");
  failRun(runAbapMiddleware, "response->set_header_field( name = 'X-A' value = 'b' colour = 'c' ).", "E-4702");
  const m = okRun(runAbapMiddleware, `WRITE / 'before'.
MESSAGE 'informational' TYPE 'I'.
MESSAGE 'status' TYPE 'S'.
MESSAGE 'warning' TYPE 'W'.
MESSAGE 'Transport not released' TYPE 'E'.
WRITE / 'unreachable'.`);
  assert.deepEqual(m.trace, ["before", "I: informational", "S: status", "W: warning"]);
  assert.equal(m.rejected, "Transport not released");
  assert.equal(m.rejectionCode, "E-4720");
  const x = okRun(runAbapMiddleware, "RAISE EXCEPTION TYPE cx_mystifier_reject.\nWRITE / 'unreachable'.");
  assert.match(x.rejected, /^CX_MYSTIFIER_REJECT: An exception with the type CX_MYSTIFIER_REJECT occurred/);
  assert.equal(x.rejectionCode, "E-4720");
  failRun(runAbapMiddleware, "RAISE EXCEPTION TYPE lcl_whatever.", "E-4707");
  failRun(runAbapMiddleware, "MESSAGE 'x' TYPE 'Q'.", "E-4706");
});

test("abap: compile errors (undeclared, period, comma, nesting, unknown statements) report lines", () => {
  const u = failRun(runAbapMiddleware, "DATA a TYPE string.\na = lv_missing.", "E-4703");
  assert.equal(u.line, 2);
  assert.match(u.message, /LV_MISSING/);
  const p = failRun(runAbapMiddleware, "DATA a TYPE string.\na = 'x'", "E-4702");
  assert.equal(p.line, 2);
  assert.match(p.message, /period/);
  assert.match(failRun(runAbapMiddleware, "DATA a TYPE string, b TYPE i.", "E-4702").message, /colon/);
  assert.equal(failRun(runAbapMiddleware, "IF 1 = 1.\n  WRITE 'x'.\n", "E-4702").line, 2);
  assert.equal(failRun(runAbapMiddleware, "WRITE 'a'.\nENDIF.", "E-4702").line, 2);
  failRun(runAbapMiddleware, "DATA a TYPE string.\nREPORT zlate.", "E-4702");
  failRun(runAbapMiddleware, "SELECT * FROM mara.", "E-4708");
  failRun(runAbapMiddleware, "DATA s TYPE string.\ns = |template|.", "E-4708");
  failRun(runAbapMiddleware, "DATA n TYPE i.\nn = to_upper( 'x' ).", "E-4707");
  assert.equal(failRun(runAbapMiddleware, "WRITE 'a'.\nWRITE 'unterminated.", "E-4702").line, 2);
  failRun(runAbapMiddleware, "DATA s TYPE string.\nIF s FOO 'x'.\nENDIF.", "E-4702");
});

// ============================================================================
// CFML
// ============================================================================

test("cfml: sample passes on default ctx", () => {
  const r = okRun(runCfmlMiddleware, CFML_SAMPLE);
  assert.equal(r.language, "cfml");
  assert.equal(r.rejected, null);
  assert.equal(hdr(r, "X-CF-Reversed-Verb"), "TSOP");
  assert.equal(hdr(r, "X-CF-Timestamp"), "12/31/99 23:59:59");
  assert.equal(hdr(r, "X-CF-Hops"), "6");
  assert.deepEqual(r.trace, [
    "Body lacks SCHEMA-REV; Y2K remediation deferred to 19100",
    "Policy #1999 evaluated for POST /api/v1/items on 12/31/99 23:59:59",
  ]);
  const withRev = okRun(runCfmlMiddleware, CFML_SAMPLE, { ...CTX, body: "SCHEMA-REV:2:3" });
  assert.equal(hdr(withRev, "X-CF-Complexity"), "enterprise");
});

test("cfml: sample rejects curl", () => {
  const r = okRun(runCfmlMiddleware, CFML_SAMPLE, CURL);
  assert.equal(r.rejectionCode, "E-4730");
  assert.equal(r.rejected, "Command-line clients must be routed through the Allaire Spectra portal");
  assert.deepEqual(r.headers, []);
});

const cfEval = (expr, ctx = CTX) => {
  const r = okRun(runCfmlMiddleware, `<cfoutput>[#${expr}#]</cfoutput>`, ctx);
  return r.trace[0].slice(1, -1);
};

test("cfml: functions", () => {
  const cases = [
    ['Len("abc")', "3"],
    ['Left("abcdef", 2)', "ab"],
    ['Right("abcdef", 2)', "ef"],
    ['Mid("abcdef", 2, 3)', "bcd"],
    ['UCase("abc")', "ABC"],
    ['LCase("ABC")', "abc"],
    ['"<" & Trim("  a  ") & ">"', "<a>"],
    ['Find("l", "hello")', "3"],
    ['Find("L", "hello")', "0"],
    ['Find("l", "hello", 4)', "4"],
    ['FindNoCase("L", "hello")', "3"],
    ['Replace("a.b.c", ".", "-")', "a-b.c"],
    ['Replace("a.b.c", ".", "-", "ALL")', "a-b-c"],
    ['Replace("a.b.c", ".", "-", "one")', "a-b.c"],
    ['Reverse("abc")', "cba"],
    ['ListLen("a,b,,c")', "3"],
    ['ListLen("a:b;c", ":;")', "3"],
    ['ListGetAt("a,b,,c", 3)', "c"],
    ['ListGetAt("a|b", 2, "|")', "b"],
    ["Now()", "{ts '1999-12-31 23:59:59'}"],
    ['DateFormat(Now(), "mm/dd/yy")', "12/31/99"],
    ['DateFormat(Now(), "yyyy-mm-dd")', "1999-12-31"],
    ['DateFormat(Now(), "dddd, mmmm d, yyyy")', "Friday, December 31, 1999"],
    ["DateFormat(Now())", "31-Dec-99"],
    ['DateFormat("1/1/00", "mm/dd/yyyy")', "01/01/2000"],
    ["TimeFormat(Now())", "11:59 PM"],
    ['TimeFormat(Now(), "HH:mm:ss")', "23:59:59"],
    ['IsNumeric("12.5")', "YES"],
    ['IsNumeric("abc")', "NO"],
    ['IsDefined("CGI.PATH_INFO")', "YES"],
    ['IsDefined("nope")', "NO"],
  ];
  for (const [expr, want] of cases) assert.equal(cfEval(expr), want, expr);
  failRun(runCfmlMiddleware, '<cfset x = Left("abc", 0)>', "E-4706");
  failRun(runCfmlMiddleware, '<cfset x = ListGetAt("a,b", 3)>', "E-4706");
  failRun(runCfmlMiddleware, '<cfset x = DateFormat("not a date")>', "E-4706");
  failRun(runCfmlMiddleware, '<cfset x = Replace("a", "a", "b", "SOME")>', "E-4706");
  failRun(runCfmlMiddleware, '<cfset x = Evaluate("1+1")>', "E-4707");
  failRun(runCfmlMiddleware, '<cfset x = Len("a", "b")>', "E-4702");
});

test("cfml: operators", () => {
  const cases = [
    ["1 EQ 1", "YES"],
    ['"abc" EQ "ABC"', "YES"],
    ["1 NEQ 1", "NO"],
    ['"a" IS "A"', "YES"],
    ['"a" IS NOT "b"', "YES"],
    ["2 GT 1", "YES"],
    ["2 LT 1", "NO"],
    ["2 GTE 2", "YES"],
    ["2 LTE 1", "NO"],
    ["2 GE 3", "NO"],
    ["2 LE 3", "YES"],
    ["3 GREATER THAN 2", "YES"],
    ["3 LESS THAN OR EQUAL TO 3", "YES"],
    ["3 NOT EQUAL 3", "NO"],
    ['"10" GT "9"', "YES"],
    ['"Mozilla" CONTAINS "zill"', "YES"],
    ['"Mozilla" CONTAINS "ZILL"', "YES"],
    ['"Mozilla" DOES NOT CONTAIN "curl"', "YES"],
    ["1 EQ 1 AND 2 EQ 3", "NO"],
    ["1 EQ 2 OR 2 EQ 2", "YES"],
    ["NOT 1 EQ 2", "YES"],
    ["true XOR false", "YES"],
    ['"a" & "b" & 1', "ab1"],
    ["1 + 2 * 3", "7"],
    ["(1 + 2) * 3", "9"],
    ["7 MOD 3", "1"],
    ["7 \\ 2", "3"],
    ["2 ^ 10", "1024"],
    ["10 / 4", "2.5"],
    ["-3 + 1", "-2"],
    ['"5" + 1', "6"],
    ["IsDefined(\"nope\") AND nope GT 1", "NO"],
  ];
  for (const [expr, want] of cases) assert.equal(cfEval(expr), want, expr);
  failRun(runCfmlMiddleware, '<cfset x = "a" + 1>', "E-4706");
  failRun(runCfmlMiddleware, "<cfset x = 1 / 0>", "E-4706");
});

test("cfml: scopes are case-insensitive; CGI unknowns are empty; FORM.body", () => {
  const r = okRun(runCfmlMiddleware, `<cfoutput>#cgi.request_method#|#CGI.Path_Info#|#Cgi.HTTP_USER_AGENT#|#CGI.CONTENT_LENGTH#|[#CGI.NO_SUCH#]|#form.BODY#</cfoutput>`);
  assert.deepEqual(r.trace, [`POST|/api/v1/items|${CTX.ua}|17|[]|${CTX.body}`]);
  const v = okRun(runCfmlMiddleware, `<cfset Foo = "bar"><cfset variables.baz = FOO & "!"><cfoutput>#foo# #VARIABLES.BAZ#</cfoutput>`);
  assert.deepEqual(v.trace, ["bar bar!"]);
  const u = failRun(runCfmlMiddleware, "<cfset a = 1>\n<cfset b = missing + 1>", "E-4703");
  assert.equal(u.line, 2);
  assert.match(u.message, /Variable MISSING is undefined/);
  failRun(runCfmlMiddleware, "<cfoutput>#FORM.nofield#</cfoutput>", "E-4703");
  failRun(runCfmlMiddleware, '<cfset CGI.PATH_INFO = "/x">', "E-4702");
  failRun(runCfmlMiddleware, '<cfset session.user = "x">', "E-4708");
});

test("cfml: cfoutput interpolation, ## escape, string interpolation and nested cfif", () => {
  const r = okRun(runCfmlMiddleware, `<cfset n = 5>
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
</cfif>`);
  assert.deepEqual(r.trace, ["Ticket #42: item #5 costs $10.00", "Plain text with #n# outside cfoutput", "exactly five"]);
  const un = failRun(runCfmlMiddleware, "<cfset a = 1>\n\n<cfoutput>Price #a</cfoutput>", "E-4702");
  assert.equal(un.line, 3);
});

test("cfml: cfloop (index/from/to/step, condition, cfbreak)", () => {
  const r = okRun(runCfmlMiddleware, `<cfset s = "">
<cfloop from="1" to="10" index="i" step="3"><cfset s = s & i & ","></cfloop>
<cfloop from="3" to="1" index="j" step="-1"><cfset s = s & j></cfloop>
<cfset k = 0>
<cfloop condition="k LT 100">
  <cfset k = k + 1>
  <cfif k EQ 4><cfbreak></cfif>
</cfloop>
<cfset n = 2>
<cfloop from="1" to="#n#" index="x"><cfset s = s & "#x#"></cfloop>
<cfoutput>#s#|#k#</cfoutput>`);
  assert.deepEqual(r.trace, ["1,4,7,10,32112|4"]);
  failRun(runCfmlMiddleware, `<cfloop list="a,b" index="x"></cfloop>`, "E-4708");
  failRun(runCfmlMiddleware, `<cfbreak>`, "E-4702");
});

test("cfml: effects (cfheader, cflocation, cfthrow, cfabort, cflog, statuscode)", () => {
  const h = okRun(runCfmlMiddleware, `<cfset v = "hello"><cfheader name="X-CF-Test" value="#UCase(v)#-#Len(v)#"><cfheader name = 'X-Single' value = 'q' />`);
  assert.deepEqual(h.headers, [["X-CF-Test", "HELLO-5"], ["X-Single", "q"]]);
  const loc = okRun(runCfmlMiddleware, `<cflocation url="/cf/#LCase(CGI.REQUEST_METHOD)#" addtoken="no"><cfheader name="X-Never" value="x">`);
  assert.equal(loc.rewrittenPath, "/cf/post");
  assert.deepEqual(loc.headers, []);
  failRun(runCfmlMiddleware, `<cflocation url="https://example.com/">`, "E-4709");
  const th = okRun(runCfmlMiddleware, `<cflog text="first"><cfthrow message="Denied by #CGI.REQUEST_METHOD# policy" detail="see memo"><cflog text="never">`);
  assert.equal(th.rejected, "Denied by POST policy");
  assert.equal(th.rejectionCode, "E-4730");
  assert.deepEqual(th.trace, ["first", "cfthrow detail: see memo"]);
  const ab = okRun(runCfmlMiddleware, `<cfabort showerror="Abort, Retry, Fail?"><cflog text="never">`);
  assert.equal(ab.rejected, "Abort, Retry, Fail?");
  const quiet = okRun(runCfmlMiddleware, `<cflog text="a"><cfabort><cflog text="b">`);
  assert.equal(quiet.rejected, null);
  assert.deepEqual(quiet.trace, ["a"]);
  const st = okRun(runCfmlMiddleware, `<cfheader statuscode="451" statustext="Unavailable For Legal Reasons"><cflog text="continues">`);
  assert.equal(st.rejected, "451 Unavailable For Legal Reasons");
  assert.deepEqual(st.trace, ["continues"]);
  assert.equal(okRun(runCfmlMiddleware, `<cfheader statuscode="200">`).rejected, null);
  failRun(runCfmlMiddleware, `<cfheader name="X-A">`, "E-4702");
  failRun(runCfmlMiddleware, `<cflog>`, "E-4702");
});

test("cfml: comments (nested), case-insensitive tags, syntax errors with lines", () => {
  const r = okRun(runCfmlMiddleware, `<!--- outer <!--- inner ---> still comment <cfthrow message="no"> --->
<CFSET X = 1><CFIF x eq 1><CFLOG TEXT="upper"></CFIF>`);
  assert.deepEqual(r.trace, ["upper"]);
  assert.equal(failRun(runCfmlMiddleware, "<cfset a = 1>\n<cfif a EQ 1>\n<cflog text='x'>", "E-4702").line, 2);
  assert.equal(failRun(runCfmlMiddleware, "<cfset a = 1>\n</cfloop>", "E-4702").line, 2);
  const eq = failRun(runCfmlMiddleware, "\n\n<cfif 1 = 1></cfif>", "E-4702");
  assert.equal(eq.line, 3);
  assert.match(eq.message, /use EQ/);
  failRun(runCfmlMiddleware, "<cfif 2 < 1></cfif>", "E-4702");
  failRun(runCfmlMiddleware, "<cfelse>", "E-4702");
  failRun(runCfmlMiddleware, "<!--- never closed", "E-4702");
  failRun(runCfmlMiddleware, '<cfset x = "unterminated>', "E-4702");
  failRun(runCfmlMiddleware, "<cfoutput><cfoutput>x</cfoutput></cfoutput>", "E-4702");
  failRun(runCfmlMiddleware, '<cfquery datasource="prod">DROP TABLE users</cfquery>', "E-4708");
  failRun(runCfmlMiddleware, `<cfset x = ${"(".repeat(80)}1${")".repeat(80)}>`, "E-4702");
});

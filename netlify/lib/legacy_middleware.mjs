// ============================================================================
// Obsolete-Language Request Middleware (E-4701..E-4799)
// ============================================================================
// Request middleware for API MYSTIFIER must be written in an obsolete language.
// Three hand-written, sandboxed interpreters are provided:
//
//   * VBScript (Classic ASP 3.0 / IIS 5.0)      runVbscriptMiddleware
//   * ABAP (SAP R/3 4.6C)                       runAbapMiddleware
//   * ColdFusion Markup Language (Allaire 4.5)  runCfmlMiddleware
//
// Safety contract (shared by all three):
//   - no JavaScript eval / Function, no user-supplied regular expressions
//     (wildcards such as ABAP CP are matched by a linear two-pointer matcher),
//   - variables live in Map objects, so "__proto__" / "constructor" are plain names,
//   - script <= 8 KiB and <= 200 lines, <= 10,000 evaluation steps (every
//     statement, loop iteration and expression node costs one step),
//   - string values are capped at 4 KiB, expression/block nesting at 64,
//   - header names must match /^X-[A-Za-z0-9-]{1,60}$/, values are reduced to
//     <= 256 printable ASCII characters, at most 16 headers,
//   - script problems never throw: every entry point returns a result object.
//
// Result (success; rejection is a successful evaluation that says "no"):
//   { ok: true, language, headers: [[name, value]...], trace: [string...],
//     rejected: null | string, rejectionCode: null | "E-47x0",
//     rewrittenPath: null | string, steps }
// Result (failure):
//   { ok: false, language, code: "E-47xx", message, line: number | null, trace, steps }

export const LEGACY_LIMITS = Object.freeze({
  scriptBytes: 8192,
  lines: 200,
  steps: 10000,
  value: 4096,
  headers: 16,
  headerValue: 256,
  rewritePath: 256,
  rejection: 512,
  traceEntries: 200,
  traceChars: 65536,
  nesting: 64,
});
const L = LEGACY_LIMITS;

export const LEGACY_ERROR_CODES = Object.freeze({
  "E-4701": "Middleware script exceeds the mainframe allocation (8 KiB / 200 lines)",
  "E-4702": "Middleware script failed compilation (syntax error)",
  "E-4703": "Variable used without declaration (Option Explicit / DATA) or undefined",
  "E-4704": "Evaluation step budget exhausted (10,000 steps)",
  "E-4705": "Response header refused (name must match X-[A-Za-z0-9-]{1,60}; at most 16 headers)",
  "E-4706": "Runtime error (type mismatch, overflow, division by zero, invalid argument)",
  "E-4707": "Unknown function, object, member, method or class",
  "E-4708": "Statement, type or tag not approved for the supported language subset",
  "E-4709": "Path rewrite refused (must start with '/', printable ASCII without spaces, <= 256 chars)",
  "E-4710": "Request rejected by VBScript middleware (Err.Raise / Response.Status >= 400)",
  "E-4720": "Request rejected by ABAP middleware (MESSAGE TYPE E/A/X / RAISE EXCEPTION)",
  "E-4730": "Request rejected by CFML middleware (cfthrow / cfabort showerror / cfheader statuscode >= 400)",
  "E-4799": "Internal interpreter fault",
});

const HEADER_NAME_RE = /^X-[A-Za-z0-9-]{1,60}$/;
const REWRITE_RE = /^\/[\x21-\x7E]{0,255}$/;
const NUMERIC_RE = /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/;

class LegacyError {
  constructor(code, message, line, vb) {
    this.code = code;
    this.message = message;
    this.line = line ?? null;
    this.vb = vb || null;
  }
}

// ---- shared helpers ---------------------------------------------------------
const capStr = (s) => (s.length > L.value ? s.slice(0, L.value) : s);

function printable(s, max) {
  let out = "";
  for (let i = 0; i < s.length && out.length < max; i++) {
    const c = s.charCodeAt(i);
    out += c === 9 || c === 10 || c === 13 ? " " : c >= 0x20 && c <= 0x7e ? s[i] : "?";
  }
  return out;
}
const clip = (s) => printable(String(s), 60);

function rtrimSpaces(s) {
  let e = s.length;
  while (e > 0 && s.charCodeAt(e - 1) === 32) e--;
  return e === s.length ? s : s.slice(0, e);
}
function trimSpaces(s) {
  let b = 0;
  while (b < s.length && s.charCodeAt(b) === 32) b++;
  return rtrimSpaces(b ? s.slice(b) : s);
}

// Literal (never regex) search-and-replace. max < 0 replaces all occurrences.
function literalReplace(s, find, rep, max, ci) {
  if (!find) return { s, n: 0 };
  let hay = s;
  let f = find;
  if (ci) {
    const hl = s.toLowerCase();
    const fl = find.toLowerCase();
    if (hl.length === s.length && fl.length === find.length) {
      hay = hl;
      f = fl;
    }
  }
  let out = "";
  let i = 0;
  let n = 0;
  while (max < 0 || n < max) {
    const j = hay.indexOf(f, i);
    if (j < 0) break;
    out += s.slice(i, j) + rep;
    i = j + f.length;
    n++;
    if (out.length > L.value) break;
  }
  return { s: capStr(out + s.slice(i)), n };
}

const isNumStr = (s) => NUMERIC_RE.test(s.trim());

class Cursor {
  constructor(toks, line, syn) {
    this.T = toks;
    this.i = 0;
    this.line = line;
    this.syn = syn;
  }
  peek(o = 0) {
    return this.T[this.i + o] || { t: "end", v: "end of statement", k: "", line: this.line };
  }
  next() {
    const t = this.peek();
    this.i++;
    return t;
  }
  isKw(k, o = 0) {
    const t = this.peek(o);
    return t.t === "id" && t.k === k;
  }
  isOp(v, o = 0) {
    const t = this.peek(o);
    return t.t === "op" && t.v === v;
  }
  atEnd() {
    return this.i >= this.T.length;
  }
  expectKw(k) {
    if (!this.isKw(k)) throw this.syn(`"${k.toUpperCase()}" expected, not "${clip(this.peek().v)}".`, this.peek().line);
    return this.next();
  }
  expectOp(v) {
    if (!this.isOp(v)) throw this.syn(`"${v}" expected, not "${clip(this.peek().v)}".`, this.peek().line);
    return this.next();
  }
  end() {
    if (!this.atEnd()) throw this.syn(`"${clip(this.peek().v)}" is unexpected here.`, this.peek().line);
  }
}

function makeNester(syn) {
  let depth = 0;
  return (f, line) => {
    if (++depth > L.nesting) {
      depth = 0;
      throw syn(`Nesting deeper than ${L.nesting} levels exceeds the stack segment.`, line);
    }
    try {
      return f();
    } finally {
      if (depth > 0) depth--;
    }
  };
}

function createRuntime(language, ctx) {
  const c = ctx && typeof ctx === "object" ? ctx : {};
  const field = (v, d) => capStr(v === undefined || v === null ? d : String(v));
  const rt = {
    language,
    req: { verb: field(c.verb, "POST"), path: field(c.path, "/api/v1/items"), ua: field(c.ua, ""), body: field(c.body, "") },
    steps: 0,
    line: null,
    headers: [],
    trace: [],
    rejected: null,
    rejectionCode: null,
    rewrittenPath: null,
  };
  let traceChars = 0;
  let truncated = false;
  let outBuf = "";
  const pushTrace = (text) => {
    if (truncated) return;
    const s = capStr(String(text));
    if (rt.trace.length >= L.traceEntries || traceChars + s.length > L.traceChars) {
      truncated = true;
      rt.trace.push("... trace truncated by the Records Retention Committee");
      return;
    }
    traceChars += s.length;
    rt.trace.push(s);
  };
  rt.flush = () => {
    if (!outBuf) return;
    const b = outBuf;
    outBuf = "";
    for (const ln of b.split(/\r?\n|<br\s*\/?>/i)) {
      const t = ln.trim();
      if (t) pushTrace(t);
    }
  };
  rt.out = (text) => {
    outBuf += text;
    if (outBuf.length > L.value) rt.flush();
  };
  rt.log = (text) => {
    rt.flush();
    pushTrace(String(text));
  };
  rt.tick = () => {
    if (++rt.steps > L.steps) {
      throw new LegacyError("E-4704", `Evaluation step budget of ${L.steps} steps exhausted; the overnight batch window has closed.`, rt.line);
    }
  };
  rt.addHeader = (name, value) => {
    const n = String(name);
    if (!HEADER_NAME_RE.test(n)) {
      throw new LegacyError("E-4705", `Header name '${clip(n)}' refused: it must match X-[A-Za-z0-9-]{1,60}.`, rt.line);
    }
    if (rt.headers.length >= L.headers) throw new LegacyError("E-4705", `At most ${L.headers} headers per request.`, rt.line);
    rt.headers.push([n, printable(String(value), L.headerValue)]);
  };
  rt.rewrite = (path) => {
    const p = String(path);
    if (!REWRITE_RE.test(p)) {
      throw new LegacyError("E-4709", `Rewrite target '${clip(p)}' refused: it must be a site-relative path such as /api/v1/items.`, rt.line);
    }
    rt.rewrittenPath = p;
  };
  rt.reject = (message, code) => {
    rt.rejected = printable(String(message), L.rejection) || "Rejected";
    rt.rejectionCode = code;
  };
  return rt;
}

function execute(language, script, ctx, run) {
  const rt = createRuntime(language, ctx);
  try {
    const src = (typeof script === "string" ? script : "").replace(/\r\n?/g, "\n");
    const bytes = src.length > L.scriptBytes ? src.length : new TextEncoder().encode(src).length;
    if (bytes > L.scriptBytes) {
      throw new LegacyError("E-4701", `Script is ${bytes} bytes; the mainframe partition holds ${L.scriptBytes}.`, null);
    }
    const lines = src.split("\n").length;
    if (lines > L.lines) throw new LegacyError("E-4701", `Script has ${lines} lines; the punch-card tray holds ${L.lines}.`, L.lines + 1);
    run(src, rt);
    rt.flush();
    return {
      ok: true,
      language,
      headers: rt.headers,
      trace: rt.trace,
      rejected: rt.rejected,
      rejectionCode: rt.rejectionCode,
      rewrittenPath: rt.rewrittenPath,
      steps: rt.steps,
    };
  } catch (e) {
    try {
      rt.flush();
    } catch {
      /* ignore */
    }
    let err = e;
    if (!(e instanceof LegacyError)) {
      err = e instanceof RangeError
        ? new LegacyError("E-4704", "Interpreter stack exhausted.", rt.line)
        : new LegacyError("E-4799", `Internal interpreter fault: ${clip((e && e.message) || e)}`, rt.line);
    }
    return { ok: false, language, code: err.code, message: err.message, line: err.line, trace: rt.trace, steps: rt.steps };
  }
}

// ============================================================================
// 1. VBScript (Classic ASP 3.0)
// ============================================================================

export const VBSCRIPT_SAMPLE = `' global.asa-approved request policy (IIS 5.0, ASP 3.0, CR-1999-042)
Option Explicit
Dim verb, ua, body, i, rev
verb = UCase(Request.ServerVariables("REQUEST_METHOD"))
ua = LCase(Request.ServerVariables("HTTP_USER_AGENT"))
body = Request.Form
If Left(ua, 5) = "curl/" Then
  Err.Raise vbObjectError + 1999, "Middleware.asp", "Command-line clients require Form 27-B/6"
End If
For i = Len(verb) To 1 Step -1
  rev = rev & Mid(verb, i, 1)
Next
Response.AddHeader "X-VBScript-Reversed-Verb", rev
Select Case verb
  Case "GET", "HEAD"
    Response.AddHeader "X-ASP-Cache", "pray"
  Case Else
    Response.AddHeader "X-ASP-Session", "ASPSESSIONID" & CStr(Len(body) * 1999)
End Select
On Error Resume Next ' the checksum overflows a 16-bit Integer; this is fine
Response.AddHeader "X-ASP-Checksum", CStr(CInt(Len(body) * 1999))
If Err.Number <> 0 Then Response.AddHeader "X-ASP-Swallowed-Error", Err.Description
On Error GoTo 0
Response.AddHeader "X-ASP-Generated", CStr(Now)
Response.Write "Policy evaluated for " & verb & " " & Request.ServerVariables("PATH_INFO")`;

const EMPTY = Symbol("Empty");
const VB_RESERVED = new Set(
  ("and or not xor eqv imp mod is if then else elseif end for to step next each in do loop while until wend " +
    "select case dim redim const option on resume goto call set exit sub function class with true false empty " +
    "null nothing rem new").split(" "),
);
const VB_CONSTS = new Map([
  ["true", true],
  ["false", false],
  ["empty", EMPTY],
  ["vbcrlf", "\r\n"],
  ["vbcr", "\r"],
  ["vblf", "\n"],
  ["vbtab", "\t"],
  ["vbnullstring", ""],
  ["vbobjecterror", -2147221504],
  ["vbbinarycompare", 0],
  ["vbtextcompare", 1],
]);
const VB_ERR = new Map([
  [5, "Invalid procedure call or argument"],
  [6, "Overflow"],
  [11, "Division by zero"],
  [13, "Type mismatch"],
  [424, "Object required"],
  [438, "Object doesn't support this property or method"],
  [450, "Wrong number of arguments or invalid property assignment"],
  [500, "Variable is undefined"],
]);
const VB_TRAPPABLE = new Set(["E-4703", "E-4705", "E-4706", "E-4707", "E-4709", "E-4710"]);
const VB_NOW = "12/31/1999 11:59:59 PM";

const vbHex = (n) => ((n >= 0 && n < 65536 ? 0x800a0000 + n : n) >>> 0).toString(16).padStart(8, "0");
const vbSyn = (msg, line) => new LegacyError("E-4702", `Microsoft VBScript compilation error: ${msg}`, line);

function vbErr(num, detail, line, code) {
  const desc = VB_ERR.get(num) || "Unknown runtime error";
  const full = detail !== undefined ? `${desc}: '${clip(detail)}'` : desc;
  const c = code || (num === 500 ? "E-4703" : num === 438 || num === 424 ? "E-4707" : "E-4706");
  return new LegacyError(c, `Microsoft VBScript runtime error '${vbHex(num)}': ${full}`, line, {
    number: num,
    description: full,
    source: "Microsoft VBScript runtime error",
  });
}

function vbTokenize(src) {
  const lines = src.split("\n");
  const toks = [];
  const numRe = /\d+(?:\.\d*)?(?:[eE][+-]?\d+)?|\.\d+(?:[eE][+-]?\d+)?/y;
  const hexRe = /&[hH]([0-9A-Fa-f]{1,8})&?/y;
  const idRe = /[A-Za-z][A-Za-z0-9_]*/y;
  let stmtStart = true;
  const push = (t) => {
    toks.push(t);
    stmtStart = t.t === "eol" || (t.t === "op" && t.v === ":");
  };
  for (let n = 0; n < lines.length; n++) {
    const line = n + 1;
    const s = lines[n];
    const tr = s.trim();
    if (tr === "<%" || tr === "%>" || (tr.startsWith("<%@") && tr.endsWith("%>"))) {
      push({ t: "eol", line });
      continue;
    }
    let i = 0;
    let cont = false;
    while (i < s.length) {
      const c = s[i];
      if (c === " " || c === "\t") {
        i++;
        continue;
      }
      if (c === "'") break;
      if (c === '"') {
        let j = i + 1;
        let out = "";
        for (;;) {
          if (j >= s.length) throw vbSyn("Unterminated string constant", line);
          if (s[j] === '"') {
            if (s[j + 1] === '"') {
              out += '"';
              j += 2;
              continue;
            }
            break;
          }
          out += s[j++];
        }
        push({ t: "str", v: out, line });
        i = j + 1;
        continue;
      }
      if ((c >= "0" && c <= "9") || (c === "." && s[i + 1] >= "0" && s[i + 1] <= "9")) {
        numRe.lastIndex = i;
        const m = numRe.exec(s);
        push({ t: "num", v: Number(m[0]), line });
        i = numRe.lastIndex;
        if (i < s.length && /[A-Za-z_]/.test(s[i])) throw vbSyn("Expected end of statement", line);
        continue;
      }
      if (c === "&") {
        if (s[i + 1] === "h" || s[i + 1] === "H") {
          hexRe.lastIndex = i;
          const m = hexRe.exec(s);
          if (m) {
            let v = parseInt(m[1], 16);
            if (v > 0x7fffffff) v -= 0x100000000;
            push({ t: "num", v, line });
            i = hexRe.lastIndex;
            continue;
          }
        }
        push({ t: "op", v: "&", line });
        i++;
        continue;
      }
      if ((c >= "A" && c <= "Z") || (c >= "a" && c <= "z")) {
        idRe.lastIndex = i;
        const w = idRe.exec(s)[0];
        i = idRe.lastIndex;
        const k = w.toLowerCase();
        if (k === "rem" && stmtStart) break;
        push({ t: "id", v: w, k, line });
        continue;
      }
      if (c === "_") {
        if (s.slice(i + 1).trim() === "" && i > 0 && (s[i - 1] === " " || s[i - 1] === "\t")) {
          cont = true;
          break;
        }
        throw vbSyn("Invalid character '_'", line);
      }
      const two = s.slice(i, i + 2);
      if (two === "<>" || two === "<=" || two === ">=") {
        push({ t: "op", v: two, line });
        i += 2;
        continue;
      }
      if ("+-*/\\^=<>(),.:".includes(c)) {
        push({ t: "op", v: c, line });
        i++;
        continue;
      }
      throw vbSyn(`Invalid character '${clip(c)}'`, line);
    }
    if (!cont) push({ t: "eol", line });
  }
  toks.push({ t: "eof", line: lines.length });
  return toks;
}

function vbParse(toks) {
  let p = 0;
  let stmtNo = 0;
  let explicit = false;
  const declared = new Map();
  const consts = new Set();
  const loops = [];
  const peek = (o = 0) => toks[Math.min(p + o, toks.length - 1)];
  const isKw = (t, k) => t.t === "id" && t.k === k;
  const isOp = (t, v) => t.t === "op" && t.v === v;
  const isTerm = (t) => t.t === "eol" || t.t === "eof" || isOp(t, ":");
  const syn = (msg, t = peek()) => vbSyn(msg, t.line);
  const nest = makeNester(vbSyn);
  const expectKw = (k, label) => {
    if (!isKw(peek(), k)) throw syn(`Expected '${label || k}'`);
    return toks[p++];
  };
  const expectOp = (v) => {
    if (!isOp(peek(), v)) throw syn(`Expected '${v}'`);
    return toks[p++];
  };
  const endStmt = () => {
    if (!isTerm(peek())) throw syn("Expected end of statement");
  };
  const ident = () => {
    const t = peek();
    if (t.t !== "id" || VB_RESERVED.has(t.k) || VB_CONSTS.has(t.k)) throw syn("Expected identifier");
    p++;
    return t;
  };
  const declare = (t) => {
    if (declared.has(t.k)) throw syn(`Name redefined: '${t.v}'`, t);
    declared.set(t.k, t.line);
  };

  // ---- expressions ----------------------------------------------------------
  const binLoop = (sub, ops) => {
    let a = sub();
    for (;;) {
      const t = peek();
      const op = t.t === "op" && ops.includes(t.v) ? t.v : t.t === "id" && ops.includes(t.k) ? t.k : null;
      if (!op) return a;
      p++;
      a = { k: "bin", op, a, b: sub(), line: t.line };
    }
  };
  const expr = () => nest(orE, peek().line);
  const orE = () => binLoop(andE, ["or", "xor"]);
  const andE = () => binLoop(notE, ["and"]);
  const notE = () => {
    const t = peek();
    if (isKw(t, "not")) {
      p++;
      return nest(() => ({ k: "un", op: "not", a: notE(), line: t.line }), t.line);
    }
    return cmpE();
  };
  const cmpE = () => binLoop(catE, ["=", "<>", "<", ">", "<=", ">="]);
  const catE = () => binLoop(addE, ["&"]);
  const addE = () => binLoop(modE, ["+", "-"]);
  const modE = () => binLoop(idivE, ["mod"]);
  const idivE = () => binLoop(mulE, ["\\"]);
  const mulE = () => binLoop(negE, ["*", "/"]);
  const negE = () => {
    const t = peek();
    if (isOp(t, "-")) {
      p++;
      return nest(() => ({ k: "un", op: "neg", a: negE(), line: t.line }), t.line);
    }
    if (isOp(t, "+")) {
      p++;
      return nest(negE, t.line);
    }
    return powE();
  };
  const powRhs = () => {
    const t = peek();
    if (isOp(t, "-")) {
      p++;
      return nest(() => ({ k: "un", op: "neg", a: powRhs(), line: t.line }), t.line);
    }
    return primary();
  };
  const powE = () => {
    let a = primary();
    while (isOp(peek(), "^")) {
      const t = toks[p++];
      a = { k: "bin", op: "^", a, b: powRhs(), line: t.line };
    }
    return a;
  };
  const argList = () => {
    expectOp("(");
    const args = [];
    if (!isOp(peek(), ")")) {
      for (;;) {
        args.push(expr());
        if (isOp(peek(), ",")) {
          p++;
          continue;
        }
        break;
      }
    }
    expectOp(")");
    return args;
  };
  function primary() {
    const t = peek();
    if (t.t === "num" || t.t === "str") {
      p++;
      return { k: "lit", v: t.t === "str" ? capStr(t.v) : t.v };
    }
    if (isOp(t, "(")) {
      p++;
      const e = expr();
      expectOp(")");
      return e;
    }
    if (t.t === "id") {
      if (VB_CONSTS.has(t.k)) {
        p++;
        return { k: "lit", v: VB_CONSTS.get(t.k) };
      }
      if (VB_RESERVED.has(t.k)) throw syn("Expected expression");
      p++;
      if (isOp(peek(), ".")) {
        p++;
        const prop = peek();
        if (prop.t !== "id") throw syn("Expected identifier");
        p++;
        const args = isOp(peek(), "(") ? argList() : null;
        return { k: "member", obj: t.k, objName: t.v, prop: prop.k, propName: prop.v, args, line: t.line };
      }
      if (isOp(peek(), "(")) return { k: "call", name: t.k, display: t.v, args: argList(), line: t.line };
      return { k: "var", name: t.k, display: t.v, line: t.line };
    }
    throw syn("Expected expression");
  }

  // ---- statements -----------------------------------------------------------
  const IF_END = { test: (t) => isKw(t, "elseif") || isKw(t, "else") || (isKw(t, "end") && isKw(peek(1), "if")), expected: "Expected 'End If'" };
  const SEL_END = { test: (t) => isKw(t, "case") || (isKw(t, "end") && isKw(peek(1), "select")), expected: "Expected 'End Select'" };

  function block(ender) {
    const out = [];
    for (;;) {
      while (peek().t === "eol" || isOp(peek(), ":")) p++;
      const t = peek();
      if (t.t === "eof") {
        if (ender) throw syn(ender.expected, t);
        return out;
      }
      if (ender && ender.test(t)) return out;
      out.push(nest(() => statement(true), t.line));
      endStmt();
    }
  }

  function inline(stopAtElse) {
    const out = [];
    for (;;) {
      while (isOp(peek(), ":")) p++;
      const t = peek();
      if (t.t === "eol" || t.t === "eof" || (stopAtElse && isKw(t, "else"))) return out;
      out.push(statement(false));
      const u = peek();
      if (isOp(u, ":")) continue;
      if (u.t === "eol" || u.t === "eof" || (stopAtElse && isKw(u, "else"))) return out;
      throw syn("Expected end of statement");
    }
  }

  function ifStmt(allowBlock) {
    const line = toks[p++].line;
    const cond = expr();
    expectKw("then", "Then");
    if (peek().t === "eol" || peek().t === "eof") {
      if (!allowBlock) throw syn("Block If is not allowed inside a single-line If");
      const branches = [{ cond, body: block(IF_END) }];
      let elseBody = null;
      for (;;) {
        const t = peek();
        if (isKw(t, "end")) {
          p += 2;
          break;
        }
        if (elseBody) throw syn("Expected 'End If'");
        p++;
        if (isKw(t, "elseif")) {
          const c = expr();
          expectKw("then", "Then");
          endStmt();
          branches.push({ cond: c, body: block(IF_END) });
        } else {
          endStmt();
          elseBody = block(IF_END);
        }
      }
      return { k: "if", branches, elseBody, line };
    }
    const thenBody = inline(true);
    let elseBody = null;
    if (isKw(peek(), "else")) {
      p++;
      elseBody = inline(false);
    }
    return { k: "if", branches: [{ cond, body: thenBody }], elseBody, line };
  }

  function statement(allowBlock) {
    const t = peek();
    const line = t.line;
    stmtNo++;
    if (t.t !== "id") throw syn("Expected statement");
    const blockOnly = () => {
      if (!allowBlock) throw syn(`'${t.v}' is not allowed inside a single-line If`);
    };
    switch (t.k) {
      case "option": {
        p++;
        expectKw("explicit", "Explicit");
        if (stmtNo !== 1) throw syn("Option Explicit must be the first statement of the script");
        explicit = true;
        return { k: "nop", line };
      }
      case "dim": {
        p++;
        for (;;) {
          const id = ident();
          if (isOp(peek(), "(")) {
            throw new LegacyError("E-4708", "Arrays require a capital expenditure request; Dim x() is not supported.", id.line);
          }
          declare(id);
          if (isOp(peek(), ",")) {
            p++;
            continue;
          }
          break;
        }
        return { k: "nop", line };
      }
      case "const": {
        p++;
        const items = [];
        for (;;) {
          const id = ident();
          declare(id);
          consts.add(id.k);
          expectOp("=");
          items.push({ name: id.k, e: expr() });
          if (isOp(peek(), ",")) {
            p++;
            continue;
          }
          break;
        }
        return { k: "const", items, line };
      }
      case "if":
        return ifStmt(allowBlock);
      case "for": {
        blockOnly();
        p++;
        if (isKw(peek(), "each")) throw new LegacyError("E-4708", "For Each requires a COM collection; none are licensed.", line);
        const v = ident();
        expectOp("=");
        const from = expr();
        expectKw("to", "To");
        const to = expr();
        let step = null;
        if (isKw(peek(), "step")) {
          p++;
          step = expr();
        }
        endStmt();
        loops.push("for");
        const body = block({ test: (x) => isKw(x, "next"), expected: "Expected 'Next'" });
        loops.pop();
        p++;
        if (peek().t === "id" && !isTerm(peek())) p++;
        return { k: "for", name: v.k, display: v.v, from, to, step, body, line };
      }
      case "do": {
        blockOnly();
        p++;
        const cond = () => {
          const w = toks[p++];
          return { until: w.k === "until", cond: expr() };
        };
        const pre = isKw(peek(), "while") || isKw(peek(), "until") ? cond() : null;
        endStmt();
        loops.push("do");
        const body = block({ test: (x) => isKw(x, "loop"), expected: "Expected 'Loop'" });
        loops.pop();
        p++;
        let post = null;
        if (isKw(peek(), "while") || isKw(peek(), "until")) {
          if (pre) throw syn("Loop condition may appear only once");
          post = cond();
        }
        return { k: "do", pre, post, body, line };
      }
      case "select": {
        blockOnly();
        p++;
        expectKw("case", "Case");
        const subject = expr();
        endStmt();
        const cases = [];
        let elseBody = null;
        for (;;) {
          while (peek().t === "eol" || isOp(peek(), ":")) p++;
          const c = peek();
          if (isKw(c, "end") && isKw(peek(1), "select")) {
            p += 2;
            break;
          }
          if (!isKw(c, "case") || elseBody) throw syn("Expected 'End Select'", c);
          p++;
          if (isKw(peek(), "else")) {
            p++;
            endStmt();
            elseBody = block(SEL_END);
            continue;
          }
          const tests = [expr()];
          while (isOp(peek(), ",")) {
            p++;
            tests.push(expr());
          }
          endStmt();
          cases.push({ tests, body: block(SEL_END) });
        }
        return { k: "select", subject, cases, elseBody, line };
      }
      case "exit": {
        p++;
        const w = peek();
        if (isKw(w, "for") || isKw(w, "do")) {
          p++;
          if (!loops.includes(w.k)) throw syn("Invalid 'exit' statement", w);
          return { k: "exit", what: w.k, line };
        }
        throw new LegacyError("E-4708", "Only Exit For and Exit Do are supported (no Subs, no Functions).", line);
      }
      case "on": {
        p++;
        expectKw("error", "Error");
        if (isKw(peek(), "resume")) {
          p++;
          expectKw("next", "Next");
          return { k: "onerror", resume: true, line };
        }
        if (isKw(peek(), "goto") && peek(1).t === "num" && peek(1).v === 0) {
          p += 2;
          return { k: "onerror", resume: false, line };
        }
        throw syn("Expected 'Resume Next' or 'GoTo 0'");
      }
      case "call": {
        p++;
        const o = ident();
        if (!isOp(peek(), ".")) throw new LegacyError("E-4707", `Sub '${o.v}' is not defined. User-defined Subs need a CAB ticket.`, line);
        p++;
        const prop = peek();
        if (prop.t !== "id") throw syn("Expected identifier");
        p++;
        const args = isOp(peek(), "(") ? argList() : [];
        return { k: "invoke", obj: o.k, objName: o.v, prop: prop.k, propName: prop.v, args, line };
      }
      case "set":
      case "redim":
      case "sub":
      case "function":
      case "class":
      case "with":
      case "while":
      case "goto":
      case "randomize":
      case "erase":
        throw new LegacyError("E-4708", `'${t.v}' is not approved for request middleware (see Architecture Board memo 1999-12).`, line);
      default:
        break;
    }
    if (VB_RESERVED.has(t.k) || VB_CONSTS.has(t.k)) throw syn(`Unexpected '${t.v}'`);
    p++;
    if (isOp(peek(), ".")) {
      p++;
      const prop = peek();
      if (prop.t !== "id") throw syn("Expected identifier");
      p++;
      if (isOp(peek(), "=")) {
        p++;
        return { k: "propset", obj: t.k, objName: t.v, prop: prop.k, propName: prop.v, e: expr(), line };
      }
      const args = [];
      if (!isTerm(peek()) && !isKw(peek(), "else")) {
        args.push(expr());
        while (isOp(peek(), ",")) {
          p++;
          args.push(expr());
        }
      }
      return { k: "invoke", obj: t.k, objName: t.v, prop: prop.k, propName: prop.v, args, line };
    }
    if (isOp(peek(), "=")) {
      p++;
      if (consts.has(t.k)) throw syn(`Illegal assignment: '${t.v}'`, t);
      return { k: "assign", name: t.k, display: t.v, e: expr(), line };
    }
    throw new LegacyError("E-4707", `Sub '${t.v}' is not defined. User-defined Subs need a CAB ticket.`, line);
  }

  const body = block(null);
  return { body, explicit, declared };
}

const bankers = (x) => {
  const f = Math.floor(x);
  const d = x - f;
  if (d > 0.5) return f + 1;
  if (d < 0.5) return f;
  return f % 2 === 0 ? f : f + 1;
};

function vbStr(v) {
  if (v === EMPTY) return "";
  if (v === true) return "True";
  if (v === false) return "False";
  if (typeof v === "number") return Number.isInteger(v) ? String(v) : String(Number(v.toPrecision(15)));
  return v;
}
function vbNum(v, line) {
  if (typeof v === "number") return v;
  if (typeof v === "boolean") return v ? -1 : 0;
  if (v === EMPTY) return 0;
  if (isNumStr(v)) return Number(v.trim());
  throw vbErr(13, `[string: "${clip(v)}"]`, line);
}
function vbBool(v, line) {
  if (typeof v === "boolean") return v;
  if (typeof v === "number") return v !== 0;
  if (v === EMPTY) return false;
  const l = v.trim().toLowerCase();
  if (l === "true") return true;
  if (l === "false") return false;
  if (isNumStr(v)) return Number(v.trim()) !== 0;
  throw vbErr(13, `[string: "${clip(v)}"]`, line);
}
function vbFinite(x, line) {
  if (!Number.isFinite(x)) throw vbErr(6, undefined, line);
  return x;
}
function vbLng(v, line) {
  const r = bankers(vbNum(v, line));
  if (r < -2147483648 || r > 2147483647) throw vbErr(6, undefined, line);
  return r;
}
function vbCompare(a, b, line) {
  if (a === EMPTY && typeof b === "string") a = "";
  if (b === EMPTY && typeof a === "string") b = "";
  const as = typeof a === "string";
  const bs = typeof b === "string";
  if (as && bs) return a < b ? -1 : a > b ? 1 : 0;
  if (as !== bs) {
    const s = as ? a : b;
    if (!isNumStr(s)) return as ? 1 : -1;
  }
  const x = vbNum(a, line);
  const y = vbNum(b, line);
  return x < y ? -1 : x > y ? 1 : 0;
}

const vbFn = (min, max, fn, zeroArg = false) => ({ min, max, fn, zeroArg });
const VB_FUNCS = new Map([
  ["len", vbFn(1, 1, ([s]) => (s === EMPTY ? 0 : vbStr(s).length))],
  ["left", vbFn(2, 2, ([s, n], line) => {
    const k = vbLng(n, line);
    if (k < 0) throw vbErr(5, "Left", line);
    return vbStr(s).slice(0, k);
  })],
  ["right", vbFn(2, 2, ([s, n], line) => {
    const k = vbLng(n, line);
    if (k < 0) throw vbErr(5, "Right", line);
    const str = vbStr(s);
    return k === 0 ? "" : str.slice(Math.max(0, str.length - k));
  })],
  ["mid", vbFn(2, 3, ([s, st, n], line) => {
    const start = vbLng(st, line);
    if (start < 1) throw vbErr(5, "Mid", line);
    const str = vbStr(s);
    if (n === undefined) return str.slice(start - 1);
    const len = vbLng(n, line);
    if (len < 0) throw vbErr(5, "Mid", line);
    return str.substr(start - 1, len);
  })],
  ["ucase", vbFn(1, 1, ([s]) => vbStr(s).toUpperCase())],
  ["lcase", vbFn(1, 1, ([s]) => vbStr(s).toLowerCase())],
  ["trim", vbFn(1, 1, ([s]) => trimSpaces(vbStr(s)))],
  ["ltrim", vbFn(1, 1, ([s]) => {
    const str = vbStr(s);
    let b = 0;
    while (b < str.length && str[b] === " ") b++;
    return str.slice(b);
  })],
  ["rtrim", vbFn(1, 1, ([s]) => rtrimSpaces(vbStr(s)))],
  ["instr", vbFn(2, 4, (a, line) => {
    let start = 1;
    let s1;
    let s2;
    let cmp = 0;
    if (a.length === 2) [s1, s2] = a;
    else {
      start = vbLng(a[0], line);
      s1 = a[1];
      s2 = a[2];
      if (a.length === 4) cmp = vbLng(a[3], line);
    }
    if (start < 1) throw vbErr(5, "InStr", line);
    let h = vbStr(s1);
    let f = vbStr(s2);
    if (cmp === 1) {
      h = h.toLowerCase();
      f = f.toLowerCase();
    }
    if (start > h.length) return 0;
    if (f === "") return start;
    return h.indexOf(f, start - 1) + 1;
  })],
  ["replace", vbFn(3, 6, (a, line) => {
    const start = a.length > 3 ? vbLng(a[3], line) : 1;
    const count = a.length > 4 ? vbLng(a[4], line) : -1;
    const cmp = a.length > 5 ? vbLng(a[5], line) : 0;
    if (start < 1 || count < -1) throw vbErr(5, "Replace", line);
    const s = vbStr(a[0]).slice(start - 1);
    return literalReplace(s, vbStr(a[1]), vbStr(a[2]), count, cmp === 1).s;
  })],
  ["strreverse", vbFn(1, 1, ([s]) => [...vbStr(s)].reverse().join(""))],
  ["cstr", vbFn(1, 1, ([v]) => vbStr(v))],
  ["cint", vbFn(1, 1, ([v], line) => {
    const r = bankers(vbNum(v, line));
    if (r < -32768 || r > 32767) throw vbErr(6, "CInt", line);
    return r;
  })],
  ["clng", vbFn(1, 1, ([v], line) => vbLng(v, line))],
  ["cdbl", vbFn(1, 1, ([v], line) => vbNum(v, line))],
  ["isnumeric", vbFn(1, 1, ([v]) => (typeof v === "string" ? isNumStr(v) : true))],
  ["chr", vbFn(1, 1, ([v], line) => {
    const n = vbLng(v, line);
    if (n < 0 || n > 255) throw vbErr(5, "Chr", line);
    return String.fromCharCode(n);
  })],
  ["asc", vbFn(1, 1, ([v], line) => {
    const s = vbStr(v);
    if (!s) throw vbErr(5, "Asc", line);
    return s.charCodeAt(0);
  })],
  ["now", vbFn(0, 0, () => VB_NOW, true)],
  ["date", vbFn(0, 0, () => "12/31/1999", true)],
  ["time", vbFn(0, 0, () => "11:59:59 PM", true)],
]);

function formField(body, key) {
  for (const pair of body.split("&")) {
    const eq = pair.indexOf("=");
    const k = eq < 0 ? pair : pair.slice(0, eq);
    let name = k;
    try {
      name = decodeURIComponent(k.split("+").join(" "));
    } catch {
      /* keep raw */
    }
    if (name.toLowerCase() === key.toLowerCase()) {
      const v = eq < 0 ? "" : pair.slice(eq + 1).split("+").join(" ");
      try {
        return decodeURIComponent(v);
      } catch {
        return v;
      }
    }
  }
  return "";
}

function runVb(src, rt) {
  const prog = vbParse(vbTokenize(src));
  const R = rt.req;
  const vars = new Map();
  for (const k of prog.declared.keys()) vars.set(k, EMPTY);
  const err = { number: 0, description: "", source: "" };
  let resumeNext = false;
  let status = null;
  const HALT = 1;
  const EXIT_FOR = 2;
  const EXIT_DO = 3;

  const setVar = (name, display, v, line) => {
    if (!vars.has(name) && prog.explicit) throw vbErr(500, display, line);
    vars.set(name, typeof v === "string" ? capStr(v) : v);
  };
  const callFn = (name, display, args, line) => {
    const f = VB_FUNCS.get(name);
    if (!f) throw vbErr(13, display, line, "E-4707");
    if (args.length < f.min || args.length > f.max) throw vbErr(450, display, line);
    const r = f.fn(args, line);
    return typeof r === "string" ? capStr(r) : r;
  };
  const noArgs = (n) => {
    if (n.args && n.args.length) throw vbErr(450, `${n.objName}.${n.propName}`, n.line);
  };

  function member(n) {
    const name = `${n.objName}.${n.propName}`;
    if (n.obj === "request") {
      if (n.prop === "servervariables") {
        if (!n.args || n.args.length !== 1) throw vbErr(450, name, n.line);
        switch (vbStr(ev(n.args[0])).toUpperCase()) {
          case "REQUEST_METHOD": return R.verb;
          case "PATH_INFO": case "URL": case "SCRIPT_NAME": return R.path;
          case "HTTP_USER_AGENT": return R.ua;
          case "CONTENT_LENGTH": return String(R.body.length);
          case "SERVER_SOFTWARE": return "Microsoft-IIS/5.0";
          default: return "";
        }
      }
      if (n.prop === "form") {
        if (!n.args || !n.args.length) return R.body;
        if (n.args.length !== 1) throw vbErr(450, name, n.line);
        return formField(R.body, vbStr(ev(n.args[0])));
      }
      if (n.prop === "totalbytes") {
        noArgs(n);
        return R.body.length;
      }
    } else if (n.obj === "err") {
      noArgs(n);
      if (n.prop === "number") return err.number;
      if (n.prop === "description") return err.description;
      if (n.prop === "source") return err.source;
    } else if (n.obj === "response") {
      noArgs(n);
      if (n.prop === "status") return status || "200 OK";
    } else {
      throw vbErr(424, n.objName, n.line);
    }
    throw vbErr(438, name, n.line);
  }

  function ev(n) {
    rt.tick();
    switch (n.k) {
      case "lit":
        return n.v;
      case "var": {
        if (vars.has(n.name)) return vars.get(n.name);
        const f = VB_FUNCS.get(n.name);
        if (f && f.zeroArg) return callFn(n.name, n.display, [], n.line);
        if (prog.explicit) throw vbErr(500, n.display, n.line);
        return EMPTY;
      }
      case "call":
        if (vars.has(n.name)) throw vbErr(13, n.display, n.line);
        return callFn(n.name, n.display, n.args.map(ev), n.line);
      case "member":
        return member(n);
      case "un": {
        const a = ev(n.a);
        if (n.op === "neg") return -vbNum(a, n.line);
        if (typeof a === "boolean") return !a;
        return ~vbLng(a, n.line);
      }
      case "bin":
        return binop(n.op, ev(n.a), ev(n.b), n.line);
      default:
        throw new LegacyError("E-4799", `unknown node ${n.k}`, n.line);
    }
  }

  function binop(op, A, B, line) {
    switch (op) {
      case "&":
        return capStr(vbStr(A) + vbStr(B));
      case "+": {
        const sa = typeof A === "string";
        const sb = typeof B === "string";
        if ((sa || sb) && (sa || A === EMPTY) && (sb || B === EMPTY)) return capStr(vbStr(A) + vbStr(B));
        return vbFinite(vbNum(A, line) + vbNum(B, line), line);
      }
      case "-":
        return vbFinite(vbNum(A, line) - vbNum(B, line), line);
      case "*":
        return vbFinite(vbNum(A, line) * vbNum(B, line), line);
      case "/": {
        const y = vbNum(B, line);
        const x = vbNum(A, line);
        if (y === 0) throw vbErr(11, undefined, line);
        return vbFinite(x / y, line);
      }
      case "\\":
      case "mod": {
        const x = vbLng(A, line);
        const y = vbLng(B, line);
        if (y === 0) throw vbErr(11, undefined, line);
        return op === "mod" ? (x % y) + 0 : Math.trunc(x / y) + 0;
      }
      case "^":
        return vbFinite(Math.pow(vbNum(A, line), vbNum(B, line)), line);
      case "=": return vbCompare(A, B, line) === 0;
      case "<>": return vbCompare(A, B, line) !== 0;
      case "<": return vbCompare(A, B, line) < 0;
      case ">": return vbCompare(A, B, line) > 0;
      case "<=": return vbCompare(A, B, line) <= 0;
      case ">=": return vbCompare(A, B, line) >= 0;
      case "and":
      case "or":
      case "xor": {
        if (typeof A === "boolean" && typeof B === "boolean") {
          return op === "and" ? A && B : op === "or" ? A || B : A !== B;
        }
        const x = vbLng(A, line);
        const y = vbLng(B, line);
        return op === "and" ? x & y : op === "or" ? x | y : x ^ y;
      }
      default:
        throw new LegacyError("E-4799", `unknown operator ${op}`, line);
    }
  }

  function invoke(s) {
    const name = `${s.objName}.${s.propName}`;
    const args = s.args.map(ev);
    const arity = (n) => {
      if (args.length !== n) throw vbErr(450, name, s.line);
    };
    if (s.obj === "response") {
      switch (s.prop) {
        case "addheader": arity(2); rt.addHeader(vbStr(args[0]), vbStr(args[1])); return 0;
        case "write": arity(1); rt.out(vbStr(args[0])); return 0;
        case "appendtolog": arity(1); rt.log(vbStr(args[0])); return 0;
        case "redirect": arity(1); rt.rewrite(vbStr(args[0])); return HALT;
        case "end": arity(0); return HALT;
        case "flush": case "clear": arity(0); return 0;
        default: break;
      }
    } else if (s.obj === "err") {
      if (s.prop === "clear") {
        arity(0);
        err.number = 0;
        err.description = "";
        err.source = "";
        return 0;
      }
      if (s.prop === "raise") {
        if (args.length < 1 || args.length > 3) throw vbErr(450, name, s.line);
        const num = vbLng(args[0], s.line);
        const source = args.length > 1 ? vbStr(args[1]) : "Middleware.asp";
        const desc = args.length > 2 ? vbStr(args[2]) : VB_ERR.get(num) || "Unknown runtime error";
        throw new LegacyError("E-4710", `${source} error '${vbHex(num)}': ${desc}`, s.line, { number: num, description: desc, source });
      }
    } else if (s.obj !== "request") {
      throw vbErr(424, s.objName, s.line);
    }
    throw vbErr(438, name, s.line);
  }

  function propset(s) {
    const v = ev(s.e);
    if (s.obj === "response") {
      if (s.prop === "status") {
        const st = vbStr(v);
        if (!/^[1-5]\d\d(?: [\x20-\x7E]{0,80})?$/.test(st)) throw vbErr(5, `Response.Status = "${clip(st)}"`, s.line);
        status = st;
        return 0;
      }
      if (s.prop === "buffer" || s.prop === "expires" || s.prop === "contenttype" || s.prop === "charset") return 0;
    } else if (s.obj !== "err" && s.obj !== "request") {
      throw vbErr(424, s.objName, s.line);
    }
    throw vbErr(438, `${s.objName}.${s.propName}`, s.line);
  }

  function run(list) {
    for (const s of list) {
      const r = exec(s);
      if (r) return r;
    }
    return 0;
  }

  function exec(s) {
    rt.line = s.line;
    rt.tick();
    try {
      return execInner(s);
    } catch (e) {
      if (resumeNext && e instanceof LegacyError && VB_TRAPPABLE.has(e.code)) {
        const vb = e.vb || { number: 5, description: e.message, source: "Microsoft VBScript runtime error" };
        err.number = vb.number;
        err.description = vb.description;
        err.source = vb.source;
        return 0;
      }
      throw e;
    }
  }

  function execInner(s) {
    switch (s.k) {
      case "nop":
        return 0;
      case "const":
        for (const it of s.items) vars.set(it.name, ev(it.e));
        return 0;
      case "assign":
        if (!vars.has(s.name) && prog.explicit) throw vbErr(500, s.display, s.line);
        setVar(s.name, s.display, ev(s.e), s.line);
        return 0;
      case "propset":
        return propset(s);
      case "invoke":
        return invoke(s);
      case "if":
        for (const br of s.branches) if (vbBool(ev(br.cond), s.line)) return run(br.body);
        return s.elseBody ? run(s.elseBody) : 0;
      case "for": {
        const from = vbNum(ev(s.from), s.line);
        const to = vbNum(ev(s.to), s.line);
        const step = s.step ? vbNum(ev(s.step), s.line) : 1;
        setVar(s.name, s.display, from, s.line);
        for (;;) {
          const cur = vbNum(vars.get(s.name), s.line);
          if (step >= 0 ? cur > to : cur < to) break;
          rt.tick();
          const r = run(s.body);
          if (r === EXIT_FOR) break;
          if (r) return r;
          rt.line = s.line;
          setVar(s.name, s.display, vbFinite(vbNum(vars.get(s.name), s.line) + step, s.line), s.line);
        }
        return 0;
      }
      case "do": {
        const check = (c) => {
          if (!c) return true;
          const v = vbBool(ev(c.cond), s.line);
          return c.until ? !v : v;
        };
        for (;;) {
          if (!check(s.pre)) break;
          rt.tick();
          const r = run(s.body);
          if (r === EXIT_DO) break;
          if (r) return r;
          rt.line = s.line;
          if (!check(s.post)) break;
        }
        return 0;
      }
      case "select": {
        const v = ev(s.subject);
        for (const c of s.cases) for (const t of c.tests) if (vbCompare(v, ev(t), s.line) === 0) return run(c.body);
        return s.elseBody ? run(s.elseBody) : 0;
      }
      case "exit":
        return s.what === "for" ? EXIT_FOR : EXIT_DO;
      case "onerror":
        resumeNext = s.resume;
        err.number = 0;
        err.description = "";
        err.source = "";
        return 0;
      default:
        throw new LegacyError("E-4799", `unknown statement ${s.k}`, s.line);
    }
  }

  try {
    run(prog.body);
  } catch (e) {
    if (e instanceof LegacyError && e.code === "E-4710") {
      rt.flush();
      rt.reject(e.message, "E-4710");
      return;
    }
    throw e;
  }
  if (status && Number(status.slice(0, 3)) >= 400) rt.reject(status, "E-4710");
}

/** Run a VBScript (Classic ASP 3.0 subset) middleware script. Never throws. */
export function runVbscriptMiddleware(script, ctx = {}) {
  return execute("vbscript", script, ctx, runVb);
}

// ============================================================================
// 2. ABAP (SAP R/3 4.6C)
// ============================================================================

export const ABAP_SAMPLE = `REPORT zmystifier_request_policy.
* Transport MYSK900042 -- approved by the CAB on 31.12.1999, client 800
DATA: lv_agent TYPE string,
      lv_verb  TYPE c LENGTH 4,     " OPTIONS becomes OPTI, by design
      lv_path  TYPE string,
      lv_len   TYPE i,
      lv_tag   TYPE string.
lv_agent = request-agent.
TRANSLATE lv_agent TO LOWER CASE.
IF lv_agent CP 'curl/*'.
  MESSAGE 'Command-line clients require SAP GUI 4.6C' TYPE 'E'.
ENDIF.
MOVE request-method TO lv_verb.
lv_path = request-path.
REPLACE ALL OCCURRENCES OF '/api' IN lv_path WITH '/sap/bc/bsp'.
lv_len = STRLEN( request-body ).
CONCATENATE 'MANDT-800' lv_verb INTO lv_tag SEPARATED BY '/'.
CALL METHOD response->set_header_field
  EXPORTING name = 'X-ABAP-Client-Verb' value = lv_tag.
response->set_header_field( name = 'X-ABAP-BSP-Path' value = lv_path ).
IF request-body NS 'SCHEMA-REV'.
  WRITE: / 'Body lacks SCHEMA-REV marker; tolerated until Q3/2000'.
ENDIF.
WRITE: / 'Payload bytes:', lv_len.`;

const abapSyn = (msg, line) => new LegacyError("E-4702", `Syntax error in program ZMYSTIFIER: ${msg}`, line);

// name, type, length, read-only, initial value
const ABAP_PREDEF = [
  ["request-method", "string", 0, false, (r) => r.verb],
  ["request-path", "string", 0, false, (r) => r.path],
  ["request-agent", "string", 0, false, (r) => r.ua],
  ["request-body", "string", 0, false, (r) => r.body],
  ["sy-subrc", "i", 0, false, () => 0],
  ["sy-index", "i", 0, false, () => 0],
  ["sy-fdpos", "i", 0, false, () => 0],
  ["sy-datum", "c", 8, true, () => "19991231"],
  ["sy-uzeit", "c", 6, true, () => "235959"],
  ["sy-uname", "c", 12, true, () => "DDIC"],
  ["sy-sysid", "c", 8, true, () => "MYS"],
  ["sy-mandt", "c", 3, true, () => "800"],
  ["space", "c", 1, true, () => " "],
];

function abapTokenize(src) {
  const lines = src.split("\n");
  const toks = [];
  const idStart = (ch) => (ch >= "A" && ch <= "Z") || (ch >= "a" && ch <= "z") || ch === "_";
  const idChar = (ch) => idStart(ch) || (ch >= "0" && ch <= "9");
  for (let n = 0; n < lines.length; n++) {
    const line = n + 1;
    const s = lines[n];
    if (s.trimStart().startsWith("*")) continue;
    let i = 0;
    while (i < s.length) {
      const c = s[i];
      if (c === " " || c === "\t") {
        i++;
        continue;
      }
      if (c === '"') break;
      if (c === "'" || c === "`") {
        let j = i + 1;
        let out = "";
        for (;;) {
          if (j >= s.length) throw abapSyn(`Literal ${c}...${c} is not closed (literals may not span lines).`, line);
          if (s[j] === c) {
            if (s[j + 1] === c) {
              out += c;
              j += 2;
              continue;
            }
            break;
          }
          out += s[j++];
        }
        toks.push({ t: c === "'" ? "cstr" : "sstr", v: capStr(out), k: "", line });
        i = j + 1;
        continue;
      }
      if (c === "|") throw new LegacyError("E-4708", "String templates |...| arrive with release 7.02; this kernel runs 4.6C.", line);
      if (c >= "0" && c <= "9") {
        let j = i;
        while (j < s.length && s[j] >= "0" && s[j] <= "9") j++;
        if (j - i > 31) throw abapSyn("Numeric literal longer than 31 digits.", line);
        if (j < s.length && idStart(s[j])) throw abapSyn(`"${clip(s.slice(i, j + 1))}" is not a valid literal.`, line);
        toks.push({ t: "num", v: Number(s.slice(i, j)), k: "", line });
        i = j;
        continue;
      }
      if (idStart(c)) {
        let j = i + 1;
        while (j < s.length && idChar(s[j])) j++;
        for (;;) {
          if (s[j] === "-" && idChar(s[j + 1] || "")) {
            j++;
          } else if ((s.startsWith("->", j) || s.startsWith("=>", j)) && idStart(s[j + 2] || "")) {
            j += 2;
          } else break;
          while (j < s.length && idChar(s[j])) j++;
        }
        const v = s.slice(i, j);
        if (s[j] === "(") {
          toks.push({ t: "fn", v, k: v.toLowerCase(), line });
          i = j + 1;
        } else {
          toks.push({ t: "id", v, k: v.toLowerCase(), line });
          i = j;
        }
        continue;
      }
      const two = s.slice(i, i + 2);
      if (two === "**" || two === "<>" || two === "<=" || two === ">=") {
        toks.push({ t: "op", v: two, k: "", line });
        i += 2;
        continue;
      }
      if (c === ".") {
        toks.push({ t: ".", v: ".", k: "", line });
        i++;
        continue;
      }
      if ("=<>+-*/(),:".includes(c)) {
        toks.push({ t: "op", v: c, k: "", line });
        i++;
        continue;
      }
      throw abapSyn(`Invalid character '${clip(c)}'.`, line);
    }
  }
  return toks;
}

function abapStatements(toks) {
  const stmts = [];
  let cur = [];
  const expand = (ts) => {
    const colons = [];
    let depth = 0;
    for (let k = 0; k < ts.length; k++) {
      const t = ts[k];
      if (t.t === "fn" || (t.t === "op" && t.v === "(")) depth++;
      else if (t.t === "op" && t.v === ")") depth--;
      else if (t.t === "op" && t.v === ":") colons.push(k);
      else if (t.t === "op" && t.v === "," && depth === 0 && !colons.length) {
        throw abapSyn(`Comma without preceding colon (after ${clip(ts[0].v).toUpperCase()} ?).`, t.line);
      }
    }
    if (!colons.length) {
      stmts.push({ toks: ts, line: ts[0].line });
      return;
    }
    if (colons.length > 1) throw abapSyn("Only one colon is allowed per chained statement.", ts[colons[1]].line);
    const prefix = ts.slice(0, colons[0]);
    let part = [];
    depth = 0;
    const flushPart = (line) => {
      if (!part.length) throw abapSyn("Incorrect chained statement: empty part between commas.", line);
      const all = prefix.concat(part);
      stmts.push({ toks: all, line: part[0].line });
      part = [];
    };
    for (let k = colons[0] + 1; k < ts.length; k++) {
      const t = ts[k];
      if (t.t === "fn" || (t.t === "op" && t.v === "(")) depth++;
      else if (t.t === "op" && t.v === ")") depth--;
      if (t.t === "op" && t.v === "," && depth === 0) flushPart(t.line);
      else part.push(t);
    }
    flushPart(ts[ts.length - 1].line);
  };
  for (const t of toks) {
    if (t.t === ".") {
      if (cur.length) expand(cur);
      cur = [];
    } else cur.push(t);
  }
  if (cur.length) throw abapSyn("The last statement is not concluded by a period.", cur[cur.length - 1].line);
  return stmts;
}

const ABAP_CMP = new Map([
  ["=", "eq"], ["<>", "ne"], ["<", "lt"], [">", "gt"], ["<=", "le"], [">=", "ge"],
  ["eq", "eq"], ["ne", "ne"], ["lt", "lt"], ["gt", "gt"], ["le", "le"], ["ge", "ge"],
  ["co", "co"], ["cn", "cn"], ["ca", "ca"], ["na", "na"], ["cs", "cs"], ["ns", "ns"], ["cp", "cp"], ["np", "np"],
]);
const abapCmpOf = (t) => (t.t === "op" ? ABAP_CMP.get(t.v) : t.t === "id" ? ABAP_CMP.get(t.k) : undefined) || null;

function abapParse(stmts) {
  const declared = new Map();
  for (const [name, type, len, ro] of ABAP_PREDEF) declared.set(name, { type, len, dec: 0, ro });
  const decls = [];
  const nest = makeNester(abapSyn);
  let si = 0;

  const varRef = (t) => {
    if (t.t !== "id") throw abapSyn(`"${clip(t.v)}" is not a data object.`, t.line);
    if (!declared.has(t.k)) {
      throw new LegacyError(
        "E-4703",
        `Field "${clip(t.v).toUpperCase()}" is unknown. It is neither in one of the specified tables nor defined by a "DATA" statement.`,
        t.line,
      );
    }
    return { k: "var", name: t.k, line: t.line };
  };
  const target = (c) => {
    const t = c.next();
    const r = varRef(t);
    if (declared.get(t.k).ro) throw abapSyn(`The field "${clip(t.v).toUpperCase()}" cannot be changed.`, t.line);
    return r.name;
  };
  const charTarget = (c) => {
    const t = c.peek();
    const name = target(c);
    const ty = declared.get(name).type;
    if (ty !== "c" && ty !== "string") throw abapSyn(`"${clip(t.v).toUpperCase()}" must be a character-like data object (type C or STRING).`, t.line);
    return name;
  };

  // ---- arithmetic expressions -------------------------------------------------
  const arith = (c) => nest(() => addE(c), c.peek().line);
  function addE(c) {
    let a = mulE(c);
    while (c.isOp("+") || c.isOp("-")) {
      const t = c.next();
      a = { k: "bin", op: t.v, a, b: mulE(c), line: t.line };
    }
    return a;
  }
  function mulE(c) {
    let a = powE(c);
    while (c.isOp("*") || c.isOp("/") || c.isKw("div") || c.isKw("mod")) {
      const t = c.next();
      a = { k: "bin", op: t.t === "op" ? t.v : t.k, a, b: powE(c), line: t.line };
    }
    return a;
  }
  function powE(c) {
    const a = unE(c);
    if (c.isOp("**")) {
      const t = c.next();
      return { k: "bin", op: "**", a, b: nest(() => powE(c), t.line), line: t.line };
    }
    return a;
  }
  function unE(c) {
    if (c.isOp("-")) {
      const t = c.next();
      return nest(() => ({ k: "neg", a: unE(c), line: t.line }), t.line);
    }
    if (c.isOp("+")) {
      const t = c.next();
      return nest(() => unE(c), t.line);
    }
    return primary(c);
  }
  function primary(c) {
    const t = c.next();
    switch (t.t) {
      case "num":
        return { k: "lit", v: t.v > 2147483647 ? { t: "p", v: t.v, dec: 0 } : { t: "i", v: t.v } };
      case "cstr":
        return { k: "lit", v: { t: "c", v: t.v === "" ? " " : t.v } };
      case "sstr":
        return { k: "lit", v: { t: "string", v: t.v } };
      case "id":
        return varRef(t);
      case "fn": {
        if (t.k !== "strlen") {
          throw new LegacyError("E-4707", `"${clip(t.v).toUpperCase()}( )" is not a built-in function of release 4.6C (approved: STRLEN( )).`, t.line);
        }
        const a = arith(c);
        c.expectOp(")");
        return { k: "strlen", a, line: t.line };
      }
      case "op":
        if (t.v === "(") {
          const e = arith(c);
          c.expectOp(")");
          return e;
        }
        break;
      default:
        break;
    }
    throw abapSyn(`"${clip(t.v)}" is unexpected here.`, t.line);
  }

  // ---- logical expressions --------------------------------------------------
  const cond = (c) => nest(() => orC(c), c.peek().line);
  function orC(c) {
    let a = andC(c);
    while (c.isKw("or")) {
      c.next();
      a = { k: "or", a, b: andC(c) };
    }
    return a;
  }
  function andC(c) {
    let a = notC(c);
    while (c.isKw("and")) {
      c.next();
      a = { k: "and", a, b: notC(c) };
    }
    return a;
  }
  function notC(c) {
    if (c.isKw("not")) {
      const t = c.next();
      return nest(() => ({ k: "not", a: notC(c) }), t.line);
    }
    return relC(c);
  }
  function parenIsCondition(c) {
    let d = 0;
    for (let j = c.i; j < c.T.length; j++) {
      const t = c.T[j];
      if (t.t === "fn" || (t.t === "op" && t.v === "(")) d++;
      else if (t.t === "op" && t.v === ")") {
        if (--d === 0) return false;
      } else if (d === 1 && (abapCmpOf(t) || (t.t === "id" && (t.k === "and" || t.k === "or" || t.k === "not" || t.k === "is")))) {
        return true;
      }
    }
    return false;
  }
  function relC(c) {
    if (c.isOp("(") && parenIsCondition(c)) {
      c.next();
      const inner = cond(c);
      c.expectOp(")");
      return inner;
    }
    const a = arith(c);
    if (c.isKw("is")) {
      c.next();
      let neg = false;
      if (c.isKw("not")) {
        c.next();
        neg = true;
      }
      c.expectKw("initial");
      return { k: "initial", a, neg };
    }
    const t = c.peek();
    const op = abapCmpOf(t);
    if (!op) throw abapSyn(`Relational operator expected, not "${clip(t.v)}".`, t.line);
    c.next();
    return { k: "cmp", op, a, b: arith(c), line: t.line };
  }

  // ---- statements -----------------------------------------------------------
  const headKw = (st) => {
    const t0 = st.toks[0];
    const t1 = st.toks[1];
    if (t0.t !== "id" || (t1 && t1.t === "op" && t1.v === "=")) return null;
    return t0.k;
  };
  function block(enders) {
    const out = [];
    while (si < stmts.length) {
      const st = stmts[si];
      if (enders && enders.includes(headKw(st))) return out;
      out.push(nest(() => statement(), st.line));
    }
    if (enders) {
      const last = stmts.length ? stmts[stmts.length - 1].line : 1;
      throw abapSyn(`"${enders[enders.length - 1].toUpperCase()}" is missing.`, last);
    }
    return out;
  }
  const closer = () => {
    const st = stmts[si++];
    const c = new Cursor(st.toks, st.line, abapSyn);
    c.next();
    return { st, c, k: headKw(st) };
  };
  const intLit = (c, what) => {
    const t = c.next();
    if (t.t !== "num") throw abapSyn(`${what} expects a numeric literal, not "${clip(t.v)}".`, t.line);
    return t.v;
  };
  function valueLit(c) {
    if (c.isKw("is")) {
      c.next();
      c.expectKw("initial");
      return null;
    }
    let neg = false;
    if (c.isOp("-")) {
      c.next();
      neg = true;
    }
    const t = c.next();
    if (t.t === "num") return { t: "i", v: neg ? -t.v : t.v };
    if (!neg && t.t === "cstr") return { t: "c", v: t.v === "" ? " " : t.v };
    if (!neg && t.t === "sstr") return { t: "string", v: t.v };
    throw abapSyn(`VALUE expects a literal, not "${clip(t.v)}".`, t.line);
  }
  function dataDecl(c, line) {
    const n = c.next();
    if (n.t !== "id" || n.k.includes("-") || n.k.includes(">")) throw abapSyn(`Data object name expected, not "${clip(n.v)}".`, line);
    if (declared.has(n.k)) throw abapSyn(`"${clip(n.v).toUpperCase()}" has already been declared.`, line);
    c.expectKw("type");
    const ty = c.next();
    if (ty.t !== "id") throw abapSyn("Type expected after TYPE.", line);
    let len = null;
    let dec = null;
    let init = null;
    for (;;) {
      if (c.isKw("length")) {
        c.next();
        len = intLit(c, "LENGTH");
      } else if (c.isKw("decimals")) {
        c.next();
        dec = intLit(c, "DECIMALS");
      } else if (c.isKw("value")) {
        c.next();
        init = valueLit(c);
      } else break;
    }
    c.end();
    let meta;
    switch (ty.k) {
      case "string":
      case "i":
        if (len !== null || dec !== null) throw abapSyn(`LENGTH/DECIMALS are not allowed for type ${ty.k.toUpperCase()}.`, line);
        meta = { type: ty.k, len: 0, dec: 0 };
        break;
      case "c": {
        if (dec !== null) throw abapSyn("DECIMALS is only allowed for type P.", line);
        const l = len ?? 1;
        if (l < 1 || l > L.value) throw abapSyn(`Length of type C must be between 1 and ${L.value}.`, line);
        meta = { type: "c", len: l, dec: 0 };
        break;
      }
      case "p": {
        const l = len ?? 8;
        const d = dec ?? 0;
        if (l < 1 || l > 16) throw abapSyn("Length of type P must be between 1 and 16 bytes.", line);
        if (d > 14 || d > 2 * l - 1) throw abapSyn("Too many DECIMALS for this packed number.", line);
        meta = { type: "p", len: l, dec: d };
        break;
      }
      case "n": case "d": case "t": case "f": case "x": case "xstring": case "int8": case "decfloat16": case "decfloat34":
        throw new LegacyError("E-4708", `Type ${ty.k.toUpperCase()} is not approved by the Data Dictionary steering committee (approved: STRING, I, C, P).`, line);
      default:
        throw abapSyn(`The type "${clip(ty.v).toUpperCase()}" is unknown.`, line);
    }
    meta.ro = false;
    meta.init = init;
    meta.line = line;
    declared.set(n.k, meta);
    decls.push([n.k, meta]);
    return { k: "nop", line };
  }
  function headerParams(c, closeParen) {
    const ps = new Map();
    while (!c.atEnd() && !(closeParen && c.isOp(")"))) {
      const n = c.next();
      if (n.t !== "id" || (n.k !== "name" && n.k !== "value")) throw abapSyn(`Formal parameter "${clip(n.v).toUpperCase()}" does not exist.`, n.line);
      if (ps.has(n.k)) throw abapSyn(`Formal parameter "${n.k.toUpperCase()}" was supplied twice.`, n.line);
      c.expectOp("=");
      ps.set(n.k, arith(c));
    }
    for (const req of ["name", "value"]) {
      if (!ps.has(req)) throw abapSyn(`Obligatory parameter "${req.toUpperCase()}" was not supplied.`, c.line);
    }
    return { name: ps.get("name"), value: ps.get("value") };
  }
  const checkMethod = (m) => {
    if (m.k !== "response->set_header_field") {
      throw new LegacyError("E-4707", `Method "${clip(m.v).toUpperCase()}" is unknown or PROTECTED or PRIVATE.`, m.line);
    }
  };
  function functionalCall(c, line) {
    const m = c.next();
    checkMethod(m);
    if (c.isKw("exporting")) c.next();
    const ps = headerParams(c, true);
    c.expectOp(")");
    c.end();
    return { k: "header", ...ps, line };
  }

  function statement() {
    const st = stmts[si++];
    const first = si === 1;
    const line = st.line;
    const c = new Cursor(st.toks, line, abapSyn);
    const t0 = c.peek();
    if (t0.t === "id" && c.isOp("=", 1)) {
      const tgt = target(c);
      c.next();
      const e = arith(c);
      c.end();
      return { k: "assign", target: tgt, e, line };
    }
    if (t0.t === "fn") return functionalCall(c, line);
    if (t0.t !== "id") throw abapSyn(`"${clip(t0.v)}" is not an ABAP statement.`, line);
    c.next();
    switch (t0.k) {
      case "report":
      case "program": {
        if (!first) throw abapSyn(`${t0.k.toUpperCase()} must be the first statement of the program.`, line);
        if (c.next().t !== "id") throw abapSyn("Program name expected.", line);
        c.end();
        return { k: "nop", line };
      }
      case "data":
        return dataDecl(c, line);
      case "move": {
        const e = arith(c);
        c.expectKw("to");
        const tgt = target(c);
        c.end();
        return { k: "assign", target: tgt, e, line };
      }
      case "clear": {
        const tgt = target(c);
        c.end();
        return { k: "clear", target: tgt, line };
      }
      case "concatenate": {
        const parts = [];
        while (!c.atEnd() && !c.isKw("into")) parts.push(primary(c));
        if (!parts.length) throw abapSyn("CONCATENATE needs at least one operand.", line);
        c.expectKw("into");
        const tgt = charTarget(c);
        let sep = null;
        if (c.isKw("separated")) {
          c.next();
          c.expectKw("by");
          sep = primary(c);
        }
        c.end();
        return { k: "concat", parts, target: tgt, sep, line };
      }
      case "condense": {
        const tgt = charTarget(c);
        let noGaps = false;
        if (c.isKw("no-gaps")) {
          c.next();
          noGaps = true;
        }
        c.end();
        return { k: "condense", target: tgt, noGaps, line };
      }
      case "translate": {
        const tgt = charTarget(c);
        c.expectKw("to");
        const dir = c.next();
        if (dir.t !== "id" || (dir.k !== "upper" && dir.k !== "lower")) throw abapSyn('"UPPER CASE" or "LOWER CASE" expected.', line);
        c.expectKw("case");
        c.end();
        return { k: "translate", target: tgt, upper: dir.k === "upper", line };
      }
      case "replace": {
        let all = false;
        if (c.isKw("all")) {
          c.next();
          c.expectKw("occurrences");
          c.expectKw("of");
          all = true;
        } else if (c.isKw("first")) {
          c.next();
          c.expectKw("occurrence");
          c.expectKw("of");
        }
        const pat = primary(c);
        let tgt;
        let rep;
        if (c.isKw("in")) {
          c.next();
          tgt = charTarget(c);
          c.expectKw("with");
          rep = primary(c);
        } else {
          c.expectKw("with");
          rep = primary(c);
          c.expectKw("into");
          tgt = charTarget(c);
        }
        c.end();
        return { k: "replace", all, pat, rep, target: tgt, line };
      }
      case "if": {
        const branches = [{ cond: cond(c), body: null }];
        c.end();
        const ENDERS = ["elseif", "else", "endif"];
        branches[0].body = block(ENDERS);
        let elseBody = null;
        for (;;) {
          const { st: s2, c: c2, k } = closer();
          if (k === "endif") {
            c2.end();
            break;
          }
          if (elseBody) throw abapSyn(`"${k.toUpperCase()}" after "ELSE" is not allowed.`, s2.line);
          if (k === "elseif") {
            const cc = cond(c2);
            c2.end();
            branches.push({ cond: cc, body: block(ENDERS) });
          } else {
            c2.end();
            elseBody = block(ENDERS);
          }
        }
        return { k: "if", branches, elseBody, line };
      }
      case "case": {
        const subject = arith(c);
        c.end();
        const whens = [];
        let others = null;
        for (;;) {
          if (si >= stmts.length) throw abapSyn('"ENDCASE" is missing.', line);
          const { st: s2, c: c2, k } = closer();
          if (k === "endcase") {
            c2.end();
            break;
          }
          if (k !== "when") throw abapSyn('Only "WHEN" may directly follow "CASE".', s2.line);
          if (others) throw abapSyn('"WHEN OTHERS" must be the last WHEN.', s2.line);
          if (c2.isKw("others")) {
            c2.next();
            c2.end();
            others = block(["when", "endcase"]);
            continue;
          }
          const vals = [arith(c2)];
          while (c2.isKw("or")) {
            c2.next();
            vals.push(arith(c2));
          }
          c2.end();
          whens.push({ vals, body: block(["when", "endcase"]) });
        }
        return { k: "case", subject, whens, others, line };
      }
      case "do": {
        let times = null;
        if (!c.atEnd()) {
          times = arith(c);
          c.expectKw("times");
        }
        c.end();
        const body = block(["enddo"]);
        closer().c.end();
        return { k: "do", times, body, line };
      }
      case "check": {
        const cc = cond(c);
        c.end();
        return { k: "check", cond: cc, line };
      }
      case "exit":
        c.end();
        return { k: "exit", line };
      case "write": {
        let nl = false;
        if (c.isOp("/")) {
          c.next();
          nl = true;
        }
        const e = c.atEnd() ? null : primary(c);
        c.end();
        return { k: "write", nl, e, line };
      }
      case "message": {
        const e = primary(c);
        c.expectKw("type");
        const ty = primary(c);
        c.end();
        return { k: "message", e, ty, line };
      }
      case "raise": {
        c.expectKw("exception");
        c.expectKw("type");
        const cls = c.next();
        if (cls.t !== "id") throw abapSyn("Exception class expected.", line);
        if (!(cls.k.startsWith("cx_") || cls.k.startsWith("zcx_"))) {
          throw new LegacyError("E-4707", `Class "${clip(cls.v).toUpperCase()}" is unknown (exception classes start with CX_).`, line);
        }
        c.end();
        return { k: "raise", cls: cls.v.toUpperCase(), line };
      }
      case "call": {
        c.expectKw("method");
        if (c.peek().t === "fn") return functionalCall(c, line);
        const m = c.next();
        if (m.t !== "id") throw abapSyn("Method name expected.", line);
        checkMethod(m);
        c.expectKw("exporting");
        return { k: "header", ...headerParams(c, false), line };
      }
      case "elseif": case "else": case "endif": case "when": case "endcase": case "enddo":
        throw abapSyn(`Incorrect nesting: "${t0.k.toUpperCase()}" has no opening statement.`, line);
      default:
        throw new LegacyError("E-4708", `Statement "${clip(t0.v).toUpperCase()}" is not defined (or not approved on this 4.6C kernel). Check your spelling.`, line);
    }
  }

  const body = block(null);
  return { body, decls };
}

const roundHalfAway = (x) => Math.sign(x) * Math.round(Math.abs(x)) + 0;
const fmtInt = (n) => (n < 0 ? `${-n}-` : String(n));
function fmtP(n, dec) {
  const a = Math.abs(n);
  const s = dec === null || dec === undefined ? String(Number(a.toPrecision(15))) : a.toFixed(dec);
  return n < 0 ? `${s}-` : s;
}
function abapToNum(val, line) {
  if (val.t === "i" || val.t === "p") return val.v;
  const s = trimSpaces(val.v);
  if (s === "") return 0;
  let m = s;
  let neg = false;
  if (m.endsWith("-")) {
    neg = true;
    m = m.slice(0, -1);
  }
  if (/^[+-]?\d+(?:\.\d+)?$/.test(m)) {
    const n = Number(m);
    return neg ? -n : n;
  }
  throw new LegacyError("E-4706", `Runtime error CONVT_NO_NUMBER (CX_SY_CONVERSION_NO_NUMBER): unable to interpret "${clip(val.v)}" as a number.`, line);
}
function abapChars(val) {
  if (val.t === "c") return rtrimSpaces(val.v);
  if (val.t === "string") return val.v;
  if (val.t === "i") return fmtInt(val.v);
  return fmtP(val.v, val.dec);
}
const abapRaw = (val) => (val.t === "c" || val.t === "string" ? val.v : abapChars(val));
const abapOverflow = (line) => new LegacyError("E-4706", "Runtime error BCD_OVERFLOW (CX_SY_ARITHMETIC_OVERFLOW): overflow during an arithmetic operation.", line);

function abapConvert(meta, val, line) {
  switch (meta.type) {
    case "string":
      return capStr(abapChars(val));
    case "c": {
      let s;
      if (val.t === "i" || val.t === "p") {
        const digits = val.t === "i" ? String(Math.abs(val.v)) : fmtP(Math.abs(val.v), val.dec);
        s = digits + (val.v < 0 ? "-" : " ");
        if (s.length > meta.len && val.v >= 0) s = s.slice(0, -1);
        if (s.length > meta.len) s = "*" + s.slice(s.length - meta.len + 1);
        else s = s.padStart(meta.len, " ");
        if (s.length > meta.len) s = s.slice(0, meta.len);
        return s;
      }
      s = val.v;
      return s.length > meta.len ? s.slice(0, meta.len) : s.padEnd(meta.len, " ");
    }
    case "i": {
      const r = roundHalfAway(abapToNum(val, line));
      if (!Number.isFinite(r) || r < -2147483648 || r > 2147483647) throw abapOverflow(line);
      return r;
    }
    case "p": {
      const x = abapToNum(val, line);
      const f = 10 ** meta.dec;
      const r = roundHalfAway(x * f) / f;
      if (!Number.isFinite(r) || Math.abs(r) >= 10 ** (2 * meta.len - 1 - meta.dec)) throw abapOverflow(line);
      return r;
    }
    default:
      throw new LegacyError("E-4799", `unknown type ${meta.type}`, line);
  }
}
const abapInitial = (meta) => (meta.type === "c" ? " ".repeat(meta.len) : meta.type === "string" ? "" : 0);

function cpCompile(p) {
  const out = [];
  for (let i = 0; i < p.length; i++) {
    const ch = p[i];
    if (ch === "#" && i + 1 < p.length) out.push({ k: "lit", ch: p[++i], exact: true });
    else if (ch === "*") {
      if (!out.length || out[out.length - 1].k !== "star") out.push({ k: "star" });
    } else if (ch === "+") out.push({ k: "one" });
    else out.push({ k: "lit", ch: ch.toLowerCase(), exact: false });
  }
  return out;
}
// Linear-memory, O(n*m) worst-case wildcard matcher (no regex, no exponential backtracking).
function cpMatch(s, pat, tick) {
  let i = 0;
  let j = 0;
  let starJ = -1;
  let starI = 0;
  let work = 0;
  const eq = (c, tok) => tok.k === "one" || (tok.k === "lit" && (tok.exact ? c === tok.ch : c.toLowerCase() === tok.ch));
  while (i < s.length) {
    if (++work % 1024 === 0) tick();
    if (j < pat.length && pat[j].k !== "star" && eq(s[i], pat[j])) {
      i++;
      j++;
    } else if (j < pat.length && pat[j].k === "star") {
      starJ = j++;
      starI = i;
    } else if (starJ >= 0) {
      j = starJ + 1;
      i = ++starI;
    } else return false;
  }
  while (j < pat.length && pat[j].k === "star") j++;
  return j === pat.length;
}

function runAbap(src, rt) {
  const prog = abapParse(abapStatements(abapTokenize(src)));
  const vars = new Map();
  for (const [name, type, len, ro, init] of ABAP_PREDEF) {
    let v = init(rt.req);
    if (type === "c") v = v.padEnd(len, " ");
    vars.set(name, { type, len, dec: 0, ro, val: v });
  }
  for (const [name, meta] of prog.decls) {
    const v = { type: meta.type, len: meta.len, dec: meta.dec, ro: false, val: abapInitial(meta) };
    if (meta.init) {
      rt.line = meta.line;
      v.val = abapConvert(v, meta.init, meta.line);
    }
    vars.set(name, v);
  }
  const HALT = 1;
  const EXIT = 2;
  const CHECK = 3;
  let loopDepth = 0;
  let forceP = false;
  let cur = null;
  const flushWrite = () => {
    if (cur !== null) rt.log(cur);
    cur = null;
  };
  const get = (name) => {
    const v = vars.get(name);
    return { t: v.type, v: v.val, dec: v.dec };
  };
  const setVar = (name, val, line) => {
    const v = vars.get(name);
    v.val = abapConvert(v, val, line);
    if (name === "request-path") rt.rewrite(v.val);
  };
  const setSy = (name, n) => {
    vars.get(name).val = n;
  };

  function ev(n) {
    rt.tick();
    switch (n.k) {
      case "lit":
        return n.v;
      case "var":
        return get(n.name);
      case "strlen":
        return { t: "i", v: abapChars(ev(n.a)).length };
      case "neg": {
        const a = ev(n.a);
        if (a.t === "i") return { t: "i", v: -a.v + 0 };
        return { t: "p", v: -abapToNum(a, n.line), dec: a.t === "p" ? a.dec : null };
      }
      case "bin":
        return arith(n.op, ev(n.a), ev(n.b), n.line);
      default:
        throw new LegacyError("E-4799", `unknown node ${n.k}`, n.line);
    }
  }
  function arith(op, A, B, line) {
    const intCalc = !forceP && A.t === "i" && B.t === "i" && op !== "**";
    const x = abapToNum(A, line);
    const y = abapToNum(B, line);
    const zero = () => new LegacyError("E-4706", "Runtime error COMPUTE_INT_ZERODIVIDE (CX_SY_ZERODIVIDE): division by zero.", line);
    let r;
    switch (op) {
      case "+": r = x + y; break;
      case "-": r = x - y; break;
      case "*": r = x * y; break;
      case "/":
        if (y === 0) {
          if (x !== 0) throw zero();
          r = 0;
        } else r = intCalc ? roundHalfAway(x / y) : x / y;
        break;
      case "div":
      case "mod": {
        if (y === 0) {
          if (x !== 0) throw zero();
          r = 0;
          break;
        }
        const ay = Math.abs(y);
        const m = ((x % ay) + ay) % ay;
        r = op === "mod" ? m : (x - m) / y;
        break;
      }
      case "**": r = Math.pow(x, y); break;
      default:
        throw new LegacyError("E-4799", `unknown operator ${op}`, line);
    }
    if (!Number.isFinite(r)) throw abapOverflow(line);
    if (intCalc) {
      if (r < -2147483648 || r > 2147483647) throw abapOverflow(line);
      return { t: "i", v: r + 0 };
    }
    return { t: "p", v: r + 0, dec: null };
  }
  function cmpVals(a, b, line) {
    const numA = a.t === "i" || a.t === "p";
    const numB = b.t === "i" || b.t === "p";
    let x;
    let y;
    if (numA || numB) {
      x = abapToNum(a, line);
      y = abapToNum(b, line);
    } else if (a.t === "c" && b.t === "c") {
      const len = Math.max(a.v.length, b.v.length);
      x = a.v.padEnd(len, " ");
      y = b.v.padEnd(len, " ");
    } else {
      x = abapChars(a);
      y = abapChars(b);
    }
    return x < y ? -1 : x > y ? 1 : 0;
  }
  function test(n) {
    rt.tick();
    switch (n.k) {
      case "or": return test(n.a) || test(n.b);
      case "and": return test(n.a) && test(n.b);
      case "not": return !test(n.a);
      case "initial": {
        const v = ev(n.a);
        const r = v.t === "c" ? trimSpaces(v.v) === "" : v.t === "string" ? v.v === "" : v.v === 0;
        return n.neg ? !r : r;
      }
      case "cmp": return compare(n.op, ev(n.a), ev(n.b), n.line);
      default:
        throw new LegacyError("E-4799", `unknown condition ${n.k}`, null);
    }
  }
  function compare(op, a, b, line) {
    switch (op) {
      case "eq": return cmpVals(a, b, line) === 0;
      case "ne": return cmpVals(a, b, line) !== 0;
      case "lt": return cmpVals(a, b, line) < 0;
      case "gt": return cmpVals(a, b, line) > 0;
      case "le": return cmpVals(a, b, line) <= 0;
      case "ge": return cmpVals(a, b, line) >= 0;
      case "co":
      case "cn": {
        const s = abapRaw(a);
        const set = new Set(abapRaw(b));
        let k = 0;
        while (k < s.length && set.has(s[k])) k++;
        setSy("sy-fdpos", k);
        return (k === s.length) === (op === "co");
      }
      case "ca":
      case "na": {
        const s = abapRaw(a);
        const set = new Set(abapRaw(b));
        let k = 0;
        while (k < s.length && !set.has(s[k])) k++;
        setSy("sy-fdpos", k);
        return (k < s.length) === (op === "ca");
      }
      case "cs":
      case "ns": {
        const s = abapChars(a);
        const f = abapChars(b);
        const idx = f === "" ? 0 : s.toLowerCase().indexOf(f.toLowerCase());
        setSy("sy-fdpos", idx < 0 ? s.length : idx);
        return (idx >= 0) === (op === "cs");
      }
      case "cp":
      case "np":
        return cpMatch(abapChars(a), cpCompile(abapChars(b)), rt.tick) === (op === "cp");
      default:
        throw new LegacyError("E-4799", `unknown comparison ${op}`, line);
    }
  }

  function run(list) {
    for (const s of list) {
      const r = exec(s);
      if (r) return r;
    }
    return 0;
  }
  function exec(s) {
    rt.line = s.line;
    rt.tick();
    switch (s.k) {
      case "nop":
        return 0;
      case "assign": {
        // ABAP's calculation type also considers the result field: p = 10 / 3 is packed.
        forceP = vars.get(s.target).type === "p";
        try {
          setVar(s.target, ev(s.e), s.line);
        } finally {
          forceP = false;
        }
        return 0;
      }
      case "clear": {
        const v = vars.get(s.target);
        v.val = abapInitial(v);
        return 0;
      }
      case "concat": {
        const parts = s.parts.map((e) => abapChars(ev(e)));
        let sep = "";
        if (s.sep) {
          const sv = ev(s.sep);
          sep = sv.t === "c" ? sv.v : abapChars(sv);
        }
        let out = parts.join(sep);
        let rc = 0;
        if (out.length > L.value) {
          out = out.slice(0, L.value);
          rc = 4;
        }
        const v = vars.get(s.target);
        if (v.type === "c" && out.length > v.len) rc = 4;
        setVar(s.target, { t: "string", v: out }, s.line);
        setSy("sy-subrc", rc);
        return 0;
      }
      case "condense": {
        const src2 = vars.get(s.target).val;
        let out = "";
        let pendingSpace = false;
        for (const ch of src2) {
          if (ch === " ") {
            pendingSpace = out.length > 0;
            continue;
          }
          if (pendingSpace && !s.noGaps) out += " ";
          pendingSpace = false;
          out += ch;
        }
        setVar(s.target, { t: "string", v: out }, s.line);
        return 0;
      }
      case "translate": {
        const v = vars.get(s.target).val;
        setVar(s.target, { t: "string", v: s.upper ? v.toUpperCase() : v.toLowerCase() }, s.line);
        return 0;
      }
      case "replace": {
        const v = vars.get(s.target);
        const pat = abapChars(ev(s.pat));
        const rep = abapChars(ev(s.rep));
        if (pat === "") {
          throw new LegacyError("E-4706", "Runtime error REPLACE_INFINITE_LOOP (CX_SY_REPLACE_INFINITE_LOOP): the search pattern is empty.", s.line);
        }
        const r = literalReplace(v.val, pat, rep, s.all ? -1 : 1, false);
        let rc = r.n > 0 ? 0 : 4;
        if (v.type === "c" && rtrimSpaces(r.s).length > v.len) rc = 2;
        setVar(s.target, { t: "string", v: r.s }, s.line);
        setSy("sy-subrc", rc);
        return 0;
      }
      case "if":
        for (const br of s.branches) if (test(br.cond)) return run(br.body);
        return s.elseBody ? run(s.elseBody) : 0;
      case "case": {
        const v = ev(s.subject);
        for (const w of s.whens) for (const e of w.vals) if (cmpVals(v, ev(e), s.line) === 0) return run(w.body);
        return s.others ? run(s.others) : 0;
      }
      case "do": {
        const n = s.times ? roundHalfAway(abapToNum(ev(s.times), s.line)) : Infinity;
        const idx = vars.get("sy-index");
        const saved = idx.val;
        loopDepth++;
        try {
          for (let k = 1; k <= n; k++) {
            rt.tick();
            idx.val = k;
            const r = run(s.body);
            if (r === EXIT) break;
            if (r === HALT) return HALT;
          }
        } finally {
          loopDepth--;
          idx.val = saved;
        }
        return 0;
      }
      case "check":
        if (test(s.cond)) return 0;
        return loopDepth > 0 ? CHECK : HALT;
      case "exit":
        return loopDepth > 0 ? EXIT : HALT;
      case "write": {
        const v = s.e ? ev(s.e) : null;
        const text = v === null ? "" : v.t === "c" ? rtrimSpaces(v.v) : abapChars(v);
        if (s.nl || cur === null) {
          if (cur !== null) rt.log(cur);
          cur = text;
        } else cur = capStr(cur === "" ? text : `${cur} ${text}`);
        return 0;
      }
      case "message": {
        const text = abapChars(ev(s.e));
        const ty = trimSpaces(abapChars(ev(s.ty))).toUpperCase();
        flushWrite();
        if (ty === "E" || ty === "A" || ty === "X") {
          rt.reject(text, "E-4720");
          return HALT;
        }
        if (ty === "I" || ty === "S" || ty === "W") {
          rt.log(`${ty}: ${text}`);
          return 0;
        }
        throw new LegacyError("E-4706", `Runtime error MESSAGE_TYPE_UNKNOWN: message type "${clip(ty)}" is unknown (use I, S, W, E, A or X).`, s.line);
      }
      case "raise":
        flushWrite();
        rt.reject(`${s.cls}: An exception with the type ${s.cls} occurred, but was neither handled locally nor declared in a RAISING clause`, "E-4720");
        return HALT;
      case "header":
        rt.addHeader(abapChars(ev(s.name)), abapChars(ev(s.value)));
        setSy("sy-subrc", 0);
        return 0;
      default:
        throw new LegacyError("E-4799", `unknown statement ${s.k}`, s.line);
    }
  }

  try {
    run(prog.body);
  } finally {
    flushWrite();
  }
}

/** Run an ABAP (R/3 4.6C subset) middleware report. Never throws. */
export function runAbapMiddleware(script, ctx = {}) {
  return execute("abap", script, ctx, runAbap);
}

// ============================================================================
// 3. ColdFusion Markup Language (Allaire ColdFusion 4.5)
// ============================================================================

export const CFML_SAMPLE = `<!--- Application.cfm request policy -- Allaire ColdFusion 4.5, Y2K compliant(ish) --->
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
<cfoutput>Policy ##1999 evaluated for #verb# #CGI.PATH_INFO# on #stamp#</cfoutput>`;

const cfSyn = (msg, line) => new LegacyError("E-4702", msg, line);
const cfRt = (msg, line) => new LegacyError("E-4706", msg, line);
const CF_TS = "{ts '1999-12-31 23:59:59'}";
const CF_MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
const CF_DAYS = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
const CF_WORDS = new Set(["and", "or", "not", "xor", "eq", "neq", "gt", "lt", "gte", "lte", "ge", "le", "is", "contains", "does", "mod"]);

function cfStr(v) {
  if (v === true) return "YES";
  if (v === false) return "NO";
  if (typeof v === "number") return Number.isInteger(v) ? String(v) : String(Number(v.toPrecision(12)));
  return v;
}
function cfNumMaybe(v) {
  if (typeof v === "number") return v;
  if (typeof v === "boolean") return null;
  return isNumStr(v) ? Number(v.trim()) : null;
}
function cfNum(v, line) {
  if (typeof v === "boolean") return v ? 1 : 0;
  const n = cfNumMaybe(v);
  if (n !== null) return n;
  const l = v.trim().toLowerCase();
  if (l === "yes" || l === "true") return 1;
  if (l === "no" || l === "false") return 0;
  throw cfRt(`The value "${clip(v)}" cannot be converted to a number.`, line);
}
function cfBool(v, line) {
  if (typeof v === "boolean") return v;
  if (typeof v === "number") return v !== 0;
  const l = v.trim().toLowerCase();
  if (l === "yes" || l === "true") return true;
  if (l === "no" || l === "false") return false;
  const n = cfNumMaybe(v);
  if (n !== null) return n !== 0;
  throw cfRt(`The value "${clip(v)}" cannot be converted to a boolean.`, line);
}
function cfInt(v, line) {
  const n = cfNum(v, line);
  if (!Number.isFinite(n)) throw cfRt(`The value "${clip(cfStr(v))}" is not an integer.`, line);
  return Math.trunc(n);
}
function cfCompare(a, b) {
  let x = cfNumMaybe(a);
  let y = cfNumMaybe(b);
  if (x === null && typeof a === "boolean" && y !== null) x = a ? 1 : 0;
  if (y === null && typeof b === "boolean" && x !== null) y = b ? 1 : 0;
  if (x !== null && y !== null) return x < y ? -1 : x > y ? 1 : 0;
  const sa = cfStr(a).toLowerCase();
  const sb = cfStr(b).toLowerCase();
  return sa < sb ? -1 : sa > sb ? 1 : 0;
}
function cfList(s, delims) {
  const set = new Set(delims);
  const parts = [];
  let cur = "";
  for (const ch of s) {
    if (set.has(ch)) {
      if (cur) parts.push(cur);
      cur = "";
    } else cur += ch;
  }
  if (cur) parts.push(cur);
  return parts;
}
function cfDate(v, line) {
  const s = cfStr(v).trim();
  let m = /^\{ts '(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2})'\}$/.exec(s);
  let dt = null;
  if (m) dt = { y: +m[1], mo: +m[2], d: +m[3], h: +m[4], mi: +m[5], s: +m[6] };
  else if ((m = /^(\d{1,2})\/(\d{1,2})\/(\d{2}|\d{4})$/.exec(s))) {
    let y = +m[3];
    if (m[3].length === 2) y += y < 30 ? 2000 : 1900;
    dt = { y, mo: +m[1], d: +m[2], h: 0, mi: 0, s: 0 };
  }
  if (!dt || dt.mo < 1 || dt.mo > 12 || dt.d < 1 || dt.d > 31 || dt.h > 23 || dt.mi > 59 || dt.s > 59) {
    throw cfRt(`The value "${clip(s)}" could not be converted to a date.`, line);
  }
  return dt;
}
const pad2 = (n) => String(n).padStart(2, "0");
function cfDateFormat(dt, mask) {
  let out = "";
  const wd = new Date(Date.UTC(dt.y, dt.mo - 1, dt.d)).getUTCDay();
  for (let i = 0; i < mask.length;) {
    const lc = mask[i].toLowerCase();
    if (lc !== "d" && lc !== "m" && lc !== "y") {
      out += mask[i++];
      continue;
    }
    let j = i;
    while (j < mask.length && mask[j].toLowerCase() === lc) j++;
    const n = j - i;
    i = j;
    if (lc === "d") out += n === 1 ? dt.d : n === 2 ? pad2(dt.d) : n === 3 ? CF_DAYS[wd].slice(0, 3) : CF_DAYS[wd];
    else if (lc === "m") out += n === 1 ? dt.mo : n === 2 ? pad2(dt.mo) : n === 3 ? CF_MONTHS[dt.mo - 1].slice(0, 3) : CF_MONTHS[dt.mo - 1];
    else out += n === 1 ? String(dt.y % 100) : n === 2 ? pad2(dt.y % 100) : String(dt.y);
  }
  return out;
}
function cfTimeFormat(dt, mask) {
  let out = "";
  for (let i = 0; i < mask.length;) {
    const ch = mask[i];
    if (!"hHmst".includes(ch)) {
      out += ch;
      i++;
      continue;
    }
    let j = i;
    while (j < mask.length && mask[j] === ch) j++;
    const n = j - i;
    i = j;
    const h12 = dt.h % 12 === 0 ? 12 : dt.h % 12;
    const val = ch === "h" ? h12 : ch === "H" ? dt.h : ch === "m" ? dt.mi : ch === "s" ? dt.s : null;
    if (val !== null) out += n >= 2 ? pad2(val) : String(val);
    else out += n >= 2 ? (dt.h < 12 ? "AM" : "PM") : dt.h < 12 ? "A" : "P";
  }
  return out;
}
const cfPosInt = (v, fn, pos, line) => {
  const n = cfInt(v, line);
  if (n < 1) throw cfRt(`Parameter ${pos} of function ${fn}, which is now ${n}, must be a positive integer.`, line);
  return n;
};
const cfFn = (min, max, fn) => ({ min, max, fn });
function cfFind(a, line, ci, fnName) {
  let sub = cfStr(a[0]);
  let s = cfStr(a[1]);
  const start = a.length > 2 ? cfPosInt(a[2], fnName, 3, line) : 1;
  if (ci) {
    sub = sub.toLowerCase();
    s = s.toLowerCase();
  }
  if (!sub) return 0;
  return s.indexOf(sub, start - 1) + 1;
}
const CF_FUNCS = new Map([
  ["len", cfFn(1, 1, (a) => cfStr(a[0]).length)],
  ["left", cfFn(2, 2, (a, line) => cfStr(a[0]).slice(0, cfPosInt(a[1], "LEFT", 2, line)))],
  ["right", cfFn(2, 2, (a, line) => {
    const s = cfStr(a[0]);
    return s.slice(Math.max(0, s.length - cfPosInt(a[1], "RIGHT", 2, line)));
  })],
  ["mid", cfFn(3, 3, (a, line) => {
    const st = cfPosInt(a[1], "MID", 2, line);
    const n = cfInt(a[2], line);
    if (n < 0) throw cfRt(`Parameter 3 of function MID, which is now ${n}, must be a non-negative integer.`, line);
    return cfStr(a[0]).substr(st - 1, n);
  })],
  ["ucase", cfFn(1, 1, (a) => cfStr(a[0]).toUpperCase())],
  ["lcase", cfFn(1, 1, (a) => cfStr(a[0]).toLowerCase())],
  ["trim", cfFn(1, 1, (a) => cfStr(a[0]).trim())],
  ["reverse", cfFn(1, 1, (a) => [...cfStr(a[0])].reverse().join(""))],
  ["find", cfFn(2, 3, (a, line) => cfFind(a, line, false, "FIND"))],
  ["findnocase", cfFn(2, 3, (a, line) => cfFind(a, line, true, "FINDNOCASE"))],
  ["replace", cfFn(3, 4, (a, line) => {
    const scope = a.length > 3 ? cfStr(a[3]).trim().toLowerCase() : "one";
    if (scope !== "one" && scope !== "all") throw cfRt('Parameter 4 of function REPLACE must be "ONE" or "ALL".', line);
    return literalReplace(cfStr(a[0]), cfStr(a[1]), cfStr(a[2]), scope === "all" ? -1 : 1, false).s;
  })],
  ["listlen", cfFn(1, 2, (a) => cfList(cfStr(a[0]), a.length > 1 ? cfStr(a[1]) : ",").length)],
  ["listgetat", cfFn(2, 3, (a, line) => {
    const items = cfList(cfStr(a[0]), a.length > 2 ? cfStr(a[2]) : ",");
    const pos = cfInt(a[1], line);
    if (pos < 1 || pos > items.length) throw cfRt(`In function ListGetAt(list, index), the value of index, ${pos}, is not a valid as the first argument (this list has ${items.length} elements). Valid indexes are in the range 1 through the number of elements in the list.`, line);
    return items[pos - 1];
  })],
  ["now", cfFn(0, 0, () => CF_TS)],
  ["dateformat", cfFn(1, 2, (a, line) => cfDateFormat(cfDate(a[0], line), a.length > 1 ? cfStr(a[1]) : "dd-mmm-yy"))],
  ["timeformat", cfFn(1, 2, (a, line) => cfTimeFormat(cfDate(a[0], line), a.length > 1 ? cfStr(a[1]) : "hh:mm tt"))],
  ["isnumeric", cfFn(1, 1, (a) => cfNumMaybe(a[0]) !== null)],
  ["isdefined", cfFn(1, 1, (a, line, env) => env.isDefined(cfStr(a[0])))],
]);

function cfCompile(src) {
  const nest = makeNester(cfSyn);
  const nlPos = [];
  for (let i = 0; i < src.length; i++) if (src[i] === "\n") nlPos.push(i);
  const lineAt = (pos) => {
    let lo = 0;
    let hi = nlPos.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (nlPos[mid] < pos) lo = mid + 1;
      else hi = mid;
    }
    return lo + 1;
  };

  // ---- expression tokenizer & parser ------------------------------------------
  function tokenize(s, line0) {
    const toks = [];
    let i = 0;
    let line = line0;
    const idRe = /[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*/y;
    const numRe = /\d+(?:\.\d+)?/y;
    while (i < s.length) {
      const c = s[i];
      if (c === "\n") {
        line++;
        i++;
        continue;
      }
      if (c === " " || c === "\t" || c === "\r") {
        i++;
        continue;
      }
      if (c === '"' || c === "'") {
        let j = i + 1;
        let out = "";
        const startLine = line;
        for (;;) {
          if (j >= s.length) throw cfSyn("Invalid CFML construct: unterminated string literal.", startLine);
          if (s[j] === c) {
            if (s[j + 1] === c) {
              out += c;
              j += 2;
              continue;
            }
            break;
          }
          if (s[j] === "\n") line++;
          out += s[j++];
        }
        toks.push({ t: "str", v: out, k: "", line: startLine });
        i = j + 1;
        continue;
      }
      if (c >= "0" && c <= "9") {
        numRe.lastIndex = i;
        const m = numRe.exec(s);
        toks.push({ t: "num", v: Number(m[0]), k: "", line });
        i = numRe.lastIndex;
        continue;
      }
      if ((c >= "A" && c <= "Z") || (c >= "a" && c <= "z") || c === "_") {
        idRe.lastIndex = i;
        const m = idRe.exec(s);
        toks.push({ t: "id", v: m[0], k: m[0].toLowerCase(), line });
        i = idRe.lastIndex;
        continue;
      }
      if ("&+-*/\\^(),".includes(c)) {
        toks.push({ t: "op", v: c, k: "", line });
        i++;
        continue;
      }
      if (c === "=") throw cfSyn("Invalid CFML construct: '=' is not a comparison operator in ColdFusion 4.5; use EQ or IS.", line);
      if (c === "<" || c === ">" || c === "!") {
        throw cfSyn(`Invalid CFML construct: '${c}' is not a CFML operator; use LT, GT, LTE, GTE or NEQ.`, line);
      }
      throw cfSyn(`Invalid CFML construct: unexpected character '${clip(c)}'.`, line);
    }
    return toks;
  }

  function parseExpr(text, line) {
    const c = new Cursor(tokenize(text, line), line, cfSyn);
    if (c.atEnd()) throw cfSyn("Invalid CFML construct: empty expression.", line);
    const e = expr(c);
    if (!c.atEnd()) throw cfSyn(`Invalid CFML construct found near "${clip(c.peek().v)}".`, c.peek().line);
    return e;
  }
  const expr = (c) => nest(() => orE(c), c.peek().line);
  function orE(c) {
    let a = andE(c);
    while (c.isKw("or") || c.isKw("xor")) {
      const t = c.next();
      a = { k: t.k, a, b: andE(c), line: t.line };
    }
    return a;
  }
  function andE(c) {
    let a = notE(c);
    while (c.isKw("and")) {
      const t = c.next();
      a = { k: "and", a, b: notE(c), line: t.line };
    }
    return a;
  }
  function notE(c) {
    if (c.isKw("not")) {
      const t = c.next();
      return nest(() => ({ k: "not", a: notE(c), line: t.line }), t.line);
    }
    return cmpE(c);
  }
  function cmpOp(c) {
    const w = (o) => {
      const t = c.peek(o);
      return t.t === "id" ? t.k : "";
    };
    switch (w(0)) {
      case "eq": case "equal": return { op: "eq", n: 1 };
      case "is": return w(1) === "not" ? { op: "neq", n: 2 } : { op: "eq", n: 1 };
      case "neq": return { op: "neq", n: 1 };
      case "not": return w(1) === "equal" ? { op: "neq", n: 2 } : null;
      case "gt": return { op: "gt", n: 1 };
      case "gte": case "ge": return { op: "gte", n: 1 };
      case "lt": return { op: "lt", n: 1 };
      case "lte": case "le": return { op: "lte", n: 1 };
      case "greater":
        if (w(1) !== "than") return null;
        return w(2) === "or" && w(3) === "equal" && w(4) === "to" ? { op: "gte", n: 5 } : { op: "gt", n: 2 };
      case "less":
        if (w(1) !== "than") return null;
        return w(2) === "or" && w(3) === "equal" && w(4) === "to" ? { op: "lte", n: 5 } : { op: "lt", n: 2 };
      case "contains": return { op: "contains", n: 1 };
      case "does": return w(1) === "not" && w(2) === "contain" ? { op: "ncontains", n: 3 } : null;
      default: return null;
    }
  }
  function cmpE(c) {
    let a = catE(c);
    for (;;) {
      const op = cmpOp(c);
      if (!op) return a;
      const t = c.peek();
      c.i += op.n;
      a = { k: "cmp", op: op.op, a, b: catE(c), line: t.line };
    }
  }
  const binLoop = (c, sub, test) => {
    let a = sub(c);
    for (;;) {
      const t = c.peek();
      const op = test(t);
      if (!op) return a;
      c.next();
      a = { k: "bin", op, a, b: sub(c), line: t.line };
    }
  };
  const opIs = (...ops) => (t) => (t.t === "op" && ops.includes(t.v) ? t.v : null);
  const catE = (c) => binLoop(c, addE, opIs("&"));
  const addE = (c) => binLoop(c, modE, opIs("+", "-"));
  const modE = (c) => binLoop(c, idivE, (t) => (t.t === "id" && t.k === "mod" ? "mod" : null));
  const idivE = (c) => binLoop(c, mulE, opIs("\\"));
  const mulE = (c) => binLoop(c, unE, opIs("*", "/"));
  function unE(c) {
    if (c.isOp("-")) {
      const t = c.next();
      return nest(() => ({ k: "neg", a: unE(c), line: t.line }), t.line);
    }
    if (c.isOp("+")) {
      const t = c.next();
      return nest(() => unE(c), t.line);
    }
    return powE(c);
  }
  function powE(c) {
    let a = primary(c);
    while (c.isOp("^")) {
      const t = c.next();
      const rhs = () => {
        if (c.isOp("-")) {
          const u = c.next();
          return nest(() => ({ k: "neg", a: rhs(), line: u.line }), u.line);
        }
        return primary(c);
      };
      a = { k: "bin", op: "^", a, b: rhs(), line: t.line };
    }
    return a;
  }
  function primary(c) {
    const t = c.next();
    if (t.t === "num") return { k: "lit", v: t.v };
    if (t.t === "str") return t.v.includes("#") ? { k: "tpl", tpl: parseTemplate(t.v, t.line) } : { k: "lit", v: capStr(t.v) };
    if (t.t === "op" && t.v === "(") {
      const e = expr(c);
      c.expectOp(")");
      return e;
    }
    if (t.t === "id") {
      if (c.isOp("(")) {
        c.next();
        const args = [];
        if (!c.isOp(")")) {
          for (;;) {
            args.push(expr(c));
            if (c.isOp(",")) {
              c.next();
              continue;
            }
            break;
          }
        }
        c.expectOp(")");
        const fn = t.k.includes(".") ? null : CF_FUNCS.get(t.k);
        if (!fn) throw new LegacyError("E-4707", `Function ${clip(t.v)} is not supported by the ColdFusion 4.5 runtime.`, t.line);
        if (args.length < fn.min || args.length > fn.max) {
          const want = fn.min === fn.max ? `${fn.min}` : `${fn.min} to ${fn.max}`;
          throw cfSyn(`Parameter validation error for function ${t.v.toUpperCase()}: the function takes ${want} parameter(s).`, t.line);
        }
        return { k: "call", fn, name: t.v.toUpperCase(), args, line: t.line };
      }
      if (CF_WORDS.has(t.k)) throw cfSyn(`Invalid CFML construct: reserved word ${t.v.toUpperCase()} used as an operand.`, t.line);
      if (t.k === "true") return { k: "lit", v: true };
      if (t.k === "false") return { k: "lit", v: false };
      return { k: "var", name: t.k, display: t.v.toUpperCase(), line: t.line };
    }
    throw cfSyn(`Invalid CFML construct found near "${clip(t.v)}".`, t.line);
  }

  // #expr# interpolation; "##" is a literal '#'.
  function parseTemplate(s, line0) {
    return nest(() => {
      const parts = [];
      let buf = "";
      let line = line0;
      for (let i = 0; i < s.length;) {
        const ch = s[i];
        if (ch !== "#") {
          if (ch === "\n") line++;
          buf += ch;
          i++;
          continue;
        }
        if (s[i + 1] === "#") {
          buf += "#";
          i += 2;
          continue;
        }
        let j = i + 1;
        let q = null;
        for (; j < s.length; j++) {
          const d = s[j];
          if (q) {
            if (d === q) {
              if (s[j + 1] === q) j++;
              else q = null;
            }
          } else if (d === '"' || d === "'") q = d;
          else if (d === "#") break;
        }
        if (j >= s.length) throw cfSyn("Invalid CFML construct: an unmatched # was found. Use ## to output a literal #.", line);
        if (buf) parts.push(buf);
        buf = "";
        parts.push({ expr: parseExpr(s.slice(i + 1, j), line) });
        for (let k = i; k < j; k++) if (s[k] === "\n") line++;
        i = j + 1;
      }
      if (buf) parts.push(buf);
      return parts;
    }, line0);
  }

  // ---- tag lexer --------------------------------------------------------------
  const nodes = [];
  {
    const n = src.length;
    const isLetter = (ch) => (ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z");
    let i = 0;
    let textStart = 0;
    const flushText = (end) => {
      if (end > textStart) nodes.push({ k: "text", v: src.slice(textStart, end), line: lineAt(textStart) });
    };
    const readName = (from) => {
      let j = from;
      while (j < n && isLetter(src[j])) j++;
      return j;
    };
    while (i < n) {
      const lt = src.indexOf("<", i);
      if (lt < 0) break;
      i = lt;
      if (src.startsWith("<!---", i)) {
        flushText(i);
        let depth = 1;
        let j = i + 5;
        while (j < n && depth > 0) {
          if (src.startsWith("<!---", j)) {
            depth++;
            j += 5;
          } else if (src.startsWith("--->", j)) {
            depth--;
            j += 4;
          } else j++;
        }
        if (depth > 0) throw cfSyn("Invalid CFML construct: unterminated <!--- comment.", lineAt(i));
        i = textStart = j;
        continue;
      }
      const head = src.slice(i, i + 4).toLowerCase();
      if (head === "</cf") {
        flushText(i);
        const e = readName(i + 4);
        let j = e;
        while (j < n && /\s/.test(src[j])) j++;
        if (src[j] !== ">") throw cfSyn(`Invalid CFML construct: malformed end tag </cf${clip(src.slice(i + 4, e))}.`, lineAt(i));
        nodes.push({ k: "close", name: "cf" + src.slice(i + 4, e).toLowerCase(), line: lineAt(i) });
        i = textStart = j + 1;
        continue;
      }
      if (head.startsWith("<cf") && isLetter(src[i + 3] || "")) {
        flushText(i);
        const e = readName(i + 3);
        const name = "cf" + src.slice(i + 3, e).toLowerCase();
        let j = e;
        let q = null;
        for (; j < n; j++) {
          const ch = src[j];
          if (q) {
            if (ch === q) {
              if (src[j + 1] === q) j++;
              else q = null;
            }
          } else if (ch === '"' || ch === "'") q = ch;
          else if (ch === ">") break;
        }
        if (j >= n) throw cfSyn(`Invalid CFML construct: the tag <${name}> is not closed with '>'.`, lineAt(i));
        let body = src.slice(e, j);
        const trimmed = body.trimEnd();
        const selfClose = trimmed.endsWith("/");
        if (selfClose) body = trimmed.slice(0, -1);
        nodes.push({ k: "open", name, body, selfClose, line: lineAt(i), bodyLine: lineAt(e) });
        i = textStart = j + 1;
        continue;
      }
      i++;
    }
    flushText(n);
  }

  // ---- tree builder -----------------------------------------------------------
  function parseAttrs(nd) {
    const attrs = new Map();
    const b = nd.body;
    const nameRe = /[A-Za-z_][\w-]*/y;
    let i = 0;
    for (;;) {
      while (i < b.length && /\s/.test(b[i])) i++;
      if (i >= b.length) break;
      nameRe.lastIndex = i;
      const m = nameRe.exec(b);
      if (!m) throw cfSyn(`Attribute validation error for tag <${nd.name}>: invalid syntax near "${clip(b.slice(i, i + 20))}".`, nd.line);
      const name = m[0].toLowerCase();
      i = nameRe.lastIndex;
      while (i < b.length && /\s/.test(b[i])) i++;
      if (b[i] !== "=") throw cfSyn(`Attribute validation error for tag <${nd.name}>: attribute ${name.toUpperCase()} requires a value.`, nd.line);
      i++;
      while (i < b.length && /\s/.test(b[i])) i++;
      let val = "";
      const q = b[i];
      if (q === '"' || q === "'") {
        let j = i + 1;
        for (;;) {
          if (j >= b.length) throw cfSyn(`Attribute validation error for tag <${nd.name}>: unterminated value.`, nd.line);
          if (b[j] === q) {
            if (b[j + 1] === q) {
              val += q;
              j += 2;
              continue;
            }
            break;
          }
          val += b[j++];
        }
        i = j + 1;
      } else {
        while (i < b.length && !/\s/.test(b[i])) val += b[i++];
      }
      if (attrs.has(name)) throw cfSyn(`Attribute validation error for tag <${nd.name}>: duplicate attribute ${name.toUpperCase()}.`, nd.line);
      attrs.set(name, val);
    }
    return attrs;
  }
  const need = (nd, attrs, ...names) => {
    const missing = names.filter((x) => !attrs.has(x));
    if (missing.length) {
      throw cfSyn(`Attribute validation error for tag ${nd.name.toUpperCase()}: the tag requires the attribute(s): ${missing.join(",").toUpperCase()}.`, nd.line);
    }
  };
  const tplAttr = (nd, attrs, name) => (attrs.has(name) ? parseTemplate(attrs.get(name), nd.line) : null);

  let ni = 0;
  function seq(ctx, inOut, loopDepth, openLine) {
    const out = [];
    while (ni < nodes.length) {
      const nd = nodes[ni];
      if (nd.k === "text") {
        ni++;
        out.push(inOut ? { k: "otext", tpl: parseTemplate(nd.v, nd.line), line: nd.line } : { k: "text", v: nd.v, line: nd.line });
        continue;
      }
      if (nd.k === "close") {
        if (nd.name === ctx) return out;
        throw cfSyn(`Context validation error for tag ${nd.name.toUpperCase()}: the end tag </${nd.name}> on line ${nd.line} has no matching start tag.`, nd.line);
      }
      if (nd.name === "cfelse" || nd.name === "cfelseif") {
        if (ctx === "cfif") return out;
        throw cfSyn(`Context validation error for tag ${nd.name.toUpperCase()}: it must be nested directly inside <cfif>.`, nd.line);
      }
      ni++;
      out.push(nest(() => tag(nd, inOut, loopDepth), nd.line));
    }
    if (ctx) throw cfSyn(`Context validation error for tag ${ctx.toUpperCase()}: the start tag on line ${openLine} must have a matching end tag.`, openLine);
    return out;
  }
  const closeOf = (name) => {
    ni++;
    return name;
  };
  function tag(nd, inOut, loopDepth) {
    const line = nd.line;
    switch (nd.name) {
      case "cfset": {
        const b = nd.body;
        let q = null;
        let eq = -1;
        for (let i = 0; i < b.length; i++) {
          const ch = b[i];
          if (q) {
            if (ch === q) q = null;
          } else if (ch === '"' || ch === "'") q = ch;
          else if (ch === "=") {
            eq = i;
            break;
          }
        }
        if (eq < 0) return { k: "set", name: null, e: parseExpr(b, nd.bodyLine), line };
        const lhs = b.slice(0, eq).trim();
        if (!/^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?$/.test(lhs)) {
          throw cfSyn(`Invalid CFML construct: "${clip(lhs)}" is not a valid variable name for <cfset>.`, line);
        }
        let name = lhs.toLowerCase();
        if (name.includes(".")) {
          const [scope, rest] = name.split(".");
          if (scope === "variables") name = rest;
          else if (scope === "cgi") throw cfSyn("CGI variables are read-only.", line);
          else throw new LegacyError("E-4708", `Scope ${scope.toUpperCase()} and structures require ColdFusion 5 (budget request pending).`, line);
        }
        return { k: "set", name, e: parseExpr(b.slice(eq + 1), nd.bodyLine), line };
      }
      case "cfif": {
        const branches = [{ cond: parseExpr(nd.body, nd.bodyLine), body: seq("cfif", inOut, loopDepth, line) }];
        let elseBody = null;
        for (;;) {
          const t = nodes[ni];
          if (t.k === "close") {
            closeOf(t.name);
            break;
          }
          if (elseBody) throw cfSyn(`Context validation error for tag ${t.name.toUpperCase()}: it may not follow <cfelse>.`, t.line);
          ni++;
          if (t.name === "cfelseif") branches.push({ cond: parseExpr(t.body, t.bodyLine), body: seq("cfif", inOut, loopDepth, line) });
          else elseBody = seq("cfif", inOut, loopDepth, line);
        }
        return { k: "if", branches, elseBody, line };
      }
      case "cfloop": {
        if (nd.selfClose) throw cfSyn("Context validation error for tag CFLOOP: it requires a matching </cfloop>.", line);
        const attrs = parseAttrs(nd);
        let node;
        if (attrs.has("list") || attrs.has("query") || attrs.has("collection")) {
          throw new LegacyError("E-4708", "Only index (from/to) and condition loops are approved; list and query loops need an Allaire Spectra licence.", line);
        }
        if (attrs.has("condition")) {
          let raw = attrs.get("condition").trim();
          if (raw.length > 1 && raw.startsWith("#") && raw.endsWith("#")) raw = raw.slice(1, -1);
          node = { k: "while", cond: parseExpr(raw, line), line };
        } else if (attrs.has("index") || attrs.has("from") || attrs.has("to")) {
          need(nd, attrs, "index", "from", "to");
          const idx = attrs.get("index").trim().toLowerCase();
          if (!/^[a-z_][a-z0-9_]*$/.test(idx)) throw cfSyn(`Attribute validation error for tag CFLOOP: INDEX "${clip(idx)}" is not a variable name.`, line);
          node = { k: "for", index: idx, from: tplAttr(nd, attrs, "from"), to: tplAttr(nd, attrs, "to"), step: tplAttr(nd, attrs, "step"), line };
        } else {
          throw new LegacyError("E-4708", "Only index (from/to) and condition loops are approved; list and query loops need an Allaire Spectra licence.", line);
        }
        node.body = seq("cfloop", inOut, loopDepth + 1, line);
        closeOf("cfloop");
        return node;
      }
      case "cfoutput": {
        if (inOut) throw cfSyn("Invalid tag nesting configuration: a nested <cfoutput> requires a GROUP attribute (and a query, and a reason).", line);
        if (nd.selfClose) return { k: "nop", line };
        const body = seq("cfoutput", true, loopDepth, line);
        closeOf("cfoutput");
        return { k: "block", body, line };
      }
      case "cfheader": {
        const attrs = parseAttrs(nd);
        if (attrs.has("statuscode")) return { k: "status", code: tplAttr(nd, attrs, "statuscode"), text: tplAttr(nd, attrs, "statustext"), line };
        need(nd, attrs, "name", "value");
        return { k: "header", name: tplAttr(nd, attrs, "name"), value: tplAttr(nd, attrs, "value"), line };
      }
      case "cflocation": {
        const attrs = parseAttrs(nd);
        need(nd, attrs, "url");
        return { k: "location", url: tplAttr(nd, attrs, "url"), line };
      }
      case "cfthrow": {
        const attrs = parseAttrs(nd);
        return { k: "throw", message: tplAttr(nd, attrs, "message"), detail: tplAttr(nd, attrs, "detail"), line };
      }
      case "cfabort": {
        const attrs = parseAttrs(nd);
        return { k: "abort", showerror: tplAttr(nd, attrs, "showerror"), line };
      }
      case "cflog": {
        const attrs = parseAttrs(nd);
        need(nd, attrs, "text");
        return { k: "log", text: tplAttr(nd, attrs, "text"), line };
      }
      case "cfbreak":
        if (loopDepth < 1) throw cfSyn("Context validation error for tag CFBREAK: it must be inside a <cfloop>.", line);
        return { k: "break", line };
      default:
        throw new LegacyError("E-4708", `Unknown tag <${nd.name}>: it is not on the approved ColdFusion 4.5 tag list (cfset, cfif, cfloop, cfoutput, cfheader, cflocation, cfthrow, cfabort, cflog, cfbreak).`, line);
    }
  }

  const body = seq(null, false, 0, 1);
  return { body };
}

function runCfml(src, rt) {
  const prog = cfCompile(src);
  const R = rt.req;
  const vars = new Map();
  const cgi = new Map([
    ["request_method", R.verb],
    ["path_info", R.path],
    ["script_name", R.path],
    ["http_user_agent", R.ua],
    ["content_length", String(R.body.length)],
    ["server_software", "Microsoft-IIS/4.0"],
    ["query_string", ""],
  ]);
  let status = null;
  const HALT = 1;
  const BREAK = 2;
  const UNDEF = Symbol("undef");

  function lookup(name, display, line, probe) {
    const parts = name.split(".");
    let v = UNDEF;
    if (parts.length === 1) {
      if (vars.has(name)) v = vars.get(name);
    } else if (parts.length === 2) {
      const [scope, key] = parts;
      if (scope === "variables" && vars.has(key)) v = vars.get(key);
      else if (scope === "cgi") v = cgi.has(key) ? cgi.get(key) : "";
      else if (scope === "form") {
        if (key === "body") v = R.body;
        else if (key === "fieldnames") v = "BODY";
      }
    }
    if (v !== UNDEF || probe) return v;
    if (parts.length === 2) throw new LegacyError("E-4703", `Element ${parts[1].toUpperCase()} is undefined in ${parts[0].toUpperCase()}.`, line);
    throw new LegacyError("E-4703", `Variable ${display} is undefined.`, line);
  }
  const env = { isDefined: (n) => lookup(n.trim().toLowerCase(), "", null, true) !== UNDEF };

  const render = (tpl) => {
    if (!tpl) return "";
    let out = "";
    for (const part of tpl) {
      out += typeof part === "string" ? part : cfStr(ev(part.expr));
      if (out.length > L.value) return capStr(out);
    }
    return out;
  };
  function ev(n) {
    rt.tick();
    switch (n.k) {
      case "lit": return n.v;
      case "tpl": return render(n.tpl);
      case "var": return lookup(n.name, n.display, n.line, false);
      case "call": {
        const r = n.fn.fn(n.args.map(ev), n.line, env);
        return typeof r === "string" ? capStr(r) : r;
      }
      case "not": return !cfBool(ev(n.a), n.line);
      case "and": return cfBool(ev(n.a), n.line) && cfBool(ev(n.b), n.line);
      case "or": return cfBool(ev(n.a), n.line) || cfBool(ev(n.b), n.line);
      case "xor": return cfBool(ev(n.a), n.line) !== cfBool(ev(n.b), n.line);
      case "neg": return -cfNum(ev(n.a), n.line);
      case "cmp": {
        const a = ev(n.a);
        const b = ev(n.b);
        switch (n.op) {
          case "eq": return cfCompare(a, b) === 0;
          case "neq": return cfCompare(a, b) !== 0;
          case "gt": return cfCompare(a, b) > 0;
          case "gte": return cfCompare(a, b) >= 0;
          case "lt": return cfCompare(a, b) < 0;
          case "lte": return cfCompare(a, b) <= 0;
          case "contains": return cfStr(a).toLowerCase().includes(cfStr(b).toLowerCase());
          case "ncontains": return !cfStr(a).toLowerCase().includes(cfStr(b).toLowerCase());
          default: throw new LegacyError("E-4799", `unknown comparison ${n.op}`, n.line);
        }
      }
      case "bin": {
        const a = ev(n.a);
        const b = ev(n.b);
        if (n.op === "&") return capStr(cfStr(a) + cfStr(b));
        const x = cfNum(a, n.line);
        const y = cfNum(b, n.line);
        let r;
        switch (n.op) {
          case "+": r = x + y; break;
          case "-": r = x - y; break;
          case "*": r = x * y; break;
          case "/":
            if (y === 0) throw cfRt("Division by zero.", n.line);
            r = x / y;
            break;
          case "\\":
          case "mod": {
            const xi = Math.trunc(x);
            const yi = Math.trunc(y);
            if (yi === 0) throw cfRt("Division by zero.", n.line);
            r = n.op === "mod" ? xi % yi : Math.trunc(xi / yi);
            break;
          }
          case "^": r = Math.pow(x, y); break;
          default: throw new LegacyError("E-4799", `unknown operator ${n.op}`, n.line);
        }
        if (!Number.isFinite(r)) throw cfRt("The arithmetic result is not a finite number.", n.line);
        return r + 0;
      }
      default:
        throw new LegacyError("E-4799", `unknown node ${n.k}`, n.line);
    }
  }

  function run(list) {
    for (const s of list) {
      const r = exec(s);
      if (r) return r;
    }
    return 0;
  }
  function exec(s) {
    rt.line = s.line;
    rt.tick();
    switch (s.k) {
      case "nop":
        return 0;
      case "text":
        rt.out(s.v);
        return 0;
      case "otext":
        rt.out(render(s.tpl));
        return 0;
      case "block":
        return run(s.body);
      case "set": {
        const v = ev(s.e);
        if (s.name) vars.set(s.name, typeof v === "string" ? capStr(v) : v);
        return 0;
      }
      case "if":
        for (const br of s.branches) if (cfBool(ev(br.cond), s.line)) return run(br.body);
        return s.elseBody ? run(s.elseBody) : 0;
      case "for": {
        const from = cfNum(render(s.from), s.line);
        const to = cfNum(render(s.to), s.line);
        const step = s.step ? cfNum(render(s.step), s.line) : 1;
        for (let v = from; step >= 0 ? v <= to : v >= to; v += step) {
          rt.tick();
          vars.set(s.index, v);
          const r = run(s.body);
          if (r === BREAK) break;
          if (r) return r;
          rt.line = s.line;
        }
        return 0;
      }
      case "while":
        while (cfBool(ev(s.cond), s.line)) {
          rt.tick();
          const r = run(s.body);
          if (r === BREAK) break;
          if (r) return r;
          rt.line = s.line;
        }
        return 0;
      case "break":
        return BREAK;
      case "header":
        rt.addHeader(render(s.name), render(s.value));
        return 0;
      case "status": {
        const code = cfInt(render(s.code), s.line);
        if (code < 100 || code > 599) throw cfRt(`Attribute validation error for tag CFHEADER: STATUSCODE ${code} is not a valid HTTP status.`, s.line);
        status = `${code} ${render(s.text)}`.trim();
        return 0;
      }
      case "location":
        rt.rewrite(render(s.url));
        return HALT;
      case "throw": {
        const msg = render(s.message) || "Application";
        const detail = render(s.detail);
        rt.flush();
        if (detail) rt.log(`cfthrow detail: ${detail}`);
        rt.reject(msg, "E-4730");
        return HALT;
      }
      case "abort":
        if (s.showerror) {
          rt.flush();
          rt.reject(render(s.showerror), "E-4730");
        }
        return HALT;
      case "log":
        rt.log(render(s.text));
        return 0;
      default:
        throw new LegacyError("E-4799", `unknown statement ${s.k}`, s.line);
    }
  }

  run(prog.body);
  if (!rt.rejected && status && Number(status.slice(0, 3)) >= 400) rt.reject(status, "E-4730");
}

/** Run a ColdFusion 4.5 (CFML tag subset) middleware template. Never throws. */
export function runCfmlMiddleware(script, ctx = {}) {
  return execute("cfml", script, ctx, runCfml);
}

// ============================================================================
// Dispatcher
// ============================================================================

export const LEGACY_SAMPLES = Object.freeze({ vbscript: VBSCRIPT_SAMPLE, abap: ABAP_SAMPLE, cfml: CFML_SAMPLE });
const RUNNERS = new Map([
  ["vbscript", runVbscriptMiddleware],
  ["abap", runAbapMiddleware],
  ["cfml", runCfmlMiddleware],
]);
export const LEGACY_LANGUAGES = Object.freeze([...RUNNERS.keys()]);

/** Run middleware in one of LEGACY_LANGUAGES ("vbscript" | "abap" | "cfml"). Never throws. */
export function runLegacyMiddleware(language, script, ctx = {}) {
  const run = RUNNERS.get(String(language || "").toLowerCase());
  if (!run) {
    return {
      ok: false,
      language: String(language || ""),
      code: "E-4708",
      message: `Language '${clip(language)}' is not on the approved obsolete-language list (${LEGACY_LANGUAGES.join(", ")}).`,
      line: null,
      trace: [],
      steps: 0,
    };
  }
  return run(script, ctx);
}

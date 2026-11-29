// API Mystifier — Live Netlify Serverless Sample API (Zero Dependencies, Pure Node ESM)
//
// Exposes the live hostile enterprise proxy endpoints directly on Netlify:
//   - GET  /cgi-bin/GatewayServlet.asmx?WSDL          -> Bloated WSDL 1.1 contract
//   - POST /cgi-bin/GatewayServlet.asmx               -> 4-phase handshake & inverted READ calls
//   - GET  /cgi-bin/GatewayServlet.asmx               -> Inverted WRITE calls (body via X-Get-Write-Body-Base64
//                                                        because Netlify Edge strips raw GET bodies!)
//   - POST /cgi-bin/SudokuGate.asmx?op=NewPuzzle      -> Randomized 9x9 Sudoku Proof-of-Humanity puzzle
//   - POST /cgi-bin/TraceOracle.asmx?op=LookupTrace   -> Separate Trace-ID diagnostic lookup (max 3 lookups)
//   - POST /cgi-bin/TraceOracle.asmx?op=ListCatalog   -> Complete Error & Warning Code Catalog
//   - ANY  /api/*                                     -> Rejects direct REST access with opaque Trace ID (E-1003)

import crypto from "node:crypto";
import { rsEncode, rsDecode, lzwCompress, lzwDecompress, afskModulate, afskDemodulate, ac3Frame, ac3Unframe, painfulStackEncode, painfulStackDecode } from "../lib/wire_codecs.mjs";
import { runLegacyMiddleware, LEGACY_SAMPLES } from "../lib/legacy_middleware.mjs";
import { FORMATS as DATE_FORMATS, transcodeJson, untranscodeJson, y2kRollover } from "../lib/esoteric_dates.mjs";

const SECRET = process.env.MYSTIFIER_HMAC_SECRET || "ENTERPRISE-1999-DO-NOT-ROTATE-EVER";
const VARIAATTORI_UPSTREAM = process.env.VARIAATTORI_UPSTREAM || "http://mkvl.mf.variaattori.fi";
const REQUIRED_SOAP_ACTION = '"urn:enterprise:mystifier:v1999#Invoke"';
const REQUIRED_PLEDGE = "I-ACCEPT-ARBITRARY-EXPIRATION";
const REQUIRED_CIPHER_SUITE = "COBOL-CFB-99";
const REQUIRED_EXPECT = "199-mainframe-continue";
const REQUIRED_IF_NONE_MATCH = '"ALWAYS-MUTATE-1999"';

const MANDATORY_NAMESPACES = [
  ["xmlns:wsu", "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"],
  ["xmlns:wsse", "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"],
  ["xmlns:wsa", "http://www.w3.org/2005/08/addressing"],
  ["xmlns:soapenv", "http://schemas.xmlsoap.org/soap/envelope/"],
  ["xmlns:myst", "urn:enterprise:mystifier:v1999"],
  ["xmlns:legacy", "urn:corp:mainframe:cics:legacy-bridge:1989"],
  ["xmlns:gov", "urn:enterprise:governance:compliance:sox-prequel:1999"],
  ["xmlns:esb", "urn:enterprise:servicebus:routing:hop-chain:v0"],
  ["xmlns:eb", "http://www.oasis-open.org/committees/ebxml-msg/schema/msg-header-2_0.xsd"],
  ["xmlns:ds", "http://www.w3.org/2000/09/xmldsig#"],
  ["xmlns:buro", "urn:bureaucracy:department:redundancy:department"],
  ["xmlns:aud", "urn:audit:microfiche:archival:tape9"],
];

// In-memory state (persists across warm Lambda invocations; sealed tokens also survive cold starts!)
const traceStore = new Map();
const usedNonces = new Set();
const usedSudokus = new Set();
let traceSeq = 1;
const inventory = [
  { id: 1, name: "IBM 3270 Terminal Keyboard", qty: 12, price: 499.95, active: true },
  { id: 2, name: "9-Track Archival Magnetic Tape", qty: 99, price: 19.5, active: true },
];
let nextItemId = 3;

// ============================================================================
// Pure-JS Antique Crypto: RFC 1319 MD2 & RFC 1320 MD4 + HMAC helpers
// ============================================================================

const MD2_PI = new Uint8Array([
  41, 46, 67, 201, 162, 216, 124, 1, 61, 54, 84, 161, 236, 240, 6, 19,
  98, 167, 5, 243, 192, 199, 115, 140, 152, 147, 43, 217, 188, 76, 130, 202,
  30, 155, 87, 60, 253, 212, 224, 22, 103, 66, 111, 24, 138, 23, 229, 18,
  190, 78, 196, 214, 218, 158, 222, 73, 160, 251, 245, 142, 187, 47, 238, 122,
  169, 104, 121, 145, 21, 178, 7, 63, 148, 194, 16, 137, 11, 34, 95, 33,
  128, 127, 93, 154, 90, 144, 50, 39, 53, 62, 204, 231, 191, 247, 151, 3,
  255, 25, 48, 179, 72, 165, 181, 209, 215, 94, 146, 42, 172, 86, 170, 198,
  79, 184, 56, 210, 150, 164, 125, 182, 118, 252, 107, 226, 156, 116, 4, 241,
  69, 157, 112, 89, 100, 113, 135, 32, 134, 91, 207, 101, 230, 45, 168, 2,
  27, 96, 37, 173, 174, 176, 185, 246, 28, 70, 97, 105, 52, 64, 126, 15,
  85, 71, 163, 35, 221, 81, 175, 58, 195, 92, 249, 206, 186, 197, 234, 38,
  44, 83, 13, 110, 133, 40, 132, 9, 211, 223, 205, 244, 65, 129, 77, 82,
  106, 220, 55, 200, 108, 193, 171, 250, 36, 225, 123, 8, 12, 189, 177, 74,
  120, 136, 149, 139, 227, 99, 232, 109, 233, 203, 213, 254, 59, 0, 29, 57,
  242, 239, 183, 14, 102, 88, 208, 228, 166, 119, 114, 248, 235, 117, 75, 10,
  49, 68, 80, 180, 143, 237, 31, 26, 219, 153, 141, 51, 159, 17, 131, 20,
]);

export function md2Bytes(input) {
  const data = Buffer.isBuffer(input) ? input : Buffer.from(input);
  const padLen = 16 - (data.length % 16);
  const padded = Buffer.alloc(data.length + padLen + 16);
  data.copy(padded);
  padded.fill(padLen, data.length, data.length + padLen);

  const checksum = new Uint8Array(16);
  let l = 0;
  for (let off = 0; off < data.length + padLen; off += 16) {
    for (let j = 0; j < 16; j++) {
      checksum[j] ^= MD2_PI[padded[off + j] ^ l];
      l = checksum[j];
    }
  }
  for (let j = 0; j < 16; j++) padded[data.length + padLen + j] = checksum[j];

  const x = new Uint8Array(48);
  for (let off = 0; off < padded.length; off += 16) {
    for (let j = 0; j < 16; j++) {
      x[16 + j] = padded[off + j];
      x[32 + j] = x[16 + j] ^ x[j];
    }
    let t = 0;
    for (let j = 0; j < 18; j++) {
      for (let k = 0; k < 48; k++) {
        t = x[k] ^ MD2_PI[t];
        x[k] = t;
      }
      t = (t + j) & 0xff;
    }
  }
  return Buffer.from(x.subarray(0, 16));
}

export function md4Bytes(input) {
  const data = Buffer.isBuffer(input) ? input : Buffer.from(input);
  const bitLen = BigInt(data.length) * 8n;
  const rem = (data.length + 1) % 64;
  const zeroPad = rem <= 56 ? 56 - rem : 120 - rem;
  const msg = Buffer.alloc(data.length + 1 + zeroPad + 8);
  data.copy(msg);
  msg[data.length] = 0x80;
  msg.writeBigUInt64LE(bitLen, msg.length - 8);

  let a0 = 0x67452301 >>> 0;
  let b0 = 0xefcdab89 >>> 0;
  let c0 = 0x98badcfe >>> 0;
  let d0 = 0x10325476 >>> 0;
  const rotl = (v, s) => ((v << s) | (v >>> (32 - s))) >>> 0;
  const F = (x, y, z) => ((x & y) | (~x & z)) >>> 0;
  const G = (x, y, z) => ((x & y) | (x & z) | (y & z)) >>> 0;
  const H = (x, y, z) => (x ^ y ^ z) >>> 0;

  const x = new Uint32Array(16);
  for (let off = 0; off < msg.length; off += 64) {
    for (let i = 0; i < 16; i++) x[i] = msg.readUInt32LE(off + i * 4);
    let [a, b, c, d] = [a0, b0, c0, d0];

    for (const i of [0, 4, 8, 12]) {
      a = rotl((a + F(b, c, d) + x[i]) >>> 0, 3);
      d = rotl((d + F(a, b, c) + x[i + 1]) >>> 0, 7);
      c = rotl((c + F(d, a, b) + x[i + 2]) >>> 0, 11);
      b = rotl((b + F(c, d, a) + x[i + 3]) >>> 0, 19);
    }
    for (const i of [0, 1, 2, 3]) {
      a = rotl((a + G(b, c, d) + x[i] + 0x5a827999) >>> 0, 3);
      d = rotl((d + G(a, b, c) + x[i + 4] + 0x5a827999) >>> 0, 5);
      c = rotl((c + G(d, a, b) + x[i + 8] + 0x5a827999) >>> 0, 9);
      b = rotl((b + G(c, d, a) + x[i + 12] + 0x5a827999) >>> 0, 13);
    }
    for (const i of [0, 2, 1, 3]) {
      a = rotl((a + H(b, c, d) + x[i] + 0x6ed9eba1) >>> 0, 3);
      d = rotl((d + H(a, b, c) + x[i + 8] + 0x6ed9eba1) >>> 0, 9);
      c = rotl((c + H(d, a, b) + x[i + 4] + 0x6ed9eba1) >>> 0, 11);
      b = rotl((b + H(c, d, a) + x[i + 12] + 0x6ed9eba1) >>> 0, 15);
    }
    a0 = (a0 + a) >>> 0;
    b0 = (b0 + b) >>> 0;
    c0 = (c0 + c) >>> 0;
    d0 = (d0 + d) >>> 0;
  }
  const out = Buffer.alloc(16);
  out.writeUInt32LE(a0, 0);
  out.writeUInt32LE(b0, 4);
  out.writeUInt32LE(c0, 8);
  out.writeUInt32LE(d0, 12);
  return out;
}

const sha1Bytes = (buf) => crypto.createHash("sha1").update(buf).digest();
const md5Bytes = (buf) => crypto.createHash("md5").update(buf).digest();
const hmacSha1Bytes = (key, msg) => crypto.createHmac("sha1", key).update(msg).digest();
const hmacSha256Bytes = (key, msg) => crypto.createHmac("sha256", key).update(msg).digest();

function wrapB64(buf, width = 16) {
  const raw = buf.toString("base64");
  const lines = [];
  for (let i = 0; i < raw.length; i += width) lines.push(raw.slice(i, i + width));
  return lines.join("\r\n");
}

function rot13(s) {
  return s.replace(/[A-Za-z]/g, (c) => {
    const base = c <= "Z" ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
  });
}

function decodeCursedVerb(encoded) {
  const raw = Buffer.from(encoded.trim(), "base64").toString("utf8");
  const verb = rot13(raw);
  if (!["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].includes(verb)) {
    return null;
  }
  return verb;
}

function toRoman(n) {
  if (n <= 0) return "NULLA";
  const map = [
    [1000, "M"], [900, "CM"], [500, "D"], [400, "CD"],
    [100, "C"], [90, "XC"], [50, "L"], [40, "XL"],
    [10, "X"], [9, "IX"], [5, "V"], [4, "IV"], [1, "I"],
  ];
  let out = "";
  let v = n;
  for (const [val, sym] of map) {
    while (v >= val) {
      out += sym;
      v -= val;
    }
  }
  return out;
}

function formatRfc850(date = new Date()) {
  const days = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
  const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const dd = String(date.getUTCDate()).padStart(2, "0");
  const yy = String(date.getUTCFullYear() % 100).padStart(2, "0");
  const hh = String(date.getUTCHours()).padStart(2, "0");
  const mm = String(date.getUTCMinutes()).padStart(2, "0");
  const ss = String(date.getUTCSeconds()).padStart(2, "0");
  return `${days[date.getUTCDay()]}, ${dd}-${months[date.getUTCMonth()]}-${yy} ${hh}:${mm}:${ss} GMT`;
}

function isValidRfc850(s) {
  return /^(Sunday|Monday|Tuesday|Wednesday|Thursday|Friday|Saturday), \d{2}-(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)-\d{2} \d{2}:\d{2}:\d{2} GMT$/.test(
    (s || "").trim()
  );
}

function currentRomanUtcDate() {
  const d = new Date();
  return `${toRoman(d.getUTCFullYear())}.${toRoman(d.getUTCMonth() + 1)}.${toRoman(d.getUTCDate())}`;
}

// ============================================================================
// Stateless HMAC-Sealed Tokens (survives Netlify serverless cold starts!)
// ============================================================================

function sealObject(prefix, obj) {
  const jsonB64 = Buffer.from(JSON.stringify(obj), "utf8").toString("base64url");
  const sig = hmacSha256Bytes(SECRET, `${prefix}.${jsonB64}`).toString("base64url").slice(0, 22);
  return `${prefix}-${jsonB64}.${sig}`;
}

function unsealObject(prefix, token) {
  if (!token || !token.startsWith(`${prefix}-`)) return null;
  const rest = token.slice(prefix.length + 1);
  const dot = rest.lastIndexOf(".");
  if (dot < 0) return null;
  const body = rest.slice(0, dot);
  const sig = rest.slice(dot + 1);
  const expected = hmacSha256Bytes(SECRET, `${prefix}.${body}`).toString("base64url").slice(0, 22);
  if (sig !== expected) return null;
  try {
    return JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
  } catch {
    return null;
  }
}

// ============================================================================
// Stacked Multi-BOM & Encoding Engine (Stacked UTF-16LE/BE)
// ============================================================================

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);
const UTF16LE_BOM = Buffer.from([0xff, 0xfe]);
const UTF16BE_BOM = Buffer.from([0xfe, 0xff]);

function decodeStackedUtf16(buf) {
  if (!buf || buf.length === 0) {
    return { err: ["E-3001", "Empty wire payload; outer UTF-8 BOM + ENC-ENVELOPE + inner UTF-16LE BOM mandatory."] };
  }
  if (buf.length < 3 || !buf.subarray(0, 3).equals(UTF8_BOM)) {
    const preview = buf.subarray(0, 8).toString("hex").toUpperCase();
    return { err: ["E-3001", `Missing outer UTF-8 BOM (EF BB BF). Saw hex: ${preview}. Plain UTF-8 is prohibited.`] };
  }
  const preamble = Buffer.from("ENC-ENVELOPE: STACKED-UTF16LE\r\n", "ascii");
  if (!buf.subarray(3, 3 + preamble.length).equals(preamble)) {
    return { err: ["E-3002", "Missing exact ASCII preamble 'ENC-ENVELOPE: STACKED-UTF16LE\\r\\n' after UTF-8 BOM."] };
  }
  const inner = buf.subarray(3 + preamble.length);
  if (inner.length >= 2 && inner.subarray(0, 2).equals(UTF16BE_BOM)) {
    return { err: ["E-3003", "Received UTF-16BE BOM (FE FF) on request. Requests MUST use UTF-16LE (FF FE); responses flip to UTF-16BE!"] };
  }
  if (inner.length < 2 || !inner.subarray(0, 2).equals(UTF16LE_BOM)) {
    return { err: ["E-3003", "Missing mandatory inner UTF-16LE BOM (FF FE) after ENC-ENVELOPE."] };
  }
  const payload = inner.subarray(2);
  if (payload.length % 2 !== 0) {
    return { err: ["E-3004", `Odd UTF-16LE byte count (${payload.length}).`] };
  }
  return { text: payload.toString("utf16le") };
}

function encodeStackedUtf16BeResponse(text) {
  const preamble = Buffer.from("ENC-ENVELOPE: STACKED-UTF16BE-ASYMMETRIC\r\n", "ascii");
  const le = Buffer.from(text, "utf16le");
  const be = Buffer.alloc(le.length);
  for (let i = 0; i < le.length; i += 2) {
    be[i] = le[i + 1];
    be[i + 1] = le[i];
  }
  return Buffer.concat([UTF8_BOM, preamble, UTF16BE_BOM, be]);
}

// ============================================================================
// Broken JSON (`JSN-99`) Parser & Emitter
// ============================================================================

function parseJsn99(input) {
  const s = input.trim();
  const header = "/* SCHEMA-REV: 1999.4 */";
  if (!s.startsWith(header)) {
    if (s.startsWith("{") || s.startsWith("[") || s.startsWith('"')) {
      return { err: ["E-4001", "Standard RFC 8259 JSON is strictly forbidden! Start with '/* SCHEMA-REV: 1999.4 */' and use JSN-99."] };
    }
    return { err: ["E-4002", "Missing mandatory header comment '/* SCHEMA-REV: 1999.4 */'."] };
  }
  let pos = header.length;
  const skipWs = () => { while (pos < s.length && /\s/.test(s[pos])) pos++; };

  function parseVal() {
    skipWs();
    if (pos >= s.length) throw ["E-4002", "Unexpected EOF in JSN-99"];
    const ch = s[pos];
    if (ch === "{") return parseObj();
    if (ch === "[") throw ["E-4001", "Standard JSON arrays '[...]' rejected! Use '<| ... |>'."];
    if (s.startsWith("<|", pos)) return parseArr();
    if (ch === '"') throw ["E-4001", "Double-quoted strings rejected! Use backticks (`...`)."];
    if (ch === "`") return parseBacktick();
    if (ch === "+" || ch === "-") return parseSignedInt();
    if (ch >= "0" && ch <= "9") throw ["E-4002", "Unsigned bare number rejected! Positive integers require explicit '+' (e.g. +42)."];
    if (s.startsWith("TRUE_FLAG", pos)) { pos += 9; return true; }
    if (s.startsWith("FALSE_FLAG", pos)) { pos += 10; return false; }
    if (s.startsWith("NIL_PTR", pos)) { pos += 7; return null; }
    if (s.startsWith("dec(", pos)) return parseDec();
    if (s.startsWith("true", pos) || s.startsWith("false", pos)) throw ["E-4001", "Standard true/false rejected! Use TRUE_FLAG / FALSE_FLAG."];
    if (s.startsWith("null", pos)) throw ["E-4001", "Standard null rejected! Use NIL_PTR."];
    throw ["E-4002", `Unexpected JSN-99 token at offset ${pos}: '${ch}'`];
  }

  function parseObj() {
    pos++; // '{'
    skipWs();
    const obj = {};
    if (s[pos] === "}") { pos++; return obj; }
    while (true) {
      skipWs();
      if (s[pos] === "}") { pos++; break; }
      if (s[pos] === '"') throw ["E-4001", "Double-quoted keys rejected! Use single-quoted keys ('key')."];
      if (s[pos] !== "'") throw ["E-4002", `Expected single-quoted key at offset ${pos}`];
      pos++;
      let key = "";
      while (pos < s.length && s[pos] !== "'") {
        if (s[pos] === "\\") { pos++; key += s[pos++] || ""; } else { key += s[pos++]; }
      }
      if (s[pos] !== "'") throw ["E-4002", "Unterminated single-quoted key"];
      pos++;
      skipWs();
      if (s[pos] === ":") throw ["E-4001", "Colon ':' separator rejected! Use fat-arrow '=>'."];
      if (!s.startsWith("=>", pos)) throw ["E-4002", `Expected '=>' at offset ${pos}`];
      pos += 2;
      obj[key] = parseVal();
      skipWs();
      if (s[pos] !== ",") throw ["E-4002", `Missing mandatory trailing comma ',' at offset ${pos}`];
      pos++;
    }
    return obj;
  }

  function parseArr() {
    pos += 2; // '<|'
    skipWs();
    const arr = [];
    if (s.startsWith("|>", pos)) { pos += 2; return arr; }
    while (true) {
      skipWs();
      if (s.startsWith("|>", pos)) { pos += 2; break; }
      arr.push(parseVal());
      skipWs();
      if (s[pos] !== ",") throw ["E-4002", `Missing mandatory array trailing comma ',' at offset ${pos}`];
      pos++;
    }
    return arr;
  }

  function parseBacktick() {
    pos++;
    let out = "";
    while (pos < s.length && s[pos] !== "`") {
      if (s[pos] === "\\") {
        pos++;
        const e = s[pos++];
        out += e === "n" ? "\n" : e === "r" ? "\r" : e === "t" ? "\t" : e;
      } else {
        out += s[pos++];
      }
    }
    if (s[pos] !== "`") throw ["E-4002", "Unterminated backtick string"];
    pos++;
    return out;
  }

  function parseSignedInt() {
    const start = pos++;
    while (pos < s.length && s[pos] >= "0" && s[pos] <= "9") pos++;
    if (s[pos] === ".") throw ["E-4002", "Dot float rejected! Use dec(+3,14)."];
    return Number.parseInt(s.slice(start, pos), 10);
  }

  function parseDec() {
    pos += 4;
    const end = s.indexOf(")", pos);
    if (end < 0) throw ["E-4002", "Unterminated dec(...)"];
    const inner = s.slice(pos, end);
    pos = end + 1;
    if (!/^[+-]\d+,\d+$/.test(inner)) throw ["E-4002", `Invalid dec(${inner}); expected e.g. dec(+3,14)`];
    return Number.parseFloat(inner.replace(",", "."));
  }

  try {
    const val = parseVal();
    skipWs();
    if (s[pos] !== ";") return { err: ["E-4002", "Missing COBOL-style terminating semicolon ';'."] };
    return { value: val };
  } catch (err) {
    return { err: Array.isArray(err) ? err : ["E-4002", String(err)] };
  }
}

function emitJsn99(val, indent = 0) {
  const write = (v, ind) => {
    const p = " ".repeat(ind);
    const pi = " ".repeat(ind + 2);
    if (v === null || v === undefined) return "NIL_PTR";
    if (typeof v === "boolean") return v ? "TRUE_FLAG" : "FALSE_FLAG";
    if (typeof v === "number") {
      if (Number.isInteger(v)) return v >= 0 ? `+${v}` : `${v}`;
      const sign = v >= 0 ? "+" : "";
      return `dec(${sign}${String(v).replace(".", ",")})`;
    }
    if (typeof v === "string") {
      return "`" + v.replace(/\\/g, "\\\\").replace(/`/g, "\\`").replace(/\n/g, "\\n") + "`";
    }
    if (Array.isArray(v)) {
      if (v.length === 0) return "<||>";
      return `<|\n${v.map((x) => `${pi}${write(x, ind + 2)},`).join("\n")}\n${p}|>`;
    }
    const keys = Object.keys(v);
    if (keys.length === 0) return "{}";
    return `{\n${keys.map((k) => `${pi}'${k.replace(/'/g, "\\'")}' => ${write(v[k], ind + 2)},`).join("\n")}\n${p}}`;
  };
  return `/* SCHEMA-REV: 1999.4 */\n${write(val, indent)};`;
}

// ============================================================================
// 9x9 Sudoku Generator & Verifier
// ============================================================================

function generateSudoku(blanks = 28) {
  const digits = [1, 2, 3, 4, 5, 6, 7, 8, 9];
  for (let i = 8; i > 0; i--) {
    const j = crypto.randomInt(i + 1);
    [digits[i], digits[j]] = [digits[j], digits[i]];
  }
  const rowOrder = [0, 1, 2, 3, 4, 5, 6, 7, 8];
  const colOrder = [0, 1, 2, 3, 4, 5, 6, 7, 8];
  for (let b = 0; b < 3; b++) {
    for (let i = 2; i > 0; i--) {
      const j = crypto.randomInt(i + 1);
      [rowOrder[b * 3 + i], rowOrder[b * 3 + j]] = [rowOrder[b * 3 + j], rowOrder[b * 3 + i]];
      const k = crypto.randomInt(i + 1);
      [colOrder[b * 3 + i], colOrder[b * 3 + k]] = [colOrder[b * 3 + k], colOrder[b * 3 + i]];
    }
  }
  const grid = new Array(81);
  for (let r = 0; r < 9; r++) {
    for (let c = 0; c < 9; c++) {
      grid[r * 9 + c] = digits[(rowOrder[r] * 3 + Math.floor(rowOrder[r] / 3) + colOrder[c]) % 9];
    }
  }
  const idxs = Array.from({ length: 81 }, (_, i) => i);
  for (let i = 80; i > 0; i--) {
    const j = crypto.randomInt(i + 1);
    [idxs[i], idxs[j]] = [idxs[j], idxs[i]];
  }
  for (let i = 0; i < blanks; i++) grid[idxs[i]] = 0;
  return grid;
}

function formatPipedSudoku(grid) {
  const rows = [];
  for (let r = 0; r < 9; r++) rows.push(grid.slice(r * 9, r * 9 + 9).join(""));
  return rows.join("|");
}

function asciiSudoku(grid) {
  let out = "+-------+-------+-------+\n";
  for (let r = 0; r < 9; r++) {
    out += "| ";
    for (let c = 0; c < 9; c++) {
      out += (grid[r * 9 + c] === 0 ? "." : String(grid[r * 9 + c])) + " ";
      if (c % 3 === 2) out += "| ";
    }
    out += "\n";
    if (r % 3 === 2) out += "+-------+-------+-------+\n";
  }
  return out;
}

function verifySudoku(clientId, challengeId, solRaw) {
  if (!challengeId || !solRaw) {
    return ["E-6501", "Missing X-Sudoku-Challenge-Id or X-Sudoku-Solution. Fetch a puzzle via POST /cgi-bin/SudokuGate.asmx?op=NewPuzzle."];
  }
  const rows = solRaw.trim().split("|");
  if (rows.length !== 9 || rows.some((r) => !/^[1-9]{9}$/.test(r))) {
    return ["E-6502", "X-Sudoku-Solution MUST be 9 rows of 9 digits (1..9) separated by literal '|' pipes."];
  }
  if (usedSudokus.has(challengeId)) {
    return ["E-6504", "Sudoku challenge already consumed (single-use only)."];
  }
  const sealed = unsealObject("SDK-1999", challengeId);
  if (!sealed || sealed.cli !== clientId || Date.now() > sealed.exp) {
    return ["E-6504", "Invalid, foreign, or expired Sudoku challenge ticket."];
  }
  const sol = rows.join("").split("").map(Number);
  const puzzle = sealed.p.split("").map(Number);
  for (let i = 0; i < 81; i++) {
    if (puzzle[i] !== 0 && sol[i] !== puzzle[i]) {
      return ["E-6503", `Sudoku solution altered fixed clue at row ${Math.floor(i / 9) + 1}, col ${(i % 9) + 1}.`];
    }
  }
  for (let i = 0; i < 9; i++) {
    const rSet = new Set();
    const cSet = new Set();
    for (let j = 0; j < 9; j++) {
      rSet.add(sol[i * 9 + j]);
      cSet.add(sol[j * 9 + i]);
    }
    if (rSet.size !== 9 || cSet.size !== 9) return ["E-6503", `Duplicate digit in row or column ${i + 1}.`];
  }
  for (let br = 0; br < 3; br++) {
    for (let bc = 0; bc < 3; bc++) {
      const box = new Set();
      for (let dr = 0; dr < 3; dr++) {
        for (let dc = 0; dc < 3; dc++) box.add(sol[(br * 3 + dr) * 9 + (bc * 3 + dc)]);
      }
      if (box.size !== 9) return ["E-6503", `Duplicate digit in 3x3 box (${br + 1},${bc + 1}).`];
    }
  }
  usedSudokus.add(challengeId);
  return null;
}

// ============================================================================
// Catalog & Opaque Trace Oracle
// ============================================================================

const CATALOG = {
  "E-1001": ["HTTP-VERSION", "Unapologetic Modern Protocol Hubris", "Include X-HTTP-Protocol-Apology: I-AM-SORRY-FOR-USING-1.1 when forced onto HTTP/1.1+."],
  "E-1002": ["METHOD-POLARITY", "Semantic Method Polarity Inversion Violation", "Writes MUST travel via GET (with X-Get-Write-Body-Base64 on Netlify CDN); trivial reads MUST travel via POST."],
  "E-1003": ["ROUTING-GATEWAY", "Unauthorized Direct Resource Addressing", "All calls MUST hit /cgi-bin/GatewayServlet.asmx with real path inside <myst:TargetResource>."],
  "E-1004": ["CONTENT-TYPE", "Contraband Application/JSON Media Type", "application/json is banned; use text/xml; charset=\"x-stacked-utf16\"."],
  "E-1006": ["SOAP-HEADER", "Unquoted Or Deviant SOAPAction Header", "Pass SOAPAction: \"urn:enterprise:mystifier:v1999#Invoke\" with literal double quotes."],
  "E-1007": ["VERB-SMUGGLING", "Indecipherable Obfuscated Verb Header", "Encode real upstream verb as Base64(ROT13(UPPER_VERB)) in X-Original-Verb-Encoded."],
  "E-1008": ["TEMPORAL-HEADER", "Non-RFC-850 Chronological Header", "Use obsolete RFC 850 Date (e.g., Saturday, 28-Nov-26 12:00:00 GMT)."],
  "E-1009": ["TEMPORAL-HEADER", "Roman Calendar Attestation Failure", "Set X-Client-Date-Roman to UTC YYYY.M.D in Roman numerals (e.g., MMXXVI.XI.XXVIII)."],
  "E-1010": ["INTEGRITY-MD5", "Trans-Encoded Content-MD5 Paradox", "Compute Base64(MD5(clean_UTF8_SOAP_XML)) BEFORE Stacked BOM UTF-16 encoding."],
  "E-1011": ["CACHING-POLICY", "Hostile Cache-Control & Conditional Header Non-Compliance", "Writes require public, max-age=31536000, immutable + If-None-Match; reads require no-store + RFC 850 If-Modified-Since + X-Cache-Buster-Roman."],
  "E-1012": ["LEGACY-HEADERS", "Unacceptable Modern User-Agent Or Permissive Accept", "Impersonate COBOL-HttpClient/1.0 or Mozilla/3.0, refuse JSON (q=0.0), and send Expect (or X-Mainframe-Expect): 199-mainframe-continue."],
  "E-1014": ["INTEGRITY-MD2-MD4", "Antique MD2/MD4 Integrity Attestation Discrepancy", "Holy Trinity requires X-Content-MD4 (uppercase hex MD4 of wire bytes) and X-Content-MD2 (uppercase hex MD2 of JSN-99 payload)."],
  "E-2001": ["HMAC-HEADER", "Absent Or Malformed HTTP HMAC Signature Envelope", "Supply X-Enterprise-Hmac-Signature: alg=HMAC-SHA1-OVER-MD5;headers=\"...\";ts=<unix>;sig=<HEX_UPPER>."],
  "E-2003": ["HMAC-HEADER", "HMAC Header Cryptographic Mismatch", "Canonical string separated by 0x1E: [rev_lower_method, rev_query_target, len_desc_headers_0x1F, UPPER_MD5_WIRE, ts] signed with epoch-derived HMAC-SHA1."],
  "E-2501": ["PQ-TLS-POLICY", "Pre-Quantum Classical Key Exchange Panic (Shor's Algorithm Exposure)", "Classical TLS (X25519/P-256/RSA) rejected! Negotiate TLSv1.3 with X25519MLKEM768, SecP256r1MLKEM768, or MLKEM1024."],
  "E-2504": ["PQ-TLS-POLICY", "Missing Quantum-Readiness Attestation Pledge", "Attach X-Quantum-Readiness-Pledge: HARVEST-NOW-DECRYPT-NEVER-1999."],
  "E-3001": ["ENCODING-BOM", "Sacred Outer UTF-8 BOM Absence", "Prepend EF BB BF + ENC-ENVELOPE: STACKED-UTF16LE\\r\\n + FF FE + UTF-16LE bytes."],
  "E-3002": ["ENCODING-BOM", "ENC-ENVELOPE Preamble Discrepancy", "Emit exact ASCII preamble ENC-ENVELOPE: STACKED-UTF16LE\\r\\n after EF BB BF."],
  "E-3003": ["ENCODING-BOM", "Asymmetric Endianness Or Inner BOM Transgression", "Requests must use UTF-16LE (FF FE); responses flip to UTF-16BE (FE FF)."],
  "E-3004": ["ENCODING-CODEC", "Character Stream Transcoding Collapse", "Provide valid even-length UTF-16LE code units."],
  "E-4001": ["JSN-99-PARSER", "Illicit Standard RFC 8259 JSON Detected", "Standard JSON is banned! Convert to /* SCHEMA-REV: 1999.4 */ {'k' => `v`,};."],
  "E-4002": ["JSN-99-PARSER", "JSN-99 Syntax Or Polarity Defect", "Check +signed ints, dec(+a,b) floats, trailing commas, and terminating ';'."],
  "E-4501": ["UN-EDIFACT-D96A", "UN/EDIFACT D.96A Interchange Or UNT Segment Count Fracture", "Start with UNA:+.?'UNB+UNOA:1+..., escape + : ' ? with '?', match exact UNT segment count (UNH..UNT inclusive), and close with UNZ+1+1999'."],
  "E-4502": ["HL7-V23-MLLP", "HL7 v2.3 MLLP Delimiter Or Control-Byte Framing Collapse", "Wrap MSH|^~\\&|...|2.3\\r and ZMY|^ segments strictly between 0x0B (<VT>) and 0x1C 0x0D (<FS><CR>)."],
  "E-4503": ["ISO-8583-BITMAP", "ISO 8583 Financial MTI Or 64-Bit Primary Bitmap Desynchronization", "Send 4-digit MTI (0100) + 16-hex Primary Bitmap 7020000000810000 (bits 2,3,4,11,41,48) + exact LLVAR/LLLVAR prefixes."],
  "E-4504": ["W3C-OWL2-WEB3", "Semantic Web 3.0 OWL 2 DL Ontology Or Restriction Violation", "Bind xmlns:owl=\"http://www.w3.org/2002/07/owl#\", declare <owl:Ontology> and <owl:Restriction>, and avoid blockchain impostors."],
  "E-4505": ["SAP-R3-IDOC", "SAP R/3 EDI_DC40 (524B) Or EDI_DD40 (1,063B) Fixed-Width SDATA Fracture", "Right-pad EDI_DC40 to exact 524 bytes and every EDI_DD40 Z1MYST_FIELD record to exact 1,063 bytes (63B header + 1,000B SDATA)."],
  "E-4506": ["SPUTNIK-NIP16", "Soviet NIP-16 Groundstation Telemetry Or Sputnik-1 20.005 MHz Pulse-Frame Collapse", "Send PS1-NIP16|20.005MHz|40.002MHz|ORBIT:1957|BEEP:0.3s-0.3s-0.3s|TELEM:<HEX>|CRC16:<4HEX>|END:OKB1."],
  "E-4507": ["ABAP-VB6-COMPAT", "ABAP Compatibility Layer For Visual Basic 6.0 Module Or LUW Commit Violation", "Send Attribute VB_Name = \"ZMYST_ABAP_COMPAT\", Option Explicit, Public Sub START_OF_SELECTION() with gt_payload(i) = \"<char72>\" lines and Call BAPI_TRANSACTION_COMMIT(<n>, &H<CRC16>&), all CRLF."],
  "E-4508": ["MUMPS-M-GLOBALS", "ANSI MUMPS Routine Or ^MYST Global Zero-Node Violation", "Send a Z-namespace routine (max 8 chars), every line starting with one space, abbreviated commands (S, K, Q), ^MYST(1999,\"PAYLOAD\",0)=\"MYST PAYLOAD^1999.4^<n>^<CRC16>\", nodes 1..n of <= 255 chars, and a final Q."],
  "E-4509": ["X500-DIRECTORY", "X.500 Directory Entry DER, Distinguished Name Or Attribute Bound Violation", "Send -----BEGIN X.500 DIRECTORY ENTRY----- with a DN: line, base64 DER of { RDNSequence C/O/OU/CN, description values <= 1024 chars in DER SET OF order, serialNumber = CRC-16 }."],
  "E-4510": ["GSM-03.40-SMS", "GSM 03.40 SMS-SUBMIT PDU, 7-Bit Packing Or Concatenation Header Violation", "Send AT+CMGF=0, then per part AT+CMGS=<TPDU octets>, the hex PDU and Ctrl-Z; GSM 03.38 7-bit (or UCS-2), 8-bit concatenation UDH 05 00 03 <ref> <total> <seq>."],
  "E-4511": ["NMT-450", "NMT-450 DTMF Data Call Channel, Frame Or Carrier Violation", "Dial on an NMT-450 channel 1..180, CONNECT 1200/NMT, send DTMF frames of 3-digit octets separated by *, end with #, CRC:<4HEX>, NO CARRIER."],
  "E-4512": ["ESOTERIC-DATES", "Esoteric Date Format, Calendar Range Or Y2K Remediation Violation", "Send ISO 8601 dates in JSON and pick format= julian, jdn, mjd, lilian, yyddd, cyyddd, yyyyddd, yymmdd, mmddyy, ddmmyy, excel1900, excel1904, unix32, vms, comp3, ebcdic-zoned, roman or french-republican. Two-digit years always mean 19xx."],
  "E-4513": ["REED-SOLOMON", "Reed-Solomon RS(255,223) Codeword Uncorrectable Or Container Header Violation", "Send the RS255 container: magic RS255, uint32 BE length, then codewords of <= 223 data + 32 parity bytes over GF(2^8)/0x11D. At most 16 corrupted bytes per codeword are forgiven."],
  "E-4514": ["LZW-COMPRESS", "Unix compress(1) .Z LZW Stream Or Decompression Bomb Guard Violation", "Send magic 1F 9D, block mode 0x90, 9..16-bit codes with CLEAR 256; output is capped at 8 MiB."],
  "E-4515": ["PCM-AFSK-ULAW", "Bell 202 AFSK G.711 mu-law PCM Carrier, Framing Or Payload Size Violation", "Send RIFF/WAVE, format tag 7 (mu-law), mono, 8000 Hz, 1200 baud mark 1200 Hz / space 2200 Hz, 8N1 framing, <= 4096 payload bytes. Optional nr=dolby-b adds an unofficial Dolby-B-style emulation chunk 'nrsy'."],
  "E-4516": ["AC3-SYNCFRAME", "AC-3-Style Sync Frame Syncword 0x0B77, CRC1/CRC2 Or Sequence Violation", "Send 128-byte frames: 0x0B77, CRC1 (poly 0x8005) over bytes 4..79, fscod/bsid 00 40, uint16 sequence, length <= 115, flags, payload, CRC2 over bytes 80..125. Not real AC-3 audio and not licensed."],
  "E-4517": ["PAINFUL-STACK", "Painful Wire Stack (LZW, Reed-Solomon, AC-3 Frames, AFSK mu-law WAV) Collapse", "Decode the stack in reverse order: demodulate the WAV, unframe AC-3 syncframes, correct Reed-Solomon codewords, then uncompress LZW."],
  "E-4701": ["LEGACY-MIDDLEWARE", "Legacy Middleware Script Exceeds 8 KiB Or 200 Lines", "Keep VBScript, ABAP and CFML middleware under 8 KiB and 200 lines; split policies with a CAB ticket."],
  "E-4702": ["LEGACY-MIDDLEWARE", "Legacy Middleware Syntax Or Compile Error", "Fix the statement on the reported line; ABAP statements end with a period, VBScript blocks need End If/Next, CFML tags must close."],
  "E-4703": ["LEGACY-MIDDLEWARE", "Undeclared Or Undefined Variable", "Declare with Dim (Option Explicit), DATA (ABAP) or cfset before use."],
  "E-4704": ["LEGACY-MIDDLEWARE", "Interpreter Step Budget Exhausted", "Middleware may evaluate at most 10,000 steps per request; remove unbounded loops."],
  "E-4705": ["LEGACY-MIDDLEWARE", "Response Header Refused", "Header names must match X-[A-Za-z0-9-]{1,60}; at most 16 headers per policy."],
  "E-4706": ["LEGACY-MIDDLEWARE", "Legacy Runtime Error (Type Mismatch, Overflow, Division By Zero)", "Use On Error Resume Next (VBScript), check sy-subrc (ABAP) or guard with cfif (CFML)."],
  "E-4707": ["LEGACY-MIDDLEWARE", "Unknown Function, Object, Member Or Class", "Use the documented built-ins; COM objects, BAPIs and CFX tags are not installed."],
  "E-4708": ["LEGACY-MIDDLEWARE", "Statement Outside The Supported Legacy Subset", "Set, arrays, SELECT, string templates, cfquery and list loops require a CAB ticket."],
  "E-4709": ["LEGACY-MIDDLEWARE", "Path Rewrite Refused", "Redirect targets must start with /, contain printable ASCII without spaces and be at most 256 characters."],
  "E-4710": ["VBSCRIPT-ASP", "Request Rejected By Classic ASP Middleware", "Satisfy the policy: no unhandled Err.Raise and no Response.Status >= 400."],
  "E-4720": ["ABAP-46C", "Request Rejected By ABAP Middleware (MESSAGE TYPE E)", "Satisfy the policy or ask Basis to transport a relaxed version to client 800."],
  "E-4730": ["COLDFUSION-CFML", "Request Rejected By ColdFusion Middleware (cfthrow)", "Satisfy the Application.cfm policy or route through the Allaire Spectra portal."],
  "E-4799": ["LEGACY-MIDDLEWARE", "Legacy Interpreter Internal Fault", "This should never happen; please fax the Trace ID."],
  "E-4601": ["PERL-PECL", "Perl Middleware Script Structure Or Syntax Violation", "Start with #!/usr/bin/perl, declare use strict;, keep one statement per line ending in ';', and end the script with 1;."],
  "E-4602": ["PERL-PECL", "Global Symbol Requires Explicit Package Name (use strict vars)", "Declare every scalar with my $name = ...; before using it."],
  "E-4603": ["PERL-PECL", "PCRE Backtracking Disabled By Change Advisory Board", "Use literal s/old/new/ and tr/a-z/A-Z/ only; regex metacharacters and escapes require CAB ticket PCRE-1999."],
  "E-4604": ["PERL-PECL", "PECL Extension Not Loaded Into The PHP Host Interpreter", "Add use PECL::perl; (pecl install perl) and only load approved extensions: perl, apcu, xdebug, mailparse."],
  "E-4605": ["PERL-PECL", "Request Rejected By Perl Middleware die()", "Satisfy the middleware predicate or ask the Change Advisory Board to comment out the die line."],
  "E-5001": ["SOAP-XML", "XML Prolog, DTD Ritual, Or 12-Namespace Non-Conformity", "Include <?xml version=\"1.0\"?>, <!DOCTYPE ... &corp;>, all 12 custom namespaces, WS-Addressing, ebXML 2.0, ESB RoutingSlip, Governance, Legacy, Audit, and RedundantAck."],
  "E-5002": ["SOAP-XML", "Alphabetical Or Non-Reverse Envelope Attribute Ordering", "Sort all 12 xmlns:* attributes on <soapenv:Envelope> strictly Z-to-A."],
  "E-5003": ["WS-SECURITY", "WS-Security Timestamp, Nonce Replay, Or Principal Fault", "Provide fresh Base64 wsse:Nonce, strict .000Z timestamps, and soapenv:mustUnderstand=\"1\"."],
  "E-5004": ["XML-DSIG", "XML-DSig Canonicalization, Algorithm, Or Signature Failure", "Sign #Body-1 with Exc-C14N + SHA-1 + HMAC-SHA1 and wrap SignatureValue every 16 chars with CRLF."],
  "E-5005": ["SOAP-BODY", "Missing CDATA Encapsulation Or Business Metadata", "Include <myst:TargetResource>, <myst:CorrelationId>, and <myst:Payload encoding=\"JSN-99\"><![CDATA[...]]></myst:Payload>."],
  "E-6001": ["STATEFUL-SESSION", "Absent Or Unrecognized Mainframe Session Token", "Complete 4-phase handshake via X-Session-Phase: HELLO_INIT -> CHALLENGE_SOLVE -> BIND_CONTEXT -> ACTIVATE_LEASE."],
  "E-6002": ["STATEFUL-SESSION", "4-Phase Handshake Protocol State Machine Violation", "Execute phases in strict order with accurate puzzle proof, context HMAC-SHA256, and I-ACCEPT-ARBITRARY-EXPIRATION pledge."],
  "E-6003": ["STATEFUL-SESSION", "Spontaneous Or Random Session Expiration Event", "Your stateful session expired randomly. Restart from Phase 1 HELLO_INIT."],
  "E-6004": ["STATEFUL-SESSION", "Rolling Session Step-Token Desynchronization", "Echo X-Next-Session-Step-Token from your previous response in X-Session-Step-Token."],
  "E-6501": ["SUDOKU-GATE", "Unproven Recreational Logic Aptitude (Missing Sudoku)", "Fetch a 9x9 Sudoku from POST /cgi-bin/SudokuGate.asmx?op=NewPuzzle."],
  "E-6502": ["SUDOKU-GATE", "Unpiped Or Malformed Sudoku Solution Typography", "Format X-Sudoku-Solution as 9 rows of 9 digits separated by '|' pipes."],
  "E-6503": ["SUDOKU-GATE", "Mathematically Invalid Sudoku Completion", "Row/column/3x3 box duplicate or mutated fixed clue detected."],
  "E-6504": ["SUDOKU-GATE", "Expired, Foreign, Or Already-Consumed Sudoku Ticket", "Sudoku tickets are single-use and short-lived; request a new grid."],
  "E-9001": ["TRACE-ORACLE", "Unknown Or Tape-Archived Diagnostic Trace ID", "Trace exceeded 3 lookups and was archived to 9-track magnetic tape."],
  "E-9002": ["TRACE-ORACLE", "Trace Oracle Protocol Misuse", "Invoke POST /cgi-bin/TraceOracle.asmx?op=LookupTrace with X-Trace-Id and X-Oracle-Format: LEGACY-XML."],
};

const WARNINGS = {
  "W-104": "Temporal Cache Paradox Advisory: Writes cached for 1 year while reads return Age: -42.",
  "W-207": "Politeness Tax Levied: Malformed call penalized in rate-limit ledger.",
  "W-250": "Post-Quantum Lattice Shield Confirmed (Safe from 2040 quantum computers; still tunneling 1989 MD2 inside!).",
  "W-303": "Asymmetric Wire Endianness Flip: Request UTF-16LE -> Response UTF-16BE.",
  "W-409": "Approaching Unspecified Random Session Expiration.",
  "W-460": "Perl 5.005_03 middleware executed inside PHP 4.4.9 through the PECL perl extension (double interpreter overhead certified).",
  "W-470": "Request middleware executed by a legacy runtime (VBScript/ASP 3.0, ABAP 4.6C or ColdFusion 4.5); vendor support ended last millennium.",
  "W-2000": "Two-digit years in this payload are interpreted as 19xx. Y2K remediation was descoped by the Change Advisory Board.",
  "W-450": "Esoteric Mainframe Wire Format Certified (UN/EDIFACT D.96A, HL7 v2.3 MLLP, ISO 8583, W3C OWL 2 Web 3.0, or SAP R/3 1,063B IDoc).",
  "W-512": "Acceptable Cryptographic Obsolescence Confirmed (MD2/MD4/MD5/SHA-1).",
  "W-650": "Sudoku Aptitude Provisionally Acknowledged for this single call.",
  "W-901": "Post-1999 Epoch Drift Detected: Y2K contingency mode active.",
  "W-904": "Failure Completed Within Acceptable SLA Margins (HTTP 200 OK preserved).",
};

const xmlEsc = (s) =>
  String(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");

function opaqueFault(code, detail, warnings = [], extraHeaders = {}) {
  const seq = traceSeq++;
  const tid = `TRC-1999-${String(seq).padStart(6, "0")}-${sha1Bytes(`${seq}:${Date.now()}:${code}`).toString("hex").toUpperCase().slice(0, 10)}`;
  const allWarns = [...new Set([...warnings, "W-207", "W-904", "W-901"])];
  traceStore.set(tid, { tid, code, detail, warnings: allWarns, remaining: 3, ts: new Date().toISOString() });

  const body = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE soapenv:Envelope [<!ENTITY corp "CORP-1999">]>
<soapenv:Envelope ${MANDATORY_NAMESPACES.map(([k, v]) => `${k}="${v}"`).join(" ")}>
  <soapenv:Body>
    <soapenv:Fault>
      <faultcode>soapenv:Server.UndisclosedAnomaly</faultcode>
      <faultstring>Processing did not achieve affirmative equilibrium. Diagnostic details are withheld from the primary channel.</faultstring>
      <detail>
        <myst:OpaqueDiagnosticNotice>
          <myst:TraceId>${tid}</myst:TraceId>
          <myst:SuppressedWarningCount>${allWarns.length}</myst:SuppressedWarningCount>
          <myst:LookupProcedure>Invoke POST /cgi-bin/TraceOracle.asmx?op=LookupTrace with headers X-Trace-Id and X-Oracle-Format: LEGACY-XML.</myst:LookupProcedure>
          <myst:Copyright>&corp;</myst:Copyright>
        </myst:OpaqueDiagnosticNotice>
      </detail>
    </soapenv:Fault>
  </soapenv:Body>
</soapenv:Envelope>`;

  return new Response(body, {
    status: 200,
    headers: {
      "Content-Type": 'text/xml; charset="utf-8"',
      "X-Enterprise-Fault": "TRUE_FLAG",
      "X-Trace-Id": tid,
      "X-Trace-Oracle-Endpoint": "POST /cgi-bin/TraceOracle.asmx?op=LookupTrace",
      "X-Powered-By": "COBOL-CGI/0.94b (Netlify-Mainframe-Edge)",
      Warning: '299 api-mystifier "This API revision has been deprecated since 2003"',
      ...extraHeaders,
    },
  });
}

// ============================================================================
// 4-Phase Stateful Session Handshake (HMAC-sealed for serverless compatibility)
// ============================================================================

export function computePuzzleProof(secret, clientNonce, serverSalt, seed, mod) {
  const mac = hmacSha1Bytes(secret, `${clientNonce}:${serverSalt}`);
  const head = mac.readBigUInt64BE(0);
  const folded = (head ^ BigInt(seed)) % BigInt(mod);
  return `${folded.toString(16).toUpperCase().padStart(16, "0")}:${mac.toString("hex").toUpperCase().slice(16, 32)}`;
}

function handleSessionPhase(req, phase, clientId) {
  if (phase === "HELLO_INIT") {
    const clientNonce = (req.headers.get("x-client-nonce") || "").trim();
    if (clientNonce.length < 8) {
      return opaqueFault("E-6002", "Phase 1 HELLO_INIT requires X-Client-Nonce (min 8 chars).");
    }
    const serverSalt = `SALT-${crypto.randomBytes(8).toString("hex").toUpperCase()}`;
    const seed = crypto.randomInt(100000, 999999999);
    const mod = crypto.randomInt(997, 999983);
    const pendingId = sealObject("PEND1", { cli: clientId, cn: clientNonce, ss: serverSalt, seed, mod, exp: Date.now() + 60000 });
    return new Response(
      `<?xml version="1.0"?><myst:Phase1HelloAck xmlns:myst="urn:enterprise:mystifier:v1999"><myst:PendingId>${pendingId}</myst:PendingId><myst:ServerSalt>${serverSalt}</myst:ServerSalt><myst:Puzzle>${seed}:${mod}</myst:Puzzle></myst:Phase1HelloAck>`,
      {
        status: 200,
        headers: {
          "Content-Type": 'text/xml; charset="us-ascii"',
          "X-Session-Pending-Id": pendingId,
          "X-Server-Salt": serverSalt,
          "X-Handshake-Puzzle": `${seed}:${mod}`,
        },
      }
    );
  }
  if (phase === "CHALLENGE_SOLVE") {
    const pending = unsealObject("PEND1", req.headers.get("x-session-pending-id"));
    if (!pending || pending.cli !== clientId || Date.now() > pending.exp) {
      return opaqueFault("E-6002", "Unknown, foreign, or expired Phase 1 X-Session-Pending-Id.");
    }
    const expected = computePuzzleProof(SECRET, pending.cn, pending.ss, pending.seed, pending.mod);
    const got = (req.headers.get("x-puzzle-proof") || "").trim();
    if (got !== expected) {
      return opaqueFault("E-6002", `Phase 2 X-Puzzle-Proof mismatch (expected prefix '${expected.slice(0, 8)}...').`);
    }
    const keyFragment = `KFRAG-${crypto.randomBytes(8).toString("hex").toUpperCase()}`;
    const pending2 = sealObject("PEND2", { cli: clientId, kf: keyFragment, exp: Date.now() + 60000 });
    return new Response(
      `<?xml version="1.0"?><myst:Phase2Accepted xmlns:myst="urn:enterprise:mystifier:v1999"><myst:PendingId>${pending2}</myst:PendingId><myst:KeyFragment>${keyFragment}</myst:KeyFragment><myst:CipherSuite>${REQUIRED_CIPHER_SUITE}</myst:CipherSuite></myst:Phase2Accepted>`,
      {
        status: 200,
        headers: {
          "Content-Type": 'text/xml; charset="us-ascii"',
          "X-Session-Pending-Id": pending2,
          "X-Ephemeral-Key-Fragment": keyFragment,
          "X-Required-Cipher-Suite": REQUIRED_CIPHER_SUITE,
        },
      }
    );
  }
  if (phase === "BIND_CONTEXT") {
    const pid = req.headers.get("x-session-pending-id") || "";
    const pending = unsealObject("PEND2", pid);
    if (!pending || pending.cli !== clientId || Date.now() > pending.exp) {
      return opaqueFault("E-6002", "Invalid or expired Phase 2 X-Session-Pending-Id.");
    }
    if ((req.headers.get("x-session-pledge") || "").trim() !== REQUIRED_PLEDGE) {
      return opaqueFault("E-6002", `Phase 3 requires X-Session-Pledge: ${REQUIRED_PLEDGE}`);
    }
    if ((req.headers.get("x-cipher-suite") || "").trim() !== REQUIRED_CIPHER_SUITE) {
      return opaqueFault("E-6002", `Phase 3 requires X-Cipher-Suite: ${REQUIRED_CIPHER_SUITE}`);
    }
    const expectedSig = hmacSha256Bytes(SECRET, `${pid}:${pending.kf}:${clientId}`).toString("hex");
    if ((req.headers.get("x-context-signature") || "").trim().toLowerCase() !== expectedSig) {
      return opaqueFault("E-6002", `Phase 3 X-Context-Signature mismatch (expected prefix '${expectedSig.slice(0, 8)}...').`);
    }
    const actCode = `ACT-${crypto.randomBytes(8).toString("hex").toUpperCase()}`;
    const pending3 = sealObject("PEND3", { cli: clientId, act: actCode, exp: Date.now() + 60000 });
    return new Response(
      `<?xml version="1.0"?><myst:Phase3Bound xmlns:myst="urn:enterprise:mystifier:v1999"><myst:PendingId>${pending3}</myst:PendingId><myst:ActivationCode>${actCode}</myst:ActivationCode></myst:Phase3Bound>`,
      {
        status: 200,
        headers: {
          "Content-Type": 'text/xml; charset="us-ascii"',
          "X-Session-Pending-Id": pending3,
          "X-Activation-Code": actCode,
        },
      }
    );
  }
  if (phase === "ACTIVATE_LEASE") {
    const pending = unsealObject("PEND3", req.headers.get("x-session-pending-id"));
    if (!pending || pending.cli !== clientId || Date.now() > pending.exp) {
      return opaqueFault("E-6002", "Invalid or expired Phase 3 X-Session-Pending-Id.");
    }
    if ((req.headers.get("x-activation-code") || "").trim() !== pending.act) {
      return opaqueFault("E-6002", "Phase 4 X-Activation-Code mismatch.");
    }
    const randomTtlMs = crypto.randomInt(30, 120) * 1000;
    const step0 = `STEP-${crypto.randomBytes(8).toString("hex").toUpperCase()}`;
    const sessToken = sealObject("SESS-1999", { cli: clientId, exp: Date.now() + randomTtlMs, step: step0 });
    return new Response(
      `<?xml version="1.0"?><myst:Phase4Activated xmlns:myst="urn:enterprise:mystifier:v1999"><myst:SessionToken>${sessToken}</myst:SessionToken><myst:InitialStepToken>${step0}</myst:InitialStepToken></myst:Phase4Activated>`,
      {
        status: 200,
        headers: {
          "Content-Type": 'text/xml; charset="us-ascii"',
          "X-Session-Token": sessToken,
          "X-Next-Session-Step-Token": step0,
          "X-Enterprise-Warnings": "W-409",
        },
      }
    );
  }
  return opaqueFault("E-6002", `Unknown X-Session-Phase '${phase}'.`);
}

// ============================================================================
// HTTP HMAC Canonical String & Verification
// ============================================================================

export function buildHmacCanonical(outerMethod, target, headersObj, signedNames, wireBody, ts) {
  const revMethod = outerMethod.toLowerCase().split("").reverse().join("");
  let canonTarget = target;
  const qIdx = target.indexOf("?");
  if (qIdx >= 0) {
    const path = target.slice(0, qIdx);
    const params = target.slice(qIdx + 1).split("&").filter(Boolean).sort((a, b) => (b > a ? 1 : b < a ? -1 : 0));
    canonTarget = params.length ? `${path}?${params.join("&")}` : path;
  }
  const pairs = signedNames.map((n) => {
    const low = n.trim().toLowerCase();
    return [low, (headersObj[low] || "").trim()];
  });
  pairs.sort((a, b) => b[1].length - a[1].length || (b[0] > a[0] ? 1 : b[0] < a[0] ? -1 : 0));
  const hdrBlock = pairs.map(([k, v]) => `${k}=${v}`).join("\x1f");
  const wireMd5 = md5Bytes(wireBody).toString("hex").toUpperCase();
  return `${revMethod}\x1e${canonTarget}\x1e${hdrBlock}\x1e${wireMd5}\x1e${ts}`;
}

function parseSemicolonKv(str) {
  const out = {};
  let cur = "";
  let inQ = false;
  const parts = [];
  for (const ch of str) {
    if (ch === '"') { inQ = !inQ; cur += ch; }
    else if (ch === ";" && !inQ) { parts.push(cur); cur = ""; }
    else cur += ch;
  }
  if (cur) parts.push(cur);
  for (const p of parts) {
    const eq = p.indexOf("=");
    if (eq > 0) out[p.slice(0, eq).trim().toLowerCase()] = p.slice(eq + 1).trim();
  }
  return out;
}

function exclusiveC14n(xml) {
  return xml
    .replace(/\r\n/g, "\n")
    .replace(/\r/g, "\n")
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, (_, inner) => xmlEsc(inner))
    .replace(/<([A-Za-z0-9:_-]+)([^>]*)\/>/g, "<$1$2></$1>");
}

// ============================================================================
// Esoteric Enterprise Wire Bridge: UN/EDIFACT D.96A, HL7 v2.3 MLLP, ISO 8583
// ============================================================================

function edifactEscape(s) {
  return String(s).replace(/([?'+:])/g, "?$1");
}

function edifactUnescape(s) {
  let out = "";
  for (let i = 0; i < s.length; i++) {
    if (s[i] === "?" && i + 1 < s.length) {
      out += s[++i];
    } else {
      out += s[i];
    }
  }
  return out;
}

function edifactSplit(s, delim) {
  const parts = [];
  let cur = "";
  let escaped = false;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (escaped) {
      cur += "?" + ch;
      escaped = false;
    } else if (ch === "?") {
      escaped = true;
    } else if (ch === delim) {
      parts.push(cur);
      cur = "";
    } else {
      cur += ch;
    }
  }
  if (escaped) cur += "?";
  parts.push(cur);
  return parts;
}

export function encodeEdifact(val) {
  const segs = [
    "UNA:+.?'",
    "UNB+UNOA:1+MYSTIFIER+CLIENT+261128:1805+1999'",
    "UNH+1+INVOIC:D:96A:UN'",
  ];
  let ftxCount = 0;
  if (val !== null && typeof val === "object" && !Array.isArray(val)) {
    for (const [k, v] of Object.entries(val)) {
      segs.push(`FTX+AAA+++${edifactEscape(k)}:${edifactEscape(JSON.stringify(v))}'`);
      ftxCount++;
    }
  } else {
    segs.push(`FTX+AAA+++__root__:${edifactEscape(JSON.stringify(val))}'`);
    ftxCount++;
  }
  segs.push(`UNT+${2 + ftxCount}+1'`);
  segs.push("UNZ+1+1999'");
  return segs.join("\n");
}

export function decodeEdifact(input) {
  const trimmed = String(input || "").trim();
  if (!trimmed.startsWith("UNA:+.?'")) {
    return { err: ["E-4501", "Missing mandatory UN/EDIFACT Service String Advice 'UNA:+.?'' at byte 0."] };
  }
  const body = trimmed.slice("UNA:+.?'".length).trim();
  if (!body.endsWith("'")) {
    return { err: ["E-4501", "UN/EDIFACT interchange must terminate with segment terminator apostrophe (')."] };
  }
  const segments = edifactSplit(body, "'").map((s) => s.trim()).filter(Boolean);
  if (segments.length < 4) {
    return { err: ["E-4501", `UN/EDIFACT interchange truncated: expected >= 4 segments, got ${segments.length}.`] };
  }
  if (!segments[0].startsWith("UNB+UNOA:1+")) {
    return { err: ["E-4501", `First segment must start with 'UNB+UNOA:1+', got '${segments[0]}'.`] };
  }
  if (!segments[1].startsWith("UNH+") || !segments[1].includes("INVOIC:D:96A:UN")) {
    return { err: ["E-4501", `Message header must be UNH for INVOIC:D:96A:UN, got '${segments[1]}'.`] };
  }
  const unt = segments[segments.length - 2];
  const unz = segments[segments.length - 1];
  if (!unt.startsWith("UNT+") || !unz.startsWith("UNZ+")) {
    return { err: ["E-4501", "Missing required UNT/UNZ closing trailer segments."] };
  }
  const untFields = unt.split("+");
  const declared = Number.parseInt(untFields[1] || "", 10);
  const actual = segments.length - 2;
  if (!Number.isFinite(declared) || declared !== actual) {
    return { err: ["E-4501", `UNT segment count mismatch: declared ${untFields[1]}, actual ${actual} (UNH..UNT inclusive).`] };
  }
  const entries = [];
  for (const seg of segments.slice(2, -2)) {
    if (!seg.startsWith("FTX+AAA+++")) {
      return { err: ["E-4501", `Unsupported EDIFACT data segment '${seg}': expected 'FTX+AAA+++<key>:<val>'.`] };
    }
    const rest = seg.slice("FTX+AAA+++".length);
    const kv = edifactSplit(rest, ":");
    if (kv.length < 2) {
      return { err: ["E-4501", `Malformed FTX composite '${rest}': expected '<key>:<val>'.`] };
    }
    const key = edifactUnescape(kv[0]);
    const rawVal = edifactUnescape(kv.slice(1).join(":"));
    let parsed = rawVal;
    try { parsed = JSON.parse(rawVal); } catch {}
    entries.push([key, parsed]);
  }
  if (entries.length === 1 && entries[0][0] === "__root__") {
    return { value: entries[0][1] };
  }
  return { value: Object.fromEntries(entries) };
}

function hl7Escape(s) {
  return String(s)
    .replace(/\\/g, "\\E\\")
    .replace(/\|/g, "\\F\\")
    .replace(/\^/g, "\\S\\")
    .replace(/&/g, "\\T\\")
    .replace(/~/g, "\\R\\");
}

function hl7Unescape(s) {
  return String(s).replace(/\\([FSTRE])\\/g, (_, c) => {
    if (c === "F") return "|";
    if (c === "S") return "^";
    if (c === "T") return "&";
    if (c === "R") return "~";
    return "\\";
  });
}

function hl7TypeTag(v) {
  if (v === null) return "NULL";
  if (typeof v === "boolean") return "BOOL";
  if (typeof v === "number") return Number.isInteger(v) ? "INT" : "FLOAT";
  if (typeof v === "string") return "STR";
  return "JSON";
}

export function encodeHl7Mllp(val) {
  const segs = ["MSH|^~\\&|MYSTIFIER|KOUVOLA_4B|UPSTREAM|REST|202611281805||ADT^A01|1999|P|2.3"];
  if (val !== null && typeof val === "object" && !Array.isArray(val)) {
    let idx = 1;
    for (const [k, v] of Object.entries(val)) {
      segs.push(`ZMY|${idx++}|${hl7Escape(k)}^${hl7TypeTag(v)}^${hl7Escape(JSON.stringify(v))}`);
    }
  } else {
    segs.push(`ZMY|1|__root__^JSON^${hl7Escape(JSON.stringify(val))}`);
  }
  const body = Buffer.from(segs.join("\r") + "\r", "utf8");
  return Buffer.concat([Buffer.from([0x0b]), body, Buffer.from([0x1c, 0x0d])]);
}

export function decodeHl7Mllp(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input);
  if (buf.length < 12) {
    return { err: ["E-4502", "HL7 MLLP frame too short: require 0x0B start block, MSH|^~\\&|, and 0x1C 0x0D trailer."] };
  }
  if (buf[0] !== 0x0b) {
    return { err: ["E-4502", `Missing MLLP Start Block byte 0x0B (<VT>); saw 0x${buf[0].toString(16).toUpperCase().padStart(2, "0")}.`] };
  }
  if (buf[buf.length - 2] !== 0x1c || buf[buf.length - 1] !== 0x0d) {
    return { err: ["E-4502", "Missing MLLP End Block trailer 0x1C 0x0D (<FS><CR>)."] };
  }
  const inner = buf.subarray(1, buf.length - 2).toString("utf8");
  const segs = inner.split("\r").map((s) => s.replace(/^\n+/, "")).filter(Boolean);
  if (segs.length === 0 || !segs[0].startsWith("MSH|^~\\&|")) {
    return { err: ["E-4502", "Invalid HL7 MSH header: must begin with exact 5-delimiter sequence 'MSH|^~\\&|'."] };
  }
  const mshFields = segs[0].split("|");
  if (mshFields.length < 12 || mshFields[11] !== "2.3") {
    return { err: ["E-4502", `HL7 MSH-12 version must be '2.3' (saw '${mshFields[11] || "<missing>"}').`] };
  }
  const entries = [];
  for (const seg of segs.slice(1)) {
    const fields = seg.split("|");
    if (fields.length < 3 || fields[0] !== "ZMY") {
      return { err: ["E-4502", `Unsupported HL7 segment '${seg}': expected 'ZMY|<seq>|<key>^<type>^<val>'.`] };
    }
    const comps = fields[2].split("^");
    if (comps.length < 3) {
      return { err: ["E-4502", `Malformed HL7 ZMY-2 component '${fields[2]}': expected '<key>^<type>^<val>'.`] };
    }
    const key = hl7Unescape(comps[0]);
    const rawVal = hl7Unescape(comps.slice(2).join("^"));
    let parsed = rawVal;
    try { parsed = JSON.parse(rawVal); } catch {}
    entries.push([key, parsed]);
  }
  if (entries.length === 1 && entries[0][0] === "__root__") {
    return { value: entries[0][1] };
  }
  return { value: Object.fromEntries(entries) };
}

export function encodeIso8583(val) {
  const payload = JSON.stringify(val);
  const byteLen = Buffer.byteLength(payload, "utf8");
  if (byteLen > 999) {
    return { err: ["E-4503", `ISO 8583 Field 48 LLLVAR maximum length is 999 bytes (got ${byteLen}).`] };
  }
  let amountMinor = 1999;
  if (val && typeof val === "object" && !Array.isArray(val)) {
    for (const k of ["total", "amount", "price"]) {
      if (typeof val[k] === "number" && Number.isFinite(val[k]) && val[k] >= 0) {
        amountMinor = Math.round(val[k] * 100);
        break;
      }
    }
  }
  const pan = "4999199919991999";
  const frame =
    "0100" +
    "7020000000810000" +
    String(pan.length).padStart(2, "0") +
    pan +
    "000000" +
    String(amountMinor).padStart(12, "0") +
    "001999" +
    "ESB90001" +
    String(byteLen).padStart(3, "0") +
    payload;
  return { frame };
}

export function decodeIso8583(input) {
  const s = String(input || "").trim();
  if (s.length < 20) {
    return { err: ["E-4503", "ISO 8583 frame too short: require 4-digit MTI + 16-hex Primary Bitmap."] };
  }
  const mti = s.slice(0, 4);
  if (!/^\d{4}$/.test(mti)) {
    return { err: ["E-4503", `Invalid ISO 8583 MTI '${mti}': must be 4 ASCII digits.`] };
  }
  const bitmapHex = s.slice(4, 20);
  if (!/^[0-9A-Fa-f]{16}$/.test(bitmapHex)) {
    return { err: ["E-4503", `Invalid 64-bit Primary Bitmap '${bitmapHex}': must be 16 hex chars.`] };
  }
  const bitmap = BigInt("0x" + bitmapHex);
  if ((bitmap & (1n << 63n)) !== 0n) {
    return { err: ["E-4503", "Secondary 128-bit bitmap bit 1 is set; EsotericBridge requires 64-bit Primary Bitmap."] };
  }
  if ((bitmap & (1n << BigInt(64 - 48))) === 0n) {
    return { err: ["E-4503", "Primary Bitmap lacks mandatory bit 48 (Field 48 LLLVAR Private Payload)."] };
  }
  const buf = Buffer.from(s.slice(20), "utf8");
  let pos = 0;
  let field48 = null;

  const take = (n, label) => {
    if (pos + n > buf.length) throw ["E-4503", `ISO 8583 truncated reading ${label} (needed ${n}B at ${pos}).`];
    const slice = buf.subarray(pos, pos + n).toString("utf8");
    pos += n;
    return slice;
  };
  const takeDigits = (n, label) => {
    const v = take(n, label);
    if (!/^\d+$/.test(v)) throw ["E-4503", `Non-digit ISO 8583 value '${v}' for ${label}.`];
    return v;
  };

  try {
    for (let bit = 2; bit <= 64; bit++) {
      if ((bitmap & (1n << BigInt(64 - bit))) === 0n) continue;
      if (bit === 2) {
        const len = Number.parseInt(takeDigits(2, "Field 2 LLVAR len"), 10);
        take(len, "Field 2 PAN");
      } else if (bit === 3) {
        takeDigits(6, "Field 3 Processing Code");
      } else if (bit === 4) {
        takeDigits(12, "Field 4 Amount");
      } else if (bit === 11) {
        takeDigits(6, "Field 11 STAN");
      } else if (bit === 41) {
        take(8, "Field 41 Terminal ID");
      } else if (bit === 48) {
        const len = Number.parseInt(takeDigits(3, "Field 48 LLLVAR len"), 10);
        field48 = take(len, "Field 48 Private Payload");
      } else {
        throw ["E-4503", `Unsupported ISO 8583 bitmap bit ${bit} set in '${bitmapHex}'.`];
      }
    }
    if (pos !== buf.length) {
      throw ["E-4503", `ISO 8583 frame has ${buf.length - pos} trailing unmapped byte(s).`];
    }
    return { value: JSON.parse(field48) };
  } catch (e) {
    return { err: Array.isArray(e) ? e : ["E-4503", `ISO 8583 Field 48 JSON invalid: ${e.message || e}`] };
  }
}

function xmlUnescBasic(s) {
  return String(s)
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&gt;/g, ">")
    .replace(/&lt;/g, "<")
    .replace(/&amp;/g, "&");
}

function xsdTypeFor(v) {
  if (v === null) return "xsd:nil";
  if (typeof v === "boolean") return "xsd:boolean";
  if (typeof v === "number") return Number.isInteger(v) ? "xsd:integer" : "xsd:decimal";
  if (typeof v === "string") return "xsd:string";
  return "rdf:JSON";
}

export function encodeOwl2RdfXml(val) {
  const pairs =
    val !== null && typeof val === "object" && !Array.isArray(val)
      ? Object.entries(val)
      : [["__root__", val]];
  const fieldsXml = pairs
    .map(
      ([k, v], idx) => `    <myst:hasBureaucraticField>
      <owl:NamedIndividual rdf:about="#Field_${idx + 1}">
        <rdf:type rdf:resource="#TypedAssertion"/>
        <myst:predicateName>${xmlEsc(k)}</myst:predicateName>
        <myst:xsdDatatype>${xsdTypeFor(v)}</myst:xsdDatatype>
        <myst:lexicalValue rdf:datatype="http://www.w3.org/2001/XMLSchema#string">${xmlEsc(JSON.stringify(v))}</myst:lexicalValue>
      </owl:NamedIndividual>
    </myst:hasBureaucraticField>`
    )
    .join("\n");

  return `<?xml version="1.0" encoding="UTF-8"?>
<rdf:RDF
    xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"
    xmlns:rdfs="http://www.w3.org/2000/01/rdf-schema#"
    xmlns:owl="http://www.w3.org/2002/07/owl#"
    xmlns:xsd="http://www.w3.org/2001/XMLSchema#"
    xmlns:myst="http://api-mystifier.corp/ontology/1999#"
    xml:base="http://api-mystifier.corp/ontology/1999#">
  <owl:Ontology rdf:about="http://api-mystifier.corp/ontology/1999">
    <owl:versionInfo>OWL2-DL-1999.4</owl:versionInfo>
    <rdfs:comment>True W3C Web 3.0 Semantic Enterprise Payload (OWL 2 DL, Not Blockchain)</rdfs:comment>
  </owl:Ontology>
  <owl:Class rdf:about="#TypedAssertion"/>
  <owl:Class rdf:about="#EnterprisePayload">
    <rdfs:subClassOf>
      <owl:Restriction>
        <owl:onProperty rdf:resource="#hasBureaucraticField"/>
        <owl:minQualifiedCardinality rdf:datatype="http://www.w3.org/2001/XMLSchema#nonNegativeInteger">1</owl:minQualifiedCardinality>
        <owl:onClass rdf:resource="#TypedAssertion"/>
      </owl:Restriction>
    </rdfs:subClassOf>
  </owl:Class>
  <owl:NamedIndividual rdf:about="#PayloadInstance">
    <rdf:type rdf:resource="#EnterprisePayload"/>
${fieldsXml}
  </owl:NamedIndividual>
</rdf:RDF>
`;
}

export function decodeOwl2RdfXml(input) {
  const s = String(input || "").trim();
  if (!s.includes("http://www.w3.org/2002/07/owl#")) {
    const low = s.toLowerCase();
    if (low.includes("ethereum") || low.includes("solidity") || low.includes("wallet")) {
      return {
        err: [
          "E-4504",
          'Cryptocurrency/blockchain payload rejected! API Mystifier enforces Tim Berners-Lee\'s W3C Web 3.0 Semantic Web (xmlns:owl="http://www.w3.org/2002/07/owl#").',
        ],
      };
    }
    return { err: ["E-4504", "Missing mandatory W3C OWL 2 namespace URI 'http://www.w3.org/2002/07/owl#'."] };
  }
  if (!s.includes("http://www.w3.org/1999/02/22-rdf-syntax-ns#") || !s.includes("<rdf:RDF")) {
    return { err: ["E-4504", "Missing mandatory RDF/XML root <rdf:RDF> and rdf namespace."] };
  }
  if (!s.includes("<owl:Ontology") || !s.includes("<owl:Restriction>")) {
    return { err: ["E-4504", "OWL 2 DL document must declare both <owl:Ontology> and <owl:Restriction>."] };
  }
  if (!s.includes('<owl:NamedIndividual rdf:about="#PayloadInstance">')) {
    return { err: ["E-4504", 'Missing <owl:NamedIndividual rdf:about="#PayloadInstance">.'] };
  }
  const entries = [];
  const re = /<myst:predicateName>([\s\S]*?)<\/myst:predicateName>[\s\S]*?<myst:lexicalValue[^>]*>([\s\S]*?)<\/myst:lexicalValue>/g;
  let m;
  while ((m = re.exec(s)) !== null) {
    const key = xmlUnescBasic(m[1]);
    const rawVal = xmlUnescBasic(m[2]);
    let parsed = rawVal;
    try { parsed = JSON.parse(rawVal); } catch {}
    entries.push([key, parsed]);
  }
  if (entries.length === 0) {
    return { err: ["E-4504", "OWL 2 PayloadInstance violated minQualifiedCardinality=1: zero <myst:predicateName> assertions."] };
  }
  if (entries.length === 1 && entries[0][0] === "__root__") {
    return { value: entries[0][1] };
  }
  return { value: Object.fromEntries(entries) };
}

export function encodeSapIdoc(val) {
  const padRightBytes = (str, width) => {
    const bLen = Buffer.byteLength(str, "utf8");
    if (bLen > width) throw ["E-4505", `SAP IDoc fixed-width field overflow: '${str}' is ${bLen}B (max ${width}B).`];
    return str + " ".repeat(width - bLen);
  };
  try {
    const dc40Prefix =
      padRightBytes("EDI_DC40", 10) +
      "800" +
      "0000000000001999" +
      "46C " +
      "30" +
      "2" +
      "2" +
      "  " +
      padRightBytes("ZMYST_ORDERS05", 30) +
      padRightBytes("ZMYST_EXT99", 30) +
      padRightBytes("ORDERS", 30) +
      padRightBytes("LS", 10) +
      padRightBytes("MYSTIFIER", 10) +
      padRightBytes("LS", 10) +
      padRightBytes("SAPIDES800", 10);
    const dc40 = padRightBytes(dc40Prefix, 524);

    const pairs =
      val !== null && typeof val === "object" && !Array.isArray(val)
        ? Object.entries(val).map(([k, v]) => [k, JSON.stringify(v)])
        : [["__root__", JSON.stringify(val)]];

    const lines = [dc40];
    pairs.forEach(([k, raw], idx) => {
      const valBytes = Buffer.byteLength(raw, "utf8");
      if (valBytes > 964) {
        throw ["E-4505", `SAP EDI_DD40 SDATA overflow for '${k}': ${valBytes}B exceeds 964B payload area.`];
      }
      const hdr =
        padRightBytes("Z1MYST_FIELD", 30) +
        "800" +
        "0000000000001999" +
        String(idx + 1).padStart(6, "0") +
        "000000" +
        "01";
      const sdata = padRightBytes(k, 32) + String(valBytes).padStart(4, "0") + raw + " ".repeat(1000 - 36 - valBytes);
      lines.push(hdr + sdata);
    });
    return { frame: lines.join("\n") };
  } catch (e) {
    return { err: Array.isArray(e) ? e : ["E-4505", String(e)] };
  }
}

export function decodeSapIdoc(input) {
  const lines = String(input || "").split("\n").map((l) => (l.endsWith("\r") ? l.slice(0, -1) : l));
  while (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
  if (lines.length < 2) {
    return { err: ["E-4505", "SAP IDoc flat file requires EDI_DC40 (524B) + at least one EDI_DD40 (1,063B)."] };
  }
  const dc40Buf = Buffer.from(lines[0], "utf8");
  if (!lines[0].startsWith("EDI_DC40  ")) {
    return { err: ["E-4505", "SAP IDoc line 1 must start with 10-byte TABNAM 'EDI_DC40  '."] };
  }
  if (dc40Buf.length !== 524) {
    return { err: ["E-4505", `SAP EDI_DC40 control record byte-width violation: expected exact 524B, got ${dc40Buf.length}B.`] };
  }
  const entries = [];
  for (let i = 1; i < lines.length; i++) {
    const rowBuf = Buffer.from(lines[i], "utf8");
    if (rowBuf.length !== 1063) {
      return { err: ["E-4505", `SAP EDI_DD40 record #${i} byte-width violation: expected exact 1,063B (63B header + 1,000B SDATA), got ${rowBuf.length}B.`] };
    }
    const segnam = rowBuf.subarray(0, 30).toString("utf8").trimEnd();
    if (segnam !== "Z1MYST_FIELD") {
      return { err: ["E-4505", `Unsupported SAP IDoc segment '${segnam}' on record #${i}: expected 'Z1MYST_FIELD'.`] };
    }
    const sdata = rowBuf.subarray(63);
    const key = sdata.subarray(0, 32).toString("utf8").trimEnd();
    const lenStr = sdata.subarray(32, 36).toString("utf8");
    if (!/^\d{4}$/.test(lenStr)) {
      return { err: ["E-4505", `Invalid 4-digit SDATA value length '${lenStr}' on record #${i}.`] };
    }
    const valLen = Number.parseInt(lenStr, 10);
    if (36 + valLen > sdata.length) {
      return { err: ["E-4505", `SAP SDATA length ${valLen} exceeds 964B payload area on record #${i}.`] };
    }
    const rawVal = sdata.subarray(36, 36 + valLen).toString("utf8");
    let parsed = rawVal;
    try { parsed = JSON.parse(rawVal); } catch {}
    entries.push([key, parsed]);
  }
  if (entries.length === 1 && entries[0][0] === "__root__") {
    return { value: entries[0][1] };
  }
  return { value: Object.fromEntries(entries) };
}

export function crc16Ccitt(buf) {
  const bytes = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  let crc = 0xffff;
  for (const b of bytes) {
    crc ^= b << 8;
    for (let i = 0; i < 8; i++) {
      crc = crc & 0x8000 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
    }
  }
  return crc;
}

export function encodeSputnikNip16(val) {
  const buf = Buffer.from(JSON.stringify(val), "utf8");
  const hex = buf.toString("hex").toUpperCase();
  const crc = crc16Ccitt(buf).toString(16).toUpperCase().padStart(4, "0");
  return `PS1-NIP16|20.005MHz|40.002MHz|ORBIT:1957|BEEP:0.3s-0.3s-0.3s|TELEM:${hex}|CRC16:${crc}|END:OKB1`;
}

export function decodeSputnikNip16(input) {
  const s = String(input || "").trim();
  if (!s.startsWith("PS1-NIP16|20.005MHz|40.002MHz|ORBIT:1957|")) {
    return { err: ["E-4506", "Missing mandatory Sputnik-1 / NIP-16 carrier header 'PS1-NIP16|20.005MHz|40.002MHz|ORBIT:1957|'."] };
  }
  if (!s.endsWith("|END:OKB1")) {
    return { err: ["E-4506", "Missing mandatory Korolev OKB-1 telemetry terminator '|END:OKB1'."] };
  }
  const parts = s.split("|");
  if (parts.length !== 8) {
    return { err: ["E-4506", `Expected 8 pipe-delimited NIP-16 fields, got ${parts.length}.`] };
  }
  if (!parts[4].startsWith("BEEP:") || !parts[4].includes("0.3s")) {
    return { err: ["E-4506", `Invalid Sputnik-1 pulse-width BEEP cadence '${parts[4]}' (require 0.3s).`] };
  }
  if (!parts[5].startsWith("TELEM:") || !parts[6].startsWith("CRC16:")) {
    return { err: ["E-4506", "Missing TELEM:<HEX> or CRC16:<4HEX> segment."] };
  }
  const telemHex = parts[5].slice("TELEM:".length);
  const crcHex = parts[6].slice("CRC16:".length);
  if (telemHex.length % 2 !== 0 || !/^[0-9A-Fa-f]+$/.test(telemHex) || !/^[0-9A-Fa-f]{4}$/.test(crcHex)) {
    return { err: ["E-4506", "Malformed TELEM hex payload or 4-hex CRC16 field."] };
  }
  const buf = Buffer.from(telemHex, "hex");
  const actualCrc = crc16Ccitt(buf).toString(16).toUpperCase().padStart(4, "0");
  if (crcHex.toUpperCase() !== actualCrc) {
    return { err: ["E-4506", `Sputnik NIP-16 CRC-16-CCITT mismatch: declared ${crcHex}, actual ${actualCrc}.`] };
  }
  try {
    return { value: JSON.parse(buf.toString("utf8")) };
  } catch (e) {
    return { err: ["E-4506", `Sputnik TELEM JSON invalid: ${e.message}`] };
  }
}

// ABAP Compatibility Layer for Visual Basic 6.0 (E-4507): JSON as an ABAP-style VB6 .bas module.
const ABAP_VB_LINE_WIDTH = 72;
const ABAP_VB_MODULE = "ZMYST_ABAP_COMPAT";

function jsonAsciiOnly(json) {
  return json.replace(/[^\x00-\x7f]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
}

export function encodeAbapVb6(val) {
  const json = jsonAsciiOnly(JSON.stringify(val));
  const chunks = [];
  for (let i = 0; i < json.length; i += ABAP_VB_LINE_WIDTH) chunks.push(json.slice(i, i + ABAP_VB_LINE_WIDTH));
  const n = chunks.length;
  const crc = crc16Ccitt(Buffer.from(json, "ascii")).toString(16).toUpperCase().padStart(4, "0");
  const lines = [
    `Attribute VB_Name = "${ABAP_VB_MODULE}"`,
    "' *&---------------------------------------------------------------------*",
    `' *& Report  ${ABAP_VB_MODULE}  (ABAP 4.6C compatibility layer for VB6)`,
    "' *&---------------------------------------------------------------------*",
    "Option Explicit",
    "Option Base 0",
    "",
    `Private gt_payload(0 To ${n - 1}) As String  ' DATA gt_payload TYPE STANDARD TABLE OF char72.`,
    "Private sy_subrc As Integer              ' sy-subrc",
    "",
    "Public Sub START_OF_SELECTION()",
    ...chunks.map((c, i) => `    gt_payload(${i}) = "${c.replace(/"/g, '""')}"`),
    `    Call BAPI_TRANSACTION_COMMIT(${n}, &H${crc}&)`,
    '    If sy_subrc <> 0 Then Err.Raise vbObjectError + 4507, "ZMYST", "MESSAGE e001(zmyst)."',
    "End Sub",
  ];
  return lines.join("\r\n") + "\r\n";
}

export function decodeAbapVb6(input) {
  const s = String(input || "");
  const err = (m) => ({ err: ["E-4507", m] });
  if (!s.includes("\r\n") || s.replace(/\r\n/g, "").includes("\n")) {
    return err("VB6 .bas modules require CRLF line endings (bare LF detected).");
  }
  if (/[^\x00-\x7f]/.test(s)) {
    return err("VB6 module contains non-ANSI bytes; escape them as \\uXXXX inside the JSON.");
  }
  const lines = s.replace(/(\r\n)+$/, "").split("\r\n");
  const m = /^Attribute VB_Name = "(.*)"$/.exec(lines[0] || "");
  if (!m) return err('First line must be \'Attribute VB_Name = "Z..."\'.');
  const name = m[1];
  if (!/^[ZY]/.test(name) || name.length > 30) {
    return err(`Module '${name}' is outside the ABAP customer namespace (must start with Z or Y, max 30 chars).`);
  }
  if (!lines.some((l) => l.trim() === "Option Explicit")) {
    return err("Missing 'Option Explicit' (implicit Variants violate ABAP strict typing).");
  }
  const start = lines.findIndex((l) => l.trim() === "Public Sub START_OF_SELECTION()");
  if (start < 0) return err("Missing 'Public Sub START_OF_SELECTION()' event block.");
  const endRel = lines.slice(start).findIndex((l) => l.trim() === "End Sub");
  if (endRel < 0) return err("START_OF_SELECTION is not closed with 'End Sub'.");
  const end = start + endRel;

  let payload = "";
  let count = 0;
  let commit = null;
  for (const line of lines.slice(start + 1, end)) {
    const t = line.trim();
    if (t.startsWith("gt_payload(")) {
      if (commit) return err("APPEND to gt_payload after BAPI_TRANSACTION_COMMIT.");
      const rest = t.slice("gt_payload(".length);
      const sep = rest.indexOf(") = ");
      if (sep < 0) return err(`Malformed payload line '${t}'.`);
      const idx = rest.slice(0, sep);
      const lit = rest.slice(sep + 4);
      if (!/^\d+$/.test(idx) || Number(idx) !== count) {
        return err(`gt_payload index ${idx} out of sequence (expected ${count}).`);
      }
      if (lit.length < 2 || !lit.startsWith('"') || !lit.endsWith('"')) {
        return err(`Payload line ${count} is not a VB string literal.`);
      }
      const inner = lit.slice(1, -1);
      if (inner.replace(/""/g, "").includes('"')) return err(`Unescaped quote in payload line ${count} (use "").`);
      const chunk = inner.replace(/""/g, '"');
      if (chunk.length > ABAP_VB_LINE_WIDTH) {
        return err(`Payload line ${count} is ${chunk.length} chars; char72 allows ${ABAP_VB_LINE_WIDTH}.`);
      }
      payload += chunk;
      count += 1;
    } else if (t.startsWith("Call BAPI_TRANSACTION_COMMIT(")) {
      const args = t.slice("Call BAPI_TRANSACTION_COMMIT(".length);
      if (!args.endsWith(")")) return err("Malformed BAPI_TRANSACTION_COMMIT call.");
      const parts = args.slice(0, -1).split(", &H");
      if (parts.length !== 2) return err("BAPI_TRANSACTION_COMMIT needs (<lines>, &H<CRC16>&).");
      if (!parts[1].endsWith("&")) return err("CRC literal must carry the VB Long suffix '&' (&HFFFF alone is -1).");
      const crcHex = parts[1].slice(0, -1);
      if (!/^\d+$/.test(parts[0])) return err(`Bad line count '${parts[0]}'.`);
      if (!/^[0-9A-Fa-f]{1,4}$/.test(crcHex)) return err(`Bad CRC-16 literal '${crcHex}'.`);
      commit = { n: Number(parts[0]), crc: parseInt(crcHex, 16) };
    }
  }
  if (!commit) return err("Missing BAPI_TRANSACTION_COMMIT (LUW never committed).");
  if (count === 0) return err("Internal table gt_payload is empty (sy-subrc = 4).");
  if (commit.n !== count) return err(`BAPI_TRANSACTION_COMMIT declares ${commit.n} lines but gt_payload has ${count}.`);
  const decl = `Private gt_payload(0 To ${count - 1}) As String`;
  if (!lines.some((l) => l.startsWith(decl))) return err(`Missing or wrong declaration '${decl}'.`);
  const actual = crc16Ccitt(Buffer.from(payload, "ascii"));
  if (actual !== commit.crc) {
    const h = (x) => x.toString(16).toUpperCase().padStart(4, "0");
    return err(`CRC-16-CCITT mismatch: declared ${h(commit.crc)}, actual ${h(actual)} (transport request corrupted).`);
  }
  try {
    return { value: JSON.parse(payload) };
  } catch (e) {
    return err(`gt_payload JSON invalid: ${e.message}`);
  }
}

// ANSI MUMPS (M) global export (E-4508): JSON stored as ^MYST(1999,"PAYLOAD",n) nodes.
const MUMPS_CHUNK = 200;
const MUMPS_ROUTINE = "ZMYSTGBL";

export function encodeMumps(val) {
  const json = jsonAsciiOnly(JSON.stringify(val));
  const chunks = [];
  for (let i = 0; i < json.length; i += MUMPS_CHUNK) chunks.push(json.slice(i, i + MUMPS_CHUNK));
  const crc = crc16Ccitt(Buffer.from(json, "ascii")).toString(16).toUpperCase().padStart(4, "0");
  const q = (v) => `"${v.replace(/"/g, '""')}"`;
  return [
    `${MUMPS_ROUTINE} ;API MYSTIFIER/ESB99;GLOBAL PAYLOAD EXPORT;;1999.4;ANSI X11.1-1995`,
    " ;;Z namespace = site-specific. Do not distribute via KIDS.",
    ' K ^MYST(1999,"PAYLOAD")',
    ` S ^MYST(1999,"PAYLOAD",0)=${q(`MYST PAYLOAD^1999.4^${chunks.length}^${crc}`)}`,
    ...chunks.map((c, i) => ` S ^MYST(1999,"PAYLOAD",${i + 1})=${q(c)}`),
    " Q",
    "",
  ].join("\n");
}

export function decodeMumps(input) {
  const err = (m) => ({ err: ["E-4508", m] });
  const s = String(input || "").replace(/\r\n/g, "\n");
  if (/[^\x00-\x7f]/.test(s)) return err("MUMPS routine contains non-ASCII bytes; escape them as \\uXXXX inside the JSON.");
  const lines = s.replace(/\n+$/, "").split("\n");
  const head = /^([%A-Z][A-Z0-9]*)( |$)/.exec(lines[0] || "");
  if (!head) return err("Line 1 must start with an uppercase routine label.");
  if (!head[1].startsWith("Z") || head[1].length > 8) {
    return err(`Routine '${head[1]}' must be in the site-local Z namespace and at most 8 characters.`);
  }
  if (lines[lines.length - 1] !== " Q") return err("Routine must end with ' Q' (falls off the end into the next routine).");
  let zero = null;
  const nodes = [];
  for (let n = 1; n < lines.length; n++) {
    const line = lines[n];
    if (!/^ [^ \t]/.test(line)) return err(`Line ${n + 1}: every line after the label must start with exactly one space (linestart).`);
    const body = line.slice(1);
    if (body.startsWith(";")) continue;
    const word = /^([A-Za-z]+)/.exec(body)?.[1] || "";
    if (word.length > 1) return err(`Line ${n + 1}: command '${word}' must be abbreviated (S, K, Q). Nobody types SET.`);
    if (body === "Q") continue;
    if (body.startsWith('K ^MYST(1999,"PAYLOAD")')) continue;
    const m = /^S \^MYST\(1999,"PAYLOAD",(\d+)\)="((?:[^"]|"")*)"$/.exec(body);
    if (!m) return err(`Line ${n + 1}: expected S ^MYST(1999,"PAYLOAD",n)="...".`);
    const value = m[2].replace(/""/g, '"');
    if (value.length > 255) return err(`Line ${n + 1}: string of ${value.length} chars exceeds the 255-character M string limit.`);
    const sub = Number(m[1]);
    if (sub === 0) {
      zero = value;
    } else {
      if (sub !== nodes.length + 1) return err(`Line ${n + 1}: node ${sub} out of $ORDER sequence (expected ${nodes.length + 1}).`);
      nodes.push(value);
    }
  }
  if (zero === null) return err('Missing zero node ^MYST(1999,"PAYLOAD",0).');
  const zp = zero.split("^");
  if (zp.length !== 4 || zp[0] !== "MYST PAYLOAD" || !/^\d+$/.test(zp[2]) || !/^[0-9A-F]{4}$/.test(zp[3])) {
    return err(`Zero node '${zero}' is not "MYST PAYLOAD^<version>^<count>^<CRC16>".`);
  }
  if (Number(zp[2]) !== nodes.length) return err(`Zero node declares ${zp[2]} nodes but the global has ${nodes.length}.`);
  if (nodes.length === 0) return err("Global ^MYST(1999,\"PAYLOAD\") has no data nodes ($DATA=1).");
  const payload = nodes.join("");
  const actual = crc16Ccitt(Buffer.from(payload, "ascii")).toString(16).toUpperCase().padStart(4, "0");
  if (actual !== zp[3]) return err(`CRC-16-CCITT mismatch: zero node says ${zp[3]}, global holds ${actual} (journal corruption).`);
  try {
    return { value: JSON.parse(payload) };
  } catch (e) {
    return err(`^MYST payload JSON invalid: ${e.message}`);
  }
}

// ============================================================================
// X.500 Directory Entry (DER) (E-4509)
// ============================================================================
const X500_OID = { C: "2.5.4.6", O: "2.5.4.10", OU: "2.5.4.11", CN: "2.5.4.3", serialNumber: "2.5.4.5", description: "2.5.4.13" };
const X500_UB_DESCRIPTION = 1024;
const X500_CHUNK = 1000; // leaves room for the "NNNN " sequence prefix

function derLen(n) {
  if (n < 0x80) return Buffer.from([n]);
  const bytes = [];
  for (let v = n; v > 0; v >>= 8) bytes.unshift(v & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
function derTlv(tag, content) {
  return Buffer.concat([Buffer.from([tag]), derLen(content.length), content]);
}
function derOid(oid) {
  const parts = oid.split(".").map(Number);
  const out = [40 * parts[0] + parts[1]];
  for (const p of parts.slice(2)) {
    const stack = [p & 0x7f];
    for (let v = p >> 7; v > 0; v >>= 7) stack.unshift(0x80 | (v & 0x7f));
    out.push(...stack);
  }
  return derTlv(0x06, Buffer.from(out));
}
function derSetOf(items) {
  // DER: SET OF elements sorted by their encodings (shorter padded with zeros)
  const sorted = [...items].sort((a, b) => {
    const n = Math.max(a.length, b.length);
    for (let i = 0; i < n; i++) {
      const x = a[i] ?? 0, y = b[i] ?? 0;
      if (x !== y) return x - y;
    }
    return 0;
  });
  return derTlv(0x31, Buffer.concat(sorted));
}
const derSeq = (...items) => derTlv(0x30, Buffer.concat(items));
const derAva = (type, tag, value) => derSeq(derOid(X500_OID[type]), derTlv(tag, Buffer.from(value, "utf8")));

export function encodeX500(val) {
  const json = JSON.stringify(val);
  const crc = crc16Ccitt(Buffer.from(json, "utf8")).toString(16).toUpperCase().padStart(4, "0");
  const chars = [...json];
  const chunks = [];
  for (let i = 0; i < chars.length; i += X500_CHUNK) chunks.push(chars.slice(i, i + X500_CHUNK).join(""));
  const rdn = [
    ["C", 0x13, "FI"],
    ["O", 0x0c, "API Mystifier ESB99"],
    ["OU", 0x0c, "Middleware Directory"],
    ["CN", 0x0c, `Payload ${crc}`],
  ];
  const name = derSeq(...rdn.map(([t, tag, v]) => derSetOf([derAva(t, tag, v)])));
  const attrs = derSeq(
    derSeq(derOid(X500_OID.serialNumber), derSetOf([derTlv(0x13, Buffer.from(crc, "ascii"))])),
    derSeq(
      derOid(X500_OID.description),
      derSetOf(chunks.map((c, i) => derTlv(0x0c, Buffer.from(`${String(i + 1).padStart(4, "0")} ${c}`, "utf8"))))
    )
  );
  const der = derSeq(name, attrs);
  const b64 = der.toString("base64").match(/.{1,64}/g).join("\n");
  const dn = `CN=Payload ${crc}, OU=Middleware Directory, O=API Mystifier ESB99, C=FI`;
  return `-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: ${dn}\n\n${b64}\n-----END X.500 DIRECTORY ENTRY-----\n`;
}

function derRead(buf, pos, expectTag, what) {
  if (pos + 2 > buf.length) throw `truncated ${what}`;
  const tag = buf[pos];
  if (expectTag !== undefined && tag !== expectTag) throw `${what}: expected tag 0x${expectTag.toString(16)}, got 0x${tag.toString(16)}`;
  let len = buf[pos + 1];
  let hdr = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 3) throw `${what}: unsupported length form`;
    len = 0;
    for (let i = 0; i < n; i++) len = (len << 8) | buf[pos + 2 + i];
    hdr += n;
    if (len < 0x80 || (n > 1 && buf[pos + 2] === 0)) throw `${what}: non-minimal DER length encoding`;
  }
  const end = pos + hdr + len;
  if (end > buf.length) throw `${what}: length overruns buffer`;
  return { tag, start: pos + hdr, end, raw: buf.subarray(pos, end), content: buf.subarray(pos + hdr, end) };
}
function derParseChildren(buf, start, end, what) {
  const out = [];
  for (let p = start; p < end; ) {
    const c = derRead(buf, p, undefined, what);
    if (c.end > end) throw `${what}: child overruns parent`;
    out.push(c);
    p = c.end;
  }
  return out;
}
function derOidString(content) {
  const parts = [Math.floor(content[0] / 40), content[0] % 40];
  let v = 0;
  for (const b of content.subarray(1)) {
    v = (v << 7) | (b & 0x7f);
    if (!(b & 0x80)) { parts.push(v); v = 0; }
  }
  return parts.join(".");
}
function derIsSorted(buf, children) {
  for (let i = 1; i < children.length; i++) {
    const a = children[i - 1].raw, b = children[i].raw;
    const n = Math.max(a.length, b.length);
    for (let k = 0; k < n; k++) {
      const x = a[k] ?? 0, y = b[k] ?? 0;
      if (x < y) break;
      if (x > y) return false;
    }
  }
  return true;
}

export function decodeX500(input) {
  const err = (m) => ({ err: ["E-4509", m] });
  const s = String(input || "").replace(/\r\n/g, "\n").trim();
  const m = /^-----BEGIN X\.500 DIRECTORY ENTRY-----\nDN: ([^\n]*)\n\n([A-Za-z0-9+/=\n]+)\n-----END X\.500 DIRECTORY ENTRY-----$/.exec(s);
  if (!m) return err("Missing -----BEGIN/END X.500 DIRECTORY ENTRY----- armour, DN: line or blank separator.");
  const der = Buffer.from(m[2].replace(/\n/g, ""), "base64");
  try {
    const top = derRead(der, 0, 0x30, "DirectoryEntry");
    if (top.end !== der.length) throw "trailing bytes after DirectoryEntry";
    const [nameEl, attrsEl, ...extra] = derParseChildren(der, top.start, top.end, "DirectoryEntry");
    if (!nameEl || !attrsEl || extra.length) throw "DirectoryEntry must be SEQUENCE { Name, Attributes }";
    if (nameEl.tag !== 0x30 || attrsEl.tag !== 0x30) throw "Name and Attributes must be SEQUENCEs";
    const rdns = {};
    const order = [];
    for (const set of derParseChildren(der, nameEl.start, nameEl.end, "RDNSequence")) {
      if (set.tag !== 0x31) throw "RelativeDistinguishedName must be a SET";
      const avas = derParseChildren(der, set.start, set.end, "RDN");
      if (avas.length !== 1) throw "multi-valued RDNs are not approved by the Directory Management Domain";
      const [oidEl, valEl] = derParseChildren(der, avas[0].start, avas[0].end, "AttributeTypeAndValue");
      if (!oidEl || oidEl.tag !== 0x06 || !valEl) throw "AttributeTypeAndValue must be { OID, value }";
      const type = Object.keys(X500_OID).find((k) => X500_OID[k] === derOidString(oidEl.content));
      if (!type || !["C", "O", "OU", "CN"].includes(type)) throw `unexpected RDN attribute ${derOidString(oidEl.content)}`;
      if (type === "C" && (valEl.tag !== 0x13 || !/^[A-Z]{2}$/.test(valEl.content.toString("ascii")))) {
        throw "countryName must be a 2-letter PrintableString (X.520 ub-country-code)";
      }
      rdns[type] = valEl.content.toString("utf8");
      order.push(type);
    }
    if (order.join(",") !== "C,O,OU,CN") throw `RDNSequence must be C, O, OU, CN (got ${order.join(", ")})`;
    const dn = `CN=${rdns.CN}, OU=${rdns.OU}, O=${rdns.O}, C=${rdns.C}`;
    if (m[1] !== dn) throw `DN: line '${m[1]}' does not match the encoded name '${dn}'`;
    let serial = null;
    let chunks = null;
    for (const attr of derParseChildren(der, attrsEl.start, attrsEl.end, "Attributes")) {
      const [oidEl, setEl] = derParseChildren(der, attr.start, attr.end, "Attribute");
      if (!oidEl || oidEl.tag !== 0x06 || !setEl || setEl.tag !== 0x31) throw "Attribute must be { OID, SET OF value }";
      const values = derParseChildren(der, setEl.start, setEl.end, "AttributeValues");
      if (!derIsSorted(der, values)) throw "SET OF values are not in DER canonical order";
      const oid = derOidString(oidEl.content);
      if (oid === X500_OID.serialNumber) {
        serial = values[0]?.content.toString("ascii");
      } else if (oid === X500_OID.description) {
        chunks = values.map((v) => {
          if (v.tag !== 0x0c) throw "description values must be UTF8String";
          const t = v.content.toString("utf8");
          if ([...t].length > X500_UB_DESCRIPTION) throw `description value exceeds ub-description (${X500_UB_DESCRIPTION})`;
          const mm = /^(\d{4}) ([\s\S]*)$/.exec(t);
          if (!mm) throw "description value lacks the NNNN sequence prefix";
          return [Number(mm[1]), mm[2]];
        });
      } else {
        throw `unexpected attribute ${oid}`;
      }
    }
    if (!serial || !chunks || !chunks.length) throw "entry needs serialNumber and description attributes";
    chunks.sort((a, b) => a[0] - b[0]);
    chunks.forEach(([n], i) => { if (n !== i + 1) throw `description sequence gap at ${i + 1}`; });
    const json = chunks.map(([, t]) => t).join("");
    const crc = crc16Ccitt(Buffer.from(json, "utf8")).toString(16).toUpperCase().padStart(4, "0");
    if (serial !== crc || rdns.CN !== `Payload ${crc}`) throw `serialNumber/CN CRC-16 ${serial} does not match payload ${crc}`;
    return { value: JSON.parse(json) };
  } catch (e) {
    return err(typeof e === "string" ? e : `X.500 entry invalid: ${e.message}`);
  }
}

// ============================================================================
// GSM 03.40 SMS-SUBMIT PDUs over an AT modem session (E-4510)
// ============================================================================
const GSM7_BASIC =
  "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà";
const GSM7_EXT = { "\f": 0x0a, "^": 0x14, "{": 0x28, "}": 0x29, "\\": 0x2f, "[": 0x3c, "~": 0x3d, "]": 0x3e, "|": 0x40, "€": 0x65 };
const GSM_DA = "19990"; // API Mystifier SMS gateway short code
const GSM_EXT_REV = Object.fromEntries(Object.entries(GSM7_EXT).map(([k, v]) => [v, k]));

function gsm7Septets(text) {
  // returns array of "units" (each unit = 1 or 2 septets, never split across parts) or null
  const units = [];
  for (const ch of text) {
    const i = GSM7_BASIC.indexOf(ch);
    if (i >= 0 && ch !== "\x1b") units.push([i]);
    else if (ch in GSM7_EXT) units.push([0x1b, GSM7_EXT[ch]]);
    else return null;
  }
  return units;
}

function packSeptets(septets, bitOffset) {
  const out = new Uint8Array(Math.ceil((bitOffset + septets.length * 7) / 8) - Math.floor(bitOffset / 8));
  septets.forEach((v, i) => {
    for (let b = 0; b < 7; b++) {
      if ((v >> b) & 1) {
        const bit = bitOffset + i * 7 + b - Math.floor(bitOffset / 8) * 8;
        out[bit >> 3] |= 1 << (bit & 7);
      }
    }
  });
  return out;
}

function unpackSeptets(bytes, count, bitOffset) {
  const out = [];
  for (let i = 0; i < count; i++) {
    let v = 0;
    for (let b = 0; b < 7; b++) {
      const bit = bitOffset + i * 7 + b;
      if (bit >> 3 >= bytes.length) throw "user data shorter than UDL";
      if ((bytes[bit >> 3] >> (bit & 7)) & 1) v |= 1 << b;
    }
    out.push(v);
  }
  return out;
}

function semiOctets(digits) {
  const d = digits.length % 2 ? digits + "F" : digits;
  let out = "";
  for (let i = 0; i < d.length; i += 2) out += d[i + 1] + d[i];
  return out;
}

export function encodeGsmSms(val) {
  const text = JSON.stringify(val);
  const units = gsm7Septets(text);
  const ucs2 = units === null;
  const parts = [];
  if (!ucs2) {
    let cur = [];
    let n = 0;
    for (const u of units) {
      if (n + u.length > 153) { parts.push(cur); cur = []; n = 0; }
      cur.push(...u); n += u.length;
    }
    parts.push(cur);
  } else {
    const chars = [...text];
    let cur = "";
    for (const ch of chars) {
      if (cur.length + ch.length > 67) { parts.push(cur); cur = ""; }
      cur += ch;
    }
    parts.push(cur);
  }
  if (parts.length > 255) throw new Error("payload needs more than 255 SMS parts");
  const ref = crc16Ccitt(Buffer.from(text, "utf8")) & 0xff;
  const lines = ["AT+CMGF=0", "AT+CSMS=0"];
  parts.forEach((part, idx) => {
    const udh = [0x05, 0x00, 0x03, ref, parts.length, idx + 1];
    let ud;
    let udl;
    if (!ucs2) {
      const packed = packSeptets(part, 7 * 7); // 6 UDH octets + 1 fill bit = 7 septets
      ud = Buffer.concat([Buffer.from(udh), Buffer.from(packed)]);
      udl = 7 + part.length;
    } else {
      const be = Buffer.alloc(part.length * 2);
      for (let i = 0; i < part.length; i++) be.writeUInt16BE(part.charCodeAt(i), i * 2);
      ud = Buffer.concat([Buffer.from(udh), be]);
      udl = ud.length;
    }
    const tpdu =
      "41" + // SMS-SUBMIT, UDHI, no VP
      "00" + // TP-MR
      GSM_DA.length.toString(16).padStart(2, "0").toUpperCase() + "81" + semiOctets(GSM_DA) +
      "00" + // TP-PID
      (ucs2 ? "08" : "00") + // TP-DCS
      udl.toString(16).padStart(2, "0").toUpperCase() +
      ud.toString("hex").toUpperCase();
    lines.push(`AT+CMGS=${tpdu.length / 2}`);
    lines.push(`00${tpdu}\x1a`);
  });
  return lines.join("\r") + "\r";
}

export function decodeGsmSms(input) {
  const err = (m) => ({ err: ["E-4510", m] });
  const lines = String(input || "").split("\r").filter((l) => l.length);
  if (lines[0] !== "AT+CMGF=0") return err("Session must start with AT+CMGF=0 (PDU mode); text mode is for consumers.");
  const parts = new Map();
  let total = null;
  let ref = null;
  let dcsSeen = null;
  try {
    for (let i = 1; i < lines.length; i++) {
      if (lines[i] === "AT+CSMS=0") continue;
      const m = /^AT\+CMGS=(\d+)$/.exec(lines[i]);
      if (!m) throw `line ${i + 1}: expected AT+CMGS=<length>`;
      const pduLine = lines[++i] || "";
      if (!pduLine.endsWith("\x1a")) throw `line ${i + 1}: PDU must be terminated with Ctrl-Z (0x1A)`;
      const hex = pduLine.slice(0, -1);
      if (!/^([0-9A-F]{2})+$/.test(hex)) throw `line ${i + 1}: PDU is not uppercase hex octets`;
      const b = Buffer.from(hex, "hex");
      let p = 0;
      const smscLen = b[p++];
      p += smscLen;
      if (b.length - p !== Number(m[1])) throw `AT+CMGS=${m[1]} but the TPDU has ${b.length - p} octets`;
      const fo = b[p++];
      if ((fo & 0x03) !== 0x01) throw "TP-MTI is not SMS-SUBMIT";
      if ((fo & 0x18) !== 0) throw "TP-VPF must be 0 (validity periods require a CAB ticket)";
      const udhi = (fo & 0x40) !== 0;
      p++; // TP-MR
      const daDigits = b[p++];
      const toa = b[p++];
      const daOct = Math.ceil(daDigits / 2);
      let da = "";
      for (const o of b.subarray(p, p + daOct)) da += (o & 0x0f).toString(16) + (o >> 4).toString(16);
      da = da.slice(0, daDigits).toUpperCase();
      p += daOct;
      if (toa !== 0x81 || da !== GSM_DA) throw `destination ${da} is not the approved short code ${GSM_DA}`;
      if (b[p++] !== 0x00) throw "TP-PID must be 0x00";
      const dcs = b[p++];
      if (dcs !== 0x00 && dcs !== 0x08) throw `TP-DCS 0x${dcs.toString(16)} is neither GSM 7-bit nor UCS-2`;
      if (dcsSeen !== null && dcs !== dcsSeen) throw "mixed data coding schemes across parts";
      dcsSeen = dcs;
      const udl = b[p++];
      const ud = b.subarray(p);
      if (!udhi || ud[0] !== 0x05 || ud[1] !== 0x00 || ud[2] !== 0x03) throw "missing 8-bit concatenation UDH (05 00 03)";
      const [r, t, seq] = [ud[3], ud[4], ud[5]];
      if (ref === null) { ref = r; total = t; }
      if (r !== ref || t !== total) throw "parts disagree on concatenation reference or total";
      if (seq < 1 || seq > total || parts.has(seq)) throw `bad or duplicate part sequence ${seq}`;
      if (dcs === 0x00) {
        if (udl < 7 || udl > 160) throw `UDL ${udl} out of range for GSM 7-bit`;
        const expectLen = Math.ceil((udl * 7) / 8);
        if (ud.length !== expectLen) throw `user data is ${ud.length} octets, UDL ${udl} needs ${expectLen}`;
        const septets = unpackSeptets(ud, udl - 7, 49);
        let text = "";
        for (let k = 0; k < septets.length; k++) {
          const v = septets[k];
          if (v === 0x1b) {
            const e = GSM_EXT_REV[septets[++k]];
            if (e === undefined) throw "escape sequence split across parts or unknown extension character";
            text += e;
          } else {
            text += GSM7_BASIC[v];
          }
        }
        parts.set(seq, text);
      } else {
        if (udl !== ud.length || (udl - 6) % 2) throw "UCS-2 user data length mismatch";
        let text = "";
        for (let k = 6; k < ud.length; k += 2) text += String.fromCharCode(ud.readUInt16BE(k));
        parts.set(seq, text);
      }
    }
    if (total === null) throw "no AT+CMGS parts in session";
    if (parts.size !== total) throw `received ${parts.size} of ${total} parts`;
    const text = [...parts.keys()].sort((a, b) => a - b).map((k) => parts.get(k)).join("");
    if ((crc16Ccitt(Buffer.from(text, "utf8")) & 0xff) !== ref) throw "concatenation reference does not match payload checksum";
    return { value: JSON.parse(text) };
  } catch (e) {
    return err(typeof e === "string" ? e : `SMS payload invalid: ${e.message}`);
  }
}

// ============================================================================
// NMT-450 DTMF data call (E-4511)
// ============================================================================
export function encodeNmt450(val) {
  const bytes = Buffer.from(JSON.stringify(val), "utf8");
  const crc = crc16Ccitt(bytes);
  const channel = (crc % 180) + 1;
  const frames = [];
  for (let i = 0; i < bytes.length; i += 16) {
    frames.push([...bytes.subarray(i, i + 16)].map((b) => String(b).padStart(3, "0")).join(""));
  }
  return [
    "NMT450 MTX:KOUVOLA-1 AREA:19",
    `CH:${channel}`,
    "ATDT 019990",
    "CONNECT 1200/NMT",
    `DTMF:${frames.join("*")}#`,
    `CRC:${crc.toString(16).toUpperCase().padStart(4, "0")}`,
    "NO CARRIER",
    "",
  ].join("\n");
}

export function decodeNmt450(input) {
  const err = (m) => ({ err: ["E-4511", m] });
  const lines = String(input || "").replace(/\r\n/g, "\n").replace(/\n+$/, "").split("\n");
  if (!/^NMT450 MTX:[A-Z0-9-]+ AREA:\d{1,2}$/.test(lines[0] || "")) return err("First line must be 'NMT450 MTX:<exchange> AREA:<traffic area>'.");
  const ch = /^CH:(\d+)$/.exec(lines[1] || "");
  if (!ch || Number(ch[1]) < 1 || Number(ch[1]) > 180) return err("Channel must be CH:1..180 (NMT-450 25 kHz raster).");
  if (!/^ATDT \d+$/.test(lines[2] || "")) return err("Missing ATDT dial line.");
  if (lines[3] !== "CONNECT 1200/NMT") return err("Missing 'CONNECT 1200/NMT' (modem never trained).");
  const d = /^DTMF:([0-9*]+)#$/.exec(lines[4] || "");
  if (!d) return err("DTMF line must be DTMF:<digits and * separators>#.");
  const c = /^CRC:([0-9A-F]{4})$/.exec(lines[5] || "");
  if (!c) return err("Missing CRC:<4HEX> line.");
  if (lines[6] !== "NO CARRIER" || lines.length !== 7) return err("Call must end with NO CARRIER (and nothing after it).");
  const bytes = [];
  for (const frame of d[1].split("*")) {
    if (!frame || frame.length % 3 || frame.length > 48) return err("Each DTMF frame must be 1..16 octets of exactly 3 digits.");
    for (let i = 0; i < frame.length; i += 3) {
      const v = Number(frame.slice(i, i + 3));
      if (v > 255) return err(`DTMF octet ${frame.slice(i, i + 3)} exceeds 255.`);
      bytes.push(v);
    }
  }
  const buf = Buffer.from(bytes);
  const crc = crc16Ccitt(buf);
  if (crc.toString(16).toUpperCase().padStart(4, "0") !== c[1]) return err(`CRC mismatch: declared ${c[1]} (fading on the 450 MHz band).`);
  if ((crc % 180) + 1 !== Number(ch[1])) return err(`Payload checksum assigns channel ${(crc % 180) + 1}, call used CH:${ch[1]}.`);
  try {
    return { value: JSON.parse(buf.toString("utf8")) };
  } catch (e) {
    return err(`NMT payload JSON invalid: ${e.message}`);
  }
}

// ============================================================================
// Perl & PECL Middleware Layer (E-4601..E-4605)
// ============================================================================
// Request middleware written in a strict Perl 5.005 subset, executed "inside PHP" via the
// PECL perl extension. No user-supplied regular expressions are ever compiled: s/// and
// tr/// are literal-only, so scripts cannot trigger catastrophic backtracking.

export const PERL_PECL_SAMPLE = `#!/usr/bin/perl -w
# Enterprise request policy, executed in PHP 4.4.9 via PECL perl 1.0.1
use strict;
use PECL::perl;
use PECL::apcu;
my $verb = uc($ENV{VERB});
my $ua = lc($ENV{UA});
my $path = $ENV{PATH};
$path =~ s/api/ESB-99/g;
$path =~ tr/a-z/A-Z/;
header('X-Perl-Rewritten-Path' => $path);
header('X-Perl-Reversed-Verb' => reverse($verb));
header('X-Perl-Body-Length' => length($ENV{BODY}));
print STDERR "Policy evaluated for $verb $path";
die "REST tooling detected" if index($ua, 'postman') >= 0;
1;`;

const PECL_EXTENSIONS = {
  perl: "1.0.1",
  apcu: "5.1.0-1999",
  xdebug: "2.0.0-beta",
  mailparse: "2.1.6",
};
const PERL_LIMITS = { script: 4096, statements: 64, value: 4096, body: 8192 };

export function runPerlPeclMiddleware(script, ctx = {}) {
  const err = (code, msg) => ({ err: [code, msg] });
  const src = String(script || "");
  if (src.length > PERL_LIMITS.script) return err("E-4601", `Script is ${src.length} chars; the mainframe allows ${PERL_LIMITS.script}.`);
  const env = {
    VERB: String(ctx.verb || "POST"),
    PATH: String(ctx.path || "/api/v1/items"),
    UA: String(ctx.ua || ""),
    BODY: String(ctx.body || "").slice(0, PERL_LIMITS.body),
  };
  const lines = src.replace(/\r\n/g, "\n").split("\n");
  if (!lines[0] || !lines[0].startsWith("#!/usr/bin/perl")) {
    return err("E-4601", "Line 1 must be the shebang #!/usr/bin/perl (found '" + (lines[0] || "") + "').");
  }
  const vars = new Map();
  const headers = [];
  const trace = [];
  const loaded = new Set();
  let strict = false;
  let lastStmt = "";
  let count = 0;
  const cap = (v) => String(v).slice(0, PERL_LIMITS.value);

  // ---- expressions: term ('.' term)* --------------------------------------
  function parseExpr(text, lineNo) {
    let i = 0;
    const t = text;
    const ws = () => { while (i < t.length && /\s/.test(t[i])) i++; };
    const fail = (m) => { throw { code: "E-4601", msg: `line ${lineNo}: ${m}` }; };
    function scalar(name) {
      if (!vars.has(name)) throw { code: "E-4602", msg: `line ${lineNo}: Global symbol "$${name}" requires explicit package name.` };
      return vars.get(name);
    }
    function envVar(key) {
      if (!(key in env)) fail(`unknown %ENV key '${key}' (VERB, PATH, UA, BODY)`);
      return env[key];
    }
    function interpolate(str) {
      return str.replace(/\$ENV\{(\w+)\}|\$(\w+)/g, (_, k, n) => (k ? envVar(k) : scalar(n)));
    }
    function term() {
      ws();
      const c = t[i];
      if (c === "'" || c === '"') {
        const q = c;
        let out = "";
        i++;
        while (i < t.length && t[i] !== q) {
          if (t[i] === "\\" && i + 1 < t.length) {
            const n = t[i + 1];
            out += q === '"' ? ({ n: "\n", t: "\t" }[n] ?? n) : n === "'" || n === "\\" ? n : "\\" + n;
            i += 2;
          } else {
            out += t[i++];
          }
        }
        if (t[i] !== q) fail("unterminated string literal");
        i++;
        return cap(q === '"' ? interpolate(out) : out);
      }
      if (/[0-9-]/.test(c || "")) {
        const m = /^-?\d+(\.\d+)?/.exec(t.slice(i));
        if (!m) fail("bad number");
        i += m[0].length;
        return Number(m[0]);
      }
      if (c === "$") {
        const m = /^\$ENV\{(\w+)\}|^\$(\w+)/.exec(t.slice(i));
        if (!m) fail("bad scalar");
        i += m[0].length;
        return m[1] ? envVar(m[1]) : scalar(m[2]);
      }
      const fm = /^(length|uc|lc|reverse|index|substr|join)\s*\(/.exec(t.slice(i));
      if (fm) {
        i += fm[0].length;
        const args = [];
        ws();
        if (t[i] !== ")") {
          for (;;) {
            args.push(expr());
            ws();
            if (t[i] === ",") { i++; continue; }
            break;
          }
        }
        ws();
        if (t[i] !== ")") fail(`missing ')' after ${fm[1]}(`);
        i++;
        const a = args.map((x) => String(x));
        switch (fm[1]) {
          case "length": return a[0].length;
          case "uc": return a[0].toUpperCase();
          case "lc": return a[0].toLowerCase();
          case "reverse": return [...a.join("")].reverse().join("");
          case "index": return a[0].indexOf(a[1] ?? "");
          case "substr": return a[0].substr(Number(args[1]) || 0, args[2] === undefined ? undefined : Number(args[2]));
          case "join": return cap(a.slice(1).join(a[0]));
        }
      }
      fail(`unexpected '${t.slice(i, i + 12)}'`);
    }
    function expr() {
      let v = term();
      for (;;) {
        ws();
        if (t[i] === "." && t[i + 1] !== ".") { i++; v = cap(String(v) + String(term())); continue; }
        return v;
      }
    }
    const v = expr();
    ws();
    if (i !== t.length) fail(`trailing garbage '${t.slice(i, i + 20)}'`);
    return v;
  }

  function splitTopLevel(text, sep) {
    // split on a separator that is not inside a quoted string
    let q = null;
    for (let i = 0; i <= text.length - sep.length; i++) {
      const c = text[i];
      if (q) { if (c === "\\") i++; else if (c === q) q = null; continue; }
      if (c === "'" || c === '"') { q = c; continue; }
      if (text.startsWith(sep, i)) return [text.slice(0, i), text.slice(i + sep.length)];
    }
    return null;
  }

  function evalCond(text, lineNo) {
    for (const op of [" eq ", " ne ", " >= ", " <= ", " == ", " != ", " > ", " < "]) {
      const parts = splitTopLevel(text, op);
      if (!parts) continue;
      const a = parseExpr(parts[0].trim(), lineNo);
      const b = parseExpr(parts[1].trim(), lineNo);
      switch (op.trim()) {
        case "eq": return String(a) === String(b);
        case "ne": return String(a) !== String(b);
        case "==": return Number(a) === Number(b);
        case "!=": return Number(a) !== Number(b);
        case ">": return Number(a) > Number(b);
        case "<": return Number(a) < Number(b);
        case ">=": return Number(a) >= Number(b);
        case "<=": return Number(a) <= Number(b);
      }
    }
    throw { code: "E-4601", msg: `line ${lineNo}: condition needs eq, ne, ==, !=, <, >, <= or >=` };
  }

  const expandTr = (set) => set.replace(/(.)-(.)/g, (_, a, b) => {
    let out = "";
    for (let c = a.charCodeAt(0); c <= b.charCodeAt(0) && out.length < 256; c++) out += String.fromCharCode(c);
    return out;
  });
  const needPerl = (lineNo) => {
    if (!loaded.has("perl")) throw { code: "E-4604", msg: `line ${lineNo}: Perl statement before 'use PECL::perl;' — the PHP host has no Perl interpreter loaded.` };
  };

  try {
    for (let n = 1; n < lines.length; n++) {
      const lineNo = n + 1;
      const line = lines[n].trim();
      if (!line || line.startsWith("#")) continue;
      if (!line.endsWith(";")) throw { code: "E-4601", msg: `line ${lineNo}: syntax error, missing ';'.` };
      if (++count > PERL_LIMITS.statements) throw { code: "E-4601", msg: `More than ${PERL_LIMITS.statements} statements.` };
      const st = line.slice(0, -1).trim();
      lastStmt = st;
      if (loaded.has("xdebug")) trace.push(`xdebug: line ${lineNo}: ${st}`);
      let m;
      if (st === "use strict" || st === "use warnings") {
        if (st === "use strict") strict = true;
      } else if ((m = /^use PECL::(\w+)$/.exec(st))) {
        const ext = m[1].toLowerCase();
        if (ext === "yaml") throw { code: "E-4604", msg: `line ${lineNo}: PECL::yaml refused: YAML is not XML.` };
        if (!PECL_EXTENSIONS[ext]) throw { code: "E-4604", msg: `line ${lineNo}: pecl install ${ext} failed: package not on the approved Form 88-B extension list.` };
        loaded.add(ext);
      } else if (st === "1") {
        // module return value
      } else if (!strict) {
        throw { code: "E-4601", msg: `line ${lineNo}: 'use strict;' must come before any statement.` };
      } else if ((m = /^my \$(\w+)\s*=\s*(.+)$/.exec(st))) {
        needPerl(lineNo);
        vars.set(m[1], parseExpr(m[2], lineNo));
      } else if ((m = /^\$(\w+)\s*=~\s*(s|tr)\/(.*)$/.exec(st))) {
        needPerl(lineNo);
        if (!vars.has(m[1])) throw { code: "E-4602", msg: `line ${lineNo}: Global symbol "$${m[1]}" requires explicit package name.` };
        const parts = m[3].split("/");
        if (parts.length !== 3) throw { code: "E-4603", msg: `line ${lineNo}: ${m[2]}/// must be literal with exactly three '/' delimiters.` };
        const [from, to, flags] = parts;
        if (/[\\.*+?()[\]{}|^$]/.test(from + to)) {
          throw { code: "E-4603", msg: `line ${lineNo}: regex metacharacters in ${m[2]}/${from}/${to}/ (PCRE ticket required).` };
        }
        const cur = String(vars.get(m[1]));
        if (m[2] === "s") {
          if (!/^g?$/.test(flags)) throw { code: "E-4603", msg: `line ${lineNo}: only the /g flag is approved.` };
          if (!from) throw { code: "E-4603", msg: `line ${lineNo}: empty pattern.` };
          vars.set(m[1], cap(flags === "g" ? cur.split(from).join(to) : cur.replace(from, () => to)));
        } else {
          if (flags) throw { code: "E-4603", msg: `line ${lineNo}: tr/// flags are not approved.` };
          const f = expandTr(from);
          const tt = expandTr(to);
          vars.set(m[1], [...cur].map((ch) => {
            const k = f.indexOf(ch);
            return k < 0 ? ch : tt[Math.min(k, tt.length - 1)] ?? ch;
          }).join(""));
        }
      } else if ((m = /^\$(\w+)\s*=\s*(.+)$/.exec(st))) {
        needPerl(lineNo);
        if (!vars.has(m[1])) throw { code: "E-4602", msg: `line ${lineNo}: Global symbol "$${m[1]}" requires explicit package name.` };
        vars.set(m[1], parseExpr(m[2], lineNo));
      } else if ((m = /^header\(\s*'(X-[A-Za-z0-9-]{1,40})'\s*=>\s*(.+)\)$/.exec(st))) {
        needPerl(lineNo);
        if (headers.length >= 16) throw { code: "E-4601", msg: `line ${lineNo}: at most 16 headers.` };
        headers.push([m[1], String(parseExpr(m[2], lineNo)).replace(/[\r\n]+/g, " ").slice(0, 512)]);
      } else if ((m = /^print STDERR (.+)$/.exec(st))) {
        needPerl(lineNo);
        trace.push(String(parseExpr(m[1], lineNo)));
      } else if ((m = /^die (.+)$/.exec(st))) {
        needPerl(lineNo);
        const parts = splitTopLevel(m[1], " if ");
        const msgExpr = parts ? parts[0] : m[1];
        if (!parts || evalCond(parts[1].trim(), lineNo)) {
          return { err: ["E-4605", `${String(parseExpr(msgExpr.trim(), lineNo))} at middleware.pl line ${lineNo}.`], trace };
        }
      } else {
        throw { code: "E-4601", msg: `line ${lineNo}: unsupported statement '${st.slice(0, 40)}'.` };
      }
    }
  } catch (e) {
    if (e && e.code) return { err: [e.code, e.msg], trace };
    throw e;
  }
  if (!strict) return err("E-4601", "Script never declared 'use strict;'.");
  if (!loaded.has("perl")) return err("E-4604", "use PECL::perl; missing — pecl install perl.");
  if (lastStmt !== "1") return err("E-4601", "middleware.pl did not return a true value (last statement must be 1;).");
  const ext = [...loaded].map((x) => `pecl/${x}-${PECL_EXTENSIONS[x]}`);
  if (loaded.has("apcu")) headers.push(["X-APCu-Cache", "HIT (warm since 1999)"]);
  if (loaded.has("mailparse")) headers.push(["X-Mailparse", "RFC 822 compliant (envelope faxed)"]);
  return { headers, trace, extensions: ext };
}

async function handlePerlMiddleware(req) {
  if (req.method === "GET") {
    return new Response(PERL_PECL_SAMPLE + "\n", {
      status: 200,
      headers: { "Content-Type": "text/x-perl; charset=us-ascii", "X-Perl-Version": "5.005_03", "X-PECL-Host": "PHP/4.4.9" },
    });
  }
  if (req.method !== "POST") return opaqueFault("E-1002", "middleware.pl only accepts POST (or GET for the sample policy).");
  const raw = Buffer.from(await req.arrayBuffer()).toString("utf8");
  let script = raw;
  let reqInfo = {};
  const trimmed = raw.trim();
  if (trimmed.startsWith("{")) {
    try {
      const j = JSON.parse(trimmed);
      script = String(j.script || "");
      reqInfo = j.request && typeof j.request === "object" ? j.request : {};
    } catch (e) {
      return opaqueFault("E-4002", `middleware.pl JSON envelope parse error: ${e.message}`);
    }
  }
  if (!script.trim()) script = PERL_PECL_SAMPLE;
  const out = runPerlPeclMiddleware(script, {
    verb: reqInfo.verb || "POST",
    path: reqInfo.path || "/api/v1/items",
    ua: reqInfo.ua ?? req.headers.get("user-agent") ?? "",
    body: reqInfo.body || "",
  });
  if (out.err) {
    return opaqueFault(out.err[0], out.err[1], ["W-460"], { "X-Perl-Version": "5.005_03", "X-PECL-Host": "PHP/4.4.9" });
  }
  const headers = {
    "Content-Type": "text/plain; charset=us-ascii",
    "X-Perl-Version": "5.005_03",
    "X-PECL-Host": "PHP/4.4.9",
    "X-PECL-Extensions": out.extensions.join(", "),
    "X-Enterprise-Warnings": "W-460",
    "Cache-Control": "no-store",
  };
  for (const [k, v] of out.headers) headers[k] = v;
  const body = [
    "Perl 5.005_03 middleware executed inside PHP/4.4.9 via PECL perl-1.0.1",
    `Extensions: ${out.extensions.join(", ")}`,
    `Injected headers: ${out.headers.map(([k, v]) => `${k}: ${v}`).join(" | ") || "(none)"}`,
    "STDERR:",
    ...out.trace.map((l) => `  ${l}`),
    "",
  ].join("\n");
  return new Response(body, { status: 200, headers });
}

// Legacy middleware runtimes: VBScript (Classic ASP 3.0), ABAP (R/3 4.6C), ColdFusion CFML (4.5).
const LEGACY_ENDPOINTS = {
  "/cgi-bin/middleware.asp": { language: "vbscript", ct: "text/vbscript; charset=windows-1252", hdr: { "X-AspNet-Version": "none (Classic ASP 3.0)", "Server": "Microsoft-IIS/5.0" }, banner: "VBScript 5.6 middleware executed by asp.dll on IIS 5.0" },
  "/cgi-bin/middleware.abap": { language: "abap", ct: "text/x-abap; charset=iso-8859-1", hdr: { "X-SAP-Release": "4.6C", "X-SAP-Client": "800" }, banner: "ABAP middleware executed in SAP R/3 4.6C, client 800, transport MYSK900042" },
  "/cgi-bin/middleware.cfm": { language: "cfml", ct: "text/x-cfml; charset=iso-8859-1", hdr: { "X-CF-Server": "Allaire ColdFusion 4.5.1 SP2" }, banner: "CFML middleware executed by Allaire ColdFusion Server 4.5.1" },
};

async function handleLegacyMiddleware(req, endpoint) {
  const { language, ct, hdr, banner } = LEGACY_ENDPOINTS[endpoint];
  if (req.method === "GET") {
    return new Response(LEGACY_SAMPLES[language] + "\n", { status: 200, headers: { "Content-Type": ct, ...hdr } });
  }
  if (req.method !== "POST") return opaqueFault("E-1002", `${endpoint} only accepts POST (or GET for the sample policy).`);
  const raw = Buffer.from(await req.arrayBuffer()).toString("utf8");
  let script = raw;
  let reqInfo = {};
  if (raw.trim().startsWith("{")) {
    try {
      const j = JSON.parse(raw.trim());
      script = String(j.script || "");
      reqInfo = j.request && typeof j.request === "object" ? j.request : {};
    } catch (e) {
      return opaqueFault("E-4002", `${endpoint} JSON envelope parse error: ${e.message}`);
    }
  }
  if (!script.trim()) script = LEGACY_SAMPLES[language];
  const out = runLegacyMiddleware(language, script, {
    verb: String(reqInfo.verb || "POST"),
    path: String(reqInfo.path || "/api/v1/items"),
    ua: String(reqInfo.ua ?? req.headers.get("user-agent") ?? ""),
    body: String(reqInfo.body || ""),
  });
  if (!out.ok) {
    return opaqueFault(out.code, `${out.message}${out.line ? ` (line ${out.line})` : ""}`, ["W-470"], hdr);
  }
  if (out.rejected) {
    return opaqueFault(out.rejectionCode, out.rejected, ["W-470"], hdr);
  }
  const headers = { "Content-Type": "text/plain; charset=us-ascii", ...hdr, "X-Legacy-Runtime": language.toUpperCase(), "X-Legacy-Steps": String(out.steps), "X-Enterprise-Warnings": "W-470", "Cache-Control": "no-store" };
  if (out.rewrittenPath) headers["X-Legacy-Rewritten-Path"] = out.rewrittenPath;
  for (const [k, v] of out.headers) headers[k] = v;
  const body = [
    banner,
    `Steps: ${out.steps}`,
    `Injected headers: ${out.headers.map(([k, v]) => `${k}: ${v}`).join(" | ") || "(none)"}`,
    out.rewrittenPath ? `Rewritten path: ${out.rewrittenPath}` : null,
    "Trace:",
    ...out.trace.map((l) => `  ${l}`),
    "",
  ].filter((l) => l !== null).join("\n");
  return new Response(body, { status: 200, headers });
}

async function handleEsotericBridge(req, url) {
  if (req.method !== "POST") {
    return opaqueFault("E-1002", "EsotericBridge transcoding requires HTTP POST.");
  }
  const protoRaw = (url.searchParams.get("proto") || "edifact").trim().toLowerCase();
  const op = (url.searchParams.get("op") || "encode").trim().toLowerCase();
  const protoMap = {
    edifact: ["UN/EDIFACT-D.96A", 'application/EDIFACT; charset="us-ascii"'],
    "un-edifact": ["UN/EDIFACT-D.96A", 'application/EDIFACT; charset="us-ascii"'],
    d96a: ["UN/EDIFACT-D.96A", 'application/EDIFACT; charset="us-ascii"'],
    hl7: ["HL7-v2.3-MLLP", 'application/x-hl7-mllp; version="2.3"'],
    hl7v2: ["HL7-v2.3-MLLP", 'application/x-hl7-mllp; version="2.3"'],
    mllp: ["HL7-v2.3-MLLP", 'application/x-hl7-mllp; version="2.3"'],
    iso8583: ["ISO-8583-1987-BITMAP", 'application/x-iso8583-bitmap; mti="0100"'],
    "iso-8583": ["ISO-8583-1987-BITMAP", 'application/x-iso8583-bitmap; mti="0100"'],
    owl: ["W3C-OWL2-RDF-XML", 'application/rdf+xml; charset="utf-8"'],
    owl2: ["W3C-OWL2-RDF-XML", 'application/rdf+xml; charset="utf-8"'],
    rdf: ["W3C-OWL2-RDF-XML", 'application/rdf+xml; charset="utf-8"'],
    web3: ["W3C-OWL2-RDF-XML", 'application/rdf+xml; charset="utf-8"'],
    "sap-idoc": ["SAP-R3-IDOC-46C", 'application/x-sap-idoc-flat; rel="46C"'],
    idoc: ["SAP-R3-IDOC-46C", 'application/x-sap-idoc-flat; rel="46C"'],
    sap: ["SAP-R3-IDOC-46C", 'application/x-sap-idoc-flat; rel="46C"'],
    sputnik: ["SPUTNIK-PS1-NIP16-20MHZ", 'application/x-sputnik-nip16; freq="20.005MHz"'],
    ps1: ["SPUTNIK-PS1-NIP16-20MHZ", 'application/x-sputnik-nip16; freq="20.005MHz"'],
    nip16: ["SPUTNIK-PS1-NIP16-20MHZ", 'application/x-sputnik-nip16; freq="20.005MHz"'],
    soviet: ["SPUTNIK-PS1-NIP16-20MHZ", 'application/x-sputnik-nip16; freq="20.005MHz"'],
    "abap-vb": ["ABAP-VB6-COMPAT-46C", 'text/x-vb6-bas; charset="windows-1252"; abap="46C"'],
    abap: ["ABAP-VB6-COMPAT-46C", 'text/x-vb6-bas; charset="windows-1252"; abap="46C"'],
    vb6: ["ABAP-VB6-COMPAT-46C", 'text/x-vb6-bas; charset="windows-1252"; abap="46C"'],
    vba: ["ABAP-VB6-COMPAT-46C", 'text/x-vb6-bas; charset="windows-1252"; abap="46C"'],
    "visual-basic": ["ABAP-VB6-COMPAT-46C", 'text/x-vb6-bas; charset="windows-1252"; abap="46C"'],
    mumps: ["MUMPS-ANSI-X11.1-GLOBALS", 'text/x-mumps-routine; charset="us-ascii"; standard="X11.1-1995"'],
    m: ["MUMPS-ANSI-X11.1-GLOBALS", 'text/x-mumps-routine; charset="us-ascii"; standard="X11.1-1995"'],
    vista: ["MUMPS-ANSI-X11.1-GLOBALS", 'text/x-mumps-routine; charset="us-ascii"; standard="X11.1-1995"'],
    gsm: ["GSM-03.40-SMS-PDU", 'application/x-gsm-at-session; pdu="03.40"'],
    sms: ["GSM-03.40-SMS-PDU", 'application/x-gsm-at-session; pdu="03.40"'],
    "3gpp": ["GSM-03.40-SMS-PDU", 'application/x-gsm-at-session; pdu="03.40"'],
    nmt: ["NMT-450-DTMF-DATACALL", 'text/x-nmt450-call; band="450MHz"'],
    nmt450: ["NMT-450-DTMF-DATACALL", 'text/x-nmt450-call; band="450MHz"'],
    x500: ["X500-DAP-DIRECTORY-ENTRY", 'application/x-x500-directory-entry; encoding="DER"'],
    "x.500": ["X500-DAP-DIRECTORY-ENTRY", 'application/x-x500-directory-entry; encoding="DER"'],
    dap: ["X500-DAP-DIRECTORY-ENTRY", 'application/x-x500-directory-entry; encoding="DER"'],
    directory: ["X500-DAP-DIRECTORY-ENTRY", 'application/x-x500-directory-entry; encoding="DER"'],
    gtm: ["MUMPS-ANSI-X11.1-GLOBALS", 'text/x-mumps-routine; charset="us-ascii"; standard="X11.1-1995"'],
    "reed-solomon": ["REED-SOLOMON-RS255-223", 'application/x-reed-solomon; n="255"; k="223"'],
    rs: ["REED-SOLOMON-RS255-223", 'application/x-reed-solomon; n="255"; k="223"'],
    rs255: ["REED-SOLOMON-RS255-223", 'application/x-reed-solomon; n="255"; k="223"'],
    lzw: ["LZW-UNIX-COMPRESS-Z", "application/x-compress"],
    compress: ["LZW-UNIX-COMPRESS-Z", "application/x-compress"],
    "lempel-ziv": ["LZW-UNIX-COMPRESS-Z", "application/x-compress"],
    pcm: ["PCM-BELL202-AFSK-ULAW", "audio/wav; codec=ulaw; rate=8000"],
    afsk: ["PCM-BELL202-AFSK-ULAW", "audio/wav; codec=ulaw; rate=8000"],
    bell202: ["PCM-BELL202-AFSK-ULAW", "audio/wav; codec=ulaw; rate=8000"],
    modem: ["PCM-BELL202-AFSK-ULAW", "audio/wav; codec=ulaw; rate=8000"],
    dolby: ["PCM-BELL202-AFSK-ULAW", "audio/wav; codec=ulaw; rate=8000"],
    ac3: ["AC3-STYLE-SYNCFRAME", "application/x-ac3-style-syncframes"],
    "ac-3": ["AC3-STYLE-SYNCFRAME", "application/x-ac3-style-syncframes"],
    "painful-stack": ["PAINFUL-WIRE-STACK", "audio/wav; codec=ulaw; rate=8000; stack=lzw+rs+ac3+afsk"],
    stack: ["PAINFUL-WIRE-STACK", "audio/wav; codec=ulaw; rate=8000; stack=lzw+rs+ac3+afsk"],
    painful: ["PAINFUL-WIRE-STACK", "audio/wav; codec=ulaw; rate=8000; stack=lzw+rs+ac3+afsk"],
    dates: ["ESOTERIC-DATES-NO-Y2K", 'application/json; charset="utf-8"'],
    date: ["ESOTERIC-DATES-NO-Y2K", 'application/json; charset="utf-8"'],
    y2k: ["ESOTERIC-DATES-NO-Y2K", 'application/json; charset="utf-8"'],
    julian: ["ESOTERIC-DATES-NO-Y2K", 'application/json; charset="utf-8"'],
    calendar: ["ESOTERIC-DATES-NO-Y2K", 'application/json; charset="utf-8"'],
  };
  const spec = protoMap[protoRaw];
  if (!spec) {
    return opaqueFault("E-4501", `Unsupported esoteric protocol '${protoRaw}'. Use proto=edifact, hl7, iso8583, owl, sap-idoc, sputnik, abap-vb, mumps, x500, gsm, nmt, dates, reed-solomon, lzw, pcm, dolby, ac3, or painful-stack.`);
  }
  const [canonicalName, wireCt] = spec;
  const rawBuf = Buffer.from(await req.arrayBuffer());

  if (canonicalName === "ESOTERIC-DATES-NO-Y2K") {
    return handleEsotericDates(rawBuf, op, url, canonicalName);
  }
  if (WIRE_CODECS[canonicalName]) {
    return handleWireCodec(rawBuf, op, url, canonicalName, wireCt, protoRaw);
  }

  if (op === "encode") {
    let parsed;
    try {
      const txt = rawBuf.toString("utf8").trim();
      parsed = txt ? JSON.parse(txt) : { order_id: 1999, customer: "Acme Corp", total: 42.95, priority: true };
    } catch (e) {
      return opaqueFault("E-4002", `EsotericBridge encode JSON parse error: ${e.message}`);
    }
    let outBuf;
    if (canonicalName === "UN/EDIFACT-D.96A") {
      outBuf = Buffer.from(encodeEdifact(parsed), "utf8");
    } else if (canonicalName === "HL7-v2.3-MLLP") {
      outBuf = encodeHl7Mllp(parsed);
    } else if (canonicalName === "ISO-8583-1987-BITMAP") {
      const res = encodeIso8583(parsed);
      if (res.err) return opaqueFault(res.err[0], res.err[1], [], { "X-Esoteric-Protocol": canonicalName });
      outBuf = Buffer.from(res.frame, "utf8");
    } else if (canonicalName === "W3C-OWL2-RDF-XML") {
      outBuf = Buffer.from(encodeOwl2RdfXml(parsed), "utf8");
    } else if (canonicalName === "SPUTNIK-PS1-NIP16-20MHZ") {
      outBuf = Buffer.from(encodeSputnikNip16(parsed), "utf8");
    } else if (canonicalName === "ABAP-VB6-COMPAT-46C") {
      outBuf = Buffer.from(encodeAbapVb6(parsed), "latin1");
    } else if (canonicalName === "MUMPS-ANSI-X11.1-GLOBALS") {
      outBuf = Buffer.from(encodeMumps(parsed), "latin1");
    } else if (canonicalName === "X500-DAP-DIRECTORY-ENTRY") {
      outBuf = Buffer.from(encodeX500(parsed), "ascii");
    } else if (canonicalName === "GSM-03.40-SMS-PDU") {
      try {
        outBuf = Buffer.from(encodeGsmSms(parsed), "latin1");
      } catch (e) {
        return opaqueFault("E-4510", e.message, [], { "X-Esoteric-Protocol": canonicalName });
      }
    } else if (canonicalName === "NMT-450-DTMF-DATACALL") {
      outBuf = Buffer.from(encodeNmt450(parsed), "ascii");
    } else {
      const res = encodeSapIdoc(parsed);
      if (res.err) return opaqueFault(res.err[0], res.err[1], [], { "X-Esoteric-Protocol": canonicalName });
      outBuf = Buffer.from(res.frame, "utf8");
    }
    return new Response(outBuf, {
      status: 200,
      headers: {
        "Content-Type": wireCt,
        "X-Esoteric-Protocol": canonicalName,
        "X-Esoteric-Operation": "ENCODE",
        "X-Enterprise-Warnings": "W-450",
        "X-Content-MD4": md4Bytes(outBuf).toString("hex").toUpperCase(),
        "X-Powered-By": "COBOL-CGI/0.94b (Netlify-Mainframe-Edge)",
      },
    });
  }

  if (op === "decode") {
    let dec;
    if (canonicalName === "UN/EDIFACT-D.96A") {
      dec = decodeEdifact(rawBuf.toString("utf8"));
    } else if (canonicalName === "HL7-v2.3-MLLP") {
      dec = decodeHl7Mllp(rawBuf);
    } else if (canonicalName === "ISO-8583-1987-BITMAP") {
      dec = decodeIso8583(rawBuf.toString("utf8"));
    } else if (canonicalName === "W3C-OWL2-RDF-XML") {
      dec = decodeOwl2RdfXml(rawBuf.toString("utf8"));
    } else if (canonicalName === "SPUTNIK-PS1-NIP16-20MHZ") {
      dec = decodeSputnikNip16(rawBuf.toString("utf8"));
    } else if (canonicalName === "ABAP-VB6-COMPAT-46C") {
      dec = decodeAbapVb6(rawBuf.toString("latin1"));
    } else if (canonicalName === "MUMPS-ANSI-X11.1-GLOBALS") {
      dec = decodeMumps(rawBuf.toString("latin1"));
    } else if (canonicalName === "X500-DAP-DIRECTORY-ENTRY") {
      dec = decodeX500(rawBuf.toString("ascii"));
    } else if (canonicalName === "GSM-03.40-SMS-PDU") {
      dec = decodeGsmSms(rawBuf.toString("latin1"));
    } else if (canonicalName === "NMT-450-DTMF-DATACALL") {
      dec = decodeNmt450(rawBuf.toString("ascii"));
    } else {
      dec = decodeSapIdoc(rawBuf.toString("utf8"));
    }
    if (dec.err) {
      return opaqueFault(dec.err[0], dec.err[1], [], { "X-Esoteric-Protocol": canonicalName });
    }
    const jsonText = JSON.stringify(dec.value);
    const outBuf = Buffer.from(jsonText, "utf8");
    return new Response(outBuf, {
      status: 200,
      headers: {
        "Content-Type": 'application/json; charset="utf-8"',
        "X-Esoteric-Protocol": canonicalName,
        "X-Esoteric-Operation": "DECODE",
        "X-Enterprise-Warnings": "W-450",
        "X-Content-MD4": md4Bytes(outBuf).toString("hex").toUpperCase(),
        "X-Powered-By": "COBOL-CGI/0.94b (Netlify-Mainframe-Edge)",
      },
    });
  }

  return opaqueFault("E-4501", `Unknown EsotericBridge op '${op}'. Use op=encode or op=decode.`);
}

// Wire encoding suite: byte-level codecs on the raw request body (an empty body encodes a
// sample JSON order). Decoding returns the original bytes.
const WIRE_CODECS = {
  "REED-SOLOMON-RS255-223": { code: "E-4513", encode: (b) => rsEncode(b), decode: (b) => rsDecode(b) },
  "LZW-UNIX-COMPRESS-Z": { code: "E-4514", encode: (b) => lzwCompress(b), decode: (b) => ({ data: lzwDecompress(b) }) },
  "PCM-BELL202-AFSK-ULAW": { code: "E-4515", encode: (b, nr) => afskModulate(b, { noiseReduction: nr }), decode: (b) => ({ data: afskDemodulate(b) }) },
  "AC3-STYLE-SYNCFRAME": { code: "E-4516", encode: (b) => ac3Frame(b), decode: (b) => ({ data: ac3Unframe(b) }) },
  "PAINFUL-WIRE-STACK": { code: "E-4517", encode: (b, nr) => painfulStackEncode(b, { noiseReduction: nr }), decode: (b) => ({ data: painfulStackDecode(b) }) },
};

function handleWireCodec(rawBuf, op, url, canonicalName, wireCt, protoRaw) {
  const codec = WIRE_CODECS[canonicalName];
  const nrParam = (url.searchParams.get("nr") || (protoRaw === "dolby" ? "dolby-b" : "none")).trim().toLowerCase();
  const nr = nrParam === "dolby" || nrParam === "dolby-b" ? "dolby-b" : nrParam === "none" ? "none" : null;
  if (!nr) return opaqueFault(codec.code, `Unknown noise reduction '${nrParam}'. Use nr=none or nr=dolby-b (unofficial Dolby-B-style emulation).`, [], { "X-Esoteric-Protocol": canonicalName });
  const common = {
    "X-Esoteric-Protocol": canonicalName,
    "X-Esoteric-Operation": op.toUpperCase(),
    "X-Enterprise-Warnings": "W-450",
    "X-Powered-By": "COBOL-CGI/0.94b (Netlify-Mainframe-Edge)",
    "Cache-Control": "no-store",
  };
  try {
    if (op === "encode") {
      const input = rawBuf.length ? rawBuf : Buffer.from(JSON.stringify({ order_id: 1999, customer: "Acme Corp", total: 42.95, priority: true }), "utf8");
      const out = codec.encode(input, nr);
      return new Response(out, {
        status: 200,
        headers: {
          ...common,
          "Content-Type": wireCt,
          "Content-Disposition": `inline; filename="mystifier-${protoRaw}.${wireCt.startsWith("audio/") ? "wav" : canonicalName.startsWith("LZW") ? "Z" : "bin"}"`,
          "X-Wire-Input-Bytes": String(input.length),
          "X-Wire-Output-Bytes": String(out.length),
          "X-Wire-Expansion-Ratio": (out.length / Math.max(1, input.length)).toFixed(2),
          ...(wireCt.startsWith("audio/") ? { "X-Noise-Reduction": nr === "dolby-b" ? "Dolby-B-style (unofficial emulation)" : "none" } : {}),
          "X-Content-MD4": md4Bytes(out).toString("hex").toUpperCase(),
        },
      });
    }
    if (op === "decode") {
      const res = codec.decode(rawBuf);
      const data = Buffer.from(res.data);
      const isText = !data.includes(0) && Buffer.from(data.toString("utf8"), "utf8").equals(data);
      return new Response(data, {
        status: 200,
        headers: {
          ...common,
          "Content-Type": isText ? 'text/plain; charset="utf-8"' : "application/octet-stream",
          "X-Wire-Input-Bytes": String(rawBuf.length),
          "X-Wire-Output-Bytes": String(data.length),
          ...(typeof res.corrected === "number" ? { "X-Reed-Solomon-Corrected-Symbols": String(res.corrected) } : {}),
          "X-Content-MD4": md4Bytes(data).toString("hex").toUpperCase(),
        },
      });
    }
  } catch (e) {
    return opaqueFault(codec.code, `${canonicalName} ${op} failed: ${e.message}`, [], { "X-Esoteric-Protocol": canonicalName });
  }
  return opaqueFault("E-4501", `Unknown EsotericBridge op '${op}'. Use op=encode or op=decode.`);
}

// Esoteric date formats: ISO 8601 dates inside a JSON payload <-> Julian calendar, JDN,
// YYDDD, two-digit years without a Y2K window, Excel 1900 (leap-year bug), COMP-3 ...
const asciiHeader = (s) => String(s).normalize("NFKD").replace(/[^\x20-\x7E]/g, "").slice(0, 400);

function handleEsotericDates(rawBuf, op, url, canonicalName) {
  const format = (url.searchParams.get("format") || "yymmdd").trim().toLowerCase();
  const fmt = DATE_FORMATS.find((f) => f.id === format);
  if (!fmt) {
    return opaqueFault("E-4512", `Unknown date format '${format}'. Use format=${DATE_FORMATS.map((f) => f.id).join(", ")}.`, [], { "X-Esoteric-Protocol": canonicalName });
  }
  if (op !== "encode" && op !== "decode") {
    return opaqueFault("E-4501", `Unknown EsotericBridge op '${op}'. Use op=encode or op=decode.`);
  }
  let parsed;
  try {
    const txt = rawBuf.toString("utf8").trim();
    parsed = txt ? JSON.parse(txt) : { order_id: 1999, order_date: "1999-12-31", ship_date: "2000-01-01", invoice: { due: "2000-02-29" } };
  } catch (e) {
    return opaqueFault("E-4002", `EsotericBridge dates JSON parse error: ${e.message}`);
  }
  const res = op === "encode" ? transcodeJson(parsed, format) : untranscodeJson(parsed, format);
  const roll = y2kRollover("1999-12-31", format);
  const outBuf = Buffer.from(JSON.stringify(res.value), "utf8");
  const headers = {
    "Content-Type": `application/json; charset="utf-8"; date-format="${format}"`,
    "X-Esoteric-Protocol": canonicalName,
    "X-Esoteric-Operation": op.toUpperCase(),
    "X-Date-Format": asciiHeader(fmt.name),
    "X-Date-Y2K-Compliance": fmt.y2k === "broken" ? "NOT-REMEDIATED (two-digit year, always 19xx)" : "OK",
    "X-Dates-Converted": String(res.converted),
    "X-Dates-Skipped": String(res.skipped.length),
    "X-Y2K-Rollover-Verdict": asciiHeader(roll.verdict),
    "X-Enterprise-Warnings": fmt.y2k === "broken" ? "W-450, W-2000" : "W-450",
    "X-Content-MD4": md4Bytes(outBuf).toString("hex").toUpperCase(),
    "X-Powered-By": "COBOL-CGI/0.94b (Netlify-Mainframe-Edge)",
  };
  if (res.skipped.length) {
    headers["X-Dates-Skipped-Detail"] = asciiHeader(res.skipped.slice(0, 3).map((x) => `${x.path}: ${x.error}`).join(" | "));
  }
  return new Response(outBuf, { status: 200, headers });
}

// ============================================================================
// Secret Audience-Request Proxy -> http://mkvl.mf.variaattori.fi
// ============================================================================

async function proxyToVariaattori(method, upstreamPath, searchParams, reqBody, contentType, mystify) {
  const cleanPath = upstreamPath && upstreamPath !== "/" ? upstreamPath : "/openapi.json";
  const fwdParams = new URLSearchParams(searchParams);
  fwdParams.delete("mystify");
  fwdParams.delete("target");
  fwdParams.delete("path");
  const qs = fwdParams.toString();
  const targetUrl = `${VARIAATTORI_UPSTREAM}${cleanPath.startsWith("/") ? cleanPath : "/" + cleanPath}${qs ? "?" + qs : ""}`;

  const fetchOpts = {
    method,
    headers: {
      Accept: "application/json, */*",
      "User-Agent": "API-Mystifier-Salainen-Variaattori/1.999.0",
    },
    signal: AbortSignal.timeout(8000),
  };
  if (method !== "GET" && method !== "HEAD" && reqBody && reqBody.length > 0) {
    fetchOpts.body = reqBody;
    if (contentType) fetchOpts.headers["Content-Type"] = contentType;
  }

  let upstreamRes;
  try {
    upstreamRes = await fetch(targetUrl, fetchOpts);
  } catch (err) {
    return new Response(
      JSON.stringify({
        error: "Variaattori upstream unreachable",
        target: targetUrl,
        detail: err?.message || String(err),
      }),
      {
        status: 502,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "X-Salainen-Endpoint": "YLEISON-PYYNNOSTA",
          "X-Variaattori-Target": targetUrl,
        },
      }
    );
  }

  const rawBuf = Buffer.from(await upstreamRes.arrayBuffer());
  const upCt = upstreamRes.headers.get("content-type") || "application/json; charset=utf-8";

  if (!mystify) {
    return new Response(rawBuf, {
      status: upstreamRes.status,
      headers: {
        "Content-Type": upCt,
        "X-Salainen-Endpoint": "YLEISON-PYYNNOSTA",
        "X-Variaattori-Target": targetUrl,
        "X-Powered-By": "API-Mystifier-Salainen-Variaattori/1.999.0",
        "Access-Control-Allow-Origin": "*",
      },
    });
  }

  // Mystified SOAP + JSN-99 mode!
  let parsed = null;
  try {
    parsed = JSON.parse(rawBuf.toString("utf8"));
  } catch {
    parsed = { raw_body: rawBuf.toString("utf8"), upstream_status: upstreamRes.status };
  }
  const jsn99 = emitJsn99(parsed);
  const soap = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE soapenv:Envelope [<!ENTITY corp "CORP-1999">]>
<soapenv:Envelope ${MANDATORY_NAMESPACES.map(([k, v]) => `${k}="${v}"`).join(" ")}>
  <soapenv:Body soapenv:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/" wsu:Id="Body-1">
    <myst:SalainenVariaattoriResponse>
      <myst:Copyright>&corp;</myst:Copyright>
      <myst:UpstreamUrl>${xmlEsc(targetUrl)}</myst:UpstreamUrl>
      <myst:UpstreamHttpStatus>${upstreamRes.status}</myst:UpstreamHttpStatus>
      <buro:RedundantAck ack="ACK-ACK"/>
      <myst:Payload encoding="JSN-99"><![CDATA[${jsn99}]]></myst:Payload>
    </myst:SalainenVariaattoriResponse>
  </soapenv:Body>
</soapenv:Envelope>`;

  return new Response(soap, {
    status: 200,
    headers: {
      "Content-Type": 'text/xml; charset="utf-8"',
      "X-Salainen-Endpoint": "YLEISON-PYYNNOSTA",
      "X-Variaattori-Target": targetUrl,
      "X-Upstream-Status-Obfuscated": `0x${upstreamRes.status.toString(16).toUpperCase()}`,
      "X-Content-MD2": md2Bytes(Buffer.from(jsn99, "utf8")).toString("hex").toUpperCase(),
      "X-Content-MD4": md4Bytes(rawBuf).toString("hex").toUpperCase(),
    },
  });
}

// ============================================================================
// Main Netlify Function Handler
// ============================================================================

export const config = {
  path: [
    "/cgi-bin/*",
    "/salainen/variaattori",
    "/salainen/variaattori/*",
    "/api/*",
  ],
};

export default async function handler(req) {
  const url = new URL(req.url);
  let path = url.pathname;
  // Support direct /.netlify/functions/mystifier calls as well (with optional ?path=/...)
  if (path === "/.netlify/functions/mystifier") {
    path = url.searchParams.get("path") || "/cgi-bin/GatewayServlet.asmx";
  }
  const query = url.search.slice(1);
  const clientId = req.headers.get("x-client-identity") || "NETLIFY-ANON-CLIENT";

  // 0. Extra Secret Audience-Request Endpoint -> http://mkvl.mf.variaattori.fi
  if (
    path === "/salainen/variaattori" ||
    path.startsWith("/salainen/variaattori/") ||
    path === "/cgi-bin/SalainenVariaattori.asmx"
  ) {
    const isSoapSecret = path === "/cgi-bin/SalainenVariaattori.asmx";
    const mystify = isSoapSecret || url.searchParams.get("mystify") === "1";
    let upstreamSubpath = "/openapi.json";
    if (isSoapSecret) {
      upstreamSubpath = url.searchParams.get("target") || "/openapi.json";
    } else if (path.startsWith("/salainen/variaattori/")) {
      upstreamSubpath = path.slice("/salainen/variaattori".length) || "/openapi.json";
    }
    const reqBuf =
      req.method !== "GET" && req.method !== "HEAD" ? Buffer.from(await req.arrayBuffer()) : null;
    return proxyToVariaattori(
      req.method,
      upstreamSubpath,
      url.searchParams,
      reqBuf,
      req.headers.get("content-type"),
      mystify
    );
  }

  // 0b. Perl & PECL Middleware Layer
  if (path === "/cgi-bin/middleware.pl") {
    return handlePerlMiddleware(req);
  }
  if (LEGACY_ENDPOINTS[path]) {
    return handleLegacyMiddleware(req, path);
  }

  // 1. WSDL 1.1 Contract
  if (query.toLowerCase() === "wsdl") {
    const wsdl = `<?xml version="1.0" encoding="UTF-8"?>
<wsdl:definitions name="ApiMystifierNetlifyGateway" targetNamespace="urn:enterprise:mystifier:v1999" xmlns:tns="urn:enterprise:mystifier:v1999" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/" xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/">
  <wsdl:documentation>API Mystifier Live Netlify Sample Gateway (Rev 1999.4). Direct REST/JSON prohibited.</wsdl:documentation>
  <wsdl:service name="MystifierGatewayService"><wsdl:port name="MystifierSoapPort"><soap:address location="${url.origin}/cgi-bin/GatewayServlet.asmx"/></wsdl:port></wsdl:service>
</wsdl:definitions>`;
    return new Response(wsdl, { status: 200, headers: { "Content-Type": 'text/xml; charset="utf-8"' } });
  }

  // 2. Separate Diagnostic Trace Oracle API
  if (path === "/cgi-bin/TraceOracle.asmx") {
    if (req.method !== "POST") {
      return new Response(
        `<soapenv:Fault><faultcode>E-9002</faultcode><faultstring>Trace Oracle lookup is a trivial read and MUST use HTTP POST!</faultstring></soapenv:Fault>`,
        { status: 200, headers: { "Content-Type": 'text/xml; charset="utf-8"', "X-Enterprise-Fault": "TRUE_FLAG" } }
      );
    }
    if (query.toLowerCase().includes("op=listcatalog")) {
      const items = Object.entries(CATALOG)
        .map(([code, [sub, title, exp]]) => `  <myst:Entry code="${code}" severity="ERROR" subsystem="${sub}"><myst:Title>${xmlEsc(title)}</myst:Title><myst:ConfusingExplanation>${xmlEsc(exp)}</myst:ConfusingExplanation></myst:Entry>`)
        .join("\n");
      const warns = Object.entries(WARNINGS)
        .map(([code, exp]) => `  <myst:Entry code="${code}" severity="WARNING"><myst:ConfusingExplanation>${xmlEsc(exp)}</myst:ConfusingExplanation></myst:Entry>`)
        .join("\n");
      return new Response(
        `<?xml version="1.0" encoding="UTF-8"?>\n<myst:EnterpriseDiagnosticCatalog revision="1999.4" xmlns:myst="urn:enterprise:mystifier:v1999">\n${items}\n${warns}\n</myst:EnterpriseDiagnosticCatalog>`,
        { status: 200, headers: { "Content-Type": 'text/xml; charset="utf-8"', "Cache-Control": "no-store" } }
      );
    }
    if (req.headers.get("x-oracle-format") !== "LEGACY-XML") {
      return new Response(`<myst:Error code="E-9002">Missing header X-Oracle-Format: LEGACY-XML</myst:Error>`, {
        status: 200,
        headers: { "Content-Type": 'text/xml; charset="utf-8"', "X-Enterprise-Fault": "TRUE_FLAG" },
      });
    }
    const tid = (req.headers.get("x-trace-id") || "").trim();
    const rec = traceStore.get(tid);
    if (!rec || rec.remaining <= 0) {
      traceStore.delete(tid);
      return new Response(
        `<?xml version="1.0"?><myst:Error code="E-9001" xmlns:myst="urn:enterprise:mystifier:v1999">Trace ID '${xmlEsc(tid)}' not found or archived to 9-track magnetic tape.</myst:Error>`,
        { status: 200, headers: { "Content-Type": 'text/xml; charset="utf-8"', "X-Enterprise-Fault": "TRUE_FLAG" } }
      );
    }
    rec.remaining -= 1;
    if (rec.remaining === 0) traceStore.delete(tid);
    const [sub, title, exp] = CATALOG[rec.code] || ["UNKNOWN", "Uncataloged", "Consult 1999 binder."];
    const xml = `<?xml version="1.0" encoding="UTF-8"?>
<myst:TraceOracleReport xmlns:myst="urn:enterprise:mystifier:v1999">
  <myst:TraceId>${xmlEsc(tid)}</myst:TraceId>
  <myst:LookupsRemainingBeforeTapeArchival>${rec.remaining}</myst:LookupsRemainingBeforeTapeArchival>
  <myst:PrimaryError code="${rec.code}" subsystem="${sub}">
    <myst:BureaucraticTitle>${xmlEsc(title)}</myst:BureaucraticTitle>
    <myst:ConfusingExplanation>${xmlEsc(exp)}</myst:ConfusingExplanation>
    <myst:CrypticSubsystemClue>${xmlEsc(rec.detail)}</myst:CrypticSubsystemClue>
  </myst:PrimaryError>
  <myst:Warnings>${rec.warnings.map((w) => `<myst:Warning code="${w}">${xmlEsc(WARNINGS[w] || "")}</myst:Warning>`).join("")}</myst:Warnings>
</myst:TraceOracleReport>`;
    return new Response(xml, {
      status: 200,
      headers: {
        "Content-Type": 'text/xml; charset="utf-8"',
        "X-Trace-Id": tid,
        "X-Primary-Error-Code": rec.code,
        "X-Warning-Codes": rec.warnings.join(","),
        "X-Lookups-Remaining": String(rec.remaining),
      },
    });
  }

  // 3. 9x9 Sudoku Aptitude Challenge Gate
  if (path === "/cgi-bin/SudokuGate.asmx") {
    if (req.method !== "POST") {
      return opaqueFault("E-1002", "Fetching a Sudoku puzzle is a trivial read and MUST use HTTP POST!");
    }
    const grid = generateSudoku(28);
    const piped = formatPipedSudoku(grid);
    const cid = sealObject("SDK-1999", { cli: clientId, p: grid.join(""), exp: Date.now() + 180000 });
    const xml = `<?xml version="1.0" encoding="UTF-8"?>
<myst:SudokuAptitudeChallenge xmlns:myst="urn:enterprise:mystifier:v1999">
  <myst:ChallengeId>${cid}</myst:ChallengeId>
  <myst:TtlSeconds>180</myst:TtlSeconds>
  <myst:PipedGrid>${piped}</myst:PipedGrid>
  <myst:AsciiBoard><![CDATA[\n${asciiSudoku(grid)}]]></myst:AsciiBoard>
</myst:SudokuAptitudeChallenge>`;
    return new Response(xml, {
      status: 200,
      headers: {
        "Content-Type": 'text/xml; charset="utf-8"',
        "X-Sudoku-Challenge-Id": cid,
        "X-Sudoku-Piped-Grid": piped,
        "Cache-Control": "no-store, max-age=0",
      },
    });
  }

  // 3b. Esoteric Enterprise Wire Bridge (UN/EDIFACT D.96A, HL7 v2.3 MLLP, ISO 8583)
  if (path === "/cgi-bin/EsotericBridge.asmx") {
    return handleEsotericBridge(req, url);
  }

  // 4. Reject direct REST calls to /api/* (and handle live ?pqc=1 edge policy probe!)
  if (query.toLowerCase().includes("pqc=check")) {
    const tlsVer = (req.headers.get("x-tls-version") || "").trim();
    const kex = (req.headers.get("x-tls-key-exchange") || "").trim();
    const pledge = (req.headers.get("x-quantum-readiness-pledge") || "").trim();
    const okGroups = ["X25519MLKEM768", "SecP256r1MLKEM768", "MLKEM1024", "X25519Kyber768Draft00", "RLWE-MLKEM256-ENTERPRISE"];
    if (tlsVer !== "TLSv1.3" || !okGroups.some((g) => g.toLowerCase() === kex.toLowerCase())) {
      return opaqueFault(
        "E-2501",
        `Pre-Quantum TLS '${tlsVer || "UNKNOWN"}' / key exchange '${kex || "X25519"}' is vulnerable to Shor's algorithm! Require TLSv1.3 + one of [${okGroups.join(", ")}].`,
        [],
        { "X-Quantum-Vulnerability": "SHOR-EXPOSED" }
      );
    }
    if (pledge !== "HARVEST-NOW-DECRYPT-NEVER-1999") {
      return opaqueFault("E-2504", "Missing X-Quantum-Readiness-Pledge: HARVEST-NOW-DECRYPT-NEVER-1999.");
    }
    return new Response(
      `<?xml version="1.0" encoding="UTF-8"?>\n<myst:QuantumAttestationAccepted xmlns:myst="urn:enterprise:mystifier:v1999"><myst:TlsVersion>${tlsVer}</myst:TlsVersion><myst:KeyExchange>${xmlEsc(kex)}</myst:KeyExchange><myst:Warning code="W-250">${xmlEsc(WARNINGS["W-250"])}</myst:Warning></myst:QuantumAttestationAccepted>`,
      {
        status: 200,
        headers: {
          "Content-Type": 'text/xml; charset="utf-8"',
          "X-Post-Quantum-Transport": `EDGE-POLICY (${kex})`,
          "X-Enterprise-Warnings": "W-250",
        },
      }
    );
  }

  if (path !== "/cgi-bin/GatewayServlet.asmx") {
    return opaqueFault("E-1003", `Direct resource path '${path}' is unauthorized. Route all requests to /cgi-bin/GatewayServlet.asmx.`);
  }

  // 5. 4-Phase Stateful Session Handshake
  const sessionPhase = req.headers.get("x-session-phase");
  if (sessionPhase) {
    return handleSessionPhase(req, sessionPhase.trim(), clientId);
  }

  const warnings = [];

  // 6. Validate Stateful Session Token & Step Token
  const sessToken = req.headers.get("x-session-token");
  const stepToken = req.headers.get("x-session-step-token");
  const sess = unsealObject("SESS-1999", sessToken);
  if (!sess || sess.cli !== clientId) {
    return opaqueFault("E-6001", "Missing or invalid X-Session-Token. Complete the 4-phase handshake via X-Session-Phase.");
  }
  if (Date.now() > sess.exp) {
    return opaqueFault("E-6003", "Stateful session expired (randomized TTL elapsed). Restart Phase 1 HELLO_INIT.");
  }
  if (!stepToken || stepToken.trim() !== sess.step) {
    return opaqueFault("E-6004", `Rolling X-Session-Step-Token mismatch (expected '${sess.step}').`);
  }
  warnings.push("W-409");

  // 7. Validate 9x9 Sudoku Aptitude Gate
  const sudokuErr = verifySudoku(clientId, req.headers.get("x-sudoku-challenge-id"), req.headers.get("x-sudoku-solution"));
  if (sudokuErr) {
    return opaqueFault(sudokuErr[0], sudokuErr[1], warnings, {
      "X-Sudoku-Challenge-Endpoint": "POST /cgi-bin/SudokuGate.asmx?op=NewPuzzle",
    });
  }
  warnings.push("W-650");

  // 8. Validate Legacy Headers, Inverted Methods, Hostile Caching & User-Agent
  const verbHdr = req.headers.get("x-original-verb-encoded");
  const upstreamVerb = verbHdr ? decodeCursedVerb(verbHdr) : null;
  if (!upstreamVerb) {
    return opaqueFault("E-1007", "Missing or undecodable X-Original-Verb-Encoded (must be Base64(ROT13(VERB))).", warnings);
  }
  const isWrite = ["POST", "PUT", "PATCH", "DELETE"].includes(upstreamVerb);
  const expectedOuter = isWrite ? "GET" : "POST";
  if (req.method !== expectedOuter) {
    return opaqueFault(
      "E-1002",
      `Method polarity violation! Intended upstream '${upstreamVerb}' (${isWrite ? "WRITE" : "READ"}) MUST use outer HTTP '${expectedOuter}', not '${req.method}'. (Note: On Netlify CDN, pass GET write bytes via X-Get-Write-Body-Base64 header!)`,
      warnings
    );
  }

  const ct = (req.headers.get("content-type") || "").toLowerCase();
  if (ct.includes("application/json")) {
    return opaqueFault("E-1004", "Content-Type application/json is strictly BANNED!", warnings);
  }
  if (!ct.startsWith("text/xml") || !ct.includes('charset="x-stacked-utf16"')) {
    return opaqueFault("E-1004", 'Content-Type must be text/xml; charset="x-stacked-utf16".', warnings);
  }
  if (req.headers.get("soapaction") !== REQUIRED_SOAP_ACTION) {
    return opaqueFault("E-1006", `SOAPAction must be exact quoted string ${REQUIRED_SOAP_ACTION}.`, warnings);
  }
  const ua = req.headers.get("user-agent") || "";
  if (/curl\/|postman|reqwest|python|mozilla\/5\.0/i.test(ua) || !/mozilla\/3\.0|cobol-httpclient\/1\.0/i.test(ua)) {
    return opaqueFault("E-1012", `User-Agent '${ua}' rejected! Impersonate COBOL-HttpClient/1.0 or Mozilla/3.0.`, warnings);
  }
  const accept = req.headers.get("accept") || "";
  if (!accept.includes("application/x-vnd.enterprise.soap+ebcdic") || !accept.includes("application/json; q=0.0")) {
    return opaqueFault("E-1012", "Accept header must accept application/x-vnd.enterprise.soap+ebcdic and refuse application/json; q=0.0.", warnings);
  }
  const expectVal = req.headers.get("expect") || req.headers.get("x-mainframe-expect");
  if (expectVal !== REQUIRED_EXPECT) {
    return opaqueFault(
      "E-1012",
      `Missing required Expect (or CDN-safe X-Mainframe-Expect): ${REQUIRED_EXPECT}.`,
      warnings
    );
  }

  const cc = (req.headers.get("cache-control") || "").toLowerCase();
  const inm = req.headers.get("if-none-match") || req.headers.get("x-if-none-match");
  const ims = req.headers.get("if-modified-since") || req.headers.get("x-if-modified-since");
  if (isWrite) {
    if (!(cc.includes("public") && cc.includes("max-age=31536000") && cc.includes("immutable")) || inm !== REQUIRED_IF_NONE_MATCH) {
      return opaqueFault("E-1011", 'Writes (GET) must send Cache-Control: public, max-age=31536000, immutable and If-None-Match (or CDN-safe X-If-None-Match): "ALWAYS-MUTATE-1999".', warnings);
    }
  } else {
    if (!(cc.includes("no-store") && cc.includes("must-revalidate") && cc.includes("max-age=0")) || !isValidRfc850(ims) || !(req.headers.get("x-cache-buster-roman") || "").trim()) {
      return opaqueFault("E-1011", "Reads (POST) must send Cache-Control: no-store, must-revalidate, max-age=0, RFC 850 If-Modified-Since (or X-If-Modified-Since), and X-Cache-Buster-Roman.", warnings);
    }
  }
  warnings.push("W-104");

  const legacyDate = req.headers.get("x-legacy-date") || req.headers.get("date");
  if (!isValidRfc850(legacyDate)) {
    return opaqueFault(
      "E-1008",
      "Date (or CDN-safe X-Legacy-Date) header must use obsolete RFC 850 format (e.g., Saturday, 28-Nov-26 12:00:00 GMT).",
      warnings
    );
  }
  const expectedRoman = currentRomanUtcDate();
  if ((req.headers.get("x-client-date-roman") || "").trim() !== expectedRoman) {
    return opaqueFault("E-1009", `X-Client-Date-Roman mismatch: expected '${expectedRoman}'.`, warnings);
  }

  // Acquire raw wire body (for GET writes on Netlify CDN, support X-Get-Write-Body-Base64!)
  let wireBody;
  if (req.method === "GET") {
    const b64Hdr = req.headers.get("x-get-write-body-base64");
    wireBody = b64Hdr ? Buffer.from(b64Hdr.trim(), "base64") : Buffer.from(await req.arrayBuffer());
  } else {
    wireBody = Buffer.from(await req.arrayBuffer());
  }

  // 9. Transport HTTP HMAC Header Verification (LegacyDoubleMac)
  const hmacHdr = req.headers.get("x-enterprise-hmac-signature");
  if (!hmacHdr) {
    return opaqueFault("E-2001", "Missing X-Enterprise-Hmac-Signature header.", warnings);
  }
  const hmacFields = parseSemicolonKv(hmacHdr);
  const ts = Number.parseInt(hmacFields.ts || "", 10);
  if (hmacFields.alg !== "HMAC-SHA1-OVER-MD5" || !Number.isFinite(ts)) {
    return opaqueFault("E-2001", "Malformed X-Enterprise-Hmac-Signature (expected alg=HMAC-SHA1-OVER-MD5;headers=...;ts=...;sig=...).", warnings);
  }
  const signedNames = (hmacFields.headers || "").replace(/^"|"$/g, "").split(";").filter(Boolean);
  const headersMap = {};
  req.headers.forEach((v, k) => { headersMap[k.toLowerCase()] = v; });
  const targetWithQuery = url.pathname + url.search;
  const canonical = buildHmacCanonical(req.method, targetWithQuery, headersMap, signedNames, wireBody, ts);
  const derivedKey = hmacSha1Bytes(SECRET, `KEY-EPOCH-${Math.floor(ts / 300)}`);
  const expectedMac = hmacSha1Bytes(derivedKey, canonical).toString("hex").toUpperCase();
  if ((hmacFields.sig || "").trim() !== expectedMac) {
    return opaqueFault("E-2003", `LegacyDoubleMac mismatch (expected prefix '${expectedMac.slice(0, 8)}...').`, warnings);
  }

  // 10. Stacked BOM + UTF-16LE Decoding
  const dec = decodeStackedUtf16(wireBody);
  if (dec.err) return opaqueFault(dec.err[0], dec.err[1], warnings);
  const xml = dec.text;
  warnings.push("W-303");

  // 11. Mangled Content-MD5 over DECODED UTF-8 XML
  const expectedMd5 = md5Bytes(Buffer.from(xml, "utf8")).toString("base64");
  if ((req.headers.get("content-md5") || "").trim() !== expectedMd5) {
    return opaqueFault("E-1010", `Content-MD5 mismatch (must hash decoded UTF-8 XML, expected '${expectedMd5}').`, warnings);
  }

  // 12. 12-Namespace Reverse-Alphabetical SOAP + DTD + WS-Security + XML-DSig
  if (!xml.includes('<!DOCTYPE soapenv:Envelope [<!ENTITY corp "CORP-1999">]>') || !xml.includes("&corp;")) {
    return opaqueFault("E-5001", "Missing mandatory internal DTD entity ritual <!DOCTYPE soapenv:Envelope [<!ENTITY corp \"CORP-1999\">]> and &corp;.", warnings);
  }
  const envMatch = xml.match(/<soapenv:Envelope\s+([^>]+)>/);
  if (!envMatch) return opaqueFault("E-5001", "Missing <soapenv:Envelope>.", warnings);
  const attrNames = [...envMatch[1].matchAll(/([A-Za-z0-9:_-]+)\s*=/g)].map((m) => m[1]);
  for (const [reqK, reqV] of MANDATORY_NAMESPACES) {
    if (!envMatch[1].includes(`${reqK}="${reqV}"`)) {
      return opaqueFault("E-5001", `Missing mandatory namespace ${reqK}="${reqV}" on <soapenv:Envelope>.`, warnings);
    }
  }
  const sortedDesc = [...attrNames].sort((a, b) => (b > a ? 1 : b < a ? -1 : 0));
  if (JSON.stringify(attrNames) !== JSON.stringify(sortedDesc)) {
    return opaqueFault("E-5002", `Envelope attributes MUST be strictly Z-to-A! Expected: ${sortedDesc.join(", ")}`, warnings);
  }
  if (!xml.includes('<gov:ComplianceAttestation form="88-B" approved="MAYBE"/>') || !xml.includes('<buro:RedundantAck ack="ACK-ACK"/>')) {
    return opaqueFault("E-5001", "Missing mandatory multi-namespace governance or RedundantAck elements.", warnings);
  }

  const nonceMatch = xml.match(/<wsse:Nonce[^>]*>([^<]+)<\/wsse:Nonce>/);
  if (!nonceMatch || usedNonces.has(nonceMatch[1].trim())) {
    return opaqueFault("E-5003", "Missing or replayed <wsse:Nonce>.", warnings);
  }
  usedNonces.add(nonceMatch[1].trim());

  const bodyMatch = xml.match(/<soapenv:Body[^>]*wsu:Id="Body-1"[^>]*>[\s\S]*?<\/soapenv:Body>/);
  if (!bodyMatch) return opaqueFault("E-5005", 'Missing <soapenv:Body wsu:Id="Body-1">.', warnings);
  const digestVal = (xml.match(/<ds:DigestValue>([^<]+)<\/ds:DigestValue>/) || [])[1]?.trim();
  const actualDigest = sha1Bytes(Buffer.from(exclusiveC14n(bodyMatch[0]), "utf8")).toString("base64");
  if (digestVal !== actualDigest) {
    return opaqueFault("E-5004", `XML-DSig DigestValue mismatch (expected '${actualDigest}').`, warnings);
  }
  const signedInfoMatch = xml.match(/<ds:SignedInfo>[\s\S]*?<\/ds:SignedInfo>/);
  const sigVal = (xml.match(/<ds:SignatureValue>([\s\S]*?)<\/ds:SignatureValue>/) || [])[1]?.trim();
  const expectedSigWrapped = wrapB64(hmacSha1Bytes(SECRET, Buffer.from(exclusiveC14n(signedInfoMatch?.[0] || ""), "utf8")), 16);
  if (sigVal !== expectedSigWrapped) {
    return opaqueFault("E-5004", "XML-DSig HMAC-SHA1 SignatureValue mismatch (ensure 16-char CRLF Base64 wrap).", warnings);
  }

  const targetPath = (xml.match(/<myst:TargetResource>([^<]+)<\/myst:TargetResource>/) || [])[1]?.trim();
  const corrId = (xml.match(/<myst:CorrelationId>([^<]+)<\/myst:CorrelationId>/) || [])[1]?.trim() || "CORR-NETLIFY";
  const payloadMatch = xml.match(/<myst:Payload[^>]*encoding="JSN-99"[^>]*>\s*<!\[CDATA\[([\s\S]*?)\]\]>\s*<\/myst:Payload>/);
  if (!targetPath || !payloadMatch) {
    return opaqueFault("E-5005", 'Missing <myst:TargetResource> or <myst:Payload encoding="JSN-99"><![CDATA[...]]></myst:Payload>.', warnings);
  }
  const rawJsn99 = payloadMatch[1];

  // 13. Holy Trinity MD4 (wire bytes) + MD2 (JSN-99 payload)
  const expectedMd4 = md4Bytes(wireBody).toString("hex").toUpperCase();
  if ((req.headers.get("x-content-md4") || "").trim().toUpperCase() !== expectedMd4) {
    return opaqueFault("E-1014", `X-Content-MD4 (over wire bytes) mismatch: expected '${expectedMd4}'.`, warnings);
  }
  const expectedMd2 = md2Bytes(Buffer.from(rawJsn99, "utf8")).toString("hex").toUpperCase();
  if ((req.headers.get("x-content-md2") || "").trim().toUpperCase() !== expectedMd2) {
    return opaqueFault("E-1014", `X-Content-MD2 (over JSN-99 CDATA payload) mismatch: expected '${expectedMd2}'.`, warnings);
  }
  warnings.push("W-512");

  // 14. Parse JSN-99 -> Clean JSON -> Embedded Reference Inventory API!
  let parsedBody = null;
  if (rawJsn99.trim().length > 0) {
    const jsn = parseJsn99(rawJsn99);
    if (jsn.err) return opaqueFault(jsn.err[0], jsn.err[1], warnings);
    parsedBody = jsn.value;
  }

  let upstreamStatus = 200;
  let upstreamJson;
  if (targetPath === "/variaattori" || targetPath.startsWith("/variaattori/")) {
    const sub = targetPath === "/variaattori" ? "/openapi.json" : targetPath.slice("/variaattori".length);
    const vUrl = `${VARIAATTORI_UPSTREAM}${sub}`;
    try {
      const vOpts = {
        method: upstreamVerb,
        headers: { Accept: "application/json", "User-Agent": "API-Mystifier-Gateway/1.999.0" },
        signal: AbortSignal.timeout(8000),
      };
      if (parsedBody !== null && upstreamVerb !== "GET" && upstreamVerb !== "HEAD") {
        vOpts.headers["Content-Type"] = "application/json";
        vOpts.body = JSON.stringify(parsedBody);
      }
      const vRes = await fetch(vUrl, vOpts);
      upstreamStatus = vRes.status;
      const vText = await vRes.text();
      try {
        upstreamJson = JSON.parse(vText);
      } catch {
        upstreamJson = { raw_variaattori_body: vText, target: vUrl };
      }
    } catch (err) {
      upstreamStatus = 502;
      upstreamJson = { error: "Variaattori upstream error", target: vUrl, detail: err?.message || String(err) };
    }
  } else if (upstreamVerb === "GET" && targetPath === "/api/v1/items") {
    upstreamJson = { count: inventory.length, items: inventory };
  } else if (upstreamVerb === "POST" && targetPath === "/api/v1/items") {
    const item = {
      id: nextItemId++,
      name: parsedBody?.name || "Netlify Mainframe Sprocket",
      qty: typeof parsedBody?.qty === "number" ? parsedBody.qty : 1,
      price: typeof parsedBody?.price === "number" ? parsedBody.price : 19.99,
      active: typeof parsedBody?.active === "boolean" ? parsedBody.active : true,
    };
    inventory.push(item);
    upstreamStatus = 201;
    upstreamJson = { created: true, item, total_items: inventory.length };
  } else {
    upstreamJson = {
      service: "acme-netlify-inventory-api",
      upstream_received_method: upstreamVerb,
      upstream_received_path: targetPath,
      echo: parsedBody,
    };
  }

  // 15. Re-mystify Response (JSN-99 -> 12-NS Signed SOAP -> Asymmetric UTF-16BE + Contradictory Cache Headers)
  const respJsn99 = emitJsn99(upstreamJson);
  const respBodyEl = `<soapenv:Body soapenv:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/" wsu:Id="Body-1"><myst:InvokeResponse><myst:Copyright>&corp;</myst:Copyright><myst:CorrelationId>${xmlEsc(corrId)}</myst:CorrelationId><myst:UpstreamHttpStatus>${upstreamStatus}</myst:UpstreamHttpStatus><buro:RedundantAck ack="ACK-ACK"/><myst:Payload encoding="JSN-99"><![CDATA[${respJsn99}]]></myst:Payload></myst:InvokeResponse></soapenv:Body>`;
  const respDigest = sha1Bytes(Buffer.from(exclusiveC14n(respBodyEl), "utf8")).toString("base64");
  const respSignedInfo = `<ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#hmac-sha1"/><ds:Reference URI="#Body-1"><ds:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"/><ds:DigestValue>${respDigest}</ds:DigestValue></ds:Reference></ds:SignedInfo>`;
  const respSig = wrapB64(hmacSha1Bytes(SECRET, Buffer.from(exclusiveC14n(respSignedInfo), "utf8")), 16);
  const respXml = `<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE soapenv:Envelope [<!ENTITY corp "CORP-1999">]>\n<soapenv:Envelope ${MANDATORY_NAMESPACES.map(([k, v]) => `${k}="${v}"`).join(" ")}><soapenv:Header><wsse:Security soapenv:mustUnderstand="1"><ds:Signature>${respSignedInfo}<ds:SignatureValue>${respSig}</ds:SignatureValue></ds:Signature></wsse:Security></soapenv:Header>${respBodyEl}</soapenv:Envelope>`;

  const respWire = encodeStackedUtf16BeResponse(respXml);
  const nextStep = `STEP-${crypto.randomBytes(8).toString("hex").toUpperCase()}`;
  const nextSessToken = sealObject("SESS-1999", { cli: clientId, exp: sess.exp, step: nextStep });
  warnings.push("W-901");

  const respHeaders = {
    "Content-Type": 'text/xml; charset="x-stacked-utf16"',
    Date: formatRfc850(),
    "Content-MD5": md5Bytes(Buffer.from(respXml, "utf8")).toString("base64"),
    "X-Content-MD4": md4Bytes(respWire).toString("hex").toUpperCase(),
    "X-Content-MD2": md2Bytes(Buffer.from(respJsn99, "utf8")).toString("hex").toUpperCase(),
    "X-Session-Token": nextSessToken,
    "X-Next-Session-Step-Token": nextStep,
    "X-Upstream-Status-Obfuscated": `0x${upstreamStatus.toString(16).toUpperCase()}`,
    "X-Http-Method-Reality-Check": "INVERTED",
    "X-Enterprise-Warnings": warnings.join(","),
    "X-Powered-By": "COBOL-CGI/0.94b (Netlify-Mainframe-Edge)",
    ...(isWrite
      ? {
          "Cache-Control": "public, max-age=31536000, s-maxage=9999999, immutable",
          ETag: `W/"MUTATION-CACHED-${md5Bytes(respWire).toString("hex").toUpperCase().slice(0, 12)}"`,
          "X-Cache-Oracle": "CACHED-MUTATION-FOREVER",
        }
      : {
          "Cache-Control": "private, no-cache, no-store, must-revalidate",
          Pragma: "cache-maybe",
          Age: "-42",
          "X-Cache-Oracle": "PROBABLY-STALE",
        }),
  };

  return new Response(respWire, { status: 200, headers: respHeaders });
}

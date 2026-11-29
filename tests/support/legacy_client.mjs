// Reference JavaScript client for the Rust API Mystifier gateway (Node 22, ES module, zero deps).
//
// Speaks the protocol the Rust proxy enforces (src/proxy.rs `handle_stream`) with the Netlify
// profile: ProxyConfig defaults (src/config.rs) plus `--upstream embedded`. Every rule here is a
// port of the Rust source, mostly of the canonical packet builder `build_full_cursed_packet` in
// tests/integration_tests.rs. When this file and the Rust code disagree, the Rust code is right.
//
// Transports: `handlerTransport(handler)` calls the Netlify Function in-process;
// `httpTransport(baseUrl)` uses node:http(s). (Node's fetch refuses the mandatory
// `Expect: 199-mainframe-continue` header, and browsers forbid both `Expect` and `Date`.)
// GET bodies are always sent base64-encoded in `X-Get-Write-Body-Base64`, because the Netlify
// CDN drops real GET bodies and the function shim restores them from that header.

import crypto from "node:crypto";
import http from "node:http";
import https from "node:https";

// --- Profile constants (src/config.rs ProxyConfig::default, src/protocol.rs, src/session.rs) ---
export const DEFAULT_SECRET = "ENTERPRISE-1999-DO-NOT-ROTATE-EVER";
export const GATEWAY_PATH = "/cgi-bin/GatewayServlet.asmx";
export const SUDOKU_PATH = "/cgi-bin/SudokuGate.asmx";
export const ORACLE_PATH = "/cgi-bin/TraceOracle.asmx";
export const REQUIRED_SOAP_ACTION = '"urn:enterprise:mystifier:v1999#Invoke"';
export const REQUIRED_EXPECT = "199-mainframe-continue";
export const REQUIRED_ACCEPT = "application/x-vnd.enterprise.soap+ebcdic; q=0.999, application/json; q=0.0";
export const REQUIRED_WRITE_IF_NONE_MATCH = '"ALWAYS-MUTATE-1999"';
export const LEGACY_USER_AGENT = "COBOL-HttpClient/1.0 (OS/390; EBCDIC; compatible; Mozilla/3.0)";
export const SESSION_PLEDGE = "I-ACCEPT-ARBITRARY-EXPIRATION";
export const CIPHER_SUITE = "COBOL-CFB-99";
export const SIGNED_HEADERS = ["soapaction", "content-md5", "x-client-date-roman"];

// --- Digests (src/crypto.rs). Node's OpenSSL 3 has no MD4/MD2, so both are implemented here. ---
const MD2_PI = new Uint8Array([
  41, 46, 67, 201, 162, 216, 124, 1, 61, 54, 84, 161, 236, 240, 6, 19, 98, 167, 5, 243, 192, 199, 115, 140, 152, 147, 43, 217, 188, 76, 130, 202,
  30, 155, 87, 60, 253, 212, 224, 22, 103, 66, 111, 24, 138, 23, 229, 18, 190, 78, 196, 214, 218, 158, 222, 73, 160, 251, 245, 142, 187, 47, 238, 122,
  169, 104, 121, 145, 21, 178, 7, 63, 148, 194, 16, 137, 11, 34, 95, 33, 128, 127, 93, 154, 90, 144, 50, 39, 53, 62, 204, 231, 191, 247, 151, 3,
  255, 25, 48, 179, 72, 165, 181, 209, 215, 94, 146, 42, 172, 86, 170, 198, 79, 184, 56, 210, 150, 164, 125, 182, 118, 252, 107, 226, 156, 116, 4, 241,
  69, 157, 112, 89, 100, 113, 135, 32, 134, 91, 207, 101, 230, 45, 168, 2, 27, 96, 37, 173, 174, 176, 185, 246, 28, 70, 97, 105, 52, 64, 126, 15,
  85, 71, 163, 35, 221, 81, 175, 58, 195, 92, 249, 206, 186, 197, 234, 38, 44, 83, 13, 110, 133, 40, 132, 9, 211, 223, 205, 244, 65, 129, 77, 82,
  106, 220, 55, 200, 108, 193, 171, 250, 36, 225, 123, 8, 12, 189, 177, 74, 120, 136, 149, 139, 227, 99, 232, 109, 233, 203, 213, 254, 59, 0, 29, 57,
  242, 239, 183, 14, 102, 88, 208, 228, 166, 119, 114, 248, 235, 117, 75, 10, 49, 68, 80, 180, 143, 237, 31, 26, 219, 153, 141, 51, 159, 17, 131, 20,
]);

const toBuf = (x) => (Buffer.isBuffer(x) ? x : x instanceof Uint8Array ? Buffer.from(x) : Buffer.from(String(x), "utf8"));

/** RFC 1319 MD2 (src/crypto.rs `md2`). */
export function md2(input) {
  const data = toBuf(input);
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
  padded.set(checksum, data.length + padLen);
  const x = new Uint8Array(48);
  for (let off = 0; off < padded.length; off += 16) {
    for (let j = 0; j < 16; j++) {
      x[16 + j] = padded[off + j];
      x[32 + j] = x[16 + j] ^ x[j];
    }
    let t = 0;
    for (let j = 0; j < 18; j++) {
      for (let k = 0; k < 48; k++) t = x[k] ^= MD2_PI[t];
      t = (t + j) & 0xff;
    }
  }
  return Buffer.from(x.subarray(0, 16));
}

/** RFC 1320 MD4 (src/crypto.rs `md4`). */
export function md4(input) {
  const data = toBuf(input);
  const rem = (data.length + 1) % 64;
  const msg = Buffer.alloc(data.length + 1 + (rem <= 56 ? 56 - rem : 120 - rem) + 8);
  data.copy(msg);
  msg[data.length] = 0x80;
  msg.writeBigUInt64LE(BigInt(data.length) * 8n, msg.length - 8);
  let [a0, b0, c0, d0] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
  const rotl = (v, s) => ((v << s) | (v >>> (32 - s))) >>> 0;
  const F = (x, y, z) => (x & y) | (~x & z);
  const G = (x, y, z) => (x & y) | (x & z) | (y & z);
  const H = (x, y, z) => x ^ y ^ z;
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
    [a0, b0, c0, d0] = [(a0 + a) >>> 0, (b0 + b) >>> 0, (c0 + c) >>> 0, (d0 + d) >>> 0];
  }
  const out = Buffer.alloc(16);
  [a0, b0, c0, d0].forEach((v, i) => out.writeUInt32LE(v, i * 4));
  return out;
}

export const md5 = (input) => crypto.createHash("md5").update(toBuf(input)).digest();
export const sha1 = (input) => crypto.createHash("sha1").update(toBuf(input)).digest();
export const hmacSha1 = (key, msg) => crypto.createHmac("sha1", toBuf(key)).update(toBuf(msg)).digest();
export const hmacSha256 = (key, msg) => crypto.createHmac("sha256", toBuf(key)).update(toBuf(msg)).digest();
export const hmacMd5 = (key, msg) => crypto.createHmac("md5", toBuf(key)).update(toBuf(msg)).digest();

// Generic HMAC with the block sizes the Rust code uses: 64 for MD4, 16 (sic) for MD2.
function hmacWith(hash, block, key, msg) {
  let k = toBuf(key);
  if (k.length > block) k = hash(k);
  const kb = Buffer.alloc(block);
  k.copy(kb);
  const ipad = Buffer.from(kb.map((b) => b ^ 0x36));
  const opad = Buffer.from(kb.map((b) => b ^ 0x5c));
  return hash(Buffer.concat([opad, hash(Buffer.concat([ipad, toBuf(msg)]))]));
}
/** src/crypto.rs `hmac_md4` (64-byte block). */
export const hmacMd4 = (key, msg) => hmacWith(md4, 64, key, msg);
/** src/crypto.rs `hmac_md2` (16-byte block, as the Rust code does it). */
export const hmacMd2 = (key, msg) => hmacWith(md2, 16, key, msg);

export const hexUpper = (buf) => Buffer.from(buf).toString("hex").toUpperCase();
export const hexLower = (buf) => Buffer.from(buf).toString("hex");

/** Unpadded RFC 4648 Base32 (src/crypto.rs `base32_encode_nopad`, used by split-header-mac). */
export function base32NoPad(buf) {
  const T = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let out = "";
  let acc = 0;
  let bits = 0;
  for (const b of buf) {
    acc = ((acc << 8) | b) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += T[(acc >> bits) & 31];
    }
  }
  if (bits > 0) out += T[(acc << (5 - bits)) & 31];
  return out;
}

/** Base64 wrapped with CRLF every `width` chars (src/crypto.rs `base64_encode_wrapped`). */
export function base64Wrapped(buf, width = 16) {
  const raw = Buffer.from(buf).toString("base64");
  if (raw.length <= width) return raw;
  const lines = [];
  for (let i = 0; i < raw.length; i += width) lines.push(raw.slice(i, i + width));
  return lines.join("\r\n");
}

// --- Small legacy formats (src/crypto.rs, src/ratelimit.rs, src/protocol.rs, src/soap_xmldsig.rs) ---
export const rot13 = (s) => s.replace(/[A-Za-z]/g, (c) => {
  const base = c <= "Z" ? 65 : 97;
  return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
});
/** `X-Original-Verb-Encoded` = Base64(ROT13(VERB)) (src/crypto.rs `encode_cursed_verb`). */
export const encodeCursedVerb = (verb) => Buffer.from(rot13(verb.toUpperCase()), "ascii").toString("base64");

/** src/ratelimit.rs `to_roman`. */
export function toRoman(n) {
  if (n === 0) return "NULLA";
  const map = [[1000, "M"], [900, "CM"], [500, "D"], [400, "CD"], [100, "C"], [90, "XC"], [50, "L"], [40, "XL"], [10, "X"], [9, "IX"], [5, "V"], [4, "IV"], [1, "I"]];
  let s = "";
  for (const [v, sym] of map) while (n >= v) { s += sym; n -= v; }
  return s;
}

/** Luhn check digit of the request sequence (src/crypto.rs `luhn_check_digit`). */
export function luhnCheckDigit(num) {
  let sum = 0;
  [...String(num)].reverse().forEach((ch, idx) => {
    let d = Number(ch);
    if (idx % 2 === 0) { d *= 2; if (d > 9) d -= 9; }
    sum += d;
  });
  return (10 - (sum % 10)) % 10;
}

const pad2 = (n) => String(n).padStart(2, "0");
export const nowSecs = () => Math.floor(Date.now() / 1000);

/** Obsolete RFC 850 date, e.g. `Sunday, 29-Nov-26 10:00:00 GMT` (src/protocol.rs `format_rfc850_date`). */
export function formatRfc850Date(secs = nowSecs()) {
  const d = new Date(secs * 1000);
  const days = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
  const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  return `${days[d.getUTCDay()]}, ${pad2(d.getUTCDate())}-${months[d.getUTCMonth()]}-${pad2(d.getUTCFullYear() % 100)} ${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}:${pad2(d.getUTCSeconds())} GMT`;
}

/** `X-Client-Date-Roman`: UTC YYYY.M.D in Roman numerals (src/protocol.rs `format_roman_utc_date`). */
export function formatRomanUtcDate(secs = nowSecs()) {
  const d = new Date(secs * 1000);
  return `${toRoman(d.getUTCFullYear())}.${toRoman(d.getUTCMonth() + 1)}.${toRoman(d.getUTCDate())}`;
}

/** WS-Security timestamp with the literal `.000Z` (src/soap_xmldsig.rs `format_wsse_iso8601`). */
export function formatWsseIso8601(secs = nowSecs()) {
  return `${new Date(secs * 1000).toISOString().slice(0, 19)}.000Z`;
}

// --- XML (src/soap_xmldsig.rs) ---
export function xmlEscape(s) {
  return String(s).replace(/[&<>"\r]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "\r": "&#xD;" })[c]);
}
export function xmlUnescape(s) {
  return s.replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&gt;/g, ">").replace(/&lt;/g, "<").replace(/&amp;/g, "&");
}

function findTagEnd(s, from) {
  let q = null;
  for (let i = from; i < s.length; i++) {
    const c = s[i];
    if (q) { if (c === q) q = null; } else if (c === '"' || c === "'") q = c; else if (c === ">") return i;
  }
  return -1;
}

function parseAttributesRaw(s) {
  const attrs = [];
  const ws = (c) => c === " " || c === "\t" || c === "\n" || c === "\r" || c === "\f";
  let i = 0;
  while (i < s.length) {
    while (i < s.length && ws(s[i])) i++;
    if (i >= s.length) break;
    const k0 = i;
    while (i < s.length && s[i] !== "=" && !ws(s[i])) i++;
    const key = s.slice(k0, i);
    while (i < s.length && (ws(s[i]) || s[i] === "=")) i++;
    if (i >= s.length) break;
    const quote = s[i];
    if (quote !== '"' && quote !== "'") break;
    i++;
    const v0 = i;
    while (i < s.length && s[i] !== quote) i++;
    const val = xmlUnescape(s.slice(v0, i));
    if (i < s.length) i++;
    attrs.push([key, val]);
  }
  return attrs;
}

/** The Rust subset of Exclusive XML Canonicalization (src/soap_xmldsig.rs `exclusive_c14n`). */
export function exclusiveC14n(xml) {
  const norm = xml.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  let out = "";
  let i = 0;
  while (i < norm.length) {
    if (norm.startsWith("<!--", i)) {
      const end = norm.indexOf("-->", i + 4);
      if (end >= 0) { i = end + 3; continue; }
    }
    if (norm.startsWith("<![CDATA[", i)) {
      const end = norm.indexOf("]]>", i + 9);
      if (end >= 0) { out += xmlEscape(norm.slice(i + 9, end)); i = end + 3; continue; }
    }
    if (norm[i] === "<") {
      const gt = findTagEnd(norm, i);
      if (gt >= 0) {
        const tag = norm.slice(i, gt + 1);
        if (tag.startsWith("</")) {
          out += `</${tag.slice(2, -1).trim()}>`;
        } else if (tag.startsWith("<?") || tag.startsWith("<!")) {
          out += tag;
        } else {
          const selfClosing = tag.endsWith("/>");
          const inner = selfClosing ? tag.slice(1, -2) : tag.slice(1, -1);
          const m = /[ \t\n\r\f]/.exec(inner);
          const name = (m ? inner.slice(0, m.index) : inner).trim();
          const attrs = parseAttributesRaw(m ? inner.slice(m.index + 1) : "");
          const isNs = (k) => k === "xmlns" || k.startsWith("xmlns:");
          attrs.sort(([a], [b]) => (isNs(b) - isNs(a)) || (a < b ? -1 : a > b ? 1 : 0));
          out += `<${name}${attrs.map(([k, v]) => ` ${k}="${xmlEscape(v)}"`).join("")}>`;
          if (selfClosing) out += `</${name}>`;
        }
        i = gt + 1;
        continue;
      }
    }
    const cp = norm.codePointAt(i);
    out += String.fromCodePoint(cp);
    i += cp > 0xffff ? 2 : 1;
  }
  return out;
}

/** The 12 mandatory namespace bindings, already in the reverse-alphabetical order the validator demands. */
export const ENVELOPE_NAMESPACES = [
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
const C14N = "http://www.w3.org/2001/10/xml-exc-c14n#";
const DSIG = {
  sha1: { digest: "http://www.w3.org/2000/09/xmldsig#sha1", sig: "http://www.w3.org/2000/09/xmldsig#hmac-sha1", hash: sha1, hmac: hmacSha1 },
  md4: { digest: "http://www.w3.org/2001/04/xmldsig-more#md4", sig: "http://www.w3.org/2001/04/xmldsig-more#hmac-md4", hash: md4, hmac: hmacMd4 },
  md2: { digest: "http://www.w3.org/2001/04/xmldsig-more#md2", sig: "http://www.w3.org/2001/04/xmldsig-more#hmac-md2", hash: md2, hmac: hmacMd2 },
};

function signedInfoXml(digestB64, alg) {
  const d = DSIG[alg];
  return `<ds:SignedInfo><ds:CanonicalizationMethod Algorithm="${C14N}"/><ds:SignatureMethod Algorithm="${d.sig}"/><ds:Reference URI="#Body-1"><ds:Transforms><ds:Transform Algorithm="${C14N}"/></ds:Transforms><ds:DigestMethod Algorithm="${d.digest}"/><ds:DigestValue>${digestB64}</ds:DigestValue></ds:Reference></ds:SignedInfo>`;
}

/**
 * The signed 12-namespace SOAP 1.1 request envelope, byte for byte what
 * src/soap_xmldsig.rs `build_signed_soap_request_with_alg` produces.
 */
export function buildSignedSoapRequest({ targetPath, correlationId, username = "PENITENT_MAINFRAME_USER", nonceB64, jsn99 = "", secret = DEFAULT_SECRET, now = nowSecs(), alg = "sha1" }) {
  const d = DSIG[alg];
  if (!d) throw new Error(`Unsupported XML-DSig algorithm '${alg}' (use sha1, md4 or md2)`);
  const body = `<soapenv:Body soapenv:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/" wsu:Id="Body-1"><myst:InvokeRequest><myst:Copyright>&corp;</myst:Copyright><myst:CorrelationId>${xmlEscape(correlationId)}</myst:CorrelationId><myst:TargetResource>${xmlEscape(targetPath)}</myst:TargetResource><buro:RedundantAck ack="ACK-ACK"/><myst:Payload encoding="JSN-99"><![CDATA[${jsn99}]]></myst:Payload></myst:InvokeRequest></soapenv:Body>`;
  const digestB64 = d.hash(exclusiveC14n(body)).toString("base64");
  const signedInfo = signedInfoXml(digestB64, alg);
  const sig = base64Wrapped(d.hmac(secret, exclusiveC14n(signedInfo)), 16);
  const xmlns = ENVELOPE_NAMESPACES.map(([k, v]) => `${k}="${v}"`).join(" ");
  const corr = xmlEscape(correlationId);
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE soapenv:Envelope [<!ENTITY corp "CORP-1999">]>
<soapenv:Envelope ${xmlns}>
  <soapenv:Header>
    <wsa:Action>urn:enterprise:mystifier:v1999#Invoke</wsa:Action>
    <wsa:MessageID>urn:uuid:${corr}</wsa:MessageID>
    <wsa:To>urn:enterprise:esb:mainframe-gateway</wsa:To>
    <wsa:ReplyTo><wsa:Address>http://www.w3.org/2005/08/addressing/anonymous</wsa:Address></wsa:ReplyTo>
    <eb:MessageHeader eb:version="2.0" soapenv:actor="http://schemas.xmlsoap.org/soap/actor/next" soapenv:mustUnderstand="1">
      <eb:From><eb:PartyId>PENITENT-CLIENT</eb:PartyId></eb:From>
      <eb:To><eb:PartyId>MAINFRAME-ZOS</eb:PartyId></eb:To>
      <eb:CPAId>CPA-1999</eb:CPAId>
      <eb:ConversationId>${corr}</eb:ConversationId>
    </eb:MessageHeader>
    <esb:RoutingSlip>
      <esb:Hop seq="1">INGRESS-ZOS</esb:Hop>
      <esb:Hop seq="2">MYSTIFIER-CORE</esb:Hop>
    </esb:RoutingSlip>
    <gov:ComplianceAttestation form="88-B" approved="MAYBE"/>
    <legacy:CobolCopybookVersion>01-RECORD-V4</legacy:CobolCopybookVersion>
    <aud:TapeReelId>REEL-1999-A</aud:TapeReelId>
    <wsse:Security soapenv:mustUnderstand="1">
      <wsu:Timestamp wsu:Id="TS-1">
        <wsu:Created>${formatWsseIso8601(now)}</wsu:Created>
        <wsu:Expires>${formatWsseIso8601(now + 45)}</wsu:Expires>
      </wsu:Timestamp>
      <wsse:UsernameToken>
        <wsse:Username>${xmlEscape(username)}</wsse:Username>
        <wsse:Nonce EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary">${nonceB64}</wsse:Nonce>
      </wsse:UsernameToken>
      <ds:Signature>
        ${signedInfo}
        <ds:SignatureValue>${sig}</ds:SignatureValue>
      </ds:Signature>
    </wsse:Security>
  </soapenv:Header>
  ${body}
</soapenv:Envelope>`;
}

/** Extract the JSN-99 payload, correlation id and upstream status from a SOAP response envelope. */
export function parseSoapResponse(xml) {
  const payload = /<myst:Payload encoding="JSN-99"><!\[CDATA\[([\s\S]*?)\]\]><\/myst:Payload>/.exec(xml);
  const status = /<myst:UpstreamHttpStatus>(\d+)<\/myst:UpstreamHttpStatus>/.exec(xml);
  const corr = /<myst:CorrelationId>([^<]*)<\/myst:CorrelationId>/.exec(xml);
  return { jsn99: payload ? payload[1] : null, upstreamStatus: status ? Number(status[1]) : null, correlationId: corr ? xmlUnescape(corr[1]) : null };
}

/** Recompute the response XML-DSig (digest of #Body-1 and signature over SignedInfo). */
export function verifySoapSignature(xml, { secret = DEFAULT_SECRET, alg = "sha1" } = {}) {
  const d = DSIG[alg];
  const body = /<soapenv:Body [^>]*wsu:Id="Body-1">[\s\S]*?<\/soapenv:Body>/.exec(xml);
  const si = /<ds:SignedInfo>[\s\S]*?<\/ds:SignedInfo>/.exec(xml);
  const sv = /<ds:SignatureValue>([\s\S]*?)<\/ds:SignatureValue>/.exec(xml);
  if (!body || !si || !sv) return false;
  const digest = d.hash(exclusiveC14n(body[0])).toString("base64");
  const claimed = /<ds:DigestValue>([^<]*)<\/ds:DigestValue>/.exec(si[0])[1].trim();
  const sig = d.hmac(secret, exclusiveC14n(si[0])).toString("base64");
  return digest === claimed && sig === sv[1].replace(/\s+/g, "");
}

// --- JSN-99 (src/broken_json.rs) ---
/** Emit a JS value as JSN-99 (src/broken_json.rs `emit_cursed_json`). Integers get '+', fractions `dec(+3,14)`. */
export function emitJsn99(value) {
  const ind = (n) => " ".repeat(n);
  const str = (s, q, esc) => {
    let o = q;
    for (const ch of s) {
      const c = ch.codePointAt(0);
      if (ch === q) o += `\\${q}`;
      else if (ch === "\\") o += "\\\\";
      else if (ch === "\n") o += "\\n";
      else if (ch === "\r") o += "\\r";
      else if (ch === "\t") o += "\\t";
      else if (esc && c < 0x20) o += `\\u${c.toString(16).padStart(4, "0")}`;
      else o += ch;
    }
    return o + q;
  };
  const w = (v, n) => {
    if (v === null || v === undefined) return "NIL_PTR";
    if (v === true) return "TRUE_FLAG";
    if (v === false) return "FALSE_FLAG";
    if (typeof v === "number") {
      if (Number.isInteger(v)) return `${v >= 0 ? "+" : ""}${v}`;
      return `dec(${v >= 0 ? "+" : ""}${String(v).replace(".", ",")})`;
    }
    if (typeof v === "string") return str(v, "`", true);
    if (Array.isArray(v)) {
      if (!v.length) return "<||>";
      return `<|\n${v.map((x) => `${ind(n + 2)}${w(x, n + 2)},\n`).join("")}${ind(n)}|>`;
    }
    const entries = Object.entries(v);
    if (!entries.length) return "{}";
    return `{\n${entries.map(([k, x]) => `${ind(n + 2)}${str(k, "'", false)} => ${w(x, n + 2)},\n`).join("")}${ind(n)}}`;
  };
  return `/* SCHEMA-REV: 1999.4 */\n${w(value, 0)};`;
}

/** Parse JSN-99 into a JS value (src/broken_json.rs `parse_cursed_json`, same strictness). */
export function parseJsn99(src) {
  let p = 0;
  const fail = (code, msg) => { throw Object.assign(new Error(`${code} (at ${p}): ${msg}`), { code }); };
  const ws = () => { while (p < src.length && " \t\r\n".includes(src[p])) p++; };
  const at = (lit) => src.startsWith(lit, p);
  const esc = () => {
    const e = src[p++];
    const simple = { "`": "`", "'": "'", '"': '"', "\\": "\\", n: "\n", r: "\r", t: "\t" };
    if (e in simple) return simple[e];
    if (e === "u") { const h = src.slice(p, p + 4); p += 4; return String.fromCodePoint(parseInt(h, 16)); }
    return fail("ERR_UNKNOWN_ESCAPE", `Unknown escape '\\${e}'`);
  };
  const quoted = (q) => {
    p++;
    let out = "";
    while (p < src.length) {
      const c = src[p++];
      if (c === q) return out;
      out += c === "\\" ? esc() : c;
    }
    return fail("ERR_UNTERMINATED_STRING", "Unterminated string");
  };
  const value = () => {
    ws();
    const c = src[p];
    if (c === undefined) return fail("ERR_UNEXPECTED_EOF", "Unexpected end of JSN-99 input");
    if (c === "{") {
      p++;
      const obj = {};
      for (;;) {
        ws();
        if (src[p] === "}") { p++; return obj; }
        if (src[p] !== "'") fail("ERR_EXPECTED_SINGLE_QUOTED_KEY", "Expected 'key'");
        const k = quoted("'");
        ws();
        if (!at("=>")) fail("ERR_EXPECTED_FAT_ARROW", "Expected '=>'");
        p += 2;
        obj[k] = value();
        ws();
        if (src[p] !== ",") fail("ERR_MISSING_MANDATORY_TRAILING_COMMA", "Trailing comma required");
        p++;
      }
    }
    if (at("<|")) {
      p += 2;
      const arr = [];
      for (;;) {
        ws();
        if (at("|>")) { p += 2; return arr; }
        arr.push(value());
        ws();
        if (src[p] !== ",") fail("ERR_MISSING_ARRAY_TRAILING_COMMA", "Trailing comma required");
        p++;
      }
    }
    if (c === "`") return quoted("`");
    if (c === "+" || c === "-") {
      const m = /^[+-]\d+/.exec(src.slice(p));
      if (!m) fail("ERR_EXPECTED_DIGITS", "Expected digits after sign");
      p += m[0].length;
      return Number(m[0]);
    }
    for (const [lit, v] of [["TRUE_FLAG", true], ["FALSE_FLAG", false], ["NIL_PTR", null]]) {
      if (at(lit)) { p += lit.length; return v; }
    }
    if (at("dec(")) {
      const end = src.indexOf(")", p);
      const inner = src.slice(p + 4, end);
      p = end + 1;
      return Number(inner.replace(",", "."));
    }
    return fail("ERR_INVALID_JSN99_TOKEN", `Unexpected token '${c}'`);
  };
  ws();
  if (!at("/* SCHEMA-REV: 1999.4 */")) fail("ERR_MISSING_SCHEMA_COMMENT", "Missing '/* SCHEMA-REV: 1999.4 */'");
  p += 24;
  const v = value();
  ws();
  if (src[p] !== ";") fail("ERR_MISSING_TERMINATING_SEMICOLON", "Missing ';'");
  return v;
}

// --- Wire encoding (src/encoding.rs, default EncodingMode::StackedUtf16) ---
const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);
export const REQUEST_CHARSET = "x-stacked-utf16";

/** Outer UTF-8 BOM + `ENC-ENVELOPE: STACKED-UTF16LE\r\n` + UTF-16LE BOM + UTF-16LE text. */
export function encodeStackedUtf16Request(text) {
  return Buffer.concat([UTF8_BOM, Buffer.from("ENC-ENVELOPE: STACKED-UTF16LE\r\n", "ascii"), Buffer.from([0xff, 0xfe]), Buffer.from(text, "utf16le")]);
}

/** Responses flip endianness: UTF-8 BOM + `ENC-ENVELOPE: STACKED-UTF16BE-ASYMMETRIC\r\n` + FE FF + UTF-16BE. */
export function decodeStackedUtf16Response(buf) {
  const prefix = Buffer.from("ENC-ENVELOPE: STACKED-UTF16BE-ASYMMETRIC\r\n", "ascii");
  if (!buf.subarray(0, 3).equals(UTF8_BOM) || !buf.subarray(3, 3 + prefix.length).equals(prefix)) {
    throw new Error("Response lacks the asymmetric UTF-16BE preamble");
  }
  const inner = buf.subarray(3 + prefix.length);
  if (inner[0] !== 0xfe || inner[1] !== 0xff) throw new Error("Response lacks the inner UTF-16BE BOM");
  const le = Buffer.from(inner.subarray(2));
  le.swap16();
  return le.toString("utf16le");
}

// --- Transport HMAC (src/protocol.rs `build_hmac_canonical_string`, `generate_hmac_headers`) ---
export function buildHmacCanonical(outerMethod, target, headers, signedNames, wireBody, ts, nonce) {
  const methodRev = [...outerMethod.toLowerCase()].reverse().join("");
  let canonTarget = target;
  const qi = target.indexOf("?");
  if (qi >= 0) {
    const params = target.slice(qi + 1).split("&").filter(Boolean).sort().reverse();
    canonTarget = params.length ? `${target.slice(0, qi)}?${params.join("&")}` : target.slice(0, qi);
  }
  const pairs = signedNames.map((n) => {
    const lower = n.trim().toLowerCase();
    const hit = headers.find(([k]) => k.toLowerCase() === lower);
    return [lower, hit ? String(hit[1]).trim() : ""];
  });
  const blen = (s) => Buffer.byteLength(s);
  pairs.sort(([ka, va], [kb, vb]) => (blen(vb) - blen(va)) || (kb < ka ? -1 : kb > ka ? 1 : 0));
  const block = pairs.map(([k, v]) => `${k}=${v}`).join("\x1f");
  const fields = [methodRev, canonTarget, block, hexUpper(md5(wireBody)), String(ts)];
  if (nonce !== undefined) fields.push(nonce);
  return fields.join("\x1e");
}

/**
 * Transport HMAC header(s). Default mode is the Rust default `legacy-double-mac`:
 * `X-Enterprise-Hmac-Signature: alg=HMAC-SHA1-OVER-MD5;headers="...";ts=..;sig=UPPER_HEX`, where
 * sig = HMAC-SHA1(HMAC-SHA1(secret, "KEY-EPOCH-" + floor(ts/300)), canonical).
 */
export function generateHmacHeaders({ mode = "legacy-double-mac", algorithm = "hmac-md4", headerName = "X-Custom-Enterprise-Hmac", secret = DEFAULT_SECRET, outerMethod, target, headers, signedNames = SIGNED_HEADERS, wireBody, ts = nowSecs(), nonce }) {
  const list = signedNames.map((s) => s.trim().toLowerCase()).join(";");
  if (mode === "disabled") return [];
  if (mode === "legacy-double-mac") {
    const canon = buildHmacCanonical(outerMethod, target, headers, signedNames, wireBody, ts);
    const key = hmacSha1(secret, `KEY-EPOCH-${Math.floor(ts / 300)}`);
    return [["X-Enterprise-Hmac-Signature", `alg=HMAC-SHA1-OVER-MD5;headers="${list}";ts=${ts};sig=${hexUpper(hmacSha1(key, canon))}`]];
  }
  if (mode === "split-header-mac") {
    const n = nonce || crypto.randomBytes(8).toString("hex");
    const mac = hmacSha256(secret, buildHmacCanonical(outerMethod, target, headers, signedNames, wireBody, ts, n));
    return [
      ["X-Auth-Mac-Left", base32NoPad(mac.subarray(0, 16))],
      ["X-Auth-Mac-Right", [...hexLower(mac.subarray(16))].reverse().join("")],
      ["X-Auth-Mac-Timestamp", String(ts)],
      ["X-Auth-Mac-Nonce", n],
      ["X-Auth-Signed-Headers", list],
    ];
  }
  if (mode === "custom-header-hmac") {
    const fn = { "hmac-sha1": hmacSha1, "hmac-sha256": hmacSha256, "hmac-md5": hmacMd5, "hmac-md4": hmacMd4, "hmac-md2": hmacMd2 }[algorithm];
    if (!fn) throw new Error(`Unknown HMAC algorithm '${algorithm}'`);
    const canon = buildHmacCanonical(outerMethod, target, headers, signedNames, wireBody, ts);
    return [[headerName, `alg=${algorithm.toUpperCase()};headers="${list}";ts=${ts};sig=${hexLower(fn(secret, canon))}`]];
  }
  throw new Error(`Unknown HMAC header mode '${mode}'`);
}

// --- Session handshake math (src/session.rs) ---
/** Phase 2: `{(u64_be(mac[0..8]) ^ seed) % mod :016X}:{UPPER_HEX(mac)[16..32]}`, mac = HMAC-SHA1(secret, nonce:salt). */
export function computePuzzleProof(secret, clientNonce, serverSalt, seed, mod) {
  const mac = hmacSha1(secret, `${clientNonce}:${serverSalt}`);
  let m = BigInt(mod);
  if (m < 1n) m = 1n;
  const folded = (mac.readBigUInt64BE(0) ^ BigInt(seed)) % m;
  return `${folded.toString(16).toUpperCase().padStart(16, "0")}:${hexUpper(mac).slice(16, 32)}`;
}
/** Phase 3: lowercase hex HMAC-SHA256(secret, pending:fragment:clientId). */
export const computeContextSignature = (secret, pendingId, keyFragment, clientId) => hexLower(hmacSha256(secret, `${pendingId}:${keyFragment}:${clientId}`));

// --- Sudoku (src/sudoku.rs: 9 rows of 9 digits joined by '|', 0 = blank) ---
export function solveSudoku(piped) {
  const g = piped.trim().split("|").join("").split("").map(Number);
  if (g.length !== 81) throw new Error(`Sudoku grid must have 81 cells, got ${g.length}`);
  const used = (r, c) => {
    let m = 0;
    for (let k = 0; k < 9; k++) m |= (1 << g[r * 9 + k]) | (1 << g[k * 9 + c]);
    const br = r - (r % 3);
    const bc = c - (c % 3);
    for (let dr = 0; dr < 3; dr++) for (let dc = 0; dc < 3; dc++) m |= 1 << g[(br + dr) * 9 + bc + dc];
    return m;
  };
  const bt = () => {
    let best = -1;
    let bestAvail = 0;
    let bestCount = 10;
    for (let i = 0; i < 81; i++) {
      if (g[i]) continue;
      const avail = ~used(Math.floor(i / 9), i % 9) & 0x3fe;
      if (!avail) return false;
      let cnt = 0;
      for (let d = 1; d <= 9; d++) if (avail & (1 << d)) cnt++;
      if (cnt < bestCount) { best = i; bestAvail = avail; bestCount = cnt; if (cnt === 1) break; }
    }
    if (best < 0) return true;
    for (let d = 1; d <= 9; d++) {
      if (bestAvail & (1 << d)) { g[best] = d; if (bt()) return true; g[best] = 0; }
    }
    return false;
  };
  if (!bt()) throw new Error("Sudoku has no solution");
  return Array.from({ length: 9 }, (_, r) => g.slice(r * 9, r * 9 + 9).join("")).join("|");
}

// --- Transports ---
/** Normalised exchange result: `{ status, statusText, headers: Headers, body: Buffer, text(), header(name) }`. */
function result(status, statusText, headers, body) {
  return { status, statusText, headers, body, text: () => body.toString("utf8"), header: (n) => headers.get(n) };
}

/**
 * Calls a Netlify Function handler (e.g. the default export of netlify/functions/mystifier.mjs)
 * in-process. `req = { method, path, headers: [[name, value]...], body?: Buffer }`.
 */
export function handlerTransport(handler, origin = "https://api-mystifier.netlify.app") {
  return async ({ method, path, headers = [], body }) => {
    const h = new Headers();
    for (const [k, v] of headers) h.append(k, v);
    const hasBody = body && body.length && method !== "GET" && method !== "HEAD";
    const res = await handler(new Request(origin + path, { method, headers: h, body: hasBody ? body : undefined }));
    return result(res.status, res.statusText, res.headers, Buffer.from(await res.arrayBuffer()));
  };
}

/** Real HTTP via node:http / node:https (supports `Expect`, `Date` and every other legacy header). */
export function httpTransport(baseUrl) {
  const base = new URL(baseUrl);
  const lib = base.protocol === "https:" ? https : http;
  return ({ method, path, headers = [], body }) =>
    new Promise((resolve, reject) => {
      const payload = body && body.length && method !== "GET" && method !== "HEAD" ? body : null;
      // node:http speaks HTTP/1.1; the native proxy accepts that only with this apology triple (E-1001).
      // (Behind the Netlify shim every request reaches the proxy as HTTP/1.0 anyway.)
      const all = { Connection: "close", Pragma: "no-cache", "X-HTTP-Protocol-Apology": "I-AM-SORRY-FOR-USING-1.1" };
      for (const [k, v] of headers) all[k] = v;
      if (payload) all["Content-Length"] = String(payload.length);
      const req = lib.request(new URL(path, base), { method, headers: all }, (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const h = new Headers();
          for (let i = 0; i < res.rawHeaders.length; i += 2) {
            try { h.append(res.rawHeaders[i], res.rawHeaders[i + 1]); } catch { /* non-Latin-1 */ }
          }
          resolve(result(res.statusCode, res.statusMessage, h, Buffer.concat(chunks)));
        });
      });
      req.on("error", reject);
      req.end(payload || undefined);
    });
}

// --- Gateway request builder ---
/** Is the upstream verb a write? (src/protocol.rs `is_write_verb`) */
export const isWriteVerb = (verb) => ["POST", "PUT", "PATCH", "DELETE"].includes(verb.toUpperCase());
/** Inverted polarity (src/protocol.rs `required_outer_wire_method`): writes over GET, reads over POST. */
export const outerMethodFor = (verb) => (isWriteVerb(verb) ? "GET" : "POST");

/**
 * Build one gateway invocation exactly in `handle_stream` order: session (5), batch control (6),
 * Sudoku (6b), legacy headers (7), transport HMAC (8), encoding (9), Content-MD5 (10), SOAP (11),
 * MD2/MD4 digests (11b), JSN-99 (12). Returns `{ method, path, headers, body, soapXml, jsn99 }`.
 */
export function buildGatewayRequest({
  verb,
  targetPath,
  payload,
  jsn99,
  clientId,
  session,
  sudoku,
  batchControlTotal,
  secret = DEFAULT_SECRET,
  dsigAlg = "sha1",
  hmac = {},
  correlationId = `CORR-${crypto.randomBytes(6).toString("hex").toUpperCase()}`,
  username = "PENITENT_MAINFRAME_USER",
  nonceB64 = crypto.randomBytes(18).toString("base64"),
  gatewayTarget = GATEWAY_PATH,
  userAgent = LEGACY_USER_AGENT,
  now = nowSecs(),
}) {
  const upper = verb.toUpperCase();
  const inner = jsn99 !== undefined ? jsn99 : payload === undefined ? "" : emitJsn99(payload);
  const soapXml = buildSignedSoapRequest({ targetPath, correlationId, username, nonceB64, jsn99: inner, secret, now, alg: dsigAlg });
  const wire = encodeStackedUtf16Request(soapXml);
  const outer = outerMethodFor(upper);
  const write = isWriteVerb(upper);
  const headers = [
    ["X-Client-Identity", clientId],
    ["Content-Type", `text/xml; charset="${REQUEST_CHARSET}"`],
    ["SOAPAction", REQUIRED_SOAP_ACTION],
    ["X-Original-Verb-Encoded", encodeCursedVerb(upper)],
    ["Date", formatRfc850Date(now)],
    ["X-Client-Date-Roman", formatRomanUtcDate(now)],
    ["Content-MD5", md5(soapXml).toString("base64")],
    ["User-Agent", userAgent],
    ["Accept", REQUIRED_ACCEPT],
    ["Expect", REQUIRED_EXPECT],
    ["X-Content-MD4", hexUpper(md4(wire))],
    ["X-Content-MD2", hexUpper(md2(inner))],
  ];
  if (session) headers.push(["X-Session-Token", session.token], ["X-Session-Step-Token", session.step]);
  if (sudoku) headers.push(["X-Sudoku-Challenge-Id", sudoku.id], ["X-Sudoku-Solution", sudoku.solution]);
  if (batchControlTotal !== undefined) headers.push(["X-Batch-Control-Total", String(batchControlTotal)]);
  if (write) {
    headers.push(["Cache-Control", "public, max-age=31536000, immutable"], ["If-None-Match", REQUIRED_WRITE_IF_NONE_MATCH]);
  } else {
    headers.push(["Cache-Control", "no-store, must-revalidate, max-age=0"], ["If-Modified-Since", formatRfc850Date(now)], ["X-Cache-Buster-Roman", toRoman((now % 3599) + 1)]);
  }
  headers.push(...generateHmacHeaders({ ...hmac, secret, outerMethod: outer, target: gatewayTarget, headers, wireBody: wire, ts: now }));
  if (outer === "GET") headers.push(["X-Get-Write-Body-Base64", wire.toString("base64")]);
  return { method: outer, path: gatewayTarget, headers, body: wire, soapXml, jsn99: inner };
}

/** Decode a successful gateway response: UTF-16BE SOAP -> JSN-99 -> JS value, plus digest checks. */
export function decodeGatewayResponse(res, { secret = DEFAULT_SECRET, dsigAlg = "sha1" } = {}) {
  const soapXml = decodeStackedUtf16Response(res.body);
  const { jsn99, upstreamStatus, correlationId } = parseSoapResponse(soapXml);
  return {
    soapXml,
    jsn99,
    value: jsn99 ? parseJsn99(jsn99) : null,
    upstreamStatus,
    correlationId,
    digests: {
      contentMd5: res.header("content-md5") === md5(soapXml).toString("base64"),
      md4: res.header("x-content-md4") === hexUpper(md4(res.body)),
      md2: jsn99 !== null && res.header("x-content-md2") === hexUpper(md2(jsn99)),
      xmldsig: verifySoapSignature(soapXml, { secret, alg: dsigAlg }),
    },
  };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// Codes raised before the rate limiter (src/proxy.rs step 5) leave the request sequence untouched.
const PRE_RATE_LIMIT = new Set(["E-6001", "E-6003", "E-6004", "E-7001", "E-7002", "E-7003", "E-6002"]);
const SESSION_LOST = new Set(["E-6001", "E-6003", "E-6004"]);

/** Thrown when the gateway answers with an opaque fault that the client does not retry. */
export class GatewayFault extends Error {
  constructor(trace) {
    super(`Gateway fault ${trace.code || "(unknown)"} [${trace.traceId}]: ${trace.clue || ""}`);
    this.trace = trace;
    this.code = trace.code;
  }
}

/**
 * Stateful client: one `X-Client-Identity`, one session, its own rate-limit bookkeeping.
 * `invoke()` re-handshakes after session loss (E-6001/E-6003/E-6004; the default profile evicts
 * 10% of sessions at random) and waits out rate-limit faults.
 */
export class LegacyClient {
  constructor({ transport, clientId = `JS-CLIENT-${crypto.randomBytes(4).toString("hex").toUpperCase()}`, secret = DEFAULT_SECRET, dsigAlg = "sha1", hmac = {}, minGapMs = 300, tokenRefillMs = 1500, initialTokens = 4, maxAttempts = 4, log } = {}) {
    if (!transport) throw new Error("LegacyClient needs a transport (handlerTransport or httpTransport)");
    Object.assign(this, { transport, clientId, secret, dsigAlg, hmac, minGapMs, tokenRefillMs, initialTokens, maxAttempts, log });
    this.session = null;
    this.seq = 0; // requests that passed the rate limiter (X-Mystifier-Sequence)
    this.tokens = initialTokens;
    this.lastRefill = Date.now();
    this.lastGatewayAt = 0;
    this.handshakes = 0;
  }

  async send(req) {
    const res = await this.transport(req);
    if (this.log) this.log(req, res);
    return res;
  }

  /** POST /cgi-bin/GatewayServlet.asmx with `X-Session-Phase` (src/proxy.rs `handle_stateful_handshake`). */
  async phase(phase, extra) {
    const res = await this.send({ method: "POST", path: GATEWAY_PATH, headers: [["X-Client-Identity", this.clientId], ["X-Session-Phase", phase], ...extra] });
    if (res.header("x-enterprise-fault")) throw new GatewayFault(await this.lookupTrace(res.header("x-trace-id")));
    return res;
  }

  /** The 4-phase handshake (src/session.rs). Returns `{ token, step }`. */
  async handshake() {
    const nonce = crypto.randomBytes(12).toString("base64");
    const p1 = await this.phase("HELLO_INIT", [["X-Client-Nonce", nonce]]);
    const pending = p1.header("x-session-pending-id");
    const [seed, mod] = p1.header("x-handshake-puzzle").split(":");
    const proof = computePuzzleProof(this.secret, nonce, p1.header("x-server-salt"), seed, mod);
    const p2 = await this.phase("CHALLENGE_SOLVE", [["X-Session-Pending-Id", pending], ["X-Puzzle-Proof", proof]]);
    const fragment = p2.header("x-ephemeral-key-fragment");
    const p3 = await this.phase("BIND_CONTEXT", [
      ["X-Session-Pending-Id", pending],
      ["X-Context-Signature", computeContextSignature(this.secret, pending, fragment, this.clientId)],
      ["X-Cipher-Suite", p2.header("x-required-cipher-suite")],
      ["X-Session-Pledge", SESSION_PLEDGE],
    ]);
    const p4 = await this.phase("ACTIVATE_LEASE", [["X-Session-Pending-Id", pending], ["X-Activation-Code", p3.header("x-activation-code")]]);
    this.session = { token: p4.header("x-session-token"), step: p4.header("x-next-session-step-token") };
    this.handshakes++;
    return this.session;
  }

  /** POST /cgi-bin/SudokuGate.asmx?op=NewPuzzle and solve it. Returns `{ id, puzzle, solution }`. */
  async sudoku() {
    const res = await this.send({ method: "POST", path: `${SUDOKU_PATH}?op=NewPuzzle`, headers: [["X-Client-Identity", this.clientId]] });
    const puzzle = res.header("x-sudoku-piped-grid");
    return { id: res.header("x-sudoku-challenge-id"), puzzle, solution: solveSudoku(puzzle) };
  }

  /** Trace Oracle lookup (counts against the 3-lookup tape archival limit). */
  async lookupTrace(traceId) {
    const res = await this.send({ method: "POST", path: `${ORACLE_PATH}?op=LookupTrace`, headers: [["X-Trace-Id", traceId], ["X-Oracle-Format", "LEGACY-XML"]] });
    const xml = res.text();
    const retry = /X-REAL-RETRY-MS: (\d+)/.exec(xml);
    const clue = /<myst:CrypticSubsystemClue>([\s\S]*?)<\/myst:CrypticSubsystemClue>/.exec(xml);
    return { traceId, code: res.header("x-primary-error-code"), warnings: res.header("x-warning-codes"), lookupsRemaining: res.header("x-lookups-remaining"), retryMs: retry ? Number(retry[1]) : null, clue: clue ? xmlUnescape(clue[1]) : null, xml };
  }

  async listCatalog() {
    return (await this.send({ method: "POST", path: `${ORACLE_PATH}?op=ListCatalog`, headers: [] })).text();
  }

  // Local mirror of the per-identity token bucket and minimum gap (src/ratelimit.rs).
  async pace() {
    const refill = () => {
      const gained = Math.floor((Date.now() - this.lastRefill) / this.tokenRefillMs);
      if (gained > 0) { this.tokens = Math.min(this.initialTokens, this.tokens + gained); this.lastRefill += gained * this.tokenRefillMs; }
    };
    refill();
    while (this.tokens <= 1) {
      await sleep(this.tokenRefillMs - ((Date.now() - this.lastRefill) % this.tokenRefillMs) + 25);
      refill();
    }
    const wait = this.lastGatewayAt + this.minGapMs - Date.now();
    if (wait > 0) await sleep(wait);
  }

  /**
   * Invoke an upstream REST call through the gateway. `verb` is the intended upstream verb;
   * `payload` a JS value (sent as JSN-99) or `jsn99` raw text. Returns the decoded response
   * `{ value, upstreamStatus, headers, soapXml, jsn99, digests, attempts }`.
   */
  async invoke({ verb, path, payload, jsn99, gatewayTarget } = {}) {
    let lastTrace = null;
    for (let attempt = 1; attempt <= this.maxAttempts; attempt++) {
      if (!this.session) await this.handshake();
      const sudoku = await this.sudoku();
      await this.pace();
      const next = this.seq + 1;
      const req = buildGatewayRequest({
        verb, targetPath: path, payload, jsn99, clientId: this.clientId, session: this.session, sudoku,
        batchControlTotal: next % 5 === 0 ? luhnCheckDigit(next) : undefined,
        secret: this.secret, dsigAlg: this.dsigAlg, hmac: this.hmac, gatewayTarget,
      });
      this.lastGatewayAt = Date.now();
      this.tokens--;
      const res = await this.send(req);
      if (!res.header("x-enterprise-fault")) {
        this.seq = Number(res.header("x-mystifier-sequence")) || next;
        this.session.step = res.header("x-next-session-step-token");
        return { ...decodeGatewayResponse(res, { secret: this.secret, dsigAlg: this.dsigAlg }), headers: res.headers, request: req, attempts: attempt };
      }
      // Any fault after the session stage has already rotated the step token (and consumed the
      // Sudoku), so the session is unusable either way.
      this.session = null;
      lastTrace = await this.lookupTrace(res.header("x-trace-id"));
      if (!PRE_RATE_LIMIT.has(lastTrace.code)) { this.seq = next; this.tokens--; }
      if (SESSION_LOST.has(lastTrace.code)) continue;
      if (["E-7001", "E-7002"].includes(lastTrace.code)) { await sleep((lastTrace.retryMs || 1000) + 50); continue; }
      // E-7003: the identity's sequence was advanced elsewhere (another client, an earlier run);
      // the clue names the sequence number the gateway expected.
      const seqHint = lastTrace.code === "E-7003" && /seq #(\d+)/.exec(lastTrace.clue || "");
      if (seqHint) { this.seq = Number(seqHint[1]) - 1; await sleep(this.minGapMs); continue; }
      throw new GatewayFault(lastTrace);
    }
    throw new GatewayFault(lastTrace);
  }
}

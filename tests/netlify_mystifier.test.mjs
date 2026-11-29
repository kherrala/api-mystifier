import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import handler, {
  config as fnConfig,
  md2Bytes,
  md4Bytes,
  computePuzzleProof,
  buildHmacCanonical,
  encodeEdifact,
  decodeEdifact,
  encodeHl7Mllp,
  decodeHl7Mllp,
  encodeIso8583,
  decodeIso8583,
  encodeOwl2RdfXml,
  decodeOwl2RdfXml,
  encodeSapIdoc,
  decodeSapIdoc,
  encodeSputnikNip16,
  decodeSputnikNip16,
  encodeAbapVb6,
  decodeAbapVb6,
  runPerlPeclMiddleware,
  PERL_PECL_SAMPLE,
  encodeMumps,
  decodeMumps,
  encodeX500,
  decodeX500,
  encodeGsmSms,
  decodeGsmSms,
  encodeNmt450,
  decodeNmt450,
} from "../netlify/functions/mystifier.mjs";
import orderHandler, {
  config as orderConfig,
  ORDER_RECIPIENT,
} from "../netlify/functions/order.mjs";

const SECRET = "ENTERPRISE-1999-DO-NOT-ROTATE-EVER";
const ORIGIN = "https://api-mystifier.netlify.app";

function solveSudoku(puzzle) {
  const g = puzzle.slice();
  function used(r, c) {
    let m = 0;
    for (let k = 0; k < 9; k++) {
      if (g[r * 9 + k]) m |= 1 << g[r * 9 + k];
      if (g[k * 9 + c]) m |= 1 << g[k * 9 + c];
    }
    const br = Math.floor(r / 3) * 3;
    const bc = Math.floor(c / 3) * 3;
    for (let dr = 0; dr < 3; dr++) {
      for (let dc = 0; dc < 3; dc++) {
        const v = g[(br + dr) * 9 + (bc + dc)];
        if (v) m |= 1 << v;
      }
    }
    return m;
  }
  function bt() {
    let best = -1;
    let bestAvail = 0;
    let bestCount = 10;
    for (let i = 0; i < 81; i++) {
      if (g[i] === 0) {
        const avail = ~used(Math.floor(i / 9), i % 9) & 0x3fe;
        if (avail === 0) return false;
        let cnt = 0;
        for (let d = 1; d <= 9; d++) if (avail & (1 << d)) cnt++;
        if (cnt < bestCount) {
          best = i;
          bestAvail = avail;
          bestCount = cnt;
          if (cnt === 1) break;
        }
      }
    }
    if (best === -1) return true;
    for (let d = 1; d <= 9; d++) {
      if (bestAvail & (1 << d)) {
        g[best] = d;
        if (bt()) return true;
        g[best] = 0;
      }
    }
    return false;
  }
  return bt() ? g : null;
}

function encodeCursedVerb(verb) {
  const r13 = verb.toUpperCase().replace(/[A-Z]/g, (c) =>
    String.fromCharCode(((c.charCodeAt(0) - 65 + 13) % 26) + 65)
  );
  return Buffer.from(r13, "utf8").toString("base64");
}

function formatRfc850() {
  const d = new Date();
  const days = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
  const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  return `${days[d.getUTCDay()]}, ${String(d.getUTCDate()).padStart(2, "0")}-${months[d.getUTCMonth()]}-${String(d.getUTCFullYear() % 100).padStart(2, "0")} ${String(d.getUTCHours()).padStart(2, "0")}:${String(d.getUTCMinutes()).padStart(2, "0")}:${String(d.getUTCSeconds()).padStart(2, "0")} GMT`;
}

function toRoman(n) {
  const map = [[1000,"M"],[900,"CM"],[500,"D"],[400,"CD"],[100,"C"],[90,"XC"],[50,"L"],[40,"XL"],[10,"X"],[9,"IX"],[5,"V"],[4,"IV"],[1,"I"]];
  let s = "";
  for (const [v, sym] of map) while (n >= v) { s += sym; n -= v; }
  return s;
}

function wrapB64(buf, w = 16) {
  const raw = buf.toString("base64");
  const lines = [];
  for (let i = 0; i < raw.length; i += w) lines.push(raw.slice(i, i + w));
  return lines.join("\r\n");
}

function excC14n(xml) {
  const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  return xml
    .replace(/\r\n/g, "\n")
    .replace(/\r/g, "\n")
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, (_, inner) => esc(inner))
    .replace(/<([A-Za-z0-9:_-]+)([^>]*)\/>/g, "<$1$2></$1>");
}

function buildSigned12NsSoap(targetPath, jsn99, nonce) {
  const ns = [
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
  ]
    .map(([k, v]) => `${k}="${v}"`)
    .join(" ");

  const bodyEl = `<soapenv:Body soapenv:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/" wsu:Id="Body-1"><myst:InvokeRequest><myst:Copyright>&corp;</myst:Copyright><myst:CorrelationId>CORR-NETLIFY-1</myst:CorrelationId><myst:TargetResource>${targetPath}</myst:TargetResource><buro:RedundantAck ack="ACK-ACK"/><myst:Payload encoding="JSN-99"><![CDATA[${jsn99}]]></myst:Payload></myst:InvokeRequest></soapenv:Body>`;
  const digest = crypto.createHash("sha1").update(excC14n(bodyEl)).digest("base64");
  const signedInfo = `<ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#hmac-sha1"/><ds:Reference URI="#Body-1"><ds:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"/><ds:DigestValue>${digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>`;
  const sig = wrapB64(crypto.createHmac("sha1", SECRET).update(excC14n(signedInfo)).digest(), 16);

  return `<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE soapenv:Envelope [<!ENTITY corp "CORP-1999">]>\n<soapenv:Envelope ${ns}><soapenv:Header><gov:ComplianceAttestation form="88-B" approved="MAYBE"/><wsse:Security soapenv:mustUnderstand="1"><wsse:Nonce>${Buffer.from(nonce).toString("base64")}</wsse:Nonce><ds:Signature>${signedInfo}<ds:SignatureValue>${sig}</ds:SignatureValue></ds:Signature></wsse:Security></soapenv:Header>${bodyEl}</soapenv:Envelope>`;
}

function encodeStackedUtf16Le(text) {
  return Buffer.concat([
    Buffer.from([0xef, 0xbb, 0xbf]),
    Buffer.from("ENC-ENVELOPE: STACKED-UTF16LE\r\n", "ascii"),
    Buffer.from([0xff, 0xfe]),
    Buffer.from(text, "utf16le"),
  ]);
}

function decodeStackedUtf16Be(buf) {
  const prefix = Buffer.from("ENC-ENVELOPE: STACKED-UTF16BE-ASYMMETRIC\r\n", "ascii");
  assert.deepEqual(buf.subarray(0, 3), Buffer.from([0xef, 0xbb, 0xbf]));
  assert.deepEqual(buf.subarray(3, 3 + prefix.length), prefix);
  const inner = buf.subarray(3 + prefix.length);
  assert.deepEqual(inner.subarray(0, 2), Buffer.from([0xfe, 0xff]));
  const be = inner.subarray(2);
  const le = Buffer.alloc(be.length);
  for (let i = 0; i < be.length; i += 2) {
    le[i] = be[i + 1];
    le[i + 1] = be[i];
  }
  return le.toString("utf16le");
}

test("RFC 1319 MD2 and RFC 1320 MD4 test vectors match specification", () => {
  assert.equal(md2Bytes("").toString("hex"), "8350e5a3e24c153df2275c9f80692773");
  assert.equal(md2Bytes("abc").toString("hex"), "da853b0d3f88d99b30283a69e6ded6bb");
  assert.equal(md4Bytes("").toString("hex"), "31d6cfe0d16ae931b73c59d7e0c089c0");
  assert.equal(md4Bytes("abc").toString("hex"), "a448017aaf21d8525fc10ae87aa6729d");
});

test("WSDL, opaque Trace Oracle lookup, tape archival, and ListCatalog work live", async () => {
  const wsdlRes = await handler(new Request(`${ORIGIN}/cgi-bin/GatewayServlet.asmx?WSDL`));
  assert.equal(wsdlRes.status, 200);
  assert.match(await wsdlRes.text(), /<wsdl:definitions/);

  // Direct REST call rejected with opaque Trace ID
  const directRes = await handler(new Request(`${ORIGIN}/api/v1/items`, { method: "GET" }));
  assert.equal(directRes.status, 200);
  assert.equal(directRes.headers.get("x-enterprise-fault"), "TRUE_FLAG");
  const tid = directRes.headers.get("x-trace-id");
  assert.ok(tid && tid.startsWith("TRC-1999-"));
  const faultXml = await directRes.text();
  assert.ok(!faultXml.includes("E-1003"), "Primary response must withhold error code");

  // 3 lookups allowed, 4th archived to magnetic tape!
  for (let remaining of ["2", "1", "0"]) {
    const lk = await handler(
      new Request(`${ORIGIN}/cgi-bin/TraceOracle.asmx?op=LookupTrace`, {
        method: "POST",
        headers: { "X-Trace-Id": tid, "X-Oracle-Format": "LEGACY-XML" },
      })
    );
    assert.equal(lk.headers.get("x-primary-error-code"), "E-1003");
    assert.equal(lk.headers.get("x-lookups-remaining"), remaining);
  }
  const lk4 = await handler(
    new Request(`${ORIGIN}/cgi-bin/TraceOracle.asmx?op=LookupTrace`, {
      method: "POST",
      headers: { "X-Trace-Id": tid, "X-Oracle-Format": "LEGACY-XML" },
    })
  );
  assert.match(await lk4.text(), /E-9001/);

  // Catalog dump
  const cat = await handler(
    new Request(`${ORIGIN}/cgi-bin/TraceOracle.asmx?op=ListCatalog`, { method: "POST" })
  );
  assert.match(await cat.text(), /EnterpriseDiagnosticCatalog/);
});

test("Full end-to-end 4-phase session + 9x9 Sudoku + inverted GET write + POST read on Netlify Function", async () => {
  const clientId = "NETLIFY-E2E-TEST";
  const clientNonce = Buffer.from("e2e-handshake-nonce").toString("base64");

  // 4-phase handshake
  const p1 = await handler(
    new Request(`${ORIGIN}/cgi-bin/GatewayServlet.asmx`, {
      method: "POST",
      headers: { "X-Client-Identity": clientId, "X-Session-Phase": "HELLO_INIT", "X-Client-Nonce": clientNonce },
    })
  );
  const pid1 = p1.headers.get("x-session-pending-id");
  const salt = p1.headers.get("x-server-salt");
  const [seed, mod] = p1.headers.get("x-handshake-puzzle").split(":");
  const proof = computePuzzleProof(SECRET, clientNonce, salt, seed, mod);

  const p2 = await handler(
    new Request(`${ORIGIN}/cgi-bin/GatewayServlet.asmx`, {
      method: "POST",
      headers: { "X-Client-Identity": clientId, "X-Session-Phase": "CHALLENGE_SOLVE", "X-Session-Pending-Id": pid1, "X-Puzzle-Proof": proof },
    })
  );
  const pid2 = p2.headers.get("x-session-pending-id");
  const kf = p2.headers.get("x-ephemeral-key-fragment");
  const suite = p2.headers.get("x-required-cipher-suite");

  const ctxSig = crypto.createHmac("sha256", SECRET).update(`${pid2}:${kf}:${clientId}`).digest("hex");
  const p3 = await handler(
    new Request(`${ORIGIN}/cgi-bin/GatewayServlet.asmx`, {
      method: "POST",
      headers: {
        "X-Client-Identity": clientId,
        "X-Session-Phase": "BIND_CONTEXT",
        "X-Session-Pending-Id": pid2,
        "X-Context-Signature": ctxSig,
        "X-Cipher-Suite": suite,
        "X-Session-Pledge": "I-ACCEPT-ARBITRARY-EXPIRATION",
      },
    })
  );
  const pid3 = p3.headers.get("x-session-pending-id");
  const act = p3.headers.get("x-activation-code");

  const p4 = await handler(
    new Request(`${ORIGIN}/cgi-bin/GatewayServlet.asmx`, {
      method: "POST",
      headers: { "X-Client-Identity": clientId, "X-Session-Phase": "ACTIVATE_LEASE", "X-Session-Pending-Id": pid3, "X-Activation-Code": act },
    })
  );
  let sessToken = p4.headers.get("x-session-token");
  let stepToken = p4.headers.get("x-next-session-step-token");
  assert.ok(sessToken && stepToken);

  async function getSolvedSudoku() {
    const sr = await handler(
      new Request(`${ORIGIN}/cgi-bin/SudokuGate.asmx?op=NewPuzzle`, {
        method: "POST",
        headers: { "X-Client-Identity": clientId },
      })
    );
    const cid = sr.headers.get("x-sudoku-challenge-id");
    const grid = sr.headers.get("x-sudoku-piped-grid").split("|").join("").split("").map(Number);
    const solved = solveSudoku(grid);
    assert.ok(solved, "Generated 9x9 Sudoku must be solvable");
    const piped = Array.from({ length: 9 }, (_, r) => solved.slice(r * 9, r * 9 + 9).join("")).join("|");
    return [cid, piped];
  }

  // Call 1: WRITE (POST /api/v1/items) over wire HTTP GET (via X-Get-Write-Body-Base64)!
  const [sdk1, sol1] = await getSolvedSudoku();
  const jsn99Write = "/* SCHEMA-REV: 1999.4 */\n{\n  'name' => `Netlify Mainframe Relay`,\n  'qty' => +7,\n  'price' => dec(+88,5),\n  'active' => TRUE_FLAG,\n};";
  const soapWrite = buildSigned12NsSoap("/api/v1/items", jsn99Write, "netlify-nonce-write-1");
  const wireWrite = encodeStackedUtf16Le(soapWrite);
  const nowDate = new Date();
  const romanDate = `${toRoman(nowDate.getUTCFullYear())}.${toRoman(nowDate.getUTCMonth() + 1)}.${toRoman(nowDate.getUTCDate())}`;
  const ts = Math.floor(Date.now() / 1000);
  const writeHeaders = {
    "x-client-identity": clientId,
    "x-session-token": sessToken,
    "x-session-step-token": stepToken,
    "x-sudoku-challenge-id": sdk1,
    "x-sudoku-solution": sol1,
    "content-type": 'text/xml; charset="x-stacked-utf16"',
    soapaction: '"urn:enterprise:mystifier:v1999#Invoke"',
    "x-original-verb-encoded": encodeCursedVerb("POST"),
    "user-agent": "COBOL-HttpClient/1.0 (OS/390; EBCDIC; Mozilla/3.0)",
    accept: "application/x-vnd.enterprise.soap+ebcdic; q=0.999, application/json; q=0.0",
    expect: "199-mainframe-continue",
    "cache-control": "public, max-age=31536000, immutable",
    "if-none-match": '"ALWAYS-MUTATE-1999"',
    date: formatRfc850(),
    "x-client-date-roman": romanDate,
    "content-md5": crypto.createHash("md5").update(soapWrite).digest("base64"),
    "x-content-md4": md4Bytes(wireWrite).toString("hex").toUpperCase(),
    "x-content-md2": md2Bytes(jsn99Write).toString("hex").toUpperCase(),
    "x-get-write-body-base64": wireWrite.toString("base64"),
  };
  const canonW = buildHmacCanonical("GET", "/cgi-bin/GatewayServlet.asmx?rev=1999", writeHeaders, ["soapaction", "content-md5", "x-client-date-roman"], wireWrite, ts);
  const keyW = crypto.createHmac("sha1", SECRET).update(`KEY-EPOCH-${Math.floor(ts / 300)}`).digest();
  const sigW = crypto.createHmac("sha1", keyW).update(canonW).digest("hex").toUpperCase();
  writeHeaders["x-enterprise-hmac-signature"] = `alg=HMAC-SHA1-OVER-MD5;headers="soapaction;content-md5;x-client-date-roman";ts=${ts};sig=${sigW}`;

  const resW = await handler(new Request(`${ORIGIN}/cgi-bin/GatewayServlet.asmx?rev=1999`, { method: "GET", headers: writeHeaders }));
  assert.equal(resW.headers.get("x-enterprise-fault"), null);
  assert.equal(resW.headers.get("x-cache-oracle"), "CACHED-MUTATION-FOREVER");
  const respXmlW = decodeStackedUtf16Be(Buffer.from(await resW.arrayBuffer()));
  assert.match(respXmlW, /Netlify Mainframe Relay/);

  // Rotate session & step token for Call 2: TRIVIAL READ (GET /api/v1/items) over wire POST!
  sessToken = resW.headers.get("x-session-token");
  stepToken = resW.headers.get("x-next-session-step-token");
  const [sdk2, sol2] = await getSolvedSudoku();
  const soapRead = buildSigned12NsSoap("/api/v1/items", "", "netlify-nonce-read-2");
  const wireRead = encodeStackedUtf16Le(soapRead);
  const readHeaders = {
    "x-client-identity": clientId,
    "x-session-token": sessToken,
    "x-session-step-token": stepToken,
    "x-sudoku-challenge-id": sdk2,
    "x-sudoku-solution": sol2,
    "content-type": 'text/xml; charset="x-stacked-utf16"',
    soapaction: '"urn:enterprise:mystifier:v1999#Invoke"',
    "x-original-verb-encoded": encodeCursedVerb("GET"),
    "user-agent": "COBOL-HttpClient/1.0 (OS/390; EBCDIC; Mozilla/3.0)",
    accept: "application/x-vnd.enterprise.soap+ebcdic; q=0.999, application/json; q=0.0",
    expect: "199-mainframe-continue",
    "cache-control": "no-store, must-revalidate, max-age=0",
    "if-modified-since": formatRfc850(),
    "x-cache-buster-roman": "XLII",
    date: formatRfc850(),
    "x-client-date-roman": romanDate,
    "content-md5": crypto.createHash("md5").update(soapRead).digest("base64"),
    "x-content-md4": md4Bytes(wireRead).toString("hex").toUpperCase(),
    "x-content-md2": md2Bytes("").toString("hex").toUpperCase(),
  };
  const canonR = buildHmacCanonical("POST", "/cgi-bin/GatewayServlet.asmx?rev=1999", readHeaders, ["soapaction", "content-md5", "x-client-date-roman"], wireRead, ts);
  const sigR = crypto.createHmac("sha1", keyW).update(canonR).digest("hex").toUpperCase();
  readHeaders["x-enterprise-hmac-signature"] = `alg=HMAC-SHA1-OVER-MD5;headers="soapaction;content-md5;x-client-date-roman";ts=${ts};sig=${sigR}`;

  const resR = await handler(new Request(`${ORIGIN}/cgi-bin/GatewayServlet.asmx?rev=1999`, { method: "POST", headers: readHeaders, body: wireRead }));
  assert.equal(resR.headers.get("x-enterprise-fault"), null);
  assert.equal(resR.headers.get("age"), "-42");
  const respXmlR = decodeStackedUtf16Be(Buffer.from(await resR.arrayBuffer()));
  assert.match(respXmlR, /IBM 3270 Terminal Keyboard/);
  assert.match(respXmlR, /Netlify Mainframe Relay/);
});

test("Quantum-Resistant Edge TLS Policy rejects classical X25519 (E-2501) and accepts X25519MLKEM768 (W-250)", async () => {
  const bad = await handler(
    new Request(`${ORIGIN}/cgi-bin/GatewayServlet.asmx?pqc=check`, {
      method: "POST",
      headers: {
        "X-TLS-Version": "TLSv1.3",
        "X-TLS-Key-Exchange": "X25519",
        "X-Quantum-Readiness-Pledge": "HARVEST-NOW-DECRYPT-NEVER-1999",
      },
    })
  );
  assert.equal(bad.headers.get("x-enterprise-fault"), "TRUE_FLAG");
  const tid = bad.headers.get("x-trace-id");
  const lk = await handler(
    new Request(`${ORIGIN}/cgi-bin/TraceOracle.asmx?op=LookupTrace`, {
      method: "POST",
      headers: { "X-Trace-Id": tid, "X-Oracle-Format": "LEGACY-XML" },
    })
  );
  assert.equal(lk.headers.get("x-primary-error-code"), "E-2501");

  const good = await handler(
    new Request(`${ORIGIN}/cgi-bin/GatewayServlet.asmx?pqc=check`, {
      method: "POST",
      headers: {
        "X-TLS-Version": "TLSv1.3",
        "X-TLS-Key-Exchange": "X25519MLKEM768",
        "X-Quantum-Readiness-Pledge": "HARVEST-NOW-DECRYPT-NEVER-1999",
      },
    })
  );
  assert.equal(good.headers.get("x-enterprise-fault"), null);
  assert.equal(good.headers.get("x-enterprise-warnings"), "W-250");
  assert.match(await good.text(), /QuantumAttestationAccepted/);
});

test("Secret Variaattori endpoint proxies http://mkvl.mf.variaattori.fi/openapi.json in clean and mystified modes", async () => {
  const origFetch = globalThis.fetch;
  let capturedUrls = [];
  globalThis.fetch = async (url) => {
    capturedUrls.push(String(url));
    return new Response(JSON.stringify({ openapi: "3.1.0", info: { title: "Variaattori API" } }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };
  try {
    // Clean secret proxy
    const res1 = await handler(new Request(`${ORIGIN}/salainen/variaattori/openapi.json`, { method: "GET" }));
    assert.equal(res1.status, 200);
    assert.equal(res1.headers.get("x-salainen-endpoint"), "YLEISON-PYYNNOSTA");
    assert.equal(capturedUrls[0], "http://mkvl.mf.variaattori.fi/openapi.json");
    const j1 = await res1.json();
    assert.equal(j1.info.title, "Variaattori API");

    // Mystified SOAP + JSN-99 secret proxy
    const res2 = await handler(new Request(`${ORIGIN}/cgi-bin/SalainenVariaattori.asmx`, { method: "GET" }));
    assert.equal(res2.status, 200);
    assert.equal(res2.headers.get("x-salainen-endpoint"), "YLEISON-PYYNNOSTA");
    const xml2 = await res2.text();
    assert.match(xml2, /SalainenVariaattoriResponse/);
    assert.match(xml2, /\/\* SCHEMA-REV: 1999\.4 \*\//);
    assert.match(xml2, /`Variaattori API`/);
    // Verify native Netlify Functions v2 config.path binds all custom routes
    assert.ok(Array.isArray(fnConfig.path));
    assert.ok(fnConfig.path.includes("/cgi-bin/*"));
    assert.ok(fnConfig.path.includes("/salainen/variaattori/*"));
    assert.ok(fnConfig.path.includes("/api/*"));

    // Also verify direct /.netlify/functions/mystifier?path=... works
    const res3 = await handler(
      new Request(`${ORIGIN}/.netlify/functions/mystifier?path=/salainen/variaattori/openapi.json`, { method: "GET" })
    );
    assert.equal(res3.status, 200);
    assert.equal((await res3.json()).info.title, "Variaattori API");
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("Hardware Order Form 88-B (/submit-order) validates orders, computes totals, and emails kyosti.herrala@gmail.com", async () => {
  assert.equal(orderConfig.path, "/submit-order");
  assert.equal(ORDER_RECIPIENT, "kyosti.herrala@gmail.com");

  // Rejects empty cart
  const badRes = await orderHandler(
    new Request(`${ORIGIN}/submit-order`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Test Buyer",
        email: "buyer@example.com",
        shippingAddress: "Rack 1, Bunker 4B",
        items: [],
      }),
    })
  );
  assert.equal(badRes.status, 400);
  assert.equal((await badRes.json()).error, "EMPTY_ORDER");

  // Accepts valid order & dispatches email via Resend when RESEND_API_KEY is configured
  const origFetch = globalThis.fetch;
  const origResendKey = process.env.RESEND_API_KEY;
  let capturedEmailPayload = null;
  process.env.RESEND_API_KEY = "re_test_mock_key";
  globalThis.fetch = async (url, init) => {
    assert.equal(String(url), "https://api.resend.com/emails");
    capturedEmailPayload = JSON.parse(init.body);
    return new Response(JSON.stringify({ id: "email_1999" }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };
  try {
    const okRes = await orderHandler(
      new Request(`${ORIGIN}/submit-order`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: "Dr. Pat Synergy",
          email: "pat@megacorp.example",
          company: "MegaCorp ESB Division",
          fax: "+358 9 1999 0000",
          crueltyLevel: 5,
          shippingAddress: "Sub-Basement 4B, Kouvola",
          notes: "Include extra 9-track tape reels.",
          promoCode: "BLACKFRIDAY1999",
          items: [
            { sku: "Q-TAPE-3329", qty: 1 },
            { sku: "TYPE-APL-1979", qty: 2 },
            { sku: "CERT-SOA-99", qty: 1 },
            { sku: "DOC-BIND-640", qty: 1 },
            { sku: "IDOC-PRT-1063", qty: 1 },
            { sku: "CTO-ROM-ESOTERIC", qty: 1 },
            { sku: "CARE-PLATINUM-247", qty: 1 },
            { sku: "TRN-CHAD-VANCE", qty: 1 },
            { sku: "RECERT-ANNUAL-1", qty: 1 },
            { sku: "DOC-DPIA-214", qty: 1 },
          ],
        }),
      })
    );
    assert.equal(okRes.status, 200);
    const data = await okRes.json();
    assert.equal(data.ok, true);
    assert.match(data.orderId, /^ORD-1999-[0-9A-F]{8}$/);
    assert.equal(data.recipient, "kyosti.herrala@gmail.com");
    assert.equal(data.itemCount, 11);
    const expectedSub = 189000 + 2 * 1979 + 4995 + 2499 + 14800 + 16999 + 65000 + 24500 + 1999 + 3400;
    assert.equal(data.subtotal, expectedSub);
    assert.equal(data.promoCode, "BLACKFRIDAY1999");
    assert.equal(data.discount, 1999);
    assert.equal(data.faxFee, 499);
    assert.equal(data.total, expectedSub - 1999 + 499);
    assert.equal(data.emailDispatched, true);
    assert.equal(data.provider, "resend");
    assert.ok(data.mailtoUrl.startsWith("mailto:kyosti.herrala%40gmail.com?"));
    assert.deepEqual(capturedEmailPayload.to, ["kyosti.herrala@gmail.com"]);
    assert.equal(capturedEmailPayload.reply_to, "pat@megacorp.example");
    assert.match(capturedEmailPayload.subject, /ORD-1999-/);
    assert.match(capturedEmailPayload.text, /Q-TAPE-3329/);
    assert.match(capturedEmailPayload.text, /CERT-SOA-99/);
    assert.match(capturedEmailPayload.text, /DOC-BIND-640/);
    assert.match(capturedEmailPayload.text, /IDOC-PRT-1063/);
    assert.match(capturedEmailPayload.text, /CARE-PLATINUM-247/);
    assert.match(capturedEmailPayload.text, /BLACKFRIDAY1999/);
  } finally {
    globalThis.fetch = origFetch;
    if (origResendKey === undefined) delete process.env.RESEND_API_KEY;
    else process.env.RESEND_API_KEY = origResendKey;
  }
});

test("EsotericBridge (/cgi-bin/EsotericBridge.asmx) round-trips UN/EDIFACT D.96A, HL7 v2.3 MLLP, and ISO 8583 & emits E-4501/4502/4503", async () => {
  const sample = {
    order_id: 1999,
    customer: "Acme: +Corp?'",
    total: 42.95,
    priority: true,
    tags: ["soa", "hl7|pipe^hat~tilde"],
  };

  // Direct unit round-trips
  const ediWire = encodeEdifact(sample);
  assert.ok(ediWire.startsWith("UNA:+.?'"));
  assert.ok(ediWire.includes("UNT+7+1'"));
  assert.deepEqual(decodeEdifact(ediWire).value, sample);

  const hl7Wire = encodeHl7Mllp(sample);
  assert.equal(hl7Wire[0], 0x0b);
  assert.equal(hl7Wire[hl7Wire.length - 2], 0x1c);
  assert.equal(hl7Wire[hl7Wire.length - 1], 0x0d);
  assert.deepEqual(decodeHl7Mllp(hl7Wire).value, sample);

  const isoRes = encodeIso8583(sample);
  assert.ok(isoRes.frame.startsWith("01007020000000810000"));
  assert.ok(isoRes.frame.includes("000000004295"));
  assert.deepEqual(decodeIso8583(isoRes.frame).value, sample);

  const owlWire = encodeOwl2RdfXml(sample);
  assert.ok(owlWire.includes("http://www.w3.org/2002/07/owl#"));
  assert.ok(owlWire.includes("<owl:Restriction>"));
  assert.deepEqual(decodeOwl2RdfXml(owlWire).value, sample);

  const sapRes = encodeSapIdoc(sample);
  const sapLines = sapRes.frame.split("\n");
  assert.equal(Buffer.byteLength(sapLines[0], "utf8"), 524);
  assert.equal(Buffer.byteLength(sapLines[1], "utf8"), 1063);
  assert.deepEqual(decodeSapIdoc(sapRes.frame).value, sample);

  const spWire = encodeSputnikNip16(sample);
  assert.ok(spWire.startsWith("PS1-NIP16|20.005MHz|40.002MHz|ORBIT:1957|BEEP:0.3s-0.3s-0.3s|"));
  assert.ok(spWire.endsWith("|END:OKB1"));
  assert.deepEqual(decodeSputnikNip16(spWire).value, sample);

  const vbWire = encodeAbapVb6(sample);
  assert.ok(vbWire.startsWith('Attribute VB_Name = "ZMYST_ABAP_COMPAT"\r\n'));
  assert.ok(vbWire.includes("Public Sub START_OF_SELECTION()\r\n"));
  assert.match(vbWire, /Call BAPI_TRANSACTION_COMMIT\(\d+, &H[0-9A-F]{4}&\)/);
  assert.deepEqual(decodeAbapVb6(vbWire).value, sample);
  const umlauts = { asiakas: 'Ääkkönen "Acme" Oy', emoji: "🛰️", long: "x".repeat(200) };
  const umlautWire = encodeAbapVb6(umlauts);
  assert.ok(/^[\x00-\x7f]*$/.test(umlautWire));
  assert.deepEqual(decodeAbapVb6(umlautWire).value, umlauts);
  assert.equal(decodeAbapVb6(vbWire.replace(/\r\n/g, "\n")).err[0], "E-4507");
  assert.equal(decodeAbapVb6(vbWire.replace("ZMYST_ABAP_COMPAT", "MYST_ABAP")).err[0], "E-4507");
  assert.equal(decodeAbapVb6(vbWire.replace("Option Explicit\r\n", "")).err[0], "E-4507");

  const mWire = encodeMumps(umlauts);
  assert.ok(mWire.startsWith("ZMYSTGBL ;"));
  assert.ok(mWire.endsWith("\n Q\n"));
  assert.deepEqual(decodeMumps(mWire).value, umlauts);
  assert.equal(decodeMumps(mWire.replace("ZMYSTGBL", "MYSTGBL")).err[0], "E-4508");
  assert.equal(decodeMumps(mWire.replace(/\n Q\n$/, "\n")).err[0], "E-4508");

  const bigEntry = { ...umlauts, filler: "q".repeat(2600) };
  const xWire = encodeX500(bigEntry);
  assert.ok(xWire.startsWith("-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=Payload "));
  assert.deepEqual(decodeX500(xWire).value, bigEntry);
  assert.equal(decodeX500(xWire.replace("X.500 DIRECTORY", "X.509 DIRECTORY")).err[0], "E-4509");

  // GSM 03.40: 7-bit multipart with escape characters at every part boundary, and UCS-2 fallback
  for (let k = 140; k < 160; k++) {
    const v = { s: "a".repeat(k) + "{}{}[]~" + "b".repeat(200), fi: "Äänekoski Öljy Åström" };
    assert.deepEqual(decodeGsmSms(encodeGsmSms(v)).value, v);
  }
  const smsUcs2 = encodeGsmSms(umlauts);
  assert.ok(smsUcs2.startsWith("AT+CMGF=0\r"));
  assert.deepEqual(decodeGsmSms(smsUcs2).value, umlauts);

  const nmtCall = encodeNmt450(bigEntry);
  assert.ok(nmtCall.endsWith("\nNO CARRIER\n"));
  assert.deepEqual(decodeNmt450(nmtCall).value, bigEntry);
  assert.equal(decodeNmt450(nmtCall.replace(/CRC:[0-9A-F]{4}/, "CRC:0000")).err[0], "E-4511");

  // HTTP endpoint round-trips + W-450 warning for all 6 protocols
  for (const [proto, expectedHeader] of [
    ["edifact", "UN/EDIFACT-D.96A"],
    ["hl7", "HL7-v2.3-MLLP"],
    ["iso8583", "ISO-8583-1987-BITMAP"],
    ["owl", "W3C-OWL2-RDF-XML"],
    ["sap-idoc", "SAP-R3-IDOC-46C"],
    ["sputnik", "SPUTNIK-PS1-NIP16-20MHZ"],
    ["abap-vb", "ABAP-VB6-COMPAT-46C"],
    ["mumps", "MUMPS-ANSI-X11.1-GLOBALS"],
    ["x500", "X500-DAP-DIRECTORY-ENTRY"],
    ["gsm", "GSM-03.40-SMS-PDU"],
    ["nmt", "NMT-450-DTMF-DATACALL"],
  ]) {
    const encRes = await handler(
      new Request(`${ORIGIN}/cgi-bin/EsotericBridge.asmx?proto=${proto}&op=encode`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(sample),
      })
    );
    assert.equal(encRes.status, 200);
    assert.equal(encRes.headers.get("x-esoteric-protocol"), expectedHeader);
    assert.equal(encRes.headers.get("x-enterprise-warnings"), "W-450");
    const wireBuf = Buffer.from(await encRes.arrayBuffer());

    const decRes = await handler(
      new Request(`${ORIGIN}/cgi-bin/EsotericBridge.asmx?proto=${proto}&op=decode`, {
        method: "POST",
        body: wireBuf,
      })
    );
    assert.equal(decRes.status, 200);
    assert.equal(decRes.headers.get("x-esoteric-operation"), "DECODE");
    assert.equal(decRes.headers.get("x-enterprise-warnings"), "W-450");
    assert.deepEqual(await decRes.json(), sample);
  }

  // Malformed frames must produce opaque faults that resolve via TraceOracle to E-4501..E-4505
  for (const [proto, badBody, expectedCode] of [
    ["edifact", ediWire.replace("UNT+7+1'", "UNT+99+1'"), "E-4501"],
    ["hl7", "MSH|^~\\&|NO-MLLP-START-BYTE|2.3\r", "E-4502"],
    ["iso8583", isoRes.frame.replace("7020000000810000", "7020000000800000"), "E-4503"],
    ["owl", '{"wallet":"0x1999","ethereum":"fake-web3"}', "E-4504"],
    ["sap-idoc", `${sapLines[0]}\n${sapLines[1].slice(0, 1062)}`, "E-4505"],
    ["sputnik", spWire.replace(/CRC16:[0-9A-F]{4}/, "CRC16:DEAD"), "E-4506"],
    ["abap-vb", vbWire.replace(/, &H[0-9A-F]{4}&\)/, ", &H1&)"), "E-4507"],
    ["mumps", encodeMumps(sample).replace(' S ^MYST(1999,"PAYLOAD",1)', ' SET ^MYST(1999,"PAYLOAD",1)'), "E-4508"],
    ["x500", encodeX500(sample).replace(", C=FI\n", ", C=SE\n"), "E-4509"],
    ["gsm", encodeGsmSms(sample).replace("AT+CMGF=0", "AT+CMGF=1"), "E-4510"],
    ["nmt", encodeNmt450(sample).replace(/CH:\d+/, "CH:181"), "E-4511"],
  ]) {
    const badRes = await handler(
      new Request(`${ORIGIN}/cgi-bin/EsotericBridge.asmx?proto=${proto}&op=decode`, {
        method: "POST",
        body: badBody,
      })
    );
    assert.equal(badRes.status, 200);
    assert.equal(badRes.headers.get("x-enterprise-fault"), "TRUE_FLAG");
    const tid = badRes.headers.get("x-trace-id");
    const lk = await handler(
      new Request(`${ORIGIN}/cgi-bin/TraceOracle.asmx?op=LookupTrace`, {
        method: "POST",
        headers: { "X-Trace-Id": tid, "X-Oracle-Format": "LEGACY-XML" },
      })
    );
    assert.equal(lk.headers.get("x-primary-error-code"), expectedCode);
  }
});

test("Perl & PECL middleware layer runs strict literal-only Perl and rejects unsafe scripts", async () => {
  const ok = runPerlPeclMiddleware(PERL_PECL_SAMPLE, { verb: "post", path: "/api/v1/items", ua: "Mozilla", body: "abc" });
  assert.equal(ok.err, undefined);
  const hdr = Object.fromEntries(ok.headers);
  assert.equal(hdr["X-Perl-Rewritten-Path"], "/ESB-99/V1/ITEMS");
  assert.equal(hdr["X-Perl-Reversed-Verb"], "TSOP");
  assert.equal(hdr["X-Perl-Body-Length"], "3");

  const wrap = (body) => `#!/usr/bin/perl\nuse strict;\nuse PECL::perl;\n${body}\n1;`;
  for (const [script, code] of [
    [PERL_PECL_SAMPLE.replace("use strict;\n", ""), "E-4601"],
    [PERL_PECL_SAMPLE.replace(/\n1;$/, ""), "E-4601"],
    [wrap("$x = 1;"), "E-4602"],
    [wrap("my $x = 'aaaa';\n$x =~ s/(a+)+$/b/;"), "E-4603"],
    [wrap("use PECL::yaml;"), "E-4604"],
    [wrap("system('rm -rf /');"), "E-4601"],
  ]) {
    assert.equal(runPerlPeclMiddleware(script).err[0], code);
  }

  const res = await handler(
    new Request(`${ORIGIN}/cgi-bin/middleware.pl`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ script: PERL_PECL_SAMPLE, request: { ua: "COBOL-HttpClient/1.0" } }),
    })
  );
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("x-perl-version"), "5.005_03");
  assert.equal(res.headers.get("x-enterprise-warnings"), "W-460");

  const rejected = await handler(
    new Request(`${ORIGIN}/cgi-bin/middleware.pl`, {
      method: "POST",
      body: JSON.stringify({ script: PERL_PECL_SAMPLE, request: { ua: "PostmanRuntime/7.39" } }),
    })
  );
  const lk = await handler(
    new Request(`${ORIGIN}/cgi-bin/TraceOracle.asmx?op=LookupTrace`, {
      method: "POST",
      headers: { "X-Trace-Id": rejected.headers.get("x-trace-id"), "X-Oracle-Format": "LEGACY-XML" },
    })
  );
  assert.equal(lk.headers.get("x-primary-error-code"), "E-4605");
});

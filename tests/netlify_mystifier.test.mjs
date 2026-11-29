// End-to-end tests of the Netlify Function, which runs the Rust proxy compiled to WebAssembly
// (netlify/wasm/api_mystifier.wasm, built by `make wasm`). Everything goes through `handler` over
// HTTP; protocol details come from the reference client in tests/support/legacy_client.mjs.
// Salainen Variaattori tests live in tests/netlify_variaattori.test.mjs (they need a mock upstream
// in a child process); this file must never contact the Variaattori host.
import test from "node:test";
import assert from "node:assert/strict";
import handler, { config as fnConfig } from "../netlify/functions/mystifier.mjs";
import orderHandler, {
  config as orderConfig,
  ORDER_RECIPIENT,
} from "../netlify/functions/order.mjs";

import {
  LegacyClient,
  GatewayFault,
  handlerTransport,
  buildGatewayRequest,
  md2,
  md4,
  hmacMd4,
  hexLower,
  hexUpper,
} from "./support/legacy_client.mjs";

const ORIGIN = "https://api-mystifier.netlify.app";
const send = handlerTransport(handler, ORIGIN);

async function oracle(traceId) {
  const res = await handler(
    new Request(`${ORIGIN}/cgi-bin/TraceOracle.asmx?op=LookupTrace`, {
      method: "POST",
      headers: { "X-Trace-Id": traceId, "X-Oracle-Format": "LEGACY-XML" },
    })
  );
  return res.headers.get("x-primary-error-code");
}

const bridge = (query, body, headers = {}) =>
  handler(new Request(`${ORIGIN}/cgi-bin/EsotericBridge.asmx?${query}`, { method: "POST", headers, body }));

test("Reference client MD2 (RFC 1319) and MD4 (RFC 1320) digests match the RFC vectors and the gateway", async () => {
  const rfc1319 = [
    ["", "8350e5a3e24c153df2275c9f80692773"],
    ["a", "32ec01ec4a6dac72c0ab96fb34c0b5d1"],
    ["abc", "da853b0d3f88d99b30283a69e6ded6bb"],
    ["message digest", "ab4f496bfb2a530b219ff33031fe06b0"],
    ["abcdefghijklmnopqrstuvwxyz", "4e8ddff3650292ab5a4108c3aa47940b"],
    ["ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "da33def2a42df13975352846c30338cd"],
    ["1234567890".repeat(8), "d5976f79d83d3a0dc9806c3c66f3efd8"],
  ];
  const rfc1320 = [
    ["", "31d6cfe0d16ae931b73c59d7e0c089c0"],
    ["a", "bde52cb31de33e46245e05fbdbd6fb24"],
    ["abc", "a448017aaf21d8525fc10ae87aa6729d"],
    ["message digest", "d9130a8164549fe818874806e1c7014b"],
    ["abcdefghijklmnopqrstuvwxyz", "d79e1c308aa5bbcdeea8ed63df412da9"],
    ["ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "043f8582f241db351ce627e153e7f0e4"],
    ["1234567890".repeat(8), "e33b4ddc9c38f2199c3e7b164fcc0536"],
  ];
  for (const [input, hex] of rfc1319) assert.equal(hexLower(md2(input)), hex, `MD2("${input}")`);
  for (const [input, hex] of rfc1320) assert.equal(hexLower(md4(input)), hex, `MD4("${input}")`);
  // RFC 2104-style HMAC over MD4 (64-byte block), as src/crypto.rs `hmac_md4` computes it.
  assert.equal(hexLower(hmacMd4("key", "The quick brown fox jumps over the lazy dog")).length, 32);

  // The gateway's own X-Content-MD4 over a bridge response agrees with the client's MD4.
  const res = await bridge("proto=edifact&op=encode", JSON.stringify({ order_id: 1999 }));
  const wire = Buffer.from(await res.arrayBuffer());
  assert.equal(res.headers.get("x-content-md4"), hexUpper(md4(wire)));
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

test("Full end-to-end 4-phase session + 9x9 Sudoku + inverted GET write + POST read through the Rust gateway", async () => {
  const exchanges = [];
  const client = new LegacyClient({ transport: send, clientId: "NETLIFY-E2E-TEST", log: (req, res) => exchanges.push({ req, res }) });

  const session = await client.handshake();
  assert.match(session.token, /^SESS-1999-[0-9A-F]{18}$/);
  assert.match(session.step, /^STEP-[0-9A-F]{16}$/);
  assert.deepEqual(
    exchanges.map(({ req }) => req.headers.find(([k]) => k === "X-Session-Phase")[1]),
    ["HELLO_INIT", "CHALLENGE_SOLVE", "BIND_CONTEXT", "ACTIVATE_LEASE"]
  );

  // WRITE: upstream POST /api/v1/items travels as outer HTTP GET, body in X-Get-Write-Body-Base64.
  const name = `Netlify Mainframe Relay ${Date.now()}`;
  const w = await client.invoke({ verb: "POST", path: "/api/v1/items", payload: { name, qty: 7, price: 88.5, active: true } });
  assert.equal(w.request.method, "GET");
  assert.ok(w.request.headers.some(([k, v]) => k === "X-Get-Write-Body-Base64" && Buffer.from(v, "base64").equals(w.request.body)));
  assert.equal(w.headers.get("x-http-method-reality-check"), "INVERTED");
  assert.equal(w.headers.get("x-cache-oracle"), "CACHED-MUTATION-FOREVER");
  assert.match(w.headers.get("x-enterprise-warnings"), /W-409/);
  assert.match(w.headers.get("x-enterprise-warnings"), /W-650/);
  assert.equal(w.upstreamStatus, 201);
  assert.equal(w.headers.get("x-upstream-status-obfuscated"), "0xC9");
  assert.deepEqual(w.digests, { contentMd5: true, md4: true, md2: true, xmldsig: true });
  assert.equal(w.value.created, true);
  assert.equal(w.value.item.name, name);
  assert.equal(w.value.item.price, 88.5);
  const id = w.value.item.id;
  assert.ok(Number.isInteger(id) && id >= 3);

  // READ: upstream GET /api/v1/items travels as outer HTTP POST and sees the new item.
  const r = await client.invoke({ verb: "GET", path: "/api/v1/items" });
  assert.equal(r.request.method, "POST");
  assert.equal(r.headers.get("age"), "-42");
  assert.equal(r.headers.get("x-cache-oracle"), "PROBABLY-STALE");
  assert.equal(r.upstreamStatus, 200);
  assert.deepEqual(r.digests, { contentMd5: true, md4: true, md2: true, xmldsig: true });
  assert.ok(r.value.items.some((it) => it.name === "IBM 3270 Terminal Keyboard"));
  assert.deepEqual(r.value.items.find((it) => it.id === id), { id, name, qty: 7, price: 88.5, active: true });

  // UPDATE (PUT over GET) and read the item back once more.
  const u = await client.invoke({ verb: "PUT", path: `/api/v1/items/${id}`, payload: { qty: 1999 } });
  assert.equal(u.request.method, "GET");
  assert.equal(u.value.qty, 1999);
  const again = await client.invoke({ verb: "GET", path: "/api/v1/items" });
  assert.equal(again.value.items.find((it) => it.id === id).qty, 1999);
});

test("The gateway refuses non-compliant requests (polarity, modern User-Agent, RFC 8259 JSON)", async () => {
  const cases = [
    ["NETLIFY-POLARITY", "E-1002", (req) => ({ ...req, method: "POST", headers: req.headers.filter(([k]) => k !== "X-Get-Write-Body-Base64") })],
    ["NETLIFY-MODERN-UA", "E-1012", (req) => ({ ...req, headers: req.headers.map(([k, v]) => [k, k === "User-Agent" ? "curl/8.5.0" : v]) })],
    ["NETLIFY-RFC8259", "E-4001", null],
  ];
  for (const [clientId, code, mutate] of cases) {
    const client = new LegacyClient({ transport: send, clientId });
    const session = await client.handshake();
    const sudoku = await client.sudoku();
    const base = buildGatewayRequest({
      verb: "POST",
      targetPath: "/api/v1/items",
      ...(mutate ? { payload: { name: "Non-compliant" } } : { jsn99: '{"name":"Clean JSON"}' }),
      clientId,
      session,
      sudoku,
    });
    const res = await send(mutate ? mutate(base) : base);
    assert.equal(res.header("x-enterprise-fault"), "TRUE_FLAG", clientId);
    assert.ok(!res.text().includes(code), "the primary channel withholds the error code");
    assert.equal(await oracle(res.header("x-trace-id")), code, clientId);
  }

  // Without a session the client never gets past step 5 (E-6001); the invoke() retry handles it.
  const lazy = new LegacyClient({ transport: send, clientId: "NETLIFY-NO-SESSION" });
  const sudoku = await lazy.sudoku();
  const res = await send(buildGatewayRequest({ verb: "GET", targetPath: "/api/v1/health", clientId: lazy.clientId, sudoku }));
  assert.equal(await oracle(res.header("x-trace-id")), "E-6001");
  await assert.rejects(
    new LegacyClient({ transport: send, clientId: "NETLIFY-DIRECT", maxAttempts: 1 }).invoke({ verb: "GET", path: "relative/path" }),
    (e) => e instanceof GatewayFault && e.code === "E-5005"
  );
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

test("Netlify Functions v2 config.path binds every gateway route", () => {
  assert.ok(Array.isArray(fnConfig.path));
  for (const route of ["/cgi-bin/*", "/salainen/variaattori", "/salainen/variaattori/*", "/api/*"]) {
    assert.ok(fnConfig.path.includes(route), route);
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

async function encodeOverHttp(query, value) {
  const res = await bridge(`${query}&op=encode`, JSON.stringify(value), { "Content-Type": "application/json" });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("x-enterprise-fault"), null, `${query} encode faulted`);
  assert.equal(res.headers.get("x-esoteric-operation"), "ENCODE");
  const wire = Buffer.from(await res.arrayBuffer());
  assert.equal(res.headers.get("x-content-md4"), hexUpper(md4(wire)), `${query} X-Content-MD4`);
  return { res, wire, text: wire.toString("latin1") };
}

async function decodeOverHttp(query, body) {
  const res = await bridge(`${query}&op=decode`, body);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("x-enterprise-fault"), null, `${query} decode faulted`);
  assert.equal(res.headers.get("x-esoteric-operation"), "DECODE");
  return res;
}

async function expectFault(query, body, code) {
  const res = await bridge(query, body);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("x-enterprise-fault"), "TRUE_FLAG", query);
  assert.equal(await oracle(res.headers.get("x-trace-id")), code, query);
}

test("EsotericBridge (/cgi-bin/EsotericBridge.asmx) round-trips all 11 JSON protocols over HTTP and emits E-4501..E-4511", async () => {
  const sample = {
    order_id: 1999,
    customer: "Acme: +Corp?'",
    total: 42.95,
    priority: true,
    tags: ["soa", "hl7|pipe^hat~tilde"],
  };
  const umlauts = { asiakas: 'Ääkkönen "Acme" Oy', emoji: "🛰️", long: "x".repeat(200) };
  const bigEntry = { ...umlauts, filler: "q".repeat(2600) };

  const wires = {};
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
    const { res, wire } = await encodeOverHttp(`proto=${proto}`, sample);
    assert.equal(res.headers.get("x-esoteric-protocol"), expectedHeader);
    assert.equal(res.headers.get("x-enterprise-warnings"), "W-450");
    wires[proto] = wire;

    const dec = await decodeOverHttp(`proto=${proto}`, wire);
    assert.equal(dec.headers.get("x-esoteric-protocol"), expectedHeader);
    assert.equal(dec.headers.get("x-enterprise-warnings"), "W-450");
    assert.deepEqual(await dec.json(), sample, proto);
  }

  // Frame shapes visible on the wire.
  const t = (p) => wires[p].toString("latin1");
  assert.ok(t("edifact").startsWith("UNA:+.?'"));
  assert.equal(wires.hl7[0], 0x0b);
  assert.deepEqual([...wires.hl7.subarray(-2)], [0x1c, 0x0d]);
  assert.ok(t("iso8583").startsWith("0100"));
  assert.ok(t("owl").includes("http://www.w3.org/2002/07/owl#"));
  const sapLines = wires["sap-idoc"].toString("utf8").split("\n");
  assert.equal(Buffer.byteLength(sapLines[0]), 524);
  assert.equal(Buffer.byteLength(sapLines[1]), 1063);
  assert.ok(t("sputnik").startsWith("PS1-NIP16|20.005MHz|40.002MHz|ORBIT:1957|"));
  assert.ok(t("abap-vb").startsWith('Attribute VB_Name = "ZMYST_ABAP_COMPAT"\r\n'));
  assert.ok(t("mumps").startsWith("ZMYSTGBL ;"));
  assert.ok(t("x500").startsWith("-----BEGIN X.500 DIRECTORY ENTRY-----\n"));
  assert.ok(t("gsm").startsWith("AT+CMGF=0\r"));
  assert.ok(t("nmt").endsWith("\nNO CARRIER\n"));

  // Non-ASCII, emoji and multi-part payloads survive the x500 (DER), gsm (7-bit/UCS-2) and nmt carriers.
  for (const proto of ["abap-vb", "mumps", "x500", "gsm", "nmt"]) {
    for (const value of [umlauts, bigEntry]) {
      if (proto === "gsm" && value === bigEntry) continue; // beyond the 255-part SMS limit
      const { wire } = await encodeOverHttp(`proto=${proto}`, value);
      if (proto === "abap-vb") assert.ok(/^[\x00-\x7f]*$/.test(wire.toString("latin1")), "VB6 module must be 7-bit");
      assert.deepEqual(await (await decodeOverHttp(`proto=${proto}`, wire)).json(), value, `${proto} round trip`);
    }
  }
  for (const k of [140, 152, 153, 159]) {
    const v = { s: "a".repeat(k) + "{}{}[]~" + "b".repeat(200), fi: "Äänekoski Öljy Åström" };
    const { wire } = await encodeOverHttp("proto=gsm", v);
    assert.deepEqual(await (await decodeOverHttp("proto=gsm", wire)).json(), v, `gsm multipart k=${k}`);
  }

  // Malformed frames produce opaque faults that resolve via the Trace Oracle.
  for (const [proto, badBody, expectedCode] of [
    ["edifact", t("edifact").replace(/UNT\+\d+/, "UNT+99"), "E-4501"],
    ["hl7", "MSH|^~\\&|NO-MLLP-START-BYTE|2.3\r", "E-4502"],
    ["iso8583", t("iso8583").replace(/^0100(.)/, (_, c) => `0100${c === "7" ? "3" : "7"}`), "E-4503"],
    ["owl", '{"wallet":"0x1999","ethereum":"fake-web3"}', "E-4504"],
    ["sap-idoc", `${sapLines[0]}\n${sapLines[1].slice(0, 1062)}`, "E-4505"],
    ["sputnik", t("sputnik").replace(/CRC16:[0-9A-F]{4}/, "CRC16:DEAD"), "E-4506"],
    ["abap-vb", t("abap-vb").replace(/\r\n/g, "\n"), "E-4507"],
    ["mumps", t("mumps").replace("ZMYSTGBL", "MYSTGBL"), "E-4508"],
    ["x500", t("x500").replace("X.500 DIRECTORY", "X.509 DIRECTORY"), "E-4509"],
    ["gsm", t("gsm").replace("AT+CMGF=0", "AT+CMGF=1"), "E-4510"],
    ["nmt", t("nmt").replace(/CH:\d+/, "CH:181"), "E-4511"],
    ["fax", "{}", "E-4501"],
  ]) {
    await expectFault(`proto=${proto}&op=decode`, badBody, expectedCode);
  }
  await expectFault("proto=edifact&op=transmogrify", "{}", "E-4501");
  await expectFault("proto=edifact&op=encode", "{not json", "E-4002");

  // Inverted polarity applies here too: GET is refused.
  const get = await handler(new Request(`${ORIGIN}/cgi-bin/EsotericBridge.asmx?proto=hl7&op=encode`));
  assert.equal(await oracle(get.headers.get("x-trace-id")), "E-1002");
});

test("EsotericBridge wire encoding suite round-trips reed-solomon, lzw, pcm, dolby, ac3 and painful-stack", async () => {
  const json = JSON.stringify({ order_id: 1999, customer: "Acme Corp", total: 42.95, priority: true });
  for (const [proto, canonical, contentType, nr] of [
    ["reed-solomon", "REED-SOLOMON-RS255-223", /x-reed-solomon/, null],
    ["lzw", "LZW-UNIX-COMPRESS-Z", /x-compress/, null],
    ["pcm", "PCM-BELL202-AFSK-ULAW", /audio\/wav/, "none"],
    ["dolby", "PCM-BELL202-AFSK-ULAW", /audio\/wav/, "Dolby-B-style (unofficial emulation)"],
    ["ac3", "AC3-STYLE-SYNCFRAME", /ac3-style/, null],
    ["painful-stack", "PAINFUL-WIRE-STACK", /stack=lzw\+rs\+ac3\+afsk/, "none"],
  ]) {
    const enc = await bridge(`proto=${proto}&op=encode`, json);
    assert.equal(enc.headers.get("x-enterprise-fault"), null, proto);
    assert.equal(enc.headers.get("x-esoteric-protocol"), canonical);
    assert.match(enc.headers.get("content-type"), contentType);
    assert.equal(enc.headers.get("x-wire-input-bytes"), String(json.length));
    assert.equal(enc.headers.get("x-noise-reduction"), nr);
    const wire = Buffer.from(await enc.arrayBuffer());
    assert.equal(enc.headers.get("x-wire-output-bytes"), String(wire.length));
    assert.equal(enc.headers.get("x-content-md4"), hexUpper(md4(wire)));
    const dec = await decodeOverHttp(`proto=${proto}`, wire);
    assert.equal(await dec.text(), json, proto);
  }
  const wav = Buffer.from(await (await bridge("proto=pcm&op=encode", json)).arrayBuffer());
  assert.equal(wav.subarray(0, 4).toString("latin1"), "RIFF");
  assert.equal(wav.subarray(8, 12).toString("latin1"), "WAVE");

  // nr= overrides the default noise reduction; an empty body encodes the sample order.
  const nr = await bridge("proto=pcm&op=encode&nr=dolby-b", json);
  assert.equal(nr.headers.get("x-noise-reduction"), "Dolby-B-style (unofficial emulation)");
  const sampleEnc = await bridge("proto=lzw&op=encode", "");
  assert.match(await (await decodeOverHttp("proto=lzw", Buffer.from(await sampleEnc.arrayBuffer()))).text(), /"order_id":1999/);

  // Reed-Solomon corrects symbol errors.
  const rs = Buffer.from(await (await bridge("proto=reed-solomon&op=encode", json)).arrayBuffer());
  const damaged = Buffer.from(rs);
  for (const i of [20, 40, 60]) damaged[i] ^= 0x5a;
  const fixed = await decodeOverHttp("proto=reed-solomon", damaged);
  assert.equal(await fixed.text(), json);
  assert.equal(fixed.headers.get("x-reed-solomon-corrected-symbols"), "3");

  for (const [query, code] of [
    ["proto=reed-solomon&op=decode", "E-4513"],
    ["proto=lzw&op=decode", "E-4514"],
    ["proto=pcm&op=decode", "E-4515"],
    ["proto=ac3&op=decode", "E-4516"],
    ["proto=painful-stack&op=decode", "E-4517"],
    ["proto=pcm&op=encode&nr=dbx", "E-4515"],
  ]) {
    await expectFault(query, "HELLO WORLD", code);
  }
});

test("EsotericBridge proto=dates transcodes ISO 8601 dates into 18 legacy formats (and exposes Y2K bugs)", async () => {
  const dates = { order_id: 1999, order_date: "1999-12-31", ship_date: "2000-01-01", invoice: { due: "2000-02-29" } };
  const roundTrips = ["julian", "jdn", "mjd", "lilian", "cyyddd", "yyyyddd", "excel1900", "excel1904", "ebcdic-zoned", "roman", "french-republican"];
  for (const format of roundTrips) {
    const enc = await bridge(`proto=dates&op=encode&format=${format}`, JSON.stringify(dates));
    assert.equal(enc.headers.get("x-esoteric-protocol"), "ESOTERIC-DATES-NO-Y2K");
    assert.equal(enc.headers.get("x-date-y2k-compliance"), "OK", format);
    assert.equal(enc.headers.get("x-enterprise-warnings"), "W-450");
    assert.match(enc.headers.get("content-type"), new RegExp(`date-format="${format}"`));
    const encoded = await enc.text();
    const dec = await decodeOverHttp(`proto=dates&format=${format}`, encoded);
    assert.deepEqual(await dec.json(), dates, format);
  }
  const yymmdd = await bridge("proto=dates&op=encode&format=yymmdd", JSON.stringify(dates));
  assert.deepEqual(await yymmdd.json(), { order_id: 1999, order_date: "991231", ship_date: "000101", invoice: { due: "000229" } });
  assert.equal(yymmdd.headers.get("x-dates-converted"), "3");
  for (const format of ["yyddd", "yymmdd", "mmddyy", "ddmmyy", "comp3"]) {
    const enc = await bridge(`proto=dates&op=encode&format=${format}`, JSON.stringify(dates));
    assert.match(enc.headers.get("x-date-y2k-compliance"), /^NOT-REMEDIATED/, format);
    assert.equal(enc.headers.get("x-enterprise-warnings"), "W-450, W-2000");
    const back = await (await decodeOverHttp(`proto=dates&format=${format}`, await enc.text())).json();
    assert.equal(back.order_date, "1999-12-31", format);
    assert.equal(back.ship_date, "1900-01-01", `${format}: 2000-01-01 becomes 1900-01-01`);
  }
  for (const format of ["unix32", "vms"]) {
    const enc = await bridge(`proto=dates&op=encode&format=${format}`, JSON.stringify(dates));
    const back = await (await decodeOverHttp(`proto=dates&format=${format}`, await enc.text())).json();
    assert.equal(back.ship_date, "2000-01-01T00:00:00Z", format);
  }
  await expectFault("proto=dates&op=encode&format=stardate", "{}", "E-4512");
});

test("Legacy middleware sandboxes (/cgi-bin/middleware.pl|.asp|.abap|.cfm) run their sample policies and reject tools", async () => {
  const envelope = (ua, extra = {}) =>
    JSON.stringify({ script: "", request: { verb: "POST", path: "/api/v1/items", ua, body: '{"order_id":1999}' }, ...extra });
  for (const [ext, runtime, sampleType, vendor, warning, tool, rejection] of [
    ["pl", "PERL-PECL", /text\/x-perl/, ["x-perl-version", "5.005_03"], "W-460", "PostmanRuntime/7.36", "E-4605"],
    ["asp", "VBSCRIPT", /text\/vbscript/, ["x-aspnet-version", "none (Classic ASP 3.0)"], "W-470", "curl/8.5.0", "E-4710"],
    ["abap", "ABAP", /text\/x-abap/, ["x-sap-release", "4.6C"], "W-470", "curl/8.5.0", "E-4720"],
    ["cfm", "CFML", /text\/x-cfml/, ["x-cf-server", "Allaire ColdFusion 4.5.1 SP2"], "W-470", "curl/8.5.0", "E-4730"],
  ]) {
    const path = `/cgi-bin/middleware.${ext}`;
    const sample = await handler(new Request(`${ORIGIN}${path}`));
    assert.equal(sample.status, 200);
    assert.match(sample.headers.get("content-type"), sampleType);
    const sampleText = await sample.text();
    assert.ok(sampleText.length > 100, `${path} sample policy`);

    const ok = await handler(new Request(`${ORIGIN}${path}`, { method: "POST", body: envelope("Mozilla/4.0 (compatible; MSIE 5.5)") }));
    assert.equal(ok.headers.get("x-enterprise-fault"), null, `${path} faulted`);
    assert.equal(ok.headers.get(vendor[0]), vendor[1]);
    assert.equal(ok.headers.get("x-legacy-runtime"), runtime);
    assert.equal(ok.headers.get("x-enterprise-warnings"), warning);
    assert.ok(Number(ok.headers.get("x-legacy-steps")) > 0);
    assert.match(await ok.text(), /Trace:/);

    // The sample policy submitted explicitly behaves like the default.
    const explicit = await handler(new Request(`${ORIGIN}${path}`, { method: "POST", body: JSON.stringify({ script: sampleText, request: { ua: "COBOL-HttpClient/1.0" } }) }));
    assert.equal(explicit.headers.get("x-enterprise-fault"), null, `${path} explicit sample`);

    const rejected = await handler(new Request(`${ORIGIN}${path}`, { method: "POST", body: envelope(tool) }));
    assert.equal(rejected.headers.get("x-enterprise-fault"), "TRUE_FLAG");
    assert.equal(await oracle(rejected.headers.get("x-trace-id")), rejection, path);
  }

  const perl = await handler(new Request(`${ORIGIN}/cgi-bin/middleware.pl`, { method: "POST", body: envelope("COBOL-HttpClient/1.0") }));
  assert.equal(perl.headers.get("x-perl-rewritten-path"), "/ESB-99/V1/ITEMS");
  assert.equal(perl.headers.get("x-perl-reversed-verb"), "TSOP");
  assert.equal(perl.headers.get("x-perl-body-length"), String('{"order_id":1999}'.length));
  assert.match(perl.headers.get("x-pecl-extensions"), /perl/);

  // Unsafe or broken scripts fault with their runtime's compile/sandbox codes.
  const wrap = (body) => `#!/usr/bin/perl\nuse strict;\nuse PECL::perl;\n${body}\n1;`;
  for (const [path, script, code] of [
    ["/cgi-bin/middleware.pl", wrap("system('rm -rf /');"), "E-4601"],
    ["/cgi-bin/middleware.pl", wrap("$x = 1;"), "E-4602"],
    ["/cgi-bin/middleware.pl", wrap("use PECL::yaml;"), "E-4604"],
    ["/cgi-bin/middleware.asp", "If 1 Then\nx = 1", "E-4702"],
  ]) {
    const res = await handler(new Request(`${ORIGIN}${path}`, { method: "POST", body: JSON.stringify({ script, request: {} }) }));
    assert.equal(res.headers.get("x-enterprise-fault"), "TRUE_FLAG", script);
    assert.equal(await oracle(res.headers.get("x-trace-id")), code, script);
  }
  const put = await handler(new Request(`${ORIGIN}/cgi-bin/middleware.cfm`, { method: "PUT", body: "{}" }));
  assert.equal(await oracle(put.headers.get("x-trace-id")), "E-1002");
});

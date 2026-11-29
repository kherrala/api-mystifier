// Salainen Variaattori through the WebAssembly-backed Netlify Function, against a local mock.
//
// The shim performs upstream HTTP in a worker thread while the main thread blocks in
// Atomics.wait, so neither a `globalThis.fetch` mock nor a mock server in this thread can answer.
// The mock therefore runs in a child process, and MYSTIFIER_WASM_ARGS points the Rust proxy at it
// before the shim is imported. No test here may reach the real Variaattori host.
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";

const ORIGIN = "https://api-mystifier.netlify.app";
const UPSTREAM_JSON = JSON.stringify({
  openapi: "3.0.0",
  info: { title: "Variaattori API", released: "2000-01-01" },
  paths: { "/x": { created: "1999-12-31" } },
});
const MSIE = "Mozilla/4.0 (compatible; MSIE 5.5)";

const MOCK_SOURCE = `
import http from "node:http";
const body = ${JSON.stringify(UPSTREAM_JSON)};
const srv = http.createServer((req, res) => {
  process.stdout.write(JSON.stringify({ line: req.method + " " + req.url }) + "\\n");
  res.setHeader("content-type", "application/json");
  res.end(body);
});
srv.listen(0, "127.0.0.1", () => process.stdout.write(JSON.stringify({ port: srv.address().port }) + "\\n"));
`;

let mock;
let port;
let handler;
const seen = [];

before(async () => {
  mock = spawn(process.execPath, ["--input-type=module", "-e", MOCK_SOURCE], { stdio: ["ignore", "pipe", "inherit"] });
  port = await new Promise((resolve, reject) => {
    let buf = "";
    mock.once("exit", (code) => reject(new Error(`mock Variaattori exited with ${code}`)));
    mock.stdout.on("data", (chunk) => {
      buf += chunk;
      let nl;
      while ((nl = buf.indexOf("\n")) >= 0) {
        const msg = JSON.parse(buf.slice(0, nl));
        buf = buf.slice(nl + 1);
        if (msg.port) resolve(msg.port);
        if (msg.line) seen.push(msg.line);
      }
    });
  });
  process.env.MYSTIFIER_WASM_ARGS = ["--upstream", "embedded", "--variaattori-upstream", `127.0.0.1:${port}`].join("\n");
  ({ default: handler } = await import("../netlify/functions/mystifier.mjs"));
});

after(() => mock && mock.kill());

const get = (path, headers = {}) => handler(new Request(`${ORIGIN}${path}`, { headers: { "User-Agent": MSIE, ...headers } }));
// The mock reports each request line on its stdout; wait (bounded) until `count` lines have arrived.
async function seenAtLeast(count, timeoutMs = 3000) {
  const until = Date.now() + timeoutMs;
  while (seen.length < count && Date.now() < until) await new Promise((r) => setTimeout(r, 10));
  return seen.length;
}

async function oracle(traceId) {
  const res = await handler(
    new Request(`${ORIGIN}/cgi-bin/TraceOracle.asmx?op=LookupTrace`, {
      method: "POST",
      headers: { "X-Trace-Id": traceId, "X-Oracle-Format": "LEGACY-XML" },
    })
  );
  return res.headers.get("x-primary-error-code");
}

// Undo wire stages through the EsotericBridge itself (HTTP round trips, no local codec copies).
async function unwire(buf, ...codecs) {
  let out = buf;
  for (const proto of codecs) {
    const res = await handler(new Request(`${ORIGIN}/cgi-bin/EsotericBridge.asmx?proto=${proto}&op=decode`, { method: "POST", body: out }));
    assert.equal(res.headers.get("x-enterprise-fault"), null, `${proto} decode faulted`);
    out = Buffer.from(await res.arrayBuffer());
  }
  return out.toString("utf8");
}

function assertLocalTarget(res) {
  assert.ok(res.headers.get("x-variaattori-target").startsWith(`http://127.0.0.1:${port}/`), res.headers.get("x-variaattori-target"));
}

test("plain /salainen/variaattori/* is a pass-through to the configured upstream", async () => {
  const res = await get("/salainen/variaattori/openapi.json");
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("x-salainen-endpoint"), "YLEISON-PYYNNOSTA");
  assertLocalTarget(res);
  assert.equal(await res.text(), UPSTREAM_JSON);

  // Direct /.netlify/functions/mystifier?path=... calls route the same way.
  const direct = await handler(new Request(`${ORIGIN}/.netlify/functions/mystifier?path=/salainen/variaattori/openapi.json`));
  assert.equal(direct.status, 200);
  assert.equal((await direct.json()).info.title, "Variaattori API");
  const before = seen.length;
  await seenAtLeast(2);
  assert.ok(before <= 2);
  assert.deepEqual(seen.slice(0, 2), ["GET /openapi.json", "GET /openapi.json"]);
});

test("/cgi-bin/SalainenVariaattori.asmx applies the default cruelty pipeline and rejects curl", async () => {
  const before = seen.length;
  const res = await get("/cgi-bin/SalainenVariaattori.asmx?lang=fi");
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("x-cruelty-preset"), "default");
  assert.equal(res.headers.get("x-cruelty-pipeline"), "middleware=abap -> dates=yymmdd -> soap+jsn99 -> wire=reed-solomon");
  assert.ok(res.headers.get("x-abap-client-verb"), "ABAP policy header missing");
  assert.match(res.headers.get("x-date-y2k-compliance"), /NOT-REMEDIATED/);
  assert.match(res.headers.get("content-type"), /reed-solomon/);
  assertLocalTarget(res);
  const soap = await unwire(Buffer.from(await res.arrayBuffer()), "reed-solomon");
  assert.match(soap, /<soapenv:Envelope /);
  assert.match(soap, /\/\* SCHEMA-REV: 1999\.4 \*\//);
  assert.match(soap, /`000101`/);
  assert.match(soap, /`991231`/);
  assert.match(soap, /`Variaattori API`/);
  await seenAtLeast(before + 1);
  assert.deepEqual(seen.slice(before), ["GET /openapi.json?lang=fi"], "cruelty parameters must not be forwarded");

  // curl is refused by the default ABAP policy before anything is forwarded.
  const curl = await get("/cgi-bin/SalainenVariaattori.asmx", { "User-Agent": "curl/8.5.0" });
  assert.equal(curl.headers.get("x-enterprise-fault"), "TRUE_FLAG");
  assert.equal(await oracle(curl.headers.get("x-trace-id")), "E-4720");
  // Nothing may arrive for the refused request: give a straggler time to show up, then check.
  await new Promise((r) => setTimeout(r, 200));
  assert.equal(seen.length, before + 1);
});

test("cruelty=max stacks CFML, COMP-3 dates, MUMPS and three wire codecs", async () => {
  const res = await get("/cgi-bin/SalainenVariaattori.asmx?cruelty=max");
  assert.equal(res.headers.get("x-cruelty-preset"), "max");
  assert.equal(
    res.headers.get("x-cruelty-pipeline"),
    "middleware=cfml -> dates=comp3 -> proto=mumps -> wire=lzw -> wire=reed-solomon -> wire=ac3"
  );
  assert.equal(res.headers.get("x-esoteric-protocol"), "MUMPS-ANSI-X11.1-GLOBALS");
  const mumps = await unwire(Buffer.from(await res.arrayBuffer()), "ac3", "reed-solomon", "lzw");
  assert.match(mumps, /\^MYST/);
});

test("cruelty=none leaves only SOAP + JSN-99 on the .asmx endpoint", async () => {
  const res = await get("/cgi-bin/SalainenVariaattori.asmx?cruelty=none");
  assert.equal(res.headers.get("x-cruelty-pipeline"), "soap+jsn99");
  assert.match(res.headers.get("content-type"), /text\/xml/);
  const xml = await res.text();
  assert.match(xml, /<myst:InvokeResponse>/);
  assert.match(xml, /'released' => `2000-01-01`/);
});

test("per-stage overrides, custom middleware script and parameter faults", async () => {
  // Stages on the plain path, chained in order: dates first, then the wire chain.
  const lzw = await get("/salainen/variaattori/openapi.json?dates=julian&wire=lzw");
  assert.equal(lzw.headers.get("x-cruelty-pipeline"), "dates=julian -> wire=lzw");
  assert.match(await unwire(Buffer.from(await lzw.arrayBuffer()), "lzw"), /JULIAN 1999-12-19/);

  const dolby = await get("/cgi-bin/SalainenVariaattori.asmx?middleware=vbscript&wire=dolby&proto=hl7&dates=excel1900");
  assert.equal(dolby.headers.get("x-cruelty-pipeline"), "middleware=vbscript -> dates=excel1900 -> proto=hl7 -> wire=dolby");
  assert.equal(dolby.headers.get("x-noise-reduction"), "Dolby-B-style (unofficial emulation)");
  assert.ok(dolby.headers.get("x-vbscript-reversed-verb"));

  // X-Legacy-Middleware-Script replaces the sample policy (base64 of the script text).
  const script = "REPORT zcustom.\nresponse->set_header_field( name = 'X-ABAP-Custom' value = 'HELLO-1999' ).";
  const custom = await get("/cgi-bin/SalainenVariaattori.asmx?middleware=abap&wire=none", {
    "X-Legacy-Middleware-Script": Buffer.from(script).toString("base64"),
  });
  assert.equal(custom.headers.get("x-enterprise-fault"), null);
  assert.equal(custom.headers.get("x-abap-custom"), "HELLO-1999");
  assert.equal(custom.headers.get("x-cruelty-pipeline"), "middleware=abap -> dates=yymmdd -> soap+jsn99");

  for (const [query, code] of [
    ["middleware=cobol", "E-4708"],
    ["dates=stardate", "E-4512"],
    ["proto=fax", "E-4501"],
    ["wire=morse", "E-4501"],
    ["cruelty=extreme", "E-4501"],
  ]) {
    const res = await get(`/cgi-bin/SalainenVariaattori.asmx?${query}`);
    assert.equal(res.headers.get("x-enterprise-fault"), "TRUE_FLAG", query);
    assert.equal(await oracle(res.headers.get("x-trace-id")), code, query);
  }
});

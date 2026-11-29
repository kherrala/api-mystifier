// Netlify Function shim for the Rust API Mystifier proxy compiled to WebAssembly.
//
// All behaviour lives in Rust (src/, built with `make wasm` into netlify/wasm/api_mystifier.wasm).
// This file only moves bytes: Request -> raw HTTP/1.0 bytes -> mystifier_handle -> raw HTTP
// response bytes -> Response. It also gives Rust a clock, entropy and synchronous HTTP for
// upstream calls (a worker thread runs fetch while this thread waits on Atomics.wait).
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import { Worker, MessageChannel, receiveMessageOnPort } from "node:worker_threads";

// Same command-line flags as the native binary; see `api-mystifier --help`.
// MYSTIFIER_WASM_ARGS (newline-separated) replaces them, e.g. for tests against a mock upstream.
export const WASM_PROXY_ARGS = process.env.MYSTIFIER_WASM_ARGS
  ? process.env.MYSTIFIER_WASM_ARGS.split("\n").filter(Boolean)
  : ["--upstream", "embedded"];

const WASM_NAME = "api_mystifier.wasm";

function locateWasm() {
  let here = null;
  try {
    here = path.dirname(fileURLToPath(import.meta.url));
  } catch {
    // Bundlers may rewrite import.meta.url; fall back to the paths below.
  }
  const candidates = [
    here && path.join(here, WASM_NAME),
    here && path.join(here, "..", "wasm", WASM_NAME),
    path.resolve(process.cwd(), "netlify", "wasm", WASM_NAME),
    process.env.LAMBDA_TASK_ROOT ? path.join(process.env.LAMBDA_TASK_ROOT, "netlify", "wasm", WASM_NAME) : null,
  ].filter(Boolean);
  const found = candidates.find((p) => fs.existsSync(p));
  if (!found) throw new Error(`${WASM_NAME} not found (run make wasm). Looked in: ${candidates.join(", ")}`);
  return found;
}

// --- Synchronous HTTP for upstream calls ----------------------------------------------------
const WORKER_SOURCE = `
const { parentPort, workerData } = require("node:worker_threads");
const port = workerData.port;
parentPort.on("message", async ({ signal, method, url, headers, body }) => {
  let out;
  try {
    const res = await fetch(url, {
      method,
      headers,
      body: body && body.length && method !== "GET" && method !== "HEAD" ? body : undefined,
      // Never follow redirects: a redirect could point the function at another host.
      redirect: "manual",
      signal: AbortSignal.timeout(8000),
    });
    out = { status: res.status, contentType: res.headers.get("content-type") || "", body: new Uint8Array(await res.arrayBuffer()) };
  } catch (e) {
    out = { error: String((e && e.message) || e) };
  }
  port.postMessage(out);
  Atomics.store(signal, 0, 1);
  Atomics.notify(signal, 0);
});
`;
let fetchWorker = null;
let fetchPort = null;

function syncFetch(method, url, headers, body) {
  if (!fetchWorker) {
    const { port1, port2 } = new MessageChannel();
    fetchWorker = new Worker(WORKER_SOURCE, { eval: true, workerData: { port: port2 }, transferList: [port2] });
    fetchWorker.unref();
    fetchPort = port1;
  }
  const signal = new Int32Array(new SharedArrayBuffer(4));
  fetchWorker.postMessage({ signal, method, url, headers, body });
  if (Atomics.wait(signal, 0, 0, 15000) === "timed-out") return { error: "upstream timed out after 15 s" };
  const msg = receiveMessageOnPort(fetchPort);
  return msg ? msg.message : { error: "upstream worker returned no result" };
}

// --- WebAssembly instance -------------------------------------------------------------------
let instance = null;
let pending = new Uint8Array(0);
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const mem = () => new Uint8Array(instance.exports.memory.buffer);

function hostHttpRequest(ptr, len) {
  const raw = mem().slice(ptr, ptr + len);
  const sep = raw.findIndex((b, i) => b === 10 && raw[i + 1] === 10);
  const head = decoder.decode(raw.subarray(0, sep)).split("\n");
  const [method, url, correlation, contentType] = head;
  const headers = { Accept: "application/json, */*", "User-Agent": "API-Mystifier-Wasm/1.999.0", "X-Correlation-Id": correlation || "-" };
  if (contentType) headers["Content-Type"] = contentType;
  const res = syncFetch(method, url, headers, raw.subarray(sep + 2));
  if (res.error) {
    pending = encoder.encode(res.error);
    return -BigInt(pending.length) - 1n;
  }
  const prefix = encoder.encode(`${res.status}\n${res.contentType}\n\n`);
  pending = new Uint8Array(prefix.length + res.body.length);
  pending.set(prefix, 0);
  pending.set(res.body, prefix.length);
  return BigInt(pending.length);
}

function instantiate() {
  if (instance) return instance;
  const module = new WebAssembly.Module(fs.readFileSync(locateWasm()));
  const env = {
    host_now_unix_ms: () => Date.now(),
    host_monotonic_ms: () => performance.now(),
    host_random_u64: () => crypto.randomBytes(8).readBigUInt64LE(),
    host_http_request: hostHttpRequest,
    host_http_take: (dst) => {
      mem().set(pending, dst);
      pending = new Uint8Array(0);
    },
  };
  instance = new WebAssembly.Instance(module, { env });
  const args = encoder.encode(WASM_PROXY_ARGS.join("\0"));
  const ptr = instance.exports.mystifier_alloc(args.length);
  mem().set(args, ptr);
  const err = instance.exports.mystifier_init(ptr, args.length);
  instance.exports.mystifier_free(ptr, args.length);
  if (err) {
    const buf = instance.exports.mystifier_alloc(err);
    instance.exports.mystifier_take_error(buf);
    const msg = decoder.decode(mem().slice(buf, buf + err));
    instance.exports.mystifier_free(buf, err);
    instance = null;
    throw new Error(`api-mystifier configuration error: ${msg}`);
  }
  return instance;
}

function callWasm(rawRequest, peer) {
  try {
    return callWasmUnchecked(rawRequest, peer);
  } catch (err) {
    // A trap (e.g. a Rust panic) can leave the instance's memory inconsistent: throw it away
    // so the next request starts from a fresh instance.
    instance = null;
    throw err;
  }
}

function callWasmUnchecked(rawRequest, peer) {
  const wasm = instantiate();
  const peerBytes = encoder.encode(peer);
  const reqPtr = wasm.exports.mystifier_alloc(rawRequest.length);
  mem().set(rawRequest, reqPtr);
  const peerPtr = wasm.exports.mystifier_alloc(peerBytes.length);
  mem().set(peerBytes, peerPtr);
  const packed = wasm.exports.mystifier_handle(reqPtr, rawRequest.length, peerPtr, peerBytes.length);
  wasm.exports.mystifier_free(reqPtr, rawRequest.length);
  wasm.exports.mystifier_free(peerPtr, peerBytes.length);
  const outPtr = Number(packed >> 32n);
  const outLen = Number(packed & 0xffffffffn);
  const out = mem().slice(outPtr, outPtr + outLen);
  wasm.exports.mystifier_free(outPtr, outLen);
  return out;
}

// --- Request / Response conversion ------------------------------------------------------------
const HOP_BY_HOP = new Set(["content-length", "transfer-encoding", "connection", "keep-alive", "upgrade"]);

async function toRawRequest(req) {
  const url = new URL(req.url);
  let target = url.pathname + url.search;
  // Direct /.netlify/functions/mystifier calls name the route in ?path=.
  if (url.pathname === "/.netlify/functions/mystifier") {
    const params = new URLSearchParams(url.search);
    const routed = params.get("path") || "/cgi-bin/GatewayServlet.asmx";
    params.delete("path");
    const rest = params.toString();
    target = routed + (rest ? `?${rest}` : "");
  }
  let body = req.method === "GET" || req.method === "HEAD" ? new Uint8Array(0) : new Uint8Array(await req.arrayBuffer());
  // The Netlify CDN drops GET bodies; clients send them base64-encoded in this header instead.
  const getBody = req.headers.get("x-get-write-body-base64");
  if (!body.length && getBody) body = new Uint8Array(Buffer.from(getBody, "base64"));
  const lines = [`${req.method} ${target} HTTP/1.0`];
  for (const [k, v] of req.headers) {
    if (!HOP_BY_HOP.has(k.toLowerCase())) lines.push(`${k}: ${v}`);
  }
  lines.push(`Content-Length: ${body.length}`);
  const head = encoder.encode(`${lines.join("\r\n")}\r\n\r\n`);
  const raw = new Uint8Array(head.length + body.length);
  raw.set(head, 0);
  raw.set(body, head.length);
  return raw;
}

function toResponse(raw) {
  const split = raw.findIndex((b, i) => b === 13 && raw[i + 1] === 10 && raw[i + 2] === 13 && raw[i + 3] === 10);
  if (split < 0) return new Response("Malformed response from api-mystifier", { status: 502 });
  const [statusLine, ...headerLines] = decoder.decode(raw.subarray(0, split)).split("\r\n");
  const m = /^HTTP\/\d\.\d (\d{3})\s?(.*)$/.exec(statusLine);
  const status = m ? Number(m[1]) : 502;
  const headers = new Headers();
  for (const line of headerLines) {
    const i = line.indexOf(":");
    if (i <= 0) continue;
    const name = line.slice(0, i).trim();
    if (HOP_BY_HOP.has(name.toLowerCase())) continue;
    try {
      headers.append(name, line.slice(i + 1).trim());
    } catch {
      // Header values Fetch refuses (non-Latin-1) are dropped.
    }
  }
  const body = raw.subarray(split + 4);
  const noBody = status === 204 || status === 304;
  return new Response(noBody ? null : body, { status: status >= 200 && status <= 599 ? status : 502, statusText: m ? m[2] : "", headers });
}

// Responses echo client input in many formats. These headers make sure a browser never
// sniffs one into HTML or runs script from it on the site's origin.
const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; sandbox",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Referrer-Policy": "no-referrer",
};

export default async function handler(req) {
  const peer = req.headers.get("x-nf-client-connection-ip") || (req.headers.get("x-forwarded-for") || "").split(",")[0].trim() || "203.0.113.1";
  let res;
  try {
    res = toResponse(callWasm(await toRawRequest(req), peer));
  } catch {
    res = new Response("API MYSTIFIER encountered an unrecoverable mainframe condition. HTTP 200 OK was not possible this time.\n", {
      status: 502,
      headers: { "Content-Type": "text/plain; charset=us-ascii" },
    });
  }
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) res.headers.set(k, v);
  return res;
}

export const config = {
  path: ["/cgi-bin/*", "/salainen/variaattori", "/salainen/variaattori/*", "/api/*"],
};

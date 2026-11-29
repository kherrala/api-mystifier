import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  rsEncode,
  rsDecode,
  RS_K,
  RS_NSYM,
  lzwCompress,
  lzwDecompress,
  afskModulate,
  afskDemodulate,
  parseWav,
  linearToUlaw,
  ulawToLinear,
  AFSK_MAX_BYTES,
  ac3Frame,
  ac3Unframe,
  crc16Ac3,
  AC3_FRAME_BYTES,
  AC3_PAYLOAD_BYTES,
  painfulStackEncode,
  painfulStackDecode,
} from "../netlify/lib/wire_codecs.mjs";

// Seeded PRNG (mulberry32) so failures are reproducible.
function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
function randBytes(n, seed) {
  const r = rng(seed);
  const b = Buffer.alloc(n);
  for (let i = 0; i < n; i++) b[i] = Math.floor(r() * 256);
  return b;
}
const eqBytes = (a, b) => assert.ok(Buffer.from(a).equals(Buffer.from(b)), `byte mismatch (${a.length} vs ${b.length} bytes)`);

const TEXT = Buffer.from('{"api":"mystifier","msg":"Synergy through obsolescence ✓ — ünïcödé"}'.repeat(5), "utf8");
const SAMPLES = [
  ["empty", Buffer.alloc(0)],
  ["1 byte", Buffer.from([0x42])],
  ["text", TEXT],
  ...[222, 223, 224, 446, 1000].map((n) => [`random ${n}`, randBytes(n, n)]),
];

const which = (cmd) => spawnSync("sh", ["-c", `command -v ${cmd}`]).status === 0;
const hasGzip = which("gzip");
const hasCompress = which("compress");

// ───────────── Reed–Solomon ─────────────

test("RS round trips", () => {
  for (const [name, data] of SAMPLES) {
    const enc = rsEncode(data);
    assert.equal(enc.toString("ascii", 0, 5), "RS255", name);
    assert.equal(enc.readUInt32BE(5), data.length, name);
    assert.equal(enc.length, 9 + data.length + Math.ceil(data.length / RS_K) * RS_NSYM, name);
    const { data: out, corrected } = rsDecode(enc);
    eqBytes(out, data);
    assert.equal(corrected, 0, name);
  }
});

function codewordSpans(len) {
  const spans = [];
  let p = 9;
  for (let off = 0; off < len; off += RS_K) {
    const k = Math.min(RS_K, len - off);
    spans.push([p, k + RS_NSYM]);
    p += k + RS_NSYM;
  }
  return spans;
}
function corrupt(enc, len, nErr, r) {
  const bad = Buffer.from(enc);
  for (const [start, size] of codewordSpans(len)) {
    const picked = new Set();
    while (picked.size < Math.min(nErr, size)) picked.add(Math.floor(r() * size));
    for (const i of picked) bad[start + i] ^= 1 + Math.floor(r() * 255);
  }
  return bad;
}

test("RS single and double errors (Forney fcr=0 magnitude)", () => {
  const data = randBytes(300, 7);
  const enc = rsEncode(data);
  for (const pos of [9, 50, 9 + 222, 9 + 254, enc.length - 1]) {
    const bad = Buffer.from(enc);
    bad[pos] ^= 0xa5;
    const { data: out, corrected } = rsDecode(bad);
    eqBytes(out, data);
    assert.equal(corrected, 1);
  }
  const bad = Buffer.from(enc);
  bad[10] ^= 1;
  bad[200] ^= 0xff;
  assert.equal(rsDecode(bad).corrected, 2);
});

test("RS corrects 16 random errors in every codeword (incl. parity and tiny shortened block)", () => {
  const r = rng(1234);
  for (const len of [1, 100, 223, 224, 446, 1000]) {
    const data = randBytes(len, len + 99);
    const enc = rsEncode(data);
    for (let trial = 0; trial < 5; trial++) {
      const bad = corrupt(enc, len, 16, r);
      const { data: out, corrected } = rsDecode(bad);
      eqBytes(out, data);
      assert.equal(corrected, 16 * codewordSpans(len).length, `len ${len}`);
    }
  }
});

test("RS fails cleanly on 17..40 errors per codeword (never silently wrong)", () => {
  const r = rng(98765);
  const data = randBytes(223, 5);
  const enc = rsEncode(data);
  for (let trial = 0; trial < 300; trial++) {
    const nErr = 17 + (trial % 24);
    const bad = corrupt(enc, data.length, nErr, r);
    assert.throws(() => rsDecode(bad), /uncorrectable/, `trial ${trial} with ${nErr} errors`);
  }
  // shortened block: errors may land in virtual padding positions → must not "correct" there
  const small = randBytes(10, 6);
  const encSmall = rsEncode(small);
  for (let trial = 0; trial < 100; trial++) {
    const bad = corrupt(encSmall, small.length, 17 + (trial % 25), r);
    assert.throws(() => rsDecode(bad), /uncorrectable/);
  }
});

test("RS rejects bad headers and lengths", () => {
  const enc = rsEncode(randBytes(50, 1));
  assert.throws(() => rsDecode(enc.subarray(0, 5)), /shorter/);
  const badMagic = Buffer.from(enc);
  badMagic[0] = 0x51;
  assert.throws(() => rsDecode(badMagic), /magic/);
  assert.throws(() => rsDecode(enc.subarray(0, enc.length - 1)), /declares/);
  assert.throws(() => rsDecode(Buffer.concat([enc, Buffer.from([0])])), /declares/);
  assert.throws(() => rsEncode("nope"), TypeError);
  const forged = Buffer.from(enc);
  forged.writeUInt32BE(0xffffffff, 5);
  assert.throws(() => rsDecode(forged), /declares 4294967295/);
});

// ───────────── LZW .Z ─────────────

test("LZW round trips and header", () => {
  for (const [name, data] of [...SAMPLES, ["zeros 70000", Buffer.alloc(70000)], ["random 150000", randBytes(150000, 3)]]) {
    const z = lzwCompress(data);
    assert.deepEqual([...z.subarray(0, 3)], [0x1f, 0x9d, 0x90], name);
    eqBytes(lzwDecompress(z), data);
  }
  assert.ok(lzwCompress(TEXT).length < TEXT.length);
});

test("LZW: large random input reaches 16-bit codes and emits CLEAR", () => {
  const data = randBytes(200000, 11);
  const stats = {};
  eqBytes(lzwDecompress(lzwCompress(data), { stats }), data);
  assert.equal(stats.maxBitsReached, 16);
  assert.ok(stats.clears >= 1);
});

test("LZW output decompresses with gzip -dc", { skip: !hasGzip && "gzip not installed" }, () => {
  const inputs = [
    Buffer.from([0x42]),
    TEXT,
    randBytes(400, 21), // crosses 9→10 bits
    randBytes(5000, 22),
    randBytes(200000, 23), // reaches 16 bits and fills the table (CLEAR)
    Buffer.concat([Buffer.from("abc".repeat(30000)), randBytes(120000, 24)]),
  ];
  for (const data of inputs) {
    const res = spawnSync("gzip", ["-dc"], { input: lzwCompress(data), maxBuffer: 64 * 1024 * 1024 });
    assert.equal(res.status, 0, `gzip failed: ${res.stderr}`);
    eqBytes(res.stdout, data);
  }
});

test("LZW decodes output of the system compress(1), incl. CLEAR codes", { skip: !hasCompress && "compress not installed" }, () => {
  const lines = Buffer.from("the quick brown fox jumps over the lazy middleware\n".repeat(6000));
  const data = Buffer.concat([lines, randBytes(300000, 31)]);
  for (const input of [TEXT, lines, data]) {
    const res = spawnSync("compress", ["-c", "-f"], { input, maxBuffer: 64 * 1024 * 1024 });
    assert.ok(res.stdout.length > 3, `compress produced no output: ${res.stderr}`);
    const stats = {};
    eqBytes(lzwDecompress(res.stdout, { stats }), input);
    if (input === data) assert.ok(stats.clears >= 1, "expected compress to emit CLEAR on changing statistics");
  }
});

test("LZW rejects corrupt input and bombs", () => {
  assert.throws(() => lzwDecompress(Buffer.from([0x1f, 0x8b, 0x08])), /magic/);
  assert.throws(() => lzwDecompress(Buffer.from([0x1f, 0x9d, 0x91])), /maxbits/);
  assert.throws(() => lzwDecompress(Buffer.from([0x1f, 0x9d, 0xf0])), /reserved/);
  assert.throws(() => lzwDecompress(Buffer.from([0x1f, 0x9d])), /too short/);
  // first code 300 (9 bits LSB-first) is not a literal
  assert.throws(() => lzwDecompress(Buffer.from([0x1f, 0x9d, 0x90, 300 & 0xff, 300 >> 8])), /literal/);
  // 'A' then code 400 (> free entry 257)
  const bits = 0x41 | (400 << 9);
  assert.throws(() => lzwDecompress(Buffer.from([0x1f, 0x9d, 0x90, bits & 0xff, (bits >> 8) & 0xff, (bits >> 16) & 0xff])), /corrupt/);
  const bomb = lzwCompress(Buffer.alloc(9 * 1024 * 1024));
  assert.throws(() => lzwDecompress(bomb), /bomb/);
  assert.throws(() => lzwDecompress(lzwCompress(Buffer.alloc(5000)), { maxOutput: 4096 }), /bomb/);
});

// ───────────── μ-law + AFSK ─────────────

test("G.711 μ-law reference values and monotonicity", () => {
  assert.equal(linearToUlaw(0), 0xff);
  assert.equal(ulawToLinear(0xff), 0);
  assert.equal(ulawToLinear(0x7f), 0);
  assert.equal(ulawToLinear(0x00), -32124);
  assert.equal(ulawToLinear(0x80), 32124);
  assert.equal(linearToUlaw(32767), 0x80);
  assert.equal(linearToUlaw(-32768), 0x00);
  for (let u = 0; u < 256; u++) assert.equal(linearToUlaw(ulawToLinear(u)), u === 0x7f ? 0xff : u);
  let prev = -Infinity;
  for (let x = -32768; x <= 32767; x += 37) {
    const y = ulawToLinear(linearToUlaw(x));
    assert.ok(y >= prev);
    prev = y;
  }
});

test("AFSK WAV header is valid RIFF/WAVE μ-law 8 kHz", () => {
  for (const noiseReduction of ["none", "dolby-b"]) {
    const wav = afskModulate(Buffer.from("hi"), { noiseReduction });
    assert.equal(wav.toString("ascii", 0, 4), "RIFF");
    assert.equal(wav.readUInt32LE(4), wav.length - 8);
    assert.equal(wav.toString("ascii", 8, 12), "WAVE");
    assert.equal(wav.toString("ascii", 12, 16), "fmt ");
    assert.equal(wav.readUInt32LE(16), 18);
    assert.equal(wav.readUInt16LE(20), 7); // WAVE_FORMAT_MULAW
    assert.equal(wav.readUInt16LE(22), 1);
    assert.equal(wav.readUInt32LE(24), 8000);
    assert.equal(wav.readUInt32LE(28), 8000);
    assert.equal(wav.readUInt16LE(32), 1);
    assert.equal(wav.readUInt16LE(34), 8);
    const info = parseWav(wav);
    assert.equal(info.chunks.get("fact").readUInt32LE(0), info.data.length);
    assert.equal(info.chunks.has("nrsy"), noiseReduction === "dolby-b");
    if (noiseReduction === "dolby-b") assert.match(info.chunks.get("nrsy").toString("latin1"), /Dolby-B-style \(unofficial emulation\)/);
  }
});

test("AFSK round trips (worst-case patterns, all byte values, max size) with and without NR", () => {
  const all = Buffer.from(Array.from({ length: 256 }, (_, i) => i));
  const cases = [
    Buffer.alloc(0),
    Buffer.from([0]),
    Buffer.alloc(300, 0x00),
    Buffer.alloc(300, 0xff),
    Buffer.alloc(300, 0x55),
    Buffer.alloc(300, 0xaa),
    all,
    TEXT,
    randBytes(AFSK_MAX_BYTES, 77),
  ];
  for (const noiseReduction of ["none", "dolby-b"]) {
    for (const data of cases) eqBytes(afskDemodulate(afskModulate(data, { noiseReduction })), data);
  }
  // NR actually changes the transmitted samples
  const a = parseWav(afskModulate(TEXT)).data;
  const b = parseWav(afskModulate(TEXT, { noiseReduction: "dolby-b" })).data;
  assert.ok(!a.equals(b));
});

test("AFSK limits and validation", () => {
  assert.throws(() => afskModulate(Buffer.alloc(AFSK_MAX_BYTES + 1)), /4096-byte/);
  assert.throws(() => afskModulate(Buffer.from("x"), { noiseReduction: "dbx" }), /unknown noiseReduction/);
  assert.throws(() => afskDemodulate(Buffer.from("not a wav file at all")), /RIFF/);
  const wav = afskModulate(Buffer.from("x"));
  const pcm = Buffer.from(wav);
  pcm.writeUInt16LE(1, 20);
  assert.throws(() => afskDemodulate(pcm), /format tag 1/);
  const rate = Buffer.from(wav);
  rate.writeUInt32LE(11025, 24);
  assert.throws(() => afskDemodulate(rate), /sample rate/);
  const silent = Buffer.from(wav);
  const info = parseWav(silent);
  info.data.fill(0xff);
  assert.throws(() => afskDemodulate(silent), /no carrier/);
});

// ───────────── AC-3-style frames ─────────────

test("AC-3 CRC-16 (0x8005) check value", () => {
  // CRC-16/UMTS (aka BUYPASS): poly 0x8005, init 0, no reflection → 0xFEE8 for "123456789"
  assert.equal(crc16Ac3(Buffer.from("123456789")), 0xfee8);
});

test("AC-3-style framing round trips and layout", () => {
  for (const [name, data] of [...SAMPLES, ["115", randBytes(115, 1)], ["116", randBytes(116, 2)], ["230", randBytes(230, 3)]]) {
    const f = ac3Frame(data);
    assert.equal(f.length, Math.max(1, Math.ceil(data.length / AC3_PAYLOAD_BYTES)) * AC3_FRAME_BYTES, name);
    for (let p = 0; p < f.length; p += AC3_FRAME_BYTES) assert.equal(f.readUInt16BE(p), 0x0b77);
    eqBytes(ac3Unframe(f), data);
  }
});

test("AC-3-style framing detects tampering", () => {
  const f = ac3Frame(randBytes(300, 9)); // 3 frames
  const flip = (i) => {
    const b = Buffer.from(f);
    b[i] ^= 0x10;
    return b;
  };
  assert.throws(() => ac3Unframe(flip(0)), /sync/);
  assert.throws(() => ac3Unframe(flip(40)), /CRC1/);
  assert.throws(() => ac3Unframe(flip(2)), /CRC1/);
  assert.throws(() => ac3Unframe(flip(100)), /CRC2/);
  assert.throws(() => ac3Unframe(flip(127)), /CRC2/);
  assert.throws(() => ac3Unframe(flip(128 + 60)), /frame 1: CRC1/);
  assert.throws(() => ac3Unframe(f.subarray(0, f.length - 1)), /whole number/);
  assert.throws(() => ac3Unframe(Buffer.alloc(0)), /no frames/);
  const dropped = Buffer.concat([f.subarray(0, 128), f.subarray(256)]);
  assert.throws(() => ac3Unframe(dropped), /sequence/);
  const reordered = Buffer.concat([f.subarray(128, 256), f.subarray(0, 128), f.subarray(256)]);
  assert.throws(() => ac3Unframe(reordered), /sequence/);
  assert.throws(() => ac3Unframe(f.subarray(0, 256)), /truncated/);
});

// ───────────── Full stack ─────────────

test("painful stack round trips with and without Dolby-B-style NR", () => {
  const cases = [Buffer.alloc(0), Buffer.from([7]), TEXT, randBytes(500, 55), Buffer.from(JSON.stringify({ a: 1, b: [1, 2, 3], c: "x".repeat(2000) }))];
  for (const noiseReduction of ["none", "dolby-b"]) {
    for (const data of cases) {
      const wav = painfulStackEncode(data, { noiseReduction });
      assert.equal(wav.readUInt16LE(20), 7);
      eqBytes(painfulStackDecode(wav), data);
    }
  }
});

test("painful stack reports its effective size limit", () => {
  assert.throws(() => painfulStackEncode(randBytes(3000, 66)), /Bell 202 limit/);
});

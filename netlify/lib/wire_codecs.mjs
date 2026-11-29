// API MYSTIFIER — Legacy Wire Encodings Division.
//
// Deliberately painful, but genuinely correct, transport encodings. Every codec
// here is a pure function on bytes (Uint8Array/Buffer in, Buffer out) with zero
// dependencies, so the ESB99 can shove a JSON payload through a 1977 file
// compressor, a deep-space error-correction code, a fake cinema-sound container
// and a 1976 telephone modem before handing it to a consumer who wanted REST.
//
//   lzwCompress / lzwDecompress          Unix `compress` .Z (LZW, 9..16 bit codes)
//   rsEncode / rsDecode                  Reed–Solomon RS(255,223) over GF(2^8)
//   ac3Frame / ac3Unframe                AC-3-*style* sync frames (not audio)
//   afskModulate / afskDemodulate        Bell 202 AFSK, G.711 μ-law RIFF/WAVE
//   painfulStackEncode / painfulStackDecode  all of the above, in that order

// ───────────────────────────── helpers ─────────────────────────────

function toBytes(input, what) {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  throw new TypeError(`${what}: expected a Uint8Array/Buffer, got ${input === null ? "null" : typeof input}`);
}

// ─────────────────────── 1. Reed–Solomon RS(255,223) ───────────────────────
//
// GF(2^8) with primitive polynomial x^8+x^4+x^3+x^2+1 (0x11D), α = 2.
// Generator g(x) = Π_{i=0}^{31} (x − α^i)   (first consecutive root fcr = 0).
// Systematic: codeword = data bytes followed by 32 parity bytes; the first
// transmitted byte is the coefficient of the highest power of x.
// Shortened last block: a block of L < 223 bytes is treated as 223−L virtual
// leading zeros (which are not transmitted), so it costs L + 32 bytes.
//
// Container: "RS255" (5 bytes) | original length uint32 BE | codewords...

export const RS_N = 255;
export const RS_K = 223;
export const RS_NSYM = RS_N - RS_K; // 32
export const RS_T = RS_NSYM / 2; // 16 correctable symbol errors per codeword
const RS_MAGIC = Buffer.from("RS255", "ascii");
const RS_HEADER = RS_MAGIC.length + 4;

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
}
const gfMul = (a, b) => (a === 0 || b === 0 ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]]);
const gfDiv = (a, b) => {
  if (b === 0) throw new Error("GF(256) division by zero");
  return a === 0 ? 0 : GF_EXP[GF_LOG[a] + 255 - GF_LOG[b]];
};
const gfPow = (e) => GF_EXP[((e % 255) + 255) % 255]; // α^e
// Evaluate polynomial given low→high coefficients at x.
function polyEvalLow(p, x) {
  let y = 0;
  for (let i = p.length - 1; i >= 0; i--) y = gfMul(y, x) ^ p[i];
  return y;
}

// Generator polynomial, high→low coefficients, monic (RS_GEN[0] = 1).
const RS_GEN = (() => {
  let g = [1];
  for (let i = 0; i < RS_NSYM; i++) {
    const next = new Array(g.length + 1).fill(0);
    const r = gfPow(i);
    for (let j = 0; j < g.length; j++) {
      next[j] ^= g[j];
      next[j + 1] ^= gfMul(g[j], r);
    }
    g = next;
  }
  return Uint8Array.from(g);
})();

function rsEncodeBlock(msg, out, outPos) {
  // LFSR division: parity = msg(x)·x^32 mod g(x).
  const par = new Uint8Array(RS_NSYM);
  for (let i = 0; i < msg.length; i++) {
    const fb = msg[i] ^ par[0];
    par.copyWithin(0, 1);
    par[RS_NSYM - 1] = 0;
    if (fb !== 0) for (let j = 0; j < RS_NSYM; j++) par[j] ^= gfMul(RS_GEN[j + 1], fb);
  }
  out.set(msg, outPos);
  out.set(par, outPos + msg.length);
}

function rsSyndromes(cw) {
  const s = new Uint8Array(RS_NSYM);
  let nonzero = false;
  for (let j = 0; j < RS_NSYM; j++) {
    const a = gfPow(j);
    let v = 0;
    for (let i = 0; i < cw.length; i++) v = gfMul(v, a) ^ cw[i];
    s[j] = v;
    if (v) nonzero = true;
  }
  return nonzero ? s : null;
}

// Correct one (possibly shortened) codeword in place; returns symbols fixed.
function rsCorrectBlock(cw, blockNo) {
  const S = rsSyndromes(cw);
  if (!S) return 0;
  const fail = (why) => new Error(`RS(255,223) codeword ${blockNo}: uncorrectable (${why}); more than ${RS_T} symbol errors`);
  // Berlekamp–Massey → error locator Λ(x), low→high.
  let C = [1];
  let B = [1];
  let L = 0;
  let m = 1;
  let b = 1;
  for (let n = 0; n < RS_NSYM; n++) {
    let d = S[n];
    for (let i = 1; i <= L; i++) d ^= gfMul(C[i] || 0, S[n - i]);
    if (d === 0) {
      m++;
      continue;
    }
    const coef = gfDiv(d, b);
    const T = C.slice();
    const need = B.length + m;
    while (C.length < need) C.push(0);
    for (let i = 0; i < B.length; i++) C[i + m] ^= gfMul(coef, B[i]);
    if (2 * L <= n) {
      L = n + 1 - L;
      B = T;
      b = d;
      m = 1;
    } else m++;
  }
  while (C.length > 1 && C[C.length - 1] === 0) C.pop();
  const lambda = C;
  if (L > RS_T || lambda.length - 1 !== L) throw fail(`error locator degree ${lambda.length - 1}`);
  // Chien search over transmitted positions only (virtual padding excluded).
  const n = cw.length;
  const positions = [];
  for (let i = 0; i < n; i++) {
    const e = n - 1 - i; // power of x for array index i
    if (polyEvalLow(lambda, gfPow(-e)) === 0) positions.push(i);
  }
  if (positions.length !== L) throw fail(`Chien search found ${positions.length} roots for a degree-${L} locator`);
  // Forney: Ω(x) = S(x)Λ(x) mod x^32 ; e_k = X_k^(1−fcr) Ω(X_k⁻¹) / Λ'(X_k⁻¹), fcr = 0.
  const omega = new Uint8Array(RS_NSYM);
  for (let i = 0; i < RS_NSYM; i++) {
    let v = 0;
    for (let j = 0; j <= i && j < lambda.length; j++) v ^= gfMul(lambda[j], S[i - j]);
    omega[i] = v;
  }
  const dLambda = []; // formal derivative: odd terms survive in characteristic 2
  for (let i = 1; i < lambda.length; i++) dLambda.push(i & 1 ? lambda[i] : 0);
  for (const i of positions) {
    const e = n - 1 - i;
    const X = gfPow(e);
    const Xinv = gfPow(-e);
    const den = polyEvalLow(dLambda, Xinv);
    if (den === 0) throw fail("Forney denominator is zero");
    cw[i] ^= gfMul(X, gfDiv(polyEvalLow(omega, Xinv), den));
  }
  if (rsSyndromes(cw)) throw fail("residual syndrome after correction");
  return L;
}

function rsBlockSizes(len) {
  const sizes = [];
  for (let off = 0; off < len; off += RS_K) sizes.push(Math.min(RS_K, len - off));
  return sizes;
}

export function rsEncode(bytes) {
  const src = toBytes(bytes, "rsEncode");
  if (src.length > 0xffffffff) throw new Error("rsEncode: input exceeds the uint32 length field");
  const sizes = rsBlockSizes(src.length);
  const out = Buffer.alloc(RS_HEADER + src.length + sizes.length * RS_NSYM);
  RS_MAGIC.copy(out, 0);
  out.writeUInt32BE(src.length, RS_MAGIC.length);
  let inPos = 0;
  let outPos = RS_HEADER;
  for (const k of sizes) {
    rsEncodeBlock(src.subarray(inPos, inPos + k), out, outPos);
    inPos += k;
    outPos += k + RS_NSYM;
  }
  return out;
}

export function rsDecode(bytes) {
  const src = toBytes(bytes, "rsDecode");
  if (src.length < RS_HEADER) throw new Error(`rsDecode: ${src.length} bytes is shorter than the ${RS_HEADER}-byte RS255 header`);
  if (!Buffer.from(src.subarray(0, RS_MAGIC.length)).equals(RS_MAGIC)) throw new Error('rsDecode: bad magic (expected "RS255")');
  const len = Buffer.from(src.buffer, src.byteOffset, src.length).readUInt32BE(RS_MAGIC.length);
  const expected = RS_HEADER + len + Math.ceil(len / RS_K) * RS_NSYM;
  if (src.length !== expected) {
    throw new Error(`rsDecode: header declares ${len} data bytes (${expected} bytes total) but got ${src.length} bytes`);
  }
  const sizes = rsBlockSizes(len);
  const data = Buffer.alloc(len);
  let pos = RS_HEADER;
  let outPos = 0;
  let corrected = 0;
  sizes.forEach((k, blockNo) => {
    const cw = Uint8Array.from(src.subarray(pos, pos + k + RS_NSYM));
    corrected += rsCorrectBlock(cw, blockNo);
    data.set(cw.subarray(0, k), outPos);
    pos += k + RS_NSYM;
    outPos += k;
  });
  return { data, corrected };
}

// ─────────────────────── 2. LZW — Unix compress(1) .Z ───────────────────────
//
// Header 1F 9D, flags byte = 0x80 (block mode) | maxbits. Codes are packed
// LSB-first, starting at 9 bits. Code 256 is CLEAR (block mode), first free
// entry is 257. The famous quirk: every time the code width changes (or a CLEAR
// is processed) the bit stream is padded up to a multiple of n_bits*8 bits,
// measured from where the current width started, because the original
// implementation wrote codes in groups of eight and flushed whole groups.
// When the dictionary fills (65536 entries) we emit CLEAR and start over.

const LZW_MAGIC0 = 0x1f;
const LZW_MAGIC1 = 0x9d;
const LZW_BLOCK_MODE = 0x80;
const LZW_MAXBITS = 16;
const LZW_CLEAR = 256;
const LZW_FIRST = 257;
export const LZW_MAX_OUTPUT = 8 * 1024 * 1024;

export function lzwCompress(bytes) {
  const src = toBytes(bytes, "lzwCompress");
  const maxmax = 1 << LZW_MAXBITS;
  const out = [LZW_MAGIC0, LZW_MAGIC1, LZW_BLOCK_MODE | LZW_MAXBITS];
  if (src.length === 0) return Buffer.from(out);
  let acc = 0;
  let nacc = 0;
  let bitPos = 0; // bits written after the 3-byte header
  let segStart = 0;
  let nBits = 9;
  let maxcode = (1 << nBits) - 1;
  let freeEnt = LZW_FIRST;
  let dict = new Map();
  const putBits = (code, n) => {
    acc |= code << nacc;
    nacc += n;
    bitPos += n;
    while (nacc >= 8) {
      out.push(acc & 0xff);
      acc >>>= 8;
      nacc -= 8;
    }
  };
  const padSegment = () => {
    const group = nBits * 8;
    const rem = (bitPos - segStart) % group;
    if (rem) {
      let pad = group - rem;
      while (pad > 0) {
        const k = Math.min(pad, 16);
        putBits(0, k);
        pad -= k;
      }
    }
    segStart = bitPos;
  };
  // Mirrors compress.c output(): width bump check happens after writing the
  // code, using free_ent *before* the new dictionary entry is added.
  const output = (code, clear) => {
    putBits(code, nBits);
    if (clear) {
      padSegment();
      nBits = 9;
      maxcode = (1 << nBits) - 1;
    } else if (freeEnt > maxcode) {
      padSegment();
      nBits++;
      maxcode = nBits === LZW_MAXBITS ? maxmax : (1 << nBits) - 1;
    }
  };
  let ent = src[0];
  for (let i = 1; i < src.length; i++) {
    const c = src[i];
    const key = ent * 256 + c;
    const hit = dict.get(key);
    if (hit !== undefined) {
      ent = hit;
      continue;
    }
    output(ent, false);
    ent = c;
    if (freeEnt < maxmax) dict.set(key, freeEnt++);
    else {
      dict = new Map();
      freeEnt = LZW_FIRST;
      output(LZW_CLEAR, true);
    }
  }
  output(ent, false);
  if (nacc > 0) out.push(acc & 0xff);
  return Buffer.from(out);
}

// opts.stats (optional object) receives { clears, maxBitsReached } for diagnostics.
export function lzwDecompress(bytes, { maxOutput = LZW_MAX_OUTPUT, stats } = {}) {
  const src = toBytes(bytes, "lzwDecompress");
  if (src.length < 3) throw new Error(`lzwDecompress: ${src.length} bytes is too short for a .Z header`);
  if (src[0] !== LZW_MAGIC0 || src[1] !== LZW_MAGIC1) throw new Error("lzwDecompress: bad magic (expected 1F 9D, Unix compress)");
  const flags = src[2];
  if (flags & 0x60) throw new Error(`lzwDecompress: reserved flag bits set (0x${flags.toString(16)})`);
  const maxbits = flags & 0x1f;
  if (maxbits < 9 || maxbits > 16) throw new Error(`lzwDecompress: maxbits ${maxbits} outside 9..16`);
  const blockMode = (flags & LZW_BLOCK_MODE) !== 0;
  const maxmax = 1 << maxbits;
  const prefix = new Int32Array(maxmax);
  const suffix = new Uint8Array(maxmax);
  const stack = new Uint8Array(maxmax + 1);
  const totalBits = (src.length - 3) * 8;
  let out = Buffer.alloc(Math.min(maxOutput, Math.max(1024, src.length * 4)));
  let outLen = 0;
  const emit = (b) => {
    if (outLen >= out.length) {
      if (outLen >= maxOutput) throw new Error(`lzwDecompress: output exceeds ${maxOutput} bytes (decompression bomb guard)`);
      const bigger = Buffer.alloc(Math.min(maxOutput, out.length * 2));
      out.copy(bigger, 0, 0, outLen);
      out = bigger;
    }
    out[outLen++] = b;
  };
  const readCode = (pos, n) => {
    let v = 0;
    for (let k = 0; k < n; k += 8 - ((pos + k) & 7)) {
      const p = pos + k;
      const take = Math.min(8 - (p & 7), n - k);
      v |= ((src[3 + (p >> 3)] >> (p & 7)) & ((1 << take) - 1)) << k;
    }
    return v;
  };
  let pos = 0;
  let segStart = 0;
  let nBits = 9;
  let maxcode = (1 << nBits) - 1;
  let freeEnt = blockMode ? LZW_FIRST : 256;
  let oldcode = -1;
  let finchar = 0;
  const padSegment = () => {
    const group = nBits * 8;
    const rem = (pos - segStart) % group;
    if (rem) pos += group - rem;
    segStart = pos;
  };
  for (;;) {
    if (freeEnt > maxcode && nBits < maxbits) {
      padSegment();
      nBits++;
      maxcode = nBits === maxbits ? maxmax : (1 << nBits) - 1;
      if (stats) stats.maxBitsReached = Math.max(stats.maxBitsReached || 9, nBits);
    }
    if (pos + nBits > totalBits) break;
    let code = readCode(pos, nBits);
    pos += nBits;
    if (oldcode === -1) {
      if (code >= 256) throw new Error(`lzwDecompress: first code ${code} is not a literal`);
      finchar = code;
      oldcode = code;
      emit(code);
      continue;
    }
    if (code === LZW_CLEAR && blockMode) {
      if (stats) stats.clears = (stats.clears || 0) + 1;
      freeEnt = LZW_FIRST - 1;
      padSegment();
      nBits = 9;
      maxcode = (1 << nBits) - 1;
      continue;
    }
    const incode = code;
    let sp = 0;
    if (code >= freeEnt) {
      if (code > freeEnt) throw new Error(`lzwDecompress: corrupt input, code ${code} > next free entry ${freeEnt}`);
      stack[sp++] = finchar; // KwKwK
      code = oldcode;
    }
    while (code >= 256) {
      stack[sp++] = suffix[code];
      code = prefix[code];
    }
    finchar = code;
    stack[sp++] = code;
    while (sp > 0) emit(stack[--sp]);
    if (freeEnt < maxmax) {
      prefix[freeEnt] = oldcode;
      suffix[freeEnt] = finchar;
      freeEnt++;
    }
    oldcode = incode;
  }
  return Buffer.from(out.subarray(0, outLen));
}

// ─────────────────────── 3. AC-3-style sync frames ───────────────────────
//
// NOT AC-3 audio: a container that borrows AC-3's framing so it looks right in
// a hex dump. Fixed 128-byte frames = 64 16-bit words, which is the real AC-3
// frame size for fscod 00 (48 kHz) / frmsizecod 0 (32 kbit/s). The 5/8 point
// is (64>>1)+(64>>3) = 40 words = byte 80, as in the AC-3 spec.
//
//   off  size  field
//   0    2     syncword 0x0B77
//   2    2     CRC1 = CRC-16 (poly 0x8005, MSB-first, init 0) over bytes 4..79
//   4    1     fscod(2 bits)=00 | frmsizecod(6 bits)=000000   → 0x00
//   5    1     bsid(5 bits)=8  | bsmod(3 bits)=0             → 0x40
//   6    2     frame sequence number, uint16 BE (0,1,2,…; wraps)
//   8    1     payload length in this frame (0..115)
//   9    1     flags: 0x01 = final frame, others reserved (0)
//   10   116   payload (115 bytes max at 10..124, zero padded) + 1 reserved 0
//   126  2     CRC2 = CRC-16 (same) over bytes 80..125
//
// (Real AC-3 chooses CRC1 so the residue over words 1..5/8 is zero and CRC2
// covers the whole remainder; we store plain CRCs over explicit ranges.)
// Empty input → a single final frame with length 0.

export const AC3_FRAME_BYTES = 128;
export const AC3_FIVE_EIGHTHS = ((AC3_FRAME_BYTES / 2) >> 1) * 2 + ((AC3_FRAME_BYTES / 2) >> 3) * 2; // 80
export const AC3_PAYLOAD_BYTES = 115;
const AC3_PAYLOAD_OFF = 10;
const AC3_SYNC = 0x0b77;

const CRC16_8005 = (() => {
  const t = new Uint16Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i << 8;
    for (let k = 0; k < 8; k++) c = c & 0x8000 ? ((c << 1) ^ 0x8005) & 0xffff : (c << 1) & 0xffff;
    t[i] = c;
  }
  return t;
})();
export function crc16Ac3(bytes) {
  let crc = 0;
  for (let i = 0; i < bytes.length; i++) crc = ((crc << 8) & 0xffff) ^ CRC16_8005[((crc >> 8) ^ bytes[i]) & 0xff];
  return crc;
}

export function ac3Frame(bytes) {
  const src = toBytes(bytes, "ac3Frame");
  const nFrames = Math.max(1, Math.ceil(src.length / AC3_PAYLOAD_BYTES));
  const out = Buffer.alloc(nFrames * AC3_FRAME_BYTES);
  for (let f = 0; f < nFrames; f++) {
    const fr = out.subarray(f * AC3_FRAME_BYTES, (f + 1) * AC3_FRAME_BYTES);
    const chunk = src.subarray(f * AC3_PAYLOAD_BYTES, (f + 1) * AC3_PAYLOAD_BYTES);
    fr.writeUInt16BE(AC3_SYNC, 0);
    fr[4] = 0x00;
    fr[5] = 0x40;
    fr.writeUInt16BE(f & 0xffff, 6);
    fr[8] = chunk.length;
    fr[9] = f === nFrames - 1 ? 0x01 : 0x00;
    fr.set(chunk, AC3_PAYLOAD_OFF);
    fr.writeUInt16BE(crc16Ac3(fr.subarray(4, AC3_FIVE_EIGHTHS)), 2);
    fr.writeUInt16BE(crc16Ac3(fr.subarray(AC3_FIVE_EIGHTHS, AC3_FRAME_BYTES - 2)), AC3_FRAME_BYTES - 2);
  }
  return out;
}

export function ac3Unframe(bytes) {
  const src = Buffer.from(toBytes(bytes, "ac3Unframe"));
  if (src.length === 0) throw new Error("ac3Unframe: no frames (an empty payload is still one sync frame)");
  if (src.length % AC3_FRAME_BYTES) {
    throw new Error(`ac3Unframe: ${src.length} bytes is not a whole number of ${AC3_FRAME_BYTES}-byte sync frames`);
  }
  const nFrames = src.length / AC3_FRAME_BYTES;
  const parts = [];
  for (let f = 0; f < nFrames; f++) {
    const fr = src.subarray(f * AC3_FRAME_BYTES, (f + 1) * AC3_FRAME_BYTES);
    const where = `ac3Unframe: frame ${f}`;
    const sync = fr.readUInt16BE(0);
    if (sync !== AC3_SYNC) throw new Error(`${where}: lost sync (syncword 0x${sync.toString(16).padStart(4, "0")}, expected 0x0b77)`);
    const crc1 = crc16Ac3(fr.subarray(4, AC3_FIVE_EIGHTHS));
    if (crc1 !== fr.readUInt16BE(2)) throw new Error(`${where}: CRC1 mismatch over first 5/8 (computed 0x${crc1.toString(16)}, stored 0x${fr.readUInt16BE(2).toString(16)})`);
    const crc2 = crc16Ac3(fr.subarray(AC3_FIVE_EIGHTHS, AC3_FRAME_BYTES - 2));
    if (crc2 !== fr.readUInt16BE(AC3_FRAME_BYTES - 2)) throw new Error(`${where}: CRC2 mismatch over last 3/8 (computed 0x${crc2.toString(16)}, stored 0x${fr.readUInt16BE(AC3_FRAME_BYTES - 2).toString(16)})`);
    if (fr[4] !== 0x00 || fr[5] !== 0x40) throw new Error(`${where}: unsupported fscod/frmsizecod/bsid (0x${fr[4].toString(16)} 0x${fr[5].toString(16)})`);
    const seq = fr.readUInt16BE(6);
    if (seq !== (f & 0xffff)) throw new Error(`${where}: sequence number ${seq}, expected ${f & 0xffff} (dropped or reordered frame)`);
    const len = fr[8];
    if (len > AC3_PAYLOAD_BYTES) throw new Error(`${where}: payload length ${len} exceeds ${AC3_PAYLOAD_BYTES}`);
    const flags = fr[9];
    if (flags & ~0x01) throw new Error(`${where}: reserved flag bits set (0x${flags.toString(16)})`);
    const final = (flags & 0x01) !== 0;
    if (final !== (f === nFrames - 1)) throw new Error(`${where}: ${final ? "final flag before the last frame" : "last frame lacks the final flag (truncated stream)"}`);
    if (!final && len !== AC3_PAYLOAD_BYTES) throw new Error(`${where}: short payload (${len}) in a non-final frame`);
    parts.push(fr.subarray(AC3_PAYLOAD_OFF, AC3_PAYLOAD_OFF + len));
  }
  return Buffer.concat(parts);
}

// ─────────────────────── 4. G.711 μ-law ───────────────────────

const ULAW_BIAS = 0x84;
const ULAW_CLIP = 32635;

export function linearToUlaw(sample) {
  let s = Math.max(-32768, Math.min(32767, Math.round(sample)));
  const sign = s < 0 ? 0x80 : 0;
  if (sign) s = -s;
  if (s > ULAW_CLIP) s = ULAW_CLIP;
  s += ULAW_BIAS;
  let exponent = 7;
  for (let mask = 0x4000; (s & mask) === 0 && exponent > 0; mask >>= 1) exponent--;
  const mantissa = (s >> (exponent + 3)) & 0x0f;
  return ~(sign | (exponent << 4) | mantissa) & 0xff;
}

export function ulawToLinear(u) {
  const v = ~u & 0xff;
  const exponent = (v >> 4) & 0x07;
  const mag = (((v & 0x0f) << 3) + ULAW_BIAS) << exponent;
  return v & 0x80 ? ULAW_BIAS - mag : mag - ULAW_BIAS;
}
const ULAW_DECODE = Int16Array.from({ length: 256 }, (_, i) => ulawToLinear(i));

// ─────────────────────── 5. Bell 202 AFSK in a μ-law WAV ───────────────────────
//
// 1200 baud, mark (1) = 1200 Hz, space (0) = 2200 Hz, continuous phase,
// 8000 samples/s (6⅔ samples per bit: bit i spans samples
// round(i·20/3)..round((i+1)·20/3)). Async framing per byte: start bit (space),
// 8 data bits LSB first, stop bit (mark). 30 mark bits of preamble, 10 of
// postamble. Output is RIFF/WAVE, WAVE_FORMAT_MULAW (tag 7), mono, 8 bit:
//   "RIFF" size "WAVE" | "fmt " (18 bytes, cbSize 0) | "fact" (4) |
//   ["nrsy" noise-reduction marker] | "data"
//
// noiseReduction: "dolby-b" applies a Dolby-B-style (unofficial emulation)
// level-dependent high-frequency pre-emphasis: y[n] = x[n] + a[n]·(x[n]−x[n−1])
// where a[n] = A_MAX·max(0, 1 − env/THRESH) and env is a peak follower over
// the *already quantized, transmitted* samples, so the receiver derives the
// identical a[n] from what it hears and applies the inverse
// x[n] = (y[n] + a[n]·x[n−1]) / (1 + a[n]) (exact up to μ-law quantization). This is not Dolby's algorithm;
// Dolby is a trademark of Dolby Laboratories and has nothing to do with this.

export const AFSK_SAMPLE_RATE = 8000;
export const AFSK_BAUD = 1200;
export const AFSK_MARK_HZ = 1200;
export const AFSK_SPACE_HZ = 2200;
export const AFSK_MAX_BYTES = 4096;
const AFSK_PREAMBLE_BITS = 30;
const AFSK_POSTAMBLE_BITS = 10;
const AFSK_AMPLITUDE = 0.45 * 32767;
const SPB = AFSK_SAMPLE_RATE / AFSK_BAUD; // 6.666…
const bitStart = (i) => Math.round(i * SPB);

const NR_TAG = "NRB1";
const NR_DESC = "Dolby-B-style (unofficial emulation) HF pre-emphasis; not a Dolby product";
// float32-exact so the values stored in the "nrsy" chunk are bit-identical to those used.
const NR_PARAMS = { aMax: Math.fround(0.8), thresh: Math.fround(0.9 * 32767), decay: Math.fround(0.995) };
const NR_MODES = new Set(["none", "dolby-b"]);

function nrGain(env, p) {
  return p.aMax * Math.max(0, 1 - env / p.thresh);
}

function riffChunk(id, body) {
  const head = Buffer.alloc(8);
  head.write(id, 0, 4, "ascii");
  head.writeUInt32LE(body.length, 4);
  return body.length & 1 ? Buffer.concat([head, body, Buffer.alloc(1)]) : Buffer.concat([head, body]);
}

export function afskModulate(bytes, { noiseReduction = "none" } = {}) {
  const src = toBytes(bytes, "afskModulate");
  if (!NR_MODES.has(noiseReduction)) throw new Error(`afskModulate: unknown noiseReduction "${noiseReduction}" (use "none" or "dolby-b")`);
  if (src.length > AFSK_MAX_BYTES) {
    throw new Error(`afskModulate: ${src.length} bytes exceeds the ${AFSK_MAX_BYTES}-byte Bell 202 session limit (that would be ${Math.round((src.length * 10) / AFSK_BAUD)} s of modem audio)`);
  }
  const bits = [];
  for (let i = 0; i < AFSK_PREAMBLE_BITS; i++) bits.push(1);
  for (const b of src) {
    bits.push(0);
    for (let k = 0; k < 8; k++) bits.push((b >> k) & 1);
    bits.push(1);
  }
  for (let i = 0; i < AFSK_POSTAMBLE_BITS; i++) bits.push(1);
  const nSamples = bitStart(bits.length);
  const pcm = new Float64Array(nSamples);
  let phase = 0;
  for (let i = 0; i < bits.length; i++) {
    const step = (2 * Math.PI * (bits[i] ? AFSK_MARK_HZ : AFSK_SPACE_HZ)) / AFSK_SAMPLE_RATE;
    for (let n = bitStart(i); n < bitStart(i + 1); n++) {
      pcm[n] = AFSK_AMPLITUDE * Math.sin(phase);
      phase += step;
      if (phase > 2 * Math.PI) phase -= 2 * Math.PI;
    }
  }
  const data = Buffer.alloc(nSamples);
  if (noiseReduction === "dolby-b") {
    const p = NR_PARAMS;
    let env = 0;
    let prev = 0;
    for (let n = 0; n < nSamples; n++) {
      const a = nrGain(env, p);
      const y = pcm[n] + a * (pcm[n] - prev);
      prev = pcm[n];
      const u = linearToUlaw(y);
      data[n] = u;
      env = Math.max(Math.abs(ULAW_DECODE[u]), env * p.decay);
    }
  } else {
    for (let n = 0; n < nSamples; n++) data[n] = linearToUlaw(pcm[n]);
  }
  const fmt = Buffer.alloc(18);
  fmt.writeUInt16LE(7, 0); // WAVE_FORMAT_MULAW
  fmt.writeUInt16LE(1, 2); // mono
  fmt.writeUInt32LE(AFSK_SAMPLE_RATE, 4);
  fmt.writeUInt32LE(AFSK_SAMPLE_RATE, 8); // byte rate
  fmt.writeUInt16LE(1, 12); // block align
  fmt.writeUInt16LE(8, 14); // bits per sample
  fmt.writeUInt16LE(0, 16); // cbSize
  const fact = Buffer.alloc(4);
  fact.writeUInt32LE(nSamples, 0);
  const chunks = [riffChunk("fmt ", fmt), riffChunk("fact", fact)];
  if (noiseReduction === "dolby-b") {
    const nr = Buffer.alloc(16);
    nr.write(NR_TAG, 0, 4, "ascii");
    nr.writeFloatLE(NR_PARAMS.aMax, 4);
    nr.writeFloatLE(NR_PARAMS.thresh, 8);
    nr.writeFloatLE(NR_PARAMS.decay, 12);
    chunks.push(riffChunk("nrsy", Buffer.concat([nr, Buffer.from(NR_DESC + "\0", "ascii")])));
  }
  chunks.push(riffChunk("data", data));
  const body = Buffer.concat([Buffer.from("WAVE", "ascii"), ...chunks]);
  const head = Buffer.alloc(8);
  head.write("RIFF", 0, 4, "ascii");
  head.writeUInt32LE(body.length, 4);
  return Buffer.concat([head, body]);
}

export function parseWav(wavBytes) {
  const u8 = toBytes(wavBytes, "parseWav");
  const buf = Buffer.from(u8.buffer, u8.byteOffset, u8.length); // view, no copy
  if (buf.length < 12 || buf.toString("ascii", 0, 4) !== "RIFF" || buf.toString("ascii", 8, 12) !== "WAVE") {
    throw new Error("WAV: not a RIFF/WAVE file");
  }
  const riffEnd = Math.min(buf.length, 8 + buf.readUInt32LE(4));
  const chunks = new Map();
  for (let p = 12; p + 8 <= riffEnd; ) {
    const id = buf.toString("ascii", p, p + 4);
    const size = buf.readUInt32LE(p + 4);
    if (p + 8 + size > riffEnd) throw new Error(`WAV: chunk "${id}" overruns the RIFF container`);
    if (!chunks.has(id)) chunks.set(id, buf.subarray(p + 8, p + 8 + size));
    p += 8 + size + (size & 1);
  }
  const fmt = chunks.get("fmt ");
  if (!fmt || fmt.length < 16) throw new Error('WAV: missing or short "fmt " chunk');
  const info = {
    formatTag: fmt.readUInt16LE(0),
    channels: fmt.readUInt16LE(2),
    sampleRate: fmt.readUInt32LE(4),
    bitsPerSample: fmt.readUInt16LE(14),
    chunks,
    data: chunks.get("data"),
  };
  if (!info.data) throw new Error('WAV: missing "data" chunk');
  return info;
}

function bitEnergies(x, s, e) {
  let mi = 0, mq = 0, si = 0, sq = 0;
  const wm = (2 * Math.PI * AFSK_MARK_HZ) / AFSK_SAMPLE_RATE;
  const ws = (2 * Math.PI * AFSK_SPACE_HZ) / AFSK_SAMPLE_RATE;
  const lo = Math.max(0, Math.round(s));
  const hi = Math.min(x.length, Math.round(e));
  for (let n = lo; n < hi; n++) {
    const v = x[n];
    mi += v * Math.cos(wm * n);
    mq += v * Math.sin(wm * n);
    si += v * Math.cos(ws * n);
    sq += v * Math.sin(ws * n);
  }
  return [mi * mi + mq * mq, si * si + sq * sq];
}

export function afskDemodulate(wavBytes) {
  return demodulateDetailed(wavBytes).data;
}

function demodulateDetailed(wavBytes) {
  const wav = parseWav(wavBytes);
  if (wav.formatTag !== 7) throw new Error(`afskDemodulate: WAV format tag ${wav.formatTag}, expected 7 (G.711 μ-law)`);
  if (wav.channels !== 1) throw new Error(`afskDemodulate: ${wav.channels} channels, Bell 202 is mono`);
  if (wav.sampleRate !== AFSK_SAMPLE_RATE) throw new Error(`afskDemodulate: sample rate ${wav.sampleRate} Hz, expected ${AFSK_SAMPLE_RATE}`);
  if (wav.bitsPerSample !== 8) throw new Error(`afskDemodulate: ${wav.bitsPerSample} bits/sample, μ-law is 8`);
  const u = wav.data;
  const x = new Float64Array(u.length);
  for (let n = 0; n < u.length; n++) x[n] = ULAW_DECODE[u[n]];
  let noiseReduction = "none";
  const nr = wav.chunks.get("nrsy");
  if (nr) {
    if (nr.length < 16 || nr.toString("ascii", 0, 4) !== NR_TAG) throw new Error('afskDemodulate: unrecognised "nrsy" noise-reduction chunk');
    const p = { aMax: nr.readFloatLE(4), thresh: nr.readFloatLE(8), decay: nr.readFloatLE(12) };
    if (!(p.aMax >= 0 && p.aMax < 4 && p.thresh > 0 && p.decay > 0 && p.decay < 1)) throw new Error('afskDemodulate: implausible "nrsy" parameters');
    // Invert the Dolby-B-style (unofficial emulation) pre-emphasis.
    let env = 0;
    let prev = 0;
    for (let n = 0; n < x.length; n++) {
      const y = x[n];
      const a = nrGain(env, p);
      env = Math.max(Math.abs(y), env * p.decay);
      x[n] = (y + a * prev) / (1 + a);
      prev = x[n];
    }
    noiseReduction = "dolby-b";
  }
  let peak = 0;
  for (let n = 0; n < x.length; n++) peak = Math.max(peak, Math.abs(x[n]));
  if (peak < 500) throw new Error("afskDemodulate: no carrier (signal level too low)");

  // Bit decision: non-coherent correlation (I/Q energy) at mark vs space.
  const isMark = (t0, j) => {
    const [m, s] = bitEnergies(x, t0 + j * SPB, t0 + (j + 1) * SPB);
    return m >= s;
  };
  // Find the first start bit: coarse scan in 1-sample steps for a space window.
  let coarse = -1;
  for (let n = 0; n + SPB <= x.length; n++) {
    const [m, s] = bitEnergies(x, n, n + SPB);
    if (s > 2 * m) {
      coarse = n;
      break;
    }
  }
  if (coarse < 0) return { data: Buffer.alloc(0), noiseReduction };
  // Fine timing: choose the edge (1/3-sample steps) maximising decision contrast
  // over a few preamble bits and the first few characters.
  let best = coarse;
  let bestScore = -Infinity;
  for (let t = coarse - SPB; t <= coarse + SPB; t += 1 / 3) {
    let score = 0;
    for (let j = -6; j < 30; j++) {
      if (t + j * SPB < 0 || t + (j + 1) * SPB > x.length) continue;
      const [m, s] = bitEnergies(x, t + j * SPB, t + (j + 1) * SPB);
      score += Math.abs(m - s) / (m + s + 1e-9);
    }
    if (score > bestScore) {
      bestScore = score;
      best = t;
    }
  }
  // Bit j of the stream (j = 0 is the first start bit) spans t0 + j·SPB.
  const t0 = best;
  const totalBits = Math.floor((x.length - t0) / SPB);
  const out = [];
  for (let j = 0; j + 10 <= totalBits; ) {
    if (isMark(t0, j)) {
      j++; // idle / mark hold
      continue;
    }
    let b = 0;
    for (let k = 0; k < 8; k++) if (isMark(t0, j + 1 + k)) b |= 1 << k;
    if (!isMark(t0, j + 9)) throw new Error(`afskDemodulate: framing error at bit ${j} (stop bit is space), character ${out.length}`);
    out.push(b);
    j += 10;
  }
  return { data: Buffer.from(out), noiseReduction };
}

// ─────────────────────── 6. The full painful stack ───────────────────────
//
// encode: LZW (.Z) → RS(255,223) → AC-3-style frames → Bell 202 μ-law WAV
// decode: the reverse. Note: AC-3 CRCs are checked before RS decoding, so any
// line error is rejected by the frame CRC before RS gets to fix it — exactly
// the kind of layering an enterprise architecture board would approve.

export function painfulStackEncode(bytes, { noiseReduction = "none" } = {}) {
  const src = toBytes(bytes, "painfulStackEncode");
  const framed = ac3Frame(rsEncode(lzwCompress(src)));
  if (framed.length > AFSK_MAX_BYTES) {
    throw new Error(
      `painfulStackEncode: ${src.length} input bytes became ${framed.length} bytes after LZW+RS+AC-3 framing, ` +
        `over the ${AFSK_MAX_BYTES}-byte Bell 202 limit (incompressible input tops out around 2390 bytes)`
    );
  }
  return afskModulate(framed, { noiseReduction });
}

export function painfulStackDecode(bytes) {
  const framed = afskDemodulate(toBytes(bytes, "painfulStackDecode"));
  return lzwDecompress(rsDecode(ac3Unframe(framed)).data);
}

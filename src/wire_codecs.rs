//! **Legacy Wire Encodings Division** — Rust port of `netlify/lib/wire_codecs.mjs`.
//!
//! Deliberately painful, but genuinely correct, transport encodings. Every codec is a
//! pure function on bytes with zero dependencies (`std` only) and byte-for-byte the same
//! wire format as the JavaScript reference:
//!
//! - [`lzw_compress`] / [`lzw_decompress`] — Unix `compress(1)` `.Z` (LZW, 9..16-bit codes)
//! - [`rs_encode`] / [`rs_decode`] — Reed–Solomon RS(255,223) over GF(2^8)/0x11D, fcr = 0
//! - [`ac3_frame`] / [`ac3_unframe`] — AC-3-*style* 128-byte sync frames (not audio)
//! - [`afsk_modulate`] / [`afsk_demodulate`] — Bell 202 AFSK in a G.711 μ-law RIFF/WAVE
//! - [`painful_stack_encode`] / [`painful_stack_decode`] — LZW → RS → AC-3 → AFSK
//!
//! Decoders never panic on hostile input: every length that comes off the wire is
//! bounds-checked (in `u64` where it is summed) before it is used to slice or allocate.
//!
//! Floating point: the modulator mirrors the JS evaluation order exactly, uses
//! `Math.round` semantics (ties toward +∞) and a pure-Rust fdlibm `sin`/`cos`, so the
//! output is deterministic on every platform. V8's `Math.sin` can differ from it by one
//! ulp, but samples are quantised to integers (the nearest pre-rounding value observed
//! sits ~1e-3 away from a .5 boundary) and then to 8-bit μ-law, so the WAV bytes are
//! identical to the JS output on every input tested (see the fixture tests below).

// ───────────────────────────── shared helpers ─────────────────────────────

/// JavaScript `Math.round`: nearest integer, ties toward +∞.
fn js_round(x: f64) -> f64 {
    if !x.is_finite() {
        return x;
    }
    let f = x.floor();
    if x - f >= 0.5 {
        f + 1.0
    } else {
        f
    }
}

fn be16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}
fn le16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn lef32(b: &[u8], off: usize) -> f32 {
    f32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
/// Node's `buf.toString("ascii")` clears the high bit of every byte; compare the same way.
fn ascii_eq(b: &[u8], id: &[u8]) -> bool {
    b.len() == id.len() && b.iter().zip(id).all(|(x, y)| x & 0x7f == *y)
}

// ─────────────────── fdlibm sin/cos (deterministic, ≤1 ulp) ───────────────────

fn hi_word(x: f64) -> i32 {
    (x.to_bits() >> 32) as u32 as i32
}
const fn words(h: u32, l: u32) -> f64 {
    f64::from_bits(((h as u64) << 32) | l as u64)
}

fn kernel_sin(x: f64, y: f64, iy: bool) -> f64 {
    const S1: f64 = words(0xBFC55555, 0x55555549);
    const S2: f64 = words(0x3F811111, 0x1110F8A6);
    const S3: f64 = words(0xBF2A01A0, 0x19C161D5);
    const S4: f64 = words(0x3EC71DE3, 0x57B1FE7D);
    const S5: f64 = words(0xBE5AE5E6, 0x8A2B9CEB);
    const S6: f64 = words(0x3DE5D93A, 0x5ACFD57C);
    if hi_word(x) & 0x7fff_ffff < 0x3e40_0000 && (x as i32) == 0 {
        return x;
    }
    let z = x * x;
    let v = z * x;
    let r = S2 + z * (S3 + z * (S4 + z * (S5 + z * S6)));
    if !iy {
        x + v * (S1 + z * r)
    } else {
        x - ((z * (0.5 * y - v * r) - y) - v * S1)
    }
}

fn kernel_cos(x: f64, y: f64) -> f64 {
    const C1: f64 = words(0x3FA55555, 0x5555554C);
    const C2: f64 = words(0xBF56C16C, 0x16C15177);
    const C3: f64 = words(0x3EFA01A0, 0x19CB1590);
    const C4: f64 = words(0xBE927E4F, 0x809C52AD);
    const C5: f64 = words(0x3E21EE9E, 0xBDB4B1C4);
    const C6: f64 = words(0xBDA8FAE9, 0xBE8838D4);
    let ix = hi_word(x) & 0x7fff_ffff;
    if ix < 0x3e40_0000 && (x as i32) == 0 {
        return 1.0;
    }
    let z = x * x;
    let r = z * (C1 + z * (C2 + z * (C3 + z * (C4 + z * (C5 + z * C6)))));
    if ix < 0x3FD3_3333 {
        1.0 - (0.5 * z - (z * r - x * y))
    } else {
        let qx = if ix > 0x3fe9_0000 {
            0.28125
        } else {
            words((ix - 0x0020_0000) as u32, 0)
        };
        let hz = 0.5 * z - qx;
        let a = 1.0 - qx;
        a - (hz - (z * r - x * y))
    }
}

const NPIO2_HW: [i32; 32] = [
    0x3FF921FB, 0x400921FB, 0x4012D97C, 0x401921FB, 0x401F6A7A, 0x4022D97C, 0x4025FDBB, 0x402921FB,
    0x402C463A, 0x402F6A7A, 0x4031475C, 0x4032D97C, 0x40346B9C, 0x4035FDBB, 0x40378FDB, 0x403921FB,
    0x403AB41B, 0x403C463A, 0x403DD85A, 0x403F6A7A, 0x40407E4C, 0x4041475C, 0x4042106C, 0x4042D97C,
    0x4043A28C, 0x40446B9C, 0x404534AC, 0x4045FDBB, 0x4046C6CB, 0x40478FDB, 0x404858EB, 0x404921FB,
];

/// fdlibm `__ieee754_rem_pio2` for |x| ≤ ~2^19·π/2; `None` beyond that (caller falls back).
fn rem_pio2(x: f64) -> Option<(i32, f64, f64)> {
    const INVPIO2: f64 = words(0x3FE45F30, 0x6DC9C883);
    const PIO2_1: f64 = words(0x3FF921FB, 0x54400000);
    const PIO2_1T: f64 = words(0x3DD0B461, 0x1A626331);
    const PIO2_2: f64 = words(0x3DD0B461, 0x1A600000);
    const PIO2_2T: f64 = words(0x3BA3198A, 0x2E037073);
    const PIO2_3: f64 = words(0x3BA3198A, 0x2E000000);
    const PIO2_3T: f64 = words(0x397B839A, 0x252049C1);
    let hx = hi_word(x);
    let ix = hx & 0x7fff_ffff;
    if ix <= 0x3fe9_21fb {
        return Some((0, x, 0.0));
    }
    if ix < 0x4002_d97c {
        let sign = if hx > 0 { 1.0 } else { -1.0 };
        let mut z = x - sign * PIO2_1;
        let (y0, y1) = if ix != 0x3ff9_21fb {
            let y0 = z - sign * PIO2_1T;
            (y0, (z - y0) - sign * PIO2_1T)
        } else {
            z -= sign * PIO2_2;
            let y0 = z - sign * PIO2_2T;
            (y0, (z - y0) - sign * PIO2_2T)
        };
        return Some((if hx > 0 { 1 } else { -1 }, y0, y1));
    }
    if ix > 0x4139_21fb {
        return None;
    }
    let t = x.abs();
    let n = (t * INVPIO2 + 0.5) as i32;
    let fnn = f64::from(n);
    let mut r = t - fnn * PIO2_1;
    let mut w = fnn * PIO2_1T;
    let mut y0 = r - w;
    let early = (1..32).contains(&n) && ix != NPIO2_HW[(n - 1) as usize];
    if !early {
        let j = ix >> 20;
        let mut i = j - ((hi_word(y0) >> 20) & 0x7ff);
        if i > 16 {
            let t = r;
            w = fnn * PIO2_2;
            r = t - w;
            w = fnn * PIO2_2T - ((t - r) - w);
            y0 = r - w;
            i = j - ((hi_word(y0) >> 20) & 0x7ff);
            if i > 49 {
                let t = r;
                w = fnn * PIO2_3;
                r = t - w;
                w = fnn * PIO2_3T - ((t - r) - w);
                y0 = r - w;
            }
        }
    }
    let y1 = (r - y0) - w;
    if hx < 0 {
        Some((-n, -y0, -y1))
    } else {
        Some((n, y0, y1))
    }
}

fn det_sin(x: f64) -> f64 {
    if hi_word(x) & 0x7fff_ffff <= 0x3fe9_21fb {
        return kernel_sin(x, 0.0, false);
    }
    if !x.is_finite() {
        return f64::NAN;
    }
    match rem_pio2(x) {
        Some((n, y0, y1)) => match n & 3 {
            0 => kernel_sin(y0, y1, true),
            1 => kernel_cos(y0, y1),
            2 => -kernel_sin(y0, y1, true),
            _ => -kernel_cos(y0, y1),
        },
        None => x.sin(),
    }
}

fn det_cos(x: f64) -> f64 {
    if hi_word(x) & 0x7fff_ffff <= 0x3fe9_21fb {
        return kernel_cos(x, 0.0);
    }
    if !x.is_finite() {
        return f64::NAN;
    }
    match rem_pio2(x) {
        Some((n, y0, y1)) => match n & 3 {
            0 => kernel_cos(y0, y1),
            1 => -kernel_sin(y0, y1, true),
            2 => -kernel_cos(y0, y1),
            _ => kernel_sin(y0, y1, true),
        },
        None => x.cos(),
    }
}

// ─────────────────────── 1. Reed–Solomon RS(255,223) ───────────────────────
//
// GF(2^8) with primitive polynomial x^8+x^4+x^3+x^2+1 (0x11D), α = 2.
// Generator g(x) = Π_{i=0}^{31} (x − α^i) (first consecutive root fcr = 0).
// Systematic: codeword = data bytes followed by 32 parity bytes; the first transmitted
// byte is the coefficient of the highest power of x. A last block of L < 223 bytes is
// shortened (223−L virtual leading zeros, not transmitted) and costs L + 32 bytes.
//
// Container: "RS255" (5 bytes) | original length uint32 BE | codewords...

pub const RS_N: usize = 255;
pub const RS_K: usize = 223;
pub const RS_NSYM: usize = RS_N - RS_K;
pub const RS_T: usize = RS_NSYM / 2;
const RS_MAGIC: &[u8; 5] = b"RS255";
const RS_HEADER: usize = RS_MAGIC.len() + 4;

const fn build_gf() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u32 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= 0x11d;
        }
        i += 1;
    }
    while i < 512 {
        exp[i] = exp[i - 255];
        i += 1;
    }
    (exp, log)
}
const GF: ([u8; 512], [u8; 256]) = build_gf();
const GF_EXP: [u8; 512] = GF.0;
const GF_LOG: [u8; 256] = GF.1;

const fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        GF_EXP[GF_LOG[a as usize] as usize + GF_LOG[b as usize] as usize]
    }
}
/// Callers guarantee `b != 0`; a zero divisor yields 0 instead of panicking.
fn gf_div(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        GF_EXP[GF_LOG[a as usize] as usize + 255 - GF_LOG[b as usize] as usize]
    }
}
/// α^e for any integer e.
const fn gf_pow(e: i64) -> u8 {
    GF_EXP[e.rem_euclid(255) as usize]
}
/// Evaluate a polynomial given low→high coefficients at x.
fn poly_eval_low(p: &[u8], x: u8) -> u8 {
    p.iter().rev().fold(0, |y, &c| gf_mul(y, x) ^ c)
}

/// Generator polynomial, high→low coefficients, monic (`RS_GEN[0] == 1`).
const RS_GEN: [u8; RS_NSYM + 1] = {
    let mut g = [0u8; RS_NSYM + 1];
    g[0] = 1;
    let mut len = 1;
    let mut i = 0;
    while i < RS_NSYM {
        let r = gf_pow(i as i64);
        let mut next = [0u8; RS_NSYM + 1];
        let mut j = 0;
        while j < len {
            next[j] ^= g[j];
            next[j + 1] ^= gf_mul(g[j], r);
            j += 1;
        }
        g = next;
        len += 1;
        i += 1;
    }
    g
};

fn rs_encode_block(msg: &[u8], out: &mut Vec<u8>) {
    // LFSR division: parity = msg(x)·x^32 mod g(x).
    let mut par = [0u8; RS_NSYM];
    for &m in msg {
        let fb = m ^ par[0];
        par.copy_within(1.., 0);
        par[RS_NSYM - 1] = 0;
        if fb != 0 {
            for (j, p) in par.iter_mut().enumerate() {
                *p ^= gf_mul(RS_GEN[j + 1], fb);
            }
        }
    }
    out.extend_from_slice(msg);
    out.extend_from_slice(&par);
}

fn rs_syndromes(cw: &[u8]) -> Option<[u8; RS_NSYM]> {
    let mut s = [0u8; RS_NSYM];
    let mut nonzero = false;
    for (j, sj) in s.iter_mut().enumerate() {
        let a = gf_pow(j as i64);
        *sj = cw.iter().fold(0, |v, &c| gf_mul(v, a) ^ c);
        nonzero |= *sj != 0;
    }
    nonzero.then_some(s)
}

/// Correct one (possibly shortened) codeword in place; returns the symbols fixed.
fn rs_correct_block(cw: &mut [u8], block_no: usize) -> Result<usize, String> {
    let Some(s) = rs_syndromes(cw) else {
        return Ok(0);
    };
    let fail = |why: String| {
        format!("RS(255,223) codeword {block_no}: uncorrectable ({why}); more than {RS_T} symbol errors")
    };
    // Berlekamp–Massey → error locator Λ(x), low→high.
    let mut c: Vec<u8> = vec![1];
    let mut b_poly: Vec<u8> = vec![1];
    let mut l = 0usize;
    let mut m = 1usize;
    let mut b = 1u8;
    for n in 0..RS_NSYM {
        let mut d = s[n];
        for i in 1..=l.min(n) {
            d ^= gf_mul(c.get(i).copied().unwrap_or(0), s[n - i]);
        }
        if d == 0 {
            m += 1;
            continue;
        }
        let coef = gf_div(d, b);
        let t = c.clone();
        let need = b_poly.len() + m;
        if c.len() < need {
            c.resize(need, 0);
        }
        for (i, &bi) in b_poly.iter().enumerate() {
            c[i + m] ^= gf_mul(coef, bi);
        }
        if 2 * l <= n {
            l = n + 1 - l;
            b_poly = t;
            b = d;
            m = 1;
        } else {
            m += 1;
        }
    }
    while c.len() > 1 && c[c.len() - 1] == 0 {
        c.pop();
    }
    let lambda = c;
    if l > RS_T || lambda.len() - 1 != l {
        return Err(fail(format!("error locator degree {}", lambda.len() - 1)));
    }
    // Chien search over transmitted positions only (virtual padding excluded).
    let n = cw.len();
    let positions: Vec<usize> = (0..n)
        .filter(|&i| poly_eval_low(&lambda, gf_pow(-((n - 1 - i) as i64))) == 0)
        .collect();
    if positions.len() != l {
        return Err(fail(format!(
            "Chien search found {} roots for a degree-{l} locator",
            positions.len()
        )));
    }
    // Forney: Ω(x) = S(x)Λ(x) mod x^32 ; e_k = X_k^(1−fcr) Ω(X_k⁻¹) / Λ'(X_k⁻¹), fcr = 0.
    let mut omega = [0u8; RS_NSYM];
    for (i, o) in omega.iter_mut().enumerate() {
        let mut v = 0;
        for j in 0..=i.min(lambda.len() - 1) {
            v ^= gf_mul(lambda[j], s[i - j]);
        }
        *o = v;
    }
    // Formal derivative: only odd terms survive in characteristic 2.
    let d_lambda: Vec<u8> = (1..lambda.len())
        .map(|i| if i & 1 == 1 { lambda[i] } else { 0 })
        .collect();
    for &i in &positions {
        let e = (n - 1 - i) as i64;
        let x = gf_pow(e);
        let x_inv = gf_pow(-e);
        let den = poly_eval_low(&d_lambda, x_inv);
        if den == 0 {
            return Err(fail("Forney denominator is zero".into()));
        }
        cw[i] ^= gf_mul(x, gf_div(poly_eval_low(&omega, x_inv), den));
    }
    if rs_syndromes(cw).is_some() {
        return Err(fail("residual syndrome after correction".into()));
    }
    Ok(l)
}

/// RS(255,223)-encode `bytes` into an `RS255` container.
///
/// # Panics
/// Only if `bytes.len()` exceeds the uint32 length field (> 4 GiB), which the container
/// cannot represent.
pub fn rs_encode(bytes: &[u8]) -> Vec<u8> {
    let len = u32::try_from(bytes.len()).expect("rs_encode: input exceeds the uint32 length field");
    let blocks = bytes.len().div_ceil(RS_K);
    let mut out = Vec::with_capacity(RS_HEADER + bytes.len() + blocks * RS_NSYM);
    out.extend_from_slice(RS_MAGIC);
    out.extend_from_slice(&len.to_be_bytes());
    for chunk in bytes.chunks(RS_K) {
        rs_encode_block(chunk, &mut out);
    }
    out
}

/// Decode an `RS255` container, correcting up to 16 symbol errors per codeword.
/// Returns the data and the total number of corrected symbols.
pub fn rs_decode(bytes: &[u8]) -> Result<(Vec<u8>, usize), String> {
    if bytes.len() < RS_HEADER {
        return Err(format!(
            "rsDecode: {} bytes is shorter than the {RS_HEADER}-byte RS255 header",
            bytes.len()
        ));
    }
    if &bytes[..RS_MAGIC.len()] != RS_MAGIC {
        return Err("rsDecode: bad magic (expected \"RS255\")".into());
    }
    let len = u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]) as u64;
    let expected = RS_HEADER as u64 + len + len.div_ceil(RS_K as u64) * RS_NSYM as u64;
    if bytes.len() as u64 != expected {
        return Err(format!(
            "rsDecode: header declares {len} data bytes ({expected} bytes total) but got {} bytes",
            bytes.len()
        ));
    }
    let len = len as usize; // fits: it is smaller than bytes.len()
    let mut data = Vec::with_capacity(len);
    let mut corrected = 0;
    let mut pos = RS_HEADER;
    let mut block_no = 0;
    while data.len() < len {
        let k = RS_K.min(len - data.len());
        let mut cw = bytes[pos..pos + k + RS_NSYM].to_vec();
        corrected += rs_correct_block(&mut cw, block_no)?;
        data.extend_from_slice(&cw[..k]);
        pos += k + RS_NSYM;
        block_no += 1;
    }
    Ok((data, corrected))
}

// ─────────────────────── 2. LZW — Unix compress(1) .Z ───────────────────────
//
// Header 1F 9D, flags byte = 0x80 (block mode) | maxbits. Codes are packed LSB-first,
// starting at 9 bits. Code 256 is CLEAR (block mode), first free entry is 257. The famous
// quirk: every time the code width changes (or a CLEAR is processed) the bit stream is
// padded up to a multiple of n_bits*8 bits, measured from where the current width
// started, because the original wrote codes in groups of eight and flushed whole groups.
// When the dictionary fills (65536 entries) we emit CLEAR and start over.

const LZW_MAGIC0: u8 = 0x1f;
const LZW_MAGIC1: u8 = 0x9d;
const LZW_BLOCK_MODE: u8 = 0x80;
pub const LZW_MAXBITS: u32 = 16;
const LZW_CLEAR: u32 = 256;
const LZW_FIRST: u32 = 257;
/// Decompression bomb guard: maximum `.Z` output size.
pub const LZW_MAX_OUTPUT: usize = 8 * 1024 * 1024;

/// Fixed open-addressed (prefix, byte) → code table; fast even in debug builds.
struct LzwDict {
    keys: Vec<u32>,
    vals: Vec<u32>,
}
impl LzwDict {
    const BITS: u32 = 18; // 262144 slots for ≤ 65279 entries (≤ 25 % load)
    const EMPTY: u32 = u32::MAX;
    fn new() -> Self {
        let n = 1usize << Self::BITS;
        Self {
            keys: vec![Self::EMPTY; n],
            vals: vec![0; n],
        }
    }
    fn clear(&mut self) {
        self.keys.fill(Self::EMPTY);
    }
    fn slot(&self, key: u32) -> usize {
        let mask = (1usize << Self::BITS) - 1;
        let mut i = (key.wrapping_mul(0x9E37_79B1) >> (32 - Self::BITS)) as usize;
        while self.keys[i] != Self::EMPTY && self.keys[i] != key {
            i = (i + 1) & mask;
        }
        i
    }
    fn get(&self, key: u32) -> Option<u32> {
        let i = self.slot(key);
        (self.keys[i] == key).then(|| self.vals[i])
    }
    fn insert(&mut self, key: u32, val: u32) {
        let i = self.slot(key);
        self.keys[i] = key;
        self.vals[i] = val;
    }
}

struct LzwWriter {
    out: Vec<u8>,
    acc: u64,
    nacc: u32,
    bit_pos: u64,
    seg_start: u64,
    n_bits: u32,
    maxcode: u32,
}
impl LzwWriter {
    fn put_bits(&mut self, code: u32, n: u32) {
        self.acc |= u64::from(code) << self.nacc;
        self.nacc += n;
        self.bit_pos += u64::from(n);
        while self.nacc >= 8 {
            self.out.push(self.acc as u8);
            self.acc >>= 8;
            self.nacc -= 8;
        }
    }
    fn pad_segment(&mut self) {
        let group = u64::from(self.n_bits) * 8;
        let rem = (self.bit_pos - self.seg_start) % group;
        if rem != 0 {
            let mut pad = group - rem;
            while pad > 0 {
                let k = pad.min(16);
                self.put_bits(0, k as u32);
                pad -= k;
            }
        }
        self.seg_start = self.bit_pos;
    }
    /// Mirrors compress.c `output()`: the width bump check happens after writing the
    /// code, using free_ent *before* the new dictionary entry is added.
    fn output(&mut self, code: u32, clear: bool, free_ent: u32) {
        self.put_bits(code, self.n_bits);
        if clear {
            self.pad_segment();
            self.n_bits = 9;
            self.maxcode = (1 << self.n_bits) - 1;
        } else if free_ent > self.maxcode {
            self.pad_segment();
            self.n_bits += 1;
            self.maxcode = if self.n_bits == LZW_MAXBITS {
                1 << LZW_MAXBITS
            } else {
                (1 << self.n_bits) - 1
            };
        }
    }
}

/// Compress `bytes` into Unix `compress(1)` `.Z` format (block mode, 16-bit maximum).
pub fn lzw_compress(bytes: &[u8]) -> Vec<u8> {
    let maxmax: u32 = 1 << LZW_MAXBITS;
    let mut w = LzwWriter {
        out: vec![LZW_MAGIC0, LZW_MAGIC1, LZW_BLOCK_MODE | LZW_MAXBITS as u8],
        acc: 0,
        nacc: 0,
        bit_pos: 0,
        seg_start: 0,
        n_bits: 9,
        maxcode: (1 << 9) - 1,
    };
    let Some((&first, rest)) = bytes.split_first() else {
        return w.out;
    };
    w.out.reserve(bytes.len() / 2 + 16);
    let mut free_ent = LZW_FIRST;
    let mut dict = LzwDict::new();
    let mut ent = u32::from(first);
    for &c in rest {
        let key = ent * 256 + u32::from(c);
        if let Some(hit) = dict.get(key) {
            ent = hit;
            continue;
        }
        w.output(ent, false, free_ent);
        ent = u32::from(c);
        if free_ent < maxmax {
            dict.insert(key, free_ent);
            free_ent += 1;
        } else {
            dict.clear();
            free_ent = LZW_FIRST;
            w.output(LZW_CLEAR, true, free_ent);
        }
    }
    w.output(ent, false, free_ent);
    if w.nacc > 0 {
        w.out.push(w.acc as u8);
    }
    w.out
}

/// Diagnostics gathered while decompressing.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LzwStats {
    pub clears: u32,
    pub max_bits_reached: u32,
}

/// Decompress a `.Z` stream with the default [`LZW_MAX_OUTPUT`] bomb guard.
pub fn lzw_decompress(bytes: &[u8]) -> Result<Vec<u8>, String> {
    lzw_decompress_with_limit(bytes, LZW_MAX_OUTPUT, None)
}

/// Decompress a `.Z` stream producing at most `max_output` bytes; optionally collect stats.
pub fn lzw_decompress_with_limit(
    bytes: &[u8],
    max_output: usize,
    mut stats: Option<&mut LzwStats>,
) -> Result<Vec<u8>, String> {
    let src = bytes;
    if src.len() < 3 {
        return Err(format!(
            "lzwDecompress: {} bytes is too short for a .Z header",
            src.len()
        ));
    }
    if src[0] != LZW_MAGIC0 || src[1] != LZW_MAGIC1 {
        return Err("lzwDecompress: bad magic (expected 1F 9D, Unix compress)".into());
    }
    let flags = src[2];
    if flags & 0x60 != 0 {
        return Err(format!(
            "lzwDecompress: reserved flag bits set (0x{flags:x})"
        ));
    }
    let maxbits = u32::from(flags & 0x1f);
    if !(9..=16).contains(&maxbits) {
        return Err(format!("lzwDecompress: maxbits {maxbits} outside 9..16"));
    }
    let block_mode = flags & LZW_BLOCK_MODE != 0;
    let maxmax: u32 = 1 << maxbits;
    let mut prefix = vec![0u32; maxmax as usize];
    let mut suffix = vec![0u8; maxmax as usize];
    let mut stack = vec![0u8; maxmax as usize + 1];
    let body = &src[3..];
    let total_bits = body.len() as u64 * 8;
    let mut out: Vec<u8> =
        Vec::with_capacity(max_output.min(1024.max(src.len().saturating_mul(4))));
    let bomb =
        || format!("lzwDecompress: output exceeds {max_output} bytes (decompression bomb guard)");
    let read_code = |pos: u64, n: u32| -> u32 {
        let mut v = 0u32;
        let mut k = 0u32;
        while k < n {
            let p = pos + u64::from(k);
            let bit = (p & 7) as u32;
            let take = (8 - bit).min(n - k);
            let byte = u32::from(body[(p >> 3) as usize]);
            v |= ((byte >> bit) & ((1 << take) - 1)) << k;
            k += take;
        }
        v
    };
    let mut pos: u64 = 0;
    let mut seg_start: u64 = 0;
    let mut n_bits: u32 = 9;
    let mut maxcode: u32 = (1 << n_bits) - 1;
    let mut free_ent: u32 = if block_mode { LZW_FIRST } else { 256 };
    let mut oldcode: Option<u32> = None;
    let mut finchar: u8 = 0;
    let pad = |pos: &mut u64, seg_start: &mut u64, n_bits: u32| {
        let group = u64::from(n_bits) * 8;
        let rem = (*pos - *seg_start) % group;
        if rem != 0 {
            *pos += group - rem;
        }
        *seg_start = *pos;
    };
    loop {
        if free_ent > maxcode && n_bits < maxbits {
            pad(&mut pos, &mut seg_start, n_bits);
            n_bits += 1;
            maxcode = if n_bits == maxbits {
                maxmax
            } else {
                (1 << n_bits) - 1
            };
            if let Some(st) = stats.as_deref_mut() {
                st.max_bits_reached = st.max_bits_reached.max(9).max(n_bits);
            }
        }
        if pos + u64::from(n_bits) > total_bits {
            break;
        }
        let mut code = read_code(pos, n_bits);
        pos += u64::from(n_bits);
        let Some(old) = oldcode else {
            if code >= 256 {
                return Err(format!("lzwDecompress: first code {code} is not a literal"));
            }
            finchar = code as u8;
            oldcode = Some(code);
            if out.len() >= max_output {
                return Err(bomb());
            }
            out.push(code as u8);
            continue;
        };
        if code == LZW_CLEAR && block_mode {
            if let Some(st) = stats.as_deref_mut() {
                st.clears += 1;
            }
            free_ent = LZW_FIRST - 1;
            pad(&mut pos, &mut seg_start, n_bits);
            n_bits = 9;
            maxcode = (1 << n_bits) - 1;
            continue;
        }
        let incode = code;
        let mut sp = 0usize;
        if code >= free_ent {
            if code > free_ent {
                return Err(format!(
                    "lzwDecompress: corrupt input, code {code} > next free entry {free_ent}"
                ));
            }
            stack[sp] = finchar; // KwKwK
            sp += 1;
            code = old;
        }
        while code >= 256 {
            if sp >= stack.len() || code >= maxmax {
                return Err("lzwDecompress: corrupt input, string table chain is cyclic".into());
            }
            stack[sp] = suffix[code as usize];
            sp += 1;
            code = prefix[code as usize];
        }
        if sp >= stack.len() {
            return Err("lzwDecompress: corrupt input, string table chain is cyclic".into());
        }
        finchar = code as u8;
        stack[sp] = finchar;
        sp += 1;
        if out.len() + sp > max_output {
            return Err(bomb());
        }
        out.extend(stack[..sp].iter().rev());
        if free_ent < maxmax {
            prefix[free_ent as usize] = old;
            suffix[free_ent as usize] = finchar;
            free_ent += 1;
        }
        oldcode = Some(incode);
    }
    Ok(out)
}

// ─────────────────────── 3. AC-3-style sync frames ───────────────────────
//
// NOT AC-3 audio: a container that borrows AC-3's framing so it looks right in a hex
// dump. Fixed 128-byte frames = 64 16-bit words (real AC-3 size for fscod 00 /
// frmsizecod 0). The 5/8 point is (64>>1)+(64>>3) = 40 words = byte 80.
//
//   off  size  field
//   0    2     syncword 0x0B77
//   2    2     CRC1 = CRC-16 (poly 0x8005, MSB-first, init 0) over bytes 4..79
//   4    1     fscod | frmsizecod → 0x00
//   5    1     bsid=8 | bsmod=0   → 0x40
//   6    2     frame sequence number, uint16 BE (wraps)
//   8    1     payload length in this frame (0..115)
//   9    1     flags: 0x01 = final frame, others reserved (0)
//   10   116   payload (115 bytes max, zero padded) + 1 reserved 0
//   126  2     CRC2 = CRC-16 (same) over bytes 80..125
//
// Empty input → a single final frame with length 0.

pub const AC3_FRAME_BYTES: usize = 128;
pub const AC3_FIVE_EIGHTHS: usize =
    ((AC3_FRAME_BYTES / 2) >> 1) * 2 + ((AC3_FRAME_BYTES / 2) >> 3) * 2;
pub const AC3_PAYLOAD_BYTES: usize = 115;
const AC3_PAYLOAD_OFF: usize = 10;
const AC3_SYNC: u16 = 0x0b77;

const CRC16_8005: [u16; 256] = {
    let mut t = [0u16; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = (i as u16) << 8;
        let mut k = 0;
        while k < 8 {
            c = if c & 0x8000 != 0 {
                (c << 1) ^ 0x8005
            } else {
                c << 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
};

/// CRC-16 as used by AC-3 (poly 0x8005, MSB-first, init 0, no final XOR; CRC-16/UMTS).
pub fn crc16_ac3(bytes: &[u8]) -> u16 {
    bytes.iter().fold(0u16, |crc, &b| {
        (crc << 8) ^ CRC16_8005[usize::from((crc >> 8) as u8 ^ b)]
    })
}

/// Split `bytes` into AC-3-style 128-byte sync frames.
pub fn ac3_frame(bytes: &[u8]) -> Vec<u8> {
    let n_frames = bytes.len().div_ceil(AC3_PAYLOAD_BYTES).max(1);
    let mut out = vec![0u8; n_frames * AC3_FRAME_BYTES];
    for (f, fr) in out
        .as_chunks_mut::<AC3_FRAME_BYTES>()
        .0
        .iter_mut()
        .enumerate()
    {
        let start = (f * AC3_PAYLOAD_BYTES).min(bytes.len());
        let chunk = &bytes[start..(start + AC3_PAYLOAD_BYTES).min(bytes.len())];
        fr[0..2].copy_from_slice(&AC3_SYNC.to_be_bytes());
        fr[4] = 0x00;
        fr[5] = 0x40;
        fr[6..8].copy_from_slice(&(f as u16).to_be_bytes());
        fr[8] = chunk.len() as u8;
        fr[9] = u8::from(f == n_frames - 1);
        fr[AC3_PAYLOAD_OFF..AC3_PAYLOAD_OFF + chunk.len()].copy_from_slice(chunk);
        let crc1 = crc16_ac3(&fr[4..AC3_FIVE_EIGHTHS]);
        fr[2..4].copy_from_slice(&crc1.to_be_bytes());
        let crc2 = crc16_ac3(&fr[AC3_FIVE_EIGHTHS..AC3_FRAME_BYTES - 2]);
        fr[AC3_FRAME_BYTES - 2..].copy_from_slice(&crc2.to_be_bytes());
    }
    out
}

/// Validate and reassemble AC-3-style sync frames (sync, both CRCs, header, sequence,
/// flags and lengths are all checked).
pub fn ac3_unframe(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.is_empty() {
        return Err("ac3Unframe: no frames (an empty payload is still one sync frame)".into());
    }
    if !bytes.len().is_multiple_of(AC3_FRAME_BYTES) {
        return Err(format!(
            "ac3Unframe: {} bytes is not a whole number of {AC3_FRAME_BYTES}-byte sync frames",
            bytes.len()
        ));
    }
    let n_frames = bytes.len() / AC3_FRAME_BYTES;
    let mut out = Vec::with_capacity(n_frames * AC3_PAYLOAD_BYTES);
    for (f, fr) in bytes.as_chunks::<AC3_FRAME_BYTES>().0.iter().enumerate() {
        let w = format!("ac3Unframe: frame {f}");
        let sync = be16(fr, 0);
        if sync != AC3_SYNC {
            return Err(format!(
                "{w}: lost sync (syncword 0x{sync:04x}, expected 0x0b77)"
            ));
        }
        let crc1 = crc16_ac3(&fr[4..AC3_FIVE_EIGHTHS]);
        let stored1 = be16(fr, 2);
        if crc1 != stored1 {
            return Err(format!(
                "{w}: CRC1 mismatch over first 5/8 (computed 0x{crc1:x}, stored 0x{stored1:x})"
            ));
        }
        let crc2 = crc16_ac3(&fr[AC3_FIVE_EIGHTHS..AC3_FRAME_BYTES - 2]);
        let stored2 = be16(fr, AC3_FRAME_BYTES - 2);
        if crc2 != stored2 {
            return Err(format!(
                "{w}: CRC2 mismatch over last 3/8 (computed 0x{crc2:x}, stored 0x{stored2:x})"
            ));
        }
        if fr[4] != 0x00 || fr[5] != 0x40 {
            return Err(format!(
                "{w}: unsupported fscod/frmsizecod/bsid (0x{:x} 0x{:x})",
                fr[4], fr[5]
            ));
        }
        let seq = be16(fr, 6);
        let want = (f & 0xffff) as u16;
        if seq != want {
            return Err(format!(
                "{w}: sequence number {seq}, expected {want} (dropped or reordered frame)"
            ));
        }
        let len = usize::from(fr[8]);
        if len > AC3_PAYLOAD_BYTES {
            return Err(format!(
                "{w}: payload length {len} exceeds {AC3_PAYLOAD_BYTES}"
            ));
        }
        let flags = fr[9];
        if flags & !0x01 != 0 {
            return Err(format!("{w}: reserved flag bits set (0x{flags:x})"));
        }
        let fin = flags & 0x01 != 0;
        if fin != (f == n_frames - 1) {
            return Err(format!(
                "{w}: {}",
                if fin {
                    "final flag before the last frame"
                } else {
                    "last frame lacks the final flag (truncated stream)"
                }
            ));
        }
        if !fin && len != AC3_PAYLOAD_BYTES {
            return Err(format!("{w}: short payload ({len}) in a non-final frame"));
        }
        out.extend_from_slice(&fr[AC3_PAYLOAD_OFF..AC3_PAYLOAD_OFF + len]);
    }
    Ok(out)
}

// ─────────────────────── 4. G.711 μ-law ───────────────────────

const ULAW_BIAS: i32 = 0x84;
const ULAW_CLIP: i32 = 32635;

/// G.711 μ-law encode a linear sample (rounded like JS `Math.round`, clamped to i16).
pub fn linear_to_ulaw(sample: f64) -> u8 {
    let r = js_round(sample);
    let mut s = if r.is_nan() {
        0
    } else {
        r.clamp(-32768.0, 32767.0) as i32
    };
    let sign = if s < 0 { 0x80 } else { 0 };
    if sign != 0 {
        s = -s;
    }
    s = s.min(ULAW_CLIP) + ULAW_BIAS;
    let mut exponent = 7;
    let mut mask = 0x4000;
    while s & mask == 0 && exponent > 0 {
        exponent -= 1;
        mask >>= 1;
    }
    let mantissa = (s >> (exponent + 3)) & 0x0f;
    !(sign | (exponent << 4) | mantissa) as u8
}

/// G.711 μ-law decode to a linear sample.
pub const fn ulaw_to_linear(u: u8) -> i16 {
    let v = !u as i32;
    let exponent = (v >> 4) & 0x07;
    let mag = (((v & 0x0f) << 3) + ULAW_BIAS) << exponent;
    (if v & 0x80 != 0 {
        ULAW_BIAS - mag
    } else {
        mag - ULAW_BIAS
    }) as i16
}

const ULAW_DECODE: [i16; 256] = {
    let mut t = [0i16; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = ulaw_to_linear(i as u8);
        i += 1;
    }
    t
};

// ─────────────────────── 5. Bell 202 AFSK in a μ-law WAV ───────────────────────
//
// 1200 baud, mark (1) = 1200 Hz, space (0) = 2200 Hz, continuous phase, 8000 samples/s
// (bit i spans samples round(i·20/3)..round((i+1)·20/3)). Async framing per byte: start
// bit (space), 8 data bits LSB first, stop bit (mark). 30 mark bits of preamble, 10 of
// postamble. RIFF/WAVE, WAVE_FORMAT_MULAW (tag 7), mono, 8 bit:
//   "RIFF" size "WAVE" | "fmt " (18 bytes, cbSize 0) | "fact" (4) | ["nrsy"] | "data"
//
// `NoiseReduction::DolbyBStyle` applies a Dolby-B-style (unofficial emulation)
// level-dependent HF pre-emphasis y[n] = x[n] + a[n]·(x[n]−x[n−1]) with
// a[n] = A_MAX·max(0, 1 − env/THRESH), env a peak follower over the *already quantised,
// transmitted* samples, so the receiver derives the identical a[n] and inverts it.
// This is not Dolby's algorithm; Dolby is a trademark of Dolby Laboratories.

pub const AFSK_SAMPLE_RATE: u32 = 8000;
pub const AFSK_BAUD: u32 = 1200;
pub const AFSK_MARK_HZ: u32 = 1200;
pub const AFSK_SPACE_HZ: u32 = 2200;
/// Bell 202 session limit (bytes per WAV).
pub const AFSK_MAX_BYTES: usize = 4096;
const AFSK_PREAMBLE_BITS: usize = 30;
const AFSK_POSTAMBLE_BITS: usize = 10;
const AFSK_AMPLITUDE: f64 = 0.45 * 32767.0;
const SPB: f64 = AFSK_SAMPLE_RATE as f64 / AFSK_BAUD as f64; // 6.666…
const TWO_PI: f64 = 2.0 * std::f64::consts::PI;

const NR_TAG: &[u8; 4] = b"NRB1";
const NR_DESC: &str = "Dolby-B-style (unofficial emulation) HF pre-emphasis; not a Dolby product";
// float32-exact so the values stored in the "nrsy" chunk are bit-identical to those used.
const NR_A_MAX: f32 = 0.8;
const NR_THRESH: f32 = (0.9f64 * 32767.0) as f32;
const NR_DECAY: f32 = 0.995;

/// Optional (unofficial, emulated) companding applied by [`afsk_modulate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NoiseReduction {
    #[default]
    None,
    /// Dolby-B-style (unofficial emulation) HF pre-emphasis, signalled by an "nrsy" chunk.
    DolbyBStyle,
}

#[derive(Clone, Copy)]
struct NrParams {
    a_max: f64,
    thresh: f64,
    decay: f64,
}
const NR_PARAMS: NrParams = NrParams {
    a_max: NR_A_MAX as f64,
    thresh: NR_THRESH as f64,
    decay: NR_DECAY as f64,
};

fn nr_gain(env: f64, p: NrParams) -> f64 {
    p.a_max * (1.0 - env / p.thresh).max(0.0)
}

fn bit_start(i: usize) -> usize {
    js_round(i as f64 * SPB) as usize
}

fn riff_chunk(out: &mut Vec<u8>, id: &[u8; 4], body: &[u8]) {
    out.extend_from_slice(id);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    if body.len() & 1 == 1 {
        out.push(0);
    }
}

/// Modulate `bytes` as Bell 202 AFSK into a G.711 μ-law WAV (max [`AFSK_MAX_BYTES`]).
pub fn afsk_modulate(bytes: &[u8], noise_reduction: NoiseReduction) -> Result<Vec<u8>, String> {
    if bytes.len() > AFSK_MAX_BYTES {
        return Err(format!(
            "afskModulate: {} bytes exceeds the {AFSK_MAX_BYTES}-byte Bell 202 session limit (that would be {} s of modem audio)",
            bytes.len(),
            js_round((bytes.len() * 10) as f64 / f64::from(AFSK_BAUD))
        ));
    }
    let mut bits: Vec<bool> =
        Vec::with_capacity(AFSK_PREAMBLE_BITS + bytes.len() * 10 + AFSK_POSTAMBLE_BITS);
    bits.extend(std::iter::repeat_n(true, AFSK_PREAMBLE_BITS));
    for &b in bytes {
        bits.push(false);
        bits.extend((0..8).map(|k| (b >> k) & 1 == 1));
        bits.push(true);
    }
    bits.extend(std::iter::repeat_n(true, AFSK_POSTAMBLE_BITS));
    let n_samples = bit_start(bits.len());
    let mut pcm = vec![0f64; n_samples];
    let mut phase = 0f64;
    for (i, &bit) in bits.iter().enumerate() {
        let hz = if bit { AFSK_MARK_HZ } else { AFSK_SPACE_HZ };
        let step = (TWO_PI * f64::from(hz)) / f64::from(AFSK_SAMPLE_RATE);
        for s in &mut pcm[bit_start(i)..bit_start(i + 1)] {
            *s = AFSK_AMPLITUDE * det_sin(phase);
            phase += step;
            if phase > TWO_PI {
                phase -= TWO_PI;
            }
        }
    }
    let data: Vec<u8> = match noise_reduction {
        NoiseReduction::DolbyBStyle => {
            let p = NR_PARAMS;
            let mut env = 0f64;
            let mut prev = 0f64;
            pcm.iter()
                .map(|&x| {
                    let a = nr_gain(env, p);
                    let y = x + a * (x - prev);
                    prev = x;
                    let u = linear_to_ulaw(y);
                    env = f64::from(ULAW_DECODE[usize::from(u)])
                        .abs()
                        .max(env * p.decay);
                    u
                })
                .collect()
        }
        NoiseReduction::None => pcm.iter().map(|&x| linear_to_ulaw(x)).collect(),
    };
    let mut fmt = Vec::with_capacity(18);
    fmt.extend_from_slice(&7u16.to_le_bytes()); // WAVE_FORMAT_MULAW
    fmt.extend_from_slice(&1u16.to_le_bytes()); // mono
    fmt.extend_from_slice(&AFSK_SAMPLE_RATE.to_le_bytes());
    fmt.extend_from_slice(&AFSK_SAMPLE_RATE.to_le_bytes()); // byte rate
    fmt.extend_from_slice(&1u16.to_le_bytes()); // block align
    fmt.extend_from_slice(&8u16.to_le_bytes()); // bits per sample
    fmt.extend_from_slice(&0u16.to_le_bytes()); // cbSize
    let mut body = Vec::with_capacity(n_samples + 160);
    body.extend_from_slice(b"WAVE");
    riff_chunk(&mut body, b"fmt ", &fmt);
    riff_chunk(&mut body, b"fact", &(n_samples as u32).to_le_bytes());
    if noise_reduction == NoiseReduction::DolbyBStyle {
        let mut nr = Vec::with_capacity(16 + NR_DESC.len() + 1);
        nr.extend_from_slice(NR_TAG);
        nr.extend_from_slice(&NR_A_MAX.to_le_bytes());
        nr.extend_from_slice(&NR_THRESH.to_le_bytes());
        nr.extend_from_slice(&NR_DECAY.to_le_bytes());
        nr.extend_from_slice(NR_DESC.as_bytes());
        nr.push(0);
        riff_chunk(&mut body, b"nrsy", &nr);
    }
    riff_chunk(&mut body, b"data", &data);
    let mut out = Vec::with_capacity(body.len() + 8);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Parsed view of a RIFF/WAVE file (first occurrence of each chunk id wins).
#[derive(Debug, Clone)]
pub struct WavInfo<'a> {
    pub format_tag: u16,
    pub channels: u16,
    pub sample_rate: u32,
    pub bits_per_sample: u16,
    pub chunks: Vec<([u8; 4], &'a [u8])>,
    pub data: &'a [u8],
}

impl<'a> WavInfo<'a> {
    /// Body of the first chunk with this id (ids compared as Node `"ascii"` strings).
    pub fn chunk(&self, id: &[u8; 4]) -> Option<&'a [u8]> {
        self.chunks
            .iter()
            .find(|(cid, _)| cid == id)
            .map(|&(_, b)| b)
    }
}

/// Parse a RIFF/WAVE container, bounds-checking every chunk.
pub fn parse_wav(bytes: &[u8]) -> Result<WavInfo<'_>, String> {
    if bytes.len() < 12 || !ascii_eq(&bytes[0..4], b"RIFF") || !ascii_eq(&bytes[8..12], b"WAVE") {
        return Err("WAV: not a RIFF/WAVE file".into());
    }
    let riff_end = (bytes.len() as u64).min(8 + u64::from(le32(bytes, 4)));
    let mut chunks: Vec<([u8; 4], &[u8])> = Vec::new();
    let mut p: u64 = 12;
    while p + 8 <= riff_end {
        let pu = p as usize;
        let mut id = [0u8; 4];
        for (d, s) in id.iter_mut().zip(&bytes[pu..pu + 4]) {
            *d = s & 0x7f;
        }
        let size = u64::from(le32(bytes, pu + 4));
        if p + 8 + size > riff_end {
            return Err(format!(
                "WAV: chunk \"{}\" overruns the RIFF container",
                String::from_utf8_lossy(&id)
            ));
        }
        if !chunks.iter().any(|(cid, _)| *cid == id) {
            chunks.push((id, &bytes[pu + 8..pu + 8 + size as usize]));
        }
        p += 8 + size + (size & 1);
    }
    let find = |id: &[u8; 4]| chunks.iter().find(|(cid, _)| cid == id).map(|&(_, b)| b);
    let fmt = match find(b"fmt ") {
        Some(f) if f.len() >= 16 => f,
        _ => return Err("WAV: missing or short \"fmt \" chunk".into()),
    };
    let Some(data) = find(b"data") else {
        return Err("WAV: missing \"data\" chunk".into());
    };
    Ok(WavInfo {
        format_tag: le16(fmt, 0),
        channels: le16(fmt, 2),
        sample_rate: le32(fmt, 4),
        bits_per_sample: le16(fmt, 14),
        data,
        chunks,
    })
}

/// Non-coherent I/Q correlation energies at mark and space over samples [round(s), round(e)).
fn bit_energies(x: &[f64], s: f64, e: f64) -> (f64, f64) {
    let (mut mi, mut mq, mut si, mut sq) = (0f64, 0f64, 0f64, 0f64);
    let wm = (TWO_PI * f64::from(AFSK_MARK_HZ)) / f64::from(AFSK_SAMPLE_RATE);
    let ws = (TWO_PI * f64::from(AFSK_SPACE_HZ)) / f64::from(AFSK_SAMPLE_RATE);
    let lo = js_round(s).max(0.0);
    let hi = js_round(e).min(x.len() as f64);
    if hi > lo {
        for (n, &v) in x.iter().enumerate().take(hi as usize).skip(lo as usize) {
            let nf = n as f64;
            mi += v * det_cos(wm * nf);
            mq += v * det_sin(wm * nf);
            si += v * det_cos(ws * nf);
            sq += v * det_sin(ws * nf);
        }
    }
    (mi * mi + mq * mq, si * si + sq * sq)
}

/// Demodulate a Bell 202 μ-law WAV produced by [`afsk_modulate`] (either NR mode).
pub fn afsk_demodulate(wav_bytes: &[u8]) -> Result<Vec<u8>, String> {
    let wav = parse_wav(wav_bytes)?;
    if wav.format_tag != 7 {
        return Err(format!(
            "afskDemodulate: WAV format tag {}, expected 7 (G.711 μ-law)",
            wav.format_tag
        ));
    }
    if wav.channels != 1 {
        return Err(format!(
            "afskDemodulate: {} channels, Bell 202 is mono",
            wav.channels
        ));
    }
    if wav.sample_rate != AFSK_SAMPLE_RATE {
        return Err(format!(
            "afskDemodulate: sample rate {} Hz, expected {AFSK_SAMPLE_RATE}",
            wav.sample_rate
        ));
    }
    if wav.bits_per_sample != 8 {
        return Err(format!(
            "afskDemodulate: {} bits/sample, μ-law is 8",
            wav.bits_per_sample
        ));
    }
    let mut x: Vec<f64> = wav
        .data
        .iter()
        .map(|&u| f64::from(ULAW_DECODE[usize::from(u)]))
        .collect();
    if let Some(nr) = wav.chunk(b"nrsy") {
        if nr.len() < 16 || !ascii_eq(&nr[0..4], NR_TAG) {
            return Err("afskDemodulate: unrecognised \"nrsy\" noise-reduction chunk".into());
        }
        let p = NrParams {
            a_max: f64::from(lef32(nr, 4)),
            thresh: f64::from(lef32(nr, 8)),
            decay: f64::from(lef32(nr, 12)),
        };
        let plausible =
            p.a_max >= 0.0 && p.a_max < 4.0 && p.thresh > 0.0 && p.decay > 0.0 && p.decay < 1.0;
        if !plausible {
            return Err("afskDemodulate: implausible \"nrsy\" parameters".into());
        }
        // Invert the Dolby-B-style (unofficial emulation) pre-emphasis.
        let mut env = 0f64;
        let mut prev = 0f64;
        for v in x.iter_mut() {
            let y = *v;
            let a = nr_gain(env, p);
            env = y.abs().max(env * p.decay);
            *v = (y + a * prev) / (1.0 + a);
            prev = *v;
        }
    }
    let peak = x.iter().fold(0f64, |m, v| m.max(v.abs()));
    if peak < 500.0 {
        return Err("afskDemodulate: no carrier (signal level too low)".into());
    }
    let len = x.len() as f64;
    let is_mark = |t0: f64, j: f64| {
        let (m, s) = bit_energies(&x, t0 + j * SPB, t0 + (j + 1.0) * SPB);
        m >= s
    };
    // Find the first start bit: coarse scan in 1-sample steps for a space window.
    let mut coarse: Option<f64> = None;
    let mut n = 0f64;
    while n + SPB <= len {
        let (m, s) = bit_energies(&x, n, n + SPB);
        if s > 2.0 * m {
            coarse = Some(n);
            break;
        }
        n += 1.0;
    }
    let Some(coarse) = coarse else {
        return Ok(Vec::new());
    };
    // Fine timing: choose the edge (1/3-sample steps) maximising decision contrast over a
    // few preamble bits and the first few characters.
    let mut best = coarse;
    let mut best_score = f64::NEG_INFINITY;
    let mut t = coarse - SPB;
    while t <= coarse + SPB {
        let mut score = 0f64;
        for j in -6i32..30 {
            let jf = f64::from(j);
            if t + jf * SPB < 0.0 || t + (jf + 1.0) * SPB > len {
                continue;
            }
            let (m, s) = bit_energies(&x, t + jf * SPB, t + (jf + 1.0) * SPB);
            score += (m - s).abs() / (m + s + 1e-9);
        }
        if score > best_score {
            best_score = score;
            best = t;
        }
        t += 1.0 / 3.0;
    }
    // Bit j of the stream (j = 0 is the first start bit) spans t0 + j·SPB.
    let t0 = best;
    let total_bits = ((len - t0) / SPB).floor();
    let mut out = Vec::new();
    let mut j = 0f64;
    while j + 10.0 <= total_bits {
        if is_mark(t0, j) {
            j += 1.0; // idle / mark hold
            continue;
        }
        let mut b = 0u8;
        for k in 0..8u8 {
            if is_mark(t0, j + 1.0 + f64::from(k)) {
                b |= 1 << k;
            }
        }
        if !is_mark(t0, j + 9.0) {
            return Err(format!(
                "afskDemodulate: framing error at bit {j} (stop bit is space), character {}",
                out.len()
            ));
        }
        out.push(b);
        j += 10.0;
    }
    Ok(out)
}

// ─────────────────────── 6. The full painful stack ───────────────────────
//
// encode: LZW (.Z) → RS(255,223) → AC-3-style frames → Bell 202 μ-law WAV
// decode: the reverse. AC-3 CRCs are checked before RS decoding, so any line error is
// rejected by the frame CRC before RS gets to fix it — exactly the kind of layering an
// enterprise architecture board would approve.

/// LZW → RS(255,223) → AC-3-style frames → Bell 202 AFSK μ-law WAV.
pub fn painful_stack_encode(
    bytes: &[u8],
    noise_reduction: NoiseReduction,
) -> Result<Vec<u8>, String> {
    let framed = ac3_frame(&rs_encode(&lzw_compress(bytes)));
    if framed.len() > AFSK_MAX_BYTES {
        return Err(format!(
            "painfulStackEncode: {} input bytes became {} bytes after LZW+RS+AC-3 framing, over the {AFSK_MAX_BYTES}-byte Bell 202 limit (incompressible input tops out around 2390 bytes)",
            bytes.len(),
            framed.len()
        ));
    }
    afsk_modulate(&framed, noise_reduction)
}

/// Inverse of [`painful_stack_encode`].
pub fn painful_stack_decode(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let framed = afsk_demodulate(bytes)?;
    let (rs, _) = rs_decode(&ac3_unframe(&framed)?)?;
    lzw_decompress(&rs)
}

// ─────────────────────────────── tests ───────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    /// mulberry32, bit-identical to the JS test suite's PRNG.
    struct Rng(u32);
    impl Rng {
        fn next(&mut self) -> f64 {
            self.0 = self.0.wrapping_add(0x6d2b_79f5);
            let mut t = self.0;
            t = (t ^ (t >> 15)).wrapping_mul(t | 1);
            t ^= t.wrapping_add((t ^ (t >> 7)).wrapping_mul(t | 61));
            f64::from(t ^ (t >> 14)) / 4_294_967_296.0
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() * n as f64).floor() as usize
        }
    }
    fn rand_bytes(n: usize, seed: u32) -> Vec<u8> {
        let mut r = Rng(seed);
        (0..n).map(|_| r.below(256) as u8).collect()
    }
    fn fnv64(b: &[u8]) -> u64 {
        b.iter().fold(0xcbf2_9ce4_8422_2325, |h, &x| {
            (h ^ u64::from(x)).wrapping_mul(0x100_0000_01b3)
        })
    }
    fn fixture(name: &str) -> Vec<u8> {
        let p = format!("{}/tests/fixtures/wire/{name}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read(&p).unwrap_or_else(|e| panic!("fixture {p}: {e}"))
    }
    fn text() -> Vec<u8> {
        "{\"api\":\"mystifier\",\"msg\":\"Synergy through obsolescence ✓ — ünïcödé\"}"
            .repeat(5)
            .into_bytes()
    }
    fn samples() -> Vec<(String, Vec<u8>)> {
        let mut v = vec![
            ("empty".to_string(), vec![]),
            ("1 byte".to_string(), vec![0x42]),
            ("text".to_string(), text()),
        ];
        for n in [222usize, 223, 224, 446, 1000] {
            v.push((format!("random {n}"), rand_bytes(n, n as u32)));
        }
        v
    }
    fn modes() -> [NoiseReduction; 2] {
        [NoiseReduction::None, NoiseReduction::DolbyBStyle]
    }
    fn have(cmd: &str) -> bool {
        Command::new("sh")
            .args(["-c", &format!("command -v {cmd}")])
            .stdout(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
    fn pipe(cmd: &str, args: &[&str], input: &[u8]) -> (bool, Vec<u8>) {
        use std::io::Write;
        let mut child = Command::new(cmd)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn");
        let mut stdin = child.stdin.take().unwrap();
        let input = input.to_vec();
        let writer = std::thread::spawn(move || {
            let _ = stdin.write_all(&input);
        });
        let out = child.wait_with_output().expect("wait");
        writer.join().unwrap();
        (out.status.success(), out.stdout)
    }

    // ───────────── cross-language parity with the JS reference ─────────────

    const FIXTURE_INPUTS: [&str; 4] = ["empty", "one", "json", "rand300"];

    #[test]
    fn fixture_inputs_match_rust_generators() {
        assert_eq!(fixture("input_empty.bin"), Vec::<u8>::new());
        assert_eq!(fixture("input_one.bin"), vec![0x42]);
        assert_eq!(
            fixture("input_json.bin"),
            br#"{"order_id":1999,"customer":"Acme Corp","total":42.95,"priority":true}"#.to_vec()
        );
        assert_eq!(fixture("input_rand300.bin"), rand_bytes(300, 300));
    }

    #[test]
    fn encoders_are_byte_identical_to_js() {
        for name in FIXTURE_INPUTS {
            let input = fixture(&format!("input_{name}.bin"));
            assert_eq!(
                rs_encode(&input),
                fixture(&format!("rs_{name}.bin")),
                "rs {name}"
            );
            assert_eq!(
                lzw_compress(&input),
                fixture(&format!("lzw_{name}.Z")),
                "lzw {name}"
            );
            assert_eq!(
                ac3_frame(&input),
                fixture(&format!("ac3_{name}.bin")),
                "ac3 {name}"
            );
            for (tag, nr) in [
                ("none", NoiseReduction::None),
                ("dolby", NoiseReduction::DolbyBStyle),
            ] {
                let wav = afsk_modulate(&input, nr).unwrap();
                assert!(
                    wav == fixture(&format!("afsk_{tag}_{name}.wav")),
                    "afsk {tag} {name}"
                );
                let stack = painful_stack_encode(&input, nr).unwrap();
                assert!(
                    stack == fixture(&format!("stack_{tag}_{name}.wav")),
                    "stack {tag} {name}"
                );
            }
        }
    }

    #[test]
    fn decoders_accept_js_output() {
        for name in FIXTURE_INPUTS {
            let input = fixture(&format!("input_{name}.bin"));
            assert_eq!(
                rs_decode(&fixture(&format!("rs_{name}.bin"))).unwrap(),
                (input.clone(), 0)
            );
            assert_eq!(
                lzw_decompress(&fixture(&format!("lzw_{name}.Z"))).unwrap(),
                input
            );
            assert_eq!(
                ac3_unframe(&fixture(&format!("ac3_{name}.bin"))).unwrap(),
                input
            );
            for tag in ["none", "dolby"] {
                assert_eq!(
                    afsk_demodulate(&fixture(&format!("afsk_{tag}_{name}.wav"))).unwrap(),
                    input
                );
                assert_eq!(
                    painful_stack_decode(&fixture(&format!("stack_{tag}_{name}.wav"))).unwrap(),
                    input
                );
            }
        }
    }

    #[test]
    fn large_outputs_match_js_hashes() {
        let r4096 = rand_bytes(4096, 77);
        let all: Vec<u8> = (0..=255).collect();
        let doc = format!("{{\"a\":1,\"b\":[1,2,3],\"c\":\"{}\"}}", "x".repeat(2000)).into_bytes();
        let r500 = rand_bytes(500, 55);
        let mut abc = b"abc".repeat(30000);
        abc.extend(rand_bytes(120000, 24));
        let none = NoiseReduction::None;
        let dolby = NoiseReduction::DolbyBStyle;
        let r1000 = rand_bytes(1000, 1000);
        let outputs: Vec<(&str, Vec<u8>)> = vec![
            (
                "afsk_none_rand4096_seed77",
                afsk_modulate(&r4096, none).unwrap(),
            ),
            (
                "afsk_dolby_rand4096_seed77",
                afsk_modulate(&r4096, dolby).unwrap(),
            ),
            ("afsk_none_all256", afsk_modulate(&all, none).unwrap()),
            ("afsk_dolby_all256", afsk_modulate(&all, dolby).unwrap()),
            (
                "stack_none_doc2000",
                painful_stack_encode(&doc, none).unwrap(),
            ),
            (
                "stack_dolby_doc2000",
                painful_stack_encode(&doc, dolby).unwrap(),
            ),
            (
                "stack_none_rand500_seed55",
                painful_stack_encode(&r500, none).unwrap(),
            ),
            (
                "stack_dolby_rand500_seed55",
                painful_stack_encode(&r500, dolby).unwrap(),
            ),
            (
                "lzw_rand200000_seed23",
                lzw_compress(&rand_bytes(200000, 23)),
            ),
            ("lzw_zeros70000", lzw_compress(&vec![0u8; 70000])),
            ("lzw_abc90000_rand120000_seed24", lzw_compress(&abc)),
            ("rs_rand1000_seed1000", rs_encode(&r1000)),
            ("ac3_rand1000_seed1000", ac3_frame(&r1000)),
        ];
        let hashes = String::from_utf8(fixture("hashes.txt")).unwrap();
        let mut checked = 0;
        for line in hashes.lines().filter(|l| !l.is_empty()) {
            let mut it = line.split(' ');
            let (label, len, hash) = (it.next().unwrap(), it.next().unwrap(), it.next().unwrap());
            let (_, out) = outputs.iter().find(|(l, _)| *l == label).expect(label);
            assert_eq!(out.len().to_string(), len, "{label} length");
            assert_eq!(format!("{:016x}", fnv64(out)), hash, "{label} hash");
            checked += 1;
        }
        assert_eq!(checked, outputs.len());
    }

    #[test]
    fn deterministic_trig_sanity() {
        for i in 0..20000 {
            let x = f64::from(i) * 0.0123456789 - 50.0;
            assert!((det_sin(x) - x.sin()).abs() < 1e-15, "sin {x}");
            assert!((det_cos(x) - x.cos()).abs() < 1e-15, "cos {x}");
        }
        assert_eq!(js_round(-0.5), 0.0);
        assert_eq!(js_round(2.5), 3.0);
        assert_eq!(js_round(-2.5), -2.0);
        assert_eq!(js_round(0.49999999999999994), 0.0);
    }

    // ───────────── Reed–Solomon ─────────────

    fn codeword_spans(len: usize) -> Vec<(usize, usize)> {
        let mut spans = vec![];
        let mut p = 9;
        let mut off = 0;
        while off < len {
            let k = RS_K.min(len - off);
            spans.push((p, k + RS_NSYM));
            p += k + RS_NSYM;
            off += RS_K;
        }
        spans
    }
    fn corrupt(enc: &[u8], len: usize, n_err: usize, r: &mut Rng) -> Vec<u8> {
        let mut bad = enc.to_vec();
        for (start, size) in codeword_spans(len) {
            let mut picked: Vec<usize> = vec![];
            while picked.len() < n_err.min(size) {
                let i = r.below(size);
                if !picked.contains(&i) {
                    picked.push(i);
                }
            }
            for i in picked {
                bad[start + i] ^= (1 + r.below(255)) as u8;
            }
        }
        bad
    }

    #[test]
    fn rs_round_trips() {
        for (name, data) in samples() {
            let enc = rs_encode(&data);
            assert_eq!(&enc[0..5], b"RS255", "{name}");
            assert_eq!(
                u32::from_be_bytes(enc[5..9].try_into().unwrap()) as usize,
                data.len()
            );
            assert_eq!(
                enc.len(),
                9 + data.len() + data.len().div_ceil(RS_K) * RS_NSYM
            );
            assert_eq!(rs_decode(&enc).unwrap(), (data, 0), "{name}");
        }
    }

    #[test]
    fn rs_single_and_double_errors() {
        let data = rand_bytes(300, 7);
        let enc = rs_encode(&data);
        for pos in [9, 50, 9 + 222, 9 + 254, enc.len() - 1] {
            let mut bad = enc.clone();
            bad[pos] ^= 0xa5;
            assert_eq!(rs_decode(&bad).unwrap(), (data.clone(), 1));
        }
        let mut bad = enc.clone();
        bad[10] ^= 1;
        bad[200] ^= 0xff;
        assert_eq!(rs_decode(&bad).unwrap().1, 2);
    }

    #[test]
    fn rs_corrects_16_errors_per_codeword() {
        let mut r = Rng(1234);
        for len in [1usize, 100, 223, 224, 446, 1000] {
            let data = rand_bytes(len, len as u32 + 99);
            let enc = rs_encode(&data);
            for _ in 0..5 {
                let bad = corrupt(&enc, len, 16, &mut r);
                let (out, corrected) = rs_decode(&bad).unwrap();
                assert_eq!(out, data);
                assert_eq!(corrected, 16 * codeword_spans(len).len(), "len {len}");
            }
        }
    }

    #[test]
    fn rs_fails_cleanly_on_17_to_40_errors() {
        let mut r = Rng(98765);
        let data = rand_bytes(223, 5);
        let enc = rs_encode(&data);
        for trial in 0..300 {
            let n_err = 17 + trial % 24;
            let err = rs_decode(&corrupt(&enc, data.len(), n_err, &mut r)).unwrap_err();
            assert!(err.contains("uncorrectable"), "trial {trial}: {err}");
        }
        // Shortened block: errors must never be "corrected" into virtual padding.
        let small = rand_bytes(10, 6);
        let enc_small = rs_encode(&small);
        for trial in 0..100 {
            let err =
                rs_decode(&corrupt(&enc_small, small.len(), 17 + trial % 25, &mut r)).unwrap_err();
            assert!(err.contains("uncorrectable"), "{err}");
        }
    }

    #[test]
    fn rs_rejects_bad_headers_and_lengths() {
        let enc = rs_encode(&rand_bytes(50, 1));
        assert!(rs_decode(&enc[..5]).unwrap_err().contains("shorter"));
        let mut bad_magic = enc.clone();
        bad_magic[0] = 0x51;
        assert!(rs_decode(&bad_magic).unwrap_err().contains("magic"));
        assert!(rs_decode(&enc[..enc.len() - 1])
            .unwrap_err()
            .contains("declares"));
        let mut longer = enc.clone();
        longer.push(0);
        assert!(rs_decode(&longer).unwrap_err().contains("declares"));
        let mut forged = enc.clone();
        forged[5..9].copy_from_slice(&0xffff_ffffu32.to_be_bytes());
        assert!(rs_decode(&forged)
            .unwrap_err()
            .contains("declares 4294967295"));
    }

    // ───────────── LZW .Z ─────────────

    #[test]
    fn lzw_round_trips_and_header() {
        let mut cases = samples();
        cases.push(("zeros 70000".into(), vec![0; 70000]));
        cases.push(("random 150000".into(), rand_bytes(150000, 3)));
        for (name, data) in cases {
            let z = lzw_compress(&data);
            assert_eq!(&z[..3], &[0x1f, 0x9d, 0x90], "{name}");
            assert_eq!(lzw_decompress(&z).unwrap(), data, "{name}");
        }
        assert!(lzw_compress(&text()).len() < text().len());
    }

    #[test]
    fn lzw_reaches_16_bits_and_clears() {
        let data = rand_bytes(200000, 11);
        let mut stats = LzwStats::default();
        let out = lzw_decompress_with_limit(&lzw_compress(&data), LZW_MAX_OUTPUT, Some(&mut stats))
            .unwrap();
        assert_eq!(out, data);
        assert_eq!(stats.max_bits_reached, 16);
        assert!(stats.clears >= 1);
    }

    #[test]
    fn lzw_output_decompresses_with_gzip() {
        if !have("gzip") {
            eprintln!("skipped: gzip not installed");
            return;
        }
        let mut mixed = b"abc".repeat(30000);
        mixed.extend(rand_bytes(120000, 24));
        let inputs = vec![
            vec![0x42],
            text(),
            rand_bytes(400, 21),
            rand_bytes(5000, 22),
            rand_bytes(200000, 23),
            mixed,
        ];
        for data in inputs {
            let (ok, out) = pipe("gzip", &["-dc"], &lzw_compress(&data));
            assert!(ok, "gzip -dc failed for {} bytes", data.len());
            assert!(out == data, "gzip output mismatch for {} bytes", data.len());
        }
    }

    #[test]
    fn lzw_decodes_system_compress_output() {
        if !have("compress") {
            eprintln!("skipped: compress not installed");
            return;
        }
        let lines = b"the quick brown fox jumps over the lazy middleware\n".repeat(6000);
        let mut data = lines.clone();
        data.extend(rand_bytes(300000, 31));
        for (i, input) in [text(), lines, data].into_iter().enumerate() {
            let (_, z) = pipe("compress", &["-c", "-f"], &input);
            assert!(z.len() > 3, "compress produced no output");
            let mut stats = LzwStats::default();
            let out = lzw_decompress_with_limit(&z, LZW_MAX_OUTPUT, Some(&mut stats)).unwrap();
            assert!(out == input);
            if i == 2 {
                assert!(stats.clears >= 1, "expected compress to emit CLEAR");
            }
        }
    }

    #[test]
    fn lzw_rejects_corrupt_input_and_bombs() {
        let e = |b: &[u8]| lzw_decompress(b).unwrap_err();
        assert!(e(&[0x1f, 0x8b, 0x08]).contains("magic"));
        assert!(e(&[0x1f, 0x9d, 0x91]).contains("maxbits"));
        assert!(e(&[0x1f, 0x9d, 0xf0]).contains("reserved"));
        assert!(e(&[0x1f, 0x9d]).contains("too short"));
        assert!(e(&[0x1f, 0x9d, 0x90, (300 & 0xff) as u8, (300 >> 8) as u8]).contains("literal"));
        let bits: u32 = 0x41 | (400 << 9);
        assert!(e(&[
            0x1f,
            0x9d,
            0x90,
            bits as u8,
            (bits >> 8) as u8,
            (bits >> 16) as u8
        ])
        .contains("corrupt"));
        let bomb = lzw_compress(&vec![0u8; 9 * 1024 * 1024]);
        assert!(e(&bomb).contains("bomb"));
        let small = lzw_compress(&[0u8; 5000]);
        assert!(lzw_decompress_with_limit(&small, 4096, None)
            .unwrap_err()
            .contains("bomb"));
        assert_eq!(
            lzw_decompress_with_limit(&small, 5000, None).unwrap().len(),
            5000
        );
    }

    // ───────────── μ-law + AFSK ─────────────

    #[test]
    fn ulaw_reference_values_and_monotonicity() {
        assert_eq!(linear_to_ulaw(0.0), 0xff);
        assert_eq!(ulaw_to_linear(0xff), 0);
        assert_eq!(ulaw_to_linear(0x7f), 0);
        assert_eq!(ulaw_to_linear(0x00), -32124);
        assert_eq!(ulaw_to_linear(0x80), 32124);
        assert_eq!(linear_to_ulaw(32767.0), 0x80);
        assert_eq!(linear_to_ulaw(-32768.0), 0x00);
        assert_eq!(linear_to_ulaw(f64::NAN), 0xff);
        for u in 0..=255u8 {
            let want = if u == 0x7f { 0xff } else { u };
            assert_eq!(linear_to_ulaw(f64::from(ulaw_to_linear(u))), want);
        }
        let mut prev = i16::MIN;
        for x in (-32768..=32767).step_by(37) {
            let y = ulaw_to_linear(linear_to_ulaw(f64::from(x)));
            assert!(y >= prev);
            prev = y;
        }
    }

    #[test]
    fn afsk_wav_header_is_valid() {
        for nr in modes() {
            let wav = afsk_modulate(b"hi", nr).unwrap();
            assert_eq!(&wav[0..4], b"RIFF");
            assert_eq!(le32(&wav, 4) as usize, wav.len() - 8);
            assert_eq!(&wav[8..12], b"WAVE");
            assert_eq!(&wav[12..16], b"fmt ");
            assert_eq!(le32(&wav, 16), 18);
            assert_eq!(le16(&wav, 20), 7);
            assert_eq!(le16(&wav, 22), 1);
            assert_eq!(le32(&wav, 24), 8000);
            assert_eq!(le32(&wav, 28), 8000);
            assert_eq!(le16(&wav, 32), 1);
            assert_eq!(le16(&wav, 34), 8);
            let info = parse_wav(&wav).unwrap();
            assert_eq!(
                le32(info.chunk(b"fact").unwrap(), 0) as usize,
                info.data.len()
            );
            let nrsy = info.chunk(b"nrsy");
            assert_eq!(nrsy.is_some(), nr == NoiseReduction::DolbyBStyle);
            if let Some(c) = nrsy {
                assert!(String::from_utf8_lossy(c).contains("Dolby-B-style (unofficial emulation)"));
            }
        }
    }

    #[test]
    fn afsk_round_trips_with_and_without_nr() {
        let all: Vec<u8> = (0..=255).collect();
        let cases = vec![
            vec![],
            vec![0],
            vec![0x00; 300],
            vec![0xff; 300],
            vec![0x55; 300],
            vec![0xaa; 300],
            all,
            text(),
            rand_bytes(AFSK_MAX_BYTES, 77),
        ];
        for nr in modes() {
            for data in &cases {
                let wav = afsk_modulate(data, nr).unwrap();
                assert!(
                    afsk_demodulate(&wav).unwrap() == *data,
                    "{nr:?} {} bytes",
                    data.len()
                );
            }
        }
        let a = afsk_modulate(&text(), NoiseReduction::None).unwrap();
        let b = afsk_modulate(&text(), NoiseReduction::DolbyBStyle).unwrap();
        assert_ne!(parse_wav(&a).unwrap().data, parse_wav(&b).unwrap().data);
    }

    #[test]
    fn afsk_limits_and_validation() {
        let err = afsk_modulate(&vec![0; AFSK_MAX_BYTES + 1], NoiseReduction::None).unwrap_err();
        assert!(err.contains("4096-byte"));
        assert!(afsk_demodulate(b"not a wav file at all")
            .unwrap_err()
            .contains("RIFF"));
        let wav = afsk_modulate(b"x", NoiseReduction::None).unwrap();
        let mut pcm = wav.clone();
        pcm[20..22].copy_from_slice(&1u16.to_le_bytes());
        assert!(afsk_demodulate(&pcm).unwrap_err().contains("format tag 1"));
        let mut rate = wav.clone();
        rate[24..28].copy_from_slice(&11025u32.to_le_bytes());
        assert!(afsk_demodulate(&rate).unwrap_err().contains("sample rate"));
        let data_len = parse_wav(&wav).unwrap().data.len();
        let mut silent = wav.clone();
        let n = silent.len();
        silent[n - data_len..].fill(0xff);
        assert!(afsk_demodulate(&silent).unwrap_err().contains("no carrier"));
        let mut overrun = wav.clone();
        overrun[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(afsk_demodulate(&overrun).unwrap_err().contains("overruns"));
        let mut bad_nr = afsk_modulate(b"x", NoiseReduction::DolbyBStyle).unwrap();
        let p = bad_nr.windows(4).position(|w| w == b"NRB1").unwrap();
        bad_nr[p + 12..p + 16].copy_from_slice(&1.5f32.to_le_bytes());
        assert!(afsk_demodulate(&bad_nr)
            .unwrap_err()
            .contains("implausible"));
    }

    // ───────────── AC-3-style frames ─────────────

    #[test]
    fn crc16_check_value() {
        assert_eq!(crc16_ac3(b"123456789"), 0xfee8);
    }

    #[test]
    fn ac3_round_trips_and_layout() {
        let mut cases = samples();
        cases.push(("115".into(), rand_bytes(115, 1)));
        cases.push(("116".into(), rand_bytes(116, 2)));
        cases.push(("230".into(), rand_bytes(230, 3)));
        for (name, data) in cases {
            let f = ac3_frame(&data);
            assert_eq!(
                f.len(),
                data.len().div_ceil(AC3_PAYLOAD_BYTES).max(1) * AC3_FRAME_BYTES,
                "{name}"
            );
            for fr in f.chunks(AC3_FRAME_BYTES) {
                assert_eq!(be16(fr, 0), 0x0b77);
            }
            assert_eq!(ac3_unframe(&f).unwrap(), data, "{name}");
        }
    }

    #[test]
    fn ac3_detects_tampering() {
        let f = ac3_frame(&rand_bytes(300, 9)); // 3 frames
        let flip = |i: usize| {
            let mut b = f.clone();
            b[i] ^= 0x10;
            ac3_unframe(&b).unwrap_err()
        };
        assert!(flip(0).contains("sync"));
        assert!(flip(40).contains("CRC1"));
        assert!(flip(2).contains("CRC1"));
        assert!(flip(100).contains("CRC2"));
        assert!(flip(127).contains("CRC2"));
        assert!(flip(128 + 60).contains("frame 1: CRC1"));
        assert!(ac3_unframe(&f[..f.len() - 1])
            .unwrap_err()
            .contains("whole number"));
        assert!(ac3_unframe(&[]).unwrap_err().contains("no frames"));
        let dropped = [&f[..128], &f[256..]].concat();
        assert!(ac3_unframe(&dropped).unwrap_err().contains("sequence"));
        let reordered = [&f[128..256], &f[..128], &f[256..]].concat();
        assert!(ac3_unframe(&reordered).unwrap_err().contains("sequence"));
        assert!(ac3_unframe(&f[..256]).unwrap_err().contains("truncated"));
    }

    // ───────────── Full stack ─────────────

    #[test]
    fn painful_stack_round_trips() {
        let doc = format!("{{\"a\":1,\"b\":[1,2,3],\"c\":\"{}\"}}", "x".repeat(2000)).into_bytes();
        let cases = vec![vec![], vec![7], text(), rand_bytes(500, 55), doc];
        for nr in modes() {
            for data in &cases {
                let wav = painful_stack_encode(data, nr).unwrap();
                assert_eq!(le16(&wav, 20), 7);
                assert!(painful_stack_decode(&wav).unwrap() == *data);
            }
        }
    }

    #[test]
    fn painful_stack_reports_its_size_limit() {
        let err = painful_stack_encode(&rand_bytes(3000, 66), NoiseReduction::None).unwrap_err();
        assert!(err.contains("Bell 202 limit"));
    }

    // ───────────── hostile input ─────────────

    #[test]
    fn decoders_never_panic_on_hostile_input() {
        let mut r = Rng(0xdead_beef);
        let seeds: Vec<Vec<u8>> = vec![
            rs_encode(&text()),
            lzw_compress(&text()),
            ac3_frame(&text()),
            afsk_modulate(b"hostile", NoiseReduction::DolbyBStyle).unwrap(),
            painful_stack_encode(b"{\"x\":1}", NoiseReduction::None).unwrap(),
        ];
        for seed in &seeds {
            for trial in 0..120 {
                let mut b = seed.clone();
                match trial % 4 {
                    0 => b.truncate(r.below(b.len() + 1)),
                    1 => {
                        for _ in 0..1 + r.below(8) {
                            let i = r.below(b.len());
                            b[i] ^= 1 + r.below(255) as u8;
                        }
                    }
                    2 => {
                        // Corrupt header-ish bytes, where lengths and sizes live.
                        for _ in 0..1 + r.below(4) {
                            let i = r.below(b.len().min(64));
                            b[i] = r.below(256) as u8;
                        }
                    }
                    _ => b = (0..r.below(600)).map(|_| r.below(256) as u8).collect(),
                }
                let _ = rs_decode(&b);
                let _ = lzw_decompress(&b);
                let _ = ac3_unframe(&b);
                let _ = afsk_demodulate(&b);
                let _ = painful_stack_decode(&b);
            }
        }
        // Valid containers with hostile declared sizes.
        let mut z = vec![0x1f, 0x9d, 0x10];
        z.extend((0..4000).map(|_| r.below(256) as u8));
        let _ = lzw_decompress(&z); // non-block mode, random codes
        let mut riff = b"RIFF\xff\xff\xff\xffWAVEfmt \xff\xff\xff\xff".to_vec();
        riff.extend([0u8; 16]);
        assert!(afsk_demodulate(&riff).is_err());
    }
}

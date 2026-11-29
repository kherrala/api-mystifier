//! Pure-Rust legacy cryptographic & encoding primitives:
//! - SHA-1 (FIPS 180-4) for XML-DSig `xmldsig#sha1`
//! - HMAC-SHA1 (RFC 2104) for XML-DSig `xmldsig#hmac-sha1`
//! - MD5 (RFC 1321) for mangled `Content-MD5` checks
//! - Base64 with mandatory RFC 2045 76-character CRLF line wrapping
//! - Constant-time byte comparison
//! - Luhn batch control total and ROT13 verb obfuscation

/// Compute SHA-1 digest (20 bytes) per FIPS 180-4.
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for chunk in msg.chunks_exact(64) {
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// Compute HMAC-SHA1 (20 bytes) per RFC 2104.
pub fn hmac_sha1(key: &[u8], message: &[u8]) -> [u8; 20] {
    let mut block_key = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha1(key);
        block_key[..20].copy_from_slice(&hashed);
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }

    let mut o_key_pad = [0x5cu8; 64];
    let mut i_key_pad = [0x36u8; 64];
    for i in 0..64 {
        o_key_pad[i] ^= block_key[i];
        i_key_pad[i] ^= block_key[i];
    }

    let mut inner = Vec::with_capacity(64 + message.len());
    inner.extend_from_slice(&i_key_pad);
    inner.extend_from_slice(message);
    let inner_hash = sha1(&inner);

    let mut outer = [0u8; 84];
    outer[..64].copy_from_slice(&o_key_pad);
    outer[64..84].copy_from_slice(&inner_hash);
    sha1(&outer)
}

/// Compute MD5 digest (16 bytes) per RFC 1321.
pub fn md5(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xEFCD_AB89;
    let mut c0: u32 = 0x98BA_DCFE;
    let mut d0: u32 = 0x1032_5476;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut m = [0u32; 16];
    for chunk in msg.chunks_exact(64) {
        for i in 0..16 {
            m[i] = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard Base64 encoder (no line wraps).
pub fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64_TABLE[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_TABLE[((n >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_TABLE[(n & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// RFC 2045 Base64 encoder with mandatory 76-character (or custom width) CRLF line wrapping.
/// For short XML-DSig signatures (28 chars), we also support a cursed 16-char legacy punch-card wrap!
pub fn base64_encode_wrapped(input: &[u8], line_width: usize) -> String {
    let raw = base64_encode(input);
    if line_width == 0 || raw.len() <= line_width {
        return raw;
    }
    let mut wrapped = String::with_capacity(raw.len() + (raw.len() / line_width) * 2);
    let bytes = raw.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        let end = (idx + line_width).min(bytes.len());
        wrapped.push_str(&raw[idx..end]);
        if end < bytes.len() {
            wrapped.push_str("\r\n");
        }
        idx = end;
    }
    wrapped
}

/// Strictly validates that Base64 is wrapped with CRLF at exact `line_width` intervals if longer than `line_width`.
pub fn base64_decode_strict_wrapped(input: &str, line_width: usize) -> Result<Vec<u8>, String> {
    let trimmed = input.trim_matches(|c| c == ' ' || c == '\t');
    let clean_len = trimmed
        .bytes()
        .filter(|&b| b != b'\r' && b != b'\n')
        .count();
    if line_width > 0 && clean_len > line_width {
        if !trimmed.contains("\r\n") {
            return Err(format!(
                "ERR_UNWRAPPED_BASE64: Base64 longer than {} chars MUST use RFC 2045 CRLF line breaks every {} chars",
                line_width, line_width
            ));
        }
        let lines: Vec<&str> = trimmed.split("\r\n").collect();
        for (i, line) in lines.iter().enumerate() {
            if line.contains('\n') || line.contains('\r') {
                return Err(
                    "ERR_BARE_LF_IN_BASE64: Bare LF/CR detected; strict CRLF required".to_string(),
                );
            }
            if i + 1 < lines.len() && line.len() != line_width {
                return Err(format!(
                    "ERR_BASE64_LINE_WIDTH: Line {} has length {}, expected exactly {}",
                    i + 1,
                    line.len(),
                    line_width
                ));
            }
        }
    }
    base64_decode(trimmed)
}

/// Standard Base64 decoder (ignores ASCII whitespace).
pub fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut vals = Vec::with_capacity(input.len());
    let mut padding = 0usize;
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' => {
                if padding > 0 {
                    return Err("Invalid Base64 data after padding".to_string());
                }
                vals.push(b - b'A');
            }
            b'a'..=b'z' => {
                if padding > 0 {
                    return Err("Invalid Base64 data after padding".to_string());
                }
                vals.push(b - b'a' + 26);
            }
            b'0'..=b'9' => {
                if padding > 0 {
                    return Err("Invalid Base64 data after padding".to_string());
                }
                vals.push(b - b'0' + 52);
            }
            b'+' => {
                if padding > 0 {
                    return Err("Invalid Base64 data after padding".to_string());
                }
                vals.push(62);
            }
            b'/' => {
                if padding > 0 {
                    return Err("Invalid Base64 data after padding".to_string());
                }
                vals.push(63);
            }
            b'=' => {
                padding += 1;
                vals.push(0);
            }
            b' ' | b'\t' | b'\r' | b'\n' => {}
            _ => return Err(format!("Invalid Base64 character: 0x{:02X}", b)),
        }
    }
    if vals.len() % 4 != 0 || padding > 2 {
        return Err("Invalid Base64 length or padding".to_string());
    }
    let mut out = Vec::with_capacity((vals.len() / 4) * 3);
    for (idx, chunk) in vals.chunks_exact(4).enumerate() {
        let n = ((chunk[0] as u32) << 18)
            | ((chunk[1] as u32) << 12)
            | ((chunk[2] as u32) << 6)
            | (chunk[3] as u32);
        let is_last = (idx + 1) * 4 == vals.len();
        out.push(((n >> 16) & 0xFF) as u8);
        if !is_last || padding < 2 {
            out.push(((n >> 8) & 0xFF) as u8);
        }
        if !is_last || padding == 0 {
            out.push((n & 0xFF) as u8);
        }
    }
    Ok(out)
}

/// Constant-time slice equality check for MAC / signature verification.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// ROT13 ASCII transform used to obfuscate `X-Original-Verb-Encoded`.
pub fn rot13(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='z' => ((((c as u8 - b'a') + 13) % 26) + b'a') as char,
            'A'..='Z' => ((((c as u8 - b'A') + 13) % 26) + b'A') as char,
            _ => c,
        })
        .collect()
}

/// Encode an HTTP verb into our cursed header format: Base64(ROT13(VERB)).
pub fn encode_cursed_verb(verb: &str) -> String {
    base64_encode(rot13(&verb.to_ascii_uppercase()).as_bytes())
}

/// Decode our cursed HTTP verb header: ROT13(Base64Decode(header)).
pub fn decode_cursed_verb(encoded: &str) -> Result<String, String> {
    let raw = base64_decode(encoded)?;
    let s =
        String::from_utf8(raw).map_err(|_| "Verb payload is not valid ASCII/UTF-8".to_string())?;
    let verb = rot13(&s);
    match verb.as_str() {
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS" => Ok(verb),
        _ => Err(format!(
            "Decoded verb '{}' is not a recognized HTTP verb",
            verb
        )),
    }
}

/// Compute Luhn check digit for numeric request sequence IDs (Mainframe Batch Control Total).
pub fn luhn_check_digit(num: u64) -> u8 {
    let s = num.to_string();
    let mut sum = 0u32;
    for (idx, ch) in s.chars().rev().enumerate() {
        let mut d = ch.to_digit(10).unwrap_or(0);
        if idx % 2 == 0 {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
    }
    ((10 - (sum % 10)) % 10) as u8
}

/// Hex-encode bytes lowercase.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}

/// Hex-encode bytes uppercase.
pub fn hex_encode_upper(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}

/// Compute SHA-256 digest (32 bytes) per FIPS 180-4.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in msg.chunks_exact(64) {
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Compute HMAC-SHA256 (32 bytes) per RFC 2104.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block_key = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        block_key[..32].copy_from_slice(&hashed);
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }

    let mut o_key_pad = [0x5cu8; 64];
    let mut i_key_pad = [0x36u8; 64];
    for i in 0..64 {
        o_key_pad[i] ^= block_key[i];
        i_key_pad[i] ^= block_key[i];
    }

    let mut inner = Vec::with_capacity(64 + message.len());
    inner.extend_from_slice(&i_key_pad);
    inner.extend_from_slice(message);
    let inner_hash = sha256(&inner);

    let mut outer = [0u8; 96];
    outer[..64].copy_from_slice(&o_key_pad);
    outer[64..96].copy_from_slice(&inner_hash);
    sha256(&outer)
}

/// Compute HMAC-MD5 (16 bytes) per RFC 2104 (for maximum legacy insecurity!).
pub fn hmac_md5(key: &[u8], message: &[u8]) -> [u8; 16] {
    let mut block_key = [0u8; 64];
    if key.len() > 64 {
        let hashed = md5(key);
        block_key[..16].copy_from_slice(&hashed);
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }

    let mut o_key_pad = [0x5cu8; 64];
    let mut i_key_pad = [0x36u8; 64];
    for i in 0..64 {
        o_key_pad[i] ^= block_key[i];
        i_key_pad[i] ^= block_key[i];
    }

    let mut inner = Vec::with_capacity(64 + message.len());
    inner.extend_from_slice(&i_key_pad);
    inner.extend_from_slice(message);
    let inner_hash = md5(&inner);

    let mut outer = [0u8; 80];
    outer[..64].copy_from_slice(&o_key_pad);
    outer[64..80].copy_from_slice(&inner_hash);
    md5(&outer)
}

/// Compute MD4 digest (16 bytes) per RFC 1320 (obsolete 1990 hash for maximum legacy horror).
pub fn md4(data: &[u8]) -> [u8; 16] {
    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xEFCD_AB89;
    let mut c0: u32 = 0x98BA_DCFE;
    let mut d0: u32 = 0x1032_5476;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let f = |x: u32, y: u32, z: u32| (x & y) | ((!x) & z);
    let g = |x: u32, y: u32, z: u32| (x & y) | (x & z) | (y & z);
    let h = |x: u32, y: u32, z: u32| x ^ y ^ z;

    let mut x = [0u32; 16];
    for chunk in msg.chunks_exact(64) {
        for i in 0..16 {
            x[i] = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);

        // Round 1
        for &i in &[0usize, 4, 8, 12] {
            a = a.wrapping_add(f(b, c, d)).wrapping_add(x[i]).rotate_left(3);
            d = d
                .wrapping_add(f(a, b, c))
                .wrapping_add(x[i + 1])
                .rotate_left(7);
            c = c
                .wrapping_add(f(d, a, b))
                .wrapping_add(x[i + 2])
                .rotate_left(11);
            b = b
                .wrapping_add(f(c, d, a))
                .wrapping_add(x[i + 3])
                .rotate_left(19);
        }
        // Round 2
        for &i in &[0usize, 1, 2, 3] {
            a = a
                .wrapping_add(g(b, c, d))
                .wrapping_add(x[i])
                .wrapping_add(0x5A82_7999)
                .rotate_left(3);
            d = d
                .wrapping_add(g(a, b, c))
                .wrapping_add(x[i + 4])
                .wrapping_add(0x5A82_7999)
                .rotate_left(5);
            c = c
                .wrapping_add(g(d, a, b))
                .wrapping_add(x[i + 8])
                .wrapping_add(0x5A82_7999)
                .rotate_left(9);
            b = b
                .wrapping_add(g(c, d, a))
                .wrapping_add(x[i + 12])
                .wrapping_add(0x5A82_7999)
                .rotate_left(13);
        }
        // Round 3
        for &i in &[0usize, 2, 1, 3] {
            a = a
                .wrapping_add(h(b, c, d))
                .wrapping_add(x[i])
                .wrapping_add(0x6ED9_EBA1)
                .rotate_left(3);
            d = d
                .wrapping_add(h(a, b, c))
                .wrapping_add(x[i + 8])
                .wrapping_add(0x6ED9_EBA1)
                .rotate_left(9);
            c = c
                .wrapping_add(h(d, a, b))
                .wrapping_add(x[i + 4])
                .wrapping_add(0x6ED9_EBA1)
                .rotate_left(11);
            b = b
                .wrapping_add(h(c, d, a))
                .wrapping_add(x[i + 12])
                .wrapping_add(0x6ED9_EBA1)
                .rotate_left(15);
        }

        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

/// Compute HMAC-MD4 (16 bytes) per RFC 2104 (64-byte block size).
pub fn hmac_md4(key: &[u8], message: &[u8]) -> [u8; 16] {
    let mut block_key = [0u8; 64];
    if key.len() > 64 {
        let hashed = md4(key);
        block_key[..16].copy_from_slice(&hashed);
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }
    let mut o_key_pad = [0x5cu8; 64];
    let mut i_key_pad = [0x36u8; 64];
    for i in 0..64 {
        o_key_pad[i] ^= block_key[i];
        i_key_pad[i] ^= block_key[i];
    }
    let mut inner = Vec::with_capacity(64 + message.len());
    inner.extend_from_slice(&i_key_pad);
    inner.extend_from_slice(message);
    let inner_hash = md4(&inner);

    let mut outer = [0u8; 80];
    outer[..64].copy_from_slice(&o_key_pad);
    outer[64..80].copy_from_slice(&inner_hash);
    md4(&outer)
}

/// Compute MD2 digest (16 bytes) per RFC 1319 (1989 8-bit CPU hash with Pi S-box & checksum block).
pub fn md2(data: &[u8]) -> [u8; 16] {
    const PI_SUBST: [u8; 256] = [
        41, 46, 67, 201, 162, 216, 124, 1, 61, 54, 84, 161, 236, 240, 6, 19, 98, 167, 5, 243, 192,
        199, 115, 140, 152, 147, 43, 217, 188, 76, 130, 202, 30, 155, 87, 60, 253, 212, 224, 22,
        103, 66, 111, 24, 138, 23, 229, 18, 190, 78, 196, 214, 218, 158, 222, 73, 160, 251, 245,
        142, 187, 47, 238, 122, 169, 104, 121, 145, 21, 178, 7, 63, 148, 194, 16, 137, 11, 34, 95,
        33, 128, 127, 93, 154, 90, 144, 50, 39, 53, 62, 204, 231, 191, 247, 151, 3, 255, 25, 48,
        179, 72, 165, 181, 209, 215, 94, 146, 42, 172, 86, 170, 198, 79, 184, 56, 210, 150, 164,
        125, 182, 118, 252, 107, 226, 156, 116, 4, 241, 69, 157, 112, 89, 100, 113, 135, 32, 134,
        91, 207, 101, 230, 45, 168, 2, 27, 96, 37, 173, 174, 176, 185, 246, 28, 70, 97, 105, 52,
        64, 126, 15, 85, 71, 163, 35, 221, 81, 175, 58, 195, 92, 249, 206, 186, 197, 234, 38, 44,
        83, 13, 110, 133, 40, 132, 9, 211, 223, 205, 244, 65, 129, 77, 82, 106, 220, 55, 200, 108,
        193, 171, 250, 36, 225, 123, 8, 12, 189, 177, 74, 120, 136, 149, 139, 227, 99, 232, 109,
        233, 203, 213, 254, 59, 0, 29, 57, 242, 239, 183, 14, 102, 88, 208, 228, 166, 119, 114,
        248, 235, 117, 75, 10, 49, 68, 80, 180, 143, 237, 31, 26, 219, 153, 141, 51, 159, 17, 131,
        20,
    ];

    let pad_len = 16 - (data.len() % 16);
    let mut padded = Vec::with_capacity(data.len() + pad_len + 16);
    padded.extend_from_slice(data);
    padded.resize(data.len() + pad_len, pad_len as u8);

    // Step 2: Append 16-byte MD2 checksum block
    let mut checksum = [0u8; 16];
    let mut l = 0u8;
    for block in padded.chunks_exact(16) {
        for j in 0..16 {
            let idx = (block[j] ^ l) as usize;
            checksum[j] ^= PI_SUBST[idx];
            l = checksum[j];
        }
    }
    padded.extend_from_slice(&checksum);

    // Step 3: Process all 16-byte blocks through 18-round 48-byte state
    let mut x = [0u8; 48];
    for block in padded.chunks_exact(16) {
        for j in 0..16 {
            x[16 + j] = block[j];
            x[32 + j] = x[16 + j] ^ x[j];
        }
        let mut t = 0u8;
        for j in 0..18u8 {
            for k in 0..48 {
                t = x[k] ^ PI_SUBST[t as usize];
                x[k] = t;
            }
            t = t.wrapping_add(j);
        }
    }

    let mut out = [0u8; 16];
    out.copy_from_slice(&x[0..16]);
    out
}

/// Compute HMAC-MD2 (16 bytes) using MD2's native 16-byte block size.
pub fn hmac_md2(key: &[u8], message: &[u8]) -> [u8; 16] {
    let mut block_key = [0u8; 16];
    if key.len() > 16 {
        block_key = md2(key);
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }
    let mut o_key_pad = [0x5cu8; 16];
    let mut i_key_pad = [0x36u8; 16];
    for i in 0..16 {
        o_key_pad[i] ^= block_key[i];
        i_key_pad[i] ^= block_key[i];
    }
    let mut inner = Vec::with_capacity(16 + message.len());
    inner.extend_from_slice(&i_key_pad);
    inner.extend_from_slice(message);
    let inner_hash = md2(&inner);

    let mut outer = [0u8; 32];
    outer[..16].copy_from_slice(&o_key_pad);
    outer[16..32].copy_from_slice(&inner_hash);
    md2(&outer)
}

/// Encode bytes into unpadded RFC 4648 Base32 (used by `SplitHeaderMac`).
pub fn base32_encode_nopad(input: &[u8]) -> String {
    const TABLE: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity((input.len() * 8).div_ceil(5));
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &b in input {
        buf = (buf << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(TABLE[((buf >> bits) & 0x1F) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(TABLE[((buf << (5 - bits)) & 0x1F) as usize] as char);
    }
    out
}

/// Fast zero-dependency PRNG (XorShift64*) for random session expiration & salts.
pub struct FastPrng {
    state: u64,
}

impl FastPrng {
    pub fn from_entropy(extra_salt: u64) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9E37_79B9_7F4A_7C15);
        let mut seed = nanos ^ extra_salt.rotate_left(17) ^ 0xA076_1D64_78BD_642F;
        if seed == 0 {
            seed = 0xD1B5_4A32_D192_ED03;
        }
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Generate a uniform-ish value in `min..=max`.
    pub fn range_u64(&mut self, min: u64, max: u64) -> u64 {
        if min >= max {
            return min;
        }
        let span = max - min + 1;
        min + (self.next_u64() % span)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_rfc3174_vectors() {
        assert_eq!(
            hex_encode(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex_encode(&sha1(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
    }

    #[test]
    fn hmac_sha1_rfc2202_vector() {
        let mac = hmac_sha1(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(hex_encode(&mac), "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
    }

    #[test]
    fn md5_rfc1321_vectors() {
        assert_eq!(hex_encode(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex_encode(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
    }

    #[test]
    fn md4_rfc1320_vectors() {
        assert_eq!(hex_encode(&md4(b"")), "31d6cfe0d16ae931b73c59d7e0c089c0");
        assert_eq!(hex_encode(&md4(b"abc")), "a448017aaf21d8525fc10ae87aa6729d");
    }

    #[test]
    fn md2_rfc1319_vectors() {
        assert_eq!(hex_encode(&md2(b"")), "8350e5a3e24c153df2275c9f80692773");
        assert_eq!(hex_encode(&md2(b"abc")), "da853b0d3f88d99b30283a69e6ded6bb");
    }

    #[test]
    fn base64_wrapped_roundtrip() {
        let data = b"Enterprise Service Bus Legacy XML Signature Payload 1999";
        let wrapped = base64_encode_wrapped(data, 16);
        assert!(wrapped.contains("\r\n"));
        assert_eq!(base64_decode_strict_wrapped(&wrapped, 16).unwrap(), data);
        let unwrapped = base64_encode(data);
        assert!(base64_decode_strict_wrapped(&unwrapped, 16).is_err());
    }

    #[test]
    fn cursed_verb_roundtrip() {
        let enc = encode_cursed_verb("DELETE");
        assert_eq!(decode_cursed_verb(&enc).unwrap(), "DELETE");
    }
}

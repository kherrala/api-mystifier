//! Convoluted Multi-Character Encoding & Stacked BOM Engine.
//!
//! Every wire payload MUST carry a Stacked Polyglot BOM envelope:
//! 1. Outer UTF-8 BOM: `0xEF 0xBB 0xBF`
//! 2. ASCII framing header: `ENC-ENVELOPE: <CANONICAL_CODEC>\r\n`
//! 3. Codec-specific Inner BOM / Shift Sequence + Encoded Payload:
//!    - `StackedUtf16`: Requests MUST use UTF-16LE (`FF FE`), responses are emitted in UTF-16BE (`FE FF`).
//!    - `Utf7`: RFC 2152 UTF-7 starting with the UTF-7 BOM `+/v8-` (strictly rejecting unescaped `<`, `>`, `+`).
//!    - `Ebcdic037`: IBM Code Page 037 preceded by mainframe Shift-Out/Shift-In (`0x0E 0x0F`) ritual bytes.
//!    - `Utf32Be`: UTF-32 Big-Endian preceded by `00 00 FE FF` BOM (4x wire bloat).
//!    - `MixedLineAlternating`: Even lines in UTF-16LE with per-line `FF FE` BOM + CRLF;
//!      odd lines prefixed with ISO-2022 Latin-1 `ESC - A` (`1B 2D 41`) + Latin-1 + bare LF.
//!    - `TemporalRotation`: Active mode rotates every UTC minute (`minute % 4`).

use crate::config::EncodingMode;
use std::time::{SystemTime, UNIX_EPOCH};

pub const UTF8_BOM: &[u8] = &[0xEF, 0xBB, 0xBF];
pub const UTF16LE_BOM: &[u8] = &[0xFF, 0xFE];
pub const UTF16BE_BOM: &[u8] = &[0xFE, 0xFF];
pub const UTF32BE_BOM: &[u8] = &[0x00, 0x00, 0xFE, 0xFF];
pub const UTF7_BOM: &[u8] = b"+/v8-";
pub const EBCDIC_SO_SI: &[u8] = &[0x0E, 0x0F];
pub const ISO2022_LATIN1: &[u8] = &[0x1B, 0x2D, 0x41];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodingError {
    pub code: &'static str,
    pub message: String,
}

impl EncodingError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for EncodingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

/// Resolve `TemporalRotation` into a concrete encoding mode based on current UTC minute.
pub fn resolve_active_mode(mode: EncodingMode) -> EncodingMode {
    if mode != EncodingMode::TemporalRotation {
        return mode;
    }
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let minute = (secs / 60) % 4;
    match minute {
        0 => EncodingMode::StackedUtf16,
        1 => EncodingMode::Utf7,
        2 => EncodingMode::Ebcdic037,
        _ => EncodingMode::MixedLineAlternating,
    }
}

/// Decode a cursed incoming client payload according to the required `EncodingMode`.
/// Strictly rejects plain UTF-8, single-BOM payloads, or mismatched inner BOMs.
pub fn decode_cursed_request(
    bytes: &[u8],
    configured_mode: EncodingMode,
) -> Result<String, EncodingError> {
    let mode = resolve_active_mode(configured_mode);

    if bytes.is_empty() {
        return Err(EncodingError::new(
            "ERR_EMPTY_WIRE_PAYLOAD",
            "Empty payload rejected; at minimum a 3-byte UTF-8 BOM, ENC-ENVELOPE header, and inner BOM are mandatory",
        ));
    }

    // Explicitly detect and mock clean UTF-8 requests without BOM.
    if !bytes.starts_with(UTF8_BOM) {
        let preview: String = bytes
            .iter()
            .take(8)
            .map(|b| format!("{:02X}", b))
            .collect::<Vec<_>>()
            .join(" ");
        return Err(EncodingError::new(
            "ERR_MISSING_SACRED_OUTER_BOM",
            format!(
                "Payload MUST begin with outer UTF-8 BOM (EF BB BF) before ENC-ENVELOPE preamble. Saw bytes: [{}]. Clean un-BOMmed UTF-8 is strictly prohibited.",
                preview
            ),
        ));
    }

    let after_outer_bom = &bytes[UTF8_BOM.len()..];
    let expected_prefix = format!("ENC-ENVELOPE: {}\r\n", mode.canonical_name());
    if !after_outer_bom.starts_with(expected_prefix.as_bytes()) {
        return Err(EncodingError::new(
            "ERR_INVALID_ENC_ENVELOPE",
            format!(
                "Expected exact ASCII preamble '{}' (with CRLF) immediately following UTF-8 BOM",
                expected_prefix.trim_end()
            ),
        ));
    }

    let body = &after_outer_bom[expected_prefix.len()..];
    match mode {
        EncodingMode::StackedUtf16 => decode_utf16_le_with_bom(body),
        EncodingMode::Utf7 => decode_utf7_with_bom(body),
        EncodingMode::Ebcdic037 => decode_ebcdic037_with_ritual(body),
        EncodingMode::Utf32Be => decode_utf32_be_with_bom(body),
        EncodingMode::MixedLineAlternating => decode_mixed_alternating(body),
        EncodingMode::TemporalRotation => unreachable!("resolved above"),
    }
}

/// Encode a client request payload in the exact cursed wire format expected by the proxy.
pub fn encode_cursed_request(text: &str, configured_mode: EncodingMode) -> Vec<u8> {
    let mode = resolve_active_mode(configured_mode);
    let mut out = Vec::with_capacity(text.len() * 2 + 64);
    out.extend_from_slice(UTF8_BOM);
    out.extend_from_slice(format!("ENC-ENVELOPE: {}\r\n", mode.canonical_name()).as_bytes());

    match mode {
        EncodingMode::StackedUtf16 => {
            out.extend_from_slice(UTF16LE_BOM);
            for unit in text.encode_utf16() {
                out.extend_from_slice(&unit.to_le_bytes());
            }
        }
        EncodingMode::Utf7 => {
            out.extend_from_slice(UTF7_BOM);
            out.extend_from_slice(encode_utf7(text).as_bytes());
        }
        EncodingMode::Ebcdic037 => {
            out.extend_from_slice(EBCDIC_SO_SI);
            out.extend_from_slice(&encode_ebcdic037(text));
        }
        EncodingMode::Utf32Be => {
            out.extend_from_slice(UTF32BE_BOM);
            for ch in text.chars() {
                out.extend_from_slice(&(ch as u32).to_be_bytes());
            }
        }
        EncodingMode::MixedLineAlternating => {
            out.extend_from_slice(&encode_mixed_alternating(text));
        }
        EncodingMode::TemporalRotation => unreachable!("resolved above"),
    }
    out
}

/// Encode a proxy response in an *asymmetrically* cursed format:
/// Notice that in `StackedUtf16` mode, requests are UTF-16LE while responses flip endianness to UTF-16BE!
pub fn encode_cursed_response(text: &str, configured_mode: EncodingMode) -> Vec<u8> {
    let mode = resolve_active_mode(configured_mode);
    let mut out = Vec::with_capacity(text.len() * 2 + 64);
    out.extend_from_slice(UTF8_BOM);
    match mode {
        EncodingMode::StackedUtf16 => {
            out.extend_from_slice(b"ENC-ENVELOPE: STACKED-UTF16BE-ASYMMETRIC\r\n");
            out.extend_from_slice(UTF16BE_BOM);
            for unit in text.encode_utf16() {
                out.extend_from_slice(&unit.to_be_bytes());
            }
        }
        _ => {
            return encode_cursed_request(text, mode);
        }
    }
    out
}

/// Decode a proxy response back into UTF-8 (used by the Penitent Client and integration tests).
pub fn decode_cursed_response(
    bytes: &[u8],
    configured_mode: EncodingMode,
) -> Result<String, EncodingError> {
    let mode = resolve_active_mode(configured_mode);
    if !bytes.starts_with(UTF8_BOM) {
        return Err(EncodingError::new(
            "ERR_MISSING_RESPONSE_OUTER_BOM",
            "Response missing outer UTF-8 BOM",
        ));
    }
    let after_outer = &bytes[UTF8_BOM.len()..];
    match mode {
        EncodingMode::StackedUtf16 => {
            let prefix = b"ENC-ENVELOPE: STACKED-UTF16BE-ASYMMETRIC\r\n";
            if !after_outer.starts_with(prefix) {
                return Err(EncodingError::new(
                    "ERR_BAD_RESPONSE_PREAMBLE",
                    "Missing asymmetric UTF-16BE response preamble",
                ));
            }
            decode_utf16_be_with_bom(&after_outer[prefix.len()..])
        }
        _ => decode_cursed_request(bytes, mode),
    }
}

fn decode_utf16_le_with_bom(body: &[u8]) -> Result<String, EncodingError> {
    if body.starts_with(UTF16BE_BOM) {
        return Err(EncodingError::new(
            "ERR_WRONG_ENDIAN_BOM",
            "Received UTF-16BE BOM (FE FF) on request. Requests MUST use UTF-16LE (FF FE); only responses use UTF-16BE!",
        ));
    }
    if !body.starts_with(UTF16LE_BOM) {
        return Err(EncodingError::new(
            "ERR_MISSING_INNER_UTF16LE_BOM",
            "Missing mandatory inner UTF-16LE BOM (FF FE) after ENC-ENVELOPE header",
        ));
    }
    let payload = &body[2..];
    if payload.len() % 2 != 0 {
        return Err(EncodingError::new(
            "ERR_ODD_UTF16_LENGTH",
            format!("UTF-16LE payload has odd byte length ({})", payload.len()),
        ));
    }
    let units: Vec<u16> = payload
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16(&units)
        .map_err(|e| EncodingError::new("ERR_INVALID_UTF16LE", format!("Invalid UTF-16LE: {}", e)))
}

fn decode_utf16_be_with_bom(body: &[u8]) -> Result<String, EncodingError> {
    if !body.starts_with(UTF16BE_BOM) {
        return Err(EncodingError::new(
            "ERR_MISSING_INNER_UTF16BE_BOM",
            "Missing inner UTF-16BE BOM (FE FF)",
        ));
    }
    let payload = &body[2..];
    if payload.len() % 2 != 0 {
        return Err(EncodingError::new(
            "ERR_ODD_UTF16_LENGTH",
            format!("UTF-16BE payload has odd byte length ({})", payload.len()),
        ));
    }
    let units: Vec<u16> = payload
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16(&units)
        .map_err(|e| EncodingError::new("ERR_INVALID_UTF16BE", format!("Invalid UTF-16BE: {}", e)))
}

fn decode_utf32_be_with_bom(body: &[u8]) -> Result<String, EncodingError> {
    if !body.starts_with(UTF32BE_BOM) {
        return Err(EncodingError::new(
            "ERR_MISSING_UTF32BE_BOM",
            "Missing mandatory inner UTF-32BE BOM (00 00 FE FF)",
        ));
    }
    let payload = &body[4..];
    if payload.len() % 4 != 0 {
        return Err(EncodingError::new(
            "ERR_UNALIGNED_UTF32",
            format!(
                "UTF-32BE byte length {} is not divisible by 4",
                payload.len()
            ),
        ));
    }
    let mut out = String::with_capacity(payload.len() / 4);
    for chunk in payload.chunks_exact(4) {
        let cp = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let ch = char::from_u32(cp).ok_or_else(|| {
            EncodingError::new(
                "ERR_INVALID_UTF32_SCALAR",
                format!("Invalid Unicode scalar value U+{:08X}", cp),
            )
        })?;
        out.push(ch);
    }
    Ok(out)
}

// ============================================================================
// RFC 2152 UTF-7 Codec (Strictly enforcing shift-encoding of `<`, `>`, `&`, `"`, `'`)
// ============================================================================

const UTF7_B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn is_utf7_direct(ch: char) -> bool {
    matches!(
        ch,
        'A'..='Z' | 'a'..='z' | '0'..='9'
        | '(' | ')' | ',' | '-' | '.' | '/' | ':' | '?' | ' ' | '\t' | '\r' | '\n'
    )
}

/// Encode UTF-8 string into RFC 2152 UTF-7.
/// Note: `<`, `>`, `+`, `"`, `'`, `=`, `{`, `}` are NOT direct characters, so XML becomes
/// a glorious soup of `+ADw-soapenv:Envelope+AD4-`!
pub fn encode_utf7(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    let mut shifted_buf: Vec<u16> = Vec::new();

    let flush_shifted = |buf: &mut Vec<u16>, dst: &mut String| {
        if buf.is_empty() {
            return;
        }
        dst.push('+');
        let mut bytes = Vec::with_capacity(buf.len() * 2);
        for &u in buf.iter() {
            bytes.extend_from_slice(&u.to_be_bytes());
        }
        // Modified Base64 without '=' padding
        let mut bit_buf: u32 = 0;
        let mut bits: u32 = 0;
        for b in bytes {
            bit_buf = (bit_buf << 8) | (b as u32);
            bits += 8;
            while bits >= 6 {
                bits -= 6;
                dst.push(UTF7_B64[((bit_buf >> bits) & 0x3F) as usize] as char);
            }
        }
        if bits > 0 {
            dst.push(UTF7_B64[((bit_buf << (6 - bits)) & 0x3F) as usize] as char);
        }
        dst.push('-');
        buf.clear();
    };

    for ch in input.chars() {
        if ch == '+' {
            flush_shifted(&mut shifted_buf, &mut out);
            out.push_str("+-");
        } else if is_utf7_direct(ch) {
            flush_shifted(&mut shifted_buf, &mut out);
            out.push(ch);
        } else {
            let mut enc = [0u16; 2];
            shifted_buf.extend_from_slice(ch.encode_utf16(&mut enc));
        }
    }
    flush_shifted(&mut shifted_buf, &mut out);
    out
}

fn utf7_b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_utf7_with_bom(body: &[u8]) -> Result<String, EncodingError> {
    if !body.starts_with(UTF7_BOM) {
        return Err(EncodingError::new(
            "ERR_MISSING_UTF7_BOM",
            "Missing mandatory RFC 2152 UTF-7 BOM ('+/v8-') after ENC-ENVELOPE header",
        ));
    }
    let raw = std::str::from_utf8(&body[UTF7_BOM.len()..]).map_err(|_| {
        EncodingError::new(
            "ERR_NON_ASCII_IN_UTF7",
            "UTF-7 wire bytes must be strictly 7-bit ASCII",
        )
    })?;

    // Hostile check: reject literal unshifted '<' or '>' so people can't smuggle raw ASCII XML!
    if raw.contains('<') || raw.contains('>') {
        return Err(EncodingError::new(
            "ERR_UNSHIFTED_XML_IN_UTF7",
            "Unshifted '<' or '>' detected in RFC 2152 UTF-7 stream; XML delimiters MUST be UTF-7 shifted (e.g., '+ADw-' / '+AD4-')",
        ));
    }

    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b >= 0x80 {
            return Err(EncodingError::new(
                "ERR_HIGH_BIT_IN_UTF7",
                format!("High-bit byte 0x{:02X} forbidden in UTF-7", b),
            ));
        }
        if b != b'+' {
            out.push(b as char);
            i += 1;
            continue;
        }
        i += 1;
        if i < bytes.len() && bytes[i] == b'-' {
            out.push('+');
            i += 1;
            continue;
        }
        let mut bit_buf: u32 = 0;
        let mut bits: u32 = 0;
        let mut decoded_bytes: Vec<u8> = Vec::new();
        while i < bytes.len() {
            if let Some(v) = utf7_b64_val(bytes[i]) {
                bit_buf = (bit_buf << 6) | (v as u32);
                bits += 6;
                if bits >= 8 {
                    bits -= 8;
                    decoded_bytes.push(((bit_buf >> bits) & 0xFF) as u8);
                }
                i += 1;
            } else {
                if bytes[i] == b'-' {
                    i += 1;
                }
                break;
            }
        }
        if decoded_bytes.len() % 2 != 0 {
            return Err(EncodingError::new(
                "ERR_CORRUPT_UTF7_SHIFT",
                "UTF-7 modified Base64 block did not yield whole UTF-16BE code units",
            ));
        }
        let units: Vec<u16> = decoded_bytes
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        let s = String::from_utf16(&units).map_err(|e| {
            EncodingError::new(
                "ERR_INVALID_UTF7_UTF16",
                format!("Invalid UTF-7 UTF-16: {}", e),
            )
        })?;
        out.push_str(&s);
    }
    Ok(out)
}

// ============================================================================
// IBM Code Page 037 (EBCDIC) Codec
// ============================================================================

/// Complete bidirectional mapping for IBM-037 covering all printable ASCII + control whitespace.
fn ascii_to_ebcdic037(b: u8) -> Option<u8> {
    let e = match b {
        b'\t' => 0x05,
        b'\n' => 0x25,
        b'\r' => 0x0D,
        b' ' => 0x40,
        b'.' => 0x4B,
        b'<' => 0x4C,
        b'(' => 0x4D,
        b'+' => 0x4E,
        b'|' => 0x4F,
        b'&' => 0x50,
        b'!' => 0x5A,
        b'$' => 0x5B,
        b'*' => 0x5C,
        b')' => 0x5D,
        b';' => 0x5E,
        b'-' => 0x60,
        b'/' => 0x61,
        b',' => 0x6B,
        b'%' => 0x6C,
        b'_' => 0x6D,
        b'>' => 0x6E,
        b'?' => 0x6F,
        b'`' => 0x79,
        b':' => 0x7A,
        b'#' => 0x7B,
        b'@' => 0x7C,
        b'\'' => 0x7D,
        b'=' => 0x7E,
        b'"' => 0x7F,
        b'a'..=b'i' => 0x81 + (b - b'a'),
        b'j'..=b'r' => 0x91 + (b - b'j'),
        b'~' => 0xA1,
        b's'..=b'z' => 0xA2 + (b - b's'),
        b'^' => 0xB0,
        b'[' => 0xBA,
        b']' => 0xBB,
        b'{' => 0xC0,
        b'A'..=b'I' => 0xC1 + (b - b'A'),
        b'}' => 0xD0,
        b'J'..=b'R' => 0xD1 + (b - b'J'),
        b'\\' => 0xE0,
        b'S'..=b'Z' => 0xE2 + (b - b'S'),
        b'0'..=b'9' => 0xF0 + (b - b'0'),
        _ => return None,
    };
    Some(e)
}

fn ebcdic037_to_ascii(e: u8) -> Option<u8> {
    let a = match e {
        0x05 => b'\t',
        0x25 | 0x15 => b'\n',
        0x0D => b'\r',
        0x40 => b' ',
        0x4B => b'.',
        0x4C => b'<',
        0x4D => b'(',
        0x4E => b'+',
        0x4F => b'|',
        0x50 => b'&',
        0x5A => b'!',
        0x5B => b'$',
        0x5C => b'*',
        0x5D => b')',
        0x5E => b';',
        0x60 => b'-',
        0x61 => b'/',
        0x6B => b',',
        0x6C => b'%',
        0x6D => b'_',
        0x6E => b'>',
        0x6F => b'?',
        0x79 => b'`',
        0x7A => b':',
        0x7B => b'#',
        0x7C => b'@',
        0x7D => b'\'',
        0x7E => b'=',
        0x7F => b'"',
        0x81..=0x89 => b'a' + (e - 0x81),
        0x91..=0x99 => b'j' + (e - 0x91),
        0xA1 => b'~',
        0xA2..=0xA9 => b's' + (e - 0xA2),
        0xB0 => b'^',
        0xBA => b'[',
        0xBB => b']',
        0xC0 => b'{',
        0xC1..=0xC9 => b'A' + (e - 0xC1),
        0xD0 => b'}',
        0xD1..=0xD9 => b'J' + (e - 0xD1),
        0xE0 => b'\\',
        0xE2..=0xE9 => b'S' + (e - 0xE2),
        0xF0..=0xF9 => b'0' + (e - 0xF0),
        _ => return None,
    };
    Some(a)
}

pub fn encode_ebcdic037(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    for b in text.bytes() {
        if let Some(eb) = ascii_to_ebcdic037(b) {
            out.push(eb);
        } else {
            // Non-ASCII bytes are substituted with EBCDIC '?' (0x6F) unless already XML-escaped
            out.push(0x6F);
        }
    }
    out
}

fn decode_ebcdic037_with_ritual(body: &[u8]) -> Result<String, EncodingError> {
    if !body.starts_with(EBCDIC_SO_SI) {
        return Err(EncodingError::new(
            "ERR_MISSING_EBCDIC_SO_SI",
            "Missing mandatory IBM mainframe Shift-Out/Shift-In prefix (0x0E 0x0F) before EBCDIC-037 payload",
        ));
    }
    let payload = &body[EBCDIC_SO_SI.len()..];
    let mut out = Vec::with_capacity(payload.len());
    for (idx, &eb) in payload.iter().enumerate() {
        let a = ebcdic037_to_ascii(eb).ok_or_else(|| {
            EncodingError::new(
                "ERR_UNMAPPABLE_EBCDIC_BYTE",
                format!(
                    "Byte 0x{:02X} at offset {} is not a valid IBM-037 character (did you accidentally send ASCII?)",
                    eb, idx
                ),
            )
        })?;
        out.push(a);
    }
    String::from_utf8(out)
        .map_err(|e| EncodingError::new("ERR_EBCDIC_DECODE", format!("Decode error: {}", e)))
}

// ============================================================================
// Alternating Per-Line Encoding (Even = UTF-16LE + BOM + CRLF, Odd = ISO-2022 Latin-1 + LF)
// ============================================================================

pub fn encode_mixed_alternating(text: &str) -> Vec<u8> {
    let lines: Vec<&str> = text.split('\n').collect();
    let mut out = Vec::with_capacity(text.len() * 2 + lines.len() * 6);

    for (idx, line) in lines.iter().enumerate() {
        if idx % 2 == 0 {
            out.extend_from_slice(UTF16LE_BOM);
            for unit in line.encode_utf16() {
                out.extend_from_slice(&unit.to_le_bytes());
            }
            // UTF-16LE CRLF line frame terminator
            out.extend_from_slice(&[0x0D, 0x00, 0x0A, 0x00]);
        } else {
            out.extend_from_slice(ISO2022_LATIN1);
            for ch in line.chars() {
                let code = ch as u32;
                if code <= 0xFF {
                    out.push(code as u8);
                } else {
                    out.push(b'?');
                }
            }
            out.push(b'\n');
        }
    }
    out
}

fn decode_mixed_alternating(body: &[u8]) -> Result<String, EncodingError> {
    let mut lines: Vec<String> = Vec::new();
    let mut pos = 0usize;
    let mut line_idx = 0usize;

    while pos < body.len() {
        if line_idx % 2 == 0 {
            if !body[pos..].starts_with(UTF16LE_BOM) {
                return Err(EncodingError::new(
                    "ERR_MIXED_EVEN_LINE_BOM",
                    format!(
                        "Even line {} MUST start with UTF-16LE BOM (FF FE) at byte offset {}",
                        line_idx, pos
                    ),
                ));
            }
            pos += 2;
            let start = pos;
            let mut found = None;
            while pos + 3 < body.len() {
                if body[pos..pos + 4] == [0x0D, 0x00, 0x0A, 0x00] {
                    found = Some(pos);
                    break;
                }
                pos += 2;
            }
            let end = found.ok_or_else(|| {
                EncodingError::new(
                    "ERR_MIXED_EVEN_LINE_CRLF",
                    format!("Even line {} missing UTF-16LE CRLF (0D 00 0A 00)", line_idx),
                )
            })?;
            let units: Vec<u16> = body[start..end]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            let decoded = String::from_utf16(&units).map_err(|e| {
                EncodingError::new(
                    "ERR_MIXED_UTF16_INVALID",
                    format!("Invalid UTF-16LE on line {}: {}", line_idx, e),
                )
            })?;
            lines.push(decoded);
            pos = end + 4;
        } else {
            if !body[pos..].starts_with(ISO2022_LATIN1) {
                return Err(EncodingError::new(
                    "ERR_MIXED_ODD_LINE_ESC",
                    format!(
                        "Odd line {} MUST start with ISO-2022 Latin-1 escape sequence (1B 2D 41) at byte offset {}",
                        line_idx, pos
                    ),
                ));
            }
            pos += 3;
            let start = pos;
            let rel_lf = body[pos..]
                .iter()
                .position(|&b| b == b'\n')
                .ok_or_else(|| {
                    EncodingError::new(
                        "ERR_MIXED_ODD_LINE_LF",
                        format!("Odd line {} missing bare LF (0x0A) terminator", line_idx),
                    )
                })?;
            let end = start + rel_lf;
            let decoded: String = body[start..end].iter().map(|&b| b as char).collect();
            lines.push(decoded);
            pos = end + 1;
        }
        line_idx += 1;
    }

    Ok(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_all_encoding_modes() {
        let sample = "<soapenv:Envelope>\n  <myst:Data>'key' => `Hello + World <123>`,</myst:Data>\n</soapenv:Envelope>";
        let modes = [
            EncodingMode::StackedUtf16,
            EncodingMode::Utf7,
            EncodingMode::Ebcdic037,
            EncodingMode::Utf32Be,
            EncodingMode::MixedLineAlternating,
        ];
        for mode in modes {
            let encoded = encode_cursed_request(sample, mode);
            let decoded = decode_cursed_request(&encoded, mode).unwrap();
            assert_eq!(decoded, sample, "Request roundtrip failed for {:?}", mode);

            let resp = encode_cursed_response(sample, mode);
            let resp_dec = decode_cursed_response(&resp, mode).unwrap();
            assert_eq!(resp_dec, sample, "Response roundtrip failed for {:?}", mode);
        }
    }

    #[test]
    fn rejects_plain_utf8_and_wrong_endian_bom() {
        let plain = b"<soapenv:Envelope/>";
        let err = decode_cursed_request(plain, EncodingMode::StackedUtf16).unwrap_err();
        assert_eq!(err.code, "ERR_MISSING_SACRED_OUTER_BOM");

        let mut wrong_endian = Vec::new();
        wrong_endian.extend_from_slice(UTF8_BOM);
        wrong_endian.extend_from_slice(b"ENC-ENVELOPE: STACKED-UTF16LE\r\n");
        wrong_endian.extend_from_slice(UTF16BE_BOM);
        wrong_endian.extend_from_slice(&[0x00, 0x41]);
        let err = decode_cursed_request(&wrong_endian, EncodingMode::StackedUtf16).unwrap_err();
        assert_eq!(err.code, "ERR_WRONG_ENDIAN_BOM");
    }

    #[test]
    fn ebcdic_bijective_for_printable_ascii() {
        for b in 0x20u8..=0x7Eu8 {
            let eb = ascii_to_ebcdic037(b).expect("missing ebcdic mapping");
            let back = ebcdic037_to_ascii(eb).expect("missing reverse mapping");
            assert_eq!(back, b, "EBCDIC roundtrip mismatch for ASCII 0x{:02X}", b);
        }
    }
}

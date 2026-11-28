//! Esoteric Enterprise Wire Protocol Bridge:
//! - **UN/EDIFACT D.96A** (`UNA:+.?'UNB+UNOA:1...UNT+<count>+1'UNZ+1+1999'`)
//! - **HL7 v2.3 MLLP** (`0x0B` + `MSH|^~\&|...` + `ZMY|...` + `0x1C 0x0D`)
//! - **ISO 8583 Financial Bitmap Frame** (`0100` MTI + 64-bit hex Primary Bitmap `7020000000810000` + LLVAR/LLLVAR)
//!
//! Zero external dependencies (`std` only). Strictly validates framing, release escaping,
//! segment counts, MLLP control bytes, and 64-bit ISO 8583 bitmap presence masks, returning
//! catalog errors `E-4501`, `E-4502`, or `E-4503` on any deviation.

use crate::broken_json::{emit_standard_json, parse_standard_json, JsonValue};

/// Supported esoteric wire protocols for `/cgi-bin/EsotericBridge.asmx`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EsotericProtocol {
    Edifact,
    Hl7Mllp,
    Iso8583,
}

impl EsotericProtocol {
    pub fn from_str_param(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "edifact" | "un-edifact" | "d96a" => Some(Self::Edifact),
            "hl7" | "hl7v2" | "hl7-mllp" | "mllp" => Some(Self::Hl7Mllp),
            "iso8583" | "iso-8583" | "bcd" => Some(Self::Iso8583),
            _ => None,
        }
    }

    pub fn canonical_name(self) -> &'static str {
        match self {
            Self::Edifact => "UN/EDIFACT-D.96A",
            Self::Hl7Mllp => "HL7-v2.3-MLLP",
            Self::Iso8583 => "ISO-8583-1987-BITMAP",
        }
    }

    pub fn content_type(self) -> &'static str {
        match self {
            Self::Edifact => "application/EDIFACT; charset=\"us-ascii\"",
            Self::Hl7Mllp => "application/x-hl7-mllp; version=\"2.3\"",
            Self::Iso8583 => "application/x-iso8583-bitmap; mti=\"0100\"",
        }
    }
}

// ============================================================================
// 1. UN/EDIFACT D.96A Positional Segment Engine (Catalog E-4501)
// ============================================================================

fn edifact_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '?' | '\'' | '+' | ':' => {
                out.push('?');
                out.push(ch);
            }
            c => out.push(c),
        }
    }
    out
}

fn edifact_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '?' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Split an EDIFACT string on unescaped delimiter `delim` (respecting `?` release character).
fn edifact_split(s: &str, delim: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut escaped = false;
    for ch in s.chars() {
        if escaped {
            cur.push('?');
            cur.push(ch);
            escaped = false;
        } else if ch == '?' {
            escaped = true;
        } else if ch == delim {
            parts.push(cur);
            cur = String::new();
        } else {
            cur.push(ch);
        }
    }
    if escaped {
        cur.push('?');
    }
    parts.push(cur);
    parts
}

/// Encode a `JsonValue` into a strict UN/EDIFACT D.96A interchange with `UNA:+.?'` advice
/// and exact `UNT` segment count verification.
pub fn encode_edifact(val: &JsonValue) -> String {
    let mut segs: Vec<String> = Vec::new();
    segs.push("UNA:+.?'".to_string());
    segs.push("UNB+UNOA:1+MYSTIFIER+CLIENT+261128:1805+1999'".to_string());
    segs.push("UNH+1+INVOIC:D:96A:UN'".to_string());

    let mut ftx_count: usize = 0;
    match val {
        JsonValue::Object(entries) => {
            for (k, v) in entries {
                let raw = emit_standard_json(v);
                segs.push(format!(
                    "FTX+AAA+++{}:{}'",
                    edifact_escape(k),
                    edifact_escape(&raw)
                ));
                ftx_count += 1;
            }
        }
        other => {
            let raw = emit_standard_json(other);
            segs.push(format!("FTX+AAA+++__root__:{}'", edifact_escape(&raw)));
            ftx_count += 1;
        }
    }

    // ISO 9735 UNT segment count includes UNH, all data segments, and UNT itself.
    let unt_count = 2 + ftx_count;
    segs.push(format!("UNT+{}+1'", unt_count));
    segs.push("UNZ+1+1999'".to_string());
    segs.join("\n")
}

/// Strictly decode and validate a UN/EDIFACT D.96A interchange into a `JsonValue`.
pub fn decode_edifact(input: &str) -> Result<JsonValue, (&'static str, String)> {
    let trimmed = input.trim();
    if !trimmed.starts_with("UNA:+.?'") {
        return Err((
            "E-4501",
            "Missing mandatory UN/EDIFACT Service String Advice 'UNA:+.?'' at byte 0.".to_string(),
        ));
    }

    let body = trimmed["UNA:+.?'".len()..].trim();
    if !body.ends_with('\'') {
        return Err((
            "E-4501",
            "UN/EDIFACT interchange must terminate with segment terminator apostrophe (')."
                .to_string(),
        ));
    }

    let raw_parts = edifact_split(body, '\'');
    let mut segments: Vec<String> = Vec::new();
    for p in raw_parts {
        let s = p.trim();
        if !s.is_empty() {
            segments.push(s.to_string());
        }
    }

    if segments.len() < 4 {
        return Err((
            "E-4501",
            format!(
                "UN/EDIFACT interchange truncated: expected at least 4 segments (UNB, UNH, UNT, UNZ), got {}.",
                segments.len()
            ),
        ));
    }

    if !segments[0].starts_with("UNB+UNOA:1+") {
        return Err((
            "E-4501",
            format!(
                "First interchange segment must begin with 'UNB+UNOA:1+', got '{}'.",
                segments[0]
            ),
        ));
    }
    if !segments[1].starts_with("UNH+") || !segments[1].contains("INVOIC:D:96A:UN") {
        return Err((
            "E-4501",
            format!(
                "Message header must be UNH for INVOIC:D:96A:UN, got '{}'.",
                segments[1]
            ),
        ));
    }

    let unt_seg = &segments[segments.len() - 2];
    let unz_seg = &segments[segments.len() - 1];
    if !unt_seg.starts_with("UNT+") {
        return Err((
            "E-4501",
            format!("Expected UNT message trailer before UNZ, got '{}'.", unt_seg),
        ));
    }
    if !unz_seg.starts_with("UNZ+") {
        return Err((
            "E-4501",
            format!("Final interchange segment must be UNZ, got '{}'.", unz_seg),
        ));
    }

    let unt_fields: Vec<&str> = unt_seg.split('+').collect();
    if unt_fields.len() < 3 {
        return Err((
            "E-4501",
            format!("Malformed UNT trailer '{}': expected UNT+<count>+<ref>.", unt_seg),
        ));
    }
    let declared_count: usize = unt_fields[1].parse().map_err(|_| {
        (
            "E-4501",
            format!("Invalid numeric segment count in UNT: '{}'.", unt_fields[1]),
        )
    })?;
    let actual_count = segments.len() - 2; // UNH .. UNT inclusive
    if declared_count != actual_count {
        return Err((
            "E-4501",
            format!(
                "UNT segment count mismatch: declared {}, actual {} (UNH..UNT inclusive).",
                declared_count, actual_count
            ),
        ));
    }

    let mut entries: Vec<(String, JsonValue)> = Vec::new();
    for seg in &segments[2..segments.len() - 2] {
        let rest = seg.strip_prefix("FTX+AAA+++").ok_or_else(|| {
            (
                "E-4501",
                format!(
                    "Unsupported EDIFACT data segment '{}': expected 'FTX+AAA+++<key>:<val>'.",
                    seg
                ),
            )
        })?;
        let kv = edifact_split(rest, ':');
        if kv.len() < 2 {
            return Err((
                "E-4501",
                format!(
                    "Malformed FTX composite payload '{}': expected '<key>:<val>'.",
                    rest
                ),
            ));
        }
        let key = edifact_unescape(&kv[0]);
        let joined_val = kv[1..].join(":");
        let raw_val = edifact_unescape(&joined_val);
        let parsed = parse_standard_json(&raw_val).unwrap_or(JsonValue::String(raw_val));
        entries.push((key, parsed));
    }

    if entries.len() == 1 && entries[0].0 == "__root__" {
        return Ok(entries.remove(0).1);
    }
    Ok(JsonValue::Object(entries))
}

// ============================================================================
// 2. HL7 v2.3 MLLP Pipe-Hat-Tilde Framing (Catalog E-4502)
// ============================================================================

const MLLP_START_BLOCK: u8 = 0x0B; // <VT>
const MLLP_END_BLOCK: u8 = 0x1C; // <FS>
const MLLP_CR: u8 = 0x0D; // <CR>

fn hl7_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\E\\"),
            '|' => out.push_str("\\F\\"),
            '^' => out.push_str("\\S\\"),
            '&' => out.push_str("\\T\\"),
            '~' => out.push_str("\\R\\"),
            c => out.push(c),
        }
    }
    out
}

fn hl7_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 2 < bytes.len() && bytes[i + 2] == b'\\' {
            match bytes[i + 1] {
                b'F' => {
                    out.push('|');
                    i += 3;
                    continue;
                }
                b'S' => {
                    out.push('^');
                    i += 3;
                    continue;
                }
                b'T' => {
                    out.push('&');
                    i += 3;
                    continue;
                }
                b'R' => {
                    out.push('~');
                    i += 3;
                    continue;
                }
                b'E' => {
                    out.push('\\');
                    i += 3;
                    continue;
                }
                _ => {}
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn hl7_type_tag(v: &JsonValue) -> &'static str {
    match v {
        JsonValue::Null => "NULL",
        JsonValue::Bool(_) => "BOOL",
        JsonValue::Int(_) => "INT",
        JsonValue::Float(_) => "FLOAT",
        JsonValue::String(_) => "STR",
        JsonValue::Array(_) | JsonValue::Object(_) => "JSON",
    }
}

/// Encode a `JsonValue` into an MLLP-framed HL7 v2.3 clinical message (`0x0B ... 0x1C 0x0D`).
pub fn encode_hl7_mllp(val: &JsonValue) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(MLLP_START_BLOCK);
    out.extend_from_slice(
        b"MSH|^~\\&|MYSTIFIER|KOUVOLA_4B|UPSTREAM|REST|202611281805||ADT^A01|1999|P|2.3\r",
    );

    match val {
        JsonValue::Object(entries) => {
            for (idx, (k, v)) in entries.iter().enumerate() {
                let raw = emit_standard_json(v);
                let seg = format!(
                    "ZMY|{}|{}^{}^{}\r",
                    idx + 1,
                    hl7_escape(k),
                    hl7_type_tag(v),
                    hl7_escape(&raw)
                );
                out.extend_from_slice(seg.as_bytes());
            }
        }
        other => {
            let raw = emit_standard_json(other);
            let seg = format!("ZMY|1|__root__^JSON^{}\r", hl7_escape(&raw));
            out.extend_from_slice(seg.as_bytes());
        }
    }

    out.push(MLLP_END_BLOCK);
    out.push(MLLP_CR);
    out
}

/// Strictly decode and validate an MLLP-framed HL7 v2.3 message (`0x0B` + `MSH|^~\&|` + `0x1C 0x0D`).
pub fn decode_hl7_mllp(input: &[u8]) -> Result<JsonValue, (&'static str, String)> {
    if input.len() < 12 {
        return Err((
            "E-4502",
            "HL7 MLLP frame too short: require 0x0B start block, MSH|^~\\&| header, and 0x1C 0x0D trailer."
                .to_string(),
        ));
    }
    if input[0] != MLLP_START_BLOCK {
        return Err((
            "E-4502",
            format!(
                "Missing MLLP Start Block byte 0x0B (<VT>); saw 0x{:02X}.",
                input[0]
            ),
        ));
    }
    if input[input.len() - 2] != MLLP_END_BLOCK || input[input.len() - 1] != MLLP_CR {
        return Err((
            "E-4502",
            format!(
                "Missing MLLP End Block trailer 0x1C 0x0D (<FS><CR>); saw 0x{:02X} 0x{:02X}.",
                input[input.len() - 2],
                input[input.len() - 1]
            ),
        ));
    }

    let inner = std::str::from_utf8(&input[1..input.len() - 2]).map_err(|_| {
        (
            "E-4502",
            "HL7 MLLP payload is not valid UTF-8/ASCII text.".to_string(),
        )
    })?;

    let segs: Vec<&str> = inner
        .split('\r')
        .map(|s| s.trim_start_matches('\n'))
        .filter(|s| !s.is_empty())
        .collect();

    if segs.is_empty() {
        return Err(("E-4502", "HL7 MLLP frame contains no segments.".to_string()));
    }

    let msh = segs[0];
    if !msh.starts_with("MSH|^~\\&|") {
        return Err((
            "E-4502",
            format!(
                "Invalid HL7 MSH header: must begin with exact 5-delimiter sequence 'MSH|^~\\&|', got '{}'.",
                msh
            ),
        ));
    }
    let msh_fields: Vec<&str> = msh.split('|').collect();
    if msh_fields.len() < 12 || msh_fields[11] != "2.3" {
        return Err((
            "E-4502",
            format!(
                "HL7 MSH-12 version must be '2.3' (saw '{}').",
                msh_fields.get(11).copied().unwrap_or("<missing>")
            ),
        ));
    }

    let mut entries: Vec<(String, JsonValue)> = Vec::new();
    for seg in &segs[1..] {
        let fields: Vec<&str> = seg.split('|').collect();
        if fields.len() < 3 || fields[0] != "ZMY" {
            return Err((
                "E-4502",
                format!(
                    "Unsupported HL7 segment '{}': expected 'ZMY|<seq>|<key>^<type>^<val>'.",
                    seg
                ),
            ));
        }
        let comps: Vec<&str> = fields[2].split('^').collect();
        if comps.len() < 3 {
            return Err((
                "E-4502",
                format!(
                    "Malformed HL7 ZMY-2 component '{}': expected '<key>^<type>^<val>'.",
                    fields[2]
                ),
            ));
        }
        let key = hl7_unescape(comps[0]);
        let raw_val = hl7_unescape(&comps[2..].join("^"));
        let parsed = parse_standard_json(&raw_val).unwrap_or(JsonValue::String(raw_val));
        entries.push((key, parsed));
    }

    if entries.len() == 1 && entries[0].0 == "__root__" {
        return Ok(entries.remove(0).1);
    }
    Ok(JsonValue::Object(entries))
}

// ============================================================================
// 3. ISO 8583-1987 Financial Bitmap Frame (Catalog E-4503)
// ============================================================================

/// Primary 64-bit bitmap with bits 2, 3, 4, 11, 41, 48 set (`0x7020_0000_0081_0000`).
pub const ISO8583_DEFAULT_BITMAP: &str = "7020000000810000";

fn extract_minor_amount(val: &JsonValue) -> u64 {
    if let JsonValue::Object(entries) = val {
        for key in ["total", "amount", "price"] {
            if let Some((_, v)) = entries.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)) {
                match v {
                    JsonValue::Int(n) if *n >= 0 => return (*n as u64).saturating_mul(100),
                    JsonValue::Float(f) if f.is_finite() && *f >= 0.0 => {
                        return (f * 100.0).round() as u64;
                    }
                    _ => {}
                }
            }
        }
    }
    1999
}

/// Encode a `JsonValue` into an ISO 8583-1987 financial frame:
/// `0100` + `7020000000810000` + F2(LLVAR) + F3(6) + F4(12) + F11(6) + F41(8) + F48(LLLVAR).
pub fn encode_iso8583(val: &JsonValue) -> Result<String, (&'static str, String)> {
    let payload_json = emit_standard_json(val);
    if payload_json.len() > 999 {
        return Err((
            "E-4503",
            format!(
                "ISO 8583 Field 48 LLLVAR maximum length is 999 bytes (payload is {} bytes).",
                payload_json.len()
            ),
        ));
    }
    let pan = "4999199919991999";
    let amount = extract_minor_amount(val);
    Ok(format!(
        "0100{}{:02}{}000000{:012}001999ESB90001{:03}{}",
        ISO8583_DEFAULT_BITMAP,
        pan.len(),
        pan,
        amount,
        payload_json.len(),
        payload_json
    ))
}

/// Strictly decode and validate an ISO 8583-1987 frame using its 64-bit Primary Bitmap.
pub fn decode_iso8583(input: &str) -> Result<JsonValue, (&'static str, String)> {
    let s = input.trim();
    if s.len() < 20 {
        return Err((
            "E-4503",
            "ISO 8583 frame too short: require 4-digit MTI + 16-hex-char 64-bit Primary Bitmap."
                .to_string(),
        ));
    }
    if !s.as_bytes()[..20].is_ascii() {
        return Err((
            "E-4503",
            "ISO 8583 MTI and 64-bit Primary Bitmap header must be pure ASCII.".to_string(),
        ));
    }

    let mti = &s[..4];
    if !mti.bytes().all(|b| b.is_ascii_digit()) {
        return Err((
            "E-4503",
            format!("Invalid ISO 8583 MTI '{}': must be 4 ASCII digits (e.g. 0100).", mti),
        ));
    }

    let bitmap_hex = &s[4..20];
    let bitmap = u64::from_str_radix(bitmap_hex, 16).map_err(|_| {
        (
            "E-4503",
            format!(
                "Invalid 64-bit Primary Bitmap '{}': must be 16 hexadecimal characters.",
                bitmap_hex
            ),
        )
    })?;

    if (bitmap & (1u64 << 63)) != 0 {
        return Err((
            "E-4503",
            "Secondary 128-bit bitmap bit 1 is set, but API Mystifier EsotericBridge requires 64-bit Primary Bitmap.".to_string(),
        ));
    }
    if (bitmap & (1u64 << (64 - 48))) == 0 {
        return Err((
            "E-4503",
            "Primary Bitmap lacks bit 48 (Field 48 LLLVAR Private Payload); bit 48 is mandatory."
                .to_string(),
        ));
    }

    let rest = &s.as_bytes()[20..];
    let mut pos: usize = 0;
    let mut field48_payload: Option<String> = None;

    for bit in 2u32..=64 {
        let mask = 1u64 << (64 - bit);
        if (bitmap & mask) == 0 {
            continue;
        }
        match bit {
            2 => {
                // LLVAR (2-digit length prefix)
                let len = parse_fixed_digits(rest, &mut pos, 2, "Field 2 LLVAR length")?;
                let _pan = take_slice(rest, &mut pos, len, "Field 2 PAN")?;
            }
            3 => {
                let f3 = take_slice(rest, &mut pos, 6, "Field 3 Processing Code")?;
                if !f3.iter().all(|b| b.is_ascii_digit()) {
                    return Err((
                        "E-4503",
                        "ISO 8583 Field 3 (Processing Code) must be 6 ASCII digits.".to_string(),
                    ));
                }
            }
            4 => {
                let f4 = take_slice(rest, &mut pos, 12, "Field 4 Transaction Amount")?;
                if !f4.iter().all(|b| b.is_ascii_digit()) {
                    return Err((
                        "E-4503",
                        "ISO 8583 Field 4 (Amount) must be 12 ASCII digits.".to_string(),
                    ));
                }
            }
            11 => {
                let f11 = take_slice(rest, &mut pos, 6, "Field 11 STAN")?;
                if !f11.iter().all(|b| b.is_ascii_digit()) {
                    return Err((
                        "E-4503",
                        "ISO 8583 Field 11 (STAN) must be 6 ASCII digits.".to_string(),
                    ));
                }
            }
            41 => {
                let _f41 = take_slice(rest, &mut pos, 8, "Field 41 Terminal ID")?;
            }
            48 => {
                // LLLVAR (3-digit length prefix)
                let len = parse_fixed_digits(rest, &mut pos, 3, "Field 48 LLLVAR length")?;
                let bytes = take_slice(rest, &mut pos, len, "Field 48 Private Payload")?;
                let txt = std::str::from_utf8(bytes).map_err(|_| {
                    (
                        "E-4503",
                        "ISO 8583 Field 48 bytes are not valid UTF-8.".to_string(),
                    )
                })?;
                field48_payload = Some(txt.to_string());
            }
            unsupported => {
                return Err((
                    "E-4503",
                    format!(
                        "Unsupported ISO 8583 bitmap bit {} set in Primary Bitmap '{}'. Supported bits: 2, 3, 4, 11, 41, 48.",
                        unsupported, bitmap_hex
                    ),
                ));
            }
        }
    }

    if pos != rest.len() {
        return Err((
            "E-4503",
            format!(
                "ISO 8583 frame has {} trailing unmapped byte(s) after last bitmap field.",
                rest.len() - pos
            ),
        ));
    }

    let payload = field48_payload.ok_or_else(|| {
        (
            "E-4503",
            "ISO 8583 Field 48 Private Payload was not decoded.".to_string(),
        )
    })?;

    parse_standard_json(&payload).map_err(|e| {
        (
            "E-4503",
            format!("ISO 8583 Field 48 JSON payload invalid: {}", e),
        )
    })
}

fn take_slice<'a>(
    buf: &'a [u8],
    pos: &mut usize,
    len: usize,
    label: &str,
) -> Result<&'a [u8], (&'static str, String)> {
    if *pos + len > buf.len() {
        return Err((
            "E-4503",
            format!(
                "ISO 8583 truncated while reading {}: needed {} bytes at offset {}, only {} remain.",
                label,
                len,
                *pos,
                buf.len().saturating_sub(*pos)
            ),
        ));
    }
    let slice = &buf[*pos..*pos + len];
    *pos += len;
    Ok(slice)
}

fn parse_fixed_digits(
    buf: &[u8],
    pos: &mut usize,
    width: usize,
    label: &str,
) -> Result<usize, (&'static str, String)> {
    let slice = take_slice(buf, pos, width, label)?;
    let s = std::str::from_utf8(slice).map_err(|_| {
        (
            "E-4503",
            format!("Invalid ASCII length prefix for {}.", label),
        )
    })?;
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err((
            "E-4503",
            format!("Non-digit length prefix '{}' for {}.", s, label),
        ));
    }
    s.parse::<usize>()
        .map_err(|_| ("E-4503", format!("Failed parsing {} '{}'.", label, s)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_json() -> JsonValue {
        parse_standard_json(
            r#"{"order_id":1999,"customer":"Acme: +Corp?'","total":42.95,"priority":true,"tags":["soa","hl7|pipe^hat"]}"#,
        )
        .unwrap()
    }

    #[test]
    fn edifact_roundtrip_and_strict_unt_validation() {
        let orig = sample_json();
        let wire = encode_edifact(&orig);
        assert!(wire.starts_with("UNA:+.?'"));
        assert!(wire.contains("UNB+UNOA:1+"));
        assert!(wire.contains("UNT+7+1'"));
        let decoded = decode_edifact(&wire).unwrap();
        assert_eq!(decoded, orig);

        // Corrupt UNT count -> E-4501
        let bad = wire.replace("UNT+7+1'", "UNT+99+1'");
        let err = decode_edifact(&bad).unwrap_err();
        assert_eq!(err.0, "E-4501");

        // Missing UNA -> E-4501
        let err2 = decode_edifact("UNB+UNOA:1+A+B+261128:1805+1'").unwrap_err();
        assert_eq!(err2.0, "E-4501");
    }

    #[test]
    fn hl7_mllp_roundtrip_and_strict_framing() {
        let orig = sample_json();
        let wire = encode_hl7_mllp(&orig);
        assert_eq!(wire[0], 0x0B);
        assert_eq!(wire[wire.len() - 2], 0x1C);
        assert_eq!(wire[wire.len() - 1], 0x0D);
        let decoded = decode_hl7_mllp(&wire).unwrap();
        assert_eq!(decoded, orig);

        // Missing 0x0B start block -> E-4502
        let err = decode_hl7_mllp(&wire[1..]).unwrap_err();
        assert_eq!(err.0, "E-4502");
    }

    #[test]
    fn iso8583_roundtrip_and_bitmap_validation() {
        let orig = sample_json();
        let wire = encode_iso8583(&orig).unwrap();
        assert!(wire.starts_with("01007020000000810000"));
        assert!(wire.contains("000000004295"));
        let decoded = decode_iso8583(&wire).unwrap();
        assert_eq!(decoded, orig);

        // Flip off bit 48 in bitmap -> E-4503
        let bad = wire.replacen("7020000000810000", "7020000000800000", 1);
        let err = decode_iso8583(&bad).unwrap_err();
        assert_eq!(err.0, "E-4503");

        // Trailing garbage -> E-4503
        let bad2 = format!("{}EXTRA", wire);
        let err2 = decode_iso8583(&bad2).unwrap_err();
        assert_eq!(err2.0, "E-4503");
    }
}
